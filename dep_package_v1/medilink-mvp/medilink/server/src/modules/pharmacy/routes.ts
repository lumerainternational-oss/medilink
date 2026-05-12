/**
 * Pharmacy routes.
 *
 *   GET    /api/v1/pharmacy/prescriptions/:id        Lookup an active Rx (RLS-gated by consent)
 *   PUT    /api/v1/pharmacy/availability             Bulk-toggle medicine availability (FR-34c)
 *   GET    /api/v1/pharmacy/availability             Read own availability list
 *   GET    /api/v1/geo/pharmacies                    Geo-sorted with availability signal
 */
import type { FastifyPluginAsync } from 'fastify';
import { z } from 'zod';
import { withRls, withSystemRls, writeAudit } from '../../db/rls.js';
import { AppError } from '../../utils/errors.js';
import { ok } from '../../middleware/errorHandler.js';

const availabilitySchema = z.object({
  items: z.array(z.object({
    medicine_code: z.string().min(1).max(50),
    medicine_name: z.string().min(1).max(150),
    in_stock: z.boolean(),
  })).min(1).max(50),
});

const geoSearchSchema = z.object({
  lat: z.coerce.number(),
  lng: z.coerce.number(),
  radius_km: z.coerce.number().min(0.1).max(50).default(5),
  medicine_code: z.string().optional(),
});

const pharmacyRoutes: FastifyPluginAsync = async (app) => {
  // Pharmacy looks up a prescription by id — RLS will reject if no consent.
  app.get('/prescriptions/:id', {
    preHandler: [app.requireAuth, app.requireRole('pharmacy')],
  }, async (req) => {
    const params = z.object({ id: z.string().uuid() }).parse(req.params);
    return withRls(req.actor!, async (client) => {
      const { rows: rxRows } = await client.query(
        `SELECT p.id, p.signed_at, p.expires_at, p.status, p.is_controlled,
                p.diagnosis_summary, p.special_instructions,
                pt.full_name AS patient_name, pt.mr_number, pt.dob,
                d.full_name AS doctor_name, d.pmdc_number, d.specialization
         FROM prescriptions p
         JOIN patients pt ON pt.id = p.patient_id
         JOIN doctors d ON d.id = p.doctor_id
         WHERE p.id = $1`,
        [params.id],
      );
      if (rxRows.length === 0) {
        // Could be no consent OR not exist; same response either way (no leakage).
        throw AppError.notFound('RX_005_NOT_FOUND', 'Prescription not found or no active consent');
      }
      const { rows: items } = await client.query(
        `SELECT id, medicine_code, brand_name, dose, frequency, duration,
                dose_notation, quantity, instructions
         FROM prescription_items WHERE prescription_id = $1 ORDER BY ord`,
        [params.id],
      );
      return ok({ prescription: rxRows[0], items }, req.id);
    });
  });

  // Pharmacy availability — bulk upsert (max 50 items per pharmacy per FR-34c)
  app.put('/availability', {
    preHandler: [app.requireAuth, app.requireRole('pharmacy')],
  }, async (req) => {
    const actor = req.actor!;
    if (!actor.providerId) throw AppError.forbidden();
    const body = availabilitySchema.parse(req.body);

    await withRls(actor, async (client) => {
      // Enforce the 50-item ceiling at write time.
      const { rows: countRows } = await client.query<{ c: string }>(
        `SELECT COUNT(*)::text AS c FROM pharmacy_availability WHERE pharmacy_id = $1`,
        [actor.providerId],
      );
      const incoming = new Set(body.items.map((i) => i.medicine_code));
      // count distinct codes after merge
      const { rows: existingCodes } = await client.query<{ medicine_code: string }>(
        `SELECT medicine_code FROM pharmacy_availability WHERE pharmacy_id = $1`,
        [actor.providerId],
      );
      const total = new Set([...existingCodes.map((r) => r.medicine_code), ...incoming]).size;
      if (total > 50) {
        throw AppError.badRequest('VAL_001_BAD_REQUEST', 'Pharmacy availability list capped at 50 medicines');
      }
      for (const item of body.items) {
        await client.query(
          `INSERT INTO pharmacy_availability
             (pharmacy_id, medicine_code, medicine_name, in_stock, updated_at)
           VALUES ($1, $2, $3, $4, NOW())
           ON CONFLICT (pharmacy_id, medicine_code) DO UPDATE
             SET in_stock = EXCLUDED.in_stock,
                 medicine_name = EXCLUDED.medicine_name,
                 updated_at = NOW()`,
          [actor.providerId, item.medicine_code, item.medicine_name, item.in_stock],
        );
      }
      await client.query(
        `UPDATE pharmacies SET availability_updated_at = NOW() WHERE id = $1`,
        [actor.providerId],
      );
    });
    await writeAudit({
      actorId: actor.authUserId, actorRole: 'pharmacy', action: 'PHARMACY_AVAILABILITY_UPDATED',
      resourceType: 'pharmacy', resourceId: actor.providerId, ip: req.ip, requestId: req.id,
      metadata: { item_count: body.items.length },
    });
    return ok({ updated: body.items.length }, req.id);
  });

  app.get('/availability', {
    preHandler: [app.requireAuth, app.requireRole('pharmacy')],
  }, async (req) => {
    const actor = req.actor!;
    return withRls(actor, async (client) => {
      const { rows } = await client.query(
        `SELECT medicine_code, medicine_name, in_stock, staleness_tier, updated_at
         FROM pharmacy_availability
         WHERE pharmacy_id = $1
         ORDER BY medicine_name`,
        [actor.providerId],
      );
      return ok({ items: rows }, req.id);
    });
  });

  // Public: geo-sorted pharmacies with availability signal (any authed user)
  app.get('/geo/pharmacies', { preHandler: app.requireAuth }, async (req) => {
    const q = geoSearchSchema.parse(req.query);
    // public-ish data — system RLS so anonymous-looking lookup works.
    const result = await withSystemRls(async (client) => {
      const params: unknown[] = [q.lng, q.lat, q.radius_km * 1000];
      let availabilityJoin = '';
      let availabilityFilter = '';
      let availabilitySelect = `NULL::text AS signal`;
      if (q.medicine_code) {
        params.push(q.medicine_code);
        availabilityJoin = `LEFT JOIN pharmacy_availability pa
          ON pa.pharmacy_id = ph.id AND pa.medicine_code = $${params.length}`;
        availabilitySelect = `
          CASE
            WHEN pa.in_stock = TRUE AND pa.staleness_tier = 'fresh' THEN 'green'
            WHEN pa.in_stock = TRUE AND pa.staleness_tier = 'amber' THEN 'amber'
            ELSE NULL
          END AS signal`;
      }
      const { rows } = await client.query(
        `SELECT ph.id, ph.name, ph.address, ph.rating, ph.rating_count,
                ph.lat, ph.lng,
                ST_Distance(ph.location, ST_SetSRID(ST_MakePoint($1,$2),4326)::geography) AS distance_m,
                ${availabilitySelect}
         FROM pharmacies ph
         ${availabilityJoin}
         WHERE ph.status = 'active'
           AND ph.location IS NOT NULL
           AND ST_DWithin(ph.location, ST_SetSRID(ST_MakePoint($1,$2),4326)::geography, $3)
           ${availabilityFilter}
         ORDER BY distance_m ASC
         LIMIT 50`,
        params,
      );
      return rows;
    });
    return ok({ pharmacies: result }, req.id);
  });
};

export default pharmacyRoutes;
