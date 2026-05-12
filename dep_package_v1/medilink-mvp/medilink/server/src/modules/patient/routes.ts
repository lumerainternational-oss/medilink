/**
 * Patient routes.
 *
 *   GET    /api/v1/patients/me                     Self profile
 *   PATCH  /api/v1/patients/me                     Update phone/address/allergies
 *   GET    /api/v1/patients/:mr_number/timeline    medical_events feed (RLS gated)
 *   POST   /api/v1/records/:id/private             Patient flags a record as private (FR-07)
 *   DELETE /api/v1/records/:id/private             Patient removes private flag
 *
 * The timeline endpoint queries medical_events directly — RLS handles guardian
 * adolescent privacy (Phase 2) without any application-layer filtering.
 */
import type { FastifyPluginAsync } from 'fastify';
import { z } from 'zod';
import { withRls } from '../../db/rls.js';
import { AppError } from '../../utils/errors.js';
import { ok } from '../../middleware/errorHandler.js';

const timelineSchema = z.object({
  since: z.string().datetime().optional(),
  limit: z.coerce.number().int().positive().max(100).default(50),
  type: z.enum(['prescription','lab_result','imaging_result','consultation','vitals','ai_alert']).optional(),
});

const privateFlagSchema = z.object({
  record_type: z.enum(['prescription','lab_result','imaging_result','consultation']),
});

const patientRoutes: FastifyPluginAsync = async (app) => {
  // Self-profile (requires patient auth)
  app.get('/me', { preHandler: app.requireAuth }, async (req) => {
    const actor = req.actor!;
    if (actor.role !== 'patient' || !actor.patientId) throw AppError.forbidden();

    return withRls(actor, async (client) => {
      const { rows } = await client.query<{
        id: string; mr_number: string; full_name: string;
        dob: string; sex: string; phone: string; address: string | null;
        status: string; lat: number | null; lng: number | null;
      }>(
        `SELECT id, mr_number, full_name, dob::text, sex, phone, address,
                status, lat, lng
         FROM patients WHERE id = $1`,
        [actor.patientId],
      );
      const { rows: allergies } = await client.query<{
        allergy_name: string; severity: string; allergen_code: string | null;
      }>(
        `SELECT allergy_name, severity, allergen_code
         FROM patient_allergies WHERE patient_id = $1 ORDER BY created_at`,
        [actor.patientId],
      );
      const patient = rows[0];
      if (!patient) throw AppError.notFound('PAT_003_NOT_FOUND');
      return ok({ ...patient, allergies }, req.id);
    });
  });

  // Timeline — medical_events (RLS handles all access paths)
  app.get('/:mr_number/timeline', { preHandler: app.requireAuth }, async (req) => {
    const params = z.object({ mr_number: z.string() }).parse(req.params);
    const query = timelineSchema.parse(req.query);
    const actor = req.actor!;

    return withRls(actor, async (client) => {
      // Resolve mr_number -> patient_id (this row is itself protected by patients RLS)
      const { rows: pr } = await client.query<{ id: string }>(
        'SELECT id FROM patients WHERE mr_number = $1', [params.mr_number],
      );
      if (pr.length === 0) {
        // could be that RLS hid the row; same response either way
        throw AppError.notFound('PAT_003_NOT_FOUND', 'Patient not found or not accessible');
      }
      const patientId = pr[0]!.id;
      const conditions = ['me.patient_id = $1'];
      const params2: unknown[] = [patientId];
      if (query.since) {
        params2.push(query.since); conditions.push(`me.event_at > $${params2.length}`);
      }
      if (query.type) {
        params2.push(query.type); conditions.push(`me.event_type = $${params2.length}`);
      }
      params2.push(query.limit);
      const { rows } = await client.query(
        `SELECT me.id, me.event_type, me.event_at, me.provider_id, me.provider_type,
                me.summary, me.summary_ur, me.metadata, me.is_private, me.source_id, me.source_table
         FROM medical_events me
         WHERE ${conditions.join(' AND ')}
         ORDER BY me.event_at DESC
         LIMIT $${params2.length}`,
        params2,
      );
      // Guardian path: replace private rows with placeholders if any leaked the SELECT
      // (RLS already filters but defense in depth).
      const events = rows.map((r) => {
        if (r.is_private && actor.role === 'patient' && actor.patientId !== patientId) {
          return { event_type: 'private', event_at: r.event_at, summary: 'Private record — visible to patient only' };
        }
        return r;
      });
      return ok({ events, next_cursor: events[events.length - 1]?.event_at ?? null }, req.id);
    });
  });

  // Flag a record as private (FR-07) — 14-17 adolescent privacy
  app.post('/records/:id/private', { preHandler: app.requireAuth }, async (req) => {
    const params = z.object({ id: z.string().uuid() }).parse(req.params);
    const body = privateFlagSchema.parse(req.body);
    const actor = req.actor!;
    if (actor.role !== 'patient' || !actor.patientId) throw AppError.forbidden();

    await withRls(actor, async (client) => {
      // Find the matching medical_events row and verify ownership.
      const { rows } = await client.query<{ id: string }>(
        `SELECT id FROM medical_events
         WHERE source_id = $1 AND patient_id = $2`,
        [params.id, actor.patientId],
      );
      if (rows.length === 0) throw AppError.notFound('SRV_003_NOT_FOUND');
      await client.query(
        `UPDATE medical_events SET is_private = TRUE WHERE id = $1`,
        [rows[0]!.id],
      );
      await client.query(
        `INSERT INTO private_records (patient_id, record_type, record_id)
         VALUES ($1, $2, $3) ON CONFLICT (patient_id, record_type, record_id) DO NOTHING`,
        [actor.patientId, body.record_type, params.id],
      );
    });
    return ok({ flagged: true }, req.id);
  });

  app.delete('/records/:id/private', { preHandler: app.requireAuth }, async (req) => {
    const params = z.object({ id: z.string().uuid() }).parse(req.params);
    const actor = req.actor!;
    if (actor.role !== 'patient' || !actor.patientId) throw AppError.forbidden();
    await withRls(actor, async (client) => {
      await client.query(
        `UPDATE medical_events SET is_private = FALSE
         WHERE source_id = $1 AND patient_id = $2`,
        [params.id, actor.patientId],
      );
      await client.query(
        `DELETE FROM private_records WHERE record_id = $1 AND patient_id = $2`,
        [params.id, actor.patientId],
      );
    });
    return ok({ flagged: false }, req.id);
  });
};

export default patientRoutes;
