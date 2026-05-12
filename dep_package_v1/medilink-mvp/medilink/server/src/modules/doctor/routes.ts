/**
 * Doctor routes.
 *
 *   GET    /api/v1/doctors/me               Doctor self-profile
 *   POST   /api/v1/doctors/me/totp          Begin TOTP enrollment (returns secret)
 *   POST   /api/v1/doctors/me/totp/verify   Confirm TOTP enrollment
 *   GET    /api/v1/doctors/search           Public doctor search (FR-47)
 */
import type { FastifyPluginAsync } from 'fastify';
import { z } from 'zod';
import { authenticator } from 'otplib';
import { pool } from '../../db/client.js';
import { withRls, withSystemRls, writeAudit } from '../../db/rls.js';
import { AppError } from '../../utils/errors.js';
import { ok } from '../../middleware/errorHandler.js';

const searchSchema = z.object({
  specialization: z.string().optional(),
  q: z.string().optional(),
  lat: z.coerce.number().optional(),
  lng: z.coerce.number().optional(),
  radius_km: z.coerce.number().min(0.1).max(50).default(10),
  limit: z.coerce.number().int().positive().max(50).default(20),
});

const doctorRoutes: FastifyPluginAsync = async (app) => {
  app.get('/me', { preHandler: [app.requireAuth, app.requireRole('doctor')] }, async (req) => {
    const actor = req.actor!;
    return withRls(actor, async (client) => {
      const { rows } = await client.query(
        `SELECT d.id, d.pmdc_number, d.full_name, d.specialization, d.qualifications,
                d.hospital_affiliation, d.consultation_fee, d.lat, d.lng,
                d.cert_issued_at, d.cert_revoked_at, d.status,
                au.totp_enabled
         FROM doctors d JOIN auth_users au ON au.id = d.auth_user_id
         WHERE d.id = $1`,
        [actor.providerId],
      );
      if (rows.length === 0) throw AppError.notFound('DOC_002_NOT_VERIFIED');
      return ok(rows[0], req.id);
    });
  });

  // TOTP enrollment — issue a fresh secret, store in pending state until verified.
  app.post('/me/totp', { preHandler: [app.requireAuth, app.requireRole('doctor')] }, async (req) => {
    const actor = req.actor!;
    const secret = authenticator.generateSecret();
    await withSystemRls(async (client) => {
      // Pending column reuse: we just put the unconfirmed secret here; flip totp_enabled on verify.
      await client.query(
        `UPDATE auth_users SET totp_secret_enc = $1, totp_enabled = FALSE WHERE id = $2`,
        [secret, actor.authUserId],
      );
    });
    const otpauth = authenticator.keyuri(actor.authUserId, 'MediLink', secret);
    return ok({ secret, otpauth_url: otpauth }, req.id);
  });

  app.post('/me/totp/verify', { preHandler: [app.requireAuth, app.requireRole('doctor')] }, async (req) => {
    const actor = req.actor!;
    const body = z.object({ code: z.string().length(6) }).parse(req.body);
    const { rows } = await pool.query<{ totp_secret_enc: string | null }>(
      `SELECT totp_secret_enc FROM auth_users WHERE id = $1`, [actor.authUserId],
    );
    const secret = rows[0]?.totp_secret_enc;
    if (!secret) throw AppError.badRequest('AUTH_006_TOTP_REQUIRED', 'Enroll TOTP first');
    if (!authenticator.check(body.code, secret)) {
      throw AppError.badRequest('AUTH_007_TOTP_INVALID');
    }
    await pool.query(`UPDATE auth_users SET totp_enabled = TRUE WHERE id = $1`, [actor.authUserId]);
    await writeAudit({
      actorId: actor.authUserId, actorRole: 'doctor', action: 'TOTP_ENROLLED',
      ip: req.ip, requestId: req.id,
    });
    return ok({ totp_enabled: true }, req.id);
  });

  // Public-ish doctor search (any authenticated user can search). FR-47.
  app.get('/search', { preHandler: app.requireAuth }, async (req) => {
    const q = searchSchema.parse(req.query);
    return withSystemRls(async (client) => {
      const conditions: string[] = [`d.status = 'active'`];
      const params: unknown[] = [];
      if (q.specialization) {
        params.push(q.specialization);
        conditions.push(`d.specialization ILIKE $${params.length}`);
      }
      if (q.q) {
        params.push(`%${q.q}%`);
        conditions.push(`(d.full_name ILIKE $${params.length} OR d.hospital_affiliation ILIKE $${params.length})`);
      }
      let order = 'd.full_name ASC';
      let distanceSelect = '';
      if (q.lat != null && q.lng != null) {
        params.push(q.lng, q.lat, q.radius_km * 1000);
        const lngIdx = params.length - 2;
        const latIdx = params.length - 1;
        const radIdx = params.length;
        distanceSelect = `,
          ST_Distance(d.location, ST_SetSRID(ST_MakePoint($${lngIdx},$${latIdx}),4326)::geography) AS distance_m`;
        conditions.push(
          `(d.location IS NULL OR ST_DWithin(d.location, ST_SetSRID(ST_MakePoint($${lngIdx},$${latIdx}),4326)::geography, $${radIdx}))`,
        );
        order = 'distance_m ASC NULLS LAST';
      }
      params.push(q.limit);
      const { rows } = await client.query(
        `SELECT d.id, d.full_name, d.specialization, d.qualifications,
                d.hospital_affiliation, d.consultation_fee, d.lat, d.lng
                ${distanceSelect}
         FROM doctors d
         WHERE ${conditions.join(' AND ')}
         ORDER BY ${order}
         LIMIT $${params.length}`,
        params,
      );
      return ok({ doctors: rows }, req.id);
    });
  });
};

export default doctorRoutes;
