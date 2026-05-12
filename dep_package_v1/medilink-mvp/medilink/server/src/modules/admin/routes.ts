/**
 * Admin routes.
 *
 *   GET   /api/v1/admin/providers/pending          Verification queue
 *   PATCH /api/v1/admin/providers/:type/:id/verify Approve/reject; issues PKI key for doctor
 *   GET   /api/v1/admin/audit-logs                 Audit explorer (filters)
 *   GET   /api/v1/admin/cnic-queue                 Patient CNIC review queue
 *   PATCH /api/v1/admin/patients/:id/verify        Approve a patient's CNIC
 *   GET   /api/v1/admin/kpis/notifications         NFR-M04 24h failure-rate dashboard
 */
import type { FastifyPluginAsync } from 'fastify';
import { z } from 'zod';
import { withRls, writeAudit } from '../../db/rls.js';
import { AppError } from '../../utils/errors.js';
import { ok } from '../../middleware/errorHandler.js';
import { pkiProvider } from '../../utils/pki.js';

const verifyProviderSchema = z.object({
  approved: z.boolean(),
  reason: z.string().max(500).optional(),
});

const adminRoutes: FastifyPluginAsync = async (app) => {
  app.addHook('preHandler', app.requireAuth);
  app.addHook('preHandler', app.requireRole('admin'));

  // Pending providers (doctor/lab/pharmacy/imaging_centre)
  app.get('/providers/pending', async (req) => {
    return withRls(req.actor!, async (client) => {
      const { rows: doctors } = await client.query(
        `SELECT id, full_name, pmdc_number, specialization, pmdc_doc_key, created_at
         FROM doctors WHERE status = 'pending_verification' ORDER BY created_at ASC LIMIT 100`,
      );
      const { rows: pharmacies } = await client.query(
        `SELECT id, name, drap_number, address, created_at
         FROM pharmacies WHERE status = 'pending_verification' ORDER BY created_at ASC LIMIT 100`,
      );
      const { rows: labs } = await client.query(
        `SELECT id, name, drap_number, address, created_at
         FROM labs WHERE status = 'pending_verification' ORDER BY created_at ASC LIMIT 100`,
      );
      return ok({ doctors, pharmacies, labs }, req.id);
    });
  });

  // Approve / reject provider. For doctor approval we issue a Vault transit signing key.
  app.patch('/providers/:type/:id/verify', async (req) => {
    const params = z.object({
      type: z.enum(['doctor','pharmacy','lab','imaging_centre']),
      id: z.string().uuid(),
    }).parse(req.params);
    const body = verifyProviderSchema.parse(req.body);
    const actor = req.actor!;

    const result = await withRls(actor, async (client) => {
      if (params.type === 'doctor') {
        const { rows } = await client.query<{ id: string; pmdc_number: string; vault_key_name: string | null; status: string }>(
          `SELECT id, pmdc_number, vault_key_name, status FROM doctors WHERE id = $1 FOR UPDATE`,
          [params.id],
        );
        if (rows.length === 0) throw AppError.notFound('DOC_002_NOT_VERIFIED');
        const doc = rows[0]!;
        if (body.approved) {
          // Issue PKI key (Vault transit)
          let keyMaterial = null as null | { publicKeyPem: string; vaultKeyName: string };
          if (!doc.vault_key_name) {
            keyMaterial = await pkiProvider.issueDoctorKey(doc.id);
          }
          await client.query(
            `UPDATE doctors SET
               status='active',
               pmdc_verified_at = NOW(),
               public_key_pem = COALESCE($2, public_key_pem),
               vault_key_name = COALESCE($3, vault_key_name),
               cert_issued_at = COALESCE(cert_issued_at, NOW())
             WHERE id = $1`,
            [doc.id, keyMaterial?.publicKeyPem ?? null, keyMaterial?.vaultKeyName ?? null],
          );
          await client.query(
            `UPDATE auth_users SET status='active'
             WHERE id = (SELECT auth_user_id FROM doctors WHERE id = $1)`, [doc.id],
          );
        } else {
          await client.query(
            `UPDATE doctors SET status = 'rejected' WHERE id = $1`, [doc.id],
          );
        }
        return { changed: true };
      }
      // pharmacy / lab / imaging_centre
      const tableMap = { pharmacy: 'pharmacies', lab: 'labs', imaging_centre: 'imaging_centres' } as const;
      const table = tableMap[params.type];
      const newStatus = body.approved ? 'active' : 'rejected';
      const verifiedColMap = { pharmacy: 'drap_verified_at', lab: 'drap_verified_at', imaging_centre: 'drap_verified_at' } as const;
      const verifiedCol = verifiedColMap[params.type];
      const { rowCount } = await client.query(
        `UPDATE ${table}
         SET status = $2, ${verifiedCol} = CASE WHEN $2='active' THEN NOW() ELSE ${verifiedCol} END
         WHERE id = $1`,
        [params.id, newStatus],
      );
      if (rowCount === 0) throw AppError.notFound();
      await client.query(
        `UPDATE auth_users SET status = $2
         WHERE id = (SELECT auth_user_id FROM ${table} WHERE id = $1)`,
        [params.id, newStatus],
      );
      return { changed: true };
    });
    await writeAudit({
      actorId: actor.authUserId, actorRole: 'admin', action: 'PROVIDER_VERIFIED',
      resourceType: params.type, resourceId: params.id,
      ip: req.ip, requestId: req.id, metadata: { approved: body.approved, reason: body.reason },
    });
    return ok(result, req.id);
  });

  // Patient CNIC review queue
  app.get('/cnic-queue', async (req) => {
    return withRls(req.actor!, async (client) => {
      const { rows } = await client.query(
        `SELECT id, mr_number, full_name, dob, ocr_verified, selfie_required, status, created_at
         FROM patients WHERE status = 'pending_verification'
         ORDER BY created_at ASC LIMIT 100`,
      );
      return ok({ patients: rows }, req.id);
    });
  });

  app.patch('/patients/:id/verify', async (req) => {
    const params = z.object({ id: z.string().uuid() }).parse(req.params);
    const body = z.object({ approved: z.boolean(), reason: z.string().max(500).optional() }).parse(req.body);
    const actor = req.actor!;
    await withRls(actor, async (client) => {
      const { rowCount } = await client.query(
        `UPDATE patients
         SET status = $2, verified_at = CASE WHEN $2='active' THEN NOW() ELSE verified_at END,
             cnic_verified_at = CASE WHEN $2='active' THEN NOW() ELSE cnic_verified_at END
         WHERE id = $1`,
        [params.id, body.approved ? 'active' : 'suspended'],
      );
      if (rowCount === 0) throw AppError.notFound('PAT_003_NOT_FOUND');
    });
    await writeAudit({
      actorId: actor.authUserId, actorRole: 'admin', action: 'PATIENT_VERIFIED',
      resourceType: 'patient', resourceId: params.id, ip: req.ip, requestId: req.id,
      metadata: { approved: body.approved, reason: body.reason },
    });
    return ok({ status: body.approved ? 'active' : 'suspended' }, req.id);
  });

  // Audit explorer
  app.get('/audit-logs', async (req) => {
    const q = z.object({
      actor_role: z.string().optional(),
      action: z.string().optional(),
      patient_id: z.string().uuid().optional(),
      since: z.string().datetime().optional(),
      until: z.string().datetime().optional(),
      limit: z.coerce.number().int().positive().max(200).default(100),
    }).parse(req.query);
    return withRls(req.actor!, async (client) => {
      const where: string[] = [];
      const params: unknown[] = [];
      if (q.actor_role) { params.push(q.actor_role); where.push(`actor_role = $${params.length}`); }
      if (q.action) { params.push(q.action); where.push(`action = $${params.length}`); }
      if (q.patient_id) { params.push(q.patient_id); where.push(`patient_id = $${params.length}`); }
      if (q.since) { params.push(q.since); where.push(`created_at >= $${params.length}`); }
      if (q.until) { params.push(q.until); where.push(`created_at <= $${params.length}`); }
      params.push(q.limit);
      const { rows } = await client.query(
        `SELECT id, actor_id, actor_role, action, resource_type, resource_id,
                patient_id, ip, created_at, metadata
         FROM audit_logs
         ${where.length ? 'WHERE ' + where.join(' AND ') : ''}
         ORDER BY created_at DESC
         LIMIT $${params.length}`,
        params,
      );
      return ok({ entries: rows }, req.id);
    });
  });

  // NFR-M04 KPI: 24h failure rate
  app.get('/kpis/notifications', async (req) => {
    return withRls(req.actor!, async (client) => {
      const { rows } = await client.query<{
        payload_type: string; channel: string; total: string; failed: string; rate: number;
      }>(
        `SELECT payload_type, channel,
                COUNT(*)::text AS total,
                COUNT(*) FILTER (WHERE failure_reason IS NOT NULL)::text AS failed,
                ROUND(100.0 * COUNT(*) FILTER (WHERE failure_reason IS NOT NULL) / NULLIF(COUNT(*),0), 2) AS rate
         FROM notification_logs
         WHERE sent_at > NOW() - INTERVAL '24 hours'
         GROUP BY payload_type, channel
         ORDER BY rate DESC NULLS LAST`,
      );
      return ok({ kpis: rows }, req.id);
    });
  });
};

export default adminRoutes;
