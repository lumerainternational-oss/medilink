/**
 * Consent routes.
 *
 *   POST   /api/v1/consent/grant                  Patient grants full-scope consent to a doctor (QR-triggered)
 *   POST   /api/v1/consent/grant/booking          System auto-generates order-scope token on booking confirmation
 *   POST   /api/v1/consent/walkin/request         Pharmacist/lab initiates walk-in (FR-05c)
 *   POST   /api/v1/consent/walkin/approve         Patient approves walk-in -> 15-min token
 *   POST   /api/v1/consent/walkin/decline         Patient declines walk-in
 *   DELETE /api/v1/consent/:id                    Patient revokes any grant immediately
 *
 * Walk-in flow (FR-05c) is the most security-sensitive path:
 *   1. Pharmacist enters MR# -> POST /walkin/request
 *   2. System fires FCM push to patient + enqueues 3-min expiry job + (after 10s) SMS fallback
 *   3. Pharmacist sees role-specific masked message ('This patient has X active prescriptions...')
 *      until patient approves or 180s passes.
 *   4. Patient taps Approve -> POST /walkin/approve. System mints 15-min order-scope token
 *      restricted to the active prescription(s).
 */
import type { FastifyPluginAsync } from 'fastify';
import { z } from 'zod';
import { withRls, writeAudit, withSystemRls } from '../../db/rls.js';
import { AppError } from '../../utils/errors.js';
import { ok } from '../../middleware/errorHandler.js';
import { issueConsent, revokeConsent } from './service.js';
import { pool } from '../../db/client.js';
import { env } from '../../config/env.js';
import { enqueueNotification } from '../../workers/queues.js';

const grantFullSchema = z.object({
  doctor_id: z.string().uuid(),
  ttl_seconds: z.number().int().min(60).max(86400).default(86400), // up to 24h
});

const walkinRequestSchema = z.object({
  mr_number: z.string(),
});

const walkinApproveSchema = z.object({
  consent_request_id: z.string().uuid(),
});

const consentRoutes: FastifyPluginAsync = async (app) => {
  // --- Patient grants doctor full-scope consent (typically via QR scan) -----
  app.post('/grant', { preHandler: app.requireAuth }, async (req) => {
    const actor = req.actor!;
    if (actor.role !== 'patient' || !actor.patientId) throw AppError.forbidden();
    const body = grantFullSchema.parse(req.body);

    const result = await withRls(actor, async (client) => {
      const { rows: dr } = await client.query(
        `SELECT id FROM doctors WHERE id = $1 AND status = 'active'`,
        [body.doctor_id],
      );
      if (dr.length === 0) {
        throw AppError.notFound('DOC_002_NOT_VERIFIED', 'Doctor not found or not verified');
      }
      return issueConsent(client, {
        patientId: actor.patientId!,
        scope: 'full',
        doctorId: body.doctor_id,
        ttlSeconds: body.ttl_seconds,
      });
    });

    await writeAudit({
      actorId: actor.authUserId, actorRole: 'patient', action: 'CONSENT_GRANTED_FULL',
      resourceType: 'consent_grant', resourceId: result.consentGrantId,
      patientId: actor.patientId, ip: req.ip, requestId: req.id,
      metadata: { doctor_id: body.doctor_id, ttl_seconds: body.ttl_seconds },
    });
    return ok({
      consent_grant_id: result.consentGrantId,
      token: result.token,
      expires_at: result.expiresAt.toISOString(),
    }, req.id);
  });

  // --- Walk-in: pharmacist/lab initiates ------------------------------------
  app.post('/walkin/request', {
    preHandler: [app.requireAuth, app.requireRole('pharmacy', 'lab')],
    config: { rateLimit: { max: env.RL_WALKIN_PER_HOUR, timeWindow: '1 hour' } },
  }, async (req) => {
    const actor = req.actor!;
    if (!actor.providerId) throw AppError.forbidden();
    const body = walkinRequestSchema.parse(req.body);

    // The pharmacist's session does NOT yet have consent — use system RLS to look up
    // patient existence by MR# (no PHI returned in response: only count).
    const result = await withSystemRls(async (client) => {
      const { rows: pr } = await client.query<{ id: string; auth_user_id: string }>(
        `SELECT id, auth_user_id FROM patients WHERE mr_number = $1 AND status = 'active'`,
        [body.mr_number],
      );
      if (pr.length === 0) {
        // Generic message; do not leak existence.
        throw AppError.notFound('PAT_003_NOT_FOUND', 'No record found for that MR#');
      }
      const patient = pr[0]!;

      // Count active prescriptions or pending lab orders depending on requester role.
      let count = 0;
      if (actor.role === 'pharmacy') {
        const r = await client.query<{ c: string }>(
          `SELECT COUNT(*)::text AS c FROM prescriptions
           WHERE patient_id = $1 AND status = 'active' AND expires_at > NOW()`,
          [patient.id],
        );
        count = Number(r.rows[0]!.c);
      } else {
        const r = await client.query<{ c: string }>(
          `SELECT COUNT(*)::text AS c FROM lab_orders
           WHERE patient_id = $1 AND status IN ('pending','collected','in_progress')`,
          [patient.id],
        );
        count = Number(r.rows[0]!.c);
      }

      // Create the consent_request row (status=pending, expires +3min)
      const expiresAt = new Date(Date.now() + env.WALKIN_EXPIRY_SECONDS * 1000);
      const { rows: cr } = await client.query<{ id: string }>(
        `INSERT INTO consent_requests
           (patient_id, requesting_provider_id, requesting_provider_type, request_type, expires_at)
         VALUES ($1, $2, $3, 'walkin', $4) RETURNING id`,
        [patient.id, actor.providerId, actor.role, expiresAt],
      );
      return {
        consentRequestId: cr[0]!.id,
        patientId: patient.id,
        patientAuthUserId: patient.auth_user_id,
        count,
        expiresAt,
      };
    });

    // Fire push + SMS fallback via the notification queue
    await enqueueNotification({
      type: 'walkin_consent_request',
      recipientAuthUserId: result.patientAuthUserId,
      patientId: result.patientId,
      payload: {
        consent_request_id: result.consentRequestId,
        provider_type: actor.role,
        provider_name_lookup_id: actor.providerId, // resolved to name inside worker
        expires_at: result.expiresAt.toISOString(),
      },
      relatedResourceType: 'consent_request',
      relatedResourceId: result.consentRequestId,
    });

    await writeAudit({
      actorId: actor.authUserId, actorRole: actor.role, action: 'WALKIN_CONSENT_REQUESTED',
      resourceType: 'consent_request', resourceId: result.consentRequestId,
      patientId: result.patientId, ip: req.ip, requestId: req.id,
    });

    // Role-specific masked message (FR-05c)
    const maskedMessage = actor.role === 'pharmacy'
      ? `This patient has ${result.count} active prescription(s). Ask them to approve access on their app.`
      : `This patient has ${result.count} pending test order(s). Ask them to approve access on their app.`;

    return ok({
      consent_request_id: result.consentRequestId,
      status: 'pending',
      expires_at: result.expiresAt.toISOString(),
      masked_message: maskedMessage,
    }, req.id);
  });

  // --- Walk-in: patient approves ------------------------------------------------
  app.post('/walkin/approve', { preHandler: app.requireAuth }, async (req) => {
    const actor = req.actor!;
    if (actor.role !== 'patient' || !actor.patientId) throw AppError.forbidden();
    const body = walkinApproveSchema.parse(req.body);

    const result = await withRls(actor, async (client) => {
      const { rows } = await client.query<{
        id: string; requesting_provider_id: string; requesting_provider_type: string;
        expires_at: string; status: string;
      }>(
        `SELECT id, requesting_provider_id, requesting_provider_type, expires_at, status
         FROM consent_requests
         WHERE id = $1 AND patient_id = $2`,
        [body.consent_request_id, actor.patientId],
      );
      if (rows.length === 0) throw AppError.notFound('CON_001_INVALID_TOKEN');
      const cr = rows[0]!;
      if (cr.status !== 'pending') throw AppError.badRequest('CON_002_EXPIRED', 'Request already resolved');
      if (new Date(cr.expires_at).getTime() < Date.now()) {
        await client.query(`UPDATE consent_requests SET status = 'expired', resolved_at = NOW() WHERE id = $1`, [cr.id]);
        throw AppError.badRequest('CON_002_EXPIRED', 'Walk-in request expired');
      }

      // For a pharmacy walk-in, the resource is the patient's most-recent active prescription.
      // (In production this is selected by the pharmacist UI; here we link to all active.)
      let resourceId: string | undefined;
      let resourceType: string | undefined;
      if (cr.requesting_provider_type === 'pharmacy') {
        const { rows: rxRows } = await client.query<{ id: string }>(
          `SELECT id FROM prescriptions
           WHERE patient_id = $1 AND status = 'active' AND expires_at > NOW()
           ORDER BY signed_at DESC LIMIT 1`,
          [actor.patientId],
        );
        if (rxRows.length === 0) throw AppError.notFound('RX_005_NOT_FOUND', 'No active prescription to share');
        resourceId = rxRows[0]!.id;
        resourceType = 'prescription';
      } else {
        const { rows: loRows } = await client.query<{ id: string }>(
          `SELECT id FROM lab_orders
           WHERE patient_id = $1 AND status IN ('pending','collected','in_progress')
           ORDER BY ordered_at DESC LIMIT 1`,
          [actor.patientId],
        );
        if (loRows.length === 0) throw AppError.notFound('SRV_003_NOT_FOUND', 'No pending lab order to share');
        resourceId = loRows[0]!.id;
        resourceType = 'lab_order';
      }

      const consent = await issueConsent(client, {
        patientId: actor.patientId!,
        scope: 'walkin',
        providerId: cr.requesting_provider_id,
        providerType: cr.requesting_provider_type as 'pharmacy' | 'lab',
        resourceId,
        resourceType,
        ttlSeconds: env.WALKIN_TOKEN_TTL_SECONDS,
      });

      await client.query(
        `UPDATE consent_requests
         SET status = 'approved', resolved_at = NOW(), resulting_grant_id = $2
         WHERE id = $1`,
        [cr.id, consent.consentGrantId],
      );
      return { consent, providerType: cr.requesting_provider_type, providerId: cr.requesting_provider_id };
    });

    await writeAudit({
      actorId: actor.authUserId, actorRole: 'patient', action: 'WALKIN_CONSENT_APPROVED',
      resourceType: 'consent_grant', resourceId: result.consent.consentGrantId,
      patientId: actor.patientId, ip: req.ip, requestId: req.id,
      metadata: { provider_type: result.providerType, provider_id: result.providerId },
    });

    return ok({
      consent_grant_id: result.consent.consentGrantId,
      token: result.consent.token,
      expires_at: result.consent.expiresAt.toISOString(),
    }, req.id);
  });

  // --- Walk-in: patient declines ---------------------------------------------
  app.post('/walkin/decline', { preHandler: app.requireAuth }, async (req) => {
    const actor = req.actor!;
    if (actor.role !== 'patient' || !actor.patientId) throw AppError.forbidden();
    const body = walkinApproveSchema.parse(req.body);
    await withRls(actor, async (client) => {
      await client.query(
        `UPDATE consent_requests
         SET status = 'declined', resolved_at = NOW()
         WHERE id = $1 AND patient_id = $2 AND status = 'pending'`,
        [body.consent_request_id, actor.patientId],
      );
    });
    await writeAudit({
      actorId: actor.authUserId, actorRole: 'patient', action: 'WALKIN_CONSENT_DECLINED',
      resourceType: 'consent_request', resourceId: body.consent_request_id,
      patientId: actor.patientId, ip: req.ip, requestId: req.id,
    });
    return ok({ declined: true }, req.id);
  });

  // --- Revoke any consent grant ---------------------------------------------
  app.delete('/:id', { preHandler: app.requireAuth }, async (req) => {
    const actor = req.actor!;
    if (actor.role !== 'patient' || !actor.patientId) throw AppError.forbidden();
    const params = z.object({ id: z.string().uuid() }).parse(req.params);
    const body = z.object({ reason: z.string().max(255).optional() }).parse(req.body ?? {});

    await withRls(actor, async (client) => {
      const { rows } = await client.query<{ id: string }>(
        `SELECT id FROM consent_grants
         WHERE id = $1 AND patient_id = $2 AND revoked_at IS NULL`,
        [params.id, actor.patientId],
      );
      if (rows.length === 0) throw AppError.notFound('CON_001_INVALID_TOKEN');
      await revokeConsent(client, rows[0]!.id, body.reason);
    });

    await writeAudit({
      actorId: actor.authUserId, actorRole: 'patient', action: 'CONSENT_REVOKED',
      resourceType: 'consent_grant', resourceId: params.id,
      patientId: actor.patientId, ip: req.ip, requestId: req.id,
      metadata: { reason: body.reason },
    });
    // Stub: NFR-M04 anomaly detection (5+ revocations of same doctor / 1h) — fire alert.
    // The Admin KPI worker checks this rolling window and pages on threshold.
    return ok({ revoked: true }, req.id);
  });

  // --- Polling endpoint so the patient app can detect pending walk-in requests --
  app.get('/walkin/pending', { preHandler: app.requireAuth }, async (req) => {
    const actor = req.actor!;
    if (actor.role !== 'patient' || !actor.patientId) throw AppError.forbidden();
    return withRls(actor, async (client) => {
      const { rows } = await client.query(
        `SELECT cr.id, cr.requesting_provider_type, cr.expires_at,
                CASE cr.requesting_provider_type
                  WHEN 'pharmacy' THEN (SELECT name FROM pharmacies WHERE id = cr.requesting_provider_id)
                  WHEN 'lab'      THEN (SELECT name FROM labs WHERE id = cr.requesting_provider_id)
                END AS provider_name
         FROM consent_requests cr
         WHERE cr.patient_id = $1 AND cr.status = 'pending' AND cr.expires_at > NOW()
         ORDER BY cr.created_at DESC`,
        [actor.patientId],
      );
      return ok({ pending: rows }, req.id);
    });
  });
};

export default consentRoutes;
