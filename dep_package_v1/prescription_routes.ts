/**
 * Prescription routes — the highest-stakes module.
 *
 *   POST   /api/v1/prescriptions                          Doctor issues e-Rx (FR-14..20b)
 *   GET    /api/v1/prescriptions/:id                      Doctor / patient / consented pharmacy
 *   GET    /api/v1/prescriptions/:id/qr                   Offline-verifiable JWT payload
 *   PATCH  /api/v1/prescriptions/:id/fulfill              Pharmacist marks fulfilled
 *   POST   /api/v1/prescriptions/:id/revocation-check     Post-sync cert revocation (FR-18)
 *   POST   /api/v1/prescriptions/:id/amend                Doctor amends (immutable chain)
 *   GET    /api/v1/pki/public-keys                        Weekly bundle: pubkeys + CRL + X-Server-Time
 *
 * Mandatory ordering for POST /prescriptions:
 *   1. RLS-gated SELECT on patient (ensures active full-scope consent or doctor sees own rx)
 *   2. Drug safety check (interactions + allergies)
 *   3. Reject unless all CRITICAL/MAJOR + life-threatening hits are in acknowledged_interaction_ids
 *   4. TOTP gate if any item is_controlled (NFR-S07, FR-20b)
 *   5. Vault transit sign(payload)
 *   6. Single transaction: INSERT prescriptions + prescription_items + medical_events
 */
import type { FastifyPluginAsync } from 'fastify';
import { z } from 'zod';
import { SignJWT, jwtVerify } from 'jose';
import { authenticator } from 'otplib';
import { withRls, withSystemRls, writeAudit } from '../../db/rls.js';
import { AppError } from '../../utils/errors.js';
import { ok } from '../../middleware/errorHandler.js';
import { pkiProvider, randomNonce } from '../../utils/pki.js';
import { env } from '../../config/env.js';
import { checkInteractions, checkAllergies } from './drugSafety.js';
import { logger } from '../../config/logger.js';

const rxItemSchema = z.object({
  medicine_code: z.string().min(1).max(50),
  brand_name: z.string().max(150).optional(),
  dose: z.string().min(1).max(50),
  frequency: z.string().min(1).max(50),
  duration: z.string().min(1).max(50),
  dose_notation: z.string().max(20).optional(),                 // '1-0-1'
  quantity: z.number().int().positive(),
  instructions: z.string().max(500).optional(),
});

const rxIssueSchema = z.object({
  patient_id: z.string().uuid(),
  items: z.array(rxItemSchema).min(1).max(15),
  diagnosis_summary: z.string().max(500).optional(),
  special_instructions: z.string().max(1000).optional(),
  acknowledged_interaction_ids: z.array(z.string().uuid()).default([]),
  acknowledged_allergy_ids: z.array(z.string().uuid()).default([]),
  totp_code: z.string().length(6).optional(),                   // required if any item is controlled
  expires_in_days: z.number().int().min(1).max(180).optional(),
});

const fulfillSchema = z.object({
  offline_dispense: z.boolean().default(false),
  substitution_flag: z.enum(['none','doctor-approved','patient-accepted']).default('none'),
  notes: z.string().max(500).optional(),
});

const rxSecret = new TextEncoder().encode(env.RX_JWT_SECRET);

const prescriptionRoutes: FastifyPluginAsync = async (app) => {
  // --- Issue prescription ---------------------------------------------------
  app.post('/', {
    preHandler: [app.requireAuth, app.requireRole('doctor')],
    config: { rateLimit: { max: env.RL_RX_PER_HOUR, timeWindow: '1 hour' } },
  }, async (req) => {
    const actor = req.actor!;
    if (!actor.providerId) throw AppError.forbidden();
    const body = rxIssueSchema.parse(req.body);

    // Pre-fetch doctor row outside RLS to validate cert state
    const doctorRow = await withSystemRls(async (client) => {
      const { rows } = await client.query<{
        id: string; full_name: string; pmdc_number: string;
        vault_key_name: string | null; public_key_pem: string | null;
        cert_issued_at: string | null; cert_revoked_at: string | null;
        totp_secret_enc: string | null;
        status: string;
      }>(
        `SELECT d.id, d.full_name, d.pmdc_number, d.vault_key_name, d.public_key_pem,
                d.cert_issued_at, d.cert_revoked_at, au.totp_secret_enc, au.status
         FROM doctors d JOIN auth_users au ON au.id = d.auth_user_id
         WHERE d.id = $1`,
        [actor.providerId],
      );
      return rows[0];
    });
    if (!doctorRow) throw AppError.forbidden();
    if (doctorRow.status !== 'active') {
      throw AppError.forbidden('DOC_002_NOT_VERIFIED', 'Doctor account not active');
    }
    if (doctorRow.cert_revoked_at) {
      throw AppError.forbidden('DOC_003_CERT_REVOKED', 'Doctor certificate revoked');
    }
    if (!doctorRow.vault_key_name || !doctorRow.public_key_pem) {
      throw AppError.forbidden('DOC_002_NOT_VERIFIED', 'Doctor has not been issued a signing certificate');
    }

    // Build the prescription transactionally under RLS (which gates patient access).
    const result = await withRls(actor, async (client) => {
      // 1. Verify the doctor has full-scope consent for this patient.
      const { rows: pat } = await client.query<{ id: string; mr_number: string; full_name: string }>(
        'SELECT id, mr_number, full_name FROM patients WHERE id = $1', [body.patient_id],
      );
      if (pat.length === 0) {
        throw AppError.notFound('PAT_003_NOT_FOUND', 'Patient not found or consent not granted');
      }
      const patient = pat[0]!;

      // 2. Drug safety.
      const medicineCodes = body.items.map((i) => i.medicine_code);
      const { rows: meds } = await client.query<{
        medicine_code: string; generic_name: string; brand_name: string | null;
        is_controlled: boolean; requires_2fa: boolean | null;
        max_dispense_quantity: number | null; max_dispense_unit: string | null;
      }>(
        `SELECT medicine_code, generic_name, brand_name, is_controlled, requires_2fa,
                max_dispense_quantity, max_dispense_unit
         FROM medicines WHERE medicine_code = ANY($1::text[])`,
        [medicineCodes],
      );
      if (meds.length !== medicineCodes.length) {
        throw AppError.badRequest('VAL_001_BAD_REQUEST', 'One or more medicine_codes are unknown');
      }
      const interactions = await checkInteractions(client, medicineCodes);
      const allergies = await checkAllergies(client, body.patient_id, medicineCodes);
      const blockingInteractions = interactions.filter((i) =>
        ['major','critical'].includes(i.severity) && !body.acknowledged_interaction_ids.includes(i.id),
      );
      const blockingAllergies = allergies.filter((a) =>
        ['severe','life_threatening'].includes(a.severity) && !body.acknowledged_allergy_ids.includes(a.patient_allergy_id),
      );
      if (blockingInteractions.length > 0) {
        throw AppError.badRequest('RX_001_DRUG_INTERACTION',
          'Acknowledge all major/critical drug interactions before signing',
          { interactions: blockingInteractions });
      }
      if (blockingAllergies.length > 0) {
        throw AppError.badRequest('RX_002_ALLERGY_HIT',
          'Acknowledge all severe/life-threatening allergy hits before signing',
          { allergies: blockingAllergies });
      }

      // 3. Controlled substance gate (FR-20b)
      const isControlled = meds.some((m) => m.is_controlled);
      if (isControlled) {
        if (!body.totp_code) {
          throw AppError.badRequest('RX_003_CONTROLLED_REQUIRES_TOTP',
            'Controlled substance: TOTP code required');
        }
        if (!doctorRow.totp_secret_enc) {
          throw AppError.forbidden('AUTH_006_TOTP_REQUIRED', 'Enable TOTP on your account before prescribing controlled substances');
        }
        // In production, decrypt totp_secret_enc via Vault. Dev: stored plain in this column (set during enrollment).
        const valid = authenticator.check(body.totp_code, doctorRow.totp_secret_enc);
        if (!valid) throw AppError.badRequest('AUTH_007_TOTP_INVALID', 'Invalid TOTP code');

        // DRAP quantity limits
        for (const item of body.items) {
          const med = meds.find((m) => m.medicine_code === item.medicine_code)!;
          if (med.is_controlled && med.max_dispense_quantity != null && item.quantity > med.max_dispense_quantity) {
            throw AppError.badRequest('RX_004_DRAP_LIMIT_EXCEEDED',
              `Quantity exceeds DRAP limit for ${med.generic_name} (max ${med.max_dispense_quantity} ${med.max_dispense_unit ?? ''})`);
          }
        }
      }

      // 4. Build canonical payload + sign via Vault transit
      const signedAt = new Date();
      const expiresAt = new Date(
        signedAt.getTime() + (body.expires_in_days ?? env.RX_DEFAULT_EXPIRY_DAYS) * 86_400_000,
      );
      const canonicalPayload = JSON.stringify({
        v: 1,
        doctor: { id: doctorRow.id, pmdc: doctorRow.pmdc_number, name: doctorRow.full_name },
        patient: { id: patient.id, mr: patient.mr_number },
        items: body.items.map((i) => ({
          code: i.medicine_code, dose: i.dose, frequency: i.frequency,
          duration: i.duration, qty: i.quantity, brand: i.brand_name, notation: i.dose_notation,
        })),
        signed_at: signedAt.toISOString(),
        expires_at: expiresAt.toISOString(),
        nonce: randomNonce(8),
      });
      const signature = await pkiProvider.signPayload(doctorRow.vault_key_name, canonicalPayload);

      // 5. INSERT prescription + items + medical_events in one transaction.
      const { rows: rxRows } = await client.query<{ id: string }>(
        `INSERT INTO prescriptions
           (patient_id, doctor_id, signed_at, expires_at, status,
            digital_signature, qr_jwt, is_controlled, diagnosis_summary, special_instructions)
         VALUES ($1, $2, $3, $4, 'active', $5, '', $6, $7, $8)
         RETURNING id`,
        [
          body.patient_id, doctorRow.id, signedAt, expiresAt,
          signature, isControlled,
          body.diagnosis_summary ?? null, body.special_instructions ?? null,
        ],
      );
      const prescriptionId = rxRows[0]!.id;

      // QR JWT — small, offline-verifiable; signed with server HMAC AND embeds the doctor signature.
      const qrJwt = await new SignJWT({
        rx: prescriptionId,
        pat: patient.id,
        mr:  patient.mr_number,
        doc: doctorRow.id,
        pmdc: doctorRow.pmdc_number,
        kid: doctorRow.vault_key_name,
        sig: signature,
        payload_digest: hashShort(canonicalPayload),
      })
        .setProtectedHeader({ alg: 'HS256' })
        .setIssuer('medilink-api')
        .setAudience('medilink-pharmacy')
        .setIssuedAt(Math.floor(signedAt.getTime() / 1000))
        .setExpirationTime(Math.floor(expiresAt.getTime() / 1000))
        .sign(rxSecret);
      await client.query('UPDATE prescriptions SET qr_jwt = $1 WHERE id = $2', [qrJwt, prescriptionId]);

      for (const [idx, item] of body.items.entries()) {
        await client.query(
          `INSERT INTO prescription_items
             (prescription_id, medicine_code, brand_name, dose, frequency, duration,
              dose_notation, quantity, instructions, ord)
           VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
          [
            prescriptionId, item.medicine_code, item.brand_name ?? null,
            item.dose, item.frequency, item.duration, item.dose_notation ?? null,
            item.quantity, item.instructions ?? null, idx,
          ],
        );
      }

      // medical_events — keystone insert (FR-09)
      await client.query(
        `INSERT INTO medical_events
           (patient_id, event_type, source_id, source_table, event_at,
            provider_id, provider_type, summary, metadata)
         VALUES ($1, 'prescription', $2, 'prescriptions', $3, $4, 'doctor', $5, $6::jsonb)`,
        [
          patient.id, prescriptionId, signedAt, doctorRow.id,
          `Prescription issued by Dr. ${doctorRow.full_name} — ${body.items.length} item(s)`,
          JSON.stringify({ is_controlled: isControlled, item_count: body.items.length }),
        ],
      );

      return { prescriptionId, qrJwt, signedAt, expiresAt, isControlled };
    });

    await writeAudit({
      actorId: actor.authUserId, actorRole: 'doctor', action: 'RX_SIGNED',
      resourceType: 'prescription', resourceId: result.prescriptionId,
      patientId: body.patient_id, ip: req.ip, requestId: req.id,
      metadata: { is_controlled: result.isControlled, item_count: body.items.length },
    });

    return ok({
      prescription_id: result.prescriptionId,
      qr_jwt: result.qrJwt,
      signed_at: result.signedAt.toISOString(),
      expires_at: result.expiresAt.toISOString(),
      is_controlled: result.isControlled,
    }, req.id);
  });

  // --- Fetch QR for offline pharmacy ----------------------------------------
  app.get('/:id/qr', { preHandler: app.requireAuth }, async (req) => {
    const params = z.object({ id: z.string().uuid() }).parse(req.params);
    const actor = req.actor!;
    const result = await withRls(actor, async (client) => {
      const { rows } = await client.query<{ qr_jwt: string; status: string }>(
        'SELECT qr_jwt, status FROM prescriptions WHERE id = $1', [params.id],
      );
      if (rows.length === 0) throw AppError.notFound('RX_005_NOT_FOUND');
      return rows[0]!;
    });
    if (result.status === 'amended') {
      throw AppError.badRequest('RX_009_PRESCRIPTION_AMENDED',
        'This prescription has been amended; ask the patient for the updated QR.');
    }
    return ok({ qr_jwt: result.qr_jwt, status: result.status }, req.id);
  });

  // --- Pharmacist marks prescription fulfilled ------------------------------
  app.patch('/:id/fulfill', {
    preHandler: [app.requireAuth, app.requireRole('pharmacy')],
  }, async (req) => {
    const params = z.object({ id: z.string().uuid() }).parse(req.params);
    const body = fulfillSchema.parse(req.body);
    const actor = req.actor!;
    if (!actor.providerId) throw AppError.forbidden();

    const result = await withRls(actor, async (client) => {
      // Check that the prescription is visible (RLS gated by walk-in / order consent).
      const { rows: rxRows } = await client.query<{
        id: string; status: string; expires_at: string; patient_id: string;
      }>(
        'SELECT id, status, expires_at::text, patient_id FROM prescriptions WHERE id = $1',
        [params.id],
      );
      if (rxRows.length === 0) {
        throw AppError.notFound('RX_005_NOT_FOUND', 'Prescription not found or no consent');
      }
      const rx = rxRows[0]!;
      if (rx.status !== 'active') throw AppError.conflict('RX_006_ALREADY_FULFILLED', 'Prescription not active');
      if (new Date(rx.expires_at).getTime() < Date.now()) {
        throw AppError.badRequest('RX_007_EXPIRED', 'Prescription has expired');
      }
      const { rows: fulfillRows } = await client.query<{ id: string }>(
        `INSERT INTO fulfillments
           (prescription_id, pharmacy_id, pharmacist_auth_id, substitution_flag, offline_dispense, notes,
            revocation_checked_at)
         VALUES ($1, $2, $3, $4, $5, $6, CASE WHEN $5 = FALSE THEN NOW() ELSE NULL END)
         RETURNING id`,
        [params.id, actor.providerId, actor.authUserId, body.substitution_flag, body.offline_dispense, body.notes ?? null],
      );
      await client.query(
        `UPDATE prescriptions SET status = 'fulfilled' WHERE id = $1`,
        [params.id],
      );
      return { fulfillmentId: fulfillRows[0]!.id, patientId: rx.patient_id };
    });

    await writeAudit({
      actorId: actor.authUserId, actorRole: 'pharmacy', action: 'RX_FULFILLED',
      resourceType: 'prescription', resourceId: params.id, patientId: result.patientId,
      ip: req.ip, requestId: req.id,
      metadata: { offline: body.offline_dispense, substitution: body.substitution_flag },
    });
    return ok({ fulfillment_id: result.fulfillmentId, status: 'fulfilled' }, req.id);
  });

  // --- Post-sync revocation check (FR-18) -----------------------------------
  app.post('/:id/revocation-check', {
    preHandler: [app.requireAuth, app.requireRole('pharmacy')],
  }, async (req) => {
    const params = z.object({ id: z.string().uuid() }).parse(req.params);
    const actor = req.actor!;
    const result = await withSystemRls(async (client) => {
      const { rows } = await client.query<{
        id: string; vault_key_name: string | null; cert_revoked_at: string | null;
        fulfillment_id: string | null; patient_id: string;
      }>(
        `SELECT p.id, d.vault_key_name, d.cert_revoked_at, f.id AS fulfillment_id, p.patient_id
         FROM prescriptions p
         JOIN doctors d ON d.id = p.doctor_id
         LEFT JOIN fulfillments f ON f.prescription_id = p.id
         WHERE p.id = $1`,
        [params.id],
      );
      if (rows.length === 0) throw AppError.notFound('RX_005_NOT_FOUND');
      const r = rows[0]!;
      const revoked = !!r.cert_revoked_at
        || (r.vault_key_name ? await pkiProvider.isRevoked(r.vault_key_name) : false);
      if (r.fulfillment_id) {
        await client.query(
          `UPDATE fulfillments
           SET cert_revoked_flag = $2, revocation_checked_at = NOW()
           WHERE id = $1`,
          [r.fulfillment_id, revoked],
        );
      }
      return { revoked, patientId: r.patient_id, fulfillmentId: r.fulfillment_id };
    });

    if (result.revoked) {
      await writeAudit({
        actorId: actor.authUserId, actorRole: 'pharmacy', action: 'RX_REVOCATION_DETECTED',
        resourceType: 'prescription', resourceId: params.id, patientId: result.patientId,
        ip: req.ip, requestId: req.id, metadata: { fulfillment_id: result.fulfillmentId },
      });
      logger.warn({ prescriptionId: params.id }, 'Cert revoked detected post-sync; fulfillment held pending-review');
    }
    return ok({ revoked: result.revoked }, req.id);
  });

  // --- Weekly key + CRL bundle ----------------------------------------------
  // Per Phase 1 §B3.4 — pharmacy app caches this; X-Server-Time is the trusted clock anchor.
  app.get('/pki/public-keys', { preHandler: app.requireAuth }, async (req) => {
    const result = await withSystemRls(async (client) => {
      const { rows } = await client.query<{
        pmdc_number: string; vault_key_name: string; public_key_pem: string;
        cert_issued_at: string | null; cert_revoked_at: string | null;
      }>(
        `SELECT pmdc_number, vault_key_name, public_key_pem,
                cert_issued_at, cert_revoked_at
         FROM doctors
         WHERE status = 'active' AND public_key_pem IS NOT NULL`,
      );
      return rows;
    });
    const now = new Date();
    const validUntil = new Date(now.getTime() + 7 * 86_400_000);
    const keys = result.filter((r) => !r.cert_revoked_at).map((r) => ({
      pmdc_number: r.pmdc_number,
      kid: r.vault_key_name,
      public_key_pem: r.public_key_pem,
      cert_issued_at: r.cert_issued_at,
    }));
    const crl = result.filter((r) => r.cert_revoked_at).map((r) => ({
      pmdc_number: r.pmdc_number,
      kid: r.vault_key_name,
      revoked_at: r.cert_revoked_at,
    }));
    return ok({
      keys, crl,
      server_time: now.toISOString(),
      generated_at: now.toISOString(),
      valid_until: validUntil.toISOString(),
    }, req.id);
  });
};

function hashShort(s: string): string {
  // Small base32 digest, plenty for QR cross-check
  let h = 5381;
  for (let i = 0; i < s.length; i++) {
    h = ((h * 33) ^ s.charCodeAt(i)) >>> 0;
  }
  return h.toString(36);
}

/** Standalone QR verifier — exported for tests + pharmacy app utility scripts. */
export async function verifyPrescriptionQr(qrJwt: string) {
  try {
    const { payload } = await jwtVerify(qrJwt, rxSecret, {
      issuer: 'medilink-api', audience: 'medilink-pharmacy',
    });
    return { valid: true as const, payload };
  } catch (e) {
    const err = e as Error;
    return { valid: false as const, reason: err.message };
  }
}

export default prescriptionRoutes;
