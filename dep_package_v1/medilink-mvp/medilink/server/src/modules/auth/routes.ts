/**
 * Auth routes.
 *
 *   POST /api/v1/auth/otp/send                  Issue OTP for phone
 *   POST /api/v1/auth/otp/verify                Verify OTP -> access + refresh
 *   POST /api/v1/auth/refresh                   Mint new access token
 *   POST /api/v1/auth/register/patient          Patient registration (FR-01, FR-06b)
 *   POST /api/v1/auth/register/doctor           Doctor registration (admin verifies async)
 *   POST /api/v1/auth/register/pharmacy         Pharmacy registration
 *
 * Patient registration creates auth_users + patients atomically. CNIC is
 * hashed with SHA-256 and stored in `cnic_hash` (uniquely indexed). If a
 * Tesseract OCR sidecar is wired (OCR_ENABLED=true), the entered CNIC is
 * cross-checked against the OCR-extracted number from the uploaded image
 * (FR-06b). Until admin verification (48h SLA), `patients.status =
 * pending_verification` — the patient can browse but cannot grant full-scope
 * consent.
 */
import type { FastifyPluginAsync } from 'fastify';
import { z } from 'zod';
import argon2 from 'argon2';
import { jwtVerify } from 'jose';
import { pool } from '../../db/client.js';
import { withSystemRls, writeAudit } from '../../db/rls.js';
import { AppError } from '../../utils/errors.js';
import { otpService } from '../../utils/otp.js';
import { generateMrNumber, hashCnic, isValidCnicFormat } from '../../utils/mr.js';
import { env } from '../../config/env.js';
import { ok } from '../../middleware/errorHandler.js';
import { issueAccessToken, issueRefreshToken } from './tokens.js';
import { logger } from '../../config/logger.js';

const phoneSchema = z.string().regex(/^\+\d{10,15}$/, 'Phone must be E.164 (e.g. +9230012345678)');

const otpSendSchema = z.object({ phone: phoneSchema });
const otpVerifySchema = z.object({
  phone: phoneSchema,
  code: z.string().length(6),
  device_id: z.string().min(8).max(128).optional(),
});

const patientRegisterSchema = z.object({
  phone: phoneSchema,
  full_name: z.string().min(2).max(150),
  dob: z.string().regex(/^\d{4}-\d{2}-\d{2}$/),
  sex: z.enum(['male', 'female', 'other', 'unspecified']),
  cnic: z.string().regex(/^\d{5}-?\d{7}-?\d$/),
  cnic_image_key: z.string().optional(),  // S3 key returned by upload endpoint
  cnic_ocr_extracted_number: z.string().optional(),
  address: z.string().max(500).optional(),
  lat: z.number().optional(),
  lng: z.number().optional(),
  allergies: z.array(z.object({
    allergy_name: z.string().min(2).max(150),
    allergen_code: z.string().optional(),
    severity: z.enum(['mild', 'moderate', 'severe', 'life_threatening']),
  })).default([]),
});

const doctorRegisterSchema = z.object({
  phone: phoneSchema,
  full_name: z.string().min(2).max(150),
  pmdc_number: z.string().min(4).max(30),
  pmdc_doc_key: z.string(),       // S3 key for uploaded PMDC license scan
  specialization: z.string().min(2).max(100),
  qualifications: z.string().optional(),
  hospital_affiliation: z.string().optional(),
  consultation_fee: z.number().nonnegative().optional(),
  lat: z.number().optional(),
  lng: z.number().optional(),
});

const pharmacyRegisterSchema = z.object({
  phone: phoneSchema,
  name: z.string().min(2).max(150),
  drap_number: z.string().min(4).max(30),
  address: z.string().min(5).max(500),
  lat: z.number().optional(),
  lng: z.number().optional(),
});

const refreshSchema = z.object({ refresh_token: z.string() });

const authRoutes: FastifyPluginAsync = async (app) => {
  // --- OTP send (rate-limited per NFR-S09) ----------------------------------
  app.post('/otp/send', { config: { rateLimit: { max: env.RL_AUTH_PER_MIN, timeWindow: '1 minute' } } },
    async (req) => {
      const { phone } = otpSendSchema.parse(req.body);
      await otpService.send(phone);
      return ok({ sent: true }, req.id);
    });

  // --- OTP verify -----------------------------------------------------------
  app.post('/otp/verify', async (req) => {
    const { phone, code, device_id } = otpVerifySchema.parse(req.body);
    const verified = await otpService.verify(phone, code);
    if (!verified) throw AppError.badRequest('AUTH_002_OTP_INVALID', 'Invalid or expired OTP');

    const { rows } = await pool.query<{ id: string; user_type: 'patient'|'doctor'|'lab'|'pharmacy'|'imaging_centre'|'admin' }>(
      `SELECT id, user_type FROM auth_users WHERE phone = $1 AND status <> 'suspended'`,
      [phone],
    );
    if (rows.length === 0) {
      throw AppError.notFound('PAT_003_NOT_FOUND', 'No account found for this phone — register first');
    }
    const user = rows[0]!;
    await pool.query('UPDATE auth_users SET last_login_at = NOW(), phone_verified = TRUE WHERE id=$1', [user.id]);

    const access = await issueAccessToken(user.id, user.user_type, device_id);
    const refresh = await issueRefreshToken(user.id, user.user_type, device_id);
    await writeAudit({
      actorId: user.id, actorRole: user.user_type, action: 'LOGIN_OTP_VERIFIED',
      ip: req.ip, userAgent: String(req.headers['user-agent'] ?? ''), requestId: req.id,
    });
    return ok(
      { access_token: access, refresh_token: refresh, token_type: 'Bearer', expires_in: env.JWT_ACCESS_TTL, user_type: user.user_type },
      req.id,
    );
  });

  // --- Refresh --------------------------------------------------------------
  app.post('/refresh', async (req) => {
    const { refresh_token } = refreshSchema.parse(req.body);
    const refreshSecret = new TextEncoder().encode(env.JWT_REFRESH_SECRET);
    let payload: { sub: string; user_type: 'patient'|'doctor'|'lab'|'pharmacy'|'imaging_centre'|'admin'; kind?: string; device_id?: string };
    try {
      const r = await jwtVerify(refresh_token, refreshSecret, { issuer: 'medilink-api', audience: 'medilink-app' });
      payload = r.payload as unknown as typeof payload;
    } catch {
      throw AppError.unauthorized('AUTH_005_TOKEN_EXPIRED', 'Refresh token invalid or expired');
    }
    if (payload.kind !== 'refresh') throw AppError.unauthorized('AUTH_004_TOKEN_INVALID');
    const access = await issueAccessToken(payload.sub, payload.user_type, payload.device_id);
    return ok(
      { access_token: access, token_type: 'Bearer', expires_in: env.JWT_ACCESS_TTL },
      req.id,
    );
  });

  // --- Patient registration -------------------------------------------------
  app.post('/register/patient', async (req) => {
    const body = patientRegisterSchema.parse(req.body);
    if (!isValidCnicFormat(body.cnic)) {
      throw AppError.badRequest('VAL_001_BAD_REQUEST', 'CNIC must be 13 digits');
    }
    // OCR cross-check (FR-06b). If the upload-side OCR returned an extracted number, it must match.
    if (body.cnic_ocr_extracted_number) {
      const entered = body.cnic.replace(/\D+/g, '');
      const extracted = body.cnic_ocr_extracted_number.replace(/\D+/g, '');
      if (entered !== extracted) {
        throw AppError.badRequest(
          'PAT_002_CNIC_OCR_MISMATCH',
          'CNIC number on uploaded image does not match the entered number',
        );
      }
    }
    const cnicHash = hashCnic(body.cnic);

    // Uniqueness checks (pre-flight; DB UNIQUE will also catch concurrent inserts)
    const { rows: dupCnic } = await pool.query(
      'SELECT 1 FROM patients WHERE cnic_hash = $1 LIMIT 1', [cnicHash],
    );
    if (dupCnic.length > 0) {
      throw AppError.conflict('PAT_001_CNIC_DUPLICATE', 'A patient with this CNIC already exists');
    }
    const { rows: dupPhone } = await pool.query(
      `SELECT 1 FROM auth_users WHERE phone = $1 AND status <> 'suspended' LIMIT 1`, [body.phone],
    );
    if (dupPhone.length > 0) {
      throw AppError.conflict('PAT_001_CNIC_DUPLICATE', 'A user with this phone already exists');
    }

    // Allocate MR# under advisory lock to guarantee uniqueness under load.
    const result = await withSystemRls(async (client) => {
      // Use the day's epoch as the lock key — collisions only on insert-day for the same advisory.
      const today = new Date();
      const lockKey = Math.floor(today.getTime() / 86_400_000); // ~ day index
      await client.query('SELECT pg_advisory_xact_lock($1)', [lockKey]);

      // Re-check after lock — guard against rapid duplicate phones.
      const { rows: dup } = await client.query('SELECT 1 FROM patients WHERE cnic_hash = $1', [cnicHash]);
      if (dup.length > 0) throw AppError.conflict('PAT_001_CNIC_DUPLICATE', 'CNIC already registered');

      let mrNumber = generateMrNumber();
      for (let attempt = 0; attempt < 5; attempt++) {
        const { rows } = await client.query('SELECT 1 FROM patients WHERE mr_number = $1', [mrNumber]);
        if (rows.length === 0) break;
        mrNumber = generateMrNumber();
      }

      const { rows: ar } = await client.query<{ id: string }>(
        `INSERT INTO auth_users (user_type, phone, phone_verified, status)
         VALUES ('patient', $1, FALSE, 'active') RETURNING id`,
        [body.phone],
      );
      const authUserId = ar[0]!.id;
      const { rows: pr } = await client.query<{ id: string; mr_number: string }>(
        `INSERT INTO patients
           (auth_user_id, mr_number, full_name, cnic_hash, cnic_image_key, ocr_verified,
            selfie_required, dob, sex, phone, address, lat, lng, location, status)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,
                 CASE WHEN $12 IS NOT NULL AND $13 IS NOT NULL
                      THEN ST_SetSRID(ST_MakePoint($13,$12),4326)::geography
                      ELSE NULL END,
                 'pending_verification')
         RETURNING id, mr_number`,
        [
          authUserId, mrNumber, body.full_name, cnicHash, body.cnic_image_key ?? null,
          !!body.cnic_ocr_extracted_number, false, body.dob, body.sex, body.phone,
          body.address ?? null, body.lat ?? null, body.lng ?? null,
        ],
      );
      const patientId = pr[0]!.id;

      // Allergies (Sprint 1 requirement for drug-interaction check in Sprint 4)
      for (const a of body.allergies) {
        await client.query(
          `INSERT INTO patient_allergies (patient_id, allergen_code, allergy_name, severity)
           VALUES ($1,$2,$3,$4)`,
          [patientId, a.allergen_code ?? null, a.allergy_name, a.severity],
        );
      }
      return { authUserId, patientId, mrNumber };
    });

    await writeAudit({
      actorId: result.authUserId, actorRole: 'patient', action: 'PATIENT_REGISTERED',
      resourceType: 'patient', resourceId: result.patientId,
      patientId: result.patientId, ip: req.ip,
      userAgent: String(req.headers['user-agent'] ?? ''), requestId: req.id,
    });

    logger.info({ patientId: result.patientId }, 'patient registered (pending admin verification)');
    return ok(
      { mr_number: result.mrNumber, patient_id: result.patientId, status: 'pending_verification' },
      req.id,
    );
  });

  // --- Doctor registration (admin verifies async) ---------------------------
  app.post('/register/doctor', async (req) => {
    const body = doctorRegisterSchema.parse(req.body);
    const { rows: dup } = await pool.query(
      'SELECT 1 FROM doctors WHERE pmdc_number = $1', [body.pmdc_number],
    );
    if (dup.length > 0) {
      throw AppError.conflict('DOC_001_PMDC_DUPLICATE', 'A doctor with this PMDC# already exists');
    }
    const result = await withSystemRls(async (client) => {
      const { rows: ar } = await client.query<{ id: string }>(
        `INSERT INTO auth_users (user_type, phone, phone_verified, status)
         VALUES ('doctor', $1, FALSE, 'pending_verification') RETURNING id`,
        [body.phone],
      );
      const authUserId = ar[0]!.id;
      const { rows: dr } = await client.query<{ id: string }>(
        `INSERT INTO doctors
           (auth_user_id, pmdc_number, pmdc_doc_key, full_name, specialization,
            qualifications, hospital_affiliation, consultation_fee, lat, lng, location, status)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,
                 CASE WHEN $9 IS NOT NULL AND $10 IS NOT NULL
                      THEN ST_SetSRID(ST_MakePoint($10,$9),4326)::geography ELSE NULL END,
                 'pending_verification')
         RETURNING id`,
        [
          authUserId, body.pmdc_number, body.pmdc_doc_key, body.full_name, body.specialization,
          body.qualifications ?? null, body.hospital_affiliation ?? null,
          body.consultation_fee ?? null, body.lat ?? null, body.lng ?? null,
        ],
      );
      return { authUserId, doctorId: dr[0]!.id };
    });
    await writeAudit({
      actorId: result.authUserId, actorRole: 'doctor', action: 'DOCTOR_REGISTERED',
      resourceType: 'doctor', resourceId: result.doctorId,
      ip: req.ip, requestId: req.id,
    });
    return ok(
      { doctor_id: result.doctorId, status: 'pending_verification',
        message: 'Submitted for PMDC verification — review SLA is 48 hours' },
      req.id,
    );
  });

  // --- Pharmacy registration ------------------------------------------------
  app.post('/register/pharmacy', async (req) => {
    const body = pharmacyRegisterSchema.parse(req.body);
    const { rows: dup } = await pool.query(
      'SELECT 1 FROM pharmacies WHERE drap_number = $1', [body.drap_number],
    );
    if (dup.length > 0) {
      throw AppError.conflict('DOC_001_PMDC_DUPLICATE', 'A pharmacy with this DRAP# already exists');
    }
    const result = await withSystemRls(async (client) => {
      const { rows: ar } = await client.query<{ id: string }>(
        `INSERT INTO auth_users (user_type, phone, phone_verified, status)
         VALUES ('pharmacy', $1, FALSE, 'pending_verification') RETURNING id`,
        [body.phone],
      );
      const authUserId = ar[0]!.id;
      const { rows: pr } = await client.query<{ id: string }>(
        `INSERT INTO pharmacies
           (auth_user_id, drap_number, name, address, lat, lng, location, status)
         VALUES ($1,$2,$3,$4,$5,$6,
                 CASE WHEN $5 IS NOT NULL AND $6 IS NOT NULL
                      THEN ST_SetSRID(ST_MakePoint($6,$5),4326)::geography ELSE NULL END,
                 'pending_verification')
         RETURNING id`,
        [authUserId, body.drap_number, body.name, body.address, body.lat ?? null, body.lng ?? null],
      );
      return { authUserId, pharmacyId: pr[0]!.id };
    });
    await writeAudit({
      actorId: result.authUserId, actorRole: 'pharmacy', action: 'PHARMACY_REGISTERED',
      resourceType: 'pharmacy', resourceId: result.pharmacyId, ip: req.ip, requestId: req.id,
    });
    return ok(
      { pharmacy_id: result.pharmacyId, status: 'pending_verification' },
      req.id,
    );
  });
};

export default authRoutes;
