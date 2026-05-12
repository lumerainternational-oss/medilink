/**
 * Consent service — three token types (full | order | walkin).
 *
 * Tokens are signed JWTs. The signed JWT is given to the provider; the
 * SHA-256 hash is stored in consent_grants.token_hash for revocation lookup.
 * RLS policies join on consent_grants — so revocation propagates instantly:
 * the next query simply won't return the row.
 */
import { SignJWT } from 'jose';
import { createHash } from 'node:crypto';
import type { PoolClient } from 'pg';
import { env } from '../../config/env.js';
import { AppError } from '../../utils/errors.js';

const ISSUER = 'medilink-api';
const AUDIENCE = 'medilink-consent';

const secret = new TextEncoder().encode(env.CONSENT_JWT_SECRET);

type Scope = 'full' | 'order' | 'walkin';

export interface ConsentIssueOpts {
  patientId: string;
  scope: Scope;
  doctorId?: string;
  providerId?: string;
  providerType?: 'doctor' | 'lab' | 'pharmacy' | 'imaging_centre';
  resourceId?: string;
  resourceType?: string;
  ttlSeconds: number;
}

export interface ConsentIssued {
  token: string;
  consentGrantId: string;
  expiresAt: Date;
}

function hashToken(token: string): Buffer {
  return createHash('sha256').update(token).digest();
}

export async function issueConsent(client: PoolClient, opts: ConsentIssueOpts): Promise<ConsentIssued> {
  if (opts.scope === 'full' && !opts.doctorId) {
    throw AppError.badRequest('VAL_001_BAD_REQUEST', 'Full-scope consent requires doctor_id');
  }
  if (opts.scope !== 'full' && (!opts.providerId || !opts.providerType)) {
    throw AppError.badRequest('VAL_001_BAD_REQUEST', 'Order/walkin consent requires provider_id + provider_type');
  }
  const exp = Math.floor(Date.now() / 1000) + opts.ttlSeconds;
  const token = await new SignJWT({
    scope: opts.scope,
    pat: opts.patientId,
    doc: opts.doctorId,
    prv: opts.providerId,
    prvt: opts.providerType,
    res: opts.resourceId,
  })
    .setProtectedHeader({ alg: 'HS256' })
    .setIssuer(ISSUER)
    .setAudience(AUDIENCE)
    .setIssuedAt()
    .setExpirationTime(exp)
    .sign(secret);

  const tokenHash = hashToken(token);
  const expiresAt = new Date(exp * 1000);

  const { rows } = await client.query<{ id: string }>(
    `INSERT INTO consent_grants
       (patient_id, doctor_id, provider_id, provider_type, scope, resource_id, resource_type, token_hash, expires_at)
     VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
     RETURNING id`,
    [
      opts.patientId,
      opts.doctorId ?? null,
      opts.providerId ?? null,
      opts.providerType ?? null,
      opts.scope,
      opts.resourceId ?? null,
      opts.resourceType ?? null,
      tokenHash,
      expiresAt,
    ],
  );
  return { token, consentGrantId: rows[0]!.id, expiresAt };
}

export async function revokeConsent(client: PoolClient, consentGrantId: string, reason?: string): Promise<void> {
  await client.query(
    `UPDATE consent_grants SET revoked_at = NOW(), revoked_reason = $2
     WHERE id = $1 AND revoked_at IS NULL`,
    [consentGrantId, reason ?? null],
  );
}
