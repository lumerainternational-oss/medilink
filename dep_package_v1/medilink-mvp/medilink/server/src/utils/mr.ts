/**
 * MR# generator — MHR-YYYYMMDD-XXXXX (Base32 suffix).
 *
 * Format per SDD §7.1: 33M+ combinations per day. Collision-resilient at any
 * realistic volume. We additionally use a PostgreSQL advisory lock at the
 * call site to make the lookup-then-insert race-safe under high concurrency.
 */
import { randomBytes, createHash } from 'node:crypto';

// Crockford Base32 (no I, L, O, U to avoid confusion).
const ALPHABET = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';

function randomBase32(length: number): string {
  const buf = randomBytes(length);
  let out = '';
  for (const b of buf) out += ALPHABET[b % 32];
  return out;
}

export function generateMrNumber(date: Date = new Date()): string {
  const y = date.getUTCFullYear();
  const m = String(date.getUTCMonth() + 1).padStart(2, '0');
  const d = String(date.getUTCDate()).padStart(2, '0');
  return `MHR-${y}${m}${d}-${randomBase32(5)}`;
}

/**
 * SHA-256 hash of the canonicalised CNIC (digits only). We never store the
 * plaintext CNIC — only the hash, which is uniquely indexed for duplicate
 * detection.
 */
export function hashCnic(cnic: string): Buffer {
  const normalised = cnic.replace(/\D+/g, '');
  if (normalised.length !== 13) {
    throw new Error('CNIC must contain exactly 13 digits');
  }
  return createHash('sha256').update(normalised).digest();
}

export function isValidCnicFormat(cnic: string): boolean {
  const normalised = cnic.replace(/\D+/g, '');
  return normalised.length === 13;
}
