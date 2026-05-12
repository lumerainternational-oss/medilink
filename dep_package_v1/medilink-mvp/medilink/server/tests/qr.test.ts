/**
 * Lightweight tests for the prescription QR JWT verifier.
 */
import { describe, it, expect } from 'vitest';
import { SignJWT } from 'jose';
import { verifyPrescriptionQr } from '../src/modules/prescription/routes.js';
import { env } from '../src/config/env.js';

const secret = new TextEncoder().encode(env.RX_JWT_SECRET);

describe('verifyPrescriptionQr', () => {
  it('accepts a fresh valid JWT', async () => {
    const jwt = await new SignJWT({ rx: '00000000-0000-0000-0000-000000000001' })
      .setProtectedHeader({ alg: 'HS256' })
      .setIssuer('medilink-api')
      .setAudience('medilink-pharmacy')
      .setIssuedAt()
      .setExpirationTime(Math.floor(Date.now() / 1000) + 3600)
      .sign(secret);
    const r = await verifyPrescriptionQr(jwt);
    expect(r.valid).toBe(true);
  });

  it('rejects expired JWT', async () => {
    const jwt = await new SignJWT({ rx: 'expired' })
      .setProtectedHeader({ alg: 'HS256' })
      .setIssuer('medilink-api')
      .setAudience('medilink-pharmacy')
      .setIssuedAt(Math.floor(Date.now() / 1000) - 7200)
      .setExpirationTime(Math.floor(Date.now() / 1000) - 3600)
      .sign(secret);
    const r = await verifyPrescriptionQr(jwt);
    expect(r.valid).toBe(false);
  });

  it('rejects wrong-audience JWT', async () => {
    const jwt = await new SignJWT({ rx: 'wrong-aud' })
      .setProtectedHeader({ alg: 'HS256' })
      .setIssuer('medilink-api')
      .setAudience('medilink-app')                  // wrong
      .setIssuedAt()
      .setExpirationTime(Math.floor(Date.now() / 1000) + 3600)
      .sign(secret);
    const r = await verifyPrescriptionQr(jwt);
    expect(r.valid).toBe(false);
  });
});
