/**
 * JWT issue and refresh.
 *
 * Access (15min) signed with JWT_ACCESS_SECRET — required on every API call.
 * Refresh (30day) signed with JWT_REFRESH_SECRET — used to mint new access
 * tokens via /auth/refresh.
 *
 * For prod hardening: rotate refresh tokens on use and store a server-side
 * jti list in Redis so they can be revoked individually. Stubbed here as a
 * Phase 1 follow-up.
 */
import { SignJWT } from 'jose';
import { env } from '../../config/env.js';
import type { ActorRole } from '../../db/rls.js';

const ISSUER = 'medilink-api';
const AUDIENCE = 'medilink-app';

const accessSecret = new TextEncoder().encode(env.JWT_ACCESS_SECRET);
const refreshSecret = new TextEncoder().encode(env.JWT_REFRESH_SECRET);

export async function issueAccessToken(
  authUserId: string,
  userType: ActorRole,
  deviceId?: string,
): Promise<string> {
  return new SignJWT({ user_type: userType, device_id: deviceId })
    .setProtectedHeader({ alg: 'HS256' })
    .setIssuer(ISSUER)
    .setAudience(AUDIENCE)
    .setSubject(authUserId)
    .setIssuedAt()
    .setExpirationTime(Math.floor(Date.now() / 1000) + env.JWT_ACCESS_TTL)
    .sign(accessSecret);
}

export async function issueRefreshToken(
  authUserId: string,
  userType: ActorRole,
  deviceId?: string,
): Promise<string> {
  return new SignJWT({ user_type: userType, device_id: deviceId, kind: 'refresh' })
    .setProtectedHeader({ alg: 'HS256' })
    .setIssuer(ISSUER)
    .setAudience(AUDIENCE)
    .setSubject(authUserId)
    .setIssuedAt()
    .setExpirationTime(Math.floor(Date.now() / 1000) + env.JWT_REFRESH_TTL)
    .sign(refreshSecret);
}
