/**
 * Auth middleware — verifies JWT, loads role-specific provider id (doctor /
 * lab / pharmacy / imaging_centre / patient), and attaches an `Actor` to the
 * request. Downstream handlers pass this Actor to `withRls(actor, ...)` so the
 * three PG GUCs that drive RLS are set inside a transaction.
 */
import type { FastifyPluginAsync, FastifyRequest, preHandlerAsyncHookHandler } from 'fastify';
import fp from 'fastify-plugin';
import { jwtVerify } from 'jose';
import { env } from '../config/env.js';
import { AppError } from '../utils/errors.js';
import { pool } from '../db/client.js';
import type { Actor, ActorRole } from '../db/rls.js';

declare module 'fastify' {
  interface FastifyRequest {
    actor?: Actor;
  }
  interface FastifyInstance {
    requireAuth: preHandlerAsyncHookHandler;
    requireRole: (...allowed: ActorRole[]) => preHandlerAsyncHookHandler;
  }
}

export interface AccessTokenPayload {
  sub: string;                       // auth_users.id
  user_type: ActorRole;
  device_id?: string;
}

const accessSecret = new TextEncoder().encode(env.JWT_ACCESS_SECRET);

export async function verifyAccessToken(token: string): Promise<AccessTokenPayload> {
  try {
    const { payload } = await jwtVerify(token, accessSecret, {
      issuer: 'medilink-api',
      audience: 'medilink-app',
    });
    return payload as unknown as AccessTokenPayload;
  } catch {
    throw AppError.unauthorized('AUTH_004_TOKEN_INVALID', 'Invalid or expired token');
  }
}

function extractBearer(req: FastifyRequest): string {
  const header = req.headers.authorization;
  if (!header || !header.startsWith('Bearer ')) {
    throw AppError.unauthorized('AUTH_004_TOKEN_INVALID', 'Missing bearer token');
  }
  return header.substring(7).trim();
}

async function loadProviderOrPatientId(authUserId: string, userType: ActorRole) {
  let patientId: string | undefined;
  let providerId: string | undefined;
  switch (userType) {
    case 'patient': {
      const { rows } = await pool.query<{ id: string }>(
        'SELECT id FROM patients WHERE auth_user_id = $1', [authUserId],
      );
      patientId = rows[0]?.id;
      break;
    }
    case 'doctor': {
      const { rows } = await pool.query<{ id: string }>(
        'SELECT id FROM doctors WHERE auth_user_id = $1', [authUserId],
      );
      providerId = rows[0]?.id;
      break;
    }
    case 'pharmacy': {
      const { rows } = await pool.query<{ id: string }>(
        'SELECT id FROM pharmacies WHERE auth_user_id = $1', [authUserId],
      );
      providerId = rows[0]?.id;
      break;
    }
    case 'lab': {
      const { rows } = await pool.query<{ id: string }>(
        'SELECT id FROM labs WHERE auth_user_id = $1', [authUserId],
      );
      providerId = rows[0]?.id;
      break;
    }
    case 'imaging_centre': {
      const { rows } = await pool.query<{ id: string }>(
        'SELECT id FROM imaging_centres WHERE auth_user_id = $1', [authUserId],
      );
      providerId = rows[0]?.id;
      break;
    }
    default:
      // admin / system — no provider/patient row required
      break;
  }
  return { patientId, providerId };
}

/** Public preHandler: require a valid JWT and populate request.actor */
export const requireAuth: preHandlerAsyncHookHandler = async (req) => {
  const token = extractBearer(req);
  const claims = await verifyAccessToken(token);
  const { patientId, providerId } = await loadProviderOrPatientId(claims.sub, claims.user_type);
  req.actor = {
    role: claims.user_type,
    authUserId: claims.sub,
    patientId,
    providerId,
    requestId: req.id,
  };
};

/** Restrict to one or more roles. Use as preHandler after requireAuth. */
export function requireRole(...allowed: ActorRole[]): preHandlerAsyncHookHandler {
  return async (req) => {
    if (!req.actor) throw AppError.unauthorized();
    if (!allowed.includes(req.actor.role)) {
      throw AppError.forbidden('AUTH_010_FORBIDDEN', `Role ${req.actor.role} not permitted here`);
    }
  };
}

/** Fastify plugin that decorates requireAuth/requireRole helpers. */
const authPlugin: FastifyPluginAsync = async (app) => {
  app.decorate('requireAuth', requireAuth);
  app.decorate('requireRole', requireRole);
};

export default fp(authPlugin, { name: 'auth-plugin' });
