/**
 * Idempotency-Key middleware. Per Phase 1 §B1.3, the appointments table
 * supports a client-generated UUID via the Idempotency-Key HTTP header. On a
 * duplicate request the server must return the prior response instead of
 * creating a duplicate row.
 *
 * Implementation: we cache the response body in Redis keyed by the route +
 * idempotency key for 24h. If a second request arrives with the same key, we
 * replay the cached response. The DB also has a UNIQUE on client_idempotency_key
 * — defense in depth.
 */
import type { FastifyRequest, FastifyReply, preHandlerAsyncHookHandler } from 'fastify';
import { redis } from '../config/redis.js';
import { AppError } from '../utils/errors.js';

const TTL = 24 * 60 * 60;

function uuid4(s: string): boolean {
  return /^[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(s);
}

function idempotencyCacheKey(routeId: string, key: string): string {
  return `idem:${routeId}:${key}`;
}

export function idempotencyKey(routeId: string): preHandlerAsyncHookHandler {
  return async (req: FastifyRequest, reply: FastifyReply) => {
    const raw = req.headers['idempotency-key'];
    if (!raw) return; // optional
    const key = Array.isArray(raw) ? raw[0] : raw;
    if (!uuid4(key)) {
      throw AppError.badRequest('VAL_001_BAD_REQUEST', 'Idempotency-Key must be UUID v4');
    }
    const cached = await redis.get(idempotencyCacheKey(routeId, key));
    if (cached) {
      const parsed = JSON.parse(cached);
      return reply.status(parsed.status).send(parsed.body);
    }
    // Stash the key on req so the handler can also persist it server-side.
    (req as FastifyRequest & { idempotencyKey?: string }).idempotencyKey = key;
  };
}

/** Call from the handler after a successful create to cache the response. */
export async function persistIdempotentResponse(
  routeId: string,
  key: string,
  status: number,
  body: unknown,
): Promise<void> {
  await redis.set(
    idempotencyCacheKey(routeId, key),
    JSON.stringify({ status, body }),
    'EX',
    TTL,
  );
}

declare module 'fastify' {
  interface FastifyRequest {
    idempotencyKey?: string;
  }
}
