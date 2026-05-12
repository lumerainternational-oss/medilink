/**
 * Error handler — converts any thrown error into the standard envelope:
 *   { success: false, error: { code, message, details }, meta: { requestId } }
 */
import type { FastifyInstance } from 'fastify';
import { ZodError } from 'zod';
import { AppError } from '../utils/errors.js';
import { logger } from '../config/logger.js';

export function registerErrorHandler(app: FastifyInstance): void {
  app.setErrorHandler((err, req, reply) => {
    const requestId = req.id;

    if (err instanceof AppError) {
      return reply.status(err.status).send({
        success: false,
        error: { code: err.code, message: err.message, details: err.details ?? null },
        meta: { requestId },
      });
    }
    if (err instanceof ZodError) {
      return reply.status(400).send({
        success: false,
        error: {
          code: 'VAL_001_BAD_REQUEST',
          message: 'Validation failed',
          details: err.flatten().fieldErrors,
        },
        meta: { requestId },
      });
    }
    // fastify built-in rate-limit
    if ((err as { statusCode?: number }).statusCode === 429) {
      return reply.status(429).send({
        success: false,
        error: { code: 'AUTH_008_RATE_LIMITED', message: 'Too many requests', details: null },
        meta: { requestId },
      });
    }

    // Unexpected
    logger.error({ err, requestId }, 'unhandled error');
    return reply.status(500).send({
      success: false,
      error: { code: 'SRV_001_INTERNAL', message: 'Internal server error', details: null },
      meta: { requestId },
    });
  });

  app.setNotFoundHandler((req, reply) => {
    reply.status(404).send({
      success: false,
      error: { code: 'SRV_003_NOT_FOUND', message: 'Route not found' },
      meta: { requestId: req.id },
    });
  });
}

/** Helper: wrap a value into the success envelope. */
export function ok<T>(data: T, requestId: string) {
  return { success: true as const, data, error: null, meta: { requestId } };
}
