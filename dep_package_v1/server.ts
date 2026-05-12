/**
 * MediLink API — Fastify entry point.
 *
 * Stack: Fastify 4 + Zod + pg + ioredis + BullMQ
 * Security: helmet, CORS, JWT (jose), per-route rate limits, RLS GUCs per
 * transaction (see db/rls.ts).
 *
 *   pnpm dev          # tsx watch
 *   pnpm build && pnpm start
 */
import Fastify from 'fastify';
import helmet from '@fastify/helmet';
import cors from '@fastify/cors';
import rateLimit from '@fastify/rate-limit';
import swagger from '@fastify/swagger';
import swaggerUi from '@fastify/swagger-ui';
import { randomUUID } from 'node:crypto';

import { env, isProd } from './config/env.js';
import { logger } from './config/logger.js';
import { redis, closeRedis } from './config/redis.js';
import { closeDb, pingDb } from './db/client.js';
import authPlugin from './middleware/auth.js';
import { registerErrorHandler } from './middleware/errorHandler.js';
import { registerAuditHook } from './middleware/audit.js';

import authRoutes from './modules/auth/routes.js';
import patientRoutes from './modules/patient/routes.js';
import doctorRoutes from './modules/doctor/routes.js';
import prescriptionRoutes from './modules/prescription/routes.js';
import consentRoutes from './modules/consent/routes.js';
import pharmacyRoutes from './modules/pharmacy/routes.js';
import adminRoutes from './modules/admin/routes.js';
import healthRoutes from './modules/health/routes.js';

export async function buildApp() {
  const app = Fastify({
    logger,
    trustProxy: true,
    bodyLimit: 2 * 1024 * 1024,                       // 2MB; uploads use S3 presigned URLs.
    genReqId: (req) => (req.headers['x-request-id'] as string | undefined) ?? randomUUID(),
    disableRequestLogging: !isProd,
  });

  // -------- Security headers --------
  await app.register(helmet, {
    contentSecurityPolicy: false,    // API only; CSP applied at the web edge.
    crossOriginResourcePolicy: { policy: 'same-site' },
  });

  // CORS — narrow in prod via env-driven whitelist.
  await app.register(cors, {
    origin: isProd
      ? [/\.medilink\.pk$/]
      : true,
    credentials: true,
    methods: ['GET','POST','PUT','PATCH','DELETE','OPTIONS'],
    allowedHeaders: ['Content-Type','Authorization','Idempotency-Key','X-Request-Id'],
  });

  // Global rate limit. Per-route overrides via { config: { rateLimit: ... } }.
  await app.register(rateLimit, {
    global: true,
    max: env.RL_READ_PER_MIN,
    timeWindow: '1 minute',
    redis,
    skipOnError: true,                // fail-open if Redis is briefly unavailable
    keyGenerator: (req) => req.actor?.authUserId ?? req.ip,
  });

  // OpenAPI / Swagger UI — useful for backend + mobile teams.
  if (!isProd) {
    await app.register(swagger, {
      openapi: {
        openapi: '3.0.3',
        info: { title: 'MediLink API', version: '1.0.0' },
        servers: [{ url: `http://localhost:${env.PORT}` }],
      },
    });
    await app.register(swaggerUi, { routePrefix: '/docs' });
  }

  // -------- Auth + audit --------
  await app.register(authPlugin);
  registerErrorHandler(app);
  registerAuditHook(app);

  // -------- Routes --------
  await app.register(healthRoutes, { prefix: '/health' });
  await app.register(authRoutes, { prefix: '/api/v1/auth' });
  await app.register(patientRoutes, { prefix: '/api/v1/patients' });
  await app.register(doctorRoutes, { prefix: '/api/v1/doctors' });
  await app.register(prescriptionRoutes, { prefix: '/api/v1/prescriptions' });
  await app.register(consentRoutes, { prefix: '/api/v1/consent' });
  await app.register(pharmacyRoutes, { prefix: '/api/v1/pharmacy' });
  await app.register(adminRoutes, { prefix: '/api/v1/admin' });

  app.get('/', async () => ({
    service: 'medilink-api',
    version: '1.0.0',
    env: env.NODE_ENV,
    docs: isProd ? null : '/docs',
  }));

  return app;
}

async function main() {
  const dbOk = await pingDb();
  if (!dbOk && isProd) {
    logger.fatal('database unreachable at startup');
    process.exit(1);
  }
  const app = await buildApp();
  try {
    const address = await app.listen({ host: '0.0.0.0', port: env.PORT });
    logger.info({ address, env: env.NODE_ENV }, 'medilink-api listening');
  } catch (err) {
    logger.fatal({ err }, 'failed to start');
    process.exit(1);
  }

  const shutdown = async (signal: string) => {
    logger.info({ signal }, 'shutdown requested');
    try {
      await app.close();
      await closeRedis();
      await closeDb();
      process.exit(0);
    } catch (err) {
      logger.error({ err }, 'graceful shutdown failed');
      process.exit(1);
    }
  };
  process.on('SIGTERM', () => shutdown('SIGTERM'));
  process.on('SIGINT', () => shutdown('SIGINT'));
}

// Allow tests to import buildApp without auto-starting.
const isEntrypoint = import.meta.url === `file://${process.argv[1]}`;
if (isEntrypoint) {
  main();
}
