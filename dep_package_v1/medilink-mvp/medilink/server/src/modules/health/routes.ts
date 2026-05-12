/**
 * Health probes — liveness (process up) and readiness (deps reachable).
 * Kubernetes / load balancer hits these.
 */
import type { FastifyPluginAsync } from 'fastify';
import { pingDb } from '../../db/client.js';
import { redis } from '../../config/redis.js';

const healthRoutes: FastifyPluginAsync = async (app) => {
  app.get('/live', async () => ({ status: 'ok' }));
  app.get('/ready', async (_req, reply) => {
    const [db, redisOk] = await Promise.all([
      pingDb(),
      redis.ping().then((r) => r === 'PONG').catch(() => false),
    ]);
    const ok = db && redisOk;
    return reply.code(ok ? 200 : 503).send({
      status: ok ? 'ready' : 'degraded',
      checks: { db, redis: redisOk },
    });
  });
};

export default healthRoutes;
