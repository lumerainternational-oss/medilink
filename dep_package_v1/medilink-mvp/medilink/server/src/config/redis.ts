import Redis from 'ioredis';
import { env } from './env.js';
import { logger } from './logger.js';

export const redis = new Redis(env.REDIS_URL, {
  maxRetriesPerRequest: 3,
  enableReadyCheck: true,
});

redis.on('error', (err) => logger.error({ err }, 'redis error'));

/** Separate connection for BullMQ; null maxRetriesPerRequest required by bullmq. */
export const bullRedis = new Redis(env.REDIS_URL, {
  maxRetriesPerRequest: null,
  enableReadyCheck: true,
});

export async function closeRedis(): Promise<void> {
  await Promise.allSettled([redis.quit(), bullRedis.quit()]);
}
