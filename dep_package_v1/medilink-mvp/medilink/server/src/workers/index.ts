/**
 * Worker bootstrap. Run as a separate process:
 *
 *   pnpm workers          # dev (tsx)
 *   pnpm workers:prod     # production (compiled)
 *
 * Why separate? The API and workers have very different scaling profiles —
 * the API is latency-sensitive, the workers are throughput-sensitive.
 * Running them in separate Pods lets ops scale each independently.
 */
import { startNotificationWorker, startWalkinExpiryWorker } from './notification.js';
import { startRevocationCheckWorker } from './revocationCheck.js';
import { startOrphanFulfillmentWorker } from './orphanFulfillment.js';
import { orphanQueue } from './queues.js';
import { closeRedis } from '../config/redis.js';
import { closeDb } from '../db/client.js';
import { logger } from '../config/logger.js';

async function main() {
  const workers = [
    startNotificationWorker(),
    startWalkinExpiryWorker(),
    startRevocationCheckWorker(),
    startOrphanFulfillmentWorker(),
  ];

  // Schedule the nightly orphan-check at 02:30 UTC (08:30 PKT).
  await orphanQueue.add(
    'nightly',
    { tick: 'cron' },
    {
      repeat: { pattern: '30 2 * * *' },
      jobId: 'orphan-fulfillment-nightly',
      removeOnComplete: { count: 30 },
    },
  );

  logger.info({ count: workers.length }, 'workers started');

  const shutdown = async (signal: string) => {
    logger.info({ signal }, 'shutting down workers');
    await Promise.allSettled(workers.map((w) => w.close()));
    await closeRedis();
    await closeDb();
    process.exit(0);
  };
  process.on('SIGTERM', () => shutdown('SIGTERM'));
  process.on('SIGINT', () => shutdown('SIGINT'));
}

main().catch((err) => {
  logger.fatal({ err }, 'worker bootstrap failed');
  process.exit(1);
});
