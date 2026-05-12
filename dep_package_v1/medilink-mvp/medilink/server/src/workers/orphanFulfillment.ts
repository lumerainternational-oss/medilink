/**
 * Orphan-fulfillment worker.
 *
 * Nightly cron: any offline fulfillment older than 72h with no
 * revocation_checked_at is flagged as pending-review so admins can confirm
 * out-of-band (FR-18).
 *
 * Scheduled via a repeat option on the queue at boot.
 */
import { Worker } from 'bullmq';
import { bullRedis } from '../config/redis.js';
import { withSystemRls } from '../db/rls.js';
import { logger } from '../config/logger.js';

export function startOrphanFulfillmentWorker() {
  return new Worker<{ tick: string }>(
    'orphan-fulfillment',
    async () => {
      await withSystemRls(async (client) => {
        const { rowCount } = await client.query(
          `UPDATE fulfillments
           SET pending_review = TRUE,
               pending_review_reason = COALESCE(pending_review_reason, 'orphan_offline_72h')
           WHERE offline_dispense = TRUE
             AND revocation_checked_at IS NULL
             AND dispensed_at < NOW() - INTERVAL '72 hours'
             AND pending_review = FALSE`,
        );
        if (rowCount && rowCount > 0) {
          logger.warn({ count: rowCount }, 'orphan fulfillments flagged for review');
        }
      });
    },
    { connection: bullRedis },
  );
}
