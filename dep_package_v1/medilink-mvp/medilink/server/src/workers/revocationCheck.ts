/**
 * Revocation-check worker.
 *
 * Triggered when a pharmacy syncs an offline fulfillment. Verifies that the
 * signing doctor's certificate has NOT been revoked since the prescription
 * was issued. If revoked, sets fulfillments.cert_revoked_flag = TRUE so the
 * admin queue surfaces it for clinical review (FR-18).
 */
import { Worker } from 'bullmq';
import { bullRedis } from '../config/redis.js';
import { withSystemRls, writeAudit } from '../db/rls.js';
import { pkiProvider } from '../utils/pki.js';
import { logger } from '../config/logger.js';

export function startRevocationCheckWorker() {
  return new Worker<{ prescriptionId: string }>(
    'revocation-check',
    async (job) => {
      await withSystemRls(async (client) => {
        const { rows } = await client.query<{
          fulfillment_id: string; vault_key_name: string | null;
          cert_revoked_at: string | null; patient_id: string;
        }>(
          `SELECT f.id AS fulfillment_id, d.vault_key_name, d.cert_revoked_at,
                  p.patient_id
           FROM prescriptions p
           JOIN doctors d ON d.id = p.doctor_id
           JOIN fulfillments f ON f.prescription_id = p.id
           WHERE p.id = $1
             AND f.revocation_checked_at IS NULL`,
          [job.data.prescriptionId],
        );
        for (const r of rows) {
          const revoked = !!r.cert_revoked_at
            || (r.vault_key_name ? await pkiProvider.isRevoked(r.vault_key_name) : false);
          await client.query(
            `UPDATE fulfillments
             SET cert_revoked_flag = $2, revocation_checked_at = NOW()
             WHERE id = $1`,
            [r.fulfillment_id, revoked],
          );
          if (revoked) {
            logger.warn({ prescriptionId: job.data.prescriptionId, fulfillmentId: r.fulfillment_id },
              'cert-revoked fulfillment surfaced');
            await writeAudit({
              actorRole: 'system', action: 'RX_REVOCATION_DETECTED_ASYNC',
              resourceType: 'fulfillment', resourceId: r.fulfillment_id,
              patientId: r.patient_id,
            });
          }
        }
      });
    },
    { connection: bullRedis, concurrency: 3 },
  );
}
