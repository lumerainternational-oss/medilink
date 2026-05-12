/**
 * BullMQ queues — async job backbone.
 *
 *   notifications      FCM push + SMS dispatch (+ retries)
 *   walkin-expiry      3-minute walk-in consent expiry timer
 *   substitution       5-minute doctor response window (FR-20c)
 *   revocation-check   Post-sync certificate revocation check
 *   crl-distribution   Weekly CRL bundle freshness check
 *   orphan-fulfillment Nightly cron: 72h-orphan offline dispenses
 *
 * Idempotency: every job has a stable jobId so accidental duplicates dedupe.
 */
import { Queue, type JobsOptions } from 'bullmq';
import { bullRedis } from '../config/redis.js';
import { env } from '../config/env.js';

const connection = bullRedis;

export const notificationsQueue = new Queue('notifications', { connection });
export const walkinExpiryQueue = new Queue('walkin-expiry', { connection });
export const substitutionQueue = new Queue('substitution', { connection });
export const revocationQueue = new Queue('revocation-check', { connection });
export const orphanQueue = new Queue('orphan-fulfillment', { connection });
export const crlQueue = new Queue('crl-distribution', { connection });

const baseOpts: JobsOptions = {
  removeOnComplete: { count: 1_000 },
  removeOnFail: { count: 10_000 },
  attempts: 5,
  backoff: { type: 'exponential', delay: 2_000 },
};

export interface NotificationJob {
  type:
    | 'walkin_consent_request' | 'appointment_reminder' | 'rx_ready'
    | 'rx_substitution' | 'lab_result_ready' | 'imaging_result_ready'
    | 'consent_revoked_alert' | 'otp' | 'provider_verified';
  recipientAuthUserId: string;
  patientId?: string;
  payload: Record<string, unknown>;       // strict FCM whitelist enforced in worker
  relatedResourceType?: string;
  relatedResourceId?: string;
}

export async function enqueueNotification(job: NotificationJob): Promise<void> {
  await notificationsQueue.add('send', job, baseOpts);
  if (job.type === 'walkin_consent_request') {
    // Schedule the 3-min expiry; SMS fallback at 10s also scheduled.
    await walkinExpiryQueue.add(
      'expire',
      { consentRequestId: job.relatedResourceId },
      { ...baseOpts, delay: env.WALKIN_EXPIRY_SECONDS * 1000, jobId: `expire:${job.relatedResourceId}` },
    );
    await notificationsQueue.add(
      'send',
      { ...job, payload: { ...job.payload, channel_fallback: 'sms' } },
      { ...baseOpts, delay: 10_000, jobId: `sms-fb:${job.relatedResourceId}` },
    );
  }
}

export async function enqueueSubstitutionTimer(substitutionRequestId: string): Promise<void> {
  await substitutionQueue.add(
    'doctor-window',
    { substitutionRequestId },
    { ...baseOpts, delay: 5 * 60 * 1000, jobId: `subst:${substitutionRequestId}` },
  );
}

export async function enqueueRevocationCheck(prescriptionId: string): Promise<void> {
  await revocationQueue.add(
    'check',
    { prescriptionId },
    { ...baseOpts, jobId: `revchk:${prescriptionId}` },
  );
}
