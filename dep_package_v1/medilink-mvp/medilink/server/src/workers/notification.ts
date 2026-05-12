/**
 * Notification worker — dispatches push + SMS.
 *
 * PHI whitelist (FR-44b): the payload reaching FCM/SMS contains ONLY non-PHI
 * fields. Patient names, MR#s, diagnoses, medications are NEVER sent in the
 * notification body — only opaque resource ids the app uses to fetch over TLS.
 */
import { Worker, type Job } from 'bullmq';
import { bullRedis } from '../config/redis.js';
import { pool } from '../db/client.js';
import { withSystemRls } from '../db/rls.js';
import { logger } from '../config/logger.js';
import { env } from '../config/env.js';
import type { NotificationJob } from './queues.js';

// PHI-safe field names allowed in any notification payload.
const ALLOWED_FIELDS = new Set([
  'consent_request_id', 'prescription_id', 'appointment_id', 'lab_order_id',
  'imaging_order_id', 'provider_type', 'provider_name_lookup_id',
  'expires_at', 'channel_fallback', 'type', 'click_action',
]);

function sanitisePayload(p: Record<string, unknown>): Record<string, unknown> {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(p)) {
    if (ALLOWED_FIELDS.has(k)) out[k] = v;
  }
  return out;
}

async function fetchDeliveryTargets(authUserId: string) {
  const { rows } = await pool.query<{
    phone: string; fcm_tokens: string[] | null;
  }>(
    `SELECT au.phone,
            ARRAY(
              SELECT dt.fcm_token FROM device_tokens dt
              WHERE dt.auth_user_id = au.id AND dt.revoked_at IS NULL
            ) AS fcm_tokens
     FROM auth_users au WHERE au.id = $1`,
    [authUserId],
  );
  return rows[0];
}

async function logNotification(args: {
  authUserId: string; channel: 'fcm' | 'sms'; payloadType: string;
  success: boolean; failureReason?: string; patientId?: string;
  relatedResourceType?: string; relatedResourceId?: string;
}) {
  await pool.query(
    `INSERT INTO notification_logs
       (auth_user_id, patient_id, channel, payload_type,
        related_resource_type, related_resource_id,
        sent_at, delivered_at, failure_reason)
     VALUES ($1,$2,$3,$4,$5,$6,NOW(),$7,$8)`,
    [
      args.authUserId, args.patientId ?? null, args.channel, args.payloadType,
      args.relatedResourceType ?? null, args.relatedResourceId ?? null,
      args.success ? new Date() : null, args.success ? null : (args.failureReason ?? 'unknown'),
    ],
  );
}

async function sendFcm(tokens: string[], payload: Record<string, unknown>): Promise<boolean> {
  if (!env.FCM_ENABLED) {
    logger.warn({ tokens: tokens.length, payload }, '[dev] FCM disabled — logging only');
    return true; // pretend success in dev
  }
  // Wire firebase-admin or HTTP v1 API here when FCM_ENABLED=true.
  return true;
}

async function sendSms(phone: string, message: string): Promise<boolean> {
  if (env.OTP_PROVIDER !== 'twilio') {
    logger.warn({ phone: '[redacted]', message }, '[dev] SMS provider stub');
    return true;
  }
  // Wire Twilio Messages here in production.
  return true;
}

function renderSmsBody(job: NotificationJob): string {
  // Strictly non-PHI; the link drives the user into the authenticated app.
  switch (job.type) {
    case 'walkin_consent_request':
      return 'A pharmacy is requesting access to your MediLink record. Open the app to approve or decline.';
    case 'rx_ready':
      return 'Your prescription is ready in MediLink. Open the app to view.';
    case 'lab_result_ready':
      return 'A new test result is available in MediLink.';
    case 'imaging_result_ready':
      return 'A new imaging report is available in MediLink.';
    case 'appointment_reminder':
      return 'Reminder: you have an upcoming appointment. Open MediLink for details.';
    default:
      return 'You have a new MediLink notification. Open the app.';
  }
}

export function startNotificationWorker() {
  return new Worker<NotificationJob>(
    'notifications',
    async (job: Job<NotificationJob>) => {
      const data = job.data;
      const targets = await fetchDeliveryTargets(data.recipientAuthUserId);
      if (!targets) {
        logger.warn({ jobId: job.id }, 'notification: recipient not found');
        return;
      }
      const sanitised = sanitisePayload({ ...data.payload, type: data.type });

      const isSmsFallback = data.payload.channel_fallback === 'sms';
      if (isSmsFallback) {
        const sent = await sendSms(targets.phone, renderSmsBody(data));
        await logNotification({
          authUserId: data.recipientAuthUserId, channel: 'sms',
          payloadType: data.type, success: sent, patientId: data.patientId,
          relatedResourceType: data.relatedResourceType,
          relatedResourceId: data.relatedResourceId,
        });
        return;
      }

      const tokens = targets.fcm_tokens ?? [];
      if (tokens.length === 0) {
        await logNotification({
          authUserId: data.recipientAuthUserId, channel: 'fcm',
          payloadType: data.type, success: false, failureReason: 'no_active_device_tokens',
          patientId: data.patientId,
          relatedResourceType: data.relatedResourceType,
          relatedResourceId: data.relatedResourceId,
        });
        return;
      }
      const ok = await sendFcm(tokens, sanitised);
      await logNotification({
        authUserId: data.recipientAuthUserId, channel: 'fcm',
        payloadType: data.type, success: ok, patientId: data.patientId,
        relatedResourceType: data.relatedResourceType,
        relatedResourceId: data.relatedResourceId,
      });
    },
    { connection: bullRedis, concurrency: 10 },
  );
}

/** Walk-in expiry worker — flips consent_requests.status to 'expired' if still pending after 3min. */
export function startWalkinExpiryWorker() {
  return new Worker<{ consentRequestId: string }>(
    'walkin-expiry',
    async (job) => {
      await withSystemRls(async (client) => {
        await client.query(
          `UPDATE consent_requests
           SET status = 'expired', resolved_at = NOW()
           WHERE id = $1 AND status = 'pending'`,
          [job.data.consentRequestId],
        );
      });
    },
    { connection: bullRedis, concurrency: 5 },
  );
}
