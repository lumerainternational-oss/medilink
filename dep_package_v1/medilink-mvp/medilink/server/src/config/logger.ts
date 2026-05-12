import pino from 'pino';
import { env, isProd } from './env.js';

/**
 * Structured logger. In prod, JSON to stdout (consumed by Loki).
 * In dev, pretty-printed. Scrub PII before emitting.
 */
export const logger = pino({
  level: env.LOG_LEVEL,
  transport: isProd ? undefined : { target: 'pino-pretty', options: { colorize: true } },
  redact: {
    paths: [
      'req.headers.authorization',
      'req.headers.cookie',
      '*.cnic',
      '*.cnic_number',
      '*.cnic_hash',
      '*.password',
      '*.password_hash',
      '*.totp_secret_enc',
      '*.fcm_token',
      '*.otp',
      '*.phone',
      '*.email',
      'mr_number',
    ],
    censor: '[REDACTED]',
  },
  base: { service: 'medilink-api' },
});
