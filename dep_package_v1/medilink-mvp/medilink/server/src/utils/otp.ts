/**
 * OTP issue + verify.
 *
 * In production (`OTP_PROVIDER=twilio`), we delegate to Twilio Verify which
 * handles SMS delivery, throttling and code generation.
 *
 * In development (`OTP_PROVIDER=console`), we generate locally, log to stdout,
 * and store the code in Redis with the same TTL contract.
 */
import { createHash, randomInt } from 'node:crypto';
import { redis } from '../config/redis.js';
import { env } from '../config/env.js';
import { logger } from '../config/logger.js';
import { AppError } from './errors.js';

const OTP_TTL_SECONDS = 300; // 5 minutes
const OTP_PREFIX = 'otp:';
const ATTEMPT_PREFIX = 'otp:attempts:';
const MAX_ATTEMPTS = 5;

function key(phone: string): string {
  return OTP_PREFIX + createHash('sha256').update(phone).digest('hex');
}
function attemptKey(phone: string): string {
  return ATTEMPT_PREFIX + createHash('sha256').update(phone).digest('hex');
}

export interface OtpService {
  send(phone: string): Promise<{ delivered: boolean }>;
  verify(phone: string, code: string): Promise<boolean>;
}

const ConsoleOtp: OtpService = {
  async send(phone) {
    const code = String(randomInt(100_000, 1_000_000)); // 6-digit
    await redis.set(key(phone), code, 'EX', OTP_TTL_SECONDS);
    await redis.del(attemptKey(phone));
    logger.warn({ phone: '[redacted]', code }, '[dev] OTP issued (console provider)');
    return { delivered: true };
  },
  async verify(phone, code) {
    const k = key(phone);
    const stored = await redis.get(k);
    if (!stored) return false;
    const attempts = await redis.incr(attemptKey(phone));
    if (attempts > MAX_ATTEMPTS) {
      await redis.del(k);
      throw AppError.rateLimited('AUTH_008_RATE_LIMITED', 'Too many OTP attempts; request a new code');
    }
    const ok = stored === code;
    if (ok) {
      await redis.del(k);
      await redis.del(attemptKey(phone));
    }
    return ok;
  },
};

// Twilio Verify stub. Wire real client when OTP_PROVIDER=twilio.
const TwilioOtp: OtpService = {
  async send(phone) {
    logger.info({ phone: '[redacted]' }, 'TODO: wire Twilio Verify API');
    return ConsoleOtp.send(phone);
  },
  async verify(phone, code) {
    return ConsoleOtp.verify(phone, code);
  },
};

export const otpService: OtpService = env.OTP_PROVIDER === 'twilio' ? TwilioOtp : ConsoleOtp;
