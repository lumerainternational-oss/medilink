/**
 * Environment configuration — fail fast on missing or invalid env at boot.
 * Loaded once at startup; treat as immutable.
 */
import { z } from 'zod';

const EnvSchema = z.object({
  NODE_ENV: z.enum(['development', 'test', 'production']).default('development'),
  PORT: z.coerce.number().default(8080),
  LOG_LEVEL: z.enum(['fatal', 'error', 'warn', 'info', 'debug', 'trace']).default('info'),

  DATABASE_URL: z.string().url(),
  AUDIT_DATABASE_URL: z.string().url(),
  REDIS_URL: z.string().url(),

  JWT_ACCESS_SECRET: z.string().min(32),
  JWT_REFRESH_SECRET: z.string().min(32),
  JWT_ACCESS_TTL: z.coerce.number().default(900),
  JWT_REFRESH_TTL: z.coerce.number().default(2592000),
  CONSENT_JWT_SECRET: z.string().min(32),
  RX_JWT_SECRET: z.string().min(32),

  OTP_PROVIDER: z.enum(['console', 'twilio']).default('console'),
  TWILIO_ACCOUNT_SID: z.string().optional(),
  TWILIO_AUTH_TOKEN: z.string().optional(),
  TWILIO_VERIFY_SERVICE_SID: z.string().optional(),

  PKI_PROVIDER: z.enum(['local', 'vault']).default('local'),
  VAULT_ADDR: z.string().url().optional(),
  VAULT_TOKEN: z.string().optional(),
  VAULT_TRANSIT_PATH: z.string().default('transit'),

  S3_ENDPOINT: z.string().url().optional(),
  S3_REGION: z.string().default('pk-lhe-1'),
  S3_ACCESS_KEY: z.string().optional(),
  S3_SECRET_KEY: z.string().optional(),
  S3_BUCKET_UPLOADS: z.string().default('medilink-uploads-dev'),

  CLAMAV_HOST: z.string().default('localhost'),
  CLAMAV_PORT: z.coerce.number().default(3310),
  CLAMAV_ENABLED: z.coerce.boolean().default(false),

  OCR_ENABLED: z.coerce.boolean().default(false),
  OCR_ENDPOINT: z.string().url().optional(),

  FCM_ENABLED: z.coerce.boolean().default(false),
  FCM_SERVICE_ACCOUNT_PATH: z.string().optional(),

  RL_AUTH_PER_MIN: z.coerce.number().default(100),
  RL_READ_PER_MIN: z.coerce.number().default(1000),
  RL_WALKIN_PER_HOUR: z.coerce.number().default(10),
  RL_RX_PER_HOUR: z.coerce.number().default(20),

  WALKIN_EXPIRY_SECONDS: z.coerce.number().default(180),
  WALKIN_TOKEN_TTL_SECONDS: z.coerce.number().default(900),
  RX_DEFAULT_EXPIRY_DAYS: z.coerce.number().default(30),
});

export type AppEnv = z.infer<typeof EnvSchema>;

function loadEnv(): AppEnv {
  // Dev fallback secrets so the scaffold boots out-of-the-box; OVERRIDE IN PROD.
  const defaults = {
    JWT_ACCESS_SECRET: 'dev_only_32_byte_access_secret_xxx_change_me',
    JWT_REFRESH_SECRET: 'dev_only_32_byte_refresh_secret_xxx_change_me',
    CONSENT_JWT_SECRET: 'dev_only_32_byte_consent_secret_xxx_change_me',
    RX_JWT_SECRET: 'dev_only_32_byte_rx_secret_xxx_change_me_now',
  } as const;
  const merged = { ...defaults, ...process.env };
  const parsed = EnvSchema.safeParse(merged);
  if (!parsed.success) {
    // eslint-disable-next-line no-console
    console.error('Invalid environment:', parsed.error.flatten().fieldErrors);
    process.exit(1);
  }
  return parsed.data;
}

export const env = loadEnv();
export const isProd = env.NODE_ENV === 'production';
export const isDev = env.NODE_ENV === 'development';
