/**
 * PostgreSQL connection pool.
 *
 * Two pools:
 *  - `pool`       : medilink_app role; RLS APPLIES; used for all PHI access.
 *  - `auditPool`  : medilink_audit_write role; INSERT-only on audit_logs.
 *
 * Why two pools? medilink_app has no INSERT privilege on audit_logs (NFR-S03).
 * A bug or compromise of the app role cannot mutate audit history.
 */
import pg from 'pg';
import { env } from '../config/env.js';
import { logger } from '../config/logger.js';

const { Pool } = pg;

export const pool = new Pool({
  connectionString: env.DATABASE_URL,
  max: 20,
  idleTimeoutMillis: 30_000,
  connectionTimeoutMillis: 5_000,
});

export const auditPool = new Pool({
  connectionString: env.AUDIT_DATABASE_URL,
  max: 5,
  idleTimeoutMillis: 30_000,
});

pool.on('error', (err) => logger.error({ err }, 'pg pool error'));
auditPool.on('error', (err) => logger.error({ err }, 'audit pool error'));

export async function pingDb(): Promise<boolean> {
  try {
    const { rows } = await pool.query<{ ok: number }>('SELECT 1 AS ok');
    return rows[0]?.ok === 1;
  } catch (e) {
    logger.error({ err: e }, 'db ping failed');
    return false;
  }
}

export async function closeDb(): Promise<void> {
  await Promise.all([pool.end(), auditPool.end()]);
}
