/**
 * RLS helper — the security anchor.
 *
 * Every PHI query MUST run through `withRls()`. It opens a transaction,
 * sets the three actor GUCs with SET LOCAL (so they auto-clear on COMMIT/ROLLBACK
 * and CANNOT leak to the next checked-out connection), runs your callback,
 * and commits.
 *
 * If actor.role is missing, the connection is set to a closed-world state where
 * RLS policies will return zero rows — failing closed.
 *
 * Phase 0 verification gate (Dev Plan §B2.0a): a pool-leak test verifies that
 * a connection returned to the pool after withRls() does NOT carry GUCs into
 * the next checkout.
 */
import type { PoolClient, QueryResult, QueryResultRow } from 'pg';
import { pool, auditPool } from './client.js';

export type ActorRole =
  | 'patient'
  | 'doctor'
  | 'lab'
  | 'pharmacy'
  | 'imaging_centre'
  | 'admin'
  | 'system';

export interface Actor {
  role: ActorRole;
  authUserId: string;           // auth_users.id
  patientId?: string;            // patients.id (when role='patient')
  providerId?: string;           // doctors.id / labs.id / pharmacies.id / imaging_centres.id
  requestId?: string;
}

/**
 * Run `fn` inside a transaction with SET LOCAL app.* GUCs.
 * Returns whatever `fn` returns; throws if `fn` throws (transaction rolled back).
 */
export async function withRls<T>(actor: Actor, fn: (client: PoolClient) => Promise<T>): Promise<T> {
  const client = await pool.connect();
  try {
    await client.query('BEGIN');
    // SET LOCAL = transaction-scoped; cleared on COMMIT/ROLLBACK; safe with pooling.
    await client.query(
      `SELECT
         set_config('app.actor_role',        $1, true),
         set_config('app.actor_id',          $2, true),
         set_config('app.actor_patient_id',  $3, true),
         set_config('app.actor_provider_id', $4, true),
         set_config('app.request_id',        $5, true)`,
      [
        actor.role,
        actor.authUserId,
        actor.patientId ?? '',
        actor.providerId ?? '',
        actor.requestId ?? '',
      ],
    );
    const result = await fn(client);
    await client.query('COMMIT');
    return result;
  } catch (err) {
    await client.query('ROLLBACK').catch(() => {});
    throw err;
  } finally {
    client.release();
  }
}

/**
 * Convenience: a system actor with full power (e.g. for boot-time jobs, queue
 * consumers, scheduled cron). Use sparingly and audit every call site.
 */
export async function withSystemRls<T>(
  fn: (client: PoolClient) => Promise<T>,
  requestId?: string,
): Promise<T> {
  return withRls(
    { role: 'system', authUserId: '00000000-0000-0000-0000-000000000000', requestId },
    fn,
  );
}

/**
 * Audit-log insert helper — uses the separate audit_write pool.
 * The application role cannot INSERT into audit_logs by design.
 */
export interface AuditEntry {
  actorId?: string;
  actorRole: string;
  action: string;
  resourceType?: string;
  resourceId?: string;
  patientId?: string;
  ip?: string;
  userAgent?: string;
  requestId?: string;
  metadata?: Record<string, unknown>;
}

export async function writeAudit(entry: AuditEntry): Promise<void> {
  await auditPool.query(
    `INSERT INTO audit_logs
      (actor_id, actor_role, action, resource_type, resource_id,
       patient_id, ip, user_agent, request_id, metadata)
     VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10)`,
    [
      entry.actorId ?? null,
      entry.actorRole,
      entry.action,
      entry.resourceType ?? null,
      entry.resourceId ?? null,
      entry.patientId ?? null,
      entry.ip ?? null,
      entry.userAgent ?? null,
      entry.requestId ?? null,
      entry.metadata ? JSON.stringify(entry.metadata) : null,
    ],
  );
}

/**
 * Typed query helper. Use as `await q<RowType>(client, sql, params)`.
 */
export async function q<R extends QueryResultRow = QueryResultRow>(
  client: PoolClient,
  sql: string,
  params?: unknown[],
): Promise<QueryResult<R>> {
  return client.query<R>(sql, params as unknown[] | undefined);
}
