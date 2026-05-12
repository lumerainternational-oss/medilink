/**
 * Audit middleware — appends a row to audit_logs after every PHI route succeeds.
 *
 * Uses the separate `audit_write` connection so the application DB role has no
 * INSERT privilege on audit_logs (NFR-S03 immutability).
 *
 * Per-route handlers also call `writeAudit({ ... })` directly for important
 * security events (consent_revoked, prescription_signed, etc) so the audit
 * trail is dual-write: route-level (broad) + action-level (precise).
 */
import type { FastifyInstance } from 'fastify';
import { writeAudit } from '../db/rls.js';
import { logger } from '../config/logger.js';

const AUDITED_PREFIXES = [
  '/api/v1/patients',
  '/api/v1/prescriptions',
  '/api/v1/consent',
  '/api/v1/lab-orders',
  '/api/v1/imaging-orders',
  '/api/v1/admin',
];

function shouldAudit(path: string): boolean {
  return AUDITED_PREFIXES.some((p) => path.startsWith(p));
}

export function registerAuditHook(app: FastifyInstance): void {
  app.addHook('onResponse', async (req, reply) => {
    try {
      if (!req.actor || !shouldAudit(req.url) || reply.statusCode >= 400) return;
      await writeAudit({
        actorId: req.actor.authUserId,
        actorRole: req.actor.role,
        action: `${req.method} ${req.routeOptions.url ?? req.url}`,
        resourceType: null as unknown as undefined,
        resourceId: undefined,
        patientId: req.actor.patientId,
        ip: req.ip,
        userAgent: String(req.headers['user-agent'] ?? ''),
        requestId: req.id,
        metadata: { status: reply.statusCode },
      });
    } catch (e) {
      // Audit MUST NOT take the request down, but we log loudly.
      logger.error({ err: e, requestId: req.id }, 'audit write failed');
    }
  });
}
