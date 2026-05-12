# MediLink — Architecture Decision Record (Phase 1)

This document captures *why* the scaffold is shaped the way it is. The "what" is in the source.

## ADR-001 — Modular monolith over microservices for v1

**Decision.** One Fastify process exposes 14 modules. Workers run as a *separate* process consuming the same shared database via a constrained DB role.

**Why.**
- Six-engineer team in Sprint 0; coordination cost of microservices kills velocity.
- Cross-module transactions (e.g. `prescriptions + prescription_items + medical_events`) need ACID without a saga framework.
- We retain the *option* to split out high-load modules (notifications, AI, FHIR adapter) by keeping module boundaries clean and never crossing them outside of typed service interfaces.

## ADR-002 — RLS instead of application-layer filtering

**Decision.** Every PHI table has RLS policies that read three session GUCs (`app.actor_role`, `app.actor_patient_id`, `app.actor_provider_id`). The application sets these via `SET LOCAL` inside the transaction via `withRls()`.

**Why.**
- A bug in any module cannot leak PHI — the row is gone before the controller sees it.
- Auditable: policies are version-controlled SQL, reviewed in PRs.
- Performance: the planner can push predicates down; we add covering indexes on the join columns used by policies.

**Risks mitigated.**
- *GUC leakage across pool checkouts.* SET LOCAL clears on COMMIT/ROLLBACK; a pool-leak unit test (`tests/rls.test.ts`) is gating in CI.
- *System jobs needing full access.* `withSystemRls()` is a single, audited code path; every call site is grep-able.

## ADR-003 — Two DB roles (app + audit_write)

**Decision.** `medilink_app` has CRUD on PHI but no INSERT on `audit_logs`. A second role, `medilink_audit_write`, has INSERT-only on `audit_logs`. The application opens a separate small pool for it.

**Why.**
- Compromise of the application role cannot retroactively rewrite the audit trail.
- The audit pool has 5 connections; a write storm there does not starve the API.

## ADR-004 — Vault transit for prescription signing

**Decision.** Doctor private keys live in HashiCorp Vault transit engine and never leave. The API sends canonical payloads to `transit/sign/<key>`, receives a signature, embeds it in a JWT for the QR.

**Why.**
- NFR-S05 mandates non-repudiation of e-prescriptions.
- Pharmacies verify offline using the *public* key bundle they cache weekly; revocation works via a CRL distributed in the same bundle. A post-sync revocation check (FR-18) closes the gap for offline dispenses.
- Dev experience preserved via `PKI_PROVIDER=local` which stores a generated key in Redis. Clearly marked NEVER FOR PROD.

## ADR-005 — BullMQ over Bull

**Decision.** BullMQ 5.x for queues; pino for logging (replaces winston in v3.2.2 of the SDD).

**Why.**
- BullMQ has typed workers, idempotent jobIds, and better DX with TypeScript.
- pino is 2-5x faster than winston and natively supports JSON-to-Loki.

## ADR-006 — Three consent token types in one table

**Decision.** `consent_grants` carries all three scopes (`full`, `order`, `walkin`) via a discriminated row. RLS policies on PHI tables join on this table; revocation is a single `UPDATE revoked_at` and *instantly* propagates because the next query just doesn't return the row.

**Why.**
- Three separate tables would mean three separate RLS join paths and a much higher chance of a policy being inconsistent across PHI tables.
- The token JWT carries enough context (`scope`, `pat`, `prv`, `res`) for the API to validate without joining on every request; the table is the source of truth for revocation.

## ADR-007 — Walk-in consent: pull, not push

**Decision.** Pharmacist initiates a `consent_request` row (NOT a token yet). System fires FCM to patient. Patient acts → mints the actual `walkin`-scope consent grant with a 15-minute TTL.

**Why.**
- FR-05c explicitly requires patient-side approval before any PHI is shared.
- The 3-minute expiry on the request + 10s SMS fallback handles edge cases (push throttled, device offline) without ever sharing PHI in the SMS body itself (FR-44b).
- Role-specific masked message ("This patient has X active prescriptions...") gives the pharmacist enough signal to wait without leaking PHI.

## ADR-008 — Drizzle ORM, raw SQL for hot paths

**Decision.** The current code uses raw `pg` queries throughout; the `drizzle-orm` dependency is in place for typed schema authoring (`drizzle-kit`) and admin / non-hot-path reads in Phase 2.

**Why.**
- Hot paths (prescription issue, walk-in, timeline) benefit from hand-rolled SQL with explicit index hints.
- Drizzle's `pgPolicy()` lets us co-locate RLS policy definitions next to schema in Phase 2 without losing performance.

## ADR-009 — No browser storage for refresh tokens

**Decision.** Admin portal stores only the *access* token in localStorage. Refresh tokens flow only on mobile (Expo SecureStore / Keychain) where they're hardware-backed.

**Why.**
- XSS in a browser context can read localStorage; we accept short-lived (15min) access token risk but not long-lived refresh token risk.
- Admin sessions are short; users re-OTP on expiry. Acceptable trade-off for an internal tool.

## What was deliberately deferred to Phase 2+

| Capability                          | Phase | Reason                                  |
| ----------------------------------- | ----- | --------------------------------------- |
| FHIR R4 adapter (Medplum)           | 2     | Outside MVP; needs payer integration   |
| Cornerstone DICOM viewer            | 2     | Imaging Phase                          |
| AI medical chatbot                  | 4     | Needs Phase 3 data baseline + ethics review |
| Insurance / payments                | 3     | Pricing strategy not yet locked        |
| OpenTelemetry distributed tracing   | 2     | pino + Loki adequate at <50 RPS in v1  |
| Multi-region active-active          | 3     | Single-region warm-DR fits NFR-A02 (99.5%) |
