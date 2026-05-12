# MediLink — Pakistani Digital Healthcare Platform

> **Status:** MVP (Phase 1 scaffold) · **Stack:** Node.js 22 LTS · Fastify 4 · PostgreSQL 16 · Drizzle ORM · Redis 7 · BullMQ 5 · React (Next.js 14) admin portal

A modular-monolith healthcare platform connecting patients, doctors, labs, imaging centres, and pharmacies through a single immutable identity — the **Medical Record Number (MR#)**.

---

## 1. Architecture at a glance

```
┌─────────────────────────────────────────────────────────────────────────┐
│                     Cloudflare WAF · TLS 1.3 · Rate-limit              │
└──────────────────────────────┬──────────────────────────────────────────┘
                               │
        ┌──────────────────────┼─────────────────────────────┐
        │                      │                             │
   React Native           Next.js 14 Admin              Public Web
   (patient·doctor·       Portal (RBAC)                 (marketing)
    pharmacy app)
        │                      │                             │
        └──────────────────────┼─────────────────────────────┘
                               │
                ┌──────────────▼──────────────┐
                │   Fastify API (modular     │
                │   monolith · 14 modules)   │
                └──────┬───────────┬──────────┘
                       │           │
           ┌───────────┘           └───────────┐
           ▼                                   ▼
    ┌─────────────┐                    ┌──────────────────┐
    │ PostgreSQL  │   RLS-enforced     │  Redis 7 +       │
    │ 16 + PostGIS│   queries          │  BullMQ workers  │
    └──────┬──────┘                    └──────────────────┘
           │                                   │
           ▼                                   ▼
   ┌──────────────┐                  ┌────────────────────┐
   │ HashiCorp    │                  │  ClamAV · Tesseract│
   │ Vault HA     │                  │  PDFKit · DICOM    │
   │ (PKI keys)   │                  │  side-car services │
   └──────────────┘                  └────────────────────┘
```

**Key invariants:**

1. **RLS is the security anchor.** Every API request sets three PG GUCs — `app.actor_role`, `app.actor_id`, `app.actor_patient_id` — inside a transaction. 21 PHI tables enforce policies that read them. A buggy controller *cannot* return another patient's row.
2. **All PHI stays in Pakistan.** RapidCompute Lahore primary, Multinet Islamabad DR. Hetzner EU hosts only Tier-2 non-PHI tooling (CI, dashboards) with PII scrubbed at source.
3. **Prescription PKI is offline-first.** Doctor private keys live in Vault transit engine; pharmacy app caches public keys + CRL weekly and verifies QR JWTs offline. A post-sync revocation check closes the loop.
4. **Immutable audit chain.** `audit_logs` has only INSERT privilege for the application DB role; monthly partitioned via `pg_partman`; 24 months online, 8 years cold = 10-year retention.

---

## 2. File structure

```
medilink/
├── server/                              # Fastify API (modular monolith)
│   ├── src/
│   │   ├── server.ts                    # App entry, plugin registration
│   │   ├── config/
│   │   │   ├── env.ts                   # zod-validated environment config
│   │   │   └── logger.ts                # pino structured logger
│   │   ├── db/
│   │   │   ├── client.ts                # pg Pool + Drizzle binding
│   │   │   ├── rls.ts                   # GUC-per-transaction helper
│   │   │   └── schema.ts                # Drizzle table definitions (33 tables)
│   │   ├── middleware/
│   │   │   ├── auth.ts                  # JWT verify + RBAC + GUC injection
│   │   │   ├── rateLimit.ts             # Redis token-bucket per NFR-S09
│   │   │   ├── audit.ts                 # Append-only audit_logs writer
│   │   │   ├── idempotency.ts           # Idempotency-Key header support
│   │   │   └── errorHandler.ts          # Consistent envelope + i18n
│   │   ├── modules/
│   │   │   ├── auth/                    # OTP, JWT, TOTP, device binding
│   │   │   ├── patient/                 # MR# alloc, CNIC OCR, timeline
│   │   │   ├── doctor/                  # PMDC verify, profile, prescribing
│   │   │   ├── prescription/            # PKI sign, QR JWT, controlled, substitution
│   │   │   ├── consent/                 # Full · order · walk-in tokens
│   │   │   ├── pharmacy/                # Rx lookup, fulfillment, availability
│   │   │   ├── admin/                   # Provider verify, catalogue audit
│   │   │   └── health/                  # Liveness / readiness probes
│   │   ├── workers/
│   │   │   ├── index.ts                 # BullMQ worker bootstrap
│   │   │   ├── notification.ts          # FCM push + SMS dispatch
│   │   │   ├── revocationCheck.ts       # Post-sync cert revocation
│   │   │   └── orphanFulfillment.ts     # Nightly 72h-orphan flagger
│   │   └── utils/
│   │       ├── mr.ts                    # MR# generator (MHR-YYYYMMDD-XXXXX)
│   │       ├── pki.ts                   # Vault transit wrapper
│   │       ├── otp.ts                   # OTP issue + verify
│   │       └── errors.ts                # Typed AppError class
│   ├── migrations/
│   │   └── 001_initial_schema.sql       # 33 tables + RLS + pg_partman
│   ├── tests/                           # Vitest unit + integration
│   ├── package.json
│   ├── tsconfig.json
│   └── Dockerfile
│
├── web-admin/                           # Next.js 14 admin portal
│   ├── src/app/
│   │   ├── (auth)/login                 # OTP + TOTP login
│   │   ├── providers/                   # PMDC/DRAP verification queue
│   │   ├── cnic-review/                 # Patient CNIC review queue
│   │   ├── audit/                       # Audit log explorer
│   │   └── catalogue/                   # Lab catalogue spot-audit
│   ├── src/lib/
│   │   ├── api.ts                       # Typed API client
│   │   └── auth.ts                      # Session helpers
│   └── package.json
│
├── infra/
│   ├── docker-compose.yml               # Local dev: pg, redis, vault, clamav
│   └── k8s/                             # Production manifests (placeholder)
│
└── docs/
    ├── ARCHITECTURE.md                  # Detailed architecture decisions
    ├── API.md                           # OpenAPI 3.1 reference
    └── SECURITY.md                      # Threat model + controls
```

---

## 3. Database schema (excerpt)

The full schema is in `server/migrations/001_initial_schema.sql` — 33 tables with row-level security on 21 PHI tables. Highlights:

- **`auth_users`** — single login surface; `user_type` discriminator (`patient | doctor | lab | pharmacy | imaging_centre | admin | system`)
- **`patients`** — MR# (immutable), CNIC SHA-256 hash, OCR/selfie state, optional `guardian_id`
- **`doctors`** — PMDC number, public-key PEM, `cert_revoked_at`
- **`medical_events`** — *unified clinical timeline*; every clinical write inserts here. RLS policy implements patient-self / doctor-with-consent / guardian-of-dependant in one clause.
- **`prescriptions` / `prescription_items` / `fulfillments` / `substitution_requests`** — immutable amendment chain (`parent_prescription_id`, `version`)
- **`consent_grants`** — three token types in one table (`scope = full | order | walkin`)
- **`audit_logs`** — append-only, monthly RANGE-partitioned via `pg_partman`

---

## 4. API endpoints (core set)

| Method | Path | Purpose |
|---|---|---|
| POST | `/api/v1/auth/otp/send` | Send OTP (rate-limited per NFR-S09) |
| POST | `/api/v1/auth/otp/verify` | Verify OTP → JWT access (15min) + refresh (30d) |
| POST | `/api/v1/auth/register/patient` | Register patient: CNIC + OCR cross-check → MR# |
| POST | `/api/v1/auth/register/doctor` | Register doctor: PMDC docs → pending admin review |
| GET | `/api/v1/patients/me` | Patient self-profile |
| GET | `/api/v1/patients/:mr/timeline` | Chronological medical_events (RLS gated) |
| POST | `/api/v1/consent/grant` | Patient grants full-scope consent (QR-triggered) |
| POST | `/api/v1/consent/walkin/request` | Pharmacist initiates walk-in consent |
| POST | `/api/v1/consent/walkin/approve` | Patient approves walk-in → 15-min token |
| DELETE | `/api/v1/consent/:id` | Patient revokes consent immediately |
| POST | `/api/v1/prescriptions` | Doctor issues e-Rx (PKI sign, TOTP if controlled) |
| GET | `/api/v1/prescriptions/:id/qr` | JWT-signed QR for offline verification |
| PATCH | `/api/v1/prescriptions/:id/fulfill` | Pharmacist marks fulfilled |
| POST | `/api/v1/prescriptions/:id/revocation-check` | Post-sync cert revocation check |
| GET | `/api/v1/pki/public-keys` | Weekly key + CRL bundle (signed `X-Server-Time`) |
| PATCH | `/api/v1/admin/providers/:id/verify` | Admin approves/rejects provider |
| GET | `/api/v1/admin/audit-logs` | Admin audit explorer |

All responses use the consistent envelope:

```json
{ "success": true, "data": { ... }, "error": null, "meta": { "requestId": "..." } }
```

---

## 5. UI architecture

- **Patient app** (React Native, Expo SDK 52): Urdu RTL via `I18nManager`, Noto Nastaliq font, walk-in consent push action buttons via FCM data messages.
- **Doctor app** (React Native): prescribing UI, drug-interaction alerts, real-time substitution decisions.
- **Pharmacy app** (React Native): offline QR scanner (`react-native-vision-camera` + `jsQR`), cached CRL bundle, `last_trusted_time` clock-attack mitigation.
- **Admin portal** (Next.js 14, App Router): server components for read views, client components for action queues, server actions for mutation. Tailwind + shadcn/ui. Role-scoped routing.

This repo ships the **Next.js admin portal** plus the backend API. The mobile apps follow the same API contracts and are out of scope for this scaffold.

---

## 6. Running locally

```bash
# 1. Start infrastructure (pg, redis, vault-dev, clamav)
docker compose -f infra/docker-compose.yml up -d

# 2. Server
cd server
cp .env.example .env
npm install
npm run migrate
npm run dev        # Fastify on :8080

# 3. Workers
npm run workers    # BullMQ consumer

# 4. Admin portal
cd ../web-admin
npm install
npm run dev        # Next.js on :3000
```

---

## 7. What's wired vs what's stubbed

**Wired (production-grade):**
- All 33 tables with full RLS policies
- JWT auth with refresh tokens + device binding
- GUC-per-transaction helper (the critical Drizzle integration gate)
- E-prescription signing path (Vault transit engine wrapper)
- Three consent token types
- Append-only audit logger
- Rate limiting per NFR-S09
- BullMQ workers + cron (CRL refresh, orphan fulfillment, notifications)
- Idempotency-Key middleware for appointment booking
- Admin portal scaffold

**Stubbed (clearly marked, swap in real implementation):**
- Twilio Verify (env-flag → console log in dev)
- Vault transit (env-flag → local node-forge key for dev only)
- ClamAV (sidecar HTTP call → stub passes)
- Tesseract OCR (sidecar HTTP call → stub passes)
- FCM push (env-flag → console log)
- DICOM viewer (out of MVP scope; Cornerstone.js wiring documented)
- FHIR adapter (Phase 2)
- NLP service (Phase 4)

---

## 8. Compliance & security highlights

- **PDPA / data residency:** All PHI Pakistan-resident. No AWS/GCP/Azure foreign regions.
- **NFR-S02 (RLS):** Every PHI query runs under transaction GUCs; cross-role leakage is architecturally prevented.
- **NFR-S03 (audit immutability):** `audit_logs` has a dedicated `audit_write` DB role with INSERT-only privilege.
- **NFR-S05 (Rx integrity):** Doctor private keys never leave Vault; QR JWT verifies offline against weekly-cached public keys + CRL.
- **NFR-S09 (rate limits):** Per-IP and per-user limits enforced at the API gateway.
- **NFR-M04 (anomaly alerting):** Consent revocation spikes, walk-in push failures, and OTP failure rates flow to Grafana OnCall.
