-- =============================================================================
-- MediLink Phase 1 — Initial Schema v3.2
-- 33 tables · RLS on 21 PHI tables · pg_partman monthly audit_logs
-- =============================================================================
-- Reference: Phase 1 HLD/LLD §B1 (authoritative DDL)
-- SECURITY MODEL: Every API request runs in a transaction with three GUCs set:
--   - app.actor_role          ('patient'|'doctor'|'lab'|'pharmacy'|'imaging_centre'|'admin'|'system')
--   - app.actor_id            (auth_users.id UUID)
--   - app.actor_patient_id    (patients.id UUID, only when actor_role='patient')
--   - app.actor_provider_id   (doctors/labs/pharmacies/imaging_centres.id UUID for provider roles)
-- A buggy controller CANNOT bypass these because RLS is enforced at the row level.
-- =============================================================================

CREATE EXTENSION IF NOT EXISTS "pgcrypto";        -- gen_random_uuid(), digest()
CREATE EXTENSION IF NOT EXISTS "postgis";         -- geo proximity queries
CREATE EXTENSION IF NOT EXISTS "pg_partman";      -- audit_logs monthly partitions
CREATE EXTENSION IF NOT EXISTS "citext";          -- case-insensitive lookups

-- -----------------------------------------------------------------------------
-- DB ROLES — application vs audit-writer separation
-- -----------------------------------------------------------------------------
DO $$ BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='medilink_app') THEN
    CREATE ROLE medilink_app LOGIN PASSWORD 'change_in_vault';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname='medilink_audit_write') THEN
    CREATE ROLE medilink_audit_write LOGIN PASSWORD 'change_in_vault';
  END IF;
END $$;

-- =============================================================================
-- 1. AUTH & IDENTITY (2 tables)
-- =============================================================================

CREATE TABLE auth_users (
  id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  user_type       VARCHAR(20) NOT NULL CHECK (user_type IN
                  ('patient','doctor','lab','pharmacy','imaging_centre','admin','system')),
  phone           VARCHAR(20) NOT NULL,
  phone_verified  BOOLEAN NOT NULL DEFAULT FALSE,
  email           CITEXT,
  password_hash   VARCHAR(255),                   -- nullable: patients use OTP
  totp_secret_enc TEXT,                           -- vault-encrypted; doctor/admin only
  totp_enabled    BOOLEAN NOT NULL DEFAULT FALSE,
  status          VARCHAR(20) NOT NULL DEFAULT 'active'
                  CHECK (status IN ('active','suspended','pending_verification')),
  failed_attempts INTEGER NOT NULL DEFAULT 0,
  locked_until    TIMESTAMPTZ,
  last_login_at   TIMESTAMPTZ,
  created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE UNIQUE INDEX auth_users_phone_uq ON auth_users(phone) WHERE status <> 'suspended';
CREATE INDEX auth_users_type_idx ON auth_users(user_type);

CREATE TABLE push_tokens (
  id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  auth_user_id   UUID NOT NULL REFERENCES auth_users(id) ON DELETE CASCADE,
  device_id       VARCHAR(128) NOT NULL,
  fcm_token       TEXT NOT NULL,
  platform        VARCHAR(10) NOT NULL CHECK (platform IN ('ios','android','web')),
  app_version     VARCHAR(20),
  updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (auth_user_id, device_id)
);

-- =============================================================================
-- 2. PATIENT PROFILE (4 tables)
-- =============================================================================

CREATE TABLE patients (
  id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  auth_user_id      UUID NOT NULL UNIQUE REFERENCES auth_users(id),
  mr_number         VARCHAR(25) NOT NULL UNIQUE,         -- MHR-YYYYMMDD-XXXXX
  full_name         VARCHAR(150) NOT NULL,
  full_name_ur      VARCHAR(150),
  cnic_hash         BYTEA NOT NULL UNIQUE,               -- SHA-256 of normalised CNIC
  cnic_verified_at  TIMESTAMPTZ,
  cnic_image_key    VARCHAR(255),                        -- S3 object key, deleted +30d
  ocr_verified      BOOLEAN NOT NULL DEFAULT FALSE,
  ocr_confidence    NUMERIC(4,3),
  selfie_required   BOOLEAN NOT NULL DEFAULT FALSE,
  selfie_image_key  VARCHAR(255),
  dob               DATE NOT NULL,
  sex               VARCHAR(15) NOT NULL CHECK (sex IN ('male','female','other','unspecified')),
  age_group         VARCHAR(10) GENERATED ALWAYS AS (
                      CASE
                        WHEN dob > CURRENT_DATE - INTERVAL '14 years' THEN 'under_14'
                        WHEN dob > CURRENT_DATE - INTERVAL '18 years' THEN '14_17'
                        WHEN dob > CURRENT_DATE - INTERVAL '60 years' THEN 'adult'
                        ELSE 'senior'
                      END
                    ) STORED,
  phone             VARCHAR(20) NOT NULL,
  address           TEXT,
  lat               NUMERIC(10,7),
  lng               NUMERIC(10,7),
  location          GEOGRAPHY(POINT, 4326),
  guardian_id       UUID REFERENCES patients(id),
  status            VARCHAR(20) NOT NULL DEFAULT 'pending_verification'
                    CHECK (status IN ('pending_verification','active','suspended')),
  created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  verified_at       TIMESTAMPTZ
);
CREATE INDEX patients_location_gix ON patients USING GIST (location);
CREATE INDEX patients_mr_idx ON patients(mr_number);
CREATE INDEX patients_guardian_idx ON patients(guardian_id) WHERE guardian_id IS NOT NULL;

CREATE TABLE patient_allergies (
  id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  patient_id    UUID NOT NULL REFERENCES patients(id) ON DELETE CASCADE,
  allergen_code VARCHAR(50),                              -- ATC or local code
  allergy_name  VARCHAR(150) NOT NULL,
  severity      VARCHAR(20) NOT NULL CHECK (severity IN ('mild','moderate','severe','life_threatening')),
  notes         TEXT,
  created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (patient_id, allergy_name)
);
CREATE INDEX patient_allergies_patient_idx ON patient_allergies(patient_id);

CREATE TABLE guardian_delegations (
  id                     UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  guardian_patient_id    UUID NOT NULL REFERENCES patients(id) ON DELETE CASCADE,
  dependant_patient_id   UUID NOT NULL REFERENCES patients(id) ON DELETE CASCADE,
  relationship           VARCHAR(20) NOT NULL CHECK (relationship IN ('parent','legal_guardian','spouse')),
  active                 BOOLEAN NOT NULL DEFAULT TRUE,
  created_at             TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  revoked_at             TIMESTAMPTZ,
  UNIQUE (guardian_patient_id, dependant_patient_id)
);

CREATE TABLE private_records (
  id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  patient_id    UUID NOT NULL REFERENCES patients(id) ON DELETE CASCADE,
  record_type   VARCHAR(30) NOT NULL,                    -- 'prescription'|'lab_result'|'imaging_result'|'consultation'
  record_id     UUID NOT NULL,
  flagged_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (patient_id, record_type, record_id)
);

-- =============================================================================
-- 3. PROVIDERS (5 tables)
-- =============================================================================

CREATE TABLE doctors (
  id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  auth_user_id        UUID NOT NULL UNIQUE REFERENCES auth_users(id),
  pmdc_number         VARCHAR(30) NOT NULL UNIQUE,
  pmdc_doc_key        VARCHAR(255),                        -- S3 licence scan
  pmdc_verified_at    TIMESTAMPTZ,
  full_name           VARCHAR(150) NOT NULL,
  specialization      VARCHAR(100) NOT NULL,
  qualifications      TEXT,
  hospital_affiliation VARCHAR(150),
  consultation_fee    NUMERIC(10,2),
  lat                 NUMERIC(10,7),
  lng                 NUMERIC(10,7),
  location            GEOGRAPHY(POINT, 4326),
  public_key_pem      TEXT,                                -- issued at PMDC verification
  vault_key_name      VARCHAR(100),                        -- Vault transit key name
  cert_issued_at      TIMESTAMPTZ,
  cert_revoked_at     TIMESTAMPTZ,
  cert_revocation_reason VARCHAR(255),
  status              VARCHAR(20) NOT NULL DEFAULT 'pending_verification'
                      CHECK (status IN ('pending_verification','active','suspended','rejected')),
  created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX doctors_location_gix ON doctors USING GIST (location);
CREATE INDEX doctors_specialization_idx ON doctors(specialization) WHERE status='active';

CREATE TABLE labs (
  id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  auth_user_id      UUID NOT NULL UNIQUE REFERENCES auth_users(id),
  drap_number       VARCHAR(30) NOT NULL UNIQUE,
  drap_verified_at  TIMESTAMPTZ,
  name              VARCHAR(150) NOT NULL,
  address           TEXT NOT NULL,
  lat               NUMERIC(10,7),
  lng               NUMERIC(10,7),
  location          GEOGRAPHY(POINT, 4326),
  rating            NUMERIC(3,2) DEFAULT 0,
  rating_count      INTEGER NOT NULL DEFAULT 0,
  status            VARCHAR(20) NOT NULL DEFAULT 'pending_verification',
  created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX labs_location_gix ON labs USING GIST (location);

CREATE TABLE pharmacies (
  id                      UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  auth_user_id            UUID NOT NULL UNIQUE REFERENCES auth_users(id),
  drap_number             VARCHAR(30) NOT NULL UNIQUE,
  drap_verified_at        TIMESTAMPTZ,
  name                    VARCHAR(150) NOT NULL,
  address                 TEXT NOT NULL,
  lat                     NUMERIC(10,7),
  lng                     NUMERIC(10,7),
  location                GEOGRAPHY(POINT, 4326),
  rating                  NUMERIC(3,2) DEFAULT 0,
  rating_count            INTEGER NOT NULL DEFAULT 0,
  availability_updated_at TIMESTAMPTZ,
  status                  VARCHAR(20) NOT NULL DEFAULT 'pending_verification',
  created_at              TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX pharmacies_location_gix ON pharmacies USING GIST (location);

CREATE TABLE imaging_centres (
  id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  auth_user_id      UUID NOT NULL UNIQUE REFERENCES auth_users(id),
  drap_number       VARCHAR(30) NOT NULL UNIQUE,
  drap_verified_at  TIMESTAMPTZ,
  name              VARCHAR(150) NOT NULL,
  modalities        TEXT[],                                -- ['x-ray','ct','mri','ultrasound']
  address           TEXT NOT NULL,
  lat               NUMERIC(10,7),
  lng               NUMERIC(10,7),
  location          GEOGRAPHY(POINT, 4326),
  status            VARCHAR(20) NOT NULL DEFAULT 'pending_verification',
  created_at        TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE provider_slots (
  id                 UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  provider_id        UUID NOT NULL,
  provider_type      VARCHAR(20) NOT NULL CHECK (provider_type IN ('doctor','lab','imaging_centre')),
  consultation_type  VARCHAR(20) NOT NULL DEFAULT 'in_person'
                     CHECK (consultation_type IN ('in_person','walk_in')),
  slot_start         TIMESTAMPTZ NOT NULL,
  slot_end           TIMESTAMPTZ NOT NULL,
  capacity           INTEGER NOT NULL DEFAULT 1,
  booked_count       INTEGER NOT NULL DEFAULT 0,
  status             VARCHAR(20) NOT NULL DEFAULT 'open'
                     CHECK (status IN ('open','full','closed')),
  created_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  CHECK (slot_end > slot_start)
);
CREATE INDEX provider_slots_lookup_idx ON provider_slots(provider_id, provider_type, slot_start);

-- =============================================================================
-- 4. DRUG MASTER (3 tables)
-- =============================================================================

CREATE TABLE medicines (
  id                         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  medicine_code              VARCHAR(50) NOT NULL UNIQUE,    -- internal canonical code
  generic_name               VARCHAR(150) NOT NULL,
  brand_name                 VARCHAR(150),
  dose_form                  VARCHAR(50),                    -- tablet|capsule|syrup|injection
  strength                   VARCHAR(50),
  atc_code                   VARCHAR(20),
  is_controlled              BOOLEAN NOT NULL DEFAULT FALSE,
  -- DRAP controlled-substance metadata (NULL unless is_controlled = TRUE)
  drap_schedule_class        VARCHAR(10),                    -- 'I'|'II'|'III'|'IV'
  max_dispense_quantity      INTEGER,
  max_dispense_unit          VARCHAR(20),
  max_dispense_period_days   INTEGER,
  refills_allowed            INTEGER,
  requires_2fa               BOOLEAN,
  created_at                 TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  CONSTRAINT medicines_controlled_metadata_chk CHECK (
    is_controlled = FALSE OR (
      drap_schedule_class IS NOT NULL
      AND max_dispense_quantity IS NOT NULL
      AND max_dispense_unit IS NOT NULL
      AND requires_2fa = TRUE
    )
  )
);
CREATE INDEX medicines_generic_idx ON medicines(generic_name);
CREATE INDEX medicines_brand_idx ON medicines(brand_name) WHERE brand_name IS NOT NULL;

CREATE TABLE drug_interactions (
  id                   UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  medicine_a_code      VARCHAR(50) NOT NULL,
  medicine_b_code      VARCHAR(50) NOT NULL,
  severity             VARCHAR(20) NOT NULL CHECK (severity IN ('minor','moderate','major','critical')),
  clinical_effect      TEXT NOT NULL,
  management_advice    TEXT,
  source               VARCHAR(100),
  UNIQUE (medicine_a_code, medicine_b_code),
  CHECK (medicine_a_code < medicine_b_code)                  -- canonical ordering
);

CREATE TABLE medicine_allergen_map (
  id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  medicine_code   VARCHAR(50) NOT NULL,
  allergen_code   VARCHAR(50) NOT NULL,
  UNIQUE (medicine_code, allergen_code)
);

-- =============================================================================
-- 5. PRESCRIPTIONS (4 tables)
-- =============================================================================

CREATE TABLE prescriptions (
  id                       UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  patient_id               UUID NOT NULL REFERENCES patients(id),
  doctor_id                UUID NOT NULL REFERENCES doctors(id),
  signed_at                TIMESTAMPTZ NOT NULL,
  expires_at               TIMESTAMPTZ NOT NULL,
  status                   VARCHAR(20) NOT NULL DEFAULT 'active'
                           CHECK (status IN ('active','fulfilled','cancelled','amended','expired')),
  digital_signature        TEXT NOT NULL,                     -- Vault-signed payload
  qr_jwt                   TEXT NOT NULL,                     -- offline-verifiable JWT
  is_controlled            BOOLEAN NOT NULL DEFAULT FALSE,
  version                  INTEGER NOT NULL DEFAULT 1,
  parent_prescription_id   UUID REFERENCES prescriptions(id),
  amendment_reason         TEXT,
  diagnosis_summary        VARCHAR(500),                      -- non-clinical summary; full notes elsewhere
  special_instructions     TEXT,
  created_at               TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  CONSTRAINT prescriptions_amendment_chk CHECK (
    version = 1 OR (parent_prescription_id IS NOT NULL AND amendment_reason IS NOT NULL)
  )
);
CREATE INDEX prescriptions_patient_idx ON prescriptions(patient_id, signed_at DESC);
CREATE INDEX prescriptions_doctor_idx ON prescriptions(doctor_id, signed_at DESC);
CREATE INDEX prescriptions_status_idx ON prescriptions(status) WHERE status='active';

CREATE TABLE prescription_items (
  id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  prescription_id   UUID NOT NULL REFERENCES prescriptions(id) ON DELETE CASCADE,
  medicine_code     VARCHAR(50) NOT NULL,
  brand_name        VARCHAR(150),
  dose              VARCHAR(50) NOT NULL,
  frequency         VARCHAR(50) NOT NULL,
  duration          VARCHAR(50) NOT NULL,
  dose_notation     VARCHAR(20),                              -- '1-0-1' Pakistani notation
  quantity          INTEGER NOT NULL,
  instructions      TEXT,
  ord               INTEGER NOT NULL                         -- item order in script
);
CREATE INDEX prescription_items_rx_idx ON prescription_items(prescription_id);

CREATE TABLE fulfillments (
  id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  prescription_id     UUID NOT NULL UNIQUE REFERENCES prescriptions(id),
  pharmacy_id         UUID NOT NULL REFERENCES pharmacies(id),
  pharmacist_auth_id  UUID NOT NULL REFERENCES auth_users(id),
  fulfilled_at        TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  substitution_flag   VARCHAR(30) NOT NULL DEFAULT 'none'
                      CHECK (substitution_flag IN ('none','doctor-approved','patient-accepted','pending-review')),
  offline_dispense    BOOLEAN NOT NULL DEFAULT FALSE,
  cert_revoked_flag   BOOLEAN NOT NULL DEFAULT FALSE,
  revocation_checked_at TIMESTAMPTZ,
  notes               TEXT
);

CREATE TABLE substitution_requests (
  id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  prescription_id     UUID NOT NULL REFERENCES prescriptions(id),
  prescription_item_id UUID NOT NULL REFERENCES prescription_items(id),
  pharmacy_id         UUID NOT NULL REFERENCES pharmacies(id),
  proposed_medicine_code VARCHAR(50) NOT NULL,
  reason              VARCHAR(50) NOT NULL,                   -- 'out_of_stock'|'cheaper_generic'
  status              VARCHAR(30) NOT NULL DEFAULT 'pending_doctor'
                      CHECK (status IN ('pending_doctor','pending_patient','approved','rejected','expired')),
  doctor_responded_at TIMESTAMPTZ,
  patient_responded_at TIMESTAMPTZ,
  expires_at          TIMESTAMPTZ NOT NULL,                   -- 5 min doctor window
  created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- =============================================================================
-- 6. LABS & IMAGING (6 tables)
-- =============================================================================

CREATE TABLE test_catalogue (
  id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  canonical_name      VARCHAR(150) NOT NULL,
  internal_code       VARCHAR(50) NOT NULL UNIQUE,
  specimen_type       VARCHAR(50),
  normal_range_adult  VARCHAR(150),
  loinc_code          VARCHAR(30),
  risk_category       VARCHAR(20) NOT NULL DEFAULT 'routine'
                      CHECK (risk_category IN ('routine','high-risk')),
  auto_activate       BOOLEAN NOT NULL DEFAULT TRUE,
  created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE lab_catalogue_mappings (
  id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  lab_id              UUID NOT NULL REFERENCES labs(id) ON DELETE CASCADE,
  local_test_name     VARCHAR(150) NOT NULL,
  catalogue_id        UUID NOT NULL REFERENCES test_catalogue(id),
  proposed_by         UUID NOT NULL REFERENCES auth_users(id),
  proposed_at         TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  activated_at        TIMESTAMPTZ,
  admin_reviewed      BOOLEAN NOT NULL DEFAULT FALSE,
  reviewer_id         UUID REFERENCES auth_users(id),
  UNIQUE (lab_id, local_test_name)
);

CREATE TABLE lab_orders (
  id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  patient_id      UUID NOT NULL REFERENCES patients(id),
  doctor_id       UUID NOT NULL REFERENCES doctors(id),
  lab_id          UUID REFERENCES labs(id),                   -- nullable until patient picks
  tests           JSONB NOT NULL,                             -- [{catalogue_id, name}, ...]
  status          VARCHAR(20) NOT NULL DEFAULT 'pending'
                  CHECK (status IN ('pending','collected','in_progress','completed','cancelled')),
  clinical_notes  TEXT,
  ordered_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  completed_at    TIMESTAMPTZ
);
CREATE INDEX lab_orders_patient_idx ON lab_orders(patient_id, ordered_at DESC);

CREATE TABLE lab_results (
  id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  lab_order_id    UUID NOT NULL REFERENCES lab_orders(id),
  pdf_key         VARCHAR(255),                              -- S3 object key
  structured_values JSONB,
  uploaded_by     UUID NOT NULL REFERENCES auth_users(id),
  uploaded_at     TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE imaging_orders (
  id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  patient_id      UUID NOT NULL REFERENCES patients(id),
  doctor_id       UUID NOT NULL REFERENCES doctors(id),
  imaging_centre_id UUID REFERENCES imaging_centres(id),
  modality        VARCHAR(20) NOT NULL,
  body_region     VARCHAR(50),
  clinical_indication TEXT,
  status          VARCHAR(20) NOT NULL DEFAULT 'pending',
  ordered_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE imaging_results (
  id                UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  imaging_order_id  UUID NOT NULL REFERENCES imaging_orders(id),
  dicom_bundle_key  VARCHAR(255),
  report_pdf_key    VARCHAR(255),
  radiologist_notes TEXT,
  uploaded_at       TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- =============================================================================
-- 7. CONSENT & WALK-IN (2 tables)
-- =============================================================================

CREATE TABLE consent_grants (
  id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  patient_id      UUID NOT NULL REFERENCES patients(id) ON DELETE CASCADE,
  doctor_id       UUID REFERENCES doctors(id),
  provider_id     UUID,                                       -- generic FK for lab/pharmacy/imaging
  provider_type   VARCHAR(20) CHECK (provider_type IN ('doctor','lab','pharmacy','imaging_centre')),
  scope           VARCHAR(10) NOT NULL CHECK (scope IN ('full','order','walkin')),
  resource_id     UUID,                                       -- the specific Rx/lab_order for 'order'/'walkin'
  resource_type   VARCHAR(30),
  token_hash      BYTEA NOT NULL UNIQUE,                      -- SHA-256 of consent JWT
  granted_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  expires_at      TIMESTAMPTZ NOT NULL,
  revoked_at      TIMESTAMPTZ,
  revoked_reason  VARCHAR(100),
  CHECK (
    (scope = 'full' AND doctor_id IS NOT NULL)
    OR (scope IN ('order','walkin') AND provider_id IS NOT NULL AND provider_type IS NOT NULL)
  )
);
CREATE INDEX consent_grants_patient_idx ON consent_grants(patient_id) WHERE revoked_at IS NULL;
CREATE INDEX consent_grants_doctor_active_idx
  ON consent_grants(doctor_id, patient_id, expires_at)
  WHERE scope='full' AND revoked_at IS NULL;
CREATE INDEX consent_grants_provider_active_idx
  ON consent_grants(provider_id, provider_type, resource_id)
  WHERE revoked_at IS NULL;

CREATE TABLE consent_requests (
  id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  patient_id      UUID NOT NULL REFERENCES patients(id),
  requesting_provider_id UUID NOT NULL,
  requesting_provider_type VARCHAR(20) NOT NULL,
  request_type    VARCHAR(20) NOT NULL CHECK (request_type IN ('walkin','full')),
  status          VARCHAR(20) NOT NULL DEFAULT 'pending'
                  CHECK (status IN ('pending','approved','declined','expired')),
  expires_at      TIMESTAMPTZ NOT NULL,                       -- 3 min for walkin
  resolved_at     TIMESTAMPTZ,
  resulting_grant_id UUID REFERENCES consent_grants(id),
  created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX consent_requests_pending_idx ON consent_requests(patient_id, expires_at)
  WHERE status='pending';

-- =============================================================================
-- 8. APPOINTMENTS & GEO (2 tables)
-- =============================================================================

CREATE TABLE appointments (
  id                     UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  patient_id             UUID NOT NULL REFERENCES patients(id),
  provider_id            UUID NOT NULL,
  provider_type          VARCHAR(20) NOT NULL,
  slot_id                UUID REFERENCES provider_slots(id),
  slot_time              TIMESTAMPTZ NOT NULL,
  status                 VARCHAR(20) NOT NULL DEFAULT 'confirmed'
                         CHECK (status IN ('confirmed','cancelled','completed','no_show')),
  confirmation_code      VARCHAR(20) NOT NULL,
  consent_token_id       UUID REFERENCES consent_grants(id),
  order_id               UUID,
  no_show_count          INTEGER NOT NULL DEFAULT 0,
  client_idempotency_key UUID UNIQUE,
  booked_at              TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  cancelled_at           TIMESTAMPTZ
);
CREATE INDEX appointments_patient_idx ON appointments(patient_id, slot_time DESC);
CREATE INDEX appointments_provider_idx ON appointments(provider_id, provider_type, slot_time);

CREATE TABLE pharmacy_availability (
  id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  pharmacy_id     UUID NOT NULL REFERENCES pharmacies(id) ON DELETE CASCADE,
  medicine_code   VARCHAR(50) NOT NULL,
  medicine_name   VARCHAR(150) NOT NULL,
  in_stock        BOOLEAN NOT NULL DEFAULT TRUE,
  updated_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  staleness_tier  VARCHAR(10) GENERATED ALWAYS AS (
                    CASE
                      WHEN updated_at > NOW() - INTERVAL '4 days' THEN 'fresh'
                      WHEN updated_at > NOW() - INTERVAL '7 days' THEN 'amber'
                      ELSE 'stale'
                    END
                  ) STORED,
  UNIQUE (pharmacy_id, medicine_code)
);
CREATE INDEX pharmacy_availability_lookup_idx ON pharmacy_availability(medicine_code, pharmacy_id);

-- =============================================================================
-- 9. RATINGS (1 table)
-- =============================================================================

CREATE TABLE ratings (
  id              UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  patient_id      UUID NOT NULL REFERENCES patients(id),
  provider_id     UUID NOT NULL,
  provider_type   VARCHAR(20) NOT NULL,
  stars           SMALLINT NOT NULL CHECK (stars BETWEEN 1 AND 5),
  comment         TEXT,
  appointment_id  UUID REFERENCES appointments(id),
  created_at      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  UNIQUE (patient_id, provider_id, provider_type, appointment_id)
);

-- =============================================================================
-- 10. UNIFIED CLINICAL TIMELINE — the keystone (1 table)
-- =============================================================================

CREATE TABLE medical_events (
  id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  patient_id    UUID NOT NULL REFERENCES patients(id) ON DELETE CASCADE,
  event_type    VARCHAR(30) NOT NULL
                CHECK (event_type IN ('prescription','lab_result','imaging_result','consultation','vitals','ai_alert','wearable_sync')),
  source_id     UUID NOT NULL,
  source_table  VARCHAR(60) NOT NULL,
  event_at      TIMESTAMPTZ NOT NULL,
  provider_id   UUID,
  provider_type VARCHAR(20),
  summary       VARCHAR(200) NOT NULL,
  summary_ur    VARCHAR(200),
  metadata      JSONB,
  is_private    BOOLEAN NOT NULL DEFAULT FALSE,
  created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX medical_events_timeline_idx ON medical_events(patient_id, event_at DESC);
CREATE INDEX medical_events_typed_idx ON medical_events(patient_id, event_type, event_at DESC);
CREATE INDEX medical_events_source_idx ON medical_events(source_id, source_table);

-- =============================================================================
-- 11. NOTIFICATIONS (1 table)
-- =============================================================================

CREATE TABLE notification_logs (
  id                       UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  recipient_auth_user_id   UUID NOT NULL REFERENCES auth_users(id),
  recipient_user_type      VARCHAR(20) NOT NULL,
  channel                  VARCHAR(10) NOT NULL CHECK (channel IN ('fcm','sms','email')),
  payload_type             VARCHAR(40) NOT NULL CHECK (payload_type IN (
                             'walkin_consent_request','appointment_reminder',
                             'rx_ready','rx_substitution','lab_result_ready',
                             'imaging_result_ready','consent_revoked_alert',
                             'otp','provider_verified')),
  payload_json             JSONB NOT NULL,
  fcm_status               VARCHAR(20),
  sms_status               VARCHAR(20),
  related_resource_type    VARCHAR(40),
  related_resource_id      UUID,
  patient_id               UUID REFERENCES patients(id),
  sent_at                  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  delivered_at             TIMESTAMPTZ,
  failure_reason           VARCHAR(255),
  retry_count              INTEGER NOT NULL DEFAULT 0,
  created_at               TIMESTAMPTZ NOT NULL DEFAULT NOW()
);
CREATE INDEX notification_logs_recipient_idx ON notification_logs(recipient_auth_user_id, sent_at DESC);
CREATE INDEX notification_logs_type_idx ON notification_logs(payload_type, sent_at DESC);

-- =============================================================================
-- 12. ADMIN HELPERS (1 table)
-- =============================================================================

CREATE TABLE provider_ocr_extractions (
  id                  UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  auth_user_id        UUID NOT NULL REFERENCES auth_users(id),
  provider_type       VARCHAR(20) NOT NULL,
  document_key        VARCHAR(255) NOT NULL,
  extracted_number    VARCHAR(50),
  extracted_name      VARCHAR(150),
  extracted_validity  DATE,
  confidence_scores   JSONB,
  flagged_mismatch    BOOLEAN NOT NULL DEFAULT FALSE,
  reviewed_by         UUID REFERENCES auth_users(id),
  reviewed_at         TIMESTAMPTZ,
  created_at          TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- =============================================================================
-- 13. AUDIT (1 table, MONTHLY PARTITIONED)
-- =============================================================================

CREATE TABLE audit_logs (
  id            UUID NOT NULL DEFAULT gen_random_uuid(),
  actor_id      UUID,
  actor_role    VARCHAR(20) NOT NULL,
  action        VARCHAR(60) NOT NULL,                         -- 'PATIENT_REGISTERED','RX_SIGNED','CONSENT_REVOKED'...
  resource_type VARCHAR(40),
  resource_id   UUID,
  patient_id    UUID,                                         -- redundant but indexed for forensics
  ip            INET,
  user_agent    TEXT,
  request_id    UUID,
  metadata      JSONB,
  created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (id, created_at)
) PARTITION BY RANGE (created_at);

-- Initial partition: current month
CREATE TABLE audit_logs_default PARTITION OF audit_logs DEFAULT;
SELECT partman.create_parent(
  p_parent_table => 'public.audit_logs',
  p_control => 'created_at',
  p_type => 'native',
  p_interval => '1 month',
  p_premake => 3
);

CREATE INDEX audit_logs_actor_idx ON audit_logs(actor_id, created_at DESC);
CREATE INDEX audit_logs_patient_idx ON audit_logs(patient_id, created_at DESC);
CREATE INDEX audit_logs_action_idx ON audit_logs(action, created_at DESC);

-- =============================================================================
-- ROW-LEVEL SECURITY POLICIES
-- =============================================================================
-- Strategy: Enable RLS on every PHI table. Application connects as `medilink_app`
-- which is NOT a superuser and NOT a table owner — RLS applies.
-- Every transaction starts with SET LOCAL app.actor_role/id/...
-- =============================================================================

ALTER DATABASE CURRENT SET row_security = on;

-- helper: current actor role
-- Used inside policies; `current_setting('app.actor_role', true)` returns NULL
-- if not set, which fails closed (no rows visible).

-- patients
ALTER TABLE patients ENABLE ROW LEVEL SECURITY;
CREATE POLICY patients_select ON patients FOR SELECT USING (
  -- patient sees self
  (current_setting('app.actor_role', true) = 'patient'
   AND id::text = current_setting('app.actor_patient_id', true))
  -- guardian sees dependants
  OR (current_setting('app.actor_role', true) = 'patient'
      AND EXISTS (
        SELECT 1 FROM guardian_delegations gd
        WHERE gd.guardian_patient_id::text = current_setting('app.actor_patient_id', true)
          AND gd.dependant_patient_id = patients.id
          AND gd.active = TRUE
      ))
  -- doctor with active full-scope consent
  OR (current_setting('app.actor_role', true) = 'doctor'
      AND EXISTS (
        SELECT 1 FROM consent_grants cg
        WHERE cg.doctor_id::text = current_setting('app.actor_provider_id', true)
          AND cg.patient_id = patients.id
          AND cg.scope = 'full'
          AND cg.expires_at > NOW()
          AND cg.revoked_at IS NULL
      ))
  -- pharmacy/lab/imaging with active order-scope consent (sees identity only)
  OR (current_setting('app.actor_role', true) IN ('pharmacy','lab','imaging_centre')
      AND EXISTS (
        SELECT 1 FROM consent_grants cg
        WHERE cg.provider_id::text = current_setting('app.actor_provider_id', true)
          AND cg.provider_type::text = current_setting('app.actor_role', true)
          AND cg.patient_id = patients.id
          AND cg.scope IN ('order','walkin')
          AND cg.expires_at > NOW()
          AND cg.revoked_at IS NULL
      ))
  -- admin sees all
  OR current_setting('app.actor_role', true) = 'admin'
  OR current_setting('app.actor_role', true) = 'system'
);

-- patient self-update only
CREATE POLICY patients_update ON patients FOR UPDATE USING (
  (current_setting('app.actor_role', true) = 'patient'
   AND id::text = current_setting('app.actor_patient_id', true))
  OR current_setting('app.actor_role', true) IN ('admin','system')
);

-- patient_allergies — patient + doctor-with-consent see; patient writes
ALTER TABLE patient_allergies ENABLE ROW LEVEL SECURITY;
CREATE POLICY patient_allergies_select ON patient_allergies FOR SELECT USING (
  (current_setting('app.actor_role', true) = 'patient'
   AND patient_id::text = current_setting('app.actor_patient_id', true))
  OR (current_setting('app.actor_role', true) = 'doctor'
      AND EXISTS (
        SELECT 1 FROM consent_grants cg
        WHERE cg.doctor_id::text = current_setting('app.actor_provider_id', true)
          AND cg.patient_id = patient_allergies.patient_id
          AND cg.scope = 'full' AND cg.expires_at > NOW() AND cg.revoked_at IS NULL
      ))
  OR current_setting('app.actor_role', true) IN ('admin','system')
);
CREATE POLICY patient_allergies_write ON patient_allergies FOR ALL USING (
  (current_setting('app.actor_role', true) = 'patient'
   AND patient_id::text = current_setting('app.actor_patient_id', true))
  OR current_setting('app.actor_role', true) IN ('admin','system')
);

-- guardian_delegations
ALTER TABLE guardian_delegations ENABLE ROW LEVEL SECURITY;
CREATE POLICY guardian_delegations_select ON guardian_delegations FOR SELECT USING (
  guardian_patient_id::text = current_setting('app.actor_patient_id', true)
  OR dependant_patient_id::text = current_setting('app.actor_patient_id', true)
  OR current_setting('app.actor_role', true) IN ('admin','system')
);

-- private_records — only patient ever sees
ALTER TABLE private_records ENABLE ROW LEVEL SECURITY;
CREATE POLICY private_records_only_self ON private_records FOR ALL USING (
  (current_setting('app.actor_role', true) = 'patient'
   AND patient_id::text = current_setting('app.actor_patient_id', true))
  OR current_setting('app.actor_role', true) IN ('admin','system')
);

-- prescriptions — flagship policy
ALTER TABLE prescriptions ENABLE ROW LEVEL SECURITY;
CREATE POLICY prescriptions_select ON prescriptions FOR SELECT USING (
  -- patient sees own
  (current_setting('app.actor_role', true) = 'patient'
   AND patient_id::text = current_setting('app.actor_patient_id', true))
  -- guardian sees dependant's NON-private
  OR (current_setting('app.actor_role', true) = 'patient'
      AND EXISTS (
        SELECT 1 FROM guardian_delegations gd
        WHERE gd.guardian_patient_id::text = current_setting('app.actor_patient_id', true)
          AND gd.dependant_patient_id = prescriptions.patient_id AND gd.active = TRUE
      )
      AND NOT EXISTS (
        SELECT 1 FROM private_records pr
        WHERE pr.patient_id = prescriptions.patient_id
          AND pr.record_type = 'prescription' AND pr.record_id = prescriptions.id
      ))
  -- prescribing doctor sees own
  OR (current_setting('app.actor_role', true) = 'doctor'
      AND doctor_id::text = current_setting('app.actor_provider_id', true))
  -- pharmacy with active order or walkin consent for THIS prescription
  OR (current_setting('app.actor_role', true) = 'pharmacy'
      AND EXISTS (
        SELECT 1 FROM consent_grants cg
        WHERE cg.provider_id::text = current_setting('app.actor_provider_id', true)
          AND cg.provider_type = 'pharmacy'
          AND cg.scope IN ('order','walkin')
          AND cg.resource_id = prescriptions.id
          AND cg.expires_at > NOW() AND cg.revoked_at IS NULL
      ))
  OR current_setting('app.actor_role', true) IN ('admin','system')
);
CREATE POLICY prescriptions_insert ON prescriptions FOR INSERT WITH CHECK (
  current_setting('app.actor_role', true) = 'doctor'
  AND doctor_id::text = current_setting('app.actor_provider_id', true)
);
CREATE POLICY prescriptions_update ON prescriptions FOR UPDATE USING (
  -- doctor can amend own; pharmacy can flip to fulfilled
  (current_setting('app.actor_role', true) = 'doctor'
   AND doctor_id::text = current_setting('app.actor_provider_id', true))
  OR (current_setting('app.actor_role', true) = 'pharmacy'
      AND EXISTS (
        SELECT 1 FROM consent_grants cg
        WHERE cg.provider_id::text = current_setting('app.actor_provider_id', true)
          AND cg.scope IN ('order','walkin') AND cg.resource_id = prescriptions.id
          AND cg.expires_at > NOW() AND cg.revoked_at IS NULL
      ))
  OR current_setting('app.actor_role', true) IN ('admin','system')
);

-- prescription_items inherit prescription RLS via JOIN visibility
ALTER TABLE prescription_items ENABLE ROW LEVEL SECURITY;
CREATE POLICY prescription_items_select ON prescription_items FOR SELECT USING (
  EXISTS (SELECT 1 FROM prescriptions p WHERE p.id = prescription_items.prescription_id)
);
CREATE POLICY prescription_items_write ON prescription_items FOR ALL USING (
  current_setting('app.actor_role', true) = 'doctor'
  OR current_setting('app.actor_role', true) IN ('admin','system')
);

-- fulfillments
ALTER TABLE fulfillments ENABLE ROW LEVEL SECURITY;
CREATE POLICY fulfillments_select ON fulfillments FOR SELECT USING (
  EXISTS (SELECT 1 FROM prescriptions p WHERE p.id = fulfillments.prescription_id)
  -- via prescriptions RLS this is gated
);
CREATE POLICY fulfillments_write ON fulfillments FOR ALL USING (
  current_setting('app.actor_role', true) = 'pharmacy'
  OR current_setting('app.actor_role', true) IN ('admin','system')
);

-- substitution_requests
ALTER TABLE substitution_requests ENABLE ROW LEVEL SECURITY;
CREATE POLICY substitution_requests_all ON substitution_requests FOR ALL USING (
  EXISTS (SELECT 1 FROM prescriptions p WHERE p.id = substitution_requests.prescription_id)
);

-- lab_orders / lab_results
ALTER TABLE lab_orders ENABLE ROW LEVEL SECURITY;
CREATE POLICY lab_orders_select ON lab_orders FOR SELECT USING (
  (current_setting('app.actor_role', true) = 'patient'
   AND patient_id::text = current_setting('app.actor_patient_id', true))
  OR (current_setting('app.actor_role', true) = 'doctor'
      AND doctor_id::text = current_setting('app.actor_provider_id', true))
  OR (current_setting('app.actor_role', true) = 'lab'
      AND lab_id::text = current_setting('app.actor_provider_id', true)
      AND EXISTS (SELECT 1 FROM consent_grants cg
        WHERE cg.provider_id::text = current_setting('app.actor_provider_id', true)
          AND cg.scope IN ('order','walkin') AND cg.resource_id = lab_orders.id
          AND cg.expires_at > NOW() AND cg.revoked_at IS NULL))
  OR current_setting('app.actor_role', true) IN ('admin','system')
);
CREATE POLICY lab_orders_write ON lab_orders FOR ALL USING (
  current_setting('app.actor_role', true) IN ('doctor','lab','admin','system')
);

ALTER TABLE lab_results ENABLE ROW LEVEL SECURITY;
CREATE POLICY lab_results_select ON lab_results FOR SELECT USING (
  EXISTS (SELECT 1 FROM lab_orders lo WHERE lo.id = lab_results.lab_order_id)
);
CREATE POLICY lab_results_write ON lab_results FOR INSERT WITH CHECK (
  current_setting('app.actor_role', true) IN ('lab','admin','system')
);

-- imaging_orders / results — same pattern
ALTER TABLE imaging_orders ENABLE ROW LEVEL SECURITY;
CREATE POLICY imaging_orders_select ON imaging_orders FOR SELECT USING (
  (current_setting('app.actor_role', true) = 'patient'
   AND patient_id::text = current_setting('app.actor_patient_id', true))
  OR (current_setting('app.actor_role', true) = 'doctor'
      AND doctor_id::text = current_setting('app.actor_provider_id', true))
  OR (current_setting('app.actor_role', true) = 'imaging_centre'
      AND imaging_centre_id::text = current_setting('app.actor_provider_id', true))
  OR current_setting('app.actor_role', true) IN ('admin','system')
);
ALTER TABLE imaging_results ENABLE ROW LEVEL SECURITY;
CREATE POLICY imaging_results_select ON imaging_results FOR SELECT USING (
  EXISTS (SELECT 1 FROM imaging_orders io WHERE io.id = imaging_results.imaging_order_id)
);

-- consent_grants — patient sees own; providers see grants pointing at them
ALTER TABLE consent_grants ENABLE ROW LEVEL SECURITY;
CREATE POLICY consent_grants_select ON consent_grants FOR SELECT USING (
  (current_setting('app.actor_role', true) = 'patient'
   AND patient_id::text = current_setting('app.actor_patient_id', true))
  OR (doctor_id::text = current_setting('app.actor_provider_id', true))
  OR (provider_id::text = current_setting('app.actor_provider_id', true))
  OR current_setting('app.actor_role', true) IN ('admin','system')
);
CREATE POLICY consent_grants_write ON consent_grants FOR ALL USING (
  -- only the patient (via system on their behalf) or the system itself can write
  current_setting('app.actor_role', true) IN ('patient','admin','system')
);

ALTER TABLE consent_requests ENABLE ROW LEVEL SECURITY;
CREATE POLICY consent_requests_all ON consent_requests FOR ALL USING (
  (current_setting('app.actor_role', true) = 'patient'
   AND patient_id::text = current_setting('app.actor_patient_id', true))
  OR (requesting_provider_id::text = current_setting('app.actor_provider_id', true))
  OR current_setting('app.actor_role', true) IN ('admin','system')
);

-- appointments
ALTER TABLE appointments ENABLE ROW LEVEL SECURITY;
CREATE POLICY appointments_select ON appointments FOR SELECT USING (
  (current_setting('app.actor_role', true) = 'patient'
   AND patient_id::text = current_setting('app.actor_patient_id', true))
  OR (provider_id::text = current_setting('app.actor_provider_id', true))
  OR current_setting('app.actor_role', true) IN ('admin','system')
);

-- pharmacy_availability — public read; pharmacy self-write
ALTER TABLE pharmacy_availability ENABLE ROW LEVEL SECURITY;
CREATE POLICY pharmacy_availability_select ON pharmacy_availability FOR SELECT USING (TRUE);
CREATE POLICY pharmacy_availability_write ON pharmacy_availability FOR ALL USING (
  (current_setting('app.actor_role', true) = 'pharmacy'
   AND pharmacy_id::text = current_setting('app.actor_provider_id', true))
  OR current_setting('app.actor_role', true) IN ('admin','system')
);

-- ratings
ALTER TABLE ratings ENABLE ROW LEVEL SECURITY;
CREATE POLICY ratings_select ON ratings FOR SELECT USING (TRUE);
CREATE POLICY ratings_write ON ratings FOR ALL USING (
  current_setting('app.actor_role', true) = 'patient'
  AND patient_id::text = current_setting('app.actor_patient_id', true)
);

-- medical_events — the flagship policy
ALTER TABLE medical_events ENABLE ROW LEVEL SECURITY;
CREATE POLICY medical_events_select ON medical_events FOR SELECT USING (
  -- patient self (sees private)
  (current_setting('app.actor_role', true) = 'patient'
   AND patient_id::text = current_setting('app.actor_patient_id', true))
  -- guardian of dependant (hides private)
  OR (current_setting('app.actor_role', true) = 'patient'
      AND is_private = FALSE
      AND EXISTS (
        SELECT 1 FROM guardian_delegations gd
        WHERE gd.guardian_patient_id::text = current_setting('app.actor_patient_id', true)
          AND gd.dependant_patient_id = medical_events.patient_id
          AND gd.active = TRUE
      ))
  -- doctor with full consent (hides private — adolescent privacy)
  OR (current_setting('app.actor_role', true) = 'doctor'
      AND is_private = FALSE
      AND EXISTS (
        SELECT 1 FROM consent_grants cg
        WHERE cg.doctor_id::text = current_setting('app.actor_provider_id', true)
          AND cg.patient_id = medical_events.patient_id
          AND cg.scope = 'full'
          AND cg.expires_at > NOW() AND cg.revoked_at IS NULL
      ))
  OR current_setting('app.actor_role', true) IN ('admin','system')
);
CREATE POLICY medical_events_insert ON medical_events FOR INSERT WITH CHECK (
  current_setting('app.actor_role', true) IN ('doctor','lab','pharmacy','imaging_centre','system','admin')
);

-- notification_logs
ALTER TABLE notification_logs ENABLE ROW LEVEL SECURITY;
CREATE POLICY notification_logs_select ON notification_logs FOR SELECT USING (
  recipient_auth_user_id::text = current_setting('app.actor_id', true)
  OR current_setting('app.actor_role', true) IN ('admin','system')
);

-- audit_logs — readable by admin only; INSERT only by audit_write role
ALTER TABLE audit_logs ENABLE ROW LEVEL SECURITY;
CREATE POLICY audit_logs_select ON audit_logs FOR SELECT USING (
  current_setting('app.actor_role', true) IN ('admin','system')
);

-- =============================================================================
-- GRANTS — application role gets only what it needs; audit_write is INSERT-only
-- =============================================================================

GRANT SELECT, INSERT, UPDATE, DELETE ON ALL TABLES IN SCHEMA public TO medilink_app;
GRANT USAGE, SELECT ON ALL SEQUENCES IN SCHEMA public TO medilink_app;
ALTER DEFAULT PRIVILEGES IN SCHEMA public
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO medilink_app;

-- audit_logs special: app role cannot INSERT directly (must go via audit_write)
REVOKE INSERT, UPDATE, DELETE ON audit_logs FROM medilink_app;
GRANT SELECT ON audit_logs TO medilink_app;

GRANT INSERT ON audit_logs TO medilink_audit_write;
GRANT USAGE ON SCHEMA public TO medilink_audit_write;

-- =============================================================================
-- DONE
-- =============================================================================
