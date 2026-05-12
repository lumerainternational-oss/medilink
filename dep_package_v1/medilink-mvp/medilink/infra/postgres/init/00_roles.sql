-- Bootstrap roles for the MediLink database.
--
-- Runs ONCE at first container start (postgres image standard).
-- The migration (001_initial_schema.sql) GRANTs table privileges; this file
-- only creates the role identities + their per-database connect rights.

CREATE ROLE medilink_app          LOGIN PASSWORD 'devpass';
CREATE ROLE medilink_audit_write  LOGIN PASSWORD 'devpass';

GRANT CONNECT ON DATABASE medilink TO medilink_app, medilink_audit_write;

-- Make the public schema searchable for both roles.
\c medilink
GRANT USAGE ON SCHEMA public TO medilink_app, medilink_audit_write;

-- Future-proof: tables/sequences created later inherit these defaults.
ALTER DEFAULT PRIVILEGES IN SCHEMA public
  GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO medilink_app;
ALTER DEFAULT PRIVILEGES IN SCHEMA public
  GRANT USAGE, SELECT ON SEQUENCES TO medilink_app;
