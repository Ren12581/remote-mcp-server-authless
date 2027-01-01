-- Run manually only in the dedicated new mobile OAuth Postgres database, as
-- schema owner. Create the runtime login role first using the secure dashboard;
-- never put its password in this file. This schema may not be shared with the
-- original ChatGPT OAuth issuer or any other service.
CREATE SCHEMA yuejing_mobile_oauth;
REVOKE ALL ON SCHEMA yuejing_mobile_oauth FROM PUBLIC;
CREATE TABLE yuejing_mobile_oauth.state_v1 (
  singleton boolean PRIMARY KEY DEFAULT TRUE CHECK (singleton),
  revision bigint NOT NULL CHECK (revision >= 0),
  payload bytea NOT NULL CHECK (octet_length(payload) BETWEEN 33 AND 524321)
);
REVOKE ALL ON TABLE yuejing_mobile_oauth.state_v1 FROM PUBLIC;
GRANT USAGE ON SCHEMA yuejing_mobile_oauth TO yuejing_mobile_oauth_runtime;
GRANT SELECT ON TABLE yuejing_mobile_oauth.state_v1 TO yuejing_mobile_oauth_runtime;
-- This is a dedicated database, not another application's project.
REVOKE CREATE ON SCHEMA public FROM PUBLIC;
DO $bootstrap$
BEGIN
  EXECUTE format('REVOKE CREATE, TEMPORARY ON DATABASE %I FROM PUBLIC', current_database());
END;
$bootstrap$;
GRANT UPDATE (revision, payload) ON TABLE yuejing_mobile_oauth.state_v1 TO yuejing_mobile_oauth_runtime;
-- No INSERT/DELETE/TRUNCATE/DDL/other-table privileges. The separate
-- one-time owner connection seeds the empty row; normal runtime cannot initialize it.
