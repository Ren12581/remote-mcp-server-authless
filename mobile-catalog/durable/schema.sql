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
GRANT SELECT, INSERT ON TABLE yuejing_mobile_oauth.state_v1 TO yuejing_mobile_oauth_runtime;
GRANT UPDATE (revision, payload) ON TABLE yuejing_mobile_oauth.state_v1 TO yuejing_mobile_oauth_runtime;
-- No DELETE/TRUNCATE/DDL/other-table privileges are required. After the
-- separate init-store command succeeds, the owner may REVOKE INSERT for
-- ordinary deployment; normal startup refuses to create a missing row.
