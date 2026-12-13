-- DRAFT: additive private-schema migration for the WebAuthn pilot.
-- Do not execute until compatibility release is running and backup restoration
-- plus a disposable PostgreSQL rehearsal have passed. Run as postgres, not runtime.
BEGIN;
DO $$
BEGIN
    IF current_database() <> 'postgres' OR current_user <> 'postgres'
        OR NOT EXISTS (SELECT 1 FROM pg_namespace WHERE nspname='unitrack'
                      AND pg_get_userbyid(nspowner)='unitrack_owner')
        OR to_regclass('unitrack.users') IS NULL
        OR to_regclass('unitrack.admin_mfa') IS NULL
        OR to_regclass('unitrack.admin_passkeys') IS NOT NULL
        OR to_regclass('unitrack.admin_passkey_challenges') IS NOT NULL
        OR EXISTS (SELECT 1 FROM pg_roles
            WHERE rolname IN ('anon','authenticated','authenticator','service_role')
            AND (has_schema_privilege(oid,'unitrack','USAGE')
                 OR has_schema_privilege(oid,'unitrack','CREATE')))
    THEN RAISE EXCEPTION 'Passkey migration preflight failed'; END IF;
END $$;
SET LOCAL ROLE unitrack_owner;
SET LOCAL search_path TO unitrack, pg_temp;

CREATE TABLE unitrack.admin_passkeys (
    id SERIAL PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES unitrack.users(id),
    rp_id VARCHAR(253) NOT NULL,
    credential_id BYTEA NOT NULL UNIQUE,
    public_key BYTEA NOT NULL,
    sign_count BIGINT NOT NULL,
    label VARCHAR(80) NOT NULL,
    created_at TIMESTAMP WITHOUT TIME ZONE NOT NULL
);
CREATE INDEX ix_admin_passkeys_user_id ON unitrack.admin_passkeys(user_id);

CREATE TABLE unitrack.admin_passkey_challenges (
    id VARCHAR(64) PRIMARY KEY,
    user_id INTEGER NOT NULL REFERENCES unitrack.users(id),
    purpose VARCHAR(16) NOT NULL,
    origin VARCHAR(300) NOT NULL,
    challenge BYTEA NOT NULL,
    expires_at TIMESTAMP WITHOUT TIME ZONE NOT NULL
);
CREATE INDEX ix_admin_passkey_challenges_user_id ON unitrack.admin_passkey_challenges(user_id);

REVOKE ALL ON unitrack.admin_passkeys, unitrack.admin_passkey_challenges
    FROM PUBLIC, anon, authenticated, authenticator, service_role;
REVOKE ALL ON SEQUENCE unitrack.admin_passkeys_id_seq
    FROM PUBLIC, anon, authenticated, authenticator, service_role;
GRANT SELECT, INSERT, UPDATE, DELETE ON unitrack.admin_passkeys, unitrack.admin_passkey_challenges TO unitrack_runtime;
GRANT USAGE, SELECT ON SEQUENCE unitrack.admin_passkeys_id_seq TO unitrack_runtime;
ALTER TABLE unitrack.admin_passkeys ENABLE ROW LEVEL SECURITY;
ALTER TABLE unitrack.admin_passkey_challenges ENABLE ROW LEVEL SECURITY;
CREATE POLICY runtime_backend ON unitrack.admin_passkeys FOR ALL TO unitrack_runtime USING (true) WITH CHECK (true);
CREATE POLICY runtime_backend ON unitrack.admin_passkey_challenges FOR ALL TO unitrack_runtime USING (true) WITH CHECK (true);
DO $$
BEGIN
    IF EXISTS (
        SELECT 1 FROM pg_roles r CROSS JOIN (VALUES
           ('unitrack.admin_passkeys'), ('unitrack.admin_passkey_challenges')
        ) AS t(name)
        WHERE r.rolname IN ('anon','authenticated','authenticator','service_role')
          AND (has_table_privilege(r.oid,t.name,'SELECT') OR has_table_privilege(r.oid,t.name,'INSERT')
            OR has_table_privilege(r.oid,t.name,'UPDATE') OR has_table_privilege(r.oid,t.name,'DELETE'))
    ) THEN RAISE EXCEPTION 'Unexpected API role privilege'; END IF;
END $$;
COMMIT;
