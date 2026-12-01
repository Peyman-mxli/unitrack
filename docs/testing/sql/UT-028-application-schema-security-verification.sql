-- UT-028 - Application Schema Security Verification
-- Read-only verification of the 30 owner-owned application tables, 22 sequences, foreign keys, RLS policies, runtime grants, API role denials and private Storage inventory after schema creation.
WITH rel AS (
    SELECT c.oid,c.relname,c.relkind,c.relrowsecurity,pg_get_userbyid(c.relowner) AS owner
    FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
    WHERE n.nspname='unitrack'
), api AS (SELECT oid,rolname FROM pg_roles WHERE rolname IN ('anon','authenticated','authenticator','service_role'))
SELECT
    (SELECT count(*) FROM rel WHERE relkind='r') AS tables,
    (SELECT count(*) FROM rel WHERE relkind='S') AS sequences,
    (SELECT count(*) FROM rel WHERE relkind='r' AND relrowsecurity) AS rls_enabled_tables,
    (SELECT count(*) FROM rel WHERE owner <> 'unitrack_owner') AS unexpected_owners,
    (SELECT count(*) FROM pg_constraint WHERE connamespace='unitrack'::regnamespace AND contype='f') AS foreign_keys,
    (SELECT count(*) FROM pg_constraint WHERE connamespace='unitrack'::regnamespace AND NOT convalidated) AS unvalidated_constraints,
    (SELECT count(*) FROM pg_policies WHERE schemaname='unitrack' AND policyname='runtime_backend' AND roles=ARRAY['unitrack_runtime']::name[] AND cmd='ALL') AS runtime_policies,
    (SELECT count(*) FROM rel WHERE relkind='r' AND NOT (has_table_privilege('unitrack_runtime',oid,'SELECT') AND has_table_privilege('unitrack_runtime',oid,'INSERT') AND has_table_privilege('unitrack_runtime',oid,'UPDATE') AND has_table_privilege('unitrack_runtime',oid,'DELETE'))) AS missing_runtime_crud,
    (SELECT count(*) FROM rel WHERE relkind='r' AND has_table_privilege('unitrack_runtime',oid,'TRUNCATE, REFERENCES, TRIGGER, MAINTAIN')) AS excessive_runtime_table_privileges,
    (SELECT count(*) FROM rel WHERE relkind='S' AND (NOT has_sequence_privilege('unitrack_runtime',oid,'USAGE') OR has_sequence_privilege('unitrack_runtime',oid,'SELECT, UPDATE'))) AS incorrect_runtime_sequence_privileges,
    (SELECT count(*) FROM rel CROSS JOIN api WHERE relkind='r' AND has_table_privilege(api.oid,rel.oid,'SELECT, INSERT, UPDATE, DELETE, TRUNCATE, REFERENCES, TRIGGER, MAINTAIN')) AS api_table_grants,
    (SELECT count(*) FROM rel CROSS JOIN api WHERE relkind='S' AND has_sequence_privilege(api.oid,rel.oid,'USAGE, SELECT, UPDATE')) AS api_sequence_grants,
    (SELECT rolcanlogin FROM pg_roles WHERE rolname='unitrack_runtime') AS runtime_login,
    (SELECT count(*) FROM storage.objects WHERE bucket_id='unitrack-photos') AS bucket_objects;
