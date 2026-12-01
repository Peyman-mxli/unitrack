-- UT-028 - Consolidated Database Security Audit
-- Consolidated read-only verification of the dedicated UniTrack database, private schema ownership, role isolation, effective permissions, runtime connectivity eligibility, and zero remaining Storage objects before secure runtime provisioning.
-- Read-only. Execute only in the dedicated UniTrack project.
SELECT current_database() AS database_name, current_user AS connected_role, current_setting('server_version') AS version,
(SELECT pg_get_userbyid(nspowner) FROM pg_namespace WHERE nspname='unitrack') AS schema_owner,
(SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='unitrack') AS relations,
(SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='unitrack') AS functions,
(SELECT rolcanlogin FROM pg_roles WHERE rolname='unitrack_owner') AS owner_login,
(SELECT rolcanlogin FROM pg_roles WHERE rolname='unitrack_runtime') AS runtime_login,
pg_has_role('postgres','unitrack_owner','SET') AS admin_set_owner,
pg_has_role('postgres','unitrack_runtime','SET') AS admin_set_runtime,
pg_has_role('postgres','unitrack_runtime','USAGE') AS admin_inherits_runtime,
pg_has_role('unitrack_runtime','unitrack_owner','MEMBER') AS runtime_owner_member,
has_schema_privilege('unitrack_runtime','unitrack','USAGE') AS runtime_usage,
has_schema_privilege('unitrack_runtime','unitrack','CREATE') AS runtime_create,
has_database_privilege('unitrack_runtime',current_database(),'CONNECT') AS runtime_connect,
has_database_privilege('unitrack_runtime',current_database(),'CREATE') AS runtime_database_create,
has_schema_privilege('unitrack_runtime','public','CREATE') AS runtime_public_create,
NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname IN ('anon','authenticated','authenticator','service_role') AND (has_schema_privilege(oid,'unitrack','USAGE') OR has_schema_privilege(oid,'unitrack','CREATE'))) AS api_roles_denied,
(SELECT count(*) FROM storage.objects WHERE bucket_id='unitrack-photos') AS bucket_objects;
