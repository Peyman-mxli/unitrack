-- UT-028 - Runtime Authentication Security Audit
-- Read-only post-provisioning audit of the restricted runtime login, administrative privilege isolation, private search path, RLS-enabled application tables and empty user and Storage inventories.
SELECT
r.rolcanlogin AS runtime_login,
r.rolsuper AS runtime_superuser,
r.rolcreatedb AS runtime_createdb,
r.rolcreaterole AS runtime_createrole,
r.rolreplication AS runtime_replication,
r.rolbypassrls AS runtime_bypass_rls,
pg_has_role(r.oid,'unitrack_owner','MEMBER') AS runtime_owner_member,
pg_has_role(r.oid,'postgres','MEMBER') AS runtime_admin_member,
has_schema_privilege(r.oid,'unitrack','CREATE') AS runtime_schema_create,
(SELECT setconfig FROM pg_db_role_setting WHERE setrole=r.oid AND setdatabase=(SELECT oid FROM pg_database WHERE datname=current_database())) AS runtime_database_settings,
(SELECT count(*) FROM pg_tables WHERE schemaname='unitrack' AND rowsecurity AND tableowner='unitrack_owner') AS secured_tables,
(SELECT count(*) FROM unitrack.users) AS user_rows,
(SELECT count(*) FROM storage.objects WHERE bucket_id='unitrack-photos') AS bucket_objects
FROM pg_roles r WHERE r.rolname='unitrack_runtime';
