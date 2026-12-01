-- UT-036 - Production Recovery Transfer Verification
-- Read-only aggregate verification of the restored UniTrack database, RLS, restricted runtime, permanent credentials and exact reference-to-object inventory after the authorized recovery transfer.
WITH inventory AS (
    SELECT 'users' AS table_name, count(*) AS rows FROM unitrack.users
    UNION ALL
    SELECT 'admin_audit_logs' AS table_name, count(*) AS rows FROM unitrack.admin_audit_logs
    UNION ALL
    SELECT 'auth_attempts' AS table_name, count(*) AS rows FROM unitrack.auth_attempts
    UNION ALL
    SELECT 'contact_messages' AS table_name, count(*) AS rows FROM unitrack.contact_messages
    UNION ALL
    SELECT 'university_notices' AS table_name, count(*) AS rows FROM unitrack.university_notices
    UNION ALL
    SELECT 'access_logs' AS table_name, count(*) AS rows FROM unitrack.access_logs
    UNION ALL
    SELECT 'admin_mfa' AS table_name, count(*) AS rows FROM unitrack.admin_mfa
    UNION ALL
    SELECT 'admin_mfa_recovery_codes' AS table_name, count(*) AS rows FROM unitrack.admin_mfa_recovery_codes
    UNION ALL
    SELECT 'login_security_states' AS table_name, count(*) AS rows FROM unitrack.login_security_states
    UNION ALL
    SELECT 'password_history' AS table_name, count(*) AS rows FROM unitrack.password_history
    UNION ALL
    SELECT 'permanent_credentials' AS table_name, count(*) AS rows FROM unitrack.permanent_credentials
    UNION ALL
    SELECT 'credential_replacement_requests' AS table_name, count(*) AS rows FROM unitrack.credential_replacement_requests
    UNION ALL
    SELECT 'scan_tokens' AS table_name, count(*) AS rows FROM unitrack.scan_tokens
    UNION ALL
    SELECT 'access_scan_pairs' AS table_name, count(*) AS rows FROM unitrack.access_scan_pairs
    UNION ALL
    SELECT 'support_chat_states' AS table_name, count(*) AS rows FROM unitrack.support_chat_states
    UNION ALL
    SELECT 'support_chat_messages' AS table_name, count(*) AS rows FROM unitrack.support_chat_messages
    UNION ALL
    SELECT 'support_replies' AS table_name, count(*) AS rows FROM unitrack.support_replies
    UNION ALL
    SELECT 'support_report_senders' AS table_name, count(*) AS rows FROM unitrack.support_report_senders
    UNION ALL
    SELECT 'university_notice_reads' AS table_name, count(*) AS rows FROM unitrack.university_notice_reads
    UNION ALL
    SELECT 'user_presence' AS table_name, count(*) AS rows FROM unitrack.user_presence
    UNION ALL
    SELECT 'validation_codes' AS table_name, count(*) AS rows FROM unitrack.validation_codes
    UNION ALL
    SELECT 'validation_code_revocations' AS table_name, count(*) AS rows FROM unitrack.validation_code_revocations
    UNION ALL
    SELECT 'university_classes' AS table_name, count(*) AS rows FROM unitrack.university_classes
    UNION ALL
    SELECT 'class_enrollments' AS table_name, count(*) AS rows FROM unitrack.class_enrollments
    UNION ALL
    SELECT 'class_meetings' AS table_name, count(*) AS rows FROM unitrack.class_meetings
    UNION ALL
    SELECT 'class_attendance' AS table_name, count(*) AS rows FROM unitrack.class_attendance
    UNION ALL
    SELECT 'visitor_access_requests' AS table_name, count(*) AS rows FROM unitrack.visitor_access_requests
    UNION ALL
    SELECT 'visitor_passes' AS table_name, count(*) AS rows FROM unitrack.visitor_passes
    UNION ALL
    SELECT 'visitor_pass_photos' AS table_name, count(*) AS rows FROM unitrack.visitor_pass_photos
    UNION ALL
    SELECT 'visitor_access_logs' AS table_name, count(*) AS rows FROM unitrack.visitor_access_logs
), photo_refs AS (
    SELECT substring(photo_path FROM 10) AS object_name FROM unitrack.users WHERE photo_path IS NOT NULL AND trim(photo_path) <> ''
    UNION ALL
    SELECT substring(photo_path FROM 10) FROM unitrack.visitor_pass_photos
), bucket_objects AS (
    SELECT name FROM storage.objects WHERE bucket_id='unitrack-photos'
)
SELECT (SELECT count(*) FROM inventory) AS counted_tables,
       (SELECT sum(rows) FROM inventory) AS total_records,
       (SELECT count(*) FROM unitrack.users) AS users,
       (SELECT count(*) FROM unitrack.users WHERE role='administrativo' AND is_active_user) AS active_admins,
       (SELECT count(*) FROM unitrack.permanent_credentials) AS permanent_credentials,
       (SELECT count(*) FROM pg_tables WHERE schemaname='unitrack' AND rowsecurity AND tableowner='unitrack_owner') AS protected_tables,
       (SELECT count(*) FROM pg_sequences WHERE schemaname='unitrack') AS sequences,
       (SELECT count(*) FROM photo_refs) AS photo_references,
       (SELECT count(*) FROM bucket_objects) AS storage_objects,
       (SELECT count(*) FROM photo_refs r LEFT JOIN bucket_objects o ON r.object_name=o.name WHERE o.name IS NULL) AS missing_objects,
       (SELECT count(*) FROM bucket_objects o LEFT JOIN photo_refs r ON r.object_name=o.name WHERE r.object_name IS NULL) AS unreferenced_objects,
       (SELECT NOT public FROM storage.buckets WHERE id='unitrack-photos') AS private_bucket,
       (SELECT rolcanlogin AND NOT rolsuper AND NOT rolcreatedb AND NOT rolcreaterole AND NOT rolreplication AND NOT rolbypassrls FROM pg_roles WHERE rolname='unitrack_runtime') AS restricted_runtime;
