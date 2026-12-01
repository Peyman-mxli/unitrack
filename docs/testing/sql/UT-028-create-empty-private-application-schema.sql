-- UT-028 - Create Empty Private Application Schema
-- Description: Create the 30 application tables from the inspected model definitions,
-- including primary and foreign keys, indexes, checks, sequence ownership and backend-only RLS.
-- Model snapshot: test/postgresql-compatibility at 2918205. Python-side defaults are not SQL defaults.
-- No data is inserted. Independently verify ORM metadata parity before actual data migration.
-- Execute in one transaction on the dedicated UniTrack project only.
DO $$
BEGIN
    IF current_database() <> 'postgres' OR current_user <> 'postgres' THEN
        RAISE EXCEPTION 'Unexpected administrative connection';
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_namespace WHERE nspname='unitrack' AND pg_get_userbyid(nspowner)='unitrack_owner')
       OR EXISTS (SELECT 1 FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='unitrack')
       OR EXISTS (SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid=p.pronamespace WHERE n.nspname='unitrack')
       OR (SELECT rolcanlogin FROM pg_roles WHERE rolname='unitrack_runtime') IS DISTINCT FROM false
       OR EXISTS (SELECT 1 FROM pg_roles WHERE rolname IN ('anon','authenticated','authenticator','service_role')
          AND (has_schema_privilege(oid,'unitrack','USAGE') OR has_schema_privilege(oid,'unitrack','CREATE'))) THEN
        RAISE EXCEPTION 'Private schema preflight failed';
    END IF;
END $$;
SET LOCAL ROLE unitrack_owner;
SET LOCAL search_path TO unitrack, pg_temp;
DO $$ BEGIN
    IF current_user <> 'unitrack_owner' THEN RAISE EXCEPTION 'Wrong schema creation role'; END IF;
END $$;

CREATE TABLE unitrack.users (
    id SERIAL NOT NULL,
    user_id_code VARCHAR(20),
    first_name VARCHAR(100) NOT NULL,
    last_name VARCHAR(100) NOT NULL,
    username VARCHAR(80) NOT NULL,
    email VARCHAR(120) NOT NULL,
    phone VARCHAR(20) NOT NULL,
    language VARCHAR(10) NOT NULL,
    password_hash VARCHAR(255) NOT NULL,
    role VARCHAR(30) NOT NULL,
    must_change_password BOOLEAN,
    is_active_user BOOLEAN,
    photo_path VARCHAR(255),
    last_login_at TIMESTAMP WITHOUT TIME ZONE,
    created_at TIMESTAMP WITHOUT TIME ZONE,
    updated_at TIMESTAMP WITHOUT TIME ZONE,
    PRIMARY KEY (id)
);

CREATE UNIQUE INDEX ix_users_user_id_code ON unitrack.users (user_id_code);

CREATE UNIQUE INDEX ix_users_username ON unitrack.users (username);

CREATE UNIQUE INDEX ix_users_email ON unitrack.users (email);

CREATE INDEX ix_users_role ON unitrack.users (role);

CREATE INDEX ix_users_created_at ON unitrack.users (created_at);

ALTER TABLE unitrack.users ENABLE ROW LEVEL SECURITY;

CREATE POLICY runtime_backend ON unitrack.users FOR ALL TO unitrack_runtime USING (true) WITH CHECK (true);

CREATE TABLE unitrack.admin_audit_logs (
    id SERIAL NOT NULL,
    actor_id INTEGER NOT NULL,
    actor_username VARCHAR(80) NOT NULL,
    action VARCHAR(60) NOT NULL,
    target_user_id INTEGER,
    target_username VARCHAR(80),
    details VARCHAR(250),
    created_at TIMESTAMP WITHOUT TIME ZONE NOT NULL,
    PRIMARY KEY (id)
);

CREATE INDEX ix_admin_audit_logs_actor_id ON unitrack.admin_audit_logs (actor_id);

CREATE INDEX ix_admin_audit_logs_action ON unitrack.admin_audit_logs (action);

CREATE INDEX ix_admin_audit_logs_target_user_id ON unitrack.admin_audit_logs (target_user_id);

CREATE INDEX ix_admin_audit_logs_created_at ON unitrack.admin_audit_logs (created_at);

ALTER TABLE unitrack.admin_audit_logs ENABLE ROW LEVEL SECURITY;

CREATE POLICY runtime_backend ON unitrack.admin_audit_logs FOR ALL TO unitrack_runtime USING (true) WITH CHECK (true);

CREATE TABLE unitrack.auth_attempts (
    id SERIAL NOT NULL,
    ip_address VARCHAR(64) NOT NULL,
    action VARCHAR(32) NOT NULL,
    attempted_at TIMESTAMP WITHOUT TIME ZONE NOT NULL,
    PRIMARY KEY (id)
);

CREATE INDEX ix_auth_attempts_ip_address ON unitrack.auth_attempts (ip_address);

CREATE INDEX ix_auth_attempts_action ON unitrack.auth_attempts (action);

CREATE INDEX ix_auth_attempts_attempted_at ON unitrack.auth_attempts (attempted_at);

ALTER TABLE unitrack.auth_attempts ENABLE ROW LEVEL SECURITY;

CREATE POLICY runtime_backend ON unitrack.auth_attempts FOR ALL TO unitrack_runtime USING (true) WITH CHECK (true);

CREATE TABLE unitrack.contact_messages (
    id SERIAL NOT NULL,
    name VARCHAR(100) NOT NULL,
    email VARCHAR(160) NOT NULL,
    category VARCHAR(24) NOT NULL,
    body TEXT NOT NULL,
    status VARCHAR(20) NOT NULL,
    created_at TIMESTAMP WITHOUT TIME ZONE NOT NULL,
    reviewed_at TIMESTAMP WITHOUT TIME ZONE,
    PRIMARY KEY (id)
);

CREATE INDEX ix_contact_messages_category ON unitrack.contact_messages (category);

CREATE INDEX ix_contact_messages_status ON unitrack.contact_messages (status);

CREATE INDEX ix_contact_messages_created_at ON unitrack.contact_messages (created_at);

ALTER TABLE unitrack.contact_messages ENABLE ROW LEVEL SECURITY;

CREATE POLICY runtime_backend ON unitrack.contact_messages FOR ALL TO unitrack_runtime USING (true) WITH CHECK (true);

CREATE TABLE unitrack.university_notices (
    id SERIAL NOT NULL,
    title VARCHAR(120) NOT NULL,
    body TEXT NOT NULL,
    audience VARCHAR(30) NOT NULL,
    author_id INTEGER NOT NULL,
    author_name VARCHAR(80) NOT NULL,
    is_active BOOLEAN NOT NULL,
    created_at TIMESTAMP WITHOUT TIME ZONE NOT NULL,
    archived_at TIMESTAMP WITHOUT TIME ZONE,
    PRIMARY KEY (id)
);

CREATE INDEX ix_university_notices_audience ON unitrack.university_notices (audience);

CREATE INDEX ix_university_notices_is_active ON unitrack.university_notices (is_active);

CREATE INDEX ix_university_notices_created_at ON unitrack.university_notices (created_at);

ALTER TABLE unitrack.university_notices ENABLE ROW LEVEL SECURITY;

CREATE POLICY runtime_backend ON unitrack.university_notices FOR ALL TO unitrack_runtime USING (true) WITH CHECK (true);

CREATE TABLE unitrack.access_logs (
    id SERIAL NOT NULL,
    student_id INTEGER NOT NULL REFERENCES unitrack.users (id),
    access_date DATE NOT NULL,
    check_in_time TIMESTAMP WITHOUT TIME ZONE NOT NULL,
    check_out_time TIMESTAMP WITHOUT TIME ZONE,
    access_status VARCHAR(30) NOT NULL,
    access_method VARCHAR(30) NOT NULL,
    notes VARCHAR(255),
    created_at TIMESTAMP WITHOUT TIME ZONE NOT NULL,
    updated_at TIMESTAMP WITHOUT TIME ZONE NOT NULL,
    PRIMARY KEY (id)
);

CREATE INDEX ix_access_logs_student_id ON unitrack.access_logs (student_id);

CREATE INDEX ix_access_logs_access_date ON unitrack.access_logs (access_date);

CREATE INDEX ix_access_logs_check_in_time ON unitrack.access_logs (check_in_time);

CREATE INDEX ix_access_logs_check_out_time ON unitrack.access_logs (check_out_time);

CREATE INDEX ix_access_logs_access_status ON unitrack.access_logs (access_status);

CREATE INDEX ix_access_logs_access_method ON unitrack.access_logs (access_method);

CREATE INDEX ix_access_logs_created_at ON unitrack.access_logs (created_at);

ALTER TABLE unitrack.access_logs ENABLE ROW LEVEL SECURITY;

CREATE POLICY runtime_backend ON unitrack.access_logs FOR ALL TO unitrack_runtime USING (true) WITH CHECK (true);

CREATE TABLE unitrack.admin_mfa (
    user_id INTEGER NOT NULL REFERENCES unitrack.users (id),
    encrypted_secret VARCHAR(512) NOT NULL,
    enabled_at TIMESTAMP WITHOUT TIME ZONE,
    last_counter BIGINT NOT NULL,
    created_at TIMESTAMP WITHOUT TIME ZONE NOT NULL,
    PRIMARY KEY (user_id)
);

ALTER TABLE unitrack.admin_mfa ENABLE ROW LEVEL SECURITY;

CREATE POLICY runtime_backend ON unitrack.admin_mfa FOR ALL TO unitrack_runtime USING (true) WITH CHECK (true);

CREATE TABLE unitrack.admin_mfa_recovery_codes (
    id SERIAL NOT NULL,
    user_id INTEGER NOT NULL REFERENCES unitrack.users (id),
    code_hash VARCHAR(64) NOT NULL UNIQUE,
    used_at TIMESTAMP WITHOUT TIME ZONE,
    PRIMARY KEY (id)
);

CREATE INDEX ix_admin_mfa_recovery_codes_user_id ON unitrack.admin_mfa_recovery_codes (user_id);

ALTER TABLE unitrack.admin_mfa_recovery_codes ENABLE ROW LEVEL SECURITY;

CREATE POLICY runtime_backend ON unitrack.admin_mfa_recovery_codes FOR ALL TO unitrack_runtime USING (true) WITH CHECK (true);

CREATE TABLE unitrack.login_security_states (
    user_id INTEGER NOT NULL REFERENCES unitrack.users (id),
    failed_attempts INTEGER NOT NULL,
    locked_until TIMESTAMP WITHOUT TIME ZONE,
    unlock_token_hash VARCHAR(64),
    unlock_expires_at TIMESTAMP WITHOUT TIME ZONE,
    updated_at TIMESTAMP WITHOUT TIME ZONE NOT NULL,
    PRIMARY KEY (user_id)
);

CREATE UNIQUE INDEX ix_login_security_states_unlock_token_hash ON unitrack.login_security_states (unlock_token_hash);

ALTER TABLE unitrack.login_security_states ENABLE ROW LEVEL SECURITY;

CREATE POLICY runtime_backend ON unitrack.login_security_states FOR ALL TO unitrack_runtime USING (true) WITH CHECK (true);

CREATE TABLE unitrack.password_history (
    id SERIAL NOT NULL,
    user_id INTEGER NOT NULL REFERENCES unitrack.users (id),
    password_hash VARCHAR(255) NOT NULL,
    created_at TIMESTAMP WITHOUT TIME ZONE NOT NULL,
    PRIMARY KEY (id)
);

CREATE INDEX ix_password_history_user_id ON unitrack.password_history (user_id);

CREATE INDEX ix_password_history_created_at ON unitrack.password_history (created_at);

ALTER TABLE unitrack.password_history ENABLE ROW LEVEL SECURITY;

CREATE POLICY runtime_backend ON unitrack.password_history FOR ALL TO unitrack_runtime USING (true) WITH CHECK (true);

CREATE TABLE unitrack.permanent_credentials (
    user_id INTEGER NOT NULL REFERENCES unitrack.users (id),
    generation INTEGER NOT NULL,
    code_hash VARCHAR(64) NOT NULL,
    issued_at TIMESTAMP WITHOUT TIME ZONE NOT NULL,
    replaced_at TIMESTAMP WITHOUT TIME ZONE,
    PRIMARY KEY (user_id)
);

CREATE UNIQUE INDEX ix_permanent_credentials_code_hash ON unitrack.permanent_credentials (code_hash);

ALTER TABLE unitrack.permanent_credentials ENABLE ROW LEVEL SECURITY;

CREATE POLICY runtime_backend ON unitrack.permanent_credentials FOR ALL TO unitrack_runtime USING (true) WITH CHECK (true);

CREATE TABLE unitrack.credential_replacement_requests (
    id SERIAL NOT NULL,
    user_id INTEGER NOT NULL REFERENCES unitrack.users (id),
    reason VARCHAR(300) NOT NULL,
    status VARCHAR(16) NOT NULL,
    requested_at TIMESTAMP WITHOUT TIME ZONE NOT NULL,
    reviewed_at TIMESTAMP WITHOUT TIME ZONE,
    reviewed_by INTEGER REFERENCES unitrack.users (id),
    PRIMARY KEY (id)
);

CREATE INDEX ix_credential_replacement_requests_user_id ON unitrack.credential_replacement_requests (user_id);

CREATE INDEX ix_credential_replacement_requests_status ON unitrack.credential_replacement_requests (status);

ALTER TABLE unitrack.credential_replacement_requests ENABLE ROW LEVEL SECURITY;

CREATE POLICY runtime_backend ON unitrack.credential_replacement_requests FOR ALL TO unitrack_runtime USING (true) WITH CHECK (true);

CREATE TABLE unitrack.scan_tokens (
    id SERIAL NOT NULL,
    token_hash VARCHAR(64) NOT NULL,
    user_id INTEGER NOT NULL REFERENCES unitrack.users (id),
    issued_at TIMESTAMP WITHOUT TIME ZONE NOT NULL,
    expires_at TIMESTAMP WITHOUT TIME ZONE NOT NULL,
    consumed_at TIMESTAMP WITHOUT TIME ZONE,
    PRIMARY KEY (id)
);

CREATE UNIQUE INDEX ix_scan_tokens_token_hash ON unitrack.scan_tokens (token_hash);

CREATE INDEX ix_scan_tokens_user_id ON unitrack.scan_tokens (user_id);

CREATE INDEX ix_scan_tokens_expires_at ON unitrack.scan_tokens (expires_at);

ALTER TABLE unitrack.scan_tokens ENABLE ROW LEVEL SECURITY;

CREATE POLICY runtime_backend ON unitrack.scan_tokens FOR ALL TO unitrack_runtime USING (true) WITH CHECK (true);

CREATE TABLE unitrack.access_scan_pairs (
    id SERIAL NOT NULL,
    scan_token_id INTEGER NOT NULL REFERENCES unitrack.scan_tokens (id),
    access_log_id INTEGER NOT NULL REFERENCES unitrack.access_logs (id),
    user_id INTEGER NOT NULL REFERENCES unitrack.users (id),
    checked_in_at TIMESTAMP WITHOUT TIME ZONE NOT NULL,
    checked_out_at TIMESTAMP WITHOUT TIME ZONE,
    PRIMARY KEY (id)
);

CREATE UNIQUE INDEX ix_access_scan_pairs_scan_token_id ON unitrack.access_scan_pairs (scan_token_id);

CREATE UNIQUE INDEX ix_access_scan_pairs_access_log_id ON unitrack.access_scan_pairs (access_log_id);

CREATE INDEX ix_access_scan_pairs_user_id ON unitrack.access_scan_pairs (user_id);

ALTER TABLE unitrack.access_scan_pairs ENABLE ROW LEVEL SECURITY;

CREATE POLICY runtime_backend ON unitrack.access_scan_pairs FOR ALL TO unitrack_runtime USING (true) WITH CHECK (true);

CREATE TABLE unitrack.support_chat_states (
    report_id INTEGER NOT NULL REFERENCES unitrack.contact_messages (id),
    closed_at TIMESTAMP WITHOUT TIME ZONE,
    closed_by_user_id INTEGER REFERENCES unitrack.users (id),
    PRIMARY KEY (report_id)
);

ALTER TABLE unitrack.support_chat_states ENABLE ROW LEVEL SECURITY;

CREATE POLICY runtime_backend ON unitrack.support_chat_states FOR ALL TO unitrack_runtime USING (true) WITH CHECK (true);

CREATE TABLE unitrack.support_chat_messages (
    id SERIAL NOT NULL,
    report_id INTEGER NOT NULL REFERENCES unitrack.contact_messages (id),
    sender_user_id INTEGER NOT NULL REFERENCES unitrack.users (id),
    body TEXT NOT NULL,
    created_at TIMESTAMP WITHOUT TIME ZONE NOT NULL,
    admin_read_at TIMESTAMP WITHOUT TIME ZONE,
    PRIMARY KEY (id)
);

CREATE INDEX ix_support_chat_messages_report_id ON unitrack.support_chat_messages (report_id);

CREATE INDEX ix_support_chat_messages_sender_user_id ON unitrack.support_chat_messages (sender_user_id);

CREATE INDEX ix_support_chat_messages_created_at ON unitrack.support_chat_messages (created_at);

ALTER TABLE unitrack.support_chat_messages ENABLE ROW LEVEL SECURITY;

CREATE POLICY runtime_backend ON unitrack.support_chat_messages FOR ALL TO unitrack_runtime USING (true) WITH CHECK (true);

CREATE TABLE unitrack.support_replies (
    id SERIAL NOT NULL,
    report_id INTEGER NOT NULL REFERENCES unitrack.contact_messages (id),
    recipient_user_id INTEGER NOT NULL REFERENCES unitrack.users (id),
    admin_user_id INTEGER NOT NULL REFERENCES unitrack.users (id),
    message TEXT NOT NULL,
    created_at TIMESTAMP WITHOUT TIME ZONE NOT NULL,
    read_at TIMESTAMP WITHOUT TIME ZONE,
    PRIMARY KEY (id)
);

CREATE INDEX ix_support_replies_report_id ON unitrack.support_replies (report_id);

CREATE INDEX ix_support_replies_recipient_user_id ON unitrack.support_replies (recipient_user_id);

CREATE INDEX ix_support_replies_created_at ON unitrack.support_replies (created_at);

ALTER TABLE unitrack.support_replies ENABLE ROW LEVEL SECURITY;

CREATE POLICY runtime_backend ON unitrack.support_replies FOR ALL TO unitrack_runtime USING (true) WITH CHECK (true);

CREATE TABLE unitrack.support_report_senders (
    report_id INTEGER NOT NULL REFERENCES unitrack.contact_messages (id),
    user_id INTEGER NOT NULL REFERENCES unitrack.users (id),
    PRIMARY KEY (report_id)
);

CREATE INDEX ix_support_report_senders_user_id ON unitrack.support_report_senders (user_id);

ALTER TABLE unitrack.support_report_senders ENABLE ROW LEVEL SECURITY;

CREATE POLICY runtime_backend ON unitrack.support_report_senders FOR ALL TO unitrack_runtime USING (true) WITH CHECK (true);

CREATE TABLE unitrack.university_notice_reads (
    user_id INTEGER NOT NULL REFERENCES unitrack.users (id),
    notice_id INTEGER NOT NULL REFERENCES unitrack.university_notices (id),
    read_at TIMESTAMP WITHOUT TIME ZONE NOT NULL,
    PRIMARY KEY (user_id, notice_id)
);

ALTER TABLE unitrack.university_notice_reads ENABLE ROW LEVEL SECURITY;

CREATE POLICY runtime_backend ON unitrack.university_notice_reads FOR ALL TO unitrack_runtime USING (true) WITH CHECK (true);

CREATE TABLE unitrack.user_presence (
    user_id INTEGER NOT NULL REFERENCES unitrack.users (id),
    last_seen_at TIMESTAMP WITHOUT TIME ZONE NOT NULL,
    PRIMARY KEY (user_id)
);

CREATE INDEX ix_user_presence_last_seen_at ON unitrack.user_presence (last_seen_at);

ALTER TABLE unitrack.user_presence ENABLE ROW LEVEL SECURITY;

CREATE POLICY runtime_backend ON unitrack.user_presence FOR ALL TO unitrack_runtime USING (true) WITH CHECK (true);

CREATE TABLE unitrack.validation_codes (
    id SERIAL NOT NULL,
    code VARCHAR(50) NOT NULL,
    role VARCHAR(50) NOT NULL,
    generated_by INTEGER NOT NULL REFERENCES unitrack.users (id),
    is_used BOOLEAN NOT NULL,
    used_at TIMESTAMP WITHOUT TIME ZONE,
    used_by_user_id INTEGER REFERENCES unitrack.users (id),
    expires_at TIMESTAMP WITHOUT TIME ZONE,
    created_at TIMESTAMP WITHOUT TIME ZONE NOT NULL,
    PRIMARY KEY (id)
);

CREATE UNIQUE INDEX ix_validation_codes_code ON unitrack.validation_codes (code);

CREATE INDEX ix_validation_codes_role ON unitrack.validation_codes (role);

ALTER TABLE unitrack.validation_codes ENABLE ROW LEVEL SECURITY;

CREATE POLICY runtime_backend ON unitrack.validation_codes FOR ALL TO unitrack_runtime USING (true) WITH CHECK (true);

CREATE TABLE unitrack.validation_code_revocations (
    id SERIAL NOT NULL,
    code_id INTEGER NOT NULL REFERENCES unitrack.validation_codes (id),
    revoked_by INTEGER NOT NULL REFERENCES unitrack.users (id),
    revoked_at TIMESTAMP WITHOUT TIME ZONE NOT NULL,
    reason VARCHAR(250),
    PRIMARY KEY (id)
);

CREATE UNIQUE INDEX ix_validation_code_revocations_code_id ON unitrack.validation_code_revocations (code_id);

ALTER TABLE unitrack.validation_code_revocations ENABLE ROW LEVEL SECURITY;

CREATE POLICY runtime_backend ON unitrack.validation_code_revocations FOR ALL TO unitrack_runtime USING (true) WITH CHECK (true);

CREATE TABLE unitrack.university_classes (
    id SERIAL NOT NULL,
    code VARCHAR(40) NOT NULL,
    title VARCHAR(160) NOT NULL,
    professor_id INTEGER NOT NULL REFERENCES unitrack.users (id),
    room VARCHAR(80),
    created_at TIMESTAMP WITHOUT TIME ZONE NOT NULL,
    PRIMARY KEY (id)
);

CREATE UNIQUE INDEX ix_university_classes_code ON unitrack.university_classes (code);

CREATE INDEX ix_university_classes_professor_id ON unitrack.university_classes (professor_id);

ALTER TABLE unitrack.university_classes ENABLE ROW LEVEL SECURITY;

CREATE POLICY runtime_backend ON unitrack.university_classes FOR ALL TO unitrack_runtime USING (true) WITH CHECK (true);

CREATE TABLE unitrack.class_enrollments (
    id SERIAL NOT NULL,
    class_id INTEGER NOT NULL REFERENCES unitrack.university_classes (id),
    student_id INTEGER NOT NULL REFERENCES unitrack.users (id),
    enrolled_at TIMESTAMP WITHOUT TIME ZONE NOT NULL,
    PRIMARY KEY (id),
    CONSTRAINT uq_class_enrollment UNIQUE (class_id, student_id)
);

CREATE INDEX ix_class_enrollments_class_id ON unitrack.class_enrollments (class_id);

CREATE INDEX ix_class_enrollments_student_id ON unitrack.class_enrollments (student_id);

ALTER TABLE unitrack.class_enrollments ENABLE ROW LEVEL SECURITY;

CREATE POLICY runtime_backend ON unitrack.class_enrollments FOR ALL TO unitrack_runtime USING (true) WITH CHECK (true);

CREATE TABLE unitrack.class_meetings (
    id SERIAL NOT NULL,
    class_id INTEGER NOT NULL REFERENCES unitrack.university_classes (id),
    starts_at TIMESTAMP WITHOUT TIME ZONE NOT NULL,
    ends_at TIMESTAMP WITHOUT TIME ZONE NOT NULL,
    created_at TIMESTAMP WITHOUT TIME ZONE NOT NULL,
    finalized_at TIMESTAMP WITHOUT TIME ZONE,
    PRIMARY KEY (id),
    CONSTRAINT ck_meeting_end_after_start CHECK (ends_at > starts_at)
);

CREATE INDEX ix_class_meetings_class_id ON unitrack.class_meetings (class_id);

CREATE INDEX ix_class_meetings_starts_at ON unitrack.class_meetings (starts_at);

ALTER TABLE unitrack.class_meetings ENABLE ROW LEVEL SECURITY;

CREATE POLICY runtime_backend ON unitrack.class_meetings FOR ALL TO unitrack_runtime USING (true) WITH CHECK (true);

CREATE TABLE unitrack.class_attendance (
    id SERIAL NOT NULL,
    meeting_id INTEGER NOT NULL REFERENCES unitrack.class_meetings (id),
    student_id INTEGER NOT NULL REFERENCES unitrack.users (id),
    status VARCHAR(16) NOT NULL,
    recorded_by INTEGER NOT NULL REFERENCES unitrack.users (id),
    recorded_at TIMESTAMP WITHOUT TIME ZONE NOT NULL,
    PRIMARY KEY (id),
    CONSTRAINT uq_class_attendance UNIQUE (meeting_id, student_id),
    CONSTRAINT ck_attendance_status CHECK (status IN ('Present', 'Late', 'Absent'))
);

CREATE INDEX ix_class_attendance_meeting_id ON unitrack.class_attendance (meeting_id);

CREATE INDEX ix_class_attendance_student_id ON unitrack.class_attendance (student_id);

ALTER TABLE unitrack.class_attendance ENABLE ROW LEVEL SECURITY;

CREATE POLICY runtime_backend ON unitrack.class_attendance FOR ALL TO unitrack_runtime USING (true) WITH CHECK (true);

CREATE TABLE unitrack.visitor_access_requests (
    id SERIAL NOT NULL,
    user_id INTEGER NOT NULL REFERENCES unitrack.users (id),
    purpose VARCHAR(300) NOT NULL,
    desired_start TIMESTAMP WITHOUT TIME ZONE NOT NULL,
    desired_end TIMESTAMP WITHOUT TIME ZONE NOT NULL,
    status VARCHAR(16) NOT NULL,
    submitted_at TIMESTAMP WITHOUT TIME ZONE NOT NULL,
    reviewed_at TIMESTAMP WITHOUT TIME ZONE,
    reviewed_by INTEGER REFERENCES unitrack.users (id),
    PRIMARY KEY (id)
);

CREATE INDEX ix_visitor_access_requests_user_id ON unitrack.visitor_access_requests (user_id);

CREATE INDEX ix_visitor_access_requests_status ON unitrack.visitor_access_requests (status);

ALTER TABLE unitrack.visitor_access_requests ENABLE ROW LEVEL SECURITY;

CREATE POLICY runtime_backend ON unitrack.visitor_access_requests FOR ALL TO unitrack_runtime USING (true) WITH CHECK (true);

CREATE TABLE unitrack.visitor_passes (
    id SERIAL NOT NULL,
    linked_user_id INTEGER REFERENCES unitrack.users (id),
    full_name VARCHAR(180) NOT NULL,
    email VARCHAR(160),
    purpose VARCHAR(300) NOT NULL,
    issued_by INTEGER NOT NULL REFERENCES unitrack.users (id),
    nonce VARCHAR(64) NOT NULL UNIQUE,
    starts_at TIMESTAMP WITHOUT TIME ZONE NOT NULL,
    expires_at TIMESTAMP WITHOUT TIME ZONE NOT NULL,
    revoked_at TIMESTAMP WITHOUT TIME ZONE,
    created_at TIMESTAMP WITHOUT TIME ZONE NOT NULL,
    PRIMARY KEY (id)
);

CREATE INDEX ix_visitor_passes_linked_user_id ON unitrack.visitor_passes (linked_user_id);

CREATE INDEX ix_visitor_passes_starts_at ON unitrack.visitor_passes (starts_at);

CREATE INDEX ix_visitor_passes_expires_at ON unitrack.visitor_passes (expires_at);

ALTER TABLE unitrack.visitor_passes ENABLE ROW LEVEL SECURITY;

CREATE POLICY runtime_backend ON unitrack.visitor_passes FOR ALL TO unitrack_runtime USING (true) WITH CHECK (true);

CREATE TABLE unitrack.visitor_pass_photos (
    pass_id INTEGER NOT NULL REFERENCES unitrack.visitor_passes (id),
    photo_path VARCHAR(255) NOT NULL,
    added_at TIMESTAMP WITHOUT TIME ZONE NOT NULL,
    PRIMARY KEY (pass_id)
);

ALTER TABLE unitrack.visitor_pass_photos ENABLE ROW LEVEL SECURITY;

CREATE POLICY runtime_backend ON unitrack.visitor_pass_photos FOR ALL TO unitrack_runtime USING (true) WITH CHECK (true);

CREATE TABLE unitrack.visitor_access_logs (
    id SERIAL NOT NULL,
    pass_id INTEGER NOT NULL REFERENCES unitrack.visitor_passes (id),
    checked_in_at TIMESTAMP WITHOUT TIME ZONE NOT NULL,
    checked_out_at TIMESTAMP WITHOUT TIME ZONE,
    PRIMARY KEY (id)
);

CREATE INDEX ix_visitor_access_logs_pass_id ON unitrack.visitor_access_logs (pass_id);

CREATE INDEX ix_visitor_access_logs_checked_in_at ON unitrack.visitor_access_logs (checked_in_at);

ALTER TABLE unitrack.visitor_access_logs ENABLE ROW LEVEL SECURITY;

CREATE POLICY runtime_backend ON unitrack.visitor_access_logs FOR ALL TO unitrack_runtime USING (true) WITH CHECK (true);

DO $$
BEGIN
    IF (SELECT count(*) FROM pg_tables WHERE schemaname='unitrack' AND tableowner='unitrack_owner' AND rowsecurity) <> 30
        OR (SELECT count(*) FROM pg_sequences WHERE schemaname='unitrack' AND sequenceowner='unitrack_owner') <> 22
        OR (SELECT count(*) FROM pg_policies WHERE schemaname='unitrack' AND policyname='runtime_backend' AND roles=ARRAY['unitrack_runtime']::name[]) <> 30 THEN
        RAISE EXCEPTION 'Schema object security verification failed';
    END IF;
END $$;
RESET ROLE;
