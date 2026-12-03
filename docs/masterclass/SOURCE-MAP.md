# UniTrack source-file map

[Course index](README.md) | [Technical reference](TECHNICAL-GUIDE.md)

This is the source inventory at reviewed revision 71100d5f8990373f709ae1b191a317c88386b196, not including the new masterclass documentation. Follow links to the full original files; large vendor files and images are listed, not reproduced. The app/models group defines storage; app/routes handles HTTP; app/services holds business rules; app/templates supplies HTML/Jinja/CSS; app/static supplies browser assets; app/utils supplies shared helpers. Tests, workflows, seeds and scripts support verification and maintenance.

## Root

- [.env.example](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/.env.example)
- [.gitignore](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/.gitignore)
- [README.md](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/README.md)
- [config.py](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/config.py)
- [requirements.txt](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/requirements.txt)
- [run.py](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/run.py)
- [runtime.txt](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/runtime.txt)

## .github

- [.github/workflows/photo-history-purge.yml](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/.github/workflows/photo-history-purge.yml)
- [.github/workflows/security-audit.yml](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/.github/workflows/security-audit.yml)
- [.github/workflows/unittests.yml](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/.github/workflows/unittests.yml)

## app/__init__.py

- [app/__init__.py](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/__init__.py)

## app/database.py

- [app/database.py](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/database.py)

## app/models

- [app/models/__init__.py](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/models/__init__.py)
- [app/models/academic_models.py](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/models/academic_models.py)
- [app/models/access_log_model.py](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/models/access_log_model.py)
- [app/models/access_scan_pair_model.py](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/models/access_scan_pair_model.py)
- [app/models/admin_audit_model.py](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/models/admin_audit_model.py)
- [app/models/admin_mfa_model.py](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/models/admin_mfa_model.py)
- [app/models/auth_attempt_model.py](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/models/auth_attempt_model.py)
- [app/models/contact_message_model.py](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/models/contact_message_model.py)
- [app/models/login_security_model.py](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/models/login_security_model.py)
- [app/models/password_history_model.py](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/models/password_history_model.py)
- [app/models/permanent_credential_model.py](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/models/permanent_credential_model.py)
- [app/models/scan_token_model.py](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/models/scan_token_model.py)
- [app/models/support_conversation_model.py](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/models/support_conversation_model.py)
- [app/models/support_reply_model.py](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/models/support_reply_model.py)
- [app/models/university_notice_model.py](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/models/university_notice_model.py)
- [app/models/university_notice_read_model.py](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/models/university_notice_read_model.py)
- [app/models/user_model.py](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/models/user_model.py)
- [app/models/user_presence_model.py](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/models/user_presence_model.py)
- [app/models/validation_code_model.py](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/models/validation_code_model.py)
- [app/models/validation_revocation_model.py](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/models/validation_revocation_model.py)
- [app/models/visitor_access_model.py](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/models/visitor_access_model.py)

## app/routes

- [app/routes/__init__.py](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/routes/__init__.py)
- [app/routes/admin_views.py](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/routes/admin_views.py)
- [app/routes/attendance_views.py](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/routes/attendance_views.py)
- [app/routes/auth_routes.py](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/routes/auth_routes.py)
- [app/routes/credential_views.py](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/routes/credential_views.py)
- [app/routes/personal_views.py](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/routes/personal_views.py)
- [app/routes/professor_views.py](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/routes/professor_views.py)
- [app/routes/student_views.py](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/routes/student_views.py)

## app/services

- [app/services/__init__.py](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/services/__init__.py)
- [app/services/access_log_service.py](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/services/access_log_service.py)
- [app/services/account_security_service.py](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/services/account_security_service.py)
- [app/services/admin_mfa_service.py](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/services/admin_mfa_service.py)
- [app/services/admin_seed_service.py](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/services/admin_seed_service.py)
- [app/services/attendance_service.py](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/services/attendance_service.py)
- [app/services/email_service.py](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/services/email_service.py)
- [app/services/password_reset_service.py](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/services/password_reset_service.py)
- [app/services/permanent_credential_service.py](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/services/permanent_credential_service.py)
- [app/services/profile_photo_service.py](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/services/profile_photo_service.py)
- [app/services/scan_token_service.py](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/services/scan_token_service.py)
- [app/services/support_chat_service.py](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/services/support_chat_service.py)
- [app/services/university_notice_service.py](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/services/university_notice_service.py)
- [app/services/user_service.py](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/services/user_service.py)
- [app/services/validation_code_service.py](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/services/validation_code_service.py)
- [app/services/visitor_access_service.py](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/services/visitor_access_service.py)

## app/static

- [app/static/img/Admin.png](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/static/img/Admin.png)
- [app/static/img/Configuration.png](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/static/img/Configuration.png)
- [app/static/img/UPBCmark.png](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/static/img/UPBCmark.png)
- [app/static/img/access-control.png](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/static/img/access-control.png)
- [app/static/img/attendance-history.png](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/static/img/attendance-history.png)
- [app/static/img/baja_california.png](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/static/img/baja_california.png)
- [app/static/img/dashboard.png](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/static/img/dashboard.png)
- [app/static/img/login.png](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/static/img/login.png)
- [app/static/img/protrack-mx-brand.svg](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/static/img/protrack-mx-brand.svg)
- [app/static/img/scanner.png](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/static/img/scanner.png)
- [app/static/img/sep.png](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/static/img/sep.png)
- [app/static/img/unitrack_logo.png](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/static/img/unitrack_logo.png)
- [app/static/img/upbc_official.png](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/static/img/upbc_official.png)
- [app/static/img/utyp.png](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/static/img/utyp.png)
- [app/static/js/access-history-live.js](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/static/js/access-history-live.js)
- [app/static/js/qr-camera.js](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/static/js/qr-camera.js)
- [app/static/js/vendor/LICENSE-jsQR](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/static/js/vendor/LICENSE-jsQR)
- [app/static/js/vendor/jsQR.js](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/static/js/vendor/jsQR.js)

## app/templates

- [app/templates/_account_alert_icons.html](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/templates/_account_alert_icons.html)
- [app/templates/_university_notice_nav.html](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/templates/_university_notice_nav.html)
- [app/templates/_university_notices.html](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/templates/_university_notices.html)
- [app/templates/access_operator_scanner.html](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/templates/access_operator_scanner.html)
- [app/templates/admin_access_control.html](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/templates/admin_access_control.html)
- [app/templates/admin_attendance_history.html](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/templates/admin_attendance_history.html)
- [app/templates/admin_base.html](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/templates/admin_base.html)
- [app/templates/admin_configuration.html](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/templates/admin_configuration.html)
- [app/templates/admin_contact_messages.html](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/templates/admin_contact_messages.html)
- [app/templates/admin_dashboard.html](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/templates/admin_dashboard.html)
- [app/templates/admin_qr_scanner.html](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/templates/admin_qr_scanner.html)
- [app/templates/admin_send_notices.html](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/templates/admin_send_notices.html)
- [app/templates/admin_user_change_password.html](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/templates/admin_user_change_password.html)
- [app/templates/admin_user_change_role.html](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/templates/admin_user_change_role.html)
- [app/templates/admin_user_delete.html](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/templates/admin_user_delete.html)
- [app/templates/admin_user_edit.html](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/templates/admin_user_edit.html)
- [app/templates/admin_user_update_user_id.html](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/templates/admin_user_update_user_id.html)
- [app/templates/admin_users.html](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/templates/admin_users.html)
- [app/templates/admin_validation_codes.html](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/templates/admin_validation_codes.html)
- [app/templates/attendance_classes.html](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/templates/attendance_classes.html)
- [app/templates/auth_admin_mfa.html](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/templates/auth_admin_mfa.html)
- [app/templates/auth_base.html](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/templates/auth_base.html)
- [app/templates/auth_force_password_change.html](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/templates/auth_force_password_change.html)
- [app/templates/auth_forgot_password.html](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/templates/auth_forgot_password.html)
- [app/templates/auth_login.html](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/templates/auth_login.html)
- [app/templates/auth_register.html](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/templates/auth_register.html)
- [app/templates/auth_reset_password.html](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/templates/auth_reset_password.html)
- [app/templates/auth_unlock_login.html](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/templates/auth_unlock_login.html)
- [app/templates/credential_card.html](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/templates/credential_card.html)
- [app/templates/credential_management.html](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/templates/credential_management.html)
- [app/templates/credential_messages.html](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/templates/credential_messages.html)
- [app/templates/credential_report.html](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/templates/credential_report.html)
- [app/templates/credential_visitor.html](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/templates/credential_visitor.html)
- [app/templates/credential_visitor_base.html](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/templates/credential_visitor_base.html)
- [app/templates/credential_visitor_pass.html](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/templates/credential_visitor_pass.html)
- [app/templates/personal_access_control.html](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/templates/personal_access_control.html)
- [app/templates/personal_access_events.html](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/templates/personal_access_events.html)
- [app/templates/personal_base.html](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/templates/personal_base.html)
- [app/templates/personal_configuration.html](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/templates/personal_configuration.html)
- [app/templates/personal_dashboard.html](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/templates/personal_dashboard.html)
- [app/templates/personal_qr_scanner.html](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/templates/personal_qr_scanner.html)
- [app/templates/professor_access_control.html](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/templates/professor_access_control.html)
- [app/templates/professor_base.html](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/templates/professor_base.html)
- [app/templates/professor_configuration.html](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/templates/professor_configuration.html)
- [app/templates/professor_dashboard.html](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/templates/professor_dashboard.html)
- [app/templates/professor_qr_scanner.html](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/templates/professor_qr_scanner.html)
- [app/templates/public_landing.html](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/templates/public_landing.html)
- [app/templates/qr_camera_widget.html](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/templates/qr_camera_widget.html)
- [app/templates/student_access_control.html](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/templates/student_access_control.html)
- [app/templates/student_attendance_history.html](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/templates/student_attendance_history.html)
- [app/templates/student_base.html](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/templates/student_base.html)
- [app/templates/student_configuration.html](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/templates/student_configuration.html)
- [app/templates/student_dashboard.html](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/templates/student_dashboard.html)
- [app/templates/student_qr_scanner.html](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/templates/student_qr_scanner.html)
- [app/templates/support_chat.html](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/templates/support_chat.html)
- [app/templates/university_notice_inbox.html](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/templates/university_notice_inbox.html)

## app/translations_admin.py

- [app/translations_admin.py](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/translations_admin.py)

## app/utils

- [app/utils/__init__.py](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/utils/__init__.py)
- [app/utils/local_time.py](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/utils/local_time.py)
- [app/utils/password_policy.py](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/utils/password_policy.py)
- [app/utils/security.py](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/utils/security.py)
- [app/utils/session_security.py](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/utils/session_security.py)

## docs

- [docs/PROYECTO_INTEGRADOR_II_SEGURIDAD_2026.md](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/docs/PROYECTO_INTEGRADOR_II_SEGURIDAD_2026.md)

## scripts

- [scripts/backup_sqlite.py](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/scripts/backup_sqlite.py)
- [scripts/database_health.py](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/scripts/database_health.py)
- [scripts/reconnect_after_history_cleanup.ps1](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/scripts/reconnect_after_history_cleanup.ps1)
- [scripts/reset_all_users.py](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/scripts/reset_all_users.py)
- [scripts/safe_update.ps1](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/scripts/safe_update.ps1)
- [scripts/sync_latest.ps1](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/scripts/sync_latest.ps1)

## seeds

- [seeds/backfill_user_id_code.py](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/seeds/backfill_user_id_code.py)
- [seeds/check_users.py](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/seeds/check_users.py)
- [seeds/create_validation_code.py](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/seeds/create_validation_code.py)
- [seeds/reset_admin_password.py](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/seeds/reset_admin_password.py)

## tests

- [tests/test_unitrack.py](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/tests/test_unitrack.py)


## Source map update — immutable roles

The archived source link to admin_user_change_role.html describes the original snapshot only. That template is removed on the new branch. See [implementation](https://github.com/Peyman-mxli/unitrack/commit/fd63fe3d1f414149fb16b0cd105f1f797cef9ca6) and [verification](../testing/2026-11-29-immutable-roles.md).


## Supplement — deployed revision e4c4806

The original inventory and pinned lesson excerpts above are preserved for reproducibility. This supplement lists 36 additional source paths present at the reviewed deployed revision. File presence is not a new line-by-line source review or execution endorsement. Migration, transfer and credential-rotation scripts are controlled maintenance tools, not routine startup commands; never rerun the one-time transfer or use them on live data for practice.

### Added source, templates, maintenance and tests

- [app/services/auth_rate_limit_service.py](https://github.com/Peyman-mxli/unitrack/blob/e4c4806b8115f906b43ec1462f705d6b12cffb35/app/services/auth_rate_limit_service.py)
- [app/services/brevo_email_transport.py](https://github.com/Peyman-mxli/unitrack/blob/e4c4806b8115f906b43ec1462f705d6b12cffb35/app/services/brevo_email_transport.py)
- [app/services/cloud_photo_response.py](https://github.com/Peyman-mxli/unitrack/blob/e4c4806b8115f906b43ec1462f705d6b12cffb35/app/services/cloud_photo_response.py)
- [app/services/managed_database.py](https://github.com/Peyman-mxli/unitrack/blob/e4c4806b8115f906b43ec1462f705d6b12cffb35/app/services/managed_database.py)
- [app/services/photo_reference_migration.py](https://github.com/Peyman-mxli/unitrack/blob/e4c4806b8115f906b43ec1462f705d6b12cffb35/app/services/photo_reference_migration.py)
- [app/services/photo_storage_config.py](https://github.com/Peyman-mxli/unitrack/blob/e4c4806b8115f906b43ec1462f705d6b12cffb35/app/services/photo_storage_config.py)
- [app/services/scan_browser_flow.py](https://github.com/Peyman-mxli/unitrack/blob/e4c4806b8115f906b43ec1462f705d6b12cffb35/app/services/scan_browser_flow.py)
- [app/services/supabase_photo_storage.py](https://github.com/Peyman-mxli/unitrack/blob/e4c4806b8115f906b43ec1462f705d6b12cffb35/app/services/supabase_photo_storage.py)
- [app/templates/visitor_access_summary.html](https://github.com/Peyman-mxli/unitrack/blob/e4c4806b8115f906b43ec1462f705d6b12cffb35/app/templates/visitor_access_summary.html)
- [scripts/check_homepage_assets.py](https://github.com/Peyman-mxli/unitrack/blob/e4c4806b8115f906b43ec1462f705d6b12cffb35/scripts/check_homepage_assets.py)
- [scripts/check_mobile_layout.py](https://github.com/Peyman-mxli/unitrack/blob/e4c4806b8115f906b43ec1462f705d6b12cffb35/scripts/check_mobile_layout.py)
- [scripts/check_postgres_bootstrap.py](https://github.com/Peyman-mxli/unitrack/blob/e4c4806b8115f906b43ec1462f705d6b12cffb35/scripts/check_postgres_bootstrap.py)
- [scripts/create_fresh_migration_backup.py](https://github.com/Peyman-mxli/unitrack/blob/e4c4806b8115f906b43ec1462f705d6b12cffb35/scripts/create_fresh_migration_backup.py)
- [scripts/plan_recovery_photo_migration.py](https://github.com/Peyman-mxli/unitrack/blob/e4c4806b8115f906b43ec1462f705d6b12cffb35/scripts/plan_recovery_photo_migration.py)
- [scripts/rehearse_cloud_photo_application.py](https://github.com/Peyman-mxli/unitrack/blob/e4c4806b8115f906b43ec1462f705d6b12cffb35/scripts/rehearse_cloud_photo_application.py)
- [scripts/rehearse_live_photo_migration.py](https://github.com/Peyman-mxli/unitrack/blob/e4c4806b8115f906b43ec1462f705d6b12cffb35/scripts/rehearse_live_photo_migration.py)
- [scripts/rehearse_managed_cloud_startup.py](https://github.com/Peyman-mxli/unitrack/blob/e4c4806b8115f906b43ec1462f705d6b12cffb35/scripts/rehearse_managed_cloud_startup.py)
- [scripts/rehearse_postgres_migration.py](https://github.com/Peyman-mxli/unitrack/blob/e4c4806b8115f906b43ec1462f705d6b12cffb35/scripts/rehearse_postgres_migration.py)
- [scripts/rehearse_recovery_application.py](https://github.com/Peyman-mxli/unitrack/blob/e4c4806b8115f906b43ec1462f705d6b12cffb35/scripts/rehearse_recovery_application.py)
- [scripts/rehearse_recovery_migration.py](https://github.com/Peyman-mxli/unitrack/blob/e4c4806b8115f906b43ec1462f705d6b12cffb35/scripts/rehearse_recovery_migration.py)
- [scripts/rehearse_supabase_storage.py](https://github.com/Peyman-mxli/unitrack/blob/e4c4806b8115f906b43ec1462f705d6b12cffb35/scripts/rehearse_supabase_storage.py)
- [scripts/rotate_cloud_runtime_password.py](https://github.com/Peyman-mxli/unitrack/blob/e4c4806b8115f906b43ec1462f705d6b12cffb35/scripts/rotate_cloud_runtime_password.py)
- [scripts/run_final_regressions.py](https://github.com/Peyman-mxli/unitrack/blob/e4c4806b8115f906b43ec1462f705d6b12cffb35/scripts/run_final_regressions.py)
- [scripts/transfer_verified_cloud_recovery.py](https://github.com/Peyman-mxli/unitrack/blob/e4c4806b8115f906b43ec1462f705d6b12cffb35/scripts/transfer_verified_cloud_recovery.py)
- [scripts/verify_cloud_schema_and_runtime.py](https://github.com/Peyman-mxli/unitrack/blob/e4c4806b8115f906b43ec1462f705d6b12cffb35/scripts/verify_cloud_schema_and_runtime.py)
- [scripts/verify_recovery_backup.py](https://github.com/Peyman-mxli/unitrack/blob/e4c4806b8115f906b43ec1462f705d6b12cffb35/scripts/verify_recovery_backup.py)
- [scripts/verify_recovery_credentials.py](https://github.com/Peyman-mxli/unitrack/blob/e4c4806b8115f906b43ec1462f705d6b12cffb35/scripts/verify_recovery_credentials.py)
- [scripts/verify_recovery_photos.py](https://github.com/Peyman-mxli/unitrack/blob/e4c4806b8115f906b43ec1462f705d6b12cffb35/scripts/verify_recovery_photos.py)
- [scripts/verify_supabase_photo_adapter.py](https://github.com/Peyman-mxli/unitrack/blob/e4c4806b8115f906b43ec1462f705d6b12cffb35/scripts/verify_supabase_photo_adapter.py)
- [tests/run_postgresql_photo_migration.py](https://github.com/Peyman-mxli/unitrack/blob/e4c4806b8115f906b43ec1462f705d6b12cffb35/tests/run_postgresql_photo_migration.py)
- [tests/run_postgresql_regressions.py](https://github.com/Peyman-mxli/unitrack/blob/e4c4806b8115f906b43ec1462f705d6b12cffb35/tests/run_postgresql_regressions.py)
- [tests/test_brevo_email_transport.py](https://github.com/Peyman-mxli/unitrack/blob/e4c4806b8115f906b43ec1462f705d6b12cffb35/tests/test_brevo_email_transport.py)
- [tests/test_cloud_photo_writes.py](https://github.com/Peyman-mxli/unitrack/blob/e4c4806b8115f906b43ec1462f705d6b12cffb35/tests/test_cloud_photo_writes.py)
- [tests/test_photo_reference_migration.py](https://github.com/Peyman-mxli/unitrack/blob/e4c4806b8115f906b43ec1462f705d6b12cffb35/tests/test_photo_reference_migration.py)
- [tests/test_photo_storage_config.py](https://github.com/Peyman-mxli/unitrack/blob/e4c4806b8115f906b43ec1462f705d6b12cffb35/tests/test_photo_storage_config.py)
- [tests/test_supabase_photo_storage.py](https://github.com/Peyman-mxli/unitrack/blob/e4c4806b8115f906b43ec1462f705d6b12cffb35/tests/test_supabase_photo_storage.py)

### Current changed entry points

- [app/templates/auth_admin_mfa.html](https://github.com/Peyman-mxli/unitrack/blob/e4c4806b8115f906b43ec1462f705d6b12cffb35/app/templates/auth_admin_mfa.html)
- [app/templates/public_landing.html](https://github.com/Peyman-mxli/unitrack/blob/e4c4806b8115f906b43ec1462f705d6b12cffb35/app/templates/public_landing.html)
- [app/routes/auth_routes.py](https://github.com/Peyman-mxli/unitrack/blob/e4c4806b8115f906b43ec1462f705d6b12cffb35/app/routes/auth_routes.py)
- [app/__init__.py](https://github.com/Peyman-mxli/unitrack/blob/e4c4806b8115f906b43ec1462f705d6b12cffb35/app/__init__.py)
- [config.py](https://github.com/Peyman-mxli/unitrack/blob/e4c4806b8115f906b43ec1462f705d6b12cffb35/config.py)
- [requirements.txt](https://github.com/Peyman-mxli/unitrack/blob/e4c4806b8115f906b43ec1462f705d6b12cffb35/requirements.txt)
- [app/templates/professor_base.html](https://github.com/Peyman-mxli/unitrack/blob/e4c4806b8115f906b43ec1462f705d6b12cffb35/app/templates/professor_base.html)
- [app/templates/professor_dashboard.html](https://github.com/Peyman-mxli/unitrack/blob/e4c4806b8115f906b43ec1462f705d6b12cffb35/app/templates/professor_dashboard.html)
- [app/templates/personal_dashboard.html](https://github.com/Peyman-mxli/unitrack/blob/e4c4806b8115f906b43ec1462f705d6b12cffb35/app/templates/personal_dashboard.html)
- [app/templates/credential_visitor_pass.html](https://github.com/Peyman-mxli/unitrack/blob/e4c4806b8115f906b43ec1462f705d6b12cffb35/app/templates/credential_visitor_pass.html)
- [app/templates/admin_access_control.html](https://github.com/Peyman-mxli/unitrack/blob/e4c4806b8115f906b43ec1462f705d6b12cffb35/app/templates/admin_access_control.html)
- [tests/test_unitrack.py](https://github.com/Peyman-mxli/unitrack/blob/e4c4806b8115f906b43ec1462f705d6b12cffb35/tests/test_unitrack.py)
- [.github/workflows/unittests.yml](https://github.com/Peyman-mxli/unitrack/blob/e4c4806b8115f906b43ec1462f705d6b12cffb35/.github/workflows/unittests.yml)

[Current architecture](../deployment/ONLINE-ARCHITECTURE.md) | [Current MFA acceptance](../testing/ADMIN-MFA-BRANDING.md)
