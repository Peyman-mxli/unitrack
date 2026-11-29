# UT-001 — Immutable account roles: verification lab

Date: 29 November 2026
Implementation: [fd63fe3](https://github.com/Peyman-mxli/unitrack/commit/fd63fe3d1f414149fb16b0cd105f1f797cef9ca6)
Environment: Windows, PowerShell, Python 3.11 virtual environment.
Evidence: Developer-supplied local console output. Pull request CI pending.

## Security policy

I chose immutable account roles. No application user, including administrators, may change an existing account's role. Deactivate obsolete accounts and register a new account with the authorized role and distinct available username/email. Delete unused accounts only when existing protection rules allow; retain issued credentials and protected history by deactivating those accounts. Existing deactivation is reversible. Privileged account provisioning and permanent retirement are separate follow-up concerns.

## Before and after

| Test | Outcome | Time |
|---|---|---|
| Existing approved QR rotation baseline | 1 passed | 2.751 s |
| Superseded role-transition regression | 3 failing subtests in 1 test | 2.879 s |
| Immutable-role targeted tests | 2 passed | 7.149 s |
| Entire new Windows suite | 86 passed, 0 failures, 0 errors | 39.925 s |

The old role-transition fix was not merged; the approved design replaces the feature with denial. No actual credential strings are published.

## Run the tests

From a development clone containing the implementation revision:

```powershell
cd C:\unitrack-new
.\.venv\Scripts\python.exe -m unittest discover -s tests -p "test_unitrack.py" -k test_immutable_roles -v
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

Actual targeted output (sanitized):

```text
test_immutable_roles_block_all_authenticated_role_changes ... ok
test_immutable_roles_orm_and_account_lifecycle ... ok
Ran 2 tests in 7.149s
OK
```

Actual full suite summary:

```text
Ran 86 tests in 39.925s
OK
```

## Actual test source

These methods belong in UniTrackTests and rely on its isolated fixtures.

```python
    def test_immutable_roles_block_all_authenticated_role_changes(self):
        """No existing role can be changed via the old route or profile edit."""
        from werkzeug.security import generate_password_hash
        from app.models.user_model import User
        from app.services.permanent_credential_service import (
            permanent_credential_for_user, resolve_permanent_credential,
        )

        with self.app.app_context():
            person = User(username="ImmutableRoleMember",
                email="immutable-role-member@example.test",
                first_name="Immutable", last_name="Member", phone="0000000000",
                role="estudiante", language="es", is_active_user=True,
                password_hash=generate_password_hash("TestingPassword123!"))
            visitor = User(username="ImmutableRoleVisitor",
                email="immutable-role-visitor@example.test",
                first_name="Immutable", last_name="Visitor", phone="0000000000",
                role="visitante", language="es", is_active_user=True,
                password_hash=generate_password_hash("TestingPassword123!"))
            self.db.session.add_all([person, visitor])
            self.db.session.commit()
            uid = person.id
            token, manual = permanent_credential_for_user(person)
            actors = {
                item.username: (item.id, item.role)
                for item in self.db.session.execute(self.db.select(User).where(
                    User.username.in_(["Admin", "ImmutableRoleMember", "TeacherA",
                                       "StaffA", "ImmutableRoleVisitor"])
                )).scalars()
            }
        for username, (actor_id, original_role) in actors.items():
            with self.subTest(actor=username):
                client = self._signed_in_client(username)
                with client.session_transaction() as sess:
                    csrf = sess.get("csrf_token")
                self.assertTrue(csrf)
                for target_id in {uid, actor_id}:
                    url = f"/admin/users/{target_id}/change-role"
                    with client.get(url) as response:
                        self.assertEqual(response.status_code, 403)
                    with client.post(url, data={"csrf_token": csrf, "role": "administrativo"}) as response:
                        self.assertEqual(response.status_code, 403)
                    with client.post(url, json={"role": "docente"},
                                     headers={"X-CSRF-Token": csrf}) as response:
                        self.assertEqual(response.status_code, 403)
                with self.app.app_context():
                    self.assertEqual(self.db.session.get(User, actor_id).role, original_role)
                    self.assertEqual(self.db.session.get(User, uid).role, "estudiante")

        admin = self._signed_in_client("Admin")
        for url in ("/admin/users", f"/admin/users/{uid}/edit"):
            with admin.get(url) as response:
                self.assertEqual(response.status_code, 200)
                self.assertNotIn(b"/change-role", response.data)
        with admin.session_transaction() as sess:
            csrf = sess.get("csrf_token")
        with admin.post(f"/admin/users/{uid}/update",
                        data={"csrf_token": csrf, "role": "administrativo"}) as response:
            self.assertEqual(response.status_code, 403)
        with admin.post(f"/admin/users/{uid}/update", json={"new_role": "docente"},
                        headers={"X-CSRF-Token": csrf}) as response:
            self.assertEqual(response.status_code, 403)
        with self.app.app_context():
            person = self.db.session.get(User, uid)
            self.assertEqual(person.role, "estudiante")
            self.assertTrue(permanent_credential_for_user(person) == (token, manual))
            for value in (token, manual):
                self.assertEqual(resolve_permanent_credential(value)[0].id, uid)

    def test_immutable_roles_orm_and_account_lifecycle(self):
        """Allow new accounts; block ORM role mutation and preserve issued identities."""
        from app.models.user_model import User
        from app.routes.admin_views import can_delete_user
        from app.services.permanent_credential_service import (
            permanent_credential_for_user, resolve_permanent_credential,
        )
        with self.app.app_context():
            old = User(username="ImmutableOldMember", email="immutable-old@example.test",
                first_name="Old", last_name="Member", phone="0000000000",
                role="estudiante", language="es", is_active_user=True,
                password_hash="not-used-in-this-test")
            self.db.session.add(old)
            self.db.session.commit()
            uid = old.id
            token, manual = permanent_credential_for_user(old)
            with self.assertRaises(ValueError):
                old.role = "administrativo"
            self.db.session.rollback()
            old = self.db.session.get(User, uid)
            self.assertEqual(old.role, "estudiante")
            old.first_name = "Updated"
            self.db.session.commit()
            admin = self.db.session.execute(self.db.select(User).where(
                User.username == "Admin")).scalar_one()
            allowed, _ = can_delete_user(old, admin)
            self.assertFalse(allowed, "Issued accounts must be deactivated, not deleted")

        client = self._signed_in_client("Admin")
        with client.get(f"/admin/users/{uid}/edit") as page:
            self.assertEqual(page.status_code, 200)
            match = re.search(rb'name="csrf_token" value="([^"]+)"', page.data)
            self.assertIsNotNone(match)
            csrf = match.group(1).decode()
        with client.post(f"/admin/users/{uid}/toggle-active",
                         data={"csrf_token": csrf}) as response:
            self.assertEqual(response.status_code, 302)
        with self.app.app_context():
            old = self.db.session.get(User, uid)
            self.assertFalse(old.is_active_user)
            self.assertEqual(old.role, "estudiante")
            for value in (token, manual):
                with self.assertRaises(ValueError):
                    resolve_permanent_credential(value)
            new = User(username="ImmutableNewMember", email="immutable-new@example.test",
                first_name="New", last_name="Member", phone="0000000000",
                role="docente", language="es", is_active_user=True,
                password_hash="not-used-in-this-test")
            self.db.session.add(new)
            self.db.session.commit()
            self.assertNotEqual(new.id, uid)
            self.assertEqual(new.role, "docente")
            new_token, new_code = permanent_credential_for_user(new)
            self.assertTrue(new_token != token and new_code != manual)
            self.assertEqual(resolve_permanent_credential(new_token)[0].id, new.id)
```

## Coverage and limitations

The tests check all five authenticated roles against legacy GET/POST role changes, form and JSON role injection on administrator profile edits, removal of UI controls, unchanged role and credentials, the SQLAlchemy attribute guard, deactivation, old-code denial, and separate new identity creation at model level. Existing registration and approved QR rotation regressions also passed. This does not prove resistance to direct database-owner writes or ORM bulk SQL updates. Four static-file ResourceWarnings and email configuration/fallback diagnostics remain. Real SMTP delivery, temporary visitor-pass retirement, and irreversible account retirement are not verified. GitHub PR CI passed and merged.

## Complete test inventory

All 86 test methods passed in the supplied Windows run.

1. `test_access_control_shared_admin_design_and_private_member_history` — PASS
2. `test_account_headers_keep_user_name_on_shared_pages` — PASS
3. `test_account_security_records_are_cleaned_on_allowed_user_deletion` — PASS
4. `test_admin_access_control_contains_camera_and_confirm_button` — PASS
5. `test_admin_access_control_scans_signed_qr_on_same_page` — PASS
6. `test_admin_and_teacher_camera_script_present` — PASS
7. `test_admin_can_deactivate_and_reactivate_without_deleting_user` — PASS
8. `test_admin_dashboard_shows_population_presence_and_notices` — PASS
9. `test_admin_guest_pass_expiry_and_visitor_history` — PASS
10. `test_admin_history_shows_other_user_checkin_and_checkout` — PASS
11. `test_admin_mfa_enrollment_challenge_and_one_use_recovery` — PASS
12. `test_admin_mfa_production_enrollment_policy_and_totp_replay` — PASS
13. `test_admin_pages_show_section_titles_without_repeated_dashboard_heading` — PASS
14. `test_admin_sidebar_uses_professional_svg_icons` — PASS
15. `test_admin_visitor_pass_duration_options_from_ten_minutes_to_72_hours` — PASS
16. `test_administrator_pages_render` — PASS
17. `test_all_role_photo_forms_reject_disguised_files_without_changing_account` — PASS
18. `test_attendance_history_blocks_permanent_user_deletion` — PASS
19. `test_camera_decoding_fallback_is_self_hosted` — PASS
20. `test_chat_polling_is_private_and_admin_can_delete_one_thread` — PASS
21. `test_compact_report_link_and_header_alerts_for_each_role` — PASS
22. `test_csrf_rejects_unprotected_form` — PASS
23. `test_database_health_creates_verified_backup_without_changing_rows` — PASS
24. `test_database_health_detects_missing_corrupt_and_outdated_schema` — PASS
25. `test_each_role_displays_own_secure_qr_and_temporary_code` — PASS
26. `test_email_never_sends_credentials_without_tls` — PASS
27. `test_five_failures_email_approval_and_five_fresh_attempts` — PASS
28. `test_get_logout_is_not_allowed` — PASS
29. `test_hosted_mode_never_accepts_student_self_scans` — PASS
30. `test_immediate_duplicate_scan_never_checks_out` — PASS
31. `test_immutable_roles_block_all_authenticated_role_changes` — PASS
32. `test_immutable_roles_orm_and_account_lifecycle` — PASS
33. `test_in_app_support_reply_badge_clears_only_after_read` — PASS
34. `test_inbox_notifications_for_student_teacher_staff` — PASS
35. `test_login_and_password_recovery_do_not_reveal_account_existence` — PASS
36. `test_login_page_and_csrf_work_together` — PASS
37. `test_login_username_case_insensitive` — PASS
38. `test_manual_access_code_registers_once_and_invalidates_matching_qr` — PASS
39. `test_new_qr_closes_preexisting_open_entry_without_deleting_history` — PASS
40. `test_notice_form_protected_by_csrf` — PASS
41. `test_notifications_only_in_inbox_not_every_admin_page` — PASS
42. `test_operator_scanner_is_inside_control_de_acceso` — PASS
43. `test_password_change_revokes_other_sessions_and_json_requires_csrf` — PASS
44. `test_password_history_rejects_previous_passwords_after_multiple_changes` — PASS
45. `test_permanent_cards_and_approved_qr_rotation` — PASS
46. `test_permanent_qr_reuses_same_code_for_multiple_visits` — PASS
47. `test_personal_id_cards_use_normal_role_dashboards_and_print_only_card` — PASS
48. `test_photo_upload_service_rejects_spoofs_and_strips_metadata` — PASS
49. `test_private_profile_photos_require_login_and_owner` — PASS
50. `test_private_response_security_headers` — PASS
51. `test_production_rejects_weak_session_secret` — PASS
52. `test_professor_history_live_without_new_qr_generation` — PASS
53. `test_professor_student_staff_pages_have_live_history_widget` — PASS
54. `test_public_campus_background_image_is_served` — PASS
55. `test_public_contact_form_stores_messages_and_admin_can_review_them` — PASS
56. `test_public_contact_optional_admin_email_and_failure_fallback` — PASS
57. `test_public_contact_per_ip_rate_limit` — PASS
58. `test_public_contact_rejects_invalid_and_unsafe_submissions` — PASS
59. `test_public_favicon_and_logo_are_served` — PASS
60. `test_public_homepage_all_roles_and_updated_campus_mission` — PASS
61. `test_public_homepage_reflects_current_qr_campus_access_features` — PASS
62. `test_public_landing_feature_cards_link_to_explanations_and_logo_goes_top` — PASS
63. `test_public_landing_preserves_existing_login_and_registration` — PASS
64. `test_public_mobile_get_does_not_check_in` — PASS
65. `test_qr_only_navigation_disables_academic_attendance` — PASS
66. `test_qr_replacement_request_review_and_history_stay_in_credentials` — PASS
67. `test_registered_visitor_account_requires_admin_permission` — PASS
68. `test_registration_consumes_validation_code_once` — PASS
69. `test_required_password_change_prevents_dashboard_until_changed` — PASS
70. `test_role_access_history_shows_each_event_with_counts` — PASS
71. `test_role_targeted_notices_and_admin_only_publishing` — PASS
72. `test_same_professor_qr_checkin_then_checkout_and_history` — PASS
73. `test_same_qr_checkout_remains_valid_after_initial_five_minutes` — PASS
74. `test_scanner_rejects_unsigned_identifier` — PASS
75. `test_signed_in_users_can_report_issues_to_private_admin_inbox` — PASS
76. `test_signed_qr_is_one_use` — PASS
77. `test_strong_new_password_policy_and_exact_hashing` — PASS
78. `test_student_cannot_self_check_in_or_out` — PASS
79. `test_student_has_one_access_page_with_personal_qr_and_history` — PASS
80. `test_student_local_scanner_records_own_entry_exit_and_global_history` — PASS
81. `test_two_people_in_same_role_get_independent_codes` — PASS
82. `test_two_way_support_chat_can_only_be_closed_by_admin` — PASS
83. `test_unread_notification_redirects_once_then_dashboard_after_read` — PASS
84. `test_valid_signed_qr_operator_scan_creates_one_access_event` — PASS
85. `test_visitor_movements_appear_in_unified_admin_campus_history` — PASS
86. `test_visitor_photo_upload_private_credential_and_existing_pass_update` — PASS

## Cross-platform verification and integration — 29 November 2026

[Pull request #3](https://github.com/Peyman-mxli/unitrack/pull/3) passed all checks at revision `830a899`: [Linux](https://github.com/Peyman-mxli/unitrack/actions/runs/46263620897/job/141348573032) ran 86 tests in 16.821 s; [Windows updater](https://github.com/Peyman-mxli/unitrack/actions/runs/46263620897/job/141348573195) ran 86 tests in 50.496 s and two additional 84-test runs (48.117 s, 47.652 s), all OK. [Security audit](https://github.com/Peyman-mxli/unitrack/actions/runs/46263620940) succeeded. Merged into main at [028cc59](https://github.com/Peyman-mxli/unitrack/commit/028cc59e416aa07aec0a676aba854901c15a27dc). Local Windows previously passed 86/86 in 39.925 s. UT-001 is resolved under the approved application-level immutable-role policy. Direct database/bulk writes, reversible deactivation, distinct registration identifiers, temporary visitor-pass retirement and privileged provisioning remain limitations/follow-up concerns. Post-merge workflow results are not yet recorded.
