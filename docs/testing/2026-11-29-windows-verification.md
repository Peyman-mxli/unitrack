# UniTrack — Windows integration and regression verification

**Date:** 29 November 2026  
**Revision:** `b4277e1`  
**Environment:** Local Windows, Python 3.11, PowerShell, project virtual environment  
**Evidence:** Developer-supplied console output; independently inspected GitHub Actions logs. This is a sanitized transcription/summary, not a raw terminal log.

## Local results

| Test scope | Before correction | After correction | Time |
|---|---|---|---|
| UT-002 targeted regression | FAIL (WinError 32; ResourceWarning) | PASS | 3.047 s before / 3.109 s after |
| Complete local integration suite | Not rerun before this correction | 84 passed, 0 failed, 0 errors | 38.353 s |
| Live campus JPEG | Original HTTP 404 | PASS (HTTP 200) | Not recorded |
| Live favicon | Original HTTP 404 | PASS (HTTP 200) | Not recorded |

### Reproducible command and recorded output

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

```text
Ran 84 tests in 38.353s

OK
```

### UT-002 before correction (sanitized excerpt)

```text
PermissionError: [WinError 32] The process cannot access the file because it is being used by another process
ResourceWarning: unclosed file <_io.BufferedReader ...>
AssertionError: True is not false
Ran 1 test in 3.047s
FAILED (failures=1)
```

### UT-002 after correction

```text
test_visitor_photo_upload_private_credential_and_existing_pass_update ... ok
Ran 1 test in 3.109s
OK
```

## CI independently verified

| Job | Outcome |
|---|---|
| Linux integration | 84/84, 23.286 s |
| Windows updater | Success; three 84-test runs reported (49.822 s, 53.678 s, 47.426 s) |
| Security audit | Success |

[Fix commit](https://github.com/Peyman-mxli/unitrack/commit/b4277e1af1d2ea495574a0a6043dfb143b01ee80) · [Linux integration job](https://github.com/Peyman-mxli/unitrack/actions/runs/46257204231/job/141328435998) · [Windows updater job](https://github.com/Peyman-mxli/unitrack/actions/runs/46257204231/job/141328435688) · [Security audit](https://github.com/Peyman-mxli/unitrack/actions/runs/46257204269)

## Full test inventory

The following 84 test methods are drawn from the verified source. The supplied local run reports all 84 passed, with no failures, errors or skipped tests.

| # | Test method | Local result |
|---:|---|---|
| 1 | `test_access_control_shared_admin_design_and_private_member_history` | PASS |
| 2 | `test_account_headers_keep_user_name_on_shared_pages` | PASS |
| 3 | `test_account_security_records_are_cleaned_on_allowed_user_deletion` | PASS |
| 4 | `test_admin_access_control_contains_camera_and_confirm_button` | PASS |
| 5 | `test_admin_access_control_scans_signed_qr_on_same_page` | PASS |
| 6 | `test_admin_and_teacher_camera_script_present` | PASS |
| 7 | `test_admin_can_deactivate_and_reactivate_without_deleting_user` | PASS |
| 8 | `test_admin_dashboard_shows_population_presence_and_notices` | PASS |
| 9 | `test_admin_guest_pass_expiry_and_visitor_history` | PASS |
| 10 | `test_admin_history_shows_other_user_checkin_and_checkout` | PASS |
| 11 | `test_admin_mfa_enrollment_challenge_and_one_use_recovery` | PASS |
| 12 | `test_admin_mfa_production_enrollment_policy_and_totp_replay` | PASS |
| 13 | `test_admin_pages_show_section_titles_without_repeated_dashboard_heading` | PASS |
| 14 | `test_admin_sidebar_uses_professional_svg_icons` | PASS |
| 15 | `test_admin_visitor_pass_duration_options_from_ten_minutes_to_72_hours` | PASS |
| 16 | `test_administrator_pages_render` | PASS |
| 17 | `test_all_role_photo_forms_reject_disguised_files_without_changing_account` | PASS |
| 18 | `test_attendance_history_blocks_permanent_user_deletion` | PASS |
| 19 | `test_camera_decoding_fallback_is_self_hosted` | PASS |
| 20 | `test_chat_polling_is_private_and_admin_can_delete_one_thread` | PASS |
| 21 | `test_compact_report_link_and_header_alerts_for_each_role` | PASS |
| 22 | `test_csrf_rejects_unprotected_form` | PASS |
| 23 | `test_database_health_creates_verified_backup_without_changing_rows` | PASS |
| 24 | `test_database_health_detects_missing_corrupt_and_outdated_schema` | PASS |
| 25 | `test_each_role_displays_own_secure_qr_and_temporary_code` | PASS |
| 26 | `test_email_never_sends_credentials_without_tls` | PASS |
| 27 | `test_five_failures_email_approval_and_five_fresh_attempts` | PASS |
| 28 | `test_get_logout_is_not_allowed` | PASS |
| 29 | `test_hosted_mode_never_accepts_student_self_scans` | PASS |
| 30 | `test_immediate_duplicate_scan_never_checks_out` | PASS |
| 31 | `test_in_app_support_reply_badge_clears_only_after_read` | PASS |
| 32 | `test_inbox_notifications_for_student_teacher_staff` | PASS |
| 33 | `test_login_and_password_recovery_do_not_reveal_account_existence` | PASS |
| 34 | `test_login_page_and_csrf_work_together` | PASS |
| 35 | `test_login_username_case_insensitive` | PASS |
| 36 | `test_manual_access_code_registers_once_and_invalidates_matching_qr` | PASS |
| 37 | `test_new_qr_closes_preexisting_open_entry_without_deleting_history` | PASS |
| 38 | `test_notice_form_protected_by_csrf` | PASS |
| 39 | `test_notifications_only_in_inbox_not_every_admin_page` | PASS |
| 40 | `test_operator_scanner_is_inside_control_de_acceso` | PASS |
| 41 | `test_password_change_revokes_other_sessions_and_json_requires_csrf` | PASS |
| 42 | `test_password_history_rejects_previous_passwords_after_multiple_changes` | PASS |
| 43 | `test_permanent_cards_and_approved_qr_rotation` | PASS |
| 44 | `test_permanent_qr_reuses_same_code_for_multiple_visits` | PASS |
| 45 | `test_personal_id_cards_use_normal_role_dashboards_and_print_only_card` | PASS |
| 46 | `test_photo_upload_service_rejects_spoofs_and_strips_metadata` | PASS |
| 47 | `test_private_profile_photos_require_login_and_owner` | PASS |
| 48 | `test_private_response_security_headers` | PASS |
| 49 | `test_production_rejects_weak_session_secret` | PASS |
| 50 | `test_professor_history_live_without_new_qr_generation` | PASS |
| 51 | `test_professor_student_staff_pages_have_live_history_widget` | PASS |
| 52 | `test_public_campus_background_image_is_served` | PASS |
| 53 | `test_public_contact_form_stores_messages_and_admin_can_review_them` | PASS |
| 54 | `test_public_contact_optional_admin_email_and_failure_fallback` | PASS |
| 55 | `test_public_contact_per_ip_rate_limit` | PASS |
| 56 | `test_public_contact_rejects_invalid_and_unsafe_submissions` | PASS |
| 57 | `test_public_favicon_and_logo_are_served` | PASS |
| 58 | `test_public_homepage_all_roles_and_updated_campus_mission` | PASS |
| 59 | `test_public_homepage_reflects_current_qr_campus_access_features` | PASS |
| 60 | `test_public_landing_feature_cards_link_to_explanations_and_logo_goes_top` | PASS |
| 61 | `test_public_landing_preserves_existing_login_and_registration` | PASS |
| 62 | `test_public_mobile_get_does_not_check_in` | PASS |
| 63 | `test_qr_only_navigation_disables_academic_attendance` | PASS |
| 64 | `test_qr_replacement_request_review_and_history_stay_in_credentials` | PASS |
| 65 | `test_registered_visitor_account_requires_admin_permission` | PASS |
| 66 | `test_registration_consumes_validation_code_once` | PASS |
| 67 | `test_required_password_change_prevents_dashboard_until_changed` | PASS |
| 68 | `test_role_access_history_shows_each_event_with_counts` | PASS |
| 69 | `test_role_targeted_notices_and_admin_only_publishing` | PASS |
| 70 | `test_same_professor_qr_checkin_then_checkout_and_history` | PASS |
| 71 | `test_same_qr_checkout_remains_valid_after_initial_five_minutes` | PASS |
| 72 | `test_scanner_rejects_unsigned_identifier` | PASS |
| 73 | `test_signed_in_users_can_report_issues_to_private_admin_inbox` | PASS |
| 74 | `test_signed_qr_is_one_use` | PASS |
| 75 | `test_strong_new_password_policy_and_exact_hashing` | PASS |
| 76 | `test_student_cannot_self_check_in_or_out` | PASS |
| 77 | `test_student_has_one_access_page_with_personal_qr_and_history` | PASS |
| 78 | `test_student_local_scanner_records_own_entry_exit_and_global_history` | PASS |
| 79 | `test_two_people_in_same_role_get_independent_codes` | PASS |
| 80 | `test_two_way_support_chat_can_only_be_closed_by_admin` | PASS |
| 81 | `test_unread_notification_redirects_once_then_dashboard_after_read` | PASS |
| 82 | `test_valid_signed_qr_operator_scan_creates_one_access_event` | PASS |
| 83 | `test_visitor_movements_appear_in_unified_admin_campus_history` | PASS |
| 84 | `test_visitor_photo_upload_private_credential_and_existing_pass_update` | PASS |

## Warnings and negative-path diagnostics

- Four ResourceWarnings: file responses for jsQR.js, qr-camera.js, access-history-live.js and protrack-mx-brand.svg. These tests passed; investigate test response closure as follow-up.
- Two password-change notification logs: MAIL_USERNAME is not configured. Password/security assertions passed; real SMTP delivery is not demonstrated.
- Contact-form mocked SMTP failure (OSError: SMTP down): test passed, exercising the fallback that keeps the report stored.
- Missing, corrupt and outdated database diagnostics are intentional negative test fixtures, not evidence of production database corruption. The isolated valid database schema check reported 30 expected tables present; backup verification passed.

## Conclusion

UT-002's reproduced test/CI regression is resolved. Production concurrent image requests and durable deferred cleanup remain separate concerns. UT-017 and UT-018 remain verified. Passing these tests does not establish that all other open findings are resolved.

[Testing instructions and code](README.md)
