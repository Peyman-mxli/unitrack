# UT-004 — Atomic visitor approval: verification lab

Date: 29 November 2026
Implementation: [55add52](https://github.com/Peyman-mxli/unitrack/commit/55add521330012c4669e480302ff343a74de5d75)
Environment: Windows, PowerShell, Python 3.11 virtual environment, isolated SQLite test database.
Evidence: developer-supplied console output for reproduction and targeted tests, and final full-suite summary. PR CI passed; merged into main. See final CI evidence below.

## Defect and correction

I reproduced a partial commit: an injected failure while saving the approval status left a committed pass and a pending request. The original regression expected zero passes but found one. I changed pass issuance to support a caller-owned transaction: the pending-only conditional UPDATE claims the request before issuing the pass, and the pass, approval state and reviewer metadata commit together. Exceptions roll back the entire operation. Direct guest issuance keeps its default commit behavior. The review endpoint rejects invalid decisions and handles exceptions.

## Actual results

| Test | Result | Duration |
|---|---|---|
| Original regression, b56e9f2 | Failed as expected: 1 != 0 | 2.238 s |
| Three targeted regressions | 3 passed | 2.422 s |
| Full suite | 89 passed, 0 failures/errors reported | 39.034 s |

```powershell
cd C:\unitrack-new
.\.venv\Scripts\python.exe -m unittest discover -s tests -p "test_unitrack.py" -k test_visitor_approval -v
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

Actual targeted result (sanitized):

```text
test_visitor_approval_concurrent_reviews_issue_one_pass ... ok
test_visitor_approval_rejection_and_invalid_decision ... ok
test_visitor_approval_rolls_back_pass_and_request_on_failure ... ok
Ran 3 tests in 2.422s
OK
```

Actual full-suite summary:

```text
Ran 89 tests in 39.034s
OK
```

## Actual implementation source

```python
def issue_visitor_pass(admin, full_name, purpose, start, end, email="", linked_user=None, photo_path=None, *, commit=True):
    """Stage a visitor pass; direct issuance commits, approval owns its transaction."""
    if admin.role != "administrativo" or not admin.is_active_user:
        raise ValueError("Only an active administrator can issue visitor passes.")
    starts, expires = parse_period(start, end)
    if expires <= campus_now():
        raise ValueError("The visitor pass must expire in the future.")
    full_name, purpose, email = (str(full_name or "").strip(),
                               str(purpose or "").strip(), str(email or "").strip())
    if not 2 <= len(full_name) <= 180 or not 3 <= len(purpose) <= 300 or len(email) > 160:
        raise ValueError("Provide valid visitor name, purpose and optional email.")
    if linked_user is not None and (linked_user.role != "visitante" or not linked_user.is_active_user):
        raise ValueError("Linked visitor account is inactive or invalid.")
    item = VisitorPass(
        full_name=full_name, purpose=purpose, email=email, issued_by=admin.id,
        linked_user_id=linked_user.id if linked_user else None,
        nonce=secrets.token_urlsafe(24), starts_at=starts, expires_at=expires,
    )
    db.session.add(item)
    if photo_path:
        db.session.flush()
        db.session.add(VisitorPassPhoto(pass_id=item.id, photo_path=photo_path))
    if commit:
        db.session.commit()
    else:
        db.session.flush()
    return item

def review_visitor_request(request_id, admin, approve, start=None, end=None):
    """Claim a pending request and commit its review and pass together."""
    try:
        if admin.role != "administrativo" or not admin.is_active_user:
            raise ValueError("Administrator approval required.")

        # A conditional UPDATE acquires the database write/row lock before
        # issuing a pass. Keep the status pending until the ORM review write;
        # a competing transaction must recheck the pending predicate.
        claim = db.session.execute(
            db.update(VisitorRequest).where(
                VisitorRequest.id == request_id,
                VisitorRequest.status == "pending",
            ).values(status="pending").execution_options(synchronize_session=False)
        )
        if claim.rowcount != 1:
            raise ValueError("Request does not exist or is already reviewed.")

        item = db.session.get(VisitorRequest, request_id, populate_existing=True)
        user = db.session.get(User, item.user_id, populate_existing=True)
        if user is None or user.role != "visitante" or not user.is_active_user:
            raise ValueError("Visitor account is inactive.")
        if approve:
            issue_visitor_pass(
                admin, user.full_name(), item.purpose,
                start or item.desired_start.isoformat(timespec="minutes"),
                end or item.desired_end.isoformat(timespec="minutes"),
                email=user.email, linked_user=user, commit=False,
            )
        item.status = "approved" if approve else "rejected"
        item.reviewed_by = admin.id
        item.reviewed_at = datetime.utcnow()
        db.session.commit()
        return item
    except Exception:
        db.session.rollback()
        raise
```

## Actual regression test source

Methods from UniTrackTests, using its isolated fixtures:

```python
    def test_visitor_approval_concurrent_reviews_issue_one_pass(self):
        """Two independent sessions reviewing one request must not issue two passes."""
        from concurrent.futures import ThreadPoolExecutor
        from threading import Barrier
        from app.models.user_model import User
        from app.models.visitor_access_model import VisitorRequest, VisitorPass
        from app.services.visitor_access_service import (
            request_visitor_access, review_visitor_request,
        )
        from app.utils.local_time import campus_now

        with self.app.app_context():
            visitor = User(username="ConcurrentApprovalVisitor",
                email="concurrent-approval@example.test", first_name="Concurrent",
                last_name="Visitor", phone="0000000000", role="visitante",
                language="es", is_active_user=True,
                password_hash="not-used-in-this-test")
            self.db.session.add(visitor)
            self.db.session.commit()
            uid = visitor.id
            admin = self.db.session.execute(self.db.select(User).where(
                User.username == "Admin")).scalar_one()
            admin_id = admin.id
            now = campus_now()
            request_row = request_visitor_access(visitor, "Concurrent approval test",
                now.isoformat(timespec="seconds"),
                (now + timedelta(hours=24)).isoformat(timespec="seconds"))
            rid = request_row.id

        barrier = Barrier(2)

        def review():
            with self.app.app_context():
                admin = self.db.session.get(User, admin_id)
                # Preload pending state to exercise a stale identity-map entry.
                pending = self.db.session.get(VisitorRequest, rid)
                if pending.status != "pending":
                    raise AssertionError("Expected a pending request")
                barrier.wait(timeout=10)
                try:
                    review_visitor_request(rid, admin, True)
                    return "approved"
                except ValueError as exc:
                    if "already reviewed" not in str(exc):
                        raise
                    return "already-reviewed"

        with ThreadPoolExecutor(max_workers=2) as executor:
            futures = [executor.submit(review) for _ in range(2)]
            outcomes = [future.result(timeout=20) for future in futures]
        self.assertCountEqual(outcomes, ["approved", "already-reviewed"])
        with self.app.app_context():
            saved = self.db.session.get(VisitorRequest, rid)
            self.assertEqual(saved.status, "approved")
            self.assertEqual(saved.reviewed_by, admin_id)
            self.assertEqual(self.db.session.execute(
                self.db.select(self.db.func.count(VisitorPass.id))
                .where(VisitorPass.linked_user_id == uid)).scalar_one(), 1)

    def test_visitor_approval_rejection_and_invalid_decision(self):
        """Rejecting a request never issues a pass; invalid decisions do not review it."""
        from app.models.user_model import User
        from app.models.visitor_access_model import VisitorRequest, VisitorPass
        from app.services.visitor_access_service import request_visitor_access
        from app.utils.local_time import campus_now

        with self.app.app_context():
            visitor = User(username="RejectedApprovalVisitor",
                email="rejected-approval@example.test", first_name="Rejected",
                last_name="Visitor", phone="0000000000", role="visitante",
                language="es", is_active_user=True,
                password_hash="not-used-in-this-test")
            self.db.session.add(visitor)
            self.db.session.commit()
            uid = visitor.id
            now = campus_now()
            request_row = request_visitor_access(visitor, "Rejection test",
                now.isoformat(timespec="seconds"),
                (now + timedelta(hours=24)).isoformat(timespec="seconds"))
            rid = request_row.id

        client = self._signed_in_client("Admin")
        with client.get("/credentials/manage") as page:
            self.assertEqual(page.status_code, 200)
            match = re.search(rb'name="csrf_token" value="([^"]+)"', page.data)
            self.assertIsNotNone(match)
            csrf = match.group(1).decode()
        url = f"/credentials/visitor-request/{rid}/review"
        with client.post(url, data={"csrf_token": csrf, "decision": "invalid"}) as response:
            self.assertEqual(response.status_code, 302)
        with self.app.app_context():
            self.assertEqual(self.db.session.get(VisitorRequest, rid).status, "pending")
        with client.post(url, data={"csrf_token": csrf, "decision": "reject"}) as response:
            self.assertEqual(response.status_code, 302)
        with self.app.app_context():
            saved = self.db.session.get(VisitorRequest, rid)
            self.assertEqual(saved.status, "rejected")
            self.assertIsNotNone(saved.reviewed_by)
            self.assertIsNotNone(saved.reviewed_at)
            self.assertEqual(self.db.session.execute(
                self.db.select(self.db.func.count(VisitorPass.id))
                .where(VisitorPass.linked_user_id == uid)).scalar_one(), 0)

    def test_visitor_approval_rolls_back_pass_and_request_on_failure(self):
        """An approval failure must never leave a usable, partially issued pass."""
        from sqlalchemy import event
        from app.models.user_model import User
        from app.models.visitor_access_model import VisitorRequest, VisitorPass
        from app.services.visitor_access_service import (
            request_visitor_access, review_visitor_request,
        )
        from app.utils.local_time import campus_now

        with self.app.app_context():
            visitor = User(username="AtomicApprovalVisitor",
                email="atomic-approval@example.test", first_name="Atomic",
                last_name="Visitor", phone="0000000000", role="visitante",
                language="es", is_active_user=True,
                password_hash="not-used-in-this-test")
            self.db.session.add(visitor)
            self.db.session.commit()
            uid = visitor.id
            admin = self.db.session.execute(self.db.select(User).where(
                User.username == "Admin")).scalar_one()
            admin_id = admin.id
            now = campus_now()
            request_row = request_visitor_access(visitor, "Atomic approval test",
                now.isoformat(timespec="seconds"),
                (now + timedelta(hours=24)).isoformat(timespec="seconds"))
            rid = request_row.id

            def fail_status_write(mapper, connection, target):
                if target.id == rid and target.status == "approved":
                    raise RuntimeError("synthetic approval status write failure")

            # Fail the approval-state write, not pass creation or validation.
            event.listen(VisitorRequest, "before_update", fail_status_write)
            try:
                with self.assertRaisesRegex(RuntimeError, "synthetic approval"):
                    review_visitor_request(rid, admin, True)
            finally:
                event.remove(VisitorRequest, "before_update", fail_status_write)

            # The service itself must leave the session usable after rollback.
            saved = self.db.session.get(VisitorRequest, rid)
            self.assertEqual(saved.status, "pending")
            self.assertIsNone(saved.reviewed_by)
            self.assertIsNone(saved.reviewed_at)
            count = self.db.session.execute(self.db.select(self.db.func.count(VisitorPass.id))
                .where(VisitorPass.linked_user_id == uid)).scalar_one()
            self.assertEqual(count, 0, "Approval failure left a committed visitor pass")

            admin = self.db.session.get(User, admin_id)
            reviewed = review_visitor_request(rid, admin, True)
            self.assertEqual(reviewed.status, "approved")
            self.assertEqual(reviewed.reviewed_by, admin_id)
            self.assertIsNotNone(reviewed.reviewed_at)
            with self.assertRaises(ValueError):
                review_visitor_request(rid, admin, True)
            count = self.db.session.execute(self.db.select(self.db.func.count(VisitorPass.id))
                .where(VisitorPass.linked_user_id == uid)).scalar_one()
            self.assertEqual(count, 1)
```

## Coverage and limitations

The regression tests demonstrate rollback after an injected status-write failure, a successful retry, refusal of repeated reviews, concurrent reviews using two independent SQLite sessions with exactly one committed pass, and rejection/invalid-decision behavior. Existing application regressions passed as a suite. The complete local log was not supplied for the 89-test run; individual output and warning counts are not independently inspected. No database migration, production data changes or historical partial-pass cleanup were performed. Other database engines, concurrent account deactivation, and unrestricted direct database writes are outside the verified scenarios. I verified all PR checks at `2e0b5d8`: [Linux integration](https://github.com/Peyman-mxli/unitrack/actions/runs/46265104102/job/141353250039) 89/89 in 28.142 s; [Windows updater](https://github.com/Peyman-mxli/unitrack/actions/runs/46265104102/job/141353250193) 89/89 in 33.677 s and two pre-merge main synchronization/recovery runs (86/86 in 30.454 s and 29.714 s). The Windows PowerShell 5.1 updater, new-laptop synchronization and locked-folder recovery steps passed. [Security audit](https://github.com/Peyman-mxli/unitrack/actions/runs/46265104092) passed both dependency and committed database/secret-file checks. I merged [PR #4](https://github.com/Peyman-mxli/unitrack/pull/4) into main at [6e8b8e0](https://github.com/Peyman-mxli/unitrack/commit/6e8b8e07770c36780f3fcee12450c64e6def61b3). Post-merge CI is not yet verified; historical partial passes, concurrent deactivation and other database engines remain outside the verified scope.

## Test inventory

89 test methods in the tested revision; the aggregate local summary reports all passed.

1. `test_access_control_shared_admin_design_and_private_member_history`
2. `test_account_headers_keep_user_name_on_shared_pages`
3. `test_account_security_records_are_cleaned_on_allowed_user_deletion`
4. `test_admin_access_control_contains_camera_and_confirm_button`
5. `test_admin_access_control_scans_signed_qr_on_same_page`
6. `test_admin_and_teacher_camera_script_present`
7. `test_admin_can_deactivate_and_reactivate_without_deleting_user`
8. `test_admin_dashboard_shows_population_presence_and_notices`
9. `test_admin_guest_pass_expiry_and_visitor_history`
10. `test_admin_history_shows_other_user_checkin_and_checkout`
11. `test_admin_mfa_enrollment_challenge_and_one_use_recovery`
12. `test_admin_mfa_production_enrollment_policy_and_totp_replay`
13. `test_admin_pages_show_section_titles_without_repeated_dashboard_heading`
14. `test_admin_sidebar_uses_professional_svg_icons`
15. `test_admin_visitor_pass_duration_options_from_ten_minutes_to_72_hours`
16. `test_administrator_pages_render`
17. `test_all_role_photo_forms_reject_disguised_files_without_changing_account`
18. `test_attendance_history_blocks_permanent_user_deletion`
19. `test_camera_decoding_fallback_is_self_hosted`
20. `test_chat_polling_is_private_and_admin_can_delete_one_thread`
21. `test_compact_report_link_and_header_alerts_for_each_role`
22. `test_csrf_rejects_unprotected_form`
23. `test_database_health_creates_verified_backup_without_changing_rows`
24. `test_database_health_detects_missing_corrupt_and_outdated_schema`
25. `test_each_role_displays_own_secure_qr_and_temporary_code`
26. `test_email_never_sends_credentials_without_tls`
27. `test_five_failures_email_approval_and_five_fresh_attempts`
28. `test_get_logout_is_not_allowed`
29. `test_hosted_mode_never_accepts_student_self_scans`
30. `test_immediate_duplicate_scan_never_checks_out`
31. `test_immutable_roles_block_all_authenticated_role_changes`
32. `test_immutable_roles_orm_and_account_lifecycle`
33. `test_in_app_support_reply_badge_clears_only_after_read`
34. `test_inbox_notifications_for_student_teacher_staff`
35. `test_login_and_password_recovery_do_not_reveal_account_existence`
36. `test_login_page_and_csrf_work_together`
37. `test_login_username_case_insensitive`
38. `test_manual_access_code_registers_once_and_invalidates_matching_qr`
39. `test_new_qr_closes_preexisting_open_entry_without_deleting_history`
40. `test_notice_form_protected_by_csrf`
41. `test_notifications_only_in_inbox_not_every_admin_page`
42. `test_operator_scanner_is_inside_control_de_acceso`
43. `test_password_change_revokes_other_sessions_and_json_requires_csrf`
44. `test_password_history_rejects_previous_passwords_after_multiple_changes`
45. `test_permanent_cards_and_approved_qr_rotation`
46. `test_permanent_qr_reuses_same_code_for_multiple_visits`
47. `test_personal_id_cards_use_normal_role_dashboards_and_print_only_card`
48. `test_photo_upload_service_rejects_spoofs_and_strips_metadata`
49. `test_private_profile_photos_require_login_and_owner`
50. `test_private_response_security_headers`
51. `test_production_rejects_weak_session_secret`
52. `test_professor_history_live_without_new_qr_generation`
53. `test_professor_student_staff_pages_have_live_history_widget`
54. `test_public_campus_background_image_is_served`
55. `test_public_contact_form_stores_messages_and_admin_can_review_them`
56. `test_public_contact_optional_admin_email_and_failure_fallback`
57. `test_public_contact_per_ip_rate_limit`
58. `test_public_contact_rejects_invalid_and_unsafe_submissions`
59. `test_public_favicon_and_logo_are_served`
60. `test_public_homepage_all_roles_and_updated_campus_mission`
61. `test_public_homepage_reflects_current_qr_campus_access_features`
62. `test_public_landing_feature_cards_link_to_explanations_and_logo_goes_top`
63. `test_public_landing_preserves_existing_login_and_registration`
64. `test_public_mobile_get_does_not_check_in`
65. `test_qr_only_navigation_disables_academic_attendance`
66. `test_qr_replacement_request_review_and_history_stay_in_credentials`
67. `test_registered_visitor_account_requires_admin_permission`
68. `test_registration_consumes_validation_code_once`
69. `test_required_password_change_prevents_dashboard_until_changed`
70. `test_role_access_history_shows_each_event_with_counts`
71. `test_role_targeted_notices_and_admin_only_publishing`
72. `test_same_professor_qr_checkin_then_checkout_and_history`
73. `test_same_qr_checkout_remains_valid_after_initial_five_minutes`
74. `test_scanner_rejects_unsigned_identifier`
75. `test_signed_in_users_can_report_issues_to_private_admin_inbox`
76. `test_signed_qr_is_one_use`
77. `test_strong_new_password_policy_and_exact_hashing`
78. `test_student_cannot_self_check_in_or_out`
79. `test_student_has_one_access_page_with_personal_qr_and_history`
80. `test_student_local_scanner_records_own_entry_exit_and_global_history`
81. `test_two_people_in_same_role_get_independent_codes`
82. `test_two_way_support_chat_can_only_be_closed_by_admin`
83. `test_unread_notification_redirects_once_then_dashboard_after_read`
84. `test_valid_signed_qr_operator_scan_creates_one_access_event`
85. `test_visitor_approval_concurrent_reviews_issue_one_pass`
86. `test_visitor_approval_rejection_and_invalid_decision`
87. `test_visitor_approval_rolls_back_pass_and_request_on_failure`
88. `test_visitor_movements_appear_in_unified_admin_campus_history`
89. `test_visitor_photo_upload_private_credential_and_existing_pass_update`
