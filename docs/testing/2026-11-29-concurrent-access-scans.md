# UT-003 — Concurrent access scans: verification lab

Date: 29 November 2026

[Investigation report](../bug-investigation/UT-003-concurrent-access-scans.md)

I reproduced duplicate open visits for permanent university credentials and visitor passes (both original tests failed in 2.653 s, with two HTTP 200 responses and two rows per credential instead of one). At [b5533c9](https://github.com/Peyman-mxli/unitrack/commit/b5533c9f20fba61c786f8ae16f29856cee67d2bc), I serialized scan state transitions using transaction-scoped writes on the member/pass row, refreshed visit state, made checkout conditional on an open record, and preserved the two-second duplicate window using the request arrival timestamp. Corrected local Windows regressions passed 4/4 in 14.904 s; the full isolated SQLite integration suite passed 93/93 in 52.582 s at `af0cd8b` (documentation-only changes after the fix). I verified all PR checks at `a404cbb`: [Linux integration](https://github.com/Peyman-mxli/unitrack/actions/runs/46271118343/job/141372023027) 93/93 in 38.746 s; [Windows updater](https://github.com/Peyman-mxli/unitrack/actions/runs/46271118343/job/141372023148) 93/93 in 56.249 s, plus two pre-merge main synchronization/recovery runs (89/89 in 42.508 s and 42.326 s). The PowerShell 5.1 updater, new-laptop synchronization and locked-folder recovery passed. [Security audit](https://github.com/Peyman-mxli/unitrack/actions/runs/46271118425) passed both dependency and committed database/secret-file checks; pip-audit reported no known vulnerabilities. I merged [PR #5](https://github.com/Peyman-mxli/unitrack/pull/5) into main at [52903aa](https://github.com/Peyman-mxli/unitrack/commit/52903aa4d6a214a434debc6fcfccd6da779a1ded). Post-merge CI is not yet verified. No schema migration or historical record cleanup was performed. Database-level uniqueness, legacy credential concurrency, other database engines and races with credential replacement/revocation/deactivation remain unverified.

## Actual results

| Execution | Result | Duration |
|---|---|---:|
| Original regression, 5395caf | 0/2 passed (expected failures) | 2.653 s |
| Corrected targeted regressions, b5533c9 | 4/4 passed | 14.904 s |
| Full Windows suite, af0cd8b | 93/93 passed | 52.582 s |

I received these results from the actual local PowerShell console. The reproduction intentionally coordinates two authenticated request contexts using separate database sessions. It does not test physical scanners or production traffic.

```powershell
git pull --ff-only origin test/ut-003-concurrent-access-scans
.\.venv\Scripts\python.exe -m unittest discover -s tests -p "test_unitrack.py" -k test_ut003 -v
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

Original result (relevant console lines):

```text
AssertionError: 2 != 1 : Duplicate visit rows; scan outcomes: [(200, 'check_in', 'Check-in completed successfully.'), (200, 'check_in', 'Check-in completed successfully.')]
AssertionError: 2 != 1 : Duplicate visit rows; scan outcomes: [(200, 'check_in', 'Visitor entry recorded.'), (200, 'check_in', 'Visitor entry recorded.')]
Ran 2 tests in 2.653s
FAILED (failures=2)
```

Corrected targeted test names and full-suite summary:

```text
test_ut003_concurrent_permanent_checkout_closes_once ... ok
test_ut003_concurrent_permanent_scans_keep_one_open_visit ... ok
test_ut003_concurrent_visitor_checkout_closes_once ... ok
test_ut003_concurrent_visitor_scans_keep_one_open_visit ... ok
Ran 4 tests in 14.904s
OK

Ran 93 tests in 52.582s
OK
```

## Warnings and evidence limitations

The complete local console output contained four ResourceWarning entries for unclosed static file handles (jsQR.js, qr-camera.js, access-history-live.js and protrack-mx-brand.svg), two MAIL_USERNAME is not configured errors during password-change alert handling, and one intentionally simulated SMTP down error during public contact fallback testing. The corresponding tests passed. The missing/corrupt/outdated database diagnostics were produced by deliberate negative tests; the isolated database integrity and backup checks passed. I do not claim production SMTP delivery or a warning-free run. I omit machine-specific temporary paths and backup hashes from public documentation.

## Actual source excerpts at the verified revision

The following excerpts are copied from the repository at the correction revision (the later commit changes documentation only). They depend on surrounding imports and application setup.

### Member transaction lock

```python
def lock_member_access(user_id):
    """Serialize visit mutations until commit/rollback, including on SQLite."""
    from sqlalchemy import update
    # Explicitly preserve updated_at; a scan is not a profile change.
    changed = db.session.execute(
        update(User).where(
            User.id == user_id, User.is_active_user.is_(True),
            User.role.in_(ALLOWED_ACCESS_ROLES),
        ).values(updated_at=User.updated_at).execution_options(synchronize_session=False)
    )
    if changed.rowcount != 1:
        raise ValueError("Active university account is required.")
    return db.session.get(User, user_id, populate_existing=True)
```

### Entry and conditional exit services

```python
def create_check_in(student_id=None, personal_id=None, access_method="qr", notes=None, commit=True):
    user_id = student_id if student_id is not None else personal_id
    if user_id is None:
        raise ValueError("User id is required")
    try:
        lock_member_access(user_id)
        if get_open_access_log_for_user(user_id):
            raise ValueError("User already has an active check-in")
        now = get_current_system_datetime()
        new_log = AccessLog(
            student_id=user_id, access_date=now.date(), check_in_time=now,
            check_out_time=None, access_status="checked_in",
            access_method=access_method, notes=notes,
        )
        db.session.add(new_log)
        if commit:
            db.session.commit()
        else:
            db.session.flush()
        return new_log
    except Exception:
        db.session.rollback()
        raise


def create_check_out(student_id=None, personal_id=None, notes=None, commit=True):
    from sqlalchemy import update
    user_id = student_id if student_id is not None else personal_id
    if user_id is None:
        raise ValueError("User id is required")
    try:
        lock_member_access(user_id)
        open_log = get_open_access_log_for_user(user_id)
        if not open_log:
            raise ValueError("User does not have an active check-in")
        now = get_current_system_datetime()
        values = {"check_out_time": now, "access_status": "checked_out", "updated_at": now}
        if notes:
            values["notes"] = notes
        changed = db.session.execute(
            update(AccessLog).where(
                AccessLog.id == open_log.id,
                AccessLog.check_out_time.is_(None),
                AccessLog.access_status == "checked_in",
            ).values(**values).execution_options(synchronize_session=False)
        )
        if changed.rowcount != 1:
            raise ValueError("This entry has already been closed.")
        db.session.refresh(open_log)
        if commit:
            db.session.commit()
        else:
            db.session.flush()
        return open_log
    except Exception:
        db.session.rollback()
        raise
```

### Permanent credential scan path

```python
    if is_permanent_credential(qr_text):
        try:
            from app.services.access_log_service import (
                get_latest_access_log_for_user, get_current_system_datetime, lock_member_access,
            )
            received_at = get_current_system_datetime()
            permanent_user, credential = resolve_permanent_credential(qr_text)
            if self_service and permanent_user.id != current_user.id:
                raise ValueError("Este código pertenece a otra cuenta.")
            lock_member_access(permanent_user.id)
            # Recheck the signed credential after waiting for the member lock.
            db.session.expire(credential)
            permanent_user, _credential = resolve_permanent_credential(qr_text)
            open_entry = get_open_access_log_for_student(permanent_user.id)
            latest = get_latest_access_log_for_user(permanent_user.id)
            if open_entry is not None:
                if (received_at - open_entry.check_in_time).total_seconds() < 2:
                    db.session.rollback()
                    return {"success": False,
                            "message": "Entrada ya registrada; espera antes de marcar la salida.",
                            "processed_at": _server_now_iso()}, 409
                entry = create_check_out(
                    student_id=permanent_user.id,
                    notes="Permanent QR checkout" if not self_service else "Local self-report permanent QR checkout",
                )
                action = "check_out"
            else:
                if latest is not None and latest.check_out_time is not None and (
                    received_at - latest.check_out_time
                ).total_seconds() < 2:
                    db.session.rollback()
                    return {"success": False,
                            "message": "Salida ya registrada; espera antes de una nueva entrada.",
                            "processed_at": _server_now_iso()}, 409
                entry = create_check_in(
                    student_id=permanent_user.id,
                    access_method="self_service" if self_service else "qr",
                    notes="Permanent QR check-in" if not self_service else "Local self-report permanent QR entry",
                )
                action = "check_in"
            return _build_scan_success_response(
                permanent_user, action, entry, self_service=self_service
            ), 200
        except ValueError as exc:
            db.session.rollback()
            return {"success": False, "message": str(exc),
                    "processed_at": _server_now_iso()}, 403
        except Exception:
            db.session.rollback()
            current_app.logger.exception("Permanent campus QR scan failed")
            return {"success": False, "message": "Unable to process permanent QR.",
                    "processed_at": _server_now_iso()}, 500
```

### Visitor scan path

```python
def scan_visitor(text):
    """Only called by the authenticated operator scanner."""
    from sqlalchemy import update
    received_at = campus_now()
    try:
        item = resolve_visitor_pass(text)
        # A no-op write locks the existing pass even on SQLite.
        changed = db.session.execute(
            update(VisitorPass).where(VisitorPass.id == item.id)
            .values(nonce=VisitorPass.nonce).execution_options(synchronize_session=False)
        )
        if changed.rowcount != 1:
            raise ValueError("Visitor permission is unavailable.")
        db.session.refresh(item)
        item = resolve_visitor_pass(text)
        now = campus_now()
        open_log = db.session.execute(db.select(VisitorAccessLog).where(
            VisitorAccessLog.pass_id == item.id, VisitorAccessLog.checked_out_at.is_(None)
        ).order_by(VisitorAccessLog.id.desc()).execution_options(populate_existing=True)).scalars().first()
        if open_log:
            if (received_at - open_log.checked_in_at).total_seconds() < 2:
                raise ValueError("Entry recorded. Wait before recording an exit.")
            changed = db.session.execute(
                update(VisitorAccessLog).where(
                    VisitorAccessLog.id == open_log.id,
                    VisitorAccessLog.checked_out_at.is_(None),
                ).values(checked_out_at=now).execution_options(synchronize_session=False)
            )
            if changed.rowcount != 1:
                raise ValueError("This visitor entry has already been closed.")
            db.session.refresh(open_log)
            action = "check_out"
            event = open_log
        else:
            if item.revoked_at is not None:
                raise ValueError("This visitor permission was revoked.")
            if not item.starts_at <= now < item.expires_at:
                raise ValueError("Visitor permission is not active at this date/time.")
            latest = db.session.execute(db.select(VisitorAccessLog).where(
                VisitorAccessLog.pass_id == item.id
            ).order_by(VisitorAccessLog.id.desc()).execution_options(populate_existing=True)).scalars().first()
            if latest and latest.checked_out_at and (received_at - latest.checked_out_at).total_seconds() < 2:
                raise ValueError("Exit recorded. Wait before recording a new entry.")
            event = VisitorAccessLog(pass_id=item.id, checked_in_at=now)
            db.session.add(event)
            action = "check_in"
        db.session.commit()
    except Exception:
        db.session.rollback()
        raise
    return {
        "success": True, "action": action, "user_name": item.full_name,
        "role": "visitante", "username": item.email or "Invitado",
        "message": "Visitor entry recorded." if action == "check_in" else "Visitor exit recorded.",
        "check_in_time": event.checked_in_at.isoformat(),
        "check_out_time": event.checked_out_at.isoformat() if event.checked_out_at else None,
    }
```

### Automated regression test source

```python
    def _ut003_concurrent_scan_entry(self, credential, log_model, owner_column, owner_id,
                                     checkout_column, expected_action="check_in"):
        """Run the real scan processor in two independent operator sessions."""
        from concurrent.futures import ThreadPoolExecutor
        from threading import Barrier, BrokenBarrierError
        from unittest.mock import patch
        from flask_login import login_user
        from app.models.user_model import User
        from app.routes.student_views import process_access_scan_qr_text

        # Force both unfixed requests past their read-before-write checks
        # before either inserts. A bounded wait also allows a future fix
        # to serialize requests before this point without deadlocking the test.
        gate = Barrier(2)
        original_add = self.db.session.add
        original_commit = self.db.session.commit
        start_gate = Barrier(2)

        def overlap_commit():
            try:
                gate.wait(timeout=3)
            except BrokenBarrierError:
                pass
            return original_commit()

        def overlap_add(instance, *args, **kwargs):
            if isinstance(instance, log_model):
                try:
                    gate.wait(timeout=3)
                except BrokenBarrierError:
                    pass
            return original_add(instance, *args, **kwargs)

        def scan(operator):
            with self.app.test_request_context("/ut003-test"):
                user = self.db.session.execute(self.db.select(User).where(
                    User.username == operator)).scalar_one()
                self.assertTrue(login_user(user))
                start_gate.wait(timeout=10)
                result, status = process_access_scan_qr_text(credential)
                return status, result.get("action"), result.get("message")

        hook = (patch.object(self.db.session, "add", side_effect=overlap_add)
                if expected_action == "check_in" else
                patch.object(self.db.session, "commit", side_effect=overlap_commit))
        with hook:
            with ThreadPoolExecutor(max_workers=2) as pool:
                futures = [pool.submit(scan, operator) for operator in ("Admin", "StaffA")]
                outcomes = [future.result(timeout=20) for future in futures]

        with self.app.app_context():
            rows = self.db.session.execute(self.db.select(log_model).where(
                owner_column == owner_id)).scalars().all()
            self.assertEqual(len(rows), 1, f"Duplicate visit rows; scan outcomes: {outcomes}")
            if expected_action == "check_in":
                self.assertIsNone(getattr(rows[0], checkout_column),
                                  f"Duplicate scan must not check out; outcomes: {outcomes}")
            else:
                self.assertIsNotNone(getattr(rows[0], checkout_column),
                                     f"Visit must close; outcomes: {outcomes}")
        self.assertEqual(sum(status == 200 and action == expected_action
                             for status, action, _ in outcomes), 1, outcomes)
        self.assertEqual(sum(status in (403, 409)
                             for status, _, _ in outcomes), 1, outcomes)

    def test_ut003_concurrent_permanent_scans_keep_one_open_visit(self):
        """Two authorized scanners must not create two permanent-account entries."""
        from app.models.user_model import User
        from app.models.access_log_model import AccessLog
        from app.services.permanent_credential_service import permanent_credential_for_user

        with self.app.app_context():
            user = User(username="UT003ConcurrentMember", email="ut003-member@example.test",
                        first_name="Concurrent", last_name="Member", phone="0000000000",
                        role="estudiante", language="es", is_active_user=True,
                        password_hash="not-used-in-this-test")
            self.db.session.add(user)
            self.db.session.commit()
            credential, _ = permanent_credential_for_user(user)
            uid = user.id

        self._ut003_concurrent_scan_entry(credential, AccessLog, AccessLog.student_id,
                                         uid, "check_out_time")

    def test_ut003_concurrent_visitor_scans_keep_one_open_visit(self):
        """Two authorized scanners must not create two entries for the same pass."""
        from app.models.user_model import User
        from app.models.visitor_access_model import VisitorAccessLog
        from app.services.visitor_access_service import issue_visitor_pass, visitor_token
        from app.utils.local_time import campus_now

        with self.app.app_context():
            admin = self.db.session.execute(self.db.select(User).where(
                User.username == "Admin")).scalar_one()
            now = campus_now()
            visitor_pass = issue_visitor_pass(admin, "UT003 Concurrent Guest", "Regression test",
                                               (now - timedelta(minutes=5)).isoformat(),
                                               (now + timedelta(hours=1)).isoformat())
            credential = visitor_token(visitor_pass)
            pid = visitor_pass.id

        self._ut003_concurrent_scan_entry(credential, VisitorAccessLog,
                                         VisitorAccessLog.pass_id, pid, "checked_out_at")

    def test_ut003_concurrent_permanent_checkout_closes_once(self):
        from app.models.user_model import User
        from app.models.access_log_model import AccessLog
        from app.services.permanent_credential_service import permanent_credential_for_user
        from app.utils.local_time import campus_now

        with self.app.app_context():
            user = User(username="UT003CheckoutMember", email="ut003-checkout@example.test",
                        first_name="Checkout", last_name="Member", phone="0000000000",
                        role="estudiante", language="es", is_active_user=True,
                        password_hash="not-used-in-this-test")
            self.db.session.add(user)
            self.db.session.commit()
            credential, _ = permanent_credential_for_user(user)
            uid = user.id
            entry_time = campus_now() - timedelta(minutes=1)
            self.db.session.add(AccessLog(student_id=uid, access_date=entry_time.date(),
                                          check_in_time=entry_time, access_status="checked_in",
                                          access_method="qr"))
            self.db.session.commit()
        self._ut003_concurrent_scan_entry(credential, AccessLog, AccessLog.student_id,
                                         uid, "check_out_time", expected_action="check_out")

    def test_ut003_concurrent_visitor_checkout_closes_once(self):
        from app.models.user_model import User
        from app.models.visitor_access_model import VisitorAccessLog
        from app.services.visitor_access_service import issue_visitor_pass, visitor_token
        from app.utils.local_time import campus_now

        with self.app.app_context():
            admin = self.db.session.execute(self.db.select(User).where(
                User.username == "Admin")).scalar_one()
            now = campus_now()
            visitor_pass = issue_visitor_pass(admin, "UT003 Checkout Guest", "Regression test",
                                               (now - timedelta(minutes=5)).isoformat(),
                                               (now + timedelta(hours=1)).isoformat())
            credential = visitor_token(visitor_pass)
            pid = visitor_pass.id
            self.db.session.add(VisitorAccessLog(pass_id=pid,
                                                checked_in_at=now - timedelta(minutes=1)))
            self.db.session.commit()
        self._ut003_concurrent_scan_entry(credential, VisitorAccessLog,
                                         VisitorAccessLog.pass_id, pid, "checked_out_at",
                                         expected_action="check_out")
```

## Why the fix works in the tested scenarios

The first database writer holds the transaction lock until commit or rollback. A competing scanner reads the new state only after acquiring the lock. The arrival timestamp prevents a delayed duplicate from becoming an unintended opposite movement even when lock waits exceed the two-second window. Conditional checkout prevents a second successful closure. The intentionally bounded barriers add to test duration; timings are not production benchmarks. I retained the credential values, role policy and historical records. I have not claimed database-enforced uniqueness or cross-engine correctness.

## Verified CI results

| Job | Result | Duration |
|---|---|---:|
| Linux | 93/93 passed | 38.746 s |
| Windows | 93/93 passed | 56.249 s |
| Pre-merge main updater recovery | 89/89 passed | 42.508 s |
| Pre-merge main locked-folder recovery | 89/89 passed | 42.326 s |
| Dependency and secret-file audits | Passed | — |
