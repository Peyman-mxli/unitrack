# UT-005 — Authentication concurrency verification lab

29 November 2026

[Investigation report](../bug-investigation/UT-005-login-counter-concurrency.md)

I reproduced four authentication concurrency defects: conflicting initial security-state creation, lost failed-login increments, duplicate lock notification calls, and an IP limiter race admitting a request beyond its configured capacity. The account correction is [bbd1916](https://github.com/Peyman-mxli/unitrack/commit/bbd191613e24e3e79b42874c4a1b3f2c8baebb7b); the rate limiter correction is [1b06db8](https://github.com/Peyman-mxli/unitrack/commit/1b06db8eb1a813f8e4e57127f067ba9e9e914f8f). I serialize per-account state updates and one-use unlocks, revalidate successful password checks before clearing counters, and reserve rate-limited requests transactionally before processing them. Existing thresholds, windows and CSRF ordering remain unchanged. Actual Windows SQLite results: original account tests 2 failures and 1 error in 3.108 s; corrected account tests 6/6 in 6.777 s; intermediate full suite 99/99 in 57.152 s; original IP test 1 failure in 2.322 s; combined targeted tests 9/9 in 10.158 s; combined full suite 102/102 in 59.634 s. I verified PR CI at `1893b7d`: [Linux integration](https://github.com/Peyman-mxli/unitrack/actions/runs/46276612506/job/141389174674) 102/102 in 37.247 s; [Windows updater](https://github.com/Peyman-mxli/unitrack/actions/runs/46276612506/job/141389175009) 102/102 in 69.226 s plus two pre-merge main synchronization/recovery runs (93/93 in 61.317 s and 56.993 s). PowerShell 5.1 updater, new-laptop synchronization and locked-folder recovery passed. [Security audit](https://github.com/Peyman-mxli/unitrack/actions/runs/46276612487) passed dependency and committed database/secret-file checks; pip-audit reported no known vulnerabilities. I merged [PR #6](https://github.com/Peyman-mxli/unitrack/pull/6) into main at [75529ca](https://github.com/Peyman-mxli/unitrack/commit/75529cae4c411818aabc4e4819330b8be524b5a5). Post-merge CI has not yet been verified. No schema migration is required. PostgreSQL locking and isolation behavior, production contention, and real SMTP delivery remain unverified.

## Actual local evidence

| Stage | Result | Duration |
|---|---|---:|
| Original account tests | 2 failures, 1 error | 3.108 s |
| Corrected account tests | 6/6 passed | 6.777 s |
| Intermediate full suite | 99/99 passed | 57.152 s |
| Original IP limiter test | 1 failure | 2.322 s |
| Combined regressions | 9/9 passed | 10.158 s |
| Combined full suite | 102/102 passed | 59.634 s |

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -p "test_unitrack.py" -k test_ut005 -v
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

The original account failures were a duplicate primary-key IntegrityError, an incorrect counter of 2 instead of 3, and two alert calls instead of one. The IP limiter test reproduced 13 recorded attempts instead of 12 with both requests receiving HTTP 401. The corrected targeted tests passed all nine cases, including one-use token consumption, an overlapping successful password check, lock expiration, IP reservation capacity, independent action/window isolation, and rollback/recovery. These are synthetic accounts and isolated Flask test clients, not real traffic.

```text
Ran 9 tests in 10.158s
OK

Ran 102 tests in 59.634s
OK
```

## Warnings and scope

The full console contained four unclosed static-file ResourceWarnings (jsQR.js, qr-camera.js, access-history-live.js and protrack-mx-brand.svg), two missing MAIL_USERNAME errors during password-change notifications, one intentionally simulated SMTP failure, and one intentionally simulated rate-limiter failure. The corresponding tests passed. The isolated database integrity, backup and 30-table schema checks passed; negative database tests intentionally logged missing/corrupt/outdated database diagnostics. I omit machine-specific paths, private values and backup identifiers. The full test output does not itself include a Git HEAD command; the last confirmed implementation pull was 1b06db8, with a subsequent documentation-only commit e505352 available.

The database locks intentionally serialize writes; the IP limiter uses a SQLite zero-row UPDATE or PostgreSQL table lock at READ COMMITTED. The latter is implemented but untested. Coarse locking trades throughput for transactional correctness without adding a schema migration. Unsupported dialects or reservation errors fail closed rather than admitting an unchecked request. No actual email delivery or unrestricted database-write guarantee is established.

## Actual source at the verified implementation revision

These excerpts are copied from the repository; surrounding imports and Flask setup may be necessary.

### Account security state transitions

```python
def _lock_login_account(user_id):
    """Serialize login state mutations using the existing account row.

    A no-op UPDATE obtains a write lock even on SQLite, where SELECT FOR
    UPDATE is ineffective. Explicitly preserve the profile timestamp.
    The caller owns commit/rollback.
    """
    from sqlalchemy import update
    changed = db.session.execute(
        update(User).where(User.id == user_id)
        .values(updated_at=User.updated_at).execution_options(synchronize_session=False)
    )
    if changed.rowcount != 1:
        return None
    return db.session.get(User, user_id, populate_existing=True)


def _reset_login_state(state):
    state.failed_attempts = 0
    state.locked_until = None
    state.unlock_token_hash = None
    state.unlock_expires_at = None


def is_login_locked(user, now=None):
    if not user:
        return False
    now = now or datetime.utcnow()
    state = db.session.get(LoginSecurityState, user.id, populate_existing=True)
    return bool(state and state.locked_until and state.locked_until > now)


def record_failed_login(user, now=None, *, expected_password_hash=None):
    """Record one failure; return an approval token only after committing a lock.

    Lock the account before reading or creating its security-state row.
    All login aliases share the same lock. The IP limiter is separate.
    """
    try:
        user_id = user.id
        locked_user = _lock_login_account(user_id)
        if (locked_user is None or not locked_user.is_active_user or
                (expected_password_hash is not None and
                 locked_user.password_hash != expected_password_hash)):
            db.session.rollback()
            return None
        now = now or datetime.utcnow()
        state = db.session.get(LoginSecurityState, user_id, populate_existing=True)
        if state is None:
            state = LoginSecurityState(user_id=user_id, failed_attempts=0)
            db.session.add(state)
        if state.locked_until and state.locked_until > now:
            db.session.rollback()
            return None
        if state.locked_until and state.locked_until <= now:
            _reset_login_state(state)
        state.failed_attempts += 1
        token = None
        if state.failed_attempts >= MAX_FAILED_LOGINS:
            state.failed_attempts = MAX_FAILED_LOGINS
            state.locked_until = now + timedelta(minutes=LOGIN_LOCK_MINUTES)
            token = secrets.token_urlsafe(32)
            state.unlock_token_hash = hashlib.sha256(token.encode("ascii")).hexdigest()
            state.unlock_expires_at = now + timedelta(minutes=EMAIL_UNLOCK_MINUTES)
        db.session.commit()
        return token
    except Exception:
        db.session.rollback()
        raise


def clear_failed_logins(user, *, expected_password_hash=None):
    """Finalize a successful password check only if the account is still eligible."""
    try:
        user_id = user.id
        locked_user = _lock_login_account(user_id)
        if (locked_user is None or not locked_user.is_active_user or
                (expected_password_hash is not None and
                 locked_user.password_hash != expected_password_hash)):
            db.session.rollback()
            return False
        state = db.session.get(LoginSecurityState, user_id, populate_existing=True)
        if state and state.locked_until and state.locked_until > datetime.utcnow():
            db.session.rollback()
            return False
        if state:
            _reset_login_state(state)
        db.session.commit()
        return True
    except Exception:
        db.session.rollback()
        raise


def _unlock_state(token, now=None):
    if not isinstance(token, str) or len(token) > 200 or len(token) < 32:
        return None
    now = now or datetime.utcnow()
    digest = hashlib.sha256(token.encode("utf-8")).hexdigest()
    state = db.session.execute(
        db.select(LoginSecurityState).where(LoginSecurityState.unlock_token_hash == digest)
        .execution_options(populate_existing=True)
    ).scalar_one_or_none()
    if not state or not state.unlock_token_hash or not state.unlock_expires_at:
        return None
    if not hmac.compare_digest(state.unlock_token_hash, digest):
        return None
    if state.unlock_expires_at <= now or not state.locked_until or state.locked_until <= now:
        return None
    return state


def verify_email_unlock_token(token):
    """GET only validates; email link scanners must never unlock an account."""
    return _unlock_state(token) is not None


def approve_email_unlock(token):
    """POST + CSRF approval consumes a valid token exactly once."""
    try:
        state = _unlock_state(token)
        if state is None:
            return False
        user_id = state.user_id
        if _lock_login_account(user_id) is None:
            db.session.rollback()
            return False
        # A competing login or approval may have changed the state while
        # this request waited. Validate the current token and expiry again.
        state = _unlock_state(token)
        if state is None or state.user_id != user_id:
            db.session.rollback()
            return False
        _reset_login_state(state)
        db.session.commit()
        return True
    except Exception:
        db.session.rollback()
        raise
```

### Rate limiter reservation service

```python
"""Transaction-safe admission to UniTrack's existing sliding-window rate limits."""
from datetime import datetime, timedelta
import secrets

from sqlalchemy import false, text, update

from app.database import db
from app.models.auth_attempt_model import AuthAttempt


class RateLimiterUnavailable(RuntimeError):
    """The database cannot provide the transaction guarantees we require."""


def _lock_attempt_reservations():
    """Acquire a database transaction lock before counting attempts.

    SQLite starts a write transaction even when an UPDATE matches no rows.
    This prevents another writer from making an admission decision before
    the first writer commits. No historical row is modified by the UPDATE.

    PostgreSQL uses a self-conflicting table lock that also conflicts with
    ordinary writes. Require READ COMMITTED so the count performed after
    the lock sees commits made while waiting. Other dialects/isolation modes
    are not silently treated as safe.
    """
    connection = db.session.connection()
    dialect = connection.dialect.name
    if dialect == "sqlite":
        db.session.execute(
            update(AuthAttempt).where(false()).values(id=AuthAttempt.id)
            .execution_options(synchronize_session=False)
        )
    elif dialect == "postgresql":
        if connection.get_isolation_level() != "READ COMMITTED":
            raise RateLimiterUnavailable("Rate limiter requires READ COMMITTED.")
        db.session.execute(text("LOCK TABLE auth_attempts IN SHARE ROW EXCLUSIVE MODE"))
    else:
        raise RateLimiterUnavailable("Unsupported rate limiter database dialect.")


def reserve_auth_attempt(ip, action, limit, period_seconds):
    """Commit one allowed attempt, or roll back and deny an exhausted bucket.

    This operation owns its transaction, as did the original request hook.
    It preserves per-IP/per-action sliding windows and the existing expired
    history cleanup. It does not hold a lock during password verification,
    email delivery or other request processing.
    """
    try:
        _lock_attempt_reservations()
        now = datetime.utcnow()
        count = db.session.execute(
            db.select(db.func.count(AuthAttempt.id)).where(
                AuthAttempt.ip_address == ip,
                AuthAttempt.action == action,
                AuthAttempt.attempted_at >= now - timedelta(seconds=period_seconds),
            )
        ).scalar_one()
        if count >= limit:
            db.session.rollback()
            return False

        db.session.add(AuthAttempt(ip_address=ip, action=action, attempted_at=now))
        if secrets.randbelow(100) == 0:
            db.session.execute(
                db.delete(AuthAttempt).where(
                    AuthAttempt.attempted_at < now - timedelta(days=1)
                )
            )
        db.session.commit()
        return True
    except Exception:
        db.session.rollback()
        raise
```

### Authentication service integration

```python
def authenticate_user(login_value, password):
    """
    Authenticate user by email or username.

    Teaching idea:
    Users can log in with either:
    - email
    - username

    Professional improvement:
    I first try the service function,
    then I add a case-insensitive email fallback directly with SQLAlchemy.
    This helps prevent email matching bugs caused by letter case.
    """

    login_value = str(login_value or "").strip()
    password = password if isinstance(password, str) else ""

    if not login_value or not password:
        return None, "login and password are required"

    user = get_user_by_email(login_value.lower())

    if not user:
        user = User.query.filter(
            func.lower(User.email) == login_value.lower()
        ).first()

    if not user:
        user = get_user_by_username(login_value)

    if not user:
        return None, "Invalid login credentials"

    if not user.is_active_user:
        return None, "Invalid login credentials"

    if is_login_locked(user):
        return None, "Invalid login credentials"

    # Hash verification stays outside the database write lock. The security
    # service revalidates this hash and the account state before committing.
    checked_hash = user.password_hash
    if not verify_password(checked_hash, password):
        approval_token = record_failed_login(user, expected_password_hash=checked_hash)
        if approval_token:
            try:
                send_login_lock_alert(user, approval_token)
            except Exception:
                current_app.logger.exception("Login lock alert could not be delivered")
        return None, "Invalid login credentials"

    if not clear_failed_logins(user, expected_password_hash=checked_hash):
        return None, "Invalid login credentials"
    return user, None
```

### Request hook integration

```python
    def protect_mutating_requests():
        """CSRF protection for HTML forms and DB-backed auth throttling."""
        if request.method not in {"POST", "PUT", "PATCH", "DELETE"}:
            return
        from sqlalchemy.exc import SQLAlchemyError
        from .services.auth_rate_limit_service import (
            RateLimiterUnavailable, reserve_auth_attempt,
        )

        route = request.path
        if app.config.get("ENFORCE_OPERATOR_SCANS") and route in {
            "/student/access-control/check-in", "/student/access-control/check-out",
            "/personal/access-control/check-in", "/personal/access-control/check-out",
            "/professor/access-control/check-in", "/professor/access-control/check-out",
            "/admin/access-control/check-in", "/admin/access-control/check-out",
        }:
            abort(403, description="Campus check-in/out requires an authorized QR scanner.")
        action = None
        limit = None
        period_seconds = 60
        if route in {"/auth/login", "/auth/login-page"}:
            action, limit = "login", 12
        elif route in {"/auth/register", "/auth/register-page"}:
            action, limit, period_seconds = "register", 5, 600
        elif route == "/auth/forgot-password":
            action, limit, period_seconds = "recovery", 5, 600
        elif route == "/auth/reset-password":
            action, limit, period_seconds = "reset", 10, 600
        elif route == "/auth/unlock-login":
            action, limit, period_seconds = "unlock", 10, 600
        elif route == "/contacto/enviar":
            action, limit, period_seconds = "contact", 5, 3600
        elif route in {"/auth/admin-2fa/verify", "/auth/admin-2fa/setup"}:
            action, limit, period_seconds = "mfa", 8, 600

        if action:
            ip = str(request.remote_addr or "unknown")[:64]
            try:
                admitted = reserve_auth_attempt(ip, action, limit, period_seconds)
            except (SQLAlchemyError, RateLimiterUnavailable):
                # Never admit a protected request if its reservation failed.
                app.logger.warning("Authentication rate limiter unavailable.")
                abort(503, description="Request temporarily unavailable. Please try again later.")
            if not admitted:
                abort(429, description="Too many requests. Please try again later.")
```

### Regression test implementation

```python
    def _ut005_concurrent_failed_logins(self, name, initial_count, expected_count,
                                       expected_alerts):
        """Exercise the actual authentication service with independent DB sessions."""
        import hashlib
        from concurrent.futures import ThreadPoolExecutor
        from threading import Barrier, BrokenBarrierError
        from unittest.mock import patch
        from app.models.user_model import User
        from app.models.login_security_model import LoginSecurityState
        from app.routes.auth_routes import authenticate_user
        from app.utils.security import hash_password

        with self.app.app_context():
            user = User(username=name, email=name.lower() + "@example.test",
                        first_name="Concurrency", last_name="Test",
                        phone="0000000000", role="estudiante", language="es",
                        is_active_user=True,
                        password_hash=hash_password("SyntheticTestPassword123!"))
            self.db.session.add(user)
            self.db.session.flush()
            uid = user.id
            email = user.email
            if initial_count is not None:
                self.db.session.add(LoginSecurityState(user_id=uid,
                                                       failed_attempts=initial_count))
            self.db.session.commit()

        start_gate = Barrier(2)
        insert_gate = Barrier(2)
        original_add = self.db.session.add

        def overlap_add(instance, *args, **kwargs):
            if isinstance(instance, LoginSecurityState) and instance.user_id == uid:
                try:
                    insert_gate.wait(timeout=3)
                except BrokenBarrierError:
                    # A future implementation may serialize creation first.
                    pass
            return original_add(instance, *args, **kwargs)

        def reject(alias):
            with self.app.app_context():
                # Keep the initially read ORM object alive through the call,
                # reproducing stale per-session state before either writes.
                snapshot = self.db.session.get(LoginSecurityState, uid)
                self.assertEqual(snapshot.failed_attempts if snapshot else None,
                                 initial_count)
                start_gate.wait(timeout=10)
                user, error = authenticate_user(alias, "synthetic-wrong-password")
                return user is None, error

        with patch("app.routes.auth_routes.send_login_lock_alert") as alert:
            with patch.object(self.db.session, "add", side_effect=overlap_add):
                with ThreadPoolExecutor(max_workers=2) as pool:
                    futures = [pool.submit(reject, alias) for alias in (name, email)]
                    outcomes = [future.result(timeout=20) for future in futures]
            self.assertEqual(outcomes, [(True, "Invalid login credentials")] * 2)
            with self.app.app_context():
                state = self.db.session.get(LoginSecurityState, uid)
                self.assertIsNotNone(state)
                self.assertEqual(state.failed_attempts, expected_count,
                                 "Concurrent failed attempts must not lose increments")
                if expected_alerts:
                    self.assertIsNotNone(state.locked_until)
                    self.assertGreater(state.locked_until, datetime.utcnow())
                    self.assertEqual(alert.call_count, expected_alerts,
                                     "Only one committed lock transition may send an alert")
                    token = alert.call_args.args[1]
                    self.assertEqual(state.unlock_token_hash,
                                     hashlib.sha256(token.encode("ascii")).hexdigest())
                else:
                    self.assertIsNone(state.locked_until)
                    self.assertEqual(alert.call_count, 0)

    def test_ut005_concurrent_first_failures_create_one_state(self):
        """Concurrent first failures must create one row without losing attempts."""
        self._ut005_concurrent_failed_logins("UT005FirstFailure", None, 2, 0)

    def test_ut005_concurrent_failures_preserve_both_increments(self):
        """Two bad attempts after one previous failure must count as three."""
        self._ut005_concurrent_failed_logins("UT005LostIncrement", 1, 3, 0)

    def test_ut005_concurrent_fifth_failure_notifies_once(self):
        """Two failures at the lock threshold must send only one valid alert."""
        self._ut005_concurrent_failed_logins("UT005LockTransition", 4, 5, 1)

    def test_ut005_concurrent_email_unlock_consumed_once(self):
        """Two approval operations must not both consume a one-use token."""
        import hashlib
        import secrets
        from concurrent.futures import ThreadPoolExecutor
        from threading import Barrier, local
        from unittest.mock import patch
        from app.models.user_model import User
        from app.models.login_security_model import LoginSecurityState
        from app.services import account_security_service as security
        from app.utils.security import hash_password

        token = secrets.token_urlsafe(32)
        with self.app.app_context():
            user = User(username="UT005UnlockRace", email="ut005-unlock@example.test",
                        first_name="Unlock", last_name="Test", phone="0000000000",
                        role="estudiante", language="es", is_active_user=True,
                        password_hash=hash_password("SyntheticTestPassword123!"))
            self.db.session.add(user)
            self.db.session.flush()
            uid = user.id
            self.db.session.add(LoginSecurityState(
                user_id=uid, failed_attempts=5,
                locked_until=datetime.utcnow() + timedelta(minutes=5),
                unlock_token_hash=hashlib.sha256(token.encode("ascii")).hexdigest(),
                unlock_expires_at=datetime.utcnow() + timedelta(minutes=15)))
            self.db.session.commit()

        gate = Barrier(2)
        thread_state = local()
        original = security._unlock_state

        def overlap_validation(value, *args, **kwargs):
            state = original(value, *args, **kwargs)
            if not getattr(thread_state, "validated", False):
                thread_state.validated = True
                self.assertIsNotNone(state)
                gate.wait(timeout=10)
            return state

        def approve():
            with self.app.app_context():
                return security.approve_email_unlock(token)

        with patch.object(security, "_unlock_state", side_effect=overlap_validation):
            with ThreadPoolExecutor(max_workers=2) as pool:
                futures = [pool.submit(approve) for _ in range(2)]
                outcomes = [future.result(timeout=20) for future in futures]
        self.assertCountEqual(outcomes, [True, False])
        with self.app.app_context():
            state = self.db.session.get(LoginSecurityState, uid)
            self.assertEqual(state.failed_attempts, 0)
            self.assertIsNone(state.locked_until)
            self.assertIsNone(state.unlock_token_hash)
            self.assertIsNone(state.unlock_expires_at)

    def test_ut005_correct_password_cannot_clear_concurrent_lock(self):
        """A password checked before a competing lock must not clear that lock."""
        from concurrent.futures import ThreadPoolExecutor
        from threading import Event
        from unittest.mock import patch
        from app.models.user_model import User
        from app.models.login_security_model import LoginSecurityState
        from app.routes import auth_routes
        from app.utils.security import hash_password, verify_password

        password = "SyntheticTestPassword123!"
        name = "UT005SuccessRace"
        with self.app.app_context():
            user = User(username=name, email="ut005-success@example.test",
                        first_name="Success", last_name="Race", phone="0000000000",
                        role="estudiante", language="es", is_active_user=True,
                        password_hash=hash_password(password))
            self.db.session.add(user)
            self.db.session.flush()
            uid = user.id
            self.db.session.add(LoginSecurityState(user_id=uid, failed_attempts=4))
            self.db.session.commit()

        checked = Event()
        resume = Event()

        def pause_correct_check(stored_hash, candidate):
            valid = verify_password(stored_hash, candidate)
            if candidate == password:
                checked.set()
                if not resume.wait(timeout=10):
                    raise AssertionError("Timed out waiting for competing lock")
            return valid

        def correct_login():
            with self.app.app_context():
                user, error = auth_routes.authenticate_user(name, password)
                return user is None, error

        with patch.object(auth_routes, "verify_password", side_effect=pause_correct_check):
            with patch.object(auth_routes, "send_login_lock_alert") as alert:
                with ThreadPoolExecutor(max_workers=1) as pool:
                    future = pool.submit(correct_login)
                    try:
                        self.assertTrue(checked.wait(timeout=10))
                        with self.app.app_context():
                            user, error = auth_routes.authenticate_user(name, "synthetic-wrong-password")
                            self.assertIsNone(user)
                            self.assertEqual(error, "Invalid login credentials")
                    finally:
                        resume.set()
                    self.assertEqual(future.result(timeout=20),
                                     (True, "Invalid login credentials"))
                self.assertEqual(alert.call_count, 1)
        with self.app.app_context():
            state = self.db.session.get(LoginSecurityState, uid)
            self.assertEqual(state.failed_attempts, 5)
            self.assertGreater(state.locked_until, datetime.utcnow())
            self.assertIsNotNone(state.unlock_token_hash)

    def test_ut005_expired_lock_starts_fresh_counter(self):
        """A naturally expired five-minute lock must allow a new failure cycle."""
        from app.models.user_model import User
        from app.models.login_security_model import LoginSecurityState
        from app.services.account_security_service import record_failed_login
        from app.utils.security import hash_password

        with self.app.app_context():
            user = User(username="UT005ExpiredLock", email="ut005-expired@example.test",
                        first_name="Expired", last_name="Lock", phone="0000000000",
                        role="estudiante", language="es", is_active_user=True,
                        password_hash=hash_password("SyntheticTestPassword123!"))
            self.db.session.add(user)
            self.db.session.flush()
            uid = user.id
            now = datetime.utcnow()
            self.db.session.add(LoginSecurityState(
                user_id=uid, failed_attempts=5,
                locked_until=now - timedelta(seconds=1),
                unlock_token_hash="a" * 64,
                unlock_expires_at=now + timedelta(minutes=10)))
            self.db.session.commit()
            self.assertIsNone(record_failed_login(user, now=now))
            state = self.db.session.get(LoginSecurityState, uid)
            self.assertEqual(state.failed_attempts, 1)
            self.assertIsNone(state.locked_until)
            self.assertIsNone(state.unlock_token_hash)
            self.assertIsNone(state.unlock_expires_at)

    def test_ut005_ip_login_limit_concurrent_requests(self):
        """The existing per-IP login limit must hold across independent requests."""
        from concurrent.futures import ThreadPoolExecutor
        from threading import Barrier, BrokenBarrierError
        from unittest.mock import patch
        from app.models.auth_attempt_model import AuthAttempt

        ip = "192.0.2.217"
        independent_ip = "192.0.2.218"
        limit = 12
        with self.app.app_context():
            self.db.session.execute(self.db.delete(AuthAttempt).where(
                AuthAttempt.ip_address.in_([ip, independent_ip])))
            now = datetime.utcnow()
            for _ in range(limit - 1):
                self.db.session.add(AuthAttempt(
                    ip_address=ip, action="login", attempted_at=now))
            self.db.session.commit()

        start_gate = Barrier(2)
        insert_gate = Barrier(2)
        original_add = self.db.session.add

        def overlap_insert(instance, *args, **kwargs):
            if (isinstance(instance, AuthAttempt) and
                    instance.ip_address == ip and instance.action == "login"):
                try:
                    insert_gate.wait(timeout=3)
                except BrokenBarrierError:
                    # A serialized implementation can reach this point once.
                    pass
            return original_add(instance, *args, **kwargs)

        def request_login():
            client = self.app.test_client()
            start_gate.wait(timeout=10)
            return client.post("/auth/login", json={
                "login": "ut005-no-such-user@example.test",
                "password": "synthetic-invalid-password",
            }, environ_overrides={"REMOTE_ADDR": ip}).status_code

        with patch.object(self.db.session, "add", side_effect=overlap_insert):
            with ThreadPoolExecutor(max_workers=2) as pool:
                futures = [pool.submit(request_login) for _ in range(2)]
                outcomes = [future.result(timeout=20) for future in futures]

        with self.app.app_context():
            count = self.db.session.execute(self.db.select(
                self.db.func.count(AuthAttempt.id)).where(
                    AuthAttempt.ip_address == ip,
                    AuthAttempt.action == "login")).scalar_one()
        self.assertEqual(count, limit,
                         f"IP limiter exceeded configured capacity: {outcomes}")
        self.assertCountEqual(outcomes, [401, 429])

        independent = self.app.test_client().post("/auth/login", json={
            "login": "ut005-no-such-user@example.test",
            "password": "synthetic-invalid-password",
        }, environ_overrides={"REMOTE_ADDR": independent_ip})
        self.assertEqual(independent.status_code, 401)

    def test_ut005_ip_window_and_action_isolation(self):
        """Old attempts and other action buckets must not exhaust a login window."""
        from app.models.auth_attempt_model import AuthAttempt

        ip = "192.0.2.219"
        with self.app.app_context():
            now = datetime.utcnow()
            for _ in range(12):
                self.db.session.add(AuthAttempt(
                    ip_address=ip, action="login",
                    attempted_at=now - timedelta(minutes=2)))
                self.db.session.add(AuthAttempt(
                    ip_address=ip, action="recovery", attempted_at=now))
            self.db.session.commit()

        response = self.app.test_client().post("/auth/login", json={
            "login": "ut005-no-such-user@example.test",
            "password": "synthetic-invalid-password",
        }, environ_overrides={"REMOTE_ADDR": ip})
        self.assertEqual(response.status_code, 401)
        with self.app.app_context():
            count = self.db.session.execute(self.db.select(
                self.db.func.count(AuthAttempt.id)).where(
                    AuthAttempt.ip_address == ip, AuthAttempt.action == "login",
                    AuthAttempt.attempted_at >= datetime.utcnow() - timedelta(seconds=60)
                )).scalar_one()
            self.assertEqual(count, 1)

    def test_ut005_ip_reservation_failure_denies_request_and_rolls_back(self):
        """A failed reservation must not admit the request or retain partial writes."""
        from unittest.mock import patch
        from sqlalchemy.exc import SQLAlchemyError
        from app.models.auth_attempt_model import AuthAttempt

        ip = "192.0.2.220"
        client = self.app.test_client()
        payload = {"login": "ut005-no-such-user@example.test",
                   "password": "synthetic-invalid-password"}
        with patch.object(self.db.session, "commit",
                          side_effect=SQLAlchemyError("Synthetic reservation failure")):
            response = client.post("/auth/login", json=payload,
                                   environ_overrides={"REMOTE_ADDR": ip})
        self.assertEqual(response.status_code, 503)
        with self.app.app_context():
            count = self.db.session.execute(self.db.select(
                self.db.func.count(AuthAttempt.id)).where(
                    AuthAttempt.ip_address == ip, AuthAttempt.action == "login"
                )).scalar_one()
            self.assertEqual(count, 0)

        response = client.post("/auth/login", json=payload,
                               environ_overrides={"REMOTE_ADDR": ip})
        self.assertEqual(response.status_code, 401)
```

## Verified PR CI results

| Job | Result | Duration |
|---|---|---:|
| Linux integration | 102/102 passed | 37.247 s |
| Windows integration | 102/102 passed | 69.226 s |
| Pre-merge main updater synchronization | 93/93 passed | 61.317 s |
| Pre-merge main locked-folder recovery | 93/93 passed | 56.993 s |
| Dependency and secret-file audits | Passed | — |
