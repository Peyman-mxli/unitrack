# UT-006 — Hosted secret-key persistence and MFA verification lab

[Investigation](../bug-investigation/UT-006-hosted-secret-mfa.md)

I reproduced four hosted/production startup-policy failures (4 failures in 2.166 s at [c5d9cd6](https://github.com/Peyman-mxli/unitrack/commit/c5d9cd6f2cb600a6bcc0107bc5e8ec5fd8b4679d)): missing and short hosted secrets were accepted, and simulated hosted and production configurations allowed administrator MFA to be disabled. In [cb02bc7](https://github.com/Peyman-mxli/unitrack/commit/cb02bc76745a3f9c66b59e332ff3873d3adec9a6), I enforced an explicit persistent secret (32-character minimum excluding surrounding whitespace for validation), mandatory administrator MFA, secure HttpOnly SameSite=Lax session and remember cookies, operator-only scanning, and disabled local self-scanning and debug in hosted/production modes. I retained the exact existing configured key and local private key fallback. Actual Windows results: eight targeted regressions passed in 3.611 s; full integration suite passed 110/110 in 63.588 s. Synthetic key continuity across application instances was tested. No migration or key rotation is included. PR CI and private deployment readiness remain pending. Actual Render settings, live credential continuity and operational recovery are unverified.

## Actual Windows results

| Stage | Result | Duration |
|---|---|---:|
| Original startup regressions | 4 failures | 2.166 s |
| Corrected targeted tests | 8/8 passed | 3.611 s |
| Full integration suite | 110/110 passed | 63.588 s |

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -p "test_unitrack.py" -k test_ut006 -v
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

```text
Ran 4 tests in 2.166s
FAILED (failures=4)

Ran 8 tests in 3.611s
OK

Ran 110 tests in 63.588s
OK
```

The full suite console excerpt supplied only the final test line and summary. I have not independently inspected all full-suite warnings or the exact Git HEAD for that run. The last confirmed implementation pull was cb02bc7; 2d70502 was documentation only. The tests intercept database initialization, use synthetic settings and test cryptographic helpers rather than live deployment or credential migrations. The four initial failed assertions establish the missing/weak secret and MFA policy issues; the remaining cookie/operator policy assertions were not reached in the original failure run. No actual secret value was retrieved.

## Deployment gate and recovery

Before merging or deploying, privately verify whether a live service tracks main and automatically deploys it; if it does, establish a safe deployment window. Confirm the currently used key is already supplied as SECRET_KEY, is high entropy and satisfies the minimum, and can be preserved exactly across restarts. If any condition is unknown or false, stop and plan recovery; do not replace a key just to pass validation. Ensure administrators can enroll/use MFA and verify recoverable backups of data and required key material. Do not paste secrets, authenticator seeds, recovery codes, or private database records into GitHub or chat. The available Render connector has no read-only environment-variable listing or key-strength verification action, so actual configuration readiness is not established here.

## Actual implementation and test excerpts

### Environment detection (config.py)

```python
def is_hosted_environment():
    """Detect Render at startup, independently of UNITRACK_ENV."""
    return bool(
        os.environ.get("RENDER_SERVICE_ID") or
        os.environ.get("RENDER_EXTERNAL_HOSTNAME") or
        os.environ.get("RENDER", "").strip().lower() == "true"
    )


def is_production_environment():
    return os.environ.get("UNITRACK_ENV", "").strip().lower() == "production"


class Config:
    """
    Main configuration class for UniTrack.

    A class is useful here because Flask can load all settings
    from one organized place.
    """

    # Render's TLS termination is public even when UNITRACK_ENV was omitted.
    IS_HOSTED = is_hosted_environment()
```

### Application startup (app/__init__.py)

```python
def create_app():

    app = Flask(__name__)

    app.config.from_object(Config)

    # Re-evaluate deployment markers at factory startup, even if Config was
    # imported before the environment was configured. Never weaken an already
    # detected hosted mode because a marker disappears.
    hosted = bool(app.config.get("IS_HOSTED") or is_hosted_environment())
    app.config["IS_HOSTED"] = hosted
    hardened = hosted or is_production_environment()

    # Trust the final reverse proxy only in the Render hosting environment.
    if hosted:
        app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1)

    app.config["SQLALCHEMY_DATABASE_URI"] = Config.SQLALCHEMY_DATABASE_URI
    app.config["SQLALCHEMY_TRACK_MODIFICATIONS"] = Config.SQLALCHEMY_TRACK_MODIFICATIONS
    # Hosted and production services must supply the same persistent key
    # across restarts. Never read or generate a local fallback in these modes.
    # The minimum length is a configuration guard, not an entropy estimate.
    configured_key = os.environ.get("SECRET_KEY")
    if hardened and (not configured_key or len(configured_key.strip()) < 32):
        raise RuntimeError(
            "Set a unique, persistent SECRET_KEY with at least 32 characters "
            "in hosted and production environments."
        )
    # Only local development may use its existing private key file. Retain
    # the exact configured key; never silently trim or rotate it.
    if not configured_key:
        local_key_path = os.path.join(BASE_DIR, ".unitrack-secret")
        try:
            with open(local_key_path, "r", encoding="utf-8") as key_file:
                configured_key = key_file.read().strip()
        except FileNotFoundError:
            configured_key = secrets.token_urlsafe(48)
            try:
                with open(local_key_path, "x", encoding="utf-8") as key_file:
                    key_file.write(configured_key)
            except FileExistsError:
                with open(local_key_path, "r", encoding="utf-8") as key_file:
                    configured_key = key_file.read().strip()
        if not configured_key:
            raise RuntimeError("Local secret key file is empty.")
    app.config["SECRET_KEY"] = configured_key
    if hardened:
        # Deployment security invariants must not depend on stale imported
        # defaults or an explicit opt-out environment variable.
        app.config.update(
            DEBUG=False,
            SESSION_COOKIE_SECURE=True,
            SESSION_COOKIE_HTTPONLY=True,
            SESSION_COOKIE_SAMESITE="Lax",
            REMEMBER_COOKIE_SECURE=True,
            REMEMBER_COOKIE_HTTPONLY=True,
            REMEMBER_COOKIE_SAMESITE="Lax",
            ADMIN_MFA_REQUIRED=True,
            ENFORCE_OPERATOR_SCANS=True,
            ALLOW_LOCAL_SELF_ACCESS_SCANS=False,
        )
```

### Eight regression tests (tests/test_unitrack.py)

```python
    def _ut006_startup_configuration(self, *, hosted, production, secret,
                                     imported_hosted=None, directory=None,
                                     return_app=False):
        """Exercise the actual factory up to DB initialization without touching data."""
        from contextlib import nullcontext
        import app as app_module
        from pathlib import Path
        from unittest.mock import patch

        class ReachedDatabaseInitialization(Exception):
            pass

        captured = {}

        def capture(flask_app):
            captured["config"] = dict(flask_app.config)
            captured["app"] = flask_app
            raise ReachedDatabaseInitialization()

        environment = dict(os.environ)
        for name in ("SECRET_KEY", "UNITRACK_ENV", "RENDER_SERVICE_ID",
                     "RENDER_EXTERNAL_HOSTNAME", "RENDER",
                     "UNITRACK_REQUIRE_ADMIN_MFA"):
            environment.pop(name, None)
        if hosted:
            environment["RENDER_SERVICE_ID"] = "synthetic-hosted-test"
        if production:
            environment["UNITRACK_ENV"] = "production"
        if secret is not None:
            environment["SECRET_KEY"] = secret
        # Exercise an explicitly unsafe opt-out as well as a potentially
        # stale imported configuration. The production factory must enforce
        # the deployment policy rather than trusting these values.
        environment["UNITRACK_REQUIRE_ADMIN_MFA"] = "false"

        location = (tempfile.TemporaryDirectory(prefix="unitrack-ut006-")
                    if directory is None else nullcontext(directory))
        with location as folder:
            with patch.dict(os.environ, environment, clear=True):
                with patch.object(app_module, "BASE_DIR", folder):
                    with patch.multiple(app_module.Config,
                                        IS_HOSTED=(hosted if imported_hosted is None
                                                   else imported_hosted),
                                        ADMIN_MFA_REQUIRED=False,
                                        ALLOW_LOCAL_SELF_ACCESS_SCANS=True,
                                        REMEMBER_COOKIE_SECURE=False,
                                        SESSION_COOKIE_SECURE=False,
                                        DEBUG=True):
                        with patch.object(app_module.db, "init_app", side_effect=capture):
                            try:
                                app_module.create_app()
                            except ReachedDatabaseInitialization:
                                pass
            self.assertIn("config", captured, "Factory did not reach database initialization")
            return (captured["app"] if return_app else captured["config"],
                    Path(folder, ".unitrack-secret").exists())

    def test_ut006_hosted_missing_secret_fails_before_database(self):
        """Hosted startup must not silently generate a disposable local signing key."""
        with self.assertRaisesRegex(RuntimeError, "SECRET_KEY"):
            self._ut006_startup_configuration(hosted=True, production=False, secret=None)

    def test_ut006_hosted_weak_secret_fails_before_database(self):
        """Hosted startup must enforce the production secret minimum."""
        for key in ("weak", " " * 48, "short" + " " * 48):
            with self.subTest(case="short or whitespace-padded secret"):
                with self.assertRaisesRegex(RuntimeError, "SECRET_KEY"):
                    self._ut006_startup_configuration(
                        hosted=True, production=False, secret=key)

    def test_ut006_hosted_requires_mfa_and_secure_policy(self):
        """Explicit opt-out must not weaken the hosted administrator security policy."""
        import secrets
        key = secrets.token_urlsafe(48)
        config, local_key_created = self._ut006_startup_configuration(
            hosted=True, production=False, secret=key)
        self.assertEqual(config["SECRET_KEY"], key)
        self.assertFalse(local_key_created)
        self.assertTrue(config["ADMIN_MFA_REQUIRED"])
        self.assertTrue(config["SESSION_COOKIE_SECURE"])
        self.assertTrue(config["REMEMBER_COOKIE_SECURE"])
        self.assertTrue(config["ENFORCE_OPERATOR_SCANS"])
        self.assertFalse(config["ALLOW_LOCAL_SELF_ACCESS_SCANS"])
        self.assertFalse(config["DEBUG"])

    def test_ut006_production_requires_mfa_and_secure_policy(self):
        """Production startup must enforce the same policy outside Render."""
        import secrets
        key = secrets.token_urlsafe(48)
        config, local_key_created = self._ut006_startup_configuration(
            hosted=False, production=True, secret=key)
        self.assertEqual(config["SECRET_KEY"], key)
        self.assertFalse(local_key_created)
        self.assertTrue(config["ADMIN_MFA_REQUIRED"])
        self.assertTrue(config["SESSION_COOKIE_SECURE"])
        self.assertTrue(config["REMEMBER_COOKIE_SECURE"])
        self.assertTrue(config["ENFORCE_OPERATOR_SCANS"])
        self.assertFalse(config["ALLOW_LOCAL_SELF_ACCESS_SCANS"])
        self.assertFalse(config["DEBUG"])

    def test_ut006_detects_hosted_mode_after_config_import(self):
        """A stale false Config.IS_HOSTED must not bypass startup validation."""
        import secrets
        with self.assertRaisesRegex(RuntimeError, "SECRET_KEY"):
            self._ut006_startup_configuration(
                hosted=True, production=False, secret=None, imported_hosted=False)
        config, created = self._ut006_startup_configuration(
            hosted=True, production=False, secret=secrets.token_urlsafe(48),
            imported_hosted=False)
        self.assertTrue(config["IS_HOSTED"])
        self.assertTrue(config["ADMIN_MFA_REQUIRED"])
        self.assertFalse(created)

    def test_ut006_fresh_process_hosted_policy(self):
        """Import configuration in a fresh process using only synthetic settings."""
        import subprocess
        import sys
        from pathlib import Path

        environment = dict(os.environ)
        for name in ("SECRET_KEY", "UNITRACK_ENV", "RENDER_SERVICE_ID",
                     "RENDER_EXTERNAL_HOSTNAME", "RENDER",
                     "UNITRACK_REQUIRE_ADMIN_MFA"):
            environment.pop(name, None)
        environment.update(RENDER="true", UNITRACK_REQUIRE_ADMIN_MFA="false",
                           FLASK_DEBUG="True")
        script = """
import os
import secrets
import tempfile
from pathlib import Path
from unittest.mock import patch
import app

class StopAtDatabase(Exception):
    pass

with tempfile.TemporaryDirectory() as folder:
    def capture(flask_app):
        cfg = flask_app.config
        assert cfg["IS_HOSTED"] and cfg["ADMIN_MFA_REQUIRED"]
        assert cfg["SESSION_COOKIE_SECURE"] and cfg["REMEMBER_COOKIE_SECURE"]
        assert cfg["SESSION_COOKIE_HTTPONLY"] and cfg["REMEMBER_COOKIE_HTTPONLY"]
        assert cfg["ENFORCE_OPERATOR_SCANS"] and not cfg["ALLOW_LOCAL_SELF_ACCESS_SCANS"]
        assert not cfg["DEBUG"]
        raise StopAtDatabase()

    with patch.object(app, "BASE_DIR", folder), patch.object(app.db, "init_app", side_effect=capture) as init:
        try:
            app.create_app()
        except RuntimeError as error:
            assert "SECRET_KEY" in str(error)
        else:
            raise AssertionError("Missing hosted secret was accepted")
        assert not init.called
        assert not Path(folder, ".unitrack-secret").exists()
        os.environ["SECRET_KEY"] = secrets.token_urlsafe(48)
        try:
            app.create_app()
        except StopAtDatabase:
            pass
        else:
            raise AssertionError("Factory did not reach database initialization")
        assert init.call_count == 1
        assert not Path(folder, ".unitrack-secret").exists()
"""
        result = subprocess.run([sys.executable, "-c", script],
                                cwd=str(Path(__file__).resolve().parents[1]),
                                env=environment, capture_output=True,
                                text=True, timeout=30)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_ut006_configured_key_preserves_crypto_across_factories(self):
        """The same configured key must preserve existing synthetic signed data."""
        import secrets
        from types import SimpleNamespace
        from unittest.mock import patch
        from flask import session
        from app.services import permanent_credential_service as qr
        from app.services import password_reset_service as reset
        from app.services.admin_mfa_service import new_totp_secret, encrypt_secret, decrypt_secret
        from app.utils.session_security import bind_authenticated_session, is_current_password_session

        key = secrets.token_urlsafe(48)
        first, created_first = self._ut006_startup_configuration(
            hosted=True, production=False, secret=key, return_app=True)
        second, created_second = self._ut006_startup_configuration(
            hosted=True, production=False, secret=key, return_app=True)
        self.assertFalse(created_first or created_second)
        user = SimpleNamespace(id=123, role="estudiante", email="synthetic@example.test",
                               password_hash="synthetic-hash", is_active_user=True)
        payload = {"uid": user.id, "gen": 1}
        with first.test_request_context():
            qr_token = qr._serializer().dumps(payload)
            manual_code = qr._code(user, 1)
            totp_secret = new_totp_secret()
            encrypted = encrypt_secret(totp_secret)
            reset_token = reset.generate_password_reset_token(user)
            bind_authenticated_session(user)
            cookie = first.session_interface.get_signing_serializer(first).dumps(dict(session))
        with second.test_request_context():
            self.assertEqual(qr._serializer().loads(qr_token), payload)
            self.assertEqual(qr._code(user, 1), manual_code)
            self.assertEqual(decrypt_secret(encrypted), totp_secret)
            with patch.object(reset, "get_user_by_email", return_value=user):
                resolved, error = reset.verify_password_reset_token(reset_token)
                self.assertIs(resolved, user)
                self.assertIsNone(error)
            session.update(second.session_interface.get_signing_serializer(second).loads(cookie))
            self.assertTrue(is_current_password_session(user))

    def test_ut006_local_fallback_key_is_reused(self):
        """Local development retains its existing private key and optional MFA."""
        from pathlib import Path
        with tempfile.TemporaryDirectory(prefix="unitrack-ut006-local-") as folder:
            first, created_first = self._ut006_startup_configuration(
                hosted=False, production=False, secret=None, directory=folder)
            saved = Path(folder, ".unitrack-secret").read_bytes()
            second, created_second = self._ut006_startup_configuration(
                hosted=False, production=False, secret=None, directory=folder)
            self.assertTrue(created_first and created_second)
            self.assertEqual(first["SECRET_KEY"], second["SECRET_KEY"])
            self.assertEqual(Path(folder, ".unitrack-secret").read_bytes(), saved)
            self.assertFalse(second["ADMIN_MFA_REQUIRED"])
            self.assertFalse(second["SESSION_COOKIE_SECURE"])
```


## Later release checkpoint

The original local-only results remain historical. [PR #8](https://github.com/Peyman-mxli/unitrack/pull/8) merged and deployed the hosted security policy with managed database cutover. [PR #20](https://github.com/Peyman-mxli/unitrack/pull/20) subsequently redesigned the shared MFA template and passed all four CI jobs; see [current acceptance evidence](ADMIN-MFA-BRANDING.md). No new startup-policy tests were executed for this documentation revision.
