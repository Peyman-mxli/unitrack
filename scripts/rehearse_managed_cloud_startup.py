"""Real restricted Flask startup rehearsal against the empty UniTrack schema.

No real application key, API key, recovered records or photographs are used.
The process uses generated session key, local photo mode and no seed password.
Only startup and anonymous GET rendering are exercised.
"""
import os
from pathlib import Path
import secrets
import sys
from unittest.mock import patch

from sqlalchemy import text
from sqlalchemy.engine import URL

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from rehearse_supabase_storage import hidden

PROJECT = "kpgbvrxapevayqcvgctj"
HOST = "aws-0-us-east-2.pooler.supabase.com"


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def main():
    stage = "preflight"
    engine = None
    try:
        require("DATABASE_URL" not in os.environ, "Refusing inherited database URL")
        require(not (os.environ.get("RENDER_SERVICE_ID") or os.environ.get("RENDER_EXTERNAL_HOSTNAME")
                     or os.environ.get("RENDER", "").strip().lower() == "true"),
                "Refusing hosted environment")
        certificate = Path(input("Supabase SSL CA certificate file path: ").strip().strip('"')).expanduser().resolve()
        require(certificate.is_file(), "Certificate missing")
        password = hidden("Existing unitrack_runtime password: ")
        require(bool(password), "Runtime password required")
        url = URL.create("postgresql+psycopg2", username="unitrack_runtime." + PROJECT,
                         password=password, host=HOST, port=5432, database="postgres",
                         query={"sslmode": "verify-full", "sslrootcert": str(certificate),
                                "connect_timeout": "15"})
        os.environ.update(DATABASE_URL=url.render_as_string(hide_password=False),
                          UNITRACK_DATABASE_MODE="managed",
                          UNITRACK_ENV="production",
                          SECRET_KEY=secrets.token_urlsafe(48),
                          FLASK_DEBUG="false",
                          UNITRACK_PHOTO_STORAGE_MODE="local")
        os.environ.pop("UNITRACK_INITIAL_ADMIN_PASSWORD", None)
        os.environ.pop("UNITRACK_SUPABASE_STORAGE_SECRET_KEY", None)
        del password, url

        stage = "real Flask startup"
        import app as module
        from app.database import db
        from app.services.managed_database import verify_managed_database
        with patch.object(db, "create_all", side_effect=AssertionError("Unexpected DDL")), \
                patch.object(module, "seed_default_admin", side_effect=AssertionError("Unexpected seeding")):
            application = module.create_app()
        require(application.config["ADMIN_MFA_REQUIRED"] is True, "MFA not required")
        require(application.config["SESSION_COOKIE_SECURE"] is True and
                application.config["SESSION_COOKIE_HTTPONLY"] is True and
                application.config["DEBUG"] is False, "Production cookie policy differs")
        print("PASS: managed Flask startup with actual restricted runtime login, no DDL or seeding", flush=True)
        print("PASS: production MFA and secure-cookie configuration", flush=True)

        def verify_empty():
            nonlocal engine
            with application.app_context():
                engine = db.engine
                verify_managed_database(engine, db.metadata)
                with engine.connect() as conn:
                    conn.execute(text("SET TRANSACTION READ ONLY"))
                    require(len(db.metadata.tables) == 30, "Unexpected ORM table count")
                    for table in db.metadata.sorted_tables:
                        # Identifiers are fixed trusted ORM model names.
                        count = conn.execute(text("SELECT count(*) FROM unitrack." +
                            engine.dialect.identifier_preparer.quote(table.name))).scalar_one()
                        require(count == 0, "Cloud schema is no longer empty")
                    conn.rollback()
        stage = "empty database verification"
        verify_empty()
        stage = "anonymous login page"
        with application.test_client() as client:
            response = client.get("/auth/login-page", base_url="https://unitrack.example.test")
            require(response.status_code == 200, "Login page not available")
            require(b'csrf_token' in response.data, "CSRF field missing")
            photo = client.get("/account/profile-photo", base_url="https://unitrack.example.test")
            require(photo.status_code in (302, 401, 403), "Anonymous photograph access not denied")
        print("PASS: login page renders and anonymous photograph access denied", flush=True)
        stage = "post-rehearsal inventory"
        verify_empty()
        print("PASS: all 30 application tables remain empty", flush=True)
        print("Managed cloud Flask startup rehearsal: PASS", flush=True)
        return 0
    except (KeyboardInterrupt, EOFError):
        print("STOP: rehearsal cancelled")
    except Exception as error:
        print("FAIL:", stage, "-", type(error).__name__, "(private details suppressed)", flush=True)
    finally:
        if engine is not None:
            engine.dispose()
    print("Managed cloud Flask startup rehearsal: REVIEW REQUIRED", flush=True)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
