"""Exercise restored application login and MFA on a separate local database clone.

No live SQLite, original recovery target writes, hosted services or external
email. Existing passwords are prompted privately. MFA enrollment is exercised
with an in-process TOTP on the clone, not a physical authenticator. Retain the
private clone locally and never use it for production cutover.
"""
import argparse
from contextlib import closing
import logging
import os
from pathlib import Path
import re
import secrets
import time
from urllib.parse import urlsplit

import psycopg2
from psycopg2 import sql
from sqlalchemy.engine import URL

from rehearse_recovery_migration import (
    HOST, PORT, USER, CONTROL, OPTIONS, check_docker, require, SafetyError,
)
from rehearse_postgres_migration import ROOT
from verify_recovery_backup import digest
from verify_recovery_credentials import hidden


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", required=True)
    parser.add_argument("--recovery", type=Path, required=True)
    parser.add_argument("--expected-rows", type=int, default=144,
                        help="Verified record count of the selected recovery snapshot")
    args = parser.parse_args()
    stage = "environment"
    app = db = None
    try:
        require("DATABASE_URL" not in os.environ, "Refusing existing DATABASE_URL")
        require(not (os.environ.get("RENDER_SERVICE_ID") or os.environ.get("RENDER_EXTERNAL_HOSTNAME")
                     or os.environ.get("RENDER", "").strip().lower() == "true"
                     or os.environ.get("UNITRACK_ENV", "").strip().lower() == "production"),
                "Refusing hosted/production environment")
        require(re.fullmatch(r"unitrack_pg_recovery_[0-9a-f]{16}", args.database),
                "Expected a local recovery rehearsal database name")
        password = os.environ.get("UNITRACK_TEST_DB_PASSWORD")
        require(bool(password), "Existing UNITRACK_TEST_DB_PASSWORD required")
        check_docker()
        private = (Path(os.environ["LOCALAPPDATA"]) / "UniTrack" / "Recovery").resolve()
        recovery = args.recovery.resolve()
        require(recovery != private and recovery.is_relative_to(private), "Invalid recovery directory")
        key_file = recovery / ".unitrack-secret"
        require(key_file.resolve().parent == recovery and key_file.is_file()
                and (ROOT / ".unitrack-secret").is_file()
                and digest(key_file) == digest(ROOT / ".unitrack-secret"),
                "Preserved key does not match original")
        key = key_file.read_text(encoding="utf-8").strip()
        require(bool(key), "Preserved key empty")

        stage = "clone verified recovery database"
        clone = "unitrack_pg_appcheck_" + secrets.token_hex(8)
        with closing(psycopg2.connect(host=HOST, port=PORT, user=USER, dbname=CONTROL,
                                      password=password, options=OPTIONS, connect_timeout=10)) as conn:
            conn.autocommit = True
            with conn.cursor() as cur:
                cur.execute("SELECT current_database(), current_user")
                require(cur.fetchone() == (CONTROL, USER), "Wrong local control database")
                cur.execute(sql.SQL("CREATE DATABASE {} TEMPLATE {}").format(
                    sql.Identifier(clone), sql.Identifier(args.database)))
        print("Private application test clone:", clone, flush=True)

        stage = "configure isolated application"
        url = URL.create("postgresql+psycopg2", host=HOST, port=PORT, username=USER,
                         password=password, database=clone,
                         query={"connect_timeout": "10", "options": OPTIONS})
        os.environ["DATABASE_URL"] = url.render_as_string(hide_password=False)
        os.environ["SECRET_KEY"] = key
        os.environ["UNITRACK_REQUIRE_ADMIN_MFA"] = "true"
        os.environ["FLASK_DEBUG"] = "False"
        os.environ["APP_BASE_URL"] = "http://localhost"
        for name in ("MAIL_USERNAME", "MAIL_PASSWORD", "MAIL_DEFAULT_SENDER",
                     "CONTACT_NOTIFY_EMAIL", "UNITRACK_INITIAL_ADMIN_PASSWORD"):
            os.environ.pop(name, None)
        logging.disable(logging.CRITICAL)
        import app as application
        from app.database import db
        from app.models.user_model import User
        from app.models.admin_mfa_model import AdminMFA, AdminMFARecoveryCode
        from app.services.admin_mfa_service import decrypt_secret, current_totp
        from app.utils.security import verify_password
        from sqlalchemy import text
        from unittest.mock import patch

        # Only the in-process profile-photo reader is pointed at the private
        # recovery directory. Templates and code remain in the working checkout.
        app = application.create_app()
        app.config.update(TESTING=True, DEBUG=False)
        with app.app_context():
            ident = db.session.execute(text("SELECT current_database(), current_user")).one()
            require(tuple(ident) == (clone, USER), "Unexpected application database")
            require(app.config["ADMIN_MFA_REQUIRED"], "MFA enforcement not active")
            require(sum(db.session.execute(db.select(db.func.count()).select_from(t)).scalar_one()
                        for t in db.metadata.sorted_tables) == args.expected_rows and args.expected_rows > 0,
                    "Clone inventory changed at startup")
            require(len(db.metadata.tables) == 30, "Unexpected table inventory")
        print("PASS: full application booted on isolated clone; 30 tables,", args.expected_rows, "records", flush=True)

        stage = "interactive administrator login"
        login = hidden("Existing administrator username or email: ").strip()
        supplied = hidden("Existing administrator password: ")
        with app.app_context():
            users = db.session.execute(db.select(User).where(User.role == "administrativo")).scalars().all()
            matches = [u for u in users if login.casefold() in (u.username.casefold(), u.email.casefold())]
            require(len(matches) == 1 and matches[0].is_active_user
                    and not matches[0].must_change_password, "Expected active established administrator")
            uid = matches[0].id
            require(verify_password(matches[0].password_hash, supplied), "Password precheck failed")
            photo_path = matches[0].photo_path
            old_mfa = db.session.get(AdminMFA, uid)
            require(old_mfa is None or old_mfa.enabled_at is None, "Expected unenrolled administrator")
            original_ciphertext = old_mfa.encrypted_secret if old_mfa else None

        with patch.object(application, "BASE_DIR", str(recovery)):
            anonymous = app.test_client()
            response = anonymous.get("/account/profile-photo")
            require(response.status_code in (302, 401, 403), "Anonymous photo route was not protected")
            client = app.test_client()

            def csrf(c):
                with c.session_transaction() as session:
                    token = session.get("csrf_token")
                    require(bool(token), "Missing CSRF token")
                    return token

            def login_client(c):
                require(c.get("/auth/login-page").status_code == 200, "Login page failed")
                result = c.post("/auth/login-page", data={"login": login, "password": supplied,
                                "csrf_token": csrf(c)}, follow_redirects=False)
                require(result.status_code == 302, "Browser login did not redirect")
                with c.session_transaction() as session:
                    require(str(session.get("_user_id")) == str(uid)
                            and bool(session.get("password_session_tag")), "Login session not established")

            login_client(client)
            print("PASS: actual browser login route established restored administrator session", flush=True)
            stage = "mandatory MFA enrollment"
            protected = "/admin/dashboard"
            response = client.get(protected, follow_redirects=False)
            require(response.status_code == 302 and
                    urlsplit(response.location).path == "/auth/admin-2fa/setup",
                    "Administrator dashboard did not require MFA enrollment")
            require(client.get("/auth/admin-2fa/setup").status_code == 200, "MFA setup page failed")
            with app.app_context():
                record = db.session.get(AdminMFA, uid)
                require(record is not None and record.enabled_at is None, "Unexpected MFA setup state")
                if original_ciphertext is not None:
                    require(record.encrypted_secret == original_ciphertext, "Existing MFA secret rotated")
                secret = decrypt_secret(record.encrypted_secret)
                now_counter = int(time.time()) // 30
                code = current_totp(secret, now_counter)
            response = client.post("/auth/admin-2fa/setup",
                                   data={"code": code, "csrf_token": csrf(client)})
            require(response.status_code == 200, "MFA enrollment response failed")
            with app.app_context():
                record = db.session.get(AdminMFA, uid)
                require(record.enabled_at is not None, "MFA enrollment not persisted")
                require(db.session.execute(db.select(db.func.count()).select_from(AdminMFARecoveryCode)
                            .where(AdminMFARecoveryCode.user_id == uid)).scalar_one() == 8,
                        "Unexpected recovery code inventory")
            response.close()
            require(client.get(protected).status_code == 200, "Enrolled session cannot open dashboard")
            print("PASS: mandatory MFA enrollment and protected dashboard access on clone", flush=True)

            stage = "fresh login and MFA replay protection"
            fresh = app.test_client()
            login_client(fresh)
            del supplied
            response = fresh.get(protected, follow_redirects=False)
            require(response.status_code == 302 and
                    urlsplit(response.location).path == "/auth/admin-2fa/verify",
                    "Fresh login did not require MFA verification")
            require(fresh.get("/auth/admin-2fa/verify").status_code == 200, "MFA challenge page failed")
            response = fresh.post("/auth/admin-2fa/verify", data={"code": code, "csrf_token": csrf(fresh)})
            require(response.status_code == 400, "Used TOTP was not rejected")
            with app.app_context():
                record = db.session.get(AdminMFA, uid)
                require(record.last_counter == now_counter, "Replay changed last accepted counter")
            print("PASS: fresh login requires MFA and used TOTP is rejected", flush=True)
            # Adjacent future step is supported by the application's +/-1
            # validation window. Use it only in this isolated automated test.
            next_counter = max(now_counter + 1, int(time.time()) // 30)
            require(next_counter <= int(time.time()) // 30 + 1, "Unexpected clock change")
            new_code = current_totp(secret, next_counter)
            response = fresh.post("/auth/admin-2fa/verify", data={"code": new_code, "csrf_token": csrf(fresh)})
            require(response.status_code == 302 and fresh.get(protected).status_code == 200,
                    "Fresh MFA factor did not unlock dashboard")
            print("PASS: fresh in-process TOTP accepted; protected dashboard accessible", flush=True)

            stage = "private profile photograph"
            if photo_path:
                path = (recovery / photo_path).resolve()
                root = (recovery / "private_uploads" / "profile_photos").resolve()
                require(path.is_relative_to(root) and path.is_file(), "Missing restored profile photo")
                response = fresh.get("/account/profile-photo")
                require(response.status_code == 200 and response.data == path.read_bytes(),
                        "Restored photograph bytes differ")
                require("no-store" in response.headers.get("Cache-Control", "")
                        and "private" in response.headers.get("Cache-Control", ""),
                        "Private photograph cache headers missing")
                response.close()
                print("PASS: anonymous photo access denied; authenticated photo bytes and headers verified",
                      flush=True)
            else:
                print("PENDING: selected administrator has no profile photo; serving not exercised", flush=True)
        print("Local application login and automated MFA rehearsal: PASS")
        print("Physical authenticator enrollment and other user/visitor photograph serving remain separate.")
        return 0
    except SafetyError as error:
        print("FAIL:", stage, "-", error, flush=True)
    except (KeyboardInterrupt, EOFError):
        print("STOP: interactive check cancelled")
    except Exception as error:
        print("FAIL:", stage, "-", type(error).__name__, "(details suppressed for privacy)", flush=True)
    finally:
        if app is not None and db is not None:
            with app.app_context():
                db.session.remove()
                db.engine.dispose()
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
