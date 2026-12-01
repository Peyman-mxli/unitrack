"""Read-only credential continuity gate for the private local recovery database.

Uses the preserved key in memory and a minimal Flask application context.
Never starts the UniTrack factory, sends email, consumes MFA counters, creates
credentials, displays credentials, or connects to hosted databases.
"""
import argparse
import getpass
import hmac
import importlib
import os
from pathlib import Path
import pkgutil
import re
import sys
import time
import warnings

from flask import Flask
from sqlalchemy import text
from sqlalchemy.engine import URL

from rehearse_recovery_migration import HOST, PORT, USER, OPTIONS, check_docker, require, SafetyError
from rehearse_postgres_migration import ROOT
from verify_recovery_backup import digest


def hidden(prompt):
    require(sys.stdin.isatty(), "Interactive terminal required")
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        return getpass.getpass(prompt)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--database", required=True)
    parser.add_argument("--recovery", type=Path, required=True)
    parser.add_argument("--expected-rows", type=int, default=144,
                        help="Verified record count of the selected recovery snapshot")
    args = parser.parse_args()
    stage = "environment"
    try:
        require("DATABASE_URL" not in os.environ, "Refusing existing DATABASE_URL")
        require(not (os.environ.get("RENDER_SERVICE_ID") or os.environ.get("RENDER_EXTERNAL_HOSTNAME")
                     or os.environ.get("RENDER", "").strip().lower() == "true"
                     or os.environ.get("UNITRACK_ENV", "").strip().lower() == "production"),
                "Refusing hosted/production environment")
        require(re.fullmatch(r"unitrack_pg_recovery_[0-9a-f]{16}", args.database),
                "Expected an isolated recovery rehearsal database name")
        password = os.environ.get("UNITRACK_TEST_DB_PASSWORD")
        require(bool(password), "Existing UNITRACK_TEST_DB_PASSWORD required")
        check_docker()

        stage = "preserved key"
        private = (Path(os.environ["LOCALAPPDATA"]) / "UniTrack" / "Recovery").resolve()
        recovery = args.recovery.resolve()
        require(recovery != private and recovery.is_relative_to(private),
                "Recovery folder outside private recovery area")
        key_file = recovery / ".unitrack-secret"
        require(key_file.resolve().parent == recovery and key_file.is_file(),
                "Recovery key missing")
        original = ROOT / ".unitrack-secret"
        require(original.is_file() and digest(original) == digest(key_file),
                "Original and recovery keys differ")
        key = key_file.read_text(encoding="utf-8").strip()
        require(bool(key), "Recovery key empty")
        print("PASS: preserved local key matches recovery copy", flush=True)

        stage = "read-only application context"
        from app.database import db
        import app.models as models
        for module in pkgutil.iter_modules(models.__path__):
            importlib.import_module("app.models." + module.name)
        from app.models.user_model import User
        from app.models.admin_mfa_model import AdminMFA
        from app.models.permanent_credential_model import PermanentCredential
        from app.services.admin_mfa_service import decrypt_secret, current_totp, verify_totp
        from app.services.permanent_credential_service import (
            ROLES, _code, _hash_code, _serializer, resolve_permanent_credential,
        )
        from app.utils.security import verify_password

        app = Flask(__name__)
        app.config.update(SECRET_KEY=key, SQLALCHEMY_TRACK_MODIFICATIONS=False,
                          SQLALCHEMY_DATABASE_URI=URL.create(
                              "postgresql+psycopg2", username=USER, password=password,
                              host=HOST, port=PORT, database=args.database,
                              query={"connect_timeout": "10", "options": OPTIONS +
                                     " -c default_transaction_read_only=on"}),
                          SQLALCHEMY_ENGINE_OPTIONS={"hide_parameters": True})
        db.init_app(app)
        with app.app_context():
            try:
                session = db.session
                identity = session.execute(text(
                    "SELECT current_database(), current_user, current_setting('transaction_read_only')"
                )).one()
                require(tuple(identity) == (args.database, USER, "on"),
                        "Unexpected database identity or writable transaction")
                require(len(db.metadata.tables) == 30, "Unexpected model count")
                require(sum(session.execute(db.select(db.func.count()).select_from(t)).scalar_one()
                            for t in db.metadata.sorted_tables) == args.expected_rows and args.expected_rows > 0,
                        "Recovery target row inventory changed")
                users = session.execute(db.select(User)).scalars().all()
                admins = [u for u in users if u.role == "administrativo"]
                require(len(users) == 6 and len(admins) == 2, "Unexpected account inventory")
                print("PASS: isolated read-only target,", args.expected_rows, "records, six users, two administrators",
                      flush=True)

                stage = "MFA secret continuity"
                mfa = session.execute(db.select(AdminMFA)).scalars().all()
                enabled = {}
                for record in mfa:
                    user = session.get(User, record.user_id)
                    require(user is not None and user.role == "administrativo",
                            "MFA record is not linked to an administrator")
                    secret = decrypt_secret(record.encrypted_secret)
                    counter = int(time.time()) // 30
                    require(len(current_totp(secret, counter)) == 6, "Invalid restored MFA secret")
                    if record.enabled_at is not None:
                        enabled[record.user_id] = (record, secret)
                print("PASS: restored MFA secrets decrypt and generate valid-format TOTP; records:",
                      len(mfa), "; enabled:", len(enabled), flush=True)

                stage = "permanent QR continuity"
                records = session.execute(db.select(PermanentCredential)).scalars().all()
                active = inactive = 0
                for record in records:
                    user = session.get(User, record.user_id)
                    require(user is not None and user.role in ROLES, "Invalid permanent credential owner")
                    code = _code(user, record.generation)
                    require(hmac.compare_digest(record.code_hash, _hash_code(code)),
                            "Permanent QR code digest does not match preserved key")
                    token = "P." + _serializer().dumps({"uid": user.id, "gen": record.generation})
                    for value in (token, code):
                        if user.is_active_user:
                            resolved, credential = resolve_permanent_credential(value)
                            require(resolved.id == user.id and credential.generation == record.generation,
                                    "Permanent credential resolved incorrectly")
                        else:
                            try:
                                resolve_permanent_credential(value)
                            except ValueError:
                                pass
                            else:
                                raise SafetyError("Inactive permanent credential was accepted")
                    if user.is_active_user:
                        active += 1
                    else:
                        inactive += 1
                require(bool(records), "No existing permanent credentials to verify")
                print("PASS: permanent QR/code continuity; active:", active,
                      "; inactive rejected:", inactive, flush=True)

                stage = "interactive administrator password"
                print("Enter existing administrator credentials locally. Nothing is echoed or uploaded.")
                login = hidden("Administrator username or email: ").strip().casefold()
                matches = [u for u in admins if login in (u.username.casefold(), u.email.casefold())]
                require(len(matches) == 1 and bool(matches[0].is_active_user),
                        "Active administrator not identified")
                administrator = matches[0]
                supplied = hidden("Existing administrator password: ")
                valid = verify_password(administrator.password_hash, supplied)
                del supplied
                require(valid, "Administrator password verification failed")
                print("PASS: existing administrator password matches restored hash", flush=True)

                stage = "interactive authenticator continuity"
                if administrator.id in enabled:
                    record, secret = enabled[administrator.id]
                    code = hidden("Current six-digit authenticator code (not a recovery code): ").strip()
                    counter = verify_totp(secret, code, record.last_counter)
                    del code
                    require(counter is not None,
                            "Authenticator code not accepted; use a fresh code in a new time window")
                    print("PASS: existing authenticator accepted without consuming counter", flush=True)
                else:
                    print("PENDING: selected administrator has no enabled MFA; no authenticator proof",
                          flush=True)
                    return 2
            finally:
                db.session.rollback()
                db.session.remove()
                db.engine.dispose()
        print("Read-only recovery credential continuity: PASS")
        print("Full login route, MFA session enforcement and photo serving remain separate checks.")
        return 0
    except SafetyError as error:
        print("FAIL:", stage, "-", error, flush=True)
    except (KeyboardInterrupt, EOFError):
        print("STOP: interactive check cancelled")
    except Exception as error:
        print("FAIL:", stage, "-", type(error).__name__, "(details suppressed for privacy)", flush=True)
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
