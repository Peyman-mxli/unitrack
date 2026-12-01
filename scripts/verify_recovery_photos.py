"""Verify all restored photograph references and local serving authorization.

Use an isolated PostgreSQL clone with in-process Flask test clients. Test
sessions are constructed for existing accounts to exercise authorization;
this is not an additional password or physical MFA authentication test.
Never display photos, paths, user identifiers, keys, hashes or credentials.
"""
import argparse
from contextlib import closing
import logging
import os
from pathlib import Path
import re
import secrets
from unittest.mock import patch

import psycopg2
from psycopg2 import sql
from PIL import Image
from sqlalchemy import text
from sqlalchemy.engine import URL

from rehearse_recovery_migration import (
    HOST, PORT, USER, CONTROL, OPTIONS, check_docker, require, SafetyError,
)
from rehearse_postgres_migration import ROOT
from verify_recovery_backup import classify, digest, manifest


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
                "Expected isolated recovery rehearsal database")
        password = os.environ.get("UNITRACK_TEST_DB_PASSWORD")
        require(bool(password), "Existing UNITRACK_TEST_DB_PASSWORD required")
        check_docker()

        stage = "private recovery inventory"
        private = (Path(os.environ["LOCALAPPDATA"]) / "UniTrack" / "Recovery").resolve()
        recovery = args.recovery.resolve()
        require(recovery != private and recovery.is_relative_to(private), "Invalid recovery folder")
        key_file = recovery / ".unitrack-secret"
        require(key_file.resolve().parent == recovery and key_file.is_file()
                and (ROOT / ".unitrack-secret").is_file()
                and digest(key_file) == digest(ROOT / ".unitrack-secret"), "Preserved key mismatch")
        key = key_file.read_text(encoding="utf-8").strip()
        require(bool(key), "Empty preserved key")
        photo_root = (recovery / "private_uploads" / "profile_photos").resolve()
        require(photo_root.is_relative_to(recovery) and photo_root.is_dir(), "Missing private photo directory")
        baseline = manifest(photo_root)
        require(len(baseline) == 13, "Expected 13 recovered files")
        require(baseline == manifest(ROOT / "private_uploads" / "profile_photos"),
                "Recovery photo inventory/content differs from working installation")
        for relative in baseline:
            file = (photo_root / relative).resolve()
            require(file.is_relative_to(photo_root), "Photo file outside private directory")
            with Image.open(file) as image:
                image.verify()
            with Image.open(file) as image:
                image.load()
                require(image.width > 0 and image.height > 0, "Invalid photograph dimensions")
        print("PASS: 13 recovered photograph files match local originals and decode", flush=True)

        stage = "clone recovery database"
        clone = "unitrack_pg_photocheck_" + secrets.token_hex(8)
        with closing(psycopg2.connect(host=HOST, port=PORT, user=USER, dbname=CONTROL,
                                      password=password, options=OPTIONS, connect_timeout=10)) as conn:
            conn.autocommit = True
            with conn.cursor() as cur:
                cur.execute("SELECT current_database(), current_user")
                require(cur.fetchone() == (CONTROL, USER), "Wrong local control database")
                cur.execute(sql.SQL("CREATE DATABASE {} TEMPLATE {}").format(
                    sql.Identifier(clone), sql.Identifier(args.database)))
        print("Private photo test clone:", clone, flush=True)

        stage = "isolated application startup"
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
        import app.routes.credential_views as credential_views
        from app.database import db
        from app.models.user_model import User
        from app.models.visitor_access_model import VisitorPass, VisitorPassPhoto
        from app.utils.session_security import password_session_tag

        app = application.create_app()
        app.config.update(TESTING=True, DEBUG=False)
        with app.app_context():
            require(tuple(db.session.execute(text("SELECT current_database(), current_user")).one())
                    == (clone, USER), "Wrong application database")
            require(len(db.metadata.tables) == 30 and
                    sum(db.session.execute(db.select(db.func.count()).select_from(t)).scalar_one()
                        for t in db.metadata.sorted_tables) == args.expected_rows and args.expected_rows > 0, "Unexpected recovery inventory")
            users = db.session.execute(db.select(User)).scalars().all()
            require(len(users) == 6, "Unexpected user count")
            accounts = {u.id: (u.role, bool(u.is_active_user), bool(u.must_change_password),
                               password_session_tag(u)) for u in users}
            profiles = [(u.id, u.photo_path) for u in users if str(u.photo_path or "").strip()]
            visitors = [(p.pass_id, p.photo_path, db.session.get(VisitorPass, p.pass_id).linked_user_id)
                        for p in db.session.execute(db.select(VisitorPassPhoto)).scalars()]
            require(len(profiles) + len(visitors) == 8, "Expected eight migrated photo references")

        stage = "migrated photo references"
        referenced = set()
        def photo_file(raw, visitor=False):
            kind, relative = classify(raw, visitor)
            require(kind == "private", "Unexpected or legacy photo reference")
            path = (recovery / relative).resolve()
            require(path.is_relative_to(photo_root) and path.is_file(), "Missing private photo")
            referenced.add(path.relative_to(photo_root).as_posix())
            return path
        profile_files = [(uid, photo_file(raw)) for uid, raw in profiles]
        visitor_files = [(pid, photo_file(raw, True), linked) for pid, raw, linked in visitors]
        print("PASS: eight migrated references resolve; profile:", len(profile_files),
              "; visitor:", len(visitor_files), "; distinct files:", len(referenced), flush=True)
        print("Unreferenced recovery files retained:", len(set(baseline) - referenced), flush=True)

        stage = "route authorization"
        eligible = {uid for uid, (_, active, forced, _) in accounts.items() if active and not forced}
        admins = [uid for uid in eligible if accounts[uid][0] == "administrativo"]
        members = [uid for uid in eligible if accounts[uid][0] != "administrativo"]
        require(bool(admins) and bool(members), "Missing eligible admin/non-admin accounts")

        # These are internal test sessions, not real login or MFA assertions.
        def client(uid=None, mfa=True):
            c = app.test_client()
            if uid is not None:
                role, active, forced, tag = accounts[uid]
                with c.session_transaction() as session:
                    session["_user_id"] = str(uid)
                    session["_fresh"] = True
                    session["password_session_tag"] = tag
                    if role == "administrativo" and mfa:
                        session["admin_mfa_verified"] = tag
            return c

        # The original snapshot has no enabled admin MFA. Mark the selected
        # administrator enrolled on the clone only so route tests can exercise
        # the genuine MFA before-request enforcement without real enrollment.
        from app.models.admin_mfa_model import AdminMFA
        from app.services.admin_mfa_service import begin_setup
        from datetime import datetime
        with app.app_context():
            for uid in admins:
                record = begin_setup(uid)
                if record.enabled_at is None:
                    record.enabled_at = datetime.utcnow()
            db.session.commit()

        def image_response(c, route, expected):
            with c.get(route, follow_redirects=False) as response:
                require(response.status_code == 200 and response.data == expected.read_bytes(),
                        "Authorized photograph response or bytes differ")
                require(response.mimetype.startswith("image/"), "Invalid photograph response type")
                require(response.cache_control.private and response.cache_control.no_store
                        and response.cache_control.max_age == 0, "Incorrect private cache policy")

        def denied(c, route, statuses):
            with c.get(route, follow_redirects=False) as response:
                require(response.status_code in statuses, "Unauthorized photograph request accepted")

        # Both routes resolve private files relative to the application source.
        # Redirect their filesystem root in this process only to the recovery copy.
        visitor_module_path = recovery / "app" / "routes" / "credential_views.py"
        with patch.object(application, "BASE_DIR", str(recovery)), patch.object(
                credential_views, "__file__", str(visitor_module_path)):
            anon = client()
            denied(anon, "/account/profile-photo", (302, 401, 403))
            denied(client(admins[0], mfa=False), "/account/profile-photo", (302, 403))
            profile_served = profile_blocked = linked_served = linked_blocked = 0
            for uid, file in profile_files:
                if uid in eligible:
                    image_response(client(uid), "/account/profile-photo", file)
                    profile_served += 1
                else:
                    denied(client(uid), "/account/profile-photo", (302, 401, 403))
                    profile_blocked += 1
            for pass_id, file, linked in visitor_files:
                route = "/credentials/visitor-photo/" + str(pass_id)
                denied(anon, route, (302, 401, 403))
                denied(client(admins[0], mfa=False), route, (302, 403))
                image_response(client(admins[0]), route, file)
                if linked is not None and linked in eligible and linked not in admins:
                    image_response(client(linked), route, file)
                    linked_served += 1
                elif linked is not None and linked not in eligible:
                    denied(client(linked), route, (302, 401, 403))
                    linked_blocked += 1
                unrelated = [uid for uid in members if uid != linked]
                require(bool(unrelated), "No unrelated non-admin account for authorization test")
                for uid in unrelated:
                    denied(client(uid), route, (403,))
            print("PASS: profile photo route; served:", profile_served,
                  "; ineligible blocked:", profile_blocked, flush=True)
            print("PASS: visitor photos served to verified admin:", len(visitor_files),
                  "; eligible linked non-admin:", linked_served,
                  "; ineligible linked blocked:", linked_blocked, flush=True)
            print("PASS: anonymous, pre-MFA administrator and unrelated non-admin requests denied",
                  flush=True)
            require(manifest(photo_root) == baseline, "Recovery photograph bytes changed")
        print("PASS: all recovery photograph files unchanged", flush=True)
        print("Local recovery photograph verification: PASS")
        print("Authorization used constructed test sessions; physical authenticator enrollment remains separate.")
        return 0
    except SafetyError as error:
        print("FAIL:", stage, "-", error, flush=True)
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
