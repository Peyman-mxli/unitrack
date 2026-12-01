"""Opt-in PostgreSQL regressions using only synthetic data in local Docker.

Run from the repository root: python tests/run_postgresql_regressions.py
The Docker test password must be in UNITRACK_TEST_DB_PASSWORD. Each invocation
creates a uniquely named disposable database, left intact for inspection.
The SQLite fixture and ordinary unittest discovery remain unchanged.
"""
import argparse
import importlib.util
import os
from pathlib import Path
import secrets
import sys
import unittest

import psycopg2
from psycopg2 import sql
from sqlalchemy import create_engine, text
from sqlalchemy.engine import URL

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))

TESTS = (
    "test_ut003_concurrent_permanent_scans_keep_one_open_visit",
    "test_ut003_concurrent_visitor_scans_keep_one_open_visit",
    "test_ut003_concurrent_permanent_checkout_closes_once",
    "test_ut003_concurrent_visitor_checkout_closes_once",
    "test_visitor_approval_rolls_back_pass_and_request_on_failure",
    "test_visitor_approval_concurrent_reviews_issue_one_pass",
    "test_ut005_concurrent_first_failures_create_one_state",
    "test_ut005_concurrent_failures_preserve_both_increments",
    "test_ut005_concurrent_fifth_failure_notifies_once",
    "test_ut005_concurrent_email_unlock_consumed_once",
    "test_ut005_correct_password_cannot_clear_concurrent_lock",
    "test_ut005_expired_lock_starts_fresh_counter",
    "test_ut005_ip_login_limit_concurrent_requests",
    "test_ut005_ip_window_and_action_isolation",
    "test_ut005_ip_reservation_failure_denies_request_and_rolls_back",
)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--all", action="store_true",
                        help="Run all compatible tests in a clean disposable checkout.")
    args = parser.parse_args()
    if args.all:
        for relative in ("unitrack.db", ".unitrack-secret", "private_uploads",
                         "backups", "app/static/img/MainPage.png"):
            if (ROOT / relative).exists():
                raise SystemExit("Full suite requires a clean disposable checkout; found " + relative)
    if "DATABASE_URL" in os.environ:
        raise SystemExit("Refusing to run with an existing DATABASE_URL.")
    if (os.environ.get("RENDER_SERVICE_ID")
            or os.environ.get("RENDER_EXTERNAL_HOSTNAME")
            or os.environ.get("RENDER", "").strip().lower() == "true"
            or os.environ.get("UNITRACK_ENV", "").strip().lower() == "production"):
        raise SystemExit("Refusing hosted/production execution.")
    password = os.environ.get("UNITRACK_TEST_DB_PASSWORD")
    if not password:
        raise SystemExit("Set UNITRACK_TEST_DB_PASSWORD in the current terminal.")

    name = "unitrack_pg_regression_" + secrets.token_hex(8)
    connection = psycopg2.connect(
        host="127.0.0.1", port=55432, dbname="unitrack_test",
        user="unitrack_test", password=password, connect_timeout=10,
    )
    try:
        connection.autocommit = True
        with connection.cursor() as cursor:
            cursor.execute("SELECT current_database(), current_user")
            if cursor.fetchone() != ("unitrack_test", "unitrack_test"):
                raise SystemExit("Unexpected local test database identity.")
            cursor.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
    finally:
        connection.close()

    url = URL.create(
        "postgresql+psycopg2", username="unitrack_test", password=password,
        host="127.0.0.1", port=55432, database=name,
        query={"connect_timeout": "10",
               "options": "-c statement_timeout=30000 -c lock_timeout=15000"},
    )
    probe = create_engine(url)
    try:
        with probe.connect() as conn:
            if tuple(conn.execute(text("SELECT current_database(), current_user")).one()) != (name, "unitrack_test"):
                raise SystemExit("Unexpected regression database identity.")
            if conn.execute(text("SELECT count(*) FROM information_schema.tables WHERE table_schema='public'")).scalar_one():
                raise SystemExit("Regression database is not empty.")
    finally:
        probe.dispose()

    # Process-local settings, never persisted or copied to the real database.
    os.environ["DATABASE_URL"] = url.render_as_string(hide_password=False)
    os.environ["SECRET_KEY"] = secrets.token_urlsafe(48)
    os.environ["FLASK_DEBUG"] = "False"
    os.environ["UNITRACK_REQUIRE_ADMIN_MFA"] = "false"
    os.environ.pop("UNITRACK_INITIAL_ADMIN_PASSWORD", None)
    for key in ("MAIL_USERNAME", "MAIL_PASSWORD", "MAIL_DEFAULT_SENDER", "CONTACT_NOTIFY_EMAIL"):
        os.environ.pop(key, None)

    spec = importlib.util.spec_from_file_location(
        "unitrack_original_tests", ROOT / "tests" / "test_unitrack.py")
    original = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(original)

    class PostgreSQLRegressions(original.UniTrackTests):
        @classmethod
        def setUpClass(cls):
            from app import create_app
            from app.database import db
            from app.models.user_model import User
            from werkzeug.security import generate_password_hash

            cls.app = create_app()
            cls.app.config["TESTING"] = True
            cls.db = db
            with cls.app.app_context():
                if db.engine.dialect.name != "postgresql":
                    raise RuntimeError("Refusing non-PostgreSQL test engine")
                if db.session.execute(text("SELECT current_database()")).scalar_one() != name:
                    raise RuntimeError("Unexpected active test database")
                for username, role in (
                    ("Admin", "administrativo"), ("StudentA", "estudiante"),
                    ("TeacherA", "docente"), ("StaffA", "personal"),
                ):
                    db.session.add(User(
                        username=username, email=username.lower() + "@example.test",
                        first_name=username, last_name="Test", phone="0000000000",
                        role=role, language="es",
                        password_hash=generate_password_hash("TestingPassword123!"),
                        is_active_user=True,
                    ))
                db.session.commit()

        @classmethod
        def tearDownClass(cls):
            with cls.app.app_context():
                cls.db.session.remove()
                cls.db.engine.dispose()

    # The full suite excludes only the two SQLite-specific database-health
    # tests. File-writing tests run in a separate clean checkout.
    excluded = {
        "test_database_health_creates_verified_backup_without_changing_rows",
        "test_database_health_detects_missing_corrupt_and_outdated_schema",
    }
    methods = (
        [method for method in unittest.defaultTestLoader.getTestCaseNames(original.UniTrackTests)
         if method not in excluded]
        if args.all else TESTS
    )
    suite = unittest.TestSuite(PostgreSQLRegressions(method) for method in methods)
    print("PostgreSQL regression database:", name, flush=True)
    print("Selected existing regression cases:", len(methods), flush=True)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    print("Synthetic database retained for inspection:", name, flush=True)
    return 0 if result.wasSuccessful() else 1


if __name__ == "__main__":
    raise SystemExit(main())
