"""Run existing synthetic photo-reference migration tests on local PostgreSQL.

Creates a fresh synthetic database, using a separate schema per case so no
database or schema deletion is required. Storage remains mocked.
"""
import os
from pathlib import Path
import secrets
import sys
import unittest
from unittest.mock import patch

import psycopg2
from psycopg2 import sql
from sqlalchemy import create_engine, text
from sqlalchemy.engine import URL

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "scripts"))

from rehearse_recovery_migration import HOST, PORT, USER, CONTROL, OPTIONS, check_docker
import test_photo_reference_migration as original


def main():
    if ("DATABASE_URL" in os.environ or os.environ.get("RENDER_SERVICE_ID")
            or os.environ.get("RENDER_EXTERNAL_HOSTNAME")
            or os.environ.get("RENDER", "").strip().lower() == "true"
            or os.environ.get("UNITRACK_ENV", "").strip().lower() == "production"):
        raise SystemExit("Refusing existing database URL or hosted environment.")
    password = os.environ.get("UNITRACK_TEST_DB_PASSWORD")
    if not password:
        raise SystemExit("Existing UNITRACK_TEST_DB_PASSWORD required.")
    check_docker()
    name = "unitrack_pg_photomigration_" + secrets.token_hex(8)
    conn = psycopg2.connect(host=HOST, port=PORT, dbname=CONTROL,
                           user=USER, password=password, connect_timeout=10)
    try:
        conn.autocommit = True
        with conn.cursor() as cur:
            cur.execute("SELECT current_database(), current_user")
            if cur.fetchone() != (CONTROL, USER):
                raise SystemExit("Unexpected local control database.")
            cur.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
    finally:
        conn.close()

    def url(options=OPTIONS):
        return URL.create("postgresql+psycopg2", username=USER, password=password,
                          host=HOST, port=PORT, database=name,
                          query={"connect_timeout": "10", "options": options})

    engine = create_engine(url())
    try:
        with engine.connect() as conn:
            if tuple(conn.execute(text("SELECT current_database(), current_user")).one()) != (name, USER):
                raise SystemExit("Unexpected synthetic database identity.")
            if conn.execute(text("SELECT count(*) FROM information_schema.tables "
                                 "WHERE table_schema='public'")).scalar_one():
                raise SystemExit("Synthetic database is not empty.")
        class PostgreSQLPhotoMigrationTests(original.PhotoReferenceMigrationTests):
            def setUp(self):
                schema = "case_" + secrets.token_hex(8)
                with engine.begin() as conn:
                    conn.execute(text("CREATE SCHEMA " + schema))
                case_engine = create_engine(url(OPTIONS + " -c search_path=" + schema))
                self.addCleanup(case_engine.dispose)
                with case_engine.connect() as conn:
                    if tuple(conn.execute(text("SELECT current_database(), current_schema()")).one()) != (name, schema):
                        raise RuntimeError("Unexpected test schema identity")
                # Reuse the exact original test fixtures and assertions, with
                # the engine factory replaced only during their setUp method.
                with patch.object(original, "create_engine", return_value=case_engine):
                    super().setUp()

        print("PostgreSQL photo migration database:", name, flush=True)
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(PostgreSQLPhotoMigrationTests)
        result = unittest.TextTestRunner(verbosity=2).run(suite)
        print("Synthetic database retained for inspection:", name, flush=True)
        return 0 if result.wasSuccessful() else 1
    finally:
        engine.dispose()


if __name__ == "__main__":
    raise SystemExit(main())
