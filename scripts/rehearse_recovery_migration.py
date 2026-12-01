"""Rehearse transfer of a verified private SQLite recovery snapshot locally.

Never opens the live SQLite database, reads the secret key, starts Flask,
connects to Supabase, deletes a database, or prints private record values.
The newly created PostgreSQL database contains sensitive data: retain locally.
"""
import argparse
from contextlib import closing
import importlib
import json
import os
from pathlib import Path
import pkgutil
import secrets
import sqlite3
import subprocess
import sys

import psycopg2
from psycopg2 import sql
from sqlalchemy import create_engine, func, inspect, select, text
from sqlalchemy.engine import URL

from rehearse_postgres_migration import ROOT, compare_schema, copy_rows, verify_values
from verify_recovery_backup import digest

HOST, PORT, USER, CONTROL = "127.0.0.1", 55432, "unitrack_test", "unitrack_test"
OPTIONS = ("-c statement_timeout=30000 -c lock_timeout=15000 "
           "-c log_statement=none -c log_min_error_statement=panic "
           "-c log_min_messages=panic -c log_parameter_max_length_on_error=0 "
           "-c log_error_verbosity=terse")


class SafetyError(Exception):
    """Only fixed, non-sensitive diagnostic messages are permitted."""


def require(condition, message):
    if not condition:
        raise SafetyError(message)


def check_docker():
    result = subprocess.run(
        ["docker", "inspect", "--format",
         "{{.State.Running}} {{json .NetworkSettings.Ports}}",
         "unitrack-postgres-test"],
        capture_output=True, text=True, timeout=20, check=True,
    )
    running, ports = result.stdout.strip().split(" ", 1)
    bindings = json.loads(ports).get("5432/tcp") or []
    require(running == "true" and bool(bindings), "Docker test container is not running or published")
    require(all(b.get("HostIp") in ("127.0.0.1", "::1") for b in bindings),
            "Docker PostgreSQL port is not restricted to loopback; stop before copying private data")
    require(any(b.get("HostIp") == HOST and b.get("HostPort") == str(PORT) for b in bindings),
            "Expected IPv4 loopback test port is missing")


def source_connection(snapshot):
    connection = sqlite3.connect(snapshot.as_uri() + "?mode=ro&immutable=1", uri=True)
    connection.execute("PRAGMA query_only=ON")
    return connection


def signatures(connection, table):
    inspector = inspect(connection)
    primary = tuple(inspector.get_pk_constraint(table.name).get("constrained_columns") or ())
    foreign = {
        (tuple(f["constrained_columns"]), f["referred_table"], tuple(f["referred_columns"]))
        for f in inspector.get_foreign_keys(table.name)
    }
    return primary, foreign


def expected_signatures(table):
    primary = tuple(c.name for c in table.primary_key.columns)
    foreign = {
        (tuple(e.parent.name for e in f.elements),
         f.elements[0].column.table.name, tuple(e.column.name for e in f.elements))
        for f in table.foreign_key_constraints
    }
    return primary, foreign


def check_keys(connection, metadata):
    for table in metadata.sorted_tables:
        require(signatures(connection, table) == expected_signatures(table),
                "Primary/foreign key definition differs for " + table.name)


def count_rows(connection, metadata):
    return {table.name: connection.execute(select(func.count()).select_from(table)).scalar_one()
            for table in metadata.sorted_tables}


def sequence_check(source, destination, metadata):
    historical = {}
    if source.exec_driver_sql(
        "SELECT 1 FROM sqlite_master WHERE type='table' AND name='sqlite_sequence'"
    ).first():
        historical = dict(source.exec_driver_sql("SELECT name, seq FROM sqlite_sequence").all())
    checked = 0
    for table in metadata.sorted_tables:
        for column in table.primary_key.columns:
            sequence = destination.execute(text(
                "SELECT pg_get_serial_sequence(:table_name, :column_name)"
            ), {"table_name": table.name, "column_name": column.name}).scalar_one()
            if sequence is None:
                continue
            maximum = destination.execute(select(func.max(column))).scalar_one()
            floor = max(maximum or 0, historical.get(table.name, 0) or 0)
            if floor > 0:
                destination.execute(text(
                    "SELECT setval(CAST(:sequence AS regclass), :floor, true)"
                ), {"sequence": sequence, "floor": floor})
            candidate = destination.execute(text(
                "SELECT nextval(CAST(:sequence AS regclass))"
            ), {"sequence": sequence}).scalar_one()
            require(candidate > floor, "Generated sequence is behind imported IDs: " + table.name)
            checked += 1
    require(checked > 0, "No generated sequences verified")
    return checked


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--recovery", type=Path, required=True)
    parser.add_argument("--snapshot", required=True)
    parser.add_argument("--expected-rows", type=int, default=144,
                        help="Verified record count of the selected private snapshot")
    args = parser.parse_args()
    stage = "environment"
    source = target = None
    snapshot = initial_digest = None
    status = 1
    try:
        require("DATABASE_URL" not in os.environ, "Refusing existing DATABASE_URL")
        require(not (os.environ.get("RENDER_SERVICE_ID") or os.environ.get("RENDER_EXTERNAL_HOSTNAME")
                     or os.environ.get("RENDER", "").strip().lower() == "true"
                     or os.environ.get("UNITRACK_ENV", "").strip().lower() == "production"),
                "Refusing hosted/production environment")
        password = os.environ.get("UNITRACK_TEST_DB_PASSWORD")
        require(bool(password), "Existing UNITRACK_TEST_DB_PASSWORD is required")
        check_docker()
        print("PASS: local Docker loopback-only port verified", flush=True)

        stage = "private recovery preflight"
        require(Path(args.snapshot).name == args.snapshot and args.snapshot.endswith(".db"),
                "Snapshot must be a database filename")
        private_root = (Path(os.environ["LOCALAPPDATA"]) / "UniTrack" / "Recovery").resolve()
        recovery = args.recovery.resolve()
        require(recovery != private_root and recovery.is_relative_to(private_root),
                "Recovery directory is outside the private recovery area")
        snapshot = (recovery / args.snapshot).resolve()
        original = (ROOT / "backups" / args.snapshot).resolve()
        require(snapshot.parent == recovery and snapshot.is_file() and original.is_file(),
                "Verified snapshot or original backup is missing")
        require(not any(Path(str(snapshot) + suffix).exists()
                        for suffix in ("-wal", "-shm", "-journal")),
                "Unexpected SQLite sidecar; do not use immutable snapshot mode")
        initial_digest = digest(snapshot)
        require(initial_digest == digest(original), "Recovery snapshot differs from original backup")
        with closing(source_connection(snapshot)) as connection:
            require(connection.execute("PRAGMA integrity_check").fetchall() == [("ok",)],
                    "SQLite integrity check failed")
            require(not connection.execute("PRAGMA foreign_key_check").fetchall(),
                    "SQLite foreign-key violations found")
        print("PASS: verified recovery snapshot integrity and zero foreign-key violations", flush=True)

        stage = "source schema and inventory"
        from app.database import db
        import app.models as models
        for module in pkgutil.iter_modules(models.__path__):
            importlib.import_module("app.models." + module.name)
        metadata = db.metadata
        require(len(metadata.tables) == 30, "Expected exactly 30 model tables")
        source = create_engine("sqlite://", creator=lambda: source_connection(snapshot),
                               hide_parameters=True)
        with source.connect() as connection:
            compare_schema(connection, metadata)
            check_keys(connection, metadata)
            counts = count_rows(connection, metadata)
            require(args.expected_rows > 0 and sum(counts.values()) == args.expected_rows,
                    "Recovery record count differs from verified snapshot")
        print("PASS: source inventory: 30 tables,", args.expected_rows,
              "records and matching key definitions", flush=True)

        stage = "create isolated local target"
        name = "unitrack_pg_recovery_" + secrets.token_hex(8)
        with closing(psycopg2.connect(host=HOST, port=PORT, dbname=CONTROL, user=USER,
                                      password=password, connect_timeout=10, options=OPTIONS)) as admin:
            admin.autocommit = True
            with admin.cursor() as cursor:
                cursor.execute("SELECT current_database(), current_user, current_setting('server_version_num')")
                database, user, version = cursor.fetchone()
                require((database, user) == (CONTROL, USER) and int(version) == 170012,
                        "Unexpected test database identity or PostgreSQL version")
                cursor.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
        print("Private local target:", name, flush=True)
        target = create_engine(URL.create(
            "postgresql+psycopg2", username=USER, password=password, host=HOST, port=PORT,
            database=name, query={"connect_timeout": "10", "options": OPTIONS}),
            hide_parameters=True)

        stage = "target schema"
        with target.begin() as connection:
            require(connection.execute(text("SELECT current_database()")).scalar_one() == name,
                    "Unexpected target database")
            require(not inspect(connection).get_table_names(schema="public"), "Target is not empty")
            metadata.create_all(connection)
            compare_schema(connection, metadata)
            check_keys(connection, metadata)
            require(connection.execute(text(
                "SELECT count(*) FROM pg_constraint c JOIN pg_namespace n ON n.oid=c.connamespace "
                "WHERE n.nspname='public' AND NOT c.convalidated"
            )).scalar_one() == 0, "Unvalidated target constraints")
        print("PASS: PostgreSQL schema, primary/foreign key definitions and validated constraints", flush=True)

        stage = "transactional private transfer"
        with source.connect() as connection:
            with target.begin() as destination:
                require(count_rows(destination, metadata) == dict.fromkeys(counts, 0),
                        "Target contains existing rows")
                copy_rows(connection, destination, metadata)
                require(count_rows(destination, metadata) == counts, "Count mismatch before commit")
                verify_values(connection, destination, metadata)
                checked = sequence_check(connection, destination, metadata)
            stage = "post-commit verification"
            with target.connect() as destination:
                require(count_rows(destination, metadata) == counts, "Count mismatch after commit")
                verify_values(connection, destination, metadata)
                check_keys(destination, metadata)
        print("PASS: all 30 table counts and", args.expected_rows, "typed rows match after commit", flush=True)
        print("PASS: generated sequences checked above imported IDs and SQLite high-water marks:", checked,
              flush=True)
        status = 0
    except SafetyError as error:
        print("FAIL:", stage, "-", error, flush=True)
    except Exception as error:
        # Database errors may embed passwords, SQL parameters or private rows.
        # Never print exception messages, tracebacks, query parameters or values.
        print("FAIL:", stage, "-", type(error).__name__, "(details suppressed for privacy)", flush=True)
    finally:
        if target is not None:
            target.dispose()
        if source is not None:
            source.dispose()
        if snapshot is not None and initial_digest is not None:
            try:
                unchanged = digest(snapshot) == initial_digest
            except OSError:
                unchanged = False
            print(("PASS" if unchanged else "FAIL") + ": recovery snapshot bytes unchanged", flush=True)
            if not unchanged:
                status = 1
    print("Actual recovery database migration:", "PASS" if status == 0 else "REVIEW REQUIRED")
    print("Administrator login, MFA, QR and photograph continuity are separate pending checks.")
    return status


if __name__ == "__main__":
    raise SystemExit(main())
