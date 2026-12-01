"""Rehearse a SQLite-to-PostgreSQL transfer with synthetic data only.

Run from the repo root with UNITRACK_TEST_DB_PASSWORD configured.
Creates a new uniquely named database in the local Docker test server.
Never opens the real SQLite file, reads the local key, or connects to Supabase.
"""
from datetime import datetime, timedelta
import importlib
import os
from pathlib import Path
import pkgutil
import secrets
import sys
import tempfile

import psycopg2
from psycopg2 import sql
from sqlalchemy import create_engine, event, func, inspect, select, text
from sqlalchemy.engine import URL
from sqlalchemy.exc import IntegrityError

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def require(condition, message):
    if not condition:
        raise AssertionError(message)


def read_rows(connection, table):
    return [dict(row) for row in connection.execute(
        select(table).order_by(*table.primary_key.columns)
    ).mappings()]


def compare_schema(connection, metadata):
    inspector = inspect(connection)
    names = set(inspector.get_table_names())
    require(names == set(metadata.tables), "Table inventory mismatch")
    for table in metadata.sorted_tables:
        columns = {column["name"] for column in inspector.get_columns(table.name)}
        require(columns == set(table.columns.keys()), "Column inventory mismatch: " + table.name)


def copy_rows(source, destination, metadata, *, inject_failure=False):
    """One transaction owned by caller; preserve explicit values and IDs."""
    for index, table in enumerate(metadata.sorted_tables):
        rows = read_rows(source, table)
        if rows:
            destination.execute(table.insert(), rows)
        if inject_failure and index == len(metadata.sorted_tables) - 1:
            raise SyntheticFailure("Intentional failure after inserts")


class SyntheticFailure(Exception):
    pass


def verify_values(source, target, metadata):
    for table in metadata.sorted_tables:
        require(read_rows(source, table) == read_rows(target, table),
                "Value mismatch: " + table.name)


def align_sequences(connection, metadata):
    aligned = 0
    for table in metadata.sorted_tables:
        for column in table.primary_key.columns:
            sequence = connection.execute(text(
                "SELECT pg_get_serial_sequence(:table_name, :column_name)"
            ), {"table_name": table.name, "column_name": column.name}).scalar_one()
            if sequence is None:
                continue
            maximum = connection.execute(select(func.max(column))).scalar_one()
            if maximum is not None:
                connection.execute(text(
                    "SELECT setval(CAST(:sequence AS regclass), :maximum, true)"
                ), {"sequence": sequence, "maximum": maximum})
                aligned += 1
    return aligned


def fixture(connection, tables):
    now = datetime(2026, 12, 1, 12, 30, 45, 123456)
    users = tables["users"]
    def user(uid, name, role, active=True):
        return dict(id=uid, user_id_code=f"UT-UPBC-{uid:04d}",
                    first_name="Synthetic", last_name="Prueba ñ",
                    username=name, email=name.lower() + "@example.test",
                    phone="0000000000", language="es", role=role,
                    password_hash="synthetic-not-a-real-password-hash",
                    is_active_user=active, must_change_password=not active,
                    created_at=now, updated_at=now, last_login_at=None,
                    photo_path=None)
    connection.execute(users.insert(), [
        user(41, "SyntheticAdmin", "administrativo"),
        user(97, "SyntheticStudent", "estudiante", False),
    ])
    connection.execute(tables["permanent_credentials"].insert(), {
        "user_id": 97, "generation": 3, "code_hash": "a" * 64,
        "issued_at": now, "replaced_at": None,
    })
    connection.execute(tables["admin_mfa"].insert(), {
        "user_id": 41, "encrypted_secret": "synthetic-opaque-ciphertext",
        "enabled_at": now, "last_counter": 12345678901, "created_at": now,
    })
    connection.execute(tables["password_history"].insert(), {
        "id": 205, "user_id": 97, "password_hash": "synthetic-old-hash",
        "created_at": now,
    })
    connection.execute(tables["access_logs"].insert(), {
        "id": 320, "student_id": 97, "access_date": now.date(),
        "check_in_time": now, "check_out_time": None,
        "access_status": "checked_in", "access_method": "qr", "notes": None,
        "created_at": now, "updated_at": now,
    })
    connection.execute(tables["visitor_passes"].insert(), {
        "id": 404, "linked_user_id": None, "full_name": "Synthetic Visitor",
        "email": None, "purpose": "Migration rehearsal", "issued_by": 41,
        "nonce": "b" * 64, "starts_at": now,
        "expires_at": now + timedelta(hours=1), "revoked_at": None,
        "created_at": now,
    })
    connection.execute(tables["visitor_pass_photos"].insert(), {
        "pass_id": 404, "photo_path": "private_uploads/profile_photos/visitor_synthetic.jpg",
        "added_at": now,
    })
    connection.execute(tables["visitor_access_logs"].insert(), {
        "id": 505, "pass_id": 404, "checked_in_at": now,
        "checked_out_at": now + timedelta(minutes=20),
    })


def main():
    if "DATABASE_URL" in os.environ:
        raise SystemExit("Refusing existing DATABASE_URL.")
    if (os.environ.get("RENDER_SERVICE_ID") or os.environ.get("RENDER_EXTERNAL_HOSTNAME")
            or os.environ.get("RENDER", "").strip().lower() == "true"
            or os.environ.get("UNITRACK_ENV", "").strip().lower() == "production"):
        raise SystemExit("Refusing hosted/production environment.")
    password = os.environ.get("UNITRACK_TEST_DB_PASSWORD")
    if not password:
        raise SystemExit("Set UNITRACK_TEST_DB_PASSWORD in the current terminal.")
    name = "unitrack_pg_migration_" + secrets.token_hex(8)
    admin = psycopg2.connect(host="127.0.0.1", port=55432,
                             dbname="unitrack_test", user="unitrack_test",
                             password=password, connect_timeout=10)
    try:
        admin.autocommit = True
        with admin.cursor() as cursor:
            cursor.execute("SELECT current_database(), current_user")
            require(cursor.fetchone() == ("unitrack_test", "unitrack_test"),
                    "Unexpected Docker database identity")
            cursor.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
    finally:
        admin.close()

    # Import models only. Do not call create_app or load any real secret/data.
    from app.database import db
    import app.models as models
    for module in pkgutil.iter_modules(models.__path__):
        importlib.import_module("app.models." + module.name)
    metadata = db.metadata
    require(len(metadata.tables) == 30, "Expected 30 model tables")

    url = URL.create("postgresql+psycopg2", username="unitrack_test",
                     password=password, host="127.0.0.1", port=55432,
                     database=name, query={"connect_timeout": "10",
                         "options": "-c statement_timeout=30000 -c lock_timeout=15000"})
    target = create_engine(url)
    print("Synthetic migration target:", name, flush=True)
    try:
        with tempfile.TemporaryDirectory(prefix="unitrack-migration-") as folder:
            source = create_engine(URL.create("sqlite", database=str(Path(folder) / "synthetic.db")))

            @event.listens_for(source, "connect")
            def enable_foreign_keys(connection, _):
                connection.execute("PRAGMA foreign_keys=ON")

            try:
                with target.begin() as connection:
                    require(connection.execute(text("SELECT current_database()")).scalar_one() == name,
                            "Wrong destination database")
                    require(not inspect(connection).get_table_names(schema="public"),
                            "Target is not empty")
                    metadata.create_all(connection)
                    compare_schema(connection, metadata)
                with source.begin() as connection:
                    metadata.create_all(connection)
                    fixture(connection, metadata.tables)
                    compare_schema(connection, metadata)
                    require(not connection.exec_driver_sql("PRAGMA foreign_key_check").all(),
                            "Invalid source fixture")
                print("PASS: 30-table synthetic SQLite and PostgreSQL schemas")

                with source.connect() as connection:
                    try:
                        with target.begin() as destination:
                            copy_rows(connection, destination, metadata, inject_failure=True)
                    except SyntheticFailure:
                        pass
                    else:
                        raise AssertionError("Failure injection did not execute")
                    with target.connect() as destination:
                        require(all(not read_rows(destination, table)
                                    for table in metadata.sorted_tables), "Partial rows survived rollback")
                    print("PASS: entire transfer rolls back on injected failure")

                    with target.begin() as destination:
                        copy_rows(connection, destination, metadata)
                        verify_values(connection, destination, metadata)
                        aligned = align_sequences(destination, metadata)
                    with target.connect() as destination:
                        verify_values(connection, destination, metadata)
                    print("PASS: all 30 table counts and typed row values match after commit")
                    print("PASS: sequence alignment for populated generated IDs:", aligned)
                    require(aligned >= 4, "Expected populated PostgreSQL sequences")

                # Foreign-key enforcement must reject a missing user.
                try:
                    with target.begin() as destination:
                        destination.execute(metadata.tables["password_history"].insert(), {
                            "user_id": 999999, "password_hash": "synthetic-invalid-parent",
                        })
                except IntegrityError:
                    print("PASS: PostgreSQL rejects invalid foreign key")
                else:
                    raise AssertionError("Foreign key was not enforced")

                users = metadata.tables["users"]
                with target.begin() as destination:
                    inserted = destination.execute(users.insert().returning(users.c.id), {
                        "first_name": "Synthetic", "last_name": "New",
                        "username": "PostMigration", "email": "new@example.test",
                        "phone": "0000000000", "password_hash": "synthetic",
                        "role": "estudiante", "language": "es",
                    }).scalar_one()
                    require(inserted > 97, "Generated ID conflicts with imported IDs")
                print("PASS: new generated user ID advances beyond imported IDs")
            finally:
                source.dispose()
        print("Synthetic migration rehearsal: PASS")
        print("Synthetic target retained for inspection:", name)
    finally:
        target.dispose()


if __name__ == "__main__":
    main()
