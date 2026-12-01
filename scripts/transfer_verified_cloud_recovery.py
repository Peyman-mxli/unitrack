"""Authorized one-time UniTrack recovery transfer to the dedicated cloud project.

Run only from the stopped local installation after all recovery rehearsals.
Preflight is read-only. Explicit confirmation precedes any cloud write.
Photographs are uploaded before committing database references; if an upload
or database commit is uncertain, retain objects and reconcile rather than
retrying, overwriting or deleting anything. No Render changes are made.
"""
import argparse
from contextlib import closing
import importlib
from io import StringIO
import os
from pathlib import Path
import pkgutil
import sys

import psycopg2
from psycopg2 import sql
from sqlalchemy import create_engine, text, select
from sqlalchemy.engine import URL
from sqlalchemy.pool import NullPool

from rehearse_recovery_migration import (
    HOST as LOCAL_HOST, PORT as LOCAL_PORT, USER as LOCAL_USER,
    OPTIONS, check_docker, source_connection, check_keys, count_rows,
)
from rehearse_postgres_migration import ROOT, compare_schema, verify_values, read_rows
from verify_cloud_schema_and_runtime import catalog
from verify_recovery_backup import digest, manifest
from rehearse_supabase_storage import hidden

PROJECT = "kpgbvrxapevayqcvgctj"
CLOUD_HOST = "aws-0-us-east-2.pooler.supabase.com"
SCHEMA = "unitrack"
RUNTIME = "unitrack_runtime"
EXPECTED_TABLES = 30
EXPECTED_ROWS = 146


class TransferError(RuntimeError):
    pass


def require(ok, message):
    if not ok:
        raise TransferError(message)


def identifier(connection, name):
    return connection.dialect.identifier_preparer.quote_identifier(name)


def qualified(connection, table_name):
    return identifier(connection, SCHEMA) + "." + identifier(connection, table_name)


def read_cloud_rows(conn, metadata, expected, *, owner=False):
    """Check all typed values, including only the intentional photo path changes."""
    if owner:
        conn.execute(text("SET LOCAL ROLE unitrack_owner"))
        conn.execute(text("SET LOCAL search_path TO unitrack, pg_temp"))
    for table in metadata.sorted_tables:
        require(read_rows(conn, table) == expected[table.name],
                "Transferred typed values differ in table " + table.name)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--recovery", type=Path, required=True)
    parser.add_argument("--snapshot", required=True)
    parser.add_argument("--local-database", required=True)
    args = parser.parse_args()
    stage = "local recovery preflight"
    source_engine = local_engine = cloud_engine = runtime_engine = None
    writes_started = False
    committed = False
    try:
        require("DATABASE_URL" not in os.environ, "Refusing inherited DATABASE_URL")
        require(not (os.environ.get("RENDER_SERVICE_ID") or os.environ.get("RENDER_EXTERNAL_HOSTNAME")
                     or os.environ.get("RENDER", "").strip().lower() == "true"
                     or os.environ.get("UNITRACK_ENV", "").strip().lower() == "production"),
                "Refusing hosted execution")
        require(args.local_database == "unitrack_pg_recovery_40ced4fd6489c47c",
                "Expected the verified fresh recovery database, not an application clone")
        require(args.snapshot == "unitrack-20261201-055009-3d27589d.db",
                "Unexpected recovery snapshot")
        private = (Path(os.environ["LOCALAPPDATA"]) / "UniTrack" / "Recovery").resolve()
        recovery = args.recovery.resolve()
        require(recovery == private / "20261201-055009-3d27589d", "Unexpected recovery directory")
        snapshot = recovery / args.snapshot
        original = ROOT / "backups" / args.snapshot
        key = recovery / ".unitrack-secret"
        photo_root = recovery / "private_uploads" / "profile_photos"
        require(all(p.is_file() and not p.is_symlink() for p in (snapshot, original, key)),
                "Missing private recovery files")
        require(not any(Path(str(snapshot) + s).exists() for s in ("-wal", "-shm", "-journal")),
                "Unexpected SQLite sidecars")
        baseline = digest(snapshot)
        require(baseline == digest(original), "Snapshot mismatch")
        key_digest = digest(key)
        require(key_digest == digest(ROOT / ".unitrack-secret"), "Original key mismatch")
        require(len(key.read_text(encoding="utf-8").strip()) >= 32, "Invalid application key")
        require(photo_root.is_dir() and not any(p.is_symlink() for p in photo_root.rglob("*")),
                "Unsafe photograph directory")
        photos = manifest(photo_root)
        require(len(photos) == 13 and photos == manifest(ROOT / "private_uploads" / "profile_photos"),
                "Photograph inventory changed")
        local_password = os.environ.get("UNITRACK_TEST_DB_PASSWORD")
        require(bool(local_password), "Existing local Docker test password required")
        check_docker()

        from app.database import db
        import app.models as models
        for module in pkgutil.iter_modules(models.__path__):
            importlib.import_module("app.models." + module.name)
        from app.services.photo_reference_migration import PhotoMapping, validate_plan, TARGETS
        from app.services.supabase_photo_storage import SupabasePhotoStorage
        from app.services.managed_database import verify_managed_database
        metadata = db.metadata
        require(len(metadata.tables) == EXPECTED_TABLES, "Unexpected ORM inventory")
        source_engine = create_engine("sqlite://", creator=lambda: source_connection(snapshot),
                                      hide_parameters=True)
        local_args = dict(host=LOCAL_HOST, port=LOCAL_PORT, user=LOCAL_USER,
                          dbname=args.local_database, password=local_password,
                          options=OPTIONS, connect_timeout=10)
        with closing(psycopg2.connect(**local_args)) as raw:
            with raw.cursor() as cur:
                cur.execute("SELECT current_database(), current_user")
                require(cur.fetchone() == (args.local_database, LOCAL_USER), "Wrong local target")
            raw.rollback()
            reference_catalog = catalog(raw, "public")
        require(len(reference_catalog["tables"]) == EXPECTED_TABLES and
                len(reference_catalog["sequences"]) == 22, "Unexpected reference schema")
        local_engine = create_engine(
            URL.create("postgresql+psycopg2", username=LOCAL_USER, password=local_password,
                       host=LOCAL_HOST, port=LOCAL_PORT, database=args.local_database,
                       query={"options": OPTIONS, "connect_timeout": "10"}),
            hide_parameters=True, isolation_level="REPEATABLE READ")
        del local_password, local_args

        with source_engine.connect() as source, local_engine.connect() as local:
            local.execute(text("SET TRANSACTION READ ONLY"))
            local.execute(text("SET LOCAL DateStyle = 'ISO, YMD'"))
            require(source.exec_driver_sql("PRAGMA integrity_check").all() == [("ok",)],
                    "SQLite integrity failure")
            require(not source.exec_driver_sql("PRAGMA foreign_key_check").all(), "SQLite foreign key violation")
            compare_schema(source, metadata)
            check_keys(source, metadata)
            counts = count_rows(source, metadata)
            require(sum(counts.values()) == EXPECTED_ROWS and counts["users"] == 6,
                    "Fresh snapshot record inventory differs")
            require(count_rows(local, metadata) == counts, "Local PostgreSQL counts differ")
            verify_values(source, local, metadata)
            expected = {t.name: read_rows(source, t) for t in metadata.sorted_tables}
            historical = {}
            if source.exec_driver_sql("SELECT 1 FROM sqlite_master WHERE type='table' AND name='sqlite_sequence'").first():
                historical = dict(source.exec_driver_sql("SELECT name,seq FROM sqlite_sequence").all())
            plan = []
            for kind, (table, pk) in TARGETS.items():
                for row in expected[table]:
                    ref = row["photo_path"]
                    if ref is None or not str(ref).strip():
                        continue
                    prefix = "private_uploads/profile_photos/"
                    require(isinstance(ref, str) and ref.startswith(prefix), "Unsupported photo reference")
                    file = photo_root / ref[len(prefix):]
                    require(file.resolve().parent == photo_root.resolve() and file.is_file()
                            and not file.is_symlink(), "Unsafe photograph reference")
                    data = file.read_bytes()
                    item = PhotoMapping(kind, row[pk], ref, data)
                    plan.append(item)
            plan = validate_plan(plan)
            require(len(plan) == 8 and sum(len(p.jpeg) for p in plan) == 71463,
                    "Fresh photograph inventory differs")
            require(sum(p.kind == "profile" for p in plan) == 6, "Profile inventory differs")
            for item in plan:
                table, pk = TARGETS[item.kind]
                matches = [row for row in expected[table] if row[pk] == item.row_id]
                require(len(matches) == 1 and matches[0]["photo_path"] == item.original,
                        "Photograph mapping mismatch")
                matches[0]["photo_path"] = item.replacement
            require(digest(snapshot) == baseline and manifest(photo_root) == photos,
                    "Recovery bytes changed")
            print("PASS: local SQLite and PostgreSQL typed values match; 146 rows, 30 tables", flush=True)
            print("PASS: eight verified photograph mappings; all 13 originals preserved", flush=True)

            stage = "cloud TLS and security preflight"
            certificate = Path(input("Supabase SSL CA certificate file path: ").strip().strip('"')).expanduser().resolve()
            require(certificate.is_file(), "Certificate file missing")
            admin_password = hidden("Existing UniTrack PostgreSQL administrator password: ")
            runtime_password = hidden("Existing unitrack_runtime password: ")
            require(bool(admin_password) and bool(runtime_password), "Database credentials required")
            args_cloud = dict(host=CLOUD_HOST, port=5432, dbname="postgres", sslmode="verify-full",
                              sslrootcert=str(certificate), connect_timeout=15,
                              application_name="unitrack_recovery_transfer")
            with closing(psycopg2.connect(user="postgres." + PROJECT, password=admin_password, **args_cloud)) as admin:
                with admin.cursor() as cur:
                    cur.execute("SELECT current_database(),current_user,current_setting('server_version_num')")
                    require(cur.fetchone() == ("postgres", "postgres", "170012") and admin.info.ssl_in_use,
                            "Wrong cloud database identity")
                    cur.execute("""SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
                        WHERE n.nspname='unitrack' AND c.relkind='r' AND c.relrowsecurity
                        AND NOT c.relforcerowsecurity AND pg_get_userbyid(c.relowner)='unitrack_owner'""")
                    require(cur.fetchone()[0] == EXPECTED_TABLES, "Unexpected RLS or owner configuration")
                    cur.execute("""SELECT count(*) FROM pg_policies WHERE schemaname='unitrack'
                        AND policyname='runtime_backend' AND roles=ARRAY['unitrack_runtime']::name[]
                        AND cmd='ALL' AND qual='true' AND with_check='true'""")
                    require(cur.fetchone()[0] == EXPECTED_TABLES, "Unexpected backend RLS policies")
                    cur.execute("""SELECT count(*) FROM pg_roles WHERE rolname IN
                        ('anon','authenticated','authenticator','service_role')
                        AND (has_schema_privilege(oid,'unitrack','USAGE')
                             OR has_schema_privilege(oid,'unitrack','CREATE'))""")
                    require(cur.fetchone()[0] == 0, "Unexpected API role schema access")
                    cur.execute("""SELECT public,file_size_limit,allowed_mime_types
                        FROM storage.buckets WHERE id='unitrack-photos'""")
                    require(cur.fetchone() == (False, 5242880, ["image/jpeg"]), "Unexpected private bucket configuration")
                    cur.execute("SELECT count(*) FROM storage.objects WHERE bucket_id='unitrack-photos'")
                    require(cur.fetchone()[0] == 0, "Storage bucket is not empty")
                admin.rollback()
                require(catalog(admin, SCHEMA, cloud=True) == reference_catalog,
                        "Cloud schema differs from verified local reference")
            def cloud_url(username, password):
                return URL.create("postgresql+psycopg2", username=username + "." + PROJECT,
                                  password=password, host=CLOUD_HOST, port=5432, database="postgres",
                                  query={"sslmode": "verify-full", "sslrootcert": str(certificate),
                                         "connect_timeout": "15"})
            cloud_engine = create_engine(cloud_url("postgres", admin_password),
                                         hide_parameters=True, poolclass=NullPool)
            runtime_engine = create_engine(cloud_url(RUNTIME, runtime_password),
                                           hide_parameters=True, poolclass=NullPool)
            del admin_password, runtime_password
            verify_managed_database(runtime_engine, metadata)
            with runtime_engine.connect() as conn:
                conn.execute(text("SET TRANSACTION READ ONLY"))
                require(count_rows(conn, metadata) == dict.fromkeys(counts, 0),
                        "Cloud destination contains rows")
            print("PASS: cloud schema parity, TLS, restricted runtime authentication and empty private bucket", flush=True)

            stage = "explicit transfer authorization"
            print("Destination: dedicated UniTrack project " + PROJECT)
            print("Source: fresh local recovery snapshot, 146 records and eight referenced photographs.")
            print("The old hosted database is not merged. Confirm you are authorized to transfer these records,")
            print("that the verified local snapshot is authoritative, all application writers are stopped,")
            print("and no exposed credential is in use. No Render changes are performed by this script.")
            require(input("Type TRANSFER VERIFIED UNITRACK RECOVERY to authorize cloud writes: ").strip()
                    == "TRANSFER VERIFIED UNITRACK RECOVERY", "Transfer not authorized")
            storage_key = hidden("UniTrack Supabase server Storage secret key (sb_secret_...): ")
            backend = SupabasePhotoStorage(storage_key)
            del storage_key

            stage = "atomic database transfer and verified photograph uploads"
            with cloud_engine.begin() as destination:
                destination.execute(text("SET LOCAL ROLE unitrack_owner"))
                destination.execute(text("SET LOCAL search_path TO unitrack, pg_temp"))
                require(tuple(destination.execute(text("SELECT current_user,current_schema()")).one())
                        == ("unitrack_owner", SCHEMA), "Wrong transfer role")
                destination.execute(text("SET LOCAL lock_timeout = '15s'"))
                destination.execute(text("SET LOCAL DateStyle = 'ISO, YMD'"))
                destination.execute(text("LOCK TABLE " + ", ".join(
                    qualified(destination, t.name) for t in metadata.sorted_tables) + " IN ACCESS EXCLUSIVE MODE"))
                require(count_rows(destination, metadata) == dict.fromkeys(counts, 0),
                        "Destination changed before transfer")
                require(digest(snapshot) == baseline and manifest(photo_root) == photos
                        and digest(key) == key_digest, "Recovery files changed before transfer")

                # Export PostgreSQL-native typed CSV from the verified local
                # recovery database. COPY streams values rather than embedding
                # private record values in INSERT statement text.
                with local.connection.driver_connection.cursor() as src_cursor, \
                        destination.connection.driver_connection.cursor() as dst_cursor:
                    for table in metadata.sorted_tables:
                        columns = sql.SQL(", ").join(sql.Identifier(c.name) for c in table.columns)
                        source_table = sql.Identifier("public", table.name)
                        target_table = sql.Identifier(SCHEMA, table.name)
                        stream = StringIO()
                        src_cursor.copy_expert(sql.SQL("COPY {} ({}) TO STDOUT WITH (FORMAT CSV)").format(
                            source_table, columns), stream)
                        stream.seek(0)
                        writes_started = True
                        dst_cursor.copy_expert(sql.SQL("COPY {} ({}) FROM STDIN WITH (FORMAT CSV)").format(
                            target_table, columns), stream)
                        stream.close()
                require(count_rows(destination, metadata) == counts, "Transferred row counts differ")
                verify_values(source, destination, metadata)
                print("PASS: all original typed values match before photograph reference conversion", flush=True)

                stage = "private object upload and readback"
                for item in plan:
                    require(backend.upload(item.object_name, item.jpeg) == item.object_name,
                            "Unexpected photograph upload reference")
                    require(backend.download(item.object_name) == item.jpeg, "Photograph readback differs")
                    table, pk = TARGETS[item.kind]
                    result = destination.execute(text("UPDATE " + qualified(destination, table) +
                        " SET photo_path=:new WHERE " + identifier(destination, pk) +
                        "=:id AND photo_path=:old"),
                        {"new": item.replacement, "id": item.row_id, "old": item.original})
                    require(result.rowcount == 1, "Photograph reference changed")
                print("PASS: eight private photographs uploaded and exact bytes verified", flush=True)

                stage = "transactional sequence alignment"
                sequence_count = 0
                sequence_states = {}
                for table in metadata.sorted_tables:
                    for column in table.primary_key.columns:
                        sequence = destination.execute(text("SELECT pg_get_serial_sequence(:table,:column)"),
                            {"table": SCHEMA + "." + table.name, "column": column.name}).scalar_one()
                        if sequence is None:
                            continue
                        # Obtain catalog-confirmed identifier, not arbitrary SQL.
                        row = destination.execute(text("""SELECT n.nspname,c.relname
                            FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
                            WHERE c.oid=CAST(:sequence AS regclass) AND c.relkind='S'"""),
                            {"sequence": sequence}).one()
                        require(row[0] == SCHEMA, "Unexpected sequence schema")
                        floor = max(destination.execute(select(db.func.max(column))).scalar_one() or 0,
                                    historical.get(table.name, 0) or 0)
                        require(type(floor) is int and floor >= 0, "Unexpected sequence floor")
                        name = qualified(destination, row[1])
                        require(tuple(destination.execute(text("SELECT last_value,is_called FROM " + name)).one())
                                == (1, False), "Cloud sequence is not at its unused initial state")
                        destination.execute(text("ALTER SEQUENCE " + name + " RESTART WITH " + str(floor + 1)))
                        require(tuple(destination.execute(text("SELECT last_value,is_called FROM " + name)).one())
                                == (floor + 1, False), "Sequence restart mismatch")
                        sequence_states[row[1]] = (floor + 1, False)
                        sequence_count += 1
                require(sequence_count == 22, "Unexpected sequence inventory")
                read_cloud_rows(destination, metadata, expected)
                require(digest(snapshot) == baseline and manifest(photo_root) == photos
                        and digest(key) == key_digest, "Recovery files changed during transfer")
                print("PASS: 22 sequences transactionally aligned; all transformed row values match", flush=True)
                stage = "database commit"
            committed = True
            print("PASS: cloud database transaction committed", flush=True)

            stage = "independent post-commit runtime verification"
            verify_managed_database(runtime_engine, metadata)
            with runtime_engine.connect() as conn:
                conn.execute(text("SET TRANSACTION READ ONLY"))
                require(count_rows(conn, metadata) == counts, "Committed row counts differ")
                read_cloud_rows(conn, metadata, expected)
            for item in plan:
                require(backend.download(item.object_name) == item.jpeg, "Committed photograph readback differs")
            with cloud_engine.connect() as admin:
                admin.execute(text("SET TRANSACTION READ ONLY"))
                objects = set(admin.execute(text("SELECT name FROM storage.objects WHERE bucket_id='unitrack-photos'")).scalars())
                require(objects == {p.object_name for p in plan}, "Unexpected bucket object inventory")
                admin.execute(text("SET LOCAL ROLE unitrack_owner"))
                for sequence_name, state in sequence_states.items():
                    actual = tuple(admin.execute(text("SELECT last_value,is_called FROM " +
                                      qualified(admin, sequence_name))).one())
                    require(actual == state, "Committed sequence state differs")
            require(digest(snapshot) == baseline and manifest(photo_root) == photos and digest(key) == key_digest,
                    "Recovery files changed after transfer")
            print("PASS: all 146 records, eight cloud photograph references and exact bytes verified by fresh connections", flush=True)
            print("PASS: original backup, key and all 13 photographs unchanged", flush=True)
            print("Authorized UniTrack cloud recovery transfer: PASS", flush=True)
            print("Render is unchanged; keep local writers stopped and retain every original.", flush=True)
            return 0

    except (KeyboardInterrupt, EOFError):
        print("STOP:", stage, "cancelled", flush=True)
    except TransferError as error:
        print("FAIL:", stage, "-", error, flush=True)
    except Exception as error:
        print("FAIL:", stage, "-", type(error).__name__, "(private details suppressed)", flush=True)
    finally:
        for engine in (runtime_engine, cloud_engine, local_engine, source_engine):
            if engine is not None:
                engine.dispose()
    if writes_started:
        print("REVIEW REQUIRED: cloud writes were attempted; database commit confirmed:", committed)
        print("Do not retry, overwrite or delete objects; reconcile database and Storage inventory first.")
    else:
        print("Stopped before any cloud application data writes.")
    print("Authorized UniTrack cloud recovery transfer: REVIEW REQUIRED")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
