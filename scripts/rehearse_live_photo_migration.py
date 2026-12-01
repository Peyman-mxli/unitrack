"""Synthetic two-phase migration using local PostgreSQL and real private Storage.

Uses a new synthetic database, generated JPEGs and the dedicated empty bucket.
No real files or accounts, no hosted DB changes. Keep the database for review.
Revert synthetic references before deleting confirmed objects; retain everything
on an uncertain migration or rollback outcome.
"""
from io import BytesIO
import json
import os
from pathlib import Path
import secrets
import sys
from uuid import uuid4

import psycopg2
from psycopg2 import sql
from PIL import Image
from sqlalchemy import create_engine, text
from sqlalchemy.engine import URL

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from rehearse_recovery_migration import HOST, PORT, USER, CONTROL, OPTIONS, check_docker
from rehearse_supabase_storage import (
    HOST as STORAGE_HOST, BUCKET, LIMIT, BASE, hidden, request, require, successful,
)
from app.services.photo_reference_migration import PhotoMapping, migrate_photo_references, TARGETS
from app.services.supabase_photo_storage import SupabasePhotoStorage


def main():
    stage = "isolation preflight"
    engine = None
    passed = False
    attempted = set()
    confirmed = set()
    plan = []
    try:
        require("DATABASE_URL" not in os.environ, "Existing DATABASE_URL")
        require(not (os.environ.get("RENDER_SERVICE_ID") or
                     os.environ.get("RENDER_EXTERNAL_HOSTNAME") or
                     os.environ.get("RENDER", "").strip().lower() == "true" or
                     os.environ.get("UNITRACK_ENV", "").strip().lower() == "production"),
                "Hosted environment")
        password = os.environ.get("UNITRACK_TEST_DB_PASSWORD")
        require(bool(password), "Existing local test password required")
        check_docker()
        stage = "private bucket preflight"
        print("Dedicated UniTrack Storage host:", STORAGE_HOST)
        print("Generated photographs and synthetic PostgreSQL records only.")
        secret = hidden("UniTrack secret API key (sb_secret_...): ")
        backend = SupabasePhotoStorage(secret)

        def inventory(prefix=""):
            body = json.dumps({"prefix": prefix, "limit": 100, "offset": 0}).encode()
            return json.loads(successful(request(
                "POST", f"{BASE}/object/list/{BUCKET}", secret, body,
                {"Content-Type": "application/json"}), "Bucket inventory"))

        metadata = json.loads(successful(request(
            "GET", f"{BASE}/bucket/{BUCKET}", secret), "Bucket lookup"))
        require(metadata.get("id") == BUCKET and metadata.get("public") is False
                and metadata.get("file_size_limit") == LIMIT
                and metadata.get("allowed_mime_types") == ["image/jpeg"], "Bucket restrictions differ")
        require(inventory() == [] and inventory("photos") == [], "Bucket not empty")
        print("PASS: dedicated private empty bucket")

        stage = "synthetic PostgreSQL creation"
        name = "unitrack_pg_livephoto_" + secrets.token_hex(8)
        connection = psycopg2.connect(host=HOST, port=PORT, dbname=CONTROL,
                                       user=USER, password=password, connect_timeout=10)
        try:
            connection.autocommit = True
            with connection.cursor() as cursor:
                cursor.execute("SELECT current_database(), current_user")
                require(cursor.fetchone() == (CONTROL, USER), "Wrong local control database")
                cursor.execute(sql.SQL("CREATE DATABASE {}").format(sql.Identifier(name)))
        finally:
            connection.close()
        print("Synthetic database retained:", name)
        engine = create_engine(URL.create(
            "postgresql+psycopg2", username=USER, password=password, host=HOST,
            port=PORT, database=name, query={"connect_timeout": "10", "options": OPTIONS}))
        with engine.begin() as conn:
            require(tuple(conn.execute(text("SELECT current_database(), current_user")).one())
                    == (name, USER), "Wrong synthetic database")
            require(conn.execute(text("SELECT count(*) FROM information_schema.tables "
                                      "WHERE table_schema='public'")).scalar_one() == 0,
                    "Synthetic database not empty")
            conn.execute(text("CREATE TABLE users (id INTEGER PRIMARY KEY, photo_path TEXT)"))
            conn.execute(text("CREATE TABLE visitor_pass_photos "
                              "(pass_id INTEGER PRIMARY KEY, photo_path TEXT NOT NULL)"))
            for kind, count in (("profile", 6), ("visitor", 2)):
                table, key = TARGETS[kind]
                for row_id in range(1, count + 1):
                    image = BytesIO()
                    Image.new("RGB", (48, 32), (row_id * 25, 60, 120)).save(image, format="JPEG")
                    prefix = "rehearsal" if kind == "profile" else "visitor"
                    path = "private_uploads/profile_photos/" + prefix + "_" + uuid4().hex + ".jpg"
                    item = PhotoMapping(kind, row_id, path, image.getvalue())
                    plan.append(item)
                    conn.execute(text(f"INSERT INTO {table} ({key}, photo_path) VALUES (:id,:path)"),
                                 {"id": row_id, "path": path})
            conn.execute(text("INSERT INTO users (id,photo_path) VALUES (7,NULL)"))

        def references():
            with engine.connect() as conn:
                return {(kind, row_id): path
                        for kind, (table, key) in TARGETS.items()
                        for row_id, path in conn.execute(text(f"SELECT {key}, photo_path FROM {table}"))}

        old = references()
        require(len(plan) == 8 and len(old) == 9, "Wrong synthetic fixture")
        print("PASS: isolated PostgreSQL fixture with eight references")

        class TrackedBackend:
            def upload(self, object_name, data):
                require(object_name not in attempted, "Repeated upload")
                attempted.add(object_name)
                result = backend.upload(object_name, data)
                confirmed.add(object_name)
                return result

            def download(self, object_name):
                # Migration must not switch any references during readback.
                require(references() == old, "Reference changed before readback completed")
                return backend.download(object_name)

        stage = "live migration"
        require(migrate_photo_references(engine, TrackedBackend(), plan) == 8,
                "Unexpected migration count")
        expected = dict(old)
        expected.update({(item.kind, item.row_id): item.replacement for item in plan})
        require(references() == expected and len(confirmed) == 8, "Unexpected committed references")
        print("PASS: all eight uploaded and verified before atomic reference commit")
        stage = "committed reference and byte verification"
        for item in plan:
            require(backend.download(item.object_name) == item.jpeg, "Committed bytes differ")
        print("PASS: eight committed cloud references resolve to exact original JPEG bytes")

        stage = "synthetic reference restoration"
        with engine.begin() as conn:
            for item in plan:
                table, key = TARGETS[item.kind]
                result = conn.execute(text(f"UPDATE {table} SET photo_path=:old "
                                           f"WHERE {key}=:id AND photo_path=:new"),
                                      {"id": item.row_id, "old": item.original, "new": item.replacement})
                require(result.rowcount == 1, "Synthetic reference restoration failed")
        require(references() == old, "Synthetic original references differ")
        print("PASS: all synthetic local references restored before cleanup")
        stage = "confirmed object cleanup"
        require(attempted == confirmed and len(confirmed) == 8, "Uncertain upload")
        for object_name in sorted(confirmed):
            backend.delete(object_name)
        require(inventory() == [] and inventory("photos") == [], "Bucket not empty after cleanup")
        print("PASS: eight confirmed synthetic objects removed; bucket empty")
        passed = True
    except (KeyboardInterrupt, EOFError):
        print("STOP: rehearsal cancelled")
    except Exception as error:
        print("FAIL:", stage, "-", type(error).__name__, "(details suppressed)")
    finally:
        if engine is not None:
            engine.dispose()
        if not passed and attempted:
            print("REVIEW REQUIRED: do not retry or delete blindly. Synthetic object names:")
            for object_name in sorted(attempted):
                print(object_name)
    print("Live PostgreSQL private photograph migration:", "PASS" if passed else "REVIEW REQUIRED")
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
