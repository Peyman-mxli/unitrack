"""Synthetic migration tests using actual SQLite transactions and mock storage."""
from io import BytesIO
import unittest
from unittest.mock import Mock
from uuid import uuid4

from PIL import Image
from sqlalchemy import create_engine, text, event

from app.services.photo_reference_migration import (
    MigrationError, PhotoMapping, migrate_photo_references,
)
from app.services.supabase_photo_storage import StorageError


class PhotoReferenceMigrationTests(unittest.TestCase):
    def setUp(self):
        self.engine = create_engine("sqlite://")
        self.addCleanup(self.engine.dispose)
        self.plan = []
        self.objects = {}
        self.backend = Mock()
        with self.engine.begin() as conn:
            conn.execute(text("CREATE TABLE users (id INTEGER PRIMARY KEY, photo_path TEXT)"))
            conn.execute(text("CREATE TABLE visitor_pass_photos "
                              "(pass_id INTEGER PRIMARY KEY, photo_path TEXT NOT NULL)"))
            for kind, count, table, key in (
                ("profile", 6, "users", "id"),
                ("visitor", 2, "visitor_pass_photos", "pass_id"),
            ):
                for row_id in range(1, count + 1):
                    output = BytesIO()
                    Image.new("RGB", (32, 24), (row_id, 60, 100)).save(output, format="JPEG")
                    filename = ("student" if kind == "profile" else "visitor") + "_" + uuid4().hex + ".jpg"
                    path = "private_uploads/profile_photos/" + filename
                    item = PhotoMapping(kind, row_id, path, output.getvalue())
                    self.plan.append(item)
                    conn.execute(text(f"INSERT INTO {table} ({key}, photo_path) VALUES (:id, :path)"),
                                 {"id": row_id, "path": path})
            conn.execute(text("INSERT INTO users (id, photo_path) VALUES (7, NULL)"))

        def upload(name, data):
            if name in self.objects:
                raise StorageError("Object already exists")
            self.objects[name] = data
            return name

        self.backend.upload.side_effect = upload
        self.backend.download.side_effect = self.objects.__getitem__

    def references(self):
        with self.engine.connect() as conn:
            return (conn.execute(text("SELECT photo_path FROM users ORDER BY id")).scalars().all()
                    + conn.execute(text("SELECT photo_path FROM visitor_pass_photos ORDER BY pass_id")).scalars().all())

    def migrate(self, plan=None):
        return migrate_photo_references(self.engine, self.backend,
                                        self.plan if plan is None else plan)

    def test_success_preserves_exact_bytes_and_updates_eight_references(self):
        old = self.references()
        def readback(name):
            self.assertEqual(self.references(), old)
            return self.objects[name]
        self.backend.download.side_effect = readback
        self.assertEqual(self.migrate(), 8)
        expected = [item.replacement for item in self.plan[:6]] + [None]
        expected += [item.replacement for item in self.plan[6:]]
        self.assertEqual(self.references(), expected)
        self.assertEqual(self.objects, {item.object_name: item.jpeg for item in self.plan})
        self.backend.delete.assert_not_called()

    def test_incomplete_inventory_refused_before_upload(self):
        old = self.references()
        with self.assertRaises(MigrationError):
            self.migrate(self.plan[:-1])
        self.assertEqual(self.references(), old)
        self.backend.upload.assert_not_called()

    def test_duplicate_mapping_refused_before_upload(self):
        with self.assertRaises(MigrationError):
            self.migrate(self.plan + [self.plan[0]])
        self.backend.upload.assert_not_called()

    def test_invalid_payload_refused_before_upload(self):
        item = self.plan[0]
        invalid = PhotoMapping(item.kind, item.row_id, item.original, b"not an image")
        with self.assertRaises(MigrationError):
            self.migrate([invalid] + self.plan[1:])
        self.backend.upload.assert_not_called()

    def test_late_upload_failure_keeps_database_and_confirmed_objects(self):
        old = self.references()
        upload = self.backend.upload.side_effect
        def fail_last(name, data):
            if name == self.plan[-1].object_name:
                raise StorageError("Synthetic failure")
            return upload(name, data)
        self.backend.upload.side_effect = fail_last
        with self.assertRaises(StorageError):
            self.migrate()
        self.assertEqual(self.references(), old)
        self.assertEqual(len(self.objects), 7)
        self.backend.delete.assert_not_called()

    def test_late_readback_mismatch_keeps_all_original_references(self):
        old = self.references()
        def readback(name):
            return b"wrong bytes" if name == self.plan[-1].object_name else self.objects[name]
        self.backend.download.side_effect = readback
        with self.assertRaises(MigrationError):
            self.migrate()
        self.assertEqual(self.references(), old)
        self.assertEqual(len(self.objects), 8)
        self.backend.delete.assert_not_called()

    def test_changed_inventory_after_upload_refuses_reference_updates(self):
        old = self.references()
        def readback(name):
            if name == self.plan[-1].object_name:
                with self.engine.begin() as conn:
                    conn.execute(text("UPDATE users SET photo_path='changed' WHERE id=1"))
            return self.objects[name]
        self.backend.download.side_effect = readback
        with self.assertRaises(MigrationError):
            self.migrate()
        self.assertEqual(self.references(), ["changed"] + old[1:])
        self.assertEqual(len(self.objects), 8)
        self.backend.delete.assert_not_called()

    def test_late_sql_failure_rolls_back_all_reference_updates(self):
        old = self.references()
        hits = []
        def fail_update(conn, cursor, statement, parameters, context, executemany):
            if statement.startswith("UPDATE "):
                hits.append(statement)
                if len(hits) == 8:
                    raise RuntimeError("Synthetic late SQL failure")
        event.listen(self.engine, "before_cursor_execute", fail_update)
        try:
            with self.assertRaisesRegex(RuntimeError, "Synthetic late SQL failure"):
                self.migrate()
        finally:
            event.remove(self.engine, "before_cursor_execute", fail_update)
        self.assertEqual(len(hits), 8)
        self.assertEqual(self.references(), old)
        self.assertEqual(len(self.objects), 8)
        self.backend.delete.assert_not_called()

    def test_existing_cloud_object_is_not_overwritten(self):
        old = self.references()
        first = self.plan[0].object_name
        self.objects[first] = b"existing object"
        with self.assertRaises(StorageError):
            self.migrate()
        self.assertEqual(self.references(), old)
        self.assertEqual(self.objects[first], b"existing object")
        self.backend.delete.assert_not_called()


if __name__ == "__main__":
    unittest.main(verbosity=2)
