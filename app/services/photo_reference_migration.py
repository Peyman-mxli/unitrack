"""Two-phase private photograph reference migration primitives.

Call only during an authorized maintenance window with application writes
stopped. This module never discovers databases, reads secrets or deletes
objects/files. An uncertain upload or commit must be reconciled separately.
"""
from dataclasses import dataclass
from io import BytesIO
import re

from PIL import Image
from sqlalchemy import text

from app.services.supabase_photo_storage import validate_jpeg, validate_object_name

LOCAL_PREFIX = "private_uploads/profile_photos/"
TARGETS = {
    "profile": ("users", "id"),
    "visitor": ("visitor_pass_photos", "pass_id"),
}


class MigrationError(RuntimeError):
    """Sanitized migration failure."""


@dataclass(frozen=True)
class PhotoMapping:
    kind: str
    row_id: int
    original: str
    jpeg: bytes

    @property
    def object_name(self):
        if (self.kind not in TARGETS or type(self.row_id) is not int or self.row_id <= 0
                or not isinstance(self.original, str)
                or not self.original.startswith(LOCAL_PREFIX)):
            raise MigrationError("Invalid photograph mapping")
        name = validate_object_name("photos/" + self.original[len(LOCAL_PREFIX):])
        if name.startswith("photos/visitor_") != (self.kind == "visitor"):
            raise MigrationError("Photograph kind mismatch")
        return name

    @property
    def replacement(self):
        return "supabase:" + self.object_name


def validate_plan(mappings):
    mappings = tuple(mappings)
    if not mappings:
        raise MigrationError("Empty photograph migration plan")
    names, rows = set(), set()
    for item in mappings:
        try:
            name = item.object_name
            validate_jpeg(item.jpeg)
            with Image.open(BytesIO(item.jpeg)) as image:
                if image.format != "JPEG" or not (0 < image.width <= 6000 and
                        0 < image.height <= 6000 and image.width * image.height <= 12000000):
                    raise MigrationError("Unsupported migration image")
                image.verify()
            with Image.open(BytesIO(item.jpeg)) as image:
                image.load()
        except (ValueError, OSError, SyntaxError, Image.DecompressionBombError):
            raise MigrationError("Invalid photograph migration payload") from None
        row = (item.kind, item.row_id)
        if name in names or row in rows:
            raise MigrationError("Duplicate photograph mapping")
        names.add(name)
        rows.add(row)
    return mappings


def migrate_photo_references(engine, backend, mappings):
    """Verify all bytes in storage, then atomically replace exact old references.

    No automatic overwrite, local fallback, object deletion or retry. A caller
    must retain the full planned object inventory for reconciliation. A failed
    response does not establish whether an upload or commit reached its target.
    """
    plan = validate_plan(mappings)

    def check_inventory(conn):
        expected = {(item.kind, item.row_id): item.original for item in plan}
        actual = {}
        for kind, (table, key) in TARGETS.items():
            for row_id, path in conn.execute(text(
                    f"SELECT {key}, photo_path FROM {table} "
                    "WHERE photo_path IS NOT NULL AND trim(photo_path) != ''")):
                actual[(kind, row_id)] = path
        if actual != expected:
            raise MigrationError("Database photograph inventory differs from plan")

    # Refuse stale or incomplete plans before the first upload.
    with engine.connect() as conn:
        check_inventory(conn)
    for item in plan:
        if backend.upload(item.object_name, item.jpeg) != item.object_name:
            raise MigrationError("Unexpected upload reference")
        if backend.download(item.object_name) != item.jpeg:
            raise MigrationError("Photograph readback differs")
    # A second full inventory check plus conditional updates guards against
    # stale references. Quiescence is still required to exclude concurrent
    # inserts or modifications outside the migration transaction.
    with engine.begin() as conn:
        check_inventory(conn)
        for item in plan:
            table, key = TARGETS[item.kind]
            result = conn.execute(text(
                f"UPDATE {table} SET photo_path=:new WHERE {key}=:id "
                "AND photo_path=:old"),
                {"new": item.replacement, "id": item.row_id, "old": item.original})
            if result.rowcount != 1:
                raise MigrationError("Photograph reference changed during migration")
    return len(plan)
