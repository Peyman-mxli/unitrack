"""Read-only cloud photo migration preflight for the preserved recovery snapshot.

No network, cloud credentials, database writes, generated files or photo output.
Only aggregate counts are displayed. The plan is snapshot-specific, not a fresh
production cutover backup. Preserve all original and unreferenced files.
"""
import argparse
from contextlib import closing
import importlib.util
import os
from pathlib import Path
import sqlite3

from PIL import Image
from verify_recovery_backup import ROOT, PRIVATE, classify, digest, manifest

spec = importlib.util.spec_from_file_location(
    "unitrack_photo_transport", ROOT / "app/services/supabase_photo_storage.py")
transport = importlib.util.module_from_spec(spec)
spec.loader.exec_module(transport)


class InventoryError(Exception):
    """Fixed, non-sensitive diagnostics."""


def require(condition, message):
    if not condition:
        raise InventoryError(message)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--recovery", required=True, type=Path)
    parser.add_argument("--snapshot", required=True)
    args = parser.parse_args()
    stage = "recovery preflight"
    try:
        recovery_base = (Path(os.environ["LOCALAPPDATA"]) / "UniTrack" / "Recovery").resolve()
        recovery = args.recovery.resolve()
        require(recovery != recovery_base and recovery.is_relative_to(recovery_base),
                "Recovery must be within the private recovery directory")
        require(Path(args.snapshot).name == args.snapshot, "Snapshot filename required")
        snapshot = recovery / args.snapshot
        require(snapshot.is_file() and snapshot.resolve().parent == recovery,
                "Missing or invalid recovery snapshot")
        original = ROOT / "backups" / args.snapshot
        require(original.is_file() and snapshot.resolve() != original.resolve(),
                "Separate original snapshot required")
        for suffix in ("-wal", "-journal", "-shm"):
            require(not Path(str(snapshot) + suffix).exists(), "Snapshot has SQLite sidecar files")
        initial_digest = digest(snapshot)
        require(initial_digest == digest(original), "Recovery snapshot differs from original backup")
        photo_root = recovery / "private_uploads" / "profile_photos"
        require(photo_root.is_dir() and photo_root.resolve().is_relative_to(recovery),
                "Invalid recovery photo root")
        require(not any(p.is_symlink() for p in photo_root.rglob("*")), "Unexpected photo symlink")
        baseline = manifest(photo_root)
        require(len(baseline) == 13, "Recovery inventory differs from previous verification")
        require(baseline == manifest(ROOT / "private_uploads" / "profile_photos"),
                "Recovery files differ from local originals")
        print("PASS: snapshot and 13 recovery photographs match original copies")

        stage = "read-only database inventory"
        with closing(sqlite3.connect(snapshot.as_uri() + "?mode=ro&immutable=1", uri=True)) as db:
            db.execute("PRAGMA query_only=ON")
            require(db.execute("PRAGMA integrity_check").fetchall() == [("ok",)],
                    "Snapshot integrity check failed")
            require(not db.execute("PRAGMA foreign_key_check").fetchall(), "Foreign-key violations")
            profiles = db.execute("SELECT photo_path FROM users WHERE photo_path IS NOT NULL "
                                  "AND trim(photo_path) != ''").fetchall()
            visitors = db.execute("SELECT photo_path FROM visitor_pass_photos").fetchall()
        require(len(profiles) == 6 and len(visitors) == 2, "Unexpected reference counts")
        print("PASS: snapshot integrity; profile references:", len(profiles),
              "; visitor references:", len(visitors))

        stage = "object mapping and exact-byte readiness"
        planned = {}
        referenced = set()
        total_bytes = 0
        for rows, visitor in ((profiles, False), (visitors, True)):
            for (raw,) in rows:
                kind, relative = classify(raw, visitor)
                require(kind == "private", "Unsupported photo reference")
                path = (recovery / relative).resolve()
                require(path.is_relative_to(photo_root.resolve()) and path.is_file(),
                        "Missing or unsafe reference")
                local = path.relative_to(photo_root.resolve()).as_posix()
                require(local in baseline and "/" not in local, "Unsupported recovery filename")
                name = transport.validate_object_name("photos/" + local)
                require(name.startswith("photos/visitor_") == visitor, "Photo kind mismatch")
                require(name not in planned, "Duplicate object mapping requires review")
                require(0 < path.stat().st_size <= transport.MAX_BYTES, "Photo exceeds size restriction")
                data = path.read_bytes()
                transport.validate_jpeg(data)
                with Image.open(path) as im:
                    require(im.format == "JPEG" and im.width > 0 and im.height > 0,
                            "Photo is not valid JPEG")
                    im.verify()
                with Image.open(path) as im:
                    im.load()
                require(digest(path) == baseline[local], "File changed during verification")
                planned[name] = "supabase:" + name
                referenced.add(local)
                total_bytes += len(data)

        require(len(planned) == len(referenced) == 8, "Unexpected mapping count")
        require(len(set(baseline) - referenced) == 5, "Unexpected unreferenced file count")
        require(manifest(photo_root) == baseline and digest(snapshot) == initial_digest,
                "Recovery changed during inventory")
        print("PASS: unique cloud object mappings:", len(planned))
        print("PASS: referenced JPEGs compatible without re-encoding:", len(referenced))
        print("Total planned upload bytes:", total_bytes)
        print("Unreferenced original files retained:", len(set(baseline) - referenced))
        print("PASS: recovery snapshot and photographs unchanged")
        print("Photograph migration inventory: PASS (read-only; no uploads)")
        return 0
    except InventoryError as error:
        print("FAIL:", stage, "-", error)
    except Exception as error:
        print("FAIL:", stage, "-", type(error).__name__, "(private details suppressed)")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
