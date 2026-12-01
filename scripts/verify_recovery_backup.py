"""Read-only verification of a private UniTrack recovery directory.

Never displays keys, hashes, photo filenames or personal records.
Run from the original working installation, not the test worktree.
"""
import argparse
from contextlib import closing
import hashlib
from pathlib import Path, PurePosixPath
import sqlite3

ROOT = Path(__file__).resolve().parents[1]
PRIVATE = "private_uploads/profile_photos/"


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").digest()


def manifest(root):
    return {p.relative_to(root).as_posix(): digest(p)
            for p in root.rglob("*") if p.is_file()}


def classify(value, visitor=False):
    raw = str(value or "").strip().replace("\\", "/").lstrip("/")
    path = PurePosixPath(raw)
    if ".." in path.parts or not raw:
        return None, None
    if raw.startswith(PRIVATE):
        if visitor and not raw.startswith(PRIVATE + "visitor_"):
            return None, None
        return "private", raw
    if visitor:
        return None, None
    if raw.startswith("app/routes/static/uploads/"):
        return "legacy", raw
    for prefix in ("app/static/", "static/"):
        if raw.startswith(prefix):
            raw = raw[len(prefix):]
            break
    if raw.startswith(("uploads/", "img/profiles/")):
        return "legacy", "app/static/" + raw
    return None, None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--recovery", type=Path, required=True)
    parser.add_argument("--snapshot", required=True)
    args = parser.parse_args()
    recovery = args.recovery.resolve()
    if Path(args.snapshot).name != args.snapshot:
        parser.error("--snapshot must be a filename")
    snapshot = recovery / args.snapshot
    original_snapshot = ROOT / "backups" / args.snapshot
    key = recovery / ".unitrack-secret"
    original_key = ROOT / ".unitrack-secret"
    source_photos = ROOT / "private_uploads" / "profile_photos"
    backed_photos = recovery / "private_uploads" / "profile_photos"

    missing = sum(not p.is_file() for p in
                  (snapshot, original_snapshot, key, original_key))
    if missing or not source_photos.is_dir() or not backed_photos.is_dir():
        print("FAIL: required recovery or source files/directories missing.")
        return 1
    snapshot_match = digest(snapshot) == digest(original_snapshot)
    key_match = digest(key) == digest(original_key) and bool(key.read_bytes().strip())
    source_manifest = manifest(source_photos)
    backup_manifest = manifest(backed_photos)
    photos_match = source_manifest == backup_manifest
    print("Snapshot byte-for-byte match:", snapshot_match)
    print("Local secret backup byte-for-byte match:", key_match)
    print("Private photo files in recovery:", len(backup_manifest))
    print("Private photo inventory and content match:", photos_match)

    with closing(sqlite3.connect(snapshot.as_uri() + "?mode=ro", uri=True)) as db:
        db.execute("PRAGMA query_only=ON")
        integrity = db.execute("PRAGMA integrity_check").fetchall() == [("ok",)]
        violations = len(db.execute("PRAGMA foreign_key_check").fetchall())
        tables = [r[0] for r in db.execute(
            "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")]
        counts = {name: db.execute('SELECT COUNT(*) FROM "' + name.replace('"', '""') + '"').fetchone()[0]
                  for name in tables}
        refs = [(row[0], False) for row in db.execute(
            "SELECT photo_path FROM users WHERE photo_path IS NOT NULL AND trim(photo_path) != ''")]
        refs.extend((row[0], True) for row in db.execute("SELECT photo_path FROM visitor_pass_photos"))

    missing_private = legacy = legacy_missing = unknown = 0
    for value, visitor in refs:
        kind, relative = classify(value, visitor)
        if kind == "private":
            candidate = (recovery / relative).resolve()
            if not candidate.is_relative_to(backed_photos.resolve()) or not candidate.is_file():
                missing_private += 1
        elif kind == "legacy":
            legacy += 1
            candidate = (ROOT / relative).resolve()
            if not candidate.is_relative_to(ROOT) or not candidate.is_file():
                legacy_missing += 1
        else:
            unknown += 1

    print("SQLite integrity:", "OK" if integrity else "FAIL")
    print("Foreign-key violations:", violations)
    print("Tables:", len(tables))
    print("Total records:", sum(counts.values()))
    print("Database photo references:", len(refs))
    print("Missing private recovery references:", missing_private)
    print("Legacy photo references requiring separate backup:", legacy)
    print("Missing legacy source references:", legacy_missing)
    print("Unrecognized photo references:", unknown)
    ok = all((snapshot_match, key_match, photos_match, integrity,
              not violations, not missing_private, not legacy, not unknown))
    print("Recovery verification:", "PASS" if ok else "REVIEW REQUIRED")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
