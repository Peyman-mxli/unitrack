"""Create a new verified private migration snapshot while local UniTrack is stopped.

Preserves original SQLite data, key and every private photograph. No cloud
connections or data transfers. Retains incomplete evidence on failure.
"""
from contextlib import closing
from datetime import datetime
import hmac
import os
from pathlib import Path
import secrets
import shutil
import sqlite3

from verify_recovery_backup import ROOT, classify, digest, manifest
from PIL import Image
import re


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def inventory(db):
    require(db.execute("PRAGMA integrity_check").fetchall() == [("ok",)], "SQLite integrity failed")
    require(not db.execute("PRAGMA foreign_key_check").fetchall(), "Foreign key violations")
    tables = [r[0] for r in db.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' ORDER BY name")]
    require(len(tables) == 30, "Unexpected application table count")
    counts = {name: db.execute('SELECT count(*) FROM "' + name.replace('"', '""') + '"').fetchone()[0]
              for name in tables}
    profiles = db.execute("SELECT photo_path FROM users WHERE photo_path IS NOT NULL AND trim(photo_path) != ''").fetchall()
    visitors = db.execute("SELECT photo_path FROM visitor_pass_photos").fetchall()
    admins = db.execute("SELECT count(*) FROM users WHERE role='administrativo' AND is_active_user").fetchone()[0]
    require(admins > 0, "No active administrator in snapshot")
    return counts, profiles, visitors, admins


def main():
    stage = "local preflight"
    try:
        require("DATABASE_URL" not in os.environ, "Refusing inherited DATABASE_URL")
        require(not (os.environ.get("RENDER_SERVICE_ID") or os.environ.get("RENDER_EXTERNAL_HOSTNAME")
                     or os.environ.get("RENDER", "").strip().lower() == "true"
                     or os.environ.get("UNITRACK_ENV", "").strip().lower() == "production"),
                "Refusing hosted/production execution")
        source = ROOT / "unitrack.db"
        key = ROOT / ".unitrack-secret"
        photos = ROOT / "private_uploads" / "profile_photos"
        require(source.is_file() and key.is_file() and photos.is_dir(), "Required local source missing")
        require(not any(p.is_symlink() for p in (source, key, photos, photos.parent)),
                "Unexpected source symlink")
        require(not any(p.is_symlink() for p in photos.rglob("*")), "Unexpected photograph symlink")
        configured = os.environ.get("SECRET_KEY")
        original_key = key.read_text(encoding="utf-8").strip()
        require(len(original_key) >= 32, "Preserved application key too short")
        require(not configured or hmac.compare_digest(configured.encode(), original_key.encode()),
                "Configured application key differs from local key file")
        del configured, original_key
        require(input("Stop local UniTrack and all writers. Type CREATE FRESH UNITRACK BACKUP: ").strip()
                == "CREATE FRESH UNITRACK BACKUP", "Backup cancelled")
        tag = datetime.now().strftime("%Y%m%d-%H%M%S") + "-" + secrets.token_hex(4)
        recovery = Path(os.environ["LOCALAPPDATA"]) / "UniTrack" / "Recovery" / tag
        recovery.mkdir(parents=True, exist_ok=False)
        print("Private recovery directory:", recovery, flush=True)
        snapshot = recovery / ("unitrack-" + tag + ".db")
        photo_copy = recovery / "private_uploads" / "profile_photos"
        before_photos = manifest(photos)
        before_key = digest(key)
        stage = "consistent SQLite snapshot"
        with closing(sqlite3.connect(source.resolve().as_uri() + "?mode=ro", uri=True, timeout=10)) as db:
            db.execute("PRAGMA query_only=ON")
            version = db.execute("PRAGMA data_version").fetchone()[0]
            with snapshot.open("xb"):
                pass
            with closing(sqlite3.connect(str(snapshot))) as target:
                db.backup(target)
                target.execute("PRAGMA journal_mode=DELETE")
                target.commit()
                counts, profiles, visitors, admins = inventory(target)
            stage = "preserve private key and photographs"
            shutil.copy2(key, recovery / ".unitrack-secret")
            shutil.copytree(photos, photo_copy)
            require(manifest(photo_copy) == before_photos == manifest(photos), "Photo inventory changed")
            require(digest(recovery / ".unitrack-secret") == before_key == digest(key), "Key changed")
            require(db.execute("PRAGMA data_version").fetchone()[0] == version,
                    "Source database changed during backup; stop all writers and retry")
        stage = "photograph mapping preflight"
        referenced = set()
        total_bytes = 0
        for rows, visitor in ((profiles, False), (visitors, True)):
            for (raw,) in rows:
                kind, relative = classify(raw, visitor)
                require(kind == "private", "Non-private or unsupported photograph reference")
                path = (recovery / relative).resolve()
                require(path.parent == photo_copy.resolve() and path.is_file(), "Missing photograph")
                name = path.name
                require(re.fullmatch(r"[A-Za-z0-9]{1,24}_[0-9a-f]{32}\.jpg", name) is not None,
                        "Unsupported photograph filename")
                require(name.startswith("visitor_") == visitor, "Photo kind mismatch")
                require(name not in referenced, "Duplicate photo reference requires review")
                size = path.stat().st_size
                require(0 < size <= 5 * 1024 * 1024, "Photo size unsupported")
                with Image.open(path) as image:
                    require(image.format == "JPEG", "Unsupported photograph format")
                    image.verify()
                with Image.open(path) as image:
                    image.load()
                referenced.add(name)
                total_bytes += size
        require(manifest(photo_copy) == before_photos and digest(recovery / ".unitrack-secret") == before_key,
                "Recovery files changed")
        stage = "second verified snapshot copy"
        backups = ROOT / "backups"
        backups.mkdir(exist_ok=True)
        require(not backups.is_symlink(), "Unexpected backup directory symlink")
        duplicate = backups / snapshot.name
        with snapshot.open("rb") as inp, duplicate.open("xb") as out:
            shutil.copyfileobj(inp, out)
        require(digest(snapshot) == digest(duplicate), "Snapshot duplicate differs")
        print("PASS: verified SQLite integrity and zero foreign key violations")
        print("PASS: tables:", len(counts), "; records:", sum(counts.values()),
              "; users:", counts["users"], "; active administrators:", admins)
        print("PASS: original key and all private photographs preserved")
        print("Private photo files:", len(before_photos), "; referenced:", len(referenced),
              "; unreferenced retained:", len(before_photos) - len(referenced))
        print("Referenced photograph bytes:", total_bytes)
        print("Snapshot filename:", snapshot.name)
        print("Fresh private migration backup: PASS")
        print("Keep local UniTrack stopped until a migration decision; do not upload recovery files.")
        return 0
    except (KeyboardInterrupt, EOFError):
        print("STOP: backup cancelled")
    except Exception as error:
        print("FAIL:", stage, "-", type(error).__name__, "(private details suppressed)")
    print("Fresh private migration backup: REVIEW REQUIRED; retained files are not approved for transfer")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
