"""Run final SQLite, local PostgreSQL and offline storage regression suites.

Creates and retains two detached synthetic worktrees outside the repository.
Never uses the application's real database, photographs, keys or mail settings.
"""
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
BRANCH = "test/postgresql-compatibility"


def git(*args):
    return subprocess.check_output(["git", *args], cwd=ROOT, text=True).strip()


def main():
    if ("DATABASE_URL" in os.environ or os.environ.get("RENDER_SERVICE_ID")
            or os.environ.get("RENDER_EXTERNAL_HOSTNAME")
            or os.environ.get("RENDER", "").strip().lower() == "true"
            or os.environ.get("UNITRACK_ENV", "").strip().lower() == "production"):
        print("STOP: inherited database URL or hosted/production environment")
        return 1
    if not os.environ.get("UNITRACK_TEST_DB_PASSWORD"):
        print("STOP: existing UNITRACK_TEST_DB_PASSWORD required for local Docker tests")
        return 1
    if git("branch", "--show-current") != BRANCH:
        print("STOP: switch to the PostgreSQL compatibility branch first")
        return 1
    if git("status", "--porcelain", "--untracked-files=no"):
        print("STOP: tracked working tree changes; refusing to test a different revision silently")
        return 1
    commit = git("rev-parse", "HEAD")
    parent = Path(tempfile.mkdtemp(prefix="unitrack-final-regression-"))
    sqlite = parent / "sqlite"
    postgres = parent / "postgres"
    for folder in (sqlite, postgres):
        subprocess.run(["git", "worktree", "add", "--detach", str(folder), commit],
                       cwd=ROOT, check=True)
    env = os.environ.copy()
    for key in ("DATABASE_URL", "SECRET_KEY", "UNITRACK_INITIAL_ADMIN_PASSWORD",
                "UNITRACK_SUPABASE_STORAGE_SECRET_KEY", "MAIL_USERNAME", "MAIL_PASSWORD",
                "MAIL_DEFAULT_SENDER", "CONTACT_NOTIFY_EMAIL", "UNITRACK_ENV", "FLASK_ENV",
                "PYTHONPATH", "PYTHONHOME"):
        env.pop(key, None)
    env.update(UNITRACK_DATABASE_MODE="bootstrap", UNITRACK_PHOTO_STORAGE_MODE="local",
               FLASK_DEBUG="False", UNITRACK_REQUIRE_ADMIN_MFA="false",
               SECRET_KEY=secrets.token_urlsafe(48))
    env["PYTHONNOUSERSITE"] = "1"
    print("Revision:", commit, flush=True)
    print("Synthetic worktrees retained at:", parent, flush=True)
    results = []
    suites = [
        ("SQLite integration", sqlite, ["-m", "unittest", "discover", "-s", "tests", "-p", "test_unitrack.py", "-v"]),
        ("Storage adapter", sqlite, ["-m", "unittest", "discover", "-s", "tests", "-p", "test_supabase_photo_storage.py", "-v"]),
        ("Cloud photo writes", sqlite, ["-m", "unittest", "discover", "-s", "tests", "-p", "test_cloud_photo_writes.py", "-v"]),
        ("Storage configuration", sqlite, ["-m", "unittest", "discover", "-s", "tests", "-p", "test_photo_storage_config.py", "-v"]),
        ("Photo migration SQLite", sqlite, ["-m", "unittest", "discover", "-s", "tests", "-p", "test_photo_reference_migration.py", "-v"]),
        ("PostgreSQL integration", postgres, ["tests/run_postgresql_regressions.py", "--all"]),
        ("Photo migration PostgreSQL", postgres, ["tests/run_postgresql_photo_migration.py"]),
    ]
    for name, directory, args in suites:
        print("\n=== " + name + " ===", flush=True)
        result = subprocess.run([sys.executable, *args], cwd=directory, env=env)
        results.append((name, result.returncode))
    print("\n=== FINAL REGRESSION SUMMARY ===", flush=True)
    for name, code in results:
        print(("PASS" if code == 0 else "FAIL") + ": " + name, flush=True)
    passed = all(code == 0 for _, code in results)
    print("Final regression suites:", "PASS" if passed else "REVIEW REQUIRED", flush=True)
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
