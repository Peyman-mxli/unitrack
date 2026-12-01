# PostgreSQL compatibility investigation — initial bootstrap gate

Base revision: e3d8199 (UT-006 development branch, not yet merged).

## Observed environment and evidence

- Docker Desktop 4.101.0, Engine 29.10.1, Linux AMD64.
- Official postgres:17 image, digest sha256:97fb53376be3e4fb1a8a61421daa69dcc3bf2fa39bda3259f5245f9a455af1a9.
- Dedicated container unitrack-postgres-test, bound to 127.0.0.1:55432.
- pg_isready returned accepting connections.
- Python psycopg2 returned PostgreSQL 17.12 and current_database unitrack_test.
- Local SQLite data was backed up and inventory found 30 tables, 144 records; the local secret and 13 private photographs were copied to a separate recovery directory. Full restoration validation remains pending.
- Supabase connectivity SELECT 1 succeeded. No production migration has been performed.
- Local and Render keys compared unequal. Separate hosted records and key continuity remain unresolved.

## Initial test

In the existing PowerShell session with the Docker test password stored in UNITRACK_TEST_DB_PASSWORD, run:

```powershell
python scripts/check_postgres_bootstrap.py
```

The script refuses preexisting DATABASE_URL, hosted/production settings, unexpected database/user, and nonempty public tables. It configures a synthetic key and initial administrator password in its own process. The PostgreSQL target is hard-coded to the dedicated local Docker database. No real records or keys are imported.

It exercises application startup, model schema creation, administrator seed idempotence, ORM insert/readback, and public routes. It leaves synthetic rows for inspection. Do not rerun against a nonempty database; review output and reset only the disposable test environment if necessary.

Status: connectivity and bootstrap verified by local execution. This is not a full PostgreSQL regression suite. The existing SQLite fixture, concurrency tests, authorization, data migration, photo storage and hosted deployment all require separate verification. No main merge or Render changes are part of this branch.


## Verified bootstrap result — December 1, 2026

Source revision: [850f152](https://github.com/Peyman-mxli/unitrack/commit/850f152ef31896e8dd65b04c7b6a9532f322118a). PostgreSQL 17.12, local Windows PowerShell and Docker Linux AMD64.

I ran the bootstrap gate and obtained the following output:

```text
PASS: local PostgreSQL test target is empty
PASS: Flask startup and schema creation (30 tables)
PASS: synthetic administrator seeding is idempotent
PASS: ORM insert, commit and readback
PASS: public landing and login page
PostgreSQL bootstrap gate: PASS (synthetic data only)
```

All five reported checks passed. The untracked MainPage.png was preserved. The result verifies initial schema creation and basic operations, not full application compatibility or production readiness.

## Next regression gate — pending execution

`tests/run_postgresql_regressions.py` reuses fifteen existing regression methods in `tests/test_unitrack.py` with a separate PostgreSQL fixture. It exercises four UT-003 concurrent scan checks, two UT-004 atomic approval checks, and nine UT-005 authentication and IP-rate-limit checks. It creates a unique local synthetic database for each run and leaves it available for inspection. It refuses an existing DATABASE_URL or hosted environment, uses a generated test-only signing key and removes mail credentials from its process. It never drops or targets the original database, bootstrap database or Supabase project. No runtime application code or ordinary SQLite test fixture was modified.

```powershell
python tests/run_postgresql_regressions.py
```

Result: pending. Record exact source revision, output, failures and elapsed time after execution. Do not count these fifteen cases as passing until actual results are available.
