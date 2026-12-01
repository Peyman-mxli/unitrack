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

Status: connectivity verified; bootstrap test not run yet. This is not a full PostgreSQL regression suite. The existing SQLite fixture, concurrency tests, authorization, data migration, photo storage and hosted deployment all require separate verification. No main merge or Render changes are part of this branch.
