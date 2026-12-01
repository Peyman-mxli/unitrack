# Supabase Masterclass — Persistent PostgreSQL and private storage for UniTrack

**Author:** Peyman Miyandashti — UniTrack developer  
**Language:** English  
**Scope:** Architecture, practical setup, secure integration, data migration, testing and operations.  
**Status:** Educational integration plan; database and storage migration not yet performed.

[Project home](../../README.md) | [Engineering Masterclass](../masterclass/README.md) | [Render deployment guide](RENDER-DEPLOYMENT-GUIDE.md) | [Supabase dashboard](https://supabase.com/dashboard)

## 1. What is Supabase?

Supabase is a backend-as-a-service platform built around PostgreSQL. It provides a managed database and optional services that applications can use without maintaining an entire backend infrastructure themselves. Supabase is not the same as PostgreSQL: PostgreSQL is the relational database engine; Supabase provides hosting, administration, security configuration and additional backend services around it.

A Supabase organization groups projects and manages ownership and billing. Each project has a separate database and service configuration. My UniTrack project must remain independent from ProTrack MX so that a migration, accidental deletion or security configuration cannot affect the other application.

### Core services

| Service | Function | Role in UniTrack |
|---|---|---|
| Database | Managed PostgreSQL, relational tables, transactions and constraints | Primary proposed online data store |
| Auth | Authentication, user identities and tokens | Not required: preserve Flask login, password hashes and MFA |
| Data API | REST/GraphQL interfaces over authorized database objects | Disabled for this server-side SQL architecture |
| Storage | Object/file storage, private buckets and controlled access | Proposed durable photo storage |
| Realtime | Database-change subscriptions, broadcasts and presence | Optional future feature; existing Flask polling stays |
| Edge Functions | Server-side functions running on Supabase infrastructure | Optional; not a replacement for Flask |
| Studio | Dashboard, SQL editor, table management, logs and advisors | Administration, inspection and learning |
| CLI | Local development and managed schema workflows | Optional for controlled database migrations/backups |

Supabase does not host the existing Flask web application in this design. Render hosts it; GitHub provides source control. A browser never needs the PostgreSQL password.

## 2. Why UniTrack needs persistent storage

The existing Render dashboard showed the connected main branch, live service and automatic deployments. Its Environment page listed SECRET_KEY but no DATABASE_URL. The actual configuration in config.py defaults to local SQLite when DATABASE_URL is absent. This is a source-supported storage risk, not proof that particular records have been lost. Render's free filesystem can be replaced when the service restarts or redeploys. Local SQLite files and uploaded photos may therefore disappear.

With a separate managed PostgreSQL database, Render can restart the Flask process without replacing the database itself. This is persistence, not an unlimited availability or backup guarantee. Photos require their own storage integration.

```mermaid
flowchart TD
    U[Browser or phone] -->|HTTPS| R[Render: Gunicorn and Flask]
    G[GitHub main] -->|Reviewed release| R
    R --> A[UniTrack authorization and validation]
    A --> S[SQLAlchemy and psycopg2]
    S -->|TLS: PostgreSQL protocol| P[Supabase session pooler]
    P --> D[(PostgreSQL database)]
    A -. Future authenticated storage adapter .-> O[Private Supabase Storage bucket]
```

| Layer | Responsibility |
|---|---|
| GitHub | Code, commits, tests and reviewed releases |
| Render | Python runtime, Flask routes, sessions, HTML and JSON |
| Supabase PostgreSQL | Durable relational data and transactional integrity |
| Supabase Storage | Durable private photo objects after adapter implementation |
| Local Windows environment | Development, isolated tests and controlled migration |

## 3. Understand the database fundamentals

A database contains schemas; schemas contain tables, views and other objects. A table stores rows and typed columns. A primary key uniquely identifies a row. A foreign key connects records. UNIQUE, NOT NULL and CHECK constraints enforce data rules. Indexes accelerate appropriate lookups. A transaction groups related operations so that they either commit together or roll back on failure.

SQLite and PostgreSQL are both relational databases, but differ in type handling, locking, sequences, concurrency, query syntax and deployment architecture. SQLAlchemy provides a common ORM interface; it does not automatically guarantee identical behavior between engines.

| Concept | SQLite | PostgreSQL |
|---|---|---|
| Data location | Local file | Database server |
| Connections | File access | Network connection |
| Concurrent writes | Serialized writes | MVCC and transaction/row locking |
| IDs | SQLite row IDs / integer primary keys | Sequences or identity columns |
| Types | Affinity-based typing | Stronger typed columns |
| Security | Filesystem and application controls | Roles, grants, optional RLS and application controls |
| Hosted persistence | Depends on filesystem | Independent managed service |

### SQL examples — read-only inspection

In a dedicated UniTrack project, the SQL Editor can run read-only queries:

```sql
SELECT current_database(), current_user;
SHOW transaction_isolation;
SELECT table_name
FROM information_schema.tables
WHERE table_schema = 'public' AND table_type = 'BASE TABLE'
ORDER BY table_name;
```

Do not assume the application tables already exist. Do not create an alternative users table manually: UniTrack's SQLAlchemy models define its actual schema.

## 4. Existing UniTrack data model

Refer to [database models lesson](../masterclass/05-database-models.md) and the [actual model directory](https://github.com/Peyman-mxli/unitrack/tree/main/app/models).

| Area | Representative tables |
|---|---|
| Identity and presence | users, user_presence |
| Campus movements | access_logs, access_scan_pairs, scan_tokens |
| Permanent credentials | permanent_credentials, credential_replacement_requests |
| Visitors | visitor_access_requests, visitor_passes, visitor_access_logs, visitor_pass_photos |
| Registration authorization | validation_codes, validation_code_revocations |
| Account security | password_history, login_security_states, auth_attempts |
| Administrator security | admin_mfa, admin_mfa_recovery_codes, admin_audit_logs |
| Notifications | university_notices, university_notice_reads |
| Support | contact_messages, support_chat_messages, support_chat_states, support_replies, support_report_senders |
| Retained academic schema | university_classes, class_meetings, class_enrollments, class_attendance |

The prior isolated SQLite schema verification reported 30 model tables. This inventory is a reference, not evidence that those tables already exist in Supabase.

```mermaid
erDiagram
    USERS ||--o{ ACCESS_LOGS : records
    USERS ||--o| PERMANENT_CREDENTIALS : receives
    USERS ||--o{ CREDENTIAL_REPLACEMENT_REQUESTS : requests
    USERS ||--o{ PASSWORD_HISTORY : retains
    USERS ||--o| LOGIN_SECURITY_STATES : has
    USERS ||--o| ADMIN_MFA : enrolls
    VISITOR_PASSES ||--o{ VISITOR_ACCESS_LOGS : records
```

The diagram is conceptual; consult actual model constraints before making migrations.

## 5. Create and configure the dedicated project

1. Sign in at [Supabase](https://supabase.com/dashboard).
2. Use a separate UniTrack organization and the Free plan for the academic demonstration.
3. Create a project called UniTrack; leave optional GitHub schema integration disconnected for now.
4. Generate a strong database password and save it privately in a password manager.
5. Select an Americas region near Render's Oregon service where available.
6. Disable the Data API and automatic API grants; enable automatic RLS on new public tables if offered.
7. Choose standard Postgres, not the beta storage engine.
8. Click Create new project and verify the dashboard reports readiness.

These are the options selected in the developer's setup screenshots. The latest project-list inspection returned only ProTrack MX, so completion of the new project is not independently confirmed yet. Do not create a duplicate if UniTrack is already provisioning. No project identifiers or actual passwords are published here.

## 6. How Flask connects to Supabase PostgreSQL

UniTrack already has the necessary SQLAlchemy configuration and PostgreSQL driver. From the reviewed [config.py](https://github.com/Peyman-mxli/unitrack/blob/3b034260ad3487db0de4201e2e8b2c3cb487d9/config.py):

```python
DATABASE_URL = os.environ.get("DATABASE_URL")

if DATABASE_URL:
    if DATABASE_URL.startswith("postgres://"):
        DATABASE_URL = DATABASE_URL.replace("postgres://", "postgresql://", 1)
    SQLALCHEMY_DATABASE_URI = DATABASE_URL
else:
    SQLALCHEMY_DATABASE_URI = f"sqlite:///{DATABASE_PATH}"
```

The existing requirements.txt includes Flask-SQLAlchemy, SQLAlchemy and psycopg2-binary. No Supabase JavaScript client or Supabase Auth migration is necessary for the PostgreSQL connection. Configuration is evaluated when the Config class is imported; set DATABASE_URL before starting a new Python process.

### Choosing the connection method

| Mode | Typical port | Purpose |
|---|---:|---|
| Direct | 5432 | Long-lived clients and administration; normally IPv6 unless IPv4 add-on |
| Shared session pooler | 5432 | Long-lived application connections on IPv4 networks |
| Shared transaction pooler | 6543 | Short-lived/serverless transactions; session features and prepared statements may differ |

Recommended starting point: **Session pooler**, using the actual values from the project's Connect panel. It avoids assuming IPv6 availability and works with conventional SQLAlchemy sessions. Verify pooling limits and transaction semantics before scaling Gunicorn workers.

### Get the connection parameters

In the new project's dashboard, click Connect and choose Session pooler. Copy the hostname, port, username and database name from that panel. A typical illustrative URL is:

```text
postgresql://postgres.PROJECT_REF:ENCODED_PASSWORD@POOLER_HOST:5432/postgres?sslmode=require
```

PROJECT_REF, ENCODED_PASSWORD and POOLER_HOST are placeholders, not actual values. URL-reserved password characters must be percent-encoded exactly once. Use the connection details shown for the dedicated UniTrack project, not ProTrack MX. Require TLS; use verify-full with the appropriate trusted CA and hostname for stronger certificate verification when configured. sslmode=require alone encrypts the connection but is not equivalent to full hostname verification.

### Connection pooling and least privilege

SQLAlchemy's pool reuses connections; Supavisor pools server connections. Their limits interact with each Gunicorn process. Avoid large default pools or many workers until measured. Use pool_pre_ping and a small bounded pool as a proposed, tested PostgreSQL-only configuration. Do not blindly apply PostgreSQL engine settings to SQLite.

Use the project owner credentials only for authorized provisioning and administration. Before real deployment, provision a restricted runtime database role with only necessary schema/table/sequence privileges. The current factory creates tables at startup, so separating the migration owner from a restricted runtime role may require a code change to move DDL out of normal startup. Review RLS behavior under that exact role before cutover. Never grant public access simply to fix a permission error.

## 7. Safe first lab — connect without changing database records

Do not start run.py against the new database yet. The application factory creates tables and may seed an administrator. Instead use a direct read-only connection probe.

In the existing Windows PowerShell virtual environment:

```powershell
cd C:\unitrack-new
.\.venv\Scripts\python.exe -m pip show sqlalchemy psycopg2-binary
```

The following is a proposed teaching script; save it outside tracked files or as a reviewed utility with no hard-coded credentials. It prompts for the exact pooler parameters and a hidden password. Run it only against the dedicated project. No schema or rows are created.

```python
from getpass import getpass
from sqlalchemy import create_engine, text
from sqlalchemy.engine import URL

host = input("Session pooler hostname: ").strip()
username = input("Session pooler username: ").strip()
password = getpass("Database password: ")
url = URL.create(
    "postgresql+psycopg2",
    username=username,
    password=password,
    host=host,
    port=5432,
    database="postgres",
    query={"sslmode": "require", "connect_timeout": "10"},
)
engine = create_engine(url, pool_pre_ping=True)
try:
    with engine.connect() as connection:
        connection.execute(text("SET TRANSACTION READ ONLY"))
        assert connection.execute(text("SELECT 1")).scalar_one() == 1
        isolation = connection.execute(text("SHOW transaction_isolation")).scalar_one()
        print("PostgreSQL connection: OK")
        print("Transaction isolation:", isolation)
except Exception as exc:
    print("Connection failed:", type(exc).__name__)
    raise SystemExit(1)
finally:
    engine.dispose()
```

URL.create handles password escaping internally. Never print the URL or exception details that could expose credentials. Use a local interactive terminal because getpass may not conceal input in noninteractive environments. The successful expected output is PostgreSQL connection: OK and ordinarily read committed. This code has not been run against the new project. A connectivity check does not prove permissions for application DML, schema correctness, backup recoverability or concurrency behavior.

## 8. Protect the database: Data API, roles and RLS

A database login controls SQL access. A grant controls whether a role may reach a database object. Row Level Security controls which rows a non-bypass role may access. These are different layers.

Supabase's auto-generated Data API is not required for the present architecture. Keep it disabled and ensure browser clients cannot query the private university tables directly. Check automatic grants and RLS after schema provisioning. Table owners and roles with BYPASSRLS can bypass policies, so the existence of RLS alone does not secure application requests.

UniTrack's users and roles are application-level identities managed by Flask. Flask-Login sessions, password history, CSRF protection and administrator MFA remain authoritative. They do not automatically become Supabase Auth users. An auth.uid() policy will not automatically understand the custom Flask session. Do not add public permissive policies or use Supabase Auth to replace existing authentication without a separately designed migration.

### Read-only security inspection

```sql
SELECT schemaname, tablename, rowsecurity
FROM pg_tables
WHERE schemaname = 'public'
ORDER BY tablename;

SELECT schemaname, tablename, policyname, roles, cmd
FROM pg_policies
WHERE schemaname = 'public'
ORDER BY tablename, policyname;

SELECT table_name, grantee, privilege_type
FROM information_schema.role_table_grants
WHERE table_schema = 'public'
  AND grantee IN ('anon', 'authenticated', 'PUBLIC')
ORDER BY table_name, grantee, privilege_type;
```

These queries are a first review, not a complete permission audit. Inspect default privileges, function EXECUTE grants, inherited role memberships, schema permissions and exposed schemas too. Test authorization from the actual runtime role using synthetic data. Enable MFA on the Supabase account itself as an additional administrative safeguard.

### Credential distinctions

| Credential | Purpose | Location |
|---|---|---|
| DATABASE_URL / DB password | SQL network authentication | Server-side secret only |
| Flask SECRET_KEY | Session signatures, QR derivation and encrypted MFA | Preserve existing exact value privately |
| Supabase publishable key | Public client API identification | Not needed in current Flask SQL architecture |
| Supabase secret/service-role key | Privileged server API access, potentially RLS bypass | Only for authorized server storage/API adapter; never browser |
| UniTrack passwords and MFA recovery codes | End-user authentication | Protected application records and private user custody |

Changing a database password is separate from changing Flask SECRET_KEY. Preserve the latter across migration unless a coordinated credential and MFA recovery plan is required.

## 9. Migration from SQLite — preserve all existing records

Changing DATABASE_URL points Flask at a different database. It does not copy rows, photos, account IDs or passwords.

First establish the source of truth: local C:/unitrack-new/unitrack.db, any existing Render SQLite database, or another authorized backup. Do not assume local and hosted records are identical. If hosted data is inaccessible on the free service, stop and identify a supported recovery/export method before any redeployment. Never upload private records to GitHub.

Migration checklist:

- [ ] Inventory local and hosted data and obtain authorization for any real student data.
- [ ] Freeze writes or plan an explicit maintenance window.
- [ ] Securely back up each source database, private photos and required existing secret material.
- [ ] Verify a restoration in an isolated environment.
- [ ] Create the schema in a disposable PostgreSQL target using reviewed migrations.
- [ ] Map SQLite types and constraints to PostgreSQL; preserve IDs and foreign-key relationships.
- [ ] Transfer tables in dependency order using parameterized statements and transactions.
- [ ] Handle conflicts from separate sources explicitly rather than blindly merging.
- [ ] Preserve password hashes, password history, MFA ciphertext, QR credential generations, revocations and timestamps.
- [ ] Align PostgreSQL sequences after importing explicit integer IDs.
- [ ] Compare row counts, key sets, foreign keys, constraints and representative values without exposing personal data.
- [ ] Test administrator login, MFA, old permanent credentials, visitor access, notices and concurrent operations.
- [ ] Prepare a rollback plan that protects writes made after cutover.

Do not paste SQLite .dump output directly into the PostgreSQL SQL Editor; dialects differ. Do not run db.create_all() as a substitute for migration or drop existing tables to fix differences. For an existing target schema, use reviewed Alembic/Flask-Migrate revisions; test backup and rollback before applying. Database migration is a separate engineering task, not implemented by this guide.

If two environments used different signing keys, preserving IDs alone is not enough to guarantee all existing credentials survive. Resolve that conflict deliberately.

## 10. Durable private photographs with Supabase Storage

PostgreSQL stores structured rows, including photo references. Supabase Storage stores binary objects. The current [profile photo service](https://github.com/Peyman-mxli/unitrack/blob/main/app/services/profile_photo_service.py) validates image types and size, re-encodes images and writes private local files. Visitor photo handling also needs to be checked.

The proposed future adapter would:

1. Authenticate a request through Flask and check the account/visitor owner or authorized administrator.
2. Validate the input and strip metadata using the existing converter.
3. Upload the processed bytes to a private bucket such as unitrack-photos using a restricted server-side credential where possible.
4. Store an opaque object key in the database, not a public permanent URL.
5. Serve authorized downloads through Flask or short-lived signed URLs after permission checks.
6. Roll back or clean up newly uploaded objects when the database transaction fails.
7. Preserve old files until references and migration verification succeed.

```mermaid
sequenceDiagram
    participant B as Browser
    participant F as Flask
    participant D as PostgreSQL
    participant S as Private Storage
    B->>F: Authenticated photo upload
    F->>F: Authorize and validate image
    F->>S: Upload re-encoded object
    F->>D: Commit private object reference
    F-->>B: Result
```

Database and object storage are separate transaction domains; compensate for partial failure and verify orphan cleanup. Private buckets and storage access policies must be tested independently. Privileged server keys can bypass RLS, so Flask must still enforce authorization. Do not expose buckets publicly or place secrets in frontend JavaScript. Storage file backups need a separate process; a PostgreSQL dump contains metadata but not the actual stored image bytes.

This adapter has not been implemented. Creating a bucket alone will not redirect UniTrack's existing filesystem writes.

## 11. PostgreSQL compatibility and security testing

The verified local 110-test UT-006 suite ran against isolated SQLite. The source test fixture explicitly sets a temporary SQLite DATABASE_URL; changing the Windows environment to a Supabase URL will not turn that suite into a PostgreSQL test. Never aim existing cleanup/seeding tests at the production database.

UT-003 concurrent access scans, UT-004 visitor approval and UT-005 atomic account/IP rate limits require particular PostgreSQL verification. UT-005's current limiter contains a PostgreSQL path requiring READ COMMITTED and a self-conflicting table lock; its throughput and contention remain unverified. Test transaction rollback and row locking using independent database sessions. UT-006 synthetic cryptographic tests verify same-key continuity but not an actual hosted migration.

| Test area | Expected acceptance |
|---|---|
| Schema | All required tables, types and constraints present |
| Credentials | Original IDs, QR/manual codes and MFA work under preserved key |
| Authentication | Lockout counters, one-use approval, generic errors, sessions and CSRF |
| Concurrency | No duplicate open visits or passes; committed counts correct |
| Rate limiting | Configured limit holds across workers; errors fail closed |
| Security | No unauthorized direct API access; restricted runtime role verified |
| Photos | Unauthorized fetch denied; file bytes persist across redeploy |
| Recovery | Database and object backups restored successfully |
| Persistence | Synthetic record survives service restart |
| Performance | Connection limits, response times and contention acceptable |

Create a separate disposable PostgreSQL test configuration and explicitly gated test suite. Do not run destructive tests on production. Record engine/version, exact commit, pass/fail output, warnings and limitations before claiming PostgreSQL support.

## 12. Connect Render only after the migration gate

The existing Render service already tracks GitHub main. On the observed dashboard, I verified build command pip install -r requirements.txt and start command gunicorn run:app; I changed Auto-Deploy from On Commit to After CI Checks Pass through the dashboard with guided steps. The latter controls code-triggered deployment and does not guarantee that changing environment variables cannot trigger a redeploy.

Only after the safe connectivity probe, schema/migration verification, storage plan, MFA readiness and backup checks:

1. Open Render > unitrack > Environment.
2. Add DATABASE_URL using the actual verified session-pooler URI, with TLS parameters. Keep it hidden.
3. Preserve the existing SECRET_KEY exactly; do not replace it with the database password.
4. Review UNITRACK_ENV=production, FLASK_DEBUG=False, correct APP_BASE_URL and other approved settings.
5. Select the supported save/deploy action only during the approved cutover window.
6. Monitor Render logs and confirm the intended source revision and database connection.
7. Test synthetic users and authorization; confirm a restart does not erase test records.
8. Verify actual durable photo storage separately. Record release evidence and maintain rollback capability.

Never point production at an empty database unless the owner explicitly decides to start with an empty dataset. If the database is unavailable, report the failure; do not silently fall back to a new SQLite database. No DATABASE_URL has been set or live deployment performed in this documentation task.

## 13. Free plan, operations and backups

Supabase Free is useful for education and a controlled prototype. Current published allowances include 500 MB database size and 1 GB file storage; consult the pricing page for other limits and changes. Low-activity free projects may be paused after about seven days. Free projects need independently maintained exports; do not assume downloadable automated backups or paid recovery features are included.

Keep encrypted off-site database backups, separate object exports, and the necessary secret/key recovery information protected. Use a reviewed pg_dump or supported Supabase CLI database dump procedure after confirming the current CLI version and connection options. Prefer a password prompt or securely configured password file rather than putting a password in a terminal command, shell history or Git. Test restoration in an isolated project; a backup that has never been restored is not adequate recovery evidence. Monitor storage quotas, connections, query latency, logs, project status and security advisors.

For real university identity and access data, review institutional approval, privacy, retention, regional storage, access logging, incident response and availability requirements before production use. Free hosting is not a guarantee of continuous availability or suitability for official gate security. No paid services are required for the teaching lab; do not upgrade or create extra resources without authorization.

## 14. Troubleshooting

| Problem | Investigation |
|---|---|
| IPv6/direct host unreachable | Verify actual dashboard connection info; use IPv4 session pooler |
| Password authentication failed | Verify project, username and password privately; check encoding |
| URL parsing error | Use URL.create or correct percent encoding; never double-encode |
| TLS failure | Inspect SSL mode, trusted CA and hostname; do not disable encryption |
| Permission denied | Check runtime grants and RLS; do not grant broad public access |
| Missing tables | Inspect schema and run reviewed migrations only against intended target |
| Duplicate primary key after migration | Check imported IDs and sequence alignment |
| Too many connections | Review Gunicorn workers, SQLAlchemy pool and Supavisor limits |
| Deadlock / lock timeout | Inspect transactions and retry strategy; test concurrency in staging |
| Empty users after deploy | Confirm correct database and migration; stop changes before recovery |
| Old QR or MFA invalid | Check exact retained key and migrated credential records |
| Missing photos | Verify object migration, adapter and private permissions |
| Project paused | Inspect Supabase dashboard and restore access according to plan |
| Render build/start failure | Inspect redacted logs, environment configuration and exact release |

## 15. Practical exercises and review questions

1. Draw the difference between GitHub source code, Render application hosting and Supabase database hosting.
2. Identify the actual DATABASE_URL selection logic in config.py.
3. Run SELECT 1 using the safe connection probe and record only success/failure.
4. Inspect schema names and grants in a disposable database; explain why RLS alone does not control table access.
5. Design a synthetic SQLite-to-PostgreSQL migration with row-count and sequence verification.
6. Design a private photo retrieval test for owner, unrelated user and authorized administrator.
7. Draft a recovery checklist for a failed redeploy without changing any live credentials.

**Q: Do we need Supabase Auth to connect Flask?** No. PostgreSQL credentials authenticate the backend connection; UniTrack manages users independently.

**Q: Does connecting DATABASE_URL migrate existing data?** No. Schema creation and data transfer are separate operations.

**Q: Is a database password the same as SECRET_KEY?** No. One authenticates to PostgreSQL; the other protects UniTrack cryptographic operations.

**Q: Why select Session pooler?** It supports long-lived PostgreSQL sessions over IPv4; verify the actual project's connectivity and limits.

**Q: Does a private Storage bucket automatically authorize Flask users?** No. The backend must check permissions and issue authorized access.

**Q: Why not disable RLS to fix errors?** Identify the missing grants or intended policies first. A privileged connection can bypass RLS; public API exposure requires explicit protection.

**Q: Are 110 passing SQLite tests proof that PostgreSQL works?** No. Cross-engine and real deployment tests are required.

**Q: Does Supabase guarantee no data loss?** No. Persistence reduces dependence on Render's filesystem; backups, tested restore and availability planning remain essential.

## 16. Official references

Platform instructions checked against current Supabase documentation and the 30 November 2026 changelog; operational details may change.

- [Supabase documentation](https://supabase.com/docs)
- [Changelog](https://supabase.com/changelog)
- [Database overview](https://supabase.com/docs/guides/database/overview)
- [Connect to PostgreSQL](https://supabase.com/docs/guides/database/connecting-to-postgres)
- [Connection pooling and limits](https://supabase.com/docs/guides/database/connecting-to-postgres/pooling-and-limits)
- [SQLAlchemy with Supabase](https://supabase.com/kb/troubleshooting/using-sqlalchemy-with-supabase-FUqebT)
- [SSL enforcement](https://supabase.com/docs/guides/platform/ssl-enforcement)
- [Securing the Data API](https://supabase.com/docs/guides/api/securing-your-api)
- [Row Level Security](https://supabase.com/docs/guides/database/postgres/row-level-security)
- [Storage](https://supabase.com/docs/guides/storage)
- [Storage access control](https://supabase.com/docs/guides/storage/security/access-control)
- [Database backups](https://supabase.com/docs/guides/platform/backups)
- [Free project pausing](https://supabase.com/docs/guides/platform/free-project-pausing)
- [Production checklist](https://supabase.com/docs/guides/deployment/going-into-prod)
- [Pricing](https://supabase.com/pricing)
- [SQLAlchemy documentation](https://docs.sqlalchemy.org/en/20/)
- [PostgreSQL documentation](https://www.postgresql.org/docs/current/)
- [UniTrack Render deployment guide](RENDER-DEPLOYMENT-GUIDE.md)

## 17. Project integration status

| Milestone | Status |
|---|---|
| GitHub and Render connection | Verified from supplied dashboard screenshots |
| Render auto-deploy after CI checks | Verified from supplied dashboard screenshot |
| Dedicated Supabase setup form | Prepared; actual new project readiness not confirmed |
| Supabase documentation | Completed |
| Read-only PostgreSQL connection probe | Pending |
| Backup and SQLite migration | Pending |
| PostgreSQL compatibility suite | Pending |
| Private photo storage adapter | Pending |
| Render DATABASE_URL cutover | Pending |
| Live persistence and restore verification | Pending |

This document is deliberately separate from UT-006 and the production deployment. It contains proposed integration and migration procedures, not fabricated execution evidence. No live secret, database, project, photo or hosting configuration was changed by writing this guide.
