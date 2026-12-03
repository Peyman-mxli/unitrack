# PostgreSQL compatibility investigation — bootstrap and regression evidence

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

## Targeted regression gate — verified

`tests/run_postgresql_regressions.py` reuses fifteen existing regression methods in `tests/test_unitrack.py` with a separate PostgreSQL fixture. It exercises four UT-003 concurrent scan checks, two UT-004 atomic approval checks, and nine UT-005 authentication and IP-rate-limit checks. It creates a unique local synthetic database for each run and leaves it available for inspection. It refuses an existing DATABASE_URL or hosted environment, uses a generated test-only signing key and removes mail credentials from its process. It never drops or targets the original database, bootstrap database or Supabase project. No runtime application code or ordinary SQLite test fixture was modified.

```powershell
python tests/run_postgresql_regressions.py
```

### Verified execution — December 1, 2026

Source revision: [ff14daa](https://github.com/Peyman-mxli/unitrack/commit/ff14daaf6beb897200707a4376defd1e19633716).

I ran the fifteen existing regression cases on PostgreSQL 17.12 using the separate synthetic database `unitrack_pg_regression_af2fd72e44d75b1e`. The reported unittest summary was:

```text
Ran 15 tests in 22.373s

OK
```

| Investigation | Verified cases | Result |
|---|---:|---|
| UT-003 concurrent permanent and visitor check-in/checkout | 4 | PASS |
| UT-004 approval rollback and concurrent approval | 2 | PASS |
| UT-005 account counters, unlock tokens, concurrent lock transition, expired lock and IP rate limiting | 9 | PASS |

The final case deliberately simulated a failed rate-limit reservation and emitted the expected warning `Authentication rate limiter unavailable.` The final unittest status was OK, so this warning is not an unexpected regression. One pasted per-test line (permanent checkout) was malformed; the reported final summary confirms the aggregate 15-test successful run. No unexpected failures were reported. Combined with the five bootstrap checks, this gives 20 successful checks across the two gates.

## Broad PostgreSQL regression gate — verified

The opt-in `--all` mode selects 108 of the 110 existing test methods, excluding two SQLite-specific database-health tests. The full run includes tests that write synthetic photos, so it must run in a disposable clean Git worktree, not the working installation. The runner rejects a checkout containing local database, recovery, key or private upload paths, creates a new local synthetic PostgreSQL database and supplies a test-only secret. It does not copy real records or connect to Supabase.

From the original PowerShell terminal (retain the test password variable):

```powershell
git pull --ff-only origin test/postgresql-compatibility
$pgWorktree = Join-Path $env:TEMP ("unitrack-pg-suite-" + [guid]::NewGuid().ToString("N"))
git worktree add --detach $pgWorktree HEAD
if ($LASTEXITCODE -ne 0) { throw "Test worktree creation failed" }
Push-Location $pgWorktree
try {
    & C:\unitrack-new\.venv\Scripts\python.exe tests\run_postgresql_regressions.py --all
} finally {
    Pop-Location
}
```

The worktree and synthetic database are retained for inspection. No production migration, storage adapter or hosted database recovery is implied by passing the regression tests. Record actual results before claiming broader compatibility. The existing SQLite suite remains unchanged.

## Verified broad suite result — December 1, 2026

I executed the broad PostgreSQL regression procedure using the runner introduced at [5ba6209](https://github.com/Peyman-mxli/unitrack/commit/5ba62098e55af1582f16cd9d92f14bf194e2b0ab). The supplied terminal summary was:

```text
----------------------------------------------------------------------
Ran 108 tests in 78.400s

OK
Synthetic database retained for inspection: unitrack_pg_regression_d6fe05b06e513a66
```

| Gate | Reported result | Duration |
|---|---|---|
| SQLite baseline (UT-006) | 110/110 | 63.588 s |
| PostgreSQL bootstrap | 5/5 checks | Not supplied |
| PostgreSQL targeted regressions | 15/15 | 22.373 s |
| PostgreSQL broad regressions | 108/108 | 78.400 s |

The broad PostgreSQL gate selects 108 of the 110 original test methods, excluding the two SQLite-specific database-health cases. The 15 targeted cases are included in the 108; these are repeated executions, not 123 distinct regression methods. The local execution summary reports OK. The complete per-case log and exact local HEAD for the broad run were not supplied separately; this record does not invent them. Several existing security configuration tests intercept factory initialization rather than exercising an actual hosted server.

The result supports application compatibility with the tested local PostgreSQL 17.12 environment, not verification of all possible database workloads, a cloud deployment, actual record migration or storage durability. The runtime source and original SQLite test suite were unchanged in this investigation.

## Next migration gate — pending

Before copying any real university data, validate the saved SQLite snapshot against the current models, review foreign-key warnings, verify recovery files and referenced photographs, and obtain a consistent fresh backup before cutover. Rehearse the transfer with synthetic data first, including explicit primary keys, foreign keys, timestamp/boolean types, transaction rollback and sequence advancement. Resolve the source-of-truth decision for separate hosted records and the mismatch between local and hosted cryptographic keys before approving production cutover. No real migration, key rotation, Supabase schema change, or Render deployment is authorized by these test results.

## Verified SQLite recovery schema audit — December 1, 2026

I synchronized revision `0b98e9f` and ran the existing database-health utility against the saved recovery snapshot using `--schema --strict`. The actual supplied output confirmed:

```text
SQLite integrity: OK
Schema audit: 30 existing tables; 30 model tables.
Schema check passed: all expected tables and columns exist.
```

No foreign-key warning appeared in the supplied output. This audit compares model tables and expected columns, not all PostgreSQL constraints or all recovery file bytes. The utility reports selected table counts rather than the full inventory. No data was changed.

### Byte-level recovery verification — passed

`scripts/verify_recovery_backup.py` compares the recovery SQLite snapshot with its original backup, the private signing-key copy with the original local key, and all private photo files by relative path and SHA-256 digest. It checks SQLite integrity and foreign-key violations and audits user and visitor photo references without printing filenames, hashes, secret values or user records. Legacy photos are flagged for separate recovery, not silently copied. The checks are read-only; the runner never initializes Flask or connects to a network database.

The comparison is against the saved snapshot, not the current live SQLite file, which may have changed since administrator login. A passing result does not establish online Render record availability, cloud storage durability or key compatibility. The next engineering stage is a synthetic migration rehearsal before transferring any real data.

### Verified recovery result — December 1, 2026

Source revision: [ee4a475](https://github.com/Peyman-mxli/unitrack/commit/ee4a4759e8b45b97edad5367c0c50ea368875166). I executed the private recovery verification and obtained:

```text
Snapshot byte-for-byte match: True
Local secret backup byte-for-byte match: True
Private photo files in recovery: 13
Private photo inventory and content match: True
SQLite integrity: OK
Foreign-key violations: 0
Tables: 30
Total records: 144
Database photo references: 8
Missing private recovery references: 0
Legacy photo references requiring separate backup: 0
Missing legacy source references: 0
Unrecognized photo references: 0
Recovery verification: PASS
```

The recovery snapshot, secret-key copy and all 13 private files match their local originals. Eight database photo references were checked, with no missing or unrecognized references. No sensitive values or filenames are published. This is a byte-level recovery audit, not a full application restore drill. The backup is not encrypted by the copy procedure and should be stored securely. A fresh consistent backup is required before cutover if the local application has changed since this snapshot.

## Synthetic migration rehearsal — verified

`scripts/rehearse_postgres_migration.py` creates a temporary synthetic SQLite database from the actual 30 model tables and a unique PostgreSQL database in the existing local Docker container. It never opens the real database or key file and does not connect to Supabase. The rehearsal transfers a small representative fixture across the complete table inventory using typed SQLAlchemy values and foreign-key dependency order. It deliberately injects a late failure to verify transaction rollback, compares every copied row and column after commit, aligns populated serial sequences, tests foreign-key rejection and inserts a new synthetic user to confirm ID advancement. No actual production transfer is implemented or authorized by this rehearsal.

```powershell
python scripts/rehearse_postgres_migration.py
```

### Verified migration rehearsal — December 1, 2026

I synchronized revision [eeb37be](https://github.com/Peyman-mxli/unitrack/commit/eeb37bed2cda91294edecde8460edae006276ad9) and executed the rehearsal. Actual terminal evidence:

```text
Synthetic migration target: unitrack_pg_migration_6c81c3dc16a871c1
PASS: 30-table synthetic SQLite and PostgreSQL schemas
PASS: entire transfer rolls back on injected failure
PASS: all 30 table counts and typed row values match after commit
PASS: sequence alignment for populated generated IDs: 5
PASS: PostgreSQL rejects invalid foreign key
PASS: new generated user ID advances beyond imported IDs
Synthetic migration rehearsal: PASS
Synthetic target retained for inspection: unitrack_pg_migration_6c81c3dc16a871c1
```

All six reported checks passed. The fixture populates representative identity, security, access and visitor tables; empty tables are checked for schema and empty-row equality. Five populated generated-ID sequences were aligned. No real records, photos or secrets were transferred. The migration rehearsal was local; it does not establish production cloud migration readiness.

## Continuation checkpoint

- Current working branch: `test/postgresql-compatibility`, based on unmerged UT-006.
- Last verified execution revision: `eeb37be`.
- Completed: Supabase connectivity, Docker PostgreSQL 17.12, SQLite backup and strict schema audit, private recovery verification (30 tables, 144 records, 13 files, 8 photo references, no foreign-key violations), bootstrap 5/5, targeted 15/15, broad 108/108, synthetic migration rehearsal 6/6.
- Next: design a restricted, opt-in local migration rehearsal using the verified private recovery snapshot; validate all actual row values and key relationships, sequence advancement and restored application behavior with the existing local key, including MFA and QR continuity. Do not publish any real data or secrets.
- Before cloud cutover: resolve separate hosted records and mismatched signing keys, obtain a fresh consistent recovery backup, verify dedicated Supabase database configuration and least-privilege access, implement and test private photo storage, validate hosted administrator access and recovery, and coordinate reviewed deployment.
- Preserve original SQLite, recovery files, original keys, and untracked MainPage.png. Do not change Render environment, merge branches or write to the live Supabase project before approval and readiness checks.


## Actual private recovery migration — verified December 1, 2026

I synchronized revision [23cefa6](https://github.com/Peyman-mxli/unitrack/commit/23cefa689b07daec4a2dac7987f619003d2d7448) and ran `scripts/rehearse_recovery_migration.py` against the verified private recovery snapshot in the original Windows installation. The script refused non-loopback Docker bindings, opened the snapshot read-only, compared source/target schemas and key definitions, transferred typed records in a transaction, checked the committed values, and verified generated sequence advancement above imported IDs and any SQLite high-water marks.

Actual terminal output (local database identifier only):

```text
PASS: local Docker loopback-only port verified
PASS: verified recovery snapshot integrity and zero foreign-key violations
PASS: source inventory: 30 tables, 144 records and matching key definitions
Private local target: unitrack_pg_recovery_8c73ee3db4efdf11
PASS: PostgreSQL schema, primary/foreign key definitions and validated constraints
PASS: all 30 table counts and 144 typed rows match after commit
PASS: generated sequences checked above imported IDs and SQLite high-water marks: 22
PASS: recovery snapshot bytes unchanged
Actual recovery database migration: PASS
Administrator login, MFA, QR and photograph continuity are separate pending checks.
```

All seven reported checks passed. The target is a private local rehearsal database, not a synthetic fixture or a production database. I retained it for continuity checks. The sequence test consumes a generated value per sequence; no additional user rows are inserted by that test. The result does not verify application login, authenticator compatibility, QR resolution, photograph serving, or production readiness. Keep the database and backups private; do not export them to GitHub or expose the Docker port. No production database, application configuration, or deployment was changed.

### Updated continuation checkpoint

- Verified database transfer: 30/30 tables, 144/144 records, 22 generated sequences, zero source foreign-key violations, original snapshot unchanged.
- Next: verify existing administrator credentials, MFA and permanent QR continuity using the preserved key; check private photo references and restored application behavior in isolation.
- Local and hosted key reconciliation, hosted record inventory, private Supabase Storage, fresh cutover backup, least-privilege verification and production deployment remain pending. UT-006 and this branch remain unmerged.

## Read-only restored credential continuity — December 1, 2026

I synchronized revision [e41dd74](https://github.com/Peyman-mxli/unitrack/commit/e41dd74318d6a8be513a214f35b21029aa8a1a2e) and ran `scripts/verify_recovery_credentials.py` against the isolated local recovery database. I entered my existing administrator credentials privately in the terminal. The sanitized execution evidence was:

```text
PASS: preserved local key matches recovery copy
PASS: isolated read-only target, 144 records, six users, two administrators
PASS: restored MFA secrets decrypt and generate valid-format TOTP; records: 1 ; enabled: 0
PASS: permanent QR/code continuity; active: 6 ; inactive rejected: 0
PASS: existing administrator password matches restored hash
PENDING: selected administrator has no enabled MFA; no authenticator proof
```

The existing administrator password, preserved key, and six active permanent QR/code credentials passed their respective checks. One encrypted MFA record was successfully decrypted, but no MFA enrollment was enabled in the snapshot. Consequently, live authenticator verification was not exercised; the script intentionally reports pending rather than claiming a full pass. No existing accounts were modified, no counters or recovery codes were consumed, and no secret values were published. Full application login, MFA enrollment/enforcement and private photograph serving remain pending. Use a separate local rehearsal copy for write-producing application tests and preserve the verified recovery target. No hosted changes or production migration were authorized.

## Restored application rehearsal — December 1, 2026

I executed the isolated application rehearsal at [6ebc023](https://github.com/Peyman-mxli/unitrack/commit/6ebc023cfb52551509346c8cf28fb78f09b0a2c9). The script created a separate private PostgreSQL clone. I supplied my existing administrator credentials privately; the actual output, excluding credential prompts, was:

```text
Private application test clone: unitrack_pg_appcheck_4c16250c8620a29b
PASS: full application booted on isolated clone; 30 tables, 144 records
PASS: actual browser login route established restored administrator session
PASS: mandatory MFA enrollment and protected dashboard access on clone
PASS: fresh login requires MFA and used TOTP is rejected
PASS: fresh in-process TOTP accepted; protected dashboard accessible
FAIL: private profile photograph - Private photograph cache headers missing
```

The application startup, real login route, mandatory enrollment, protected dashboard, and automated MFA replay/verification passed. The photograph response passed the authenticated status and byte-equality assertions before failing the cache-policy assertion. The selected photograph endpoint's anonymous access check also passed earlier in the script. Physical authenticator enrollment was not tested. The overall application rehearsal remains failed pending a successful rerun.

### Newly discovered cache-policy defect

I traced the failure to the global `add_web_security_headers` after-request handler, which overwrote the photograph endpoint's `private, no-store, max-age=0` with `no-store, max-age=0`. The previous tests required only `no-store`, so they did not detect the missing `private` directive. This is a confirmed header-policy inconsistency, not evidence that a cache stored or disclosed an image; `no-store` remained present in the source policy.

I strengthened the existing profile, legacy profile and visitor photograph regression assertions to require `private`, `no-store`, and `max-age=0` ([c70547b](https://github.com/Peyman-mxli/unitrack/commit/c70547bf05172bc7f677d9ee1c9060e3a6a0861e)). I changed the central dynamic-response policy to enforce all three directives without changing the static path cache policy ([b492a10](https://github.com/Peyman-mxli/unitrack/commit/b492a10677ea18d0090eaa3e36df3da3b0dd61de)). The fix and strengthened tests are committed but their post-fix execution results are not yet verified. Rerun the private application rehearsal and synthetic regressions before closing the defect. Preserve the original verified recovery target and all rehearsal clones. No hosted services were modified.

### Post-fix restored application rehearsal — PASS, December 1, 2026

I synchronized revision [af5efb1](https://github.com/Peyman-mxli/unitrack/commit/af5efb1159526dbd29c127c0e824f1a848c86ae4) and reran the same recovery application script against a new private local clone of the verified recovery database. I supplied my existing administrator credentials privately. Actual terminal evidence, excluding credential prompts:

```text
Private application test clone: unitrack_pg_appcheck_d87bed0b7f0605d4
PASS: full application booted on isolated clone; 30 tables, 144 records
PASS: actual browser login route established restored administrator session
PASS: mandatory MFA enrollment and protected dashboard access on clone
PASS: fresh login requires MFA and used TOTP is rejected
PASS: fresh in-process TOTP accepted; protected dashboard accessible
PASS: anonymous photo access denied; authenticated photo bytes and headers verified
Local application login and automated MFA rehearsal: PASS
Physical authenticator enrollment and other user/visitor photograph serving remain separate.
```

All six reported checks passed, including the previously failed private photograph cache-policy assertion. I verified the corrected policy through the actual authenticated application response, not only through source inspection. The photo-byte comparison, anonymous access denial, and automated MFA gates passed again. This verifies the fix for the tested restored account; strengthened synthetic profile, legacy profile and visitor photograph regression assertions still need execution before closing the defect. The previous 108/108 PostgreSQL and 110/110 SQLite results predate the cache-policy change.

Next: rerun the broad PostgreSQL suite in a clean disposable worktree with synthetic data, followed by the SQLite regression suite. Retain all existing databases, recovery files and clones. Physical authenticator enrollment, other real user/visitor photo serving, private cloud storage, hosted key/record reconciliation and production cutover remain pending. No production changes or branch merges were made.

### Post-fix broad PostgreSQL regression — PASS, December 1, 2026

After the successful recovery application rerun, I executed the broad PostgreSQL regression suite in a separate synthetic test environment. The supplied terminal summary was:

```text
----------------------------------------------------------------------
Ran 108 tests in 78.467s

OK
Synthetic database retained for inspection: unitrack_pg_regression_23c1f03a3c4f6623
```

The post-fix suite reported 108/108 successful tests, compared with 108/108 in 78.400 seconds before the cache-policy change. The run used the existing broad PostgreSQL procedure, which includes the strengthened profile, legacy profile and visitor photograph assertions and excludes the two SQLite-specific database-health tests. The exact local HEAD and per-test log were not included in the supplied summary; I record the actual aggregate output without inventing them. No unexpected regression was reported.

The remaining regression gate is the full SQLite suite (110 existing tests) in a separate clean worktree with synthetic fixtures. Preserve the working installation and all existing recovery databases. The local recovery rehearsal is successful for the exercised application paths, but physical authenticator enrollment, other real photo-serving paths, hosted key and record reconciliation, private cloud storage, and production deployment remain separate tasks.

### Post-fix SQLite regression — PASS, December 1, 2026

I ran the complete existing SQLite regression suite after the cache-policy correction. The supplied terminal summary was:

```text
Ran 110 tests in 63.523s

OK
```

| Regression gate | Passed | Duration |
|---|---:|---:|
| SQLite | 110/110 | 63.523 seconds |
| PostgreSQL | 108/108 | 78.467 seconds |

The two post-fix suites report 218 successful test executions with no failures; the suites overlap and this is not a count of distinct test cases. The actual recovery application rehearsal also passed all six reported checks. The exact SQLite execution revision and per-test logs were not included in the supplied terminal summary.

I consider the missing private cache directive defect resolved and verified for the tested development paths. The corrected dynamic-response policy, strengthened profile/legacy/visitor photo regression assertions and before/after recovery evidence are recorded above. This does not claim a production deployment or exhaustive verification of every real photograph.

Next: complete the local recovery photograph reference/content audit and remaining real photograph-serving checks. Physical authenticator enrollment on the original accounts, hosted record/key reconciliation, private Supabase storage, fresh cutover backup, database least-privilege checks and production deployment remain pending. Do not merge UT-006 or this development branch, change hosted configuration, or delete any recovery material or rehearsal databases.

### Full local recovery photograph verification — PASS, December 1, 2026

I ran `scripts/verify_recovery_photos.py` from the synchronized development branch, using the verified private recovery database as the template for a separate local application clone. Actual sanitized terminal evidence:

```text
PASS: 13 recovered photograph files match local originals and decode
Private photo test clone: unitrack_pg_photocheck_855ac3378c99699d
PASS: eight migrated references resolve; profile: 6 ; visitor: 2 ; distinct files: 8
Unreferenced recovery files retained: 5
PASS: profile photo route; served: 6 ; ineligible blocked: 0
PASS: visitor photos served to verified admin: 2 ; eligible linked non-admin: 0 ; ineligible linked blocked: 0
PASS: anonymous, pre-MFA administrator and unrelated non-admin requests denied
PASS: all recovery photograph files unchanged
Local recovery photograph verification: PASS
Authorization used constructed test sessions; physical authenticator enrollment remains separate.
```

I verified all 13 backed-up images against the original local files and checked decoding, all eight migrated references, six profile responses, two administrator-authorized visitor responses, private cache directives and applicable access denials. The five unreferenced files were preserved, not deleted or assumed unnecessary. The test used constructed sessions on a separate private clone, so it did not exercise password authentication or physical authenticator enrollment; these are distinct from the previously successful actual application login and automated MFA rehearsal. No eligible linked non-admin visitor or ineligible account with a referenced profile photo was present in the snapshot, so those specific branches were not exercised with actual restored records. Synthetic regression evidence remains separately documented.

The local recovery data transfer, credential verification, restored application rehearsal, photograph checks and post-fix regression suites are successful within the tested scope. Before cutover I must reconcile the local and hosted keys and records without changing either, confirm how the hosted database and photographs can be inventoried and backed up, then implement and verify private cloud storage with synthetic fixtures. Physical authenticator enrollment, fresh consistent cutover backup, least-privilege verification and production approval remain pending. No production migration, deployment, branch merge or private data upload was performed.

## Step 23 — Read-only Render production inventory, December 1, 2026

I confirmed the intended Render workspace and inspected the existing UniTrack service without making changes. The service is on the Free Python web-service plan, tracks GitHub `main`, uses automatic deployment after checks pass, and reported live commit [3b03426](https://github.com/Peyman-mxli/unitrack/commit/3b034260ad3487db0de4201e2e8e8b2c3cb487d9). The build command is `pip install -r requirements.txt` and the start command is `gunicorn run:app`. No Render-managed PostgreSQL instances were found in the confirmed workspace.

I inspected the Environment page, which displayed only the masked `SECRET_KEY` variable and no linked environment groups. No `DATABASE_URL`, `UNITRACK_ENV`, `UNITRACK_REQUIRE_ADMIN_MFA`, `UNITRACK_INITIAL_ADMIN_PASSWORD` or SMTP credentials were listed. The deployed configuration falls back to the local SQLite path when DATABASE_URL is absent. This establishes the expected backend from configuration, not a direct runtime database inspection.

Render's [Free service documentation](https://render.com/docs/free) and [shell access documentation](https://render.com/docs/ssh) describe the ephemeral filesystem, loss of local database/upload changes on restart, redeployment or idle spin-down, and lack of shell/SSH on the Free plan. I must not trigger a redeploy, restart or plan change as a recovery mechanism. The inspected admin/credential route files at the deployed revision do not contain a dedicated database backup/export route. A read-only inventory through the existing authenticated UI can establish visible account, access and visitor information if administrator access is available, but cannot replace a complete database/photo backup.

The local and hosted signing keys were previously found unequal; neither was changed. The current hosted record inventory, availability of a complete hosted backup, and source-of-truth decision remain unresolved. Preserve the local verified recovery dataset, do not expose keys or private information, and obtain an explicit data ownership/cutover decision before any deployment or live database change. Continue to use the development branch only.

### Hosted administrator access gate — blocked, December 1, 2026

I attempted to sign in to the live Render service with the administrator account. The supplied screenshot shows the functioning login page and the generic error `Invalid login credentials`. The local administrator password and recovered PostgreSQL application login had previously passed. The hosted authentication response deliberately does not distinguish missing, inactive, locked or incorrect-password accounts.

Read-only Render event inspection showed two successful deployments ending on December 1 at 04:54:00 and 04:54:51 UTC (November 30 at 20:54 local Pacific time). The currently deployed administrator seed service returns without creating an administrator if the account is absent and UNITRACK_INITIAL_ADMIN_PASSWORD is unset. That variable is not listed in the supplied Render environment inventory. An empty ephemeral SQLite installation with no administrator seed is therefore a plausible explanation, not a proven diagnosis. Neither the actual hosted row counts nor loss of records could be verified.

Hosted account access and full hosted backup remain blocked. Before any cutover I must determine whether any unique real records were entered exclusively on Render, identify a supported recovery route if needed, and obtain explicit approval of the source of truth. Do not repeat login attempts, reset credentials, add seed variables, rotate either signing key, restart or redeploy to diagnose this failure. Continue non-production development without risking hosted records. No production changes were made.

### Source-of-truth decision deferred — December 1, 2026

I could not confirm whether the live Render installation contains unique important records. I therefore treat the hosted dataset as potentially valuable and leave the source-of-truth decision open. The verified local recovery is a candidate migration source, not an authorized replacement for the hosted database.

The next recovery action is to ask Render Support whether a supported read-only inventory or secure export of the existing ephemeral SQLite database and private uploads is possible without modifying, upgrading, restarting or redeploying the service. Render's published [filesystem](https://render.com/docs/disks) and [SSH](https://render.com/docs/ssh) limitations mean that recovery cannot be guaranteed. No support request or hosted export has yet been completed as part of this checkpoint.

Independent synthetic private-storage development and tests may proceed on the unmerged development branch, without real hosted data or production changes. The production cutover remains blocked until hosted recovery possibilities and data ownership are reviewed and an explicit migration decision is made.

### Source-of-truth clarification — December 1, 2026

After reconsidering the hosted installation, I confirmed from my recollection that there are no important additional records on Render and declined to pursue the support-assisted recovery request. I designate the verified local UniTrack database as the proposed authoritative migration source. This is my assessment of data ownership, not a direct inspection or proof that the hosted SQLite database is empty. The hosted inventory remains unverified.

Proceed with private storage implementation and synthetic verification on the development branch. Preserve the local database, recovery files, keys and rehearsal databases. Before production cutover, obtain a fresh consistent local backup, review the difference between the local and hosted signing keys, validate the dedicated cloud database and storage configuration, and obtain explicit approval for the live migration. No hosted records, environment variables, deployments or keys were changed.

## Step 24 — Dedicated private Supabase Storage setup, December 1, 2026

I verified the separate UniTrack organization and project (Free, us-east-2) through the dashboard. I created the private `unitrack-photos` bucket with a 5 MiB limit and JPEG-only uploads. No real photographs were uploaded. The policy screen displayed no bucket policies and no other policies on storage.objects or storage.buckets.

I executed two read-only SQL snippets through the UniTrack SQL Editor:

- UT-024 - Private Storage Security Verification: storage.buckets and storage.objects both reported rowsecurity=true.
- UT-024 - Private Bucket Configuration Audit: id=unitrack-photos, name=unitrack-photos, public=false, file_size_limit=5242880, allowed_mime_types=["image/jpeg"], total_objects=0.

These results verify configuration, not actual end-to-end access denial or storage durability. UniTrack's Flask authentication remains authoritative; do not grant browser access through broad RLS policies. A privileged backend API credential bypasses RLS, so it must remain server-side, and the backend must authorize every photo operation. The next gate is a generated JPEG upload/download/access-denial/cleanup rehearsal using only synthetic bytes. The connected Supabase integration listed ProTrack MX only, so the UniTrack dashboard and local gated tests are used rather than targeting the unrelated project. No production Render configuration, application database, or existing recovery material was changed.

References: [Storage access control](https://supabase.com/docs/guides/storage/security/access-control), [Storage schema](https://supabase.com/docs/guides/storage/schema/design), [API keys](https://supabase.com/docs/guides/getting-started/api-keys).

### Synthetic private Storage API rehearsal — December 1, 2026

I synchronized revision [a0dd39a](https://github.com/Peyman-mxli/unitrack/commit/a0dd39a0f1af9b57e3c96b9ae01e468d8f67a045) and ran `scripts/rehearse_supabase_storage.py` against the dedicated UniTrack project. I supplied the publishable and secret API keys privately through hidden local prompts. No real images or credentials were printed or committed.

Actual supplied terminal output, excluding credential prompts:

```text
Privileged bucket lookup: HTTP 200
Publishable key gateway probe: HTTP 200
Synthetic prefix list: HTTP 200
PASS: dedicated bucket and restrictions confirmed
Synthetic upload: HTTP 200
Authorized download: HTTP 200
PASS: authorized upload and exact byte readback
Public URL: HTTP 400
Publishable-only download: HTTP 400
No-key download: HTTP 400
Publishable-only upload: HTTP 400
PASS: public and anonymous requests rejected
Synthetic cleanup: HTTP 200
Synthetic prefix list: HTTP 200
PASS: generated test objects removed and prefix empty
Private Storage synthetic rehearsal
```

All four reported verification groups passed. The supplied output ends before the final PASS/REVIEW REQUIRED suffix, so I do not record an unobserved final exit status. The actual requests verify successful privileged storage access, exact synthetic byte readback, rejection of the four tested unprivileged requests, and removal of the generated test objects. HTTP 400 is the observed response for the denied requests; it is not a claim that all future access-control errors return that status.

Next: confirm the final process exit status and rerun the saved read-only Private Bucket Configuration Audit to verify the full bucket is empty. Then implement a server-only storage adapter using the already exercised HTTPS operations, strict object-name validation, no redirects, bounded responses, safe error reporting, and opt-in configuration. Keep existing local photo paths and default behavior until the adapter and Flask authorization/transaction-compensation tests pass. Do not expose privileged keys in browser code, configure Render, transfer real photographs or migrate production data. No production cutover is authorized.

### Synthetic Storage final execution status — confirmed

I subsequently supplied the complete terminal ending:

```text
Private Storage synthetic rehearsal: PASS
$LASTEXITCODE
0
```

The final process status is now verified. All reported synthetic API checks completed successfully, including cleanup of the unique rehearsal prefix. The independent whole-bucket object count is still pending; rerun the saved UT-024 - Private Bucket Configuration Audit and confirm total_objects=0 before proceeding with the adapter. No production deployment or real photograph transfer was performed.

### Whole-bucket cleanup verification — PASS

I reran the saved read-only query UT-024 - Private Bucket Configuration Audit after the successful synthetic Storage API rehearsal. The supplied result confirmed id and name unitrack-photos, public=false, file_size_limit=5242880, allowed_mime_types=["image/jpeg"], and total_objects=0. This independently verifies the entire bucket is empty, not merely the unique test prefix. The synthetic Storage gate is complete.

Step 25 begins with an isolated server-side transport adapter and offline unit tests. It is intentionally not yet wired into Flask photo routes. The existing filesystem service remains unchanged. Next gates include application authorization, failure compensation, safe object migration and a fresh cutover backup. No real data upload or Render deployment is authorized.

## Step 25 — Private photograph transport implementation

I synchronized revision [5f8460c](https://github.com/Peyman-mxli/unitrack/commit/5f8460cc658fc730ac349476567d9740d436c3ad) and executed the offline suite `python -m unittest discover -s tests -p "test_supabase_photo_storage.py" -v`. All 12 named tests reported ok.

```text
Ran 12 tests in 0.401s

OK
```

These mocked HTTPS tests exercise exact-object deletion, JPEG and content-type guards, private download byte equality, sanitized errors, bounded responses, redirect rejection, key and object-name validation, TLS configuration, and prevention of overwrites. They do not exercise real network requests, Flask authorization, or database transaction compensation. The existing local photograph implementation remains unchanged. Next I will exercise the actual adapter against the dedicated private bucket with generated JPEG bytes and remove only the unique synthetic object.

### Live private photograph transport rehearsal — PASS

I synchronized revision [2c19004](https://github.com/Peyman-mxli/unitrack/commit/2c19004f1b57efb3da6520b19c7fbaa2885127c0) and ran `python scripts/verify_supabase_photo_adapter.py` with the dedicated project secret entered privately at the local prompt.

```text
Bucket lookup: HTTP 200
Photo prefix inventory: HTTP 200
PASS: private bucket and empty test prefix verified
PASS: actual adapter uploaded generated JPEG
PASS: actual adapter retrieved exact JPEG bytes
Photo prefix inventory: HTTP 200
PASS: actual adapter deleted synthetic object; prefix empty
Live private Storage adapter rehearsal: PASS
```

This confirms the real adapter upload, exact readback, deletion and test-prefix inventory, following the 12 passing offline tests. No actual photograph data was uploaded, and no Flask route was switched to cloud storage. The exit code was not separately supplied. The next engineering gate is opt-in application integration, preserving existing local paths and enforcing authentication/authorization before any download. Verify upload and replacement transaction compensation before enabling cloud writes; never delete a referenced object after an ambiguous commit. No Render configuration or production data was changed.

### Cloud photograph route authorization — PASS

I synchronized revision [c334124](https://github.com/Peyman-mxli/unitrack/commit/c33412456a30946ce1365718d609a1a99fd6b289) and ran the targeted integration test in a detached temporary worktree with synthetic SQLite data and an injected mock Storage transport.

```text
test_cloud_photo_reads_require_authorization_and_fail_closed (test_unitrack.UniTrackTests.test_cloud_photo_reads_require_authorization_and_fail_closed)
All three real photo routes use an injected mock only after authorization. ... [2026-12-01 03:18:49,253] WARNING in cloud_photo_response: Private photograph retrieval failed
ok

----------------------------------------------------------------------
Ran 1 test in 3.232s

OK
```

The warning was expected from deliberate upstream failure injection. Assertions covered authenticated owner and administrator reads, linked visitor reads, anonymous and unrelated-user denials, pre-MFA administrator denial, invalid references, missing backend, sanitized upstream failures, exact JPEG bytes and private cache headers. This verifies the exercised Flask read routes using a mock, not real cloud-backed application requests. No live database or actual photographs were used.

Next: opt-in writes through the shared photo service. Retain cloud objects after uncertain upload/commit outcomes rather than deleting an object that could still be referenced. Deferred orphan reconciliation must be reference-aware and independently authorized; the default local behavior remains unchanged.

### Opt-in cloud write service tests — PASS

I synchronized revision [01701ca](https://github.com/Peyman-mxli/unitrack/commit/01701cada7a8144099e258db45cae0cb82c0b78e) and ran `python -m unittest discover -s tests -p "test_cloud_photo_writes.py" -v`.

```text
Ran 8 tests in 0.161s

OK
```

All eight named tests passed. The three reconciliation warnings were expected from deliberate upload/readback failure injection. The suite verifies default local behavior, opt-in JPEG re-encoding and byte readback, missing backend and invalid image rejection, no filesystem fallback, and conservative retention of cloud objects. It uses mocked storage and a temporary Flask context, not actual database commit/rollback. Next I will exercise the student upload and visitor replacement routes using synthetic records, including failure before commit and a simulated error after a successful commit. Cloud activation and real photograph transfer remain pending.

### Cloud photograph transaction integration — PASS

I synchronized revision [95cb5ce](https://github.com/Peyman-mxli/unitrack/commit/95cb5cee85eceb8d926043c1eaed4db2d41d642f) and ran the targeted `test_cloud_photo_upload_routes_preserve_objects_on_commit_errors` integration test in a detached temporary worktree with synthetic SQLite records and mocked cloud storage.

```text
Ran 1 test in 3.530s

OK
```

All six subtest scenarios passed:

| Transaction scenario | Student profile | Visitor portrait |
|---|---|---|
| Failure after flush but before commit | PASS | PASS |
| Simulated error after successful commit | PASS | PASS |
| Successful replacement | PASS | PASS |

Four expected exceptions were logged by the student and visitor routes during deliberate failure injection: two synthetic failures before commit and two synthetic errors after commit. The test verified the persisted reference, exact photograph bytes through authorized read routes, private cache policy, and retention of all existing objects without cloud deletion. This demonstrates the exercised transaction behavior with real SQLite transactions and a mock Storage backend, not a live distributed transaction guarantee. No private terminal paths or credentials are reproduced here.

Next: run the full SQLite and PostgreSQL regression suites on disposable test environments, including both new cloud-photo integration tests. The 12 offline transport tests and eight offline write-service tests have already passed. Cloud runtime configuration, live application-level synthetic verification, orphan reconciliation, fresh backup, cloud migration and explicit production cutover remain pending. No actual records or photographs were transferred and Render was not modified.

### Full SQLite regression after cloud photograph integration — PASS

I synchronized revision [acd9fa8](https://github.com/Peyman-mxli/unitrack/commit/acd9fa88a4890e29d00113d4c06a6382e163d884) and ran the full `test_unitrack.py` application suite from a detached temporary worktree.

```text
Ran 112 tests in 64.704s

OK
```

The previous 110-test SQLite baseline increased to 112 with the two new cloud photo integration tests. All 112 passed. This verifies the tested local behavior and mock-backed cloud authorization and transaction cases. The separate offline transport and write-service tests are not included in this count. The next gate is the isolated PostgreSQL regression. No production configuration or actual photograph data was changed.

### Full PostgreSQL regression after cloud photograph integration — PASS

I executed the isolated broad PostgreSQL regression procedure after synchronizing the SQLite verification documentation. The supplied terminal result was:

```text
Ran 110 tests in 78.084s

OK
Synthetic database retained for inspection: unitrack_pg_regression_e2d192d1c56b2f65
```

The broad runner selects 110 of the 112 application tests, excluding the two SQLite-specific database-health tests. The reported aggregate result is 110/110, including the new mock-backed cloud photo authorization and transaction integration tests. The full per-test log and exact local HEAD were not supplied. The earlier SQLite regression passed 112/112 in 64.704 seconds. The separate transport and write-service suites passed 12/12 and 8/8 respectively. These are overlapping test executions, not a count of distinct cases.

Next: introduce explicit startup configuration for the dedicated Storage adapter, with local mode as the default and strict rejection of invalid cloud configuration. Keep credentials process-local or in a protected server environment; do not commit secrets. Run offline configuration tests and an isolated synthetic application rehearsal before actual photograph migration. The retained PostgreSQL test database, local recovery source and Render service must not be modified or deleted as part of configuration development. Production cutover is not authorized.

## Step 26 — Explicit private storage runtime configuration

I synchronized the runtime configuration implementation and its tests at [2f10ea5](https://github.com/Peyman-mxli/unitrack/commit/2f10ea57705b729d3f8ce0a4a1547dfcf5d89e47). The supplied summary for `test_photo_storage_config.py` was:

```text
Ran 8 tests in 0.013s

OK
```

All eight configuration tests passed. The helper supports local (default), supabase-read (cloud reads only) and supabase (cloud reads and writes). Cloud mode rejects invalid/missing secrets and debug mode, and does not put credentials into Flask config. These offline tests do not prove network or application-factory behavior. Next: execute a live synthetic application rehearsal from a clean detached worktree, with a temporary SQLite database, generated accounts and images, and a privately entered dedicated project secret. Track and delete only confirmed synthetic objects, and leave uncertain objects for review. No production activation or real photograph migration is authorized.

### Live Flask private Storage application rehearsal — PASS

I synchronized [3b7972a](https://github.com/Peyman-mxli/unitrack/commit/3b7972a72ba0d1bad07d77f669be74802707cb31) and ran `scripts/rehearse_cloud_photo_application.py` from a clean detached worktree. I entered the dedicated project secret privately. The script used the actual Flask factory, a temporary SQLite database, generated accounts and synthetic JPEGs; the transport made real HTTPS requests to the private bucket.

```text
Bucket lookup: HTTP 200
Bucket inventory: HTTP 200
Bucket inventory: HTTP 200
PASS: private empty bucket verified
PASS: actual Flask startup and isolated synthetic database
PASS: student upload, persisted reference and authorized photo routes
PASS: visitor upload, replacement and prior-object retention
Direct public URL: HTTP 400
PASS: anonymous, unrelated and pre-MFA access denied; no local fallback
Bucket inventory: HTTP 200
Bucket inventory: HTTP 200
PASS: all confirmed synthetic objects deleted; bucket empty
Live Flask private Storage rehearsal: PASS
```

The supplied output verifies live student upload and authorized account/credential reads, administrator visitor creation/replacement, exact bytes and private cache policy, prior-object retention and the tested unauthorized access denials. Direct public URL returned HTTP 400 as observed, not a universal expected authorization status. The rehearsal used SQLite and actual cloud Storage, not the live PostgreSQL service. Three confirmed synthetic objects were cleaned through the API and the bucket inventory was empty. The final process exit code was not separately supplied. No real user records or photographs were transferred.

Before actual migration, rerun the saved read-only whole-bucket audit in Supabase to independently confirm zero objects and recheck bucket restrictions. Then prepare an offline photograph migration inventory and synthetic rehearsal, including preservation of unreferenced files, exact bytes, safe reference mapping and rollback/reconciliation. Database least-privilege and cloud database migration remain separate gates. Do not activate Render, merge the development branch or transfer private data without explicit cutover authorization.

### Independent whole-bucket audit after live Flask rehearsal — PASS

I reran the saved read-only UT-024 - Private Bucket Configuration Audit after the live Flask Storage rehearsal. The supplied result independently confirms that unitrack-photos remains private (public=false), with file_size_limit=5242880, allowed_mime_types=["image/jpeg"], and total_objects=0. Step 26 is complete for the tested synthetic application and Storage scope. No real photograph or production record was transferred.

Step 27 prepares a read-only migration inventory from the preserved recovery snapshot. Keep all 13 original files, including the five previously reported unreferenced files, and validate the eight referenced files against the actual snapshot. Do not upload, modify database references, or delete any files during inventory. Real transfer, cloud database permissions, fresh backup and explicit cutover approval remain pending.

### Read-only recovery photograph migration inventory — PASS

I synchronized [bca762d](https://github.com/Peyman-mxli/unitrack/commit/bca762d863804bd869f817f469511a80898b99c9) and ran the read-only recovery photograph migration inventory against the preserved local snapshot.

```text
PASS: snapshot and 13 recovery photographs match original copies
PASS: snapshot integrity; profile references: 6 ; visitor references: 2
PASS: unique cloud object mappings: 8
PASS: referenced JPEGs compatible without re-encoding: 8
Total planned upload bytes: 71463
Unreferenced original files retained: 5
PASS: recovery snapshot and photographs unchanged
Photograph migration inventory: PASS (read-only; no uploads)
```

The eight referenced photographs fit the validated cloud object-name and JPEG requirements without re-encoding. All 13 originals remain preserved. The supplied output pertains to the preserved recovery snapshot, not a fresh production backup. No data was uploaded, deleted or modified. Next: implement and test an explicit two-phase reference migration using generated records and images, verifying exact readback before any reference is changed, atomic compare-and-update, rollback, and retention after uncertain outcomes. Production transfer remains unauthorized.

### Synthetic photograph reference migration — SQLite PASS

I ran the nine synthetic reference migration tests introduced in [70416bd](https://github.com/Peyman-mxli/unitrack/commit/70416bd77fcd48798fbf25e27420ec605c7de736). The supplied terminal summary was:

```text
Ran 9 tests in 0.092s

OK
```

The suite exercises exact-byte verification before reference changes, incomplete and duplicate plan rejection, invalid JPEG rejection, late upload/readback failures, stale inventory detection, rollback after an injected final SQL update failure, and protection against object overwrite. It uses an isolated in-memory SQLite database and mocked Storage. The next gate is to exercise the same nine cases using actual PostgreSQL transactions in a fresh local synthetic database. No actual recovery data, cloud uploads, or production changes are authorized by these results.

### Synthetic photograph reference migration — PostgreSQL PASS

I executed the same nine photo reference migration tests using the local PostgreSQL runner introduced in [7ecb07c](https://github.com/Peyman-mxli/unitrack/commit/7ecb07c24e241804b872b14c10163ede957f799b).

```text
Ran 9 tests in 1.012s

OK
Synthetic database retained for inspection: unitrack_pg_photomigration_33b2978317a9e166
```

The reported aggregate confirms all nine synthetic PostgreSQL cases passed, including the late SQL rollback and stale-inventory checks. SQLite previously passed the same nine cases. Storage was mocked for both runs. Next: combine the verified migration primitive with real private Storage and a new isolated PostgreSQL database containing only generated records and JPEGs. Restore synthetic local references before deleting confirmed test objects; on uncertain failure preserve objects and inspect separately. No production database, recovery records or photographs are to be transferred during this rehearsal.

### Combined live PostgreSQL and private Storage photograph migration — PASS

I synchronized [52a6f73](https://github.com/Peyman-mxli/unitrack/commit/52a6f7328800cd42304dfd657e9b9a0a9a8e05a0) and ran the combined live rehearsal using the dedicated private Supabase bucket, local PostgreSQL and generated JPEGs.

```text
Bucket lookup: HTTP 200
Bucket inventory: HTTP 200
Bucket inventory: HTTP 200
PASS: dedicated private empty bucket
Synthetic database retained: unitrack_pg_livephoto_bc02d3efa563c300
PASS: isolated PostgreSQL fixture with eight references
PASS: all eight uploaded and verified before atomic reference commit
PASS: eight committed cloud references resolve to exact original JPEG bytes
PASS: all synthetic local references restored before cleanup
Bucket inventory: HTTP 200
Bucket inventory: HTTP 200
PASS: eight confirmed synthetic objects removed; bucket empty
Live PostgreSQL private photograph migration: PASS
```

This verifies the combined migration primitive with actual local PostgreSQL transactions and real cloud Storage, using a simplified synthetic schema rather than actual recovery records. All eight generated photographs were verified byte for byte; the original synthetic references were restored before deleting confirmed test objects. The API inventory confirmed an empty bucket. The final process exit code was not separately supplied. No actual photographs, recovered records or production services were changed.

Next: independently confirm whole-bucket cleanup with the saved read-only UT-024 - Private Bucket Configuration Audit. After that, prepare and verify the dedicated cloud database schema, least-privilege access and isolated synthetic database migration before requesting explicit approval for a fresh production backup and actual data transfer. Retain all recovery files and synthetic databases. Do not deploy or merge the development branch prematurely.

### Independent post-migration Storage cleanup audit — PASS

I reran the existing read-only UT-024 - Private Bucket Configuration Audit after the combined live PostgreSQL/Storage rehearsal. The supplied result confirms unitrack-photos, public=false, file_size_limit=5242880, allowed_mime_types=["image/jpeg"], total_objects=0. All eight generated rehearsal objects have been removed from the bucket inventory. Step 27 is complete within the synthetic migration scope; the eight actual referenced recovery photographs and five unreferenced files remain local and preserved.

## Step 28 — Dedicated cloud PostgreSQL preparation

Begin with a read-only inventory of the dedicated UniTrack project: PostgreSQL version, application/public schemas, existing relations, role attributes and effective grants. Flask remains the application authentication and authorization authority. Use separate schema ownership/migration privileges and least-privilege runtime access; keep application tables outside exposed Data API schemas, with explicit access restrictions. Verify the actual project identity and current configuration before creating any roles or tables. No real data transfer, Render change, or production cutover is authorized by this audit.

### Dedicated cloud PostgreSQL baseline inventory — PASS

I ran the read-only saved snippet UT-028 - PostgreSQL Baseline Security Audit in the dedicated UniTrack project.

| Field | Observed value |
|---|---|
| Database | postgres |
| Connected role | postgres |
| PostgreSQL version | 17.12 |
| Public tables | 0 |
| UniTrack tables | 0 |
| UniTrack schema exists | false |
| UniTrack-prefixed roles | 0 |
| Public schema owner | pg_database_owner |

The reported PostgreSQL version matches the local test engine. This confirms that the public schema has no ordinary tables reported by pg_tables, and that the intended UniTrack schema and roles do not yet exist. It does not establish that all other schemas or object types are empty, nor does it prove least-privilege access. Next: read-only effective privilege and role-attribute audit of the existing administrative and API roles, before creating any application schema or database role. No database changes or real data migration have been made.

### Existing database role privilege audit — verified

I ran the read-only UT-028 - Database Role Privilege Audit. The supplied results were:

| Role | Login | Superuser | Create DB | Create roles | Bypass RLS | Public USAGE | Public CREATE |
|---|---|---|---|---|---|---|---|
| anon | false | false | false | false | false | true | false |
| authenticated | false | false | false | false | false | true | false |
| authenticator | true | false | false | false | false | true | false |
| postgres | true | false | true | true | true | true | true |
| service_role | false | false | false | false | true | true | false |

The administrative postgres role and API service_role bypass RLS; neither is an appropriate least-privilege Flask database login. Public schema USAGE alone does not establish any table-level access. I will preserve the existing managed roles and create a separate unitrack schema owned by unitrack_owner (NOLOGIN), with unitrack_runtime initially NOLOGIN and limited to schema USAGE. No login password, application table, or runtime DML grant is required for this initial step. Explicit SET membership for postgres allows controlled ownership operations without automatic inheritance (PostgreSQL 17 role membership semantics). The private schema must not be added to Data API exposure. Verify effective grants and role attributes after creation before proceeding. These planned changes have not yet been executed.

### Private schema and dedicated database roles — execution reported

I executed the saved snippet UT-028 - Create Private Schema and Database Roles in the dedicated UniTrack project. The supplied SQL Editor output was:

```text
Success. No rows returned.
```

The intended transaction creates NOLOGIN unitrack_owner and unitrack_runtime roles without administrative attributes or RLS bypass, gives postgres controlled SET membership in the owner role, creates the private unitrack schema, restricts schema access from PUBLIC and default API roles, grants runtime USAGE only, and revokes default PUBLIC function execution for the owner. The output reports successful execution; the full executed SQL and actual catalog state have not yet been independently verified. Next: inspect ownership, role attributes, memberships and effective schema permissions. No application tables, passwords or actual records are intended to be created during this step.

### Private schema security verification — PASS

I executed the read-only UT-028 - Private Schema Security Verification audit. The result independently confirms the schema owner is unitrack_owner and the following effective privileges:

| Role | Login | Superuser | Create DB | Create roles | Replication | Bypass RLS | Schema USAGE | Schema CREATE |
|---|---|---|---|---|---|---|---|---|
| anon | false | false | false | false | false | false | false | false |
| authenticated | false | false | false | false | false | false | false | false |
| authenticator | true | false | false | false | false | false | false | false |
| service_role | false | false | false | false | false | true | false | false |
| unitrack_owner | false | false | false | false | false | false | true | true |
| unitrack_runtime | false | false | false | false | false | false | true | false |

The two dedicated roles and private schema exist with the intended direct/effective schema permissions. This does not by itself establish role membership isolation, future table grants, runtime DML permissions, RLS policy behavior or the actual login connection path. Next: audit role membership and effective database/schema creation privileges before granting access to application tables. Keep both new roles NOLOGIN pending credential provisioning. No production migration or real data transfer has occurred.

### Role isolation and privilege escalation audit — PASS

I executed the saved read-only UT-028 - Role Isolation and Escalation Audit. The supplied results were:

| Check | Observed |
|---|---|
| runtime_owner_member | false |
| runtime_can_set_owner | false |
| runtime_admin_member | false |
| runtime_service_member | false |
| admin_can_set_owner | true |
| admin_inherits_owner | false |
| runtime_database_create | false |
| runtime_public_create | false |

All eight checks matched the intended role separation. The runtime role has no tested membership in the administrative roles and cannot create schemas or objects in public. The administrator can explicitly SET ROLE to the owner without inheriting its permissions automatically. This is a catalog-level audit, not a complete proof of every possible privilege path or authenticated runtime behavior.

Next: configure owner-specific default table and sequence grants in the private unitrack schema; revoke global and schema-specific default privileges for unintended API grantees as appropriate, with no changes to existing managed Supabase roles or objects. Verify effective grants using a transactional synthetic table and sequence probe before creating the application schema objects. Runtime login remains disabled pending private credential provisioning. No real data has been transferred.

### Owner-specific default object privileges — execution reported

I ran UT-028 - Configure Default Object Privileges in the dedicated UniTrack SQL Editor. The supplied result was:

```text
Success. No rows returned
```

The intended transaction removes global and schema-specific default table, sequence and function grants for PUBLIC and the default API roles when objects are created by unitrack_owner. It grants unitrack_runtime SELECT, INSERT, UPDATE and DELETE on future tables and USAGE on future sequences within unitrack. No runtime login or application data migration is intended. This successful execution message is not independent proof of the resulting grants.

Next: verify a newly created synthetic owner-owned table, sequence and function inside a transaction ending in ROLLBACK. Inspect effective object permissions, including absence of TRUNCATE, REFERENCES, TRIGGER, MAINTAIN, sequence UPDATE and function EXECUTE for runtime; verify default API roles receive no privileges. Do not create persistent application objects until the probe succeeds.

### Default object privilege verification — PASS

I executed UT-028 - Default Object Privilege Verification. The SQL Editor displayed a warning about creating a table without RLS. I proceeded with the controlled synthetic transaction because it checks object grants, creates no real records, and explicitly rolls back all synthetic objects.

| test_table_removed | test_sequence_removed | test_function_removed |
|---|---|---|
| true | true | true |

The supplied result reports successful cleanup with no assertion error reported. The scripted checks cover runtime CRUD grants, denied administrative table grants, sequence USAGE without SELECT or UPDATE, denied function execution, and absence of effective table, sequence or function grants for anon, authenticated, service_role and authenticator. This is catalog-level verification; actual operations and RLS behavior remain separate tests.

Next: a transaction-scoped synthetic RLS-enabled table test under SET LOCAL ROLE unitrack_runtime, exercising permitted CRUD and denied DDL/TRUNCATE/sequence reset, followed by rollback and cleanup verification. The NOLOGIN role is tested by the administrator explicitly assuming it for the transaction; this is not a real runtime password or connection test. No actual records or production data are authorized for transfer.

### Synthetic runtime CRUD and RLS enforcement — PASS reported

I executed UT-028 - Runtime CRUD and RLS Security Test. The supplied result was:

| test_table_removed | test_sequence_removed | unauthorized_table_absent |
|---|---|---|
| true | true | true |

No assertion error was reported. The transaction temporarily grants postgres SET membership in unitrack_runtime, creates an owner-owned synthetic table and sequence, verifies RLS default-deny behavior, adds a backend-only policy and exercises real INSERT, SELECT, UPDATE and DELETE under SET LOCAL ROLE unitrack_runtime. The scripted negative checks reject CREATE TABLE, ALTER TABLE, TRUNCATE and setval. ROLLBACK removes the synthetic objects and is intended to revert the temporary role grant as well. The three returned booleans confirm object cleanup. This is not an independently authenticated runtime connection or a proof of per-user RLS authorization: Flask remains the user-level authorization boundary.

Next: independently inspect the post-rollback state, including role memberships, empty application schema, continued NOLOGIN status, and effective schema access restrictions, before provisioning credentials or creating persistent tables. Production data transfer and deployment remain pending.

### Post-rollback audit — membership interpretation requires review

I ran UT-028 - Post-Rollback Security Audit. The result confirmed zero remaining relations and functions, owner and runtime NOLOGIN, no runtime membership in the owner, no runtime schema CREATE and no schema USAGE for anon, authenticated or service_role. The column temporary_membership_remaining was true, contrary to the earlier predicted false.

The audit's membership test was too broad: it tests existence of any direct membership row from postgres to unitrack_runtime, without distinguishing ADMIN, SET, INHERIT or grantor. PostgreSQL 17 automatically gives a non-superuser CREATEROLE creator administrative membership in the newly created role (ADMIN true, SET false, INHERIT false by default). See https://www.postgresql.org/docs/17/role-attributes.html. Therefore the observed row is consistent with the original role creation, not necessarily a surviving temporary SET grant. This is a hypothesis pending inspection. Do not revoke the creator's administrative membership blindly; it may be needed to manage runtime credentials. Inspect pg_auth_members grantor and membership options and pg_has_role effective SET/USAGE before any modification. The actual runtime login remains disabled; no production data migration has occurred.

### Detailed role membership investigation — PASS

I executed UT-028 - Detailed Role Membership Investigation. The supplied rows were:

| Granted role | Member | Grantor | ADMIN | SET | INHERIT | Effective SET | Effective USAGE |
|---|---|---|---|---|---|---|---|
| unitrack_owner | postgres | postgres | false | true | false | true | false |
| unitrack_owner | postgres | supabase_admin | true | false | false | true | false |
| unitrack_runtime | postgres | supabase_admin | true | false | false | false | false |

The only direct runtime membership is the legitimate creator administration grant, with neither SET nor INHERIT. The temporary SET grant did not survive the rollback. No revoke is necessary. The previous membership existence check incorrectly treated creator administration as leftover temporary access. The observed owner grants match the intended controlled ownership path.

The hosted Render administrator login problem remains a primary migration goal. Recovery of existing local password hashes and MFA data must be verified in the persistent database before cutover; the current hosted account state is not established. To reduce manual dashboard work, prefer a consolidated local Python runner using a privately entered PostgreSQL connection credential and verified TLS, with explicit preflight checks and no secrets in Git or chat. Keep the UniTrack and ProTrack MX projects isolated. The connected Supabase project inventory was rechecked and exposes only ProTrack MX, so it cannot presently operate directly on UniTrack. No cloud database login was enabled, no production changes were made, and no data was transferred by this investigation.

### Direct Supabase connectivity and empty application schema — PASS (catalog scope)

Both Supabase organization connections were verified independently. I selected the UniTrack connection and project kpgbvrxapevayqcvgctj exclusively for these operations; no ProTrack MX database changes were made.

I executed and saved the consolidated database security audit, confirming the private schema was empty, correctly owned, both dedicated roles NOLOGIN, no administrative runtime inheritance, no API schema access, and zero Storage objects. Saved notebook: [UT-028 - Consolidated Database Security Audit](https://supabase.com/dashboard/project/kpgbvrxapevayqcvgctj/explorer/notebook/9e2d076c-94b1-44d6-9fa9-f5111d898550). SQL source: [2918205](https://github.com/Peyman-mxli/unitrack/commit/2918205c90e9a1c26f34749ef476552657595a02).

I applied migration ut028_runtime_search_path and independently verified the database-specific runtime search_path is unitrack, pg_temp, with login still disabled. Source: [f9ec128](https://github.com/Peyman-mxli/unitrack/commit/f9ec12819ac7abd7d10264fec439853b2f81b3d6).

I inspected the current ORM model definitions and prepared the equivalent empty PostgreSQL DDL, including indexes, constraints and runtime-only RLS policies. I saved the DDL in [9ceea80](https://github.com/Peyman-mxli/unitrack/commit/9ceea80c612674b58228a47957033eaabcf3d5a2), then applied ut028_create_empty_private_application_schema directly in the dedicated UniTrack project. Supabase returned success. A separate read-only audit reported:

| Check | Observed |
|---|---:|
| Tables | 30 |
| Sequences | 22 |
| RLS-enabled tables | 30 |
| Foreign keys | 41 |
| Unvalidated constraints | 0 |
| Runtime-only RLS policies | 30 |
| Unexpected owners | 0 |
| Missing runtime CRUD | 0 |
| Excessive runtime table privileges | 0 |
| Incorrect runtime sequence privileges | 0 |
| Default API role table grants | 0 |
| Default API role sequence grants | 0 |
| Runtime login enabled | false |
| Storage objects | 0 |

Supabase Security Advisor returned no lints at this checkpoint. This is a catalog security audit, not proof of complete ORM parity or per-user authorization. The DDL was derived from inspected models rather than directly generated by the running ORM. No data was inserted by the migrations. Exact cloud row counts and structure must be verified against a freshly generated local ORM reference before enabling runtime login or importing any private data.

Saved notebook: [UT-028 - Application Schema Security Verification](https://supabase.com/dashboard/project/kpgbvrxapevayqcvgctj/explorer/notebook/5ce93725-b01c-4f19-8cbb-c37410a5735c). SQL source: [016ec24](https://github.com/Peyman-mxli/unitrack/commit/016ec24444e4f2864384f581490bca1662b1205f).

Prepared scripts/verify_cloud_schema_and_runtime.py in [15e9cfe](https://github.com/Peyman-mxli/unitrack/commit/15e9cfe98bd6a4993ea3888418cc8c5c9ea5d2b6). It creates an isolated local ORM schema, compares table, column, constraint, index and sequence catalogs, checks all cloud tables are empty, requires hostname-verified TLS and private credential entry, provisions a new runtime password only after explicit terminal confirmation, and tests independent runtime authentication and rollback-scoped CRUD. This new script has not yet been executed. The runtime role remains NOLOGIN. Managed Flask startup must be reviewed and regression-tested with the restricted runtime account; existing hosted services are unchanged.

Real record/photograph migration requires a fresh verified backup, matching application key strategy, private migration credentials and a tested rollback plan. No production cutover, branch merge or Render changes have occurred. Existing Render administrator login is not yet restored.

### Actual cloud ORM schema parity and runtime authentication — PASS

I ran scripts/verify_cloud_schema_and_runtime.py against the dedicated UniTrack project after creating a fresh local ORM reference database, unitrack_pg_cloudschema_4fce06a994e1284b. The first attempt was stopped before cloud authentication because no administrative password was supplied. On the successful attempt I privately supplied the administrative password, verified the server certificate and hostname, then privately provisioned a distinct runtime password.

```text
PASS: fresh 30-table ORM reference and 22 sequences
PASS: cloud identity, verified TLS, NOLOGIN runtime and RLS preflight
PASS: table, column, constraint, index and sequence definitions match; all cloud tables empty
PASS: restricted runtime login provisioned
PASS: real runtime login, private search path and all 30 table reads
PASS: authenticated runtime CRUD, denied CREATE and rollback; no synthetic rows remain
Cloud ORM schema parity and runtime authentication: PASS
```

The independent connector SQL audit confirmed runtime_login=true; superuser, createdb, createrole, replication, bypass_rls, owner membership, postgres membership and schema CREATE were all false. The database-specific search path remains unitrack, pg_temp. All 30 application tables are RLS-enabled and owned by unitrack_owner; user count and private Storage object count both zero. Security Advisor returned no lints. Saved notebook: [UT-028 - Runtime Authentication Security Audit](https://supabase.com/dashboard/project/kpgbvrxapevayqcvgctj/explorer/notebook/a60d3277-2b2e-4687-8c2a-c9ff359b5036). Source SQL [602f603](https://github.com/Peyman-mxli/unitrack/commit/602f603240a7925554c4d1406ffee37b73fe1fe5).

I added explicit UNITRACK_DATABASE_MODE=managed startup support in [e2155cb](https://github.com/Peyman-mxli/unitrack/commit/e2155cbdf7b029ca878848e7d9aba56a9f718baa) and integrated it in [00a7bbb](https://github.com/Peyman-mxli/unitrack/commit/00a7bbba324e749a21186bf7a9a7aa58e7187b1e). In this mode startup verifies the restricted PostgreSQL connection, certificate-verification settings, actual TLS, role identity, search path, lack of schema CREATE and privileged role membership, and expected table/column inventory in a read-only transaction. It skips db.create_all and administrator seeding; the default bootstrap mode remains unchanged. The deployment must explicitly select managed mode. The new rehearsal [8748b5f](https://github.com/Peyman-mxli/unitrack/commit/8748b5f5b450e68dab3a6bca16a893c7eba67fc1) exercises actual Flask startup, secure cookie and MFA settings, anonymous login page rendering, anonymous photo denial, and all 30 empty table counts using the real restricted runtime account and a generated application key. These changes have not yet been execution-verified. Full SQLite/PostgreSQL regressions after storage and startup changes, legacy local photo retention, actual transfer tooling, fresh backup, preserved application key and explicit cutover remain outstanding. No recovery records were transferred and Render remains unchanged.

### Step 29.1 — Real managed cloud Flask startup — PASS

I executed scripts/rehearse_managed_cloud_startup.py locally with the actual restricted UniTrack PostgreSQL runtime account, certificate and hostname verified TLS, and a temporary synthetic application secret. The result was:

```text
PASS: managed Flask startup with actual restricted runtime login, no DDL or seeding
PASS: production MFA and secure-cookie configuration
PASS: login page renders and anonymous photograph access denied
PASS: all 30 application tables remain empty
Managed cloud Flask startup rehearsal: PASS
```

This verifies the managed startup path, not a production administrator login or data restoration. The cloud schema remains empty. No deployment or real data transfer occurred. I also added a pre-cutover credential hygiene script, [d5121c8](https://github.com/Peyman-mxli/unitrack/commit/d5121c8ea5246ac56cb30c5b35d56d592adf403e), scripts/rotate_cloud_runtime_password.py. It prompts privately for credentials, verifies project and current role identity, requires explicit local confirmation, changes only the runtime password via a locally generated SCRAM verifier, checks new TLS authentication and checks rejection of the old password on a fresh pooler connection. No credential or verifier is included in documentation. Rotation has not yet been executed; a failed rejection test or ambiguous commit requires review rather than restoring the old password. Password rotation does not revoke already established sessions. Complete credential hygiene before data transfer.

### Step 30 — Final isolated regression preparation

I identified that the generic local photo cleanup function could remove a legacy photo after switching to a cloud storage mode. I changed the service to retain local photographs in either cloud mode and to constrain local-mode deletion to generated JPEG basenames inside the expected non-symlinked directory ([b2cccc6](https://github.com/Peyman-mxli/unitrack/commit/b2cccc6234564aaaaa234713e018221147bb1d10)). I added a synthetic regression verifying both cloud modes preserve the original bytes, a traversal reference cannot delete an outside file, and normal local cleanup still works ([1b792a5](https://github.com/Peyman-mxli/unitrack/commit/1b792a5500d4f8bdf36305aebf4db24c82044cd1)).

I added scripts/run_final_regressions.py ([f638822](https://github.com/Peyman-mxli/unitrack/commit/f6388222efdc932eaf23a89c980808721598e51c)) to run seven separate suites in two detached synthetic worktrees, using a local synthetic SQLite fixture, fresh local Docker PostgreSQL databases, and mocked offline Storage. The runner rejects inherited DATABASE_URL, hosted/production execution and tracked working-tree changes; it preserves the original working tree and retained synthetic evidence. It removes inherited mail and cloud credentials from child environments. Execution results are pending. Runtime password rotation was deferred at the operator's request; if a credential was exposed it must be replaced before real data transfer or production deployment. No real data transfer or Render changes have been made.

### Step 30.3 — Final regression suites — PASS

I ran scripts/run_final_regressions.py at revision 1a77d90599f89fe0174b88e20cc27fde85185807. The initial run stopped because the process-local Docker test password was missing. I recovered the existing container initialization password into the current PowerShell environment without displaying or changing it, then ran the seven suites successfully.

```text
Ran 9 tests in 0.989s
OK
Synthetic database retained for inspection: unitrack_pg_photomigration_903f029b5eb6a0c6

=== FINAL REGRESSION SUMMARY ===
PASS: SQLite integration
PASS: Storage adapter
PASS: Cloud photo writes
PASS: Storage configuration
PASS: Photo migration SQLite
PASS: PostgreSQL integration
PASS: Photo migration PostgreSQL
Final regression suites: PASS
```

The reported summary establishes seven passing suites, not a combined count of individual tests. The real local database and photos, previous recovery snapshots, Supabase application records and Render deployment were not changed by this runner.

### Step 31 — Fresh migration backup preparation

I added scripts/create_fresh_migration_backup.py ([77dbb29](https://github.com/Peyman-mxli/unitrack/commit/77dbb293583fdd9f3c60d751b2dbb5f05c6c2f48)) to create a new private recovery directory while the local application and all other writers are stopped. It uses the SQLite backup API with a read-only source connection, integrity and foreign-key checks, active-administrator and table/row inventories, byte-for-byte key and photo preservation, source data_version checks, validated unique JPEG reference mappings, and a second non-overwriting backup copy. It reports only aggregate counts and local recovery paths. The script requires the operator to confirm quiescence; it does not independently prove all writers are stopped. It has not yet been run. No cloud transfer or deployment is authorized by this backup step. Keep all recovery files private, including unreferenced photos and earlier backups. Before any actual transfer, reconcile credential exposure, confirm the intended authoritative source and destination, and explicitly approve the cutover.

### Step 31.2 — Fresh verified migration snapshot — PASS

I stopped the local application writers and ran scripts/create_fresh_migration_backup.py. The new private recovery snapshot is dated 2026-12-01 05:50 local time (recovery tag 20261201-055009-3d27589d). The previous verified snapshot contained 144 records; this new snapshot contains 146. I preserved both snapshots rather than overwriting either.

```text
PASS: verified SQLite integrity and zero foreign key violations
PASS: tables: 30 ; records: 146 ; users: 6 ; active administrators: 2
PASS: original key and all private photographs preserved
Private photo files: 13 ; referenced: 8 ; unreferenced retained: 5
Referenced photograph bytes: 71463
Fresh private migration backup: PASS
```

I updated the local recovery rehearsal to accept an explicit verified expected row count while retaining 144 as the historical default ([3d5dd8c](https://github.com/Peyman-mxli/unitrack/commit/3d5dd8c6aa00290730bb2fd40a76a7aec28c51ee)). The fresh 146-record snapshot still needs typed-value and sequence verification on a new isolated local PostgreSQL target. The photo inventory remains 13 files with 8 references, so the existing read-only photograph planning script can validate this snapshot without modification. All original files and prior local copies are retained. No real data has been transferred to Supabase and no Render deployment has occurred. Actual transfer requires separate explicit approval; application writes must remain stopped, and any exposed runtime credential must be replaced before transferring real personal data.

### Step 32 — Fresh snapshot PostgreSQL rehearsal and photograph inventory — PASS

I rehearsed the 146-record recovery snapshot on the isolated local Docker PostgreSQL server (target database unitrack_pg_recovery_40ced4fd6489c47c). I verified all 30 table counts, typed values, primary/foreign keys, validated constraints, 22 generated sequences above imported IDs and historical SQLite high-water marks, and unchanged snapshot bytes after commit.

```text
PASS: local Docker loopback-only port verified
PASS: verified recovery snapshot integrity and zero foreign-key violations
PASS: source inventory: 30 tables, 146 records and matching key definitions
PASS: PostgreSQL schema, primary/foreign key definitions and validated constraints
PASS: all 30 table counts and 146 typed rows match after commit
PASS: generated sequences checked above imported IDs and SQLite high-water marks: 22
PASS: recovery snapshot bytes unchanged
Actual recovery database migration: PASS
PASS: snapshot and 13 recovery photographs match original copies
PASS: snapshot integrity; profile references: 6 ; visitor references: 2
PASS: unique cloud object mappings: 8
PASS: referenced JPEGs compatible without re-encoding: 8
Total planned upload bytes: 71463
Unreferenced original files retained: 5
PASS: recovery snapshot and photographs unchanged
Photograph migration inventory: PASS (read-only; no uploads)
```

I parameterized the verified expected record count in the credential continuity ([aca6a44](https://github.com/Peyman-mxli/unitrack/commit/aca6a4482ffea53f4fb9c41e54d8dac157274fac)), application login/MFA ([398bd6a](https://github.com/Peyman-mxli/unitrack/commit/398bd6a77e6a71598c396b9bb2613412ee704545)) and photograph-serving ([de95c3e](https://github.com/Peyman-mxli/unitrack/commit/de95c3e0610ee414a32ad5286d99c90909dcf66b)) rehearsal scripts, keeping the original historical default of 144. The fresh snapshot requires explicit --expected-rows 146. The updated checks have not yet been executed. The physical authenticator cannot be verified for an administrator without enabled MFA. No real data has been sent to Supabase, and Render remains unchanged.

### Step 33 — Fresh recovery credential continuity

I executed the read-only credential check against unitrack_pg_recovery_40ced4fd6489c47c with the fresh 146-record snapshot and preserved local application key. I privately entered my existing administrator credentials.

```text
PASS: preserved local key matches recovery copy
PASS: isolated read-only target, 146 records, six users, two administrators
PASS: restored MFA secrets decrypt and generate valid-format TOTP; records: 1 ; enabled: 0
PASS: permanent QR/code continuity; active: 6 ; inactive rejected: 0
PASS: existing administrator password matches restored hash
PENDING: selected administrator has no enabled MFA; no authenticator proof
```

The password, QR and encryption continuity checks passed. The script intentionally returned a pending status for physical authenticator verification because MFA is not enabled for the selected administrator. This is not a complete MFA authentication pass. The next isolated application-clone rehearsal exercises real browser login, mandatory MFA enrollment, replay protection, a fresh MFA challenge and private photo serving without modifying the recovery target. No real cloud transfer or Render deployment has occurred.

### Step 34 — Fresh recovery application login and automated MFA rehearsal — PASS

I ran the actual Flask application rehearsal against a separate private local PostgreSQL clone, unitrack_pg_appcheck_d049202d81bcdadc, derived from the verified 146-record recovery target. I privately supplied my existing administrator credentials and exercised the application login and MFA routes.

```text
PASS: full application booted on isolated clone; 30 tables, 146 records
PASS: actual browser login route established restored administrator session
PASS: mandatory MFA enrollment and protected dashboard access on clone
PASS: fresh login requires MFA and used TOTP is rejected
PASS: fresh in-process TOTP accepted; protected dashboard accessible
PASS: anonymous photo access denied; authenticated photo bytes and headers verified
Local application login and automated MFA rehearsal: PASS
```

This establishes restored password authentication, mandatory MFA enrollment, replay protection, protected dashboard access and private administrator photograph serving on an isolated local PostgreSQL clone. Physical authenticator enrollment, remaining profile and visitor photograph serving, actual cloud transfer and Render authentication remain separate checks. The original recovery target and snapshot must be retained; the modified application clone is not the production migration source. No real cloud transfer or Render deployment has occurred.

### Step 35 — Final recovery photograph authorization — PASS

I ran the fresh-snapshot photograph verification against isolated local PostgreSQL clone unitrack_pg_photocheck_097b3e0adc4092b3.

```text
PASS: 13 recovered photograph files match local originals and decode
PASS: eight migrated references resolve; profile: 6 ; visitor: 2 ; distinct files: 8
Unreferenced recovery files retained: 5
PASS: profile photo route; served: 6 ; ineligible blocked: 0
PASS: visitor photos served to verified admin: 2 ; eligible linked non-admin: 0 ; ineligible linked blocked: 0
PASS: anonymous, pre-MFA administrator and unrelated non-admin requests denied
PASS: all recovery photograph files unchanged
Local recovery photograph verification: PASS
```

Authorization used constructed local test sessions; no physical authenticator enrollment or production authentication was performed.

### Step 36 — Authorized cloud recovery transfer preparation

The live Render service still reports branch main and live commit 3b034260ad3487db0de4201e2e8e8b2c3cb487d9. The dedicated UniTrack Supabase audit confirms zero users, 30 owner-owned RLS-enabled tables, zero private bucket objects, and an enabled restricted runtime role. The screenshot of invalid online credentials is consistent with the older deployment not yet using the restored database; its actual hosted account inventory remains unknown. The successful restored local administrator login is not evidence of a production login.

I added scripts/transfer_verified_cloud_recovery.py ([c4efdbf](https://github.com/Peyman-mxli/unitrack/commit/c4efdbefe6291e981db006c8dc10c768815681a7), [8f1766c](https://github.com/Peyman-mxli/unitrack/commit/8f1766c947cd9d0e4893478514d882b39a1d2f0a)) for the one-time transfer of the verified 146-record snapshot, using the unchanged original PostgreSQL recovery target (not the modified application/photo clones). It checks SQLite integrity, typed local PostgreSQL equality, private backup/key/photo bytes, cloud TLS and role identity, exact catalog parity, RLS and API role isolation, empty application tables and private bucket. It requires explicit operator authorization before cloud writes, including confirmation of authority to transfer the records, local snapshot authority, stopped writers and no exposed credential in use. The old hosted data is not merged.

The proposed transfer uses PostgreSQL-native CSV COPY through client memory, locks application tables, verifies original values, uploads and reads back eight JPEGs without overwrite, updates exact references, aligns all 22 sequences using transactional ALTER SEQUENCE RESTART, and checks transformed typed values before database commit. Fresh runtime connections and independent owner/Storage queries verify the committed records, references, object inventory and sequence state. The database transaction cannot atomically roll back external Storage operations. Any uncertain upload or commit stops for reconciliation, retains all objects, and must not be blindly retried. The combined transfer script is new and not yet execution-verified. No real cloud transfer, Render configuration change, deployment, or secret rotation has been performed. Production administrator login and physical MFA enrollment remain pending.

### Step 36 — Authorized actual UniTrack cloud recovery transfer — PASS

I authorized and executed the transfer of the verified fresh recovery snapshot into the dedicated UniTrack Supabase project. I privately entered the database and Storage credentials, and the script confirmed schema parity, certificate-verified TLS, the restricted runtime account and empty destination before writing.

```text
PASS: all original typed values match before photograph reference conversion
PASS: eight private photographs uploaded and exact bytes verified
PASS: 22 sequences transactionally aligned; all transformed row values match
PASS: cloud database transaction committed
PASS: all 146 records, eight cloud photograph references and exact bytes verified by fresh connections
PASS: original backup, key and all 13 photographs unchanged
Authorized UniTrack cloud recovery transfer: PASS
```

The independent aggregate database audit confirmed 30 counted tables, 146 records, six users, two active administrators, six permanent credentials, 30 owner-owned RLS-protected tables, 22 sequences, eight photograph references and eight private bucket objects, zero missing objects and zero unreferenced cloud objects. The restricted runtime role remains enabled without privileged attributes; the Supabase security advisor returned no lints. [Saved notebook: UT-036 - Production Recovery Transfer Verification](https://supabase.com/dashboard/project/kpgbvrxapevayqcvgctj/explorer/notebook/d8c9d063-c472-4953-8395-3aa84dc16f67). [Read-only SQL](sql/UT-036-production-recovery-transfer-verification.sql), commit 1b74f43. Counts are the migration checkpoint, not invariants after production use resumes.

Do not repeat the one-time transfer. All original recovery data and isolated local databases remain retained. The old hosted SQLite database was not merged; its contents are unknown. Render has not been reconfigured or redeployed. The next cutover needs the reviewed compatibility changes on the deployed revision, automatic deploys temporarily disabled to avoid mixed code/configuration, the exact preserved application key, restricted PostgreSQL URL with sslmode=verify-full and a verified CA file, server-only Storage secret, explicit managed database and Supabase photo modes, production MFA and secure session policy, followed by production login, physical MFA enrollment and authorized photo/QR verification. Stage settings without deploying old code against the restored database. Do not print or commit secrets. Obtain explicit authorization before merging or deploying. Local writers should remain stopped; the restored cloud database becomes authoritative upon successful cutover.


### Step 37 — Cutover and local integration follow-up (December 1, 2026)

The earlier no-deploy statement records the transfer checkpoint, not the current state. [PR #8](https://github.com/Peyman-mxli/unitrack/pull/8) merged managed startup and private Storage. Later application releases reached Render; the last verified deployment in this work was PR #19 / 254d4ed (Live). I authenticated as the restricted runtime role from Windows using certificate-verified PostgreSQL TLS, started the managed application, verified HTTPS and signed in to the administrator dashboard showing seven accounts. Local photo storage initially pointed to local files; setting supabase-read and recreating the app disabled application cloud writes and the admin-photo request returned 200. No source change or repeated transfer was needed. The old hosted SQLite contents remain unknown. Complete physical MFA/QR, photo and email acceptance and restore drills remain separate. See [architecture and release history](../deployment/ONLINE-ARCHITECTURE.md).


### Subsequent release — December 2, 2026 (campus time)

The managed production application subsequently advanced from PR #19 / 254d4ed to PR #20 / e4c4806. Render confirmed deployment dep-dc8hmrvlot8c73aquhq0 Live at 2026-12-03 07:34:55 UTC. Local managed startup and both local and hosted MFA challenge presentation were confirmed. This release changes MFA presentation and tests, not the managed database, credentials or migration procedure. Historical migration counts and older deployment checkpoints above are preserved. [MFA release record](ADMIN-MFA-BRANDING.md).
