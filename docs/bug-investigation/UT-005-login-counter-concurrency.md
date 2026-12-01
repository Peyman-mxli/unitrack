# UT-005 — Concurrent login counter updates

[Investigation index](README.md)

- **Owner:** Peyman Miyandashti — UniTrack developer and remediation owner
- **Recorded:** 29 November 2026
- **Priority:** High (engineering priority, not a CVSS rating)
- **Status:** Resolved for reproduced scenarios; local and PR CI passed; merged
- **Reviewed revision:** [eee4029](https://github.com/Peyman-mxli/unitrack/commit/eee402914b70a2b3246002a388b2021fc7eb1b6e)

## What I found

I confirmed four defects in the database-backed login throttling and per-account failure counters.

## Root cause / evidence

The account service reads and increments failed_attempts in application memory, then commits. Concurrent transactions can lose increments or conflict when creating the initial security-state row. The IP limiter uses a count-then-insert approach. Sequential lockout tests pass, but do not establish concurrency safety.

## Impact

Lockout and throttling could behave inconsistently under parallel traffic, and conflicts could produce server errors. I reproduced lost increments, conflicting initial-row creation and duplicate lock alert calls in controlled SQLite tests. I subsequently reproduced the separate IP limiter race as recorded below.

## My proposed fix

I will implement atomic increments and safe initial-row creation, serialize lock transitions, preserve the existing five-attempt policy and handle contention. I will verify email notification is generated only for a successful lock transition. I will review the IP limiter for an atomic shared enforcement design.

## How I will verify the fix

Use a disposable account and controlled concurrent test requests. Assert the expected failure count, lock state, a single lock notification and predictable error responses. Verify normal login, lock expiry and recovery still work.

## Resolution record

- [x] Investigation recorded
- [x] Reproduce or confirm with the relevant regression test
- [x] Implement correction and verify locally and in PR CI
- [x] Verify regression and full relevant test suite locally
- [x] Record fix commit, CI result and remaining limitations

**Fix:** [bbd1916](https://github.com/Peyman-mxli/unitrack/commit/bbd191613e24e3e79b42874c4a1b3f2c8baebb7b) and [1b06db8](https://github.com/Peyman-mxli/unitrack/commit/1b06db8eb1a813f8e4e57127f067ba9e9e914f8f). **Verification:** Original three tests reproduced defects; corrected local regressions passed 6/6 in 6.777 s; full suite passed 99/99 in 57.152 s before IP correction; IP race reproduced and corrected; combined targeted regressions passed 9/9 in 10.158 s; combined full suite passed 102/102 in 59.634 s; PR CI passed and merged.

## Affected source

- [app/services/account_security_service.py#L62-L89](https://github.com/Peyman-mxli/unitrack/blob/eee402914b70a2b3246002a388b2021fc7eb1b6e/app/services/account_security_service.py#L62-L89)
- [app/__init__.py#L924-L978](https://github.com/Peyman-mxli/unitrack/blob/eee402914b70a2b3246002a388b2021fc7eb1b6e/app/__init__.py#L924-L978)

*Investigation documented in the developer's first-person voice following an AI-assisted code review and CI inspection; proposed work is not represented as completed.*

## Actual Windows reproduction — 29 November 2026

At [1e784e5](https://github.com/Peyman-mxli/unitrack/commit/1e784e5b9a8e8c72456f074bb3cd74849d692033), I ran three isolated SQLite regression tests using the actual authentication service, independent sessions, synthetic accounts, and mocked email notifications.

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -p "test_unitrack.py" -k test_ut005 -v
```

```text
test_ut005_concurrent_failures_preserve_both_increments ... FAIL
AssertionError: 2 != 3 : Concurrent failed attempts must not lose increments

test_ut005_concurrent_fifth_failure_notifies_once ... FAIL
AssertionError: 2 != 1 : Only one committed lock transition may send an alert

test_ut005_concurrent_first_failures_create_one_state ... ERROR
sqlalchemy.exc.IntegrityError: (sqlite3.IntegrityError) UNIQUE constraint failed: login_security_states.user_id

Ran 3 tests in 3.108s
FAILED (failures=2, errors=1)
```

These are relevant lines from the actual developer-supplied PowerShell output; machine-specific paths and SQL parameters are omitted. Two notification calls were observed, not actual email delivery. The authentication service was tested directly; a production HTTP status or rate-limiter bypass was not demonstrated.

## Correction under verification

I use a transaction-scoped no-op UPDATE of the existing User row to serialize account security-state mutations, explicitly preserving the profile timestamp. After acquiring the database lock, I refresh the security state before creating it, incrementing it or committing a lock. Only a committed transition returns an email approval token; already-locked requests roll back without generating another token.

I also serialize successful login counter resets and email unlock consumption. A successful password verification cannot clear a competing active lock, and I recheck account activity and the verified password hash before finalizing authentication. Password hash verification remains outside the write lock. Email approval revalidates the current token and expiry after acquiring the account lock; a second approval must not consume the same token again. All mutation exceptions roll back. The five-attempt threshold, five-minute lock duration, 15-minute token expiry and existing POST/CSRF requirements are unchanged. No schema migration or production record changes are included.

I retained the original three tests and added regressions for concurrent email approval, successful password verification overlapping an account lock, and natural lock expiration. All six targeted tests and the subsequent 99-test full suite passed locally as recorded below; IP limiter investigation and PR CI were subsequently completed as recorded below.

The independent per-IP count-then-insert limiter was subsequently reproduced and a correction implemented below. PostgreSQL/other isolation modes, lock timeouts under production load, actual email delivery and races outside the tested account security paths remain unverified. Application-level transaction locking is not a global guarantee for unrestricted database writes.

## Actual corrected Windows regression results — 29 November 2026

I synchronized the investigation branch from `1e784e5` to [bbd1916](https://github.com/Peyman-mxli/unitrack/commit/bbd191613e24e3e79b42874c4a1b3f2c8baebb7b) and reran the targeted regression suite in my active Windows Python virtual environment. Relevant lines from my actual PowerShell output:

```text
test_ut005_concurrent_email_unlock_consumed_once ... ok
test_ut005_concurrent_failures_preserve_both_increments ... ok
test_ut005_concurrent_fifth_failure_notifies_once ... ok
test_ut005_concurrent_first_failures_create_one_state ... ok
test_ut005_correct_password_cannot_clear_concurrent_lock ... ok
test_ut005_expired_lock_starts_fresh_counter ... ok

Ran 6 tests in 6.777s

OK
```

The original three defects no longer reproduce under these regression conditions. I also verified one-use email approval under overlapping calls, preservation of a competing active account lock after successful password verification, and a fresh failure counter after natural lock expiration. The tests exercise isolated SQLite with synthetic accounts and mocked notifications, not production traffic or actual SMTP delivery. I subsequently verified the full integration suite as recorded below. The IP limiter and PR CI were subsequently verified as recorded below; other database engines remain unverified.

## Full local account-level integration verification — 29 November 2026

The developer supplied the following final console summary after the corrected account-level suite:

```text
Ran 99 tests in 57.152s

OK
```

All 99 tests passed. Only the final console summary was supplied, so I do not claim to have inspected the individual test lines, warning messages or the exact local Git revision for this run. The account-level changes were verified locally at this stage; the independent IP limiter was subsequently corrected and verified.

## Separate IP limiter reproduction preparation

I added a regression using the actual Flask login route and isolated SQLite database. It seeds a synthetic documentation-range IP's login-attempt history one request below the configured limit, then overlaps two independent test-client requests at the attempt-insert boundary. I assert exactly one admitted attempt and one HTTP 429 rejection, and verify the persisted count does not exceed the existing limit. A second independent IP is checked to ensure it is not rejected due to the first IP's history. No live endpoint, real account or production database is involved. The bounded synchronization wait allows a later serialized implementation to complete. At the time I prepared this regression, I had not changed the limiter. The subsequent actual result and correction are recorded below.

## Actual IP limiter reproduction — 29 November 2026

At [be73538](https://github.com/Peyman-mxli/unitrack/commit/be7353873ce48ce6b8087434384fac21152230c6), the developer ran the new targeted IP limiter regression in isolated SQLite. Relevant actual console output:

```text
test_ut005_ip_login_limit_concurrent_requests ... FAIL
AssertionError: 13 != 12 : IP limiter exceeded configured capacity: [401, 401]
Ran 1 test in 2.322s
FAILED (failures=1)
```

I confirmed both simultaneous requests passed the rate limiter and were rejected later by credential authentication. The persisted attempt count exceeded the existing limit by one. No live service or real account was tested.

## IP limiter correction under verification

I extracted the existing sliding-window admission logic to `app/services/auth_rate_limit_service.py`. On SQLite, a zero-row UPDATE establishes a database write transaction before the count. This does not modify historical rows. The lock serializes the count and admitted attempt insertion until commit or rollback. For PostgreSQL, I implemented a transaction-scoped SHARE ROW EXCLUSIVE table lock and require READ COMMITTED isolation. PostgreSQL is not yet tested. Unsupported dialects or isolation modes and database reservation errors fail closed with HTTP 503 rather than silently admitting a protected request. Exhausted buckets retain HTTP 429. All original action-specific limits, IP scoping, window durations, cleanup of expired history, and CSRF ordering are unchanged.

The design intentionally uses a coarse database lock rather than a new migration or process-local mutex. SQLite serializes writers and the PostgreSQL table lock serializes attempt reservations across buckets; throughput, contention and alternative isolation settings must be evaluated before production scale. I added tests for expired-window/action isolation and failed reservation rollback/recovery, retaining the original overlapping-request test. All nine UT-005 tests subsequently passed locally. The combined 102-test integration suite subsequently passed. The correction was subsequently merged; no production database change is claimed.

## Actual combined Windows regression results — 29 November 2026

I fast-forwarded from `be73538` to [1b06db8](https://github.com/Peyman-mxli/unitrack/commit/1b06db8eb1a813f8e4e57127f067ba9e9e914f8f) and executed the complete UT-005 targeted suite. Relevant lines from the actual supplied console output:

```text
test_ut005_concurrent_email_unlock_consumed_once ... ok
test_ut005_concurrent_failures_preserve_both_increments ... ok
test_ut005_concurrent_fifth_failure_notifies_once ... ok
test_ut005_concurrent_first_failures_create_one_state ... ok
test_ut005_correct_password_cannot_clear_concurrent_lock ... ok
test_ut005_expired_lock_starts_fresh_counter ... ok
test_ut005_ip_login_limit_concurrent_requests ... ok
test_ut005_ip_reservation_failure_denies_request_and_rolls_back ... ok
test_ut005_ip_window_and_action_isolation ... ok

Ran 9 tests in 10.158s

OK
```

The intentional reservation failure test logged `WARNING in __init__: Authentication rate limiter unavailable.` and passed. It verifies the HTTP 503 fail-closed response, rollback and subsequent recovery; it is not evidence of an unexpected failure. The prior IP reproduction no longer fails: the test enforces the configured capacity, HTTP 429 rejection and independent IP behavior. The expired-window and action isolation test also passes. These results establish the tested behavior in isolated SQLite, not PostgreSQL or production load. I subsequently ran the combined full integration suite; I verified PR CI at `1893b7d`: [Linux integration](https://github.com/Peyman-mxli/unitrack/actions/runs/46276612506/job/141389174674) 102/102 in 37.247 s; [Windows updater](https://github.com/Peyman-mxli/unitrack/actions/runs/46276612506/job/141389175009) 102/102 in 69.226 s plus two pre-merge main synchronization/recovery runs (93/93 in 61.317 s and 56.993 s). PowerShell 5.1 updater, new-laptop synchronization and locked-folder recovery passed. [Security audit](https://github.com/Peyman-mxli/unitrack/actions/runs/46276612487) passed dependency and committed database/secret-file checks; pip-audit reported no known vulnerabilities. I merged [PR #6](https://github.com/Peyman-mxli/unitrack/pull/6) into main at [75529ca](https://github.com/Peyman-mxli/unitrack/commit/75529cae4c411818aabc4e4819330b8be524b5a5). Post-merge CI has not yet been verified.


## UT-005 — Verified authentication concurrency correction, resolved and merged

I reproduced four authentication concurrency defects: conflicting initial security-state creation, lost failed-login increments, duplicate lock notification calls, and an IP limiter race admitting a request beyond its configured capacity. The account correction is [bbd1916](https://github.com/Peyman-mxli/unitrack/commit/bbd191613e24e3e79b42874c4a1b3f2c8baebb7b); the rate limiter correction is [1b06db8](https://github.com/Peyman-mxli/unitrack/commit/1b06db8eb1a813f8e4e57127f067ba9e9e914f8f). I serialize per-account state updates and one-use unlocks, revalidate successful password checks before clearing counters, and reserve rate-limited requests transactionally before processing them. Existing thresholds, windows and CSRF ordering remain unchanged. Actual Windows SQLite results: original account tests 2 failures and 1 error in 3.108 s; corrected account tests 6/6 in 6.777 s; intermediate full suite 99/99 in 57.152 s; original IP test 1 failure in 2.322 s; combined targeted tests 9/9 in 10.158 s; combined full suite 102/102 in 59.634 s. I verified PR CI at `1893b7d`: [Linux integration](https://github.com/Peyman-mxli/unitrack/actions/runs/46276612506/job/141389174674) 102/102 in 37.247 s; [Windows updater](https://github.com/Peyman-mxli/unitrack/actions/runs/46276612506/job/141389175009) 102/102 in 69.226 s plus two pre-merge main synchronization/recovery runs (93/93 in 61.317 s and 56.993 s). PowerShell 5.1 updater, new-laptop synchronization and locked-folder recovery passed. [Security audit](https://github.com/Peyman-mxli/unitrack/actions/runs/46276612487) passed dependency and committed database/secret-file checks; pip-audit reported no known vulnerabilities. I merged [PR #6](https://github.com/Peyman-mxli/unitrack/pull/6) into main at [75529ca](https://github.com/Peyman-mxli/unitrack/commit/75529cae4c411818aabc4e4819330b8be524b5a5). Post-merge CI has not yet been verified. No schema migration is required. PostgreSQL locking and isolation behavior, production contention, and real SMTP delivery remain unverified.

[Implementation, regression test source and actual results](../testing/2026-11-29-authentication-concurrency.md).
