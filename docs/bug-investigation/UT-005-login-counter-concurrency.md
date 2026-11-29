# UT-005 — Concurrent login counter updates

[Investigation index](README.md)

- **Owner:** Peyman Miyandashti — UniTrack developer and remediation owner
- **Recorded:** 29 November 2026
- **Priority:** High (engineering priority, not a CVSS rating)
- **Status:** Account-level correction verified locally: 6/6 targeted and 99/99 full tests passed; IP limiter reproduction pending
- **Reviewed revision:** [eee4029](https://github.com/Peyman-mxli/unitrack/commit/eee402914b70a2b3246002a388b2021fc7eb1b6e)

## What I found

I confirmed three defects in the database-backed login throttling and per-account failure counters.

## Root cause / evidence

The account service reads and increments failed_attempts in application memory, then commits. Concurrent transactions can lose increments or conflict when creating the initial security-state row. The IP limiter uses a count-then-insert approach. Sequential lockout tests pass, but do not establish concurrency safety.

## Impact

Lockout and throttling could behave inconsistently under parallel traffic, and conflicts could produce server errors. I reproduced lost increments, conflicting initial-row creation and duplicate lock alert calls in controlled SQLite tests. The separate IP limiter risk is not yet reproduced.

## My proposed fix

I will implement atomic increments and safe initial-row creation, serialize lock transitions, preserve the existing five-attempt policy and handle contention. I will verify email notification is generated only for a successful lock transition. I will review the IP limiter for an atomic shared enforcement design.

## How I will verify the fix

Use a disposable account and controlled concurrent test requests. Assert the expected failure count, lock state, a single lock notification and predictable error responses. Verify normal login, lock expiry and recovery still work.

## Resolution record

- [x] Investigation recorded
- [x] Reproduce or confirm with the relevant regression test
- [x] Implement correction on investigation branch; verification pending
- [ ] Verify regression and full relevant test suite
- [ ] Record fix commit, CI result and remaining limitations

**Fix:** Implemented alongside this report. **Verification:** Original three tests reproduced defects; corrected local regressions passed 6/6 in 6.777 s; full suite passed 99/99 in 57.152 s; IP limiter and CI pending.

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

I retained the original three tests and added regressions for concurrent email approval, successful password verification overlapping an account lock, and natural lock expiration. All six targeted tests and the subsequent 99-test full suite passed locally as recorded below; IP limiter investigation and CI remain pending.

The independent per-IP count-then-insert limiter remains a separate, source-supported concurrency risk requiring its own controlled reproduction and correction. PostgreSQL/other isolation modes, lock timeouts under production load, actual email delivery and races outside the tested account security paths remain unverified. Application-level transaction locking is not a global guarantee for unrestricted database writes.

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

The original three defects no longer reproduce under these regression conditions. I also verified one-use email approval under overlapping calls, preservation of a competing active account lock after successful password verification, and a fresh failure counter after natural lock expiration. The tests exercise isolated SQLite with synthetic accounts and mocked notifications, not production traffic or actual SMTP delivery. I subsequently verified the full integration suite as recorded below. GitHub CI, the independent per-IP limiter and other database engines remain unverified. No merge is claimed.

## Full local account-level integration verification — 29 November 2026

The developer supplied the following final console summary after the corrected account-level suite:

```text
Ran 99 tests in 57.152s

OK
```

All 99 tests passed. Only the final console summary was supplied, so I do not claim to have inspected the individual test lines, warning messages or the exact local Git revision for this run. The account-level changes are verified locally; the independent IP rate limiter remains open.

## Separate IP limiter reproduction preparation

I added a regression using the actual Flask login route and isolated SQLite database. It seeds a synthetic documentation-range IP's login-attempt history one request below the configured limit, then overlaps two independent test-client requests at the attempt-insert boundary. I assert exactly one admitted attempt and one HTTP 429 rejection, and verify the persisted count does not exceed the existing limit. A second independent IP is checked to ensure it is not rejected due to the first IP's history. No live endpoint, real account or production database is involved. The bounded synchronization wait allows a later serialized implementation to complete. I have not changed the limiter itself or claimed a reproduction outcome; this test awaits local execution.
