# UT-003 — Concurrent access scans and duplicate visits

[Investigation index](README.md)

- **Owner:** Peyman Miyandashti — UniTrack developer and remediation owner
- **Recorded:** 29 November 2026
- **Priority:** High (engineering priority, not a CVSS rating)
- **Status:** Confirmed locally; 4/4 corrected regressions passed; full suite passed 93/93 in 52.582 s; CI pending
- **Reviewed revision:** [eee4029](https://github.com/Peyman-mxli/unitrack/commit/eee402914b70a2b3246002a388b2021fc7eb1b6e)

## What I found

I confirmed a race condition when multiple authorized scanners record campus access at the same time.

## Root cause / evidence

The services read the current open visit and then insert or close a visit in separate operations. Sequential two-second duplicate protection does not serialize concurrent transactions. The reviewed models do not establish a database-level invariant that guarantees only one open visit per person or pass.

## Impact

Duplicate open visits or conflicting checkout updates could corrupt presence counts and access history. The controlled SQLite reproduction below confirms duplicate entries; other isolation modes are unverified.

## My proposed fix

I will enforce one open visit per credential using compatible database constraints, serialize state transitions, handle transaction conflicts consistently and make checkout conditional on an open record. I will inspect existing data for duplicates and plan a non-destructive migration before applying constraints.

## How I will verify the fix

With synthetic accounts and an isolated database, test concurrent authorized operations, asserting that only one open visit exists and that checkout is recorded once. Verify SQLite and PostgreSQL behavior separately. Confirm no historical records are lost.

## Resolution record

- [x] Investigation recorded
- [x] Reproduce or confirm with the relevant regression test
- [x] Implement correction on investigation branch; verification pending
- [x] Verify regression and full relevant test suite locally
- [ ] Record fix commit, CI result and remaining limitations

**Fix:** Implemented alongside this report on the investigation branch. **Verification:** Original reproduction confirmed; corrected local regressions 4/4 passed in 14.904 s; full suite passed 93/93 in 52.582 s; CI pending.

## Affected source

- [app/services/access_log_service.py#L189-L264](https://github.com/Peyman-mxli/unitrack/blob/eee402914b70a2b3246002a388b2021fc7eb1b6e/app/services/access_log_service.py#L189-L264)
- [app/services/visitor_access_service.py#L121-L147](https://github.com/Peyman-mxli/unitrack/blob/eee402914b70a2b3246002a388b2021fc7eb1b6e/app/services/visitor_access_service.py#L121-L147)
- [app/models/visitor_access_model.py#L50-L55](https://github.com/Peyman-mxli/unitrack/blob/eee402914b70a2b3246002a388b2021fc7eb1b6e/app/models/visitor_access_model.py#L50-L55)

*Investigation documented in the developer's first-person voice following an AI-assisted code review and CI inspection; proposed work is not represented as completed.*

## Actual Windows reproduction — 29 November 2026

I ran the original two regressions on [5395caf](https://github.com/Peyman-mxli/unitrack/commit/5395cafdc832194a99f383563cc37ee80a1f2ed7) against isolated SQLite:

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -p "test_unitrack.py" -k test_ut003 -v
```

```text
test_ut003_concurrent_permanent_scans_keep_one_open_visit ... FAIL
AssertionError: 2 != 1 : Duplicate visit rows; scan outcomes: [(200, 'check_in', 'Check-in completed successfully.'), (200, 'check_in', 'Check-in completed successfully.')]

test_ut003_concurrent_visitor_scans_keep_one_open_visit ... FAIL
AssertionError: 2 != 1 : Duplicate visit rows; scan outcomes: [(200, 'check_in', 'Visitor entry recorded.'), (200, 'check_in', 'Visitor entry recorded.')]

Ran 2 tests in 2.653s
FAILED (failures=2)
```

This is actual developer-supplied local output. Both requests returned HTTP 200 and created two rows instead of one for both credential types. The test invokes the real processor in independent authenticated request contexts, with a controlled overlap before insertion, not physical scanners or production traffic.

## Correction under verification

I serialize permanent member scans by acquiring a database write lock on the existing member row before reading visit state. The member update explicitly preserves updated_at. Common entry and exit functions also acquire the lock; checkout uses a conditional update of an open row. I serialize visitor scans on the existing pass row using a no-op nonce update and re-read visit state after acquiring the lock. The request arrival timestamp, captured before waiting, is used for the existing two-second duplicate window; otherwise a blocked simultaneous request could become an unintended exit or re-entry after the lock is released. Rollbacks release locks on rejected scans or exceptions. No credential value or role is changed.

I retained the two entry tests and added two overlapping checkout tests with synthetic existing visits. Tests require exactly one successful transition, one rejection and a single visit row with the correct open/closed state.

I deferred a uniqueness constraint and historical duplicate cleanup pending a non-destructive data review. This is application-level serialization for the exercised permanent and visitor paths, not a global database invariant. Legacy temporary-token/opt-in legacy ID interactions, direct database writes, credential replacement/revocation/deactivation races and PostgreSQL isolation/lock behavior are unverified. The four corrected local regressions passed; full integration suite passed; CI remains pending.

## Actual corrected Windows regression results — 29 November 2026

I synchronized the investigation branch from `5395caf` to [b5533c9](https://github.com/Peyman-mxli/unitrack/commit/b5533c9f20fba61c786f8ae16f29856cee67d2bc) with a fast-forward pull and reran the targeted tests in the active Windows Python virtual environment. Actual developer-supplied console output:

```text
test_ut003_concurrent_permanent_checkout_closes_once ... ok
test_ut003_concurrent_permanent_scans_keep_one_open_visit ... ok
test_ut003_concurrent_visitor_checkout_closes_once ... ok
test_ut003_concurrent_visitor_scans_keep_one_open_visit ... ok

Ran 4 tests in 14.904s

OK
```

The tests demonstrate one successful transition and one controlled rejection for the two simultaneous requests, preserving a single visit row and the expected open or closed state in all four scenarios. The test barriers intentionally introduce bounded waits; the timing is not a production performance measurement. I subsequently ran the full corrected integration suite as recorded below. CI and merge remain pending. Historical duplicate cleanup, database-level uniqueness and other database engines remain outside this evidence.


## UT-003 — Full local concurrency verification

I reproduced duplicate open visits for permanent university credentials and visitor passes (both original tests failed in 2.653 s, with two HTTP 200 responses and two rows per credential instead of one). At [b5533c9](https://github.com/Peyman-mxli/unitrack/commit/b5533c9f20fba61c786f8ae16f29856cee67d2bc), I serialized scan state transitions using transaction-scoped writes on the member/pass row, refreshed visit state, made checkout conditional on an open record, and preserved the two-second duplicate window using the request arrival timestamp. Corrected local Windows regressions passed 4/4 in 14.904 s; the full isolated SQLite integration suite passed 93/93 in 52.582 s at `af0cd8b` (documentation-only changes after the fix). PR CI and merge remain pending. No schema migration or historical record cleanup was performed. Database-level uniqueness, legacy credential concurrency, other database engines and races with credential replacement/revocation/deactivation remain unverified.

[Actual implementation, test source and results](../testing/2026-11-29-concurrent-access-scans.md).
