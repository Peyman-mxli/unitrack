# UT-004 — Non-atomic visitor request approval

[Investigation index](README.md)

- **Owner:** Peyman Miyandashti — UniTrack developer and remediation owner
- **Recorded:** 29 November 2026
- **Priority:** High (engineering priority, not a CVSS rating)
- **Status:** Resolved; local and PR CI passed; merged
- **Reviewed revision:** [eee4029](https://github.com/Peyman-mxli/unitrack/commit/eee402914b70a2b3246002a388b2021fc7eb1b6e)

## What I found

I found that visitor request approval creates a pass before committing the final approval state.

## Root cause / evidence

review_visitor_request calls issue_visitor_pass, which commits internally. It then changes the request status and commits again. A failure in the second transaction can leave an issued pass attached to a request that still appears pending.

## Impact

Inconsistent approval state, confusing administration, and possible duplicate passes when a request is retried.

## My proposed fix

I will allow pass issuance to participate in the caller's transaction using a flush rather than an unconditional commit. I will make review conditional on a pending request and commit issuance and status together, with rollback on failure. I will preserve direct guest issuance behavior.

## How I will verify the fix

Inject a failure before the approval transaction commits and verify no pass or approved state remains. Test a successful approval, a repeated review and simultaneous reviews; exactly one pass must be issued for the request.

## Resolution record

- [x] Investigation recorded
- [x] Reproduce or confirm with the relevant regression test
- [x] Implement correction on test branch
- [x] Verify regression and full relevant test suite
- [x] Record fix commit, CI result and remaining limitations

**Fix commit:** [55add52](https://github.com/Peyman-mxli/unitrack/commit/55add521330012c4669e480302ff343a74de5d75). **Verification:** local 89/89 passed; Linux and Windows CI passed; merged in [6e8b8e0](https://github.com/Peyman-mxli/unitrack/commit/6e8b8e07770c36780f3fcee12450c64e6def61b3).

## Affected source

- [app/services/visitor_access_service.py#L31-L55](https://github.com/Peyman-mxli/unitrack/blob/eee402914b70a2b3246002a388b2021fc7eb1b6e/app/services/visitor_access_service.py#L31-L55)
- [app/services/visitor_access_service.py#L179-L199](https://github.com/Peyman-mxli/unitrack/blob/eee402914b70a2b3246002a388b2021fc7eb1b6e/app/services/visitor_access_service.py#L179-L199)

*Investigation documented in the developer's first-person voice following an AI-assisted code review and CI inspection; proposed work is not represented as completed.*

## Actual Windows reproduction — 29 November 2026

On commit [b56e9f2](https://github.com/Peyman-mxli/unitrack/commit/b56e9f252cbd2e23c2455d3d45b122492afcc148), the isolated regression failed in 2.238 s: the request remained pending after an injected approval-state write failure, but the pass count was 1 instead of 0. No real visitor data was used. This confirms the partial-commit defect.

## Correction under verification

Direct guest issuance retains its default commit behavior. During request approval, pass issuance flushes without committing, and the request status and reviewer metadata commit in the same transaction. A conditional pending-only UPDATE claims the request before issuing the pass; the transaction rolls back on exceptions. The review route validates the explicit decision and reports errors without leaving a failed transaction. Added independent-session simultaneous review and rejection tests. No schema migration or cleanup of historical partial passes is included. The concurrency regression uses isolated SQLite; other database backends and concurrent user deactivation are not verified.

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -p "test_unitrack.py" -k test_visitor_approval -v
```

Actual: 3/3 passed in 2.422 s. Full suite: 89/89 passed in 39.034 s.


## UT-004 — Atomic visitor approval, resolved and merged

At [55add52](https://github.com/Peyman-mxli/unitrack/commit/55add521330012c4669e480302ff343a74de5d75), visitor request review claims a pending request before pass issuance and commits pass, status and reviewer metadata together. The original regression failed in 2.238 s (one orphaned pass); all three corrected regressions passed in 2.422 s, and the full Windows suite passed 89/89 in 39.034 s. No database migration was required. I verified all PR checks at `2e0b5d8`: [Linux integration](https://github.com/Peyman-mxli/unitrack/actions/runs/46265104102/job/141353250039) 89/89 in 28.142 s; [Windows updater](https://github.com/Peyman-mxli/unitrack/actions/runs/46265104102/job/141353250193) 89/89 in 33.677 s and two pre-merge main synchronization/recovery runs (86/86 in 30.454 s and 29.714 s). The Windows PowerShell 5.1 updater, new-laptop synchronization and locked-folder recovery steps passed. [Security audit](https://github.com/Peyman-mxli/unitrack/actions/runs/46265104092) passed both dependency and committed database/secret-file checks. I merged [PR #4](https://github.com/Peyman-mxli/unitrack/pull/4) into main at [6e8b8e0](https://github.com/Peyman-mxli/unitrack/commit/6e8b8e07770c36780f3fcee12450c64e6def61b3). Post-merge CI is not yet verified; historical partial passes, concurrent deactivation and other database engines remain outside the verified scope. Historical partial passes and other database engines are not verified.

[Actual implementation, test source and results](../testing/2026-11-29-atomic-visitor-approval.md).
