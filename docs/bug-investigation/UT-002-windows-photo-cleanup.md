# UT-002 — Windows photo deletion and safe-updater CI failure

[Investigation index](README.md)

- **Owner:** Peyman Miyandashti — UniTrack developer and remediation owner
- **Recorded:** 29 November 2026
- **Priority:** High (engineering priority, not a CVSS rating)
- **Status:** Reproduced locally; test response lifecycle correction implemented, verification pending
- **Reviewed revision:** [eee4029](https://github.com/Peyman-mxli/unitrack/commit/eee402914b70a2b3246002a388b2021fc7eb1b6e)

## What I found

I found a real Windows regression in the automated workflow. Replacing a visitor portrait leaves the previous private file on disk when Windows reports that it is still in use.

## Root cause / evidence

The failed job logs report PermissionError: [WinError 32], followed by AssertionError: True is not false in test_visitor_photo_upload_private_credential_and_existing_pass_update. The route commits the new photo path and calls delete_profile_photo on the old path. That helper logs an OSError and returns, leaving the old file present. An unclosed image response is a plausible contributor; I have not independently proved which handle owns the lock.

[29 November 2026 workflow](https://github.com/Peyman-mxli/unitrack/actions/runs/46236541508) · [Windows job](https://github.com/Peyman-mxli/unitrack/actions/runs/46236541508/job/141263717124) · [Prior failing workflow](https://github.com/Peyman-mxli/unitrack/actions/runs/44897886305) · [Security audit](https://github.com/Peyman-mxli/unitrack/actions/runs/46236541476)

## Impact

The Windows updater stops after its test suite returns exit code 1. Later smoke tests are skipped. Old portraits may remain on disk, increasing retention and privacy risk. The main Linux integration job passed all 82 tests; the separate security audit passed. The Windows job already failed before the masterclass commit.

## My proposed fix

I will inspect send_file response ownership and test-client response lifecycle, close every response that reads a file, and verify that file handles are released. I will add bounded, safe retry or durable deferred cleanup for locked private photos, restricting deletion to owned private files and never deleting the currently referenced image. I will not weaken assertions or disable the failing CI job.

## How I will verify the fix

Run the named regression on Windows PowerShell 5.1 and the full Windows updater workflow using a temporary database. Check that the current photo is accessible only to authorized users, replaced files are deleted when safe, cleanup survives a temporary lock, and downstream smoke tests run. Confirm Linux tests still pass.

## Resolution record

- [x] Investigation recorded
- [x] Reproduce or confirm with the relevant regression test
- [x] Implement and review the test response lifecycle correction
- [ ] Verify regression and full relevant test suite
- [ ] Record fix commit, CI result and remaining limitations

**Fix commit:** Pending. **Verification:** Pending. No application change is claimed in this record.

## Affected source

- [app/services/profile_photo_service.py](https://github.com/Peyman-mxli/unitrack/blob/eee402914b70a2b3246002a388b2021fc7eb1b6e/app/services/profile_photo_service.py)
- [app/routes/credential_views.py#L404-L445](https://github.com/Peyman-mxli/unitrack/blob/eee402914b70a2b3246002a388b2021fc7eb1b6e/app/routes/credential_views.py#L404-L445)
- [tests/test_unitrack.py#L2149-L2236](https://github.com/Peyman-mxli/unitrack/blob/eee402914b70a2b3246002a388b2021fc7eb1b6e/tests/test_unitrack.py#L2149-L2236)

*Investigation documented in the developer's first-person voice following an AI-assisted code review and CI inspection; proposed work is not represented as completed.*

## Follow-up CI evidence — 29 November 2026

The [latest Windows job](https://github.com/Peyman-mxli/unitrack/actions/runs/46248878876/job/141302258036) again reported WinError 32 and one failure among 82 tests. The [Linux integration job](https://github.com/Peyman-mxli/unitrack/actions/runs/46248878876/job/141302257774) passed all 82 tests. The issue remains open; no fix is claimed.

## Local reproduction and response-lifecycle correction — 29 November 2026

On local Windows Python 3.11, the isolated visitor-photo regression failed after 3.047 seconds. `delete_profile_photo` raised WinError 32, the old-photo absence assertion failed, and unittest reported `ResourceWarning: unclosed file <_io.BufferedReader ...>` for the same test-generated visitor portrait. Inspection shows the test retained the `send_file` response while requesting replacement. The account-photo regression also retained a file response. I changed the relevant test-client requests to context managers so responses close before replacement or cleanup, including the legacy portrait, public logo and visitor QR responses. I retained the old-photo deletion and authorization assertions and added assertions that test-only cleanup actually removes the stored portraits. No production route, deletion policy or authorization logic was changed. This addresses the identified test lifecycle defect; production concurrent reads and durable deferred cleanup remain unverified and should be evaluated separately if needed. Local rerun and cross-platform CI are pending.
