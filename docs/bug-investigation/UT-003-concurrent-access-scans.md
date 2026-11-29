# UT-003 — Concurrent access scans and duplicate visits

[Investigation index](README.md)

- **Owner:** Peyman Miyandashti — UniTrack developer and remediation owner
- **Recorded:** 29 November 2026
- **Priority:** High (engineering priority, not a CVSS rating)
- **Status:** Source-supported concurrency risk; reproduction pending
- **Reviewed revision:** [eee4029](https://github.com/Peyman-mxli/unitrack/commit/eee402914b70a2b3246002a388b2021fc7eb1b6e)

## What I found

I identified a possible race condition when multiple authorized scanners record campus access at the same time.

## Root cause / evidence

The services read the current open visit and then insert or close a visit in separate operations. Sequential two-second duplicate protection does not serialize concurrent transactions. The reviewed models do not establish a database-level invariant that guarantees only one open visit per person or pass.

## Impact

Duplicate open visits or conflicting checkout updates could corrupt presence counts and access history. Actual behavior depends on the database and transaction isolation; this has not been reproduced under load.

## My proposed fix

I will enforce one open visit per credential using compatible database constraints, serialize state transitions, handle transaction conflicts consistently and make checkout conditional on an open record. I will inspect existing data for duplicates and plan a non-destructive migration before applying constraints.

## How I will verify the fix

With synthetic accounts and an isolated database, test concurrent authorized operations, asserting that only one open visit exists and that checkout is recorded once. Verify SQLite and PostgreSQL behavior separately. Confirm no historical records are lost.

## Resolution record

- [x] Investigation recorded
- [ ] Reproduce or confirm with the relevant regression test
- [ ] Implement and review the fix
- [ ] Verify regression and full relevant test suite
- [ ] Record fix commit, CI result and remaining limitations

**Fix commit:** Pending. **Verification:** Pending. No application change is claimed in this record.

## Affected source

- [app/services/access_log_service.py#L189-L264](https://github.com/Peyman-mxli/unitrack/blob/eee402914b70a2b3246002a388b2021fc7eb1b6e/app/services/access_log_service.py#L189-L264)
- [app/services/visitor_access_service.py#L121-L147](https://github.com/Peyman-mxli/unitrack/blob/eee402914b70a2b3246002a388b2021fc7eb1b6e/app/services/visitor_access_service.py#L121-L147)
- [app/models/visitor_access_model.py#L50-L55](https://github.com/Peyman-mxli/unitrack/blob/eee402914b70a2b3246002a388b2021fc7eb1b6e/app/models/visitor_access_model.py#L50-L55)

*Investigation documented in the developer's first-person voice following an AI-assisted code review and CI inspection; proposed work is not represented as completed.*
