# UT-015 — Concurrent notice read receipts

[Investigation index](README.md)

**Owner:** Peyman Miyandashti — UniTrack developer and remediation owner  
**Recorded:** 29 November 2026  
**Priority:** Medium (engineering priority, not formal CVSS)  
**Status:** Source-supported concurrency risk; regression pending  
**Reviewed revision:** [17a4561](https://github.com/Peyman-mxli/unitrack/commit/17a456163c20f03ec296c8211ff89c1ed5842da4)

## What I found

I found that the service describes marking an announcement read as idempotent, but implements a check-then-insert pattern.

## Root cause and evidence

Two requests can both observe that a receipt is missing and both attempt to insert the same composite primary key (user_id, notice_id). The bulk mark-all operation uses the same pattern. The database uniqueness guarantee prevents duplicate rows but one request may fail unless contention is handled.

## Impact

Parallel browser tabs or repeated requests may produce an error instead of an idempotent success. This is a concurrency risk, not a demonstrated production error.

## My proposed fix

I will use a database-compatible conflict-safe insert or handle the specific duplicate-key conflict safely, preserving recipient/role authorization and avoiding unintended rollback of unrelated changes.

## Regression and acceptance plan

Use isolated concurrent requests to mark one visible notice read and to mark all read. Verify one receipt per user/notice, successful idempotent results and denial of unauthorized notices.

## Affected source

- [app/services/university_notice_service.py#L68-L99](https://github.com/Peyman-mxli/unitrack/blob/17a456163c20f03ec296c8211ff89c1ed5842da4/app/services/university_notice_service.py#L68-L99)
- [app/models/university_notice_read_model.py](https://github.com/Peyman-mxli/unitrack/blob/17a456163c20f03ec296c8211ff89c1ed5842da4/app/models/university_notice_read_model.py)

## Resolution

Investigation recorded. Implementation, regression tests and fix commit remain pending. This is an AI-assisted source review, documented in the maintainer's first-person voice.
