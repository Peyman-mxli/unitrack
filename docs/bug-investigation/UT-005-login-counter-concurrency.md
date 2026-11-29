# UT-005 — Concurrent login counter updates

[Investigation index](README.md)

- **Owner:** Peyman Miyandashti — UniTrack developer and remediation owner
- **Recorded:** 29 November 2026
- **Priority:** High (engineering priority, not a CVSS rating)
- **Status:** Source-supported concurrency risk; reproduction pending
- **Reviewed revision:** [eee4029](https://github.com/Peyman-mxli/unitrack/commit/eee402914b70a2b3246002a388b2021fc7eb1b6e)

## What I found

I identified a potential reliability gap in the database-backed login throttling and per-account failure counters.

## Root cause / evidence

The account service reads and increments failed_attempts in application memory, then commits. Concurrent transactions can lose increments or conflict when creating the initial security-state row. The IP limiter uses a count-then-insert approach. Sequential lockout tests pass, but do not establish concurrency safety.

## Impact

Lockout and throttling could behave inconsistently under parallel traffic, and conflicts could produce server errors. This is a code-level risk rather than a demonstrated bypass.

## My proposed fix

I will implement atomic increments and safe initial-row creation, serialize lock transitions, preserve the existing five-attempt policy and handle contention. I will verify email notification is generated only for a successful lock transition. I will review the IP limiter for an atomic shared enforcement design.

## How I will verify the fix

Use a disposable account and controlled concurrent test requests. Assert the expected failure count, lock state, a single lock notification and predictable error responses. Verify normal login, lock expiry and recovery still work.

## Resolution record

- [x] Investigation recorded
- [ ] Reproduce or confirm with the relevant regression test
- [ ] Implement and review the fix
- [ ] Verify regression and full relevant test suite
- [ ] Record fix commit, CI result and remaining limitations

**Fix commit:** Pending. **Verification:** Pending. No application change is claimed in this record.

## Affected source

- [app/services/account_security_service.py#L62-L89](https://github.com/Peyman-mxli/unitrack/blob/eee402914b70a2b3246002a388b2021fc7eb1b6e/app/services/account_security_service.py#L62-L89)
- [app/__init__.py#L924-L978](https://github.com/Peyman-mxli/unitrack/blob/eee402914b70a2b3246002a388b2021fc7eb1b6e/app/__init__.py#L924-L978)

*Investigation documented in the developer's first-person voice following an AI-assisted code review and CI inspection; proposed work is not represented as completed.*
