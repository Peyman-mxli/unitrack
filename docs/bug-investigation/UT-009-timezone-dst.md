# UT-009 — Timezone-naive campus timestamps

[Investigation index](README.md)

- **Owner:** Peyman Miyandashti — UniTrack developer and remediation owner
- **Recorded:** 29 November 2026
- **Priority:** Medium (engineering priority, not a CVSS rating)
- **Status:** Confirmed implementation; transition regression pending
- **Reviewed revision:** [eee4029](https://github.com/Peyman-mxli/unitrack/commit/eee402914b70a2b3246002a388b2021fc7eb1b6e)

## What I found

I identified a timestamp design limitation that can produce incorrect elapsed time around daylight-saving transitions.

## Root cause / evidence

campus_now obtains America/Tijuana time and then removes tzinfo with replace(tzinfo=None). Local-naive values can represent ambiguous repeated wall-clock times or skip an hour. Subtracting those values does not always produce actual elapsed time.

## Impact

Access duration, ordering and validity calculations around seasonal clock changes can be inaccurate. Mixed legacy timestamp conventions make a careless conversion risky.

## My proposed fix

I will standardize new storage on UTC instants with explicit timezone semantics, convert to campus-local time for display, and plan an additive or carefully audited migration. Ambiguous historical values must be flagged rather than guessed.

## How I will verify the fix

Use deterministic synthetic timestamps spanning the spring and autumn transitions. Verify elapsed duration, daily reporting and pass validity, and test existing-record compatibility and rollback before changing a real database.

## Resolution record

- [x] Investigation recorded
- [ ] Reproduce or confirm with the relevant regression test
- [ ] Implement and review the fix
- [ ] Verify regression and full relevant test suite
- [ ] Record fix commit, CI result and remaining limitations

**Fix commit:** Pending. **Verification:** Pending. No application change is claimed in this record.

## Affected source

- [app/utils/local_time.py#L1-L15](https://github.com/Peyman-mxli/unitrack/blob/eee402914b70a2b3246002a388b2021fc7eb1b6e/app/utils/local_time.py#L1-L15)
- [app/services/access_log_service.py#L168-L186](https://github.com/Peyman-mxli/unitrack/blob/eee402914b70a2b3246002a388b2021fc7eb1b6e/app/services/access_log_service.py#L168-L186)

*Investigation documented in the developer's first-person voice following an AI-assisted code review and CI inspection; proposed work is not represented as completed.*
