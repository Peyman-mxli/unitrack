# UT-007 — Dashboard visitor counts and cross-midnight exits

[Investigation index](README.md)

- **Owner:** Peyman Miyandashti — UniTrack developer and remediation owner
- **Recorded:** 29 November 2026
- **Priority:** Medium (engineering priority, not a CVSS rating)
- **Status:** Confirmed query behavior; UI regression pending
- **Reviewed revision:** [eee4029](https://github.com/Peyman-mxli/unitrack/commit/eee402914b70a2b3246002a388b2021fc7eb1b6e)

## What I found

I found that some administrator dashboard metrics still read only permanent-member visits and select visits by their original entry date.

## Root cause / evidence

get_today_access_logs filters AccessLog.access_date. An exit recorded after midnight belongs to the preceding entry date. Some global dashboard counters are built from AccessLog rather than the unified member/visitor event projection.

## Impact

A campus-wide metric may omit visitors, and a daily checkout total may attribute an overnight exit to the wrong day. The unified history fix does not automatically fix every separate dashboard calculation.

## My proposed fix

I will explicitly define member-only versus campus-wide metrics, derive daily entries and exits from their individual timestamps, and reuse a common event projection where appropriate. I will preserve filters and role-specific visibility.

## How I will verify the fix

Create synthetic visitor and member events, including entry before midnight and exit after midnight. Compare dashboard counts against direct database queries. Verify entry and exit appear under their respective dates and visitor inclusion matches the metric label.

## Resolution record

- [x] Investigation recorded
- [ ] Reproduce or confirm with the relevant regression test
- [ ] Implement and review the fix
- [ ] Verify regression and full relevant test suite
- [ ] Record fix commit, CI result and remaining limitations

**Fix commit:** Pending. **Verification:** Pending. No application change is claimed in this record.

## Affected source

- [app/services/access_log_service.py#L669-L793](https://github.com/Peyman-mxli/unitrack/blob/eee402914b70a2b3246002a388b2021fc7eb1b6e/app/services/access_log_service.py#L669-L793)
- [app/routes/admin_views.py#L742-L855](https://github.com/Peyman-mxli/unitrack/blob/eee402914b70a2b3246002a388b2021fc7eb1b6e/app/routes/admin_views.py#L742-L855)

*Investigation documented in the developer's first-person voice following an AI-assisted code review and CI inspection; proposed work is not represented as completed.*
