# Lesson 17 — Entry and exit services

[Course index](README.md) | [Source file](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/services/access_log_service.py)

## Learning objectives
Understand the technology, trace its implementation and security implications, and practice safely.

The access-control service is separate from academic attendance. AccessLog stores one visit with check_in_time and a nullable check_out_time, access status, method and notes. The legacy student_id field references users.id even for other supported permanent roles. campus_now supplies campus-local time; inspect local_time.py rather than assuming all stored timestamps are UTC.

### Business rules
An authorized valid scan when no visit is open records entry. A subsequent deliberate scan closes the visit and records exit. A timeline may display two events from one database row. Permanent and temporary visitor credentials follow distinct validation flows. Unauthorized scans, expired credentials, or accidental duplicate submissions should not create unwanted events. A public QR link opened with GET must not write an access record.

The real service supports role checks and scan parsing; app/routes/admin_views.py and role-specific routes coordinate operator submissions. The legacy local student demonstration is not evidence of physical presence. In current releases, private own-QR movements for students, teachers, workers and linked visitors are separately recorded as unverified personal reports; only authorized operator scans establish the official gate timeline. See [PR #13 and role history](../testing/ROLE-ACCESS-HISTORY-LIVE.md).

### Practice
In a test database scan an authorized demo credential, verify an open visit, then deliberately scan again and verify exit. Test repeated rapid submissions and compare before/after database rows. Check time-zone presentation in Mexicali. Do not use a real gate or live credentials.

### Check your understanding
Q: Why is check_out_time nullable? A: An open visit has not ended.
Q: Are 23 timeline movements necessarily 23 people? A: No.
Q: Why separate classroom attendance? A: Campus access and attendance have different semantics.

## Actual source excerpt
From `app/services/access_log_service.py`, lines 20–39 at the reviewed revision. Excerpt may require surrounding code.

```python
def get_current_system_datetime():
    """
    Return the real current local server datetime.

    Why this fix exists:
    The previous code used datetime.utcnow(), which can make the UI show
    shifted or seemingly random hours if your app/server/display expects
    local time. Using datetime.now() keeps check-in/check-out timestamps
    aligned with the real local time used by the app.
    """
    return campus_now()


def normalize_access_role(role_value):
    return (role_value or "").strip().lower()


def is_access_role_allowed(role_value):
    return normalize_access_role(role_value) in ALLOWED_ACCESS_ROLES

```

## Further study
- [Python documentation](https://docs.python.org/3/)
- [Flask documentation](https://flask.palletsprojects.com/)
- [OWASP Cheat Sheet Series](https://cheatsheetseries.owasp.org/)

[Return to course index](README.md)


## UT-003 — Verified concurrency correction, resolved and merged

I reproduced duplicate open visits for permanent university credentials and visitor passes (both original tests failed in 2.653 s, with two HTTP 200 responses and two rows per credential instead of one). At [b5533c9](https://github.com/Peyman-mxli/unitrack/commit/b5533c9f20fba61c786f8ae16f29856cee67d2bc), I serialized scan state transitions using transaction-scoped writes on the member/pass row, refreshed visit state, made checkout conditional on an open record, and preserved the two-second duplicate window using the request arrival timestamp. Corrected local Windows regressions passed 4/4 in 14.904 s; the full isolated SQLite integration suite passed 93/93 in 52.582 s at `af0cd8b` (documentation-only changes after the fix). I verified all PR checks at `a404cbb`: [Linux integration](https://github.com/Peyman-mxli/unitrack/actions/runs/46271118343/job/141372023027) 93/93 in 38.746 s; [Windows updater](https://github.com/Peyman-mxli/unitrack/actions/runs/46271118343/job/141372023148) 93/93 in 56.249 s, plus two pre-merge main synchronization/recovery runs (89/89 in 42.508 s and 42.326 s). The PowerShell 5.1 updater, new-laptop synchronization and locked-folder recovery passed. [Security audit](https://github.com/Peyman-mxli/unitrack/actions/runs/46271118425) passed both dependency and committed database/secret-file checks; pip-audit reported no known vulnerabilities. I merged [PR #5](https://github.com/Peyman-mxli/unitrack/pull/5) into main at [52903aa](https://github.com/Peyman-mxli/unitrack/commit/52903aa4d6a214a434debc6fcfccd6da779a1ded). Post-merge CI is not yet verified. No schema migration or historical record cleanup was performed. Database-level uniqueness, legacy credential concurrency, other database engines and races with credential replacement/revocation/deactivation remain unverified.

[Actual implementation, test source and results](../testing/2026-11-29-concurrent-access-scans.md).
