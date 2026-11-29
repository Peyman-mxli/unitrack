# Lesson 19 — Temporary visitor management

[Course index](README.md) | [Source file](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/services/visitor_access_service.py)

## Learning objectives
Understand the technology, trace its implementation and security implications, and practice safely.

Visitors can have a registered visitante account or a temporary pass without an account. Administrators verify identity and purpose, issue a pass, set validity, and can revoke future access. The documented duration options are 10, 20, 30, 40, 50 minutes; 1–24 hours in hourly steps; 48 or 72 hours; or custom start and end dates. The server must validate the period as well as the UI.

### Credential and visit rules
Visitor QR tokens use V. and a signed payload containing a pass ID and nonce. Manual visitor codes use VIS-. resolve_visitor_pass checks signature, nonce or backup code, and linked account state when applicable. scan_visitor first looks for an open visit. If present it records checkout, subject to duplicate protection; otherwise it rejects revoked, future or expired permissions, then records a new visit. A visitor already admitted may record exit after expiration or revocation subject to valid credential and account checks. The service includes a two-second immediate-repeat guard. VisitorPass, VisitorRequest, VisitorAccessLog and VisitorPassPhoto are distinct models.

### Practice
Issue a 10-minute demo pass, record entry, then exit. After expiration test that a new entry is rejected. In a separate run let the pass expire while inside and verify checkout remains possible. Test a revoked pass and a rapid repeat. Check visitor records in the unified history and database. Use no real visitor identity.

### Check your understanding
Q: Why preserve an exit after expiry? A: To retain an accurate record of someone already admitted.
Q: Is a pass the same as a permanent account? A: No.
Q: What did PF-08 establish? A: A demonstrated guest issuance, entry, exit and unified history; it did not close every negative test.

## Actual source excerpt
From `app/services/visitor_access_service.py`, lines 121–158 at the reviewed revision. Excerpt may require surrounding code.

```python
def scan_visitor(text):
    """Only called by the authenticated operator scanner."""
    item = resolve_visitor_pass(text)
    now = campus_now()
    open_log = db.session.execute(db.select(VisitorAccessLog).where(
        VisitorAccessLog.pass_id == item.id, VisitorAccessLog.checked_out_at.is_(None)
    ).order_by(VisitorAccessLog.id.desc())).scalars().first()
    if open_log:
        if (now - open_log.checked_in_at).total_seconds() < 2:
            raise ValueError("Entry recorded. Wait before recording an exit.")
        open_log.checked_out_at = now
        action = "check_out"
        event = open_log
    else:
        if item.revoked_at is not None:
            raise ValueError("This visitor permission was revoked.")
        if not item.starts_at <= now < item.expires_at:
            raise ValueError("Visitor permission is not active at this date/time.")
        latest = db.session.execute(db.select(VisitorAccessLog).where(
            VisitorAccessLog.pass_id == item.id
        ).order_by(VisitorAccessLog.id.desc())).scalars().first()
        if latest and latest.checked_out_at and (now - latest.checked_out_at).total_seconds() < 2:
            raise ValueError("Exit recorded. Wait before recording a new entry.")
        event = VisitorAccessLog(pass_id=item.id, checked_in_at=now)
        db.session.add(event)
        action = "check_in"
    db.session.commit()
    return {
        "success": True, "action": action, "user_name": item.full_name,
        "role": "visitante", "username": item.email or "Invitado",
        "message": "Visitor entry recorded." if action == "check_in" else "Visitor exit recorded.",
        "check_in_time": event.checked_in_at.isoformat(),
        "check_out_time": event.checked_out_at.isoformat() if event.checked_out_at else None,
    }


def request_visitor_access(user, purpose, start, end):
    if user.role != "visitante" or not user.is_active_user:
```

## Further study
- [Flask documentation](https://flask.palletsprojects.com/)
- [OWASP Cheat Sheet Series](https://cheatsheetseries.owasp.org/)
- [GitHub Actions documentation](https://docs.github.com/en/actions)

[Return to course index](README.md)


## UT-004 — Atomic visitor approval, resolved and merged

At [55add52](https://github.com/Peyman-mxli/unitrack/commit/55add521330012c4669e480302ff343a74de5d75), visitor request review claims a pending request before pass issuance and commits pass, status and reviewer metadata together. The original regression failed in 2.238 s (one orphaned pass); all three corrected regressions passed in 2.422 s, and the full Windows suite passed 89/89 in 39.034 s. No database migration was required. I verified all PR checks at `2e0b5d8`: [Linux integration](https://github.com/Peyman-mxli/unitrack/actions/runs/46265104102/job/141353250039) 89/89 in 28.142 s; [Windows updater](https://github.com/Peyman-mxli/unitrack/actions/runs/46265104102/job/141353250193) 89/89 in 33.677 s and two pre-merge main synchronization/recovery runs (86/86 in 30.454 s and 29.714 s). The Windows PowerShell 5.1 updater, new-laptop synchronization and locked-folder recovery steps passed. [Security audit](https://github.com/Peyman-mxli/unitrack/actions/runs/46265104092) passed both dependency and committed database/secret-file checks. I merged [PR #4](https://github.com/Peyman-mxli/unitrack/pull/4) into main at [6e8b8e0](https://github.com/Peyman-mxli/unitrack/commit/6e8b8e07770c36780f3fcee12450c64e6def61b3). Post-merge CI is not yet verified; historical partial passes, concurrent deactivation and other database engines remain outside the verified scope. Historical partial passes and other database engines are not verified.

[Implementation, test code and results](../testing/2026-11-29-atomic-visitor-approval.md).


## UT-003 — Verified concurrency correction, resolved and merged

I reproduced duplicate open visits for permanent university credentials and visitor passes (both original tests failed in 2.653 s, with two HTTP 200 responses and two rows per credential instead of one). At [b5533c9](https://github.com/Peyman-mxli/unitrack/commit/b5533c9f20fba61c786f8ae16f29856cee67d2bc), I serialized scan state transitions using transaction-scoped writes on the member/pass row, refreshed visit state, made checkout conditional on an open record, and preserved the two-second duplicate window using the request arrival timestamp. Corrected local Windows regressions passed 4/4 in 14.904 s; the full isolated SQLite integration suite passed 93/93 in 52.582 s at `af0cd8b` (documentation-only changes after the fix). I verified all PR checks at `a404cbb`: [Linux integration](https://github.com/Peyman-mxli/unitrack/actions/runs/46271118343/job/141372023027) 93/93 in 38.746 s; [Windows updater](https://github.com/Peyman-mxli/unitrack/actions/runs/46271118343/job/141372023148) 93/93 in 56.249 s, plus two pre-merge main synchronization/recovery runs (89/89 in 42.508 s and 42.326 s). The PowerShell 5.1 updater, new-laptop synchronization and locked-folder recovery passed. [Security audit](https://github.com/Peyman-mxli/unitrack/actions/runs/46271118425) passed both dependency and committed database/secret-file checks; pip-audit reported no known vulnerabilities. I merged [PR #5](https://github.com/Peyman-mxli/unitrack/pull/5) into main at [52903aa](https://github.com/Peyman-mxli/unitrack/commit/52903aa4d6a214a434debc6fcfccd6da779a1ded). Post-merge CI is not yet verified. No schema migration or historical record cleanup was performed. Database-level uniqueness, legacy credential concurrency, other database engines and races with credential replacement/revocation/deactivation remain unverified.

[Actual implementation, test source and results](../testing/2026-11-29-concurrent-access-scans.md).
