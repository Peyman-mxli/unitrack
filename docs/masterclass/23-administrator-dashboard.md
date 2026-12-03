# Lesson 23 — Administrator dashboard, users and configuration

[Course index](README.md) | [Source file](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/routes/admin_views.py)

## Learning objectives
Understand the technology, trace its implementation and security implications, and practice safely.

The administrator module brings together identity, access and account operations. admin_views.py includes dashboard, validation codes, users, access control, history, notices, support inbox and configuration. build_admin_dashboard_context prepares counters and display data; build_users_context prepares user views; build_validation_codes_context prepares code views. record_admin_action captures privileged operations. Role-specific dashboards are implemented in student_views.py, professor_views.py and personal_views.py.

### Metrics and controls
The dashboard differentiates registered users, recent online activity, open campus visits and today's entry events. Never equate web activity with physical presence. User management supports authorized account edits and role/password changes subject to rules. can_delete_user helps protect important accounts and histories. The UI is not the authorization boundary; administrator routes require both authentication and permission checks. Credential management lives under /credentials/manage and includes replacement review and temporary visitors.

### Practice
Use a disposable test database. Compare dashboard totals with source tables; create a notice, issue a test validation code and approve a demo QR replacement. Verify an audit entry for applicable privileged changes. Inspect configuration but do not change production secrets or delete real users.

### Check your understanding
Q: Why use a context-builder function? A: It separates data preparation from page rendering.
Q: What is an audit log? A: A record of privileged actions and actors.
Q: Can an online user be outside campus? A: Yes.

## Actual source excerpt
From `app/routes/admin_views.py`, lines 1090–1103 at the reviewed revision. Excerpt may require surrounding code.

```python
def admin_dashboard():
    """
    Main admin dashboard page.
    """
    if not _is_admin_user():
        return _reject_non_admin()

    context = build_admin_dashboard_context()
    return render_template("admin_dashboard.html", **context)


@admin_views_bp.route("/send-notices", methods=["GET"])
@login_required
def admin_send_notices():
```

## Further study
- [Flask documentation](https://flask.palletsprojects.com/)
- [OWASP Cheat Sheet Series](https://cheatsheetseries.owasp.org/)
- [GitHub Actions documentation](https://docs.github.com/en/actions)

[Return to course index](README.md)


## Security update — immutable account roles

Existing account roles are immutable for all application users, including administrators. The legacy role-change route rejects requests, profile editing rejects explicit role-change fields, and ordinary ORM attribute updates are guarded. When institutional responsibilities change, deactivate the obsolete account and register a new authorized account. Issued credentials and protected history prevent physical deletion; existing deactivation remains reversible. Direct database writes and bulk updates bypassing attribute events are outside this guard.

[Implementation and test evidence](../testing/2026-11-29-immutable-roles.md). Historical source excerpts above are retained for learning.


## Current release notes

PR #13 separates verified campus presence from unverified personal QR movements; the administrator's global history is not the same as a member's private personal timeline. PR #17 preserves distinct administrator scanner and global-history links, while removing duplicate member dashboard shortcuts. PR #20 updates the administrator MFA presentation, not dashboard authorization. See [current architecture](../deployment/ONLINE-ARCHITECTURE.md).
