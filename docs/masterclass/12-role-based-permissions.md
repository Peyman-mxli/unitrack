# Lesson 12 — Role-based access control and authorization

[Course index](README.md) | [Source file](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/routes/credential_views.py)

## Learning objectives
Understand the technology, trace its implementation and security implications, and practice safely.

Authentication identifies a user; authorization determines what they may do. UniTrack roles are administrativo, docente, estudiante, personal and visitante. The first four can have permanent credentials; visitors may have temporary passes or visitor accounts.

### Enforcing permissions
Flask-Login's @login_required protects authenticated routes. It is not a role check. The _admin helper checks authentication, active account status and the administrator role. The credential card route uses ownership checks: users may access their own cards, while administrators can access other permanent members' cards. Unauthorized access returns 403, absent records 404. This helps prevent IDOR (Insecure Direct Object Reference). Hiding buttons in HTML does not secure routes. Check privileges on each operation, including photo serving, support conversations, code issuance and QR replacements.

Authorized operators record official campus events. The legacy local demonstration-only self-scan capability is disabled in hosted/production operation, while PR #13 provides separate unverified own-QR reporting for students, teachers, workers and linked registered visitors. Do not equate self-reported events with physical verification. See [role-scoped history](../testing/ROLE-ACCESS-HISTORY-LIVE.md).

### Practice
Create isolated student and administrator test accounts. Compare access to administrative pages and to another test user's credential. Verify denial is server-side and no database mutation occurs. Review role checks in admin_views.py, credential_views.py and the shared application hooks.

### Check your understanding
Q: What is RBAC? A: Role-Based Access Control.
Q: What is IDOR? A: Access to a record through its identifier without a required authorization check.
Q: Why apply least privilege? A: Users should receive only the permissions needed for their duties.

## Actual source excerpt
From `app/routes/credential_views.py`, lines 26–29 at the reviewed revision. Excerpt may require surrounding code.

```python
def _admin():
    return current_user.is_authenticated and current_user.is_active_user and current_user.role == "administrativo"


```

## Further study
- [Python documentation](https://docs.python.org/3/)
- [Flask documentation](https://flask.palletsprojects.com/)
- [OWASP Cheat Sheet Series](https://cheatsheetseries.owasp.org/)

[Return to course index](README.md)


## Security update — immutable account roles

Existing account roles are immutable for all application users, including administrators. The legacy role-change route rejects requests, profile editing rejects explicit role-change fields, and ordinary ORM attribute updates are guarded. When institutional responsibilities change, deactivate the obsolete account and register a new authorized account. Issued credentials and protected history prevent physical deletion; existing deactivation remains reversible. Direct database writes and bulk updates bypassing attribute events are outside this guard.

[Implementation and test evidence](../testing/2026-11-29-immutable-roles.md). Historical source excerpts above are retained for learning.
