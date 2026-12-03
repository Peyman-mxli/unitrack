# Lesson 27 — Final technical project defense

[Course index](README.md) | [Source file](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/services/permanent_credential_service.py)

## Learning objectives
Understand the technology, trace its implementation and security implications, and practice safely.

UniTrack is an academic full-stack campus digital identity and QR access-control platform developed for Proyecto Integrador II at Universidad Politécnica de Baja California. It supports preventive security through verified account registration, permanent digital credentials, authorized entry/exit records, temporary visitor passes, notices and private support. It is not an officially adopted UPBC gate system, does not detect weapons and does not physically operate gates.

### Explain the architecture
Browser (HTML/CSS/JavaScript) → HTTP → Flask routes and request security → Python services → SQLAlchemy models → SQLite for isolated development or managed Supabase PostgreSQL for production → response rendered with Jinja2 or JSON. Explain client/server boundaries and separation of concerns. Stack: Python 3.11, Flask 3.1.3, Flask-Login 0.6.3, Flask-SQLAlchemy 3.1.1, SQLAlchemy 2.0.48, Flask-Migrate 4.1.0, Jinja2 3.1.6, Werkzeug 3.1.9, itsdangerous 2.2.0, qrcode 8.2, Pillow 13.0.0, cryptography 50.0.0, Gunicorn 23.0.0 and PostgreSQL driver, plus jsQR, Git and GitHub Actions. Dependency declarations are not proof every feature is used.

### Defense walkthrough
Demonstrate admin-issued one-time registration code, test account login, stable credential, operator entry and exit, replacement and old-QR rejection, a temporary visitor and unified timeline. Describe scrypt, password history, lockout, signed QR generations, RBAC, CSRF, session binding, TOTP and photo validation. Explain the omitted visitor table bug and additive photo association. Discuss tests honestly: 82 automated passes reported 21 November, eight manually favorable cases with print defect, PF-09–22 pending/partial, PF-23 automatic pass with visual acceptance pending.

### Practice
Prepare a 10-minute demonstration using synthetic users and redacted screenshots. Draw an ER diagram and request sequence. Explain a limitation and a mitigation for every major feature. Never publish live QR codes or personal data.

### Defense questions and model answers
Q: Why Flask? A: A lightweight Python framework for routes, templates and extensible services.
Q: Why SQLAlchemy? A: Relational model mapping and transaction management.
Q: What makes the QR secure? A: Signed data plus account, generation and permission checks; it can still be copied.
Q: What is the key project limitation? A: Software verification does not replace physical security and full production acceptance.
Q: What did you learn? A: Full-stack architecture, database transactions, authentication, authorization, cryptographic controls, testing and version control.

## Actual source excerpt
From `app/services/permanent_credential_service.py`, lines 126–156 at the reviewed revision. Excerpt may require surrounding code.

```python
def review_replacement(request_id, admin, approve):
    if admin.role != "administrativo":
        raise ValueError("Only administrators can approve QR replacements.")
    item = db.session.get(CredentialReplacementRequest, request_id)
    if item is None or item.status != "pending":
        raise ValueError("Request is already reviewed or does not exist.")
    if approve:
        user = db.session.get(User, item.user_id)
        credential = get_or_create_credential(user)
        credential.generation += 1
        credential.code_hash = _hash_code(_code(user, credential.generation))
        credential.replaced_at = datetime.utcnow()
    item.status = "approved" if approve else "rejected"
    item.reviewed_at = datetime.utcnow()
    item.reviewed_by = admin.id
    # Commit credential rotation and the audit event atomically.
    from app.models.admin_audit_model import AdminAuditLog
    db.session.add(AdminAuditLog(
        actor_id=admin.id,
        actor_username=admin.username,
        action="qr_replacement_" + item.status,
        target_user_id=item.user_id,
        target_username=user.username if approve else (
            db.session.get(User, item.user_id).username
            if db.session.get(User, item.user_id) else None
        ),
        details=f"QR replacement request #{item.id}: {item.status}",
    ))
    db.session.commit()
    return item

```

## Further study
- [Flask documentation](https://flask.palletsprojects.com/)
- [OWASP Cheat Sheet Series](https://cheatsheetseries.owasp.org/)
- [GitHub Actions documentation](https://docs.github.com/en/actions)

[Return to course index](README.md)


## Current defense checkpoint

Explain why the online deployment separates Render/Gunicorn application hosting, Supabase PostgreSQL and private Storage, and Brevo transactional mail. Show how the password-authenticated administrator reaches the second-factor challenge without gaining protected dashboard access. PR #20's branding is visually accepted; anonymous production denial and complete live role/MFA checks remain pending. Cite [current architecture](../deployment/ONLINE-ARCHITECTURE.md) and [MFA release evidence](../testing/ADMIN-MFA-BRANDING.md). Do not claim full operational certification.
