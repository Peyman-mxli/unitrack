# Lesson 15 — Digital ID card generation and printing

[Course index](README.md) | [Source file](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/routes/credential_views.py)

## Learning objectives
Understand the technology, trace its implementation and security implications, and practice safely.

The card route under /credentials/card is authenticated, locates the current or requested user, checks ownership and administrator privilege, and requires an active permanent role. permanent_credential_for_user returns a signed token and manual backup code. The QR payload builder creates the scan representation; generate_qr_image_data_uri produces an image using QR-generation utilities. The backend passes person, qr_image, code, role labels and replacement requests to credential_card.html through render_template.

### Presentation and print
The card shows identity, photo, role, public ID, QR and fallback code. Jinja templates combine data with HTML and CSS. The repository README describes a printable 85.6 × 54 mm card. The browser's print dialog supports Save as PDF without rotating the credential. The report PF-05 verified PDF export but found an unwanted second page. Print CSS and browser page settings require acceptance testing.

### Practice
Open a demo member card, inspect the HTML image source without sharing the token, print to PDF and count pages. Check that refreshing and printing do not change the credential. Attempt access to another demo user's card from a student account and verify denial.

### Check your understanding
Q: What does render_template do? A: Renders HTML from a template and server-side context.
Q: Is the QR picture itself proof of authorization? A: No; the server validates its data.
Q: Does print-to-PDF create a new QR? A: No.

## Actual source excerpt
From `app/routes/credential_views.py`, lines 228–254 at the reviewed revision. Excerpt may require surrounding code.

```python
@credential_bp.route("/card")
@credential_bp.route("/card/<int:user_id>")
@login_required
def card(user_id=None):
    target = current_user if user_id is None else db.session.get(User, user_id)
    if target is None:
        abort(404)
    if target.id != current_user.id and not _admin():
        abort(403)
    if target.role not in ROLES or not target.is_active_user:
        abort(403)
    from app.routes.student_views import generate_qr_image_data_uri, build_student_access_qr_payload
    token, manual_code = permanent_credential_for_user(target)
    qr_text = build_student_access_qr_payload(target, token=token)
    image = generate_qr_image_data_uri(qr_text)
    own_qr_requests = []
    if target.id == current_user.id:
        own_qr_requests = db.session.execute(
            db.select(CredentialReplacementRequest)
            .where(CredentialReplacementRequest.user_id == current_user.id)
            .order_by(CredentialReplacementRequest.requested_at.desc(),
                      CredentialReplacementRequest.id.desc())
            .limit(20)
        ).scalars().all()
    card_base = {
        "administrativo": "admin_base.html",
        "estudiante": "student_base.html",
```

## Further study
- [Python documentation](https://docs.python.org/3/)
- [Flask documentation](https://flask.palletsprojects.com/)
- [OWASP Cheat Sheet Series](https://cheatsheetseries.owasp.org/)

[Return to course index](README.md)
