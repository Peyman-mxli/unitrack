# Lesson 22 — Private reports and support communication

[Course index](README.md) | [Source file](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/routes/credential_views.py)

## Learning objectives
Understand the technology, trace its implementation and security implications, and practice safely.

Authenticated users submit error reports, support requests and suggestions at /credentials/report. An administrator reviews incoming ContactMessage records and replies through a per-report conversation. A separate messages view gives users access to their own conversations. SupportConversation and SupportReply represent conversation metadata and messages. support_chat_service.py implements shared logic.

### Privacy and lifecycle
The route layer verifies login, active status, role and ownership as appropriate. The administrator can open, reply, close or delete a conversation through privileged routes. The client can request updates through the support chat update endpoint; this is not evidence of WebSocket transport. Treat all report text as untrusted; rely on suitable template escaping and avoid unsafe HTML insertion. A user must not access a different user's conversation by guessing a numeric ID. Report content should not include passwords, live QR codes or unnecessary private information.

### Practice
As a test student submit a report, reply from a test administrator, check the original user's inbox and close the conversation. Try accessing the same report with a different test account and confirm denial. Verify read and closed states, and exercise admin-only actions only on disposable records.

### Check your understanding
Q: How does support differ from notices? A: Private per-report conversation versus audience broadcast.
Q: Why check ownership on each request? A: To prevent unauthorized object access.
Q: Does the interface guarantee instant support? A: No.

## Actual source excerpt
From `app/routes/credential_views.py`, lines 161–186 at the reviewed revision. Excerpt may require surrounding code.

```python
@credential_bp.route("/messages/<int:report_id>/chat", methods=["GET", "POST"])
@login_required
def my_support_chat(report_id):
    """Only the authenticated original sender can view or respond to a thread."""
    if not current_user.is_active_user:
        abort(403)
    from app.models.support_conversation_model import SupportChatMessage
    from app.services.support_chat_service import (
        load_conversation, conversation_items, mark_chat_read
    )
    report, sender, state = load_conversation(report_id)
    if report is None or sender is None:
        abort(404)
    if sender.user_id != current_user.id:
        abort(403)
    if request.method == "POST":
        if state and state.closed_at is not None:
            abort(409, description="Esta conversación está cerrada.")
        body = str(request.form.get("message", "")).strip()
        if not 1 <= len(body) <= 3000:
            flash("Escribe un mensaje de entre 1 y 3000 caracteres.", "error")
        else:
            db.session.add(SupportChatMessage(
                report_id=report_id,
                sender_user_id=current_user.id,
                body=body,
```

## Further study
- [Flask documentation](https://flask.palletsprojects.com/)
- [OWASP Cheat Sheet Series](https://cheatsheetseries.owasp.org/)
- [GitHub Actions documentation](https://docs.github.com/en/actions)

[Return to course index](README.md)
