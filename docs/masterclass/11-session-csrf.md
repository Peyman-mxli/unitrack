# Lesson 11 — Session management and CSRF

[Course index](README.md) | [Source file](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/utils/session_security.py)

## Learning objectives
Understand the technology, trace its implementation and security implications, and practice safely.

HTTP is stateless. Flask-Login and Flask sessions associate requests with an authenticated user. The session tag binds the user ID and current password hash to an HMAC-SHA256 computed with the server's SECRET_KEY. bind_authenticated_session stores the tag. is_current_password_session compares it using hmac.compare_digest. Password changes therefore invalidate tags associated with older hashes.

### Cookies and requests
HttpOnly restricts ordinary JavaScript access to cookies; SameSite=Lax restricts some cross-site sends; Secure restricts cookies to HTTPS and is enabled conditionally in hosted/production configuration. The permanent session lifetime is 12 hours; the remember-cookie duration is seven days. These settings reduce risk but do not protect against every XSS or CSRF scenario.

CSRF is an unwanted state-changing request sent from another origin using a victim's authenticated browser. Inspect app/__init__.py request hooks and templates to see the actual token handling. State-changing requests need the applicable CSRF check, including authenticated JSON requests; passive QR GET requests must not create access logs. An illustrative form has a hidden csrf_token field whose value comes from the server. Never treat SameSite alone as a full defense.

### Practice
With two local test browsers signed into the same account, change its password and check the other session is invalidated. Inspect cookie flags without copying cookie contents. Use the test client to compare an authenticated mutation with and without its required CSRF token. Test only your own local application.

### Check your understanding
Q: Why HMAC instead of an unkeyed hash for session binding? A: It authenticates the tag with a server secret.
Q: Why should GET not change state? A: Browsers and automated previews may perform GET without user intent.
Q: What is CSRF? A: An unintended authenticated request induced by another site.

## Actual source excerpt
From `app/utils/session_security.py`, lines 8–22 at the reviewed revision. Excerpt may require surrounding code.

```python
def password_session_tag(user):
    secret = current_app.config["SECRET_KEY"]
    message = f"unitrack-session-v1:{user.id}:{user.password_hash}".encode("utf-8")
    return hmac.new(str(secret).encode("utf-8"), message, hashlib.sha256).hexdigest()


def bind_authenticated_session(user):
    """Call immediately after a successful login or password change."""
    session["password_session_tag"] = password_session_tag(user)


def is_current_password_session(user):
    supplied = session.get("password_session_tag")
    return bool(supplied) and hmac.compare_digest(str(supplied), password_session_tag(user))

```

## Further study
- [Python documentation](https://docs.python.org/3/)
- [Flask documentation](https://flask.palletsprojects.com/)
- [OWASP Cheat Sheet Series](https://cheatsheetseries.owasp.org/)

[Return to course index](README.md)
