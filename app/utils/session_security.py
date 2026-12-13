"""Session binding: invalidate other sessions when any password hash changes."""
import hashlib
import hmac

from flask import current_app, session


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


def admin_factor_session_tag(user, record):
    """Bind the verified factor to this password and MFA enrollment.

    Replacing the enrollment invalidates older verified sessions without
    changing the password or exposing either MFA secret or application key.
    """
    if record is None or record.enabled_at is None:
        raise ValueError("Administrator MFA is not enrolled")
    secret = current_app.config["SECRET_KEY"]
    message = (
        f"unitrack-admin-factor-v2:{password_session_tag(user)}:"
        f"{record.created_at.isoformat()}:{record.enabled_at.isoformat()}:"
        f"{record.encrypted_secret}"
    ).encode("utf-8")
    return hmac.new(str(secret).encode("utf-8"), message, hashlib.sha256).hexdigest()
