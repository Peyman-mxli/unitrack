"""Opt-in WebAuthn pilot. Existing administrator MFA remains mandatory."""
import hmac
import json
import secrets
import time
from datetime import datetime, timedelta
from urllib.parse import urlsplit

from flask import Blueprint, abort, current_app, jsonify, render_template, request, session, url_for
from flask_login import current_user, login_required
from sqlalchemy.exc import IntegrityError
from webauthn import (
    generate_registration_options, generate_authentication_options, options_to_json,
    verify_registration_response, verify_authentication_response, base64url_to_bytes,
)
from webauthn.helpers.structs import (
    AuthenticatorSelectionCriteria, ResidentKeyRequirement, UserVerificationRequirement,
    PublicKeyCredentialDescriptor,
)

from app.database import db
from app.models.admin_mfa_model import AdminMFA
from app.models.admin_passkey_model import AdminPasskey, AdminPasskeyChallenge
from app.utils.session_security import admin_factor_session_tag

passkey_bp = Blueprint("passkeys", __name__, url_prefix="/auth/admin-passkeys")
FRESH_SECONDS = 300


def relying_party():
    """Use only the deployment-configured origin, never a client-chosen RP."""
    base = str(current_app.config.get("APP_BASE_URL") or "").rstrip("/")
    parsed = urlsplit(base)
    if (not parsed.hostname or parsed.username or parsed.password or parsed.path
            or parsed.query or parsed.fragment
            or (parsed.scheme != "https" and not (parsed.scheme == "http" and parsed.hostname == "localhost"))
            or parsed.hostname == "127.0.0.1"
            or request.host_url.rstrip("/") != base):
        abort(403)
    return base, parsed.hostname


def authorized():
    if not current_app.config.get("ADMIN_PASSKEYS_ENABLED"):
        abort(404)
    if current_user.role != "administrativo" or not current_user.is_active_user:
        abort(403)
    record = db.session.get(AdminMFA, current_user.id)
    if not record or not record.enabled_at:
        # Do not allow password-only enrollment or authentication.
        abort(403)
    return relying_party()


def recent_factor():
    tag = str(session.get("admin_mfa_verified") or "")
    stamp = session.get("admin_mfa_verified_at")
    record = db.session.get(AdminMFA, current_user.id)
    return (bool(record and record.enabled_at)
            and hmac.compare_digest(tag, admin_factor_session_tag(current_user, record))
            and isinstance(stamp, int) and 0 <= time.time() - stamp <= FRESH_SECONDS)


def keys_for(rp):
    return db.session.execute(db.select(AdminPasskey).where(
        AdminPasskey.user_id == current_user.id, AdminPasskey.rp_id == rp
    ).order_by(AdminPasskey.id)).scalars().all()


def issue(purpose, origin, challenge):
    now = datetime.utcnow()
    previous = session.pop("passkey_challenge", None)
    if previous:
        db.session.execute(db.delete(AdminPasskeyChallenge).where(
            AdminPasskeyChallenge.id == previous, AdminPasskeyChallenge.user_id == current_user.id))
    db.session.execute(db.delete(AdminPasskeyChallenge).where(
        AdminPasskeyChallenge.user_id == current_user.id, AdminPasskeyChallenge.expires_at <= now))
    token = secrets.token_urlsafe(32)
    db.session.add(AdminPasskeyChallenge(id=token, user_id=current_user.id,
        purpose=purpose, origin=origin, challenge=challenge, expires_at=now + timedelta(minutes=2)))
    db.session.commit()
    session["passkey_challenge"] = token


def consume(purpose, origin):
    """Consume atomically in the database even if a signed cookie is replayed."""
    token = session.pop("passkey_challenge", None)
    if not token:
        abort(400)
    row = db.session.execute(db.select(AdminPasskeyChallenge).where(
        AdminPasskeyChallenge.id == token, AdminPasskeyChallenge.user_id == current_user.id,
        AdminPasskeyChallenge.purpose == purpose, AdminPasskeyChallenge.origin == origin,
        AdminPasskeyChallenge.expires_at > datetime.utcnow())).scalar_one_or_none()
    if row is None:
        abort(400)
    challenge = bytes(row.challenge)
    deleted = db.session.execute(db.delete(AdminPasskeyChallenge).where(
        AdminPasskeyChallenge.id == token, AdminPasskeyChallenge.user_id == current_user.id,
        AdminPasskeyChallenge.expires_at > datetime.utcnow()))
    if deleted.rowcount != 1:
        db.session.rollback()
        abort(400)
    db.session.commit()
    return challenge


def descriptors(keys):
    return [PublicKeyCredentialDescriptor(id=bytes(key.credential_id)) for key in keys]


def payload():
    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        abort(400)
    return data


@passkey_bp.get("/")
@login_required
def manage():
    _, rp = authorized()
    return render_template("auth_admin_mfa.html", mode="passkeys", keys=keys_for(rp), recent=recent_factor())


@passkey_bp.post("/register/options")
@login_required
def register_options():
    origin, rp = authorized()
    if not recent_factor():
        abort(403)
    existing = keys_for(rp)
    if len(existing) >= 10:
        abort(409)
    options = generate_registration_options(rp_id=rp, rp_name="UniTrack",
        user_id=str(current_user.id).encode("ascii"), user_name=current_user.username,
        exclude_credentials=descriptors(existing),
        authenticator_selection=AuthenticatorSelectionCriteria(
            resident_key=ResidentKeyRequirement.REQUIRED,
            user_verification=UserVerificationRequirement.REQUIRED))
    issue("register", origin, options.challenge)
    return jsonify(json.loads(options_to_json(options)))


@passkey_bp.post("/register/finish")
@login_required
def register_finish():
    origin, rp = authorized()
    if not recent_factor():
        abort(403)
    challenge = consume("register", origin)
    data = payload()
    try:
        result = verify_registration_response(credential=data["credential"],
            expected_challenge=challenge, expected_rp_id=rp, expected_origin=origin,
            require_user_verification=True)
    except Exception:
        abort(400)
    # Serialize per-account credential management and enforce the cap again.
    db.session.execute(db.select(AdminMFA).where(
        AdminMFA.user_id == current_user.id).with_for_update()).scalar_one()
    if len(keys_for(rp)) >= 10:
        db.session.rollback()
        abort(409)
    label = str(data.get("label") or "Passkey").strip()[:80] or "Passkey"
    db.session.add(AdminPasskey(user_id=current_user.id, rp_id=rp,
        credential_id=result.credential_id, public_key=result.credential_public_key,
        sign_count=result.sign_count, label=label))
    try:
        db.session.commit()
    except IntegrityError:
        db.session.rollback()
        abort(409)
    return jsonify(success=True)


@passkey_bp.post("/authenticate/options")
@login_required
def authenticate_options():
    origin, rp = authorized()
    existing = keys_for(rp)
    if not existing:
        abort(404)
    options = generate_authentication_options(rp_id=rp, allow_credentials=descriptors(existing),
        user_verification=UserVerificationRequirement.REQUIRED)
    issue("authenticate", origin, options.challenge)
    return jsonify(json.loads(options_to_json(options)))


@passkey_bp.post("/authenticate/finish")
@login_required
def authenticate_finish():
    origin, rp = authorized()
    challenge = consume("authenticate", origin)
    data = payload()
    try:
        credential = data["credential"]
        identifier = base64url_to_bytes(credential["rawId"])
        if credential["id"] != credential["rawId"]:
            abort(400)
        handle = credential.get("response", {}).get("userHandle")
        if handle is not None and base64url_to_bytes(handle) != str(current_user.id).encode("ascii"):
            abort(400)
    except Exception:
        abort(400)
    key = db.session.execute(db.select(AdminPasskey).where(
        AdminPasskey.user_id == current_user.id, AdminPasskey.rp_id == rp,
        AdminPasskey.credential_id == identifier).with_for_update()).scalar_one_or_none()
    if key is None:
        abort(400)
    try:
        result = verify_authentication_response(credential=credential, expected_challenge=challenge,
            expected_rp_id=rp, expected_origin=origin, credential_public_key=bytes(key.public_key),
            credential_current_sign_count=key.sign_count, require_user_verification=True)
        if result.credential_id != identifier:
            abort(400)
    except Exception:
        db.session.rollback()
        abort(400)
    key.sign_count = result.new_sign_count
    key_id = key.id
    db.session.commit()
    record = db.session.get(AdminMFA, current_user.id)
    if not record or not record.enabled_at:
        abort(403)
    session["admin_mfa_verified"] = admin_factor_session_tag(current_user, record)
    session["admin_mfa_verified_at"] = int(time.time())
    session["admin_passkey_id"] = key_id
    return jsonify(success=True, redirect=url_for("admin_views.admin_dashboard"))


@passkey_bp.post("/revoke")
@login_required
def revoke():
    _, rp = authorized()
    if not recent_factor():
        abort(403)
    key_id = payload().get("id")
    if type(key_id) is not int:
        abort(400)
    deleted = db.session.execute(db.delete(AdminPasskey).where(
        AdminPasskey.id == key_id, AdminPasskey.user_id == current_user.id, AdminPasskey.rp_id == rp))
    if deleted.rowcount != 1:
        db.session.rollback()
        abort(404)
    db.session.commit()
    if session.get("admin_passkey_id") == key_id:
        for name in ("admin_mfa_verified", "admin_mfa_verified_at", "admin_passkey_id"):
            session.pop(name, None)
    return jsonify(success=True)
