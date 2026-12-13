"""Administrator WebAuthn public credentials and one-use ceremonies."""
from datetime import datetime
from app.database import db


class AdminPasskey(db.Model):
    __tablename__ = "admin_passkeys"
    id = db.Column(db.Integer, primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    rp_id = db.Column(db.String(253), nullable=False)
    credential_id = db.Column(db.LargeBinary, nullable=False, unique=True)
    public_key = db.Column(db.LargeBinary, nullable=False)
    sign_count = db.Column(db.BigInteger, nullable=False)
    label = db.Column(db.String(80), nullable=False)
    created_at = db.Column(db.DateTime, nullable=False, default=datetime.utcnow)


class AdminPasskeyChallenge(db.Model):
    __tablename__ = "admin_passkey_challenges"
    id = db.Column(db.String(64), primary_key=True)
    user_id = db.Column(db.Integer, db.ForeignKey("users.id"), nullable=False, index=True)
    purpose = db.Column(db.String(16), nullable=False)
    origin = db.Column(db.String(300), nullable=False)
    challenge = db.Column(db.LargeBinary, nullable=False)
    expires_at = db.Column(db.DateTime, nullable=False)
