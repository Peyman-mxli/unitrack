"""Transaction-safe admission to UniTrack's existing sliding-window rate limits."""
from datetime import datetime, timedelta
import secrets

from sqlalchemy import false, text, update

from app.database import db
from app.models.auth_attempt_model import AuthAttempt


class RateLimiterUnavailable(RuntimeError):
    """The database cannot provide the transaction guarantees we require."""


def _lock_attempt_reservations():
    """Acquire a database transaction lock before counting attempts.

    SQLite starts a write transaction even when an UPDATE matches no rows.
    This prevents another writer from making an admission decision before
    the first writer commits. No historical row is modified by the UPDATE.

    PostgreSQL uses a self-conflicting table lock that also conflicts with
    ordinary writes. Require READ COMMITTED so the count performed after
    the lock sees commits made while waiting. Other dialects/isolation modes
    are not silently treated as safe.
    """
    connection = db.session.connection()
    dialect = connection.dialect.name
    if dialect == "sqlite":
        db.session.execute(
            update(AuthAttempt).where(false()).values(id=AuthAttempt.id)
            .execution_options(synchronize_session=False)
        )
    elif dialect == "postgresql":
        if connection.get_isolation_level() != "READ COMMITTED":
            raise RateLimiterUnavailable("Rate limiter requires READ COMMITTED.")
        db.session.execute(text("LOCK TABLE auth_attempts IN SHARE ROW EXCLUSIVE MODE"))
    else:
        raise RateLimiterUnavailable("Unsupported rate limiter database dialect.")


def reserve_auth_attempt(ip, action, limit, period_seconds):
    """Commit one allowed attempt, or roll back and deny an exhausted bucket.

    This operation owns its transaction, as did the original request hook.
    It preserves per-IP/per-action sliding windows and the existing expired
    history cleanup. It does not hold a lock during password verification,
    email delivery or other request processing.
    """
    try:
        _lock_attempt_reservations()
        now = datetime.utcnow()
        count = db.session.execute(
            db.select(db.func.count(AuthAttempt.id)).where(
                AuthAttempt.ip_address == ip,
                AuthAttempt.action == action,
                AuthAttempt.attempted_at >= now - timedelta(seconds=period_seconds),
            )
        ).scalar_one()
        if count >= limit:
            db.session.rollback()
            return False

        db.session.add(AuthAttempt(ip_address=ip, action=action, attempted_at=now))
        if secrets.randbelow(100) == 0:
            db.session.execute(
                db.delete(AuthAttempt).where(
                    AuthAttempt.attempted_at < now - timedelta(days=1)
                )
            )
        db.session.commit()
        return True
    except Exception:
        db.session.rollback()
        raise
