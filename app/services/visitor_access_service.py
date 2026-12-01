"""Admin-approved temporary visitor QR passes and recorded campus movements."""
from datetime import datetime, timedelta
import hashlib
import hmac
import secrets

from flask import current_app
from itsdangerous import URLSafeSerializer, BadSignature
from app.database import db
from app.models.user_model import User
from app.models.visitor_access_model import VisitorPass, VisitorRequest, VisitorAccessLog, VisitorPassPhoto
from app.utils.local_time import campus_now

MAX_PASS_DAYS = 366
MAX_REQUEST_DAYS = 90


def parse_period(start, end):
    try:
        starts = datetime.fromisoformat(str(start))
        expires = datetime.fromisoformat(str(end))
    except (ValueError, TypeError) as exc:
        raise ValueError("Enter valid start and expiration dates/times.") from exc
    if starts.tzinfo is not None or expires.tzinfo is not None:
        raise ValueError("Use local campus times without a timezone offset.")
    if expires <= starts or expires - starts > timedelta(days=MAX_PASS_DAYS):
        raise ValueError("Expiration must be later than start, within one year.")
    return starts, expires


def issue_visitor_pass(admin, full_name, purpose, start, end, email="", linked_user=None, photo_path=None, *, commit=True):
    """Stage a visitor pass; direct issuance commits, approval owns its transaction."""
    if admin.role != "administrativo" or not admin.is_active_user:
        raise ValueError("Only an active administrator can issue visitor passes.")
    starts, expires = parse_period(start, end)
    if expires <= campus_now():
        raise ValueError("The visitor pass must expire in the future.")
    full_name, purpose, email = (str(full_name or "").strip(),
                               str(purpose or "").strip(), str(email or "").strip())
    if not 2 <= len(full_name) <= 180 or not 3 <= len(purpose) <= 300 or len(email) > 160:
        raise ValueError("Provide valid visitor name, purpose and optional email.")
    if linked_user is not None and (linked_user.role != "visitante" or not linked_user.is_active_user):
        raise ValueError("Linked visitor account is inactive or invalid.")
    item = VisitorPass(
        full_name=full_name, purpose=purpose, email=email, issued_by=admin.id,
        linked_user_id=linked_user.id if linked_user else None,
        nonce=secrets.token_urlsafe(24), starts_at=starts, expires_at=expires,
    )
    db.session.add(item)
    if photo_path:
        db.session.flush()
        db.session.add(VisitorPassPhoto(pass_id=item.id, photo_path=photo_path))
    if commit:
        db.session.commit()
    else:
        db.session.flush()
    return item


def _serializer():
    return URLSafeSerializer(current_app.config["SECRET_KEY"], salt="unitrack-visitor-qr-v1")


def visitor_token(pass_record):
    return "V." + _serializer().dumps({"id": pass_record.id, "nonce": pass_record.nonce})


def visitor_code(pass_record):
    material = hmac.new(str(current_app.config["SECRET_KEY"]).encode(),
                        f"visitor:{pass_record.id}:{pass_record.nonce}".encode(),
                        hashlib.sha256).digest()
    alphabet = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"
    bits = int.from_bytes(material[:10], "big")
    letters = "".join(alphabet[(bits >> shift) & 31] for shift in range(75, -1, -5))
    return "VIS-" + "-".join(letters[i:i+4] for i in range(0, 16, 4))


def is_visitor_credential(text):
    raw = str(text or "").strip()
    if "scan_token=" in raw:
        from urllib.parse import parse_qs, urlparse
        raw = parse_qs(urlparse(raw).query).get("scan_token", [""])[0]
    return raw.startswith("V.") or raw.upper().startswith("VIS-")


def resolve_visitor_pass(text):
    raw = str(text or "").strip()
    if "scan_token=" in raw:
        from urllib.parse import parse_qs, urlparse
        raw = parse_qs(urlparse(raw).query).get("scan_token", [""])[0]
    if raw.startswith("V."):
        try:
            payload = _serializer().loads(raw[2:])
        except (BadSignature, ValueError, TypeError) as exc:
            raise ValueError("Invalid visitor QR signature.") from exc
        if not isinstance(payload, dict) or not isinstance(payload.get("id"), int):
            raise ValueError("Invalid visitor QR.")
        item = db.session.get(VisitorPass, payload["id"])
        if not item or not hmac.compare_digest(item.nonce, str(payload.get("nonce", ""))):
            raise ValueError("Visitor QR was revoked or is invalid.")
    elif raw.upper().startswith("VIS-"):
        # No raw name/ID is ever accepted as a guest credential.
        # The short code is 80-bit unpredictable and matched in constant time.
        normalized = raw.upper().replace(" ", "")
        item = None
        for candidate in db.session.execute(db.select(VisitorPass).where(
            VisitorPass.expires_at >= campus_now() - timedelta(days=30)
        )).scalars():
            if hmac.compare_digest(visitor_code(candidate), normalized):
                item = candidate
                break
        if item is None:
            raise ValueError("Unknown visitor code.")
    else:
        raise ValueError("Invalid visitor credential.")
    # Revocation blocks any NEW entry, but an already-admitted visitor may
    # still scan out so the exit is faithfully recorded.
    if item.linked_user_id is not None:
        user = db.session.get(User, item.linked_user_id)
        if not user or user.role != "visitante" or not user.is_active_user:
            raise ValueError("Visitor account is inactive.")
    return item


def scan_visitor(text):
    """Only called by the authenticated operator scanner."""
    from sqlalchemy import update
    received_at = campus_now()
    try:
        item = resolve_visitor_pass(text)
        # A no-op write locks the existing pass even on SQLite.
        changed = db.session.execute(
            update(VisitorPass).where(VisitorPass.id == item.id)
            .values(nonce=VisitorPass.nonce).execution_options(synchronize_session=False)
        )
        if changed.rowcount != 1:
            raise ValueError("Visitor permission is unavailable.")
        db.session.refresh(item)
        item = resolve_visitor_pass(text)
        now = campus_now()
        open_log = db.session.execute(db.select(VisitorAccessLog).where(
            VisitorAccessLog.pass_id == item.id, VisitorAccessLog.checked_out_at.is_(None)
        ).order_by(VisitorAccessLog.id.desc()).execution_options(populate_existing=True)).scalars().first()
        if open_log:
            if (received_at - open_log.checked_in_at).total_seconds() < 2:
                raise ValueError("Entry recorded. Wait before recording an exit.")
            changed = db.session.execute(
                update(VisitorAccessLog).where(
                    VisitorAccessLog.id == open_log.id,
                    VisitorAccessLog.checked_out_at.is_(None),
                ).values(checked_out_at=now).execution_options(synchronize_session=False)
            )
            if changed.rowcount != 1:
                raise ValueError("This visitor entry has already been closed.")
            db.session.refresh(open_log)
            action = "check_out"
            event = open_log
        else:
            if item.revoked_at is not None:
                raise ValueError("This visitor permission was revoked.")
            if not item.starts_at <= now < item.expires_at:
                raise ValueError("Visitor permission is not active at this date/time.")
            latest = db.session.execute(db.select(VisitorAccessLog).where(
                VisitorAccessLog.pass_id == item.id
            ).order_by(VisitorAccessLog.id.desc()).execution_options(populate_existing=True)).scalars().first()
            if latest and latest.checked_out_at and (received_at - latest.checked_out_at).total_seconds() < 2:
                raise ValueError("Exit recorded. Wait before recording a new entry.")
            event = VisitorAccessLog(pass_id=item.id, checked_in_at=now)
            db.session.add(event)
            action = "check_in"
        db.session.commit()
    except Exception:
        db.session.rollback()
        raise
    return {
        "success": True, "action": action, "user_name": item.full_name,
        "role": "visitante", "username": item.email or "Invitado",
        "message": "Visitor entry recorded." if action == "check_in" else "Visitor exit recorded.",
        "check_in_time": event.checked_in_at.isoformat(),
        "check_out_time": event.checked_out_at.isoformat() if event.checked_out_at else None,
    }


def request_visitor_access(user, purpose, start, end):
    if user.role != "visitante" or not user.is_active_user:
        raise ValueError("Only registered visitors can request visitor access.")
    starts, expires = parse_period(start, end)
    if expires <= campus_now() or expires - starts > timedelta(days=MAX_REQUEST_DAYS):
        raise ValueError("Request a future access period up to 90 days.")
    purpose = str(purpose or "").strip()
    if not 3 <= len(purpose) <= 300:
        raise ValueError("Explain the visit purpose (3 to 300 characters).")
    pending = db.session.execute(db.select(VisitorRequest).where(
        VisitorRequest.user_id == user.id, VisitorRequest.status == "pending"
    )).scalar_one_or_none()
    if pending:
        raise ValueError("A visitor request is already awaiting approval.")
    item = VisitorRequest(user_id=user.id, purpose=purpose,
                          desired_start=starts, desired_end=expires)
    db.session.add(item)
    db.session.commit()
    return item


def review_visitor_request(request_id, admin, approve, start=None, end=None):
    """Claim a pending request and commit its review and pass together."""
    try:
        if admin.role != "administrativo" or not admin.is_active_user:
            raise ValueError("Administrator approval required.")

        # A conditional UPDATE acquires the database write/row lock before
        # issuing a pass. Keep the status pending until the ORM review write;
        # a competing transaction must recheck the pending predicate.
        claim = db.session.execute(
            db.update(VisitorRequest).where(
                VisitorRequest.id == request_id,
                VisitorRequest.status == "pending",
            ).values(status="pending").execution_options(synchronize_session=False)
        )
        if claim.rowcount != 1:
            raise ValueError("Request does not exist or is already reviewed.")

        item = db.session.get(VisitorRequest, request_id, populate_existing=True)
        user = db.session.get(User, item.user_id, populate_existing=True)
        if user is None or user.role != "visitante" or not user.is_active_user:
            raise ValueError("Visitor account is inactive.")
        if approve:
            issue_visitor_pass(
                admin, user.full_name(), item.purpose,
                start or item.desired_start.isoformat(timespec="minutes"),
                end or item.desired_end.isoformat(timespec="minutes"),
                email=user.email, linked_user=user, commit=False,
            )
        item.status = "approved" if approve else "rejected"
        item.reviewed_by = admin.id
        item.reviewed_at = datetime.utcnow()
        db.session.commit()
        return item
    except Exception:
        db.session.rollback()
        raise




def _visitor_report_marker(pass_id):
    return f"Visitor pass #{int(pass_id)}: unverified self-report"


def record_visitor_self_scan(user, pass_id, submitted):
    """Record an owned pass's personal claim, never its gate-verified visit."""
    from sqlalchemy import update
    from app.models.access_log_model import AccessLog
    if user.role != "visitante" or not user.is_active_user:
        raise ValueError("Active registered visitor required.")
    received_at = campus_now()
    try:
        item = resolve_visitor_pass(submitted)
        if item.id != pass_id or item.linked_user_id != user.id:
            raise ValueError("Este pase no pertenece a tu cuenta.")
        locked = db.session.execute(update(VisitorPass).where(
            VisitorPass.id == item.id, VisitorPass.linked_user_id == user.id
        ).values(nonce=VisitorPass.nonce).execution_options(synchronize_session=False))
        if locked.rowcount != 1:
            raise ValueError("Visitor permission is unavailable.")
        db.session.refresh(item)
        item = resolve_visitor_pass(submitted)
        if item.id != pass_id or item.linked_user_id != user.id:
            raise ValueError("Este pase no pertenece a tu cuenta.")
        active = db.session.execute(update(User).where(
            User.id == user.id, User.role == "visitante", User.is_active_user.is_(True)
        ).values(updated_at=User.updated_at).execution_options(synchronize_session=False))
        if active.rowcount != 1:
            raise ValueError("Visitor account is inactive.")
        marker = _visitor_report_marker(item.id)
        rows = db.session.execute(db.select(AccessLog).where(
            AccessLog.student_id == user.id, AccessLog.access_method == "self_report",
            AccessLog.notes == marker
        ).order_by(AccessLog.id.desc()).execution_options(populate_existing=True)).scalars().all()
        opened = next((row for row in rows if row.check_out_time is None), None)
        latest = rows[0] if rows else None
        previous = opened.check_in_time if opened else latest.check_out_time if latest else None
        if previous and (received_at - previous).total_seconds() < 2:
            raise ValueError("Movimiento ya registrado. Espera antes de escanear de nuevo.")
        now = campus_now()
        if opened:
            changed = db.session.execute(update(AccessLog).where(
                AccessLog.id == opened.id, AccessLog.check_out_time.is_(None),
                AccessLog.access_method == "self_report", AccessLog.notes == marker
            ).values(check_out_time=now, access_status="checked_out", updated_at=now))
            if changed.rowcount != 1:
                raise ValueError("This personal entry has already been closed.")
            action = "check_out"
        else:
            if item.revoked_at is not None or not item.starts_at <= now < item.expires_at:
                raise ValueError("El pase no está vigente para una nueva entrada.")
            db.session.add(AccessLog(student_id=user.id, access_date=now.date(),
                check_in_time=now, access_status="checked_in",
                access_method="self_report", notes=marker))
            action = "check_in"
        db.session.commit()
        return action
    except Exception:
        db.session.rollback()
        raise


def build_visitor_access_snapshot(passes, selected_date=None):
    """Read-only history for passes already authorized by the calling route.

    Never accept a client-supplied owner ID. Match the administrator event
    projection while keeping pass validity independent of physical presence.
    """
    from app.services.access_log_service import (
        format_date_for_display, format_time_for_display, calculate_hours_text,
        count_personal_access_events,
    )

    allowed = {item.id: item for item in passes}
    logs = []
    if allowed:
        logs = db.session.execute(
            db.select(VisitorAccessLog).where(
                VisitorAccessLog.pass_id.in_(list(allowed))
            ).order_by(VisitorAccessLog.checked_in_at.desc(), VisitorAccessLog.id.desc())
        ).scalars().all()

    totals = {pass_id: [0, 0] for pass_id in allowed}
    for log in logs:
        totals[log.pass_id][0] += 1
        totals[log.pass_id][1] += int(log.checked_out_at is not None)

    events = []
    for log in logs:
        item = allowed[log.pass_id]
        entries, exits = totals[item.id]
        shared = {
            "name": item.full_name,
            "user_id_code": f"Pase #{item.id}",
            "role": "visitante",
            "access_method": "visitor",
            "access_log_id": log.id,
            "user_check_ins": entries,
            "user_check_outs": exits,
        }
        for action, timestamp in (("check_in", log.checked_in_at),
                                  ("check_out", log.checked_out_at)):
            if timestamp is None or (selected_date is not None and timestamp.date() != selected_date):
                continue
            events.append({
                **shared,
                "action": action,
                "date": format_date_for_display(timestamp.date()),
                "time": format_time_for_display(timestamp),
                "duration": "--" if action == "check_in" else calculate_hours_text(
                    log.checked_in_at, log.checked_out_at),
                "status": "checked_in" if action == "check_in" else "checked_out",
                "_timestamp": timestamp,
            })
    # Visitor personal reports are scoped to both the server-owned pass
    # and its linked account. They never enter VisitorAccessLog.
    from app.models.access_log_model import AccessLog
    reports = []
    for item in allowed.values():
        if item.linked_user_id is None:
            continue
        rows = db.session.execute(db.select(AccessLog).where(
            AccessLog.student_id == item.linked_user_id,
            AccessLog.access_method == "self_report",
            AccessLog.notes == _visitor_report_marker(item.id)
        )).scalars().all()
        reports.extend(rows)
        entries, exits = totals[item.id]
        entries += len(rows)
        exits += sum(row.check_out_time is not None for row in rows)
        # Keep per-pass counters consistent across both streams.
        for event in events:
            if event["user_id_code"] == f"Pase #{item.id}":
                event["user_check_ins"], event["user_check_outs"] = entries, exits
        for row in rows:
            for action, stamp in (("check_in", row.check_in_time), ("check_out", row.check_out_time)):
                if stamp is None or (selected_date is not None and stamp.date() != selected_date):
                    continue
                events.append({
                    "name": item.full_name, "user_id_code": f"Pase #{item.id}",
                    "role": "visitante", "access_method": "self_report", "access_log_id": row.id,
                    "user_check_ins": entries, "user_check_outs": exits, "action": action,
                    "date": format_date_for_display(stamp.date()), "time": format_time_for_display(stamp),
                    "duration": "--" if action == "check_in" else calculate_hours_text(row.check_in_time, row.check_out_time),
                    "status": "checked_in" if action == "check_in" else "checked_out", "_timestamp": stamp,
                })
    reports.sort(key=lambda row: (row.check_in_time, row.id), reverse=True)
    report_open = next((row for row in reports if row.check_out_time is None), None)
    report_latest = report_open or (reports[0] if reports else None)
    report_status = {
        "status": "checked_in" if report_open else "checked_out",
        "is_inside": bool(report_open), "has_records": report_latest is not None,
        "date": format_date_for_display(report_latest.access_date) if report_latest else "--",
        "last_check_in": format_time_for_display(report_latest.check_in_time) if report_latest else "--",
        "last_check_out": format_time_for_display(report_latest.check_out_time) if report_latest else "--",
        "hours_today": calculate_hours_text(report_latest.check_in_time, report_latest.check_out_time) if report_latest else "--",
    }
    events.sort(key=lambda event: (event["_timestamp"], event["access_log_id"],
                                  event["action"] == "check_out"), reverse=True)
    for event in events:
        event.pop("_timestamp")

    opened = next((log for log in logs if log.checked_out_at is None), None)
    latest = opened or (logs[0] if logs else None)
    status = "checked_in" if opened else "checked_out"
    records = []
    if latest:
        records.append({
            "date": format_date_for_display(latest.checked_in_at.date()),
            "check_in": format_time_for_display(latest.checked_in_at),
            "check_out": format_time_for_display(latest.checked_out_at),
            "hours": calculate_hours_text(latest.checked_in_at, latest.checked_out_at),
        })
    record = records[0] if records else {}
    return {
        "status": {
            "status": status,
            "is_inside": bool(opened),
            "last_check_in": record.get("check_in", "--"),
            "last_check_out": record.get("check_out", "--"),
            "hours_today": record.get("hours", "--"),
        },
        "records": records,
        "self_report_status": report_status,
        "events": events,
        "event_counts": count_personal_access_events(events),
    }
