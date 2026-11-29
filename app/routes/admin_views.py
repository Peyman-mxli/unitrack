"""
admin_views.py

HTML views for the UniTrack admin panel.

Current scope:
- admin dashboard page
- validation code page
- validation code creation
- users management page
- user edit page
- user update action
- user role change page
- user role update action
- user password change page
- user password update action
- user ID change page
- user ID update action
- user delete page
- user delete action
- admin access control page
- admin access control check-in
- admin access control check-out
- admin QR scanner page
- placeholder pages for attendance history
- placeholder pages for configuration
"""

from datetime import datetime, date, timedelta
import os
import socket
from urllib.parse import urlencode

from flask import Blueprint, render_template, request, redirect, flash, url_for, current_app, session, abort
from flask_login import login_required, current_user
from werkzeug.security import generate_password_hash, check_password_hash
from werkzeug.utils import secure_filename

from app.database import db
from app.services.profile_photo_service import save_profile_photo, delete_profile_photo
from app.utils.password_policy import new_password_error
from app.services.account_security_service import set_new_password, password_reuse_error
from app.services.email_service import send_password_changed_alert
from app.utils.session_security import bind_authenticated_session
from app.models.user_model import User
from app.models.permanent_credential_model import PermanentCredential, CredentialReplacementRequest
from app.models.visitor_access_model import VisitorRequest, VisitorPass, VisitorAccessLog
from app.models.password_history_model import PasswordHistory
from app.models.login_security_model import LoginSecurityState
from app.models.access_log_model import AccessLog
from app.models.academic_models import UniversityClass, ClassEnrollment, ClassMeeting, ClassAttendance
from app.models.admin_audit_model import AdminAuditLog
from app.models.scan_token_model import ScanToken
from app.models.user_presence_model import UserPresence
from app.models.university_notice_model import UniversityNotice
from app.models.contact_message_model import ContactMessage
from app.models.validation_code_model import ValidationCode
from app.models.validation_revocation_model import ValidationCodeRevocation
from app.services.validation_code_service import create_validation_code
from app.services.access_log_service import (
    create_check_in,
    create_check_out,
    get_user_current_access_status,
    build_access_table_rows,
    get_global_access_stats,
    get_today_access_logs,
    get_all_active_users,
    get_current_system_datetime,
)
from app.routes.student_views import (
    generate_qr_image_data_uri,
    build_student_access_qr_id_code,
    process_access_scan_qr_text,
    _build_mobile_scan_result_html,
)


admin_views_bp = Blueprint("admin_views", __name__, url_prefix="/admin")

ALLOWED_ADMIN_PHOTO_EXTENSIONS = {"png", "jpg", "jpeg", "webp"}

def record_admin_action(action, target=None, details=""):
    """Add a log entry to the current transaction; caller commits atomically."""
    db.session.add(AdminAuditLog(
        actor_id=current_user.id,
        actor_username=str(current_user.username),
        action=action,
        target_user_id=getattr(target, "id", None) if target else None,
        target_username=getattr(target, "username", None) if target else None,
        details=str(details or "")[:250],
    ))


def get_recent_admin_actions(limit=15):
    logs = db.session.execute(
        db.select(AdminAuditLog)
        .order_by(AdminAuditLog.created_at.desc(), AdminAuditLog.id.desc())
        .limit(limit)
    ).scalars().all()
    return [
        {
            "title": log.action.replace("_", " ").title(),
            "time": log.created_at.strftime("%Y-%m-%d %H:%M") if log.created_at else "--",
            "description": f"{log.actor_username}: {log.target_username or '—'}"
                           + (f" — {log.details}" if log.details else ""),
        }
        for log in logs
    ]



def safe_scalar(query, default=0):
    """
    Execute a scalar query safely.
    """
    try:
        result = db.session.execute(query).scalar()
        return result if result is not None else default
    except Exception:
        return default


def safe_all(query, default=None):
    """
    Execute a query safely and return all scalar results.
    """
    if default is None:
        default = []

    try:
        return db.session.execute(query).scalars().all()
    except Exception:
        return default


def safe_user_attribute(user, attribute_name, default_value=""):
    """
    Read user attributes safely because the project may still be evolving.
    """
    value = getattr(user, attribute_name, default_value)
    return value if value is not None else default_value


def normalize_role_for_ui(role_value):
    """
    Convert internal role names to UI-friendly English names.
    """
    role_map = {
        "estudiante": "Student",
        "administrativo": "Admin",
        "docente": "Professor",
        "personal": "Staff",
        "visitante": "Visitor",
    }
    return role_map.get(str(role_value).strip().lower(), str(role_value).title())


def get_allowed_role_values():
    """
    Allowed role values for admin role management.
    """
    return {"estudiante", "administrativo", "docente", "personal", "visitante"}


def is_user_online(user):
    """Online means authenticated activity within the last five minutes."""
    from app.models.user_presence_model import UserPresence
    if not user:
        return False
    record = db.session.get(UserPresence, user.id)
    return bool(record and record.last_seen_at >= datetime.utcnow() - timedelta(minutes=5))


def get_user_by_id_for_admin(user_id):
    """
    Load one user safely for admin actions.
    """
    try:
        return db.session.get(User, int(user_id))
    except Exception:
        return None


def set_user_password_safely(user, new_password):
    """All administrator-initiated changes participate in password history."""
    set_new_password(user, new_password)


def verify_user_password_safely(user, current_password):
    """
    Verify a user's current password safely across possible model implementations.
    """
    if hasattr(user, "check_password") and callable(getattr(user, "check_password")):
        try:
            return user.check_password(current_password)
        except Exception:
            return False

    stored_password_hash = getattr(user, "password_hash", None)
    if stored_password_hash:
        try:
            return check_password_hash(stored_password_hash, current_password)
        except Exception:
            return False

    return False


def normalize_user_id_code(user_id_code):
    """
    Normalize user ID code safely.
    """
    return str(user_id_code or "").strip().upper()


def is_valid_user_id_code_format(user_id_code):
    """
    Basic validation for admin manual user ID updates.

    Keeps validation simple and safe:
    - required
    - uppercase letters, numbers, and hyphens only
    """
    normalized = normalize_user_id_code(user_id_code)

    if not normalized:
        return False

    allowed_characters = set("ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-")
    return all(character in allowed_characters for character in normalized)


def get_user_by_user_id_code(user_id_code):
    """
    Find a user by user_id_code safely.
    """
    normalized = normalize_user_id_code(user_id_code)

    if not normalized or not hasattr(User, "user_id_code"):
        return None

    try:
        return db.session.execute(
            db.select(User).where(User.user_id_code == normalized)
        ).scalar_one_or_none()
    except Exception:
        return None


def count_admin_users():
    """
    Count current admin users safely.
    """
    try:
        return safe_scalar(
            db.select(db.func.count(User.id)).where(User.role == "administrativo"),
            default=0
        )
    except Exception:
        return 0


def is_default_admin_user(user):
    """
    Detect the protected default admin account safely.

    Current protection rule:
    - role is administrativo
    - username is Admin

    This matches the current UniTrack seed behavior.
    """
    role_value = str(safe_user_attribute(user, "role", "")).strip().lower()
    username_value = str(safe_user_attribute(user, "username", "")).strip().lower()

    return role_value == "administrativo" and username_value == "admin"


def can_delete_user(target_user, acting_user, check_history=True):
    """
    Central protection rules for deleting users.
    """
    if not target_user:
        return False, "User not found."

    if int(safe_user_attribute(target_user, "id", 0)) == int(safe_user_attribute(acting_user, "id", -1)):
        return False, "You cannot delete your own account while logged in."

    if is_default_admin_user(target_user):
        return False, "The default main admin account cannot be deleted."

    target_role = str(safe_user_attribute(target_user, "role", "")).strip().lower()

    if target_role == "administrativo" and count_admin_users() <= 1:
        return False, "You cannot delete the last remaining admin account."

    if check_history:
        uid = target_user.id
        referenced = [
            db.select(AccessLog.id).where(AccessLog.student_id == uid),
            db.select(CredentialReplacementRequest.id).where(
                db.or_(CredentialReplacementRequest.user_id == uid,
                       CredentialReplacementRequest.reviewed_by == uid)
            ),
            db.select(VisitorRequest.id).where(
                db.or_(VisitorRequest.user_id == uid,
                       VisitorRequest.reviewed_by == uid)
            ),
            db.select(VisitorPass.id).where(
                db.or_(VisitorPass.linked_user_id == uid,
                       VisitorPass.issued_by == uid)
            ),
            db.select(ClassEnrollment.id).where(ClassEnrollment.student_id == uid),
            db.select(ClassAttendance.id).where(
                db.or_(ClassAttendance.student_id == uid, ClassAttendance.recorded_by == uid)
            ),
            db.select(UniversityClass.id).where(UniversityClass.professor_id == uid),
            db.select(ValidationCode.id).where(
                db.or_(ValidationCode.generated_by == uid, ValidationCode.used_by_user_id == uid)
            ),
            db.select(AdminAuditLog.id).where(
                db.or_(AdminAuditLog.actor_id == uid, AdminAuditLog.target_user_id == uid)
            ),
        ]
        if any(db.session.execute(query.limit(1)).first() for query in referenced):
            return False, "Cannot permanently delete a user with attendance, access or audit history. Deactivate the account instead."

    return True, ""


def _is_admin_user():
    role_value = str(safe_user_attribute(current_user, "role", "")).strip().lower()
    return role_value == "administrativo"


def _reject_non_admin():
    flash("Admin access only.", "error")
    return redirect("/auth/login-page")


def _admin_name():
    first_name = str(safe_user_attribute(current_user, "first_name", "")).strip()
    last_name = str(safe_user_attribute(current_user, "last_name", "")).strip()
    full_name = f"{first_name} {last_name}".strip()
    return full_name or str(safe_user_attribute(current_user, "username", "Admin")) or "Admin"


def _redirect_admin_access_success(message):
    return redirect(url_for("admin_views.admin_access_control", success=message))


def _redirect_admin_access_error(message):
    return redirect(url_for("admin_views.admin_access_control", error=message))


def _admin_configuration_redirect():
    return redirect(url_for("admin_views.admin_configuration"))


def _is_allowed_admin_photo(filename):
    filename = str(filename or "").strip()
    if not filename or "." not in filename:
        return False

    extension = filename.rsplit(".", 1)[1].lower()
    return extension in ALLOWED_ADMIN_PHOTO_EXTENSIONS


def _clean_text(value):
    return str(value or "").strip()


def _clean_scan_code(value):
    return str(value or "").strip().rstrip("/")


def _score_ipv4_for_qr(ip_address: str) -> int:
    ip_address = _clean_text(ip_address)

    if not ip_address:
        return -999

    if ip_address.startswith("127.") or ip_address == "0.0.0.0":
        return -999

    if ip_address.startswith("192.168."):
        return 300

    if ip_address.startswith("172."):
        try:
            second_octet = int(ip_address.split(".")[1])
            if 16 <= second_octet <= 31:
                return 250
        except Exception:
            pass

    if ip_address.startswith("10."):
        return 100

    return 50


def _detect_best_lan_ip():
    candidates = []

    try:
        hostname, aliases, host_ips = socket.gethostbyname_ex(socket.gethostname())
        for ip in host_ips:
            ip = _clean_text(ip)
            if ip:
                candidates.append(ip)
    except Exception:
        pass

    try:
        test_socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        test_socket.connect(("8.8.8.8", 80))
        detected_ip = _clean_text(test_socket.getsockname()[0])
        test_socket.close()
        if detected_ip:
            candidates.append(detected_ip)
    except Exception:
        pass

    try:
        addr_infos = socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET)
        for info in addr_infos:
            ip = _clean_text(info[4][0])
            if ip:
                candidates.append(ip)
    except Exception:
        pass

    unique_candidates = []
    seen = set()

    for ip in candidates:
        if ip not in seen:
            seen.add(ip)
            unique_candidates.append(ip)

    best_ip = ""
    best_score = -999

    for ip in unique_candidates:
        score = _score_ipv4_for_qr(ip)
        if score > best_score:
            best_score = score
            best_ip = ip

    return best_ip


def _build_admin_base_url():
    """
    Force a phone-usable LAN URL for admin QR.

    Important:
    We do NOT trust localhost / 127.0.0.1 / 0.0.0.0 here.
    """
    detected_lan_ip = _detect_best_lan_ip()

    configured_base_url = _clean_text(current_app.config.get("APP_BASE_URL", ""))
    if configured_base_url:
        lowered = configured_base_url.lower()
        if "127.0.0.1" not in lowered and "localhost" not in lowered and "0.0.0.0" not in lowered:
            return configured_base_url.rstrip("/")

    try:
        host = _clean_text(request.host)
        scheme = request.scheme or "http"

        port = "5000"
        if ":" in host:
            _, port = host.rsplit(":", 1)

        if detected_lan_ip:
            return f"{scheme}://{detected_lan_ip}:{port}".rstrip("/")
    except RuntimeError:
        pass

    if detected_lan_ip:
        return f"http://{detected_lan_ip}:5000"

    return ""


def _save_admin_profile_photo(uploaded_file):
    """Validate actual image bytes, save a fresh JPEG, update photo references."""
    if not uploaded_file or not getattr(uploaded_file, "filename", ""):
        return None
    new_path = save_profile_photo(uploaded_file, kind="admin")
    for attribute in ("photo_path", "profile_image", "image"):
        if hasattr(current_user, attribute):
            setattr(current_user, attribute, new_path)
    return new_path



def build_access_qr_payload_for_user(user, token=None):
    """Administrator's QR uses a short-lived one-time signed token."""
    from app.services.scan_token_service import issue_scan_token
    if token and str(token).startswith("P."):
        return str(token)
    base_url = _build_admin_base_url()
    query_string = urlencode({"scan_token": token or issue_scan_token(user)})
    route_path = "/admin/access-control/mobile-scan"
    return f"{base_url}{route_path}?{query_string}" if base_url else f"{route_path}?{query_string}"


def build_access_qr_id_code_for_user(user):
    """
    Use the same global backup access ID code builder already used by the rest of UniTrack.
    """
    return build_student_access_qr_id_code(user)


def process_global_access_scan_qr_text(qr_text_value):
    """
    Use the same global QR text processor already working for student, professor, and staff.
    """
    return process_access_scan_qr_text(qr_text_value)


def build_user_access_records(user, selected_date=""):
    """
    Build access records for the current user and optionally filter by date.

    This keeps admin access control aligned with the same history flow used
    by the other role dashboards.
    """
    records = build_access_table_rows(user) or []
    selected_date = str(selected_date or "").strip()

    if not selected_date:
        return records

    return [
        record for record in records
        if str(record.get("date", "")).strip() == selected_date
    ]


def build_global_access_records(selected_date="", search_text="", selected_role="", date_format="%m/%d/%Y"):
    """Return one chronological event per successful campus entry or exit.

    AccessLog keeps each entry/exit pair for duration calculations; this
    read-only history expands it into two independent scan events, without
    changing or duplicating the underlying access data.
    """
    from app.services.access_log_service import (
        build_access_display_name,
        format_date_for_display,
        format_time_for_display,
        calculate_hours_text,
    )

    filter_date = None
    if selected_date:
        try:
            filter_date = datetime.strptime(selected_date, date_format).date()
        except ValueError:
            return []

    query = db.select(AccessLog, User).join(
        User, AccessLog.student_id == User.id
    )
    if search_text:
        like = f"%{search_text}%"
        query = query.where(db.or_(
            User.first_name.ilike(like),
            User.last_name.ilike(like),
            User.username.ilike(like),
            User.user_id_code.ilike(like),
        ))
    if selected_role and selected_role in get_allowed_role_values():
        query = query.where(User.role == selected_role)
    if filter_date is not None:
        # Exit can occur on the day AFTER entry. Filter each event by its
        # actual timestamp, not just the original entry's access_date.
        day = filter_date.isoformat()
        query = query.where(db.or_(
            db.func.date(AccessLog.check_in_time) == day,
            db.func.date(AccessLog.check_out_time) == day,
        ))

    # Per-user totals are across all visits, even when the table is filtered.
    user_totals = {
        user_id: (int(entries), int(exits))
        for user_id, entries, exits in db.session.execute(
            db.select(
                AccessLog.student_id,
                db.func.count(AccessLog.id),
                db.func.count(AccessLog.check_out_time),
            ).group_by(AccessLog.student_id)
        ).all()
    }
    events = []
    for log, user in db.session.execute(
        query.order_by(AccessLog.check_in_time.desc(), AccessLog.id.desc())
    ).all():
        user_entries, user_exits = user_totals.get(user.id, (0, 0))
        base = {
            "name": build_access_display_name(user),
            "username": user.username or "--",
            "user_id_code": user.user_id_code or user.username or "--",
            "role": str(user.role or "").lower(),
            "user_check_ins": user_entries,
            "user_check_outs": user_exits,
            "access_log_id": log.id,
            "access_method": log.access_method or "qr",
        }

        if log.check_in_time and (filter_date is None or log.check_in_time.date() == filter_date):
            events.append({
                **base,
                "action": "check_in",
                "date": format_date_for_display(log.check_in_time.date()),
                "time": format_time_for_display(log.check_in_time),
                "status": "checked_in",
                "duration": "--",
                "_timestamp": log.check_in_time,
            })
        if log.check_out_time and (filter_date is None or log.check_out_time.date() == filter_date):
            events.append({
                **base,
                "action": "check_out",
                "date": format_date_for_display(log.check_out_time.date()),
                "time": format_time_for_display(log.check_out_time),
                "status": "checked_out",
                "duration": calculate_hours_text(log.check_in_time, log.check_out_time),
                "_timestamp": log.check_out_time,
            })

    # Visitor passes use a separate table, but their movements belong in the
    # SAME campus history and totals as permanent university credentials.
    # Read-only projection: do not duplicate or migrate existing visit rows.
    if not selected_role or selected_role == "visitante":
        visitor_query = db.select(VisitorAccessLog, VisitorPass).join(
            VisitorPass, VisitorAccessLog.pass_id == VisitorPass.id
        )
        if search_text:
            like = f"%{search_text}%"
            visitor_query = visitor_query.where(db.or_(
                VisitorPass.full_name.ilike(like),
                VisitorPass.email.ilike(like),
            ))
        if filter_date is not None:
            day = filter_date.isoformat()
            visitor_query = visitor_query.where(db.or_(
                db.func.date(VisitorAccessLog.checked_in_at) == day,
                db.func.date(VisitorAccessLog.checked_out_at) == day,
            ))

        visitor_totals = {
            pass_id: (int(entries), int(exits))
            for pass_id, entries, exits in db.session.execute(
                db.select(
                    VisitorAccessLog.pass_id,
                    db.func.count(VisitorAccessLog.id),
                    db.func.count(VisitorAccessLog.checked_out_at),
                ).group_by(VisitorAccessLog.pass_id)
            ).all()
        }
        for visit, permit in db.session.execute(
            visitor_query.order_by(VisitorAccessLog.checked_in_at.desc(),
                                   VisitorAccessLog.id.desc())
        ).all():
            pass_entries, pass_exits = visitor_totals.get(permit.id, (0, 0))
            base = {
                "name": permit.full_name,
                "username": permit.email or "Invitado",
                "user_id_code": f"Pase #{permit.id}",
                "role": "visitante",
                "user_check_ins": pass_entries,
                "user_check_outs": pass_exits,
                "access_log_id": visit.id,
                "access_method": "visitor",
            }
            if visit.checked_in_at and (
                filter_date is None or visit.checked_in_at.date() == filter_date
            ):
                events.append({
                    **base,
                    "action": "check_in",
                    "date": format_date_for_display(visit.checked_in_at.date()),
                    "time": format_time_for_display(visit.checked_in_at),
                    "status": "checked_in",
                    "duration": "--",
                    "_timestamp": visit.checked_in_at,
                })
            if visit.checked_out_at and (
                filter_date is None or visit.checked_out_at.date() == filter_date
            ):
                events.append({
                    **base,
                    "action": "check_out",
                    "date": format_date_for_display(visit.checked_out_at.date()),
                    "time": format_time_for_display(visit.checked_out_at),
                    "status": "checked_out",
                    "duration": calculate_hours_text(visit.checked_in_at, visit.checked_out_at),
                    "_timestamp": visit.checked_out_at,
                })

    events.sort(
        key=lambda event: (
            event["_timestamp"], event["access_log_id"],
            event["action"] == "check_out",
        ),
        reverse=True,
    )
    return events


def count_access_events(events):
    entries = sum(event["action"] == "check_in" for event in events)
    exits = sum(event["action"] == "check_out" for event in events)
    return {"check_ins": entries, "check_outs": exits, "total": entries + exits}


def perform_access_check_in_for_user(user, notes=""):
    """
    Register a check-in using the global access service.
    """
    return create_check_in(
        student_id=user.id,
        access_method="qr",
        notes=notes or "Access check-in from admin access control panel",
    )


def perform_access_check_out_for_user(user, notes=""):
    """
    Register a check-out using the global access service.
    """
    return create_check_out(
        student_id=user.id,
        notes=notes or "Access check-out from admin access control panel",
    )


def build_admin_dashboard_context():
    """
    Build administrator dashboard using real access logs and registered users.
    Search filters affect only the history table, not today's global totals.
    """
    now = datetime.utcnow()
    today = get_current_system_datetime().date()
    stats = get_global_access_stats()
    today_logs = get_today_access_logs()
    active_users = get_all_active_users()

    total_validation_codes = safe_scalar(db.select(db.func.count(ValidationCode.id)))
    used_validation_codes = safe_scalar(
        db.select(db.func.count(ValidationCode.id)).where(ValidationCode.is_used.is_(True))
    )
    unused_validation_codes = safe_scalar(
        db.select(db.func.count(ValidationCode.id)).where(ValidationCode.is_used.is_(False))
    )
    recent_validation_codes = safe_all(
        db.select(ValidationCode).order_by(ValidationCode.created_at.desc()).limit(10)
    )

    by_role = {
        "estudiante": {"check_ins": 0, "check_outs": 0, "users": set()},
        "docente": {"check_ins": 0, "check_outs": 0, "users": set()},
        "personal": {"check_ins": 0, "check_outs": 0, "users": set()},
    }
    for record in today_logs:
        role = str(record.get("role") or "").lower()
        role = {"student": "estudiante", "professor": "docente", "staff": "personal"}.get(role, role)
        if role not in by_role:
            continue
        if record.get("check_in_time") not in (None, "", "--"):
            by_role[role]["check_ins"] += 1
        if record.get("check_out_time") not in (None, "", "--"):
            by_role[role]["check_outs"] += 1
        if record.get("user_id") is not None:
            by_role[role]["users"].add(record["user_id"])

    # The date field is part of a real GET query rather than a decorative control.
    selected_date = str(request.args.get("access_date", "")).strip()
    if selected_date:
        try:
            search_date = date.fromisoformat(selected_date)
            history_logs = get_today_access_logs(access_date=search_date)
        except ValueError:
            selected_date = ""
            history_logs = today_logs
    else:
        history_logs = today_logs

    search_text = str(request.args.get("access_search", "")).strip().casefold()
    selected_role = str(request.args.get("access_role", "")).strip().lower()
    search_time = str(request.args.get("access_time", "")).strip()
    recent_access_records = []
    for record in history_logs:
        if search_text and not any(
            search_text in str(value or "").casefold()
            for value in (record.get("name"), record.get("username"), record.get("user_id"), record.get("user_id_code"))
        ):
            continue
        if selected_role and record.get("role") != selected_role:
            continue
        # HTML time inputs use 24-hour time; access displays 12-hour time.
        if search_time:
            try:
                displayed_time = datetime.strptime(
                    str(record.get("check_in_time")), "%I:%M %p"
                ).strftime("%H:%M")
            except ValueError:
                displayed_time = ""
            if displayed_time != search_time:
                continue
        recent_access_records.append({
            "full_name": record.get("name") or "--",
            "role": record.get("role") or "",
            "user_id": record.get("user_id_code") or record.get("user_id"),
            "check_in_time": record.get("check_in_time"),
            "check_out_time": record.get("check_out_time"),
            "total_hours": record.get("hours"),
            "status": "closed" if record.get("status") == "checked_out" else "active",
        })

    live_presence_feed = [
        {
            "full_name": entry.get("name") or "--",
            "role": entry.get("role") or "",
            "user_id": entry.get("user_id_code") or entry.get("user_id"),
            "last_action": "check_in",
            "last_time": entry.get("check_in_time") or "--",
        }
        for entry in active_users[:20]
    ]

    # A recent heartbeat indicates online activity; an open gate log
    # indicates campus presence. These are separate measures.
    accounts = db.session.execute(db.select(User).order_by(User.last_name, User.first_name, User.id)).scalars().all()
    presence_by_id = {p.user_id: p.last_seen_at for p in db.session.execute(db.select(UserPresence)).scalars()}
    campus_ids = set(db.session.execute(
        db.select(AccessLog.student_id).where(
            AccessLog.check_out_time.is_(None),
            AccessLog.access_status == "checked_in",
        ).distinct()
    ).scalars().all())
    role_counts = {
        role: {"total": 0, "online": 0, "offline": 0, "campus": 0, "disabled": 0}
        for role in ("estudiante", "docente", "personal", "administrativo")
    }
    cutoff = datetime.utcnow() - timedelta(minutes=5)
    all_user_statuses = []
    for u in accounts:
        role = (u.role or "").strip().lower()
        if role not in role_counts:
            continue
        active = bool(u.is_active_user)
        seen = presence_by_id.get(u.id)
        online = bool(active and seen and seen >= cutoff)
        campus = bool(active and u.id in campus_ids)
        counts = role_counts[role]
        counts["total"] += 1
        counts["online"] += int(online)
        counts["offline"] += int(active and not online)
        counts["campus"] += int(campus)
        counts["disabled"] += int(not active)
        all_user_statuses.append({
            "name": f"{u.first_name} {u.last_name}".strip() or u.username,
            "username": u.username, "role": role,
            "online": online, "campus": campus, "active": active,
            "last_seen": seen.strftime("%d/%m/%Y %H:%M UTC") if seen else "—",
        })
    all_user_statuses.sort(key=lambda item: (not item["online"], not item["campus"], item["role"], item["name"].casefold()))
    monitor_role = str(request.args.get("monitor_role", "")).strip().lower()
    monitor_status = str(request.args.get("monitor_status", "")).strip().lower()
    filtered_user_statuses = [
        item for item in all_user_statuses
        if (not monitor_role or item["role"] == monitor_role)
        and (not monitor_status
             or (monitor_status == "online" and item["online"])
             or (monitor_status == "offline" and item["active"] and not item["online"])
             or (monitor_status == "campus" and item["campus"])
             or (monitor_status == "disabled" and not item["active"]))
    ]
    recent_notices = db.session.execute(
        db.select(UniversityNotice).order_by(
            UniversityNotice.created_at.desc(), UniversityNotice.id.desc()
        ).limit(20)
    ).scalars().all()

    return {
        "role_counts": role_counts,
        "all_user_statuses": filtered_user_statuses[:300],
        "total_matched_users": len(filtered_user_statuses),
        "monitor_role": monitor_role,
        "monitor_status": monitor_status,
        "total_registered": sum(v["total"] for v in role_counts.values()),
        "current_online": sum(v["online"] for v in role_counts.values()),
        "current_campus": sum(v["campus"] for v in role_counts.values()),
        "recent_notices": recent_notices,
        "now": now,
        "today": today,
        "total_validation_codes": total_validation_codes,
        "used_validation_codes": used_validation_codes,
        "unused_validation_codes": unused_validation_codes,
        "recent_validation_codes": recent_validation_codes,
        "total_students_signed_in": stats["students"],
        "active_users_today": len({row["user_id"] for row in today_logs if row.get("user_id") is not None}),
        "today_check_ins": stats["today_check_ins"],
        "today_check_outs": stats["today_check_outs"],
        "students_checked_in_today": by_role["estudiante"]["check_ins"],
        "students_checked_out_today": by_role["estudiante"]["check_outs"],
        "active_students_today": len(by_role["estudiante"]["users"]),
        "teachers_checked_in_today": by_role["docente"]["check_ins"],
        "teachers_checked_out_today": by_role["docente"]["check_outs"],
        "active_teachers_today": len(by_role["docente"]["users"]),
        "staff_checked_in_today": by_role["personal"]["check_ins"],
        "staff_checked_out_today": by_role["personal"]["check_outs"],
        "active_staff_today": len(by_role["personal"]["users"]),
        "recent_access_records": recent_access_records[:100],
        "live_presence_feed": live_presence_feed,
        "recent_admin_activity": get_recent_admin_actions(),
        "access_search": request.args.get("access_search", ""),
        "selected_access_role": selected_role,
        "selected_access_date": selected_date,
        "selected_access_time": search_time,
    }


def build_validation_codes_context():
    """Search and filter code history, including revoked codes."""
    search_text = str(request.args.get("code_search", "")).strip()
    selected_role = str(request.args.get("code_role", "")).strip().lower()
    selected_status = str(request.args.get("code_status", "")).strip().lower()
    query = db.select(ValidationCode).order_by(ValidationCode.created_at.desc())
    if search_text:
        query = query.where(ValidationCode.code.ilike(f"%{search_text}%"))
    if selected_role in get_allowed_role_values():
        query = query.where(ValidationCode.role == selected_role)
    all_codes = db.session.execute(query.limit(250)).scalars().all()
    revoked_ids = set(db.session.execute(
        db.select(ValidationCodeRevocation.code_id)
    ).scalars().all())
    now = datetime.utcnow()

    def status_for(code):
        if code.id in revoked_ids:
            return "revoked"
        if code.is_used:
            return "used"
        if code.expires_at and code.expires_at < now:
            return "expired"
        return "active"

    codes = [code for code in all_codes
             if not selected_status or status_for(code) == selected_status]
    return {
        "now": now,
        "codes": codes,
        "revoked_code_ids": revoked_ids,
        "code_search": search_text,
        "selected_code_role": selected_role,
        "selected_code_status": selected_status,
    }


def build_users_context():
    """
    Build context for admin users page.

    This is the first real backend connection for the Users section.
    It supports:
    - summary totals
    - online totals
    - search
    - role filter
    - status filter
    - user list for the table
    """

    search_text = str(request.args.get("search", "")).strip()
    selected_role = str(request.args.get("role", "")).strip().lower()
    selected_status = str(request.args.get("status", "")).strip().lower()

    users_query = db.select(User).order_by(User.id.desc())

    if search_text:
        like_value = f"%{search_text}%"
        users_query = users_query.where(
            db.or_(
                User.first_name.ilike(like_value),
                User.last_name.ilike(like_value),
                User.username.ilike(like_value),
                User.email.ilike(like_value),
                User.phone.ilike(like_value),
            )
        )

    if selected_role in get_allowed_role_values():
        users_query = users_query.where(User.role == selected_role)

    users = safe_all(users_query)

    user_rows = []
    total_online_now = 0
    total_students = 0
    total_admins = 0
    total_professors = 0
    total_staff = 0

    for user in users:
        internal_role = str(safe_user_attribute(user, "role", "")).strip().lower()
        is_online_now = is_user_online(user)

        if internal_role == "estudiante":
            total_students += 1
        elif internal_role == "administrativo":
            total_admins += 1
        elif internal_role == "docente":
            total_professors += 1
        elif internal_role == "personal":
            total_staff += 1

        if is_online_now:
            total_online_now += 1

        first_name = safe_user_attribute(user, "first_name", "")
        last_name = safe_user_attribute(user, "last_name", "")
        full_name = f"{first_name} {last_name}".strip()

        if not full_name:
            full_name = safe_user_attribute(user, "username", "Unknown User")

        is_active_user = getattr(user, "is_active_user", True)
        status_text = "Online" if is_online_now else ("Active" if is_active_user else "Inactive")

        user_rows.append(
            {
                "id": safe_user_attribute(user, "id", ""),
                "user_id_code": safe_user_attribute(user, "user_id_code", ""),
                "full_name": full_name,
                "username": safe_user_attribute(user, "username", ""),
                "email": safe_user_attribute(user, "email", ""),
                "phone": safe_user_attribute(user, "phone", ""),
                "role": internal_role,
                "role_label": normalize_role_for_ui(internal_role),
                "status": status_text,
                "is_online": is_online_now,
                "is_active_user": is_active_user,
                "must_change_password": getattr(user, "must_change_password", False),
                "last_login_at": getattr(user, "last_login_at", None),
                "can_delete": can_delete_user(user, current_user, check_history=False)[0],
                "is_default_admin_protected": is_default_admin_user(user),
            }
        )

    if selected_status == "online":
        user_rows = [row for row in user_rows if row["is_online"]]
    elif selected_status == "active":
        user_rows = [row for row in user_rows if row["is_active_user"]]
    elif selected_status == "inactive":
        user_rows = [row for row in user_rows if not row["is_active_user"]]

    return {
        "now": datetime.utcnow(),
        "page_title": "Users",

        # Filters
        "search_text": search_text,
        "selected_role": selected_role,
        "selected_status": selected_status,

        # Summary cards
        "total_students": total_students,
        "total_admins": total_admins,
        "total_professors": total_professors,
        "total_staff": total_staff,
        "total_online_now": total_online_now,

        # Table
        "users": user_rows,
        "total_users_found": len(user_rows),

        # Placeholder for next step
        "recent_admin_activity": get_recent_admin_actions(),
    }


@admin_views_bp.route("/dashboard", methods=["GET"])
@login_required
def admin_dashboard():
    """
    Main admin dashboard page.
    """
    if not _is_admin_user():
        return _reject_non_admin()

    context = build_admin_dashboard_context()
    return render_template("admin_dashboard.html", **context)


@admin_views_bp.route("/send-notices", methods=["GET"])
@login_required
def admin_send_notices():
    """Compose and manage announcements only on this dedicated admin page."""
    if not _is_admin_user():
        return _reject_non_admin()
    notices = db.session.execute(
        db.select(UniversityNotice).order_by(
            UniversityNotice.created_at.desc(), UniversityNotice.id.desc()
        ).limit(50)
    ).scalars().all()
    return render_template("admin_send_notices.html", recent_notices=notices)


@admin_views_bp.route("/contact-messages", methods=["GET"])
@login_required
def admin_contact_messages():
    """Private inbox for contact forms and public error reports."""
    if not _is_admin_user():
        return _reject_non_admin()
    selected_status = str(request.args.get("status", "new")).strip().lower()
    if selected_status not in {"new", "reviewed", "all"}:
        selected_status = "new"
    selected_category = str(request.args.get("category", "")).strip().lower()
    if selected_category not in {"", "consulta", "soporte", "error", "sugerencia"}:
        selected_category = ""
    try:
        page = max(1, min(100, int(request.args.get("page", 1))))
    except (ValueError, TypeError):
        page = 1
    statement = db.select(ContactMessage)
    if selected_status != "all":
        statement = statement.where(ContactMessage.status == selected_status)
    if selected_category:
        statement = statement.where(ContactMessage.category == selected_category)
    statement = statement.order_by(ContactMessage.created_at.desc(), ContactMessage.id.desc())
    total = db.session.execute(
        db.select(db.func.count()).select_from(statement.order_by(None).subquery())
    ).scalar_one()
    messages = db.session.execute(statement.offset((page - 1) * 40).limit(40)).scalars().all()
    pending_count = db.session.execute(
        db.select(db.func.count(ContactMessage.id)).where(ContactMessage.status == "new")
    ).scalar_one()
    from app.models.support_reply_model import SupportReportSender
    report_ids = [message.id for message in messages]
    authenticated_senders = {}
    if report_ids:
        attributed = db.session.execute(
            db.select(SupportReportSender, User)
            .join(User, User.id == SupportReportSender.user_id)
            .where(SupportReportSender.report_id.in_(report_ids))
        ).all()
        authenticated_senders = {link.report_id: user for link, user in attributed}
    from app.models.support_conversation_model import SupportChatState
    # Active threads remain accessible even when their original report is
    # marked reviewed and the inbox is filtered to new public messages.
    recent_conversations = db.session.execute(
        db.select(ContactMessage, SupportReportSender, SupportChatState)
        .join(SupportReportSender, SupportReportSender.report_id == ContactMessage.id)
        .outerjoin(SupportChatState, SupportChatState.report_id == ContactMessage.id)
        .order_by(ContactMessage.created_at.desc(), ContactMessage.id.desc())
        .limit(100)
    ).all()
    return render_template(
        "admin_contact_messages.html", messages=messages,
        recent_conversations=recent_conversations,
        authenticated_senders=authenticated_senders,
        selected_status=selected_status, selected_category=selected_category,
        total=total, page=page, has_more=(page * 40 < total), pending_count=pending_count,
    )


@admin_views_bp.route("/contact-messages/<int:message_id>/status", methods=["POST"])
@login_required
def admin_contact_message_status(message_id):
    """Mark public messages reviewed or reopen them without deleting evidence."""
    if not _is_admin_user():
        return _reject_non_admin()
    message = db.session.get(ContactMessage, message_id)
    if message is None:
        flash("Mensaje no encontrado.", "error")
    else:
        new_status = str(request.form.get("status", "")).strip().lower()
        if new_status not in {"new", "reviewed"}:
            flash("Estado no válido.", "error")
        else:
            try:
                message.status = new_status
                message.reviewed_at = datetime.utcnow() if new_status == "reviewed" else None
                db.session.commit()
                flash("Estado del mensaje actualizado.", "success")
            except Exception:
                db.session.rollback()
                current_app.logger.exception("Failed updating contact request status")
                flash("No se pudo actualizar el mensaje.", "error")
    return redirect(url_for("admin_views.admin_contact_messages"))


@admin_views_bp.route("/contact-messages/<int:message_id>/chat", methods=["GET"])
@login_required
def admin_support_chat(message_id):
    """Private report discussion available to verified administrators."""
    if not _is_admin_user():
        return _reject_non_admin()
    from app.services.support_chat_service import (
        load_conversation, conversation_items, mark_chat_read
    )
    report, sender, state = load_conversation(message_id)
    if report is None or sender is None:
        abort(404)
    mark_chat_read(message_id, "admin")
    return render_template(
        "support_chat.html", thread_base="admin_base.html",
        report=report, messages=conversation_items(message_id),
        closed=bool(state and state.closed_at), state=state, is_admin=True,
        active_page="messages",
    )


@admin_views_bp.route("/contact-messages/<int:message_id>/close", methods=["POST"])
@login_required
def admin_close_support_chat(message_id):
    """Only an admin may close a thread; closed conversations stay readable."""
    if not _is_admin_user():
        return _reject_non_admin()
    from app.services.support_chat_service import load_conversation
    from app.models.support_conversation_model import SupportChatState
    report, sender, state = load_conversation(message_id)
    if report is None or sender is None:
        abort(404)
    if state is None:
        state = SupportChatState(report_id=message_id)
        db.session.add(state)
    if state.closed_at is None:
        state.closed_at = datetime.utcnow()
        state.closed_by_user_id = current_user.id
        report.status = "reviewed"
        report.reviewed_at = datetime.utcnow()
        db.session.commit()
        flash("Chat cerrado. El usuario ya no puede responder.", "success")
    return redirect(url_for("admin_views.admin_support_chat", message_id=message_id))


@admin_views_bp.route("/contact-messages/<int:message_id>/delete", methods=["POST"])
@login_required
def admin_delete_support_chat(message_id):
    """Irreversibly purge one support conversation, admin only.

    Delete dependent records before the contact report to satisfy SQLite
    foreign-key checks. No other conversation or access record is touched.
    """
    if not _is_admin_user():
        return _reject_non_admin()
    if request.form.get("confirm_delete", "").strip() != "ELIMINAR":
        flash("Escribe ELIMINAR para confirmar el borrado permanente.", "error")
        return redirect(url_for("admin_views.admin_support_chat", message_id=message_id))
    from app.services.support_chat_service import load_conversation
    from app.models.support_reply_model import SupportReply, SupportReportSender
    from app.models.support_conversation_model import SupportChatMessage, SupportChatState
    report, sender, state = load_conversation(message_id)
    if report is None or sender is None:
        abort(404)
    try:
        db.session.execute(db.delete(SupportChatMessage).where(
            SupportChatMessage.report_id == message_id
        ))
        db.session.execute(db.delete(SupportReply).where(
            SupportReply.report_id == message_id
        ))
        db.session.execute(db.delete(SupportChatState).where(
            SupportChatState.report_id == message_id
        ))
        db.session.execute(db.delete(SupportReportSender).where(
            SupportReportSender.report_id == message_id
        ))
        db.session.delete(report)
        db.session.commit()
    except Exception:
        db.session.rollback()
        current_app.logger.exception("Failed deleting support conversation %s", message_id)
        flash("No fue posible eliminar la conversación.", "error")
        return redirect(url_for("admin_views.admin_support_chat", message_id=message_id))
    flash("Chat y mensajes eliminados permanentemente de la base de datos actual.", "success")
    return redirect(url_for("admin_views.admin_contact_messages", status="all"))


@admin_views_bp.route("/contact-messages/<int:message_id>/reply", methods=["POST"])
@login_required
def admin_reply_to_report(message_id):
    """Admin-only account reply; it becomes unread for exactly the sender."""
    if not _is_admin_user():
        return _reject_non_admin()
    from app.models.support_reply_model import SupportReply, SupportReportSender
    report = db.session.get(ContactMessage, message_id)
    sender = db.session.get(SupportReportSender, message_id)
    from app.models.support_conversation_model import SupportChatState
    thread = db.session.get(SupportChatState, message_id)
    if thread and thread.closed_at is not None:
        abort(409, description="Esta conversación está cerrada.")
    text = str(request.form.get("reply", "")).strip()
    if report is None or sender is None:
        flash("Este reporte no pertenece a una cuenta registrada.", "error")
    elif not 2 <= len(text) <= 3000:
        flash("La respuesta debe tener entre 2 y 3000 caracteres.", "error")
    else:
        recipient = db.session.get(User, sender.user_id)
        if not recipient or not recipient.is_active_user:
            flash("La cuenta del destinatario ya no está activa.", "error")
        else:
            db.session.add(SupportReply(
                report_id=report.id, recipient_user_id=recipient.id,
                admin_user_id=current_user.id, message=text,
            ))
            # Replying counts as handling the report. The recipient's unread
            # badge stays independent until they explicitly mark it as read.
            report.status = "reviewed"
            report.reviewed_at = datetime.utcnow()
            try:
                db.session.commit()
                flash("Respuesta enviada a la bandeja del usuario.", "success")
            except Exception:
                db.session.rollback()
                current_app.logger.exception("Cannot send support reply")
                flash("No fue posible enviar la respuesta.", "error")
    return redirect(url_for("admin_views.admin_support_chat", message_id=message_id))


@admin_views_bp.route("/notices/create", methods=["POST"])
@login_required
def admin_create_notice():
    """Publish in-app notices, targeted to recipient roles and logged."""
    if not _is_admin_user():
        return _reject_non_admin()
    title = str(request.form.get("title") or "").strip()
    body = str(request.form.get("body") or "").strip()
    audience = str(request.form.get("audience") or "").strip().lower()
    if audience not in {"all", "estudiante", "docente", "personal", "administrativo", "visitante"}:
        flash("Destinatarios no válidos.", "error")
    elif not 3 <= len(title) <= 120 or not 5 <= len(body) <= 2000:
        flash("Escribe un título de 3–120 caracteres y un mensaje de 5–2000.", "error")
    else:
        try:
            notice = UniversityNotice(
                title=title, body=body, audience=audience,
                author_id=current_user.id, author_name=str(current_user.username)
            )
            db.session.add(notice)
            db.session.flush()
            record_admin_action("publish_notice", details=f"Notice {notice.id} to {audience}")
            db.session.commit()
            flash("Aviso publicado correctamente.", "success")
        except Exception:
            db.session.rollback()
            current_app.logger.exception("Could not publish notice")
            flash("No se pudo publicar el aviso.", "error")
    return redirect(url_for("admin_views.admin_send_notices"))


@admin_views_bp.route("/notices/<int:notice_id>/archive", methods=["POST"])
@login_required
def admin_archive_notice(notice_id):
    if not _is_admin_user():
        return _reject_non_admin()
    notice = db.session.get(UniversityNotice, notice_id)
    if notice is None:
        flash("Aviso no encontrado.", "error")
    elif notice.is_active:
        try:
            notice.is_active = False
            notice.archived_at = datetime.utcnow()
            record_admin_action("archive_notice", details=f"Notice {notice.id}")
            db.session.commit()
            flash("Aviso archivado.", "success")
        except Exception:
            db.session.rollback()
            flash("No se pudo archivar el aviso.", "error")
    return redirect(url_for("admin_views.admin_send_notices"))


@admin_views_bp.route("/validation-codes", methods=["GET"])
@login_required
def admin_validation_codes():
    """
    Validation code management page.
    """
    if not _is_admin_user():
        return _reject_non_admin()

    context = build_validation_codes_context()
    return render_template("admin_validation_codes.html", **context)


@admin_views_bp.route("/validation-codes/create", methods=["POST"])
@login_required
def admin_create_validation_code():
    """
    Create a new validation code from admin panel.
    """
    if not _is_admin_user():
        return _reject_non_admin()

    role = str(request.form.get("role", "")).strip().lower()
    hours_raw = str(request.form.get("hours", "24")).strip()

    allowed_roles = get_allowed_role_values()

    if role not in allowed_roles:
        flash("Invalid role selected.", "error")
        return redirect("/admin/validation-codes")

    try:
        expires_in_hours = int(hours_raw)
    except ValueError:
        flash("Invalid expiration time.", "error")
        return redirect("/admin/validation-codes")

    if expires_in_hours <= 0:
        flash("Expiration time must be greater than zero.", "error")
        return redirect("/admin/validation-codes")

    try:
        validation_code = create_validation_code(
            generated_by_user_id=current_user.id,
            role=role,
            expires_in_hours=expires_in_hours
        )

        record_admin_action("create_validation_code", details=f"role={role}; expires_in_hours={expires_in_hours}")
        db.session.commit()
        flash(
            f"Validation code created successfully: {validation_code.code}",
            "success"
        )
    except ValueError as error:
        flash(str(error), "error")
    except Exception:
        db.session.rollback()
        flash("Unexpected error while creating validation code.", "error")

    return redirect("/admin/validation-codes")


@admin_views_bp.route("/validation-codes/<int:code_id>/revoke", methods=["POST"])
@login_required
def admin_revoke_validation_code(code_id):
    if not _is_admin_user():
        return _reject_non_admin()
    code = db.session.get(ValidationCode, code_id)
    if not code:
        flash("Validation code not found", "error")
        return redirect("/admin/validation-codes")
    if code.is_used:
        flash("Used validation codes cannot be revoked.", "warning")
        return redirect("/admin/validation-codes")
    if db.session.execute(db.select(ValidationCodeRevocation.id).where(
        ValidationCodeRevocation.code_id == code.id
    )).scalar_one_or_none() is not None:
        flash("Validation code already revoked.", "warning")
        return redirect("/admin/validation-codes")
    try:
        db.session.add(ValidationCodeRevocation(
            code_id=code.id,
            revoked_by=current_user.id,
            reason=str(request.form.get("reason", "")).strip()[:250],
        ))
        record_admin_action("revoke_validation_code", details=f"code_id={code.id}; role={code.role}")
        db.session.commit()
        flash("Validation code revoked successfully.", "success")
    except Exception:
        db.session.rollback()
        flash("Could not revoke validation code.", "error")
    return redirect("/admin/validation-codes")


@admin_views_bp.route("/users", methods=["GET"])
@login_required
def admin_users():
    """
    User monitoring page.
    """
    if not _is_admin_user():
        return _reject_non_admin()

    context = build_users_context()
    return render_template("admin_users.html", **context)


@admin_views_bp.route("/users/<int:user_id>/edit", methods=["GET"])
@login_required
def admin_edit_user(user_id):
    """
    Edit user page.
    """
    if not _is_admin_user():
        return _reject_non_admin()

    user = get_user_by_id_for_admin(user_id)

    if not user:
        flash("User not found.", "error")
        return redirect("/admin/users")

    return render_template(
        "admin_user_edit.html",
        page_title="Edit User",
        user=user,
        role_label=normalize_role_for_ui(getattr(user, "role", "")),
        is_online=is_user_online(user),
        now=datetime.utcnow(),
    )


@admin_views_bp.route("/users/<int:user_id>/update", methods=["POST"])
@login_required
def admin_update_user(user_id):
    """
    Update editable user information.
    """
    if not _is_admin_user():
        return _reject_non_admin()

    user = get_user_by_id_for_admin(user_id)

    if not user:
        flash("User not found.", "error")
        return redirect("/admin/users")

    first_name = str(request.form.get("first_name", "")).strip()
    last_name = str(request.form.get("last_name", "")).strip()
    username = str(request.form.get("username", "")).strip()
    email = str(request.form.get("email", "")).strip()
    phone = str(request.form.get("phone", "")).strip()

    if not username:
        flash("Username is required.", "error")
        return redirect(f"/admin/users/{user_id}/edit")

    existing_username_user = db.session.execute(
        db.select(User).where(db.func.lower(User.username) == username.lower(), User.id != user.id)
    ).scalar_one_or_none()

    if existing_username_user:
        flash("That username is already in use.", "error")
        return redirect(f"/admin/users/{user_id}/edit")

    if email:
        existing_email_user = db.session.execute(
            db.select(User).where(db.func.lower(User.email) == email.lower(), User.id != user.id)
        ).scalar_one_or_none()

        if existing_email_user:
            flash("That email is already in use.", "error")
            return redirect(f"/admin/users/{user_id}/edit")

    try:
        if hasattr(user, "first_name"):
            user.first_name = first_name
        if hasattr(user, "last_name"):
            user.last_name = last_name
        if hasattr(user, "username"):
            user.username = username
        if hasattr(user, "email"):
            user.email = email
        if hasattr(user, "phone"):
            user.phone = phone

        record_admin_action("edit_user", target=user)
        db.session.commit()
        flash("User information updated successfully.", "success")
    except Exception:
        db.session.rollback()
        flash("Unexpected error while updating the user.", "error")

    return redirect(f"/admin/users/{user_id}/edit")


@admin_views_bp.route("/users/<int:user_id>/change-role", methods=["GET"])
@login_required
def admin_change_role_page(user_id):
    """
    Change role page.
    """
    if not _is_admin_user():
        return _reject_non_admin()

    user = get_user_by_id_for_admin(user_id)

    if not user:
        flash("User not found.", "error")
        return redirect("/admin/users")

    return render_template(
        "admin_user_change_role.html",
        page_title="Change Role",
        user=user,
        current_role=safe_user_attribute(user, "role", "").strip().lower(),
        current_role_label=normalize_role_for_ui(getattr(user, "role", "")),
        allowed_roles=sorted(get_allowed_role_values()),
        is_online=is_user_online(user),
        now=datetime.utcnow(),
    )


@admin_views_bp.route("/users/<int:user_id>/change-role", methods=["POST"])
@login_required
def admin_change_role_action(user_id):
    """
    Update user role from admin panel.
    """
    if not _is_admin_user():
        return _reject_non_admin()

    user = get_user_by_id_for_admin(user_id)

    if not user:
        flash("User not found.", "error")
        return redirect("/admin/users")

    new_role = str(request.form.get("role", "")).strip().lower()
    allowed_roles = get_allowed_role_values()

    if new_role not in allowed_roles:
        flash("Invalid role selected.", "error")
        return redirect(f"/admin/users/{user_id}/change-role")

    if int(user.id) == int(current_user.id):
        flash("You cannot change your own role while logged in.", "error")
        return redirect(f"/admin/users/{user_id}/change-role")

    current_role = str(safe_user_attribute(user, "role", "")).strip().lower()

    if current_role == new_role:
        flash("This user already has that role.", "error")
        return redirect(f"/admin/users/{user_id}/change-role")

    try:
        from app.services.permanent_credential_service import prepare_permanent_role_transition
        prepare_permanent_role_transition(user, new_role)
        user.role = new_role

        record_admin_action("change_role", target=user, details=f"{current_role} → {new_role}")
        db.session.commit()
        flash("User role updated successfully.", "success")
    except Exception:
        db.session.rollback()
        flash("Unexpected error while updating the user role.", "error")

    return redirect(f"/admin/users/{user_id}/change-role")


@admin_views_bp.route("/users/<int:user_id>/change-password", methods=["GET"])
@login_required
def admin_change_password_page(user_id):
    """
    Change password page.
    """
    if not _is_admin_user():
        return _reject_non_admin()

    user = get_user_by_id_for_admin(user_id)

    if not user:
        flash("User not found.", "error")
        return redirect("/admin/users")

    return render_template(
        "admin_user_change_password.html",
        page_title="Change Password",
        user=user,
        role_label=normalize_role_for_ui(getattr(user, "role", "")),
        is_online=is_user_online(user),
        now=datetime.utcnow(),
    )


@admin_views_bp.route("/users/<int:user_id>/change-password", methods=["POST"])
@login_required
def admin_change_password_action(user_id):
    """
    Update user password from admin panel.
    """
    if not _is_admin_user():
        return _reject_non_admin()

    user = get_user_by_id_for_admin(user_id)

    if not user:
        flash("User not found.", "error")
        return redirect("/admin/users")

    new_password = request.form.get("new_password", "")
    confirm_password = request.form.get("confirm_password", "")

    if not new_password:
        flash("New password is required.", "error")
        return redirect(f"/admin/users/{user_id}/change-password")

    policy_error = new_password_error(new_password, user) or password_reuse_error(user, new_password)
    if policy_error:
        flash(policy_error, "error")
        return redirect(f"/admin/users/{user_id}/change-password")

    if new_password != confirm_password:
        flash("Passwords do not match.", "error")
        return redirect(f"/admin/users/{user_id}/change-password")

    try:
        set_user_password_safely(user, new_password)

        if hasattr(user, "must_change_password"):
            user.must_change_password = True

        record_admin_action("reset_password", target=user)
        db.session.commit()
        try:
            send_password_changed_alert(user)
        except Exception:
            current_app.logger.exception("Admin password reset security email could not be delivered")
        flash("User password updated successfully.", "success")
    except Exception:
        db.session.rollback()
        flash("Unexpected error while updating the user password.", "error")

    return redirect(f"/admin/users/{user_id}/change-password")


@admin_views_bp.route("/users/<int:user_id>/update-user-id", methods=["GET"])
@login_required
def admin_update_user_id_page(user_id):
    """
    Change user ID page.
    """
    if not _is_admin_user():
        return _reject_non_admin()

    user = get_user_by_id_for_admin(user_id)

    if not user:
        flash("User not found.", "error")
        return redirect("/admin/users")

    return render_template(
        "admin_user_update_user_id.html",
        page_title="Update User ID",
        user=user,
        role_label=normalize_role_for_ui(getattr(user, "role", "")),
        is_online=is_user_online(user),
        current_user_id_code=safe_user_attribute(user, "user_id_code", ""),
        now=datetime.utcnow(),
    )


@admin_views_bp.route("/users/<int:user_id>/update-user-id", methods=["POST"])
@login_required
def admin_update_user_id_action(user_id):
    """
    Update user_id_code from admin panel.
    """
    if not _is_admin_user():
        return _reject_non_admin()

    user = get_user_by_id_for_admin(user_id)

    if not user:
        flash("User not found.", "error")
        return redirect("/admin/users")

    if not hasattr(user, "user_id_code"):
        flash("This user model does not support User ID updates.", "error")
        return redirect("/admin/users")

    new_user_id_code = normalize_user_id_code(request.form.get("user_id_code", ""))

    if not new_user_id_code:
        flash("User ID is required.", "error")
        return redirect(f"/admin/users/{user_id}/update-user-id")

    if not is_valid_user_id_code_format(new_user_id_code):
        flash("User ID can only contain letters, numbers, and hyphens.", "error")
        return redirect(f"/admin/users/{user_id}/update-user-id")

    existing_user = get_user_by_user_id_code(new_user_id_code)
    if existing_user and int(existing_user.id) != int(user.id):
        flash("That User ID is already in use.", "error")
        return redirect(f"/admin/users/{user_id}/update-user-id")

    current_user_id_code = normalize_user_id_code(safe_user_attribute(user, "user_id_code", ""))

    if current_user_id_code == new_user_id_code:
        flash("This user already has that User ID.", "error")
        return redirect(f"/admin/users/{user_id}/update-user-id")

    try:
        user.user_id_code = new_user_id_code
        record_admin_action("change_user_id", target=user, details=f"{current_user_id_code} → {new_user_id_code}")
        db.session.commit()
        flash("User ID updated successfully.", "success")
    except Exception:
        db.session.rollback()
        flash("Unexpected error while updating the User ID.", "error")

    return redirect(f"/admin/users/{user_id}/update-user-id")


@admin_views_bp.route("/users/<int:user_id>/toggle-active", methods=["POST"])
@login_required
def admin_toggle_user_active(user_id):
    """Suspend/reactivate an account without destroying university records."""
    if not _is_admin_user():
        return _reject_non_admin()
    user = get_user_by_id_for_admin(user_id)
    if user is None:
        flash("User not found.", "error")
        return redirect("/admin/users")
    if user.id == current_user.id:
        flash("You cannot deactivate your own account.", "error")
        return redirect(f"/admin/users/{user_id}/edit")
    next_active = not bool(user.is_active_user)
    if not next_active and is_default_admin_user(user):
        flash("The main administrator account cannot be deactivated.", "error")
        return redirect(f"/admin/users/{user_id}/edit")
    if not next_active and user.role == "administrativo":
        active_admins = safe_scalar(db.select(db.func.count(User.id)).where(
            User.role == "administrativo", User.is_active_user.is_(True)
        ))
        if active_admins <= 1:
            flash("The last active administrator cannot be deactivated.", "error")
            return redirect(f"/admin/users/{user_id}/edit")
    try:
        user.is_active_user = next_active
        if not next_active:
            db.session.execute(db.delete(UserPresence).where(UserPresence.user_id == user.id))
        record_admin_action(
            "reactivate_user" if next_active else "deactivate_user", target=user
        )
        db.session.commit()
        flash("User account activated." if next_active else "User account deactivated.", "success")
    except Exception:
        db.session.rollback()
        flash("Could not update the account status.", "error")
    return redirect(f"/admin/users/{user_id}/edit")


@admin_views_bp.route("/users/<int:user_id>/delete", methods=["GET"])
@login_required
def admin_delete_user_page(user_id):
    """
    Delete user confirmation page.
    """
    if not _is_admin_user():
        return _reject_non_admin()

    user = get_user_by_id_for_admin(user_id)

    if not user:
        flash("User not found.", "error")
        return redirect("/admin/users")

    can_delete, protection_message = can_delete_user(user, current_user)

    return render_template(
        "admin_user_delete.html",
        page_title="Delete User",
        user=user,
        role_label=normalize_role_for_ui(getattr(user, "role", "")),
        is_online=is_user_online(user),
        can_delete=can_delete,
        protection_message=protection_message,
        now=datetime.utcnow(),
    )


@admin_views_bp.route("/users/<int:user_id>/delete", methods=["POST"])
@login_required
def admin_delete_user_action(user_id):
    """
    Delete a user from admin panel with protection rules.
    """
    if not _is_admin_user():
        return _reject_non_admin()

    user = get_user_by_id_for_admin(user_id)

    if not user:
        flash("User not found.", "error")
        return redirect("/admin/users")

    confirmation_text = str(request.form.get("confirmation_text", "")).strip()
    expected_confirmation_text = "DELETE"

    if confirmation_text != expected_confirmation_text:
        flash("Type DELETE to confirm user deletion.", "error")
        return redirect(f"/admin/users/{user_id}/delete")

    can_delete, protection_message = can_delete_user(user, current_user)

    if not can_delete:
        flash(protection_message, "error")
        return redirect("/admin/users")

    try:
        deleted_user_name = (
            f"{safe_user_attribute(user, 'first_name', '')} "
            f"{safe_user_attribute(user, 'last_name', '')}"
        ).strip() or safe_user_attribute(user, "username", "Unknown User")

        record_admin_action("delete_user", target=user)
        # Short-lived security state has no historical value; remove it before
        # deleting an account that has no permanent attendance/audit history.
        db.session.execute(db.delete(ScanToken).where(ScanToken.user_id == user.id))
        db.session.execute(db.delete(PermanentCredential).where(PermanentCredential.user_id == user.id))
        db.session.execute(db.delete(UserPresence).where(UserPresence.user_id == user.id))
        db.session.execute(db.delete(PasswordHistory).where(PasswordHistory.user_id == user.id))
        db.session.execute(db.delete(LoginSecurityState).where(LoginSecurityState.user_id == user.id))
        db.session.delete(user)
        db.session.commit()
        flash(f"User deleted successfully: {deleted_user_name}", "success")
    except Exception:
        db.session.rollback()
        flash("Unexpected error while deleting the user.", "error")

    return redirect("/admin/users")


@admin_views_bp.route("/access-control", methods=["GET", "POST"])
@login_required
def admin_access_control():
    """
    Admin campus access overview AND authorized QR scanner on one page.

    Camera capture only fills the field. A CSRF-protected POST verifies the
    signed, short-lived QR and records the access event through the existing
    security-checked service.
    """
    if not _is_admin_user():
        return _reject_non_admin()

    scan_result = None
    if request.method == "POST":
        qr_text = str(request.form.get("pass_code") or request.form.get("qr_text") or "").strip()
        response_data, status_code = process_global_access_scan_qr_text(qr_text)
        scan_result = {
            "success": bool(response_data.get("success")),
            "message": response_data.get("message", ""),
            "action": response_data.get("action", ""),
            "name": (
                response_data.get("user_name")
                or response_data.get("student_name")
                or response_data.get("admin_name")
                or response_data.get("staff_name")
                or response_data.get("professor_name")
                or ""
            ),
            "username": response_data.get("username", ""),
            "check_in_time": response_data.get("check_in_time", ""),
            "check_out_time": response_data.get("check_out_time", ""),
            "status_code": status_code,
        }

    selected_date = str(request.args.get("date", "")).strip()
    access_message = str(request.args.get("success", "")).strip()
    access_error = str(request.args.get("error", "")).strip()

    current_access_status = get_user_current_access_status(current_user.id)
    access_records = build_user_access_records(current_user)
    global_access_records = build_global_access_records(selected_date)
    access_event_counts = count_access_events(global_access_records)

    from app.services.permanent_credential_service import permanent_credential_for_user
    access_token, access_qr_id_code = permanent_credential_for_user(current_user)
    access_qr_payload = build_access_qr_payload_for_user(current_user, token=access_token)
    access_qr_image = generate_qr_image_data_uri(access_qr_payload)

    return render_template(
        "admin_access_control.html",
        page_title="Access Control",
        active_page="access_control",
        admin_name=_admin_name(),
        selected_date=selected_date,
        access_message=access_message,
        access_error=access_error,
        scan_result=scan_result,
        access_qr_payload=access_qr_payload,
        access_qr_image=access_qr_image,
        access_qr_id_code=access_qr_id_code,
        current_access_status=current_access_status,
        access_records=access_records,
        global_access_records=global_access_records,
        access_event_counts=access_event_counts,
        demo_records=access_records,
        current_server_time=datetime.utcnow(),
    )


@admin_views_bp.route("/access-control/check-in", methods=["POST"])
@login_required
def admin_access_control_check_in():
    """
    Admin self check-in using the same global access service.
    """
    if not _is_admin_user():
        return _reject_non_admin()

    try:
        perform_access_check_in_for_user(
            current_user,
            notes="Admin check-in from access control panel",
        )
        return _redirect_admin_access_success("Check-in completed successfully.")
    except ValueError as exc:
        return _redirect_admin_access_error(str(exc))
    except Exception:
        return _redirect_admin_access_error("Failed to register check-in.")


@admin_views_bp.route("/access-control/check-out", methods=["POST"])
@login_required
def admin_access_control_check_out():
    """
    Admin self check-out using the same global access service.
    """
    if not _is_admin_user():
        return _reject_non_admin()

    try:
        perform_access_check_out_for_user(
            current_user,
            notes="Admin check-out from access control panel",
        )
        return _redirect_admin_access_success("Check-out completed successfully.")
    except ValueError as exc:
        return _redirect_admin_access_error(str(exc))
    except Exception:
        return _redirect_admin_access_error("Failed to register check-out.")


@admin_views_bp.route("/access-control/scanner", methods=["GET", "POST"])
@login_required
def admin_access_control_scanner():
    """
    Admin browser QR scanner using the same global processor already working
    for student, professor, and staff.
    """
    if not _is_admin_user():
        return _reject_non_admin()

    qr_text_value = ""
    scan_result = None

    if request.method == "POST":
        qr_text_value = str(request.form.get("qr_text", "")).strip()

        response_data, status_code = process_global_access_scan_qr_text(qr_text_value)

        scan_result = {
            "success": response_data.get("success", False),
            "message": response_data.get("message", ""),
            "action": response_data.get("action", ""),
            "admin_name": (
                response_data.get("admin_name")
                or response_data.get("user_name")
                or response_data.get("student_name")
                or "--"
            ),
            "user_name": (
                response_data.get("user_name")
                or response_data.get("student_name")
                or response_data.get("admin_name")
                or "--"
            ),
            "username": response_data.get("username", ""),
            "status": response_data.get("status", ""),
            "check_in_time": response_data.get("check_in_time", ""),
            "check_out_time": response_data.get("check_out_time", ""),
            "status_code": status_code,
        }

    return render_template(
        "admin_qr_scanner.html",
        page_title="QR Scanner",
        active_page="access_control",
        admin_name=_admin_name(),
        qr_text_value=qr_text_value,
        scan_result=scan_result,
    )


@admin_views_bp.route("/access-control/mobile-scan", methods=["GET"])
def admin_access_control_mobile_scan():
    """Public QR preview does not modify access records."""
    return _build_mobile_scan_result_html(
        {"success": False, "message": "An authorized UniTrack operator must scan this QR code."}, 200
    ), 200


@admin_views_bp.route("/attendance-history", methods=["GET"])
@login_required
def admin_attendance_history():
    if not _is_admin_user():
        return _reject_non_admin()
    search_text = str(request.args.get("search", "")).strip()
    selected_role = str(request.args.get("role", "")).strip().lower()
    selected_date = str(request.args.get("date", "")).strip()
    if selected_date:
        try:
            date.fromisoformat(selected_date)
        except ValueError:
            selected_date = ""

    access_history = build_global_access_records(
        selected_date=selected_date,
        search_text=search_text,
        selected_role=selected_role,
        date_format="%Y-%m-%d",
    )
    access_event_counts = count_access_events(access_history)

    return render_template(
        "admin_attendance_history.html",
        search_text=search_text,
        selected_role=selected_role,
        selected_date=selected_date,
        access_history=access_history,
        access_event_counts=access_event_counts,
    )


@admin_views_bp.route("/configuration", methods=["GET", "POST"])
@login_required
def admin_configuration():
    """
    Admin configuration page.
    """
    if not _is_admin_user():
        return _reject_non_admin()

    if request.method == "POST":
        first_name = str(request.form.get("first_name", "")).strip()
        last_name = str(request.form.get("last_name", "")).strip()
        email = str(request.form.get("email", "")).strip().lower()
        phone = str(request.form.get("phone", "")).strip()
        language = str(request.form.get("language", "en")).strip().lower()

        current_password = request.form.get("current_password", "")
        new_password = request.form.get("new_password", "")
        confirm_password = request.form.get("confirm_password", "")

        uploaded_profile_image = request.files.get("profile_image")

        if not first_name:
            flash("First name is required.", "error")
            return _admin_configuration_redirect()

        if not last_name:
            flash("Last name is required.", "error")
            return _admin_configuration_redirect()

        if not email:
            flash("Email is required.", "error")
            return _admin_configuration_redirect()

        if not phone:
            flash("Phone number is required.", "error")
            return _admin_configuration_redirect()

        if language not in {"en", "es"}:
            language = "en"

        existing_email_user = db.session.execute(
            db.select(User).where(User.email == email, User.id != current_user.id)
        ).scalar_one_or_none()

        if existing_email_user:
            flash("That email is already in use.", "error")
            return _admin_configuration_redirect()

        password_change_requested = bool(current_password or new_password or confirm_password)

        if password_change_requested:
            if not current_password:
                flash("Current password is required to change password.", "error")
                return _admin_configuration_redirect()

            if not verify_user_password_safely(current_user, current_password):
                flash("Current password is incorrect.", "error")
                return _admin_configuration_redirect()

            if not new_password:
                flash("New password is required.", "error")
                return _admin_configuration_redirect()

            policy_error = new_password_error(new_password, current_user) or password_reuse_error(current_user, new_password)
            if policy_error:
                flash(policy_error, "error")
                return _admin_configuration_redirect()

            if not confirm_password:
                flash("Please confirm the new password.", "error")
                return _admin_configuration_redirect()

            if new_password != confirm_password:
                flash("New password and confirmation do not match.", "error")
                return _admin_configuration_redirect()

            if new_password == current_password:
                flash("New password must be different from current password.", "error")
                return _admin_configuration_redirect()

        new_photo_path = None
        try:
            if hasattr(current_user, "first_name"):
                current_user.first_name = first_name

            if hasattr(current_user, "last_name"):
                current_user.last_name = last_name

            if hasattr(current_user, "email"):
                current_user.email = email

            if hasattr(current_user, "phone"):
                current_user.phone = phone

            if hasattr(current_user, "language"):
                current_user.language = language

            if uploaded_profile_image and str(uploaded_profile_image.filename or "").strip():
                new_photo_path = _save_admin_profile_photo(uploaded_profile_image)

            if password_change_requested:
                set_user_password_safely(current_user, new_password)
                if hasattr(current_user, "must_change_password"):
                    current_user.must_change_password = False

            record_admin_action("update_admin_configuration", target=current_user)
            db.session.commit()
            session["language"] = language
            if password_change_requested:
                bind_authenticated_session(current_user)
                try:
                    send_password_changed_alert(current_user)
                except Exception:
                    current_app.logger.exception("Admin password change security email could not be delivered")

            if password_change_requested:
                flash("Admin configuration and password updated successfully.", "success")
            else:
                flash("Admin configuration updated successfully.", "success")

            return _admin_configuration_redirect()

        except ValueError as exc:
            db.session.rollback()
            delete_profile_photo(new_photo_path)
            flash(str(exc), "error")
            return _admin_configuration_redirect()
        except Exception:
            db.session.rollback()
            delete_profile_photo(new_photo_path)
            current_app.logger.exception("Admin configuration/photo update failed")
            flash("Failed to update admin configuration.", "error")
            return _admin_configuration_redirect()

    return render_template(
        "admin_configuration.html",
        page_title="Configuration"
    )