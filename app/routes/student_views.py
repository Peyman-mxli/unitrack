"""
student_views.py

Frontend browser routes for the UniTrack student panel.
Business logic must remain inside services.
"""

from datetime import datetime
from io import BytesIO
import base64
import hashlib
import os
import socket
from urllib.parse import urlencode, urlparse, parse_qs
from functools import wraps

from flask import (
    Blueprint,
    current_app,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from flask_login import current_user, login_required
from werkzeug.utils import secure_filename

from app.database import db
from app.services.profile_photo_service import save_profile_photo, delete_profile_photo
from app.utils.password_policy import new_password_error
from app.services.account_security_service import set_new_password, password_reuse_error
from app.services.email_service import send_password_changed_alert
from app.utils.session_security import bind_authenticated_session
from app.models.user_model import User

try:
    from app.services.access_log_service import (
        build_student_access_table_rows,
        create_check_in,
        create_check_out,
        get_open_access_log_for_student,
        get_student_access_quick_stats,
        get_student_by_id,
        get_student_current_access_status,
    )
    ACCESS_LOG_SERVICE_AVAILABLE = True
except (ModuleNotFoundError, ImportError):
    ACCESS_LOG_SERVICE_AVAILABLE = False

    def build_student_access_table_rows(student):
        return []

    def create_check_in(student_id, access_method="qr", notes=""):
        raise ValueError("Access control service is not available.")

    def create_check_out(student_id, notes=""):
        raise ValueError("Access control service is not available.")

    def get_open_access_log_for_student(student_id):
        return None

    def get_student_access_quick_stats(student_id):
        return {
            "total_entries": 0,
            "total_exits": 0,
            "inside_count": 0,
            "outside_count": 0,
        }

    def get_student_by_id(student_id):
        return User.query.get(student_id)

    def get_student_current_access_status(student_id):
        return {
            "status": "unavailable",
            "label": "Access control unavailable",
            "is_inside": False,
        }

try:
    from app.utils.role_required import role_required
except (ModuleNotFoundError, ImportError):
    def role_required(*allowed_roles):
        allowed_roles_normalized = {
            (role or "").strip().lower()
            for role in allowed_roles
            if (role or "").strip()
        }

        def decorator(view_function):
            @wraps(view_function)
            def wrapped(*args, **kwargs):
                user_role = (getattr(current_user, "role", "") or "").strip().lower()

                if user_role not in allowed_roles_normalized:
                    return redirect(url_for("auth.login_page"))

                return view_function(*args, **kwargs)
            return wrapped
        return decorator

try:
    from app.utils.security import hash_password, verify_password
except (ModuleNotFoundError, ImportError):
    from werkzeug.security import generate_password_hash, check_password_hash

    def hash_password(password):
        return generate_password_hash(password)

    def verify_password(password_hash, password):
        return check_password_hash(password_hash, password)


student_views_bp = Blueprint(
    "student_views",
    __name__,
    url_prefix="/student"
)


ALLOWED_PHOTO_EXTENSIONS = {"png", "jpg", "jpeg", "webp"}


def _clean_text(value):
    return str(value or "").strip()


def _get_valid_language(value, default="en"):
    language = _clean_text(value).lower()

    if language in {"en", "es"}:
        return language

    return default


def _sync_student_language_from_session():
    """
    Keep the logged-in student language aligned with the selected session language.

    Why this fix exists:
    The global translator reads current_user.language first.
    If session is changed to Spanish but the database user still has English,
    student pages continue rendering in English.
    """

    session_language = _get_valid_language(session.get("language"), default="")

    if not session_language:
        return

    current_language = _get_valid_language(getattr(current_user, "language", ""), default="")

    if current_language == session_language:
        return

    try:
        current_user.language = session_language
        db.session.commit()
    except Exception:
        db.session.rollback()


def _clean_scan_code(value):
    """
    Normalize QR/User code values coming from URLs or scanners.

    Fix:
    Prevent accidental trailing slash values like:
    UT-UPBC-0001/
    """
    return str(value or "").strip().rstrip("/")


def _user_full_name(user):
    first_name = _clean_text(getattr(user, "first_name", ""))
    last_name = _clean_text(getattr(user, "last_name", ""))
    full_name = f"{first_name} {last_name}".strip()

    if full_name:
        return full_name

    return _clean_text(getattr(user, "username", "")) or "User"


def _student_full_name(student):
    return _user_full_name(student)


def _user_role_value(user):
    return (getattr(user, "role", "") or "").strip().lower()


def _user_role_label(user):
    role_value = _user_role_value(user)

    role_labels = {
        "estudiante": "Student",
        "student": "Student",
        "personal": "Staff",
        "staff": "Staff",
        "docente": "Professor",
        "professor": "Professor",
        "administrativo": "Admin",
        "admin": "Admin",
        "administrator": "Admin",
    }

    return role_labels.get(role_value, "User")


def _build_scan_subject_name(user):
    return _user_full_name(user)


def _build_scan_subject_key(user):
    role_value = _user_role_value(user)

    if role_value in {"personal", "staff"}:
        return "staff_name"

    if role_value in {"docente", "professor"}:
        return "professor_name"

    if role_value in {"administrativo", "admin", "administrator"}:
        return "admin_name"

    return "student_name"


def _build_access_route_prefix(user):
    """
    Build the correct route prefix for global access-control QR links.
    """

    role_value = _user_role_value(user)

    if role_value in {"administrativo", "admin", "administrator"}:
        return "admin"

    if role_value in {"personal", "staff"}:
        return "personal"

    if role_value in {"docente", "professor"}:
        return "professor"

    return "student"


def _configuration_form_data():
    return {
        "first_name": current_user.first_name or "",
        "last_name": current_user.last_name or "",
        "username": current_user.username or "",
        "email": current_user.email or "",
        "phone": getattr(current_user, "phone", "") or "",
        "language": _get_valid_language(getattr(current_user, "language", ""), default="en"),
    }


def _redirect_configuration_error(message):
    return redirect(url_for("student_views.configuration_page", error=message))


def _redirect_configuration_message(message):
    return redirect(url_for("student_views.configuration_page", message=message))


def _redirect_access_error(message):
    return redirect(url_for("student_views.access_control_page", error=message))


def _redirect_access_message(message):
    return redirect(url_for("student_views.access_control_page", message=message))


def _server_now():
    """
    Real current server datetime used for scanner result timestamps.
    """
    return datetime.now()


def _server_now_iso():
    return _server_now().replace(microsecond=0).isoformat()


def _build_mobile_scan_result_html(response_data, status_code):
    """
    Public HTML response for real phone scans.

    Why this fix exists:
    A phone camera scan should complete immediately even when the phone
    browser is not logged in. Redirecting to a protected page sends the
    user to login and makes the scan look broken.
    """

    success = bool(response_data.get("success"))
    title = "Access Registered" if success else "Scan Failed"
    message = _clean_text(response_data.get("message"))
    action = _clean_text(response_data.get("action")).replace("_", " ").title()
    subject_name = (
        _clean_text(response_data.get("student_name")) or
        _clean_text(response_data.get("user_name")) or
        _clean_text(response_data.get("staff_name")) or
        _clean_text(response_data.get("professor_name")) or
        _clean_text(response_data.get("admin_name")) or
        _clean_text(response_data.get("name"))
    )
    subject_role = _clean_text(response_data.get("role_label")) or "User"
    username = _clean_text(response_data.get("username"))
    user_id_code = _clean_text(response_data.get("user_id_code"))
    qr_id_code = _clean_text(response_data.get("qr_id_code"))
    status_label = _clean_text(response_data.get("status"))
    check_in_time = _clean_text(response_data.get("check_in_time"))
    check_out_time = _clean_text(response_data.get("check_out_time"))
    processed_at = _clean_text(response_data.get("processed_at")) or _server_now_iso()

    card_border = "#16a34a" if success else "#dc2626"
    badge_bg = "#dcfce7" if success else "#fee2e2"
    badge_text = "#166534" if success else "#991b1b"
    action_html = f"<p><strong>Action:</strong> {action}</p>" if action else ""
    subject_html = f"<p><strong>{subject_role}:</strong> {subject_name}</p>" if subject_name else ""
    username_html = f"<p><strong>Username:</strong> {username}</p>" if username else ""
    user_id_html = f"<p><strong>User ID:</strong> {user_id_code}</p>" if user_id_code else ""
    qr_id_html = f"<p><strong>QR ID:</strong> {qr_id_code}</p>" if qr_id_code else ""
    status_html = f"<p><strong>Status:</strong> {status_label}</p>" if status_label else ""
    check_in_html = f"<p><strong>Check-in time:</strong> {check_in_time}</p>" if check_in_time else ""
    check_out_html = f"<p><strong>Check-out time:</strong> {check_out_time}</p>" if check_out_time else ""

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>UniTrack Mobile Scan</title>
    <style>
        body {{
            margin: 0;
            padding: 24px;
            font-family: Arial, Helvetica, sans-serif;
            background: linear-gradient(135deg, #f8fafc 0%, #e2e8f0 100%);
            color: #0f172a;
        }}
        .wrap {{
            max-width: 560px;
            margin: 40px auto;
        }}
        .card {{
            background: #ffffff;
            border: 2px solid {card_border};
            border-radius: 18px;
            padding: 24px;
            box-shadow: 0 12px 32px rgba(15, 23, 42, 0.10);
        }}
        .badge {{
            display: inline-block;
            padding: 8px 14px;
            border-radius: 999px;
            background: {badge_bg};
            color: {badge_text};
            font-weight: 700;
            margin-bottom: 14px;
        }}
        h1 {{
            margin: 0 0 12px 0;
            font-size: 28px;
        }}
        p {{
            margin: 10px 0;
            line-height: 1.45;
        }}
        .message {{
            font-size: 16px;
            margin-bottom: 18px;
        }}
        .footer {{
            margin-top: 18px;
            font-size: 13px;
            color: #475569;
        }}
    </style>
</head>
<body>
    <div class="wrap">
        <div class="card">
            <div class="badge">{title}</div>
            <h1>UniTrack</h1>
            <p class="message">{message}</p>
            {action_html}
            {subject_html}
            {username_html}
            {user_id_html}
            {qr_id_html}
            {status_html}
            {check_in_html}
            {check_out_html}
            <div class="footer">
                <p><strong>Processed at:</strong> {processed_at}</p>
                <p><strong>HTTP status:</strong> {status_code}</p>
            </div>
        </div>
    </div>
</body>
</html>"""


def _extract_configuration_password_fields(form_data):
    """Read alternate form keys without ever trimming password secrets."""
    def pick(*names):
        for key in names:
            value = form_data.get(key)
            if isinstance(value, str) and value != "":
                return value
        return ""
    return (
        pick("current_password", "old_password", "actual_password"),
        pick("new_password", "password"),
        pick("confirm_password", "password_confirm", "confirm_new_password"),
    )

def _extract_scan_text_from_json_payload(data):
    """
    Read scanner text from common JSON field names.

    Why this fix exists:
    Some frontend versions may send a different key than qr_text.
    If we only read one exact key, the scanner may look like it does nothing.
    """
    if not isinstance(data, dict):
        return ""

    candidate_keys = [
        "qr_text",
        "qr_payload",
        "qr_code",
        "scan_text",
        "payload",
        "manual_code",
        "user_code",
        "scan_url",
    ]

    for key in candidate_keys:
        value = str(data.get(key, "")).strip()
        if value:
            return value

    return ""


def _extract_scan_text_from_form(form_data):
    """
    Read scanner text from common form field names.

    Why this fix exists:
    Some browser templates may post a textarea/input using a different name.
    """
    candidate_keys = [
        "qr_text",
        "qr_payload",
        "qr_code",
        "scan_text",
        "payload",
        "manual_code",
        "user_code",
        "scan_url",
    ]

    for key in candidate_keys:
        value = str(form_data.get(key, "")).strip()
        if value:
            return value

    return ""


def _split_host_and_port(host_value):
    host_value = _clean_text(host_value)

    if not host_value:
        return "", ""

    if ":" in host_value:
        host_only, port = host_value.rsplit(":", 1)
        return host_only.strip(), port.strip()

    return host_value.strip(), ""


def _is_bad_qr_host(host_value):
    host_only, _ = _split_host_and_port(host_value)
    host_only = host_only.lower()

    return host_only in {"127.0.0.1", "localhost", "0.0.0.0"}


def _score_ipv4_for_qr(ip_address):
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
    """
    Detect the best LAN IPv4 for QR URLs.
    Prefer 192.168.x.x over 172.16-31.x.x over 10.x.x.x.
    """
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


def _sanitize_base_url_for_qr(base_url):
    """
    If config/request gives localhost or 127.0.0.1, replace it with current LAN IP.
    """
    base_url = _clean_text(base_url)
    if not base_url:
        return ""

    parsed = urlparse(base_url)

    scheme = parsed.scheme or "http"
    host_only = _clean_text(parsed.hostname)
    port = parsed.port

    if host_only and not _is_bad_qr_host(host_only):
        return base_url.rstrip("/")

    lan_ip = _detect_best_lan_ip()
    if not lan_ip:
        return base_url.rstrip("/")

    if port:
        return f"{scheme}://{lan_ip}:{port}"

    return f"{scheme}://{lan_ip}"


def _build_public_base_url():
    """
    Build a stable public base URL for QR links.

    Priority:
    1. APP_BASE_URL from config, but sanitize localhost values
    2. forwarded host/proto if present
    3. current request host, but sanitize localhost values
    4. fallback to detected LAN IP on port 5000
    """
    configured_base_url = _clean_text(current_app.config.get("APP_BASE_URL", ""))
    if configured_base_url:
        return _sanitize_base_url_for_qr(configured_base_url).rstrip("/")

    try:
        forwarded_proto = _clean_text(request.headers.get("X-Forwarded-Proto")) or request.scheme or "http"
        forwarded_host = _clean_text(request.headers.get("X-Forwarded-Host"))

        if forwarded_host:
            sanitized_forwarded = _sanitize_base_url_for_qr(f"{forwarded_proto}://{forwarded_host}")
            if sanitized_forwarded:
                return sanitized_forwarded.rstrip("/")

        request_scheme = request.scheme or "http"
        request_host = _clean_text(request.host)

        if request_host:
            sanitized_request = _sanitize_base_url_for_qr(f"{request_scheme}://{request_host}")
            if sanitized_request:
                return sanitized_request.rstrip("/")

    except RuntimeError:
        pass

    best_lan_ip = _detect_best_lan_ip()
    if best_lan_ip:
        return f"http://{best_lan_ip}:5000"

    return ""


def build_student_access_mobile_scan_url(student, token=None):
    """QR is a short-lived signed link, not a reusable public user ID."""
    from app.services.scan_token_service import issue_scan_token
    base_url = _build_public_base_url()
    route_prefix = _build_access_route_prefix(student)
    query_string = urlencode({"scan_token": token or issue_scan_token(student)})
    route_path = f"/{route_prefix}/access-control/mobile-scan"
    return f"{base_url}{route_path}?{query_string}" if base_url else f"{route_path}?{query_string}"


def build_student_access_qr_payload(student, token=None):
    """
    Build the raw text payload encoded inside the QR image.

    Updated for real phone use:
    The QR now contains a scannable URL instead of plain text,
    so the phone camera can open the app directly.
    """
    # Keep permanent QR image identical across devices, networks and refreshes.
    # Temporary legacy QR links still retain their existing URL format.
    if token and str(token).startswith("P."):
        return str(token)
    return build_student_access_mobile_scan_url(student, token=token)


def build_student_access_qr_id_code(student):
    """
    Build a short manual fallback code for the student.
    """

    raw_text = f"{student.id}|{student.username}|{student.first_name}|{student.last_name}|{getattr(student, 'role', '')}"
    digest = hashlib.sha1(raw_text.encode("utf-8")).hexdigest().upper()

    first_two_digits = str(student.id).zfill(2)[-2:]

    letters_pool = "".join([char for char in digest if char.isalpha()])
    two_letters = letters_pool[:2] if len(letters_pool) >= 2 else "QR"

    last_two_digits = str((len(student.username) * 7 + student.id) % 100).zfill(2)

    return f"{first_two_digits}{two_letters}{last_two_digits}"


def get_user_by_id(user_id):
    """
    Generic user resolver for global QR access.
    """

    if not str(user_id).isdigit():
        return None

    user = None

    if ACCESS_LOG_SERVICE_AVAILABLE:
        try:
            user = get_student_by_id(int(user_id))
        except Exception:
            user = None

    if user:
        return user

    return User.query.get(int(user_id))


def find_user_by_access_qr_id_code(qr_id_code):
    """
    Resolve any UniTrack user from the short manual QR ID code.
    """

    qr_id_code = _clean_scan_code(qr_id_code).upper()

    if not qr_id_code:
        return None

    users = User.query.all()

    for user in users:
        try:
            if build_student_access_qr_id_code(user) == qr_id_code:
                return user
        except Exception:
            continue

    return None


def find_user_by_user_id_code(user_id_code):
    """
    Resolve any UniTrack user from the permanent UniTrack user ID code.
    """

    user_id_code = _clean_scan_code(user_id_code).upper()

    if not user_id_code:
        return None

    return User.query.filter(User.user_id_code == user_id_code).first()


def find_student_by_access_qr_id_code(qr_id_code):
    """
    Backward-compatible wrapper kept to avoid breaking other imports.
    """
    return find_user_by_access_qr_id_code(qr_id_code)


def find_student_by_user_id_code(user_id_code):
    """
    Backward-compatible wrapper kept to avoid breaking other imports.
    """
    return find_user_by_user_id_code(user_id_code)


def parse_student_access_qr_payload(qr_text):
    """
    Parse a UniTrack student access QR payload.

    Supported inputs:
    - legacy raw payload: UNITRACK|ACCESS|student_id=...|username=...|name=...
    - real phone URL QR: /student/access-control/mobile-scan?user_code=UT-UPBC-0001
    - real phone URL QR: /student/access-control/mobile-scan?qr_id_code=12AB34
    """

    if not qr_text:
        return None

    qr_text = qr_text.strip()

    if (
        qr_text.startswith("http://") or
        qr_text.startswith("https://") or
        qr_text.startswith("/student/") or
        qr_text.startswith("/admin/") or
        qr_text.startswith("/personal/") or
        qr_text.startswith("/professor/")
    ):
        parsed_url = urlparse(qr_text)
        query_values = parse_qs(parsed_url.query)

        user_code = _clean_scan_code(query_values.get("user_code", [""])[0])
        qr_id_code = _clean_scan_code(query_values.get("qr_id_code", [""])[0])
        qr_text_from_url = _clean_text(query_values.get("qr_text", [""])[0])

        if user_code:
            return {
                "type": "user_code",
                "user_code": user_code,
            }

        if qr_id_code:
            return {
                "type": "qr_id_code",
                "qr_id_code": qr_id_code,
            }

        if qr_text_from_url:
            return parse_student_access_qr_payload(qr_text_from_url)

        return None

    if not qr_text.startswith("UNITRACK|ACCESS|"):
        return None

    parts = qr_text.split("|")

    if len(parts) < 5:
        return None

    payload_data = {}

    for item in parts[2:]:
        if "=" not in item:
            continue

        key, value = item.split("=", 1)
        payload_data[key.strip()] = value.strip()

    student_id_text = payload_data.get("student_id", "").strip()
    username = payload_data.get("username", "").strip()
    name = payload_data.get("name", "").strip()

    if not student_id_text.isdigit():
        return None

    return {
        "type": "legacy_payload",
        "student_id": int(student_id_text),
        "username": username,
        "name": name,
    }


def generate_qr_image_data_uri(qr_text):
    """
    Generate a QR image in memory and return it as a data URI.
    """

    try:
        import qrcode
    except ImportError:
        return None

    try:
        qr = qrcode.QRCode(
            version=1,
            box_size=8,
            border=2
        )
        qr.add_data(qr_text)
        qr.make(fit=True)

        image = qr.make_image(fill_color="black", back_color="white")

        buffer = BytesIO()
        image.save(buffer, format="PNG")
        buffer.seek(0)

        encoded_image = base64.b64encode(buffer.read()).decode("utf-8")
        return f"data:image/png;base64,{encoded_image}"

    except Exception:
        return None


def _build_scan_success_response(user, action, log_object, *, self_service=False):
    response_data = {
        "success": True,
        "action": action,
        "message": (
            ("Entrada registrada (autoregistro local; no verifica presencia física)." if action == "check_in"
             else "Salida registrada (autoregistro local; no verifica presencia física).")
            if self_service else
            ("Check-in completed successfully." if action == "check_in" else "Check-out completed successfully.")
        ),
        "user_id": user.id,
        "user_name": _build_scan_subject_name(user),
        "student_name": _build_scan_subject_name(user),
        "username": getattr(user, "username", ""),
        "user_id_code": _clean_text(getattr(user, "user_id_code", "")),
        "qr_id_code": build_student_access_qr_id_code(user),
        "status": getattr(log_object, "access_status", ""),
        "check_in_time": (
            log_object.check_in_time.isoformat()
            if getattr(log_object, "check_in_time", None) else None
        ),
        "check_out_time": (
            log_object.check_out_time.isoformat()
            if getattr(log_object, "check_out_time", None) else None
        ),
        "processed_at": _server_now_iso(),
        "role": _user_role_value(user),
        "role_label": _user_role_label(user),
    }

    response_data[_build_scan_subject_key(user)] = _build_scan_subject_name(user)

    return response_data


def process_member_operator_scan(qr_text):
    """Own permanent QR is personal; scanning others retains operator policy."""
    from app.services.permanent_credential_service import is_permanent_credential, resolve_permanent_credential
    from app.services.access_log_service import record_member_self_scan
    if current_user.role in {"docente", "personal"} and current_app.config.get("ENFORCE_OPERATOR_SCANS", False):
        try:
            if is_permanent_credential(qr_text):
                owner, _ = resolve_permanent_credential(qr_text)
                if owner.id == current_user.id:
                    action, log = record_member_self_scan(current_user, qr_text)
                    result = _build_scan_success_response(current_user, action, log, self_service=True)
                    result["message"] = ("Entrada registrada como autoregistro; no verificada en la puerta."
                                         if action == "check_in" else
                                         "Salida registrada como autoregistro; no verificada en la puerta.")
                    return result, 200
        except ValueError as exc:
            db.session.rollback()
            return {"success": False, "message": str(exc)}, 403
        except Exception:
            db.session.rollback()
            current_app.logger.error("Member scan could not be recorded")
            return {"success": False, "message": "No se pudo registrar el movimiento."}, 500
    return process_access_scan_qr_text(qr_text)


def process_access_scan_qr_text(qr_text, *, allow_student_self_scan=False):
    """
    Central scan processor used by:
    - API scanner endpoint
    - browser scanner page
    - mobile phone GET scan endpoint
    """

    qr_text = str(qr_text or "").strip()

    if not qr_text:
        return {
            "success": False,
            "message": "QR text is required.",
            "processed_at": _server_now_iso(),
        }, 400

    # Public QR URLs stay read-only. Operators record official campus access;
    # a student can submit their OWN signed credential only in local demo mode.
    role = getattr(current_user, "role", "") if current_user.is_authenticated else ""
    is_operator = role in {"administrativo", "personal", "docente"}
    self_service = (
        role == "estudiante" and allow_student_self_scan
        and current_app.config.get("ALLOW_LOCAL_SELF_ACCESS_SCANS", False)
    )
    if not is_operator and not self_service:
        return {
            "success": False,
            "message": "An authorized campus operator must scan the QR code.",
            "processed_at": _server_now_iso(),
        }, 403

    # Visitors have separate, admin-approved date-limited passes. Students
    # cannot self-report someone else's guest access.
    from app.services.visitor_access_service import is_visitor_credential, scan_visitor
    if is_visitor_credential(qr_text):
        if not is_operator:
            return {"success": False, "message": "An authorized operator must scan visitor passes.",
                    "processed_at": _server_now_iso()}, 403
        try:
            return scan_visitor(qr_text), 200
        except ValueError as exc:
            db.session.rollback()
            return {"success": False, "message": str(exc),
                    "processed_at": _server_now_iso()}, 403
        except Exception:
            db.session.rollback()
            current_app.logger.exception("Visitor access scan failed")
            return {"success": False, "message": "Unable to record visitor access.",
                    "processed_at": _server_now_iso()}, 500

    # Permanent campus credentials never expire or get consumed. The same
    # signed QR / manual code alternates between entry and exit each visit.
    from app.services.permanent_credential_service import (
        is_permanent_credential, resolve_permanent_credential,
    )
    if is_permanent_credential(qr_text):
        try:
            from app.services.access_log_service import (
                get_latest_access_log_for_user, get_current_system_datetime, lock_member_access,
            )
            received_at = get_current_system_datetime()
            permanent_user, credential = resolve_permanent_credential(qr_text)
            if self_service and permanent_user.id != current_user.id:
                raise ValueError("Este código pertenece a otra cuenta.")
            lock_member_access(permanent_user.id)
            # Recheck the signed credential after waiting for the member lock.
            db.session.expire(credential)
            permanent_user, _credential = resolve_permanent_credential(qr_text)
            open_entry = get_open_access_log_for_student(permanent_user.id)
            latest = get_latest_access_log_for_user(permanent_user.id)
            if open_entry is not None:
                if (received_at - open_entry.check_in_time).total_seconds() < 2:
                    db.session.rollback()
                    return {"success": False,
                            "message": "Entrada ya registrada; espera antes de marcar la salida.",
                            "processed_at": _server_now_iso()}, 409
                entry = create_check_out(
                    student_id=permanent_user.id,
                    notes="Permanent QR checkout" if not self_service else "Local self-report permanent QR checkout",
                )
                action = "check_out"
            else:
                if latest is not None and latest.check_out_time is not None and (
                    received_at - latest.check_out_time
                ).total_seconds() < 2:
                    db.session.rollback()
                    return {"success": False,
                            "message": "Salida ya registrada; espera antes de una nueva entrada.",
                            "processed_at": _server_now_iso()}, 409
                entry = create_check_in(
                    student_id=permanent_user.id,
                    access_method="self_service" if self_service else "qr",
                    notes="Permanent QR check-in" if not self_service else "Local self-report permanent QR entry",
                )
                action = "check_in"
            return _build_scan_success_response(
                permanent_user, action, entry, self_service=self_service
            ), 200
        except ValueError as exc:
            db.session.rollback()
            return {"success": False, "message": str(exc),
                    "processed_at": _server_now_iso()}, 403
        except Exception:
            db.session.rollback()
            current_app.logger.exception("Permanent campus QR scan failed")
            return {"success": False, "message": "Unable to process permanent QR.",
                    "processed_at": _server_now_iso()}, 500

    from app.services.scan_token_service import resolve_scan_token, consume_scan_token, is_temporary_access_code
    user = None
    token_record = None
    if "scan_token=" in qr_text or qr_text.startswith("eyJ") or is_temporary_access_code(qr_text):
        try:
            user, token_record = resolve_scan_token(qr_text)
        except ValueError as exc:
            return {"success": False, "message": str(exc),
                    "processed_at": _server_now_iso()}, 403
    elif current_app.config.get("ALLOW_LEGACY_QR", False) and current_user.role == "administrativo":
        # Opt-in migration mode for legacy manual IDs; disabled by default.
        user = None
        parsed_payload = parse_student_access_qr_payload(qr_text)
    
        if parsed_payload:
            if parsed_payload["type"] == "legacy_payload":
                student_id = parsed_payload["student_id"]
                qr_username = parsed_payload["username"]
    
                user = get_user_by_id(student_id)
    
                if not user:
                    return {
                        "success": False,
                        "message": "User not found.",
                        "processed_at": _server_now_iso(),
                    }, 404
    
                if _clean_text(getattr(user, "username", "")) != qr_username:
                    return {
                        "success": False,
                        "message": "QR validation failed. User data mismatch.",
                        "processed_at": _server_now_iso(),
                    }, 400
    
            elif parsed_payload["type"] == "user_code":
                user = find_user_by_user_id_code(parsed_payload["user_code"])
    
                if not user:
                    return {
                        "success": False,
                        "message": "User not found for that User ID code.",
                        "processed_at": _server_now_iso(),
                    }, 404
    
            elif parsed_payload["type"] == "qr_id_code":
                user = find_user_by_access_qr_id_code(parsed_payload["qr_id_code"])
    
                if not user:
                    return {
                        "success": False,
                        "message": "User not found for that QR ID code.",
                        "processed_at": _server_now_iso(),
                    }, 404
    
        else:
            user = find_user_by_user_id_code(qr_text)
    
            if not user:
                user = find_user_by_access_qr_id_code(qr_text)
    
            if not user:
                return {
                    "success": False,
                    "message": "Invalid UniTrack QR payload, User ID code, or QR ID code.",
                    "processed_at": _server_now_iso(),
                }, 400
    
    else:
        return {
            "success": False,
            "message": "Use a newly generated signed UniTrack QR code.",
            "processed_at": _server_now_iso(),
        }, 403
    if self_service and user.id != current_user.id:
        return {
            "success": False,
            "message": "Este código pertenece a otra cuenta; no se registró ningún acceso.",
            "processed_at": _server_now_iso(),
        }, 403

    if not ACCESS_LOG_SERVICE_AVAILABLE:
        return {
            "success": False,
            "message": "Access control service is not available.",
            "processed_at": _server_now_iso(),
        }, 400

    from app.models.access_scan_pair_model import AccessScanPair
    from sqlalchemy import update

    try:
        # Consume the first use atomically with the access-log operation.
        # On the next scan, the same signed QR can ONLY close its matched log.
        if token_record is not None and token_record.consumed_at is not None:
            pair = db.session.execute(
                db.select(AccessScanPair).where(
                    AccessScanPair.scan_token_id == token_record.id
                )
            ).scalar_one_or_none()
            open_log = get_open_access_log_for_student(user.id)
            if not pair or not open_log or pair.access_log_id != open_log.id:
                raise ValueError("QR does not match the active campus entry.")
            # Avoid a rapid duplicate camera submission immediately undoing
            # a successful entry (the user must deliberately present it again).
            if (datetime.utcnow() - pair.checked_in_at).total_seconds() < 2:
                return {
                    "success": False,
                    "message": "Entrada registrada. Vuelve a presentar el QR para marcar la salida.",
                    "processed_at": _server_now_iso(),
                }, 409
            stamp = datetime.utcnow()
            updated = db.session.execute(
                update(AccessScanPair)
                .where(
                    AccessScanPair.id == pair.id,
                    AccessScanPair.checked_out_at.is_(None),
                )
                .values(checked_out_at=stamp)
            )
            if updated.rowcount != 1:
                raise ValueError("This QR checkout has already been processed.")
            log = create_check_out(
                student_id=user.id,
                notes=("Self-service local checkout (not gate-verified)" if self_service
                       else "QR scanner paired check-out"),
                commit=False
            )
            db.session.commit()
            return _build_scan_success_response(
                user=user, action="check_out", log_object=log,
                self_service=self_service,
            ), 200

        if token_record is not None:
            consume_scan_token(token_record)

        open_log = get_open_access_log_for_student(user.id)
        if open_log:
            log = create_check_out(
                student_id=user.id,
                notes=("Self-service local checkout (not gate-verified)" if self_service
                       else "QR scanner automatic check-out"),
                commit=(token_record is None),
            )
            if token_record is not None:
                db.session.commit()
            return _build_scan_success_response(
                user=user, action="check_out", log_object=log,
                self_service=self_service,
            ), 200

        log = create_check_in(
            student_id=user.id,
            access_method=("self_service" if self_service else
                           "manual" if is_temporary_access_code(qr_text) else "qr"),
            notes=("Self-service local check-in (not gate-verified)" if self_service
                   else "QR scanner automatic check-in"),
            commit=(token_record is None),
        )
        if token_record is not None:
            db.session.add(AccessScanPair(
                scan_token_id=token_record.id,
                access_log_id=log.id,
                user_id=user.id,
                checked_in_at=datetime.utcnow(),
            ))
            db.session.commit()

        return _build_scan_success_response(
            user=user, action="check_in", log_object=log,
            self_service=self_service,
        ), 200

    except ValueError as exc:
        db.session.rollback()
        return {
            "success": False,
            "message": str(exc),
            "processed_at": _server_now_iso(),
        }, 400

    except Exception:
        db.session.rollback()
        current_app.logger.exception("Paired university QR access failed")
        return {
            "success": False,
            "message": "Unexpected scanner error while processing the QR.",
            "processed_at": _server_now_iso(),
        }, 500

@student_views_bp.route("/dashboard")
@login_required
@role_required("estudiante")
def dashboard_page():
    _sync_student_language_from_session()
    student_name = _student_full_name(current_user)

    return render_template(
        "student_dashboard.html",
        student_name=student_name,
        active_page="dashboard"
    )


@student_views_bp.route("/access-control", methods=["GET", "POST"])
@login_required
@role_required("estudiante")
def access_control_page():
    """
    Student QR and camera page. In local demo mode, signed-in students can
    record their own scans as clearly labelled self-reported access events.
    Hosted student self-reports are recorded separately from official gate visits.
    Only authorized operators can write official campus-presence records.
    """

    _sync_student_language_from_session()
    student_name = _student_full_name(current_user)

    self_scan_enabled = bool(current_app.config.get("ALLOW_LOCAL_SELF_ACCESS_SCANS", False))
    self_report_enabled = bool(current_app.config.get("ENFORCE_OPERATOR_SCANS", False))
    from app.services.scan_browser_flow import redirect_after_scan, take_scan_feedback
    scan_result = take_scan_feedback() if request.method == "GET" else None
    if request.method == "POST":
        from app.services.scan_token_service import resolve_scan_token
        from app.services.permanent_credential_service import (
            is_permanent_credential, resolve_permanent_credential,
        )
        submitted = (request.form.get("pass_code") or request.form.get("qr_text") or "").strip()
        if not submitted:
            scan_result = {"success": False, "message": "Ingresa un código QR o un código temporal válido."}
        elif self_scan_enabled:
            data, _status_code = process_access_scan_qr_text(
                submitted, allow_student_self_scan=True
            )
            scan_result = {
                "success": bool(data.get("success")),
                "message": data.get("message", ""),
                "action": data.get("action", ""),
                "check_in_time": data.get("check_in_time", ""),
                "check_out_time": data.get("check_out_time", ""),
                "self_reported": bool(data.get("success")),
            }
        elif self_report_enabled and is_permanent_credential(submitted):
            from app.services.access_log_service import record_member_self_scan
            try:
                action, log = record_member_self_scan(current_user, submitted)
                scan_result = {
                    "success": True, "action": action, "self_reported": True,
                    "message": ("Entrada registrada como autoregistro; no verificada en la puerta."
                                if action == "check_in" else
                                "Salida registrada como autoregistro; no verificada en la puerta."),
                    "check_in_time": log.check_in_time.isoformat(),
                    "check_out_time": log.check_out_time.isoformat() if log.check_out_time else "",
                }
            except ValueError as exc:
                scan_result = {"success": False, "message": str(exc)}
            except Exception:
                db.session.rollback()
                current_app.logger.error("Student self-report could not be recorded")
                scan_result = {"success": False, "message": "No se pudo registrar el movimiento personal."}
        else:
            try:
                scanned_user, _scanned_credential = (
                    resolve_permanent_credential(submitted)
                    if is_permanent_credential(submitted) else resolve_scan_token(submitted)
                )
                if scanned_user.id != current_user.id:
                    scan_result = {
                        "success": False,
                        "message": "Este código pertenece a otra cuenta. Presenta tu propio QR.",
                    }
                else:
                    scan_result = {
                        "success": True,
                        "message": "Código válido. Para registrar entrada o salida oficial, preséntalo al personal autorizado.",
                    }
            except ValueError:
                scan_result = {
                    "success": False,
                    "message": "Código inválido, caducado o ya utilizado. Genera un nuevo QR.",
                }
        return redirect_after_scan(scan_result)

    selected_date = request.args.get("date", "").strip()
    access_message = request.args.get("message", "").strip()
    access_error = request.args.get("error", "").strip()

    parsed_date = None

    if selected_date:
        try:
            parsed_date = datetime.strptime(selected_date, "%m/%d/%Y").date()
        except ValueError:
            parsed_date = None
            access_error = "Invalid date. Use MM/DD/YYYY format."

    all_records = build_student_access_table_rows(current_user)

    if parsed_date:
        filtered_records = [
            record for record in all_records
            if record.get("date") == selected_date
        ]
    else:
        filtered_records = all_records

    for index, record in enumerate(filtered_records, start=1):
        record["row"] = index

    from app.services.access_log_service import (
        build_personal_access_events, count_personal_access_events, get_member_self_report_status
    )
    access_events = build_personal_access_events(current_user, selected_date=parsed_date)
    access_event_counts = count_personal_access_events(access_events)

    quick_stats = get_student_access_quick_stats(current_user.id)
    current_access_status = get_student_current_access_status(current_user.id)

    # Each person's access page displays a unique, usable credential.
    # QR and temporary manual code represent the same 5-minute pass.
    from app.services.permanent_credential_service import permanent_credential_for_user
    access_token, access_qr_id_code = permanent_credential_for_user(current_user)
    access_qr_payload = build_student_access_qr_payload(current_user, token=access_token)
    access_qr_image = generate_qr_image_data_uri(access_qr_payload)

    return render_template(
        "admin_access_control.html",
        student_name=student_name,
        scan_result=scan_result,
        self_scan_enabled=self_scan_enabled,
        self_report_enabled=self_report_enabled,
        self_report_status=get_member_self_report_status(current_user.id),
        active_page="access_control",
        demo_records=filtered_records,
        access_events=access_events,
        access_records=all_records,
        access_event_counts=access_event_counts,
        history_page_url=url_for("student_views.access_control_page"),
        date_filter_error=("Fecha no válida. Usa MM/DD/AAAA." if selected_date and parsed_date is None else ""),
        quick_stats=quick_stats,
        current_access_status=current_access_status,
        selected_date=selected_date,
        access_message=access_message,
        access_error=access_error,
        access_qr_payload=access_qr_payload,
        access_qr_image=access_qr_image,
        access_qr_id_code=access_qr_id_code,
        current_server_time=_server_now()
    )


@student_views_bp.route("/attendance-history", methods=["GET"])
@login_required
@role_required("estudiante")
def attendance_history_page():
    """Legacy bookmark: campus QR entry/exit history lives in Access Control."""
    return redirect(url_for("student_views.access_control_page"))


@student_views_bp.route("/configuration", methods=["GET"])
@login_required
@role_required("estudiante")
def configuration_page():
    _sync_student_language_from_session()
    student_name = _student_full_name(current_user)

    profile_message = request.args.get("message", "").strip()
    profile_error = request.args.get("error", "").strip()

    last_password_change = getattr(current_user, "last_password_change", None)

    return render_template(
        "student_configuration.html",
        student_name=student_name,
        active_page="configuration",
        profile_message=profile_message,
        profile_error=profile_error,
        form_data=_configuration_form_data(),
        last_password_change=last_password_change
    )


@student_views_bp.route("/configuration/update", methods=["POST"])
@login_required
@role_required("estudiante")
def configuration_update():
    first_name = _clean_text(request.form.get("first_name"))
    last_name = _clean_text(request.form.get("last_name"))
    email = _clean_text(request.form.get("email")).lower()
    phone = _clean_text(request.form.get("phone"))
    language = _get_valid_language(request.form.get("language"), default=_get_valid_language(getattr(current_user, "language", ""), default="en"))
    submitted_username = _clean_text(request.form.get("username"))
    submitted_user_id = _clean_text(
        request.form.get("user_id") or request.form.get("id")
    )
    current_password, new_password, confirm_password = _extract_configuration_password_fields(request.form)

    if submitted_username and submitted_username != (current_user.username or ""):
        return _redirect_configuration_error(
            "Username cannot be changed after registration."
        )

    if submitted_user_id and submitted_user_id != str(current_user.id):
        return _redirect_configuration_error(
            "User ID cannot be changed after registration."
        )

    if not first_name:
        return _redirect_configuration_error("First name is required.")

    if not last_name:
        return _redirect_configuration_error("Last name is required.")

    if not email:
        return _redirect_configuration_error("Email is required.")

    if not phone:
        return _redirect_configuration_error("Phone is required.")

    existing_email_user = User.query.filter(
        User.email == email,
        User.id != current_user.id
    ).first()

    if existing_email_user:
        return _redirect_configuration_error(
            "This email is already in use."
        )

    password_change_requested = bool(current_password or new_password or confirm_password)

    if password_change_requested:
        if not current_password:
            return _redirect_configuration_error("Current password is required to change password.")

        if not verify_password(current_user.password_hash, current_password):
            return _redirect_configuration_error("Current password is incorrect.")

        if not new_password:
            return _redirect_configuration_error("New password is required.")

        if not confirm_password:
            return _redirect_configuration_error("Please confirm the new password.")

        if new_password != confirm_password:
            return _redirect_configuration_error("New password and confirmation do not match.")

        if new_password == current_password:
            return _redirect_configuration_error("New password must be different from current password.")

        policy_error = new_password_error(new_password, current_user) or password_reuse_error(current_user, new_password)
        if policy_error:
            return _redirect_configuration_error(policy_error)

    try:
        current_user.first_name = first_name
        current_user.last_name = last_name
        current_user.email = email
        current_user.phone = phone
        current_user.language = language
        session["language"] = language

        if password_change_requested:
            set_new_password(current_user, new_password)

        db.session.commit()
        if password_change_requested:
            bind_authenticated_session(current_user)
            try:
                send_password_changed_alert(current_user)
            except Exception:
                current_app.logger.exception("Password change security email could not be delivered")

        if password_change_requested:
            return _redirect_configuration_message(
                "Configuration and password updated successfully."
            )

        return _redirect_configuration_message(
            "Configuration updated successfully."
        )

    except Exception:
        db.session.rollback()
        return _redirect_configuration_error(
            "Failed to update configuration."
        )


@student_views_bp.route("/configuration/photo", methods=["POST"])
@login_required
@role_required("estudiante")
def configuration_update_photo():
    """Store only decoded, re-encoded photos; never delete an earlier photo."""
    uploaded = request.files.get("photo")
    if not uploaded or not uploaded.filename:
        return _redirect_configuration_error("No file selected.")

    new_path = None
    try:
        new_path = save_profile_photo(uploaded, kind="student")
        current_user.photo_path = new_path
        if hasattr(current_user, "profile_image"):
            current_user.profile_image = new_path
        if hasattr(current_user, "image"):
            current_user.image = new_path
        db.session.commit()
        return _redirect_configuration_message("Photo updated successfully.")
    except ValueError as exc:
        db.session.rollback()
        delete_profile_photo(new_path)
        return _redirect_configuration_error(str(exc))
    except Exception:
        db.session.rollback()
        delete_profile_photo(new_path)
        current_app.logger.exception("Student profile photo update failed")
        return _redirect_configuration_error("Failed to upload photo.")


@student_views_bp.route("/access-control/check-in", methods=["POST"])
@login_required
@role_required("estudiante")
def access_control_check_in():
    """Students cannot register campus entry without an authorized operator."""
    return "El acceso debe ser registrado por personal autorizado.", 403


@student_views_bp.route("/access-control/check-out", methods=["POST"])
@login_required
@role_required("estudiante")
def access_control_check_out():
    """Students cannot register campus exit without an authorized operator."""
    return "El acceso debe ser registrado por personal autorizado.", 403


@student_views_bp.route("/access-control/scan", methods=["POST"])
@login_required
@role_required("estudiante")
def access_control_scan():
    """
    Protected scanner endpoint for QR-based campus access.
    """

    data = request.get_json(silent=True) or {}
    qr_text = _extract_scan_text_from_json_payload(data)

    response_data, status_code = process_access_scan_qr_text(qr_text)
    return jsonify(response_data), status_code


@student_views_bp.route("/access-control/mobile-scan", methods=["GET"])
def access_control_mobile_scan():
    """Display safe QR instructions without recording an access event."""
    message = "An authorized UniTrack operator must scan this QR code."
    return _build_mobile_scan_result_html(
        {"success": False, "message": message}, 200
    ), 200


@student_views_bp.route("/access-control/scanner", methods=["GET", "POST"])
@login_required
@role_required("estudiante")
def access_control_scanner_page():
    """One access-control page per student; never allow self-scanning."""
    if request.method == "POST":
        return "El acceso debe ser registrado por personal autorizado.", 403
    return redirect(url_for("student_views.access_control_page"))
