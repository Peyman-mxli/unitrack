"""Browser scan feedback: a scan POST must never be the displayed page.

The session stores only bounded, one-time presentation fields, not the
submitted credential. A successful or rejected scan redirects with 303.
Reloading the resulting GET cannot re-execute the scan.
"""
from datetime import datetime
from flask import redirect, request, session, url_for
from flask_login import current_user

_KEY = "_access_scan_feedback"
_FIELDS = ("message", "action", "name", "username", "admin_name", "user_name",
           "status", "check_in_time", "check_out_time")


def redirect_after_scan(result):
    feedback = {"success": bool(result.get("success"))}
    for field in _FIELDS:
        if field in result:
            feedback[field] = str(result[field] or "")[:240]
    for field in ("status_code", "self_reported"):
        if field in result:
            feedback[field] = result[field]
    session[_KEY] = {
        "actor": current_user.get_id(),
        "endpoint": request.endpoint,
        "result": feedback,
    }
    # Preserve only the non-sensitive history filter, never submitted QR data.
    date_filter = request.args.get("date", "")
    try:
        date_filter = datetime.strptime(date_filter, "%m/%d/%Y").strftime("%m/%d/%Y")
    except ValueError:
        date_filter = ""
    args = {"date": date_filter} if date_filter else {}
    response = redirect(url_for(request.endpoint, **args), code=303)
    response.headers["Cache-Control"] = "private, no-store"
    return response


def take_scan_feedback():
    saved = session.get(_KEY)
    if not isinstance(saved, dict):
        return None
    if saved.get("actor") != current_user.get_id():
        session.pop(_KEY, None)
        return None
    if saved.get("endpoint") != request.endpoint:
        return None
    session.pop(_KEY, None)
    return saved.get("result")
