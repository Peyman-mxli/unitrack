"""Authorized cloud-photo response helper.

Only call this after a route has authorized the current user against the
database record. The extension is deliberately unset by default: no network
access or cloud storage is activated just by importing this module.
"""
from io import BytesIO

from flask import abort, current_app, send_file

from app.services.supabase_photo_storage import StorageError, validate_object_name

CLOUD_PREFIX = "supabase:"
EXTENSION = "unitrack_photo_storage"


def serve_cloud_photo(reference, *, visitor=False):
    if not isinstance(reference, str) or not reference.startswith(CLOUD_PREFIX):
        abort(404)
    try:
        name = validate_object_name(reference[len(CLOUD_PREFIX):])
    except ValueError:
        abort(404)
    if visitor and not name.startswith("photos/visitor_"):
        abort(404)
    if not visitor and name.startswith("photos/visitor_"):
        abort(404)
    storage = current_app.extensions.get(EXTENSION)
    if storage is None:
        abort(503)
    try:
        data = storage.download(name)
    except StorageError:
        # Never disclose upstream responses or object names to the browser.
        current_app.logger.warning("Private photograph retrieval failed")
        abort(503)
    response = send_file(BytesIO(data), mimetype="image/jpeg", conditional=False)
    response.headers["Cache-Control"] = "private, no-store, max-age=0"
    response.headers["Pragma"] = "no-cache"
    response.headers["X-Content-Type-Options"] = "nosniff"
    return response
