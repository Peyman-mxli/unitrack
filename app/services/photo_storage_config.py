"""Explicit, server-only runtime configuration for private photo storage."""
import os

from app.services.cloud_photo_response import EXTENSION
from app.services.supabase_photo_storage import SupabasePhotoStorage

MODE_ENV = "UNITRACK_PHOTO_STORAGE_MODE"
KEY_ENV = "UNITRACK_SUPABASE_STORAGE_SECRET_KEY"
MODES = {"local", "supabase-read", "supabase"}


def configure_photo_storage(app, environ=None):
    """Configure a fresh app before database initialization.

    No network calls are made here. Credentials remain in the transport and
    never enter Flask's config dictionary, templates, or error messages.
    """
    env = os.environ if environ is None else environ
    mode = env.get(MODE_ENV, "local")
    if mode not in MODES:
        raise RuntimeError("Invalid UNITRACK_PHOTO_STORAGE_MODE")

    backend = None
    if mode != "local":
        if app.debug:
            raise RuntimeError("Cloud photo storage requires Flask debug mode disabled")
        try:
            backend = SupabasePhotoStorage(env.get(KEY_ENV))
        except ValueError:
            raise RuntimeError("Cloud photo storage requires a valid server secret key") from None

    app.config["UNITRACK_PHOTO_STORAGE_MODE"] = mode
    app.config["UNITRACK_CLOUD_PHOTO_WRITES"] = mode == "supabase"
    if backend is None:
        app.extensions.pop(EXTENSION, None)
    else:
        app.extensions[EXTENSION] = backend
