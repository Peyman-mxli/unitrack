"""Server-only transport for the dedicated UniTrack private photo bucket.

This module does not authorize application users. Callers must authorize every
operation before invoking it and manage database/object transaction boundaries.
It is deliberately not connected to existing Flask routes yet.
"""
from http.client import HTTPSConnection, HTTPException
import json
import re
import secrets
import ssl

HOST = "kpgbvrxapevayqcvgctj.supabase.co"
BUCKET = "unitrack-photos"
BASE = "/storage/v1"
MAX_BYTES = 5 * 1024 * 1024
_OBJECT = re.compile(r"photos/[A-Za-z0-9]{1,24}_[0-9a-f]{32}\.jpg", re.ASCII)
_SECRET = re.compile(r"sb_secret_[A-Za-z0-9_-]+", re.ASCII)


class StorageError(RuntimeError):
    """Sanitized storage failure; never includes credentials or response bodies."""


def validate_object_name(name):
    if not isinstance(name, str) or _OBJECT.fullmatch(name) is None:
        raise ValueError("Invalid private photograph object name")
    return name


def validate_jpeg(data):
    # The profile photo service must fully decode and re-encode user inputs.
    # This is only a transport-level size/signature guard, not image validation.
    if (not isinstance(data, bytes) or not 4 <= len(data) <= MAX_BYTES
            or not data.startswith(b"\xff\xd8\xff") or not data.endswith(b"\xff\xd9")):
        raise ValueError("Invalid JPEG transport payload")


class SupabasePhotoStorage:
    """Explicitly instantiated backend transport; never accepts a caller URL."""

    def __init__(self, secret_key):
        if not isinstance(secret_key, str) or _SECRET.fullmatch(secret_key) is None:
            raise ValueError("A server-side Supabase secret key is required")
        self._secret_key = secret_key

    def _request(self, method, path, *, body=None, headers=None, limit=MAX_BYTES):
        # All paths are built internally from strictly validated object names.
        request_headers = {"apikey": self._secret_key,
                           "User-Agent": "UniTrack-PhotoStorage/1.0",
                           "Accept": "*/*"}
        request_headers.update(headers or {})
        conn = None
        try:
            conn = HTTPSConnection(HOST, timeout=30, context=ssl.create_default_context())
            conn.request(method, path, body=body, headers=request_headers)
            with conn.getresponse() as response:
                # http.client does not follow redirects. Never forward secrets.
                if not 200 <= response.status < 300:
                    raise StorageError(f"Storage request rejected (HTTP {response.status})")
                payload = response.read(limit + 1)
                if len(payload) > limit:
                    raise StorageError("Storage response exceeded permitted size")
                mime = (response.getheader("Content-Type", "") or "").split(";", 1)[0].strip().lower()
                return payload, mime
        except (OSError, HTTPException, ValueError):
            raise StorageError("Storage transport failed") from None
        finally:
            if conn is not None:
                conn.close()

    def upload(self, name, jpeg):
        """Create a new immutable object; no overwrite or implicit retry."""
        name = validate_object_name(name)
        validate_jpeg(jpeg)
        boundary = "unitrack" + secrets.token_hex(16)
        start = (f"--{boundary}\r\n"
                 'Content-Disposition: form-data; name="cacheControl"\r\n\r\n'
                 f"0\r\n--{boundary}\r\n"
                 'Content-Disposition: form-data; name="file"; filename="photo.jpg"\r\n'
                 "Content-Type: image/jpeg\r\n\r\n").encode("ascii")
        end = f"\r\n--{boundary}--\r\n".encode("ascii")
        self._request("POST", f"{BASE}/object/{BUCKET}/{name}",
                      body=start + jpeg + end,
                      headers={"Content-Type": f"multipart/form-data; boundary={boundary}",
                               "x-upsert": "false"}, limit=65536)
        return name

    def download(self, name):
        """Fetch bytes through the private authenticated object endpoint."""
        name = validate_object_name(name)
        payload, mime = self._request("GET", f"{BASE}/object/authenticated/{BUCKET}/{name}")
        if mime != "image/jpeg":
            raise StorageError("Unexpected photograph response content type")
        try:
            validate_jpeg(payload)
        except ValueError:
            raise StorageError("Unexpected photograph response data") from None
        return payload

    def delete(self, name):
        """Delete a specific object only; caller must authorize and check references.

        Never call on a prior object until replacement commit is confirmed.
        A successful response is not proof of physical deletion or backup removal.
        """
        name = validate_object_name(name)
        self._request("DELETE", f"{BASE}/object/{BUCKET}",
                      body=json.dumps({"prefixes": [name]}).encode("utf-8"),
                      headers={"Content-Type": "application/json"}, limit=65536)
