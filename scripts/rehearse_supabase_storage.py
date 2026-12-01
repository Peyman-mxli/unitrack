"""Synthetic private Supabase Storage access test, for the dedicated UniTrack project.

No real photographs, database migrations, Render changes, or persisted keys.
Only newly generated test objects may be created/deleted. Uses HTTPS with
certificate verification, no redirects, and modern keys in the apikey header.
"""
from getpass import getpass, GetPassWarning
from http.client import HTTPSConnection
from io import BytesIO
import json
import secrets
import ssl
import sys
import warnings

from PIL import Image

HOST = "kpgbvrxapevayqcvgctj.supabase.co"
BUCKET = "unitrack-photos"
BASE = "/storage/v1"
LIMIT = 5 * 1024 * 1024


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


def hidden(prompt):
    if not sys.stdin.isatty():
        raise RuntimeError("Interactive terminal required")
    with warnings.catch_warnings():
        warnings.simplefilter("error", GetPassWarning)
        return getpass(prompt).strip()


def request(method, path, key=None, body=None, extra=None):
    headers = {"User-Agent": "UniTrack-Storage-Rehearsal/1.0", "Accept": "*/*"}
    if key:
        headers["apikey"] = key
    headers.update(extra or {})
    conn = HTTPSConnection(HOST, timeout=30, context=ssl.create_default_context())
    try:
        conn.request(method, path, body=body, headers=headers)
        with conn.getresponse() as response:
            payload = response.read(LIMIT + 1)
            require(len(payload) <= LIMIT, "Unexpected response size")
            return response.status, payload
    finally:
        conn.close()


def successful(result, label):
    status, body = result
    print(f"{label}: HTTP {status}", flush=True)
    require(200 <= status < 300, label + " failed")
    return body


def denied(result, label):
    status, _ = result
    print(f"{label}: HTTP {status}", flush=True)
    require(status in (400, 401, 403, 404), label + " not denied as expected")


def multipart(jpeg):
    boundary = "unitrack" + secrets.token_hex(16)
    start = (f"--{boundary}\r\n"
             'Content-Disposition: form-data; name="cacheControl"\r\n\r\n'
             f"0\r\n--{boundary}\r\n"
             'Content-Disposition: form-data; name="file"; filename="synthetic.jpg"\r\n'
             "Content-Type: image/jpeg\r\n\r\n").encode("ascii")
    end = f"\r\n--{boundary}--\r\n".encode("ascii")
    return start + jpeg + end, {"Content-Type": f"multipart/form-data; boundary={boundary}",
                                 "x-upsert": "false"}


def main():
    stage = "credentials"
    attempted = []
    secret = None
    passed = False
    prefix = "rehearsal-" + secrets.token_hex(16)
    key = prefix + "/authorized.jpg"
    anonymous_key = prefix + "/denied.jpg"
    def object_path(name):
        return f"{BASE}/object/{BUCKET}/{name}"
    def authenticated_path(name):
        return f"{BASE}/object/authenticated/{BUCKET}/{name}"
    def list_prefix():
        body = json.dumps({"prefix": prefix, "limit": 100, "offset": 0}).encode()
        return json.loads(successful(request("POST", f"{BASE}/object/list/{BUCKET}",
                                             secret, body, {"Content-Type": "application/json"}),
                                     "Synthetic prefix list"))
    try:
        print("Dedicated UniTrack host:", HOST)
        print("Bucket:", BUCKET)
        print("Keys are used in memory only; never share them in chat.")
        publishable = hidden("UniTrack publishable API key (sb_publishable_...): ")
        secret = hidden("UniTrack secret API key (sb_secret_...): ")
        require(publishable.startswith("sb_publishable_"), "Expected modern publishable key")
        require(secret.startswith("sb_secret_"), "Expected modern secret key")
        stage = "bucket preflight"
        meta = json.loads(successful(request("GET", f"{BASE}/bucket/{BUCKET}", secret),
                                      "Privileged bucket lookup"))
        require(meta.get("id") == BUCKET and meta.get("public") is False,
                "Bucket identity or privacy mismatch")
        require(meta.get("file_size_limit") == LIMIT
                and meta.get("allowed_mime_types") == ["image/jpeg"], "Bucket restrictions mismatch")
        successful(request("GET", "/auth/v1/health", publishable), "Publishable key gateway probe")
        require(list_prefix() == [], "Generated test prefix is not empty")
        print("PASS: dedicated bucket and restrictions confirmed", flush=True)

        stage = "synthetic JPEG generation"
        image = BytesIO()
        Image.new("RGB", (32, 32), (42, 101, 170)).save(image, format="JPEG")
        jpeg = image.getvalue()
        body, headers = multipart(jpeg)
        stage = "authorized upload and download"
        attempted.append(key)
        successful(request("POST", object_path(key), secret, body, headers), "Synthetic upload")
        downloaded = successful(request("GET", authenticated_path(key), secret), "Authorized download")
        require(downloaded == jpeg, "Downloaded JPEG bytes differ")
        print("PASS: authorized upload and exact byte readback", flush=True)

        stage = "unauthorized access"
        denied(request("GET", f"{BASE}/object/public/{BUCKET}/{key}"), "Public URL")
        denied(request("GET", authenticated_path(key), publishable), "Publishable-only download")
        denied(request("GET", authenticated_path(key)), "No-key download")
        attempted.append(anonymous_key)
        denied(request("POST", object_path(anonymous_key), publishable, body, headers),
               "Publishable-only upload")
        print("PASS: public and anonymous requests rejected", flush=True)
        passed = True
    except (KeyboardInterrupt, EOFError):
        print("STOP: rehearsal cancelled")
    except Exception as error:
        # Never output raw HTTP responses, key values or exception details.
        print("FAIL:", stage, "-", type(error).__name__, flush=True)
    finally:
        if attempted:
            try:
                cleanup = json.dumps({"prefixes": attempted}).encode("utf-8")
                successful(request("DELETE", f"{BASE}/object/{BUCKET}", secret, cleanup,
                                   {"Content-Type": "application/json"}), "Synthetic cleanup")
                require(list_prefix() == [], "Test prefix still contains objects")
                print("PASS: generated test objects removed and prefix empty", flush=True)
            except Exception:
                passed = False
                print("REVIEW REQUIRED: cleanup could not be verified. Synthetic prefix:", prefix)
    print("Private Storage synthetic rehearsal:", "PASS" if passed else "REVIEW REQUIRED")
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
