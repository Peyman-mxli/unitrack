"""Live Flask/Storage rehearsal with synthetic accounts and a temporary SQLite DB.

Run only in a clean detached worktree. No real records or files, no Render changes.
Only objects created successfully by this rehearsal may be deleted. Uncertain
uploads are retained for review, never cleaned by a broad prefix deletion.
"""
from io import BytesIO
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile
from unittest.mock import patch

from PIL import Image
from rehearse_supabase_storage import hidden, request, require, successful, denied

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))


def preflight():
    require(Path.cwd().resolve() == ROOT, "Run from checkout root")
    require((ROOT / ".git").is_file(), "Detached worktree required")
    result = subprocess.run(["git", "symbolic-ref", "-q", "HEAD"],
                            cwd=ROOT, capture_output=True)
    require(result.returncode == 1, "Detached HEAD required")
    for name in ("unitrack.db", ".unitrack-secret", "private_uploads",
                 "backups", "app/static/img/MainPage.png"):
        require(not (ROOT / name).exists(), "Private local material present")
    require("DATABASE_URL" not in os.environ, "Existing database URL")
    require(not (os.environ.get("RENDER_SERVICE_ID") or
                 os.environ.get("RENDER_EXTERNAL_HOSTNAME") or
                 os.environ.get("RENDER", "").strip().lower() == "true" or
                 os.environ.get("UNITRACK_ENV", "").strip().lower() == "production"),
            "Hosted or production execution prohibited")


def csrf(client, path):
    page = client.get(path)
    require(page.status_code == 200, "Form unavailable")
    token = re.search(rb'name="csrf_token" value="([^"]+)"', page.data)
    require(token is not None, "CSRF token missing")
    return token.group(1).decode()


def image(color):
    output = BytesIO()
    Image.new("RGB", (48, 32), color).save(output, format="PNG")
    output.seek(0)
    return output


def main():
    stage = "isolation preflight"
    passed = False
    created = {}
    attempted = set()
    backend = None
    secret = None
    try:
        preflight()
        stage = "credentials"
        secret = hidden("UniTrack secret API key (sb_secret_...): ")
        require(secret.startswith("sb_secret_"), "Modern secret required")
        from rehearse_supabase_storage import BUCKET, HOST, LIMIT
        print("Dedicated UniTrack host:", HOST)
        print("Synthetic accounts and generated photographs only.")

        def inventory(prefix=""):
            body = json.dumps({"prefix": prefix, "limit": 1, "offset": 0}).encode()
            return json.loads(successful(request(
                "POST", f"/storage/v1/object/list/{BUCKET}", secret, body,
                {"Content-Type": "application/json"}), "Bucket inventory"))

        stage = "bucket preflight"
        meta = json.loads(successful(request("GET", f"/storage/v1/bucket/{BUCKET}", secret),
                                     "Bucket lookup"))
        require(meta.get("id") == BUCKET and meta.get("public") is False,
                "Wrong or public bucket")
        require(meta.get("file_size_limit") == LIMIT
                and meta.get("allowed_mime_types") == ["image/jpeg"], "Wrong restrictions")
        require(inventory() == [] and inventory("photos") == [], "Bucket must be empty")
        print("PASS: private empty bucket verified")

        with tempfile.TemporaryDirectory(prefix="unitrack-live-photo-db-") as folder:
            stage = "isolated application startup"
            database = Path(folder) / "synthetic.db"
            password = secrets.token_urlsafe(24)
            os.environ.update({
                "DATABASE_URL": "sqlite:///" + database.as_posix(),
                "SECRET_KEY": secrets.token_urlsafe(48),
                "FLASK_DEBUG": "False",
                "UNITRACK_REQUIRE_ADMIN_MFA": "false",
                "UNITRACK_PHOTO_STORAGE_MODE": "supabase",
                "UNITRACK_SUPABASE_STORAGE_SECRET_KEY": secret,
            })
            for name in ("UNITRACK_INITIAL_ADMIN_PASSWORD", "MAIL_USERNAME",
                         "MAIL_PASSWORD", "MAIL_DEFAULT_SENDER", "CONTACT_NOTIFY_EMAIL"):
                os.environ.pop(name, None)
            from app import create_app
            from app.database import db
            from app.models.user_model import User
            from app.models.visitor_access_model import VisitorPassPhoto
            from app.services.cloud_photo_response import EXTENSION
            from app.services.supabase_photo_storage import SupabasePhotoStorage, validate_object_name
            from werkzeug.security import generate_password_hash

            app = create_app()
            app.config["TESTING"] = True
            os.environ.pop("UNITRACK_SUPABASE_STORAGE_SECRET_KEY", None)
            backend = app.extensions.get(EXTENSION)
            require(isinstance(backend, SupabasePhotoStorage), "Actual adapter not configured")
            require(app.config["UNITRACK_CLOUD_PHOTO_WRITES"] is True, "Cloud writes disabled")
            require(secret not in repr(app.config), "Secret in app config")
            with app.app_context():
                require(db.engine.dialect.name == "sqlite" and
                        Path(db.engine.url.database).resolve() == database.resolve(),
                        "Unexpected database")
                require(db.session.execute(db.select(User)).scalars().first() is None,
                        "Synthetic database not empty")
                for username, role in (("StudentA", "estudiante"),
                                       ("TeacherA", "docente"), ("Admin", "administrativo")):
                    db.session.add(User(username=username, email=username.lower() + "@example.test",
                                        first_name=username, last_name="Synthetic", phone="0000000000",
                                        role=role, language="es", is_active_user=True,
                                        password_hash=generate_password_hash(password)))
                db.session.commit()
                uid = db.session.execute(db.select(User).where(User.username == "StudentA")).scalar_one().id
            print("PASS: actual Flask startup and isolated synthetic database")

            def login(username, number):
                client = app.test_client()
                client.environ_base["REMOTE_ADDR"] = f"198.51.100.{number}"
                token = csrf(client, "/auth/login-page")
                response = client.post("/auth/login-page", data={
                    "login": username, "password": password,
                    "csrf_token": token, "language": "es",
                })
                require(response.status_code in (302, 303), "Login redirect missing")
                return client

            real_upload = backend.upload
            def tracked_upload(name, data):
                validate_object_name(name)
                require(name not in attempted, "Repeated synthetic object name")
                attempted.add(name)
                result = real_upload(name, data)
                created[name] = data
                return result

            def verify_photo(client, path, reference):
                name = reference.removeprefix("supabase:")
                require(reference.startswith("supabase:") and name in created, "Unexpected reference")
                with client.get(path) as response:
                    require(response.status_code == 200 and response.mimetype == "image/jpeg",
                            "Photo route unavailable")
                    require(response.data == created[name], "Photo bytes differ")
                    require(response.cache_control.private and response.cache_control.no_store
                            and response.cache_control.max_age == 0, "Incorrect cache policy")
                    require(secret.encode() not in response.data, "Credential in response")
                return name

            try:
                stage = "synthetic login"
                student = login("StudentA", 1)
                teacher = login("TeacherA", 2)
                admin = login("Admin", 3)
                anonymous = app.test_client()
                with patch.object(backend, "upload", side_effect=tracked_upload):
                    stage = "student upload"
                    token = csrf(student, "/student/configuration")
                    result = student.post("/student/configuration/photo", data={
                        "csrf_token": token, "photo": (image("blue"), "synthetic.png"),
                    }, content_type="multipart/form-data")
                    require(result.status_code in (302, 303), "Student upload redirect missing")
                    with app.app_context():
                        profile_ref = db.session.get(User, uid).photo_path
                    profile_name = verify_photo(student, "/account/profile-photo", profile_ref)
                    verify_photo(student, f"/credentials/photo/{uid}", profile_ref)
                    verify_photo(admin, f"/credentials/photo/{uid}", profile_ref)
                    print("PASS: student upload, persisted reference and authorized photo routes")

                    stage = "visitor upload and replacement"
                    token = csrf(admin, "/credentials/manage")
                    result = admin.post("/credentials/visitors/create", data={
                        "csrf_token": token, "full_name": "Synthetic Visitor",
                        "purpose": "Storage rehearsal", "duration": "10m",
                        "visitor_photo": (image("green"), "synthetic.png"),
                    }, content_type="multipart/form-data")
                    require(result.status_code == 302 and
                            "/credentials/visitor-pass/" in result.headers.get("Location", ""),
                            "Visitor creation failed")
                    pid = int(result.headers["Location"].rstrip("/").split("/")[-1])
                    visitor_url = f"/credentials/visitor-photo/{pid}"
                    with app.app_context():
                        visitor_ref = db.session.get(VisitorPassPhoto, pid).photo_path
                    first = verify_photo(admin, visitor_url, visitor_ref)
                    result = admin.post(f"/credentials/visitors/{pid}/photo", data={
                        "csrf_token": token, "visitor_photo": (image("red"), "synthetic.png"),
                    }, content_type="multipart/form-data")
                    require(result.status_code == 302, "Visitor replacement redirect missing")
                    with app.app_context():
                        visitor_ref = db.session.get(VisitorPassPhoto, pid).photo_path
                    second = verify_photo(admin, visitor_url, visitor_ref)
                    require(first != second and backend.download(first) == created[first],
                            "Previous photograph not preserved")
                    print("PASS: visitor upload, replacement and prior-object retention")

                    stage = "authorization and privacy"
                    for path in ("/account/profile-photo", f"/credentials/photo/{uid}", visitor_url):
                        require(anonymous.get(path).status_code in (302, 401, 403),
                                "Anonymous access was not denied")
                    require(teacher.get(f"/credentials/photo/{uid}").status_code == 403,
                            "Unrelated credential access was not denied")
                    require(teacher.get(visitor_url).status_code == 403,
                            "Unrelated visitor access was not denied")
                    with patch.dict(app.config, {"ADMIN_MFA_REQUIRED": True}):
                        require(admin.get(visitor_url).status_code in (302, 403),
                                "Pre-MFA administrator access was not denied")
                    denied(request("GET", f"/storage/v1/object/public/{BUCKET}/{profile_name}"),
                           "Direct public URL")
                    require(not (ROOT / "private_uploads").exists(), "Unexpected local photo fallback")
                    require(len(created) == 3, "Unexpected synthetic object count")
                    print("PASS: anonymous, unrelated and pre-MFA access denied; no local fallback")
                    passed = True
            finally:
                with app.app_context():
                    db.session.remove()
                    db.engine.dispose()
    except (KeyboardInterrupt, EOFError):
        print("STOP: rehearsal cancelled")
    except Exception as error:
        # Do not print raw errors, account details, credentials or HTTP bodies.
        print("FAIL:", stage, "-", type(error).__name__)
    finally:
        os.environ.pop("UNITRACK_SUPABASE_STORAGE_SECRET_KEY", None)
        if attempted:
            try:
                for name in created:
                    backend.delete(name)
                require(attempted == set(created), "Uncertain upload requires review")
                require(inventory() == [] and inventory("photos") == [], "Bucket not empty")
                print("PASS: all confirmed synthetic objects deleted; bucket empty")
            except Exception:
                passed = False
                print("REVIEW REQUIRED: inspect only these synthetic object names:")
                for name in sorted(attempted):
                    print(name)
    print("Live Flask private Storage rehearsal:", "PASS" if passed else "REVIEW REQUIRED")
    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
