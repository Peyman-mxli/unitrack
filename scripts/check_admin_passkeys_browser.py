"""Real Chromium WebAuthn ceremonies with a synthetic virtual authenticator.

Only loopback HTTP and the guarded temporary SQLite fixture are used.
No live account, production database, biometric information or secrets.
"""
from pathlib import Path
import re
import sys
from threading import Thread
import time

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]

from playwright.sync_api import sync_playwright
from werkzeug.serving import make_server
from test_unitrack import UniTrackTests


def main():
    from app.models.admin_mfa_model import AdminMFA
    from app.models.admin_passkey_model import AdminPasskey
    from app.models.user_model import User
    from app.services.admin_mfa_service import current_totp, decrypt_secret

    UniTrackTests.setUpClass()
    server = None
    worker = None
    try:
        fixture = UniTrackTests()
        app = fixture.app
        app.config.update(ADMIN_PASSKEYS_ENABLED=True, ADMIN_MFA_REQUIRED=True,
                          SESSION_COOKIE_SECURE=False)
        server = make_server("127.0.0.1", 0, app, threaded=True)
        origin = f"http://localhost:{server.server_port}"
        app.config["APP_BASE_URL"] = origin
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()

        enrolled = fixture._signed_in_client("Admin")
        setup = enrolled.get("/auth/admin-2fa/setup")
        token = re.search(rb'name="csrf_token" value="([^"]+)"', setup.data).group(1).decode()
        with app.app_context():
            admin = fixture.db.session.execute(fixture.db.select(User).where(
                User.username == "Admin")).scalar_one()
            admin_id = admin.id
            record = fixture.db.session.get(AdminMFA, admin_id)
            otp = current_totp(decrypt_secret(record.encrypted_secret), int(time.time()) // 30)
        enabled = enrolled.post("/auth/admin-2fa/setup", data={"csrf_token": token, "code": otp})
        assert enabled.status_code == 200 and b'class="codes"' in enabled.data

        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            try:
                context = browser.new_context(viewport={"width": 390, "height": 850})
                context.route("**/*", lambda route: route.continue_()
                              if route.request.url.startswith(origin + "/") else route.abort())
                page = context.new_page()
                cdp = context.new_cdp_session(page)
                cdp.send("WebAuthn.enable")
                cdp.send("WebAuthn.addVirtualAuthenticator", {"options": {
                    "protocol": "ctap2", "transport": "internal",
                    "hasResidentKey": True, "hasUserVerification": True,
                    "isUserVerified": True, "automaticPresenceSimulation": True
                }})
                cookie_name = app.config["SESSION_COOKIE_NAME"]

                def load_session(client):
                    context.clear_cookies()
                    cookie = client.get_cookie(cookie_name)
                    assert cookie is not None
                    context.add_cookies([{"name": cookie_name, "value": cookie.value,
                                          "url": origin, "httpOnly": True, "sameSite": "Lax"}])

                load_session(enrolled)
                page.goto(origin + "/auth/admin-passkeys/")
                assert page.evaluate("window.isSecureContext")
                assert page.locator("#passkey-controls").count() == 1
                assert page.evaluate("document.documentElement.scrollWidth <= innerWidth + 2")
                with page.expect_response(lambda response:
                        response.url.endswith("/register/finish"), timeout=20000) as registration:
                    page.locator('button[data-hint=""]').click()
                assert registration.value.status == 200, registration.value.status
                page.wait_for_selector("button[data-revoke]", timeout=20000)
                with app.app_context():
                    assert fixture.db.session.execute(fixture.db.select(AdminPasskey).where(
                        AdminPasskey.user_id == admin_id)).scalar_one().rp_id == "localhost"
                print("PASS: Chromium registered a user-verified resident passkey")

                locked = fixture._signed_in_client("Admin")
                load_session(locked)
                page.goto(origin + "/admin/dashboard")
                page.wait_for_url("**/auth/admin-2fa/verify")
                assert page.get_by_role("button", name="Verificar con mi teléfono").is_visible()
                with page.expect_response(lambda response:
                        response.url.endswith("/authenticate/finish"), timeout=20000) as authentication:
                    page.locator('button[data-hint=""]').click()
                assert authentication.value.status == 200, authentication.value.status
                page.wait_for_url("**/admin/dashboard", timeout=20000)
                assert page.locator("main").count() == 1
                print("PASS: Chromium signed in using a passkey, without a typed MFA code")
                context.close()
            finally:
                browser.close()
    finally:
        if server:
            server.shutdown()
            if worker:
                worker.join(timeout=5)
            server.server_close()
        UniTrackTests.tearDownClass()
        UniTrackTests.doClassCleanups()


if __name__ == "__main__":
    main()
