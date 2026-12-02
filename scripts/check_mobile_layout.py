"""Offline, rendered-layout regression; never connects to production.

Run after installing Playwright in the development/CI environment:
    python -m playwright install chromium
    python scripts/check_mobile_layout.py
"""
from pathlib import Path
import sys
from datetime import timedelta
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
sys.path[:0] = [str(ROOT), str(ROOT / "tests")]

from playwright.sync_api import sync_playwright
from test_unitrack import UniTrackTests


def inspect_page(browser, client, path, width, role):
    context = browser.new_context(viewport={"width": width, "height": 850},
                                  device_scale_factor=1, is_mobile=width < 600,
                                  has_touch=width < 600)
    try:
        def local_only(route):
            request = route.request
            url = urlsplit(request.url)
            if url.netloc != "unitrack-layout.test" or request.method != "GET":
                route.abort()
                return
            result = client.get(url.path + ("?" + url.query if url.query else ""))
            headers = {k: v for k, v in result.headers.items()
                       if k.lower() not in {"set-cookie", "content-length", "content-encoding",
                                            "transfer-encoding"}}
            route.fulfill(status=result.status_code, headers=headers, body=result.get_data())

        context.route("**/*", local_only)
        page = context.new_page()
        response = page.goto("http://unitrack-layout.test" + path, wait_until="load")
        assert response and response.status == 200, (role, path, response.status if response else None)
        assert urlsplit(page.url).path == path, (role, path, "unexpected redirect")
        result = page.evaluate("""({mobile, role}) => {
          const errors = [];
          const view = document.documentElement.clientWidth;
          if (document.documentElement.scrollWidth > view + 2) errors.push("document overflow");
          const main = document.querySelector("main");
          if (!main) errors.push("missing main");
          const rect = e => e.getBoundingClientRect();
          if (main) {
            const r = rect(main);
            if (r.left < -2 || r.right > view + 2) errors.push("main outside viewport");
            if (mobile && r.width < view * .85) errors.push("main squeezed");
          }
          const side = document.querySelector(".layout > .sidebar");
          if (side && main) {
            const r = rect(side), m = rect(main);
            if (mobile && (r.width < view * .95 || m.top < r.bottom - 2))
              errors.push("sidebar did not stack above main");
            if (!mobile && m.left < r.right - 2) errors.push("desktop sidebar overlap");
          }
          for (const node of document.querySelectorAll(
            ".hero-panel,.hero-content,.hero-actions,.stats-grid,.details-card,.details-grid," +
            ".visitor-dashboard,.visitor-dashboard .panel,.visitor-nav,.wrap,.pass," +
            ".visitor-access-summary,.access-events-card,.access-events-table-wrap,.operator-qr-card"
          )) {
            const r = rect(node);
            if (!r.width || !r.height) continue;
            if (r.left < -2 || r.right > view + 2) errors.push(node.className + " outside viewport");
            if (!node.classList.contains("access-events-table-wrap") &&
                node.scrollWidth > node.clientWidth + 2)
              errors.push(node.className + " clipped content");
          }
          if (role === "mfa") {
            for (const node of document.querySelectorAll(".mfa-layout,.security-intro,.card,.brand,.codes")) {
              const r = rect(node);
              if (r.left < -2 || r.right > view + 2 || node.scrollWidth > node.clientWidth + 2)
                errors.push(node.className + " outside viewport or clipped");
            }
            const card = document.querySelector(".card");
            const logo = document.querySelector(".brand img");
            if (!card || !logo || !logo.complete || !logo.naturalWidth)
              errors.push("missing branded MFA card or logo");
            if (!main || !getComputedStyle(main).backgroundImage.includes("upbc-campus-enhanced.jpg"))
              errors.push("missing campus background");
            for (const node of document.querySelectorAll(".card button,.card input:not([type=hidden])"))
              if (rect(node).height < 44) errors.push("MFA tap target too small");
          }
          if (mobile && role === "teacher" && document.querySelector(".hero-panel")) {
            const hero = document.querySelector(".hero-panel");
            if (getComputedStyle(hero).flexDirection !== "column")
              errors.push("teacher hero did not stack");
            for (const el of document.querySelectorAll(".hero-actions a")) {
              if (rect(el).height < 44) errors.push("teacher tap target too small");
            }
          }
          return {view, errors};
        }""", {"mobile": width < 600, "role": role})
        assert result["view"] == width, (role, path, width, result)
        assert not result["errors"], (role, path, width, result["errors"])
        print(f"PASS {role:7} {width:4}px {path}", flush=True)
    finally:
        context.close()


def main():
    from app.models.user_model import User
    from app.services.visitor_access_service import issue_visitor_pass
    from app.utils.local_time import campus_now
    from werkzeug.security import generate_password_hash

    UniTrackTests.setUpClass()
    try:
        fixture = UniTrackTests()
        # Reuse the integration fixture's guarded temporary SQLite database.
        with fixture.app.app_context():
            visitor = User(username="LayoutVisitor", email="layoutvisitor@example.test",
                           first_name="Synthetic Visitor", last_name="Long Name",
                           phone="0000000000", language="es", role="visitante",
                           is_active_user=True,
                           password_hash=generate_password_hash("TestingPassword123!"))
            fixture.db.session.add(visitor)
            fixture.db.session.commit()
            admin = fixture.db.session.execute(fixture.db.select(User).where(
                User.username == "Admin")).scalar_one()
            now = campus_now()
            item = issue_visitor_pass(admin, visitor.full_name(), "Synthetic layout test",
                (now - timedelta(minutes=5)).isoformat(),
                (now + timedelta(hours=1)).isoformat(), linked_user=visitor)
            pass_path = f"/credentials/visitor-pass/{item.id}"

        cases = [
            ("student", "StudentA", ["/student/dashboard", "/student/access-control"]),
            ("teacher", "TeacherA", ["/professor/dashboard", "/professor/access-control",
                                    "/professor/configuration"]),
            ("worker", "StaffA", ["/personal/dashboard", "/personal/access-control",
                                   "/personal/configuration"]),
            ("admin", "Admin", ["/admin/dashboard", "/admin/access-control"]),
            ("visitor", "LayoutVisitor", ["/credentials/visitor", pass_path]),
        ]
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch()
            try:
                for role, username, paths in cases:
                    client = fixture._signed_in_client(username)
                    for width in (320, 360, 390, 430, 1280):
                        for path in paths:
                            inspect_page(browser, client, path, width, role)
                # Exercise the real enrollment and verification pages on isolated accounts.
                import re
                import time
                from app.models.admin_mfa_model import AdminMFA
                from app.services.admin_mfa_service import decrypt_secret, current_totp

                enrollment = fixture._signed_in_client("Admin")
                setup_path = "/auth/admin-2fa/setup"
                verify_path = "/auth/admin-2fa/verify"
                for width in (320, 360, 390, 430, 1280):
                    inspect_page(browser, enrollment, setup_path, width, "mfa")
                setup = enrollment.get(setup_path)
                token = re.search(rb'name="csrf_token" value="([^"]+)"', setup.data).group(1).decode()
                with fixture.app.app_context():
                    admin = fixture.db.session.execute(fixture.db.select(User).where(
                        User.username == "Admin")).scalar_one()
                    record = fixture.db.session.get(AdminMFA, admin.id)
                    otp = current_totp(decrypt_secret(record.encrypted_secret), int(time.time()) // 30)
                enabled = enrollment.post(setup_path, data={"csrf_token": token, "code": otp})
                assert enabled.status_code == 200 and b'class="codes"' in enabled.data
                challenge = fixture._signed_in_client("Admin")
                for width in (320, 360, 390, 430, 1280):
                    inspect_page(browser, challenge, verify_path, width, "mfa")
            finally:
                browser.close()
    finally:
        UniTrackTests.tearDownClass()
        UniTrackTests.doClassCleanups()


if __name__ == "__main__":
    main()
