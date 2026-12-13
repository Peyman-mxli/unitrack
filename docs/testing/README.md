# UniTrack — Automated testing and debugging guide

[Project README](../../README.md) | [Investigation journal](../bug-investigation/README.md) | [Lesson 24](../masterclass/24-automated-testing-debugging.md) | [Actual test results](2026-11-29-windows-verification.md)

## Draft administrator passkey pilot

[Passkey implementation and rollout gates](ADMIN-PASSKEYS.md). This is a feature-branch proposal, not a deployed release. Existing verified results below are unchanged.

## Current verification checkpoint — December 2, 2026

[PR #20](https://github.com/Peyman-mxli/unitrack/pull/20) merged at [e4c4806](https://github.com/Peyman-mxli/unitrack/commit/e4c4806b8115f906b43ec1462f705d6b12cffb35). All four CI jobs passed: Linux/Windows tests and both security audit jobs. Linux logs record 165 tests in 54.454 s and 70 Chromium page/viewport checks (60 existing plus ten MFA checks). [Test run](https://github.com/Peyman-mxli/unitrack/actions/runs/46794978313) | [Security audit](https://github.com/Peyman-mxli/unitrack/actions/runs/46794978392). Render deployment dep-dc8hmrvlot8c73aquhq0 became Live at 2026-12-03 07:34:55 UTC. Local and hosted verification-page screenshots show the campus photo, UPBC mark, burgundy header, purple action and responsive card. This confirms presentation, not fresh physical-device MFA acceptance or anonymous access rejection.

[Administrator MFA branding and pending security acceptance](ADMIN-MFA-BRANDING.md). The earlier PR #19 figures below are historical.

See [online architecture and release history](../deployment/ONLINE-ARCHITECTURE.md), [PostgreSQL migration](POSTGRESQL-COMPATIBILITY.md), [production email](PRODUCTION-EMAIL-DELIVERY.md), [QR refresh](QR-FORM-RESUBMISSION.md), [duplicate shortcuts](DUPLICATE-ACCESS-SHORTCUTS.md), [mobile layout](MOBILE-ROLE-LAYOUT.md) and [HTTP status codes](../masterclass/HTTP-STATUS-CODES.md). PR #19 passed 165 integration tests and 60 Chromium layout checks at five viewport widths; [CI run](https://github.com/Peyman-mxli/unitrack/actions/runs/46707392981). The older counts below are historical. Local admin login on managed PostgreSQL and HTTPS HEAD 200 were confirmed; a private admin-photo request returned 200 in supabase-read mode. Do not run destructive tests against shared production data.

## Purpose

I use Python's unittest framework and Flask's test client to verify UniTrack without using real university accounts or credentials. The suite at [tests/test_unitrack.py](../../tests/test_unitrack.py) contains 84 integration tests at the verified revision. Test setup creates a temporary SQLite database and synthetic accounts. It also exercises temporary backups and writes synthetic photo files to the project upload directories. Do not run it against a live production deployment or publish sensitive configuration. Use a local development clone and installed dependencies.

## Step 1 — Prepare PowerShell

```powershell
cd C:\unitrack-new
git status
git pull --ff-only origin main
.\.venv\Scripts\python.exe --version
.\.venv\Scripts\python.exe -m pip check
```

Only pull if local changes are protected and no untracked conflicts exist. The recorded environment uses Python 3.11 on Windows. Using the virtual environment executable directly avoids needing to change PowerShell execution policy.

## Step 2 — Run a single regression

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -p "test_unitrack.py" -k test_visitor_photo_upload_private_credential_and_existing_pass_update -v
```

Parameter meanings:

| Parameter | Function |
|---|---|
| -m unittest | Execute Python's test runner |
| discover | Discover tests automatically |
| -s tests | Start in the tests directory |
| -p "test_unitrack.py" | Restrict discovery to this filename |
| -k name | Select tests whose names match the supplied filter |
| -v | Show each test name and outcome |

Expected result: Ran 1 test, OK. Before the fix this test failed because a photograph response remained open when Windows tried to remove the replaced file.

## Step 3 — Run the whole suite

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

Remove -k to run every discovered test. The Flask server is not needed for test-client integration tests. To save a private local log:

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -v 2>&1 | Tee-Object -FilePath "$env:TEMP\unitrack-test-results.txt"
$LASTEXITCODE
```

Exit code 0 means the runner succeeded. Review warnings even when all tests pass. Redact usernames, absolute private paths, secrets, credentials and sensitive data before publishing.

## Step 4 — Live homepage checks

In the first terminal, start the development server:

```powershell
.\.venv\Scripts\python.exe run.py
```

In a second terminal:

```powershell
cd C:\unitrack-new
.\.venv\Scripts\python.exe scripts/check_homepage_assets.py
```

Expected HTTP 200 and correct signatures for the JPEG background and PNG favicon. These are live HTTP smoke tests; they are separate from unittest discovery. Open http://127.0.0.1:5000 and use Ctrl+F5 to verify the browser presentation.

## Step 5 — Understand the actual code

The following excerpts are taken from the verified source revision, not hypothetical examples. They belong inside UniTrackTests and use its existing fixtures.

### Visitor photo regression (UT-002)

```python
    def test_visitor_photo_upload_private_credential_and_existing_pass_update(self):
        """Visitor portrait appears on pass and list; only authorized users may view it."""
        from io import BytesIO
        from pathlib import Path
        from PIL import Image
        from app.models.visitor_access_model import VisitorPass, VisitorPassPhoto
        from app.services.profile_photo_service import delete_profile_photo

        def portrait(color):
            output = BytesIO()
            Image.new("RGB", (140, 160), color).save(output, format="PNG")
            output.seek(0)
            return output

        admin = self._signed_in_client("Admin")
        form_page = admin.get("/credentials/manage")
        self.assertEqual(form_page.status_code, 200)
        self.assertIn(b'name="visitor_photo"', form_page.data)
        token = re.search(rb'name="csrf_token" value="([^"]+)"', form_page.data).group(1).decode()

        created = admin.post("/credentials/visitors/create", data={
            "csrf_token": token, "full_name": "Visitor Portrait PF",
            "purpose": "Verify a visitor portrait", "duration": "10m",
            "visitor_photo": (portrait("green"), "visitor.png"),
        }, content_type="multipart/form-data")
        self.assertEqual(created.status_code, 302)
        self.assertIn("/credentials/visitor-pass/", created.headers["Location"])
        pass_id = int(created.headers["Location"].rstrip("/").split("/")[-1])

        with self.app.app_context():
            item = self.db.session.get(VisitorPass, pass_id)
            photo = self.db.session.get(VisitorPassPhoto, pass_id)
            self.assertIsNotNone(item)
            self.assertIsNotNone(photo)
            self.assertTrue(photo.photo_path.startswith("private_uploads/profile_photos/visitor_"))
            first_path = photo.photo_path
            self.assertTrue((Path(self.app.root_path).parent / first_path).is_file())

        pass_page = admin.get(f"/credentials/visitor-pass/{pass_id}")
        self.assertEqual(pass_page.status_code, 200)
        self.assertIn(f"/credentials/visitor-photo/{pass_id}".encode(), pass_page.data)
        self.assertIn(b"Visitor Portrait PF", pass_page.data)

        list_page = admin.get("/credentials/manage")
        self.assertIn(f"/credentials/visitor-photo/{pass_id}".encode(), list_page.data)
        self.assertIn(f"/credentials/visitor-qr/{pass_id}".encode(), list_page.data)

        with admin.get(f"/credentials/visitor-photo/{pass_id}") as image_response:
            self.assertEqual(image_response.status_code, 200)
            self.assertEqual(image_response.mimetype, "image/jpeg")
            self.assertIn("no-store", image_response.headers.get("Cache-Control", ""))
            self.assertTrue(image_response.data.startswith(b"\xff\xd8"))
        with admin.get(f"/credentials/visitor-qr/{pass_id}") as qr_response:
            self.assertEqual(qr_response.status_code, 200)
            self.assertEqual(qr_response.mimetype, "image/png")
            self.assertTrue(qr_response.data.startswith(b"\x89PNG"))

        non_admin = self._signed_in_client("StudentA")
        self.assertEqual(non_admin.get(f"/credentials/visitor-photo/{pass_id}").status_code, 403)
        self.assertEqual(non_admin.get(f"/credentials/visitor-qr/{pass_id}").status_code, 403)
        self.assertEqual(non_admin.get(f"/credentials/visitor-pass/{pass_id}").status_code, 403)
        self.assertEqual(non_admin.post(f"/credentials/visitors/{pass_id}/photo", data={
            "visitor_photo": (portrait("red"), "bad.png")
        }, content_type="multipart/form-data").status_code, 400)

        updated = admin.post(f"/credentials/visitors/{pass_id}/photo", data={
            "csrf_token": token,
            "visitor_photo": (portrait("blue"), "new-photo.png"),
        }, content_type="multipart/form-data")
        self.assertEqual(updated.status_code, 302)
        self.assertIn("#issued-passes", updated.headers["Location"])
        with self.app.app_context():
            second_path = self.db.session.get(VisitorPassPhoto, pass_id).photo_path
            self.assertNotEqual(first_path, second_path)
            self.assertFalse((Path(self.app.root_path).parent / first_path).exists())
            self.assertTrue((Path(self.app.root_path).parent / second_path).is_file())

        # Reject fake image uploads without replacing a good stored photo.
        rejected = admin.post(f"/credentials/visitors/{pass_id}/photo", data={
            "csrf_token": token,
            "visitor_photo": (BytesIO(b"Not an image"), "fake.jpg"),
        }, content_type="multipart/form-data")
        self.assertEqual(rejected.status_code, 302)
        with self.app.app_context():
            self.assertEqual(self.db.session.get(VisitorPassPhoto, pass_id).photo_path, second_path)
            # Cleanup this test-only image (the test DB itself is isolated).
            delete_profile_photo(second_path)
            self.assertFalse((Path(self.app.root_path).parent / second_path).exists())
```

The context manager closes the streamed response before replacing the old file. Reading .data alone is not sufficient to ensure that the underlying file handle closes. The old-path assertion, no-store header and unauthorized-access assertions remain in place.

### Campus image (UT-017) and favicon (UT-018)

```python
    def test_public_campus_background_image_is_served(self):
        """Verify the campus hero JPEG exists and is served as an actual image."""
        client = self.app.test_client()
        with client.get("/static/img/upbc-campus-enhanced.jpg") as response:
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.mimetype, "image/jpeg")
            self.assertTrue(response.get_data().startswith(bytes.fromhex("ffd8ff")))

    def test_public_favicon_and_logo_are_served(self):
        """Browser favicon and declared public logo must resolve to PNG data."""
        client = self.app.test_client()
        for path in ("/favicon.ico", "/static/img/unitrack_logo.png"):
            with client.get(path) as response:
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.mimetype, "image/png")
                self.assertTrue(response.get_data().startswith(bytes.fromhex("89504e470d0a1a0a")))
        for lang in ("es", "en"):
            with client.get("/?lang=" + lang) as response:
                self.assertEqual(response.status_code, 200)
                self.assertIn('rel="icon" type="image/png" href="/static/img/unitrack_logo.png"', response.get_data(as_text=True))
```

A filename in HTML alone does not prove that an image loads. The tests verify the response status, media type and leading binary signature. The favicon test also checks the bilingual HTML declaration.

## Step 6 — Interpret and record results

A passing regression shows a specific tested behavior works. It is not a guarantee that all security or production concurrency risks are eliminated. In CI, verify both platform jobs and security audit. Review the [recorded results](2026-11-29-windows-verification.md) for actual execution evidence.

## References

- [Python unittest](https://docs.python.org/3/library/unittest.html)
- [Flask testing documentation](https://flask.palletsprojects.com/en/stable/testing/)
- [GitHub Actions documentation](https://docs.github.com/en/actions)


## Immutable-role security lab

[UT-001 testing commands, real test code and 86-test results](2026-11-29-immutable-roles.md). The previous 84-test report is historical; PR CI passed.

## Cross-platform verification and integration — 29 November 2026

[Pull request #3](https://github.com/Peyman-mxli/unitrack/pull/3) passed all checks at revision `830a899`: [Linux](https://github.com/Peyman-mxli/unitrack/actions/runs/46263620897/job/141348573032) ran 86 tests in 16.821 s; [Windows updater](https://github.com/Peyman-mxli/unitrack/actions/runs/46263620897/job/141348573195) ran 86 tests in 50.496 s and two additional 84-test runs (48.117 s, 47.652 s), all OK. [Security audit](https://github.com/Peyman-mxli/unitrack/actions/runs/46263620940) succeeded. Merged into main at [028cc59](https://github.com/Peyman-mxli/unitrack/commit/028cc59e416aa07aec0a676aba854901c15a27dc). Local Windows previously passed 86/86 in 39.925 s. UT-001 is resolved under the approved application-level immutable-role policy. Direct database/bulk writes, reversible deactivation, distinct registration identifiers, temporary visitor-pass retirement and privileged provisioning remain limitations/follow-up concerns. Post-merge workflow results are not yet recorded.


## UT-004 — Atomic visitor approval, resolved and merged

At [55add52](https://github.com/Peyman-mxli/unitrack/commit/55add521330012c4669e480302ff343a74de5d75), visitor request review claims a pending request before pass issuance and commits pass, status and reviewer metadata together. The original regression failed in 2.238 s (one orphaned pass); all three corrected regressions passed in 2.422 s, and the full Windows suite passed 89/89 in 39.034 s. No database migration was required. I verified all PR checks at `2e0b5d8`: [Linux integration](https://github.com/Peyman-mxli/unitrack/actions/runs/46265104102/job/141353250039) 89/89 in 28.142 s; [Windows updater](https://github.com/Peyman-mxli/unitrack/actions/runs/46265104102/job/141353250193) 89/89 in 33.677 s and two pre-merge main synchronization/recovery runs (86/86 in 30.454 s and 29.714 s). The Windows PowerShell 5.1 updater, new-laptop synchronization and locked-folder recovery steps passed. [Security audit](https://github.com/Peyman-mxli/unitrack/actions/runs/46265104092) passed both dependency and committed database/secret-file checks. I merged [PR #4](https://github.com/Peyman-mxli/unitrack/pull/4) into main at [6e8b8e0](https://github.com/Peyman-mxli/unitrack/commit/6e8b8e07770c36780f3fcee12450c64e6def61b3). Post-merge CI is not yet verified; historical partial passes, concurrent deactivation and other database engines remain outside the verified scope. Historical partial passes and other database engines are not verified.

[Implementation, test code and results](2026-11-29-atomic-visitor-approval.md).


## UT-003 — Verified concurrency correction, resolved and merged

I reproduced duplicate open visits for permanent university credentials and visitor passes (both original tests failed in 2.653 s, with two HTTP 200 responses and two rows per credential instead of one). At [b5533c9](https://github.com/Peyman-mxli/unitrack/commit/b5533c9f20fba61c786f8ae16f29856cee67d2bc), I serialized scan state transitions using transaction-scoped writes on the member/pass row, refreshed visit state, made checkout conditional on an open record, and preserved the two-second duplicate window using the request arrival timestamp. Corrected local Windows regressions passed 4/4 in 14.904 s; the full isolated SQLite integration suite passed 93/93 in 52.582 s at `af0cd8b` (documentation-only changes after the fix). I verified all PR checks at `a404cbb`: [Linux integration](https://github.com/Peyman-mxli/unitrack/actions/runs/46271118343/job/141372023027) 93/93 in 38.746 s; [Windows updater](https://github.com/Peyman-mxli/unitrack/actions/runs/46271118343/job/141372023148) 93/93 in 56.249 s, plus two pre-merge main synchronization/recovery runs (89/89 in 42.508 s and 42.326 s). The PowerShell 5.1 updater, new-laptop synchronization and locked-folder recovery passed. [Security audit](https://github.com/Peyman-mxli/unitrack/actions/runs/46271118425) passed both dependency and committed database/secret-file checks; pip-audit reported no known vulnerabilities. I merged [PR #5](https://github.com/Peyman-mxli/unitrack/pull/5) into main at [52903aa](https://github.com/Peyman-mxli/unitrack/commit/52903aa4d6a214a434debc6fcfccd6da779a1ded). Post-merge CI is not yet verified. No schema migration or historical record cleanup was performed. Database-level uniqueness, legacy credential concurrency, other database engines and races with credential replacement/revocation/deactivation remain unverified.

[Actual implementation, test source and results](2026-11-29-concurrent-access-scans.md).


## UT-005 — Verified authentication concurrency correction, resolved and merged

I reproduced four authentication concurrency defects: conflicting initial security-state creation, lost failed-login increments, duplicate lock notification calls, and an IP limiter race admitting a request beyond its configured capacity. The account correction is [bbd1916](https://github.com/Peyman-mxli/unitrack/commit/bbd191613e24e3e79b42874c4a1b3f2c8baebb7b); the rate limiter correction is [1b06db8](https://github.com/Peyman-mxli/unitrack/commit/1b06db8eb1a813f8e4e57127f067ba9e9e914f8f). I serialize per-account state updates and one-use unlocks, revalidate successful password checks before clearing counters, and reserve rate-limited requests transactionally before processing them. Existing thresholds, windows and CSRF ordering remain unchanged. Actual Windows SQLite results: original account tests 2 failures and 1 error in 3.108 s; corrected account tests 6/6 in 6.777 s; intermediate full suite 99/99 in 57.152 s; original IP test 1 failure in 2.322 s; combined targeted tests 9/9 in 10.158 s; combined full suite 102/102 in 59.634 s. I verified PR CI at `1893b7d`: [Linux integration](https://github.com/Peyman-mxli/unitrack/actions/runs/46276612506/job/141389174674) 102/102 in 37.247 s; [Windows updater](https://github.com/Peyman-mxli/unitrack/actions/runs/46276612506/job/141389175009) 102/102 in 69.226 s plus two pre-merge main synchronization/recovery runs (93/93 in 61.317 s and 56.993 s). PowerShell 5.1 updater, new-laptop synchronization and locked-folder recovery passed. [Security audit](https://github.com/Peyman-mxli/unitrack/actions/runs/46276612487) passed dependency and committed database/secret-file checks; pip-audit reported no known vulnerabilities. I merged [PR #6](https://github.com/Peyman-mxli/unitrack/pull/6) into main at [75529ca](https://github.com/Peyman-mxli/unitrack/commit/75529cae4c411818aabc4e4819330b8be524b5a5). Post-merge CI has not yet been verified. No schema migration is required. PostgreSQL locking and isolation behavior, production contention, and real SMTP delivery remain unverified.

[Implementation, regression test source and actual results](2026-11-29-authentication-concurrency.md).


## UT-006 — Full local deployment security verification

I reproduced four hosted/production startup-policy failures (4 failures in 2.166 s at [c5d9cd6](https://github.com/Peyman-mxli/unitrack/commit/c5d9cd6f2cb600a6bcc0107bc5e8ec5fd8b4679d)): missing and short hosted secrets were accepted, and simulated hosted and production configurations allowed administrator MFA to be disabled. In [cb02bc7](https://github.com/Peyman-mxli/unitrack/commit/cb02bc76745a3f9c66b59e332ff3873d3adec9a6), I enforced an explicit persistent secret (32-character minimum excluding surrounding whitespace for validation), mandatory administrator MFA, secure HttpOnly SameSite=Lax session and remember cookies, operator-only scanning, and disabled local self-scanning and debug in hosted/production modes. I retained the exact existing configured key and local private key fallback. Actual Windows results: eight targeted regressions passed in 3.611 s; full integration suite passed 110/110 in 63.588 s. Synthetic key continuity across application instances was tested. No migration or key rotation is included. PR CI and private deployment readiness remain pending. Actual Render settings, live credential continuity and operational recovery are unverified.

[Implementation, regression tests and actual results](2026-11-30-hosted-secret-mfa.md).
