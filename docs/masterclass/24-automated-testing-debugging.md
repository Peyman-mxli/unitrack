# Lesson 24 — Automated testing, debugging and acceptance

[Course index](README.md) | [Source file](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/tests/test_unitrack.py)

## Learning objectives
Understand the technology, trace its implementation and security implications, and practice safely.

Software quality requires both verification (is the software built correctly?) and validation (does it meet user needs?). tests/test_unitrack.py contains automated integration tests using isolated application/database state. The academic report dated 21 November 2026 documents 82 passing automated integration tests, not a fresh execution by this guide.

### Acceptance matrix
PF-01 homepage; PF-02 dashboard; PF-03 QR exit; PF-04 history counts; PF-05 credential export (extra page defect); PF-06 replacement review; PF-07 old QR rejected; PF-08 visitor pass and unified history: favorable manual evidence with stated limits.
PF-09 expiration; PF-10 manual code; PF-11 notices; PF-12 support; PF-13 roles; PF-14 persistence (partial); PF-15 rapid duplicate; PF-16 invalid registration code; PF-17 code reuse; PF-18 password minimum; PF-19 password reuse; PF-20 lockout; PF-21 MFA; PF-22 camera scanning: not closed manually. PF-23 visitor photo/preview: automated pass, local visual acceptance pending.

### Debugging method
Reproduce using test data, record expected/actual results, identify route, service and model, inspect logs and relevant database rows, change the smallest relevant component, rerun regression tests, then capture redacted evidence. Never claim a pass based only on code existence. The visitor history bug was a concrete omitted-table defect; printing produced two pages rather than one.

### Practice
From the activated virtual environment run python -m unittest discover -s tests -v. Read the CI workflow to confirm its exact command. Add a local regression test for a valid and invalid path, and verify the negative path causes no unwanted write. Record evidence without secrets.

### Check your understanding
Q: Does 82 passing tests mean no defects? A: No.
Q: Why use isolated databases? A: Repeatability and safety.
Q: What remains pending for PF-14? A: Direct database integrity reconciliation.

## Actual source excerpt
From `tests/test_unitrack.py`, lines 9–33 at the reviewed revision. Excerpt may require surrounding code.

```python
class UniTrackTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.folder = tempfile.TemporaryDirectory(prefix="unitrack-tests-")
        os.environ["DATABASE_URL"] = "sqlite:///" + os.path.join(cls.folder.name, "test.db").replace("\\", "/")
        os.environ["FLASK_DEBUG"] = "False"
        os.environ.pop("UNITRACK_INITIAL_ADMIN_PASSWORD", None)
        from app import create_app
        from app.database import db
        from app.models.user_model import User
        from app.models.academic_models import (
            UniversityClass, ClassEnrollment, ClassMeeting, ClassAttendance
        )
        from werkzeug.security import generate_password_hash
        cls.app = create_app()
        cls.app.config["TESTING"] = True
        cls.db = db
        with cls.app.app_context():
            for username, role in [("Admin", "administrativo"), ("StudentA", "estudiante"),
                                   ("TeacherA", "docente"), ("StaffA", "personal")]:
                db.session.add(User(
                    username=username, email=username.lower() + "@example.test",
                    first_name=username, last_name="Test", phone="0000000000",
                    role=role, language="es",
                    password_hash=generate_password_hash("TestingPassword123!"),
```

## Further study
- [Flask documentation](https://flask.palletsprojects.com/)
- [OWASP Cheat Sheet Series](https://cheatsheetseries.owasp.org/)
- [GitHub Actions documentation](https://docs.github.com/en/actions)

[Return to course index](README.md)

## Verified hands-on lab — 29 November 2026

Continue with the [automated testing guide and real source code](../testing/README.md) and [actual 84-test results](../testing/2026-11-29-windows-verification.md). The earlier 82-test report is historical; the then-verified suite contained 84 tests.


## Latest local verification — 29 November 2026

The immutable-role branch passes 86 tests locally (39.925 s). [New regression tests and results](../testing/2026-11-29-immutable-roles.md). PR CI passed; merged. The 84-test result above is the prior baseline.

## Cross-platform verification and integration — 29 November 2026

[Pull request #3](https://github.com/Peyman-mxli/unitrack/pull/3) passed all checks at revision `830a899`: [Linux](https://github.com/Peyman-mxli/unitrack/actions/runs/46263620897/job/141348573032) ran 86 tests in 16.821 s; [Windows updater](https://github.com/Peyman-mxli/unitrack/actions/runs/46263620897/job/141348573195) ran 86 tests in 50.496 s and two additional 84-test runs (48.117 s, 47.652 s), all OK. [Security audit](https://github.com/Peyman-mxli/unitrack/actions/runs/46263620940) succeeded. Merged into main at [028cc59](https://github.com/Peyman-mxli/unitrack/commit/028cc59e416aa07aec0a676aba854901c15a27dc). Local Windows previously passed 86/86 in 39.925 s. UT-001 is resolved under the approved application-level immutable-role policy. Direct database/bulk writes, reversible deactivation, distinct registration identifiers, temporary visitor-pass retirement and privileged provisioning remain limitations/follow-up concerns. Post-merge workflow results are not yet recorded.


## UT-004 — Atomic visitor approval, resolved and merged

At [55add52](https://github.com/Peyman-mxli/unitrack/commit/55add521330012c4669e480302ff343a74de5d75), visitor request review claims a pending request before pass issuance and commits pass, status and reviewer metadata together. The original regression failed in 2.238 s (one orphaned pass); all three corrected regressions passed in 2.422 s, and the full Windows suite passed 89/89 in 39.034 s. No database migration was required. I verified all PR checks at `2e0b5d8`: [Linux integration](https://github.com/Peyman-mxli/unitrack/actions/runs/46265104102/job/141353250039) 89/89 in 28.142 s; [Windows updater](https://github.com/Peyman-mxli/unitrack/actions/runs/46265104102/job/141353250193) 89/89 in 33.677 s and two pre-merge main synchronization/recovery runs (86/86 in 30.454 s and 29.714 s). The Windows PowerShell 5.1 updater, new-laptop synchronization and locked-folder recovery steps passed. [Security audit](https://github.com/Peyman-mxli/unitrack/actions/runs/46265104092) passed both dependency and committed database/secret-file checks. I merged [PR #4](https://github.com/Peyman-mxli/unitrack/pull/4) into main at [6e8b8e0](https://github.com/Peyman-mxli/unitrack/commit/6e8b8e07770c36780f3fcee12450c64e6def61b3). Post-merge CI is not yet verified; historical partial passes, concurrent deactivation and other database engines remain outside the verified scope. Historical partial passes and other database engines are not verified.

[Implementation, test code and results](../testing/2026-11-29-atomic-visitor-approval.md).


## UT-003 — Verified concurrency correction, resolved and merged

I reproduced duplicate open visits for permanent university credentials and visitor passes (both original tests failed in 2.653 s, with two HTTP 200 responses and two rows per credential instead of one). At [b5533c9](https://github.com/Peyman-mxli/unitrack/commit/b5533c9f20fba61c786f8ae16f29856cee67d2bc), I serialized scan state transitions using transaction-scoped writes on the member/pass row, refreshed visit state, made checkout conditional on an open record, and preserved the two-second duplicate window using the request arrival timestamp. Corrected local Windows regressions passed 4/4 in 14.904 s; the full isolated SQLite integration suite passed 93/93 in 52.582 s at `af0cd8b` (documentation-only changes after the fix). I verified all PR checks at `a404cbb`: [Linux integration](https://github.com/Peyman-mxli/unitrack/actions/runs/46271118343/job/141372023027) 93/93 in 38.746 s; [Windows updater](https://github.com/Peyman-mxli/unitrack/actions/runs/46271118343/job/141372023148) 93/93 in 56.249 s, plus two pre-merge main synchronization/recovery runs (89/89 in 42.508 s and 42.326 s). The PowerShell 5.1 updater, new-laptop synchronization and locked-folder recovery passed. [Security audit](https://github.com/Peyman-mxli/unitrack/actions/runs/46271118425) passed both dependency and committed database/secret-file checks; pip-audit reported no known vulnerabilities. I merged [PR #5](https://github.com/Peyman-mxli/unitrack/pull/5) into main at [52903aa](https://github.com/Peyman-mxli/unitrack/commit/52903aa4d6a214a434debc6fcfccd6da779a1ded). Post-merge CI is not yet verified. No schema migration or historical record cleanup was performed. Database-level uniqueness, legacy credential concurrency, other database engines and races with credential replacement/revocation/deactivation remain unverified.

[Actual implementation, test source and results](../testing/2026-11-29-concurrent-access-scans.md).


## UT-005 — Verified authentication concurrency correction, resolved and merged

I reproduced four authentication concurrency defects: conflicting initial security-state creation, lost failed-login increments, duplicate lock notification calls, and an IP limiter race admitting a request beyond its configured capacity. The account correction is [bbd1916](https://github.com/Peyman-mxli/unitrack/commit/bbd191613e24e3e79b42874c4a1b3f2c8baebb7b); the rate limiter correction is [1b06db8](https://github.com/Peyman-mxli/unitrack/commit/1b06db8eb1a813f8e4e57127f067ba9e9e914f8f). I serialize per-account state updates and one-use unlocks, revalidate successful password checks before clearing counters, and reserve rate-limited requests transactionally before processing them. Existing thresholds, windows and CSRF ordering remain unchanged. Actual Windows SQLite results: original account tests 2 failures and 1 error in 3.108 s; corrected account tests 6/6 in 6.777 s; intermediate full suite 99/99 in 57.152 s; original IP test 1 failure in 2.322 s; combined targeted tests 9/9 in 10.158 s; combined full suite 102/102 in 59.634 s. I verified PR CI at `1893b7d`: [Linux integration](https://github.com/Peyman-mxli/unitrack/actions/runs/46276612506/job/141389174674) 102/102 in 37.247 s; [Windows updater](https://github.com/Peyman-mxli/unitrack/actions/runs/46276612506/job/141389175009) 102/102 in 69.226 s plus two pre-merge main synchronization/recovery runs (93/93 in 61.317 s and 56.993 s). PowerShell 5.1 updater, new-laptop synchronization and locked-folder recovery passed. [Security audit](https://github.com/Peyman-mxli/unitrack/actions/runs/46276612487) passed dependency and committed database/secret-file checks; pip-audit reported no known vulnerabilities. I merged [PR #6](https://github.com/Peyman-mxli/unitrack/pull/6) into main at [75529ca](https://github.com/Peyman-mxli/unitrack/commit/75529cae4c411818aabc4e4819330b8be524b5a5). Post-merge CI has not yet been verified. No schema migration is required. PostgreSQL locking and isolation behavior, production contention, and real SMTP delivery remain unverified.

[Implementation, regression test source and actual results](../testing/2026-11-29-authentication-concurrency.md).


## UT-006 — Full local deployment security verification

I reproduced four hosted/production startup-policy failures (4 failures in 2.166 s at [c5d9cd6](https://github.com/Peyman-mxli/unitrack/commit/c5d9cd6f2cb600a6bcc0107bc5e8ec5fd8b4679d)): missing and short hosted secrets were accepted, and simulated hosted and production configurations allowed administrator MFA to be disabled. In [cb02bc7](https://github.com/Peyman-mxli/unitrack/commit/cb02bc76745a3f9c66b59e332ff3873d3adec9a6), I enforced an explicit persistent secret (32-character minimum excluding surrounding whitespace for validation), mandatory administrator MFA, secure HttpOnly SameSite=Lax session and remember cookies, operator-only scanning, and disabled local self-scanning and debug in hosted/production modes. I retained the exact existing configured key and local private key fallback. Actual Windows results: eight targeted regressions passed in 3.611 s; full integration suite passed 110/110 in 63.588 s. Synthetic key continuity across application instances was tested. No migration or key rotation is included. PR CI and private deployment readiness remain pending. Actual Render settings, live credential continuity and operational recovery are unverified.

[Implementation, regression tests and actual results](../testing/2026-11-30-hosted-secret-mfa.md).


## Latest verified release checkpoint

PR #20 passed all four CI jobs; the Linux integration suite ran 165 tests in 54.454 seconds and the Chromium suite passed 70 page/viewport checks including ten MFA setup/verification checks. [CI tests](https://github.com/Peyman-mxli/unitrack/actions/runs/46794978313), [security audit](https://github.com/Peyman-mxli/unitrack/actions/runs/46794978392), [MFA acceptance](../testing/ADMIN-MFA-BRANDING.md). These are release-specific results, not proof of every live security or physical-device requirement. The older results above remain historical.
