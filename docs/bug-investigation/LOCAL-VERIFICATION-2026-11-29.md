# Local verification and evidence log — 29 November 2026

[Investigation register](README.md)

## Observed startup checks (developer-supplied PowerShell output)

| Check | Result |
|---|---|
| Python virtual environment | Python 3.11.9 |
| SQLAlchemy import | 2.0.48 |
| pip check | No broken requirements found |
| Flask startup | Serving app on http://127.0.0.1:5000; debug off |

The first launch ended with KeyboardInterrupt during dependency loading. A subsequent launch succeeded, so I have not classified the interruption as a confirmed application bug. The development-server warning is expected for local use, not a production error. No database checks or browser acceptance tests have been completed yet. Local checkout revision has not yet been supplied.

## Latest remote CI inspected

For revision [17a4561](https://github.com/Peyman-mxli/unitrack/commit/17a456163c20f03ec296c8211ff89c1ed5842da4), the [Linux job](https://github.com/Peyman-mxli/unitrack/actions/runs/46248878876/job/141302257774) ran 82 tests successfully. The [Windows job](https://github.com/Peyman-mxli/unitrack/actions/runs/46248878876/job/141302258036) ran 82 tests with one failure (UT-002; WinError 32 during portrait deletion). The [security audit](https://github.com/Peyman-mxli/unitrack/actions/runs/46248878849) completed successfully. These remote CI results do not establish live local database integrity or full browser acceptance.

## Next local read-only verification

In a separate PowerShell terminal while Flask is running, check the checkout revision with git rev-parse --short HEAD and git status --short. The following script opens only the existing default SQLite file in read-only mode. If DATABASE_URL is set, stop and identify the configured database privately without revealing its value. It reports aggregate password formats, integrity and foreign-key violation count, never actual hashes, passwords or account identifiers.

```powershell
cd C:\unitrack-new
@'
import os, sqlite3
from pathlib import Path
if os.environ.get("DATABASE_URL"):
    raise SystemExit("Custom DATABASE_URL is set; default SQLite check skipped.")
p = Path("unitrack.db").resolve()
if not p.is_file():
    raise SystemExit("Existing unitrack.db not found; no database created.")
with sqlite3.connect(p.as_uri() + "?mode=ro", uri=True) as db:
    print("Integrity:", db.execute("PRAGMA integrity_check").fetchone()[0])
    print("Foreign-key violations:", sum(1 for _ in db.execute("PRAGMA foreign_key_check")))
    print("Account hash formats:")
    for row in db.execute("""SELECT CASE WHEN password_hash LIKE 'scrypt:%' THEN 'scrypt' WHEN password_hash LIKE 'pbkdf2:%' THEN 'pbkdf2' ELSE 'unknown/empty' END, COUNT(*) FROM users GROUP BY 1"""):
        print(row[0], row[1])
'@ | .\.venv\Scripts\python.exe -
```

A recognized prefix is only a format check; it does not prove every hash is cryptographically valid. A zero foreign-key violation count does not prove all business rules are enforced.

## Manual evidence to collect later

- UT-002: replacement portrait workflow using a synthetic visitor; redact QR and names. The CI log is already sufficient to establish the Windows failure.
- UT-001: synthetic member role change and credential outcome; mask all QR and backup codes.
- UT-007: synthetic member/visitor totals and overnight exit reconciliation.
- UT-011: print preview showing the page count, with QR and personal information obscured.
- UT-016: Remember me behavior in a disposable account; do not capture cookies or passwords.

Never upload real student/visitor photographs, private databases, live QR codes, tokens, passwords or secret keys. Local evidence will be recorded only when supplied and verified; do not mark tests passed in advance.

## Actual local database verification — completed

Developer-supplied PowerShell output (29 November 2026):

```text
DATABASE INTEGRITY:
ok

FOREIGN KEY VIOLATIONS:
0

PASSWORD HASH FORMATS:
scrypt 6
```

The existing default SQLite database passed the read-only integrity check, returned zero foreign-key violations and contained six account hashes matching the scrypt prefix. No unknown or empty formats were reported. This supports UT-012; it does not establish cryptographic validity of each individual hash or validate password reuse locally. The zero violation count is a snapshot, not proof that all deletion paths are safe (UT-014 remains open).

## Actual homepage verification — defects found

At 01:56:40 and 01:56:56 campus time, the homepage returned 200 while /static/img/upbc-campus-enhanced.jpg and /favicon.ico returned 404. UPBCmark.png and protrack-mx-brand.svg returned 200 or 304; 304 is normal caching. The landing page loads, but two resources fail. See [UT-017](UT-017-missing-campus-image.md) and [UT-018](UT-018-missing-favicon.md). Screenshot pending. The exact local Git revision has not yet been supplied.

## Before-fix visual evidence — 29 November 2026

I captured the public Spanish homepage in Chrome at http://127.0.0.1:5000. The hero shows the purple fallback gradient without the intended campus photograph; the browser tab displays a generic globe icon. These observations corroborate the previously recorded HTTP 404 responses. The page itself renders normally. A privacy-cropped screenshot was prepared for the repository; binary attachment upload is pending. Intended evidence path: `docs/bug-investigation/evidence/UT-017-UT-018-before-fix.png`. No fix or after-fix verification is claimed.

## After-fix local visual verification — 29 November 2026

I installed the approved JPEG in the local static image directory and refreshed the homepage. The supplied screenshot at 02:50 campus time shows the enhanced campus background behind the existing purple overlay, with the main text, navigation and role panel intact. Local visual acceptance is passed for the Spanish desktop homepage. The generic browser-tab icon remains a separate finding (UT-018). The GitHub tree still lacks the JPEG; publication of the asset, HTTP response regression testing, bilingual/mobile verification and final closure remain pending. No remote fix commit is claimed yet.

## Repository asset verified — 29 November 2026

The approved JPEG is now present in `app/static/img/upbc-campus-enhanced.jpg` on main, uploaded in [commit 456b9d8](https://github.com/Peyman-mxli/unitrack/commit/456b9d81d9d033798c50168cfe83e105e429ba0a). The Git tree reports 512,856 bytes and blob SHA `8dcc05abf868e1b55990397e53b155a1215ef6e7`; fetching the base64 representation confirms the JPEG signature. The desktop Spanish homepage already passed local visual acceptance. I added a regression test that requests the actual JPEG, checks its status, MIME type and signature, and closes the response. The new test has not yet been run; full closure awaits its CI result and optional bilingual/mobile visual checks. Screenshot binary uploads remain pending.

## Automated verification — 29 November 2026

The [Linux CI job](https://github.com/Peyman-mxli/unitrack/actions/runs/46254566719/job/141320150755) for commit `8cade658406cfab4878194b6f79bae5fa0b7f10e` explicitly passed `test_public_favicon_and_logo_are_served`; all 83 tests passed. The Windows job still fails on the unrelated existing photograph cleanup issue UT-002. Local browser verification of the updated favicon remains pending.

## Live Windows verification and cross-platform regression — 29 November 2026

After fast-forward synchronization to `688c9f3` with a clean working tree, I executed `scripts/check_homepage_assets.py` against the running local UniTrack instance. Both assets passed their HTTP 200, MIME-type and binary signature checks:

```text
/static/img/upbc-campus-enhanced.jpg: PASS (HTTP 200)
/favicon.ico: PASS (HTTP 200)
```

Both dedicated asset regression tests also passed in [Linux CI](https://github.com/Peyman-mxli/unitrack/actions/runs/46255151985/job/141321981200) and [Windows CI](https://github.com/Peyman-mxli/unitrack/actions/runs/46255151985/job/141321980941). Linux passed all 84 tests; Windows passed 83 of 84, with the pre-existing visitor-photo cleanup failure UT-002. The [security audit](https://github.com/Peyman-mxli/unitrack/actions/runs/46255152000) passed. The campus image is already visually verified; the final browser-tab screenshot for the favicon and repository screenshot uploads are still pending. These are verification results, not a claim that the entire application is defect-free.

## Final browser visual verification — 29 November 2026

I inspected the supplied Chrome screenshot at 03:22 local time. The tab displays a small white icon in place of the original generic globe, and the campus hero remains visible with its purple overlay. Together with the previously passed live HTTP checks and both platform-specific regression tests, this closes the missing-favicon defect. The icon is small and low-detail at tab scale; a larger or more legible design could be considered separately. The screenshot has been inspected but its binary has not been uploaded to the repository.

## Local reproduction and response-lifecycle correction — 29 November 2026

On local Windows Python 3.11, the isolated visitor-photo regression failed after 3.047 seconds. `delete_profile_photo` raised WinError 32, the old-photo absence assertion failed, and unittest reported `ResourceWarning: unclosed file <_io.BufferedReader ...>` for the same test-generated visitor portrait. Inspection shows the test retained the `send_file` response while requesting replacement. The account-photo regression also retained a file response. I changed the relevant test-client requests to context managers so responses close before replacement or cleanup, including the legacy portrait, public logo and visitor QR responses. I retained the old-photo deletion and authorization assertions and added assertions that test-only cleanup actually removes the stored portraits. No production route, deletion policy or authorization logic was changed. This addresses the identified test lifecycle defect; production concurrent reads and durable deferred cleanup remain unverified and should be evaluated separately if needed. Local rerun and cross-platform CI are pending.

## Verified resolution — 29 November 2026

I reran the previously failing visitor-photo test locally: before the correction it failed in 3.047 s with WinError 32 and an unclosed-file warning; after the correction it passed in 3.109 s. I then ran the full local Windows suite at `b4277e1`: all 84 tests passed in 38.353 s. GitHub Actions independently confirmed Linux 84/84 (23.286 s), a successful Windows updater job (84/84 in three reported runs: 49.822 s, 53.678 s and 47.426 s), and a successful security audit. [Fix commit](https://github.com/Peyman-mxli/unitrack/commit/b4277e1af1d2ea495574a0a6043dfb143b01ee80) · [Linux integration job](https://github.com/Peyman-mxli/unitrack/actions/runs/46257204231/job/141328435998) · [Windows updater job](https://github.com/Peyman-mxli/unitrack/actions/runs/46257204231/job/141328435688) · [Security audit](https://github.com/Peyman-mxli/unitrack/actions/runs/46257204269). Both homepage asset regressions also passed. The test-client response lifecycle correction resolves the demonstrated Windows CI defect; simultaneous production photo reads and durable cleanup after deletion failure are not validated by this result. Four unrelated static-file ResourceWarnings and email configuration/fallback log entries were observed in the local full run. See the [testing guide](../testing/README.md) and [test report](../testing/2026-11-29-windows-verification.md). The tests use isolated SQLite data; test-generated private image files can still be written under the project tree. No real photos or secrets are published.

## Verified local results — 29 November 2026

The immutable-role implementation [fd63fe3](https://github.com/Peyman-mxli/unitrack/commit/fd63fe3d1f414149fb16b0cd105f1f797cef9ca6) passed both targeted tests in 7.149 seconds and the full Windows suite (86/86 in 39.925 seconds). No failures or errors. Four static-file ResourceWarnings and SMTP configuration/fallback diagnostics remain. PR CI passed; merged into main. No sensitive values are published. See [actual tests and results](../testing/2026-11-29-immutable-roles.md).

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
