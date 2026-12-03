# UniTrack — Complete Engineering Reference

[Course index](README.md) | [Full source map](SOURCE-MAP.md) | [Project home](../../README.md)

## Current architecture (December 2, 2026)

[Online architecture and migration decisions](../deployment/ONLINE-ARCHITECTURE.md) supersedes earlier deployment assumptions. Production uses Render/Gunicorn, managed Supabase PostgreSQL with verified TLS, private Supabase Storage and Brevo HTTPS transactional mail. Flask-Login remains the authentication system. Historical code and test excerpts below retain their original dates.

PR #20 is now Live on Render (e4c4806), with branded administrator MFA verification confirmed locally and online. Linux CI recorded 165 integration tests and 70 Chromium checks. The challenge requires an authenticated administrator session; full MFA is required before protected pages. Clean-session live denial testing remains pending. [Current MFA acceptance](../testing/ADMIN-MFA-BRANDING.md).

## 1. Project purpose and scope

UniTrack is a full-stack academic web platform for digital university identity, preventive campus security and QR access control. It addresses delayed physical IDs, uncontrolled registration, incomplete access histories, visitor authorization and support communication. It was developed for Proyecto Integrador II at Universidad Politécnica de Baja California (UPBC) by Peyman Miyandashti and Luis Fernando Arellano Martínez. The academic report is dated December 2026, with evidence cutoff 21 November 2026. The project is not an official UPBC implementation and cannot detect weapons, guarantee physical identity, or operate gates by itself.

## 2. Technologies and dependencies

The reviewed requirements.txt declares:

| Technology | Version / role |
|---|---|
| Python | 3.11 (repository runtime documentation); backend language |
| Flask | 3.1.3; routes and server |
| Flask-Login | 0.6.3; authenticated session state |
| Flask-SQLAlchemy | 3.1.1; Flask ORM integration |
| SQLAlchemy | 2.0.48; models and transactions |
| Flask-Migrate | 4.1.0; migration tooling |
| SQLite | Local database file |
| PostgreSQL / psycopg2-binary | Managed Supabase production database; driver 2.9.10 |
| Jinja2 | 3.1.6; server-side HTML |
| HTML / CSS | Page structure and styling |
| JavaScript / jsQR | Browser behavior and QR decoding |
| Werkzeug | 3.1.9; hashing and web utilities |
| itsdangerous | 2.2.0; signed data |
| cryptography | 50.0.0; MFA secret encryption |
| qrcode | 8.2; QR rendering |
| Pillow | 13.0.0; photo processing |
| openpyxl | 3.1.5; spreadsheet dependency |
| Gunicorn | 23.0.0; production WSGI |
| tzdata | >=2025.1; timezone information |
| Git / GitHub / GitHub Actions | Version control, hosting and CI |

Other declared dependencies: blinker 1.9.0, click 8.3.1, colorama 0.4.6, et_xmlfile 2.0.0, greenlet 3.3.2, MarkupSafe 3.0.3 and typing_extensions 4.15.0. A declared dependency is not proof every feature is in active use.

## 3. Architecture

```mermaid
flowchart TD
    U[Users and authorized operators] --> B[Browser: HTML CSS JavaScript jsQR]
    B -->|HTTP request| R[Flask routes and request hooks]
    R --> A[Authentication authorization CSRF]
    A --> S[Python service layer]
    S --> M[SQLAlchemy models and transactions]
    M --> D[(SQLite development or managed Supabase PostgreSQL)]
    D --> M
    M --> S
    S --> R
    R -->|HTML or JSON response| B
```

Separation of concerns: routes translate HTTP requests; services implement business rules; models define storage; templates render pages; static assets implement browser behavior; utils hold shared security and time functions. run.py invokes create_app() in app/__init__.py. config.py reads environment values. The shared database object is initialized with Flask-SQLAlchemy. Flask-Login loads users; blueprints group routes. This is a modular client-server architecture with MVC-like separation and a service layer.

## 4. Role matrix

| Role | Responsibilities |
|---|---|
| administrativo | Users, validation codes, audit, QR replacements, visitor passes, notices and support; authorized scanning |
| docente | Personal digital card, personal history, announcements and support; authorized operator capabilities subject to policy |
| estudiante | Personal card, history, notices and support; no global admin privileges |
| personal | Personal credential and history; authorized operator capabilities subject to policy |
| visitante | Temporary authorization or visitor account; no permanent member card |

The legacy local demonstration is disabled in production. PR #13 introduced private, unverified own-QR movements for students, teachers, workers and linked visitors, separate from verified gate visits. All privileged actions must be checked server-side, not merely hidden in the UI.

## 5. Registration, authentication and passwords

POST /auth/register receives JSON, validates required data and a role-specific eight-character code generated with secrets.choice, rejects expired/revoked/used/mismatched codes, hashes the password and creates the account. The validation code consumption and user creation are committed together. The browser uses /auth/register-page. Login is provided via /auth/login and /auth/login-page. The user model has unique identity fields, active flag, role, public ID, password hash and photo reference. Public ID example: UT-UPBC-0042; it is not an access secret.

Password policy: 8–1024 characters, rejection of predictable values and certain account identifiers. Werkzeug uses scrypt:32768:8:1 (N, r, p) with a random salt. Hashing is one-way; encryption is reversible with a key; encoding changes representation; signing or MAC verifies authenticity. Password-history checks use saved hashes, not old plaintext. Five failed attempts lock the account for five minutes; a random email unlock token is stored as a SHA-256 digest and can be approved with POST, subject to its lifetime and active lock state. SMTP delivery requires configuration. Password change invalidates earlier session tags derived from user ID and password hash through HMAC-SHA256.

Flask-Login handles authenticated identity; RBAC and ownership checks enforce authorization. Cookie options include HttpOnly, SameSite=Lax, conditional Secure, 12-hour permanent session lifetime and seven-day remember duration. CSRF request controls defend state changes; passive QR GET links must not write access events. Administrator TOTP uses HMAC-SHA1 and 30-second steps, six digits, last-counter replay protection, encrypted secrets through Fernet, and one-time recovery codes. Enforcement depends on configuration.

## 6. Digital identification and campus access

Permanent university QR tokens use itsdangerous signing with a P. prefix and uid/gen payload. Stable generation and HMAC-derived backup code persist across refreshes. Administrative approval of a replacement increments generation, recalculates the fallback digest and records an audit event. Old generation tokens are rejected. Password change alone does not rotate the printed QR. A copied QR remains a physical impersonation risk: authorized operators must compare the holder's identity.

Credential card routes render the user's name, role, photo and QR through Jinja. Browser print-to-PDF is supported; PF-05 found an additional printed page. JavaScript captures camera frames through browser media APIs, uses canvas to extract pixels and jsQR to decode; the server validates the resulting text and operator authorization. Manual input and QR image scanning support fallback. HTTPS or localhost is needed for camera access.

AccessLog stores an open visit with check-in and optional checkout. The next deliberate valid scan closes it. Separate timeline events are derived from visit records. The legacy student_id field refers to users.id for institutional roles. Online presence is not campus presence. Current code uses campus-local time helpers for access events; verify timezone consistency rather than assuming every timestamp is UTC.

## 7. Visitor passes and private photos

Guest passes do not require a permanent account; registered visitors may submit access requests for review. The administrator records identity, purpose and a valid period: 10/20/30/40/50 minutes, hourly durations 1–24 hours, 48 or 72 hours, or custom dates. Signed visitor tokens use V. plus pass ID and nonce; backup codes use VIS-. New entry is rejected outside the valid period or after revocation. An already admitted visitor may still check out subject to credential/account checks. A two-second immediate-repeat guard exists in the visitor service.

The original administrator history omitted visitor_access_logs, querying only access_logs. The fix projects both tables into a unified chronology without destroying their original records. Reported demo after correction: 12 entries, 11 exits, 23 movements, not necessarily 23 different people.

Photo uploads use actual file decoding, allow JPEG/PNG/WEBP/GIF, limit size to 5 MB and dimensions to 6000 per side / 12 million pixels. Pillow converts to clean RGB JPEG, fits within 1024 pixels, strips original metadata, and stores UUID-based files privately, locally in development or in private Supabase Storage in hosted mode. Routes enforce viewing permission. A separate visitor_pass_photos association avoids destructive migration. Replacing the photo does not require changing its QR.

## 8. Notifications, support and administration

Administrators publish notices to all or selected roles from /admin/send-notices. Recipient read state is tracked separately. Authenticated users submit reports at /credentials/report and access private per-report conversations. Administrators may respond, close or delete conversations subject to permission. AdminAuditLog records privileged actions. The dashboard counts users, recent online activity, campus visits and movements independently. Live history updates are browser presentation, not proof of database durability.

## 9. Data model and code map

```mermaid
erDiagram
    USERS ||--o{ ACCESS_LOGS : visits
    USERS ||--o| PERMANENT_CREDENTIAL : owns
    USERS ||--o{ PASSWORD_HISTORY : has
    USERS ||--o{ REPLACEMENT_REQUEST : requests
    VISITOR_PASSES ||--o{ VISITOR_ACCESS_LOGS : records
    VISITOR_PASSES ||--o| VISITOR_PASS_PHOTOS : associates
```

This diagram is conceptual; consult model definitions for exact constraints and names. See [full model lesson](05-database-models.md) and [source map](SOURCE-MAP.md). Legacy academic models remain stored but classroom attendance is not the active project scope.

## 10. Evidence and SQA

The submitted academic report records 82 passing automated integration tests and a completed dependency audit on 21 November 2026. These are historical reported results, not tests run by this documentation update.

| PF | Scenario | Recorded acceptance |
|---|---|---|
| 01 | Homepage | Visual pass |
| 02 | Dashboard | Visual pass |
| 03 | QR exit | Visual pass |
| 04 | Access history counts | Visual pass |
| 05 | PDF credential | Export pass; extra page defect |
| 06 | Replacement review | Visual pass |
| 07 | Old QR rejection | Visual pass |
| 08 | Visitor lifecycle | Visual pass |
| 09 | Expired pass | Pending manual |
| 10 | Backup code | Pending manual |
| 11 | Notices | Pending manual |
| 12 | Support | Pending manual |
| 13 | Role permissions | Pending manual |
| 14 | Database persistence | Partial; direct database reconciliation pending |
| 15 | Rapid duplicate | Pending manual |
| 16 | Invalid code | Pending manual |
| 17 | One-time code | Pending manual |
| 18 | Password minimum | Pending manual |
| 19 | Password reuse | Pending manual |
| 20 | Account lockout | Pending manual |
| 21 | Admin MFA | Pending manual |
| 22 | Camera scanning | Pending manual |
| 23 | Visitor photo | Automated pass; visual pending |

Manual validation and automated verification are complementary. Code existence does not establish successful manual acceptance. Screenshots must use synthetic data and redact QR codes. The academic report pages 25–28 show PDF export, pages 29–33 QR replacement, pages 34–39 visitor history, and pages 40–43 visitor photo/expiry acceptance limits.

## 11. Installation, maintenance and CI

In an existing Windows PowerShell checkout (for example C:\unitrack-new), use:

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe run.py
```

Configure private environment variables according to .env.example; do not replace an existing secret without a migration plan. Open http://127.0.0.1:5000. For local tests, use the activated environment and inspect the CI workflow for its exact command; a typical command is python -m unittest discover -s tests -v. GitHub tracks source, not private database rows or photo files. Use the guarded update/backup scripts, and test restoration. The project documents a Render deployment, but this guide does not verify current availability or persistence.

Production needs HTTPS, persistent database and photo storage, strong secrets, appropriate MFA and operator enforcement, rate limiting, privacy policies, monitoring, backups, concurrency tests, independent security review and physical identity checks. Never expose the Flask debug server, commit secrets, active codes, or real user data.

## 12. Reconstructed development path

Requirements and role design → Flask foundation → SQLAlchemy models → registration and login → role dashboards → QR access → account security → stable printable credentials and revocation → visitor management → unified history and private images → notices and support → automated tests and academic evidence. This is a conceptual reconstruction, not a verified chronological commit audit.

## 13. Security engineering topics

Authentication, authorization, RBAC, least privilege, password hashing, cryptographic randomness, HMAC, signed tokens, MFA, encryption, session binding, CSRF protection, IDOR prevention, ORM parameter binding, template escaping, private file handling, replay controls, rate limiting, audit logs, transaction integrity and defense in depth. These are risk-reduction mechanisms; none guarantees absence of vulnerabilities.

## 14. Full course and references

Each of the [27 lessons](README.md) links to the actual reviewed source, explains concepts and provides practical exercises and answers. Source revision: [71100d5](https://github.com/Peyman-mxli/unitrack/commit/71100d5f8990373f709ae1b191a317c88386b196). The academic evidence comes from the supplied 43-page project report; it is summarized here rather than publishing the original PDF containing screenshots.

Official references: [Python](https://docs.python.org/3/), [Flask](https://flask.palletsprojects.com/), [SQLAlchemy](https://docs.sqlalchemy.org/), [Jinja](https://jinja.palletsprojects.com/), [MDN Web Docs](https://developer.mozilla.org/), [OWASP](https://cheatsheetseries.owasp.org/), [TOTP RFC 6238](https://www.rfc-editor.org/rfc/rfc6238), [GitHub Actions](https://docs.github.com/en/actions).


## Security update — immutable account roles

Existing account roles are immutable for all application users, including administrators. The legacy role-change route rejects requests, profile editing rejects explicit role-change fields, and ordinary ORM attribute updates are guarded. When institutional responsibilities change, deactivate the obsolete account and register a new authorized account. Issued credentials and protected history prevent physical deletion; existing deactivation remains reversible. Direct database writes and bulk updates bypassing attribute events are outside this guard.

[Implementation and test evidence](../testing/2026-11-29-immutable-roles.md). Historical source excerpts above are retained for learning.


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
