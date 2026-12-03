# UniTrack — From local prototype to online application

**Engineering architecture and release record — December 2, 2026 (campus time)**

[Project home](../../README.md) | [Masterclass](../masterclass/README.md) | [Migration evidence](../testing/POSTGRESQL-COMPATIBILITY.md) | [Brevo configuration](BREVO-UNITRACK-EMAIL-SETUP.md)

## Why I changed the architecture

I originally developed UniTrack as a local Python/Flask application with SQLite, local private image files and SMTP email. This was appropriate for learning, isolated tests and a single computer. Moving the project online required persistent shared records, protected photographs, public HTTPS and a working transactional mail transport. I retained the Flask application, SQLAlchemy models, Jinja templates, JavaScript, QR logic and security services rather than rewriting them.

| Layer | Original | Current online implementation | Why |
| --- | --- | --- | --- |
| Source | Local Git checkout | GitHub main and reviewed PRs | Version control, reproducible changes and CI; not a database or secret store |
| Runtime | Flask development server on localhost | Render web service, Python/Flask with Gunicorn WSGI | Internet-accessible HTTPS application independent of my laptop; development server is not a production server |
| Relational data | SQLite file | Supabase-managed PostgreSQL via SQLAlchemy and psycopg2 | Shared durable records across application instances; transactions, constraints and concurrent database clients; SQLite remains useful for isolated development |
| Photographs | Private local uploads | Private Supabase Storage objects | Separate durable binary storage rather than files on an ephemeral web service |
| Email | Gmail-compatible SMTP | Brevo transactional HTTPS API, with SMTP retained for local use | Render Free blocks common SMTP ports 25, 465 and 587; HTTPS on 443 avoids that transport restriction |
| Browser security | Local HTTP or temporary self-signed HTTPS | Render public HTTPS; mkcert-trusted loopback HTTPS for authorized local integration | Secure cookies, secure browser context and certificate validation |
| QA | Local unittest | GitHub Actions Linux/Windows, PostgreSQL rehearsals, Chromium layout checks and dependency audit | Reproduce regressions and separate automated evidence from physical acceptance |

```mermaid
flowchart LR
    B[Browser] -->|HTTPS| R[Render Flask / Gunicorn]
    G[GitHub main and CI] -. reviewed deployment .-> R
    R -->|SQLAlchemy / psycopg2 / verified TLS| P[(Supabase PostgreSQL)]
    R -->|server-side authorized HTTPS| S[Private Supabase Storage]
    R -->|transactional HTTPS API| E[Brevo]
    E --> M[Recipient inbox]
    L[Authorized local Flask HTTPS] -. optional shared DB .-> P
    L -. application read-only photo mode .-> S
```

Supabase is not the web host for UniTrack and does not replace Flask-Login with Supabase Auth. Browser access remains mediated by Flask. Brevo is not the authentication provider; it delivers application-generated reset and security emails. GitHub does not synchronize database rows. Render's free instance can sleep, has an ephemeral filesystem, and is not a high-availability service. Supabase and Brevo plans also have limits; verify backup coverage, retention, quotas and institutional data-processing authorization before real institutional use.

## Migration, security and evidence

I verified a local SQLite recovery snapshot and rehearsed PostgreSQL migration in an isolated Docker instance before the authorized cloud transfer. At the transfer checkpoint: 30 tables, 146 records, six users, two active administrators, six permanent QR credentials, 22 aligned sequences and eight private JPEG objects were independently checked. Exact typed values, foreign keys, photo references and bytes were checked. The original backup remained unchanged. These are historical counts, not current invariants. The old hosted SQLite data was not merged and its contents are unknown. Never replay the one-time transfer.

The cloud database has a dedicated application schema, non-login owner and restricted runtime role, with RLS-enabled tables and no intended exposure through the public Data API. The application uses certificate and hostname verified PostgreSQL TLS (sslmode=verify-full, explicit CA), and managed startup checks identity, permissions and table/column inventory read-only. Managed startup does not create tables or seed Admin; bootstrap behavior is retained for local development. Preserve the exact authorized existing application key where confidentiality remains intact because session signing, QR signing and MFA encryption depend on it. Do not rotate it casually. No credential values belong in Git.

Private photo routes check authentication and authorization; cloud modes are local, supabase-read and supabase. The middle mode disables cloud writes in the application, not necessarily in the provider credential. Keep storage credentials server-only. Do not use production data or broad storage keys for ordinary development.

## Release history and rationale

| Change | Evidence / release |
| --- | --- |
| Immutable roles, Windows file cleanup, atomic visitor approval, scan concurrency, failed-login and IP throttling concurrency | [Bug journal](../bug-investigation/README.md); fixes UT-001 through UT-005, with historical test evidence |
| Hosted secret validation, mandatory admin MFA and managed database/private Storage cutover | [PR #8](https://github.com/Peyman-mxli/unitrack/pull/8), merge 3715f5c; [migration journal](../testing/POSTGRESQL-COMPATIBILITY.md) |
| Recovery email: missing SMTP settings and blocked SMTP ports | [PR #10](https://github.com/Peyman-mxli/unitrack/pull/10), merge 38919de; deployed Live, actual inbox/reset acceptance remains pending |
| Role-scoped private access history and live date-filtered status | [PR #12](https://github.com/Peyman-mxli/unitrack/pull/12), merge a397449 |
| Private own-QR movements for students, teachers, workers and linked registered visitors | [PR #13](https://github.com/Peyman-mxli/unitrack/pull/13), merge da96675; explicitly unverified personal movements separated from official gate presence |
| Prevent refresh from repeating a scan | [PR #15](https://github.com/Peyman-mxli/unitrack/pull/15), merge 20583f9; HTTP 303 Post/Redirect/Get, not universal raw POST idempotency |
| Duplicate dashboard shortcuts | [PR #17](https://github.com/Peyman-mxli/unitrack/pull/17), merge 42600bc; one canonical member dashboard access shortcut, verified student UI |
| Teacher portrait layout and worker/visitor mobile hardening | [PR #19](https://github.com/Peyman-mxli/unitrack/pull/19), merge 254d4ed; 165 integration tests and 60 Chromium layout checks in CI, user-confirmed teacher mobile layout |
| Branded MFA pages and responsive authentication layout | [PR #20](https://github.com/Peyman-mxli/unitrack/pull/20), merge e4c4806; 165 tests, 70 layout checks, local and hosted visual confirmation; [acceptance record](../testing/ADMIN-MFA-BRANDING.md) |
| HTTP response reference | [HTTP Status Codes](../masterclass/HTTP-STATUS-CODES.md), documentation-only |

Last verified application deployment in this work: [e4c4806](https://github.com/Peyman-mxli/unitrack/commit/e4c4806b8115f906b43ec1462f705d6b12cffb35), Render deployment dep-dc8hmrvlot8c73aquhq0, Live (December 3 UTC). Automatic deployment was disabled for controlled releases. Subsequent documentation commits do not establish a new runtime deployment.

## Local operation on Windows

For isolated development only:

```powershell
cd C:\unitrack-new
.\.venv\Scripts\Activate.ps1
python run.py
```

Without DATABASE_URL this uses local SQLite and normally HTTP at 127.0.0.1:5000. It does not inherit the environment from Render or from another terminal. No new startup script is required.

For an explicitly authorized shared-cloud integration session, set the environment in the same process before importing Config or create_app. Use production security settings, managed database mode, the restricted database URI with verified CA, existing protected application key, and supabase-read photo mode with its server credential. Set APP_BASE_URL to the local HTTPS origin; do not enable production mail in local integration tests. Enter secrets privately using Python getpass rather than copying commands over the credential clipboard. Prefer isolated synthetic databases for all testing; even login can update live account state. Close only the intended server with Ctrl+C; the configured Python interpreter retains its settings until exit. Do not create permanent secret files just to simplify startup.

| Variable | Authorized local cloud mode / hosted mode |
| --- | --- |
| UNITRACK_DATABASE_MODE | managed |
| DATABASE_URL | Private restricted PostgreSQL URI; sslmode=verify-full and sslrootcert required |
| UNITRACK_ENV | production |
| FLASK_DEBUG | False |
| SECRET_KEY | Existing protected high-entropy key (minimum 32 characters) |
| APP_BASE_URL | Local HTTPS origin or hosted HTTPS origin respectively |
| UNITRACK_PHOTO_STORAGE_MODE | supabase-read locally; supabase on authorized host |
| UNITRACK_SUPABASE_STORAGE_SECRET_KEY | Private server-only storage credential |
| UNITRACK_MAIL_TRANSPORT | brevo on configured host; do not configure live mail locally for testing |
| UNITRACK_BREVO_API_KEY | Host-only transactional API credential |
| MAIL_DEFAULT_SENDER | Verified sender on host |
| UNITRACK_INITIAL_ADMIN_PASSWORD | Unset in managed mode |

Local mkcert setup (one-time, only trust the local CA you generated; keep CA and leaf private keys protected):

```powershell
winget install --id FiloSottile.mkcert --exact
mkcert -install
$certDir = "$env:LOCALAPPDATA\UniTrack\certificates"
New-Item -ItemType Directory -Force -Path $certDir
mkcert -cert-file "$certDir\localhost.pem" -key-file "$certDir\localhost-key.pem" localhost 127.0.0.1 ::1
```

If running from an already configured PowerShell environment, use:

```powershell
python -m flask --app app:create_app run --host 127.0.0.1 --port 5000 --cert "$env:LOCALAPPDATA\UniTrack\certificates\localhost.pem" --key "$env:LOCALAPPDATA\UniTrack\certificates\localhost-key.pem"
```

If variables are configured inside Python rather than PowerShell, restart the app in that same interpreter using application = create_app() and application.run with debug=False, use_reloader=False and the certificate/key pair as ssl_context. Do not exit that interpreter expecting its environment to propagate to PowerShell.

## December 1 local acceptance and open work

- Verified runtime PostgreSQL authentication, managed app startup and HTTPS on 127.0.0.1:5000. HTTPS HEAD returned 200 using Schannel revocation best-effort (no -k). One listener confirmed. Browser loaded the dashboard and administrator login worked; seven accounts appeared at that later checkpoint.
- Local admin photograph initially failed because storage mode was local. Recreated the app with supabase-read; configuration reported cloud writes False and the admin-photo HTTP request returned 200. Visual correctness for every photograph and role remains unverified.
- A previous browser SSL protocol error resolved; duplicate HTTP/HTTPS sessions were suspected, not proven. A Windows PATH refresh also removed the venv executable directory until restored. No app code fix was needed for these local configuration issues.
- Production password recovery inbox delivery and actual one-use reset, physical MFA/QR continuity and all role/mobile/camera acceptance require documented authorized tests. Do not infer success from a 200 or a provider acceptance response.
- Restore drills, monitoring, privacy review, free-plan capacity and institutional approval remain necessary before operational campus use. Personal scans are not verified physical presence; authorized gate scans are separate.

## Provider references

- [Render web services](https://render.com/docs/web-services) and [Free service limitations](https://render.com/docs/free)
- [Supabase database connections](https://supabase.com/docs/guides/database/connecting-to-postgres), [TLS](https://supabase.com/docs/guides/platform/ssl-enforcement), [private buckets](https://supabase.com/docs/guides/storage/buckets/fundamentals)
- [Brevo transactional email](https://developers.brevo.com/docs/send-a-transactional-email)
- [mkcert](https://github.com/FiloSottile/mkcert)


## Latest release follow-up — December 2, 2026 (campus time; December 3 UTC deployment)

[PR #20](https://github.com/Peyman-mxli/unitrack/pull/20) merged at [e4c4806](https://github.com/Peyman-mxli/unitrack/commit/e4c4806b8115f906b43ec1462f705d6b12cffb35). All four CI jobs passed: Linux/Windows tests and both security audit jobs. Linux logs record 165 tests in 54.454 s and 70 Chromium page/viewport checks (60 existing plus ten MFA checks). [Test run](https://github.com/Peyman-mxli/unitrack/actions/runs/46794978313) | [Security audit](https://github.com/Peyman-mxli/unitrack/actions/runs/46794978392). Render deployment dep-dc8hmrvlot8c73aquhq0 became Live at 2026-12-03 07:34:55 UTC. Local and hosted verification-page screenshots show the campus photo, UPBC mark, burgundy header, purple action and responsive card. This confirms presentation, not fresh physical-device MFA acceptance or anonymous access rejection.

The verification route requires Flask-Login authentication and the administrador role (actual role value `administrativo`); the global request guard requires a verified second factor before protected administrator pages, with setup, verification and logout exempt. An existing password-authenticated administrator can legitimately open the challenge URL before MFA. A screenshot of that page is not an authentication bypass. Anonymous GET is expected to return 401 (login_view=None); authenticated non-admin access is expected to return 403. An incognito production GET and a dashboard check before completing MFA remain pending. An already-verified administrator can revisit the challenge; redirecting them would be a UX improvement, not a demonstrated vulnerability. No new authentication behavior is proposed or applied in this documentation update.
