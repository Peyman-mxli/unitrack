# 🎓 UniTrack

![Python](https://img.shields.io/badge/Python-3.11-blue)
![Flask](https://img.shields.io/badge/Flask-3.1.3-black)
![SQLAlchemy](https://img.shields.io/badge/SQLAlchemy-2.0-red)
![License](https://img.shields.io/badge/License-MIT-green)
![Status](https://img.shields.io/badge/Status-Active-success)

**UniTrack** is an academic campus digital-identification and QR access-control platform. Its purpose is to help strengthen preventive university security by verifying authorized credentials, recording campus entry/exit events, and issuing printable digital IDs promptly while physical institutional ID cards may still be pending. It does not detect weapons or physically operate access gates.

**Updated academic security proposal and code-to-feature map:** [Proyecto Integrador II — Seguridad 2026](docs/PROYECTO_INTEGRADOR_II_SEGURIDAD_2026.md). The linked report includes evidence requests PF-01–PF-22; unverified cases remain pending rather than being marked passed.


## Current online architecture — December 2, 2026

**[Online architecture, technology decisions, release history and local operation](docs/deployment/ONLINE-ARCHITECTURE.md)** is the current deployment reference. UniTrack now runs on Render with managed Supabase PostgreSQL, private Supabase Storage and Brevo HTTPS transactional email. SQLite and local photos remain available for isolated development. GitHub tracks code, not accounts, photos or secrets.

The authorized migration verified 30 tables, 146 records, 22 sequences and eight private photo objects at cutover; the later local administrator dashboard showed seven accounts. Managed startup verifies the restricted database connection and schema without creating tables or seeding users. The last verified live application release is PR #20 / commit e4c4806; auto-deploy is disabled for controlled releases. The branded administrator MFA verification page is visually confirmed locally and online. Local authorized HTTPS login and cloud-photo HTTP delivery were verified. Inbox/reset acceptance, physical gate and broader mobile acceptance remain open.

**[Administrator MFA redesign and security verification](docs/testing/ADMIN-MFA-BRANDING.md):** campus photo, university mark, responsive authentication card; 165 tests and 70 Chromium checks passed. Anonymous and non-admin live access verification is still pending; a password-authenticated administrator may legitimately reach the challenge.

## UniTrack Engineering Masterclass (English)

Learn the entire project step by step through **27 numbered lessons**, actual source-code excerpts, practical exercises, and review questions with answers.

- [Start the complete course](docs/masterclass/README.md)
- [Complete technical reference: architecture, technologies, security, modules and testing](docs/masterclass/TECHNICAL-GUIDE.md)
- [Source-file map with links to the reviewed code](docs/masterclass/SOURCE-MAP.md)
- [HTTP status codes — complete reference and Flask troubleshooting](docs/masterclass/HTTP-STATUS-CODES.md)

The course is based on the reviewed November 2026 source and academic evidence. It distinguishes implemented controls from demonstrated test results and does not publish private user data.


## Bug Investigation & Debugging Journal

I document defects, root causes, impacts, proposed fixes and regression-test evidence as part of my ongoing software engineering and quality assurance work.

- [Bug investigation register — dated findings and resolution evidence](docs/bug-investigation/README.md)
- [My debugging and remediation workflow](docs/bug-investigation/DEBUGGING-WORKFLOW.md)

Findings were identified through AI-assisted source review and CI inspection. Open findings are not represented as fixed; resolution records will link verified corrective commits and tests.

---

## Permanent member IDs and temporary visitors (November 2026)

UniTrack provides two distinct QR types:

- **Permanent university ID** for `administrativo`, `estudiante`,
  `docente` and `personal`. The same unpredictable, signed QR and backup
  code are shown on every refresh and on a printable ID card. A new QR is
  issued only after a replacement request is approved by an administrator;
  previously printed codes then stop working. Changing the password alone
  does not rotate the printed campus credential.
- **Temporary visitor passes** for `visitante` accounts or guests without
  accounts. An administrator can issue a 24-, 48-, or 72-hour pass or select
  exact campus-local start and expiration times. QR access is denied before
  the start and after the end; an existing visit may still be checked out.
  Expired visitors request a new authorized pass.

### Administrator workflow

1. Open **Credenciales y Visitantes** in the administrator sidebar
   (`/credentials/manage`).
2. Review pending member QR replacements and visitor account requests.
3. For a person without an account, create a visitor pass using a name,
   reason for visit, and duration; print or share the private pass.
4. For recurring visitors, generate a role-specific registration validation
   code for **Visitante**; after signing in, the visitor submits the visit
   request through `/credentials/visitor`. Only an admin can approve it.
5. Monitor visitor check-ins/check-outs in **Historial de Acceso**.
6. Revoke guest permissions from the admin visitor-management page.

### Printable university credentials

All four permanent roles can open **Mi Credencial** (`/credentials/card`)
to view their current QR and print an 85.6 × 54 mm ID card with their name,
role, photo and university identifier. In the print dialog, choose
**Save as PDF** for a downloadable PDF. Admins can print other permanent
members' cards from the Users page. The QR is a signed portable credential,
not a public username or predictable student ID; it is accepted only by
authorized UniTrack scanners.

**Security/operational requirements:** keep a persistent, strong
`SECRET_KEY` across restarts and across all machines sharing one database.
Do not publish printed credentials or temporary guest codes online. A
replaced/revoked credential is rejected on the next scan. Legacy short-lived
codes remain compatible during their prior 5-minute/24-hour lifecycle, but
new member pages no longer create them. The legacy local student demonstration is disabled in production; current private own-QR reporting for non-admin roles is explicitly unverified and separate from official gate attendance.

**Migration safety:** local bootstrap may create tables additively; managed PostgreSQL startup verifies existing schema without DDL or seeding; `users`, `access_logs`, attendance records and photos are not
dropped or altered. Always back up the private database before updating.
Existing local SQLite and remote databases are separate unless deliberately
configured to share persistent storage.

## Permanently reset all local users and start over

**Destructive operation:** this deletes all accounts (admin, student, teacher,
staff), QR entry/exit history, other local SQLite records, and uploaded profile
photos in the **currently opened local UniTrack checkout**. It creates a fresh
`Admin` account. Stop the Flask server first.

In the VS Code PowerShell terminal, after syncing the latest GitHub code:

```powershell
.\\.venv\\Scripts\\python.exe scripts\\reset_all_users.py
```

Type `DELETE ALL UNITRACK USERS` exactly when prompted, then enter a new
administrator password twice. Start the app afterward using
`.\\.venv\\Scripts\\python.exe run.py`.

**Scope:** local SQLite only. Hosted/production PostgreSQL and another laptop
are **not** changed. Existing backups may still contain old data, and deleting
SQLite files cannot guarantee forensic secure erasure on SSDs or cloud storage.
Do not use this for a hosted data reset.

## QR access only (November 2026)

UniTrack focuses on campus QR **entry and exit**, for administrators,
students, teachers and staff. Every accepted scan creates an entry or closes
the matching visit, and the campus access timeline shows each entry and exit
as separate events. Administrator history can filter by user, role and date.

The **academic class attendance module** (classes, enrollment, class meetings,
Present/Late/Absent) is disabled and removed from active navigation and reports.
Existing academic tables and historical rows are deliberately **not deleted**
from private databases; no destructive migration runs during update.

The old student `/student/attendance-history` bookmark redirects to
`/student/access-control`, where QR movements and personal history appear.
The admin's existing `/admin/attendance-history` URL remains available for
QR access records.

## ✅ QR access and entry/exit records (November 2026)

- An **authorized admin, teacher or staff** uses **Control de Acceso** to scan a signed QR with a camera or enter its short-lived manual code. Each accepted submission records a timestamped check-in or check-out. The second deliberate scan closes the visit, and a new credential starts the next visit. A rapid duplicate camera submission is rejected to prevent accidental checkout.
- The personal campus-access timeline lists **every entry and every exit** as separate events, with timestamps and totals. The admin's **Control de Acceso** and **Historial de Acceso** show entries/exits across all four roles.
- To support **local classroom demonstrations**, a signed-in student can scan only **their own QR/temporary code** on the student access page. This writes a clearly labelled **Autoregistro local** event. It does **not verify physical presence at a gate**.
- The legacy local demonstration switch is disabled in hosted/production mode. Current students, teachers, workers and linked registered visitors may record their own **unverified personal movements**, separately from official gate visits (PR #13). Authorized operator scans remain available; personal reporting does not establish physical campus presence.
- Merely opening a public QR link with a phone camera (GET) **never writes a record**, because passive link previews and camera apps could otherwise create false entries. To record official campus access, use the authenticated operator scanner and submit the scan.
- Code changes sync via GitHub, but private local SQLite records do not; use the guarded `scripts/sync_latest.ps1` workflow to update the correct VS Code checkout without deleting local data.

## 🔄 Always run the latest UniTrack on any Windows laptop

The **single source of truth** for all UniTrack code is [GitHub main](https://github.com/Peyman-mxli/unitrack/tree/main).

In **VS Code → Terminal (PowerShell)**, stop any old running Flask server with Ctrl+C and paste:

```powershell
$sync = Join-Path $env:TEMP "unitrack-sync-latest.ps1"
Invoke-WebRequest -UseBasicParsing -Uri "https://raw.githubusercontent.com/Peyman-mxli/unitrack/main/scripts/sync_latest.ps1" -OutFile $sync
powershell -NoProfile -ExecutionPolicy Bypass -File $sync -OpenVSCode
```

This works on either laptop: from an existing UniTrack checkout it fetches the real latest GitHub commit, backs up existing data and updates safely. Otherwise it finds a known folder or clones current code into `C:\unitrack-latest`. Old or locally modified branches receive a **new sibling checkout** without deleting the original, with a verified transfer of their local database and photos when available. The script prints the active VS Code project path and current Git commit.

**Never** use `git reset --hard`, `git pull --force`, or upload `unitrack.db` to GitHub to reconcile versions. **GitHub synchronizes source code only**. Local accounts, access logs, QR access history, pictures, email credentials, `.unitrack-secret`, and SQLite databases deliberately **do not sync across laptops**. For the *same student data* on both laptops, use a separately configured persistent central database and private file storage. The hosted site is [unitrack-c0zt.onrender.com](https://unitrack-c0zt.onrender.com), and now uses managed PostgreSQL and private Storage; restore drills and institutional approval remain necessary.

## 🌐 Live Demo

🔗 https://unitrack-c0zt.onrender.com

> Note: Render free tier may take a little time to wake up after inactivity.

> **Official current deployment:** [https://unitrack-c0zt.onrender.com](https://unitrack-c0zt.onrender.com). The older `unitrack-6ozt.onrender.com` address is not the connected production service. The current site tracks `main`; auto-deploy was disabled for controlled releases. Deploy only after reviewed CI and release approval.

### Open the latest UniTrack from another computer

For the **hosted platform**, visit the official link above; you do not need to install Python or clone GitHub. If a browser still shows an older interface, verify that the address ends in `unitrack-c0zt.onrender.com`, then force-refresh using **Ctrl + Shift + R**.

For **local development on a second Windows computer**, use a *new folder*, not an old checkout whose history may have diverged during the security cleanup:

```powershell
cd C:\\
git clone --branch main https://github.com/Peyman-mxli/unitrack.git unitrack-latest
cd C:\\unitrack-latest
py -3.11 -m venv .venv
.\\.venv\\Scripts\\python.exe -m pip install -r requirements.txt
.\\.venv\\Scripts\\python.exe run.py
```

This downloads the current **source code**. It does not download private account records, profile photographs, secret keys, or historical access records stored in the local `unitrack.db` on another computer. Those are intentionally excluded from the public GitHub repository. If you need the **same data** on more than one computer, use one persistent central database with controlled access and backups; never commit a database containing real students to GitHub.


---

## 🚀 Features

* 🔐 Role-based accounts with scrypt-hashed passwords, 8-character minimum, password-history protection, 5-attempt temporary lockout, and mandatory administrator TOTP MFA in hosted/production mode (optional in ordinary local development).
* 🧾 Registration requires an administrator-issued, role-specific, expiring, single-use validation code; the administrator must verify affiliation before sharing it.
* 🪪 Promptly available personal printable digital ID with stable signed QR credential, intended to reduce dependence on delayed physical card issuance.
* 📱 Authorized operator QR/camera and manual-code check-in / check-out with event history; passive QR link opening does not register a campus visit.
* 🎫 Administrator-authorized temporary visitor passes with expiration and revocation.
* 📣 Administrator-only institutional notices to all or role-specific audiences, plus a recipient inbox.
* 💬 Private error reports and per-report support conversations between users and administrators.
* ⚠️ Campus safety depends on guards, identity checks and physical controls; software alone cannot prevent unauthorized physical entry.

---

## 📸 Screenshots

### 🔐 Login

![Login](app/static/img/login.png)

### 📊 Dashboard

![Dashboard](app/static/img/dashboard.png)

### 🎫 Access Control

![Access](app/static/img/access-control.png)

### 📱 QR Scanner

![Scanner](app/static/img/scanner.png)

### 📜 Campus Access History

![History](app/static/img/attendance-history.png)

### ⚙️ Configuration

![Config](app/static/img/Configuration.png)

### 🛠️ Admin Dashboard

![Admin](app/static/img/Admin.png)

---

## 🏗️ Tech Stack (verified in source code)

* **HTML + CSS:** templates such as `app/templates/auth_register.html`, `admin_base.html`, `credential_card.html` (structure and appearance).
* **JavaScript:** `app/static/js/qr-camera.js` (automatic camera QR decoding and form submission), `access-history-live.js` (history UI).
* **Python + Flask:** `app/routes/auth_routes.py`, `admin_views.py`, `credential_views.py` (HTTP routes, permissions, operations).
* **SQLite (isolated development) / Supabase PostgreSQL (online) / SQLAlchemy:** relational models and transactions; `app/services/managed_database.py` enforces restricted PostgreSQL TLS and read-only startup verification.
* **Render + Gunicorn:** hosted WSGI runtime and public HTTPS.
* **Supabase Storage:** private profile/visitor photographs; Flask enforces viewing permissions.
* **Brevo:** transactional HTTPS email for password recovery and security alerts.
* **Flask-Login:** authenticated sessions and role-gated views in route files.
* **Werkzeug scrypt:** `app/utils/security.py` (password hashing and comparison).
* **itsdangerous + HMAC:** `app/services/permanent_credential_service.py` (signed revocable permanent QR credentials).
* **qrcode + Pillow:** rendering printable QR credentials.
* **cryptography + TOTP:** `app/services/admin_mfa_service.py` (administrator second-factor protection).
* **Git + GitHub:** source versioning, not automatic synchronization of local SQLite data.

---

## 📁 Project Structure

```
unitrack/
│
├── app/
│   ├── models/
│   ├── routes/
│   ├── services/
│   ├── templates/
│   └── static/
│
├── migrations/
├── run.py
└── requirements.txt
```

---

## ⚙️ Installation

```bash
git clone https://github.com/Peyman-mxli/unitrack.git
cd unitrack
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
```

---

## ▶️ Run the App

```bash
flask run
```

Or:

```bash
python run.py
```

---

## 🌐 Access

Local:

```
http://127.0.0.1:5000
```

Network:

```
http://<your-ip>:5000
```

---

## 🔑 Default Admin

> For a NEW database, Admin is created only when UNITRACK_INITIAL_ADMIN_PASSWORD is set to a unique password of at least 8 characters (15+ recommended for admin accounts). Existing admin accounts are never overwritten.

---

## 📌 Roadmap

* [ ] Additional security and physical-gate acceptance testing
* [ ] Mobile app integration
* [ ] More admin features
* [ ] More role-specific access and messaging tests
* [ ] Better design and structure

---

## 📄 License

This project is licensed under the MIT License.

---

## ⭐ Support

If you like this project, give it a ⭐ on GitHub!


---

👤 Author


Peyman Miyandashti
🎓 Polytechnic University of Baja California
💻 Information Technology Engineering & Digital Innovation
📍 From Mexico
📅 Year: 2026
🆔 ID: 250161


---



## 🔒 Password history and login incident response (November 2026)

UniTrack now has a shared password update service for browser and API
password changes, administrator resets, forced password changes, role profile
settings, and the maintenance reset script.

- Passwords are hashed with scrypt. Old passwords are stored only as
  non-reversible hashes in the new password-history table.
- An account cannot use its current password or reuse a password previously
  changed **after this feature was installed**. Older password history is not
  recoverable. Passwords are not compared across different people's accounts.
- Five consecutive incorrect passwords lock the affected **account** for five
  minutes, regardless of attacker IP or email/username alias. A successful
  login resets the failure count. The existing IP-based request limit remains.
- On reaching the fifth failure, UniTrack attempts to email the account owner
  an alert and a cryptographically random, one-use unlock link. The link
  requires an explicit confirmation page and CSRF-protected POST; merely
  opening the email link cannot approve it. It is only usable during the
  active lockout (at most five minutes); an unconfirmed link is harmless.
  Approval clears the lock and permits five new login attempts. It does NOT
  log the user in or change their password.
- Successful password changes also trigger a security notification email.
  If the configured mail transport fails or isn't configured, the lockout/password update still applies,
  and a private server log records the mail failure.
- Configure `UNITRACK_MAIL_TRANSPORT=brevo`, `UNITRACK_BREVO_API_KEY`, verified `MAIL_DEFAULT_SENDER` and correct `APP_BASE_URL` privately on Render. Local SMTP remains optional; see [Brevo setup](docs/deployment/BREVO-UNITRACK-EMAIL-SETUP.md). Never commit these credentials. A localhost URL in
  emails works only when opened on the computer running UniTrack.
- Admins should use 2FA, and system operators must verify transactional email delivery,
  anti-spam handling, and database persistence in the real deployment.
- These changes create new tables without deleting existing accounts.
  Make a verified database backup before upgrading. GitHub syncs **code**;
  each laptop's old account records and password history remain local unless
  a separate private persistent database is configured.

Fixed-duration account lockouts can be abused for denial-of-service; the
five-minute period is a deliberate requested policy, not a universal
security standard. Consider adaptive throttling and operational monitoring
for production deployments.

## 🔐 Operations and release safety

> UniTrack is under active development. Do not treat a successful local demo as certified physical access control.

### Local setup (Windows PowerShell)

```powershell
py -3.11 -m venv .venv
.\\.venv\\Scripts\\Activate.ps1
python -m pip install -r requirements.txt
python run.py
```

Existing `unitrack.db` files are not reset. For a brand-new database, set a unique administrator password **before the first launch**:

```powershell
$env:UNITRACK_INITIAL_ADMIN_PASSWORD = Read-Host 'Choose an initial admin password (8+ characters; 15+ recommended)'
python run.py
```

The first-run password is never stored in source code. The local Flask session key is randomly generated in `.unitrack-secret` (excluded from Git); keep this file private. Never post passwords, keys, tokens or database files to GitHub.

### Production settings

Configure environment variables through your hosting platform, not through committed files. See `.env.example` for variable names. Set `UNITRACK_ENV=production`, `UNITRACK_TIMEZONE=America/Tijuana`, a strong `SECRET_KEY`, `FLASK_DEBUG=False`, `APP_BASE_URL` to the HTTPS host, `DATABASE_URL` to a persistent PostgreSQL instance, with `UNITRACK_DATABASE_MODE=managed`, explicit verified TLS CA, `UNITRACK_PHOTO_STORAGE_MODE=supabase`, server-only Storage credential and Brevo mail transport. See [online architecture](docs/deployment/ONLINE-ARCHITECTURE.md) for names and security requirements. Enforce HTTPS and secure cookies. This project is not ready for real-gate deployment until operator/scanner hardware and security have been tested on site.

**Security incident action:** historical Git commits contained an email application password. Immediately revoke that old app password in the email provider's security settings, generate a new one, and supply it only via your host's secret settings. Removing it from the current file does **not** erase repository history. Review previously committed profile photos before exposing the public repository; ignored files remain in Git history until separately remediated.

### Safely update an existing Windows installation

Open PowerShell **in the local UniTrack folder** (for example, `C:\\unitrack`). Stop the running Flask process with Ctrl+C before updating. This guarded updater is downloadable without first pulling Git changes:

```powershell
cd C:\unitrack
$updateScript = Join-Path $env:TEMP 'unitrack-safe-update.ps1'
Invoke-WebRequest -Uri 'https://raw.githubusercontent.com/Peyman-mxli/unitrack/main/scripts/safe_update.ps1' -OutFile $updateScript
powershell -NoProfile -ExecutionPolicy Bypass -File $updateScript
```

The script checks the Git origin and branch, refuses uncommitted tracked edits, verifies the existing `.venv`, makes and verifies an SQLite backup in ignored `backups/`, pulls with `--ff-only`, installs requirements, runs isolated tests, and starts the app only after success. It **never** deletes local database/photos, applies a stash, force-pulls, or re-creates a virtual environment. If any check fails, it exits and prints the reason. You can run it with `-SkipStart` to update and test without launching Flask.

**Important:** The script updates only the local Windows checkout. It cannot change the remote Render database, recover data lost from an ephemeral server disk, or rotate the email provider's exposed app password. The hosted release now uses persistent external PostgreSQL, private Storage and Brevo HTTPS email. Ensure the Render service only deploys after GitHub CI checks pass.

### Database health and migration safety (SQLite)

Before making any future schema changes, use the **read-only database audit**:

```powershell
cd C:\\unitrack
.\\.venv\\Scripts\\python.exe scripts/database_health.py --schema
```

The check opens the existing `unitrack.db` in SQLite read-only mode, verifies `PRAGMA integrity_check`, reports foreign-key issues, and compares the tables and columns with the currently shipped SQLAlchemy models. It **never alters or creates a database**. Missing schema is reported as a warning. Add `--strict` to return a nonzero exit code if tables/columns are missing.

For a fresh, integrity-verified SQLite snapshot with a SHA-256 checksum and record-count inventory:

```powershell
.\\.venv\\Scripts\\python.exe scripts/database_health.py --backup --schema
```

Both the `.db` backup and its `.json` inventory stay in ignored `backups/`. Keep backups off GitHub. An actual restore must be planned and checked independently; a backup alone does not guarantee that recovery was practiced.

The Windows safe updater already makes a separate online database backup before pulling code. It now also runs the read-only integrity and schema audit before starting UniTrack. **No migrations are executed automatically.** Do not manually add columns or stamp an Alembic revision on an existing database until its schema has been audited and a tested migration baseline is available. For production PostgreSQL, use its managed backup/restore process rather than this SQLite-only script.

### Safe database backup

```powershell
python scripts/backup_sqlite.py
```

This writes a timestamped, integrity-checked copy to `backups/` (ignored by Git), without replacing the live database. PostgreSQL production databases need managed database backups and restore drills. Never run `git stash pop` without reviewing the stashed files when local database changes are involved.

### Security hardening (November 2026)

UniTrack now requires at least 8 characters for **new** passwords (15+ recommended, especially for administrators). Existing
users are **not** automatically locked out because their old hashes are still
verified by Werkzeug. Temporary passwords assigned by an administrator
require replacement before dashboard access. Successful password changes
invalidate other authenticated sessions; existing old-release sessions may
also need to sign in again.

All browser form changes need a CSRF token, and authenticated JSON mutations
require the current session token in the `X-CSRF-Token` header. JSON API
`POST /auth/login` returns `csrf_token`; the same token is available from
`GET /auth/me` once logged in. Signed session cookies have a shorter lifetime,
and hosted services use secure cookies and proxy-aware client-IP throttling.

**Administrator two-factor authentication:** Visit the administrator's
configuration page and choose *Configurar verificación en dos pasos (2FA)*.
Enroll with an authenticator app supporting six-digit TOTP codes. Keep the
eight one-use recovery codes in a safe location **outside UniTrack**. They are
only shown once and are never saved in plaintext; TOTP secrets are encrypted
before database storage. On the next login, administrators with MFA enabled
must enter an authenticator code or an unused recovery code. Production mode
requires MFA; hosted Render services with a persistent `SECRET_KEY` also
require MFA by default. Never put a TOTP seed or recovery code into GitHub.

**Production configuration:**

- Set a persistent, randomly generated `SECRET_KEY` of at least 32 characters
  through the hosting provider's secret environment settings. Rotating it will
  expire sessions, reset links and the ability to decrypt previously stored
  MFA secrets; retain protected recovery arrangements.
- Set `UNITRACK_ENV=production` and `APP_BASE_URL` to the real HTTPS URL.
  Use `UNITRACK_REQUIRE_ADMIN_MFA=true` to enforce administrator enrollment.
- Set `DATABASE_URL` to a **durable** PostgreSQL database with managed
  backups and verify a restore before onboarding real student data.
  A local `unitrack.db` on Render's temporary filesystem is **not**
  reliable production storage. Configure separate private file storage
  for profile photographs; the local `private_uploads` folder on a
  temporary cloud instance is also not durable.
- Run the GitHub Actions *UniTrack security audit* whenever dependencies
  change. The recurring Monday scan uses `pip-audit` to detect known
  vulnerable libraries and checks for accidentally committed databases,
  secrets and account photographs.

**Remaining limitations:** Security cannot be guaranteed by source inspection
or passing automated tests. Validate database durability, actual environment
variables, HTTPS and proxy behavior in deployment, and commission an
authorized security assessment before storing real student data. Alembic
migrations must be planned and rehearsed separately before changing existing
database tables; only local bootstrap mode calls `db.create_all()`; managed mode verifies existing schema.

### Public contact and error reports

The landing page at `/#contacto` contains a functional bilingual contact form. Visitors can submit **general questions, support requests, bug reports and suggestions** without signing in. Submissions are validated, protected by session CSRF and a per-IP request limit, and stored in the `contact_messages` database table. Do not submit passwords or private QR tokens.

Administrators can review and filter saved requests at **`/admin/contact-messages`** and mark them as reviewed. Other roles and anonymous visitors cannot access the inbox. Forms do not send messages to other public visitors.

If `MAIL_USERNAME` and `MAIL_PASSWORD` are configured, UniTrack **also attempts an email notification** to `CONTACT_NOTIFY_EMAIL` (default: `MAIL_USERNAME`) after storing the message. A mail delivery failure is logged and does not discard the saved report. No password or recipient address should be committed to Git. The form works without an email account, but reports must then be read in the admin inbox.

**Hosting warning:** Without `DATABASE_URL` pointing to persistent storage (such as PostgreSQL), local SQLite reports on hosts with ephemeral disks, including Render free web services, can be lost when the service restarts or redeploys. The hosted application now uses managed PostgreSQL. The optional contact-notification SMTP configuration gate remains separate from the Brevo recovery fix. Do not claim a report has been emailed unless the mail service confirms delivery. The current receipt confirms the database write only.

### Current university digital ID and QR access (November 2026)

- **Primary mission:** improve preventive campus security and provide printable digital identification promptly for authorized students, professors and staff while physical cards may still be pending.
- **Registration is restricted:** an administrator creates an expiring, role-specific, single-use validation code; new accounts cannot be registered without a valid matching code. Verify the applicant's institutional affiliation **before issuing** that code.
- **Stable permanent IDs:** `/credentials/card` shows a signed personal QR that remains the same on refresh and can be printed or saved as PDF. Administratively approved replacement revokes the old QR. See `app/services/permanent_credential_service.py`.
- **Authorized scans:** administrators, teachers and staff can record physical check-in/check-out with camera or supported manual code; `app/static/js/qr-camera.js` uses browser camera capture and the bundled jsQR decoder. Camera permission generally requires HTTPS or localhost. Records are shown in campus access history.
- **Historical five-minute tokens are a separate compatibility flow:** `app/services/scan_token_service.py` contains temporary QR behavior. Do **not** describe the current permanent university ID as a QR that expires every five minutes.
- **Visitors:** administrators create or authorize temporary passes with defined expiry and revocation; test valid, expired and revoked scenarios before production use.
- **Communications:** administrators publish role-targeted notices; users can send authenticated issue reports and maintain private conversations with administrators.
- **No academic class attendance in current active scope:** class schedules, grading, academic presence and Present/Late/Absent are not current operating features; historical data and compatibility routes may remain in the codebase to prevent destructive migrations.
- **Physical security limitation:** a signed QR supports an operator's identity check but does not detect dangerous items, operate gates or replace security personnel. Browser forms use CSRF protection; privileged actions must remain server-authorized.

### Automated tests

```powershell
python -m unittest discover -s tests -v
```

GitHub Actions runs the isolated tests on `main` and pull requests. Still perform manual end-to-end tests for each role, database persistence, phone camera compatibility, email delivery, security permissions, and real campus network deployment before release.

## Automated testing and verification

- [Testing guide, PowerShell commands and regression source code](docs/testing/README.md)
- [29 November 2026 Windows test results — 84/84 and CI verification](docs/testing/2026-11-29-windows-verification.md)


## Immutable account roles — approved security policy

Existing account roles are immutable for all application users, including administrators. The legacy role-change route rejects requests, profile editing rejects explicit role-change fields, and ordinary ORM attribute updates are guarded. When institutional responsibilities change, deactivate the obsolete account and register a new authorized account. Issued credentials and protected history prevent physical deletion; existing deactivation remains reversible. Direct database writes and bulk updates bypassing attribute events are outside this guard.

Local branch verification: 86/86 tests passed (39.925 s); PR CI passed and merged. [Policy and test source/results](docs/testing/2026-11-29-immutable-roles.md). The 84-test report above is historical.

## Cross-platform verification and integration — 29 November 2026

[Pull request #3](https://github.com/Peyman-mxli/unitrack/pull/3) passed all checks at revision `830a899`: [Linux](https://github.com/Peyman-mxli/unitrack/actions/runs/46263620897/job/141348573032) ran 86 tests in 16.821 s; [Windows updater](https://github.com/Peyman-mxli/unitrack/actions/runs/46263620897/job/141348573195) ran 86 tests in 50.496 s and two additional 84-test runs (48.117 s, 47.652 s), all OK. [Security audit](https://github.com/Peyman-mxli/unitrack/actions/runs/46263620940) succeeded. Merged into main at [028cc59](https://github.com/Peyman-mxli/unitrack/commit/028cc59e416aa07aec0a676aba854901c15a27dc). Local Windows previously passed 86/86 in 39.925 s. UT-001 is resolved under the approved application-level immutable-role policy. Direct database/bulk writes, reversible deactivation, distinct registration identifiers, temporary visitor-pass retirement and privileged provisioning remain limitations/follow-up concerns. Post-merge workflow results are not yet recorded.


## UT-004 — Atomic visitor approval, resolved and merged

At [55add52](https://github.com/Peyman-mxli/unitrack/commit/55add521330012c4669e480302ff343a74de5d75), visitor request review claims a pending request before pass issuance and commits pass, status and reviewer metadata together. The original regression failed in 2.238 s (one orphaned pass); all three corrected regressions passed in 2.422 s, and the full Windows suite passed 89/89 in 39.034 s. No database migration was required. I verified all PR checks at `2e0b5d8`: [Linux integration](https://github.com/Peyman-mxli/unitrack/actions/runs/46265104102/job/141353250039) 89/89 in 28.142 s; [Windows updater](https://github.com/Peyman-mxli/unitrack/actions/runs/46265104102/job/141353250193) 89/89 in 33.677 s and two pre-merge main synchronization/recovery runs (86/86 in 30.454 s and 29.714 s). The Windows PowerShell 5.1 updater, new-laptop synchronization and locked-folder recovery steps passed. [Security audit](https://github.com/Peyman-mxli/unitrack/actions/runs/46265104092) passed both dependency and committed database/secret-file checks. I merged [PR #4](https://github.com/Peyman-mxli/unitrack/pull/4) into main at [6e8b8e0](https://github.com/Peyman-mxli/unitrack/commit/6e8b8e07770c36780f3fcee12450c64e6def61b3). Post-merge CI is not yet verified; historical partial passes, concurrent deactivation and other database engines remain outside the verified scope. Historical partial passes and other database engines are not verified.

[Implementation, test code and results](docs/testing/2026-11-29-atomic-visitor-approval.md).


## UT-003 — Verified concurrency correction, resolved and merged

I reproduced duplicate open visits for permanent university credentials and visitor passes (both original tests failed in 2.653 s, with two HTTP 200 responses and two rows per credential instead of one). At [b5533c9](https://github.com/Peyman-mxli/unitrack/commit/b5533c9f20fba61c786f8ae16f29856cee67d2bc), I serialized scan state transitions using transaction-scoped writes on the member/pass row, refreshed visit state, made checkout conditional on an open record, and preserved the two-second duplicate window using the request arrival timestamp. Corrected local Windows regressions passed 4/4 in 14.904 s; the full isolated SQLite integration suite passed 93/93 in 52.582 s at `af0cd8b` (documentation-only changes after the fix). I verified all PR checks at `a404cbb`: [Linux integration](https://github.com/Peyman-mxli/unitrack/actions/runs/46271118343/job/141372023027) 93/93 in 38.746 s; [Windows updater](https://github.com/Peyman-mxli/unitrack/actions/runs/46271118343/job/141372023148) 93/93 in 56.249 s, plus two pre-merge main synchronization/recovery runs (89/89 in 42.508 s and 42.326 s). The PowerShell 5.1 updater, new-laptop synchronization and locked-folder recovery passed. [Security audit](https://github.com/Peyman-mxli/unitrack/actions/runs/46271118425) passed both dependency and committed database/secret-file checks; pip-audit reported no known vulnerabilities. I merged [PR #5](https://github.com/Peyman-mxli/unitrack/pull/5) into main at [52903aa](https://github.com/Peyman-mxli/unitrack/commit/52903aa4d6a214a434debc6fcfccd6da779a1ded). Post-merge CI is not yet verified. No schema migration or historical record cleanup was performed. Database-level uniqueness, legacy credential concurrency, other database engines and races with credential replacement/revocation/deactivation remain unverified.

[Actual implementation, test source and results](docs/testing/2026-11-29-concurrent-access-scans.md).


## UT-005 — Verified authentication concurrency correction, resolved and merged

I reproduced four authentication concurrency defects: conflicting initial security-state creation, lost failed-login increments, duplicate lock notification calls, and an IP limiter race admitting a request beyond its configured capacity. The account correction is [bbd1916](https://github.com/Peyman-mxli/unitrack/commit/bbd191613e24e3e79b42874c4a1b3f2c8baebb7b); the rate limiter correction is [1b06db8](https://github.com/Peyman-mxli/unitrack/commit/1b06db8eb1a813f8e4e57127f067ba9e9e914f8f). I serialize per-account state updates and one-use unlocks, revalidate successful password checks before clearing counters, and reserve rate-limited requests transactionally before processing them. Existing thresholds, windows and CSRF ordering remain unchanged. Actual Windows SQLite results: original account tests 2 failures and 1 error in 3.108 s; corrected account tests 6/6 in 6.777 s; intermediate full suite 99/99 in 57.152 s; original IP test 1 failure in 2.322 s; combined targeted tests 9/9 in 10.158 s; combined full suite 102/102 in 59.634 s. I verified PR CI at `1893b7d`: [Linux integration](https://github.com/Peyman-mxli/unitrack/actions/runs/46276612506/job/141389174674) 102/102 in 37.247 s; [Windows updater](https://github.com/Peyman-mxli/unitrack/actions/runs/46276612506/job/141389175009) 102/102 in 69.226 s plus two pre-merge main synchronization/recovery runs (93/93 in 61.317 s and 56.993 s). PowerShell 5.1 updater, new-laptop synchronization and locked-folder recovery passed. [Security audit](https://github.com/Peyman-mxli/unitrack/actions/runs/46276612487) passed dependency and committed database/secret-file checks; pip-audit reported no known vulnerabilities. I merged [PR #6](https://github.com/Peyman-mxli/unitrack/pull/6) into main at [75529ca](https://github.com/Peyman-mxli/unitrack/commit/75529cae4c411818aabc4e4819330b8be524b5a5). Post-merge CI has not yet been verified. No schema migration is required. PostgreSQL locking and isolation behavior, production contention, and real SMTP delivery remain unverified.

[Implementation, regression test source and actual results](docs/testing/2026-11-29-authentication-concurrency.md).


## UT-006 — Full local deployment security verification

I reproduced four hosted/production startup-policy failures (4 failures in 2.166 s at [c5d9cd6](https://github.com/Peyman-mxli/unitrack/commit/c5d9cd6f2cb600a6bcc0107bc5e8ec5fd8b4679d)): missing and short hosted secrets were accepted, and simulated hosted and production configurations allowed administrator MFA to be disabled. In [cb02bc7](https://github.com/Peyman-mxli/unitrack/commit/cb02bc76745a3f9c66b59e332ff3873d3adec9a6), I enforced an explicit persistent secret (32-character minimum excluding surrounding whitespace for validation), mandatory administrator MFA, secure HttpOnly SameSite=Lax session and remember cookies, operator-only scanning, and disabled local self-scanning and debug in hosted/production modes. I retained the exact existing configured key and local private key fallback. Actual Windows results: eight targeted regressions passed in 3.611 s; full integration suite passed 110/110 in 63.588 s. Synthetic key continuity across application instances was tested. No migration or key rotation is included. PR CI and private deployment readiness remain pending. Actual Render settings, live credential continuity and operational recovery are unverified.

[Implementation, regression tests and actual results](docs/testing/2026-11-30-hosted-secret-mfa.md).
