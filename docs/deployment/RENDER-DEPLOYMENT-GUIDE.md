# UniTrack — Render deployment and operations guide

**Author:** Peyman Miyandashti — UniTrack developer  
**Recorded:** 30 November 2026  
**Scope:** Standalone operational tutorial and deployment evidence for the UniTrack Flask application.

[Project home](../../README.md) | [Engineering Masterclass](../masterclass/README.md) | [Lesson 26 — Deployment and production security](../masterclass/26-deployment-production-security.md)

## 1. Official links and observed deployment

- **Open UniTrack online:** [https://unitrack-c0zt.onrender.com](https://unitrack-c0zt.onrender.com)
- [Source code on GitHub](https://github.com/Peyman-mxli/unitrack)
- [Render Dashboard](https://dashboard.render.com/)
- [GitHub Actions](https://github.com/Peyman-mxli/unitrack/actions)

I verified the following from my Render dashboard on 30 November 2026:

| Item | Observed value |
|---|---|
| Project | My project |
| Service | unitrack |
| Type | Web Service |
| Runtime | Python 3 |
| Region | Oregon |
| Compute plan | Free |
| Connected repository | Peyman-mxli/unitrack |
| Linked branch | main |
| Live Git revision | [3b03426](https://github.com/Peyman-mxli/unitrack/commit/3b034260ad3487db0de4201e2e8e8b2c3cb487d9) |
| Deployment status | Live |
| Deployment trigger | Auto-Deploy |

The dashboard showed that the UT-005 merge and its subsequent documentation commit were automatically deployed. The GitHub connection already works; reconnecting or creating another service is unnecessary. UT-006 is on a separate investigation branch in [draft PR #7](https://github.com/Peyman-mxli/unitrack/pull/7), not part of this live revision. The observed dashboard does not establish current database persistence, actual environment variable values, live HTTP behavior, or the exact configured build/start commands. The commands below are recommended from the repository's real entry point and dependencies, not a claim that I inspected the current service settings.

## 2. How the system becomes publicly accessible

```mermaid
flowchart TD
    A[Windows development: VS Code and PowerShell] --> B[Commit and push feature branch]
    B --> C[GitHub pull request and CI]
    C --> D[Reviewed merge into main]
    D --> E[Render builds Python dependencies]
    E --> F[Gunicorn serves Flask application]
    F --> G[Public HTTPS onrender.com address]
    F --> H[Database and private photo storage]
```

GitHub stores source code and version history. Render retrieves the linked revision, installs dependencies, runs the web server, and provides a public HTTPS URL. A visitor does not need to install Python or clone the repository. Git does not copy the local database, photos, credentials, environment variables, or private access history.

## 3. Existing service — inspect before changing

1. Sign in to Render.
2. Open My Workspace > My project > Production > unitrack.
3. On Deploys, compare the live commit to GitHub main.
4. Open Settings. Inspect the connected repository, branch, root directory, build command, start command and Auto-Deploy option.
5. Open Environment. Inspect the names of variables privately. Never reveal values in screenshots, logs or a chat.
6. Review the database and storage plan before deploying. Do not delete or recreate the existing service.

For a service that is already connected, leave its settings intact unless a specific problem requires a change. Recommended Auto-Deploy setting for a reviewed release workflow: **After CI Checks Pass**, or **Off** during planned maintenance. Verify the required checks actually run on the linked branch; PR-only tests are not sufficient for this setting. A documentation-only push to main can also trigger a deployment.

## 4. Connecting GitHub from scratch (only for a new or disconnected service)

1. Sign in to Render using an account authorized to deploy the repository.
2. In Account Settings > Account Security > Git Deployment Credentials, add a GitHub credential.
3. Authorize the Render GitHub App to access the required repository, preferably only UniTrack rather than every repository.
4. For an existing disconnected service, open its Settings and review the Git credentials / repository connection before changing it. Reauthorize the integration if required.
5. Only for a genuinely new service, choose New > Web Service, then select the GitHub repository Peyman-mxli/unitrack.
6. Review the configuration table below and enter private environment settings before deploying. Select Free only for a demonstration or test instance. Do not accidentally create duplicate resources or select a paid plan without approval.

| Setting | Recommended for UniTrack |
|---|---|
| Repository | https://github.com/Peyman-mxli/unitrack |
| Branch | main (reviewed releases) |
| Language | Python 3 |
| Root directory | Leave blank; application is at repository root |
| Build command | `pip install -r requirements.txt` |
| Start command | `gunicorn --bind 0.0.0.0:$PORT run:app` |
| Python version | `PYTHON_VERSION=3.11.9` (repository's recorded version; check support before changing a working runtime) |
| Health check path | `/` as a basic public page check; not a database/security health guarantee |
| Instance | Free for a test/demo |
| Auto-Deploy | After CI Checks Pass when appropriate, or Off for controlled releases |

Render supplies PORT. The dollar syntax in the start command is for Render's Linux environment; do not paste that command directly into Windows PowerShell.

### Why the start command is run:app

The actual [run.py](https://github.com/Peyman-mxli/unitrack/blob/3b034260ad3487db0de4201e2e8e8b2c3cb487d9/run.py) contains:

```python
from app import create_app

app = create_app()
```

The first part of run:app refers to the Python module run.py; the second part is its Flask WSGI application object. Gunicorn imports this object and serves HTTP requests on the assigned port. The repository already includes Gunicorn, Flask, SQLAlchemy, PostgreSQL driver and other dependencies in [requirements.txt](https://github.com/Peyman-mxli/unitrack/blob/3b034260ad3487db0de4201e2e8e8b2c3cb487d9/requirements.txt). The separate [runtime.txt](https://github.com/Peyman-mxli/unitrack/blob/3b034260ad3487db0de4201e2e8e8b2c3cb487d9/runtime.txt) records Python 3.11.9; use Render's supported Python version configuration for explicit selection. Do not replace a working start command blindly.

## 5. Environment variables and security

Use the service's Environment page, not committed source files. See [.env.example](../../.env.example) and [config.py](https://github.com/Peyman-mxli/unitrack/blob/3b034260ad3487db0de4201e2e8e8b2c3cb487d9/config.py).

| Variable | Purpose / example |
|---|---|
| UNITRACK_ENV | production |
| FLASK_DEBUG | False |
| UNITRACK_TIMEZONE | America/Tijuana |
| APP_BASE_URL | https://unitrack-c0zt.onrender.com |
| SECRET_KEY | Existing unique, high-entropy persistent secret; private |
| DATABASE_URL | Private connection URL for a persistent PostgreSQL database |
| UNITRACK_INITIAL_ADMIN_PASSWORD | Strong private initial password, only for provisioning when the Admin account does not exist |
| UNITRACK_REQUIRE_ADMIN_MFA | true for a hosted service |
| UNITRACK_ALLOW_LOCAL_SELF_SCAN | false |
| UNITRACK_ALLOW_LEGACY_QR | False unless a documented, authorized migration requires it |
| MAIL_SERVER | smtp.gmail.com if using Gmail SMTP |
| MAIL_PORT | 587 |
| MAIL_USE_TLS | True |
| MAIL_USE_SSL | False when using STARTTLS on 587 |
| MAIL_USERNAME / MAIL_PASSWORD | Private SMTP account and app password |
| MAIL_DEFAULT_SENDER | Authorized sender |
| CONTACT_NOTIFY_EMAIL | Optional authorized administrator notification address |

This table is a proposed configuration, not a dump of actual service settings. SMTP delivery must be tested separately; free hosting network restrictions may prevent SMTP connections. Never set real values in GitHub, commit an actual .env, expose database URLs or publish the secret.

### Secret-key continuity

For a new, empty demonstration installation only, generate a cryptographically random key locally in PowerShell:

```powershell
.\.venv\Scripts\python.exe -c "import secrets; print(secrets.token_urlsafe(48))"
```

Store it directly in the new service's private environment and in a secure backup; do not copy the output into chat, logs or documentation. **Do not use this command to replace an existing service's key.** The key signs sessions, password resets and permanent QR tokens, determines manual credential codes and protects encrypted administrator MFA secrets. Changing it can invalidate working credentials.

UT-006 proposes mandatory hosted/production startup rejection for missing or short secrets and enforced MFA. Before merging that change, verify privately that the existing key meets the minimum (32 characters excluding surrounding whitespace) and can be preserved exactly; length alone does not prove entropy. If the key is unavailable or unsafe, stop and coordinate a recovery/migration plan. Never delete .unitrack-secret or rotate live keys as a shortcut.

### Administrator setup

The [admin seed service](https://github.com/Peyman-mxli/unitrack/blob/3b034260ad3487db0de4201e2e8e8b2c3cb487d9/app/services/admin_seed_service.py) creates Admin only when that username does not already exist and a valid initial password is explicitly configured. It hashes the password and marks the account for a required change. Existing Admin passwords are not reset by redeployment. For a new demo, supply a unique strong initial password privately, sign in, change it, enroll MFA with an authenticator, and store backup codes securely. For an existing service, verify authorized admin access and MFA recovery before deployment. Removing the initial-password variable after successful provisioning is sensible only when the account is safely persistent and the consequences of a redeploy are understood.

## 6. Local Windows development and release workflow

From the existing working directory:

```powershell
cd C:\unitrack-new
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
git status --short
git branch --show-current
git log -1 --oneline
```

To start a new feature from a synchronized main (only with no conflicting work):

```powershell
git switch main
git pull --ff-only origin main
git switch -c feature/example
```

After making and reviewing intended changes:

```powershell
git add -- path/to/changed-file
git diff --cached
git commit -m "Describe the reviewed change"
git push -u origin feature/example
```

Replace the example branch and path with real ones. Open a PR on GitHub, review the diff, run Linux/Windows integration and security CI, verify production readiness and merge only when approved. Never use git add . blindly: this checkout has an intentionally untracked app/static/img/MainPage.png, and private files must stay out of Git.

After a reviewed merge, Render can deploy automatically according to its settings. To update local main:

```powershell
git switch main
git pull --ff-only origin main
```

Local development is separate:

```powershell
.\.venv\Scripts\python.exe run.py
```

Open http://127.0.0.1:5000 locally; the public Render URL is different. Do not run Gunicorn as the Windows local development server.

## 7. Deploying and verifying an approved release

1. Confirm the exact intended GitHub commit and successful checks.
2. Confirm durable data and photo storage, recoverable backups, existing secret continuity, administrator MFA and deployment window.
3. Review Auto-Deploy before merging. If manual deployment is intended, disable automatic deployment with the owner's approval.
4. For auto-deploy, check the Deploys page after the merge; do not trigger a redundant deployment.
5. For a controlled manual deployment, use Manual Deploy > Deploy latest commit after confirming the linked branch and target revision. Do not deploy an unfinished test branch.
6. Inspect build and runtime Logs; confirm the new revision is Live.
7. Open the public URL. Check HTTPS, homepage, favicon, login, authorized test accounts, required password change, MFA, QR/manual codes, role boundaries, private photos, and access history. Use synthetic staging data and authorized credentials only.
8. Record the exact revision, date, results and any limitations. Never show real QR credentials, cookies, passwords or recovery codes in evidence.

The most recent full local suite on the UT-006 investigation branch passed 110 tests in 63.588 seconds. That is local test evidence, not proof that the hosted UT-006 release is deployed or safe.

## 8. Free hosting and data persistence

Render Free web services can spin down after 15 idle minutes; a cold start commonly takes about a minute. The free service filesystem is temporary and cannot attach a persistent disk. Local SQLite files and uploaded photos may be lost on restart, redeployment or spin-down. Render's free PostgreSQL offering currently expires after 30 days. Confirm current plan limits before use.

UniTrack currently defaults to SQLite when DATABASE_URL is absent. The application creates tables at startup, but an empty new database is not a restored old database. Account photos are written under private_uploads/profile_photos in the current implementation. A PostgreSQL connection alone does not persist those image files. Durable private file storage and a tested migration/storage integration are separate requirements; do not claim they have already been implemented.

For academic free demonstrations, use disposable synthetic data. For real student records or campus security, establish persistent authorized storage, encrypted backups, restoration tests, retention and access policies, monitoring and a supported hosting plan. Never upload unitrack.db, photos, secret keys, student information, validation codes or credentials to GitHub. Do not attempt to migrate a live local database or create a new hosting resource without a coordinated plan.

## 9. Troubleshooting

| Symptom | Safe first action |
|---|---|
| Site initially loads slowly | Allow the free service to wake, then inspect Logs if it fails |
| Old interface | Verify the official URL and live Git commit; force-refresh browser |
| GitHub repo missing | Check authorized Git Deployment Credentials and Render GitHub App permissions |
| Build failure | Read first relevant build error; check requirements and Python version |
| Service fails port detection | Check start command and bind to 0.0.0.0:$PORT |
| SECRET_KEY error | Review the existing persistent key privately; do not generate a replacement for a live service |
| Administrator cannot enter dashboard | Verify required password change, MFA enrollment and recovery; do not disable security |
| Users or photos disappear | Stop unnecessary deployments; investigate ephemeral storage and verified backups |
| SMTP fails | Verify credentials, TLS and hosting network support; check delivery logs without exposing secrets |
| Regression after release | Review exact commit and logs; plan rollback and recovery together |

A rollback can restore a previous application release but does not restore a database, deleted photos or lost key material. Render's dashboard rollback disables auto-deploy; confirm this setting before resuming releases. Avoid destructive commands and do not assume a rollback reverses schema or data changes.

## 10. Practice and review

- Q: How do I make UniTrack public? A: Deploy the Flask WSGI application as a Render Web Service from GitHub, then open its HTTPS URL.
- Q: Do I need my computer running? A: No; Render hosts the service independently.
- Q: Why is run:app correct? A: run.py exports the app object created by create_app().
- Q: Why not merge every experimental branch? A: main can trigger a live deployment; review tests and operational readiness first.
- Q: Are GitHub and database synchronization the same? A: No. Code and private application data require different storage and backup workflows.
- Q: Does a 32-character secret prove security? A: No. It needs sufficient randomness and secure persistence as well.
- Q: Is the free instance suitable for real university security? A: Not without durable storage, tested recovery and other operational safeguards; use free hosting for synthetic demonstrations.

## 11. Official documentation

I consulted Render's current documentation for the general platform instructions and limitations:

- [Connect a Git provider](https://render.com/docs/git-provider)
- [Deploy a Flask app](https://render.com/docs/deploy-flask)
- [Web services](https://render.com/docs/web-services)
- [Python version](https://render.com/docs/python-version)
- [Environment variables and secrets](https://render.com/docs/configure-environment-variables)
- [Deploys and automatic deployment](https://render.com/docs/deploys)
- [After CI Checks Pass](https://render.com/changelog/skip-auto-deploying-if-ci-checks-fail)
- [Free plan limitations](https://render.com/docs/free)
- [Rollbacks](https://render.com/docs/rollbacks)

This guide documents the observed service and a reproducible recommended workflow. It does not authorize changes to any existing Render settings, create paid resources, merge UT-006 or verify private deployment readiness. No secrets are included.


## Companion database and storage masterclass

[Supabase Masterclass — Persistent PostgreSQL and private storage for UniTrack](SUPABASE-UNITRACK-MASTERCLASS.md) explains database connection choices, secure Flask/SQLAlchemy integration, migration safeguards, private photo storage and acceptance tests. The integration has not yet been deployed.
