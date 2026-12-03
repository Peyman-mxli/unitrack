# Lesson 26 — Deployment and production security

[Course index](README.md) | [Source file](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/config.py)

## Current deployment — December 1, 2026

[Online architecture and technology decisions](../deployment/ONLINE-ARCHITECTURE.md) records the actual Render/Supabase/Brevo migration, last verified live application release, local mkcert HTTPS and remaining acceptance gates. The historical UT-006 findings below refer to their original test date. Use production mode, restricted managed PostgreSQL, private Storage, Brevo HTTPS mail and mandatory administrator MFA. Do not deploy merely because a local page works. Free hosting is not high availability; verify backup restores, mail delivery and authorized physical acceptance.

## Learning objectives
Understand the technology, trace its implementation and security implications, and practice safely.

UniTrack runs locally with Python 3.11, Flask and SQLite; the repository documents a Render deployment and includes Gunicorn and PostgreSQL dependencies. The December 1 deployment and verified migration are recorded in the linked current architecture guide; availability and restore capability still require operational checks. A production deployment requires HTTPS, a persistent secret, controlled database connection, private durable photo storage, monitored backups and role/MFA enforcement.

### Local setup
In Windows PowerShell, open the existing project directory or clone into a separate directory. Run py -3.11 -m venv .venv if needed, then .\.venv\Scripts\python.exe -m pip install -r requirements.txt and .\.venv\Scripts\python.exe run.py. Open http://127.0.0.1:5000. Set actual private environment variables per .env.example; never publish them. Stop Flask before maintenance. The repository provides scripts/sync_latest.ps1, safe_update.ps1, backup_sqlite.py and database_health.py. Back up data before changes and test restoration.

### Production checklist
Use a production WSGI server and trusted reverse proxy with HTTPS. Disable debug and local self-scanning; enforce authorized operators and appropriate administrator MFA. Confirm secure cookies, rate limits, access control, secret persistence and Brevo HTTPS mail delivery (SMTP is a local development option). Store data centrally when multiple machines need the same records; Git does not synchronize private data. Test concurrent scans, QR copying risks, account recovery, private photo access, timezone handling and disaster recovery. Define privacy/retention procedures. Rotating a secret affects sessions, QR signatures and encrypted MFA material: plan migration rather than changing it casually.

### Practice
Inspect config.py and deployment settings without revealing secrets. In a disposable staging environment verify HTTPS, cookies, MFA, operator restrictions and restart persistence. Restore a test backup. Do not run destructive reset scripts against real data.

### Check your understanding
Q: Why not Flask debug mode in production? A: It is a development tool, not a hardened public service.
Q: Why keep a stable secret? A: Signed and encrypted data depend on it.
Q: Does hosted PostgreSQL alone guarantee backups? A: No.

## Actual source excerpt
From `config.py`, lines 90–102 at the reviewed revision. Excerpt may require surrounding code.

```python
    SESSION_COOKIE_HTTPONLY = True
    SESSION_COOKIE_SAMESITE = "Lax"
    SESSION_COOKIE_SECURE = (os.environ.get("UNITRACK_ENV", "").lower() == "production" or IS_HOSTED)
    REMEMBER_COOKIE_HTTPONLY = True
    REMEMBER_COOKIE_SAMESITE = "Lax"
    REMEMBER_COOKIE_SECURE = SESSION_COOKIE_SECURE
    REMEMBER_COOKIE_DURATION = timedelta(days=7)
    PERMANENT_SESSION_LIFETIME = timedelta(hours=12)
    SESSION_REFRESH_EACH_REQUEST = False

    # Flask debug mode for development.
    DEBUG = os.environ.get("FLASK_DEBUG", "False").lower() == "true"

```

## Further study
- [Flask documentation](https://flask.palletsprojects.com/)
- [OWASP Cheat Sheet Series](https://cheatsheetseries.owasp.org/)
- [GitHub Actions documentation](https://docs.github.com/en/actions)

[Return to course index](README.md)

## UT-006 — Deployment policy and key continuity (local full verification passed)

Hosted and production startup now require an explicitly configured persistent SECRET_KEY with the existing 32-character minimum (excluding surrounding whitespace for validation), and enforce administrator MFA, secure session and remember cookies, operator-only scans and disabled debug. An MFA opt-out cannot weaken a hosted/production startup. Local development continues to reuse its private key file. The minimum length cannot prove entropy or persistent hosting configuration. Preserve the exact existing valid key; do not rotate it without a separate recovery plan. If a deployment previously relied on a generated local key or has a weak/missing key, review privately before deploying because startup will fail closed. See [UT-006 investigation](../bug-investigation/UT-006-hosted-secret-mfa.md). All eight corrected targeted tests passed locally in 3.611 s. Full integration tests passed 110/110 in 63.588 s; PR CI and actual hosted configuration remain unverified.


## UT-006 — Full local deployment security verification

I reproduced four hosted/production startup-policy failures (4 failures in 2.166 s at [c5d9cd6](https://github.com/Peyman-mxli/unitrack/commit/c5d9cd6f2cb600a6bcc0107bc5e8ec5fd8b4679d)): missing and short hosted secrets were accepted, and simulated hosted and production configurations allowed administrator MFA to be disabled. In [cb02bc7](https://github.com/Peyman-mxli/unitrack/commit/cb02bc76745a3f9c66b59e332ff3873d3adec9a6), I enforced an explicit persistent secret (32-character minimum excluding surrounding whitespace for validation), mandatory administrator MFA, secure HttpOnly SameSite=Lax session and remember cookies, operator-only scanning, and disabled local self-scanning and debug in hosted/production modes. I retained the exact existing configured key and local private key fallback. Actual Windows results: eight targeted regressions passed in 3.611 s; full integration suite passed 110/110 in 63.588 s. Synthetic key continuity across application instances was tested. No migration or key rotation is included. PR CI and private deployment readiness remain pending. Actual Render settings, live credential continuity and operational recovery are unverified.

[Implementation, regression tests and actual results](../testing/2026-11-30-hosted-secret-mfa.md).

Before merging or deploying, privately verify whether a live service tracks main and automatically deploys it; if it does, establish a safe deployment window. Confirm the currently used key is already supplied as SECRET_KEY, is high entropy and satisfies the minimum, and can be preserved exactly across restarts. If any condition is unknown or false, stop and plan recovery; do not replace a key just to pass validation. Ensure administrators can enroll/use MFA and verify recoverable backups of data and required key material. Do not paste secrets, authenticator seeds, recovery codes, or private database records into GitHub or chat. The available Render connector has no read-only environment-variable listing or key-strength verification action, so actual configuration readiness is not established here.


## Latest deployment checkpoint

Render reports e4c4806 Live (PR #20, deployment dep-dc8hmrvlot8c73aquhq0). The branded MFA page was visually confirmed on both localhost and the hosted site. Auto-deploy remains disabled; a GitHub merge alone does not update the running service. [Release evidence](../testing/ADMIN-MFA-BRANDING.md). The anonymous/role and incomplete-MFA production acceptance checks remain separate.
