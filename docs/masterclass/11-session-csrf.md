# Lesson 11 — Session management and CSRF

[Course index](README.md) | [Source file](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/utils/session_security.py)

## Learning objectives
Understand the technology, trace its implementation and security implications, and practice safely.

HTTP is stateless. Flask-Login and Flask sessions associate requests with an authenticated user. The session tag binds the user ID and current password hash to an HMAC-SHA256 computed with the server's SECRET_KEY. bind_authenticated_session stores the tag. is_current_password_session compares it using hmac.compare_digest. Password changes therefore invalidate tags associated with older hashes.

### Cookies and requests
HttpOnly restricts ordinary JavaScript access to cookies; SameSite=Lax restricts some cross-site sends; Secure restricts cookies to HTTPS and is enabled conditionally in hosted/production configuration. The permanent session lifetime is 12 hours; the remember-cookie duration is seven days. These settings reduce risk but do not protect against every XSS or CSRF scenario.

CSRF is an unwanted state-changing request sent from another origin using a victim's authenticated browser. Inspect app/__init__.py request hooks and templates to see the actual token handling. State-changing requests need the applicable CSRF check, including authenticated JSON requests; passive QR GET requests must not create access logs. An illustrative form has a hidden csrf_token field whose value comes from the server. Never treat SameSite alone as a full defense.

### Practice
With two local test browsers signed into the same account, change its password and check the other session is invalidated. Inspect cookie flags without copying cookie contents. Use the test client to compare an authenticated mutation with and without its required CSRF token. Test only your own local application.

### Check your understanding
Q: Why HMAC instead of an unkeyed hash for session binding? A: It authenticates the tag with a server secret.
Q: Why should GET not change state? A: Browsers and automated previews may perform GET without user intent.
Q: What is CSRF? A: An unintended authenticated request induced by another site.

## Actual source excerpt
From `app/utils/session_security.py`, lines 8–22 at the reviewed revision. Excerpt may require surrounding code.

```python
def password_session_tag(user):
    secret = current_app.config["SECRET_KEY"]
    message = f"unitrack-session-v1:{user.id}:{user.password_hash}".encode("utf-8")
    return hmac.new(str(secret).encode("utf-8"), message, hashlib.sha256).hexdigest()


def bind_authenticated_session(user):
    """Call immediately after a successful login or password change."""
    session["password_session_tag"] = password_session_tag(user)


def is_current_password_session(user):
    supplied = session.get("password_session_tag")
    return bool(supplied) and hmac.compare_digest(str(supplied), password_session_tag(user))

```

## Further study
- [Python documentation](https://docs.python.org/3/)
- [Flask documentation](https://flask.palletsprojects.com/)
- [OWASP Cheat Sheet Series](https://cheatsheetseries.owasp.org/)

[Return to course index](README.md)


## UT-005 — Verified authentication concurrency correction, resolved and merged

I reproduced four authentication concurrency defects: conflicting initial security-state creation, lost failed-login increments, duplicate lock notification calls, and an IP limiter race admitting a request beyond its configured capacity. The account correction is [bbd1916](https://github.com/Peyman-mxli/unitrack/commit/bbd191613e24e3e79b42874c4a1b3f2c8baebb7b); the rate limiter correction is [1b06db8](https://github.com/Peyman-mxli/unitrack/commit/1b06db8eb1a813f8e4e57127f067ba9e9e914f8f). I serialize per-account state updates and one-use unlocks, revalidate successful password checks before clearing counters, and reserve rate-limited requests transactionally before processing them. Existing thresholds, windows and CSRF ordering remain unchanged. Actual Windows SQLite results: original account tests 2 failures and 1 error in 3.108 s; corrected account tests 6/6 in 6.777 s; intermediate full suite 99/99 in 57.152 s; original IP test 1 failure in 2.322 s; combined targeted tests 9/9 in 10.158 s; combined full suite 102/102 in 59.634 s. I verified PR CI at `1893b7d`: [Linux integration](https://github.com/Peyman-mxli/unitrack/actions/runs/46276612506/job/141389174674) 102/102 in 37.247 s; [Windows updater](https://github.com/Peyman-mxli/unitrack/actions/runs/46276612506/job/141389175009) 102/102 in 69.226 s plus two pre-merge main synchronization/recovery runs (93/93 in 61.317 s and 56.993 s). PowerShell 5.1 updater, new-laptop synchronization and locked-folder recovery passed. [Security audit](https://github.com/Peyman-mxli/unitrack/actions/runs/46276612487) passed dependency and committed database/secret-file checks; pip-audit reported no known vulnerabilities. I merged [PR #6](https://github.com/Peyman-mxli/unitrack/pull/6) into main at [75529ca](https://github.com/Peyman-mxli/unitrack/commit/75529cae4c411818aabc4e4819330b8be524b5a5). Post-merge CI has not yet been verified. No schema migration is required. PostgreSQL locking and isolation behavior, production contention, and real SMTP delivery remain unverified.

[Implementation, regression test source and actual results](../testing/2026-11-29-authentication-concurrency.md).


## UT-006 — Full local deployment security verification

I reproduced four hosted/production startup-policy failures (4 failures in 2.166 s at [c5d9cd6](https://github.com/Peyman-mxli/unitrack/commit/c5d9cd6f2cb600a6bcc0107bc5e8ec5fd8b4679d)): missing and short hosted secrets were accepted, and simulated hosted and production configurations allowed administrator MFA to be disabled. In [cb02bc7](https://github.com/Peyman-mxli/unitrack/commit/cb02bc76745a3f9c66b59e332ff3873d3adec9a6), I enforced an explicit persistent secret (32-character minimum excluding surrounding whitespace for validation), mandatory administrator MFA, secure HttpOnly SameSite=Lax session and remember cookies, operator-only scanning, and disabled local self-scanning and debug in hosted/production modes. I retained the exact existing configured key and local private key fallback. Actual Windows results: eight targeted regressions passed in 3.611 s; full integration suite passed 110/110 in 63.588 s. Synthetic key continuity across application instances was tested. No migration or key rotation is included. PR CI and private deployment readiness remain pending. Actual Render settings, live credential continuity and operational recovery are unverified.

[Implementation, regression tests and actual results](../testing/2026-11-30-hosted-secret-mfa.md).
