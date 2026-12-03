# Lesson 10 — Login and password security

[Course index](README.md) | [Source file](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/utils/security.py)

## Learning objectives
Understand the technology, trace its implementation and security implications, and practice safely.

UniTrack stores salted scrypt password hashes, not plaintext or reversibly encrypted passwords. Werkzeug generates and checks hashes. The configured scrypt parameters are N=32768, r=8 and p=1. Salt makes identical passwords produce different stored hashes; the memory and computation cost makes offline guessing more expensive. Hashes still need protection and strong passwords.

### Account login workflow
auth_routes.authenticate_user resolves the submitted identity, checks account status and lock state, verifies the password and updates login security. Successful password authentication establishes Flask-Login state; hosted/production administrators must complete MFA before protected administrator pages. The current password policy allows 8–1024 characters, rejects blank or predictable passwords and checks certain account identifiers. Long unique passphrases are preferable. password_history stores previous hashes and compares candidate passwords with Werkzeug, not by comparing newly salted hash strings. Old passwords from before feature introduction are not recoverable.

account_security_service.py defines MAX_FAILED_LOGINS=5, LOGIN_LOCK_MINUTES=5 and EMAIL_UNLOCK_MINUTES=15. The fifth failed attempt locks the account and generates a random unlock token; only its SHA-256 digest is stored. The actual unlock requires POST approval; a GET link preview must not unlock. Email delivery requires configured SMTP. Password reset is implemented separately in password_reset_service.py.

### Practice
Use a disposable account. Generate two hashes of the same fake password and verify both with check_password_hash. Change the password, try reuse, then test five failed attempts and subsequent recovery. Do not lock real accounts. Check generic error behavior and transactional mail delivery separately; hosted recovery uses Brevo HTTPS, with SMTP retained for local development. See [Brevo setup](../deployment/BREVO-UNITRACK-EMAIL-SETUP.md).

### Check your understanding
Q: Hashing vs encryption? A: Password hashes are not designed to be reversed; encryption is reversible with a key.
Q: Why verify each previous salted hash? A: The same password can have different hashes.
Q: Is lockout proof of complete brute-force protection? A: No; rate limiting, monitoring and availability controls also matter.

## Actual source excerpt
From `app/utils/security.py`, lines 10–37 at the reviewed revision. Excerpt may require surrounding code.

```python
def hash_password(password: str) -> str:
    """
    Convert plain password into hashed version.
    """

    if not password:
        raise ValueError("Password is required")

    # Passwords are byte-exact secrets. Trimming silently changes the password
    # and can make some passwords impossible to use after an upgrade.
    if not isinstance(password, str):
        raise ValueError("Password must be text")

    return generate_password_hash(password, method="scrypt:32768:8:1")


def verify_password(hash_value: str, password: str) -> bool:
    """
    Check if entered password matches stored hash.
    """

    if not hash_value or not password:
        return False

    try:
        return check_password_hash(hash_value, str(password))
    except Exception:
        return False
```

## Further study
- [Python documentation](https://docs.python.org/3/)
- [Flask documentation](https://flask.palletsprojects.com/)
- [OWASP Cheat Sheet Series](https://cheatsheetseries.owasp.org/)

[Return to course index](README.md)


## UT-005 — Verified authentication concurrency correction, resolved and merged

I reproduced four authentication concurrency defects: conflicting initial security-state creation, lost failed-login increments, duplicate lock notification calls, and an IP limiter race admitting a request beyond its configured capacity. The account correction is [bbd1916](https://github.com/Peyman-mxli/unitrack/commit/bbd191613e24e3e79b42874c4a1b3f2c8baebb7b); the rate limiter correction is [1b06db8](https://github.com/Peyman-mxli/unitrack/commit/1b06db8eb1a813f8e4e57127f067ba9e9e914f8f). I serialize per-account state updates and one-use unlocks, revalidate successful password checks before clearing counters, and reserve rate-limited requests transactionally before processing them. Existing thresholds, windows and CSRF ordering remain unchanged. Actual Windows SQLite results: original account tests 2 failures and 1 error in 3.108 s; corrected account tests 6/6 in 6.777 s; intermediate full suite 99/99 in 57.152 s; original IP test 1 failure in 2.322 s; combined targeted tests 9/9 in 10.158 s; combined full suite 102/102 in 59.634 s. I verified PR CI at `1893b7d`: [Linux integration](https://github.com/Peyman-mxli/unitrack/actions/runs/46276612506/job/141389174674) 102/102 in 37.247 s; [Windows updater](https://github.com/Peyman-mxli/unitrack/actions/runs/46276612506/job/141389175009) 102/102 in 69.226 s plus two pre-merge main synchronization/recovery runs (93/93 in 61.317 s and 56.993 s). PowerShell 5.1 updater, new-laptop synchronization and locked-folder recovery passed. [Security audit](https://github.com/Peyman-mxli/unitrack/actions/runs/46276612487) passed dependency and committed database/secret-file checks; pip-audit reported no known vulnerabilities. I merged [PR #6](https://github.com/Peyman-mxli/unitrack/pull/6) into main at [75529ca](https://github.com/Peyman-mxli/unitrack/commit/75529cae4c411818aabc4e4819330b8be524b5a5). Post-merge CI has not yet been verified. No schema migration is required. PostgreSQL locking and isolation behavior, production contention, and real SMTP delivery remain unverified.

[Implementation, regression test source and actual results](../testing/2026-11-29-authentication-concurrency.md).
