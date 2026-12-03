# Lesson 13 — Administrator multi-factor authentication

[Course index](README.md) | [Source file](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/services/admin_mfa_service.py)

## Learning objectives
Understand the technology, trace its implementation and security implications, and practice safely.

TOTP (Time-Based One-Time Password) adds possession of an authenticator to the password factor. UniTrack implements an RFC 6238-compatible six-digit code with a 30-second counter. A random 20-byte secret is Base32-encoded and provisioned to the user's authenticator. The server derives a Fernet key from SECRET_KEY to encrypt the shared secret at rest.

### Code walkthrough
current_totp decodes Base32, packs the counter as an unsigned 64-bit big-endian integer, computes HMAC-SHA1, uses dynamic truncation and reduces the result modulo one million. Formatting with 06d preserves leading zeros. verify_totp checks six ASCII digits, accepts a narrow adjacent-counter window for clock skew, and rejects counters at or before the last accepted counter. Recovery codes are one-time alternatives and stored using hashes. Auth routes manage setup and verification; configuration controls MFA enforcement.

Password hashes and MFA secret encryption solve different problems. TOTP requires the server to recover the shared secret; password verification does not require recovering the original password.

### Practice
Use a disposable administrator, enroll a test authenticator and verify a current code. Check rejection of a reused or invalid code and test one recovery code. Never share provisioning QR images or recovery codes. Review RFC 6238 at https://www.rfc-editor.org/rfc/rfc6238.

### Check your understanding
Q: Why encrypt the TOTP secret? A: The server must recover it to generate expected codes.
Q: Why store the last counter? A: To reduce replay of accepted codes.
Q: Is MFA mandatory in every environment? A: Hosted/production administrator MFA is mandatory; ordinary isolated development may configure it differently.

## Actual source excerpt
From `app/services/admin_mfa_service.py`, lines 42–60 at the reviewed revision. Excerpt may require surrounding code.

```python
def current_totp(secret, counter):
    data = base64.b32decode(secret.upper() + "=" * (-len(secret) % 8))
    digest = hmac.new(data, struct.pack(">Q", counter), hashlib.sha1).digest()
    offset = digest[-1] & 15
    value = struct.unpack(">I", digest[offset:offset + 4])[0] & 0x7fffffff
    return f"{value % 1_000_000:06d}"


def verify_totp(secret, code, last_counter=-1, now=None):
    if not isinstance(code, str) or len(code) != 6 or not code.isascii() or not code.isdigit():
        return None
    counter = int(time.time() if now is None else now) // 30
    for candidate in (counter - 1, counter, counter + 1):
        if candidate <= last_counter or candidate < 0:
            continue
        if hmac.compare_digest(current_totp(secret, candidate), code):
            return candidate
    return None

```

## Further study
- [Python documentation](https://docs.python.org/3/)
- [Flask documentation](https://flask.palletsprojects.com/)
- [OWASP Cheat Sheet Series](https://cheatsheetseries.owasp.org/)

[Return to course index](README.md)


## UT-006 — Full local deployment security verification

I reproduced four hosted/production startup-policy failures (4 failures in 2.166 s at [c5d9cd6](https://github.com/Peyman-mxli/unitrack/commit/c5d9cd6f2cb600a6bcc0107bc5e8ec5fd8b4679d)): missing and short hosted secrets were accepted, and simulated hosted and production configurations allowed administrator MFA to be disabled. In [cb02bc7](https://github.com/Peyman-mxli/unitrack/commit/cb02bc76745a3f9c66b59e332ff3873d3adec9a6), I enforced an explicit persistent secret (32-character minimum excluding surrounding whitespace for validation), mandatory administrator MFA, secure HttpOnly SameSite=Lax session and remember cookies, operator-only scanning, and disabled local self-scanning and debug in hosted/production modes. I retained the exact existing configured key and local private key fallback. Actual Windows results: eight targeted regressions passed in 3.611 s; full integration suite passed 110/110 in 63.588 s. Synthetic key continuity across application instances was tested. No migration or key rotation is included. PR CI and private deployment readiness remain pending. Actual Render settings, live credential continuity and operational recovery are unverified.

[Implementation, regression tests and actual results](../testing/2026-11-30-hosted-secret-mfa.md).


## Current release: branded challenge and authentication boundary

PR #20 is deployed at e4c4806 and visually confirmed locally and online. The MFA page is a second-factor challenge, not the protected dashboard. `@login_required` checks the existing password-authenticated session, the route checks the `administrativo` role, and the global guard requires the verified second factor before protected pages. Anonymous GET is expected to return 401; authenticated non-admin requests are expected to return 403. Password-authenticated administrators may reach the challenge. The clean-session production test is still pending. [Full acceptance record](../testing/ADMIN-MFA-BRANDING.md).
