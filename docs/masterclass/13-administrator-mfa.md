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
Q: Is MFA mandatory in every environment? A: Enforcement depends on configuration.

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
