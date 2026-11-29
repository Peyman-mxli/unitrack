# Lesson 14 — Permanent QR credential generation and revocation

[Course index](README.md) | [Source file](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/services/permanent_credential_service.py)

## Learning objectives
Understand the technology, trace its implementation and security implications, and practice safely.

A QR image is only a representation of data. The security comes from authenticated payloads and server-side validation. Permanent UniTrack credentials use itsdangerous.URLSafeSerializer and a server secret, with a purpose-specific salt. The payload has uid (user ID) and gen (credential generation) with a P. prefix. Signing provides authenticity and integrity, not necessarily confidentiality.

### Stable credentials and rotation
get_or_create_credential creates a record with generation 1 if absent. Subsequent views reuse the same generation. A separate backup code is derived from an HMAC-SHA256 digest and formatted with a role prefix EST, DOC, PER or ADM and 80 bits of unpredictable code. The stored manual-code digest supports lookup. resolve_permanent_credential verifies the token signature, payload type, generation, active account and expected code hash. A replacement request requires a reason and administrator review. Approval increments generation, derives a replacement code and records an audit event; the old QR fails the generation check. Password changes alone do not rotate the printed card.

### Practice
Generate a demo card, refresh the page and confirm its code remains stable. Request a replacement, approve it as administrator, and verify the old card is rejected and new card works. Use redacted screenshots. A QR may be copied, so operators must verify identity; do not publish working credentials.

### Check your understanding
Q: Why use a generation counter? A: To revoke older signed credentials.
Q: Does signing encrypt the payload? A: Not inherently.
Q: Can a valid QR alone prove the presenter is its owner? A: No.

## Actual source excerpt
From `app/services/permanent_credential_service.py`, lines 50–69 at the reviewed revision. Excerpt may require surrounding code.

```python
def permanent_credential_for_user(user):
    """Returns a stable signed QR token and stable fallback code, across refreshes."""
    record = get_or_create_credential(user)
    token = "P." + _serializer().dumps({"uid": user.id, "gen": record.generation})
    return token, _code(user, record.generation)


def resolve_permanent_credential(value):
    """Return (active user, credential) or raise ValueError. Never trust raw user IDs."""
    raw = str(value or "").strip()
    if "scan_token=" in raw:
        from urllib.parse import urlparse, parse_qs
        raw = parse_qs(urlparse(raw).query).get("scan_token", [""])[0]
    if raw.startswith("P."):
        try:
            data = _serializer().loads(raw[2:])
        except (BadSignature, ValueError, TypeError) as exc:
            raise ValueError("Invalid permanent QR signature.") from exc
        if not isinstance(data, dict) or not isinstance(data.get("uid"), int) or not isinstance(data.get("gen"), int):
            raise ValueError("Malformed permanent QR.")
```

## Further study
- [Python documentation](https://docs.python.org/3/)
- [Flask documentation](https://flask.palletsprojects.com/)
- [OWASP Cheat Sheet Series](https://cheatsheetseries.owasp.org/)

[Return to course index](README.md)


## Security update — immutable account roles

Existing account roles are immutable for all application users, including administrators. The legacy role-change route rejects requests, profile editing rejects explicit role-change fields, and ordinary ORM attribute updates are guarded. When institutional responsibilities change, deactivate the obsolete account and register a new authorized account. Issued credentials and protected history prevent physical deletion; existing deactivation remains reversible. Direct database writes and bulk updates bypassing attribute events are outside this guard.

[Implementation and test evidence](../testing/2026-11-29-immutable-roles.md). Historical source excerpts above are retained for learning.
