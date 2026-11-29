# Lesson 09 — Validation-code service

[Course index](README.md) | [Source file](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/services/validation_code_service.py)

## Learning objectives
Understand the relevant technology, trace its use in UniTrack, explain the security implications and practice safely.

Registration is restricted to codes issued by administrators who first verify university affiliation. Codes are eight uppercase alphanumeric characters, generated using secrets.choice rather than ordinary pseudo-random sampling. generate_unique_code checks for an existing value. The code has a role, issuer, expiry, consumption state and possible revocation.

### Validation and consumption
validate_code_for_use rejects unknown, revoked, consumed, expired or role-mismatched codes. create_validation_code calculates expiry from UTC plus a timedelta. mark_validation_code_as_used issues a conditional database UPDATE that requires the code still to be unused, unexpired and not revoked. It expects exactly one changed row and supports commit=False so registration can commit account creation and consumption atomically. A code authorizes account creation, not physical access and not proof of a person's identity.

### Practice
Create a test code in the administrator UI for a student. Try the wrong role, use it once in a test registration, then try it again. In a disposable database test expiration and revocation. Confirm each invalid case leaves no new account. Inspect the service's conditional update and rollback.

### Check your understanding
Q: Why use secrets? A: Cryptographically secure randomness.
Q: What is a race condition? A: Concurrent operations interact in an unintended order.
Q: Why validate role on the server? A: Client-submitted role values can be changed.

## Actual source excerpt
From `app/services/validation_code_service.py`, lines 43–62 at the reviewed source revision. This excerpt is not necessarily a standalone runnable program.

```python
def generate_random_code(length=8):
    """
    Generate a secure uppercase alphanumeric validation code.
    """
    characters = string.ascii_uppercase + string.digits
    return "".join(secrets.choice(characters) for _ in range(length))


def generate_unique_code(length=8):
    """
    Generate a code that does not already exist in the database.
    """
    while True:
        code = generate_random_code(length=length)
        existing_code = get_validation_code_by_code(code)

        if not existing_code:
            return code


```

## Further study
- [Python documentation](https://docs.python.org/3/)
- [Flask documentation](https://flask.palletsprojects.com/)
- [SQLAlchemy documentation](https://docs.sqlalchemy.org/)

[Return to course index](README.md)
