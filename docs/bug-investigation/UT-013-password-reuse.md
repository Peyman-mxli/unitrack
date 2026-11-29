# UT-013 — Historical password reuse prevention

[Investigation index](README.md)

**Owner:** Peyman Miyandashti — UniTrack developer  
**Priority:** High  
**Status:** Implemented; targeted CI test passed on 29 November 2026  
**Fix date:** 7 November 2026 (Git commit date, UTC)

## What I found

During development I identified that the application needed to reject a password that the same account had already used. A password-change operation could previously accept a previously used password because there was no persistent per-account history policy. I added a centralized reuse-prevention mechanism across password change and reset paths.

## Root cause

A salted hash is different each time the same password is hashed. Comparing newly generated hash strings is not a valid reuse check. A robust check must verify the candidate against the current stored hash and each historical hash using the password-verification function. Before the history feature, earlier passwords were not retained for this purpose.

## My implemented correction

I introduced PasswordHistory and a shared account security service. The service verifies the current hash and all recorded historical hashes before allowing a password change:

```python
if verify_password(user.password_hash, candidate):
    return REUSED_PASSWORD_MESSAGE
stored_hashes = db.session.execute(
    db.select(PasswordHistory.password_hash)
    .where(PasswordHistory.user_id == user.id)
    .order_by(PasswordHistory.id.desc())
).scalars()
for old_hash in stored_hashes:
    if verify_password(old_hash, candidate):
        return REUSED_PASSWORD_MESSAGE
```

Once validation succeeds, the old hash is added to history and the current hash is replaced in the caller's transaction:

```python
db.session.add(PasswordHistory(user_id=user.id, password_hash=user.password_hash))
user.password_hash = hash_password(candidate)
user.must_change_password = bool(force_change)
```

This prevents reuse without storing plaintext. The original hardening commit also added per-account login lockout and email alerts. The history applies to passwords recorded after the feature was deployed; passwords used before that cannot be reconstructed.

## Verification

The regression test test_password_history_rejects_previous_passwords_after_multiple_changes changes a synthetic account from an original password to two distinct passwords, then attempts to reuse both an intermediate and the original password. Both reuse attempts must return HTTP 400. The Linux integration job on 29 November 2026 reported this test passed and all 82 tests passed.

- [Actual fix commit](https://github.com/Peyman-mxli/unitrack/commit/0f5b391763f65d6a2b6e91c96c95955cb16655f7)
- [Shared password security service](https://github.com/Peyman-mxli/unitrack/blob/9d3bfcfa7b7250ac9051bcca97c0a8adeb452c45/app/services/account_security_service.py#L23-L51)
- [Password history model](https://github.com/Peyman-mxli/unitrack/blob/9d3bfcfa7b7250ac9051bcca97c0a8adeb452c45/app/models/password_history_model.py)
- [Regression test](https://github.com/Peyman-mxli/unitrack/blob/9d3bfcfa7b7250ac9051bcca97c0a8adeb452c45/tests/test_unitrack.py#L336-L369)
- [Verified Linux test job](https://github.com/Peyman-mxli/unitrack/actions/runs/46236541508/job/141263716317)

## Remaining verification

Manual verification on an isolated local test account is recommended. UT-008 documents duplicated validation/performance work separately; optimizing the implementation must preserve the existing no-reuse behavior.

*Recorded in first person following an AI-assisted review of the actual Git history and CI evidence.*
