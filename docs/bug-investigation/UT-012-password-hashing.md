# UT-012 — Historical password hashing hardening

[Investigation index](README.md)

**Owner:** Peyman Miyandashti — UniTrack developer  
**Priority:** High  
**Status:** Historical hardening implemented; targeted CI test passed on 29 November 2026  
**Fix date:** 5 November 2026 (Git commit date, UTC)

## What I investigated

During development I raised a concern about whether passwords were being stored securely. I reviewed the hashing implementation and strengthened its behavior. My recollection of a plaintext-storage problem is not independently established by the available Git history: the initial committed helper already called Werkzeug's generate_password_hash. I cannot conclude that a real database contained plaintext passwords without independent evidence.

## Before and after (actual code)

Before, the helper silently stripped whitespace and relied on Werkzeug's default hashing method:

```python
password = str(password).strip()
if not password:
    raise ValueError("Password cannot be empty")
return generate_password_hash(password)
```

After, I preserved the exact password string, rejected non-text inputs and explicitly selected salted scrypt:

```python
if not isinstance(password, str):
    raise ValueError("Password must be text")
return generate_password_hash(password, method="scrypt:32768:8:1")
```

## Cause and impact

Trimming changes the submitted secret; a user who includes leading or trailing spaces may experience inconsistent authentication. Relying on an implicit algorithm also makes the policy less explicit. Plaintext storage, if ever present, would be a separate serious exposure; the reviewed evidence does not establish it.

## My implemented correction

I explicitly configured scrypt with N=32768, r=8, p=1 through Werkzeug, which generates a random salt. Authentication uses check_password_hash rather than decrypting passwords. Passwords must never be logged, returned by API responses or committed to Git. Existing compatible legacy hashes can still verify; a database-wide migration or plaintext cleanup is not claimed.

## Verification

The current test test_strong_new_password_policy_and_exact_hashing checks the scrypt prefix and verifies that the exact string authenticates while trimmed variants do not. The Linux integration job on 29 November 2026 reported this test passed and all 82 tests passed. The Windows updater has a separate photo-cleanup failure (UT-002).

- [Original hashing helper](https://github.com/Peyman-mxli/unitrack/blob/06e84ea932ef2ae3a9083e52f20d10f7f4790be4/app/utils/security.py)
- [Actual fix commit](https://github.com/Peyman-mxli/unitrack/commit/57118af64983abd4e6e08f4bb467792c2f75a276)
- [Current reviewed helper](https://github.com/Peyman-mxli/unitrack/blob/9d3bfcfa7b7250ac9051bcca97c0a8adeb452c45/app/utils/security.py)
- [Regression test](https://github.com/Peyman-mxli/unitrack/blob/9d3bfcfa7b7250ac9051bcca97c0a8adeb452c45/tests/test_unitrack.py#L123-L150)
- [Verified Linux test job](https://github.com/Peyman-mxli/unitrack/actions/runs/46236541508/job/141263716317)

## Remaining verification

Inspect only aggregate hash-format counts in the local database, without displaying actual hashes or passwords. This source/CI verification is not a claim that every existing live account uses scrypt. Investigate any unexpected format privately and reset affected passwords safely if necessary.

*Recorded in first person following an AI-assisted review of the actual Git history and CI evidence.*

## Local database evidence — 29 November 2026

My read-only local SQLite query returned six scrypt-format account hashes and no unknown/empty or PBKDF2 formats. The integrity check returned ok and foreign_key_check returned zero violations. See the [local verification log](LOCAL-VERIFICATION-2026-11-29.md). This checks the stored format only; no passwords or hash values were displayed or published.
