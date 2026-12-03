# UT-006 — Hosted secret-key persistence and MFA enforcement

[Investigation index](README.md)

- **Owner:** Peyman Miyandashti — UniTrack developer and remediation owner
- **Recorded:** 29 November 2026
- **Priority:** High (engineering priority, not a CVSS rating)
- **Status:** Resolved for reproduced startup-policy defects; merged and deployed in PR #8. Historical local 8/8 targeted and 110/110 full tests preserved; physical and live security acceptance separate.
- **Reviewed revision:** [eee4029](https://github.com/Peyman-mxli/unitrack/commit/eee402914b70a2b3246002a388b2021fc7eb1b6e)

## What I found

I identified a deployment-hardening gap where hosted behavior depends on correct environment settings.

## Root cause / evidence

The strong-secret startup validation is tied to UNITRACK_ENV=production; a hosted instance without that explicit setting may fall back to a generated local key. Default MFA requirements also depend on configuration and the presence of an environment secret. I have not checked actual Render settings.

## Impact

If a nonpersistent key changes across redeployments, signed QR credentials, sessions, reset tokens and encrypted MFA secrets can stop working. A misconfigured host may not require administrator enrollment.

## My proposed fix

I will require a strong persistent secret in hosted and production modes, fail safely on unsafe configuration, enforce the intended administrator MFA policy, and document recovery and key-rotation procedures. I will coordinate any actual secret changes to avoid invalidating existing credentials unnecessarily.

## How I will verify the fix

Test hosted and production configuration with missing, weak and properly configured test secrets. Confirm safe startup behavior, MFA enforcement and credential/session continuity across simulated restarts. Check real hosting configuration privately before deploying.

## Resolution record

- [x] Investigation recorded
- [x] Reproduce or confirm with the relevant regression test
- [x] Implement correction on investigation branch; verification pending
- [x] Verify regression and full relevant test suite locally
- [ ] Record fix commit, CI result and remaining limitations

**Fix:** Implemented alongside this report. **Verification:** Four original startup regressions failed in 2.166 s; corrected local regressions passed 8/8 in 3.611 s; full suite 110/110 in 63.588 s; CI and readiness pending.

## Affected source

- [config.py#L34-L100](https://github.com/Peyman-mxli/unitrack/blob/eee402914b70a2b3246002a388b2021fc7eb1b6e/config.py#L34-L100)
- [app/__init__.py#L60-L95](https://github.com/Peyman-mxli/unitrack/blob/eee402914b70a2b3246002a388b2021fc7eb1b6e/app/__init__.py#L60-L95)

*Investigation documented in the developer's first-person voice following an AI-assisted code review and CI inspection; proposed work is not represented as completed.*

## Investigation restarted — 30 November 2026

At [3b03426](https://github.com/Peyman-mxli/unitrack/commit/3b034260ad3487db0de4201e2e8e8b2c3cb487d9), I re-reviewed the factory and configuration. The startup secret validation still applies only to explicit production mode, while the hosted flag is used separately for HTTPS and operator enforcement. The imported Config permits an explicit administrator MFA opt-out; the factory does not independently enforce the mandatory hosted/production policy. It also does not explicitly reset the imported remember-cookie and local self-scan flags. These are source-supported configuration risks, not verified live Render defects.

I prepared four startup regression tests covering missing and short hosted secrets and hosted/production enforcement with a supplied synthetic random secret and unsafe imported configuration. The tests invoke the actual factory and intercept database initialization, using a disposable directory for any attempted local key generation. They do not access the real database, the real secret file, SMTP or Render. They explicitly simulate the detected host flag and stale/unsafe imported configuration; a fresh-process environment detection test and restart continuity verification remain to be added. The expected deployment policy is mandatory administrator MFA, secure session and remember cookies, operator-only access scanning, disabled local self-scanning and disabled debug mode. No production source has been changed and no reproduction result is claimed yet. No actual secret is inspected or rotated.

## Actual Windows reproduction — 30 November 2026

At [c5d9cd6](https://github.com/Peyman-mxli/unitrack/commit/c5d9cd6f2cb600a6bcc0107bc5e8ec5fd8b4679d), I verified the local branch and ran the four isolated startup regressions. Relevant lines from the actual developer-supplied console:

```text
test_ut006_hosted_missing_secret_fails_before_database ... FAIL
AssertionError: RuntimeError not raised
test_ut006_hosted_requires_mfa_and_secure_policy ... FAIL
AssertionError: False is not true
test_ut006_hosted_weak_secret_fails_before_database ... FAIL
AssertionError: RuntimeError not raised
test_ut006_production_requires_mfa_and_secure_policy ... FAIL
AssertionError: False is not true

Ran 4 tests in 2.166s
FAILED (failures=4)
```

The two secret validation tests reached the intercepted database initialization rather than rejecting startup. The two policy tests observed ADMIN_MFA_REQUIRED=False; subsequent assertions in those tests were not reached. Other cookie and local scanning gaps were supported by source review, not independently established by the failed assertions. No live deployment or real credentials were tested.

## Correction under verification

I unified hosted and production security policy at factory startup and in Config. The factory reevaluates Render markers and refuses missing or shorter-than-32-character secrets (measured after stripping surrounding whitespace for validation only) before DB initialization. This guard does not establish randomness or persistence; operators must supply a unique high-entropy key and preserve its exact value across deployments. The actual configured key is never trimmed, regenerated or rotated. Hosted/production startup never uses the local fallback file. Local development retains its existing private key fallback and optional MFA behavior.

I enforce mandatory administrator MFA, secure HttpOnly SameSite=Lax session and remember cookies, disabled debug, authorized operator scanning, and disabled local self-scanning in hardened mode, independently of stale imported configuration or an explicit MFA opt-out. Existing route checks, credential generation, token signing, TOTP encryption, and database schema remain unchanged.

I retained the four original tests (expanded short-secret cases) and added four regressions for late host detection, fresh-process hosted startup, cryptographic continuity across two intercepted factories using the same synthetic key, and local private key reuse. All eight targeted tests subsequently passed locally as recorded below; the subsequent 110-test full integration suite passed. The continuity test checks the actual signing/code derivation, password reset verification with mocked account lookup, MFA encryption/decryption and session binding helpers, not a complete live redeployment or persisted credential database migration.

Before deployment I must privately verify the existing secret is high entropy, at least 32 characters and persistent; never print or paste it. If the currently used key is missing from the deployment environment, weak, or no longer available, stop and plan recovery before deploying. Preserve existing valid key material and tested backups; any authorized rotation requires a separate coordinated plan for QR/manual codes, visitor passes, password reset tokens, sessions and encrypted MFA records. Do not delete the local .unitrack-secret or generate a replacement key simply to pass startup. Mandatory MFA may require unenrolled administrators to enroll before dashboard access. No actual Render configuration, secrets, accounts, credential records or deployment were changed. Production availability, storage persistence, operational recovery, and PostgreSQL remain unverified.

## Actual corrected Windows regression results

I fast-forwarded the UT-006 branch from `c5d9cd6` to [cb02bc7](https://github.com/Peyman-mxli/unitrack/commit/cb02bc76745a3f9c66b59e332ff3873d3adec9a6) and executed the eight targeted tests in the existing Python virtual environment. Relevant lines from the actual developer-supplied console output:

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -p "test_unitrack.py" -k test_ut006 -v
```

```text
test_ut006_configured_key_preserves_crypto_across_factories ... ok
test_ut006_detects_hosted_mode_after_config_import ... ok
test_ut006_fresh_process_hosted_policy ... ok
test_ut006_hosted_missing_secret_fails_before_database ... ok
test_ut006_hosted_requires_mfa_and_secure_policy ... ok
test_ut006_hosted_weak_secret_fails_before_database ... ok
test_ut006_local_fallback_key_is_reused ... ok
test_ut006_production_requires_mfa_and_secure_policy ... ok

Ran 8 tests in 3.611s

OK
```

The original four failures no longer reproduce under these isolated startup conditions. I also verified late hosted detection, fresh-process configuration, synthetic cryptographic continuity using the same configured key, and reuse of a disposable local fallback key. The subsequent full integration suite passed; PR CI remains pending. No live Render settings, real secret strength/persistence, actual deployed MFA enrollment, production credential continuity or deployment recovery have been verified. No real secret was inspected or changed; no deployment or merge is claimed. Before deploying, verify readiness privately to avoid startup failure or credential invalidation.


## UT-006 — Full local deployment security verification

I reproduced four hosted/production startup-policy failures (4 failures in 2.166 s at [c5d9cd6](https://github.com/Peyman-mxli/unitrack/commit/c5d9cd6f2cb600a6bcc0107bc5e8ec5fd8b4679d)): missing and short hosted secrets were accepted, and simulated hosted and production configurations allowed administrator MFA to be disabled. In [cb02bc7](https://github.com/Peyman-mxli/unitrack/commit/cb02bc76745a3f9c66b59e332ff3873d3adec9a6), I enforced an explicit persistent secret (32-character minimum excluding surrounding whitespace for validation), mandatory administrator MFA, secure HttpOnly SameSite=Lax session and remember cookies, operator-only scanning, and disabled local self-scanning and debug in hosted/production modes. I retained the exact existing configured key and local private key fallback. Actual Windows results: eight targeted regressions passed in 3.611 s; full integration suite passed 110/110 in 63.588 s. Synthetic key continuity across application instances was tested. No migration or key rotation is included. PR CI and private deployment readiness remain pending. Actual Render settings, live credential continuity and operational recovery are unverified.

[Implementation, regression tests and actual results](../testing/2026-11-30-hosted-secret-mfa.md).

Before merging or deploying, privately verify whether a live service tracks main and automatically deploys it; if it does, establish a safe deployment window. Confirm the currently used key is already supplied as SECRET_KEY, is high entropy and satisfies the minimum, and can be preserved exactly across restarts. If any condition is unknown or false, stop and plan recovery; do not replace a key just to pass validation. Ensure administrators can enroll/use MFA and verify recoverable backups of data and required key material. Do not paste secrets, authenticator seeds, recovery codes, or private database records into GitHub or chat. The available Render connector has no read-only environment-variable listing or key-strength verification action, so actual configuration readiness is not established here.


## Current release follow-up

PR #8 merged hosted secret and mandatory MFA policy alongside managed PostgreSQL and private Storage cutover. PR #20 changed only the MFA presentation and regression coverage, not authentication logic. See [current release](../deployment/ONLINE-ARCHITECTURE.md) and [MFA verification](../testing/ADMIN-MFA-BRANDING.md). The verification route requires Flask-Login authentication and the administrador role (actual role value `administrativo`); the global request guard requires a verified second factor before protected administrator pages, with setup, verification and logout exempt. An existing password-authenticated administrator can legitimately open the challenge URL before MFA. A screenshot of that page is not an authentication bypass. Anonymous GET is expected to return 401 (login_view=None); authenticated non-admin access is expected to return 403. An incognito production GET and a dashboard check before completing MFA remain pending. An already-verified administrator can revisit the challenge; redirecting them would be a UX improvement, not a demonstrated vulnerability. No new authentication behavior is proposed or applied in this documentation update.
