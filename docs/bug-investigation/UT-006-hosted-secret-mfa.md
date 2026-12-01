# UT-006 — Hosted secret-key persistence and MFA enforcement

[Investigation index](README.md)

- **Owner:** Peyman Miyandashti — UniTrack developer and remediation owner
- **Recorded:** 29 November 2026
- **Priority:** High (engineering priority, not a CVSS rating)
- **Status:** Source review refreshed; isolated startup reproduction prepared; deployment not inspected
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
- [ ] Reproduce or confirm with the relevant regression test
- [ ] Implement and review the fix
- [ ] Verify regression and full relevant test suite
- [ ] Record fix commit, CI result and remaining limitations

**Fix commit:** Pending. **Verification:** Pending. No application change is claimed in this record.

## Affected source

- [config.py#L34-L100](https://github.com/Peyman-mxli/unitrack/blob/eee402914b70a2b3246002a388b2021fc7eb1b6e/config.py#L34-L100)
- [app/__init__.py#L60-L95](https://github.com/Peyman-mxli/unitrack/blob/eee402914b70a2b3246002a388b2021fc7eb1b6e/app/__init__.py#L60-L95)

*Investigation documented in the developer's first-person voice following an AI-assisted code review and CI inspection; proposed work is not represented as completed.*

## Investigation restarted — 30 November 2026

At [3b03426](https://github.com/Peyman-mxli/unitrack/commit/3b034260ad3487db0de4201e2e8e8b2c3cb487d9), I re-reviewed the factory and configuration. The startup secret validation still applies only to explicit production mode, while the hosted flag is used separately for HTTPS and operator enforcement. The imported Config permits an explicit administrator MFA opt-out; the factory does not independently enforce the mandatory hosted/production policy. It also does not explicitly reset the imported remember-cookie and local self-scan flags. These are source-supported configuration risks, not verified live Render defects.

I prepared four startup regression tests covering missing and short hosted secrets and hosted/production enforcement with a supplied synthetic random secret and unsafe imported configuration. The tests invoke the actual factory and intercept database initialization, using a disposable directory for any attempted local key generation. They do not access the real database, the real secret file, SMTP or Render. They explicitly simulate the detected host flag and stale/unsafe imported configuration; a fresh-process environment detection test and restart continuity verification remain to be added. The expected deployment policy is mandatory administrator MFA, secure session and remember cookies, operator-only access scanning, disabled local self-scanning and disabled debug mode. No production source has been changed and no reproduction result is claimed yet. No actual secret is inspected or rotated.
