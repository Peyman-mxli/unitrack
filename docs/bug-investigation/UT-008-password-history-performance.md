# UT-008 — Redundant password-history verification

[Investigation index](README.md)

- **Owner:** Peyman Miyandashti — UniTrack developer and remediation owner
- **Recorded:** 29 November 2026
- **Priority:** Medium (engineering priority, not a CVSS rating)
- **Status:** Confirmed duplicated code path; performance not measured
- **Reviewed revision:** [eee4029](https://github.com/Peyman-mxli/unitrack/commit/eee402914b70a2b3246002a388b2021fc7eb1b6e)

## What I found

I identified unnecessary repeated password validation in some password-change flows.

## Root cause / evidence

password_reuse_error checks the current hash and every stored previous hash. Some routes call it before set_new_password, which calls it again. Each scrypt verification is deliberately costly, and the historical list can grow.

## Impact

Password changes and resets may become slower for accounts with long history, wasting CPU and memory. No actual latency benchmark has been performed.

## My proposed fix

I will centralize policy and reuse checks in one transaction-aware service invocation, preserve consistent error messages, and measure the cost using synthetic history. Any retention limit must be an explicit policy decision rather than silently weakening the current no-reuse requirement.

## How I will verify the fix

Instrument hash-verification call counts in tests, verify a single validation pass, benchmark representative synthetic history lengths and confirm old passwords are still rejected across reset, admin and profile flows.

## Resolution record

- [x] Investigation recorded
- [ ] Reproduce or confirm with the relevant regression test
- [ ] Implement and review the fix
- [ ] Verify regression and full relevant test suite
- [ ] Record fix commit, CI result and remaining limitations

**Fix commit:** Pending. **Verification:** Pending. No application change is claimed in this record.

## Affected source

- [app/services/account_security_service.py#L23-L51](https://github.com/Peyman-mxli/unitrack/blob/eee402914b70a2b3246002a388b2021fc7eb1b6e/app/services/account_security_service.py#L23-L51)
- [app/routes/auth_routes.py#L1179-L1190](https://github.com/Peyman-mxli/unitrack/blob/eee402914b70a2b3246002a388b2021fc7eb1b6e/app/routes/auth_routes.py#L1179-L1190)

*Investigation documented in the developer's first-person voice following an AI-assisted code review and CI inspection; proposed work is not represented as completed.*
