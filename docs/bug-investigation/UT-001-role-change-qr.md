# UT-001 — QR credential mismatch after role change

[Investigation index](README.md)

- **Owner:** Peyman Miyandashti — UniTrack developer and remediation owner
- **Recorded:** 29 November 2026
- **Priority:** High (engineering priority, not a CVSS rating)
- **Status:** Reproduced locally; branch correction implemented; verification pending
- **Reviewed revision:** [eee4029](https://github.com/Peyman-mxli/unitrack/commit/eee402914b70a2b3246002a388b2021fc7eb1b6e)

## What I found

I found that an administrator can change a user's role without synchronizing the permanent credential's stored code hash. This can make the newly displayed QR or backup code unusable.

## Root cause / evidence

The role-change handler assigns user.role = new_role. The credential service derives its backup code using ROLES[user.role], the user ID and the current generation. The persisted hash still represents the previous role. The resolver rejects a mismatch even when the signed QR is otherwise valid.

## Impact

A legitimate student promoted to a teacher may be denied campus access. Returning to a prior role can also create confusing credential lifecycle behavior.

## My proposed fix

I will centralize role transitions in a transaction-aware service. For a permanent-to-permanent role change, I will increment the credential generation, derive and save its new hash, and record the audit action in the same transaction. For transitions to or from a visitor role, I will define revocation and reissuance rules without resurrecting old credentials. I will preserve access history and not expose any working QR.

## How I will verify the fix

In an isolated database, issue a demo credential, change its role, refresh the card and verify the newly issued QR and fallback code are accepted. Verify the previous QR and code are rejected, history is unchanged, and the audit event is present. Test role changes involving a visitor and rollback on error.

## Resolution record

- [x] Investigation recorded
- [x] Reproduce or confirm with the relevant regression test
- [x] Implement correction on investigation branch
- [ ] Verify regression and full relevant test suite
- [ ] Record fix commit, CI result and remaining limitations

**Fix commit:** Pending. **Verification:** Pending. No application change is claimed in this record.

## Affected source

- [app/routes/admin_views.py#L1606-L1650](https://github.com/Peyman-mxli/unitrack/blob/eee402914b70a2b3246002a388b2021fc7eb1b6e/app/routes/admin_views.py#L1606-L1650)
- [app/services/permanent_credential_service.py#L21-L90](https://github.com/Peyman-mxli/unitrack/blob/eee402914b70a2b3246002a388b2021fc7eb1b6e/app/services/permanent_credential_service.py#L21-L90)

*Investigation documented in the developer's first-person voice following an AI-assisted code review and CI inspection; proposed work is not represented as completed.*

## Local reproduction and compatibility correction — 29 November 2026

The existing approved-rotation regression passed locally in 2.751 s. On investigation commit `9ea5cff`, I ran the new permanent-role transition regression. It failed in 2.879 s with three failing subtests (student to teacher, teacher to staff, staff to administrator); returning to the initial student role passed. The signed token remained identical while the generated manual codes differed. The assertion stopped before the resolver calls in those failing subtests; the resolver mismatch was established by source review, not a separate runtime trace. No credential values are reproduced here.

I revised the original proposal to preserve existing printed QR and manual codes across the four permanent roles. The service reconstructs the issued code from the four existing issuance prefixes and validates it against the persisted digest. Only the current active user's database role determines membership; a code prefix does not grant privileges. An unmatched digest remains invalid. This keeps legacy records and approved replacement behavior without a database migration. The admin role-change transaction stages revocation on exit from permanent membership and reissues a previous credential on readmission; it does not commit separately from the role and audit entry. Existing access history is not modified. No past visitor transitions can be inferred from a credential record alone; temporary visitor passes and old pending replacement requests are outside this correction. Added tests for stable permanent credentials and history, visitor boundary revocation, readmission, inactive account rejection and audit rollback. Test failure messages avoid printing actual credentials. Changes remain on the investigation branch until verification.

### Reproduce and verify

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -p "test_unitrack.py" -k test_permanent_credential -v
```

Expected: both new tests pass. Then run the approved-rotation test and the full suite. Results pending.
