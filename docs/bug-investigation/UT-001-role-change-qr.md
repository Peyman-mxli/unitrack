# UT-001 — QR credential mismatch after role change

[Investigation index](README.md)

- **Owner:** Peyman Miyandashti — UniTrack developer and remediation owner
- **Recorded:** 29 November 2026
- **Priority:** High (engineering priority, not a CVSS rating)
- **Status:** Resolved — immutable roles, local and PR CI verified, merged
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
- [x] Implement and review the fix
- [x] Verify regression and full relevant test suite
- [x] Record fix commit, CI result and remaining limitations

**Implementation:** [fd63fe3](https://github.com/Peyman-mxli/unitrack/commit/fd63fe3d1f414149fb16b0cd105f1f797cef9ca6). Local verification passed; PR CI passed and merged.

## Affected source

- [app/routes/admin_views.py#L1606-L1650](https://github.com/Peyman-mxli/unitrack/blob/eee402914b70a2b3246002a388b2021fc7eb1b6e/app/routes/admin_views.py#L1606-L1650)
- [app/services/permanent_credential_service.py#L21-L90](https://github.com/Peyman-mxli/unitrack/blob/eee402914b70a2b3246002a388b2021fc7eb1b6e/app/services/permanent_credential_service.py#L21-L90)

*Investigation documented in the developer's first-person voice following an AI-assisted code review and CI inspection; proposed work is not represented as completed.*

## Approved policy change — 29 November 2026

The original regression (three failures in 2.879 s) confirmed that role changes broke credential consistency. I subsequently approved a stricter policy: no existing account may change role through the application, including via an administrator. The earlier experimental role-transition implementation is superseded and has not been merged. This branch starts from the verified main revision instead.

The legacy GET and POST role-change endpoint now rejects authenticated requests with HTTP 403. The editable UI no longer offers role changes, and the profile update endpoint rejects explicit role/new_role payloads. An SQLAlchemy attribute guard rejects role mutations on persisted/detached User objects while allowing initial registration. Accounts with issued permanent credentials cannot be physically deleted through the existing guarded deletion flow, even without access history; deactivate them instead. Existing deletion and administrator protections remain. This reduces the risk of reusing a deleted identity/credential. No database schema migration or real-account mutation is performed. Raw SQL, database-owner writes, and bulk updates that bypass ORM attribute events are outside this application-level guard. Existing account deactivation is reversible; a separate irreversible retirement workflow is not included. Existing unique username/email requirements remain. Temporary visitor-pass revocation and administrator-account provisioning controls remain separate concerns.

### Verification commands

```powershell
.\.venv\Scripts\python.exe -m unittest discover -s tests -p "test_unitrack.py" -k test_immutable_roles -v
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

Expected: 2 new targeted tests pass; complete suite 86 tests. Results recorded below. No real QR values are published.

## Verified local results — 29 November 2026

The immutable-role implementation [fd63fe3](https://github.com/Peyman-mxli/unitrack/commit/fd63fe3d1f414149fb16b0cd105f1f797cef9ca6) passed both targeted tests in 7.149 seconds and the full Windows suite (86/86 in 39.925 seconds). No failures or errors. Four static-file ResourceWarnings and SMTP configuration/fallback diagnostics remain. PR CI passed; merged into main. No sensitive values are published. See [actual tests and results](../testing/2026-11-29-immutable-roles.md).

## Cross-platform verification and integration — 29 November 2026

[Pull request #3](https://github.com/Peyman-mxli/unitrack/pull/3) passed all checks at revision `830a899`: [Linux](https://github.com/Peyman-mxli/unitrack/actions/runs/46263620897/job/141348573032) ran 86 tests in 16.821 s; [Windows updater](https://github.com/Peyman-mxli/unitrack/actions/runs/46263620897/job/141348573195) ran 86 tests in 50.496 s and two additional 84-test runs (48.117 s, 47.652 s), all OK. [Security audit](https://github.com/Peyman-mxli/unitrack/actions/runs/46263620940) succeeded. Merged into main at [028cc59](https://github.com/Peyman-mxli/unitrack/commit/028cc59e416aa07aec0a676aba854901c15a27dc). Local Windows previously passed 86/86 in 39.925 s. UT-001 is resolved under the approved application-level immutable-role policy. Direct database/bulk writes, reversible deactivation, distinct registration identifiers, temporary visitor-pass retirement and privileged provisioning remain limitations/follow-up concerns. Post-merge workflow results are not yet recorded.
