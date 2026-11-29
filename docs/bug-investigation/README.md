# UniTrack — Bug Investigation & Debugging Journal

**Maintainer and remediation owner:** Peyman Miyandashti

[Project README](../../README.md) | [Engineering Masterclass](../masterclass/README.md) | [Debugging workflow](DEBUGGING-WORKFLOW.md)

## Why I created this journal

I maintain UniTrack as a full-stack academic software project. I reviewed its source code and GitHub Actions results with AI assistance to identify real defects, reliability risks and design limitations. I am responsible for investigating, implementing and validating corrective changes. I use this journal to document what I found, why it matters, how I plan to fix it, and evidence that the fix works. I will mark issues resolved only after implementation and verification.

## Findings register — 29 November 2026

| ID | Finding | Priority | Evidence / status |
|---|---|---|---|
| [UT-001](UT-001-role-change-qr.md) | QR credential mismatch after role change | High | Confirmed by source review; runtime regression pending |
| [UT-002](UT-002-windows-photo-cleanup.md) | Windows photo deletion and safe-updater CI failure | High | Reproduced in GitHub Actions; fix pending |
| [UT-003](UT-003-concurrent-access-scans.md) | Concurrent access scans and duplicate visits | High | Source-supported concurrency risk; reproduction pending |
| [UT-004](UT-004-visitor-approval-transaction.md) | Non-atomic visitor request approval | High | Confirmed transaction boundary in source; failure injection pending |
| [UT-005](UT-005-login-counter-concurrency.md) | Concurrent login counter updates | High | Source-supported concurrency risk; reproduction pending |
| [UT-006](UT-006-hosted-secret-mfa.md) | Hosted secret-key persistence and MFA enforcement | High | Conditional configuration risk; deployment not inspected |
| [UT-007](UT-007-dashboard-statistics.md) | Dashboard visitor counts and cross-midnight exits | Medium | Confirmed query behavior; UI regression pending |
| [UT-008](UT-008-password-history-performance.md) | Redundant password-history verification | Medium | Confirmed duplicated code path; performance not measured |
| [UT-009](UT-009-timezone-dst.md) | Timezone-naive campus timestamps | Medium | Confirmed implementation; transition regression pending |
| [UT-010](UT-010-qr-copying-design.md) | Copyable permanent QR credentials | Medium | Design limitation; not a signature forgery |
| [UT-011](UT-011-credential-print-layout.md) | Extra page in credential PDF output | Low | Manually documented in academic report; regression pending |
| [UT-014](UT-014-account-deletion-integrity.md) | Incomplete account deletion dependency handling | High | Source-confirmed incomplete dependency coverage; database reproduction pending |
| [UT-015](UT-015-notice-read-concurrency.md) | Concurrent notice read receipts | Medium | Source-supported concurrency risk; regression pending |
| [UT-016](UT-016-remember-me-session.md) | Remember-me behavior conflicts with password-bound session enforcement | Medium | Source-confirmed conflicting behavior; browser reproduction pending |
| [UT-017](UT-017-missing-campus-image.md) | Missing campus hero photograph | Medium | Asset restored in GitHub and local visual correction verified; new regression pending |
| [UT-018](UT-018-missing-favicon.md) | Missing website favicon | Low | Fix implemented; Linux targeted CI passed; local browser verification pending |

**16 current findings documented: 7 high, 7 medium, 2 low. These remain open.** In addition, two historical password-security improvements have been implemented and have passing targeted CI evidence (UT-012 and UT-013). Priorities are engineering assessments, not formal vulnerability severity scores. Source review is not an exhaustive penetration test. The reviewed revision is [eee4029](https://github.com/Peyman-mxli/unitrack/commit/eee402914b70a2b3246002a388b2021fc7eb1b6e).

## Historical corrections — implemented and verified in CI

| ID | Historical correction | Evidence |
|---|---|---|
| [UT-012](UT-012-password-hashing.md) | Explicit salted scrypt hashing and exact password preservation | [5 November fix](https://github.com/Peyman-mxli/unitrack/commit/57118af64983abd4e6e08f4bb467792c2f75a276); targeted test passed; historical plaintext storage not proven |
| [UT-013](UT-013-password-reuse.md) | Per-account password history and reuse prevention | [7 November fix](https://github.com/Peyman-mxli/unitrack/commit/0f5b391763f65d6a2b6e91c96c95955cb16655f7); targeted test passed |

**Total journal records: 18 (16 open findings and 2 historical improvements with passing targeted tests).** No application changes are made by this documentation update. Local database verification remains separate.

## Verified CI evidence

- Linux Python integration job: 82 tests passed.
- Security audit: successful workflow.
- Windows updater: failed on visitor photograph deletion (WinError 32); later Windows smoke tests skipped.
- The preceding application revision also had a failed Windows updater job. The masterclass documentation update did not change application code.

[29 November 2026 workflow](https://github.com/Peyman-mxli/unitrack/actions/runs/46236541508) · [Windows job](https://github.com/Peyman-mxli/unitrack/actions/runs/46236541508/job/141263717124) · [Prior failing workflow](https://github.com/Peyman-mxli/unitrack/actions/runs/44897886305) · [Security audit](https://github.com/Peyman-mxli/unitrack/actions/runs/46236541476)

## Follow-up review and local verification

[Local verification and evidence log](LOCAL-VERIFICATION-2026-11-29.md) records the successful startup, follow-up CI results and safe read-only verification steps. UT-014–016 were added from a second source review. UT-017 and UT-018 were reproduced during local homepage access. The local database returned integrity OK, zero foreign-key violations and six scrypt-format hashes. No new fix has been applied.

## Remediation sequence

I will first resolve UT-002 because it is a demonstrated CI failure on my development platform; next UT-001 and UT-004 for credential and transaction integrity; then UT-003, UT-005 and UT-006 for concurrent operations and deployment hardening. The remaining findings will be addressed without discarding existing requirements or historical records.

## Safety and disclosure

I use synthetic accounts, isolated test databases and redacted evidence. I do not publish actual tokens, secrets, personal photos, production databases or detailed live exploitation instructions. Potential security issues are described as defensive engineering findings and not claimed to have been exploited in production. This documentation-only commit does not modify app behavior or close any issue.
