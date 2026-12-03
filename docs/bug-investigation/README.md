# UniTrack — Bug Investigation & Debugging Journal

**Maintainer and remediation owner:** Peyman Miyandashti

[Project README](../../README.md) | [Engineering Masterclass](../masterclass/README.md) | [Debugging workflow](DEBUGGING-WORKFLOW.md)

## Why I created this journal

I maintain UniTrack as a full-stack academic software project. I reviewed its source code and GitHub Actions results with AI assistance to identify real defects, reliability risks and design limitations. I am responsible for investigating, implementing and validating corrective changes. I use this journal to document what I found, why it matters, how I plan to fix it, and evidence that the fix works. I will mark issues resolved only after implementation and verification.

## Current release follow-up — December 2, 2026

PR #20 is merged and Live, with the redesigned MFA challenge visually confirmed locally and online. [MFA branding and security interpretation](../testing/ADMIN-MFA-BRANDING.md). No authentication bypass has been demonstrated; clean-session live verification is pending.

[Online architecture and release history](../deployment/ONLINE-ARCHITECTURE.md) consolidates verified releases and pending acceptance. UT-006 was merged in PR #8 with managed PostgreSQL/private Storage cutover; the older pending status and totals below are retained as historical snapshots. New GitHub issues are tracked separately from the UT numbering: #9 email recovery (deployed, inbox acceptance pending), #11 private access history and personal QR movements (PRs #12/#13), #14 scan refresh (PR #15), #16 duplicate dashboard shortcuts (PR #17, student UI accepted), #18 teacher mobile layout (PR #19, teacher UI accepted). See [testing index](../testing/README.md). Do not equate merge or CI success with complete live acceptance.

## Findings register — 29 November 2026

| ID | Finding | Priority | Evidence / status |
|---|---|---|---|
| [UT-001](UT-001-role-change-qr.md) | Immutable roles / credential consistency | High | Resolved; immutable roles, 86/86 local and PR CI, merged |
| [UT-002](UT-002-windows-photo-cleanup.md) | Windows photo deletion and safe-updater CI failure | High | Resolved; local 84/84 and Linux/Windows CI passed |
| [UT-003](UT-003-concurrent-access-scans.md) | Concurrent access scans and duplicate visits | High | Resolved for reproduced scenarios; local and PR CI passed; merged |
| [UT-004](UT-004-visitor-approval-transaction.md) | Non-atomic visitor request approval | High | Resolved; local and PR CI passed; merged |
| [UT-005](UT-005-login-counter-concurrency.md) | Concurrent login counter updates | High | Resolved for reproduced scenarios; local and PR CI passed; merged |
| [UT-006](UT-006-hosted-secret-mfa.md) | Hosted secret-key persistence and MFA enforcement | High | Resolved for reproduced startup-policy failures; merged in PR #8 and deployed. Physical MFA and clean-session acceptance remain separate |
| [UT-007](UT-007-dashboard-statistics.md) | Dashboard visitor counts and cross-midnight exits | Medium | Confirmed query behavior; UI regression pending |
| [UT-008](UT-008-password-history-performance.md) | Redundant password-history verification | Medium | Confirmed duplicated code path; performance not measured |
| [UT-009](UT-009-timezone-dst.md) | Timezone-naive campus timestamps | Medium | Confirmed implementation; transition regression pending |
| [UT-010](UT-010-qr-copying-design.md) | Copyable permanent QR credentials | Medium | Design limitation; not a signature forgery |
| [UT-011](UT-011-credential-print-layout.md) | Extra page in credential PDF output | Low | Manually documented in academic report; regression pending |
| [UT-014](UT-014-account-deletion-integrity.md) | Incomplete account deletion dependency handling | High | Source-confirmed incomplete dependency coverage; database reproduction pending |
| [UT-015](UT-015-notice-read-concurrency.md) | Concurrent notice read receipts | Medium | Source-supported concurrency risk; regression pending |
| [UT-016](UT-016-remember-me-session.md) | Remember-me behavior conflicts with password-bound session enforcement | Medium | Source-confirmed conflicting behavior; browser reproduction pending |
| [UT-017](UT-017-missing-campus-image.md) | Missing campus hero photograph | Medium | Resolved; local visual/HTTP and Linux/Windows regression passed |
| [UT-018](UT-018-missing-favicon.md) | Missing website favicon | Low | Resolved; local HTTP, browser visual and Linux/Windows regression passed |

**Historical register: 16 findings, of which eight are resolved for their documented scenarios (UT-001–006 and UT-017–018), leaving eight findings requiring follow-up.** In addition, two historical password-security improvements have been implemented and have passing targeted CI evidence (UT-012 and UT-013). Priorities are engineering assessments, not formal vulnerability severity scores. Source review is not an exhaustive penetration test. The reviewed revision is [eee4029](https://github.com/Peyman-mxli/unitrack/commit/eee402914b70a2b3246002a388b2021fc7eb1b6e).

## Historical corrections — implemented and verified in CI

| ID | Historical correction | Evidence |
|---|---|---|
| [UT-012](UT-012-password-hashing.md) | Explicit salted scrypt hashing and exact password preservation | [5 November fix](https://github.com/Peyman-mxli/unitrack/commit/57118af64983abd4e6e08f4bb467792c2f75a276); targeted test passed; historical plaintext storage not proven |
| [UT-013](UT-013-password-reuse.md) | Per-account password history and reuse prevention | [7 November fix](https://github.com/Peyman-mxli/unitrack/commit/0f5b391763f65d6a2b6e91c96c95955cb16655f7); targeted test passed |

**Original journal: 18 records (8 resolved findings UT-001–006 and UT-017–018, 8 remaining findings, 2 historical improvements UT-012/013).** New GitHub issues are tracked separately; resolution applies only to verified scenarios. Local database verification remains separate.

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

## Verified resolution — 29 November 2026

I reran the previously failing visitor-photo test locally: before the correction it failed in 3.047 s with WinError 32 and an unclosed-file warning; after the correction it passed in 3.109 s. I then ran the full local Windows suite at `b4277e1`: all 84 tests passed in 38.353 s. GitHub Actions independently confirmed Linux 84/84 (23.286 s), a successful Windows updater job (84/84 in three reported runs: 49.822 s, 53.678 s and 47.426 s), and a successful security audit. [Fix commit](https://github.com/Peyman-mxli/unitrack/commit/b4277e1af1d2ea495574a0a6043dfb143b01ee80) · [Linux integration job](https://github.com/Peyman-mxli/unitrack/actions/runs/46257204231/job/141328435998) · [Windows updater job](https://github.com/Peyman-mxli/unitrack/actions/runs/46257204231/job/141328435688) · [Security audit](https://github.com/Peyman-mxli/unitrack/actions/runs/46257204269). Both homepage asset regressions also passed. The test-client response lifecycle correction resolves the demonstrated Windows CI defect; simultaneous production photo reads and durable cleanup after deletion failure are not validated by this result. Four unrelated static-file ResourceWarnings and email configuration/fallback log entries were observed in the local full run. See the [testing guide](../testing/README.md) and [test report](../testing/2026-11-29-windows-verification.md). The tests use isolated SQLite data; test-generated private image files can still be written under the project tree. No real photos or secrets are published.

## Verified local results — 29 November 2026

The immutable-role implementation [fd63fe3](https://github.com/Peyman-mxli/unitrack/commit/fd63fe3d1f414149fb16b0cd105f1f797cef9ca6) passed both targeted tests in 7.149 seconds and the full Windows suite (86/86 in 39.925 seconds). No failures or errors. Four static-file ResourceWarnings and SMTP configuration/fallback diagnostics remain. PR CI passed; merged into main. No sensitive values are published. See [actual tests and results](../testing/2026-11-29-immutable-roles.md).

## Cross-platform verification and integration — 29 November 2026

[Pull request #3](https://github.com/Peyman-mxli/unitrack/pull/3) passed all checks at revision `830a899`: [Linux](https://github.com/Peyman-mxli/unitrack/actions/runs/46263620897/job/141348573032) ran 86 tests in 16.821 s; [Windows updater](https://github.com/Peyman-mxli/unitrack/actions/runs/46263620897/job/141348573195) ran 86 tests in 50.496 s and two additional 84-test runs (48.117 s, 47.652 s), all OK. [Security audit](https://github.com/Peyman-mxli/unitrack/actions/runs/46263620940) succeeded. Merged into main at [028cc59](https://github.com/Peyman-mxli/unitrack/commit/028cc59e416aa07aec0a676aba854901c15a27dc). Local Windows previously passed 86/86 in 39.925 s. UT-001 is resolved under the approved application-level immutable-role policy. Direct database/bulk writes, reversible deactivation, distinct registration identifiers, temporary visitor-pass retirement and privileged provisioning remain limitations/follow-up concerns. Post-merge workflow results are not yet recorded.


## UT-004 — Atomic visitor approval, resolved and merged

At [55add52](https://github.com/Peyman-mxli/unitrack/commit/55add521330012c4669e480302ff343a74de5d75), visitor request review claims a pending request before pass issuance and commits pass, status and reviewer metadata together. The original regression failed in 2.238 s (one orphaned pass); all three corrected regressions passed in 2.422 s, and the full Windows suite passed 89/89 in 39.034 s. No database migration was required. I verified all PR checks at `2e0b5d8`: [Linux integration](https://github.com/Peyman-mxli/unitrack/actions/runs/46265104102/job/141353250039) 89/89 in 28.142 s; [Windows updater](https://github.com/Peyman-mxli/unitrack/actions/runs/46265104102/job/141353250193) 89/89 in 33.677 s and two pre-merge main synchronization/recovery runs (86/86 in 30.454 s and 29.714 s). The Windows PowerShell 5.1 updater, new-laptop synchronization and locked-folder recovery steps passed. [Security audit](https://github.com/Peyman-mxli/unitrack/actions/runs/46265104092) passed both dependency and committed database/secret-file checks. I merged [PR #4](https://github.com/Peyman-mxli/unitrack/pull/4) into main at [6e8b8e0](https://github.com/Peyman-mxli/unitrack/commit/6e8b8e07770c36780f3fcee12450c64e6def61b3). Post-merge CI is not yet verified; historical partial passes, concurrent deactivation and other database engines remain outside the verified scope. Historical partial passes and other database engines are not verified.

[Implementation, test code and results](../testing/2026-11-29-atomic-visitor-approval.md).


## UT-003 — Verified concurrency correction, resolved and merged

I reproduced duplicate open visits for permanent university credentials and visitor passes (both original tests failed in 2.653 s, with two HTTP 200 responses and two rows per credential instead of one). At [b5533c9](https://github.com/Peyman-mxli/unitrack/commit/b5533c9f20fba61c786f8ae16f29856cee67d2bc), I serialized scan state transitions using transaction-scoped writes on the member/pass row, refreshed visit state, made checkout conditional on an open record, and preserved the two-second duplicate window using the request arrival timestamp. Corrected local Windows regressions passed 4/4 in 14.904 s; the full isolated SQLite integration suite passed 93/93 in 52.582 s at `af0cd8b` (documentation-only changes after the fix). I verified all PR checks at `a404cbb`: [Linux integration](https://github.com/Peyman-mxli/unitrack/actions/runs/46271118343/job/141372023027) 93/93 in 38.746 s; [Windows updater](https://github.com/Peyman-mxli/unitrack/actions/runs/46271118343/job/141372023148) 93/93 in 56.249 s, plus two pre-merge main synchronization/recovery runs (89/89 in 42.508 s and 42.326 s). The PowerShell 5.1 updater, new-laptop synchronization and locked-folder recovery passed. [Security audit](https://github.com/Peyman-mxli/unitrack/actions/runs/46271118425) passed both dependency and committed database/secret-file checks; pip-audit reported no known vulnerabilities. I merged [PR #5](https://github.com/Peyman-mxli/unitrack/pull/5) into main at [52903aa](https://github.com/Peyman-mxli/unitrack/commit/52903aa4d6a214a434debc6fcfccd6da779a1ded). Post-merge CI is not yet verified. No schema migration or historical record cleanup was performed. Database-level uniqueness, legacy credential concurrency, other database engines and races with credential replacement/revocation/deactivation remain unverified.

[Actual implementation, test source and results](../testing/2026-11-29-concurrent-access-scans.md).


## UT-005 — Verified authentication concurrency correction, resolved and merged

I reproduced four authentication concurrency defects: conflicting initial security-state creation, lost failed-login increments, duplicate lock notification calls, and an IP limiter race admitting a request beyond its configured capacity. The account correction is [bbd1916](https://github.com/Peyman-mxli/unitrack/commit/bbd191613e24e3e79b42874c4a1b3f2c8baebb7b); the rate limiter correction is [1b06db8](https://github.com/Peyman-mxli/unitrack/commit/1b06db8eb1a813f8e4e57127f067ba9e9e914f8f). I serialize per-account state updates and one-use unlocks, revalidate successful password checks before clearing counters, and reserve rate-limited requests transactionally before processing them. Existing thresholds, windows and CSRF ordering remain unchanged. Actual Windows SQLite results: original account tests 2 failures and 1 error in 3.108 s; corrected account tests 6/6 in 6.777 s; intermediate full suite 99/99 in 57.152 s; original IP test 1 failure in 2.322 s; combined targeted tests 9/9 in 10.158 s; combined full suite 102/102 in 59.634 s. I verified PR CI at `1893b7d`: [Linux integration](https://github.com/Peyman-mxli/unitrack/actions/runs/46276612506/job/141389174674) 102/102 in 37.247 s; [Windows updater](https://github.com/Peyman-mxli/unitrack/actions/runs/46276612506/job/141389175009) 102/102 in 69.226 s plus two pre-merge main synchronization/recovery runs (93/93 in 61.317 s and 56.993 s). PowerShell 5.1 updater, new-laptop synchronization and locked-folder recovery passed. [Security audit](https://github.com/Peyman-mxli/unitrack/actions/runs/46276612487) passed dependency and committed database/secret-file checks; pip-audit reported no known vulnerabilities. I merged [PR #6](https://github.com/Peyman-mxli/unitrack/pull/6) into main at [75529ca](https://github.com/Peyman-mxli/unitrack/commit/75529cae4c411818aabc4e4819330b8be524b5a5). Post-merge CI has not yet been verified. No schema migration is required. PostgreSQL locking and isolation behavior, production contention, and real SMTP delivery remain unverified.

[Implementation, regression test source and actual results](../testing/2026-11-29-authentication-concurrency.md).


## UT-006 — Full local deployment security verification

I reproduced four hosted/production startup-policy failures (4 failures in 2.166 s at [c5d9cd6](https://github.com/Peyman-mxli/unitrack/commit/c5d9cd6f2cb600a6bcc0107bc5e8ec5fd8b4679d)): missing and short hosted secrets were accepted, and simulated hosted and production configurations allowed administrator MFA to be disabled. In [cb02bc7](https://github.com/Peyman-mxli/unitrack/commit/cb02bc76745a3f9c66b59e332ff3873d3adec9a6), I enforced an explicit persistent secret (32-character minimum excluding surrounding whitespace for validation), mandatory administrator MFA, secure HttpOnly SameSite=Lax session and remember cookies, operator-only scanning, and disabled local self-scanning and debug in hosted/production modes. I retained the exact existing configured key and local private key fallback. Actual Windows results: eight targeted regressions passed in 3.611 s; full integration suite passed 110/110 in 63.588 s. Synthetic key continuity across application instances was tested. No migration or key rotation is included. PR CI and private deployment readiness remain pending. Actual Render settings, live credential continuity and operational recovery are unverified.

[Implementation, regression tests and actual results](../testing/2026-11-30-hosted-secret-mfa.md).
