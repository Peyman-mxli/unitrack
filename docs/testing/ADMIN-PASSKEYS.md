# Administrator passkeys — opt-in pilot

Status: compatibility release merged and deployed; production schema migrated and feature activation deployment initiated. Physical acceptance and account recovery remain pending. Historical draft notes below describe earlier checkpoints.

## Goal and observed incident

Replace routine typed administrator verification codes with user-verified WebAuthn credentials. Existing TOTP and recovery remain available during the migration. A read-only production inspection confirmed an enrolled account had consumed all eight recovery codes; this does not prove a TOTP fault. No account reset or database write was performed.

## Architecture

Password authentication remains the first factor. Registration requires existing enabled administrator MFA and a factor verified within five minutes. The current password session binding, administrator role, temporary-password gate, CSRF and database-backed MFA rate limiting are retained. The server verifies exact configured origin, RP ID, cryptographic challenge, signature and user verification through the pinned open-source webauthn library. Database-backed challenges expire in two minutes and are consumed before verification; replayed Flask cookies cannot restore consumed challenges. Credentials store public keys, not biometrics. Credential removal is scoped to the administrator and RP; sessions authenticated with a removed credential cease to qualify. Existing TOTP remains an alternative. Browser hints request platform or hybrid phone UI; browser and OS determine actual choices.

The new interface reuses existing branding. Modern WebAuthn JSON APIs are required; unsupported browsers retain the TOTP form. Production and localhost are separate RP IDs; never test a draft against production data. Windows Hello and Android cross-device pairing require physical acceptance. Use trusted HTTPS on localhost, with a certificate that includes localhost; do not silently change existing QR base URLs.

## Rollout gates

1. Isolated SQLite/Chromium virtual authenticator and negative tests, Linux/Windows CI and dependency/security review.
2. Verify backup restoration. Review the database migration separately, including ownership, runtime grants, RLS, sequence privileges and exact metadata inventory. Deploy a compatibility release with UNITRACK_ADMIN_PASSKEYS=false before adding tables; it accepts either the original inventory or the complete two-table addition, not partial or unrelated differences. Do not revert to the pre-compatibility release once the new tables exist. The [draft additive migration](sql/DRAFT-admin-passkey-schema.sql) has not been executed. No live migration in this draft.
3. Rehearse the additive migration on disposable PostgreSQL. Verify restricted runtime identity/TLS and deny direct public API access.
4. Coordinate owner-verified recovery of the locked-out administrator separately. Password-only enrollment for an already-enrolled administrator is forbidden. Preserve the SECRET_KEY, data and existing credentials. No production recovery reset in this draft.
5. Enable explicitly in a controlled release only after approval. Enroll and test two devices before relying on passkeys. Verify anonymous/non-admin rejection, password-only dashboard denial, wrong RP/origin, replay, invalid signature, absent UV, duplicate registration, stale sessions, revocation, rate limiting, CSRF and fallback.
6. Revisit removal of TOTP only after a separately designed, audited and tested recovery policy. This draft does not eliminate TOTP setup for new accounts or provide all-device-loss recovery.

References: https://www.w3.org/TR/webauthn-3/ ; https://pypi.org/project/webauthn/ ; https://developer.mozilla.org/en-US/docs/Web/API/PublicKeyCredential

Actual testing: pending. No production release, database migration, administrator enrollment or physical-device testing is claimed.

## Session-binding follow-up and browser gate

The MFA verification tag is now bound to the specific enrolled record as well as the password. Existing pre-upgrade MFA sessions must verify again; a replaced enrollment invalidates prior verified sessions. The synthetic integration test checks this. The real Chromium virtual-authenticator gate uses loopback and disposable SQLite, registers a resident credential through the browser and signs in through the rendered interface. Physical Windows Hello and phone pairing remain separate tests. The first pilot revision (3b34ecb) passed 166 integration tests and four CI jobs; the follow-up revision is unverified until its own CI completes.

## Disposable PostgreSQL gate

A separate CI workflow provisions PostgreSQL 17 with synthetic roles and records, rehearses the additive migration, checks private-schema ownership/RLS and runtime CRUD, compares all 32 tables and columns to the ORM, and restores a synthetic pre-migration pg_dump to a separate database. This is not a production backup or verification of Supabase TLS/role identity. The actual production backup restoration and cutover remain required. No production SQL is executed by CI.

## Production rollout — December 13, 2026

PR #21 merged at c8663a8 after integration, Windows, Chromium virtual authenticator, security audit and disposable PostgreSQL rehearsal workflows passed. Main push tests and security audit also passed. Render compatibility deployment dep-dcf97tmtlv9c73cqghu0 reported Live. Operator created a private TLS verify-full custom PostgreSQL application-schema backup (145706 bytes), restored it in an isolated PostgreSQL 17 Docker container with no network, and verified 30 tables, seven users, one MFA enrollment and eight recovery records. This backup covers the application database, not Storage objects or cluster-wide roles.

Production preflight matched these aggregate counts. Applied the reviewed additive schema through the migration API (transaction wrapper supplied by migration runner, RESET ROLE before migration bookkeeping). Post-migration readback confirmed 32 tables, seven users, one MFA enrollment, eight recovery records, two empty new tables owned by unitrack_owner with RLS and restricted runtime policies, zero unauthorized API roles with CRUD privileges; security advisor returned no lints. No existing application rows, passwords, application signing key or Storage objects were changed by migration. Render UNITRACK_ADMIN_PASSKEYS=true was added without replacing other variables; deployment dep-dcf9g8avcj2c73cg9dq0 initiated. Latest observed activation status update_in_progress; live and browser acceptance not yet verified. Existing administrator remains locked out because no unused recovery codes are available. Plan a privately generated one-use recovery credential and owner device registration; never record raw codes or hashes in GitHub.
