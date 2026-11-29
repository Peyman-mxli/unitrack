# UT-014 — Incomplete account deletion dependency handling

[Investigation index](README.md)

**Owner:** Peyman Miyandashti — UniTrack developer and remediation owner  
**Recorded:** 29 November 2026  
**Priority:** High (engineering priority, not formal CVSS)  
**Status:** Source-confirmed incomplete dependency coverage; database reproduction pending  
**Reviewed revision:** [17a4561](https://github.com/Peyman-mxli/unitrack/commit/17a456163c20f03ec296c8211ff89c1ed5842da4)

## What I found

I found that the deletion protection checks attendance, access, credential, visitor, validation and audit references, but does not cover every model that refers to a user. The deletion operation removes several security-state tables but not notice receipts, support references or MFA records.

## Root cause and evidence

Foreign keys in the omitted models refer to users.id. Without a matching deletion policy, a database enforcing foreign keys may reject deletion; a database not enforcing them may retain orphaned records. I have not reproduced either outcome against the actual local database.

## Impact

Deletion can fail with a generic error, or retained account-linked data may become inconsistent. Do not remove support or security history indiscriminately.

## My proposed fix

I will inventory all user references, define retain/anonymize/delete policy by table, use one transaction, and verify referential integrity on both SQLite and PostgreSQL. Prefer deactivation where history must be preserved; handle MFA and disposable read-state records according to policy. I will not run destructive cleanup on real records.

## Regression and acceptance plan

Create synthetic accounts with only notice receipts or support references, then verify the intended deletion/deactivation behavior and no orphaned references. Include MFA records and both supported databases. Use a read-only foreign_key_check on the existing local SQLite file before any migration.

## Affected source

- [app/routes/admin_views.py#L279-L325](https://github.com/Peyman-mxli/unitrack/blob/17a456163c20f03ec296c8211ff89c1ed5842da4/app/routes/admin_views.py#L279-L325)
- [app/routes/admin_views.py#L1874-L1920](https://github.com/Peyman-mxli/unitrack/blob/17a456163c20f03ec296c8211ff89c1ed5842da4/app/routes/admin_views.py#L1874-L1920)
- [app/models/university_notice_read_model.py](https://github.com/Peyman-mxli/unitrack/blob/17a456163c20f03ec296c8211ff89c1ed5842da4/app/models/university_notice_read_model.py)
- [app/models/support_conversation_model.py](https://github.com/Peyman-mxli/unitrack/blob/17a456163c20f03ec296c8211ff89c1ed5842da4/app/models/support_conversation_model.py)
- [app/models/support_reply_model.py](https://github.com/Peyman-mxli/unitrack/blob/17a456163c20f03ec296c8211ff89c1ed5842da4/app/models/support_reply_model.py)
- [app/models/admin_mfa_model.py](https://github.com/Peyman-mxli/unitrack/blob/17a456163c20f03ec296c8211ff89c1ed5842da4/app/models/admin_mfa_model.py)

## Resolution

Investigation recorded. Implementation, regression tests and fix commit remain pending. This is an AI-assisted source review, documented in the maintainer's first-person voice.


## Related UT-001 hardening

The immutable-role branch adds issued permanent credentials to deletion protection, verified locally. This is not a complete resolution of the other dependency-handling issues in UT-014.
