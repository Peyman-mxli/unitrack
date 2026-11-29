# UT-016 — Remember-me behavior conflicts with password-bound session enforcement

[Investigation index](README.md)

**Owner:** Peyman Miyandashti — UniTrack developer and remediation owner  
**Recorded:** 29 November 2026  
**Priority:** Medium (engineering priority, not formal CVSS)  
**Status:** Source-confirmed conflicting behavior; browser reproduction pending  
**Reviewed revision:** [17a4561](https://github.com/Peyman-mxli/unitrack/commit/17a456163c20f03ec296c8211ff89c1ed5842da4)

## What I found

I found that the login UI offers Remember me and requests a persistent Flask-Login remember cookie, while the request guard requires a separate password session tag.

## Root cause and evidence

The session tag is written into the Flask session after login. If the ordinary session cookie is lost or expires, a restored Flask-Login remember cookie has no corresponding password session tag. The guard intentionally logs out an authenticated user without that tag. The security rule is legitimate, but the advertised remember-me behavior may not survive a browser restart.

## Impact

Users who select Remember me may be required to sign in again despite a valid remember cookie. This is a usability/configuration contract issue, not a recommendation to weaken session revocation.

## My proposed fix

I will decide whether persistent sign-in is actually required. If not, I will remove the misleading option; if it is, I will implement a separately revocable persistent authentication design with password-change invalidation and appropriate MFA checks. I will never bypass the password-binding guard just to keep a user signed in.

## Regression and acceptance plan

In a disposable browser/test client, sign in with Remember me, remove only the normal session cookie while retaining the remember cookie, and observe behavior. Test password changes and administrator MFA to ensure they still revoke or challenge old sessions.

## Affected source

- [app/routes/auth_routes.py#L1008-L1028](https://github.com/Peyman-mxli/unitrack/blob/17a456163c20f03ec296c8211ff89c1ed5842da4/app/routes/auth_routes.py#L1008-L1028)
- [app/routes/auth_routes.py#L1341-L1368](https://github.com/Peyman-mxli/unitrack/blob/17a456163c20f03ec296c8211ff89c1ed5842da4/app/routes/auth_routes.py#L1341-L1368)
- [app/__init__.py#L843-L862](https://github.com/Peyman-mxli/unitrack/blob/17a456163c20f03ec296c8211ff89c1ed5842da4/app/__init__.py#L843-L862)
- [app/utils/session_security.py](https://github.com/Peyman-mxli/unitrack/blob/17a456163c20f03ec296c8211ff89c1ed5842da4/app/utils/session_security.py)
- [config.py#L92-L100](https://github.com/Peyman-mxli/unitrack/blob/17a456163c20f03ec296c8211ff89c1ed5842da4/config.py#L92-L100)

## Resolution

Investigation recorded. Implementation, regression tests and fix commit remain pending. This is an AI-assisted source review, documented in the maintainer's first-person voice.
