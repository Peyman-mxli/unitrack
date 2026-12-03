# Bug #14 — QR form resubmission changes campus access status

**Discovered:** December 1, 2026.  
**Environment:** UniTrack production on Render, PostgreSQL on Supabase, mobile browser.  
**Severity:** High (proposed; unintended entry/exit records affect data integrity).  
**Status:** merged and deployed (PR #15); automated regression implemented, physical refresh acceptance remains separate.

## 1. How I discovered the problem

I tested the QR registration released through PR #13 on a phone. The student's history showed two entries, two exits and four movements, confirming the previous personal QR registration improvement. When I refreshed the result page, the browser displayed "Confirm Form Resubmission." Continuing submitted the previous scan again. Repeating refresh could alternate the person's entry and exit without a new scan.

The screenshots are user-reported production evidence; the precise number of unintended movements is not independently established. No personal images, identifiers, access tokens, or QR credentials are published in this report.

## 2. Reproduction

1. Sign in to an authorized test account, open Control de Acceso, and submit a valid QR through the camera or manual form.
2. Observe the result and movement count.
3. After the duplicate-scan guard interval, refresh the page.
4. Accept the browser's form resubmission warning.
5. Observe another movement although no deliberate new scan occurred.

Expected: refresh only displays current state and history. Actual: the previous POST can toggle the visit again.

## 3. Root cause

The four permanent-role browser scan handlers and the legacy administrator scanner returned HTML directly from a state-changing POST. The browser therefore treated the result document as a POST navigation. Refreshing and confirming resubmission could resend the same valid reusable QR. The short duplicate-scan guard is not persistent request idempotency.

The registered visitor pass page already returned HTTP 303 after its POST. This existing safe flow is retained and tested.

## 4. How I fixed it

I introduced a shared Post/Redirect/Get implementation in `app/services/scan_browser_flow.py`. Each processed scan (success or rejection) now returns HTTP 303 See Other. The browser loads the result page using GET. One-time bounded feedback is stored in the signed session, scoped to the current actor and route, then consumed by the result GET. The submitted QR/manual code is never copied into redirect parameters or the feedback payload. Only a validated date filter can be propagated.

Updated routes:
- `/student/access-control`
- `/professor/access-control`
- `/personal/access-control`
- `/admin/access-control`
- `/admin/access-control/scanner`

Registered visitor pass POST continues to redirect to its authorized pass GET. Existing scanner permissions, CSRF, official gate versus self-report separation, duplicate guards, and private history remain intact. No schema migration or deletion is needed.

The camera already submits the shared form; the redirect fixes the browser's navigation semantics for both camera and manual entry. Ordinary reload and polling must never write another access movement. This change does not claim exactly-once protection against arbitrary deliberate replay of raw POST requests or network retry before a redirect is received. A previously loaded POST result from before this deployment must be closed, not resubmitted.

## 5. Regression tests

Added `test_browser_scan_redirect_and_refresh_never_toggle_access` in `tests/test_unitrack.py`. It covers student, teacher, worker, administrator gate scanner and legacy administrator scanner. For each route it checks HTTP 303, subsequent GET, three refreshes after aging synthetic timestamps beyond the duplicate guard, unchanged stored visit state/timestamps, deliberate exit via a new scan, repeated refresh after exit, and rejected input redirect without new access records.

Extended `test_registered_visitor_self_report_is_pass_scoped_and_not_gate_presence` with explicit 303 assertions and repeated refresh after entry and exit. Existing browser tests follow redirects while retaining their original result and authorization assertions. These are Flask test-client regressions, not physical camera/browser automation.

## 6. Production verification checklist

- [ ] All four CI checks pass for the exact candidate revision.
- [ ] Merge and deploy after release authorization.
- [ ] On a fresh mobile tab, scan once and verify one movement.
- [ ] Refresh several times, including after the duplicate guard interval; no resubmission prompt, new movement or status change.
- [ ] Deliberately scan again; verify the opposite movement exactly once.
- [ ] Refresh again; verify unchanged totals and status.
- [ ] Repeat for teacher, worker, administrator and registered visitor.
- [ ] Record sanitized evidence in GitHub and close only after acceptance.

Historical movements are retained. Unintended previous events require separately authorized reconciliation from trustworthy evidence; they cannot be reliably identified just from timestamps.

[Issue #14](https://github.com/Peyman-mxli/unitrack/issues/14). Related QR-registration follow-up: PR #13 / issue #11.


## December 1 release follow-up

[PR #15](https://github.com/Peyman-mxli/unitrack/pull/15) merged at 20583f9 and is included in later verified deployments 254d4ed and e4c4806. HTTP 303 Post/Redirect/Get prevents browser refresh of the resulting GET page from repeating the preceding scan POST; it does not guarantee universal raw POST idempotency. Physical-device acceptance is distinct from automated regression evidence.
