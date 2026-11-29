# UT-018 — Missing website favicon

[Investigation index](README.md)

**Owner:** Peyman Miyandashti — UniTrack developer  
**Recorded:** 29 November 2026  
**Priority:** Low  
**Status:** Resolved — local HTTP, browser-tab visual verification and Linux/Windows regression tests passed.

## What I found

While loading the public homepage, my browser requested the default favicon URL twice and received HTTP 404.

```text
GET /favicon.ico HTTP/1.1 404
```

## Root cause

The public landing template does not declare a favicon in its head. The reviewed repository contains no matching favicon image in app/static/img, and the application factory contains no favicon route. Browsers commonly request /favicon.ico automatically when no explicit icon is declared.

## Impact

The browser tab may lack a project icon and the local server logs contain unnecessary 404 responses. This does not prevent authentication or normal homepage rendering.

## My proposed fix

I will use an approved existing UniTrack logo or create a suitable small icon, declare it in the public and shared page templates, and optionally provide a consistent /favicon.ico response for clients that request the default URL. I will confirm that the chosen file format and MIME type match.

Example template markup, proposed rather than applied:

```html
<link rel="icon" type="image/png"
      href="{{ url_for('static', filename='img/unitrack_logo.png') }}">
```

## Verification plan

Check the browser tab in a fresh browser session, verify the declared icon returns HTTP 200, and test the fallback favicon route if implemented. Confirm no new favicon 404 appears after clearing cached requests. Add a static-asset regression test.

## Affected source

- [Public landing page head](https://github.com/Peyman-mxli/unitrack/blob/997aca1739db0830a2c4d39e2de9c36a418147fa/app/templates/public_landing.html#L1-L12)
- [Application factory](https://github.com/Peyman-mxli/unitrack/blob/997aca1739db0830a2c4d39e2de9c36a418147fa/app/__init__.py)

**Fix commit:** Pending. **Evidence:** developer-supplied local Flask terminal output, 29 November 2026.

## Before-fix visual evidence — 29 November 2026

I captured the public Spanish homepage in Chrome at http://127.0.0.1:5000. The hero shows the purple fallback gradient without the intended campus photograph; the browser tab displays a generic globe icon. These observations corroborate the previously recorded HTTP 404 responses. The page itself renders normally. A privacy-cropped screenshot was prepared for the repository; binary attachment upload is pending. Intended evidence path: `docs/bug-investigation/evidence/UT-017-UT-018-before-fix.png`. No fix or after-fix verification is claimed.

## Implementation — 29 November 2026

I added an explicit PNG favicon link to the public landing and shared role/authentication templates, and a fixed `/favicon.ico` route serving the existing public UniTrack PNG. Only this public icon endpoint is treated like static assets by the session/presence guards. No credential, user or database data is exposed. Added `test_public_favicon_and_logo_are_served`, asserting HTTP 200, PNG content type, PNG signature and the bilingual homepage's favicon declaration. Verification in CI and a fresh local browser is pending. The original screenshot showed the generic globe; the after-fix screenshot has not yet been supplied.

## Automated verification — 29 November 2026

The [Linux CI job](https://github.com/Peyman-mxli/unitrack/actions/runs/46254566719/job/141320150755) for commit `8cade658406cfab4878194b6f79bae5fa0b7f10e` explicitly passed `test_public_favicon_and_logo_are_served`; all 83 tests passed. The Windows job still fails on the unrelated existing photograph cleanup issue UT-002. Local browser verification of the updated favicon remains pending.

## Live Windows verification and cross-platform regression — 29 November 2026

After fast-forward synchronization to `688c9f3` with a clean working tree, I executed `scripts/check_homepage_assets.py` against the running local UniTrack instance. Both assets passed their HTTP 200, MIME-type and binary signature checks:

```text
/static/img/upbc-campus-enhanced.jpg: PASS (HTTP 200)
/favicon.ico: PASS (HTTP 200)
```

Both dedicated asset regression tests also passed in [Linux CI](https://github.com/Peyman-mxli/unitrack/actions/runs/46255151985/job/141321981200) and [Windows CI](https://github.com/Peyman-mxli/unitrack/actions/runs/46255151985/job/141321980941). Linux passed all 84 tests; Windows passed 83 of 84, with the pre-existing visitor-photo cleanup failure UT-002. The [security audit](https://github.com/Peyman-mxli/unitrack/actions/runs/46255152000) passed. The campus image is already visually verified; the final browser-tab screenshot for the favicon and repository screenshot uploads are still pending. These are verification results, not a claim that the entire application is defect-free.

## Final browser visual verification — 29 November 2026

I inspected the supplied Chrome screenshot at 03:22 local time. The tab displays a small white icon in place of the original generic globe, and the campus hero remains visible with its purple overlay. Together with the previously passed live HTTP checks and both platform-specific regression tests, this closes the missing-favicon defect. The icon is small and low-detail at tab scale; a larger or more legible design could be considered separately. The screenshot has been inspected but its binary has not been uploaded to the repository.
