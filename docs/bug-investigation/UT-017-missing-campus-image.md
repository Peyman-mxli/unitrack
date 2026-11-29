# UT-017 — Missing campus hero photograph

[Investigation index](README.md)

**Owner:** Peyman Miyandashti — UniTrack developer  
**Recorded:** 29 November 2026  
**Priority:** Medium (visual/functional defect)  
**Status:** Resolved — asset restored, local visual and HTTP checks passed, Linux and Windows regression tests passed.

## What I found

While opening the public homepage locally, I observed repeated HTTP 404 responses for the campus photograph. The homepage itself returned HTTP 200.

```text
GET / HTTP/1.1 200
GET /static/img/upbc-campus-enhanced.jpg HTTP/1.1 404
```

## Root cause

The landing template references a file absent from the reviewed Git tree:

```html
src="{{ url_for('static', filename='img/upbc-campus-enhanced.jpg') }}"
```

The onerror handler hides the unavailable image, so the homepage can still render. The repository path history query returned no commits for that exact image path. The existing homepage integration test checks the filename in rendered HTML, but does not request the file to verify availability. I have not established whether a copy exists outside the repository or whether a previous uncommitted copy was lost.

## Impact

The intended campus background is missing, browser requests return 404, and the existing test can pass despite the broken asset.

## My proposed fix

I will locate the original authorized campus photograph or obtain an appropriate replacement with publication rights. I will commit the correct asset to app/static/img/upbc-campus-enhanced.jpg or update the template to reference an approved existing asset. I will preserve the current landing-page layout. I will add a test requesting the image and checking its response status and content type, rather than only checking its filename in the HTML.

## Verification plan

Open the homepage in Spanish and English. Confirm the image is visible, request its static URL directly and verify HTTP 200 (or 304 on a cached request). Capture a redacted homepage screenshot before and after; no personal credentials should appear. Confirm the regression suite passes.

## Affected files

- [Landing template, lines 392–396](https://github.com/Peyman-mxli/unitrack/blob/997aca1739db0830a2c4d39e2de9c36a418147fa/app/templates/public_landing.html#L392-L396)
- [Homepage integration test](https://github.com/Peyman-mxli/unitrack/blob/997aca1739db0830a2c4d39e2de9c36a418147fa/tests/test_unitrack.py#L967-L998)
- [Reviewed image directory](https://github.com/Peyman-mxli/unitrack/tree/997aca1739db0830a2c4d39e2de9c36a418147fa/app/static/img)

**Fix commit:** Pending. **Evidence:** developer-supplied local Flask terminal output at 01:56:40 and 01:56:56 campus time. Screenshot requested, not yet provided.

## Before-fix visual evidence — 29 November 2026

I captured the public Spanish homepage in Chrome at http://127.0.0.1:5000. The hero shows the purple fallback gradient without the intended campus photograph; the browser tab displays a generic globe icon. These observations corroborate the previously recorded HTTP 404 responses. The page itself renders normally. A privacy-cropped screenshot was prepared for the repository; binary attachment upload is pending. Intended evidence path: `docs/bug-investigation/evidence/UT-017-UT-018-before-fix.png`. No fix or after-fix verification is claimed.

## Replacement asset preparation — 29 November 2026

I selected a user-supplied campus image and approved an AI-enhanced version with improved landscaping. The enhanced image is an illustrative depiction, not an unaltered documentary photograph. I prepared a valid progressive JPEG (1665 × 945 pixels, 512856 bytes) named `upbc-campus-enhanced.jpg`. The existing hero template already references `app/static/img/upbc-campus-enhanced.jpg`, and its CSS already positions the image behind a purple gradient overlay; no layout changes are required for this restoration.

The binary asset still needs to be copied into the local static image directory and uploaded to the corresponding GitHub path. The available connector does not accept local binary file references directly. I will verify that the image returns HTTP 200 and capture the after-fix homepage before marking this issue resolved. Publication rights for the source photo should be confirmed.

## After-fix local visual verification — 29 November 2026

I installed the approved JPEG in the local static image directory and refreshed the homepage. The supplied screenshot at 02:50 campus time shows the enhanced campus background behind the existing purple overlay, with the main text, navigation and role panel intact. Local visual acceptance is passed for the Spanish desktop homepage. The generic browser-tab icon remains a separate finding (UT-018). The GitHub tree still lacks the JPEG; publication of the asset, HTTP response regression testing, bilingual/mobile verification and final closure remain pending. No remote fix commit is claimed yet.

## Repository asset verified — 29 November 2026

The approved JPEG is now present in `app/static/img/upbc-campus-enhanced.jpg` on main, uploaded in [commit 456b9d8](https://github.com/Peyman-mxli/unitrack/commit/456b9d81d9d033798c50168cfe83e105e429ba0a). The Git tree reports 512,856 bytes and blob SHA `8dcc05abf868e1b55990397e53b155a1215ef6e7`; fetching the base64 representation confirms the JPEG signature. The desktop Spanish homepage already passed local visual acceptance. I added a regression test that requests the actual JPEG, checks its status, MIME type and signature, and closes the response. The new test has not yet been run; full closure awaits its CI result and optional bilingual/mobile visual checks. Screenshot binary uploads remain pending.

## Live Windows verification and cross-platform regression — 29 November 2026

After fast-forward synchronization to `688c9f3` with a clean working tree, I executed `scripts/check_homepage_assets.py` against the running local UniTrack instance. Both assets passed their HTTP 200, MIME-type and binary signature checks:

```text
/static/img/upbc-campus-enhanced.jpg: PASS (HTTP 200)
/favicon.ico: PASS (HTTP 200)
```

Both dedicated asset regression tests also passed in [Linux CI](https://github.com/Peyman-mxli/unitrack/actions/runs/46255151985/job/141321981200) and [Windows CI](https://github.com/Peyman-mxli/unitrack/actions/runs/46255151985/job/141321980941). Linux passed all 84 tests; Windows passed 83 of 84, with the pre-existing visitor-photo cleanup failure UT-002. The [security audit](https://github.com/Peyman-mxli/unitrack/actions/runs/46255152000) passed. The campus image is already visually verified; the final browser-tab screenshot for the favicon and repository screenshot uploads are still pending. These are verification results, not a claim that the entire application is defect-free.
