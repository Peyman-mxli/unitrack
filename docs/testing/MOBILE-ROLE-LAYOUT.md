# Bug #18 — Teacher dashboard clipped on mobile in portrait orientation

**Reported:** December 1, 2026  
**Category:** responsive layout / usability defect  
**Environment:** deployed UniTrack, mobile browser in portrait orientation  
**Status:** merged and deployed; teacher portrait dashboard accepted December 1, 2026; remaining physical-device checks pending.

## 1. How I found the defect

I tested UniTrack on a phone. The student and administrator layouts appeared usable, but the teacher account showed a desktop-style sidebar beside a narrow clipped strip of content. Turning the phone sideways was necessary to see the dashboard. The supplied screenshots demonstrate the visual symptom. Worker and visitor accounts were not physically tested, so I reviewed their implementation rather than claiming they had the same defect. No actual account names, photos or credentials are retained here.

## 2. Reproduction and expected behavior

1. Sign in as a teacher on a phone in portrait orientation.
2. Open Tablero and observe whether the sidebar and main content remain side-by-side.
3. Compare with a student account at the same screen width.
4. Repeat at narrow widths and on Control de Acceso and Configuración.

Expected: navigation stacks above main content in portrait orientation, text and controls fit within the viewport, dashboard cards stack, and the desktop layout remains usable. Wide history tables may scroll horizontally within their own wrapper, not force the entire page to be wider.

## 3. Confirmed source cause

The teacher base had a fixed 260px sidebar in a horizontal flex layout and no mobile media queries. Its dashboard also used three-column statistics, a two-column details grid and horizontal actions without responsive stacking. Student and worker base templates already had breakpoints at 900, 640 and 420 pixels. Visitor navigation already wrapped but narrow form controls, long text and pass padding warranted additional defensive styling.

## 4. How I corrected the problem

- `app/templates/professor_base.html`: add portrait breakpoints at 900, 640 and 420px; stack header, profile, sidebar and main content; size logos, padding and tap targets; allow long names to wrap.
- `app/templates/professor_dashboard.html`: shrinkable grids, single-column cards/details, stacked hero/actions and full-width mobile buttons.
- `app/templates/personal_dashboard.html`: strengthen existing mobile layout with shrinkable cards, wrapped long text, full-width hero content and readable actions.
- `app/templates/credential_visitor_base.html`, `credential_visitor.html`, `credential_visitor_pass.html`: strengthen mobile navigation, form sizing, long identity text and pass layout while retaining printing behavior.
- `app/templates/admin_access_control.html`: shared mobile scanner grid and input sizing; retain horizontal scrolling inside history tables.

Existing student and administrator base layouts are preserved. No application authorization, QR registration behavior, records, schema or credentials change. The independent duplicate shortcut fix is tracked in issue #16 / PR #17; both should be included in the final deployed main revision.

## 5. Browser regression

`scripts/check_mobile_layout.py` uses the existing integration test fixture to create an isolated temporary SQLite database and synthetic accounts, including a linked visitor pass. A headless Chromium browser receives the rendered application through an intercepted local test origin. Non-GET and external requests are blocked.

The test checks 320, 360, 390, 430 and 1280 CSS pixel widths across student, teacher, worker, administrator and visitor pages. It checks document width, main content bounds, member sidebar stacking, desktop sidebar separation, selected component clipping and teacher action target sizes. Teacher/worker configuration and visitor pass pages are included. The Linux CI workflow installs browser-test tooling only in CI; production Python requirements are unchanged.

This is browser layout regression, not proof of every physical phone/browser or of camera hardware. CI results and actual phone acceptance are pending.

## 6. Production acceptance

- Verify all checks on the exact revision and merge/deploy after release review.
- In portrait mode, open teacher dashboard, access control and configuration; verify no sideways rotation is required.
- Repeat worker dashboard/access/configuration, visitor portal and linked pass.
- Confirm student/admin layouts continue to work, and desktop view remains unchanged in structure.
- Verify history tables scroll within the table and camera controls remain visible.
- Record sanitized screenshots/results and close issue after acceptance.

[Issue #18](https://github.com/Peyman-mxli/unitrack/issues/18).


## December 1 verification

[PR #19](https://github.com/Peyman-mxli/unitrack/pull/19) merged at 254d4ed after integrating PR #17 and pinning Ubuntu 24.04 for Chromium compatibility. All CI passed: 165 integration tests and 60 Chromium layout checks ([run](https://github.com/Peyman-mxli/unitrack/actions/runs/46707392981)); [security audit](https://github.com/Peyman-mxli/unitrack/actions/runs/46707392752). Render confirmed Live and the operator confirmed the teacher portrait defect was fixed. Issue #18 closed. Physical worker/visitor camera and other-device acceptance remains separate.
