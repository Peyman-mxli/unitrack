# Administrator MFA — branded responsive authentication

## Discovery

On December 1, 2026, I reviewed the administrator two-factor verification screen. Its plain grey background, small generic title and blue button did not match the UniTrack homepage branding. The authentication workflow itself was functioning; this is a presentation and usability improvement, not a reported authentication bypass.

## Design changes

- Reuse `app/static/img/upbc-campus-enhanced.jpg`, the same campus photograph as `public_landing.html`.
- Reuse `UPBCmark.png`, the UniTrack wordmark and the burgundy homepage header; include the existing `unitrack_logo.png` favicon.
- Add a readable gradient overlay, desktop two-column layout, white authentication card, purple primary action, visible keyboard focus, and mobile stacking at 820px. Recovery codes use one column at narrow widths.
- Apply the shared template to verification, enrollment and recovery-code display. Preserve all form methods/actions, CSRF tokens, field names, input lengths, TOTP/recovery semantics and POST logout. No database, provider, credential or authentication service changes.

## Regression and acceptance

The existing MFA integration test checks the branding in all three states and verifies static assets return images, while retaining real enrollment, challenge, one-use recovery and replay checks. The Chromium regression adds the real setup and challenge routes at 320, 360, 390, 430 and 1280 CSS pixels using the isolated synthetic SQLite fixture. It checks layout bounds, loaded logo, background reference and minimum form control heights. No production requests.

CI and browser visual acceptance were pending at submission; see the subsequent verification below. Verify the campus image, readable labels, successful login, invalid code feedback, keyboard focus and mobile layout before deployment. Do not reenroll or reset a live administrator solely to test presentation. Never record recovery codes or TOTP secrets in screenshots.

## Release and acceptance — December 2, 2026 (campus time; December 3 UTC deployment)

[PR #20](https://github.com/Peyman-mxli/unitrack/pull/20) merged at [e4c4806](https://github.com/Peyman-mxli/unitrack/commit/e4c4806b8115f906b43ec1462f705d6b12cffb35). All four CI jobs passed: Linux/Windows tests and both security audit jobs. Linux logs record 165 tests in 54.454 s and 70 Chromium page/viewport checks (60 existing plus ten MFA checks). [Test run](https://github.com/Peyman-mxli/unitrack/actions/runs/46794978313) | [Security audit](https://github.com/Peyman-mxli/unitrack/actions/runs/46794978392). Render deployment dep-dc8hmrvlot8c73aquhq0 became Live at 2026-12-03 07:34:55 UTC. Local and hosted verification-page screenshots show the campus photo, UPBC mark, burgundy header, purple action and responsive card. This confirms presentation, not fresh physical-device MFA acceptance or anonymous access rejection.

## Security interpretation

The verification route requires Flask-Login authentication and the administrador role (actual role value `administrativo`); the global request guard requires a verified second factor before protected administrator pages, with setup, verification and logout exempt. An existing password-authenticated administrator can legitimately open the challenge URL before MFA. A screenshot of that page is not an authentication bypass. Anonymous GET is expected to return 401 (login_view=None); authenticated non-admin access is expected to return 403. An incognito production GET and a dashboard check before completing MFA remain pending. An already-verified administrator can revisit the challenge; redirecting them would be a UX improvement, not a demonstrated vulnerability. No new authentication behavior is proposed or applied in this documentation update.

Do not record live MFA codes, recovery codes or cookies in evidence. Remaining acceptance: clean anonymous browser, non-admin role denial, direct dashboard denial before MFA and successful valid-factor completion in an authorized session.
