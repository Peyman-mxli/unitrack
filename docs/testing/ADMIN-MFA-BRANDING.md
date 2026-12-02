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

CI and browser visual acceptance pending at submission. Verify the campus image, readable labels, successful login, invalid code feedback, keyboard focus and mobile layout before deployment. Do not reenroll or reset a live administrator solely to test presentation. Never record recovery codes or TOTP secrets in screenshots.
