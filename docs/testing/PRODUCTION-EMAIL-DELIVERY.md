# Production email delivery — GitHub issue #9

## Discovery and evidence

On December 1, 2026, I reproduced a password-recovery failure on the newly deployed Render application. The registered email address and telephone number were entered, the generic anti-enumeration confirmation appeared, but no email arrived. The production logs at 14:58:24 UTC confirmed:

```text
ERROR in auth_routes: Password recovery notification failed
ValueError: MAIL_USERNAME is not configured
POST /auth/forgot-password HTTP/1.1 200
```

The hosted configuration lacks mail credentials. Furthermore, the default Gmail SMTP port 587 (and 25/465) is blocked on Render Free. The generic success message is deliberate and must not reveal account existence or delivery errors.

## Fix candidate

An explicit `UNITRACK_MAIL_TRANSPORT=brevo` selects a fixed-host HTTPS transactional API over 443, without removing existing local TLS SMTP behavior. The API key is read from server environment, never committed; plain text messages carry the existing reset and security notification content. The adapter verifies TLS and provider acceptance, rejects redirects/errors and sanitizes failures. No automatic retry or fallback. Acceptance does not guarantee inbox delivery.

## Render configuration (stage only after authorization)

| Key | Value |
| --- | --- |
| UNITRACK_MAIL_TRANSPORT | brevo |
| UNITRACK_BREVO_API_KEY | Dedicated private API key from the authorized Brevo account |
| MAIL_DEFAULT_SENDER | Verified authorized sender email |
| APP_BASE_URL | https://unitrack-c0zt.onrender.com |

Provider onboarding, transactional sending activation, sender verification and privacy review are required. Brevo's Free plan currently offers 300 messages/day, may rewrite free-domain sender addresses, and cannot guarantee inbox delivery. Authorize the provider to process recipient addresses and message content before sending real accounts' mail. Minimize transactional log retention; turn off stored message previews and tracking where supported. Do not send reset links, recipient personal data or credentials to GitHub or chat. Contact-form notification remains subject to its existing optional SMTP configuration gate and is not part of this fix.

## Acceptance checks

- Offline adapter tests verify TLS, exact endpoint, payload, rejection, transport failure and no secret leakage.
- Actual Flask route with mocked HTTPS transport checks matching account delivery, a usable signed reset link, wrong phone/unknown address non-delivery, and identical generic confirmation on provider failure.
- All GitHub CI checks must pass before merge.
- After configuration and authorized deployment, verify with an authorized test account: inbox delivery, correct HTTPS reset URL, expiration, one-time use, password update and re-login, password-change notification, and security lock alert. Keep sensitive MFA/recovery material private.
- Auto-deploy remains disabled; do not rerun production migration, change unrelated database settings or expose user credentials.

References: https://render.com/docs/free ; https://developers.brevo.com/docs/send-a-transactional-email ; https://help.brevo.com/hc/en-us/articles/208580669-FAQs-What-are-the-limits-of-the-Free-plan ; https://help.brevo.com/hc/en-us/articles/4415743225746-Configure-a-custom-retention-period-for-your-transactional-logs-and-email-previews

Status: defect confirmed, fix candidate committed, CI and actual delivery pending.
