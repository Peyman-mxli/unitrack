# UniTrack production email integration — Brevo + Render Free

**Project:** UniTrack | **Date:** December 1, 2026 | **Status:** deployed; real inbox delivery and end-to-end recovery pending.

This is my reproducible implementation and deployment record for fixing production password recovery and security emails. It documents what I configured, why I changed the transport, and how to repeat the setup without exposing credentials or paying for an unnecessary hosting upgrade.

- Production application: https://unitrack-c0zt.onrender.com
- Defect: [GitHub issue #9](https://github.com/Peyman-mxli/unitrack/issues/9)
- Implementation: [Pull request #10](https://github.com/Peyman-mxli/unitrack/pull/10)
- Original technical investigation: [PRODUCTION-EMAIL-DELIVERY.md](../testing/PRODUCTION-EMAIL-DELIVERY.md)

## 1. Why I changed the email transport

After the PostgreSQL and private Storage migration, I tested the hosted forgot-password page using the registered email and telephone number. The form showed its generic confirmation, but the email did not arrive.

Render logs confirmed the following on December 1 at 14:58:24 UTC:

```text
ERROR in auth_routes: Password recovery notification failed
ValueError: MAIL_USERNAME is not configured
POST /auth/forgot-password HTTP/1.1 200
```

The previous implementation used Python SMTP and Gmail (normally port 587 with STARTTLS and an app password). The production mail credentials were missing. In addition, Render Free blocks outbound SMTP ports 25, 465 and 587. Adding the old Gmail app password alone would not resolve the hosting restriction.

I preserved the existing recovery security checks and switched production to an explicit HTTPS API transport. SMTP remains available for local development.

## 2. Architecture

```text
Browser: registered email + telephone + CSRF token
                |
                v
UniTrack /auth/forgot-password (Render)
                |
       rate limit + active account match
                |
       PostgreSQL (Supabase): registered user
                |
       signed, expiring password-reset token
                |
       shared email service -> Brevo adapter
                |
       HTTPS 443 /v3/smtp/email (verified TLS)
                |
       Brevo -> recipient mailbox
                |
       HTTPS recovery link -> UniTrack
```

Brevo transports the application's transactional emails; it does not authenticate UniTrack users or change their passwords itself. Supabase remains the authoritative application database. The new mail transport also handles failed-login security alerts and password-change notifications through the shared email service. The optional public-contact email notification still uses its existing SMTP configuration gate and was not migrated by this fix. No SMS or marketing campaigns are required.

## 3. Create the Brevo account

1. Open https://www.brevo.com/ and register using a mailbox I control.
2. Confirm the account email if prompted.
3. Enter my name, organization name **UniTrack**, and website `https://unitrack-c0zt.onrender.com`.
4. Leave “I don't have a website” unchecked. Opt out of promotional communications if preferred.
5. Enter a legitimate correspondence address that I am authorized to use. Do not use the university's address without permission. A correspondence address may be displayed in outgoing messages; choose with privacy in mind.
6. At the paid-plan selection screen, use the free option rather than Starter, Standard, Professional or Enterprise. After signup, the dashboard showed 300/300 emails available. No subscription purchase was needed for this setup. Free-plan limits may change.
7. Complete the sending-account phone verification if Brevo requests it. This is separate from login MFA. Confirm transactional email sending is enabled before live testing.
8. In Settings -> Security -> Two-factor authentication, enroll an authenticator, verify the current six-digit code and securely store backup codes. I confirmed the authenticator was configured in the Brevo account; SMS-based login was not required. The separate sending-account phone verification status was not independently confirmed.

## 4. Verify the sender

1. Open Settings -> Senders, domains, IPs -> Senders.
2. Add or select the Gmail mailbox I own and have authorized for UniTrack.
3. Follow Brevo's email verification instructions if required. The sender entry in this setup was already marked **Verified**.
4. The application sends with the display name `UniTrack Security` and the address supplied in `MAIL_DEFAULT_SENDER`.
5. My Gmail sender showed default DKIM and a free-mail-domain DMARC warning. Ownership verification is not the same as domain authentication. I cannot publish DNS authentication records for gmail.com. Brevo may rewrite the From address or impose sending restrictions; confirm actual delivery, sender presentation and spam placement. A custom authenticated domain is a possible future improvement, not a prerequisite purchase assumed by this guide.

For privacy, the exact personal sender address and physical correspondence address are intentionally omitted from this public guide. Enter the same verified sender address privately in Render. The provider must be authorized to process recipient addresses and recovery-message content before real emails are sent.

## 5. Create a restricted Brevo API key

1. Open Settings -> SMTP & API -> **API keys & MCP**, not the SMTP tab.
2. Choose **Generate API key**.
3. Key name: `UniTrack-Production-Email` (or a distinct name for a replacement).
4. Expiry selected during setup: one year (December 1, 2027). The UI also warned about expiry after 90 days of inactivity; check the actual replacement key's expiry in the dashboard.
5. Select **Restricted**, not Full.
6. Set **Transactional email = All**. This is the sending-capable option in the displayed UI and includes broader transactional capabilities such as managing templates/logs; it is not a send-only permission.
7. Leave every other resource at **None**: transactional SMS/WhatsApp, campaigns, contacts, deals, conversations, ecommerce, loyalty, events, objects, account, webhooks, organization, wallet, functions and any other unrelated resource.
8. Generate and copy the key once into an approved password manager. Leave **Create MCP server API key** disabled; the application uses the ordinary HTTPS API.
9. Never paste the key into GitHub, a chat, a screenshot, source code, terminal history, or client-side JavaScript.

During my setup, the initial API key appeared in a screenshot. I generated a replacement and staged the new key in Render. Revocation of the old key must be confirmed in the provider dashboard; replacement alone does not revoke an earlier key. No actual key or screenshot is retained in this repository. If a credential is exposed, revoke it, generate a replacement and update Render securely.

Brevo offered an API-key IP allowlist. I left this setting unchanged while onboarding. Before enabling it, verify all required Render outbound IP ranges and any approved maintenance IPs; otherwise legitimate email delivery could be blocked. This is a remaining hardening opportunity, not a completed restriction.

## 6. Configure Render — exact variable names

Open https://dashboard.render.com/web/srv-d7a44pjuibrs73dg24d0/env. With Auto-Deploy off, choose Environment Variables -> Edit -> Add variable. Add the following four entries, then select **Save only**.

| KEY | VALUE | Classification |
| --- | --- | --- |
| `UNITRACK_MAIL_TRANSPORT` | `brevo` | Non-secret |
| `UNITRACK_BREVO_API_KEY` | Replacement restricted API key from Brevo | Secret; never commit |
| `MAIL_DEFAULT_SENDER` | Exact verified sender address | Configured privately |
| `APP_BASE_URL` | `https://unitrack-c0zt.onrender.com` | Public |

The sender must match an authorized Brevo sender. The public HTTPS base URL ensures recovery links point to the hosted application, not localhost.

My Render screenshots showed the saved mail transport, Brevo key and sender entries with masked values. The base URL was outside the visible region; verify it independently before sending a real recovery message. A successful build alone does not prove the key works or that all values were entered correctly.

### Existing production environment — preserve these eight entries

These variables were configured during the preceding PostgreSQL/Storage cutover. The email change must not overwrite them.

| KEY | VALUE / purpose |
| --- | --- |
| `DATABASE_URL` | Private restricted PostgreSQL runtime connection URL; TLS verify-full; CA certificate path below |
| `SECRET_KEY` | Existing persistent application signing/encryption key, managed privately |
| `UNITRACK_DATABASE_MODE` | `managed` |
| `UNITRACK_PHOTO_STORAGE_MODE` | `supabase` |
| `UNITRACK_SUPABASE_STORAGE_SECRET_KEY` | Private server-only Storage credential |
| `UNITRACK_ENV` | `production` |
| `FLASK_DEBUG` | `False` |
| `UNITRACK_REQUIRE_ADMIN_MFA` | `true` |

Existing secret file: `prod-ca-2021.crt` at `/etc/secrets/prod-ca-2021.crt`. Retain it for PostgreSQL TLS. No Gmail password or SMTP key is required by the Brevo branch of the shared mail service. Keep local SMTP credentials separate if that transport is still used locally.

Do not commit real values, connection strings with passwords, MFA seeds, recovery codes, or copies of private data. Changing the existing application key without a planned migration may invalidate signed data and prevent decryption of stored MFA secrets.

## 7. What I implemented in Python

| File | Responsibility |
| --- | --- |
| [email_service.py](../../app/services/email_service.py) | Selects Brevo or existing TLS SMTP transport; constructs password-reset and security notification messages |
| [brevo_email_transport.py](../../app/services/brevo_email_transport.py) | Fixed HTTPS host, JSON payload, TLS verification, timeout, sanitized failures and provider acceptance validation |
| [password_reset_service.py](../../app/services/password_reset_service.py) | Signed expiring recovery tokens tied to the current password hash |
| [auth_routes.py](../../app/routes/auth_routes.py) | Matches email + phone and active account, invokes recovery mail and preserves generic responses |
| [test_brevo_email_transport.py](../../tests/test_brevo_email_transport.py) | Offline provider-adapter and shared-transport tests |
| [test_unitrack.py](../../tests/test_unitrack.py) | Recovery route integration regression using mocked HTTPS delivery |

No new external mail SDK is required. The adapter uses Python's `http.client.HTTPSConnection`, `ssl.create_default_context()` and `json`. Endpoint: `POST https://api.brevo.com/v3/smtp/email`. The `api-key` header is supplied from server environment. The JSON contains sender email/name, recipient email, subject and plain-text body. The adapter requires HTTP 201 and a valid nonempty messageId before reporting provider acceptance. It does not follow redirects, print response bodies, retry automatically or fall back to SMTP if the API request fails. Transport timeout is 10 seconds.

The existing recovery route requires CSRF protection and limits requests to five per IP per ten minutes. It sends a message only for a matching active account. The confirmation remains intentionally generic, including when delivery fails, to avoid account enumeration. Reset tokens are signed and normally expire in 30 minutes; a successful password change invalidates older links through the password fingerprint check. No password is emailed. The reset URL is a sensitive credential; do not publish it or allow unnecessary link tracking, content previews or retention. Confirm provider privacy settings and review access logs for query-token redaction as separate hardening work.

## 8. Automated verification and deployment history

The fix was developed on `fix/production-email-delivery`, separate from the live branch. The candidate commit `bae992617dd6fb714d020203689554b60905b346` passed all four GitHub checks:

- Linux application tests — PASS.
- Windows updater tests — PASS.
- Python dependency vulnerability audit — PASS.
- Database and secret file protection — PASS.

The offline tests check verified TLS, correct endpoint/payload, HTTP rejection, malformed provider acceptance, invalid configuration, sanitized failures, no automatic retry and the existing SMTP selection. The Flask route test checks a matching account produces a signed recovery link, wrong phone/unknown address do not send messages, and provider failures preserve the same generic browser confirmation. These are not tests against a real Brevo inbox.

After saving the mail configuration and explicitly authorizing deployment, I merged [PR #10](https://github.com/Peyman-mxli/unitrack/pull/10) into main.

| Deployment evidence | Result |
| --- | --- |
| Merge commit | [38919de7a3b61759f8893586571105b9d9e71bc4](https://github.com/Peyman-mxli/unitrack/commit/38919de7a3b61759f8893586571105b9d9e71bc4) |
| Render deployment | [dep-dc7eikec6qcc73elmt5g](https://dashboard.render.com/web/srv-d7a44pjuibrs73dg24d0/deploys/dep-dc7eikec6qcc73elmt5g) |
| Started (UTC) | December 1, 2026, 15:35:45 |
| Finished (UTC) | December 1, 2026, 15:37:01 |
| Status independently checked | Live |
| Auto-Deploy | Off during controlled release |

No additional database migration or storage configuration change was required. The new production build is live; inbox delivery is still unverified.

## 9. Production acceptance test — pending

Use an authorized test account and a mailbox I control. Do not use real student accounts without authorization. Complete sender/phone verification as required and confirm the old API key has been revoked first.

- [x] Create free provider account and verify sender ownership.
- [x] Enable Brevo authenticator-based MFA.
- [x] Implement transport and offline regression tests.
- [x] Stage mail environment configuration.
- [x] Pass all four GitHub CI checks.
- [x] Merge and confirm Render deployment Live.
- [ ] Confirm sending-account verification, replacement key revocation procedure and provider privacy settings.
- [ ] Verify the configured production base URL.
- [ ] Open https://unitrack-c0zt.onrender.com/auth/forgot-password and submit matching registered email and phone.
- [ ] Verify the transactional message is accepted and delivered to the authorized inbox (check spam too).
- [ ] Check the sender, correct HTTPS destination and expected expiry without sharing the live token.
- [ ] Reset the test account password, confirm the old link cannot be reused, and verify login and MFA.
- [ ] Test password-change and failed-login notifications independently, using an authorized account and a controlled attempt limit.
- [ ] Confirm incorrect phone, unknown/inactive account and invalid CSRF do not generate recovery mail; keep generic responses.
- [ ] Record sanitized actual test results and close the defect only after acceptance.

## 10. Troubleshooting and operational maintenance

| Symptom | Check |
| --- | --- |
| Generic confirmation but no mail | Match the registered email/phone, confirm the account is active, inspect sanitized Render errors and Brevo transactional events |
| MAIL_USERNAME is not configured | Check the live revision and `UNITRACK_MAIL_TRANSPORT=brevo`; this usually indicates the old/default SMTP path |
| Missing or invalid API key | Verify the staged server environment variable and redeploy the correct revision |
| HTTP 401/403 | Check revocation/expiry, restricted permissions, sender authorization, account activation and IP restrictions |
| HTTP 400 | Check sender, payload and provider settings in the private dashboard |
| HTTP 429 | Check provider rate/quota limits; do not repeatedly send recovery requests |
| HTTP 201 but email absent | Provider acceptance is not delivery; check delivered/bounced/blocked status, spam and sender domain warnings |
| Link points to localhost | Verify `APP_BASE_URL` and the deployed environment |
| Reset link invalid/expired | Request a new one through the official form; never log or expose the token |
| Key compromised | Revoke it, generate a replacement, save privately in Render, deploy and verify |
| Old revision still live | Inspect Render deployment status; do not rerun the data migration |

Use the provider dashboard for transactional event status with minimal content retention. Review click/open tracking, link wrapping, data processing terms, institutional authorization, and log/preview retention before real traffic. The free plan has a finite daily email quota. Monitor usage and the actual key expiration; no paid upgrade was selected. Store only sanitized test evidence in GitHub.

## Official reference material

- Render Free limitations: https://render.com/docs/free
- Brevo transactional email API: https://developers.brevo.com/docs/send-a-transactional-email
- Brevo Free plan limits: https://help.brevo.com/hc/en-us/articles/208580669-FAQs-What-are-the-limits-of-the-Free-plan
- Brevo transactional logs and email preview retention: https://help.brevo.com/hc/en-us/articles/4415743225746-Configure-a-custom-retention-period-for-your-transactional-logs-and-email-previews

**Final checkpoint:** I identified, implemented, regression-tested and deployed the HTTPS email fix. I have not yet verified real recovery email delivery or a completed production password reset. Do not describe the full recovery workflow as resolved until those checks pass.
