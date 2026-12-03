# UniTrack Engineering Masterclass

A free, English-language, 27-lesson course based on the actual UniTrack full-stack application developed by Peyman Miyandashti and Luis Fernando Arellano Martínez for Proyecto Integrador II at UPBC.

[Project home](../../README.md) | [Technical reference](TECHNICAL-GUIDE.md) | [Full source-file directory](SOURCE-MAP.md)

## Learning path

Study the lessons in order. Each includes source-linked excerpts, explanations, security considerations, practice activities and review questions with answers. Code excerpts are pinned to the reviewed revision [71100d5](https://github.com/Peyman-mxli/unitrack/commit/71100d5f8990373f709ae1b191a317c88386b196); later revisions may differ. The course is not an exhaustive line-by-line review of every source file.

- [ ] [Lesson 01 — Python fundamentals](01-python-fundamentals.md)
- [ ] [Lesson 02 — Flask application factory](02-flask-application-factory.md)
- [ ] [Lesson 03 — Configuration and environment variables](03-configuration-environment.md)
- [ ] [Lesson 04 — SQL and SQLAlchemy](04-sql-sqlalchemy.md)
- [ ] [Lesson 05 — Database models and relationships](05-database-models.md)
- [ ] [Lesson 06 — HTML and CSS templates](06-html-css-templates.md)
- [ ] [Lesson 07 — Jinja2 template engine](07-jinja2-template-engine.md)
- [ ] [Lesson 08 — Registration and REST APIs](08-registration-rest-api.md)
- [ ] [Lesson 09 — Validation-code service](09-validation-code-service.md)
- [ ] [Lesson 10 — Login and password security](10-login-password-security.md)
- [ ] [Lesson 11 — Sessions and CSRF](11-session-csrf.md)
- [ ] [Lesson 12 — Role-based permissions](12-role-based-permissions.md)
- [ ] [Lesson 13 — Administrator MFA](13-administrator-mfa.md)
- [ ] [Lesson 14 — Permanent QR credentials](14-permanent-qr-credentials.md)
- [ ] [Lesson 15 — Digital ID card](15-digital-id-card.md)
- [ ] [Lesson 16 — JavaScript QR scanner](16-qr-camera-javascript.md)
- [ ] [Lesson 17 — Entry and exit services](17-entry-exit-services.md)
- [ ] [Lesson 18 — Access history and live updates](18-access-history-live-updates.md)
- [ ] [Lesson 19 — Visitor management](19-visitor-management.md)
- [ ] [Lesson 20 — Secure photo uploads](20-secure-photo-uploads.md)
- [ ] [Lesson 21 — University notifications](21-university-notifications.md)
- [ ] [Lesson 22 — Private support](22-private-support.md)
- [ ] [Lesson 23 — Administrator dashboard](23-administrator-dashboard.md)
- [ ] [Lesson 24 — Testing and debugging](24-automated-testing-debugging.md)
- [ ] [Lesson 25 — Git, CI and security auditing](25-git-ci-security-auditing.md)
- [ ] [Lesson 26 — Deployment and production security](26-deployment-production-security.md)
- [ ] [Lesson 27 — Technical project defense](27-technical-project-defense.md)

## Supplemental technical references

- [Administrator MFA redesign, verified deployment and security acceptance](../testing/ADMIN-MFA-BRANDING.md) — PR #20, e4c4806, 165 integration tests and 70 Chromium checks.

- [Current online architecture and technology decisions](../deployment/ONLINE-ARCHITECTURE.md) — Render, Supabase, Brevo, managed startup, local HTTPS and release history.

- [HTTP status codes — all named registry entries, Flask logs, troubleshooting and review questions](HTTP-STATUS-CODES.md)

## How to study

1. Read the lesson and its objectives.
2. Open the linked original source and follow imports, functions and callers.
3. Reproduce the practice in a disposable local environment.
4. Answer the review questions before reading the provided answers.
5. Record your findings and redacted evidence in your own study notes.

Never publish active QR credentials, registration codes, personal data, session cookies, private photographs, databases or secrets. This is an academic prototype, not an official UPBC system or autonomous physical security solution.
