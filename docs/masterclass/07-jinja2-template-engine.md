# Lesson 07 — Jinja2 template engine

[Course index](README.md) | [Source file](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/templates/credential_card.html)

## Learning objectives
Understand the relevant technology, trace its use in UniTrack, explain the security implications and practice safely.

Jinja2 renders server-side HTML using values passed from Flask. Expressions in double curly braces display a value; tags in curly-brace percent delimiters control loops, conditions, blocks and inheritance. Flask's render_template receives context such as person, qr_image and code and returns HTML to the browser.

### Reusable design
A base template defines common navigation, styles and page blocks. A child extends that template and fills named blocks, following DRY (Don't Repeat Yourself). UniTrack selects a role-specific base for the current user's credential. For example, a template expression displaying person.first_name reads a Python attribute; a condition can show a button only to a privileged user. This visual condition is not authorization. Jinja's HTML autoescaping reduces XSS risk in ordinary contexts; avoid marking untrusted text safe and use correct escaping for scripts or URLs.

### Practice
Trace credential_views.card to credential_card.html. Identify the context keys and where the template consumes them. Create a harmless local demo template with a conditional and a loop. Verify a user-supplied string is escaped in ordinary HTML.

### Check your understanding
Q: Does Jinja execute in the browser? A: No, Flask renders it on the server.
Q: Why use base templates? A: Shared design and less duplication.
Q: Can template conditions replace backend access checks? A: No.

## Actual source excerpt
From `app/templates/credential_card.html`, lines 1–18 at the reviewed source revision. This excerpt is not necessarily a standalone runnable program.

```html
{% extends card_base %}
{% block title %}Mi Credencial | UniTrack{% endblock %}
{% block page_eyebrow %}{{ "IDENTIFICACIÓN INSTITUCIONAL" if current_language == "es" else "INSTITUTIONAL IDENTIFICATION" }}{% endblock %}
{% block page_title %}{{ "Mi Credencial" if current_language == "es" else "My ID Card" }}{% endblock %}
{% block page_subtitle %}{{ "Visualiza, imprime o solicita reemplazar tu credencial QR permanente." if current_language == "es" else "View, print or request replacement of your permanent QR ID card." }}{% endblock %}
{% block content %}
<style>
.credential-page{max-width:960px;margin:30px auto;padding:20px}.credential-heading{display:flex;align-items:center;justify-content:space-between;gap:12px;flex-wrap:wrap}
a{color:#5b21b6}.credential-controls{display:flex;flex-wrap:wrap;gap:12px;margin:20px 0}
.credential-btn{border:none;border-radius:11px;background:#743ae2;color:#fff;font-size:15px;padding:12px 18px;font-weight:700;cursor:pointer;text-decoration:none}
.credential-btn.secondary{background:#fff;color:#5b21b6;border:1px solid #c9b7fa}
.id-card{width:85.6mm;height:54mm;max-width:100%;background:white;border:1px solid #d0d2e3;border-radius:12px;overflow:hidden;box-shadow:0 12px 35px #161a3830}
.id-header{height:14mm;background:#870020;color:white;padding:2mm 3mm;display:flex;align-items:center;gap:3mm}
.id-header img{width:12mm;height:10mm;object-fit:contain;background:#fff;border-radius:5px;padding:1mm}
.id-header strong{display:block;font-size:10px;letter-spacing:.3px}.id-header small{font-size:7px}
.id-main{display:flex;align-items:center;gap:3mm;padding:3mm 4mm;height:34mm}
.id-photo{width:18mm;height:23mm;object-fit:cover;background:#eff0f9;border-radius:5px;border:1px solid #d7dbec}
.id-person{flex:1;min-width:0}.id-person small{display:block;font-size:7px;color:#67728a;text-transform:uppercase}
```

## Further study
- [Python documentation](https://docs.python.org/3/)
- [Flask documentation](https://flask.palletsprojects.com/)
- [SQLAlchemy documentation](https://docs.sqlalchemy.org/)

[Return to course index](README.md)
