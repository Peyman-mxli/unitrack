# Lesson 06 — HTML and CSS templates

[Course index](README.md) | [Source file](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/templates/auth_register.html)

## Learning objectives
Understand the relevant technology, trace its use in UniTrack, explain the security implications and practice safely.

HTML defines the structure of a web page: forms, labels, inputs, buttons, headings, images, links and tables. CSS defines layout, color, typography, borders and responsive behavior. HTML form attributes control browser submission: method POST sends data to the server; name becomes the submitted field key; required is a browser convenience and not a server-side security guarantee.

### Where the UI lives
public_landing.html is the public homepage; auth_login.html and auth_register.html provide authentication; admin_base.html, professor_base.html, student_base.html and personal_base.html supply shared role layouts; credential_card.html renders a printable ID. admin_access_control.html and qr_camera_widget.html provide scan controls; credential_management.html provides replacement and visitor actions. Static images live under app/static/img. Much CSS is embedded in templates rather than a standalone stylesheet.

CSS example (illustrative): .card { padding: 20px; border-radius: 12px; } controls internal spacing and rounded corners. @media print can hide navigation and adjust credential dimensions. The report documents a second unwanted PDF page, so print layout needs further acceptance testing.

### Practice
Use browser developer tools to inspect the registration form and CSS box model. Test keyboard navigation and labels. Resize the browser to evaluate responsiveness. Print a demo credential and check the page count. Use test data only.

### Check your understanding
Q: Can a hidden button enforce admin permissions? A: No; the server must authorize.
Q: What is the CSS box model? A: Content, padding, border and margin.
Q: Is required sufficient validation? A: No; clients can bypass it.

## Actual source excerpt
From `app/templates/auth_register.html`, lines 564–587 at the reviewed source revision. This excerpt is not necessarily a standalone runnable program.

```html
        <form method="GET" action="/auth/register-page">
            <select class="language-select" name="language" onchange="this.form.submit()">
                <option value="en" {% if current_language == "en" %}selected{% endif %}>English</option>
                <option value="es" {% if current_language == "es" %}selected{% endif %}>Español</option>
            </select>
        </form>

        <div class="header-logos">
            <div class="header-logo-box">
                <img src="{{ url_for('static', filename='img/sep.png') }}" alt="SEP">
            </div>
            <div class="header-logo-box">
                <img src="{{ url_for('static', filename='img/baja_california.png') }}" alt="Baja California">
            </div>
            <div class="header-logo-box">
                <img src="{{ url_for('static', filename='img/utyp.png') }}" alt="UTyP">
            </div>
        </div>

        <img src="{{ url_for('static', filename='img/upbc_official.png') }}" class="header-upbc-photo" alt="UPBC Official Logo">

    </div>
</div>

```

## Further study
- [Python documentation](https://docs.python.org/3/)
- [Flask documentation](https://flask.palletsprojects.com/)
- [SQLAlchemy documentation](https://docs.sqlalchemy.org/)

[Return to course index](README.md)


## Current UI release — PR #20

The shared [auth_admin_mfa.html](https://github.com/Peyman-mxli/unitrack/blob/e4c4806b8115f906b43ec1462f705d6b12cffb35/app/templates/auth_admin_mfa.html) now reuses the public campus image, UPBC mark, burgundy header and purple primary action. CSS switches from two columns to a stacked layout at 820px. Setup, verification and recovery share the template; the original form actions, field names and CSRF tokens are preserved. See [branding evidence](../testing/ADMIN-MFA-BRANDING.md) and [mobile layout](../testing/MOBILE-ROLE-LAYOUT.md).
