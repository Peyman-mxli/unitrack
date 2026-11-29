# Lesson 03 — Configuration and environment variables

[Course index](README.md) | [Source file](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/config.py)

## Learning objectives
Understand the relevant technology, trace its use in UniTrack, explain the security implications and practice safely.

Configuration separates deploy-specific values from application logic. UniTrack reads settings from environment variables through Config. The local default is SQLite; DATABASE_URL selects a separately configured database such as PostgreSQL. The postgres:// normalization supports a PostgreSQL connection URI. This is not automatic database synchronization.

### Security and runtime configuration
SECRET_KEY protects signed sessions and QR credentials and is also used for MFA key derivation. It must be strong, private and persistent. Changing it can invalidate existing signed credentials and encrypted MFA secrets. Production must use HTTPS and secure cookies. APP_BASE_URL identifies the intended public origin. HOST, PORT and FLASK_DEBUG control the development process. SMTP settings allow password-reset and account alerts; actual delivery depends on correct mail configuration. .env.example documents placeholders; environment values must not be committed.

Current config distinguishes hosted/production environments from local demos. Local self-scanning is not physical gate verification. MFA enforcement and secure-cookie behavior depend on deployment configuration.

### Practice
Inspect config.py and .env.example without exposing values. In PowerShell run Get-ChildItem Env:HOST,Env:PORT -ErrorAction SilentlyContinue. Identify the database URL fallback and explain why two local SQLite files do not share records. Use a test configuration, not production secrets.

### Check your understanding
Q: Why keep secrets outside Git? A: Repository history and clones can retain them.
Q: What happens without DATABASE_URL? A: The local SQLite fallback is selected.
Q: Does a variable in a sample .env automatically become a process variable? A: No; configure the actual process appropriately.

## Actual source excerpt
From `config.py`, lines 59–70 at the reviewed source revision. This excerpt is not necessarily a standalone runnable program.

```python
    DATABASE_URL = os.environ.get("DATABASE_URL")

    if DATABASE_URL:
        if DATABASE_URL.startswith("postgres://"):
            DATABASE_URL = DATABASE_URL.replace("postgres://", "postgresql://", 1)
        SQLALCHEMY_DATABASE_URI = DATABASE_URL
    else:
        SQLALCHEMY_DATABASE_URI = f"sqlite:///{DATABASE_PATH}"

    SQLALCHEMY_TRACK_MODIFICATIONS = False
    ALLOW_LEGACY_QR = os.environ.get("UNITRACK_ALLOW_LEGACY_QR", "False").lower() == "true"
    # Local classroom/demo only: students may record their OWN scanned access
```

## Further study
- [Python documentation](https://docs.python.org/3/)
- [Flask documentation](https://flask.palletsprojects.com/)
- [SQLAlchemy documentation](https://docs.sqlalchemy.org/)

[Return to course index](README.md)
