# Local verification and evidence log — 29 November 2026

[Investigation register](README.md)

## Observed startup checks (developer-supplied PowerShell output)

| Check | Result |
|---|---|
| Python virtual environment | Python 3.11.9 |
| SQLAlchemy import | 2.0.48 |
| pip check | No broken requirements found |
| Flask startup | Serving app on http://127.0.0.1:5000; debug off |

The first launch ended with KeyboardInterrupt during dependency loading. A subsequent launch succeeded, so I have not classified the interruption as a confirmed application bug. The development-server warning is expected for local use, not a production error. No database checks or browser acceptance tests have been completed yet. Local checkout revision has not yet been supplied.

## Latest remote CI inspected

For revision [17a4561](https://github.com/Peyman-mxli/unitrack/commit/17a456163c20f03ec296c8211ff89c1ed5842da4), the [Linux job](https://github.com/Peyman-mxli/unitrack/actions/runs/46248878876/job/141302257774) ran 82 tests successfully. The [Windows job](https://github.com/Peyman-mxli/unitrack/actions/runs/46248878876/job/141302258036) ran 82 tests with one failure (UT-002; WinError 32 during portrait deletion). The [security audit](https://github.com/Peyman-mxli/unitrack/actions/runs/46248878849) completed successfully. These remote CI results do not establish live local database integrity or full browser acceptance.

## Next local read-only verification

In a separate PowerShell terminal while Flask is running, check the checkout revision with git rev-parse --short HEAD and git status --short. The following script opens only the existing default SQLite file in read-only mode. If DATABASE_URL is set, stop and identify the configured database privately without revealing its value. It reports aggregate password formats, integrity and foreign-key violation count, never actual hashes, passwords or account identifiers.

```powershell
cd C:\unitrack-new
@'
import os, sqlite3
from pathlib import Path
if os.environ.get("DATABASE_URL"):
    raise SystemExit("Custom DATABASE_URL is set; default SQLite check skipped.")
p = Path("unitrack.db").resolve()
if not p.is_file():
    raise SystemExit("Existing unitrack.db not found; no database created.")
with sqlite3.connect(p.as_uri() + "?mode=ro", uri=True) as db:
    print("Integrity:", db.execute("PRAGMA integrity_check").fetchone()[0])
    print("Foreign-key violations:", sum(1 for _ in db.execute("PRAGMA foreign_key_check")))
    print("Account hash formats:")
    for row in db.execute("""SELECT CASE WHEN password_hash LIKE 'scrypt:%' THEN 'scrypt' WHEN password_hash LIKE 'pbkdf2:%' THEN 'pbkdf2' ELSE 'unknown/empty' END, COUNT(*) FROM users GROUP BY 1"""):
        print(row[0], row[1])
'@ | .\.venv\Scripts\python.exe -
```

A recognized prefix is only a format check; it does not prove every hash is cryptographically valid. A zero foreign-key violation count does not prove all business rules are enforced.

## Manual evidence to collect later

- UT-002: replacement portrait workflow using a synthetic visitor; redact QR and names. The CI log is already sufficient to establish the Windows failure.
- UT-001: synthetic member role change and credential outcome; mask all QR and backup codes.
- UT-007: synthetic member/visitor totals and overnight exit reconciliation.
- UT-011: print preview showing the page count, with QR and personal information obscured.
- UT-016: Remember me behavior in a disposable account; do not capture cookies or passwords.

Never upload real student/visitor photographs, private databases, live QR codes, tokens, passwords or secret keys. Local evidence will be recorded only when supplied and verified; do not mark tests passed in advance.
