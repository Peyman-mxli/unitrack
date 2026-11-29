# Lesson 04 — SQL, SQLite and SQLAlchemy fundamentals

[Course index](README.md) | [Source file](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/database.py)

## Learning objectives
Understand the relevant technology, trace its use in UniTrack, explain the security implications and practice safely.

SQL is the relational query language; SQLite is an embedded relational database engine; SQLAlchemy is the ORM mapping Python objects to database rows. Flask-SQLAlchemy integrates the ORM with application context. PostgreSQL is a configurable alternative, not proof of a deployed persistent database.

### CRUD and transactions
SQL examples (educational): SELECT id, username, role FROM users; INSERT adds a row, UPDATE changes it, DELETE removes it. ORM equivalents are db.session.get(User, 1), db.session.add(user), setting object attributes, and db.session.delete(user). commit persists pending changes; rollback discards uncommitted changes. flush sends changes to the database inside the current transaction, useful for obtaining an assigned ID before committing. A primary key uniquely identifies a row; foreign keys connect records; unique constraints protect identity values; indexes accelerate searches.

UniTrack registration commits new account creation and consumption of the validation code together. Conditional updates help prevent concurrent requests consuming the same code. ORM expressions bind parameters, reducing SQL injection risk when used correctly; raw interpolated SQL remains dangerous.

### Practice
Use a disposable database or a read-only copy. Compare SELECT id, username, role FROM users with db.select(User). Never run destructive SQL against real student records. Trace db.session.commit and rollback in validation_code_service.py.

### Check your understanding
Q: Is SQLite the same as SQL? A: No, it is an engine that understands SQL.
Q: Why use a transaction? A: Related operations should succeed or fail together.
Q: Does Git sync private database files? A: No.

## Actual source excerpt
From `app/database.py`, lines 1–3 at the reviewed source revision. This excerpt is not necessarily a standalone runnable program.

```python
from flask_sqlalchemy import SQLAlchemy

db = SQLAlchemy()
```

## Further study
- [Python documentation](https://docs.python.org/3/)
- [Flask documentation](https://flask.palletsprojects.com/)
- [SQLAlchemy documentation](https://docs.sqlalchemy.org/)

[Return to course index](README.md)


## UT-004 — Atomic visitor approval, local verification

At [55add52](https://github.com/Peyman-mxli/unitrack/commit/55add521330012c4669e480302ff343a74de5d75), visitor request review claims a pending request before pass issuance and commits pass, status and reviewer metadata together. The original regression failed in 2.238 s (one orphaned pass); all three corrected regressions passed in 2.422 s, and the full Windows suite passed 89/89 in 39.034 s. No database migration was required. PR CI and merge pending. Historical partial passes and other database engines are not verified.

[Implementation, test code and results](../testing/2026-11-29-atomic-visitor-approval.md).
