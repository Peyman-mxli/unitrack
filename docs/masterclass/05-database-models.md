# Lesson 05 — Database models and relationships

[Course index](README.md) | [Source file](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/models/access_log_model.py)

## Learning objectives
Understand the relevant technology, trace its use in UniTrack, explain the security implications and practice safely.

The models directory defines the relational data schema. User inherits UserMixin and db.Model and includes identity, unique username/email, public user ID, role, password hash, account state, photo reference and timestamps. AccessLog retains a legacy student_id foreign key to users.id even though campus access supports multiple roles. A visit stores entry and nullable exit timestamps; the UI projects these into separate timeline events.

### Complete model inventory
- user_model.py: accounts; user_presence_model.py: recent web presence.
- access_log_model.py: visits; access_scan_pair_model.py: scan pairing; scan_token_model.py: temporary tokens.
- permanent_credential_model.py: credential generations and replacement requests.
- visitor_access_model.py: visitor requests, passes, visits and separate photo references.
- validation_code_model.py and validation_revocation_model.py: registration authorization and revocation.
- password_history_model.py, login_security_model.py, auth_attempt_model.py: account security.
- admin_mfa_model.py and admin_audit_model.py: second-factor state, recovery codes and privileged actions.
- university_notice_model.py and university_notice_read_model.py: notices and per-user read state.
- contact_message_model.py, support_conversation_model.py, support_reply_model.py: contact and support.
- academic_models.py: retained legacy academic tables; class attendance is not the active campus-security feature.

### Relationship sketch
users → access_logs (one-to-many), password history (one-to-many), permanent credential (one per user), replacement requests (one-to-many). visitor_passes → visitor_access_logs (one-to-many), visitor_pass_photos (photo association). Inspect actual constraints before modifying schema; this sketch is conceptual.

### Practice
Open each model and record __tablename__, primary key, foreign keys, nullable fields, uniqueness and defaults. Draw an ER diagram. Do not drop legacy tables to tidy navigation.

### Check your understanding
Q: Why is checkout nullable? A: An open visit has no exit yet.
Q: Why are email and username unique? A: To prevent ambiguous account identity.
Q: Why keep visitor photos in a separate table? A: Additive compatibility with existing installations.

## Actual source excerpt
From `app/models/access_log_model.py`, lines 26–69 at the reviewed source revision. This excerpt is not necessarily a standalone runnable program.

```python
class AccessLog(db.Model):
    """
    University access control record for one student.

    This table stores:
    - who entered
    - when they checked in
    - when they checked out
    - how long they stayed
    - how the record was created
    """

    __tablename__ = "access_logs"

    id = db.Column(db.Integer, primary_key=True)

    student_id = db.Column(
        db.Integer,
        db.ForeignKey("users.id"),
        nullable=False,
        index=True
    )

    access_date = db.Column(
        db.Date,
        nullable=False,
        index=True,
        default=lambda: datetime.utcnow().date()
    )

    check_in_time = db.Column(
        db.DateTime,
        nullable=False,
        index=True,
        default=datetime.utcnow
    )

    check_out_time = db.Column(
        db.DateTime,
        nullable=True,
        index=True
    )

    access_status = db.Column(
```

## Further study
- [Python documentation](https://docs.python.org/3/)
- [Flask documentation](https://flask.palletsprojects.com/)
- [SQLAlchemy documentation](https://docs.sqlalchemy.org/)

[Return to course index](README.md)


## Managed PostgreSQL integration

[Supabase Masterclass and UniTrack integration](../deployment/SUPABASE-UNITRACK-MASTERCLASS.md) extends this lesson with database architecture, schema verification, SQLAlchemy connection examples, migration and data persistence. PostgreSQL compatibility remains subject to separate testing.
