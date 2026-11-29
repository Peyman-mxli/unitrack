# Lesson 21 — University notices and notifications

[Course index](README.md) | [Source file](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/services/university_notice_service.py)

## Learning objectives
Understand the technology, trace its implementation and security implications, and practice safely.

UniTrack provides administrator-issued university notices to all users or a selected role. Notices differ from private support conversations: an announcement is broadcast to an eligible audience, while a report is associated with an individual conversation. The administrator interface is /admin/send-notices. Recipient inbox and read state allow users to track messages.

### Architecture
UniversityNotice stores announcement data; UniversityNoticeRead represents read state. university_notice_service.py centralizes notice operations. admin_views.py and role-specific interfaces connect notices to templates such as university_notice_inbox.html, _university_notices.html and _university_notice_nav.html. Authorization should ensure only permitted administrators publish, only intended recipients can see or mark the notice, and read tracking belongs to the authenticated recipient. Inspect the linked service for actual query predicates and persistence.

### Practice
Create a harmless test notice intended only for docentes and another for everyone. Verify the audience using student, teacher and administrator test accounts. Mark one as read and check persistence after reloading. Confirm a non-administrator cannot publish a notice.

### Check your understanding
Q: Why store read state separately? A: Different recipients may read the same notice at different times.
Q: Does a hidden notice prove confidentiality? A: No; server queries must enforce audience.
Q: Was PF-11 fully accepted manually? A: No, it was pending in the November 21 report.

## Actual source excerpt
From `app/services/university_notice_service.py`, lines 11–36 at the reviewed revision. Excerpt may require surrounding code.

```python
def can_access_inbox(user):
    return bool(
        user and getattr(user, "is_authenticated", False)
        and getattr(user, "is_active_user", False)
        and getattr(user, "role", None) in INBOX_ROLES
    )


def visible_notice_query(user):
    """An announcement must be active and addressed to this user's role."""
    return db.select(UniversityNotice).where(
        UniversityNotice.is_active.is_(True),
        UniversityNotice.audience.in_(("all", user.role)),
    )


def read_ids_for_user(user, notice_ids):
    if not notice_ids:
        return set()
    return set(db.session.execute(
        db.select(UniversityNoticeRead.notice_id).where(
            UniversityNoticeRead.user_id == user.id,
            UniversityNoticeRead.notice_id.in_(notice_ids),
        )
    ).scalars().all())

```

## Further study
- [Flask documentation](https://flask.palletsprojects.com/)
- [OWASP Cheat Sheet Series](https://cheatsheetseries.owasp.org/)
- [GitHub Actions documentation](https://docs.github.com/en/actions)

[Return to course index](README.md)
