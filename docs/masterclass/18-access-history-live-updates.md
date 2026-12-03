# Lesson 18 — Access history, dashboard counts and live updates

[Course index](README.md) | [Source file](https://github.com/Peyman-mxli/unitrack/blob/71100d5f8990373f709ae1b191a317c88386b196/app/routes/admin_views.py)

## Learning objectives
Understand the technology, trace its implementation and security implications, and practice safely.

The administrator timeline must include both permanent university access and temporary visitor movements. Originally the administrator queried access_logs while visitors were stored in visitor_access_logs, so valid visitor entry and exit were missing from the global history. The correction projects both sources into a common chronological view without destroying original tables.

### Query and presentation
build_global_access_records constructs the view using filters such as date, search and role. count_access_events derives entry, exit and movement counts. A single visit can contribute entry and exit as separate events. access-history-live.js handles client-side history updates; inspect its request and DOM logic rather than confusing a live UI with persistent storage. user_presence_model and dashboard presence are different from campus access: a logged-in user at home is not necessarily inside the campus.

Documented PF-08 results (21 November 2026): a 24-hour demo pass recorded entry and exit; after updating and restarting Flask, the visitor appeared in the unified timeline. Counts were 12 entries, 11 exits and 23 movements. Direct persistence reconciliation remained pending in PF-14.

### Practice
Create a disposable visitor and member visit, compare both tables with the admin history and test filters. Reload and restart Flask, then compare records with the database. Verify online presence and campus presence are independently represented.

### Check your understanding
Q: What caused the bug? A: The history omitted the visitor table.
Q: Did the fix require combining tables physically? A: No, it combined the view.
Q: What does persistence mean? A: Data remains available after requests and restarts.

## Actual source excerpt
From `app/routes/admin_views.py`, lines 544–570 at the reviewed revision. Excerpt may require surrounding code.

```python
def build_global_access_records(selected_date="", search_text="", selected_role="", date_format="%m/%d/%Y"):
    """Return one chronological event per successful campus entry or exit.

    AccessLog keeps each entry/exit pair for duration calculations; this
    read-only history expands it into two independent scan events, without
    changing or duplicating the underlying access data.
    """
    from app.services.access_log_service import (
        build_access_display_name,
        format_date_for_display,
        format_time_for_display,
        calculate_hours_text,
    )

    filter_date = None
    if selected_date:
        try:
            filter_date = datetime.strptime(selected_date, date_format).date()
        except ValueError:
            return []

    query = db.select(AccessLog, User).join(
        User, AccessLog.student_id == User.id
    )
    if search_text:
        like = f"%{search_text}%"
        query = query.where(db.or_(
```

## Further study
- [Python documentation](https://docs.python.org/3/)
- [Flask documentation](https://flask.palletsprojects.com/)
- [OWASP Cheat Sheet Series](https://cheatsheetseries.owasp.org/)

[Return to course index](README.md)


## Current release behavior

PR #12 provides role-scoped live history with date-filtered polling and stale-data indications; PR #13 separates own-QR reporting from official gate presence. PR #17 removes duplicate member dashboard shortcuts while keeping legacy redirects compatible. See [role-scoped history](../testing/ROLE-ACCESS-HISTORY-LIVE.md) and [dashboard navigation](../testing/DUPLICATE-ACCESS-SHORTCUTS.md). Historical PF-08 counts above are not current production totals.
