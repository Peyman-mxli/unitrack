# Campus access history consistency — Issue #11

## Reported production problem
On December 1, 2026, I noticed that a student's Control de Acceso page did not display the expected entry/exit movement after QR verification/scanning and did not behave like the working administrator view. I requested consistent styling and correct campus status for students, teachers, workers and visitors, with campus-wide visibility restricted to administrators.

## Findings
The registered-member routes already use a shared administrator-style main template. The personal history component had fewer columns, and its polling script stopped refreshing history when a date filter was selected. Live polling also silently replaced the original full history with a limited snapshot. Visitors only had static paired entry/exit rows, without the same status or live event counters. These differences are confirmed in source; the exact production incident is not yet independently reproduced.

Production student QR verification is intentionally read-only. An authorized operator must register official entry/exit; a successful verification alone must not create an attendance record. I preserved that security boundary, along with existing teacher/staff operator-scanner authorization, duplicate-scan protection, QR stability, approved visitor validity and administrator MFA. Operator scan feedback is separate from private historical visibility.

## Changes
- Personal history now exposes the same role, identity, action, source, date, time, duration, resulting status and entry/exit totals as the administrator table, using only the authenticated person's access logs.
- The live member API applies the selected date to individual events, keeps current campus status independent of that filter, retains the previous visit-summary response shape, and returns private no-store responses.
- Shared client polling refreshes every five seconds while visible, preserves date filters and reports stale data on request failure. It does not regenerate credentials or write movements.
- The student summary no longer uses the filtered historical rows as its current visit. Verification-only scan results explicitly say no official movement was recorded.
- Registered visitor portal shows only linked pass movements and current status; individual pass pages use the same event table, totals and summary. New live routes check pass ownership or administrator authorization before querying. Unlinked guest passes remain administrator-only.
- Existing global administrator history remains unchanged. No schema migration, live data modification or re-import is required.

## Regression tests
Synthetic accounts and temporary database:
1. Separate student, teacher and worker sessions receive entry and exit from the actual administrator QR form; live state, events, source, counts and filtered history are checked.
2. Supplying another user ID cannot change the private history scope. Non-administrator access to global history is denied.
3. Registered visitor can read only linked pass history; a separate guest's scan cannot leak into the private result. Anonymous and unrelated pass requests are denied. Administrator retains access.
4. Existing production self-scan denial, local demo behavior, QR stability, concurrent scan protection, and global visitor history tests remain in place.

## Release verification
- Review CI for the exact fix revision, including Linux, Windows and security checks.
- Obtain authorization before merging/deploying. No production QR scans have been performed by this investigation.
- In a separate authorized test member session, open Control de Acceso. Scan the member's permanent QR using the administrator gate scanner. Verify Entrada, Dentro del campus and matching counts in both views. After the intentional duplicate-scan guard, scan again and verify Salida, Fuera del campus and duration. Keep any active date filter and verify the relevant event appears.
- Repeat with a teacher, worker and authorized registered visitor pass. Confirm private pages contain no unrelated user's events. Validate visitor pass expiry/revocation behavior and inspect mobile rendering.
- For production acceptance, use authorized test accounts and avoid submitting real user codes or photos in GitHub/chat. The email-delivery defect #9 remains independent and needs its own acceptance test.

Status: fix candidate and regression tests committed; CI and live verification pending. See [issue #11](https://github.com/Peyman-mxli/unitrack/issues/11).
