# Bug #16 — Duplicate dashboard access-control shortcuts

**Reported:** December 1, 2026  
**Category:** UI/navigation defect  
**Status:** merged, deployed, student dashboard visually accepted December 1, 2026; scanner/history interaction and all roles require separate acceptance.

## How I discovered the defect

On the student dashboard I found two adjacent buttons, **Abrir Escáner de Acceso** and **Ver Historial de Acceso**. Both opened the same combined Control de Acceso page. The first link used the legacy scanner route, which redirects to the second route. Separate buttons therefore suggested different functionality where none existed.

## Investigation across roles

| Role | Finding | Correction |
| --- | --- | --- |
| Student | Two shortcuts to the same page | Remove the redundant history button; keep a single purple Control de Acceso button linking directly to the combined page. |
| Teacher | One scanner shortcut, using legacy redirect | Keep one Control de Acceso shortcut, link directly. Retain configuration. |
| Worker | One scanner shortcut, using legacy redirect | Keep one Control de Acceso shortcut, link directly. Retain configuration. |
| Administrator | Scanner and standalone global attendance history have distinct destinations and purposes | Retain both. |
| Registered visitor | Each approved pass has one combined QR/history action; portal shows aggregate own-pass history | Retain existing navigation. |

The sidebar link remains available. Legacy scanner URLs remain compatible with existing bookmarks. No scanner logic, authorization, database schema, history or QR credentials changed.

## Regression and acceptance

Added `test_member_dashboard_has_one_direct_access_shortcut` in `tests/test_unitrack.py` to verify one marked hero shortcut and the existing sidebar link, direct canonical URLs, absence of legacy scanner shortcuts, availability of distinct teacher/worker configuration links, legacy GET redirects, and preservation of administrator scanner/global-history links.

After CI and deployment, verify the student dashboard has one purple access-control button and that both the scanner and history are available on its destination. Review teacher/worker buttons and confirm unrelated navigation remains present. No production records are written by this UI change.

[Issue #16](https://github.com/Peyman-mxli/unitrack/issues/16).


## December 1 verification

[PR #17](https://github.com/Peyman-mxli/unitrack/pull/17) passed all four CI checks and merged at 42600bc. Render deployment was verified Live and the student dashboard screenshot confirmed one purple Control de Acceso button. Issue #16 closed with evidence. No claim is made that every scanner interaction or role was physically tested.
