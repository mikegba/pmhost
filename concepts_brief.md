# Cross-Surface Persona Workflow, URL State & Layout Unification (`pmhost` + `pmfleet`)

* **Author:** Mike Gigante
* **Date:** 2026-12-21

## Overview

`pmhost` (single-host telemetry across Windows and Linux) and `pmfleet` (multi-host tri-OS fleet observability across Windows, Linux, and macOS) expose eight operational surfaces: five web views (`pmhost` `/`, `/slo` on `:8765`; `pmfleet` `/`, `/slo`, `/posture` on `:8775`), one native `tkinter` desktop pill (`pmhost/app.py`), and three Dashboards-as-Code Grafana JSON dashboards. While each surface individually implements the Good-Minute SLO and Six-Lens Holistic Health data models, a black-box Playwright persona audit across all eight surfaces revealed that **cross-surface interaction workflows are broken for all four target personas** (On-Call Responder, Incident Commander, Platform/Security/Service Owner, and Local Developer/Power User).

Specifically, navigating between views wipes active filters, time windows, and scenarios; deep-link handoffs from `pmfleet` (`:8775/slo`) to `pmhost` (`:8765/slo`) drop the requested `window=300` and `host=` context and provide no return breadcrumb to the fleet view; `pmfleet` lacks an `Update Rate / Pause` control and a `Glossary` drawer; clicking a host row in `pmfleet /slo` Band 9 fails to open the slide-over drawer unless the operator clicks a small `75x22px` button; `pmfleet /slo` clips 23 text containers (`scrollWidth` up to `304px` inside `140–180px` containers) because its Band 9 table is constrained to `2495px` inside a `3808px` 4K card; and `pmfleet /posture` renders zero interactive filter dropdowns, zero RBAC token unlock controls, zero host drill-down links, and no header navigation link from `pmfleet` `/` or `/slo`.

This brief defines a unified **Application Shell, Bidirectional URL State Contract, and Responsive Layout Remediation** across all eight surfaces, together with the gated Elephant & Goldfish Model (EGM) execution workflow to hand off to the planner.

## Analysis

### Reviewer Status (7 of 7 Goldfish Brainstorm Lenses Completed on Black-Box Evidence)

| Reviewer Lens | Status | Core Focus |
| :--- | :--- | :--- |
| `egm-design` | `completed` | State divergence between 60s (`pmhost`) and 300s (`pmfleet`) default windows; synchronized polling load; semantic accessibility tree for automated persona verification. |
| `egm-codebase-details` | `completed` | Pedantic black-box verification of all 23 clipped text divs, URL parameter drops, missing `/posture` controls (`selects: 0`, `buttons: 0`), missing `tkinter` web handoff, and 8 `pmhost` Grafana titles missing question marks. |
| `egm-zoom-out` | `completed` | YAGNI challenge against bespoke per-page headers and manual 4K/1080p pixel splits; advocates a single shared URL-driven header shell and fluid CSS grid sizing. |
| `egm-comprehension` | `completed` | Sleep-deprived 3 AM ergonomics: row-click failure on Band 9 table, dead-end `REDACTED` text on `/posture` with no auth UI, and missing "Return to Fleet" breadcrumb on `pmhost`. |
| `egm-implementation-readiness` | `completed` | Canonical query-string schema (`?os=&role=&az=&slo=&posture=&search=&scenario=&window=&refresh=&host=&focus=&from_fleet=`), AC1–AC8 acceptance criteria, and 4-phase gated EGM execution sequence. |
| `egm-structural` | `completed` | 4K (`1.0` fold) vs. 1080p (`2.1–2.24` folds) vertical sprawl, `2495px` vs. `3808px` table width asymmetry in `pmfleet /slo`, and `140–180px` text clipping in Band 9. |
| `egm-inventive-catalyst` | `completed` | Four TRIZ contradiction resolutions: Dynamics (Freeze-on-Hover + explicit Pause), Extraction (inline RBAC session token modal for KEV unlock), Segmentation/Fluid Grid (full-width table + wrapping symptom cells), and Intermediary (URL query-string state carrier across stateless `:8765` and `:8775` services). |

### Key Contradictions & Architectural Resolutions

1. **Contradiction 1 — Stateless Independent Services (`:8765` and `:8775`) vs. Stateful Cross-App Triage Journeys:**
   - *Problem:* `pmhost` and `pmfleet` are separate zero-dependency HTTP processes, so server-side session state cannot track an operator moving between `/`, `/slo`, `/posture`, and single-host `pmhost`. Today, every `<a href>` link is hardcoded to a bare path (`/`, `/slo`), wiping all filters on every click.
   - *Resolution (TRIZ Intermediary + Shared Shell Contract):* Use the browser URL query string (`window.location.search` synchronized via `history.replaceState`) as the canonical state intermediary. Every navigation link (`/` $\leftrightarrow$ `/slo` $\leftrightarrow$ `/posture`) dynamically appends the active query string, and every deep link from `pmfleet` to `pmhost` passes `?host=<fqdn>&window=<sec>&refresh=<ms>&focus=<band>&from_fleet=<encoded_return_url>`. When `pmhost` detects `from_fleet`, it renders a sticky **"← Return to pmfleet Cohort"** breadcrumb in Band 0, sets `#select-window` and `#select-refresh` to match, displays the target `host` badge, and scrolls/highlights the target `#band-*` section.

2. **Contradiction 2 — Live `1s`/`2s` Polling Freshness vs. Stable DOM Inspection Without Cursor/Scroll Jitter:**
   - *Problem:* `pmfleet` (`/`, `/slo`) has no `Update Rate / Pause` selector, and full `innerHTML` replacement on polling ticks can disrupt row selection, text copying, or hover inspection.
   - *Resolution (TRIZ Dynamics + Control Symmetry):* Add the standard `Update Rate` selector (`0.5s`, `1s`, `2s`, `5s`, `10s`, `Paused`) to `pmfleet` (`/`, `/slo`, `/posture`) to match `pmhost`, AND implement automatic **Freeze-on-Hover / Active-Drawer Protection** (displaying a subtle `⏸ Paused while inspecting` badge whenever the operator hovers over the Worst-Offenders table or has `#host-drawer` open, or updating drawer/table cells in place without closing or resetting scroll).

3. **Contradiction 3 — Wallboard KEV Redaction (`F-BL-POSTURE-5`) vs. Actionable Security Owner Triage on `/posture`:**
   - *Problem:* Unauthenticated views on `/posture` and `/slo` redact `host_id`, `kev_cves`, and `failed_controls` (`REDACTED-HOST (RBAC required)`), which protects public NOC wallboards. However, when a Platform or Security Owner opens `/posture` in a browser, `fetch("/api/fleet/posture")` sends no `X-PMFleet-RBAC-Token` header and the page provides zero UI controls (`selects: 0`, `buttons: 0`, `inputs: 0`) to supply a token, filter by `OS`/`Role`/`AZ`/`Posture`, or click a host row to drill down.
   - *Resolution (TRIZ Extraction + Unified Header Bar):* Equip `/posture` with the same Band 0 sticky filter bar (`OS`, `Role`, `AZ`, `Posture`, `Update Rate`) used on `/` and `/slo`, plus an inline **RBAC Token / Wallboard Mode toggle** (storing the operator's token in `sessionStorage` and sending `X-PMFleet-RBAC-Token` on API fetches, with a 1-click `Lock / Wallboard Mode (?wallboard=1)` toggle) and clickable host drill-downs into the slide-over drawer and `pmhost`.

4. **Contradiction 4 — High-Density 4K Single-Screen Cockpit vs. Zero-Truncation Readability & 1080p Usability:**
   - *Problem:* On `pmfleet /slo`, Band 9's container is `3808px` wide at 4K, but the Worst-Offenders table only occupies `2495px` while clipping 23 text cells (`Lens 1 Resource Impact: Impaired` and `Disk Await 71.2ms (>50ms ceiling) • Util 98.4%`) to `140–180px`. On `pmhost /slo`, 1 text cell is clipped (`clientW: 495` vs. `scrollW: 654`). At 1080p (`1920x1080`), both `/slo` cockpits exceed `2.1` vertical folds.
   - *Resolution (Fluid Grid & Row-Click Ergonomics):* Expand Band 9's layout proportions on `pmfleet /slo`, remove fixed `max-w-[140px]`/`max-w-[180px]` truncation on Holistic Verdict and Symptom columns in favor of fluid wrapping cells (`white-space: normal; word-break: break-word`), make clicking anywhere on a Worst-Offenders `<tr>` row open the inline 50% slide-over drawer (`openDrawer(hostId)`), and auto-collapse secondary/healthy detail sections on 1080p viewports.

## Goals vs. Non-Goals

* **In-Scope Goals:**
  1. **Unified Header & Navigation Shell Across All Web Views:** Every `pmfleet` view (`/`, `/slo`, `/posture`) exposes 1-click navigation links to all three sibling views (`/`, `/slo`, `/posture`), the `OS`/`Role`/`AZ`/`Posture` cohort filters, `Window` (`60s..3600s`), `Update Rate` (`0.5s..Paused`), host regex search (`#filter-search`), and the `📖 Glossary` drawer. Every `pmhost` view (`/`, `/slo`) exposes synchronized `Window` (`30s..3600s`), `Update Rate` (`0.5s..Paused`), all 5 Telemetry Mode simulation buttons (including `Sim: Stale (>30s UNKNOWN)` on App 1 `/`), the Six-Lens Holistic Health strip, and a conditional `← Return to pmfleet Cohort` breadcrumb when entered via a fleet deep link.
  2. **Bidirectional URL State Contract (`window.location.search`):** All filter, window, refresh, scenario, posture, host, and focus selections bind bidirectionally to URL query parameters and propagate across all app-switcher links and deep links.
  3. **Actionable `/posture` Cockpit (`pmfleet` App 3):** Add cohort filter dropdowns, auto-refresh + manual refresh, an inline RBAC token unlock / Wallboard lock control (`sessionStorage` $\to$ `X-PMFleet-RBAC-Token`), and clickable host rows that open the host detail drawer or deep-link to `pmhost`.
  4. **Zero Clipped Telemetry & Full-Row Click Ergonomics:** Eliminate all 23 clipped text cells in `pmfleet /slo` and the 1 clipped cell in `pmhost /slo`; make full `<tr>` rows clickable in `pmfleet /slo` Band 9; and populate `<thead>` column headers on `#sli-details` tables in both apps.
  5. **Desktop Pill (`pmhost/app.py`) & Grafana Parity:** Add a 6-Lens Holistic Verdict indicator and a 1-click `"Open Web SLO (/slo)"` action to the native `tkinter` desktop pill; add `top_links` (`Live pmfleet /slo`, `Weekly Posture /posture`, `Live pmhost /slo`, `Runbook`) to `pmfleet` Grafana dashboard; and convert the 8 remaining non-question panel titles in `pmhost` Windows/Linux Grafana dashboards to Questions-First titles ending in `?`.
* **Out-of-Scope Non-Goals:**
  - Rewriting `pmhost` or `pmfleet` in a frontend SPA framework (React/Vue/Svelte) or adding external npm runtime dependencies.
  - Merging the `pmhost` (`:8765`) and `pmfleet` (`:8775`) Python backend processes into a single binary (`pmhost` must remain independently deployable as a standalone single-host monitor).
  - Adding server-side user database/OAuth infrastructure beyond the existing constant-time `X-PMFleet-RBAC-Token` / `Authorization: Bearer` and `?wallboard=1` mechanism.

## Alternatives Weighed

* **Alternative 1 — Merge `pmhost` and `pmfleet` into a single monolithic web server and drop the Pill views (`/` and `app.py`) (`Proposed by egm-zoom-out`):**
  - *Rejected by author:* `pmhost` is purposefully designed to run standalone on an individual developer workstation or edge host with zero fleet infrastructure, and the Tier 1 glanceable Pill view (`/` and `tkinter` `app.py`) serves Persona 4 (Local Developer / Workstation Power User). However, `egm-zoom-out`'s recommendation to unify the header control bar and drive all cross-view state via a single shared URL query-string schema is adopted in full.
* **Alternative 2 — Synchronize time windows and filters across tabs via `localStorage` broadcast events instead of URL query parameters (`Proposed by egm-design`):**
  - *Rejected by author:* Hidden `localStorage` state breaks URL sharing for Incident Commanders pasting links into incident channels and prevents an operator from intentionally keeping two tabs open at different time windows (`1m` vs. `1h`). Using the URL query string (`window.location.search`) for navigation/deep-link state—while using `sessionStorage` strictly for the optional RBAC token so tokens never leak in shared URLs—solves both problems cleanly.
* **Alternative 3 — Replace polling `/api/stats` and `/api/fleet/summary` with WebSockets (`Proposed by egm-design`):**
  - *Rejected by author:* Both servers use Python's standard-library `ThreadingHTTPServer` with zero third-party packages, and `view_snapshot()` / `view_fleet_snapshot()` read pre-computed in-memory rings in `<2ms` without triggering OS collection on HTTP requests. Adding `Update Rate / Pause` + Freeze-on-Hover eliminates client DOM thrashing without changing the transport protocol.

## Key Decisions & Staging for Next Steps

1. **Detailed Findings & Planner Instructions Documented in Both Repositories:**
   - Full black-box empirical findings, persona journey tables, component specifications, and gated EGM workflow instructions are written to [`pmhost/docs/PERSONA_WORKFLOW_AND_UX_ASSESSMENT.md`](pmhost/docs/PERSONA_WORKFLOW_AND_UX_ASSESSMENT.md) and [`pmfleet/docs/PERSONA_WORKFLOW_AND_UX_ASSESSMENT.md`](pmfleet/docs/PERSONA_WORKFLOW_AND_UX_ASSESSMENT.md).
2. **Gated EGM Execution Sequence for the Planner:**
   - **Stage 1 (`/egm-draft`):** Convert this brief and `docs/PERSONA_WORKFLOW_AND_UX_ASSESSMENT.md` into the formal design specification.
   - **Stage 2 (`/egm-review-plan` / `/plan`):** Break execution into 5 Tidy-First, independently verifiable slices (`Wave U1: Shared URL State & Bidirectional Handoff Contract`, `Wave U2: Header & Control Symmetry Across All 5 Web Views`, `Wave U3: /posture Interactive Cockpit & RBAC Unlock UI`, `Wave U4: 4K/1080p Layout Geometry, Zero-Clipping & Row-Click Ergonomics`, `Wave U5: Desktop Tkinter Pill & Grafana Questions-First Parity`), each gated by `pro` adversarial Goldfish reviews and automated black-box Playwright persona journey assertions.
