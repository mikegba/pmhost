# Cross-Surface Persona Workflow, URL State & Layout Unification (`pmhost` + `pmfleet`)

*   **Author:** Mike Gigante
*   **Status:** Implemented & Verified
*   **Date:** 2026-12-21

--------------------------------------------------------------------------------

## Overview

`pmhost` (`:8765`, single-host telemetry for Windows and Linux built on Performance Co-Pilot (`PCP`) daemons `pmcd` and `pmproxy`) and `pmfleet` (`:8775`, multi-host tri-OS fleet observability for Windows, Linux, and macOS) expose eight operational surfaces: five web UIs (`pmhost` `/`, `/slo`; `pmfleet` `/`, `/slo`, `/posture`), one native `tkinter` desktop micro-widget pill (`pmhost/app.py`), and three Dashboards-as-Code Grafana JSON dashboards. This design unifies cross-surface navigation, bidirectional URL query-string state, interactive posture review controls, and 4K/1080p table layout geometry across all eight surfaces so that the four target personas—On-Call Responder, Incident Commander, Platform/Security/Service Owner, and Local Developer/Power User—can complete their end-to-end diagnostic workflows without losing context or encountering truncated telemetry.

### Domain Terminology
*   **Good-Minute SLO:** Binary 60-second service-level evaluation where a host-minute is `Good` only if zero resource stall thresholds (`PSI`, run-queue, paging, disk latency, packet drops) are breached during that minute.
*   **PSI (Pressure Stall Information):** Kernel-level percentage of wall-clock time (`cpu.pressure`, `mem.pressure`, `io.pressure`) that runnable tasks are stalled waiting for hardware resources.
*   **Six-Lens Holistic Health Verdict:** Composite host/fleet evaluation across Lens 1 (Resource Impact), Lens 2 (Software Currency), Lens 3 (Patch & Security Currency / CISA `KEV` Known Exploited Vulnerabilities), Lens 4 (Configuration Posture), Lens 5 (Security & Defensiveness), and Lens 6 (Observability Posture: `Diagnosable`, `Partial`, or `Blind`). Overall Holistic Verdicts are `Healthy`, `Watch`, `At risk`, `Unhealthy`, or `Unknown`.
*   **`PCP` / `pmcd` / `pmproxy`:** Performance Co-Pilot host collector daemon (`pmcd`, port `44321`) and HTTP/REST proxy daemon (`pmproxy`, port `44322`).

## The Problem

A black-box Playwright and runtime widget audit across all eight surfaces ([PERSONA_WORKFLOW_AND_UX_ASSESSMENT.md](file:///c:/Users/adm1xrw/Projects/External/pmfleet/docs/PERSONA_WORKFLOW_AND_UX_ASSESSMENT.md)) demonstrated that while each surface implements the underlying Good-Minute SLO and Six-Lens Holistic Health models, the user-facing interaction layer drops active filter and window state across multi-step persona workflows:

1.  **Context Loss on Every Navigation Transition (`PF-01`):** None of the five web views bind their filter dropdowns, time windows, update rates, or scenario presets to `window.location.search`, and all header view-switcher links (`/` $\leftrightarrow$ `/slo` $\leftrightarrow$ `/posture`) are hardcoded to bare paths. Switching views resets every active filter, time window, and scenario.
2.  **One-Way Fleet-to-Host Handoff Dead-End (`PF-02`):** When an On-Call Responder clicks a `pmfleet` deep link (`http://127.0.0.1:8765/slo?host=sql-prod-use1-az2-01.internal&window=300&focus=storage`), `pmhost /slo` ignores `?window=300` (remaining on its `60s` default), fails to display which `host` was requested, fails to highlight/scroll to the target `focus` band, and provides no breadcrumb to return to the `pmfleet` cohort view.
3.  **Clipped Telemetry & Row-Click Friction in the Fleet SLO View (`PF-03`, `PF-05`, `PF-09`):** On `pmfleet /slo`, Band 9 (`#worst-hosts-tbody`) clips 23 text containers (`scrollWidth` up to `304px` inside `140–180px` containers for symptom and holistic reason strings) while constraining the table to `2495px` inside a `3808px` 4K card (`1,313px` of unused horizontal width). Clicking an offending host's table row (`<tr>`) does not open the inline 50% slide-over drawer (`#host-drawer`); the operator must locate and click a `75x22px` button in the rightmost column. At `1920x1080`, both `/slo` views exceed `2.1` vertical screen folds.
4.  **Non-Interactive `/posture` View & Unreachable RBAC Unlock (`PF-04`, `PF-07`):** `pmfleet /posture` renders zero `<select>` dropdowns, zero `<button>` elements, zero `<input>` fields, and zero clickable host drill-down links. Platform and Security Owners see `REDACTED-HOST (RBAC required)` placeholders (`F-BL-POSTURE-5`) with no UI mechanism to supply their `X-PMFleet-RBAC-Token` or filter by `OS`/`Role`/`AZ`/`Posture`, and neither `pmfleet /` nor `pmfleet /slo` includes a header link to `/posture`.
5.  **Asymmetric Controls Across Web, Desktop Pill, and Grafana Surfaces (`PF-06`, `PF-08`, `PF-10`, `PF-11`, `PF-12`):** `pmfleet` lacks `pmhost`'s `Update Rate / Pause` selector, hostname regex search box (`#filter-search`), and `Glossary` drawer; `pmhost` App 1 (`/`) and the native `tkinter` desktop pill (`pmhost/app.py`) lack the Six-Lens Holistic Verdict indicator and a 1-click web `/slo` launcher; `pmfleet`'s Grafana dashboard has zero top-level navigation links; and 8 panels in `pmhost`'s Windows/Linux Grafana dashboards lack terminal question marks (`?`) in their titles.

The proposed solution introduces a shared static `shared_ux.js` helper in each repository implementing bidirectional URL state synchronization and a unified Band 0 header shell across all five web views, interactive cohort filters and `sessionStorage`-backed RBAC unlock controls on `/posture`, full-width zero-clipping table geometry with full-row click handlers on `/slo`, and feature parity on the `tkinter` desktop pill and Grafana generators.

## Goals

*   **G1 (Zero-Loss Cross-View & Cross-App URL State):** Bind `os`, `role`, `az`, `slo`, `posture`, `lens`, `search`, `scenario`, `window`, `refresh`, `source`, `host`, `focus`, `from_fleet` (with `return_url` alias), and `wallboard` bidirectionally to `window.location.search` across all five web views so switching between `/`, `/slo`, `/posture`, and `pmfleet` $\leftrightarrow$ `pmhost` preserves active context.
*   **G2 (Complete Bidirectional `pmfleet` $\leftrightarrow$ `pmhost` Triage Loop):** Honor `?host=`, `?window=`, `?refresh=`, `?source=`, `?focus=`, and `?from_fleet=` on load in `pmhost` (`/` and `/slo`), displaying a target host context badge, scrolling/highlighting the requested subsystem band, mapping synthetic cohort scenarios to matching `pmhost` `sim:*` sources, and rendering a `← Return to pmfleet Cohort` breadcrumb.
*   **G3 (Interactive `/posture` View & Inline RBAC Elevation):** Equip `pmfleet /posture` with the Band 0 cohort filter bar (`OS`, `Role`, `AZ`, `SLO`, `Posture`, `Lens`, `Search`, `Window`, `Update Rate`, `Scenario`), an inline `sessionStorage` RBAC token unlock / Wallboard lock control (`X-PMFleet-RBAC-Token` on `/api/fleet/posture`), and clickable host drill-downs in Panels `P2` (`#p2-body`) and `P3` (`#p3-body`).
*   **G4 (Zero Clipped Telemetry & Full-Row Click Handlers):** Achieve `clipped_text_count == 0` across all five web views at both `3840x2160` (4K) and `1920x1080` (FHD), expand `pmfleet /slo` Band 9 table width symmetry, make full `<tr data-host-id>` rows clickable to open `#host-drawer`, and add `Update Rate / Pause` + `15s`-timeout Freeze-on-Hover protection to `pmfleet`.
*   **G5 (Surface Parity on Desktop Pill & Grafana Dashboards):** Add the Six-Lens Holistic Verdict indicator and `SLO ↗` web launcher to `pmhost/app.py` (`tkinter.Canvas`), add top-level navigation links to `pmfleet`'s Grafana dashboard, and enforce Questions-First titles (`?`) across all 41 panels in `pmhost`'s Windows and Linux Grafana dashboards.

## Non-Goals

*   **NG1:** Introducing third-party JavaScript frameworks (React, Vue, Svelte) or external npm runtime dependencies; all web UIs remain self-contained vanilla HTML/JS/CSS served with strict offline `Content-Security-Policy` (`script-src 'self' 'unsafe-inline'`).
*   **NG2:** Merging the `pmhost` (`:8765`) and `pmfleet` (`:8775`) Python servers into a single process; `pmhost` must remain independently deployable on standalone hosts.
*   **NG3:** Replacing the HTTP polling transport (`/api/stats`, `/api/fleet/summary`, `/api/fleet/posture`) with WebSockets or server-side session databases.

## Open Questions

*   None currently identified.

## Critical User Journeys (CUJs)

### CUJ 1: On-Call Responder — Fleet-to-Host Triage & Return

*   **Given**: `pmfleet` (`:8775/slo`) and `pmhost` (`:8765/slo`) are running, and a cohort incident (`scenario=windows_dpc_cohort`, `os=windows`, `window=900`) is active.
*   **When**: The On-Call Responder filters `pmfleet /slo` to `os=windows` and `window=900`, hovers over the Band 9 Worst-Offenders table (triggering Freeze-on-Hover stability), clicks anywhere on the top offending `<tr>` row to open the inline 50% slide-over drawer (`#host-drawer`), clicks the `↗ Open Full 4K pmhost (/slo)` deep link, inspects the highlighted subsystem band in `pmhost /slo`, and clicks `← Return to pmfleet Cohort`.
*   **Then**:
    1. Clicking the `<tr>` row immediately opens `#host-drawer` (`drawer_opened == True`) and keeps it open across background poll ticks (`drawer_survives_poll == True`).
    2. `pmhost /slo` opens with `#select-window` set to `"900"`, maps the synthetic cohort bottleneck to `source=sim:cpu_bound` (or `focus=storage` $\to$ `source=sim:disk_bottleneck`), displays the target `host` banner in Band 0, scrolls/highlights the target `#band-*` section, and shows the `← Return to pmfleet Cohort` button (`?from_fleet=`).
    3. Clicking `← Return to pmfleet Cohort` returns the responder to `http://127.0.0.1:8775/slo?os=windows&window=900&scenario=windows_dpc_cohort` with all cohort filters intact.

### CUJ 2: Incident Commander — Cohort Slicing, View Switching & URL Sharing

*   **Given**: An Incident Commander is investigating a rack/zone partition (`scenario=dark_partition`, `az=use1-az2`, `window=300`) on `pmfleet` App 1 (`/`).
*   **When**: The Incident Commander switches from App 1 (`/`) to App 2 (`/slo`) and App 3 (`/posture`) via the Band 0 3-way view switcher, pauses polling (`Update Rate: Paused`), and copies `window.location.href` to share in the incident channel.
*   **Then**:
    1. Every filter and scenario parameter is reflected in `window.location.search` (`url_reflects_filter_state == True`).
    2. Switching between `/`, `/slo`, and `/posture` preserves `az=use1-az2`, `window=300`, and `scenario=dark_partition` (`switcher_preserves_filters == True`).
    3. Opening the copied URL in a new browser session reproduces the exact filtered cohort state.

### CUJ 3: Platform / Security / Service Owner — Weekly Six-Lens Posture Review & RBAC Elevation

*   **Given**: A Security Owner opens `pmfleet /slo`, sees `3.KEV Crit: 1` and `4.Config Risk: 1` in the Estate Exposure Strip, and navigates to `/posture`.
*   **When**: The Security Owner filters `/posture` by `OS` / `Role` / `AZ`, enters their RBAC token in the Band 0 RBAC unlock control, inspects the unredacted KEV CVEs and failed controls in Panels `P2` and `P3`, clicks an affected host row to drill down to `pmhost`, and then clicks `Wallboard Lock` before leaving.
*   **Then**:
    1. `/posture` exposes `OS`, `Role`, `AZ`, `SLO`, `Posture`, `Lens`, `Search`, `Window`, `Update Rate`, and `Scenario` controls (`posture_has_os_role_az_filters == True`).
    2. Entering a valid RBAC token stores it in `sessionStorage`, sends `X-PMFleet-RBAC-Token` on `/api/fleet/posture`, updates the badge to `RBAC: AUTHORIZED`, and reveals the real `host_id`, `kev_cves`, and `failed_controls` without leaking the token into `window.location.href`.
    3. Clicking an affected host row opens its `pmhost /slo` deep link with a `?from_fleet=` return breadcrumb to `/posture`.
    4. Clicking `Wallboard Lock` clears the session token / sets `wallboard=1` and restores `REDACTED-HOST (RBAC required)`.

### CUJ 4: Local Developer / Workstation Power User — Single-Host Pill, `/slo` & Desktop App

*   **Given**: A developer is running `pmhost` (`:8765`) and the native `tkinter` desktop pill (`python -m pmhost.app`) on their workstation.
*   **When**: The developer checks the Six-Lens Holistic Verdict on the `tkinter` pill or `pmhost` App 1 (`/`), selects `Window=300` and `Update Rate=5000`, and clicks `SLO ↗` (from the `tkinter` pill) or `Open App 2: 9-Band SLO Dashboard (/slo) →` (from App 1 `/`).
*   **Then**:
    1. Both `pmhost` App 1 (`/`) and `pmhost/app.py` display the current Six-Lens Holistic Verdict (`Healthy` / `Watch` / `At risk` / `Unhealthy` / `Unknown`).
    2. Switching between App 1 (`/`) and App 2 (`/slo`) preserves `window=300`, `refresh=5000`, and any active simulation mode (including `Sim: Stale (>30s UNKNOWN)` on both views).

---

## Technical Plan (Architecture)

### 1. System Architecture & Component Overview

To preserve the zero-npm/zero-bundler stdlib deployment model while eliminating JavaScript duplication across HTML views, each repository (`pmfleet` and `pmhost`) serves a single shared vanilla JS helper (`/static/shared_ux.js`) from its Python `ThreadingHTTPServer` (`web_server.py`). Each web surface loads `/static/shared_ux.js` and participates in four standardized behavioral contracts:

1. **Bidirectional URL Query Synchronization (`syncUrlState`):** Parses `window.location.search` on `DOMContentLoaded` to hydrate DOM controls before the first API poll, writes control mutations back via `window.history.replaceState(null, "", url)`, and rewrites all cross-view `<a data-preserve-query="true">` navigation links whenever state changes.
2. **Unified Band 0 Header & Control Shell:** Standardizes top-bar navigation links (`/` $\leftrightarrow$ `/slo` $\leftrightarrow$ `/posture`), cohort/host filters, `Window` and `Update Rate` selectors, `Glossary` modal triggers, and the Six-Lens Holistic Verdict summary badge across all views.
3. **Deterministic Polling & Freeze-on-Hover (`bindHoverFreeze`):** Manages the active polling timer (`1s`, `2s`, `5s`, `10s`, or `0 / Paused`) and suspends DOM table/heatmap re-renders while the pointer actively moves over triage containers, auto-releasing after `15s` of pointer inactivity so wallboards cannot deadlock.
4. **Multi-Line Table Wrapping & Cross-App Deep Linking:** Replaces fixed-pixel `max-width` truncation with multi-line wrapping for diagnostic text, binds delegated full-row click/keyboard handlers to open `#host-drawer`, and executes a validated `pmfleet` $\leftrightarrow$ `pmhost` deep-link handshake (`?host=&window=&focus=&source=&from_fleet=`).

```
+---------------------------------------------------------------------------------------------------+
|                                  pmfleet Web Surfaces (:8775)                                     |
|  +-----------------------------+  +-----------------------------+  +---------------------------+  |
|  | App 1: Cohort Pill (/)      |  | App 2: Fleet SLO (/slo)     |  | App 3: Posture (/posture) |  |
|  | - Band 0 Unified Shell      |  | - Band 0 Unified Shell      |  | - Band 0 Unified Shell    |  |
|  | - Cohort Heatmap (Freeze)   |  | - Band 9 Table (0 clipped)  |  | - 6-Lens Filter Bar       |  |
|  | - Glossary Drawer           |  | - Full-Row Click -> Drawer  |  | - sessionStorage RBAC Bar |  |
|  +--------------+--------------+  +--------------+--------------+  +-------------+-------------+  |
|                 |                                |                               |                |
|                 +--------------------------------+-------------------------------+                |
|                                                  |                                                |
|                      /static/shared_ux.js (window.location.search sync)                           |
|       (?os=&role=&az=&slo=&posture=&lens=&search=&window=&refresh=&scenario=&host=&wallboard=)    |
+--------------------------------------------------+------------------------------------------------+
                                                   |
         Deep Link: http://127.0.0.1:8765/slo?host=<h>&window=<w>&focus=<f>&source=<s>&from_fleet=<u>
                                                   |
                                                   v
+---------------------------------------------------------------------------------------------------+
|                                   pmhost Web Surfaces (:8765)                                     |
|  +-----------------------------------------------+---------------------------------------------+  |
|  | App 1: Host Pill (/)                          | App 2: Host SLO (/slo)                      |  |
|  | - Band 0 Unified Shell + Return Breadcrumb    | - Band 0 Unified Shell + Return Breadcrumb  |  |
|  | - #holistic-six-lens-strip (Parity w/ /slo)   | - Target Host Banner (#target-host-banner)  |  |
|  | - #src-stale_unknown Button Parity            | - Subsystem Band Auto-Focus (?focus=...)    |  |
|  +-----------------------------------------------+---------------------------------------------+  |
+---------------------------------------------------------------------------------------------------+
```

---

### 2. Canonical URL Query State Schema & Validation Model

Every web view reads and writes a canonical set of URL query parameters aligned directly with the backend query parsers in `pmfleet/pmfleet/web_server.py` and `pmhost/pmhost/web_server.py`. Parameters whose current value matches the surface default are omitted when serializing `URLSearchParams`.

#### 2.1 `pmfleet` Query Parameter Contract (`/`, `/slo`, `/posture`)

| Query Key | Allowed Values / Validation | Default (Omitted from URL) | Bound DOM Element ID | Cross-View Preservation (`/`, `/slo`, `/posture`) |
| :--- | :--- | :--- | :--- | :--- |
| `os` | `"all"`, `"linux"`, `"windows"`, `"macos"` | `"all"` | `#filter-os` | Preserved across all 3 views |
| `role` | `"all"` or alphanumeric/dash string (`^[a-zA-Z0-9_-]{1,32}$`) | `"all"` | `#filter-role` | Preserved across all 3 views |
| `az` | `"all"` or availability zone string (`^[a-zA-Z0-9_-]{1,32}$`, e.g., `"use1-az1"`, `"use1-az2"`) | `"all"` | `#filter-az` | Preserved across all 3 views |
| `slo` | `"all"`, `"Good"`, `"Bad"`, `"Unknown"` | `"all"` | `#filter-slo` | Preserved across all 3 views |
| `posture` | `"all"`, `"Healthy"`, `"Watch"`, `"At risk"`, `"Unhealthy"`, `"Unknown"` | `"all"` | `#filter-posture` | Preserved across all 3 views |
| `lens` | `"all"`, `"1"`, `"2"`, `"3"`, `"4"`, `"5"`, `"6"` | `"all"` | `#filter-lens` | Active on `/posture`, preserved in links |
| `search` | Trimmed substring (`max 64 chars`, HTML-stripped) | `""` | `#filter-search` | Preserved across all 3 views |
| `window` | `"60"`, `"300"`, `"900"`, `"1800"`, `"3600"` (seconds) | `"60"` | `#select-window` | Preserved across all 3 views |
| `refresh` | `"0"`, `"1000"`, `"2000"`, `"5000"`, `"10000"` (ms) | `"10000"` | `#select-refresh` | Preserved across all 3 views |
| `scenario` | `"live"`, `"healthy"`, `"windows_dpc_cohort"`, `"linux_cgroup_throttle"`, `"storage_san_brownout"`, `"dark_partition"`, `"kev_0day_wave"`, `"mixed_incident"` | `"live"` | `#select-scenario` | Preserved across all 3 views |
| `host` | Hostname matching `^[a-zA-Z0-9._-]{1,64}$` | `""` | Opens `#host-drawer` | Cleared when drawer closes (`Esc` / `×`) |
| `wallboard` | `"0"`, `"1"` | `"0"` | `#toggle-wallboard` | Preserved across all 3 views |

#### 2.2 `pmhost` Query Parameter Contract (`/`, `/slo`)

| Query Key | Allowed Values / Validation | Default (Omitted from URL) | Bound Control / Handler | Cross-View Preservation (`/`, `/slo`) |
| :--- | :--- | :--- | :--- | :--- |
| `window` | `"60"`, `"120"`, `"300"`, `"600"`, `"900"`, `"1800"`, `"3600"` (seconds) | `"60"` | `#select-window` | Preserved across `/` and `/slo` |
| `refresh` | `"0"`, `"1000"`, `"2000"`, `"5000"`, `"10000"` (ms) | `"2000"` | `#select-refresh` | Preserved across `/` and `/slo` |
| `source` | `"auto"`, `"pcp"`, `"sim:healthy"`, `"sim:cpu_bound"`, `"sim:memory_pressure"`, `"sim:disk_bottleneck"`, `"sim:network_saturation"`, `"sim:gpu_saturation"`, `"sim:stale_unknown"` | `"auto"` | `setSource(val)` + `.sim-btn` active state | Preserved across `/` and `/slo` |
| `host` | Hostname matching `^[a-zA-Z0-9._-]{1,64}$` | `""` (local host) | `#target-host-banner` | Preserved across `/` and `/slo` |
| `focus` | `"slo"`, `"cpu"`, `"compute"`, `"memory"`, `"storage"`, `"disk"`, `"network"`, `"gpu"`, `"holistic"` | `""` | Scrolls & pulses mapped `#band-*` | Preserved across `/` and `/slo` |
| `from_fleet` | Validated `http://` or `https://` URL on loopback (`127.0.0.1`, `localhost`) or same hostname, port `8775` (or same-origin), path `/`, `/slo`, or `/posture` (also accepts `return_url` alias) | `""` | `#return-to-fleet-link` | Preserved across `/` and `/slo` |

---

### 3. Component Interactions & Control Flows

#### 3.1 Bidirectional URL State Lifecycle

```
Page Load (DOMContentLoaded)
  |
  +--> 1. readUrlState(window.location.search)
  |       - Validates each parameter against allowlist/regex.
  |       - Hydrates DOM controls (#filter-*, #select-window, #select-refresh, #select-scenario, setSource()).
  |       - If ?wallboard=1, toggles body.wallboard-mode.
  |       - If pmhost has ?host=<target>, renders #target-host-banner.
  |       - If pmhost has valid ?from_fleet=<url> (or ?return_url=<url>), renders #return-to-fleet-link.
  |
  +--> 2. rewriteNavLinks()
  |       - Updates href on all <a data-preserve-query="true"> elements in Band 0 so view switching
  |         carries active query parameters.
  |
  +--> 3. Initial Poll (fetchSummary / fetchPosture / fetchStats)
          - Fetches API (/api/fleet/summary, /api/fleet/posture, or /api/stats) using hydrated state.
          - If pmfleet has ?host=<h>, opens #host-drawer for <h> after data arrives.
          - If pmhost has ?focus=<subsystem>, resolves FOCUS_TO_BAND_ID and scrolls/highlights target band.

User Interaction (change / input / row click / drawer close)
  |
  +--> 1. Update in-memory state from DOM control or clicked row.
  +--> 2. syncStateToUrl():
  |       - Builds URLSearchParams omitting default values.
  |       - Calls window.history.replaceState(null, "", nextPathWithQuery).
  |       - Calls rewriteNavLinks().
  +--> 3. Re-filter or re-fetch immediately.
```

#### 3.2 Unified Band 0 Header & Control Shell
- **`pmfleet` Band 0 (`/`, `/slo`, `/posture`):**
  - **Left:** Brand title + 3-way view switcher (`#nav-pill` $\to$ `/`, `#nav-slo` $\to$ `/slo`, `#nav-posture` $\to$ `/posture`, all with `data-preserve-query="true"`).
  - **Center:** Cohort filter controls (`#filter-os`, `#filter-role`, `#filter-az`, `#filter-slo`, `#filter-posture`, `#filter-lens`, `#filter-search`).
  - **Right:** `#select-window`, `#select-refresh` (`10s`, `5s`, `2s`, `1s`, `Paused`), `#select-scenario`, `#toggle-wallboard`, `#btn-glossary`, and `#poll-status-badge` (`Live 10s` / `⏸ Paused` / `⏸ Frozen (Hover)`).
- **`pmhost` Band 0 (`/`, `/slo`):**
  - **Left:** Brand title + 2-way view switcher (`#nav-pill` $\to$ `/`, `#nav-slo` $\to$ `/slo`, both with `data-preserve-query="true"`) + conditional `#return-to-fleet-link` (`← Return to pmfleet Cohort`) + conditional `#target-host-banner`.
  - **Right:** `#select-window` (`1m`, `2m`, `5m`, `10m`, `15m`, `30m`, `1h`), `#select-refresh` (`1s`, `2s`, `5s`, `10s`, `Paused`), simulation source button bar (with `#src-stale_unknown` / `#btn-stale_unknown` on both `/` and `/slo`), and `#btn-glossary`.
  - **Band 0.5 on `pmhost /`:** Renders `#holistic-six-lens-strip` directly below the header (matching `pmhost /slo`) so all 6 holistic lenses are visible on the compact pill view.

#### 3.3 Polling Controller & `15s` Freeze-on-Hover Auto-Release
- `shared_ux.js` maintains `refreshMs` (from `#select-refresh`), `isHoverFrozen` (boolean), and a `15000ms` (`15s`) pointer-inactivity timer (`hoverFreezeTimeoutId`).
- `mouseenter`, `mousemove`, and `mouseleave` listeners are attached to `#worst-hosts-tbody`, `#popover-card` (static parent of dynamic `#cohort-heatmap`), `#host-drawer`, `#p2-body`, and `#p3-body`.
- Entering or moving the pointer inside a monitored container sets `isHoverFrozen = true` and resets the `15s` inactivity timer. While `isHoverFrozen === true`, background poll responses are buffered in `pendingPayload` without mutating the DOM, and `#poll-status-badge` displays `⏸ Frozen (Hover)`.
- If the pointer leaves the container (`mouseleave`) OR remains stationary for `15s` (e.g., a cursor parked on a wallboard), `isHoverFrozen` resets to `false`, `pendingPayload` renders immediately, and `#poll-status-badge` returns to `Live (<refresh>s)`.

#### 3.4 Full-Row Click Delegation & Multi-Line Table Wrapping
- **Full-Row Delegation:** Each host row rendered in `#worst-hosts-tbody` (`pmfleet /slo`) and Panels P2/P3 (`#p2-body`, `#p3-body` on `pmfleet /posture`) carries `data-host-id="<host_id>"`, `tabindex="0"`, `role="button"`, and `cursor: pointer`. Clicking anywhere on the row (unless clicking an inner `<a>`/`<button>` or selecting text) opens `#host-drawer` and syncs `?host=<host_id>` to the URL.
- **Zero-Clipping Fluid Table & Card Geometry:** Diagnostic text cells (`Symptom` and `Holistic Verdict / Reason` in `pmfleet /slo`, plus `.band-answer-sub` and `.lens-strip-reason` in `pmhost /slo`) use multi-line wrapping (`white-space: normal; overflow-wrap: anywhere`) while numeric/badge columns remain `white-space: nowrap`, eliminating all 23 clipped cells at `1920x1080` and `3840x2160` while compacting vertical band padding so 1080p vertical fold count stays within budget.

#### 3.5 `pmfleet /posture` Interactive Filters, RBAC Token Unlock, and Host Drill-Down
- **6-Lens Interactive Cards & Filter Bar:** Clicking any of the 6 Lens summary cards (`data-lens="1"`..`"6"`) toggles `#filter-lens` to that lens number, updates `?lens=<1..6>`, and filters the `/posture` panels to findings in that lens.
- **`sessionStorage` RBAC Token Bar (`#rbac-bar`):** Stores the operator's token in `window.sessionStorage.getItem("pmfleet_rbac_token")` (never in `window.location.search`) and passes `headers: { "X-PMFleet-RBAC-Token": token }` to `/api/fleet/posture`. When authorized (`redacted: false`), `#rbac-status-badge` displays `RBAC: AUTHORIZED` and reveals unredacted `host_id`, `kev_cves`, and `failed_controls`. Clicking `Wallboard Lock` clears `sessionStorage`, sets `wallboard=1`, and immediately re-fetches in redacted mode.

#### 3.6 Desktop `tkinter.Canvas` Pill (`pmhost/app.py`) & Grafana Dashboards
- **`pmhost/app.py` (`tkinter.Canvas` Desktop Pill):** Draws a Six-Lens Holistic Verdict badge (`tag="holistic_badge"`) showing `Holistic: Healthy (6/6)` (or the highest-severity failing verdict `Watch` / `At risk` / `Unhealthy` / `Unknown`) and a clickable `"SLO ↗"` canvas button (`tag="open_slo_web"`) that launches `http://127.0.0.1:8765/slo?window=300`.
- **Grafana Generators:** Updates all 8 non-question panel titles in `pmhost/grafana/generate_dashboard.py` and `pmhost/grafana/linux_dashboard.py` to question-first titles ending in `?`, and populates root `links` (`top_links`) in `pmfleet/grafana/generate_fleet_dashboard.py`.

---

### 4. Error Handling, Edge Cases, and Failure Modes

| Failure Mode / Edge Case | Detection Mechanism | System Behavior & Recovery |
| :--- | :--- | :--- |
| **Invalid or Tampered URL Query Parameters** (e.g. `?window=999999&az=<script>`) | Strict allowlist & regex check in `readUrlState()` | Invalid values are ignored and replaced with surface defaults; `syncStateToUrl()` immediately normalizes the address bar via `history.replaceState`. All DOM text insertion uses `.textContent` (never unescaped `.innerHTML`). |
| **Open-Redirect / Local Port Abuse via `?from_fleet=` / `?return_url=`** | `validateReturnUrl(rawUrl)` parses via `new URL(rawUrl, window.location.origin)` | Only allows `http:` or `https:` protocols where `parsed.hostname` is `127.0.0.1`, `localhost`, or `window.location.hostname`, `parsed.port` is `8775` (or same-origin port), and `parsed.pathname` is `/`, `/slo`, or `/posture`. Any other URL hides `#return-to-fleet-link`. |
| **Parked Cursor on Wallboard (`Freeze-on-Hover` Deadlock)** | `15000ms` (`15s`) pointer-inactivity timer on `mousemove` | If no `mousemove` event occurs within `15s`, `isHoverFrozen` automatically resets to `false`, flushes `pendingPayload`, and resumes live polling. |
| **Invalid or Expired `X-PMFleet-RBAC-Token` on `/posture`** | `/api/fleet/posture` returns `redacted: true` or HTTP `401`/`403` | UI keeps filter state intact, sets `#rbac-status-badge` to `🔒 Redacted (Invalid Token — Showing Safe Summary)`, and does not clear active cohort filters. |
| **Deep-Linked Host Missing from Current Cohort Filter** (`?host=win-sql-99` when `?os=linux`) | `openHostDrawer(hostId)` searches full fleet snapshot if absent from filtered list | Drawer opens with a banner `Host matches deep link but is outside current filter (os=linux)` and a 1-click `Reset Filters` button. |
| **Telemetry Daemon Stale (`>30s`) or Unreachable** | `age_seconds > 30` or `fetch()` exception | Overall Holistic Verdict transitions to `Unknown` (and Lens 6 Observability transitions to `Blind`, `#a371f7` purple), preserving the last known table rows with a `STALE (>30s)` banner. |

---

## Alternatives Considered

### Alternative 1: Single-Page Application (SPA) Rewrite with Client-Side Router (React / Preact / Lit)
- **Description:** Consolidate `/`, `/slo`, and `/posture` into a single SPA bundle using a client-side router and shared JS build step so state is held in memory across route transitions.
- **Pros:**
  - Eliminates multi-page HTML navigation transitions across `/`, `/slo`, and `/posture`.
  - In-memory state persists across route switches without re-parsing `window.location.search`.
- **Cons:**
  - Violates the zero-build, stdlib-only architecture constraint of `pmhost` and `pmfleet`.
  - Requires a build step or external CDN scripts that fail in air-gapped or restricted Windows/Linux enterprise environments.
  - Unless explicitly synchronized with `URLSearchParams`, in-memory SPA state still fails the copy-paste incident URL sharing requirement (`PF-01`).
- **Decision:** *Rejected by author: Violates the zero-build, stdlib-only architecture constraint of `pmhost` and `pmfleet`; serving a shared vanilla `/static/shared_ux.js` with `URLSearchParams` + `history.replaceState` achieves full state persistence across views without a frontend toolchain.*

### Alternative 2: `localStorage`-Only Filter Persistence (Without URL Query Synchronization)
- **Description:** Store active filters (`os`, `role`, `az`, `window`, `refresh`, `scenario`) in `window.localStorage` so switching between `/`, `/slo`, and `/posture` on the same browser restores the operator's last selection.
- **Pros:**
  - Keeps the browser address bar short (`http://127.0.0.1:8775/slo`).
  - Simple to read and write on page load within a single browser profile.
- **Cons:**
  - Fails `PF-01` and `PF-02` for multi-operator incident response: when an Incident Commander copies the browser URL into Slack/Teams, the recipient's browser reads its own `localStorage` rather than the commander's filtered view.
  - Causes hidden, sticky filter state across unrelated sessions when an operator opens a fresh tab hours later and forgets a filter was left active.
- **Decision:** *Rejected by author: Breaks URL shareability across operators during incidents and introduces sticky hidden state across browser tabs. (`sessionStorage` is used strictly for the sensitive `X-PMFleet-RBAC-Token` credential so tokens never leak into shared URLs.)*

### Alternative 3: Horizontal Table Scrollbars (`overflow-x: auto`) with Fixed Single-Line Cells (`white-space: nowrap`)
- **Description:** Keep single-line `white-space: nowrap` cells in Band 9 (`pmfleet /slo`) and force operators to scroll horizontally inside the table container to read truncated symptom and holistic reason text.
- **Pros:**
  - Preserves uniform single-line row heights (`~36px` per row).
- **Cons:**
  - Violates the 10-Second Triage Rule on 1080p and 4K NOC wallboards where hands-free readability is required (`PF-03`).
  - Black-box Playwright measurements proved that on a `3840x2160` 4K viewport, the card is `3808px` wide while the table used only `2495px`, making horizontal scrolling or `180px` cell clipping an artificial CSS constraint (`max-width: 180px`) rather than a physical screen limitation.
- **Decision:** *Rejected by author: Artificial `max-width` truncation hides critical root-cause symptoms (`cpu.pressure`, CVE IDs, failing lenses) while leaving >1,300px of unused horizontal space on 4K displays. Fluid column widths with multi-line wrapping (`white-space: normal; overflow-wrap: anywhere`) eliminate all 23 clipped cells.*

### Alternative 4: Passing `X-PMFleet-RBAC-Token` via URL Query Parameter (`?rbac_token=...`)
- **Description:** Include the `/posture` RBAC token in `window.location.search` alongside cohort filters so a shared URL automatically unlocks unredacted CVE and patch details for the recipient.
- **Pros:**
  - Single-click unredacted sharing without requiring the recipient to enter a token.
- **Cons:**
  - Security risk (credential exposure): leaks bearer/RBAC credentials into browser history, HTTP `Referer` headers, proxy access logs, and Slack/Teams chat transcripts.
- **Decision:** *Rejected during technical design: Violates security best practices (`F-BL-POSTURE-5`). RBAC tokens are stored exclusively in `window.sessionStorage` (`pmfleet_rbac_token`) and transmitted via the `X-PMFleet-RBAC-Token` HTTP request header.*

---

## Non-Functional Requirements

- **Reliability & Fail-Safe Degradation:**
  - Stale telemetry (`age_seconds > 30`) or unreachable upstream daemons (`pmcd`, `pmproxy`, or `pmfleet` coordinator) must render overall Holistic Verdict `Unknown` (and Lens 6 Observability `Blind`, `#a371f7` purple) across all views without throwing unhandled JS exceptions or wiping the operator's active filter state.
  - Malformed or out-of-range query parameters must degrade gracefully to surface defaults and self-heal the URL via `history.replaceState`.
- **Security & Privacy:**
  - **RBAC Credential Isolation:** `X-PMFleet-RBAC-Token` values must never appear in `window.location.search`, `localStorage`, or DOM attributes visible in screenshots (`type="password"` input; stored only in `window.sessionStorage`).
  - **DOM XSS Prevention:** All URL-hydrated values (`host`, `search`, `role`, `az`, `from_fleet`) must be rendered via `.textContent` or validated attribute setters, never interpolated into `.innerHTML`.
  - **Open-Redirect Prevention:** `from_fleet` / `return_url` on `pmhost` is restricted by `validateReturnUrl()` to `http:`/`https:` URLs targeting `127.0.0.1`, `localhost`, or `window.location.hostname` on port `8775` (or same-origin) with pathname `/`, `/slo`, or `/posture`.
- **Performance & 10-Second Rule Compliance:**
  - Zero-build static asset delivery: each HTML view and `/static/shared_ux.js` loads in `<100ms` over loopback with zero external font, script, or stylesheet network requests.
  - `history.replaceState` and client-side table filtering execute in `<16ms` (single animation frame) for cohorts up to 500 hosts.
- **Observability & Black-Box Verifiability:**
  - Every interactive control and diagnostic container exposes a stable DOM `id` (`#filter-os`, `#filter-role`, `#filter-az`, `#filter-slo`, `#filter-posture`, `#filter-lens`, `#filter-search`, `#select-window`, `#select-refresh`, `#select-scenario`, `#worst-hosts-tbody`, `#p1-body`, `#p2-body`, `#p3-body`, `#holistic-six-lens-strip`, `#target-host-banner`, `#return-to-fleet-link`, `#rbac-token-input`) so headless Playwright suites can assert URL state, drawer geometry, and zero text clipping (`scrollWidth <= clientWidth + 2`).

---

## Detailed Implementation Plan

### 1. File-Level Breakdown (Grouped by Gated Execution Waves `W1`–`W5`)

#### Wave 1 (`W1`): Bidirectional URL State & Cross-App Deep Linking (`PF-01`, `PF-02`, `PF-09`)

1. **[pmfleet/pmfleet/ui/shared_ux.js](file:///c:/Users/adm1xrw/Projects/External/pmfleet/pmfleet/ui/shared_ux.js) (Create) & [pmfleet/pmfleet/web_server.py](file:///c:/Users/adm1xrw/Projects/External/pmfleet/pmfleet/web_server.py) (Modify)**
   - In `pmfleet/pmfleet/web_server.py`, add a static route serving `/static/shared_ux.js` (and `/shared_ux.js`) from `pmfleet/ui/shared_ux.js` with `Content-Type: application/javascript; charset=utf-8`.
   - In `pmfleet/pmfleet/ui/shared_ux.js`, implement:
     - `readFleetUrlState()`: Parses and validates `os`, `role`, `az`, `slo`, `posture`, `lens`, `search`, `window`, `refresh`, `scenario`, `host`, and `wallboard` from `window.location.search`.
     - `syncFleetStateToUrl(state)`: Serializes non-default parameters to `URLSearchParams`, calls `window.history.replaceState(null, "", url)`, and calls `rewriteNavLinks()`.
     - `rewriteNavLinks()`: Appends the active query string to all `<a data-preserve-query="true">` links (`#nav-pill`, `#nav-slo`, `#nav-posture`).
     - `buildPmhostDeepLink({ hostId, windowSec, focus, scenario, pmhostPort = 8765 })`: Maps synthetic `pmfleet` scenarios/focus to `pmhost` `source=sim:*` according to the deterministic lookup table:
       | `pmfleet` `scenario` or `focus` | Mapped `pmhost` `source` Query Parameter |
       | :--- | :--- |
       | `focus=cpu` / `focus=compute` / `scenario=windows_dpc_cohort` / `scenario=linux_cgroup_throttle` | `sim:cpu_bound` |
       | `focus=memory` / `focus=mem` | `sim:memory_pressure` |
       | `focus=storage` / `focus=disk` / `scenario=storage_san_brownout` | `sim:disk_bottleneck` |
       | `focus=network` / `focus=net` | `sim:network_saturation` |
       | `focus=gpu` | `sim:gpu_saturation` |
       | `scenario=dark_partition` | `sim:stale_unknown` |
       | `scenario=healthy` | `sim:healthy` |
       | `scenario=live` (without synthetic override) | Omitted (`auto`) |
       Returns `http://127.0.0.1:${pmhostPort}/slo?host=${encodeURIComponent(hostId)}&window=${windowSec}&focus=${encodeURIComponent(focus)}&source=${encodeURIComponent(mappedSource)}&from_fleet=${encodeURIComponent(window.location.href)}`.

2. **[pmhost/pmhost/ui/shared_ux.js](file:///c:/Users/adm1xrw/Projects/External/pmhost/pmhost/ui/shared_ux.js) (Create) & [pmhost/pmhost/web_server.py](file:///c:/Users/adm1xrw/Projects/External/pmhost/pmhost/web_server.py) (Modify)**
   - In `pmhost/pmhost/web_server.py`, add a static route serving `/static/shared_ux.js` (and `/shared_ux.js`) from `pmhost/ui/shared_ux.js` with `Content-Type: application/javascript; charset=utf-8`.
   - In `pmhost/pmhost/ui/shared_ux.js`, implement:
     - `readHostUrlState()`: Parses and validates `window` (`60`, `120`, `300`, `600`, `900`, `1800`, `3600`), `refresh` (`0`, `1000`, `2000`, `5000`, `10000`), `source` (`auto`, `pcp`, `sim:healthy`, `sim:cpu_bound`, `sim:memory_pressure`, `sim:disk_bottleneck`, `sim:network_saturation`, `sim:gpu_saturation`, `sim:stale_unknown`), `host`, `focus`, and `from_fleet` (or `return_url` alias).
     - `validateReturnUrl(rawUrl)`: Parses `new URL(rawUrl, window.location.origin)` and verifies protocol is `http:` or `https:`, hostname is `127.0.0.1`, `localhost`, or `window.location.hostname`, port is `8775` or `window.location.port`, and pathname is `/`, `/slo`, or `/posture`.
     - `FOCUS_TO_BAND_ID`: Maps semantic `focus` values to the numbered section IDs in `pmhost/pmhost/ui/slo.html`:
       ```javascript
       const FOCUS_TO_BAND_ID = {
         slo: "band-1",
         verdict: "band-1",
         memory: "band-3",
         mem: "band-3",
         cpu: "band-4",
         compute: "band-4",
         storage: "band-5",
         disk: "band-5",
         io: "band-5",
         network: "band-6",
         net: "band-6",
         gpu: "band-7",
         accelerator: "band-7",
         holistic: "holistic-six-lens-strip",
         posture: "holistic-six-lens-strip"
       };
       ```

3. **[pmfleet/pmfleet/ui/index.html](file:///c:/Users/adm1xrw/Projects/External/pmfleet/pmfleet/ui/index.html) & [pmfleet/pmfleet/ui/slo.html](file:///c:/Users/adm1xrw/Projects/External/pmfleet/pmfleet/ui/slo.html) (Modify)**
   - Include `<script src="/static/shared_ux.js"></script>`.
   - Create the 3-way Band 0 navigation links (`<a id="nav-pill" data-preserve-query="true" href="/">App 1: Pill</a>`, `<a id="nav-slo" data-preserve-query="true" href="/slo">App 2: 9-Band SLO</a>`, `<a id="nav-posture" data-preserve-query="true" href="/posture">App 3: Posture</a>`) in both files.
   - Bind `#filter-os`, `#filter-role`, `#filter-az`, `#filter-slo`, `#filter-posture`, `#filter-search`, `#select-window`, `#select-refresh`, and `#select-scenario` to `readFleetUrlState()` on `DOMContentLoaded` and `syncFleetStateToUrl()` on `change`/`input`.
   - When `?host=<host_id>` is present on load in `slo.html`, invoke `openHostDrawer(hostId)` after initial cohort fetch; when `#host-drawer` closes (`×` or `Escape`), clear `host` from `URLSearchParams`.
   - Update all `pmhost ↗` deep-link anchors in Band 9 and `#host-drawer` to use `buildPmhostDeepLink(...)`.

4. **[pmhost/pmhost/ui/index.html](file:///c:/Users/adm1xrw/Projects/External/pmhost/pmhost/ui/index.html) & [pmhost/pmhost/ui/slo.html](file:///c:/Users/adm1xrw/Projects/External/pmhost/pmhost/ui/slo.html) (Modify)**
   - Include `<script src="/static/shared_ux.js"></script>`.
   - Add `"300"`, `"600"`, `"900"`, `"1800"`, and `"3600"` options to `#select-window` in both `index.html` and `slo.html`.
   - Add `data-preserve-query="true"` to the cross-view navigation links between `/` and `/slo`.
   - Fix `DOMContentLoaded` initialization order in `slo.html` so `readHostUrlState()` hydrates `#select-window`, `#select-refresh`, and `setSource(state.source)` *before* the initial `/api/stats` fetch (`PF-02`).
   - Render `#target-host-banner` (`Viewing Target Host: <host> · Source: <source>`) when `?host=` is present, and `#return-to-fleet-link` (`← Return to pmfleet Cohort`) when `?from_fleet=` (or `?return_url=`) passes `validateReturnUrl()`.
   - When `?focus=<subsystem>` is present on `slo.html`, resolve `FOCUS_TO_BAND_ID[focus]`, scroll the target band into view, and apply `.focus-highlight`.

#### Wave 2 (`W2`): Unified Band 0 Header Shell, Polling Controls, `15s` Freeze-on-Hover & Glossary (`PF-06`, `PF-07`, `PF-08`)

5. **[pmfleet/pmfleet/ui/index.html](file:///c:/Users/adm1xrw/Projects/External/pmfleet/pmfleet/ui/index.html) & [pmfleet/pmfleet/ui/slo.html](file:///c:/Users/adm1xrw/Projects/External/pmfleet/pmfleet/ui/slo.html) (Modify)**
   - Add `#select-refresh` (`10s`, `5s`, `2s`, `1s`, `Paused`) and `#poll-status-badge` (`Live 10s` / `⏸ Paused` / `⏸ Frozen (Hover)`) to Band 0.
   - Add `#filter-search` (`<input id="filter-search" type="search" placeholder="Filter host / regex...">`) to `index.html` Band 0 for parity with `slo.html`.
   - Call `bindHoverFreeze(["#popover-card"], 15000)` on `index.html` (static parent of dynamic `#cohort-heatmap`) and `bindHoverFreeze(["#worst-hosts-tbody", "#host-drawer"], 15000)` on `slo.html` from `shared_ux.js` so hovering buffers background poll updates and automatically releases after `15000ms` (`15s`) of pointer inactivity.
   - Add `#btn-glossary` (`Glossary ?`) and `#glossary-drawer` modal defining all 6 Holistic Lenses, `Healthy` / `Watch` / `At risk` / `Unhealthy` / `Unknown`, `Blind`, and `PSI` (`cpu.pressure`, `mem.pressure`, `io.pressure`).

6. **[pmhost/pmhost/ui/index.html](file:///c:/Users/adm1xrw/Projects/External/pmhost/pmhost/ui/index.html) (Modify)**
   - Add `<button onclick="setSource('stale_unknown')" id="src-stale_unknown" class="sim-btn ..."></button>` (`Sim: Stale (>30s UNKNOWN)`) to the simulation source button bar in `index.html` for parity with `slo.html` (`PF-08`).
   - Add `#holistic-six-lens-strip` directly beneath Band 0 on `pmhost /` rendering all 6 holistic lenses (`1.Resource`, `2.Currency`, `3.Patch/KEV`, `4.Config`, `5.Defense`, `6.Observability`) from `/api/stats` (`PF-08`).

#### Wave 3 (`W3`): `pmfleet /posture` Interactive Filters & `sessionStorage` RBAC Token Flow (`PF-04`, `F-BL-POSTURE-5`)

7. **[pmfleet/pmfleet/ui/posture.html](file:///c:/Users/adm1xrw/Projects/External/pmfleet/pmfleet/ui/posture.html) (Modify)**
   - Include `<script src="/static/shared_ux.js"></script>` and embed the Unified Band 0 Header Shell (`#nav-pill`, `#nav-slo`, `#nav-posture` with `data-preserve-query="true"`, `#filter-os`, `#filter-role`, `#filter-az`, `#filter-slo`, `#filter-posture`, `#filter-lens`, `#filter-search`, `#select-window`, `#select-refresh`, `#select-scenario`, `#toggle-wallboard`, and `#btn-glossary`).
   - Make the 6 Lens summary cards (`data-lens="1"`..`"6"`) interactive (`role="button" tabindex="0"`) so clicking a card sets `#filter-lens`, updates `?lens=<1..6>`, and filters `#p1-body`, `#p2-body`, `#p3-body`, `#p4-p5-body`, and `#cross-layer-body`.
   - Add the `sessionStorage` RBAC Token Bar (`#rbac-status-badge`, `#rbac-token-input`, `#rbac-unlock-btn`, `#rbac-clear-btn`) that stores `pmfleet_rbac_token` in `window.sessionStorage` and passes `headers: { "X-PMFleet-RBAC-Token": token }` on `/api/fleet/posture` fetches.
   - Render `data-host-id="<host_id>"` attributes on host rows/items inside `#p2-body` (Panel P2) and `#p3-body` (Panel P3), and add `#host-drawer` to `/posture` with delegated click handlers and `buildPmhostDeepLink(...)` navigation.

#### Wave 4 (`W4`): Full-Row Click Targets & Multi-Line Table Wrapping (`PF-03`, `PF-05`)

8. **[pmfleet/pmfleet/ui/slo.html](file:///c:/Users/adm1xrw/Projects/External/pmfleet/pmfleet/ui/slo.html) & [pmfleet/pmfleet/ui/posture.html](file:///c:/Users/adm1xrw/Projects/External/pmfleet/pmfleet/ui/posture.html) (Modify)**
   - In `pmfleet/pmfleet/ui/slo.html`, remove the inline `style="max-width: 180px; overflow: hidden; text-overflow: ellipsis;"` and `style="max-width: 140px; overflow: hidden; text-overflow: ellipsis;"` attributes inside the `renderWorstHosts()` `<tr>` template literal.
   - Add `.symptom-cell` and `.holistic-reason-cell` CSS classes in `pmfleet/pmfleet/ui/slo.html`:
     ```css
     .cohort-table td.symptom-cell {
       min-width: 220px;
       white-space: normal;
       overflow-wrap: anywhere;
       line-height: 1.35;
     }
     .cohort-table td.holistic-reason-cell {
       min-width: 200px;
       white-space: normal;
       overflow-wrap: anywhere;
       line-height: 1.35;
     }
     ```
   - Attach delegated `click` and `keydown` (`Enter`/`Space`) listeners to `#worst-hosts-tbody` (`slo.html`) and `#p2-body`/`#p3-body` (`posture.html`) so clicking anywhere on a `[data-host-id]` row (unless clicking an inner `<a>`/`<button>` or selecting text) opens `#host-drawer`.

9. **[pmhost/pmhost/ui/slo.html](file:///c:/Users/adm1xrw/Projects/External/pmhost/pmhost/ui/slo.html) (Modify)**
   - Replace `white-space: nowrap; overflow: hidden; text-overflow: ellipsis;` on `.band-answer-sub` and `.lens-strip-reason` with `white-space: normal; overflow-wrap: anywhere;` so diagnostic sub-answers never clip at `1920x1080` or `3840x2160`.

#### Wave 5 (`W5`): Desktop `tkinter.Canvas` Pill, Grafana Parity, Tests & Documentation Synchronization (`PF-10`, `PF-11`, `PF-12`)

10. **[pmhost/pmhost/app.py](file:///c:/Users/adm1xrw/Projects/External/pmhost/pmhost/app.py) (Modify)**
    - In `PmhostDesktopApp` (which draws onto `self.canvas`), add Canvas primitives in `_redraw()`:
      - Draw a Six-Lens Holistic Verdict pill (`tag="holistic_badge"`) displaying `Holistic: <verdict>` (`Healthy`, `Watch`, `At risk`, `Unhealthy`, or `Unknown`) colored by verdict severity.
      - Draw a clickable `"SLO ↗"` button rectangle and label (`tag="open_slo_web"`) in the top-right header area bound via `self.canvas.tag_bind("open_slo_web", "<Button-1>", lambda _e: webbrowser.open(f"http://127.0.0.1:{self.web_port}/slo?window=300"))`.

11. **[pmhost/grafana/generate_dashboard.py](file:///c:/Users/adm1xrw/Projects/External/pmhost/grafana/generate_dashboard.py) & [pmhost/grafana/linux_dashboard.py](file:///c:/Users/adm1xrw/Projects/External/pmhost/grafana/linux_dashboard.py) (Modify)**
    - Replace all 9 non-question panel titles (Panels `1`, `2`, `6`, `8`, `9`, `39`, `40`, `41`, `42`) in both generators with question-first titles containing `?` so `41/41` (`100%`) of non-row panels follow the Questions-First standard.
    - Regenerate [pmhost/grafana/pcp_windows_host_and_socket_health_dashboard.json](file:///c:/Users/adm1xrw/Projects/External/pmhost/grafana/pcp_windows_host_and_socket_health_dashboard.json) and [pmhost/grafana/pcp_linux_host_and_socket_health_dashboard.json](file:///c:/Users/adm1xrw/Projects/External/pmhost/grafana/pcp_linux_host_and_socket_health_dashboard.json).

12. **[pmfleet/grafana/generate_fleet_dashboard.py](file:///c:/Users/adm1xrw/Projects/External/pmfleet/grafana/generate_fleet_dashboard.py) (Modify)**
    - Populate top-level dashboard `links` (`pmfleet Cohort Pill (:8775/)`, `pmfleet Fleet SLO (:8775/slo)`, `pmfleet Posture & Risk (:8775/posture)`, `pmhost Host SLO (:8765/slo)`) and regenerate [pmfleet/grafana/pmfleet_tri_os_slo_and_blast_radius_dashboard.json](file:///c:/Users/adm1xrw/Projects/External/pmfleet/grafana/pmfleet_tri_os_slo_and_blast_radius_dashboard.json).

13. **[pmhost/tests/validate_dashboards.py](file:///c:/Users/adm1xrw/Projects/External/pmhost/tests/validate_dashboards.py) & [pmfleet/tests/validate_fleet_ui.py](file:///c:/Users/adm1xrw/Projects/External/pmfleet/tests/validate_fleet_ui.py) (Modify)**
    - Add automated Playwright & structural assertions verifying:
      - Bidirectional URL state (`window.location.search` updates on `os`, `role`, `az`, `slo`, `posture`, `lens`, `search`, `window`, `refresh`, `scenario` changes and restores on page reload).
      - Cross-view `<a data-preserve-query="true">` link preservation across `/`, `/slo`, and `/posture`.
      - `pmfleet` $\to$ `pmhost` deep-link hydration (`?host=&window=900&focus=&source=&from_fleet=`), `#band-*` focus mapping, and open-redirect port/path rejection.
      - `/posture` interactive filters, `sessionStorage` RBAC token header injection (`X-PMFleet-RBAC-Token` on `/api/fleet/posture`), and full-row `#host-drawer` opening.
      - Zero clipped diagnostic text elements (`scrollWidth <= clientWidth + 2`) across all 5 web views at `1920x1080` and `3840x2160`.
      - `100%` question-titled panels (`41/41` ending in `?`) in `pmhost` Grafana dashboards and non-empty `links` in `pmfleet` Grafana dashboard.

14. **Documentation & README Synchronization (Modify)**
    - [pmhost/README.md](file:///c:/Users/adm1xrw/Projects/External/pmhost/README.md) & [pmhost/pmhost/README.md](file:///c:/Users/adm1xrw/Projects/External/pmhost/pmhost/README.md): Document `/static/shared_ux.js`, the Canonical URL Query State parameters (`?window=`, `?refresh=`, `?source=`, `?host=`, `?focus=`, `?from_fleet=`), the App 1 (`/` and `tkinter.Canvas`) Six-Lens Holistic Verdict display, and `#src-stale_unknown` parity.
    - [pmfleet/README.md](file:///c:/Users/adm1xrw/Projects/External/pmfleet/README.md) & [pmfleet/pmfleet/README.md](file:///c:/Users/adm1xrw/Projects/External/pmfleet/pmfleet/README.md): Document `/static/shared_ux.js`, the Canonical URL Query State parameters (`?os=`, `?role=`, `?az=`, `?slo=`, `?posture=`, `?lens=`, `?search=`, `?window=`, `?refresh=`, `?scenario=`, `?host=`, `?wallboard=`), the `sessionStorage` RBAC unlock bar (`X-PMFleet-RBAC-Token`), `15s` Freeze-on-Hover behavior, and the `pmfleet` $\leftrightarrow$ `pmhost` deep-link return breadcrumb contract.

---

### 2. Verification Plan

1. **Unit & Structural Test Suites (`pytest`):**
   - Run `pytest -q` in `c:\Users\adm1xrw\Projects\External\pmhost` and `c:\Users\adm1xrw\Projects\External\pmfleet` to verify all backend, collector, holistic health, Grafana JSON schema, and UI contract tests pass (`0` failures).
2. **Headless Playwright Persona & UI Geometry Tests (`blackbox_persona_audit.py` + `validate_dashboards.py` / `validate_fleet_ui.py`):**
   - Re-run the automated black-box Playwright persona harness across all 5 live web views (`http://127.0.0.1:8765/`, `/slo`, `http://127.0.0.1:8775/`, `/slo`, `/posture`) at both `1920x1080` and `3840x2160` viewports and assert:
     - `CUJ 1` (`On-Call Responder`), `CUJ 2` (`Incident Commander`), `CUJ 3` (`Platform/Security Owner`), and `CUJ 4` (`Local Developer/Power User`) all pass end-to-end (`PASS`).
     - `clippedTextElementsCount === 0` across all 5 views at `1920x1080` and `3840x2160` (down from 23 on `pmfleet /slo` and 1 on `pmhost /slo`).
     - `horizontalScrollOverflow === false` (`documentElement.scrollWidth <= window.innerWidth`) on every view.
3. **Multi-Lens Agent Review at Every Wave Gate:**
   - Dispatch fresh Goldfish reviewers (`egm-codebase-details`, `egm-comprehension`, `egm-structural`, `egm-design`) after each wave to verify zero regressions before advancing to the next wave.
