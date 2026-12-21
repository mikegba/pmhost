# Persona Interaction Workflow, Cross-App Consistency & Layout Assessment (`pmhost` + `pmfleet`)

* **Author:** Mike Gigante
* **Date:** 2026-12-21
* **Companion RFC Brief:** [`concepts_brief.md`](../../concepts_brief.md)
* **Methodology:** Strict Black-Box Headless Playwright Persona Journeys (`3840x2160` 4K & `1920x1080` FHD) + Runtime Widget Tree Introspection (`tkinter` Desktop Pill) + 24-Column Visual Grid Rendering (Grafana JSON Dashboards) + 7-Lens Parallel Goldfish Review (`egm-design`, `egm-codebase-details`, `egm-zoom-out`, `egm-comprehension`, `egm-implementation-readiness`, `egm-structural`, `egm-inventive-catalyst`).

---

## 1. Executive Summary & Methodology

To evaluate the operational workflows of `pmhost` (`:8765`) and `pmfleet` (`:8775`) without contamination from implementation assumptions, a black-box Playwright and runtime inspection harness probed all **eight user-facing surfaces** strictly through rendered DOM nodes, computed bounding boxes (`getBoundingClientRect()`), URL transitions, and runtime widget states across **four target personas**:

1. **Persona 1 — On-Call Responder (`3 AM <10s Triage`):** Detects a paging SLO burn, isolates whether it is a systemic cohort failure or an isolated outlier, opens the inline 50% host drawer, and pivots into single-host `pmhost` (`/slo`) at the matching time window and subsystem band to identify the culprit PID/socket.
2. **Persona 2 — Incident Commander (`Blast-Radius & Attribution Coordinator`):** Quantifies `N_expected` dark/stale host accounting (`Contracts F1/F2/F5`), correlates common-factor attributes (`F-SLI-B4`) or shared downstream VIPs, freezes/pauses live telemetry to copy evidence, and shares deterministic deep-link URLs with responders across `/` and `/slo`.
3. **Persona 3 — Platform / Security / Service Owner (`Weekly Six-Lens Posture & Lifecycle Reviewer`):** Inspects the Estate Exposure Strip (`Lens 2` EOL/Lagging, `Lens 3` CISA KEV & Pending Reboot, `Lens 4` Hazardous Config, `Lens 5` Security Containment, `Lens 6` Observability Coverage), filters `/posture` to their owned cohort, authenticates out of Wallboard Redaction mode (`F-BL-POSTURE-5`), and drills down to remediate specific hosts.
4. **Persona 4 — Local Developer / Workstation Power User (`Single-Host Diagnostics`):** Monitors local CPU/DPC, memory commit, disk latency, per-socket TCP RTT/retransmits, and Six-Lens host posture via the native `tkinter` desktop pill (`pmhost.app`), `pmhost` App 1 (`/`), and `pmhost` App 2 (`/slo`).

### High-Level Verdict
While the underlying telemetry engines, Good-Minute SLO math, and Six-Lens Holistic Verdict models are complete, **cross-surface interaction state, navigation symmetry, and table cell geometry fail multiple persona journeys**:
- **100% of cross-view navigation links** (`/` $\leftrightarrow$ `/slo` $\leftrightarrow$ `/posture`) drop active cohort filters, time windows, update rates, and simulation scenarios.
- **100% of fleet-to-host deep-link handoffs** (`:8775/slo` $\to$ `:8765/slo?host=...&window=300&focus=...`) fail to synchronize `pmhost`'s time window (`#select-window` stays at `"60"` instead of `"300"`), fail to display the target `host` context banner, and provide no return breadcrumb to `pmfleet`.
- **`pmfleet /slo` Band 9 clips 23 text elements** (`scrollWidth` up to `304px` inside `140–180px` containers) while leaving `1,313px` of horizontal 4K card width unused (`table.w = 2495px` inside `section.w = 3808px`), and clicking a table row (`<tr>`) fails to open the slide-over drawer.
- **`pmfleet /posture` has zero interactive controls** (`0` `<select>` filters, `0` `<button>` elements, `0` `<input>` elements, `0` clickable host drill-downs, and no UI control to supply an RBAC token to unlock `REDACTED-HOST` rows).

---

## 2. Empirical Black-Box Surface Inventory (`4K 3840x2160` & `1080p 1920x1080`)

| Surface ID & Route | 4K Folds (`3840x2160`) | 1080p Folds (`1920x1080`) | `<select>` Controls | `<button>` Controls | `<input>` Controls | `<details>` Drawers | `<table>` Elements | SVG Charts | Clipped Text Cells |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **S1: `pmhost` App 1 (`/`)** | `1.00` | `1.00` | `2` (`Window`, `Update Rate`) | `11` (`4` Sim + `7` Pills) | `0` | `0` | `0` (in initial tab) | `6` | `0` |
| **S2: `pmhost` App 2 (`/slo`)** | `1.00` | `2.24` (`2416px`) | `2` (`Window`, `Rate`) | `12` (`5` Sim + `Glossary` + Jumps) | `0` | `4` (`Glossary`, `SLI`, `Rules`, `Band 8`) | `4` | `32` | `1` (`495px` vs `654px`) |
| **S3: `pmhost` Desktop Pill (`app.py`)** | `630x40` frameless | `630x40` frameless | n/a | `0` web handoff buttons | n/a | Popover flyouts | n/a | Canvas | `0` |
| **S4: `pmfleet` App 1 (`/`)** | `1.00` | `1.00` | `4` (`OS`, `Role`, `AZ`, `Window`) | `12` (`5` Scen + `7` Pills) | `0` | `0` | `0` | `4` | `0` |
| **S5: `pmfleet` App 2 (`/slo`)** | `1.00` | `2.10` (`2269px`) | `4` (`OS`, `Role`, `AZ`, `Window`) | `39` (`5` Scen + `5` Exposure + Row btns) | `0` | `1` (`#sli-details`) | `2` | `10` | **`23`** (`140–180px` vs `253–304px`) |
| **S6: `pmfleet` App 3 (`/posture`)** | `1.00` | `1.00` | **`0`** | **`0`** | **`0`** | **`0`** | **`0`** | **`0`** | `0` |
| **S7: `pmhost` Grafana (Win & Linux)** | 24-col grid (`0` row errors) | Responsive grid | `3` vars (`datasource`, `host`, `service`) | `3` top links | n/a | `1` collapsed row (`Band 8`) | `5` | `31` | **`8` titles missing `?`** |
| **S8: `pmfleet` Grafana (Tri-OS)** | 24-col grid (`0` row errors) | Responsive grid | `4` vars (`DS`, `os`, `role`, `az`) | **`0` top links** | n/a | `0` | `0` | `16` | `0` (`16/16` titles have `?`) |

---

## 3. End-to-End Persona Journey Assessment

### 3.1 Persona 1: On-Call Responder (`3 AM <10s Fleet-to-Host Triage`)

| Journey Step | Expected Operator Action & Outcome | Black-Box Empirical Observation | Status |
| :--- | :--- | :--- | :---: |
| **1.1 Land on `pmfleet /slo` & Pause/Filter** | Inspect Band 1 blast radius, filter by `OS`/`Role`/`AZ` or hostname regex search, and pause polling if needed. | No `Update Rate / Pause` selector exists (`has_pause_control: false`); no hostname regex search input exists in the UI (`has_search_input: false`) even though the backend API supports `?search=`; no `Glossary` drawer exists (`has_glossary: false`). | 🔴 **FAIL** |
| **1.2 Open Inline 50% Slide-Over Host Drawer** | Click the top offending row in Band 9 (`#worst-hosts-tbody tr`) to open `#host-drawer` immediately. | Clicking the `<tr>` row does **not** open `#host-drawer` (`drawer_opened: false`). Only clicking the small `◧ Drawer` button (`75x22px`) in the rightmost column opens the drawer. | 🔴 **FAIL** |
| **1.3 Read Bottleneck Symptom & Holistic Verdict in Band 9** | Read the full symptom string and Six-Lens verdict reason in Band 9. | **23 text divs are clipped** (`Disk Await 71.2ms (>50ms ceiling) • Util 98.4%` has `scrollW: 304px` clipped to `clientW: 180px`; `Lens 1 Resource Impact: Impaired` has `scrollW: 176px` clipped to `clientW: 140px`).Meanwhile, the table width is `2495px` inside a `3808px` container (`1,313px` of unused horizontal space). | 🔴 **FAIL** |
| **1.4 Follow 1-Click Deep Link to `pmhost /slo`** | Click `↗ pmhost` (`http://127.0.0.1:8765/slo?host=<fqdn>&window=300&focus=storage`) to open single-host `pmhost` at a `300s` (5m) window focused on the `storage` band. | `pmhost /slo` ignores `?window=300` (`#select-window` remains `"60"`), does not display the requested `host=` parameter in the header (`pmhost_displays_requested_host_context: false`), and renders no `← Return to pmfleet` breadcrumb (`pmhost_has_return_to_pmfleet_breadcrumb: false`). | 🔴 **FAIL** |

### 3.2 Persona 2: Incident Commander (`Blast Radius, Dark-Host Quorum & View Switching`)

| Journey Step | Expected Operator Action & Outcome | Black-Box Empirical Observation | Status |
| :--- | :--- | :--- | :---: |
| **2.1 Select Cohort & Scenario on `pmfleet /` or `/slo` and Share URL** | Select `OS=windows`, `Window=900`, `Scenario=windows_dpc_cohort` and copy `window.location.href` to share with responders. | `window.location.href` remains bare `http://127.0.0.1:8775/slo` (`url_reflects_filter_state: false`). Pasting the browser URL into an incident channel loses all active filters and scenario state. | 🔴 **FAIL** |
| **2.2 Switch Between `pmfleet` App 1 (`/`), App 2 (`/slo`), and App 3 (`/posture`)** | Toggle between the Pill Control Tower (`/`), 9-Band SLO Cockpit (`/slo`), and Posture Review (`/posture`) while keeping cohort filters intact. | Header links on `/` and `/slo` are hardcoded to `href="/slo"` and `href="/"` (`switcher_preserves_filters: false`), wiping all filters on click. Furthermore, **neither `/` nor `/slo` has a header navigation link to `/posture`** (`app1_has_link_to_posture_view: false`). | 🔴 **FAIL** |
| **2.3 Inspect Expanded `#sli-details` Table** | Expand `1D. Inspect All 11 Fleet SLIs` (`#sli-details`) and read column headers across polling ticks. | `#sli-details` stays open across poll ticks (`sli_details_drawer_persists_across_poll: true`), but when initially rendered in collapsed state, Table 0 reports empty header strings in both `pmhost /slo` and `pmfleet /slo`. | 🟡 **PARTIAL** |

### 3.3 Persona 3: Platform / Security / Service Owner (`Weekly Six-Lens Posture & Lifecycle Review`)

| Journey Step | Expected Operator Action & Outcome | Black-Box Empirical Observation | Status |
| :--- | :--- | :--- | :---: |
| **3.1 Navigate from Estate Exposure Strip to `/posture`** | Click an exposure badge (`2.EOL: 1`, `3.KEV Crit: 1`, `3.Reboot Req: 2`, `4.Config Risk: 1`) on `/slo` and open `/posture` for that slice. | Clicking an exposure badge filters `/slo`, but there is no link to open `/posture` with that posture filter applied. | 🟡 **PARTIAL** |
| **3.2 Filter `/posture` by `OS`, `Role`, `AZ`, or `Posture`** | Use header dropdowns on `/posture` to scope Panels `P1..P5` to the owner's service role or OS. | `/posture` has **zero `<select>` dropdowns** (`posture_select_dropdowns_count: 0`, `posture_has_os_role_az_filters: false`), even though the backend `/api/fleet/posture` endpoint supports `os`, `role`, `az`, and `posture` query parameters. | 🔴 **FAIL** |
| **3.3 Unlock RBAC Redaction (`F-BL-POSTURE-5`) in `/posture` UI** | Authenticate with an RBAC token to view unredacted `host_id`, `kev_cves`, and `failed_controls` in Panels `P2` and `P3`. | `/posture` displays `WALLBOARD MODE (Host KEV List Redacted — F-BL-POSTURE-5)` and `REDACTED-HOST (RBAC required)`, but provides **zero UI controls** (`posture_has_rbac_unlock_ui_control: false`) to enter an RBAC token or toggle Wallboard mode. | 🔴 **FAIL** |
| **3.4 Drill Down from Affected Host in Panels `P2`/`P3` to Host Telemetry** | Click an affected host row in Panel `P2` (KEV/Reboot) or Panel `P3` (Config Risk) to inspect the host in `pmhost` or the slide-over drawer. | Host rows in `/posture` are static `<div>` elements with **zero drill-down links or click handlers** (`posture_has_clickable_host_drilldowns: false`) and no refresh control (`posture_auto_refreshes_or_has_refresh_button: false`). | 🔴 **FAIL** |

### 3.4 Persona 4: Local Developer / Workstation Power User (`Single-Host pmhost`)

| Journey Step | Expected Operator Action & Outcome | Black-Box Empirical Observation | Status |
| :--- | :--- | :--- | :---: |
| **4.1 Check Six-Lens Holistic Health on `pmhost` App 1 (`/`) & Desktop Pill (`app.py`)** | See at a glance whether the local workstation is `Healthy`, `Watch`, `At risk`, or `Unhealthy` across all 6 lenses. | `pmhost` App 2 (`/slo`) renders `#holistic-six-lens-strip`, but `pmhost` App 1 (`/`) (`app1_has_six_lens_holistic_strip: false`) and the native `tkinter` desktop pill (`has_six_lens_posture_indicator: false`) omit the Six-Lens Holistic Verdict. | 🟡 **FAIL** |
| **4.2 Switch Between `pmhost` App 1 (`/`) and App 2 (`/slo`)** | Change `Time Window` (`300s`) and `Update Rate` (`5000ms`) on `/` and click `Open App 2: 9-Band SLO Dashboard (/slo) →`. | The link is hardcoded to `href="/slo"` (`app1_to_app2_preserves_window_and_refresh: false`), resetting both `Time Window` (`60s`) and `Update Rate` (`1000ms`). Also, App 1 (`/`) has 4 simulation buttons while App 2 (`/slo`) has 5 (`app1_has_stale_simulation_button: false`). | 🟡 **FAIL** |
| **4.3 Pivot from Native `tkinter` Desktop Pill (`app.py`) to Web `/slo`** | Click a button or context-menu item on the native `tkinter` pill to open `http://127.0.0.1:8765/slo`. | The `tkinter` desktop pill has no visible 1-click button on the bar to launch the web `/slo` dashboard (`has_visible_web_slo_handoff_button: false`). | 🟡 **FAIL** |

---

## 4. Prioritized Findings Ledger (`PF-01` through `PF-14`)

### 🔴 Blockers (Break Core Persona Journeys or Hide Critical Telemetry)

- **`PF-01` (Blocker — Broken Cross-App & Intra-App URL State Contract):**
  - *Scope:* `pmfleet/ui/index.html`, `pmfleet/ui/slo.html`, `pmfleet/ui/posture.html`, `pmhost/ui/index.html`, `pmhost/ui/slo.html`.
  - *Evidence:* `url_reflects_filter_state: false`, `switcher_preserves_filters: false`, `app1_to_app2_preserves_window_and_refresh: false`.
  - *Requirement:* Bind all header controls (`os`, `role`, `az`, `slo`, `posture`, `search`, `scenario`, `window`, `refresh`) bidirectionally to `window.location.search` via `history.replaceState` and dynamically update all `<a href>` navigation links so switching between `/`, `/slo`, and `/posture` preserves 100% of active state.

- **`PF-02` (Blocker — Broken `pmfleet` $\to$ `pmhost` Deep-Link Handoff & Missing Return Breadcrumb):**
  - *Scope:* `pmhost/ui/slo.html`, `pmhost/ui/index.html`, `pmfleet/ui/slo.html`.
  - *Evidence:* Visiting `http://127.0.0.1:8765/slo?host=sql-prod-use1-az2-01.internal&window=300&focus=irq` yields `pmhost_select_window_after_handoff: "60"`, `pmhost_honored_window_300_param: false`, `pmhost_displays_requested_host_context: false`, and `pmhost_has_return_to_pmfleet_breadcrumb: false`.
  - *Requirement:* On load, `pmhost` (`/` and `/slo`) must parse `?host=&window=&refresh=&focus=&from_fleet=`:
    1. Set `#select-window` and `#select-refresh` to match valid query parameters before the first fetch.
    2. Display a visible target-host badge (`Target Host: <host>`) in Band 0 (and note if viewing local host telemetry as a proxy for `<host>`).
    3. Scroll to and briefly highlight the target `#band-*` matching `focus` (`memory`, `cpu`, `irq`, `storage`, `network`, `sockets`, `band-1`, `band-2`).
    4. Render a prominent **`← Return to pmfleet Cohort`** button in Band 0 linking back to `from_fleet` (defaulting to `http://127.0.0.1:8775/slo` with preserved fleet query parameters).

- **`PF-03` (Blocker — 23 Clipped Telemetry Cells & Asymmetric `2495px` Table Width in `pmfleet /slo` Band 9):**
  - *Scope:* `pmfleet/ui/slo.html` (Band 9 `#worst-hosts-tbody` and container grid), `pmhost/ui/slo.html` (`1` clipped element).
  - *Evidence:* `pmfleet_app2_slo.counts.clipped_text_count == 23` (`scrollW: 304px` inside `clientW: 180px` for symptoms; `scrollW: 253px` inside `clientW: 140px` for holistic reasons), while Table 1 has `w: 2495px` inside Band 9 `w: 3808px`.
  - *Requirement:* Remove fixed `max-w-[140px]` / `max-w-[180px]` / `truncate` classes on telemetry symptom and holistic reason cells in `pmfleet/ui/slo.html` and `pmhost/ui/slo.html`; allow multi-line wrapping (`whitespace-normal break-words`) and balanced column widths so `clipped_text_count == 0` at both 4K (`3840x2160`) and 1080p (`1920x1080`).

- **`PF-04` (Blocker — Non-Interactive `/posture` View & Dead-End RBAC Redaction UX):**
  - *Scope:* `pmfleet/ui/posture.html`.
  - *Evidence:* `selects: 0`, `buttons: 0`, `inputs: 0`, `posture_has_os_role_az_filters: false`, `posture_has_rbac_unlock_ui_control: false`, `posture_has_clickable_host_drilldowns: false`.
  - *Requirement:* Upgrade `/posture` with:
    1. The standard Band 0 sticky filter bar (`OS`, `Role`, `AZ`, `Posture`, `Update Rate / Refresh`).
    2. An inline **RBAC Token / Wallboard Mode control** in Band 0: an input/button allowing an authorized Security/Platform Owner to enter their RBAC token (stored in `sessionStorage.getItem("pmfleet_rbac_token")` and sent via the `X-PMFleet-RBAC-Token` request header on `/api/fleet/posture`, `/api/fleet/summary`, and `/api/fleet/host/<id>/live`), plus a 1-click `Wallboard Lock` button that clears/toggles to `?wallboard=1`.
    3. Clickable host rows in Panels `P2` and `P3` that open the single-host `pmhost` deep link (`http://127.0.0.1:8765/slo?host=<id>&window=300&focus=band-2&from_fleet=...`).

### 🟡 Majors (Significant Ergonomic Friction, Missing Controls, or Cross-Surface Asymmetry)

- **`PF-05` (Major — Clicking a Host Row `<tr>` in `pmfleet /slo` Band 9 Does Not Open the Slide-Over Drawer):**
  - *Scope:* `pmfleet/ui/slo.html` (`#worst-hosts-tbody`).
  - *Evidence:* Persona 1 Step 1.3 (`worst_rows.first.click()` $\to$ `drawer_opened: false`).
  - *Requirement:* Attach `onclick="openDrawer('<host_id>')"` (with `cursor-pointer`) to the entire `<tr data-host-id="...">` in `#worst-hosts-tbody` (using `event.stopPropagation()` on nested `Pin` or external `<a>` buttons) so clicking anywhere on an offending host row opens `#host-drawer`.

- **`PF-06` (Major — Missing `Update Rate / Pause`, Hostname Search Input, and `Glossary` Drawer on `pmfleet` `/` and `/slo`):**
  - *Scope:* `pmfleet/ui/index.html`, `pmfleet/ui/slo.html`, `pmfleet/ui/posture.html`.
  - *Evidence:* `has_pause_control: false`, `has_search_input: false`, `has_glossary: false` on `pmfleet /slo`.
  - *Requirement:* Add:
    1. `#select-refresh` (`0.5s`, `1s`, `2s`, `5s`, `10s`, `Paused`) to `pmfleet` (`/`, `/slo`, `/posture`), plus automatic **Freeze-on-Hover** badge (`⏸ Paused while inspecting`) when the cursor is inside `#worst-hosts-tbody` or `#host-drawer`.
    2. `#filter-search` text input (`placeholder="Filter host/role regex..."`) wired to the existing backend `?search=` parameter on `pmfleet` (`/`, `/slo`).
    3. A collapsible `📖 Glossary & F1–F10 Contracts` `<details id="glossary-drawer">` in Band 0 of `pmfleet /slo` (matching `pmhost /slo`).

- **`PF-07` (Major — Missing `/posture` Navigation Links in `pmfleet` App 1 (`/`) and App 2 (`/slo`) Headers):**
  - *Scope:* `pmfleet/ui/index.html`, `pmfleet/ui/slo.html`, `pmfleet/ui/posture.html`.
  - *Evidence:* `app1_has_link_to_posture_view: false`; `navigation_links_in_header` on `/slo` has only `← App 1: Control Tower Pill (/)`.
  - *Requirement:* Every `pmfleet` view (`/`, `/slo`, `/posture`) must render a consistent 3-way pill switcher in Band 0 (`App 1: Pill (/)` · `App 2: 9-Band SLO (/slo)` · `App 3: Six-Lens Posture (/posture)`), highlighting the current active route and preserving query parameters across all three links.

- **`PF-08` (Major — Missing Six-Lens Holistic Verdict Strip & `Sim: Stale` Button on `pmhost` App 1 (`/`)):**
  - *Scope:* `pmhost/ui/index.html`.
  - *Evidence:* `app1_has_six_lens_holistic_strip: false`, `app1_has_stale_simulation_button: false`.
  - *Requirement:* Add the compact Six-Lens Holistic Verdict strip (`#holistic-six-lens-strip`) and the 5th simulation button (`#src-stale_unknown`: `Sim: Stale (>30s UNKNOWN)`) to `pmhost` App 1 (`/`) so App 1 and App 2 have 100% telemetry mode and posture parity.

- **`PF-09` (Major — 1080p Vertical Fold Sprawl on `pmhost /slo` (`2.24x`) and `pmfleet /slo` (`2.10x`):**
  - *Scope:* `pmhost/ui/slo.html`, `pmfleet/ui/slo.html`.
  - *Evidence:* At `1920x1080`, `pmhost_app2_slo` is `2416px` tall (`2.24` folds) and `pmfleet_app2_slo` is `2269px` tall (`2.10` folds).
  - *Requirement:* Add responsive compact spacing and a `"Compact 1080p Mode / Auto-Collapse Healthy Bands"` behavior so operators on standard `1920x1080` laptop screens can see Bands 1, 2, 3, and the top offenders without scrolling past 2 full screen heights.

- **`PF-10` (Major — Native `tkinter` Desktop Pill (`pmhost/app.py`) Missing Six-Lens Verdict Badge & 1-Click Web `/slo` Launcher):**
  - *Scope:* `pmhost/app.py`.
  - *Evidence:* `has_six_lens_posture_indicator: false`, `has_visible_web_slo_handoff_button: false`.
  - *Requirement:* Add a Holistic Verdict pill badge (`HEALTHY` / `WATCH` / `AT RISK` / `UNHEALTHY` / `UNKNOWN`) and a visible `SLO ↗` button (plus context-menu item) on `PmhostDesktopApp` that opens `http://127.0.0.1:8765/slo` via `pmhost.slo_app`.

### 🟢 Nits (Grafana Title/Link Parity & Table Header Polish)

- **`PF-11` (Nit — 8 Panels in `pmhost` Windows & Linux Grafana Dashboards Lack Question Marks in Titles):**
  - *Scope:* `pmhost/grafana/generate_dashboard.py`, `pmhost/grafana/linux_dashboard.py`.
  - *Evidence:* Panels `2`, `6`, `8`, `9`, `39`, `40`, `41`, `42` (`Coverage, Freshness & Privilege Mode...`, `1D. Per-SLI Compliance...`, `2B. Availability Lens...`, `2C. Intent Lens...`, `8A..8D Context...`) do not phrase their titles as questions ending in `?`.
  - *Requirement:* Rephrase those 8 panel titles into Questions-First format ending with `?` and enforce `"?" in title` in `lint_dashboard()` (matching `pmfleet`'s `lint_fleet_dashboard()`).

- **`PF-12` (Nit — `pmfleet` Grafana Dashboard Missing Top-Level Navigation Links (`top_links: []`):**
  - *Scope:* `pmfleet/grafana/generate_fleet_dashboard.py`.
  - *Evidence:* `pmfleet_tri_os_grafana.top_links == []` (whereas `pmhost` Grafana dashboards have 3 top links).
  - *Requirement:* Populate `links` on `build_fleet_dashboard()` with links to `Live pmfleet 9-Band Cockpit (:8775/slo)`, `Weekly Six-Lens Posture (:8775/posture)`, `Live Single-Host pmhost (:8765/slo)`, and `PMFleet Design Brief & PRD`.

---

## 5. Canonical URL State & Cross-Surface Navigation Contract

All web surfaces across `pmhost` (`:8765`) and `pmfleet` (`:8775`) must implement a single deterministic URL state schema:

| Parameter | Applicable Surfaces | Allowed Values | Default | Behavior on Page Load & View Switch |
| :--- | :--- | :--- | :--- | :--- |
| `os` | `pmfleet` (`/`, `/slo`, `/posture`) | `all`, `windows`, `linux`, `darwin` | `all` | Sets `#filter-os` and filters cohort API calls. |
| `role` | `pmfleet` (`/`, `/slo`, `/posture`) | `all`, `sql-prod`, `k8s-worker`, `iis-edge`, `macos-ci` | `all` | Sets `#filter-role` and filters cohort API calls. |
| `az` | `pmfleet` (`/`, `/slo`, `/posture`) | `all`, `use1-az1`, `use1-az2`, `apse2-az1`, `usw2-az1` | `all` | Sets `#filter-az` and filters cohort API calls. |
| `posture` | `pmfleet` (`/`, `/slo`, `/posture`) | `all`, `eol`, `kev`, `reboot_pending`, `config_risk`, `blind` | `all` | Sets active Estate Exposure filter pill/dropdown. |
| `search` | `pmfleet` (`/`, `/slo`) | URL-encoded regex string ($\le 64$ chars) | `""` | Sets `#filter-search` input value and filters cohort. |
| `scenario` | `pmfleet` (`/`, `/slo`), `pmhost` (`/`, `/slo`) | `live`, `windows_dpc_cohort`, `san_brownout`, `vip_retrans`, `dark_partition` (`pmfleet`); `live`, `io_stall`, `mem_thrash`, `dpc_storm`, `stale_unknown` (`pmhost`) | `live` | Activates the corresponding simulation preset button. |
| `window` | All 5 web views | `30`, `60`, `300`, `900`, `1800`, `3600` | `60` (`pmhost`), `300` (`pmfleet`) | Sets `#select-window` before initial fetch and updates API `?window=`. |
| `refresh` | All 5 web views | `500`, `1000`, `2000`, `5000`, `10000`, `0` (`Paused`) | `1000` (`pmhost`), `2000` (`pmfleet`) | Sets `#select-refresh` and configures polling timer (`0` pauses timer). |
| `host` | `pmhost` (`/`, `/slo`), `pmfleet` (`/slo`) | Hostname / `host_id` string | `""` | On `pmfleet /slo`: opens `#host-drawer` for `<host>`. On `pmhost`: displays `Target Host: <host>` banner in Band 0. |
| `focus` | `pmhost` (`/slo`) | `band-1`..`band-8`, `memory`, `cpu`, `irq`, `storage`, `network`, `sockets` | `""` | Scrolls target band into view and applies a 3s highlight ring. |
| `from_fleet` | `pmhost` (`/`, `/slo`) | URL-encoded `http://127.0.0.1:8775/...` return URL | `""` | Renders sticky `← Return to pmfleet Cohort` button in `pmhost` Band 0. |
| `wallboard` | `pmfleet` (`/`, `/slo`, `/posture`) | `0`, `1` | `0` | Forces Wallboard RBAC redaction even if a token is in `sessionStorage`. |

---

## 6. Optimal Gated EGM Execution Process & Instructions for the Planner

To remediate `PF-01` through `PF-12` without regressions, the planner must execute the following **five-wave gated workflow**, combining **Kent Beck Tidy-First structural preparation**, **implementation**, **parallel `pro` Goldfish adversarial reviews**, and **black-box Playwright persona verification** at every gate:

```mermaid
flowchart LR
    A["1. /egm-draft<br/>Formal Design Doc"] --> B["2. /egm-review<br/>Pre-Code Design Gate"]
    B --> C["3. /plan<br/>5 Gated Tidy-First Waves"]
    C --> D["Wave U1: Shared URL State<br/>& Handoff Contract"]
    D --> E["Wave U2: Header, Search,<br/>Pause & Glossary Parity"]
    E --> F["Wave U3: /posture Interactive<br/>Cockpit & RBAC UI"]
    F --> G["Wave U4: Zero-Clipping Grid<br/>& Row-Click Ergonomics"]
    G --> H["Wave U5: Tkinter Pill &<br/>Grafana Questions-First"]
    H --> I["4. /egm-drift-report<br/>& Final CI Sign-Off"]
```

### Step-by-Step Planner Execution Protocol

1. **Stage 1 — Formal Design Specification (`/egm-draft` & `/egm-review`):**
   - Ingest `concepts_brief.md` and this `docs/PERSONA_WORKFLOW_AND_UX_ASSESSMENT.md` document to generate the formal design artifact (`docs/designs/persona_workflow_and_ux_unification.md`) and run `/egm-review` until `0` Blockers and `0` Majors remain.

2. **Stage 2 — Wave-by-Wave Implementation (`/plan` with Tidy-First & Adversarial Subagent Gates):**
   - **Wave U1 (`P0` — Shared URL State Engine & Bidirectional `pmfleet` $\leftrightarrow$ `pmhost` Handoff, `PF-01`, `PF-02`):**
     - *Tidy-First:* Extract a uniform `syncUrlState()` / `readUrlState()` / `updateNavLinks()` JS helper block across `pmhost/ui/{index,slo}.html` and `pmfleet/ui/{index,slo,posture}.html`.
     - *Implementation:* Honor `?window=`, `?refresh=`, `?scenario=`, `?host=`, `?focus=`, and `?from_fleet=` on page load in `pmhost` and `pmfleet`; render the `← Return to pmfleet Cohort` breadcrumb and target host badge in `pmhost`.
     - *Gate Review:* `egm-codebase-details` + `egm-comprehension` (`pro` model).
   - **Wave U2 (`P0` — Header Navigation, Update Rate / Pause, Freeze-on-Hover, Search & Glossary Parity, `PF-06`, `PF-07`, `PF-08`):**
     - *Tidy-First:* Normalize the Band 0 header bar layout across all 5 web views.
     - *Implementation:* Add the 3-way view switcher (`/`, `/slo`, `/posture`), `#select-refresh` (`0.5s..Paused` + Freeze-on-Hover indicator), `#filter-search`, and `#glossary-drawer` to `pmfleet`; add `#holistic-six-lens-strip` and `#src-stale_unknown` to `pmhost` App 1 (`/`).
     - *Gate Review:* `egm-design` + `egm-structural` (`pro` model).
   - **Wave U3 (`P1` — Interactive `/posture` Cockpit & Inline RBAC Unlock Flow, `PF-04`):**
     - *Implementation:* Add `OS`, `Role`, `AZ`, `Posture`, and `Update Rate` selectors to `pmfleet/ui/posture.html`, wire the inline `sessionStorage` RBAC Token input / Wallboard Mode toggle (`X-PMFleet-RBAC-Token`), and make affected host rows in Panels `P2` and `P3` clickable drill-downs.
     - *Gate Review:* `egm-design` + `egm-comprehension` (`pro` model).
   - **Wave U4 (`P1` — Zero-Clipping 4K/1080p Layout Geometry & Band 9 Full-Row Click Ergonomics, `PF-03`, `PF-05`, `PF-09`):**
     - *Implementation:* Remove fixed width truncation on Band 9 symptom and holistic reason cells in `pmfleet/ui/slo.html` and `pmhost/ui/slo.html` (`clipped_text_count == 0`), expand Band 9 table width symmetry, make full `<tr data-host-id>` rows clickable to open `#host-drawer`, and populate `#sli-details` `<thead>` labels.
     - *Gate Review:* `egm-structural` + `egm-codebase-details` (`pro` model).
   - **Wave U5 (`P2` — Native `tkinter` Desktop Pill & Grafana Questions-First Parity, `PF-10`, `PF-11`, `PF-12`):**
     - *Implementation:* Add the Six-Lens Holistic Verdict badge and `SLO ↗` web launcher to `pmhost/app.py`; rephrase the 8 non-question panel titles in `pmhost/grafana/generate_dashboard.py` + `linux_dashboard.py` to end with `?` and enforce in `lint_dashboard()`; add `top_links` to `pmfleet/grafana/generate_fleet_dashboard.py`.
     - *Gate Review:* `egm-codebase-details` + `egm-style` (`pro` model).

3. **Stage 3 — Mandatory Black-Box Playwright Persona Gate & EGM Drift Verification:**
   - Extend `pmhost/tests/validate_dashboards.py` and `pmfleet/tests/validate_fleet_ui.py` with automated assertions for all four persona journeys (`url_reflects_filter_state == True`, `switcher_preserves_filters == True`, `drawer_opened == True` on `<tr>` click, `pmhost_honored_window_300_param == True`, `pmhost_has_return_to_pmfleet_breadcrumb == True`, `posture_has_os_role_az_filters == True`, `posture_has_rbac_unlock_ui_control == True`, and `clipped_text_count == 0`).
   - Run `egm-drift-report` across both repositories and verify all GitHub Actions CI jobs (`windows-latest`, `ubuntu-latest`, `macos-latest`) pass before final sign-off.
