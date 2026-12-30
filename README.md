# pmhost — Glanceable Tri-OS System & Socket Telemetry (Windows, Linux & macOS)

## Overview

`pmhost` is a lightweight, high-density system monitor for **Windows 10/11**, **Linux**, and **macOS (Apple Silicon & Intel)** inspired by the visual philosophy of glanceable menu-bar micro-widgets and click-to-expand diagnostic popovers—purpose-built for Performance Co-Pilot (PCP) `pmcd` / `pmproxy` PMAPI with native Windows and Linux fallbacks.

> **Clean-Room Implementation:** `pmhost` is 100% original code written specifically for Windows (`ntdll`, `iphlpapi`, `psapi`, `powrprof`, `pdh`, and optional PCP `pmproxy` integration). It shares zero code with `exelban/stats`.

---

## Visual Philosophy & Architecture

Windows 11 lacks a native equivalent to macOS menu-bar micro-widgets because classic `IDeskBand` taskbar bands were removed in Windows 11 and system tray icons are constrained to `16x16` squares hidden in an overflow flyout. `pmhost` solves this with a **Two-Tier Progressive Disclosure UI**:

1. **Tier 1 — Glanceable Micro-Widget Strip (Always-on-Top Dockable Pill):**
   A compact, borderless, draggable dark pill (`36px` tall) that docks at the top-right screen edge or above the Windows 11 taskbar, displaying 5 independent visual primitives:
   - **CPU:** Mini rolling sparkline + per-core vertical bar equalizer + utilization `%`.
   - **RAM:** Circular arc ring gauge + physical memory `%` + commit pressure dot.
   - **Disk:** Activity bar + stacked `R` / `W` throughput (`KB/s` or `MB/s`).
   - **Net:** Dual directional arrows (`▼ RX` / `▲ TX`) + live packet activity sparkline.
   - **PSI (Pressure):** 4-bar stall equalizer (`CPU`, `MEM`, `I/O`, `IRQ`) + kernel health badge.

2. **Tier 2 — Click-to-Expand Diagnostic Popover Flyouts:**
   Clicking any module in the strip opens an anchored diagnostic card (`380px` wide) tailored to that subsystem:
   - **CPU Flyout:** User / Kernel / DPC+ISR (*Deferred Procedure Call + Interrupt Service Routine*) breakdown, 60s rolling area chart, per-logical-core load + MHz clock bars, kernel timer resolution (`100ns`), load averages (`1m / 5m / 15m`), and Top CPU processes.
   - **Memory Flyout:** Physical vs. Commit charge rings, Windows Memory Page List breakdown (*In-Use*, *Standby Cache*, *Modified*, *Free*), Non-Paged/Paged Pool usage, Kernel Memory Resource Notification watermarks, and Top RSS processes.
   - **Disk Flyout:** Read/Write 60s throughput chart, mounted volume capacity bars (`NTFS`/`ReFS`), and I/O stall latency.
   - **Network & Sockets Flyout:** RX/TX 60s throughput chart, active NIC link speed/MTU/drops, and a **live Per-Socket TCP table** (owning process, PID, local/remote endpoint, TCP state, and RFC 4898 ESTATS RTT when elevated).
   - **PSI Pressure Flyout:** Full Linux-equivalent Pressure Stall Information (`10s`, `1m`, `5m` EWMA [*Exponentially Weighted Moving Average*] stall percentages for `cpu.some`, `memory.some`, `memory.full`, `io.some`, `io.full`, `irq.full`) + live health diagnostics.

---

## Dual-Engine Telemetry Backend

`pmhost` uses a hybrid collector: an OS-independent engine (`pmhost/collector.py`) with per-OS backends (`pmhost/windows_collector.py`, `pmhost/linux_collector.py`):
- **Standalone Native Win32/NT Engine (Zero Dependencies):** Calls `NtQuerySystemInformation` (`SystemProcessorPerformanceInformation`, `SystemPerformanceInformation`), `NtQueryTimerResolution`, `GlobalMemoryStatusEx`, `GetPerformanceInfo`, `CallNtPowerInformation`, `GetDiskFreeSpaceExW`, `GetIfTable2`, and `GetExtendedTcpTable` directly via `ctypes`. Works out-of-the-box with zero external services required.
- **PCP `pmproxy` Bridge (Enrichment):** when a `pmproxy` (default `http://127.0.0.1:44322`; set `PMHOST_PMPROXY` to change it, or `off`) is reachable, *and* its `machineid`/`hostname` labels show it describes this host, `pmhost` adds a `pcp` block to every snapshot: PMDA health (`pmcd.agent.status`), real `pmie` activity per pmie process (rules and evaluations per second), and whether pmdasockets is installed. Both apps and the pill show it beside `pmhost`' own pmie-style rules. A pmproxy for another host (for example the Windows side of WSL mirrored networking) is reported as `foreign` and ignored. The bridge polls on its own thread and never delays sampling.

---

## Running on Linux

`pmhost` also runs natively on Linux, with no root and no extra dependencies, from the same code
base. A Linux backend reads `/proc`, `/sys` and `NETLINK_SOCK_DIAG`, and emits the same `/api/stats` schema,
so both apps work unchanged:

```bash
python3 -m pmhost.web_server --port 8765
```

On Linux, PSI, load average, disk await/%util, per-socket RTT, send-queue and TCP retransmissions are
read from the kernel rather than modelled. Each snapshot's `platform.provenance` states the fidelity of every
signal. SLI-A7 judges NIC state, TCP retransmissions (over up to the last 60 s, and only when the host sends
more than 50 segments/s) and CLOSE-WAIT; per-socket RTT is shown but not judged, because its P99 is in
practice the slowest connection, so it measures the distance to one peer rather than this host.

To start the web server at boot as a systemd user service on Linux (including under WSL2), see
[`deploy/linux/README.md`](deploy/linux/README.md). To start the web server automatically on Windows via Task Scheduler (and optionally start the PCP Windows services), see [`deploy/windows/README.md`](deploy/windows/README.md).

For Grafana, `python grafana/generate_dashboard.py` also writes Linux (`grafana/pcp_linux_host_and_socket_health_dashboard.json`, `grafana/pcp_linux_slo_recording_and_alert_rules.yml`) and macOS Darwin (`grafana/pcp_darwin_host_and_socket_health_dashboard.json`, `grafana/pcp_darwin_slo_recording_and_alert_rules.yml`) dashboards and SLO rules. The Windows→Linux mapping is in [`docs/LINUX_PORT.md`](docs/LINUX_PORT.md); the full macOS gap analysis and architecture design is in [`docs/designs/macos-full-support.md`](docs/designs/macos-full-support.md).

---

## Running on macOS (Darwin — Apple Silicon & Intel)

On macOS, `pmhost` is strictly **`pmcd`-first** (`strict_pmcd=True`, zero local Mach `ctypes` fallback) so all metrics come from Performance Co-Pilot (`pmdadarwin` Domain 78, `pmdadarwin_proc` Domain 3, `darwin.conf` Domain 511 derived metrics, and optional `darwin_sockets` Domain 154 via `net.inet.tcp.pcblist_n`). If local `pmcd`/`pmproxy` is not running yet, both `/` and `/slo` render an actionable **Day-0 macOS Setup Card** with live retry countdown instead of fabricating zero metrics.

### Clean-Clone macOS Build, Install & Run

1. **Prerequisites (Python 3.12+ and PCP):**
   ```bash
   brew install python@3.12
   # Install Performance Co-Pilot via official macOS .pkg/.dmg (https://pcp.io) or Homebrew:
   brew install performancecopilot/performancecopilot/pcp-perf
   ```
2. **Clone & Install Loopback-Locked PCP + `launchd` Daemon (requires `sudo`):**
   ```bash
   git clone https://github.com/mikegba/pmhost.git
   cd pmhost
   sudo bash deploy/macos/install-macos.sh
   ```
   `install-macos.sh` automatically discovers `/etc/pcp.conf`, `/opt/homebrew/etc/pcp.conf`, or `/usr/local/etc/pcp.conf`; **loopback-locks BOTH `pmcd` and `pmproxy` (`-i 127.0.0.1`)**; installs `darwin.conf`, `darwin.pmlogger.conf`, and `darwin.pmie`; provisions `pmdajson` (`0640`, `pcp:pcp`) for Plane C Six-Lens posture export; and bootstraps `io.pcp.{pmcd,pmproxy,pmlogger,pmie}` plus `com.pmhost.agent` (`UserName=pcp`, `GroupName=pcp`).
   > **Security note:** Apple's default `net.inet.tcp.disable_access_to_stats=1` is **never** lowered by default. Corporate Mac laptops rely on `darwin_sockets` (`pcblist_n`) or surface `MAC-TCP-GATED` as a non-penalizing `INFO` advisory. Dedicated CI/build servers with explicit InfoSec approval may opt in via `--enable-tcp-stats` (`deploy/macos/io.pmhost.tcpstats.plist`).
3. **Manual On-Demand Run (Non-Admin, after `darwin.conf` is installed in `$PCP_VAR_DIR/config/derived/` and `pmproxy` is running):**
   ```bash
   python3.12 -m pmhost.web_server --host 127.0.0.1 --port 8765 --strict-pmcd
   ```
4. **Verify Health & Packaging:**
   ```bash
   bash deploy/macos/status-pcp-stack.sh
   # Homebrew formula: Formula/pmhost.rb | MDM .pkg builder: bash packaging/macos/build-pkg.sh 0.4.0
   ```

---

## Quick Start — Two Companion Apps in One Repository

`pmhost` provides **two complementary operational UIs** sharing a single telemetry engine (`pmhost/collector.py`, with Windows and Linux backends), canonical PCP metric catalog (`pmhost/pcp_catalog.py`), and Good-Minute SLI/SLO engine:

| Companion App | Target Persona & Use Case | Web Route | Standalone CLI Launcher |
| :--- | :--- | :--- | :--- |
| **App 1: Menu-Bar Micro-Widget Pill & Popover Flyouts (4K 16:9 Widescreen)** | Developer / power-user desktop glanceability (`exelban/stats` spirit + side-by-side SLO & 7-module Pill Bar header tier, 3-across widescreen time-series diagnostic popover charts, and `-T` help inspector) | `http://127.0.0.1:8765/` | `python -m pmhost.app` *(native `tkinter` pill)* |
| **App 2: 9-Band Good-Minute SLO & Impact-First Health Dashboard (4K 16:9 Widescreen)** | On-call engineer / incident commander `< 5s` triage designed for 4K 16:9 landscape monitors (`w-full max-w-[3840px]`): side-by-side Band 1 (SLOs) + Band 2 (Verdict & Hypothesis), side-by-side Band 3 (PSI Pressure) + Band 5 (Hard-Limit Headroom), 2x2 Quad Band 4 (6 time-series charts per horizontal row with `P50`+`P99` percentiles), and side-by-side Band 6 (Attribution) + Band 7 (Events/PMIE) | `http://127.0.0.1:8765/slo` | `python -m pmhost.slo_app` |

Both web apps include a **2-way header switcher** (`#nav-pill` $\leftrightarrow$ `#nav-slo`, `data-preserve-query="true"`) backed by `/static/shared_ux.js` (`pmhost/ui/shared_ux.js`) to preserve bidirectional URL query state (`?window=`, `?refresh=`, `?source=`, `?host=`, `?focus=`, `?from_fleet=`):
- **Canonical URL Query State & `pmfleet` Deep-Link Handshake:** Hydrates `#select-window` (`30`, `60`, `120`, `300`, `600`, `900`, `1800`, `3600`), `#select-refresh` (`0`, `500`, `1000`, `2000`, `5000`, `10000`), and simulation source (`auto`, `pcp`, `sim:healthy`, `sim:cpu_bound`, `sim:memory_pressure`, `sim:disk_bottleneck`, `sim:network_saturation`, `sim:gpu_saturation`, `sim:stale_unknown`) before the initial `/api/stats` poll; renders `#target-host-banner` when `?host=` is supplied, scrolls/highlights `FOCUS_TO_BAND_ID[focus]` on `/slo`, and renders a strictly validated `← Return to pmfleet Cohort` breadcrumb (`#return-to-fleet-link`, rejecting non-loopback hosts, embedded credentials, backslashes, or non-`8775` ports).
- **App 1 (`/`) Parity & Native Desktop Pill (`pmhost/app.py`):** App 1 (`/`) includes the Six-Lens Holistic Verdict Strip (`#holistic-six-lens-strip`), `#src-stale_unknown` (`Sim: Stale (>30s UNKNOWN)`), `#poll-status-badge`, and `#glossary-drawer`; the native `tkinter.Canvas` pill (`pmhost/app.py`) renders a live `Holistic: <verdict>` badge (`tag="holistic_badge"`) and clickable `SLO ↗` launcher (`tag="open_slo_web"`) opening `http://127.0.0.1:8765/slo?window=300`.

### 1. Clean-Clone Installation & Native Packaging (`v0.4.0`, Zero Runtime Dependencies)

`pmhost` requires only **Python 3.12+** (zero third-party runtime dependencies). From a fresh clone:

```powershell
git clone https://github.com/mikegba/pmhost.git
cd pmhost
# Optional editable/wheel install providing console scripts `pmhost`, `pmhost-slo`, `pmhost-pill`:
python -m pip install --no-build-isolation --no-deps .
```

Native Windows portable/MSI, Linux `.deb`/`.rpm`, and macOS Homebrew (`Formula/pmhost.rb`) / `.pkg` (`packaging/macos/build-pkg.sh`) package builders live in [`packaging/README.md`](packaging/README.md).

Or run directly from the checkout without installing:

### 2. Launch the Dual-App Web Server (`/` and `/slo`) + JSON Telemetry API (`/api/stats`)
```powershell
python -m pmhost.web_server --port 8765
```
- **PCP `pmcd`-First Acquisition + Adaptive Two-Tier Culprits (`-H <host[:port]>`):** By default, `pmhost` queries `127.0.0.1:44321` through `pmproxy` (`--pmproxy-url http://127.0.0.1:44322`, `[pmhost/pmcd_collector.py:PmcdHostTelemetryCollector]`), auto-detecting target OS (`Windows`, `Linux`, `Darwin`), normalizing PCP units/counter rates, and running bounded **Tier 2 adaptive culprit polling** (`10s` nominal, immediate on breach with `2s` cooldown, guarded at `<=2048` instances) for top processes, per-socket TCP telemetry, and remote `json.pmhost_posture.*` hydration. Pass `-H remote-host:44321`, `--strict-pmcd`, or `--no-pmcd`. Remote targets never fall back to local OS counters.
- **Dynamic Allowlisted `?host=` LRU PMAPI Context Pool (`pmhost/pmcd_pool.py`):** Pass `--allow-pmcd-host <pattern>` (repeatable; `PMHOST_ALLOW_PMCD_HOSTS`) or `--allow-pmcd-inventory <manifest.json>` (`PMHOST_ALLOW_PMCD_INVENTORY`) to allow `/api/stats?window=60&host=<target>` and `pmfleet` drill-downs to pivot dynamically across allowlisted `pmcd` hosts (bounded LRU `max_targets=8`, `idle_ttl_sec=300s`). Non-allowlisted `?host=` queries fail closed with `HTTP 403`.
- **Real `pmlogger` Archive Replay Mode:** Pass `--archive-replay <archive_path> --allow-archive-dir <root_dir>` (`PMHOST_ARCHIVE_REPLAY`, `PMHOST_ARCHIVE_ROOT`) to replay real PCP `pmlogger` archives through `pmproxy` PMAPI (`/pmapi/context?archivefile=...`) with strict `realpath` containment against symlink/traversal escapes.
- **28-Day `pmlogger` Archive Horizon (No VictoriaMetrics Required):** Pass `--archive-dir <path>` or set `PMHOST_PMLOGGER_DIR` to stream `pmrep -o csv` 28-day (`40,320`-minute) Good-Minute SLO compliance, `unknown_pct`, and `201.6m` error budget into `/api/stats` (`slo.horizon_28d`) and Band 1 (`1E`) of `/slo` (`[pmhost/pmlogger_archive.py:PmloggerHorizonReader]`).
- **Headless Edge Agent Mode & Atomic JSON Posture Bridge:** Pass `--headless --pmfleet-url https://pmfleet.internal:8775` (`PMHOST_HEADLESS=1`) to ship signed Plane A/B/C heartbeats outbound over HTTPS/mTLS with **zero listening HTTP ports** (`[pmhost/fleet_shipper.py:FleetEdgeShipper]`), and optionally `--posture-export-path <file.json>` (`PMHOST_POSTURE_EXPORT_PATH`) to export flattened Plane C six-lens posture atomically (`O_CREAT|O_EXCL` + `os.replace`) for upstream PCP `pmdajson` (`[pmhost/posture_bridge.py:write_posture_json_atomic]`).
- **Self-Monitoring Watchdog:** Every `/api/stats` snapshot includes a `watchdog` block (`poll_age_s`, `pmcd_consecutive_failures`, `tier2_last_age_s`, `tier2_skipped_reason`, `stalled`).
- **App 1 (Menu-Bar Pill & Flyouts):** Open `http://127.0.0.1:8765/`
- **App 2 (9-Band Good-Minute SLO & Impact Hierarchy):** Open `http://127.0.0.1:8765/slo`
- **Fixed-Timer `1.0s` Sampler, Persistent SLO State & Offline Security:** `web_server` runs a steady `1.0 s` background sampling loop (`start_sampler(1.0)`) while `GET /api/stats` reads `view_snapshot(window_sec=...)` without triggering extra samples, persists and hydrates the rolling Good-Minute SLO history across restarts via `--state-file` (`%LOCALAPPDATA%\pmhost\slo_state.json` on Windows, `~/.local/state/pmhost/slo_state.json` on Linux, or `PMHOST_SLO_STATE_PATH`; whole minutes while stopped count as `unknown`), serves a bundled local stylesheet (`/static/tailwind.css`) with zero external CDN requests, and sends a strict `Content-Security-Policy` header on all HTML responses.
- The server answers only requests addressed to loopback (`127.0.0.1`, `localhost`, `[::1]`) or to its `--host`; it refuses any other `Host` header, which stops DNS-rebinding pages reading the API. With `--host 0.0.0.0`, name each LAN address or name it is reached by with `--allow-host` (repeatable).
- **Direct App 2 Launcher (starts server if needed and opens `/slo` in browser):**
  ```powershell
  python -m pmhost.slo_app --port 8765
  ```

### 3. Launch the Native Desktop Pill & Flyout App (`tkinter`)
```powershell
python -m pmhost.app
```
- **Click any module** (`CPU`, `RAM`, `DISK`, `NET`, `PSI`, `PMIE`) on the pill bar to open/close its diagnostic popover.
- **Drag the grip (`⋮⋮`)** on the left edge of the pill to reposition it anywhere on screen.
- **Right-click** the pill to toggle Always-on-Top, switch between Top-Right / Bottom-Right docking presets, or exit.

---

## 3. Customer-Centric Good-Minute SLOs & Grafana Dashboard

`pmhost` includes a complete **Dashboards-as-Code Grafana Suite** and **Good-Minute SLI/SLO Architecture** built to Lachlan Ness's *"Host and Platform Health Dashboards: Design and Layout Guide"* (Nov 2026) and John O'Shea's operational visibility principles:

- **White Paper (Data-Driven Technical Rationale & Evidence):** [`docs/PMHOST_WHITE_PAPER.md`](docs/PMHOST_WHITE_PAPER.md)
- **User Guide (Platform/Support Engineers & Incident Responders):** [`docs/PMHOST_USER_GUIDE.md`](docs/PMHOST_USER_GUIDE.md)
- **SLI/SLO & Runbook Design Guide:** [`docs/SLO_AND_DASHBOARD_DESIGN.md`](docs/SLO_AND_DASHBOARD_DESIGN.md)
- **Narrative Discussion — Uplifted PCP + `pmhost` vs. Default Splunk Observability Cloud:** [`docs/PCP_VS_SPLUNK_OC_DISCUSSION.md`](docs/PCP_VS_SPLUNK_OC_DISCUSSION.md) *(and MS Word [`docs/PCP_VS_SPLUNK_OC_DISCUSSION.docx`](docs/PCP_VS_SPLUNK_OC_DISCUSSION.docx))*
- **Import-Ready Grafana Dashboard JSON (41 Panels, 9 Canonical Bands):** [`grafana/pcp_windows_host_and_socket_health_dashboard.json`](grafana/pcp_windows_host_and_socket_health_dashboard.json)
- **VictoriaMetrics / Prometheus Recording & Multi-Window Burn-Rate Alert Rules:** [`grafana/pcp_windows_slo_recording_and_alert_rules.yml`](grafana/pcp_windows_slo_recording_and_alert_rules.yml)
- **Dashboard Generator & CI Linter:** [`grafana/generate_dashboard.py`](grafana/generate_dashboard.py)

### Two-Lens Good-Minute SLO Model (`% of Minutes Where Expectations Were Met for the Entire Minute`)

SLO compliance is the percentage of judged minutes in which **no judged sample** failed user expectations. The objectives are defined over a 28-day window (`40,320` minutes); `pmhost` itself holds the last 24 hours (`1,440` minutes) in memory, so both apps report compliance and error budget over that window (at `99.50%`, a `7.2`-minute budget). Each sample's verdict is good, bad, or *not judged* when an input it needs was not measured. A minute is bad if any judged sample in it was bad, good if at least one sample was judged and none was bad, and **unknown** if no sample in it could be judged (or there was no sample at all); unknown minutes are excluded from compliance and never counted good. The Unknown Share is a share of the whole 24-hour window, so minutes before the process started count as unknown and the share reads high for the first day. App 2's COVERAGE & FRESHNESS tile judges the unknown share of the minutes held instead, so a young window alone does not make it WATCH. A 28-day view needs archived history, which is planned as PCP-native work (see the register in [`docs/LINUX_PORT.md`](docs/LINUX_PORT.md)).

1. **Lens A — Availability & Resilience Lens (`99.50%` Objective = `201` Bad Minutes / 28d; `7.2` / 24h in-process):**
   - **Telemetry Service Availability (`SLI-A1..A3`, `99.90%` / `40m`):** In the apps these measure the `pmhost` collector itself: a sample was produced (A1), it was collected within `2 s` with all rules evaluated (A2), and the collector stays under `2%` host CPU (averaged over at least `10 s`) and `256 MiB` RSS (A3). The Grafana rules currently measure the PCP pipeline instead (`pmcd`, `pmie`, PCP daemon overhead); that second definition goes with the PCP-native rework.
   - **Windows Host & Socket Platform Availability (`SLI-A4..A7`, `99.50%` / `201m`):** Freedom from CPU/IRQ/DPC stalls (`PSI-01`, `PSI-04`), Memory Commit/PTE/Pool exhaustion (`MEM-02`, `PSI-02`), Storage I/O stalls & volume exhaustion (`PSI-03`, `DSK-01`), and TCP retransmission/RTT/backoff anomalies (`NET-03`, `SCK-01..04`).
2. **Lens B — Functional / Intent / Value Lens (`99.50%` Composite / `99.90%` Coverage):**
   - **Complete Coverage of Every Measured Domain (`SLI-B1`):** Every measured telemetry domain (6; 5 where PSI is synthesized, as on stock Windows) of the 6 (CPU/DPC/Freq/Timer, Memory/Commit/Page Lists, PSI, Disk/Volumes, Network/Per-Socket TCP, and Process/SCM/Handles) delivered every minute with zero blind spots.
   - **Same-Minute Culprit Attribution (`SLI-B2`):** Every resource stall or socket anomaly is attributed within the same minute to its owning `PID`, `process_name`, `cgroup`/service tag, and `windows.pmie` rule.
   - **Dual-Privilege & RFC 4898 ESTATS Contract (`SLI-B3`):** Zero-error unprivileged baseline in non-admin mode (`pmda.elevated == 0`) and $\ge 99\%$ RFC 4898 TCP ESTATS (`round_trip.rtt`, `cwnd`, `rto`) coverage on external `ESTAB` sockets when elevated (`pmda.elevated == 1`).

### Regenerating & Linting the Grafana Dashboard

```powershell
python grafana/generate_dashboard.py
```

### 4. Holistic "Now and Future Risk" Health (Lenses 2–6 Exposure & Posture, `BL-POSTURE-1..6`)

In addition to live **Lens 1 (Resource Impact: "What hurts now")** telemetry, `pmhost` implements the five leading **Exposure & Posture Lenses ("What hurts next / Future Risk")** (`BL-POSTURE-1..6` in `[pmhost/posture_collector.py:HostPostureEvaluator]` and `[pmhost/pcp_catalog.py:evaluate_holistic_verdict]`) from *"Host and Platform Health: Impact, not utilisation"*:
- **Lens 2 — Software Version Currency (`Current` · `Lagging` · `End of life`):** OS, kernel, and runtime days-to-EOS/EOL countdowns (`[pmhost/posture_collector.py:evaluate_software_currency]`, `[pmhost/posture_collector.py:OS_LIFECYCLE_CATALOG]`).
- **Lens 3 — Patch & Security Currency (`Patched` · `Exposed` · `Critically exposed`):** Pending patches, installed-but-not-loaded fixes (Windows CBS/WindowsUpdate pending reboot registry checks or Linux `/run/reboot-required` and deleted mapped `.so` libraries in `/proc/self/maps`), CISA KEV (*Cybersecurity and Infrastructure Security Agency Known Exploited Vulnerabilities*) matching, and ASD Essential Eight (*Australian Signals Directorate Essential Eight*) patch-latency SLAs (`48h` / `14d` / `30d` in `[pmhost/posture_collector.py:evaluate_patch_currency]`).
- **Lens 4 — Configuration Posture (`Sound` · `Fragile` · `Hazardous`):** Fault-amplifying settings (`vm.dirty_ratio` on $\ge 64\text{ GB}$ RAM hosts, `net.core.somaxconn < 512`, missing swap/commit headroom, disabled kernel PSI) mapped directly to the Lens 1 impact signals they trigger (`[pmhost/posture_collector.py:evaluate_configuration_posture]`).
- **Lens 5 — Security & Defensiveness (`Hardened` · `Baseline` · `Weak`):** Live external `LISTEN` socket verification against `[pmhost/posture_collector.py:DEFAULT_APPROVED_LISTEN_PORTS]` and CIS (*Center for Internet Security*) listener controls (`[pmhost/posture_collector.py:evaluate_security_posture]`).
- **Lens 6 — Observability Posture (`Diagnosable` · `Partial` · `Blind`):** Unified detection (`SLI-B1`), service/socket attribution (`SLI-B2`, `SLI-B3`), native vs. synthesized PSI fidelity, and high-signal event timeline (`[pmhost/posture_collector.py:evaluate_observability_posture]`).
- **Holistic Host Verdict Ladder (`BL-POSTURE-6`):** `[pmhost/pcp_catalog.py:evaluate_holistic_verdict]` combines Lens 1 with Lenses 2–6 (`Unknown` $\to$ `Unhealthy` $\to$ `At risk` $\to$ `Watch` $\to$ `Healthy`, rendered in App 2 Band 2 `#holistic-six-lens-strip`) so a host with zero impact today is surfaced as **`At risk`** if it is end-of-life, critically unpatched, hazardous, or weak, or **`Unknown`** if stale (`>30s`) or blind. See [`docs/SLO_AND_DASHBOARD_DESIGN.md` §6](docs/SLO_AND_DASHBOARD_DESIGN.md#6-holistic-now-and-future-risk-health-lenses-26-exposure--posture-assessment-bl-posture-16--implemented) and the [`docs/LINUX_PORT.md` Deferred Work Register](docs/LINUX_PORT.md#deferred-work-register).

---

## Subdirectories & Boundaries

- **pmhost**: [`./pmhost/README.md`](./pmhost/README.md) — Core Python telemetry package containing the OS-independent collector and Good-Minute SLO engine (`[pmhost/collector.py:HostTelemetryCollector]`, `[pmhost/collector.py:create_collector]`), native Windows (`[pmhost/windows_collector.py:WindowsHostTelemetryCollector]`) and Linux (`[pmhost/linux_collector.py:LinuxHostTelemetryCollector]`) backends, `pmproxy` enrichment bridge (`[pmhost/pcp_bridge.py:PmproxyBridge]`), PCP metric, `pmie`/SLI rule, and Six-Lens holistic verdict catalog (`[pmhost/pcp_catalog.py:PCP_METRIC_CATALOG]`, `[pmhost/pcp_catalog.py:evaluate_pmie_rules]`, `[pmhost/pcp_catalog.py:evaluate_sli_sample]`, `[pmhost/pcp_catalog.py:evaluate_holistic_verdict]`), TTL-cached Plane C posture evaluator (`[pmhost/posture_collector.py:HostPostureEvaluator]`), atomic SLO state store (`[pmhost/slo_store.py:save_slo_state_file]`, `[pmhost/slo_store.py:load_slo_state_file]`), dual-app HTTP server (`[pmhost/web_server.py:ResilientThreadingHTTPServer]`, `[pmhost/web_server.py:StatsHandler]`, `[pmhost/slo_app.py:main]`), and native `tkinter` desktop pill (`[pmhost/app.py:PmhostDesktopApp]`).
- **grafana**: [`./grafana/README.md`](./grafana/README.md) — Dashboards-as-Code generator, linter, and Prometheus/VictoriaMetrics Good-Minute SLO recording and burn-rate alert rule compiler (`[grafana/generate_dashboard.py:build_dashboard]`, `[grafana/generate_dashboard.py:lint_dashboard]`, `[grafana/linux_dashboard.py:build_linux_dashboard]`, `[grafana/linux_dashboard.py:lint_linux_dashboard]`, `[grafana/slo_rules.py:build_rules_yaml]`, `[grafana/windows_rules.py:WINDOWS]`, `[grafana/linux_rules.py:LINUX]`).
- **deploy**: [`./deploy/README.md`](./deploy/README.md) — OS service and task registration manifests for running `pmhost.web_server` from an isolated checkout on Windows ([`./deploy/windows/README.md`](./deploy/windows/README.md), `[deploy/windows/Register-PmhostTask.ps1:$TaskName]`), Linux ([`./deploy/linux/README.md`](./deploy/linux/README.md), `[deploy/linux/pmhost.service:ExecStart]`), and macOS (`deploy/macos/install-macos.sh`, `deploy/macos/com.pmhost.agent.plist`, `deploy/macos/darwin.conf`, `deploy/macos/darwin.pmlogger.conf`, `deploy/macos/darwin.pmie`).
- **packaging**: [`./packaging/README.md`](./packaging/README.md) — Reproducible Windows portable/MSI (`Build-PortableBundle.ps1`, `pmhost.wxs`), Linux `.deb`/`.rpm` (`build_deb.sh`, `pmhost.spec`), and macOS Homebrew (`Formula/pmhost.rb`) / `.pkg` (`packaging/macos/build-pkg.sh`) builders for `v0.4.0`.

## Invariants

- **Honest History & Three-State Minute Accounting**: Unmeasured intervals before the first sample or across downtime remain `None` (gaps) in `[pmhost/collector.py:HostTelemetryCollector]` and `spanNulls: False` in `[grafana/generate_dashboard.py:_timeseries_panel]`. In both the in-process collector (`[pmhost/collector.py:fold_minute]`, `[pmhost/collector.py:minute_compliance_pct]`) and the Prometheus recording rules (`[grafana/slo_rules.py:_sli_rules]`), every minute is partitioned into `good`, `bad`, or `unknown`, and `unknown` minutes are excluded from compliance denominators rather than counted as good.
- **Provenance & Optional Source Neutrality**: Signals synthesized when kernel counters or PMDAs are absent (`[pmhost/windows_collector.py:WindowsHostTelemetryCollector.platform_info]`, `[pmhost/linux_collector.py:LinuxHostTelemetryCollector.platform_info]`) are skipped during SLI evaluation (`[pmhost/pcp_catalog.py:_modelled_term]`, `[grafana/slo_rules.py:optional_term]`) and explicitly labeled as modelled (`[pmhost/pcp_catalog.py:is_modelled]`).
- **Six-Lens Holistic Verdict Precedence & Stale Re-Evaluation**: `[pmhost/pcp_catalog.py:evaluate_holistic_verdict]` evaluates `Unknown` $\to$ `Unhealthy` $\to$ `At risk` $\to$ `Watch` $\to$ `Healthy` in strict top-to-bottom order, amplifying `Degraded` + `Hazardous` into `Impaired` (`Unhealthy`) and downgrading single-tick transient `Degraded`/`Impaired` (`consecutive_bad_minutes < 2`) to `Watch` when `require_duration=True`. `[pmhost/collector.py:HostTelemetryCollector.view_snapshot]` re-evaluates `out["holistic"]` with `stale=True` whenever sample age exceeds `30.0 s` or `_simulated_stale` is set.
- **Host Identity & Loopback Boundary**: `[pmhost/pcp_bridge.py:classify_identity]` verifies `machineid` / `hostname` before consuming `pmproxy` responses; `[pmhost/web_server.py:StatsHandler._host_allowed]` enforces a strict `Host`-header allowlist (`[pmhost/web_server.py:allowed_hosts]`), omits CORS headers, and serves all HTML with `[pmhost/web_server.py:_HTML_CSP]`.
- **Dashboard-as-Code Parity**: Generated Grafana dashboards and rule files in `grafana/` must pass `[grafana/generate_dashboard.py:lint_dashboard]` and `[grafana/linux_dashboard.py:lint_linux_dashboard]` with zero uncommitted drift (`git diff --exit-code -- grafana/`).

## Side Effects

- Queries local OS kernel telemetry (`ntdll`, `kernel32`, `psapi`, `iphlpapi`, `powrprof` via `ctypes` in `[pmhost/windows_collector.py:WindowsHostTelemetryCollector]`; `/proc`, `/sys`, `statvfs`, and `NETLINK_SOCK_DIAG` in `[pmhost/linux_collector.py:LinuxHostTelemetryCollector]`) and TTL-cached OS posture checks (`winreg.HKEY_LOCAL_MACHINE` reboot keys on Windows; `/run/reboot-required`, `/proc/self/maps`, `/proc/sys/vm/dirty_ratio`, and `/proc/sys/net/core/somaxconn` on Linux in `[pmhost/posture_collector.py:HostPostureEvaluator]`).
- Polls local `pmproxy` (`PMHOST_PMPROXY`, default `http://127.0.0.1:44322`) on a background daemon thread (`[pmhost/pcp_bridge.py:PmproxyBridge]`) and samples host metrics every `1.0 s` (`[pmhost/collector.py:HostTelemetryCollector.start_sampler]`).
- Atomically persists rolling SLO minute state to `%LOCALAPPDATA%\pmhost\slo_state.json` on Windows or `~/.local/state/pmhost/slo_state.json` on Linux (`[pmhost/slo_store.py:save_slo_state_file]`).
- Serves HTTP routes (`/`, `/slo`, `/api/stats`, `/static/tailwind.css`) on `127.0.0.1:8765` (`[pmhost/web_server.py:main]`, `[pmhost/slo_app.py:main]`), writes generated Grafana JSON/YAML artifacts (`[grafana/generate_dashboard.py:__main__]`), and registers OS startup tasks when invoked via `[deploy/windows/Register-PmhostTask.ps1:$TaskName]`.

## Verification

- Run: `python grafana/generate_dashboard.py`
- Run: `python -m unittest discover -s tests -p "test_*.py" -v`
- Run: `python tests/validate_dashboards.py`

