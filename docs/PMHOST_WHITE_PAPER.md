# `pmhost` White Paper: Impact-First Single-Host Telemetry, Honest Good-Minute Accounting, and Six-Lens Health on Performance Co-Pilot

*   **Version:** `pmhost v0.3.0`
*   **Date:** 2026-12-22
*   **Empirical Evidence Host:** `NBK0736` (`Windows 10.0.26100.10185`, 12 logical CPUs, `15.7 GB` RAM, live local PCP `pmcd` on `127.0.0.1:44321` via `pmproxy` on `127.0.0.1:44322`)

---

## 1. The Problem to Be Solved

Host monitoring fails on-call responders in four concrete, repeatable ways.

First, conventional host dashboards report **resource utilisation** rather than **workload impact**. A server at 85% aggregate CPU may be completing every request on time; another server at 12% aggregate CPU may be dropping frames and timing out RPCs because a single core is pinned at 98% by kernel interrupts or Deferred Procedure Calls (DPCs), or because threads are stalling on memory reclaim. Presenting mean CPU percentage, free RAM, and disk megabytes per second forces an engineer to infer whether workloads are losing time, throughput, or correctness under incident pressure.

Second, conventional metric pipelines **falsify availability when telemetry is missing**. Standard Prometheus and commercial SaaS agent rules substitute `0` (`or vector(0)`) for absent series, average out 30-second stall spikes inside 5-minute rollups, and count unmonitored intervals as compliant. When a host powers off, loses its monitoring agent, or runs on an OS without native kernel Pressure Stall Information (PSI), the dashboard still renders green checkmarks and 99.9% compliance.

Third, conventional tools **separate detection from culprit attribution**. When a host alerts on high CPU, memory exhaustion, or TCP retransmissions, the responder opens a second tool (`top`, `Task Manager`, `ss`, `netstat`, or an APM trace view) minutes later—after transient culprits have exited. On remote hosts polled over HTTP/PMAPI, fetching per-process and per-socket matrices on every 1-second tick saturates the collector (`4.5 s` round-trip measured against Windows `pmproxy` when querying 58 process and socket metrics together), forcing conventional exporters to drop culprit attribution altogether.

Fourth, host dashboards answer only **"what hurts now?"** and ignore **"what hurts next?"**. A host with 0% CPU stall today can still be 15 days past OS End-of-Support (EOS), running an unpatched Known Exploited Vulnerability (KEV) whose fix is installed on disk but awaits a reboot, configured with fault-amplifying kernel parameters, or exposing unapproved TCP listeners. Treating live resource telemetry as synonymous with host health hides latent failure and security exposure until an incident occurs.

---

## 2. The `pmhost` Approach and Contrast with Conventional Tools

`pmhost` (`v0.3.0`) is a single-host telemetry engine and dual-interface web application written in zero-dependency Python 3.12+ standard library code. It queries Performance Co-Pilot (`pmcd`) via `pmproxy` HTTP/HTTPS PMAPI as its primary source on Windows, Linux, and macOS targets, falling back to native local OS kernel APIs (`ntdll`/`iphlpapi` on Windows; `/proc`/`/sys`/`NETLINK_SOCK_DIAG` on Linux) only when monitoring `localhost` without `--strict-pmcd`.

| Dimension | Conventional Host Dashboards (Default Exporters / SaaS Agents) | `pmhost` (`v0.3.0`) Approach |
| :--- | :--- | :--- |
| **Primary Signal** | Aggregate utilisation means (`avg(cpu)`, `free_mem`, `disk_mb_s`) | Workload impact first: Good-Minute SLOs, PSI stall `%`, per-core `P50`/`P99`, storage `await`, TCP retransmission ratio |
| **Missing Data & Downtime** | Zero-filled (`vector(0)`) or interpolated across gaps; unmeasured minutes counted as good | Three-state minute accounting (`good` / `bad` / `unknown`); history gaps remain `null`; `unknown` minutes excluded from compliance and reported explicitly |
| **Modelled vs. Measured Signals** | Unlabelled synthetic proxies mixed into pass/fail alerts | Every snapshot emits per-signal `platform.provenance`; modelled proxies render `MODELLED` badges and return `None` (unjudged) in SLI scoring |
| **Culprit Attribution Cadence** | Either omitted on remote polling or queried every tick (stalling the sampler) | Adaptive Two-Tier PMAPI polling: Tier 1 lean scalars every `1.0 s` (`<0.3 s` RTT); Tier 2 processes + per-socket TCP every `10 s` or on breach (`2 s` cooldown), guarded at `<= 2048` instances |
| **Future-Risk Health** | Separate vulnerability scanner, CMDB, and patch console | Six-Lens Holistic Verdict (`Unknown -> Unhealthy -> At risk -> Watch -> Healthy`) fusing Lens 1 live impact with Lenses 2–6 posture in a `<= 2 KB` Plane C envelope |
| **Multi-Host Pivoting** | Hardcoded static target or open proxy vulnerable to SSRF | Fail-closed allowlisted LRU PMAPI context pool (`/api/stats?host=<target>`, `max_targets=8`, `HTTP 403` on unlisted hosts) |
| **Runtime Footprint & Dependencies** | Node/Go/JVM runtime, dozens of packages, external CDN assets, 150–400 MiB RSS | Zero third-party Python runtime dependencies, local CSS/JS, strict CSP, `43.4 MiB` RSS, `0.187%` host CPU |

### 2.1 Questions-First Visual Hierarchy and Two-Tier Progressive Disclosure

`pmhost` serves two web interfaces from one process (`http://127.0.0.1:8765/` and `/slo`), both preserving URL query state (`?window=`, `?refresh=`, `?source=`, `?host=`, `?focus=`) and rendering offline with bundled assets and a strict Content Security Policy.

App 1 (`/`) compresses host state into a single 7-module pill bar (`CPU`, `RAM`, `DISK`, `NET+SOCK`, `PSI`, `RULES`, `SLO %`) paired with a Six-Lens holistic strip and a 3-across widescreen diagnostic popover. Clicking a module replaces only the diagnostic pane without leaving the page. Hovering any chart populates the `-T` PCP metric inspector with the canonical PMID, data type, semantics, and derivation formula.

![pmhost App 1 live pill bar and CPU popover on NBK0736](images/pmhost_app1_pill_live.png)
*Figure 1 — Live App 1 (`/`) on `NBK0736` backed by local PCP `pmcd`. At `14:15:46`, `NBK0736` is running at `91.2%` CPU (`P50 93.3%`, `P99 95.0%`), `89%` RAM (`C:88%`), and `101` active sockets, with `3` active rule alerts and top CPU processes (`System`, `language_server`, `Antigravity#5`, `pmcd`, `MsSense`) surfaced inline.*

App 2 (`/slo`) structures incident triage into nine numbered bands ordered from customer impact down to subsystem evidence, designed so an engineer reads top-to-bottom within ten seconds without scrolling through decorative gauges.

![pmhost App 2 9-Band SLO Dashboard on NBK0736](images/pmhost_app2_slo_overview.png)
*Figure 2 — Live App 2 (`/slo`) above-the-fold view on `NBK0736`. Band 1 (left) establishes Good-Minute SLO compliance, remaining error budget, and burn rate; Band 2 (right) displays six domain status tiles, the Six-Lens Holistic Verdict, and a neutral-slate Cause Hypothesis; Band 3 (bottom) presents PSI stall charts with locked Y-axes and `▲ OVERFLOW` markers.*

### 2.2 Three-State Good-Minute SLO Accounting (Honest Unknowns)

Conventional availability calculations report either instantaneous point-in-time health or averages over uptime only. `pmhost` partitions every minute into three mutually exclusive states via `fold_minute(state, sample_good)`: a minute is **bad (`0`)** if any judged sample during that minute breached an SLI, **good (`1`)** if at least one sample was judged and none breached, and **unknown (`None`)** if no sample could be judged or the host/collector was stopped. Unknown minutes are excluded from the compliance denominator and displayed on their own line (`Unknown Share`), preventing sleep periods or telemetry outages from inflating compliance.

![pmhost Band 1 Good-Minute SLO Compliance and Error Budget on NBK0736](images/pmhost_app2_band1_slo.png)
*Figure 3 — Focused subwindow of Band 1 on `NBK0736`. Across the persisted 24-hour (`1,440`-minute) window, Lens A compliance across judged minutes is `76.14%` (`189` bad minutes, `0.0m` remaining of the `7.2m` budget, `58.2x` fast 1h burn triggering a Tier 1 page), while `45.0%` of the 24-hour window is explicitly disclosed as `Unknown` (hours when the workstation was powered off or suspended).*

When `pmlogger` archives are configured (`--archive-dir`), Band 1E streams a 28-day (`40,320`-minute, `201.6m` error budget at 99.50%) Good-Minute horizon directly via `pmrep -o csv` without standing up a separate time-series database. When no archive directory is configured, Band 1E states `Unavailable (archive_dir_not_configured)` rather than fabricating a 28-day score from 24 hours of RAM.

### 2.3 Six-Lens Holistic Health and Neutral Cause Hypothesis

Band 2 combines live resource impact (**Lens 1**) with five low-frequency exposure lenses (**Lens 2 Software Currency**, **Lens 3 Patch/KEV Currency**, **Lens 4 Configuration Posture**, **Lens 5 Security & Defensiveness**, **Lens 6 Observability Posture**). Evaluation follows a deterministic precedence ladder: `Unknown -> Unhealthy -> At risk -> Watch -> Healthy`.

![pmhost Band 2 Holistic Six-Lens Verdict and Cause Hypothesis on NBK0736](images/pmhost_app2_band2_holistic.png)
*Figure 4 — Focused subwindow of Band 2 on `NBK0736`. Because Lens 6 (`Observe: Blind`) flags a missing measured domain (`SLI-B1`), the holistic verdict evaluates to `Unknown` with `Conf Cap: Low` even though Lens 2–5 posture checks are clean (`Current`, `Patched`, `Sound`, `Hardened`). Every modelled PSI tile carries an explicit `modelled PSI` label, and the Cause Hypothesis card uses a neutral slate background so hypothesis text is never mistaken for an alarm tile.*

During an active subsystem fault, Band 2 generates a clickable jump link directly to the relevant evidence band and applies a focus highlight (`?focus=storage`) while Band 3 renders locked-axis PSI stall series with explicit overflow markers (`▲ OVERFLOW`) so extreme spikes cannot distort the historical baseline scale.

![pmhost App 2 storage bottleneck simulation with focus highlight](images/pmhost_app2_sim_io_stall.png)
*Figure 5 — `/slo?window=300&source=sim:disk_bottleneck&focus=storage` demonstrating an active storage stall (`PSI-03`), where Band 2 isolates the cause to synchronous I/O saturation and Band 3C highlights `io.some`/`io.full` breaching the `40%` critical threshold.*

### 2.4 Adaptive Two-Tier Culprit Polling and Bounded Time-Series

To avoid the `4.5 s` PMAPI fetch penalty observed when querying process and per-socket matrices on every tick, `PmcdHostTelemetryCollector` splits acquisition into two tiers on a single non-blocking background thread:

1. **Tier 1 (`1.0 s` cadence):** Fetches ~25 core scalar and per-core metrics (`kernel.all.cpu.*`, `kernel.percpu.cpu.*`, `mem.util.*`, `disk.all.*`, `filesys.*`, `network.interface.*`, `network.tcp.*`, `kernel.all.pressure.*`), keeping round-trip latency under `300 ms`.
2. **Tier 2 (`10.0 s` nominal, immediate on Tier 1 breach with `2.0 s` minimum cooldown):** Queries `process.psinfo.*`/`proc.psinfo.*`, `process.memory.rss`/`proc.memory.rss`, `network.persocket.*`, and remote `json.pmhost_posture.*` metrics. Before fetching any multi-instance domain, `pmhost` inspects its instance count via `/pmapi/indom`; if the count exceeds `MAX_TIER2_INSTANCES = 2048`, that heavy fetch is skipped and recorded in `watchdog.tier2_skipped_reason` rather than risking memory exhaustion or `pmproxy` timeout. Output is capped at the top 8 processes and top 16 sockets.

![pmhost Band 4 2x2 Quad Domain Time-Series on NBK0736](images/pmhost_app2_band4_quad.png)
*Figure 6 — Focused subwindow of Band 4 (2×2 Quad Domain Time-Series) on `NBK0736`, displaying Memory, Compute/IRQ, Storage I/O, and Network/TCP distributions simultaneously with fixed Y-axis ceilings and `P50`/`P99` spread.*

![pmhost Band 6 Live Process and Per-Socket Culprit Attribution on NBK0736](images/pmhost_app2_band6_culprits.png)
*Figure 7 — Focused subwindow of Band 6 on `NBK0736` populated directly from live PCP `pmcd` Tier 2 polling (`process.psinfo.cpu_time`, `process.memory.rss`, and `Domain 154` `network.persocket.*`). Within the same minute as the CPU and memory alerts, Band 6 identifies `System (PID 4)` at `17.2%` CPU, `language_server (PID 22336)` at `15.1%` CPU and `4,137.3 MB` RSS, `Antigravity#5 (PID 12420)` at `7.4%` CPU and `585.9 MB` RSS, `pmcd (PID 11848)` at `5.5%`, and `MsSense (PID 5320)` at `4.8%`, alongside live per-socket TCP endpoints owned by those exact PIDs.*

![pmhost Band 7 Live Rules and Event Timeline on NBK0736](images/pmhost_app2_band7_events.png)
*Figure 8 — Focused subwindow of Band 7 showing evaluated `pmhost` threshold rules (`PSI-01..04`, `CPU-01..02`, `MEM-01..02`, `DSK-01`, `NET-01..03`) alongside PCP `pmie` status.*

### 2.5 Security Boundaries, Dynamic `?host=` Pooling, Archive Replay, and Headless Mode

`pmhost v0.3.0` enforces five explicit security and operational boundaries:

1. **Fail-Closed `?host=` Pool (`pmhost/pmcd_pool.py`):** `/api/stats?host=<target>` serves remote targets only if they match `--allow-pmcd-host` (exact or full-string anchored glob, rejecting bare `*`) or `--allow-pmcd-inventory` (`pmfleet.inventory.v1`). Unlisted targets return `HTTP 403`. Pooled collectors are bounded to `max_targets=8` and `idle_ttl_sec=300 s`, serialized per host during cold initialization, and explicitly closed on eviction.
2. **DNS-Rebinding and XSS Defenses (`pmhost/web_server.py`):** Requests carrying a `Host` header outside loopback / `--allow-host` return `HTTP 403`. No `Access-Control-Allow-Origin` header is emitted. Every API string is escaped before DOM insertion (`validate_dashboards.py` verifies `2,239` hostile-data injections on `/` and `180` on `/slo` render strictly as text).
3. **Archive Replay Containment (`validate_archivefile`):** `--archive-replay <path>` resolves both the archive path and `--allow-archive-dir` with `os.path.realpath()` and enforces strict containment via `os.path.commonpath()`, blocking `..` traversal, prefix tricks, and symlink escapes.
4. **Headless Edge Agent Mode (`--headless`):** Runs the collector and outbound HMAC-SHA256 / TLS 1.2+ / mTLS `FleetEdgeShipper` with zero bound HTTP listening ports, allowing monitored hosts behind NAT or strict ingress firewalls to push telemetry outbound to `pmfleet`.
5. **Atomic JSON Posture Bridge (`pmhost/posture_bridge.py`):** Exports flattened Plane C posture using `tempfile.mkstemp()` (`O_CREAT | O_EXCL`), POSIX `0o600`, and `os.replace()` for upstream PCP `pmdajson`, and hydrates remote `json.pmhost_posture.*` metrics over PMAPI when targeting `-H remote-host` so remote hosts never display the local workstation's posture.

---

## 3. Empirical Evidence and Asserted Value

All measurements below were collected live from `pmhost v0.3.0` running on `NBK0736` (`2026-12-22 14:15:41 AEDT`) against local PCP `pmcd` (`127.0.0.1:44321`) and `pmproxy` (`127.0.0.1:44322`) over 8 consecutive requests per endpoint:

| Metric | Measured Value on `NBK0736` | Target / Contract Bound | Status |
| :--- | :--- | :--- | :--- |
| **1.0 s Collector Tick Compute (`collect_ms`)** | `0.2 ms` | `< 2000 ms` (`SLI-A2`) | Pass (`10,000x` margin) |
| **Collector Host CPU Share (`cpu_host_pct`)** | `0.187%` (across 12 cores) | `< 2.0%` (`SLI-A3`) | Pass (`10.7x` margin) |
| **Collector Resident Memory (`rss_mb`)** | `43.4 MiB` | `< 256 MiB` (`SLI-A3`) | Pass (`5.9x` margin) |
| **Sample Cadence Gap (`gap_s`)** | `0.99 s` | `1.0 s` nominal | Pass |
| **`/api/stats?window=60` Latency (Median / P95)** | `12.19 ms` / `22.38 ms` (`81,740 B`) | `< 200 ms` UI render budget | Pass |
| **`/api/stats?window=300` Latency (Median / P95)** | `24.33 ms` / `35.51 ms` (`103,559 B`) | `< 200 ms` UI render budget | Pass |
| **Tier 2 Culprit Freshness (`tier2_last_age_s`)** | `3.51 s – 8.61 s` (`0` skipped) | `<= 10.0 s` nominal / `2.0 s` breach | Pass |
| **Plane C Posture Envelope Size (`posture_bytes`)** | `1,195 bytes` | `<= 2,048 bytes` | Pass |
| **Unlisted `?host=` Rejection** | `HTTP 403` (`host_not_allowed`) | Fail-closed | Pass |
| **Automated Test & E2E Coverage** | `213` unit tests + `41`-panel Grafana lint + Playwright 4K/1080p E2E (`0` errors) | Cross-OS CI (Windows + Linux) | Pass |

### Asserted Operational Value

1. **Triage Time Reduction Without Context Switching:** On `NBK0736`, Band 1, Band 2, and Band 6 jointly establish within one viewport that the host is experiencing active CPU (`91.2%`) and memory (`88.9%` physical, `87.8%` commit) pressure, that `45.0%` of the 24-hour window was unmeasured offline time, that `language_server (PID 22336)` holds `4,137.3 MB` RSS and `15.1%` CPU, and that `RTT P99 = 189.37 ms` is external peer latency (`0.24%` retransmissions) rather than local NIC drop. No secondary SSH/RDP session or separate profiler is required for initial diagnosis.
2. **Elimination of False Green Dashboards:** Three-state minute accounting (`Unknown Share: 45.0%`), explicit `MODELLED` badges on synthesized Windows PSI, and Lens 6 `Blind -> Unknown` verdict capping stop silent telemetry failures from masking incidents.
3. **Zero Infrastructure Overhead:** `pmhost` runs directly from a single Python 3.12+ checkout or native OS package with zero database, zero external JavaScript CDNs, and `43.4 MiB` RAM—making it deployable on constrained edge hosts, jump boxes, and air-gapped networks while remaining interoperable with upstream PCP (`pmcd`, `pmproxy`, `pmlogger`, `pmie`, `pmdajson`) and Grafana/OpenMetrics.

### Explicit Non-Goals

`pmhost` does not embed a custom long-term time-series database (28-day history stays in native `pmlogger` archives), does not aggregate application logs, does not manage user/session IAM, and does not perform automated remediation.
