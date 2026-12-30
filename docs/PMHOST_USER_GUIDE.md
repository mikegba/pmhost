# `pmhost` User Guide for Platform Engineers, Support Engineers, and Incident Responders

*   **Applies to:** `pmhost v0.4.0` (Windows, Linux, and macOS `pmcd` targets)
*   **Audience:** Platform engineers, SREs, support engineers, and on-call incident responders

---

## 1. Quick Start and Deployment Modes

`pmhost` requires **Python 3.12+** and has zero third-party runtime dependencies.

### 1.1 Local Interactive Launch (Default `pmcd`-First Mode)

```powershell
# From a clean clone:
git clone https://github.com/mikegba/pmhost.git
cd pmhost
python -m pmhost --port 8765
```

Or install the console entry points (`pmhost`, `pmhost-slo`, `pmhost-pill`) into an environment:

```powershell
python -m pip install --no-build-isolation --no-deps .
pmhost --port 8765
```

Open:
- **App 1 (Compact Pill & Diagnostic Popover):** `http://127.0.0.1:8765/`
- **App 2 (9-Band Good-Minute SLO Dashboard):** `http://127.0.0.1:8765/slo`
- **Raw Telemetry API:** `http://127.0.0.1:8765/api/stats?window=300`

By default, `pmhost` connects to local `pmcd` (`127.0.0.1:44321`) through `pmproxy` (`http://127.0.0.1:44322`). On Windows and Linux, if local `pmcd`/`pmproxy` is stopped, it falls back to native local OS kernel APIs (`local_fallback`) and retries `pmcd` in the background. On **macOS (Darwin)**, `pmhost` enforces `strict_pmcd=True` (zero local Mach fallback) and renders a **Day-0 macOS Setup Card** with live retry countdown until PCP + `darwin.conf` are active. Pass `--strict-pmcd` to disable fallback on Windows/Linux, or `--no-pmcd` to use local OS APIs exclusively.

### 1.2 Monitoring a Remote Host (`-H`) or Dynamic Fleet Targets (`?host=`)

```powershell
# Pin pmhost to a single remote Linux/Windows/macOS pmcd:
pmhost --port 8765 -H sql-prod-01.internal:44321 --pmproxy-url http://127.0.0.1:44322

# Enable dynamic /api/stats?host=<target> pivoting for allowlisted hosts or a pmfleet inventory:
pmhost --port 8765 `
  --allow-pmcd-host "sql-*.internal:44321" `
  --allow-pmcd-host "k8s-worker-01.internal:44321" `
  --allow-pmcd-inventory C:\etc\pmfleet\inventory.json
```

> **Security note:** Any `?host=` query that does not match the default host or an explicit allowlist entry returns **`HTTP 403`** (`host_not_allowed`). Remote targets never fall back to local workstation counters; if unreachable, `pmhost` reports `telemetry_source: "pmcd_unreachable"` and sets SLIs to `Unknown`.

### 1.3 Replaying a Real `pmlogger` Archive (`--archive-replay`)

Use archive replay for post-incident forensics or deterministic playback of a captured Windows/Linux/macOS `pmlogger` archive through `pmproxy`:

```powershell
pmhost --port 8765 `
  --archive-replay C:\var\log\pcp\pmlogger\sql-01\20261222.0 `
  --allow-archive-dir C:\var\log\pcp\pmlogger
```

To populate Band 1E (the 28-day Good-Minute SLO horizon) alongside live telemetry, pass `--archive-dir <pmlogger_dir>` (or set `PMHOST_PMLOGGER_DIR`).

### 1.4 Headless Edge Shipper Mode (`--headless`) and `pmdajson` Posture Export

For hosts behind NAT or restricted ingress firewalls, run `pmhost` with **zero listening HTTP ports** pushing signed Plane A/B/C heartbeats outbound to `pmfleet`:

```powershell
pmhost --headless `
  --pmfleet-url https://pmfleet.internal:8775 `
  --pmfleet-hmac-secret "<shared-secret>" `
  --pmfleet-role sql-prod `
  --pmfleet-az use1-az1 `
  --pmfleet-ca-cert C:\etc\pmhost\ca.crt `
  --pmfleet-client-cert C:\etc\pmhost\edge.crt `
  --pmfleet-client-key C:\etc\pmhost\edge.key `
  --posture-export-path C:\ProgramData\pcp\pmhost_posture.json
```

When `--posture-export-path` is configured, `pmhost` atomically writes a flat JSON posture file readable by upstream PCP `pmdajson` (`json.pmhost_posture.*`), allowing any remote `pmhost -H <this-host>` instance to display this host's Plane C posture over PMAPI.

---

## 2. Incident Responder 10-Second Triage Workflow

When paged for a host incident, open `http://<pmhost>:8765/slo?window=300` (or click through from `pmfleet`'s Band 9 leaderboard). Follow the top-to-bottom band order:

![pmhost App 2 9-Band SLO Dashboard](images/pmhost_app2_slo_overview.png)

### Step 1 (Seconds 0–3): Check Band 1 — Is the Host Breaching SLO or Simply Unmeasured?

![pmhost Band 1 Good-Minute SLO](images/pmhost_app2_band1_slo.png)

- **1A (Good-Minute Compliance):** Check Lens A (Availability) and Lens B (Intent) percentages against the `99.50%` ceiling.
- **1B (Error Budget):** Remaining bad minutes in the 24h (`7.2m`) or 28d (`201.6m` in 1E) window.
- **1C (Burn Rate):** Only `Fast Burn (1h) >= 14.4x` or `Slow Burn (6h) >= 6.0x` indicates an active paging burn.
- **Unknown Share badge:** If `Unknown Share` is elevated, check Band 2's **Coverage & Freshness** tile before assuming a workload outage—an agent restart, host reboot, or unreachable `pmcd` creates unknown minutes, not bad minutes.
- Click **Expand 10 SLIs** (1D) to see the exact failing SLI (`SLI-A1..A7`, `SLI-B1..B3`), sorted worst-first.

### Step 2 (Seconds 3–6): Read Band 2 — Holistic Verdict and Cause Hypothesis

![pmhost Band 2 Holistic Verdict and Cause Hypothesis](images/pmhost_app2_band2_holistic.png)

- **6 Domain Tiles:** Scan `OVERALL HOST`, `MEMORY SUBSYSTEM`, `CPU & DPC/IRQ`, `STORAGE I/O`, `NETWORK & SOCKETS`, and `COVERAGE & FRESHNESS`. Any tile tagged `modelled PSI` is using a synthesized proxy (standard on Windows/macOS) rather than kernel PSI.
- **Six-Lens Strip:** Distinguishes live **Resource Impact** (`1.Impact`) from future risk (`2.Software`, `3.Patch`, `4.Config`, `5.Security`, `6.Observe`). A verdict of `At risk` with `1.Impact: Unimpaired` means no live workload stall, but an EOL OS, open KEV, pending reboot, hazardous config, or weak listener control requires scheduled remediation. A verdict of `Unknown` means observability is `Blind` or telemetry is stale (`>30 s`).
- **Cause Hypothesis Card:** Read the neutral-slate summary and click **Jump to Evidence Band ↓** (or any red rule link under `What Is Wrong Now`).

### Step 3 (Seconds 6–8): Confirm Subsystem Shape in Band 3 (PSI) and Band 4 (2×2 Quad)

![pmhost Band 4 2x2 Quad Domain Charts](images/pmhost_app2_band4_quad.png)

- **Band 3 (PSI):** Determine whether threads are actively stalling (`some` = partial stall, `full` = total stall) on Memory (`3A`), CPU/IRQ (`3B`), or Disk I/O (`3C`). Watch for `▲ OVERFLOW` pills indicating peaks above the locked Y-axis ceiling.
- **Band 4 (2×2 Quad):** Compare `P50` vs. `P99` spread across cores, disk latency, and TCP RTT:
  - `Core P99 >> Core P50`: single-threaded lock contention or single-core NIC/driver DPC/softirq pinning.
  - `Mem Commit % > 90%` with low `Avail GB`: commit/pagefile exhaustion risk even before physical RAM reaches 100%.
  - `TCP RTT P99 >> P50` with `Retrans % < 0.5%`: slow remote peer or WAN path, not local host failure (Contract F8).

### Step 4 (Seconds 8–10): Identify the Exact Culprit in Band 6 and Timeline in Band 7

![pmhost Band 6 Culprit Attribution](images/pmhost_app2_band6_culprits.png)

- **6A (Top-5 CPU Processes):** Exact `PROCESS`, `PID`, page faults, and `% CPU` from Tier 2 `pmcd` polling.
- **6B (Top-5 Memory Processes):** Exact `PRIVATE MB` and `RSS MB`.
- **6C (Top-5 Per-Socket TCP Endpoints):** Owning process/PID, remote endpoint, TCP state, RTT, and send-queue depth from `pmdasockets` (`Domain 154`).
- **Band 7 (Rules & Events):** Verify which threshold rules fired (`CPU-01`, `PSI-02`, `MEM-02`, `DSK-01`, `NET-01`) and check `pmcd.pmie` evaluation counts.

![pmhost Band 7 Rules and Event Timeline](images/pmhost_app2_band7_events.png)

---

## 3. Using App 1 (`/`) for Desk-Side Live Triage

App 1 (`/`) provides a compact 7-module pill bar for keeping a single host open on a side monitor while running deployments or load tests:

![pmhost App 1 Live Pill and Popover](images/pmhost_app1_pill_live.png)

- Click **`CPU`**, **`RAM`**, **`DISK`**, **`NET+SOCK`**, **`PSI`**, **`RULES`**, or **`SLO %`** to switch the 3-column widescreen popover.
- Hover any chart to inspect its canonical PCP metric name, PMID, and derivation in the **PCP Metric Help Inspector** on the right.
- Click **`App 2: 9-Band SLO (/slo) →`** in the top bar at any time; your active `?window=`, `?refresh=`, `?host=`, and `?source=` parameters carry over automatically.

---

## 4. URL Query Parameters and Shareable Deep Links

Every view state is synchronized to the browser URL so incident responders can paste exact links into tickets or Slack/Teams channels:

| Parameter | Values | Purpose |
| :--- | :--- | :--- |
| `window` | `30`, `60`, `120`, `300`, `600`, `900`, `1800`, `3600` | Time window in seconds for all charts |
| `refresh` | `0` (paused), `500`, `1000`, `2000`, `5000`, `10000` | UI polling cadence in milliseconds |
| `host` | Allowlisted `pmcd` hostspec (e.g. `sql-01.lan:44321`) | Target remote `pmcd` host via the LRU context pool |
| `focus` | `cpu`, `memory`, `storage`, `network` | Expands and highlights the matching domain band on `/slo` |
| `expand` | `all` | Expands all healthy Band 4 rows immediately |
| `source` | `auto`, `sim:disk_bottleneck`, `sim:memory_pressure`, `sim:cpu_bound`, `sim:stale_unknown` | Switches between live data and drill simulation presets |
| `from_fleet` | Validated loopback `pmfleet` URL | Renders a `← Return to pmfleet Cohort` breadcrumb |

---

## 5. CLI Flags and Environment Variables Reference

| CLI Flag | Environment Variable | Default | Description |
| :--- | :--- | :--- | :--- |
| `--host` / `--port` | — | `127.0.0.1` / `8765` | HTTP bind address and port |
| `--allow-host` | — | loopback + `--host` | Extra allowed HTTP `Host` header names (repeatable) |
| `-H`, `--pmcd-host` | `PMHOST_PMCD_HOST` | `127.0.0.1:44321` | Primary local or remote `pmcd` target |
| `--pmproxy-url` | `PMHOST_PMPROXY` | `http://127.0.0.1:44322` | `pmproxy` PMAPI base URL |
| `--strict-pmcd` | `PMHOST_STRICT_PMCD` | `false` | Disable localhost native OS collector fallback |
| `--no-pmcd` | — | `false` | Bypass `pmcd` and use native local OS collector directly |
| `--allow-pmcd-host` | `PMHOST_ALLOW_PMCD_HOSTS` | `""` (fail-closed) | Allowlisted hostspec or anchored glob for `?host=` |
| `--allow-pmcd-inventory` | `PMHOST_ALLOW_PMCD_INVENTORY` | `None` | `pmfleet.inventory.v1` manifest allowlisting `?host=` |
| `--archive-replay` | `PMHOST_ARCHIVE_REPLAY` | `None` | PCP `pmlogger` archive path to replay via `pmproxy` |
| `--allow-archive-dir` | `PMHOST_ARCHIVE_ROOT` | `None` | Canonical root directory bounding `--archive-replay` |
| `--archive-dir` | `PMHOST_PMLOGGER_DIR` | `None` | `pmlogger` archive directory for Band 1E 28-day horizon |
| `--state-file` | `PMHOST_SLO_STATE_PATH` | OS local state dir | Persistent 24h SLO minute store (`off` to disable) |
| `--headless` | `PMHOST_HEADLESS` | `false` | Zero-listening-port edge shipper mode (requires `--pmfleet-url`) |
| `--posture-export-path` | `PMHOST_POSTURE_EXPORT_PATH` | `None` | Atomic JSON posture file path for `pmdajson` export |
| `--pmfleet-url` | `PMHOST_PMFLEET_URL` | `None` | Outbound `pmfleet` coordinator URL for heartbeat push |
| `--pmfleet-hmac-secret` | `PMHOST_PMFLEET_HMAC_SECRET` | `None` | HMAC-SHA256 signing secret matching `pmfleet` |
| `--pmfleet-ca-cert` / `-client-cert` / `-client-key` | `PMHOST_PMFLEET_*` | `None` | TLS 1.2+ / mTLS client credentials (POSIX key `<= 0600`) |

---

## 6. Watchdog Health Checks and Troubleshooting

Inspect `/api/stats` (`watchdog` and `platform` blocks) whenever telemetry looks stale or incomplete:

```powershell
curl.exe -s "http://127.0.0.1:8765/api/stats?window=60" | python -c "import sys,json; d=json.load(sys.stdin); print(json.dumps({'source': d['platform']['telemetry_source'], 'watchdog': d['watchdog'], 'collector': d['collector']}, indent=2))"
```

| Symptom | Check | Resolution |
| :--- | :--- | :--- |
| **`HTTP 403` on `/api/stats?host=...`** | Target not in `--allow-pmcd-host` / `--allow-pmcd-inventory` | Add exact hostspec or anchored glob (`--allow-pmcd-host "app-*.lan:44321"`) and restart `pmhost` |
| **`HTTP 403` on `/` from another machine** | `Host` header rejected by DNS-rebinding guard | Pass `--host 0.0.0.0 --allow-host <lan-ip-or-fqdn>` |
| **`telemetry_source: "pmcd_unreachable"`** | `watchdog.pmcd_consecutive_failures > 0` | Verify `pmproxy` (`:44322`) and target `pmcd` (`:44321`) are running and reachable (`pminfo -h <target> hinv.ncpu`) |
| **`watchdog.tier2_skipped_reason` set** | Target host exceeds `2048` processes or sockets | Safety guard intentionally skipped heavy Tier 2 fetch to protect `pmproxy`; Tier 1 core SLIs remain active |
| **`watchdog.stalled: true`** | `watchdog.poll_age_s > 10.0` | Check `pmproxy` timeout/CPU load or restart `pmhost` |
| **Band 6C sockets empty on Windows** | `pcp.pmdasockets` is `false` | Confirm `pmdasockets` / `pmdawindows` per-socket metrics are active on target `pmcd`; elevate for RFC 4898 ESTATS RTT |

---

## 7. Native Packaging and Service Installation

- **Windows Scheduled Task:** See [`deploy/windows/README.md`](../deploy/windows/README.md).
- **Linux systemd user service:** See [`deploy/linux/README.md`](../deploy/linux/README.md).
- **macOS `launchd` LaunchDaemon & loopback-locked PCP setup:** Run `sudo bash deploy/macos/install-macos.sh` (see [`deploy/README.md`](../deploy/README.md) and [`README.md`](../README.md#running-on-macos-darwin--apple-silicon--intel)).
- **Windows `.zip`/`.msi`, Linux `.deb`/`.rpm`, and macOS Homebrew (`Formula/pmhost.rb`) / `.pkg` (`packaging/macos/build-pkg.sh`) builders:** See [`packaging/README.md`](../packaging/README.md).
