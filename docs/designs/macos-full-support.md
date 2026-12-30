# Full macOS Support for `pmhost` and `pmfleet` — Gap Analysis & Technical Design

*   **Status:** EGM Goldfish Reconciled (Ready for Implementation Approval)
*   **Date:** 2026-12-31
*   **Scope:** Upstream Performance Co-Pilot (`pcp` — `pmdadarwin`, `pmdadarwin_proc`, `darwin.conf`, `darwin_sockets`), `pmhost`, and `pmfleet`
*   **Target Platforms:** macOS 13–26 (Ventura, Sonoma, Sequoia, Tahoe) on Apple Silicon (`arm64`) and Intel (`x86_64`), with End-of-Life (EOL) posture detection for macOS 12 (Monterey)

---

## 0. System Orientation ("How the Pieces Fit Together")

This specification is self-contained for any engineer onboarding to the macOS support workstream:

- **Performance Co-Pilot (PCP):** Open-source, modular OS telemetry stack consisting of:
  - `pmcd`: Collector daemon loading **PMDAs** (Performance Metrics Domain Agents — either in-process shared libraries `DSO` or child `pipe` daemons). Every metric has a **PMID** (`domain:cluster:item`, e.g., `78:7:78`), an optional **indom** (instance domain for per-CPU, per-disk, or per-PID series), and a descriptor (**`pmDesc`**) carrying its data type, semantics (`COUNTER` / `INSTANT` / `DISCRETE`), and units.
  - **Derived Metrics (Reserved Domain `511`):** Client-side computed metrics defined in `$PCP_VAR_DIR/config/derived/*.conf` and loaded automatically by `libpcp`. **Key PCP rule:** native PMDA metrics (e.g., Domain `78`) always take precedence over (shadow) a derived metric of the same name; derived metrics also cannot reference themselves or other derived metrics (`derive_parser.y.in:1203-1226`).
  - `pmproxy`: HTTP/HTTPS **PMAPI** proxy exposing `/pmapi/{context,metric,indom,fetch}` and Prometheus `/metrics`.
  - `pmlogger` & `pmie`: Archive recorder (backing 28-day Service Level Objective horizons) and rule inference engine.
  - `pmdajson`: Bridge PMDA reading local atomic JSON files into the PCP namespace.
- **`pmhost` (`:8765`):** Single-host observability workbench built on Python 3.12+ standard library (zero third-party runtime dependencies). Renders **App 1** (compact web status pill + desktop pill in `app.py`) and **App 2** (9-Band Good-Minute SLO Dashboard). Evaluates 10 Service Level Indicators (**`SLI-A1..A7`** Availability & Resilience; **`SLI-B1..B3`** Functional Intent & Value — see Appendix A).
- **`pmfleet` (`:8775`):** Multi-host Tri-OS fleet control tower combining **App 1** (compact fleet pill), **App 2** (9-Band Fleet Cockpit with streaming **TDigest** quantile ribbons and **G-test** log-likelihood ratio fault-domain attribution), and **App 3** (Six-Lens Holistic Posture with Wallboard redaction).
- **Three-Plane Cardinality Architecture & Two Telemetry Tiers:**
  - **Plane A (Telemetry Tier 1, low cardinality):** Host-level scalars and SLOs polled at 1s (`pmhost`) or 5–10s (`pmfleet`).
  - **Plane B (Telemetry Tier 2, culprit attribution):** Per-process and per-socket culprit tables sampled on a slower cadence (`pmhost`: 10s) or only on degraded/breaching hosts (`pmfleet`) to bound storage cardinality.
  - **Plane C (Holistic Posture, 15-minute TTL):** Slowly changing lifecycle, patch, configuration, security, and observability checks (`<= 2 KiB` JSON) published locally via `pmdajson` or outbound edge heartbeats.
- **Six Lenses & Honest Observability:**
  - **Lens 1 (Resource Impact):** Live runtime Good-Minute SLO health (covered by Sections 4–7).
  - **Lenses 2–6 ("What Hurts Next"):** Software currency (2), Patch & CISA Known Exploited Vulnerabilities (`KEV`) currency (3), Configuration posture (4), Security & containment (5), and Observability posture (6).
  - **Honest Observability rules:** Never zero-fill missing telemetry, never silently report fake defaults as `measured:`, always badge synthesized proxies `MODELLED`, and force the **Holistic Verdict** to `Unknown` whenever Lens 6 marks host observability `Blind`.

---

## 1. Executive Summary & Architectural Decision

### 1.1 Strategic Decision: PCP-Only Canonical macOS Collector

We designate **Performance Co-Pilot (`pmcd` + `pmdadarwin` + `pmdadarwin_proc` + `darwin.conf` + lean `darwin_sockets`) as the single canonical macOS telemetry collector** for both `pmhost` and `pmfleet`:

1. **No parallel Python `ctypes` collector in `pmhost`.** Upstream `pmdadarwin` and `pmdadarwin_proc` compile directly against Apple SDK headers (`<mach/vm_statistics.h>`, `<netinet/tcp_var.h>`, `<libproc.h>`). Maintaining a second Python `ctypes` implementation would duplicate kernel bindings, risk struct-alignment ABI breaks across `arm64`/`x86_64`, and cause metric drift between local `pmhost`, remote `pmhost -H`, `pmfleet`, and 28-day `pmlogger` archives.
2. **Retire [`pmfleet/pmfleet/darwin_collector.py`](file:///c:/Users/adm1xrw/Projects/External/pmfleet/pmfleet/darwin_collector.py).** Its 516 lines hardcode `cpu.busy_pct=24.5`, `await_ms=1.8`, `srtt_ms=6.4`, and synthetic posture strings while tagging `measured:` provenance — violating Honest Observability. We salvage only its 14-line pure helper `deduplicate_apfs_mounts()`, migrate tests and `__init__.py` exports cleanly (Section 7.2), and delete the stub.
3. **Default macOS `pmhost` to `PmcdHostTelemetryCollector(strict_pmcd=True, fallback_collector=None)`.** When local `pmcd`/`pmproxy` is unreachable on macOS, `pmhost` emits `None` (unmeasured) gauges, reports `telemetry_source = "pmcd_unreachable"`, and renders a Day-0 macOS Setup Card with exact Homebrew / `launchd` installation commands.
4. **Split fleet transport by macOS host persona:**
   - **Roaming corporate Mac laptops (zero inbound ports):** Use outbound **Edge Push (`FleetEdgeShipper`)** over HTTPS to `pmfleet`, avoiding sleeping-laptop poll timeouts and Wi-Fi exposure.
   - **Static Mac CI/build servers:** Use pull-based `PmcdFleetPoller` over HTTPS (`TLS 1.3` / `TLS 1.2+`) with mTLS or Bearer-token authentication via a hardened reverse proxy.
5. **Keep Plane C Posture (Lenses 2–5, 15-minute TTL) in Python**, extending [`HostPostureEvaluator`](file:///c:/Users/adm1xrw/Projects/External/pmhost/pmhost/posture_collector.py#L593-L697) and publishing via [`posture_bridge.py`](file:///c:/Users/adm1xrw/Projects/External/pmhost/pmhost/posture_bridge.py) (`pmdajson`) so remote `pmhost -H` and `pmfleet` hydrate macOS posture automatically.

### 1.2 Explicit v1 Non-Goals (Scope Deferrals)

To avoid private Apple APIs, System Integrity Protection (SIP) weakenings, and unconsumed metric surfaces in v1, we explicitly defer:
- **NG1:** No native Python `ctypes` collector in `pmhost`.
- **NG2:** No reverse-engineered M1/M2/M3/M4 Apple System Management Controller (SMC) 4-character sensor key (`FourCC`) tables or private `libIOReport.dylib` / `IOHIDEventSystemClient` scraping. We fix the `memset` bug in `darwin/smc.c:231` upstream, and rely on Apple's public, stable `thermal.pressure.{level,state}` (`OSThermalNotificationLevel`) for thermal throttling detection.
- **NG3:** No private `NetworkStatistics.framework` (`NStat`, Apple's undocumented per-process socket byte accounting API).
- **NG4:** No SIP bypasses or debugger entitlements for `task_for_pid()` (`proc.runq.blocked` stays honestly unmeasured when SIP denies thread inspection).
- **NG5:** No synthetic `kernel.all.pressure.*` inside upstream `pmdadarwin` C code (keep upstream `pmdadarwin` limited to kernel-exported counters; compute explicitly badged `MODELLED` XNU pressure proxies in `darwin.conf` and `pmhost`/`pmfleet`).
- **NG6:** No full Linux BBR/DCTCP/MPTCP/cgroup parity in `darwin_sockets` (ship the 12 canonical Domain 154 metrics consumed by `pmhost`, `pmfleet`, and `pcp-ss`).
- **NG7:** No native SwiftUI `.app` menu-bar bundle or Apple notarization pipeline (web pill + `launchd` plist covers v1).
- **NG8:** Upstream gaps `kernel.all.pswitch` (host-wide context switches), `disk.dev.{avactive,util}` (IOKit does not export native busy-time counters; Little's Law `avg_qlen` is used instead), `network.interface.{running,speed}` (explicitly using `baudrate` and active-NIC heuristics), and `vm_statistics64.{internal,external,purgeable,speculative}` are deferred beyond v1 unless demanded by downstream dashboards.

---

## 2. Code-Verified Gap Analysis (Part I)

All findings below are verified directly against `c:\Users\adm1xrw\Projects\External\{pcp,pmhost,pmfleet}`.

### 2.1 Upstream PCP `pmdadarwin` (Domain 78) & `pmdadarwin_proc` (Domain 3)

Upstream PCP 7.1.1 ships macOS instrumentation across **28 clusters / 10 indoms** in `pcp/src/pmdas/darwin/` (`mem.pressure.*`, `mem.compressor.*`, `disk.dev.{read_time,write_time,total_read_time,total_write_time}`, `disk.apfs.*`, `network.tcpconn.*`, `network.tcp.*`, `vfs.files.*`, `thermal.pressure.*`, `power.battery.*`, `gpu.*`) and **9 clusters** in `pcp/src/pmdas/darwin_proc/` (`proc.psinfo.*`, `proc.runq.*`, `proc.memory.{size,rss,footprint}`, `proc.io.*`, `proc.fd.count`, `proc.net.{tcp,udp}_count`, `proc.cpu.qos.*`).

Twelve verified C defects and four structural gaps block production macOS operation today:

| ID | Component & Exact Location | Verified Defect / Omission | Operational Impact on `pmhost` / `pmfleet` |
| :--- | :--- | :--- | :--- |
| **PCP-BUG-01** | `pcp/src/pmdas/darwin_proc/kinfo_proc.c:76` | `ticks_quot = mach_ticks / darwin_nsec_per_mach_tick_numer` divides by `numer` (125) instead of `denom` (3). Apple Silicon uses a 24 MHz Mach clock (`125/3` ns/tick vs `1/1` on Intel `x86_64`). | **41.67× too-small** `proc.psinfo.{utime,stime}` on all Apple Silicon (`arm64`) Macs, hiding CPU culprit processes. |
| **PCP-BUG-02** | `pcp/src/pmdas/darwin/metrics.c:932-1007` | Binds `PM_TYPE_U64` direct pointers (`&mach_tcp.stats.tcps_*`) onto 32-bit `u_int32_t` fields of XNU `struct tcpstat`. On little-endian macOS, the upper 32 bits read the adjacent struct field (e.g., `tcps_sndrexmitbyte` bleeds into `retranssegs`). | Corrupted TCP counters and false `100%` `retrans_pct` network breaches. |
| **PCP-BUG-03** | `pcp/src/pmdas/darwin/metrics.c:107-134,174-181` | `swap.pagesin` / `swap.pagesout` point to `mach_vmstat.pageins` / `pageouts` (file-backed paging) instead of `swapins` / `swapouts`; 64-bit VM counters are declared `PM_TYPE_32`. | False swap-thrash alerts during normal file I/O and 32-bit counter truncation at `2^31`. |
| **PCP-BUG-04** | `pcp/src/pmdas/darwin/disk.c:332,407-418,483-492` | `disk.dev.await` (`DARWIN:7:78`) and `disk.all.await` (`DARWIN:7:86`) return **lifetime boot-cumulative average in nanoseconds** (`PM_TIME_NSEC`), shadowing `src/derived/iostat.conf` (native Domain 78 overrides derived Domain 511). Line 332 also skips bounds checks for items `71..78`. | `pmlogger_archive.py` tests `val >= 50.0` assuming ms, causing every non-zero macOS sample to breach storage SLOs while hiding interval spikes. |
| **PCP-BUG-05** | `pcp/src/pmdas/darwin/pmda.c:351-373` | macOS defaults `net.inet.tcp.disable_access_to_stats=1` as a side-channel defense; `pmdadarwin` silently returns `0` for all `network.tcp.*` instead of `PMDA_FETCH_NOVALUES` (0 values). | Paints unmeasured TCP retransmission telemetry green (`0.0%`) instead of honest `UNKNOWN`. |
| **PCP-BUG-06** | `pcp/src/pmdas/darwin/metrics.c:497,517,521,525` | `PMDA_PMUNITS(1,0,0,0,PM_SPACE_BYTE,0)` places `PM_SPACE_BYTE` in arg 5 (`scaleTime`) instead of arg 4 (`scaleSpace`) for `network.interface.{out.bytes,mtu,baudrate,total.bytes}`; `baudrate` has `dimTime=0`. | Incorrect unit scaling in PMAPI clients and `pmrep`. |
| **PCP-BUG-07** | `pcp/src/pmdas/darwin/cpu.c:42,65` | Allocates and copies `sizeof(unsigned long) * 4` (32 bytes) over `struct processor_cpu_load_info` (`natural_t[4]`, 16 bytes). | Buffer over-read across per-CPU tick arrays on 64-bit macOS. |
| **PCP-BUG-08** | `pcp/src/pmdas/darwin/tcp.c:46-49,59-62` | `network.tcp.currestab` reads `mach_tcpconn` without refreshing `CLUSTER_TCPCONN`; `network.tcp.outrsts` reads `tcps_sndctrl` (SYN+FIN+RST control segments, not pure RSTs). | Stale/0 `currestab` when fetched standalone; inflated reset counts. |
| **PCP-BUG-09** | `pcp/src/pmdas/darwin/filesys.c:90-94`, `metrics.c:252`, `pmda.c:325-331` | `filesys.full` lacks a divide-by-zero guard on 0-block pseudo-mounts (`devfs`/`autofs` -> `NaN`) and uses `PM_SEM_DISCRETE`; `darwin_instance()` omits `APFS_*_INDOM` and `FAN_INDOM` refresh. | `NaN` pollution in filesystem metrics; stale APFS and fan instance domains. |
| **PCP-BUG-10** | `pcp/src/pmdas/darwin/smc.c:229-248`, `power.c:157` | `smc.c:231` runs `memset(&output, 0)` immediately before reading `output.key_info.keyInfo` (and overwrites `output` again on `SMC_CMD_READ_KEY`); `power.c:157` passes `dict=NULL` to `get_cf_string()`. | Breaks SMC reads; `power.source` always returns `"Unknown"`. |
| **PCP-BUG-11** | `pcp/src/pmdas/darwin_proc/pmda.c:55-68,304-312,646-689,921-925`, `kinfo_proc.c:535-541,580-622` | `indomtab` is declared size 1 (`NUM_INDOMS`) but writes `[1..4]` (out-of-bounds); `CLUSTER_PROC_QOS`/`PROCNET` are omitted from `proc_refresh()` and access checks; `ri_cpu_time_qos_*` raw Mach ticks are not converted to ns; `kinfo_proc.c:580-622` runs `O(N_procs * N_fds)` socket scans on every refresh. | Memory corruption risk, stale QoS/net counts, high `pmdaproc` CPU overhead. |
| **PCP-BUG-12** | `pcp/src/pmdas/darwin_proc/contexts.c:76,261-295`, `pmda.c:359,722,908` | **Double authorization failure:** (a) Over TCP (`127.0.0.1:44321`), `PMDA_FLAG_AUTHORIZE` without `-A` returns `PM_ERR_PERMISSION`; (b) Over `local:` Unix socket, `pmproxy` connects as user `pcp` (UID 432), causing `proc_ctx_access()` to call `seteuid(432)` **before** `darwin_refresh_processes()` — every `proc_pidinfo`/`proc_pid_rusage` call for root/user PIDs fails with `EPERM`, zeroing ~99% of processes; (c) `contexts.c:76` advances `char *` by 1 byte instead of `char **`, breaking `access.conf` `allowed:` allowlists. | Empty or zeroed process tables on both local `pmproxy` and remote `pmhost -H`/`pmfleet` (`SLI-B1`/`SLI-B2` fail). |
| **PCP-GAP-01** | `pcp/src/pmdas/` | **No `darwin_sockets` PMDA** (upstream only ships `linux_sockets` and `windows_sockets` on Domain `154`). | Zero `network.persocket.*` metrics -> no per-socket culprit attribution (`SLI-B2`, Band 6C, Lens 5 listener audit). |
| **PCP-GAP-02** | `pcp/src/derived/` | **No `darwin.conf` derived config** (compare `pcp/src/pmdas/windows/windows-derived.conf` and `pcp/src/pmdas/windows_sockets/sockets-derived.conf`). | Global `cpu-util.conf`, `iostat.conf`, and `proc.conf` return `novalue` on macOS; missing `mem.util.available`, `kernel.all.runnable`, `network.tcp.retrans_pct`. |
| **PCP-GAP-03** | `pcp/src/pmdas/darwin/` | Missing `kernel.all.cpu.{intr,irq.*}` (Mach exposes only user/nice/sys/idle), `kernel.all.pswitch`, `disk.dev.{avactive,util}`, `network.interface.{up,running,speed}`, `filesys.readonly`, `mem.util.available` (KB), and `vm_statistics64.{internal,external,purgeable,speculative}`. | Handled via `darwin.conf` (`mem.util.available`, `avg_qlen`), adapter heuristics (`up`, RO mounts), or explicitly deferred (`NG8`). |
| **PCP-GAP-04** | `pcp/build/mac/installer-resources/postinstall:100-149` | Bootstraps `io.pcp.pmcd` and `io.pcp.pmproxy`, **but not `io.pcp.pmlogger` or `io.pcp.pmie`**. | Fresh macOS `.pkg`/Homebrew installs lack live 28-day `pmlogger` archives and `pmie` rule execution. |

### 2.2 `pmhost` & `pmfleet` Application Gap Matrix

| Gap ID | Domain / Contract | Linux / Windows Source | Target macOS Source | Verified Gap in `pmhost` / `pmfleet` |
| :--- | :--- | :--- | :--- | :--- |
| **APP-GAP-01** | Startup / Dispatch | `linux_collector.py` / `windows_collector.py` / `pmcd_collector.py` | `PmcdHostTelemetryCollector(strict_pmcd=True)` | `collector.py:1182` raises `RuntimeError` on `darwin`; `web_server.py:24` & `slo_app.py:16` call `create_collector()` at import time, crashing before CLI flags parse; `pmcd_collector.py:237` initializes `_remote_os = "linux"` on macOS. |
| **APP-GAP-02** | Self-RSS (`SLI-A3`) | `/proc/self/statm` / `GetProcessMemoryInfo` | Stdlib `resource.getrusage(RUSAGE_SELF).ru_maxrss` (bytes on `darwin`) | `PmcdHostTelemetryCollector` delegates self-RSS to `self._fallback`; when `fallback is None` (`pmcd_collector.py:254-257`), `rss_mb` is `None`, leaving `SLI-A3` permanently unjudged. |
| **APP-GAP-03** | CPU & Run-Queue (`SLI-A4`) | `kernel.all.cpu.*`, `kernel.percpu.cpu.*`, `kernel.all.load`, `kernel.all.runnable` | `kernel.all.cpu.{user,nice,sys,idle}`, `kernel.percpu.cpu.*`, `kernel.all.load`, `proc.runq.runnable` (+ derived `kernel.all.runnable`), `thermal.pressure.*` | `pmcd_collector.py:103,592` & `pmcd_fleet_poller.py:59` omit `nice` and never probe `proc.runq.runnable` (`runq_per_core=0.0`). `pmcd_collector.py:663` hardcodes `timer_ms=1.0`, falsely firing the Windows-only `WIN-TIMER` (1 ms timer coercion) rule on macOS. |
| **APP-GAP-04** | Memory & Pressure (`SLI-A5`) | `mem.util.{used,free,available,cached,committed*}` | `mem.physmem`, `mem.util.{wired,active,inactive,free,compressed}`, `mem.pressure.{level,state,available}`, `mem.compressor.*`, `swap.*` | XNU keeps RAM filled with reclaimable inactive file cache and compressed pages, so `mem.util.free` is ~2% on healthy Macs. `pmcd_collector.py:675-694` & `pmcd_fleet_poller.py:449-457` fall back to `mem.util.free`, computing `used_pct ~ 98%` and `commit_pct ~ 98%`, falsely breaching `SLI-A5` and `MEM-02`. |
| **APP-GAP-05** | Handles / FDs (`SLI-A5`, `SLI-B1`) | `vfs.files.{count,max}`, `kernel.all.nprocs` / `kernel.windows.objects.handles` | `vfs.files.{count,max,free}` (`78:12:135-137`), `kernel.all.{nprocs,nthreads}` (`78:12:140-141`) | **Headline cascading failure:** `SLI-B1` (telemetry completeness, `pcp_catalog.py:1210,1224`) requires `mem["handles"] > 0` and `cpu["timer_ms"] > 0`. `pmcd_collector.py:106-107,710-711` hardcodes `handles=0` and probes only Windows `kernel.num_processes`; when `SLI-B1` fails, Lens 6 marks observability `Blind`, which forces the Holistic Verdict to `Unknown`. |
| **APP-GAP-06** | Pressure Ribbons (`SLI-A4..A6`) | Native Linux PSI (Pressure Stall Information) / Windows proxy | `darwin.conf` `darwin.pressure.*` XNU-verdict fusion + client rolling `[10s, 1m, 5m]` EWMA — always badged `MODELLED` | Falls back to naive utilisation synthesis (`collector.py:597`), ignoring XNU's native `mem.pressure.level`, `mem.compressor.thrashing_detected`, and `thermal.pressure.level`. |
| **APP-GAP-07** | Disk Latency & APFS (`SLI-A6`) | `disk.all.*`, `disk.dev.await`, `filesys.{full,capacity,used,readonly}` | `darwin.disk.{all,dev}.{await,r_await,w_await,avg_qlen}`, `disk.all.total_{read,write}_time`, `filesys.{full,capacity,used,avail,mountdir,type}` | `pmcd_collector.py:731` reads `disk.all.{read,write}_time` (IOKit `LatentReadTime`, often `0` on NVMe) instead of `total_{read,write}_time`; `/` and `/System/Volumes/Data` share one APFS container volume group and are double-counted without deduplication; `fleet_shipper.py:184` reads `v.get("used_pct")` instead of `"pct"` (always `0.0`). |
| **APP-GAP-08** | Network, Sockets & Auth (`SLI-A7`, `SLI-B2`) | `network.interface.*`, `network.tcp.*`, `network.tcpconn.*`, `network.persocket.*` | `network.interface.*` (filtered), `network.tcp.*` (with Q2/Q3), `network.tcpconn.*`, new `darwin_sockets` (Domain 154) | `pmcd_collector.py:818` hardcodes `interfaces=[]` (`SLI-A7` permanently unjudged); never fetches `network.tcpconn.*`; `CLOSE_WAIT` vs `CLOSE-WAIT` key mismatch (`pmcd_collector.py:64-76` vs `pcp_catalog.py:613`); `fleet_shipper.py:236,240` emits `process`/`srtt_ms` while `fleet_collector.py:387` reads `comm`/`rtt_ms`; `pmcd_client.py` lacks Bearer auth & mTLS client-cert wiring. |
| **APP-GAP-09** | Processes & Fleet Scale (`SLI-B1`, `SLI-B2`) | `proc.psinfo.*`, `proc.memory.rss` | `pmdadarwin_proc` (`proc.psinfo.*`, `proc.memory.{rss,footprint}`, `proc.io.*`) + `DarwinQuirkDetector` | `pmcd_collector.py` ignores `proc.memory.footprint`; `pmcd_fleet_poller.py` never collects Tier 2 culprits or Plane C posture, initializes targets as `"linux"`, and collapses under 5% sleeping laptops due to 32-worker starvation + doubled timeout retries (`pmcd_client.py:353`). |
| **APP-GAP-10** | `pmproxy` Bridge | `pcp_bridge.py` (`FETCH_NAMES`) | One-time `/pmapi/metric` discovery + hostname identity (`"localmachine"` aware) | `pcp_bridge.py:88-104,445-448` blindly fetches 25 Linux/Windows-only metrics on every 5s poll and duplicates `PERSOCKET_METRICS` polling alongside `PmcdHostTelemetryCollector`. |
| **APP-GAP-11** | Six-Lens Posture (Plane C) | `posture_collector.py` + `posture_bridge.py` | Complete macOS 12–26 `eos_date` catalog, `plistlib` SoftwareUpdate/XProtect/ALF, bounded `csrutil`/`fdesetup`/`spctl`/`profiles`, `ipc.somaxconn`, `disk.apfs.volume.encrypted` | Only `"darwin-24"` in catalog; zero Lens 3/4/5 `darwin` branches; `posture_collector.py:430,611` misclassifies Darwin as `"windows"`; `posture_collector.py:641` defaults empty patch age to `1.5d` (`Patched`); `posture_collector.py:668-673` merge bug under-rates critical Lens 5 failures; `posture_bridge.py:99` reads `pending_reboot` instead of `reboot_pending` (always `0`); `0o600` file mode blocks `pmdajson`. |
| **APP-GAP-12** | Catalog, Rules, SLIs & UI | Binary `windows` vs `linux` checks | 3-way OS Adapter Registry (`windows`/`linux`/`darwin`) + `DARWIN_CATALOG_OVERRIDES` + `MAC-*` rules | macOS renders Windows labels (`"PCP Windows"`, `"DPC + ISR"` — Windows Deferred Procedure Call / Interrupt Service Routine, `"Commit Charge"`, `"Executive Handles"`, `90.x.y` PMIDs) and evaluates Windows rules/SLIs. |
| **APP-GAP-13** | Archive, Grafana, `pmie`, Packaging & Stub Retirement | Linux + Windows complete; stubbed `pmfleet/darwin_collector.py` | Unit-safe `pmlogger_archive.py`, `darwin.pmlogger.conf`, `darwin.pmie`, `grafana/darwin_{rules,dashboard}.py`, `deploy/macos/*`, Homebrew + `.pkg`, retire `darwin_collector.py` | `pmlogger_archive.py:200` does not classify `darwin.disk.all.await` and triggers false `>= 50ms` breaches on ns `disk.dev.await`; no macOS Grafana/`pmie`/`pmlogger` configs; `pmfleet/deploy/macos/com.pmfleet.agent.plist` hardcodes `/Users/SHARED/pmfleet/app` and world-writable `/tmp/*.log`; `pmfleet/__init__.py:12` re-exports stubbed `darwin_collector.py`. |

---

## 3. Target Architecture & Ownership Boundaries (Part II)

```mermaid
flowchart TB
    subgraph MacHost["macOS Host (Apple Silicon / Intel - Default SIP Enabled)"]
        direction TB
        subgraph Kernel["XNU Kernel & Apple Public APIs (No Private Frameworks)"]
            K1["Mach host_statistics64 / processor_info"]
            K2["sysctl: vm.swapusage, kern.memorystatus_*, net.inet.tcp.pcblist_n, KERN_PROC_ALL"]
            K3["IOKit: IOBlockStorageDriver, APFS, IOPSCopyPowerSources, notify(3) thermal"]
            K4["libproc: proc_pidinfo / proc_pid_rusage (root LaunchDaemon, SIP-compatible)"]
        end

        subgraph PCP["PCP Native Telemetry Layer (Loopback-Locked by Default)"]
            D1["pmdadarwin (Domain 78, DSO)"]
            D2["pmdadarwin_proc (Domain 3, root pipe, euid=0 telemetry refresh)"]
            D3["darwin_sockets (Domain 154, single-syscall pcblist_n)"]
            D4["pmdajson (Plane C Posture Bridge, mode 0640)"]
            PMCD["pmcd (127.0.0.1:44321 + local: Unix socket ONLY)"]
            DERIV["darwin.conf ($PCP_VAR_DIR/config/derived/darwin.conf)"]
            PROXY["pmproxy (127.0.0.1:44322; remote via TLS + Auth Reverse Proxy)"]
            LOG["pmlogger (10s/30s 28-day archives) + pmie (darwin.pmie)"]
        end

        subgraph EdgePy["Local Edge Python Layer (Zero Third-Party Deps)"]
            POSTURE["HostPostureEvaluator (Lenses 2-5, 15m TTL, plistlib + bounded probes)"]
            PMHOST["pmhost (:8765, PmcdHostTelemetryCollector strict_pmcd=True + DarwinQuirkDetector)"]
        end
    end

    subgraph Fleet["pmfleet Control Tower (:8775)"]
        POLLER["PmcdFleetPoller (Static CI/Build Macs via HTTPS TLS + Auth)"]
        SHIP["Edge Push Ingest (Roaming Mac Laptops via FleetEdgeShipper)"]
        UI["pmfleet 9-Band Tri-OS Cockpit & App 3 Posture"]
    end

    K1 --> D1
    K2 --> D1
    K3 --> D1
    K4 --> D2
    K2 --> D3
    POSTURE -->|"atomic JSON (0640)"| D4
    D1 --> PMCD
    D2 --> PMCD
    D3 --> PMCD
    D4 --> PMCD
    PMCD -->|"local: Unix socket"| PROXY
    PMCD --> LOG
    DERIV -.->|"auto-loaded by libpcp"| PROXY
    DERIV -.->|"auto-loaded by libpcp"| LOG
    PROXY -->|"local PMAPI"| PMHOST
    PROXY -->|"HTTPS PMAPI (static servers)"| POLLER
    PMHOST -->|"outbound HTTPS Plane A/B/C (laptops)"| SHIP
    SHIP --> UI
    POLLER --> UI
```

### 3.1 Three-Layer Ownership Contract

| Layer | Repository | Components / Artifacts | Ownership Rationale |
| :--- | :--- | :--- | :--- |
| **Layer 1: Derived Metrics** | `pmhost` (`deploy/macos/darwin.conf` in W1) -> upstream `pcp` (`src/derived/darwin.conf` in W4 PR 1) | `mem.util.available`, `mem.util.cached`, `mem.util.swap{Total,Free}`, `kernel.all.runnable`, `kernel.all.cpu.util.total`, `darwin.disk.{dev,all}.{await,r_await,w_await,avg_qlen}`, `disk.dev.*_rawactive`, `network.tcp.retrans_pct`, `vfs.files.util_pct`, `darwin.pressure.{model_version,cpu.some,memory.some,memory.full,io.some,io.full}` | Delivers immediate compatibility on stock Homebrew PCP 7.1.x installs via `PCP_DERIVED_CONFIG` without requiring a C rebuild, then merges upstream in W4. |
| **Layer 2: Native C PMDAs** | Upstream `pcp` (W4 PR 1: `darwin` + `darwin_proc` + `darwin.conf` + `postinstall`; W4 PR 2: lean `darwin_sockets` Domain `154`) | Fixes for `PCP-BUG-01..12` and `PCP-GAP-04`, plus single-syscall `pcblist_n` `darwin_sockets` PMDA with canonical `154:0:0` / `154:1:*` PMIDs | Compiled against real Apple SDK headers; eliminates C memory-corruption and scaling bugs at the source. |
| **Layer 3: Observability Apps** | `pmhost` & `pmfleet` | `DarwinQuirkDetector`, OS-aware `PmcdHostTelemetryCollector` & `PmcdFleetPoller` (with Bearer/mTLS + sleeping-host scaling), 3-way OS Adapter Registry (`pcp_catalog.py` + UI), macOS Six-Lens Posture, `pmlogger`/`pmie`/Grafana templates, `launchd`/Homebrew/`.pkg` packaging, 3-Layer CI & `mock_pmproxy_darwin` | Immediate resilience on both stock 7.1.x and patched 7.2+ hosts without duplicating a native OS collector. |

---

## 4. `darwin.conf` Derived Metrics Specification

Repository source: `pcp/src/derived/darwin.conf` (bundled in `pmhost/deploy/macos/darwin.conf` during W1 and installed verbatim by `pcp/src/derived/GNUmakefile:21` to `$PCP_VAR_DIR/config/derived/darwin.conf` in W4 PR 1).

**Verified `libpcp` Parser & Binder Rules Applied (audited against `pcp/src/libpcp/src/derive_parser.y.in` & `derive_fetch.c`):**
1. **No self-referential `!defined(<self>)` guards:** `__dmbind()` (`derive_parser.y.in:4395-4400`) automatically gives native PMDA metrics precedence over derived metrics of the same name; referencing `<self>` inside `defined()` triggers `"Illegal nested derived metric"` (`derive_parser.y.in:1213`).
2. **No chained/nested derived metrics:** Every expression references base PMDA metrics only (`derive_parser.y.in:1203-1226`).
3. **No scientific notation (`1e6`/`1e9`):** `derive_lex()` (`derive_parser.y.in:5730-5766`) scans digits and `.` only; unit conversions use `rescale(..., "millisec")` and plain decimal literals.
4. **Automatic `rate()` time normalization:** For any `PM_TIME_*` counter (`PM_TIME_MSEC`, `PM_TIME_NSEC`), `rate()` automatically normalizes to dimensionless `sec/sec` (`derive_fetch.c:1012-1032`, matching `cpu-util.conf:3` and `iostat.conf:81`). Therefore, `darwin.disk.dev.avg_qlen` applies **no** `1e9` divisor, and `kernel.all.cpu.util.total` applies **no** `1000` divisor.
5. **Strict runtime ternary branch matching:** Every runtime `? :` expression wraps constant branches in `mkconst(...)` with matching `type`, `semantics`, and `units` (`derive_parser.y.in:2065-2172`, matching `iostat.conf:32`).
6. **External instance selection:** `scalar(matchinst(/^1 minute$/, kernel.all.load))` matches `LOADAVG_INDOM` external name `"1 minute"` (`pmda.c:166`) and reduces to a scalar.
7. **Cumulative counter delta:** `mem.compressor.thrashing_detected` is `PM_SEM_COUNTER` (`metrics.c:770-773`), so expressions check `delta(mem.compressor.thrashing_detected) > 0` rather than raw `> 0`.
8. **No co-installation collision with `windows-derived.conf`:** `windows-derived.conf` is installed only on `mingw` builds (`pcp/src/pmdas/windows/GNUmakefile`), so shared parity aliases (`mem.util.swapTotal`, `mem.util.swapFree`, `kernel.all.cpu.util.total`) never collide on macOS.

```ini
#
# Derived Linux/Windows-parity and XNU impact metrics for macOS
# (pmdadarwin Domain 78 + pmdadarwin_proc Domain 3).
# Source: pcp/src/derived/darwin.conf (installed to $PCP_VAR_DIR/config/derived/darwin.conf).
#

# =============================================================================
# Section 1: Memory, Swap, CPU & Run-Queue Parity Aliases
# =============================================================================

# Authoritative XNU usable memory (Kbyte) from kern.memorystatus_level (0..100%),
# falling back to free + inactive when mem.pressure.available is absent.
mem.util.available = defined(mem.pressure.available) && defined(mem.physmem) ? \
    (1.0 * mem.physmem * mem.pressure.available / 100.0) \
    : (defined(mem.util.free) && defined(mem.util.inactive) ? \
        (1.0 * (mem.util.free + mem.util.inactive)) \
        : novalue(type=double, semantics=instant, units="Kbyte"))
mem.util.available(oneline) = Usable memory before XNU Jetsam pressure (Kbyte)

mem.util.cached = defined(mem.util.inactive) ? \
    mem.util.inactive \
    : novalue(type=u64, semantics=instant, units="Kbyte")
mem.util.cached(oneline) = Reclaimable inactive file-cache memory (Kbyte, Darwin parity alias)

mem.util.swapTotal = defined(swap.length) ? swap.length : novalue(type=u64, semantics=instant, units="Kbyte")
mem.util.swapFree  = defined(swap.free)   ? swap.free   : novalue(type=u64, semantics=instant, units="Kbyte")

kernel.all.runnable = defined(proc.runq.runnable) ? \
    proc.runq.runnable \
    : novalue(type=u32, semantics=instant, units="count")
kernel.all.runnable(oneline) = Runnable process count (Darwin parity alias from pmdadarwin_proc)

# rate() converts PM_TIME_MSEC counters to dimensionless sec/sec automatically (cf. cpu-util.conf:3)
kernel.all.cpu.util.total = defined(kernel.all.cpu.user) && defined(kernel.all.cpu.nice) && defined(kernel.all.cpu.sys) ? \
    (100.0 * (rate(kernel.all.cpu.user) + rate(kernel.all.cpu.nice) + rate(kernel.all.cpu.sys)) / scalar(hinv.ncpu)) \
    : novalue(type=double, semantics=instant)
kernel.all.cpu.util.total(oneline) = Host-wide busy CPU utilization percentage including nice (0..100)

# =============================================================================
# Section 2: Shadow-Free Interval Disk Latency & Queue Depth
# =============================================================================
# pmdadarwin 7.1.x exports disk.dev.await (78:7:78) as boot-cumulative nanoseconds,
# shadowing src/derived/iostat.conf. These darwin.disk.* metrics compute true
# interval millisecond await and Little's Law queue depth (L = lambda * W) directly
# from pmdadarwin's raw nanosecond counters.

darwin.disk.dev.await = defined(disk.dev.total_read_time) && defined(disk.dev.total_write_time) ? \
    (delta(disk.dev.total) == 0 ? \
        mkconst(0, meta=disk.dev.read, type=double, semantics=instant, units="millisec/count") \
        : rescale(delta(disk.dev.total_read_time) + delta(disk.dev.total_write_time), "millisec") / delta(disk.dev.total)) \
    : novalue(meta=disk.dev.read, type=double, semantics=instant, units="millisec/count")
darwin.disk.dev.await(oneline) = Per-disk interval average I/O latency in milliseconds

darwin.disk.dev.r_await = defined(disk.dev.total_read_time) ? \
    (delta(disk.dev.read) == 0 ? \
        mkconst(0, meta=disk.dev.read, type=double, semantics=instant, units="millisec/count") \
        : rescale(delta(disk.dev.total_read_time), "millisec") / delta(disk.dev.read)) \
    : novalue(meta=disk.dev.read, type=double, semantics=instant, units="millisec/count")
darwin.disk.dev.r_await(oneline) = Per-disk interval average read latency in milliseconds

darwin.disk.dev.w_await = defined(disk.dev.total_write_time) ? \
    (delta(disk.dev.write) == 0 ? \
        mkconst(0, meta=disk.dev.write, type=double, semantics=instant, units="millisec/count") \
        : rescale(delta(disk.dev.total_write_time), "millisec") / delta(disk.dev.write)) \
    : novalue(meta=disk.dev.write, type=double, semantics=instant, units="millisec/count")
darwin.disk.dev.w_await(oneline) = Per-disk interval average write latency in milliseconds

# Little's Law L = lambda * W: cumulative I/O time per wall second equals mean in-flight I/Os.
# rate() automatically scales PM_TIME_NSEC to dimensionless sec/sec (cf. iostat.conf:81).
darwin.disk.dev.avg_qlen = defined(disk.dev.total_read_time) && defined(disk.dev.total_write_time) ? \
    (rate(disk.dev.total_read_time) + rate(disk.dev.total_write_time)) \
    : novalue(meta=disk.dev.read, type=double, semantics=instant, units="")
darwin.disk.dev.avg_qlen(oneline) = Per-disk interval average in-flight I/O concurrency (Little's Law)

darwin.disk.all.await = defined(disk.all.total_read_time) && defined(disk.all.total_write_time) ? \
    (delta(disk.all.total) == 0 ? \
        mkconst(0, type=double, semantics=instant, units="millisec/count") \
        : rescale(delta(disk.all.total_read_time) + delta(disk.all.total_write_time), "millisec") / delta(disk.all.total)) \
    : novalue(type=double, semantics=instant, units="millisec/count")

darwin.disk.all.r_await = defined(disk.all.total_read_time) ? \
    (delta(disk.all.read) == 0 ? \
        mkconst(0, type=double, semantics=instant, units="millisec/count") \
        : rescale(delta(disk.all.total_read_time), "millisec") / delta(disk.all.read)) \
    : novalue(type=double, semantics=instant, units="millisec/count")

darwin.disk.all.w_await = defined(disk.all.total_write_time) ? \
    (delta(disk.all.write) == 0 ? \
        mkconst(0, type=double, semantics=instant, units="millisec/count") \
        : rescale(delta(disk.all.total_write_time), "millisec") / delta(disk.all.write)) \
    : novalue(type=double, semantics=instant, units="millisec/count")

# Millisecond rawactive counters feeding upstream iostat.conf once PR 1 unshadows disk.dev.await
disk.dev.read_rawactive  = defined(disk.dev.total_read_time)  ? rescale(disk.dev.total_read_time,  "millisec") : novalue(meta=disk.dev.read,  type=u64, semantics=counter, units="millisec")
disk.dev.write_rawactive = defined(disk.dev.total_write_time) ? rescale(disk.dev.total_write_time, "millisec") : novalue(meta=disk.dev.write, type=u64, semantics=counter, units="millisec")
disk.dev.total_rawactive = defined(disk.dev.total_read_time) && defined(disk.dev.total_write_time) ? rescale(disk.dev.total_read_time + disk.dev.total_write_time, "millisec") : novalue(meta=disk.dev.read, type=u64, semantics=counter, units="millisec")

# =============================================================================
# Section 3: Network & Open-File Ratios
# =============================================================================

network.tcp.retrans_pct = defined(network.tcp.retranssegs) && defined(network.tcp.outsegs) ? \
    (delta(network.tcp.outsegs) == 0 ? \
        mkconst(0.0, type=double, semantics=instant) \
        : 100.0 * delta(network.tcp.retranssegs) / delta(network.tcp.outsegs)) \
    : novalue(type=double, semantics=instant)
network.tcp.retrans_pct(oneline) = TCP segment retransmission percentage over interval (0..100)

vfs.files.util_pct = defined(vfs.files.count) && defined(vfs.files.max) ? \
    (vfs.files.max == 0 ? \
        mkconst(0.0, type=double, semantics=instant) \
        : 100.0 * vfs.files.count / vfs.files.max) \
    : novalue(type=double, semantics=instant)
vfs.files.util_pct(oneline) = System-wide open file descriptor utilization percentage (0..100)

# =============================================================================
# Section 4: MODELLED XNU Pressure Signals (Flat Base Expressions — No Nesting)
# =============================================================================
# Exported under darwin.pressure.* (never overriding Linux's 3-instance
# kernel.all.pressure.*.avg indom). pmhost/pmfleet clamp each signal to [0..100],
# maintain rolling [10s, 1m, 5m] EWMAs, and badge every ribbon MODELLED (XNU verdict).

darwin.pressure.model_version = defined(mem.pressure.level) ? \
    mkconst(1, type=u32, semantics=discrete) \
    : novalue(type=u32, semantics=discrete)
darwin.pressure.model_version(oneline) = Schema version of macOS MODELLED XNU pressure synthesis (v1)

# Memory pressure: XNU verdict (1=Normal->0, 2=Warn->25, 4=Crit->70) + headroom onset
# below 35% + interval compressor thrash delta (+20). Healthy Mac at 92% file cache scores 0%.
darwin.pressure.memory.some = defined(mem.pressure.level) && defined(mem.pressure.available) ? \
    ((mem.pressure.level >= 4 ? mkconst(70.0, type=double, semantics=instant) \
        : (mem.pressure.level >= 2 ? mkconst(25.0, type=double, semantics=instant) \
            : mkconst(0.0, type=double, semantics=instant))) \
    + (mem.pressure.available < 35 ? (35.0 - mem.pressure.available) * 1.5 \
        : mkconst(0.0, type=double, semantics=instant)) \
    + (defined(mem.compressor.thrashing_detected) ? \
        (delta(mem.compressor.thrashing_detected) > 0 ? mkconst(20.0, type=double, semantics=instant) \
            : mkconst(0.0, type=double, semantics=instant)) \
        : mkconst(0.0, type=double, semantics=instant))) \
    : novalue(type=double, semantics=instant)

darwin.pressure.memory.full = defined(mem.pressure.level) && defined(mem.pressure.available) ? \
    ((mem.pressure.level == 1 && (!defined(mem.compressor.thrashing_detected) || delta(mem.compressor.thrashing_detected) == 0)) ? \
        mkconst(0.0, type=double, semantics=instant) \
        : 0.7 * ((mem.pressure.level >= 4 ? mkconst(70.0, type=double, semantics=instant) \
            : (mem.pressure.level >= 2 ? mkconst(25.0, type=double, semantics=instant) \
                : mkconst(0.0, type=double, semantics=instant))) \
            + (mem.pressure.available < 35 ? (35.0 - mem.pressure.available) * 1.5 \
                : mkconst(0.0, type=double, semantics=instant)))) \
    : novalue(type=double, semantics=instant)

# CPU pressure: 1m load oversubscription + load-gated thermal DVFS throttling
darwin.pressure.cpu.some = defined(kernel.all.load) && defined(kernel.all.cpu.user) ? \
    (((scalar(matchinst(/^1 minute$/, kernel.all.load)) > scalar(hinv.ncpu)) ? \
        100.0 * (scalar(matchinst(/^1 minute$/, kernel.all.load)) - scalar(hinv.ncpu)) / scalar(hinv.ncpu) \
        : mkconst(0.0, type=double, semantics=instant)) \
    + (((rate(kernel.all.cpu.user) + rate(kernel.all.cpu.nice) + rate(kernel.all.cpu.sys)) / scalar(hinv.ncpu)) \
        * (defined(thermal.pressure.level) ? \
            (thermal.pressure.level >= 3 ? mkconst(75.0, type=double, semantics=instant) \
                : (thermal.pressure.level == 2 ? mkconst(35.0, type=double, semantics=instant) \
                    : (thermal.pressure.level == 1 ? mkconst(10.0, type=double, semantics=instant) \
                        : mkconst(0.0, type=double, semantics=instant)))) \
            : mkconst(0.0, type=double, semantics=instant)))) \
    : novalue(type=double, semantics=instant)

# I/O pressure: interval await above 2ms knee + retry bursts (clamped to [0..100] in pmhost/pmfleet)
darwin.pressure.io.some = defined(disk.all.total_read_time) && defined(disk.all.total_write_time) ? \
    ((delta(disk.all.total) == 0 ? \
        mkconst(0.0, type=double, semantics=instant) \
        : ((rescale(delta(disk.all.total_read_time) + delta(disk.all.total_write_time), "millisec") / delta(disk.all.total)) > 2.0 ? \
            1.2 * ((rescale(delta(disk.all.total_read_time) + delta(disk.all.total_write_time), "millisec") / delta(disk.all.total)) - 2.0) \
            : mkconst(0.0, type=double, semantics=instant))) \
    + (defined(disk.all.read_retries) && defined(disk.all.write_retries) ? \
        10.0 * (rate(disk.all.read_retries) + rate(disk.all.write_retries)) \
        : mkconst(0.0, type=double, semantics=instant))) \
    : novalue(type=double, semantics=instant)

darwin.pressure.io.full = defined(disk.all.total_read_time) && defined(disk.all.total_write_time) ? \
    (delta(disk.all.total) == 0 ? \
        mkconst(0.0, type=double, semantics=instant) \
        : ((rescale(delta(disk.all.total_read_time) + delta(disk.all.total_write_time), "millisec") / delta(disk.all.total)) > 2.0 ? \
            0.9 * ((rescale(delta(disk.all.total_read_time) + delta(disk.all.total_write_time), "millisec") / delta(disk.all.total)) - 2.0) \
            : mkconst(0.0, type=double, semantics=instant))) \
    : novalue(type=double, semantics=instant)
```

> [!NOTE]
> **Units check on `darwin.pressure.io.{some,full}`:** If `libpcp` flags `millisec/count` vs dimensionless `2.0` inside `darwin.pressure.io.*` during Tier 1 `pminfo -dfmt` validation, `darwin.conf` falls back to computing `darwin.pressure.io.*` directly from `rate(disk.all.total_read_time) + rate(disk.all.total_write_time)` (already dimensionless) and `pmhost`/`pmfleet` fuse `darwin.disk.all.await` into the `[10s, 1m, 5m]` EWMA.

---

## 5. Upstream PCP PRs — Native C Bugfixes & Lean `darwin_sockets` PMDA

### 5.1 Upstream PR 1: `pmdadarwin`, `pmdadarwin_proc`, `darwin.conf` & `postinstall`

A single upstream PR to `performancecopilot/pcp` fixing all 12 verified C defects (`PCP-BUG-01..12`), adding `pcp/src/derived/darwin.conf` (`PCP-GAP-02`), and completing macOS `launchd` bootstrap (`PCP-GAP-04`):

1. **`[PCP-BUG-01]` `darwin_proc/kinfo_proc.c:76`:** Replace `mach_ticks / darwin_nsec_per_mach_tick_numer` with `(mach_ticks / denom) * numer + ((mach_ticks % denom) * numer) / denom` (fixes 41.67× Apple Silicon CPU time error).
2. **`[PCP-BUG-02, 05, 08]` `darwin/metrics.c:932-1007` & `tcp.c:46-62` & `pmda.c:351-373`:** Widen `u_int32_t` fields of `struct tcpstat` into explicit `uint64_t` shadow fields inside `mach_tcp` (mirroring `udp.c:31-38`); refresh `CLUSTER_TCPCONN` when `network.tcp.currestab` is fetched; document `network.tcp.outrsts` (XNU `tcpstat` has no standalone RST-only counter, so either map to `tcps_sndctrl` with explicit help-text caveat or return `PMDA_FETCH_NOVALUES`); when `net.inet.tcp.disable_access_to_stats == 1`, return `PMDA_FETCH_NOVALUES` (0 values, not fake `0`s).
3. **`[PCP-BUG-03]` `darwin/metrics.c:107-134,174-181`:** Bind `swap.pagesin`/`swap.pagesout` to `mach_vmstat.swapins`/`swapouts`; promote 64-bit `vm_statistics64` counters from `PM_TYPE_32` to `PM_TYPE_U64`; expose native `mem.util.available` (KB).
4. **`[PCP-BUG-04]` `darwin/disk.c:332,407-418,483-492`:** Fix bounds check for `disk.dev.*` items `71..78`; export `disk.dev.{read,write,total}_rawactive` (ms counters) and remove boot-cumulative `disk.dev.await` so `src/derived/iostat.conf` computes interval ms `await` automatically.
5. **`[PCP-BUG-06]` `darwin/metrics.c:497,517,521,525`:** Fix `PMDA_PMUNITS` argument order (`PM_SPACE_BYTE` in arg 4, `dimTime=-1` on `baudrate`).
6. **`[PCP-BUG-07]` `darwin/cpu.c:42,65`:** Copy `sizeof(natural_t) * CPU_STATE_MAX` (`struct processor_cpu_load_info`) instead of `sizeof(unsigned long) * CPU_STATE_MAX`.
7. **`[PCP-BUG-09]` `darwin/filesys.c:90-94`, `metrics.c:252`, `pmda.c:325-331`:** Guard `filesys.full` divide-by-zero (`0` when `total == 0`), mark `PM_SEM_INSTANT`, and refresh `APFS_CONTAINER_INDOM`, `APFS_VOLUME_INDOM`, and `FAN_INDOM` in `darwin_instance()`.
8. **`[PCP-BUG-10]` `darwin/smc.c:229-248` & `power.c:157`:** Save `uint32_t saved_keyInfo = output.key_info.keyInfo;` before clearing `output` and reuse `saved_keyInfo` across lines 236 and 247–248; replace `get_cf_string(NULL, source_type, ...)` with `CFStringGetCString()`.
9. **`[PCP-BUG-11]` `darwin_proc/pmda.c:55-68,304-312,646-689,895,921-936` & `kinfo_proc.c:535-541,580-622`:** Size `indomtab[NUM_INTERNAL_INDOMS]` (`5`, passing `nindoms=5` to `pmdaInit()` so domain `3` stamps onto `STRINGS_INDOM..TTYNAME_INDOM` before `pmdaCacheOp()`); add `CLUSTER_PROC_QOS`/`CLUSTER_PROCNET` to `proc_refresh()` and access checks; convert `ri_cpu_time_qos_*` via `darwin_ticks_to_nsecs()`; execute `PROC_PIDLISTFDS`/`PROC_PIDFDSOCKETINFO` scans lazily only when `CLUSTER_PROCFD` or `CLUSTER_PROCNET` is requested.
10. **`[PCP-BUG-12]` `darwin_proc/contexts.c:76,261-295` & `pmda.c:359,442-633,722`:**
    - Fix `contexts.c:76` pointer traversal (`for (char **p = ctxusers; *p; p++)`).
    - Execute `darwin_refresh_processes()` for non-sensitive telemetry clusters (`pid`, `cmd`, `utime`, `stime`, `rss`, `footprint`, `io`, `runq`) **while `euid == 0`**, and gate only privacy-sensitive fields (`psargs`, `cwd`, `exe`, FD paths) via per-context UID checks (`ctx_uid == 0 || ctx_uid == proc->uid`), allowing the local `pcp` service principal (`pmproxy`, UID 432) to read telemetry without `EPERM` self-sabotage or global `-A`.
    - Handle SIP-denied `task_for_pid()` gracefully in `darwin_process_threads()` without failing `proc.runq.runnable` (already populated via `PROC_PIDTASKINFO.pti_numrunning` at `kinfo_proc.c:509,624`); `proc.runq.blocked` remains unmeasured under SIP (`NG4`).
11. **`[PCP-GAP-02]` `pcp/src/derived/darwin.conf`:** Add the derived-metrics config from Section 4.
12. **`[PCP-GAP-04]` `build/mac/installer-resources/postinstall:100-149` & Docs:** Bootstrap `io.pcp.pmlogger.plist` and `io.pcp.pmie.plist` on install (do **not** enable `net.inet.tcp.disable_access_to_stats=0` by default — see Section 9.1). Update `pcp/INSTALL.md` Section 2 ("MacOS Installation") and `pcp/src/pmdas/darwin/pmdadarwin.1` in place (`AGENTS.md` Rule 3).

### 5.2 Upstream PR 2: Lean `pcp/src/pmdas/darwin_sockets` (Domain 154, `PCP-GAP-01`)

Mirrors [`pcp/src/pmdas/windows_sockets/`](file:///c:/Users/adm1xrw/Projects/External/pcp/src/pmdas/windows_sockets) (same Domain `154` `SOCKETS`, `CLUSTER_GLOBAL = 0`, `CLUSTER_SS = 1`, `SOCKETS_INDOM`, `sockets_check_filter`) with a single-syscall XNU backend:

- **Build Integration:** Add `darwin_sockets` to `CPMDAS` in `pcp/src/pmdas/GNUmakefile:30`; gate `pcp/src/pmdas/darwin_sockets/GNUmakefile` with `ifeq "$(TARGET_OS)" "darwin"`, `IAM = sockets`, `DOMAIN = SOCKETS`, shipping `root`, `pmns`, `help`, `Install`, `Remove`, `filter.conf`, `exports`, and man page updates.
- **Acquisition Engine (`darwin_pcb.c`):**
  1. **Single syscall:** `sysctlbyname("net.inet.tcp.pcblist_n", buf, &len, NULL, 0)` — works with default SIP enabled **and** when `net.inet.tcp.disable_access_to_stats=1`.
  2. **Pure-C Decoupled Parser (`parse_pcblist_n(const void *buf, size_t len, socket_table_t *out)`):** Walks variable-length XNU structures strictly via `xig_len` / `xso_len` headers (never fixed struct-stride arithmetic) so it compiles and fuzz-tests cleanly on Linux and Windows CI.
  3. **Exact XNU Fixed-Point RTT Scaling (`<netinet/tcp_var.h>`):**
     - `rtt_ms = (double)tp->t_srtt / TCP_RTT_SCALE` (`TCP_RTT_SHIFT = 5`, `TCP_RTT_SCALE = 32`)
     - `rttvar_ms = (double)tp->t_rttvar / TCP_RTTVAR_SCALE` (`TCP_RTTVAR_SHIFT = 4`, `TCP_RTTVAR_SCALE = 16`)
     - `rto_ms = (double)tp->t_rxtcur` (already ms, `TCP_RETRANSHZ == 1000`)
  4. **O(1) PID Attribution:** Hash-join `xsocket_n.so_last_pid` against a cached `sysctl(CTL_KERN, KERN_PROC, KERN_PROC_ALL)` table (`0` if kernel/unknown, matching `PM_TYPE_U32`).
  5. **Cardinality Bound with Dedicated `LISTEN` Quota:** Default cap **512** active sockets (sorted worst-first by `backoff` / `rtt` / `sendq` / `recvq`) **plus a reserved first-class quota of up to 256 `LISTEN` sockets** (so Lens 5 listener hygiene is never blinded on busy servers), alongside scalar overflow counters `network.persocket.total` (`154:0:1`) and `network.persocket.truncated` (`154:0:2`).
- **Canonical Domain 154 Metric Table (100% Parity with `linux_sockets` / `windows_sockets` `metrictab.c`):**

| Metric Name | Canonical PMID | Type / Sem / Units | Source in `pcblist_n` |
| :--- | :--- | :--- | :--- |
| `network.persocket.filter` | `154:0:0` | `STRING` / `DISCRETE` / `none` | Active filter string (`filter.conf`) |
| `network.persocket.total` | `154:0:1` | `U32` / `INSTANT` / `count` | Total sockets in `pcblist_n` before cap (Darwin/extension) |
| `network.persocket.truncated` | `154:0:2` | `U32` / `INSTANT` / `count` | Count of active sockets omitted by cap (Darwin/extension) |
| `network.persocket.state` | `154:1:1` | `STRING` / `DISCRETE` / `none` | `xtcpcb_n.t_state` (`ESTAB`, `LISTEN`, `CLOSE-WAIT`, `TIME-WAIT`, `SYN-SENT`) |
| `network.persocket.recvq` | `154:1:2` | `32` / `INSTANT` / `count` | `xsockbuf_n` rcv `sb_cc` |
| `network.persocket.sendq` | `154:1:3` | `32` / `INSTANT` / `count` | `xsockbuf_n` snd `sb_cc` |
| `network.persocket.src` | `154:1:4` | `STRING` / `DISCRETE` / `none` | `xinpcb_n` local `addr:port` |
| `network.persocket.dst` | `154:1:5` | `STRING` / `DISCRETE` / `none` | `xinpcb_n` remote `addr:port` |
| `network.persocket.pid` | `154:1:7` | `U32` / `DISCRETE` / `none` | `xsocket_n.so_last_pid` (`0` if kernel/unknown) |
| `network.persocket.cwnd` | `154:1:21` | `U32` / `DISCRETE` / `count` | `xtcpcb_n.snd_cwnd` |
| `network.persocket.rto` | `154:1:26` | `DOUBLE` / `INSTANT` / `millisec` | `(double)xtcpcb_n.t_rxtcur` |
| `network.persocket.backoff` | `154:1:27` | `32` / `INSTANT` / `count` | `xtcpcb_n.t_rxtshift` (per-socket exponential retransmit backoff; rescues TCP health when `disable_access_to_stats=1`) |
| `network.persocket.round_trip.rtt` | `154:1:91` | `DOUBLE` / `INSTANT` / `millisec` | `(double)xtcpcb_n.t_srtt / 32.0` |
| `network.persocket.round_trip.rttvar` | `154:1:92` | `DOUBLE` / `INSTANT` / `millisec` | `(double)xtcpcb_n.t_rttvar / 16.0` |

*(Process names are resolved by joining `pid` against `pmdadarwin_proc`'s `pid_map`, matching Linux/Windows `pmcd_collector.py:524`.)*

### 5.3 Reproducible macOS Build, QA & Clean-Clone Verification Protocol (`AGENTS.md` Rule 2)

```bash
# 1. Toolchain & dependencies (non-admin Homebrew; Apple Silicon /opt/homebrew or Intel /usr/local)
xcode-select --install
brew install autoconf automake pkg-config bison flex libuv openssl@3 coreutils gnu-tar python@3.12 uv

# 2. Shell environment (Homebrew bison 3.x MUST precede macOS /usr/bin/bison 2.3)
export HOMEBREW_PREFIX="$(brew --prefix)"
export PATH="${HOMEBREW_PREFIX}/opt/bison/bin:${HOMEBREW_PREFIX}/bin:/usr/bin:/bin:/usr/sbin:/sbin"
export PKG_CONFIG_PATH="${HOMEBREW_PREFIX}/opt/openssl@3/lib/pkgconfig:${HOMEBREW_PREFIX}/lib/pkgconfig"
export CPPFLAGS="-I${HOMEBREW_PREFIX}/opt/openssl@3/include -I${HOMEBREW_PREFIX}/include"
export LDFLAGS="-L${HOMEBREW_PREFIX}/opt/openssl@3/lib -L${HOMEBREW_PREFIX}/lib"
export PCP_AWK_PROG=/usr/bin/awk

# 3. Configure, top-level build & unit tests (non-admin)
./configure --prefix="${HOMEBREW_PREFIX}" --with-python3="${HOMEBREW_PREFIX}/bin/python3.12"
make default_pcp
make -C src/pmdas/darwin test
make -C src/pmdas/darwin_proc test
make -C src/pmdas/darwin_sockets test

# 4. Install & run PCP QA suite (requires sudo for /Library/LaunchDaemons & pcp:pcp user)
sudo make install_pcp
# Optional .pkg/.dmg build: make -C build/mac pack_pcp
cd qa && ./check -g pmda.darwin -g derived   # plus new PR 1 / PR 2 qa/ test scripts

# 5. Clean-clone end-to-end verification (mandatory before PR merge)
git clone <remote-url> /tmp/pcp-clean-verify && cd /tmp/pcp-clean-verify
# Re-run Steps 2-4 verbatim from a fresh working tree.
```

---

## 6. Physical-Invariant `DarwinQuirkDetector` (Stock PCP 7.1.x Resilience)

Because stock Homebrew `pcp-perf` (7.1.x) installs will remain deployed until upstream PR 1 ships, a vendored `darwin_quirks.py` module (in both `pmhost/pmhost/` and `pmfleet/pmfleet/` to preserve repo isolation) detects and mitigates all six stock quirks using **physical invariants rather than fragile version strings**:

| Quirk ID | Defect Mitigated | Physical Detection Invariant | Runtime Mitigation & Auto-Retirement |
| :--- | :--- | :--- | :--- |
| **Q1 (`arm64` 41.67× CPU)** | `PCP-BUG-01` | Armed only when `kernel.uname.sysname == "Darwin"` and **`kernel.uname.machine == "arm64"`** (not `hinv.machine`, which is `"Mac15,12"`). **Local Mac (`pmhost`):** compare `proc.psinfo.{utime,stime}` for `os.getpid()` against stdlib `resource.getrusage(RUSAGE_SELF)` (`ru_utime + ru_stime`) — exact to `<1%`, immune to process churn and `EPERM`. **Remote Mac (`pmhost -H`/`pmfleet`):** fetch `kernel.all.cpu.{user,sys}` and `proc.psinfo.{utime,stime}` in the **same `/pmapi/fetch`**; require `>= 3` consecutive low-churn ticks (`exited_pid_ratio < 0.05`, `visible_nonzero_procs >= 5`, `dt_host_cpu > 200ms`); if `R in [20.0, 80.0]` apply `125.0 / 3.0`. | **Never permanently latched:** immediately resets to `1.0` if any process exceeds physical impossibility (`scaled_cpu_pct > 105% * ncpu`). Auto-retires on Intel `x86_64`, backported builds, and patched 7.2+. |
| **Q2 (`tcpstat` 32-vs-64-bit bleed)** | `PCP-BUG-02` | **Primary (works even when `passiveopens == 0` on 95% of laptops):** `pmDesc.type == "u64"` AND between two polls `(cur >> 32) > (prev >> 32)` **while `(cur & 0xFFFFFFFF) >= (prev & 0xFFFFFFFF)`** (carry-free upper-32-bit increment, mathematically impossible for a true `uint64_t` counter). **Fast path (poll #1):** `passiveopens > 0` AND `(activeopens >> 32) == (passiveopens & 0xFFFFFFFF)`. | Recover true 32-bit counter via `val & 0xFFFFFFFF` with wrap-safe delta `(cur - prev) & 0xFFFFFFFF`. Auto-retires once upstream PR 1 widens `mach_tcp` shadow fields to genuine `uint64_t` (or `PM_TYPE_U32`). |
| **Q3 (`disable_access_to_stats=1`)** | `PCP-BUG-05` | All `network.tcp.{insegs,outsegs,retranssegs} == 0` across `>= 2` polls while `network.tcpconn.established > 0` OR `network.all.total.packets` advances. | Set `network.retrans_pct = None` (honest `UNKNOWN`), record `TCP_STATS_GATED` as a non-penalizing Lens 6 `INFO` advisory, and surface `darwin_sockets` `backoff > 0` (`t_rxtshift`) health. Clears immediately if `outsegs > 0`. |
| **Q4 (`disk.dev.await` ns shadow)** | `PCP-BUG-04` | Inspect `pmDesc` of `disk.dev.await` on connect / archive open: `domain != 511` OR `scaleTime == PM_TIME_NSEC`. | Route await/r_await/w_await/qlen to `darwin.disk.{dev,all}.*` (or compute `delta(total_*_time) / (1000000 * delta(ops))` client-side). In `pmlogger_archive.py`, reject raw ns `disk.dev.await` as `unknown` minute (never false `bad`). Auto-retires once `domain == 511` & `millisec`. |
| **Q5 (`swap` == `pageins` alias)** | `PCP-BUG-03` | **`mem.pageins > 0`** AND `swap.pagesin == mem.pageins` on `>= 2` polls while `swap.used == 0` (secondary signal: `pmDesc.type == "32"`). | Set both `mem.swap_in_s = None` and `mem.swap_out_s = None` (suppresses false swap-thrash alerts). Clears automatically once `swap.pagesin != mem.pageins` or `swap.used > 0`. |
| **Q6 (`darwin_proc` `EPERM` auth)** | `PCP-BUG-12` | `proc.psinfo.*` returns `PM_ERR_PERMISSION` OR (`> 90%` of PIDs report `rss == 0 && utime == 0` while `kernel.all.nprocs > 50`). | Surface `PROC_AUTH_DEGRADED` in `platform.quirks[]` and Lens 6 posture with actionable remediation (upgrade to PR 1 or loopback-only `pmdaproc -A` on stock 7.1.x). |

---

## 7. `pmhost` & `pmfleet` Codebase Design

### 7.1 Collector Startup, Day-0 UX, Self-RSS & Identity (`pmhost`)

1. **Lazy singleton collector (`web_server.py:24`, `slo_app.py:16`):** Replace module-level `_COLLECTOR = create_collector(history_len=3600)` with `_COLLECTOR: Optional[HostTelemetryCollector] = None` + `get_default_collector()`, updating `slo_app.py` and `StatsHandler.do_GET()` (`web_server.py:142`) to resolve via `get_default_collector()` only when `server.collector` is unset.
2. **macOS dispatch (`collector.py:1169-1223`):** On `sys.platform == "darwin"`, default `should_use_pmcd = True` and `effective_strict = True` (even when `PMHOST_PMCD_HOST` is unset), returning `PmcdHostTelemetryCollector(strict_pmcd=True, fallback_collector=None)`. If `--no-pmcd` or `use_pmcd=False` is passed on `darwin`, exit with a clear user-facing CLI error explaining PCP is the canonical macOS collector.
3. **Day-0 `pmcd_unreachable` UX (`pmcd_collector.py:237,924-1042`):**
   - Initialize `self._remote_os = ("windows" if sys.platform == "win32" else "darwin" if sys.platform == "darwin" else "linux") if self.is_local_target else "unknown"`.
   - When `telemetry_source == "pmcd_unreachable"`, emit `None` for unmeasured gauges (never fake `0.0%` or `timer_ms: 1.0`), print exact setup instructions to stderr, and render a Day-0 macOS Setup Card in `index.html`/`slo.html` (`brew install performancecopilot/performancecopilot/pcp-perf && ./deploy/macos/install-macos.sh`) with live retry countdown.
4. **Stdlib Self-RSS (`pmcd_collector.py:254-257`):** When `self._fallback is None`, read `resource.getrusage(resource.RUSAGE_SELF).ru_maxrss` (bytes on `darwin`; multiply by `1024` on `linux`) so `SLI-A3` (`rss_mb < 256`) is evaluated accurately.
5. **Stable Machine ID vs `pcp_bridge.py` Identity (`fleet_shipper.py:126-148`, `pcp_bridge.py:117-147`):**
   - Read macOS hardware UUID via `/usr/sbin/ioreg -rd1 -c IOPlatformExpertDevice` (`IOPlatformUUID`, cached once) **only** in `fleet_shipper.py:stable_local_machine_id()` (and `pmcd_fleet_poller.py`).
   - **Critical guard:** Because `libpcp/src/labels.c:1234` emits `labels["machineid"] = "localmachine"` on macOS, `pcp_bridge.py:local_identity()` MUST return `machine_id = None` on `darwin`, and `classify_identity()` MUST treat `remote_id == "localmachine"` as absent and verify by short hostname (preventing permanent `"foreign"` classification).

### 7.2 `pmcd_collector.py`, `pcp_bridge.py`, `pmcd_fleet_poller.py` & Stub Retirement

1. **Darwin Discovery Additions (`PMCD_CANDIDATE_METRICS` & `FLEET_PMCD_METRICS`):**
   - Identity & CPU: `kernel.uname.machine`, `kernel.uname.distro`, `hinv.machine`, `kernel.all.cpu.nice`, `kernel.percpu.cpu.nice`, `proc.runq.runnable`, `kernel.all.nprocs`, `kernel.all.nthreads`, `thermal.pressure.{level,state}`
   - Memory & Pressure: `mem.physmem`, `mem.util.{wired,active,inactive,compressed}`, `mem.pressure.{level,state,available}`, `mem.compressor.{pages,uncompressed_pages,swapouts_under_30s,thrashing_detected}`, `swap.{length,used,free,pagesin,pagesout}`, `darwin.pressure.{model_version,cpu.some,memory.some,memory.full,io.some,io.full}`
   - Storage & APFS: `disk.all.{total_read_time,total_write_time,read_retries,write_retries}`, `darwin.disk.all.{r_await,w_await,await}`, `darwin.disk.dev.{await,avg_qlen}`, `filesys.{avail,mountdir,type}`, `disk.apfs.volume.{encrypted,locked}`
   - Handles, Network & Limits: `vfs.files.{count,max}`, `network.interface.{in.drops,in.errors,out.errors,mtu,baudrate}`, `network.all.total.packets`, `network.tcpconn.{established,listen,time_wait,close_wait,syn_sent,syn_recv,fin_wait1,fin_wait2}`, `network.tcp.{activeopens,passiveopens,insegs,attemptfails,estabresets}`, `network.persocket.{state,src,dst,recvq,sendq,pid,backoff,round_trip.rtt,total,truncated}`, `ipc.somaxconn`, `kernel.limits.{maxfiles,maxfilesperproc}`
   - Tier 2 Processes: `proc.memory.footprint`, `proc.io.{read_bytes,write_bytes}`, `proc.fd.count`
2. **Exact Normalization & Snapshot Fields (Both `pmcd_collector.py` and `pmcd_fleet_poller.py`):**
   - **Memory & Commit:** Availability fallback order: `mem.util.available` -> `mem.available` -> `(mem.physmem * mem.pressure.available / 100.0)` -> `(mem.util.free + mem.util.inactive)` -> `mem.util.free`. Map `mem.util.wired` -> `nonpaged_mb`, `mem.util.compressed` -> `paged_mb`. On Darwin, define `commit_gb = round(used_gb + swap_used_gb, 2)`, `commit_limit_gb = round(total_gb + swap_total_gb, 2)`, `commit_pct = round(100.0 * commit_gb / max(0.01, commit_limit_gb), 2)`, and populate explicit Darwin fields: `memory.{pressure_level,pressure_state,compressor_thrashing,swap_used_gb,swap_total_gb}`, `cpu.{thermal_pressure_level,thermal_pressure_state}`, `platform.quirks[]`, `config.{somaxconn,maxfiles,apfs_data_encrypted}`.
   - **Handles & Counts (`SLI-B1` fix):** `mem["handles"] = vfs.files.count`, `mem["handles_max"] = vfs.files.max`, `mem["handles_pct"] = 100.0 * count / max`, `mem["processes"] = kernel.all.nprocs`, `mem["threads"] = kernel.all.nthreads`.
   - **Disk Latency & APFS Deduplication:** Prefer `darwin.disk.all.{r_await,w_await,await}` (or `delta(disk.all.total_{read,write}_time)`) over IOKit `LatentReadTime` (`disk.all.{read,write}_time`). Filter `filesys.type` in `{"devfs","autofs","nullfs","tmpfs","procfs","sysfs","fdescfs"}` and read-only APFS snapshots (`/Volumes/.timemachine*`, `/System/Volumes/Update*`), then deduplicate shared APFS container volume groups (`/` and `/System/Volumes/Data`) via `deduplicate_apfs_mounts()`.
   - **Network Interfaces (`SLI-A7` fix) & Socket State Canonicalization:** Exclude virtual/tunnel/peer-to-peer prefixes (`lo*`, `awdl*`, `llw*`, `anpi*`, `ap*`, `gif*`, `stf*`, `utun*`, `bridge*`, `ipsec*`, `pktap*`, `feth*`, `XHC*`) and keep active configured `en*` NICs (`baudrate > 0` OR cumulative `in.bytes + out.bytes > 0`) so unused Thunderbolt ports never falsely fail `SLI-A7`. Map `network.tcpconn.*` to canonical keys (`"ESTAB"`, `"CLOSE-WAIT"`, `"TIME-WAIT"`, `"LISTEN"`), fixing `pmcd_collector.py:64-76`. Mark sockets with `pid in (0, -1)` as `unowned: True` so kernel sockets never falsely fail `SLI-B2`.
   - **Payload Isolation & `pcp_bridge.py`:** Decouple `PMCD_POSTURE_METRICS` into a standalone 15-minute `/pmapi/fetch` (so Tier 2 payloads cannot exceed the 2 MiB PMAPI cap and drop Plane C posture). In `pcp_bridge.py`, add one-time `/pmapi/metric` discovery, disable redundant `PERSOCKET_METRICS` polling when `PmcdHostTelemetryCollector` is active, and cap `_summarise_persocket()` in `/api/stats` to top-64 worst sockets + listeners.
   - **Fix `fleet_shipper.py` cross-OS bugs:** Line 184 `v.get("pct")` (not `"used_pct"`); line 202 check `"CLOSE-WAIT"` and `"CLOSE_WAIT"`; lines 236/240 emit canonical `comm` and `rtt_ms`; populate `mem.swap_in_s`, `net.drops_s`, `fd.util_pct`, `agent.{poll_ms,cpu_pct,rss_mb}`.
3. **Hardened `pmcd_client.py` & Fleet-Scale `PmcdFleetPoller` (1,000+ Hosts):**
   - Add `Authorization: Bearer` header + mTLS `ssl_context` (`load_cert_chain`, `TLSv1_2` minimum / `TLSv1_3` preferred) to `pmhost/pmcd_client.py`, `pmfleet/pmcd_client.py`, and `pcp_bridge.py`, with a fail-closed check rejecting non-loopback `http://` `pmproxy_url` unless `--allow-insecure-pmproxy` is explicitly set.
   - Stop retrying full `socket.timeout` in `pmcd_client.py:353` (retry only stale keep-alive `RemoteDisconnected` / context-expiry `400`/`410`).
   - In `PmcdFleetPoller`: enforce per-target `in_flight` deduplication (never double-enqueue), exponential dark-host backoff (`30s -> 60s -> 120s` for sleeping Macs), LRU connection pool keyed by `pmproxy_url` (`max_size=128`), `os_kind="unknown"` on pre-registration, 15-minute (`900s`) `PMCD_POSTURE_METRICS` TTL, and a **hard global Tier 2 budget**: trigger Tier 2 only when `cpu_busy >= 85% OR avail_pct <= 15% OR await_ms >= 20.0 OR retrans_pct >= 2.0 OR mem_pressure_level >= 2`, capped at `<= 16` worst breaching hosts per cycle, `30s` per-host cooldown, `512 KiB` response cap, feeding directly into `CulpritStore`.
4. **Exact Wave W2 Retirement Sequence for `pmfleet/pmfleet/darwin_collector.py`:**
   1. Extract `deduplicate_apfs_mounts()` into `pmfleet/pmfleet/apfs_utils.py` (and mirror into `pmhost/pmhost/apfs_utils.py`).
   2. Remove `DarwinHostTelemetryCollector`, `VmStatistics64`, and `compute_darwin_usable_memory` from [`pmfleet/pmfleet/__init__.py:12,20,26,28`](file:///c:/Users/adm1xrw/Projects/External/pmfleet/pmfleet/__init__.py#L12) and bump `pmfleet.__version__` to `0.4.0`.
   3. Replace `pmfleet/tests/test_darwin_collector.py` with `pmfleet/tests/test_apfs_utils.py` and `pmfleet/tests/test_darwin_pmcd_poller.py` (against `mock_pmproxy_darwin`).
   4. Delete `pmfleet/pmfleet/darwin_collector.py`.
   5. Replace placeholder PMIDs (`DARWIN:VM`, `DARWIN:CPU`, `DARWIN:IRQ`) in `pmfleet/pmfleet/fleet_collector.py:40-99` (`FLEET_METRIC_CATALOG`) with exact `78.x.y` / `511.x.y` PMIDs and `"macOS (N/A on Mach)"` for IRQ.

### 7.3 3-Way OS Adapter Registry (`pcp_catalog.py` & UIs)

1. **Exact `OS_VOCABULARY["darwin"]` (matching the 7 canonical keys in `pcp_catalog.py:12-37` + 3-way `vocabulary_for_os()`):**
   ```python
   "darwin": {
       "irq_label": "Thermal / Kernel Pressure (Mach N/A)",
       "irq_short": "Therm",
       "commit_label": "VM Swap + Compressor",
       "pool_nonpaged_label": "Wired RAM (Kernel)",
       "pool_paged_label": "Compressed RAM (XNU)",
       "handles_label": "Open Files (vfs.files)",
       "socket_source_label": "Darwin pcblist_n (Domain 154)",
   }
   ```
2. **`DARWIN_CATALOG_OVERRIDES` & `DARWIN_CATALOG_EXCLUDED` (`pcp_catalog.py:1665-1684`):** 3-way dispatch returning real `78:c:i` / `3:c:i` / `154:1:i` / `511:*` PMIDs and XNU/IOKit help text, excluding Windows Gate 2–6 metrics (`disk.fltmgr.*`, `etw.*`, `hyperv.*`, `iis.*`, `active_directory.*`, `sqlserver.*`) and Linux eBPF metrics.
3. **Exact macOS Rule & SLI Contracts (`pcp_catalog.py:599-1486`):**
   - Gate `WIN-TIMER` strictly to `os_name == "windows"`. Add `_apply_darwin_rule_wording()` so `FS-01` says `"Mounted APFS/HFS+ volume"`, `CPU-02` is skipped on Darwin (Mach has no IRQ ticks), and `MEM-02` is replaced by `MAC-MEM-01`/`MAC-MEM-02`.
   - **New Darwin Rules:**

   | Rule ID | Subsystem | Expression | Severity |
   | :--- | :--- | :--- | :--- |
   | `MAC-MEM-01` | Memory | `memory.pressure_level >= 4` (`CRIT`), `== 2` (`WARN`) | `WARN` / `CRIT` |
   | `MAC-MEM-02` | Memory | `delta(mem.compressor.thrashing_detected) > 0` (`memory.compressor_thrashing > 0`) | `CRIT` |
   | `MAC-THERM-01` | CPU | `cpu.thermal_pressure_level >= 3` (`CRIT`), `== 2` (`WARN`) | `WARN` / `CRIT` |
   | `MAC-FD-01` | Memory/VFS | `memory.handles_pct >= 90.0` (`CRIT`), `>= 80.0` (`WARN`) | `WARN` / `CRIT` |
   | `MAC-TCP-GATED` | Network | `"TCP_STATS_GATED" in platform.quirks` | `INFO` *(advisory only; never flips Lens 1 to `Degraded`)* |

   - **Exact 3-State Darwin SLI Formulas (`_apply_darwin_sli_semantics()`):**
     - **`SLI-A4` (CPU):** `cpu.core_p99_pct < 95.0` AND `cpu.runq_per_core < 2.0` AND `(cpu.thermal_pressure_level is None or cpu.thermal_pressure_level < 3)` (`None` if CPU unmeasured).
     - **`SLI-A5` (Memory & FDs):** `(memory.pressure_level < 4 if memory.pressure_level is not None else memory.avail_pct >= 5.0)` AND `memory.compressor_thrashing == 0` AND `(memory.handles_pct < 80.0 if memory.handles_pct is not None else True)`.
     - **`SLI-A6` (Storage):** `max_vol_pct < 90.0` AND `(disk.await_ms < 50.0 if (disk.await_ms is not None and disk.iops >= 10.0) else True)`.
     - **`SLI-A7` (Network):** `nics_up` (`all(i["up"] for i in active_nics)`) AND `(retrans_pct < 2.0 if retrans_pct is not None else (backoff_sockets == 0 if darwin_sockets_active else None))` AND `close_wait <= 50`. *(Honest behavior: on stock 7.1.x with `TCP_STATS_GATED` and no `darwin_sockets`, `SLI-A7` evaluates `None` / UNJUDGED; with `darwin_sockets` or `disable_access_to_stats=0`, `SLI-A7` evaluates `True`/`False`.)*
     - **`SLI-B1` (Completeness):** Gate `cpu.get("timer_ms", 0) > 0` strictly to `os_name == "windows"`; require `mem["handles"] > 0` (from `vfs.files.count`) and `mem["processes"] > 0` (from `kernel.all.nprocs`).
     - **`SLI-B2` (Culprit Attribution):** Top CPU/mem processes non-empty when `pmdadarwin_proc` is authorized, and sockets either attributed (`pid > 0`) or marked `unowned: True` (`pid == 0`).
     - **`SLI-B3` (Provenance Contract):** Evaluates `True` when `darwin_sockets` is active and `PROC_AUTH_DEGRADED` is absent; evaluates `None` (UNJUDGED, not false failure) on stock 7.1.x hosts where `darwin_sockets` is not yet installed.
4. **Web UI & Desktop Pill (`index.html`, `slo.html`, `app.py`):** Replace binary `osText(win, lin)` with 3-way `osText(win, lin, mac)` driven by `snap.platform.os`, rendering `"PCP Domain 78 + 3 + 154"`, `"PCP macOS Host & Per-Socket Health"`, and Darwin Band 4/5 subtitles.

### 7.4 `pmlogger`, `pmie` & Grafana (`pmhost/grafana/`)

1. **Unit-Safe [`pmlogger_archive.py`](file:///c:/Users/adm1xrw/Projects/External/pmhost/pmhost/pmlogger_archive.py):**
   - Pass `env["PCP_DERIVED_CONFIG"]` pointing to `darwin.conf` into `subprocess.Popen()`.
   - Inspect archive OS and metric units via `pminfo -a <archive> -d disk.dev.await` (or `pmrep -o csv` unit header row 2): if `disk.dev.await` has `nanosec` units, substitute macOS archive metrics (`darwin.pressure.{cpu.some,memory.full,io.full}`, `darwin.disk.all.await`, `filesys.full`, `network.tcp.retrans_pct`). Add `"disk.all.await" in h` to `_classify_column()` (`pmlogger_archive.py:200`). If an archive only logged raw ns `disk.dev.await` without `total_read_time`, classify storage intervals as `unknown` (never false `bad`).
2. **macOS `pmlogger` & `pmie` Configs (`pmhost/deploy/macos/`):**
   - `darwin.pmlogger.conf`: 10s mandatory core (`kernel.all.cpu.*`, `kernel.all.load`, `mem.physmem`, `mem.util.*`, `mem.pressure.*`, `mem.compressor.*`, `swap.*`, `disk.all.{read,write,total,total_read_time,total_write_time,read_retries,write_retries}`, `filesys.{full,capacity,used,mountdir,type}`, `network.interface.{in,out}.{bytes,drops,errors}`, `network.tcp.*`, `network.tcpconn.*`, `vfs.files.{count,max}`, `thermal.pressure.level`) + 30s advisory (`proc.runq.runnable`, `network.persocket.state`).
   - `darwin.pmie`: native `pmie` rules for XNU memory pressure, interval compressor thrashing (`delta(mem.compressor.thrashing_detected) > 0`), thermal pressure, APFS capacity, and FD exhaustion.
3. **Grafana (`pmhost/grafana/darwin_rules.py` & `darwin_dashboard.py`):** Mirror `linux_rules.py` / `linux_dashboard.py` with `instname=~"darwin|darwin_proc"` and explicit nanosecond scaling for `proc_psinfo_{utime,stime}` (Linux `pmdaproc` exports ms while `pmdadarwin_proc` exports ns, and `pmproxy`'s Prometheus `/metrics` endpoint preserves native units — preventing a `10^6x` scaling error).

---

## 8. macOS Six-Lens Holistic Posture Design (Lenses 2–6)

**Lens 1 (Runtime Health & Good-Minute SLOs)** is driven directly by live PCP telemetry in Sections 4–7. **Lenses 2–6** run locally on the 15-minute TTL inside [`pmhost/pmhost/posture_collector.py`](file:///c:/Users/adm1xrw/Projects/External/pmhost/pmhost/posture_collector.py) using stdlib `plistlib` and bounded (`shell=False`, fixed absolute binary paths, `timeout=2.0s`, injectable runner/plist-root for cross-platform unit tests) OS probes, then publish via [`posture_bridge.py`](file:///c:/Users/adm1xrw/Projects/External/pmhost/pmhost/posture_bridge.py) (after fixing `posture_bridge.py:99` to read `patch.get("reboot_pending")`). Any timed-out or failing probe returns `None` (unmeasured) rather than fabricating a pass.

| Lens | macOS Data Sources (Stdlib / PCP / OS Tools) | Deterministic State Rules & Precedence |
| :--- | :--- | :--- |
| **Lens 2: Software Currency** | Dynamic `eos_date` table in `OS_LIFECYCLE_CATALOG` computed via `(date.fromisoformat(eos_date) - date.today()).days`: `darwin-25` (macOS 26 Tahoe, `2028-11-30`), `darwin-24` (macOS 15 Sequoia, `2027-11-30`), `darwin-23` (macOS 14 Sonoma, `2026-11-30`), `darwin-22` (macOS 13 Ventura, `2025-11-30`, EOL), `darwin-21` (macOS 12 Monterey, `2024-11-30`, EOL). Read `kernel_release = snap["platform"]["kernel"]` (works for remote `-H`!) plus `/usr/bin/sw_vers` (`-productVersion`, `-buildVersion`, `-productVersionExtra` for Rapid Security Response). | `days_to_eos <= 0` -> `End of life`; `1..180` -> `Lagging`; `> 180` -> `Current`. Uncatalogued Darwin majors map to `Lagging` (`reason="uncatalogued_os_line"`) rather than silently defaulting to `390d` (`Current`) or passing unsupported `"UNKNOWN"` into `posture_bridge.py`'s 3-rung encoder. |
| **Lens 3: Patch & KEV Currency** | Stdlib `plistlib`: `/Library/Receipts/InstallHistory.plist` filtered strictly to Apple OS/security receipts (`processName == "softwareupdated"` OR any `packageIdentifiers` matching `com.apple.pkg.*` — ignoring third-party apps) for `patch_latency_days`; `/Library/Preferences/com.apple.SoftwareUpdate.plist` (`LastSuccessfulDate`, `RecommendedUpdates`) + staged update check (`/System/Volumes/Update/mnt1`); `/Library/Apple/System/Library/CoreServices/XProtect.bundle/Contents/Info.plist` (`CFBundleShortVersionString` & mtime -> `xprotect_age_days`); optional `posture_feed.json` CISA KEV lookup by `buildVersion`. Remove the silent `lat_days = 1.5` fallback at `posture_collector.py:641`. | Aligned with `posture_collector.py:404-412` (ASD Essential Eight): any open `kev_cves` OR `patch_latency_days > 30` OR `xprotect_age_days > 30` -> `Critically exposed`; `reboot_pending == True` OR `patch_latency_days > 14` -> `Exposed`; else `Patched` (or `Exposed` with `"patch_probe_unavailable"` if plist unreadable). |
| **Lens 4: Configuration Posture** | Fix `posture_collector.py:430,611` OS detection bug (never classify `darwin` as `"windows"`). Checks: `CFG-MAC-APFS-ENC` (`disk.apfs.volume.encrypted == 0` on data volume), `CFG-MAC-MAXFILES` (`vfs.files.util_pct >= 85%` or `>= 75%` / `maxfiles < 16384`), `CFG-MAC-SOMAXCONN` (`ipc.somaxconn < 512`), `CFG-MAC-LOWPOWER` (`/usr/bin/pmset -g` Low Power Mode enabled when `PMHOST_ROLE in ("server", "ci")`). *(Note: `disable_access_to_stats=1` is NOT penalized in Lens 4 — see Section 9.1.)* | `CFG-MAC-APFS-ENC` or `vfs.files.util_pct >= 85%` -> `Hazardous`; `CFG-MAC-SOMAXCONN`, `vfs.files.util_pct >= 75%`, `maxfiles < 16384`, or `CFG-MAC-LOWPOWER` (server/CI only) -> `Fragile`; else `Sound`. |
| **Lens 5: Security & Containment** | Tiered CIS macOS Level 1 checks: **CRITICAL** — SIP (`/usr/bin/csrutil status` contains `"enabled"`), FileVault (`/usr/bin/fdesetup status` contains `"FileVault is On"` or `disk.apfs.volume.encrypted == 1`); **MODERATE** — Gatekeeper (`/usr/sbin/spctl --status` contains `"assessments enabled"`), Application Layer Firewall (`plistlib` on `/Library/Preferences/com.apple.alf.plist`, `globalstate >= 1`), non-loopback `LISTEN` sockets outside `DARWIN_APPROVED_LISTEN_PORTS` (default excludes `22/ssh`, `5900/VNC`, `3283/ARD`, `5000,7000/AirPlay`; overrideable via `PMHOST_APPROVED_LISTEN_PORTS`); **ADVISORY** — MDM enrollment (`/usr/bin/profiles status -type enrollment`, recorded in `info`, never fails CI runners). Fix merge precedence bug at `posture_collector.py:668-673` (`max_severity`). | Any `CRITICAL` failure OR `>= 3` `MODERATE` failures -> `Weak`; `1..2` `MODERATE` failures -> `Baseline`; `0` failures -> `Hardened`. |
| **Lens 6: Observability Posture** | Single source of truth in `evaluate_observability_posture()` (consumed by `evaluate_holistic_verdict()` in `pcp_catalog.py:1748` without re-deriving). Evaluates `SLI-B1`, `pcp.status == "connected"`, `PROC_AUTH_DEGRADED`, `darwin_sockets` presence, `pmlogger` freshness (newest `.0` mtime `<= 300s` when `--archive-dir` configured), and `MODELLED` XNU PSI. Surfaces `TCP_STATS_GATED` as non-penalizing `INFO`. | `pmcd` unreachable OR `SLI-B1` failing OR `PROC_AUTH_DEGRADED` -> `Blind` (**forces Holistic Verdict = `Unknown`**); `MODELLED` PSI, missing `darwin_sockets`, or stale `pmlogger` -> `Partial` (`confidence_cap: Medium`). **Holistic Verdict rule for `Partial`:** a fully healthy v1 macOS host with `Lens 6 = Partial` earns Holistic Verdict **`Healthy` (capped at `Medium` confidence)** — `Partial` never falsely degrades a healthy host to `Watch` or `Unknown`. |

---

## 9. Security Boundary, `launchd` Supervision & Packaging

### 9.1 Network & Privacy Security Boundary

1. **Loopback-Lock BOTH `pmcd` AND `pmproxy` by Default:**
   - `pmcd.options`: `-i 127.0.0.1` (plus `local:` Unix socket).
   - `pmproxy.options`: `-i 127.0.0.1` — eliminates plaintext unauthenticated `0.0.0.0:44322` exposure and `?hostspec=` SSRF pivots on laptop Wi-Fi.
2. **Remote Access Policy:**
   - **Corporate Mac Laptops:** Keep zero inbound ports open; push Plane A/B/C heartbeats outbound via `FleetEdgeShipper` over HTTPS with HMAC/Bearer auth.
   - **Static Mac CI/Build Servers (Pull Mode):** Place `pmproxy` behind a TLS 1.3 + mTLS or Bearer-token reverse proxy (e.g., `caddy`/`nginx` bound to the management interface, or Tailscale/SSH tunnel), proxying to `127.0.0.1:44322`.
3. **Enterprise-Safe `net.inet.tcp.disable_access_to_stats` Policy:**
   - Apple defaults `disable_access_to_stats=1` to block unprivileged/App-Sandbox processes from side-channel TCP traffic inference.
   - `io.pmhost.tcpstats.plist` is **strictly opt-in** (never installed or bootstrapped by default in `.pkg`, `postinstall`, or `install-macos.sh`), documented solely for dedicated CI/build servers with explicit InfoSec approval. Corporate Macs rely on `darwin_sockets` (`pcblist_n`: `backoff`, `rtt`, `sendq`), which works with `disable_access_to_stats=1`.

### 9.2 `launchd` Plists, Multi-Prefix Discovery & `pmdajson` Permissions

- **3-Way PCP Prefix Discovery (`install-macos.sh` & `start-pcp-stack.sh`):** Source `/etc/pcp.conf` (official `.dmg`/`.pkg` -> `/var/log/pcp`, `/var/lib/pcp`) -> `/opt/homebrew/etc/pcp.conf` (Apple Silicon Homebrew) -> `/usr/local/etc/pcp.conf` (Intel Homebrew), resolving `$PCP_LOG_DIR`, `$PCP_VAR_DIR`, `$PCP_SYSCONF_DIR`, and `$PCP_BIN_DIR`.
- **Zero Shell Expansion in `launchd` XML:** `launchd` does not expand `$(hostname -s)` or `~`. `install-macos.sh` renders concrete absolute paths into installed plists, and `pmhost`'s `--archive-dir` auto-resolves `<parent>/<short_hostname>` if given `$PCP_LOG_DIR/pmlogger`.
- **`pmdajson` Permission Contract:** Run `com.pmhost.agent.plist` as LaunchDaemon `UserName=pcp`, `GroupName=pcp` (matching `io.pcp.pmlogger.plist:14-17`), writing atomic posture JSON to `$PCP_VAR_DIR/pmdas/json/pmhost_posture.json` (mode `0640`, configurable in `write_posture_json_atomic(..., mode=0o640)`), with `pmdajson` `config.json` + `metadata.json` provisioned by `install-macos.sh`.
- **Canonical Plist Specifications:**
  - `pmhost/deploy/macos/com.pmhost.agent.plist` (`root:wheel`, `0644`): `Label=com.pmhost.agent`, `UserName=pcp`, `GroupName=pcp`, `KeepAlive=true`, `ThrottleInterval=10`, `ProcessType=Background`, `EnvironmentVariables`: `PATH=/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin`, `PYTHONUNBUFFERED=1`, `PCP_DERIVED_CONFIG=<PCP_VAR_DIR>/config/derived/darwin.conf`, logs to `/Library/Logs/pmhost/pmhost.{stdout,stderr}.log` (dir `pcp:pcp`, mode `0750`).
  - `pmhost/deploy/macos/io.pmhost.tcpstats.plist` (**opt-in only**): `Label=io.pmhost.tcpstats`, `RunAtLoad=true`, `/usr/sbin/sysctl -w net.inet.tcp.disable_access_to_stats=0`.
  - Harden [`pmfleet/deploy/macos/com.pmfleet.agent.plist`](file:///c:/Users/adm1xrw/Projects/External/pmfleet/deploy/macos/com.pmfleet.agent.plist): replace `/Users/SHARED/pmfleet/app` and `/tmp/pmfleet.*.log` with `<INSTALL_PREFIX>/pmfleet` and `/Library/Logs/pmfleet/` (`0750`), wiring exact verified env vars: `PMFLEET_PMCD_INVENTORY`, `PMFLEET_PMCD_TARGETS`, `PMFLEET_PMPROXY`, `PMFLEET_TLS_CERT`, `PMFLEET_TLS_KEY`, `PMFLEET_TLS_CA_CERT`, `PMFLEET_RBAC_TOKEN`, and newly added `PMFLEET_HMAC_SECRET` (`pmfleet/pmfleet/web_server.py:431`).
- **Packaging (`pmhost/packaging/macos/` & `pmfleet/packaging/macos/`):** Homebrew formulas (`Formula/pmhost.rb`, `Formula/pmfleet.rb` depending on `python@3.12`) and `build-pkg.sh` (`pkgbuild` + `productbuild`) for MDM/Jamf rollout.

---

## 10. 3-Layer Cross-Platform Testing & Simulation Strategy

To validate macOS collector behavior on Windows/Linux development hosts and live Apple Silicon CI:

1. **CI Layer 1 — Live Apple Silicon CI & Golden Schema Gate (`.github/workflows/macos-ci.yml`):**
   - Triggers: `pull_request` on paths `pmhost/**`, `pmfleet/**`, `deploy/macos/**`, `darwin.conf`, plus `schedule: [{cron: '0 6 * * *'}]` and `workflow_dispatch`; `runs-on: macos-15` (ARM64).
   - Runs a 30s deterministic load (CPU burn, disk fsync, loopback TCP backpressure, memory allocation) against live PCP + `darwin.conf`, runs `pmhost`/`pmfleet` end-to-end checks, and enforces a **schema-drift gate** asserting exact equality of `(name, pmid, type, sem, units, indom)` tuples against checked-in `darwin_pminfo_schema.json`.
   - `scripts/capture_darwin_fixture.py` sanitizes runner PII (redacting `nodename`, LAN IPs, serials, `psargs`) and caps fixture size at `<= 256 KiB` (`darwin_pminfo_schema.json`, minimal `.meta`/`.0`/`.index` archive, and sanitized binary `pcblist_n` dump).
2. **CI Layer 2 — Physics-Parameterized `mock_pmproxy_darwin` (Every Windows/Linux PR, target runtime `< 2s`):**
   - Files: `pmhost/tests/mock_pmproxy_darwin.py` + `pmhost/tests/fixtures/darwin_pminfo_schema.json` (bootstrapped in W1 directly from verified `pcp/src/pmdas/{darwin,darwin_proc}/metrics.c` descriptors, then locked against Layer 1 live `macos-15` CI in W5; mirrored fixture helper in `pmfleet/tests/`).
   - **Exact HTTP Contract:**
     - `GET /pmapi/{context,metric,indom,fetch}` matching `PmcdPmapiClient` (`pmcd_client.py:390-506`), including dotted `pmid` strings (`"78.7.78"` vs `"511.0.1"`).
     - `POST /sim/scenario` `{"name": "stock_711_arm64" | "stock_711_x86_64" | "patched_72_arm64" | "pressure_storm"}` -> `200 {"ok": true, "scenario": str, "tick": 0}`.
     - `POST /sim/fault` `{"fault": "context_expired" | "pmcd_unreachable" | "tcp_stats_gated" | "proc_perm_denied" | "disk_await_ns_shadow" | "clear", "count": int}`.
     - `POST /sim/tick` `{"dt_sec": float, "steps": int}` — deterministic virtual-clock advance (zero `time.sleep()`).
   - **4 Scenarios:** `stock_711_arm64` (verifies Q1–Q6), `stock_711_x86_64` (regression guard proving `proc_cpu_scale == 1.0` on Intel), `patched_72_arm64` (verifies all quirks auto-retire + live Domain `154` `darwin_sockets`), and `pressure_storm` (sweeps XNU memory/compressor/thermal/IOKit pressure across `pmhost` SLOs, `pmfleet` TDigest ribbons, `MODELLED` badges, and `pmlogger_archive.py`).
3. **CI Layer 3 — Pure-C Cross-Platform `darwin_sockets` Parser Suite:**
   - Compiles `parse_pcblist_n(const void *buf, size_t len, socket_table_t *out)` with `gcc`/`clang` on Linux & Windows CI and runs unit + fuzz tests (truncated buffers, `xig_len=0`, IPv4/IPv6 dual-stack, `so_last_pid=0`, 256 `LISTEN` quota + 512 active cap) against captured macOS `pcblist_n` binary dumps on every commit.

---

## 11. Phased Implementation Roadmap (Waves W1–W5)

| Wave | Deliverables | Target Repo(s) | Closes Gap IDs | Exit Gate / Verification |
| :--- | :--- | :--- | :--- | :--- |
| **W1 — `darwin.conf` + `mock_pmproxy_darwin` + `pmhost` Core Parity** | Bundle `pmhost/deploy/macos/darwin.conf`; lazy `_COLLECTOR` in `web_server.py`/`slo_app.py`; `collector.py` Darwin `strict_pmcd=True` dispatch & Day-0 Setup Card; `resource.getrusage` self-RSS; vendored `darwin_quirks.py` (Q1–Q6); Darwin metrics, `mem.pressure.available`, `vfs.files.*`, `network.tcpconn.*`, active-NIC filter, APFS dedup, decoupled Plane C fetch in `pmcd_collector.py`; Bearer/mTLS + no-timeout-retry in `pmcd_client.py`; `/pmapi/metric` discovery & `"localmachine"` handling in `pcp_bridge.py`; `fleet_shipper.py` fixes (`pct`, `comm`, `rtt_ms`, `IOPlatformUUID`); `mock_pmproxy_darwin` + 4 scenario tests. | `pmhost` | `APP-GAP-01..08`, `APP-GAP-10` (plus runtime mitigations Q1–Q6 for `PCP-BUG-01..05, 12`) | All 4 `mock_pmproxy_darwin` scenarios pass on Windows/Linux CI: `SLI-A1..A6` & `SLI-B1` pass on all 4 scenarios; `SLI-A7` & `SLI-B2/B3` pass on `patched_72_arm64` and report honest `UNJUDGED` under `TCP_STATS_GATED` / no `darwin_sockets` on `stock_711_arm64`. |
| **W2 — 3-Way OS Catalog, Rules, UI, `pmfleet` Parity & Stub Retirement** | 3-way `OS_VOCABULARY["darwin"]` (7 canonical keys), `DARWIN_CATALOG_OVERRIDES`, `MAC-*` rules (`MAC-TCP-GATED`=`INFO`), Darwin SLI semantics (`_apply_darwin_sli_semantics`) in `pcp_catalog.py`; 3-way `osText()` in `index.html`, `slo.html`, `app.py`; `pmcd_fleet_poller.py` Darwin metrics, `darwin_quirks.py`, sleeping-host backoff, `in_flight` dedup, `pmproxy_url` LRU pool, global Tier 2 culprit budget (`<= 16`), 15m Plane C fetch, Bearer/mTLS; retire `pmfleet/darwin_collector.py` (`apfs_utils.py`, `__init__.py` v0.4.0, `FLEET_METRIC_CATALOG` real PMIDs). | `pmhost`, `pmfleet` | `APP-GAP-09`, `APP-GAP-12` | Playwright headless visual checks confirm zero Windows terminology on macOS target; `pmfleet` unit & 1,000-host sleeping-laptop stress test pass; `import pmfleet` and full test suite pass with `darwin_collector.py` deleted. |
| **W3 — Six-Lens macOS Posture, `pmlogger_archive.py` & Grafana** | Implement macOS Lenses 2–6 in `posture_collector.py` (`eos_date` macOS 12–26, `plistlib` SoftwareUpdate/XProtect/ALF, bounded `csrutil`/`fdesetup`/`spctl`/`profiles`, `DARWIN_APPROVED_LISTEN_PORTS`, merge precedence fix, Lens 6 single source of truth); fix `posture_bridge.py:99` (`reboot_pending`) + `0o640` mode; unit-safe `pmlogger_archive.py` (`"disk.all.await"` + ns rejection); add `darwin.pmlogger.conf`, `darwin.pmie`, `grafana/darwin_{rules,dashboard}.py`. | `pmhost`, `pmfleet` | `APP-GAP-11`, `APP-GAP-13` (archive/Grafana) | Unit tests across macOS 12–26 plist/subprocess fixtures + `pmdajson` round-trip into `pmfleet` App 3 Posture pass; `pmlogger_archive.py` ns-rejection and ms-replay tests pass. |
| **W4 — Upstream PCP PR 1 (`pmdadarwin`/`darwin_proc`/`darwin.conf`) & PR 2 (`darwin_sockets`)** | Submit PR 1 (`PCP-BUG-01..12`, `PCP-GAP-02` `src/derived/darwin.conf`, `PCP-GAP-04` `postinstall`, in-place updates to `pcp/INSTALL.md` Section 2 & `pmdadarwin.1`) and PR 2 (canonical Domain `154` `darwin_sockets` via `pcblist_n`, `LISTEN` quota, pure-C `parse_pcblist_n` + `qa/` tests) to `performancecopilot/pcp`. | `pcp` | `PCP-BUG-01..12`, `PCP-GAP-01..04` | Layer 3 C parser unit/fuzz suite passes on Linux/Windows; Layer 1 live `macos-15` ARM64 CI & clean-clone build/QA (`Section 5.3`) pass. |
| **W5 — Packaging, `launchd`, Security Hardening, Docs & Live macOS CI Gate** | Ship `pmhost/deploy/macos/{com.pmhost.agent.plist,io.pmhost.tcpstats.plist,install-macos.sh,start-pcp-stack.sh,status-pcp-stack.sh}` (loopback-locking both `pmcd` & `pmproxy`, 3-way `pcp.conf` discovery); harden `pmfleet/deploy/macos/com.pmfleet.agent.plist` (`PMFLEET_PMCD_INVENTORY`, `PMFLEET_TLS_KEY`, `PMFLEET_HMAC_SECRET`); add Homebrew formulas + `pkgbuild` scripts; enable `.github/workflows/macos-ci.yml` + schema-drift gate; audit & update existing `README.md`, `INSTALL.md`, `PMHOST_USER_GUIDE.md`, and `PMFLEET_USER_GUIDE.md` in place (`AGENTS.md` Rule 3). | `pmhost`, `pmfleet` | `APP-GAP-13` (packaging/docs) | Clean-clone install & live end-to-end test passes on GitHub Actions `macos-15` ARM64 runner; schema-drift gate active and passing. |

---

## Appendix A: Glossary & SLI Reference

| Term | Definition |
| :--- | :--- |
| **ALF** | macOS Application Layer Firewall (`/Library/Preferences/com.apple.alf.plist`). |
| **APFS** | Apple File System ( `/` and `/System/Volumes/Data` share one container volume group). |
| **ARD** | Apple Remote Desktop (TCP port `3283`). |
| **CISA KEV** | Cybersecurity and Infrastructure Security Agency Known Exploited Vulnerabilities catalog. |
| **DVFS** | Dynamic Voltage and Frequency Scaling (CPU clock reduction under thermal pressure). |
| **EOS / EOL** | End of Support / End of Life for an OS major line. |
| **EWMA** | Exponentially Weighted Moving Average (used for rolling `10s / 1m / 5m` pressure windows). |
| **FourCC** | 4-character sensor key identifier used by Apple's System Management Controller (SMC). |
| **G-test** | Log-likelihood ratio statistical test used by `pmfleet` to isolate shared fault domains (e.g., AZ, OS build, hardware SKU). |
| **Indom** | PCP Instance Domain (set of instances for a multi-instance metric such as per-CPU or per-disk). |
| **IOKit** | Apple's device-driver and hardware statistics framework (storage, APFS, power). |
| **Jetsam** | XNU's memory-pressure process terminator (macOS equivalent of Linux OOM killer). |
| **MDM** | Mobile Device Management (e.g., Jamf, Kandji) used to manage corporate macOS fleets. |
| **`pcblist_n`** | XNU `sysctl` (`net.inet.tcp.pcblist_n`) returning packed variable-length TCP Protocol Control Blocks, RTT, send/recv queues, and owning PIDs in one syscall. |
| **`pmDesc` / PMID** | PCP metric descriptor struct (`type`, `semantics`, `units`, `indom`) / Performance Metric Identifier (`domain:cluster:item`; Domain `511` = derived). |
| **PSI** | Linux Pressure Stall Information (`/proc/pressure/*`): `some` = at least one task stalled; `full` = all non-idle tasks stalled simultaneously. |
| **SIP** | macOS System Integrity Protection (kernel restriction blocking `task_for_pid()` on Apple-signed binaries even for `root`). |
| **TDigest** | Compact streaming quantile sketch merged associatively across fleet hosts in `pmfleet`. |
| **XNU** | The macOS hybrid kernel (Mach + BSD + IOKit). |
| **XProtect** | Built-in macOS antimalware signature bundle updated out-of-band by Apple. |
| **`SLI-A1..A7`** | Availability & Resilience SLIs: `A1` collector alive, `A2` telemetry freshness, `A3` collector RSS `< 256 MiB`, `A4` CPU/scheduler headroom, `A5` memory & FD headroom, `A6` storage latency & capacity, `A7` network interfaces, retransmissions & `CLOSE-WAIT`. |
| **`SLI-B1..B3`** | Functional Intent & Value SLIs: `B1` core domain completeness (CPU, memory, handles, processes), `B2` same-minute process/socket culprit attribution, `B3` telemetry provenance contract satisfied. |

---

## Appendix B: Complete Gap-to-Wave Traceability Matrix

| Gap ID | Summary | Runtime Mitigation (Stock 7.1.x) | Permanent Fix / Owner | Target Wave |
| :--- | :--- | :--- | :--- | :---: |
| `PCP-BUG-01` | `arm64` 41.67× `proc.psinfo.{utime,stime}` | `DarwinQuirkDetector` Q1 (`os.getpid()` / low-churn probe) | Upstream `pcp` PR 1 (`kinfo_proc.c:76`) | W1 -> W4 |
| `PCP-BUG-02` | `network.tcp.*` 32-vs-64-bit pointer bleed | `DarwinQuirkDetector` Q2 (carry-free upper-32 invariant) | Upstream `pcp` PR 1 (`darwin/metrics.c`, `tcp.c`) | W1 -> W4 |
| `PCP-BUG-03` | `swap.pagesin/out` alias `pageins/out` + 32-bit wrap | `DarwinQuirkDetector` Q5 (`pageins > 0` guard) | Upstream `pcp` PR 1 (`darwin/metrics.c`) | W1 -> W4 |
| `PCP-BUG-04` | `disk.dev.await` ns cumulative shadow + `disk.c:332` | `darwin.conf` `darwin.disk.*` + Q4 `pmDesc` router | Upstream `pcp` PR 1 (`darwin/disk.c`) | W1 -> W4 |
| `PCP-BUG-05` | `disable_access_to_stats=1` silent `0`s | `DarwinQuirkDetector` Q3 (`TCP_STATS_GATED` -> `None`) | Upstream `pcp` PR 1 (`PMDA_FETCH_NOVALUES`) + PR 2 `backoff` | W1 -> W4 |
| `PCP-BUG-06` | `network.interface.*` `PMDA_PMUNITS` arg order | Client-side unit normalization in `pmcd_collector.py` | Upstream `pcp` PR 1 (`darwin/metrics.c:497-525`) | W1 -> W4 |
| `PCP-BUG-07` | `darwin/cpu.c` 32-byte copy over 16-byte struct | — | Upstream `pcp` PR 1 (`darwin/cpu.c:42,65`) | W4 |
| `PCP-BUG-08` | `currestab` stale; `outrsts` reads `tcps_sndctrl` | Prefer `network.tcpconn.established` | Upstream `pcp` PR 1 (`darwin/tcp.c:46-62`) | W1 -> W4 |
| `PCP-BUG-09` | `filesys.full` div-by-zero `NaN`; stale APFS/fan indoms | Pseudo-mount filter in `pmcd_collector.py` | Upstream `pcp` PR 1 (`filesys.c`, `pmda.c`) | W1 -> W4 |
| `PCP-BUG-10` | `smc.c:231` `memset` + `power.c:157` `NULL` dict | Rely on `thermal.pressure.*` (`NG2`) | Upstream `pcp` PR 1 (`smc.c`, `power.c`) | W4 |
| `PCP-BUG-11` | `darwin_proc` `indomtab` OOB, QoS units, O(N*M) FD scan | — | Upstream `pcp` PR 1 (`darwin_proc/{pmda,kinfo_proc}.c`) | W4 |
| `PCP-BUG-12` | `darwin_proc` `seteuid(432)` `EPERM` + `contexts.c:76` | `DarwinQuirkDetector` Q6 (`PROC_AUTH_DEGRADED`) | Upstream `pcp` PR 1 (`euid=0` refresh + `contexts.c:76`) | W1 -> W4 |
| `PCP-GAP-01` | Missing `darwin_sockets` (Domain `154`) | `network.tcpconn.*` aggregate counts; honest `SLI-B3=None` | Upstream `pcp` PR 2 (`src/pmdas/darwin_sockets`) | W1 -> W4 |
| `PCP-GAP-02` | Missing `darwin.conf` derived config | Bundled `pmhost/deploy/macos/darwin.conf` | Upstream `pcp` PR 1 (`src/derived/darwin.conf`) | W1 -> W4 |
| `PCP-GAP-03` | Missing Mach IRQ / `avactive` / `interface.up` / `readonly` | `darwin.conf` + adapter heuristics; rest deferred (`NG8`) | `pmhost`/`pmfleet` adapters + `NG8` | W1–W2 |
| `PCP-GAP-04` | `postinstall` skips `pmlogger` & `pmie` bootstrap | `install-macos.sh` bootstraps both | Upstream `pcp` PR 1 (`build/mac/postinstall`) | W4–W5 |
| `APP-GAP-01..08, 10` | `pmhost` startup, Day-0 UX, RSS, CPU/Mem/Handles/Disk/Net, `pcp_bridge`, `fleet_shipper`, Bearer/mTLS | — | `pmhost` Wave W1 | W1 |
| `APP-GAP-09, 12` | 3-way OS catalog/rules/UI, `pmfleet` scale/Tier 2/Plane C, retire `darwin_collector.py` | — | `pmhost` & `pmfleet` Wave W2 | W2 |
| `APP-GAP-11, 13` | Six-Lens macOS Posture, `pmlogger_archive.py`, Grafana, `launchd`, Homebrew/`.pkg`, CI & docs | — | `pmhost` & `pmfleet` Waves W3 & W5 | W3, W5 |
