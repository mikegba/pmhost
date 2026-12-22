# Native `pmcd` Metric Acquisition via `pmproxy` PMAPI (`pmhost` + `pmfleet` Hierarchy)

*   **Author:** Mike Gigante
*   **Status:** Reviewed & Approved (Goldfish Reconciled)
*   **Date:** 2026-12-22

---

## 1. Goal & User Decisions

Make PCP `pmcd` (local or remote, via `pmproxy`'s HTTP/HTTPS PMAPI `/pmapi/context?hostspec=...`, `/pmapi/metric`, `/pmapi/indom`, `/pmapi/fetch`) the primary telemetry acquisition path for both `pmhost` and `pmfleet`:

1. **Transport (Confirmed):** Speak `pmproxy` HTTP/HTTPS PMAPI (`/pmapi/context`, `/pmapi/metric`, `/pmapi/indom`, `/pmapi/fetch`) using Python 3.12+ standard library `http.client` with persistent keep-alive connections (never sending `Connection: close`, avoiding upstream PCP 7.1.1 chunked-response truncation). A single local or gateway `pmproxy` (`http://127.0.0.1:44322`) proxies native TCP `44321` contexts to any local or remote Windows, Linux, or macOS `pmcd`.
2. **`pmhost` `pmcd`-First Acquisition (Confirmed):** Default to `pmcd` (`127.0.0.1:44321` or remote `-H` / `--pmcd-host <host[:port]>` like `pminfo -f -h <host>`). Fall back to the native local OS collector (`WindowsHostTelemetryCollector` / `LinuxHostTelemetryCollector`) **only when targeting localhost** and `pmcd`/`pmproxy` is unreachable (disabled when `--strict-pmcd` is passed). Remote targets NEVER fall back to local OS counters.
3. **`pmfleet` Multi-Target `pmcd` & Aggregator Hierarchy (Confirmed):** Poll a configured set of direct host `pmcd`s (`--pmcd-targets` / `--pmcd-inventory`) AND hierarchical aggregator nodes (`kind: "pmcd_host" | "pmcd_aggregator" | "pmfleet_relay"`). Whenever real targets (or `--no-seed`) are configured, automatically disable the 48-host synthetic demo fleet and pre-register configured targets in `FleetRegistry` so unreachable targets surface honestly as `DARK`/`STALE` (`Contracts F1/F2/F5`).

---

## 2. Non-Goals

- **NG1:** Adding third-party Python runtime dependencies (`requests`, `urllib3`, `pcp-python` C bindings remain unnecessary; 100% stdlib).
- **NG2:** Breaking existing `WindowsHostTelemetryCollector`, `LinuxHostTelemetryCollector`, or default zero-flag `pmfleet` demo tests.
- **NG3:** Falling back to local OS metrics when `--pmcd-host` points at a remote host or `--strict-pmcd` is set.

---

## 3. Architecture & Module Contracts

### 3.1 `pmhost/pmcd_client.py` (and equivalent `pmfleet/pmcd_client.py`) — Hardened PMAPI Client
- **`validate_hostspec(hostspec: str) -> str`:**
  - Rejects empty strings, whitespace, control chars, URL/query delimiters (`?`, `#`, `&`, `/`, `\`), and SSRF-blocked addresses (`169.254.0.0/16`, `fe80::/10`, `0.0.0.0`, `::`, `metadata.google.internal`, integer/IPv6-mapped metadata IPs via DNS-first `socket.getaddrinfo` + `ipaddress`).
- **`PmcdPmapiClient(pmproxy_url, hostspec, *, timeout_sec=1.5, ssl_context=None, polltimeout=60)`:**
  - Intentionally vendored as a lean, zero-dependency stdlib module in both `pmhost/pmcd_client.py` and `pmfleet/pmcd_client.py` to preserve strict standalone repo isolation.
  - Validates `pmproxy_url` via DNS-first IP-pinned SSRF guard (`http`/`https` only) and `hostspec` via `validate_hostspec` (syntactic injection block + literal/resolved SSRF check; server-side `pmproxy.conf` ACLs enforce final remote DNS boundaries).
  - Maintains a single reusable `http.client.HTTPConnection` / `_PinnedHTTPSConnection` (keep-alive, never `Connection: close`) protected by a per-client `threading.Lock`, with explicit `close()` releasing the socket and dropping context state cleanly.
  - `discover_metrics(candidate_names)` probes `/pmapi/metric?context=<id>&names=...` once per context to discover which metrics actually exist on the target OS (`pmdawindows` vs `pmdalinux` vs `pmdadarwin`), caching `(sem, units, indom, type)` and fetching ONLY available metrics in steady state (zero `PM_ERR_PMID` noise).
  - `get_indom(indom)` calls `/pmapi/indom?context=<id>&indom=<indom>` (60s TTL cache) mapping instance IDs to external names.
  - `fetch(names)` calls `/pmapi/fetch?context=<id>&names=...` (`<= 2 MiB` response cap), automatically renewing expired contexts once on HTTP `400`/`404`/`410` or reconnectable socket errors.
  - Unit & rate helpers:
    - `scale_time_to_seconds(val, units)` (`nanosec`, `microsec`, `millisec`, `sec`)
    - `scale_space_to_bytes(val, units)` (`byte`, `Kbyte`, `Mbyte`, `Gbyte`)
    - `CounterRateTracker`: tracks `(prev_val, prev_ts)` per `(metric, instance)`, handles 32-bit unsigned counter wrap (`prev > 2**31` & `cur < prev` -> `cur + 2**32 - prev`), and returns `None` on first sample, non-positive `dt`, or reboot/reset (never fabricating `0.0`).

### 3.2 `pmhost/pmcd_collector.py` — `pmcd`-First Collector with Localhost Fallback
- **`PmcdHostTelemetryCollector(HostTelemetryCollector)`:**
  - Constructor: `(pmcd_host="127.0.0.1:44321", pmproxy_url="http://127.0.0.1:44322", strict_pmcd=False, fallback_collector=None, ssl_context=None, history_len=3600, state_path=None, clock=None)`.
  - `is_localhost_hostspec(hostspec)`: returns `True` only for `localhost`, `127.0.0.1`, `::1`, or `local:` (with optional `:port`).
  - Executes **one batched `/pmapi/fetch` per 1.0s tick** covering CPU (`kernel.all.cpu.*`, `kernel.percpu.cpu.*`, `kernel.all.load`, `kernel.all.runnable`, `kernel.all.pswitch`, `kernel.all.syscalls`), PSI (`kernel.all.pressure.*.avg`), Memory (`hinv.physmem`, `mem.util.*`, `mem.available`), Disk (`disk.all.*`, `disk.dev.*`, `filesys.{full,capacity,used}`), Network (`network.interface.*`, `network.tcp.*`, `network.persocket.*`), Identity (`hinv.ncpu`, `kernel.uname.{sysname,release,nodename}`), and Processes (`process.psinfo.*`/`proc.psinfo.*` sampled at reduced cadence or top-N bounded to keep payload small).
  - Auto-detects target OS from `kernel.uname.sysname` (`Windows` $\to$ `windows`, `Linux` $\to$ `linux`, `Darwin` $\to$ `darwin`), dynamically exposing target OS in `platform_info()["os"]` and `platform_info()["telemetry_source"] = "pmcd"`.
  - **Non-Blocking Off-Thread Fetch:** A dedicated daemon thread (`pmhost-pmcd-fetcher`, `timeout_sec=1.5`, failure backoff up to `10s`) runs batched `/pmapi/fetch` polls and atomically publishes the latest parsed bundle (`_latest_bundle`) so the `1.0s` collector tick loop reads in $O(1)$ (< 0.1ms) and never stalls even if `pmproxy` blackholes traffic.
  - **Fallback Policy:**
    - If `pmcd` fetch succeeds: serves live `pmcd` metrics (`telemetry_source = "pmcd"`).
    - If `pmcd` is unreachable AND `is_localhost_hostspec(pmcd_host)` AND `not strict_pmcd` AND `fallback_collector` is attached: cleanly delegates to `fallback_collector` (`telemetry_source = "local_fallback"`) while the background fetcher retries `pmcd` on backoff.
    - If `pmcd` is unreachable AND (`not is_localhost_hostspec` OR `strict_pmcd`): returns empty/unmeasured (`None`) samples so SLIs/SLOs evaluate honestly as `UNKNOWN` (`telemetry_source = "pmcd_unreachable"`).
- **CLI Flags (`pmhost/web_server.py`, `pmhost/slo_app.py`):**
  - `-H` / `--pmcd-host` (env `PMHOST_PMCD_HOST`, default `127.0.0.1:44321`)
  - `--pmproxy-url` (env `PMHOST_PMPROXY`, default `http://127.0.0.1:44322`)
  - `--strict-pmcd` (env `PMHOST_STRICT_PMCD`)
  - `--no-pmcd` (explicitly bypass `pmcd` and run local OS collector directly)

### 3.3 `pmfleet/pmcd_fleet_poller.py` — Multi-Host `pmcd` & Aggregator Hierarchy Poller
- **Inventory Schema (`pmfleet.inventory.v1`, `<= 1 MiB` JSON file via `--pmcd-inventory` or comma list via `--pmcd-targets`):**
  - Each target entry supports:
    - `host_id` (sanitized string), `kind` (`"pmcd_host"` | `"pmcd_aggregator"` | `"pmfleet_relay"`), `pmcd_host` (`host[:port]`), `pmproxy_url` (defaults to `--pmproxy-url`), `url` (for `pmfleet_relay`), `role`, `region`, `az`, `rack`, `parent_aggregator`, `metrics_prefix` (optional prefix for multi-host aggregator PMDAs).
- **`PmcdFleetPoller`:**
  - Pre-registers all configured targets in `FleetRegistry` and `CohortBitmapIndex` at startup (with `last_sample_ts = 0.0` so unreachable targets surface honestly as `DARK` until their first valid fetch!).
  - Polls targets concurrently via bounded `concurrent.futures.ThreadPoolExecutor(max_workers=min(32, max(2, len(targets))))` off the HTTP serving thread (`timeout_sec=1.5`), guarded per-target by `EdgeNodeCircuitBreaker(failure_threshold=2, cooldown_sec=30.0)` so blackholed targets trip rapidly and free worker threads.
  - **`pmcd_host` polling:** Fetches compact Plane A host metrics via `PmcdPmapiClient`, computes counter rates (`cpu.busy_pct`, `storage.await_ms`, `tcp.retrans_pct`), evaluates `SLI-A4..A7`, and calls `collector.ingest_edge_heartbeat(...)`.
  - **`pmcd_aggregator` polling:** Represents a regional/tier PCP gateway or aggregator host: expands any configured `children` downstream `pmcd_host` targets through that aggregator's `pmproxy_url` (standard PCP gateway hierarchy) AND polls the aggregator `pmcd` itself (plus optional instance-domain child metrics when `metrics_prefix` is configured), tagging each child with `parent_aggregator=target.host_id`.
  - **`pmfleet_relay` polling:** Fetches `<relay_url>/api/fleet/summary` (SSRF-guarded, optional `ssl_context` and `rbac_token`, `<= 2 MiB` cap) and folds child host states into the parent coordinator's `FleetRegistry` using strict namespace isolation (`<relay_id>:<child_host_id>` unless explicitly listed in `allowed_child_hosts`) and global ancestor cycle rejection.
- **Auto-Disable Synthetic Seeding (`FleetTelemetryCollector`):**
  - Add `seed_demo_fleet: bool = True` to `FleetTelemetryCollector.__init__`.
  - In `pmfleet/web_server.py`: add `--pmcd-targets`, `--pmcd-inventory`, `--pmproxy-url`, `--no-seed`. Whenever `--pmcd-targets`, `--pmcd-inventory`, or `--no-seed` is passed, initialize `FleetTelemetryCollector(seed_demo_fleet=False)` and attach `PmcdFleetPoller`!

---

## 4. Verification Plan

1. **Unit Tests (`pmhost/tests/test_pmcd_collector.py`, `pmfleet/tests/test_pmcd_fleet_poller.py`):**
   - Mocked HTTP PMAPI server testing context open, expired-context renewal (`410` -> re-open), unit scaling (`microsec` vs `millisec`, `Kbyte` vs `Mbyte`), counter rate deltas & counter wrap/reset (`None`), remote OS auto-detection (`Windows` vs `Linux` vs `Darwin`), localhost fallback vs `--strict-pmcd` vs remote non-fallback, SSRF/hostspec injection rejection, `pmcd_host` / `pmcd_aggregator` / `pmfleet_relay` hierarchy ingestion, and auto-disabled seeding (`DARK` accounting on unreachable target).
2. **Live Integration Test against Running Windows `pmcd` (`127.0.0.1:44321`) + `pmproxy` (`127.0.0.1:44322`):**
   - Verify `PmcdHostTelemetryCollector` fetches live Windows metrics through `pmproxy` with `telemetry_source == "pmcd"`.
   - Verify `PmcdFleetPoller` polls live `127.0.0.1:44321` into `FleetTelemetryCollector(seed_demo_fleet=False)` and reports `n_expected == 1`, `n_fresh == 1`, real CPU/mem/filesys values!
3. **Full Regression & Playwright E2E Suites:**
   - `pmhost`: `pytest -q` + `python tests/validate_dashboards.py`
   - `pmfleet`: `pytest -q` + `python tests/validate_fleet_ui.py`
