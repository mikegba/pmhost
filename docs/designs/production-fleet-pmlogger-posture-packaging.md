# Production Multi-Host Fleet Shipping, 28-Day `pmlogger` SLO Horizon, Real Plane C Posture Feeds, Windows PCP Verification & TLS/Packaging Uplift (`pmhost` + `pmfleet` + `pcp`)

*   **Author:** Mike Gigante
*   **Status:** Reviewed & Approved (Phase 0 Goldfish Reconciled)
*   **Date:** 2026-12-21

--------------------------------------------------------------------------------

## Overview

With the core single-host (`pmhost`), tri-OS fleet (`pmfleet`), Six-Lens holistic health, and Cross-Surface Persona UX (`W1`–`W5`) foundations merged to `main`, this specification defines the five-track productionization program:

1. **Track 1 (`T1`) — Live Multi-Host `pmhost` $\to$ `pmfleet` Authenticated Shipping & Local Multi-Host Harness:** Equip `pmhost` with a non-blocking, HMAC-SHA256 / TLS / mTLS outbound edge shipper (`pmhost/fleet_shipper.py`, CLI flags `--pmfleet-url`, `--pmfleet-hmac-secret`, `--pmfleet-host-id`, `--pmfleet-role`, `--pmfleet-az`, `--pmfleet-rack`, `--pmfleet-interval`) posting Plane A/B/C heartbeats to `pmfleet` (`POST /api/fleet/ingest`), plus a zero-dependency stdlib multi-host integration harness (`pmfleet/tests/test_live_edge_shipping.py`) spawning live `pmhost` and `pmfleet` instances (no Docker Compose or VictoriaMetrics required).
2. **Track 2 (`T2`) — 28-Day Historical SLO Horizon via PCP `pmlogger` Archives (No VictoriaMetrics):** Implement `pmhost/pmlogger_archive.py` (`--archive-dir` / `PMHOST_PMLOGGER_DIR`) to compute 28-day (`40,320`-minute) Good-Minute SLO compliance, `unknown_pct`, remaining error budget (`201.6m` at `99.50%`), and multi-window burn rates directly from PCP `pmlogger` archives using streaming line-by-line `pmrep -o csv` output parsing (`subprocess.run(..., shell=False)` with `--` flag termination and TOCTOU-safe archive checks; gracefully returns `source: "unavailable"` when `pmrep` or archive dir is absent). Surface the 28-day horizon alongside the 24-hour in-memory window in `/api/stats` (`slo.horizon_28d`) and OS-agnostic HTML in `pmhost /slo`.
3. **Track 3 (`T3`) — Real `Plane C` Posture & Cross-Layer Feed Integrations:** Keep edge `pmhost` lightweight (no direct internet fetches from edge hosts); centralize opt-in CISA KEV catalog sync (`sync_cisa_kev_catalog` with Windows `PermissionError` atomic-replace retry loop) on `pmfleet` (`pmfleet/kev_catalog.py`), while extending `pmhost/posture_collector.py` and `pmfleet/darwin_collector.py` with bounded, read-only local OS posture checks (Windows registry/hotfix/UAC, Linux `dpkg`/`rpm` mtime, `/proc/sys` CIS controls, cgroup v2 `cpu.stat`, macOS `sw_vers`, and strictly flat-schema sanitized `PMHOST_INFRA_META_PATH` cross-layer metadata).
4. **Track 4 (`T4`) — Upstream PCP & Windows MinGW Ecosystem Track:** Audit all 6 Windows `pmchart` view files in `pcp/src/pmchart/views/Windows*` against `pcp/src/pmdas/windows/pmns` and the live Windows `pmcd` daemon to eliminate unknown-metric errors (such as `kernel.all.syscall` vs `kernel.all.syscalls`), install/sync verified views into MSYS2 `var/lib/pcp/config/pmchart/`, verify both upstream PCP issue reproductions in `pmhost/docs/UPSTREAM_PCP_ISSUES.md`, and stage ready-to-file upstream issue templates (never filing public issues on `performancecopilot/pcp` without explicit user sign-off).
5. **Track 5 (`T5`) — Packaging, TLS/mTLS & Release Engineering (`v0.2.0`):**
   - Add PEP 621 `pyproject.toml` (zero third-party runtime dependencies, console entrypoints `pmhost`, `pmhost-slo`, `pmhost-pill`, `pmfleet`, version `0.2.0`) to both `pmhost` and `pmfleet`, and verify clean isolated wheel builds.
   - Add native stdlib TLS 1.2+ & optional mutual TLS (`--tls-cert`, `--tls-key`, `--tls-ca-cert`) to `pmfleet/web_server.py` (`ssl.SSLContext`, `TLSVersion.TLSv1_2`, `CERT_REQUIRED` when CA provided) and matching client TLS/mTLS options (`--pmfleet-ca-cert`, `--pmfleet-client-cert`, `--pmfleet-client-key`) in `pmhost/fleet_shipper.py` and `pmfleet/edge_bridge.py`.
   - Add OS service deployment manifests for `pmfleet` (`deploy/windows/Register-PmfleetTask.ps1`, `deploy/linux/pmfleet.service`, `deploy/macos/com.pmfleet.agent.plist`, `deploy/README.md`) and update canonical READMEs and clean-clone installation docs in both repositories.

---

## Non-Goals

*   **NG1:** Introducing VictoriaMetrics or Prometheus as a runtime dependency for 28-day SLO history (`pmlogger` archives + local SQLite/JSON state only).
*   **NG2:** Adding third-party PyPI runtime dependencies to `pmhost` or `pmfleet` (all production code remains Python 3.12+ standard library only).
*   **NG3:** Filing public GitHub issues or PRs against upstream `performancecopilot/pcp` automatically without explicit user confirmation on the final draft.
*   **NG4:** Performing unbounded network calls inside the 1.0s telemetry hot loop (all posture sync, archive reads, and fleet shipping run off-thread with bounded timeouts and fail-open/safe-degrade semantics).

---

## Technical Architecture & Contracts

### Track 1 (`T1`): Live `pmhost` $\to$ `pmfleet` Edge Shipper (`pmhost/fleet_shipper.py`)
- **Contract:** `FleetEdgeShipper` runs on a dedicated daemon thread (`interval_sec=5.0` default, configurable via `--pmfleet-interval`), pulling the latest non-sampling snapshot from `collector.view_snapshot(window_sec=60)`, formatting the compact Plane A/B/C JSON payload (`<= 32 KiB`, well under `pmfleet`'s `256 KiB` cap), and posting to `POST <pmfleet_url>/api/fleet/ingest`.
- **Payload Shape:**
  ```json
  {
    "host_id": "win-workstation-01",
    "machine_id": "<stable OS machine-id>",
    "hostname": "<hostname>",
    "os_kind": "windows | linux | darwin",
    "boot_id": "<boot_id>",
    "role": "workstation",
    "az": "local-az1",
    "rack": "R01",
    "pmhost_url": "http://127.0.0.1:8765",
    "psi_native": false,
    "metrics": { "cpu.busy_pct": 12.4, "cpu.irq_max_pct": 1.2, "cpu.runq_per_core": 0.3, "cpu.steal_pct": 0.0, "psi.mem_full_pct": 0.0, "mem.avail_pct": 48.2, "storage.await_ms": 2.1, "storage.util_pct": 8.0, "filesys.full_pct": 64.0, "tcp.retrans_pct": 0.0, "tcp.srtt_ms": 4.2, "socket.close_wait": 0 },
    "slis": { "SLI-A4": true, "SLI-A5": true, "SLI-A6": true, "SLI-A7": true },
    "provenance": { "psi": "synthesized: ..." },
    "posture": { "schema": "pmhost.plane_c.v1", "lenses": {...}, "software": {...}, "patch": {...}, "config": {...}, "security": {...}, "observability": {...} },
    "culprit_envelope": { "severity": "WARNING", "primary_domain": "cpu", "top_processes": [...], "top_sockets": [...] }
  }
  ```
- **Security & Resilience:**
  - Resolves destination hostname to IP first via `socket.getaddrinfo` and validates via `ipaddress` (blocking link-local `169.254.0.0/16` / `fe80::/10`, unspecified `0.0.0.0`/`::`, multicast, and `metadata.google.internal` against DNS rebinding and SSRF).
  - Signs `<timestamp>.<raw_body>` with HMAC-SHA256 (`X-PMFleet-Timestamp`, `X-PMFleet-Signature`) when `--pmfleet-hmac-secret` / `PMHOST_PMFLEET_HMAC_SECRET` is configured (optional when mTLS is deployed); server rejects timestamps with `abs(now - ts) > 300s` and rejects `Content-Length > 256 KiB` with `413 Payload Too Large` before reading the body.
  - Supports TLS/mTLS (`ssl.SSLContext` with `--pmfleet-ca-cert`, `--pmfleet-client-cert`, `--pmfleet-client-key`, `minimum_version = ssl.TLSVersion.TLSv1_2`, `check_hostname = True`, POSIX `<= 0o600` private-key check).
  - Backoff on consecutive failures (capped exponential backoff up to `60s`), never crashing or blocking `pmhost`'s 1.0s sampling loop.
  - Update signatures of `FleetRegistry.ingest_edge_heartbeat` and `FleetTelemetryCollector.ingest_edge_heartbeat` to accept optional `role`, `az`, `rack`, `pmhost_url`, `infra_meta`, and `culprit_envelope` kwargs, and extract/sanitize them in `pmfleet/web_server.py` `do_POST /api/fleet/ingest`.

### Track 2 (`T2`): 28-Day Historical SLO Horizon via PCP `pmlogger` Archives (`pmhost/pmlogger_archive.py`)
- **Discovery, Streaming & Security:**
  - Accepts `--archive-dir <path>` or `PMHOST_PMLOGGER_DIR`. Strictly validates archive paths via `Path.resolve()` + post-open realpath verification ensuring every archive file lies inside `archive_dir` (blocking symlink TOCTOU escape and leading `-` flag injection).
  - Invokes `pmrep` (if present on `PATH`) strictly with `subprocess.Popen([pmrep_bin, "-o", "csv", "-t", "60sec", "-a", str(archive_base), "--", ...], shell=False)` and streams CSV lines via `for line in proc.stdout:` with $O(1)$ memory counters (never buffering 40,320 rows in memory).
  - Exposes `stream_parse_pmrep_csv(line_iter, ...)` so tests can feed synthetic 28-day CSV streams directly without duplicating logic.
  - Any HTML/JS added to `pmhost/ui/slo.html` Band 1 for the 28-day horizon remains 100% OS-agnostic (zero Windows-only vocabulary).
- **Honest 28-Day SLO Math (`40,320` minutes):**
  - Evaluates each 60-second archive sample against the canonical Good-Minute thresholds (`cpu.pressure`/`cpu.busy_pct`, `mem.pressure`/`mem.commit_pct`, `io.pressure`/`disk.await_ms`, `filesys.full_pct`, `tcp.retrans_pct`).
  - Preserves 3-state semantics (`good`, `bad`, `unknown`): missing minutes across the `40,320`-minute (`28d`) horizon count as `unknown` (never counted good!).
  - Computes:
    - `horizon_min: 40320`
    - `judged_minutes`, `good_minutes`, `bad_minutes`, `unknown_minutes`
    - `compliance_pct` (`good / judged * 100`, or `None` if `judged == 0`)
    - `unknown_pct` (`unknown / 40320 * 100`)
    - `budget_total_min: 201.6` (`0.5%` of `40,320m`), `budget_left_min: max(0.0, 201.6 - bad_minutes)`
    - `source`: `"pmlogger_archive"` (with archive count & time span) or `"unavailable"` when no archive dir is configured.
  - Cached off the 1.0s hot path (`ttl_sec=300.0`) and attached to `snapshot["slo"]["horizon_28d"]`, surfaced as a concise `28d pmlogger Archive Horizon` strip in `pmhost /slo` Band 1 (never overwriting the live `24h` in-memory figures!).

### Track 3 (`T3`): Real `Plane C` Posture & Cross-Layer Feed Integrations
- **Centralized KEV Catalog Sync on `pmfleet` (`pmfleet/kev_catalog.py`):**
  - `sync_cisa_kev_catalog(cache_path, timeout_sec=10.0)`: Explicit opt-in control-plane helper fetching CISA KEV JSON strictly from `https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json`, capping download size (`<= 10 MiB`), validating JSON schema, and atomically writing a compact CVE index (`<= 512 KiB`) with a 3-retry `PermissionError` backoff loop for Windows AV locks. `pmfleet` matches incoming edge host CVEs/versions against the cached catalog centrally so edge hosts never hit `cisa.gov`.
- **`pmhost/posture_collector.py` (Lightweight Local Read-Only Checks):**
  - `_collect_os_package_currency(os_name)`: Safe read-only local checks (`timeout=3.0s`, `shell=False`): Windows Update install timestamp + CBS `RebootPending`; Linux `/var/lib/apt/periodic/update-success-stamp` / `/var/lib/dpkg/status` / `/var/lib/rpm/rpmdb.sqlite` mtime + `/run/reboot-required` + `/proc/self/maps` deleted `.so`.
  - `_collect_cis_and_cgroup_controls(os_name)`: Linux `/proc/sys/kernel/randomize_va_space` (`== 2`), `/proc/sys/fs/protected_symlinks` (`== 1`), `/proc/sys/net/ipv4/ip_forward`, cgroup v2 `/sys/fs/cgroup/cpu.stat` (`nr_periods`, `nr_throttled`, `throttled_usec` with delta throttling %); Windows read-only UAC (`EnableLUA == 1`) & Firewall/Defender registry flags.
  - `load_infra_metadata(meta_path)` (`PMHOST_INFRA_META_PATH`, `<= 16 KiB` JSON): Enforces strict flat primitive schema (no nested dicts/lists allowed), type-checks primitives, and strips HTML tags & control characters before attaching `vm_uuid`, `esxi_host`, `esxi_cpu_ready_pct`, `k8s_cluster`, `k8s_cgroup_throttled_pct`.
- **`pmfleet/darwin_collector.py`:**
  - Add `collect_darwin_posture_envelope()` parsing `sw_vers` / `platform.mac_ver()` against `OS_LIFECYCLE_CATALOG` for macOS Plane C parity.

### Track 4 (`T4`): Upstream PCP & Windows MinGW Ecosystem Verification
- Verify every metric referenced in all 6 `pcp/src/pmchart/views/Windows*` files against `pcp/src/pmdas/windows/pmns` and the live Windows `pmcd` (`127.0.0.1:44321`).
- Fix any invalid metric names or missing views, sync the verified view files into `C:\Users\adm1xrw\msys64\mingw64\var\lib\pcp\config\pmchart\`, and verify `pmchart` view parsing.
- Verify the two upstream PCP issue repros documented in `pmhost/docs/UPSTREAM_PCP_ISSUES.md` and stage a clean `docs/UPSTREAM_PCP_SUBMISSION_CHECKLIST.md` with exact `gh issue create` commands (keeping public submission gated on user confirmation).

### Track 5 (`T5`): Packaging, TLS/mTLS & Release Engineering (`v0.2.0`)
- **`pyproject.toml` in both `pmhost` and `pmfleet`:**
  - PEP 621 metadata (`version = "0.2.0"`), `requires-python = ">=3.12"`, `dependencies = []`, `[project.optional-dependencies]` (`dev = ["pytest", "playwright"]`), `[project.scripts]` (`pmhost`, `pmhost-slo`, `pmhost-pill` / `pmfleet`), and package-data including `ui/*` and `grafana/*.json`.
- **TLS 1.2+ & Optional mTLS (`pmfleet/web_server.py` & `pmfleet/edge_bridge.py` & `pmhost/fleet_shipper.py`):**
  - `check_private_key_permissions(key_file)`: On POSIX (`os.name != "nt"`), verifies `stat.st_mode & 0o077 == 0` (`<= 0o600`), raising `PermissionError` if group/world-readable.
  - `build_server_ssl_context(cert_file, key_file, ca_file=None)`: Creates `ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)` with `minimum_version = ssl.TLSVersion.TLSv1_2`, verifies key permissions, loads cert/key, and when `ca_file` is supplied sets `verify_mode = ssl.CERT_REQUIRED` and `load_verify_locations(cafile=ca_file)`.
  - `ResilientFleetHTTPServer.get_request()` applies `conn.settimeout(5.0)` *before* `ssl_context.wrap_socket(conn, server_side=True)` to prevent Slowloris TLS handshake DoS, then resets timeout for normal request handling.
  - `build_client_ssl_context(ca_file=None, cert_file=None, key_file=None)`: Creates `ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=ca_file)` with `minimum_version = ssl.TLSVersion.TLSv1_2`, `check_hostname = True`, verifies client key permissions, and loads optional client cert/key for mTLS.
  - Update `fetch_edge_pmhost_safe(..., ssl_context=None)` and `push_upstream_envelope_safe(..., ssl_context=None)` in `pmfleet/edge_bridge.py` (and `FleetTelemetryCollector.start_sampler(..., ssl_context=None)`) to propagate `context=ssl_context` into `http.client.HTTPSConnection`.
  - CLI flags on `pmfleet`: `--tls-cert`, `--tls-key`, `--tls-ca-cert`.
  - CLI flags on `pmhost`: `--pmfleet-ca-cert`, `--pmfleet-client-cert`, `--pmfleet-client-key`.
- **Deployment Units (`pmfleet/deploy/`):**
  - `deploy/windows/Register-PmfleetTask.ps1` (non-admin Scheduled Task registration)
  - `deploy/linux/pmfleet.service` (systemd user/system service with `NoNewPrivileges=yes`, `ProtectSystem=strict`)
  - `deploy/macos/com.pmfleet.agent.plist` (`launchd` agent plist)
  - `deploy/README.md` + updated root `README.md` in both repos with complete clean-clone build/install/verification instructions (`AGENTS.md` §2 & §3).

---

## Verification Plan

1. **Unit & Integration Suites (`pytest -q`):**
   - `pmhost`: New test suites `tests/test_fleet_shipper.py`, `tests/test_pmlogger_archive.py`, `tests/test_real_posture_feeds.py` + existing `183+` tests (`0` failures).
   - `pmfleet`: New test suites `tests/test_live_edge_shipping.py` (live end-to-end `pmhost` $\to$ `pmfleet` HTTP/HMAC + HTTPS/TLS + Plane C posture + Plane B culprit ingestion) + `tests/test_tls_mtls.py` + existing tests (`0` failures).
2. **Playwright E2E & Grafana Linters:**
   - `python tests/validate_dashboards.py` (`pmhost`) and `python tests/validate_fleet_ui.py` (`pmfleet`) passing with `0` errors.
3. **Clean Wheel Packaging Check:**
   - Build wheels / install in isolated venv (`pip install --no-build-isolation --no-deps`) and verify `pmhost --help` and `pmfleet --help` work cleanly.
4. **Per-Track Goldfish Adversarial Reviews & Final `/egm-drift-report` (`Model: "pro"`):**
   - Fresh Goldfish subagents review every track and confirm `No drift detected.` across the specification and codebases.
