# `pmhost` + `pmfleet` `v0.3.0` — Dynamic `?host=` PMAPI Pool, Adaptive Two-Tier Culprits, `pmlogger` Replay, Stateless Webhooks & Headless/Native Packaging

*   **Author:** Mike Gigante
*   **Status:** Reviewed & Approved (Phase 0 3-Lens Goldfish Reconciled)
*   **Date:** 2026-12-22
*   **Phase 0 Goldfish Reviews Reconciled:** `egm-implementation-readiness` (`pro`), `egm-zoom-out` (`pro`), `egm-design` (`pro`)

---

## 1. Overview & Architecture Contracts

Building on the merged `v0.2.0` + `pmcd`-via-PMAPI foundation (`pmhost@0ba9dd2`, `pmfleet@9acddee`), `v0.3.0` delivers five cohesive, zero-dependency Python 3.12+ stdlib capabilities (`Tracks A–E`):

### Track A (`#1`) — Dynamic `?host=` Allowlisted LRU PMAPI Context Pool (`pmhost/pmcd_pool.py`)
- **Contract:** Decouple `pmhost`'s `/api/stats?window=<sec>&host=<target>` endpoint from static single-target `-H` startup binding via a bounded, thread-safe LRU pool (`max_targets=8`, `idle_ttl_sec=300.0`) of `PmcdHostTelemetryCollector` instances backed by `pmproxy`.
- **Fail-Closed Allowlist (`PmcdTargetAllowlist`):**
  - Exact host matches OR full-string anchored glob patterns (`fnmatch.fnmatchcase` anchored over the full hostspec; rejects bare `*` unless explicitly opted in; never uses unanchored substring regex) plus `validate_hostspec()`.
  - Also loads allowed targets from `--allow-pmcd-inventory <path>` (`PMHOST_ALLOW_PMCD_INVENTORY`) reading the shared `pmfleet.inventory.v1` JSON manifest.
  - When `?host=` is omitted or matches the default target, serve the primary collector. When `?host=` is not allowlisted (or fails `validate_hostspec()`), return HTTP `403 Forbidden` with JSON error body.
- **Concurrency & Teardown Safety (`egm-design` Blocker #1):**
  - `PmcdContextPool` guards pool mutations with `self._pool_lock` and serializes concurrent lazy initialization of the *same* target host via per-host `threading.Lock` entries so duplicate PMAPI contexts/threads are never leaked.
  - LRU eviction, idle TTL expiry, and `close_all()` explicitly invoke `collector.stop_sampler()` and `collector.close()` outside the pool lock to release all PMAPI contexts and sockets cleanly.
- **Public Signatures:**
  - `class PmcdTargetAllowlist`:
    - `__init__(self, patterns: Sequence[str] = (), *, default_host: Optional[str] = None, allow_wildcard: bool = False) -> None`
    - `@classmethod def from_inventory_file(cls, path: Path, *, extra_patterns: Sequence[str] = (), default_host: Optional[str] = None) -> "PmcdTargetAllowlist"`
    - `def is_allowed(self, hostspec: str) -> bool`
  - `class PmcdContextPool`:
    - `__init__(self, default_collector: HostTelemetryCollector, *, default_host: str, pmproxy_url: str = DEFAULT_PMPROXY_URL, allowlist: Optional[PmcdTargetAllowlist] = None, max_targets: int = 8, idle_ttl_sec: float = 300.0, collector_factory: Optional[Callable[[str], HostTelemetryCollector]] = None, clock: Callable[[], float] = time.monotonic) -> None`
    - `def get_collector(self, host: Optional[str] = None) -> HostTelemetryCollector` (raises `PermissionError` if disallowed, `ValueError` if invalid hostspec)
    - `def prune_idle(self) -> int`
    - `def stats(self) -> Dict[str, Any]`
    - `def close_all(self) -> None`
- **UI Propagation (`pmhost/ui/index.html`, `pmhost/ui/slo.html`):**
  - Read `host` from `window.location.search`; propagate `&host=<encoded>` to `/api/stats?window=...&host=...`; preserve `?host=` when switching between `/` and `/slo`; show the active target host and telemetry source in the header/banner.

### Track B (`#2`) — Adaptive Two-Tier Culprit Polling on Remote `pmcd` (`pmhost/pmcd_collector.py`)
- **Single-Thread Non-Blocking Design (`egm-zoom-out` Major #4 + `egm-design` Blocker #1 & Major #2):**
  - Keep **Tier 1 (1.0s cadence)** lean (~25 core CPU/memory/PSI/disk/filesys/TCP scalars, `<0.3s` round-trip).
  - Run **Tier 2 (adaptive culprit fetch)** inline inside `PmcdHostTelemetryCollector`'s **existing** `_pmapi_poll_loop` daemon thread — zero extra threads and **zero possibility of overlapping Tier 2 polls**.
  - Cadence: runs every `tier2_interval_s = 10.0s` nominally, OR immediately when a Tier 1 sample indicates Band 3+ / any `SLI-A4..A7` degradation subject to `tier2_min_cooldown_s = 2.0s`.
- **Payload Size & Instance-Domain Safety Bounds (`egm-design` Blocker #1):**
  - `PmcdPmapiClient._get_json()` enforces `MAX_PMAPI_RESPONSE_BYTES = 2 * 1024 * 1024` (2 MiB).
  - Before fetching per-socket or per-process matrices, inspect instance counts via `get_indom()` with `MAX_TIER2_INSTANCES = 2048`. If an instance domain exceeds `MAX_TIER2_INSTANCES`, skip that heavy fetch gracefully and record `tier2_skipped_reason` in `watchdog` so large hosts never cause OOM or `pmproxy` stalls.
  - Cap parsed culprit output to **top 8 processes** (sorted by CPU% / RSS) and **top 16 sockets** (sorted by RTT / SendQ).
- **OS-Agnostic UI Vocabulary (`egm-implementation-readiness` Blocker #2):**
  - All UI copy and culprit table labels in `pmhost/ui/*.html` use strictly OS-agnostic terminology (`Process`, `Command`, `Socket`, `Endpoint`, `PID`, `RSS`) — never Windows-only strings (`EXE`, `Service`, `DPC` as generic process labels) so Linux CI `validate_dashboards.py` passes cleanly.

### Track C (`#3`) — Real `pmlogger` Archive Replay Mode via `pmproxy` PMAPI
- **Path Containment & Symlink Security (`egm-design` Blocker #1):**
  - Add `validate_archivefile(archivefile: str, allowed_root: str | os.PathLike) -> str` to both `pmhost/pmcd_client.py` and `pmfleet/pmcd_client.py`:
    - Rejects empty strings, control chars, `?`, `#`, `&`, and raw `..` segments.
    - Resolves BOTH `allowed_root` and `archivefile` via `os.path.realpath()` and verifies strict containment via `os.path.commonpath([real_root, real_target]) == real_root` (preventing both prefix tricks like `/tmp/arc` vs `/tmp/archive` and symlink escapes).
    - Requires an explicit `allowed_root` (archive replay is **disabled** in `pmfleet` inventory unless `--allow-archive-dir` / `PMFLEET_ARCHIVE_ROOT` is configured!).
  - Extend `PmcdPmapiClient.__init__(..., archivefile: Optional[str] = None, allowed_archive_root: Optional[str | os.PathLike] = None)` to open `/pmapi/context?archivefile=<urlencoded>&polltimeout=<sec>` when `archivefile` is provided.
- **`pmhost` CLI:** `--archive-replay <path>` (`PMHOST_ARCHIVE_REPLAY`) + `--allow-archive-dir <dir>` (`PMHOST_ARCHIVE_ROOT`). When an operator explicitly passes `--archive-replay` without `--allow-archive-dir`, `allowed_archive_root` defaults to the canonical parent directory of the validated local archive file.
- **`pmfleet` Inventory:** Support `kind: "pmcd_archive"` with `archivefile` field in `PmcdTargetSpec`, `_expand_inventory_entries()`, and `load_pmcd_inventory(..., allowed_archive_root=...)` (requiring `--allow-archive-dir` / `PMFLEET_ARCHIVE_ROOT` to accept `pmcd_archive` targets).

### Track D (`#4`) — Stateless Outbound Webhook Alert Emitter + Self-Monitoring Watchdog
- **Webhook Emitter (`pmfleet/webhook_emitter.py`):**
  - Reuses `resolve_and_validate_ssrf_target` + `_open_pinned_connection` from `pmfleet/edge_bridge.py` (connects directly to pinned validated IP with `Host` header and TLS SNI `server_hostname`; `http.client` **never follows HTTP 301/302 redirects** — resolving `egm-design` Blocker #1).
  - Signs every payload with HMAC-SHA256 (`X-PMFleet-Timestamp`, `X-PMFleet-Signature` using `sign_fleet_payload`).
  - Bounded non-blocking delivery queue using `collections.deque(maxlen=256)` + `threading.Condition` (O(1) atomic drop-oldest on saturation; zero deadlock risk — resolving `egm-design` Major #2).
  - **Success & Failure Semantics (`egm-implementation-readiness` Major #3 & Minor #4):** HTTP `200 <= status <= 299` counts as success; any non-2xx status or transport error increments `webhook_failures_total` without blocking retries.
  - **State-Transition Firing (with `cooldown_sec = 300.0` per alert key):**
    1. Cohort fast/slow burn-rate page transition (`burn_rate_1h >= 14.4` or `burn_rate_6h >= 6.0`).
    2. Dark-Host quorum loss (`quorum_ok: True -> False`).
    3. Correlated G-test cohort incident (`CORRELATED_COHORT_INCIDENT` on new `(cohort_key, domain)`).
    4. New KEV critical exposure count increase (`lens3_kev_critical` rising — emitting **aggregate counts & cohort metadata only**, never unredacted KEV host lists!).
  - **Public Signatures:**
    - `class StatelessWebhookEmitter`:
      - `__init__(self, webhook_url: str, *, secret: Optional[str] = None, cooldown_sec: float = 300.0, timeout_sec: float = 3.0, max_queue: int = 256, ssl_context: Optional[ssl.SSLContext] = None, clock: Callable[[], float] = time.time) -> None`
      - `def start(self) -> None`
      - `def stop(self) -> None`
      - `def emit(self, alert_key: str, event_type: str, severity: str, summary: str, metadata: Optional[Dict[str, Any]] = None) -> bool`
      - `def evaluate_snapshot_transitions(self, snapshot: Dict[str, Any]) -> List[Dict[str, Any]]`
      - `def stats(self) -> Dict[str, Any]`
- **Self-Monitoring Watchdog (`pmhost` + `pmfleet` + `/metrics`):**
  - `pmhost /api/stats` includes `"watchdog": {"poll_age_s": float, "pmcd_consecutive_failures": int, "tier2_last_age_s": Optional[float], "tier2_skipped_reason": Optional[str], "stalled": bool}`.
  - `pmfleet /api/fleet/summary` includes `"watchdog": {"poll_age_s": float, "pmcd_failures_total": int, "webhook_failures_total": int, "webhook_dropped_total": int, "stalled": bool}`.
  - `pmfleet /metrics` (`vm_bridge.py`) exports:
    - `pmfleet_watchdog_poll_age_seconds` (gauge)
    - `pmfleet_watchdog_pmcd_failures_total` (counter)
    - `pmfleet_watchdog_webhook_failures_total` (counter)

### Track E (`#5`) — Headless Edge Agent Mode, Atomic JSON Remote Posture Bridge & Native Packaging (`v0.3.0`)
- **Headless Edge Shipper (`pmhost --headless` / `PMHOST_HEADLESS=1`):**
  - Runs `PmcdHostTelemetryCollector` (or local fallback) + `FleetEdgeShipper` with **zero listening HTTP sockets** (requires `--pmfleet-url` / `PMHOST_PMFLEET_URL`; cleanly handles `KeyboardInterrupt`/`SIGTERM`).
- **Safe Atomic JSON Posture Bridge (`pmhost/posture_bridge.py` — replacing hand-rolled binary MMV per `egm-zoom-out` Blocker #1 & `egm-design` Blockers #1 & #2):**
  - Local export (`--posture-export-path <path>` / `PMHOST_POSTURE_EXPORT_PATH`): writes `HostPostureEvaluator` Plane C six-lens state (`lens2_software`..`lens6_observability` numeric rung `0..2`, labels, `days_to_eos`, `reboot_pending`, `kev_count`, `patch_latency_days`, `failed_controls_count`, `evaluated_at`) atomically using `tempfile.mkstemp(dir=parent)` (`O_CREAT | O_EXCL`, immune to symlink/TOCTOU overwrite!) + POSIX `0o600` + `os.replace()` (with bounded Windows `PermissionError` retry). Directly readable by upstream PCP `pmdajson` (`json.pmhost_posture.*`) without any binary struct alignment risk.
  - Remote PMAPI hydration: `PmcdHostTelemetryCollector` probes `json.pmhost_posture.*` (and `mmv.pmhost_posture.*` if present) on remote `pmcd` targets and populates `snapshot["posture"]` from the remote host's metrics instead of local workstation posture (`parse_remote_posture_metrics(raw)`).
  - **Public Signatures:**
    - `def write_posture_json_atomic(posture: Dict[str, Any], target_path: str | os.PathLike) -> Path`
    - `def flatten_posture_for_pmdajson(posture: Dict[str, Any]) -> Dict[str, Any]`
    - `def parse_remote_posture_metrics(raw: Dict[str, List[Tuple[Optional[int], Any]]]) -> Optional[Dict[str, Any]]`
- **Reproducible Native OS Packaging (`v0.3.0`):**
  - Bump `pmhost` and `pmfleet` to `0.3.0` (`pyproject.toml`, `__init__.py`).
  - Add lean, validated packaging builders & manifests (forbidding recursive `chown -R` / `chmod -R` per `egm-design` Major #3; using static `%attr` / `dpkg-deb --root-owner-group` / non-recursive `install -m`):
    - `pmhost/packaging/{windows/Build-PortableBundle.ps1,windows/pmhost.wxs,linux/build_deb.sh,linux/pmhost.spec,README.md}`
    - `pmfleet/packaging/{windows/Build-PortableBundle.ps1,windows/pmfleet.wxs,linux/build_deb.sh,linux/pmfleet.spec,README.md}`
  - Update both repos' canonical `README.md` with complete clean-clone build/install/packaging instructions (`AGENTS.md` §2 & §3).

---

## 2. CLI Flag to Environment Variable Mapping (`egm-implementation-readiness` Nit #5)

| Component | CLI Flag | Environment Variable | Default |
| :--- | :--- | :--- | :--- |
| `pmhost` | `--allow-pmcd-host` (repeatable) | `PMHOST_ALLOW_PMCD_HOSTS` (CSV) | `""` (fail-closed) |
| `pmhost` | `--allow-pmcd-inventory` | `PMHOST_ALLOW_PMCD_INVENTORY` | `None` |
| `pmhost` | `--archive-replay` | `PMHOST_ARCHIVE_REPLAY` | `None` |
| `pmhost` | `--allow-archive-dir` | `PMHOST_ARCHIVE_ROOT` | `None` |
| `pmhost` | `--headless` | `PMHOST_HEADLESS` | `False` |
| `pmhost` | `--posture-export-path` | `PMHOST_POSTURE_EXPORT_PATH` | `None` |
| `pmfleet` | `--allow-archive-dir` | `PMFLEET_ARCHIVE_ROOT` | `None` |
| `pmfleet` | `--webhook-url` | `PMFLEET_WEBHOOK_URL` | `None` |
| `pmfleet` | `--webhook-secret` | `PMFLEET_WEBHOOK_SECRET` | `None` |
| `pmfleet` | `--webhook-cooldown` | `PMFLEET_WEBHOOK_COOLDOWN` | `300.0` |

---

## 3. Explicit Non-Goals (Zoom-Out / YAGNI Guardrails)

- **NG1:** No custom long-term TSDB (keep 28d `pmlogger` native; export via `/metrics`).
- **NG2:** No embedded user/role/session IAM inside `pmfleet` (delegate to reverse proxy; keep existing stateless RBAC token for KEV redaction).
- **NG3:** No log aggregation/indexing inside `pmhost` or `pmfleet`.
- **NG4:** No closed-loop auto-remediation (emit stateless webhook only).
- **NG5:** Zero third-party Python runtime dependencies (100% Python 3.12+ stdlib).
- **NG6:** No hand-rolled binary MMV v1 struct writing (use atomic JSON + standard `pmdajson` / PMAPI + headless push).

---

## 4. Verification Plan

1. **Per-Track Unit & Integration Suites (`pytest -q`):**
   - `pmhost/tests/test_pmcd_pool_and_culprits.py` (LRU pool eviction & concurrent acquisition locking, fail-closed allowlist `403`, Tier 2 adaptive culprit fetch + instance-count cap, `--archive-replay` symlink/traversal containment, `--headless`, atomic JSON posture export & remote `json.pmhost_posture.*` hydration, watchdog payload).
   - `pmfleet/tests/test_webhooks_archive_watchdog.py` (IP-pinned SSRF-guarded HMAC webhook transition firing, no-redirect safety, `2xx` vs non-2xx counter, cooldown deduplication, `deque(maxlen=256)` drop-oldest saturation, `kind="pmcd_archive"` containment & replay, watchdog metrics in `/api/fleet/summary` and `/metrics`).
2. **Full Regression & Playwright E2E Suites (run sequentially):**
   - `pmhost`: full `pytest -q` + `python tests/validate_dashboards.py` (`0` errors).
   - `pmfleet`: full `pytest -q` + `python tests/validate_fleet_ui.py` (`0` errors).
3. **Packaging & Clean Wheel Verification:**
   - Isolated `pip install --no-build-isolation --no-deps` wheel verification (`v0.3.0`) + XML/shell/PowerShell syntax validation of `.wxs`, `.spec`, `.sh`, and `.ps1` packaging artifacts.
4. **Per-Wave Goldfish Adversarial Reviews & Final `/egm-drift-report` (`Model: "pro"`):**
   - Fresh Goldfish reviews on every wave and final audit confirming `No drift detected.`.
