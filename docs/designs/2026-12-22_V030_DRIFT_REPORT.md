# EGM Drift & Security Audit Report — `pmhost` + `pmfleet` `v0.3.0`

*   **Date:** 2026-12-22
*   **Specification Audited:** `docs/designs/v030-dynamic-pool-culprits-replay-webhooks-packaging.md`
*   **Goldfish Auditors (`Model: "pro"`):**
    *   Phase 0 Design Gate: `egm-implementation-readiness`, `egm-zoom-out`, `egm-design` (all findings reconciled prior to implementation)
    *   Implementation Security Critic: `egm-design` (`8925a7b5-55bc-40f3-bd6c-c61f3154cc91`)
    *   Final Drift Auditor: `egm-codebase-details` (`babbda30-c6dc-4f1a-bf54-5cef294c8135`)
*   **Verdict:** **No drift detected.** (Zero unresolved Blockers, Majors, Minors, or Nits.)

---

## Remediations Applied During Goldfish Review

1. **`egm-design` (Major — `pmhost/pmhost/pmcd_pool.py`):** Popped evicted keys from `self._host_locks` on both idle-TTL expiry and LRU `max_targets` eviction in `PmcdContextPool.get_collector()` to prevent unbounded lock retention for cold targets.
2. **`egm-codebase-details` (Nit — `docs/designs/v030-dynamic-pool-culprits-replay-webhooks-packaging.md`):** Documented the default values (`pmproxy_url: str = DEFAULT_PMPROXY_URL`, `allowlist: Optional[PmcdTargetAllowlist] = None`) on `PmcdContextPool.__init__` so the spec matches the implementation 100%.

---

## Verified Contract Parity (`Tracks A–E`)

- **Track A (`pmhost/pmcd_pool.py`, `pmhost/web_server.py`, `pmhost/ui/{index,slo}.html`):** Fail-closed exact/anchored-glob & `pmfleet.inventory.v1` allowlist, per-host init lock, bounded LRU eviction (`max_targets=8`, `idle_ttl_sec=300.0`), HTTP `403` on unlisted `?host=`, OS-agnostic UI copy & `?host=` propagation.
- **Track B (`pmhost/pmcd_collector.py`):** Single-thread inline Tier 2 adaptive culprit polling (`10s` nominal / `2s` breach cooldown), `MAX_TIER2_INSTANCES = 2048` indom cardinality cap, top 8 processes + top 16 sockets.
- **Track C (`pmhost/pmcd_client.py`, `pmfleet/pmcd_client.py`, `pmfleet/pmcd_fleet_poller.py`):** `validate_archivefile()` strict `os.path.realpath` + `os.path.commonpath` containment, `--archive-replay` + `--allow-archive-dir`, `kind="pmcd_archive"` inventory support.
- **Track D (`pmfleet/webhook_emitter.py`, `pmfleet/fleet_collector.py`, `pmfleet/vm_bridge.py`, `pmhost/collector.py`):** IP-pinned SSRF-guarded, no-redirect HMAC-SHA256 transition webhooks with `deque(maxlen=256)` atomic drop-oldest, zero KEV host leakage, `watchdog` blocks in both APIs, and `pmfleet_watchdog_*` OpenMetrics gauges/counters.
- **Track E (`pmhost/posture_bridge.py`, `pmhost/web_server.py`, `packaging/`):** `--headless` zero-port shipper mode, atomic `O_CREAT|O_EXCL` JSON posture export + remote `json.pmhost_posture.*` hydration, `v0.3.0` version bump across `pyproject.toml`/`__init__.py`/`README.md`, and hardened Windows/Linux packaging builders (`Build-PortableBundle.ps1`, `.wxs`, `build_deb.sh`, `.spec`).
