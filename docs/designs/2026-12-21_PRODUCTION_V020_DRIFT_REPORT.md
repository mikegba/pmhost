# EGM Drift Report — Production Fleet Shipping, 28d `pmlogger` Horizon, Real Plane C Posture, PCP Views & TLS/Packaging (`v0.2.0`)

*   **Date:** 2026-12-21
*   **Specification:** `docs/designs/production-fleet-pmlogger-posture-packaging.md`
*   **Auditor Model:** Goldfish adversarial subagents (`egm-zoom-out`, `egm-design`, `egm-implementation-readiness`, `egm-codebase-details`, `Model: "pro"`)

---

## Per-Track Verification & Goldfish Remediation Summary

| Track | Scope | Automated Verification | Goldfish Remediations Applied | Status |
| :--- | :--- | :--- | :--- | :---: |
| **Track 1 (`T1`)** | `pmhost` $\to$ `pmfleet` authenticated live shipper + multi-host stdlib harness | `pmhost/tests/test_fleet_shipper.py` (6/6), `pmfleet/tests/test_live_edge_shipping.py` (4/4) | DNS-first IP-pinned SSRF guard blocking integer/IPv6-mapped metadata IPs (`edge_bridge.py`), 300s `HmacReplayCache`, strict `culprit_envelope` field whitelisting, `CLOSE_WAIT`/`CLOSE-WAIT` normalization, monotonic sampler clamp | **PASS** |
| **Track 2 (`T2`)** | 28-day (`40,320m`) `pmlogger` archive SLO horizon (no VictoriaMetrics) | `pmhost/tests/test_pmlogger_archive.py` (6/6) + `pmhost/tests/validate_dashboards.py` (0 errors) | Fixed `escHtml` $\to$ `escapeHtml` ReferenceError in `slo.html` Band 1 `1E`, closed `proc.stdout` before `proc.wait()` to prevent early-stop `TimeoutExpired`, passed repeatable `-a` flags instead of comma-join, added multi-instance/quoted/NaN/empty CSV tests | **PASS** |
| **Track 3 (`T3`)** | Centralized CISA KEV sync on `pmfleet` + local OS/CIS/cgroup/flat-schema infra posture | `pmhost/tests/test_real_posture_feeds.py` (4/4), `pmfleet/tests/test_kev_catalog.py` (4/4) | Completed full `pmhost.plane_c.v1` schema & `PMHOST_INFRA_META_PATH` support in `darwin_collector.py`, delta cgroup v2 throttling + `throttled_usec` extraction in `posture_collector.py`, checked both `reported_cves` and `kev_cves` centrally in `fleet_collector.py` | **PASS** |
| **Track 4 (`T4`)** | Upstream PCP & Windows MinGW ecosystem verification | `48/48` metrics across all 6 `Windows*` `pmchart` views verified against live `pmcd` (`713` metrics); synced to MSYS2 `var/lib/pcp/config/pmchart/` | Verified local Windows MinGW `pmproxy` multi-chunk `Connection: close` (`69,075` bytes); staged owner-gated `pmhost/docs/UPSTREAM_PCP_SUBMISSION_CHECKLIST.md` | **PASS** |
| **Track 5 (`T5`)** | PEP 621 `v0.2.0` packaging, TLS 1.2+/mTLS, OS deploy manifests & READMEs | `pmfleet/tests/test_tls_mtls.py` (3/3 incl. live RSA-2048 mTLS handshake), clean `pip install --no-build-isolation --no-deps` wheel builds (`pmhost-0.2.0`, `pmfleet-0.2.0`), `pmhost` 199/199 pytest + Playwright PASS, `pmfleet` 24/24 pytest + Playwright PASS | Added `ResilientFleetHTTPServer.get_request()` 5.0s pre-handshake timeout, POSIX `<= 0o600` private-key check, `ssl_context` propagation across `edge_bridge.py`, `deploy/` manifests (Windows/Linux/macOS), updated root & package READMEs | **PASS** |

---

## Final Drift Audit Reconciliation

Two residual items flagged by the final `egm-codebase-details` audit (`Model: "pro"`) were reconciled immediately:
1. Added `cgroup_throttled_usec` extraction from `/sys/fs/cgroup/cpu.stat` in `pmhost/pmhost/posture_collector.py` and amended the Track 3 spec bullet to list `nr_periods`, `nr_throttled`, `throttled_usec`.
2. Amended the Track 1 payload example in `docs/designs/production-fleet-pmlogger-posture-packaging.md` (and both repo mirrors) to include `cpu.steal_pct`, `storage.util_pct`, and `tcp.srtt_ms`.

## Verdict

No drift detected.
