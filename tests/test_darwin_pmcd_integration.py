"""End-to-end Wave W1 integration tests for PmcdHostTelemetryCollector against mock_pmproxy_darwin.

Exercises all 4 physics scenarios (`stock_711_arm64`, `stock_711_x86_64`, `patched_72_arm64`,
`pressure_storm`), fault injections (`context_expired`, `pmcd_unreachable`, `tcp_stats_gated`,
`proc_perm_denied`, `disk_await_ns_shadow`), Bearer token auth, APFS deduplication, active-NIC
filtering, and the Wave W1 SLI exit gate.
"""

from __future__ import annotations

import json
import os
import unittest
import urllib.request
from typing import Any, Dict

from pmhost.pcp_catalog import evaluate_holistic_verdict
from pmhost.pmcd_collector import PmcdHostTelemetryCollector
from tests.mock_pmproxy_darwin import MockDarwinPmproxyServer


def _post_sim(base_url: str, path: str, body: Dict[str, Any]) -> Dict[str, Any]:
    data = json.dumps(body).encode("utf-8")
    req = urllib.request.Request(
        f"{base_url}{path}",
        data=data,
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=2.0) as resp:
        return json.loads(resp.read().decode("utf-8"))


class TestDarwinPmcdIntegration(unittest.TestCase):
    def setUp(self) -> None:
        self._old_pmproxy_env = os.environ.get("PMHOST_PMPROXY")
        # Disable PmproxyBridge background polling against localhost:44322 during mock tests
        os.environ["PMHOST_PMPROXY"] = "off"

    def tearDown(self) -> None:
        if self._old_pmproxy_env is None:
            os.environ.pop("PMHOST_PMPROXY", None)
        else:
            os.environ["PMHOST_PMPROXY"] = self._old_pmproxy_env

    def _poll_ticks(
        self,
        srv: MockDarwinPmproxyServer,
        coll: PmcdHostTelemetryCollector,
        ticks: int = 4,
        dt_sec: float = 1.0,
    ) -> Dict[str, Any]:
        for _ in range(ticks):
            _post_sim(srv.base_url, "/sim/tick", {"dt_sec": dt_sec, "steps": 1})
            self.assertTrue(coll._poll_pmcd_once())
            # Force Tier 2 refresh on each simulated tick so Q1/Q6 & sockets converge deterministically
            coll._poll_tier2_once(coll._latest_bundle)  # type: ignore[arg-type]
        return coll.sample()

    def test_scenario_stock_711_arm64_quirks_and_slis(self) -> None:
        with MockDarwinPmproxyServer(scenario="stock_711_arm64") as srv:
            coll = PmcdHostTelemetryCollector(
                pmcd_host="mac-arm64-711.internal:44321",
                pmproxy_url=srv.base_url,
                strict_pmcd=True,
                poll_interval_s=60.0,
                history_len=60,
            )
            try:
                snap = self._poll_ticks(srv, coll, ticks=5)
                self.assertEqual(snap["platform"]["os"], "darwin")
                self.assertEqual(snap["platform"]["arch"], "arm64")
                quirks = set(snap["platform"]["quirks"])
                self.assertIn("darwin_arm64_cpu_scale_41x", quirks)
                self.assertIn("TCP_STATS_GATED", quirks)
                self.assertIn("darwin_disk_await_ns_shadow", quirks)
                self.assertIn("darwin_swap_pagein_alias", quirks)

                # APFS deduplication: / and /System/Volumes/Data share one container -> 1 volume
                self.assertEqual([v["mount"] for v in snap["disk"]["volumes"]], ["/"])
                # Active NIC filter: lo0, awdl0, utun0, and idle en1 excluded; only en0 remains
                self.assertEqual([n["name"] for n in snap["network"]["interfaces"]], ["en0"])
                # TCP stats gated -> retrans_pct honestly None
                self.assertIsNone(snap["network"]["retrans_pct"])
                # Swap alias -> swap_in_s honestly None
                self.assertIsNone(snap["memory"]["swap_in_s"])
                # Handles populated from vfs.files.count
                self.assertGreater(snap["memory"]["handles"], 0)
                self.assertGreater(snap["memory"]["processes"], 0)
                # CPU & disk await accurately derived from total_*_time (not ns shadow)
                self.assertGreater(snap["cpu"]["total_pct"], 0.0)
                self.assertLess(snap["disk"]["await_ms"], 50.0)

                # Check Wave W1 SLI exit gate for stock_711_arm64
                sli_by_id = {s["id"]: s["good"] for s in snap["slo"]["slis"]}
                for sid in ("SLI-A1", "SLI-A2", "SLI-A4", "SLI-A5", "SLI-A6", "SLI-B1"):
                    self.assertTrue(sli_by_id[sid], f"{sid} should pass on healthy stock_711_arm64")
                self.assertIsNone(sli_by_id["SLI-A7"], "SLI-A7 must be UNJUDGED under TCP_STATS_GATED without darwin_sockets")
                self.assertIsNone(sli_by_id["SLI-B3"], "SLI-B3 must be UNJUDGED without darwin_sockets")

                # MAC-TCP-GATED fires as INFO only (never degrades Lens 1 or Holistic Verdict)
                rules_by_id = {r["id"]: r for r in snap["pmie_rules"]}
                self.assertTrue(rules_by_id["MAC-TCP-GATED"]["fired"])
                self.assertEqual(rules_by_id["MAC-TCP-GATED"]["severity"], "INFO")
                self.assertNotIn("WIN-TIMER", rules_by_id)
                self.assertNotIn("CPU-02", rules_by_id)
                self.assertEqual(snap["holistic"]["lenses"]["lens1_impact"], "Unimpaired")
                # With optimal Lenses 2-5 and Lens 6 = Partial, macOS earns Healthy (Medium confidence)
                hv = evaluate_holistic_verdict(
                    snap,
                    posture_lenses={
                        "software": "Current",
                        "patch": "Patched",
                        "config": "Sound",
                        "security": "Hardened",
                        "observability": "Partial",
                    },
                )
                self.assertEqual(hv["verdict"], "Healthy")
                self.assertEqual(hv["confidence_cap"], "Medium")
            finally:
                coll.close()

    def test_scenario_stock_711_x86_64_no_41x_scaling_and_q2_bleed_recovery(self) -> None:
        with MockDarwinPmproxyServer(scenario="stock_711_x86_64") as srv:
            coll = PmcdHostTelemetryCollector(
                pmcd_host="mac-intel-711.internal:44321",
                pmproxy_url=srv.base_url,
                strict_pmcd=True,
                poll_interval_s=60.0,
                history_len=60,
            )
            try:
                snap = self._poll_ticks(srv, coll, ticks=6)
                self.assertEqual(snap["platform"]["arch"], "x86_64")
                quirks = set(snap["platform"]["quirks"])
                self.assertNotIn("darwin_arm64_cpu_scale_41x", quirks)
                self.assertIn("darwin_tcpstat_u32_bleed", quirks)
                self.assertNotIn("TCP_STATS_GATED", quirks)
                # Q2 recovered accurate retrans_pct (~0.5% -> < 2%)
                self.assertIsNotNone(snap["network"]["retrans_pct"])
                self.assertLess(snap["network"]["retrans_pct"], 2.0)
                sli_by_id = {s["id"]: s["good"] for s in snap["slo"]["slis"]}
                self.assertTrue(sli_by_id["SLI-A7"])
            finally:
                coll.close()

    def test_scenario_patched_72_arm64_quirks_auto_retire_and_darwin_sockets_active(self) -> None:
        with MockDarwinPmproxyServer(scenario="patched_72_arm64") as srv:
            coll = PmcdHostTelemetryCollector(
                pmcd_host="mac-arm64-72.internal:44321",
                pmproxy_url=srv.base_url,
                strict_pmcd=True,
                poll_interval_s=60.0,
                history_len=60,
            )
            try:
                snap = self._poll_ticks(srv, coll, ticks=5)
                self.assertEqual(snap["platform"]["quirks"], [])
                self.assertTrue(snap["network"]["darwin_sockets_active"])
                self.assertIsNotNone(snap["network"]["rtt_p50_ms"])
                # Verify kernel socket pid==0 marked unowned=True
                unowned = [s for s in snap["network"]["sockets"] if s["pid"] == 0]
                self.assertTrue(unowned)
                self.assertTrue(all(s["unowned"] for s in unowned))

                sli_by_id = {s["id"]: s["good"] for s in snap["slo"]["slis"]}
                for sid in ("SLI-A1", "SLI-A2", "SLI-A4", "SLI-A5", "SLI-A6", "SLI-A7", "SLI-B1", "SLI-B2", "SLI-B3"):
                    self.assertTrue(sli_by_id[sid], f"{sid} must pass on patched_72_arm64")
            finally:
                coll.close()

    def test_scenario_pressure_storm_fires_mac_rules_and_breaches_slis(self) -> None:
        with MockDarwinPmproxyServer(scenario="pressure_storm") as srv:
            coll = PmcdHostTelemetryCollector(
                pmcd_host="mac-storm.internal:44321",
                pmproxy_url=srv.base_url,
                strict_pmcd=True,
                poll_interval_s=60.0,
                history_len=60,
            )
            try:
                snap = self._poll_ticks(srv, coll, ticks=6)
                rules_by_id = {r["id"]: r for r in snap["pmie_rules"]}
                self.assertTrue(rules_by_id["MAC-MEM-01"]["fired"])
                self.assertEqual(rules_by_id["MAC-MEM-01"]["severity"], "CRIT")
                self.assertTrue(rules_by_id["MAC-MEM-02"]["fired"])
                self.assertTrue(rules_by_id["MAC-THERM-01"]["fired"])
                self.assertTrue(rules_by_id["MAC-FD-01"]["fired"])

                sli_by_id = {s["id"]: s["good"] for s in snap["slo"]["slis"]}
                self.assertFalse(sli_by_id["SLI-A4"])
                self.assertFalse(sli_by_id["SLI-A5"])
                self.assertFalse(sli_by_id["SLI-A6"])
                self.assertFalse(sli_by_id["SLI-A7"])
                self.assertEqual(snap["holistic"]["verdict"], "Unhealthy")
            finally:
                coll.close()

    def test_faults_and_bearer_auth(self) -> None:
        with MockDarwinPmproxyServer(scenario="patched_72_arm64", bearer_token="secret-token-42") as srv:
            # Wrong token -> unreachable with None gauges
            coll_bad = PmcdHostTelemetryCollector(
                pmcd_host="mac-auth.internal:44321",
                pmproxy_url=srv.base_url,
                strict_pmcd=True,
                auth_token="wrong-token",
                poll_interval_s=60.0,
                history_len=60,
            )
            try:
                snap_bad = coll_bad.sample()
                self.assertEqual(snap_bad["platform"]["telemetry_source"], "pmcd_unreachable")
                self.assertIsNone(snap_bad["cpu"]["total_pct"])
                self.assertIsNone(snap_bad["cpu"]["timer_ms"])
                self.assertEqual(snap_bad["holistic"]["verdict"], "Unknown")
            finally:
                coll_bad.close()

            # Valid token -> succeeds, handles context_expired & proc_perm_denied faults cleanly
            coll_ok = PmcdHostTelemetryCollector(
                pmcd_host="mac-auth.internal:44321",
                pmproxy_url=srv.base_url,
                strict_pmcd=True,
                auth_token="secret-token-42",
                poll_interval_s=60.0,
                history_len=60,
            )
            try:
                _post_sim(srv.base_url, "/sim/fault", {"fault": "context_expired", "count": 1})
                snap = self._poll_ticks(srv, coll_ok, ticks=2)
                self.assertEqual(snap["platform"]["telemetry_source"], "pmcd")

                _post_sim(srv.base_url, "/sim/fault", {"fault": "proc_perm_denied", "count": 2})
                coll_ok._poll_tier2_once(coll_ok._latest_bundle)  # type: ignore[arg-type]
                snap_q6 = coll_ok.sample()
                self.assertIn("PROC_AUTH_DEGRADED", snap_q6["platform"]["quirks"])
                sli_by_id = {s["id"]: s["good"] for s in snap_q6["slo"]["slis"]}
                self.assertFalse(sli_by_id["SLI-B3"])
            finally:
                coll_ok.close()


if __name__ == "__main__":
    unittest.main()
