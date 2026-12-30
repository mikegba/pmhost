"""Unit tests for DarwinQuirkDetector (Q1-Q6), APFS dedup, hardened PMAPI client, bridge identity, and shipper fixes."""

from __future__ import annotations

import socket
import sys
import unittest
from unittest import mock

from pmhost.apfs_utils import (
    deduplicate_apfs_mounts,
    filter_and_deduplicate_darwin_mounts,
    is_darwin_pseudo_or_snapshot_mount,
)
from pmhost.collector import create_collector
from pmhost.darwin_quirks import (
    APPLE_SILICON_CPU_BUG_SCALE,
    DarwinQuirkDetector,
    is_darwin_disk_await_ns_shadow,
)
from pmhost.fleet_shipper import build_fleet_heartbeat_payload
from pmhost.pcp_bridge import classify_identity, local_identity
from pmhost.pmcd_client import PmapiError, PmcdPmapiClient, resolve_and_validate_pmproxy_url


class TestApfsUtils(unittest.TestCase):
    def test_pseudo_and_snapshot_filtering(self) -> None:
        self.assertTrue(is_darwin_pseudo_or_snapshot_mount("/dev", "devfs"))
        self.assertTrue(is_darwin_pseudo_or_snapshot_mount("/System/Volumes/VM", "apfs"))
        self.assertTrue(is_darwin_pseudo_or_snapshot_mount("/System/Volumes/Update/mnt1", "apfs"))
        self.assertTrue(is_darwin_pseudo_or_snapshot_mount("/Volumes/.timemachine/snap1", "apfs"))
        self.assertFalse(is_darwin_pseudo_or_snapshot_mount("/", "apfs"))
        self.assertFalse(is_darwin_pseudo_or_snapshot_mount("/System/Volumes/Data", "apfs"))
        self.assertFalse(is_darwin_pseudo_or_snapshot_mount("/Volumes/ExternalSSD", "apfs"))

    def test_apfs_container_deduplication_preserves_distinct_volumes(self) -> None:
        cap = 500 * 1024**3
        avail = 180 * 1024**3
        mounts = [
            {"mount": "/System/Volumes/Data", "fs_type": "apfs", "total_bytes": cap, "avail_bytes": avail + 1024},
            {"mount": "/", "fs_type": "apfs", "total_bytes": cap, "avail_bytes": avail},
            {"mount": "/dev", "fs_type": "devfs", "total_bytes": 4096, "avail_bytes": 0},
            {"mount": "/System/Volumes/VM", "fs_type": "apfs", "total_bytes": cap, "avail_bytes": avail},
            {"mount": "/Volumes/BuildCache", "fs_type": "apfs", "total_bytes": 2 * 1024**4, "avail_bytes": 900 * 1024**3},
        ]
        deduped = filter_and_deduplicate_darwin_mounts(mounts)
        self.assertEqual([m["mount"] for m in deduped], ["/", "/Volumes/BuildCache"])

        # Direct deduplicate_apfs_mounts prefers shortest path
        direct = deduplicate_apfs_mounts(mounts[:2])
        self.assertEqual(len(direct), 1)
        self.assertEqual(direct[0]["mount"], "/")


class TestDarwinQuirkDetector(unittest.TestCase):
    def test_q1_remote_arm64_detection_and_105pct_unlatch_and_x86_guard(self) -> None:
        # Intel x86_64 must NEVER activate Q1
        det_intel = DarwinQuirkDetector(is_local_target=False)
        det_intel.configure_target("darwin", "x86_64", {})
        pids = [100, 101, 102, 103, 104, 105]
        for _ in range(5):
            scale = det_intel.observe_proc_cpu(
                host_cpu_delta_sec=2.0,
                proc_deltas_sec={p: 0.008 for p in pids},
                current_pids=pids,
                ncpu=8,
                dt_sec=1.0,
            )
            self.assertEqual(scale, 1.0)
        self.assertNotIn("darwin_arm64_cpu_scale_41x", det_intel.active_quirks())

        # Remote arm64: needs >= 3 low-churn ticks with ratio in [20, 80]
        det_arm = DarwinQuirkDetector(is_local_target=False)
        det_arm.configure_target("darwin", "arm64", {})
        for tick in range(3):
            scale = det_arm.observe_proc_cpu(
                host_cpu_delta_sec=2.0,
                proc_deltas_sec={p: 2.0 / (len(pids) * APPLE_SILICON_CPU_BUG_SCALE) for p in pids},
                current_pids=pids,
                ncpu=10,
                dt_sec=1.0,
            )
            if tick < 2:
                self.assertEqual(scale, 1.0)
            else:
                self.assertAlmostEqual(scale, APPLE_SILICON_CPU_BUG_SCALE, places=4)
        self.assertIn("darwin_arm64_cpu_scale_41x", det_arm.active_quirks())

        # Physical upper-bound unlatch guard: if a patched process produces 0.3s/s * 41.67 = 12.5 > 10.5 (105% of 10 cores)
        unlatched = det_arm.observe_proc_cpu(
            host_cpu_delta_sec=3.0,
            proc_deltas_sec={100: 0.30, 101: 0.1, 102: 0.1, 103: 0.1, 104: 0.1},
            current_pids=pids,
            ncpu=10,
            dt_sec=1.0,
        )
        self.assertEqual(unlatched, 1.0)
        self.assertNotIn("darwin_arm64_cpu_scale_41x", det_arm.active_quirks())

    def test_q1_local_darwin_rusage_calibration(self) -> None:
        # Cumulative fast-path: process already has >= 0.05s CPU -> calibrates on poll #1
        det_fast = DarwinQuirkDetector(is_local_target=True, self_rusage_fn=lambda: 1.0)
        det_fast.configure_target("darwin", "arm64", {})
        with mock.patch("pmhost.darwin_quirks.sys.platform", "darwin"):
            s_fast = det_fast.observe_proc_cpu(
                host_cpu_delta_sec=None,
                proc_deltas_sec={},
                current_pids=[1],
                ncpu=10,
                dt_sec=1.0,
                self_pcp_total_sec=0.024,
            )
            self.assertAlmostEqual(s_fast, APPLE_SILICON_CPU_BUG_SCALE, places=4)

        # Idle-start anchor: small increments (<0.02s/tick) must NOT starve calibration
        rusage_vals = iter([0.01, 0.02, 0.035])
        det_idle = DarwinQuirkDetector(is_local_target=True, self_rusage_fn=lambda: next(rusage_vals))
        det_idle.configure_target("darwin", "arm64", {})
        with mock.patch("pmhost.darwin_quirks.sys.platform", "darwin"):
            s1 = det_idle.observe_proc_cpu(
                host_cpu_delta_sec=None, proc_deltas_sec={}, current_pids=[1], ncpu=10, dt_sec=1.0,
                self_pcp_total_sec=0.01 / APPLE_SILICON_CPU_BUG_SCALE,
            )
            self.assertEqual(s1, 1.0)
            s2 = det_idle.observe_proc_cpu(
                host_cpu_delta_sec=None, proc_deltas_sec={}, current_pids=[1], ncpu=10, dt_sec=1.0,
                self_pcp_total_sec=0.02 / APPLE_SILICON_CPU_BUG_SCALE,
            )
            self.assertEqual(s2, 1.0)
            s3 = det_idle.observe_proc_cpu(
                host_cpu_delta_sec=None, proc_deltas_sec={}, current_pids=[1], ncpu=10, dt_sec=1.0,
                self_pcp_total_sec=0.035 / APPLE_SILICON_CPU_BUG_SCALE,
            )
            self.assertAlmostEqual(s3, APPLE_SILICON_CPU_BUG_SCALE, places=4)

    def test_q2_carry_free_upper32_bleed_and_fast_path(self) -> None:
        meta = {"network.tcp.outsegs": {"type": "u64"}}
        # Primary path: passiveopens == 0 (laptop), upper-32 advances without lower-32 wrap
        det = DarwinQuirkDetector()
        det.configure_target("darwin", "arm64", meta)
        out1, ret1 = det.observe_tcp_stats(
            raw_values={
                "network.tcp.activeopens": 50,
                "network.tcp.passiveopens": 0,
                "network.tcp.insegs": (1000 << 32) | 500,
                "network.tcp.outsegs": (2000 << 32) | 10000,
                "network.tcp.retranssegs": (3000 << 32) | 10,
            },
            metric_meta=meta,
            tcpconn_established=5,
            net_all_packets=1000,
        )
        self.assertFalse(det.tcpstat_u32_bleed)
        out2, ret2 = det.observe_tcp_stats(
            raw_values={
                "network.tcp.activeopens": 55,
                "network.tcp.passiveopens": 0,
                "network.tcp.insegs": (1010 << 32) | 550,
                "network.tcp.outsegs": (2050 << 32) | 10200,
                "network.tcp.retranssegs": (3005 << 32) | 12,
            },
            metric_meta=meta,
            tcpconn_established=5,
            net_all_packets=1200,
        )
        self.assertTrue(det.tcpstat_u32_bleed)
        self.assertEqual(out2, 10200)
        self.assertEqual(ret2, 12)

        # Fast path on poll #1 when passiveopens > 0
        det2 = DarwinQuirkDetector()
        det2.configure_target("darwin", "arm64", meta)
        out_f, ret_f = det2.observe_tcp_stats(
            raw_values={
                "network.tcp.activeopens": (42 << 32) | 100,
                "network.tcp.passiveopens": (99 << 32) | 42,
                "network.tcp.insegs": 500,
                "network.tcp.outsegs": (777 << 32) | 9000,
                "network.tcp.retranssegs": (888 << 32) | 7,
            },
            metric_meta=meta,
            tcpconn_established=3,
            net_all_packets=1000,
        )
        self.assertTrue(det2.tcpstat_u32_bleed)
        self.assertEqual(out_f, 9000)
        self.assertEqual(ret_f, 7)

    def test_q3_tcp_stats_gated_and_auto_clear(self) -> None:
        det = DarwinQuirkDetector()
        det.configure_target("darwin", "arm64", {"network.tcp.outsegs": {"type": "u64"}})
        zeros = {"network.tcp.insegs": 0, "network.tcp.outsegs": 0, "network.tcp.retranssegs": 0}
        det.observe_tcp_stats(raw_values=zeros, metric_meta={}, tcpconn_established=12, net_all_packets=1000)
        self.assertFalse(det.tcp_stats_gated)
        o2, r2 = det.observe_tcp_stats(raw_values=zeros, metric_meta={}, tcpconn_established=12, net_all_packets=1100)
        self.assertTrue(det.tcp_stats_gated)
        self.assertIsNone(o2)
        self.assertIsNone(r2)
        # Clears immediately once outsegs > 0
        o3, r3 = det.observe_tcp_stats(
            raw_values={"network.tcp.insegs": 10, "network.tcp.outsegs": 20, "network.tcp.retranssegs": 1},
            metric_meta={},
            tcpconn_established=12,
            net_all_packets=1200,
        )
        self.assertFalse(det.tcp_stats_gated)
        self.assertEqual((o3, r3), (20, 1))

    def test_q4_disk_await_ns_shadow(self) -> None:
        self.assertTrue(is_darwin_disk_await_ns_shadow({"pmid": "78.7.78", "units": "nanosec"}))
        self.assertTrue(is_darwin_disk_await_ns_shadow({"pmid": "78.7.78", "units": "millisec"}))
        self.assertFalse(is_darwin_disk_await_ns_shadow({"pmid": "511.0.9", "units": "millisec"}))

    def test_q5_swap_alias_with_pageins_guard(self) -> None:
        det = DarwinQuirkDetector()
        det.configure_target("darwin", "arm64", {})
        # Fresh boot: both 0 must NOT latch Q5
        self.assertFalse(det.observe_swap_paging(swap_pagesin=0, mem_pageins=0, swap_used_bytes=0))
        self.assertFalse(det.observe_swap_paging(swap_pagesin=0, mem_pageins=0, swap_used_bytes=0))
        # Equal & mem_pageins > 0 across 2 polls while swap.used == 0 -> latches Q5
        self.assertFalse(det.observe_swap_paging(swap_pagesin=5000, mem_pageins=5000, swap_used_bytes=0))
        self.assertTrue(det.observe_swap_paging(swap_pagesin=5050, mem_pageins=5050, swap_used_bytes=0))
        # Clears when swap.pagesin diverges
        self.assertFalse(det.observe_swap_paging(swap_pagesin=12, mem_pageins=5100, swap_used_bytes=0))

    def test_q6_proc_auth_degraded(self) -> None:
        det = DarwinQuirkDetector()
        det.configure_target("darwin", "arm64", {})
        self.assertTrue(det.observe_proc_visibility(nprocs_host=300, total_proc_rows=100, zero_rss_and_cpu_rows=95))
        self.assertIn("PROC_AUTH_DEGRADED", det.active_quirks())
        self.assertFalse(det.observe_proc_visibility(nprocs_host=300, total_proc_rows=100, zero_rss_and_cpu_rows=10))


class TestSecurityBridgeAndShipper(unittest.TestCase):
    def test_pmproxy_non_loopback_http_rejected_by_default(self) -> None:
        with mock.patch("pmhost.pmcd_client.socket.getaddrinfo") as m_gai:
            m_gai.return_value = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.20.30.40", 44322))]
            with self.assertRaises(ValueError):
                resolve_and_validate_pmproxy_url("http://mac-ci-01.corp:44322", allow_insecure_pmproxy=False)
            # Explicit opt-in succeeds
            scheme, host, ip, port = resolve_and_validate_pmproxy_url(
                "http://mac-ci-01.corp:44322", allow_insecure_pmproxy=True
            )
            self.assertEqual((scheme, host, ip, port), ("http", "mac-ci-01.corp", "10.20.30.40", 44322))
            # HTTPS always succeeds
            scheme2, _, _, _ = resolve_and_validate_pmproxy_url(
                "https://mac-ci-01.corp:44322", allow_insecure_pmproxy=False
            )
            self.assertEqual(scheme2, "https")

    def test_pmcd_client_does_not_retry_timeout(self) -> None:
        client = PmcdPmapiClient(pmproxy_url="http://127.0.0.1:44322", hostspec="127.0.0.1:44321", timeout_sec=0.5)
        fake_conn = mock.MagicMock()
        fake_conn.request.side_effect = socket.timeout("timed out")
        with mock.patch.object(client, "_ensure_conn_unlocked", return_value=fake_conn):
            with self.assertRaises(PmapiError):
                client._get_json_unlocked("/pmapi/context")
        self.assertEqual(fake_conn.request.call_count, 1)

    def test_pcp_bridge_localmachine_treated_as_absent(self) -> None:
        # macOS libpcp emits machineid="localmachine"; must verify by short hostname, never "foreign"
        self.assertEqual(
            classify_identity({"machineid": "localmachine", "hostname": "macbook-pro.corp"}, None, "macbook-pro"),
            "connected",
        )
        self.assertEqual(
            classify_identity({"machineid": "localmachine", "hostname": "other-mac"}, None, "macbook-pro"),
            "foreign",
        )
        with mock.patch("pmhost.pcp_bridge.sys.platform", "darwin"):
            mid, _host = local_identity()
            self.assertIsNone(mid)

    def test_fleet_shipper_reads_canonical_pct_close_wait_and_darwin_metrics(self) -> None:
        snap = {
            "hostname": "mac-studio-01",
            "platform": {"os": "darwin", "provenance": {"psi": "synthesized: MODELLED"}},
            "collector": {"collect_ms": 18.4, "cpu_host_pct": 0.12, "rss_mb": 42.5},
            "cpu": {"total_pct": 22.0, "dpc_p99_pct": 0.0, "runq_per_core": 0.25, "steal_pct": 0.0},
            "memory": {"total_gb": 64.0, "avail_gb": 32.0, "swap_in_s": 0.5, "handles_pct": 12.3},
            "disk": {"read_await_ms": 1.2, "write_await_ms": 2.4, "active_pct": 8.0, "volumes": [{"mount": "/", "pct": 74.5}]},
            "network": {
                "retrans_pct": 0.1,
                "rtt_p50_ms": 4.2,
                "drops_s": 0.0,
                "state_counts": {"CLOSE-WAIT": 7, "ESTAB": 40},
                "sockets": [{"pid": 999, "process": "python3", "local": "10.0.0.2:55000", "remote": "10.0.0.9:443", "state": "ESTAB", "rtt_ms": 4.2}],
            },
            "psi": {"memory.full": [0.0, 0.0, 0.0]},
            "slo": {"slis": [{"id": "SLI-A7", "good": False}]},
            "processes": {"top_cpu": [{"pid": 999, "name": "python3", "cpu_pct": 12.0, "rss_mb": 128.0}]},
        }
        payload = build_fleet_heartbeat_payload(snap, host_id="mac-studio-01", machine_id="uuid-1", boot_id="b1")
        m = payload["metrics"]
        self.assertEqual(m["filesys.full_pct"], 74.5)  # type: ignore[index]
        self.assertEqual(m["socket.close_wait"], 7.0)  # type: ignore[index]
        self.assertEqual(m["mem.swap_in_s"], 0.5)  # type: ignore[index]
        self.assertEqual(m["fd.util_pct"], 12.3)  # type: ignore[index]
        self.assertEqual(m["agent.rss_mb"], 42.5)  # type: ignore[index]
        sock0 = payload["culprit_envelope"]["top_sockets"][0]  # type: ignore[index]
        self.assertEqual(sock0["comm"], "python3")
        self.assertEqual(sock0["rtt_ms"], 4.2)

    def test_create_collector_darwin_rejects_no_pmcd(self) -> None:
        with mock.patch("pmhost.collector.sys.platform", "darwin"):
            with self.assertRaises(RuntimeError):
                create_collector(use_pmcd=False)


if __name__ == "__main__":
    unittest.main()
