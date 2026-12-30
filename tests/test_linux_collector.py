"""Unit and Linux integration tests for the cross-platform collector seam.

Run with:  python -m unittest discover -s tests -p "test_*.py"

The parser and rule tests are pure and run on every OS. The integration tests at the
bottom need a Linux kernel and are skipped elsewhere.
"""

from __future__ import annotations

import re
import socket
import struct
import sys
import unittest
from pathlib import Path
from unittest import mock

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from pmhost import collector as collector_mod  # noqa: E402
from pmhost.pcp_catalog import (  # noqa: E402
    LINUX_CATALOG_EXCLUDED,
    LINUX_CATALOG_OVERRIDES,
    PCP_METRIC_CATALOG,
    evaluate_pmie_rules,
    evaluate_sli_sample,
    metric_catalog_for,
)

IS_LINUX = sys.platform.startswith("linux")
if IS_LINUX:
    from pmhost import linux_collector as lc  # noqa: E402  (imports pwd: Linux only)

#: Keys the Windows backend emits per domain (from collector.py's _query_* return dicts).
#: The Linux backend must emit at least these so the shared catalog, SLIs and UIs work.
WINDOWS_SCHEMA = {
    "cpu": {"total_pct", "core_p50_pct", "core_p99_pct", "user_pct", "sys_pct", "dpc_pct", "intr_pct",
            "dpc_p50_pct", "dpc_p99_pct", "cores", "freqs_mhz", "max_mhz", "timer_ms", "load"},
    "memory": {"total_gb", "used_gb", "avail_gb", "cache_gb", "commit_gb", "commit_limit_gb", "nonpaged_mb",
               "paged_mb", "used_pct", "commit_pct", "handles", "handles_pct", "processes", "threads"},
    "disk": {"read_mb_s", "write_mb_s", "read_await_ms", "read_p50_ms", "read_p99_ms", "write_await_ms",
             "write_p50_ms", "write_p99_ms", "active_pct", "volumes"},
    "network": {"rx_kb_s", "tx_kb_s", "rtt_p50_ms", "rtt_p95_ms", "rtt_p99_ms", "sendq_p50_kb", "sendq_p99_kb",
                "sendq_max_kb", "retrans_delta", "retrans_pct", "out_segs_per_s", "interfaces", "state_counts",
                "sockets"},
}


def _minimal_snapshot(platform_os: str | None) -> dict:
    snap = {
        "cpu": {"total_pct": 10.0, "dpc_pct": 0.1, "intr_pct": 0.1, "timer_ms": 1.0, "cores": [10.0],
                "dpc_p99_pct": 0.2, "clocksource": "tsc", "steal_pct": 0.0},
        "memory": {"used_pct": 20.0, "avail_gb": 8.0, "commit_pct": 30.0, "commit_gb": 3.0,
                   "commit_limit_gb": 10.0, "handles": 100, "total_gb": 10.0},
        "disk": {"volumes": [{"pct": 50.0}]},
        "network": {"state_counts": {"CLOSE-WAIT": 0, "ESTAB": 1}, "interfaces": [], "sockets": []},
        "psi": {k: [0.0, 0.0, 0.0] for k in ("cpu.some", "memory.some", "memory.full", "io.some", "io.full", "irq.full")},
        "processes": {"top_cpu": [{"pid": 10}], "top_mem": [{"pid": 10}]},
        # A healthy collector self-measurement, so SLI-A2/A3 reflect the case under test.
        "collector": {"collect_ms": 45.0, "cpu_host_pct": 0.3, "rss_mb": 60.0, "gap_s": 1.0},
    }
    if platform_os is not None:
        snap["platform"] = {"os": platform_os}
    return snap


class PlatformRulesTest(unittest.TestCase):
    def test_snapshot_without_platform_keeps_windows_rule_set(self) -> None:
        rules = evaluate_pmie_rules(_minimal_snapshot(None))
        self.assertEqual(len(rules), 12)
        self.assertEqual(rules[-1]["id"], "WIN-TIMER")

    def test_windows_platform_keeps_windows_rule_set(self) -> None:
        ids = [r["id"] for r in evaluate_pmie_rules(_minimal_snapshot("windows"))]
        self.assertEqual(ids[-1], "WIN-TIMER")
        self.assertNotIn("CPU-STEAL", ids)

    def test_linux_replaces_timer_rule_and_keeps_rule_floor(self) -> None:
        snap = _minimal_snapshot("linux")
        rules = evaluate_pmie_rules(snap)
        ids = [r["id"] for r in rules]
        self.assertNotIn("WIN-TIMER", ids)
        self.assertEqual(ids[-2:], ["LNX-CLOCKSRC", "CPU-STEAL"])
        # SLI-A2/B2 require >= 12 evaluated rules; dropping WIN-TIMER must not break them.
        snap["pmie_rules"] = rules
        slis = {s["id"]: s["good"] for s in evaluate_sli_sample(snap)}
        self.assertTrue(slis["SLI-A2"])

    def test_linux_nanosecond_timer_does_not_fire_or_break_cpu_domain(self) -> None:
        snap = _minimal_snapshot("linux")
        snap["cpu"]["timer_ms"] = 1e-06
        rules = evaluate_pmie_rules(snap)
        self.assertFalse(any(r["fired"] for r in rules if r["Subsystem"] == "cpu"))
        snap["pmie_rules"] = rules
        slis = {s["id"]: s for s in evaluate_sli_sample(snap)}
        self.assertTrue(slis["SLI-B1"]["good"], slis["SLI-B1"]["detail"])

    def test_steal_rule_boundary(self) -> None:
        for steal, fired in ((10.0, False), (10.01, True)):
            snap = _minimal_snapshot("linux")
            snap["cpu"]["steal_pct"] = steal
            rule = next(r for r in evaluate_pmie_rules(snap) if r["id"] == "CPU-STEAL")
            self.assertIs(rule["fired"], fired, steal)

    def test_degraded_clocksource_fires_and_unknown_does_not(self) -> None:
        for clk, fired in (("hpet", True), ("tsc", False), ("unknown", False)):
            snap = _minimal_snapshot("linux")
            snap["cpu"]["clocksource"] = clk
            rule = next(r for r in evaluate_pmie_rules(snap) if r["id"] == "LNX-CLOCKSRC")
            self.assertIs(rule["fired"], fired, clk)


#: Windows-only vocabulary that a Linux operator must never be shown (mirrors the UI
#: vocabulary check in tests/validate_dashboards.py).
WINDOWS_ONLY_TERMS = re.compile(
    r"Windows|WINDOWS|windows\.pmie|\bNT\b|Win32|\bDPC\b|\bISR\b|Commit Charge|Nonpaged|"
    r"Paged Pool|Standby|Executive|250k|NTFS|commit_pct"
)


class LinuxCatalogTest(unittest.TestCase):
    def test_windows_catalog_is_returned_unchanged(self) -> None:
        self.assertIs(metric_catalog_for("windows"), PCP_METRIC_CATALOG)

    def test_linux_catalog_has_no_windows_vocabulary(self) -> None:
        catalog = metric_catalog_for("linux")
        self.assertGreater(len(catalog), 0)
        leaks = {
            f"{key}.{field}": WINDOWS_ONLY_TERMS.findall(value)
            for key, entry in catalog.items()
            for field, value in entry.items()
            if WINDOWS_ONLY_TERMS.search(value)
        }
        self.assertEqual(leaks, {})

    def test_memory_pressure_metric_is_named_for_the_overcommit_mode(self) -> None:
        self.assertEqual(metric_catalog_for("linux", 0)["mem.util.commit_pct"]["display_name"], "mem.util.backing_pct")
        strict = metric_catalog_for("linux", 2)["mem.util.commit_pct"]["display_name"]
        self.assertEqual(strict, "mem.util.committed_AS / commitLimit")
        # The strict-mode copy must not mutate the shared override table.
        self.assertEqual(LINUX_CATALOG_OVERRIDES["mem.util.commit_pct"]["display_name"], "mem.util.backing_pct")

    def test_linux_catalog_keeps_every_ui_lookup_key_except_excluded(self) -> None:
        self.assertEqual(set(metric_catalog_for("linux")), set(PCP_METRIC_CATALOG) - LINUX_CATALOG_EXCLUDED)

    def test_linux_rule_and_sli_text_has_no_windows_vocabulary(self) -> None:
        snap = _minimal_snapshot("linux")
        snap["memory"]["handles_pct"] = 1.0
        rules = evaluate_pmie_rules(snap)
        snap["pmie_rules"] = rules
        texts = [f"{r[k]}" for r in rules for k in ("name", "metric", "expr", "message")]
        texts += [f"{s[k]}" for s in evaluate_sli_sample(snap) for k in ("name", "metric", "detail")]
        self.assertGreater(len(texts), 0)
        self.assertEqual([t for t in texts if WINDOWS_ONLY_TERMS.search(t)], [])

    def test_sli_a5_uses_file_max_percentage_on_linux(self) -> None:
        snap = _minimal_snapshot("linux")
        snap["pmie_rules"] = evaluate_pmie_rules(snap)
        for pct, good in ((79.9, True), (80.0, False)):
            snap["memory"]["handles_pct"] = pct
            a5 = next(s for s in evaluate_sli_sample(snap) if s["id"] == "SLI-A5")
            self.assertIs(a5["good"], good, pct)


class StealInComputeSliTest(unittest.TestCase):
    """SLI-A4 on Linux counts hypervisor steal; the boundary matches the CPU-STEAL rule (> 10%)."""

    def _a4(self, platform_os: str | None, steal: float) -> dict:
        snap = _minimal_snapshot(platform_os)
        snap["cpu"]["steal_pct"] = steal
        snap["memory"]["handles_pct"] = 1.0
        snap["pmie_rules"] = evaluate_pmie_rules(snap)
        return next(s for s in evaluate_sli_sample(snap) if s["id"] == "SLI-A4")

    def test_steal_at_the_rule_threshold_is_still_good(self) -> None:
        self.assertTrue(self._a4("linux", 10.0)["good"])

    def test_steal_above_the_rule_threshold_breaches_a4(self) -> None:
        a4 = self._a4("linux", 10.01)
        self.assertFalse(a4["good"])
        self.assertIn("steal 10.01%", a4["detail"])

    def test_a4_breach_and_cpu_steal_rule_agree_at_every_boundary_value(self) -> None:
        for steal in (0.0, 9.99, 10.0, 10.01, 50.0):
            snap = _minimal_snapshot("linux")
            snap["cpu"]["steal_pct"] = steal
            rule = next(r for r in evaluate_pmie_rules(snap) if r["id"] == "CPU-STEAL")
            self.assertEqual(rule["fired"], not self._a4("linux", steal)["good"], steal)

    def test_windows_a4_ignores_steal(self) -> None:
        self.assertTrue(self._a4(None, 99.0)["good"])


class FactoryTest(unittest.TestCase):
    def test_unsupported_platform_fails_fast(self) -> None:
        with mock.patch.object(collector_mod.sys, "platform", "freebsd"):
            with self.assertRaisesRegex(RuntimeError, "no telemetry backend for platform 'freebsd'"):
                collector_mod.create_collector(history_len=60)

    def test_darwin_platform_dispatches_strict_pmcd_collector(self) -> None:
        with mock.patch.object(collector_mod.sys, "platform", "darwin"):
            coll = collector_mod.create_collector(history_len=60, pmproxy_url="http://127.0.0.1:1")
            try:
                self.assertEqual(type(coll).__name__, "PmcdHostTelemetryCollector")
                self.assertTrue(coll.strict_pmcd)  # type: ignore[attr-defined]
            finally:
                coll.close()


@unittest.skipUnless(IS_LINUX, "Linux parsers import pwd")
class LinuxParserTest(unittest.TestCase):
    PROC_STAT = (
        "cpu  100 5 50 800 10 3 7 2 0 0\n"
        "cpu0 50 5 25 400 5 1 4 1 0 0\n"
        "cpu1 50 0 25 400 5 2 3 1 0 0\n"
        "intr 12345\nctxt 999\n"
    )

    def test_parse_proc_stat(self) -> None:
        agg, cores = lc.parse_proc_stat(self.PROC_STAT)
        self.assertEqual(len(cores), 2)
        self.assertEqual(agg.softirq, 7)
        self.assertEqual(agg.total, 100 + 5 + 50 + 800 + 10 + 3 + 7 + 2)

    def test_parse_proc_stat_without_aggregate_fails_fast(self) -> None:
        with self.assertRaisesRegex(ValueError, "aggregate"):
            lc.parse_proc_stat("cpu0 1 2 3 4\n")

    def test_parse_proc_stat_tolerates_old_kernels_without_steal(self) -> None:
        agg, _ = lc.parse_proc_stat("cpu  1 2 3 4 5 6 7\n")
        self.assertEqual(agg.steal, 0)

    def test_parse_meminfo_scales_kb(self) -> None:
        mi = lc.parse_meminfo("MemTotal:  1024 kB\nHugePages_Total:  3\n")
        self.assertEqual(mi["MemTotal"], 1024 * 1024)
        self.assertEqual(mi["HugePages_Total"], 3)

    def test_parse_pressure(self) -> None:
        p = lc.parse_pressure(
            "some avg10=1.50 avg60=0.25 avg300=0.00 total=123\nfull avg10=0.00 avg60=0.00 avg300=0.00 total=7\n"
        )
        self.assertEqual(p["some"], (1.5, 0.25, 0.0, 123))
        self.assertEqual(p["full"][3], 7)

    def test_parse_pressure_empty(self) -> None:
        self.assertEqual(lc.parse_pressure(""), {})

    def test_parse_diskstats(self) -> None:
        line = "   8       0 sda 100 0 2000 50 200 0 4000 80 0 120 130 0 0 0 0\n"
        d = lc.parse_diskstats(line + "   8 1 short 1 2\n")["sda"]
        self.assertEqual((d.reads, d.read_sectors, d.read_ms), (100, 2000, 50))
        self.assertEqual((d.writes, d.write_sectors, d.write_ms, d.io_ticks_ms), (200, 4000, 80, 120))

    def test_parse_proc_pid_stat_with_hostile_comm(self) -> None:
        fields = ["S", "1"] + ["0"] * 5 + ["11", "0", "22", "0", "300", "40"] + ["0"] * 4 + ["9"] + ["0"] * 30
        text = "42 (evil) (name) x) " + " ".join(fields)
        comm, ticks, faults, threads = lc.parse_proc_pid_stat(text)
        self.assertEqual(comm, "evil) (name) x")
        self.assertEqual((ticks, faults, threads), (340, 33, 9))

    def test_process_display_name(self) -> None:
        name = lc.process_display_name
        self.assertEqual(name(b"/usr/bin/dockerd\x00-H\x00fd://\x00", "dockerd"), "dockerd")
        self.assertEqual(name(b"/usr/bin/python3\x00-m\x00pmhost.web_server\x00", "MainThread"), "python3 pmhost.web_server")
        self.assertEqual(name(b"/usr/bin/python3\x00/opt/app/serve.py\x00--port\x008\x00", "python3"), "python3 serve.py")
        self.assertEqual(name(b"node\x00--max-old-space-size=4096\x00", "node"), "node")
        self.assertEqual(name(b"", "kworker/0:1"), "kworker/0:1", "kernel threads have no cmdline")
        self.assertEqual(name(b"sshd: mg [priv]\x00", "sshd"), "sshd: mg [priv]", "a rewritten argv0 stays as written")
        self.assertLessEqual(len(name(b"/x/" + b"a" * 80 + b"\x00", "a")), 40)

    def test_parse_snmp_tcp(self) -> None:
        tcp = lc.parse_snmp_tcp("Ip: a b\nIp: 1 2\nTcp: OutSegs RetransSegs\nTcp: 1000 7\n")
        self.assertEqual(tcp, {"OutSegs": 1000, "RetransSegs": 7})
        with self.assertRaises(ValueError):
            lc.parse_snmp_tcp("Ip: a\nIp: 1\n")

    def test_parse_net_dev(self) -> None:
        text = (
            "Inter-|   Receive\n face |bytes\n"
            "  eth0: 1000 10 0 3 0 0 0 0 2000 20 0 4 0 0 0 0\n"
        )
        self.assertEqual(lc.parse_net_dev(text), {"eth0": (1000, 2000, 7)})

    def test_nearest_rank_percentile_boundaries(self) -> None:
        self.assertEqual(lc.nearest_rank_percentile([], 99), 0.0)
        self.assertEqual(lc.nearest_rank_percentile([5.0], 50), 5.0)
        vals = [float(i) for i in range(1, 101)]
        self.assertEqual(lc.nearest_rank_percentile(vals, 50), 50.0)
        self.assertEqual(lc.nearest_rank_percentile(vals, 99), 99.0)
        self.assertEqual(lc.nearest_rank_percentile(vals, 100), 100.0)

    def test_parse_inet_diag_msg_with_tcp_info(self) -> None:
        sockid = struct.pack(">HH", 443, 51000) + socket.inet_aton("10.0.0.1") + b"\0" * 12
        sockid += socket.inet_aton("10.0.0.2") + b"\0" * 12 + b"\0" * 12
        head = struct.pack("=BBBB", socket.AF_INET, 1, 0, 0) + sockid
        head += struct.pack("=IIIII", 0, 0, 4096, 1000, 777)
        tcp_info = bytearray(104)
        struct.pack_into("=I", tcp_info, 68, 15523)  # rtt usec
        struct.pack_into("=I", tcp_info, 100, 3)  # total_retrans
        attr = struct.pack("=HH", 4 + len(tcp_info), 2) + bytes(tcp_info)
        s = lc.parse_inet_diag_msg(head + attr)
        self.assertEqual((s.state, s.local, s.remote), ("ESTAB", "10.0.0.1:443", "10.0.0.2:51000"))
        self.assertEqual((s.send_queue_bytes, s.uid, s.inode), (4096, 1000, 777))
        self.assertEqual((s.rtt_ms, s.total_retrans), (15.523, 3))

    def test_parse_inet_diag_msg_without_tcp_info(self) -> None:
        head = struct.pack("=BBBB", socket.AF_INET, 6, 0, 0) + b"\0" * 48 + struct.pack("=IIIII", 0, 0, 0, 0, 0)
        s = lc.parse_inet_diag_msg(head)
        self.assertEqual(s.state, "TIME-WAIT")
        self.assertIsNone(s.rtt_ms)

    def test_parse_proc_net_tcp(self) -> None:
        text = (
            "  sl  local_address rem_address   st tx_queue:rx_queue tr tm->when retrnsmt   uid  timeout inode\n"
            "   0: 0100007F:1F90 0100007F:C350 01 00000400:00000000 00:00000000 00000000  1000        0 4242 1\n"
        )
        (s,) = lc.parse_proc_net_tcp(text, socket.AF_INET)
        self.assertEqual((s.state, s.local, s.remote), ("ESTAB", "127.0.0.1:8080", "127.0.0.1:50000"))
        self.assertEqual((s.send_queue_bytes, s.inode, s.rtt_ms), (1024, 4242, None))


@unittest.skipUnless(IS_LINUX, "reads the live Linux kernel")
class LinuxMemorySemanticsTest(unittest.TestCase):
    MEMINFO = (
        "MemTotal: 1000 kB\nMemAvailable: 600 kB\nBuffers: 10 kB\nCached: 100 kB\nShmem: 20 kB\n"
        "SwapTotal: 1000 kB\nSwapFree: 900 kB\nCommitLimit: 1500 kB\nCommitted_AS: 1800 kB\n"
        "SUnreclaim: 5 kB\nSReclaimable: 7 kB\n"
    )

    def _memory(self, overcommit: str) -> dict:
        files = {
            "/proc/meminfo": self.MEMINFO,
            "/proc/loadavg": "0.1 0.2 0.3 2/300 99",
        }
        optional = {"/proc/sys/vm/overcommit_memory": overcommit, "/proc/sys/fs/file-nr": "500 0 1000"}
        coll = object.__new__(lc.LinuxHostTelemetryCollector)
        with mock.patch.object(lc, "_read", side_effect=files.__getitem__), \
                mock.patch.object(lc, "_read_optional", side_effect=optional.get):
            return coll._query_memory()

    def test_heuristic_overcommit_uses_backing_store_pressure_not_commit_limit(self) -> None:
        # Committed_AS (1800) > CommitLimit (1500) is normal under heuristic overcommit and
        # must not be reported as commit exhaustion. Backing = (400 RAM + 100 swap) / 2000.
        m = self._memory("0")
        self.assertEqual(m["commit_pct"], 25.0)
        self.assertEqual(m["overcommit_mode"], 0)

    def test_strict_overcommit_uses_commit_limit(self) -> None:
        m = self._memory("2")
        self.assertEqual(m["commit_pct"], 120.0)

    def test_cache_excludes_shmem_and_handles_use_file_max(self) -> None:
        m = self._memory("0")
        self.assertAlmostEqual(m["cache_gb"], round(90 * 1024 / 1024**3, 1))
        self.assertEqual((m["handles"], m["handles_pct"]), (500, 50.0))


@unittest.skipUnless(IS_LINUX, "reads the live Linux kernel")
class LinuxIntegrationTest(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.coll = collector_mod.create_collector(history_len=60)
        cls.snap = cls.coll.sample(window_sec=60)

    def test_factory_returns_linux_backend(self) -> None:
        self.assertIsInstance(self.coll, lc.LinuxHostTelemetryCollector)
        self.assertEqual(self.snap["platform"]["os"], "linux")

    def test_snapshot_is_a_superset_of_the_windows_schema(self) -> None:
        for domain, keys in WINDOWS_SCHEMA.items():
            missing = keys - set(self.snap[domain])
            self.assertFalse(missing, f"{domain} missing {sorted(missing)}")

    def test_domains_are_populated(self) -> None:
        self.assertEqual(len(self.snap["cpu"]["cores"]), self.coll.ncpu)
        self.assertGreater(self.snap["memory"]["total_gb"], 0)
        self.assertGreater(len(self.snap["processes"]["top_mem"]), 0)
        self.assertEqual(len(self.snap["psi"]), 6)

    def test_sock_diag_returns_rtt_for_established_sockets(self) -> None:
        socks = lc.sock_diag_dump(socket.AF_INET) + lc.sock_diag_dump(socket.AF_INET6)
        self.assertGreater(len(socks), 0, "expected at least one TCP socket (listeners count)")
        estab = [s for s in socks if s.state == "ESTAB"]
        if not estab:
            self.skipTest("no ESTABLISHED sockets on this host to check RTT against")
        self.assertTrue(all(s.rtt_ms is not None for s in estab))

    def test_rule_and_sli_counts(self) -> None:
        self.assertEqual(len(self.snap["pmie_rules"]), 13)
        self.assertEqual(len(self.snap["slo"]["slis"]), 10)


if __name__ == "__main__":
    unittest.main()
