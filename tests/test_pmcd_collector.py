"""Unit & mock-PMAPI integration tests for pmhost PMCD-first collector (via pmproxy PMAPI)."""

from __future__ import annotations

import json
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, List
from urllib.parse import parse_qs, urlparse

from pmhost.pmcd_client import (
    CounterRateTracker,
    PmcdPmapiClient,
    is_localhost_hostspec,
    resolve_and_validate_pmproxy_url,
    scale_space_to_bytes,
    scale_time_to_seconds,
    validate_hostspec,
)
from pmhost.pmcd_collector import PmcdHostTelemetryCollector


class _MockPmproxyState:
    def __init__(self, *, os_sysname: str = "Linux", nodename: str = "prod-lnx-01") -> None:
        self.os_sysname = os_sysname
        self.nodename = nodename
        self.context_id = 100
        self.fetch_calls = 0
        self.expire_once = False
        self.base_ts = 1700000000.0


def _make_mock_pmproxy(state: _MockPmproxyState) -> ThreadingHTTPServer:
    class _Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            pass

        def _send_json(self, code: int, obj: Dict[str, Any]) -> None:
            body = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            qs = parse_qs(parsed.query)
            if parsed.path == "/pmapi/context":
                state.context_id += 1
                self._send_json(
                    200,
                    {
                        "context": state.context_id,
                        "hostspec": qs.get("hostspec", ["127.0.0.1"])[0],
                        "labels": {"hostname": state.nodename, "machineid": f"mid-{state.nodename}"},
                    },
                )
                return

            if parsed.path == "/pmapi/metric":
                names = (qs.get("names", [""])[0]).split(",")
                units_cpu = "microsec" if state.os_sysname == "Windows" else "millisec"
                catalog = {
                    "hinv.ncpu": {"type": "u32", "sem": "discrete", "units": "count", "indom": None},
                    "hinv.physmem": {"type": "u32", "sem": "discrete", "units": "Mbyte", "indom": None},
                    "kernel.uname.sysname": {"type": "string", "sem": "discrete", "units": "none", "indom": None},
                    "kernel.uname.release": {"type": "string", "sem": "discrete", "units": "none", "indom": None},
                    "kernel.uname.nodename": {"type": "string", "sem": "discrete", "units": "none", "indom": None},
                    "kernel.all.cpu.user": {"type": "u64", "sem": "counter", "units": units_cpu, "indom": None},
                    "kernel.all.cpu.sys": {"type": "u64", "sem": "counter", "units": units_cpu, "indom": None},
                    "kernel.all.cpu.idle": {"type": "u64", "sem": "counter", "units": units_cpu, "indom": None},
                    "kernel.all.load": {"type": "float", "sem": "instant", "units": "none", "indom": "60.2"},
                    "kernel.all.runnable": {"type": "u32", "sem": "instant", "units": "none", "indom": None},
                    "kernel.all.pressure.cpu.some.avg": {"type": "float", "sem": "instant", "units": "none", "indom": "60.2"},
                    "kernel.all.pressure.memory.full.avg": {"type": "float", "sem": "instant", "units": "none", "indom": "60.2"},
                    "mem.util.used": {"type": "u64", "sem": "instant", "units": "Kbyte", "indom": None},
                    "mem.util.available": {"type": "u64", "sem": "instant", "units": "Kbyte", "indom": None},
                    "disk.all.read": {"type": "u64", "sem": "counter", "units": "count", "indom": None},
                    "disk.all.read_bytes": {"type": "u64", "sem": "counter", "units": "Kbyte", "indom": None},
                    "disk.all.read_time": {"type": "u64", "sem": "counter", "units": "millisec", "indom": None},
                    "filesys.full": {"type": "double", "sem": "instant", "units": "none", "indom": "60.5"},
                    "filesys.capacity": {"type": "u64", "sem": "instant", "units": "Kbyte", "indom": "60.5"},
                    "filesys.used": {"type": "u64", "sem": "instant", "units": "Kbyte", "indom": "60.5"},
                    "network.tcp.retranssegs": {"type": "u64", "sem": "counter", "units": "count", "indom": None},
                    "network.tcp.outsegs": {"type": "u64", "sem": "counter", "units": "count", "indom": None},
                }
                metrics = [{"name": n, **catalog[n]} for n in names if n in catalog]
                self._send_json(200, {"context": state.context_id, "metrics": metrics})
                return

            if parsed.path == "/pmapi/indom":
                self._send_json(200, {"context": state.context_id, "instances": [{"instance": 0, "name": "/"}]})
                return

            if parsed.path == "/pmapi/fetch":
                if state.expire_once:
                    state.expire_once = False
                    self._send_json(410, {"message": "context expired"})
                    return
                state.fetch_calls += 1
                step = state.fetch_calls
                ts = state.base_ts + step * 1.0
                scale = 1000 if state.os_sysname == "Windows" else 1
                values: List[Dict[str, Any]] = [
                    {"name": "hinv.ncpu", "instances": [{"instance": None, "value": 8}]},
                    {"name": "hinv.physmem", "instances": [{"instance": None, "value": 32768}]},
                    {"name": "kernel.uname.sysname", "instances": [{"instance": None, "value": state.os_sysname}]},
                    {"name": "kernel.uname.release", "instances": [{"instance": None, "value": "6.8.0-generic"}]},
                    {"name": "kernel.uname.nodename", "instances": [{"instance": None, "value": state.nodename}]},
                    {"name": "kernel.all.cpu.user", "instances": [{"instance": None, "value": step * 2000 * scale}]},
                    {"name": "kernel.all.cpu.sys", "instances": [{"instance": None, "value": step * 1000 * scale}]},
                    {"name": "kernel.all.cpu.idle", "instances": [{"instance": None, "value": step * 5000 * scale}]},
                    {"name": "kernel.all.load", "instances": [{"instance": 0, "value": 1.5}, {"instance": 1, "value": 1.2}, {"instance": 2, "value": 1.0}]},
                    {"name": "kernel.all.runnable", "instances": [{"instance": None, "value": 2}]},
                    {"name": "kernel.all.pressure.cpu.some.avg", "instances": [{"instance": 0, "value": 3.5}, {"instance": 1, "value": 2.5}, {"instance": 2, "value": 1.5}]},
                    {"name": "kernel.all.pressure.memory.full.avg", "instances": [{"instance": 0, "value": 0.4}, {"instance": 1, "value": 0.3}, {"instance": 2, "value": 0.2}]},
                    {"name": "mem.util.used", "instances": [{"instance": None, "value": 16 * 1024 * 1024}]},
                    {"name": "mem.util.available", "instances": [{"instance": None, "value": 16 * 1024 * 1024}]},
                    {"name": "disk.all.read", "instances": [{"instance": None, "value": step * 100}]},
                    {"name": "disk.all.read_bytes", "instances": [{"instance": None, "value": step * 20480}]},
                    {"name": "disk.all.read_time", "instances": [{"instance": None, "value": step * 400}]},
                    {"name": "filesys.full", "instances": [{"instance": 0, "value": 54.2}]},
                    {"name": "filesys.capacity", "instances": [{"instance": 0, "value": 200 * 1024 * 1024}]},
                    {"name": "filesys.used", "instances": [{"instance": 0, "value": 108 * 1024 * 1024}]},
                    {"name": "network.tcp.retranssegs", "instances": [{"instance": None, "value": step * 1}]},
                    {"name": "network.tcp.outsegs", "instances": [{"instance": None, "value": step * 200}]},
                ]
                self._send_json(200, {"context": state.context_id, "timestamp": ts, "values": values})
                return

            self._send_json(404, {"message": "not found"})

    srv = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
    srv.daemon_threads = True
    return srv


class TestPmcdClientAndCollector(unittest.TestCase):
    def test_hostspec_validation_and_ssrf_guards(self) -> None:
        self.assertEqual(validate_hostspec("127.0.0.1:44321"), "127.0.0.1:44321")
        self.assertEqual(validate_hostspec("sql-01.internal:44321"), "sql-01.internal:44321")
        self.assertTrue(is_localhost_hostspec("127.0.0.1:44321"))
        self.assertTrue(is_localhost_hostspec("localhost"))
        self.assertFalse(is_localhost_hostspec("sql-01.internal:44321"))

        for bad in (
            "",
            "169.254.169.254:44321",
            "2852039166:44321",
            "[::ffff:169.254.169.254]:44321",
            "metadata.google.internal",
            "host?injected=1",
            "http://127.0.0.1:44321",
            "host:99999",
        ):
            with self.assertRaises(ValueError, msg=f"Should reject {bad!r}"):
                validate_hostspec(bad)

        with self.assertRaises(ValueError):
            resolve_and_validate_pmproxy_url("http://169.254.169.254:44322")

    def test_unit_scaling_and_counter_rate_wrap_and_reset(self) -> None:
        self.assertAlmostEqual(scale_time_to_seconds(1000.0, "millisec"), 1.0)
        self.assertAlmostEqual(scale_time_to_seconds(1_000_000.0, "microsec"), 1.0)
        self.assertAlmostEqual(scale_space_to_bytes(1024.0, "Kbyte"), 1024.0 * 1024.0)
        self.assertAlmostEqual(scale_space_to_bytes(1.0, "Mbyte"), 1024.0 * 1024.0)

        tracker = CounterRateTracker()
        self.assertIsNone(tracker.update("m", None, 100.0, 10.0))
        self.assertAlmostEqual(tracker.update("m", None, 150.0, 12.0), 25.0)
        # 32-bit unsigned counter wrap
        self.assertIsNone(tracker.update("w32", None, float((1 << 32) - 10), 10.0, metric_type="u32"))
        self.assertAlmostEqual(tracker.update("w32", None, 30.0, 12.0, metric_type="u32"), 20.0)
        # Counter reset on 64-bit returns None honestly
        self.assertIsNone(tracker.update("m", None, 5.0, 14.0, metric_type="u64"))

    def test_mock_pmproxy_remote_linux_collection_and_context_renewal(self) -> None:
        state = _MockPmproxyState(os_sysname="Linux", nodename="prod-lnx-01")
        srv = _make_mock_pmproxy(state)
        port = srv.server_address[1]
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        try:
            coll = PmcdHostTelemetryCollector(
                pmcd_host="prod-lnx-01.internal:44321",
                pmproxy_url=f"http://127.0.0.1:{port}",
                strict_pmcd=False,
                poll_interval_s=0.25,
                history_len=60,
            )
            try:
                # Force a 410 context expiry on next poll and verify seamless context renewal
                state.expire_once = True
                ok = coll._poll_pmcd_once()
                self.assertTrue(ok)
                snap = coll.sample()
                self.assertEqual(snap["platform"]["telemetry_source"], "pmcd")
                self.assertEqual(snap["platform"]["os"], "linux")
                self.assertEqual(snap["hostname"], "prod-lnx-01")
                self.assertEqual(snap["ncpu"], 8)
                # CPU busy = (2000+1000)/(2000+1000+5000) = 37.5%
                self.assertAlmostEqual(snap["cpu"]["total_pct"], 37.5, places=1)
                self.assertAlmostEqual(snap["disk"]["read_mb_s"], 20.0, places=1)
                self.assertAlmostEqual(snap["disk"]["read_await_ms"], 4.0, places=1)
                self.assertEqual(snap["disk"]["volumes"][0]["mount"], "/")
                self.assertAlmostEqual(snap["network"]["retrans_pct"], 0.5, places=2)
                self.assertTrue(str(snap["platform"]["provenance"]["psi"]).startswith("measured: pmcd"))
            finally:
                coll.close()
        finally:
            srv.shutdown()
            srv.server_close()

    def test_fallback_policy_localhost_vs_strict_vs_remote(self) -> None:
        # Unused loopback port -> connection refused immediately
        dead_proxy = "http://127.0.0.1:1"

        class _StubFallback:
            psi = {k: [1.0, 1.0, 1.0] for k in ("cpu.some", "memory.some", "memory.full", "io.some", "io.full", "irq.full")}
            load_1m = 0.5
            load_5m = 0.4
            load_15m = 0.3

            def _self_rss_bytes(self):
                return 1024

            def platform_info(self):
                return {"os": "windows", "kernel": "stub", "provenance": {"psi": "synthesized: stub"}}

            def _query_cpu(self):
                return {"total_pct": 12.0, "core_p50_pct": 10.0, "core_p99_pct": 20.0, "user_pct": 8.0, "sys_pct": 4.0, "dpc_pct": 0.1, "intr_pct": 0.1, "dpc_p50_pct": 0.1, "dpc_p99_pct": 0.2, "cores": [12.0], "freqs_mhz": [], "max_mhz": 0, "timer_ms": 15.625}

            def _query_memory(self):
                return {"total_gb": 16.0, "used_gb": 8.0, "avail_gb": 8.0, "cache_gb": 2.0, "commit_gb": 9.0, "commit_limit_gb": 20.0, "nonpaged_mb": 100.0, "paged_mb": 200.0, "used_pct": 50.0, "commit_pct": 45.0, "handles": 1000, "handles_pct": 0.4, "processes": 50, "threads": 500}

            def _query_disks_and_procs(self):
                return ({"read_mb_s": 1.0, "write_mb_s": 1.0, "read_await_ms": 1.0, "read_p50_ms": 1.0, "read_p99_ms": 2.0, "write_await_ms": 1.0, "write_p50_ms": 1.0, "write_p99_ms": 2.0, "active_pct": 2.0, "volumes": []}, {"top_cpu": [], "top_mem": [], "pid_map": {}})

            def _query_network_and_sockets(self, _pm):
                return {"rx_kb_s": 1.0, "tx_kb_s": 1.0, "rtt_p50_ms": 1.0, "rtt_p95_ms": 2.0, "rtt_p99_ms": 3.0, "sendq_p50_kb": 0.0, "sendq_p99_kb": 0.0, "sendq_max_kb": 0.0, "retrans_delta": 0, "retrans_pct": 0.0, "out_segs_per_s": None, "interfaces": [], "state_counts": {}, "attribution": {"sockets": 0, "hidden": 0, "unowned": 0, "unattributed": 0}, "sockets": []}

            def _update_psi_and_load(self, _c, _m, _d):
                return {k: 1.0 for k in self.psi}

            def close(self):
                pass

        # 1. Localhost + strict_pmcd=False -> uses local fallback cleanly
        c_local = PmcdHostTelemetryCollector(
            pmcd_host="127.0.0.1:44321",
            pmproxy_url=dead_proxy,
            strict_pmcd=False,
            fallback_collector=_StubFallback(),  # type: ignore[arg-type]
            timeout_sec=0.3,
            history_len=60,
        )
        try:
            self.assertEqual(c_local.platform_info()["telemetry_source"], "local_fallback")
            self.assertEqual(c_local.sample()["cpu"]["total_pct"], 12.0)
        finally:
            c_local.close()

        # 2. Localhost + strict_pmcd=True -> NEVER falls back; SLOs & holistic verdict honestly UNKNOWN
        c_strict = PmcdHostTelemetryCollector(
            pmcd_host="127.0.0.1:44321",
            pmproxy_url=dead_proxy,
            strict_pmcd=True,
            fallback_collector=_StubFallback(),  # type: ignore[arg-type]
            timeout_sec=0.3,
            history_len=60,
        )
        try:
            self.assertEqual(c_strict.platform_info()["telemetry_source"], "pmcd_unreachable")
            snap_strict = c_strict.sample()
            self.assertEqual(snap_strict["holistic"]["verdict"], "Unknown")
            self.assertIsNone(snap_strict["slo"]["lens_a"]["compliance_pct"])
            self.assertTrue(all(s["good"] is None for s in snap_strict["slo"]["slis"]))
        finally:
            c_strict.close()

        # 3. Remote host + strict_pmcd=False -> NEVER falls back to local OS counters; honestly UNKNOWN
        c_remote = PmcdHostTelemetryCollector(
            pmcd_host="remote-prod-99.internal:44321",
            pmproxy_url=dead_proxy,
            strict_pmcd=False,
            fallback_collector=_StubFallback(),  # type: ignore[arg-type]
            timeout_sec=0.3,
            history_len=60,
        )
        try:
            self.assertEqual(c_remote.platform_info()["telemetry_source"], "pmcd_unreachable")
            snap_remote = c_remote.sample()
            self.assertEqual(snap_remote["holistic"]["verdict"], "Unknown")
            self.assertIsNone(snap_remote["slo"]["lens_a"]["compliance_pct"])
        finally:
            c_remote.close()


if __name__ == "__main__":
    unittest.main()
