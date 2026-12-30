"""Tests for the pmproxy enrichment bridge (pure: an injected fetcher, no network)."""

from __future__ import annotations

import sys
import threading
import time
import unittest
from pathlib import Path
from typing import Any, Dict, List

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "tests"))

from _http_harness import is_connection_failure  # noqa: E402
from pmhost import pcp_bridge  # noqa: E402
from pmhost.pcp_bridge import BridgeError, PmproxyBridge, classify_identity  # noqa: E402

MID = "0123456789abcdef0123456789abcdef"
LABELS = {"hostname": "testhost", "machineid": MID}


class FakePmproxy:
    """Serves canned pmproxy REST answers; counters advance by the given step per fetch."""

    def __init__(self, labels: Dict[str, Any] = LABELS, step: int = 10) -> None:
        self.labels = labels
        self.step = step
        self.fetches = 0
        self.urls: List[str] = []
        self.fail_with: Any = None

    def __call__(self, url: str) -> Any:
        self.urls.append(url)
        if self.fail_with is not None:
            if isinstance(self.fail_with, Exception):
                raise self.fail_with
            return self.fail_with
        if "/pmapi/context" in url:
            return {"context": 1, "labels": self.labels}
        if "/pmapi/metric" in url:
            return {
                "metrics": [
                    {"name": "pmcd.agent.status"},
                    {"name": "pmcd.pmie.numrules"},
                    {"name": "pmcd.pmie.eval.true"},
                    {"name": "pmcd.pmie.eval.false"},
                    {"name": "pmcd.pmie.eval.unknown"},
                    {"name": "pmcd.pmie.configfile"},
                    {"name": "disk.s2d.read_cache_hit_pct"},
                ]
            }
        if "/pmapi/indom" in url and "agent.status" in url:
            return {"instances": [{"instance": 60, "name": "linux"}, {"instance": 3, "name": "proc"}, {"instance": 154, "name": "sockets"}]}
        if "/pmapi/indom" in url:
            return {"instances": [{"instance": 0, "name": "primary"}, {"instance": 4242, "name": "4242"}]}
        self.fetches += 1
        n = self.fetches * self.step
        return {
            "values": [
                {"name": "pmcd.agent.status", "instances": [{"instance": 60, "value": 0}, {"instance": 3, "value": 0}, {"instance": 154, "value": 2}]},
                {"name": "pmcd.pmie.numrules", "instances": [{"instance": 0, "value": 33}, {"instance": 4242, "value": 33}]},
                {"name": "pmcd.pmie.eval.true", "instances": [{"instance": 0, "value": n}, {"instance": 4242, "value": n}]},
                {"name": "pmcd.pmie.eval.false", "instances": [{"instance": 4242, "value": 2 * n}]},
                {"name": "pmcd.pmie.eval.unknown", "instances": [{"instance": 4242, "value": 0}]},
                {"name": "pmcd.pmie.configfile", "instances": [{"instance": 4242, "value": "/etc/pcp/pmie/config.default"}]},
                {"name": "disk.s2d.read_cache_hit_pct", "instances": [{"instance": None, "value": 99.5}]},
            ]
        }


class Clock:
    def __init__(self) -> None:
        self.t = 1000.0

    def __call__(self) -> float:
        return self.t


def _bridge(fake: FakePmproxy, identity=(MID, "testhost"), clock=None) -> PmproxyBridge:
    return PmproxyBridge(base_url="http://pmproxy.test:44322", fetcher=fake, identity=identity, clock=clock or Clock())


class IdentityTest(unittest.TestCase):
    def test_machine_id_is_decisive_when_both_sides_have_one(self) -> None:
        self.assertEqual(classify_identity({"machineid": MID, "hostname": "other"}, MID, "testhost"), "connected")
        self.assertEqual(classify_identity({"machineid": "f" * 32, "hostname": "testhost"}, MID, "testhost"), "foreign")

    def test_hostname_fallback_ignores_case_and_domain(self) -> None:
        self.assertEqual(classify_identity({"hostname": "TESTHOST.corp.example"}, None, "testhost"), "connected")
        self.assertEqual(classify_identity({"hostname": "otherhost"}, None, "testhost"), "foreign")

    def test_no_identity_labels_is_unverified(self) -> None:
        self.assertEqual(classify_identity({}, MID, "testhost"), "unverified")
        self.assertEqual(classify_identity({"machineid": "", "hostname": ""}, MID, "testhost"), "unverified")
        self.assertEqual(
            classify_identity({"hostname": "testhost"}, MID, "testhost"),
            "unverified",
            "when local host has a machine_id, remote must also supply machineid (prevents WSL matching Windows host)",
        )


class PollTest(unittest.TestCase):
    def test_connected_summary(self) -> None:
        fake, clock = FakePmproxy(), Clock()
        bridge = _bridge(fake, clock=clock)
        bridge.poll_once()
        snap = bridge.snapshot()
        self.assertEqual(snap["status"], "connected")
        self.assertEqual((snap["agents_total"], snap["agents_failed"]), (3, ["sockets"]))
        self.assertEqual([p["pid"] for p in snap["pmie"]], [4242], "the 'primary' alias must not be counted twice")
        self.assertEqual(snap["pmie"][0]["rules"], 33)
        self.assertIsNone(snap["pmie"][0]["true_per_s"], "no rate from a single sample")
        self.assertFalse(snap["pmdasockets"])

    def test_rates_from_two_polls(self) -> None:
        fake, clock = FakePmproxy(step=10), Clock()
        bridge = _bridge(fake, clock=clock)
        bridge.poll_once()
        clock.t += 5.0
        bridge.poll_once()
        pmie = bridge.snapshot()["pmie"][0]
        self.assertEqual((pmie["true_per_s"], pmie["false_per_s"], pmie["unknown_per_s"]), (2.0, 4.0, 0.0))

    def test_counter_reset_gives_no_rate_rather_than_a_negative_one(self) -> None:
        fake, clock = FakePmproxy(step=10), Clock()
        bridge = _bridge(fake, clock=clock)
        bridge.poll_once()
        clock.t += 5.0
        fake.fetches = -5  # pmie restarted: counters went backwards
        bridge.poll_once()
        self.assertIsNone(bridge.snapshot()["pmie"][0]["true_per_s"])

    def test_foreign_pmproxy_is_not_used(self) -> None:
        fake = FakePmproxy(labels={"hostname": "windows-host", "machineid": "f" * 32})
        bridge = _bridge(fake)
        bridge.poll_once()
        snap = bridge.snapshot()
        self.assertEqual(snap["status"], "foreign")
        self.assertIn("windows-host", snap["error"])
        self.assertNotIn("pmie", snap)
        self.assertEqual(fake.fetches, 0, "no metric fetch from a pmproxy for another host")

    def test_unverified_pmproxy_is_not_used(self) -> None:
        fake = FakePmproxy(labels={})
        bridge = _bridge(fake)
        bridge.poll_once()
        self.assertEqual(bridge.snapshot()["status"], "unverified")
        self.assertEqual(fake.fetches, 0)

    def test_failures_are_contained_and_reported(self) -> None:
        # (failure served by pmproxy, text the published error must contain)
        cases = [
            (BridgeError("ConnectionRefusedError: refused"), "refused"),
            (["not", "an", "object"], "not an object"),
            ({"labels": LABELS, "values": "not a list"}, "no 'values' list"),
        ]
        for failure, expected in cases:
            fake, clock = FakePmproxy(), Clock()
            bridge = _bridge(fake, clock=clock)
            bridge.poll_once()  # connected first
            self.assertEqual(bridge.snapshot()["status"], "connected")
            fake.fail_with = failure
            clock.t += 5.0
            bridge.poll_once()  # must not raise
            snap = bridge.snapshot()
            self.assertEqual(snap["status"], "unreachable", failure)
            self.assertIn(expected, snap["error"], failure)
            self.assertEqual(snap["updated_s_ago"], 0.0, "the failure must be published by this poll")

    def test_identity_is_rechecked_periodically(self) -> None:
        fake, clock = FakePmproxy(), Clock()
        bridge = _bridge(fake, clock=clock)
        bridge.poll_once()
        fake.labels = {"hostname": "replaced", "machineid": "e" * 32}
        clock.t += pcp_bridge.IDENTITY_RECHECK_S - 1
        bridge.poll_once()
        self.assertEqual(bridge.snapshot()["status"], "connected")
        clock.t += 2
        bridge.poll_once()
        self.assertEqual(bridge.snapshot()["status"], "foreign")

    def test_off_disables_the_bridge(self) -> None:
        fake = FakePmproxy()
        bridge = PmproxyBridge(base_url="off", fetcher=fake, identity=(MID, "testhost"))
        bridge.start()
        bridge.poll_once()
        self.assertEqual(bridge.snapshot()["status"], "disabled")
        self.assertEqual(fake.urls, [])
        self.assertIsNone(bridge._thread)


class DescribeTest(unittest.TestCase):
    def test_connected_line_reports_pmie_and_pmda_health(self) -> None:
        fake, clock = FakePmproxy(step=10), Clock()
        bridge = _bridge(fake, clock=clock)
        bridge.poll_once()
        clock.t += 5.0
        bridge.poll_once()
        self.assertEqual(
            pcp_bridge.describe(bridge.snapshot()),
            "PCP pmie: 1 process • 33 rules • 2.00 true/s • PMDAs 2/3 OK (down: sockets)",
        )

    def test_not_connected_line_says_why(self) -> None:
        self.assertEqual(
            pcp_bridge.describe({"status": "foreign", "error": "pmproxy reports winhost, not this host"}),
            "PCP pmproxy: foreign — pmproxy reports winhost, not this host",
        )
        self.assertEqual(pcp_bridge.describe({"status": "disabled"}), "PCP pmproxy bridge: off (PMHOST_PMPROXY=off)")

    def test_no_pmie_is_stated_not_hidden(self) -> None:
        line = pcp_bridge.describe({"status": "connected", "pmie": [], "agents_total": 5, "agents_failed": []})
        self.assertEqual(line, "PCP pmie: not running • PMDAs 5/5 OK")


class NonBlockingTest(unittest.TestCase):
    def test_snapshot_does_not_wait_for_a_slow_pmproxy(self) -> None:
        release = threading.Event()

        def slow(url: str) -> Any:
            release.wait(5)
            raise BridgeError("timed out")

        bridge = PmproxyBridge(base_url="http://pmproxy.test:44322", fetcher=slow, identity=(MID, "testhost")).start()
        try:
            t0 = time.monotonic()
            snap = bridge.snapshot()
            self.assertLess(time.monotonic() - t0, 0.05)
            self.assertEqual(snap["status"], "unreachable")
        finally:
            release.set()
            bridge.stop()


@unittest.skipUnless(sys.platform.startswith("linux"), "live check against this host's pmproxy")
class LivePmproxyTest(unittest.TestCase):
    def test_bridge_against_the_local_pmproxy(self) -> None:
        bridge = PmproxyBridge()
        bridge.poll_once()
        snap = bridge.snapshot()
        if snap["status"] == "disabled":
            self.skipTest("bridge disabled (PMHOST_PMPROXY=off)")
        if snap["status"] == "unreachable":
            if is_connection_failure(snap.get("error")):
                self.skipTest(f"no pmproxy reachable: {snap['error']}")
            self.fail(f"pmproxy reachable but returned an error: {snap['error']}")
        self.assertIn(snap["status"], ("connected", "foreign", "unverified"))
        if snap["status"] == "connected":
            self.assertGreater(snap["agents_total"], 0)


class LiveGuardClassificationTest(unittest.TestCase):
    def test_connection_failure_skips_while_http_error_reply_fails(self) -> None:
        from unittest import mock

        self.assertTrue(is_connection_failure("ConnectionRefusedError: [Errno 111] Connection refused"))
        self.assertTrue(is_connection_failure("TimeoutError: timed out"))
        self.assertTrue(is_connection_failure("PermissionError: [WinError 10013] Forbidden"))
        self.assertTrue(is_connection_failure("not polled yet"))
        self.assertFalse(is_connection_failure("HTTP 400 from /pmapi/fetch"))
        self.assertFalse(is_connection_failure("HTTP 503 from /pmapi/context"))
        self.assertFalse(is_connection_failure("pmproxy fetch answer has no 'values' list"))

        case = LivePmproxyTest("test_bridge_against_the_local_pmproxy")
        with mock.patch.object(PmproxyBridge, "poll_once"), mock.patch.object(
            PmproxyBridge, "snapshot", return_value={"status": "unreachable", "error": "HTTP 400 from /pmapi/fetch"}
        ):
            with self.assertRaises(AssertionError) as ctx:
                case.test_bridge_against_the_local_pmproxy()
            self.assertIn("HTTP 400", str(ctx.exception))

        with mock.patch.object(PmproxyBridge, "poll_once"), mock.patch.object(
            PmproxyBridge, "snapshot", return_value={"status": "unreachable", "error": "ConnectionRefusedError: refused"}
        ):
            with self.assertRaises(unittest.SkipTest):
                case.test_bridge_against_the_local_pmproxy()

    def test_persocket_metrics_summarised_and_merged_into_snapshot(self) -> None:
        from pmhost.collector import create_collector
        from test_linux_collector import _minimal_snapshot

        values = {
            "pmcd.agent.status": {154: 0},
            "network.persocket.state": {1: 5},
            "network.persocket.round_trip.rtt": {1: 14.5},
            "network.persocket.sendq": {1: 2048},
            "network.persocket.recvq": {1: 512},
            "network.persocket.pid": {1: 4242},
        }
        summary = pcp_bridge.summarise(
            values,
            {154: "sockets"},
            {},
            None,
            1000.0,
            sock_names={1: "127.0.0.1:443->127.0.0.1:50000"},
        )
        self.assertTrue(summary["pmdasockets"])
        self.assertEqual(len(summary["persocket"]), 1)
        self.assertEqual(summary["persocket"][0]["rtt_ms"], 14.5)

        c = create_collector(history_len=60)
        self.addCleanup(c.close)
        snap = _minimal_snapshot("linux")
        snap["platform"]["provenance"] = {"network.rtt": "unavailable: sock_diag failed"}
        snap["network"]["sockets"] = [
            {"local": "127.0.0.1:443", "remote": "127.0.0.1:50000", "rtt_ms": None, "sendq_b": None, "recvq_b": None, "pid": -1}
        ]
        snap["pcp"] = {"status": "connected", "persocket": summary["persocket"]}
        c._merge_pcp_persocket(snap)
        self.assertEqual(snap["network"]["sockets"][0]["rtt_ms"], 14.5)
        self.assertEqual(snap["network"]["sockets"][0]["sendq_b"], 2048)
        self.assertEqual(snap["network"]["sockets"][0]["pid"], 4242)
        self.assertEqual(snap["network"]["rtt_p99_ms"], 14.5)
        self.assertIn("pmdasockets", snap["platform"]["provenance"]["network.rtt"])

    def test_slice_s10_vocabulary_hidepid_and_biolatency(self) -> None:
        from pmhost.collector import create_collector
        from pmhost.linux_collector import (
            parse_proc_mount_options,
            proc_hides_pids,
            socket_owner_hidden,
        )
        from pmhost.pcp_catalog import OS_VOCABULARY, vocabulary_for_os
        from test_linux_collector import _minimal_snapshot

        # NIT-001: canonical OS vocabulary table
        self.assertEqual(vocabulary_for_os("linux")["irq_label"], "softirq + hardirq %")
        self.assertEqual(vocabulary_for_os("windows")["irq_label"], "DPC + ISR %")
        self.assertEqual(set(OS_VOCABULARY["linux"].keys()), set(OS_VOCABULARY["windows"].keys()))

        # NIT-002: /proc mount option parsing & hidepid socket owner classification
        opts = parse_proc_mount_options("proc /proc proc rw,nosuid,nodev,noexec,relatime,hidepid=2 0 0\n")
        self.assertTrue(proc_hides_pids(opts))
        self.assertTrue(proc_hides_pids(parse_proc_mount_options("proc /proc proc rw,subset=pid 0 0\n")))
        self.assertFalse(proc_hides_pids(parse_proc_mount_options("proc /proc proc rw,relatime,hidepid=0 0 0\n")))
        self.assertTrue(
            socket_owner_hidden(-1, 1001, 9999, set(), hidepid_active=True, self_uid=1000),
            "other-uid socket under hidepid is classified as owner_hidden",
        )
        self.assertFalse(
            socket_owner_hidden(-1, 1000, 9999, set(), hidepid_active=True, self_uid=1000),
            "same-uid unmatched socket without EACCES is not hidden by hidepid",
        )

        # NIT-003: biolatency extraction and provenance upgrade
        values = {
            "pmcd.agent.status": {1: 0},
            "bpf.biolatency.p50_ms": {0: 1.25},
            "bpf.biolatency.p99_ms": {0: 8.75},
        }
        summary = pcp_bridge.summarise(values, {1: "bpf"}, {}, None, 1000.0)
        self.assertEqual(summary["biolatency"], {"p50_ms": 1.25, "p99_ms": 8.75})

        c = create_collector(history_len=60)
        self.addCleanup(c.close)
        snap = _minimal_snapshot("linux")
        snap["platform"]["provenance"] = {
            "disk.read_p50_ms": "derived: temporal P50",
            "disk.read_p99_ms": "derived: temporal P99",
        }
        snap["pcp"] = {"status": "connected", "persocket": [{"name": "a->b"}], "biolatency": summary["biolatency"]}
        c._merge_pcp_persocket(snap)
        self.assertEqual(snap["disk"]["read_p50_ms"], 1.25)
        self.assertEqual(snap["disk"]["read_p99_ms"], 8.75)
        self.assertIn("biolatency", snap["platform"]["provenance"]["disk.read_p99_ms"])


if __name__ == "__main__":
    unittest.main()
