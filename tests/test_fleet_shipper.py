"""Unit tests for pmhost.fleet_shipper (Track 1: authenticated outbound edge shipper)."""

from __future__ import annotations

import os
import stat
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from pmhost.fleet_shipper import (
    FleetEdgeShipper,
    build_fleet_heartbeat_payload,
    check_private_key_permissions,
    resolve_and_validate_target,
    sign_fleet_payload,
)


class TestFleetShipper(unittest.TestCase):
    def test_ssrf_blocks_metadata_link_local_and_credentials(self) -> None:
        for bad_url in [
            "http://169.254.169.254:80",
            "http://metadata.google.internal:80",
            "http://0.0.0.0:8775",
            "http://[::ffff:169.254.169.254]:8775",
            "http://user:pass@127.0.0.1:8775",
            "ftp://127.0.0.1:8775",
        ]:
            with self.assertRaises(ValueError, msg=f"Should block {bad_url}"):
                resolve_and_validate_target(bad_url)

    def test_allows_loopback_target(self) -> None:
        scheme, host, ip, port = resolve_and_validate_target("http://127.0.0.1:8775")
        self.assertEqual((scheme, host, ip, port), ("http", "127.0.0.1", "127.0.0.1", 8775))

    def test_hmac_signature_is_deterministic(self) -> None:
        sig1, ts1 = sign_fleet_payload(b'{"host_id":"h1"}', "secret-key", timestamp=1700000000)
        sig2, ts2 = sign_fleet_payload(b'{"host_id":"h1"}', "secret-key", timestamp=1700000000)
        self.assertEqual(sig1, sig2)
        self.assertEqual(ts1, 1700000000)
        self.assertEqual(ts2, 1700000000)
        self.assertEqual(len(sig1), 64)

    def test_build_payload_includes_plane_a_b_c_on_degraded_tick(self) -> None:
        snap = {
            "hostname": "edge-01",
            "platform": {"os": "linux", "provenance": {"psi": "measured: /proc/pressure"}},
            "cpu": {"total_pct": 92.5, "dpc_p99_pct": 14.0, "runq_per_core": 2.4, "steal_pct": 1.0},
            "memory": {"total_gb": 32.0, "avail_gb": 8.0},
            "disk": {"read_await_ms": 48.0, "write_await_ms": 62.0, "active_pct": 95.0, "volumes": [{"used_pct": 81.2}]},
            "network": {
                "retrans_pct": 0.4,
                "rtt_p50_ms": 12.0,
                "state_counts": {"CLOSE_WAIT": 3},
                "sockets": [{"pid": 1234, "process": "postgres", "local": "10.0.0.5:5432", "remote": "10.0.0.9:51000", "state": "ESTAB", "rtt_ms": 12.0}],
            },
            "psi": {"memory.full": [18.5, 12.0, 6.0]},
            "slo": {"slis": [{"id": "SLI-A6", "good": False}, {"id": "SLI-A4", "good": True}]},
            "processes": {"top_cpu": [{"pid": 1234, "name": "postgres", "cpu_pct": 75.0, "rss_mb": 4096.0}]},
            "posture": {
                "schema": "pmhost.plane_c.v1",
                "lenses": {"software": "Current", "patch": "Patched", "config": "Sound", "security": "Hardened", "observability": "Diagnosable"},
                "infra": {"esxi_host": "esxi-01.corp", "vm_uuid": "vm-uuid-99"},
            },
        }
        payload = build_fleet_heartbeat_payload(
            snap,
            host_id="edge-01",
            machine_id="mid-01",
            boot_id="boot-1",
            role="sql-prod",
            az="use1-az2",
            rack="R04",
        )
        self.assertTrue(payload["psi_native"])
        self.assertEqual(payload["role"], "sql-prod")
        self.assertEqual(payload["az"], "use1-az2")
        self.assertEqual(payload["metrics"]["storage.await_ms"], 62.0)  # type: ignore[index]
        self.assertIn("culprit_envelope", payload)
        self.assertEqual(payload["culprit_envelope"]["primary_domain"], "storage")  # type: ignore[index]
        self.assertEqual(payload["infra_meta"]["esxi_host"], "esxi-01.corp")  # type: ignore[index]

    def test_shipper_records_error_without_raising(self) -> None:
        shipper = FleetEdgeShipper(
            lambda: {"hostname": "test-host", "platform": {"os": "linux", "provenance": {}}},
            pmfleet_url="http://169.254.169.254:8775",
            host_id="test-host",
            machine_id="mid-test",
        )
        ok, err = shipper.ship_once()
        self.assertFalse(ok)
        self.assertIsNotNone(err)
        self.assertEqual(shipper.sent_err, 1)

    def test_posix_key_permission_guard(self) -> None:
        if os.name == "nt":
            # On Windows the POSIX mode check is a clean no-op
            check_private_key_permissions(__file__)
            return
        with tempfile.NamedTemporaryFile(delete=False) as tf:
            path = tf.name
        try:
            os.chmod(path, stat.S_IRUSR | stat.S_IWUSR | stat.S_IRGRP)
            with self.assertRaises(PermissionError):
                check_private_key_permissions(path)
            os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
            check_private_key_permissions(path)
        finally:
            os.unlink(path)


if __name__ == "__main__":
    unittest.main()
