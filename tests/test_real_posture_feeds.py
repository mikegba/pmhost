"""Unit tests for Track 3: Real Plane C Posture & Cross-Layer Feed Integrations in pmhost."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from pmhost.posture_collector import (
    HostPostureEvaluator,
    _collect_cis_and_cgroup_controls,
    _collect_os_package_currency,
    load_infra_metadata,
)


class TestRealPostureFeeds(unittest.TestCase):
    def test_load_infra_metadata_enforces_flat_schema_and_sanitizes_html(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "infra.json"
            p.write_text(
                json.dumps(
                    {
                        "vm_uuid": "<b>vm-123</b>\x00\x1f",
                        "esxi_host": "esxi-prod-01.internal",
                        "k8s_cluster": "<script>alert(1)</script>eks-apse2",
                        "esxi_cpu_ready_pct": 11.456,
                        "k8s_cgroup_throttled_pct": 8.2,
                        "nested_dict": {"bad": "object"},
                        "nested_list": ["bad"],
                        "unknown_key": "ignored",
                        "out_of_range": 999.0,
                    }
                ),
                encoding="utf-8",
            )
            meta = load_infra_metadata(p)
            self.assertEqual(meta["vm_uuid"], "vm-123")
            self.assertEqual(meta["esxi_host"], "esxi-prod-01.internal")
            self.assertEqual(meta["k8s_cluster"], "alert(1)eks-apse2")
            self.assertEqual(meta["esxi_cpu_ready_pct"], 11.46)
            self.assertEqual(meta["k8s_cgroup_throttled_pct"], 8.2)
            self.assertNotIn("nested_dict", meta)
            self.assertNotIn("nested_list", meta)
            self.assertNotIn("unknown_key", meta)

    def test_load_infra_metadata_rejects_oversized_file(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / "big.json"
            p.write_bytes(b"{" + b" " * 17000 + b"}")
            self.assertEqual(load_infra_metadata(p), {})

    def test_linux_cis_sysctls_and_cgroup_v2_throttling(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            proc_sys = Path(tmp) / "proc_sys"
            (proc_sys / "kernel").mkdir(parents=True)
            (proc_sys / "fs").mkdir(parents=True)
            (proc_sys / "net" / "ipv4").mkdir(parents=True)
            (proc_sys / "kernel" / "randomize_va_space").write_text("0\n", encoding="utf-8")
            (proc_sys / "fs" / "protected_symlinks").write_text("1\n", encoding="utf-8")
            (proc_sys / "net" / "ipv4" / "ip_forward").write_text("1\n", encoding="utf-8")

            cg = Path(tmp) / "cpu.stat"
            cg.write_text("nr_periods 1000\nnr_throttled 125\nthrottled_usec 500000\n", encoding="utf-8")

            res = _collect_cis_and_cgroup_controls(
                "linux", proc_sys_root=proc_sys, cgroup_cpu_stat=cg
            )
            self.assertEqual(res["controls_checked"], 3)
            self.assertEqual(len(res["failed_controls"]), 2)
            self.assertAlmostEqual(float(res["cgroup_throttled_pct"]), 12.5, places=2)

    def test_package_currency_and_evaluator_attach_infra(self) -> None:
        curr = _collect_os_package_currency("windows")
        self.assertIn("patch_latency_days", curr)
        self.assertIn("source", curr)

        with tempfile.TemporaryDirectory() as tmp:
            infra_p = Path(tmp) / "infra.json"
            infra_p.write_text(
                json.dumps({"vm_uuid": "vm-007", "esxi_host": "esxi-01", "esxi_cpu_ready_pct": 4.5}),
                encoding="utf-8",
            )
            ev = HostPostureEvaluator(ttl_sec=60.0, infra_meta_path=infra_p)
            snap = {
                "platform": {"os": "windows", "provenance": {"psi": "synthesized: windows"}},
                "memory": {"total_gb": 32.0, "commit_limit_gb": 48.0},
                "network": {"sockets": []},
                "slo": {"slis": [{"id": "SLI-B1", "good": True}, {"id": "SLI-B2", "good": True}, {"id": "SLI-B3", "good": True}]},
                "pmie_rules": [],
            }
            env = ev.evaluate(snap, force=True)
            self.assertEqual(env["schema"], "pmhost.plane_c.v1")
            self.assertEqual(env["infra"]["vm_uuid"], "vm-007")
            self.assertEqual(env["infra"]["esxi_host"], "esxi-01")


if __name__ == "__main__":
    unittest.main()
