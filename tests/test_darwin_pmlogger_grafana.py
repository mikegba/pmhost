"""Unit tests for Wave W3: macOS pmlogger_archive.py hardening, configs, and Grafana dashboard/rules."""

from __future__ import annotations

import io
import json
import socket
import sys
import tempfile
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

REPO_ROOT = Path(__file__).resolve().parent.parent
GRAFANA = REPO_ROOT / "grafana"
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(GRAFANA))

from grafana.generate_dashboard import build_dashboard, lint_dashboard  # noqa: E402
from darwin_dashboard import build_darwin_dashboard, lint_darwin_dashboard  # noqa: E402
from darwin_rules import PMPROXY_SCRAPE_JOBS, SLIS, build_rules_yaml  # noqa: E402

from pmhost.pmlogger_archive import (  # noqa: E402
    DARWIN_ARCHIVE_METRICS,
    HORIZON_28D_MIN,
    _build_pmrep_env,
    _classify_column,
    discover_pmlogger_archives,
    query_pmlogger_horizon,
    resolve_darwin_derived_config,
    stream_parse_pmrep_csv,
)


class TestDarwinPmloggerArchive(unittest.TestCase):
    def test_darwin_derived_config_resolved_and_injected_into_pmrep_env(self) -> None:
        conf = resolve_darwin_derived_config()
        self.assertIsNotNone(conf)
        assert conf is not None
        self.assertTrue(conf.name == "darwin.conf")
        env = _build_pmrep_env(conf)
        self.assertIn(str(conf), env["PCP_DERIVED_CONFIG"])

    def test_classify_column_includes_darwin_disk_all_await(self) -> None:
        self.assertEqual(_classify_column("darwin.disk.all.await"), "disk_await")
        self.assertEqual(_classify_column("disk.all.await"), "disk_await")
        self.assertEqual(_classify_column("darwin.pressure.cpu.some"), "cpu_some")
        self.assertEqual(_classify_column("darwin.pressure.memory.full"), "mem_full")
        self.assertEqual(_classify_column("darwin.pressure.io.full"), "io_full")

    def test_nanosecond_disk_dev_await_rejected_as_unknown_never_false_bad(self) -> None:
        # Stock macOS 7.1.x archive with raw nanosecond disk.dev.await (value = 500000 ns = 0.5 ms)
        # MUST NOT be judged against 50ms threshold -> rejected -> minute is unknown, 0 bad minutes!
        lines_only_ns = [
            "Time,disk.dev.await[disk0]",
            ",nanosec",
            "2026-12-30 00:00:00,500000.0",
            "2026-12-30 00:01:00,800000.0",
        ]
        res = stream_parse_pmrep_csv(lines_only_ns)
        self.assertEqual(res["bad_minutes"], 0)
        self.assertEqual(res["good_minutes"], 0)
        self.assertEqual(res["judged_minutes"], 0)
        self.assertEqual(res["unknown_minutes"], HORIZON_28D_MIN)

        # Inline pmrep --csv-unit-info header format: `disk.dev.await[disk0](nanosec)` -> rejected!
        lines_inline_ns = [
            'Time,"disk.dev.await[disk0](nanosec)"',
            "2026-12-30 00:00:00,500000.0",
        ]
        res_inline = stream_parse_pmrep_csv(lines_inline_ns)
        self.assertEqual(res_inline["bad_minutes"], 0)
        self.assertEqual(res_inline["judged_minutes"], 0)

        # Proper millisecond darwin.disk.all.await replays cleanly
        lines_ms = [
            'Time,"darwin.pressure.cpu.some(pct)","darwin.disk.all.await(millisec)","filesys.full(pct)"',
            "2026-12-30 00:00:00,2.0,3.5,50.0",   # good
            "2026-12-30 00:01:00,2.0,75.0,50.0",  # bad (>=50ms)
        ]
        res_ms = stream_parse_pmrep_csv(lines_ms)
        self.assertEqual(res_ms["good_minutes"], 1)
        self.assertEqual(res_ms["bad_minutes"], 1)
        self.assertEqual(res_ms["judged_minutes"], 2)

    def test_auto_resolves_short_hostname_subdir_and_substitutes_darwin_metrics(self) -> None:
        short_host = socket.gethostname().split(".", 1)[0].strip()
        with tempfile.TemporaryDirectory() as tmp:
            parent = Path(tmp)
            sub = parent / short_host
            sub.mkdir()
            (sub / "20261230.00.00.meta").write_bytes(b"meta")
            found = discover_pmlogger_archives(parent)
            self.assertEqual(len(found), 1)
            self.assertEqual(found[0].parent, sub.resolve())

            # Mock pminfo reporting nanosec units -> query_pmlogger_horizon substitutes DARWIN_ARCHIVE_METRICS
            captured_cmds = []
            captured_envs = []

            def _fake_popen(cmd, **kwargs):
                captured_cmds.append(cmd)
                captured_envs.append(kwargs.get("env") or {})
                proc = MagicMock()
                proc.stdout = io.StringIO(
                    "Time,darwin.disk.all.await\n"
                    ",millisec\n"
                    "2026-12-30 00:00:00,4.2\n"
                )
                proc.poll.return_value = 0
                proc.wait.return_value = 0
                proc.returncode = 0
                return proc

            with (
                patch("pmhost.pmlogger_archive._archive_disk_await_is_nanosec", return_value=True),
                patch("pmhost.pmlogger_archive.subprocess.Popen", side_effect=_fake_popen),
            ):
                res = query_pmlogger_horizon(parent, pmrep_bin="pmrep")

            self.assertEqual(res["good_minutes"], 1)
            self.assertEqual(res["bad_minutes"], 0)
            self.assertIn("darwin.disk.all.await", captured_cmds[0])
            for m in DARWIN_ARCHIVE_METRICS:
                self.assertIn(m, captured_cmds[0])
            # Uses -e <darwin.conf>, -5, -I, --csv-unit-info without clobbering PCP_DERIVED_CONFIG
            self.assertIn("-5", captured_cmds[0])
            self.assertIn("-I", captured_cmds[0])
            self.assertIn("--csv-unit-info", captured_cmds[0])
            self.assertIn("-e", captured_cmds[0])
            e_idx = captured_cmds[0].index("-e")
            self.assertTrue(captured_cmds[0][e_idx + 1].endswith("darwin.conf"))

            # Explicit PCP_DERIVED_CONFIG="" opt-out must be preserved
            with patch.dict("os.environ", {"PCP_DERIVED_CONFIG": ""}):
                self.assertEqual(_build_pmrep_env().get("PCP_DERIVED_CONFIG"), "")

    def test_macos_pmlogger_and_pmie_configs_present_and_valid(self) -> None:
        pmlog = (REPO_ROOT / "deploy" / "macos" / "darwin.pmlogger.conf").read_text(encoding="utf-8")
        self.assertIn("mem.pressure.level", pmlog)
        self.assertIn("disk.all.total_read_time", pmlog)
        self.assertIn("vfs.files.count", pmlog)
        self.assertIn("thermal.pressure.level", pmlog)

        pmie = (REPO_ROOT / "deploy" / "macos" / "darwin.pmie").read_text(encoding="utf-8")
        self.assertIn("mem.pressure.level", pmie)
        self.assertIn("mem.compressor.thrashing_detected", pmie)
        self.assertIn("thermal.pressure.level", pmie)


class TestDarwinGrafana(unittest.TestCase):
    def test_darwin_dashboard_and_rules_pass_lint_and_explicit_ns_scaling(self) -> None:
        win = build_dashboard()
        darwin = build_darwin_dashboard(win)
        lint_dashboard(darwin)
        lint_darwin_dashboard(darwin)
        self.assertEqual(darwin["uid"], "pcp-darwin-health-slo")
        self.assertIn("macOS", darwin["title"])

        committed_json = (GRAFANA / "pcp_darwin_host_and_socket_health_dashboard.json").read_text(encoding="utf-8")
        self.assertEqual(json.dumps(darwin, indent=2) + "\n", committed_json)

        yaml_txt = build_rules_yaml()
        committed_yaml = (GRAFANA / "pcp_darwin_slo_recording_and_alert_rules.yml").read_text(encoding="utf-8")
        self.assertEqual(yaml_txt, committed_yaml)
        self.assertEqual(len(SLIS), 10)
        # Critical macOS invariants: proc PMDA matching, block-device filesys selector, / 1e9 ns scaling!
        self.assertIn('instname=~"darwin|darwin_proc|proc"', yaml_txt)
        self.assertIn('filesys_full{instname=~"^/dev/disk.*"}', yaml_txt)
        self.assertIn("/ 1e9 / on(host)", yaml_txt)
        self.assertNotIn("vector(0)", yaml_txt)
        self.assertIn("pcp-pmproxy-sockets", PMPROXY_SCRAPE_JOBS)
        self.assertIn("pcp-pmproxy-darwin-derived", PMPROXY_SCRAPE_JOBS)
        self.assertNotIn("darwin.pressure.cpu.some", PMPROXY_SCRAPE_JOBS["pcp-pmproxy"])


if __name__ == "__main__":
    unittest.main()
