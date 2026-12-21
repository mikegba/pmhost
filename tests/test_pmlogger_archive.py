"""Unit tests for Track 2: 28-Day pmlogger Archive SLO Horizon (no VictoriaMetrics)."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from pmhost.pmlogger_archive import (
    HORIZON_28D_MIN,
    PmloggerHorizonReader,
    discover_pmlogger_archives,
    query_pmlogger_horizon,
    stream_parse_pmrep_csv,
)


class TestPmloggerArchiveHorizon(unittest.TestCase):
    def test_stream_parse_full_40320_minutes_exact_math(self) -> None:
        def _gen():
            yield "Time,kernel.all.pressure.cpu.some.avg,kernel.all.pressure.memory.full.avg,filesys.full"
            yield ",pct,pct,pct"
            for i in range(HORIZON_28D_MIN):
                if i < 100:
                    # 100 bad minutes (memory full pressure >= 10%)
                    yield f"2026-12-01 00:{i:05d},2.0,15.5,60.0"
                elif i < 150:
                    # 50 unmeasured minutes -> unknown (never counted good)
                    yield f"2026-12-01 00:{i:05d},?,?,?"
                else:
                    # Remaining 40,170 good minutes
                    yield f"2026-12-01 00:{i:05d},1.5,0.2,60.0"

        res = stream_parse_pmrep_csv(_gen(), archive_count=4)
        self.assertEqual(res["source"], "pmlogger_archive")
        self.assertEqual(res["horizon_min"], 40320)
        self.assertEqual(res["bad_minutes"], 100)
        self.assertEqual(res["unknown_minutes"], 50)
        self.assertEqual(res["good_minutes"], 40170)
        self.assertEqual(res["judged_minutes"], 40270)
        self.assertEqual(res["budget_total_min"], 201.6)
        self.assertEqual(res["budget_left_min"], 101.6)
        self.assertAlmostEqual(float(res["compliance_pct"]), 99.752, places=3)
        self.assertAlmostEqual(float(res["unknown_pct"]), round(100.0 * 50 / 40320, 2), places=2)
        self.assertAlmostEqual(float(res["burn_rate_28d"]), round(100 / 201.6, 2), places=2)

    def test_missing_minutes_count_as_unknown_never_good(self) -> None:
        lines = [
            "Time,disk.dev.await,network.tcp.retrans_pct",
            "2026-12-20 00:00:00,2.5,0.1",
            "2026-12-20 00:01:00,65.0,0.1",  # bad (disk await >= 50ms)
            "2026-12-20 00:02:00,1.2,0.0",
        ]
        res = stream_parse_pmrep_csv(lines)
        self.assertEqual(res["good_minutes"], 2)
        self.assertEqual(res["bad_minutes"], 1)
        self.assertEqual(res["judged_minutes"], 3)
        self.assertEqual(res["unknown_minutes"], HORIZON_28D_MIN - 3)
        self.assertGreater(float(res["unknown_pct"]), 99.9)
        self.assertAlmostEqual(float(res["compliance_pct"]), 66.667, places=3)

    def test_discover_rejects_leading_dash_and_escaping_symlinks(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "archives"
            outside = Path(tmp) / "outside"
            root.mkdir()
            outside.mkdir()

            good_meta = root / "20261221.00.00.meta"
            good_meta.write_bytes(b"meta")
            bad_dash_meta = root / "-evil-flag.meta"
            bad_dash_meta.write_bytes(b"meta")
            outside_meta = outside / "secret.meta"
            outside_meta.write_bytes(b"meta")

            # Attempt symlink escape if OS privileges allow creating symlinks
            sym_path = root / "escape.meta"
            try:
                os.symlink(outside_meta, sym_path)
            except OSError:
                pass

            found = discover_pmlogger_archives(root)
            names = [p.name for p in found]
            self.assertIn("20261221.00.00", names)
            self.assertNotIn("-evil-flag", names)
            self.assertNotIn("escape", names)
            self.assertNotIn("secret", names)

    def test_unavailable_when_unconfigured_or_pmrep_missing(self) -> None:
        unconf = query_pmlogger_horizon(None)
        self.assertEqual(unconf["source"], "unavailable")
        self.assertEqual(unconf["reason"], "archive_dir_not_configured")
        self.assertEqual(unconf["budget_total_min"], 201.6)
        self.assertEqual(unconf["unknown_minutes"], HORIZON_28D_MIN)

        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "20261221.00.00.meta").write_bytes(b"meta")
            with patch("shutil.which", return_value=None):
                missing = query_pmlogger_horizon(tmp)
            self.assertEqual(missing["source"], "unavailable")
            self.assertEqual(missing["reason"], "pmrep_not_found_on_path")
            self.assertEqual(missing["archive_count"], 1)

    def test_edge_cases_multi_instance_quoted_nan_negative_empty(self) -> None:
        # Empty input stream -> 0 judged, 100% unknown, compliance None
        empty = stream_parse_pmrep_csv([])
        self.assertEqual(empty["judged_minutes"], 0)
        self.assertEqual(empty["unknown_minutes"], HORIZON_28D_MIN)
        self.assertIsNone(empty["compliance_pct"])

        # Quoted multi-instance headers, NaN, negative values
        lines = [
            '"Time","filesys.full[\"/\"]","filesys.full[\"/var\"]","disk.dev.await[\"nvme0n1\"]"',
            '"2026-12-21 00:00:00","42.0","96.5","1.5"',  # bad: /var >= 95%
            '"2026-12-21 00:01:00","NaN","?",""',         # unmeasured -> unknown
            '"2026-12-21 00:02:00","50.0","55.0","-0.1"', # valid numeric within bounds -> good
        ]
        res = stream_parse_pmrep_csv(lines)
        self.assertEqual(res["good_minutes"], 1)
        self.assertEqual(res["bad_minutes"], 1)
        self.assertEqual(res["judged_minutes"], 2)
        self.assertEqual(res["unknown_minutes"], HORIZON_28D_MIN - 2)
        self.assertAlmostEqual(float(res["compliance_pct"]), 50.0, places=3)

    def test_reader_non_blocking_cache_and_refresh(self) -> None:
        reader = PmloggerHorizonReader(archive_dir=None)
        snap = reader.get_horizon_28d()
        self.assertEqual(snap["source"], "unavailable")
        with tempfile.TemporaryDirectory() as tmp:
            reader.set_archive_dir(tmp)
            refreshed = reader.refresh_now()
            self.assertEqual(refreshed["source"], "unavailable")
            self.assertEqual(refreshed["reason"], "no_valid_archives_found")


if __name__ == "__main__":
    unittest.main()
