"""Comprehensive unit tests for Wave W3: macOS Six-Lens Posture (Lenses 2-6) & pmdajson round-trip."""

from __future__ import annotations

import datetime
import json
import os
import plistlib
import sys
import tempfile
import time
import unittest
from pathlib import Path
from typing import Dict, Sequence, Tuple

from pmhost.posture_bridge import (
    flatten_posture_for_pmdajson,
    parse_remote_posture_metrics,
    write_posture_json_atomic,
)
from pmhost.posture_collector import (
    HostPostureEvaluator,
    _collect_darwin_patch_currency,
    evaluate_configuration_posture,
    evaluate_observability_posture,
    evaluate_patch_currency,
    evaluate_security_posture,
    evaluate_software_currency,
)


def _darwin_snap(
    *,
    kernel: str = "24.3.0",
    apfs_encrypted: bool = True,
    somaxconn: int = 1024,
    handles_pct: float = 25.0,
    maxfiles: int = 122880,
    sockets: list | None = None,
    quirks: list | None = None,
    sli_b1: bool = True,
    sli_b2: bool = True,
    sli_b3: bool | None = True,
    telemetry_source: str = "pmcd",
) -> Dict:
    return {
        "timestamp": "12:00:00",
        "platform": {
            "os": "darwin",
            "kernel": kernel,
            "telemetry_source": telemetry_source,
            "provenance": {"psi": "synthesized: MODELLED (XNU verdict)"},
            "quirks": list(quirks or []),
        },
        "pcp": {"status": "connected" if telemetry_source != "pmcd_unreachable" else "unreachable"},
        "memory": {
            "total_gb": 32.0,
            "commit_limit_gb": 40.0,
            "handles_pct": handles_pct,
            "handles_max": maxfiles,
        },
        "config": {
            "apfs_data_encrypted": apfs_encrypted,
            "somaxconn": somaxconn,
            "maxfiles": maxfiles,
        },
        "network": {"sockets": list(sockets or [])},
        "slo": {
            "slis": [
                {"id": "SLI-B1", "good": sli_b1},
                {"id": "SLI-B2", "good": sli_b2},
                {"id": "SLI-B3", "good": sli_b3},
            ]
        },
        "pmie_rules": [
            {"id": "MAC-TCP-GATED", "name": "TCP Stats Gated", "severity": "INFO", "fired": True, "value": "gated"}
        ],
    }


def _make_mock_runner(responses: Dict[Tuple[str, ...], Tuple[int | None, str]]):
    def _run(cmd: Sequence[str], _timeout: float) -> Tuple[int | None, str]:
        return responses.get(tuple(cmd), (None, ""))

    return _run


class TestDarwinSixLensPosture(unittest.TestCase):
    def test_lens2_dynamic_eos_across_macos_12_to_26_and_uncatalogued(self) -> None:
        ref = datetime.date(2026, 10, 1)
        # macOS 26 Tahoe (XNU 25): Current (>180d)
        r25 = evaluate_software_currency("darwin", "25.1.0", today=ref)
        self.assertEqual(r25["state"], "Current")
        self.assertGreater(int(r25["days_to_eos"]), 700)
        # macOS 15 Sequoia (XNU 24): Current
        r24 = evaluate_software_currency("darwin", "24.3.0", today=ref)
        self.assertEqual(r24["state"], "Current")
        self.assertEqual(r24["days_to_eos"], (datetime.date(2027, 11, 30) - ref).days)
        # macOS 14 Sonoma (XNU 23): Lagging (60d <= 180d)
        r23 = evaluate_software_currency("darwin", "23.6.0", today=ref)
        self.assertEqual(r23["state"], "Lagging")
        self.assertEqual(r23["days_to_eos"], 60)
        # macOS 13 Ventura (XNU 22) & macOS 12 Monterey (XNU 21): End of life
        r22 = evaluate_software_currency("darwin", "22.6.0", today=ref)
        r21 = evaluate_software_currency("darwin", "21.6.0", today=ref)
        self.assertEqual(r22["state"], "End of life")
        self.assertEqual(r21["state"], "End of life")
        # "Darwin-24.1.0" prefix format also parses cleanly
        r24_pref = evaluate_software_currency("darwin", "Darwin-24.1.0", today=ref)
        self.assertEqual(r24_pref["state"], "Current")
        # Uncatalogued future major: Lagging with reason="uncatalogued_os_line" (never 390d Current!)
        r99 = evaluate_software_currency("darwin", "99.0.0", today=ref)
        self.assertEqual(r99["state"], "Lagging")
        self.assertIsNone(r99["days_to_eos"])
        self.assertEqual(r99["reason"], "uncatalogued_os_line")

    def test_lens3_plistlib_apple_receipt_filter_staged_reboot_xprotect_and_missing(self) -> None:
        now = datetime.datetime(2026, 12, 30, 12, 0, 0, tzinfo=datetime.timezone.utc)
        now_ts = now.timestamp()
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Library" / "Receipts").mkdir(parents=True)
            (root / "Library" / "Preferences").mkdir(parents=True)
            xp_dir = root / "Library" / "Apple" / "System" / "Library" / "CoreServices" / "XProtect.bundle" / "Contents"
            xp_dir.mkdir(parents=True)

            # Third-party app installed 1d ago MUST be ignored; Apple security receipt is 20d ago -> Exposed!
            ih = [
                {
                    "displayName": "Zoom",
                    "processName": "installer",
                    "packageIdentifiers": ["us.zoom.xos"],
                    "date": now - datetime.timedelta(days=1),
                },
                {
                    "displayName": "macOS Sequoia 15.3.1",
                    "processName": "softwareupdated",
                    "packageIdentifiers": ["com.apple.pkg.macOSBrain"],
                    "date": now - datetime.timedelta(days=20),
                },
            ]
            with (root / "Library" / "Receipts" / "InstallHistory.plist").open("wb") as fh:
                plistlib.dump(ih, fh)

            # Fresh XProtect (5 days old)
            xp_plist = xp_dir / "Info.plist"
            with xp_plist.open("wb") as fh:
                plistlib.dump({"CFBundleShortVersionString": "5290"}, fh)
            os.utime(xp_plist, (now_ts - 5 * 86400, now_ts - 5 * 86400))

            # Staged update directory awaiting reboot
            staged = root / "System" / "Volumes" / "Update" / "mnt1"
            staged.mkdir(parents=True)
            (staged / "boot.efi").write_bytes(b"staged")

            res = _collect_darwin_patch_currency(fs_root=root, now_ts=now_ts)
            self.assertAlmostEqual(float(res["patch_latency_days"]), 20.0, places=1)
            self.assertTrue(res["reboot_pending"])
            self.assertAlmostEqual(float(res["xprotect_age_days"]), 5.0, places=1)
            self.assertEqual(res["xprotect_version"], "5290")

            ev = evaluate_patch_currency(
                "darwin",
                pending_reboot_override=bool(res["reboot_pending"]),
                patch_latency_days=float(res["patch_latency_days"]),
                xprotect_age_days=float(res["xprotect_age_days"]),
                darwin_reasons=list(res["reasons"]),
            )
            self.assertEqual(ev["state"], "Exposed")
            self.assertTrue(ev["reboot_pending"])

            # Stale XProtect (>30d) -> Critically exposed
            ev_xp = evaluate_patch_currency("darwin", patch_latency_days=5.0, xprotect_age_days=45.0)
            self.assertEqual(ev_xp["state"], "Critically exposed")

            # Unreadable plist (None latency) -> Exposed with "patch_probe_unavailable" (never fake 1.5d Patched!)
            ev_missing = evaluate_patch_currency("darwin", patch_latency_days=None)
            self.assertEqual(ev_missing["state"], "Exposed")
            self.assertIn("patch_probe_unavailable", ev_missing["reasons"])

    def test_lens4_darwin_config_checks_and_no_disable_access_penalty(self) -> None:
        # Healthy desktop Mac even with TCP_STATS_GATED (never penalized!)
        ok_snap = _darwin_snap(quirks=["TCP_STATS_GATED"])
        pmset_low = _make_mock_runner({("/usr/bin/pmset", "-g"): (0, "System-wide power settings:\n lowpowermode 1\n")})
        r_desk = evaluate_configuration_posture(ok_snap, role_override="workstation", pmset_runner=pmset_low)
        self.assertEqual(r_desk["state"], "Sound")

        # Server/CI Mac with Low Power Mode enabled -> Fragile (CFG-MAC-LOWPOWER)
        r_ci = evaluate_configuration_posture(ok_snap, role_override="ci", pmset_runner=pmset_low)
        self.assertEqual(r_ci["state"], "Fragile")
        self.assertTrue(any(f["id"] == "CFG-MAC-LOWPOWER" for f in r_ci["findings"]))

        # Unencrypted APFS Data volume -> Hazardous
        unenc_snap = _darwin_snap(apfs_encrypted=False, somaxconn=128)
        r_haz = evaluate_configuration_posture(unenc_snap)
        self.assertEqual(r_haz["state"], "Hazardous")
        ids = {f["id"] for f in r_haz["findings"]}
        self.assertIn("CFG-MAC-APFS-ENC", ids)
        self.assertIn("CFG-MAC-SOMAXCONN", ids)

    def test_lens5_tiered_cis_controls_approved_ports_and_merge_precedence(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Library" / "Preferences").mkdir(parents=True)
            with (root / "Library" / "Preferences" / "com.apple.alf.plist").open("wb") as fh:
                plistlib.dump({"globalstate": 0}, fh)  # MODERATE #1

            # SSH on 0.0.0.0:22 is NOT in DARWIN_APPROVED_LISTEN_PORTS -> MODERATE #2
            snap = _darwin_snap(
                apfs_encrypted=True,
                sockets=[{"state": "LISTEN", "local": "0.0.0.0:22", "process": "sshd"}],
            )
            runner_ok = _make_mock_runner(
                {
                    ("/usr/bin/csrutil", "status"): (0, "System Integrity Protection status: enabled."),
                    ("/usr/sbin/spctl", "--status"): (0, "assessments enabled"),
                    ("/usr/bin/profiles", "status", "-type", "enrollment"): (0, "MDM enrollment: No"),
                    ("/usr/bin/sw_vers", "-productVersion"): (0, "15.3.1"),
                    ("/usr/bin/sw_vers", "-buildVersion"): (0, "24D70"),
                }
            )
            ev = HostPostureEvaluator(
                ttl_sec=60.0,
                darwin_fs_root=root,
                probe_runner=runner_ok,
                today_override=datetime.date(2026, 10, 1),
            )
            env = ev.evaluate(snap, force=True)
            # 2 MODERATE failures (ALF + port 22) -> Baseline; MDM advisory does NOT fail!
            self.assertEqual(env["lenses"]["security"], "Baseline")
            self.assertFalse(env["security"]["info"]["mdm_enrolled"])

            # Now test merge precedence fix: Baseline + external failed control -> escalates to Weak!
            feed_p = root / "posture_feed.json"
            feed_p.write_text(
                json.dumps({"failed_controls": ["CIS-EXT-01"], "build_kevs": {"24D70": ["CVE-2026-0001"]}}),
                encoding="utf-8",
            )
            ev2 = HostPostureEvaluator(
                ttl_sec=60.0,
                feed_path=feed_p,
                darwin_fs_root=root,
                probe_runner=runner_ok,
                today_override=datetime.date(2026, 10, 1),
            )
            env2 = ev2.evaluate(snap, force=True)
            self.assertEqual(env2["lenses"]["security"], "Weak")
            self.assertEqual(env2["lenses"]["patch"], "Critically exposed")
            self.assertIn("CVE-2026-0001", env2["patch"]["kev_cves"])

            # CRITICAL failure (SIP disabled) immediately produces Weak
            runner_sip_off = _make_mock_runner(
                {
                    ("/usr/bin/csrutil", "status"): (0, "System Integrity Protection status: disabled."),
                    ("/usr/sbin/spctl", "--status"): (0, "assessments enabled"),
                }
            )
            ev3 = HostPostureEvaluator(
                ttl_sec=60.0,
                darwin_fs_root=root,
                probe_runner=runner_sip_off,
                today_override=datetime.date(2026, 10, 1),
            )
            env3 = ev3.evaluate(_darwin_snap(apfs_encrypted=True), force=True)
            self.assertEqual(env3["lenses"]["security"], "Weak")

            # Weakened SIP ("unknown (Custom Configuration)" with "enabled" on line 2) MUST still be Weak!
            runner_sip_custom = _make_mock_runner(
                {
                    ("/usr/bin/csrutil", "status"): (
                        0,
                        "System Integrity Protection status: unknown (Custom Configuration).\n"
                        "Configuration:\n\tApple Internal: disabled\n\tKext Signing: enabled\n",
                    ),
                    ("/usr/sbin/spctl", "--status"): (0, "assessments enabled"),
                }
            )
            ev4 = HostPostureEvaluator(
                ttl_sec=60.0,
                darwin_fs_root=root,
                probe_runner=runner_sip_custom,
                today_override=datetime.date(2026, 10, 1),
            )
            env4 = ev4.evaluate(_darwin_snap(apfs_encrypted=True), force=True)
            self.assertEqual(env4["lenses"]["security"], "Weak")

            # Timed-out / unmeasured CRITICAL probes MUST NOT fabricate "Hardened" (capped at Baseline)
            runner_timeout = _make_mock_runner({})
            ev5 = HostPostureEvaluator(
                ttl_sec=60.0,
                darwin_fs_root=root,
                probe_runner=runner_timeout,
                today_override=datetime.date(2026, 10, 1),
            )
            env5 = ev5.evaluate(_darwin_snap(apfs_encrypted=True), force=True)
            self.assertEqual(env5["lenses"]["security"], "Baseline")
            self.assertIn("SIP", env5["security"].get("unmeasured_controls", []))

            # Missing days_to_eos / patch_latency_days MUST NOT fabricate 365 / 0.0 in pmdajson bridge
            flat_none = flatten_posture_for_pmdajson(
                {
                    "lenses": {"software": "Lagging", "patch": "Exposed"},
                    "software": {"days_to_eos": None},
                    "patch": {"patch_latency_days": None},
                }
            )
            self.assertIsNone(flat_none["days_to_eos"])
            self.assertIsNone(flat_none["patch_latency_days"])
            # Partial PMAPI scrape with missing security rung MUST NOT fabricate "Hardened"
            partial = parse_remote_posture_metrics({"json.pmhost_posture.lens2_software_rung": [(None, 0)]})
            assert partial is not None
            self.assertEqual(partial["lenses"]["software"], "Current")
            self.assertEqual(partial["lenses"]["security"], "Baseline")

    def test_lens6_single_source_of_truth_and_pmdajson_round_trip(self) -> None:
        # Healthy macOS with MODELLED PSI + TCP_STATS_GATED -> Partial (never Blind), TCP_STATS_GATED is INFO advisory
        snap = _darwin_snap(quirks=["TCP_STATS_GATED"])
        obs = evaluate_observability_posture(snap)
        self.assertEqual(obs["state"], "Partial")
        self.assertTrue(obs["pillars"]["detected"])
        self.assertEqual(obs["events_timeline"], [])
        self.assertTrue(any(a["id"] == "TCP_STATS_GATED" for a in obs["advisories"]))

        # PROC_AUTH_DEGRADED -> Blind
        obs_blind = evaluate_observability_posture(_darwin_snap(quirks=["PROC_AUTH_DEGRADED"]))
        self.assertEqual(obs_blind["state"], "Blind")
        self.assertFalse(obs_blind["pillars"]["detected"])

        # pmlogger freshness check
        with tempfile.TemporaryDirectory() as tmp:
            arch_dir = Path(tmp)
            vol = arch_dir / "20261230.00.00.0"
            vol.write_bytes(b"log")
            now_ts = time.time()
            os.utime(vol, (now_ts - 600, now_ts - 600))
            obs_stale = evaluate_observability_posture(snap, archive_dir=arch_dir, now_ts=now_ts)
            self.assertFalse(obs_stale["pillars"]["pmlogger_fresh"])

            # pmdajson bridge round-trip (verifying reboot_pending fix at posture_bridge.py:99 + 0o640 mode)
            posture = {
                "schema": "pmhost.plane_c.v1",
                "lenses": {
                    "software": "Lagging",
                    "patch": "Exposed",
                    "config": "Fragile",
                    "security": "Baseline",
                    "observability": "Partial",
                },
                "software": {"days_to_eos": 60},
                "patch": {"reboot_pending": True, "kev_cves": [], "patch_latency_days": 18.0},
                "security": {"failed_controls": ["CIS-MAC-ALF"]},
            }
            out_json = write_posture_json_atomic(posture, arch_dir / "pmhost_posture.json", mode=0o640)
            flat = json.loads(out_json.read_text(encoding="utf-8"))
            self.assertEqual(flat["reboot_pending"], 1)
            self.assertEqual(flat["lens2_software_rung"], 1)
            self.assertEqual(flat["lens3_patch_rung"], 1)
            self.assertEqual(flat["days_to_eos"], 60)

            # Simulate remote PMAPI fetch of flat pmdajson metrics -> parse_remote_posture_metrics
            raw_pmapi = {
                f"json.pmhost_posture.{k}": [(None, v)]
                for k, v in flat.items()
                if isinstance(v, (int, float))
            }
            hydrated = parse_remote_posture_metrics(raw_pmapi)
            self.assertIsNotNone(hydrated)
            assert hydrated is not None
            self.assertEqual(hydrated["lenses"]["software"], "Lagging")
            self.assertEqual(hydrated["lenses"]["patch"], "Exposed")
            self.assertTrue(hydrated["patch"]["reboot_pending"])
            self.assertTrue(hydrated["patch"]["pending_reboot"])

            # Round-trip into sibling pmfleet FleetRegistry if present
            sibling_pmfleet = Path(__file__).resolve().parent.parent.parent / "pmfleet"
            if sibling_pmfleet.is_dir():
                sys.path.insert(0, str(sibling_pmfleet))
                try:
                    from pmfleet.registry import FleetRegistry  # type: ignore

                    reg = FleetRegistry()
                    ok, _ = reg.ingest_edge_heartbeat(
                        "mac-roundtrip-01",
                        machine_id="mac-uuid-rt",
                        hostname="mac-rt.local",
                        os_kind="darwin",
                        boot_id="boot-1",
                        metrics={"cpu.busy_pct": 12.0, "mem.avail_pct": 60.0},
                        slis={"SLI-A4": True, "SLI-A5": True, "SLI-A6": True, "SLI-A7": True},
                        provenance={"psi": "synthesized: MODELLED"},
                        posture=hydrated,
                    )
                    self.assertTrue(ok)
                    rec = reg.hosts["mac-roundtrip-01"]
                    self.assertEqual(rec.lens2_software, "Lagging")
                    self.assertEqual(rec.lens3_patch, "Exposed")
                    self.assertTrue(rec.pending_reboot)
                finally:
                    sys.path.remove(str(sibling_pmfleet))


if __name__ == "__main__":
    unittest.main()
