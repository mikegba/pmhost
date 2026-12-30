"""Unit tests for Wave W5: macOS launchd plists, real `pminfo -dm` schema gate, and packaging."""

from __future__ import annotations

import json
import plistlib
import sys
import unittest
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "scripts"))

import capture_darwin_fixture as cdf  # noqa: E402


# Verbatim real `pminfo -dm` format (`pcp/src/pminfo/pminfo.c:825-852,1064-1066`):
SAMPLE_PMINFO_DM = """
hinv.ncpu PMID: 78.8.71
    Data Type: 32-bit unsigned int  InDom: PM_INDOM_NULL 0xffffffff
    Semantics: discrete  Units: none

kernel.all.load PMID: 78.3.30
    Data Type: float  InDom: 78.0 0x13800000
    Semantics: instant  Units: none

network.interface.baudrate PMID: 78.10.88
    Data Type: 64-bit unsigned int  InDom: 78.4 0x13800004
    Semantics: instant  Units: byte

darwin.disk.all.await PMID: 511.0.99
    Data Type: double  InDom: PM_INDOM_NULL 0xffffffff
    Semantics: instant  Units: millisec / count
"""


class TestMacosPackagingAndSchemaGate(unittest.TestCase):
    def test_launchd_plists_are_valid_xml_and_zero_shell_expansion(self) -> None:
        agent_plist = REPO_ROOT / "deploy" / "macos" / "com.pmhost.agent.plist"
        with agent_plist.open("rb") as fh:
            data = plistlib.load(fh)
        self.assertEqual(data["Label"], "com.pmhost.agent")
        self.assertEqual(data["UserName"], "pcp")
        self.assertEqual(data["GroupName"], "pcp")
        self.assertTrue(data["KeepAlive"])
        self.assertEqual(data["ThrottleInterval"], 10)
        self.assertEqual(data["ProcessType"], "Background")
        self.assertIn("--state-file", data["ProgramArguments"])
        raw = agent_plist.read_text(encoding="utf-8")
        self.assertNotIn("$(hostname", raw)
        self.assertNotIn("~/", raw)
        self.assertIn("/Library/Logs/pmhost/pmhost.stdout.log", raw)
        self.assertIn("pmdas/json/pmhost/pmhost_posture.json", raw)

        tcp_plist = REPO_ROOT / "deploy" / "macos" / "io.pmhost.tcpstats.plist"
        with tcp_plist.open("rb") as fh:
            tdata = plistlib.load(fh)
        self.assertEqual(tdata["Label"], "io.pmhost.tcpstats")
        self.assertIn("net.inet.tcp.disable_access_to_stats=0", tdata["ProgramArguments"])

        # Install script must never `source` pcp.conf as root, loopback-lock BOTH pmcd & pmproxy, and keep tcpstats opt-in
        install_sh = (REPO_ROOT / "deploy" / "macos" / "install-macos.sh").read_text(encoding="utf-8")
        self.assertNotIn('source "${PCP_CONF_FILE}"', install_sh)
        self.assertIn("pmcd.options", install_sh)
        self.assertIn("pmproxy.options", install_sh)
        self.assertIn("ENABLE_TCP_STATS=0", install_sh)
        self.assertIn("dscl . -create /Users/pcp", install_sh)
        self.assertIn("control.d/local", install_sh)

    def test_capture_darwin_fixture_real_pminfo_dm_parser_schema_gate_and_pii_redaction(self) -> None:
        parsed = cdf.parse_pminfo_descriptors(SAMPLE_PMINFO_DM)
        self.assertIn("hinv.ncpu", parsed)
        self.assertEqual(parsed["hinv.ncpu"]["pmid"], "78.8.71")
        self.assertEqual(parsed["hinv.ncpu"]["type"], "u32")
        self.assertEqual(parsed["kernel.all.load"]["indom"], "78.0")
        self.assertEqual(parsed["network.interface.baudrate"]["units"], "byte")

        golden_path = REPO_ROOT / "tests" / "fixtures" / "darwin_pminfo_schema.json"
        self.assertLessEqual(golden_path.stat().st_size, cdf.MAX_FIXTURE_BYTES)
        golden = json.loads(golden_path.read_text(encoding="utf-8"))["metrics"]
        # Both stock-7.1.x ("byte") and patched-7.2+ ("byte / sec") baudrate pass
        self.assertEqual(cdf.compare_schemas(golden, parsed, require_core_presence=False), [])
        # Mandatory core presence check MUST fail when only 4 metrics are present
        missing = cdf.compare_schemas(golden, parsed, require_core_presence=True)
        self.assertTrue(any("missing mandatory core metric" in m for m in missing))

        # Drift detection fails when descriptor type changes
        drifted = dict(parsed)
        drifted["hinv.ncpu"] = dict(parsed["hinv.ncpu"], type="u64")
        diffs = cdf.compare_schemas(golden, drifted)
        self.assertTrue(any("hinv.ncpu.type" in d for d in diffs))

        # PII redaction removes hostname, non-loopback IPv4/IPv6, MAC, UUID, serial, /Users/*, keeps 127.0.0.1
        redacted = cdf.sanitize_text(
            "host=Mac-12345.internal ip=10.24.88.12 v6=fe80::1a2b:3c4d mac=aa:bb:cc:dd:ee:ff "
            "uuid=12345678-1234-1234-1234-123456789abc sn=C02ZX123MD6R path=/Users/alice/work loop=127.0.0.1",
            nodename="Mac-12345.internal",
        )
        self.assertNotIn("Mac-12345", redacted)
        self.assertNotIn("10.24.88.12", redacted)
        self.assertNotIn("fe80::1a2b:3c4d", redacted)
        self.assertNotIn("aa:bb:cc:dd:ee:ff", redacted)
        self.assertNotIn("12345678-1234-1234-1234-123456789abc", redacted)
        self.assertNotIn("C02ZX123MD6R", redacted)
        self.assertNotIn("/Users/alice", redacted)
        self.assertIn("127.0.0.1", redacted)

    def test_homebrew_formula_and_pkg_builder_hardened(self) -> None:
        formula = (REPO_ROOT / "Formula" / "pmhost.rb").read_text(encoding="utf-8")
        self.assertIn('depends_on "python@3.12"', formula)
        self.assertIn("chmod 0755", formula)
        self.assertIn("def post_install", formula)
        pkg_sh = (REPO_ROOT / "packaging" / "macos" / "build-pkg.sh").read_text(encoding="utf-8")
        self.assertIn("pkgbuild", pkg_sh)
        self.assertIn("productbuild", pkg_sh)
        self.assertIn("--ownership recommended", pkg_sh)
        self.assertNotIn("install-macos.sh\" \\\n    --install-dir \"/Library/Application Support/pmhost/app\" || true", pkg_sh)


if __name__ == "__main__":
    unittest.main()
