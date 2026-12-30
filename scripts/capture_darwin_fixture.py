#!/usr/bin/env python3
"""Capture and validate sanitized macOS PCP descriptor fixtures (`darwin_pminfo_schema.json`).

Used by CI Layer 1 (`.github/workflows/macos-ci.yml`) to:
1. Capture live `pminfo -dm` descriptors from a macOS host running PCP + `darwin.conf`.
2. Redact runner PII (`nodename`, non-loopback IPv4/IPv6, MACs, UUIDs, hardware serials,
   `/Users/<name>` paths) and enforce a strict `<= 256 KiB` fixture size ceiling.
3. Enforce the CI schema-drift gate (`--check-schema`), asserting presence of all
   mandatory core Darwin metrics and exact equality of `(pmid, type, sem, units, indom)`
   tuples (accepting documented stock-7.1.x vs patched-7.2+ descriptor variants for
   PCP-BUG-03/04/06/09).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import socket
import subprocess
import sys
from pathlib import Path
from typing import Dict, List, Optional, Set, Tuple

MAX_FIXTURE_BYTES = 256 * 1024  # 256 KiB hard ceiling

# Matches real `pminfo -dm` line 0 format (pcp/src/pminfo/pminfo.c:1064-1066):
#   hinv.ncpu PMID: 78.8.71
_HEADER_RE = re.compile(r"^([A-Za-z0-9_.-]+)\s+PMID:\s*([0-9]+\.[0-9]+\.[0-9]+)\s*$")
_DATATYPE_RE = re.compile(r"Data Type:\s*(.+?)\s+InDom:\s*([0-9]+\.[0-9]+|PM_INDOM_NULL)")
_SEM_UNITS_RE = re.compile(r"Semantics:\s*([A-Za-z0-9_]+)\s+Units:\s*(.+?)\s*$")

_TYPE_NORMALIZE = {
    "32-bit int": "32",
    "32-bit unsigned int": "u32",
    "64-bit int": "64",
    "64-bit unsigned int": "u64",
    "float": "float",
    "double": "double",
    "string": "string",
    "32": "32",
    "u32": "u32",
    "64": "64",
    "u64": "u64",
}

_IPV4_NON_LOOPBACK_RE = re.compile(r"\b(?!127\.0\.0\.1\b)(?:\d{1,3}\.){3}\d{1,3}\b")
_IPV6_NON_LOOPBACK_RE = re.compile(
    r"(?<![0-9a-fA-F:])(?!::1(?![0-9a-fA-F:]))(?:[0-9a-fA-F]{1,4}:){1,7}:?[0-9a-fA-F]{0,4}(?::[0-9a-fA-F]{1,4})*"
)
_MAC_RE = re.compile(r"\b(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}\b")
_UUID_RE = re.compile(r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b")
_SERIAL_RE = re.compile(r"\b(?=[0-9]*[A-Z])(?=[A-Z]*\d)[A-Z0-9]{10,12}\b")
_HOME_PATH_RE = re.compile(r"/Users/[A-Za-z0-9._-]+")

# Metrics that are optional on stock 7.1.x runners (Domain 154 darwin_sockets, pmcd.pmie, removed disk.dev.await)
_OPTIONAL_PREFIXES = ("network.persocket.", "pmcd.pmie.")
_OPTIONAL_NAMES: Set[str] = {"disk.dev.await", "mem.util.available", "kernel.all.runnable"}

# Valid patched-7.2+ descriptor upgrades over stock 7.1.x golden values (PCP-BUG-03/06/09)
_PATCHED_72_ALLOWED: Dict[str, Dict[str, Set[object]]] = {
    "mem.pageins": {"type": {"32", "u64"}},
    "mem.pageouts": {"type": {"32", "u64"}},
    "swap.pagesin": {"type": {"32", "u64"}},
    "swap.pagesout": {"type": {"32", "u64"}},
    "filesys.full": {"sem": {"discrete", "instant"}},
    "network.interface.baudrate": {"units": {"byte", "byte / sec"}},
    "network.interface.out.bytes": {"units": {"none", "byte"}},
    "network.interface.mtu": {"units": {"none", "byte"}},
}


def sanitize_text(text: str, *, nodename: Optional[str] = None) -> str:
    """Redact runner hostnames, non-loopback IPv4/IPv6, MACs, UUIDs, serials, and `/Users/*` paths."""
    out = text
    if nodename:
        out = out.replace(nodename, "redacted-mac.local")
        short = nodename.split(".", 1)[0]
        if len(short) >= 4:
            out = out.replace(short, "redacted-mac")
    out = _UUID_RE.sub("00000000-0000-0000-0000-000000000000", out)
    out = _MAC_RE.sub("REDACTED-MAC", out)
    out = _IPV4_NON_LOOPBACK_RE.sub("192.0.2.1", out)
    out = _IPV6_NON_LOOPBACK_RE.sub("2001:db8::1", out)
    out = _HOME_PATH_RE.sub("/Users/redacted", out)
    out = _SERIAL_RE.sub("REDACTED_SN", out)
    return out


def parse_pminfo_descriptors(raw_text: str) -> Dict[str, Dict[str, object]]:
    """Line-by-line state machine matching real `pminfo -dm` output (`pcp/src/pminfo/pminfo.c:825-852,1064-1066`)."""
    result: Dict[str, Dict[str, object]] = {}
    cur_name: Optional[str] = None
    cur_entry: Optional[Dict[str, object]] = None

    def _flush() -> None:
        nonlocal cur_name, cur_entry
        if cur_name and cur_entry and cur_entry.get("pmid") and cur_entry.get("type") and cur_entry.get("sem"):
            result[cur_name] = cur_entry
        cur_name = None
        cur_entry = None

    for raw_line in raw_text.splitlines():
        line = raw_line.rstrip()
        if not line.strip():
            _flush()
            continue

        # Header line: `<metric.name> PMID: <d.c.i>`
        if not raw_line[0].isspace():
            _flush()
            m_hdr = _HEADER_RE.match(line.strip())
            if m_hdr:
                cur_name = m_hdr.group(1)
                cur_entry = {
                    "pmid": m_hdr.group(2),
                    "type": None,
                    "sem": None,
                    "units": "none",
                    "indom": None,
                }
            continue

        if cur_entry is None:
            continue

        stripped = line.strip()
        m_dt = _DATATYPE_RE.search(stripped)
        if m_dt:
            raw_type = m_dt.group(1).strip().lower()
            cur_entry["type"] = _TYPE_NORMALIZE.get(raw_type, raw_type)
            indom_raw = m_dt.group(2).strip()
            cur_entry["indom"] = None if indom_raw == "PM_INDOM_NULL" else indom_raw
            continue

        m_su = _SEM_UNITS_RE.search(stripped)
        if m_su:
            cur_entry["sem"] = m_su.group(1).strip().lower()
            cur_entry["units"] = m_su.group(2).strip() or "none"

    _flush()
    return result


def compare_schemas(
    expected: Dict[str, Dict[str, object]],
    observed: Dict[str, Dict[str, object]],
    *,
    ignore_derived_pmid: bool = True,
    require_core_presence: bool = False,
) -> List[str]:
    """Compare `(pmid, type, sem, units, indom)` tuples; optionally require all mandatory core metrics."""
    mismatches: List[str] = []
    for name, exp in sorted(expected.items()):
        if name not in observed:
            if require_core_presence and not (
                name in _OPTIONAL_NAMES or any(name.startswith(p) for p in _OPTIONAL_PREFIXES)
            ):
                mismatches.append(f"{name}: missing mandatory core metric from live pminfo -dm")
            continue
        obs = observed[name]
        fields = ["type", "sem", "units", "indom"]
        exp_pmid = str(exp.get("pmid") or "")
        if not (ignore_derived_pmid and exp_pmid.startswith("511.")):
            fields.insert(0, "pmid")
        for f in fields:
            allowed_vals = _PATCHED_72_ALLOWED.get(name, {}).get(f)
            if allowed_vals is not None:
                if obs.get(f) not in allowed_vals:
                    mismatches.append(
                        f"{name}.{f}: expected one of {sorted(str(v) for v in allowed_vals)}, observed={obs.get(f)!r}"
                    )
            elif exp.get(f) != obs.get(f):
                mismatches.append(f"{name}.{f}: expected={exp.get(f)!r}, observed={obs.get(f)!r}")
    return mismatches


def _resolve_system_derived_dir(env: Dict[str, str]) -> Optional[Path]:
    cands: List[Path] = []
    if env.get("PCP_VAR_DIR", "").strip():
        cands.append(Path(env["PCP_VAR_DIR"].strip()) / "config" / "derived")
    cands.extend(
        [
            Path("/var/lib/pcp/config/derived"),
            Path("/opt/homebrew/var/lib/pcp/config/derived"),
            Path("/usr/local/var/lib/pcp/config/derived"),
        ]
    )
    for c in cands:
        if c.is_dir():
            return c
    return None


def _build_pminfo_env(derived_conf: Optional[Path]) -> Dict[str, str]:
    """Augment PCP_DERIVED_CONFIG without clobbering system derived dir or duplicating darwin.conf."""
    env = dict(os.environ)
    if "PCP_DERIVED_CONFIG" in env and env["PCP_DERIVED_CONFIG"] == "":
        return env
    if derived_conf is None or not derived_conf.is_file():
        return env
    sep = ";" if os.name == "nt" else ":"
    existing = env.get("PCP_DERIVED_CONFIG", "").strip()
    sys_dir = _resolve_system_derived_dir(env)
    conf_str = str(derived_conf)
    if not existing:
        if sys_dir is not None:
            # If darwin.conf is already installed in system derived dir, don't duplicate it!
            if (sys_dir / derived_conf.name).is_file():
                return env
            env["PCP_DERIVED_CONFIG"] = f"{sys_dir}{sep}{conf_str}"
        else:
            env["PCP_DERIVED_CONFIG"] = conf_str
    else:
        parts = existing.split(sep)
        already_covered = conf_str in parts or any(
            (Path(p) / derived_conf.name).is_file() for p in parts if Path(p).is_dir()
        )
        if not already_covered:
            env["PCP_DERIVED_CONFIG"] = f"{existing}{sep}{conf_str}"
    return env


def query_live_pminfo(metric_names: List[str], *, derived_conf: Optional[Path] = None) -> Dict[str, Dict[str, object]]:
    env = _build_pminfo_env(derived_conf)
    cmd = ["pminfo", "-dm", "--", *metric_names]
    res = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace", env=env, timeout=30.0)
    sanitized = sanitize_text(res.stdout or "", nodename=socket.gethostname())
    return parse_pminfo_descriptors(sanitized)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Capture or verify macOS PCP descriptor schema fixture")
    parser.add_argument(
        "--schema",
        type=Path,
        default=Path(__file__).resolve().parent.parent / "tests" / "fixtures" / "darwin_pminfo_schema.json",
        help="Path to golden darwin_pminfo_schema.json",
    )
    parser.add_argument(
        "--derived-conf",
        type=Path,
        default=Path(__file__).resolve().parent.parent / "deploy" / "macos" / "darwin.conf",
        help="Path to darwin.conf derived metrics file",
    )
    parser.add_argument("--check-schema", action="store_true", help="Fail non-zero on any descriptor drift")
    parser.add_argument("--write", action="store_true", help="Write captured sanitized schema to --schema")
    args = parser.parse_args(argv)

    golden = json.loads(args.schema.read_text(encoding="utf-8"))
    expected = golden.get("metrics") or {}
    observed = query_live_pminfo(sorted(expected.keys()), derived_conf=args.derived_conf)

    if args.write:
        merged = dict(expected)
        merged.update(observed)
        payload = {
            "schema_version": golden.get("schema_version", 1),
            "source": "Captured via scripts/capture_darwin_fixture.py (PII-redacted)",
            "metrics": dict(sorted(merged.items())),
        }
        raw_json = sanitize_text(json.dumps(payload, indent=2) + "\n", nodename=socket.gethostname())
        encoded = raw_json.encode("utf-8")
        if len(encoded) > MAX_FIXTURE_BYTES:
            print(f"ERROR: fixture size {len(encoded)} exceeds {MAX_FIXTURE_BYTES} bytes cap", file=sys.stderr)
            return 2
        args.schema.write_bytes(encoded)
        print(f"Wrote {len(merged)} descriptors ({len(encoded)} bytes) to {args.schema}")

    if args.check_schema:
        if not observed:
            print("ERROR: pminfo -dm returned 0 descriptors (is pmcd running?)", file=sys.stderr)
            return 1
        diffs = compare_schemas(expected, observed, require_core_presence=True)
        if diffs:
            print("SCHEMA DRIFT DETECTED:", file=sys.stderr)
            for d in diffs:
                print(f"  - {d}", file=sys.stderr)
            return 1
        print(f"SCHEMA GATE PASS: {len(observed)} live macOS descriptors match {args.schema.name}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
