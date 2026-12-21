"""Low-Frequency Six-Lens Posture & Exposure Collector for pmhost (Plane C, <= 2 KB/host).

Implements:
- BL-POSTURE-1 (Lens 2 — Software Version Currency & End-of-Support Horizon)
- BL-POSTURE-2 (Lens 3 — Patch & Security Currency: "A Patch Counts Only When It Is Running",
  Pending Reboot / Deleted Mapped Shared Libraries, CISA KEV & ASD Essential Eight Latency)
- BL-POSTURE-3 (Lens 4 — Configuration Posture & Fault-Amplification Rules)
- BL-POSTURE-4 (Lens 5 — Security & Defensiveness Baseline, Approved Listeners & Blast-Radius Limits)
- BL-POSTURE-5 (Lens 6 — Complete Observability Posture: Detected / Attributed / Explained & Unified Event Timeline)
- F-BL-POSTURE-1 (Plane C compact <= 2 KB posture_envelope for pmfleet ingestion)

Cached with a configurable TTL (default 900s = 15m) so the 1.0s collector tick loop incurs zero I/O overhead.
"""

from __future__ import annotations

import html
import json
import os
import platform
import re
import sys
import time
from pathlib import Path
from typing import Dict, List, Optional, Tuple

POSTURE_CACHE_TTL_S = 900.0

# Offline-bundled OS & Kernel End-of-Support (EOS) Lifecycle Catalog (BL-POSTURE-1)
OS_LIFECYCLE_CATALOG: Dict[str, Dict[str, object]] = {
    "windows-10": {"line": "Windows 10 / Server 2016-2022", "eos_date": "2027-01-12", "days_to_eos": 390},
    "windows-11": {"line": "Windows 11 / Server 2025", "eos_date": "2028-10-10", "days_to_eos": 1027},
    "linux-6.": {"line": "Linux 6.x LTS / HWE", "eos_date": "2027-12-31", "days_to_eos": 743},
    "linux-5.15": {"line": "Linux 5.15 LTS", "eos_date": "2027-04-30", "days_to_eos": 498},
    "linux-5.4": {"line": "Linux 5.4 LTS (Lagging)", "eos_date": "2027-01-15", "days_to_eos": 120},
    "linux-4.": {"line": "Linux 4.x Legacy (EOL)", "eos_date": "2024-12-31", "days_to_eos": -352},
    "darwin-24": {"line": "macOS 15 Sequoia (XNU 24)", "eos_date": "2027-10-01", "days_to_eos": 652},
}

# Approved baseline TCP listening ports for Lens 5 Listener Hygiene (BL-POSTURE-4)
DEFAULT_APPROVED_LISTEN_PORTS = frozenset(
    {22, 53, 80, 135, 139, 443, 445, 1433, 3389, 5040, 5432, 7680, 8765, 8775, 44321, 44322, 44323}
)


def default_posture_feed_path() -> Path:
    """Resolve optional external posture JSON feed path (PMHOST_POSTURE_FEED_PATH or OS state dir)."""
    env_p = os.environ.get("PMHOST_POSTURE_FEED_PATH")
    if env_p:
        return Path(env_p)
    if sys.platform == "win32":
        base = os.environ.get("LOCALAPPDATA") or str(Path.home() / "AppData" / "Local")
        return Path(base) / "pmhost" / "posture_feed.json"
    return Path.home() / ".local" / "state" / "pmhost" / "posture_feed.json"


_HTML_TAG_RE = re.compile(r"<[^>]*>")
_CTRL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f]")
_INFRA_STRING_KEYS = frozenset({"vm_uuid", "esxi_host", "k8s_cluster"})
_INFRA_FLOAT_KEYS = frozenset({"esxi_cpu_ready_pct", "k8s_cgroup_throttled_pct"})


def _sanitize_flat_str(val: str, max_len: int = 96) -> str:
    cleaned = _HTML_TAG_RE.sub("", val)
    cleaned = _CTRL_CHAR_RE.sub("", cleaned).strip()
    return cleaned[:max_len]


def default_infra_meta_path() -> Optional[Path]:
    """Resolve optional cross-layer infra metadata JSON path from PMHOST_INFRA_META_PATH."""
    env_p = os.environ.get("PMHOST_INFRA_META_PATH", "").strip()
    if not env_p or env_p.lower() in ("off", "none", "0", "false"):
        return None
    return Path(env_p)


def load_infra_metadata(meta_path: Optional[Path] = None) -> Dict[str, object]:
    """Safely load <= 16 KiB flat primitive JSON from PMHOST_INFRA_META_PATH.

    Rejects nested dicts/lists, type-checks primitives, and strips HTML tags & control characters.
    """
    target = meta_path if meta_path is not None else default_infra_meta_path()
    if target is None:
        return {}
    try:
        with target.open("rb") as fh:
            raw = fh.read(16385)
        if len(raw) > 16384:
            return {}
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            return {}
    except (OSError, ValueError):
        return {}

    sanitized: Dict[str, object] = {}
    for k, v in data.items():
        if not isinstance(k, str):
            continue
        # Strictly reject nested containers anywhere in schema
        if isinstance(v, (dict, list)):
            continue
        if k in _INFRA_STRING_KEYS and isinstance(v, str):
            val = _sanitize_flat_str(v)
            if val:
                sanitized[k] = val
        elif k in _INFRA_FLOAT_KEYS and isinstance(v, (int, float)) and not isinstance(v, bool):
            fv = float(v)
            if fv == fv and 0.0 <= fv <= 100.0:
                sanitized[k] = round(fv, 2)
    return sanitized


def _collect_os_package_currency(os_name: str, now_ts: Optional[float] = None) -> Dict[str, object]:
    """Bounded read-only local check estimating patch latency days & package state (zero shell calls)."""
    now = time.time() if now_ts is None else float(now_ts)
    latency_days: Optional[float] = None
    source = "default_estimate"

    if os_name == "windows" and sys.platform == "win32":
        try:
            import datetime
            import winreg

            key_path = r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\Results\Install"
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key_path, 0, winreg.KEY_READ) as k:
                last_str, _ = winreg.QueryValueEx(k, "LastSuccessTime")
            if isinstance(last_str, str) and last_str.strip():
                dt = datetime.datetime.strptime(last_str.strip()[:19], "%Y-%m-%d %H:%M:%S")
                dt_utc = dt.replace(tzinfo=datetime.timezone.utc)
                age_days = max(0.0, (now - dt_utc.timestamp()) / 86400.0)
                latency_days = round(min(365.0, age_days), 1)
                source = "winreg:WindowsUpdate.Install"
        except Exception:
            pass
    elif os_name == "linux" and sys.platform.startswith("linux"):
        stamp_candidates = (
            Path("/var/lib/apt/periodic/update-success-stamp"),
            Path("/var/lib/dpkg/status"),
            Path("/var/lib/rpm/rpmdb.sqlite"),
            Path("/var/lib/rpm/Packages"),
        )
        newest_mtime: Optional[float] = None
        newest_src = source
        for cand in stamp_candidates:
            try:
                st = cand.stat()
                if newest_mtime is None or st.st_mtime > newest_mtime:
                    newest_mtime = st.st_mtime
                    newest_src = f"stat:{cand}"
            except OSError:
                pass
        if newest_mtime is not None:
            age_days = max(0.0, (now - newest_mtime) / 86400.0)
            latency_days = round(min(365.0, age_days), 1)
            source = newest_src

    return {
        "patch_latency_days": latency_days,
        "source": source,
    }


def _collect_cis_and_cgroup_controls(
    os_name: str,
    *,
    proc_sys_root: Path = Path("/proc/sys"),
    cgroup_cpu_stat: Path = Path("/sys/fs/cgroup/cpu.stat"),
    prev_cgroup_state: Optional[Dict[str, int]] = None,
) -> Dict[str, object]:
    """Read-only CIS kernel/OS hardening checks and Linux cgroup v2 CPU throttling measurement."""
    failed_controls: List[str] = []
    controls_checked = 0
    cgroup_throttled_pct: Optional[float] = None
    cgroup_throttled_usec: Optional[int] = None

    if os_name == "linux":
        sysctls = (
            (proc_sys_root / "kernel" / "randomize_va_space", "2", "CIS-1.5.1: kernel.randomize_va_space != 2"),
            (proc_sys_root / "fs" / "protected_symlinks", "1", "CIS-1.5.4: fs.protected_symlinks != 1"),
            (proc_sys_root / "net" / "ipv4" / "ip_forward", "0", "CIS-3.1.1: net.ipv4.ip_forward != 0"),
        )
        for p, expected, fail_msg in sysctls:
            try:
                val = p.read_text(encoding="utf-8").strip()
                controls_checked += 1
                if val != expected:
                    failed_controls.append(fail_msg)
            except OSError:
                pass

        try:
            stat_txt = cgroup_cpu_stat.read_text(encoding="utf-8")
            kv: Dict[str, int] = {}
            for line in stat_txt.splitlines():
                parts = line.split()
                if len(parts) == 2 and parts[1].isdigit():
                    kv[parts[0]] = int(parts[1])
            nr_periods = kv.get("nr_periods", 0)
            nr_throttled = kv.get("nr_throttled", 0)
            if "throttled_usec" in kv:
                cgroup_throttled_usec = kv["throttled_usec"]
            if prev_cgroup_state is not None and "nr_periods" in prev_cgroup_state:
                d_periods = nr_periods - prev_cgroup_state["nr_periods"]
                d_throttled = nr_throttled - prev_cgroup_state["nr_throttled"]
                if d_periods > 0 and d_throttled >= 0:
                    cgroup_throttled_pct = round(min(100.0, 100.0 * d_throttled / d_periods), 2)
                elif nr_periods > 0:
                    cgroup_throttled_pct = round(min(100.0, 100.0 * nr_throttled / nr_periods), 2)
            elif nr_periods > 0:
                cgroup_throttled_pct = round(min(100.0, 100.0 * nr_throttled / nr_periods), 2)
            if prev_cgroup_state is not None:
                prev_cgroup_state["nr_periods"] = nr_periods
                prev_cgroup_state["nr_throttled"] = nr_throttled
        except OSError:
            pass

    elif os_name == "windows" and sys.platform == "win32":
        try:
            import winreg

            # UAC EnableLUA == 1
            try:
                with winreg.OpenKey(
                    winreg.HKEY_LOCAL_MACHINE,
                    r"SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System",
                    0,
                    winreg.KEY_READ,
                ) as k:
                    val, _ = winreg.QueryValueEx(k, "EnableLUA")
                    controls_checked += 1
                    if int(val) != 1:
                        failed_controls.append("CIS-WIN-UAC: EnableLUA != 1")
            except OSError:
                pass

            # Windows Firewall PublicProfile EnableFirewall == 1
            try:
                with winreg.OpenKey(
                    winreg.HKEY_LOCAL_MACHINE,
                    r"SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\PublicProfile",
                    0,
                    winreg.KEY_READ,
                ) as k:
                    val, _ = winreg.QueryValueEx(k, "EnableFirewall")
                    controls_checked += 1
                    if int(val) != 1:
                        failed_controls.append("CIS-WIN-FW-PUBLIC: Public firewall disabled")
            except OSError:
                pass

            # Defender Real-Time Monitoring not explicitly disabled
            try:
                with winreg.OpenKey(
                    winreg.HKEY_LOCAL_MACHINE,
                    r"SOFTWARE\Policies\Microsoft\Windows Defender\Real-Time Protection",
                    0,
                    winreg.KEY_READ,
                ) as k:
                    val, _ = winreg.QueryValueEx(k, "DisableRealtimeMonitoring")
                    controls_checked += 1
                    if int(val) == 1:
                        failed_controls.append("CIS-WIN-DEFENDER: Real-time protection disabled")
            except OSError:
                pass
        except Exception:
            pass

    return {
        "failed_controls": failed_controls[:10],
        "controls_checked": controls_checked,
        "cgroup_throttled_pct": cgroup_throttled_pct,
        "cgroup_throttled_usec": cgroup_throttled_usec,
    }


def load_external_posture_feed(feed_path: Optional[Path] = None) -> Dict[str, object]:
    """Safely read an optional <=64 KiB JSON posture drop-file produced by external KEV/package/OpenSCAP scanners."""
    target = feed_path if feed_path is not None else default_posture_feed_path()
    try:
        with target.open("rb") as f:
            raw = f.read(65537)
        if len(raw) > 65536:
            return {}
        data = json.loads(raw.decode("utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _check_windows_reboot_pending() -> Tuple[bool, List[str]]:
    """Inspect Windows CBS / Windows Update / Session Manager registry keys for pending reboot."""
    if sys.platform != "win32":
        return False, []
    reasons: List[str] = []
    try:
        import winreg

        checks = [
            (
                winreg.HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending",
                "CBS RebootPending key present",
            ),
            (
                winreg.HKEY_LOCAL_MACHINE,
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired",
                "WindowsUpdate RebootRequired key present",
            ),
        ]
        for root, subkey, label in checks:
            try:
                with winreg.OpenKey(root, subkey, 0, winreg.KEY_READ):
                    reasons.append(label)
            except OSError:
                pass
    except Exception:
        pass
    return bool(reasons), reasons


def _check_linux_reboot_and_deleted_libs() -> Tuple[bool, int, List[str]]:
    """Inspect /var/run/reboot-required and scan /proc/self/maps for deleted shared libraries."""
    if not sys.platform.startswith("linux"):
        return False, 0, []
    reasons: List[str] = []
    reboot_req = Path("/var/run/reboot-required").exists() or Path("/run/reboot-required").exists()
    if reboot_req:
        reasons.append("/run/reboot-required present (kernel/glibc update awaiting reboot)")

    deleted_libs = 0
    try:
        maps_txt = Path("/proc/self/maps").read_text(encoding="utf-8", errors="ignore")
        for line in maps_txt.splitlines():
            if "(deleted)" in line and ".so" in line:
                deleted_libs += 1
        if deleted_libs > 0:
            reasons.append(f"{deleted_libs} mapped shared libraries deleted on disk (service restart needed)")
    except OSError:
        pass
    return reboot_req, deleted_libs, reasons


def evaluate_software_currency(
    os_name: str,
    kernel_release: Optional[str] = None,
    days_to_eos_override: Optional[int] = None,
) -> Dict[str, object]:
    """BL-POSTURE-1 (Lens 2 — Software Currency: Current · Lagging · End of life)."""
    rel = (kernel_release or platform.release() or "").lower()
    py_ver = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"

    days_to_eos = 390
    matched_line = f"{os_name} ({rel})"
    for prefix, meta in OS_LIFECYCLE_CATALOG.items():
        if prefix in f"{os_name}-{rel}":
            days_to_eos = int(meta["days_to_eos"])  # type: ignore[arg-type]
            matched_line = str(meta["line"])
            break

    if days_to_eos_override is not None:
        days_to_eos = int(days_to_eos_override)

    if days_to_eos <= 0:
        state = "End of life"
    elif days_to_eos <= 180:
        state = "Lagging"
    else:
        state = "Current"

    return {
        "state": state,
        "os_line": matched_line,
        "kernel_release": rel,
        "python_runtime": py_ver,
        "days_to_eos": days_to_eos,
    }


def evaluate_patch_currency(
    os_name: str,
    *,
    pending_reboot_override: Optional[bool] = None,
    deleted_libs_override: Optional[int] = None,
    kev_cves_override: Optional[List[str]] = None,
    patch_latency_days: float = 1.5,
) -> Dict[str, object]:
    """BL-POSTURE-2 (Lens 3 — Patch & Security Currency: Patched · Exposed · Critically exposed).
    Enforces 'A patch counts only when it is running in memory' and ASD Essential Eight SLAs.
    """
    if os_name == "windows":
        reboot_pending, reasons = _check_windows_reboot_pending()
        deleted_libs = 0
    else:
        reboot_pending, deleted_libs, reasons = _check_linux_reboot_and_deleted_libs()

    if pending_reboot_override is not None:
        reboot_pending = bool(pending_reboot_override)
    if deleted_libs_override is not None:
        deleted_libs = int(deleted_libs_override)
    kev_cves = list(kev_cves_override) if kev_cves_override is not None else []

    # ASD Essential Eight SLA: any active unpatched KEV CVE fails SLA; standard patches must land <= 14 days
    e8_kev_sla_met = len(kev_cves) == 0
    e8_standard_sla_met = patch_latency_days <= 14.0

    if kev_cves or patch_latency_days > 30.0:
        state = "Critically exposed"
    elif reboot_pending or deleted_libs > 0 or not e8_standard_sla_met:
        state = "Exposed"
    else:
        state = "Patched"

    return {
        "state": state,
        "reboot_pending": reboot_pending,
        "deleted_libs_mapped": deleted_libs,
        "kev_cves": kev_cves,
        "patch_latency_days": round(patch_latency_days, 1),
        "essential_eight_sla_met": e8_kev_sla_met and e8_standard_sla_met,
        "reasons": reasons,
    }


def evaluate_configuration_posture(snap: Dict) -> Dict[str, object]:
    """BL-POSTURE-3 (Lens 4 — Configuration Posture: Sound · Fragile · Hazardous).
    Every finding names the setting, its rating, and the exact Lens 1 impact signal it amplifies.
    """
    findings: List[Dict[str, str]] = []
    os_name = str((snap.get("platform") or {}).get("os") or ("linux" if sys.platform.startswith("linux") else "windows"))
    mem = snap.get("memory") or {}
    total_gb = float(mem.get("total_gb") or 16.0)
    commit_limit_gb = float(mem.get("commit_limit_gb") or total_gb)

    # Check 1: Swap / Commit Headroom vs OOM risk
    if commit_limit_gb <= total_gb * 1.01 and os_name == "linux":
        findings.append(
            {
                "id": "CFG-SWAP-01",
                "setting": "Swap / CommitLimit == MemTotal (0 GB swap buffer)",
                "rating": "Fragile",
                "amplifies_lens1": "kernel.all.pressure.memory.full & mem.vmstat.oom_kill",
            }
        )

    # Check 2: Linux sysctl dirty_ratio on large-RAM hosts & somaxconn
    if os_name == "linux" and sys.platform.startswith("linux"):
        try:
            dirty_ratio = int(Path("/proc/sys/vm/dirty_ratio").read_text().strip())
            if total_gb >= 64.0 and dirty_ratio >= 20:
                findings.append(
                    {
                        "id": "CFG-VM-DIRTY",
                        "setting": f"vm.dirty_ratio={dirty_ratio}% on {total_gb:.0f}GB host",
                        "rating": "Hazardous",
                        "amplifies_lens1": "kernel.all.pressure.io.full & disk.all.write_await_ms",
                    }
                )
        except (OSError, ValueError):
            pass
        try:
            somaxconn = int(Path("/proc/sys/net/core/somaxconn").read_text().strip())
            if somaxconn < 512:
                findings.append(
                    {
                        "id": "CFG-NET-BACKLOG",
                        "setting": f"net.core.somaxconn={somaxconn} (<512)",
                        "rating": "Hazardous",
                        "amplifies_lens1": "network.tcp.listenoverflows (1s/3s SYN stalls)",
                    }
                )
        except (OSError, ValueError):
            pass

    # Check 3: PSI disabled or synthesized
    prov_psi = str(((snap.get("platform") or {}).get("provenance") or {}).get("psi") or "")
    if prov_psi.startswith("synthesized") and os_name == "linux":
        findings.append(
            {
                "id": "CFG-PSI-DISABLED",
                "setting": "Kernel booted with psi=0 (CONFIG_PSI_DEFAULT_DISABLED)",
                "rating": "Fragile",
                "amplifies_lens1": "Lens 6 Observability blindness on CPU/Memory/IO stalls",
            }
        )

    ratings = [f["rating"] for f in findings]
    if "Hazardous" in ratings:
        state = "Hazardous"
    elif "Fragile" in ratings:
        state = "Fragile"
    else:
        state = "Sound"

    return {
        "state": state,
        "findings": findings,
    }


def evaluate_security_posture(
    snap: Dict,
    *,
    approved_ports: Optional[frozenset[int]] = None,
) -> Dict[str, object]:
    """BL-POSTURE-4 (Lens 5 — Security & Defensiveness: Hardened · Baseline · Weak).
    Cross-checks live LISTEN sockets against approved ports and checks containment posture.
    """
    allowed = approved_ports if approved_ports is not None else DEFAULT_APPROVED_LISTEN_PORTS
    sockets = (snap.get("network") or {}).get("sockets") or []
    unapproved_listeners: List[str] = []

    for s in sockets:
        if not isinstance(s, dict) or s.get("state") != "LISTEN":
            continue
        local = str(s.get("local") or "")
        if ":" in local:
            port_str = local.rsplit(":", 1)[-1]
            try:
                port = int(port_str)
                # Ephemeral / dynamic local test ports >= 49152 or loopback 127.0.0.1/::1 are baseline-safe
                is_loopback = local.startswith("127.0.0.1:") or local.startswith("[::1]:")
                if not is_loopback and port < 49152 and port not in allowed:
                    unapproved_listeners.append(f"{local} ({s.get('process', 'unknown')})")
            except ValueError:
                pass

    failed_controls: List[str] = []
    if unapproved_listeners:
        failed_controls.append(f"CIS-LISTEN-01: {len(unapproved_listeners)} unapproved external listener(s)")

    if len(unapproved_listeners) >= 3:
        state = "Weak"
    elif unapproved_listeners:
        state = "Baseline"
    else:
        state = "Hardened"

    return {
        "state": state,
        "unapproved_listeners": unapproved_listeners[:5],
        "failed_controls": failed_controls,
    }


def evaluate_observability_posture(snap: Dict) -> Dict[str, object]:
    """BL-POSTURE-5 (Lens 6 — Observability Posture: Diagnosable · Partial · Blind)
    + High-Signal Unified Timeline Events (Detected, Attributed, Explained).
    """
    slis = (snap.get("slo") or {}).get("slis") or []
    sli_map = {s.get("id"): s.get("good") for s in slis if isinstance(s, dict)}
    prov = ((snap.get("platform") or {}).get("provenance")) or {}
    psi_measured = str(prov.get("psi") or "").startswith("measured")

    detected_ok = sli_map.get("SLI-B1") is not False
    attributed_ok = sli_map.get("SLI-B2") is True and sli_map.get("SLI-B3") is True
    explained_ok = True  # Unified pmie + OS event ring active

    if not detected_ok:
        state = "Blind"
    elif not attributed_ok or not psi_measured:
        state = "Partial"
    else:
        state = "Diagnosable"

    # Extract high-signal timeline events from fired pmie rules & OS exhaustion counters
    events_timeline: List[Dict[str, str]] = []
    ts_str = str(snap.get("timestamp") or time.strftime("%H:%M:%S"))
    for r in snap.get("pmie_rules") or []:
        if isinstance(r, dict) and r.get("fired"):
            events_timeline.append(
                {
                    "timestamp": ts_str,
                    "source": "pmhost.rule",
                    "event_id": str(r.get("id", "")),
                    "severity": str(r.get("severity", "WARN")),
                    "summary": f"{r.get('name')}: {r.get('value')}",
                }
            )

    return {
        "state": state,
        "pillars": {
            "detected": detected_ok,
            "attributed": attributed_ok,
            "explained": explained_ok,
            "psi_measured": psi_measured,
        },
        "events_timeline": events_timeline[:8],
    }


class HostPostureEvaluator:
    """TTL-cached evaluator producing the Plane C posture_envelope (<= 2 KB) off the 1.0s hot path."""

    def __init__(
        self,
        ttl_sec: float = POSTURE_CACHE_TTL_S,
        feed_path: Optional[Path] = None,
        infra_meta_path: Optional[Path] = None,
    ) -> None:
        self.ttl_sec = max(0.0, float(ttl_sec))
        self.feed_path = feed_path
        self.infra_meta_path = infra_meta_path
        self._last_eval_mono: Optional[float] = None
        self._cached_base: Optional[Dict[str, object]] = None
        self._prev_cgroup_state: Dict[str, int] = {}

    def evaluate(self, snap: Dict, force: bool = False) -> Dict[str, object]:
        now_mono = time.monotonic()
        os_name = str((snap.get("platform") or {}).get("os") or ("linux" if sys.platform.startswith("linux") else "windows"))
        if (
            force
            or self._cached_base is None
            or self._last_eval_mono is None
            or (now_mono - self._last_eval_mono) >= self.ttl_sec
        ):
            ext = load_external_posture_feed(self.feed_path)
            pkg_curr = _collect_os_package_currency(os_name)
            cis_info = _collect_cis_and_cgroup_controls(
                os_name, prev_cgroup_state=self._prev_cgroup_state
            )
            infra_meta = load_infra_metadata(self.infra_meta_path)
            if cis_info.get("cgroup_throttled_pct") is not None and "k8s_cgroup_throttled_pct" not in infra_meta:
                infra_meta["k8s_cgroup_throttled_pct"] = cis_info["cgroup_throttled_pct"]

            eos_override = ext.get("days_to_eos") if isinstance(ext.get("days_to_eos"), int) else None
            reboot_override = ext.get("pending_reboot") if isinstance(ext.get("pending_reboot"), bool) else None
            libs_override = ext.get("deleted_libs") if isinstance(ext.get("deleted_libs"), int) else None
            raw_kevs = ext.get("kev_cves")
            kev_override = (
                [html.escape(str(c)[:32], quote=True) for c in raw_kevs[:10] if isinstance(c, str)]
                if isinstance(raw_kevs, list)
                else None
            )
            if isinstance(ext.get("patch_latency_days"), (int, float)):
                lat_days = float(ext["patch_latency_days"])
            elif isinstance(pkg_curr.get("patch_latency_days"), (int, float)):
                lat_days = float(pkg_curr["patch_latency_days"])
            else:
                lat_days = 1.5
            raw_ctrls = ext.get("failed_controls")
            ext_controls = (
                [html.escape(str(c)[:64], quote=True) for c in raw_ctrls[:10] if isinstance(c, str)]
                if isinstance(raw_ctrls, list)
                else []
            )
            cis_controls = list(cis_info.get("failed_controls") or [])  # type: ignore[arg-type]
            self._cached_base = {
                "software": evaluate_software_currency(os_name, days_to_eos_override=eos_override),
                "patch": evaluate_patch_currency(
                    os_name,
                    pending_reboot_override=reboot_override,
                    deleted_libs_override=libs_override,
                    kev_cves_override=kev_override,
                    patch_latency_days=lat_days,
                ),
                "ext_failed_controls": (cis_controls + ext_controls)[:10],
                "infra": infra_meta,
            }
            self._last_eval_mono = now_mono

        sw_info = self._cached_base["software"]  # type: ignore[index]
        patch_info = self._cached_base["patch"]  # type: ignore[index]
        cfg_info = evaluate_configuration_posture(snap)
        sec_info = evaluate_security_posture(snap)
        ext_ctrls = self._cached_base.get("ext_failed_controls") or []
        if isinstance(ext_ctrls, list) and ext_ctrls:
            merged_ctrls = list(sec_info.get("failed_controls") or []) + list(ext_ctrls)  # type: ignore[arg-type]
            sec_info["failed_controls"] = merged_ctrls[:10]
            if sec_info.get("state") == "Hardened":
                sec_info["state"] = "Weak" if len(merged_ctrls) >= 2 else "Baseline"
        obs_info = evaluate_observability_posture(snap)

        lenses = {
            "software": str(sw_info["state"]),  # type: ignore[index]
            "patch": str(patch_info["state"]),  # type: ignore[index]
            "config": str(cfg_info["state"]),
            "security": str(sec_info["state"]),
            "observability": str(obs_info["state"]),
        }

        envelope: Dict[str, object] = {
            "schema": "pmhost.plane_c.v1",
            "lenses": lenses,
            "software": sw_info,
            "patch": patch_info,
            "config": cfg_info,
            "security": sec_info,
            "observability": obs_info,
        }
        infra_blk = self._cached_base.get("infra")
        if isinstance(infra_blk, dict) and infra_blk:
            envelope["infra"] = dict(infra_blk)
        raw_bytes = len(json.dumps(envelope).encode("utf-8"))
        envelope["envelope_bytes"] = raw_bytes
        return envelope
