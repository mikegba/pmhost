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

import datetime
import html
import json
import os
import platform
import plistlib
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Callable, Dict, List, Optional, Sequence, Tuple, Union

POSTURE_CACHE_TTL_S = 900.0
_PROBE_TIMEOUT_S = 2.0

# Offline-bundled OS & Kernel End-of-Support (EOS) Lifecycle Catalog (BL-POSTURE-1)
# Darwin entries use dynamic `eos_date` computed against `date.today()` (macOS 12..26).
OS_LIFECYCLE_CATALOG: Dict[str, Dict[str, object]] = {
    "windows-10": {"line": "Windows 10 / Server 2016-2022", "eos_date": "2027-01-12", "days_to_eos": 390},
    "windows-11": {"line": "Windows 11 / Server 2025", "eos_date": "2028-10-10", "days_to_eos": 1027},
    "linux-6.": {"line": "Linux 6.x LTS / HWE", "eos_date": "2027-12-31", "days_to_eos": 743},
    "linux-5.15": {"line": "Linux 5.15 LTS", "eos_date": "2027-04-30", "days_to_eos": 498},
    "linux-5.4": {"line": "Linux 5.4 LTS (Lagging)", "eos_date": "2027-01-15", "days_to_eos": 120},
    "linux-4.": {"line": "Linux 4.x Legacy (EOL)", "eos_date": "2024-12-31", "days_to_eos": -352},
    "darwin-25": {"line": "macOS 26 Tahoe (XNU 25)", "eos_date": "2028-11-30"},
    "darwin-24": {"line": "macOS 15 Sequoia (XNU 24)", "eos_date": "2027-11-30"},
    "darwin-23": {"line": "macOS 14 Sonoma (XNU 23)", "eos_date": "2026-11-30"},
    "darwin-22": {"line": "macOS 13 Ventura (XNU 22)", "eos_date": "2025-11-30"},
    "darwin-21": {"line": "macOS 12 Monterey (XNU 21)", "eos_date": "2024-11-30"},
}

# Approved baseline TCP listening ports for Lens 5 Listener Hygiene (BL-POSTURE-4)
DEFAULT_APPROVED_LISTEN_PORTS = frozenset(
    {22, 53, 80, 135, 139, 443, 445, 1433, 3389, 5040, 5432, 7680, 8765, 8775, 44321, 44322, 44323}
)
# macOS default excludes remote-access/sharing ports (22/ssh, 5900/VNC, 3283/ARD, 5000,7000/AirPlay)
# and is overrideable via PMHOST_APPROVED_LISTEN_PORTS (comma-separated integer ports).
DARWIN_APPROVED_LISTEN_PORTS = frozenset({80, 443, 8765, 8775, 44321, 44322, 44323})

_SEC_SEVERITY_RANK: Dict[str, int] = {"Hardened": 0, "Baseline": 1, "Weak": 2}
_ProbeRunner = Callable[[Sequence[str], float], Tuple[Optional[int], str]]


def _resolve_os_name(snap: Optional[Dict] = None) -> str:
    """Resolve canonical OS key ('windows' | 'linux' | 'darwin') from snapshot or host platform."""
    plat = (snap.get("platform") or {}) if isinstance(snap, dict) else {}
    raw = str(plat.get("os") or "").strip().lower()
    if raw:
        if raw.startswith("darwin") or raw.startswith("mac"):
            return "darwin"
        if raw.startswith("linux"):
            return "linux"
        if raw.startswith("win"):
            return "windows"
        return raw
    if sys.platform == "darwin":
        return "darwin"
    if sys.platform.startswith("linux"):
        return "linux"
    return "windows"


def _is_num(val: object) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool)


def _is_int(val: object) -> bool:
    return isinstance(val, int) and not isinstance(val, bool)


def _default_bounded_runner(cmd: Sequence[str], timeout_sec: float = _PROBE_TIMEOUT_S) -> Tuple[Optional[int], str]:
    """Run a fixed-path local command with shell=False and a strict timeout; returns (rc, stdout+stderr)."""
    try:
        res = subprocess.run(
            list(cmd),
            shell=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=max(0.2, float(timeout_sec)),
        )
        parts = [p.strip() for p in (res.stdout or "", res.stderr or "") if p and p.strip()]
        return res.returncode, "\n".join(parts)
    except (OSError, subprocess.SubprocessError):
        return None, ""


def _parse_approved_ports_env() -> Optional[frozenset[int]]:
    raw = os.environ.get("PMHOST_APPROVED_LISTEN_PORTS", "").strip()
    if not raw:
        return None
    ports: List[int] = []
    for tok in raw.split(","):
        s = tok.strip()
        if s.isdigit():
            p = int(s)
            if 1 <= p <= 65535:
                ports.append(p)
    return frozenset(ports) if ports else None


def _max_security_state(a: str, b: str) -> str:
    return a if _SEC_SEVERITY_RANK.get(a, 0) >= _SEC_SEVERITY_RANK.get(b, 0) else b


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


def _plist_datetime_to_ts(dt_val: object) -> Optional[float]:
    if not isinstance(dt_val, datetime.datetime):
        return None
    if dt_val.tzinfo is None:
        dt_val = dt_val.replace(tzinfo=datetime.timezone.utc)
    return dt_val.timestamp()


def _collect_darwin_patch_currency(
    *,
    fs_root: Path = Path("/"),
    now_ts: Optional[float] = None,
) -> Dict[str, object]:
    """Stdlib plistlib macOS patch/update/XProtect probe (zero shell calls, injectable fs_root)."""
    now = time.time() if now_ts is None else float(now_ts)
    latency_days: Optional[float] = None
    xprotect_age_days: Optional[float] = None
    xprotect_version: Optional[str] = None
    reboot_pending = False
    reasons: List[str] = []
    source = "darwin:plist_unavailable"

    # 1. /Library/Receipts/InstallHistory.plist filtered strictly to Apple OS/security receipts
    ih_path = fs_root / "Library" / "Receipts" / "InstallHistory.plist"
    newest_apple_ts: Optional[float] = None
    try:
        with ih_path.open("rb") as fh:
            ih_data = plistlib.load(fh)
        if isinstance(ih_data, list):
            for entry in ih_data:
                if not isinstance(entry, dict):
                    continue
                proc_name = str(entry.get("processName") or "").strip()
                pkg_ids = entry.get("packageIdentifiers")
                is_apple_pkg = isinstance(pkg_ids, list) and any(
                    isinstance(pid, str) and pid.startswith("com.apple.pkg.") for pid in pkg_ids
                )
                if proc_name != "softwareupdated" and not is_apple_pkg:
                    continue
                ts = _plist_datetime_to_ts(entry.get("date"))
                if ts is not None and (newest_apple_ts is None or ts > newest_apple_ts):
                    newest_apple_ts = ts
            if newest_apple_ts is not None:
                latency_days = round(min(365.0, max(0.0, (now - newest_apple_ts) / 86400.0)), 1)
                source = "plist:InstallHistory"
    except (OSError, ValueError, plistlib.InvalidFileException):
        pass

    # 2. /Library/Preferences/com.apple.SoftwareUpdate.plist (LastSuccessfulDate + RecommendedUpdates)
    su_path = fs_root / "Library" / "Preferences" / "com.apple.SoftwareUpdate.plist"
    try:
        with su_path.open("rb") as fh:
            su_data = plistlib.load(fh)
        if isinstance(su_data, dict):
            if latency_days is None:
                ts_su = _plist_datetime_to_ts(su_data.get("LastSuccessfulDate"))
                if ts_su is not None:
                    latency_days = round(min(365.0, max(0.0, (now - ts_su) / 86400.0)), 1)
                    source = "plist:SoftwareUpdate"
            rec_updates = su_data.get("RecommendedUpdates")
            if isinstance(rec_updates, list) and rec_updates:
                reasons.append(f"{len(rec_updates)} recommended macOS Software Update(s) pending")
    except (OSError, ValueError, plistlib.InvalidFileException):
        pass

    # 3. Staged macOS update awaiting reboot (/System/Volumes/Update/mnt1 non-empty)
    staged_dir = fs_root / "System" / "Volumes" / "Update" / "mnt1"
    try:
        if staged_dir.is_dir() and any(staged_dir.iterdir()):
            reboot_pending = True
            reasons.append("Staged macOS update awaiting reboot (/System/Volumes/Update/mnt1)")
    except OSError:
        pass

    # 4. XProtect Info.plist version & mtime age
    xp_path = (
        fs_root
        / "Library"
        / "Apple"
        / "System"
        / "Library"
        / "CoreServices"
        / "XProtect.bundle"
        / "Contents"
        / "Info.plist"
    )
    try:
        st_xp = xp_path.stat()
        xprotect_age_days = round(min(365.0, max(0.0, (now - st_xp.st_mtime) / 86400.0)), 1)
        with xp_path.open("rb") as fh:
            xp_data = plistlib.load(fh)
        if isinstance(xp_data, dict) and xp_data.get("CFBundleShortVersionString"):
            xprotect_version = str(xp_data["CFBundleShortVersionString"]).strip()[:32]
    except (OSError, ValueError, plistlib.InvalidFileException):
        pass

    return {
        "patch_latency_days": latency_days,
        "xprotect_age_days": xprotect_age_days,
        "xprotect_version": xprotect_version,
        "reboot_pending": reboot_pending,
        "reasons": reasons,
        "source": source,
    }


def _collect_darwin_security_controls(
    snap: Optional[Dict] = None,
    *,
    runner: Optional[_ProbeRunner] = None,
    fs_root: Path = Path("/"),
) -> Dict[str, object]:
    """Tiered CIS macOS Level 1 checks (CRITICAL: SIP, FileVault; MODERATE: Gatekeeper, ALF; ADVISORY: MDM)."""
    run_cmd = runner if runner is not None else (_default_bounded_runner if sys.platform == "darwin" else None)
    critical_failures: List[str] = []
    moderate_failures: List[str] = []
    unmeasured_controls: List[str] = []
    advisory_info: Dict[str, object] = {}
    controls_checked = 0

    # CRITICAL 1: System Integrity Protection (SIP)
    if run_cmd is not None:
        rc, out = run_cmd(["/usr/bin/csrutil", "status"], _PROBE_TIMEOUT_S)
        if rc is not None and out:
            controls_checked += 1
            first_line = out.splitlines()[0].strip().lower()
            sip_ok = (
                bool(re.search(r"status:\s*enabled\b", first_line))
                and "disabled" not in first_line
                and "custom configuration" not in first_line
            )
            if not sip_ok:
                critical_failures.append("CIS-MAC-SIP: System Integrity Protection is disabled or weakened")
        else:
            unmeasured_controls.append("SIP")
    else:
        unmeasured_controls.append("SIP")

    # CRITICAL 2: FileVault / APFS Data Volume Encryption
    cfg = (snap.get("config") or {}) if isinstance(snap, dict) else {}
    apfs_enc = cfg.get("apfs_data_encrypted")
    if apfs_enc is True:
        controls_checked += 1
    elif apfs_enc is False:
        controls_checked += 1
        critical_failures.append("CIS-MAC-FILEVAULT: APFS Data volume encryption (FileVault) is Off")
    elif run_cmd is not None:
        rc, out = run_cmd(["/usr/bin/fdesetup", "status"], _PROBE_TIMEOUT_S)
        if rc is not None and out:
            controls_checked += 1
            if "filevault is on" not in out.lower():
                critical_failures.append("CIS-MAC-FILEVAULT: FileVault disk encryption is Off")
        else:
            unmeasured_controls.append("FileVault")
    else:
        unmeasured_controls.append("FileVault")

    # MODERATE 1: Gatekeeper (note: `spctl --status` prints "assessments disabled" to stderr with rc=1)
    if run_cmd is not None:
        rc, out = run_cmd(["/usr/sbin/spctl", "--status"], _PROBE_TIMEOUT_S)
        if rc is not None and out:
            controls_checked += 1
            if "assessments enabled" not in out.lower():
                moderate_failures.append("CIS-MAC-GATEKEEPER: Gatekeeper assessments disabled")
        else:
            unmeasured_controls.append("Gatekeeper")
    else:
        unmeasured_controls.append("Gatekeeper")

    # MODERATE 2: Application Layer Firewall (ALF) via stdlib plistlib
    alf_path = fs_root / "Library" / "Preferences" / "com.apple.alf.plist"
    try:
        with alf_path.open("rb") as fh:
            alf_data = plistlib.load(fh)
        if isinstance(alf_data, dict) and "globalstate" in alf_data:
            controls_checked += 1
            gs = int(alf_data["globalstate"])
            if gs < 1:
                moderate_failures.append(f"CIS-MAC-ALF: Application Layer Firewall disabled (globalstate={gs})")
        else:
            unmeasured_controls.append("ALF")
    except (OSError, ValueError, TypeError, plistlib.InvalidFileException):
        unmeasured_controls.append("ALF")

    # ADVISORY: MDM Enrollment (recorded in info; never fails CI runners)
    if run_cmd is not None:
        rc, out = run_cmd(["/usr/bin/profiles", "status", "-type", "enrollment"], _PROBE_TIMEOUT_S)
        if rc is not None and out:
            advisory_info["mdm_enrolled"] = "mdm enrollment: yes" in out.lower()
            advisory_info["mdm_status"] = out.splitlines()[0][:96]

    return {
        "critical_failures": critical_failures,
        "moderate_failures": moderate_failures,
        "failed_controls": (critical_failures + moderate_failures)[:10],
        "controls_checked": controls_checked,
        "unmeasured_controls": unmeasured_controls,
        "advisory_info": advisory_info,
    }


def _collect_os_package_currency(
    os_name: str,
    now_ts: Optional[float] = None,
    *,
    darwin_fs_root: Path = Path("/"),
) -> Dict[str, object]:
    """Bounded read-only local check estimating patch latency days & package state (zero shell calls)."""
    if os_name == "darwin":
        if sys.platform == "darwin" or darwin_fs_root != Path("/"):
            return _collect_darwin_patch_currency(fs_root=darwin_fs_root, now_ts=now_ts)
        return {
            "patch_latency_days": None,
            "xprotect_age_days": None,
            "xprotect_version": None,
            "reboot_pending": False,
            "reasons": [],
            "source": "darwin:remote_unprobed",
        }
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
    *,
    today: Optional[datetime.date] = None,
    sw_vers_runner: Optional[_ProbeRunner] = None,
) -> Dict[str, object]:
    """BL-POSTURE-1 (Lens 2 — Software Currency: Current · Lagging · End of life)."""
    if kernel_release:
        rel = str(kernel_release).strip().lower()
    elif os_name == "darwin" and sys.platform != "darwin":
        rel = ""
    else:
        rel = (platform.release() or "").strip().lower()
    py_ver = f"{sys.version_info.major}.{sys.version_info.minor}.{sys.version_info.micro}"
    ref_day = today if today is not None else datetime.date.today()

    days_to_eos: Optional[int] = 390
    matched_line = f"{os_name} ({rel})"
    reason: Optional[str] = None

    if os_name == "darwin":
        m_maj = re.search(r"(\d+)(?:\.\d+)*", rel)
        key = f"darwin-{m_maj.group(1)}" if m_maj else ""
        meta = OS_LIFECYCLE_CATALOG.get(key)
        if meta is not None and isinstance(meta.get("eos_date"), str):
            eos_d = datetime.date.fromisoformat(str(meta["eos_date"]))
            days_to_eos = (eos_d - ref_day).days
            matched_line = str(meta["line"])
        else:
            days_to_eos = None
            reason = "uncatalogued_os_line"
    else:
        for prefix, meta in OS_LIFECYCLE_CATALOG.items():
            if prefix in f"{os_name}-{rel}":
                if "days_to_eos" in meta:
                    days_to_eos = int(meta["days_to_eos"])  # type: ignore[arg-type]
                elif isinstance(meta.get("eos_date"), str):
                    days_to_eos = (datetime.date.fromisoformat(str(meta["eos_date"])) - ref_day).days
                matched_line = str(meta["line"])
                break

    if days_to_eos_override is not None:
        days_to_eos = int(days_to_eos_override)
        reason = None

    if days_to_eos is None:
        state = "Lagging"
    elif days_to_eos <= 0:
        state = "End of life"
    elif days_to_eos <= 180:
        state = "Lagging"
    else:
        state = "Current"

    result: Dict[str, object] = {
        "state": state,
        "os_line": matched_line,
        "kernel_release": rel,
        "python_runtime": py_ver,
        "days_to_eos": days_to_eos,
    }
    if reason is not None:
        result["reason"] = reason

    # Bounded /usr/bin/sw_vers enrichment on local macOS (or when injected in unit tests)
    if os_name == "darwin":
        run_cmd = sw_vers_runner if sw_vers_runner is not None else (_default_bounded_runner if sys.platform == "darwin" else None)
        if run_cmd is not None:
            rc_pv, pv = run_cmd(["/usr/bin/sw_vers", "-productVersion"], _PROBE_TIMEOUT_S)
            if rc_pv == 0 and pv:
                result["product_version"] = pv[:32]
            rc_bv, bv = run_cmd(["/usr/bin/sw_vers", "-buildVersion"], _PROBE_TIMEOUT_S)
            if rc_bv == 0 and bv:
                result["build_version"] = bv[:32]
            rc_ex, ex = run_cmd(["/usr/bin/sw_vers", "-productVersionExtra"], _PROBE_TIMEOUT_S)
            if rc_ex == 0 and ex:
                result["rsr_version"] = ex[:32]

    return result


def evaluate_patch_currency(
    os_name: str,
    *,
    pending_reboot_override: Optional[bool] = None,
    deleted_libs_override: Optional[int] = None,
    kev_cves_override: Optional[List[str]] = None,
    patch_latency_days: Optional[float] = 1.5,
    xprotect_age_days: Optional[float] = None,
    darwin_reasons: Optional[List[str]] = None,
) -> Dict[str, object]:
    """BL-POSTURE-2 (Lens 3 — Patch & Security Currency: Patched · Exposed · Critically exposed).
    Enforces 'A patch counts only when it is running in memory' and ASD Essential Eight SLAs.
    """
    if os_name == "windows":
        reboot_pending, reasons = _check_windows_reboot_pending()
        deleted_libs = 0
    elif os_name == "darwin":
        reboot_pending = False
        deleted_libs = 0
        reasons = list(darwin_reasons or [])
    else:
        reboot_pending, deleted_libs, reasons = _check_linux_reboot_and_deleted_libs()

    if pending_reboot_override is not None:
        reboot_pending = bool(pending_reboot_override)
    if deleted_libs_override is not None:
        deleted_libs = int(deleted_libs_override)
    kev_cves = list(kev_cves_override) if kev_cves_override is not None else []

    if patch_latency_days is None:
        reasons.append("patch_probe_unavailable")

    # ASD Essential Eight SLA: any active unpatched KEV CVE fails SLA; standard patches must land <= 14 days
    e8_kev_sla_met = len(kev_cves) == 0
    e8_standard_sla_met = (patch_latency_days is not None) and (patch_latency_days <= 14.0)
    xprotect_critical = (xprotect_age_days is not None) and (xprotect_age_days > 30.0)
    if xprotect_critical:
        reasons.append(f"XProtect signatures stale ({xprotect_age_days:.1f}d > 30d)")

    if kev_cves or (patch_latency_days is not None and patch_latency_days > 30.0) or xprotect_critical:
        state = "Critically exposed"
    elif reboot_pending or deleted_libs > 0 or not e8_standard_sla_met:
        state = "Exposed"
    else:
        state = "Patched"

    out: Dict[str, object] = {
        "state": state,
        "reboot_pending": reboot_pending,
        "deleted_libs_mapped": deleted_libs,
        "kev_cves": kev_cves,
        "patch_latency_days": round(patch_latency_days, 1) if patch_latency_days is not None else None,
        "essential_eight_sla_met": e8_kev_sla_met and e8_standard_sla_met and not xprotect_critical,
        "reasons": reasons,
    }
    if xprotect_age_days is not None:
        out["xprotect_age_days"] = round(xprotect_age_days, 1)
    return out


def _probe_darwin_low_power_mode(
    role: str,
    *,
    pmset_runner: Optional[_ProbeRunner] = None,
) -> Optional[bool]:
    """Bounded `pmset -g` check for macOS Low Power Mode on server/CI hosts (intended for 15m TTL cache)."""
    if role not in ("server", "ci"):
        return None
    run_cmd = pmset_runner if pmset_runner is not None else (_default_bounded_runner if sys.platform == "darwin" else None)
    if run_cmd is None:
        return None
    rc, out = run_cmd(["/usr/bin/pmset", "-g"], _PROBE_TIMEOUT_S)
    if rc == 0 and out:
        return bool(re.search(r"\blowpowermode\s+1\b", out.lower()))
    return None


def evaluate_configuration_posture(
    snap: Dict,
    *,
    role_override: Optional[str] = None,
    pmset_runner: Optional[_ProbeRunner] = None,
    low_power_mode: Optional[bool] = None,
) -> Dict[str, object]:
    """BL-POSTURE-3 (Lens 4 — Configuration Posture: Sound · Fragile · Hazardous).
    Every finding names the setting, its rating, and the exact Lens 1 impact signal it amplifies.
    """
    findings: List[Dict[str, str]] = []
    os_name = _resolve_os_name(snap)
    mem = snap.get("memory") or {}
    cfg = snap.get("config") or {}
    total_gb = float(mem.get("total_gb") or 16.0)
    commit_limit_gb = float(mem.get("commit_limit_gb") or total_gb)

    # Check 1: Swap / Commit Headroom vs OOM risk (Linux)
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

    # Check 3: PSI disabled or synthesized (Linux)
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

    # Check 4: macOS / Darwin Configuration Posture (never penalizes disable_access_to_stats=1)
    if os_name == "darwin":
        if cfg.get("apfs_data_encrypted") is False or cfg.get("apfs_data_encrypted") == 0:
            findings.append(
                {
                    "id": "CFG-MAC-APFS-ENC",
                    "setting": "APFS Data volume encryption disabled (disk.apfs.volume.encrypted == 0)",
                    "rating": "Hazardous",
                    "amplifies_lens1": "Data-at-rest & swap exposure during host compromise",
                }
            )
        handles_pct = mem.get("handles_pct")
        maxfiles = cfg.get("maxfiles") if cfg.get("maxfiles") is not None else mem.get("handles_max")
        if _is_num(handles_pct) and float(handles_pct) >= 85.0:
            findings.append(
                {
                    "id": "CFG-MAC-MAXFILES",
                    "setting": f"vfs.files.util_pct={float(handles_pct):.1f}% (>=85% kern.maxfiles ceiling)",
                    "rating": "Hazardous",
                    "amplifies_lens1": "ENFILE descriptor exhaustion & socket accept failures",
                }
            )
        elif (_is_num(handles_pct) and float(handles_pct) >= 75.0) or (
            _is_num(maxfiles) and 0 < int(maxfiles) < 16384
        ):
            pct_str = f"{float(handles_pct):.1f}%" if _is_num(handles_pct) else "n/a"
            findings.append(
                {
                    "id": "CFG-MAC-MAXFILES",
                    "setting": f"kern.maxfiles={maxfiles} / vfs.files.util_pct={pct_str}",
                    "rating": "Fragile",
                    "amplifies_lens1": "vfs.files.count exhaustion under workload spikes",
                }
            )
        somax = cfg.get("somaxconn")
        if _is_num(somax) and int(somax) < 512:
            findings.append(
                {
                    "id": "CFG-MAC-SOMAXCONN",
                    "setting": f"ipc.somaxconn={int(somax)} (<512)",
                    "rating": "Fragile",
                    "amplifies_lens1": "TCP SYN listen queue drops under burst connections",
                }
            )
        host_role = (role_override if role_override is not None else os.environ.get("PMHOST_ROLE", "")).strip().lower()
        if host_role in ("server", "ci"):
            lpm = low_power_mode
            if lpm is None:
                lpm = _probe_darwin_low_power_mode(host_role, pmset_runner=pmset_runner)
            if lpm is True:
                findings.append(
                    {
                        "id": "CFG-MAC-LOWPOWER",
                        "setting": f"macOS Low Power Mode enabled on {host_role} host (pmset -g)",
                        "rating": "Fragile",
                        "amplifies_lens1": "CPU DVFS throttling & tail latency amplification",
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
    darwin_cis_info: Optional[Dict[str, object]] = None,
) -> Dict[str, object]:
    """BL-POSTURE-4 (Lens 5 — Security & Defensiveness: Hardened · Baseline · Weak).
    Cross-checks live LISTEN sockets against approved ports and checks containment posture.
    """
    os_name = _resolve_os_name(snap)
    if approved_ports is not None:
        allowed = approved_ports
    else:
        env_ports = _parse_approved_ports_env()
        if env_ports is not None:
            allowed = env_ports
        elif os_name == "darwin":
            allowed = DARWIN_APPROVED_LISTEN_PORTS
        else:
            allowed = DEFAULT_APPROVED_LISTEN_PORTS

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
                # Ephemeral / dynamic local test ports >= 49152 or loopback 127.0.0.0/8 / ::1 are baseline-safe
                is_loopback = (
                    local.startswith("127.")
                    or local.startswith("[::1]:")
                    or local.startswith("::1:")
                    or local.lower().startswith("[::ffff:127.")
                )
                if not is_loopback and port < 49152 and port not in allowed:
                    unapproved_listeners.append(f"{local} ({s.get('process', 'unknown')})")
            except ValueError:
                pass

    failed_controls: List[str] = []
    if unapproved_listeners:
        failed_controls.append(f"CIS-LISTEN-01: {len(unapproved_listeners)} unapproved external listener(s)")

    critical_count = 0
    moderate_count = len(unapproved_listeners)
    advisory_info: Dict[str, object] = {}
    unmeasured_controls: List[str] = []
    critical_unmeasured = False

    if os_name == "darwin" and isinstance(darwin_cis_info, dict):
        crit_list = list(darwin_cis_info.get("critical_failures") or [])  # type: ignore[arg-type]
        mod_list = list(darwin_cis_info.get("moderate_failures") or [])  # type: ignore[arg-type]
        unmeasured_controls = list(darwin_cis_info.get("unmeasured_controls") or [])  # type: ignore[arg-type]
        controls_checked = int(darwin_cis_info.get("controls_checked") or 0)  # type: ignore[arg-type]
        critical_count += len(crit_list)
        moderate_count += len(mod_list)
        failed_controls = (crit_list + mod_list + failed_controls)[:10]
        if controls_checked == 0 or "SIP" in unmeasured_controls or "FileVault" in unmeasured_controls:
            critical_unmeasured = True
        if isinstance(darwin_cis_info.get("advisory_info"), dict):
            advisory_info = dict(darwin_cis_info["advisory_info"])  # type: ignore[arg-type]

    if critical_count >= 1 or moderate_count >= 3:
        state = "Weak"
    elif moderate_count >= 1 or critical_unmeasured:
        state = "Baseline"
    else:
        state = "Hardened"

    out: Dict[str, object] = {
        "state": state,
        "unapproved_listeners": unapproved_listeners[:5],
        "failed_controls": failed_controls,
    }
    if unmeasured_controls:
        out["unmeasured_controls"] = unmeasured_controls
    if advisory_info:
        out["info"] = advisory_info
    return out


def _check_pmlogger_fresh(archive_dir: Optional[Union[str, Path]], now_ts: Optional[float] = None) -> Optional[bool]:
    """Return True if newest pmlogger `.0`/`.meta` file strictly inside `archive_dir` is <=300s old."""
    if not archive_dir:
        return None
    try:
        root = Path(archive_dir).resolve(strict=True)
    except OSError:
        return False
    if not root.is_dir():
        return False
    now = time.time() if now_ts is None else float(now_ts)
    newest: Optional[float] = None
    try:
        for pattern in ("*.0", "*.meta"):
            for p in root.rglob(pattern):
                try:
                    real_p = p.resolve(strict=True)
                    real_p.relative_to(root)
                    if os.path.commonpath([str(root), str(real_p)]) != str(root):
                        continue
                    mt = real_p.stat().st_mtime
                    if newest is None or mt > newest:
                        newest = mt
                except (OSError, ValueError):
                    continue
    except OSError:
        return False
    if newest is None:
        return False
    return (now - newest) <= 300.0


def evaluate_observability_posture(
    snap: Dict,
    *,
    archive_dir: Optional[Union[str, Path]] = None,
    now_ts: Optional[float] = None,
    pmlogger_fresh_override: Optional[bool] = None,
) -> Dict[str, object]:
    """BL-POSTURE-5 (Lens 6 — Observability Posture: Diagnosable · Partial · Blind)
    + High-Signal Unified Timeline Events (Detected, Attributed, Explained).
    Single source of truth consumed by `evaluate_holistic_verdict()`.
    """
    slis = (snap.get("slo") or {}).get("slis") or []
    sli_map = {s.get("id"): s.get("good") for s in slis if isinstance(s, dict)}
    plat = snap.get("platform") or {}
    prov = plat.get("provenance") or {}
    quirks = list(plat.get("quirks") or [])
    pcp_status = str((snap.get("pcp") or {}).get("status") or "").lower()
    pmcd_unreachable = (
        str(plat.get("telemetry_source") or "") == "pmcd_unreachable"
        or pcp_status in ("error", "unreachable")
    )
    proc_auth_degraded = "PROC_AUTH_DEGRADED" in quirks
    psi_measured = str(prov.get("psi") or "").startswith("measured")

    if pmlogger_fresh_override is not None:
        pmlogger_fresh: Optional[bool] = pmlogger_fresh_override
    else:
        eff_archive_dir = archive_dir
        if eff_archive_dir is None:
            h28 = (snap.get("slo") or {}).get("horizon_28d")
            if isinstance(h28, dict) and h28.get("archive_dir"):
                eff_archive_dir = str(h28["archive_dir"])
        pmlogger_fresh = _check_pmlogger_fresh(eff_archive_dir, now_ts=now_ts)

    detected_ok = (not pmcd_unreachable) and (sli_map.get("SLI-B1") is not False) and (not proc_auth_degraded)
    attributed_ok = (sli_map.get("SLI-B2") is True) and (sli_map.get("SLI-B3") is True)
    explained_ok = not pmcd_unreachable  # Unified pmie + OS event ring active

    if not detected_ok:
        state = "Blind"
    elif not attributed_ok or not psi_measured or (pmlogger_fresh is False):
        state = "Partial"
    else:
        state = "Diagnosable"

    # Extract high-signal timeline events from fired pmie rules & OS exhaustion counters
    events_timeline: List[Dict[str, str]] = []
    advisories: List[Dict[str, str]] = []
    ts_str = str(snap.get("timestamp") or time.strftime("%H:%M:%S"))
    if "TCP_STATS_GATED" in quirks:
        advisories.append(
            {
                "id": "TCP_STATS_GATED",
                "severity": "INFO",
                "summary": "macOS net.inet.tcp.disable_access_to_stats=1 (non-penalizing; darwin_sockets backoff active)",
            }
        )
    for r in snap.get("pmie_rules") or []:
        if isinstance(r, dict) and r.get("fired"):
            if r.get("severity") == "INFO":
                advisories.append(
                    {
                        "id": str(r.get("id", "")),
                        "severity": "INFO",
                        "summary": f"{r.get('name')}: {r.get('value')}",
                    }
                )
                continue
            events_timeline.append(
                {
                    "timestamp": ts_str,
                    "source": "pmhost.rule",
                    "event_id": str(r.get("id", "")),
                    "severity": str(r.get("severity", "WARN")),
                    "summary": f"{r.get('name')}: {r.get('value')}",
                }
            )

    pillars: Dict[str, object] = {
        "detected": detected_ok,
        "attributed": attributed_ok,
        "explained": explained_ok,
        "psi_measured": psi_measured,
    }
    if pmlogger_fresh is not None:
        pillars["pmlogger_fresh"] = pmlogger_fresh

    out: Dict[str, object] = {
        "state": state,
        "pillars": pillars,
        "events_timeline": events_timeline[:8],
    }
    if advisories:
        out["advisories"] = advisories[:6]
    return out


class HostPostureEvaluator:
    """TTL-cached evaluator producing the Plane C posture_envelope (<= 2 KB) off the 1.0s hot path."""

    def __init__(
        self,
        ttl_sec: float = POSTURE_CACHE_TTL_S,
        feed_path: Optional[Path] = None,
        infra_meta_path: Optional[Path] = None,
        *,
        darwin_fs_root: Path = Path("/"),
        probe_runner: Optional[_ProbeRunner] = None,
        today_override: Optional[datetime.date] = None,
        now_ts_override: Optional[float] = None,
        role_override: Optional[str] = None,
        archive_dir: Optional[Union[str, Path]] = None,
    ) -> None:
        self.ttl_sec = max(0.0, float(ttl_sec))
        self.feed_path = feed_path
        self.infra_meta_path = infra_meta_path
        self.darwin_fs_root = darwin_fs_root
        self.probe_runner = probe_runner
        self.today_override = today_override
        self.now_ts_override = now_ts_override
        self.role_override = role_override
        self.archive_dir = archive_dir
        self._last_eval_mono: Optional[float] = None
        self._cached_base: Optional[Dict[str, object]] = None
        self._prev_cgroup_state: Dict[str, int] = {}
        self._last_pmlogger_mono: Optional[float] = None
        self._cached_pmlogger_fresh: Optional[bool] = None
        self._cached_pmlogger_dir: Optional[str] = None

    def evaluate(self, snap: Dict, force: bool = False) -> Dict[str, object]:
        now_mono = time.monotonic()
        os_name = _resolve_os_name(snap)
        kernel_release = str((snap.get("platform") or {}).get("kernel") or "").strip() or None
        if (
            force
            or self._cached_base is None
            or self._last_eval_mono is None
            or (now_mono - self._last_eval_mono) >= self.ttl_sec
        ):
            ext = load_external_posture_feed(self.feed_path)
            pkg_curr = _collect_os_package_currency(
                os_name, now_ts=self.now_ts_override, darwin_fs_root=self.darwin_fs_root
            )
            cis_info = _collect_cis_and_cgroup_controls(
                os_name, prev_cgroup_state=self._prev_cgroup_state
            )
            darwin_cis = (
                _collect_darwin_security_controls(
                    snap, runner=self.probe_runner, fs_root=self.darwin_fs_root
                )
                if os_name == "darwin"
                else None
            )
            infra_meta = load_infra_metadata(self.infra_meta_path)
            if cis_info.get("cgroup_throttled_pct") is not None and "k8s_cgroup_throttled_pct" not in infra_meta:
                infra_meta["k8s_cgroup_throttled_pct"] = cis_info["cgroup_throttled_pct"]

            eos_override = ext.get("days_to_eos") if _is_int(ext.get("days_to_eos")) else None
            sw_res = evaluate_software_currency(
                os_name,
                kernel_release=kernel_release,
                days_to_eos_override=eos_override,
                today=self.today_override,
                sw_vers_runner=self.probe_runner,
            )

            raw_reboot = ext.get("reboot_pending") if "reboot_pending" in ext else ext.get("pending_reboot")
            reboot_override: Optional[bool] = raw_reboot if isinstance(raw_reboot, bool) else None
            if reboot_override is None and os_name == "darwin" and pkg_curr.get("reboot_pending") is True:
                reboot_override = True
            libs_override = ext.get("deleted_libs") if _is_int(ext.get("deleted_libs")) else None

            raw_kevs = ext.get("kev_cves")
            kev_list: List[str] = (
                [html.escape(str(c)[:32], quote=True) for c in raw_kevs[:10] if isinstance(c, str)]
                if isinstance(raw_kevs, list)
                else []
            )
            # Optional macOS buildVersion KEV feed lookup (posture_feed.json: {"build_kevs": {"24D70": ["CVE-..."]}})
            build_ver = sw_res.get("build_version")
            build_kevs = ext.get("build_kevs")
            if isinstance(build_ver, str) and isinstance(build_kevs, dict):
                matched_bkevs = build_kevs.get(build_ver)
                if isinstance(matched_bkevs, list):
                    for c in matched_bkevs[:10]:
                        if isinstance(c, str):
                            esc = html.escape(c[:32], quote=True)
                            if esc not in kev_list:
                                kev_list.append(esc)
            kev_override: Optional[List[str]] = kev_list if kev_list else None

            lat_days: Optional[float]
            if _is_num(ext.get("patch_latency_days")):
                lat_days = float(ext["patch_latency_days"])
            elif _is_num(pkg_curr.get("patch_latency_days")):
                lat_days = float(pkg_curr["patch_latency_days"])
            elif os_name == "darwin":
                lat_days = None  # Never fabricate 1.5d on macOS if plists are unreadable
            else:
                lat_days = 1.5

            xp_age = pkg_curr.get("xprotect_age_days")
            darwin_reasons = list(pkg_curr.get("reasons") or []) if os_name == "darwin" else None  # type: ignore[arg-type]

            raw_ctrls = ext.get("failed_controls")
            ext_controls = (
                [html.escape(str(c)[:64], quote=True) for c in raw_ctrls[:10] if isinstance(c, str)]
                if isinstance(raw_ctrls, list)
                else []
            )
            cis_controls = list(cis_info.get("failed_controls") or [])  # type: ignore[arg-type]
            host_role = (
                self.role_override if self.role_override is not None else os.environ.get("PMHOST_ROLE", "")
            ).strip().lower()
            darwin_low_power = (
                _probe_darwin_low_power_mode(host_role, pmset_runner=self.probe_runner)
                if os_name == "darwin"
                else None
            )
            self._cached_base = {
                "software": sw_res,
                "patch": evaluate_patch_currency(
                    os_name,
                    pending_reboot_override=reboot_override,
                    deleted_libs_override=libs_override,
                    kev_cves_override=kev_override,
                    patch_latency_days=lat_days,
                    xprotect_age_days=float(xp_age) if _is_num(xp_age) else None,
                    darwin_reasons=darwin_reasons,
                ),
                "darwin_cis": darwin_cis,
                "darwin_low_power": darwin_low_power,
                "ext_failed_controls": (cis_controls + ext_controls)[:10],
                "infra": infra_meta,
            }
            self._last_eval_mono = now_mono

        sw_info = self._cached_base["software"]  # type: ignore[index]
        patch_info = self._cached_base["patch"]  # type: ignore[index]
        cfg_info = evaluate_configuration_posture(
            snap,
            role_override=self.role_override,
            pmset_runner=self.probe_runner,
            low_power_mode=self._cached_base.get("darwin_low_power"),  # type: ignore[arg-type]
        )
        sec_info = evaluate_security_posture(
            snap, darwin_cis_info=self._cached_base.get("darwin_cis")  # type: ignore[arg-type]
        )
        ext_ctrls = self._cached_base.get("ext_failed_controls") or []
        if isinstance(ext_ctrls, list) and ext_ctrls:
            merged_ctrls = list(sec_info.get("failed_controls") or []) + list(ext_ctrls)  # type: ignore[arg-type]
            sec_info["failed_controls"] = merged_ctrls[:10]
            # Merge precedence fix: always take max_severity so Baseline escalates to Weak when >=2 total failures
            ext_state = "Weak" if len(merged_ctrls) >= 2 else "Baseline"
            sec_info["state"] = _max_security_state(str(sec_info.get("state") or "Hardened"), ext_state)

        eff_arch = self.archive_dir
        if eff_arch is None:
            h28 = (snap.get("slo") or {}).get("horizon_28d")
            if isinstance(h28, dict) and h28.get("archive_dir"):
                eff_arch = str(h28["archive_dir"])
        eff_arch_str = str(eff_arch) if eff_arch is not None else None
        if (
            force
            or self._last_pmlogger_mono is None
            or eff_arch_str != self._cached_pmlogger_dir
            or (now_mono - self._last_pmlogger_mono) >= 60.0
        ):
            self._cached_pmlogger_fresh = _check_pmlogger_fresh(eff_arch, now_ts=self.now_ts_override)
            self._cached_pmlogger_dir = eff_arch_str
            self._last_pmlogger_mono = now_mono

        obs_info = evaluate_observability_posture(
            snap,
            archive_dir=eff_arch,
            now_ts=self.now_ts_override,
            pmlogger_fresh_override=self._cached_pmlogger_fresh,
        )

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
