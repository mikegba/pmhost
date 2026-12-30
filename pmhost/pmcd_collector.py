"""PCP pmcd-first telemetry collector for pmhost (via pmproxy HTTP/HTTPS PMAPI).

Fetches live host telemetry from any local or remote `pmcd` (Windows, Linux, or macOS)
in a single batched `/pmapi/fetch` per poll on a dedicated non-blocking background thread,
so the 1.0s `HostTelemetryCollector` tick loop never blocks on network I/O.

Fallback Policy:
- Default (`pmcd_host="127.0.0.1:44321"`, `strict_pmcd=False`): queries local `pmcd` via
  `pmproxy` first. If `pmcd`/`pmproxy` is unreachable on localhost, cleanly falls back to
  the native local OS collector while retrying `pmcd` in the background.
- Remote target (`-H remote-host:44321`) or `--strict-pmcd`: NEVER falls back to local OS
  counters; reports honest `UNKNOWN` / `unavailable` telemetry when `pmcd` is unreachable.
"""

from __future__ import annotations

import math
import os
import socket
import ssl
import sys
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Tuple, Union

try:
    import resource as _resource
except ImportError:  # pragma: no cover - Windows
    _resource = None  # type: ignore[assignment]

from .apfs_utils import filter_and_deduplicate_darwin_mounts
from .collector import HostTelemetryCollector
from .darwin_quirks import DarwinQuirkDetector
from .pcp_catalog import socket_attribution
from .pmcd_client import (
    DEFAULT_PMCD_HOST,
    DEFAULT_PMPROXY_URL,
    PmapiError,
    PmcdPmapiClient,
    is_localhost_hostspec,
    scale_space_to_bytes,
    scale_time_to_seconds,
)
from .posture_bridge import PMCD_POSTURE_METRICS, parse_remote_posture_metrics

# Tier 2 adaptive culprit metrics (processes + per-socket TCP), fetched on a non-blocking
# cadence (10s nominal, or immediately on breach with 2s cooldown) inside the existing
# background PMAPI fetcher thread.
MAX_TIER2_INSTANCES = 2048
MAX_CULPRIT_PROCS = 8
MAX_CULPRIT_SOCKETS = 16

PMCD_TIER2_PROCESS_METRICS: Tuple[str, ...] = (
    # Windows pmdawindows
    "process.psinfo.pid",
    "process.psinfo.cpu_time",
    "process.memory.rss",
    # Linux pmdaproc & macOS pmdadarwin_proc
    "proc.psinfo.pid",
    "proc.psinfo.cmd",
    "proc.psinfo.utime",
    "proc.psinfo.stime",
    "proc.memory.rss",
    "proc.memory.footprint",
    "proc.io.read_bytes",
    "proc.io.write_bytes",
    "proc.fd.count",
)

PMCD_TIER2_SOCKET_METRICS: Tuple[str, ...] = (
    "network.persocket.state",
    "network.persocket.src",
    "network.persocket.dst",
    "network.persocket.round_trip.rtt",
    "network.persocket.sendq",
    "network.persocket.recvq",
    "network.persocket.pid",
    "network.persocket.backoff",
    "network.persocket.total",
    "network.persocket.truncated",
)

# Canonical TCP state names aligned with pcp_catalog.py & collector.py ("ESTAB", "CLOSE-WAIT", ...)
_TCP_STATE_NAMES: Dict[int, str] = {
    1: "ESTAB",
    2: "SYN-SENT",
    3: "SYN-RECV",
    4: "FIN-WAIT-1",
    5: "FIN-WAIT-2",
    6: "TIME-WAIT",
    7: "CLOSE",
    8: "CLOSE-WAIT",
    9: "LAST-ACK",
    10: "LISTEN",
    11: "CLOSING",
}

_TCP_STATE_ALIASES: Dict[str, str] = {
    "ESTABLISHED": "ESTAB",
    "ESTAB": "ESTAB",
    "CLOSE_WAIT": "CLOSE-WAIT",
    "CLOSE-WAIT": "CLOSE-WAIT",
    "TIME_WAIT": "TIME-WAIT",
    "TIME-WAIT": "TIME-WAIT",
    "LISTEN": "LISTEN",
    "SYN_SENT": "SYN-SENT",
    "SYN-SENT": "SYN-SENT",
    "SYN_RECV": "SYN-RECV",
    "SYN-RECV": "SYN-RECV",
    "FIN_WAIT1": "FIN-WAIT-1",
    "FIN_WAIT_1": "FIN-WAIT-1",
    "FIN-WAIT-1": "FIN-WAIT-1",
    "FIN_WAIT2": "FIN-WAIT-2",
    "FIN_WAIT_2": "FIN-WAIT-2",
    "FIN-WAIT-2": "FIN-WAIT-2",
    "LAST_ACK": "LAST-ACK",
    "LAST-ACK": "LAST-ACK",
    "CLOSING": "CLOSING",
    "CLOSE": "CLOSE",
    "CLOSED": "CLOSE",
}

_DARWIN_VIRTUAL_NIC_PREFIXES: Tuple[str, ...] = (
    "lo",
    "awdl",
    "llw",
    "anpi",
    "ap",
    "gif",
    "stf",
    "utun",
    "bridge",
    "ipsec",
    "pktap",
    "feth",
    "xhc",
    "vmenet",
)


def _normalize_tcp_state(raw_state: Any) -> str:
    if isinstance(raw_state, int):
        return _TCP_STATE_NAMES.get(raw_state, str(raw_state))
    if isinstance(raw_state, str) and raw_state.strip():
        up = raw_state.strip().upper()
        return _TCP_STATE_ALIASES.get(up, up)
    return "ESTAB"


def _is_darwin_virtual_nic(name: str) -> bool:
    low = (name or "").strip().lower()
    if not low:
        return True
    return any(low.startswith(pref) for pref in _DARWIN_VIRTUAL_NIC_PREFIXES)


# Candidate PCP metrics probed once per context via /pmapi/metric across Windows, Linux, and macOS.
PMCD_CANDIDATE_METRICS: Tuple[str, ...] = (
    # Identity & inventory
    "hinv.ncpu",
    "hinv.physmem",
    "hinv.machine",
    "kernel.uname.sysname",
    "kernel.uname.release",
    "kernel.uname.nodename",
    "kernel.uname.machine",
    "kernel.uname.distro",
    # CPU aggregate & per-core
    "kernel.all.cpu.user",
    "kernel.all.cpu.sys",
    "kernel.all.cpu.nice",
    "kernel.all.cpu.idle",
    "kernel.all.cpu.dpc",
    "kernel.all.cpu.intr",
    "kernel.all.cpu.irq.soft",
    "kernel.all.cpu.irq.hard",
    "kernel.all.cpu.steal",
    "kernel.percpu.cpu.user",
    "kernel.percpu.cpu.sys",
    "kernel.percpu.cpu.nice",
    "kernel.percpu.cpu.idle",
    "kernel.percpu.cpu.dpc",
    "kernel.percpu.cpu.intr",
    "kernel.percpu.cpu.irq.soft",
    "kernel.percpu.cpu.irq.hard",
    "kernel.all.load",
    "kernel.all.runnable",
    "proc.runq.runnable",
    "kernel.all.pswitch",
    "kernel.all.syscalls",
    "kernel.num_processes",
    "kernel.num_threads",
    "kernel.all.nprocs",
    "kernel.all.nthreads",
    "thermal.pressure.level",
    "thermal.pressure.state",
    # PSI (Linux native / Windows pmda_windows / Darwin derived pressure)
    "kernel.all.pressure.cpu.some.avg",
    "kernel.all.pressure.memory.some.avg",
    "kernel.all.pressure.memory.full.avg",
    "kernel.all.pressure.io.some.avg",
    "kernel.all.pressure.io.full.avg",
    "kernel.all.pressure.irq.full.avg",
    "darwin.pressure.model_version",
    "darwin.pressure.cpu.some",
    "darwin.pressure.memory.some",
    "darwin.pressure.memory.full",
    "darwin.pressure.io.some",
    "darwin.pressure.io.full",
    # Memory & XNU VM / Compressor / Swap
    "mem.physmem",
    "mem.util.used",
    "mem.util.free",
    "mem.util.cached",
    "mem.util.available",
    "mem.available",
    "mem.util.wired",
    "mem.util.active",
    "mem.util.inactive",
    "mem.util.compressed",
    "mem.util.committed",
    "mem.util.commit_limit",
    "mem.util.committed_AS",
    "mem.util.commitLimit",
    "mem.pool.non_paged_bytes",
    "mem.pool.paged_bytes",
    "mem.pageins",
    "mem.pageouts",
    "mem.pressure.level",
    "mem.pressure.state",
    "mem.pressure.available",
    "mem.compressor.pages",
    "mem.compressor.uncompressed_pages",
    "mem.compressor.swapouts_under_30s",
    "mem.compressor.thrashing_detected",
    "swap.length",
    "swap.used",
    "swap.free",
    "swap.pagesin",
    "swap.pagesout",
    # Handles & kernel limits
    "vfs.files.count",
    "vfs.files.max",
    "ipc.somaxconn",
    "kernel.limits.maxfiles",
    "kernel.limits.maxfilesperproc",
    # Disk & filesystems & APFS
    "disk.all.read",
    "disk.all.write",
    "disk.all.read_bytes",
    "disk.all.write_bytes",
    "disk.all.read_time",
    "disk.all.write_time",
    "disk.all.total_read_time",
    "disk.all.total_write_time",
    "disk.all.read_retries",
    "disk.all.write_retries",
    "disk.dev.await",
    "darwin.disk.all.r_await",
    "darwin.disk.all.w_await",
    "darwin.disk.all.await",
    "darwin.disk.dev.await",
    "darwin.disk.dev.avg_qlen",
    "filesys.full",
    "filesys.capacity",
    "filesys.used",
    "filesys.avail",
    "filesys.mountdir",
    "filesys.type",
    "disk.apfs.volume.encrypted",
    "disk.apfs.volume.locked",
    # Network & TCP aggregate states
    "network.interface.in.bytes",
    "network.interface.out.bytes",
    "network.interface.in.drops",
    "network.interface.in.errors",
    "network.interface.out.errors",
    "network.interface.mtu",
    "network.interface.baudrate",
    "network.all.total.packets",
    "network.tcp.retranssegs",
    "network.tcp.outsegs",
    "network.tcp.insegs",
    "network.tcp.activeopens",
    "network.tcp.passiveopens",
    "network.tcp.attemptfails",
    "network.tcp.estabresets",
    "network.tcpconn.established",
    "network.tcpconn.listen",
    "network.tcpconn.time_wait",
    "network.tcpconn.close_wait",
    "network.tcpconn.syn_sent",
    "network.tcpconn.syn_recv",
    "network.tcpconn.fin_wait1",
    "network.tcpconn.fin_wait2",
)


def _first_num(values: Dict[str, List[Tuple[Optional[int], Any]]], name: str) -> Optional[float]:
    rows = values.get(name)
    if not rows:
        return None
    val = rows[0][1]
    if isinstance(val, (int, float)) and not isinstance(val, bool):
        return float(val)
    return None


def _first_int(values: Dict[str, List[Tuple[Optional[int], Any]]], name: str) -> Optional[int]:
    """Return exact Python int without IEEE-754 float precision loss (required for Q2 64-bit bit-plane masking)."""
    rows = values.get(name)
    if not rows:
        return None
    val = rows[0][1]
    if isinstance(val, int) and not isinstance(val, bool):
        return val
    if isinstance(val, float) and math.isfinite(val):
        return int(val)
    return None


def _first_str(values: Dict[str, List[Tuple[Optional[int], Any]]], name: str) -> str:
    rows = values.get(name)
    if not rows:
        return ""
    val = rows[0][1]
    return str(val).strip() if val is not None else ""


def _detect_os_kind(sysname: str, fallback_os: str = "linux") -> str:
    s = (sysname or "").strip().lower()
    if "darwin" in s or "macos" in s or s.startswith("mac"):
        return "darwin"
    if "linux" in s:
        return "linux"
    if s.startswith("win") or "windows" in s or "mingw" in s or "msys" in s:
        return "windows"
    return fallback_os


class PmcdHostTelemetryCollector(HostTelemetryCollector):
    """HostTelemetryCollector powered by local or remote PCP `pmcd` via `pmproxy` PMAPI."""

    def __init__(
        self,
        pmcd_host: str = DEFAULT_PMCD_HOST,
        pmproxy_url: str = DEFAULT_PMPROXY_URL,
        *,
        archivefile: Optional[str] = None,
        allowed_archive_root: Optional[Union[str, os.PathLike]] = None,
        strict_pmcd: bool = False,
        fallback_collector: Optional[HostTelemetryCollector] = None,
        ssl_context: Optional[ssl.SSLContext] = None,
        auth_token: Optional[str] = None,
        allow_insecure_pmproxy: bool = False,
        poll_interval_s: float = 1.0,
        timeout_sec: float = 4.0,
        tier2_interval_s: float = 10.0,
        tier2_min_cooldown_s: float = 2.0,
        posture_interval_s: float = 900.0,
        max_tier2_instances: int = MAX_TIER2_INSTANCES,
        history_len: int = 3600,
        state_path: Optional[Union[str, os.PathLike]] = None,
        clock: Optional[Callable[[], float]] = None,
    ) -> None:
        self.archivefile = str(archivefile).strip() if archivefile else None
        self.pmcd_host = (
            f"archive:{os.path.basename(self.archivefile)}"
            if self.archivefile
            else (pmcd_host or DEFAULT_PMCD_HOST)
        )
        self.pmproxy_url = pmproxy_url or DEFAULT_PMPROXY_URL
        self.strict_pmcd = bool(strict_pmcd or self.archivefile)
        self.is_local_target = (not self.archivefile) and is_localhost_hostspec(self.pmcd_host)
        # Safety invariant: NEVER attach a local fallback collector for remote/archive targets or --strict-pmcd
        self._fallback: Optional[HostTelemetryCollector] = (
            fallback_collector if (self.is_local_target and not self.strict_pmcd) else None
        )
        self._poll_interval_s = max(0.25, float(poll_interval_s))
        self._tier2_interval_s = max(2.0, float(tier2_interval_s))
        self._tier2_min_cooldown_s = max(1.0, float(tier2_min_cooldown_s))
        self._posture_interval_s = max(60.0, float(posture_interval_s))
        self._max_tier2_instances = max(16, int(max_tier2_instances))
        self._ssl_context = ssl_context
        self._auth_token = auth_token
        self._allow_insecure_pmproxy = bool(allow_insecure_pmproxy)
        self._pmapi_client = PmcdPmapiClient(
            pmproxy_url=self.pmproxy_url,
            hostspec=pmcd_host or DEFAULT_PMCD_HOST,
            archivefile=self.archivefile,
            allowed_archive_root=allowed_archive_root,
            timeout_sec=timeout_sec,
            ssl_context=ssl_context,
            auth_token=auth_token,
            allow_insecure_pmproxy=allow_insecure_pmproxy,
        )
        self._bundle_lock = threading.Lock()
        self._latest_bundle: Optional[Dict[str, Any]] = None
        self._pmcd_live: bool = False
        self._pmcd_error: Optional[str] = None
        self._last_pmcd_ok_mono: Optional[float] = None
        self._pmcd_consecutive_failures: int = 0
        self._discovered_metrics: List[str] = []
        self._tier2_discovered: bool = False
        self._discovered_tier2_procs: List[str] = []
        self._discovered_tier2_sockets: List[str] = []
        self._posture_discovered: bool = False
        self._discovered_posture: List[str] = []
        self._posture_last_mono: Optional[float] = None
        self._tier2_last_mono: Optional[float] = None
        self._tier2_skipped_reason: Optional[str] = None
        self._latest_procs: Dict[str, Any] = {"top_cpu": [], "top_mem": [], "pid_map": {}}
        self._latest_sockets_patch: Optional[Dict[str, Any]] = None
        self._latest_remote_posture: Optional[Dict[str, Any]] = None
        if self.is_local_target:
            self._remote_os: str = (
                "windows" if sys.platform == "win32" else ("darwin" if sys.platform == "darwin" else "linux")
            )
        else:
            self._remote_os = "unknown"
        self._remote_arch: str = ""
        self._remote_kernel: str = ""
        self._remote_hostname: str = socket.gethostname() if self.is_local_target else self.pmcd_host
        self._quirks = DarwinQuirkDetector(is_local_target=self.is_local_target)
        self._prev_compressor_thrashing: Optional[float] = None
        self._darwin_psi_ewma: Dict[str, List[float]] = {
            "cpu.some": [0.0, 0.0, 0.0],
            "memory.some": [0.0, 0.0, 0.0],
            "memory.full": [0.0, 0.0, 0.0],
            "io.some": [0.0, 0.0, 0.0],
            "io.full": [0.0, 0.0, 0.0],
            "irq.full": [0.0, 0.0, 0.0],
        }
        self._prev_darwin_psi_ts: Optional[float] = None
        self._prev_t2_ts: Optional[float] = None
        self._prev_t2_host_cpu_s: Optional[float] = None
        self._prev_t2_proc_cpu_s: Dict[int, float] = {}
        self._fetch_stop = threading.Event()
        self._fetch_thread: Optional[threading.Thread] = None

        super().__init__(history_len=history_len, state_path=state_path, clock=clock)
        self._start_pmapi_fetcher()

    def _pcp_bridge_kwargs(self) -> Dict[str, object]:
        # Remote / archive targets must NEVER merge local 127.0.0.1 pmproxy state onto remote snapshots
        if not self.is_local_target or self.archivefile:
            return {"base_url": "off", "include_persocket": False}
        env_pmp = os.environ.get("PMHOST_PMPROXY", "").strip().lower()
        return {
            "base_url": "off" if env_pmp == "off" else self.pmproxy_url,
            "include_persocket": False,
            "auth_token": self._auth_token,
            "ssl_context": self._ssl_context,
            "allow_insecure_pmproxy": self._allow_insecure_pmproxy,
        }

    def _init_platform(self) -> None:
        # Run one fast startup probe so initial snapshot & ncpu reflect pmcd immediately if reachable
        self._poll_pmcd_once()

    def _target_hostname(self) -> str:
        with self._bundle_lock:
            return self._remote_hostname or socket.gethostname()

    def _self_rss_bytes(self) -> Optional[int]:
        if self._fallback is not None:
            return self._fallback._self_rss_bytes()
        if _resource is not None:
            try:
                ru = _resource.getrusage(_resource.RUSAGE_SELF).ru_maxrss
                if ru and ru > 0:
                    # macOS returns bytes; Linux returns KiB
                    return int(ru) if sys.platform == "darwin" else int(ru) * 1024
            except Exception:
                pass
        return None

    def _start_pmapi_fetcher(self) -> None:
        if self._fetch_thread is not None and self._fetch_thread.is_alive():
            return
        self._fetch_stop.clear()

        def _loop() -> None:
            fail_streak = 0
            # Short initial wait after _init_platform() poll #1 so counter rates populate right away
            if self._fetch_stop.wait(min(0.4, self._poll_interval_s)):
                return
            while not self._fetch_stop.is_set():
                ok = self._poll_pmcd_once()
                if ok:
                    fail_streak = 0
                    delay = self._poll_interval_s
                else:
                    fail_streak += 1
                    delay = min(10.0, self._poll_interval_s * (2 ** min(fail_streak, 4)))
                if self._fetch_stop.wait(delay):
                    break

        self._fetch_thread = threading.Thread(target=_loop, name="pmhost-pmcd-fetcher", daemon=True)
        self._fetch_thread.start()

    def close(self) -> None:
        self._fetch_stop.set()
        t = self._fetch_thread
        if t is not None and t.is_alive() and threading.current_thread() is not t:
            t.join(timeout=2.0)
        self._pmapi_client.close()
        if self._fallback is not None:
            try:
                self._fallback.close()
            except Exception:
                pass
        super().close()

    @staticmethod
    def _is_tier1_breach(bundle: Dict[str, Any]) -> bool:
        cpu = bundle.get("cpu") or {}
        mem = bundle.get("memory") or {}
        disk = bundle.get("disk") or {}
        net = bundle.get("network") or {}
        psi = bundle.get("psi") or {}
        if float(cpu.get("total_pct") or 0.0) >= 85.0 or float(cpu.get("dpc_pct") or 0.0) >= 5.0:
            return True
        if float(mem.get("used_pct") or 0.0) >= 90.0:
            return True
        if float(disk.get("read_await_ms") or 0.0) >= 25.0 or float(disk.get("write_await_ms") or 0.0) >= 25.0:
            return True
        if float(net.get("retrans_pct") or 0.0) >= 1.0:
            return True
        for vals in psi.values():
            if isinstance(vals, list) and vals and float(vals[0] or 0.0) >= 10.0:
                return True
        return False

    def _poll_pmcd_once(self) -> bool:
        """Execute Tier 1 lean PMAPI fetch (and inline Tier 2 adaptive culprits when due)."""
        try:
            if not self._discovered_metrics:
                meta = self._pmapi_client.discover_metrics(PMCD_CANDIDATE_METRICS)
                self._discovered_metrics = list(meta.keys())
                if not self._discovered_metrics:
                    raise PmapiError("No supported PCP metrics discovered on target pmcd")

            ts, raw = self._pmapi_client.fetch(self._discovered_metrics)
            meta = self._pmapi_client.metric_meta
            bundle = self._parse_pmapi_bundle(ts, raw, meta)
            now_mono = time.monotonic()
            with self._bundle_lock:
                self._latest_bundle = bundle
                self._pmcd_live = True
                self._pmcd_error = None
                self._last_pmcd_ok_mono = now_mono
                self._pmcd_consecutive_failures = 0
                if bundle.get("ncpu"):
                    self.ncpu = max(1, int(bundle["ncpu"]))
                if bundle.get("os"):
                    self._remote_os = str(bundle["os"])
                if bundle.get("arch"):
                    self._remote_arch = str(bundle["arch"])
                if bundle.get("kernel"):
                    self._remote_kernel = str(bundle["kernel"])
                if bundle.get("hostname"):
                    self._remote_hostname = str(bundle["hostname"])

            # Tier 2 adaptive culprit fetch inline on this background thread
            elapsed_t2 = (now_mono - self._tier2_last_mono) if self._tier2_last_mono is not None else None
            breach = self._is_tier1_breach(bundle)
            due_nominal = elapsed_t2 is None or elapsed_t2 >= self._tier2_interval_s
            due_breach = breach and (elapsed_t2 is None or elapsed_t2 >= self._tier2_min_cooldown_s)
            if due_nominal or due_breach:
                self._poll_tier2_once(bundle)

            # Decoupled 15-minute Plane C remote posture fetch (never bundled with Tier 2)
            elapsed_posture = (now_mono - self._posture_last_mono) if self._posture_last_mono is not None else None
            if elapsed_posture is None or elapsed_posture >= self._posture_interval_s:
                self._poll_posture_once()
            return True
        except Exception as exc:
            with self._bundle_lock:
                self._pmcd_live = False
                self._pmcd_error = str(exc)
                self._pmcd_consecutive_failures += 1
                # Force rediscovery & reset stateful quirk/rate/delta baselines on reconnect/upgrade
                self._discovered_metrics = []
                self._tier2_discovered = False
                self._posture_discovered = False
                self._latest_sockets_patch = None
                self._prev_compressor_thrashing = None
                self._prev_darwin_psi_ts = None
                self._prev_t2_ts = None
                self._prev_t2_host_cpu_s = None
                self._prev_t2_proc_cpu_s = {}
            self._quirks.reset()
            self._pmapi_client.rates.clear()
            return False

    def _poll_posture_once(self) -> None:
        """Fetch Plane C `pmdajson` posture metrics on an isolated 15-minute TTL."""
        try:
            if not self._posture_discovered:
                p_meta = self._pmapi_client.discover_metrics(PMCD_POSTURE_METRICS)
                self._discovered_posture = [m for m in PMCD_POSTURE_METRICS if m in p_meta]
                self._posture_discovered = True
            remote_posture = None
            if self._discovered_posture:
                _ts, raw_p = self._pmapi_client.fetch(self._discovered_posture)
                remote_posture = parse_remote_posture_metrics(raw_p)
            with self._bundle_lock:
                self._posture_last_mono = time.monotonic()
                if remote_posture is not None:
                    self._latest_remote_posture = remote_posture
        except Exception:
            # Retry after 60s instead of locking out Plane C posture for a full 15 minutes
            with self._bundle_lock:
                self._posture_last_mono = time.monotonic() - max(0.0, self._posture_interval_s - 60.0)

    def _poll_tier2_once(self, bundle: Dict[str, Any]) -> None:
        """Fetch bounded Tier 2 process culprits and per-socket telemetry via separate PMAPI calls."""
        skipped_reasons: List[str] = []
        try:
            if not self._tier2_discovered:
                t2_meta = self._pmapi_client.discover_metrics(
                    PMCD_TIER2_PROCESS_METRICS + PMCD_TIER2_SOCKET_METRICS
                )
                self._discovered_tier2_procs = [m for m in PMCD_TIER2_PROCESS_METRICS if m in t2_meta]
                self._discovered_tier2_sockets = [m for m in PMCD_TIER2_SOCKET_METRICS if m in t2_meta]
                self._tier2_discovered = True

            meta = self._pmapi_client.metric_meta
            proc_names_to_fetch: List[str] = []
            sock_names_to_fetch: List[str] = []
            nprocs_host = int((bundle.get("memory") or {}).get("processes") or 0) or None

            # Instance-domain cardinality guard for processes
            proc_indom_map: Dict[int, str] = {}
            if self._discovered_tier2_procs:
                first_p = self._discovered_tier2_procs[0]
                p_indom = str((meta.get(first_p) or {}).get("indom") or "")
                if p_indom:
                    proc_indom_map = self._pmapi_client.get_indom(p_indom, ttl_sec=15.0)
                if len(proc_indom_map) > self._max_tier2_instances or (
                    not proc_indom_map and nprocs_host is not None and nprocs_host > self._max_tier2_instances
                ):
                    skipped_reasons.append(f"process_indom_exceeds_{self._max_tier2_instances}")
                else:
                    proc_names_to_fetch.extend(self._discovered_tier2_procs)
                    if bundle.get("os") == "darwin":
                        for m_cpu in ("kernel.all.cpu.user", "kernel.all.cpu.nice", "kernel.all.cpu.sys"):
                            if m_cpu in meta and m_cpu not in proc_names_to_fetch:
                                proc_names_to_fetch.append(m_cpu)

            # Instance-domain cardinality guard for sockets
            sock_indom_map: Dict[int, str] = {}
            if self._discovered_tier2_sockets:
                first_s = self._discovered_tier2_sockets[0]
                s_indom = str((meta.get(first_s) or {}).get("indom") or "")
                if s_indom:
                    sock_indom_map = self._pmapi_client.get_indom(s_indom, ttl_sec=15.0)
                if len(sock_indom_map) > self._max_tier2_instances:
                    skipped_reasons.append(f"socket_indom_exceeds_{self._max_tier2_instances}")
                else:
                    sock_names_to_fetch.extend(self._discovered_tier2_sockets)

            procs_parsed = None
            sockets_parsed = None

            # Fetch processes and sockets in separate /pmapi/fetch calls so combined payloads
            # never exceed the 2 MiB MAX_PMAPI_RESPONSE_BYTES cap and proc EPERM never drops sockets.
            if proc_names_to_fetch:
                try:
                    ts2, raw_p = self._pmapi_client.fetch(proc_names_to_fetch)
                    procs_parsed = self._parse_tier2_procs(
                        ts2, raw_p, meta, proc_indom_map, int(bundle.get("ncpu") or 1), nprocs_host=nprocs_host
                    )
                except PmapiError as exc:
                    if "permission" in str(exc).lower() or "403" in str(exc):
                        self._quirks.observe_proc_visibility(
                            nprocs_host=nprocs_host, total_proc_rows=0, zero_rss_and_cpu_rows=0, perm_denied=True
                        )
                        skipped_reasons.append("proc_perm_denied")
                    else:
                        raise

            if sock_names_to_fetch:
                _ts_s, raw_s = self._pmapi_client.fetch(sock_names_to_fetch)
                pid_map_for_socks = procs_parsed["pid_map"] if procs_parsed is not None else {}
                sockets_parsed = self._parse_tier2_sockets(raw_s, sock_indom_map, pid_map_for_socks)

            with self._bundle_lock:
                self._tier2_last_mono = time.monotonic()
                self._tier2_skipped_reason = "; ".join(skipped_reasons) if skipped_reasons else None
                if procs_parsed is not None:
                    self._latest_procs = procs_parsed
                if sockets_parsed is not None:
                    self._latest_sockets_patch = sockets_parsed
        except Exception as exc:
            with self._bundle_lock:
                self._tier2_last_mono = time.monotonic()
                self._tier2_skipped_reason = f"tier2_error:{exc}"

    def _parse_tier2_procs(
        self,
        ts: float,
        raw: Dict[str, List[Tuple[Optional[int], Any]]],
        meta: Dict[str, Dict[str, Any]],
        indom_map: Dict[int, str],
        ncpu: int,
        *,
        nprocs_host: Optional[int] = None,
    ) -> Dict[str, Any]:
        is_win = "process.psinfo.pid" in raw or "process.psinfo.cpu_time" in raw
        pid_metric = "process.psinfo.pid" if is_win else "proc.psinfo.pid"
        rss_metric = "process.memory.rss" if is_win else "proc.memory.rss"
        rss_units = str((meta.get(rss_metric) or {}).get("units") or "Kbyte")
        fp_units = str((meta.get("proc.memory.footprint") or {}).get("units") or "byte")

        pids = {inst: int(v) for inst, v in raw.get(pid_metric, []) if inst is not None and isinstance(v, (int, float))}
        cmds = {inst: str(v) for inst, v in raw.get("proc.psinfo.cmd", []) if inst is not None and v is not None}
        rss_raw = {inst: float(v) for inst, v in raw.get(rss_metric, []) if inst is not None and isinstance(v, (int, float))}
        fp_raw = {inst: float(v) for inst, v in raw.get("proc.memory.footprint", []) if inst is not None and isinstance(v, (int, float))}
        fd_raw = {inst: int(v) for inst, v in raw.get("proc.fd.count", []) if inst is not None and isinstance(v, (int, float))}

        # Raw per-instance CPU rates (seconds of CPU per wall second) before Q1 scaling
        cpu_sec_rate_by_inst: Dict[int, float] = {}
        proc_deltas_sec: Dict[int, float] = {}
        dt_t2 = (ts - self._prev_t2_ts) if (self._prev_t2_ts is not None and ts > self._prev_t2_ts) else 0.0
        self_pcp_total_sec: Optional[float] = None
        self_pid = os.getpid()

        # Optional same-tick host CPU delta for remote Darwin Q1 conservation check
        host_cpu_delta_sec: Optional[float] = None
        if not is_win and "kernel.all.cpu.user" in raw and "kernel.all.cpu.sys" in raw:
            hu = _first_num(raw, "kernel.all.cpu.user")
            hn = _first_num(raw, "kernel.all.cpu.nice") or 0.0
            hs = _first_num(raw, "kernel.all.cpu.sys")
            if hu is not None and hs is not None:
                hu_units = str((meta.get("kernel.all.cpu.user") or {}).get("units") or "millisec")
                cur_host_cpu_s = scale_time_to_seconds(hu + hn + hs, hu_units)
                if self._prev_t2_host_cpu_s is not None and cur_host_cpu_s >= self._prev_t2_host_cpu_s:
                    host_cpu_delta_sec = cur_host_cpu_s - self._prev_t2_host_cpu_s
                self._prev_t2_host_cpu_s = cur_host_cpu_s

        cum_cpu_by_inst: Dict[int, float] = {}
        if is_win:
            c_units = str((meta.get("process.psinfo.cpu_time") or {}).get("units") or "millisec")
            for inst, val in raw.get("process.psinfo.cpu_time", []):
                if inst is None or not isinstance(val, (int, float)):
                    continue
                cum_cpu_by_inst[inst] = float(val)
                rate = self._rate("process.psinfo.cpu_time", inst, float(val), ts, meta)
                if rate is not None:
                    cpu_sec_rate_by_inst[inst] = max(0.0, scale_time_to_seconds(rate, c_units))
        else:
            u_units = str((meta.get("proc.psinfo.utime") or {}).get("units") or "millisec")
            s_units = str((meta.get("proc.psinfo.stime") or {}).get("units") or u_units)
            utimes = {i: float(v) for i, v in raw.get("proc.psinfo.utime", []) if i is not None and isinstance(v, (int, float))}
            stimes = {i: float(v) for i, v in raw.get("proc.psinfo.stime", []) if i is not None and isinstance(v, (int, float))}
            new_proc_cpu_s: Dict[int, float] = {}
            for inst in set(utimes.keys()) | set(stimes.keys()):
                pid = pids.get(inst, inst)
                cum_cpu_by_inst[inst] = utimes.get(inst, 0.0) + stimes.get(inst, 0.0)
                tot_s = scale_time_to_seconds(utimes.get(inst, 0.0), u_units) + scale_time_to_seconds(
                    stimes.get(inst, 0.0), s_units
                )
                new_proc_cpu_s[pid] = tot_s
                if pid == self_pid:
                    self_pcp_total_sec = tot_s
                prev_s = self._prev_t2_proc_cpu_s.get(pid)
                if prev_s is not None and tot_s >= prev_s:
                    proc_deltas_sec[pid] = tot_s - prev_s
                ru = self._rate("proc.psinfo.utime", inst, utimes.get(inst, 0.0), ts, meta)
                rs = self._rate("proc.psinfo.stime", inst, stimes.get(inst, 0.0), ts, meta)
                if ru is not None or rs is not None:
                    sec_per_s = max(
                        0.0,
                        scale_time_to_seconds(ru or 0.0, u_units) + scale_time_to_seconds(rs or 0.0, s_units),
                    )
                    cpu_sec_rate_by_inst[inst] = sec_per_s
            self._prev_t2_proc_cpu_s = new_proc_cpu_s

        self._prev_t2_ts = ts

        # Process I/O byte rates (Darwin / Linux)
        io_mb_s_by_inst: Dict[int, float] = {}
        io_r_units = str((meta.get("proc.io.read_bytes") or {}).get("units") or "byte")
        io_w_units = str((meta.get("proc.io.write_bytes") or {}).get("units") or "byte")
        io_r = {i: float(v) for i, v in raw.get("proc.io.read_bytes", []) if i is not None and isinstance(v, (int, float))}
        io_w = {i: float(v) for i, v in raw.get("proc.io.write_bytes", []) if i is not None and isinstance(v, (int, float))}
        for inst in set(io_r.keys()) | set(io_w.keys()):
            rr = self._rate("proc.io.read_bytes", inst, io_r.get(inst, 0.0), ts, meta) if inst in io_r else 0.0
            rw = self._rate("proc.io.write_bytes", inst, io_w.get(inst, 0.0), ts, meta) if inst in io_w else 0.0
            if rr is not None or rw is not None:
                b_s = max(0.0, scale_space_to_bytes(rr or 0.0, io_r_units)) + max(
                    0.0, scale_space_to_bytes(rw or 0.0, io_w_units)
                )
                io_mb_s_by_inst[inst] = round(b_s / (1024.0**2), 2)

        all_insts = set(pids.keys()) | set(rss_raw.keys()) | set(cpu_sec_rate_by_inst.keys())
        current_pids = [pids.get(inst, inst) for inst in all_insts]

        # Evict exited PIDs from CounterRateTracker to prevent unbounded memory growth on CI Macs
        for pm_name in (
            "process.psinfo.cpu_time",
            "proc.psinfo.utime",
            "proc.psinfo.stime",
            "proc.io.read_bytes",
            "proc.io.write_bytes",
        ):
            self._pmapi_client.rates.prune_metric_instances(pm_name, all_insts)

        # Q6 visibility check: use raw cumulative utime+stime (not interval rate!) AND catch
        # per-metric PM_ERR_PERMISSION returning 0 rows in a mixed Domain 3 + Domain 78 fetch
        zero_rows = sum(
            1
            for inst in all_insts
            if rss_raw.get(inst, 0.0) == 0.0 and cum_cpu_by_inst.get(inst, 0.0) == 0.0
        )
        implicit_perm_denied = (
            self._quirks.is_darwin
            and ("proc.psinfo.pid" in self._discovered_tier2_procs)
            and (nprocs_host is not None and nprocs_host > 50)
            and len(all_insts) == 0
        )
        self._quirks.observe_proc_visibility(
            nprocs_host=nprocs_host,
            total_proc_rows=len(all_insts),
            zero_rss_and_cpu_rows=zero_rows,
            perm_denied=implicit_perm_denied,
        )

        # Q1 Apple Silicon 41.67x proc CPU calibration
        proc_cpu_scale = self._quirks.observe_proc_cpu(
            host_cpu_delta_sec=host_cpu_delta_sec,
            proc_deltas_sec=proc_deltas_sec,
            current_pids=current_pids,
            ncpu=ncpu,
            dt_sec=dt_t2,
            self_pcp_total_sec=self_pcp_total_sec,
        )

        rows: List[Dict[str, Any]] = []
        pid_map: Dict[int, str] = {}
        for inst in all_insts:
            pid = pids.get(inst, inst)
            raw_name = cmds.get(inst) or indom_map.get(inst) or f"pid-{pid}"
            name = raw_name.split(" ", 1)[-1] if (" " in raw_name and raw_name.split(" ", 1)[0].isdigit()) else raw_name
            name = name[:64]
            pid_map[pid] = name
            rss_mb = round(scale_space_to_bytes(rss_raw.get(inst, 0.0), rss_units) / (1024.0**2), 1)
            raw_sec_per_s = cpu_sec_rate_by_inst.get(inst, 0.0) * proc_cpu_scale
            cpu_p = round(min(100.0, (raw_sec_per_s / max(1, ncpu)) * 100.0), 1)
            row: Dict[str, Any] = {
                "pid": pid,
                "name": name,
                "cmd": raw_name[:96],
                "cpu_pct": cpu_p,
                "mem_mb": rss_mb,
                "rss_mb": rss_mb,
                "io_mb_s": io_mb_s_by_inst.get(inst, 0.0),
            }
            if inst in fp_raw:
                row["footprint_mb"] = round(scale_space_to_bytes(fp_raw[inst], fp_units) / (1024.0**2), 1)
            if inst in fd_raw:
                row["fd_count"] = fd_raw[inst]
            rows.append(row)
        top_cpu = sorted(rows, key=lambda r: (-r["cpu_pct"], -r["rss_mb"]))[:MAX_CULPRIT_PROCS]
        top_mem = sorted(rows, key=lambda r: (-r["rss_mb"], -r["cpu_pct"]))[:MAX_CULPRIT_PROCS]
        return {"top_cpu": top_cpu, "top_mem": top_mem, "pid_map": pid_map}

    def _parse_tier2_sockets(
        self,
        raw: Dict[str, List[Tuple[Optional[int], Any]]],
        indom_map: Dict[int, str],
        pid_map: Dict[int, str],
    ) -> Optional[Dict[str, Any]]:
        states = {i: v for i, v in raw.get("network.persocket.state", []) if i is not None}
        srcs = {i: str(v) for i, v in raw.get("network.persocket.src", []) if i is not None and v is not None}
        dsts = {i: str(v) for i, v in raw.get("network.persocket.dst", []) if i is not None and v is not None}
        rtts = {i: float(v) for i, v in raw.get("network.persocket.round_trip.rtt", []) if i is not None and isinstance(v, (int, float))}
        sendqs = {i: float(v) for i, v in raw.get("network.persocket.sendq", []) if i is not None and isinstance(v, (int, float))}
        recvqs = {i: float(v) for i, v in raw.get("network.persocket.recvq", []) if i is not None and isinstance(v, (int, float))}
        pids = {i: int(v) for i, v in raw.get("network.persocket.pid", []) if i is not None and isinstance(v, (int, float))}
        backoffs = {i: int(v) for i, v in raw.get("network.persocket.backoff", []) if i is not None and isinstance(v, (int, float))}
        sock_total = _first_num(raw, "network.persocket.total")
        sock_truncated = _first_num(raw, "network.persocket.truncated")
        all_insts = set(states.keys()) | set(rtts.keys()) | set(sendqs.keys())
        if not all_insts:
            return None

        state_counts: Dict[str, int] = {}
        rtt_vals: List[float] = []
        sq_vals: List[float] = []
        sock_rows: List[Dict[str, Any]] = []
        backoff_sockets = 0
        for inst in all_insts:
            st_name = _normalize_tcp_state(states.get(inst))
            state_counts[st_name] = state_counts.get(st_name, 0) + 1
            rtt_ms = round(max(0.0, rtts[inst]), 2) if inst in rtts else None
            # Exclude LISTEN sockets (0.0ms) so listeners never drag rtt_p50_ms down to zero
            if rtt_ms is not None and st_name != "LISTEN" and (st_name == "ESTAB" or rtt_ms > 0.0):
                rtt_vals.append(rtt_ms)
            sq_kb = round(max(0.0, sendqs.get(inst, 0.0)) / 1024.0, 1)
            rq_kb = round(max(0.0, recvqs.get(inst, 0.0)) / 1024.0, 1)
            sq_vals.append(sq_kb)
            pid = pids.get(inst, 0)
            unowned = pid in (0, -1)
            proc_name = "kernel" if unowned else pid_map.get(pid, f"pid-{pid}")
            local_ep = srcs.get(inst, "")[:64]
            remote_ep = dsts.get(inst, "")[:64]
            endpoint = indom_map.get(inst, f"{local_ep}->{remote_ep}" if local_ep or remote_ep else f"sock-{inst}")[:96]
            bo = backoffs.get(inst, 0)
            if bo > 0:
                backoff_sockets += 1
            sock_rows.append(
                {
                    "endpoint": endpoint,
                    "local": local_ep or endpoint,
                    "remote": remote_ep or endpoint,
                    "state": st_name,
                    "rtt_ms": rtt_ms,
                    "sendq_kb": sq_kb,
                    "recvq_kb": rq_kb,
                    "backoff": bo,
                    "pid": pid,
                    "process": proc_name,
                    "unowned": unowned,
                }
            )

        def _pct(arr: List[float], q: float) -> Optional[float]:
            if not arr:
                return None
            s = sorted(arr)
            idx = min(len(s) - 1, max(0, int(round((len(s) - 1) * q))))
            return round(s[idx], 2)

        top_sockets = sorted(
            sock_rows,
            key=lambda s: (-int(s.get("backoff") or 0), -(s["rtt_ms"] or 0.0), -s["sendq_kb"]),
        )[:MAX_CULPRIT_SOCKETS]
        known_pids = set(pid_map.keys())
        return {
            "rtt_p50_ms": _pct(rtt_vals, 0.50),
            "rtt_p95_ms": _pct(rtt_vals, 0.95),
            "rtt_p99_ms": _pct(rtt_vals, 0.99),
            "sendq_p50_kb": _pct(sq_vals, 0.50) or 0.0,
            "sendq_p99_kb": _pct(sq_vals, 0.99) or 0.0,
            "sendq_max_kb": round(max(sq_vals), 1) if sq_vals else 0.0,
            "state_counts": state_counts,
            "attribution": socket_attribution(sock_rows, known_pids),
            "sockets": top_sockets,
            "backoff_sockets": backoff_sockets,
            "darwin_sockets_active": True,
            "sockets_total": int(sock_total) if sock_total is not None else len(all_insts),
            "sockets_truncated": bool(sock_truncated) if sock_truncated is not None else False,
        }

    def _rate(self, name: str, inst: Optional[int], raw_val: float, ts: float, meta: Dict[str, Dict[str, Any]]) -> Optional[float]:
        m = meta.get(name) or {}
        return self._pmapi_client.rates.update(name, inst, raw_val, ts, metric_type=str(m.get("type") or "u64"))

    def _parse_pmapi_bundle(
        self,
        ts: float,
        raw: Dict[str, List[Tuple[Optional[int], Any]]],
        meta: Dict[str, Dict[str, Any]],
    ) -> Dict[str, Any]:
        sysname = _first_str(raw, "kernel.uname.sysname")
        os_kind = _detect_os_kind(sysname, fallback_os=self._remote_os)
        arch = _first_str(raw, "kernel.uname.machine")
        kernel_rel = _first_str(raw, "kernel.uname.release")
        distro = _first_str(raw, "kernel.uname.distro")
        nodename = _first_str(raw, "kernel.uname.nodename") or str(
            self._pmapi_client.context_labels.get("hostname") or self.pmcd_host
        )
        ncpu_val = _first_num(raw, "hinv.ncpu")
        ncpu = max(1, int(ncpu_val)) if ncpu_val and ncpu_val > 0 else self.ncpu

        self._quirks.configure_target(os_kind, arch, meta)

        # --- CPU ---
        def _cpu_sec_rate(metric_name: str) -> Optional[float]:
            val = _first_num(raw, metric_name)
            if val is None:
                return None
            r = self._rate(metric_name, None, val, ts, meta)
            if r is None:
                return None
            units = str((meta.get(metric_name) or {}).get("units") or "millisec")
            return max(0.0, scale_time_to_seconds(r, units))

        u_r = _cpu_sec_rate("kernel.all.cpu.user")
        n_r = _cpu_sec_rate("kernel.all.cpu.nice") or 0.0
        s_r = _cpu_sec_rate("kernel.all.cpu.sys")
        i_r = _cpu_sec_rate("kernel.all.cpu.idle")
        dpc_r = _cpu_sec_rate("kernel.all.cpu.dpc")
        if dpc_r is None:
            dpc_r = _cpu_sec_rate("kernel.all.cpu.irq.soft")
        intr_r = _cpu_sec_rate("kernel.all.cpu.intr")
        if intr_r is None:
            intr_r = _cpu_sec_rate("kernel.all.cpu.irq.hard")
        steal_r = _cpu_sec_rate("kernel.all.cpu.steal") or 0.0

        tot_r = (u_r or 0.0) + n_r + (s_r or 0.0) + (i_r or 0.0) + steal_r
        if tot_r > 0.0 and i_r is not None:
            user_pct = round(min(100.0, ((u_r or 0.0) + n_r) * 100.0 / tot_r), 1)
            sys_pct = round(min(100.0, (s_r or 0.0) * 100.0 / tot_r), 1)
            idle_pct = round(min(100.0, i_r * 100.0 / tot_r), 1)
            dpc_pct = round(min(100.0, (dpc_r or 0.0) * 100.0 / tot_r), 2)
            intr_pct = round(min(100.0, (intr_r or 0.0) * 100.0 / tot_r), 2)
            total_pct = round(max(0.0, min(100.0, 100.0 - idle_pct)), 1)
        else:
            user_pct = sys_pct = dpc_pct = intr_pct = total_pct = 0.0

        # Per-core breakdown
        core_pcts: List[float] = []
        core_dpc_pcts: List[float] = []
        per_u = {inst: float(v) for inst, v in raw.get("kernel.percpu.cpu.user", []) if isinstance(v, (int, float))}
        per_n = {inst: float(v) for inst, v in raw.get("kernel.percpu.cpu.nice", []) if isinstance(v, (int, float))}
        per_s = {inst: float(v) for inst, v in raw.get("kernel.percpu.cpu.sys", []) if isinstance(v, (int, float))}
        per_i = {inst: float(v) for inst, v in raw.get("kernel.percpu.cpu.idle", []) if isinstance(v, (int, float))}
        dpc_metric = "kernel.percpu.cpu.dpc" if "kernel.percpu.cpu.dpc" in raw else "kernel.percpu.cpu.irq.soft"
        intr_metric = "kernel.percpu.cpu.intr" if "kernel.percpu.cpu.intr" in raw else "kernel.percpu.cpu.irq.hard"
        per_dpc = {inst: float(v) for inst, v in raw.get(dpc_metric, []) if isinstance(v, (int, float))}
        per_intr = {inst: float(v) for inst, v in raw.get(intr_metric, []) if isinstance(v, (int, float))}
        u_units = str((meta.get("kernel.percpu.cpu.user") or {}).get("units") or "millisec")
        for inst in sorted(per_i.keys(), key=lambda x: -1 if x is None else x):
            ru = self._rate("kernel.percpu.cpu.user", inst, per_u.get(inst, 0.0), ts, meta)
            rn = self._rate("kernel.percpu.cpu.nice", inst, per_n[inst], ts, meta) if inst in per_n else 0.0
            rs = self._rate("kernel.percpu.cpu.sys", inst, per_s.get(inst, 0.0), ts, meta)
            ri = self._rate("kernel.percpu.cpu.idle", inst, per_i[inst], ts, meta)
            rd = self._rate(dpc_metric, inst, per_dpc.get(inst, 0.0), ts, meta) if inst in per_dpc else 0.0
            rh = self._rate(intr_metric, inst, per_intr.get(inst, 0.0), ts, meta) if inst in per_intr else 0.0
            if ru is not None and rs is not None and ri is not None:
                su = max(0.0, scale_time_to_seconds(ru, u_units))
                sn = max(0.0, scale_time_to_seconds(rn or 0.0, u_units))
                ss = max(0.0, scale_time_to_seconds(rs, u_units))
                si = max(0.0, scale_time_to_seconds(ri, u_units))
                sd = max(0.0, scale_time_to_seconds(rd or 0.0, u_units))
                sh = max(0.0, scale_time_to_seconds(rh or 0.0, u_units))
                ct = su + sn + ss + si
                if ct > 0.0:
                    core_pcts.append(round(max(0.0, min(100.0, (su + sn + ss) * 100.0 / ct)), 1))
                    core_dpc_pcts.append(round(max(0.0, min(100.0, (sd + sh) * 100.0 / ct)), 2))
        if not core_pcts:
            core_pcts = [total_pct] * ncpu
        if not core_dpc_pcts:
            core_dpc_pcts = [round(dpc_pct + intr_pct, 2)] * ncpu
        sorted_c = sorted(core_pcts)
        sorted_d = sorted(core_dpc_pcts)
        runnable = _first_num(raw, "kernel.all.runnable")
        if runnable is None:
            runnable = _first_num(raw, "proc.runq.runnable")
        therm_level_raw = _first_num(raw, "thermal.pressure.level")
        therm_state = _first_str(raw, "thermal.pressure.state") or None
        cpu_dict: Dict[str, Any] = {
            "total_pct": total_pct,
            "core_p50_pct": round(sorted_c[len(sorted_c) // 2], 1),
            "core_p99_pct": round(sorted_c[-1], 1),
            "user_pct": user_pct,
            "sys_pct": sys_pct,
            "dpc_pct": dpc_pct,
            "intr_pct": intr_pct,
            "dpc_p50_pct": round(sorted_d[len(sorted_d) // 2], 2),
            "dpc_p99_pct": round(max(sorted_d[-1], dpc_pct + intr_pct), 2),
            "runq_per_core": round((runnable or 0.0) / max(1, ncpu), 2),
            "steal_pct": round(min(100.0, steal_r * 100.0 / tot_r), 2) if tot_r > 0.0 else 0.0,
            "cores": core_pcts,
            "freqs_mhz": [],
            "max_mhz": 0,
            "timer_ms": 15.625 if os_kind == "windows" else (None if os_kind == "darwin" else 1.0),
            "thermal_pressure_level": int(therm_level_raw) if therm_level_raw is not None else None,
            "thermal_pressure_state": therm_state,
        }

        # --- Memory ---
        def _bytes_metric(metric_name: str) -> Optional[float]:
            val = _first_num(raw, metric_name)
            if val is None:
                return None
            units = str((meta.get(metric_name) or {}).get("units") or "Kbyte")
            return max(0.0, scale_space_to_bytes(val, units))

        total_b = _bytes_metric("hinv.physmem") or _bytes_metric("mem.physmem") or (16.0 * (1024.0**3))
        free_b = _bytes_metric("mem.util.free")
        inactive_b = _bytes_metric("mem.util.inactive")
        wired_b = _bytes_metric("mem.util.wired")
        compressed_b = _bytes_metric("mem.util.compressed")
        pressure_avail_pct = _first_num(raw, "mem.pressure.available")

        # Availability fallback chain: mem.util.available -> mem.available ->
        # (physmem * mem.pressure.available / 100) -> (free + inactive) -> free -> total - used
        avail_b = _bytes_metric("mem.util.available")
        if avail_b is None:
            avail_b = _bytes_metric("mem.available")
        if avail_b is None and pressure_avail_pct is not None and 0.0 <= pressure_avail_pct <= 100.0:
            avail_b = total_b * (pressure_avail_pct / 100.0)
        if avail_b is None and free_b is not None and inactive_b is not None:
            avail_b = min(total_b, free_b + inactive_b)
        used_b = _bytes_metric("mem.util.used")
        if avail_b is None:
            avail_b = free_b if free_b is not None else max(0.0, total_b - (used_b or 0.0))
        if os_kind == "darwin":
            # pmdadarwin vmstat.c includes reclaimable inactive file cache inside mem.util.used (~98%);
            # always derive effective used memory from total - avail (matching Linux MemTotal - MemAvailable).
            used_b = max(0.0, total_b - avail_b)
        elif used_b is None:
            used_b = max(0.0, total_b - avail_b)

        cache_b = _bytes_metric("mem.util.cached")
        if cache_b is None:
            cache_b = (inactive_b or 0.0) if os_kind == "darwin" else 0.0

        swap_used_b = _bytes_metric("swap.used")
        swap_total_b = _bytes_metric("swap.length")
        if os_kind == "darwin":
            commit_b = used_b + (swap_used_b or 0.0)
            commit_lim_b = max(total_b + (swap_total_b or 0.0), commit_b, 1.0)
        else:
            commit_b = _bytes_metric("mem.util.committed")
            if commit_b is None:
                commit_b = _bytes_metric("mem.util.committed_AS")
            if commit_b is None:
                commit_b = used_b
            commit_lim_b = _bytes_metric("mem.util.commit_limit")
            if commit_lim_b is None:
                commit_lim_b = _bytes_metric("mem.util.commitLimit")
            if commit_lim_b is None or commit_lim_b <= 0.0:
                commit_lim_b = max(total_b, commit_b, 1.0)

        nonpaged_b = _bytes_metric("mem.pool.non_paged_bytes")
        if nonpaged_b is None:
            nonpaged_b = (wired_b or 0.0) if os_kind == "darwin" else 0.0
        paged_b = _bytes_metric("mem.pool.paged_bytes")
        if paged_b is None:
            paged_b = (compressed_b or 0.0) if os_kind == "darwin" else 0.0

        # Q5 swap paging alias check (swap.pagesin == mem.pageins while swap.used == 0)
        swap_pagesin_raw = _first_num(raw, "swap.pagesin")
        swap_pagesout_raw = _first_num(raw, "swap.pagesout")
        mem_pageins_raw = _first_num(raw, "mem.pageins")
        swap_aliased = self._quirks.observe_swap_paging(
            swap_pagesin=swap_pagesin_raw,
            mem_pageins=mem_pageins_raw,
            swap_used_bytes=swap_used_b,
        )
        if swap_aliased:
            swap_in_s: Optional[float] = None
            swap_out_s: Optional[float] = None
        else:
            r_sw_in = self._rate("swap.pagesin", None, swap_pagesin_raw, ts, meta) if swap_pagesin_raw is not None else None
            r_sw_out = self._rate("swap.pagesout", None, swap_pagesout_raw, ts, meta) if swap_pagesout_raw is not None else None
            swap_in_s = round(max(0.0, r_sw_in), 2) if r_sw_in is not None else None
            swap_out_s = round(max(0.0, r_sw_out), 2) if r_sw_out is not None else None

        # mem.compressor.thrashing_detected is a cumulative PM_SEM_COUNTER -> compute interval delta
        thrash_raw = _first_num(raw, "mem.compressor.thrashing_detected")
        compressor_thrashing = 0
        if thrash_raw is not None:
            if self._prev_compressor_thrashing is not None and thrash_raw >= self._prev_compressor_thrashing:
                compressor_thrashing = int(round(thrash_raw - self._prev_compressor_thrashing))
            self._prev_compressor_thrashing = thrash_raw

        mem_pressure_level_raw = _first_num(raw, "mem.pressure.level")
        mem_pressure_state = _first_str(raw, "mem.pressure.state") or None

        vfs_count = _first_num(raw, "vfs.files.count")
        vfs_max = _first_num(raw, "vfs.files.max")
        handles_val = int(vfs_count) if vfs_count is not None else 0
        handles_max_val = int(vfs_max) if (vfs_max is not None and vfs_max > 0) else None
        handles_pct_val: Optional[float] = (
            round(min(100.0, max(0.0, (handles_val * 100.0) / handles_max_val)), 2)
            if handles_max_val
            else None
        )

        n_procs = int(_first_num(raw, "kernel.num_processes") or _first_num(raw, "kernel.all.nprocs") or 0)
        n_threads = int(_first_num(raw, "kernel.num_threads") or _first_num(raw, "kernel.all.nthreads") or 0)
        avail_pct = round(min(100.0, max(0.0, avail_b * 100.0 / max(1.0, total_b))), 1)
        mem_dict: Dict[str, Any] = {
            "total_gb": round(total_b / (1024.0**3), 1),
            "used_gb": round(used_b / (1024.0**3), 1),
            "avail_gb": round(avail_b / (1024.0**3), 1),
            "avail_pct": avail_pct,
            "cache_gb": round(cache_b / (1024.0**3), 1),
            "commit_gb": round(commit_b / (1024.0**3), 2 if os_kind == "darwin" else 1),
            "commit_limit_gb": round(commit_lim_b / (1024.0**3), 2 if os_kind == "darwin" else 1),
            "nonpaged_mb": round(nonpaged_b / (1024.0**2), 0),
            "paged_mb": round(paged_b / (1024.0**2), 0),
            "used_pct": round(min(100.0, max(0.0, (total_b - avail_b) * 100.0 / max(1.0, total_b))), 1),
            "commit_pct": round(min(100.0, max(0.0, commit_b * 100.0 / max(1.0, commit_lim_b))), 1),
            "handles": handles_val,
            "handles_max": handles_max_val,
            "handles_pct": handles_pct_val,
            "processes": n_procs,
            "threads": n_threads,
            "pressure_level": int(mem_pressure_level_raw) if mem_pressure_level_raw is not None else None,
            "pressure_state": mem_pressure_state,
            "compressor_thrashing": compressor_thrashing,
            "swap_used_gb": round((swap_used_b or 0.0) / (1024.0**3), 2) if swap_used_b is not None else None,
            "swap_total_gb": round((swap_total_b or 0.0) / (1024.0**3), 2) if swap_total_b is not None else None,
            "swap_in_s": swap_in_s,
            "swap_out_s": swap_out_s,
        }

        # --- Disk & Filesystems ---
        def _byte_rate_mb_s(metric_name: str) -> float:
            val = _first_num(raw, metric_name)
            if val is None:
                return 0.0
            r = self._rate(metric_name, None, val, ts, meta)
            if r is None:
                return 0.0
            units = str((meta.get(metric_name) or {}).get("units") or "byte")
            return round(max(0.0, scale_space_to_bytes(r, units)) / (1024.0**2), 2)

        r_mb_s = _byte_rate_mb_s("disk.all.read_bytes")
        w_mb_s = _byte_rate_mb_s("disk.all.write_bytes")
        r_ops_raw = _first_num(raw, "disk.all.read")
        w_ops_raw = _first_num(raw, "disk.all.write")
        r_ops_s = self._rate("disk.all.read", None, r_ops_raw, ts, meta) if r_ops_raw is not None else None
        w_ops_s = self._rate("disk.all.write", None, w_ops_raw, ts, meta) if w_ops_raw is not None else None

        # On Darwin, prefer darwin.disk.all.* (derived from total_*_time) over IOKit LatentReadTime
        darwin_r_await = _first_num(raw, "darwin.disk.all.r_await")
        darwin_w_await = _first_num(raw, "darwin.disk.all.w_await")
        darwin_all_await = _first_num(raw, "darwin.disk.all.await")

        if os_kind == "darwin" and (darwin_r_await is not None or darwin_w_await is not None):
            r_await_ms = round(min(5000.0, max(0.0, darwin_r_await or 0.0)), 2)
            w_await_ms = round(min(5000.0, max(0.0, darwin_w_await or 0.0)), 2)
            has_disk_await = True
        else:
            r_time_metric = "disk.all.total_read_time" if (os_kind == "darwin" and "disk.all.total_read_time" in raw) else "disk.all.read_time"
            w_time_metric = "disk.all.total_write_time" if (os_kind == "darwin" and "disk.all.total_write_time" in raw) else "disk.all.write_time"
            r_time_raw = _first_num(raw, r_time_metric)
            w_time_raw = _first_num(raw, w_time_metric)
            r_time_s = self._rate(r_time_metric, None, r_time_raw, ts, meta) if r_time_raw is not None else None
            w_time_s = self._rate(w_time_metric, None, w_time_raw, ts, meta) if w_time_raw is not None else None
            rt_units = str((meta.get(r_time_metric) or {}).get("units") or ("nanosec" if "total_" in r_time_metric else "millisec"))
            wt_units = str((meta.get(w_time_metric) or {}).get("units") or ("nanosec" if "total_" in w_time_metric else "millisec"))
            r_await_ms = (
                round(min(5000.0, max(0.0, scale_time_to_seconds(r_time_s, rt_units) * 1000.0 / r_ops_s)), 2)
                if (r_time_s is not None and r_ops_s is not None and r_ops_s > 0.1)
                else 0.0
            )
            w_await_ms = (
                round(min(5000.0, max(0.0, scale_time_to_seconds(w_time_s, wt_units) * 1000.0 / w_ops_s)), 2)
                if (w_time_s is not None and w_ops_s is not None and w_ops_s > 0.1)
                else 0.0
            )
            has_disk_await = (r_time_s is not None and r_ops_s is not None) or (w_time_s is not None and w_ops_s is not None)

        await_ms: Optional[float] = (
            round(min(5000.0, max(0.0, darwin_all_await)), 2)
            if darwin_all_await is not None
            else (max(r_await_ms, w_await_ms) if has_disk_await else None)
        )
        iops_total = round(max(0.0, (r_ops_s or 0.0) + (w_ops_s or 0.0)), 1)

        fs_indom = str((meta.get("filesys.full") or {}).get("indom") or "")
        fs_names = self._pmapi_client.get_indom(fs_indom) if fs_indom else {}
        fs_cap = {i: float(v) for i, v in raw.get("filesys.capacity", []) if isinstance(v, (int, float)) and math.isfinite(v)}
        fs_used = {i: float(v) for i, v in raw.get("filesys.used", []) if isinstance(v, (int, float)) and math.isfinite(v)}
        fs_avail = {i: float(v) for i, v in raw.get("filesys.avail", []) if isinstance(v, (int, float)) and math.isfinite(v)}
        fs_mountdir = {i: str(v).strip() for i, v in raw.get("filesys.mountdir", []) if v is not None}
        fs_type_map = {i: str(v).strip() for i, v in raw.get("filesys.type", []) if v is not None}
        cap_units = str((meta.get("filesys.capacity") or {}).get("units") or "Kbyte")
        raw_volumes: List[Dict[str, Any]] = []
        for inst, pct_val in raw.get("filesys.full", []):
            if not isinstance(pct_val, (int, float)) or not math.isfinite(pct_val):
                continue
            mnt = fs_mountdir.get(inst) or (fs_names.get(inst, f"vol{inst}") if inst is not None else "root")
            tot_b = int(scale_space_to_bytes(fs_cap.get(inst, 0.0), cap_units))
            used_fs_b = int(scale_space_to_bytes(fs_used.get(inst, 0.0), cap_units))
            avail_fs_b = (
                int(scale_space_to_bytes(fs_avail[inst], cap_units))
                if inst in fs_avail
                else max(0, tot_b - used_fs_b)
            )
            tot_gb = round(tot_b / (1024.0**3), 1)
            used_gb = round(used_fs_b / (1024.0**3), 1)
            raw_volumes.append(
                {
                    "mount": mnt,
                    "device": fs_names.get(inst, "") if inst is not None else "",
                    "fs_type": fs_type_map.get(inst, ""),
                    "total_bytes": tot_b,
                    "avail_bytes": avail_fs_b,
                    "total_gb": tot_gb,
                    "used_gb": used_gb,
                    "free_gb": round(max(0.0, avail_fs_b / (1024.0**3)), 1),
                    "pct": round(min(100.0, max(0.0, float(pct_val))), 1),
                }
            )
        if os_kind == "darwin":
            filtered_vols = filter_and_deduplicate_darwin_mounts(raw_volumes)
            volumes: List[Dict[str, Any]] = [
                {
                    "mount": v["mount"],
                    "total_gb": v["total_gb"],
                    "used_gb": v["used_gb"],
                    "free_gb": v["free_gb"],
                    "pct": v["pct"],
                }
                for v in filtered_vols
            ]
        else:
            volumes = [
                {
                    "mount": v["mount"],
                    "total_gb": v["total_gb"],
                    "used_gb": v["used_gb"],
                    "free_gb": v["free_gb"],
                    "pct": v["pct"],
                }
                for v in raw_volumes
            ]
        disk_dict: Dict[str, Any] = {
            "read_mb_s": r_mb_s,
            "write_mb_s": w_mb_s,
            "read_await_ms": r_await_ms,
            "read_p50_ms": r_await_ms,
            "read_p99_ms": round(r_await_ms * 1.4, 2),
            "write_await_ms": w_await_ms,
            "write_p50_ms": w_await_ms,
            "write_p99_ms": round(w_await_ms * 1.4, 2),
            "await_ms": await_ms,
            "iops": iops_total,
            "active_pct": round(min(100.0, (r_mb_s + w_mb_s) * 1.4), 1),
            "volumes": volumes,
        }

        # --- Network ---
        net_indom = str((meta.get("network.interface.in.bytes") or {}).get("indom") or "")
        net_names = self._pmapi_client.get_indom(net_indom) if net_indom else {}
        in_bytes_map = {inst: float(v) for inst, v in raw.get("network.interface.in.bytes", []) if isinstance(v, (int, float))}
        out_bytes_map = {inst: float(v) for inst, v in raw.get("network.interface.out.bytes", []) if isinstance(v, (int, float))}
        baud_map = {inst: float(v) for inst, v in raw.get("network.interface.baudrate", []) if isinstance(v, (int, float))}
        drops_map = {inst: float(v) for inst, v in raw.get("network.interface.in.drops", []) if isinstance(v, (int, float))}
        in_err_map = {inst: float(v) for inst, v in raw.get("network.interface.in.errors", []) if isinstance(v, (int, float))}
        out_err_map = {inst: float(v) for inst, v in raw.get("network.interface.out.errors", []) if isinstance(v, (int, float))}

        rx_b_s = 0.0
        tx_b_s = 0.0
        drops_s_total = 0.0
        interfaces: List[Dict[str, Any]] = []
        all_nic_insts = set(in_bytes_map.keys()) | set(out_bytes_map.keys())
        for inst in sorted(all_nic_insts, key=lambda x: -1 if x is None else x):
            if os_kind == "darwin" and net_indom and not net_names:
                # Never leak virtual/tunnel interfaces as "if0"/"if1" when indom transiently failed
                continue
            ifname = net_names.get(inst, f"if{inst}") if inst is not None else "all"
            if os_kind == "darwin" and _is_darwin_virtual_nic(ifname):
                continue
            ib = in_bytes_map.get(inst, 0.0)
            ob = out_bytes_map.get(inst, 0.0)
            baud = baud_map.get(inst, 0.0)
            r_in = self._rate("network.interface.in.bytes", inst, ib, ts, meta) if inst in in_bytes_map else None
            r_out = self._rate("network.interface.out.bytes", inst, ob, ts, meta) if inst in out_bytes_map else None
            if r_in is not None:
                rx_b_s += max(0.0, r_in)
            if r_out is not None:
                tx_b_s += max(0.0, r_out)
            r_drp = self._rate("network.interface.in.drops", inst, drops_map[inst], ts, meta) if inst in drops_map else 0.0
            r_ie = self._rate("network.interface.in.errors", inst, in_err_map[inst], ts, meta) if inst in in_err_map else 0.0
            r_oe = self._rate("network.interface.out.errors", inst, out_err_map[inst], ts, meta) if inst in out_err_map else 0.0
            drops_s_total += max(0.0, (r_drp or 0.0) + (r_ie or 0.0) + (r_oe or 0.0))
            if os_kind == "darwin":
                # Active configured NIC filter (prevents idle Thunderbolt ports from failing SLI-A7)
                if baud <= 0.0 and (ib + ob) <= 0.0:
                    continue
                interfaces.append(
                    {
                        "name": ifname,
                        "up": True,
                        "speed_mbps": round(baud / 1_000_000.0, 1) if baud > 0 else None,
                        "rx_kb_s": round(max(0.0, r_in or 0.0) / 1024.0, 1),
                        "tx_kb_s": round(max(0.0, r_out or 0.0) / 1024.0, 1),
                        "drops": int(drops_map.get(inst, 0.0)),
                    }
                )
            else:
                interfaces.append(
                    {
                        "name": ifname,
                        "up": True,
                        "rx_kb_s": round(max(0.0, r_in or 0.0) / 1024.0, 1),
                        "tx_kb_s": round(max(0.0, r_out or 0.0) / 1024.0, 1),
                        "drops": int(drops_map.get(inst, 0.0)),
                    }
                )

        # Aggregate TCP state counts from network.tcpconn.* (available on macOS even without darwin_sockets)
        tcpconn_counts: Dict[str, int] = {}
        _tcpconn_map = (
            ("network.tcpconn.established", "ESTAB"),
            ("network.tcpconn.listen", "LISTEN"),
            ("network.tcpconn.time_wait", "TIME-WAIT"),
            ("network.tcpconn.close_wait", "CLOSE-WAIT"),
            ("network.tcpconn.syn_sent", "SYN-SENT"),
            ("network.tcpconn.syn_recv", "SYN-RECV"),
            ("network.tcpconn.fin_wait1", "FIN-WAIT-1"),
            ("network.tcpconn.fin_wait2", "FIN-WAIT-2"),
        )
        for m_tc, canon_key in _tcpconn_map:
            v_tc = _first_num(raw, m_tc)
            if v_tc is not None:
                tcpconn_counts[canon_key] = max(0, int(v_tc))

        # Q2 & Q3 TCP stats inspection using exact Python ints (no float truncation > 2^53)
        tcp_raw_dict: Dict[str, Optional[int]] = {
            k: _first_int(raw, k)
            for k in (
                "network.tcp.activeopens",
                "network.tcp.passiveopens",
                "network.tcp.insegs",
                "network.tcp.outsegs",
                "network.tcp.retranssegs",
            )
        }
        was_q2 = self._quirks.tcpstat_u32_bleed
        out_clean, ret_clean = self._quirks.observe_tcp_stats(
            raw_values=tcp_raw_dict,
            metric_meta=meta,
            tcpconn_established=float(tcpconn_counts.get("ESTAB", 0)) if "ESTAB" in tcpconn_counts else None,
            net_all_packets=_first_num(raw, "network.all.total.packets"),
        )
        if not was_q2 and self._quirks.tcpstat_u32_bleed:
            # Clear unmasked 64-bit poll #1 baselines so the Q2 transition never produces negative rates
            self._pmapi_client.rates.clear_metric("network.tcp.outsegs")
            self._pmapi_client.rates.clear_metric("network.tcp.retranssegs")
        if self._quirks.tcp_stats_gated:
            retrans_s: Optional[float] = None
            outsegs_s: Optional[float] = None
            retrans_pct: Optional[float] = None
            has_retrans = False
        else:
            tcp_mtype = "u32" if self._quirks.tcpstat_u32_bleed else str((meta.get("network.tcp.outsegs") or {}).get("type") or "u64")
            retrans_s = (
                self._pmapi_client.rates.update("network.tcp.retranssegs", None, float(ret_clean), ts, metric_type=tcp_mtype)
                if ret_clean is not None
                else None
            )
            outsegs_s = (
                self._pmapi_client.rates.update("network.tcp.outsegs", None, float(out_clean), ts, metric_type=tcp_mtype)
                if out_clean is not None
                else None
            )
            retrans_pct = (
                round(min(100.0, max(0.0, (retrans_s / outsegs_s) * 100.0)), 3)
                if (retrans_s is not None and outsegs_s is not None and outsegs_s > 0.0)
                else (0.0 if outsegs_s is not None else None)
            )
            has_retrans = outsegs_s is not None

        net_dict: Dict[str, Any] = {
            "rx_kb_s": round(rx_b_s / 1024.0, 1),
            "tx_kb_s": round(tx_b_s / 1024.0, 1),
            "rtt_p50_ms": None,
            "rtt_p95_ms": None,
            "rtt_p99_ms": None,
            "sendq_p50_kb": 0.0,
            "sendq_p99_kb": 0.0,
            "sendq_max_kb": 0.0,
            "retrans_delta": int(round(retrans_s or 0.0)),
            "retrans_pct": retrans_pct,
            "out_segs_per_s": round(outsegs_s, 1) if outsegs_s is not None else None,
            "drops_s": round(drops_s_total, 2),
            "interfaces": interfaces,
            "state_counts": tcpconn_counts,
            "attribution": socket_attribution([], set()),
            "sockets": [],
            "backoff_sockets": 0,
            "darwin_sockets_active": False,
        }

        # --- PSI & Load ---
        psi_map: Dict[str, List[float]] = {}
        psi_metrics = {
            "cpu.some": "kernel.all.pressure.cpu.some.avg",
            "memory.some": "kernel.all.pressure.memory.some.avg",
            "memory.full": "kernel.all.pressure.memory.full.avg",
            "io.some": "kernel.all.pressure.io.some.avg",
            "io.full": "kernel.all.pressure.io.full.avg",
            "irq.full": "kernel.all.pressure.irq.full.avg",
        }
        has_pmcd_psi = False
        has_darwin_pressure = False
        for k, mname in psi_metrics.items():
            rows = raw.get(mname) or []
            vals = [round(min(100.0, max(0.0, float(v))), 2) for _, v in rows[:3] if isinstance(v, (int, float))]
            if vals:
                has_pmcd_psi = True
                while len(vals) < 3:
                    vals.append(vals[-1])
                psi_map[k] = vals

        if os_kind == "darwin" and not has_pmcd_psi:
            dp_inst: Dict[str, float] = {}
            dp_map = {
                "cpu.some": "darwin.pressure.cpu.some",
                "memory.some": "darwin.pressure.memory.some",
                "memory.full": "darwin.pressure.memory.full",
                "io.some": "darwin.pressure.io.some",
                "io.full": "darwin.pressure.io.full",
            }
            for k, mname in dp_map.items():
                v = _first_num(raw, mname)
                if v is not None and math.isfinite(v):
                    dp_inst[k] = max(0.0, min(100.0, v))
            if dp_inst:
                has_darwin_pressure = True
                dt_psi = (ts - self._prev_darwin_psi_ts) if (self._prev_darwin_psi_ts is not None and ts > self._prev_darwin_psi_ts) else 1.0
                dt_psi = max(0.1, min(60.0, dt_psi))
                self._prev_darwin_psi_ts = ts
                alphas = [1.0 - math.exp(-dt_psi / 10.0), 1.0 - math.exp(-dt_psi / 60.0), 1.0 - math.exp(-dt_psi / 300.0)]
                dp_inst.setdefault("irq.full", 0.0)
                for k in self._darwin_psi_ewma:
                    sample_v = dp_inst.get(k, 0.0)
                    for idx, a in enumerate(alphas):
                        self._darwin_psi_ewma[k][idx] = round(
                            self._darwin_psi_ewma[k][idx] * (1.0 - a) + sample_v * a, 2
                        )
                    psi_map[k] = list(self._darwin_psi_ewma[k])

        load_pairs = [
            (inst if inst is not None else idx, round(float(v), 2))
            for idx, (inst, v) in enumerate(raw.get("kernel.all.load") or [])
            if isinstance(v, (int, float))
        ]
        load_pairs.sort(key=lambda pair: pair[0])
        load_rows = [v for _, v in load_pairs[:3]]
        while len(load_rows) < 3:
            load_rows.append(load_rows[-1] if load_rows else 0.0)

        # Darwin kernel/APFS config signals for Lens 4 posture
        somaxconn_raw = _first_num(raw, "ipc.somaxconn")
        maxfiles_raw = _first_num(raw, "kernel.limits.maxfiles")
        maxfilesperproc_raw = _first_num(raw, "kernel.limits.maxfilesperproc")
        # Resolve APFS_VOLUME_INDOM names so Preboot/Recovery (unencrypted) never fail Data FileVault check
        apfs_enc_rows = [(i, int(v)) for i, v in raw.get("disk.apfs.volume.encrypted", []) if isinstance(v, (int, float))]
        apfs_data_encrypted: Optional[bool] = None
        if apfs_enc_rows:
            apfs_indom = str((meta.get("disk.apfs.volume.encrypted") or {}).get("indom") or "")
            apfs_names = self._pmapi_client.get_indom(apfs_indom) if apfs_indom else {}
            data_vals = [
                val
                for inst, val in apfs_enc_rows
                if inst is not None
                and (
                    apfs_names.get(inst, "").endswith(" - Data")
                    or apfs_names.get(inst, "") == "Data"
                )
            ]
            if data_vals:
                apfs_data_encrypted = all(v > 0 for v in data_vals)
            else:
                apfs_data_encrypted = any(v > 0 for _, v in apfs_enc_rows)
        config_dict: Dict[str, Any] = {
            "somaxconn": int(somaxconn_raw) if somaxconn_raw is not None else None,
            "maxfiles": int(maxfiles_raw) if maxfiles_raw is not None else handles_max_val,
            "maxfilesperproc": int(maxfilesperproc_raw) if maxfilesperproc_raw is not None else None,
            "apfs_data_encrypted": apfs_data_encrypted,
        }

        return {
            "ts": ts,
            "os": os_kind,
            "arch": arch,
            "distro": distro,
            "kernel": kernel_rel,
            "hostname": nodename,
            "ncpu": ncpu,
            "cpu": cpu_dict,
            "memory": mem_dict,
            "disk": disk_dict,
            "network": net_dict,
            "config": config_dict,
            "psi": psi_map,
            "has_pmcd_psi": has_pmcd_psi,
            "has_darwin_pressure": has_darwin_pressure,
            "load": load_rows,
            "has_retrans": has_retrans,
            "has_disk_await": has_disk_await,
        }

    def _active_bundle(self) -> Optional[Dict[str, Any]]:
        with self._bundle_lock:
            return self._latest_bundle if self._pmcd_live else None

    def _augment_snapshot(self, result: Dict, w_sec: int) -> None:
        bundle = self._active_bundle()
        if bundle is not None and isinstance(bundle.get("config"), dict):
            result["config"] = dict(bundle["config"])

    def platform_info(self) -> Dict:
        with self._bundle_lock:
            bundle = self._latest_bundle if self._pmcd_live else None
            sockets_patch = dict(self._latest_sockets_patch) if self._latest_sockets_patch else None
            pmcd_error = self._pmcd_error
            remote_os = self._remote_os
            remote_arch = self._remote_arch
            remote_kernel = self._remote_kernel
        if bundle is not None:
            os_k = str(bundle["os"])
            if bundle["has_pmcd_psi"] and os_k == "linux":
                psi_src = f"measured: pmcd ({self.pmcd_host}) kernel.all.pressure.*"
            elif bundle.get("has_darwin_pressure") and os_k == "darwin":
                psi_src = f"synthesized: MODELLED (XNU verdict via {self.pmcd_host} darwin.pressure.*)"
            elif bundle["has_pmcd_psi"]:
                psi_src = f"synthesized: pmcd ({self.pmcd_host}) kernel.all.pressure.*"
            else:
                psi_src = f"synthesized: modelled from pmcd ({self.pmcd_host}) utilisation"

            quirks = self._quirks.active_quirks() if os_k == "darwin" else []
            retrans_prov = (
                f"measured: pmcd ({self.pmcd_host}) network.tcp.retranssegs/outsegs"
                if bundle["has_retrans"]
                else (
                    "unavailable: TCP_STATS_GATED (net.inet.tcp.disable_access_to_stats=1)"
                    if "TCP_STATS_GATED" in quirks
                    else "unavailable: TCP segment counters missing on target pmcd"
                )
            )
            return {
                "os": os_k,
                "arch": bundle.get("arch") or "",
                "distro": bundle.get("distro") or "",
                "kernel": bundle["kernel"] or os_k,
                "telemetry_source": "pmcd_archive" if self.archivefile else "pmcd",
                "pmcd_host": self.pmcd_host,
                "pmproxy_url": self.pmproxy_url,
                "archivefile": self.archivefile,
                "quirks": quirks,
                "history_prefill": "none: history before the first samples is a gap (null)",
                "provenance": {
                    "psi": psi_src,
                    "psi.irq.full": psi_src,
                    "cpu.load": f"measured: pmcd ({self.pmcd_host}) kernel.all.load",
                    "disk.read_await_ms": (
                        f"measured: pmcd ({self.pmcd_host}) darwin.disk.all.await"
                        if (os_k == "darwin" and bundle["has_disk_await"])
                        else (
                            f"measured: pmcd ({self.pmcd_host}) disk.all.read_time/read"
                            if bundle["has_disk_await"]
                            else "synthesized: disk await unavailable on target pmcd"
                        )
                    ),
                    "network.retrans_pct": retrans_prov,
                    "network.rtt": (
                        f"measured: pmcd ({self.pmcd_host}) network.persocket.round_trip.rtt"
                        if sockets_patch and sockets_patch.get("rtt_p50_ms") is not None
                        else "unavailable: per-socket RTT via pmdasockets when enabled"
                    ),
                    "network.sockets": (
                        f"measured: pmcd ({self.pmcd_host}) network.persocket.*"
                        if sockets_patch
                        else "unavailable: pmdasockets not active on target pmcd"
                    ),
                },
            }

        if self._fallback is not None:
            info = dict(self._fallback.platform_info())
            info["telemetry_source"] = "local_fallback"
            info["pmcd_host"] = self.pmcd_host
            info["pmcd_error"] = pmcd_error
            return info

        return {
            "os": remote_os,
            "arch": remote_arch,
            "kernel": remote_kernel or "unknown",
            "telemetry_source": "pmcd_unreachable",
            "pmcd_host": self.pmcd_host,
            "pmproxy_url": self.pmproxy_url,
            "pmcd_error": pmcd_error or "pmcd unreachable",
            "quirks": [],
            "history_prefill": "none: history before the first samples is a gap (null)",
            "provenance": {
                "psi": "unavailable: target pmcd unreachable",
                "cpu.load": "unavailable: target pmcd unreachable",
                "disk.read_await_ms": "unavailable: target pmcd unreachable",
                "network.retrans_pct": "unavailable: target pmcd unreachable",
                "network.rtt": "unavailable: target pmcd unreachable",
                "network.sockets": "unavailable: target pmcd unreachable",
            },
        }

    def _query_cpu(self) -> Dict:
        bundle = self._active_bundle()
        if bundle is not None:
            return dict(bundle["cpu"])
        if self._fallback is not None:
            return self._fallback._query_cpu()
        return {
            "total_pct": None,
            "core_p50_pct": None,
            "core_p99_pct": None,
            "user_pct": None,
            "sys_pct": None,
            "dpc_pct": None,
            "intr_pct": None,
            "dpc_p50_pct": None,
            "dpc_p99_pct": None,
            "runq_per_core": None,
            "steal_pct": None,
            "cores": [],
            "freqs_mhz": [],
            "max_mhz": 0,
            "timer_ms": None,
            "thermal_pressure_level": None,
            "thermal_pressure_state": None,
        }

    def _query_memory(self) -> Dict:
        bundle = self._active_bundle()
        if bundle is not None:
            return dict(bundle["memory"])
        if self._fallback is not None:
            return self._fallback._query_memory()
        return {
            "total_gb": None,
            "used_gb": None,
            "avail_gb": None,
            "avail_pct": None,
            "cache_gb": None,
            "commit_gb": None,
            "commit_limit_gb": None,
            "nonpaged_mb": None,
            "paged_mb": None,
            "used_pct": None,
            "commit_pct": None,
            "handles": 0,
            "handles_max": None,
            "handles_pct": None,
            "processes": 0,
            "threads": 0,
            "pressure_level": None,
            "pressure_state": None,
            "compressor_thrashing": 0,
            "swap_used_gb": None,
            "swap_total_gb": None,
            "swap_in_s": None,
            "swap_out_s": None,
        }

    def _query_disks_and_procs(self) -> Tuple[Dict, Dict]:
        bundle = self._active_bundle()
        if bundle is not None:
            with self._bundle_lock:
                procs = {
                    "top_cpu": list(self._latest_procs.get("top_cpu") or []),
                    "top_mem": list(self._latest_procs.get("top_mem") or []),
                    "pid_map": dict(self._latest_procs.get("pid_map") or {}),
                }
            return dict(bundle["disk"]), procs
        if self._fallback is not None:
            return self._fallback._query_disks_and_procs()
        return (
            {
                "read_mb_s": None,
                "write_mb_s": None,
                "read_await_ms": None,
                "read_p50_ms": None,
                "read_p99_ms": None,
                "write_await_ms": None,
                "write_p50_ms": None,
                "write_p99_ms": None,
                "await_ms": None,
                "iops": None,
                "active_pct": None,
                "volumes": [],
            },
            {"top_cpu": [], "top_mem": [], "pid_map": {}},
        )

    def _query_network_and_sockets(self, pid_map: Dict[int, str]) -> Dict:
        bundle = self._active_bundle()
        if bundle is not None:
            net = dict(bundle["network"])
            with self._bundle_lock:
                patch = dict(self._latest_sockets_patch) if self._latest_sockets_patch else None
            if patch is not None:
                # Preserve aggregate tcpconn counts if persocket patch had fewer states
                merged_states = dict(net.get("state_counts") or {})
                for k, v in (patch.get("state_counts") or {}).items():
                    merged_states[k] = max(int(merged_states.get(k, 0)), int(v))
                net.update(patch)
                net["state_counts"] = merged_states
            return net
        if self._fallback is not None:
            return self._fallback._query_network_and_sockets(pid_map)
        return {
            "rx_kb_s": None,
            "tx_kb_s": None,
            "rtt_p50_ms": None,
            "rtt_p95_ms": None,
            "rtt_p99_ms": None,
            "sendq_p50_kb": None,
            "sendq_p99_kb": None,
            "sendq_max_kb": None,
            "retrans_delta": 0,
            "retrans_pct": None,
            "out_segs_per_s": None,
            "drops_s": None,
            "interfaces": [],
            "state_counts": {},
            "attribution": socket_attribution([], set()),
            "sockets": [],
            "backoff_sockets": 0,
            "darwin_sockets_active": False,
        }

    def _evaluate_posture(self, snap: Dict) -> Dict[str, object]:
        with self._bundle_lock:
            remote_posture = dict(self._latest_remote_posture) if self._latest_remote_posture else None
        if remote_posture is not None:
            return remote_posture
        if not self.is_local_target:
            # Never fabricate local workstation OS posture for a remote pmcd target
            return {
                "schema": "pmhost.plane_c.v1",
                "source": "remote_unmeasured",
                "lenses": {
                    "software": "Current",
                    "patch": "Patched",
                    "config": "Sound",
                    "security": "Baseline",
                    "observability": "Partial",
                },
                "software": {"state": "Current", "days_to_eos": None, "source": "remote_unmeasured"},
                "patch": {"state": "Patched", "pending_reboot": False, "kev_cves": [], "source": "remote_unmeasured"},
                "config": {"state": "Sound", "amplifiers": [], "source": "remote_unmeasured"},
                "security": {"state": "Baseline", "failed_controls": [], "source": "remote_unmeasured"},
                "observability": {"state": "Partial", "pillars": {"detected": True, "attributed": False, "explained": False}, "events_timeline": []},
                "envelope_bytes": 0,
            }
        return self.posture_evaluator.evaluate(snap)

    def _watchdog_info(self, age_s: float) -> Dict[str, object]:
        now_m = time.monotonic()
        with self._bundle_lock:
            poll_age = round(max(0.0, now_m - self._last_pmcd_ok_mono), 2) if self._last_pmcd_ok_mono is not None else round(max(0.0, age_s), 2)
            t2_age = round(max(0.0, now_m - self._tier2_last_mono), 2) if self._tier2_last_mono is not None else None
            fails = int(self._pmcd_consecutive_failures)
            skip_reason = self._tier2_skipped_reason
        return {
            "poll_age_s": poll_age,
            "pmcd_consecutive_failures": fails,
            "tier2_last_age_s": t2_age,
            "tier2_skipped_reason": skip_reason,
            "stalled": bool(age_s > 10.0 or poll_age > 10.0 or fails >= 3),
        }

    def _update_psi_and_load(self, cpu: Dict, mem: Dict, disk: Dict) -> Dict[str, float]:
        bundle = self._active_bundle()
        if bundle is not None:
            load = bundle.get("load") or [0.0, 0.0, 0.0]
            self.load_1m, self.load_5m, self.load_15m = float(load[0]), float(load[1]), float(load[2])
            if bundle.get("has_pmcd_psi") or bundle.get("has_darwin_pressure"):
                psi_map = bundle["psi"]
                inst: Dict[str, float] = {}
                for k in self.psi:
                    vals = psi_map.get(k) or [0.0, 0.0, 0.0]
                    self.psi[k] = list(vals[:3])
                    inst[k] = float(vals[0])
                return inst
            return self._synthesized_psi_and_load(cpu, mem, disk)
        if self._fallback is not None:
            inst = self._fallback._update_psi_and_load(cpu, mem, disk)
            self.psi = {k: list(v) for k, v in self._fallback.psi.items()}
            self.load_1m = self._fallback.load_1m
            self.load_5m = self._fallback.load_5m
            self.load_15m = self._fallback.load_15m
            return inst
        return {"cpu.some": 0.0, "memory.some": 0.0, "memory.full": 0.0, "io.some": 0.0, "io.full": 0.0, "irq.full": 0.0}
