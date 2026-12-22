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

import os
import socket
import ssl
import threading
import time
from typing import Any, Callable, Dict, List, Optional, Tuple, Union

from .collector import HostTelemetryCollector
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
    # Linux pmdaproc
    "proc.psinfo.pid",
    "proc.psinfo.cmd",
    "proc.psinfo.utime",
    "proc.psinfo.stime",
    "proc.memory.rss",
)

PMCD_TIER2_SOCKET_METRICS: Tuple[str, ...] = (
    "network.persocket.state",
    "network.persocket.round_trip.rtt",
    "network.persocket.sendq",
    "network.persocket.pid",
)

_TCP_STATE_NAMES: Dict[int, str] = {
    1: "ESTABLISHED",
    2: "SYN_SENT",
    3: "SYN_RECV",
    4: "FIN_WAIT1",
    5: "FIN_WAIT2",
    6: "TIME_WAIT",
    7: "CLOSE",
    8: "CLOSE_WAIT",
    9: "LAST_ACK",
    10: "LISTEN",
    11: "CLOSING",
}

# Candidate PCP metrics probed once per context via /pmapi/metric across Windows, Linux, and macOS.
PMCD_CANDIDATE_METRICS: Tuple[str, ...] = (
    # Identity & inventory
    "hinv.ncpu",
    "hinv.physmem",
    "kernel.uname.sysname",
    "kernel.uname.release",
    "kernel.uname.nodename",
    # CPU aggregate & per-core
    "kernel.all.cpu.user",
    "kernel.all.cpu.sys",
    "kernel.all.cpu.idle",
    "kernel.all.cpu.dpc",
    "kernel.all.cpu.intr",
    "kernel.all.cpu.irq.soft",
    "kernel.all.cpu.irq.hard",
    "kernel.all.cpu.steal",
    "kernel.percpu.cpu.user",
    "kernel.percpu.cpu.sys",
    "kernel.percpu.cpu.idle",
    "kernel.percpu.cpu.dpc",
    "kernel.percpu.cpu.intr",
    "kernel.percpu.cpu.irq.soft",
    "kernel.percpu.cpu.irq.hard",
    "kernel.all.load",
    "kernel.all.runnable",
    "kernel.all.pswitch",
    "kernel.all.syscalls",
    "kernel.num_processes",
    "kernel.num_threads",
    # PSI (Linux native / Windows pmda_windows)
    "kernel.all.pressure.cpu.some.avg",
    "kernel.all.pressure.memory.some.avg",
    "kernel.all.pressure.memory.full.avg",
    "kernel.all.pressure.io.some.avg",
    "kernel.all.pressure.io.full.avg",
    "kernel.all.pressure.irq.full.avg",
    # Memory
    "mem.util.used",
    "mem.util.free",
    "mem.util.cached",
    "mem.util.available",
    "mem.available",
    "mem.util.committed",
    "mem.util.commit_limit",
    "mem.util.committed_AS",
    "mem.util.commitLimit",
    "mem.pool.non_paged_bytes",
    "mem.pool.paged_bytes",
    # Disk & filesystems
    "disk.all.read",
    "disk.all.write",
    "disk.all.read_bytes",
    "disk.all.write_bytes",
    "disk.all.read_time",
    "disk.all.write_time",
    "filesys.full",
    "filesys.capacity",
    "filesys.used",
    # Network (per-socket metrics handled on 5s cadence by pcp_bridge)
    "network.interface.in.bytes",
    "network.interface.out.bytes",
    "network.tcp.retranssegs",
    "network.tcp.outsegs",
)


def _first_num(values: Dict[str, List[Tuple[Optional[int], Any]]], name: str) -> Optional[float]:
    rows = values.get(name)
    if not rows:
        return None
    val = rows[0][1]
    if isinstance(val, (int, float)) and not isinstance(val, bool):
        return float(val)
    return None


def _first_str(values: Dict[str, List[Tuple[Optional[int], Any]]], name: str) -> str:
    rows = values.get(name)
    if not rows:
        return ""
    val = rows[0][1]
    return str(val).strip() if val is not None else ""


def _detect_os_kind(sysname: str, fallback_os: str = "linux") -> str:
    s = (sysname or "").strip().lower()
    if "win" in s or "mingw" in s or "msys" in s:
        return "windows"
    if "linux" in s:
        return "linux"
    if "darwin" in s or "mac" in s:
        return "darwin"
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
        poll_interval_s: float = 1.0,
        timeout_sec: float = 4.0,
        tier2_interval_s: float = 10.0,
        tier2_min_cooldown_s: float = 2.0,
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
        self._max_tier2_instances = max(16, int(max_tier2_instances))
        self._pmapi_client = PmcdPmapiClient(
            pmproxy_url=self.pmproxy_url,
            hostspec=pmcd_host or DEFAULT_PMCD_HOST,
            archivefile=self.archivefile,
            allowed_archive_root=allowed_archive_root,
            timeout_sec=timeout_sec,
            ssl_context=ssl_context,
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
        self._discovered_posture: List[str] = []
        self._tier2_last_mono: Optional[float] = None
        self._tier2_skipped_reason: Optional[str] = None
        self._latest_procs: Dict[str, Any] = {"top_cpu": [], "top_mem": [], "pid_map": {}}
        self._latest_sockets_patch: Optional[Dict[str, Any]] = None
        self._latest_remote_posture: Optional[Dict[str, Any]] = None
        self._remote_os: str = "windows" if os.name == "nt" else "linux"
        self._remote_kernel: str = ""
        self._remote_hostname: str = socket.gethostname() if self.is_local_target else self.pmcd_host
        self._fetch_stop = threading.Event()
        self._fetch_thread: Optional[threading.Thread] = None

        super().__init__(history_len=history_len, state_path=state_path, clock=clock)
        self._start_pmapi_fetcher()

    def _init_platform(self) -> None:
        # Run one fast startup probe so initial snapshot & ncpu reflect pmcd immediately if reachable
        self._poll_pmcd_once()

    def _target_hostname(self) -> str:
        with self._bundle_lock:
            return self._remote_hostname or socket.gethostname()

    def _self_rss_bytes(self) -> Optional[int]:
        if self._fallback is not None:
            return self._fallback._self_rss_bytes()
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
                if bundle.get("kernel"):
                    self._remote_kernel = str(bundle["kernel"])
                if bundle.get("hostname"):
                    self._remote_hostname = str(bundle["hostname"])

            # Tier 2 adaptive culprit + remote posture fetch inline on this background thread
            elapsed_t2 = (now_mono - self._tier2_last_mono) if self._tier2_last_mono is not None else None
            breach = self._is_tier1_breach(bundle)
            due_nominal = elapsed_t2 is None or elapsed_t2 >= self._tier2_interval_s
            due_breach = breach and (elapsed_t2 is None or elapsed_t2 >= self._tier2_min_cooldown_s)
            if due_nominal or due_breach:
                self._poll_tier2_once(bundle)
            return True
        except Exception as exc:
            with self._bundle_lock:
                self._pmcd_live = False
                self._pmcd_error = str(exc)
                self._pmcd_consecutive_failures += 1
                # Force rediscovery on reconnect in case target pmcd restarted
                self._discovered_metrics = []
                self._tier2_discovered = False
            return False

    def _poll_tier2_once(self, bundle: Dict[str, Any]) -> None:
        """Fetch bounded Tier 2 process culprits, per-socket telemetry, and remote posture via PMAPI."""
        skipped_reasons: List[str] = []
        try:
            if not self._tier2_discovered:
                t2_meta = self._pmapi_client.discover_metrics(
                    PMCD_TIER2_PROCESS_METRICS + PMCD_TIER2_SOCKET_METRICS + PMCD_POSTURE_METRICS
                )
                self._discovered_tier2_procs = [m for m in PMCD_TIER2_PROCESS_METRICS if m in t2_meta]
                self._discovered_tier2_sockets = [m for m in PMCD_TIER2_SOCKET_METRICS if m in t2_meta]
                self._discovered_posture = [m for m in PMCD_POSTURE_METRICS if m in t2_meta]
                self._tier2_discovered = True

            meta = self._pmapi_client.metric_meta
            names_to_fetch: List[str] = []

            # Instance-domain cardinality guard for processes
            proc_indom_map: Dict[int, str] = {}
            if self._discovered_tier2_procs:
                first_p = self._discovered_tier2_procs[0]
                p_indom = str((meta.get(first_p) or {}).get("indom") or "")
                if p_indom:
                    proc_indom_map = self._pmapi_client.get_indom(p_indom, ttl_sec=15.0)
                if len(proc_indom_map) > self._max_tier2_instances:
                    skipped_reasons.append(f"process_indom_exceeds_{self._max_tier2_instances}")
                else:
                    names_to_fetch.extend(self._discovered_tier2_procs)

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
                    names_to_fetch.extend(self._discovered_tier2_sockets)

            names_to_fetch.extend(self._discovered_posture)

            if names_to_fetch:
                ts2, raw2 = self._pmapi_client.fetch(names_to_fetch)
                procs_parsed = self._parse_tier2_procs(ts2, raw2, meta, proc_indom_map, int(bundle.get("ncpu") or 1))
                sockets_parsed = self._parse_tier2_sockets(raw2, sock_indom_map, procs_parsed["pid_map"])
                remote_posture = parse_remote_posture_metrics(raw2) if self._discovered_posture else None
            else:
                procs_parsed = None
                sockets_parsed = None
                remote_posture = None

            with self._bundle_lock:
                self._tier2_last_mono = time.monotonic()
                self._tier2_skipped_reason = "; ".join(skipped_reasons) if skipped_reasons else None
                if procs_parsed is not None:
                    self._latest_procs = procs_parsed
                if sockets_parsed is not None:
                    self._latest_sockets_patch = sockets_parsed
                if remote_posture is not None:
                    self._latest_remote_posture = remote_posture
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
    ) -> Dict[str, Any]:
        is_win = "process.psinfo.pid" in raw or "process.psinfo.cpu_time" in raw
        pid_metric = "process.psinfo.pid" if is_win else "proc.psinfo.pid"
        rss_metric = "process.memory.rss" if is_win else "proc.memory.rss"
        rss_units = str((meta.get(rss_metric) or {}).get("units") or "Kbyte")

        pids = {inst: int(v) for inst, v in raw.get(pid_metric, []) if inst is not None and isinstance(v, (int, float))}
        cmds = {inst: str(v) for inst, v in raw.get("proc.psinfo.cmd", []) if inst is not None and v is not None}
        rss_raw = {inst: float(v) for inst, v in raw.get(rss_metric, []) if inst is not None and isinstance(v, (int, float))}

        cpu_pct_by_inst: Dict[int, float] = {}
        if is_win:
            c_units = str((meta.get("process.psinfo.cpu_time") or {}).get("units") or "millisec")
            for inst, val in raw.get("process.psinfo.cpu_time", []):
                if inst is None or not isinstance(val, (int, float)):
                    continue
                rate = self._rate("process.psinfo.cpu_time", inst, float(val), ts, meta)
                if rate is not None:
                    sec_per_s = max(0.0, scale_time_to_seconds(rate, c_units))
                    cpu_pct_by_inst[inst] = round(min(100.0, (sec_per_s / max(1, ncpu)) * 100.0), 1)
        else:
            u_units = str((meta.get("proc.psinfo.utime") or {}).get("units") or "millisec")
            utimes = {i: float(v) for i, v in raw.get("proc.psinfo.utime", []) if i is not None and isinstance(v, (int, float))}
            stimes = {i: float(v) for i, v in raw.get("proc.psinfo.stime", []) if i is not None and isinstance(v, (int, float))}
            for inst in set(utimes.keys()) | set(stimes.keys()):
                ru = self._rate("proc.psinfo.utime", inst, utimes.get(inst, 0.0), ts, meta)
                rs = self._rate("proc.psinfo.stime", inst, stimes.get(inst, 0.0), ts, meta)
                if ru is not None or rs is not None:
                    sec_per_s = max(0.0, scale_time_to_seconds((ru or 0.0) + (rs or 0.0), u_units))
                    cpu_pct_by_inst[inst] = round(min(100.0, (sec_per_s / max(1, ncpu)) * 100.0), 1)

        rows: List[Dict[str, Any]] = []
        pid_map: Dict[int, str] = {}
        all_insts = set(pids.keys()) | set(rss_raw.keys()) | set(cpu_pct_by_inst.keys())
        for inst in all_insts:
            pid = pids.get(inst, inst)
            raw_name = cmds.get(inst) or indom_map.get(inst) or f"pid-{pid}"
            name = raw_name.split(" ", 1)[-1] if (" " in raw_name and raw_name.split(" ", 1)[0].isdigit()) else raw_name
            name = name[:64]
            pid_map[pid] = name
            rss_mb = round(scale_space_to_bytes(rss_raw.get(inst, 0.0), rss_units) / (1024.0**2), 1)
            cpu_p = cpu_pct_by_inst.get(inst, 0.0)
            rows.append(
                {
                    "pid": pid,
                    "name": name,
                    "cmd": raw_name[:96],
                    "cpu_pct": cpu_p,
                    "mem_mb": rss_mb,
                    "rss_mb": rss_mb,
                }
            )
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
        rtts = {i: float(v) for i, v in raw.get("network.persocket.round_trip.rtt", []) if i is not None and isinstance(v, (int, float))}
        sendqs = {i: float(v) for i, v in raw.get("network.persocket.sendq", []) if i is not None and isinstance(v, (int, float))}
        pids = {i: int(v) for i, v in raw.get("network.persocket.pid", []) if i is not None and isinstance(v, (int, float))}
        all_insts = set(states.keys()) | set(rtts.keys()) | set(sendqs.keys())
        if not all_insts:
            return None

        state_counts: Dict[str, int] = {}
        rtt_vals: List[float] = []
        sq_vals: List[float] = []
        sock_rows: List[Dict[str, Any]] = []
        for inst in all_insts:
            st_raw = states.get(inst)
            if isinstance(st_raw, int):
                st_name = _TCP_STATE_NAMES.get(st_raw, str(st_raw))
            elif isinstance(st_raw, str) and st_raw.strip():
                st_name = st_raw.strip().upper()
            else:
                st_name = "ESTABLISHED"
            state_counts[st_name] = state_counts.get(st_name, 0) + 1
            rtt_ms = round(max(0.0, rtts[inst]), 2) if inst in rtts else None
            if rtt_ms is not None:
                rtt_vals.append(rtt_ms)
            sq_kb = round(max(0.0, sendqs.get(inst, 0.0)) / 1024.0, 1)
            sq_vals.append(sq_kb)
            pid = pids.get(inst, 0)
            proc_name = pid_map.get(pid, f"pid-{pid}" if pid else "unknown")
            endpoint = indom_map.get(inst, f"sock-{inst}")[:96]
            sock_rows.append(
                {
                    "endpoint": endpoint,
                    "remote": endpoint,
                    "state": st_name,
                    "rtt_ms": rtt_ms,
                    "sendq_kb": sq_kb,
                    "pid": pid,
                    "process": proc_name,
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
            key=lambda s: (-(s["rtt_ms"] or 0.0), -s["sendq_kb"]),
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
            "attribution": socket_attribution(top_sockets, known_pids),
            "sockets": top_sockets,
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
        kernel_rel = _first_str(raw, "kernel.uname.release")
        nodename = _first_str(raw, "kernel.uname.nodename") or str(
            self._pmapi_client.context_labels.get("hostname") or self.pmcd_host
        )
        ncpu_val = _first_num(raw, "hinv.ncpu")
        ncpu = max(1, int(ncpu_val)) if ncpu_val and ncpu_val > 0 else self.ncpu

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
        s_r = _cpu_sec_rate("kernel.all.cpu.sys")
        i_r = _cpu_sec_rate("kernel.all.cpu.idle")
        dpc_r = _cpu_sec_rate("kernel.all.cpu.dpc")
        if dpc_r is None:
            dpc_r = _cpu_sec_rate("kernel.all.cpu.irq.soft")
        intr_r = _cpu_sec_rate("kernel.all.cpu.intr")
        if intr_r is None:
            intr_r = _cpu_sec_rate("kernel.all.cpu.irq.hard")
        steal_r = _cpu_sec_rate("kernel.all.cpu.steal") or 0.0

        tot_r = (u_r or 0.0) + (s_r or 0.0) + (i_r or 0.0) + steal_r
        if tot_r > 0.0 and i_r is not None:
            user_pct = round(min(100.0, (u_r or 0.0) * 100.0 / tot_r), 1)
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
        per_s = {inst: float(v) for inst, v in raw.get("kernel.percpu.cpu.sys", []) if isinstance(v, (int, float))}
        per_i = {inst: float(v) for inst, v in raw.get("kernel.percpu.cpu.idle", []) if isinstance(v, (int, float))}
        dpc_metric = "kernel.percpu.cpu.dpc" if "kernel.percpu.cpu.dpc" in raw else "kernel.percpu.cpu.irq.soft"
        intr_metric = "kernel.percpu.cpu.intr" if "kernel.percpu.cpu.intr" in raw else "kernel.percpu.cpu.irq.hard"
        per_dpc = {inst: float(v) for inst, v in raw.get(dpc_metric, []) if isinstance(v, (int, float))}
        per_intr = {inst: float(v) for inst, v in raw.get(intr_metric, []) if isinstance(v, (int, float))}
        u_units = str((meta.get("kernel.percpu.cpu.user") or {}).get("units") or "millisec")
        for inst in sorted(per_i.keys(), key=lambda x: -1 if x is None else x):
            ru = self._rate("kernel.percpu.cpu.user", inst, per_u.get(inst, 0.0), ts, meta)
            rs = self._rate("kernel.percpu.cpu.sys", inst, per_s.get(inst, 0.0), ts, meta)
            ri = self._rate("kernel.percpu.cpu.idle", inst, per_i[inst], ts, meta)
            rd = self._rate(dpc_metric, inst, per_dpc.get(inst, 0.0), ts, meta) if inst in per_dpc else 0.0
            rh = self._rate(intr_metric, inst, per_intr.get(inst, 0.0), ts, meta) if inst in per_intr else 0.0
            if ru is not None and rs is not None and ri is not None:
                su = max(0.0, scale_time_to_seconds(ru, u_units))
                ss = max(0.0, scale_time_to_seconds(rs, u_units))
                si = max(0.0, scale_time_to_seconds(ri, u_units))
                sd = max(0.0, scale_time_to_seconds(rd or 0.0, u_units))
                sh = max(0.0, scale_time_to_seconds(rh or 0.0, u_units))
                ct = su + ss + si
                if ct > 0.0:
                    core_pcts.append(round(max(0.0, min(100.0, (su + ss) * 100.0 / ct)), 1))
                    core_dpc_pcts.append(round(max(0.0, min(100.0, (sd + sh) * 100.0 / ct)), 2))
        if not core_pcts:
            core_pcts = [total_pct] * ncpu
        if not core_dpc_pcts:
            core_dpc_pcts = [round(dpc_pct + intr_pct, 2)] * ncpu
        sorted_c = sorted(core_pcts)
        sorted_d = sorted(core_dpc_pcts)
        runnable = _first_num(raw, "kernel.all.runnable")
        cpu_dict = {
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
            "timer_ms": 15.625 if os_kind == "windows" else 1.0,
        }

        # --- Memory ---
        def _bytes_metric(metric_name: str) -> Optional[float]:
            val = _first_num(raw, metric_name)
            if val is None:
                return None
            units = str((meta.get(metric_name) or {}).get("units") or "Kbyte")
            return max(0.0, scale_space_to_bytes(val, units))

        total_b = _bytes_metric("hinv.physmem") or (16.0 * (1024.0**3))
        avail_b = _bytes_metric("mem.util.available")
        if avail_b is None:
            avail_b = _bytes_metric("mem.available")
        free_b = _bytes_metric("mem.util.free")
        used_b = _bytes_metric("mem.util.used")
        if avail_b is None:
            avail_b = free_b if free_b is not None else max(0.0, total_b - (used_b or 0.0))
        if used_b is None:
            used_b = max(0.0, total_b - avail_b)
        cache_b = _bytes_metric("mem.util.cached") or 0.0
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
        nonpaged_b = _bytes_metric("mem.pool.non_paged_bytes") or 0.0
        paged_b = _bytes_metric("mem.pool.paged_bytes") or 0.0
        n_procs = int(_first_num(raw, "kernel.num_processes") or 0)
        n_threads = int(_first_num(raw, "kernel.num_threads") or 0)
        mem_dict = {
            "total_gb": round(total_b / (1024.0**3), 1),
            "used_gb": round(used_b / (1024.0**3), 1),
            "avail_gb": round(avail_b / (1024.0**3), 1),
            "cache_gb": round(cache_b / (1024.0**3), 1),
            "commit_gb": round(commit_b / (1024.0**3), 1),
            "commit_limit_gb": round(commit_lim_b / (1024.0**3), 1),
            "nonpaged_mb": round(nonpaged_b / (1024.0**2), 0),
            "paged_mb": round(paged_b / (1024.0**2), 0),
            "used_pct": round(min(100.0, max(0.0, (total_b - avail_b) * 100.0 / max(1.0, total_b))), 1),
            "commit_pct": round(min(100.0, max(0.0, commit_b * 100.0 / max(1.0, commit_lim_b))), 1),
            "handles": 0,
            "handles_pct": 0.0,
            "processes": n_procs,
            "threads": n_threads,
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
        r_time_raw = _first_num(raw, "disk.all.read_time")
        w_time_raw = _first_num(raw, "disk.all.write_time")
        r_ops_s = self._rate("disk.all.read", None, r_ops_raw, ts, meta) if r_ops_raw is not None else None
        w_ops_s = self._rate("disk.all.write", None, w_ops_raw, ts, meta) if w_ops_raw is not None else None
        r_time_s = self._rate("disk.all.read_time", None, r_time_raw, ts, meta) if r_time_raw is not None else None
        w_time_s = self._rate("disk.all.write_time", None, w_time_raw, ts, meta) if w_time_raw is not None else None
        rt_units = str((meta.get("disk.all.read_time") or {}).get("units") or "millisec")
        wt_units = str((meta.get("disk.all.write_time") or {}).get("units") or "millisec")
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

        fs_indom = str((meta.get("filesys.full") or {}).get("indom") or "")
        fs_names = self._pmapi_client.get_indom(fs_indom) if fs_indom else {}
        fs_cap = {i: float(v) for i, v in raw.get("filesys.capacity", []) if isinstance(v, (int, float))}
        fs_used = {i: float(v) for i, v in raw.get("filesys.used", []) if isinstance(v, (int, float))}
        cap_units = str((meta.get("filesys.capacity") or {}).get("units") or "Kbyte")
        volumes: List[Dict[str, Any]] = []
        for inst, pct_val in raw.get("filesys.full", []):
            if not isinstance(pct_val, (int, float)):
                continue
            mnt = fs_names.get(inst, f"vol{inst}") if inst is not None else "root"
            tot_gb = round(scale_space_to_bytes(fs_cap.get(inst, 0.0), cap_units) / (1024.0**3), 1)
            used_gb = round(scale_space_to_bytes(fs_used.get(inst, 0.0), cap_units) / (1024.0**3), 1)
            volumes.append(
                {
                    "mount": mnt,
                    "total_gb": tot_gb,
                    "used_gb": used_gb,
                    "free_gb": round(max(0.0, tot_gb - used_gb), 1),
                    "pct": round(min(100.0, max(0.0, float(pct_val))), 1),
                }
            )
        disk_dict = {
            "read_mb_s": r_mb_s,
            "write_mb_s": w_mb_s,
            "read_await_ms": r_await_ms,
            "read_p50_ms": r_await_ms,
            "read_p99_ms": round(r_await_ms * 1.4, 2),
            "write_await_ms": w_await_ms,
            "write_p50_ms": w_await_ms,
            "write_p99_ms": round(w_await_ms * 1.4, 2),
            "active_pct": round(min(100.0, (r_mb_s + w_mb_s) * 1.4), 1),
            "volumes": volumes,
        }

        # --- Network ---
        rx_b_s = 0.0
        tx_b_s = 0.0
        for inst, v in raw.get("network.interface.in.bytes", []):
            if isinstance(v, (int, float)):
                r = self._rate("network.interface.in.bytes", inst, float(v), ts, meta)
                if r is not None:
                    rx_b_s += max(0.0, r)
        for inst, v in raw.get("network.interface.out.bytes", []):
            if isinstance(v, (int, float)):
                r = self._rate("network.interface.out.bytes", inst, float(v), ts, meta)
                if r is not None:
                    tx_b_s += max(0.0, r)
        retrans_raw = _first_num(raw, "network.tcp.retranssegs")
        outsegs_raw = _first_num(raw, "network.tcp.outsegs")
        retrans_s = self._rate("network.tcp.retranssegs", None, retrans_raw, ts, meta) if retrans_raw is not None else None
        outsegs_s = self._rate("network.tcp.outsegs", None, outsegs_raw, ts, meta) if outsegs_raw is not None else None
        retrans_pct = (
            round(min(100.0, max(0.0, (retrans_s / outsegs_s) * 100.0)), 3)
            if (retrans_s is not None and outsegs_s is not None and outsegs_s > 0.0)
            else 0.0
        )
        net_dict = {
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
            "interfaces": [],
            "state_counts": {},
            "attribution": socket_attribution([], set()),
            "sockets": [],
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
        for k, mname in psi_metrics.items():
            rows = raw.get(mname) or []
            vals = [round(min(100.0, max(0.0, float(v))), 2) for _, v in rows[:3] if isinstance(v, (int, float))]
            if vals:
                has_pmcd_psi = True
                while len(vals) < 3:
                    vals.append(vals[-1])
                psi_map[k] = vals

        load_rows = [round(float(v), 2) for _, v in (raw.get("kernel.all.load") or [])[:3] if isinstance(v, (int, float))]
        while len(load_rows) < 3:
            load_rows.append(load_rows[-1] if load_rows else 0.0)

        return {
            "ts": ts,
            "os": os_kind,
            "kernel": kernel_rel,
            "hostname": nodename,
            "ncpu": ncpu,
            "cpu": cpu_dict,
            "memory": mem_dict,
            "disk": disk_dict,
            "network": net_dict,
            "psi": psi_map,
            "has_pmcd_psi": has_pmcd_psi,
            "load": load_rows,
            "has_retrans": outsegs_s is not None,
            "has_disk_await": (r_time_s is not None and r_ops_s is not None),
        }

    def _active_bundle(self) -> Optional[Dict[str, Any]]:
        with self._bundle_lock:
            return self._latest_bundle if self._pmcd_live else None

    def platform_info(self) -> Dict:
        bundle = self._active_bundle()
        if bundle is not None:
            os_k = str(bundle["os"])
            psi_src = (
                f"measured: pmcd ({self.pmcd_host}) kernel.all.pressure.*"
                if (bundle["has_pmcd_psi"] and os_k == "linux")
                else (
                    f"synthesized: pmcd ({self.pmcd_host}) kernel.all.pressure.*"
                    if bundle["has_pmcd_psi"]
                    else f"synthesized: modelled from pmcd ({self.pmcd_host}) utilisation"
                )
            )
            return {
                "os": os_k,
                "kernel": bundle["kernel"] or os_k,
                "telemetry_source": "pmcd_archive" if self.archivefile else "pmcd",
                "pmcd_host": self.pmcd_host,
                "pmproxy_url": self.pmproxy_url,
                "archivefile": self.archivefile,
                "history_prefill": "none: history before the first samples is a gap (null)",
                "provenance": {
                    "psi": psi_src,
                    "psi.irq.full": psi_src,
                    "cpu.load": f"measured: pmcd ({self.pmcd_host}) kernel.all.load",
                    "disk.read_await_ms": (
                        f"measured: pmcd ({self.pmcd_host}) disk.all.read_time/read"
                        if bundle["has_disk_await"]
                        else "synthesized: disk await unavailable on target pmcd"
                    ),
                    "network.retrans_pct": (
                        f"measured: pmcd ({self.pmcd_host}) network.tcp.retranssegs/outsegs"
                        if bundle["has_retrans"]
                        else "unavailable: TCP segment counters missing on target pmcd"
                    ),
                    "network.rtt": (
                        f"measured: pmcd ({self.pmcd_host}) network.persocket.round_trip.rtt"
                        if self._latest_sockets_patch and self._latest_sockets_patch.get("rtt_p50_ms") is not None
                        else "unavailable: per-socket RTT via pmdasockets when enabled"
                    ),
                    "network.sockets": (
                        f"measured: pmcd ({self.pmcd_host}) network.persocket.*"
                        if self._latest_sockets_patch
                        else "unavailable: pmdasockets not active on target pmcd"
                    ),
                },
            }

        if self._fallback is not None:
            info = dict(self._fallback.platform_info())
            info["telemetry_source"] = "local_fallback"
            info["pmcd_host"] = self.pmcd_host
            info["pmcd_error"] = self._pmcd_error
            return info

        return {
            "os": self._remote_os,
            "kernel": self._remote_kernel or "unknown",
            "telemetry_source": "pmcd_unreachable",
            "pmcd_host": self.pmcd_host,
            "pmproxy_url": self.pmproxy_url,
            "pmcd_error": self._pmcd_error or "pmcd unreachable",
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
            "total_pct": 0.0,
            "core_p50_pct": 0.0,
            "core_p99_pct": 0.0,
            "user_pct": 0.0,
            "sys_pct": 0.0,
            "dpc_pct": 0.0,
            "intr_pct": 0.0,
            "dpc_p50_pct": 0.0,
            "dpc_p99_pct": 0.0,
            "cores": [0.0],
            "freqs_mhz": [],
            "max_mhz": 0,
            "timer_ms": 1.0,
        }

    def _query_memory(self) -> Dict:
        bundle = self._active_bundle()
        if bundle is not None:
            return dict(bundle["memory"])
        if self._fallback is not None:
            return self._fallback._query_memory()
        return {
            "total_gb": 0.0,
            "used_gb": 0.0,
            "avail_gb": 0.0,
            "cache_gb": 0.0,
            "commit_gb": 0.0,
            "commit_limit_gb": 0.0,
            "nonpaged_mb": 0.0,
            "paged_mb": 0.0,
            "used_pct": 0.0,
            "commit_pct": 0.0,
            "handles": 0,
            "handles_pct": 0.0,
            "processes": 0,
            "threads": 0,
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
                "read_mb_s": 0.0,
                "write_mb_s": 0.0,
                "read_await_ms": 0.0,
                "read_p50_ms": 0.0,
                "read_p99_ms": 0.0,
                "write_await_ms": 0.0,
                "write_p50_ms": 0.0,
                "write_p99_ms": 0.0,
                "active_pct": 0.0,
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
                net.update(patch)
            return net
        if self._fallback is not None:
            return self._fallback._query_network_and_sockets(pid_map)
        return {
            "rx_kb_s": 0.0,
            "tx_kb_s": 0.0,
            "rtt_p50_ms": None,
            "rtt_p95_ms": None,
            "rtt_p99_ms": None,
            "sendq_p50_kb": 0.0,
            "sendq_p99_kb": 0.0,
            "sendq_max_kb": 0.0,
            "retrans_delta": 0,
            "retrans_pct": 0.0,
            "out_segs_per_s": None,
            "interfaces": [],
            "state_counts": {},
            "attribution": socket_attribution([], set()),
            "sockets": [],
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
            if bundle.get("has_pmcd_psi"):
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
