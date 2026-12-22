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
        strict_pmcd: bool = False,
        fallback_collector: Optional[HostTelemetryCollector] = None,
        ssl_context: Optional[ssl.SSLContext] = None,
        poll_interval_s: float = 1.0,
        timeout_sec: float = 4.0,
        history_len: int = 3600,
        state_path: Optional[Union[str, os.PathLike]] = None,
        clock: Optional[Callable[[], float]] = None,
    ) -> None:
        self.pmcd_host = pmcd_host or DEFAULT_PMCD_HOST
        self.pmproxy_url = pmproxy_url or DEFAULT_PMPROXY_URL
        self.strict_pmcd = bool(strict_pmcd)
        self.is_local_target = is_localhost_hostspec(self.pmcd_host)
        # Safety invariant: NEVER attach a local fallback collector for remote targets or --strict-pmcd
        self._fallback: Optional[HostTelemetryCollector] = (
            fallback_collector if (self.is_local_target and not self.strict_pmcd) else None
        )
        self._poll_interval_s = max(0.25, float(poll_interval_s))
        self._pmapi_client = PmcdPmapiClient(
            pmproxy_url=self.pmproxy_url,
            hostspec=self.pmcd_host,
            timeout_sec=timeout_sec,
            ssl_context=ssl_context,
        )
        self._bundle_lock = threading.Lock()
        self._latest_bundle: Optional[Dict[str, Any]] = None
        self._pmcd_live: bool = False
        self._pmcd_error: Optional[str] = None
        self._discovered_metrics: List[str] = []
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

    def _poll_pmcd_once(self) -> bool:
        """Execute a single batched PMAPI fetch from pmproxy -> pmcd and parse into a normalized bundle."""
        try:
            if not self._discovered_metrics:
                meta = self._pmapi_client.discover_metrics(PMCD_CANDIDATE_METRICS)
                self._discovered_metrics = list(meta.keys())
                if not self._discovered_metrics:
                    raise PmapiError("No supported PCP metrics discovered on target pmcd")

            ts, raw = self._pmapi_client.fetch(self._discovered_metrics)
            meta = self._pmapi_client.metric_meta
            bundle = self._parse_pmapi_bundle(ts, raw, meta)
            with self._bundle_lock:
                self._latest_bundle = bundle
                self._pmcd_live = True
                self._pmcd_error = None
                if bundle.get("ncpu"):
                    self.ncpu = max(1, int(bundle["ncpu"]))
                if bundle.get("os"):
                    self._remote_os = str(bundle["os"])
                if bundle.get("kernel"):
                    self._remote_kernel = str(bundle["kernel"])
                if bundle.get("hostname"):
                    self._remote_hostname = str(bundle["hostname"])
            return True
        except Exception as exc:
            with self._bundle_lock:
                self._pmcd_live = False
                self._pmcd_error = str(exc)
                # Force rediscovery on reconnect in case target pmcd restarted
                self._discovered_metrics = []
            return False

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
                "telemetry_source": "pmcd",
                "pmcd_host": self.pmcd_host,
                "pmproxy_url": self.pmproxy_url,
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
                    "network.rtt": "unavailable: per-socket RTT via pmdasockets when enabled",
                    "network.sockets": "unavailable: pmdasockets not active on target pmcd",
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
            return dict(bundle["disk"]), {"top_cpu": [], "top_mem": [], "pid_map": {}}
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
            return dict(bundle["network"])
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
