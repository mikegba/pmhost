"""Physical-invariant quirk detection and mitigation for stock macOS PCP (7.1.x).

Detects known upstream `pmdadarwin` (Domain 78) and `pmdadarwin_proc` (Domain 3) bugs
using runtime physical invariants rather than fragile version-string guessing, so
stock Homebrew `pcp-perf` 7.1.x installs work accurately today and every workaround
auto-retires cleanly once upstream PR 1 lands in PCP 7.2+.

Quirks covered:
- Q1 (`darwin_arm64_cpu_scale_41x`): Apple Silicon `kinfo_proc.c:76` divides Mach ticks
  by `numer` (125) instead of `denom` (3) -> 41.67x too-small `proc.psinfo.{utime,stime}`.
- Q2 (`darwin_tcpstat_u32_bleed`): `darwin/metrics.c:932-1007` binds `PM_TYPE_U64`
  direct pointers onto 32-bit `u_int32_t` fields of XNU `struct tcpstat`.
- Q3 (`TCP_STATS_GATED`): macOS defaults `net.inet.tcp.disable_access_to_stats=1`,
  causing `pmdadarwin` 7.1.x to return silent `0`s for all `network.tcp.*`.
- Q4 (`darwin_disk_await_ns_shadow`): `darwin/disk.c:407-418` exports `disk.dev.await`
  as a boot-cumulative average in nanoseconds (`PM_TIME_NSEC`), shadowing `iostat.conf`.
- Q5 (`darwin_swap_pagein_alias`): `darwin/metrics.c:174-181` binds `swap.pagesin/out`
  to `mach_vmstat.pageins/pageouts` instead of `swapins/swapouts`.
- Q6 (`PROC_AUTH_DEGRADED`): `pmdadarwin_proc` returns `PM_ERR_PERMISSION` over TCP
  or executes `seteuid(432)` before `darwin_refresh_processes()` over `local:`,
  zeroing CPU/RSS for >90% of PIDs.
"""

from __future__ import annotations

import os
import sys
import threading
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

try:
    import resource as _resource
except ImportError:  # pragma: no cover - Windows
    _resource = None  # type: ignore[assignment]

APPLE_SILICON_CPU_BUG_SCALE = 125.0 / 3.0
_U32_MASK = 0xFFFFFFFF


def _default_self_rusage_cpu_sec() -> Optional[float]:
    if _resource is None:
        return None
    try:
        ru = _resource.getrusage(_resource.RUSAGE_SELF)
        return float(ru.ru_utime + ru.ru_stime)
    except Exception:
        return None


def is_darwin_disk_await_ns_shadow(meta: Optional[Dict[str, Any]]) -> bool:
    """Q4: Return True if `disk.dev.await` pmDesc indicates stock cumulative nanosecond shadow."""
    if not isinstance(meta, dict) or not meta:
        return False
    pmid = str(meta.get("pmid") or "").strip()
    units = str(meta.get("units") or "").strip().lower()
    domain: Optional[int] = None
    if "." in pmid:
        head = pmid.split(".", 1)[0]
        if head.isdigit():
            domain = int(head)
    elif ":" in pmid:
        head = pmid.split(":", 1)[0]
        if head.isdigit():
            domain = int(head)
    if "nanosec" in units or "nsec" in units:
        return True
    if domain is not None and domain != 511:
        return True
    return False


class DarwinQuirkDetector:
    """Stateful physical-invariant quirk detector for a single macOS pmcd target."""

    def __init__(
        self,
        *,
        is_local_target: bool = False,
        self_pid: Optional[int] = None,
        self_rusage_fn: Callable[[], Optional[float]] = _default_self_rusage_cpu_sec,
    ) -> None:
        self._lock = threading.Lock()
        self.is_local_target = bool(is_local_target)
        self._self_pid = os.getpid() if self_pid is None else int(self_pid)
        self._self_rusage_fn = self_rusage_fn

        self.os_name: str = ""
        self.arch: str = ""

        # Q1 state (arm64 41.67x proc CPU bug)
        self.proc_cpu_scale: float = 1.0
        self._q1_active: bool = False
        self._q1_low_churn_hits: int = 0
        self._prev_self_rusage_s: Optional[float] = None
        self._prev_self_pcp_s: Optional[float] = None
        self._prev_pid_set: set[int] = set()

        # Q2 state (tcpstat 32-vs-64-bit pointer bleed)
        self._q2_active: bool = False
        self._prev_tcp_raw: Dict[str, int] = {}

        # Q3 state (disable_access_to_stats=1 silent zeros)
        self._q3_zero_polls: int = 0
        self._q3_active: bool = False
        self._prev_net_all_packets: Optional[float] = None

        # Q4 state (disk.dev.await ns cumulative shadow)
        self._q4_active: bool = False

        # Q5 state (swap.pagesin == mem.pageins alias)
        self._q5_match_polls: int = 0
        self._q5_active: bool = False

        # Q6 state (darwin_proc authorization / seteuid EPERM)
        self._q6_active: bool = False

    def reset(self) -> None:
        with self._lock:
            self._reset_unlocked()

    def _reset_unlocked(self) -> None:
        self.proc_cpu_scale = 1.0
        self._q1_active = False
        self._q1_low_churn_hits = 0
        self._prev_self_rusage_s = None
        self._prev_self_pcp_s = None
        self._prev_pid_set.clear()
        self._q2_active = False
        self._prev_tcp_raw.clear()
        self._q3_zero_polls = 0
        self._q3_active = False
        self._prev_net_all_packets = None
        self._q4_active = False
        self._q5_match_polls = 0
        self._q5_active = False
        self._q6_active = False

    def configure_target(self, os_name: str, arch: str, metric_meta: Dict[str, Dict[str, Any]]) -> None:
        """Bind OS/arch metadata and evaluate descriptor-level invariants (Q4)."""
        with self._lock:
            self.os_name = (os_name or "").strip().lower()
            self.arch = (arch or "").strip().lower()
            if self.os_name != "darwin":
                self._reset_unlocked()
                return
            self._q4_active = is_darwin_disk_await_ns_shadow(metric_meta.get("disk.dev.await"))

    @property
    def is_darwin(self) -> bool:
        with self._lock:
            return self.os_name == "darwin"

    @property
    def is_arm64(self) -> bool:
        with self._lock:
            return self.os_name == "darwin" and self.arch in ("arm64", "aarch64")

    @property
    def tcp_stats_gated(self) -> bool:
        with self._lock:
            return self._q3_active

    @property
    def tcpstat_u32_bleed(self) -> bool:
        with self._lock:
            return self._q2_active

    @property
    def disk_await_ns_shadow(self) -> bool:
        with self._lock:
            return self._q4_active

    @property
    def swap_pagein_aliased(self) -> bool:
        with self._lock:
            return self._q5_active

    @property
    def proc_auth_degraded(self) -> bool:
        with self._lock:
            return self._q6_active

    def active_quirks(self) -> List[str]:
        with self._lock:
            out: List[str] = []
            if self._q1_active:
                out.append("darwin_arm64_cpu_scale_41x")
            if self._q2_active:
                out.append("darwin_tcpstat_u32_bleed")
            if self._q3_active:
                out.append("TCP_STATS_GATED")
            if self._q4_active:
                out.append("darwin_disk_await_ns_shadow")
            if self._q5_active:
                out.append("darwin_swap_pagein_alias")
            if self._q6_active:
                out.append("PROC_AUTH_DEGRADED")
            return out

    # --- Q1: Apple Silicon 41.67x proc.psinfo.{utime,stime} calibration ---

    def observe_proc_cpu(
        self,
        *,
        host_cpu_delta_sec: Optional[float],
        proc_deltas_sec: Dict[int, float],
        current_pids: Sequence[int],
        ncpu: int,
        dt_sec: float,
        self_pcp_total_sec: Optional[float] = None,
    ) -> float:
        """Update and return the verified `proc_cpu_scale` (1.0 or 125/3).

        Never permanently latched: immediately unlatches back to 1.0 if any single
        process would exceed `105% * ncpu` or total processes exceed `110% * ncpu` after scaling.
        """
        with self._lock:
            if not (self.os_name == "darwin" and self.arch in ("arm64", "aarch64")):
                self.proc_cpu_scale = 1.0
                self._q1_active = False
                return 1.0

            # Physical upper-bound unlatch guard (protects against false latching on patched Macs)
            if self._q1_active and dt_sec > 0 and ncpu > 0:
                max_delta = max(proc_deltas_sec.values(), default=0.0)
                sum_delta = sum(v for v in proc_deltas_sec.values() if v > 0)
                if (
                    (max_delta * APPLE_SILICON_CPU_BUG_SCALE) / dt_sec > 1.05 * ncpu
                    or (sum_delta * APPLE_SILICON_CPU_BUG_SCALE) / dt_sec > 1.10 * ncpu
                ):
                    self.proc_cpu_scale = 1.0
                    self._q1_active = False
                    self._q1_low_churn_hits = 0
                    return 1.0

            # Fast exact local calibration via os.getpid() vs resource.getrusage(RUSAGE_SELF)
            if self.is_local_target and sys.platform == "darwin" and self_pcp_total_sec is not None:
                ru_s = self._self_rusage_fn()
                if ru_s is not None:
                    if self._prev_self_rusage_s is None or self._prev_self_pcp_s is None:
                        self._prev_self_rusage_s = ru_s
                        self._prev_self_pcp_s = self_pcp_total_sec
                        # Cumulative calibration fast path when process already ran >= 0.05s
                        if ru_s >= 0.05 and self_pcp_total_sec > 0:
                            c_ratio = ru_s / self_pcp_total_sec
                            if 25.0 <= c_ratio <= 65.0:
                                self.proc_cpu_scale = APPLE_SILICON_CPU_BUG_SCALE
                                self._q1_active = True
                                return self.proc_cpu_scale
                            if c_ratio < 5.0:
                                self.proc_cpu_scale = 1.0
                                self._q1_active = False
                                return self.proc_cpu_scale
                    else:
                        d_ru = ru_s - self._prev_self_rusage_s
                        d_pcp = self_pcp_total_sec - self._prev_self_pcp_s
                        # Advance anchor ONLY once >= 0.02s CPU accumulated so idle Macs never starve
                        if d_ru >= 0.02 and d_pcp > 0:
                            ratio = d_ru / d_pcp
                            self._prev_self_rusage_s = ru_s
                            self._prev_self_pcp_s = self_pcp_total_sec
                            if 25.0 <= ratio <= 65.0:
                                self.proc_cpu_scale = APPLE_SILICON_CPU_BUG_SCALE
                                self._q1_active = True
                            elif ratio < 5.0:
                                self.proc_cpu_scale = 1.0
                                self._q1_active = False
                            return self.proc_cpu_scale

            # Remote (or idle-local fallback) conservation-of-CPU calibration
            cur_set = set(current_pids)
            exited_ratio = 0.0
            if self._prev_pid_set:
                exited = len(self._prev_pid_set - cur_set)
                exited_ratio = exited / max(1, len(self._prev_pid_set))
            self._prev_pid_set = cur_set

            visible_nonzero = sum(1 for v in proc_deltas_sec.values() if v > 0)
            sum_proc = sum(v for v in proc_deltas_sec.values() if v > 0)

            if (
                host_cpu_delta_sec is not None
                and host_cpu_delta_sec > 0.2
                and sum_proc > 0.0
                and exited_ratio < 0.05
                and visible_nonzero >= 5
                and not self._q6_active
            ):
                ratio = host_cpu_delta_sec / sum_proc
                if 20.0 <= ratio <= 80.0:
                    self._q1_low_churn_hits += 1
                    if self._q1_low_churn_hits >= 3:
                        self.proc_cpu_scale = APPLE_SILICON_CPU_BUG_SCALE
                        self._q1_active = True
                elif ratio < 5.0:
                    self._q1_low_churn_hits = 0
                    self.proc_cpu_scale = 1.0
                    self._q1_active = False
                else:
                    # Non-matching ratio breaks consecutive low-churn streak
                    self._q1_low_churn_hits = 0

            return self.proc_cpu_scale

    # --- Q2 & Q3: network.tcp.* 32-vs-64-bit bit-plane recovery & disable_access_to_stats=1 ---

    def observe_tcp_stats(
        self,
        *,
        raw_values: Dict[str, Optional[int]],
        metric_meta: Dict[str, Dict[str, Any]],
        tcpconn_established: Optional[float],
        net_all_packets: Optional[float],
    ) -> Tuple[Optional[int], Optional[int]]:
        """Inspect integer TCP counters for Q2 (u32 bleed) and Q3 (gated zeros / NOVALUES).

        Returns cleaned `(outsegs, retranssegs)` integer counters (or `(None, None)` when Q3
        `TCP_STATS_GATED` is active).
        """
        with self._lock:
            if self.os_name != "darwin":
                out_v = raw_values.get("network.tcp.outsegs")
                ret_v = raw_values.get("network.tcp.retranssegs")
                return (
                    int(out_v) if out_v is not None else None,
                    int(ret_v) if ret_v is not None else None,
                )

            ints: Dict[str, int] = {}
            for k in (
                "network.tcp.activeopens",
                "network.tcp.passiveopens",
                "network.tcp.insegs",
                "network.tcp.outsegs",
                "network.tcp.retranssegs",
            ):
                v = raw_values.get(k)
                if v is not None and v >= 0:
                    ints[k] = int(v)

            # Q3: Check whether TCP protocol counters are zero (stock 7.1.x) OR absent/NOVALUES
            # (patched 7.2+ PMDA_FETCH_NOVALUES) despite live TCP/network traffic
            core_keys = ("network.tcp.insegs", "network.tcp.outsegs", "network.tcp.retranssegs")
            present_core = [ints[k] for k in core_keys if k in ints]
            outsegs_discovered = "network.tcp.outsegs" in metric_meta
            pkt_advancing = (
                net_all_packets is not None
                and self._prev_net_all_packets is not None
                and net_all_packets > self._prev_net_all_packets
            )
            if net_all_packets is not None:
                self._prev_net_all_packets = net_all_packets

            live_traffic = (tcpconn_established is not None and tcpconn_established > 0) or pkt_advancing
            if (present_core and all(v == 0 for v in present_core)) or (outsegs_discovered and not present_core):
                if live_traffic:
                    self._q3_zero_polls += 1
                    if self._q3_zero_polls >= 2:
                        self._q3_active = True
            elif any(v > 0 for v in present_core):
                self._q3_zero_polls = 0
                self._q3_active = False

            if self._q3_active:
                return None, None

            # Q2: Check whether PM_TYPE_U64 counters exhibit adjacent 32-bit field bleed
            out_meta = metric_meta.get("network.tcp.outsegs") or {}
            is_u64 = str(out_meta.get("type") or "").lower() in ("u64", "64", "pm_type_u64")

            if is_u64:
                # Fast path (poll #1): tcps_connattempt followed immediately by tcps_accepts
                ao = ints.get("network.tcp.activeopens")
                po = ints.get("network.tcp.passiveopens")
                if ao is not None and po is not None and (po & _U32_MASK) > 0:
                    if (ao >> 32) == (po & _U32_MASK):
                        self._q2_active = True

                # Primary path (works on laptops with passiveopens == 0):
                # carry-free upper-32-bit increment while low 32 bits did NOT wrap
                for key in ("network.tcp.outsegs", "network.tcp.insegs", "network.tcp.retranssegs"):
                    cur = ints.get(key)
                    prev = self._prev_tcp_raw.get(key)
                    if cur is not None and prev is not None:
                        cur_hi, prev_hi = cur >> 32, prev >> 32
                        cur_lo, prev_lo = cur & _U32_MASK, prev & _U32_MASK
                        if cur_hi > prev_hi and cur_lo >= prev_lo:
                            self._q2_active = True
                    if cur is not None:
                        self._prev_tcp_raw[key] = cur
            else:
                self._q2_active = False

            out_clean = ints.get("network.tcp.outsegs")
            ret_clean = ints.get("network.tcp.retranssegs")
            if self._q2_active:
                if out_clean is not None:
                    out_clean &= _U32_MASK
                if ret_clean is not None:
                    ret_clean &= _U32_MASK
            return out_clean, ret_clean

    # --- Q5: swap.pagesin/out aliased to mem.pageins/pageouts ---

    def observe_swap_paging(
        self,
        *,
        swap_pagesin: Optional[float],
        mem_pageins: Optional[float],
        swap_used_bytes: Optional[float],
    ) -> bool:
        """Return True if Q5 (`swap.pagesin == mem.pageins`) is active.

        Once latched, unlatches ONLY when `swap.pagesin != mem.pageins` (stock 7.1.x
        continues aliasing even after `swap.used > 0`).
        """
        with self._lock:
            if self.os_name != "darwin":
                self._q5_active = False
                return False
            if swap_pagesin is not None and mem_pageins is not None:
                if int(swap_pagesin) != int(mem_pageins):
                    self._q5_match_polls = 0
                    self._q5_active = False
                elif mem_pageins > 0 and (self._q5_active or swap_used_bytes is None or swap_used_bytes == 0):
                    self._q5_match_polls += 1
                    if self._q5_match_polls >= 2:
                        self._q5_active = True
            return self._q5_active

    # --- Q6: darwin_proc PM_ERR_PERMISSION / seteuid(432) EPERM ---

    def observe_proc_visibility(
        self,
        *,
        nprocs_host: Optional[int],
        total_proc_rows: int,
        zero_rss_and_cpu_rows: int,
        perm_denied: bool = False,
    ) -> bool:
        """Return True if Q6 (`PROC_AUTH_DEGRADED`) is detected."""
        with self._lock:
            if self.os_name != "darwin":
                self._q6_active = False
                return False
            if perm_denied:
                self._q6_active = True
                return True
            if (
                nprocs_host is not None
                and nprocs_host > 50
                and total_proc_rows >= 20
                and (zero_rss_and_cpu_rows / total_proc_rows) > 0.90
            ):
                self._q6_active = True
                return True
            if total_proc_rows > 0 and (zero_rss_and_cpu_rows / total_proc_rows) < 0.70:
                self._q6_active = False
            return self._q6_active
