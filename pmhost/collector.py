"""
OS-independent telemetry engine for pmhost.

``HostTelemetryCollector`` owns everything that is the same on every OS: the multi-window
history rings and their rollups, the pmie-style rules and SLI evaluation, the good-minute SLO
engine, collector self-measurement and the PCP pmproxy bridge. The OS backends supply the raw
queries: ``windows_collector.WindowsHostTelemetryCollector`` (NT / Win32 via ctypes) and
``linux_collector.LinuxHostTelemetryCollector`` (/proc, /sys, sock_diag). Use
:func:`create_collector` to get the backend for the running OS.
"""

from __future__ import annotations

import math
import os
import socket
import sys
import threading
import time
import weakref
from collections import deque
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple, Union
from .pcp_bridge import PmproxyBridge
from .pcp_catalog import (
    compute_psi_impact_themes,
    evaluate_holistic_verdict,
    evaluate_pmie_rules,
    evaluate_sli_sample,
    metric_catalog_for,
    vocabulary_for_os,
)
from .posture_collector import HostPostureEvaluator
from .pmlogger_archive import PmloggerHorizonReader
from .slo_store import (
    SloStoreError,
    default_slo_state_path,
    load_slo_state_file,
    save_slo_state_file,
    serialize_slo_state,
)

# Good-minute SLO engine constants.
SLO_WINDOW_MIN = 1440  # minutes of SLO history held in memory (24 h)
LENS_OBJECTIVE_PCT = 99.5  # both lenses' good-minute objective
# Collector CPU share (SLI-A3) is averaged over a window of at least this many seconds, and
# never reaches back further than the maximum, so request frequency cannot distort it.
SELF_CPU_MIN_WINDOW_S = 10.0
BURN_FAST_MIN = 60  # the 1 h burn window (minutes)
BURN_SLOW_MIN = 360  # the 6 h burn window (minutes)
# Minimum bad-minute evidence before a young window (<60m / <360m) can cross 14.4x fast page
# (>=4 bad mins in 1h) or 6.0x slow page (>=10 bad mins in 6h) at the 99.5% objective.
FAST_BURN_MIN_BAD_MINUTES = 4
SLOW_BURN_MIN_BAD_MINUTES = 10
FAST_BURN_MIN_DENOM = 55
SLOW_BURN_MIN_DENOM = 330
SELF_CPU_MAX_WINDOW_S = 60.0


def _stop_sampler_thread(stop_event: threading.Event, thread_ref: List[Optional[threading.Thread]]) -> None:
    stop_event.set()
    t = thread_ref[0]
    if t is not None and t.is_alive() and threading.current_thread() is not t:
        t.join(timeout=2.0)
    thread_ref[0] = None


def _resolve_slo_state_path(state_path: Optional[Union[str, os.PathLike]]) -> Optional[Path]:
    if state_path is not None:
        raw = str(state_path).strip()
        if raw.lower() in ("", "off", "none", "0", "false"):
            return None
        return Path(raw)
    env_raw = os.environ.get("PMHOST_SLO_STATE_PATH", "").strip()
    if env_raw and env_raw.lower() not in ("off", "none", "0", "false"):
        return Path(env_raw)
    return None


class HostTelemetryCollector:
    """Shared telemetry engine with multi-window (30s..1h) history rings; not used directly.

    It owns the history rings, rollups, pmie/SLI evaluation and the good-minute SLO engine.
    The per-OS seam (``_init_platform``, ``_self_rss_bytes``, ``platform_info``, the
    ``_query_*`` methods and ``_update_psi_and_load``) raises NotImplementedError here and is
    implemented by each backend. Use :func:`create_collector` to get the backend for the
    running OS.
    """

    def __init__(
        self,
        history_len: int = 3600,
        state_path: Optional[Union[str, os.PathLike]] = None,
        clock: Optional[Callable[[], float]] = None,
    ) -> None:
        self.history_len = max(60, history_len)
        self.ncpu = os.cpu_count() or 1
        self._init_platform()
        # Enrichment from a pmproxy verified to describe this host (polls on its own thread;
        # PMHOST_PMPROXY=off disables it). See pcp_bridge.py for the boundary policy.
        self.pcp_bridge = PmproxyBridge(**self._pcp_bridge_kwargs()).start()
        # Stop the poller when this collector is closed or garbage-collected (the finalizer holds
        # only the bridge's stop method, never the collector).
        self._bridge_finalizer = weakref.finalize(self, self.pcp_bridge.stop)
        self.posture_evaluator = HostPostureEvaluator()
        self.pmlogger_reader = PmloggerHorizonReader()

        self._prev_cpu: Optional[List[Tuple[int, int, int, int, int]]] = None
        self._prev_net_time: float = 0.0
        self._prev_net_bytes: Tuple[int, int] = (0, 0)
        self._prev_proc_io_time: float = 0.0
        self._prev_proc_io_bytes: Tuple[int, int] = (0, 0)
        self._prev_proc_cpu: Dict[int, int] = {}
        self._prev_proc_time: float = 0.0

        n = self.history_len
        # Rolling multi-window history deques (up to 3600s = 1h)
        self.cpu_history: deque[Optional[float]] = deque([None] * n, maxlen=n)
        self.cpu_p50_history: deque[Optional[float]] = deque([None] * n, maxlen=n)
        self.cpu_p99_history: deque[Optional[float]] = deque([None] * n, maxlen=n)
        self.cpu_user_history: deque[Optional[float]] = deque([None] * n, maxlen=n)
        self.cpu_sys_history: deque[Optional[float]] = deque([None] * n, maxlen=n)
        self.cpu_dpc_history: deque[Optional[float]] = deque([None] * n, maxlen=n)
        self.cpu_intr_history: deque[Optional[float]] = deque([None] * n, maxlen=n)
        self.dpc_intr_history: deque[Optional[float]] = deque([None] * n, maxlen=n)
        self.dpc_p50_history: deque[Optional[float]] = deque([None] * n, maxlen=n)
        self.dpc_p99_history: deque[Optional[float]] = deque([None] * n, maxlen=n)
        self.load_1m_history: deque[Optional[float]] = deque([None] * n, maxlen=n)
        self.load_5m_history: deque[Optional[float]] = deque([None] * n, maxlen=n)
        self.load_15m_history: deque[Optional[float]] = deque([None] * n, maxlen=n)

        self.mem_history: deque[Optional[float]] = deque([None] * n, maxlen=n)
        self.commit_pct_history: deque[Optional[float]] = deque([None] * n, maxlen=n)
        self.mem_avail_gb_history: deque[Optional[float]] = deque([None] * n, maxlen=n)
        self.mem_cache_gb_history: deque[Optional[float]] = deque([None] * n, maxlen=n)
        self.mem_nonpaged_mb_history: deque[Optional[float]] = deque([None] * n, maxlen=n)
        self.mem_paged_mb_history: deque[Optional[float]] = deque([None] * n, maxlen=n)
        self.handles_pct_history: deque[Optional[float]] = deque([None] * n, maxlen=n)

        self.disk_r_history: deque[Optional[float]] = deque([None] * n, maxlen=n)
        self.disk_w_history: deque[Optional[float]] = deque([None] * n, maxlen=n)
        self.disk_r_await_history: deque[Optional[float]] = deque([None] * n, maxlen=n)
        self.disk_r_p50_history: deque[Optional[float]] = deque([None] * n, maxlen=n)
        self.disk_r_p99_history: deque[Optional[float]] = deque([None] * n, maxlen=n)
        self.disk_w_await_history: deque[Optional[float]] = deque([None] * n, maxlen=n)
        self.disk_w_p50_history: deque[Optional[float]] = deque([None] * n, maxlen=n)
        self.disk_w_p99_history: deque[Optional[float]] = deque([None] * n, maxlen=n)
        self.disk_active_pct_history: deque[Optional[float]] = deque([None] * n, maxlen=n)
        self.filesys_max_pct_history: deque[Optional[float]] = deque([None] * n, maxlen=n)

        self.net_rx_history: deque[Optional[float]] = deque([None] * n, maxlen=n)
        self.net_tx_history: deque[Optional[float]] = deque([None] * n, maxlen=n)
        self.net_rtt_p50_history: deque[Optional[float]] = deque([None] * n, maxlen=n)
        self.net_rtt_p95_history: deque[Optional[float]] = deque([None] * n, maxlen=n)
        self.net_rtt_p99_history: deque[Optional[float]] = deque([None] * n, maxlen=n)
        self.net_sendq_p50_history: deque[Optional[float]] = deque([None] * n, maxlen=n)
        self.net_sendq_p99_history: deque[Optional[float]] = deque([None] * n, maxlen=n)
        self.net_sendq_history: deque[Optional[float]] = deque([None] * n, maxlen=n)
        self.net_retrans_history: deque[Optional[float]] = deque([None] * n, maxlen=n)
        self.net_retrans_pct_history: deque[Optional[float]] = deque([None] * n, maxlen=n)
        self.net_estab_history: deque[Optional[float]] = deque([None] * n, maxlen=n)
        self.net_close_wait_history: deque[Optional[float]] = deque([None] * n, maxlen=n)
        self.net_time_wait_history: deque[Optional[float]] = deque([None] * n, maxlen=n)

        self.psi_mem_some_history: deque[Optional[float]] = deque([None] * n, maxlen=n)
        self.psi_mem_full_history: deque[Optional[float]] = deque([None] * n, maxlen=n)
        self.psi_cpu_some_history: deque[Optional[float]] = deque([None] * n, maxlen=n)
        self.psi_irq_full_history: deque[Optional[float]] = deque([None] * n, maxlen=n)
        self.psi_io_some_history: deque[Optional[float]] = deque([None] * n, maxlen=n)
        self.psi_io_full_history: deque[Optional[float]] = deque([None] * n, maxlen=n)
        self.psi_max_history: deque[Optional[float]] = deque([None] * n, maxlen=n)

        self.events_history: deque[Optional[float]] = deque([None] * n, maxlen=n)
        self.events_crit_history: deque[Optional[float]] = deque([None] * n, maxlen=n)
        self.events_warn_history: deque[Optional[float]] = deque([None] * n, maxlen=n)

        self.slo_comp_a_history: deque[Optional[float]] = deque([None] * n, maxlen=n)
        self.slo_comp_b_history: deque[Optional[float]] = deque([None] * n, maxlen=n)
        self.slo_budget_a_history: deque[Optional[float]] = deque([None] * n, maxlen=n)
        self.slo_budget_b_history: deque[Optional[float]] = deque([None] * n, maxlen=n)
        self.slo_burn_fast_history: deque[Optional[float]] = deque([None] * n, maxlen=n)
        self.slo_burn_slow_history: deque[Optional[float]] = deque([None] * n, maxlen=n)

        # EWMA Load & PSI state (10s, 60s, 300s)
        self.load_1m = 0.0
        self.load_5m = 0.0
        self.load_15m = 0.0
        self.psi = {
            "cpu.some": [0.0, 0.0, 0.0],
            "memory.some": [0.0, 0.0, 0.0],
            "memory.full": [0.0, 0.0, 0.0],
            "io.some": [0.0, 0.0, 0.0],
            "io.full": [0.0, 0.0, 0.0],
            "irq.full": [0.0, 0.0, 0.0],
        }

        # Minute-based SLO state (% of minutes where expectations were met for the entire minute).
        # Minutes hold 1 (good), 0 (bad) or None (unknown: no sample in that minute could be
        # judged, or there was no sample at all; see fold_minute).
        # They start empty: no minute is good until it has been measured.
        # Minutes are aligned to the wall clock once, at start-up, and then advance with
        # monotonic time, so a wall-clock step (NTP correction, VM resume) can neither merge
        # real minutes into one nor invent unknown ones. _wall_now / _mono_now are seams for
        # tests; _clock (epoch seconds) may also be replaced whole.
        self._wall_now = time.time
        self._mono_now = time.monotonic
        self._wall0 = self._wall_now()
        self._mono0 = self._mono_now()
        self._clock = clock if clock is not None else self._steady_wall_clock
        self._cur_minute_idx: int = int(self._clock() // 60)
        # Current-minute state: None until a sample in this minute judges it (see fold_minute).
        self._cur_min_a_good: Optional[bool] = None
        self._cur_min_b_good: Optional[bool] = None
        self._lens_started = False  # True once a sample has been folded into a lens minute
        self.slo_minutes_a: deque[Optional[int]] = deque(maxlen=SLO_WINDOW_MIN - 1)
        self.slo_minutes_b: deque[Optional[int]] = deque(maxlen=SLO_WINDOW_MIN - 1)

        # Collector self-measurement: (wall clock, process CPU seconds) readings of recent
        # samples, for SLI-A2/A3 and the snapshot's `collector` block. _perf_clock and
        # _cpu_clock are seams for tests.
        self._perf_clock = time.perf_counter
        self._cpu_clock = time.process_time
        self._self_points: deque[Tuple[float, float]] = deque(maxlen=600)
        self._prev_self_wall: Optional[float] = None

        # Per-SLI minute history (1 good, 0 bad, None unknown), recorded from real samples only.
        self._sli_minutes: Dict[str, deque] = {}
        self._sli_cur_good: Dict[str, Optional[bool]] = {}
        self._slo_state_path: Optional[Path] = _resolve_slo_state_path(state_path)
        self._slo_persistence_status: str = "disabled" if self._slo_state_path is None else "active"
        self._slo_load_error: Optional[str] = None
        self._slo_restored_minutes: int = 0
        self._latest_tick: Optional[Dict] = None
        self._last_tick_perf: Optional[float] = None
        self._posture_export_path: Optional[Path] = None
        self._last_posture_export_mono: float = 0.0
        self._lock = threading.RLock()
        self._sampler_stop = threading.Event()
        self._sampler_thread_ref: List[Optional[threading.Thread]] = [None]
        self._sampler_finalizer = weakref.finalize(
            self, _stop_sampler_thread, self._sampler_stop, self._sampler_thread_ref
        )

        if self._slo_state_path is not None:
            self._load_persisted_slo_state()

        # Prime the counter baselines (CPU, disk and network deltas need a previous reading)
        # without recording anything: the first reading has no deltas to report. The second
        # sample is the first recorded one. History before it is a gap (None).
        self._prime_baselines()
        time.sleep(0.08)
        self.sample()

    def _prime_baselines(self) -> None:
        """Take one reading from every source so later samples have counter deltas.

        Nothing is recorded: the readings would be unmeasured 0.0 rates (no previous counter),
        so they are neither history nor SLO evidence.
        """
        cpu = self._query_cpu()
        mem = self._query_memory()
        disk, proc_info = self._query_disks_and_procs()
        self._query_network_and_sockets(proc_info["pid_map"])
        self._update_psi_and_load(cpu, mem, disk)

    def start_sampler(self, interval_s: float = 1.0) -> "HostTelemetryCollector":
        """Start the background fixed-timer sampler thread if not already running."""
        with self._lock:
            t = self._sampler_thread_ref[0]
            if t is not None and t.is_alive():
                return self
            self._sampler_stop.clear()
            step = max(0.1, float(interval_s))

            def _run() -> None:
                next_t = time.monotonic() + step
                while not self._sampler_stop.is_set():
                    wait_s = max(0.0, next_t - time.monotonic())
                    if self._sampler_stop.wait(wait_s):
                        break
                    try:
                        self._record_tick()
                    except Exception:
                        pass
                    now_m = time.monotonic()
                    next_t = next_t + step if now_m < next_t + step else now_m + step

            nt = threading.Thread(target=_run, name="pmhost-sampler", daemon=True)
            self._sampler_thread_ref[0] = nt
            nt.start()
        return self

    def stop_sampler(self) -> None:
        """Stop the background fixed-timer sampler thread. Safe from any thread."""
        _stop_sampler_thread(self._sampler_stop, self._sampler_thread_ref)

    def _load_persisted_slo_state(self) -> bool:
        """Load persisted SLO minute state from ``self._slo_state_path`` if present and valid."""
        self._slo_load_error = None
        if self._slo_state_path is None:
            self._slo_persistence_status = "disabled"
            return False
        try:
            loaded = load_slo_state_file(self._slo_state_path, expected_window_min=SLO_WINDOW_MIN)
        except SloStoreError as exc:
            self._slo_load_error = str(exc)
            self._slo_persistence_status = f"error: {exc}"
            return False
        if loaded is None:
            self._slo_persistence_status = "active"
            return False
        now_idx = int(self._clock() // 60)
        saved_idx = loaded["cur_minute_idx"]
        if saved_idx > now_idx:
            msg = f"state file minute {saved_idx} is ahead of current minute {now_idx}"
            self._slo_load_error = msg
            self._slo_persistence_status = f"error: {msg}"
            return False
        cap = SLO_WINDOW_MIN - 1
        self.slo_minutes_a = deque(loaded["slo_minutes_a"], maxlen=cap)
        self.slo_minutes_b = deque(loaded["slo_minutes_b"], maxlen=cap)
        self._sli_minutes = {
            sid: deque(arr, maxlen=cap) for sid, arr in loaded["sli_minutes"].items()
        }
        self._sli_cur_good = dict(loaded["sli_cur_good"])
        self._cur_minute_idx = saved_idx
        self._cur_min_a_good = loaded["cur_min_a_good"]
        self._cur_min_b_good = loaded["cur_min_b_good"]
        self._lens_started = loaded["lens_started"]
        self._slo_restored_minutes = len(self.slo_minutes_a) + (1 if self._lens_started else 0)
        self._slo_persistence_status = "active"
        return True

    def save_slo_state(self) -> None:
        """Atomically persist the current SLO minute rings and in-progress minute state."""
        with self._lock:
            if self._slo_state_path is None or not self._lens_started:
                return
            state = serialize_slo_state(
                window_min=SLO_WINDOW_MIN,
                cur_minute_idx=self._cur_minute_idx,
                lens_started=self._lens_started,
                cur_min_a_good=self._cur_min_a_good,
                cur_min_b_good=self._cur_min_b_good,
                slo_minutes_a=self.slo_minutes_a,
                slo_minutes_b=self.slo_minutes_b,
                sli_minutes=self._sli_minutes,
                sli_cur_good=self._sli_cur_good,
            )
            try:
                save_slo_state_file(self._slo_state_path, state)
                if self._slo_load_error is None:
                    self._slo_persistence_status = "active"
            except SloStoreError as exc:
                self._slo_persistence_status = f"error: {exc}"

    def attach_slo_state_file(self, state_path: Optional[Union[str, os.PathLike]]) -> None:
        """Bind a state file after construction, hydrating existing history or saving initial state."""
        with self._lock:
            self._slo_state_path = _resolve_slo_state_path(state_path)
            if self._slo_state_path is None:
                self._slo_persistence_status = "disabled"
                return
            if self._load_persisted_slo_state():
                self._record_tick_unlocked()
            else:
                self.save_slo_state()

    def close(self) -> None:
        """Stop the background sampler and pmproxy poller threads and flush SLO state. Idempotent."""
        self._sampler_finalizer()
        self._bridge_finalizer()
        self.save_slo_state()

    def _steady_wall_clock(self) -> float:
        """Epoch seconds as of start-up plus the monotonic time elapsed since.

        It follows real elapsed time, not later wall-clock corrections; over a long run it can
        drift from the wall clock by however much the wall clock was corrected.
        """
        return self._wall0 + (self._mono_now() - self._mono0)

    def _pcp_bridge_kwargs(self) -> Dict[str, object]:
        """Override in PmcdHostTelemetryCollector to forward TLS/auth or disable local bridge for remote targets."""
        return {}

    def _init_platform(self) -> None:
        """Bind this OS's data sources (DLLs, file handles, ...).

        Per-OS seam: implemented by each backend (windows_collector, linux_collector).
        """
        raise NotImplementedError(f"{type(self).__name__} does not implement _init_platform")

    def _update_sli_minutes(self, slis: List[Dict], new_minute: bool, skipped: int = 0) -> None:
        """Fold this sample into each SLI's current minute and set its compliance fields.

        Samples fold into the minute by :func:`fold_minute` (same rule as the lenses). On a
        new minute the finished one is recorded first (1, 0 or None), then ``skipped`` unknown
        minutes (None) for minutes with no sample at all. History keeps the last
        ``SLO_WINDOW_MIN - 1`` finished minutes, so with the current one the window is
        :data:`SLO_WINDOW_MIN` minutes.
        """
        for s in slis:
            sid = s["id"]
            history = self._sli_minutes.setdefault(sid, deque(maxlen=SLO_WINDOW_MIN - 1))
            if new_minute and sid in self._sli_cur_good:
                history.append(_minute_value(self._sli_cur_good[sid]))
                history.extend([None] * skipped)
                self._sli_cur_good[sid] = fold_minute(None, s["good"])
            else:
                self._sli_cur_good[sid] = fold_minute(self._sli_cur_good.get(sid), s["good"])
            current = self._sli_cur_good[sid]
            s["compliance_pct"] = minute_compliance_pct(history, current)
            s["judged_minutes"] = sum(1 for m in history if m is not None) + (current is not None)
            s["unknown_minutes"] = sum(1 for m in history if m is None) + (current is None)

    def _self_rss_bytes(self) -> Optional[int]:
        """This process's resident memory in bytes, or None if the OS will not report it.

        Per-OS seam: implemented by each backend (windows_collector, linux_collector).
        """
        raise NotImplementedError(f"{type(self).__name__} does not implement _self_rss_bytes")

    def _self_measurement(self, wall_start: float) -> Dict[str, Optional[float]]:
        """Measure this collector: collection time, its CPU share of the host, RSS, sample gap.

        ``cpu_host_pct`` is this process's CPU time over a rolling window divided by the
        window's wall time and by logical CPUs (2% means 2% of the whole host). The window
        reaches back to the oldest reading at most :data:`SELF_CPU_MAX_WINDOW_S` old and must
        span at least :data:`SELF_CPU_MIN_WINDOW_S`; until it does the share is None (not
        measured), so how often clients request a sample cannot inflate it. ``gap_s`` is the
        wall time since the previous sample (None on the first).
        """
        now = self._perf_clock()
        cpu_s = self._cpu_clock()
        gap_s = round(now - self._prev_self_wall, 2) if self._prev_self_wall is not None else None
        self._prev_self_wall = now
        points = self._self_points
        while points and points[0][0] > now:
            points.popleft()
        while (
            len(points) > 1
            and (now - points[0][0] > SELF_CPU_MAX_WINDOW_S)
            and (now - points[1][0] >= SELF_CPU_MIN_WINDOW_S)
        ):
            points.popleft()
        cpu_host_pct = None
        if points and now - points[0][0] >= SELF_CPU_MIN_WINDOW_S:
            span = now - points[0][0]
            cpu_host_pct = round(max(0.0, cpu_s - points[0][1]) * 100.0 / (span * self.ncpu), 3)
        if not points or (now - points[-1][0]) >= 0.25:
            points.append((now, cpu_s))
        rss = self._self_rss_bytes()
        return {
            "collect_ms": round((now - wall_start) * 1000.0, 1),
            "cpu_host_pct": cpu_host_pct,
            "rss_mb": round(rss / (1024 ** 2), 1) if rss is not None else None,
            "gap_s": gap_s,
        }

    def platform_info(self) -> Dict:
        """Describe the OS backend and the provenance of values that are not direct measurements.

        Per-OS seam: implemented by each backend (windows_collector, linux_collector).
        """
        raise NotImplementedError(f"{type(self).__name__} does not implement platform_info")

    @staticmethod
    def _slice_window(
        seq: "deque[Optional[float]]", window_sec: int, max_points: int = 120, rollup: str = "max"
    ) -> List[Optional[float]]:
        """Downsample the last ``window_sec`` points to at most ``max_points`` buckets.

        Rollups (Guide p. 22 & Adversarial Review Finding 3.2): ``max`` preserves peak stalls,
        tail latencies and queue depths; ``min`` keeps low-is-bad troughs; ``sum`` adds event
        counts; ``mean`` averages elastic utilisation. ``None`` is a gap (no sample yet, or none
        in that bucket): a rollup uses only measured points, and a bucket with none stays
        ``None``, so the UIs draw a gap rather than an invented value.
        """
        arr = list(seq)[-max(10, window_sec):]
        if len(arr) <= max_points:
            return arr
        step = len(arr) / float(max_points)
        out: List[Optional[float]] = []
        for i in range(max_points):
            s_idx = int(i * step)
            e_idx = max(s_idx + 1, min(len(arr), int((i + 1) * step)))
            bucket = [v for v in arr[s_idx:e_idx] if v is not None]
            if not bucket:
                out.append(None)
            elif rollup == "sum":
                out.append(round(float(sum(bucket)), 2))
            elif rollup == "mean":
                out.append(round(sum(bucket) / len(bucket), 2))
            elif rollup == "min":
                out.append(min(bucket))
            else:
                out.append(max(bucket))
        return out

    def _target_hostname(self) -> str:
        """Hostname of the monitored target (overridden by remote pmcd collectors)."""
        return socket.gethostname()

    def _query_cpu(self) -> Dict:
        """Per-core and host CPU shares for this sample (see the snapshot schema).

        Per-OS seam: implemented by each backend (windows_collector, linux_collector).
        """
        raise NotImplementedError(f"{type(self).__name__} does not implement _query_cpu")

    def _query_memory(self) -> Dict:
        """Memory, commit/backing pressure and kernel-object counts.

        Per-OS seam: implemented by each backend (windows_collector, linux_collector).
        """
        raise NotImplementedError(f"{type(self).__name__} does not implement _query_memory")

    def _query_disks_and_procs(self) -> Tuple[Dict, Dict]:
        """Disk I/O, volumes, and top processes (with a pid -> name map).

        Per-OS seam: implemented by each backend (windows_collector, linux_collector).
        """
        raise NotImplementedError(f"{type(self).__name__} does not implement _query_disks_and_procs")

    def _query_network_and_sockets(self, pid_map: Dict[int, str]) -> Dict:
        """Interfaces, TCP state counts and per-socket detail.

        Per-OS seam: implemented by each backend (windows_collector, linux_collector).
        """
        raise NotImplementedError(f"{type(self).__name__} does not implement _query_network_and_sockets")

    def _update_psi_and_load(self, cpu: Dict, mem: Dict, disk: Dict) -> Dict[str, float]:
        """Update PSI averages and load for this sample; return instantaneous stall rates.

        Per-OS seam: implemented by each backend.
        """
        raise NotImplementedError(f"{type(self).__name__} does not implement _update_psi_and_load")

    def _augment_snapshot(self, result: Dict, w_sec: int) -> None:
        """Optional per-OS snapshot enrichment before pmie rule evaluation (default: none)."""

    def _merge_pcp_persocket(self, result: Dict) -> None:
        """Merge pmdasockets per-socket telemetry (RTT, sendq, recvq, pid) and biolatency when present."""
        pcp = result.get("pcp") or {}
        if pcp.get("status") != "connected":
            return
        prov = result.setdefault("platform", {}).setdefault("provenance", {})
        bio = pcp.get("biolatency")
        if isinstance(bio, dict):
            disk = result.get("disk") or {}
            if bio.get("p50_ms") is not None:
                disk["read_p50_ms"] = bio["p50_ms"]
                prov["disk.read_p50_ms"] = "measured: PCP bpf/bcc biolatency histogram"
            if bio.get("p99_ms") is not None:
                disk["read_p99_ms"] = bio["p99_ms"]
                prov["disk.read_p99_ms"] = "measured: PCP bpf/bcc biolatency histogram"
        ps_rows = pcp.get("persocket") or []
        if not ps_rows:
            return
        net = result["network"]
        sockets = net.get("sockets") or []
        by_pair: Dict[Tuple[str, str], Dict] = {}
        for ps in ps_rows:
            nm = str(ps.get("name") or "")
            for sep in ("->", " "):
                if sep in nm:
                    parts = [p.strip() for p in nm.split(sep) if p.strip()]
                    if len(parts) >= 2:
                        by_pair[(parts[0], parts[1])] = ps
                        break
        rtts: List[float] = []
        for idx, s in enumerate(sockets):
            match = by_pair.get((str(s.get("local", "")), str(s.get("remote", ""))))
            if match is None and idx < len(ps_rows):
                match = ps_rows[idx]
            if match is not None:
                if match.get("rtt_ms") is not None and (
                    s.get("rtt_ms") is None
                    or str(prov.get("network.rtt", "")).startswith(("synthesized", "unavailable"))
                ):
                    s["rtt_ms"] = match["rtt_ms"]
                if match.get("sendq_b") is not None and s.get("sendq_b") is None:
                    s["sendq_b"] = match["sendq_b"]
                if match.get("recvq_b") is not None and s.get("recvq_b") is None:
                    s["recvq_b"] = match["recvq_b"]
                if match.get("pid") and (not s.get("pid") or s.get("pid", -1) <= 0):
                    s["pid"] = match["pid"]
            if isinstance(s.get("rtt_ms"), (int, float)):
                rtts.append(float(s["rtt_ms"]))
        if rtts and str(prov.get("network.rtt", "")).startswith(("synthesized", "unavailable")):
            rtts.sort()
            net["rtt_p50_ms"] = round(rtts[len(rtts) // 2], 2)
            net["rtt_p95_ms"] = round(rtts[min(len(rtts) - 1, int(len(rtts) * 0.95))], 2)
            net["rtt_p99_ms"] = round(rtts[-1], 2)
            prov["network.rtt"] = "measured: pmdasockets (network.persocket.round_trip.rtt) via pmproxy"

    def _slice_augmented_histories(self, out: Dict, w_sec: int) -> None:
        """Optional per-OS history slicing for augmented snapshot sections (default: none)."""

    def _synthesized_psi_and_load(self, cpu: Dict, mem: Dict, disk: Dict) -> Dict[str, float]:
        """Model PSI and load from utilisation, for OSes or kernels with no PSI of their own.

        Used by the Windows backend (Windows has no PSI or load average) and by the Linux
        backend's fallback on kernels built without PSI. Provenance marks the result synthesized.
        """
        # Synthesize instantaneous PSI stall rates (rate of .total counter) + EWMA (10s, 60s, 300s)
        alphas = [1.0 - math.exp(-1.0 / 10.0), 1.0 - math.exp(-1.0 / 60.0), 1.0 - math.exp(-1.0 / 300.0)]
        cpu_total = float(cpu.get("total_pct") or 0.0)
        cpu_dpc_p99 = float(cpu.get("dpc_p99_pct") or 0.0)
        mem_used = float(mem.get("used_pct") or 0.0)
        mem_commit = float(mem.get("commit_pct") or 0.0)
        disk_r = float(disk.get("read_mb_s") or 0.0)
        disk_w = float(disk.get("write_mb_s") or 0.0)
        inst_cpu_some = round(max(0.0, (cpu_total - 70.0) * 1.5) if cpu_total > 70 else cpu_dpc_p99 * 1.6, 2)
        inst_mem_some = round(max(0.0, (mem_used - 75.0) * 2.2) if mem_used > 75 else 0.0, 2)
        inst_mem_full = round(max(0.0, (mem_commit - 85.0) * 3.0) if mem_commit > 85 else 0.0, 2)
        io_mb = disk_r + disk_w
        inst_io_some = round(min(100.0, io_mb * 1.8), 2)
        inst_io_full = round(min(100.0, io_mb * 1.1), 2)
        inst_irq_full = round(min(100.0, cpu_dpc_p99), 2)

        samples = {
            "cpu.some": inst_cpu_some,
            "memory.some": inst_mem_some,
            "memory.full": inst_mem_full,
            "io.some": inst_io_some,
            "io.full": inst_io_full,
            "irq.full": inst_irq_full,
        }
        for key, inst_val in samples.items():
            for idx, a in enumerate(alphas):
                self.psi[key][idx] = round(self.psi[key][idx] * (1.0 - a) + inst_val * a, 2)

        # Load averages (1m, 5m, 15m)
        active_cores = (cpu_total / 100.0) * self.ncpu
        self.load_1m = round(self.load_1m * math.exp(-1 / 60) + active_cores * (1 - math.exp(-1 / 60)), 2)
        self.load_5m = round(self.load_5m * math.exp(-1 / 300) + active_cores * (1 - math.exp(-1 / 300)), 2)
        self.load_15m = round(self.load_15m * math.exp(-1 / 900) + active_cores * (1 - math.exp(-1 / 900)), 2)
        return samples

    def _record_tick(self) -> Dict:
        """Query the OS backends once, update history rings and minute SLO state, and cache the tick."""
        with self._lock:
            return self._record_tick_unlocked()

    def _record_tick_unlocked(self) -> Dict:
        wall_start = self._perf_clock()
        cpu = self._query_cpu()
        mem = self._query_memory()
        disk, proc_info = self._query_disks_and_procs()
        net = self._query_network_and_sockets(proc_info["pid_map"])
        psi_inst = self._update_psi_and_load(cpu, mem, disk)

        max_vol_pct = max((v["pct"] for v in disk["volumes"]), default=None)

        is_unreachable = str(self.platform_info().get("telemetry_source") or "") == "pmcd_unreachable"
        if is_unreachable:
            for seq in (
                self.cpu_history, self.cpu_p50_history, self.cpu_p99_history,
                self.cpu_user_history, self.cpu_sys_history, self.cpu_dpc_history,
                self.cpu_intr_history, self.dpc_intr_history, self.dpc_p50_history,
                self.dpc_p99_history, self.load_1m_history, self.load_5m_history,
                self.load_15m_history, self.mem_history, self.commit_pct_history,
                self.mem_avail_gb_history, self.mem_cache_gb_history,
                self.mem_nonpaged_mb_history, self.mem_paged_mb_history,
                self.handles_pct_history, self.disk_r_history, self.disk_w_history,
                self.disk_r_await_history, self.disk_r_p50_history, self.disk_r_p99_history,
                self.disk_w_await_history, self.disk_w_p50_history, self.disk_w_p99_history,
                self.disk_active_pct_history, self.filesys_max_pct_history,
                self.net_rx_history, self.net_tx_history, self.net_rtt_p50_history,
                self.net_rtt_p95_history, self.net_rtt_p99_history,
                self.net_sendq_p50_history, self.net_sendq_p99_history,
                self.net_sendq_history, self.net_retrans_history,
                self.net_retrans_pct_history, self.net_estab_history,
                self.net_close_wait_history, self.net_time_wait_history,
                self.psi_mem_some_history, self.psi_mem_full_history,
                self.psi_cpu_some_history, self.psi_irq_full_history,
                self.psi_io_some_history, self.psi_io_full_history,
                self.psi_max_history,
            ):
                seq.append(None)
        else:
            self.cpu_history.append(cpu["total_pct"])
            self.cpu_p50_history.append(cpu["core_p50_pct"])
            self.cpu_p99_history.append(cpu["core_p99_pct"])
            self.cpu_user_history.append(cpu["user_pct"])
            self.cpu_sys_history.append(cpu["sys_pct"])
            self.cpu_dpc_history.append(cpu["dpc_pct"])
            self.cpu_intr_history.append(cpu["intr_pct"])
            self.dpc_intr_history.append(round(cpu["dpc_pct"] + cpu["intr_pct"], 2))
            self.dpc_p50_history.append(cpu["dpc_p50_pct"])
            self.dpc_p99_history.append(cpu["dpc_p99_pct"])
            self.load_1m_history.append(self.load_1m)
            self.load_5m_history.append(self.load_5m)
            self.load_15m_history.append(self.load_15m)

            self.mem_history.append(mem["used_pct"])
            self.commit_pct_history.append(mem["commit_pct"])
            self.mem_avail_gb_history.append(mem["avail_gb"])
            self.mem_cache_gb_history.append(mem["cache_gb"])
            self.mem_nonpaged_mb_history.append(mem["nonpaged_mb"])
            self.mem_paged_mb_history.append(mem["paged_mb"])
            self.handles_pct_history.append(mem["handles_pct"])

            self.disk_r_history.append(disk["read_mb_s"])
            self.disk_w_history.append(disk["write_mb_s"])
            self.disk_r_await_history.append(disk["read_await_ms"])
            self.disk_r_p50_history.append(disk["read_p50_ms"])
            self.disk_r_p99_history.append(disk["read_p99_ms"])
            self.disk_w_await_history.append(disk["write_await_ms"])
            self.disk_w_p50_history.append(disk["write_p50_ms"])
            self.disk_w_p99_history.append(disk["write_p99_ms"])
            self.disk_active_pct_history.append(disk["active_pct"])
            self.filesys_max_pct_history.append(max_vol_pct)

            self.net_rx_history.append(net["rx_kb_s"])
            self.net_tx_history.append(net["tx_kb_s"])
            self.net_rtt_p50_history.append(net["rtt_p50_ms"])
            self.net_rtt_p95_history.append(net["rtt_p95_ms"])
            self.net_rtt_p99_history.append(net["rtt_p99_ms"])
            self.net_sendq_p50_history.append(net["sendq_p50_kb"])
            self.net_sendq_p99_history.append(net["sendq_p99_kb"])
            self.net_sendq_history.append(net["sendq_max_kb"])
            self.net_retrans_history.append(float(net["retrans_delta"]))
            self.net_retrans_pct_history.append(net["retrans_pct"])
            self.net_estab_history.append(float(net["state_counts"].get("ESTAB", 0)))
            self.net_close_wait_history.append(float(net["state_counts"].get("CLOSE-WAIT", 0)))
            self.net_time_wait_history.append(float(net["state_counts"].get("TIME-WAIT", 0)))

            # Record instantaneous stall rates (rate of kernel.all.pressure.*.total) for time-series plots (Finding 3.1 / S1)
            self.psi_mem_some_history.append(psi_inst["memory.some"])
            self.psi_mem_full_history.append(psi_inst["memory.full"])
            self.psi_cpu_some_history.append(psi_inst["cpu.some"])
            self.psi_irq_full_history.append(psi_inst["irq.full"])
            self.psi_io_some_history.append(psi_inst["io.some"])
            self.psi_io_full_history.append(psi_inst["io.full"])
            self.psi_max_history.append(
                max(
                    psi_inst["memory.some"],
                    psi_inst["cpu.some"],
                    psi_inst["io.some"],
                    psi_inst["irq.full"],
                )
            )

        result = {
            "timestamp": time.strftime("%H:%M:%S"),
            "utc_timestamp": time.strftime("%H:%M:%S UTC", time.gmtime()),
            "window_sec": 60,
            "hostname": self._target_hostname(),
            "ncpu": self.ncpu,
            "cpu": {
                **cpu,
                "load": [self.load_1m, self.load_5m, self.load_15m],
            },
            "memory": dict(mem),
            "disk": dict(disk),
            "network": dict(net),
            "psi": {k: list(v) for k, v in self.psi.items()},
            "processes": {
                "top_cpu": proc_info["top_cpu"],
                "top_mem": proc_info["top_mem"],
            },
        }
        result["platform"] = self.platform_info()
        result["platform"]["vocabulary"] = vocabulary_for_os(result["platform"].get("os", "windows"))
        result["collector"] = self._self_measurement(wall_start)
        result["pcp"] = self.pcp_bridge.snapshot()
        self._merge_pcp_persocket(result)
        self._augment_snapshot(result, 60)
        result["pmie_rules"] = evaluate_pmie_rules(result)
        fired_crit = sum(1 for r in result["pmie_rules"] if r["fired"] and r["severity"] == "CRIT")
        fired_warn = sum(1 for r in result["pmie_rules"] if r["fired"] and r["severity"] == "WARN")
        self.events_history.append(float(fired_crit + fired_warn))
        self.events_crit_history.append(float(fired_crit))
        self.events_warn_history.append(float(fired_warn))
        result["psi_themes"] = compute_psi_impact_themes(result)
        catalog = metric_catalog_for(result["platform"]["os"], result["memory"].get("overcommit_mode", 0))
        result["pcp_catalog"] = catalog
        result["catalog"] = catalog

        # Evaluate per-sample SLIs and update entire-minute Good/Bad state
        slis = evaluate_sli_sample(result)
        sample_a_good = lens_sample_state([s["good"] for s in slis if s["lens"] == "Availability"])
        sample_b_good = lens_sample_state([s["good"] for s in slis if s["lens"] == "Intent"])

        min_idx = int(self._clock() // 60)
        # _clock is monotonic in practice; a test clock that goes back folds into the current
        # minute rather than recording a minute out of order.
        new_minute = min_idx > self._cur_minute_idx
        # Whole minutes that passed with no sample at all are unknown, not good.
        skipped = min(1440, max(0, min_idx - self._cur_minute_idx - 1)) if new_minute else 0
        prev_state_sig = (
            self._lens_started,
            self._cur_minute_idx,
            self._cur_min_a_good,
            self._cur_min_b_good,
            dict(self._sli_cur_good),
        )
        self._update_sli_minutes(slis, new_minute=new_minute, skipped=skipped)
        # A new minute always advances the index and starts afresh; the finished minute (and any
        # skipped ones) is recorded only once a sample has been folded into the record, so a
        # minute that ended before the first sample is recorded neither here nor per SLI.
        if new_minute:
            if self._lens_started:
                self.slo_minutes_a.append(_minute_value(self._cur_min_a_good))
                self.slo_minutes_b.append(_minute_value(self._cur_min_b_good))
                self.slo_minutes_a.extend([None] * skipped)
                self.slo_minutes_b.extend([None] * skipped)
            self._cur_minute_idx = min_idx
            self._cur_min_a_good = fold_minute(None, sample_a_good)
            self._cur_min_b_good = fold_minute(None, sample_b_good)
        else:
            self._cur_min_a_good = fold_minute(self._cur_min_a_good, sample_a_good)
            self._cur_min_b_good = fold_minute(self._cur_min_b_good, sample_b_good)
        self._lens_started = True
        cur_state_sig = (
            self._lens_started,
            self._cur_minute_idx,
            self._cur_min_a_good,
            self._cur_min_b_good,
            dict(self._sli_cur_good),
        )
        if self._slo_state_path is not None and (new_minute or cur_state_sig != prev_state_sig):
            self.save_slo_state()

        judged_a = list(self.slo_minutes_a) + [_minute_value(self._cur_min_a_good)]
        judged_b = list(self.slo_minutes_b) + [_minute_value(self._cur_min_b_good)]
        bad_a = sum(1 for x in judged_a if x == 0)
        bad_b = sum(1 for x in judged_b if x == 0)
        # Unknown minutes (None) are excluded from compliance and reported on their own.
        comp_a = minute_compliance_pct(self.slo_minutes_a, self._cur_min_a_good)
        comp_b = minute_compliance_pct(self.slo_minutes_b, self._cur_min_b_good)
        # Unknown share of the whole SLO_WINDOW_MIN window: a minute the process has not yet held
        # (before start-up) has no measurement either, so it counts as unknown.
        unknown_a = unknown_share_pct(judged_a)
        unknown_b = unknown_share_pct(judged_b)
        unknown_held_a = held_unknown_share_pct(judged_a)
        unknown_held_b = held_unknown_share_pct(judged_b)
        # Error budget over the in-memory window's capacity (SLO_WINDOW_MIN minutes), not a
        # 28-day window it does not have: (1 - objective) x 1440 = 7.2 min, whatever is held.
        budget_total = round((100.0 - LENS_OBJECTIVE_PCT) / 100.0 * SLO_WINDOW_MIN, 2)
        budget_a_left = round(max(0.0, budget_total - bad_a), 2)
        budget_b_left = round(max(0.0, budget_total - bad_b), 2)

        self.slo_comp_a_history.append(comp_a)
        self.slo_comp_b_history.append(comp_b)
        self.slo_budget_a_history.append(float(budget_a_left))
        self.slo_budget_b_history.append(float(budget_b_left))
        # Burn rates (Lens A): bad fraction of the judged minutes in the last 1h / 6h, divided by
        # the error-budget fraction (0.5% at 99.5%). None until a minute in the window is judged.
        burn_fast, burn_slow = burn_rates(
            judged_a,
            objective_pct=LENS_OBJECTIVE_PCT,
            min_window_fast=FAST_BURN_MIN_DENOM,
            min_window_slow=SLOW_BURN_MIN_DENOM,
        )
        self.slo_burn_fast_history.append(burn_fast)
        self.slo_burn_slow_history.append(burn_slow)

        result["slo"] = {
            "window_desc": (
                f"Last {SLO_WINDOW_MIN // 60}h of minutes held (restored {self._slo_restored_minutes}m from persistent store); "
                "unknown minutes (no measurement) are excluded from compliance and shown on their own"
                if self._slo_restored_minutes > 0
                else f"Last {SLO_WINDOW_MIN // 60}h of minutes held in memory since this process started; "
                "unknown minutes (no measurement) are excluded from compliance and shown on their own"
            ),
            "window_min": SLO_WINDOW_MIN,
            "persistence": {
                "enabled": self._slo_state_path is not None,
                "path": str(self._slo_state_path) if self._slo_state_path is not None else None,
                "status": self._slo_persistence_status,
                "restored_minutes": self._slo_restored_minutes,
            },
            "lens_a": {
                "name": "Lens A — Availability & Resilience",
                "subtitle": "Is the platform & telemetry service available, fresh, and free of resource stalls?",
                "compliance_pct": comp_a,
                "objective_pct": LENS_OBJECTIVE_PCT,
                "window_min": SLO_WINDOW_MIN,
                "budget_total_min": budget_total,
                "budget_left_min": budget_a_left,
                "bad_minutes": bad_a,
                "unknown_pct": unknown_a,
                "unknown_held_pct": unknown_held_a,
                "cur_minute_good": self._cur_min_a_good,
                "minute_bars": judged_a[-30:],
            },
            "lens_b": {
                "name": "Lens B — Functional Intent & Value",
                "subtitle": "Did it deliver every measured domain, attribute culprits in the same minute, and honor ESTATS?",
                "compliance_pct": comp_b,
                "objective_pct": LENS_OBJECTIVE_PCT,
                "window_min": SLO_WINDOW_MIN,
                "budget_total_min": budget_total,
                "budget_left_min": budget_b_left,
                "bad_minutes": bad_b,
                "unknown_pct": unknown_b,
                "unknown_held_pct": unknown_held_b,
                "cur_minute_good": self._cur_min_b_good,
                "minute_bars": judged_b[-30:],
            },
            "slis": slis,
        }
        posture_env = self._evaluate_posture(result)
        result["posture"] = posture_env
        if self._posture_export_path is not None:
            now_m = time.monotonic()
            if (now_m - self._last_posture_export_mono) >= 60.0 or self._last_posture_export_mono == 0.0:
                try:
                    from .posture_bridge import write_posture_json_atomic

                    write_posture_json_atomic(posture_env, self._posture_export_path)
                    self._last_posture_export_mono = now_m
                except Exception:
                    pass
        result["holistic"] = evaluate_holistic_verdict(
            result,
            posture_lenses=posture_env.get("lenses"),  # type: ignore[arg-type]
            sustained_bad_minutes=bad_a,
            stale=is_unreachable,
        )
        self._last_tick_perf = self._perf_clock()
        self._latest_tick = result
        return result

    def view_snapshot(self, window_sec: int = 60) -> Dict:
        """Return the latest recorded tick with history rings sliced to ``window_sec``."""
        with self._lock:
            if self._latest_tick is None:
                self._record_tick_unlocked()
            assert self._latest_tick is not None
            base = self._latest_tick
            w_sec = max(10, min(self.history_len, int(window_sec)))
            sw = self._slice_window
            age_s = (
                round(max(0.0, self._perf_clock() - self._last_tick_perf), 2)
                if self._last_tick_perf is not None
                else 0.0
            )
            out = dict(base)
            out["window_sec"] = w_sec
            out["collector"] = {
                **base["collector"],
                "age_s": age_s,
            }
            out["watchdog"] = self._watchdog_info(age_s)
            out["cpu"] = {
                **base["cpu"],
                "history": sw(self.cpu_history, w_sec, rollup="mean"),
                "p50_history": sw(self.cpu_p50_history, w_sec, rollup="max"),
                "p99_history": sw(self.cpu_p99_history, w_sec, rollup="max"),
                "user_history": sw(self.cpu_user_history, w_sec, rollup="mean"),
                "sys_history": sw(self.cpu_sys_history, w_sec, rollup="mean"),
                "dpc_history": sw(self.cpu_dpc_history, w_sec, rollup="max"),
                "intr_history": sw(self.cpu_intr_history, w_sec, rollup="max"),
                "dpc_intr_history": sw(self.dpc_intr_history, w_sec, rollup="max"),
                "dpc_p50_history": sw(self.dpc_p50_history, w_sec, rollup="max"),
                "dpc_p99_history": sw(self.dpc_p99_history, w_sec, rollup="max"),
                "load_1m_history": sw(self.load_1m_history, w_sec, rollup="max"),
                "load_5m_history": sw(self.load_5m_history, w_sec, rollup="max"),
                "load_15m_history": sw(self.load_15m_history, w_sec, rollup="max"),
            }
            out["memory"] = {
                **base["memory"],
                "history": sw(self.mem_history, w_sec, rollup="mean"),
                "commit_history": sw(self.commit_pct_history, w_sec, rollup="max"),
                "avail_gb_history": sw(self.mem_avail_gb_history, w_sec, rollup="min"),
                "cache_gb_history": sw(self.mem_cache_gb_history, w_sec, rollup="min"),
                "nonpaged_mb_history": sw(self.mem_nonpaged_mb_history, w_sec, rollup="max"),
                "paged_mb_history": sw(self.mem_paged_mb_history, w_sec, rollup="max"),
                "handles_pct_history": sw(self.handles_pct_history, w_sec, rollup="max"),
            }
            out["disk"] = {
                **base["disk"],
                "r_history": sw(self.disk_r_history, w_sec, rollup="mean"),
                "w_history": sw(self.disk_w_history, w_sec, rollup="mean"),
                "r_await_history": sw(self.disk_r_await_history, w_sec, rollup="max"),
                "r_p50_history": sw(self.disk_r_p50_history, w_sec, rollup="max"),
                "r_p99_history": sw(self.disk_r_p99_history, w_sec, rollup="max"),
                "w_await_history": sw(self.disk_w_await_history, w_sec, rollup="max"),
                "w_p50_history": sw(self.disk_w_p50_history, w_sec, rollup="max"),
                "w_p99_history": sw(self.disk_w_p99_history, w_sec, rollup="max"),
                "active_pct_history": sw(self.disk_active_pct_history, w_sec, rollup="max"),
                "max_vol_pct_history": sw(self.filesys_max_pct_history, w_sec, rollup="max"),
            }
            out["network"] = {
                **base["network"],
                "rx_history": sw(self.net_rx_history, w_sec, rollup="mean"),
                "tx_history": sw(self.net_tx_history, w_sec, rollup="mean"),
                "rtt_p50_history": sw(self.net_rtt_p50_history, w_sec, rollup="max"),
                "rtt_p95_history": sw(self.net_rtt_p95_history, w_sec, rollup="max"),
                "rtt_p99_history": sw(self.net_rtt_p99_history, w_sec, rollup="max"),
                "sendq_p50_history": sw(self.net_sendq_p50_history, w_sec, rollup="max"),
                "sendq_p99_history": sw(self.net_sendq_p99_history, w_sec, rollup="max"),
                "sendq_history": sw(self.net_sendq_history, w_sec, rollup="max"),
                "retrans_history": sw(self.net_retrans_history, w_sec, rollup="sum"),
                "retrans_pct_history": sw(self.net_retrans_pct_history, w_sec, rollup="max"),
                "estab_history": sw(self.net_estab_history, w_sec, rollup="max"),
                "close_wait_history": sw(self.net_close_wait_history, w_sec, rollup="max"),
                "time_wait_history": sw(self.net_time_wait_history, w_sec, rollup="max"),
            }
            out["psi_history"] = {
                "memory.some": sw(self.psi_mem_some_history, w_sec),
                "memory.full": sw(self.psi_mem_full_history, w_sec),
                "cpu.some": sw(self.psi_cpu_some_history, w_sec),
                "irq.full": sw(self.psi_irq_full_history, w_sec),
                "io.some": sw(self.psi_io_some_history, w_sec),
                "io.full": sw(self.psi_io_full_history, w_sec),
                "max_psi": sw(self.psi_max_history, w_sec),
            }
            out["events_history"] = sw(self.events_history, w_sec)
            out["events_crit_history"] = sw(self.events_crit_history, w_sec)
            out["events_warn_history"] = sw(self.events_warn_history, w_sec)
            base_slo = base["slo"]
            out["slo"] = {
                **base_slo,
                "burn_fast_history": sw(self.slo_burn_fast_history, w_sec),
                "burn_slow_history": sw(self.slo_burn_slow_history, w_sec),
                "horizon_28d": self.pmlogger_reader.get_horizon_28d(),
                "lens_a": {
                    **base_slo["lens_a"],
                    "compliance_history": sw(self.slo_comp_a_history, w_sec, rollup="min"),
                    "budget_history": sw(self.slo_budget_a_history, w_sec, rollup="min"),
                },
                "lens_b": {
                    **base_slo["lens_b"],
                    "compliance_history": sw(self.slo_comp_b_history, w_sec, rollup="min"),
                    "budget_history": sw(self.slo_budget_b_history, w_sec, rollup="min"),
                },
            }
            self._slice_augmented_histories(out, w_sec)
            if age_s > 30.0 or bool(out.get("_simulated_stale")) or str((out.get("platform") or {}).get("telemetry_source") or "") == "pmcd_unreachable":
                posture_lenses = (out.get("posture") or {}).get("lenses")
                out["holistic"] = evaluate_holistic_verdict(
                    out,
                    posture_lenses=posture_lenses if isinstance(posture_lenses, dict) else None,
                    sustained_bad_minutes=base_slo["lens_a"]["bad_minutes"],
                    stale=True,
                )
            return out

    def attach_archive_dir(self, archive_dir: Optional[Union[str, os.PathLike]]) -> None:
        """Configure a PCP pmlogger archive directory for the 28-day Good-Minute SLO horizon."""
        self.pmlogger_reader.set_archive_dir(archive_dir)

    def attach_posture_export_path(self, export_path: Optional[Union[str, os.PathLike]]) -> None:
        """Configure an atomic JSON posture file path for upstream PCP `pmdajson` export."""
        with self._lock:
            self._posture_export_path = Path(export_path) if export_path else None
            self._last_posture_export_mono = 0.0

    def _evaluate_posture(self, snap: Dict) -> Dict[str, object]:
        """Evaluate Plane C posture (overridden by PmcdHostTelemetryCollector for remote targets)."""
        return self.posture_evaluator.evaluate(snap)

    def _watchdog_info(self, age_s: float) -> Dict[str, object]:
        """Return self-monitoring watchdog state for `/api/stats`."""
        return {
            "poll_age_s": round(max(0.0, float(age_s)), 2),
            "pmcd_consecutive_failures": 0,
            "tier2_last_age_s": None,
            "tier2_skipped_reason": None,
            "stalled": bool(age_s > 10.0),
        }

    def sample(self, window_sec: int = 60) -> Dict:
        with self._lock:
            self._record_tick_unlocked()
            return self.view_snapshot(window_sec=window_sec)


def fold_minute(state: Optional[bool], sample_good: Optional[bool]) -> Optional[bool]:
    """Fold one sample's verdict into its minute's state.

    Verdicts are True (good), False (bad) or None (not judged: an input was not measured).
    A bad sample makes the minute bad and nothing undoes it; otherwise a judged good sample
    makes it good; a minute with only unjudged samples stays None (unknown).
    """
    if state is False or sample_good is False:
        return False
    if sample_good is True:
        return True
    return state


def lens_sample_state(verdicts: List[Optional[bool]]) -> Optional[bool]:
    """A lens's verdict for one sample: bad if any SLI is bad, unknown if any is unjudged."""
    if any(v is False for v in verdicts):
        return False
    if any(v is None for v in verdicts):
        return None
    return True


def unknown_share_pct(minutes: List[Optional[int]]) -> float:
    """Percentage of the SLO_WINDOW_MIN-minute window with no judged minute.

    ``minutes`` are the minutes held (oldest first, the current one last; None = unknown). The
    minutes of the window not held, before this process started, are unknown too, so two
    minutes after start-up the share is about 99.9%, not 0%.
    """
    held = minutes[-SLO_WINDOW_MIN:]
    unknown = held.count(None) + (SLO_WINDOW_MIN - len(held))
    return round(100.0 * unknown / SLO_WINDOW_MIN, 2)


def held_unknown_share_pct(minutes: List[Optional[int]]) -> Optional[float]:
    """Percentage of the minutes held (the last SLO_WINDOW_MIN at most) that are unknown.

    Unlike :func:`unknown_share_pct`, minutes before this process started do not count, so it
    says how well the collector is judging now, not how old the window is. None when no minute
    is held. Minutes skipped while nothing sampled are held as unknown and do count.
    """
    held = minutes[-SLO_WINDOW_MIN:]
    if not held:
        return None
    return round(100.0 * held.count(None) / len(held), 2)


def _minute_value(state: Optional[bool]) -> Optional[int]:
    """A minute state as recorded in history: 1 good, 0 bad, None unknown."""
    return None if state is None else (1 if state else 0)


def minute_compliance_pct(
    recorded: "deque[Optional[int]] | List[Optional[int]]", current: Optional[bool]
) -> Optional[float]:
    """% of judged minutes that were good: the recorded minutes plus the current one.

    Recorded minutes are 1 (good), 0 (bad) or None (unknown); unknown minutes, and a current
    minute not yet judged (None), are excluded rather than counted as good. None when no
    minute has been judged at all.
    """
    judged = [m for m in recorded if m is not None]
    if current is not None:
        judged.append(1 if current else 0)
    if not judged:
        return None
    return round(100.0 * sum(judged) / len(judged), 2)


def burn_rate(
    minutes: "List[Optional[int]]", objective_pct: float, min_denominator: int = 1
) -> Optional[float]:
    """Error-budget burn rate over ``minutes`` (1 good, 0 bad, None unknown).

    The bad fraction of the judged minutes (or ``min_denominator`` when a young window holds
    fewer judged minutes than the minimum-evidence floor) divided by the error-budget fraction
    (``1 - objective``): 1.0 spends the budget exactly at the sustainable pace. None when the
    window has no judged minute.
    """
    judged = [m for m in minutes if m is not None]
    if not judged:
        return None
    denom = max(len(judged), int(min_denominator))
    bad_fraction = judged.count(0) / denom
    return round(bad_fraction / ((100.0 - objective_pct) / 100.0), 3)


def burn_rates(
    minutes: "List[Optional[int]]",
    objective_pct: float,
    min_window_fast: int = 1,
    min_window_slow: int = 1,
) -> "Tuple[Optional[float], Optional[float]]":
    """The fast (last :data:`BURN_FAST_MIN` minutes) and slow (last :data:`BURN_SLOW_MIN`) burn rates.

    ``minutes`` are oldest first, the current minute last; each window is scored by :func:`burn_rate`.
    """
    return (
        burn_rate(minutes[-BURN_FAST_MIN:], objective_pct=objective_pct, min_denominator=min_window_fast),
        burn_rate(minutes[-BURN_SLOW_MIN:], objective_pct=objective_pct, min_denominator=min_window_slow),
    )


def _create_local_os_collector(
    history_len: int = 3600,
    state_path: Optional[Union[str, os.PathLike]] = None,
    clock: Optional[Callable[[], float]] = None,
) -> HostTelemetryCollector:
    if sys.platform == "win32":
        from .windows_collector import WindowsHostTelemetryCollector

        return WindowsHostTelemetryCollector(history_len=history_len, state_path=state_path, clock=clock)
    if sys.platform.startswith("linux"):
        from .linux_collector import LinuxHostTelemetryCollector

        return LinuxHostTelemetryCollector(history_len=history_len, state_path=state_path, clock=clock)
    if sys.platform == "darwin":
        raise RuntimeError(
            "On macOS, pmhost uses PCP pmcd/pmproxy as its canonical collector (--no-pmcd is not supported). "
            "Install PCP via `brew install performancecopilot/performancecopilot/pcp-perf` and run "
            "`./deploy/macos/install-macos.sh`."
        )
    raise RuntimeError(f"pmhost has no telemetry backend for platform {sys.platform!r} (supported: win32, linux, darwin via pmcd)")


def create_collector(
    history_len: int = 3600,
    state_path: Optional[Union[str, os.PathLike]] = None,
    clock: Optional[Callable[[], float]] = None,
    *,
    use_pmcd: Optional[bool] = None,
    pmcd_host: Optional[str] = None,
    pmproxy_url: Optional[str] = None,
    strict_pmcd: bool = False,
    auth_token: Optional[str] = None,
    allow_insecure_pmproxy: bool = False,
) -> HostTelemetryCollector:
    """Return a telemetry collector (pmcd-first via pmproxy PMAPI when requested or on macOS, else local OS backend)."""
    env_pmcd = os.environ.get("PMHOST_PMCD_HOST", "").strip()
    env_strict = os.environ.get("PMHOST_STRICT_PMCD", "").strip().lower() in ("1", "true", "yes")
    is_darwin = sys.platform == "darwin"
    if is_darwin and use_pmcd is False:
        raise RuntimeError(
            "On macOS, pmhost requires PCP pmcd/pmproxy (use_pmcd=False / --no-pmcd is not supported). "
            "Install PCP via `brew install performancecopilot/performancecopilot/pcp-perf` and run "
            "`./deploy/macos/install-macos.sh`."
        )
    effective_strict = bool(strict_pmcd or env_strict or is_darwin)
    should_use_pmcd = bool(use_pmcd) if use_pmcd is not None else bool(pmcd_host or env_pmcd or is_darwin)

    if should_use_pmcd:
        from .pmcd_client import DEFAULT_PMCD_HOST, DEFAULT_PMPROXY_URL, is_localhost_hostspec
        from .pmcd_collector import PmcdHostTelemetryCollector

        target_host = (pmcd_host or env_pmcd or DEFAULT_PMCD_HOST).strip()
        raw_proxy = (pmproxy_url if pmproxy_url is not None else os.environ.get("PMHOST_PMPROXY", "")).strip()
        proxy_url = DEFAULT_PMPROXY_URL if (not raw_proxy or raw_proxy.lower() == "off") else raw_proxy
        effective_token = auth_token if auth_token is not None else (os.environ.get("PMHOST_PMPROXY_TOKEN") or None)
        effective_insecure = bool(
            allow_insecure_pmproxy
            or os.environ.get("PMHOST_ALLOW_INSECURE_PMPROXY", "").strip().lower() in ("1", "true", "yes")
        )
        fallback: Optional[HostTelemetryCollector] = None
        if is_localhost_hostspec(target_host) and not effective_strict:
            try:
                fallback = _create_local_os_collector(history_len=history_len, state_path=None, clock=clock)
            except RuntimeError:
                fallback = None
        return PmcdHostTelemetryCollector(
            pmcd_host=target_host,
            pmproxy_url=proxy_url,
            strict_pmcd=effective_strict,
            fallback_collector=fallback,
            auth_token=effective_token,
            allow_insecure_pmproxy=effective_insecure,
            history_len=history_len,
            state_path=state_path,
            clock=clock,
        )

    return _create_local_os_collector(history_len=history_len, state_path=state_path, clock=clock)
