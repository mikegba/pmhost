"""
macOS (Darwin) variant of the PCP host & per-socket health dashboard.

``build_darwin_dashboard(windows_dashboard)`` deep-copies the dashboard built by
``generate_dashboard.build_dashboard()`` and applies per-panel overrides for macOS,
sharing the exact 9-band layout and design-rule linter while replacing every Windows-only
source and vocabulary with its macOS XNU/IOKit/PCP Domain 78 + 3 + 154 + 511 counterpart.

Critical macOS Prometheus /metrics unit conventions:
- ``proc_psinfo_{utime,stime}`` are **nanosecond** counters on ``pmdadarwin_proc``:
  % of total host CPU = ``(rate(utime) + rate(stime)) / 1e7 / on(host) group_left hinv_ncpu``.
- ``kernel_all_cpu_*`` are millisecond counters: % of host = ``rate / 10 / on(host) hinv_ncpu``.
- ``darwin_pressure_*`` and ``darwin_disk_*`` come from ``darwin.conf`` (Domain 511) and are
  already in % / milliseconds respectively.
"""

from __future__ import annotations

import copy
import re
from typing import Any, Dict, Iterator, List, Optional, Tuple

H = 'host=~"$host"'
SEL = "{" + H + "}"
RI = "[$__rate_interval]"
NCPU = f"hinv_ncpu{SEL}"
DARWIN_PHYSICAL_NICS = 'instname=~"en.*"'
REPORTING_ZERO = f"or on(host) (0 * max by(host) ({NCPU}))"


def _hs(metric: str) -> str:
    return f"max by(host) ({metric}{SEL})"


def _cpu_pct(metric: str) -> str:
    """Host-wide % of total CPU capacity from a kernel.all.cpu.* millisecond counter."""
    return f"max by(host) (rate({metric}{SEL}{RI})) / 10 / on(host) {_hs('hinv_ncpu')}"


BACKING_PCT = (
    f"100 * (({_hs('mem_physmem')} - {_hs('mem_util_free')} - {_hs('mem_util_inactive')}) + {_hs('swap_used')})"
    f" / clamp_min({_hs('mem_physmem')} + {_hs('swap_length')}, 1)"
)
FRESH = f"(time() - max by(host) (timestamp(kernel_all_uptime{SEL})) <= bool 30)"

_WATCH = f"clamp_max(({_hs('darwin_pressure_cpu_some')} > bool 10) + on(host) (({BACKING_PCT}) > bool 80), 1)"
_WARN = (
    f"clamp_max(({_hs('darwin_pressure_cpu_some')} > bool 25) + on(host) ({_hs('darwin_pressure_io_some')} > bool 40)"
    f" + on(host) ({_hs('mem_pressure_level')} >= bool 2), 1)"
)
_CRIT = (
    f"clamp_max(({_hs('mem_pressure_level')} >= bool 4)"
    f" + on(host) (({_hs('thermal_pressure_level')} >= bool 3) {REPORTING_ZERO})"
    f' + on(host) (max by(host) (filesys_full{{{H}, instname=~"^/dev/disk.*"}}) >= bool 90), 1)'
)

Target = Tuple[str, Optional[str]]

PANEL_OVERRIDES: Dict[int, Dict[str, Any]] = {
    1: {
        "content_replace": [
            (
                "### Windows Host & Per-Socket Health Dashboard (`pmda_windows` Domain 90 + `pmda_sockets` Domain 154 • 4K 16:9 Widescreen Layout)",
                "### macOS Host & Per-Socket Health Dashboard (`pmdadarwin` Domain 78 + `pmdadarwin_proc` Domain 3 + `darwin_sockets` Domain 154 • 4K 16:9 Widescreen Layout)",
            )
        ],
    },
    2: {
        "title": "Is telemetry fresh, darwin_sockets enabled, and reporting N of M hosts? (Coverage & Freshness)",
        "desc": (
            "Subtitle: Telemetry freshness (<=30s), MODELLED XNU pressure availability, and whether Domain 154 per-socket pcblist_n data (darwin_sockets) is present | "
            "Bad direction: Stale (>30s) -> Grey Unknown; host-wide only -> Watch.\n"
            "PCP Metrics: kernel.all.uptime, network.persocket.round_trip.rtt"
        ),
        "targets": {
            "A": (
                f"{FRESH} * on(host) (1 + ((count by(host) (network_persocket_round_trip_rtt{SEL}) > bool 0) {REPORTING_ZERO}))",
                "{{host}}",
            )
        },
        "mappings_text": {
            "1": "REPORTING 1/1 · HOST-WIDE ONLY (darwin_sockets not installed)",
            "2": "REPORTING 1/1 · FULL (XNU Pressure + pcblist_n sockets)",
        },
    },
    3: {
        "desc": (
            "Subtitle: Good minutes as a % of judged minutes over rolling 28d (40,320m), shown over 90d at 4h step | Bad direction: Below 99.5% dashed objective line.\n"
            "Lens A (Availability & Resilience): Pipeline + Host Compute/Mem/APFS + Per-Socket Transport (`slo:pcp_darwin_lens_a_availability:compliance_28d_pct`).\n"
            "Lens B (Functional Intent & Value): 6-Domain Completeness + Same-Minute Process/Socket Attribution + pcblist_n Fidelity (`slo:pcp_darwin_lens_b_intent:compliance_28d_pct`).\n"
            "Note: Fixed y-axis 98.5%..100% (documented exception to zero-based axis rule so 99.5% objective is clearly visible)."
        ),
        "targets": {
            "A": ('slo:pcp_darwin_lens_a_availability:compliance_28d_pct{host=~"$host"}', "Lens A — Availability & Resilience (% Good Mins)"),
            "B": ('slo:pcp_darwin_lens_b_intent:compliance_28d_pct{host=~"$host"}', "Lens B — Functional Intent & Attribution (% Good Mins)"),
        },
    },
    4: {
        "desc": (
            "Subtitle: Remaining error budget in integer minutes (201m allowed at 99.5% over 40,320m; recovers as bad minutes age past 28d) | Bad direction: <= 0 minutes.\n"
            "PCP Recording Rules: slo:pcp_darwin_lens_a_availability:budget_remaining_28d_min, slo:pcp_darwin_lens_b_intent:budget_remaining_28d_min"
        ),
        "targets": {
            "A": ('slo:pcp_darwin_lens_a_availability:budget_remaining_28d_min{host=~"$host"}', "Lens A Budget Left (min / 201m)"),
            "B": ('slo:pcp_darwin_lens_b_intent:budget_remaining_28d_min{host=~"$host"}', "Lens B Intent Budget Left (min / 201m)"),
        },
    },
    5: {
        "desc": (
            "Subtitle: Count of bad minutes per 5m bucket over the active incident window, aligned with impact graphs below | Bad direction: higher (>=1 bad min in 5m + >=4 in 1h pages Fast Burn).\n"
            "PCP Recording Rules: slo:pcp_darwin_lens_a_availability:bad_min_5m, slo:pcp_darwin_lens_b_intent:bad_min_5m"
        ),
        "targets": {
            "A": ('slo:pcp_darwin_lens_a_availability:bad_min_5m{host=~"$host"}', "Lens A Bad Mins / 5m (Availability & Resilience)"),
            "B": ('slo:pcp_darwin_lens_b_intent:bad_min_5m{host=~"$host"}', "Lens B Bad Mins / 5m (Intent, Coverage & Attribution)"),
        },
    },
    6: {
        "targets": {
            "A": (
                'sort(100 * sum_over_time({__name__=~"sli:pcp_darwin_.*:good_min", host=~"$host"}[28d]) / clamp_min('
                'sum_over_time({__name__=~"sli:pcp_darwin_.*:good_min", host=~"$host"}[28d]) + '
                'sum_over_time({__name__=~"sli:pcp_darwin_.*:bad_min", host=~"$host"}[28d]), 1))',
                None,
            ),
            "B": ('100 * sum_over_time(slo:pcp_darwin_lens_a_availability:unknown_min{host=~"$host"}[28d]) / 40320', None),
        },
    },
    7: {
        "desc": (
            "Subtitle: Overall macOS host resource impact verdict with 30s staleness interlock | Bad direction: Warning (3) or Critical (4); Grey Unknown (0) if stale >30s.\n"
            "PCP Metrics: darwin.pressure.*, mem.pressure.level, thermal.pressure.level, filesys.full"
        ),
        "targets": {
            "A": (
                f"{FRESH} * on(host) (1"
                f" + clamp_max({_WATCH} + on(host) {_WARN} + on(host) {_CRIT}, 1)"
                f" + clamp_max({_WARN} + on(host) {_CRIT}, 1)"
                f" + clamp_max({_CRIT}, 1))",
                "Host Impact Verdict",
            )
        },
    },
    8: {
        "desc": (
            "Subtitle: Is the observability service (pmcd, pmdadarwin, pmdadarwin_proc, darwin_sockets, pmie, pmhost) alive, fresh, and <2% CPU overhead? | Bad direction: Warning/Critical."
        ),
        "targets": {
            "A": (
                f"{FRESH} * on(host) (1 + 3 * (1 - (sli:pcp_darwin_avail_pipeline:good_min{SEL} * on(host) sli:pcp_darwin_avail_freshness:good_min{SEL} * on(host) sli:pcp_darwin_avail_overhead:good_min{SEL})))",
                "Availability Lens (SLI-A1..A3)",
            )
        },
    },
    9: {
        "title": "2C. Is the Intent Lens covering all 6 domains, attribution & pcblist_n sockets?",
        "desc": (
            "Subtitle: Did the system deliver all 6 domains, attribute culprit processes/sockets in the same minute, and carry measured RTT via Domain 154 darwin_sockets? | Bad direction: Warning/Critical."
        ),
        "targets": {
            "A": (
                f"{FRESH} * on(host) (1 + 3 * (1 - (sli:pcp_darwin_intent_coverage:good_min{SEL} * on(host) sli:pcp_darwin_intent_attribution:good_min{SEL} * on(host) sli:pcp_darwin_intent_sockets:good_min{SEL})))",
                "Functional Intent Lens (SLI-B1..B3)",
            )
        },
    },
    10: {
        "content_replace": [
            ("**CPU/IRQ**", "**CPU/Thermal**"),
            (
                "(`mem.util.commit_pct > 92%`, `filesys.full > 90%`, `free_ptes < 5000`)",
                "(`mem.pressure.level >= 4` Jetsam risk, `filesys.full > 90%` APFS container, `vfs.files.count > 80%` of `kern.maxfiles`)",
            ),
            ("Sudden DPC/ISR storm (`CPU-02`)", "Thermal pressure / DVFS clock throttling (`MAC-THERM-01`)"),
        ],
    },
    11: {
        "desc": (
            "Subtitle: MODELLED XNU Memory Pressure derived from mem.pressure.level & VM compressor thrashing (darwin.conf) | Bad direction: higher (Watch >=1% some, Critical >=10% full).\n"
            "PCP Metrics: darwin.pressure.memory.some, darwin.pressure.memory.full, mem.pressure.level"
        ),
        "targets": {
            "A": (_hs("darwin_pressure_memory_some"), "Memory Pressure — some (MODELLED XNU %)"),
            "B": (_hs("darwin_pressure_memory_full"), "Memory Pressure — full (MODELLED XNU %)"),
        },
    },
    12: {
        "title": "3B. Are runnable threads stalling for a CPU or throttled by thermal pressure? (CPU & Thermal Pressure)",
        "desc": (
            "Subtitle: MODELLED XNU CPU stall % (darwin.pressure.cpu.some) and scaled thermal pressure level (Mach has no separate IRQ tick counter) | "
            "Bad direction: higher (Warning >=5%, Critical >=25% CPU some or thermal level >=3).\n"
            "PCP Metrics: darwin.pressure.cpu.some, thermal.pressure.level (Rules: PSI-01, MAC-THERM-01)"
        ),
        "targets": {
            "A": (_hs("darwin_pressure_cpu_some"), "CPU Pressure — some (MODELLED XNU %)"),
            "B": (f"10 * {_hs('thermal_pressure_level')}", "Thermal Pressure Level (x10 scale, 30 = Critical)"),
        },
    },
    13: {
        "desc": (
            "Subtitle: MODELLED IOKit I/O Pressure derived from total_{read,write}_time & retry rates (darwin.conf) | Bad direction: higher (Warning >=10% some, Critical >=40% some or >=20% full).\n"
            "PCP Metrics: darwin.pressure.io.some, darwin.pressure.io.full (Rule: PSI-03)"
        ),
        "targets": {
            "A": (_hs("darwin_pressure_io_some"), "I/O Pressure — some (MODELLED IOKit %)"),
            "B": (_hs("darwin_pressure_io_full"), "I/O Pressure — full (MODELLED IOKit %)"),
        },
    },
    14: {
        "title": "4A.1 Are tasks stalling on VM compressor swapouts or paging? (Events/sec)",
        "desc": (
            "Subtitle: XNU VM compressor fast swapouts (<30s) and swap page-ins per second | Bad direction: higher (Rule MAC-MEM-02).\n"
            "PCP Metrics: mem.compressor.swapouts_under_30s, swap.pagesin"
        ),
        "targets": {
            "A": (f"rate(mem_compressor_swapouts_under_30s{SEL}{RI})", "Compressor Swapouts <30s / sec"),
            "B": (f"rate(swap_pagesin{SEL}{RI})", "Swap Pages In / sec (swap.pagesin)"),
        },
    },
    15: {
        "title": "4A.2 How much RAM is wired or compressed by XNU? (Wired & Compressed % of RAM)",
        "desc": (
            "Subtitle: Non-pageable wired kernel RAM and XNU compressed memory as % of physical RAM | Bad direction: higher.\n"
            "PCP Metrics: mem.util.wired, mem.util.compressed, mem.physmem"
        ),
        "targets": {
            "A": (f"100 * {_hs('mem_util_wired')} / clamp_min({_hs('mem_physmem')}, 1)", "Wired RAM (% of Physical RAM)"),
            "B": (f"100 * {_hs('mem_util_compressed')} / clamp_min({_hs('mem_physmem')}, 1)", "Compressed RAM (% of Physical RAM)"),
        },
    },
    16: {
        "title": "4A.3 Is the XNU VM Compressor thrashing? (Thrashing Events / min)",
        "desc": (
            "Subtitle: Interval delta of mem.compressor.thrashing_detected (any non-zero increase indicates severe Jetsam/thrash pressure) | Bad direction: >0 (Rule MAC-MEM-02).\n"
            "PCP Metrics: mem.compressor.thrashing_detected, mem.pressure.level"
        ),
        "targets": {
            "A": (f"increase(mem_compressor_thrashing_detected{SEL}[1m])", "Compressor Thrashing Events / min"),
        },
        "axis": ("short", None, 1.0, 5.0),
    },
    17: {
        "title": "4A.4 What is XNU's native memory pressure verdict & consumed headroom? (%)",
        "desc": (
            "Subtitle: XNU memory pressure consumed % (100 - mem.pressure.available) and scaled pressure level (x25: 25=Norm, 50=Warn, 100=Crit) | Bad direction: higher (Warn >=50%, Crit >=85%, Rule MAC-MEM-01).\n"
            "PCP Metrics: mem.pressure.level, mem.pressure.available"
        ),
        "targets": {
            "A": (f"100 - {_hs('mem_pressure_available')}", "XNU Memory Pressure Consumed (100 - available %)"),
            "B": (f"25 * {_hs('mem_pressure_level')}", "XNU Memory Pressure Level (x25: 50=Warn, 100=Crit)"),
        },
        "axis": ("percent", 100.0, 50.0, 85.0),
    },
    18: {
        "title": "4B.1 Is macOS thermally throttling CPUs? (Thermal Pressure & System CPU %)",
        "desc": (
            "Subtitle: Scaled XNU thermal pressure (x33.3: 33=Moderate, 67=Heavy/Serious, 100=Critical) and System/Kernel CPU % (Mach folds IRQ time into sys) | Bad direction: higher (>=67% thermal or high sys, Rule MAC-THERM-01).\n"
            "PCP Metrics: thermal.pressure.level, kernel.all.cpu.sys"
        ),
        "targets": {
            "A": (f"33.333 * {_hs('thermal_pressure_level')}", "Thermal Pressure Level (x33.3: 67=Heavy, 100=Crit)"),
            "B": (_cpu_pct("kernel_all_cpu_sys"), "System / Kernel CPU % (includes Mach IRQ)"),
        },
        "axis": ("percent", 100.0, 50.0, 85.0),
    },
    19: {
        "title": "4B.2 Is a single logical core pinned? (Top CPUs User+Sys % vs Median)",
        "desc": (
            "Subtitle: Per-core total busy % (user + sys) for hottest logical cores vs median core | Bad direction: any single core >=90% sustained.\n"
            "PCP Metrics: kernel.percpu.cpu.user, kernel.percpu.cpu.sys"
        ),
        "targets": {
            "A": (
                f"topk(8, (rate(kernel_percpu_cpu_user{SEL}{RI}) + rate(kernel_percpu_cpu_sys{SEL}{RI})) / 10)",
                "CPU {{instname}} (user + sys %)",
            ),
            "B": (
                f"quantile by(host) (0.50, (rate(kernel_percpu_cpu_user{SEL}{RI}) + rate(kernel_percpu_cpu_sys{SEL}{RI})) / 10)",
                "Median CPU (P50 user + sys %)",
            ),
        },
        "axis": ("percent", 100.0, 80.0, 90.0),
    },
    20: {
        "desc": (
            "Subtitle: Runnable threads divided by logical CPUs + 1m load per CPU | Bad direction: higher (Warning >=1.0/CPU, Critical >=2.0/CPU, Rule CPU-05).\n"
            "PCP Metrics: proc.runq.runnable, hinv.ncpu, kernel.all.load"
        ),
        "targets": {
            "A": (f"{_hs('proc_runq_runnable')} / clamp_min({_hs('hinv_ncpu')}, 1)", "Runnable Threads / Logical CPU (proc.runq.runnable / ncpu)"),
            "B": (
                f'max by(host) (kernel_all_load{{{H}, instname="1 minute"}}) / clamp_min({_hs("hinv_ncpu")}, 1)',
                "1m Load Average / Logical CPU",
            ),
        },
    },
    21: {
        "title": "4B.4 How busy is host CPU capacity across user, nice, and system modes?",
        "desc": (
            "Subtitle: User+nice vs system CPU share (Apple Silicon dynamic DVFS frequency is reflected via thermal.pressure.level above) | Bad direction: sustained saturation with runq > 2/core.\n"
            "PCP Metrics: kernel.all.cpu.user, kernel.all.cpu.sys"
        ),
        "targets": {
            "A": (_cpu_pct("kernel_all_cpu_user"), "User CPU %"),
            "B": (_cpu_pct("kernel_all_cpu_sys"), "System CPU %"),
            "C": None,
        },
        "axis": ("percent", 100.0, 80.0, 95.0),
    },
    22: {
        "desc": (
            "Subtitle: Separate Read mode — counter-derived mean read completion latency from IOKit total_read_time (darwin.conf; explicitly labelled 'mean' per Guide p.5) | "
            "Bad direction: higher (Warning >=15ms, Critical >=35ms).\n"
            "PCP Metrics: darwin.disk.all.r_await (ms), darwin.disk.dev.await (ms)"
        ),
        "targets": {
            "A": (_hs("darwin_disk_all_r_await"), "Host Read Latency (counter mean ms)"),
            "B": (f"quantile by(host) (0.99, darwin_disk_dev_await{SEL})", "Per-Device Await P99 (Tail ms)"),
            "C": (f"darwin_disk_dev_await{SEL}", "Disk {{instname}} Mean Await (ms)"),
        },
    },
    23: {
        "desc": (
            "Subtitle: Separate Write mode — counter-derived mean write completion latency from IOKit total_write_time (darwin.conf; explicitly labelled 'mean' per Guide p.5) | "
            "Bad direction: higher (Warning >=15ms, Critical >=35ms).\n"
            "PCP Metrics: darwin.disk.all.w_await (ms), darwin.disk.all.await (ms)"
        ),
        "targets": {
            "A": (_hs("darwin_disk_all_w_await"), "Host Write Latency (counter mean ms)"),
            "B": (_hs("darwin_disk_all_await"), "Host Combined Read+Write Mean Await (ms)"),
            "C": (f"darwin_disk_dev_await{SEL}", "Disk {{instname}} Mean Await (ms)"),
        },
    },
    24: {
        "title": "4C.3 Are IOKit storage request queues backing up? (Per-Device Mean Queue Depth)",
        "desc": (
            "Subtitle: Little's Law mean in-flight queue depth derived from IOKit total_{read,write}_time (darwin.disk.dev.avg_qlen) | Bad direction: higher (Warning >=2, Critical >4 sustained).\n"
            "PCP Metrics: darwin.disk.dev.avg_qlen"
        ),
        "targets": {"A": (f"darwin_disk_dev_avg_qlen{SEL}", "Disk {{instname}} Mean Queue Depth")},
    },
    25: {
        "title": "4C.4 What is total IOKit disk throughput? (Read & Write IOPS)",
        "desc": (
            "Subtitle: Total read and write I/O operations per second across macOS storage devices (context for latency floor >=10 IOPS in SLI-A6) | Bad direction: context / saturation.\n"
            "PCP Metrics: disk.all.read, disk.all.write"
        ),
        "targets": {
            "A": (f"rate(disk_all_read{SEL}{RI})", "Read IOPS (disk.all.read)"),
            "B": (f"rate(disk_all_write{SEL}{RI})", "Write IOPS (disk.all.write)"),
            "C": None,
        },
        "axis": ("iops", None, 2000.0, 10000.0),
    },
    26: {
        "desc": (
            "Subtitle: P50 (median) and P99 (tail) per-socket smoothed RTT across connected sockets (RTT > 0) from Domain 154 darwin_sockets (pcblist_n) | "
            "Bad direction: higher (Warning >=100ms, Critical >250ms, Rule SCK-01).\n"
            "PCP Metrics: network.persocket.round_trip.rtt (darwin_sockets)"
        ),
        "targets": {
            "A": (f"quantile by(host) (0.50, network_persocket_round_trip_rtt{SEL} > 0)", "P50 Socket RTT (Typical Peer)"),
            "B": (f"quantile by(host) (0.99, network_persocket_round_trip_rtt{SEL} > 0)", "P99 Socket RTT (Tail Peer)"),
            "C": (f"max by(host) (network_persocket_round_trip_rtt{SEL})", "Max Single-Socket RTT"),
        },
    },
    27: {
        "desc": (
            "Subtitle: Rate of network.tcp.retranssegs / network.tcp.outsegs as % (may be gated when net.inet.tcp.disable_access_to_stats=1; check darwin_sockets backoff below) | "
            "Bad direction: higher (Warning >=0.5%, Critical >2% when outsegs >50/s, Rule NET-03).\n"
            "PCP Metrics: network.tcp.retranssegs, network.tcp.outsegs"
        ),
        "targets": {
            "A": (
                f"100 * rate(network_tcp_retranssegs{SEL}{RI}) / clamp_min(rate(network_tcp_outsegs{SEL}{RI}), 1)",
                "Host TCP Retransmit Ratio (%)",
            ),
            "B": None,
        },
        "axis": ("percent", 10.0, 0.5, 2.0),
    },
    28: {
        "title": "4D.3 Are TCP connections failing, resetting, or stuck in retransmit backoff?",
        "desc": (
            "Subtitle: TCP attempt fails + established resets per second (NET-04) and darwin_sockets pcblist_n sockets with active retransmit backoff (t_rxtshift > 0) | "
            "Bad direction: higher (Warning >=5/s, Critical >25/s or any socket backoff > 0).\n"
            "PCP Metrics: network.tcp.attemptfails, network.tcp.estabresets, network.persocket.backoff"
        ),
        "targets": {
            "B": (
                f"count by(host) (network_persocket_backoff{SEL} > 0) {REPORTING_ZERO}",
                "Sockets in Active Retransmit Backoff (pcblist_n)",
            ),
        },
    },
    30: {
        "title": "5A. Is RAM + XNU swap running out? (VM Backing & Swap Used %)",
        "desc": (
            "Subtitle: (Active/Wired/Compressed RAM + Swap Used) / (RAM + Swap Length), and swap utilization % | Bad direction: higher (Warning >=85%, Critical >=92%, Rule MAC-MEM-01).\n"
            "PCP Metrics: mem.physmem, mem.util.{free,inactive}, swap.{used,length}"
        ),
        "targets": {
            "A": (BACKING_PCT, "Memory + Swap Backing Pressure (%)"),
            "B": (
                f"100 * {_hs('swap_used')} / clamp_min({_hs('swap_length')}, 1)",
                "Swap Used (% of Swap Length)",
            ),
        },
    },
    31: {
        "title": "5B. Are APFS / local filesystems running out of space? (Capacity Used %)",
        "desc": (
            "Subtitle: Percentage of capacity used on each APFS / local filesystem (pseudo-mounts and Time Machine snapshots excluded) | Bad direction: higher (Warning >=80%, Critical >=90%, Rule FS-01).\n"
            "PCP Metrics: filesys.full, filesys.avail, filesys.capacity"
        ),
        "targets": {
            "A": (
                f'filesys_full{{{H}, instname=~"^/dev/disk.*"}}',
                "Filesystem {{instname}} Used (%)",
            )
        },
    },
    32: {
        "title": "5C. Are open file descriptors approaching kern.maxfiles?",
        "desc": (
            "Subtitle: System-wide open file descriptors as % of kern.maxfiles (MAC-FD-01) | Bad direction: higher (>=80% Warn, >=90% Crit).\n"
            "PCP Metrics: vfs.files.count, vfs.files.max"
        ),
        "targets": {
            "A": (f"100 * {_hs('vfs_files_count')} / ({_hs('vfs_files_max')} > 0)", "Open Files (% of kern.maxfiles, MAC-FD-01)"),
            "B": None,
            "C": None,
        },
        "axis": ("percent", 100.0, 80.0, 90.0),
    },
    33: {
        "title": "5D. Are CLOSE-WAIT socket leaks or Ephemeral Port exhaustion accumulating?",
        "desc": (
            "Subtitle: Count of TCP connections in CLOSE-WAIT (threshold 50, Rule SCK-04) and active TCP connections as % of macOS default 16,384 ephemeral ports (49152..65535) | Bad direction: higher.\n"
            "PCP Metrics: network.tcpconn.*"
        ),
        "targets": {
            "A": (f"network_tcpconn_close_wait{SEL}", "CLOSE-WAIT Sockets (Count, SCK-04 >50)"),
            "B": (
                "100 * ("
                + " + ".join(
                    _hs(f"network_tcpconn_{s}")
                    for s in ("established", "syn_sent", "syn_recv", "fin_wait1", "fin_wait2", "time_wait", "close_wait", "last_ack", "closing")
                )
                + ") / 16384",
                "Active TCP Connections (% of 16,384 Ephemeral Ports)",
            ),
        },
    },
    34: {
        "title": "6A. Which macOS processes are driving CPU time and page faults? (Top 10)",
        "desc": (
            "Subtitle: Top 10 processes by CPU % of host (explicit nanosecond scaling: rate / 1e7 / ncpu for pmdadarwin_proc!) and page fault rate | Delivers Intent SLI-B2.\n"
            "PCP Metrics: proc.psinfo.{utime,stime,maj_flt,minflt} (nanosecond counters)"
        ),
        "targets": {
            "A": (
                f"topk(10, (rate(proc_psinfo_utime{SEL}{RI}) + rate(proc_psinfo_stime{SEL}{RI})) / 1e7 / on(host) group_left {_hs('hinv_ncpu')})",
                None,
            ),
            "B": (f"topk(10, rate(proc_psinfo_maj_flt{SEL}{RI}) + rate(proc_psinfo_minflt{SEL}{RI}))", None),
        },
    },
    35: {
        "title": "6B. Which macOS processes are driving resident memory (RSS) and disk I/O? (Top 10)",
        "desc": (
            "Subtitle: Top 10 processes by resident set size and read+write I/O throughput (pmdadarwin_proc) | Delivers Intent SLI-B2.\n"
            "PCP Metrics: proc.memory.rss (Kbyte), proc.io.{read_bytes,write_bytes}"
        ),
        "targets": {
            "A": (f"topk(10, proc_memory_rss{SEL} * 1024)", None),
            "B": (f"topk(10, rate(proc_io_read_bytes{SEL}{RI}) + rate(proc_io_write_bytes{SEL}{RI}))", None),
        },
    },
    36: {
        "title": "6C. Which TCP sockets have the highest RTT or Send-Q? (Top 10 Worst Sockets)",
        "desc": (
            "Subtitle: Per-socket TCP endpoints from Domain 154 darwin_sockets (pcblist_n) with owning PID, smoothed RTT (ms), Send-Q bytes, and retransmit backoff | Delivers Intent SLI-B2 & SLI-B3.\n"
            "PCP Metrics: network.persocket.{src,dst,state,pid,round_trip.rtt,sendq,backoff}"
        ),
        "targets": {
            "A": (f"topk(10, network_persocket_round_trip_rtt{SEL})", None),
            "B": (f"topk(10, network_persocket_sendq{SEL})", None),
        },
    },
    37: {
        "title": "7. Did darwin.pmie alerts fire? (Event Rate)",
        "desc": (
            "Subtitle: Rate of fired darwin.pmie rule evaluations (a gap = missing telemetry; no zero-fill) | Bad direction: higher.\n"
            "PCP Metrics: pmcd.pmie.eval.true (Rule EVT-01)"
        ),
        "targets": {
            "A": (f"rate(pmcd_pmie_eval_true{SEL}{RI})", "Fired darwin.pmie Alert Evaluations / sec"),
            "B": None,
            "C": None,
            "D": None,
        },
    },
    39: {
        "title": "8A. How is Host CPU time split across User, System, and Total %? (Context)",
        "desc": (
            "Subtitle: Elastic CPU utilization (context only — high CPU with low CPU pressure is healthy work) | Bad direction: context only.\n"
            "PCP Metrics: kernel.all.cpu.{user,nice,sys} (millisecond counters)"
        ),
        "targets": {
            "A": (
                f"({_cpu_pct('kernel_all_cpu_user')}) + ({_cpu_pct('kernel_all_cpu_nice')}) + ({_cpu_pct('kernel_all_cpu_sys')})",
                "Total CPU Busy %",
            ),
            "B": (
                f"({_cpu_pct('kernel_all_cpu_user')}) + ({_cpu_pct('kernel_all_cpu_nice')})",
                "User Mode CPU % (incl. nice)",
            ),
            "C": (
                f"{_cpu_pct('kernel_all_cpu_sys')}",
                "System / Kernel CPU %",
            ),
        },
    },
    40: {
        "title": "8B. How is Physical Memory split across Active, Wired, Compressed, and Free? (Context)",
        "desc": (
            "Subtitle: Elastic XNU RAM allocation (active, wired, compressed, free+inactive) | Bad direction: context only.\n"
            "PCP Metrics: mem.util.{active,wired,compressed,free,inactive}"
        ),
        "targets": {
            "A": (f"{_hs('mem_util_active')} * 1024", "Active RAM (mem.util.active)"),
            "B": (f"({_hs('mem_util_wired')} + {_hs('mem_util_compressed')}) * 1024", "Wired + Compressed RAM"),
            "C": (f"({_hs('mem_util_free')} + {_hs('mem_util_inactive')}) * 1024", "Free + Inactive Reclaimable RAM"),
        },
    },
    42: {
        "desc": (
            "Subtitle: Physical en* NIC byte throughput (virtual utun/awdl/llw/bridge interfaces excluded) — demand normaliser for the retransmit ratio | Bad direction: context only.\n"
            "PCP Metrics: network.interface.in.bytes, network.interface.out.bytes"
        ),
        "targets": {
            "A": (f"sum by(host) (rate(network_interface_in_bytes{{{H}, {DARWIN_PHYSICAL_NICS}}}{RI}))", "NIC RX Throughput (B/s)"),
            "B": (f"sum by(host) (rate(network_interface_out_bytes{{{H}, {DARWIN_PHYSICAL_NICS}}}{RI}))", "NIC TX Throughput (B/s)"),
        },
    },
}

#: Windows/Linux-only metric names and label conventions that must not survive into the macOS dashboard.
NON_DARWIN_METRICS = re.compile(
    r"mem_windows_|kernel_windows_|pmda_elevated|eventlog_|service_state|process_(psinfo|memory|io)_|"
    r"_cpu_util_|_cpu_dpc|throttle_pct|split_io|queue_len|tcp6_|pcp_win_|pcp_linux_|"
    r"mem_util_commit_pct|mem_pool_|mem_page_reads|kernel_num_threads|"
    r"mem_util_slabUnreclaimable|mem_vmstat_|systemd_journal|"
    r"_pressure_\w+_pct\b|\binstance=|\{\{instance\}\}"
)

#: Windows-only vocabulary that must not appear in macOS titles, descriptions, legends or text.
WINDOWS_ONLY_TERMS = re.compile(
    r"Windows|WINDOWS|windows\.pmie|\bNT\b|Win32|\bDPC\b|\bISR\b|Commit Charge|Commit Limit|Nonpaged|Non-Paged|"
    r"Paged Pool|Standby|Executive|250k|NTFS|ReFS|ESTATS|RFC 4898|VirtualAlloc|[Pp]agefile|LowMemory|Event Log"
)


def _walk_panels(panels: List[Dict[str, Any]]) -> Iterator[Dict[str, Any]]:
    for panel in panels:
        yield panel
        yield from _walk_panels(panel.get("panels", []))


def _set_description(panel: Dict[str, Any], text: str) -> None:
    head, sep, runbook = panel["description"].partition("\n\nRunbook:")
    assert sep, f"panel {panel['id']} description has no Runbook suffix to preserve"
    panel["description"] = f"{text}{sep}{runbook}"


def _set_targets(panel: Dict[str, Any], targets: Dict[str, Optional[Target]]) -> None:
    by_ref = {t["refId"]: t for t in panel["targets"]}
    for ref, value in targets.items():
        if ref not in by_ref:
            raise KeyError(f"panel {panel['id']} has no target refId {ref!r}")
        if value is None:
            panel["targets"].remove(by_ref[ref])
            continue
        expr, legend = value
        by_ref[ref]["expr"] = expr
        if legend is not None:
            by_ref[ref]["legendFormat"] = legend


def _set_axis(panel: Dict[str, Any], unit: str, y_max: Optional[float], warn: float, crit: float) -> None:
    defaults = panel["fieldConfig"]["defaults"]
    defaults["unit"] = unit
    defaults["custom"]["axisLabel"] = unit
    if y_max is None:
        defaults.pop("max", None)
    else:
        defaults["max"] = y_max
    steps = defaults["thresholds"]["steps"]
    assert len(steps) == 3, f"panel {panel['id']} expected neutral/warn/crit threshold steps"
    steps[1]["value"] = warn
    steps[2]["value"] = crit


def _set_mapping_text(panel: Dict[str, Any], texts: Dict[str, str]) -> None:
    found = set()
    for mapping in panel["fieldConfig"]["defaults"]["mappings"]:
        for value, option in mapping["options"].items():
            if value in texts:
                option["text"] = texts[value]
                found.add(value)
    missing = set(texts) - found
    assert not missing, f"panel {panel['id']} has no value mappings for {sorted(missing)}"


def _replace_content(panel: Dict[str, Any], pairs: List[Tuple[str, str]]) -> None:
    content = panel["options"]["content"]
    for old, new in pairs:
        assert content.count(old) == 1, f"panel {panel['id']} content does not contain {old!r} exactly once"
        content = content.replace(old, new)
    panel["options"]["content"] = content


def build_darwin_dashboard(windows_dashboard: Dict[str, Any]) -> Dict[str, Any]:
    """Return the macOS (Darwin) dashboard derived from the Windows one (leaving Windows untouched)."""
    dash = copy.deepcopy(windows_dashboard)
    panels = {p["id"]: p for p in _walk_panels(dash["panels"])}
    for panel_id, override in PANEL_OVERRIDES.items():
        panel = panels[panel_id]
        if "title" in override:
            panel["title"] = override["title"]
        if "desc" in override:
            _set_description(panel, override["desc"])
        if "targets" in override:
            _set_targets(panel, override["targets"])
        if "axis" in override:
            _set_axis(panel, *override["axis"])
        if "mappings_text" in override:
            _set_mapping_text(panel, override["mappings_text"])
        if "content_replace" in override:
            _replace_content(panel, override["content_replace"])

    dash["title"] = "PCP macOS Host & Per-Socket Health (Good-Minute SLOs & Impact-First Triage)"
    dash["description"] = (
        "Human-Centered macOS (Darwin) Host & Per-Socket Health Dashboard built to Lachlan Ness's "
        "'Host and Platform Health Dashboards: Design and Layout Guide' (Nov 2026). "
        "Sources: pmdadarwin (Domain 78), pmdadarwin_proc (Domain 3), darwin.conf (Domain 511), "
        "and optional darwin_sockets (Domain 154 via pcblist_n)."
    )
    dash["uid"] = "pcp-darwin-health-slo"
    dash["tags"] = ["pcp", "macos", "darwin", "darwin_sockets", "pmhost", "slo", "sli", "human-centered-design"]
    for annotation in dash.get("annotations", {}).get("list", []):
        if annotation.get("name") == "windows.pmie Rule Fired":
            annotation["name"] = "darwin.pmie Rule Fired"
        if isinstance(annotation.get("titleFormat"), str) and "windows.pmie" in annotation["titleFormat"]:
            annotation["titleFormat"] = annotation["titleFormat"].replace("windows.pmie", "darwin.pmie")
    for variable in dash.get("templating", {}).get("list", []):
        if variable.get("label") == "Windows Host":
            variable["label"] = "macOS Host"
        query = variable.get("query")
        if isinstance(query, dict) and "query" in query:
            query["query"] = query["query"].replace("pcp_win_", "pcp_darwin_")
        if isinstance(variable.get("definition"), str):
            variable["definition"] = variable["definition"].replace("pcp_win_", "pcp_darwin_")
    for link in dash.get("links", []):
        if "tooltip" in link:
            link["tooltip"] = link["tooltip"].replace("Windows Host", "macOS Host")
    return dash


def _visible_strings(dash: Dict[str, Any]) -> Iterator[Tuple[str, str]]:
    yield "dashboard.title", dash["title"]
    yield "dashboard.description", dash.get("description") or ""
    for panel in _walk_panels(dash["panels"]):
        pid = panel.get("id")
        yield f"{pid}.title", panel.get("title", "")
        yield f"{pid}.description", panel.get("description", "")
        if panel["type"] == "text":
            yield f"{pid}.content", panel["options"]["content"]
        for target in panel.get("targets", []):
            if target.get("legendFormat"):
                yield f"{pid}.{target['refId']}.legend", target["legendFormat"]
        for mapping in panel.get("fieldConfig", {}).get("defaults", {}).get("mappings", []):
            for option in mapping.get("options", {}).values():
                yield f"{pid}.mapping", option.get("text", "")
    for annotation in dash.get("annotations", {}).get("list", []):
        yield "annotation", annotation.get("name", "")
        yield "annotation.titleFormat", annotation.get("titleFormat") or ""
    for variable in dash.get("templating", {}).get("list", []):
        yield f"variable {variable.get('name')}.label", variable.get("label") or ""
        yield f"variable {variable.get('name')}.description", variable.get("description") or ""
    for link in dash.get("links", []):
        yield "link", f"{link.get('title', '')} {link.get('tooltip', '')}"


def iter_exprs(dash: Dict[str, Any]) -> Iterator[Tuple[str, str]]:
    """Yield (location, PromQL) for every panel target, annotation and templating query."""
    for panel in _walk_panels(dash["panels"]):
        for target in panel.get("targets", []):
            yield f"panel {panel.get('id')} {target.get('refId')}", target.get("expr", "")
    for annotation in dash.get("annotations", {}).get("list", []):
        if annotation.get("expr"):
            yield f"annotation {annotation.get('name')}", annotation["expr"]
    for variable in dash.get("templating", {}).get("list", []):
        query = variable.get("query")
        if isinstance(query, dict) and query.get("query"):
            yield f"variable {variable.get('name')}", query["query"]


def lint_darwin_dashboard(dash: Dict[str, Any]) -> None:
    """Reject any Windows/Linux-only metric, label convention, or Windows vocabulary in the macOS dashboard."""
    exprs = list(iter_exprs(dash))
    assert exprs, "macOS dashboard has no queries to check"
    metric_leaks = [(loc, m.group(0)) for loc, expr in exprs for m in NON_DARWIN_METRICS.finditer(expr)]
    assert not metric_leaks, f"Non-Darwin metrics/labels in the macOS dashboard: {metric_leaks}"
    vocab_leaks = [(loc, m.group(0)) for loc, text in _visible_strings(dash) for m in WINDOWS_ONLY_TERMS.finditer(text)]
    assert not vocab_leaks, f"Windows vocabulary in the macOS dashboard: {vocab_leaks}"
    # Verify explicit nanosecond scaling on proc_psinfo_{utime,stime} (never / 10 or / 1000!)
    p34 = next(p for p in _walk_panels(dash["panels"]) if p.get("id") == 34)
    p34_a = next(t["expr"] for t in p34["targets"] if t["refId"] == "A")
    assert "/ 1e7" in p34_a, f"Panel 34A must scale nanosecond proc_psinfo_{{utime,stime}} by / 1e7, got: {p34_a}"
