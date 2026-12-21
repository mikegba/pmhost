"""
Linux variant of the PCP host & per-socket health dashboard.

``build_linux_dashboard(windows_dashboard)`` deep-copies the dashboard built by
``generate_dashboard.build_dashboard()`` and applies the per-panel overrides below, so the
two share one layout, panel set and design-rule lint, while every Windows-only source is
replaced by its Linux counterpart. The Windows dashboard itself is never modified.

Sources: pmdalinux (kernel/mem/disk/filesys/network/vfs/hinv), pmdaproc (proc.*),
pmdasockets (network.persocket.*), pmdasystemd (systemd.journal.*) and pmcd/pmie,
exported through pmproxy's /metrics. Units verified against pmproxy on Linux 6.6:

- ``kernel.all.pressure.*.total`` are MICROsecond counters: % of wall time = rate / 1e4.
- ``kernel.{all,percpu}.cpu.*`` are millisecond counters: % of one CPU = rate / 10.
- pmproxy names instances with the ``instname`` label (Prometheus reserves ``instance``
  for the scrape target), so legends and selectors use ``instname``.

Counts whose normal value is zero use ``or on(host) (0 * hinv_ncpu{...})``: a real 0 only
for hosts that are reporting, never a label-less ``vector(0)`` that hides missing telemetry.

Applying an override fails fast (``KeyError``/``AssertionError``) if its panel id or
target refId no longer exists, so a change to the Windows layout cannot silently leave a
Linux panel half-converted; ``lint_linux_dashboard`` then rejects any Windows-only metric
or vocabulary left in the result.
"""

from __future__ import annotations

import copy
import re
from typing import Any, Dict, Iterator, List, Optional, Tuple

H = 'host=~"$host"'
SEL = "{" + H + "}"
RI = "[$__rate_interval]"
NCPU = f"hinv_ncpu{SEL}"
VIRTUAL_NICS = 'instname!~"lo|veth.*|docker.*|br-.*|virbr.*"'
REPORTING_ZERO = f"or on(host) (0 * max by(host) ({NCPU}))"


def _hs(metric: str) -> str:
    """One value per host for a per-host scalar metric, so binary operations between
    different metrics match on ``host`` alone (their other labels, e.g. instname or
    device_type, differ and would otherwise prevent a match)."""
    return f"max by(host) ({metric}{SEL})"


def _cpu_pct(metric: str) -> str:
    """Host-wide % of total CPU capacity from a kernel.all.cpu.* millisecond counter."""
    return f"max by(host) (rate({metric}{SEL}{RI})) / 10 / on(host) {_hs('hinv_ncpu')}"


def _psi_pct(resource: str, kind: str) -> str:
    """% of wall time stalled from a kernel.all.pressure.*.total microsecond counter."""
    return f"max by(host) (rate(kernel_all_pressure_{resource}_{kind}_total{SEL}{RI})) / 1e4"


BACKING_PCT = (
    f"100 * (({_hs('mem_physmem')} - {_hs('mem_util_available')}) + ({_hs('mem_util_swapTotal')} - {_hs('mem_util_swapFree')}))"
    f" / clamp_min({_hs('mem_physmem')} + {_hs('mem_util_swapTotal')}, 1)"
)
# irq.full PSI where the kernel provides it; the irq+softirq CPU share only for hosts without it.
IRQ_PCT = f"(({_psi_pct('irq', 'full')}) or on(host) ({_cpu_pct('kernel_all_cpu_intr')}))"
FRESH = f"(time() - max by(host) (timestamp(kernel_all_uptime{SEL})) <= bool 30)"

# Host verdict tiers (panel 7): each is 1 when any of its signals is over threshold.
_WATCH = f"clamp_max(({_psi_pct('cpu', 'some')} > bool 10) + on(host) (({BACKING_PCT}) > bool 80), 1)"
_WARN = (
    f"clamp_max(({_psi_pct('cpu', 'some')} > bool 25) + on(host) ({_psi_pct('io', 'some')} > bool 40)"
    f" + on(host) (({BACKING_PCT}) > bool 85), 1)"
)
_CRIT = (
    f"clamp_max(({_psi_pct('memory', 'full')} > bool 10) + on(host) (({BACKING_PCT}) >= bool 92)"
    f" + on(host) (max by(host) (filesys_full{SEL}) >= bool 90), 1)"
)

Target = Tuple[str, str]  # (expr, legendFormat)

# ---------------------------------------------------------------------------
# Per-panel overrides. Keys: title, desc (replaces the text before "\n\nRunbook:"),
# targets {refId: (expr, legend) | None to drop}, add_targets {new refId: (expr, legend)},
# axis (unit, y_max, warn, crit),
# mappings_text {value: text}, content_replace [(old, new)].
# ---------------------------------------------------------------------------
PANEL_OVERRIDES: Dict[int, Dict[str, Any]] = {
    1: {
        "content_replace": [
            (
                "### Windows Host & Per-Socket Health Dashboard (`pmda_windows` Domain 90 + `pmda_sockets` Domain 154 • 4K 16:9 Widescreen Layout)",
                "### Linux Host & Per-Socket Health Dashboard (`pmdalinux` Domain 60 + `pmdaproc` + `pmdasockets` • 4K 16:9 Widescreen Layout)",
            )
        ],
    },
    2: {
        "title": "Is telemetry fresh, per-socket enabled, and reporting N of M hosts? (Coverage & Freshness)",
        "desc": (
            "Subtitle: Telemetry freshness (<=30s), PSI availability, and whether per-socket tcp_info data (pmdasockets) is present | "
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
            "1": "REPORTING 1/1 · HOST-WIDE ONLY (pmdasockets not installed)",
            "2": "REPORTING 1/1 · FULL (PSI + per-socket tcp_info)",
        },
    },
    3: {
        "desc": (
            "Subtitle: Good minutes as a % of judged minutes over rolling 28d (40,320m), shown over 90d at 4h step | Bad direction: Below 99.5% dashed objective line.\n"
            "Lens A (Availability & Resilience): Pipeline + Host Compute/Mem/Disk + Per-Socket Transport (`slo:pcp_linux_lens_a_availability:compliance_28d_pct`).\n"
            "Lens B (Functional Intent & Value): 6-Domain Completeness + Same-Minute Process/Socket Attribution + tcp_info Fidelity (`slo:pcp_linux_lens_b_intent:compliance_28d_pct`).\n"
            "Note: Fixed y-axis 98.5%..100% (documented exception to zero-based axis rule so 99.5% objective is clearly visible)."
        ),
        "targets": {
            "A": ("slo:pcp_linux_lens_a_availability:compliance_28d_pct{host=~\"$host\"}", "Lens A — Availability & Resilience (% Good Mins)"),
            "B": ("slo:pcp_linux_lens_b_intent:compliance_28d_pct{host=~\"$host\"}", "Lens B — Functional Intent & Attribution (% Good Mins)"),
        },
    },
    4: {
        "desc": (
            "Subtitle: Remaining error budget in integer minutes (201m allowed at 99.5% over 40,320m; recovers as bad minutes age past 28d) | Bad direction: <= 0 minutes.\n"
            "PCP Recording Rules: slo:pcp_linux_lens_a_availability:budget_remaining_28d_min, slo:pcp_linux_lens_b_intent:budget_remaining_28d_min"
        ),
        "targets": {
            "A": ("slo:pcp_linux_lens_a_availability:budget_remaining_28d_min{host=~\"$host\"}", "Lens A Budget Left (min / 201m)"),
            "B": ("slo:pcp_linux_lens_b_intent:budget_remaining_28d_min{host=~\"$host\"}", "Lens B Intent Budget Left (min / 201m)"),
        },
    },
    5: {
        "desc": (
            "Subtitle: Count of bad minutes per 5m bucket over the active incident window, aligned with impact graphs below | Bad direction: higher (>=1 bad min in 5m + >=4 in 1h pages Fast Burn).\n"
            "PCP Recording Rules: slo:pcp_linux_lens_a_availability:bad_min_5m, slo:pcp_linux_lens_b_intent:bad_min_5m"
        ),
        "targets": {
            "A": ("slo:pcp_linux_lens_a_availability:bad_min_5m{host=~\"$host\"}", "Lens A Bad Mins / 5m (Availability & Resilience)"),
            "B": ("slo:pcp_linux_lens_b_intent:bad_min_5m{host=~\"$host\"}", "Lens B Bad Mins / 5m (Intent, Coverage & Attribution)"),
        },
    },
    6: {
        "targets": {
            "A": (
                'sort(100 * sum_over_time({__name__=~"sli:pcp_linux_.*:good_min", host=~"$host"}[28d]) / clamp_min('
                'sum_over_time({__name__=~"sli:pcp_linux_.*:good_min", host=~"$host"}[28d]) + '
                'sum_over_time({__name__=~"sli:pcp_linux_.*:bad_min", host=~"$host"}[28d]), 1))',
                None,
            ),
            "B": ("100 * sum_over_time(slo:pcp_linux_lens_a_availability:unknown_min{host=~\"$host\"}[28d]) / 40320", None),
        },
    },
    7: {
        "desc": (
            "Subtitle: Overall host resource impact verdict with 30s staleness interlock | Bad direction: Warning (3) or Critical (4); Grey Unknown (0) if stale >30s.\n"
            "PCP Metrics: kernel.all.pressure.{cpu,memory,io}.*.total, mem.util.available, mem.util.swap{Total,Free}, filesys.full"
        ),
        "targets": {
            # Highest tier wins: 1 + [any watch/warn/crit] + [any warn/crit] + [any crit], so a
            # critical signal alone reads 4 (a plain sum of tiers would need all three at once).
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
            "Subtitle: Is the observability service (pmcd, pmdalinux, pmdaproc, pmdasockets, pmie, pmhost) alive, fresh, and <2% CPU overhead? | Bad direction: Warning/Critical."
        ),
        "targets": {
            "A": (
                f"{FRESH} * on(host) (1 + 3 * (1 - (sli:pcp_linux_avail_pipeline:good_min{SEL} * on(host) sli:pcp_linux_avail_freshness:good_min{SEL} * on(host) sli:pcp_linux_avail_overhead:good_min{SEL})))",
                "Availability Lens (SLI-A1..A3)",
            )
        },
    },
    9: {
        "title": "2C. Is the Intent Lens covering all 6 domains, attribution & tcp_info?",
        "desc": (
            "Subtitle: Did the system deliver all 6 domains, attribute culprit processes/sockets in the same minute, and carry a measured RTT on established sockets? | Bad direction: Warning/Critical."
        ),
        "targets": {
            "A": (
                f"{FRESH} * on(host) (1 + 3 * (1 - (sli:pcp_linux_intent_coverage:good_min{SEL} * on(host) sli:pcp_linux_intent_attribution:good_min{SEL} * on(host) sli:pcp_linux_intent_tcpinfo:good_min{SEL})))",
                "Functional Intent Lens (SLI-B1..B3)",
            )
        },
    },
    10: {
        "content_replace": [
            (
                "(`mem.util.commit_pct > 92%`, `filesys.full > 90%`, `free_ptes < 5000`)",
                "(memory backing pressure `> 92%` of RAM+swap, `filesys.full > 90%`, `vfs.files.count > 80%` of max)",
            ),
            ("Sudden DPC/ISR storm (`CPU-02`)", "Sudden softirq/hardirq storm (`CPU-02`)"),
        ],
    },
    11: {
        "desc": (
            "Subtitle: Rate of kernel.all.pressure.memory.{some,full}.total as % of wall time | Bad direction: higher (Watch >=1% some, Critical >=10% some or any non-zero full).\n"
            "PCP Metrics: kernel.all.pressure.memory.some.total, kernel.all.pressure.memory.full.total (microsecond counters: % = rate / 1e4)"
        ),
        "targets": {
            "A": (_psi_pct("memory", "some"), "Memory Pressure — some (% wall time stalled)"),
            "B": (_psi_pct("memory", "full"), "Memory Pressure — full (% wall time all tasks thrashing)"),
        },
    },
    12: {
        "title": "3B. Are runnable tasks stalling for a CPU or preempted by IRQ handling? (CPU & IRQ Pressure %)",
        "desc": (
            "Subtitle: Rate of kernel.all.pressure.cpu.some.total and kernel.all.pressure.irq.full.total as % of wall time (irq+softirq share of CPU where /proc/pressure/irq is absent) | "
            "Bad direction: higher (Warning >=5%, Critical >=25% CPU some or >=15% IRQ full).\n"
            "PCP Metrics: kernel.all.pressure.cpu.some.total, kernel.all.pressure.irq.full.total, kernel.all.cpu.intr (Rules: PSI-01, PSI-04)"
        ),
        "targets": {
            "A": (_psi_pct("cpu", "some"), "CPU Pressure — some (% wall time runnable tasks delayed)"),
            "B": (IRQ_PCT, "IRQ Pressure — full (% wall time in hardirq + softirq)"),
        },
    },
    13: {
        "desc": (
            "Subtitle: Rate of kernel.all.pressure.io.{some,full}.total as % of wall time | Bad direction: higher (Warning >=10% some, Critical >=40% some or >=20% full).\n"
            "PCP Metrics: kernel.all.pressure.io.some.total, kernel.all.pressure.io.full.total (microsecond counters: % = rate / 1e4; Rule: PSI-03)"
        ),
        "targets": {
            "A": (_psi_pct("io", "some"), "I/O Pressure — some (% wall time >=1 task blocked on disk)"),
            "B": (_psi_pct("io", "full"), "I/O Pressure — full (% wall time host I/O-bound)"),
        },
    },
    14: {
        "title": "4A.1 Are tasks stalling on major page faults or swap-in? (Pages/sec)",
        "desc": (
            "Subtitle: Major page faults (pages read from disk to satisfy a fault) and swap-in pages per second | Bad direction: higher (Warning >=50 pages/s, Critical >=250 pages/s under memory pressure, Rule MEM-03).\n"
            "PCP Metrics: mem.vmstat.pgmajfault, mem.vmstat.pswpin"
        ),
        "targets": {
            "A": (f"rate(mem_vmstat_pgmajfault{SEL}{RI})", "Major Page Faults / sec (mem.vmstat.pgmajfault)"),
            "B": (f"rate(mem_vmstat_pswpin{SEL}{RI})", "Swap Pages In / sec (mem.vmstat.pswpin)"),
        },
    },
    15: {
        "title": "4A.2 Is dirty page cache building a writeback backlog? (Dirty & Writeback % of RAM)",
        "desc": (
            "Subtitle: Dirty pages waiting to be written back, and pages under active writeback, as % of RAM | Bad direction: higher (Warning >=10% of RAM, Critical >=15% of RAM, Rule MEM-06).\n"
            "PCP Metrics: mem.util.dirty, mem.util.writeback, mem.physmem"
        ),
        "targets": {
            "A": (f"100 * {_hs('mem_util_dirty')} / clamp_min({_hs('mem_physmem')}, 1)", "Dirty Pages (% of RAM)"),
            "B": (f"100 * {_hs('mem_util_writeback')} / clamp_min({_hs('mem_physmem')}, 1)", "Under Writeback (% of RAM)"),
        },
    },
    16: {
        "title": "4A.3 Are tasks entering direct reclaim? (Allocation Stalls / sec)",
        "desc": (
            "Subtitle: Allocation stalls per second — tasks forced to reclaim memory themselves because kswapd could not keep up (the Linux signal of working-set trimming under pressure) | "
            "Bad direction: higher (Warning >=1/s, Critical >=10/s, Rule PSI-02).\n"
            "PCP Metrics: mem.vmstat.allocstall_{normal,movable,dma32}"
        ),
        "targets": {
            "A": (
                f'rate((sum by(host) ({{__name__=~"mem_vmstat_allocstall_.*", {H}}}))[$__rate_interval:])',
                "Allocation Stalls / sec (direct reclaim)",
            )
        },
        "axis": ("short", None, 1.0, 10.0),
    },
    17: {
        "title": "4A.4 Is the kernel leaking slab memory? (Unreclaimable Slab % of RAM)",
        "desc": (
            "Subtitle: Unreclaimable and reclaimable kernel slab as % of RAM | Bad direction: higher or steady upward slope of unreclaimable slab (Warning >=10% RAM, Critical >=15% RAM, Rule MEM-04).\n"
            "PCP Metrics: mem.util.slabUnreclaimable, mem.util.slabReclaimable, mem.physmem"
        ),
        "targets": {
            "A": (f"100 * {_hs('mem_util_slabUnreclaimable')} / clamp_min({_hs('mem_physmem')}, 1)", "Unreclaimable Slab (% of RAM)"),
            "B": (f"100 * {_hs('mem_util_slabReclaimable')} / clamp_min({_hs('mem_physmem')}, 1)", "Reclaimable Slab (% of RAM)"),
        },
    },
    18: {
        "title": "4B.1 Are interrupts or the hypervisor stealing CPU time? (softirq, hardirq & steal %)",
        "desc": (
            "Subtitle: Host-wide softirq (deferred interrupt work), hardirq and hypervisor steal (vCPU runnable but not scheduled) as % of total CPU capacity | "
            "Bad direction: higher (interrupts: Warning >=8%, Critical >=15%, Rule CPU-02; steal: >10% breaches SLI-A4, Rule CPU-STEAL).\n"
            "PCP Metrics: kernel.all.cpu.irq.soft, kernel.all.cpu.irq.hard, kernel.all.cpu.steal (millisecond counters)"
        ),
        "targets": {
            "A": (_cpu_pct("kernel_all_cpu_irq_soft"), "Softirq Time % (kernel.all.cpu.irq.soft)"),
            "B": (_cpu_pct("kernel_all_cpu_irq_hard"), "Hardirq Time % (kernel.all.cpu.irq.hard)"),
        },
        "add_targets": {"C": (_cpu_pct("kernel_all_cpu_steal"), "Hypervisor Steal % (kernel.all.cpu.steal, SLI-A4 >10%)")},
    },
    19: {
        "title": "4B.2 Is a single CPU pinned by softirq or hardirq handling? (Top CPUs + Median %)",
        "desc": (
            "Subtitle: Per-CPU softirq + hardirq % for the top CPUs vs the median CPU. Diagnostic only: IRQ affinity often pins NIC receive softirq to one CPU by design, "
            "so the CPU verdict is PSI-led | Bad direction: any single CPU >=40% sustained (Rule CPU-02).\n"
            "PCP Metrics: kernel.percpu.cpu.irq.soft, kernel.percpu.cpu.irq.hard"
        ),
        "targets": {
            "A": (
                f"topk(8, (rate(kernel_percpu_cpu_irq_soft{SEL}{RI}) + rate(kernel_percpu_cpu_irq_hard{SEL}{RI})) / 10)",
                "CPU {{instname}} (softirq + hardirq %)",
            ),
            "B": (
                f"quantile by(host) (0.50, (rate(kernel_percpu_cpu_irq_soft{SEL}{RI}) + rate(kernel_percpu_cpu_irq_hard{SEL}{RI})) / 10)",
                "Median CPU (P50 softirq + hardirq %)",
            ),
        },
    },
    20: {
        "desc": (
            "Subtitle: Runnable tasks divided by logical CPUs + 1m load per CPU (Linux load also counts uninterruptible D-state tasks) | Bad direction: higher (Warning >=1.0/CPU, Critical >=2.0/CPU, Rule CPU-05).\n"
            "PCP Metrics: kernel.all.runnable, hinv.ncpu, kernel.all.load"
        ),
        "targets": {
            "A": (f"{_hs('kernel_all_runnable')} / clamp_min({_hs('hinv_ncpu')}, 1)", "Runnable Tasks / Logical CPU (kernel.all.runnable / ncpu)"),
            "B": (
                f'max by(host) (kernel_all_load{{{H}, instname="1 minute"}}) / clamp_min({_hs("hinv_ncpu")}, 1)',
                "1m Load Average / Logical CPU",
            ),
        },
    },
    21: {
        "title": "4B.4 Are CPUs running below their observed peak clock? (P50 vs P01 Core MHz % of 24h Peak)",
        "desc": (
            "Subtitle: P50 (median) and P01 (slowest) CPU clock as % of the highest clock seen in 24h. PCP has no nominal-max metric; on VMs /proc/cpuinfo MHz is static, so this stays at 100% | "
            "Bad direction: lower (<85% Watch, <75% Critical under load, Rule CPU-06).\n"
            "PCP Metrics: hinv.cpu.clock"
        ),
        "targets": {
            "A": (
                f"100 * quantile by(host) (0.50, hinv_cpu_clock{SEL}) / on(host) max by(host) (max_over_time(hinv_cpu_clock{SEL}[1d]))",
                "P50 CPU Clock (% of 24h Peak MHz)",
            ),
            "B": (
                f"100 * quantile by(host) (0.01, hinv_cpu_clock{SEL}) / on(host) max by(host) (max_over_time(hinv_cpu_clock{SEL}[1d]))",
                "P01 Slowest CPU Clock (% of 24h Peak MHz)",
            ),
            "C": None,
        },
    },
    22: {
        "desc": (
            "Subtitle: Separate Read mode — P50 (median) and P99 (tail) of per-device mean read latency alongside each device's counter-derived mean (explicitly labelled 'mean' per Guide p.5) | "
            "Bad direction: higher (Warning >=15ms, Critical >=35ms).\n"
            "PCP Metrics: disk.dev.read_rawactive (ms counter), disk.dev.read"
        ),
        "targets": {
            "A": (f"quantile by(host) (0.50, rate(disk_dev_read_rawactive{SEL}{RI}) / clamp_min(rate(disk_dev_read{SEL}{RI}), 1))", "Read Latency P50 (Median ms)"),
            "B": (f"quantile by(host) (0.99, rate(disk_dev_read_rawactive{SEL}{RI}) / clamp_min(rate(disk_dev_read{SEL}{RI}), 1))", "Read Latency P99 (Tail ms)"),
            "C": (f"rate(disk_dev_read_rawactive{SEL}{RI}) / clamp_min(rate(disk_dev_read{SEL}{RI}), 1)", "Disk {{instname}} Read Await (counter mean ms)"),
        },
    },
    23: {
        "desc": (
            "Subtitle: Separate Write mode — P50 (median) and P99 (tail) of per-device mean write latency alongside each device's counter-derived mean (explicitly labelled 'mean' per Guide p.5) | "
            "Bad direction: higher (Warning >=15ms, Critical >=35ms).\n"
            "PCP Metrics: disk.dev.write_rawactive (ms counter), disk.dev.write"
        ),
        "targets": {
            "A": (f"quantile by(host) (0.50, rate(disk_dev_write_rawactive{SEL}{RI}) / clamp_min(rate(disk_dev_write{SEL}{RI}), 1))", "Write Latency P50 (Median ms)"),
            "B": (f"quantile by(host) (0.99, rate(disk_dev_write_rawactive{SEL}{RI}) / clamp_min(rate(disk_dev_write{SEL}{RI}), 1))", "Write Latency P99 (Tail ms)"),
            "C": (f"rate(disk_dev_write_rawactive{SEL}{RI}) / clamp_min(rate(disk_dev_write{SEL}{RI}), 1)", "Disk {{instname}} Write Await (counter mean ms)"),
        },
    },
    24: {
        "title": "4C.3 Are storage request queues backing up? (Per-Device Mean Queue Depth)",
        "desc": (
            "Subtitle: Time-weighted mean request queue depth per device (disk.dev.aveq is a millisecond counter: rate / 1000 = mean depth) | Bad direction: higher (Warning >=2, Critical >4 sustained, Rule DSK-02).\n"
            "PCP Metrics: disk.dev.aveq"
        ),
        "targets": {"A": (f"rate(disk_dev_aveq{SEL}{RI}) / 1000", "Disk {{instname}} Mean Queue Depth")},
    },
    25: {
        "title": "4C.4 Is a storage device saturated? (Per-Device Busy % / %util)",
        "desc": (
            "Subtitle: Share of wall time each device had I/O in flight (%util). Linux has no split-I/O counter; %util is the saturation signal it does expose. "
            "NVMe and RAID devices serve requests in parallel, so 100% there means busy, not necessarily saturated | Bad direction: higher (>80% Watch, >95% Critical sustained, Rule DSK-03).\n"
            "PCP Metrics: disk.dev.avactive (ms counter)"
        ),
        "targets": {
            "A": (f"rate(disk_dev_avactive{SEL}{RI}) / 10", "Disk {{instname}} Busy (%util)"),
            "B": None,
            "C": None,
        },
        "axis": ("percent", 100.0, 80.0, 95.0),
    },
    26: {
        "desc": (
            "Subtitle: P50 (median) and P99 (tail) per-socket smoothed RTT across connected sockets (RTT > 0) from the kernel's tcp_info (Guide p.5: P50 & P99 together) | "
            "Bad direction: higher (Warning >=100ms, Critical >250ms, Rule SCK-01).\n"
            "PCP Metrics: network.persocket.round_trip.rtt (pmdasockets)"
        ),
        "targets": {
            "A": (f"quantile by(host) (0.50, network_persocket_round_trip_rtt{SEL} > 0)", "P50 Socket RTT (Typical Customer / Peer)"),
            "B": (f"quantile by(host) (0.99, network_persocket_round_trip_rtt{SEL} > 0)", "P99 Socket RTT (Tail Customer / Peer)"),
            "C": (f"max by(host) (network_persocket_round_trip_rtt{SEL})", "Max Single-Socket RTT"),
        },
    },
    27: {
        "desc": (
            "Subtitle: Rate of network.tcp.retranssegs / network.tcp.outsegs as % (Linux's Tcp counters cover IPv4 and IPv6 together) | "
            "Bad direction: higher (Warning >=0.5%, Critical >5% when outsegs >50/s, Rule NET-03).\n"
            "PCP Metrics: network.tcp.retranssegs, network.tcp.outsegs"
        ),
        "targets": {
            "A": (
                f"100 * rate(network_tcp_retranssegs{SEL}{RI}) / clamp_min(rate(network_tcp_outsegs{SEL}{RI}), 1)",
                "Host TCP Retransmit Ratio (%, IPv4 + IPv6)",
            ),
            "B": None,
        },
    },
    28: {
        "title": "4D.3 Are TCP connections failing, resetting, or stuck in repeated retransmit timeouts?",
        "desc": (
            "Subtitle: TCP connection attempt failures + established resets per second (NET-04) and sockets with >=3 unrecovered retransmit timeouts (SCK-03) | "
            "Bad direction: higher (Warning >=5/s, Critical >25/s or any socket >=3 timeouts).\n"
            "PCP Metrics: network.tcp.attemptfails, network.tcp.estabresets, network.persocket.timer.retrans"
        ),
        "targets": {
            "B": (
                f"count by(host) (network_persocket_timer_retrans{SEL} >= 3) {REPORTING_ZERO}",
                "Sockets With >=3 Retransmit Timeouts (SCK-03)",
            ),
        },
    },
    30: {
        "title": "5A. Is RAM + swap running out? (Memory Backing Pressure % — OOM Risk)",
        "desc": (
            "Subtitle: (RAM in use + swap in use) / (RAM + swap), and swap used %. Under the default heuristic overcommit the kernel does not enforce CommitLimit, "
            "so committed_AS / commitLimit is not an exhaustion signal; with vm.overcommit_memory=2 also chart mem.util.committed_AS / mem.util.commitLimit | "
            "Bad direction: higher (Warning >=85%, Critical >=92% -> OOM killer risk, Rule MEM-02).\n"
            "PCP Metrics: mem.physmem, mem.util.available, mem.util.swapTotal, mem.util.swapFree"
        ),
        "targets": {
            "A": (BACKING_PCT, "Memory Backing Pressure (% of RAM + Swap)"),
            "B": (
                f"100 * ({_hs('mem_util_swapTotal')} - {_hs('mem_util_swapFree')}) / clamp_min({_hs('mem_util_swapTotal')}, 1)",
                "Swap Used (% of Swap)",
            ),
        },
    },
    31: {
        "title": "5B. Are local filesystems running out of space? (Filesystem Capacity Used %)",
        "desc": (
            "Subtitle: Percentage of capacity used on each writable local filesystem (read-only filesystems excluded) | Bad direction: higher (Warning >=80%, Critical >=90%, Rule DSK-01 / FS-01).\n"
            "PCP Metrics: filesys.full, filesys.readonly, filesys.avail, filesys.capacity"
        ),
        "targets": {
            "A": (
                f"filesys_full{SEL} unless on(host, instname) (filesys_readonly{SEL} == 1)",
                "Filesystem {{instname}} Used (%)",
            )
        },
    },
    32: {
        "title": "5C. Are open files or tasks approaching kernel limits?",
        "desc": (
            "Subtitle: Open file handles as % of fs.file-max (PRC-01; no series when fs.file-max is unbounded) and tasks (processes + threads, which consume PIDs) as % of kernel.pid_max (PRC-03). "
            "Per-process RLIMIT_NOFILE usually bites first; see Band 6 | Bad direction: higher (>=80% Watch, >=95% Critical).\n"
            "PCP Metrics: vfs.files.count, vfs.files.max, kernel.all.nprocs, kernel.all.pid_max"
        ),
        "targets": {
            # vfs.files.max is 32-bit and wraps to -1 when fs.file-max is LONG_MAX (no ceiling):
            # then there is no percentage to plot, so the series is absent rather than invented.
            "A": (f"100 * {_hs('vfs_files_count')} / ({_hs('vfs_files_max')} > 0)", "Open File Handles (% of fs.file-max, PRC-01)"),
            "B": (f"100 * {_hs('kernel_all_nprocs')} / clamp_min({_hs('kernel_all_pid_max')}, 1)", "Tasks (% of kernel.pid_max, PRC-03)"),
            "C": None,
        },
    },
    33: {
        "title": "5D. Are CLOSE-WAIT socket leaks or Ephemeral Port exhaustion accumulating?",
        "desc": (
            "Subtitle: Count of TCP connections in CLOSE-WAIT (threshold 50, Rule SCK-04 / SOCK-04) and non-listening TCP connections as % of the default "
            "28,232-port ephemeral range (net.ipv4.ip_local_port_range 32768-60999; adjust if tuned) | Bad direction: higher.\n"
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
                + ") / 28232",
                "Active TCP Connections (% of 28,232 Ephemeral Ports)",
            ),
        },
    },
    34: {
        "title": "6A. Which processes are driving CPU time and page faults? (Top 10 by CPU & Faults)",
        "desc": (
            "Subtitle: Top 10 processes by CPU % of host and page fault rate. Needs pmdaproc access for the scraping client (pmproxy is unauthenticated) | Delivers Intent SLI-B2.\n"
            "PCP Metrics: proc.psinfo.{utime,stime,maj_flt,minflt}"
        ),
        "targets": {
            "A": (
                f"topk(10, (rate(proc_psinfo_utime{SEL}{RI}) + rate(proc_psinfo_stime{SEL}{RI})) / 10 / on(host) group_left {_hs('hinv_ncpu')})",
                None,
            ),
            "B": (f"topk(10, rate(proc_psinfo_maj_flt{SEL}{RI}) + rate(proc_psinfo_minflt{SEL}{RI}))", None),
        },
    },
    35: {
        "title": "6B. Which processes are driving resident memory (RSS) and disk I/O? (Top 10)",
        "desc": (
            "Subtitle: Top 10 processes by resident set size and read+write I/O throughput. Needs pmdaproc access for the scraping client | Delivers Intent SLI-B2.\n"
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
            "Subtitle: Per-socket TCP endpoints with owning uid, cgroup and inode, smoothed RTT (ms) and Send-Q bytes from tcp_info. pmdasockets attributes sockets to a uid/cgroup; "
            "PID-level attribution is in the pmhost UI (/proc/<pid>/fd) | Delivers Intent SLI-B2 & SLI-B3.\n"
            "PCP Metrics: network.persocket.{src,dst,state,uid,cgroup,inode,round_trip.rtt,sendq,timer.retrans,cwnd}"
        ),
        "targets": {
            "A": (f"topk(10, network_persocket_round_trip_rtt{SEL})", None),
            "B": (f"topk(10, network_persocket_sendq{SEL})", None),
        },
    },
    37: {
        "title": "7. Did journal bursts or linux.pmie alerts fire? (Event Rate)",
        "desc": (
            "Subtitle: Rate of systemd journal entries and fired linux.pmie rule evaluations (a gap = missing telemetry; no zero-fill). "
            "No PCP metric reports failed systemd units, so unit state is not charted here | Bad direction: higher.\n"
            "PCP Metrics: systemd.journal.count (pmdasystemd), pmcd.pmie.eval.true (Rule EVT-01)"
        ),
        "targets": {
            "A": (f"rate(systemd_journal_count{SEL}{RI})", "Journal Entries / sec (systemd.journal.count)"),
            "B": None,
            "C": None,
            "D": (f"rate(pmcd_pmie_eval_true{SEL}{RI})", "Fired linux.pmie Alert Evaluations / sec"),
        },
    },
    39: {
        "title": "8A. How is Host CPU time split across User, Kernel, and Total %? (Context)",
        "desc": (
            "Subtitle: Elastic CPU utilization (context only — high CPU with 0% CPU pressure is healthy work, not an incident) | Bad direction: context only.\n"
            "PCP Metrics: kernel.all.cpu.{user,nice,sys,intr} (millisecond counters)"
        ),
        "targets": {
            "A": (
                f"({_cpu_pct('kernel_all_cpu_user')}) + ({_cpu_pct('kernel_all_cpu_nice')}) + ({_cpu_pct('kernel_all_cpu_sys')}) + ({_cpu_pct('kernel_all_cpu_intr')})",
                "Total CPU Busy %",
            ),
            "B": (
                f"({_cpu_pct('kernel_all_cpu_user')}) + ({_cpu_pct('kernel_all_cpu_nice')})",
                "User Mode CPU % (incl. nice)",
            ),
            "C": (
                f"({_cpu_pct('kernel_all_cpu_sys')}) + ({_cpu_pct('kernel_all_cpu_intr')})",
                "Kernel CPU % (sys + irq + softirq)",
            ),
        },
    },
    40: {
        "title": "8B. How is Physical Memory split across Used, Page Cache, and Available? (Context)",
        "desc": (
            "Subtitle: Elastic RAM allocation (used = MemTotal - MemAvailable, page cache, available) | Bad direction: context only.\n"
            "PCP Metrics: mem.physmem, mem.util.cached, mem.util.available"
        ),
        "targets": {
            "A": (f"({_hs('mem_physmem')} - {_hs('mem_util_available')}) * 1024", "Used RAM (MemTotal - MemAvailable)"),
            "B": (f"mem_util_cached{SEL} * 1024", "Page Cache (mem.util.cached)"),
            "C": (f"mem_util_available{SEL} * 1024", "Available RAM (MemAvailable)"),
        },
    },
    42: {
        "desc": (
            "Subtitle: Physical NIC byte throughput (loopback, veth, docker and bridge interfaces excluded) — demand normaliser for the retransmit ratio | Bad direction: context only.\n"
            "PCP Metrics: network.interface.in.bytes, network.interface.out.bytes"
        ),
        "targets": {
            "A": (f"sum by(host) (rate(network_interface_in_bytes{{{H}, {VIRTUAL_NICS}}}{RI}))", "NIC RX Throughput (B/s)"),
            "B": (f"sum by(host) (rate(network_interface_out_bytes{{{H}, {VIRTUAL_NICS}}}{RI}))", "NIC TX Throughput (B/s)"),
        },
    },
}

#: Windows-only metric names and label conventions that must not survive into the Linux dashboard.
WINDOWS_ONLY_METRICS = re.compile(
    r"mem_windows_|kernel_windows_|pmda_elevated|eventlog_|service_state|process_(psinfo|memory|io)_|"
    r"_cpu_util_|_cpu_dpc|throttle_pct|split_io|queue_len|_read_time\b|_write_time\b|tcp6_|pcp_win_|"
    r"mem_util_commit_pct|mem_pool_|mem_page_reads|kernel_num_threads|network_persocket_backoff|"
    r"_pressure_\w+_pct\b|\binstance=|\{\{instance\}\}"
)

#: Windows vocabulary that must not appear in Linux titles, descriptions, legends or text.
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


def _add_targets(panel: Dict[str, Any], targets: Dict[str, Target]) -> None:
    """Append Linux-only series; a refId that already exists is a layout drift, so fail fast."""
    existing = {t["refId"] for t in panel["targets"]}
    template = panel["targets"][0]
    for ref, (expr, legend) in targets.items():
        if ref in existing:
            raise KeyError(f"panel {panel['id']} already has target refId {ref!r}")
        panel["targets"].append({"datasource": template["datasource"], "expr": expr, "legendFormat": legend, "refId": ref})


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


def build_linux_dashboard(windows_dashboard: Dict[str, Any]) -> Dict[str, Any]:
    """Return the Linux dashboard derived from the Windows one (which is left untouched)."""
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
        if "add_targets" in override:
            _add_targets(panel, override["add_targets"])
        if "axis" in override:
            _set_axis(panel, *override["axis"])
        if "mappings_text" in override:
            _set_mapping_text(panel, override["mappings_text"])
        if "content_replace" in override:
            _replace_content(panel, override["content_replace"])

    dash["title"] = "PCP Linux Host & Per-Socket Health (Good-Minute SLOs & Impact-First Triage)"
    dash["uid"] = "pcp-linux-health-slo"
    dash["tags"] = ["pcp", "linux", "linux_sockets", "pmhost", "slo", "sli", "psi", "human-centered-design"]
    for annotation in dash.get("annotations", {}).get("list", []):
        if annotation.get("name") == "windows.pmie Rule Fired":
            annotation["name"] = "linux.pmie Rule Fired"
    for variable in dash.get("templating", {}).get("list", []):
        if variable.get("label") == "Windows Host":
            variable["label"] = "Linux Host"
    for link in dash.get("links", []):
        if "tooltip" in link:
            link["tooltip"] = link["tooltip"].replace("Windows Host", "Linux Host")
        query = variable.get("query")
        if isinstance(query, dict) and "query" in query:
            query["query"] = query["query"].replace("pcp_win_", "pcp_linux_")
        if isinstance(variable.get("definition"), str):
            variable["definition"] = variable["definition"].replace("pcp_win_", "pcp_linux_")
    return dash


def _visible_strings(dash: Dict[str, Any]) -> Iterator[Tuple[str, str]]:
    yield "dashboard.title", dash["title"]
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


def lint_linux_dashboard(dash: Dict[str, Any]) -> None:
    """Reject any Windows-only metric, label convention or vocabulary left in the Linux dashboard."""
    exprs = list(iter_exprs(dash))
    assert exprs, "Linux dashboard has no queries to check"
    metric_leaks = [(loc, m.group(0)) for loc, expr in exprs for m in WINDOWS_ONLY_METRICS.finditer(expr)]
    assert not metric_leaks, f"Windows-only metrics/labels in the Linux dashboard: {metric_leaks}"
    texts = list(_visible_strings(dash))
    term_leaks = [(loc, m.group(0)) for loc, text in texts for m in WINDOWS_ONLY_TERMS.finditer(text)]
    assert not term_leaks, f"Windows vocabulary in the Linux dashboard: {term_leaks}"
    print(f"[LINUX LINT PASS] {len(exprs)} queries and {len(texts)} text fields free of Windows-only metrics and vocabulary.")
