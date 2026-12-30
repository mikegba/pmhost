"""
Generator for ``pcp_darwin_slo_recording_and_alert_rules.yml``.

The macOS (Darwin) counterpart of ``windows_rules.py`` and ``linux_rules.py``: the same
Two-Lens good-minute SLO model (SLI-A1..A7, SLI-B1..B3, 99.5% = 201 bad minutes per 28 days),
sourced from ``pmdadarwin`` (Domain 78), ``pmdadarwin_proc`` (Domain 3), ``darwin.conf``
(Domain 511 derived metrics), and optional ``darwin_sockets`` (Domain 154).

Critical macOS unit conventions (verified against ``pcp/src/pmdas/darwin*/metrics.c`` and
``pmproxy`` Prometheus ``/metrics`` export, which preserves native PCP units):

- ``proc.psinfo.{utime,stime}`` on macOS ``pmdadarwin_proc`` are **nanosecond** counters
  (unlike Linux ``pmdaproc`` milliseconds): CPU fraction of 1 core = ``rate / 1e9`` (and
  CPU % of 1 core = ``rate / 1e7``). Dividing by ``1000`` would inflate CPU overhead by 10^6x.
- ``kernel.all.cpu.*`` on ``pmdadarwin`` are millisecond counters (% of host = ``rate / 10 / ncpu``).
- ``disk.all.total_{read,write}_time`` are nanosecond counters; ``darwin.disk.all.await``
  (Domain 511, from ``darwin.conf``) exports interval mean completion latency in milliseconds.
- Mach does not export separate IRQ/softirq ticks; ``thermal.pressure.level`` (0..3) replaces
  interrupt storm detection in SLI-A4.
"""

from __future__ import annotations

from pathlib import Path
from typing import Dict, List

from slo_rules import (
    KNOWN_HOSTS,
    REPORTING,
    Composite,
    Dialect,
    Sli,
    _h,
    build_rules_yaml as _build,
    missing_input_cond,
    optional_term,
)

DARWIN_PHYSICAL_NICS = 'instname=~"en.*"'
OBS_PROCS = 'instname=~".*(pmcd|pmie|pmlogger|pmproxy|pmhost).*"'

# Each SLI: (name, sli_id, lens, service, good_cond, unknown) -- see slo_rules.Sli.
SLIS: List[Sli] = [
    (
        "sli:pcp_darwin_avail_pipeline", "SLI-A1", "availability", "pcp-darwin-observability",
        f"""
(min by(host) (min_over_time(up{{job=~"pcp-pmproxy|pmhost"}}[1m])) == 1)
and on(host) ({_h('max_over_time(pmcd_agent_status{instname=~"darwin|darwin_proc|proc"}[1m])')} == 0)
""",
        (
            "cond",
            f"({_h('max_over_time(pcp_host_planned_maintenance[1m])')} == 1)\n"
            f"or on(host) ({KNOWN_HOSTS} unless on(host) {REPORTING})",
        ),
    ),
    (
        "sli:pcp_darwin_avail_freshness", "SLI-A2", "availability", "pcp-darwin-observability",
        f"""
((time() - {_h('timestamp(kernel_all_uptime)')}) <= 30)
and on(host) (
  {optional_term(f"sum by(host) (rate(pmcd_pmie_eval_actual[1m])) >= 0.95 * sum by(host) (pmcd_pmie_eval_expected)", "sum by(host) (pmcd_pmie_eval_expected)")}
)
and on(host) (
  {optional_term("sum by(host) (increase(pmcd_pmie_eval_unknown[1m])) == 0", "sum by(host) (pmcd_pmie_eval_unknown)")}
)
""",
        ("alias", "sli:pcp_darwin_avail_pipeline:unknown_min"),
    ),
    (
        "sli:pcp_darwin_avail_overhead", "SLI-A3", "availability", "pcp-darwin-observability",
        f"""
({_h('max_over_time(pmcd_cputime_per_pdu_in[1m])')} < 500)
and on(host) (
  sum by(host) (rate(proc_psinfo_utime{{{OBS_PROCS}}}[1m]) + rate(proc_psinfo_stime{{{OBS_PROCS}}}[1m]))
  / 1e9 / on(host) {REPORTING} < 0.02
)
and on(host) (sum by(host) (proc_memory_rss{{instname=~".*(pmcd|pmie|pmlogger|pmproxy).*"}}) < 262144)
""",
        (
            "cond",
            f"(sli:pcp_darwin_avail_pipeline:good_min == 0)\n"
            f"or on(host) ({REPORTING} unless on(host) count by(host) (proc_psinfo_utime))",
        ),
    ),
    (
        "sli:pcp_darwin_avail_compute", "SLI-A4", "availability", "darwin-host-platform",
        f"""
({_h('darwin_pressure_cpu_some')} <= 25.0)
and on(host) (
  {optional_term(f"{_h('thermal_pressure_level')} < 3", _h("thermal_pressure_level"))}
)
""",
        ("cond", missing_input_cond("darwin_pressure_cpu_some", "2m")),
    ),
    (
        "sli:pcp_darwin_avail_memory", "SLI-A5", "availability", "darwin-host-platform",
        f"""
({_h('mem_pressure_level')} < 4)
and on(host) ({_h('darwin_pressure_memory_full')} <= 10.0)
and on(host) (
  {optional_term(f"{_h('increase(mem_compressor_thrashing_detected[1m])')} == 0", _h("mem_compressor_thrashing_detected"))}
)
and on(host) (
  ({_h('vfs_files_count')} < 0.8 * {_h('vfs_files_max')})
  or on(host) ({_h('vfs_files_max')} <= 0)
)
""",
        ("cond", missing_input_cond("mem_pressure_level", "2m")),
    ),
    (
        "sli:pcp_darwin_avail_storage", "SLI-A6", "availability", "darwin-host-platform",
        f"""
({_h('darwin_pressure_io_some')} <= 40.0)
and on(host) ({_h('darwin_pressure_io_full')} <= 20.0)
and on(host) ({_h('darwin_disk_all_await')} < 50.0)
and on(host) (max by(host) (max_over_time(filesys_full{{instname=~"^/dev/disk.*"}}[1m])) < 90.0)
""",
        ("cond", missing_input_cond("darwin_disk_all_await", "2m")),
    ),
    (
        "sli:pcp_darwin_avail_network", "SLI-A7", "availability", "darwin-socket-platform",
        f"""
(
  max by(host) (
    rate(network_interface_in_errors{{{DARWIN_PHYSICAL_NICS}}}[1m]) + rate(network_interface_out_errors{{{DARWIN_PHYSICAL_NICS}}}[1m])
    + rate(network_interface_in_drops{{{DARWIN_PHYSICAL_NICS}}}[1m])
  ) <= 5
)
and on(host) (
  {optional_term(f"(({_h('rate(network_tcp_retranssegs[1m])')} / clamp_min({_h('rate(network_tcp_outsegs[1m])')}, 1) <= 0.02) or on(host) ({_h('rate(network_tcp_outsegs[1m])')} <= 50))", "count by(host) (network_tcp_outsegs)")}
)
and on(host) ({_h('network_tcpconn_close_wait')} <= 50)
and on(host) (
  {optional_term(f"{_h('network_persocket_sendq')} <= 1048576", "count by(host) (network_persocket_sendq)")}
)
and on(host) (
  {optional_term(f"{_h('network_persocket_backoff')} == 0", "count by(host) (network_persocket_backoff)")}
)
""",
        (
            "cond",
            f"""
({missing_input_cond('network_tcpconn_established', '2m')})
or on(host) (
  ((({REPORTING} unless on(host) count by(host) (network_tcp_outsegs)) unless on(host) count by(host) (network_persocket_backoff)))
  and on(host) ({_h('network_tcpconn_close_wait')} <= 50)
)
or on(host) (
  ({_h('network_tcpconn_established')} == 0)
  and on(host) (({_h('rate(network_tcp_insegs[1m])')} + {_h('rate(network_tcp_outsegs[1m])')}) < 10)
)
""",
        ),
    ),
    (
        "sli:pcp_darwin_intent_coverage", "SLI-B1", "intent", "pcp-darwin-observability",
        f"""
(count by(host) (kernel_all_cpu_user) >= 1)
and on(host) (count by(host) (kernel_percpu_cpu_user) == on(host) {REPORTING})
and on(host) (count by(host) (mem_pressure_level) == 1)
and on(host) (count by(host) (darwin_pressure_cpu_some) == 1)
and on(host) (count by(host) (darwin_pressure_memory_full) == 1)
and on(host) (count by(host) (darwin_pressure_io_full) == 1)
and on(host) (count by(host) (filesys_full) >= 1)
and on(host) (count by(host) (disk_all_total_read_time) == 1)
and on(host) (count by(host) (network_tcpconn_established) == 1)
and on(host) (count by(host) (proc_psinfo_utime) >= 5)
and on(host) (count by(host) (vfs_files_count) == 1)
""",
        ("alias", "sli:pcp_darwin_avail_pipeline:unknown_min"),
    ),
    (
        "sli:pcp_darwin_intent_attribution", "SLI-B2", "intent", "pcp-darwin-observability",
        f"""
({_h('rate(proc_psinfo_utime[1m])')} > 0)
and on(host) ({_h('proc_memory_rss')} > 0)
and on(host) (
  {optional_term("count by(host) (network_persocket_pid) >= 1", "count by(host) (network_persocket_state)")}
)
""",
        ("alias", "sli:pcp_darwin_avail_pipeline:unknown_min"),
    ),
    (
        "sli:pcp_darwin_intent_sockets", "SLI-B3", "intent", "pcp-darwin-observability",
        f"""
(sli:pcp_darwin_intent_coverage:good_min == 1)
and on(host) (
  count by(host) (network_persocket_round_trip_rtt > 0)
  / on(host) clamp_min({_h('network_tcpconn_established')}, 1) >= 0.90
)
""",
        (
            "cond",
            f"(sli:pcp_darwin_avail_pipeline:unknown_min == 1)\n"
            f"or on(host) ({_h('network_tcpconn_established')} == 0)\n"
            f"or on(host) ({REPORTING} unless on(host) count by(host) (network_persocket_round_trip_rtt))",
        ),
    ),
]

COMPOSITES: List[Composite] = [
    (
        "slo:pcp_darwin_lens_a_availability", "SLO-A-COMPOSITE", "availability",
        """
(sli:pcp_darwin_avail_pipeline:good_min == 1)
and on(host) (sli:pcp_darwin_avail_freshness:good_min == 1)
and on(host) (sli:pcp_darwin_avail_overhead:good_min == 1)
and on(host) (sli:pcp_darwin_avail_compute:good_min == 1)
and on(host) (sli:pcp_darwin_avail_memory:good_min == 1)
and on(host) (sli:pcp_darwin_avail_storage:good_min == 1)
and on(host) ((sli:pcp_darwin_avail_network:good_min == 1) or on(host) (sli:pcp_darwin_avail_network:unknown_min == 1))
""",
        "sli:pcp_darwin_avail_pipeline:unknown_min",
    ),
    (
        "slo:pcp_darwin_lens_b_intent", "SLO-B-INTENT", "intent",
        """
(sli:pcp_darwin_intent_coverage:good_min == 1)
and on(host) (sli:pcp_darwin_intent_attribution:good_min == 1)
and on(host) ((sli:pcp_darwin_intent_sockets:good_min == 1) or on(host) (sli:pcp_darwin_intent_sockets:unknown_min == 1))
""",
        "sli:pcp_darwin_intent_coverage:unknown_min",
    ),
]

HEADER = """\
# =============================================================================
# PCP macOS (Darwin) Host & Per-Socket Observability — SLI/SLO Recording & Alert Rules
# GENERATED by grafana/darwin_rules.py (run grafana/generate_dashboard.py); do not edit.
# Compatible with VictoriaMetrics (vmalert) and Prometheus (promtool check rules).
#
# Sources: pmdadarwin (Domain 78), pmdadarwin_proc (Domain 3), darwin.conf (Domain 511),
# pmcd/pmie, and optional darwin_sockets (Domain 154 via pcblist_n).
# Note: proc.psinfo.{utime,stime} on macOS are nanosecond counters (rate / 1e9 = cores).
# =============================================================================
"""

DARWIN = Dialect(
    header=HEADER,
    group_prefix="pcp_darwin",
    lens_a="slo:pcp_darwin_lens_a_availability",
    lens_b="slo:pcp_darwin_lens_b_intent",
    alert_prefix="PCPDarwin",
    dashboard_uid="pcp-darwin-health-slo",
    intent_description=(
        "macOS observability functional intent (6-domain coverage, process/socket attribution, or pcblist_n fidelity) "
        "failed for >=4 minutes in the last 1h."
    ),
    helpers=(
        (
            "pcp_darwin:mem_backing:pct",
            f"100 * (({_h('mem_physmem')} - {_h('mem_util_free')} - {_h('mem_util_inactive')}) + {_h('swap_used')})\n"
            f"/ clamp_min({_h('mem_physmem')} + {_h('swap_length')}, 1)",
        ),
    ),
    slis=SLIS,
    composites=COMPOSITES,
)


def build_rules_yaml() -> str:
    """Return the complete macOS (Darwin) rules file as YAML text."""
    return _build(DARWIN)


PMPROXY_SCRAPE_JOBS: Dict[str, str] = {
    "pcp-pmproxy": ",".join(
        [
            "kernel.all.uptime", "kernel.all.load", "kernel.all.nprocs", "kernel.all.nthreads",
            "kernel.all.cpu.user", "kernel.all.cpu.nice", "kernel.all.cpu.sys", "kernel.all.cpu.idle",
            "kernel.percpu.cpu.user", "kernel.percpu.cpu.sys",
            "hinv.ncpu",
            "mem.physmem", "mem.util.free", "mem.util.active", "mem.util.inactive",
            "mem.util.wired", "mem.util.compressed", "mem.util.used",
            "mem.pressure.level", "mem.pressure.available",
            "mem.compressor.pages", "mem.compressor.swapouts_under_30s", "mem.compressor.thrashing_detected",
            "swap.length", "swap.used", "swap.free", "swap.pagesin", "swap.pagesout",
            "disk.all.read", "disk.all.write", "disk.all.read_bytes", "disk.all.write_bytes",
            "disk.all.total_read_time", "disk.all.total_write_time",
            "filesys.full", "filesys.avail", "filesys.capacity",
            "network.interface.in.bytes", "network.interface.out.bytes",
            "network.interface.in.errors", "network.interface.out.errors", "network.interface.in.drops",
            "network.tcp.outsegs", "network.tcp.insegs", "network.tcp.retranssegs",
            "network.tcp.attemptfails", "network.tcp.estabresets", "network.tcpconn",
            "vfs.files.count", "vfs.files.max",
            "thermal.pressure.level",
            "pmcd.agent.status", "pmcd.cputime.per_pdu_in", "pmcd.pmie",
        ]
    ),
    "pcp-pmproxy-darwin-derived": ",".join(
        [
            "darwin.pressure.cpu.some", "darwin.pressure.memory.some", "darwin.pressure.memory.full",
            "darwin.pressure.io.some", "darwin.pressure.io.full",
            "darwin.disk.all.r_await", "darwin.disk.all.w_await", "darwin.disk.all.await",
            "darwin.disk.dev.await", "darwin.disk.dev.avg_qlen",
        ]
    ),
    "pcp-pmproxy-proc": ",".join(
        [
            "proc.runq.runnable",
            "proc.psinfo.utime", "proc.psinfo.stime", "proc.psinfo.maj_flt", "proc.psinfo.minflt",
            "proc.memory.rss", "proc.memory.footprint",
            "proc.io.read_bytes", "proc.io.write_bytes",
        ]
    ),
    "pcp-pmproxy-sockets": "network.persocket",
}


def write_rules(path: Path) -> None:
    path.write_text(build_rules_yaml(), encoding="utf-8")
