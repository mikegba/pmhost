"""
Dashboards-as-Code Generator & CI Linter for the PCP Windows Host & Per-Socket
Grafana Health Dashboard (`pcp_windows_host_and_socket_health_dashboard.json`).

Implements every design rule and adversarial-review fix from:
  "Host and Platform Health Dashboards: Design and Layout Guide" (Lachlan Ness, Nov 2026)
and the Two-Lens Customer-Centric Good-Minute SLO Architecture:
  - Lens A (Availability & Resilience): Pipeline liveness/freshness/overhead +
    Host Compute, Memory, Storage, and Per-Socket Transport availability.
  - Lens B (Functional / Intent / Value): Complete 6-domain signal coverage,
    same-minute PID/socket culprit attribution, and dual-privilege ESTATS contract.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional


RUNBOOK_BASE = "https://github.com/mikegba/pmhost/blob/main/docs/SLO_AND_DASHBOARD_DESIGN.md"
GLOSSARY_URL = f"{RUNBOOK_BASE}#glossary-and-unified-severity-scale"
PMHOST_UI_URL = "http://127.0.0.1:8765/"

# Unified 4-level severity palette + Grey Unknown (WCAG 2.1 AA / 2.2 AA CVD-safe)
COLOR_UNKNOWN = "#6b7280"   # Grey: stale (>30s) or missing coverage
COLOR_OK = "#059669"        # Emerald: Healthy / Unimpaired
COLOR_WATCH = "#0284c7"     # Cyan-Blue: Watch / Early contention
COLOR_WARNING = "#d97706"   # Dark Amber (>=3:1 non-text contrast): Degraded / Warning
COLOR_CRITICAL = "#dc2626"  # Crimson: Critical / Impaired / Failing
COLOR_NEUTRAL_1 = "#38bdf8" # Neutral series 1 (Sky Blue)
COLOR_NEUTRAL_2 = "#a78bfa" # Neutral series 2 (Soft Violet)
COLOR_NEUTRAL_3 = "#94a3b8" # Neutral series 3 (Slate)


def _ds() -> Dict[str, str]:
    return {"type": "prometheus", "uid": "${datasource}"}


def _timeseries_panel(
    panel_id: int,
    title: str,
    subtitle_and_desc: str,
    grid_pos: Dict[str, int],
    targets: List[Dict[str, Any]],
    unit: str,
    y_min: float,
    y_max: Optional[float],
    warn_threshold: Optional[float],
    crit_threshold: Optional[float],
    runbook_anchor: str,
    draw_style: str = "line",
    fill_opacity: int = 12,
    threshold_mode: str = "line+area",
    time_from: Optional[str] = None,
    interval: Optional[str] = None,
) -> Dict[str, Any]:
    steps: List[Dict[str, Any]] = [{"color": COLOR_NEUTRAL_1, "value": None}]
    if warn_threshold is not None:
        steps.append({"color": COLOR_WARNING, "value": warn_threshold})
    if crit_threshold is not None:
        steps.append({"color": COLOR_CRITICAL, "value": crit_threshold})

    defaults: Dict[str, Any] = {
        "color": {"mode": "palette-classic"},
        "custom": {
            "axisBorderShow": True,
            "axisCenteredZero": False,
            "axisLabel": unit,
            "axisPlacement": "auto",
            "barAlignment": 0,
            "drawStyle": draw_style,
            "fillOpacity": fill_opacity,
            "gradientMode": "none",
            "lineInterpolation": "linear",
            "lineWidth": 2,
            "pointSize": 4,
            "scaleDistribution": {"type": "linear"},
            "showPoints": "never",
            "spanNulls": False,  # Never bridge gaps: a gap means missing telemetry
            " stacking": {"group": "A", "mode": "none"},
            "thresholdsStyle": {
                "mode": threshold_mode if (warn_threshold is not None or crit_threshold is not None) else "off"
            },
        },
        "min": y_min,
        "thresholds": {
            "mode": "absolute",
            "steps": steps,
        },
        "unit": unit,
    }
    if y_max is not None:
        defaults["max"] = y_max

    panel: Dict[str, Any] = {
        "datasource": _ds(),
        "description": f"{subtitle_and_desc}\n\nRunbook: {RUNBOOK_BASE}#{runbook_anchor}",
        "fieldConfig": {"defaults": defaults, "overrides": []},
        "gridPos": grid_pos,
        "id": panel_id,
        "links": [
            {
                "title": "Open Subsystem Runbook & Metric Specification",
                "url": f"{RUNBOOK_BASE}#{runbook_anchor}",
                "targetBlank": True,
            }
        ],
        "options": {
            "legend": {
                "calcs": ["lastNotNull", "max"],
                "displayMode": "table",
                "placement": "bottom",
                "showLegend": True,
            },
            "tooltip": {"mode": "multi", "sort": "desc"},
        },
        "targets": targets,
        "title": title,
        "type": "timeseries",
    }
    if time_from:
        panel["timeFrom"] = time_from
    if interval:
        panel["interval"] = interval
    return panel


def _stat_verdict_panel(
    panel_id: int,
    title: str,
    subtitle_and_desc: str,
    grid_pos: Dict[str, int],
    expr: str,
    legend_format: str,
    mappings: List[Dict[str, Any]],
    thresholds_steps: List[Dict[str, Any]],
    runbook_anchor: str,
    unit: str = "short",
    graph_mode: str = "area",
    text_mode: str = "value_and_name",
    color_mode: str = "background",
) -> Dict[str, Any]:
    return {
        "datasource": _ds(),
        "description": f"{subtitle_and_desc}\n\nRunbook: {RUNBOOK_BASE}#{runbook_anchor}",
        "fieldConfig": {
            "defaults": {
                "color": {"mode": "thresholds"},
                "mappings": mappings,
                "noValue": "UNKNOWN (Stale / Missing)",
                "thresholds": {"mode": "absolute", "steps": thresholds_steps},
                "unit": unit,
            },
            "overrides": [],
        },
        "gridPos": grid_pos,
        "id": panel_id,
        "links": [
            {
                "title": "Evidence & Runbook",
                "url": f"{RUNBOOK_BASE}#{runbook_anchor}",
                "targetBlank": True,
            }
        ],
        "options": {
            "colorMode": color_mode,
            "graphMode": graph_mode,
            "justifyMode": "center",
            "orientation": "horizontal",
            "reduceOptions": {"calcs": ["lastNotNull"], "fields": "", "values": False},
            "textMode": text_mode,
        },
        "targets": [
            {
                "datasource": _ds(),
                "expr": expr,
                "legendFormat": legend_format,
                "refId": "A",
            }
        ],
        "title": title,
        "type": "stat",
    }


def _table_panel(
    panel_id: int,
    title: str,
    subtitle_and_desc: str,
    grid_pos: Dict[str, int],
    targets: List[Dict[str, Any]],
    runbook_anchor: str,
) -> Dict[str, Any]:
    return {
        "datasource": _ds(),
        "description": f"{subtitle_and_desc}\n\nRunbook: {RUNBOOK_BASE}#{runbook_anchor}",
        "fieldConfig": {
            "defaults": {
                "color": {"mode": "thresholds"},
                "custom": {"align": "auto", "cellOptions": {"type": "auto"}, "inspect": False},
                "thresholds": {
                    "mode": "absolute",
                    "steps": [
                        {"color": COLOR_OK, "value": None},
                        {"color": COLOR_WARNING, "value": 80},
                        {"color": COLOR_CRITICAL, "value": 92},
                    ],
                },
            },
            "overrides": [],
        },
        "gridPos": grid_pos,
        "id": panel_id,
        "links": [
            {
                "title": "Attribution & SLO Runbook",
                "url": f"{RUNBOOK_BASE}#{runbook_anchor}",
                "targetBlank": True,
            }
        ],
        "options": {
            "cellHeight": "sm",
            "footer": {"countRows": False, "fields": "", "reducer": ["sum"], "show": False},
            "showHeader": True,
        },
        "targets": targets,
        "title": title,
        "type": "table",
    }


def build_dashboard() -> Dict[str, Any]:
    panels: List[Dict[str, Any]] = []

    # =========================================================================
    # BAND 0: HEADER (y=0, h=3) — 4K 16:9 Widescreen Landscape Density
    # =========================================================================
    panels.append(
        {
            "gridPos": {"h": 3, "w": 16, "x": 0, "y": 0},
            "id": 1,
            "options": {
                "code": {"language": "markdown", "showLineNumbers": False, "showMiniMap": False},
                "content": (
                    "### Windows Host & Per-Socket Health Dashboard (`pmda_windows` Domain 90 + `pmda_sockets` Domain 154 • 4K 16:9 Widescreen Layout)\n"
                    "**Audience:** On-call engineer, incident commander, platform/service owner · "
                    "**Question Answered:** *Are we meeting user expectations (`% of good minutes`), what is this host's verdict, which subsystem is hurting, and which process or TCP socket is causing it?* · "
                    "**Time Zone:** Local (`Australia/Melbourne` AEDT/AEST) + `UTC` · "
                    "**Native Resolution:** `10s` PCP / `1m` Incident View (`180` points over `3h`) · **90d SLO Range:** `4h` step\n\n"
                    "📖 **[Unified Severity Glossary (Critical · Warning · Watch · OK · Unknown)]("
                    + GLOSSARY_URL
                    + ")** · "
                    "📘 **[SLI/SLO & Runbook Specification]("
                    + RUNBOOK_BASE
                    + ")** · "
                    "🖥️ **[Live `pmhost` Micro-Widget & Flyout UI]("
                    + PMHOST_UI_URL
                    + ")**"
                ),
                "mode": "markdown",
            },
            "title": "0. Header — What is this dashboard's purpose, audience, time zone & navigation?",
            "type": "text",
        }
    )

    panels.append(
        _stat_verdict_panel(
            panel_id=2,
            title="Is telemetry fresh, privileged, and reporting N of M hosts? (Coverage & Freshness)",
            subtitle_and_desc=(
                "Subtitle: Telemetry freshness (<=30s), 6-domain coverage, PSI availability, and ESTATS privilege mode | Bad direction: Stale (>30s) or <6 domains -> Grey Unknown.\n"
                "PCP Metrics: pmcd.agent.status, kernel.all.uptime, pmda.elevated, pmcd.pmie.numrules"
            ),
            grid_pos={"h": 3, "w": 8, "x": 16, "y": 0},
            expr=(
                "(time() - max by(host) (timestamp(kernel_all_uptime{host=~\"$host\"})) <= bool 30) * on(host) "
                "(1 + max by(host) (pmda_elevated{host=~\"$host\"}))"
            ),
            legend_format="{{host}}",
            mappings=[
                {"options": {"0": {"color": COLOR_UNKNOWN, "index": 0, "text": "UNKNOWN (Stale >30s / Agent Down)"}}, "type": "value"},
                {"options": {"1": {"color": COLOR_WATCH, "index": 1, "text": "REPORTING 1/1 · NON-ADMIN BASE (No ESTATS)"}}, "type": "value"},
                {"options": {"2": {"color": COLOR_OK, "index": 2, "text": "REPORTING 1/1 · ELEVATED (Full ESTATS + PSI)"}}, "type": "value"},
            ],
            thresholds_steps=[
                {"color": COLOR_UNKNOWN, "value": None},
                {"color": COLOR_WATCH, "value": 1},
                {"color": COLOR_OK, "value": 2},
            ],
            runbook_anchor="band-0-header-and-coverage-interlock",
            graph_mode="none",
        )
    )

    # =========================================================================
    # BAND 1: SLO COMPLIANCE & ERROR BUDGET (% OF GOOD MINUTES) (y=4, h=7)
    #Covers BOTH Lens A (Availability & Resilience) and Lens B (Functional Intent)
    # =========================================================================
    panels.append(
        _timeseries_panel(
            panel_id=3,
            title="1A. Are we meeting user expectations over the rolling 28-day window? (% of Good Minutes — Lens A & Lens B)",
            subtitle_and_desc=(
                "Subtitle: Good minutes as a % of judged minutes over rolling 28d (40,320m), shown over 90d at 4h step | Bad direction: Below 99.5% dashed objective line.\n"
                "Lens A (Availability & Resilience): Pipeline + Host Compute/Mem/Disk + Per-Socket Transport (`slo:pcp_win_lens_a_availability:compliance_28d_pct`).\n"
                "Lens B (Functional Intent & Value): 6-Domain Completeness + Same-Minute PID/Socket Attribution + Dual-Privilege ESTATS (`slo:pcp_win_lens_b_intent:compliance_28d_pct`).\n"
                "Note: Fixed y-axis 98.5%..100% (documented exception to zero-based axis rule so 99.5% objective is clearly visible)."
            ),
            grid_pos={"h": 7, "w": 7, "x": 0, "y": 4},
            targets=[
                {
                    "datasource": _ds(),
                    "expr": "slo:pcp_win_lens_a_availability:compliance_28d_pct{host=~\"$host\"}",
                    "legendFormat": "Lens A — Availability & Resilience (% Good Mins)",
                    "refId": "A",
                },
                {
                    "datasource": _ds(),
                    "expr": "slo:pcp_win_lens_b_intent:compliance_28d_pct{host=~\"$host\"}",
                    "legendFormat": "Lens B — Functional Intent & Attribution (% Good Mins)",
                    "refId": "B",
                },
                {
                    "datasource": _ds(),
                    "expr": "vector(99.5)",
                    "legendFormat": "SLO Objective (99.50% = max 201 bad mins / 28d)",
                    "refId": "C",
                },
            ],
            unit="percent",
            y_min=98.5,
            y_max=100.0,
            warn_threshold=99.5,
            crit_threshold=99.0,
            runbook_anchor="band-1-slo-compliance-and-error-budget",
            time_from="90d",
            interval="4h",
        )
    )

    panels.append(
        _timeseries_panel(
            panel_id=4,
            title="1B. How many minutes of 28-day error budget remain? (Integer Minutes out of 201m Budget)",
            subtitle_and_desc=(
                "Subtitle: Remaining error budget in integer minutes (201m allowed at 99.5% over 40,320m; recovers as bad minutes age past 28d) | Bad direction: <= 0 minutes.\n"
                "PCP Recording Rules: slo:pcp_win_lens_a_availability:budget_remaining_28d_min, slo:pcp_win_lens_b_intent:budget_remaining_28d_min"
            ),
            grid_pos={"h": 7, "w": 6, "x": 7, "y": 4},
            targets=[
                {
                    "datasource": _ds(),
                    "expr": "slo:pcp_win_lens_a_availability:budget_remaining_28d_min{host=~\"$host\"}",
                    "legendFormat": "Lens A Budget Left (min / 201m)",
                    "refId": "A",
                },
                {
                    "datasource": _ds(),
                    "expr": "slo:pcp_win_lens_b_intent:budget_remaining_28d_min{host=~\"$host\"}",
                    "legendFormat": "Lens B Intent Budget Left (min / 201m)",
                    "refId": "B",
                },
                {
                    "datasource": _ds(),
                    "expr": "vector(0)",
                    "legendFormat": "Budget Exhausted Floor (0 min)",
                    "refId": "C",
                },
            ],
            unit="m",
            y_min=-20.0,
            y_max=210.0,
            warn_threshold=40.0,
            crit_threshold=0.0,
            runbook_anchor="band-1-slo-compliance-and-error-budget",
            time_from="90d",
            interval="4h",
        )
    )

    panels.append(
        _timeseries_panel(
            panel_id=5,
            title="1C. Are expectations being missed right now? (Bad Minutes per 5-Minute Window, 0..5m Bars)",
            subtitle_and_desc=(
                "Subtitle: Count of bad minutes per 5m bucket over the active incident window, aligned with impact graphs below | Bad direction: higher (>=1 bad min in 5m + >=4 in 1h pages Fast Burn).\n"
                "PCP Recording Rules: slo:pcp_win_lens_a_availability:bad_min_5m, slo:pcp_win_lens_b_intent:bad_min_5m"
            ),
            grid_pos={"h": 7, "w": 6, "x": 13, "y": 4},
            targets=[
                {
                    "datasource": _ds(),
                    "expr": "slo:pcp_win_lens_a_availability:bad_min_5m{host=~\"$host\"}",
                    "legendFormat": "Lens A Bad Mins / 5m (Availability & Resilience)",
                    "refId": "A",
                },
                {
                    "datasource": _ds(),
                    "expr": "slo:pcp_win_lens_b_intent:bad_min_5m{host=~\"$host\"}",
                    "legendFormat": "Lens B Bad Mins / 5m (Intent, Coverage & Attribution)",
                    "refId": "B",
                },
            ],
            unit="m",
            y_min=0.0,
            y_max=5.0,
            warn_threshold=1.0,
            crit_threshold=4.0,
            runbook_anchor="multi-window-burn-rate-alerting",
            draw_style="bars",
            fill_opacity=80,
        )
    )

    panels.append(
        _table_panel(
            panel_id=6,
            title="1D. Which individual SLIs are breaching compliance, budget, or unknown share? (Worst-First Table)",
            subtitle_and_desc=(
                "Subtitle: All 10 SLIs (SLI-A1..A7 Availability + SLI-B1..B3 Intent) with 28d % Good Minutes, Budget Left (min), Last-1h Bad Mins, and Unknown Share % (>5% = Low Confidence) | Bad direction: lower compliance or >5% unknown."
            ),
            grid_pos={"h": 7, "w": 5, "x": 19, "y": 4},
            targets=[
                {
                    "datasource": _ds(),
                    "expr": (
                        "sort(100 * sum_over_time({__name__=~\"sli:pcp_win_.*:good_min\", host=~\"$host\"}[28d]) "
                        "/ clamp_min(sum_over_time({__name__=~\"sli:pcp_win_.*:good_min\", host=~\"$host\"}[28d]) "
                        "+ sum_over_time({__name__=~\"sli:pcp_win_.*:bad_min\", host=~\"$host\"}[28d]), 1))"
                    ),
                    "format": "table",
                    "instant": True,
                    "refId": "A",
                },
                {
                    "datasource": _ds(),
                    "expr": "100 * sum_over_time(slo:pcp_win_lens_a_availability:unknown_min{host=~\"$host\"}[28d]) / 40320",
                    "format": "table",
                    "instant": True,
                    "refId": "B",
                },
            ],
            runbook_anchor="sli-and-slo-registry-table",
        )
    )

    # =========================================================================
    # BAND 2: VERDICT STRIP & "WHAT IS WRONG" HYPOTHESIS (y=11, h=4)
    # Plain-English titles, one unified 4-level severity scale + Grey Unknown
    # =========================================================================
    verdict_mappings = [
        {"options": {"0": {"color": COLOR_UNKNOWN, "index": 0, "text": "UNKNOWN (Stale >30s)"}}, "type": "value"},
        {"options": {"1": {"color": COLOR_OK, "index": 1, "text": "OK (Healthy)"}}, "type": "value"},
        {"options": {"2": {"color": COLOR_WATCH, "index": 2, "text": "WATCH (Early Contention)"}}, "type": "value"},
        {"options": {"3": {"color": COLOR_WARNING, "index": 3, "text": "WARNING (Degraded)"}}, "type": "value"},
        {"options": {"4": {"color": COLOR_CRITICAL, "index": 4, "text": "CRITICAL (Impaired / Hurting Now)"}}, "type": "value"},
    ]
    verdict_steps = [
        {"color": COLOR_UNKNOWN, "value": None},
        {"color": COLOR_OK, "value": 1},
        {"color": COLOR_WATCH, "value": 2},
        {"color": COLOR_WARNING, "value": 3},
        {"color": COLOR_CRITICAL, "value": 4},
    ]

    panels.append(
        _stat_verdict_panel(
            panel_id=7,
            title="2A. Host Verdict: Hurting Now? (Resource Impact)",
            subtitle_and_desc=(
                "Subtitle: Overall host resource impact verdict with 30s staleness interlock | Bad direction: Warning (3) or Critical (4); Grey Unknown (0) if stale >30s.\n"
                "PCP Metrics: kernel.all.pressure.{cpu,memory,io,irq}.*.total, mem.util.commit_pct, filesys.full"
            ),
            grid_pos={"h": 4, "w": 5, "x": 0, "y": 11},
            expr=(
                # Highest tier wins: 1 + [any watch/warn/crit] + [any warn/crit] + [any crit].
                # Requires commit_pct and writable filesys_full to be present (else 0 = UNKNOWN),
                # while optional PSI terms default to 0 where absent (stock PCP-for-Windows).
                "(time() - max by(host) (timestamp(kernel_all_uptime{host=~\"$host\"})) <= bool 30)"
                " * on(host) ((count by(host) (mem_util_commit_pct{host=~\"$host\"}) >= bool 1) or on(host) (0 * max by(host) (hinv_ncpu{host=~\"$host\"})))"
                " * on(host) ((count by(host) (filesys_full{host=~\"$host\"} unless on(host, instname) (filesys_readonly{host=~\"$host\"} == 1)) >= bool 1) or on(host) (0 * max by(host) (hinv_ncpu{host=~\"$host\"})))"
                " * on(host) (1 + "
                "clamp_max(clamp_max(((max by(host) (kernel_all_pressure_cpu_some_pct{host=~\"$host\"})) > bool 10 or on(host) (0 * max by(host) (hinv_ncpu{host=~\"$host\"}))) + on(host) ((max by(host) (mem_util_commit_pct{host=~\"$host\"})) > bool 80 or on(host) (0 * max by(host) (hinv_ncpu{host=~\"$host\"}))), 1) + on(host) clamp_max(((max by(host) (kernel_all_pressure_cpu_some_pct{host=~\"$host\"})) > bool 25 or on(host) (0 * max by(host) (hinv_ncpu{host=~\"$host\"}))) + on(host) ((max by(host) (kernel_all_pressure_io_some_pct{host=~\"$host\"})) > bool 40 or on(host) (0 * max by(host) (hinv_ncpu{host=~\"$host\"}))) + on(host) ((max by(host) (mem_util_commit_pct{host=~\"$host\"})) > bool 85 or on(host) (0 * max by(host) (hinv_ncpu{host=~\"$host\"}))), 1) + on(host) clamp_max(((max by(host) (kernel_all_pressure_memory_full_pct{host=~\"$host\"})) > bool 10 or on(host) (0 * max by(host) (hinv_ncpu{host=~\"$host\"}))) + on(host) ((max by(host) (mem_util_commit_pct{host=~\"$host\"})) >= bool 92 or on(host) (0 * max by(host) (hinv_ncpu{host=~\"$host\"}))) + on(host) ((max by(host) (filesys_full{host=~\"$host\"} unless on(host, instname) (filesys_readonly{host=~\"$host\"} == 1))) >= bool 90 or on(host) (0 * max by(host) (hinv_ncpu{host=~\"$host\"}))), 1), 1) + on(host) "
                "clamp_max(clamp_max(((max by(host) (kernel_all_pressure_cpu_some_pct{host=~\"$host\"})) > bool 25 or on(host) (0 * max by(host) (hinv_ncpu{host=~\"$host\"}))) + on(host) ((max by(host) (kernel_all_pressure_io_some_pct{host=~\"$host\"})) > bool 40 or on(host) (0 * max by(host) (hinv_ncpu{host=~\"$host\"}))) + on(host) ((max by(host) (mem_util_commit_pct{host=~\"$host\"})) > bool 85 or on(host) (0 * max by(host) (hinv_ncpu{host=~\"$host\"}))), 1) + on(host) clamp_max(((max by(host) (kernel_all_pressure_memory_full_pct{host=~\"$host\"})) > bool 10 or on(host) (0 * max by(host) (hinv_ncpu{host=~\"$host\"}))) + on(host) ((max by(host) (mem_util_commit_pct{host=~\"$host\"})) >= bool 92 or on(host) (0 * max by(host) (hinv_ncpu{host=~\"$host\"}))) + on(host) ((max by(host) (filesys_full{host=~\"$host\"} unless on(host, instname) (filesys_readonly{host=~\"$host\"} == 1))) >= bool 90 or on(host) (0 * max by(host) (hinv_ncpu{host=~\"$host\"}))), 1), 1) + on(host) "
                "clamp_max(((max by(host) (kernel_all_pressure_memory_full_pct{host=~\"$host\"})) > bool 10 or on(host) (0 * max by(host) (hinv_ncpu{host=~\"$host\"}))) + on(host) ((max by(host) (mem_util_commit_pct{host=~\"$host\"})) >= bool 92 or on(host) (0 * max by(host) (hinv_ncpu{host=~\"$host\"}))) + on(host) ((max by(host) (filesys_full{host=~\"$host\"} unless on(host, instname) (filesys_readonly{host=~\"$host\"} == 1))) >= bool 90 or on(host) (0 * max by(host) (hinv_ncpu{host=~\"$host\"}))), 1)"
                ")"
            ),
            legend_format="Host Impact Verdict",
            mappings=verdict_mappings,
            thresholds_steps=verdict_steps,
            runbook_anchor="band-2-verdict-strip-and-staleness-interlock",
        )
    )

    panels.append(
        _stat_verdict_panel(
            panel_id=8,
            title="2B. Is the Availability Lens telemetry and rule engine healthy?",
            subtitle_and_desc=(
                "Subtitle: Is the observability service (pmcd, pmda_windows, pmda_sockets, pmie, pmhost) alive, fresh, and <2% CPU overhead? | Bad direction: Warning/Critical."
            ),
            grid_pos={"h": 4, "w": 5, "x": 5, "y": 11},
            expr=(
                "(time() - max by(host) (timestamp(kernel_all_uptime{host=~\"$host\"})) <= bool 30) * on(host) ("
                "1 + 3 * (1 - (sli:pcp_win_avail_pipeline:good_min{host=~\"$host\"} * on(host) sli:pcp_win_avail_freshness:good_min{host=~\"$host\"} * on(host) sli:pcp_win_avail_overhead:good_min{host=~\"$host\"}))"
                ")"
            ),
            legend_format="Availability Lens (SLI-A1..A3)",
            mappings=verdict_mappings,
            thresholds_steps=verdict_steps,
            runbook_anchor="lens-a-availability-and-resilience-slis",
        )
    )

    panels.append(
        _stat_verdict_panel(
            panel_id=9,
            title="2C. Is the Intent Lens covering all 6 domains, attribution & ESTATS?",
            subtitle_and_desc=(
                "Subtitle: Did the system deliver all 6 domains, resolve culprit PIDs/sockets in the same minute, and honor the ESTATS privilege contract? | Bad direction: Warning/Critical."
            ),
            grid_pos={"h": 4, "w": 5, "x": 10, "y": 11},
            expr=(
                "(time() - max by(host) (timestamp(kernel_all_uptime{host=~\"$host\"})) <= bool 30) * on(host) ("
                "1 + 3 * (1 - (sli:pcp_win_intent_coverage:good_min{host=~\"$host\"} * on(host) sli:pcp_win_intent_attribution:good_min{host=~\"$host\"} * on(host) sli:pcp_win_intent_estats:good_min{host=~\"$host\"}))"
                ")"
            ),
            legend_format="Functional Intent Lens (SLI-B1..B3)",
            mappings=verdict_mappings,
            thresholds_steps=verdict_steps,
            runbook_anchor="lens-b-functional-intent-and-value-slis",
        )
    )

    panels.append(
        {
            "gridPos": {"h": 4, "w": 9, "x": 15, "y": 11},
            "id": 10,
            "options": {
                "code": {"language": "markdown", "showLineNumbers": False, "showMiniMap": False},
                "content": (
                    "#### 2D. What Is Wrong, Cause Hypothesis & Six-Lens Holistic Posture (Neutral Text — Never Colored as a Status Tile)\n"
                    "- **Worst Subsystem Summary:** Inspect **Band 3 (Summary Signals / Pressure)** below to see whether **Memory**, **CPU/IRQ**, **Storage I/O**, or **Network/Sockets** crossed its dark-amber threshold first.\n"
                    "- **Six-Lens Holistic Verdict (`Unknown → Unhealthy → At risk → Watch → Healthy`):** Combines live **Lens 1 (Resource Impact)** with **Lens 2 Software Currency** (`Current · Lagging · End of life`), **Lens 3 Patch & KEV Currency** (`Patched · Exposed · Critically exposed` — *a patch counts only when running*), **Lens 4 Configuration Posture** (`Sound · Fragile · Hazardous` — *Hazardous amplifies Degraded to Impaired*), **Lens 5 Security & Defensiveness** (`Hardened · Baseline · Weak`), and **Lens 6 Observability Posture** (`Diagnosable · Partial · Blind`) → **[Inspect Live Six-Lens Strip in `pmhost` `/slo`](http://127.0.0.1:8765/slo)**\n"
                    "- **Cause Class Hypothesis (with Confidence & Evidence Link):**\n"
                    "  - *Hypothesis 1 — Unsupportable Workload (Demand Spike):* High stall pressure (`PSI > threshold`) accompanied by a proportional surge in process CPU/I/O or outbound TCP segments → **[Verify in Band 6 Attribution Tables](#)**\n"
                    "  - *Hypothesis 2 — Insufficient Resource / Hard-Limit Exhaustion:* Stall or allocation failure (`mem.util.commit_pct > 92%`, `filesys.full > 90%`, `free_ptes < 5000`) at normal workload volume → **[Verify in Band 5 Hard-Limit Headroom](#)**\n"
                    "  - *Hypothesis 3 — Transient Fault / Driver or Peer Anomaly:* Sudden DPC/ISR storm (`CPU-02`), NIC error burst (`NET-01`), or per-socket RTO backoff (`SCK-03`) correlated with a service/event transition → **[Verify in Band 7 Events](#)**"
                ),
                "mode": "markdown",
            },
            "title": "2D. What Is Wrong, Cause Class Hypothesis & Six-Lens Posture? (With Evidence Links)",
            "type": "text",
        }
    )

    # =========================================================================
    # BAND 3: SUMMARY SIGNALS / PRESSURE (% OF WALL TIME STALLED) (y=15, h=7)
    # Rate of .total counters (never re-averaging avg10!), 3 equal-width panels
    # =========================================================================
    panels.append(
        _timeseries_panel(
            panel_id=11,
            title="3A. Are tasks stalling for memory? (Memory Pressure: some & full % of wall time)",
            subtitle_and_desc=(
                "Subtitle: [Needs a PMDA exporting kernel.all.pressure.*; stock PCP-for-Windows has none, so this panel is empty there] Rate of kernel.all.pressure.memory.{some,full}.total as % of wall time + Windows hard-fault page-in stalls | Bad direction: higher (Watch >=1% some, Critical >=10% some or any non-zero full).\n"
                "PCP Metrics: kernel.all.pressure.memory.some.total, kernel.all.pressure.memory.full.total (derived: kernel.all.pressure.memory.{some,full}.pct)"
            ),
            grid_pos={"h": 7, "w": 8, "x": 0, "y": 15},
            targets=[
                {
                    "datasource": _ds(),
                    "expr": "rate(kernel_all_pressure_memory_some_total{host=~\"$host\"}[$__rate_interval]) / 1e4",
                    "legendFormat": "Memory Pressure — some (% wall time stalled)",
                    "refId": "A",
                },
                {
                    "datasource": _ds(),
                    "expr": "rate(kernel_all_pressure_memory_full_total{host=~\"$host\"}[$__rate_interval]) / 1e4",
                    "legendFormat": "Memory Pressure — full (% wall time all threads thrashing)",
                    "refId": "B",
                },
            ],
            unit="percent",
            y_min=0.0,
            y_max=25.0,
            warn_threshold=1.0,
            crit_threshold=10.0,
            runbook_anchor="band-3-summary-signals-and-psi-pressure",
        )
    )

    panels.append(
        _timeseries_panel(
            panel_id=12,
            title="3B. Are runnable threads stalling for a CPU or preempted by DPC/ISR? (CPU & IRQ Pressure %)",
            subtitle_and_desc=(
                "Subtitle: [Needs a PMDA exporting kernel.all.pressure.*; stock PCP-for-Windows has none, so this panel is empty there] Rate of kernel.all.pressure.cpu.some.total and kernel.all.pressure.irq.full.total as % of wall time | Bad direction: higher (Warning >=5%, Critical >=25% CPU some or >=15% IRQ/DPC full).\n"
                "PCP Metrics: kernel.all.pressure.cpu.some.total, kernel.all.pressure.irq.full.total (Rules: PSI-01, PSI-04)"
            ),
            grid_pos={"h": 7, "w": 8, "x": 8, "y": 15},
            targets=[
                {
                    "datasource": _ds(),
                    "expr": "rate(kernel_all_pressure_cpu_some_total{host=~\"$host\"}[$__rate_interval]) / 1e4",
                    "legendFormat": "CPU Pressure — some (% wall time runnable threads delayed)",
                    "refId": "A",
                },
                {
                    "datasource": _ds(),
                    "expr": "rate(kernel_all_pressure_irq_full_total{host=~\"$host\"}[$__rate_interval]) / 1e4",
                    "legendFormat": "IRQ/DPC Pressure — full (% wall time preempted by ISR+DPC)",
                    "refId": "B",
                },
            ],
            unit="percent",
            y_min=0.0,
            y_max=40.0,
            warn_threshold=5.0,
            crit_threshold=25.0,
            runbook_anchor="band-3-summary-signals-and-psi-pressure",
        )
    )

    panels.append(
        _timeseries_panel(
            panel_id=13,
            title="3C. Are threads blocked waiting on disk I/O completion? (Storage I/O Pressure: some & full %)",
            subtitle_and_desc=(
                "Subtitle: [Needs a PMDA exporting kernel.all.pressure.*; stock PCP-for-Windows has none, so this panel is empty there] Rate of kernel.all.pressure.io.{some,full}.total as % of wall time | Bad direction: higher (Warning >=10% some, Critical >=40% some or >=20% full).\n"
                "PCP Metrics: kernel.all.pressure.io.some.total, kernel.all.pressure.io.full.total (Rule: PSI-03)"
            ),
            grid_pos={"h": 7, "w": 8, "x": 16, "y": 15},
            targets=[
                {
                    "datasource": _ds(),
                    "expr": "rate(kernel_all_pressure_io_some_total{host=~\"$host\"}[$__rate_interval]) / 1e4",
                    "legendFormat": "I/O Pressure — some (% wall time >=1 thread blocked on disk)",
                    "refId": "A",
                },
                {
                    "datasource": _ds(),
                    "expr": "rate(kernel_all_pressure_io_full_total{host=~\"$host\"}[$__rate_interval]) / 1e4",
                    "legendFormat": "I/O Pressure — full (% wall time host I/O-bound)",
                    "refId": "B",
                },
            ],
            unit="percent",
            y_min=0.0,
            y_max=50.0,
            warn_threshold=10.0,
            crit_threshold=40.0,
            runbook_anchor="band-3-summary-signals-and-psi-pressure",
        )
    )

    # =========================================================================
    # BAND 4A: MEMORY IMPACT ROW (y=22, h=7) — Canonical Order #1: Memory
    # =========================================================================
    panels.append(
        _timeseries_panel(
            panel_id=14,
            title="4A.1 Are tasks stalling on synchronous hard page-in reads? (Pages Input/sec)",
            subtitle_and_desc=(
                "Subtitle: Hard page fault disk reads per second (mem.page_reads & swap.pagesin) | Bad direction: higher (Warning >=50 pages/s, Critical >=250 pages/s under memory pressure, Rule MEM-03).\n"
                "PCP Metrics: mem.page_reads, swap.pagesin, mem.cache.faults"
            ),
            grid_pos={"h": 7, "w": 6, "x": 0, "y": 22},
            targets=[
                {
                    "datasource": _ds(),
                    "expr": "rate(mem_page_reads{host=~\"$host\"}[$__rate_interval])",
                    "legendFormat": "Hard Page Reads / sec (mem.page_reads)",
                    "refId": "A",
                },
                {
                    "datasource": _ds(),
                    "expr": "rate(swap_pagesin{host=~\"$host\"}[$__rate_interval])",
                    "legendFormat": "Pagefile Pages In / sec (swap.pagesin)",
                    "refId": "B",
                },
            ],
            unit="ops",
            y_min=0.0,
            y_max=400.0,
            warn_threshold=50.0,
            crit_threshold=250.0,
            runbook_anchor="row-4a-memory-impact",
        )
    )

    panels.append(
        _timeseries_panel(
            panel_id=15,
            title="4A.2 Is the Modified Page List building a dirty-page flush backlog?",
            subtitle_and_desc=(
                "Subtitle: Modified (dirty) page list share of physical RAM waiting to flush to disk | Bad direction: higher (Warning >=10% of RAM, Critical >=15% of RAM, Rule MEM-06).\n"
                "PCP Metrics: mem.windows.modified_page_list_bytes, mem.physmem, mem.pages_output"
            ),
            grid_pos={"h": 7, "w": 6, "x": 6, "y": 22},
            targets=[
                {
                    "datasource": _ds(),
                    "expr": "100 * mem_windows_modified_page_list_bytes{host=~\"$host\"} / clamp_min(mem_physmem{host=~\"$host\"} * 1024, 1)",
                    "legendFormat": "Modified Page List (% of Physical RAM)",
                    "refId": "A",
                },
                {
                    "datasource": _ds(),
                    "expr": "100 * mem_windows_standby_reserve_bytes{host=~\"$host\"} / clamp_min(mem_physmem{host=~\"$host\"} * 1024, 1)",
                    "legendFormat": "Standby Reserve List (% of Physical RAM)",
                    "refId": "B",
                },
            ],
            unit="percent",
            y_min=0.0,
            y_max=30.0,
            warn_threshold=10.0,
            crit_threshold=15.0,
            runbook_anchor="row-4a-memory-impact",
        )
    )

    panels.append(
        _timeseries_panel(
            panel_id=16,
            title="4A.3 Did the Windows Kernel signal LowMemoryResourceNotification? (Working-Set Trim Events)",
            subtitle_and_desc=(
                "Subtitle: Continuous 0/1 state of Windows kernel LowMemoryResourceNotification watermark (gap = missing telemetry) | Bad direction: 1 (Active working-set trim / OOM pressure, Rule PSI-02).\n"
                "PCP Metrics: mem.windows.low_memory_notification, mem.windows.high_memory_notification"
            ),
            grid_pos={"h": 7, "w": 6, "x": 12, "y": 22},
            targets=[
                {
                    "datasource": _ds(),
                    "expr": "mem_windows_low_memory_notification{host=~\"$host\"}",
                    "legendFormat": "LowMemoryResourceNotification (1 = Active Trim)",
                    "refId": "A",
                },
            ],
            unit="short",
            y_min=0.0,
            y_max=1.2,
            warn_threshold=0.5,
            crit_threshold=1.0,
            runbook_anchor="row-4a-memory-impact",
            draw_style="bars",
            fill_opacity=70,
        )
    )

    panels.append(
        _timeseries_panel(
            panel_id=17,
            title="4A.4 Is a kernel driver leaking Non-Paged Pool memory? (% of Physical RAM)",
            subtitle_and_desc=(
                "Subtitle: Kernel Non-Paged Pool resident allocation as % of physical RAM | Bad direction: higher or steady upward slope (Warning >=10% RAM, Critical >=15% RAM, Rule MEM-04).\n"
                "PCP Metrics: mem.pool.non_paged_bytes, mem.pool.paged_resident_bytes, mem.physmem"
            ),
            grid_pos={"h": 7, "w": 6, "x": 18, "y": 22},
            targets=[
                {
                    "datasource": _ds(),
                    "expr": "100 * mem_pool_non_paged_bytes{host=~\"$host\"} / clamp_min(mem_physmem{host=~\"$host\"} * 1024, 1)",
                    "legendFormat": "Non-Paged Pool (% of Physical RAM)",
                    "refId": "A",
                },
                {
                    "datasource": _ds(),
                    "expr": "100 * mem_pool_paged_resident_bytes{host=~\"$host\"} / clamp_min(mem_physmem{host=~\"$host\"} * 1024, 1)",
                    "legendFormat": "Paged Pool Resident (% of Physical RAM)",
                    "refId": "B",
                },
            ],
            unit="percent",
            y_min=0.0,
            y_max=25.0,
            warn_threshold=10.0,
            crit_threshold=15.0,
            runbook_anchor="row-4a-memory-impact",
        )
    )

    # =========================================================================
    # BAND 4B: CPU IMPACT ROW (y=29, h=7) — Canonical Order #2: CPU
    # =========================================================================
    panels.append(
        _timeseries_panel(
            panel_id=18,
            title="4B.1 Are drivers or hardware interrupts stealing CPU time? (Host DPC + ISR %)",
            subtitle_and_desc=(
                "Subtitle: Host-wide Deferred Procedure Call (DPC / softirq) and Hardware Interrupt (ISR) % of CPU capacity | Bad direction: higher (Warning >=8%, Critical >=15%, Rule CPU-02).\n"
                "PCP Metrics: kernel.all.cpu.util.dpc (kernel.all.cpu.irq.soft), kernel.all.cpu.util.intr (kernel.all.cpu.irq.hard)"
            ),
            grid_pos={"h": 7, "w": 6, "x": 0, "y": 29},
            targets=[
                {
                    "datasource": _ds(),
                    "expr": "kernel_all_cpu_util_dpc{host=~\"$host\"}",
                    "legendFormat": "DPC / Softirq Time % (kernel.all.cpu.util.dpc)",
                    "refId": "A",
                },
                {
                    "datasource": _ds(),
                    "expr": "kernel_all_cpu_util_intr{host=~\"$host\"}",
                    "legendFormat": "Hardware ISR Time % (kernel.all.cpu.util.intr)",
                    "refId": "B",
                },
            ],
            unit="percent",
            y_min=0.0,
            y_max=30.0,
            warn_threshold=8.0,
            crit_threshold=15.0,
            runbook_anchor="row-4b-cpu-impact",
        )
    )

    panels.append(
        _timeseries_panel(
            panel_id=19,
            title="4B.2 Is a single logical CPU core pinned by a DPC or ISR storm? (Top Cores + Median %)",
            subtitle_and_desc=(
                "Subtitle: Per-CPU DPC + ISR time % for top cores vs median core (Review Fix 3.5: readable on high-core-count hosts) | Bad direction: any single core >=40% (Rule CPU-02).\n"
                "PCP Metrics: kernel.percpu.cpu.dpc, kernel.percpu.cpu.intr"
            ),
            grid_pos={"h": 7, "w": 6, "x": 6, "y": 29},
            targets=[
                {
                    "datasource": _ds(),
                    "expr": "topk(8, 100 * (rate(kernel_percpu_cpu_dpc{host=~\"$host\"}[$__rate_interval]) + rate(kernel_percpu_cpu_intr{host=~\"$host\"}[$__rate_interval])))",
                    "legendFormat": "Core {{instname}} (DPC + ISR %)",
                    "refId": "A",
                },
                {
                    "datasource": _ds(),
                    "expr": "quantile(0.50, 100 * (rate(kernel_percpu_cpu_dpc{host=~\"$host\"}[$__rate_interval]) + rate(kernel_percpu_cpu_intr{host=~\"$host\"}[$__rate_interval])))",
                    "legendFormat": "Median Core (P50 DPC + ISR %)",
                    "refId": "B",
                },
            ],
            unit="percent",
            y_min=0.0,
            y_max=60.0,
            warn_threshold=20.0,
            crit_threshold=40.0,
            runbook_anchor="row-4b-cpu-impact",
        )
    )

    panels.append(
        _timeseries_panel(
            panel_id=20,
            title="4B.3 Are runnable threads queuing for a processor? (Queue Length Divided by Logical CPUs)",
            subtitle_and_desc=(
                "Subtitle: System Processor Queue Length divided by logical processors (Review Fix T6) + 1m load per core | Bad direction: higher (Warning >=1.0/core, Critical >=2.0/core, Rule CPU-05).\n"
                "PCP Metrics: kernel.all.runnable, hinv.ncpu, kernel.all.load"
            ),
            grid_pos={"h": 7, "w": 6, "x": 12, "y": 29},
            targets=[
                {
                    "datasource": _ds(),
                    "expr": "kernel_all_runnable{host=~\"$host\"} / clamp_min(hinv_ncpu{host=~\"$host\"}, 1)",
                    "legendFormat": "Runnable Queue / Logical CPU (kernel.all.runnable / ncpu)",
                    "refId": "A",
                },
                {
                    "datasource": _ds(),
                    "expr": "max by(host) (kernel_all_load{host=~\"$host\", instname=\"1 minute\"}) / clamp_min(max by(host) (hinv_ncpu{host=~\"$host\"}), 1)",
                    "legendFormat": "1m Load Average / Logical CPU",
                    "refId": "B",
                },
            ],
            unit="short",
            y_min=0.0,
            y_max=4.0,
            warn_threshold=1.0,
            crit_threshold=2.0,
            runbook_anchor="row-4b-cpu-impact",
        )
    )

    panels.append(
        _timeseries_panel(
            panel_id=21,
            title="4B.4 Are CPUs thermally throttled or delayed by Hyper-V VP wait? (Frequency %, Thermal Headroom & VP Steal %)",
            subtitle_and_desc=(
                "Subtitle: P50/P01 core frequency %, CPU package thermal headroom %, and Hyper-V VP wait/run ratio % (Gates 4 & 5) | Bad direction: lower freq (<75%) or higher VP wait (>10%, Rules CPU-06, HDW-01, HYV-01).\n"
                "PCP Metrics: kernel.percpu.cpu.throttle_pct, hardware.cpu.pkg_temp_c, hardware.cpu.tjmax_c, hyperv.vm.cpu.wait_ms"
            ),
            grid_pos={"h": 7, "w": 6, "x": 18, "y": 29},
            targets=[
                {
                    "datasource": _ds(),
                    "expr": "quantile by(host) (0.50, kernel_percpu_cpu_throttle_pct{host=~\"$host\"})",
                    "legendFormat": "P50 Core Frequency (% of Nominal Max MHz)",
                    "refId": "A",
                },
                {
                    "datasource": _ds(),
                    "expr": "quantile by(host) (0.01, kernel_percpu_cpu_throttle_pct{host=~\"$host\"})",
                    "legendFormat": "P01 Worst/Throttled Core Frequency (% of Nominal Max MHz)",
                    "refId": "B",
                },
                {
                    "datasource": _ds(),
                    "expr": "100 * rate(hyperv_vm_cpu_wait_ms{host=~\"$host\"}[$__rate_interval]) / clamp_min(rate(hyperv_vm_cpu_run_ms{host=~\"$host\"}[$__rate_interval]), 1)",
                    "legendFormat": "Hyper-V VP {{instname}} Dispatch Wait / Steal Ratio (% — HYV-01)",
                    "refId": "C",
                },
            ],
            unit="percent",
            y_min=0.0,
            y_max=110.0,
            warn_threshold=85.0,
            crit_threshold=75.0,
            runbook_anchor="row-4b-cpu-impact",
        )
    )

    # =========================================================================
    # BAND 4C: STORAGE IMPACT ROW (y=36, h=7) — Canonical Order #3: Storage
    # Separate graphs for Read and Write Latency (P50 + P99 + labelled mean)
    # =========================================================================
    panels.append(
        _timeseries_panel(
            panel_id=22,
            title="4C.1 How long do disk reads wait? (Read Latency: P50, P99 & Device Mean in ms)",
            subtitle_and_desc=(
                "Subtitle: Separate Read mode — P50 (median) and P99 (tail) read latency alongside counter-derived per-device mean (explicitly labelled 'mean' per Guide p.5) | Bad direction: higher (Warning >=15ms, Critical >=35ms).\n"
                "PCP Metrics: disk.dev.read_time, disk.dev.read, disk.dev.average.read_time"
            ),
            grid_pos={"h": 7, "w": 6, "x": 0, "y": 36},
            targets=[
                {
                    "datasource": _ds(),
                    "expr": "quantile by(host) (0.50, rate(disk_dev_read_time{host=~\"$host\"}[$__rate_interval]) / clamp_min(rate(disk_dev_read{host=~\"$host\"}[$__rate_interval]), 1))",
                    "legendFormat": "Read Latency P50 (Median ms)",
                    "refId": "A",
                },
                {
                    "datasource": _ds(),
                    "expr": "quantile by(host) (0.99, rate(disk_dev_read_time{host=~\"$host\"}[$__rate_interval]) / clamp_min(rate(disk_dev_read{host=~\"$host\"}[$__rate_interval]), 1))",
                    "legendFormat": "Read Latency P99 (Tail ms)",
                    "refId": "B",
                },
                {
                    "datasource": _ds(),
                    "expr": "rate(disk_dev_read_time{host=~\"$host\"}[$__rate_interval]) / clamp_min(rate(disk_dev_read{host=~\"$host\"}[$__rate_interval]), 1)",
                    "legendFormat": "Disk {{instname}} Read Await (counter mean ms)",
                    "refId": "C",
                },
            ],
            unit="ms",
            y_min=0.0,
            y_max=60.0,
            warn_threshold=15.0,
            crit_threshold=35.0,
            runbook_anchor="row-4c-storage-impact",
        )
    )

    panels.append(
        _timeseries_panel(
            panel_id=23,
            title="4C.2 How long do disk writes wait? (Write Latency: P50, P99 & Device Mean in ms)",
            subtitle_and_desc=(
                "Subtitle: Separate Write mode — P50 (median) and P99 (tail) write latency alongside counter-derived per-device mean (explicitly labelled 'mean' per Guide p.5) | Bad direction: higher (Warning >=15ms, Critical >=35ms).\n"
                "PCP Metrics: disk.dev.write_time, disk.dev.write, disk.dev.average.write_time"
            ),
            grid_pos={"h": 7, "w": 6, "x": 6, "y": 36},
            targets=[
                {
                    "datasource": _ds(),
                    "expr": "quantile by(host) (0.50, rate(disk_dev_write_time{host=~\"$host\"}[$__rate_interval]) / clamp_min(rate(disk_dev_write{host=~\"$host\"}[$__rate_interval]), 1))",
                    "legendFormat": "Write Latency P50 (Median ms)",
                    "refId": "A",
                },
                {
                    "datasource": _ds(),
                    "expr": "quantile by(host) (0.99, rate(disk_dev_write_time{host=~\"$host\"}[$__rate_interval]) / clamp_min(rate(disk_dev_write{host=~\"$host\"}[$__rate_interval]), 1))",
                    "legendFormat": "Write Latency P99 (Tail ms)",
                    "refId": "B",
                },
                {
                    "datasource": _ds(),
                    "expr": "rate(disk_dev_write_time{host=~\"$host\"}[$__rate_interval]) / clamp_min(rate(disk_dev_write{host=~\"$host\"}[$__rate_interval]), 1)",
                    "legendFormat": "Disk {{instname}} Write Await (counter mean ms)",
                    "refId": "C",
                },
            ],
            unit="ms",
            y_min=0.0,
            y_max=60.0,
            warn_threshold=15.0,
            crit_threshold=35.0,
            runbook_anchor="row-4c-storage-impact",
        )
    )

    panels.append(
        _timeseries_panel(
            panel_id=24,
            title="4C.3 Are storage request queues backing up? (Per-Device Queue Length)",
            subtitle_and_desc=(
                "Subtitle: Current physical disk request queue depth (disk.dev.queue_len / disk.dev.queuelen) | Bad direction: higher (Warning >=2, Critical >4 sustained, Rule DSK-02).\n"
                "PCP Metrics: disk.dev.queue_len (derived alias: disk.dev.queuelen)"
            ),
            grid_pos={"h": 7, "w": 6, "x": 12, "y": 36},
            targets=[
                {
                    "datasource": _ds(),
                    "expr": "max_over_time(disk_dev_queue_len{host=~\"$host\"}[$__interval])",
                    "legendFormat": "Disk {{instname}} Max Queue Depth",
                    "refId": "A",
                },
            ],
            unit="short",
            y_min=0.0,
            y_max=10.0,
            warn_threshold=2.0,
            crit_threshold=4.0,
            runbook_anchor="row-4c-storage-impact",
        )
    )

    panels.append(
        _timeseries_panel(
            panel_id=25,
            title="4C.4 Are I/O requests fragmenting, intercepted by FltMgr, or wearing NVMe drives? (Split I/O %, NVMe Wear % & S2D Miss %)",
            subtitle_and_desc=(
                "Subtitle: Split I/O ratio %, NVMe SMART wear % (Gate 2), and S2D read cache miss % | Bad direction: higher (>10% Watch, >20% Critical, Rules DSK-03, STR-01, STR-02, ETW-01).\n"
                "PCP Metrics: disk.dev.split_io, disk.nvme.wear_pct, disk.nvme.temp_celsius, disk.fltmgr.injected_latency_us, etw.disk.p99_latency_us"
            ),
            grid_pos={"h": 7, "w": 6, "x": 18, "y": 36},
            targets=[
                {
                    "datasource": _ds(),
                    "expr": "100 * rate(disk_dev_split_io{host=~\"$host\"}[$__rate_interval]) / clamp_min(rate(disk_dev_total{host=~\"$host\"}[$__rate_interval]), 1)",
                    "legendFormat": "Disk {{instname}} Split I/O Ratio (%)",
                    "refId": "A",
                },
                {
                    "datasource": _ds(),
                    "expr": "disk_nvme_wear_pct{host=~\"$host\"}",
                    "legendFormat": "NVMe {{instname}} SMART Wear Used (% — STR-02)",
                    "refId": "B",
                },
                {
                    "datasource": _ds(),
                    "expr": "100 - disk_s2d_read_cache_hit_pct{host=~\"$host\"}",
                    "legendFormat": "S2D Pool {{instname}} Read Cache Miss (%)",
                    "refId": "C",
                },
            ],
            unit="percent",
            y_min=0.0,
            y_max=40.0,
            warn_threshold=10.0,
            crit_threshold=20.0,
            runbook_anchor="row-4c-storage-impact",
        )
    )

    # =========================================================================
    # BAND 4D: NETWORK & PER-SOCKET IMPACT ROW (y=43, h=7) — Canonical Order #4
    # P50 & P99 Socket RTT together; Retransmit Ratio with demand normaliser
    # =========================================================================
    panels.append(
        _timeseries_panel(
            panel_id=26,
            title="4D.1 What is the per-socket TCP Round-Trip Time? (P50 Typical vs P99 Tail RTT in ms)",
            subtitle_and_desc=(
                "Subtitle: P50 (median) and P99 (tail) per-socket smoothed RTT across active ESTAB sockets from RFC 4898 ESTATS (Guide p.5: P50 & P99 together) | Bad direction: higher (Warning >=100ms, Critical >250ms, Rule SCK-01).\n"
                "PCP Metrics: network.persocket.round_trip.rtt, network.persocket.round_trip.rttvar, network.persocket.minrtt"
            ),
            grid_pos={"h": 7, "w": 6, "x": 0, "y": 43},
            targets=[
                {
                    "datasource": _ds(),
                    "expr": "quantile by(host) (0.50, network_persocket_round_trip_rtt{host=~\"$host\"} > 0)",
                    "legendFormat": "P50 Socket RTT (Typical Customer / Peer)",
                    "refId": "A",
                },
                {
                    "datasource": _ds(),
                    "expr": "quantile by(host) (0.99, network_persocket_round_trip_rtt{host=~\"$host\"} > 0)",
                    "legendFormat": "P99 Socket RTT (Tail Customer / Peer)",
                    "refId": "B",
                },
                {
                    "datasource": _ds(),
                    "expr": "max by(host) (network_persocket_round_trip_rtt{host=~\"$host\"})",
                    "legendFormat": "Max Single-Socket RTT",
                    "refId": "C",
                },
            ],
            unit="ms",
            y_min=0.0,
            y_max=350.0,
            warn_threshold=100.0,
            crit_threshold=250.0,
            runbook_anchor="row-4d-network-and-socket-impact",
        )
    )

    panels.append(
        _timeseries_panel(
            panel_id=27,
            title="4D.2 What percentage of outbound TCP segments are retransmitted? (Retransmit Ratio %)",
            subtitle_and_desc=(
                "Subtitle: Rate of network.tcp.retranssegs / network.tcp.outsegs as %, plus per-socket retransmissions | Bad direction: higher (Warning >=0.5%, Critical >5% when outsegs >50/s, Rule NET-03).\n"
                "PCP Metrics: network.tcp.retranssegs, network.tcp.outsegs, network.persocket.rate.bytes_retrans"
            ),
            grid_pos={"h": 7, "w": 6, "x": 6, "y": 43},
            targets=[
                {
                    "datasource": _ds(),
                    "expr": "100 * rate(network_tcp_retranssegs{host=~\"$host\"}[$__rate_interval]) / clamp_min(rate(network_tcp_outsegs{host=~\"$host\"}[$__rate_interval]), 1)",
                    "legendFormat": "Host IPv4 TCP Retransmit Ratio (%)",
                    "refId": "A",
                },
                {
                    "datasource": _ds(),
                    "expr": "100 * rate(network_tcp6_retranssegs{host=~\"$host\"}[$__rate_interval]) / clamp_min(rate(network_tcp6_outsegs{host=~\"$host\"}[$__rate_interval]), 1)",
                    "legendFormat": "Host IPv6 TCP Retransmit Ratio (%)",
                    "refId": "B",
                },
            ],
            unit="percent",
            y_min=0.0,
            y_max=10.0,
            warn_threshold=0.5,
            crit_threshold=5.0,
            runbook_anchor="row-4d-network-and-socket-impact",
        )
    )

    panels.append(
        _timeseries_panel(
            panel_id=28,
            title="4D.3 Are TCP connections failing, resetting, or stuck in exponential RTO backoff?",
            subtitle_and_desc=(
                "Subtitle: TCP connection attempt failures + established resets per second (NET-04) and sockets with backoff >=3 (SCK-03) | Bad direction: higher (Warning >=5/s, Critical >25/s or any socket backoff >=3).\n"
                "PCP Metrics: network.tcp.attemptfails, network.tcp.estabresets, network.persocket.backoff"
            ),
            grid_pos={"h": 7, "w": 6, "x": 12, "y": 43},
            targets=[
                {
                    "datasource": _ds(),
                    "expr": "rate(network_tcp_attemptfails{host=~\"$host\"}[$__rate_interval]) + rate(network_tcp_estabresets{host=~\"$host\"}[$__rate_interval])",
                    "legendFormat": "TCP Attempt Fails + Estab Resets / sec (NET-04)",
                    "refId": "A",
                },
                {
                    "datasource": _ds(),
                    "expr": "count by(host) (network_persocket_backoff{host=~\"$host\"} >= 3) or on(host) (0 * max by(host) (hinv_ncpu{host=~\"$host\"}))",
                    "legendFormat": "Sockets Stuck in RTO Backoff >= 3 (SCK-03)",
                    "refId": "B",
                },
            ],
            unit="ops",
            y_min=0.0,
            y_max=40.0,
            warn_threshold=5.0,
            crit_threshold=25.0,
            runbook_anchor="row-4d-network-and-socket-impact",
        )
    )

    panels.append(
        _timeseries_panel(
            panel_id=29,
            title="4D.4 Are sockets stalled in Send-Q or Recv-Q Buffer Backlog? (P50 & P99 Socket Backlog in KiB)",
            subtitle_and_desc=(
                "Subtitle: P50 (median) and P99 (tail) per-socket Send-Q and Recv-Q buffer backlog in KiB (single unit: KiB, Rule SCK-02) | Bad direction: higher (Warning >=256 KiB, Critical >=1024 KiB).\n"
                "PCP Metrics: network.persocket.sendq, network.persocket.recvq"
            ),
            grid_pos={"h": 7, "w": 6, "x": 18, "y": 43},
            targets=[
                {
                    "datasource": _ds(),
                    "expr": "quantile by(host) (0.50, network_persocket_sendq{host=~\"$host\"}) / 1024",
                    "legendFormat": "P50 Socket Send-Q Backlog (KiB)",
                    "refId": "A",
                },
                {
                    "datasource": _ds(),
                    "expr": "quantile by(host) (0.99, network_persocket_sendq{host=~\"$host\"}) / 1024",
                    "legendFormat": "P99 Socket Send-Q Backlog (KiB, SCK-02)",
                    "refId": "B",
                },
                {
                    "datasource": _ds(),
                    "expr": "quantile by(host) (0.99, network_persocket_recvq{host=~\"$host\"}) / 1024",
                    "legendFormat": "P99 Socket Recv-Q Backlog (KiB)",
                    "refId": "C",
                },
            ],
            unit="kbytes",
            y_min=0.0,
            y_max=1536.0,
            warn_threshold=256.0,
            crit_threshold=1024.0,
            runbook_anchor="row-4d-network-and-socket-impact",
        )
    )

    # =========================================================================
    # BAND 5: HARD-LIMIT HEADROOM (y=50, h=7)
    # Hard limits fail requests outright with zero prior pressure (Guide Fix T1)
    # =========================================================================
    panels.append(
        _timeseries_panel(
            panel_id=30,
            title="5A. Will VirtualAlloc fail from Windows Commit Limit exhaustion? (Commit Charge % of Limit)",
            subtitle_and_desc=(
                "Subtitle: mem.util.commit_pct (100 * mem.util.committed / mem.util.commit_limit) & Pagefile % used | Bad direction: higher (Warning >=85%, Critical >=92% -> VirtualAlloc OOM, Rule MEM-02).\n"
                "PCP Metrics: mem.util.commit_pct, mem.windows.pagefile.pct_used"
            ),
            grid_pos={"h": 7, "w": 6, "x": 0, "y": 50},
            targets=[
                {
                    "datasource": _ds(),
                    "expr": "mem_util_commit_pct{host=~\"$host\"}",
                    "legendFormat": "System Commit Charge (% of Commit Limit)",
                    "refId": "A",
                },
                {
                    "datasource": _ds(),
                    "expr": "max by(host) (mem_windows_pagefile_pct_used{host=~\"$host\"})",
                    "legendFormat": "Pagefile Usage (% of Pagefile Capacity)",
                    "refId": "B",
                },
            ],
            unit="percent",
            y_min=0.0,
            y_max=100.0,
            warn_threshold=85.0,
            crit_threshold=92.0,
            runbook_anchor="band-5-hard-limit-headroom",
        )
    )

    panels.append(
        _timeseries_panel(
            panel_id=31,
            title="5B. Are mounted NTFS/ReFS volumes running out of disk space? (Volume Capacity Used %)",
            subtitle_and_desc=(
                "Subtitle: Percentage of capacity used on each writable fixed volume (filesys.full) | Bad direction: higher (Warning >=80%, Critical >=90%, Rule DSK-01 / FS-01).\n"
                "PCP Metrics: filesys.full, filesys.avail, filesys.capacity"
            ),
            grid_pos={"h": 7, "w": 6, "x": 6, "y": 50},
            targets=[
                {
                    "datasource": _ds(),
                    "expr": "(filesys_full{host=~\"$host\"} unless on(host, instname) (filesys_readonly{host=~\"$host\"} == 1))",
                    "legendFormat": "Volume {{instname}} Used (%)",
                    "refId": "A",
                },
            ],
            unit="percent",
            y_min=0.0,
            y_max=100.0,
            warn_threshold=80.0,
            crit_threshold=90.0,
            runbook_anchor="band-5-hard-limit-headroom",
        )
    )

    panels.append(
        _timeseries_panel(
            panel_id=32,
            title="5C. Are Executive Handles, Threads, or Kernel Sync Objects leaking toward limits?",
            subtitle_and_desc=(
                "Subtitle: Open NT Executive Handles (threshold 250k, PRC-01), Threads (threshold 10k, PRC-03), and Mutexes (threshold 25k, PRC-02) as % of ceiling | Bad direction: higher (>=80% Watch, >=95% Critical).\n"
                "PCP Metrics: kernel.windows.objects.handles, kernel.num_threads, kernel.windows.objects.mutexes, mem.system.free_ptes"
            ),
            grid_pos={"h": 7, "w": 6, "x": 12, "y": 50},
            targets=[
                {
                    "datasource": _ds(),
                    "expr": "100 * kernel_windows_objects_handles{host=~\"$host\"} / 250000",
                    "legendFormat": "Executive Handles (% of 250k Ceiling, PRC-01)",
                    "refId": "A",
                },
                {
                    "datasource": _ds(),
                    "expr": "100 * kernel_num_threads{host=~\"$host\"} / 10000",
                    "legendFormat": "System Threads (% of 10k Ceiling, PRC-03)",
                    "refId": "B",
                },
                {
                    "datasource": _ds(),
                    "expr": "100 * kernel_windows_objects_mutexes{host=~\"$host\"} / 25000",
                    "legendFormat": "Kernel Mutexes (% of 25k Ceiling, PRC-02)",
                    "refId": "C",
                },
            ],
            unit="percent",
            y_min=0.0,
            y_max=100.0,
            warn_threshold=80.0,
            crit_threshold=95.0,
            runbook_anchor="band-5-hard-limit-headroom",
        )
    )

    panels.append(
        _timeseries_panel(
            panel_id=33,
            title="5D. Are CLOSE-WAIT socket leaks or Ephemeral Port exhaustion accumulating?",
            subtitle_and_desc=(
                "Subtitle: Count of sockets stuck in CLOSE-WAIT (threshold 50, Rule SCK-04 / SOCK-04) and total ephemeral port usage (% of 16,384 dynamic port range) | Bad direction: higher.\n"
                "PCP Metrics: network.persocket.state, network.tcp.currestab"
            ),
            grid_pos={"h": 7, "w": 6, "x": 18, "y": 50},
            targets=[
                {
                    "datasource": _ds(),
                    "expr": "count by(host) (network_persocket_state{host=~\"$host\"} == 8) or on(host) (0 * max by(host) (hinv_ncpu{host=~\"$host\"}))",
                    "legendFormat": "CLOSE-WAIT Leaked Sockets (Count, SCK-04 >50)",
                    "refId": "A",
                },
                {
                    "datasource": _ds(),
                    "expr": "100 * count by(host) (network_persocket_state{host=~\"$host\"}) / 16384",
                    "legendFormat": "Active TCP Sockets (% of 16,384 Ephemeral Port Range)",
                    "refId": "B",
                },
            ],
            unit="short",
            y_min=0.0,
            y_max=100.0,
            warn_threshold=25.0,
            crit_threshold=50.0,
            runbook_anchor="band-5-hard-limit-headroom",
        )
    )

    # =========================================================================
    # BAND 6: ATTRIBUTION — WHO IS CAUSING IT? (y=57, h=8)
    # Delivers Functional Intent SLI-B2: Same-minute PID & Socket Attribution
    # =========================================================================
    panels.append(
        _table_panel(
            panel_id=34,
            title="6A. Which processes are driving CPU time, Page Faults, and Handle growth? (Top 10 by CPU & Faults)",
            subtitle_and_desc=(
                "Subtitle: Top 10 processes by CPU rate, page fault rate, open handles, and thread count | Delivers Intent SLI-B2.\n"
                "PCP Metrics: process.psinfo.{pid,cpu_time,page_faults,nhandles,nthreads}"
            ),
            grid_pos={"h": 8, "w": 8, "x": 0, "y": 57},
            targets=[
                {
                    "datasource": _ds(),
                    "expr": "topk(10, 100 * rate(process_psinfo_cpu_time{host=~\"$host\"}[$__rate_interval]) / on(host) group_left hinv_ncpu{host=~\"$host\"})",
                    "format": "table",
                    "instant": True,
                    "refId": "A",
                },
                {
                    "datasource": _ds(),
                    "expr": "topk(10, rate(process_psinfo_page_faults{host=~\"$host\"}[$__rate_interval]))",
                    "format": "table",
                    "instant": True,
                    "refId": "B",
                },
            ],
            runbook_anchor="band-6-attribution-who-is-causing-it",
        )
    )

    panels.append(
        _table_panel(
            panel_id=35,
            title="6B. Which processes are driving Private Commit Charge, Working Set RSS, and Disk I/O? (Top 10)",
            subtitle_and_desc=(
                "Subtitle: Top 10 processes by Private Commit Bytes, Working Set RSS, and Read+Write I/O throughput | Delivers Intent SLI-B2.\n"
                "PCP Metrics: process.memory.{private,rss,page_file,pool_nonpaged}, process.io.{read_bytes,write_bytes}"
            ),
            grid_pos={"h": 8, "w": 8, "x": 8, "y": 57},
            targets=[
                {
                    "datasource": _ds(),
                    "expr": "topk(10, process_memory_private{host=~\"$host\"})",
                    "format": "table",
                    "instant": True,
                    "refId": "A",
                },
                {
                    "datasource": _ds(),
                    "expr": "topk(10, rate(process_io_read_bytes{host=~\"$host\"}[$__rate_interval]) + rate(process_io_write_bytes{host=~\"$host\"}[$__rate_interval]))",
                    "format": "table",
                    "instant": True,
                    "refId": "B",
                },
            ],
            runbook_anchor="band-6-attribution-who-is-causing-it",
        )
    )

    panels.append(
        _table_panel(
            panel_id=36,
            title="6C. Which TCP sockets and owning PIDs have the highest RTT, Send-Q, or Retransmits? (Top 10 Worst Sockets)",
            subtitle_and_desc=(
                "Subtitle: Per-socket TCP endpoints resolved to owning PID, process, service/cgroup tag, state, RFC 4898 SRTT (ms), Send-Q, Cwnd, and Retransmits | Delivers Intent SLI-B2 & SLI-B3.\n"
                "PCP Metrics: network.persocket.{src,dst,state,pid,cgroup,round_trip.rtt,sendq,retrans,backoff,cwnd}"
            ),
            grid_pos={"h": 8, "w": 8, "x": 16, "y": 57},
            targets=[
                {
                    "datasource": _ds(),
                    "expr": "topk(10, network_persocket_round_trip_rtt{host=~\"$host\"} > 0)",
                    "format": "table",
                    "instant": True,
                    "refId": "A",
                },
                {
                    "datasource": _ds(),
                    "expr": "topk(10, network_persocket_sendq{host=~\"$host\"})",
                    "format": "table",
                    "instant": True,
                    "refId": "B",
                },
            ],
            runbook_anchor="band-6-attribution-who-is-causing-it",
        )
    )

    # =========================================================================
    # BAND 7: EVENTS — WHAT CHANGED & WHICH PMIE RULES FIRED? (y=65, h=6)
    # Continuous zero line so an empty graph means missing telemetry, never OK
    # =========================================================================
    panels.append(
        _timeseries_panel(
            panel_id=37,
            title="7. Did Windows Event Log errors, service transitions, or windows.pmie alerts fire? (Continuous Zero-Line Event Rate)",
            subtitle_and_desc=(
                "Subtitle: Rate of Windows System/Application Event Log records, stuck service transitions (SVC-01), and active windows.pmie alerts (plotted with continuous zero line so a gap = missing telemetry) | Bad direction: higher.\n"
                "PCP Metrics: eventlog.system.records, eventlog.application.records, service.state, pmcd.pmie.eval.true (Rules EVT-01, SVC-01)"
            ),
            grid_pos={"h": 6, "w": 24, "x": 0, "y": 65},
            targets=[
                {
                    "datasource": _ds(),
                    "expr": "rate(eventlog_system_records{host=~\"$host\"}[$__rate_interval])",
                    "legendFormat": "System Event Log Rate / sec (eventlog.system.records)",
                    "refId": "A",
                },
                {
                    "datasource": _ds(),
                    "expr": "rate(eventlog_application_records{host=~\"$host\"}[$__rate_interval])",
                    "legendFormat": "Application Event Log Rate / sec (eventlog.application.records)",
                    "refId": "B",
                },
                {
                    "datasource": _ds(),
                    "expr": "count by(host) (service_state{host=~\"$host\"} == 2 or service_state{host=~\"$host\"} == 3) or on(host) (0 * max by(host) (hinv_ncpu{host=~\"$host\"}))",
                    "legendFormat": "Services Stuck in START/STOP_PENDING (SVC-01)",
                    "refId": "C",
                },
                {
                    "datasource": _ds(),
                    "expr": "rate(pmcd_pmie_eval_true{host=~\"$host\"}[$__rate_interval])",
                    "legendFormat": "Fired windows.pmie Alert Evaluations / sec",
                    "refId": "D",
                },
            ],
            unit="ops",
            y_min=0.0,
            y_max=60.0,
            warn_threshold=10.0,
            crit_threshold=20.0,
            runbook_anchor="band-7-events-and-pmie-alert-timeline",
        )
    )

    # =========================================================================
    # BAND 8: CONTEXT (COLLAPSED BY DEFAULT) (y=71, h=1)
    # Elastic consumption & throughput live here, never on the first screen
    # =========================================================================
    context_panels: List[Dict[str, Any]] = [
        _timeseries_panel(
            panel_id=39,
            title="8A. How is Host CPU time split across User, Kernel, Total %, and Clock MHz? (Context)",
            subtitle_and_desc=(
                "Subtitle: Elastic CPU utilization (context only — high CPU with 0% CPU pressure is healthy work, not an incident) | Bad direction: context only.\n"
                "PCP Metrics: kernel.all.cpu.util.total, kernel.all.cpu.util.user, kernel.all.cpu.util.sys"
            ),
            grid_pos={"h": 7, "w": 6, "x": 0, "y": 72},
            targets=[
                {"datasource": _ds(), "expr": "kernel_all_cpu_util_total{host=~\"$host\"}", "legendFormat": "Total CPU Busy %", "refId": "A"},
                {"datasource": _ds(), "expr": "kernel_all_cpu_util_user{host=~\"$host\"}", "legendFormat": "User Mode CPU %", "refId": "B"},
                {"datasource": _ds(), "expr": "kernel_all_cpu_util_sys{host=~\"$host\"}", "legendFormat": "Privileged Kernel CPU %", "refId": "C"},
            ],
            unit="percent",
            y_min=0.0,
            y_max=100.0,
            warn_threshold=None,
            crit_threshold=None,
            runbook_anchor="band-8-collapsed-context-elastic-utilization",
        ),
        _timeseries_panel(
            panel_id=40,
            title="8B. How is Physical Memory split across Used, Standby Cache, and Available? (Context)",
            subtitle_and_desc=(
                "Subtitle: Elastic physical RAM allocation (In-Use Working Set vs Standby Cache vs Available) | Bad direction: context only.\n"
                "PCP Metrics: mem.util.used, mem.util.cached, mem.util.available, mem.physmem"
            ),
            grid_pos={"h": 7, "w": 6, "x": 6, "y": 72},
            targets=[
                {"datasource": _ds(), "expr": "mem_util_used{host=~\"$host\"} * 1024", "legendFormat": "Used Physical RAM (Working Sets + Pools)", "refId": "A"},
                {"datasource": _ds(), "expr": "mem_util_cached{host=~\"$host\"} * 1024", "legendFormat": "Standby + System Cache (Reclaimable)", "refId": "B"},
                {"datasource": _ds(), "expr": "mem_util_available{host=~\"$host\"} * 1024", "legendFormat": "Available Physical RAM (Zero+Free+Standby)", "refId": "C"},
            ],
            unit="bytes",
            y_min=0.0,
            y_max=None,
            warn_threshold=None,
            crit_threshold=None,
            runbook_anchor="band-8-collapsed-context-elastic-utilization",
        ),
        _timeseries_panel(
            panel_id=41,
            title="8C. What is the Physical Disk Read and Write Throughput (Bytes/sec)? (Context)",
            subtitle_and_desc=(
                "Subtitle: Aggregate storage read and write throughput (demand normaliser for storage latency) | Bad direction: context only.\n"
                "PCP Metrics: disk.all.read_bytes, disk.all.write_bytes"
            ),
            grid_pos={"h": 7, "w": 6, "x": 12, "y": 72},
            targets=[
                {"datasource": _ds(), "expr": "rate(disk_all_read_bytes{host=~\"$host\"}[$__rate_interval]) * 1024", "legendFormat": "Disk Read Throughput (B/s)", "refId": "A"},
                {"datasource": _ds(), "expr": "rate(disk_all_write_bytes{host=~\"$host\"}[$__rate_interval]) * 1024", "legendFormat": "Disk Write Throughput (B/s)", "refId": "B"},
            ],
            unit="Bps",
            y_min=0.0,
            y_max=None,
            warn_threshold=None,
            crit_threshold=None,
            runbook_anchor="band-8-collapsed-context-elastic-utilization",
        ),
        _timeseries_panel(
            panel_id=42,
            title="8D. What is the Network Interface RX/TX Throughput & Per-Socket Segment Rate? (Context)",
            subtitle_and_desc=(
                "Subtitle: Network interface byte throughput and per-socket TCP segment rate (demand normaliser for retransmit ratio) | Bad direction: context only.\n"
                "PCP Metrics: network.interface.in.bytes, network.interface.out.bytes, network.tcp.outsegs"
            ),
            grid_pos={"h": 7, "w": 6, "x": 18, "y": 72},
            targets=[
                {"datasource": _ds(), "expr": "sum by(host) (rate(network_interface_in_bytes{host=~\"$host\"}[$__rate_interval]))", "legendFormat": "NIC RX Throughput (B/s)", "refId": "A"},
                {"datasource": _ds(), "expr": "sum by(host) (rate(network_interface_out_bytes{host=~\"$host\"}[$__rate_interval]))", "legendFormat": "NIC TX Throughput (B/s)", "refId": "B"},
            ],
            unit="Bps",
            y_min=0.0,
            y_max=None,
            warn_threshold=None,
            crit_threshold=None,
            runbook_anchor="band-8-collapsed-context-elastic-utilization",
        ),
    ]

    panels.append(
        {
            "collapsed": True,
            "gridPos": {"h": 1, "w": 24, "x": 0, "y": 71},
            "id": 38,
            "panels": context_panels,
            "title": "8. Context (Collapsed by Default — Elastic CPU, Memory, Disk & Network Throughput Demand Normalisers)",
            "type": "row",
        }
    )

    # Ensure compact 4K 16:9 widescreen row heights across all panels
    y_cursor = 0
    last_orig_y = None
    last_row_h = 0
    for p in panels:
        gp = p.get("gridPos", {})
        orig_y = gp.get("y", 0)
        orig_h = gp.get("h", 5)
        new_h = 1 if p["type"] == "row" else (3 if orig_h <= 4 else (5 if orig_h <= 7 else 6))
        if last_orig_y is None:
            y_cursor = 0
        elif orig_y != last_orig_y:
            y_cursor += last_row_h
        gp["y"] = y_cursor
        gp["h"] = new_h
        last_orig_y = orig_y
        last_row_h = new_h
        if p["type"] == "row":
            for cp in p.get("panels", []):
                cp["gridPos"]["y"] = y_cursor + 1
                cp["gridPos"]["h"] = 5

    dashboard: Dict[str, Any] = {
        "annotations": {
            "list": [
                {
                    "builtIn": 1,
                    "datasource": {"type": "grafana", "uid": "-- Grafana --"},
                    "enable": True,
                    "hide": True,
                    "iconColor": COLOR_WARNING,
                    "name": "Annotations & Alerts",
                    "type": "dashboard",
                },
                {
                    "datasource": _ds(),
                    "enable": True,
                    "expr": "changes(kernel_all_uptime{host=~\"$host\"}[5m]) > 0",
                    "iconColor": COLOR_CRITICAL,
                    "name": "Host Reboot / PMCD Restart",
                    "titleFormat": "Host Reboot or PMCD Restart ({{host}})",
                },
                {
                    "datasource": _ds(),
                    "enable": True,
                    "expr": "increase(pmcd_pmie_eval_true{host=~\"$host\"}[1m]) > 0",
                    "iconColor": COLOR_WARNING,
                    "name": "windows.pmie Rule Fired",
                    "titleFormat": "windows.pmie Alert Evaluation Triggered ({{host}})",
                },
            ]
        },
        "description": (
            "Human-Centered Windows Host & Per-Socket Health Dashboard built to Lachlan Ness's "
            "'Host and Platform Health Dashboards: Design and Layout Guide' (Nov 2026). "
            "Features Band 1 Good-Minute SLO Compliance (Availability Lens A + Functional Intent Lens B), "
            "Band 2 Staleness-Interlocked Verdict Strip, Band 3 PSI Summary Signals, Band 4 Subsystem Impact "
            "(Memory, CPU, Storage, Network/Sockets), Band 5 Hard-Limit Headroom, Band 6 PID/Socket Attribution, "
            "Band 7 Continuous Event Timeline, and Band 8 Collapsed Context."
        ),
        "editable": True,
        "fiscalYearStartMonth": 0,
        "graphTooltip": 1,  # Shared crosshair across all panels so spikes line up vertically
        "id": None,
        "links": [
            {
                "asDropdown": False,
                "icon": "book",
                "includeVars": True,
                "keepTime": True,
                "tags": [],
                "targetBlank": True,
                "title": "SLI/SLO & Runbook Guide",
                "tooltip": "Open the Windows Host & Per-Socket SLI/SLO & Runbook Design Specification",
                "type": "link",
                "url": RUNBOOK_BASE,
            },
            {
                "asDropdown": False,
                "icon": "doc",
                "includeVars": True,
                "keepTime": True,
                "tags": [],
                "targetBlank": True,
                "title": "Severity Glossary",
                "tooltip": "Unified 4-Level Severity Scale & Term Glossary",
                "type": "link",
                "url": GLOSSARY_URL,
            },
            {
                "asDropdown": False,
                "icon": "external link",
                "includeVars": False,
                "keepTime": False,
                "tags": [],
                "targetBlank": True,
                "title": "Live pmhost UI (:8765)",
                "tooltip": "Open the companion pmhost Desktop/Web Telemetry UI",
                "type": "link",
                "url": PMHOST_UI_URL,
            },
        ],
        "panels": panels,
        "refresh": "10s",
        "schemaVersion": 39,
        "tags": [
            "pcp",
            "windows",
            "windows_sockets",
            "pmhost",
            "slo",
            "sli",
            "psi",
            "human-centered-design",
        ],
        "templating": {
            "list": [
                {
                    "current": {"selected": True, "text": "VictoriaMetrics", "value": "victoriametrics-ds"},
                    "hide": 0,
                    "includeAll": False,
                    "label": "Datasource",
                    "multi": False,
                    "name": "datasource",
                    "options": [],
                    "query": "prometheus",
                    "refresh": 1,
                    "regex": "",
                    "type": "datasource",
                },
                {
                    "current": {"selected": True, "text": "All", "value": "$__all"},
                    "datasource": _ds(),
                    "definition": "label_values(kernel_all_uptime, host)",
                    "hide": 0,
                    "includeAll": True,
                    "label": "Windows Host",
                    "multi": False,
                    "name": "host",
                    "options": [],
                    "query": {"query": "label_values(kernel_all_uptime, host)", "refId": "StandardVariableQuery"},
                    "refresh": 2,
                    "sort": 1,
                    "type": "query",
                },
                {
                    "current": {"selected": True, "text": "All", "value": "$__all"},
                    "datasource": _ds(),
                    "definition": "label_values(sli:pcp_win_avail_pipeline:good_min, service)",
                    "hide": 0,
                    "includeAll": True,
                    "label": "Service / Lens Scope",
                    "multi": True,
                    "name": "service",
                    "options": [],
                    "query": {
                        "query": "label_values(sli:pcp_win_avail_pipeline:good_min, service)",
                        "refId": "StandardVariableQuery",
                    },
                    "refresh": 2,
                    "sort": 1,
                    "type": "query",
                },
            ]
        },
        "time": {"from": "now-3h", "to": "now"},
        "timepicker": {
            "refresh_intervals": ["10s", "30s", "1m", "5m"],
            "time_options": ["30m", "3h", "24h", "7d", "28d", "90d"],
        },
        "timezone": "browser",
        "title": "PCP Windows Host & Per-Socket Health (Good-Minute SLOs & Impact-First Triage)",
        "uid": "pcp-win-health-slo",
        "version": 1,
    }
    return dashboard


def lint_dashboard(dashboard: Dict[str, Any]) -> None:
    """
    CI Lint Gate enforcing the 'Before a new or changed dashboard ships' checklist
    from Lachlan Ness's 'Host and Platform Health Dashboards: Design and Layout Guide' (p. 25-26).
    """
    banned_types = {"piechart", "gauge", "bargauge", "donut"}
    panels = dashboard.get("panels", [])
    assert len(panels) >= 35, f"Expected >=35 top-level panels/rows, found {len(panels)}"

    # 1. Header check
    header = panels[0]
    assert header["type"] == "text" and "Audience:" in header["options"]["content"], "Band 0 Header must state Audience and Question"
    assert GLOSSARY_URL in header["options"]["content"], "Band 0 Header must link to the Severity Glossary"

    # 2. Check all panels recursively
    all_panels: List[Dict[str, Any]] = []
    for p in panels:
        if p["type"] == "row":
            assert p.get("collapsed") is True, "Band 8 Context row must be collapsed by default"
            all_panels.extend(p.get("panels", []))
        else:
            all_panels.append(p)

    for p in all_panels:
        ptype = p["type"]
        title = p.get("title", "")
        assert ptype not in banned_types, f"Panel '{title}' uses banned widget type '{ptype}' (no pie, donut, or gauge allowed)"
        if ptype in ("timeseries", "stat", "table"):
            desc = p.get("description", "")
            assert "Subtitle:" in desc, f"Panel '{title}' is missing visible 'Subtitle:' in description"
            assert "Runbook:" in desc, f"Panel '{title}' is missing 'Runbook:' link in description"
            assert p.get("links"), f"Panel '{title}' is missing drill-down/runbook link"
        if ptype == "timeseries":
            defaults = p["fieldConfig"]["defaults"]
            assert "unit" in defaults and defaults["unit"], f"Timeseries panel '{title}' has no unit"
            assert "min" in defaults and defaults["min"] is not None, f"Timeseries panel '{title}' has auto-fitted min axis"
            assert defaults["custom"]["spanNulls"] is False, f"Timeseries panel '{title}' must not bridge gaps (spanNulls must be False)"

    # 3. Check mean latency naming rule (Guide p. 5 & F10)
    for pid in (22, 23):
        p = next(x for x in all_panels if x["id"] == pid)
        assert "(mean)" in p["title"].lower() or "mean" in p["title"].lower(), f"Counter-derived latency panel '{p['title']}' must state 'mean' in title"

    print(f"[LINT PASS] Verified {len(all_panels)} panels across 9 canonical bands with 0 violations.")


if __name__ == "__main__":
    # Running this file puts grafana/ on sys.path, so the sibling module imports directly.
    from darwin_dashboard import build_darwin_dashboard, lint_darwin_dashboard
    from darwin_rules import write_rules as write_darwin_rules
    from linux_dashboard import build_linux_dashboard, lint_linux_dashboard
    from linux_rules import write_rules
    from windows_rules import write_rules as write_windows_rules

    dash = build_dashboard()
    lint_dashboard(dash)
    out_path = Path(__file__).resolve().parent / "pcp_windows_host_and_socket_health_dashboard.json"
    out_path.write_text(json.dumps(dash, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {out_path} ({out_path.stat().st_size:,} bytes)")

    linux_dash = build_linux_dashboard(dash)
    lint_dashboard(linux_dash)
    lint_linux_dashboard(linux_dash)
    linux_path = Path(__file__).resolve().parent / "pcp_linux_host_and_socket_health_dashboard.json"
    linux_path.write_text(json.dumps(linux_dash, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {linux_path} ({linux_path.stat().st_size:,} bytes)")

    darwin_dash = build_darwin_dashboard(dash)
    lint_dashboard(darwin_dash)
    lint_darwin_dashboard(darwin_dash)
    darwin_path = Path(__file__).resolve().parent / "pcp_darwin_host_and_socket_health_dashboard.json"
    darwin_path.write_text(json.dumps(darwin_dash, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {darwin_path} ({darwin_path.stat().st_size:,} bytes)")

    windows_rules_path = Path(__file__).resolve().parent / "pcp_windows_slo_recording_and_alert_rules.yml"
    write_windows_rules(windows_rules_path)
    print(f"Wrote {windows_rules_path} ({windows_rules_path.stat().st_size:,} bytes)")

    rules_path = Path(__file__).resolve().parent / "pcp_linux_slo_recording_and_alert_rules.yml"
    write_rules(rules_path)
    print(f"Wrote {rules_path} ({rules_path.stat().st_size:,} bytes)")

    darwin_rules_path = Path(__file__).resolve().parent / "pcp_darwin_slo_recording_and_alert_rules.yml"
    write_darwin_rules(darwin_rules_path)
    print(f"Wrote {darwin_rules_path} ({darwin_rules_path.stat().st_size:,} bytes)")
