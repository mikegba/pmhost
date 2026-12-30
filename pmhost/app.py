"""
Native Desktop Pill Bar & Diagnostic Popover Flyout App (tkinter) for Windows and Linux.
Features:
- Glanceable 6-module menu-bar pill (CPU, RAM, DISK, NET+SOCKETS, PSI, RULE ALERTS)
- PSI-driven dynamic color schemes highlighting resource stall impact (Nominal / Contention / Impact)
- Canonical PCP metric names on every gauge/chart/row
- Interactive mouseover PCP Help Text (-T) inspector card in every popover
- Live pmhost rule evaluation & alert badge, plus real PCP pmie status via pmproxy

OS-specific wording goes through ``_os_text(windows, linux)``, keyed on the snapshot's
``platform.os``, so the Windows text is the unchanged literal.
"""

from __future__ import annotations

import tkinter as tk
import webbrowser
from typing import Dict, List, Optional, Tuple
from .collector import create_collector
from .pcp_bridge import describe as describe_pcp
from .pcp_catalog import PCP_METRIC_CATALOG, is_modelled, order_rules_for_display

BG_PILL = "#0f141d"
BG_CARD = "#131924"
BG_PANEL = "#1b2333"
BG_TOOLTIP = "#0b0f17"
BORDER_COLOR = "#2a354b"
TEXT_MAIN = "#f0f4f8"
TEXT_MUTED = "#8b9bb4"
ACCENT_BLUE = "#38bdf8"
ACCENT_GREEN = "#34d399"
ACCENT_AMBER = "#fbbf24"
ACCENT_RED = "#f87171"
ACCENT_PURPLE = "#a78bfa"


def _status_color(pct: float, warn: float = 70.0, crit: float = 88.0) -> str:
    if pct >= crit:
        return ACCENT_RED
    if pct >= warn:
        return ACCENT_AMBER
    return ACCENT_BLUE


def _fmt(val: object, spec: str = ".1f", fallback: str = "—") -> str:
    if val is None or isinstance(val, bool):
        return fallback
    try:
        return format(float(val), spec)
    except (TypeError, ValueError):
        return fallback



def psi_prefix(snapshot: Dict) -> str:
    """The prefix "Modelled " where this host's PSI is synthesized (Windows; Linux without kernel PSI), else "".

    The pill prefixes every PSI label with it, so a modelled stall is never shown as kernel PSI.
    """
    return "Modelled " if is_modelled(snapshot, "psi") else ""


def sparkline_runs(
    series: list, x: int, y: int, w: int, h: int, max_val: float = 100.0
) -> List[List[Tuple[int, int]]]:
    """Canvas points for ``series``, split into runs at gaps.

    ``None`` entries are gaps (no sample) and break the line. Each run is a list of (x, y)
    pixel points inside the box (x, y, w, h); a run of one point is a lone measurement. The
    y scale tops out at ``max_val`` or the largest measured value, whichever is larger.
    """
    measured = [v for v in series if v is not None]
    if not measured:
        return []
    top = max(max_val, max(measured), 1.0)
    n = len(series)
    runs: List[List[Tuple[int, int]]] = []
    run: List[Tuple[int, int]] = []
    for i, val in enumerate(list(series) + [None]):
        if val is None:
            if run:
                runs.append(run)
            run = []
            continue
        px = x + int((i / max(1, n - 1)) * w)
        py = y + h - int(min(1.0, val / top) * (h - 4)) - 2
        run.append((px, py))
    return runs


POPOVER_BADGE_FONT = ("Consolas", 7, "bold")


def popover_badge_width(label: str) -> int:
    """Width in pixels of a popover's PSI badge box: 104, or wider for a longer label.

    It grows by 6 px a character plus 12 px of padding, so the longer labels used where PSI is
    modelled ("MODEL PSI CONTENTION") fit; tests/test_r10_fixes.py measures them in the badge font.
    """
    return max(104, 6 * len(label) + 12)

class PmhostDesktopApp:
    """Frameless menu-bar micro-widget pill + PCP-aware popover flyouts."""

    PILL_W = 810
    PILL_H = 40
    POP_W = 430
    POP_H = 510

    def __init__(self, web_port: int = 8765) -> None:
        self.web_port = web_port
        self.collector = create_collector(history_len=60)
        self.latest: Dict = self.collector.sample()
        self.active_module: Optional[str] = None
        self.hovered_metric: Optional[str] = None
        self._hover_zones: List[Tuple[int, int, int, int, str]] = []

        self.root = tk.Tk()
        self.root.title(self._os_text("pmhost (PCP Windows)", "pmhost (PCP Linux)", "pmhost (PCP macOS)"))
        self.root.overrideredirect(True)
        self.root.attributes("-topmost", True)
        self.root.attributes("-alpha", 0.96)
        self.root.configure(bg=BG_PILL)

        sw = self.root.winfo_screenwidth()
        self.pill_x = sw - self.PILL_W - 24
        self.pill_y = 12
        self.root.geometry(f"{self.PILL_W}x{self.PILL_H}+{self.pill_x}+{self.pill_y}")

        self.canvas = tk.Canvas(
            self.root,
            width=self.PILL_W,
            height=self.PILL_H,
            bg=BG_PILL,
            highlightthickness=1,
            highlightbackground=BORDER_COLOR,
        )
        self.canvas.pack(fill=tk.BOTH, expand=True)

        self._drag_start_x = 0
        self._drag_start_y = 0
        self.canvas.bind("<ButtonPress-1>", self._on_pill_press)
        self.canvas.bind("<B1-Motion>", self._on_pill_drag)
        self.canvas.bind("<Button-3>", self._show_context_menu)

        self.menu = tk.Menu(self.root, tearoff=0, bg=BG_CARD, fg=TEXT_MAIN)
        self.menu.add_command(label="Dock Top-Right", command=self._dock_top_right)
        self.menu.add_command(label="Dock Bottom-Right (Taskbar)", command=self._dock_bottom_right)
        self.menu.add_separator()
        self.menu.add_command(label="Quit pmhost", command=self.root.destroy)

        self.popover = tk.Toplevel(self.root)
        self.popover.overrideredirect(True)
        self.popover.attributes("-topmost", True)
        self.popover.attributes("-alpha", 0.98)
        self.popover.configure(bg=BG_CARD)
        self.popover.withdraw()

        self.pop_canvas = tk.Canvas(
            self.popover,
            width=self.POP_W,
            height=self.POP_H,
            bg=BG_CARD,
            highlightthickness=1,
            highlightbackground=BORDER_COLOR,
        )
        self.pop_canvas.pack(fill=tk.BOTH, expand=True)
        self.pop_canvas.bind("<Motion>", self._on_popover_motion)

        self._module_bounds = {
            "cpu": (24, 132),
            "memory": (133, 228),
            "disk": (229, 328),
            "network": (329, 438),
            "psi": (439, 536),
            "pmie": (537, 628),
        }

        self._render_all()
        self.root.after(1000, self._tick)

    def _dock_top_right(self) -> None:
        sw = self.root.winfo_screenwidth()
        self.pill_x = sw - self.PILL_W - 24
        self.pill_y = 12
        self.root.geometry(f"{self.PILL_W}x{self.PILL_H}+{self.pill_x}+{self.pill_y}")
        self._reposition_popover()

    def _dock_bottom_right(self) -> None:
        sw = self.root.winfo_screenwidth()
        sh = self.root.winfo_screenheight()
        self.pill_x = sw - self.PILL_W - 24
        self.pill_y = sh - self.PILL_H - 56
        self.root.geometry(f"{self.PILL_W}x{self.PILL_H}+{self.pill_x}+{self.pill_y}")
        self._reposition_popover()

    def _show_context_menu(self, event: tk.Event) -> None:
        self.menu.tk_popup(event.x_root, event.y_root)

    def _on_pill_press(self, event: tk.Event) -> None:
        self._drag_start_x = event.x
        self._drag_start_y = event.y
        if event.x < 24:
            return
        for mod, (x0, x1) in self._module_bounds.items():
            if x0 <= event.x <= x1:
                if self.active_module == mod:
                    self.active_module = None
                    self.popover.withdraw()
                else:
                    self.active_module = mod
                    self.hovered_metric = None
                    self._reposition_popover()
                    self.popover.deiconify()
                self._render_all()
                break

    def _on_pill_drag(self, event: tk.Event) -> None:
        if self._drag_start_x < 24:
            dx = event.x - self._drag_start_x
            dy = event.y - self._drag_start_y
            self.pill_x += dx
            self.pill_y += dy
            self.root.geometry(f"{self.PILL_W}x{self.PILL_H}+{self.pill_x}+{self.pill_y}")
            self._reposition_popover()

    def _on_popover_motion(self, event: tk.Event) -> None:
        found = None
        for x0, y0, x1, y1, metric_name in self._hover_zones:
            if x0 <= event.x <= x1 and y0 <= event.y <= y1:
                found = metric_name
                break
        if found != self.hovered_metric:
            self.hovered_metric = found
            if self.active_module:
                self._render_popover(self.active_module)

    def _register_hover(self, x0: int, y0: int, x1: int, y1: int, metric: str) -> None:
        self._hover_zones.append((x0, y0, x1, y1, metric))

    def _reposition_popover(self) -> None:
        if not self.active_module:
            return
        x0, _ = self._module_bounds[self.active_module]
        sw = self.root.winfo_screenwidth()
        sh = self.root.winfo_screenheight()
        px = min(sw - self.POP_W - 12, max(12, self.pill_x + x0 - 40))
        if self.pill_y + self.PILL_H + self.POP_H + 16 < sh:
            py = self.pill_y + self.PILL_H + 6
        else:
            py = self.pill_y - self.POP_H - 6
        self.popover.geometry(f"{self.POP_W}x{self.POP_H}+{px}+{py}")

    def _os_text(self, windows: str, linux: str, darwin: Optional[str] = None) -> str:
        """Return the label for the OS that produced the latest snapshot ('windows', 'linux', or 'darwin')."""
        os_name = str(self.latest.get("platform", {}).get("os") or "windows").strip().lower()
        if os_name.startswith("darwin") or os_name.startswith("mac"):
            return darwin if darwin is not None else linux
        return linux if os_name.startswith("linux") else windows

    def _tick(self) -> None:
        self.latest = self.collector.sample()
        self._render_all()
        self.root.after(1000, self._tick)

    def _render_all(self) -> None:
        self._render_pill()
        if self.active_module:
            self._render_popover(self.active_module)

    def _render_pill(self) -> None:
        c = self.canvas
        c.delete("all")
        d = self.latest
        themes = d["psi_themes"]

        # Drag handle grip
        for row in range(3):
            for col in range(2):
                gx = 8 + col * 5
                gy = 12 + row * 6
                c.create_oval(gx, gy, gx + 2, gy + 2, fill=TEXT_MUTED, outline="")

        # Render PSI-driven background tint on any module experiencing contention/impact
        for mod, (x0, x1) in self._module_bounds.items():
            th = themes.get(mod)
            if th and th["level"] in ("elevated", "impact"):
                c.create_rectangle(x0 + 1, 2, x1 - 1, self.PILL_H - 2, fill=th["bg"], outline="")
                c.create_line(x0 + 2, 2, x1 - 2, 2, fill=th["border"], width=2)
            if self.active_module == mod:
                c.create_rectangle(x0 + 1, 3, x1 - 1, self.PILL_H - 2, fill=BG_PANEL, outline="")
                c.create_line(x0 + 4, self.PILL_H - 2, x1 - 4, self.PILL_H - 2, fill=ACCENT_BLUE, width=2)

        # 1. CPU Module
        cpu_pct = d["cpu"].get("total_pct")
        cpu_fg = themes["cpu"]["fg"]
        c.create_text(30, 11, text="CPU", fill=TEXT_MUTED, font=("Segoe UI", 7, "bold"), anchor="w")
        c.create_text(30, 26, text=f"{cpu_pct:.0f}%" if cpu_pct is not None else "—", fill=cpu_fg, font=("Consolas", 9, "bold"), anchor="w")
        cores = (d["cpu"].get("cores") or [])[:12]
        bx = 68
        for cp in cores:
            bh = max(2, int((cp / 100.0) * 22))
            c.create_rectangle(bx, 31 - bh, bx + 3, 31, fill=_status_color(cp), outline="")
            bx += 4
        c.create_line(132, 6, 132, 34, fill=BORDER_COLOR)

        # 2. Memory Module (Ring Gauge + PSI color)
        mem_pct = d["memory"].get("used_pct")
        mem_fg = themes["memory"]["fg"]
        c.create_oval(140, 9, 162, 31, outline=BG_PANEL, width=3)
        if mem_pct is not None:
            c.create_arc(140, 9, 162, 31, start=90, extent=-int(mem_pct * 3.59), style=tk.ARC, outline=mem_fg, width=3)
        c.create_text(170, 11, text="RAM", fill=TEXT_MUTED, font=("Segoe UI", 7, "bold"), anchor="w")
        c.create_text(170, 26, text=f"{mem_pct:.0f}%" if mem_pct is not None else "—", fill=mem_fg, font=("Consolas", 9, "bold"), anchor="w")
        c.create_line(228, 6, 228, 34, fill=BORDER_COLOR)

        # 3. Disk Module
        r_mb = d["disk"].get("read_mb_s")
        w_mb = d["disk"].get("write_mb_s")
        disk_fg = themes["disk"]["fg"]
        c.create_text(236, 11, text="DISK", fill=disk_fg if themes["disk"]["level"] != "nominal" else TEXT_MUTED, font=("Segoe UI", 7, "bold"), anchor="w")
        c.create_text(236, 26, text=f"R {r_mb:.1f}" if r_mb is not None else "R —", fill=ACCENT_GREEN, font=("Consolas", 8), anchor="w")
        c.create_text(282, 26, text=f"W {w_mb:.1f}" if w_mb is not None else "W —", fill=ACCENT_AMBER, font=("Consolas", 8), anchor="w")
        c.create_line(328, 6, 328, 34, fill=BORDER_COLOR)

        # 4. Network & Sockets Module
        rx = d["network"].get("rx_kb_s")
        tx = d["network"].get("tx_kb_s")
        rx_s = "—" if rx is None else (f"{rx/1024:.1f}M" if rx >= 1000 else f"{rx:.0f}K")
        tx_s = "—" if tx is None else (f"{tx/1024:.1f}M" if tx >= 1000 else f"{tx:.0f}K")
        c.create_text(336, 11, text=f"▼ {rx_s}/s", fill=ACCENT_BLUE, font=("Consolas", 8, "bold"), anchor="w")
        c.create_text(336, 26, text=f"▲ {tx_s}/s", fill=ACCENT_PURPLE, font=("Consolas", 8, "bold"), anchor="w")
        estab = d["network"]["state_counts"].get("ESTAB", 0)
        c.create_text(404, 19, text=f"{estab}sk", fill=TEXT_MUTED, font=("Consolas", 8), anchor="w")
        c.create_line(438, 6, 438, 34, fill=BORDER_COLOR)

        # 5. PSI Pressure Module
        psi = d["psi"]
        p_vals = [psi["cpu.some"][0], psi["memory.some"][0], psi["io.some"][0], psi["irq.full"][0]]
        max_psi = max(p_vals)
        p_col = themes["psi"]["fg"]
        c.create_text(446, 11, text="PSI (model)" if psi_prefix(d) else "PSI", fill=TEXT_MUTED, font=("Segoe UI", 7, "bold"), anchor="w")
        c.create_text(446, 26, text=f"{max_psi:.1f}%", fill=p_col, font=("Consolas", 8, "bold"), anchor="w")
        px = 496
        for pv in p_vals:
            ph = max(3, int(min(100.0, pv) / 100.0 * 22))
            c.create_rectangle(px, 31 - ph, px + 6, 31, fill=_status_color(pv, 10.0, 35.0), outline="")
            px += 9
        c.create_line(536, 6, 536, 34, fill=BORDER_COLOR)

        # 6. PMIE Alerts Badge (exclude non-penalizing INFO advisories)
        fired = [r for r in d["pmie_rules"] if r.get("fired") and r.get("severity") != "INFO"]
        n_fired = len(fired)
        has_crit = any(r["severity"] == "CRIT" for r in fired)
        pmie_col = ACCENT_RED if has_crit else (ACCENT_AMBER if n_fired > 0 else ACCENT_GREEN)
        if n_fired > 0:
            c.create_rectangle(538, 2, 627, self.PILL_H - 2, fill="#2d1219" if has_crit else "#292011", outline="")
        c.create_text(546, 11, text="RULES", fill=TEXT_MUTED, font=("Segoe UI", 7, "bold"), anchor="w")
        c.create_oval(546, 21, 554, 29, fill=pmie_col, outline="")
        c.create_text(560, 25, text=f"{n_fired} ALERT{'S' if n_fired != 1 else ''}", fill=pmie_col, font=("Consolas", 8, "bold"), anchor="w")
        c.create_line(629, 6, 629, 34, fill=BORDER_COLOR)

        # 7. Six-Lens Holistic Verdict Pill (PF-10)
        hol = d.get("holistic") or {}
        hol_verdict = str(hol.get("verdict") or ("Unhealthy" if has_crit else ("Watch" if n_fired > 0 else "Healthy")))
        hol_color_map = {
            "Healthy": ACCENT_GREEN,
            "Watch": ACCENT_BLUE,
            "At risk": ACCENT_AMBER,
            "Unhealthy": ACCENT_RED,
            "Unknown": "#a371f7",
        }
        hol_col = hol_color_map.get(hol_verdict, ACCENT_BLUE)
        c.create_rectangle(635, 6, 744, self.PILL_H - 6, fill=BG_PANEL, outline=hol_col, width=1, tags=("holistic_badge",))
        c.create_text(
            689,
            self.PILL_H // 2,
            text=f"Holistic: {hol_verdict}",
            fill=hol_col,
            font=("Consolas", 8, "bold"),
            anchor="center",
            tags=("holistic_badge",),
        )

        # 8. 1-Click Web /slo Launcher Button (PF-10)
        c.create_rectangle(750, 6, 804, self.PILL_H - 6, fill="#102a3d", outline=ACCENT_BLUE, width=1, tags=("open_slo_web",))
        c.create_text(
            777,
            self.PILL_H // 2,
            text="SLO ↗",
            fill=ACCENT_BLUE,
            font=("Consolas", 8, "bold"),
            anchor="center",
            tags=("open_slo_web",),
        )
        c.tag_bind(
            "open_slo_web",
            "<Button-1>",
            lambda _e: webbrowser.open(f"http://127.0.0.1:{self.web_port}/slo?window=300"),
        )

    def _draw_sparkline(self, c: tk.Canvas, x: int, y: int, w: int, h: int, series: list, color: str, max_val: float = 100.0) -> None:
        """Draw ``series`` as a line; None entries are gaps (no sample), drawn as breaks."""
        c.create_rectangle(x, y, x + w, y + h, fill=BG_PANEL, outline=BORDER_COLOR)
        for run in sparkline_runs(series, x, y, w, h, max_val):
            if len(run) == 1:
                # A lone measured point between gaps: a dot, so it is not silently dropped.
                px, py = run[0]
                c.create_oval(px - 2, py - 2, px + 2, py + 2, fill=color, outline=color)
            else:
                c.create_line(*[v for pt in run for v in pt], fill=color, width=2, smooth=True)

    def _draw_pcp_tooltip_footer(self, c: tk.Canvas, default_metric: str) -> None:
        """Renders the bottom PCP Metric & Help Text (-T) mouseover inspector panel."""
        fy = self.POP_H - 96
        c.create_rectangle(0, fy, self.POP_W, self.POP_H, fill=BG_TOOLTIP, outline=BORDER_COLOR)
        metric_key = self.hovered_metric or default_metric
        meta = self.latest.get("pcp_catalog", PCP_METRIC_CATALOG).get(metric_key, {})
        c.create_text(
            14,
            fy + 14,
            text=f"PCP Metric: {meta.get('display_name', metric_key)}",
            fill=ACCENT_BLUE,
            font=("Consolas", 9, "bold"),
            anchor="w",
        )
        c.create_text(
            self.POP_W - 14,
            fy + 14,
            text=meta.get("pmid", ""),
            fill=ACCENT_PURPLE,
            font=("Consolas", 7),
            anchor="e",
        )
        c.create_text(
            14,
            fy + 31,
            text=f"{meta.get('type', '')} • {meta.get('sem', '')} • Units: {meta.get('units', '')}",
            fill=ACCENT_GREEN,
            font=("Consolas", 7),
            anchor="w",
        )
        c.create_text(
            14,
            fy + 48,
            text=meta.get("helptext", meta.get("oneline", "Hover over any metric to inspect its PCP help text.")),
            fill=TEXT_MUTED,
            font=("Segoe UI", 8),
            anchor="nw",
            width=self.POP_W - 28,
        )

    def _render_popover(self, mod: str) -> None:
        c = self.pop_canvas
        c.delete("all")
        self._hover_zones.clear()
        d = self.latest
        th = d["psi_themes"].get(mod, {"level": "nominal", "label": "NOMINAL", "fg": ACCENT_BLUE, "bg": BG_CARD, "border": BORDER_COLOR})
        self.pop_canvas.configure(highlightbackground=th["border"])

        # Top PSI-aware header strip
        c.create_rectangle(0, 0, self.POP_W, 38, fill=th["bg"], outline="")
        badge_w = popover_badge_width(th["label"])
        c.create_rectangle(self.POP_W - 14 - badge_w, 9, self.POP_W - 14, 29, fill=BG_PANEL, outline=th["border"])
        c.create_text(self.POP_W - 14 - badge_w // 2, 19, text=th["label"], fill=th["fg"], font=POPOVER_BADGE_FONT)

        if mod == "cpu":
            cpu = d["cpu"]
            c.create_text(14, 19, text=f"CPU • kernel.all.cpu.util.total ({_fmt(cpu.get('total_pct'), '.1f')}%)", fill=TEXT_MAIN, font=("Segoe UI", 10, "bold"), anchor="w")
            self._register_hover(0, 0, self.POP_W, 38, "kernel.all.cpu.util.total")

            c.create_text(
                14,
                50,
                text=self._os_text(
                    f"user: {_fmt(cpu.get('user_pct'))}%  |  sys: {_fmt(cpu.get('sys_pct'))}%  |  dpc: {_fmt(cpu.get('dpc_pct'), '.2f')}%  |  intr: {_fmt(cpu.get('intr_pct'), '.2f')}%  |  timer: {_fmt(cpu.get('timer_ms'), '.2f')}ms",
                    f"user: {_fmt(cpu.get('user_pct'))}%  |  sys: {_fmt(cpu.get('sys_pct'))}%  |  softirq: {_fmt(cpu.get('dpc_pct'), '.2f')}%  |  hardirq: {_fmt(cpu.get('intr_pct'), '.2f')}%  |  steal: {_fmt(cpu.get('steal_pct'), '.2f')}%",
                    f"user: {_fmt(cpu.get('user_pct'))}%  |  sys: {_fmt(cpu.get('sys_pct'))}%  |  therm: {cpu.get('thermal_pressure_state') or 'Nominal'}  |  runq: {_fmt(cpu.get('runq_per_core'), '.2f')}",
                ),
                fill=TEXT_MUTED,
                font=("Consolas", 8),
                anchor="w",
            )
            self._register_hover(14, 42, 110, 60, "kernel.all.cpu.user")
            self._register_hover(111, 42, 200, 60, "kernel.all.cpu.sys")
            self._register_hover(201, 42, 285, 60, "kernel.all.cpu.dpc")
            self._register_hover(286, 42, 355, 60, "kernel.all.cpu.intr")
            self._register_hover(356, 42, 425, 60, "kernel.windows.timer.current_ms")

            self._draw_sparkline(c, 14, 64, self.POP_W - 28, 66, cpu["history"], th["fg"], 100.0)
            self._register_hover(14, 64, self.POP_W - 14, 130, "kernel.all.cpu.util.total")

            c.create_text(
                14,
                144,
                text=f"kernel.all.load (1m / 5m / 15m):   {cpu['load'][0]:.2f}   /   {cpu['load'][1]:.2f}   /   {cpu['load'][2]:.2f}",
                fill=TEXT_MAIN,
                font=("Consolas", 8, "bold"),
                anchor="w",
            )
            self._register_hover(14, 134, self.POP_W - 14, 154, "kernel.all.load")

            c.create_text(14, 168, text="PER-CORE UTILIZATION & CLOCK (kernel.percpu.cpu.freq_mhz)", fill=TEXT_MUTED, font=("Segoe UI", 8, "bold"), anchor="w")
            self._register_hover(14, 160, self.POP_W - 14, 290, "kernel.percpu.cpu.freq_mhz")
            cores = cpu["cores"][:12]
            freqs = cpu["freqs_mhz"][:12]
            for idx, cp in enumerate(cores):
                col = idx % 2
                row = idx // 2
                cx = 14 + col * 202
                cy = 186 + row * 18
                c.create_text(cx, cy, text=f"cpu{idx:<2}", fill=TEXT_MUTED, font=("Consolas", 8), anchor="w")
                c.create_rectangle(cx + 38, cy - 5, cx + 128, cy + 5, fill=BG_PANEL, outline="")
                bw = int((cp / 100.0) * 90)
                c.create_rectangle(cx + 38, cy - 5, cx + 38 + bw, cy + 5, fill=_status_color(cp), outline="")
                mhz = freqs[idx] if idx < len(freqs) else 0
                c.create_text(cx + 134, cy, text=f"{cp:3.0f}% {mhz}M", fill=TEXT_MAIN, font=("Consolas", 7), anchor="w")

            c.create_text(14, 304, text=f"TOP PROCESSES ({self._os_text('process.psinfo.cpu_time', 'proc.psinfo.{utime,stime}', 'proc.psinfo.{utime,stime}')})", fill=TEXT_MUTED, font=("Segoe UI", 8, "bold"), anchor="w")
            for idx, p in enumerate(d["processes"]["top_cpu"][:5]):
                py = 322 + idx * 18
                c.create_text(14, py, text=f"{p['name'][:26]}", fill=TEXT_MAIN, font=("Consolas", 8), anchor="w")
                c.create_text(250, py, text=f"PID {p['pid']}", fill=TEXT_MUTED, font=("Consolas", 8), anchor="w")
                c.create_text(self.POP_W - 14, py, text=f"{p['cpu_pct']:5.1f}%", fill=ACCENT_BLUE, font=("Consolas", 8, "bold"), anchor="e")

            self._draw_pcp_tooltip_footer(c, "kernel.all.cpu.util.total")

        elif mod == "memory":
            mem = d["memory"]
            c.create_text(14, 19, text=f"RAM • mem.util.used ({_fmt(mem.get('used_gb'))}/{_fmt(mem.get('total_gb'))} GB)", fill=TEXT_MAIN, font=("Segoe UI", 10, "bold"), anchor="w")
            self._register_hover(0, 0, self.POP_W, 38, "mem.util.used")

            c.create_text(
                14,
                50,
                text=self._os_text(
                    f"avail: {_fmt(mem.get('avail_gb'))}G  |  cached: {_fmt(mem.get('cache_gb'))}G  |  commit_pct: {_fmt(mem.get('commit_pct'))}% ({_fmt(mem.get('commit_gb'))}/{_fmt(mem.get('commit_limit_gb'))}G)",
                    f"avail: {_fmt(mem.get('avail_gb'))}G  |  cached: {_fmt(mem.get('cache_gb'))}G  |  backing: {_fmt(mem.get('commit_pct'))}% ({_fmt(mem.get('commit_gb'))}/{_fmt(mem.get('commit_limit_gb'))}G)",
                    f"avail: {_fmt(mem.get('avail_gb'))}G  |  wired: {_fmt(mem.get('nonpaged_mb'), '.0f')}M  |  vm+swap: {_fmt(mem.get('commit_pct'))}% ({mem.get('pressure_state') or 'Normal'})",
                ),
                fill=TEXT_MUTED,
                font=("Consolas", 8),
                anchor="w",
            )
            self._register_hover(14, 42, 115, 60, "mem.util.available")
            self._register_hover(116, 42, 225, 60, "mem.util.cached")
            self._register_hover(226, 42, 420, 60, "mem.util.commit_pct")

            self._draw_sparkline(c, 14, 64, self.POP_W - 28, 66, mem["history"], th["fg"], 100.0)
            self._register_hover(14, 64, self.POP_W - 14, 130, "mem.util.used")

            handles_txt = f"{int(mem['handles']):,}" if isinstance(mem.get("handles"), (int, float)) else "—"
            c.create_text(
                14,
                146,
                text=self._os_text(
                    f"mem.pool.nonpaged_bytes: {_fmt(mem.get('nonpaged_mb'), '.0f')} MB   |   handles: {handles_txt}",
                    f"slab unreclaimable: {_fmt(mem.get('nonpaged_mb'), '.0f')} MB   |   open files: {handles_txt}",
                    f"wired RAM: {_fmt(mem.get('nonpaged_mb'), '.0f')} MB   |   open files: {handles_txt}",
                ),
                fill=TEXT_MAIN,
                font=("Consolas", 8, "bold"),
                anchor="w",
            )
            self._register_hover(14, 136, 250, 156, "mem.pool.nonpaged_bytes")
            self._register_hover(251, 136, 420, 156, "kernel.windows.objects.handles")

            c.create_text(
                14,
                168,
                text=f"{psi_prefix(d)}PSI Memory Stall (10s/1m/5m): some={d['psi']['memory.some'][0]:.1f}%/{d['psi']['memory.some'][1]:.1f}%  full={d['psi']['memory.full'][0]:.1f}%",
                fill=th["fg"],
                font=("Consolas", 8, "bold"),
                anchor="w",
            )
            self._register_hover(14, 160, 420, 180, "kernel.all.pressure.memory.some.avg")

            c.create_text(14, 198, text=f"TOP WORKING SET PROCESSES ({self._os_text('process.memory.rss', 'proc.memory.rss', 'proc.memory.rss')})", fill=TEXT_MUTED, font=("Segoe UI", 8, "bold"), anchor="w")
            for idx, p in enumerate(d["processes"]["top_mem"][:6]):
                py = 218 + idx * 20
                c.create_text(14, py, text=f"{p['name'][:26]}", fill=TEXT_MAIN, font=("Consolas", 8), anchor="w")
                c.create_text(240, py, text=f"PID {p['pid']} ({p['threads']}t)", fill=TEXT_MUTED, font=("Consolas", 8), anchor="w")
                c.create_text(self.POP_W - 14, py, text=f"{p['rss_mb']:6.1f} MB", fill=ACCENT_GREEN, font=("Consolas", 8, "bold"), anchor="e")

            self._draw_pcp_tooltip_footer(c, "mem.util.commit_pct")

        elif mod == "disk":
            dk = d["disk"]
            c.create_text(14, 19, text="Storage • disk.all.{read,write}_bytes", fill=TEXT_MAIN, font=("Segoe UI", 10, "bold"), anchor="w")
            self._register_hover(0, 0, self.POP_W, 38, "disk.all.read_bytes")

            c.create_text(
                14,
                50,
                text=f"read_bytes: {_fmt(dk.get('read_mb_s'), '.2f')} MB/s   |   write_bytes: {_fmt(dk.get('write_mb_s'), '.2f')} MB/s   |   {psi_prefix(d)}PSI io.some: {d['psi']['io.some'][0]:.1f}%",
                fill=TEXT_MUTED,
                font=("Consolas", 8),
                anchor="w",
            )
            self._register_hover(14, 42, 160, 60, "disk.all.read_bytes")
            self._register_hover(161, 42, 310, 60, "disk.all.write_bytes")
            self._register_hover(311, 42, 425, 60, "kernel.all.pressure.io.some.avg")

            self._draw_sparkline(c, 14, 64, self.POP_W - 28, 68, dk["r_history"], th["fg"], 50.0)
            c.create_text(14, 150, text="MOUNTED FILESYSTEMS (filesys.full / filesys.avail)", fill=TEXT_MUTED, font=("Segoe UI", 8, "bold"), anchor="w")
            self._register_hover(14, 142, self.POP_W - 14, 320, "filesys.full")
            default_fstype = self._os_text("NTFS", "EXT4", "APFS")
            for idx, v in enumerate(dk["volumes"]):
                vy = 176 + idx * 52
                c.create_text(14, vy, text=f"filesys [{v['mount']}] ({str(v.get('fstype') or v.get('fs_type') or default_fstype).upper()})", fill=TEXT_MAIN, font=("Consolas", 9, "bold"), anchor="w")
                c.create_text(self.POP_W - 14, vy, text=f"{v['used_gb']} / {v['total_gb']} GB ({v['pct']}%)", fill=TEXT_MUTED, font=("Consolas", 8), anchor="e")
                c.create_rectangle(14, vy + 14, self.POP_W - 14, vy + 24, fill=BG_PANEL, outline="")
                vw = int((v["pct"] / 100.0) * (self.POP_W - 28))
                c.create_rectangle(14, vy + 14, 14 + vw, vy + 24, fill=_status_color(v["pct"], 75, 90), outline="")

            self._draw_pcp_tooltip_footer(c, "filesys.full")

        elif mod == "network":
            net = d["network"]
            c.create_text(14, 19, text="Network & Per-Socket (pmda_sockets Domain 154)", fill=TEXT_MAIN, font=("Segoe UI", 10, "bold"), anchor="w")
            self._register_hover(0, 0, self.POP_W, 38, "network.persocket.state")

            sc = net.get("state_counts") or {}
            c.create_text(
                14,
                50,
                text=f"in.bytes: {_fmt(net.get('rx_kb_s'))} KB/s  |  out.bytes: {_fmt(net.get('tx_kb_s'))} KB/s  |  ESTAB: {sc.get('ESTAB', 0)}  LISTEN: {sc.get('LISTEN', 0)}",
                fill=ACCENT_BLUE,
                font=("Consolas", 8, "bold"),
                anchor="w",
            )
            self._register_hover(14, 42, 145, 60, "network.interface.in.bytes")
            self._register_hover(146, 42, 285, 60, "network.interface.out.bytes")
            self._register_hover(286, 42, 425, 60, "network.persocket.state")

            self._draw_sparkline(c, 14, 64, self.POP_W - 28, 60, net["rx_history"], ACCENT_BLUE, 500.0)
            c.create_text(14, 138, text="ACTIVE INTERFACES (network.interface.*)", fill=TEXT_MUTED, font=("Segoe UI", 8, "bold"), anchor="w")
            for idx, nic in enumerate(net["interfaces"][:2]):
                ny = 156 + idx * 18
                c.create_text(14, ny, text=f"{nic['name'][:30]}", fill=TEXT_MAIN, font=("Consolas", 8), anchor="w")
                c.create_text(self.POP_W - 14, ny, text=f"{nic['speed_mbps']} Mbps • MTU {nic['mtu']} • Drops {nic['drops']}", fill=TEXT_MUTED, font=("Consolas", 7), anchor="e")

            c.create_text(14, 198, text="PER-SOCKET TCP ENDPOINTS (network.persocket.process_name)", fill=TEXT_MUTED, font=("Segoe UI", 8, "bold"), anchor="w")
            self._register_hover(14, 192, self.POP_W - 14, 395, "network.persocket.process_name")
            for idx, sk in enumerate(net["sockets"][:8]):
                sy = 218 + idx * 21
                c.create_text(14, sy, text=f"{sk['process'][:16]} ({sk['pid']})", fill=TEXT_MAIN, font=("Consolas", 8, "bold"), anchor="w")
                c.create_text(175, sy, text=f"→ {sk['remote'][:22]}", fill=TEXT_MUTED, font=("Consolas", 8), anchor="w")
                c.create_text(self.POP_W - 14, sy, text=sk["state"], fill=ACCENT_GREEN if sk["state"] == "ESTAB" else ACCENT_AMBER, font=("Consolas", 7, "bold"), anchor="e")

            self._draw_pcp_tooltip_footer(c, "network.persocket.process_name")

        elif mod == "psi":
            psi = d["psi"]
            title = (
                "Modelled PSI (not kernel PSI) • kernel.all.pressure.*" if psi_prefix(d)
                else "Linux PSI (native) • kernel.all.pressure.*"
            )
            c.create_text(14, 19, text=title, fill=TEXT_MAIN, font=("Segoe UI", 10, "bold"), anchor="w")
            rows = [
                ("cpu.some", "kernel.all.pressure.cpu.some.avg", self._os_text("Runnable threads delayed by CPU / DPC", "Runnable tasks delayed waiting for a CPU", "Runnable threads delayed on XNU scheduler")),
                ("memory.some", "kernel.all.pressure.memory.some.avg", "Threads stalled on synchronous page-ins"),
                ("memory.full", "kernel.all.pressure.memory.full.avg", "All active threads thrashing on memory"),
                ("io.some", "kernel.all.pressure.io.some.avg", self._os_text("Threads waiting on PhysicalDisk queue", "Tasks waiting on block I/O", "Threads waiting on IOKit storage queue")),
                ("io.full", "kernel.all.pressure.io.full.avg", "Host I/O-bound across active work"),
                ("irq.full", "kernel.all.pressure.irq.full.avg", self._os_text("CPU preempted by hardware ISRs & DPCs", "CPU consumed by hardirq & softirq handling", "Thermal / kernel pressure (Mach N/A for IRQ)")),
            ]
            for idx, (key, mname, desc) in enumerate(rows):
                ry = 56 + idx * 56
                vals = psi[key]
                col = _status_color(vals[0], 10.0, 35.0)
                self._register_hover(10, ry - 8, self.POP_W - 10, ry + 42, mname)
                c.create_text(14, ry, text=mname, fill=TEXT_MAIN, font=("Consolas", 8, "bold"), anchor="w")
                c.create_text(
                    self.POP_W - 14,
                    ry,
                    text=f"10s:{vals[0]:4.1f}%  1m:{vals[1]:4.1f}%  5m:{vals[2]:4.1f}%",
                    fill=col,
                    font=("Consolas", 8, "bold"),
                    anchor="e",
                )
                c.create_text(14, ry + 15, text=desc, fill=TEXT_MUTED, font=("Segoe UI", 7), anchor="w")
                c.create_rectangle(14, ry + 27, self.POP_W - 14, ry + 34, fill=BG_PANEL, outline="")
                bw = int(min(100.0, vals[0]) / 100.0 * (self.POP_W - 28))
                c.create_rectangle(14, ry + 27, 14 + bw, ry + 34, fill=col, outline="")

            self._draw_pcp_tooltip_footer(c, "kernel.all.pressure.io.some.avg")

        elif mod == "pmie":
            rules = d["pmie_rules"]
            fired_count = sum(1 for r in rules if r.get("fired") and r.get("severity") != "INFO")
            c.create_text(14, 19, text=f"pmhost rules ({fired_count} Active)", fill=TEXT_MAIN, font=("Segoe UI", 10, "bold"), anchor="w")
            c.create_text(14, 37, text=describe_pcp(d.get("pcp", {"status": "disabled"}))[:78], fill=TEXT_MUTED, font=("Consolas", 7), anchor="w")
            # Fired rules first, so a fired rule is never hidden behind a quiet one (if more than
            # 10 fire, the lowest-severity fired rules are cut).
            for idx, r in enumerate(order_rules_for_display(rules, limit=10)):
                ry = 54 + idx * 35
                self._register_hover(10, ry - 6, self.POP_W - 10, ry + 26, r["metric"])
                badge_col = (
                    ACCENT_RED if r["severity"] == "CRIT" else (ACCENT_BLUE if r["severity"] == "INFO" else ACCENT_AMBER)
                ) if r["fired"] else ACCENT_GREEN
                state_txt = r["severity"] if r["fired"] else "OK"
                c.create_rectangle(14, ry - 2, 54, ry + 14, fill=BG_PANEL, outline=badge_col)
                c.create_text(34, ry + 6, text=state_txt, fill=badge_col, font=("Consolas", 7, "bold"))
                c.create_text(62, ry + 6, text=f"{r['id']} {r['name']}", fill=TEXT_MAIN, font=("Consolas", 8, "bold"), anchor="w")
                c.create_text(self.POP_W - 14, ry + 6, text=r["value"], fill=badge_col if r["fired"] else TEXT_MUTED, font=("Consolas", 8, "bold"), anchor="e")
                c.create_text(62, ry + 20, text=r["expr"][:52], fill=TEXT_MUTED, font=("Consolas", 7), anchor="w")

            self._draw_pcp_tooltip_footer(c, "kernel.all.pressure.memory.full.avg")

    def run(self) -> None:
        self.root.mainloop()


def main() -> None:
    app = PmhostDesktopApp()
    app.run()


if __name__ == "__main__":
    main()
