"""Physics-parameterized mock pmproxy for macOS (Darwin) PMAPI testing.

Implements `/pmapi/{context,metric,indom,fetch}` and `/sim/{scenario,fault,tick}`
using descriptors loaded from `fixtures/darwin_pminfo_schema.json`.

Scenarios:
- `stock_711_arm64`: Reproduces stock Homebrew PCP 7.1.1 on Apple Silicon (41.67x
  too-small `proc.psinfo.{utime,stime}`, 32-vs-64-bit `tcpstat` bleed or gated TCP
  zeros, ns cumulative `disk.dev.await`, `swap.pagesin == mem.pageins`, no
  `darwin_sockets`).
- `stock_711_x86_64`: Reproduces stock PCP 7.1.1 on Intel Mac (1x `utime`/`stime`
  regression guard against double-scaling).
- `patched_72_arm64`: Patched PCP 7.2+ on Apple Silicon with 1x `utime`/`stime`,
  clean `u64` TCP counters, derived ms `disk.dev.await` (`511.x`), real swapins,
  and live Domain 154 `darwin_sockets` (`network.persocket.*`).
- `pressure_storm`: Sweeps XNU `mem.pressure.level` (`1->2->4`), `available`
  (`65->12`), `compressor.thrashing_detected` delta, `thermal.pressure.level`
  (`0->3`), and IOKit latency spikes.
"""

from __future__ import annotations

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import parse_qs, urlparse

SCHEMA_PATH = Path(__file__).resolve().parent / "fixtures" / "darwin_pminfo_schema.json"
VALID_SCENARIOS = frozenset({"stock_711_arm64", "stock_711_x86_64", "patched_72_arm64", "pressure_storm"})


class DarwinSimState:
    """Deterministic virtual-clock Darwin PMAPI simulator state."""

    def __init__(self, scenario: str = "patched_72_arm64", schema_path: Path = SCHEMA_PATH) -> None:
        self._lock = threading.Lock()
        raw = json.loads(schema_path.read_text(encoding="utf-8"))
        self._base_schema: Dict[str, Dict[str, Any]] = dict(raw["metrics"])
        self.scenario: str = ""
        self.tick_num: int = 0
        self.virtual_ts: float = 1_767_200_000.0
        self.next_ctx: int = 42000
        self.active_contexts: set[int] = set()
        self.faults: Dict[str, int] = {}
        self.required_bearer_token: Optional[str] = None
        self.set_scenario(scenario)

    def set_scenario(self, name: str) -> None:
        if name not in VALID_SCENARIOS:
            raise ValueError(f"Unknown scenario: {name}")
        with self._lock:
            self.scenario = name
            self.tick_num = 0
            self.virtual_ts = 1_767_200_000.0
            self.faults.clear()
            self._init_counters_unlocked()

    def _init_counters_unlocked(self) -> None:
        self.ncpu = 12
        self.physmem_kb = 32 * 1024 * 1024  # 32 GiB
        self.cpu_user_ms = 100_000
        self.cpu_nice_ms = 2_000
        self.cpu_sys_ms = 40_000
        self.cpu_idle_ms = 1_000_000
        self.percpu_user = [self.cpu_user_ms // self.ncpu] * self.ncpu
        self.percpu_nice = [self.cpu_nice_ms // self.ncpu] * self.ncpu
        self.percpu_sys = [self.cpu_sys_ms // self.ncpu] * self.ncpu
        self.percpu_idle = [self.cpu_idle_ms // self.ncpu] * self.ncpu

        self.mem_pressure_level = 1
        self.mem_pressure_state = "Normal"
        self.mem_pressure_avail = 62
        self.mem_thrash_count = 0
        self.mem_pageins = 12_000
        self.mem_pageouts = 300
        self.swap_used_kb = 0
        self.swap_total_kb = 2 * 1024 * 1024
        self.swap_pagesin_real = 0
        self.swap_pagesout_real = 0

        self.thermal_level = 0
        self.thermal_state = "Nominal"

        self.disk_reads = 50_000
        self.disk_writes = 30_000
        self.disk_read_kb = 400_000
        self.disk_write_kb = 240_000
        self.disk_latent_read_ns = 0  # NVMe LatentReadTime often 0
        self.disk_latent_write_ns = 0
        self.disk_total_read_ns = 80_000_000_000  # 1.6 ms boot avg
        self.disk_total_write_ns = 60_000_000_000  # 2.0 ms boot avg
        self.disk_read_retries = 0
        self.disk_write_retries = 0
        self.last_r_await_ms = 1.6
        self.last_w_await_ms = 2.0
        self.last_qlen = 0.08

        self.nic_en0_in_b = 500_000_000
        self.nic_en0_out_b = 200_000_000
        self.nic_en0_drops = 0
        self.net_all_pkts = 1_200_000

        self.tcp_activeopens = 4_000
        self.tcp_passiveopens = 0  # Typical MacBook: 0 inbound accepts!
        self.tcp_insegs = 900_000
        self.tcp_outsegs = 600_000
        self.tcp_retranssegs = 600
        self.tcp_sndpack_adjacent = 500_000
        self.tcp_retrans_bytes_adjacent = 840_000

        # 8 steady processes (low churn for Q1 calibration)
        self.procs: List[Dict[str, Any]] = [
            {"pid": 101, "cmd": "WindowServer", "utime_ns": 5_000_000_000, "stime_ns": 2_000_000_000, "rss_kb": 420_000, "foot_b": 380_000_000, "weight": 0.28},
            {"pid": 202, "cmd": "clangd", "utime_ns": 4_000_000_000, "stime_ns": 1_000_000_000, "rss_kb": 950_000, "foot_b": 910_000_000, "weight": 0.22},
            {"pid": 303, "cmd": "python3", "utime_ns": 2_500_000_000, "stime_ns": 800_000_000, "rss_kb": 180_000, "foot_b": 150_000_000, "weight": 0.16},
            {"pid": 404, "cmd": "mds_stores", "utime_ns": 1_500_000_000, "stime_ns": 900_000_000, "rss_kb": 260_000, "foot_b": 210_000_000, "weight": 0.12},
            {"pid": 505, "cmd": "launchd", "utime_ns": 1_000_000_000, "stime_ns": 500_000_000, "rss_kb": 64_000, "foot_b": 48_000_000, "weight": 0.08},
            {"pid": 606, "cmd": "pmcd", "utime_ns": 800_000_000, "stime_ns": 400_000_000, "rss_kb": 32_000, "foot_b": 24_000_000, "weight": 0.06},
            {"pid": 707, "cmd": "pmproxy", "utime_ns": 600_000_000, "stime_ns": 300_000_000, "rss_kb": 28_000, "foot_b": 20_000_000, "weight": 0.05},
            {"pid": 808, "cmd": "Safari", "utime_ns": 500_000_000, "stime_ns": 200_000_000, "rss_kb": 610_000, "foot_b": 540_000_000, "weight": 0.03},
        ]

    def set_fault(self, fault: str, count: int = 1) -> None:
        with self._lock:
            if fault == "clear":
                self.faults.clear()
            else:
                self.faults[fault] = max(1, int(count))

    def _consume_fault(self, name: str) -> bool:
        rem = self.faults.get(name, 0)
        if rem > 0:
            if rem == 1:
                self.faults.pop(name, None)
            else:
                self.faults[name] = rem - 1
            return True
        return False

    def advance(self, dt_sec: float = 1.0, steps: int = 1) -> int:
        with self._lock:
            for _ in range(max(1, int(steps))):
                self._tick_once_unlocked(max(0.1, float(dt_sec)))
            return self.tick_num

    def _tick_once_unlocked(self, dt_sec: float) -> None:
        self.tick_num += 1
        self.virtual_ts += dt_sec

        # Scenario-specific physics
        busy_frac = 0.28
        r_await_ms = 1.6
        w_await_ms = 2.1
        if self.scenario == "pressure_storm":
            if self.tick_num <= 2:
                self.mem_pressure_level, self.mem_pressure_state, self.mem_pressure_avail = 1, "Normal", 65
                self.thermal_level, self.thermal_state = 0, "Nominal"
                busy_frac, r_await_ms, w_await_ms = 0.30, 1.8, 2.0
            elif self.tick_num <= 4:
                self.mem_pressure_level, self.mem_pressure_state, self.mem_pressure_avail = 2, "Warning", 22
                self.thermal_level, self.thermal_state = 2, "Serious"
                self.swap_used_kb = 512 * 1024
                self.swap_pagesin_real += 120
                self.swap_pagesout_real += 240
                busy_frac, r_await_ms, w_await_ms = 0.72, 24.0, 28.0
            else:
                self.mem_pressure_level, self.mem_pressure_state, self.mem_pressure_avail = 4, "Critical", 10
                self.mem_thrash_count += 3
                self.thermal_level, self.thermal_state = 3, "Critical"
                self.swap_used_kb = 1536 * 1024
                self.swap_pagesin_real += 450
                self.swap_pagesout_real += 600
                self.disk_read_retries += 4
                busy_frac, r_await_ms, w_await_ms = 0.92, 62.0, 74.0

        total_ms = int(round(self.ncpu * 1000.0 * dt_sec))
        user_ms = int(round(total_ms * busy_frac * 0.72))
        nice_ms = int(round(total_ms * busy_frac * 0.03))
        sys_ms = int(round(total_ms * busy_frac * 0.25))
        idle_ms = max(0, total_ms - user_ms - nice_ms - sys_ms)

        self.cpu_user_ms += user_ms
        self.cpu_nice_ms += nice_ms
        self.cpu_sys_ms += sys_ms
        self.cpu_idle_ms += idle_ms
        for i in range(self.ncpu):
            # Core 0 slightly hotter for realistic P99 vs P50
            skew = 1.25 if i == 0 else (1.0 - 0.25 / max(1, self.ncpu - 1))
            cu = min(int(1000 * dt_sec), int(round((user_ms / self.ncpu) * skew)))
            cs = min(int(1000 * dt_sec) - cu, int(round((sys_ms / self.ncpu) * skew)))
            cn = int(round(nice_ms / self.ncpu))
            ci = max(0, int(1000 * dt_sec) - cu - cs - cn)
            self.percpu_user[i] += cu
            self.percpu_nice[i] += cn
            self.percpu_sys[i] += cs
            self.percpu_idle[i] += ci

        # Advance process CPU (total matches host busy CPU accurately for conservation check)
        busy_ns = (user_ms + sys_ms) * 1_000_000
        for p in self.procs:
            d_ns = int(round(busy_ns * p["weight"]))
            p["utime_ns"] += int(d_ns * 0.72)
            p["stime_ns"] += d_ns - int(d_ns * 0.72)

        self.mem_pageins += 45
        self.mem_pageouts += 5

        d_reads = int(round(120 * dt_sec))
        d_writes = int(round(80 * dt_sec))
        self.disk_reads += d_reads
        self.disk_writes += d_writes
        self.disk_read_kb += d_reads * 16
        self.disk_write_kb += d_writes * 16
        self.disk_total_read_ns += int(round(d_reads * r_await_ms * 1_000_000))
        self.disk_total_write_ns += int(round(d_writes * w_await_ms * 1_000_000))
        self.last_r_await_ms = r_await_ms
        self.last_w_await_ms = w_await_ms
        self.last_qlen = ((d_reads * r_await_ms + d_writes * w_await_ms) / 1000.0) / max(0.1, dt_sec)

        self.nic_en0_in_b += int(round(250_000 * dt_sec))
        self.nic_en0_out_b += int(round(120_000 * dt_sec))
        self.net_all_pkts += int(round(400 * dt_sec))

        self.tcp_activeopens += 2
        self.tcp_insegs += int(round(300 * dt_sec))
        self.tcp_outsegs += int(round(250 * dt_sec))
        if self.scenario == "pressure_storm" and self.tick_num > 4:
            self.tcp_retranssegs += int(round(15 * dt_sec))  # ~6% retrans during storm
        else:
            self.tcp_retranssegs += 1
        self.tcp_sndpack_adjacent += int(round(220 * dt_sec))
        self.tcp_retrans_bytes_adjacent += 1460

    def _has_darwin_sockets(self) -> bool:
        return self.scenario in ("patched_72_arm64", "pressure_storm")

    def _is_stock(self) -> bool:
        return self.scenario in ("stock_711_arm64", "stock_711_x86_64")

    def _arch(self) -> str:
        return "x86_64" if self.scenario == "stock_711_x86_64" else "arm64"

    def _tcp_gated(self) -> bool:
        if "tcp_stats_gated" in self.faults:
            return True
        return self.scenario == "stock_711_arm64"

    def _disk_ns_shadow(self) -> bool:
        if "disk_await_ns_shadow" in self.faults:
            return True
        return self._is_stock()

    def _metric_descriptors_unlocked(self) -> Dict[str, Dict[str, Any]]:
        out: Dict[str, Dict[str, Any]] = {}
        for name, desc in self._base_schema.items():
            if name.startswith("network.persocket.") and not self._has_darwin_sockets():
                continue
            d = dict(desc)
            if name == "disk.dev.await" and not self._disk_ns_shadow():
                d = {"pmid": "511.0.99", "type": "double", "sem": "instant", "units": "millisec / count", "indom": "78.2"}
            if name in ("swap.pagesin", "swap.pagesout") and not self._is_stock():
                d["type"] = "u64"
            out[name] = d
        return out

    def open_context(self, hostspec: str) -> Tuple[int, Dict[str, Any]]:
        with self._lock:
            if self._consume_fault("pmcd_unreachable"):
                return 502, {"message": "pmcd unreachable (simulated fault)"}
            self.next_ctx += 1
            cid = self.next_ctx
            self.active_contexts.add(cid)
            return 200, {
                "context": cid,
                "hostspec": hostspec or "127.0.0.1",
                "labels": {"hostname": "macbook-sim-01", "machineid": "localmachine"},
            }

    def get_metrics(self, ctx: int, names: List[str]) -> Tuple[int, Dict[str, Any]]:
        with self._lock:
            if ctx not in self.active_contexts:
                return 410, {"message": "unknown context"}
            descs = self._metric_descriptors_unlocked()
            items = []
            for nm in names:
                if nm in descs:
                    row = dict(descs[nm])
                    row["name"] = nm
                    items.append(row)
            return 200, {"context": ctx, "metrics": items}

    def get_indom(self, ctx: int, indom: str) -> Tuple[int, Dict[str, Any]]:
        with self._lock:
            if ctx not in self.active_contexts:
                return 410, {"message": "unknown context"}
            table: Dict[str, List[Dict[str, Any]]] = {
                "78.0": [{"instance": 1, "name": "1 minute"}, {"instance": 5, "name": "5 minute"}, {"instance": 15, "name": "15 minute"}],
                "78.1": [
                    {"instance": 0, "name": "/dev/disk3s1s1"},
                    {"instance": 1, "name": "/dev/disk3s5"},
                    {"instance": 2, "name": "devfs"},
                    {"instance": 3, "name": "/dev/disk3s4"},
                ],
                "78.2": [{"instance": 0, "name": "disk0"}],
                "78.3": [{"instance": i, "name": f"cpu{i}"} for i in range(self.ncpu)],
                "78.4": [
                    {"instance": 0, "name": "lo0"},
                    {"instance": 1, "name": "en0"},
                    {"instance": 2, "name": "en2"},
                    {"instance": 3, "name": "awdl0"},
                    {"instance": 4, "name": "utun0"},
                ],
                "78.8": [{"instance": 0, "name": "Macintosh HD - Data"}],
                "3.0": [{"instance": p["pid"], "name": f"{p['pid']:06d} {p['cmd']}"} for p in self.procs],
                "154.0": [
                    {"instance": 0, "name": "tcp:10.0.1.15:52410->10.0.2.50:443"},
                    {"instance": 1, "name": "tcp:10.0.1.15:52411->10.0.2.51:5432"},
                    {"instance": 2, "name": "tcp:0.0.0.0:8765->0.0.0.0:0"},
                    {"instance": 3, "name": "tcp:127.0.0.1:44321->0.0.0.0:0"},
                ],
                "2.0": [
                    {"instance": 2, "name": "pmcd"},
                    {"instance": 3, "name": "proc"},
                    {"instance": 78, "name": "darwin"},
                    {"instance": 154, "name": "sockets"},
                ],
                "2.1": [{"instance": 777, "name": "777"}],
            }
            return 200, {"context": ctx, "indom": indom, "instances": table.get(indom, [])}

    def fetch(self, ctx: int, names: List[str]) -> Tuple[int, Dict[str, Any]]:
        with self._lock:
            if ctx not in self.active_contexts:
                return 410, {"message": "unknown context"}
            if self._consume_fault("context_expired"):
                self.active_contexts.discard(ctx)
                return 410, {"message": "context expired (simulated fault)"}
            if any(nm.startswith("proc.psinfo.") for nm in names) and self._consume_fault("proc_perm_denied"):
                return 403, {"message": "PM_ERR_PERMISSION: pmdadarwin_proc permission denied"}
            descs = self._metric_descriptors_unlocked()
            vals = self._all_values_unlocked()
            out_values = []
            for nm in names:
                if nm not in descs or nm not in vals:
                    continue
                out_values.append({"name": nm, "pmid": descs[nm]["pmid"], "instances": vals[nm]})
            return 200, {"context": ctx, "timestamp": self.virtual_ts, "values": out_values}

    def _all_values_unlocked(self) -> Dict[str, List[Dict[str, Any]]]:
        s = lambda v: [{"instance": None, "value": v}]
        phys_kb = self.physmem_kb
        # Healthy Mac: ~2% strictly free, ~58% inactive reclaimable cache, ~18% active, ~14% wired, ~8% compressed
        avail_kb = int(phys_kb * (self.mem_pressure_avail / 100.0))
        free_kb = int(phys_kb * 0.02)
        inactive_kb = max(0, avail_kb - free_kb)
        wired_kb = int(phys_kb * 0.14)
        compressed_kb = int(phys_kb * 0.08)
        active_kb = max(0, phys_kb - free_kb - inactive_kb - wired_kb - compressed_kb)
        # pmdadarwin vmstat.c:139 includes inactive inside mem.util.used!
        used_kb_darwin = wired_kb + active_kb + inactive_kb + compressed_kb

        # Q1 bug on stock_711_arm64: utime/stime divided by 125/3 (41.67x too small)
        cpu_bug_div = (125.0 / 3.0) if self.scenario == "stock_711_arm64" else 1.0
        proc_denied = "proc_perm_denied" in self.faults

        # Q2/Q3 TCP values
        if self._tcp_gated():
            ao = po = insegs = outsegs = retrans = 0
        elif self.scenario == "stock_711_x86_64":
            # Reproduce 32-vs-64-bit upper-32 adjacent field bleed even with passiveopens == 0!
            ao = (self.tcp_passiveopens << 32) | (self.tcp_activeopens & 0xFFFFFFFF)
            po = self.tcp_passiveopens & 0xFFFFFFFF
            insegs = (self.tcp_outsegs << 32) | (self.tcp_insegs & 0xFFFFFFFF)
            outsegs = (self.tcp_sndpack_adjacent << 32) | (self.tcp_outsegs & 0xFFFFFFFF)
            retrans = (self.tcp_retrans_bytes_adjacent << 32) | (self.tcp_retranssegs & 0xFFFFFFFF)
        else:
            ao = self.tcp_activeopens
            po = self.tcp_passiveopens
            insegs = self.tcp_insegs
            outsegs = self.tcp_outsegs
            retrans = self.tcp_retranssegs

        # Q5 swap aliasing on stock 7.1.x
        sw_in = self.mem_pageins if self._is_stock() else self.swap_pagesin_real
        sw_out = self.mem_pageouts if self._is_stock() else self.swap_pagesout_real

        # Derived XNU pressure signals (matching darwin.conf)
        mem_base = (70.0 if self.mem_pressure_level >= 4 else (25.0 if self.mem_pressure_level >= 2 else 0.0))
        if self.mem_pressure_avail < 35:
            mem_base += (35.0 - self.mem_pressure_avail) * 1.5
        if self.scenario == "pressure_storm" and self.tick_num > 4:
            mem_base += 20.0
        mem_some = min(100.0, mem_base)
        mem_full = 0.0 if (self.mem_pressure_level == 1 and self.mem_thrash_count == 0) else min(100.0, mem_base * 0.7)

        load_1m = 3.2 if self.scenario != "pressure_storm" else (16.5 if self.tick_num > 4 else 8.4)
        therm_pen = {0: 0.0, 1: 10.0, 2: 35.0, 3: 75.0}.get(self.thermal_level, 0.0)
        cpu_some = min(100.0, max(0.0, (load_1m - self.ncpu) / self.ncpu * 100.0) + 0.85 * therm_pen)
        io_some = min(100.0, 25.0 * self.last_qlen + (40.0 if self.disk_read_retries > 0 else 0.0))
        io_full = min(100.0, io_some * 0.75)

        total_ops = max(1, self.disk_reads + self.disk_writes)
        boot_await_ns = (self.disk_total_read_ns + self.disk_total_write_ns) // total_ops
        interval_await_ms = round((self.last_r_await_ms * 120 + self.last_w_await_ms * 80) / 200.0, 3)

        out: Dict[str, List[Dict[str, Any]]] = {
            "hinv.ncpu": s(self.ncpu),
            "hinv.physmem": s(phys_kb // 1024),
            "hinv.machine": s("Mac15,12" if self._arch() == "arm64" else "MacBookPro16,1"),
            "kernel.uname.sysname": s("Darwin"),
            "kernel.uname.release": s("24.3.0"),
            "kernel.uname.machine": s(self._arch()),
            "kernel.uname.nodename": s("macbook-sim-01"),
            "kernel.uname.distro": s("macOS 15.3"),
            "kernel.all.cpu.user": s(self.cpu_user_ms),
            "kernel.all.cpu.nice": s(self.cpu_nice_ms),
            "kernel.all.cpu.sys": s(self.cpu_sys_ms),
            "kernel.all.cpu.idle": s(self.cpu_idle_ms),
            "kernel.percpu.cpu.user": [{"instance": i, "value": self.percpu_user[i]} for i in range(self.ncpu)],
            "kernel.percpu.cpu.nice": [{"instance": i, "value": self.percpu_nice[i]} for i in range(self.ncpu)],
            "kernel.percpu.cpu.sys": [{"instance": i, "value": self.percpu_sys[i]} for i in range(self.ncpu)],
            "kernel.percpu.cpu.idle": [{"instance": i, "value": self.percpu_idle[i]} for i in range(self.ncpu)],
            "kernel.all.load": [{"instance": 1, "value": load_1m}, {"instance": 5, "value": 2.9}, {"instance": 15, "value": 2.5}],
            "kernel.all.nprocs": s(210),
            "kernel.all.nthreads": s(1450),
            "kernel.limits.maxfiles": s(245760),
            "kernel.limits.maxfilesperproc": s(122880),
            "mem.physmem": s(phys_kb),
            "mem.pageins": s(self.mem_pageins),
            "mem.pageouts": s(self.mem_pageouts),
            "mem.util.wired": s(wired_kb),
            "mem.util.active": s(active_kb),
            "mem.util.inactive": s(inactive_kb),
            "mem.util.free": s(free_kb),
            "mem.util.used": s(used_kb_darwin),
            "mem.util.compressed": s(compressed_kb),
            "mem.util.available": s(float(avail_kb)),
            "mem.pressure.level": s(self.mem_pressure_level),
            "mem.pressure.state": s(self.mem_pressure_state),
            "mem.pressure.available": s(self.mem_pressure_avail),
            "mem.compressor.pages": s(compressed_kb // 16),
            "mem.compressor.uncompressed_pages": s((compressed_kb // 16) * 2),
            "mem.compressor.swapouts_under_30s": s(self.swap_pagesout_real),
            "mem.compressor.thrashing_detected": s(self.mem_thrash_count),
            "swap.length": s(self.swap_total_kb),
            "swap.used": s(self.swap_used_kb),
            "swap.free": s(self.swap_total_kb - self.swap_used_kb),
            "swap.pagesin": s(sw_in),
            "swap.pagesout": s(sw_out),
            "vfs.files.count": s(210_000 if (self.scenario == "pressure_storm" and self.tick_num > 4) else 14_200),
            "vfs.files.max": s(245_760),
            "disk.all.read": s(self.disk_reads),
            "disk.all.write": s(self.disk_writes),
            "disk.all.total": s(self.disk_reads + self.disk_writes),
            "disk.all.read_bytes": s(self.disk_read_kb),
            "disk.all.write_bytes": s(self.disk_write_kb),
            "disk.all.read_time": s(self.disk_latent_read_ns),
            "disk.all.write_time": s(self.disk_latent_write_ns),
            "disk.all.total_read_time": s(self.disk_total_read_ns),
            "disk.all.total_write_time": s(self.disk_total_write_ns),
            "disk.all.read_retries": s(self.disk_read_retries),
            "disk.all.write_retries": s(self.disk_write_retries),
            "disk.dev.await": [{"instance": 0, "value": boot_await_ns if self._disk_ns_shadow() else interval_await_ms}],
            "disk.apfs.volume.encrypted": [{"instance": 0, "value": 1}],
            "disk.apfs.volume.locked": [{"instance": 0, "value": 0}],
            # Shared APFS container `/` + `/System/Volumes/Data` + `devfs` + `/System/Volumes/VM`
            "filesys.capacity": [
                {"instance": 0, "value": 976_000_000},
                {"instance": 1, "value": 976_000_000},
                {"instance": 2, "value": 0},
                {"instance": 3, "value": 976_000_000},
            ],
            "filesys.used": [
                {"instance": 0, "value": 488_000_000},
                {"instance": 1, "value": 488_000_000},
                {"instance": 2, "value": 0},
                {"instance": 3, "value": 488_000_000},
            ],
            "filesys.avail": [
                {"instance": 0, "value": 488_000_000},
                {"instance": 1, "value": 488_000_000},
                {"instance": 2, "value": 0},
                {"instance": 3, "value": 488_000_000},
            ],
            "filesys.full": [
                {"instance": 0, "value": 50.0},
                {"instance": 1, "value": 50.0},
                {"instance": 2, "value": 100.0},
                {"instance": 3, "value": 50.0},
            ],
            "filesys.mountdir": [
                {"instance": 0, "value": "/"},
                {"instance": 1, "value": "/System/Volumes/Data"},
                {"instance": 2, "value": "/dev"},
                {"instance": 3, "value": "/System/Volumes/VM"},
            ],
            "filesys.type": [
                {"instance": 0, "value": "apfs"},
                {"instance": 1, "value": "apfs"},
                {"instance": 2, "value": "devfs"},
                {"instance": 3, "value": "apfs"},
            ],
            "network.interface.in.bytes": [
                {"instance": 0, "value": 10_000_000},
                {"instance": 1, "value": self.nic_en0_in_b},
                {"instance": 2, "value": 0},  # unused Thunderbolt en2!
                {"instance": 3, "value": 0},
                {"instance": 4, "value": 1_000},
            ],
            "network.interface.out.bytes": [
                {"instance": 0, "value": 10_000_000},
                {"instance": 1, "value": self.nic_en0_out_b},
                {"instance": 2, "value": 0},
                {"instance": 3, "value": 0},
                {"instance": 4, "value": 1_000},
            ],
            "network.interface.in.drops": [{"instance": i, "value": 0} for i in range(5)],
            "network.interface.in.errors": [{"instance": i, "value": 0} for i in range(5)],
            "network.interface.out.errors": [{"instance": i, "value": 0} for i in range(5)],
            "network.interface.mtu": [{"instance": i, "value": 1500} for i in range(5)],
            "network.interface.baudrate": [
                {"instance": 0, "value": 0},
                {"instance": 1, "value": 1_000_000_000},
                {"instance": 2, "value": 0},
                {"instance": 3, "value": 0},
                {"instance": 4, "value": 0},
            ],
            "network.all.total.packets": s(self.net_all_pkts),
            "network.tcpconn.established": s(42),
            "network.tcpconn.syn_sent": s(1),
            "network.tcpconn.syn_recv": s(0),
            "network.tcpconn.fin_wait1": s(0),
            "network.tcpconn.fin_wait2": s(1),
            "network.tcpconn.time_wait": s(9),
            "network.tcpconn.close_wait": s(3),
            "network.tcpconn.listen": s(12),
            "network.tcp.activeopens": s(ao),
            "network.tcp.passiveopens": s(po),
            "network.tcp.attemptfails": s(0),
            "network.tcp.estabresets": s(0),
            "network.tcp.insegs": s(insegs),
            "network.tcp.outsegs": s(outsegs),
            "network.tcp.retranssegs": s(retrans),
            "ipc.somaxconn": s(1024),
            "thermal.pressure.level": s(self.thermal_level),
            "thermal.pressure.state": s(self.thermal_state),
            "proc.runq.runnable": s(3 if self.scenario != "pressure_storm" else 14),
            "kernel.all.runnable": s(3 if self.scenario != "pressure_storm" else 14),
            "pmcd.agent.status": [
                {"instance": 2, "value": 0},
                {"instance": 3, "value": 0},
                {"instance": 78, "value": 0},
                {"instance": 154, "value": 0 if self._has_darwin_sockets() else 2},
            ],
            "pmcd.pmie.numrules": [{"instance": 777, "value": 18}],
            "pmcd.pmie.eval.true": [{"instance": 777, "value": self.tick_num * 2}],
            "pmcd.pmie.eval.false": [{"instance": 777, "value": self.tick_num * 16}],
            "pmcd.pmie.eval.unknown": [{"instance": 777, "value": 0}],
            "pmcd.pmie.configfile": [{"instance": 777, "value": "/opt/homebrew/etc/pcp/pmie/darwin.pmie"}],
            "darwin.disk.all.await": s(interval_await_ms),
            "darwin.disk.all.r_await": s(self.last_r_await_ms),
            "darwin.disk.all.w_await": s(self.last_w_await_ms),
            "darwin.disk.dev.await": [{"instance": 0, "value": interval_await_ms}],
            "darwin.disk.dev.avg_qlen": [{"instance": 0, "value": round(self.last_qlen, 3)}],
            "darwin.pressure.model_version": s(1),
            "darwin.pressure.cpu.some": s(round(cpu_some, 2)),
            "darwin.pressure.memory.some": s(round(mem_some, 2)),
            "darwin.pressure.memory.full": s(round(mem_full, 2)),
            "darwin.pressure.io.some": s(round(io_some, 2)),
            "darwin.pressure.io.full": s(round(io_full, 2)),
        }

        if not proc_denied:
            out["proc.psinfo.pid"] = [{"instance": p["pid"], "value": p["pid"]} for p in self.procs]
            out["proc.psinfo.cmd"] = [{"instance": p["pid"], "value": p["cmd"]} for p in self.procs]
            out["proc.psinfo.utime"] = [{"instance": p["pid"], "value": int(p["utime_ns"] / cpu_bug_div)} for p in self.procs]
            out["proc.psinfo.stime"] = [{"instance": p["pid"], "value": int(p["stime_ns"] / cpu_bug_div)} for p in self.procs]
            out["proc.memory.rss"] = [{"instance": p["pid"], "value": p["rss_kb"]} for p in self.procs]
            out["proc.memory.footprint"] = [{"instance": p["pid"], "value": p["foot_b"]} for p in self.procs]
            out["proc.io.read_bytes"] = [{"instance": p["pid"], "value": 10_000_000} for p in self.procs]
            out["proc.io.write_bytes"] = [{"instance": p["pid"], "value": 5_000_000} for p in self.procs]
            out["proc.fd.count"] = [{"instance": p["pid"], "value": 42} for p in self.procs]

        if self._has_darwin_sockets():
            out["network.persocket.filter"] = s("state established or state listen or state close-wait")
            out["network.persocket.total"] = s(4)
            out["network.persocket.truncated"] = s(0)
            out["network.persocket.state"] = [
                {"instance": 0, "value": "ESTAB"},
                {"instance": 1, "value": "ESTAB"},
                {"instance": 2, "value": "LISTEN"},
                {"instance": 3, "value": "LISTEN"},
            ]
            out["network.persocket.src"] = [
                {"instance": 0, "value": "10.0.1.15:52410"},
                {"instance": 1, "value": "10.0.1.15:52411"},
                {"instance": 2, "value": "127.0.0.1:8765"},
                {"instance": 3, "value": "127.0.0.1:44321"},
            ]
            out["network.persocket.dst"] = [
                {"instance": 0, "value": "10.0.2.50:443"},
                {"instance": 1, "value": "10.0.2.51:5432"},
                {"instance": 2, "value": "0.0.0.0:0"},
                {"instance": 3, "value": "0.0.0.0:0"},
            ]
            out["network.persocket.recvq"] = [{"instance": 0, "value": 0}, {"instance": 1, "value": 256}, {"instance": 2, "value": 0}, {"instance": 3, "value": 0}]
            out["network.persocket.sendq"] = [{"instance": 0, "value": 1024}, {"instance": 1, "value": 0}, {"instance": 2, "value": 0}, {"instance": 3, "value": 0}]
            out["network.persocket.pid"] = [
                {"instance": 0, "value": 808},
                {"instance": 1, "value": 303},
                {"instance": 2, "value": 303},
                {"instance": 3, "value": 0},  # kernel/unowned socket
            ]
            out["network.persocket.backoff"] = [
                {"instance": 0, "value": 3 if (self.scenario == "pressure_storm" and self.tick_num > 4) else 0},
                {"instance": 1, "value": 0},
                {"instance": 2, "value": 0},
                {"instance": 3, "value": 0},
            ]
            out["network.persocket.round_trip.rtt"] = [
                {"instance": 0, "value": 12.4},
                {"instance": 1, "value": 3.8},
                {"instance": 2, "value": 0.0},
                {"instance": 3, "value": 0.0},
            ]
            out["network.persocket.round_trip.rttvar"] = [
                {"instance": 0, "value": 1.2},
                {"instance": 1, "value": 0.4},
                {"instance": 2, "value": 0.0},
                {"instance": 3, "value": 0.0},
            ]

        return out


class _MockDarwinHandler(BaseHTTPRequestHandler):
    server: "MockDarwinPmproxyServer"  # type: ignore[assignment]

    def _write_json(self, status: int, payload: Dict[str, Any]) -> None:
        body = json.dumps(payload).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _check_auth(self) -> bool:
        expected = self.server.sim.required_bearer_token
        if not expected:
            return True
        got = (self.headers.get("Authorization") or "").strip()
        if got != f"Bearer {expected}":
            self._write_json(401, {"message": "unauthorized"})
            return False
        return True

    def do_GET(self) -> None:
        if not self._check_auth():
            return
        parsed = urlparse(self.path)
        qs = parse_qs(parsed.query)
        sim = self.server.sim
        if parsed.path == "/pmapi/context":
            hostspec = (qs.get("hostspec") or ["127.0.0.1"])[0]
            st, data = sim.open_context(hostspec)
            self._write_json(st, data)
        elif parsed.path == "/pmapi/metric":
            ctx = int((qs.get("context") or ["0"])[0])
            names = [n for n in (qs.get("names") or [""])[0].split(",") if n]
            st, data = sim.get_metrics(ctx, names)
            self._write_json(st, data)
        elif parsed.path == "/pmapi/indom":
            ctx = int((qs.get("context") or ["0"])[0])
            indom = (qs.get("indom") or [""])[0]
            if not indom and "name" in qs:
                nm = qs["name"][0]
                indom = "2.0" if "agent.status" in nm else ("2.1" if "pmie" in nm else "")
            st, data = sim.get_indom(ctx, indom)
            self._write_json(st, data)
        elif parsed.path == "/pmapi/fetch":
            ctx = int((qs.get("context") or ["0"])[0])
            names = [n for n in (qs.get("names") or [""])[0].split(",") if n]
            st, data = sim.fetch(ctx, names)
            self._write_json(st, data)
        else:
            self._write_json(404, {"message": "not found"})

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        length = int(self.headers.get("Content-Length") or "0")
        raw = self.rfile.read(length) if length > 0 else b"{}"
        body = json.loads(raw.decode("utf-8") or "{}")
        sim = self.server.sim
        if parsed.path == "/sim/scenario":
            sim.set_scenario(str(body.get("name") or ""))
            self._write_json(200, {"ok": True, "scenario": sim.scenario, "tick": sim.tick_num})
        elif parsed.path == "/sim/fault":
            sim.set_fault(str(body.get("fault") or "clear"), int(body.get("count") or 1))
            self._write_json(200, {"ok": True, "faults": dict(sim.faults)})
        elif parsed.path == "/sim/tick":
            tick = sim.advance(float(body.get("dt_sec") or 1.0), int(body.get("steps") or 1))
            self._write_json(200, {"ok": True, "tick": tick})
        else:
            self._write_json(404, {"message": "not found"})

    def log_message(self, format: str, *args: Any) -> None:
        return


class MockDarwinPmproxyServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True

    def __init__(
        self,
        scenario: str = "patched_72_arm64",
        bind: str = "127.0.0.1",
        port: int = 0,
        bearer_token: Optional[str] = None,
    ) -> None:
        self.sim = DarwinSimState(scenario=scenario)
        self.sim.required_bearer_token = bearer_token
        super().__init__((bind, port), _MockDarwinHandler)
        self._thread: Optional[threading.Thread] = None

    @property
    def base_url(self) -> str:
        host, port = self.server_address
        return f"http://{host}:{port}"

    def start_in_background(self) -> "MockDarwinPmproxyServer":
        self._thread = threading.Thread(target=self.serve_forever, daemon=True)
        self._thread.start()
        return self

    def stop(self) -> None:
        self.shutdown()
        self.server_close()

    def __enter__(self) -> "MockDarwinPmproxyServer":
        return self.start_in_background()

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.stop()
