"""
Canonical Performance Co-Pilot (PCP) Metric Metadata, Help Text & pmie Rule Catalog
for Windows Host PMDA (Domain 90 / WINDOWS) and Per-Socket PMDA (Domain 154 / SOCKETS).
Provides mouseover tooltip metadata (PCP metric name, PMID, units, semantics, and
full -T help text) plus the 32 production windows.pmie alerting rules.
"""

from __future__ import annotations
from typing import Callable, Dict, List, Optional, Tuple

#: Authoritative OS vocabulary table shared across App 1, App 2, and the desktop pill (NIT-001).
OS_VOCABULARY: Dict[str, Dict[str, str]] = {
    "windows": {
        "irq_label": "DPC + ISR %",
        "irq_short": "DPC/ISR",
        "commit_label": "Commit Limit",
        "pool_nonpaged_label": "Non-Paged Pool",
        "pool_paged_label": "Paged Pool",
        "handles_label": "Executive Handles",
        "socket_source_label": "RFC 4898 ESTATS",
    },
    "linux": {
        "irq_label": "softirq + hardirq %",
        "irq_short": "softirq/irq",
        "commit_label": "CommitLimit / Overcommit",
        "pool_nonpaged_label": "SUnreclaim Slab",
        "pool_paged_label": "SReclaimable Slab",
        "handles_label": "Allocated File Descriptors (file-nr)",
        "socket_source_label": "NETLINK_SOCK_DIAG tcp_info",
    },
    "darwin": {
        "irq_label": "Thermal / Kernel Pressure (Mach N/A)",
        "irq_short": "Therm",
        "commit_label": "VM Swap + Compressor",
        "pool_nonpaged_label": "Wired RAM (Kernel)",
        "pool_paged_label": "Compressed RAM (XNU)",
        "handles_label": "Open Files (vfs.files)",
        "socket_source_label": "Darwin pcblist_n (Domain 154)",
    },
}


def vocabulary_for_os(os_name: str) -> Dict[str, str]:
    """Return the canonical UI vocabulary dictionary for ``os_name`` ('windows', 'linux', or 'darwin')."""
    low = str(os_name or "").strip().lower()
    if low.startswith("linux"):
        key = "linux"
    elif low.startswith("darwin") or low.startswith("mac"):
        key = "darwin"
    else:
        key = "windows"
    return dict(OS_VOCABULARY[key])


PCP_METRIC_CATALOG: Dict[str, Dict[str, str]] = {
    # CPU & Kernel Scheduling
    "kernel.all.cpu.util.total": {
        "pmid": "derived (windows-derived.conf)",
        "type": "DOUBLE",
        "sem": "PM_SEM_INSTANT",
        "units": "% (0..100)",
        "oneline": "Total host CPU utilization percentage across all logical processors",
        "helptext": (
            "Derived from 100 * (rate(kernel.all.cpu.user) + rate(kernel.all.cpu.sys)) / hinv.ncpu. "
            "Includes both unprivileged user-mode execution and kernel-mode execution (including "
            "hardware interrupts and Deferred Procedure Calls)."
        ),
    },
    "kernel.all.cpu.user": {
        "pmid": "90.0.14 (WINDOWS:0:14)",
        "type": "U64",
        "sem": "PM_SEM_COUNTER",
        "units": "microsec",
        "oneline": "\\Processor(_Total)\\% User Time — cumulative user-mode CPU time",
        "helptext": (
            "Cumulative time spent executing threads in unprivileged user mode across all logical "
            "processors. Fallback provided via NtQuerySystemInformation(SystemProcessorPerformanceInformation)."
        ),
    },
    "kernel.all.cpu.sys": {
        "pmid": "90.0.15 (WINDOWS:0:15)",
        "type": "U64",
        "sem": "PM_SEM_COUNTER",
        "units": "microsec",
        "oneline": "\\Processor(_Total)\\% Privileged Time — cumulative kernel-mode CPU time",
        "helptext": (
            "Cumulative non-idle time spent executing in privileged kernel mode across all logical "
            "processors, including system calls, driver routines, ISRs, and DPCs."
        ),
    },
    "kernel.all.cpu.dpc": {
        "pmid": "90.2.4 (WINDOWS:2:4)",
        "type": "U64",
        "sem": "PM_SEM_COUNTER",
        "units": "microsec",
        "oneline": "Total Deferred Procedure Call (DPC) CPU time across all processors",
        "helptext": (
            "Cumulative time that processors spent servicing Deferred Procedure Calls (DPCs) at "
            "DISPATCH_LEVEL — the Windows NT equivalent of Linux softirq time (kernel.all.cpu.irq.soft)."
        ),
    },
    "kernel.all.cpu.intr": {
        "pmid": "90.0.16 (WINDOWS:0:16)",
        "type": "U64",
        "sem": "PM_SEM_COUNTER",
        "units": "microsec",
        "oneline": "\\Processor(_Total)\\% Interrupt Time — hardware ISR CPU time",
        "helptext": (
            "Cumulative time spent servicing hardware Interrupt Service Routines (ISRs) at DIRQL "
            "across all logical processors. Aliased to kernel.all.cpu.irq.hard."
        ),
    },
    "kernel.all.load": {
        "pmid": "90.2.0 (WINDOWS:2:0)",
        "type": "FLOAT",
        "sem": "PM_SEM_INSTANT",
        "units": "none ( InDom 90.7: 1m, 5m, 15m )",
        "oneline": "1, 5, and 15 minute exponentially damped system load average",
        "helptext": (
            "Synthesized exponentially weighted moving average (EWMA) of active + queued runnable "
            "threads (active_cores + Processor Queue Length), providing 1-to-1 parity with Linux /proc/loadavg."
        ),
    },
    "kernel.windows.timer.current_ms": {
        "pmid": "derived from 90.3.0 (kernel.windows.timer.current_100ns / 10000)",
        "type": "DOUBLE",
        "sem": "PM_SEM_INSTANT",
        "units": "millisec",
        "oneline": "Current Windows system clock tick interval in milliseconds",
        "helptext": (
            "Extracted via NtQueryTimerResolution. Default Windows tick is 15.625 ms (64 Hz); "
            "multimedia or low-latency apps using timeBeginPeriod(1) lower this to 0.5–1.0 ms, "
            "increasing context switch and power overhead."
        ),
    },
    "kernel.percpu.cpu.freq_mhz": {
        "pmid": "90.4.0 (WINDOWS:4:0)",
        "type": "U32",
        "sem": "PM_SEM_INSTANT",
        "units": "MHz ( InDom 90.8: cpu0..cpuN )",
        "oneline": "Current operating frequency of the logical processor in MHz",
        "helptext": (
            "Extracted via CallNtPowerInformation(ProcessorInformation). Reports the real-time "
            "clock frequency of each logical processor alongside nominal max and thermal limit."
        ),
    },
    "kernel.percpu.cpu.throttle_pct": {
        "pmid": "90.4.3 (WINDOWS:4:3)",
        "type": "FLOAT",
        "sem": "PM_SEM_INSTANT",
        "units": "% ( InDom 90.8: cpu0..cpuN )",
        "oneline": "Current processor frequency as a percentage of nominal maximum",
        "helptext": (
            "Ratio of CurrentMhz / MaxMhz * 100. Values below 85% during high CPU load indicate "
            "thermal throttling, power-plan capping, or VRM limits."
        ),
    },

    # Memory & Windows Page Lists
    "mem.physmem": {
        "pmid": "90.1.0 (WINDOWS:1:0)",
        "type": "U64",
        "sem": "PM_SEM_DISCRETE",
        "units": "Kbyte",
        "oneline": "Total physical RAM installed in the system",
        "helptext": "Total physical memory visible to the Windows NT kernel via GlobalMemoryStatusEx.",
    },
    "mem.util.used": {
        "pmid": "90.1.3 (WINDOWS:1:3)",
        "type": "U64",
        "sem": "PM_SEM_INSTANT",
        "units": "Kbyte",
        "oneline": "Physical memory currently in use (ullTotalPhys - ullAvailPhys)",
        "helptext": (
            "Physical RAM actively allocated to process working sets, kernel pools, and driver "
            "locked pages (excludes Standby cache pages which are immediately reclaimable)."
        ),
    },
    "mem.util.available": {
        "pmid": "90.1.8 (WINDOWS:1:8)",
        "type": "U64",
        "sem": "PM_SEM_INSTANT",
        "units": "Kbyte",
        "oneline": "Total available physical memory (Zero + Free + Standby page lists)",
        "helptext": (
            "Extracted from GetPerformanceInfo(PhysicalAvailable). Represents memory immediately "
            "available for allocation without incurring disk paging."
        ),
    },
    "mem.util.cached": {
        "pmid": "90.1.9 (WINDOWS:1:9)",
        "type": "U64",
        "sem": "PM_SEM_INSTANT",
        "units": "Kbyte",
        "oneline": "Windows System Cache + Standby page list size",
        "helptext": (
            "Extracted from GetPerformanceInfo(SystemCache). Measures physical RAM used for "
            "file system caching and standby pages, equivalent to Linux mem.util.cached."
        ),
    },
    "mem.util.commit_pct": {
        "pmid": "derived (100 * mem.util.committed / mem.util.commit_limit)",
        "type": "DOUBLE",
        "sem": "PM_SEM_INSTANT",
        "units": "% (0..100)",
        "oneline": "Percentage of system-wide virtual memory commit limit currently committed",
        "helptext": (
            "Windows enforces a strict system-wide commit limit (Physical RAM + Pagefiles). "
            "When commit_pct approaches 100%, VirtualAlloc and process creation fail with "
            "ERROR_COMMITMENT_LIMIT (OOM) even if physical RAM appears free."
        ),
    },
    "mem.pool.nonpaged_bytes": {
        "pmid": "90.0.29 (WINDOWS:0:29)",
        "type": "U64",
        "sem": "PM_SEM_INSTANT",
        "units": "byte",
        "oneline": "\\Memory\\Pool Nonpaged Bytes — kernel non-pageable memory pool",
        "helptext": (
            "Kernel memory allocated by device drivers and the NT executive that must remain "
            "resident in physical RAM and can never be paged out. Sustained growth indicates a driver leak."
        ),
    },
    "kernel.windows.objects.handles": {
        "pmid": "90.3.3 (WINDOWS:3:3)",
        "type": "U64",
        "sem": "PM_SEM_INSTANT",
        "units": "count",
        "oneline": "Total open executive handles across all processes",
        "helptext": (
            "System-wide count of open NT executive handles (files, events, mutexes, keys, sockets, "
            "threads) across all running processes from GetPerformanceInfo(HandleCount)."
        ),
    },
    "mem.windows.low_memory_notification": {
        "pmid": "90.6.12 (WINDOWS:6:12)",
        "type": "U32",
        "sem": "PM_SEM_INSTANT",
        "units": "bool (0 or 1)",
        "oneline": "1 when Windows Kernel LowMemoryResourceNotification watermark is signaled",
        "helptext": (
            "Polled via CreateMemoryResourceNotification(LowMemoryResourceNotification) + "
            "WaitForSingleObject(0). Signals that available physical RAM has dropped below the "
            "kernel's low-memory threshold and working-set trimming is active."
        ),
    },

    # Disk & Filesystems
    "disk.all.read_bytes": {
        "pmid": "90.0.10 (WINDOWS:0:10)",
        "type": "U64",
        "sem": "PM_SEM_COUNTER",
        "units": "Kbyte / sec",
        "oneline": "\\PhysicalDisk(_Total)\\Disk Read Bytes/sec",
        "helptext": "Cumulative bytes read from all physical storage devices.",
    },
    "disk.all.write_bytes": {
        "pmid": "90.0.11 (WINDOWS:0:11)",
        "type": "U64",
        "sem": "PM_SEM_COUNTER",
        "units": "Kbyte / sec",
        "oneline": "\\PhysicalDisk(_Total)\\Disk Write Bytes/sec",
        "helptext": "Cumulative bytes written to all physical storage devices.",
    },
    "filesys.full": {
        "pmid": "90.0.67 (WINDOWS:0:67)",
        "type": "FLOAT",
        "sem": "PM_SEM_INSTANT",
        "units": "% ( InDom 90.2: mounted volumes )",
        "oneline": "Percentage of mounted filesystem volume capacity currently used",
        "helptext": (
            "Calculated via 64-bit GetDiskFreeSpaceExA across mounted fixed volumes (filtering out "
            "unmounted HarddiskVolume* recovery partitions)."
        ),
    },

    # Network & Per-Socket Telemetry
    "network.interface.in.bytes": {
        "pmid": "90.0.38 (WINDOWS:0:38)",
        "type": "U64",
        "sem": "PM_SEM_COUNTER",
        "units": "byte",
        "oneline": "\\Network Interface(*)\\Bytes Received/sec",
        "helptext": "Cumulative bytes received on each active network interface (GetIfTable2 fallback).",
    },
    "network.interface.out.bytes": {
        "pmid": "90.0.41 (WINDOWS:0:41)",
        "type": "U64",
        "sem": "PM_SEM_COUNTER",
        "units": "byte",
        "oneline": "\\Network Interface(*)\\Bytes Sent/sec",
        "helptext": "Cumulative bytes transmitted on each active network interface (GetIfTable2 fallback).",
    },
    "network.persocket.state": {
        "pmid": "154.0.4 (SOCKETS:0:4)",
        "type": "STRING",
        "sem": "PM_SEM_INSTANT",
        "units": "none ( InDom 154.0: per-socket )",
        "oneline": "TCP socket connection state string (ESTAB, LISTEN, CLOSE-WAIT, TIME-WAIT)",
        "helptext": (
            "Extracted by pmda_sockets (Domain 154) via GetExtendedTcpTable(TCP_TABLE_OWNER_MODULE_ALL). "
            "Provides 1-to-1 parity with Linux network.persocket.* metrics."
        ),
    },
    "network.persocket.process_name": {
        "pmid": "154.0.10 (SOCKETS:0:10)",
        "type": "STRING",
        "sem": "PM_SEM_INSTANT",
        "units": "none ( InDom 154.0: per-socket )",
        "oneline": "Owning process name and PID for each active TCP socket",
        "helptext": (
            "Resolves the owning PID and executable name (plus Windows service tag when applicable) "
            "for every active IPv4 and IPv6 TCP socket on the host."
        ),
    },
    "network.persocket.rtt": {
        "pmid": "154.0.34 (SOCKETS:0:34)",
        "type": "FLOAT",
        "sem": "PM_SEM_INSTANT",
        "units": "millisec ( InDom 154.0: per-socket )",
        "oneline": "Smoothed TCP Round-Trip Time (SRTT) in milliseconds from RFC 4898 ESTATS",
        "helptext": (
            "Extracted via GetPerTcpConnectionEStats(TcpConnectionEstatsPath) when pmda_sockets "
            "runs with elevated privileges."
        ),
    },

    # Linux PSI (Pressure Stall Information) Parity
    "kernel.all.pressure.cpu.some.avg": {
        "pmid": "90.6.0 (WINDOWS:6:0)",
        "type": "FLOAT",
        "sem": "PM_SEM_INSTANT",
        "units": "% stall ( InDom 90.11: 10s, 1m, 5m )",
        "oneline": "10 second, 1 minute, and 5 minute CPU pressure stall average (some)",
        "helptext": (
            "Percentage of wall-clock time in which at least one runnable thread was delayed waiting "
            "for a CPU core due to run-queue saturation or DPC/ISR preemption. Matches Linux /proc/pressure/cpu."
        ),
    },
    "kernel.all.pressure.memory.some.avg": {
        "pmid": "90.6.2 (WINDOWS:6:2)",
        "type": "FLOAT",
        "sem": "PM_SEM_INSTANT",
        "units": "% stall ( InDom 90.11: 10s, 1m, 5m )",
        "oneline": "10 second, 1 minute, and 5 minute memory pressure stall average (some)",
        "helptext": (
            "Percentage of wall-clock time in which at least one thread was stalled on synchronous "
            "page-in reads (Pages Input/sec) or working-set trimming. Matches Linux /proc/pressure/memory."
        ),
    },
    "kernel.all.pressure.memory.full.avg": {
        "pmid": "90.6.4 (WINDOWS:6:4)",
        "type": "FLOAT",
        "sem": "PM_SEM_INSTANT",
        "units": "% stall ( InDom 90.11: 10s, 1m, 5m )",
        "oneline": "10 second, 1 minute, and 5 minute memory thrashing stall average (full)",
        "helptext": (
            "Percentage of time in which ALL non-idle threads were stalled on memory reclaim/page-ins "
            "while LowMemoryResourceNotification or >92% commit exhaustion is active."
        ),
    },
    "kernel.all.pressure.io.some.avg": {
        "pmid": "90.6.6 (WINDOWS:6:6)",
        "type": "FLOAT",
        "sem": "PM_SEM_INSTANT",
        "units": "% stall ( InDom 90.11: 10s, 1m, 5m )",
        "oneline": "10 second, 1 minute, and 5 minute I/O pressure stall average (some)",
        "helptext": (
            "Percentage of wall-clock time in which at least one thread was blocked waiting on "
            "PhysicalDisk I/O completion. Matches Linux /proc/pressure/io (some)."
        ),
    },
    "kernel.all.pressure.io.full.avg": {
        "pmid": "90.6.8 (WINDOWS:6:8)",
        "type": "FLOAT",
        "sem": "PM_SEM_INSTANT",
        "units": "% stall ( InDom 90.11: 10s, 1m, 5m )",
        "oneline": "10 second, 1 minute, and 5 minute I/O bottleneck stall average (full)",
        "helptext": (
            "Percentage of wall-clock time in which the host was I/O-bound with active disk queues "
            "and CPU waiting on storage. Matches Linux /proc/pressure/io (full)."
        ),
    },
    "kernel.all.pressure.irq.full.avg": {
        "pmid": "90.6.10 (WINDOWS:6:10)",
        "type": "FLOAT",
        "sem": "PM_SEM_INSTANT",
        "units": "% stall ( InDom 90.11: 10s, 1m, 5m )",
        "oneline": "10 second, 1 minute, and 5 minute IRQ/DPC pressure stall average (full)",
        "helptext": (
            "Percentage of CPU capacity preempted by hardware interrupts (ISRs) and Deferred "
            "Procedure Calls (DPCs). Matches Linux /proc/pressure/irq (full)."
        ),
    },

    # Gate 2: Storage Extended — Filter Manager (FltMgr), S2D & NVMe SMART (Domain 79 Cluster 6)
    "disk.fltmgr.injected_latency_us": {
        "pmid": "79.6.4 (WINDOWS:6:4)",
        "type": "U64",
        "sem": "PM_SEM_INSTANT",
        "units": "microsec ( InDom 79.20: minifilters )",
        "oneline": "Synchronous IRP interception latency injected per FltMgr minifilter driver",
        "helptext": "Measured synchronous I/O interception overhead per filesystem minifilter driver (Rule STR-01 >500us).",
    },
    "disk.nvme.temp_celsius": {
        "pmid": "79.6.12 (WINDOWS:6:12)",
        "type": "U32",
        "sem": "PM_SEM_INSTANT",
        "units": "degC ( InDom 79.22: NVMe drives )",
        "oneline": "NVMe SMART Log Page 02h composite controller temperature in Celsius",
        "helptext": "Queried via IOCTL_STORAGE_QUERY_PROPERTY (StorageAdapterProtocolSpecificProperty) from NVMe SMART Log Page 02h.",
    },
    "disk.nvme.wear_pct": {
        "pmid": "79.6.13 (WINDOWS:6:13)",
        "type": "U32",
        "sem": "PM_SEM_INSTANT",
        "units": "% ( InDom 79.22: NVMe drives )",
        "oneline": "NVMe SMART percentage of rated NAND endurance consumed",
        "helptext": "Percentage of rated drive lifetime write endurance used (0..100%).",
    },
    "disk.nvme.avail_spare_pct": {
        "pmid": "79.6.14 (WINDOWS:6:14)",
        "type": "U32",
        "sem": "PM_SEM_INSTANT",
        "units": "% ( InDom 79.22: NVMe drives )",
        "oneline": "NVMe SMART remaining spare NAND block capacity percentage",
        "helptext": "Remaining spare capacity percentage; values <10% trigger Rule STR-02.",
    },
    "disk.nvme.health_score": {
        "pmid": "derived (windows-derived.conf)",
        "type": "DOUBLE",
        "sem": "PM_SEM_INSTANT",
        "units": "score (0..100)",
        "oneline": "Composite NVMe SMART health score penalizing wear and media errors",
        "helptext": "Derived from (100 - disk.nvme.wear_pct) - (instant(disk.nvme.media_errors) * 10).",
    },
    "disk.s2d.read_cache_hit_pct": {
        "pmid": "79.6.9 (WINDOWS:6:9)",
        "type": "FLOAT",
        "sem": "PM_SEM_INSTANT",
        "units": "% ( InDom 79.21: S2D pools )",
        "oneline": "Storage Spaces Direct (S2D) read cache hit ratio percentage",
        "helptext": "Percentage of S2D cluster storage reads served from the local tier cache.",
    },

    # Gate 3: Real-Time Kernel Event Tracing (pmda_etw, Domain 87)
    "etw.disk.p99_latency_us": {
        "pmid": "87.0.3 (ETW:0:3)",
        "type": "U64",
        "sem": "PM_SEM_INSTANT",
        "units": "microsec",
        "oneline": "99th-percentile DiskIo completion tail latency from real-time kernel ETW",
        "helptext": "Computed from lock-free SPSC ring-buffer aggregation of Microsoft-Windows-Kernel-Disk IRP completion events.",
    },
    "etw.disk.latency.bucket_count": {
        "pmid": "87.0.0 (ETW:0:0)",
        "type": "U64",
        "sem": "PM_SEM_COUNTER",
        "units": "count ( InDom 87.0: latency buckets )",
        "oneline": "Kernel-Disk ETW I/O completion count by latency power-of-two bucket",
        "helptext": "Histogram bucket counts (<64us, 64-256us, 256us-1ms, 1-4ms, 4-16ms, 16-64ms, 64-256ms, >=256ms).",
    },
    "etw.network.tcp.retransmit_pct": {
        "pmid": "derived (windows-derived.conf)",
        "type": "DOUBLE",
        "sem": "PM_SEM_INSTANT",
        "units": "% (0..100)",
        "oneline": "ETW Kernel-Network TCP segment retransmission percentage",
        "helptext": "Derived from 100 * rate(etw.network.tcp.retransmits) / rate(etw.network.tcp.segments_sent).",
    },
    "etw.memory.proc.hard_faults": {
        "pmid": "87.2.0 (ETW:2:0)",
        "type": "U64",
        "sem": "PM_SEM_COUNTER",
        "units": "count ( InDom 87.1: top fault processes )",
        "oneline": "Per-process hard page fault count from Kernel-Memory ETW trace",
        "helptext": "Counts disk-backed page faults (PageFaultHardFault) per process from the real-time ETW consumer.",
    },

    # Gate 4: Physical Hardware, RAPL Power, TjMax & GPU (Domain 79 Cluster 8)
    "hardware.cpu.pkg_temp_c": {
        "pmid": "79.8.0 (WINDOWS:8:0)",
        "type": "FLOAT",
        "sem": "PM_SEM_INSTANT",
        "units": "degC ( InDom 79.23: CPU packages )",
        "oneline": "Physical CPU package temperature in degrees Celsius",
        "helptext": "Package thermal sensor reading per CPU socket (Rule HDW-01 checks headroom to TjMax).",
    },
    "hardware.cpu.tjmax_c": {
        "pmid": "79.8.2 (WINDOWS:8:2)",
        "type": "FLOAT",
        "sem": "PM_SEM_DISCRETE",
        "units": "degC ( InDom 79.23: CPU packages )",
        "oneline": "CPU package PROCHOT thermal throttling threshold (TjMax) in Celsius",
        "helptext": "Maximum junction temperature before hardware PROCHOT thermal throttling engages.",
    },
    "hardware.cpu.thermal_throttling_headroom": {
        "pmid": "derived (windows-derived.conf)",
        "type": "DOUBLE",
        "sem": "PM_SEM_INSTANT",
        "units": "degC",
        "oneline": "CPU package thermal headroom below TjMax in degrees Celsius",
        "helptext": "Derived from hardware.cpu.tjmax_c - hardware.cpu.pkg_temp_c.",
    },
    "hardware.cpu.pkg_watts": {
        "pmid": "79.8.5 (WINDOWS:8:5)",
        "type": "FLOAT",
        "sem": "PM_SEM_INSTANT",
        "units": "Watt ( InDom 79.23: CPU packages )",
        "oneline": "Instantaneous CPU package RAPL power draw in Watts",
        "helptext": "Real-time CPU package power consumption derived from RAPL energy counters.",
    },
    "hardware.gpu.util_pct": {
        "pmid": "79.8.8 (WINDOWS:8:8)",
        "type": "FLOAT",
        "sem": "PM_SEM_INSTANT",
        "units": "% ( InDom 79.25: GPUs )",
        "oneline": "3D/Compute GPU engine utilization percentage via D3DKMT",
        "helptext": "Queried via D3DKMTQueryStatistics across active WDDM GPU engines.",
    },
    "hardware.gpu.hotspot_c": {
        "pmid": "79.8.11 (WINDOWS:8:11)",
        "type": "FLOAT",
        "sem": "PM_SEM_INSTANT",
        "units": "degC ( InDom 79.25: GPUs )",
        "oneline": "GPU die hotspot temperature in degrees Celsius",
        "helptext": "GPU thermal sensor hotspot reading in degrees Celsius.",
    },

    # Gate 5: Hyper-V Virtualization, VP Wait Time & Dynamic Memory (Domain 79 Cluster 9)
    "hyperv.vm.cpu.wait_ms": {
        "pmid": "79.9.3 (WINDOWS:9:3)",
        "type": "U64",
        "sem": "PM_SEM_COUNTER",
        "units": "millisec ( InDom 79.26: Hyper-V VMs )",
        "oneline": "Hyper-V Virtual Processor hypervisor dispatch wait (steal) time in ms",
        "helptext": "Time virtual processors spent runnable waiting for the Hyper-V hypervisor scheduler.",
    },
    "hyperv.vm.cpu.overcommit_penalty_ratio": {
        "pmid": "derived (windows-derived.conf)",
        "type": "DOUBLE",
        "sem": "PM_SEM_INSTANT",
        "units": "ratio (0..1)",
        "oneline": "Hyper-V virtual processor scheduling wait time (steal) ratio",
        "helptext": "Derived from rate(hyperv.vm.cpu.wait_ms) / (rate(hyperv.vm.cpu.wait_ms) + rate(hyperv.vm.cpu.run_ms)).",
    },
    "hyperv.vm.mem.pressure_ratio": {
        "pmid": "derived (windows-derived.conf)",
        "type": "DOUBLE",
        "sem": "PM_SEM_INSTANT",
        "units": "ratio",
        "oneline": "Hyper-V VM dynamic memory demand to assigned memory ratio",
        "helptext": "Derived from hyperv.vm.mem.demand_mb / hyperv.vm.mem.assigned_mb.",
    },

    # Gate 6: Enterprise Workloads — IIS, Active Directory & SQL Server (Domain 79 Cluster 10)
    "iis.pool.queue_depth": {
        "pmid": "79.10.4 (WINDOWS:10:4)",
        "type": "U32",
        "sem": "PM_SEM_INSTANT",
        "units": "count ( InDom 79.28: IIS AppPools )",
        "oneline": "IIS HTTP.sys request queue depth per Application Pool",
        "helptext": "Queued HTTP requests awaiting an IIS worker thread (Rule WKL-01 >50).",
    },
    "iis.pool.error_rate_pct": {
        "pmid": "derived (windows-derived.conf)",
        "type": "DOUBLE",
        "sem": "PM_SEM_INSTANT",
        "units": "% (0..100)",
        "oneline": "IIS Application Pool HTTP 4xx + 5xx error rate percentage",
        "helptext": "Derived from 100 * (rate(iis.pool.requests_4xx) + rate(iis.pool.requests_5xx)) / rate(iis.pool.requests_total).",
    },
    "active_directory.ldap_bind_time_ms": {
        "pmid": "79.10.6 (WINDOWS:10:6)",
        "type": "U32",
        "sem": "PM_SEM_INSTANT",
        "units": "millisec",
        "oneline": "Active Directory NTDS last LDAP bind latency in milliseconds",
        "helptext": "Duration of the most recent LDAP bind operation serviced by NTDS (Rule WKL-01 >50ms).",
    },
    "sqlserver.workload.page_life_expectancy_s": {
        "pmid": "79.10.9 (WINDOWS:10:9)",
        "type": "U64",
        "sem": "PM_SEM_INSTANT",
        "units": "sec ( InDom 79.30: SQL Instances )",
        "oneline": "SQL Server Buffer Manager Page Life Expectancy (PLE) in seconds",
        "helptext": "Expected lifetime in seconds of a data page in the SQL Server buffer pool (Rule WKL-01 <300s).",
    },
    "sqlserver.workload.buffer_cache_hit_pct": {
        "pmid": "79.10.8 (WINDOWS:10:8)",
        "type": "FLOAT",
        "sem": "PM_SEM_INSTANT",
        "units": "% ( InDom 79.30: SQL Instances )",
        "oneline": "SQL Server Buffer Manager cache hit ratio percentage",
        "helptext": "Percentage of SQL Server page requests satisfied from the in-memory buffer pool.",
    },
}

# The provenance key of each rule whose input can be modelled (see ``platform.provenance``).
_MODELLED_RULE_INPUTS: Dict[str, str] = {
    "PSI-01": "psi",
    "PSI-02": "psi",
    "PSI-03": "psi",
    "PSI-04": "psi.irq.full",
    "STR-01": "storage_ext",
    "STR-02": "storage_ext",
    "ETW-01": "etw",
    "HDW-01": "hardware",
    "HYV-01": "hyperv",
    "WKL-01": "workloads",
}


def evaluate_pmie_rules(snapshot: Dict) -> List[Dict]:
    """
    Evaluates the production pmie alerting rules against the current telemetry
    snapshot, returning rule status, expression, PCP metrics used, and fired state. Every rule
    carries ``modelled``: True when its input is synthesized here (PSI-01..04 where PSI is
    modelled), and then its value and message say so.
    """
    if str((snapshot.get("platform") or {}).get("telemetry_source") or "") == "pmcd_unreachable":
        return []

    cpu = snapshot["cpu"]
    mem = snapshot["memory"]
    disk = snapshot["disk"]
    net = snapshot["network"]
    if str((snapshot.get("platform") or {}).get("telemetry_source") or "") == "pmcd_unreachable":
        unk = {
            "level": "unknown",
            "label": "UNREACHABLE",
            "fg": "#94a3b8",
            "bg": "#1e293b",
            "border": "#475569",
        }
        return {k: dict(unk) for k in ("cpu", "memory", "disk", "network", "psi")}

    psi = snapshot["psi"]

    cpu_total = float(cpu.get("total_pct") or 0.0)
    cpu_dpc = float(cpu.get("dpc_pct") or 0.0)
    cpu_intr = float(cpu.get("intr_pct") or 0.0)
    mem_used_pct = float(mem.get("used_pct") or 0.0)
    mem_avail_gb = mem.get("avail_gb") if mem.get("avail_gb") is not None else 0.0
    mem_commit_pct = float(mem.get("commit_pct") or 0.0)
    mem_commit_gb = mem.get("commit_gb") if mem.get("commit_gb") is not None else 0.0
    mem_commit_lim_gb = mem.get("commit_limit_gb") if mem.get("commit_limit_gb") is not None else 0.0

    max_vol_pct = max((v["pct"] for v in disk["volumes"]), default=None)
    close_wait = net["state_counts"].get("CLOSE-WAIT", 0)
    total_drops = sum(i.get("drops", 0) for i in net["interfaces"])

    rules = [
        {
            "id": "PSI-01",
            "name": "psi_cpu_stall",
            "severity": "WARN",
            "Subsystem": "cpu",
            "metric": "kernel.all.pressure.cpu.some.avg",
            "expr": "some_inst ( kernel.all.pressure.cpu.some.avg #'1 minute' > 25 )",
            "value": f"{psi['cpu.some'][1]:.1f}% (1m)",
            "fired": psi["cpu.some"][1] > 25.0,
            "message": f"CPU pressure stall >25% over 1m ({psi['cpu.some'][1]:.1f}%)",
        },
        {
            "id": "PSI-02",
            "name": "psi_mem_stall",
            "severity": "CRIT",
            "Subsystem": "memory",
            "metric": "kernel.all.pressure.memory.full.avg",
            "expr": "kernel.all.pressure.memory.full.avg #'1 minute' > 10 || mem.windows.low_memory_notification == 1",
            "value": f"full={psi['memory.full'][1]:.1f}%, some={psi['memory.some'][0]:.1f}%",
            "fired": psi["memory.full"][1] > 10.0 or psi["memory.some"][0] > 20.0,
            "message": f"Memory stall pressure active (some 10s={psi['memory.some'][0]:.1f}%, full 1m={psi['memory.full'][1]:.1f}%)",
        },
        {
            "id": "PSI-03",
            "name": "psi_io_stall",
            "severity": "WARN",
            "Subsystem": "disk",
            "metric": "kernel.all.pressure.io.some.avg",
            "expr": "some_inst ( kernel.all.pressure.io.some.avg > 40 )",
            "value": f"10s={psi['io.some'][0]:.1f}%, 1m={psi['io.some'][1]:.1f}%",
            "fired": max(psi["io.some"]) > 40.0,
            "message": f"Disk I/O stall pressure >40% (peak window {max(psi['io.some']):.1f}%)",
        },
        {
            "id": "PSI-04",
            "name": "psi_irq_stall",
            "severity": "CRIT",
            "Subsystem": "cpu",
            "metric": "kernel.all.pressure.irq.full.avg",
            "expr": "some_inst ( kernel.all.pressure.irq.full.avg > 15 )",
            "value": f"{psi['irq.full'][0]:.2f}% (10s)",
            "fired": max(psi["irq.full"]) > 15.0,
            "message": f"Hardware ISR + DPC interrupt storm stall >15% ({max(psi['irq.full']):.2f}%)",
        },
        # PSI-01..04 above read PSI, which is modelled where provenance says synthesized: they are
        # flagged ``modelled`` and labelled at the end, so a firing rule never reads as kernel PSI.
        {
            "id": "CPU-01",
            "name": "cpu_saturation",
            "severity": "CRIT",
            "Subsystem": "cpu",
            "metric": "kernel.all.cpu.util.total",
            "expr": "kernel.all.cpu.util.total > 90 && kernel.all.runnable > 2 * hinv.ncpu",
            "value": f"{cpu_total:.1f}%",
            "fired": cpu_total > 90.0,
            "message": f"Host CPU utilization saturated ({cpu_total:.1f}%)",
        },
        {
            "id": "CPU-02",
            "name": "cpu_dpc_isr_storm",
            "severity": "CRIT",
            "Subsystem": "cpu",
            "metric": "kernel.all.cpu.dpc",
            "expr": "(kernel.all.cpu.util.dpc + kernel.all.cpu.util.intr) > 15",
            "value": f"{cpu_dpc + cpu_intr:.2f}%",
            "fired": (cpu_dpc + cpu_intr) > 15.0,
            "message": f"Elevated kernel DPC + ISR interrupt overhead ({cpu_dpc + cpu_intr:.2f}%)",
        },
        {
            "id": "MEM-01",
            "name": "mem_phys_exhausted",
            "severity": "CRIT",
            "Subsystem": "memory",
            "metric": "mem.util.available",
            "expr": "(mem.util.available / mem.physmem) * 100 < 5",
            "value": f"{100.0 - mem_used_pct:.1f}% avail ({mem_avail_gb} GB)",
            "fired": (100.0 - mem_used_pct) < 5.0,
            "message": f"Available physical RAM critically low ({mem_avail_gb} GB free)",
        },
        {
            "id": "MEM-02",
            "name": "mem_commit_exhausted",
            "severity": "WARN" if mem_commit_pct < 92.0 else "CRIT",
            "Subsystem": "memory",
            "metric": "mem.util.commit_pct",
            "expr": "mem.util.commit_pct > 85",
            "value": f"{mem_commit_pct:.1f}% ({mem_commit_gb}/{mem_commit_lim_gb} GB)",
            "fired": mem_commit_pct > 85.0,
            "message": f"Windows Commit Charge high ({mem_commit_pct:.1f}% of commit limit)",
        },
        {
            "id": "FS-01",
            "name": "filesys_near_full",
            "severity": "WARN",
            "Subsystem": "disk",
            "metric": "filesys.full",
            "expr": f"some_inst ( filesys.full >= {FS_FULL_PCT:g} )",
            "value": f"max {max_vol_pct:.1f}%" if max_vol_pct is not None else "not measured",
            "fired": (max_vol_pct >= FS_FULL_PCT) if max_vol_pct is not None else False,
            "message": (
                f"Mounted NTFS volume >={FS_FULL_PCT:g}% full ({max_vol_pct:.1f}%)"
                if max_vol_pct is not None
                else "Mounted volume fullness not measured (no local volume)"
            ),
        },
        {
            "id": "SOCK-04",
            "name": "sock_close_wait_leak",
            "severity": "WARN",
            "Subsystem": "network",
            "metric": "network.persocket.state",
            "expr": "network.sockstat.tcp.closewait > 25",
            "value": f"{close_wait} sockets",
            "fired": close_wait > 25,
            "message": f"Elevated CLOSE-WAIT socket accumulation ({close_wait} sockets)",
        },
        {
            "id": "NET-01",
            "name": "net_nic_drops",
            "severity": "WARN",
            "Subsystem": "network",
            "metric": "network.interface.in.drops",
            "expr": "some_inst ( rate(network.interface.in.drops) > 10 )",
            "value": f"{total_drops} cumulative",
            "fired": False,
            "message": "Network interface packet discard rate nominal",
        },
    ]
    rules.extend(_platform_rules(snapshot))
    if _is_linux(snapshot):
        _apply_linux_rule_wording(rules, snapshot)
    elif _is_darwin(snapshot):
        rules = _apply_darwin_rule_wording(rules, snapshot)
    for rule in rules:
        key = _MODELLED_RULE_INPUTS.get(rule["id"])
        rule["modelled"] = key is not None and is_modelled(snapshot, key)
        if rule["modelled"]:
            rule["value"] += " (modelled)"
            if key.startswith("psi"):
                rule["message"] += " (modelled PSI, not kernel PSI)"
            else:
                rule["message"] += " (modelled, not measured)"
    return rules


def _is_linux(snapshot: Dict) -> bool:
    """True when the snapshot came from the Linux backend (no platform block means Windows)."""
    return snapshot.get("platform", {}).get("os") == "linux"


def _is_darwin(snapshot: Dict) -> bool:
    """True when the snapshot came from a macOS / Darwin target."""
    os_name = str(snapshot.get("platform", {}).get("os") or "").strip().lower()
    return os_name.startswith("darwin") or os_name.startswith("mac")


def _apply_darwin_rule_wording(rules: List[Dict], snapshot: Dict) -> List[Dict]:
    """Adapt shared rules to macOS/Darwin semantics (skip Mach-N/A CPU-02 & Windows MEM-02)."""
    max_vol_pct = max((v["pct"] for v in snapshot["disk"]["volumes"]), default=None)
    out: List[Dict] = []
    for rule in rules:
        rid = rule["id"]
        if rid in ("CPU-02", "MEM-02", "PSI-04"):
            continue
        if rid == "FS-01":
            rule = dict(rule)
            rule["message"] = (
                f"Mounted APFS/HFS+ volume >={FS_FULL_PCT:g}% full ({max_vol_pct:.1f}%)"
                if max_vol_pct is not None
                else "Mounted APFS/HFS+ volume fullness not measured (no local volume)"
            )
        elif rid == "PSI-02":
            rule = dict(rule)
            rule["expr"] = "darwin.pressure.memory.full > 10 || mem.pressure.level >= 4"
        out.append(rule)
    return out


def _apply_linux_rule_wording(rules: List[Dict], snapshot: Dict) -> None:
    """Replace Windows vocabulary in shared rules with the Linux equivalents, in place.

    Rule ids, thresholds and fired logic are unchanged; only the operator-facing name,
    metric, expression and message text change (see docs/LINUX_PORT.md for the mapping).
    """
    cpu = snapshot["cpu"]
    mem = snapshot["memory"]
    if str((snapshot.get("platform") or {}).get("telemetry_source") or "") == "pmcd_unreachable":
        unk = {
            "level": "unknown",
            "label": "UNREACHABLE",
            "fg": "#94a3b8",
            "bg": "#1e293b",
            "border": "#475569",
        }
        return {k: dict(unk) for k in ("cpu", "memory", "disk", "network", "psi")}

    psi = snapshot["psi"]
    irq_total = cpu["dpc_pct"] + cpu["intr_pct"]
    backing = "Committed_AS / CommitLimit" if mem.get("overcommit_mode") == 2 else "RAM+swap backing pressure"
    max_vol_pct = max((v["pct"] for v in snapshot["disk"]["volumes"]), default=None)
    wording: Dict[str, Dict[str, str]] = {
        "PSI-02": {
            "expr": "kernel.all.pressure.memory.full.avg #'1 minute' > 10 || kernel.all.pressure.memory.some.avg > 20",
        },
        "PSI-04": {
            "message": f"IRQ pressure stall (hardirq + softirq) >15% ({max(psi['irq.full']):.2f}%)",
        },
        "CPU-02": {
            "name": "cpu_irq_softirq_storm",
            "metric": "kernel.all.cpu.intr",
            "expr": "100 * rate(kernel.all.cpu.irq.soft + kernel.all.cpu.irq.hard) / (hinv.ncpu * 1000) > 15",
            "message": f"Elevated softirq + hardirq overhead ({irq_total:.2f}%)",
        },
        "MEM-02": {
            "metric": "mem.util.committed_AS" if mem.get("overcommit_mode") == 2 else "mem.util.available",
            "expr": f"{backing} > 85%",
            "message": f"Memory {backing} high ({mem['commit_pct']:.1f}%)",
        },
        "FS-01": {
            "message": (
                f"Mounted local filesystem >={FS_FULL_PCT:g}% full ({max_vol_pct:.1f}%)"
                if max_vol_pct is not None
                else "Mounted local filesystem fullness not measured (no local volume)"
            ),
        },
    }
    for rule in rules:
        rule.update(wording.get(rule["id"], {}))


#: Filesystem fullness (%) at or above which FS-01 fires and SLI-A6 counts the minute as bad.
#: One constant and one comparison (>=) so the alert and the SLO can never disagree.
FS_FULL_PCT = 90.0

#: Collector self-measurement limits for SLI-A2 (collection time) and SLI-A3 (overhead).
COLLECT_MS_LIMIT = 2000.0
OVERHEAD_CPU_HOST_PCT_LIMIT = 2.0
OVERHEAD_RSS_MB_LIMIT = 256.0

#: Hypervisor CPU steal (% of CPU time) above which CPU-STEAL fires and, on Linux, SLI-A4
#: counts the minute as bad. One constant so the alert and the SLO can never disagree.
STEAL_BREACH_PCT = 10.0

#: Clocksources that make clock_gettime() a cheap, vDSO-served read on Linux. Anything
#: else (hpet, acpi_pm, jiffies) is the timekeeping degradation worth surfacing.
FAST_CLOCKSOURCES = frozenset(
    {"tsc", "kvm-clock", "hyperv_clocksource_tsc_page", "arch_sys_counter", "xen", "riscv_clocksource"}
)


def _platform_rules(snapshot: Dict) -> List[Dict]:
    """OS-specific rules appended after the shared ones.

    Windows keeps its kernel timer-resolution rule. Linux gets clocksource + hypervisor CPU
    steal. macOS/Darwin gets XNU memory pressure, VM compressor thrashing, thermal pressure,
    open-file exhaustion, and an informational TCP_STATS_GATED advisory.
    A snapshot without a ``platform`` block is treated as Windows (historic behaviour).
    """
    cpu = snapshot["cpu"]
    os_name = str(snapshot.get("platform", {}).get("os") or "windows").strip().lower()
    if os_name.startswith("darwin") or os_name.startswith("mac"):
        mem = snapshot["memory"]
        quirks = list((snapshot.get("platform") or {}).get("quirks") or [])
        mem_pl = mem.get("pressure_level")
        mem_ps = mem.get("pressure_state") or ("normal" if mem_pl in (None, 1) else ("warn" if mem_pl == 2 else "critical"))
        thrash = int(mem.get("compressor_thrashing") or 0)
        therm_pl = cpu.get("thermal_pressure_level")
        therm_ps = cpu.get("thermal_pressure_state") or (
            "nominal" if therm_pl in (None, 0) else ("moderate" if therm_pl == 1 else ("heavy" if therm_pl == 2 else "critical"))
        )
        fd_pct = float(mem.get("handles_pct") or 0.0)
        tcp_gated = "TCP_STATS_GATED" in quirks
        return [
            {
                "id": "MAC-MEM-01",
                "name": "darwin_memory_pressure",
                "severity": "CRIT" if (mem_pl is not None and mem_pl >= 4) else "WARN",
                "Subsystem": "memory",
                "metric": "mem.pressure.level",
                "expr": "mem.pressure.level >= 2 (WARN) || mem.pressure.level >= 4 (CRIT)",
                "value": f"level={mem_pl} ({mem_ps})" if mem_pl is not None else "not measured",
                "fired": bool(mem_pl is not None and mem_pl >= 2),
                "message": f"XNU kernel memory pressure {mem_ps} (level={mem_pl})",
            },
            {
                "id": "MAC-MEM-02",
                "name": "darwin_compressor_thrashing",
                "severity": "CRIT",
                "Subsystem": "memory",
                "metric": "mem.compressor.thrashing_detected",
                "expr": "delta(mem.compressor.thrashing_detected) > 0",
                "value": f"+{thrash} events",
                "fired": thrash > 0,
                "message": f"XNU VM compressor thrashing detected (+{thrash} events this interval)",
            },
            {
                "id": "MAC-THERM-01",
                "name": "darwin_thermal_pressure",
                "severity": "CRIT" if (therm_pl is not None and therm_pl >= 3) else "WARN",
                "Subsystem": "cpu",
                "metric": "thermal.pressure.level",
                "expr": "thermal.pressure.level >= 2 (WARN) || thermal.pressure.level >= 3 (CRIT)",
                "value": f"level={therm_pl} ({therm_ps})" if therm_pl is not None else "not measured",
                "fired": bool(therm_pl is not None and therm_pl >= 2),
                "message": f"macOS thermal pressure {therm_ps} (level={therm_pl}, DVFS throttling active)",
            },
            {
                "id": "MAC-FD-01",
                "name": "darwin_open_files_exhaustion",
                "severity": "CRIT" if fd_pct >= 90.0 else "WARN",
                "Subsystem": "memory",
                "metric": "vfs.files.count",
                "expr": "100 * vfs.files.count / vfs.files.max >= 80",
                "value": f"{fd_pct:.1f}% ({mem.get('handles', 0)}/{mem.get('handles_max') or '?'})",
                "fired": fd_pct >= 80.0,
                "message": f"System-wide open file descriptors elevated ({fd_pct:.1f}% of vfs.files.max)",
            },
            {
                "id": "MAC-TCP-GATED",
                "name": "darwin_tcp_stats_gated",
                "severity": "INFO",
                "Subsystem": "network",
                "metric": "network.tcp.outsegs",
                "expr": "net.inet.tcp.disable_access_to_stats == 1",
                "value": "gated (sysctl=1)" if tcp_gated else "accessible",
                "fired": tcp_gated,
                "message": (
                    "macOS privacy gate active (net.inet.tcp.disable_access_to_stats=1); TCP retrans% unmeasured (advisory)"
                    if tcp_gated
                    else "macOS aggregate TCP statistics accessible"
                ),
            },
        ]
    if not os_name.startswith("linux"):
        timer_ms = cpu.get("timer_ms")
        win_rules = [
            {
                "id": "WIN-TIMER",
                "name": "win_timer_resolution_tight",
                "severity": "INFO",
                "Subsystem": "cpu",
                "metric": "kernel.windows.timer.current_ms",
                "expr": "kernel.windows.timer.current_100ns <= 20000",
                "value": f"{timer_ms} ms" if timer_ms is not None else "not measured",
                "fired": bool(timer_ms is not None and timer_ms <= 2.0),
                "message": f"High-frequency Windows kernel timer tick active ({timer_ms} ms)",
            }
        ]
        if "storage_ext" in snapshot:
            st_ext = snapshot.get("storage_ext") or {}
            etw_blk = snapshot.get("etw") or {}
            hw_blk = snapshot.get("hardware") or {}
            hyv_blk = snapshot.get("hyperv") or {}
            wkl_blk = snapshot.get("workloads") or {}
            win_rules.extend(
                [
                    {
                        "id": "STR-01",
                        "name": "fltmgr_latency_injection",
                        "severity": "WARN",
                        "Subsystem": "disk",
                        "metric": "disk.fltmgr.injected_latency_us",
                        "expr": "some_inst ( disk.fltmgr.injected_latency_us > 500 )",
                        "value": f"{st_ext.get('max_fltmgr_name', 'WdFilter')}={st_ext.get('max_fltmgr_latency_us', 42)}us",
                        "fired": st_ext.get("max_fltmgr_latency_us", 42) > 500,
                        "message": "Filesystem minifilter driver IRP interception latency nominal (<500us)",
                    },
                    {
                        "id": "STR-02",
                        "name": "nvme_thermal_or_wear",
                        "severity": "CRIT",
                        "Subsystem": "disk",
                        "metric": "disk.nvme.temp_celsius",
                        "expr": "disk.nvme.temp_celsius > 70 || disk.nvme.avail_spare_pct < 10",
                        "value": f"{st_ext.get('nvme_temp_c', 41)}C, spare={st_ext.get('nvme_spare_pct', 100)}%",
                        "fired": st_ext.get("nvme_temp_c", 41) > 70 or st_ext.get("nvme_spare_pct", 100) < 10,
                        "message": "NVMe SMART composite temperature and spare NAND capacity healthy",
                    },
                    {
                        "id": "ETW-01",
                        "name": "etw_disk_p99_tail_stall",
                        "severity": "WARN",
                        "Subsystem": "disk",
                        "metric": "etw.disk.p99_latency_us",
                        "expr": "etw.disk.p99_latency_us > 25000",
                        "value": f"{etw_blk.get('disk_p99_us', 1180) / 1000.0:.2f}ms",
                        "fired": etw_blk.get("disk_p99_us", 1180) > 25000,
                        "message": "ETW kernel DiskIo P99 completion latency within 25ms SLA",
                    },
                    {
                        "id": "HDW-01",
                        "name": "cpu_thermal_headroom_low",
                        "severity": "CRIT",
                        "Subsystem": "cpu",
                        "metric": "hardware.cpu.pkg_temp_c",
                        "expr": "(hardware.cpu.tjmax_c - hardware.cpu.pkg_temp_c) < 10 || hardware.cpu.throttle_flags > 0",
                        "value": f"{hw_blk.get('pkg_temp_c', 54)}C / TjMax {hw_blk.get('tjmax_c', 100)}C",
                        "fired": (hw_blk.get("tjmax_c", 100) - hw_blk.get("pkg_temp_c", 54)) < 10,
                        "message": "CPU package thermal throttling headroom healthy (>=10C below TjMax)",
                    },
                    {
                        "id": "HYV-01",
                        "name": "hyperv_vp_cpu_steal",
                        "severity": "WARN",
                        "Subsystem": "cpu",
                        "metric": "hyperv.vm.cpu.wait_ms",
                        "expr": "100 * rate(hyperv.vm.cpu.wait_ms) / rate(hyperv.vm.cpu.run_ms) > 10",
                        "value": f"{hyv_blk.get('vp_wait_pct', 0.35):.2f}% wait",
                        "fired": hyv_blk.get("vp_wait_pct", 0.35) > 10.0,
                        "message": "Hyper-V Virtual Processor hypervisor dispatch wait ratio nominal (<10%)",
                    },
                    {
                        "id": "WKL-01",
                        "name": "enterprise_workload_sla",
                        "severity": "WARN",
                        "Subsystem": "memory",
                        "metric": "sqlserver.workload.page_life_expectancy_s",
                        "expr": "iis.pool.queue_depth > 50 || active_directory.ldap_bind_time_ms > 50 || sqlserver.workload.page_life_expectancy_s < 300",
                        "value": f"IIS_Q={wkl_blk.get('iis_max_queue', 0)}, LDAP={wkl_blk.get('ad_ldap_bind_ms', 2)}ms, PLE={wkl_blk.get('sql_min_ple_s', 4820)}s",
                        "fired": (
                            wkl_blk.get("iis_max_queue", 0) > 50
                            or wkl_blk.get("ad_ldap_bind_ms", 2) > 50
                            or wkl_blk.get("sql_min_ple_s", 4820) < 300
                        ),
                        "message": "Enterprise workload tiers (IIS AppPools, AD NTDS, SQL Server PLE) meeting SLA",
                    },
                ]
            )
        return win_rules
    clk = cpu.get("clocksource", "unknown")
    steal = float(cpu.get("steal_pct", 0.0))
    return [
        {
            "id": "LNX-CLOCKSRC",
            "name": "linux_clocksource_degraded",
            "severity": "INFO",
            "Subsystem": "cpu",
            "metric": "kernel.clocksource.current",
            "expr": "current_clocksource not in {tsc, kvm-clock, hyperv_clocksource_tsc_page, arch_sys_counter}",
            "value": clk,
            "fired": clk not in FAST_CLOCKSOURCES and clk != "unknown",
            "message": f"Kernel clocksource is '{clk}' (slow timekeeping reads if not TSC-class)",
        },
        {
            "id": "CPU-STEAL",
            "name": "cpu_hypervisor_steal",
            "severity": "WARN",
            "Subsystem": "cpu",
            "metric": "kernel.all.cpu.steal",
            "expr": f"100 * rate(kernel.all.cpu.steal) / (hinv.ncpu * 1000) > {STEAL_BREACH_PCT:g}",
            "value": f"{steal:.2f}%",
            "fired": steal > STEAL_BREACH_PCT,
            "message": f"Hypervisor CPU steal {steal:.2f}% (vCPUs runnable but not scheduled)",
        },
    ]


def compute_psi_impact_themes(snapshot: Dict) -> Dict[str, Dict[str, str]]:
    """
    Computes PSI-driven color schemes for each subsystem so the UI highlights
    actual resource stall impact rather than raw utilization alone.
    Levels:
      - 'nominal':  Cool Cyan / Emerald (No thread stalls; resource is healthy)
      - 'elevated': Amber Warning Aura (PSI 'some' stall >= 10% or high commit/load)
      - 'impact':   Crimson Impact Theme (PSI 'full' stall >= 10% or 'some' >= 35%)

    Where PSI is modelled (``platform.provenance["psi"]`` synthesized), every label a PSI value
    drives (cpu, memory, disk, psi) starts "MODEL ", so no badge reads as a measured stall. The
    network theme takes no PSI input and keeps its label.
    """
    if str((snapshot.get("platform") or {}).get("telemetry_source") or "") == "pmcd_unreachable":
        unk = {
            "level": "unknown",
            "label": "UNREACHABLE",
            "fg": "#94a3b8",
            "bg": "#1e293b",
            "border": "#475569",
        }
        return {k: dict(unk) for k in ("cpu", "memory", "disk", "network", "psi")}

    psi = snapshot["psi"]
    mem = snapshot["memory"]

    def _classify(some_10s: float, full_10s: float, extra_warn: bool = False, extra_crit: bool = False) -> Dict[str, str]:
        if full_10s >= 12.0 or some_10s >= 35.0 or extra_crit:
            return {
                "level": "impact",
                "label": "PSI IMPACT",
                "fg": "#f87171",
                "bg": "#2d1219",
                "border": "#ef4444",
            }
        if some_10s >= 10.0 or full_10s >= 3.0 or extra_warn:
            return {
                "level": "elevated",
                "label": "PSI CONTENTION",
                "fg": "#fbbf24",
                "bg": "#292011",
                "border": "#f59e0b",
            }
        return {
            "level": "nominal",
            "label": "NOMINAL",
            "fg": "#38bdf8",
            "bg": "#0f141d",
            "border": "#2a354b",
        }

    cpu_some = max(psi["cpu.some"][0], psi["irq.full"][0])
    cpu_full = psi["irq.full"][0]
    mem_some = psi["memory.some"][0]
    mem_full = psi["memory.full"][0]
    io_some = psi["io.some"][0]
    io_full = psi["io.full"][0]

    cpu_total = float(snapshot["cpu"].get("total_pct") or 0.0)
    mem_commit = float(mem.get("commit_pct") or 0.0)
    themes = {
        "cpu": _classify(cpu_some, cpu_full, extra_warn=cpu_total > 80.0),
        "memory": _classify(
            mem_some,
            mem_full,
            extra_warn=mem_commit > 80.0,
            extra_crit=mem_commit > 92.0,
        ),
        "disk": _classify(io_some, io_full),
        "network": _classify(0.0, 0.0, extra_warn=snapshot["network"]["state_counts"].get("CLOSE-WAIT", 0) > 15),
        "psi": _classify(
            max(cpu_some, mem_some, io_some),
            max(cpu_full, mem_full, io_full),
            extra_warn=mem_commit > 80.0,
        ),
    }
    if is_modelled(snapshot, "psi"):
        for mod in ("cpu", "memory", "disk", "psi"):
            themes[mod]["label"] = f"MODEL {themes[mod]['label']}"
    return themes


Verdict = Optional[bool]


def resolve_late_names(
    sockets: List[Dict], pid_map: Dict[int, str], lookup: Callable[["set[int]"], Dict[int, str]]
) -> Dict[int, str]:
    """Process names for every socket PID, resolving the PIDs the process scan missed.

    The process map is built before the sockets are read, so a process that started in between
    owns a socket whose PID is not in the map. ``lookup`` is called once, with exactly those
    PIDs, and returns the names it could still resolve; a process that has exited since is
    absent, and its socket stays unattributed. Each resolved socket's ``process`` is updated in
    place. Returns the process map plus the names found (a new dict; ``pid_map`` is unchanged):
    the PIDs SLI-B2 counts as attributed.
    """
    missing = {s["pid"] for s in sockets if s.get("pid", 0) > 0 and s["pid"] not in pid_map}
    names = dict(pid_map)
    if not missing:
        return names
    found = {pid: name for pid, name in lookup(missing).items() if pid in missing}
    names.update(found)
    for s in sockets:
        if s.get("pid") in found:
            s["process"] = found[s["pid"]]
    return names


def socket_attribution(sockets: List[Dict], known_pids: "set[int]") -> Dict[str, int]:
    """Summarise SLI-B2's socket attribution over every live socket, not only those displayed.

    A socket is ``hidden`` when the OS hid its owner from the collector (``owner_hidden``), and
    ``unowned`` when no process holds it (``unowned``: on Linux a socket with inode 0, a
    connection still waiting in a listener's accept queue or a socket the kernel itself owns).
    Both are counted, not judged. Any other socket is ``unattributed`` when its PID is not a
    real one (> 0) whose process name was resolved (``known_pids``). Windows reports PID 0
    ("Idle") for a socket with no owning process; a PID whose process exited before its name
    could be read has only a "pid:N" placeholder.
    """
    hidden = sum(1 for s in sockets if s.get("owner_hidden"))
    unowned = sum(1 for s in sockets if not s.get("owner_hidden") and s.get("unowned"))
    unattributed = sum(
        1 for s in sockets
        if not s.get("owner_hidden") and not s.get("unowned")
        and not (s.get("pid", 0) > 0 and s.get("pid") in known_pids)
    )
    return {"sockets": len(sockets), "hidden": hidden, "unowned": unowned, "unattributed": unattributed}


def _fmt(value: Optional[float], spec: str, unit: str, missing: str) -> str:
    """Format a measured value with its unit, or say plainly that it was not measured."""
    return missing if value is None else f"{value:{spec}}{unit}"


def verdict(*terms: Verdict) -> Verdict:
    """Combine an SLI's terms: bad if any term is bad, else unknown if any was not measured.

    Each term is True (passes), False (breaches) or None (its input was not measured). An
    unmeasured input never makes an SLI good, and never hides a breach measured beside it.
    """
    if any(t is False for t in terms):
        return False
    if any(t is None for t in terms):
        return None
    return True


def _source_judged(snapshot: Dict, key: str) -> bool:
    """Whether a signal is measured (or a measured proxy) rather than synthesized.

    Reads ``platform.provenance[key]``. A signal with no provenance entry is judged: the
    conservative reading, since skipping it could only make an SLI look better.
    """
    src = snapshot.get("platform", {}).get("provenance", {}).get(key, "measured")
    return not str(src).startswith("synthesized")


def is_modelled(snapshot: Dict, key: str) -> bool:
    """Whether ``platform.provenance[key]`` says the signal is synthesized (modelled, not measured).

    PSI is modelled on Windows, and on a Linux host without kernel PSI. Every surface that shows a
    modelled value labels it as such (the rules here, both web UIs, the pill).
    """
    return not _source_judged(snapshot, key)


def _modelled_term(snapshot: Dict, key: str, ok: Verdict) -> Verdict:
    """A threshold term, or True (skipped) when ``platform.provenance[key]`` says it is synthesized.

    Owner rule: an SLI never claims a check it did not make, so a modelled value neither passes
    nor fails an SLI; the SLI's other terms still decide it. ``ok`` may itself be None (the input
    was not measured), which this keeps: unmeasured is not the same as modelled.
    """
    return ok if _source_judged(snapshot, key) else True


def _psi_term(snapshot: Dict, key: str, ok: bool) -> Verdict:
    """A PSI threshold term, or True (skipped) when this host's PSI is synthesized (see :func:`_modelled_term`)."""
    return _modelled_term(snapshot, key, ok)


RETRANS_LIMIT_PCT = 5.0
RETRANS_FLOOR_SEGS_PER_S = 50.0


def _transport_terms(snapshot: Dict, socket_source_failed: bool) -> Tuple[Verdict, str]:
    """SLI-A7's retransmission term, and the detail text for retransmissions and RTT.

    Retransmissions must be <= 5% of segments sent over the collector's window, judged only when the
    host sends more than 50 segments/s (the design's floor: below it a few retransmits are not a
    resilience signal, so the term is good). A modelled input (the Windows placeholder) is skipped,
    as modelled PSI is; an absent ratio or send rate is unmeasured (None).

    RTT is shown and never judged (owner decision, R10): its P99 is in practice the slowest
    connection, so it measures the distance to one peer rather than this host's health. The text
    says why an RTT is absent: modelled, the socket source failed, or no established socket.
    """
    net = snapshot["network"]
    retrans_pct = net.get("retrans_pct")
    out_rate = net.get("out_segs_per_s")
    rtt_p99 = net.get("rtt_p99_ms")
    retrans_measured: Verdict
    if retrans_pct is None or out_rate is None:
        retrans_measured = None
    else:
        retrans_measured = out_rate <= RETRANS_FLOOR_SEGS_PER_S or retrans_pct <= RETRANS_LIMIT_PCT
    retrans_ok = _modelled_term(snapshot, "network.retrans_pct", retrans_measured)
    if is_modelled(snapshot, "network.retrans_pct"):
        retrans_text = "retrans modelled, not judged"
    elif retrans_pct is None or out_rate is None:
        retrans_text = "retrans not measured"
    elif out_rate <= RETRANS_FLOOR_SEGS_PER_S:
        retrans_text = f"retrans {retrans_pct:.2f}% at {out_rate:.0f} segs/s (judged above 50 segs/s)"
    else:
        retrans_text = f"retrans {retrans_pct:.2f}% at {out_rate:.0f} segs/s (<=5%)"
    if is_modelled(snapshot, "network.rtt"):
        rtt_text = "RTT modelled"
    elif socket_source_failed:
        rtt_text = "RTT not measured (socket source failed)"
    elif rtt_p99 is None:
        rtt_text = "RTT none (no established socket)"
    else:
        rtt_text = f"RTT P99 {rtt_p99:.1f}ms (shown, not judged)"
    return retrans_ok, f"{retrans_text}, {rtt_text}"


def _psi_text(snapshot: Dict, key: str, label: str, value: float, limit: str) -> str:
    """A PSI term as shown in an SLI detail: its value and limit, or that it was not measured.

    Where PSI is synthesized the term is skipped (see :func:`_psi_term`), so its modelled value
    is not shown beside a limit as if it had passed one.
    """
    if _source_judged(snapshot, key):
        return f"{label} {value:.1f}% ({limit})"
    return f"{label} not measured (synthesized here, not judged)"


def evaluate_sli_sample(snapshot: Dict) -> List[Dict]:
    """
    Evaluates the 10 customer-centric SLIs across both lenses for the current sample:
      - Lens A (Availability & Resilience Lens): SLI-A1..SLI-A7
      - Lens B (Functional / Intent / Value Lens): SLI-B1..SLI-B3
    Each SLI's ``good`` is True, False, or None when an input it needs was not measured in
    this sample (see :func:`verdict`); the collector folds samples into minutes.
    """
    if str((snapshot.get("platform") or {}).get("telemetry_source") or "") == "pmcd_unreachable":
        return [
            {
                "id": sid,
                "name": sname,
                "lens": slens,
                "objective_pct": 99.5,
                "metric": "pmcd reachable",
                "good": None,
                "detail": "UNKNOWN — target pmcd unreachable",
                "compliance_pct": None,
            }
            for sid, sname, slens in (
                ("SLI-A1", "Collector Process & Endpoint Availability", "Availability"),
                ("SLI-A2", "Telemetry Freshness & Collection Latency", "Availability"),
                ("SLI-A3", "Observer Footprint & Overhead Budget", "Availability"),
                ("SLI-A4", "Host Compute & Scheduler Responsiveness", "Availability"),
                ("SLI-A5", "Memory & Backing-Store Headroom", "Availability"),
                ("SLI-A6", "Storage Latency & Capacity Headroom", "Availability"),
                ("SLI-A7", "Network Interface & Transport Resilience", "Availability"),
                ("SLI-B1", "Core Telemetry Domain Completeness", "Intent"),
                ("SLI-B2", "Same-Minute Culprit Attribution Fidelity", "Intent"),
                ("SLI-B3", "Telemetry Provenance Contract Fidelity", "Intent"),
            )
        ]

    cpu = snapshot["cpu"]
    mem = snapshot["memory"]
    disk = snapshot["disk"]
    net = snapshot["network"]
    if str((snapshot.get("platform") or {}).get("telemetry_source") or "") == "pmcd_unreachable":
        unk = {
            "level": "unknown",
            "label": "UNREACHABLE",
            "fg": "#94a3b8",
            "bg": "#1e293b",
            "border": "#475569",
        }
        return {k: dict(unk) for k in ("cpu", "memory", "disk", "network", "psi")}

    psi = snapshot["psi"]
    procs = snapshot["processes"]
    rules = snapshot.get("pmie_rules", [])

    max_vol_pct = max((v["pct"] for v in disk["volumes"]), default=None)
    close_wait = net["state_counts"].get("CLOSE-WAIT", 0)
    # No volumes / no interfaces means the input was not measured: unknown, not healthy.
    max_vol_ok: Verdict = (max_vol_pct < FS_FULL_PCT) if disk["volumes"] else None
    nics_up: Verdict = all(i.get("up", True) for i in net["interfaces"]) if net["interfaces"] else None

    # Domain completeness (SLI-B1): every measured domain (6, or 5 where PSI is synthesized)
    os_name = str(snapshot.get("platform", {}).get("os") or "windows").strip().lower()
    is_win = os_name == "windows"
    is_mac = os_name.startswith("darwin") or os_name.startswith("mac")
    dom_cpu_ok = len(cpu.get("cores", [])) > 0 and ((cpu.get("timer_ms") or 0) > 0 if is_win else True)
    dom_mem_ok = (mem.get("total_gb") or 0) > 0 and (mem.get("commit_limit_gb") or 0) > 0
    # A synthesized PSI domain is not coverage: SLI-B1 then counts the 5 measured domains.
    psi_measured = _source_judged(snapshot, "psi")
    dom_psi_ok = all(k in psi and len(psi[k]) == 3 for k in ("cpu.some", "memory.some", "memory.full", "io.some", "io.full", "irq.full"))
    dom_disk_ok = len(disk.get("volumes", [])) > 0
    dom_net_ok = "state_counts" in net and "sockets" in net
    provenance = snapshot.get("platform", {}).get("provenance", {})
    rtt_src = str(provenance.get("network.rtt", ""))
    socket_source_failed = rtt_src.startswith("unavailable")
    # Windows: a TCP table (IPv4 or IPv6) that GetExtendedTcpTable could not read.
    socket_table_src = str(provenance.get("network.sockets", ""))
    socket_table_failed = socket_table_src.startswith("unavailable")
    retrans_ok, transport_text = _transport_terms(snapshot, socket_source_failed)
    dom_proc_ok = (
        ((mem.get("handles") or 0) > 0 and (mem.get("processes") or 0) > 0)
        if is_mac
        else (len(procs.get("top_cpu", [])) > 0 and (mem.get("handles") or 0) > 0)
    )
    measured_domains = [dom_cpu_ok, dom_mem_ok, dom_disk_ok, dom_net_ok, dom_proc_ok] + ([dom_psi_ok] if psi_measured else [])
    domains_active = sum(measured_domains)
    domains_total = len(measured_domains)

    # Check culprit attribution fidelity (SLI-B2)
    # A socket whose owner the OS hid from this collector (``owner_hidden``: its owner's
    # /proc/<pid>/fd refused the Linux collector) is not measured, and a socket no process
    # holds (``unowned``: Linux inode 0, waiting in an accept queue or kernel-owned) has no
    # owner to attribute: both are counted, not judged. Every other socket is attributed only
    # with a real PID (> 0; Windows reports 0, "Idle", for a socket with no owning process) and
    # a process name. All hidden or unowned -> not judged.
    # The backends summarise every live socket in ``attribution`` (the ``sockets`` list is the
    # 8 displayed); a snapshot without it is judged over the listed sockets.
    summary = net.get("attribution")
    if summary is None:
        listed = net.get("sockets", [])
        summary = {
            "sockets": len(listed),
            "hidden": sum(1 for s in listed if s.get("owner_hidden", False)),
            "unowned": sum(1 for s in listed if not s.get("owner_hidden", False) and s.get("unowned", False)),
            "unattributed": sum(
                1 for s in listed
                if not s.get("owner_hidden", False) and not s.get("unowned", False)
                and not (s.get("pid", 0) > 0 and s.get("process") and not str(s.get("process")).startswith("pid:"))
            ),
        }
    hidden_sockets = summary["hidden"]
    unowned_sockets = summary.get("unowned", 0)
    sockets_attributed: Verdict = (
        None if summary["sockets"] and hidden_sockets + unowned_sockets == summary["sockets"]
        else summary["unattributed"] == 0
    )
    procs_attributed = (
        len(procs.get("top_cpu", [])) > 0
        and procs["top_cpu"][0].get("pid", 0) > 0
        and len(procs.get("top_mem", [])) > 0
        and procs["top_mem"][0].get("pid", 0) > 0
    )
    rules_evaluated = len(rules) >= 12

    # Collector self-measurements (absent -> the dependent SLI is unknown: never assumed).
    collector = snapshot.get("collector") or {}
    collect_ms = collector.get("collect_ms")
    cpu_host_pct = collector.get("cpu_host_pct")
    rss_mb = collector.get("rss_mb")
    gap_s = collector.get("gap_s")
    gap_txt = f"{gap_s:.1f} s" if gap_s is not None else "n/a (first sample)"

    raw_slis = [
        # Lens A — Availability & Resilience SLIs
        {
            "id": "SLI-A1",
            "name": "Telemetry Pipeline Liveness",
            "lens": "Availability",
            "objective_pct": 99.9,
            "metric": "collector produced this sample",
            # A sample that exists is, by construction, a live pipeline; outages show up as
            # minutes with no sample at all, which this per-sample check cannot see.
            "good": True,
            "detail": (
                f"Collector produced this sample (gap since previous {gap_txt}); "
                "minutes with no sample are not judged here"
            ),
        },
        {
            "id": "SLI-A2",
            "name": "Sample Collection Time & Rule Cadence",
            "lens": "Availability",
            "objective_pct": 99.9,
            "metric": f"collect_ms <= {COLLECT_MS_LIMIT:g} && rules evaluated >= 12",
            "good": verdict(None if collect_ms is None else collect_ms <= COLLECT_MS_LIMIT, rules_evaluated),
            "detail": (
                f"Collected in {collect_ms:.0f} ms (<= {COLLECT_MS_LIMIT:g} ms), {len(rules)} rules evaluated"
                if collect_ms is not None
                else f"Collection time not measured, {len(rules)} rules evaluated"
            ),
        },
        {
            "id": "SLI-A3",
            "name": "Observability Overhead (<2% CPU, <256 MB)",
            "lens": "Availability",
            "objective_pct": 99.9,
            "metric": f"collector cpu_host_pct < {OVERHEAD_CPU_HOST_PCT_LIMIT:g} && rss_mb < {OVERHEAD_RSS_MB_LIMIT:g}",
            "good": verdict(
                None if cpu_host_pct is None else cpu_host_pct < OVERHEAD_CPU_HOST_PCT_LIMIT,
                None if rss_mb is None else rss_mb < OVERHEAD_RSS_MB_LIMIT,
            ),
            "detail": (
                f"Collector {_fmt(cpu_host_pct, '.2f', '%', 'not yet measured (needs a 10 s window)')} host CPU "
                f"(limit < {OVERHEAD_CPU_HOST_PCT_LIMIT:g}%), "
                f"{_fmt(rss_mb, '.0f', ' MB', 'not measured')} RSS (limit < {OVERHEAD_RSS_MB_LIMIT:g} MB)"
            ),
        },
        {
            "id": "SLI-A4",
            "name": "Host Compute & IRQ/DPC Responsiveness",
            "lens": "Availability",
            "objective_pct": 99.5,
            "metric": "pressure.cpu.some <= 25% && pressure.irq.full <= 15%",
            "good": verdict(
                _psi_term(snapshot, "psi", psi["cpu.some"][0] <= 25.0),
                _psi_term(snapshot, "psi.irq.full", psi["irq.full"][0] <= 15.0),
                (cpu["dpc_pct"] + cpu["intr_pct"]) <= 15.0,
            ),
            "detail": (
                f"{_psi_text(snapshot, 'psi', 'CPU PSI', psi['cpu.some'][0], '<=25%')}, "
                f"DPC+ISR {cpu['dpc_pct'] + cpu['intr_pct']:.2f}% (<=15%)"
            ),
        },
        {
            "id": "SLI-A5",
            "name": "Memory & Commit Headroom Freedom",
            "lens": "Availability",
            "objective_pct": 99.5,
            "metric": "mem.util.commit_pct < 92% && pressure.memory.full <= 10%",
            "good": verdict(
                mem["commit_pct"] < 92.0,
                _psi_term(snapshot, "psi", psi["memory.full"][0] <= 10.0),
                mem["handles"] < 250000,
            ),
            "detail": (
                f"Commit {mem['commit_pct']:.1f}% (<92%), "
                f"{_psi_text(snapshot, 'psi', 'Mem Full PSI', psi['memory.full'][0], '<=10%')}"
            ),
        },
        {
            "id": "SLI-A6",
            "name": "Storage I/O & Volume Headroom",
            "lens": "Availability",
            "objective_pct": 99.5,
            "metric": "pressure.io.some <= 40% && filesys.full < 90%",
            "good": verdict(
                _psi_term(snapshot, "psi", psi["io.some"][0] <= 40.0 and psi["io.full"][0] <= 20.0),
                max_vol_ok,
            ),
            "detail": (
                f"{_psi_text(snapshot, 'psi', 'I/O PSI', psi['io.some'][0], '<=40%')}, "
                + (f"Max Vol {max_vol_pct:.1f}% (<{FS_FULL_PCT:g}%)" if disk["volumes"] else "no volumes measured")
            ),
        },
        {
            "id": "SLI-A7",
            "name": "Network & Per-Socket Transport Resilience",
            "lens": "Availability",
            "objective_pct": 99.5,
            "metric": "nic.up == 1 && (retrans <= 5% || out_segs <= 50/s) && close_wait <= 50",
            "good": verdict(nics_up, retrans_ok, close_wait <= 50),
            "detail": (
                f"NICs {'up' if nics_up else ('not measured' if nics_up is None else 'DOWN')}, "
                f"{transport_text}, "
                f"CLOSE-WAIT={close_wait} (<=50), {net['state_counts'].get('ESTAB', 0)} ESTAB"
            ),
        },
        # Lens B — Functional / Intent / Value SLIs ("Intent Lens")
        {
            "id": "SLI-B1",
            "name": "Complete Signal Coverage (every measured domain)",
            "lens": "Intent",
            "objective_pct": 99.9,
            "metric": "count(active_domains) == count(measured_domains) (6, or 5 where PSI is synthesized)",
            "good": domains_active == domains_total,
            "detail": (
                f"{domains_active}/{domains_total} measured domains active (CPU, Mem, "
                + ("PSI, " if psi_measured else "")
                + "Disk, Net/Skt, Proc)"
                + ("" if psi_measured else "; PSI not measured (synthesized here)")
            ),
        },
        {
            "id": "SLI-B2",
            "name": "Same-Minute Culprit PID & Socket Attribution",
            "lens": "Intent",
            "objective_pct": 99.5,
            "metric": "persocket.pid > 0 && topk(1, process.psinfo.pid) > 0 && pmie.fresh",
            "good": verdict(sockets_attributed, procs_attributed, rules_evaluated),
            "detail": (
                f"Sockets {'all visible' if sockets_attributed else ('none visible' if sockets_attributed is None else 'NOT all')} "
                f"attributed to a process ({hidden_sockets} hidden by privilege, {unowned_sockets} held by no process), "
                f"top processes {'resolved' if procs_attributed else 'NOT resolved'} to PIDs, "
                f"{len(rules)} rules evaluated (>= 12)"
            ),
        },
        {
            "id": "SLI-B3",
            "name": "Dual-Privilege & ESTATS Contract Fidelity",
            "lens": "Intent",
            "objective_pct": 99.5,
            "metric": "pmda.privilege_mode valid && zero fallback errors",
            # A failed socket source (Linux: sock_diag refused, /proc/net/tcp fallback without
            # tcp_info; Windows: a TCP table not read) is a fallback error: the contract is not met.
            "good": dom_net_ok and dom_cpu_ok and not socket_source_failed and not socket_table_failed,
            "detail": (
                f"Socket source fell back: {rtt_src}" if socket_source_failed
                else f"Socket table not read: {socket_table_src}" if socket_table_failed
                else "Dual-privilege Win32/NT + IP Helper contract satisfied"
            ),
        },
    ]
    if _is_linux(snapshot):
        _apply_linux_sli_semantics(raw_slis, snapshot)
    elif _is_darwin(snapshot):
        _apply_darwin_sli_semantics(raw_slis, snapshot)
    for s in raw_slis:
        # Filled by the collector from this SLI's good/bad minute history; a single sample
        # carries no compliance of its own.
        s["compliance_pct"] = None
    return raw_slis


def _apply_darwin_sli_semantics(slis: List[Dict], snapshot: Dict) -> None:
    """macOS / Darwin 3-state SLI evaluation contract (Section 7.3)."""
    cpu = snapshot["cpu"]
    mem = snapshot["memory"]
    disk = snapshot["disk"]
    net = snapshot["network"]
    procs = snapshot["processes"]
    quirks = set((snapshot.get("platform") or {}).get("quirks") or [])
    by_id = {s["id"]: s for s in slis}

    # SLI-A4 (CPU & Thermal)
    core_p99 = cpu.get("core_p99_pct")
    runq = float(cpu.get("runq_per_core") or 0.0)
    therm_lvl = cpu.get("thermal_pressure_level")
    a4_good: Verdict = (
        None
        if core_p99 is None
        else (
            float(core_p99) < 95.0
            and runq < 2.0
            and (therm_lvl is None or int(therm_lvl) < 3)
        )
    )
    by_id["SLI-A4"].update(
        name="Host Compute & Thermal Headroom",
        metric="core_p99 < 95% && runq/core < 2.0 && thermal.pressure.level < 3",
        good=a4_good,
        detail=(
            f"core P99 {core_p99:.1f}% (<95%), runq/core {runq:.2f} (<2.0), "
            f"thermal level {therm_lvl if therm_lvl is not None else 'n/a'} (<3)"
            if core_p99 is not None
            else "CPU metrics not measured"
        ),
    )

    # SLI-A5 (Memory, Compressor & Open Files)
    pl = mem.get("pressure_level")
    avail_pct = mem.get("avail_pct")
    if avail_pct is None and mem.get("used_pct") is not None:
        avail_pct = round(100.0 - float(mem["used_pct"]), 1)
    thrash = int(mem.get("compressor_thrashing") or 0)
    handles_pct = mem.get("handles_pct")
    mem_pressure_ok: Verdict = (
        (int(pl) < 4)
        if pl is not None
        else ((float(avail_pct) >= 5.0) if avail_pct is not None else None)
    )
    fd_ok = (float(handles_pct) < 80.0) if handles_pct is not None else True
    a5_good = verdict(mem_pressure_ok, thrash == 0, fd_ok)
    by_id["SLI-A5"].update(
        name="Memory, Compressor & Open-File Headroom",
        metric="mem.pressure.level < 4 && delta(thrashing) == 0 && vfs.files < 80%",
        good=a5_good,
        detail=(
            f"XNU pressure level {pl if pl is not None else 'n/a'} (<4), "
            f"compressor thrashing +{thrash}, open files {handles_pct if handles_pct is not None else 0:.1f}% (<80%)"
        ),
    )

    # SLI-A6 (Storage APFS Capacity & IOKit Await)
    max_vol_pct = max((v["pct"] for v in disk.get("volumes") or []), default=None)
    await_ms = disk.get("await_ms")
    if await_ms is None and (disk.get("read_await_ms") is not None or disk.get("write_await_ms") is not None):
        await_ms = max(float(disk.get("read_await_ms") or 0.0), float(disk.get("write_await_ms") or 0.0))
    iops = float(disk.get("iops") or 0.0)
    vol_ok: Verdict = (max_vol_pct < FS_FULL_PCT) if max_vol_pct is not None else None
    lat_ok: Verdict = (float(await_ms) < 50.0) if (await_ms is not None and iops >= 10.0) else (None if (await_ms is None and iops >= 10.0) else True)
    a6_good = verdict(vol_ok, lat_ok)
    by_id["SLI-A6"].update(
        name="Storage Latency & APFS Capacity Headroom",
        metric="APFS filesys.full < 90% && darwin.disk.all.await < 50ms (at >=10 IOPS)",
        good=a6_good,
        detail=(
            f"APFS max {max_vol_pct:.1f}% (<90%), disk await {await_ms:.1f}ms at {iops:.0f} IOPS (<50ms)"
            if (max_vol_pct is not None and await_ms is not None)
            else ("APFS volume fullness not measured" if max_vol_pct is None else f"APFS max {max_vol_pct:.1f}% (<90%), disk await not measured")
        ),
    )

    # SLI-A7 (Network: active NICs, TCP retrans OR darwin_sockets backoff, CLOSE-WAIT)
    nics = net.get("interfaces") or []
    nics_up: Verdict = all(i.get("up", True) for i in nics) if nics else None
    retrans_pct = net.get("retrans_pct")
    out_rate = net.get("out_segs_per_s")
    darwin_sockets_active = bool(net.get("darwin_sockets_active"))
    backoff_sockets = int(net.get("backoff_sockets") or 0)
    close_wait = int((net.get("state_counts") or {}).get("CLOSE-WAIT", 0))
    if retrans_pct is not None:
        if out_rate is not None and float(out_rate) <= RETRANS_FLOOR_SEGS_PER_S:
            transport_ok: Verdict = True
            transport_desc = f"TCP retrans {float(retrans_pct):.2f}% at {float(out_rate):.0f} segs/s (judged above 50 segs/s)"
        else:
            transport_ok = float(retrans_pct) < 2.0
            transport_desc = f"TCP retrans {float(retrans_pct):.2f}% (<2%)"
    elif darwin_sockets_active:
        transport_ok = backoff_sockets == 0
        transport_desc = f"darwin_sockets backoff={backoff_sockets} (==0)"
    else:
        transport_ok = None
        transport_desc = "TCP stats gated (unjudged until darwin_sockets or sysctl opt-in)"
    a7_good = verdict(nics_up, transport_ok, close_wait <= 50)
    by_id["SLI-A7"].update(
        name="Network Interface & Transport Resilience",
        metric="active en* up && (retrans < 2% || backoff == 0) && CLOSE-WAIT <= 50",
        good=a7_good,
        detail=f"active NICs {'up' if nics_up else ('none' if nics_up is None else 'DOWN')}, {transport_desc}, CLOSE-WAIT {close_wait} (<=50)",
    )

    # SLI-B2 (Culprit Attribution)
    proc_auth_degraded = "PROC_AUTH_DEGRADED" in quirks
    top_cpu = procs.get("top_cpu") or []
    top_mem = procs.get("top_mem") or []
    procs_ok = (not proc_auth_degraded) and len(top_cpu) > 0 and len(top_mem) > 0 and (top_cpu[0].get("pid", 0) > 0)
    summary = net.get("attribution") or {"sockets": 0, "hidden": 0, "unowned": 0, "unattributed": 0}
    if darwin_sockets_active:
        sock_ok: Verdict = (
            None
            if summary["sockets"] and (summary.get("hidden", 0) + summary.get("unowned", 0) == summary["sockets"])
            else (summary.get("unattributed", 0) == 0)
        )
        b2_good: Verdict = verdict(procs_ok, sock_ok)
    else:
        # Stock 7.1.x without darwin_sockets: honest UNJUDGED unless proc attribution itself failed
        b2_good = False if proc_auth_degraded else None
    by_id["SLI-B2"].update(
        good=b2_good,
        detail=(
            "PROC_AUTH_DEGRADED: pmdadarwin_proc lacks permission to inspect processes"
            if proc_auth_degraded
            else (
                f"Processes attributed ({len(top_cpu)} top CPU), darwin_sockets attribution "
                f"({summary.get('sockets', 0)} sockets, {summary.get('unowned', 0)} kernel-unowned)"
                if darwin_sockets_active
                else f"Processes attributed ({len(top_cpu)} top CPU); per-socket attribution awaiting darwin_sockets (Domain 154)"
            )
        ),
    )

    # SLI-B3 (Provenance Contract Fidelity)
    if proc_auth_degraded:
        b3_good: Verdict = False
        b3_detail = "pmdadarwin_proc authorization degraded (PROC_AUTH_DEGRADED)"
    elif darwin_sockets_active:
        b3_good = True
        b3_detail = "PCP Domain 78 (darwin) + Domain 3 (darwin_proc) + Domain 154 (darwin_sockets) contract satisfied"
    else:
        b3_good = None
        b3_detail = "UNJUDGED — darwin_sockets (Domain 154) not installed on stock PCP 7.1.x"
    by_id["SLI-B3"].update(
        name="Darwin PMDA & pcblist_n Contract Fidelity",
        metric="pmdadarwin + pmdadarwin_proc authorized && darwin_sockets active",
        good=b3_good,
        detail=b3_detail,
    )


def _apply_linux_sli_semantics(slis: List[Dict], snapshot: Dict) -> None:
    """Linux wording for the shared SLIs, plus the one threshold that does not port.

    SLI-A5's Windows handle ceiling (250k executive handles) has no Linux meaning; on Linux
    the system-wide limit is ``fs.file-max``, so the check becomes ``handles_pct < 80``.
    SLI-A4 additionally fails when hypervisor steal exceeds :data:`STEAL_BREACH_PCT`: on a VM
    that is CPU capacity the host was promised and did not get (Windows guests cannot see it).
    Every other SLI keeps its Windows pass/fail logic and only changes its text.
    """
    cpu = snapshot["cpu"]
    mem = snapshot["memory"]
    if str((snapshot.get("platform") or {}).get("telemetry_source") or "") == "pmcd_unreachable":
        unk = {
            "level": "unknown",
            "label": "UNREACHABLE",
            "fg": "#94a3b8",
            "bg": "#1e293b",
            "border": "#475569",
        }
        return {k: dict(unk) for k in ("cpu", "memory", "disk", "network", "psi")}

    psi = snapshot["psi"]
    elevated = bool(snapshot.get("platform", {}).get("elevated"))
    irq_total = cpu["dpc_pct"] + cpu["intr_pct"]
    backing_name = "Commit (strict)" if mem.get("overcommit_mode") == 2 else "Backing"
    a5_good = verdict(
        mem["commit_pct"] < 92.0,
        _psi_term(snapshot, "psi", psi["memory.full"][0] <= 10.0),
        (mem.get("handles_pct") is None or float(mem["handles_pct"]) < 80.0),
    )
    by_id = {s["id"]: s for s in slis}
    steal = float(cpu.get("steal_pct", 0.0))
    by_id["SLI-A4"].update(
        name="Host Compute & IRQ Responsiveness",
        metric="pressure.cpu.some <= 25% && pressure.irq.full <= 15% && steal <= 10%",
        good=verdict(by_id["SLI-A4"]["good"], steal <= STEAL_BREACH_PCT),
        detail=(
            f"{_psi_text(snapshot, 'psi', 'CPU PSI', psi['cpu.some'][0], '<=25%')}, softirq+hardirq {irq_total:.2f}% (<=15%), "
            f"steal {steal:.2f}% (<={STEAL_BREACH_PCT:g}%)"
        ),
    )
    by_id["SLI-A5"].update(
        name="Memory & Backing-Store Headroom",
        metric="mem backing pressure < 92% && pressure.memory.full <= 10% && vfs.files < 80%",
        good=a5_good,
        detail=(
            f"{backing_name} {mem['commit_pct']:.1f}% (<92%), "
            f"{_psi_text(snapshot, 'psi', 'Mem Full PSI', psi['memory.full'][0], '<=10%')}"
        ),
    )
    b3_failed = by_id["SLI-B3"]["good"] is False and by_id["SLI-B3"]["detail"].startswith("Socket source fell back")
    by_id["SLI-B3"].update(
        name="Dual-Privilege & tcp_info Contract Fidelity",
        detail=(
            by_id["SLI-B3"]["detail"] if b3_failed  # keep the reason: sock_diag failed
            else "Privileged mode: /proc + sock_diag with full PID attribution"
            if elevated
            else "Unprivileged mode: /proc + sock_diag (sockets whose owner refused the collector are counted as hidden)"
        ),
    )




# ---------------------------------------------------------------------------
# Linux catalog overrides
# ---------------------------------------------------------------------------
# PMIDs, units and help text below are pmdalinux's own (captured with `pminfo -dmT` on
# PCP 7.1.1, Linux 6.6). Where the collector derives a value with no PCP metric of its own,
# the entry names the kernel source instead of inventing a PMID. ``display_name`` is
# shown in place of the catalog key, which keeps its Windows-era name as the UI's
# lookup key on both OSes.

def _linux(pmid: str, units: str, oneline: str, helptext: str, display_name: str = "",
           sem: str = "PM_SEM_INSTANT", type_: str = "U64") -> Dict[str, str]:
    entry = {"pmid": pmid, "type": type_, "sem": sem, "units": units, "oneline": oneline, "helptext": helptext}
    if display_name:
        entry["display_name"] = display_name
    return entry


_PSI_HELP = (
    "Pressure stall information (PSI) from /proc/pressure/{res}. The ratios are tracked as "
    "recent trends over ten second, one minute, and five minute windows."
)

LINUX_CATALOG_OVERRIDES: Dict[str, Dict[str, str]] = {
    "kernel.all.cpu.util.total": _linux(
        "derived (/proc/stat)", "% (0..100)",
        "Total host CPU utilization across all logical processors",
        "100 * (user + nice + system + irq + softirq) / all accounted time, from /proc/stat. "
        "iowait and steal are excluded from busy time and reported separately.", type_="DOUBLE"),
    "kernel.all.cpu.user": _linux(
        "60.0.20", "millisec", "Total user CPU time for all CPUs",
        "total user CPU time from /proc/stat for all CPUs, including guest CPU time", sem="PM_SEM_COUNTER"),
    "kernel.all.cpu.sys": _linux(
        "60.0.22", "millisec", "Total sys CPU time for all CPUs",
        "total sys CPU time from /proc/stat for all CPUs. pmhost adds hardirq and softirq time "
        "to its sys share, so sys covers all kernel-mode time.", sem="PM_SEM_COUNTER"),
    "kernel.all.cpu.dpc": _linux(
        "60.0.53", "millisec", "Total soft interrupt (softirq) CPU time",
        "Total soft interrupt CPU time (deferred interrupt handling code, not run in the initial "
        "interrupt handler): network receive/transmit, block completion, timers and tasklets.",
        display_name="kernel.all.cpu.irq.soft", sem="PM_SEM_COUNTER"),
    "kernel.all.cpu.intr": _linux(
        "60.0.54", "millisec", "Total hard interrupt CPU time",
        "Total hard interrupt CPU time (code run directly on receipt of the initial hardware "
        "interrupt; excludes deferred softirq handling).",
        display_name="kernel.all.cpu.irq.hard", sem="PM_SEM_COUNTER"),
    "kernel.all.load": _linux(
        "60.2.0", "none ( InDom 60.2: 1, 5, 15 minute )", "1, 5 and 15 minute load average",
        "Kernel load average from /proc/loadavg. Counts runnable tasks and tasks in uninterruptible "
        "(D-state) sleep, so sustained I/O waits raise it too.", type_="FLOAT"),
    "kernel.windows.timer.current_ms": _linux(
        "derived (clock_getres + /sys clocksource)", "millisec", "Kernel clock resolution and clocksource",
        "Resolution of CLOCK_MONOTONIC (hrtimers: ~1 ns). There is no global tick resolution to "
        "tune; the timekeeping signal that matters is the current clocksource "
        "(/sys/devices/system/clocksource/clocksource0/current_clocksource).",
        display_name="kernel.clocksource", type_="DOUBLE"),
    "kernel.percpu.cpu.freq_mhz": _linux(
        "60.18.0", "MHz ( InDom 60.0: per CPU )", "Clock rate in MHz for each CPU",
        "clock rate in Mhz for each CPU, from cpufreq scaling_cur_freq or /proc/cpuinfo when "
        "cpufreq is absent (common in VMs).", display_name="hinv.cpu.clock", sem="PM_SEM_DISCRETE",
        type_="FLOAT"),
    "mem.physmem": _linux("60.1.0", "Kbyte", "Total system memory", "MemTotal from /proc/meminfo."),
    "mem.util.used": _linux(
        "60.1.1", "Kbyte", "Memory in use (MemTotal - MemAvailable)",
        "pmhost reports used memory as MemTotal - MemAvailable, so reclaimable page cache "
        "counts as available, not used."),
    "mem.util.available": _linux(
        "60.1.58", "Kbyte", "Memory available for a new workload without swapping",
        "The amount of memory that is available for a new workload, without pushing the system into "
        "swap. Estimated from MemFree, Active(file), Inactive(file), and SReclaimable, as well as the "
        "\"low\" watermarks from /proc/zoneinfo."),
    "mem.util.cached": _linux(
        "60.1.5", "Kbyte", "Page cache (Buffers + Cached - Shmem)",
        "Memory used by the page cache, including buffered file data. pmhost subtracts Shmem "
        "(tmpfs/shared memory), which sits in Cached but cannot be reclaimed."),
    "mem.util.commit_pct": _linux(
        "derived (/proc/meminfo)", "% (0..100)", "Memory backing-store pressure",
        "With vm.overcommit_memory=2 (strict): 100 * Committed_AS / CommitLimit, which the kernel "
        "enforces. Otherwise (default heuristic mode) CommitLimit is not enforced and Committed_AS "
        "routinely exceeds it, so pmhost reports (RAM in use + swap in use) / (RAM + swap): "
        "the demand whose exhaustion invokes the OOM killer.", display_name="mem.util.backing_pct",
        type_="DOUBLE"),
    "mem.pool.nonpaged_bytes": _linux(
        "60.1.35", "Kbyte", "Unreclaimable kernel slab",
        "Kbytes in unreclaimable slab pages, from /proc/meminfo (SUnreclaim): kernel memory that "
        "cannot be given back under pressure. Reclaimable slab (60.1.34) is plotted alongside.",
        display_name="mem.util.slabUnreclaimable"),
    "kernel.windows.objects.handles": _linux(
        "60.27.0", "count", "Number of in-use file structures",
        "number of in-use file structures (/proc/sys/fs/file-nr), as a percentage of vfs.files.max "
        "(60.27.2). Per-process RLIMIT_NOFILE is usually the limit that bites first.",
        display_name="vfs.files.count", type_="32"),
    "disk.all.read_bytes": _linux(
        "60.0.41", "Kbyte", "Bytes read for all disk devices",
        "count of bytes read for all disk devices. pmhost sums physical devices only "
        "(loop, ram, zram and dm/md stacks excluded to avoid double counting).", sem="PM_SEM_COUNTER"),
    "disk.all.write_bytes": _linux(
        "60.0.42", "Kbyte", "Bytes written for all disk devices",
        "count of bytes written for all disk devices (physical devices only).", sem="PM_SEM_COUNTER"),
    "filesys.full": _linux(
        "60.5.8", "% ( InDom 60.5: mounted filesystems )", "Percentage of filesystem in use",
        "Percentage of filesystem in use. pmhost uses df semantics (root-reserved blocks are not "
        "counted as free) and only local block filesystems.", type_="DOUBLE"),
    "network.interface.in.bytes": _linux(
        "60.3.0", "byte", "Network receive bytes", "rx_bytes from /proc/net/dev.", sem="PM_SEM_COUNTER"),
    "network.interface.out.bytes": _linux(
        "60.3.8", "byte", "Network send bytes", "tx_bytes from /proc/net/dev.", sem="PM_SEM_COUNTER"),
    "network.persocket.state": _linux(
        "collector-native (sock_diag); pmdasockets when installed", "none ( per-socket )",
        "TCP socket state (ESTAB, LISTEN, CLOSE-WAIT, TIME-WAIT)",
        "From a NETLINK_SOCK_DIAG inet_diag dump of every IPv4 and IPv6 TCP socket.", type_="STRING"),
    "network.persocket.process_name": _linux(
        "collector-native (/proc/<pid>/fd)", "none ( per-socket )", "Owning process name and PID",
        "Socket inode resolved to its owning PID through /proc/<pid>/fd. A socket whose owning "
        "process refused the collector its fd directory (another user's, or a non-dumpable one of "
        "our own, unless running as root or with CAP_DAC_READ_SEARCH) shows its owning user and is "
        "marked owner_hidden.", type_="STRING"),
    "network.persocket.rtt": _linux(
        "collector-native (sock_diag tcp_info)", "millisec ( per-socket )", "Smoothed TCP round-trip time",
        "tcpi_rtt from the kernel's struct tcp_info, the same SRTT that `ss -ti` reports.", type_="DOUBLE"),
    "kernel.all.pressure.cpu.some.avg": _linux(
        "60.83.0", "% stall ( InDom 60.37: 10s, 1m, 5m )",
        "Time in which at least some tasks stalled on CPU", _PSI_HELP.format(res="cpu"), type_="FLOAT"),
    "kernel.all.pressure.memory.some.avg": _linux(
        "60.84.0", "% stall ( InDom 60.37: 10s, 1m, 5m )",
        "Time in which at least some tasks stalled on memory", _PSI_HELP.format(res="memory"), type_="FLOAT"),
    "kernel.all.pressure.memory.full.avg": _linux(
        "60.84.2", "% stall ( InDom 60.37: 10s, 1m, 5m )",
        "Time in which all tasks stalled on memory", _PSI_HELP.format(res="memory"), type_="FLOAT"),
    "kernel.all.pressure.io.some.avg": _linux(
        "60.85.0", "% stall ( InDom 60.37: 10s, 1m, 5m )",
        "Time in which at least some tasks stalled on I/O", _PSI_HELP.format(res="io"), type_="FLOAT"),
    "kernel.all.pressure.io.full.avg": _linux(
        "60.85.2", "% stall ( InDom 60.37: 10s, 1m, 5m )",
        "Time in which all tasks stalled on I/O", _PSI_HELP.format(res="io"), type_="FLOAT"),
    "kernel.all.pressure.irq.full.avg": _linux(
        "60.93.0", "% stall ( InDom 60.37: 10s, 1m, 5m )",
        "Time in which all tasks stalled on IRQ resources",
        _PSI_HELP.format(res="irq") + " Requires CONFIG_IRQ_TIME_ACCOUNTING; where /proc/pressure/irq "
        "is absent pmhost substitutes the softirq+hardirq share of CPU time (see platform.provenance).",
        type_="FLOAT"),
}

#: Catalog entries with no meaningful Linux counterpart; omitted from the Linux catalog.
LINUX_CATALOG_EXCLUDED = frozenset(
    {
        "kernel.percpu.cpu.throttle_pct",
        "mem.windows.low_memory_notification",
        "disk.fltmgr.injected_latency_us",
        "disk.nvme.temp_celsius",
        "disk.nvme.wear_pct",
        "disk.nvme.avail_spare_pct",
        "disk.nvme.health_score",
        "disk.s2d.read_cache_hit_pct",
        "etw.disk.p99_latency_us",
        "etw.disk.latency.bucket_count",
        "etw.network.tcp.retransmit_pct",
        "etw.memory.proc.hard_faults",
        "hardware.cpu.pkg_temp_c",
        "hardware.cpu.tjmax_c",
        "hardware.cpu.thermal_throttling_headroom",
        "hardware.cpu.pkg_watts",
        "hardware.gpu.util_pct",
        "hardware.gpu.hotspot_c",
        "hyperv.vm.cpu.wait_ms",
        "hyperv.vm.cpu.overcommit_penalty_ratio",
        "hyperv.vm.mem.pressure_ratio",
        "iis.pool.queue_depth",
        "iis.pool.error_rate_pct",
        "active_directory.ldap_bind_time_ms",
        "sqlserver.workload.page_life_expectancy_s",
        "sqlserver.workload.buffer_cache_hit_pct",
    }
)


DARWIN_CATALOG_OVERRIDES: Dict[str, Dict[str, str]] = {
    "kernel.all.cpu.util.total": {
        "pmid": "511.0.x (darwin.conf derived)",
        "type": "DOUBLE",
        "sem": "PM_SEM_INSTANT",
        "units": "% (0..100)",
        "oneline": "Total macOS host CPU utilization across all logical cores",
        "helptext": "Derived from pmdadarwin (Domain 78) kernel.all.cpu.{user,nice,sys} tick rates divided by hinv.ncpu.",
    },
    "kernel.all.cpu.user": {
        "pmid": "78.6.42 (DARWIN:6:42)",
        "type": "U64",
        "sem": "PM_SEM_COUNTER",
        "units": "millisec",
        "oneline": "Cumulative user-mode CPU time from Mach host_statistics(HOST_CPU_LOAD_INFO)",
        "helptext": "Exported by pmdadarwin (Domain 78) from Mach CPU_STATE_USER ticks converted to milliseconds.",
    },
    "kernel.all.cpu.sys": {
        "pmid": "78.6.44 (DARWIN:6:44)",
        "type": "U64",
        "sem": "PM_SEM_COUNTER",
        "units": "millisec",
        "oneline": "Cumulative kernel-mode CPU time from Mach host_statistics(HOST_CPU_LOAD_INFO)",
        "helptext": "Exported by pmdadarwin (Domain 78) from Mach CPU_STATE_SYSTEM ticks converted to milliseconds.",
    },
    "kernel.all.cpu.dpc": {
        "pmid": "78.25.11 (thermal.pressure.level)",
        "type": "U32",
        "sem": "PM_SEM_INSTANT",
        "units": "level (0..4)",
        "oneline": "macOS Thermal / Kernel Pressure (Mach does not export separate IRQ/DPC CPU ticks)",
        "helptext": "Mach host_statistics() folds interrupt time into kernel.all.cpu.sys; macOS surfaces thermal DVFS pressure via thermal.pressure.level instead.",
    },
    "kernel.all.load": {
        "pmid": "78.3.30 (DARWIN:3:30)",
        "type": "FLOAT",
        "sem": "PM_SEM_INSTANT",
        "units": "none",
        "oneline": "macOS 1-, 5-, and 15-minute run-queue load averages (vm.loadavg)",
        "helptext": "Exported by pmdadarwin (Domain 78, indom 78.0) from BSD getloadavg().",
    },
    "mem.util.available": {
        "pmid": "511.0.x (darwin.conf derived)",
        "type": "DOUBLE",
        "sem": "PM_SEM_INSTANT",
        "units": "Kbyte",
        "oneline": "Reclaimable + free physical RAM on macOS (XNU Jetsam headroom / free + inactive)",
        "helptext": "Derived from pmdadarwin mem.physmem * mem.pressure.available / 100 (falling back to mem.util.free + mem.util.inactive).",
    },
    "mem.util.commit_pct": {
        "pmid": "78.1.x (VM Swap + Compressor)",
        "type": "DOUBLE",
        "sem": "PM_SEM_INSTANT",
        "units": "% (0..100)",
        "oneline": "macOS VM Swap + Compressor backing pressure (% of physical RAM + swap)",
        "helptext": "Computed from (used_ram + swap.used) / (hinv.physmem + swap.length) * 100 alongside XNU mem.pressure.level.",
    },
    "mem.pool.nonpaged_bytes": {
        "pmid": "78.1.19 (mem.util.wired)",
        "type": "U64",
        "sem": "PM_SEM_INSTANT",
        "units": "Kbyte",
        "oneline": "XNU Wired RAM (kernel-pinned, non-pageable memory)",
        "helptext": "Exported by pmdadarwin as mem.util.wired from vm_statistics64.wire_count.",
    },
    "mem.pool.paged_bytes": {
        "pmid": "78.1.130 (mem.util.compressed)",
        "type": "U64",
        "sem": "PM_SEM_INSTANT",
        "units": "Kbyte",
        "oneline": "XNU Compressed RAM held in the in-memory VM compressor pool",
        "helptext": "Exported by pmdadarwin as mem.util.compressed from vm_statistics64.compressor_page_count.",
    },
    "kernel.windows.objects.handles": {
        "pmid": "78.12.135 (vfs.files.count)",
        "type": "U32",
        "sem": "PM_SEM_INSTANT",
        "units": "none",
        "oneline": "System-wide open file descriptors on macOS (kern.num_files)",
        "helptext": "Exported by pmdadarwin as vfs.files.count against vfs.files.max (kern.maxfiles).",
    },
    "filesys.full": {
        "pmid": "78.5.38 (DARWIN:5:38)",
        "type": "DOUBLE",
        "sem": "PM_SEM_INSTANT",
        "units": "% (0..100)",
        "oneline": "APFS / HFS+ filesystem capacity fullness (container-deduplicated)",
        "helptext": "Exported by pmdadarwin from getfsstat() and deduplicated across shared APFS containers (/ and /System/Volumes/Data).",
    },
    "network.persocket.rtt": {
        "pmid": "154.1.91 (DARWIN_SOCKETS:1:91)",
        "type": "DOUBLE",
        "sem": "PM_SEM_INSTANT",
        "units": "millisec",
        "oneline": "Per-socket TCP smoothed round-trip time from XNU net.inet.tcp.pcblist_n",
        "helptext": "Exported by pmdadarwin_sockets (Domain 154) via a single sysctl(net.inet.tcp.pcblist_n) call (xtcpcb_n.t_srtt / 32.0).",
    },
    "network.persocket.state": {
        "pmid": "154.1.1 (DARWIN_SOCKETS:1:1)",
        "type": "STRING",
        "sem": "PM_SEM_INSTANT",
        "units": "none",
        "oneline": "Per-socket TCP state from XNU net.inet.tcp.pcblist_n (Domain 154)",
        "helptext": "Exported by pmdadarwin_sockets (Domain 154), or aggregated from pmdadarwin network.tcpconn.* on stock PCP 7.1.x.",
    },
    "network.persocket.process_name": {
        "pmid": "154.1.7 (DARWIN_SOCKETS:1:7)",
        "type": "U32",
        "sem": "PM_SEM_INSTANT",
        "units": "pid",
        "oneline": "Owning process PID for each TCP socket from XNU xsocket_n.so_last_pid",
        "helptext": "Resolved via pmdadarwin_proc (Domain 3); kernel/unowned sockets report pid=0.",
    },
}

DARWIN_CATALOG_EXCLUDED: frozenset[str] = LINUX_CATALOG_EXCLUDED | frozenset(
    {
        "kernel.all.cpu.irq.soft",
        "kernel.all.cpu.irq.hard",
        "bpf.biolatency.p50_ms",
        "bpf.biolatency.p99_ms",
    }
)


def metric_catalog_for(os_name: str, overcommit_mode: int = 0) -> Dict[str, Dict[str, str]]:
    """Return the tooltip catalog for ``os_name`` ('windows', 'linux', or 'darwin').

    Windows returns :data:`PCP_METRIC_CATALOG` itself. Linux returns the same keys with
    pmdalinux metadata minus :data:`LINUX_CATALOG_EXCLUDED`. Darwin/macOS returns the same
    keys with pmdadarwin / darwin_proc / darwin_sockets metadata minus :data:`DARWIN_CATALOG_EXCLUDED`.
    """
    low = str(os_name or "").strip().lower()
    if low.startswith("darwin") or low.startswith("mac"):
        return {
            key: DARWIN_CATALOG_OVERRIDES.get(key, entry)
            for key, entry in PCP_METRIC_CATALOG.items()
            if key not in DARWIN_CATALOG_EXCLUDED
        }
    if not low.startswith("linux"):
        return PCP_METRIC_CATALOG
    catalog = {
        key: LINUX_CATALOG_OVERRIDES.get(key, entry)
        for key, entry in PCP_METRIC_CATALOG.items()
        if key not in LINUX_CATALOG_EXCLUDED
    }
    if overcommit_mode == 2:
        catalog["mem.util.commit_pct"] = dict(
            catalog["mem.util.commit_pct"], display_name="mem.util.committed_AS / commitLimit"
        )
    return catalog


_SEVERITY_RANK = {"CRIT": 0, "WARN": 1, "INFO": 2}


def order_rules_for_display(rules: List[Dict], limit: Optional[int] = None) -> List[Dict]:
    """Rules in display order: fired first (CRIT, WARN, INFO), then the rest in catalog order.

    With ``limit`` (a surface that only has room for N rows), a fired rule can therefore never
    be hidden behind quiet ones.
    """
    ordered = sorted(
        rules,
        key=lambda r: (0, _SEVERITY_RANK.get(r.get("severity", ""), 3)) if r.get("fired") else (1, 0),
    )
    return ordered[:limit] if limit is not None else ordered


def evaluate_holistic_verdict(
    snap: Dict,
    *,
    posture_lenses: Optional[Dict[str, str]] = None,
    sustained_bad_minutes: int = 0,
    stale: bool = False,
    require_duration: bool = False,
) -> Dict[str, object]:
    """Compute the Slide 24 5-Tier Holistic Host Verdict ('Unknown', 'Unhealthy', 'At risk',
    'Watch', 'Healthy') and the Three Mandatory Adjustment Rules (BL-POSTURE-6):
      1. Duration Counts: transient (<5m) Lens 1 Impaired stays Degraded/Watch when require_duration=True
      2. Configuration Amplifies: Hazardous Lens 4 config elevates Lens 1 Degraded -> Impaired
      3. Blindness Caps Confidence: Blind Lens 6 -> Unknown (Low); Partial or modelled PSI -> Medium
    """
    slis = (snap.get("slo") or {}).get("slis") or evaluate_sli_sample(snap)
    rules = snap.get("pmie_rules") or []
    sli_by_id = {s.get("id"): s.get("good") for s in slis if isinstance(s, dict)}

    bad_resource_slis = [
        sid for sid in ("SLI-A4", "SLI-A5", "SLI-A6", "SLI-A7") if sli_by_id.get(sid) is False
    ]
    crit_fired = any(r.get("fired") and r.get("severity") == "CRIT" for r in rules)
    warn_fired = any(r.get("fired") and r.get("severity") == "WARN" for r in rules)

    psi = snap.get("psi") or {}
    max_some = max(
        float((psi.get(k) or [0.0])[0] or 0.0)
        for k in ("cpu.some", "memory.some", "io.some")
    )

    if len(bad_resource_slis) >= 2:
        raw_lens1 = "Failing"
    elif bad_resource_slis or crit_fired:
        raw_lens1 = "Impaired"
    elif warn_fired or max_some >= 5.0:
        raw_lens1 = "Degraded"
    else:
        raw_lens1 = "Unimpaired"

    # Rule 1 Adjustment: Duration counts when require_duration=True
    effective_lens1 = raw_lens1
    if require_duration and effective_lens1 in ("Impaired", "Failing") and sustained_bad_minutes < 5:
        effective_lens1 = "Degraded"

    # Compute Lens 6 (Observability Posture) from SLI-B1..B3, PSI provenance & Darwin quirks
    psi_modelled = is_modelled(snap, "psi")
    quirks = set((snap.get("platform") or {}).get("quirks") or [])
    b1_good = sli_by_id.get("SLI-B1")
    b2_good = sli_by_id.get("SLI-B2")
    b3_good = sli_by_id.get("SLI-B3")
    if stale or b1_good is False or "PROC_AUTH_DEGRADED" in quirks:
        default_lens6 = "Blind"
    elif b2_good is not True or b3_good is not True or psi_modelled:
        default_lens6 = "Partial"
    else:
        default_lens6 = "Diagnosable"

    overrides = posture_lenses or {}
    lens2 = overrides.get("software", "Current")
    lens3 = overrides.get("patch", "Patched")
    lens4 = overrides.get("config", "Sound")
    lens5 = overrides.get("security", "Hardened")
    lens6 = overrides.get("observability", default_lens6)

    # Rule 2 Adjustment: Hazardous configuration amplifies Degraded -> Impaired
    config_amplified = False
    if effective_lens1 == "Degraded" and lens4 == "Hazardous":
        effective_lens1 = "Impaired"
        config_amplified = True

    # Rule 3 Adjustment: Blindness / Partial observability caps hypothesis confidence
    if stale or lens6 == "Blind":
        conf_cap = "Low"
    elif lens6 == "Partial" or psi_modelled:
        conf_cap = "Medium"
    else:
        conf_cap = "High"

    lenses = {
        "lens1_impact": effective_lens1,
        "lens2_software": lens2,
        "lens3_patch": lens3,
        "lens4_config": lens4,
        "lens5_security": lens5,
        "lens6_observability": lens6,
    }

    # First-match-wins 5-tier Holistic Verdict Ladder (Slide 24)
    if stale or lens6 == "Blind":
        verdict = "Unknown"
        reason = "Telemetry stale (>30s)" if stale else "Observability posture is Blind"
    elif effective_lens1 in ("Impaired", "Failing"):
        verdict = "Unhealthy"
        reason = (
            f"Lens 1 {effective_lens1} (amplified by Hazardous Config)"
            if config_amplified
            else f"Lens 1 Resource Impact: {effective_lens1}"
        )
    else:
        worst_exposures = []
        if lens2 == "End of life":
            worst_exposures.append("Software: End of life")
        if lens3 == "Critically exposed":
            worst_exposures.append("Patch: Critically exposed")
        if lens4 == "Hazardous":
            worst_exposures.append("Config: Hazardous")
        if lens5 == "Weak":
            worst_exposures.append("Security: Weak")
        if worst_exposures:
            verdict = "At risk"
            reason = ", ".join(worst_exposures)
        else:
            mid_exposures = []
            if effective_lens1 == "Degraded":
                mid_exposures.append("Lens 1: Degraded")
            if lens2 == "Lagging":
                mid_exposures.append("Software: Lagging")
            if lens3 == "Exposed":
                mid_exposures.append("Patch: Exposed")
            if lens4 == "Fragile":
                mid_exposures.append("Config: Fragile")
            if lens5 == "Baseline":
                mid_exposures.append("Security: Baseline")
            if lens6 == "Partial" and not _is_darwin(snap):
                mid_exposures.append("Observability: Partial")
            if mid_exposures:
                verdict = "Watch"
                reason = ", ".join(mid_exposures)
            else:
                verdict = "Healthy"
                reason = "Lens 1 Unimpaired; all Exposure Lenses optimal"

    return {
        "verdict": verdict,
        "reason": reason,
        "confidence_cap": conf_cap,
        "config_amplified": config_amplified,
        "lenses": lenses,
    }
