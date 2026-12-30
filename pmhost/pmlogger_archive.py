"""28-Day Historical Good-Minute SLO Horizon via PCP pmlogger archives (Track 2).

Streams ``pmrep -o csv`` output line-by-line with O(1) memory counters over PCP
``pmlogger`` archive folios (up to 40,320 minutes = 28 days) without requiring
VictoriaMetrics or any third-party Python dependencies.

Security & Honesty Invariants:
- Strict ``Path.resolve()`` + post-open containment check inside ``archive_dir``
  (prevents symlink escape / TOCTOU traversal).
- Rejects archive basenames starting with ``-`` and always passes ``--`` before
  metric operands in ``subprocess.Popen(..., shell=False)``.
- Preserves 3-state Good-Minute semantics (good, bad, unknown): missing minutes
  across the 40,320-minute horizon are counted as ``unknown``, never as good.
- Runs strictly off the 1.0s telemetry sampling hot path with TTL caching.
"""

from __future__ import annotations

import csv
import os
import re
import shutil
import socket
import subprocess
import threading
import time
from collections import deque
from pathlib import Path
from typing import Dict, Iterable, List, Optional, Sequence, Tuple, Union

HORIZON_28D_MIN = 40320  # 28 days * 1440 minutes/day
DEFAULT_OBJECTIVE_PCT = 99.5
DEFAULT_ARCHIVE_METRICS: Tuple[str, ...] = (
    "kernel.all.pressure.cpu.some.avg",
    "kernel.all.pressure.memory.full.avg",
    "kernel.all.pressure.io.full.avg",
    "filesys.full",
    "disk.dev.await",
    "network.tcp.retrans_pct",
)
DARWIN_ARCHIVE_METRICS: Tuple[str, ...] = (
    "darwin.pressure.cpu.some",
    "darwin.pressure.memory.full",
    "darwin.pressure.io.full",
    "darwin.disk.all.await",
    "filesys.full",
    "network.tcp.retrans_pct",
)
_NANOSECOND_UNIT_TOKENS = frozenset({"ns", "nsec", "nsecs", "nanosec", "nanosecs", "nanosecond", "nanoseconds"})
_MAX_ARCHIVE_FILES = 64
_MAX_LINE_BYTES = 16384


_INLINE_UNIT_RE = re.compile(r"\(([^()]+)\)\s*$")


def resolve_darwin_derived_config() -> Optional[Path]:
    """Return the bundled macOS PCP derived metrics config (`darwin.conf`) if present."""
    cand = Path(__file__).resolve().parent.parent / "deploy" / "macos" / "darwin.conf"
    if cand.is_file():
        return cand
    return None


def _resolve_system_derived_dir(env: Dict[str, str]) -> Optional[Path]:
    """Locate PCP's default `$PCP_VAR_DIR/config/derived` directory so augmenting PCP_DERIVED_CONFIG never clobbers it."""
    candidates: List[Path] = []
    pcp_var = env.get("PCP_VAR_DIR", "").strip()
    if pcp_var:
        candidates.append(Path(pcp_var) / "config" / "derived")
    candidates.extend(
        [
            Path("/var/lib/pcp/config/derived"),
            Path("/opt/homebrew/var/lib/pcp/config/derived"),
            Path("/usr/local/var/lib/pcp/config/derived"),
        ]
    )
    for cand in candidates:
        try:
            if cand.is_dir():
                return cand
        except OSError:
            continue
    return None


def _build_pmrep_env(derived_config: Optional[Path] = None) -> Dict[str, str]:
    """Return subprocess env with PCP_DERIVED_CONFIG safely augmented to preserve system derived metrics.

    Respects an explicit ``PCP_DERIVED_CONFIG=""`` opt-out in ``os.environ`` (never overrides it).
    When ``PCP_DERIVED_CONFIG`` is unset, prepends the resolved system ``$PCP_VAR_DIR/config/derived``
    directory (if present) ahead of ``darwin.conf`` so Linux/Windows derived configs remain loaded.
    """
    env = dict(os.environ)
    if "PCP_DERIVED_CONFIG" in env and env["PCP_DERIVED_CONFIG"] == "":
        return env
    conf = derived_config if derived_config is not None else resolve_darwin_derived_config()
    if conf is not None and conf.is_file():
        sep = ";" if os.name == "nt" else ":"
        existing = env.get("PCP_DERIVED_CONFIG", "").strip()
        conf_str = str(conf)
        if not existing:
            sys_dir = _resolve_system_derived_dir(env)
            if sys_dir is not None and str(sys_dir) != conf_str:
                env["PCP_DERIVED_CONFIG"] = f"{sys_dir}{sep}{conf_str}"
            else:
                env["PCP_DERIVED_CONFIG"] = conf_str
        elif conf_str not in existing.split(sep):
            env["PCP_DERIVED_CONFIG"] = f"{existing}{sep}{conf_str}"
    return env


def _archive_disk_await_is_nanosec(
    archive_path: Path,
    *,
    pminfo_bin: Optional[str] = None,
    env: Optional[Dict[str, str]] = None,
    timeout_sec: float = 2.0,
) -> bool:
    """Inspect archive descriptor for `disk.dev.await`; return True if units are nanoseconds (PCP-BUG-04)."""
    exe = pminfo_bin or shutil.which("pminfo")
    if not exe:
        return False
    try:
        res = subprocess.run(
            [exe, "-a", str(archive_path), "-d", "--", "disk.dev.await"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=max(0.5, float(timeout_sec)),
            shell=False,
            env=env,
        )
        out = (res.stdout or "").lower()
        return ("nanosec" in out or "nsec" in out) and "millisec" not in out
    except (OSError, subprocess.SubprocessError):
        return False


def _is_nanosecond_unit_cell(unit_cell: str) -> bool:
    tok = unit_cell.strip().lower().split("/")[0].strip()
    return tok in _NANOSECOND_UNIT_TOKENS


def _extract_inline_unit(header_name: str) -> str:
    """Extract inline unit token emitted by `pmrep -o csv --csv-unit-info`, e.g. `disk.dev.await[disk0](nanosec)`."""
    m = _INLINE_UNIT_RE.search(header_name.strip())
    return m.group(1).strip() if m else ""


def _default_unavailable_payload(
    *,
    reason: str,
    horizon_min: int = HORIZON_28D_MIN,
    objective_pct: float = DEFAULT_OBJECTIVE_PCT,
    archive_dir: Optional[str] = None,
    archive_count: int = 0,
) -> Dict[str, object]:
    budget_total = round(horizon_min * (100.0 - objective_pct) / 100.0, 2)
    return {
        "source": "unavailable",
        "reason": reason,
        "archive_dir": archive_dir,
        "archive_count": archive_count,
        "horizon_min": horizon_min,
        "objective_pct": objective_pct,
        "judged_minutes": 0,
        "good_minutes": 0,
        "bad_minutes": 0,
        "unknown_minutes": horizon_min,
        "compliance_pct": None,
        "unknown_pct": 100.0,
        "budget_total_min": budget_total,
        "budget_left_min": budget_total,
        "burn_rate_28d": None,
        "first_sample_ts": None,
        "last_sample_ts": None,
        "updated_at": round(time.time(), 1),
    }


def _is_within_root(root: Path, candidate: Path) -> bool:
    try:
        candidate.relative_to(root)
    except ValueError:
        return False
    try:
        return os.path.commonpath([str(root), str(candidate)]) == str(root)
    except ValueError:
        return False


def _has_leading_dash_component(rel_path: Path) -> bool:
    return any(part.startswith("-") for part in rel_path.parts)


def discover_pmlogger_archives(
    archive_dir: Optional[Union[str, os.PathLike]],
    *,
    max_archives: int = _MAX_ARCHIVE_FILES,
) -> List[Path]:
    """Return validated PCP archive base paths (without ``.meta``) strictly inside ``archive_dir``.

    Rejects symlinks resolving outside ``archive_dir``, TOCTOU inode swaps during open,
    and any path component starting with ``-`` (CLI flag injection guard).
    """
    if not archive_dir:
        return []
    raw_dir = str(archive_dir).strip()
    if not raw_dir or raw_dir.lower() in ("off", "none", "0", "false"):
        return []

    try:
        root = Path(raw_dir).resolve(strict=True)
    except OSError:
        return []
    if not root.is_dir():
        return []

    # Auto-resolve `<archive_dir>/<short_hostname>` (e.g. `$PCP_LOG_DIR/pmlogger` on macOS launchd)
    # when the parent directory has no direct `.meta` files of its own.
    short_host = socket.gethostname().split(".", 1)[0].strip()
    if short_host and not short_host.startswith("-") and not any(root.glob("*.meta")):
        host_sub = root / short_host
        try:
            real_sub = host_sub.resolve(strict=True)
            if real_sub.is_dir() and _is_within_root(root, real_sub) and any(real_sub.glob("*.meta")):
                root = real_sub
        except OSError:
            pass

    validated: List[Tuple[float, Path]] = []
    try:
        candidates = sorted(root.rglob("*.meta"))
    except OSError:
        return []

    for meta_path in candidates:
        try:
            # Reject symlinks whose target escapes archive_dir
            real_meta = meta_path.resolve(strict=True)
            if not real_meta.is_file() or not _is_within_root(root, real_meta):
                continue
            rel = real_meta.relative_to(root)
            if _has_leading_dash_component(rel):
                continue

            # Post-open realpath & inode check against TOCTOU symlink swap (O_NOFOLLOW on POSIX)
            st_before = os.lstat(real_meta)
            if os.name != "nt":
                flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                fd = os.open(str(real_meta), flags)
                try:
                    st_fd = os.fstat(fd)
                    if (st_fd.st_dev, st_fd.st_ino) != (st_before.st_dev, st_before.st_ino):
                        continue
                finally:
                    os.close(fd)
            else:
                with open(real_meta, "rb") as fh:
                    real_opened = Path(os.path.realpath(fh.name))
                    if not _is_within_root(root, real_opened):
                        continue

            meta_str = str(real_meta)
            if not meta_str.endswith(".meta"):
                continue
            base_path = Path(meta_str[:-5])
            if not _is_within_root(root, base_path) or base_path.name.startswith("-"):
                continue

            # Verify ALL companion volume/index files (.index, .0, .1, .2, .meta.*, ...) stay inside root
            companion_escape = False
            try:
                companions = list(base_path.parent.glob(f"{base_path.name}.*"))
            except OSError:
                companions = []
            for comp in companions:
                if comp.exists() or comp.is_symlink():
                    try:
                        real_comp = comp.resolve(strict=True)
                        if not _is_within_root(root, real_comp):
                            companion_escape = True
                            break
                    except OSError:
                        companion_escape = True
                        break
            if companion_escape:
                continue

            validated.append((st_before.st_mtime, base_path))
        except OSError:
            continue

    # Keep most recent max_archives, returned in chronological order
    validated.sort(key=lambda item: item[0])
    return [p for _, p in validated[-max_archives:]]


def _parse_float(raw: str) -> Optional[float]:
    s = raw.strip()
    if not s or s in ("?", "N/A", "n/a", "NaN", "nan", "None", "-"):
        return None
    try:
        val = float(s)
    except ValueError:
        return None
    if val != val or val in (float("inf"), float("-inf")):
        return None
    return val


def _classify_column(header_name: str) -> Optional[str]:
    h = header_name.strip().lower()
    if not h or h in ("time", "timestamp"):
        return None
    if "pressure.cpu.some" in h or "psi.cpu.some" in h or h == "cpu.some":
        return "cpu_some"
    if "cpu.busy" in h or h == "cpu_busy_pct":
        return "cpu_busy"
    if "pressure.memory.full" in h or "psi.mem.full" in h or h == "mem.full":
        return "mem_full"
    if "mem.commit_pct" in h or h == "commit_pct":
        return "mem_commit"
    if "mem.avail_pct" in h or "mem.util.available_pct" in h:
        return "mem_avail"
    if "pressure.io.full" in h or "psi.io.full" in h or h == "io.full":
        return "io_full"
    if "disk.dev.await" in h or "disk.all.await" in h or "disk.await" in h or "storage.await" in h:
        return "disk_await"
    if "filesys.full" in h:
        return "filesys_full"
    if "retrans_pct" in h:
        return "tcp_retrans"
    return None


def _is_metric_bad(kind: str, val: float) -> bool:
    if kind == "cpu_some":
        return val >= 25.0
    if kind == "cpu_busy":
        return val >= 95.0
    if kind == "mem_full":
        return val >= 10.0
    if kind == "mem_commit":
        return val >= 95.0
    if kind == "mem_avail":
        return val < 5.0
    if kind == "io_full":
        return val >= 25.0
    if kind == "disk_await":
        return val >= 50.0
    if kind == "filesys_full":
        return val >= 95.0
    if kind == "tcp_retrans":
        return val >= 5.0
    return False


def stream_parse_pmrep_csv(
    line_iter: Iterable[str],
    *,
    horizon_min: int = HORIZON_28D_MIN,
    objective_pct: float = DEFAULT_OBJECTIVE_PCT,
    archive_dir: Optional[str] = None,
    archive_count: int = 1,
) -> Dict[str, object]:
    """Stream-parse ``pmrep -o csv`` lines with O(1) memory counters into 28d Good-Minute SLO stats.

    Preserves 3-state semantics:
    - A minute with at least one valid recognized metric where all exceed no threshold is ``good``.
    - A minute where any recognized metric breaches its Good-Minute threshold is ``bad``.
    - A minute with no parseable recognized metric, plus any missing minutes up to ``horizon_min``,
      counts as ``unknown`` (never counted good).
    """
    horizon_min = max(1, int(horizon_min))
    budget_total = round(horizon_min * (100.0 - objective_pct) / 100.0, 2)

    col_kinds: List[Tuple[int, str]] = []
    header_seen = False
    good_minutes = 0
    bad_minutes = 0
    parsed_unknown = 0
    total_rows = 0
    first_ts: Optional[str] = None
    last_ts: Optional[str] = None
    recent_tail: deque[Optional[int]] = deque(maxlen=360)

    def _safe_lines() -> Iterable[str]:
        for raw_line in line_iter:
            if not raw_line:
                continue
            if len(raw_line) > _MAX_LINE_BYTES:
                continue
            stripped = raw_line.strip()
            if not stripped or stripped.startswith("#"):
                continue
            yield stripped

    reader = csv.reader(_safe_lines())
    for row in reader:
        if not row:
            continue
        if not header_seen:
            # Skip any pmrep units/preamble line that doesn't contain Time/metric columns.
            # Also reject inline nanosecond disk_await headers from `pmrep -o csv --csv-unit-info`
            # (e.g., `disk.dev.await[disk0](nanosec)`) so PCP-BUG-04 ns counters are never misjudged as ms.
            kinds = []
            for idx, col in enumerate(row):
                k = _classify_column(col)
                if k is not None:
                    if k == "disk_await" and _is_nanosecond_unit_cell(_extract_inline_unit(col)):
                        continue
                    kinds.append((idx, k))
            if kinds or row[0].strip().lower() in ("time", "timestamp"):
                col_kinds = kinds
                header_seen = True
            continue

        # Inspect and skip pmrep's optional second header line (units row like ",pct,ms,..." or ",nanosec").
        # Guard against PCP-BUG-04: reject nanosecond `disk.dev.await` columns so raw ns counters are
        # never misjudged against the 50ms threshold (minutes with only rejected ns await become unknown).
        if total_rows == 0 and row[0].strip() == "" and all(_parse_float(c) is None for c in row[1:]):
            filtered_kinds: List[Tuple[int, str]] = []
            for idx, kind in col_kinds:
                unit_cell = row[idx] if idx < len(row) else ""
                if kind == "disk_await" and _is_nanosecond_unit_cell(unit_cell):
                    continue
                filtered_kinds.append((idx, kind))
            col_kinds = filtered_kinds
            continue

        if total_rows >= horizon_min:
            # Cap at horizon_min to bound evaluation strictly to the 28-day window
            break
        total_rows += 1

        ts_cell = row[0].strip() if row else ""
        if ts_cell:
            if first_ts is None:
                first_ts = ts_cell
            last_ts = ts_cell

        any_measured = False
        any_bad = False
        for idx, kind in col_kinds:
            if idx >= len(row):
                continue
            val = _parse_float(row[idx])
            if val is None:
                continue
            any_measured = True
            if _is_metric_bad(kind, val):
                any_bad = True

        if not any_measured:
            parsed_unknown += 1
            recent_tail.append(None)
        elif any_bad:
            bad_minutes += 1
            recent_tail.append(0)
        else:
            good_minutes += 1
            recent_tail.append(1)

    judged_minutes = good_minutes + bad_minutes
    missing_minutes = max(0, horizon_min - total_rows)
    unknown_minutes = parsed_unknown + missing_minutes
    compliance_pct = round(100.0 * good_minutes / judged_minutes, 3) if judged_minutes > 0 else None
    unknown_pct = round(100.0 * unknown_minutes / horizon_min, 2)
    budget_left = round(max(0.0, budget_total - bad_minutes), 2)
    burn_rate_28d = (
        round(bad_minutes / budget_total, 2)
        if judged_minutes > 0 and budget_total > 0
        else None
    )

    return {
        "source": "pmlogger_archive",
        "reason": None,
        "archive_dir": archive_dir,
        "archive_count": archive_count,
        "horizon_min": horizon_min,
        "objective_pct": objective_pct,
        "judged_minutes": judged_minutes,
        "good_minutes": good_minutes,
        "bad_minutes": bad_minutes,
        "unknown_minutes": unknown_minutes,
        "compliance_pct": compliance_pct,
        "unknown_pct": unknown_pct,
        "budget_total_min": budget_total,
        "budget_left_min": budget_left,
        "burn_rate_28d": burn_rate_28d,
        "first_sample_ts": first_ts,
        "last_sample_ts": last_ts,
        "updated_at": round(time.time(), 1),
    }


def query_pmlogger_horizon(
    archive_dir: Optional[Union[str, os.PathLike]],
    *,
    horizon_min: int = HORIZON_28D_MIN,
    objective_pct: float = DEFAULT_OBJECTIVE_PCT,
    pmrep_bin: Optional[str] = None,
    metrics: Sequence[str] = DEFAULT_ARCHIVE_METRICS,
    timeout_sec: float = 20.0,
) -> Dict[str, object]:
    """Discover PCP archives inside ``archive_dir`` and stream-parse 28-day Good-Minute stats via ``pmrep``."""
    dir_str = str(archive_dir) if archive_dir else None
    if not archive_dir:
        return _default_unavailable_payload(
            reason="archive_dir_not_configured",
            horizon_min=horizon_min,
            objective_pct=objective_pct,
            archive_dir=dir_str,
        )

    archives = discover_pmlogger_archives(archive_dir)
    if not archives:
        return _default_unavailable_payload(
            reason="no_valid_archives_found",
            horizon_min=horizon_min,
            objective_pct=objective_pct,
            archive_dir=dir_str,
            archive_count=0,
        )

    pmrep_exe = pmrep_bin or shutil.which("pmrep")
    if not pmrep_exe:
        return _default_unavailable_payload(
            reason="pmrep_not_found_on_path",
            horizon_min=horizon_min,
            objective_pct=objective_pct,
            archive_dir=dir_str,
            archive_count=len(archives),
        )

    # Reject any metric token starting with '-' and always terminate options with '--'
    safe_metrics = [m for m in metrics if m and not m.startswith("-")]
    if not safe_metrics:
        safe_metrics = list(DEFAULT_ARCHIVE_METRICS)

    darwin_conf = resolve_darwin_derived_config()
    pminfo_env = _build_pmrep_env(darwin_conf)
    # Guard against stock macOS PCP-BUG-04: if ANY archive in the folio has nanosec disk.dev.await,
    # substitute Darwin derived archive metrics (or swap disk.dev.await -> darwin.disk.all.await).
    if "disk.dev.await" in safe_metrics and any(
        _archive_disk_await_is_nanosec(arch, env=pminfo_env) for arch in archives
    ):
        if tuple(safe_metrics) == DEFAULT_ARCHIVE_METRICS:
            safe_metrics = list(DARWIN_ARCHIVE_METRICS)
        else:
            safe_metrics = [
                "darwin.disk.all.await" if m == "disk.dev.await" else m for m in safe_metrics
            ]

    # Preserve libpcp's native $PCP_VAR_DIR/config/derived auto-discovery by passing `-e <darwin.conf>`
    # to pmrep rather than clobbering PCP_DERIVED_CONFIG (unless caller explicitly opted out with "").
    sub_env = dict(os.environ)
    cmd = [
        pmrep_exe,
        "-o",
        "csv",
        "--csv-unit-info",
        "-5",
        "-I",
        "-t",
        "60sec",
        "-S",
        "-28days",
    ]
    if darwin_conf is not None and darwin_conf.is_file() and sub_env.get("PCP_DERIVED_CONFIG") != "":
        cmd.extend(["-e", str(darwin_conf)])
    for arch in archives:
        cmd.extend(["-a", str(arch)])
    cmd.extend(["--", *safe_metrics])

    proc: Optional[subprocess.Popen] = None
    timed_out = threading.Event()

    def _kill_on_timeout() -> None:
        timed_out.set()
        if proc is not None and proc.poll() is None:
            try:
                proc.kill()
            except OSError:
                pass

    timer = threading.Timer(max(1.0, float(timeout_sec)), _kill_on_timeout)
    try:
        proc = subprocess.Popen(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            encoding="utf-8",
            errors="replace",
            shell=False,
            env=sub_env,
        )
        timer.start()
        assert proc.stdout is not None
        parsed = stream_parse_pmrep_csv(
            proc.stdout,
            horizon_min=horizon_min,
            objective_pct=objective_pct,
            archive_dir=dir_str,
            archive_count=len(archives),
        )
        # Close stdout before waiting so pmrep exits cleanly if stream stopped early at horizon_min
        try:
            proc.stdout.close()
        except OSError:
            pass
        try:
            proc.wait(timeout=2.0)
        except subprocess.TimeoutExpired:
            try:
                proc.kill()
                proc.wait(timeout=1.0)
            except OSError:
                pass
        if timed_out.is_set():
            return _default_unavailable_payload(
                reason="pmrep_timeout",
                horizon_min=horizon_min,
                objective_pct=objective_pct,
                archive_dir=dir_str,
                archive_count=len(archives),
            )
        if proc.returncode != 0 and parsed["judged_minutes"] == 0:
            return _default_unavailable_payload(
                reason=f"pmrep_exit_{proc.returncode}",
                horizon_min=horizon_min,
                objective_pct=objective_pct,
                archive_dir=dir_str,
                archive_count=len(archives),
            )
        return parsed
    except (OSError, subprocess.SubprocessError) as exc:
        return _default_unavailable_payload(
            reason=f"pmrep_error:{type(exc).__name__}",
            horizon_min=horizon_min,
            objective_pct=objective_pct,
            archive_dir=dir_str,
            archive_count=len(archives),
        )
    finally:
        timer.cancel()
        if proc is not None:
            try:
                if proc.stdout is not None:
                    proc.stdout.close()
            except OSError:
                pass
            if proc.poll() is None:
                try:
                    proc.kill()
                    proc.wait(timeout=1.0)
                except OSError:
                    pass


class PmloggerHorizonReader:
    """Off-hot-path TTL-cached reader for 28-day pmlogger archive SLO horizons."""

    def __init__(
        self,
        archive_dir: Optional[Union[str, os.PathLike]] = None,
        *,
        ttl_sec: float = 300.0,
        horizon_min: int = HORIZON_28D_MIN,
        objective_pct: float = DEFAULT_OBJECTIVE_PCT,
        pmrep_bin: Optional[str] = None,
        timeout_sec: float = 20.0,
    ) -> None:
        env_dir = os.environ.get("PMHOST_PMLOGGER_DIR", "").strip()
        resolved = archive_dir if archive_dir is not None else (env_dir or None)
        if resolved is not None and str(resolved).strip().lower() in ("", "off", "none", "0", "false"):
            resolved = None
        self.archive_dir: Optional[str] = str(resolved) if resolved else None
        self.ttl_sec = max(5.0, float(ttl_sec))
        self.horizon_min = int(horizon_min)
        self.objective_pct = float(objective_pct)
        self.pmrep_bin = pmrep_bin
        self.timeout_sec = float(timeout_sec)

        self._lock = threading.Lock()
        self._last_refresh_mono: float = 0.0
        self._refreshing: bool = False
        self._cached: Dict[str, object] = _default_unavailable_payload(
            reason="archive_dir_not_configured" if not self.archive_dir else "initial_refresh_pending",
            horizon_min=self.horizon_min,
            objective_pct=self.objective_pct,
            archive_dir=self.archive_dir,
        )

    def set_archive_dir(self, archive_dir: Optional[Union[str, os.PathLike]]) -> None:
        with self._lock:
            val = str(archive_dir).strip() if archive_dir else ""
            self.archive_dir = None if (not val or val.lower() in ("off", "none", "0", "false")) else val
            self._last_refresh_mono = 0.0
            self._cached = _default_unavailable_payload(
                reason="archive_dir_not_configured" if not self.archive_dir else "initial_refresh_pending",
                horizon_min=self.horizon_min,
                objective_pct=self.objective_pct,
                archive_dir=self.archive_dir,
            )

    def refresh_now(self) -> Dict[str, object]:
        """Synchronously refresh the 28-day horizon cache and return a copy."""
        result = query_pmlogger_horizon(
            self.archive_dir,
            horizon_min=self.horizon_min,
            objective_pct=self.objective_pct,
            pmrep_bin=self.pmrep_bin,
            timeout_sec=self.timeout_sec,
        )
        with self._lock:
            self._cached = result
            self._last_refresh_mono = time.monotonic()
            self._refreshing = False
            return dict(self._cached)

    def get_horizon_28d(self) -> Dict[str, object]:
        """Non-blocking snapshot accessor: triggers background refresh when TTL expires."""
        now = time.monotonic()
        start_bg = False
        with self._lock:
            if self.archive_dir and not self._refreshing:
                if self._last_refresh_mono == 0.0 or (now - self._last_refresh_mono) >= self.ttl_sec:
                    self._refreshing = True
                    start_bg = True
            snap = dict(self._cached)
        if start_bg:
            t = threading.Thread(target=self._bg_refresh, name="pmhost-pmlogger-horizon", daemon=True)
            t.start()
        return snap

    def _bg_refresh(self) -> None:
        try:
            self.refresh_now()
        except Exception:
            with self._lock:
                self._refreshing = False
