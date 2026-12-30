"""Hardened HTTP/HTTPS PMAPI client for querying local or remote PCP pmcd via pmproxy.

Intentionally vendored as a lean, zero-dependency Python 3.12+ stdlib module to preserve
standalone repository isolation between `pmhost` and `pmfleet`.

Key Contracts:
- Opens persistent PCP contexts via ``GET /pmapi/context?hostspec=<target>&polltimeout=<sec>``.
- Keeps HTTP/1.1 connections alive (never sends ``Connection: close``), avoiding upstream
  PCP 7.1.1 chunked-response truncation on Linux ``pmproxy``.
- Discovers available OS-specific metrics once per context via ``/pmapi/metric`` so Windows
  (``pmdawindows``), Linux (``pmdalinux``), and macOS (``pmdadarwin``) targets fetch only
  supported metrics with exact PCP unit scaling and counter-rate normalization.
- Validates both ``pmproxy_url`` (DNS-first IP-pinned SSRF guard) and ``hostspec``
  (syntactic injection & metadata/link-local blocklist).
"""

from __future__ import annotations

import http.client
import ipaddress
import json
import math
import os
import re
import socket
import ssl
import threading
import time
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple
from urllib.parse import quote, urlparse

DEFAULT_PMCD_HOST = "127.0.0.1:44321"
DEFAULT_PMPROXY_URL = "http://127.0.0.1:44322"
MAX_PMAPI_RESPONSE_BYTES = 2 * 1024 * 1024  # 2 MiB safety cap
_HOSTSPEC_FORBIDDEN_RE = re.compile(r"[\s?#&/\\@'\";\x00-\x1f\x7f]")
_ARCHIVE_FORBIDDEN_RE = re.compile(r"[?#&'\";\x00-\x1f\x7f]")
_UINT32_MOD = 1 << 32


class PmapiError(Exception):
    """Raised when pmproxy/pmcd is unreachable, invalid, or returns an unusable reply."""


def _is_blocked_ip(ip_obj: ipaddress.IPv4Address | ipaddress.IPv6Address) -> bool:
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped
    return bool(ip_obj.is_link_local or ip_obj.is_unspecified or ip_obj.is_multicast)


def _is_blocked_host_literal(hostname: str) -> bool:
    h = (hostname or "").strip().lower().strip("[]")
    if not h:
        return True
    if h in ("metadata.google.internal", "metadata.goog", "metadata", "0.0.0.0", "::"):
        return True
    if h.isdigit():
        try:
            n = int(h)
            return True if not (0 <= n <= 0xFFFFFFFF) else _is_blocked_ip(ipaddress.IPv4Address(n))
        except ValueError:
            return True
    try:
        return _is_blocked_ip(ipaddress.ip_address(h))
    except ValueError:
        pass
    try:
        packed = socket.inet_aton(h)
        return _is_blocked_ip(ipaddress.IPv4Address(packed))
    except OSError:
        pass
    return h.startswith("169.254.") or h.startswith("fe80:")


def _extract_host_from_hostspec(hostspec: str) -> str:
    hs = hostspec.strip()
    if hs.lower() in ("local:", "local"):
        return "localhost"
    if hs.startswith("["):
        end = hs.find("]")
        return hs[1:end] if end > 1 else hs
    if hs.count(":") == 1:
        host_part, port_part = hs.rsplit(":", 1)
        if port_part.isdigit():
            return host_part
    return hs


def validate_hostspec(hostspec: str) -> str:
    """Validate a PCP pmcd hostspec (e.g. ``127.0.0.1:44321``, ``sql-01.internal``, ``[::1]:44321``)."""
    hs = (hostspec or "").strip()
    if not hs or len(hs) > 255:
        raise ValueError("Invalid pmcd hostspec: empty or too long")
    if _HOSTSPEC_FORBIDDEN_RE.search(hs):
        raise ValueError(f"Invalid pmcd hostspec contains forbidden characters: {hs!r}")
    if hs.lower().startswith(("http:", "https:", "file:", "ftp:")):
        raise ValueError(f"Invalid pmcd hostspec must not contain URL scheme: {hs!r}")
    if hs.lower() in ("local:", "local"):
        return "local:"
    bare_host = _extract_host_from_hostspec(hs)
    if _is_blocked_host_literal(bare_host):
        raise ValueError(f"Blocked SSRF/metadata pmcd hostspec: {hs!r}")
    if hs.startswith("["):
        m_v6 = re.match(r"^\[([^\]]+)\](?::(\d{1,5}))?$", hs)
        if not m_v6:
            raise ValueError(f"Invalid bracketed IPv6 hostspec: {hs!r}")
        if m_v6.group(2) is not None and not (1 <= int(m_v6.group(2)) <= 65535):
            raise ValueError(f"Invalid pmcd port in hostspec: {hs!r}")
    elif ":" in hs and hs.count(":") == 1:
        _, port_s = hs.rsplit(":", 1)
        if not port_s.isdigit() or not (1 <= int(port_s) <= 65535):
            raise ValueError(f"Invalid pmcd port in hostspec: {hs!r}")
    return hs


def is_localhost_hostspec(hostspec: str) -> bool:
    """Return True strictly when hostspec targets the local host."""
    hs = (hostspec or "").strip().lower()
    if hs in ("local:", "local"):
        return True
    bare = _extract_host_from_hostspec(hs).lower().strip("[]")
    return bare in ("127.0.0.1", "localhost", "::1")


def validate_archivefile(archivefile: str, allowed_root: str | os.PathLike) -> str:
    """Validate and canonicalize a PCP pmlogger archive path strictly within `allowed_root`.

    Defends against `..` traversal, prefix tricks (`/tmp/arc` vs `/tmp/archive`), query-param
    injection, and symlink escapes via `os.path.realpath()` + `os.path.commonpath()`.
    """
    raw = (archivefile or "").strip()
    if not raw or len(raw) > 512:
        raise ValueError("Invalid archivefile path: empty or too long")
    if _ARCHIVE_FORBIDDEN_RE.search(raw):
        raise ValueError(f"Invalid archivefile contains forbidden characters: {raw!r}")
    parts = re.split(r"[\\/]+", raw)
    if ".." in parts:
        raise ValueError(f"Archive path traversal ('..') is forbidden: {raw!r}")
    root_str = os.fspath(allowed_root) if allowed_root is not None else ""
    if not str(root_str).strip():
        raise ValueError("Archive replay requires an explicit allowed_archive_root directory")

    real_root = os.path.realpath(str(root_str))
    candidate = raw if os.path.isabs(raw) else os.path.join(real_root, raw)
    real_target = os.path.realpath(candidate)

    norm_root = os.path.normcase(real_root)
    norm_target = os.path.normcase(real_target)
    try:
        common = os.path.commonpath([norm_root, norm_target])
    except ValueError as exc:
        raise ValueError(f"Archive path {raw!r} is outside allowed root {real_root!r}") from exc
    if common != norm_root or norm_target == norm_root:
        raise ValueError(f"Archive path {raw!r} escapes allowed root {real_root!r}")
    return real_target


def _is_loopback_ip(pinned_ip: str) -> bool:
    try:
        ip_obj = ipaddress.ip_address(pinned_ip.split("%", 1)[0])
        if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
            ip_obj = ip_obj.ipv4_mapped
        return bool(ip_obj.is_loopback)
    except ValueError:
        return False


def format_host_header(hostname: str, port: int) -> str:
    h = hostname.strip("[]")
    return f"[{h}]:{port}" if ":" in h else f"{h}:{port}"


def resolve_and_validate_pmproxy_url(
    pmproxy_url: str,
    *,
    allow_insecure_pmproxy: bool = False,
) -> Tuple[str, str, str, int]:
    """Validate and DNS-resolve a pmproxy HTTP/HTTPS base URL against SSRF/DNS-rebinding."""
    parsed = urlparse((pmproxy_url or "").strip())
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError(f"Invalid pmproxy URL: {pmproxy_url!r}")
    if parsed.username or parsed.password:
        raise ValueError("Embedded credentials are not permitted in pmproxy URL")
    hostname = parsed.hostname
    if _is_blocked_host_literal(hostname):
        raise ValueError(f"Blocked SSRF pmproxy host: {hostname!r}")
    if parsed.port is not None:
        if not (1 <= parsed.port <= 65535):
            raise ValueError(f"Invalid pmproxy port: {parsed.port}")
        port = parsed.port
    else:
        port = 443 if parsed.scheme == "https" else 44322
    try:
        infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    except OSError as exc:
        raise PmapiError(f"pmproxy DNS resolution failed for {hostname}: {exc}") from exc
    if not infos:
        raise PmapiError(f"pmproxy DNS returned no records for {hostname}")
    pinned_ip: Optional[str] = None
    for info in infos:
        raw_ip = str(info[4][0]).split("%", 1)[0]
        ip_obj = ipaddress.ip_address(raw_ip)
        if _is_blocked_ip(ip_obj):
            raise ValueError(f"pmproxy resolved to blocked IP {raw_ip}")
        if pinned_ip is None:
            pinned_ip = raw_ip
    assert pinned_ip is not None
    if parsed.scheme == "http" and not allow_insecure_pmproxy and not _is_loopback_ip(pinned_ip):
        raise ValueError(
            f"Refusing plaintext http:// pmproxy URL for non-loopback host {hostname!r} ({pinned_ip}); "
            "use https:// with TLS or pass --allow-insecure-pmproxy explicitly"
        )
    return parsed.scheme, hostname, pinned_ip, port


def scale_time_to_seconds(val: float, units: str) -> float:
    """Convert a PCP time metric value into seconds using its `/pmapi/metric` units string."""
    u = (units or "").strip().lower()
    if "nanosec" in u:
        return val * 1e-9
    if "microsec" in u:
        return val * 1e-6
    if "millisec" in u:
        return val * 1e-3
    if "min" in u:
        return val * 60.0
    if "hour" in u:
        return val * 3600.0
    return val


def scale_space_to_bytes(val: float, units: str) -> float:
    """Convert a PCP space metric value into bytes using its `/pmapi/metric` units string."""
    u = (units or "").strip().lower()
    if "tbyte" in u:
        return val * (1024.0**4)
    if "gbyte" in u:
        return val * (1024.0**3)
    if "mbyte" in u:
        return val * (1024.0**2)
    if "kbyte" in u:
        return val * 1024.0
    return val


class CounterRateTracker:
    """Computes counter rates `(cur - prev) / dt` with 32-bit wrap support and honest None on reset."""

    def __init__(self) -> None:
        self._prev: Dict[Tuple[str, Optional[int]], Tuple[float, float]] = {}

    def clear(self) -> None:
        self._prev.clear()

    def clear_metric(self, metric: str) -> None:
        stale = [k for k in self._prev if k[0] == metric]
        for k in stale:
            self._prev.pop(k, None)

    def prune_metric_instances(self, metric: str, active_insts: Iterable[Optional[int]]) -> None:
        keep = set(active_insts)
        stale = [k for k in self._prev if k[0] == metric and k[1] not in keep]
        for k in stale:
            self._prev.pop(k, None)

    def update(
        self,
        metric: str,
        inst: Optional[int],
        value: float,
        ts: float,
        *,
        metric_type: str = "u64",
    ) -> Optional[float]:
        if not math.isfinite(value) or not math.isfinite(ts):
            return None
        key = (metric, inst)
        prev = self._prev.get(key)
        self._prev[key] = (value, ts)
        if prev is None:
            return None
        prev_val, prev_ts = prev
        dt = ts - prev_ts
        if dt <= 0.0:
            return None
        delta = value - prev_val
        if delta < 0.0:
            # Handle genuine 32-bit unsigned counter wraparound only when both values fit in uint32
            mt = (metric_type or "").lower()
            if (
                mt in ("u32", "32")
                and (1 << 31) < prev_val < _UINT32_MOD
                and 0.0 <= value < _UINT32_MOD
            ):
                delta = (value + _UINT32_MOD) - prev_val
                if delta < 0.0:
                    return None
            else:
                return None
        return delta / dt


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection connecting to a pre-validated IP while preserving original SNI hostname."""

    def __init__(
        self,
        pinned_ip: str,
        port: int,
        *,
        sni_hostname: str,
        timeout: float,
        context: Optional[ssl.SSLContext] = None,
    ) -> None:
        super().__init__(pinned_ip, port, timeout=timeout, context=context)
        self._sni_hostname = sni_hostname

    def connect(self) -> None:
        sock = socket.create_connection((self.host, self.port), self.timeout, self.source_address)
        if self._tunnel_host:
            self.sock = sock
            self._tunnel()
        self.sock = self._context.wrap_socket(sock, server_hostname=self._sni_hostname)


class PmcdPmapiClient:
    """Thread-safe keep-alive HTTP/HTTPS PMAPI client targeting a specific pmcd or pmlogger archive via pmproxy."""

    def __init__(
        self,
        pmproxy_url: str = DEFAULT_PMPROXY_URL,
        hostspec: str = DEFAULT_PMCD_HOST,
        *,
        archivefile: Optional[str] = None,
        allowed_archive_root: Optional[str | os.PathLike] = None,
        timeout_sec: float = 1.5,
        polltimeout: int = 30,
        ssl_context: Optional[ssl.SSLContext] = None,
        auth_token: Optional[str] = None,
        allow_insecure_pmproxy: bool = False,
    ) -> None:
        self.pmproxy_url = (pmproxy_url or DEFAULT_PMPROXY_URL).strip().rstrip("/")
        self.archivefile: Optional[str] = None
        if archivefile is not None and str(archivefile).strip():
            if allowed_archive_root is None:
                raise ValueError("allowed_archive_root is required when archivefile is specified")
            self.archivefile = validate_archivefile(str(archivefile), allowed_archive_root)
            self.hostspec = f"archive:{os.path.basename(self.archivefile)}"
        else:
            self.hostspec = validate_hostspec(hostspec)
        self.timeout_sec = max(0.2, float(timeout_sec))
        self.polltimeout = max(10, min(300, int(polltimeout)))
        self.ssl_context = ssl_context
        self.auth_token: Optional[str] = (auth_token or "").strip() or None
        self.allow_insecure_pmproxy = bool(allow_insecure_pmproxy)

        self._lock = threading.Lock()
        self._conn: Optional[http.client.HTTPConnection] = None
        self._host_header: str = ""
        self._context_id: Optional[int] = None
        self._context_labels: Dict[str, Any] = {}
        self._resolved_hostspec: str = self.hostspec
        self._metric_meta: Dict[str, Dict[str, Any]] = {}
        self._indom_cache: Dict[str, Tuple[float, Dict[int, str]]] = {}
        self.rates = CounterRateTracker()

    @property
    def context_labels(self) -> Dict[str, Any]:
        with self._lock:
            return dict(self._context_labels)

    @property
    def metric_meta(self) -> Dict[str, Dict[str, Any]]:
        with self._lock:
            return dict(self._metric_meta)

    def _close_conn_unlocked(self) -> None:
        if self._conn is not None:
            try:
                self._conn.close()
            except Exception:
                pass
            self._conn = None

    def close(self) -> None:
        """Close the keep-alive connection and clear cached PMAPI context state."""
        with self._lock:
            self._close_conn_unlocked()
            self._context_id = None
            self._indom_cache.clear()
            self.rates.clear()

    def _ensure_conn_unlocked(self) -> http.client.HTTPConnection:
        if self._conn is not None:
            return self._conn
        scheme, hostname, pinned_ip, port = resolve_and_validate_pmproxy_url(
            self.pmproxy_url,
            allow_insecure_pmproxy=self.allow_insecure_pmproxy,
        )
        self._host_header = format_host_header(hostname, port)
        if scheme == "https":
            ctx = self.ssl_context
            if ctx is None:
                ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH)
                ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            self._conn = _PinnedHTTPSConnection(
                pinned_ip,
                port,
                sni_hostname=hostname,
                timeout=self.timeout_sec,
                context=ctx,
            )
        else:
            self._conn = http.client.HTTPConnection(pinned_ip, port, timeout=self.timeout_sec)
        return self._conn

    def _get_json_unlocked(self, path: str) -> Tuple[int, Dict[str, Any]]:
        last_exc: Optional[Exception] = None
        for attempt in range(2):
            reused_conn = self._conn is not None
            conn = self._ensure_conn_unlocked()
            try:
                # Never send Connection: close (avoids PCP 7.1.1 chunked truncation)
                headers = {"Host": self._host_header, "Accept": "application/json"}
                if self.auth_token:
                    headers["Authorization"] = f"Bearer {self.auth_token}"
                conn.request("GET", path, headers=headers)
                resp = conn.getresponse()
                raw = resp.read(MAX_PMAPI_RESPONSE_BYTES + 1)
                if len(raw) > MAX_PMAPI_RESPONSE_BYTES:
                    self._close_conn_unlocked()
                    raise PmapiError("PMAPI response exceeded 2 MiB safety cap")
                status = resp.status
                if not raw:
                    return status, {}
                data = json.loads(raw.decode("utf-8", errors="replace"))
                if not isinstance(data, dict):
                    raise PmapiError("PMAPI JSON root must be an object")
                return status, data
            except (TimeoutError, socket.timeout) as exc:
                # Never retry a full timeout: fails fast instead of doubling latency
                self._close_conn_unlocked()
                raise PmapiError(f"PMAPI request timed out: {exc}") from exc
            except (
                http.client.RemoteDisconnected,
                http.client.BadStatusLine,
                ConnectionResetError,
                BrokenPipeError,
            ) as exc:
                # Retry once only when a stale keep-alive socket was dropped by peer
                self._close_conn_unlocked()
                last_exc = exc
                if attempt == 0 and reused_conn:
                    continue
                raise PmapiError(f"PMAPI transport error: {exc}") from exc
            except (http.client.HTTPException, OSError) as exc:
                self._close_conn_unlocked()
                raise PmapiError(f"PMAPI transport error: {exc}") from exc
            except ValueError as exc:
                self._close_conn_unlocked()
                raise PmapiError(f"PMAPI invalid JSON: {exc}") from exc
        raise PmapiError(f"PMAPI request failed: {last_exc}")

    def open_context(self) -> int:
        """Open (or re-open) a PCP PMAPI context targeting `self.hostspec`."""
        with self._lock:
            return self._open_context_unlocked()

    def _open_context_unlocked(self) -> int:
        if self.archivefile:
            qs = f"archivefile={quote(self.archivefile, safe=':/\\.-_')}&polltimeout={self.polltimeout}"
        else:
            qs = f"hostspec={quote(self.hostspec, safe=':.[]-')}&polltimeout={self.polltimeout}"
        status, data = self._get_json_unlocked(f"/pmapi/context?{qs}")
        if status in (401, 403):
            msg = data.get("message") or f"HTTP {status}"
            raise PmapiError(f"PMAPI authentication failed for {self.hostspec}: {msg}")
        if status != 200 or not isinstance(data.get("context"), int):
            msg = data.get("message") or f"HTTP {status}"
            raise PmapiError(f"Failed to open PMAPI context for {self.hostspec}: {msg}")
        self._context_id = int(data["context"])
        self._resolved_hostspec = str(data.get("hostspec") or self.hostspec)
        labels = data.get("labels")
        self._context_labels = dict(labels) if isinstance(labels, dict) else {}
        return self._context_id

    def discover_metrics(self, candidate_names: Sequence[str]) -> Dict[str, Dict[str, Any]]:
        """Probe `/pmapi/metric` to discover available metrics, units, semantics, and indoms."""
        unique = [n for n in dict.fromkeys(candidate_names) if n]
        if not unique:
            return {}
        with self._lock:
            if self._context_id is None:
                self._open_context_unlocked()
            discovered: Dict[str, Dict[str, Any]] = {}
            chunk_size = 40
            for i in range(0, len(unique), chunk_size):
                chunk = unique[i : i + chunk_size]
                names_param = quote(",".join(chunk), safe=",._-")
                status, data = self._get_json_unlocked(
                    f"/pmapi/metric?context={self._context_id}&names={names_param}"
                )
                if status == 410 or (status == 400 and "context" in str(data.get("message") or "").lower()):
                    # Context may have expired; re-open once
                    self._open_context_unlocked()
                    status, data = self._get_json_unlocked(
                        f"/pmapi/metric?context={self._context_id}&names={names_param}"
                    )
                if status != 200:
                    continue
                for item in data.get("metrics") or []:
                    if isinstance(item, dict) and item.get("name"):
                        nm = str(item["name"])
                        meta = {
                            "name": nm,
                            "type": str(item.get("type") or ""),
                            "sem": str(item.get("sem") or ""),
                            "units": str(item.get("units") or ""),
                            "indom": str(item["indom"]) if item.get("indom") is not None else None,
                            "pmid": str(item.get("pmid") or ""),
                        }
                        discovered[nm] = meta
                        self._metric_meta[nm] = meta
            return discovered

    def get_indom(self, indom: str, *, ttl_sec: float = 60.0) -> Dict[int, str]:
        """Fetch and TTL-cache external instance names for a PCP instance domain."""
        if not indom:
            return {}
        now = time.monotonic()
        with self._lock:
            cached = self._indom_cache.get(indom)
            if cached is not None and (now - cached[0]) < ttl_sec:
                return dict(cached[1])
            if self._context_id is None:
                self._open_context_unlocked()
            indom_q = quote(indom, safe=".")
            status, data = self._get_json_unlocked(
                f"/pmapi/indom?context={self._context_id}&indom={indom_q}"
            )
            if status == 410 or (status == 400 and "context" in str(data.get("message") or "").lower()):
                self._open_context_unlocked()
                status, data = self._get_json_unlocked(
                    f"/pmapi/indom?context={self._context_id}&indom={indom_q}"
                )
            mapping: Dict[int, str] = {}
            if status == 200:
                for inst in data.get("instances") or []:
                    if isinstance(inst, dict) and isinstance(inst.get("instance"), int):
                        mapping[int(inst["instance"])] = str(inst.get("name") or inst["instance"])
            self._indom_cache[indom] = (now, mapping)
            return dict(mapping)

    def fetch(self, names: Sequence[str]) -> Tuple[float, Dict[str, List[Tuple[Optional[int], Any]]]]:
        """Execute a batched `/pmapi/fetch` and return `(timestamp_sec, {metric: [(inst, val), ...]})`."""
        unique = [n for n in dict.fromkeys(names) if n]
        if not unique:
            return time.time(), {}
        names_param = quote(",".join(unique), safe=",._-")
        with self._lock:
            if self._context_id is None:
                self._open_context_unlocked()
            status, data = self._get_json_unlocked(
                f"/pmapi/fetch?context={self._context_id}&names={names_param}"
            )
            if status == 410 or (status == 400 and "context" in str(data.get("message") or "").lower()):
                self._open_context_unlocked()
                status, data = self._get_json_unlocked(
                    f"/pmapi/fetch?context={self._context_id}&names={names_param}"
                )
            if status != 200:
                msg = data.get("message") or f"HTTP {status}"
                raise PmapiError(f"PMAPI fetch failed ({self.hostspec}): {msg}")
            ts = float(data.get("timestamp") or time.time())
            values_out: Dict[str, List[Tuple[Optional[int], Any]]] = {}
            for item in data.get("values") or []:
                if not isinstance(item, dict) or not item.get("name"):
                    continue
                nm = str(item["name"])
                inst_list: List[Tuple[Optional[int], Any]] = []
                for inst_row in item.get("instances") or []:
                    if not isinstance(inst_row, dict):
                        continue
                    iid = inst_row.get("instance")
                    inst_id = int(iid) if isinstance(iid, int) else None
                    inst_list.append((inst_id, inst_row.get("value")))
                values_out[nm] = inst_list
            return ts, values_out
