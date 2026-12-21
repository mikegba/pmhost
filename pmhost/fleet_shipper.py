"""Non-blocking authenticated outbound edge shipper for pmhost -> pmfleet.

Posts compact Plane A (metrics & SLIs), Plane B (conditional top-K culprit envelope),
and Plane C (Six-Lens posture & cross-layer infra metadata) heartbeats to pmfleet's
`POST /api/fleet/ingest` endpoint with:
- DNS-rebinding & SSRF protection (resolves target IP first and validates via `ipaddress`)
- Optional HMAC-SHA256 request signing (`X-PMFleet-Timestamp`, `X-PMFleet-Signature`)
- Optional TLS 1.2+ and mutual TLS (mTLS) via stdlib `ssl.SSLContext`
- Capped exponential backoff so upstream outages never block the 1.0s telemetry loop
"""

from __future__ import annotations

import hashlib
import hmac
import http.client
import ipaddress
import json
import os
import platform
import socket
import ssl
import stat
import threading
import time
import uuid
from pathlib import Path
from typing import Callable, Dict, List, Optional, Tuple
from urllib.parse import urlparse


def check_private_key_permissions(key_file: str) -> None:
    """Enforce strict private-key file permissions (<= 0o600) on POSIX platforms."""
    if os.name == "nt":
        return
    st = os.stat(key_file)
    if st.st_mode & (stat.S_IRWXG | stat.S_IRWXO):
        raise PermissionError(
            f"Private key file {key_file!r} has insecure permissions ({oct(stat.S_IMODE(st.st_mode))}); "
            "must be <= 0o600 (chmod 600)."
        )


def build_client_ssl_context(
    *,
    ca_file: Optional[str] = None,
    cert_file: Optional[str] = None,
    key_file: Optional[str] = None,
) -> ssl.SSLContext:
    """Build a hardened TLS 1.2+ client SSLContext with optional mTLS client credentials."""
    ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH, cafile=ca_file)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.check_hostname = True
    if cert_file:
        if key_file:
            check_private_key_permissions(key_file)
        ctx.load_cert_chain(certfile=cert_file, keyfile=key_file)
    return ctx


def _is_blocked_ip(ip_str: str) -> bool:
    """Block cloud metadata, link-local, unspecified, and multicast IPs (SSRF guard)."""
    try:
        addr = ipaddress.ip_address(ip_str.split("%", 1)[0])
    except ValueError:
        return True
    if addr.is_link_local or addr.is_unspecified or addr.is_multicast:
        return True
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        v4 = addr.ipv4_mapped
        if v4.is_link_local or v4.is_unspecified or v4.is_multicast:
            return True
    return False


def resolve_and_validate_target(base_url: str) -> Tuple[str, str, str, int]:
    """Validate URL scheme/host, resolve to concrete IP first, and verify IP against SSRF rules.

    Returns `(scheme, hostname, resolved_ip, port)`.
    """
    parsed = urlparse((base_url or "").strip())
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ValueError(f"Invalid pmfleet URL: {base_url!r}")
    if parsed.username or parsed.password:
        raise ValueError("Embedded credentials are not permitted in pmfleet URL")
    hostname = parsed.hostname.strip().lower().strip("[]")
    if not hostname or hostname in ("metadata.google.internal", "0.0.0.0"):
        raise ValueError(f"Blocked destination host: {hostname!r}")
    port = parsed.port or (443 if parsed.scheme == "https" else 8775)
    if not (1 <= port <= 65535):
        raise ValueError(f"Invalid port: {port}")

    # Direct IP literal check first
    try:
        ipaddress.ip_address(hostname)
        if _is_blocked_ip(hostname):
            raise ValueError(f"Blocked destination IP: {hostname}")
        return parsed.scheme, hostname, hostname, port
    except ValueError as exc:
        if "Blocked destination IP" in str(exc):
            raise

    infos = socket.getaddrinfo(hostname, port, type=socket.SOCK_STREAM)
    if not infos:
        raise ValueError(f"Could not resolve host: {hostname!r}")
    chosen_ip: Optional[str] = None
    for family, _socktype, _proto, _canon, sockaddr in infos:
        ip_str = str(sockaddr[0])
        if _is_blocked_ip(ip_str):
            raise ValueError(f"Host {hostname!r} resolved to blocked IP {ip_str}")
        if chosen_ip is None:
            chosen_ip = ip_str
    if chosen_ip is None:
        raise ValueError(f"No usable IP resolved for {hostname!r}")
    return parsed.scheme, hostname, chosen_ip, port


def sign_fleet_payload(payload_bytes: bytes, secret: str, timestamp: Optional[int] = None) -> Tuple[str, int]:
    """Create a time-windowed HMAC-SHA256 signature over `<timestamp>.<payload_bytes>`."""
    ts = int(time.time()) if timestamp is None else int(timestamp)
    msg = f"{ts}.".encode("utf-8") + payload_bytes
    digest = hmac.new(secret.encode("utf-8"), msg, hashlib.sha256).hexdigest()
    return digest, ts


def stable_local_machine_id() -> str:
    """Resolve a deterministic local machine identity across Linux, Windows, and macOS."""
    for p in (Path("/etc/machine-id"), Path("/var/lib/dbus/machine-id")):
        try:
            val = p.read_text(encoding="utf-8").strip()
            if val:
                return val[:64]
        except OSError:
            pass
    if os.name == "nt":
        try:
            import winreg

            with winreg.OpenKey(
                winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Cryptography", 0, winreg.KEY_READ
            ) as k:
                guid, _ = winreg.QueryValueEx(k, "MachineGuid")
                if guid:
                    return str(guid).strip()[:64]
        except Exception:
            pass
    raw = f"{platform.node()}:{uuid.getnode()}".encode("utf-8")
    return hashlib.sha256(raw).hexdigest()[:32]


def build_fleet_heartbeat_payload(
    snap: Dict[str, object],
    *,
    host_id: str,
    machine_id: str,
    boot_id: str,
    role: str = "workstation",
    az: str = "local-az1",
    rack: str = "R01",
    pmhost_url: str = "http://127.0.0.1:8765",
) -> Dict[str, object]:
    """Map a live pmhost `/api/stats` snapshot into pmfleet's `/api/fleet/ingest` schema."""
    plat = snap.get("platform") if isinstance(snap.get("platform"), dict) else {}
    os_kind = str(plat.get("os") or ("linux" if os.name != "nt" else "windows"))
    prov = plat.get("provenance") if isinstance(plat.get("provenance"), dict) else {}
    psi_native = str(prov.get("psi") or "").startswith("measured")

    cpu = snap.get("cpu") if isinstance(snap.get("cpu"), dict) else {}
    mem = snap.get("memory") if isinstance(snap.get("memory"), dict) else {}
    disk = snap.get("disk") if isinstance(snap.get("disk"), dict) else {}
    net = snap.get("network") if isinstance(snap.get("network"), dict) else {}
    psi = snap.get("psi") if isinstance(snap.get("psi"), dict) else {}
    slo = snap.get("slo") if isinstance(snap.get("slo"), dict) else {}
    procs = snap.get("processes") if isinstance(snap.get("processes"), dict) else {}
    posture = snap.get("posture") if isinstance(snap.get("posture"), dict) else None

    mem_full_arr = psi.get("memory.full") if isinstance(psi.get("memory.full"), list) else [0.0]
    mem_full = float(mem_full_arr[0]) if mem_full_arr and mem_full_arr[0] is not None else 0.0
    total_gb = float(mem.get("total_gb") or 1.0)
    avail_gb = float(mem.get("avail_gb") or 0.0)
    avail_pct = round(max(0.0, min(100.0, (avail_gb / max(0.001, total_gb)) * 100.0)), 2)

    vols = disk.get("volumes") if isinstance(disk.get("volumes"), list) else []
    max_fs_pct = max((float(v.get("used_pct") or 0.0) for v in vols if isinstance(v, dict)), default=0.0)
    state_counts = net.get("state_counts") if isinstance(net.get("state_counts"), dict) else {}

    metrics: Dict[str, Optional[float]] = {
        "cpu.busy_pct": float(cpu.get("total_pct") or 0.0),
        "cpu.irq_max_pct": float(cpu.get("dpc_p99_pct") or cpu.get("dpc_pct") or 0.0),
        "cpu.runq_per_core": float(cpu.get("runq_per_core") or 0.0),
        "cpu.steal_pct": float(cpu.get("steal_pct") or 0.0),
        "psi.mem_full_pct": mem_full,
        "mem.avail_pct": avail_pct,
        "storage.await_ms": max(
            float(disk.get("read_await_ms") or 0.0),
            float(disk.get("write_await_ms") or 0.0),
        ),
        "storage.util_pct": float(disk.get("active_pct") or 0.0),
        "filesys.full_pct": max_fs_pct,
        "tcp.retrans_pct": float(net["retrans_pct"]) if net.get("retrans_pct") is not None else 0.0,
        "tcp.srtt_ms": float(net["rtt_p50_ms"]) if net.get("rtt_p50_ms") is not None else None,
        "socket.close_wait": float(state_counts.get("CLOSE_WAIT") or 0),
    }

    slis_map: Dict[str, Optional[bool]] = {}
    breached_slis: List[str] = []
    for item in (slo.get("slis") or []):
        if isinstance(item, dict) and item.get("id"):
            sid = str(item["id"])
            val = item.get("good")
            slis_map[sid] = val if isinstance(val, bool) else None
            if val is False:
                breached_slis.append(sid)

    culprit_envelope: Optional[Dict[str, object]] = None
    if breached_slis:
        top_procs: List[Dict[str, object]] = []
        for p in (procs.get("top_cpu") or [])[:5]:
            if isinstance(p, dict):
                top_procs.append(
                    {
                        "pid": int(p.get("pid") or 0),
                        "comm": str(p.get("name") or "unknown")[:64],
                        "service": role[:32],
                        "cpu_pct": float(p.get("cpu_pct") or 0.0),
                        "rss_gb": round(float(p.get("rss_mb") or 0.0) / 1024.0, 2),
                        "io_mb_s": 0.0,
                    }
                )
        top_sockets: List[Dict[str, object]] = []
        for sk in (net.get("sockets") or [])[:5]:
            if isinstance(sk, dict):
                top_sockets.append(
                    {
                        "pid": int(sk.get("pid") or 0),
                        "process": str(sk.get("process") or "unknown")[:64],
                        "local": str(sk.get("local") or "")[:64],
                        "remote": str(sk.get("remote") or "")[:64],
                        "state": str(sk.get("state") or "")[:16],
                        "srtt_ms": sk.get("rtt_ms"),
                    }
                )
        primary_domain = "cpu"
        if "SLI-A6" in breached_slis:
            primary_domain = "storage"
        elif "SLI-A5" in breached_slis:
            primary_domain = "memory"
        elif "SLI-A7" in breached_slis:
            primary_domain = "network"
        culprit_envelope = {
            "severity": "CRITICAL" if len(breached_slis) >= 2 else "WARNING",
            "primary_domain": primary_domain,
            "breached_slis": breached_slis[:8],
            "top_processes": top_procs,
            "top_sockets": top_sockets,
        }

    infra_meta = posture.get("infra") if isinstance(posture, dict) and isinstance(posture.get("infra"), dict) else None

    payload: Dict[str, object] = {
        "host_id": host_id,
        "machine_id": machine_id,
        "hostname": str(snap.get("hostname") or host_id),
        "os_kind": os_kind,
        "boot_id": boot_id,
        "role": role,
        "az": az,
        "rack": rack,
        "pmhost_url": pmhost_url,
        "psi_native": psi_native,
        "metrics": metrics,
        "slis": slis_map,
        "provenance": {str(k): str(v) for k, v in prov.items()},
    }
    if posture is not None:
        payload["posture"] = posture
    if infra_meta is not None:
        payload["infra_meta"] = infra_meta
    if culprit_envelope is not None:
        payload["culprit_envelope"] = culprit_envelope
    return payload


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPSConnection connecting to a pre-validated IP while preserving SNI/hostname verification."""

    def __init__(
        self,
        resolved_ip: str,
        server_hostname: str,
        port: int,
        *,
        timeout: float,
        context: ssl.SSLContext,
    ) -> None:
        super().__init__(server_hostname, port=port, timeout=timeout, context=context)
        self._resolved_ip = resolved_ip
        self._sni_hostname = server_hostname

    def connect(self) -> None:
        raw_sock = socket.create_connection((self._resolved_ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(raw_sock, server_hostname=self._sni_hostname)


def ship_heartbeat_once(
    base_url: str,
    payload: Dict[str, object],
    *,
    hmac_secret: Optional[str] = None,
    ssl_context: Optional[ssl.SSLContext] = None,
    timeout_sec: float = 2.0,
) -> Tuple[bool, Optional[str]]:
    """Send a single signed Plane A/B/C heartbeat to `POST <base_url>/api/fleet/ingest`."""
    try:
        scheme, hostname, resolved_ip, port = resolve_and_validate_target(base_url)
    except Exception as exc:
        return False, str(exc)

    raw_bytes = json.dumps(payload).encode("utf-8")
    if len(raw_bytes) > 256 * 1024:
        return False, "payload_exceeds_256kib"

    headers = {
        "Host": f"{hostname}:{port}",
        "Content-Type": "application/json; charset=utf-8",
        "Content-Length": str(len(raw_bytes)),
    }
    if hmac_secret:
        sig, ts = sign_fleet_payload(raw_bytes, hmac_secret)
        headers["X-PMFleet-Signature"] = sig
        headers["X-PMFleet-Timestamp"] = str(ts)

    conn: Optional[http.client.HTTPConnection] = None
    try:
        if scheme == "https":
            ctx = ssl_context or build_client_ssl_context()
            conn = _PinnedHTTPSConnection(
                resolved_ip, hostname, port, timeout=timeout_sec, context=ctx
            )
        else:
            conn = http.client.HTTPConnection(resolved_ip, port, timeout=timeout_sec)
        conn.request("POST", "/api/fleet/ingest", body=raw_bytes, headers=headers)
        resp = conn.getresponse()
        resp.read(64 * 1024)
        if resp.status != 200:
            return False, f"http_{resp.status}"
        return True, None
    except Exception as exc:
        return False, str(exc)
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


class FleetEdgeShipper:
    """Dedicated background thread shipping pmhost snapshots to pmfleet with capped backoff."""

    def __init__(
        self,
        snapshot_fn: Callable[[], Dict[str, object]],
        *,
        pmfleet_url: str,
        host_id: Optional[str] = None,
        machine_id: Optional[str] = None,
        boot_id: Optional[str] = None,
        role: str = "workstation",
        az: str = "local-az1",
        rack: str = "R01",
        pmhost_url: str = "http://127.0.0.1:8765",
        hmac_secret: Optional[str] = None,
        interval_sec: float = 5.0,
        timeout_sec: float = 2.0,
        ssl_context: Optional[ssl.SSLContext] = None,
    ) -> None:
        self._snapshot_fn = snapshot_fn
        self.pmfleet_url = pmfleet_url
        self.host_id = (host_id or platform.node() or "pmhost-edge").strip()[:64]
        self.machine_id = machine_id or stable_local_machine_id()
        self.boot_id = boot_id or f"boot-{int(time.time())}"
        self.role = role[:32]
        self.az = az[:32]
        self.rack = rack[:16]
        self.pmhost_url = pmhost_url
        self.hmac_secret = hmac_secret
        self.interval_sec = max(1.0, float(interval_sec))
        self.timeout_sec = max(0.5, float(timeout_sec))
        self.ssl_context = ssl_context

        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._lock = threading.Lock()
        self.sent_ok = 0
        self.sent_err = 0
        self.last_error: Optional[str] = None
        self.last_sent_ts: Optional[float] = None

    def ship_once(self) -> Tuple[bool, Optional[str]]:
        snap = self._snapshot_fn()
        payload = build_fleet_heartbeat_payload(
            snap,
            host_id=self.host_id,
            machine_id=self.machine_id,
            boot_id=self.boot_id,
            role=self.role,
            az=self.az,
            rack=self.rack,
            pmhost_url=self.pmhost_url,
        )
        ok, err = ship_heartbeat_once(
            self.pmfleet_url,
            payload,
            hmac_secret=self.hmac_secret,
            ssl_context=self.ssl_context,
            timeout_sec=self.timeout_sec,
        )
        with self._lock:
            if ok:
                self.sent_ok += 1
                self.last_error = None
                self.last_sent_ts = time.time()
            else:
                self.sent_err += 1
                self.last_error = err
        return ok, err

    def start(self) -> None:
        if self._thread is not None and self._thread.is_alive():
            return
        self._stop.clear()

        def _loop() -> None:
            backoff = self.interval_sec
            while not self._stop.is_set():
                ok, _err = self.ship_once()
                if ok:
                    backoff = self.interval_sec
                else:
                    backoff = min(60.0, max(self.interval_sec, backoff * 2.0))
                self._stop.wait(backoff)

        self._thread = threading.Thread(target=_loop, name="pmhost-fleet-shipper", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        self._stop.set()
        t = self._thread
        if t is not None and t is not threading.current_thread():
            t.join(timeout=2.0)
