"""
PCP pmproxy enrichment bridge.

When a pmproxy for THIS host is reachable, a background poller reads a small set of PCP
metrics over pmproxy's REST API (``/pmapi/context``, ``/pmapi/fetch``, ``/pmapi/indom``) and
publishes them as the snapshot's ``pcp`` block:

- ``status``: ``connected`` | ``unreachable`` | ``error`` | ``foreign`` | ``unverified`` |
  ``disabled`` (``error``: a reply that could not be interpreted)
- pmcd agent health (``pmcd.agent.status``): how many PMDAs are attached and which are not
- real pmie activity per running pmie process (``pmcd.pmie.*``): rule count and the rate of
  true / false / unknown rule evaluations, so the UI can show pmie itself rather than only
  pmhost' own pmie-style rules
- whether pmdasockets is installed (``network.persocket.*`` present)

Boundary policy. pmproxy is a network peer, so its answers are a trust boundary:

- Identity first. Before any value is used, the bridge checks that pmproxy describes this host:
  its ``machineid`` label against ``/etc/machine-id`` where one exists, otherwise its
  ``hostname`` label against this host's name. A mismatch is ``foreign`` and nothing from that
  pmproxy is used. Under WSL mirrored networking, 127.0.0.1 can reach a service on the Windows
  host, so a listening port is not evidence that the service belongs to this machine. A
  pmproxy that reports neither label is ``unverified`` and is likewise not used.
- Values are checked, not only shapes: every metric value used must be a finite number, and
  the rule count and PMDA status whole numbers in their PCP types' 32-bit ranges; anything
  else rejects the reply.
- Containment. Every failure (refused, timeout, malformed JSON, unexpected shape) is caught,
  recorded in ``status``/``error`` and retried on the next poll. The bridge never raises into
  the collector and never blocks ``sample()``: polling runs on its own daemon thread and
  ``snapshot()`` returns the last published result.

Configuration: ``PMHOST_PMPROXY`` = base URL (default ``http://127.0.0.1:44322``), or
``off`` to disable the bridge.
"""

from __future__ import annotations

import http.client
import json
import math
import os
import socket
import ssl
import sys
import threading
import time
import urllib.parse
from typing import Any, Callable, Dict, List, Optional, Tuple

from .pmcd_client import (
    MAX_PMAPI_RESPONSE_BYTES,
    PmapiError,
    _PinnedHTTPSConnection,
    format_host_header,
    resolve_and_validate_pmproxy_url,
)

DEFAULT_URL = "http://127.0.0.1:44322"
POLL_INTERVAL_S = 5.0
REQUEST_TIMEOUT_S = 12.0
#: Re-check pmproxy's identity this often, so a pmproxy that is replaced is noticed.
IDENTITY_RECHECK_S = 60.0
# A connected block older than this is reported stale: the poller stopped publishing.
STALE_AFTER_S = 25.0

PMIE_COUNTERS = ("pmcd.pmie.eval.true", "pmcd.pmie.eval.false", "pmcd.pmie.eval.unknown")
PERSOCKET_METRICS = (
    "network.persocket.state",
    "network.persocket.round_trip.rtt",
    "network.persocket.sendq",
    "network.persocket.recvq",
    "network.persocket.pid",
)
BIOLATENCY_METRICS = (
    "bpf.biolatency.p50_ms",
    "bpf.biolatency.p99_ms",
    "bcc.disk.all.lat.p50_ms",
    "bcc.disk.all.lat.p99_ms",
)
WINDOWS_EXT_METRICS = (
    "disk.fltmgr.injected_latency_us",
    "disk.nvme.temp_celsius",
    "disk.nvme.wear_pct",
    "disk.nvme.avail_spare_pct",
    "disk.s2d.read_cache_hit_pct",
    "etw.disk.p99_latency_us",
    "hardware.cpu.pkg_temp_c",
    "hardware.cpu.tjmax_c",
    "hardware.cpu.pkg_watts",
    "hardware.gpu.util_pct",
    "hardware.gpu.hotspot_c",
    "hyperv.vm.cpu.wait_ms",
    "hyperv.vm.cpu.run_ms",
    "iis.pool.queue_depth",
    "active_directory.ldap_bind_time_ms",
    "sqlserver.workload.page_life_expectancy_s",
)
CORE_FETCH_NAMES = (
    "pmcd.agent.status",
    "pmcd.pmie.numrules",
    *PMIE_COUNTERS,
    "pmcd.pmie.configfile",
    *BIOLATENCY_METRICS,
    *WINDOWS_EXT_METRICS,
)
FETCH_NAMES = (
    "pmcd.agent.status",
    "pmcd.pmie.numrules",
    *PMIE_COUNTERS,
    "pmcd.pmie.configfile",
    *PERSOCKET_METRICS,
    *BIOLATENCY_METRICS,
    *WINDOWS_EXT_METRICS,
)

Fetcher = Callable[[str], Any]


class BridgeError(Exception):
    """A pmproxy answer that cannot be used (unreachable, malformed, or the wrong shape)."""


class BridgeReplyError(BridgeError):
    """pmproxy answered, but a value in its reply is unusable: published as status ``error``."""


def local_identity() -> Tuple[Optional[str], str]:
    """This host's (machine-id or None, hostname).

    On macOS (`darwin`), returns `machine_id = None` so `classify_identity()` verifies by short
    hostname: upstream `libpcp/src/labels.c` emits the constant placeholder `"localmachine"`
    rather than `IOPlatformUUID`.
    """
    if sys.platform == "darwin":
        return None, socket.gethostname()
    machine_id: Optional[str] = None
    for path in ("/etc/machine-id", "/var/lib/dbus/machine-id"):
        try:
            with open(path, "r", encoding="ascii") as fh:
                machine_id = fh.read().strip() or None
            break
        except OSError:
            continue
    return machine_id, socket.gethostname()


def classify_identity(labels: Dict[str, Any], machine_id: Optional[str], hostname: str) -> str:
    """``connected`` if pmproxy's labels describe this host, else ``foreign`` or ``unverified``.

    When the local host has a ``machine_id`` (Linux ``/etc/machine-id``), the remote pmproxy
    must supply a matching ``machineid`` label (if it omits ``machineid``, e.g. a Windows
    pmproxy reached from WSL, it is ``unverified``). Only when the local host has no
    ``machine_id`` is ``hostname`` compared, case-insensitively and without domain suffix.
    PCP's macOS placeholder `"localmachine"` is treated as absent.
    """
    remote_id = labels.get("machineid")
    if isinstance(remote_id, str) and remote_id.strip().lower() == "localmachine":
        remote_id = None
    if machine_id:
        if not isinstance(remote_id, str) or not remote_id:
            return "unverified"
        return "connected" if remote_id == machine_id else "foreign"
    remote_host = labels.get("hostname")
    if isinstance(remote_host, str) and remote_host.strip():
        short = lambda h: h.strip().split(".")[0].lower()  # noqa: E731
        r_short = short(remote_host)
        l_short = short(hostname or "")
        if r_short and l_short:
            return "connected" if r_short == l_short else "foreign"
    return "unverified"


def _values_by_name(fetch: Dict[str, Any]) -> Dict[str, Dict[int, Any]]:
    """Map metric name -> {instance id: value} from a /pmapi/fetch answer (validated shape)."""
    values = fetch.get("values")
    if not isinstance(values, list):
        raise BridgeError("pmproxy fetch answer has no 'values' list")
    out: Dict[str, Dict[int, Any]] = {}
    for metric in values:
        if not isinstance(metric, dict) or not isinstance(metric.get("name"), str):
            raise BridgeError("pmproxy fetch answer has a malformed metric entry")
        instances = metric.get("instances")
        if not isinstance(instances, list):
            raise BridgeError(f"pmproxy metric {metric['name']} has no instance list")
        out[metric["name"]] = {
            (int(i["instance"]) if i.get("instance") is not None else -1): i.get("value")
            for i in instances
            if isinstance(i, dict)
        }
    return out


def _instance_names(indom: Dict[str, Any]) -> Dict[int, str]:
    instances = indom.get("instances")
    if not isinstance(instances, list):
        raise BridgeError("pmproxy indom answer has no 'instances' list")
    return {
        int(i["instance"]): str(i["name"])
        for i in instances
        if isinstance(i, dict) and i.get("instance") is not None and "name" in i
    }


# PCP's types for the whole-number metrics used (pminfo -d): numrules is a 32-bit unsigned int,
# agent status a 32-bit int (bit fields; 0 = the PMDA is active).
_U32 = (0, 2**32 - 1)
_S32 = (-(2**31), 2**31 - 1)


def _number(metric: str, value: Any) -> float:
    """A metric value from pmproxy as a finite number; anything else rejects the reply."""
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
        raise BridgeReplyError(f"pmproxy metric {metric} has a non-numeric value: {value!r:.40}")
    return value


def _whole(metric: str, value: Any, bounds: Tuple[int, int]) -> int:
    """A whole-number metric value within its PCP type's range; anything else rejects the reply."""
    number = _number(metric, value)
    if number != int(number) or not bounds[0] <= number <= bounds[1]:
        raise BridgeReplyError(f"pmproxy metric {metric} is not a whole number in its type's range: {value!r:.40}")
    return int(number)


def _extract_windows_ext(values: Dict[str, Dict[int, Any]]) -> Dict[str, float]:
    win_ext: Dict[str, float] = {}
    for mname in WINDOWS_EXT_METRICS:
        inst_map = values.get(mname)
        if inst_map:
            nums = [_number(mname, v) for v in inst_map.values() if v is not None]
            if nums:
                win_ext[mname] = max(nums)
    return win_ext


_MAX_PERSOCKET_ROWS = 64


def _summarise_persocket(
    values: Dict[str, Dict[int, Any]],
    sock_names: Optional[Dict[int, str]] = None,
) -> List[Dict[str, Any]]:
    """Extract per-socket telemetry rows from pmdasockets metrics when present (capped at top-64 worst + listeners)."""
    states = values.get("network.persocket.state") or {}
    if not states:
        return []
    rtts = values.get("network.persocket.round_trip.rtt") or {}
    sendqs = values.get("network.persocket.sendq") or {}
    recvqs = values.get("network.persocket.recvq") or {}
    pids = values.get("network.persocket.pid") or {}
    names = sock_names or {}
    active_rows: List[Dict[str, Any]] = []
    listen_rows: List[Dict[str, Any]] = []
    for inst in sorted(states):
        st_val = states[inst]
        rtt_val = rtts.get(inst)
        sq_val = sendqs.get(inst)
        rq_val = recvqs.get(inst)
        pid_val = pids.get(inst)
        state_norm = _whole("network.persocket.state", st_val, _S32) if isinstance(st_val, (int, float)) else st_val
        row = {
            "inst": inst,
            "name": names.get(inst, str(inst)),
            "state": state_norm,
            "rtt_ms": round(_number("network.persocket.round_trip.rtt", rtt_val), 2) if rtt_val is not None else None,
            "sendq_b": _whole("network.persocket.sendq", sq_val, _U32) if sq_val is not None else None,
            "recvq_b": _whole("network.persocket.recvq", rq_val, _U32) if rq_val is not None else None,
            "pid": _whole("network.persocket.pid", pid_val, _S32) if pid_val is not None else None,
        }
        is_listen = (state_norm == 10) or (isinstance(state_norm, str) and state_norm.upper() == "LISTEN")
        if is_listen:
            listen_rows.append(row)
        else:
            active_rows.append(row)
    if len(active_rows) + len(listen_rows) <= _MAX_PERSOCKET_ROWS:
        return active_rows + listen_rows
    active_rows.sort(
        key=lambda r: (
            -(r["rtt_ms"] or 0.0),
            -(r["sendq_b"] or 0),
            -(r["recvq_b"] or 0),
        )
    )
    return active_rows[:_MAX_PERSOCKET_ROWS] + listen_rows[:_MAX_PERSOCKET_ROWS]


def summarise(
    values: Dict[str, Dict[int, Any]],
    agent_names: Dict[int, str],
    pmie_names: Dict[int, str],
    previous: Optional[Tuple[float, Dict[str, Dict[int, Any]]]],
    now: float,
    sock_names: Optional[Dict[int, str]] = None,
) -> Dict[str, Any]:
    """Build the ``pcp`` block from one fetch (and the previous one, for counter rates).

    pmie's instance named ``primary`` aliases the primary pmie process, so it is skipped to
    avoid counting that process twice.
    """
    status = {i: _whole("pmcd.agent.status", v, _S32) for i, v in values.get("pmcd.agent.status", {}).items()}
    failed = sorted(agent_names.get(i, str(i)) for i, v in status.items() if v != 0)
    pmie: List[Dict[str, Any]] = []
    for inst, rules in sorted(values.get("pmcd.pmie.numrules", {}).items()):
        if pmie_names.get(inst) == "primary":
            continue
        entry: Dict[str, Any] = {
            "pid": inst,
            "rules": _whole("pmcd.pmie.numrules", rules, _U32),
            "configfile": values.get("pmcd.pmie.configfile", {}).get(inst),
        }
        for counter in PMIE_COUNTERS:
            key = counter.rsplit(".", 1)[1] + "_per_s"
            entry[key] = None
            if previous is not None:
                dt = now - previous[0]
                cur = values.get(counter, {}).get(inst)
                old = previous[1].get(counter, {}).get(inst)
                cur = None if cur is None else _number(counter, cur)
                old = None if old is None else _number(counter, old)
                if dt > 0 and cur is not None and old is not None and cur >= old:
                    entry[key] = round((cur - old) / dt, 3)
        pmie.append(entry)
    out: Dict[str, Any] = {
        "agents_total": len(status),
        "agents_failed": failed,
        "pmie": pmie,
        "pmdasockets": (
            "network.persocket.state" in values
            or any(agent_names.get(i) == "sockets" and v == 0 for i, v in status.items())
        ),
    }
    win_ext = _extract_windows_ext(values)
    if win_ext:
        out["windows_ext"] = win_ext
    persocket = _summarise_persocket(values, sock_names)
    if persocket:
        out["persocket"] = persocket
    bio_p50 = values.get("bpf.biolatency.p50_ms") or values.get("bcc.disk.all.lat.p50_ms")
    bio_p99 = values.get("bpf.biolatency.p99_ms") or values.get("bcc.disk.all.lat.p99_ms")
    if bio_p50 or bio_p99:
        p50_vals = [round(_number("biolatency.p50_ms", v), 2) for v in (bio_p50 or {}).values() if v is not None]
        p99_vals = [round(_number("biolatency.p99_ms", v), 2) for v in (bio_p99 or {}).values() if v is not None]
        out["biolatency"] = {
            "p50_ms": max(p50_vals) if p50_vals else None,
            "p99_ms": max(p99_vals) if p99_vals else None,
        }
    return out


def _http_json(
    url: str,
    *,
    auth_token: Optional[str] = None,
    ssl_context: Optional[ssl.SSLContext] = None,
    allow_insecure_pmproxy: bool = False,
) -> Any:
    """GET ``url`` and decode JSON; any failure becomes BridgeError (containment boundary).

    Routes through `resolve_and_validate_pmproxy_url()` for DNS-pinned SSRF protection and
    non-loopback HTTP fail-closed enforcement, bounds reads to `MAX_PMAPI_RESPONSE_BYTES`, and
    avoids ``Connection: close`` (PCP 7.1.1 chunked truncation).
    """
    parts = urllib.parse.urlsplit(url)
    base_url = f"{parts.scheme}://{parts.netloc}"
    path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    try:
        scheme, hostname, pinned_ip, port = resolve_and_validate_pmproxy_url(
            base_url, allow_insecure_pmproxy=allow_insecure_pmproxy
        )
    except (ValueError, PmapiError) as exc:
        raise BridgeError(str(exc)) from exc
    headers = {"Host": format_host_header(hostname, port), "Accept": "application/json"}
    if auth_token:
        headers["Authorization"] = f"Bearer {auth_token}"
    try:
        if scheme == "https":
            ctx = ssl_context
            if ctx is None:
                ctx = ssl.create_default_context(ssl.Purpose.SERVER_AUTH)
                ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            conn: http.client.HTTPConnection = _PinnedHTTPSConnection(
                pinned_ip, port, sni_hostname=hostname, timeout=REQUEST_TIMEOUT_S, context=ctx
            )
        else:
            conn = http.client.HTTPConnection(pinned_ip, port, timeout=REQUEST_TIMEOUT_S)
        try:
            conn.request("GET", path, headers=headers)
            resp = conn.getresponse()
            body = resp.read(MAX_PMAPI_RESPONSE_BYTES + 1)
            if len(body) > MAX_PMAPI_RESPONSE_BYTES:
                raise BridgeError("pmproxy response exceeded 2 MiB safety cap")
        finally:
            conn.close()
        if resp.status != 200:
            raise BridgeError(f"HTTP {resp.status} from {parts.path}")
        return json.loads(body.decode("utf-8"))
    except BridgeError:
        raise
    except (OSError, http.client.HTTPException, ValueError, TimeoutError) as exc:
        raise BridgeError(f"{type(exc).__name__}: {exc}") from exc


class PmproxyBridge:
    """Background poller publishing a host-verified ``pcp`` snapshot block."""

    def __init__(
        self,
        base_url: Optional[str] = None,
        fetcher: Optional[Fetcher] = None,
        identity: Optional[Tuple[Optional[str], str]] = None,
        clock: Callable[[], float] = time.monotonic,
        *,
        include_persocket: Optional[bool] = None,
        auth_token: Optional[str] = None,
        ssl_context: Optional[ssl.SSLContext] = None,
        allow_insecure_pmproxy: bool = False,
    ) -> None:
        configured = base_url if base_url is not None else os.environ.get("PMHOST_PMPROXY", DEFAULT_URL)
        self.base_url = configured.rstrip("/")
        self.enabled = self.base_url.lower() != "off"
        self._auth_token = (auth_token or os.environ.get("PMHOST_PMPROXY_TOKEN") or "").strip() or None
        self._ssl_context = ssl_context
        self._allow_insecure_pmproxy = bool(
            allow_insecure_pmproxy
            or os.environ.get("PMHOST_ALLOW_INSECURE_PMPROXY", "").strip().lower() in ("1", "true", "yes")
        )
        self._include_persocket = include_persocket
        if fetcher is not None:
            self._fetch: Fetcher = fetcher
        else:
            tok = self._auth_token
            ctx = self._ssl_context
            insec = self._allow_insecure_pmproxy
            self._fetch = lambda url: _http_json(
                url, auth_token=tok, ssl_context=ctx, allow_insecure_pmproxy=insec
            )
        self._identity = identity if identity is not None else local_identity()
        self._clock = clock
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: Optional[threading.Thread] = None
        self._verified_at: Optional[float] = None
        self._context_id: Optional[str] = None
        self._discovered_names: Optional[Tuple[str, ...]] = None
        self._previous: Optional[Tuple[float, Dict[str, Dict[int, Any]]]] = None
        self._names: Tuple[Dict[int, str], Dict[int, str]] = ({}, {})
        self._published: Dict[str, Any] = {
            "status": "disabled" if not self.enabled else "unreachable",
            "url": self.base_url if self.enabled else None,
            "error": None if not self.enabled else "not polled yet",
            "updated_s_ago": None,
        }
        self._published_at: Optional[float] = None

    # -- lifecycle ----------------------------------------------------------

    def start(self) -> "PmproxyBridge":
        if self.enabled and self._thread is None:
            self._thread = threading.Thread(target=self._run, name="pmproxy-bridge", daemon=True)
            self._thread.start()
        return self

    def stop(self) -> None:
        """Stop polling. Safe from any thread: called on the poller thread itself (the collector
        finalizer can run there, during a garbage collection), it only sets the flag, since a
        thread cannot join itself; the poller exits after the current poll."""
        self._stop.set()
        if self._thread is not None and self._thread is not threading.current_thread():
            self._thread.join(timeout=REQUEST_TIMEOUT_S * 3)

    def _run(self) -> None:
        while not self._stop.is_set():
            self.poll_once()
            self._stop.wait(POLL_INTERVAL_S)

    # -- polling ------------------------------------------------------------

    def _url(self, path: str, **params: str) -> str:
        return f"{self.base_url}{path}" + (f"?{urllib.parse.urlencode(params)}" if params else "")

    def poll_once(self) -> None:
        """One poll; publishes a new block. Never raises (containment)."""
        if not self.enabled:
            return
        now = self._clock()
        try:
            block = self._poll(now)
        except BridgeReplyError as exc:
            self._verified_at = None
            self._context_id = None
            self._discovered_names = None
            self._previous = None
            block = {"status": "error", "error": str(exc)}
        except BridgeError as exc:
            self._verified_at = None
            self._context_id = None
            self._discovered_names = None
            self._previous = None
            block = {"status": "unreachable", "error": str(exc)}
        except Exception as exc:  # noqa: BLE001 - containment: a reply we cannot interpret
            # A malformed reply (a non-numeric instance id, a missing field) must not kill the
            # poller thread: publish it as an error, observable in the UI, and poll again.
            self._verified_at = None
            self._context_id = None
            self._discovered_names = None
            self._previous = None
            block = {"status": "error", "error": f"{type(exc).__name__}: {exc}"}
        block["url"] = self.base_url
        block.setdefault("error", None)
        with self._lock:
            self._published = block
            self._published_at = now

    def _candidate_fetch_names(self) -> Tuple[str, ...]:
        if self._include_persocket is not None:
            want_persocket = self._include_persocket
        else:
            want_persocket = os.environ.get("PMHOST_PMPROXY_PERSOCKET", "").lower() in ("1", "true", "yes") or (
                os.name != "nt" and sys.platform != "darwin"
            )
        return FETCH_NAMES if want_persocket else CORE_FETCH_NAMES

    def _poll(self, now: float) -> Dict[str, Any]:
        if self._verified_at is None or now - self._verified_at >= IDENTITY_RECHECK_S:
            context = self._fetch(self._url("/pmapi/context", polltimeout=str(int(IDENTITY_RECHECK_S * 2))))
            if not isinstance(context, dict):
                raise BridgeError("pmproxy context answer is not an object")
            labels = context.get("labels") if isinstance(context.get("labels"), dict) else {}
            verdict = classify_identity(labels, *self._identity)
            if verdict != "connected":
                self._verified_at = None
                self._context_id = None
                self._discovered_names = None
                self._previous = None
                remote = labels.get("hostname") or "unknown host"
                return {"status": verdict, "error": f"pmproxy reports {remote}, not this host"}
            ctx_val = context.get("context")
            self._context_id = str(ctx_val) if ctx_val is not None else None
            ctx_param = {"context": self._context_id} if self._context_id else {}
            self._names = (
                _instance_names(self._fetch(self._url("/pmapi/indom", name="pmcd.agent.status", **ctx_param))),
                _instance_names(self._fetch(self._url("/pmapi/indom", name="pmcd.pmie.numrules", **ctx_param))),
            )
            # One-time /pmapi/metric discovery so Linux/macOS never blindly poll foreign OS metrics
            candidates = self._candidate_fetch_names()
            self._discovered_names = None
            try:
                disc = self._fetch(self._url("/pmapi/metric", names=",".join(candidates), **ctx_param))
                if isinstance(disc, dict) and isinstance(disc.get("metrics"), list):
                    found = tuple(
                        str(m["name"])
                        for m in disc["metrics"]
                        if isinstance(m, dict) and isinstance(m.get("name"), str)
                    )
                    if found:
                        self._discovered_names = found
            except BridgeError:
                pass
            self._verified_at = now
        names_to_fetch = self._discovered_names or self._candidate_fetch_names()
        ctx_param = {"context": self._context_id} if self._context_id else {}
        fetch = self._fetch(self._url("/pmapi/fetch", names=",".join(names_to_fetch), **ctx_param))
        if not isinstance(fetch, dict):
            raise BridgeError("pmproxy fetch answer is not an object")
        values = _values_by_name(fetch)
        block = summarise(values, self._names[0], self._names[1], self._previous, now)
        self._previous = (now, values)
        block["status"] = "connected"
        return block

    # -- consumer side ------------------------------------------------------

    def snapshot(self) -> Dict[str, Any]:
        """The last published block (a copy), with its age; never blocks on the network."""
        with self._lock:
            block = dict(self._published)
            at = self._published_at
        block["updated_s_ago"] = None if at is None else round(self._clock() - at, 1)
        return block


def describe(block: Dict[str, Any]) -> str:
    """One operator-facing line for a ``pcp`` block (the web UIs carry the same wording in JS).

    Connected: real pmie activity and PMDA health. Otherwise: the bridge status and why, so a
    missing pmie line is never mistaken for "pmie is fine".
    """
    status = block.get("status")
    if status == "disabled":
        return "PCP pmproxy bridge: off (PMHOST_PMPROXY=off)"
    if status != "connected":
        return f"PCP pmproxy: {status} — {block.get('error') or 'no detail'}"
    age = block.get("updated_s_ago")
    if age is not None and age > STALE_AFTER_S:
        return f"PCP pmproxy: stale — last poll {age:.0f}s ago (the bridge stopped publishing)"
    pmie = block.get("pmie") or []
    rules = sum(int(p.get("rules") or 0) for p in pmie)
    rates = [p.get("true_per_s") for p in pmie if p.get("true_per_s") is not None]
    fired = f"{sum(rates):.2f} true/s" if rates else "rates after 2nd poll"
    failed = block.get("agents_failed") or []
    total = int(block.get("agents_total") or 0)
    agents = f"PMDAs {total - len(failed)}/{total} OK" + (f" (down: {', '.join(failed)})" if failed else "")
    if not pmie:
        return f"PCP pmie: not running • {agents}"
    return f"PCP pmie: {len(pmie)} process{'es' if len(pmie) != 1 else ''} • {rules} rules • {fired} • {agents}"
