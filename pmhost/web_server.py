"""
Lightweight HTTP + Dual-App Web UI Server for pmhost (http://127.0.0.1:8765/).
Serves:
- App 1 ('/' and '/index.html'): Interactive Menu-Bar Pill & Diagnostic Popover Flyouts
- App 2 ('/slo' and '/health'): 9-Band Good-Minute SLO & Impact-First Health Dashboard
- Telemetry API ('/api/stats'): Real-time Windows + PCP JSON telemetry for both apps
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Dict, FrozenSet, Iterable, Optional
from urllib.parse import parse_qs, urlparse
from .collector import HostTelemetryCollector, create_collector
from .fleet_shipper import FleetEdgeShipper, build_client_ssl_context
from .slo_store import default_slo_state_path

_COLLECTOR: Optional[HostTelemetryCollector] = None
_COLLECTOR_LOCK = threading.Lock()


def get_default_collector() -> HostTelemetryCollector:
    """Lazily instantiate the default local collector on first use (never at module import time)."""
    global _COLLECTOR
    if _COLLECTOR is None:
        with _COLLECTOR_LOCK:
            if _COLLECTOR is None:
                _COLLECTOR = create_collector(history_len=3600)
    return _COLLECTOR
_UI_DIR = Path(__file__).resolve().parent / "ui"
_UI_PILL_PATH = _UI_DIR / "index.html"
_UI_SLO_PATH = _UI_DIR / "slo.html"
_UI_TAILWIND_PATH = _UI_DIR / "tailwind.css"
_UI_SHARED_UX_PATH = _UI_DIR / "shared_ux.js"
_HTML_CSP = (
    "default-src 'self'; "
    "script-src 'self' 'unsafe-inline'; "
    "style-src 'self' 'unsafe-inline'; "
    "img-src 'self' data:; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "base-uri 'self'"
)


LOOPBACK_HOSTS: FrozenSet[str] = frozenset({"localhost", "127.0.0.1", "::1"})
_WILDCARD_BINDS = frozenset({"", "0.0.0.0", "::"})


def allowed_hosts(bind_host: str, extra: Iterable[str] = ()) -> FrozenSet[str]:
    """Names a request's Host header may carry: loopback, the bound address unless it is a
    wildcard, and any names given with --allow-host (needed to reach a wildcard-bound server by
    its LAN name or address)."""
    names = set(LOOPBACK_HOSTS) | {h.strip().lower().strip("[]") for h in extra if h.strip()}
    if bind_host not in _WILDCARD_BINDS:
        names.add(bind_host.lower().strip("[]"))
    return frozenset(names)


def host_header_name(value: str) -> str:
    """The host name of a Host header ("name", "name:port", "[v6]" or "[v6]:port"), lower-case."""
    value = value.strip().lower()
    if value.startswith("["):
        return value[1:value.find("]")] if "]" in value else value
    return value.rsplit(":", 1)[0] if value.count(":") == 1 else value


class ResilientThreadingHTTPServer(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True
    # Set by main() from --host/--allow-host; None = loopback plus the bound address.
    allowed_hosts: Optional[FrozenSet[str]] = None


class StatsHandler(BaseHTTPRequestHandler):
    def _safe_write(
        self,
        status: int,
        content_type: str,
        body: bytes,
        extra_headers: Optional[Dict[str, str]] = None,
    ) -> None:
        try:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            # No Access-Control-Allow-Origin: both UIs are same-origin, and a wildcard would let
            # any web page in the user's browser read /api/stats (process command lines, users,
            # sockets) from this local server.
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
        except (ConnectionAbortedError, ConnectionResetError, BrokenPipeError, OSError):
            # Client closed or aborted an in-flight fetch (e.g., rapid dropdown change)
            pass

    def _host_allowed(self) -> bool:
        """DNS-rebinding guard (fail closed). A page on another site can rebind its own name to
        127.0.0.1 and then read this server as same-origin, with no CORS involved; its requests
        still carry that foreign name in the Host header, so a Host not in the allowed names is
        refused (403). A request without a Host header (HTTP/1.0) comes from no browser page and
        is served."""
        host = self.headers.get("Host")
        if host is None:
            return True
        names = getattr(self.server, "allowed_hosts", None)
        if names is None:
            names = allowed_hosts(str(self.server.server_address[0]))
        return host_header_name(host) in names

    def do_GET(self) -> None:
        if not self._host_allowed():
            self._safe_write(403, "text/plain; charset=utf-8", b"Host not allowed (use 127.0.0.1, localhost or --allow-host)\n")
            return
        parsed = urlparse(self.path)
        clean_path = parsed.path
        try:
            if clean_path.startswith("/api/stats"):
                qs = parse_qs(parsed.query)
                try:
                    window_sec = int(qs.get("window", ["60"])[0])
                except (ValueError, IndexError):
                    window_sec = 60
                req_host = (qs.get("host", [""])[0] or "").strip()
                pool = getattr(self.server, "pmcd_pool", None)
                if req_host:
                    if pool is None:
                        err = json.dumps({"error": "host_not_allowed", "detail": "Dynamic ?host= pool is disabled"}).encode("utf-8")
                        self._safe_write(403, "application/json", err)
                        return
                    try:
                        coll = pool.get_collector(req_host)
                    except PermissionError as exc:
                        err = json.dumps({"error": "host_not_allowed", "detail": str(exc)}).encode("utf-8")
                        self._safe_write(403, "application/json", err)
                        return
                    except ValueError as exc:
                        err = json.dumps({"error": "invalid_hostspec", "detail": str(exc)}).encode("utf-8")
                        self._safe_write(400, "application/json", err)
                        return
                else:
                    coll = getattr(self.server, "collector", None) or get_default_collector()
                snap = coll.view_snapshot(window_sec=window_sec)
                payload = json.dumps(snap).encode("utf-8")
                self._safe_write(200, "application/json", payload)
            elif clean_path in ("/", "/index.html", "/pill"):
                html = _UI_PILL_PATH.read_bytes()
                self._safe_write(200, "text/html; charset=utf-8", html, extra_headers={"Content-Security-Policy": _HTML_CSP})
            elif clean_path in ("/slo", "/slo.html", "/health"):
                html = _UI_SLO_PATH.read_bytes()
                self._safe_write(200, "text/html; charset=utf-8", html, extra_headers={"Content-Security-Policy": _HTML_CSP})
            elif clean_path == "/static/tailwind.css":
                css = _UI_TAILWIND_PATH.read_bytes()
                self._safe_write(200, "text/css; charset=utf-8", css)
            elif clean_path in ("/static/shared_ux.js", "/shared_ux.js"):
                js = _UI_SHARED_UX_PATH.read_bytes()
                self._safe_write(200, "application/javascript; charset=utf-8", js)
            elif clean_path == "/favicon.ico":
                self.send_response(204)
                self.end_headers()
            else:
                self.send_response(404)
                self.end_headers()
        except (ConnectionAbortedError, ConnectionResetError, BrokenPipeError, OSError):
            pass

    def log_message(self, format: str, *args) -> None:
        return


def main() -> None:
    parser = argparse.ArgumentParser(description="pmhost Dual-App Web UI & JSON telemetry server")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--allow-host", action="append", default=[], metavar="NAME",
                        help="another Host name to serve (repeatable); loopback and --host are always allowed")
    parser.add_argument("--state-file", default=str(default_slo_state_path()), metavar="PATH",
                        help="persistent SLO minute state file path (or 'off' to disable)")
    parser.add_argument("--archive-dir", default=os.environ.get("PMHOST_PMLOGGER_DIR"), metavar="DIR",
                        help="Optional PCP pmlogger archive directory for 28-day Good-Minute SLO horizon")
    parser.add_argument("-H", "--pmcd-host", default=os.environ.get("PMHOST_PMCD_HOST", "127.0.0.1:44321"),
                        help="Target local or remote pmcd host[:port] (default: 127.0.0.1:44321)")
    parser.add_argument("--pmproxy-url", default=os.environ.get("PMHOST_PMPROXY", "http://127.0.0.1:44322"),
                        help="pmproxy HTTP/HTTPS PMAPI base URL (default: http://127.0.0.1:44322)")
    parser.add_argument("--pmproxy-token", default=os.environ.get("PMHOST_PMPROXY_TOKEN"),
                        help="Optional Bearer token for authenticated HTTPS pmproxy (prefer PMHOST_PMPROXY_TOKEN env or --pmproxy-token-file)")
    parser.add_argument("--pmproxy-token-file", default=os.environ.get("PMHOST_PMPROXY_TOKEN_FILE"), metavar="PATH",
                        help="Path to file containing pmproxy Bearer token (POSIX mode <= 0600)")
    parser.add_argument("--allow-insecure-pmproxy", action="store_true",
                        default=os.environ.get("PMHOST_ALLOW_INSECURE_PMPROXY", "").lower() in ("1", "true", "yes"),
                        help="Allow plaintext http:// pmproxy URLs for non-loopback targets (not recommended)")
    parser.add_argument("--pmproxy-ca-cert", default=os.environ.get("PMHOST_PMPROXY_CA_CERT"),
                        help="Optional CA certificate bundle for verifying HTTPS pmproxy server")
    parser.add_argument("--pmproxy-client-cert", default=os.environ.get("PMHOST_PMPROXY_CLIENT_CERT"),
                        help="Optional client TLS certificate for mTLS to pmproxy")
    parser.add_argument("--pmproxy-client-key", default=os.environ.get("PMHOST_PMPROXY_CLIENT_KEY"),
                        help="Optional client TLS private key for mTLS to pmproxy (POSIX mode <= 0600)")
    parser.add_argument("--strict-pmcd", action="store_true",
                        default=os.environ.get("PMHOST_STRICT_PMCD", "").lower() in ("1", "true", "yes"),
                        help="Disable localhost OS collector fallback when pmcd/pmproxy is unreachable")
    parser.add_argument("--no-pmcd", action="store_true",
                        help="Bypass pmcd PMAPI acquisition and use the native local OS collector directly")
    parser.add_argument("--allow-pmcd-host", action="append", default=[], metavar="PATTERN",
                        help="Allowlisted pmcd hostspec or anchored glob for dynamic /api/stats?host= (repeatable; env PMHOST_ALLOW_PMCD_HOSTS)")
    parser.add_argument("--allow-pmcd-inventory", default=os.environ.get("PMHOST_ALLOW_PMCD_INVENTORY"), metavar="PATH",
                        help="Path to pmfleet.inventory.v1 JSON manifest allowlisting dynamic ?host= targets")
    parser.add_argument("--archive-replay", default=os.environ.get("PMHOST_ARCHIVE_REPLAY"), metavar="PATH",
                        help="Replay a real PCP pmlogger archive via pmproxy PMAPI (/pmapi/context?archivefile=...)")
    parser.add_argument("--allow-archive-dir", default=os.environ.get("PMHOST_ARCHIVE_ROOT"), metavar="DIR",
                        help="Mandatory root directory bounding allowed --archive-replay paths (env PMHOST_ARCHIVE_ROOT)")
    parser.add_argument("--headless", action="store_true",
                        default=os.environ.get("PMHOST_HEADLESS", "").lower() in ("1", "true", "yes"),
                        help="Headless edge shipper mode: zero listening HTTP sockets (requires --pmfleet-url)")
    parser.add_argument("--posture-export-path", default=os.environ.get("PMHOST_POSTURE_EXPORT_PATH"), metavar="PATH",
                        help="Optional atomic JSON posture file path for upstream PCP pmdajson export")
    parser.add_argument("--pmfleet-url", default=os.environ.get("PMHOST_PMFLEET_URL"),
                        help="Optional pmfleet coordinator URL for outbound signed heartbeat shipping")
    parser.add_argument("--pmfleet-hmac-secret", default=os.environ.get("PMHOST_PMFLEET_HMAC_SECRET"),
                        help="Optional HMAC-SHA256 secret matching pmfleet --hmac-secret")
    parser.add_argument("--pmfleet-host-id", default=os.environ.get("PMHOST_PMFLEET_HOST_ID"),
                        help="Optional logical host_id override when shipping to pmfleet")
    parser.add_argument("--pmfleet-role", default=os.environ.get("PMHOST_PMFLEET_ROLE", "workstation"),
                        help="Cohort role tag when shipping to pmfleet (default: workstation)")
    parser.add_argument("--pmfleet-az", default=os.environ.get("PMHOST_PMFLEET_AZ", "local-az1"),
                        help="Availability zone tag when shipping to pmfleet (default: local-az1)")
    parser.add_argument("--pmfleet-rack", default=os.environ.get("PMHOST_PMFLEET_RACK", "R01"),
                        help="Rack tag when shipping to pmfleet (default: R01)")
    parser.add_argument("--pmfleet-interval", type=float, default=5.0,
                        help="Outbound pmfleet shipping interval in seconds (default: 5.0)")
    parser.add_argument("--pmfleet-ca-cert", default=os.environ.get("PMHOST_PMFLEET_CA_CERT"),
                        help="Optional CA certificate bundle for verifying pmfleet HTTPS server")
    parser.add_argument("--pmfleet-client-cert", default=os.environ.get("PMHOST_PMFLEET_CLIENT_CERT"),
                        help="Optional client TLS certificate for mTLS to pmfleet")
    parser.add_argument("--pmfleet-client-key", default=os.environ.get("PMHOST_PMFLEET_CLIENT_KEY"),
                        help="Optional client TLS private key for mTLS to pmfleet (POSIX mode <= 0600)")
    args = parser.parse_args()
    if args.headless and not args.pmfleet_url:
        parser.error("--headless mode requires --pmfleet-url (or PMHOST_PMFLEET_URL)")
    if args.no_pmcd and not args.archive_replay and sys.platform == "darwin":
        parser.error(
            "--no-pmcd is not supported on macOS; pmhost uses PCP pmcd/pmproxy as the canonical Darwin collector. "
            "Install PCP via `brew install performancecopilot/performancecopilot/pcp-perf` and run `./deploy/macos/install-macos.sh`."
        )

    if args.pmproxy_client_key and not args.pmproxy_client_cert:
        parser.error("--pmproxy-client-key requires --pmproxy-client-cert")

    pmproxy_token = args.pmproxy_token
    if not pmproxy_token and args.pmproxy_token_file:
        from .fleet_shipper import check_private_key_permissions

        check_private_key_permissions(args.pmproxy_token_file)
        pmproxy_token = Path(args.pmproxy_token_file).read_text(encoding="utf-8").strip() or None

    raw_pmproxy_url = (args.pmproxy_url or "").strip()
    effective_pmproxy_url = "http://127.0.0.1:44322" if (not raw_pmproxy_url or raw_pmproxy_url.lower() == "off") else raw_pmproxy_url

    pmproxy_ssl_ctx = None
    if args.pmproxy_ca_cert or args.pmproxy_client_cert:
        pmproxy_ssl_ctx = build_client_ssl_context(
            ca_file=args.pmproxy_ca_cert,
            cert_file=args.pmproxy_client_cert,
            key_file=args.pmproxy_client_key,
        )

    if args.no_pmcd and not args.archive_replay:
        collector = get_default_collector()
    else:
        from .pmcd_client import is_localhost_hostspec
        from .pmcd_collector import PmcdHostTelemetryCollector

        archive_path = args.archive_replay
        archive_root = args.allow_archive_dir
        if archive_path and not archive_root:
            archive_root = os.path.dirname(os.path.realpath(archive_path))
        effective_strict = bool(args.strict_pmcd or sys.platform == "darwin")
        fallback = (
            get_default_collector()
            if (not archive_path and is_localhost_hostspec(args.pmcd_host) and not effective_strict)
            else None
        )
        collector = PmcdHostTelemetryCollector(
            pmcd_host=args.pmcd_host,
            pmproxy_url=effective_pmproxy_url,
            archivefile=archive_path,
            allowed_archive_root=archive_root,
            strict_pmcd=effective_strict,
            fallback_collector=fallback,
            ssl_context=pmproxy_ssl_ctx,
            auth_token=pmproxy_token,
            allow_insecure_pmproxy=args.allow_insecure_pmproxy,
            history_len=3600,
        )
    collector.attach_slo_state_file(args.state_file)
    if args.archive_dir:
        collector.attach_archive_dir(args.archive_dir)
    if args.posture_export_path:
        collector.attach_posture_export_path(args.posture_export_path)
    collector.start_sampler(interval_s=1.0)
    shipper: Optional[FleetEdgeShipper] = None
    if args.pmfleet_url:
        ssl_ctx = None
        if args.pmfleet_url.lower().startswith("https://") or args.pmfleet_ca_cert or args.pmfleet_client_cert:
            ssl_ctx = build_client_ssl_context(
                ca_file=args.pmfleet_ca_cert,
                cert_file=args.pmfleet_client_cert,
                key_file=args.pmfleet_client_key,
            )
        shipper = FleetEdgeShipper(
            lambda: collector.view_snapshot(window_sec=60),
            pmfleet_url=args.pmfleet_url,
            host_id=args.pmfleet_host_id,
            role=args.pmfleet_role,
            az=args.pmfleet_az,
            rack=args.pmfleet_rack,
            pmhost_url="" if args.headless else f"http://{args.host}:{args.port}",
            hmac_secret=args.pmfleet_hmac_secret,
            interval_sec=args.pmfleet_interval,
            ssl_context=ssl_ctx,
        )
        shipper.start()
        print(f"pmhost outbound fleet shipper active -> {args.pmfleet_url} (every {args.pmfleet_interval}s)")

    if args.headless:
        print(f"pmhost running in --headless edge shipper mode (0 listening HTTP ports; target={args.pmcd_host})")
        stop_ev = threading.Event()
        try:
            while not stop_ev.wait(1.0):
                pass
        except KeyboardInterrupt:
            pass
        finally:
            if shipper is not None:
                shipper.stop()
            collector.stop_sampler()
            collector.save_slo_state()
            if collector is not _COLLECTOR:
                collector.close()
        return

    from .pmcd_pool import PmcdContextPool, PmcdTargetAllowlist

    env_allow = [x.strip() for x in os.environ.get("PMHOST_ALLOW_PMCD_HOSTS", "").split(",") if x.strip()]
    extra_allow = list(args.allow_pmcd_host) + env_allow
    if args.allow_pmcd_inventory:
        allowlist = PmcdTargetAllowlist.from_inventory_file(
            Path(args.allow_pmcd_inventory),
            extra_patterns=extra_allow,
            default_host=args.pmcd_host,
        )
    else:
        allowlist = PmcdTargetAllowlist(extra_allow, default_host=args.pmcd_host)
    pmcd_pool = PmcdContextPool(
        default_collector=collector,
        default_host=args.pmcd_host,
        pmproxy_url=effective_pmproxy_url,
        allowlist=allowlist,
        ssl_context=pmproxy_ssl_ctx,
        auth_token=pmproxy_token,
        allow_insecure_pmproxy=args.allow_insecure_pmproxy,
    )

    srv = ResilientThreadingHTTPServer((args.host, args.port), StatsHandler)
    srv.allowed_hosts = allowed_hosts(args.host, args.allow_host)
    srv.collector = collector
    srv.pmcd_pool = pmcd_pool
    plat = collector.platform_info()
    src_mode = plat.get("telemetry_source", "local")
    if src_mode == "pmcd_unreachable" and plat.get("os") == "darwin":
        print(
            "WARNING: macOS PCP pmcd/pmproxy is unreachable. Run:\n"
            "  brew install performancecopilot/performancecopilot/pcp-perf\n"
            "  ./deploy/macos/install-macos.sh\n"
            "pmhost will retry automatically every few seconds.",
            file=sys.stderr,
        )
    print(f"pmhost telemetry source: {src_mode} (target pmcd={args.pmcd_host} via {args.pmproxy_url})")
    print(f"pmhost App 1 (Menu-Bar Pill & Flyouts) listening on http://{args.host}:{args.port}/")
    print(f"pmhost App 2 (9-Band Good-Minute SLO Dashboard) listening on http://{args.host}:{args.port}/slo")
    try:
        srv.serve_forever()
    finally:
        pmcd_pool.close_all()
        if shipper is not None:
            shipper.stop()
        collector.stop_sampler()
        collector.save_slo_state()
        if collector is not _COLLECTOR:
            collector.close()


if __name__ == "__main__":
    main()
