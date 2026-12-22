"""
Companion App 2 Launcher (`python -m pmhost.slo_app`):
Starts the pmhost Dual-App HTTP server if not already listening on the requested port
and opens the 9-Band Good-Minute SLO & Impact-First Health Dashboard (`http://127.0.0.1:8765/slo`).
"""

from __future__ import annotations

import argparse
import os
import socket
import threading
import time
import webbrowser
from .slo_store import default_slo_state_path
from .web_server import ResilientThreadingHTTPServer, StatsHandler, _COLLECTOR, allowed_hosts


def _port_is_open(host: str, port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(0.4)
        return sock.connect_ex((host, port)) == 0


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Launch pmhost App 2: 9-Band Good-Minute SLO & Impact-First Health Dashboard"
    )
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=8765)
    parser.add_argument("--no-browser", action="store_true", help="Do not automatically open the browser")
    parser.add_argument("--allow-host", action="append", default=[], metavar="NAME",
                        help="another Host name to serve (repeatable); loopback and --host are always allowed")
    parser.add_argument("--state-file", default=str(default_slo_state_path()), metavar="PATH",
                        help="persistent SLO minute state file path (or 'off' to disable)")
    parser.add_argument("-H", "--pmcd-host", default=os.environ.get("PMHOST_PMCD_HOST", "127.0.0.1:44321"),
                        help="Target local or remote pmcd host[:port] (default: 127.0.0.1:44321)")
    parser.add_argument("--pmproxy-url", default=os.environ.get("PMHOST_PMPROXY", "http://127.0.0.1:44322"),
                        help="pmproxy HTTP/HTTPS PMAPI base URL (default: http://127.0.0.1:44322)")
    parser.add_argument("--strict-pmcd", action="store_true",
                        default=os.environ.get("PMHOST_STRICT_PMCD", "").lower() in ("1", "true", "yes"),
                        help="Disable localhost OS collector fallback when pmcd/pmproxy is unreachable")
    parser.add_argument("--no-pmcd", action="store_true",
                        help="Bypass pmcd PMAPI acquisition and use the native local OS collector directly")
    args = parser.parse_args()

    url = f"http://{args.host}:{args.port}/slo"
    already_running = _port_is_open(args.host, args.port)

    if already_running:
        print(f"pmhost server already active on {args.host}:{args.port} -> opening {url}")
        if not args.no_browser:
            webbrowser.open(url)
        return

    if args.no_pmcd:
        collector = _COLLECTOR
    else:
        from .pmcd_client import is_localhost_hostspec
        from .pmcd_collector import PmcdHostTelemetryCollector

        fallback = _COLLECTOR if (is_localhost_hostspec(args.pmcd_host) and not args.strict_pmcd) else None
        collector = PmcdHostTelemetryCollector(
            pmcd_host=args.pmcd_host,
            pmproxy_url=args.pmproxy_url,
            strict_pmcd=args.strict_pmcd,
            fallback_collector=fallback,
            history_len=3600,
        )

    # The same server class as web_server, so both entry points share the Host-header guard.
    srv = ResilientThreadingHTTPServer((args.host, args.port), StatsHandler)
    srv.allowed_hosts = allowed_hosts(args.host, args.allow_host)
    srv.collector = collector
    collector.attach_slo_state_file(args.state_file)
    collector.start_sampler(interval_s=1.0)
    print(f"Starting pmhost App 2 (9-Band Good-Minute SLO & Impact Dashboard) at {url}")
    if not args.no_browser:
        threading.Timer(0.6, lambda: webbrowser.open(url)).start()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        collector.stop_sampler()
        collector.save_slo_state()
        if collector is not _COLLECTOR:
            collector.close()


if __name__ == "__main__":
    main()
