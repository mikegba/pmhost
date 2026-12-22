"""Unit & integration tests for pmhost v0.3.0:
- Track A: Allowlisted LRU PMAPI context pool (`PmcdTargetAllowlist`, `PmcdContextPool`, HTTP 403)
- Track B: Adaptive Two-Tier Culprit Polling (processes + per-socket TCP + indom safety cap)
- Track C: `pmlogger` archivefile containment & PMAPI replay
- Track D: Self-monitoring watchdog block in `/api/stats`
- Track E: Atomic JSON posture bridge (`write_posture_json_atomic`, `parse_remote_posture_metrics`) & `--headless`
"""

from __future__ import annotations

import http.client
import json
import os
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict, List
from urllib.parse import parse_qs, urlparse

import pytest

from pmhost.pmcd_client import PmcdPmapiClient, validate_archivefile
from pmhost.pmcd_collector import PmcdHostTelemetryCollector
from pmhost.pmcd_pool import PmcdContextPool, PmcdTargetAllowlist
from pmhost.posture_bridge import (
    flatten_posture_for_pmdajson,
    parse_remote_posture_metrics,
    write_posture_json_atomic,
)
from pmhost.web_server import ResilientThreadingHTTPServer, StatsHandler, allowed_hosts


class _StubCollector:
    def __init__(self, host_label: str) -> None:
        self.host_label = host_label
        self.stopped = False
        self.closed = False

    def view_snapshot(self, window_sec: int = 60) -> Dict[str, Any]:
        return {"hostname": self.host_label, "window_sec": window_sec}

    def stop_sampler(self) -> None:
        self.stopped = True

    def close(self) -> None:
        self.closed = True


# ---------------------------------------------------------------------------
# Track A: Allowlist & LRU Pool + HTTP 403 Fail-Closed
# ---------------------------------------------------------------------------

def test_allowlist_exact_anchored_glob_and_inventory(tmp_path: Path) -> None:
    al = PmcdTargetAllowlist(
        ["sql-01.internal:44321", "*.db.internal:44321"],
        default_host="127.0.0.1:44321",
    )
    assert al.is_allowed("127.0.0.1:44321")
    assert al.is_allowed("sql-01.internal:44321")
    assert al.is_allowed("node1.db.internal:44321")
    # Must reject unanchored / partial / SSRF targets
    assert not al.is_allowed("evil-sql-01.internal:44321")
    assert not al.is_allowed("node1.db.internal.evil.com:44321")
    with pytest.raises(ValueError):
        al.is_allowed("169.254.169.254:44321")
    with pytest.raises(ValueError):
        PmcdTargetAllowlist(["*"])

    inv = tmp_path / "inventory.json"
    inv.write_text(
        json.dumps(
            {
                "schema": "pmfleet.inventory.v1",
                "targets": [
                    {"host_id": "app1", "kind": "pmcd_host", "pmcd_host": "app-01.lan:44321"},
                    {
                        "host_id": "agg1",
                        "kind": "pmcd_aggregator",
                        "pmcd_host": "agg-01.lan:44321",
                        "children": [{"host_id": "c1", "kind": "pmcd_host", "pmcd_host": "leaf-01.lan:44321"}],
                    },
                ],
            }
        ),
        encoding="utf-8",
    )
    al_inv = PmcdTargetAllowlist.from_inventory_file(inv, default_host="127.0.0.1:44321")
    assert al_inv.is_allowed("app-01.lan:44321")
    assert al_inv.is_allowed("leaf-01.lan:44321")
    assert not al_inv.is_allowed("unlisted.lan:44321")


def test_context_pool_lru_eviction_idle_prune_and_concurrent_lock() -> None:
    now_val = [100.0]
    created: List[_StubCollector] = []
    create_calls = {"count": 0}

    def factory(hostspec: str) -> Any:
        create_calls["count"] += 1
        time.sleep(0.03)
        c = _StubCollector(hostspec)
        created.append(c)
        return c

    default_c = _StubCollector("127.0.0.1:44321")
    al = PmcdTargetAllowlist(["h*.internal:44321"], default_host="127.0.0.1:44321")
    pool = PmcdContextPool(
        default_c,  # type: ignore[arg-type]
        default_host="127.0.0.1:44321",
        allowlist=al,
        max_targets=2,
        idle_ttl_sec=30.0,
        collector_factory=factory,
        clock=lambda: now_val[0],
    )

    # Concurrent acquisition of the same cold host must create exactly ONE collector
    results: List[Any] = []
    threads = [threading.Thread(target=lambda: results.append(pool.get_collector("h1.internal:44321"))) for _ in range(5)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert create_calls["count"] == 1
    assert len({id(r) for r in results}) == 1

    # Exceed max_targets=2 -> oldest (h1) is evicted & closed cleanly
    now_val[0] = 105.0
    c2 = pool.get_collector("h2.internal:44321")
    now_val[0] = 110.0
    c3 = pool.get_collector("h3.internal:44321")
    assert created[0].stopped and created[0].closed
    assert not c2.closed and not c3.closed
    assert pool.stats()["evictions"] == 1

    # Idle TTL expiry
    now_val[0] = 150.0
    pruned = pool.prune_idle()
    assert pruned == 2
    assert c2.closed and c3.closed

    # Unlisted host fails closed with PermissionError
    with pytest.raises(PermissionError):
        pool.get_collector("forbidden.internal:44321")

    pool.close_all()


def test_http_api_stats_host_allowlist_403_and_200() -> None:
    default_c = _StubCollector("default-host")
    al = PmcdTargetAllowlist(["allowed.lan:44321"], default_host="127.0.0.1:44321")
    pool = PmcdContextPool(
        default_c,  # type: ignore[arg-type]
        default_host="127.0.0.1:44321",
        allowlist=al,
        collector_factory=lambda hs: _StubCollector(hs),  # type: ignore[arg-type]
    )
    srv = ResilientThreadingHTTPServer(("127.0.0.1", 0), StatsHandler)
    srv.allowed_hosts = allowed_hosts("127.0.0.1")
    srv.collector = default_c  # type: ignore[attr-defined]
    srv.pmcd_pool = pool  # type: ignore[attr-defined]
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    try:
        port = srv.server_address[1]
        conn = http.client.HTTPConnection("127.0.0.1", port, timeout=3.0)
        try:
            conn.request("GET", "/api/stats?window=60&host=allowed.lan:44321")
            r1 = conn.getresponse()
            body1 = json.loads(r1.read().decode("utf-8"))
            assert r1.status == 200
            assert body1["hostname"] == "allowed.lan:44321"

            conn.request("GET", "/api/stats?window=60&host=blocked.lan:44321")
            r2 = conn.getresponse()
            body2 = json.loads(r2.read().decode("utf-8"))
            assert r2.status == 403
            assert body2["error"] == "host_not_allowed"

            conn.request("GET", "/api/stats?window=60&host=169.254.169.254:44321")
            r3 = conn.getresponse()
            r3.read()
            assert r3.status == 400
        finally:
            conn.close()
    finally:
        srv.shutdown()
        srv.server_close()
        pool.close_all()


# ---------------------------------------------------------------------------
# Track B + Track C + Track D + Track E via Fake pmproxy PMAPI Server
# ---------------------------------------------------------------------------

def _start_fake_pmproxy(*, indom_count: int = 3) -> tuple[ThreadingHTTPServer, int, Dict[str, Any]]:
    state: Dict[str, Any] = {
        "context_queries": [],
        "tick": 0,
        "indom_count": indom_count,
    }

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: Any) -> None:
            return

        def _send(self, code: int, obj: Dict[str, Any]) -> None:
            raw = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            parsed = urlparse(self.path)
            qs = parse_qs(parsed.query)
            if parsed.path == "/pmapi/context":
                state["context_queries"].append(parsed.query)
                self._send(200, {"context": 42, "hostspec": qs.get("hostspec", ["archive"])[0], "labels": {"hostname": "remote-lnx-01"}})
                return
            if parsed.path == "/pmapi/metric":
                req_names = [n for n in (qs.get("names", [""])[0]).split(",") if n]
                supported = {
                    "hinv.ncpu": {"type": "u32", "units": "none"},
                    "hinv.physmem": {"type": "u64", "units": "Mbyte"},
                    "kernel.uname.sysname": {"type": "string", "units": "none"},
                    "kernel.uname.release": {"type": "string", "units": "none"},
                    "kernel.uname.nodename": {"type": "string", "units": "none"},
                    "kernel.all.cpu.user": {"type": "u64", "units": "millisec"},
                    "kernel.all.cpu.sys": {"type": "u64", "units": "millisec"},
                    "kernel.all.cpu.idle": {"type": "u64", "units": "millisec"},
                    "mem.util.used": {"type": "u64", "units": "Kbyte"},
                    "mem.util.available": {"type": "u64", "units": "Kbyte"},
                    "proc.psinfo.pid": {"type": "u32", "units": "none", "indom": "3.9"},
                    "proc.psinfo.cmd": {"type": "string", "units": "none", "indom": "3.9"},
                    "proc.psinfo.utime": {"type": "u64", "units": "millisec", "indom": "3.9"},
                    "proc.psinfo.stime": {"type": "u64", "units": "millisec", "indom": "3.9"},
                    "proc.memory.rss": {"type": "u64", "units": "Kbyte", "indom": "3.9"},
                    "network.persocket.state": {"type": "u32", "units": "none", "indom": "159.0"},
                    "network.persocket.round_trip.rtt": {"type": "double", "units": "millisec", "indom": "159.0"},
                    "network.persocket.sendq": {"type": "u64", "units": "byte", "indom": "159.0"},
                    "network.persocket.pid": {"type": "u32", "units": "none", "indom": "159.0"},
                    "json.pmhost_posture.lens2_software_rung": {"type": "u32", "units": "none"},
                    "json.pmhost_posture.lens3_patch_rung": {"type": "u32", "units": "none"},
                    "json.pmhost_posture.lens4_config_rung": {"type": "u32", "units": "none"},
                    "json.pmhost_posture.lens5_security_rung": {"type": "u32", "units": "none"},
                    "json.pmhost_posture.lens6_observability_rung": {"type": "u32", "units": "none"},
                    "json.pmhost_posture.kev_count": {"type": "u32", "units": "none"},
                    "json.pmhost_posture.days_to_eos": {"type": "s32", "units": "none"},
                }
                metrics = [{"name": n, **supported[n]} for n in req_names if n in supported]
                self._send(200, {"metrics": metrics})
                return
            if parsed.path == "/pmapi/indom":
                indom = qs.get("indom", [""])[0]
                cnt = int(state["indom_count"])
                if indom == "3.9":
                    insts = [{"instance": i + 1, "name": f"{100 + i} worker-{i}"} for i in range(cnt)]
                else:
                    insts = [{"instance": i + 1, "name": f"10.0.0.{i % 250}:5432"} for i in range(cnt)]
                self._send(200, {"instances": insts})
                return
            if parsed.path == "/pmapi/fetch":
                state["tick"] += 1
                tk = state["tick"]
                req_names = [n for n in (qs.get("names", [""])[0]).split(",") if n]
                val_map: Dict[str, List[Dict[str, Any]]] = {
                    "hinv.ncpu": [{"instance": None, "value": 4}],
                    "hinv.physmem": [{"instance": None, "value": 16384}],
                    "kernel.uname.sysname": [{"instance": None, "value": "Linux"}],
                    "kernel.uname.release": [{"instance": None, "value": "6.8.0"}],
                    "kernel.uname.nodename": [{"instance": None, "value": "remote-lnx-01"}],
                    "kernel.all.cpu.user": [{"instance": None, "value": tk * 400}],
                    "kernel.all.cpu.sys": [{"instance": None, "value": tk * 100}],
                    "kernel.all.cpu.idle": [{"instance": None, "value": tk * 3500}],
                    "mem.util.used": [{"instance": None, "value": 8 * 1024 * 1024}],
                    "mem.util.available": [{"instance": None, "value": 8 * 1024 * 1024}],
                    "proc.psinfo.pid": [{"instance": 1, "value": 100}, {"instance": 2, "value": 101}],
                    "proc.psinfo.cmd": [{"instance": 1, "value": "postgres"}, {"instance": 2, "value": "nginx"}],
                    "proc.psinfo.utime": [{"instance": 1, "value": tk * 600}, {"instance": 2, "value": tk * 100}],
                    "proc.psinfo.stime": [{"instance": 1, "value": tk * 50}, {"instance": 2, "value": tk * 10}],
                    "proc.memory.rss": [{"instance": 1, "value": 512 * 1024}, {"instance": 2, "value": 64 * 1024}],
                    "network.persocket.state": [{"instance": 1, "value": 1}, {"instance": 2, "value": 8}],
                    "network.persocket.round_trip.rtt": [{"instance": 1, "value": 42.5}, {"instance": 2, "value": 8.0}],
                    "network.persocket.sendq": [{"instance": 1, "value": 65536}, {"instance": 2, "value": 1024}],
                    "network.persocket.pid": [{"instance": 1, "value": 100}, {"instance": 2, "value": 101}],
                    "json.pmhost_posture.lens2_software_rung": [{"instance": None, "value": 1}],
                    "json.pmhost_posture.lens3_patch_rung": [{"instance": None, "value": 2}],
                    "json.pmhost_posture.lens4_config_rung": [{"instance": None, "value": 0}],
                    "json.pmhost_posture.lens5_security_rung": [{"instance": None, "value": 1}],
                    "json.pmhost_posture.lens6_observability_rung": [{"instance": None, "value": 0}],
                    "json.pmhost_posture.kev_count": [{"instance": None, "value": 2}],
                    "json.pmhost_posture.days_to_eos": [{"instance": None, "value": 90}],
                }
                vals = [{"name": n, "instances": val_map[n]} for n in req_names if n in val_map]
                self._send(200, {"timestamp": 1700000000.0 + tk, "values": vals})
                return
            self._send(404, {"message": "not found"})

    srv = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv, srv.server_address[1], state


def test_tier2_culprits_remote_posture_and_watchdog() -> None:
    srv, port, _ = _start_fake_pmproxy(indom_count=2)
    coll = PmcdHostTelemetryCollector(
        pmcd_host="remote-lnx-01:44321",
        pmproxy_url=f"http://127.0.0.1:{port}",
        strict_pmcd=True,
        poll_interval_s=0.3,
        tier2_interval_s=2.0,
        state_path="off",
    )
    try:
        # Run a second poll so counter rates for Tier 1 & Tier 2 settle
        coll._poll_pmcd_once()
        snap = coll.sample(window_sec=60)
        assert snap["platform"]["telemetry_source"] == "pmcd"
        # Tier 2 process culprits populated
        assert len(snap["processes"]["top_mem"]) == 2
        assert snap["processes"]["top_mem"][0]["name"] == "postgres"
        assert snap["processes"]["top_mem"][0]["rss_mb"] == 512.0
        # Tier 2 socket culprits populated
        assert snap["network"]["rtt_p50_ms"] is not None
        assert snap["network"]["sendq_max_kb"] == 64.0
        assert len(snap["network"]["sockets"]) == 2
        # Track E remote posture hydrated from json.pmhost_posture.*
        assert snap["posture"]["source"] == "remote_pmcd_posture"
        assert snap["posture"]["lenses"]["software"] == "Lagging"
        assert snap["posture"]["lenses"]["patch"] == "Critically exposed"
        assert snap["posture"]["patch"]["kev_count"] == 2
        # Track D watchdog present and healthy
        wd = snap["watchdog"]
        assert wd["pmcd_consecutive_failures"] == 0
        assert wd["stalled"] is False
        assert wd["tier2_last_age_s"] is not None
    finally:
        coll.close()
        srv.shutdown()
        srv.server_close()


def test_tier2_indom_cardinality_safety_cap() -> None:
    srv, port, _ = _start_fake_pmproxy(indom_count=50)
    coll = PmcdHostTelemetryCollector(
        pmcd_host="huge-host:44321",
        pmproxy_url=f"http://127.0.0.1:{port}",
        strict_pmcd=True,
        max_tier2_instances=20,
        state_path="off",
    )
    try:
        snap = coll.sample(window_sec=60)
        reason = snap["watchdog"]["tier2_skipped_reason"]
        assert reason is not None
        assert "process_indom_exceeds_20" in reason
        assert "socket_indom_exceeds_20" in reason
        assert snap["processes"]["top_cpu"] == []
    finally:
        coll.close()
        srv.shutdown()
        srv.server_close()


# ---------------------------------------------------------------------------
# Track C: Archivefile Containment & Replay
# ---------------------------------------------------------------------------

def test_archivefile_containment_blocks_traversal_and_prefix_tricks(tmp_path: Path) -> None:
    arc_root = tmp_path / "archives"
    arc_root.mkdir()
    sibling = tmp_path / "archives_evil"
    sibling.mkdir()
    good = arc_root / "20261222.0.meta"
    good.write_text("ok", encoding="utf-8")
    bad_sibling = sibling / "secret.meta"
    bad_sibling.write_text("nope", encoding="utf-8")

    assert validate_archivefile(str(good), arc_root) == os.path.realpath(str(good))
    assert validate_archivefile("20261222.0.meta", arc_root) == os.path.realpath(str(good))

    with pytest.raises(ValueError):
        validate_archivefile("../archives_evil/secret.meta", arc_root)
    with pytest.raises(ValueError):
        validate_archivefile(str(bad_sibling), arc_root)
    with pytest.raises(ValueError):
        validate_archivefile("20261222.0.meta?inject=1", arc_root)
    with pytest.raises(ValueError):
        PmcdPmapiClient(archivefile=str(good), allowed_archive_root=None)


def test_pmcd_collector_archive_replay_mode(tmp_path: Path) -> None:
    arc_root = tmp_path / "pmlogger"
    arc_root.mkdir()
    arc_file = arc_root / "host1-20261222"
    arc_file.write_text("stub", encoding="utf-8")

    srv, port, state = _start_fake_pmproxy(indom_count=2)
    coll = PmcdHostTelemetryCollector(
        pmproxy_url=f"http://127.0.0.1:{port}",
        archivefile=str(arc_file),
        allowed_archive_root=arc_root,
        state_path="off",
    )
    try:
        snap = coll.sample(window_sec=60)
        assert snap["platform"]["telemetry_source"] == "pmcd_archive"
        assert any("archivefile=" in q for q in state["context_queries"])
    finally:
        coll.close()
        srv.shutdown()
        srv.server_close()


# ---------------------------------------------------------------------------
# Track E: Atomic JSON Posture Bridge
# ---------------------------------------------------------------------------

def test_atomic_posture_json_export_and_parse(tmp_path: Path) -> None:
    posture = {
        "schema": "pmhost.plane_c.v1",
        "lenses": {
            "software": "Lagging",
            "patch": "Critically exposed",
            "config": "Fragile",
            "security": "Weak",
            "observability": "Diagnosable",
        },
        "software": {"days_to_eos": 45},
        "patch": {"pending_reboot": True, "kev_cves": ["CVE-2026-0001"], "patch_latency_days": 14.2},
        "security": {"failed_controls": ["ssh_root_login", "unapproved_port"]},
    }
    flat = flatten_posture_for_pmdajson(posture)
    assert flat["lens2_software_rung"] == 1
    assert flat["lens3_patch_rung"] == 2
    assert flat["reboot_pending"] == 1
    assert flat["kev_count"] == 1
    assert flat["failed_controls_count"] == 2

    out_path = tmp_path / "posture" / "pmhost_posture.json"
    written = write_posture_json_atomic(posture, out_path)
    assert written == out_path
    loaded = json.loads(out_path.read_text(encoding="utf-8"))
    assert loaded["schema"] == "pmhost.pmdajson_posture.v1"
    assert loaded["kev_count"] == 1

    # Round-trip remote metric parser
    raw_pmapi = {f"json.pmhost_posture.{k}": [(None, v)] for k, v in loaded.items() if isinstance(v, (int, float))}
    parsed = parse_remote_posture_metrics(raw_pmapi)
    assert parsed is not None
    assert parsed["lenses"]["software"] == "Lagging"
    assert parsed["lenses"]["patch"] == "Critically exposed"
    assert parsed["lenses"]["security"] == "Weak"
    assert parsed["patch"]["pending_reboot"] is True
