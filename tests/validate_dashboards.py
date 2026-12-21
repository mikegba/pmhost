"""
End-to-end Playwright & Grafana Linter validation suite for pmhost:
1. Grafana Dashboard CI Linter (`grafana/generate_dashboard.py`)
2. App 1 ('/'): 4K 16:9 Widescreen Menu-Bar Pill & 3-Across Time-Series Popover Flyouts
3. App 2 ('/slo'): 4K 16:9 Widescreen 9-Band Good-Minute SLO & Impact Health Dashboard

Validates:
- Time Window dropdown (#select-window: 30s, 1m, 5m, 15m, 30m, 1h)
- Update Rate dropdown (#select-refresh: 0.5s, 1s, 2s, 5s, 10s, Paused)
- 4K 16:9 Landscape orientation (scrollWidth > scrollHeight) on both App 1 (/) and App 2 (/slo)
- All 34 SVG time-series graphs + inline sparklines on App 2 (/slo) and popover time-series graphs on App 1 (/)
- P50 + P99 percentiles, separate Read/Write latency modes, fixed y-axes with overflow markers, and deep-link URL state
- Zero console errors and zero page errors
- Per-OS vocabulary: on Linux no Windows-only term (DPC, Commit Charge, Nonpaged, windows.pmie, ...)
  appears in either app, any App 1 popover or any App 2 simulation (App 1's simulation buttons are
  not clicked); on Windows one marker phrase of the original text must be present in each app
"""

from __future__ import annotations

import json
import os
import re
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path
from playwright.sync_api import sync_playwright

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from grafana.generate_dashboard import build_dashboard, lint_dashboard  # noqa: E402
from pmhost.pcp_catalog import compute_psi_impact_themes  # noqa: E402

EDGE_CANDIDATES = [
    r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
    r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
]


#: Windows-only vocabulary that must not be shown when the server runs on Linux.
WINDOWS_ONLY_TERMS = re.compile(
    r"Windows|WINDOWS|windows\.pmie|\bNT\b|Win32|\bDPC\b|\bISR\b|Commit Charge|Nonpaged|"
    r"Paged Pool|Standby|Executive|250k|NTFS|commit_pct"
)


def _server_os(base_url: str) -> str:
    with urllib.request.urlopen(f"{base_url}/api/stats?window=60", timeout=30) as resp:
        return json.load(resp).get("platform", {}).get("os", "windows")


def _assert_os_vocabulary(server_os: str, app: str, texts: list[str], windows_marker: str) -> None:
    """Fail if a Linux render shows Windows-only terms, or a Windows render lost its wording."""
    assert texts, f"{app}: no rendered text collected to check vocabulary against"
    joined = "\n".join(texts)
    if server_os == "linux":
        hits = sorted({m.group(0) for m in WINDOWS_ONLY_TERMS.finditer(joined)})
        assert not hits, f"{app}: Windows-only terms shown on Linux: {hits}"
    else:
        assert windows_marker in joined, f"{app}: Windows wording {windows_marker!r} missing on Windows"
    print(f"[{app}] OS vocabulary OK for {server_os} ({len(texts)} views checked)")


def _free_port() -> int:
    """An ephemeral TCP port that is free on 127.0.0.1 right now."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _is_port_open(host: str, port: int) -> bool:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.settimeout(0.5)
        return s.connect_ex((host, port)) == 0


def _launch_browser(p):
    for candidate in EDGE_CANDIDATES:
        if os.path.exists(candidate):
            return p.chromium.launch(executable_path=candidate, headless=True)
    return p.chromium.launch(headless=True)


# Hostile-data check: every string in /api/stats can come from an untrusted source (process command
# lines, mount points, interface names, pmproxy replies), so a page must render it as text. The
# payload breaks out of attributes and quotes, and would set window.__xss if it ever ran.
XSS_PAYLOAD = "\"'><img src=x onerror=\"window.__xss=1\">"


def _poison(value):
    """Prefix every string in a snapshot (not the keys) with the payload."""
    if isinstance(value, dict):
        return {k: _poison(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_poison(v) for v in value]
    if isinstance(value, str):
        return XSS_PAYLOAD + value
    return value


def _hostile_data_check(browser, base_url: str) -> None:
    with urllib.request.urlopen(f"{base_url}/api/stats?window=60", timeout=30) as resp:
        body = json.dumps(_poison(json.loads(resp.read())))
    views = (
        ("/", ["src-io_stall", "src-mem_thrash", "src-dpc_storm", "src-live"]),
        ("/slo", ["btn-io_stall", "btn-mem_thrash", "btn-dpc_storm", "btn-stale_unknown", "btn-live"]),
    )
    for path, buttons in views:
        page = browser.new_page(viewport={"width": 2880, "height": 1620})
        errors: list = []
        _watch_errors(page, path, errors)
        page.route("**/api/stats*", lambda route: route.fulfill(status=200, content_type="application/json", body=body))
        page.goto(f"{base_url}{path}", wait_until="networkidle")
        page.wait_for_timeout(800)
        rendered = []

        def visit() -> None:
            # Fire every inline mouseenter handler: data placed in one would run here.
            page.evaluate("document.querySelectorAll('[onmouseenter]').forEach(e => e.dispatchEvent(new MouseEvent('mouseenter')))")
            page.wait_for_timeout(100)
            rendered.append(page.inner_text("body"))

        visit()
        if path == "/":
            for idx in range(page.locator("#pill-bar > button").count()):
                page.locator("#pill-bar > button").nth(idx).click()
                visit()
        for btn in buttons:
            page.locator(f"#{btn}").click()
            page.wait_for_timeout(300)
            if path == "/":
                for idx in range(page.locator("#pill-bar > button").count()):
                    page.locator("#pill-bar > button").nth(idx).click()
                    visit()
            else:
                visit()
        ran = page.evaluate("window.__xss")
        injected = page.locator("img[src='x']").count()
        shown = sum(t.count('onerror="window.__xss=1"') for t in rendered)
        page.close()
        assert ran is None and injected == 0, f"{path}: API strings were interpreted as HTML (ran={ran}, injected <img>={injected})"
        assert shown > 0, f"{path}: the hostile strings never reached the page as text, so the check examined nothing"
        assert not errors, f"{path}: errors while rendering hostile data: {errors}"
        print(f"[hostile data {path}] payload rendered as text {shown} times across {len(rendered)} views; never executed")


def _watch_errors(page, label: str, errors: list) -> None:
    """Send ``page``'s uncaught errors and console errors to ``errors``.

    Both apps catch a failed render and log it with console.error, so a page error alone would
    miss a page that throws while rendering and stops part-way (R10, review finding 3).
    """
    page.on("pageerror", lambda exc: errors.append(f"{label} PAGEERROR: {exc}"))
    page.on(
        "console",
        lambda msg: errors.append(f"{label} CONSOLE.{msg.type}: {msg.text}")
        if msg.type == "error" and "favicon.ico" not in msg.text
        else None,
    )


def _serve(body: str):
    """A route handler serving ``body`` (bound now: Playwright passes a 2-argument handler the request)."""
    return lambda route: route.fulfill(status=200, content_type="application/json", body=body)


def _modelled_psi_check(browser, base_url: str) -> None:
    """Both pages label modelled PSI as modelled, and only then (R8).

    Serves the live snapshot twice, once with PSI provenance "synthesized" and once "measured",
    and counts the MODELLED chips (their title is the provenance text) and the pill's PSI title.
    """
    with urllib.request.urlopen(f"{base_url}/api/stats?window=60", timeout=30) as resp:
        live = json.loads(resp.read())
    counts = {}
    errors: list = []
    for source in ("synthesized: test model", "measured: test kernel PSI"):
        snap = json.loads(json.dumps(live))
        snap["platform"]["provenance"]["psi"] = source
        snap["platform"]["provenance"]["psi.irq.full"] = source
        snap["psi_themes"] = compute_psi_impact_themes(snap)  # as the server would for this provenance
        body = json.dumps(snap)
        for path in ("/", "/slo"):
            page = browser.new_page(viewport={"width": 2880, "height": 1620})
            _watch_errors(page, f"{path} ({source})", errors)
            page.route("**/api/stats*", _serve(body))
            page.goto(f"{base_url}{path}", wait_until="networkidle")
            page.wait_for_timeout(800)
            pill = ""
            labelled = []
            if path == "/":
                pill = page.inner_text("#pill-bar")
                # Every PSI-driven flyout badge (CPU, RAM, DISK) carries the MODEL label (R9).
                for idx in range(page.locator("#pill-bar > button").count()):
                    page.locator("#pill-bar > button").nth(idx).click()
                    page.wait_for_timeout(150)
                    labelled.append("MODEL PSI" in page.inner_text("body") or "MODEL NOMINAL" in page.inner_text("body"))
                psi_button = page.locator("#pill-bar > button", has_text="PSI").first
                psi_button.click()
                page.wait_for_timeout(200)
            else:
                # The STORAGE I/O and OVERALL HOST verdicts can come from modelled PSI (R9).
                for title in ("STORAGE I/O", "OVERALL HOST"):
                    tile = page.locator("#verdict-tiles > div", has_text=title).first.inner_text()
                    labelled.append("modelled" in tile)
            chips = page.locator(f'span[title="{source}"]').count()
            counts[(source.split(":")[0], path)] = (chips, "PSI (MODEL)" in pill, labelled)
            page.close()
    assert not errors, f"modelled PSI views: {errors}"
    for path in ("/", "/slo"):
        modelled, measured = counts[("synthesized", path)], counts[("measured", path)]
        assert modelled[0] > 0, f"{path}: no MODELLED chip shown for synthesized PSI"
        assert measured[0] == 0, f"{path}: a MODELLED chip shown for measured PSI"
        assert modelled[2] and any(modelled[2]), f"{path}: no modelled label on a PSI-driven verdict ({modelled[2]})"
        assert not any(measured[2]), f"{path}: a modelled label shown for measured PSI ({measured[2]})"
        if path == "/slo":
            assert all(modelled[2]), f"/slo: STORAGE I/O and OVERALL HOST must both say modelled ({modelled[2]})"
        print(f"[modelled PSI {path}] {modelled[0]} MODELLED chips when synthesized, {measured[0]} when measured; "
              f"{sum(modelled[2])} of {len(modelled[2])} verdict views labelled when synthesized, 0 when measured")
    assert counts[("synthesized", "/")][1] and not counts[("measured", "/")][1], \
        f"pill PSI title: modelled={counts[('synthesized', '/')][1]}, measured={counts[('measured', '/')][1]}"
    print("[modelled PSI /] pill reads 'PSI (MODEL)' only when synthesized")


def _open(browser, base_url: str, path: str, snap: dict, errors: list):
    """Open ``path`` with every /api/stats request answered by ``snap``; page and console errors go to ``errors``."""
    page = browser.new_page(viewport={"width": 2880, "height": 1620})
    _watch_errors(page, path, errors)
    page.route("**/api/stats*", _serve(json.dumps(snap)))
    page.goto(f"{base_url}{path}", wait_until="networkidle")
    page.wait_for_timeout(800)
    return page


def _sli_good(snap: dict, ids: tuple, good) -> None:
    for s in snap["slo"]["slis"]:
        if s["id"] in ids:
            s["good"] = good


def _slo_values_check(browser, base_url: str) -> None:
    """Rendered values that the unit suite cannot see (R9, review finding 4 and findings 2-3).

    Each case serves a crafted snapshot and reads what the page shows: the Tier 1 page badge's
    14.4x rule, the Unknown Share badge, the coverage tile's held-minutes rule, the SLI table
    under stale telemetry, App 1's lens-card "met" rule, and a null RTT or retransmission ratio
    rendered as n/a. Console errors fail it too: both pages log a render that throws (R10).
    """
    with urllib.request.urlopen(f"{base_url}/api/stats?window=60", timeout=30) as resp:
        live = json.loads(resp.read())
    errors: list = []
    checked = 0

    def fresh() -> dict:
        return json.loads(json.dumps(live))

    # Tier 1 page badge: bad from 14.4x, OK below, not judged without a rate.
    for rate, expect in ((14.4, "TIER 1 PAGE (14.4x"), (14.3, "TIER 1 PAGE: OK (14.3x"), (None, "TIER 1 PAGE: NOT JUDGED")):
        snap = fresh()
        snap["slo"]["burn_fast_history"] = [None] * 5 + [rate]
        page = _open(browser, base_url, "/slo", snap, errors)
        text = page.inner_text("#panel-1c")
        page.close()
        assert expect in text, f"page badge at {rate}: expected {expect!r} in {text[:160]!r}"
        checked += 1

    # Unknown Share badge: the larger lens share of the whole window.
    snap = fresh()
    snap["slo"]["lens_a"]["unknown_pct"], snap["slo"]["lens_b"]["unknown_pct"] = 12.5, 40.0
    page = _open(browser, base_url, "/slo", snap, errors)
    badge = page.inner_text("#unknown-share-badge")
    page.close()
    assert badge.startswith("Unknown Share: 40.0%"), badge
    checked += 1

    # Coverage tile: judged on held minutes, so a young window alone is not WATCH.
    for held, expect in ((0.0, "OK"), (5.0, "OK"), (10.0, "WATCH"), (None, "WATCH")):
        snap = fresh()
        _sli_good(snap, ("SLI-A2", "SLI-B1"), True)
        for lens in ("lens_a", "lens_b"):
            snap["slo"][lens]["unknown_pct"] = 99.9
            snap["slo"][lens]["unknown_held_pct"] = held
        page = _open(browser, base_url, "/slo", snap, errors)
        tile = page.locator("#verdict-tiles > div", has_text="COVERAGE & FRESHNESS").first.inner_text()
        page.close()
        assert expect in tile and ("WATCH" not in tile if expect == "OK" else True), f"coverage tile, held {held}: {tile!r}"
        checked += 1

    # SLI table: stale telemetry judges nothing.
    for stale, expect, never in ((True, "UNKNOWN", "GOOD SAMPLE"), (False, "GOOD SAMPLE", "UNKNOWN")):
        snap = fresh()
        _sli_good(snap, tuple(s["id"] for s in snap["slo"]["slis"]), True)
        if stale:
            snap["_simulated_stale"] = True
        page = _open(browser, base_url, "/slo", snap, errors)
        table = page.text_content("#sli-table-body") or ""  # the band may be collapsed
        page.close()
        assert expect in table and never not in table, f"SLI table, stale={stale}: {table[:200]!r}"
        checked += 1

    # App 1 lens card: met (green) only when judged, at or over objective, and the minute not bad.
    for comp, minute, expect in ((99.5, True, "border-emerald-500/30"), (99.4, True, "border-rose-500/60"),
                                 (99.9, False, "border-rose-500/60"), (None, True, "border-slate-600/50")):
        snap = fresh()
        lens = snap["slo"]["lens_a"]
        lens.update({"compliance_pct": comp, "objective_pct": 99.5, "cur_minute_good": minute})
        page = _open(browser, base_url, "/", snap, errors)
        cls = page.locator(".glass-card", has_text=lens["name"]).first.get_attribute("class")
        page.close()
        assert expect in cls, f"lens card at {comp}% (minute good={minute}): {cls!r}"
        checked += 1

    # A null RTT (Linux /proc/net/tcp fallback) renders as n/a on both pages, never 0 ms or null.
    snap = fresh()
    snap["network"].update({"rtt_p50_ms": None, "rtt_p95_ms": None, "rtt_p99_ms": None})
    snap["network"]["sockets"] = [{"pid": 1, "process": "probe", "owner_hidden": False, "unowned": False,
                                   "local": "127.0.0.1:1", "remote": "127.0.0.1:2", "state": "ESTAB",
                                   "rtt_ms": None, "sendq_kb": 0.0, "retrans": 0}]
    page = _open(browser, base_url, "/slo", snap, errors)
    tile = page.locator("#verdict-tiles > div", has_text="NETWORK & SOCKETS").first.inner_text()
    body = page.inner_text("body")
    page.close()
    assert "RTT P50=n/a P99=n/a" in tile, tile
    assert "nullms" not in body and "NaN" not in body, "a null RTT reached /slo as text"
    page = _open(browser, base_url, "/", snap, errors)
    page.locator("#pill-bar > button", has_text="NET").first.click()
    page.wait_for_timeout(200)
    body = page.inner_text("body")
    page.close()
    assert "RTT n/a" in body and "nullms" not in body, "App 1 socket row does not show RTT n/a"
    checked += 2

    # A retransmission ratio not yet measured (no earlier /proc/net/snmp reading) reads n/a (R10).
    snap = fresh()
    snap["network"].update({"retrans_pct": None, "out_segs_per_s": None})
    page = _open(browser, base_url, "/slo", snap, errors)
    text = page.text_content("body") or ""  # the Band summary is in a collapsed band
    page.close()
    assert "Retrans=n/a" in text and "null%" not in text, "a null retransmission ratio reached /slo as text"
    checked += 1

    assert not errors, f"page or console errors: {errors}"
    print(f"[SLO values] {checked} rendered-value cases checked on / and /slo; 0 page or console errors")


def main() -> None:
    # 1. Run Grafana Dashboard-as-Code CI Linter
    dash = build_dashboard()
    lint_dashboard(dash)

    # 2. Start this checkout's own web_server on a free port. Never reuse whatever already
    #    answers on 8765: under WSL mirrored networking 127.0.0.1:8765 can be a server on the
    #    Windows host running different code, and the suite would silently test that instead.
    port = _free_port()
    base_url = f"http://127.0.0.1:{port}"
    server_proc = subprocess.Popen(
        [sys.executable, "-m", "pmhost.web_server", "--port", str(port)],
        cwd=str(REPO_ROOT),
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    deadline = time.monotonic() + 90
    while not _is_port_open("127.0.0.1", port):
        if server_proc.poll() is not None:
            raise RuntimeError(f"web_server exited ({server_proc.returncode}): {server_proc.stderr.read().decode()[-2000:]}")
        if time.monotonic() > deadline:
            server_proc.terminate()
            raise RuntimeError(f"web_server did not open port {port} within 90s")
        time.sleep(0.2)
    print(f"[server] this checkout's web_server (pid {server_proc.pid}) on {base_url}")

    try:
        server_os = _server_os(base_url)
        with sync_playwright() as p:
            browser = _launch_browser(p)

            # =================================================================
            # Validate App 1: / (4K 16:9 Widescreen)
            # =================================================================
            page1 = browser.new_page(viewport={"width": 2880, "height": 1620})
            errors1: list[str] = []
            _watch_errors(page1, "App 1", errors1)

            page1.goto(f"{base_url}/", wait_until="networkidle")
            page1.wait_for_timeout(800)
            assert not errors1, f"App 1 (/) had JS errors on load: {errors1}"

            for win_val, expected_axis in [("300", "-5m"), ("900", "-15m"), ("3600", "-1h"), ("60", "-1m")]:
                page1.locator("#select-window").select_option(win_val)
                page1.wait_for_timeout(200)
                assert expected_axis in page1.locator("#popover-card").inner_text(), (
                    f"App 1 popover x-axis did not update to {expected_axis} for window={win_val}"
                )
                assert not errors1, f"App 1 error on window={win_val}: {errors1}"

            for ref_val in ["500", "2000", "0", "1000"]:
                page1.locator("#select-refresh").select_option(ref_val)
                page1.wait_for_timeout(100)
                assert not errors1, f"App 1 error on refresh={ref_val}: {errors1}"

            pill_buttons = page1.locator("#pill-bar > button").count()
            assert pill_buttons == 7, f"Expected 7 pill buttons, got {pill_buttons}"
            app1_texts = [page1.title(), page1.inner_text("body")]
            for idx in range(pill_buttons):
                page1.locator("#pill-bar > button").nth(idx).click()
                page1.wait_for_timeout(100)
                svg_count = page1.locator("#popover-card svg").count()
                assert svg_count >= 2, f"Expected >=2 SVG time-series graphs in App 1 popover {idx}, got {svg_count}"
                assert not errors1, f"App 1 error on pill {idx}: {errors1}"
                app1_texts.append(page1.inner_text("#popover-card"))
            _assert_os_vocabulary(server_os, "App 1 /", app1_texts, "CPU & NT Kernel Scheduler")
            # Case-insensitive: the heading is CSS-uppercased and inner_text applies text-transform.
            assert "pmhost rule alerts" in "\n".join(app1_texts).lower(), "App 1: pmhost rule label missing"

            page1.locator("#pill-bar > button").nth(0).click()
            page1.wait_for_timeout(200)
            total_app1_svgs = page1.locator("svg").count()
            dim1 = page1.evaluate("() => ({w: document.documentElement.scrollWidth, h: document.documentElement.scrollHeight})")
            print(
                f"[App 1 /] Verified dropdowns & popovers | Total SVGs: {total_app1_svgs} | "
                f"Dimensions: {dim1['w']}x{dim1['h']} (Landscape ratio: {dim1['w']/dim1['h']:.2f}:1)"
            )
            assert dim1["w"] > dim1["h"], f"App 1 (/) must be landscape (width > height), got {dim1}"

            # Verify horizontal grid spans are not squashed in App 1 (/)
            app1_geom = page1.evaluate("""() => {
                const sloBand = document.getElementById('slo-band').getBoundingClientRect();
                const pillCard = document.getElementById('pill-bar').parentElement.getBoundingClientRect();
                const popCard = document.getElementById('popover-card').getBoundingClientRect();
                const pills = Array.from(document.querySelectorAll('#pill-bar > button')).map(b => b.getBoundingClientRect());
                return {
                    vw: window.innerWidth,
                    sloW: sloBand.width,
                    pillCardW: pillCard.width,
                    popW: popCard.width,
                    pillTops: pills.map(p => Math.round(p.top))
                };
            }""")
            assert app1_geom["sloW"] + app1_geom["pillCardW"] > app1_geom["vw"] * 0.90, (
                f"App 1 Tier 1 horizontally squashed: {app1_geom}"
            )
            assert app1_geom["popW"] > app1_geom["vw"] * 0.60, (
                f"App 1 popover-card horizontally squashed: {app1_geom}"
            )
            assert len(set(app1_geom["pillTops"])) == 1, (
                f"App 1 7-module pill-bar did not render in a single horizontal row (sm:grid-cols-7): {app1_geom['pillTops']}"
            )

            # =================================================================
            # Validate App 2: /slo (4K 16:9 Widescreen)
            # =================================================================
            page2 = browser.new_page(viewport={"width": 2880, "height": 1620})
            errors2: list[str] = []
            _watch_errors(page2, "App 2", errors2)

            page2.goto(f"{base_url}/slo", wait_until="networkidle")
            page2.wait_for_timeout(800)
            assert not errors2, f"App 2 (/slo) had JS errors on load: {errors2}"

            autocollapse_txt = page2.locator("#btn-autocollapse").inner_text()
            assert "ON" in autocollapse_txt, f"Expected Auto-Collapse ON by default, got {autocollapse_txt}"

            page2.locator("#btn-autocollapse").click()
            page2.wait_for_timeout(250)
            assert "OFF" in page2.locator("#btn-autocollapse").inner_text()

            b1_svgs = page2.locator("#band-1 svg").count()
            b2_svgs = page2.locator("#band-2 svg").count()
            b3_svgs = page2.locator("#band-3 svg").count()
            b4_svgs = page2.locator("#band-4 svg").count()
            b5_svgs = page2.locator("#band-5 svg").count()
            b7_svgs = page2.locator("#band-7 svg").count()
            b8_svgs = page2.locator("#band-8 svg").count()
            total_svgs = page2.locator("svg").count()

            print(
                f"[App 2 /slo] SVG Counts -> Band1:{b1_svgs} Band2(TileSparklines):{b2_svgs} Band3:{b3_svgs} "
                f"Band4:{b4_svgs} Band5:{b5_svgs} Band7:{b7_svgs} Band8:{b8_svgs} (Total: {total_svgs})"
            )
            assert b1_svgs == 3, f"Expected 3 SVG time-series graphs in Band 1, got {b1_svgs}"
            assert b2_svgs == 6, f"Expected 6 inline sparkline SVGs on Band 2 verdict tiles, got {b2_svgs}"
            assert b3_svgs == 3, f"Expected 3 SVG time-series graphs in Band 3, got {b3_svgs}"
            assert b4_svgs == 12, f"Expected 12 SVG time-series graphs in Band 4 (3 per subsystem), got {b4_svgs}"
            assert b5_svgs == 4, f"Expected 4 SVG time-series graphs in Band 5, got {b5_svgs}"
            assert b7_svgs == 2, f"Expected 2 SVG time-series graphs in Band 7, got {b7_svgs}"
            assert b8_svgs == 4, f"Expected 4 SVG time-series graphs in Band 8, got {b8_svgs}"

            band4_text = page2.locator("#band-4").inner_text()
            band2_text = page2.locator("#band-2").inner_text()
            assert "Read P50" in band4_text and "Read P99" in band4_text, "Missing Read P50/P99 in Band 4.3A"
            assert "Write P50" in band4_text and "Write P99" in band4_text, "Missing Write P50/P99 in Band 4.3B"
            assert "P50 (Med Core)" in band4_text and "P99 (Hot Core)" in band4_text, "Missing CPU/DPC P50/P99 in Band 4.2"
            assert "Send-Q P50" in band4_text and "Send-Q P99" in band4_text, "Missing Send-Q P50/P99 in Band 4.4B"
            assert "Rule:" in band2_text and "eval " in band2_text, "Missing Rule ID or eval timestamp on Band 2 Verdict Tiles"
            assert "What Is Wrong Now" in band2_text and "Recovery Criterion" in band2_text, "Missing breach links / recovery criterion in Band 2"

            for win_val, expected_axis in [("30", "-30s"), ("300", "-5m"), ("900", "-15m"), ("1800", "-30m"), ("3600", "-1h"), ("60", "-1m")]:
                page2.locator("#select-window").select_option(win_val)
                page2.wait_for_timeout(200)
                assert expected_axis in page2.locator("#band-3").inner_text(), (
                    f"App 2 Band 3 x-axis did not update to {expected_axis} for window={win_val}"
                )
                assert not errors2, f"App 2 error on window={win_val}: {errors2}"

            for ref_val in ["500", "2000", "5000", "0", "1000"]:
                page2.locator("#select-refresh").select_option(ref_val)
                page2.wait_for_timeout(100)
                if ref_val == "0":
                    assert "PAUSED" in page2.locator("#hdr-freshness-badge").inner_text()
                assert not errors2, f"App 2 error on refresh={ref_val}: {errors2}"

            app2_texts = [page2.title(), page2.inner_text("body")]
            for btn_id in ["btn-io_stall", "btn-mem_thrash", "btn-dpc_storm", "btn-stale_unknown", "btn-live"]:
                page2.locator(f"#{btn_id}").click()
                page2.wait_for_timeout(150)
                assert not errors2, f"App 2 error on {btn_id}: {errors2}"
                app2_texts.append(page2.inner_text("body"))
            _assert_os_vocabulary(server_os, "App 2 /slo", app2_texts, "PCP Windows Host")

            dim2 = page2.evaluate("() => ({w: document.documentElement.scrollWidth, h: document.documentElement.scrollHeight})")
            print(
                f"[App 2 /slo] Dimensions (All Rows Expanded): {dim2['w']}x{dim2['h']} "
                f"(Landscape ratio: {dim2['w']/dim2['h']:.2f}:1)"
            )
            assert dim2["w"] > dim2["h"], f"App 2 (/slo) must be landscape (width > height), got {dim2}"

            # Verify horizontal grid spans are not squashed in App 2 (/slo)
            app2_geom = page2.evaluate("""() => {
                const b1 = document.getElementById('band-1').getBoundingClientRect();
                const b2 = document.getElementById('band-2').getBoundingClientRect();
                const b6 = document.getElementById('band-6').getBoundingClientRect();
                const b7 = document.getElementById('band-7').getBoundingClientRect();
                const subRows = Array.from(document.querySelectorAll('#subsystem-rows > div')).map(el => el.getBoundingClientRect());
                return {
                    vw: window.innerWidth,
                    b1W: b1.width,
                    b2W: b2.width,
                    b6W: b6.width,
                    b7W: b7.width,
                    subRowW0: subRows[0] ? subRows[0].width : 0,
                    subRowW1: subRows[1] ? subRows[1].width : 0,
                    subRowTop0: subRows[0] ? Math.round(subRows[0].top) : 0,
                    subRowTop1: subRows[1] ? Math.round(subRows[1].top) : -1
                };
            }""")
            assert app2_geom["b1W"] + app2_geom["b2W"] > app2_geom["vw"] * 0.90, (
                f"App 2 Band 1 + Band 2 horizontally squashed: {app2_geom}"
            )
            assert app2_geom["b6W"] + app2_geom["b7W"] > app2_geom["vw"] * 0.90, (
                f"App 2 Band 6 + Band 7 horizontally squashed: {app2_geom}"
            )
            assert app2_geom["subRowTop0"] == app2_geom["subRowTop1"], (
                f"App 2 Band 4 subsystem-rows did not render 2-across (xl:grid-cols-2): {app2_geom}"
            )

            _hostile_data_check(browser, base_url)
            _modelled_psi_check(browser, base_url)
            _slo_values_check(browser, base_url)

            # Verify 100% question-titled panels (41/41 containing '?') across Windows & Linux Grafana dashboards
            from grafana.linux_dashboard import build_linux_dashboard
            win_dash = build_dashboard()
            for d_name, d_obj in [("windows", win_dash), ("linux", build_linux_dashboard(win_dash))]:
                all_panels = [p for p in d_obj["panels"] if p.get("type") != "row"] + [
                    sp for p in d_obj["panels"] if p.get("type") == "row" for sp in p.get("panels", [])
                ]
                non_q = [p["title"] for p in all_panels if "?" not in str(p.get("title", ""))]
                assert len(all_panels) == 41 and not non_q, f"{d_name} Grafana non-question panels: {non_q}"

            # Verify bidirectional URL state, pmfleet -> pmhost deep-link hydration, focus highlight & open-redirect guard
            dl_page = browser.new_page(viewport={"width": 1920, "height": 1080})
            dl_errors: list = []
            _watch_errors(dl_page, "deep-link", dl_errors)
            dl_page.goto(
                f"{base_url}/slo?host=sql-prod-01&window=900&focus=storage&source=sim:disk_bottleneck&from_fleet=http://127.0.0.1:8775/slo?os=windows",
                wait_until="networkidle",
            )
            dl_page.wait_for_timeout(350)
            assert not dl_errors, f"Deep-link page errors: {dl_errors}"
            assert dl_page.locator("#select-window").input_value() == "900"
            assert not dl_page.locator("#target-host-banner").evaluate("el => el.classList.contains('hidden')")
            assert "sql-prod-01" in dl_page.locator("#target-host-banner").inner_text()
            assert not dl_page.locator("#return-to-fleet-link").evaluate("el => el.classList.contains('hidden')")
            assert dl_page.locator("#band-5").evaluate("el => el.classList.contains('focus-highlight')")
            nav_pill_href = dl_page.locator("#nav-pill").get_attribute("href") or ""
            assert "window=900" in nav_pill_href and "host=sql-prod-01" in nav_pill_href

            # Open-redirect & credential injection guard verification
            for bad_ret in [
                "http://evil.example/slo",
                "http://127.0.0.1:9999/slo",
                "http://user:pass@127.0.0.1:8775/slo",
                "http://127.0.0.1:8775/admin",
            ]:
                dl_page.goto(f"{base_url}/slo?from_fleet={bad_ret}", wait_until="networkidle")
                dl_page.wait_for_timeout(150)
                assert dl_page.locator("#return-to-fleet-link").evaluate("el => el.classList.contains('hidden')"), (
                    f"Open-redirect guard failed to reject {bad_ret}"
                )

            # Zero clipped diagnostic text elements at 1920x1080 on / and /slo
            clip_js = """() => {
                const clipped = [];
                document.querySelectorAll('td, div, span, p').forEach(el => {
                    const cs = window.getComputedStyle(el);
                    if (cs.overflowX === 'hidden' && cs.textOverflow === 'ellipsis' && el.clientWidth > 0 && el.scrollWidth > el.clientWidth + 2) {
                        clipped.push({ tag: el.tagName, text: (el.innerText || '').slice(0, 60), sw: el.scrollWidth, cw: el.clientWidth });
                    }
                });
                return clipped;
            }"""
            for chk_path in ["/", "/slo"]:
                dl_page.goto(f"{base_url}{chk_path}", wait_until="networkidle")
                dl_page.wait_for_timeout(300)
                clipped = dl_page.evaluate(clip_js)
                assert not clipped, f"{chk_path} @ 1920x1080 has clipped text elements: {clipped[:5]}"
            dl_page.close()
            print("[Deep-Link, Open-Redirect & 1080p Wrapping] All Wave 1-5 UX contract assertions passed!")

            browser.close()
            print("[VALIDATION PASS] All Grafana CI lint & Playwright 4K landscape assertions passed with 0 errors!")
    finally:
        server_proc.terminate()
        server_proc.wait(timeout=10)


if __name__ == "__main__":
    main()
