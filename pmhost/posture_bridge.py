"""Safe Atomic JSON Posture Bridge for pmhost (Plane C -> upstream PCP pmdajson & Remote PMAPI).

Replaces fragile binary MMV v1 struct packing with:
1. Local atomic JSON export (`write_posture_json_atomic`) using `tempfile.mkstemp()`
   (`O_CREAT | O_EXCL` — immune to symlink/TOCTOU overwrites) + POSIX `0o640` (configurable via `mode`)
   + `os.replace()` with bounded Windows `PermissionError` retry, directly readable by upstream PCP `pmdajson`.
2. Remote PMAPI hydration (`parse_remote_posture_metrics`) reading `json.pmhost_posture.*`
   (or `mmv.pmhost_posture.*`) from remote `pmcd` targets so `-H remote-host` displays the
   remote host's Plane C posture rather than local workstation posture.
"""

from __future__ import annotations

import json
import os
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

_LENS_RUNGS: Dict[str, Tuple[str, str, str]] = {
    "software": ("Current", "Lagging", "End of life"),
    "patch": ("Patched", "Exposed", "Critically exposed"),
    "config": ("Sound", "Fragile", "Hazardous"),
    "security": ("Hardened", "Baseline", "Weak"),
    "observability": ("Diagnosable", "Partial", "Blind"),
}

PMCD_POSTURE_METRICS: Tuple[str, ...] = (
    "json.pmhost_posture.lens2_software_rung",
    "json.pmhost_posture.lens3_patch_rung",
    "json.pmhost_posture.lens4_config_rung",
    "json.pmhost_posture.lens5_security_rung",
    "json.pmhost_posture.lens6_observability_rung",
    "json.pmhost_posture.days_to_eos",
    "json.pmhost_posture.reboot_pending",
    "json.pmhost_posture.kev_count",
    "json.pmhost_posture.patch_latency_days",
    "json.pmhost_posture.failed_controls_count",
    "mmv.pmhost_posture.lens2_software_rung",
    "mmv.pmhost_posture.lens3_patch_rung",
    "mmv.pmhost_posture.lens4_config_rung",
    "mmv.pmhost_posture.lens5_security_rung",
    "mmv.pmhost_posture.lens6_observability_rung",
    "mmv.pmhost_posture.days_to_eos",
    "mmv.pmhost_posture.reboot_pending",
    "mmv.pmhost_posture.kev_count",
    "mmv.pmhost_posture.patch_latency_days",
    "mmv.pmhost_posture.failed_controls_count",
)


def _state_to_rung(lens_key: str, state: str) -> int:
    rungs = _LENS_RUNGS.get(lens_key)
    if not rungs:
        return 0
    s_low = (state or "").strip().lower()
    for idx, label in enumerate(rungs):
        if label.lower() == s_low:
            return idx
    return 0


def _is_real_number(val: Any) -> bool:
    return isinstance(val, (int, float)) and not isinstance(val, bool)


def _rung_to_state(lens_key: str, rung: Optional[float]) -> str:
    rungs = _LENS_RUNGS[lens_key]
    if rung is None:
        # Never fabricate a passing rung (rungs[0]) on partial PMAPI scrapes; use conservative middle rung.
        return rungs[1]
    idx = max(0, min(len(rungs) - 1, int(round(rung))))
    return rungs[idx]


def flatten_posture_for_pmdajson(posture: Dict[str, Any]) -> Dict[str, Any]:
    """Convert a `pmhost.plane_c.v1` posture envelope into flat primitives for PCP `pmdajson`."""
    lenses = posture.get("lenses") if isinstance(posture.get("lenses"), dict) else {}
    sw = posture.get("software") if isinstance(posture.get("software"), dict) else {}
    patch = posture.get("patch") if isinstance(posture.get("patch"), dict) else {}
    sec = posture.get("security") if isinstance(posture.get("security"), dict) else {}

    kev_cves = patch.get("kev_cves") if isinstance(patch.get("kev_cves"), list) else []
    failed_ctrls = sec.get("failed_controls") if isinstance(sec.get("failed_controls"), list) else []

    days_to_eos = sw.get("days_to_eos")
    patch_latency = patch.get("patch_latency_days")

    return {
        "schema": "pmhost.pmdajson_posture.v1",
        "evaluated_at": int(time.time()),
        "lens2_software_rung": _state_to_rung("software", str(lenses.get("software") or "Current")),
        "lens2_software_state": str(lenses.get("software") or "Current"),
        "lens3_patch_rung": _state_to_rung("patch", str(lenses.get("patch") or "Patched")),
        "lens3_patch_state": str(lenses.get("patch") or "Patched"),
        "lens4_config_rung": _state_to_rung("config", str(lenses.get("config") or "Sound")),
        "lens4_config_state": str(lenses.get("config") or "Sound"),
        "lens5_security_rung": _state_to_rung("security", str(lenses.get("security") or "Hardened")),
        "lens5_security_state": str(lenses.get("security") or "Hardened"),
        "lens6_observability_rung": _state_to_rung("observability", str(lenses.get("observability") or "Diagnosable")),
        "lens6_observability_state": str(lenses.get("observability") or "Diagnosable"),
        "days_to_eos": int(days_to_eos) if _is_real_number(days_to_eos) else None,
        "reboot_pending": 1
        if bool(
            patch.get("reboot_pending")
            if patch.get("reboot_pending") is not None
            else patch.get("pending_reboot")
        )
        else 0,
        "kev_count": len(kev_cves),
        "patch_latency_days": round(float(patch_latency), 1) if _is_real_number(patch_latency) else None,
        "failed_controls_count": len(failed_ctrls),
    }


def write_posture_json_atomic(
    posture: Dict[str, Any],
    target_path: str | os.PathLike,
    *,
    mode: int = 0o640,
) -> Path:
    """Atomically write flattened Plane C posture JSON using O_CREAT|O_EXCL temp file + os.replace()."""
    dest = Path(target_path)
    if dest.is_symlink():
        raise ValueError(f"Refusing to write posture export through symlink: {dest}")
    parent = dest.parent
    parent.mkdir(parents=True, exist_ok=True)
    payload = (json.dumps(flatten_posture_for_pmdajson(posture), indent=2, sort_keys=True) + "\n").encode("utf-8")

    fd, tmp_name = tempfile.mkstemp(dir=str(parent), prefix=".pmhost_posture_", suffix=".tmp")
    tmp_path = Path(tmp_name)
    try:
        if os.name != "nt":
            os.fchmod(fd, int(mode))
        with os.fdopen(fd, "wb") as fh:
            fh.write(payload)
            fh.flush()
            try:
                os.fsync(fh.fileno())
            except OSError:
                pass
        last_exc: Optional[OSError] = None
        for attempt in range(5):
            try:
                os.replace(str(tmp_path), str(dest))
                return dest
            except PermissionError as exc:
                last_exc = exc
                time.sleep(0.02 * (attempt + 1))
        if last_exc is not None:
            raise last_exc
        return dest
    except Exception:
        try:
            tmp_path.unlink(missing_ok=True)
        except OSError:
            pass
        raise


def _pick_metric(raw: Dict[str, List[Tuple[Optional[int], Any]]], suffix: str) -> Optional[float]:
    for prefix in ("json.pmhost_posture.", "mmv.pmhost_posture."):
        rows = raw.get(prefix + suffix)
        if rows:
            v = rows[0][1]
            if isinstance(v, (int, float)) and not isinstance(v, bool):
                return float(v)
    return None


def parse_remote_posture_metrics(
    raw: Dict[str, List[Tuple[Optional[int], Any]]],
) -> Optional[Dict[str, Any]]:
    """Hydrate a remote host's `pmhost.plane_c.v1` envelope from `json.pmhost_posture.*` / `mmv.pmhost_posture.*`."""
    r2 = _pick_metric(raw, "lens2_software_rung")
    r3 = _pick_metric(raw, "lens3_patch_rung")
    r4 = _pick_metric(raw, "lens4_config_rung")
    r5 = _pick_metric(raw, "lens5_security_rung")
    r6 = _pick_metric(raw, "lens6_observability_rung")
    if all(x is None for x in (r2, r3, r4, r5, r6)):
        return None

    days_to_eos = _pick_metric(raw, "days_to_eos")
    reboot_pending = _pick_metric(raw, "reboot_pending")
    kev_count = _pick_metric(raw, "kev_count")
    patch_latency = _pick_metric(raw, "patch_latency_days")
    failed_ctrls = _pick_metric(raw, "failed_controls_count")

    sw_state = _rung_to_state("software", r2)
    patch_state = _rung_to_state("patch", r3)
    cfg_state = _rung_to_state("config", r4)
    sec_state = _rung_to_state("security", r5)
    obs_state = _rung_to_state("observability", r6)

    n_kev = max(0, int(round(kev_count or 0.0)))
    n_fail = max(0, int(round(failed_ctrls or 0.0)))

    envelope: Dict[str, Any] = {
        "schema": "pmhost.plane_c.v1",
        "source": "remote_pmcd_posture",
        "lenses": {
            "software": sw_state,
            "patch": patch_state,
            "config": cfg_state,
            "security": sec_state,
            "observability": obs_state,
        },
        "software": {
            "state": sw_state,
            "days_to_eos": int(round(days_to_eos)) if days_to_eos is not None else None,
            "source": "pmcd:pmhost_posture",
        },
        "patch": {
            "state": patch_state,
            "reboot_pending": bool(reboot_pending and reboot_pending >= 0.5),
            "pending_reboot": bool(reboot_pending and reboot_pending >= 0.5),
            "kev_count": n_kev,
            "kev_cves": [f"REMOTE-KEV-{i + 1}" for i in range(min(n_kev, 10))],
            "patch_latency_days": round(patch_latency, 1) if patch_latency is not None else None,
            "source": "pmcd:pmhost_posture",
        },
        "config": {
            "state": cfg_state,
            "amplifiers": [],
            "source": "pmcd:pmhost_posture",
        },
        "security": {
            "state": sec_state,
            "failed_controls": [f"remote_control_{i + 1}" for i in range(min(n_fail, 10))],
            "source": "pmcd:pmhost_posture",
        },
        "observability": {
            "state": obs_state,
            "pillars": {
                "detected": obs_state != "Blind",
                "attributed": obs_state == "Diagnosable",
                "explained": obs_state == "Diagnosable",
            },
            "events_timeline": [],
            "source": "pmcd:pmhost_posture",
        },
    }
    envelope["envelope_bytes"] = len(json.dumps(envelope).encode("utf-8"))
    return envelope
