"""APFS container deduplication and macOS mount filtering utilities.

macOS APFS mounts `/` (sealed system snapshot) and `/System/Volumes/Data` (user data)
inside the same APFS container volume group, reporting identical total capacity and
free-block counts. Without deduplication, fleet and host disk capacity/utilization
summaries double-count the shared container.
"""

from __future__ import annotations

import re
from typing import Dict, FrozenSet, List, Optional, Sequence, Tuple

_APFS_BSD_DISK_RE = re.compile(r"^(/dev/disk\d+)s\d+")
_AVAIL_TOLERANCE_BYTES = 128 * 1024 * 1024  # 128 MiB tolerance across non-atomic statfs() calls

DARWIN_PSEUDO_FS_TYPES: FrozenSet[str] = frozenset(
    {
        "devfs",
        "autofs",
        "nullfs",
        "tmpfs",
        "procfs",
        "sysfs",
        "fdescfs",
        "mtmfs",
    }
)

DARWIN_EXCLUDED_MOUNT_PREFIXES: Tuple[str, ...] = (
    "/dev",
    "/System/Volumes/VM",
    "/System/Volumes/Preboot",
    "/System/Volumes/Update",
    "/System/Volumes/xarts",
    "/System/Volumes/iSCPreboot",
    "/System/Volumes/Hardware",
    "/System/Volumes/Recovery",
    "/Volumes/.timemachine",
    "/Volumes/com.apple.TimeMachine",
    "/private/var/vm",
)


def is_darwin_pseudo_or_snapshot_mount(mount: str, fs_type: str = "") -> bool:
    """Return True if a macOS mount is a pseudo-filesystem or system/Time Machine snapshot."""
    ft = (fs_type or "").strip().lower()
    if ft in DARWIN_PSEUDO_FS_TYPES:
        return True
    mp = (mount or "").strip()
    if not mp:
        return True
    for prefix in DARWIN_EXCLUDED_MOUNT_PREFIXES:
        if mp == prefix or mp.startswith(prefix + "/") or mp.startswith(prefix + "."):
            return True
    return False


def _apfs_container_id(device: str) -> Optional[str]:
    m = _APFS_BSD_DISK_RE.match((device or "").strip())
    return m.group(1) if m else None


def deduplicate_apfs_mounts(mounts: Sequence[Dict[str, object]]) -> List[Dict[str, object]]:
    """Deduplicate macOS APFS shared container volumes (e.g. `/` and `/System/Volumes/Data`).

    Only deduplicates APFS mounts (or the `/` + `/System/Volumes/Data` system pair when
    `fs_type` is absent), preferring BSD container identity (`/dev/disk3s1s1` -> `/dev/disk3`)
    with a tolerance check on `(total_bytes, avail_bytes)` so live writes never flap across
    bucket boundaries and distinct non-APFS drives of identical capacity are never dropped.
    Retains the shortest canonical mount path while preserving the highest `used_gb` / `pct`.
    """
    deduped: List[Dict[str, object]] = []
    # Track kept APFS entries as (container_id_or_None, total_b, avail_b, index_in_deduped)
    apfs_seen: List[Tuple[Optional[str], int, int, int]] = []

    for m in sorted(mounts, key=lambda x: len(str(x.get("mount", "")))):
        mount_path = str(m.get("mount", ""))
        fs_type = str(m.get("fs_type", "")).strip().lower()
        device = str(m.get("device", "")).strip()
        total_b = int(m.get("total_bytes", 0) or 0)
        avail_b = int(m.get("avail_bytes", 0) or 0)
        is_apfs_candidate = (fs_type == "apfs") or (
            not fs_type and mount_path in ("/", "/System/Volumes/Data")
        )
        cid = _apfs_container_id(device)
        if not is_apfs_candidate or (cid is None and total_b <= 0):
            deduped.append(dict(m))
            continue

        match_idx: Optional[int] = None
        for seen_cid, seen_tot, seen_avail, idx in apfs_seen:
            if cid is not None and seen_cid is not None:
                if cid == seen_cid:
                    match_idx = idx
                    break
            elif total_b > 0 and seen_tot > 0 and total_b == seen_tot and abs(avail_b - seen_avail) <= _AVAIL_TOLERANCE_BYTES:
                match_idx = idx
                break

        if match_idx is not None:
            existing = deduped[match_idx]
            if isinstance(m.get("pct"), (int, float)) and isinstance(existing.get("pct"), (int, float)):
                existing["pct"] = max(float(existing["pct"]), float(m["pct"]))
            if isinstance(m.get("used_gb"), (int, float)) and isinstance(existing.get("used_gb"), (int, float)):
                existing["used_gb"] = max(float(existing["used_gb"]), float(m["used_gb"]))
            continue

        new_idx = len(deduped)
        deduped.append(dict(m))
        apfs_seen.append((cid, total_b, avail_b, new_idx))
    return deduped


def filter_and_deduplicate_darwin_mounts(mounts: Sequence[Dict[str, object]]) -> List[Dict[str, object]]:
    """Filter macOS pseudo-filesystems/snapshots and deduplicate shared APFS containers."""
    kept = [
        m
        for m in mounts
        if not is_darwin_pseudo_or_snapshot_mount(
            str(m.get("mount", "")),
            str(m.get("fs_type", "")),
        )
    ]
    return deduplicate_apfs_mounts(kept)
