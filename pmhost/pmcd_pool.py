"""Allowlisted, bounded LRU PMAPI context pool for dynamic `/api/stats?host=<target>` queries.

Security & Resource Invariants:
- Fail-closed target allowlist (`PmcdTargetAllowlist`): only exact matches or full-string
  anchored glob patterns (`fnmatch.fnmatchcase`, rejecting bare `*` unless explicitly opted in)
  plus `validate_hostspec()` are accepted. Unlisted targets raise `PermissionError` -> HTTP 403.
- Concurrent acquisition safety: per-host `threading.Lock` prevents duplicate PMAPI contexts or
  threads from leaking when multiple HTTP requests race on the same cold `?host=`.
- Deterministic teardown: LRU eviction, idle TTL expiry, and `close_all()` explicitly invoke
  `stop_sampler()` and `close()` outside `_pool_lock` to release sockets and threads cleanly.
"""

from __future__ import annotations

import fnmatch
import json
import ssl
import threading
import time
from collections import OrderedDict
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

from .collector import HostTelemetryCollector
from .pmcd_client import DEFAULT_PMPROXY_URL, validate_hostspec
from .pmcd_collector import PmcdHostTelemetryCollector

MAX_ALLOWLIST_INVENTORY_BYTES = 1024 * 1024  # 1 MiB cap


def _normalize_target_key(hostspec: str) -> str:
    return validate_hostspec(hostspec).lower()


class PmcdTargetAllowlist:
    """Fail-closed allowlist for dynamic `?host=<target>` PMAPI queries."""

    def __init__(
        self,
        patterns: Sequence[str] = (),
        *,
        default_host: Optional[str] = None,
        allow_wildcard: bool = False,
    ) -> None:
        self._exact: set[str] = set()
        self._globs: List[str] = []
        self._default_key: Optional[str] = None

        if default_host:
            try:
                self._default_key = _normalize_target_key(default_host)
                self._exact.add(self._default_key)
            except ValueError:
                pass

        for raw in patterns:
            pat = (raw or "").strip().lower()
            if not pat:
                continue
            if any(ch in pat for ch in ("*", "?", "[")):
                # Reject overly broad bare wildcards unless explicitly permitted
                if not allow_wildcard and pat.replace("*", "").replace(":", "").strip() == "":
                    raise ValueError(f"Refusing overly broad bare wildcard allowlist pattern: {raw!r}")
                if any(c in pat for c in (" ", "\t", "\r", "\n", "/", "\\", "@", ";", "#")):
                    raise ValueError(f"Invalid characters in allowlist glob pattern: {raw!r}")
                if pat not in self._globs:
                    self._globs.append(pat)
            else:
                self._exact.add(_normalize_target_key(pat))

    @classmethod
    def from_inventory_file(
        cls,
        path: Path,
        *,
        extra_patterns: Sequence[str] = (),
        default_host: Optional[str] = None,
    ) -> "PmcdTargetAllowlist":
        """Load allowed pmcd target hostspecs from a `pmfleet.inventory.v1` JSON manifest."""
        with Path(path).open("rb") as fh:
            raw = fh.read(MAX_ALLOWLIST_INVENTORY_BYTES + 1)
        if len(raw) > MAX_ALLOWLIST_INVENTORY_BYTES:
            raise ValueError(f"Inventory allowlist file exceeds {MAX_ALLOWLIST_INVENTORY_BYTES} bytes")
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict) or not isinstance(data.get("targets"), list):
            raise ValueError("Inventory allowlist JSON must be an object with a 'targets' list")

        extracted: List[str] = list(extra_patterns)

        def _walk(entries: Sequence[Any], depth: int = 0) -> None:
            if depth > 4:
                return
            for item in entries:
                if not isinstance(item, dict):
                    continue
                hs = str(item.get("pmcd_host") or "").strip()
                if hs:
                    extracted.append(hs)
                children = item.get("children")
                if isinstance(children, list):
                    _walk(children, depth + 1)

        _walk(data["targets"])
        return cls(extracted, default_host=default_host)

    @property
    def default_key(self) -> Optional[str]:
        return self._default_key

    def is_allowed(self, hostspec: str) -> bool:
        """Return True iff `hostspec` passes `validate_hostspec()` AND matches the allowlist."""
        key = _normalize_target_key(hostspec)
        if key in self._exact:
            return True
        bare = key.rsplit(":", 1)[0] if (":" in key and not key.startswith("[") and key.count(":") == 1) else key
        if bare in self._exact:
            return True
        for pat in self._globs:
            # fnmatchcase performs full-string anchored matching
            if fnmatch.fnmatchcase(key, pat):
                return True
            if ":" not in pat and fnmatch.fnmatchcase(bare, pat):
                return True
        return False


def _teardown_collector(collector: HostTelemetryCollector) -> None:
    try:
        collector.stop_sampler()
    except Exception:
        pass
    try:
        collector.close()
    except Exception:
        pass


class PmcdContextPool:
    """Thread-safe bounded LRU pool of `PmcdHostTelemetryCollector` instances for `?host=`."""

    def __init__(
        self,
        default_collector: HostTelemetryCollector,
        *,
        default_host: str,
        pmproxy_url: str = DEFAULT_PMPROXY_URL,
        allowlist: Optional[PmcdTargetAllowlist] = None,
        max_targets: int = 8,
        idle_ttl_sec: float = 300.0,
        ssl_context: Optional[ssl.SSLContext] = None,
        auth_token: Optional[str] = None,
        allow_insecure_pmproxy: bool = False,
        collector_factory: Optional[Callable[[str], HostTelemetryCollector]] = None,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._default_collector = default_collector
        self._default_host = validate_hostspec(default_host)
        self._default_key = self._default_host.lower()
        self._pmproxy_url = pmproxy_url or DEFAULT_PMPROXY_URL
        self._allowlist = allowlist or PmcdTargetAllowlist((), default_host=self._default_host)
        self._max_targets = max(1, int(max_targets))
        self._idle_ttl_sec = max(1.0, float(idle_ttl_sec))
        self._ssl_context = ssl_context
        self._auth_token = auth_token
        self._allow_insecure_pmproxy = bool(allow_insecure_pmproxy)
        self._clock = clock
        self._collector_factory = collector_factory or self._default_factory

        self._pool_lock = threading.Lock()
        self._entries: "OrderedDict[str, Tuple[HostTelemetryCollector, float]]" = OrderedDict()
        self._host_locks: Dict[str, threading.Lock] = {}
        self._closed = False
        self._evictions = 0

    def _default_factory(self, hostspec: str) -> HostTelemetryCollector:
        coll = PmcdHostTelemetryCollector(
            pmcd_host=hostspec,
            pmproxy_url=self._pmproxy_url,
            strict_pmcd=True,
            fallback_collector=None,
            ssl_context=self._ssl_context,
            auth_token=self._auth_token,
            allow_insecure_pmproxy=self._allow_insecure_pmproxy,
            history_len=3600,
        )
        coll.start_sampler(interval_s=1.0)
        return coll

    def _get_host_lock(self, key: str) -> threading.Lock:
        with self._pool_lock:
            lk = self._host_locks.get(key)
            if lk is None:
                lk = threading.Lock()
                self._host_locks[key] = lk
            return lk

    def get_collector(self, host: Optional[str] = None) -> HostTelemetryCollector:
        """Return the collector for `host` (default if omitted), enforcing allowlist & LRU cap."""
        if host is None or not host.strip():
            return self._default_collector

        validated = validate_hostspec(host)
        key = validated.lower()
        if key == self._default_key:
            return self._default_collector
        if not self._allowlist.is_allowed(validated):
            raise PermissionError(f"pmcd target host is not allowlisted: {validated!r}")

        now = self._clock()
        evicted: List[HostTelemetryCollector] = []
        with self._pool_lock:
            if self._closed:
                raise RuntimeError("PmcdContextPool is closed")
            existing = self._entries.get(key)
            if existing is not None:
                coll, _ = existing
                self._entries[key] = (coll, now)
                self._entries.move_to_end(key)
                return coll

        # Serialize concurrent cold-target initialization per host
        host_lock = self._get_host_lock(key)
        with host_lock:
            with self._pool_lock:
                if self._closed:
                    raise RuntimeError("PmcdContextPool is closed")
                existing = self._entries.get(key)
                if existing is not None:
                    coll, _ = existing
                    self._entries[key] = (coll, self._clock())
                    self._entries.move_to_end(key)
                    return coll

            created = self._collector_factory(validated)
            now = self._clock()
            with self._pool_lock:
                if self._closed:
                    evicted.append(created)
                else:
                    # Prune expired idle entries first
                    cutoff = now - self._idle_ttl_sec
                    stale_keys = [k for k, (_, ts) in self._entries.items() if ts < cutoff]
                    for sk in stale_keys:
                        old_coll, _ = self._entries.pop(sk)
                        self._host_locks.pop(sk, None)
                        evicted.append(old_coll)
                        self._evictions += 1
                    # Enforce max_targets LRU bound
                    while len(self._entries) >= self._max_targets:
                        old_key, (old_coll, _) = self._entries.popitem(last=False)
                        self._host_locks.pop(old_key, None)
                        evicted.append(old_coll)
                        self._evictions += 1
                    self._entries[key] = (created, now)
                    self._entries.move_to_end(key)

        for old in evicted:
            _teardown_collector(old)
        if self._closed:
            raise RuntimeError("PmcdContextPool is closed")
        return created

    def prune_idle(self) -> int:
        """Evict and close any pooled collectors idle beyond `idle_ttl_sec`."""
        now = self._clock()
        cutoff = now - self._idle_ttl_sec
        evicted: List[HostTelemetryCollector] = []
        with self._pool_lock:
            stale_keys = [k for k, (_, ts) in self._entries.items() if ts < cutoff]
            for sk in stale_keys:
                old_coll, _ = self._entries.pop(sk)
                evicted.append(old_coll)
                self._evictions += 1
                self._host_locks.pop(sk, None)
        for old in evicted:
            _teardown_collector(old)
        return len(evicted)

    def stats(self) -> Dict[str, Any]:
        with self._pool_lock:
            return {
                "active_targets": len(self._entries),
                "max_targets": self._max_targets,
                "idle_ttl_sec": self._idle_ttl_sec,
                "evictions": self._evictions,
                "targets": list(self._entries.keys()),
            }

    def close_all(self) -> None:
        """Stop and close all pooled remote collectors (idempotent)."""
        with self._pool_lock:
            self._closed = True
            to_close = [coll for coll, _ in self._entries.values()]
            self._entries.clear()
            self._host_locks.clear()
        for coll in to_close:
            _teardown_collector(coll)
