"""Bounded in-memory sliding-window rate limiter keyed by client scope and address."""

from __future__ import annotations

import ipaddress
import math
import threading
import time
from collections import OrderedDict, deque
from collections.abc import Callable

_MAX_EVICT_EXPIRED_SCAN: int = 64


def normalize_rate_limit_ip(raw_ip: str) -> str:
    """Collapse IPv6 addresses to their ``/64`` prefix and unwrap IPv4-mapped IPv6 (F-14)."""
    cleaned = raw_ip.strip() if isinstance(raw_ip, str) else ""
    if not cleaned:
        return "unknown"
    try:
        addr = ipaddress.ip_address(cleaned)
    except ValueError:
        return cleaned
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            return str(addr.ipv4_mapped)
        net = ipaddress.IPv6Network((addr, 64), strict=False)
        return str(net)
    return str(addr)


class RateLimiter:
    """Thread-safe per-key sliding-window rate limiter with O(1) bounded LRU eviction.

    Evicting expired or least-recently-used keys caps memory consumption and CPU cost
    even when exposed to spoofed client identifiers or IPv6 address floods.
    """

    def __init__(
        self,
        max_requests: int = 120,
        window_seconds: float = 60.0,
        *,
        max_keys: int = 10_000,
        clock: Callable[[], float] | None = None,
    ) -> None:
        if max_requests < 1:
            raise ValueError("max_requests must be at least 1.")
        if window_seconds <= 0:
            raise ValueError("window_seconds must be positive.")
        if max_keys < 1:
            raise ValueError("max_keys must be at least 1.")

        self._max_requests = max_requests
        self._window_seconds = float(window_seconds)
        self._max_keys = max_keys
        self._clock = clock if clock is not None else time.monotonic
        self._lock = threading.Lock()
        self._buckets: OrderedDict[str, deque[float]] = OrderedDict()

    @property
    def max_requests(self) -> int:
        """Maximum allowed requests per key within one window."""
        return self._max_requests

    @property
    def window_seconds(self) -> float:
        """Sliding window duration in seconds."""
        return self._window_seconds

    def _resolve_limit(self, max_requests: int | None) -> int:
        limit = self._max_requests if max_requests is None else max_requests
        if limit < 1:
            raise ValueError("max_requests must be at least 1.")
        return limit

    def check(self, key: str, *, max_requests: int | None = None) -> tuple[bool, int]:
        """Check whether ``key`` is currently below its rate limit without recording a hit.

        Returns:
            ``(allowed, retry_after_seconds)``. When ``allowed`` is ``True``,
            ``retry_after_seconds`` is ``0``.
        """
        limit = self._resolve_limit(max_requests)
        now = self._clock()
        cutoff = now - self._window_seconds

        with self._lock:
            bucket = self._buckets.get(key)
            if bucket is None:
                return True, 0
            while bucket and bucket[0] <= cutoff:
                bucket.popleft()
            if not bucket:
                self._buckets.pop(key, None)
                return True, 0
            if len(bucket) >= limit:
                wait = max(1, math.ceil((bucket[0] + self._window_seconds) - now))
                return False, wait
            return True, 0

    def allow(self, key: str, *, max_requests: int | None = None) -> tuple[bool, int]:
        """Record a request for ``key`` if permitted.

        Returns:
            ``(allowed, retry_after_seconds)``. When ``allowed`` is ``True``,
            ``retry_after_seconds`` is ``0``.
        """
        limit = self._resolve_limit(max_requests)
        now = self._clock()
        cutoff = now - self._window_seconds

        with self._lock:
            bucket = self._buckets.get(key)
            if bucket is None:
                self._evict_if_full_locked(cutoff)
                bucket = deque()
                self._buckets[key] = bucket
            else:
                self._buckets.move_to_end(key)
                while bucket and bucket[0] <= cutoff:
                    bucket.popleft()

            if len(bucket) >= limit:
                wait = max(1, math.ceil((bucket[0] + self._window_seconds) - now))
                return False, wait

            bucket.append(now)
            return True, 0

    def _evict_if_full_locked(self, cutoff: float) -> None:
        if len(self._buckets) < self._max_keys:
            return
        # F-14: Inspect at most _MAX_EVICT_EXPIRED_SCAN oldest buckets (O(1) bounded work)
        # instead of scanning all 10,000 keys synchronously on every full-table miss.
        expired_keys: list[str] = []
        for scanned, (candidate_key, candidate_bucket) in enumerate(self._buckets.items()):
            if scanned >= _MAX_EVICT_EXPIRED_SCAN:
                break
            while candidate_bucket and candidate_bucket[0] <= cutoff:
                candidate_bucket.popleft()
            if not candidate_bucket:
                expired_keys.append(candidate_key)
        for candidate_key in expired_keys:
            self._buckets.pop(candidate_key, None)

        # If still at capacity, evict the least-recently-used buckets in O(1).
        while len(self._buckets) >= self._max_keys:
            self._buckets.popitem(last=False)

    def reset(self) -> None:
        """Clear all tracked rate-limit buckets."""
        with self._lock:
            self._buckets.clear()

    def __len__(self) -> int:
        with self._lock:
            return len(self._buckets)


__all__ = ["RateLimiter", "normalize_rate_limit_ip"]
