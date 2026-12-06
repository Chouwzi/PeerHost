"""Bounded in-memory sliding-window rate limiter keyed by client scope and address."""

from __future__ import annotations

import math
import threading
import time
from collections import OrderedDict, deque
from collections.abc import Callable


class RateLimiter:
    """Thread-safe per-key sliding-window rate limiter with LRU key eviction.

    Evicting expired or least-recently-used keys caps memory consumption even
    when exposed to spoofed client identifiers.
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

    def allow(self, key: str) -> tuple[bool, int]:
        """Record a request for ``key`` if permitted.

        Returns:
            ``(allowed, retry_after_seconds)``. When ``allowed`` is ``True``,
            ``retry_after_seconds`` is ``0``.
        """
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

            if len(bucket) >= self._max_requests:
                wait = max(1, math.ceil((bucket[0] + self._window_seconds) - now))
                return False, wait

            bucket.append(now)
            return True, 0

    def _evict_if_full_locked(self, cutoff: float) -> None:
        if len(self._buckets) < self._max_keys:
            return
        # First drop oldest buckets that have completely expired.
        while len(self._buckets) >= self._max_keys:
            oldest_key, oldest_bucket = next(iter(self._buckets.items()))
            while oldest_bucket and oldest_bucket[0] <= cutoff:
                oldest_bucket.popleft()
            self._buckets.pop(oldest_key, None)

    def reset(self) -> None:
        """Clear all tracked rate-limit buckets."""
        with self._lock:
            self._buckets.clear()

    def __len__(self) -> int:
        with self._lock:
            return len(self._buckets)


__all__ = ["RateLimiter"]
