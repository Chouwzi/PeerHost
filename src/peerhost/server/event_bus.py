"""In-memory Server-Sent Events (SSE) broadcast bus with channel isolation and replay.

Provides monotonic ``int64`` event IDs, bounded ring-buffer history for
``Last-Event-ID`` replay, strict ``"world"`` vs ``"admin"`` channel isolation
(admin subscribers receive both channels; world subscribers never see admin
events), priority delivery to a designated standby peer, non-blocking slow-
consumer collapse into ``resync_required``, and global / per-IP subscriber caps.
"""

from __future__ import annotations

import asyncio
import contextlib
import re
import threading
import time
from collections import deque
from collections.abc import AsyncIterator, Mapping
from dataclasses import dataclass
from typing import Any, Literal

from peerhost.server.rate_limit import normalize_rate_limit_ip

EventChannel = Literal["world", "admin"]

DEFAULT_HISTORY_SIZE: int = 500
DEFAULT_SUBSCRIBER_QUEUE_SIZE: int = 128
DEFAULT_MAX_SUBSCRIBERS: int = 128
DEFAULT_MAX_SUBSCRIBERS_PER_IP: int = 16
DEFAULT_MAX_SUBSCRIBERS_PER_PEER: int = 4
DEFAULT_MAX_ADMIN_SUBSCRIBERS: int = 32
DEFAULT_MAX_ADMIN_SUBSCRIBERS_PER_IP: int = 16

_MAX_INT64: int = (1 << 63) - 1
_EVENT_TOKEN_RE: re.Pattern[str] = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$", re.ASCII)
_LAST_EVENT_ID_RE: re.Pattern[str] = re.compile(r"^[0-9]{1,19}$", re.ASCII)
_VALID_CHANNELS: frozenset[str] = frozenset({"world", "admin"})


class EventBusError(Exception):
    """Base domain exception raised by :class:`EventBus`."""


class EventBusCapacityError(EventBusError):
    """Raised when global or per-IP SSE subscriber caps are exceeded (HTTP 503)."""


@dataclass(frozen=True, slots=True)
class BusEvent:
    """Single immutable event delivered to an SSE subscriber."""

    id: int
    event: str
    data: dict[str, Any]
    channel: EventChannel


@dataclass(slots=True)
class _Subscriber:
    """Internal per-connection subscription record."""

    channel: EventChannel
    client_ip: str
    peer_id: str | None
    loop: asyncio.AbstractEventLoop
    queue: asyncio.Queue[BusEvent | None]
    session_id: str | None = None
    expires_at: float | None = None
    closed: bool = False


def _validate_positive_int(value: int, *, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError(f"{name} must be an integer >= 1.")
    return value


def _sanitize_event_name(event: str) -> str:
    """Strip CR/LF characters and validate that ``event`` is a safe SSE event token."""
    if not isinstance(event, str):
        raise ValueError("Event name must be a string.")
    stripped = event.replace("\r", "").replace("\n", "")
    if not stripped or _EVENT_TOKEN_RE.fullmatch(stripped) is None:
        raise ValueError(
            f"Invalid SSE event name {event!r}: expected ASCII token matching "
            f"{_EVENT_TOKEN_RE.pattern!r}."
        )
    return stripped


def _validate_channel(channel: str) -> EventChannel:
    if channel not in _VALID_CHANNELS:
        raise ValueError(f"Invalid event channel {channel!r}; expected 'world' or 'admin'.")
    return "admin" if channel == "admin" else "world"


def parse_last_event_id(raw: str | None) -> int | None:
    """Parse an SSE ``Last-Event-ID`` header into a strict non-negative ``int64``.

    Returns ``None`` when ``raw`` is ``None``, blank, malformed, signed
    (``+``/``-``), contains non-ASCII digits, or overflows signed 64-bit integer
    bounds (``0..2**63 - 1``).
    """
    if raw is None or not isinstance(raw, str):
        return None
    cleaned = raw.strip(" \t")
    if not cleaned or _LAST_EVENT_ID_RE.fullmatch(cleaned) is None:
        return None
    parsed = int(cleaned)
    if parsed > _MAX_INT64:
        return None
    return parsed


def _make_resync_event(
    event_id: int,
    channel: EventChannel,
    *,
    reason: str,
    extra: Mapping[str, Any] | None = None,
) -> BusEvent:
    payload: dict[str, Any] = {"reason": reason}
    if extra is not None:
        payload.update(extra)
    return BusEvent(id=event_id, event="resync_required", data=payload, channel=channel)


def _enqueue_nonblocking(sub: _Subscriber, item: BusEvent) -> None:
    """Deliver ``item`` to ``sub.queue`` without blocking; collapse overflow to resync."""
    if sub.closed:
        return
    try:
        sub.queue.put_nowait(item)
        return
    except asyncio.QueueFull:
        pass

    # Drain stale buffered items and replace with a single resync_required sentinel.
    while True:
        try:
            existing = sub.queue.get_nowait()
        except asyncio.QueueEmpty:
            break
        if existing is None:
            # Preserve shutdown sentinel so close_all() is never lost.
            with contextlib.suppress(asyncio.QueueFull):
                sub.queue.put_nowait(None)
            return

    resync = _make_resync_event(
        item.id,
        sub.channel,
        reason="queue_overflow",
        extra={"dropped_event_id": item.id},
    )
    with contextlib.suppress(asyncio.QueueFull):
        sub.queue.put_nowait(resync)


def _enqueue_close_sentinel(sub: _Subscriber) -> None:
    """Drain any buffered events and wake ``sub`` with ``None`` so it exits immediately."""
    sub.closed = True
    while True:
        try:
            sub.queue.get_nowait()
        except asyncio.QueueEmpty:
            break
    with contextlib.suppress(asyncio.QueueFull):
        sub.queue.put_nowait(None)


class EventBus:
    """Bounded, channel-isolated SSE pub/sub hub for Coordinator realtime events."""

    def __init__(
        self,
        *,
        history_size: int = DEFAULT_HISTORY_SIZE,
        queue_size: int = DEFAULT_SUBSCRIBER_QUEUE_SIZE,
        max_subscribers: int = DEFAULT_MAX_SUBSCRIBERS,
        max_per_ip: int = DEFAULT_MAX_SUBSCRIBERS_PER_IP,
        max_per_peer: int = DEFAULT_MAX_SUBSCRIBERS_PER_PEER,
        max_admin_subscribers: int = DEFAULT_MAX_ADMIN_SUBSCRIBERS,
        max_admin_per_ip: int = DEFAULT_MAX_ADMIN_SUBSCRIBERS_PER_IP,
    ) -> None:
        self._history_size = _validate_positive_int(history_size, name="history_size")
        self._queue_size = _validate_positive_int(queue_size, name="queue_size")
        self._max_subscribers = _validate_positive_int(max_subscribers, name="max_subscribers")
        self._max_per_ip = _validate_positive_int(max_per_ip, name="max_per_ip")
        self._max_per_peer = _validate_positive_int(max_per_peer, name="max_per_peer")
        self._max_admin_subscribers = _validate_positive_int(
            max_admin_subscribers, name="max_admin_subscribers"
        )
        self._max_admin_per_ip = _validate_positive_int(
            max_admin_per_ip, name="max_admin_per_ip"
        )

        self._lock = threading.Lock()
        self._last_id: int = 0
        # Separate bounded buffers so noisy admin events (e.g. console_line)
        # cannot evict recent world events needed by reconnecting peers.
        self._world_history: deque[BusEvent] = deque(maxlen=self._history_size)
        self._admin_history: deque[BusEvent] = deque(maxlen=self._history_size)
        self._world_evicted_id: int = 0
        self._admin_evicted_id: int = 0
        self._subscribers: list[_Subscriber] = []
        self._admin_subscriber_count: int = 0
        self._ip_counts: dict[str, int] = {}
        self._admin_ip_counts: dict[str, int] = {}
        self._peer_counts: dict[str, int] = {}

    @property
    def last_event_id(self) -> int:
        """Return the highest monotonic ``int64`` event ID published so far (``0`` if none)."""
        with self._lock:
            return self._last_id

    @property
    def subscriber_count(self) -> int:
        """Return the current number of active SSE subscribers."""
        with self._lock:
            return len(self._subscribers)

    @property
    def admin_subscriber_count(self) -> int:
        """Return the current number of active admin-channel SSE subscribers."""
        with self._lock:
            return self._admin_subscriber_count

    @property
    def max_subscribers(self) -> int:
        """Global concurrent world SSE subscriber limit."""
        return self._max_subscribers

    @property
    def max_per_ip(self) -> int:
        """Per-client-IP concurrent world SSE subscriber limit."""
        return self._max_per_ip

    @property
    def max_per_peer(self) -> int:
        """Per-peer concurrent SSE subscriber limit for authenticated peer IDs."""
        return self._max_per_peer

    @property
    def max_admin_subscribers(self) -> int:
        """Dedicated global concurrent admin SSE subscriber limit."""
        return self._max_admin_subscribers

    @property
    def max_admin_per_ip(self) -> int:
        """Dedicated per-client-IP concurrent admin SSE subscriber limit."""
        return self._max_admin_per_ip

    def _unregister_subscriber_locked(self, sub: _Subscriber) -> bool:
        """Remove ``sub`` and decrement counters exactly once while holding ``self._lock``."""
        try:
            self._subscribers.remove(sub)
        except ValueError:
            return False
        if sub.channel == "admin":
            self._admin_subscriber_count = max(0, self._admin_subscriber_count - 1)
            remaining = self._admin_ip_counts.get(sub.client_ip, 0) - 1
            if remaining <= 0:
                self._admin_ip_counts.pop(sub.client_ip, None)
            else:
                self._admin_ip_counts[sub.client_ip] = remaining
        else:
            remaining = self._ip_counts.get(sub.client_ip, 0) - 1
            if remaining <= 0:
                self._ip_counts.pop(sub.client_ip, None)
            else:
                self._ip_counts[sub.client_ip] = remaining
        if sub.peer_id is not None:
            peer_remaining = self._peer_counts.get(sub.peer_id, 0) - 1
            if peer_remaining <= 0:
                self._peer_counts.pop(sub.peer_id, None)
            else:
                self._peer_counts[sub.peer_id] = peer_remaining
        return True

    @staticmethod
    def _signal_close_subscribers(subscribers: list[_Subscriber]) -> None:
        """Signal shutdown sentinels on each subscriber's owning event loop."""
        if not subscribers:
            return
        try:
            running_loop: asyncio.AbstractEventLoop | None = asyncio.get_running_loop()
        except RuntimeError:
            running_loop = None

        for sub in subscribers:
            if running_loop is sub.loop:
                _enqueue_close_sentinel(sub)
            else:
                with contextlib.suppress(RuntimeError):
                    sub.loop.call_soon_threadsafe(_enqueue_close_sentinel, sub)

    def publish(
        self,
        event: str,
        data: Mapping[str, Any],
        *,
        channel: Literal["world", "admin"] = "world",
        priority_peer_id: str | None = None,
    ) -> int:
        """Publish an event to matching subscribers and return its monotonic ``int64`` ID.

        Strips ``\\r`` and ``\\n`` from ``event`` before validating that the
        result is a safe ASCII event token. ``"admin"`` subscribers receive both
        ``"world"`` and ``"admin"`` events; ``"world"`` subscribers receive only
        ``"world"`` events. When ``priority_peer_id`` is provided, matching
        subscribers are enqueued before all other subscribers. Never blocks on
        full subscriber queues.
        """
        safe_event = _sanitize_event_name(event)
        safe_channel = _validate_channel(channel)
        if not isinstance(data, Mapping):
            raise TypeError("Event data must be a mapping.")
        payload = dict(data)

        with self._lock:
            if self._last_id >= _MAX_INT64:
                raise EventBusError("EventBus sequence ID reached int64 maximum.")
            event_id = self._last_id + 1
            self._last_id = event_id

            bus_event = BusEvent(
                id=event_id,
                event=safe_event,
                data=payload,
                channel=safe_channel,
            )

            if len(self._admin_history) == self._history_size:
                self._admin_evicted_id = self._admin_history[0].id
            self._admin_history.append(bus_event)

            if safe_channel == "world":
                if len(self._world_history) == self._history_size:
                    self._world_evicted_id = self._world_history[0].id
                self._world_history.append(bus_event)

            priority_targets: list[_Subscriber] = []
            regular_targets: list[_Subscriber] = []
            for sub in self._subscribers:
                if sub.closed:
                    continue
                if safe_channel == "admin" and sub.channel != "admin":
                    continue
                if priority_peer_id is not None and sub.peer_id == priority_peer_id:
                    priority_targets.append(sub)
                else:
                    regular_targets.append(sub)

        try:
            running_loop: asyncio.AbstractEventLoop | None = asyncio.get_running_loop()
        except RuntimeError:
            running_loop = None

        for sub in (*priority_targets, *regular_targets):
            if running_loop is sub.loop:
                _enqueue_nonblocking(sub, bus_event)
            else:
                with contextlib.suppress(RuntimeError):
                    sub.loop.call_soon_threadsafe(_enqueue_nonblocking, sub, bus_event)

        return event_id

    @contextlib.asynccontextmanager
    async def subscribe(
        self,
        channel: EventChannel,
        client_ip: str,
        *,
        peer_id: str | None = None,
        last_event_id: int | None = None,
        session_id: str | None = None,
        expires_at: float | None = None,
        expiry_check_interval: float = 15.0,
    ) -> AsyncIterator[AsyncIterator[BusEvent]]:
        """Register an SSE subscriber and yield an async iterator of :class:`BusEvent`.

        Raises :class:`EventBusCapacityError` immediately on context entry if
        global (``max_subscribers``), per-IP (``max_per_ip``), or per-peer
        (``max_per_peer``) caps are full. When ``last_event_id`` is supplied,
        replays retained events with ``id > last_event_id`` for the requested
        channel, or emits a ``resync_required`` event if the caller fell behind
        the ring buffer or supplied an event ID ahead of ``last_event_id``
        (e.g., server restart). When ``expires_at`` (epoch seconds) is supplied,
        the stream automatically terminates once the deadline elapses.
        """
        safe_channel = _validate_channel(channel)
        if not isinstance(client_ip, str) or not client_ip.strip():
            raise ValueError("client_ip must be a non-empty string.")
        normalized_ip = normalize_rate_limit_ip(client_ip)

        if last_event_id is not None and (
            isinstance(last_event_id, bool)
            or not isinstance(last_event_id, int)
            or last_event_id < 0
            or last_event_id > _MAX_INT64
        ):
            raise ValueError("last_event_id must be a non-negative int64 or None.")

        loop = asyncio.get_running_loop()
        sub = _Subscriber(
            channel=safe_channel,
            client_ip=normalized_ip,
            peer_id=peer_id,
            loop=loop,
            queue=asyncio.Queue(maxsize=self._queue_size),
            session_id=session_id,
            expires_at=float(expires_at) if expires_at is not None else None,
        )

        replay_items: list[BusEvent] = []
        with self._lock:
            if safe_channel == "admin":
                if self._admin_subscriber_count >= self._max_admin_subscribers:
                    raise EventBusCapacityError(
                        f"Maximum admin SSE subscribers ({self._max_admin_subscribers}) reached."
                    )
                admin_ip_count = self._admin_ip_counts.get(normalized_ip, 0)
                if admin_ip_count >= self._max_admin_per_ip:
                    raise EventBusCapacityError(
                        "Maximum admin SSE subscribers per IP "
                        f"({self._max_admin_per_ip}) reached."
                    )
            else:
                if len(self._subscribers) >= self._max_subscribers:
                    raise EventBusCapacityError(
                        f"Maximum SSE subscribers ({self._max_subscribers}) reached."
                    )
                ip_count = self._ip_counts.get(normalized_ip, 0)
                if ip_count >= self._max_per_ip:
                    raise EventBusCapacityError(
                        f"Maximum SSE subscribers per IP ({self._max_per_ip}) reached."
                    )
            if peer_id is not None:
                peer_count = self._peer_counts.get(peer_id, 0)
                if peer_count >= self._max_per_peer:
                    raise EventBusCapacityError(
                        f"Maximum SSE subscribers per peer ({self._max_per_peer}) reached."
                    )

            if last_event_id is not None:
                history = self._admin_history if safe_channel == "admin" else self._world_history
                evicted_id = (
                    self._admin_evicted_id if safe_channel == "admin" else self._world_evicted_id
                )
                if last_event_id > self._last_id:
                    replay_items.append(
                        _make_resync_event(
                            self._last_id,
                            safe_channel,
                            reason="event_id_ahead",
                            extra={
                                "last_event_id": last_event_id,
                                "current_id": self._last_id,
                            },
                        )
                    )
                elif last_event_id < evicted_id:
                    oldest_id = history[0].id if history else self._last_id
                    replay_items.append(
                        _make_resync_event(
                            self._last_id,
                            safe_channel,
                            reason="history_evicted",
                            extra={
                                "last_event_id": last_event_id,
                                "oldest_available_id": oldest_id,
                                "current_id": self._last_id,
                            },
                        )
                    )
                else:
                    replay_items = [ev for ev in history if ev.id > last_event_id]

            # Seed replay items while holding _lock before registering sub in
            # _subscribers so live events published from another thread never
            # interleave ahead of replayed history.
            if len(replay_items) > self._queue_size:
                _enqueue_nonblocking(
                    sub,
                    _make_resync_event(
                        self._last_id,
                        safe_channel,
                        reason="replay_overflow",
                        extra={
                            "last_event_id": last_event_id,
                            "missed_count": len(replay_items),
                            "current_id": self._last_id,
                        },
                    ),
                )
            else:
                for item in replay_items:
                    _enqueue_nonblocking(sub, item)

            self._subscribers.append(sub)
            if safe_channel == "admin":
                self._admin_subscriber_count += 1
                self._admin_ip_counts[normalized_ip] = (
                    self._admin_ip_counts.get(normalized_ip, 0) + 1
                )
            else:
                self._ip_counts[normalized_ip] = self._ip_counts.get(normalized_ip, 0) + 1
            if peer_id is not None:
                self._peer_counts[peer_id] = self._peer_counts.get(peer_id, 0) + 1

        tick_interval = max(0.05, float(expiry_check_interval))

        async def _iterate() -> AsyncIterator[BusEvent]:
            while True:
                if sub.closed:
                    break
                if sub.expires_at is not None:
                    remaining = sub.expires_at - time.time()
                    if remaining <= 0:
                        break
                    try:
                        item = await asyncio.wait_for(
                            sub.queue.get(),
                            timeout=min(tick_interval, remaining),
                        )
                    except TimeoutError:
                        continue
                else:
                    item = await sub.queue.get()
                if sub.closed or item is None:
                    break
                yield item

        try:
            yield _iterate()
        finally:
            sub.closed = True
            with self._lock:
                self._unregister_subscriber_locked(sub)

    def disconnect_peer(self, peer_id: str) -> int:
        """Immediately remove and terminate all active SSE streams belonging to ``peer_id``."""
        if not isinstance(peer_id, str) or not peer_id:
            return 0
        matched: list[_Subscriber] = []
        with self._lock:
            for sub in list(self._subscribers):
                if sub.peer_id == peer_id:
                    sub.closed = True
                    self._unregister_subscriber_locked(sub)
                    matched.append(sub)
        self._signal_close_subscribers(matched)
        return len(matched)

    def disconnect_session(self, session_id: str) -> int:
        """Immediately remove and terminate all active SSE streams bound to ``session_id``."""
        if not isinstance(session_id, str) or not session_id:
            return 0
        matched: list[_Subscriber] = []
        with self._lock:
            for sub in list(self._subscribers):
                if sub.session_id == session_id:
                    sub.closed = True
                    self._unregister_subscriber_locked(sub)
                    matched.append(sub)
        self._signal_close_subscribers(matched)
        return len(matched)

    def close_all(self) -> int:
        """Signal all active subscribers to terminate cleanly; return count notified."""
        with self._lock:
            active = list(self._subscribers)
        self._signal_close_subscribers(active)
        return len(active)


__all__ = [
    "BusEvent",
    "DEFAULT_HISTORY_SIZE",
    "DEFAULT_MAX_ADMIN_SUBSCRIBERS",
    "DEFAULT_MAX_ADMIN_SUBSCRIBERS_PER_IP",
    "DEFAULT_MAX_SUBSCRIBERS",
    "DEFAULT_MAX_SUBSCRIBERS_PER_IP",
    "DEFAULT_MAX_SUBSCRIBERS_PER_PEER",
    "DEFAULT_SUBSCRIBER_QUEUE_SIZE",
    "EventBus",
    "EventBusCapacityError",
    "EventBusError",
    "EventChannel",
    "parse_last_event_id",
]
