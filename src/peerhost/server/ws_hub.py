"""WebSocket control hub for ``WS /world/ws/control``, failover, ``/handoff``, and console relay.

Security & operational guarantees (v3 amendments #6, #7, #8):
- Rejects any WebSocket upgrade carrying an ``Origin`` header (pre-accept).
- Rejects query-string secret parameters (``api_key``, ``token``, ``secret``,
  ``auth``, ``authorization``) BEFORE calling ``websocket.accept()``.
- Enforces bounded global (``64``) and per-IP pre-auth (``16``) connection caps.
- Mandatory first-frame JSON auth (``5.0s`` timeout, ``<= 64 KiB``, ``extra="forbid"``).
- Anti-eviction: an unprivileged Participant claiming ``host_id == <active_host>``
  without proving active session ownership via ``session_token`` (``verified.subject == host_id``)
  NEVER evicts the live Host socket (closed with code ``4009``).
- Per-socket inbound rate limit (``30 msg/s``), ``64 KiB`` max frame size, and bounded
  outbound per-client ``asyncio.Queue(maxsize=64)`` disconnecting slow consumers (``4010``).
- Server-measured RTT exclusively from Coordinator ping/pong frames (client-supplied
  ``pong.last_synced_rev`` is ignored to prevent score spoofing).
- Serialized ``/handoff`` FSM with atomic ``session_store.force_release_and_bump_epoch()``
  on any abort prior to ``TRANSFERRING`` so late-starting target Hosts are fenced.
- Remote admin console relay validates commands (``<= 512 B``, single-line), checks
  active Host socket epoch equality, enforces ``<= 64 KiB`` output & timeout, and emits
  ``console_line`` strictly on ``channel="admin"``.
"""

from __future__ import annotations

import asyncio
import contextlib
import hmac
import json
import logging
import math
import secrets
import time
from collections import deque
from collections.abc import Awaitable, Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Literal, Protocol

import anyio
from fastapi import WebSocket, WebSocketDisconnect
from fastapi.responses import PlainTextResponse
from pydantic import ValidationError

from peerhost.server.auth import TokenService, VerifiedToken
from peerhost.server.election import StandbyElection
from peerhost.server.peer_registry import (
    AuthPrincipal,
    PeerRegistryStore,
    PeerRole,
    is_peer_token_format,
)
from peerhost.server.proxy import (
    DEFAULT_LIMBO_SERVER,
    AllocatedSlot,
    NullProxyAdapter,
    ProxyError,
    ProxyPort,
    SlotAllocator,
    format_slot_name,
    probe_tcp_backend,
)
from peerhost.server.rate_limit import RateLimiter, normalize_rate_limit_ip
from peerhost.server.session_store import (
    EpochStaleError,
    SessionStore,
    SessionUnauthorizedError,
)
from peerhost.shared.paths import (
    sanitize_terminal_text,
    validate_console_command,
    validate_loopback_address,
    validate_safe_identifier,
)
from peerhost.shared.protocol import (
    API_KEY_HEADER,
    HandoffPhase,
    HandoffStateResponse,
    PeerRankEntry,
    WsAuthMessage,
    WsConsoleLogMessage,
    WsConsoleResultMessage,
    WsHandoffAckMessage,
    WsMetricsMessage,
    WsPongMessage,
    WsReauthMessage,
)

logger = logging.getLogger(__name__)

WS_MAX_CONNECTIONS: int = 64
WS_MAX_PREAUTH_PER_IP: int = 4
WS_MAX_POSTAUTH_PER_IP: int = 16
WS_AUTH_TIMEOUT_SECONDS: float = 2.0
WS_MAX_FRAME_BYTES: int = 65_536
WS_INBOUND_RATE_LIMIT: int = 30
WS_INBOUND_RATE_WINDOW_SECONDS: float = 1.0
WS_OUTBOUND_QUEUE_SIZE: int = 64
WS_CONSOLE_LOG_RATE_LIMIT: int = 20
WS_CONSOLE_LOG_MAX_CHARS: int = 2048
WS_CONSOLE_OUTPUT_MAX_BYTES: int = 65_536
WS_SEND_TIMEOUT_SECONDS: float = 5.0
WS_DEAD_HOST_LIMBO_MOVE_TIMEOUT_SECONDS: float = 5.0
WS_METRICS_RANK_THROTTLE_SECONDS: float = 1.5

WS_DEFAULT_PING_INTERVAL_SECONDS: float = 1.0
WS_DEFAULT_SUSPECT_SECONDS: float = 2.5
WS_DEFAULT_DEAD_SECONDS: float = 5.0
WS_DEFAULT_DISCONNECT_DEBOUNCE_SECONDS: float = 0.15
WS_DEFAULT_FAILOVER_COOLDOWN_SECONDS: float = 60.0
WS_DEFAULT_LIMBO_DRAIN_INTERVAL_SECONDS: float = 1.0
WS_DEFAULT_LIMBO_DRAIN_MAX_BACKOFF_SECONDS: float = 5.0
WS_LIMBO_DRAIN_MOVE_TIMEOUT_SECONDS: float = 5.0

HANDOFF_DRAIN_TIMEOUT_SECONDS: float = 5.0
HANDOFF_FLUSH_TIMEOUT_SECONDS: float = 15.0
HANDOFF_PROMOTE_TIMEOUT_SECONDS: float = 30.0
HANDOFF_TRANSFER_TIMEOUT_SECONDS: float = 10.0

WS_QUERY_SECRET_PARAMS: frozenset[str] = frozenset(
    {"api_key", "token", "secret", "auth", "authorization"}
)

WS_CLOSE_POLICY: int = 1008
WS_CLOSE_MESSAGE_TOO_BIG: int = 1009
WS_CLOSE_TRY_AGAIN_LATER: int = 1013
WS_CLOSE_AUTH_FAILED: int = 4001
WS_CLOSE_RATE_LIMITED: int = 4008
WS_CLOSE_DUPLICATE_HOST: int = 4009
WS_CLOSE_SLOW_CONSUMER: int = 4010
WS_CLOSE_REPLACED: int = 4011


class EventPublisher(Protocol):
    """Structural interface matching ``EventBus.publish``."""

    def publish(
        self,
        event: str,
        data: Mapping[str, Any],
        *,
        channel: Literal["world", "admin"] = "world",
        priority_peer_id: str | None = None,
    ) -> int:
        """Publish an event to the isolated SSE channel and return its sequence ID."""
        ...


class WsHubError(Exception):
    """Base error raised by :class:`WsHub` operations."""


class HandoffError(WsHubError):
    """Base error for coordinated ``/handoff`` state machine failures."""


class HandoffInProgressError(HandoffError):
    """Raised when a second ``/handoff`` is requested while one is already running (409)."""


class HandoffUnauthorizedError(HandoffError):
    """Raised when a caller is neither the active Host nor a VPS Admin."""


class HandoffConflictError(HandoffError):
    """Raised when handoff preconditions cannot be satisfied (no active host or target)."""


class ConsoleRelayError(WsHubError):
    """Base error for admin-to-Host remote console command execution."""


class ConsoleNoActiveHostError(ConsoleRelayError):
    """Raised when no active Host control socket matches the current ``host_epoch``."""


class ConsoleTimeoutError(ConsoleRelayError):
    """Raised when the active Host does not return a console result before timeout."""


def _utc_iso() -> str:
    return datetime.now(UTC).isoformat()


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"Non-standard JSON numeric constant {token!r} is forbidden.")


def _parse_strict_json_object(raw_text: str) -> dict[str, Any]:
    parsed = json.loads(raw_text, parse_constant=_reject_json_constant)
    if not isinstance(parsed, dict):
        raise ValueError("WebSocket frame must decode to a JSON object.")
    return parsed


def _check_sliding_window(
    timestamps: deque[float],
    *,
    now: float,
    limit: int,
    window_seconds: float,
) -> bool:
    cutoff = now - window_seconds
    while timestamps and timestamps[0] <= cutoff:
        timestamps.popleft()
    if len(timestamps) >= limit:
        return False
    timestamps.append(now)
    return True


async def _reject_before_accept(
    websocket: WebSocket,
    *,
    status_code: int,
    close_code: int,
    reason: str,
) -> None:
    """Reject a WebSocket handshake strictly prior to calling ``websocket.accept()``."""
    scope = getattr(websocket, "scope", None)
    extensions = scope.get("extensions") if isinstance(scope, Mapping) else None
    if isinstance(extensions, Mapping) and "websocket.http.response" in extensions:
        await websocket.send_denial_response(PlainTextResponse(reason, status_code=status_code))
        return
    await websocket.close(code=close_code, reason=reason)


async def _safe_close(websocket: WebSocket, *, code: int, reason: str) -> None:
    with contextlib.suppress(Exception):
        await websocket.close(code=code, reason=reason)


@dataclass(slots=True)
class _PeerConnection:
    host_id: str
    client_ip: str
    websocket: WebSocket
    is_host: bool
    host_epoch: int | None
    session_jti: str | None
    last_pong_at: float
    queue: asyncio.Queue[dict[str, Any]]
    auth_role: PeerRole = "host"
    ping_seq: int = 0
    pending_pings: dict[int, float] = field(default_factory=dict)
    inbound_timestamps: deque[float] = field(default_factory=deque)
    console_log_timestamps: deque[float] = field(default_factory=deque)
    suspect: bool = False
    replaced: bool = False
    closing: bool = False
    postauth_counted: bool = False
    last_metrics_publish_at: float | None = None
    writer_task: asyncio.Task[None] | None = None
    reader_task: asyncio.Task[None] | None = None


@dataclass(slots=True)
class _PendingHandoffAck:
    expected_host_id: str
    expected_phase: HandoffPhase
    future: asyncio.Future[WsHandoffAckMessage]
    require_host_epoch: int | None = None


class WsHub:
    """Owns ``WS /world/ws/control`` peers, failover monitor, handoff FSM, and console relay."""

    def __init__(
        self,
        session_store: SessionStore,
        election: StandbyElection,
        proxy: ProxyPort | None = None,
        *,
        event_bus: EventPublisher | None = None,
        slot_allocator: SlotAllocator | None = None,
        api_key: str = "",
        require_api_key: bool = True,
        peer_registry: PeerRegistryStore | None = None,
        legacy_api_key_role: Literal["host", "participant", "disabled"] = "host",
        auth_failure_limiter: RateLimiter | None = None,
        revoked_jti_limiter: RateLimiter | None = None,
        get_head_rev: Callable[[], int] | None = None,
        get_head_world_bytes: Callable[[], int] | None = None,
        limbo_server: str = DEFAULT_LIMBO_SERVER,
        max_connections: int = WS_MAX_CONNECTIONS,
        max_preauth_per_ip: int = WS_MAX_PREAUTH_PER_IP,
        max_postauth_per_ip: int = WS_MAX_POSTAUTH_PER_IP,
        auth_timeout_seconds: float = WS_AUTH_TIMEOUT_SECONDS,
        max_frame_bytes: int = WS_MAX_FRAME_BYTES,
        inbound_rate_limit: int = WS_INBOUND_RATE_LIMIT,
        inbound_rate_window_seconds: float = WS_INBOUND_RATE_WINDOW_SECONDS,
        outbound_queue_size: int = WS_OUTBOUND_QUEUE_SIZE,
        console_log_rate_limit: int = WS_CONSOLE_LOG_RATE_LIMIT,
        metrics_rank_throttle_seconds: float = WS_METRICS_RANK_THROTTLE_SECONDS,
        ping_interval_seconds: float = WS_DEFAULT_PING_INTERVAL_SECONDS,
        suspect_seconds: float = WS_DEFAULT_SUSPECT_SECONDS,
        dead_seconds: float = WS_DEFAULT_DEAD_SECONDS,
        disconnect_debounce_seconds: float = WS_DEFAULT_DISCONNECT_DEBOUNCE_SECONDS,
        failover_cooldown_seconds: float = WS_DEFAULT_FAILOVER_COOLDOWN_SECONDS,
        drain_timeout_seconds: float = HANDOFF_DRAIN_TIMEOUT_SECONDS,
        flush_timeout_seconds: float = HANDOFF_FLUSH_TIMEOUT_SECONDS,
        promote_timeout_seconds: float = HANDOFF_PROMOTE_TIMEOUT_SECONDS,
        transfer_timeout_seconds: float = HANDOFF_TRANSFER_TIMEOUT_SECONDS,
        backend_probe: Callable[[str], Awaitable[bool]] | None = None,
        limbo_drain_interval_seconds: float = WS_DEFAULT_LIMBO_DRAIN_INTERVAL_SECONDS,
        limbo_drain_max_backoff_seconds: float = WS_DEFAULT_LIMBO_DRAIN_MAX_BACKOFF_SECONDS,
        clock: Callable[[], float] | None = None,
    ) -> None:
        if max_connections < 1:
            raise ValueError("max_connections must be at least 1.")
        if max_preauth_per_ip < 1:
            raise ValueError("max_preauth_per_ip must be at least 1.")
        if max_postauth_per_ip < 1:
            raise ValueError("max_postauth_per_ip must be at least 1.")
        if auth_timeout_seconds <= 0:
            raise ValueError("auth_timeout_seconds must be positive.")
        if max_frame_bytes < 256:
            raise ValueError("max_frame_bytes must be at least 256.")
        if inbound_rate_limit < 1 or inbound_rate_window_seconds <= 0:
            raise ValueError("inbound rate limit settings must be positive.")
        if outbound_queue_size < 1:
            raise ValueError("outbound_queue_size must be at least 1.")
        if not math.isfinite(metrics_rank_throttle_seconds) or metrics_rank_throttle_seconds < 0:
            raise ValueError("metrics_rank_throttle_seconds must be finite and non-negative.")
        if ping_interval_seconds <= 0 or suspect_seconds <= 0 or dead_seconds <= suspect_seconds:
            raise ValueError("Must satisfy 0 < ping_interval, 0 < suspect_seconds < dead_seconds.")
        if disconnect_debounce_seconds < 0:
            raise ValueError("disconnect_debounce_seconds must be non-negative.")
        if (
            not math.isfinite(limbo_drain_interval_seconds)
            or limbo_drain_interval_seconds <= 0
            or not math.isfinite(limbo_drain_max_backoff_seconds)
            or limbo_drain_max_backoff_seconds < limbo_drain_interval_seconds
        ):
            raise ValueError(
                "limbo_drain_interval_seconds must be positive and <= "
                "limbo_drain_max_backoff_seconds."
            )

        self._session_store = session_store
        self._election = election
        self._proxy: ProxyPort = (
            proxy if proxy is not None else NullProxyAdapter(limbo_server=limbo_server)
        )
        self._event_bus = event_bus
        self._slot_allocator = slot_allocator if slot_allocator is not None else SlotAllocator()
        self._api_key = api_key
        self._require_api_key = require_api_key
        self._peer_registry = peer_registry
        self._legacy_api_key_role = legacy_api_key_role
        self._auth_failure_limiter = auth_failure_limiter
        self._revoked_jti_limiter = (
            revoked_jti_limiter if revoked_jti_limiter is not None else auth_failure_limiter
        )
        self._get_head_rev_cb = get_head_rev
        self._get_head_world_bytes_cb = get_head_world_bytes
        self._limbo_server = validate_safe_identifier(limbo_server, name="limbo_server")

        self._max_connections = max_connections
        self._max_preauth_global = max(4, max_connections // 2)
        self._max_preauth_per_ip = max_preauth_per_ip
        self._max_preauth_authed_per_ip = max(4, max_preauth_per_ip)
        self._max_preauth_authed_global = max(1, min(16, max(1, max_connections // 2)))
        self._max_postauth_per_ip = max_postauth_per_ip
        self._auth_timeout_seconds = auth_timeout_seconds
        self._max_frame_bytes = max_frame_bytes
        self._inbound_rate_limit = inbound_rate_limit
        self._inbound_rate_window_seconds = inbound_rate_window_seconds
        self._outbound_queue_size = outbound_queue_size
        self._console_log_rate_limit = console_log_rate_limit
        self._metrics_rank_throttle_seconds = metrics_rank_throttle_seconds
        self._ping_interval_seconds = ping_interval_seconds
        self._suspect_seconds = suspect_seconds
        self._dead_seconds = dead_seconds
        self._disconnect_debounce_seconds = disconnect_debounce_seconds
        self._failover_cooldown_seconds = failover_cooldown_seconds
        self._drain_timeout_seconds = drain_timeout_seconds
        self._flush_timeout_seconds = flush_timeout_seconds
        self._promote_timeout_seconds = promote_timeout_seconds
        self._transfer_timeout_seconds = transfer_timeout_seconds
        self._backend_probe: Callable[[str], Awaitable[bool]] = (
            backend_probe if backend_probe is not None else probe_tcp_backend
        )
        self._limbo_drain_interval_seconds = limbo_drain_interval_seconds
        self._limbo_drain_max_backoff_seconds = limbo_drain_max_backoff_seconds
        self._clock = clock if clock is not None else time.monotonic

        self._connections: dict[str, _PeerConnection] = {}
        self._known_peer_ids: set[str] = set()
        self._total_connections: int = 0
        self._preauth_by_ip: dict[str, int] = {}
        self._preauth_authed_by_ip: dict[str, int] = {}
        self._preauth_authed_total: int = 0
        self._postauth_by_ip: dict[str, int] = {}
        self._duplicate_host_limiter = RateLimiter(
            max_requests=20,
            window_seconds=60.0,
            clock=self._clock,
        )
        self._disconnect_timers: dict[str, asyncio.Task[None]] = {}
        self._close_tasks: set[asyncio.Task[None]] = set()
        self._pending_console: dict[
            str, tuple[str, int, asyncio.Future[WsConsoleResultMessage]]
        ] = {}
        self._pending_handoff_ack: _PendingHandoffAck | None = None
        self._auth_lock = asyncio.Lock()
        self._handoff_lock = asyncio.Lock()
        self._failover_lock = asyncio.Lock()
        self._handoff_state = HandoffStateResponse(phase="IDLE")
        self._monitor_task: asyncio.Task[None] | None = None
        self._limbo_drain_task: asyncio.Task[None] | None = None
        self._registered_slots: dict[str, str] = {}
        self._active_host_slot: AllocatedSlot | None = None
        self._limbo_drain_failures: int = 0
        self._limbo_drain_next_attempt_at: float = 0.0

    @property
    def is_running(self) -> bool:
        """Whether the background heartbeat monitor task is currently active."""
        return self._monitor_task is not None and not self._monitor_task.done()

    @property
    def active_connection_count(self) -> int:
        """Total number of live (pre-auth plus authenticated) WebSocket connections."""
        return self._total_connections

    @property
    def handoff_state(self) -> HandoffStateResponse:
        """Return a copy of the latest ``/handoff`` finite-state-machine snapshot."""
        return self._handoff_state.model_copy()

    @property
    def slot_allocator(self) -> SlotAllocator:
        """Dedicated loopback backend slot allocator."""
        return self._slot_allocator

    @property
    def election(self) -> StandbyElection:
        """Bound deterministic Standby election instance."""
        return self._election

    def connected_peer_ids(self) -> list[str]:
        """Return authenticated peer ``host_id`` values in sorted order."""
        return sorted(self._connections)

    def is_connected(self, host_id: str) -> bool:
        """Return ``True`` if ``host_id`` currently holds an active authenticated WS socket."""
        return host_id in self._connections

    async def disconnect_peer(
        self,
        host_id: str,
        *,
        code: int = 4403,
        reason: str = "Peer disconnected by administrator.",
    ) -> bool:
        """Immediately disconnect, unregister, and close an active peer WebSocket (F-01/F-16)."""
        timer = self._disconnect_timers.pop(host_id, None)
        if timer is not None and not timer.done():
            timer.cancel()
        conn = self._connections.pop(host_id, None)
        self._election.remove_peer(host_id)
        if conn is None:
            return False
        conn.replaced = True
        conn.closing = True
        conn.is_host = False
        conn.host_epoch = None
        conn.session_jti = None
        self._fail_pending_futures_for_peer(host_id, reason=reason)
        await _safe_close(conn.websocket, code=code, reason=reason)
        return True

    def _set_active_host_slot(self, slot: AllocatedSlot | None) -> None:
        if slot is None:
            self._active_host_slot = None
            self._limbo_drain_failures = 0
            self._limbo_drain_next_attempt_at = 0.0
            return
        if self._active_host_slot != slot:
            self._active_host_slot = slot
            self._limbo_drain_failures = 0
            self._limbo_drain_next_attempt_at = 0.0

    def _clear_active_host_slot_if_matches(
        self,
        *,
        slot_name: str | None = None,
        host_id: str | None = None,
        expected_epoch: int | None = None,
    ) -> None:
        current = self._active_host_slot
        if current is None:
            return
        if slot_name is not None and current.slot_name == slot_name:
            self._set_active_host_slot(None)
            return
        if host_id is not None and current.host_id == host_id:
            if expected_epoch is None or current.epoch == expected_epoch:
                self._set_active_host_slot(None)
            return
        if (
            host_id is None
            and slot_name is None
            and (expected_epoch is None or current.epoch == expected_epoch)
        ):
            self._set_active_host_slot(None)

    def demote_host(
        self,
        host_id: str | None = None,
        *,
        expected_epoch: int | None = None,
    ) -> None:
        """Clear host privileges (``is_host``, ``host_epoch``, ``session_jti``) on WS sockets."""
        self._clear_active_host_slot_if_matches(
            host_id=host_id,
            expected_epoch=expected_epoch,
        )
        if host_id is not None:
            conn = self._connections.get(host_id)
            if conn is not None and (expected_epoch is None or conn.host_epoch == expected_epoch):
                conn.is_host = False
                conn.host_epoch = None
                conn.session_jti = None
                conn.suspect = False
            timer = self._disconnect_timers.pop(host_id, None)
            if timer is not None and not timer.done():
                timer.cancel()
            return

        for peer_id, conn in list(self._connections.items()):
            if conn.is_host and (expected_epoch is None or conn.host_epoch == expected_epoch):
                conn.is_host = False
                conn.host_epoch = None
                conn.session_jti = None
                conn.suspect = False
                timer = self._disconnect_timers.pop(peer_id, None)
                if timer is not None and not timer.done():
                    timer.cancel()
        if expected_epoch is None:
            for timer in list(self._disconnect_timers.values()):
                if not timer.done():
                    timer.cancel()
            self._disconnect_timers.clear()

    def _get_head_rev(self) -> int:
        if self._get_head_rev_cb is None:
            return 0
        raw = self._get_head_rev_cb()
        return max(0, int(raw))

    def sync_head_world_bytes(self, total_raw_bytes: int | None = None) -> int:
        """Propagate latest head snapshot ``total_raw_bytes`` into ``election.set_world_bytes``."""
        if total_raw_bytes is not None:
            resolved = max(0, int(total_raw_bytes))
            self._election.set_world_bytes(resolved)
            return resolved
        if self._get_head_world_bytes_cb is not None:
            resolved = max(0, int(self._get_head_world_bytes_cb()))
            self._election.set_world_bytes(resolved)
            return resolved
        return self._election.world_bytes

    def _publish(
        self,
        event: str,
        data: Mapping[str, Any],
        *,
        channel: Literal["world", "admin"] = "world",
        priority_peer_id: str | None = None,
    ) -> int:
        if self._event_bus is None:
            return 0
        return self._event_bus.publish(
            event,
            data,
            channel=channel,
            priority_peer_id=priority_peer_id,
        )

    def seed_known_peers(self, peer_ids: Iterable[str]) -> None:
        """Replace the in-memory set of active registered peer IDs (seeded off-loop at startup)."""
        self._known_peer_ids = {pid for pid in peer_ids if isinstance(pid, str) and pid}

    def register_known_peer(self, peer_id: str) -> None:
        """Record an active registered peer ID in memory without event-loop disk I/O."""
        if isinstance(peer_id, str) and peer_id:
            self._known_peer_ids.add(peer_id)

    def unregister_known_peer(self, peer_id: str) -> None:
        """Remove a revoked peer ID from the in-memory known peer set."""
        if isinstance(peer_id, str) and peer_id:
            self._known_peer_ids.discard(peer_id)

    def record_synced_rev(
        self,
        host_id: str,
        rev: int,
        *,
        known_peer: bool = False,
    ) -> None:
        """Record a server-verified snapshot revision synced by ``host_id`` without sync I/O."""
        known_peers: set[str] | None = None
        if known_peer or host_id in self._known_peer_ids:
            known_peers = {host_id}
        self._election.record_synced_rev(host_id, rev, known_peer_ids=known_peers)

    def rank_peers(
        self,
        *,
        active_host_id: str | None = None,
        head_rev: int | None = None,
    ) -> list[PeerRankEntry]:
        """Return deterministic peer rankings using current election state."""
        self.sync_head_world_bytes()
        resolved_head = self._get_head_rev() if head_rev is None else head_rev
        return self._election.rank(active_host_id, resolved_head, now=self._clock())

    async def register_host_slot(self, host_id: str, epoch: int) -> AllocatedSlot:
        """Allocate and register a loopback proxy slot for ``(host_id, epoch)`` idempotently."""
        slot = self._slot_allocator.allocate(host_id, epoch)
        if self._registered_slots.get(slot.slot_name) == slot.address:
            self._set_active_host_slot(slot)
            return slot
        try:
            await self._proxy.register_server(slot.slot_name, slot.address)
        except Exception:
            self._slot_allocator.release(slot.slot_name)
            raise
        self._registered_slots[slot.slot_name] = slot.address
        self._set_active_host_slot(slot)
        return slot

    async def release_host_slot(self, host_id: str, epoch: int) -> None:
        """Unregister the Gate proxy slot for ``(host_id, epoch)`` and free it in the pool."""
        try:
            slot_name = format_slot_name(host_id, epoch)
        except ValueError as exc:
            logger.warning("Unable to derive slot name for (%r, %d): %s", host_id, epoch, exc)
            return
        try:
            await self._proxy.unregister_server(slot_name)
        except ProxyError as exc:
            logger.warning("Proxy unregister_server(%r) failed: %r", slot_name, exc)
        self._registered_slots.pop(slot_name, None)
        self._slot_allocator.release(slot_name)
        self._clear_active_host_slot_if_matches(slot_name=slot_name)

    async def reconcile_stale_slots(
        self,
        active_host_id: str | None,
        active_epoch: int,
    ) -> int:
        """Unregister and release ``SlotAllocator`` slots not owned by active host or handoff."""
        slots = self._slot_allocator.active_slots()
        if not slots:
            return 0

        handoff = self._handoff_state
        in_flight_handoff = handoff.phase in (
            "DRAINING",
            "FLUSHING",
            "PROMOTING",
            "TRANSFERRING",
        )

        def _is_protected(
            slot: AllocatedSlot,
            cur_host: str | None,
            cur_epoch: int,
            cur_handoff: HandoffStateResponse,
            cur_in_flight: bool,
        ) -> bool:
            if cur_host is not None and slot.host_id == cur_host and slot.epoch == cur_epoch:
                return True
            if cur_in_flight:
                if (
                    cur_handoff.target_host_id is not None
                    and slot.host_id == cur_handoff.target_host_id
                    and (cur_handoff.target_epoch is None or slot.epoch == cur_handoff.target_epoch)
                ):
                    return True
                if (
                    cur_handoff.phase in ("DRAINING", "FLUSHING")
                    and cur_handoff.source_host_id is not None
                    and slot.host_id == cur_handoff.source_host_id
                    and (cur_handoff.source_epoch is None or slot.epoch == cur_handoff.source_epoch)
                ):
                    return True
            return False

        candidates = [
            s
            for s in slots
            if not _is_protected(s, active_host_id, active_epoch, handoff, in_flight_handoff)
        ]
        if not candidates:
            return 0

        live_host = active_host_id
        live_epoch = active_epoch
        live_handoff = handoff
        live_in_flight = in_flight_handoff
        if any(s.epoch > active_epoch for s in candidates):
            fresh = await self._session_store.get_active_session_detail()
            live_host = (
                fresh["host_id"]
                if fresh["is_locked"] and isinstance(fresh["host_id"], str)
                else None
            )
            live_epoch = int(fresh["host_epoch"])
            live_handoff = self._handoff_state
            live_in_flight = live_handoff.phase in (
                "DRAINING",
                "FLUSHING",
                "PROMOTING",
                "TRANSFERRING",
            )

        released = 0
        for slot in candidates:
            if _is_protected(slot, live_host, live_epoch, live_handoff, live_in_flight):
                continue
            await self.release_host_slot(slot.host_id, slot.epoch)
            released += 1
        return released

    async def start(self) -> None:
        """Start the periodic 1s heartbeat monitor and limbo-drain routing loop."""
        if not self.is_running:
            self._monitor_task = asyncio.create_task(
                self._monitor_loop(),
                name="peerhost-ws-heartbeat",
            )
        if self._limbo_drain_task is None or self._limbo_drain_task.done():
            self._limbo_drain_task = asyncio.create_task(
                self._limbo_drain_loop(),
                name="peerhost-limbo-drain",
            )

    async def stop(self) -> None:
        """Stop background loops, cancel debounce timers, and close all connected sockets."""
        monitor = self._monitor_task
        self._monitor_task = None
        if monitor is not None and not monitor.done():
            monitor.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await monitor

        limbo_drain = self._limbo_drain_task
        self._limbo_drain_task = None
        if limbo_drain is not None and not limbo_drain.done():
            limbo_drain.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await limbo_drain

        for timer in list(self._disconnect_timers.values()):
            timer.cancel()
        self._disconnect_timers.clear()

        for _, _, future in list(self._pending_console.values()):
            if not future.done():
                future.set_exception(ConsoleNoActiveHostError("WebSocket hub shutting down."))
        self._pending_console.clear()

        if self._pending_handoff_ack is not None and not self._pending_handoff_ack.future.done():
            self._pending_handoff_ack.future.set_result(
                WsHandoffAckMessage(
                    phase=self._pending_handoff_ack.expected_phase,
                    ok=False,
                    error="WebSocket hub shutting down.",
                )
            )

        for conn in list(self._connections.values()):
            conn.closing = True
            conn.replaced = True
            if conn.writer_task is not None and not conn.writer_task.done():
                conn.writer_task.cancel()
            await _safe_close(conn.websocket, code=1001, reason="Server shutting down.")

        if self._close_tasks:
            await asyncio.gather(*list(self._close_tasks), return_exceptions=True)
            self._close_tasks.clear()

    async def _monitor_loop(self) -> None:
        while True:
            await asyncio.sleep(self._ping_interval_seconds)
            try:
                await self.run_heartbeat_tick()
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.exception("Unhandled error in WebSocket heartbeat monitor tick.")

    async def _limbo_drain_loop(self) -> None:
        while True:
            await asyncio.sleep(self._limbo_drain_interval_seconds)
            try:
                await self.run_limbo_drain_tick()
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.exception("Unhandled error in limbo-drain routing tick.")

    def _limbo_drain_blocked_by_transition(self) -> bool:
        return (
            self._handoff_lock.locked()
            or self._failover_lock.locked()
            or self._handoff_state.phase not in ("IDLE", "COMPLETE", "ABORT")
        )

    def _schedule_limbo_drain_backoff(self, now: float) -> None:
        self._limbo_drain_failures = min(self._limbo_drain_failures + 1, 8)
        delay = min(
            self._limbo_drain_interval_seconds * (2 ** (self._limbo_drain_failures - 1)),
            self._limbo_drain_max_backoff_seconds,
        )
        self._limbo_drain_next_attempt_at = now + delay

    async def _has_players_in_limbo(self) -> bool:
        limbo_cf = self._limbo_server.casefold()
        list_servers_fn = getattr(self._proxy, "list_servers", None)
        if callable(list_servers_fn):
            servers = await list_servers_fn()
            if isinstance(servers, list):
                saw_limbo = False
                for srv in servers:
                    name = getattr(srv, "name", "")
                    if isinstance(name, str) and name.casefold() == limbo_cf:
                        saw_limbo = True
                        if int(getattr(srv, "players", 0)) > 0:
                            return True
                if saw_limbo:
                    return False
        players = await self._proxy.list_players()
        return any(
            not p.server or p.server.casefold() == limbo_cf
            for p in players
        )

    async def _recover_active_host_slot(
        self,
        host_id: str,
        epoch: int,
    ) -> AllocatedSlot | None:
        """Recover active Host slot after Coordinator restart from allocator or Gate ListServers."""
        try:
            expected_name = format_slot_name(host_id, epoch)
        except ValueError:
            return None

        existing = self._slot_allocator.get(expected_name)
        if existing is not None:
            self._set_active_host_slot(existing)
            return existing

        list_servers_fn = getattr(self._proxy, "list_servers", None)
        if not callable(list_servers_fn):
            return None
        try:
            servers = await list_servers_fn()
        except (ProxyError, TimeoutError):
            return None
        if not isinstance(servers, list):
            return None
        for srv in servers:
            srv_name = getattr(srv, "name", "")
            srv_addr = getattr(srv, "address", "")
            if srv_name != expected_name or not isinstance(srv_addr, str):
                continue
            try:
                host, port = validate_loopback_address(srv_addr)
            except ValueError:
                continue
            base_port = self._slot_allocator.base_port
            pool_end = base_port + self._slot_allocator.pool_size
            if port < base_port or port >= pool_end:
                logger.warning(
                    "Ignoring recovered Gate slot %r on out-of-pool loopback port %d "
                    "(allowed %d..%d).",
                    expected_name,
                    port,
                    base_port,
                    pool_end - 1,
                )
                continue
            canonical_addr = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
            try:
                recovered = self._slot_allocator.restore(
                    host_id,
                    epoch,
                    port,
                    address=canonical_addr,
                )
            except (ProxyError, ValueError) as exc:
                logger.warning(
                    "Unable to restore recovered Gate slot %r (%r) into SlotAllocator: %r",
                    expected_name,
                    canonical_addr,
                    exc,
                )
                continue
            self._registered_slots[expected_name] = recovered.address
            self._set_active_host_slot(recovered)
            return recovered
        return None

    async def run_limbo_drain_tick(self) -> int:
        """Route players waiting in Limbo onto the active ready Host backend slot.

        Returns the number of players moved on this tick. Never runs while a
        ``/handoff`` or dead-host failover transition is active, probes loopback
        TCP readiness before transferring, and backs off smoothly if the backend
        is not yet listening or players bounce back to Limbo.
        """
        if isinstance(self._proxy, NullProxyAdapter):
            return 0
        if self._limbo_drain_blocked_by_transition():
            return 0

        now = self._clock()
        if now < self._limbo_drain_next_attempt_at:
            return 0

        detail = await self._session_store.get_active_session_detail()
        if not detail["is_locked"] or not isinstance(detail["host_id"], str):
            self._set_active_host_slot(None)
            return 0

        active_host_id: str = detail["host_id"]
        active_epoch = int(detail["host_epoch"])
        slot = self._active_host_slot
        if slot is None or slot.host_id != active_host_id or slot.epoch != active_epoch:
            slot = await self._recover_active_host_slot(active_host_id, active_epoch)
            if slot is None:
                self._set_active_host_slot(None)
                return 0

        conn = self._connections.get(slot.host_id)
        if conn is not None and conn.suspect:
            return 0

        try:
            waiting = await self._has_players_in_limbo()
        except (ProxyError, TimeoutError) as exc:
            logger.debug("Limbo-drain player check failed: %r", exc)
            self._schedule_limbo_drain_backoff(now)
            return 0

        if not waiting:
            self._limbo_drain_failures = 0
            self._limbo_drain_next_attempt_at = 0.0
            return 0

        try:
            ready = await self._backend_probe(slot.address)
        except Exception as exc:
            logger.debug("Backend TCP probe failed for %r: %r", slot.address, exc)
            ready = False

        if not ready:
            self._schedule_limbo_drain_backoff(now)
            return 0

        if self._limbo_drain_blocked_by_transition() or self._active_host_slot != slot:
            return 0

        try:
            moved = await asyncio.wait_for(
                self._proxy.move_all_to_server(slot.slot_name),
                timeout=WS_LIMBO_DRAIN_MOVE_TIMEOUT_SECONDS,
            )
        except (ProxyError, TimeoutError) as exc:
            logger.warning(
                "Limbo-drain move_all_to_server(%r) failed: %r",
                slot.slot_name,
                exc,
            )
            self._schedule_limbo_drain_backoff(self._clock())
            return 0

        # Schedule backoff using current clock: if limbo clears on next tick, failures reset to 0;
        # if players stay/bounce back in limbo (e.g., whitelist/kick), delay grows exponentially.
        self._schedule_limbo_drain_backoff(self._clock())
        return moved

    def _schedule_close(self, conn: _PeerConnection, *, code: int, reason: str) -> None:
        if conn.closing:
            return
        conn.closing = True
        if conn.writer_task is not None and not conn.writer_task.done():
            conn.writer_task.cancel()
        if conn.reader_task is not None and not conn.reader_task.done():
            conn.reader_task.cancel()

        task = asyncio.create_task(_safe_close(conn.websocket, code=code, reason=reason))
        self._close_tasks.add(task)
        task.add_done_callback(self._close_tasks.discard)

    def _enqueue(self, conn: _PeerConnection, payload: dict[str, Any]) -> bool:
        if conn.closing:
            return False
        try:
            conn.queue.put_nowait(payload)
            return True
        except asyncio.QueueFull:
            logger.warning(
                "Disconnecting slow WebSocket consumer %r (outbound queue full at %d).",
                conn.host_id,
                self._outbound_queue_size,
            )
            self._schedule_close(
                conn,
                code=WS_CLOSE_SLOW_CONSUMER,
                reason="Outbound queue full (slow consumer).",
            )
            return False

    def send_to_peer(self, host_id: str, payload: dict[str, Any]) -> bool:
        """Enqueue a JSON frame for ``host_id`` without blocking; closes slow consumers."""
        conn = self._connections.get(host_id)
        if conn is None:
            return False
        return self._enqueue(conn, payload)

    def broadcast(self, payload: dict[str, Any], *, exclude: str | None = None) -> int:
        """Enqueue ``payload`` to every connected peer except ``exclude``."""
        sent = 0
        for host_id, conn in list(self._connections.items()):
            if exclude is not None and host_id == exclude:
                continue
            if self._enqueue(conn, payload):
                sent += 1
        return sent

    def _publish_ranking(self, active_host_id: str | None, head_rev: int) -> None:
        self.sync_head_world_bytes()
        ranked = self._election.rank(active_host_id, head_rev, now=self._clock())
        standby_id = next((item.host_id for item in ranked if item.role == "standby"), None)
        self._publish(
            "standby_ranked",
            {
                "active_host_id": active_host_id,
                "standby_host_id": standby_id,
                "head_rev": head_rev,
                "peers": [item.model_dump() for item in ranked],
            },
            channel="world",
            priority_peer_id=standby_id,
        )

    @staticmethod
    def _extract_client_ip(websocket: WebSocket, override: str | None) -> str:
        if override and override.strip():
            return override.strip()[:128]
        client = getattr(websocket, "client", None)
        host = getattr(client, "host", None)
        if isinstance(host, str) and host.strip():
            return host.strip()[:128]
        return "unknown"

    def _record_auth_failure(self, client_ip: str, *, revoked_jti: str | None = None) -> None:
        if revoked_jti and self._revoked_jti_limiter is not None:
            self._revoked_jti_limiter.allow(f"revoked_jti:{revoked_jti}")
        if self._auth_failure_limiter is not None:
            self._auth_failure_limiter.allow(f"auth_failure:{normalize_rate_limit_ip(client_ip)}")

    async def _has_valid_upgrade_api_key(self, websocket: WebSocket) -> bool:
        """Return ``True`` when the WS HTTP upgrade already carries a valid ``X-API-Key`` (F-12)."""
        header_key = websocket.headers.get(API_KEY_HEADER.lower()) or websocket.headers.get(
            API_KEY_HEADER
        )
        if not header_key:
            return False
        if is_peer_token_format(header_key):
            if self._peer_registry is None:
                return False
            return (await self._peer_registry.authenticate_token(header_key)) is not None
        if self._legacy_api_key_role != "disabled" and self._api_key:
            return TokenService.verify_api_key(header_key, self._api_key)
        return False

    async def handle_connection(
        self,
        websocket: WebSocket,
        *,
        client_ip: str | None = None,
    ) -> None:
        """Serve the full lifecycle of a single ``WS /world/ws/control`` connection."""
        # Pre-accept guard 1: reject any browser Origin header (CSWSH prevention).
        if "origin" in websocket.headers:
            await _reject_before_accept(
                websocket,
                status_code=403,
                close_code=WS_CLOSE_POLICY,
                reason="Origin header is forbidden.",
            )
            return

        # Pre-accept guard 2: reject ALL query-string parameters before accepting upgrade (SEC-30).
        scope = getattr(websocket, "scope", None)
        raw_query = scope.get("query_string", b"") if isinstance(scope, Mapping) else b""
        if websocket.query_params or bool(raw_query):
            await _reject_before_accept(
                websocket,
                status_code=403,
                close_code=WS_CLOSE_POLICY,
                reason="Query string parameters are forbidden.",
            )
            return

        resolved_ip = self._extract_client_ip(websocket, client_ip)
        norm_ip = normalize_rate_limit_ip(resolved_ip)

        # Pre-accept guard 3: check auth-failure and duplicate-host rate limits before
        # reserving slots or touching the peer registry.
        if self._auth_failure_limiter is not None:
            allowed, _ = self._auth_failure_limiter.check(f"auth_failure:{norm_ip}")
            if not allowed:
                await _reject_before_accept(
                    websocket,
                    status_code=429,
                    close_code=WS_CLOSE_TRY_AGAIN_LATER,
                    reason="Too many authentication failures.",
                )
                return
        dup_allowed, _ = self._duplicate_host_limiter.check(f"dup_host:{norm_ip}")
        if not dup_allowed:
            await _reject_before_accept(
                websocket,
                status_code=429,
                close_code=WS_CLOSE_TRY_AGAIN_LATER,
                reason="Too many duplicate host attempts.",
            )
            return

        # Pre-accept guard 4 (SRV-04): atomically check and reserve _total_connections BEFORE
        # awaiting async credential verification so concurrent upgrades cannot race past cap.
        if self._total_connections >= self._max_connections:
            await _reject_before_accept(
                websocket,
                status_code=503,
                close_code=WS_CLOSE_TRY_AGAIN_LATER,
                reason="Server connection cap reached.",
            )
            return

        self._total_connections += 1
        preauth_active = False
        preauth_authed_active = False
        conn: _PeerConnection | None = None

        try:
            upgrade_authed = await self._has_valid_upgrade_api_key(websocket)
            if upgrade_authed:
                # Authenticated upgrades bypass the unauthenticated pre-auth pool (F-12)
                # while still enforcing dedicated per-IP and global caps (SRV-04).
                current_authed = self._preauth_authed_by_ip.get(norm_ip, 0)
                if self._preauth_authed_total >= self._max_preauth_authed_global:
                    await _reject_before_accept(
                        websocket,
                        status_code=503,
                        close_code=WS_CLOSE_TRY_AGAIN_LATER,
                        reason="Server authenticated pre-auth connection cap reached.",
                    )
                    return
                if current_authed >= self._max_preauth_authed_per_ip:
                    await _reject_before_accept(
                        websocket,
                        status_code=429,
                        close_code=WS_CLOSE_TRY_AGAIN_LATER,
                        reason="Too many pending authenticated connections from IP.",
                    )
                    return
                self._preauth_authed_by_ip[norm_ip] = current_authed + 1
                self._preauth_authed_total += 1
                preauth_authed_active = True
            else:
                current_preauth = self._preauth_by_ip.get(norm_ip, 0)
                total_preauth = sum(self._preauth_by_ip.values())
                if total_preauth >= self._max_preauth_global:
                    await _reject_before_accept(
                        websocket,
                        status_code=503,
                        close_code=WS_CLOSE_TRY_AGAIN_LATER,
                        reason="Server pre-auth connection cap reached.",
                    )
                    return
                if current_preauth >= self._max_preauth_per_ip:
                    await _reject_before_accept(
                        websocket,
                        status_code=429,
                        close_code=WS_CLOSE_TRY_AGAIN_LATER,
                        reason="Too many pending connections from IP.",
                    )
                    return
                self._preauth_by_ip[norm_ip] = current_preauth + 1
                preauth_active = True

            await websocket.accept()
            conn = await self._authenticate_first_frame(websocket, resolved_ip)
            if preauth_active:
                self._decrement_preauth(norm_ip)
                preauth_active = False
            if preauth_authed_active:
                self._decrement_preauth_authed(norm_ip)
                preauth_authed_active = False

            if conn is None:
                return

            conn.reader_task = asyncio.current_task()
            conn.writer_task = asyncio.create_task(
                self._writer_loop(conn),
                name=f"peerhost-ws-write-{conn.host_id}",
            )
            await self._reader_loop(conn)
        except (WebSocketDisconnect, asyncio.CancelledError):
            pass
        finally:
            if preauth_active:
                self._decrement_preauth(norm_ip)
            if preauth_authed_active:
                self._decrement_preauth_authed(norm_ip)
            self._total_connections = max(0, self._total_connections - 1)
            if conn is not None:
                await self._cleanup_connection(conn)

    def _decrement_preauth(self, client_ip: str) -> None:
        remaining = self._preauth_by_ip.get(client_ip, 0) - 1
        if remaining <= 0:
            self._preauth_by_ip.pop(client_ip, None)
        else:
            self._preauth_by_ip[client_ip] = remaining

    def _decrement_preauth_authed(self, client_ip: str) -> None:
        self._preauth_authed_total = max(0, self._preauth_authed_total - 1)
        remaining = self._preauth_authed_by_ip.get(client_ip, 0) - 1
        if remaining <= 0:
            self._preauth_authed_by_ip.pop(client_ip, None)
        else:
            self._preauth_authed_by_ip[client_ip] = remaining

    def _decrement_postauth(self, client_ip: str) -> None:
        norm_ip = normalize_rate_limit_ip(client_ip)
        remaining = self._postauth_by_ip.get(norm_ip, 0) - 1
        if remaining <= 0:
            self._postauth_by_ip.pop(norm_ip, None)
        else:
            self._postauth_by_ip[norm_ip] = remaining

    def _is_jti_rate_limited(self, jti: str) -> bool:
        if self._revoked_jti_limiter is None:
            return False
        allowed, _ = self._revoked_jti_limiter.check(f"revoked_jti:{jti}")
        return not allowed

    async def _authenticate_first_frame(
        self,
        websocket: WebSocket,
        client_ip: str,
    ) -> _PeerConnection | None:
        try:
            message = await asyncio.wait_for(
                websocket.receive(),
                timeout=self._auth_timeout_seconds,
            )
        except TimeoutError:
            self._record_auth_failure(client_ip)
            await _safe_close(
                websocket,
                code=WS_CLOSE_AUTH_FAILED,
                reason="Authentication frame timeout.",
            )
            return None
        except WebSocketDisconnect:
            self._record_auth_failure(client_ip)
            return None

        if message.get("type") == "websocket.disconnect":
            self._record_auth_failure(client_ip)
            return None

        raw_text = message.get("text")
        if not isinstance(raw_text, str):
            self._record_auth_failure(client_ip)
            await _safe_close(
                websocket,
                code=WS_CLOSE_AUTH_FAILED,
                reason="Expected UTF-8 JSON auth text frame.",
            )
            return None

        # SEC-03: Check char length strictly BEFORE .encode("utf-8") to avoid amplification.
        if len(raw_text) > self._max_frame_bytes:
            self._record_auth_failure(client_ip)
            await _safe_close(
                websocket,
                code=WS_CLOSE_MESSAGE_TOO_BIG,
                reason="Auth frame exceeds maximum size.",
            )
            return None

        try:
            frame_bytes = len(raw_text.encode("utf-8"))
        except UnicodeEncodeError:
            self._record_auth_failure(client_ip)
            await _safe_close(websocket, code=WS_CLOSE_AUTH_FAILED, reason="Invalid UTF-8.")
            return None

        if frame_bytes > self._max_frame_bytes:
            self._record_auth_failure(client_ip)
            await _safe_close(
                websocket,
                code=WS_CLOSE_MESSAGE_TOO_BIG,
                reason="Auth frame exceeds maximum size.",
            )
            return None

        try:
            payload = _parse_strict_json_object(raw_text)
            auth_msg = WsAuthMessage.model_validate(payload)
        except (ValueError, ValidationError):
            self._record_auth_failure(client_ip)
            await _safe_close(
                websocket,
                code=WS_CLOSE_AUTH_FAILED,
                reason="Malformed authentication payload.",
            )
            return None

        # Verify per-peer token (phk_<id>.<secret>) or legacy shared API key (F-01).
        auth_principal = AuthPrincipal(peer_id=None, role="host", is_legacy=True)
        header_key = websocket.headers.get(API_KEY_HEADER.lower()) or websocket.headers.get(
            API_KEY_HEADER
        )
        supplied_key = auth_msg.api_key if auth_msg.api_key is not None else header_key
        if is_peer_token_format(supplied_key):
            resolved_principal = (
                await self._peer_registry.authenticate_token(supplied_key)
                if self._peer_registry is not None
                else None
            )
            if resolved_principal is None:
                self._record_auth_failure(client_ip)
                await _safe_close(
                    websocket,
                    code=WS_CLOSE_AUTH_FAILED,
                    reason="Invalid or revoked peer token.",
                )
                return None
            if (
                resolved_principal.peer_id is not None
                and auth_msg.host_id != resolved_principal.peer_id
            ):
                self._record_auth_failure(client_ip)
                await _safe_close(
                    websocket,
                    code=4403,
                    reason="host_id does not match authenticated peer_id.",
                )
                return None
            auth_principal = resolved_principal
        elif self._require_api_key or self._api_key:
            if self._legacy_api_key_role == "disabled" or not TokenService.verify_api_key(
                supplied_key, self._api_key
            ):
                self._record_auth_failure(client_ip)
                await _safe_close(
                    websocket,
                    code=WS_CLOSE_AUTH_FAILED,
                    reason="Invalid API key.",
                )
                return None
            auth_principal = AuthPrincipal(
                peer_id=None,
                role=self._legacy_api_key_role,
                is_legacy=True,
            )

        # Decode and pre-check revoked_jti before acquiring _auth_lock / SessionStore lock (SEC-30).
        decoded_token: VerifiedToken | None = None
        if auth_msg.session_token is not None:
            if auth_principal.role != "host":
                self._record_auth_failure(client_ip)
                await _safe_close(
                    websocket,
                    code=4403,
                    reason="Participant role cannot authenticate as Host.",
                )
                return None
            try:
                decoded_token = self._session_store.decode_token(auth_msg.session_token)
            except SessionUnauthorizedError:
                self._record_auth_failure(client_ip)
                await _safe_close(
                    websocket,
                    code=WS_CLOSE_AUTH_FAILED,
                    reason="Invalid session token.",
                )
                return None

            if self._is_jti_rate_limited(decoded_token.jti):
                await _safe_close(
                    websocket,
                    code=WS_CLOSE_AUTH_FAILED,
                    reason="Session token is rate limited.",
                )
                return None

            if not hmac.compare_digest(
                decoded_token.subject.encode("utf-8"),
                auth_msg.host_id.encode("utf-8"),
            ):
                self._record_auth_failure(client_ip, revoked_jti=decoded_token.jti)
                await _safe_close(
                    websocket,
                    code=WS_CLOSE_AUTH_FAILED,
                    reason="Session token subject does not match host_id.",
                )
                return None

        reject_code: int | None = None
        reject_reason: str = ""
        conn: _PeerConnection | None = None
        active_locked = False
        active_host_id: Any = None
        current_epoch = 0

        # Serialize active lease verification and _connections swap to eliminate TOCTOU (SEC-12).
        async with self._auth_lock:
            is_verified_host = False
            host_epoch: int | None = None
            session_jti: str | None = None

            if auth_msg.session_token is not None and decoded_token is not None:
                try:
                    verified = await self._session_store.verify_active_host_claims(
                        auth_msg.session_token,
                        verified=decoded_token,
                    )
                except (SessionUnauthorizedError, EpochStaleError):
                    self._record_auth_failure(client_ip, revoked_jti=decoded_token.jti)
                    reject_code = WS_CLOSE_AUTH_FAILED
                    reject_reason = "Session token does not own active lease."
                else:
                    is_verified_host = True
                    session_jti = verified.jti
                    host_epoch = verified.epoch

            if reject_code is None:
                session_detail = await self._session_store.get_active_session_detail()
                active_locked = bool(session_detail["is_locked"])
                active_host_id = session_detail["host_id"]
                current_epoch = int(session_detail["host_epoch"])
                existing = self._connections.get(auth_msg.host_id)

                if is_verified_host:
                    resolved_epoch = host_epoch if host_epoch is not None else current_epoch
                    # Reject stale auth if lease rolled over between verify and registration.
                    if (
                        not active_locked
                        or active_host_id != auth_msg.host_id
                        or resolved_epoch != current_epoch
                        or session_jti is None
                        or (
                            existing is not None
                            and existing.is_host
                            and existing.host_epoch is not None
                            and existing.host_epoch > resolved_epoch
                        )
                    ):
                        self._record_auth_failure(client_ip, revoked_jti=session_jti)
                        reject_code = WS_CLOSE_AUTH_FAILED
                        reject_reason = "Session token epoch is stale."
                    else:
                        host_epoch = resolved_epoch
                else:
                    # Amendment #6 anti-eviction: never allow an unprivileged Participant claiming
                    # an occupied or currently leased host_id to evict or hijack the socket.
                    if existing is not None:
                        self._record_auth_failure(client_ip)
                        self._duplicate_host_limiter.allow(
                            f"dup_host:{normalize_rate_limit_ip(client_ip)}"
                        )
                        reject_code = WS_CLOSE_DUPLICATE_HOST
                        reject_reason = (
                            "Duplicate host_id rejected without active session ownership."
                        )
                    elif active_locked and active_host_id == auth_msg.host_id:
                        self._record_auth_failure(client_ip)
                        self._duplicate_host_limiter.allow(
                            f"dup_host:{normalize_rate_limit_ip(client_ip)}"
                        )
                        reject_code = WS_CLOSE_DUPLICATE_HOST
                        reject_reason = "Active host_id requires valid session_token."

                norm_client_ip = normalize_rate_limit_ip(client_ip)
                if reject_code is None:
                    # SEC-03 / SRV-08: Per-IP (/64-normalized) post-auth cap
                    # (do not penalize verified Host self-replace).
                    replacing_same_ip = (
                        existing is not None
                        and existing.postauth_counted
                        and normalize_rate_limit_ip(existing.client_ip) == norm_client_ip
                    )
                    current_postauth = self._postauth_by_ip.get(norm_client_ip, 0) - (
                        1 if replacing_same_ip else 0
                    )
                    if current_postauth >= self._max_postauth_per_ip:
                        reject_code = WS_CLOSE_TRY_AGAIN_LATER
                        reject_reason = "Too many authenticated connections from IP."

                if reject_code is None:
                    # Cancel any pending disconnect debounce timer once the legitimate Host returns.
                    pending_timer = self._disconnect_timers.pop(auth_msg.host_id, None)
                    if pending_timer is not None and not pending_timer.done():
                        pending_timer.cancel()

                    # Verified active Host may seamlessly replace its own prior socket without
                    # triggering host-dead failover or aborting in-flight handoff/console state.
                    if existing is not None:
                        existing.replaced = True
                        self._connections.pop(auth_msg.host_id, None)
                        self._schedule_close(
                            existing,
                            code=WS_CLOSE_REPLACED,
                            reason="Replaced by authenticated host reconnect.",
                        )

                    if is_verified_host:
                        # Ensure at most one is_host=True socket exists across the hub.
                        for other_id, other_conn in list(self._connections.items()):
                            if other_id != auth_msg.host_id and other_conn.is_host:
                                other_conn.is_host = False
                                other_conn.host_epoch = None
                                other_conn.session_jti = None
                                other_conn.suspect = False

                    now = self._clock()
                    conn = _PeerConnection(
                        host_id=auth_msg.host_id,
                        client_ip=client_ip,
                        websocket=websocket,
                        is_host=is_verified_host,
                        host_epoch=host_epoch if is_verified_host else None,
                        session_jti=session_jti if is_verified_host else None,
                        last_pong_at=now,
                        queue=asyncio.Queue(maxsize=self._outbound_queue_size),
                        auth_role=auth_principal.role,
                        postauth_counted=True,
                    )
                    self._connections[conn.host_id] = conn
                    self._postauth_by_ip[norm_client_ip] = (
                        self._postauth_by_ip.get(norm_client_ip, 0) + 1
                    )
                    can_host = auth_principal.role == "host"
                    self._election.register_peer(
                        conn.host_id,
                        opt_in_host=auth_msg.opt_in_host if can_host else False,
                        java_ready=auth_msg.java_ready if can_host else False,
                        standby_mode=(
                            (auth_msg.standby_mode if auth_msg.standby_mode is not None else "off")
                            if can_host
                            else "off"
                        ),
                    )

        if reject_code is not None or conn is None:
            await _safe_close(
                websocket,
                code=reject_code if reject_code is not None else WS_CLOSE_AUTH_FAILED,
                reason=reject_reason or "Authentication failed.",
            )
            return None

        head_rev = self._get_head_rev()
        self._enqueue(
            conn,
            {
                "type": "auth_ok",
                "host_id": conn.host_id,
                "role": "host" if conn.is_host else "participant",
                "epoch": current_epoch,
                "head_rev": head_rev,
                "heartbeat_interval": self._ping_interval_seconds,
                "suspect_seconds": self._suspect_seconds,
                "dead_seconds": self._dead_seconds,
            },
        )
        self._publish_ranking(active_host_id if active_locked else None, head_rev)
        return conn

    async def _writer_loop(self, conn: _PeerConnection) -> None:
        try:
            while not conn.closing:
                payload = await conn.queue.get()
                encoded = json.dumps(payload, separators=(",", ":"))
                await asyncio.wait_for(
                    conn.websocket.send_text(encoded),
                    timeout=WS_SEND_TIMEOUT_SECONDS,
                )
        except (asyncio.CancelledError, WebSocketDisconnect, TimeoutError):
            pass
        except Exception:
            logger.debug("WebSocket writer error for %r; closing socket.", conn.host_id)
        finally:
            if not conn.closing:
                self._schedule_close(conn, code=1011, reason="Outbound send failed.")

    async def _reader_loop(self, conn: _PeerConnection) -> None:
        while not conn.closing:
            message = await conn.websocket.receive()
            msg_type = message.get("type")
            if msg_type == "websocket.disconnect":
                break

            now = self._clock()
            if not _check_sliding_window(
                conn.inbound_timestamps,
                now=now,
                limit=self._inbound_rate_limit,
                window_seconds=self._inbound_rate_window_seconds,
            ):
                logger.warning(
                    "Closing WebSocket peer %r: inbound rate limit exceeded.", conn.host_id
                )
                await _safe_close(
                    conn.websocket,
                    code=WS_CLOSE_RATE_LIMITED,
                    reason="Inbound message rate limit exceeded.",
                )
                conn.closing = True
                break

            raw_text = message.get("text")
            if not isinstance(raw_text, str):
                raw_bytes = message.get("bytes")
                if (
                    isinstance(raw_bytes, (bytes, bytearray))
                    and len(raw_bytes) > self._max_frame_bytes
                ):
                    await _safe_close(
                        conn.websocket,
                        code=WS_CLOSE_MESSAGE_TOO_BIG,
                        reason="Frame exceeds 64 KiB limit.",
                    )
                    conn.closing = True
                    break
                self._enqueue(
                    conn,
                    {"type": "error", "code": "INVALID_FRAME", "detail": "Text JSON required."},
                )
                continue

            # SEC-03: Check char length strictly BEFORE .encode("utf-8").
            if len(raw_text) > self._max_frame_bytes:
                await _safe_close(
                    conn.websocket,
                    code=WS_CLOSE_MESSAGE_TOO_BIG,
                    reason="Frame exceeds 64 KiB limit.",
                )
                conn.closing = True
                break

            try:
                byte_len = len(raw_text.encode("utf-8"))
            except UnicodeEncodeError:
                self._enqueue(
                    conn,
                    {"type": "error", "code": "INVALID_UTF8", "detail": "Invalid UTF-8 payload."},
                )
                continue

            if byte_len > self._max_frame_bytes:
                await _safe_close(
                    conn.websocket,
                    code=WS_CLOSE_MESSAGE_TOO_BIG,
                    reason="Frame exceeds 64 KiB limit.",
                )
                conn.closing = True
                break

            try:
                data = _parse_strict_json_object(raw_text)
            except ValueError:
                self._enqueue(
                    conn,
                    {"type": "error", "code": "INVALID_JSON", "detail": "Malformed JSON frame."},
                )
                continue

            await self._dispatch_frame(conn, data, now)

    async def _handle_reauth(self, conn: _PeerConnection, msg: WsReauthMessage) -> None:
        """Upgrade an existing authenticated peer socket to active Host upon JWT proof."""
        if self._auth_failure_limiter is not None:
            ip_allowed, _ = self._auth_failure_limiter.check(
                f"auth_failure:{normalize_rate_limit_ip(conn.client_ip)}"
            )
            if not ip_allowed:
                conn.closing = True
                await _safe_close(
                    conn.websocket,
                    code=WS_CLOSE_AUTH_FAILED,
                    reason="Too many authentication failures.",
                )
                return

        try:
            decoded = self._session_store.decode_token(msg.session_token)
        except SessionUnauthorizedError:
            self._record_auth_failure(conn.client_ip)
            conn.closing = True
            await _safe_close(
                conn.websocket,
                code=WS_CLOSE_AUTH_FAILED,
                reason="Invalid session token.",
            )
            return

        if self._is_jti_rate_limited(decoded.jti):
            conn.closing = True
            await _safe_close(
                conn.websocket,
                code=WS_CLOSE_AUTH_FAILED,
                reason="Session token is rate limited.",
            )
            return

        if not hmac.compare_digest(
            decoded.subject.encode("utf-8"),
            conn.host_id.encode("utf-8"),
        ):
            self._record_auth_failure(conn.client_ip, revoked_jti=decoded.jti)
            conn.closing = True
            await _safe_close(
                conn.websocket,
                code=WS_CLOSE_AUTH_FAILED,
                reason="Session token subject does not match host_id.",
            )
            return

        reject_reason: str | None = None
        resolved_epoch = 0

        async with self._auth_lock:
            try:
                verified = await self._session_store.verify_active_host_claims(
                    msg.session_token,
                    verified=decoded,
                )
            except (SessionUnauthorizedError, EpochStaleError):
                self._record_auth_failure(conn.client_ip, revoked_jti=decoded.jti)
                reject_reason = "Session token does not own active lease."
            else:
                session_detail = await self._session_store.get_active_session_detail()
                active_locked = bool(session_detail["is_locked"])
                active_host_id = session_detail["host_id"]
                current_epoch = int(session_detail["host_epoch"])
                candidate_epoch = (
                    verified.epoch if verified.epoch is not None else current_epoch
                )
                if (
                    conn.closing
                    or self._connections.get(conn.host_id) is not conn
                    or not active_locked
                    or active_host_id != conn.host_id
                    or candidate_epoch != current_epoch
                ):
                    self._record_auth_failure(conn.client_ip, revoked_jti=decoded.jti)
                    reject_reason = "Session token epoch is stale."
                else:
                    for other_conn in list(self._connections.values()):
                        if other_conn is not conn and other_conn.is_host:
                            other_conn.is_host = False
                            other_conn.host_epoch = None
                            other_conn.session_jti = None
                            other_conn.suspect = False
                    conn.is_host = True
                    conn.host_epoch = candidate_epoch
                    conn.session_jti = verified.jti
                    conn.suspect = False
                    resolved_epoch = candidate_epoch
                    pending_timer = self._disconnect_timers.pop(conn.host_id, None)
                    if pending_timer is not None and not pending_timer.done():
                        pending_timer.cancel()

        if reject_reason is not None:
            conn.closing = True
            await _safe_close(
                conn.websocket,
                code=WS_CLOSE_AUTH_FAILED,
                reason=reject_reason,
            )
            return

        self._enqueue(conn, {"type": "reauth_ok", "epoch": resolved_epoch})

    async def _dispatch_frame(
        self,
        conn: _PeerConnection,
        data: dict[str, Any],
        now: float,
    ) -> None:
        frame_type = data.get("type")
        if frame_type == "reauth":
            try:
                reauth_msg = WsReauthMessage.model_validate(data)
            except (ValidationError, ValueError):
                self._record_auth_failure(conn.client_ip)
                conn.closing = True
                await _safe_close(
                    conn.websocket,
                    code=WS_CLOSE_AUTH_FAILED,
                    reason="Malformed reauth payload.",
                )
                return
            await self._handle_reauth(conn, reauth_msg)
            return

        try:
            if frame_type == "pong":
                pong = WsPongMessage.model_validate(data)
                self._handle_pong(conn, pong, now)
            elif frame_type == "metrics":
                metrics_msg = WsMetricsMessage.model_validate(data)
                effective_metrics = (
                    metrics_msg.metrics
                    if conn.auth_role == "host"
                    else metrics_msg.metrics.model_copy(
                        update={"opt_in_host": False, "standby_mode": "off"}
                    )
                )
                self._election.update_peer_metrics(
                    conn.host_id,
                    effective_metrics,
                    standby_mode=effective_metrics.standby_mode,
                )
                if (
                    conn.last_metrics_publish_at is None
                    or (now - conn.last_metrics_publish_at) >= self._metrics_rank_throttle_seconds
                ):
                    conn.last_metrics_publish_at = now
                    status = await self._session_store.status()
                    self._publish_ranking(
                        status.host_id if status.is_locked else None,
                        self._get_head_rev(),
                    )
            elif frame_type == "console_log":
                log_msg = WsConsoleLogMessage.model_validate(data)
                await self._handle_console_log(conn, log_msg, now)
            elif frame_type == "console_result":
                res_msg = WsConsoleResultMessage.model_validate(data)
                self._handle_console_result(conn, res_msg)
            elif frame_type == "handoff_ack":
                ack_msg = WsHandoffAckMessage.model_validate(data)
                self._handle_handoff_ack(conn, ack_msg)
            else:
                self._enqueue(
                    conn,
                    {"type": "error", "code": "UNKNOWN_TYPE", "detail": "Unsupported frame type."},
                )
        except (ValidationError, ValueError):
            self._enqueue(
                conn,
                {"type": "error", "code": "INVALID_FRAME", "detail": "Frame validation failed."},
            )

    def _handle_pong(self, conn: _PeerConnection, pong: WsPongMessage, now: float) -> None:
        sent_ts = conn.pending_pings.pop(pong.seq, None)
        if sent_ts is None:
            # SEC-24: Ignore unsolicited or replayed pong frames; do not refresh liveness.
            return
        rtt_ms = max(0.0, (now - sent_ts) * 1000.0)
        self._election.record_rtt(conn.host_id, rtt_ms)
        # Intentionally ignore client-reported pong.last_synced_rev (anti-spoofing).
        conn.last_pong_at = now
        conn.suspect = False

    async def _handle_console_log(
        self,
        conn: _PeerConnection,
        msg: WsConsoleLogMessage,
        now: float,
    ) -> None:
        if not conn.is_host:
            return
        detail = await self._session_store.get_active_session_detail()
        if (
            not detail["is_locked"]
            or detail["host_id"] != conn.host_id
            or conn.host_epoch != detail["host_epoch"]
        ):
            return
        if not _check_sliding_window(
            conn.console_log_timestamps,
            now=now,
            limit=self._console_log_rate_limit,
            window_seconds=1.0,
        ):
            return
        clean_line = sanitize_terminal_text(msg.line, allow_newlines=False)[
            :WS_CONSOLE_LOG_MAX_CHARS
        ]
        # Console logs are strictly isolated to the admin SSE channel.
        self._publish(
            "console_line",
            {
                "host_id": conn.host_id,
                "epoch": conn.host_epoch,
                "stream": msg.stream,
                "line": clean_line,
                "ts": _utc_iso(),
            },
            channel="admin",
        )

    def _handle_console_result(self, conn: _PeerConnection, msg: WsConsoleResultMessage) -> None:
        if not conn.is_host:
            return
        pending = self._pending_console.get(msg.req_id)
        if pending is None:
            return
        expected_host, expected_epoch, future = pending
        if conn.host_id != expected_host or conn.host_epoch != expected_epoch:
            return
        self._pending_console.pop(msg.req_id, None)
        if not future.done():
            future.set_result(msg)

    def _handle_handoff_ack(self, conn: _PeerConnection, msg: WsHandoffAckMessage) -> None:
        pending = self._pending_handoff_ack
        if pending is None:
            return
        if conn.host_id != pending.expected_host_id or msg.phase != pending.expected_phase:
            return
        if pending.require_host_epoch is not None and (
            not conn.is_host or conn.host_epoch != pending.require_host_epoch
        ):
            return
        if not pending.future.done():
            pending.future.set_result(msg)

    def _fail_pending_futures_for_peer(self, host_id: str, *, reason: str) -> None:
        """Fail all pending console commands and handoff acks awaiting ``host_id``."""
        for req_id, (pending_host, _, future) in list(self._pending_console.items()):
            if pending_host == host_id:
                self._pending_console.pop(req_id, None)
                if not future.done():
                    future.set_exception(ConsoleNoActiveHostError(reason))

        pending_ack = self._pending_handoff_ack
        if (
            pending_ack is not None
            and pending_ack.expected_host_id == host_id
            and not pending_ack.future.done()
        ):
            pending_ack.future.set_result(
                WsHandoffAckMessage(
                    phase=pending_ack.expected_phase,
                    ok=False,
                    error=f"Peer {host_id} disconnected during {pending_ack.expected_phase}.",
                )
            )

    async def _cleanup_connection(self, conn: _PeerConnection) -> None:
        conn.closing = True
        if conn.writer_task is not None and not conn.writer_task.done():
            conn.writer_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await conn.writer_task

        if self._connections.get(conn.host_id) is conn:
            self._connections.pop(conn.host_id, None)

        if conn.postauth_counted:
            conn.postauth_counted = False
            self._decrement_postauth(conn.client_ip)

        if conn.replaced:
            return

        self._election.remove_peer(conn.host_id)
        self._fail_pending_futures_for_peer(
            conn.host_id,
            reason="Active host disconnected before reply.",
        )

        if conn.is_host and conn.host_epoch is not None:
            self._schedule_disconnect_debounce(conn.host_id, conn.host_epoch)

    def _schedule_disconnect_debounce(self, host_id: str, epoch: int) -> None:
        existing = self._disconnect_timers.pop(host_id, None)
        if existing is not None and not existing.done():
            existing.cancel()

        async def _debounced() -> None:
            try:
                if self._disconnect_debounce_seconds > 0:
                    await asyncio.sleep(self._disconnect_debounce_seconds)
                if host_id in self._connections:
                    return
                await self._handle_host_dead(host_id, epoch, reason="ws_disconnect")
            except asyncio.CancelledError:
                pass
            finally:
                if self._disconnect_timers.get(host_id) is asyncio.current_task():
                    self._disconnect_timers.pop(host_id, None)

        self._disconnect_timers[host_id] = asyncio.create_task(
            _debounced(),
            name=f"peerhost-ws-debounce-{host_id}",
        )

    async def run_heartbeat_tick(self) -> None:
        """Send periodic pings to all peers and evaluate suspect/dead host thresholds."""
        now = self._clock()
        detail = await self._session_store.get_active_session_detail()
        active_locked = bool(detail["is_locked"])
        active_host_id = detail["host_id"] if active_locked else None
        current_epoch = int(detail["host_epoch"])
        head_rev = self._get_head_rev()
        prune_cutoff = now - max(self._dead_seconds * 2.0, 10.0)

        dead_hosts: list[tuple[str, int, _PeerConnection]] = []
        stale_peers: list[_PeerConnection] = []

        for conn in list(self._connections.values()):
            if conn.closing:
                continue

            elapsed = now - conn.last_pong_at
            # SEC-12: Require exact epoch equality to identify the live active Host socket.
            is_active_host = (
                conn.is_host
                and active_host_id is not None
                and conn.host_id == active_host_id
                and conn.host_epoch == current_epoch
            )

            if is_active_host and elapsed >= self._dead_seconds:
                dead_hosts.append((conn.host_id, current_epoch, conn))
                continue

            if not is_active_host and elapsed >= self._dead_seconds:
                stale_peers.append(conn)
                continue

            if is_active_host and elapsed >= self._suspect_seconds and not conn.suspect:
                conn.suspect = True
                self.sync_head_world_bytes()
                standby_id = self._election.designated_standby(conn.host_id, head_rev, now=now)
                self._publish(
                    "peer_suspect",
                    {
                        "host_id": conn.host_id,
                        "epoch": current_epoch,
                        "elapsed_seconds": round(elapsed, 3),
                        "standby_host_id": standby_id,
                    },
                    channel="world",
                    priority_peer_id=standby_id,
                )
                if standby_id is not None:
                    self.send_to_peer(
                        standby_id,
                        {
                            "type": "prepare_standby",
                            "host_id": conn.host_id,
                            "epoch": current_epoch,
                            "target_rev": head_rev,
                            "reason": "host_suspect",
                        },
                    )

            # Prune expired unanswered pings so pending_pings stays small.
            expired_seqs = [seq for seq, ts in conn.pending_pings.items() if ts <= prune_cutoff]
            for seq in expired_seqs:
                conn.pending_pings.pop(seq, None)

            # SEC-24: Unpredictable 53-bit ping sequence to prevent RTT spoofing.
            seq = secrets.randbits(53)
            while seq in conn.pending_pings:
                seq = secrets.randbits(53)
            conn.ping_seq = seq
            conn.pending_pings[seq] = now
            self._enqueue(
                conn,
                {
                    "type": "ping",
                    "seq": seq,
                    "ping_ts": now,
                    "ts_ms": int(now * 1000),
                    "epoch": current_epoch,
                    "head_rev": head_rev,
                },
            )

        for peer_conn in stale_peers:
            self._schedule_close(peer_conn, code=1001, reason="Heartbeat timeout.")

        for host_id, host_epoch, host_conn in dead_hosts:
            # Mark replaced so reader cleanup does not schedule a redundant debounce timer,
            # while still failing pending console/handoff futures immediately (SEC-30).
            host_conn.replaced = True
            self._connections.pop(host_id, None)
            self._election.remove_peer(host_id)
            self._fail_pending_futures_for_peer(
                host_id,
                reason="Active host heartbeat timed out before reply.",
            )
            self._schedule_close(host_conn, code=1001, reason="Host heartbeat timeout.")
            await self._handle_host_dead(host_id, host_epoch, reason="ws_timeout")

    async def _handle_host_dead(
        self,
        host_id: str,
        epoch: int,
        *,
        reason: str = "ws_timeout",
    ) -> bool:
        """Execute serialized dead-host failover moving players to Limbo and promoting ``#2``."""
        async with self._handoff_lock, self._failover_lock:
            detail = await self._session_store.get_active_session_detail()
            if (
                not detail["is_locked"]
                or detail["host_id"] != host_id
                or int(detail["host_epoch"]) != epoch
            ):
                return False

            try:
                with anyio.fail_after(WS_DEAD_HOST_LIMBO_MOVE_TIMEOUT_SECONDS):
                    await self._proxy.move_all_to_server(self._limbo_server)
            except (ProxyError, TimeoutError) as exc:
                logger.warning(
                    "Proxy move_all_to_server(%r) failed during failover: %r",
                    self._limbo_server,
                    exc,
                )

            await self.release_host_slot(host_id, epoch)

            # SEC-15: Conditional release guards against dropping a newly claimed lease.
            recheck = await self._session_store.get_active_session_detail()
            if (
                not recheck["is_locked"]
                or recheck["host_id"] != host_id
                or int(recheck["host_epoch"]) != epoch
            ):
                return False

            head_rev = self._get_head_rev()
            now = self._clock()
            promoted_id = self._pick_connected_candidate(
                exclude_host_id=host_id, head_rev=head_rev, now=now
            )

            released, released_epoch = await self._session_store.force_release_checked(
                reason,
                expected_epoch=epoch,
                expected_host_id=host_id,
                reserve_for_host_id=promoted_id,
                reserve_ttl_seconds=self._promote_timeout_seconds + 10.0,
            )
            if not released or released_epoch != epoch:
                return False

            self.demote_host(host_id, expected_epoch=epoch)
            self._election.record_cooldown(host_id, self._failover_cooldown_seconds, now=now)

            if promoted_id is not None:
                next_epoch_hint = released_epoch + 1
                promote_payload: dict[str, Any] = {
                    "type": "promote",
                    "reason": "failover",
                    "previous_host_id": host_id,
                    "previous_epoch": released_epoch,
                    "expected_epoch": next_epoch_hint,
                    "target_rev": head_rev,
                }
                slot_hint = self._peek_slot_hint(promoted_id, next_epoch_hint)
                if slot_hint is not None:
                    promote_payload["slot_name"], promote_payload["slot_port"] = slot_hint
                self.send_to_peer(promoted_id, promote_payload)

            self._publish(
                "session_expired",
                {
                    "host_id": host_id,
                    "epoch": released_epoch,
                    "reason": reason,
                    "promoted_host_id": promoted_id,
                    "target_rev": head_rev,
                },
                channel="world",
                priority_peer_id=promoted_id,
            )
            self._publish_ranking(None, head_rev)
            return True

    def _peek_slot_hint(self, host_id: str, epoch: int) -> tuple[str, int] | None:
        """Return ``(slot_name, port)`` for ``(host_id, epoch)`` without reserving a slot."""
        try:
            slot_name = format_slot_name(host_id, epoch)
        except ValueError:
            return None
        existing = self._slot_allocator.get(slot_name)
        if existing is not None:
            return existing.slot_name, existing.port
        pool_size = self._slot_allocator.pool_size
        base_port = self._slot_allocator.base_port
        preferred_offset = epoch % pool_size
        for step in range(pool_size):
            port = base_port + ((preferred_offset + step) % pool_size)
            if self._slot_allocator.get_by_port(port) is None:
                return slot_name, port
        return None

    def _pick_connected_candidate(
        self,
        *,
        exclude_host_id: str | None,
        head_rev: int,
        now: float,
    ) -> str | None:
        self.sync_head_world_bytes()
        for entry in self._election.rank(exclude_host_id, head_rev, now=now):
            if not entry.eligible or entry.role == "active":
                continue
            if entry.host_id != exclude_host_id and entry.host_id in self._connections:
                return entry.host_id
        return None

    def _set_handoff_phase(
        self,
        phase: HandoffPhase,
        *,
        source_host_id: str | None = None,
        target_host_id: str | None = None,
        source_epoch: int | None = None,
        target_epoch: int | None = None,
        target_rev: int | None = None,
        reason: str | None = None,
        error: str | None = None,
        reset_started: bool = False,
        clear_optional: bool = False,
    ) -> HandoffStateResponse:
        now_iso = _utc_iso()
        prev = self._handoff_state
        state = HandoffStateResponse(
            phase=phase,
            source_host_id=source_host_id if source_host_id is not None else prev.source_host_id,
            target_host_id=target_host_id if target_host_id is not None else prev.target_host_id,
            source_epoch=source_epoch if source_epoch is not None else prev.source_epoch,
            target_epoch=target_epoch
            if (target_epoch is not None or clear_optional)
            else prev.target_epoch,
            target_rev=target_rev
            if (target_rev is not None or clear_optional)
            else prev.target_rev,
            reason=reason if reason is not None else prev.reason,
            error=error if (error is not None or clear_optional) else prev.error,
            started_at=now_iso if reset_started else prev.started_at,
            updated_at=now_iso,
        )
        self._handoff_state = state
        self._publish(
            "handoff_state",
            state.model_dump(),
            channel="world",
            priority_peer_id=state.target_host_id,
        )
        return state

    async def _await_handoff_ack(
        self,
        host_id: str,
        phase: HandoffPhase,
        timeout: float,
        *,
        require_host_epoch: int | None = None,
    ) -> WsHandoffAckMessage:
        loop = asyncio.get_running_loop()
        future: asyncio.Future[WsHandoffAckMessage] = loop.create_future()
        pending = _PendingHandoffAck(
            expected_host_id=host_id,
            expected_phase=phase,
            future=future,
            require_host_epoch=require_host_epoch,
        )
        self._pending_handoff_ack = pending
        try:
            return await asyncio.wait_for(future, timeout=timeout)
        finally:
            if self._pending_handoff_ack is pending:
                self._pending_handoff_ack = None

    def cancel_handoff(self, reason: str = "cancelled") -> bool:
        """Signal an active waiting ``/handoff`` phase to abort cleanly."""
        pending = self._pending_handoff_ack
        if pending is None or pending.future.done():
            return False
        safe_reason = sanitize_terminal_text(reason, allow_newlines=False)[:256] or "cancelled"
        pending.future.set_result(
            WsHandoffAckMessage(phase=pending.expected_phase, ok=False, error=safe_reason)
        )
        return True

    async def _abort_handoff_and_fence(
        self,
        error_msg: str,
        *,
        source_host_id: str,
        target_host_id: str,
        target_slot_name: str | None,
        cooldown_target: bool,
        source_epoch: int | None = None,
        target_epoch: int | None = None,
        release_source_slot: bool = False,
        extra_slots: Sequence[tuple[str, int]] = (),
    ) -> HandoffStateResponse:
        released_slots: set[str] = set()
        if target_slot_name is not None:
            released_slots.add(target_slot_name)
            try:
                await self._proxy.unregister_server(target_slot_name)
            except ProxyError as exc:
                logger.warning(
                    "Proxy unregister_server(%r) failed during handoff abort: %r",
                    target_slot_name,
                    exc,
                )
            self._registered_slots.pop(target_slot_name, None)
            self._slot_allocator.release(target_slot_name)
            self._clear_active_host_slot_if_matches(slot_name=target_slot_name)

        slots_to_release: list[tuple[str, int]] = []
        if release_source_slot and source_epoch is not None:
            slots_to_release.append((source_host_id, source_epoch))
        for slot_host_id, slot_epoch in extra_slots:
            if slot_host_id in (source_host_id, target_host_id):
                slots_to_release.append((slot_host_id, slot_epoch))

        for slot_host_id, slot_epoch in slots_to_release:
            try:
                slot_name = format_slot_name(slot_host_id, slot_epoch)
            except ValueError as exc:
                logger.warning(
                    "Unable to derive slot name for (%r, %d) during handoff abort: %s",
                    slot_host_id,
                    slot_epoch,
                    exc,
                )
                continue
            if slot_name in released_slots:
                continue
            released_slots.add(slot_name)
            await self.release_host_slot(slot_host_id, slot_epoch)

        if cooldown_target:
            self._election.record_cooldown(
                target_host_id,
                self._failover_cooldown_seconds,
                now=self._clock(),
            )

        # CR-S-04: Scope slot cleanup, fencing, and demotion strictly to the handoff's
        # source_host_id (at source_epoch) or target_host_id (at target_epoch), or an
        # unlocked session at active_epoch — NEVER an unrelated Host C.
        active_before_fence = await self._session_store.get_active_session_detail()
        active_locked = bool(active_before_fence["is_locked"])
        active_host = (
            active_before_fence["host_id"]
            if isinstance(active_before_fence["host_id"], str)
            else None
        )
        active_epoch = int(active_before_fence["host_epoch"])

        if active_locked and active_host is not None:
            owns_source = (
                active_host == source_host_id
                and source_epoch is not None
                and active_epoch == source_epoch
            )
            owns_target = active_host == target_host_id and (
                target_epoch is None or active_epoch == target_epoch
            )
            if owns_source or owns_target:
                with contextlib.suppress(ValueError):
                    active_slot_name = format_slot_name(active_host, active_epoch)
                    if (
                        active_slot_name not in released_slots
                        and self._slot_allocator.get(active_slot_name) is not None
                    ):
                        released_slots.add(active_slot_name)
                        await self.release_host_slot(active_host, active_epoch)
                fenced_epoch = await self._session_store.force_release_and_bump_epoch(
                    "handoff_abort",
                    expected_epoch=active_epoch,
                    expected_host_id=active_host,
                )
                self.demote_host(active_host, expected_epoch=active_epoch)
                if source_epoch is not None:
                    self.demote_host(source_host_id, expected_epoch=source_epoch)
            else:
                # Unrelated Host C owns the active lock: leave its slot, lease, and socket intact.
                fenced_epoch = active_epoch
                if source_epoch is not None:
                    self.demote_host(source_host_id, expected_epoch=source_epoch)
                if target_epoch is not None:
                    self.demote_host(target_host_id, expected_epoch=target_epoch)
        else:
            # Session is unlocked: bump epoch conditionally at active_epoch to fence late Host B
            # (safe no-op if another host concurrently claimed active_epoch + 1).
            fenced_epoch = await self._session_store.force_release_and_bump_epoch(
                "handoff_abort",
                expected_epoch=active_epoch,
            )
            if source_epoch is not None:
                self.demote_host(source_host_id, expected_epoch=source_epoch)
            if target_epoch is not None:
                self.demote_host(target_host_id, expected_epoch=target_epoch)

        abort_payload = {
            "type": "handoff_abort",
            "reason": error_msg,
            "current_epoch": fenced_epoch,
            "source_host_id": source_host_id,
            "target_host_id": target_host_id,
        }
        self.send_to_peer(source_host_id, abort_payload)
        self.send_to_peer(target_host_id, abort_payload)

        return self._set_handoff_phase(
            "ABORT",
            target_epoch=fenced_epoch,
            error=error_msg,
        )

    async def initiate_handoff(
        self,
        *,
        target_host_id: str | None = None,
        reason: str = "",
        expected_epoch: int | None = None,
        caller_is_admin: bool = False,
        caller_token: str | None = None,
        caller_verified: VerifiedToken | None = None,
        require_target_claim: bool = True,
    ) -> HandoffStateResponse:
        """Run a serialized zero-data-loss ``/handoff`` FSM (active Host or Admin only).

        Phases: ``IDLE -> DRAINING -> FLUSHING -> PROMOTING -> TRANSFERRING -> COMPLETE``
        (or ``ABORT`` with atomic :meth:`SessionStore.force_release_and_bump_epoch`).

        During ``PROMOTING``, when ``require_target_claim=True`` (default), the target
        Host must claim the Lease Lock before sending ``handoff_ack(phase="PROMOTING", ok=True)``
        so players are never routed to an unowned backend.
        """
        safe_reason = sanitize_terminal_text(reason, allow_newlines=False).strip()[:256]

        # Authorize strictly before entering FSM serialization.
        if not caller_is_admin:
            if not caller_token:
                raise HandoffUnauthorizedError(
                    "Only the active Host or VPS Admin may initiate a handoff."
                )
            try:
                await self._session_store.verify_active_host_claims(
                    caller_token,
                    expected_epoch=expected_epoch,
                    verified=caller_verified,
                )
            except SessionUnauthorizedError as exc:
                raise HandoffUnauthorizedError(
                    "Only the active Host or VPS Admin may initiate a handoff."
                ) from exc
        elif expected_epoch is not None:
            current_epoch = await self._session_store.get_epoch()
            if expected_epoch != current_epoch:
                raise EpochStaleError(expected_epoch, current_epoch)

        if self._handoff_lock.locked():
            raise HandoffInProgressError("HANDOFF_IN_PROGRESS: A handoff is already active.")

        async with self._handoff_lock:
            detail = await self._session_store.get_active_session_detail()
            if not detail["is_locked"] or not isinstance(detail["host_id"], str):
                raise HandoffConflictError("No active Host session to hand off.")

            source_host_id: str = detail["host_id"]
            source_epoch = int(detail["host_epoch"])
            if expected_epoch is not None and expected_epoch != source_epoch:
                raise EpochStaleError(expected_epoch, source_epoch)

            # SEC-01: Require verified active Host socket at matching epoch at handoff entry.
            source_conn = self._connections.get(source_host_id)
            if (
                source_conn is None
                or source_conn.closing
                or not source_conn.is_host
                or source_conn.host_epoch != source_epoch
            ):
                raise HandoffConflictError(
                    f"Active Host {source_host_id!r} is not connected on control WebSocket."
                )

            head_rev = self._get_head_rev()
            if target_host_id is not None:
                resolved_target = validate_safe_identifier(target_host_id, name="target_host_id")
                if resolved_target == source_host_id:
                    raise HandoffConflictError("Target host cannot be the active Host.")
                if resolved_target not in self._connections:
                    raise HandoffConflictError(
                        f"Target host {resolved_target!r} is not connected on control WebSocket."
                    )
                if self._connections[resolved_target].auth_role != "host":
                    raise HandoffConflictError(
                        f"Target peer {resolved_target!r} does not have 'host' privileges."
                    )
                # SEC-30: Refuse explicit handoff to a peer with opt_in_host=False.
                self.sync_head_world_bytes()
                ranked_entries = self._election.rank(
                    source_host_id, head_rev, now=self._clock()
                )
                target_entry = next(
                    (item for item in ranked_entries if item.host_id == resolved_target),
                    None,
                )
                if target_entry is not None and target_entry.ineligible_reason == "opt_out":
                    raise HandoffConflictError(
                        f"Target host {resolved_target!r} has opted out of hosting."
                    )
            else:
                picked = self._pick_connected_candidate(
                    exclude_host_id=source_host_id,
                    head_rev=head_rev,
                    now=self._clock(),
                )
                if picked is None:
                    raise HandoffConflictError(
                        "No eligible connected Standby peer is available for handoff."
                    )
                resolved_target = picked

            # Phase 1: DRAINING
            self._set_handoff_phase(
                "DRAINING",
                source_host_id=source_host_id,
                target_host_id=resolved_target,
                source_epoch=source_epoch,
                target_epoch=None,
                target_rev=None,
                reason=safe_reason,
                error=None,
                reset_started=True,
                clear_optional=True,
            )
            try:
                await self._proxy.move_all_to_server(self._limbo_server)
            except ProxyError as exc:
                logger.warning("Proxy drain to limbo failed during handoff: %r", exc)

            if not self.send_to_peer(
                source_host_id,
                {
                    "type": "handoff_drain",
                    "target_host_id": resolved_target,
                    "epoch": source_epoch,
                    "reason": safe_reason,
                },
            ):
                return await self._abort_handoff_and_fence(
                    "Failed to dispatch handoff_drain to source Host.",
                    source_host_id=source_host_id,
                    target_host_id=resolved_target,
                    target_slot_name=None,
                    cooldown_target=False,
                    source_epoch=source_epoch,
                    release_source_slot=True,
                )

            try:
                drain_ack = await self._await_handoff_ack(
                    source_host_id,
                    "DRAINING",
                    self._drain_timeout_seconds,
                    require_host_epoch=source_epoch,
                )
            except TimeoutError:
                return await self._abort_handoff_and_fence(
                    "Timed out waiting for source Host DRAINING ack.",
                    source_host_id=source_host_id,
                    target_host_id=resolved_target,
                    target_slot_name=None,
                    cooldown_target=False,
                    source_epoch=source_epoch,
                    release_source_slot=True,
                )
            if not drain_ack.ok:
                return await self._abort_handoff_and_fence(
                    sanitize_terminal_text(drain_ack.error or "Source Host rejected DRAINING.")[
                        :256
                    ],
                    source_host_id=source_host_id,
                    target_host_id=resolved_target,
                    target_slot_name=None,
                    cooldown_target=False,
                    source_epoch=source_epoch,
                    release_source_slot=True,
                )

            # Phase 2: FLUSHING
            self._set_handoff_phase("FLUSHING")
            if not self.send_to_peer(
                source_host_id,
                {
                    "type": "handoff_flush",
                    "target_host_id": resolved_target,
                    "epoch": source_epoch,
                },
            ):
                return await self._abort_handoff_and_fence(
                    "Failed to dispatch handoff_flush to source Host.",
                    source_host_id=source_host_id,
                    target_host_id=resolved_target,
                    target_slot_name=None,
                    cooldown_target=False,
                    source_epoch=source_epoch,
                    release_source_slot=True,
                )

            try:
                flush_ack = await self._await_handoff_ack(
                    source_host_id,
                    "FLUSHING",
                    self._flush_timeout_seconds,
                    require_host_epoch=source_epoch,
                )
            except TimeoutError:
                return await self._abort_handoff_and_fence(
                    "Timed out waiting for source Host FLUSHING ack.",
                    source_host_id=source_host_id,
                    target_host_id=resolved_target,
                    target_slot_name=None,
                    cooldown_target=False,
                    source_epoch=source_epoch,
                    release_source_slot=True,
                )
            if not flush_ack.ok:
                return await self._abort_handoff_and_fence(
                    sanitize_terminal_text(flush_ack.error or "Source Host failed FLUSHING.")[:256],
                    source_host_id=source_host_id,
                    target_host_id=resolved_target,
                    target_slot_name=None,
                    cooldown_target=False,
                    source_epoch=source_epoch,
                    release_source_slot=True,
                )

            # SEC-01: Derive target_rev strictly from server head_rev, never client flush_ack.rev.
            target_rev = self._get_head_rev()

            # Demote source Host BEFORE promoting target Host (prevents dual-active Hosts) and
            # atomically reserve the unlocked window for resolved_target (F-01 / F-16 / CR-S-04).
            await self.release_host_slot(source_host_id, source_epoch)
            released, released_epoch = await self._session_store.force_release_checked(
                "handoff_flush_complete",
                expected_epoch=source_epoch,
                expected_host_id=source_host_id,
                reserve_for_host_id=resolved_target,
                reserve_ttl_seconds=self._promote_timeout_seconds + 10.0,
            )
            self.demote_host(source_host_id, expected_epoch=source_epoch)
            if not released or released_epoch != source_epoch:
                return await self._abort_handoff_and_fence(
                    f"Source Host lease changed during FLUSHING (expected epoch {source_epoch}, "
                    f"current epoch {released_epoch}).",
                    source_host_id=source_host_id,
                    target_host_id=resolved_target,
                    target_slot_name=None,
                    cooldown_target=False,
                    source_epoch=source_epoch,
                    release_source_slot=False,
                )

            # Phase 3: PROMOTING
            next_epoch_hint = released_epoch + 1
            try:
                target_slot = self._slot_allocator.allocate(resolved_target, next_epoch_hint)
            except (ProxyError, ValueError) as exc:
                return await self._abort_handoff_and_fence(
                    f"Slot allocation failed: {exc}",
                    source_host_id=source_host_id,
                    target_host_id=resolved_target,
                    target_slot_name=None,
                    cooldown_target=False,
                    source_epoch=source_epoch,
                    target_epoch=next_epoch_hint,
                )

            self._set_handoff_phase(
                "PROMOTING",
                target_rev=target_rev,
                target_epoch=next_epoch_hint,
            )
            if not self.send_to_peer(
                resolved_target,
                {
                    "type": "promote",
                    "reason": "handoff",
                    "phase": "PROMOTING",
                    "source_host_id": source_host_id,
                    "target_rev": target_rev,
                    "expected_epoch": next_epoch_hint,
                    "slot_name": target_slot.slot_name,
                    "slot_port": target_slot.port,
                },
            ):
                return await self._abort_handoff_and_fence(
                    "Failed to dispatch promote to target Host.",
                    source_host_id=source_host_id,
                    target_host_id=resolved_target,
                    target_slot_name=target_slot.slot_name,
                    cooldown_target=True,
                    source_epoch=source_epoch,
                    target_epoch=next_epoch_hint,
                )

            try:
                promote_ack = await self._await_handoff_ack(
                    resolved_target,
                    "PROMOTING",
                    self._promote_timeout_seconds,
                )
            except TimeoutError:
                return await self._abort_handoff_and_fence(
                    "Timed out waiting for target Host PROMOTING ack.",
                    source_host_id=source_host_id,
                    target_host_id=resolved_target,
                    target_slot_name=target_slot.slot_name,
                    cooldown_target=True,
                    source_epoch=source_epoch,
                    target_epoch=next_epoch_hint,
                )
            if not promote_ack.ok:
                return await self._abort_handoff_and_fence(
                    sanitize_terminal_text(promote_ack.error or "Target Host failed PROMOTING.")[
                        :256
                    ],
                    source_host_id=source_host_id,
                    target_host_id=resolved_target,
                    target_slot_name=target_slot.slot_name,
                    cooldown_target=True,
                    source_epoch=source_epoch,
                    target_epoch=next_epoch_hint,
                )

            post_detail = await self._session_store.get_active_session_detail()
            post_locked = bool(post_detail["is_locked"])
            post_host = post_detail["host_id"]
            actual_epoch = int(post_detail["host_epoch"])
            if post_locked and post_host != resolved_target:
                return await self._abort_handoff_and_fence(
                    f"Unexpected lease owner {post_host!r} detected during PROMOTING.",
                    source_host_id=source_host_id,
                    target_host_id=resolved_target,
                    target_slot_name=target_slot.slot_name,
                    cooldown_target=False,
                    source_epoch=source_epoch,
                    target_epoch=next_epoch_hint,
                )
            if post_locked and post_host == resolved_target and actual_epoch != next_epoch_hint:
                return await self._abort_handoff_and_fence(
                    f"Target Host claimed unexpected epoch {actual_epoch} "
                    f"(expected {next_epoch_hint}).",
                    source_host_id=source_host_id,
                    target_host_id=resolved_target,
                    target_slot_name=target_slot.slot_name,
                    cooldown_target=False,
                    source_epoch=source_epoch,
                    target_epoch=actual_epoch,
                    extra_slots=((resolved_target, actual_epoch),),
                )
            if require_target_claim and (not post_locked or post_host != resolved_target):
                return await self._abort_handoff_and_fence(
                    "Target Host acknowledged PROMOTING without claiming the session lease.",
                    source_host_id=source_host_id,
                    target_host_id=resolved_target,
                    target_slot_name=target_slot.slot_name,
                    cooldown_target=True,
                    source_epoch=source_epoch,
                    target_epoch=next_epoch_hint,
                )

            if self._registered_slots.get(target_slot.slot_name) != target_slot.address:
                try:
                    await self._proxy.register_server(target_slot.slot_name, target_slot.address)
                except ProxyError as exc:
                    return await self._abort_handoff_and_fence(
                        f"Failed to register target backend slot: {exc}",
                        source_host_id=source_host_id,
                        target_host_id=resolved_target,
                        target_slot_name=target_slot.slot_name,
                        cooldown_target=False,
                        source_epoch=source_epoch,
                        target_epoch=actual_epoch,
                    )
                self._registered_slots[target_slot.slot_name] = target_slot.address
            self._set_active_host_slot(target_slot)

            # Phase 4: TRANSFERRING
            self._set_handoff_phase("TRANSFERRING", target_epoch=actual_epoch)
            try:
                await asyncio.wait_for(
                    self._proxy.move_all_to_server(target_slot.slot_name),
                    timeout=self._transfer_timeout_seconds,
                )
            except (TimeoutError, ProxyError) as exc:
                with contextlib.suppress(ProxyError, TimeoutError):
                    with anyio.fail_after(WS_DEAD_HOST_LIMBO_MOVE_TIMEOUT_SECONDS):
                        await self._proxy.move_all_to_server(self._limbo_server)
                return await self._abort_handoff_and_fence(
                    f"Player transfer to target Host failed: {exc or type(exc).__name__}",
                    source_host_id=source_host_id,
                    target_host_id=resolved_target,
                    target_slot_name=target_slot.slot_name,
                    cooldown_target=False,
                    source_epoch=source_epoch,
                    target_epoch=actual_epoch,
                )

            # Phase 5: COMPLETE (SEC-01 / DRS-02: re-query active session under _auth_lock;
            # abort back to limbo on Phase 4 lease loss or owner/epoch change, and NEVER
            # promote session_jti=None or overwrite concurrent WsReauthMessage / demote_host()).
            phase5_abort_reason: str | None = None
            phase5_extra_slots: tuple[tuple[str, int], ...] = ()
            phase5_target_epoch = actual_epoch
            effective_epoch = actual_epoch
            async with self._auth_lock:
                final_detail = await self._session_store.get_active_session_detail()
                final_locked = bool(final_detail["is_locked"])
                final_host = final_detail["host_id"]
                final_epoch = int(final_detail["host_epoch"])
                if final_locked and final_host != resolved_target:
                    phase5_abort_reason = (
                        f"Unexpected lease owner {final_host!r} detected after player transfer."
                    )
                elif require_target_claim and (not final_locked or final_host != resolved_target):
                    phase5_abort_reason = "Target Host lost session lease during player transfer."
                elif (
                    final_locked
                    and final_host == resolved_target
                    and final_epoch != actual_epoch
                ):
                    phase5_abort_reason = (
                        f"Target Host epoch changed during player transfer "
                        f"({actual_epoch} -> {final_epoch})."
                    )
                    phase5_extra_slots = ((resolved_target, final_epoch),)
                    phase5_target_epoch = final_epoch
                else:
                    effective_epoch = (
                        final_epoch
                        if (final_locked and final_host == resolved_target)
                        else actual_epoch
                    )
                    target_conn = self._connections.get(resolved_target)
                    expected_jti = (
                        target_conn.session_jti
                        if (target_conn is not None and not target_conn.closing)
                        else None
                    )
                    jti_matches = False
                    if (
                        final_locked
                        and final_host == resolved_target
                        and target_conn is not None
                        and not target_conn.closing
                        and expected_jti is not None
                    ):
                        jti_matches = await self._session_store.matches_active_jti(
                            resolved_target,
                            expected_jti,
                            expected_epoch=final_epoch,
                        )
                    current_target_conn = self._connections.get(resolved_target)
                    if (
                        jti_matches
                        and current_target_conn is target_conn
                        and target_conn is not None
                        and not target_conn.closing
                        and target_conn.session_jti == expected_jti
                    ):
                        for other_conn in list(self._connections.values()):
                            if other_conn is not target_conn and other_conn.is_host:
                                other_conn.is_host = False
                                other_conn.host_epoch = None
                                other_conn.session_jti = None
                                other_conn.suspect = False
                        target_conn.is_host = True
                        target_conn.host_epoch = final_epoch
                    elif (
                        current_target_conn is target_conn
                        and target_conn is not None
                        and not target_conn.closing
                    ):
                        target_conn.is_host = False
                        target_conn.host_epoch = None
                        target_conn.session_jti = None

            if phase5_abort_reason is not None:
                try:
                    with anyio.fail_after(WS_DEAD_HOST_LIMBO_MOVE_TIMEOUT_SECONDS):
                        await self._proxy.move_all_to_server(self._limbo_server)
                except (ProxyError, TimeoutError) as exc:
                    logger.warning(
                        "Proxy move_all_to_server(%r) failed during Phase 5 handoff abort: %r",
                        self._limbo_server,
                        exc,
                    )
                return await self._abort_handoff_and_fence(
                    phase5_abort_reason,
                    source_host_id=source_host_id,
                    target_host_id=resolved_target,
                    target_slot_name=target_slot.slot_name,
                    cooldown_target=False,
                    source_epoch=source_epoch,
                    target_epoch=phase5_target_epoch,
                    extra_slots=phase5_extra_slots,
                )

            complete_state = self._set_handoff_phase(
                "COMPLETE",
                target_epoch=effective_epoch,
                target_rev=target_rev,
                error=None,
            )
            complete_payload = {
                "type": "handoff_complete",
                "source_host_id": source_host_id,
                "target_host_id": resolved_target,
                "target_epoch": effective_epoch,
                "target_rev": target_rev,
                "slot_name": target_slot.slot_name,
            }
            self.send_to_peer(source_host_id, complete_payload)
            self.send_to_peer(resolved_target, complete_payload)
            return complete_state

    async def send_console_command(
        self,
        command: str,
        *,
        actor: str = "admin",
        timeout: float = 10.0,
    ) -> str:
        """Relay a validated single-line console command to the active Host socket.

        Verifies active session ownership and exact ``host_epoch`` match, waits up to
        ``timeout`` seconds for :class:`WsConsoleResultMessage`, and caps output to
        64 KiB UTF-8 bytes.
        """
        clean_command = validate_console_command(command, max_bytes=512)
        if timeout <= 0:
            raise ValueError("timeout must be positive.")
        safe_actor = sanitize_terminal_text(actor, allow_newlines=False).strip()[:64] or "admin"

        detail = await self._session_store.get_active_session_detail()
        if not detail["is_locked"] or not isinstance(detail["host_id"], str):
            raise ConsoleNoActiveHostError("No active Host session.")
        host_id: str = detail["host_id"]
        current_epoch = int(detail["host_epoch"])

        conn = self._connections.get(host_id)
        if conn is None or not conn.is_host or conn.closing:
            raise ConsoleNoActiveHostError(
                f"Active Host {host_id!r} is not connected on control WebSocket."
            )
        if conn.host_epoch != current_epoch:
            raise ConsoleNoActiveHostError(
                f"Active Host socket epoch {conn.host_epoch} does not match "
                f"current epoch {current_epoch}."
            )

        req_id = secrets.token_hex(12)
        loop = asyncio.get_running_loop()
        future: asyncio.Future[WsConsoleResultMessage] = loop.create_future()
        self._pending_console[req_id] = (host_id, current_epoch, future)

        if not self._enqueue(
            conn,
            {
                "type": "console_exec",
                "req_id": req_id,
                "command": clean_command,
                "epoch": current_epoch,
                "actor": safe_actor,
            },
        ):
            self._pending_console.pop(req_id, None)
            raise ConsoleNoActiveHostError("Active Host outbound queue is full.")

        try:
            result = await asyncio.wait_for(future, timeout=timeout)
        except TimeoutError as exc:
            raise ConsoleTimeoutError(f"Console command timed out after {timeout:.1f}s.") from exc
        finally:
            self._pending_console.pop(req_id, None)

        if len(result.output.encode("utf-8")) > WS_CONSOLE_OUTPUT_MAX_BYTES:
            raise ConsoleRelayError("Console command output exceeds 64 KiB limit.")
        if not result.ok:
            err_text = sanitize_terminal_text(
                result.error or "Console command failed.",
                allow_newlines=False,
            )[:512]
            raise ConsoleRelayError(err_text)
        return sanitize_terminal_text(result.output, allow_newlines=True)


__all__ = [
    "ConsoleNoActiveHostError",
    "ConsoleRelayError",
    "ConsoleTimeoutError",
    "EventPublisher",
    "HANDOFF_DRAIN_TIMEOUT_SECONDS",
    "HANDOFF_FLUSH_TIMEOUT_SECONDS",
    "HANDOFF_PROMOTE_TIMEOUT_SECONDS",
    "HANDOFF_TRANSFER_TIMEOUT_SECONDS",
    "HandoffConflictError",
    "HandoffError",
    "HandoffInProgressError",
    "HandoffUnauthorizedError",
    "WS_AUTH_TIMEOUT_SECONDS",
    "WS_CLOSE_AUTH_FAILED",
    "WS_CLOSE_DUPLICATE_HOST",
    "WS_CLOSE_MESSAGE_TOO_BIG",
    "WS_CLOSE_POLICY",
    "WS_CLOSE_RATE_LIMITED",
    "WS_CLOSE_REPLACED",
    "WS_CLOSE_SLOW_CONSUMER",
    "WS_CLOSE_TRY_AGAIN_LATER",
    "WS_CONSOLE_LOG_MAX_CHARS",
    "WS_CONSOLE_LOG_RATE_LIMIT",
    "WS_CONSOLE_OUTPUT_MAX_BYTES",
    "WS_DEFAULT_DEAD_SECONDS",
    "WS_DEFAULT_DISCONNECT_DEBOUNCE_SECONDS",
    "WS_DEFAULT_FAILOVER_COOLDOWN_SECONDS",
    "WS_DEFAULT_PING_INTERVAL_SECONDS",
    "WS_DEFAULT_SUSPECT_SECONDS",
    "WS_INBOUND_RATE_LIMIT",
    "WS_INBOUND_RATE_WINDOW_SECONDS",
    "WS_MAX_CONNECTIONS",
    "WS_MAX_FRAME_BYTES",
    "WS_MAX_POSTAUTH_PER_IP",
    "WS_MAX_PREAUTH_PER_IP",
    "WS_OUTBOUND_QUEUE_SIZE",
    "WS_QUERY_SECRET_PARAMS",
    "WsHub",
    "WsHubError",
]
