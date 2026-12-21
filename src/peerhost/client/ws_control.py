"""Phase 2 asynchronous WebSocket control client with asymmetric local Host lease.

Security & correctness guarantees:
- Derives ``ws://`` / ``wss://`` strictly from validated ``server_url`` with **zero**
  query-string secrets, fragments, or embedded credentials.
- Sends **no** ``Origin`` header (``WsHub`` rejects browser origins with HTTP ``403``).
- Authenticates exclusively via the first-frame :class:`WsAuthMessage` JSON frame.
- Enforces an asymmetric local lease timeout (``T_local = 4.0s < T_coord = 5.0s``): an
  active Host self-demotes before the Coordinator promotes Standby ``#2``.
- Gates remote admin console commands strictly behind ``allow_remote_console=True``
  (fail-closed default), active Host role, exact ``epoch`` match, and
  :func:`validate_console_command` (amendment #8).
"""

from __future__ import annotations

import asyncio
import contextlib
import inspect
import json
import logging
import math
import os
import shutil
import threading
import time
import urllib.parse
from collections.abc import Awaitable, Callable, Coroutine
from pathlib import Path
from typing import Any, Literal, Protocol

import anyio

from peerhost.client.config import StandbyMode
from peerhost.shared.paths import (
    sanitize_terminal_text,
    validate_console_command,
    validate_safe_identifier,
    validate_server_url,
)
from peerhost.shared.protocol import (
    MAX_PEER_DISK_MB,
    MAX_SQLITE_INT64,
    ROUTE_WORLD_WS_CONTROL,
    HandoffPhase,
    PeerMetricsReport,
    WsAuthMessage,
    WsConsoleLogMessage,
    WsConsoleResultMessage,
    WsHandoffAckMessage,
    WsMetricsMessage,
    WsPeerRole,
    WsPongMessage,
    WsReauthMessage,
)

try:
    import psutil as _psutil  # type: ignore[import-untyped]
except ImportError:  # pragma: no cover - optional fallback
    _psutil = None

_default_logger = logging.getLogger(__name__)


class _UnsetType:
    """Sentinel type distinguishing omitted keyword arguments from explicit ``None``."""


_UNSET = _UnsetType()

MAX_WS_FRAME_BYTES: int = 65_536  # 64 KiB
MAX_CONSOLE_OUTPUT_CHARS: int = 65_536
MAX_CONSOLE_LOG_CHARS: int = 4_096
DEFAULT_LOCAL_LEASE_TIMEOUT: float = 4.0
DEFAULT_METRICS_INTERVAL: float = 10.0
DEFAULT_CONSOLE_TIMEOUT: float = 10.0
DEFAULT_WORLD_SIZE_CACHE_TTL: float = 60.0
UNSUPPORTED_WS_STATUS_CODES: frozenset[int] = frozenset({404, 405, 426, 501})
_OUTBOUND_QUEUE_MAX: int = 64
_MAX_CONCURRENT_CALLBACK_TASKS: int = 8
_MAX_CONCURRENT_FENCING_TASKS: int = 8
_WORLD_SIZE_CACHE: dict[Path, tuple[float, int]] = {}
_WORLD_SIZE_CACHE_LOCK = threading.Lock()


class WsSocketLike(Protocol):
    """Minimal structural interface satisfied by ``websockets`` connections and fakes."""

    async def send(self, message: str) -> Any: ...

    async def recv(self) -> str | bytes: ...

    async def close(self, code: int = 1000, reason: str = "") -> Any: ...


ControlCallback = Callable[[dict[str, Any]], Any]
LeaseLostCallback = Callable[[str], Any]
ConsoleCommandHandler = Callable[[str], str | Awaitable[str]]
SnapshotRequestCallback = Callable[[str, str], Awaitable[None] | None]
UnsupportedWsCallback = Callable[[int], Any]


def build_ws_control_url(server_url: str, *, allow_insecure_http: bool = False) -> str:
    """Derive ``ws://`` or ``wss://`` control endpoint URL with zero query secrets."""
    validated = validate_server_url(server_url, allow_insecure_http=allow_insecure_http)
    parsed = urllib.parse.urlsplit(validated)
    ws_scheme = "wss" if parsed.scheme.lower() == "https" else "ws"
    base_path = parsed.path.rstrip("/")
    full_path = f"{base_path}{ROUTE_WORLD_WS_CONTROL}"
    rebuilt = urllib.parse.urlunsplit((ws_scheme, parsed.netloc, full_path, "", ""))
    if "?" in rebuilt or "#" in rebuilt:  # pragma: no cover - defense in depth
        raise ValueError("WebSocket control URL must not contain query strings or fragments.")
    return rebuilt


def clear_local_world_size_cache() -> None:
    """Clear the cached ``watch_dir`` size table used by :func:`collect_local_metrics`."""
    with _WORLD_SIZE_CACHE_LOCK:
        _WORLD_SIZE_CACHE.clear()


def _measure_dir_bytes(path: Path) -> int:
    """Recursively sum regular non-symlink file sizes under ``path`` using ``os.scandir``."""
    total = 0
    stack: list[Path] = [path]
    while stack:
        current = stack.pop()
        try:
            with os.scandir(current) as it:
                for entry in it:
                    try:
                        if entry.is_symlink():
                            continue
                        if entry.is_dir(follow_symlinks=False):
                            stack.append(Path(entry.path))
                        elif entry.is_file(follow_symlinks=False):
                            total += entry.stat(follow_symlinks=False).st_size
                    except OSError:
                        continue
        except OSError:
            continue
    return total


def _cached_local_world_mb(
    watch_dir: Path | None,
    *,
    ttl_seconds: float = DEFAULT_WORLD_SIZE_CACHE_TTL,
    clock: Callable[[], float] | None = None,
) -> int:
    """Return cached ``watch_dir`` size in MiB (refreshed at most once per ``ttl_seconds``)."""
    if watch_dir is None:
        return 0
    try:
        resolved = watch_dir.expanduser().resolve()
    except OSError:
        return 0
    if not resolved.is_dir():
        return 0
    now = (clock or time.monotonic)()
    safe_ttl = max(0.0, float(ttl_seconds))
    with _WORLD_SIZE_CACHE_LOCK:
        cached = _WORLD_SIZE_CACHE.get(resolved)
        if cached is not None and safe_ttl > 0.0 and 0.0 <= (now - cached[0]) < safe_ttl:
            return cached[1]
    size_mb = min(MAX_PEER_DISK_MB, max(0, int(_measure_dir_bytes(resolved) // (1024 * 1024))))
    with _WORLD_SIZE_CACHE_LOCK:
        _WORLD_SIZE_CACHE[resolved] = (now, size_mb)
    return size_mb


def _read_linux_meminfo_mb() -> tuple[int, int]:
    """Read ``(free_mb, total_mb)`` from ``/proc/meminfo`` when ``psutil`` is absent."""
    meminfo = Path("/proc/meminfo")
    if not meminfo.is_file():
        return 0, 0
    total_kib = 0
    avail_kib = 0
    try:
        for line in meminfo.read_text(encoding="ascii", errors="ignore").splitlines():
            if line.startswith("MemTotal:"):
                total_kib = int(line.split()[1])
            elif line.startswith("MemAvailable:"):
                avail_kib = int(line.split()[1])
    except (OSError, ValueError, IndexError):
        return 0, 0
    return max(0, avail_kib // 1024), max(0, total_kib // 1024)


def _disk_free_mb(path: Path | None) -> int:
    if path is None:
        return 0
    probe = path.expanduser()
    while not probe.exists() and probe != probe.parent:
        probe = probe.parent
    try:
        usage = shutil.disk_usage(probe)
    except OSError:
        return 0
    return min(MAX_PEER_DISK_MB, max(0, int(usage.free // (1024 * 1024))))


def collect_local_metrics(
    *,
    watch_dir: Path | None = None,
    opt_in_host: bool = True,
    java_ready: bool = False,
    upload_mbps: float = 20.0,
    uptime_seconds: float = 0.0,
    crash_count_recent: int = 0,
    standby_mode: StandbyMode | None = None,
    local_world_mb: int | None = None,
    world_size_cache_ttl: float = DEFAULT_WORLD_SIZE_CACHE_TTL,
    clock: Callable[[], float] | None = None,
) -> PeerMetricsReport:
    """Build a validated :class:`PeerMetricsReport` from local host telemetry."""
    ram_free_mb = 0
    ram_total_mb = 0
    if _psutil is not None:
        try:
            vm = _psutil.virtual_memory()
            ram_free_mb = max(0, int(vm.available // (1024 * 1024)))
            ram_total_mb = max(0, int(vm.total // (1024 * 1024)))
        except OSError:
            ram_free_mb, ram_total_mb = 0, 0
    else:
        ram_free_mb, ram_total_mb = _read_linux_meminfo_mb()

    safe_upload = float(upload_mbps) if math.isfinite(upload_mbps) and upload_mbps >= 0 else 0.0
    safe_uptime = (
        float(uptime_seconds) if math.isfinite(uptime_seconds) and uptime_seconds >= 0 else 0.0
    )
    resolved_world_mb = (
        min(MAX_PEER_DISK_MB, max(0, int(local_world_mb)))
        if local_world_mb is not None and not isinstance(local_world_mb, bool)
        else _cached_local_world_mb(
            watch_dir,
            ttl_seconds=world_size_cache_ttl,
            clock=clock,
        )
    )
    return PeerMetricsReport(
        opt_in_host=bool(opt_in_host),
        java_ready=bool(java_ready),
        ram_free_mb=ram_free_mb,
        ram_total_mb=ram_total_mb,
        disk_free_mb=_disk_free_mb(watch_dir),
        local_world_mb=resolved_world_mb,
        upload_mbps=safe_upload,
        uptime_seconds=safe_uptime,
        crash_count_recent=max(0, int(crash_count_recent)),
        standby_mode=standby_mode,
    )


async def _invoke_callback(callback: Callable[..., Any] | None, *args: Any) -> None:
    if callback is None:
        return
    result = callback(*args)
    if inspect.isawaitable(result):
        await result


def _extract_invalid_status_code(exc: BaseException) -> int | None:
    """Extract HTTP status code from a ``websockets`` handshake rejection exception."""
    response = getattr(exc, "response", None)
    if response is not None:
        status = getattr(response, "status_code", None)
        if isinstance(status, int):
            return status
    status_direct = getattr(exc, "status_code", None)
    if isinstance(status_direct, int):
        return status_direct
    return None


def _has_control_chars(value: str) -> bool:
    return any(ord(ch) < 32 or 127 <= ord(ch) <= 159 for ch in value)


def _fit_console_result_frame(
    *,
    req_id: str,
    ok: bool,
    output: str,
    error: str | None,
    max_bytes: int = MAX_WS_FRAME_BYTES,
) -> str:
    """Serialize :class:`WsConsoleResultMessage`, truncating so UTF-8 JSON <= ``max_bytes``."""

    def _dump(out_val: str, err_val: str | None) -> str:
        return WsConsoleResultMessage(
            req_id=req_id,
            ok=ok,
            output=out_val,
            error=err_val,
        ).model_dump_json()

    frame = _dump(output, error)
    if len(frame.encode("utf-8")) <= max_bytes:
        return frame

    fitted_error = error
    if fitted_error is not None and len(_dump("", fitted_error).encode("utf-8")) > max_bytes:
        lo, hi = 0, len(fitted_error)
        while lo < hi:
            mid = (lo + hi + 1) // 2
            if len(_dump("", fitted_error[:mid]).encode("utf-8")) <= max_bytes:
                lo = mid
            else:
                hi = mid - 1
        fitted_error = fitted_error[:lo]

    lo, hi = 0, len(output)
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if len(_dump(output[:mid], fitted_error).encode("utf-8")) <= max_bytes:
            lo = mid
        else:
            hi = mid - 1
    return _dump(output[:lo], fitted_error)


class WsControlClient:
    """Persistent async WebSocket control client for ``WS /world/ws/control``."""

    def __init__(
        self,
        server_url: str,
        host_id: str,
        *,
        api_key: str = "",
        session_token: str | None = None,
        allow_insecure_http: bool = False,
        trust_env_proxy: bool = False,
        role: WsPeerRole = "participant",
        epoch: int = 0,
        last_synced_rev: int = 0,
        opt_in_host: bool = True,
        java_ready: bool = False,
        reported_upload_mbps: float = 20.0,
        standby_mode: StandbyMode = "off",
        allow_remote_console: bool = False,
        local_lease_timeout: float = DEFAULT_LOCAL_LEASE_TIMEOUT,
        metrics_interval: float = DEFAULT_METRICS_INTERVAL,
        console_timeout: float = DEFAULT_CONSOLE_TIMEOUT,
        reconnect_base_delay: float = 0.5,
        reconnect_max_delay: float = 15.0,
        watch_dir: Path | None = None,
        on_lease_lost: LeaseLostCallback | None = None,
        on_prepare_standby: ControlCallback | None = None,
        on_promote: ControlCallback | None = None,
        on_handoff_drain: ControlCallback | None = None,
        on_handoff_flush: ControlCallback | None = None,
        on_epoch_stale: ControlCallback | None = None,
        on_console_command: ConsoleCommandHandler | None = None,
        on_snapshot_request: Callable[[str, str], Awaitable[None] | None] | None = None,
        on_unsupported_ws: UnsupportedWsCallback | None = None,
        metrics_provider: Callable[[], PeerMetricsReport] | None = None,
        connect_fn: Callable[[str], Any] | None = None,
        clock: Callable[[], float] | None = None,
        logger: logging.Logger | None = None,
    ) -> None:
        self._ws_url = build_ws_control_url(server_url, allow_insecure_http=allow_insecure_http)
        self._trust_env_proxy = bool(trust_env_proxy)
        self._host_id = validate_safe_identifier(host_id.strip(), name="host_id")
        self._api_key = api_key.strip()
        self._session_token = session_token.strip() if session_token else None
        if isinstance(epoch, bool) or not isinstance(epoch, int) or epoch < 0:
            raise ValueError("epoch must be a non-negative integer.")
        if (
            isinstance(last_synced_rev, bool)
            or not isinstance(last_synced_rev, int)
            or last_synced_rev < 0
        ):
            raise ValueError("last_synced_rev must be a non-negative integer.")
        for label, val in (
            ("local_lease_timeout", local_lease_timeout),
            ("metrics_interval", metrics_interval),
            ("console_timeout", console_timeout),
            ("reconnect_base_delay", reconnect_base_delay),
            ("reconnect_max_delay", reconnect_max_delay),
        ):
            if (
                isinstance(val, bool)
                or not isinstance(val, (int, float))
                or not math.isfinite(val)
                or val <= 0
            ):
                raise ValueError(f"{label} must be a positive finite number.")

        self._role: WsPeerRole = role
        self._is_host: bool = role == "host"
        self._epoch = epoch
        self._last_synced_rev = last_synced_rev
        self._opt_in_host = bool(opt_in_host)
        self._java_ready = bool(java_ready)
        self._reported_upload_mbps = float(reported_upload_mbps)
        self._standby_mode: StandbyMode = standby_mode
        self._allow_remote_console = bool(allow_remote_console)
        self._local_lease_timeout = float(local_lease_timeout)
        self._metrics_interval = float(metrics_interval)
        self._console_timeout = float(console_timeout)
        self._reconnect_base_delay = float(reconnect_base_delay)
        self._reconnect_max_delay = max(self._reconnect_base_delay, float(reconnect_max_delay))
        self._watch_dir = watch_dir

        self._on_lease_lost = on_lease_lost
        self._on_prepare_standby = on_prepare_standby
        self._on_promote = on_promote
        self._on_handoff_drain = on_handoff_drain
        self._on_handoff_flush = on_handoff_flush
        self._on_epoch_stale = on_epoch_stale
        self._on_console_command = on_console_command
        self._on_snapshot_request = on_snapshot_request
        self._on_unsupported_ws = on_unsupported_ws
        self._metrics_provider = metrics_provider
        self._connect_fn = connect_fn
        self._clock = clock or time.monotonic
        self._log = logger or _default_logger

        self._started_mono = self._clock()
        self._last_server_activity_mono = self._started_mono
        self._lease_lost_fired = False
        self._crash_count_recent = 0
        self._local_world_mb: int | None = None

        self._ws_unsupported = False
        self._connected = False
        self._session_authenticated = False
        self._last_session_authenticated = False
        self._reauth_pending = False
        self._socket: WsSocketLike | None = None
        self._outbound: asyncio.Queue[str] = asyncio.Queue(maxsize=_OUTBOUND_QUEUE_MAX)
        self._callback_tasks: set[asyncio.Task[None]] = set()
        self._fencing_tasks: set[asyncio.Task[None]] = set()
        self._stop_event = asyncio.Event()
        self._runner_task: asyncio.Task[None] | None = None
        self._watchdog_task: asyncio.Task[None] | None = None

    def __repr__(self) -> str:
        return (
            f"WsControlClient(ws_url={self._ws_url!r}, host_id={self._host_id!r}, "
            f"role={self._role!r}, epoch={self._epoch})"
        )

    @property
    def ws_url(self) -> str:
        """Validated ``ws://`` / ``wss://`` control URL (never carries query secrets)."""
        return self._ws_url

    @property
    def role(self) -> WsPeerRole:
        """Current peer role (``host``, ``participant``, or ``standby``)."""
        return self._role

    @property
    def is_host(self) -> bool:
        """Whether this control client is currently acting as the active Host."""
        return self._is_host

    @property
    def epoch(self) -> int:
        """Current Host fencing epoch known to this client."""
        return self._epoch

    @property
    def standby_mode(self) -> StandbyMode:
        """Configured local standby mode (``off``, ``warm``, or ``hot_paper``)."""
        return self._standby_mode

    @property
    def allow_remote_console(self) -> bool:
        """Whether remote admin console execution is explicitly opted in."""
        return self._allow_remote_console

    @property
    def ws_unsupported(self) -> bool:
        """``True`` when the Coordinator returned 404/405/426/501 (use HTTP fallback)."""
        return self._ws_unsupported

    @property
    def is_connected(self) -> bool:
        """``True`` while a WebSocket control connection is currently open."""
        return self._connected and self._socket is not None

    @property
    def local_lease_timeout(self) -> float:
        """Asymmetric local Host lease watchdog timeout ``T_local`` in seconds."""
        return self._local_lease_timeout

    def build_auth_frame(self) -> str:
        """Serialize the mandatory first-frame :class:`WsAuthMessage` JSON payload."""
        msg = WsAuthMessage(
            host_id=self._host_id,
            api_key=self._api_key or None,
            session_token=self._session_token or None,
            opt_in_host=self._opt_in_host,
            java_ready=self._java_ready,
            standby_mode=self._standby_mode,
        )
        return msg.model_dump_json()

    def build_metrics_report(self) -> PeerMetricsReport:
        """Return current local peer metrics via custom provider or system collector."""
        if self._metrics_provider is not None:
            report = self._metrics_provider()
            if report.standby_mode is None:
                return report.model_copy(update={"standby_mode": self._standby_mode})
            return report
        return collect_local_metrics(
            watch_dir=self._watch_dir,
            opt_in_host=self._opt_in_host,
            java_ready=self._java_ready,
            upload_mbps=self._reported_upload_mbps,
            uptime_seconds=max(0.0, self._clock() - self._started_mono),
            crash_count_recent=self._crash_count_recent,
            standby_mode=self._standby_mode,
            local_world_mb=self._local_world_mb,
            clock=self._clock,
        )

    def update_state(
        self,
        *,
        role: WsPeerRole | None = None,
        epoch: int | None = None,
        session_token: str | None = None,
        clear_session_token: bool = False,
        last_synced_rev: int | None = None,
        opt_in_host: bool | None = None,
        java_ready: bool | None = None,
        standby_mode: StandbyMode | None = None,
        crash_count_recent: int | None = None,
        local_world_mb: int | None | _UnsetType = _UNSET,
    ) -> None:
        """Update live peer state; resets the local lease timer when entering Host/new epoch."""
        became_host = role == "host" and self._role != "host"
        epoch_changed = False
        if epoch is not None:
            if isinstance(epoch, bool) or not isinstance(epoch, int) or epoch < 0:
                raise ValueError("epoch must be a non-negative integer.")
            epoch_changed = epoch != self._epoch
            self._epoch = epoch
        if role is not None:
            self._role = role
            self._is_host = role == "host"
        if clear_session_token:
            self._session_token = None
            self._reauth_pending = False
        elif session_token is not None:
            self._session_token = session_token.strip() or None
            if self._session_token is None:
                self._reauth_pending = False
        if last_synced_rev is not None:
            if (
                isinstance(last_synced_rev, bool)
                or not isinstance(last_synced_rev, int)
                or last_synced_rev < 0
            ):
                raise ValueError("last_synced_rev must be a non-negative integer.")
            self._last_synced_rev = last_synced_rev
        if opt_in_host is not None:
            self._opt_in_host = bool(opt_in_host)
        if java_ready is not None:
            self._java_ready = bool(java_ready)
        if standby_mode is not None:
            self._standby_mode = standby_mode
        if crash_count_recent is not None:
            self._crash_count_recent = max(0, int(crash_count_recent))
        if not isinstance(local_world_mb, _UnsetType):
            if local_world_mb is None:
                self._local_world_mb = None
            else:
                if (
                    isinstance(local_world_mb, bool)
                    or not isinstance(local_world_mb, int)
                    or local_world_mb < 0
                ):
                    raise ValueError("local_world_mb must be a non-negative integer.")
                self._local_world_mb = min(MAX_PEER_DISK_MB, local_world_mb)

        if became_host or (self._role == "host" and epoch_changed):
            self._last_server_activity_mono = self._clock()
            self._lease_lost_fired = False
        elif self._role != "host":
            self._lease_lost_fired = False

    def touch_server_activity(self) -> None:
        """Record fresh server liveness (called on server ``ping``/``pong``/``ack``)."""
        self._last_server_activity_mono = self._clock()

    def _enqueue_frame(self, frame: str, *, drop_if_full: bool = False) -> bool:
        if len(frame.encode("utf-8")) > MAX_WS_FRAME_BYTES:
            self._log.warning("[WS] Dropping oversized outbound control frame.")
            return False
        if drop_if_full and self._outbound.full():
            return False
        try:
            self._outbound.put_nowait(frame)
            return True
        except asyncio.QueueFull:
            with contextlib.suppress(asyncio.QueueEmpty):
                self._outbound.get_nowait()
            try:
                self._outbound.put_nowait(frame)
                return True
            except asyncio.QueueFull:  # pragma: no cover - defensive
                return False

    async def send_metrics(self) -> bool:
        """Queue a :class:`WsMetricsMessage` telemetry update without blocking the event loop."""
        metrics = await anyio.to_thread.run_sync(self.build_metrics_report)
        msg = WsMetricsMessage(metrics=metrics)
        return self._enqueue_frame(msg.model_dump_json())

    def send_console_log(
        self,
        line: str,
        *,
        stream: Literal["stdout", "stderr"] = "stdout",
    ) -> bool:
        """Sanitize and non-blockingly queue a Minecraft log line for the admin channel."""
        if self._role != "host" or not self._connected:
            return False
        cleaned = sanitize_terminal_text(line, allow_newlines=False).strip()
        if not cleaned:
            return False
        if len(cleaned) > MAX_CONSOLE_LOG_CHARS:
            cleaned = cleaned[:MAX_CONSOLE_LOG_CHARS]
        msg = WsConsoleLogMessage(line=cleaned, stream=stream)
        return self._enqueue_frame(msg.model_dump_json(), drop_if_full=True)

    async def send_reauth(self, session_token: str) -> bool:
        """Send an in-band :class:`WsReauthMessage` proving an active Host lease token."""
        if not isinstance(session_token, str):
            raise ValueError("session_token must be a non-empty string.")
        cleaned = session_token.strip()
        if not cleaned or _has_control_chars(cleaned):
            raise ValueError("session_token must be a non-empty single-line string.")
        msg = WsReauthMessage(session_token=cleaned)
        frame = msg.model_dump_json()
        self._session_token = cleaned
        if len(frame.encode("utf-8")) > MAX_WS_FRAME_BYTES:
            self._log.warning("[WS] Dropping oversized outbound reauth frame.")
            return False
        if not self._connected or self._socket is None:
            return False
        self._reauth_pending = True
        try:
            await self._socket.send(frame)
            return True
        except Exception as exc:
            self._reauth_pending = False
            self._log.debug("[WS] Failed to send reauth frame: %s", type(exc).__name__)
            return False

    async def send_handoff_ack(
        self,
        phase: HandoffPhase,
        *,
        ok: bool = True,
        rev: int | None = None,
        error: str | None = None,
    ) -> bool:
        """Queue a :class:`WsHandoffAckMessage` for an in-progress coordinated handoff."""
        safe_err: str | None = None
        if error is not None:
            safe_err = sanitize_terminal_text(error, allow_newlines=False).strip()[:512] or None
        msg = WsHandoffAckMessage(phase=phase, ok=ok, rev=rev, error=safe_err)
        return self._enqueue_frame(msg.model_dump_json())

    async def check_local_lease(self) -> bool:
        """Check asymmetric local Host lease; invoke ``on_lease_lost`` once if expired.

        Returns ``True`` if the lease is valid (or peer is not active Host), ``False`` if expired.
        """
        if self._role != "host":
            return True
        elapsed = self._clock() - self._last_server_activity_mono
        if elapsed > self._local_lease_timeout:
            if not self._lease_lost_fired:
                self._lease_lost_fired = True
                self._log.warning(
                    "[WS] Local Host lease expired (%.2fs > %.2fs); triggering self-demote.",
                    elapsed,
                    self._local_lease_timeout,
                )
                await _invoke_callback(self._on_lease_lost, "local_lease_timeout")
            return False
        return True

    async def _send_console_result(
        self,
        socket: WsSocketLike | None,
        *,
        req_id: str,
        ok: bool,
        output: str = "",
        error: str | None = None,
    ) -> None:
        safe_output = sanitize_terminal_text(output, allow_newlines=True)[:MAX_CONSOLE_OUTPUT_CHARS]
        safe_error = (
            sanitize_terminal_text(error, allow_newlines=False).strip()[:512]
            if error is not None
            else None
        )
        frame = _fit_console_result_frame(
            req_id=req_id,
            ok=ok,
            output=safe_output,
            error=safe_error,
            max_bytes=MAX_WS_FRAME_BYTES,
        )
        if socket is not None:
            await socket.send(frame)
        else:
            self._enqueue_frame(frame)

    def _spawn_callback_task(
        self,
        msg_type: str,
        factory: Callable[[], Coroutine[Any, Any, None]],
        *,
        bypass_limit: bool = False,
    ) -> bool:
        """Run a slow callback on a bounded background task so ``ping``/``pong`` never stall."""
        task_pool = self._fencing_tasks if bypass_limit else self._callback_tasks
        pool_limit = (
            _MAX_CONCURRENT_FENCING_TASKS if bypass_limit else _MAX_CONCURRENT_CALLBACK_TASKS
        )
        if len(task_pool) >= pool_limit:
            self._log.warning(
                "[WS] Background %s limit (%d) reached; dropping %s frame.",
                "fencing callback" if bypass_limit else "callback",
                pool_limit,
                sanitize_terminal_text(msg_type, allow_newlines=False)[:64],
            )
            return False

        coro = factory()

        async def _guarded() -> None:
            try:
                await coro
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                self._log.warning(
                    "[WS] Background callback for %s failed: %s",
                    sanitize_terminal_text(msg_type, allow_newlines=False)[:64],
                    type(exc).__name__,
                )

        try:
            task = asyncio.create_task(_guarded(), name=f"peerhost-ws-cb-{msg_type}")
        except BaseException:
            coro.close()
            raise
        task_pool.add(task)
        task.add_done_callback(task_pool.discard)
        return True

    async def _dispatch_slow(
        self,
        msg_type: str,
        factory: Callable[[], Coroutine[Any, Any, None]],
        *,
        background: bool,
        bypass_limit: bool = False,
    ) -> bool:
        if background:
            return self._spawn_callback_task(msg_type, factory, bypass_limit=bypass_limit)
        await factory()
        return True

    async def _cancel_callback_tasks(self) -> None:
        pending = [
            task
            for task in (*list(self._callback_tasks), *list(self._fencing_tasks))
            if not task.done()
        ]
        for task in pending:
            task.cancel()
        if pending:
            await asyncio.gather(*pending, return_exceptions=True)
        self._callback_tasks.clear()
        self._fencing_tasks.clear()

    async def _handle_epoch_stale_event(
        self,
        payload: dict[str, Any],
        *,
        reason: str,
        background: bool,
    ) -> None:
        should_fire_lease_lost = (
            (self._is_host or self._role == "host") and not self._lease_lost_fired
        )

        async def _run() -> None:
            if should_fire_lease_lost and not background:
                self._lease_lost_fired = True
            await _invoke_callback(self._on_epoch_stale, payload)
            if should_fire_lease_lost:
                await _invoke_callback(self._on_lease_lost, reason)

        dispatched = await self._dispatch_slow(
            reason,
            _run,
            background=background,
            bypass_limit=True,
        )
        if dispatched and background and should_fire_lease_lost:
            self._lease_lost_fired = True

    async def _handle_console_command(
        self,
        payload: dict[str, Any],
        socket: WsSocketLike | None,
    ) -> None:
        raw_req_id = payload.get("req_id")
        if not isinstance(raw_req_id, str):
            self._log.warning("[WS] Ignoring console_command without string req_id.")
            return
        try:
            req_id = validate_safe_identifier(raw_req_id.strip(), name="req_id")
        except ValueError:
            self._log.warning("[WS] Ignoring console_command with invalid req_id.")
            return

        if not self._allow_remote_console:
            await self._send_console_result(
                socket,
                req_id=req_id,
                ok=False,
                error="remote_console_disabled",
            )
            return

        if self._role != "host":
            await self._send_console_result(
                socket,
                req_id=req_id,
                ok=False,
                error="not_active_host",
            )
            return

        msg_epoch = payload.get("epoch")
        if (
            isinstance(msg_epoch, bool)
            or not isinstance(msg_epoch, int)
            or msg_epoch != self._epoch
        ):
            await self._send_console_result(
                socket,
                req_id=req_id,
                ok=False,
                error="epoch_mismatch",
            )
            return

        raw_command = payload.get("command")
        if not isinstance(raw_command, str):
            await self._send_console_result(
                socket,
                req_id=req_id,
                ok=False,
                error="invalid_command",
            )
            return
        try:
            cleaned_cmd = validate_console_command(raw_command, max_bytes=512)
        except ValueError as exc:
            await self._send_console_result(
                socket,
                req_id=req_id,
                ok=False,
                error=f"invalid_command: {exc}",
            )
            return

        if self._on_console_command is None:
            await self._send_console_result(
                socket,
                req_id=req_id,
                ok=False,
                error="no_console_handler",
            )
            return

        try:
            result = self._on_console_command(cleaned_cmd)
            if inspect.isawaitable(result):
                output_text = await asyncio.wait_for(result, timeout=self._console_timeout)
            else:
                output_text = result
        except TimeoutError:
            await self._send_console_result(
                socket,
                req_id=req_id,
                ok=False,
                error="console_command_timeout",
            )
            return
        except Exception as exc:
            await self._send_console_result(
                socket,
                req_id=req_id,
                ok=False,
                error=f"console_command_failed: {type(exc).__name__}",
            )
            return

        await self._send_console_result(
            socket,
            req_id=req_id,
            ok=True,
            output=str(output_text),
        )

    async def handle_server_message(
        self,
        raw_message: str | bytes,
        *,
        socket: WsSocketLike | None = None,
        _dispatch_background: bool = False,
    ) -> None:
        """Parse and dispatch a single inbound JSON control frame from the Coordinator."""
        if isinstance(raw_message, bytes):
            if len(raw_message) > MAX_WS_FRAME_BYTES:
                self._log.warning("[WS] Dropping oversized inbound binary frame.")
                return
            try:
                text = raw_message.decode("utf-8")
            except UnicodeDecodeError:
                self._log.warning("[WS] Dropping non-UTF-8 inbound frame.")
                return
        else:
            if len(raw_message.encode("utf-8")) > MAX_WS_FRAME_BYTES:
                self._log.warning("[WS] Dropping oversized inbound text frame.")
                return
            text = raw_message

        try:
            payload = json.loads(text)
        except ValueError:
            self._log.warning("[WS] Ignoring malformed JSON control frame.")
            return
        if not isinstance(payload, dict):
            return

        msg_type = payload.get("type")
        if not isinstance(msg_type, str):
            return

        if msg_type in ("auth_ok", "ack", "pong"):
            if msg_type == "auth_ok":
                self._mark_session_authenticated()
            else:
                self.touch_server_activity()
            return

        if msg_type == "reauth_ok":
            if not self._reauth_pending or not self._session_token:
                self._log.warning(
                    "[WS] Ignoring unsolicited reauth_ok frame (reauth_pending=%s, has_token=%s).",
                    self._reauth_pending,
                    bool(self._session_token),
                )
                return
            self._reauth_pending = False
            self._mark_session_authenticated()
            raw_epoch = payload.get("epoch")
            if isinstance(raw_epoch, int) and not isinstance(raw_epoch, bool) and raw_epoch >= 0:
                self._epoch = raw_epoch
            self._is_host = True
            self._role = "host"
            self._lease_lost_fired = False
            return

        if msg_type == "ping":
            raw_ping_epoch = payload.get("epoch")
            ping_epoch = (
                raw_ping_epoch
                if isinstance(raw_ping_epoch, int)
                and not isinstance(raw_ping_epoch, bool)
                and raw_ping_epoch >= 0
                else None
            )
            if (
                ping_epoch is not None
                and self._is_host
                and self._epoch is not None
                and ping_epoch > self._epoch
            ):
                stale_payload: dict[str, Any] = {
                    "type": "epoch_stale",
                    "current_epoch": ping_epoch,
                    "local_epoch": self._epoch,
                    "source": "ping",
                }
                await self._handle_epoch_stale_event(
                    stale_payload,
                    reason="epoch_stale",
                    background=_dispatch_background,
                )
                return

            self._mark_session_authenticated()
            raw_seq = payload.get("seq", 0)
            seq = (
                raw_seq
                if isinstance(raw_seq, int)
                and not isinstance(raw_seq, bool)
                and 0 <= raw_seq <= MAX_SQLITE_INT64
                else 0
            )
            pong = WsPongMessage(
                seq=seq,
                epoch=self._epoch,
                last_synced_rev=self._last_synced_rev,
                role=self._role,
            ).model_dump_json()
            target_sock = socket or self._socket
            if target_sock is not None:
                await target_sock.send(pong)
            else:
                self._enqueue_frame(pong)
            return

        if msg_type == "prepare_standby":
            self.touch_server_activity()
            await self._dispatch_slow(
                msg_type,
                lambda: _invoke_callback(self._on_prepare_standby, payload),
                background=_dispatch_background,
            )
            return

        if msg_type == "promote":
            self.touch_server_activity()
            await self._dispatch_slow(
                msg_type,
                lambda: _invoke_callback(self._on_promote, payload),
                background=_dispatch_background,
            )
            return

        if msg_type == "handoff_drain":
            self.touch_server_activity()
            await self._dispatch_slow(
                msg_type,
                lambda: _invoke_callback(self._on_handoff_drain, payload),
                background=_dispatch_background,
            )
            return

        if msg_type == "handoff_flush":
            self.touch_server_activity()
            await self._dispatch_slow(
                msg_type,
                lambda: _invoke_callback(self._on_handoff_flush, payload),
                background=_dispatch_background,
            )
            return

        if msg_type == "snapshot_request":
            self.touch_server_activity()
            raw_note = payload.get("note", "")
            raw_actor = payload.get("actor", "admin")
            note = (
                sanitize_terminal_text(raw_note, allow_newlines=False).strip()[:256]
                if isinstance(raw_note, str)
                else ""
            )
            actor = (
                sanitize_terminal_text(raw_actor, allow_newlines=False).strip()[:128]
                if isinstance(raw_actor, str) and raw_actor.strip()
                else "admin"
            )
            await self._dispatch_slow(
                msg_type,
                lambda: _invoke_callback(self._on_snapshot_request, note, actor),
                background=_dispatch_background,
            )
            return

        if msg_type in ("epoch_stale", "handoff_abort"):
            await self._handle_epoch_stale_event(
                payload,
                reason=msg_type,
                background=_dispatch_background,
            )
            return

        if msg_type in ("console_command", "console_exec"):
            self.touch_server_activity()
            target_sock = socket or self._socket
            accepted = await self._dispatch_slow(
                msg_type,
                lambda: self._handle_console_command(payload, target_sock),
                background=_dispatch_background,
            )
            if not accepted:
                raw_req_id = payload.get("req_id")
                if isinstance(raw_req_id, str):
                    with contextlib.suppress(ValueError):
                        safe_req_id = validate_safe_identifier(raw_req_id.strip(), name="req_id")
                        busy_frame = _fit_console_result_frame(
                            req_id=safe_req_id,
                            ok=False,
                            output="",
                            error="console_busy",
                            max_bytes=MAX_WS_FRAME_BYTES,
                        )
                        self._enqueue_frame(busy_frame)
            return

        self._log.debug("[WS] Ignoring unknown control message type: %s", msg_type)

    def _mark_session_authenticated(self) -> None:
        self._session_authenticated = True
        self._last_session_authenticated = True
        self.touch_server_activity()

    async def _default_connect(self, url: str) -> Any:
        import websockets.asyncio.client as ws_client

        from peerhost.shared.protocol import API_KEY_HEADER

        class _NoRedirectConnect(ws_client.connect):
            def process_redirect(self, exc: Exception) -> Exception | str:
                return exc

        headers = {API_KEY_HEADER: self._api_key} if self._api_key else None
        return _NoRedirectConnect(
            url,
            origin=None,
            additional_headers=headers,
            proxy=True if self._trust_env_proxy else None,
            open_timeout=5.0,
            ping_interval=None,
            ping_timeout=None,
            close_timeout=3.0,
            max_size=MAX_WS_FRAME_BYTES,
        )

    async def _lease_watchdog_loop(self) -> None:
        poll = max(0.02, min(0.25, self._local_lease_timeout / 4.0))
        while not self._stop_event.is_set():
            await self.check_local_lease()
            try:
                await asyncio.wait_for(self._stop_event.wait(), timeout=poll)
            except TimeoutError:
                continue

    async def _run_session(self, ws: WsSocketLike) -> None:
        self._socket = ws
        self._connected = True
        self._session_authenticated = False
        self._reauth_pending = False
        try:
            await ws.send(self.build_auth_frame())
            await self.send_metrics()

            async def _writer() -> None:
                while not self._stop_event.is_set():
                    frame = await self._outbound.get()
                    await ws.send(frame)

            async def _metrics_ticker() -> None:
                while not self._stop_event.is_set():
                    try:
                        await asyncio.wait_for(
                            self._stop_event.wait(),
                            timeout=self._metrics_interval,
                        )
                    except TimeoutError:
                        await self.send_metrics()

            async def _reader() -> None:
                while not self._stop_event.is_set():
                    raw = await ws.recv()
                    await self.handle_server_message(raw, socket=ws, _dispatch_background=True)

            tasks = [
                asyncio.create_task(_reader(), name="peerhost-ws-reader"),
                asyncio.create_task(_writer(), name="peerhost-ws-writer"),
                asyncio.create_task(_metrics_ticker(), name="peerhost-ws-metrics"),
            ]
            stop_wait = asyncio.create_task(self._stop_event.wait(), name="peerhost-ws-stop")
            all_tasks = [*tasks, stop_wait]
            try:
                done, pending = await asyncio.wait(
                    all_tasks,
                    return_when=asyncio.FIRST_COMPLETED,
                )
                for task in pending:
                    task.cancel()
                await asyncio.gather(*pending, return_exceptions=True)
                for task in done:
                    if task is not stop_wait:
                        exc = task.exception()
                        if exc is not None:
                            raise exc
            except BaseException:
                for task in all_tasks:
                    if not task.done():
                        task.cancel()
                await asyncio.gather(*all_tasks, return_exceptions=True)
                raise
        finally:
            self._session_authenticated = False
            self._reauth_pending = False
            self._connected = False
            self._socket = None

    async def run_forever(self) -> None:
        """Maintain the WebSocket connection with backoff until stopped or unsupported."""
        delay = self._reconnect_base_delay
        watchdog = asyncio.create_task(
            self._lease_watchdog_loop(),
            name="peerhost-ws-lease-watchdog",
        )
        self._watchdog_task = watchdog
        try:
            while not self._stop_event.is_set():
                self._last_session_authenticated = False
                disconnect_reason: str | None = None
                try:
                    connector = (
                        self._connect_fn(self._ws_url)
                        if self._connect_fn is not None
                        else await self._default_connect(self._ws_url)
                    )
                    if inspect.isawaitable(connector) and not hasattr(connector, "__aenter__"):
                        connector = await connector
                    async with connector as ws:
                        await self._run_session(ws)
                    if self._last_session_authenticated:
                        delay = self._reconnect_base_delay
                    elif not self._stop_event.is_set():
                        disconnect_reason = "closed_before_auth"
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    if self._last_session_authenticated:
                        delay = self._reconnect_base_delay
                    status_code = _extract_invalid_status_code(exc)
                    if status_code in UNSUPPORTED_WS_STATUS_CODES:
                        self._ws_unsupported = True
                        self._log.info(
                            "[WS] Coordinator returned HTTP %d; falling back to HTTP mode.",
                            status_code,
                        )
                        await _invoke_callback(self._on_unsupported_ws, status_code)
                        return
                    disconnect_reason = type(exc).__name__

                if self._stop_event.is_set():
                    return
                if disconnect_reason is not None:
                    self._log.debug(
                        "[WS] Control socket disconnected (%s); reconnecting in %.2fs.",
                        disconnect_reason,
                        delay,
                    )
                    try:
                        await asyncio.wait_for(self._stop_event.wait(), timeout=delay)
                    except TimeoutError:
                        delay = min(self._reconnect_max_delay, delay * 2.0)
        finally:
            self._session_authenticated = False
            self._reauth_pending = False
            if not watchdog.done():
                watchdog.cancel()
            await asyncio.gather(watchdog, return_exceptions=True)
            self._watchdog_task = None
            await self._cancel_callback_tasks()

    def start(self) -> asyncio.Task[None]:
        """Spawn :meth:`run_forever` as a background task (idempotent)."""
        if self._runner_task is not None and not self._runner_task.done():
            return self._runner_task
        self._stop_event.clear()
        self._ws_unsupported = False
        self._runner_task = asyncio.create_task(
            self.run_forever(),
            name="peerhost-ws-control",
        )
        return self._runner_task

    async def stop(self) -> None:
        """Stop the WebSocket control client and close any active socket cleanly."""
        self._stop_event.set()
        sock = self._socket
        if sock is not None:
            with contextlib.suppress(Exception):
                await sock.close(code=1000, reason="client_shutdown")
        runner = self._runner_task
        self._runner_task = None
        if runner is not None:
            if not runner.done():
                runner.cancel()
            await asyncio.gather(runner, return_exceptions=True)
        await self._cancel_callback_tasks()
        self._reauth_pending = False
        self._connected = False
        self._socket = None


__all__ = [
    "DEFAULT_CONSOLE_TIMEOUT",
    "DEFAULT_LOCAL_LEASE_TIMEOUT",
    "DEFAULT_METRICS_INTERVAL",
    "DEFAULT_WORLD_SIZE_CACHE_TTL",
    "MAX_CONSOLE_LOG_CHARS",
    "MAX_CONSOLE_OUTPUT_CHARS",
    "MAX_WS_FRAME_BYTES",
    "UNSUPPORTED_WS_STATUS_CODES",
    "ConsoleCommandHandler",
    "ControlCallback",
    "LeaseLostCallback",
    "SnapshotRequestCallback",
    "UnsupportedWsCallback",
    "WsControlClient",
    "WsSocketLike",
    "build_ws_control_url",
    "clear_local_world_size_cache",
    "collect_local_metrics",
]
