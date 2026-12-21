"""PeerHost client application runtime, signal lifecycle, and console script entrypoint.

Implements :class:`~peerhost.client.state_machine.ClientContext` and
:class:`~peerhost.client.state_machine.FailoverClientContext` cleanly without
import-time side effects (no disk writes, no ``os.system("cls")``, no subprocess calls
at import or ``__init__`` time).
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import ctypes
import inspect
import json
import logging
import os
import re
import select
import signal
import sys
import time
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

import anyio
from pydantic import ValidationError

from peerhost.client.api_client import (
    ConflictError,
    CoordinatorError,
    CoordinatorPort,
    DeltaCoordinatorPort,
    EpochStaleError,
    ForbiddenError,
    HttpxCoordinatorAdapter,
    NetworkError,
    NotFoundError,
    ServerError,
    SessionStoreFile,
    SseEvent,
    UnauthorizedError,
    validate_sse_event_id,
)
from peerhost.client.config import ClientSettings, default_client_base_dir
from peerhost.client.diagnostics import ClientDiagnostics
from peerhost.client.game_server import (
    CommandValidationError,
    GameServerManager,
    parse_java_properties_file,
    resolve_java_executable,
)
from peerhost.client.pruner import (
    PruneOptions,
    PrunerSafetyError,
    prune_world_offline,
)
from peerhost.client.snapshot import SnapshotError, SnapshotManager, SnapshotResult
from peerhost.client.standby import StandbyError, StandbyManager
from peerhost.client.state_machine import ClientState, StateMachine
from peerhost.client.sync import SyncEngine, SyncReport
from peerhost.client.tunnel import ClientTunnelManager, TunnelConfig
from peerhost.client.ui import ClientUI
from peerhost.client.ws_control import WsControlClient
from peerhost.shared.files import StatCache
from peerhost.shared.paths import (
    sanitize_terminal_text,
    validate_console_command,
    validate_safe_identifier,
)
from peerhost.shared.process import ProcessTracker
from peerhost.shared.protocol import (
    MAX_PEER_DISK_MB,
    ClientLogBatchRequest,
    ClientLogBatchResponse,
    PeerRankRole,
    SessionStatusResponse,
    WorldSyncConfigResponse,
    WsPeerRole,
)
from peerhost.shared.rcon import AsyncRconClient, RconConfig, RconError

_DEFAULT_HEARTBEAT_INTERVAL = 5
_DEFAULT_LOCK_TIMEOUT = 15
_DEFAULT_WORLD_CONFIG_CACHE_TTL = 60.0
_DEFAULT_SSE_RECONNECT_BASE = 0.5
_DEFAULT_SSE_RECONNECT_MAX = 15.0
_DEFAULT_HANDOFF_COOLDOWN_SECONDS = 10.0
_UNSUPPORTED_V3_STATUS_CODES: frozenset[int] = frozenset({404, 405, 501})
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_WORLD_NAME_PATTERN = r"^[A-Za-z0-9._-]{1,64}$"
_WAKEUP_PRIORITY: dict[str, int] = {
    "stop": 100,
    "hosting_lost": 95,
    "promote": 90,
    "session_expired": 80,
    "session_released": 80,
    "handoff_state": 60,
    "resync_required": 50,
    "snapshot_committed": 40,
    "standby_ranked": 30,
}


def _supports_kwarg(fn: Callable[..., Any], name: str) -> bool:
    """Return ``True`` if ``fn`` accepts keyword argument ``name`` (or ``**kwargs``)."""
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return False
    for param in sig.parameters.values():
        if param.kind is inspect.Parameter.VAR_KEYWORD:
            return True
        if param.name == name and param.kind in (
            inspect.Parameter.POSITIONAL_OR_KEYWORD,
            inspect.Parameter.KEYWORD_ONLY,
        ):
            return True
    return False


def _read_level_name_from_properties(watch_dir: Path, *, default: str = "world") -> str:
    """Best-effort validated ``level-name`` extraction from ``watch_dir/server.properties``."""
    props_path = watch_dir / "server.properties"
    try:
        props = parse_java_properties_file(props_path)
    except (OSError, ValueError):
        return default
    raw_level = props.get("level-name")
    if raw_level is None:
        return default
    candidate = raw_level.strip()
    try:
        return validate_safe_identifier(
            candidate,
            pattern=_WORLD_NAME_PATTERN,
            name="level-name",
        )
    except ValueError:
        return default


def _read_server_port_from_properties(watch_dir: Path, *, default: int = 25565) -> int:
    """Best-effort validated ``server-port`` extraction from ``watch_dir/server.properties``."""
    props_path = watch_dir / "server.properties"
    try:
        if props_path.is_symlink() or not props_path.is_file():
            return default
        raw = props_path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return default
    for line in raw.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        key, sep, val = stripped.partition("=")
        if sep and key.strip() == "server-port":
            candidate = val.strip()
            if candidate.isdigit():
                port = int(candidate)
                if 1024 <= port <= 65535:
                    return port
            return default
    return default


class ClientApp:
    """Top-level PeerHost client orchestrating Coordinator, Sync, Game Server, and Tunnel."""

    def __init__(
        self,
        settings: ClientSettings,
        *,
        coordinator: CoordinatorPort | None = None,
        sync_engine: SyncEngine | None = None,
        game_server: GameServerManager | None = None,
        tunnel_manager: ClientTunnelManager | None = None,
        token_store: SessionStoreFile | None = None,
        process_tracker: ProcessTracker | None = None,
        ui: ClientUI | None = None,
        diagnostics: ClientDiagnostics | None = None,
        cleanup_orphans_on_start: bool = True,
        clear_on_start: bool = False,
        enable_interactive_commands: bool = False,
        snapshot_manager: SnapshotManager | None = None,
        ws_client: WsControlClient | None = None,
        standby_manager: StandbyManager | None = None,
        world_config_cache_ttl: float = _DEFAULT_WORLD_CONFIG_CACHE_TTL,
        sse_reconnect_base_delay: float = _DEFAULT_SSE_RECONNECT_BASE,
        sse_reconnect_max_delay: float = _DEFAULT_SSE_RECONNECT_MAX,
        handoff_cooldown_seconds: float = _DEFAULT_HANDOFF_COOLDOWN_SECONDS,
    ) -> None:
        self._settings = settings
        self._ui = ui if ui is not None else ClientUI(debug=settings.debug)
        self._diagnostics: ClientDiagnostics | None = diagnostics
        if self._diagnostics is not None:
            self._ui.attach_handler(self._diagnostics.handler)
        self._log: logging.Logger = self._ui.get_logger("peerhost.client")

        self._coordinator: CoordinatorPort = (
            coordinator
            if coordinator is not None
            else HttpxCoordinatorAdapter.from_settings(settings)
        )
        self._process_tracker: ProcessTracker | None = process_tracker
        self._owns_process_tracker = process_tracker is None
        self._cleanup_orphans_on_start = cleanup_orphans_on_start
        self._clear_on_start = clear_on_start
        self._enable_interactive_commands = enable_interactive_commands

        self._token_store = (
            token_store
            if token_store is not None
            else SessionStoreFile(settings.token_file, log=self._log)
        )
        self._stat_cache = StatCache()
        self._host_epoch: int = 0
        self._active_token: str | None = None
        self._sync_engine = (
            sync_engine
            if sync_engine is not None
            else SyncEngine(
                self._coordinator,
                settings.watch_dir,
                stat_cache=self._stat_cache,
                progress=self._ui.create_progress_sink(),
                sync_concurrency=settings.sync_concurrency,
                upload_debounce_seconds=settings.upload_debounce_seconds,
                upload_max_retries=settings.upload_max_retries,
                download_max_retries=settings.download_max_retries,
                allow_world_cloudflared=settings.allow_world_cloudflared,
                max_download_bytes=settings.max_download_bytes,
                max_manifest_entries=settings.max_manifest_entries,
                max_cold_archive_bytes=settings.max_cold_archive_bytes,
                sync_ram_budget_bytes=settings.sync_ram_budget_bytes,
                epoch_provider=self._get_active_epoch,
                on_epoch_stale=self._on_sync_epoch_stale,
                logger=self._ui.get_logger("peerhost.client.sync"),
            )
        )
        self._game_server: GameServerManager | None = game_server
        self._tunnel_manager: ClientTunnelManager | None = tunnel_manager
        self._snapshot_manager: SnapshotManager | None = snapshot_manager
        self._ws_client: WsControlClient | None = ws_client
        self._standby_manager: StandbyManager | None = standby_manager

        self._world_config: WorldSyncConfigResponse | None = None
        self._world_config_fetched_mono: float | None = None
        self._world_config_cache_ttl = max(0.0, float(world_config_cache_ttl))
        self._sse_reconnect_base = max(0.01, float(sse_reconnect_base_delay))
        self._sse_reconnect_max = max(self._sse_reconnect_base, float(sse_reconnect_max_delay))
        self._handoff_cooldown_seconds = max(0.0, float(handoff_cooldown_seconds))

        self._heartbeat_interval: int = _DEFAULT_HEARTBEAT_INTERVAL
        self._lock_timeout: int = _DEFAULT_LOCK_TIMEOUT
        self._heartbeat_accepts_epoch = _supports_kwarg(
            self._coordinator.heartbeat,
            "expected_epoch",
        )

        self._last_synced_rev: int = 0
        self._last_sse_event_id: str | None = None
        self._failover_rank: PeerRankRole | int | None = None
        self._sync_lease: bool = True
        self._snapshots_unsupported: bool = False
        self._sse_unsupported: bool = False
        self._sse_connected: bool = False
        self._handoff_cooldown_until: float = 0.0
        self._handoff_flushed: bool = False
        self._handoff_promoted_active: bool = False
        self._pending_promote_payload: dict[str, Any] | None = None
        self._pending_slot_port: int | None = None
        self._pending_slot_name: str | None = None
        self._java_ready: bool = False
        self._java_probed: bool = False
        self._last_reauthed_ws: tuple[Any, str] | None = None

        self._hosting_started = False
        self._heartbeat_task: asyncio.Task[None] | None = None
        self._watch_task: asyncio.Task[None] | None = None
        self._watch_stop_event = asyncio.Event()
        self._snapshot_task: asyncio.Task[None] | None = None
        self._snapshot_stop_event = asyncio.Event()
        self._sse_task: asyncio.Task[None] | None = None
        self._sse_stop_event = asyncio.Event()
        self._prewarm_task: asyncio.Task[bool] | None = None
        self._command_task: asyncio.Task[None] | None = None

        self._teardown_lock = asyncio.Lock()
        self._hosting_start_lock = asyncio.Lock()
        self._snapshot_lock = asyncio.Lock()
        self._sync_lock = asyncio.Lock()
        self._handoff_lock = asyncio.Lock()

        self._wakeup_event = asyncio.Event()
        self._wakeup_reason: str | None = None

        self._hosting_lost = asyncio.Event()
        self._hosting_lost_reason: str | None = None
        self._hosting_lost_offline = False
        self._hosting_lost_skip_release = False
        self._stop_requested = asyncio.Event()
        self._loop: asyncio.AbstractEventLoop | None = None

        self.state_machine = StateMachine(
            self,
            logger=self._ui.get_logger("peerhost.client.state_machine"),
        )

    def _ensure_managers(self) -> tuple[GameServerManager, ClientTunnelManager]:
        if self._process_tracker is None and self._owns_process_tracker:
            self._process_tracker = ProcessTracker(self._settings.process_state_file)
        if self._game_server is None:
            self._game_server = GameServerManager(
                self._settings.watch_dir,
                runtime_dir=self._settings.runtime_dir,
                process_tracker=self._process_tracker,
                allow_legacy_start_command=self._settings.allow_legacy_start_command,
                allow_non_loopback_proxy_backend=self._settings.allow_non_loopback_proxy_backend,
                server_jar_sha256=self._settings.server_jar_sha256,
                on_stdout_line=self._handle_game_stdout_line,
                logger=self._ui.get_logger("peerhost.client.game_server"),
            )
        if self._tunnel_manager is None:
            self._tunnel_manager = ClientTunnelManager(
                self._settings.watch_dir,
                runtime_dir=self._settings.runtime_dir,
                cache_dir=self._settings.cache_dir,
                provider=self._settings.tunnel_provider,
                tunnel_token=self._settings.tunnel_token,
                config_file=self._settings.tunnel_config_file,
                origincert_file=self._settings.tunnel_origincert_file,
                allow_world_cloudflared=self._settings.allow_world_cloudflared,
                cloudflared_sha256=self._settings.cloudflared_sha256,
                tunnel_bin_sha256=self._settings.tunnel_bin_sha256,
                server_addr=self._settings.tunnel_server_addr,
                auth_token=self._settings.tunnel_auth_token,
                rathole_remote_public_key=self._settings.rathole_remote_public_key,
                trusted_ca_file=self._settings.frp_tls_trusted_ca_file or None,
                frp_require_trusted_ca=self._settings.frp_require_trusted_ca,
                host_id=self._settings.host_id,
                epoch=self._host_epoch,
                local_game_port=self._resolve_local_game_port(),
                process_tracker=self._process_tracker,
                debug=self._settings.debug,
                logger=self._ui.get_logger("peerhost.client.tunnel"),
            )
        return self._game_server, self._tunnel_manager

    def _ensure_standby_manager(self) -> StandbyManager:
        if self._standby_manager is None:
            self._standby_manager = StandbyManager(
                mode=self._settings.standby_mode,
                control_port=self._settings.standby_control_port,
                dummy_world=self._settings.standby_dummy_world,
                logger=self._ui.get_logger("peerhost.client.standby"),
            )
        return self._standby_manager

    def _should_use_delta_sync(self, config: WorldSyncConfigResponse | None = None) -> bool:
        if not self._settings.delta_sync_enabled or self._snapshots_unsupported:
            return False
        if not isinstance(self._coordinator, DeltaCoordinatorPort):
            return False
        effective_cfg = config if config is not None else self._world_config
        return not (effective_cfg is not None and not effective_cfg.delta_sync_enabled)

    def _should_use_delta_snapshots(self) -> bool:
        if self._snapshot_manager is not None and not self._snapshots_unsupported:
            return self._settings.delta_sync_enabled
        return self._should_use_delta_sync()

    def _ensure_snapshot_manager(self) -> SnapshotManager | None:
        if self._snapshot_manager is not None:
            return self._snapshot_manager
        if not self._should_use_delta_sync():
            return None
        if not isinstance(self._coordinator, DeltaCoordinatorPort):
            return None
        game_server, _ = self._ensure_managers()
        self._snapshot_manager = SnapshotManager(
            self._settings.watch_dir,
            self._settings.cache_dir,
            self._coordinator,
            policy=self._sync_engine.policy,
            game_server=game_server,
            rcon_enabled=self._settings.rcon_enabled,
            rcon_host=self._settings.rcon_host,
            rcon_port=self._settings.rcon_port,
            rcon_password=self._settings.rcon_password,
            snapshot_disk_margin_mb=self._settings.snapshot_disk_margin_mb,
            upload_batch_target_bytes=self._settings.upload_batch_target_bytes,
            canonical_nbt_compression=self._settings.canonical_nbt_compression,
            snapshot_meta_provider=self._sync_engine.get_snapshot_meta,
            base_rev=self._last_synced_rev,
            logger=self._ui.get_logger("peerhost.client.snapshot"),
        )
        return self._snapshot_manager

    def _ensure_ws_client(self) -> WsControlClient:
        if self._ws_client is None:
            self._ws_client = WsControlClient(
                self._settings.server_url,
                self._settings.host_id,
                api_key=self._settings.api_key,
                session_token=self._active_token,
                allow_insecure_http=self._settings.allow_insecure_http,
                trust_env_proxy=self._settings.trust_env_proxy,
                role=self._current_ws_role(),
                epoch=self._host_epoch,
                last_synced_rev=self._last_synced_rev,
                opt_in_host=self._settings.opt_in_host,
                java_ready=self._java_ready,
                reported_upload_mbps=self._settings.reported_upload_mbps,
                standby_mode=self._settings.standby_mode,
                allow_remote_console=self._settings.allow_remote_console,
                local_lease_timeout=self._settings.ws_local_lease_timeout,
                watch_dir=self._settings.watch_dir,
                on_lease_lost=self._on_ws_lease_lost,
                on_prepare_standby=self._on_ws_prepare_standby,
                on_promote=self._on_ws_promote,
                on_handoff_drain=self._on_ws_handoff_drain,
                on_handoff_flush=self._on_ws_handoff_flush,
                on_epoch_stale=self._on_ws_epoch_stale,
                on_console_command=self._on_ws_console_command,
                on_snapshot_request=self._on_ws_snapshot_request,
                on_unsupported_ws=self._on_ws_unsupported,
                logger=self._ui.get_logger("peerhost.client.ws"),
            )
        return self._ws_client

    def _current_ws_role(self) -> WsPeerRole:
        if self._hosting_started:
            return "host"
        if self._failover_rank in ("standby", 2):
            return "standby"
        return "participant"

    def _sync_ws_state(self, *, clear_token: bool = False) -> None:
        if self._ws_client is None:
            return
        self._ws_client.update_state(
            role=self._current_ws_role(),
            epoch=self._host_epoch,
            session_token=None if clear_token else self._active_token,
            clear_session_token=clear_token,
            last_synced_rev=self._last_synced_rev,
            java_ready=self._java_ready,
            standby_mode=self._settings.standby_mode,
        )

    async def _reauth_ws_control(self, token: str) -> bool:
        """Send an in-band WS ``reauth`` frame proving our active Host lease when connected."""
        ws = self._ws_client
        if ws is None:
            return False
        if not ws.is_connected:
            return False
        send_reauth_fn = getattr(ws, "send_reauth", None)
        if not callable(send_reauth_fn):
            return False
        try:
            sent = bool(await send_reauth_fn(token))
        except (ValueError, RuntimeError, OSError) as exc:
            self._log.debug("[WS] Failed sending in-band reauth: %s", exc)
            return False
        if sent:
            self._last_reauthed_ws = (ws, token)
        return sent

    async def _probe_java_once(self) -> bool:
        """Probe Java runtime readiness once via cached resolver (non-fatal if absent)."""
        if self._java_probed:
            return self._java_ready
        self._java_probed = True
        try:
            probe_kwargs: dict[str, Any] = {"verify": True, "log": self._log}
            if _supports_kwarg(resolve_java_executable, "world_dir"):
                probe_kwargs["world_dir"] = self._settings.watch_dir
            java_path = await resolve_java_executable(
                self._settings.runtime_dir,
                **probe_kwargs,
            )
            self._java_ready = bool(java_path)
        except (FileNotFoundError, OSError, ValueError) as exc:
            self._java_ready = False
            self._log.info(
                "[Init] Java runtime not ready (peer ineligible for standby election): %s",
                exc,
            )
        if self._ws_client is not None:
            self._ws_client.update_state(java_ready=self._java_ready)
        return self._java_ready

    def _get_active_epoch(self) -> int | None:
        if self._active_token is not None and self._host_epoch > 0:
            return self._host_epoch
        return None

    def _update_host_epoch(self, candidate: int | None) -> int:
        if (
            candidate is not None
            and not isinstance(candidate, bool)
            and isinstance(candidate, int)
            and candidate > self._host_epoch
        ):
            self._host_epoch = candidate
        self._sync_engine.set_expected_epoch(self._get_active_epoch())
        if self._ws_client is not None:
            self._ws_client.update_state(epoch=self._host_epoch)
        return self._host_epoch

    def _on_sync_epoch_stale(self, exc: EpochStaleError) -> None:
        self._update_host_epoch(exc.current_epoch)
        self._signal_hosting_lost(
            f"epoch_stale (server={exc.current_epoch})",
            offline_mode=True,
            skip_session_release=True,
        )

    # --- ClientContext & FailoverClientContext properties ---

    @property
    def settings(self) -> ClientSettings:
        """Validated client configuration."""
        return self._settings

    @property
    def host_id(self) -> str:
        """Unique identifier for this peer node."""
        return self._settings.host_id

    @property
    def host_epoch(self) -> int:
        """Highest monotonic Host fencing epoch observed by this peer."""
        return self._host_epoch

    @property
    def last_synced_rev(self) -> int:
        """Most recent snapshot revision committed or synchronized locally."""
        return self._last_synced_rev

    @property
    def failover_rank(self) -> PeerRankRole | int | None:
        """Current standby election role or numeric rank reported by Coordinator."""
        return self._failover_rank

    @property
    def heartbeat_interval(self) -> int:
        """Active Coordinator session heartbeat interval in seconds."""
        return self._heartbeat_interval

    @property
    def lock_timeout(self) -> int:
        """Active Coordinator session lease lock timeout in seconds."""
        return self._lock_timeout

    @property
    def ws_client(self) -> WsControlClient | None:
        """Active :class:`WsControlClient` instance, if initialized."""
        return self._ws_client

    @property
    def snapshot_manager(self) -> SnapshotManager | None:
        """Active :class:`SnapshotManager` instance, if initialized."""
        return self._snapshot_manager

    @property
    def standby_manager(self) -> StandbyManager | None:
        """Active :class:`StandbyManager` instance, if initialized."""
        return self._standby_manager

    @property
    def snapshots_unsupported(self) -> bool:
        """``True`` when the Coordinator rejected v3 snapshot routes (degraded to v2)."""
        return self._snapshots_unsupported

    @property
    def sse_unsupported(self) -> bool:
        """``True`` when the Coordinator rejected ``GET /world/events`` (degraded to polling)."""
        return self._sse_unsupported

    @property
    def last_sse_event_id(self) -> str | None:
        """Most recent SSE ``Last-Event-ID`` seen on ``GET /world/events``."""
        return self._last_sse_event_id

    @property
    def is_handoff_promoted_active(self) -> bool:
        """``True`` while a WS handoff promotion has already synced and started live hosting."""
        return self._handoff_promoted_active

    @property
    def is_hosting_started(self) -> bool:
        """``True`` while local Host services are active."""
        return self._hosting_started

    @property
    def participant_poll_interval(self) -> float:
        """Seconds between Participant manifest/status polls."""
        return self._settings.participant_poll_interval

    @property
    def error_backoff_seconds(self) -> float:
        """Base delay in seconds used by the ERROR state handler."""
        return self._settings.error_backoff_seconds

    @property
    def hosting_lost(self) -> asyncio.Event:
        """Event signalled when heartbeat, WS lease, or watcher detects loss of Host lease."""
        return self._hosting_lost

    @property
    def stop_requested(self) -> asyncio.Event:
        """Event signalled when graceful shutdown has been requested."""
        return self._stop_requested

    def request_stop(self) -> None:
        """Request graceful termination of the state machine and background tasks."""
        self._stop_requested.set()
        self.trigger_wakeup("stop")

    def trigger_wakeup(self, reason: str) -> None:
        """Wake the state machine early with priority resolution for concurrent events."""
        current = self._wakeup_reason
        if current is None or _WAKEUP_PRIORITY.get(reason, 10) >= _WAKEUP_PRIORITY.get(current, 10):
            self._wakeup_reason = reason
        self._wakeup_event.set()

    async def wait_for_wakeup(self, timeout: float) -> str | None:
        """Wait up to ``timeout`` seconds for SSE/WS wakeup or stop request."""
        if self._stop_requested.is_set():
            return "stop"
        if self._wakeup_event.is_set():
            reason = self._wakeup_reason
            self._wakeup_event.clear()
            self._wakeup_reason = None
            return reason
        if timeout <= 0:
            return None
        stop_wait = asyncio.create_task(self._stop_requested.wait())
        wake_wait = asyncio.create_task(self._wakeup_event.wait())
        try:
            await asyncio.wait(
                {stop_wait, wake_wait},
                timeout=timeout,
                return_when=asyncio.FIRST_COMPLETED,
            )
        finally:
            for task in (stop_wait, wake_wait):
                if not task.done():
                    task.cancel()
            await asyncio.gather(stop_wait, wake_wait, return_exceptions=True)

        if self._stop_requested.is_set():
            return "stop"
        if self._wakeup_event.is_set():
            reason = self._wakeup_reason
            self._wakeup_event.clear()
            self._wakeup_reason = None
            return reason
        return None

    def get_failover_rank(self) -> PeerRankRole | int | None:
        """Return current election role or rank (``None`` when unranked / v2)."""
        return self._failover_rank

    @property
    def java_ready(self) -> bool:
        """Whether a working Java runtime was detected during environment initialization."""
        return self._java_ready

    @property
    def sync_lease(self) -> bool:
        """Whether Coordinator granted this standby peer a periodic background sync lease."""
        return self._sync_lease

    def should_claim_host(self) -> bool:
        """Return ``True`` when opted in and not yielding after a coordinated handoff."""
        if not self._settings.opt_in_host:
            return False
        if self._pending_promote_payload is not None:
            return True
        return time.monotonic() >= self._handoff_cooldown_until

    def should_sync_in_participant(self) -> bool:
        """Return ``True`` when this Participant should run periodic background sync."""
        return self._sync_lease

    def should_suppress_participant_poll(self) -> bool:
        """Suppress 2s HTTP session-status polls when ``sync_lease=False`` and WS+SSE healthy."""
        return (
            not self._sync_lease
            and self._ws_client is not None
            and self._ws_client.is_connected
            and self._sse_connected
            and not self._sse_unsupported
        )

    async def on_state_transition(
        self,
        previous: ClientState,
        current: ClientState,
    ) -> None:
        """Keep WebSocket control role synced with state-machine lifecycle transitions."""
        del previous
        if current == ClientState.HOSTING:
            self._sync_ws_state()
        elif current in (ClientState.PARTICIPANT, ClientState.DISCOVERY):
            self._sync_ws_state(clear_token=self._active_token is None)

    def _signal_hosting_lost(
        self,
        reason: str,
        *,
        offline_mode: bool,
        skip_session_release: bool,
    ) -> None:
        if not self._hosting_lost.is_set():
            self._hosting_lost_reason = reason
            self._hosting_lost_offline = offline_mode
            self._hosting_lost_skip_release = skip_session_release
            self._last_reauthed_ws = None
            if skip_session_release and self._ws_client is not None:
                self._ws_client.update_state(
                    role="standby" if self._failover_rank in ("standby", 2) else "participant",
                    clear_session_token=True,
                )
            self._hosting_lost.set()
            self.trigger_wakeup("hosting_lost")

    def consume_hosting_lost_reason(self) -> tuple[str | None, bool, bool]:
        """Return ``(reason, offline_mode, skip_session_release)`` and reset the signal."""
        result = (
            self._hosting_lost_reason,
            self._hosting_lost_offline,
            self._hosting_lost_skip_release,
        )
        self._hosting_lost.clear()
        self._hosting_lost_reason = None
        self._hosting_lost_offline = False
        self._hosting_lost_skip_release = False
        return result

    # --- World config caching ---

    def invalidate_world_config_cache(self) -> None:
        """Force the next :meth:`_refresh_world_config` call to query the Coordinator."""
        self._world_config_fetched_mono = None

    async def _refresh_world_config(
        self,
        *,
        force: bool = False,
    ) -> WorldSyncConfigResponse | None:
        _, tunnel_manager = self._ensure_managers()
        now = time.monotonic()
        if (
            not force
            and self._world_config is not None
            and self._world_config_fetched_mono is not None
            and self._world_config_cache_ttl > 0
            and (now - self._world_config_fetched_mono) < self._world_config_cache_ttl
        ):
            return self._world_config

        try:
            config = await self._coordinator.get_world_config()
        except CoordinatorError as exc:
            self._log.warning("[Config] Unable to fetch world config from server: %s", exc)
            return self._world_config

        self._world_config = config
        self._world_config_fetched_mono = now
        policy = self._sync_engine.update_policy(config)
        if self._snapshot_manager is not None:
            self._snapshot_manager._policy = policy
        try:
            tunnel_manager.update_config(TunnelConfig.from_world_config(config))
        except ValueError as exc:
            self._log.error("[Config] Ignoring invalid tunnel config from server: %s", exc)
        return config

    # --- ClientContext lifecycle methods ---

    async def initialize_environment(self) -> None:
        """Fetch Coordinator config, probe Java once, sync ``cloudflared`` if opted in."""
        _, tunnel_manager = self._ensure_managers()
        await anyio.to_thread.run_sync(
            lambda: self._settings.watch_dir.mkdir(parents=True, exist_ok=True)
        )
        await self._probe_java_once()

        config = await self._refresh_world_config(force=True)
        if not tunnel_manager.has_cloudflared() and self._settings.allow_world_cloudflared:
            self._log.info("[Init] cloudflared binary not found; running priority sync...")
            try:
                await self._sync_engine.sync_priority(["cloudflared-tunnel/*"], config=config)
            except CoordinatorError as exc:
                self._log.warning("[Init] Priority sync failed: %s", exc)

        await tunnel_manager.start_participant_mode()

    async def check_session_status(self) -> SessionStatusResponse | None:
        """Return current Coordinator session lock status, or ``None`` on error."""
        try:
            return await self._coordinator.get_session_status()
        except UnauthorizedError as exc:
            self._log.error("[Session] Authentication rejected by server: %s", exc)
            return None
        except CoordinatorError as exc:
            self._log.debug("[Session] Unable to query session status: %s", exc)
            return None

    async def sync_world(self) -> SyncReport:
        """Download World updates using v3 delta snapshots plus protected/static policy manifest."""
        async with self._sync_lock:
            config = await self._refresh_world_config(force=False)
            mirror = bool(config.mirror_sync) if config is not None else False
            try:
                if self._should_use_delta_sync(config):
                    report = await self._sync_engine.sync_from_snapshot(
                        config=config,
                        mirror=mirror,
                        cache_dir=self._settings.cache_dir,
                    )
                    used_v2_fallback = bool(
                        getattr(self._sync_engine, "last_sync_used_v2_fallback", False)
                    )
                    detail = self._sync_engine.last_snapshot_detail
                    if used_v2_fallback:
                        if self._ws_client is not None and _supports_kwarg(
                            self._ws_client.update_state, "local_world_mb"
                        ):
                            self._ws_client.update_state(local_world_mb=None)
                        if not self._hosting_started and (
                            report.downloaded > 0 or report.deleted > 0
                        ):
                            await self._recycle_prewarmed_standby_jvm(
                                reason="world_policy_updated"
                            )
                    elif report.success and self._sync_engine.last_snapshot_rev > 0:
                        self._last_synced_rev = max(
                            self._last_synced_rev,
                            self._sync_engine.last_snapshot_rev,
                        )
                        if detail is not None and self._snapshot_manager is not None:
                            self._snapshot_manager.seed_from_snapshot(detail)
                        if self._ws_client is not None:
                            ws_updates: dict[str, Any] = {
                                "last_synced_rev": self._last_synced_rev,
                            }
                            if detail is not None and _supports_kwarg(
                                self._ws_client.update_state, "local_world_mb"
                            ):
                                total_raw = getattr(detail.summary, "total_raw_bytes", None)
                                if (
                                    isinstance(total_raw, int)
                                    and not isinstance(total_raw, bool)
                                    and total_raw >= 0
                                ):
                                    ws_updates["local_world_mb"] = min(
                                        MAX_PEER_DISK_MB, total_raw // (1024 * 1024)
                                    )
                            self._ws_client.update_state(**ws_updates)
                    # F-02: v3 snapshots exclude restricted/readonly files; reconcile them
                    # against the server manifest so Admin bans/OPs/configs/jars always propagate
                    # and locally tampered protected files never survive PRE_HOST_SYNC.
                    if not used_v2_fallback and self._sync_engine.last_snapshot_rev > 0:
                        protected_fn = getattr(
                            self._sync_engine, "sync_protected_from_server", None
                        )
                        static_fn = getattr(
                            self._sync_engine, "sync_static_files_from_server", None
                        )
                        protected: SyncReport | None = None
                        if callable(protected_fn):
                            protected = await protected_fn(config=config, mirror=mirror)
                        elif callable(static_fn):
                            protected = await static_fn(config=config)
                        if protected is not None:
                            if not self._hosting_started and (
                                protected.downloaded > 0 or protected.deleted > 0
                            ):
                                await self._recycle_prewarmed_standby_jvm(
                                    reason="protected_policy_updated"
                                )
                            merged_hashes = dict(report.manifest_hashes)
                            merged_hashes.update(protected.manifest_hashes)
                            report = SyncReport(
                                success=report.success and protected.success,
                                downloaded=report.downloaded + protected.downloaded,
                                uploaded=report.uploaded + protected.uploaded,
                                skipped=report.skipped + protected.skipped,
                                deleted=report.deleted + protected.deleted,
                                reverted=report.reverted + protected.reverted,
                                failed=[*report.failed, *protected.failed],
                                manifest_hashes=merged_hashes,
                                bytes_transferred=report.bytes_transferred
                                + protected.bytes_transferred,
                                total_candidates=report.total_candidates
                                + protected.total_candidates,
                            )
                    return report
                v2_report = await self._sync_engine.sync_from_server(config, mirror=mirror)
                if not self._hosting_started and (
                    v2_report.downloaded > 0 or v2_report.deleted > 0
                ):
                    await self._recycle_prewarmed_standby_jvm(reason="world_policy_updated")
                return v2_report
            except CoordinatorError as exc:
                self._log.error("[Sync] World sync failed: %s", exc)
                return SyncReport(success=False, failed=["<sync>"])

    async def ensure_participant_tunnel(self) -> None:
        """Ensure the Participant TCP access listener is active."""
        _, tunnel_manager = self._ensure_managers()
        await tunnel_manager.start_participant_mode()

    async def _call_heartbeat(self, token: str) -> Any:
        epoch = self._get_active_epoch()
        if epoch is not None and self._heartbeat_accepts_epoch:
            hb_fn: Any = self._coordinator.heartbeat
            return await hb_fn(token, expected_epoch=epoch)
        return await self._coordinator.heartbeat(token)

    def _apply_heartbeat_metadata(self, hb: Any) -> None:
        hb_interval = getattr(hb, "heartbeat_interval", None)
        if isinstance(hb_interval, int) and not isinstance(hb_interval, bool) and hb_interval > 0:
            self._heartbeat_interval = hb_interval
        lock_timeout = getattr(hb, "lock_timeout", None)
        if (
            isinstance(lock_timeout, int)
            and not isinstance(lock_timeout, bool)
            and lock_timeout > 0
        ):
            self._lock_timeout = lock_timeout
        hb_epoch = getattr(hb, "host_epoch", None)
        if isinstance(hb_epoch, int) and not isinstance(hb_epoch, bool) and hb_epoch >= 0:
            self._update_host_epoch(hb_epoch)

    async def claim_host_session(self) -> bool:
        """Claim the exclusive Lease Lock (or resume our own active lease on HTTP 409)."""
        if self._handoff_promoted_active and self._active_token is not None:
            self._handoff_promoted_active = False
            if (
                self._ws_client is not None
                and self._ws_client.is_connected
                and self._last_reauthed_ws != (self._ws_client, self._active_token)
            ):
                await self._reauth_ws_control(self._active_token)
            self.start_heartbeat_monitor()
            return True

        try:
            claimed = await self._coordinator.claim_session(self.host_id)
        except EpochStaleError as exc:
            self._update_host_epoch(exc.current_epoch)
            self._log.warning(
                "[Session] Claim rejected with stale epoch (server=%d).",
                exc.current_epoch,
            )
            return False
        except ConflictError:
            self._log.warning("[Session] Lease already held; checking if we can resume...")
            return await self._try_resume_session()
        except (UnauthorizedError, ForbiddenError) as exc:
            self._log.error("[Session] Not authorized to claim host session: %s", exc)
            return False
        except CoordinatorError as exc:
            self._log.warning("[Session] Failed to claim session: %s", exc)
            return False

        cleaned_token = claimed.token.strip()
        if not cleaned_token or any(
            ord(ch) < 0x20 or 0x7F <= ord(ch) <= 0x9F for ch in cleaned_token
        ):
            self._log.error("[Session] Coordinator returned an invalid session token.")
            return False

        self._active_token = cleaned_token
        self._last_reauthed_ws = None
        self._heartbeat_interval = claimed.heartbeat_interval
        self._lock_timeout = claimed.lock_timeout
        self._handoff_flushed = False
        self._pending_promote_payload = None
        raw_slot_port = getattr(claimed, "slot_port", None)
        if (
            isinstance(raw_slot_port, int)
            and not isinstance(raw_slot_port, bool)
            and 1024 <= raw_slot_port <= 65535
        ):
            if self._pending_slot_port != raw_slot_port:
                self._pending_slot_name = None
            self._pending_slot_port = raw_slot_port
        raw_slot_name = getattr(claimed, "slot_name", None)
        if isinstance(raw_slot_name, str) and raw_slot_name.strip():
            with contextlib.suppress(ValueError):
                self._pending_slot_name = validate_safe_identifier(
                    raw_slot_name.strip(),
                    name="slot_name",
                )
        self._update_host_epoch(claimed.host_epoch)
        try:
            await anyio.to_thread.run_sync(self._token_store.save, cleaned_token)
        except (OSError, ValueError) as exc:
            self._log.warning("[Session] Unable to persist session token file: %s", exc)
        self._sync_ws_state()
        await self._reauth_ws_control(cleaned_token)

        self._log.info(
            "[Session] Claimed host lease (epoch=%d, heartbeat=%ds, lock_timeout=%ds).",
            self._host_epoch,
            self._heartbeat_interval,
            self._lock_timeout,
        )
        self.start_heartbeat_monitor()
        return True

    async def _try_resume_session(self) -> bool:
        existing_token = await anyio.to_thread.run_sync(self._token_store.load)
        if not existing_token:
            return False
        try:
            hb = await self._call_heartbeat(existing_token)
        except UnauthorizedError:
            await anyio.to_thread.run_sync(self._token_store.clear)
            return False
        except EpochStaleError as exc:
            self._update_host_epoch(exc.current_epoch)
            await anyio.to_thread.run_sync(self._token_store.clear)
            self._log.warning(
                "[Session] Resume rejected due to stale epoch (server=%d).",
                exc.current_epoch,
            )
            return False
        except CoordinatorError as exc:
            self._log.debug("[Session] Resume heartbeat failed: %s", exc)
            return False

        if hb.host_id != self.host_id:
            self._log.warning("[Session] Existing token belongs to a different host_id.")
            return False

        self._active_token = existing_token
        self._last_reauthed_ws = None
        self._handoff_flushed = False
        self._apply_heartbeat_metadata(hb)
        self._sync_ws_state()
        await self._reauth_ws_control(existing_token)
        self._log.info(
            "[Session] Resumed existing host session (epoch=%d, heartbeat=%ds, lock_timeout=%ds).",
            self._host_epoch,
            self._heartbeat_interval,
            self._lock_timeout,
        )
        self.start_heartbeat_monitor()
        return True

    def start_heartbeat_monitor(self) -> None:
        """Start the background heartbeat task (signals ``hosting_lost`` on failure)."""
        if self._heartbeat_task is not None and not self._heartbeat_task.done():
            return
        token = self._active_token
        if not token:
            return
        self._hosting_lost.clear()
        self._hosting_lost_reason = None
        self._heartbeat_task = asyncio.create_task(
            self._run_heartbeat_loop(token),
            name="peerhost-heartbeat",
        )
        self._log.debug("[Heartbeat] Started background monitor.")

    async def stop_heartbeat_monitor(self) -> None:
        """Cancel and await the heartbeat task (never self-cancels)."""
        task = self._heartbeat_task
        self._heartbeat_task = None
        if task is None or task is asyncio.current_task():
            return
        if not task.done():
            task.cancel()
        await asyncio.gather(task, return_exceptions=True)
        self._log.debug("[Heartbeat] Stopped background monitor.")

    def is_heartbeat_running(self) -> bool:
        """Return ``True`` if the background heartbeat monitor task is still running."""
        return self._heartbeat_task is not None and not self._heartbeat_task.done()

    async def _run_heartbeat_loop(self, token: str) -> None:
        """Periodically send heartbeats; signal ``hosting_lost`` instead of stopping self."""
        failures = 0
        max_retries = self._settings.heartbeat_max_retries
        try:
            while not self._stop_requested.is_set():
                try:
                    await asyncio.wait_for(
                        self._stop_requested.wait(),
                        timeout=float(self._heartbeat_interval),
                    )
                    return
                except TimeoutError:
                    pass

                try:
                    response = await self._call_heartbeat(token)
                except UnauthorizedError:
                    self._log.error("[Heartbeat] Session expired or revoked (401).")
                    await anyio.to_thread.run_sync(self._token_store.clear)
                    self._signal_hosting_lost(
                        "session unauthorized (401)",
                        offline_mode=True,
                        skip_session_release=True,
                    )
                    return
                except EpochStaleError as exc:
                    self._log.warning(
                        "[Heartbeat] Host epoch stale (local=%d, server=%d); demoting.",
                        self._host_epoch,
                        exc.current_epoch,
                    )
                    self._update_host_epoch(exc.current_epoch)
                    await anyio.to_thread.run_sync(self._token_store.clear)
                    self._signal_hosting_lost(
                        f"epoch_stale (server={exc.current_epoch})",
                        offline_mode=True,
                        skip_session_release=True,
                    )
                    return
                except (ServerError, NetworkError) as exc:
                    failures += 1
                    self._log.warning(
                        "[Heartbeat] Failure %d/%d: %s",
                        failures,
                        max_retries,
                        exc,
                    )
                    if failures >= max_retries:
                        self._signal_hosting_lost(
                            f"heartbeat failed {failures} consecutive times",
                            offline_mode=True,
                            skip_session_release=True,
                        )
                        return
                    continue
                except CoordinatorError as exc:
                    self._log.error("[Heartbeat] Fatal coordinator error: %s", exc)
                    self._signal_hosting_lost(
                        f"coordinator error ({exc.status_code})",
                        offline_mode=True,
                        skip_session_release=True,
                    )
                    return

                failures = 0
                if response.host_id != self.host_id:
                    self._log.error("[Heartbeat] Lease host_id mismatch detected.")
                    self._signal_hosting_lost(
                        "host_id mismatch",
                        offline_mode=False,
                        skip_session_release=True,
                    )
                    return
                self._apply_heartbeat_metadata(response)
        except asyncio.CancelledError:
            raise

    # --- Periodic & on-demand SnapshotManager orchestration ---

    def _effective_snapshot_interval(self, config: WorldSyncConfigResponse | None) -> int:
        if "snapshot_interval_seconds" in self._settings.model_fields_set:
            return self._settings.snapshot_interval_seconds
        if config is not None and config.snapshot_interval_seconds > 0:
            return config.snapshot_interval_seconds
        return self._settings.snapshot_interval_seconds

    async def _take_snapshot_locked(
        self,
        token: str,
        *,
        note: str = "",
        force: bool = False,
        allow_mass_delete: bool = False,
    ) -> SnapshotResult | None:
        mgr = self._ensure_snapshot_manager()
        if mgr is None:
            return None
        async with self._snapshot_lock:
            result = await mgr.take_snapshot(
                token,
                expected_epoch=self._host_epoch,
                note=note,
                allow_mass_delete=allow_mass_delete,
                force=force,
            )
            if result.committed and result.summary is not None:
                self._last_synced_rev = max(self._last_synced_rev, result.summary.rev)
                if self._ws_client is not None:
                    ws_updates: dict[str, Any] = {
                        "last_synced_rev": self._last_synced_rev,
                    }
                    if _supports_kwarg(self._ws_client.update_state, "local_world_mb"):
                        total_raw = getattr(result.summary, "total_raw_bytes", None)
                        if (
                            isinstance(total_raw, int)
                            and not isinstance(total_raw, bool)
                            and total_raw >= 0
                        ):
                            ws_updates["local_world_mb"] = min(
                                MAX_PEER_DISK_MB, total_raw // (1024 * 1024)
                            )
                    self._ws_client.update_state(**ws_updates)
            return result

    async def _run_snapshot_loop(self, token: str, interval_seconds: float) -> None:
        """Periodically commit quiesced delta snapshots while Host; degrade on v2 servers."""
        try:
            while not self._stop_requested.is_set() and not self._snapshot_stop_event.is_set():
                stop_wait = asyncio.create_task(self._stop_requested.wait())
                snap_wait = asyncio.create_task(self._snapshot_stop_event.wait())
                try:
                    done, pending = await asyncio.wait(
                        {stop_wait, snap_wait},
                        timeout=interval_seconds,
                        return_when=asyncio.FIRST_COMPLETED,
                    )
                    for task in pending:
                        task.cancel()
                    await asyncio.gather(*pending, return_exceptions=True)
                    if done:
                        return
                except asyncio.CancelledError:
                    for task in (stop_wait, snap_wait):
                        if not task.done():
                            task.cancel()
                    await asyncio.gather(stop_wait, snap_wait, return_exceptions=True)
                    raise

                if not self._hosting_started or self._snapshots_unsupported:
                    return

                try:
                    res = await self._take_snapshot_locked(token, note="periodic")
                    if res is not None and res.committed and res.summary is not None:
                        self._log.info(
                            "[Snapshot] Committed rev=%d (changed=%d, deleted=%d, "
                            "uploaded=%d B, quiesce=%.2fs).",
                            res.summary.rev,
                            res.changed_files,
                            res.deleted_files,
                            res.uploaded_bytes,
                            res.quiesce_seconds,
                        )
                except EpochStaleError as exc:
                    self._log.warning(
                        "[Snapshot] Stale host epoch (server=%d); demoting host.",
                        exc.current_epoch,
                    )
                    self._update_host_epoch(exc.current_epoch)
                    self._signal_hosting_lost(
                        f"epoch_stale (server={exc.current_epoch})",
                        offline_mode=True,
                        skip_session_release=True,
                    )
                    return
                except UnauthorizedError:
                    self._log.error("[Snapshot] Session unauthorized (401); demoting host.")
                    self._signal_hosting_lost(
                        "snapshot unauthorized (401)",
                        offline_mode=True,
                        skip_session_release=True,
                    )
                    return
                except CoordinatorError as exc:
                    if exc.status_code in _UNSUPPORTED_V3_STATUS_CODES:
                        self._snapshots_unsupported = True
                        self._log.info(
                            "[Snapshot] Coordinator returned HTTP %s; degrading to v2 watcher "
                            "sync.",
                            exc.status_code,
                        )
                        if self._hosting_started and self._watch_task is None:
                            self._start_watch_task(token)
                        return
                    self._log.warning("[Snapshot] Periodic snapshot failed: %s", exc)
                except SnapshotError as exc:
                    self._log.warning("[Snapshot] Skipped periodic snapshot: %s", exc)
        except asyncio.CancelledError:
            raise

    async def _stop_snapshot_task(self) -> None:
        self._snapshot_stop_event.set()
        task = self._snapshot_task
        self._snapshot_task = None
        if task is not None and task is not asyncio.current_task():
            if not task.done():
                task.cancel()
            await asyncio.gather(task, return_exceptions=True)

    # --- Standby prewarm & active world resolution ---

    def _resolve_active_world_name(self) -> str:
        return _read_level_name_from_properties(
            self._settings.watch_dir,
            default="world",
        )

    def _resolve_local_game_port(self) -> int:
        if self._settings.local_game_port is not None:
            return self._settings.local_game_port
        return _read_server_port_from_properties(self._settings.watch_dir, default=25565)

    async def _recycle_prewarmed_standby_jvm(self, *, reason: str) -> bool:
        """Stop an idle prewarmed standby JVM so updated policy/plugins load cleanly on promote."""
        if self._hosting_started:
            return False
        if self._game_server is None or not self._game_server.is_running():
            return False
        if self._settings.standby_mode == "off" and self._standby_manager is None:
            return False
        self._log.info(
            "[Standby] Recycling idle prewarmed standby JVM (%s) to avoid stale JVM state.",
            reason,
        )
        await self._game_server.stop()
        if self._standby_manager is not None:
            with contextlib.suppress(Exception):
                await self._standby_manager.close()
        return True

    async def prewarm_standby(self) -> bool:
        """Pre-warm JVM / ``hot_paper`` standby process with ephemeral HMAC secret env."""
        if self._stop_requested.is_set() or self._hosting_started:
            return False
        if self._settings.standby_mode == "off":
            return False
        async with self._sync_lock:
            if self._stop_requested.is_set() or self._hosting_started:
                return False
            standby = self._ensure_standby_manager()
            if standby.mode == "off":
                return False
            game_server, _ = self._ensure_managers()
            config = await self._refresh_world_config(force=False)
            if config is None:
                return False
            try:
                return await standby.prewarm(game_server, config)
            except (StandbyError, CommandValidationError, FileNotFoundError, OSError) as exc:
                self._log.warning(
                    "[Standby] Prewarm failed (%s); will cold-start on failover.", exc
                )
                return False

    def _schedule_prewarm_standby(self) -> None:
        if self._hosting_started or self._settings.standby_mode == "off":
            return
        if self._prewarm_task is not None and not self._prewarm_task.done():
            return
        self._prewarm_task = asyncio.create_task(
            self.prewarm_standby(),
            name="peerhost-standby-prewarm",
        )

    # --- SSE background listener (Last-Event-ID + bounded backoff) ---

    def start_sse_listener(self) -> asyncio.Task[None] | None:
        """Start the background SSE event stream task when using :class:`DeltaCoordinatorPort`."""
        if self._sse_unsupported or not isinstance(self._coordinator, DeltaCoordinatorPort):
            return None
        if self._sse_task is not None and not self._sse_task.done():
            return self._sse_task
        self._sse_stop_event.clear()
        self._sse_task = asyncio.create_task(
            self._run_sse_loop(),
            name="peerhost-sse-events",
        )
        return self._sse_task

    async def stop_sse_listener(self) -> None:
        """Stop the background SSE event listener cleanly."""
        self._sse_stop_event.set()
        self._sse_connected = False
        task = self._sse_task
        self._sse_task = None
        if task is not None and task is not asyncio.current_task():
            if not task.done():
                task.cancel()
            await asyncio.gather(task, return_exceptions=True)

    async def handle_sse_event(self, event: SseEvent) -> None:
        """Process a single SSE event from ``GET /world/events``."""
        valid_id = validate_sse_event_id(event.id, strip_whitespace=True)
        if valid_id is not None:
            self._last_sse_event_id = valid_id

        payload: dict[str, Any] = {}
        if event.data:
            try:
                parsed = json.loads(event.data)
                if isinstance(parsed, dict):
                    payload = parsed
            except ValueError:
                payload = {}

        ev_name = event.event.strip()
        raw_epoch = payload.get("host_epoch", payload.get("epoch"))
        ev_epoch = (
            raw_epoch
            if isinstance(raw_epoch, int) and not isinstance(raw_epoch, bool) and raw_epoch >= 0
            else None
        )

        if ev_name in ("session_released", "session_expired"):
            if ev_epoch is not None:
                self._update_host_epoch(ev_epoch)
            self.trigger_wakeup(ev_name)
            return

        if ev_name == "session_claimed":
            claimed_host = payload.get("host_id")
            if isinstance(claimed_host, str) and claimed_host and claimed_host != self.host_id:
                self._handoff_cooldown_until = 0.0
            if (
                self._hosting_started
                and ev_epoch is not None
                and ev_epoch > self._host_epoch
            ):
                self._update_host_epoch(ev_epoch)
                self._signal_hosting_lost(
                    f"epoch_stale (server={ev_epoch})",
                    offline_mode=True,
                    skip_session_release=True,
                )
                return
            if ev_epoch is not None:
                self._update_host_epoch(ev_epoch)
            return

        if ev_name == "snapshot_committed":
            raw_rev = payload.get("rev")
            rev_val = (
                raw_rev
                if isinstance(raw_rev, int) and not isinstance(raw_rev, bool) and raw_rev >= 0
                else None
            )
            if (
                not self._hosting_started
                and self._sync_lease
                and (rev_val is None or rev_val > self._last_synced_rev)
            ):
                self.trigger_wakeup("snapshot_committed")
            return

        if ev_name == "handoff_state":
            phase = payload.get("phase")
            if phase in ("COMPLETE", "ABORT", "IDLE"):
                self._handoff_cooldown_until = 0.0
            self.trigger_wakeup("handoff_state")
            return

        if ev_name == "standby_ranked":
            entries = (
                payload.get("rankings")
                or payload.get("peers")
                or payload.get("ranks")
            )
            if isinstance(entries, list):
                for entry in entries:
                    if not isinstance(entry, dict) or entry.get("host_id") != self.host_id:
                        continue
                    role = entry.get("role")
                    rank = entry.get("rank")
                    if role in ("active", "standby", "fallback", "candidate", "ineligible"):
                        self._failover_rank = role
                    elif isinstance(rank, int) and not isinstance(rank, bool) and rank >= 1:
                        self._failover_rank = rank
                    raw_lease = entry.get("sync_lease")
                    self._sync_lease = raw_lease if isinstance(raw_lease, bool) else True
                    break
            self._sync_ws_state()
            if self._failover_rank in ("standby", 2) and not self._hosting_started:
                self._schedule_prewarm_standby()
            self.trigger_wakeup("standby_ranked")
            return

        if ev_name == "resync_required":
            self.invalidate_world_config_cache()
            self._sync_engine.invalidate_snapshot_cache()
            if not self._hosting_started:
                async with self._sync_lock:
                    await self._recycle_prewarmed_standby_jvm(reason="resync_required")
            self.trigger_wakeup("resync_required")

    async def _run_sse_loop(self) -> None:
        if not isinstance(self._coordinator, DeltaCoordinatorPort):
            return
        coordinator: DeltaCoordinatorPort = self._coordinator
        delay = self._sse_reconnect_base
        try:
            while not self._stop_requested.is_set() and not self._sse_stop_event.is_set():
                try:
                    async for event in coordinator.stream_events(
                        last_event_id=self._last_sse_event_id,
                        token=self._active_token,
                    ):
                        self._sse_connected = True
                        delay = self._sse_reconnect_base
                        if self._stop_requested.is_set() or self._sse_stop_event.is_set():
                            return
                        await self.handle_sse_event(event)
                except asyncio.CancelledError:
                    raise
                except CoordinatorError as exc:
                    if exc.status_code in _UNSUPPORTED_V3_STATUS_CODES:
                        self._sse_unsupported = True
                        self._log.info(
                            "[SSE] Coordinator returned HTTP %s; degrading to polling.",
                            exc.status_code,
                        )
                        return
                    if exc.status_code in (400, 431) and self._last_sse_event_id is not None:
                        self._log.warning(
                            "[SSE] Clearing Last-Event-ID after Coordinator rejected "
                            "reconnect (HTTP %s).",
                            exc.status_code,
                        )
                        self._last_sse_event_id = None
                    self._log.debug(
                        "[SSE] Event stream interrupted (%s); reconnecting in %.2fs.",
                        exc,
                        delay,
                    )
                except Exception as exc:
                    self._log.debug(
                        "[SSE] Unexpected stream error (%s); reconnecting in %.2fs.",
                        type(exc).__name__,
                        delay,
                    )
                finally:
                    self._sse_connected = False

                if self._stop_requested.is_set() or self._sse_stop_event.is_set():
                    return
                try:
                    await asyncio.wait_for(self._sse_stop_event.wait(), timeout=delay)
                    return
                except TimeoutError:
                    delay = min(self._sse_reconnect_max, delay * 2.0)
        except asyncio.CancelledError:
            raise
        finally:
            self._sse_connected = False

    # --- WebSocket control callbacks & graceful handoff FSM ---

    def start_ws_control(self) -> asyncio.Task[None] | None:
        """Start :class:`WsControlClient` when ``ws_enabled=True`` and supported."""
        if not self._settings.ws_enabled:
            return None
        ws = self._ensure_ws_client()
        if ws.ws_unsupported:
            return None
        return ws.start()

    async def stop_ws_control(self) -> None:
        """Stop the WebSocket control client if initialized."""
        if self._ws_client is not None:
            await self._ws_client.stop()

    def _handle_game_stdout_line(self, line: str) -> None:
        if self._ws_client is not None and self._hosting_started:
            clean = sanitize_terminal_text(line, allow_newlines=False).strip()
            if clean:
                self._ws_client.send_console_log(clean, stream="stdout")

    def _on_ws_lease_lost(self, reason: str) -> None:
        """Asymmetric local lease ``T_local < T_coord`` self-demotion trigger."""
        self._log.warning("[WS] Self-demoting Host due to '%s'.", reason)
        self._signal_hosting_lost(
            reason,
            offline_mode=True,
            skip_session_release=True,
        )

    def _on_ws_epoch_stale(self, payload: dict[str, Any]) -> None:
        raw_epoch = payload.get("current_epoch")
        if isinstance(raw_epoch, int) and not isinstance(raw_epoch, bool) and raw_epoch >= 0:
            self._update_host_epoch(raw_epoch)
        if self._hosting_started:
            self._signal_hosting_lost(
                f"epoch_stale (server={self._host_epoch})",
                offline_mode=True,
                skip_session_release=True,
            )

    def _on_ws_unsupported(self, status_code: int) -> None:
        self._log.info(
            "[WS] Control channel unavailable (HTTP %d); using HTTP heartbeat fallback.",
            status_code,
        )

    async def _on_ws_prepare_standby(self, payload: dict[str, Any]) -> None:
        del payload
        self._failover_rank = "standby"
        self._sync_lease = True
        self._sync_ws_state()
        if not self._hosting_started:
            self.trigger_wakeup("snapshot_committed")
            self._schedule_prewarm_standby()

    async def _on_ws_handoff_drain(self, payload: dict[str, Any]) -> None:
        ws = self._ws_client
        msg_epoch = payload.get("epoch")
        if not self._hosting_started or self._active_token is None:
            if ws is not None:
                await ws.send_handoff_ack("DRAINING", ok=False, error="not_active_host")
            return
        if (
            msg_epoch is not None
            and (
                isinstance(msg_epoch, bool)
                or not isinstance(msg_epoch, int)
                or msg_epoch != self._host_epoch
            )
        ):
            if ws is not None:
                await ws.send_handoff_ack("DRAINING", ok=False, error="epoch_mismatch")
            return
        if self._game_server is not None and self._game_server.is_running():
            with contextlib.suppress(ValueError, OSError):
                await self._game_server.send_command(
                    "say Coordinated host handoff starting; saving world..."
                )
        if ws is not None:
            await ws.send_handoff_ack("DRAINING", ok=True, rev=self._last_synced_rev)

    async def _flush_world_for_handoff(self, token: str, *, note: str) -> int:
        """Flush game server saves and commit final delta snapshot (or v2 upload)."""
        if self._should_use_delta_snapshots():
            try:
                res = await self._take_snapshot_locked(token, note=note, force=True)
                if res is not None and res.summary is not None:
                    return res.summary.rev
                return self._last_synced_rev
            except CoordinatorError as exc:
                if exc.status_code not in _UNSUPPORTED_V3_STATUS_CODES:
                    raise
                self._snapshots_unsupported = True

        await self._flush_game_server_save(timeout=15.0)
        await self._sync_engine.wait_for_pending_uploads(timeout=15.0)
        await self._sync_engine.scan_and_upload(
            token,
            expected_epoch=self._get_active_epoch(),
            phase_name="Handoff Final Sync",
        )
        return self._last_synced_rev

    async def _on_ws_handoff_flush(self, payload: dict[str, Any]) -> None:
        async with self._handoff_lock:
            ws = self._ws_client
            token = self._active_token
            if not self._hosting_started or token is None:
                if ws is not None:
                    await ws.send_handoff_ack("FLUSHING", ok=False, error="not_active_host")
                return
            msg_epoch = payload.get("epoch")
            if (
                msg_epoch is not None
                and (
                    isinstance(msg_epoch, bool)
                    or not isinstance(msg_epoch, int)
                    or msg_epoch != self._host_epoch
                )
            ):
                if ws is not None:
                    await ws.send_handoff_ack("FLUSHING", ok=False, error="epoch_mismatch")
                return

            target = str(payload.get("target_host_id") or "standby")
            safe_target = sanitize_terminal_text(target, allow_newlines=False).strip()[:64]
            try:
                final_rev = await self._flush_world_for_handoff(
                    token,
                    note=f"handoff->{safe_target}",
                )
            except EpochStaleError as exc:
                self._update_host_epoch(exc.current_epoch)
                if ws is not None:
                    await ws.send_handoff_ack("FLUSHING", ok=False, error="epoch_stale")
                self._signal_hosting_lost(
                    f"epoch_stale (server={exc.current_epoch})",
                    offline_mode=True,
                    skip_session_release=True,
                )
                return
            except Exception as exc:
                self._log.error("[Handoff] Final flush failed: %s", exc)
                if ws is not None:
                    await ws.send_handoff_ack(
                        "FLUSHING",
                        ok=False,
                        error=f"flush_failed: {type(exc).__name__}",
                    )
                return

            self._handoff_flushed = True
            self._handoff_cooldown_until = time.monotonic() + self._handoff_cooldown_seconds
            if ws is not None:
                await ws.send_handoff_ack("FLUSHING", ok=True, rev=final_rev)
            self._signal_hosting_lost(
                "handoff_demote",
                offline_mode=False,
                skip_session_release=True,
            )

    async def handle_handoff_start(self, payload: dict[str, Any]) -> None:
        """Execute combined drain + save-flush + final snapshot handoff sequence."""
        await self._on_ws_handoff_drain(payload)
        if self._hosting_started and not self._hosting_lost.is_set():
            await self._on_ws_handoff_flush(payload)

    async def _on_ws_promote(self, payload: dict[str, Any]) -> None:
        if self._stop_requested.is_set() or self._hosting_started:
            self._log.warning(
                "[Failover] Rejecting promote frame because client is stopping or already hosting."
            )
            ws = self._ws_client
            if ws is not None:
                with contextlib.suppress(Exception):
                    await ws.send_handoff_ack(
                        "PROMOTING",
                        ok=False,
                        error="stopping_or_already_hosting",
                    )
            return

        if not self._settings.opt_in_host:
            self._pending_promote_payload = None
            self._pending_slot_port = None
            self._pending_slot_name = None
            self._handoff_promoted_active = False
            self._log.warning(
                "[Failover] Rejecting promote frame because opt_in_host is disabled."
            )
            ws = self._ws_client
            if ws is not None:
                await ws.send_handoff_ack(
                    "PROMOTING",
                    ok=False,
                    error="opt_in_host_disabled",
                )
            return

        self._failover_rank = "standby"
        self._sync_lease = True
        self._handoff_cooldown_until = 0.0
        self._pending_promote_payload = dict(payload)
        raw_slot_port = payload.get("slot_port")
        if (
            isinstance(raw_slot_port, int)
            and not isinstance(raw_slot_port, bool)
            and 1024 <= raw_slot_port <= 65535
        ):
            if self._pending_slot_port != raw_slot_port:
                self._pending_slot_name = None
            self._pending_slot_port = raw_slot_port
        raw_slot_name = payload.get("slot_name")
        if isinstance(raw_slot_name, str) and raw_slot_name.strip():
            with contextlib.suppress(ValueError):
                self._pending_slot_name = validate_safe_identifier(
                    raw_slot_name.strip(),
                    name="slot_name",
                )

        is_handoff = payload.get("reason") == "handoff" or payload.get("phase") == "PROMOTING"
        if not is_handoff:
            self.trigger_wakeup("promote")
            return

        async with self._handoff_lock:
            ws = self._ws_client
            if self._stop_requested.is_set() or self._hosting_started:
                self._log.warning(
                    "[Failover] Rejecting promote frame inside handoff lock "
                    "(stopping or already hosting)."
                )
                if ws is not None:
                    with contextlib.suppress(Exception):
                        await ws.send_handoff_ack(
                            "PROMOTING",
                            ok=False,
                            error="stopping_or_already_hosting",
                        )
                return

            claimed_or_started = False
            try:
                report = await self.sync_world()
                if self._stop_requested.is_set():
                    raise RuntimeError("stopping_or_already_hosting")
                if not report.success:
                    raise RuntimeError(
                        f"pre-promote sync incomplete ({len(report.failed)} failed)"
                    )
                # Claim Lease Lock BEFORE sending handoff_ack(phase="PROMOTING", ok=True) (#127 #3).
                claimed = await self.claim_host_session()
                if not claimed or self._active_token is None:
                    raise RuntimeError("failed to claim host lease during handoff promotion")
                claimed_or_started = True
                if self._stop_requested.is_set():
                    raise RuntimeError("stopping_or_already_hosting")
                started = await self.start_hosting_services(
                    known_server_hashes=report.manifest_hashes
                )
                if not started:
                    raise RuntimeError("failed to start hosting services during promotion")
                if self._stop_requested.is_set() or self._hosting_lost.is_set():
                    raise RuntimeError("hosting lost or stopping during promotion")
                self._handoff_promoted_active = True
                self._sync_ws_state()
                if ws is not None:
                    if ws.is_connected and self._last_reauthed_ws != (ws, self._active_token):
                        reauth_ok = await self._reauth_ws_control(self._active_token)
                        if not reauth_ok:
                            raise RuntimeError(
                                "failed to re-authenticate WS control socket during promotion"
                            )
                    if self._stop_requested.is_set() or self._hosting_lost.is_set():
                        raise RuntimeError("hosting lost or stopping during promotion")
                    ack_queued = await ws.send_handoff_ack(
                        "PROMOTING",
                        ok=True,
                        rev=self._last_synced_rev,
                    )
                    if not ack_queued:
                        raise RuntimeError("failed to enqueue PROMOTING handoff_ack")
                self.trigger_wakeup("promote")
            except asyncio.CancelledError:
                self._pending_promote_payload = None
                self._pending_slot_port = None
                self._pending_slot_name = None
                self._handoff_promoted_active = False
                if claimed_or_started:
                    if self._hosting_lost.is_set():
                        _, offline_mode, skip_release = self.consume_hosting_lost_reason()
                    else:
                        offline_mode, skip_release = (False, False)
                    with anyio.CancelScope(shield=True), contextlib.suppress(Exception):
                        await self.stop_hosting_services(
                            offline_mode=offline_mode,
                            skip_session_release=skip_release,
                        )
                raise
            except Exception as exc:
                self._pending_promote_payload = None
                self._pending_slot_port = None
                self._pending_slot_name = None
                self._handoff_promoted_active = False
                if claimed_or_started:
                    if self._hosting_lost.is_set():
                        _, offline_mode, skip_release = self.consume_hosting_lost_reason()
                    else:
                        offline_mode, skip_release = (False, False)
                    with contextlib.suppress(Exception):
                        await self.stop_hosting_services(
                            offline_mode=offline_mode,
                            skip_session_release=skip_release,
                        )
                self._log.error("[Handoff] Target promotion failed: %s", exc)
                if ws is not None:
                    with contextlib.suppress(Exception):
                        await ws.send_handoff_ack(
                            "PROMOTING",
                            ok=False,
                            error=sanitize_terminal_text(str(exc), allow_newlines=False)[:256],
                        )

    async def _on_ws_snapshot_request(self, note: str, actor: str) -> None:
        """Handle remote admin ``snapshot_request`` frames only while actively hosting."""
        token = self._active_token
        if (
            not self._hosting_started
            or token is None
            or self._hosting_lost.is_set()
            or self._handoff_flushed
        ):
            self._log.debug(
                "[Snapshot] Ignoring remote snapshot_request from %s (not actively hosting).",
                sanitize_terminal_text(actor, allow_newlines=False).strip()[:64] or "admin",
            )
            return
        if not self._should_use_delta_snapshots():
            self._log.debug("[Snapshot] Ignoring remote snapshot_request (delta sync disabled).")
            return
        clean_note = sanitize_terminal_text(note, allow_newlines=False).strip()[:256]
        try:
            res = await self._take_snapshot_locked(token, note=clean_note, force=True)
        except EpochStaleError as exc:
            self._on_sync_epoch_stale(exc)
            return
        except UnauthorizedError:
            self._signal_hosting_lost(
                "snapshot unauthorized (401)",
                offline_mode=True,
                skip_session_release=True,
            )
            return
        except CoordinatorError as exc:
            if exc.status_code in _UNSUPPORTED_V3_STATUS_CODES:
                self._snapshots_unsupported = True
            else:
                self._log.warning("[Snapshot] Remote snapshot_request failed: %s", exc)
            return
        except SnapshotError as exc:
            self._log.warning("[Snapshot] Remote snapshot_request skipped: %s", exc)
            return
        if res is not None and res.committed and res.summary is not None:
            self._log.info(
                "[Snapshot] Remote request committed rev=%d (changed=%d, uploaded=%d B).",
                res.summary.rev,
                res.changed_files,
                res.uploaded_bytes,
            )

    async def _on_ws_console_command(self, command: str) -> str:
        """Execute a validated remote admin console command (strictly fail-closed)."""
        if not self._settings.allow_remote_console:
            raise PermissionError("remote_console_disabled")
        if not self._hosting_started or self._hosting_lost.is_set() or self._handoff_flushed:
            raise RuntimeError("not_active_host")
        cleaned = validate_console_command(command, max_bytes=512)
        if self._game_server is not None and not self._game_server.is_running():
            raise RuntimeError("game_server_not_running")
        if self._settings.rcon_enabled and self._settings.rcon_password:
            cfg = RconConfig(
                host=self._settings.rcon_host,
                port=self._settings.rcon_port,
                password=self._settings.rcon_password,
            )
            client = AsyncRconClient(cfg)
            try:
                async with client:
                    return await client.command(cleaned)
            except RconError as exc:
                self._log.warning("[Console] RCON execution failed (%s); using stdin.", exc)
        if self._game_server is None or not self._game_server.is_running():
            raise RuntimeError("game_server_not_running")
        sent = await self._game_server.send_command(cleaned)
        if not sent:
            raise RuntimeError("stdin_send_failed")
        return f"Sent command: {cleaned}"

    # --- Hosting services startup & safe shutdown ---

    async def _flush_game_server_save(self, *, timeout: float = 15.0) -> bool:
        gs = self._game_server
        if gs is None or not gs.is_running():
            return False
        # Avoid stalling on a real GameServerManager that has not finished booting yet.
        if isinstance(gs, GameServerManager) and not gs.server_ready.is_set():
            return False
        flush_fn = getattr(gs, "flush_save_via_stdin", None)
        if callable(flush_fn):
            try:
                return bool(await flush_fn(timeout=timeout))
            except Exception as exc:
                self._log.debug("[GameServer] Save flush failed: %s", exc)
                return False
        return False

    async def start_hosting_services(
        self,
        known_server_hashes: Mapping[str, str] | None = None,
    ) -> bool:
        """Idempotently start World sync watcher, Minecraft server, Host tunnel, and snapshots."""
        async with self._hosting_start_lock:
            if self._hosting_started:
                return True

            prewarm = self._prewarm_task
            self._prewarm_task = None
            if prewarm is not None and prewarm is not asyncio.current_task():
                if not prewarm.done():
                    prewarm.cancel()
                await asyncio.gather(prewarm, return_exceptions=True)

            token = self._active_token or await anyio.to_thread.run_sync(self._token_store.load)
            if not token:
                self._log.error("[Client] Cannot start hosting services: missing session token.")
                return False
            self._active_token = token
            self._sync_engine.set_expected_epoch(self._get_active_epoch())

            game_server, tunnel_manager = self._ensure_managers()
            config = await self._refresh_world_config(force=False)
            if config is None:
                self._log.error("[Client] Cannot start hosting services without world config.")
                return False

            if not self._should_use_delta_snapshots():
                try:
                    scan_report = await self._sync_engine.scan_and_upload(
                        token,
                        known_hashes=known_server_hashes,
                        expected_epoch=self._get_active_epoch(),
                        phase_name="Initial Upload",
                    )
                    if not scan_report.success:
                        self._log.warning(
                            "[Sync] Initial upload finished with %d failed file(s).",
                            len(scan_report.failed),
                        )
                except UnauthorizedError:
                    self._signal_hosting_lost(
                        "initial upload unauthorized (401)",
                        offline_mode=True,
                        skip_session_release=True,
                    )
                    return False
                except EpochStaleError as exc:
                    self._on_sync_epoch_stale(exc)
                    return False

            interval = self._effective_snapshot_interval(config)
            use_delta_snapshots = self._should_use_delta_snapshots() and interval > 0
            if not use_delta_snapshots or _supports_kwarg(
                self._sync_engine.watch_and_sync, "revert_only"
            ):
                self._start_watch_task(token)
            else:
                self._log.debug(
                    "[Sync] V3 delta snapshots active; skipping concurrent v2 watch_and_sync loop."
                )

            try:
                if self._settings.standby_mode == "hot_paper" or (
                    self._standby_manager is not None and self._standby_manager.mode == "hot_paper"
                ):
                    standby = self._ensure_standby_manager()
                    world_name = self._resolve_active_world_name()
                    mode_used = await standby.ensure_warm_or_fallback(
                        game_server,
                        config,
                        world_name=world_name,
                    )
                    self._log.info(
                        "[GameServer] Started world '%s' via %s.",
                        world_name,
                        mode_used,
                    )
                else:
                    await game_server.start(config)
            except (StandbyError, CommandValidationError, FileNotFoundError, OSError) as exc:
                self._log.error("[GameServer] Failed to start server: %s", exc)
                return False

            if _supports_kwarg(tunnel_manager.start_host_mode, "epoch"):
                tunnel_kwargs: dict[str, Any] = {
                    "host_id": self.host_id,
                    "epoch": self._host_epoch,
                    "slot_port": self._pending_slot_port,
                }
                if self._pending_slot_name is not None and _supports_kwarg(
                    tunnel_manager.start_host_mode, "slot_name"
                ):
                    tunnel_kwargs["slot_name"] = self._pending_slot_name
                if _supports_kwarg(tunnel_manager.start_host_mode, "local_game_port"):
                    tunnel_kwargs["local_game_port"] = self._resolve_local_game_port()
                tunnel_ok = await tunnel_manager.start_host_mode(**tunnel_kwargs)
            else:
                tunnel_ok = await tunnel_manager.start_host_mode()
            self._pending_slot_port = None
            self._pending_slot_name = None
            if not tunnel_ok:
                self._log.error("[Tunnel] Host tunnel failed to start.")
                return False

            self._hosting_started = True
            self._handoff_flushed = False
            self._sync_ws_state()

            if use_delta_snapshots and self._should_use_delta_snapshots():
                self._ensure_snapshot_manager()
                self._snapshot_stop_event = asyncio.Event()
                self._snapshot_task = asyncio.create_task(
                    self._run_snapshot_loop(token, float(interval)),
                    name="peerhost-snapshot-loop",
                )

            self._log.info("[Client] Hosting services are active (epoch=%d).", self._host_epoch)
            return True

    async def stop_hosting_services(
        self,
        *,
        shutdown_access: bool = False,
        offline_mode: bool = False,
        skip_session_release: bool = False,
    ) -> None:
        """Stop all Host services cleanly with save-flush strictly before tunnel stop & release."""
        async with self._teardown_lock:
            token = self._active_token
            has_work = (
                self._hosting_started
                or self._watch_task is not None
                or self._snapshot_task is not None
                or self._heartbeat_task is not None
                or (self._game_server is not None and self._game_server.is_running())
                or (
                    self._tunnel_manager is not None
                    and (
                        self._tunnel_manager.is_host_running()
                        or (shutdown_access and self._tunnel_manager.is_access_running())
                    )
                )
            )
            if not has_work:
                if self._active_token is not None or self._last_reauthed_ws is not None:
                    self._active_token = None
                    self._last_reauthed_ws = None
                    self._sync_engine.set_expected_epoch(None)
                    self._sync_ws_state(clear_token=True)
                return

            self._log.info(
                "[Client] Stopping hosting services (offline_mode=%s)...",
                offline_mode,
            )

            # 1. Stop periodic snapshot loop so it cannot race with the shutdown flush.
            await self._stop_snapshot_task()

            # 2. If offline, halt watcher & discard pending uploads immediately; still flush local
            #    Minecraft world save to disk before stopping tunnel/process.
            if offline_mode:
                self._watch_stop_event.set()
                self._sync_engine.cancel_pending_uploads()
                await self._flush_game_server_save(timeout=5.0)
            elif token is not None and self._hosting_started and not self._handoff_flushed:
                # 2b. Flush world save & commit snapshot (or v2 flush+sync) BEFORE stopping
                #     tunnel & releasing the lease lock.
                snapshot_flushed = False
                if self._should_use_delta_snapshots():
                    try:
                        res = await self._take_snapshot_locked(
                            token,
                            note="shutdown-flush",
                            force=False,
                        )
                        if res is not None:
                            snapshot_flushed = True
                            if res.committed and res.summary is not None:
                                self._log.info(
                                    "[FinalSnapshot] Committed rev=%d (changed=%d, uploaded=%d B).",
                                    res.summary.rev,
                                    res.changed_files,
                                    res.uploaded_bytes,
                                )
                    except EpochStaleError as exc:
                        self._log.warning(
                            "[FinalSnapshot] Epoch stale (server=%d); skipping lease release.",
                            exc.current_epoch,
                        )
                        self._update_host_epoch(exc.current_epoch)
                        offline_mode = True
                        skip_session_release = True
                    except UnauthorizedError:
                        self._log.warning("[FinalSnapshot] Aborted: session unauthorized (401).")
                        offline_mode = True
                        skip_session_release = True
                    except CoordinatorError as exc:
                        if exc.status_code in _UNSUPPORTED_V3_STATUS_CODES:
                            self._snapshots_unsupported = True
                        else:
                            self._log.warning("[FinalSnapshot] Failed: %s", exc)
                    except SnapshotError as exc:
                        self._log.warning("[FinalSnapshot] Skipped: %s", exc)

                if not snapshot_flushed and not offline_mode:
                    await self._flush_game_server_save(timeout=15.0)
                    await self._sync_engine.wait_for_pending_uploads(timeout=30.0)
                    try:
                        report = await self._sync_engine.scan_and_upload(
                            token,
                            expected_epoch=self._get_active_epoch(),
                            phase_name="Final Sync",
                        )
                        self._log.info(
                            "[FinalSync] Uploaded %d file(s), skipped %d, failed %d.",
                            report.uploaded,
                            report.skipped,
                            len(report.failed),
                        )
                    except EpochStaleError as exc:
                        self._log.warning(
                            "[FinalSync] Epoch stale (server=%d); skipping lease release.",
                            exc.current_epoch,
                        )
                        self._update_host_epoch(exc.current_epoch)
                        offline_mode = True
                        skip_session_release = True
                    except UnauthorizedError:
                        self._log.warning("[FinalSync] Aborted: session unauthorized (401).")
                        offline_mode = True
                        skip_session_release = True
                    except CoordinatorError as exc:
                        self._log.warning("[FinalSync] Failed: %s", exc)

            # 3. Stop incoming player tunnel connections AFTER world save flush.
            if self._tunnel_manager is not None:
                await self._tunnel_manager.stop_host()
                if shutdown_access:
                    await self._tunnel_manager.stop_access()

            # 4. Stop Minecraft server cleanly so any exit-time chunks flush to disk.
            if self._game_server is not None:
                await self._game_server.stop()

            # 5. Stop filesystem watcher task.
            await self._stop_watch_task()

            # 6. Stop heartbeat monitor BEFORE releasing the session (avoids spurious 401).
            await self.stop_heartbeat_monitor()

            # 7. Release lease lock on the Coordinator Server.
            if not offline_mode and not skip_session_release and token is not None:
                try:
                    await self._coordinator.release_session(token)
                    self._log.info("[Session] Released host lease cleanly.")
                except (UnauthorizedError, NotFoundError):
                    self._log.debug("[Session] Lease was already expired or released.")
                except CoordinatorError as exc:
                    self._log.warning("[Session] Failed releasing lease: %s", exc)
                finally:
                    await anyio.to_thread.run_sync(self._token_store.clear)

            self._hosting_started = False
            self._handoff_flushed = False
            self._handoff_promoted_active = False
            self._active_token = None
            self._last_reauthed_ws = None
            self._sync_engine.set_expected_epoch(None)
            self._sync_ws_state(clear_token=True)

    async def fast_flush_stop(
        self,
        *,
        save_timeout: float = 2.0,
        exit_timeout: float = 2.5,
    ) -> None:
        """Bounded fast-flush shutdown used by Win32 ``CTRL_CLOSE_EVENT`` handlers."""
        self._stop_requested.set()
        self.trigger_wakeup("stop")
        token = self._active_token
        if self._hosting_started and token is not None and not self._handoff_flushed:
            if self._should_use_delta_snapshots():
                with contextlib.suppress(Exception):
                    await asyncio.wait_for(
                        self._take_snapshot_locked(token, note="win32-close-flush"),
                        timeout=save_timeout,
                    )
                    self._handoff_flushed = True
            else:
                with contextlib.suppress(Exception):
                    await asyncio.wait_for(
                        self._flush_game_server_save(timeout=save_timeout),
                        timeout=save_timeout,
                    )
        with contextlib.suppress(Exception):
            await asyncio.wait_for(self.stop(), timeout=max(0.5, exit_timeout + 1.0))

    def _start_watch_task(self, token: str) -> None:
        if self._watch_task is not None and not self._watch_task.done():
            return
        watch_kwargs: dict[str, Any] = {
            "on_session_lost": lambda: self._signal_hosting_lost(
                "watcher upload unauthorized (401)",
                offline_mode=True,
                skip_session_release=True,
            ),
            "on_epoch_stale": self._on_sync_epoch_stale,
        }
        if _supports_kwarg(self._sync_engine.watch_and_sync, "revert_only"):
            watch_kwargs["revert_only"] = self._should_use_delta_snapshots
        self._watch_stop_event = asyncio.Event()
        self._watch_task = asyncio.create_task(
            self._sync_engine.watch_and_sync(
                token,
                self._watch_stop_event,
                **watch_kwargs,
            ),
            name="peerhost-sync-watch",
        )

    async def _stop_watch_task(self) -> None:
        self._watch_stop_event.set()
        task = self._watch_task
        self._watch_task = None
        if task is not None:
            if not task.done():
                task.cancel()
            await asyncio.gather(task, return_exceptions=True)

    def is_host_tunnel_running(self) -> bool:
        """Return ``True`` when the Host tunnel process is alive (or ``provider == 'none'``)."""
        if self._tunnel_manager is None:
            return False
        if getattr(self._tunnel_manager, "provider", "cloudflared") == "none":
            return True
        return self._tunnel_manager.is_host_running()

    def is_game_server_running(self) -> bool:
        """Return ``True`` when the managed Minecraft server process is alive."""
        return self._game_server is not None and self._game_server.is_running()

    async def restart_game_server(self) -> bool:
        """Attempt to relaunch the Minecraft server with the last validated config."""
        if self._game_server is None or self._world_config is None:
            return False
        try:
            await self._game_server.stop()
            return await self._game_server.start(self._world_config)
        except (CommandValidationError, FileNotFoundError, OSError) as exc:
            self._log.error("[GameServer] Restart failed: %s", exc)
            return False

    def force_kill_game_server_sync(self) -> None:
        """Emergency synchronous process-tree kill used by Win32 console-close handler."""
        if self._game_server is not None:
            self._game_server.force_kill_sync()

    def force_kill_tunnels_sync(self) -> None:
        """Emergency synchronous tunnel process-tree kill used by Win32 console-close handler."""
        if self._tunnel_manager is not None:
            self._tunnel_manager.force_kill_all_sync()

    # --- Interactive command loop ---

    async def handle_command(self, raw_line: str) -> str:
        """Execute an interactive operator command and return a plain status message."""
        parts = raw_line.strip().split(maxsplit=1)
        if not parts:
            return ""
        cmd = parts[0].lower()
        arg = parts[1].strip() if len(parts) > 1 else ""

        if cmd in ("stop", "quit", "exit"):
            self.request_stop()
            return "Shutting down PeerHost client..."
        if cmd == "status":
            return (
                f"state={self.state_machine.current_state.name} "
                f"host_id={self.host_id} "
                f"game_running={self.is_game_server_running()} "
                f"host_tunnel={self.is_host_tunnel_running()} "
                f"epoch={self._host_epoch} "
                f"rev={self._last_synced_rev}"
            )
        if cmd == "help":
            return (
                "Commands: status, diag [upload], mc <server-command>, "
                "/snapshot [note], /handoff [target_peer_id], stop"
            )
        if cmd in ("diag", "/diag"):
            return await self._cmd_diag(arg)
        if cmd == "mc":
            if not arg:
                return "Usage: mc <command>"
            if self._game_server is None or not self._game_server.is_running():
                return "Game server is not currently running."
            try:
                sent = await self._game_server.send_command(arg)
            except ValueError as exc:
                return f"Invalid server command: {exc}"
            return f"Sent command to server: {arg}" if sent else "Failed to send command."
        if cmd in ("/snapshot", "snapshot"):
            return await self._cmd_snapshot(arg)
        if cmd in ("/handoff", "handoff"):
            return await self._cmd_handoff(arg)
        return f"Unknown command: {cmd}. Type 'help' for options."

    def ensure_diagnostics(self) -> ClientDiagnostics:
        """Lazily create and attach :class:`ClientDiagnostics` to this client's loggers."""
        if self._diagnostics is not None:
            return self._diagnostics

        send_fn = getattr(self._coordinator, "send_client_logs", None)
        ship_cb: Any = None
        if callable(send_fn):

            async def _ship(
                batch: ClientLogBatchRequest,
                token: str | None,
            ) -> ClientLogBatchResponse:
                res = await send_fn(batch, token=token)
                return (
                    res
                    if isinstance(res, ClientLogBatchResponse)
                    else ClientLogBatchResponse(accepted=0)
                )

            ship_cb = _ship

        def _state_snapshot() -> dict[str, Any]:
            return {
                "state": self.state_machine.current_state.name,
                "epoch": self._host_epoch,
                "rev": self._last_synced_rev,
                "request_id": getattr(self._coordinator, "last_request_id", None),
            }

        diag = ClientDiagnostics(
            self._settings,
            ship_fn=ship_cb,
            get_state=_state_snapshot,
            get_token=lambda: self._active_token,
        )
        self._diagnostics = diag
        self._ui.attach_handler(diag.handler)
        return diag

    async def _cmd_diag(self, arg: str) -> str:
        diag = self.ensure_diagnostics()
        cleaned = arg.strip()
        if cleaned.lower() == "upload":
            diag.record_manual_diagnostic("Operator triggered manual diagnostic upload")
            sent = await diag.flush_all(max_batches=5, force=True)
            if sent > 0:
                return (
                    f"Uploaded {sent} diagnostic log record(s) to Coordinator "
                    f"(session={diag.session_id})."
                )
            return (
                "Diagnostic snapshot spooled locally "
                "(Coordinator unreachable or remote logging disabled)."
            )
        out_path = Path(cleaned) if cleaned else None
        try:
            bundle = await anyio.to_thread.run_sync(diag.export_diagnostic_bundle, out_path)
        except OSError as exc:
            return f"Failed to export diagnostic bundle: {exc}"
        return f"Diagnostic bundle written to {bundle}"

    async def _cmd_snapshot(self, note: str) -> str:
        token = self._active_token
        if not self._hosting_started or token is None:
            return "Snapshot requires an active Host session."
        if len(note) > 512 or _CONTROL_CHAR_RE.search(note):
            return "Invalid snapshot note: must be <= 512 chars without control characters."

        if self._should_use_delta_snapshots():
            try:
                res = await self._take_snapshot_locked(token, note=note, force=True)
            except EpochStaleError as exc:
                self._on_sync_epoch_stale(exc)
                return f"Snapshot aborted: host epoch is stale (server epoch={exc.current_epoch})."
            except UnauthorizedError:
                self._signal_hosting_lost(
                    "snapshot unauthorized (401)",
                    offline_mode=True,
                    skip_session_release=True,
                )
                return "Snapshot aborted: session unauthorized (401)."
            except CoordinatorError as exc:
                if exc.status_code in _UNSUPPORTED_V3_STATUS_CODES:
                    self._snapshots_unsupported = True
                else:
                    return f"Snapshot failed: {exc}"
            except SnapshotError as exc:
                return f"Snapshot failed: {exc}"
            else:
                if res is not None and res.committed and res.summary is not None:
                    return (
                        f"Snapshot committed: rev={res.summary.rev} "
                        f"changed={res.changed_files} deleted={res.deleted_files} "
                        f"uploaded={res.uploaded_blobs} blobs ({res.uploaded_bytes} B)."
                    )
                return "Snapshot skipped: no world changes."

        await self._flush_game_server_save(timeout=15.0)
        try:
            report = await self._sync_engine.scan_and_upload(
                token,
                expected_epoch=self._get_active_epoch(),
                phase_name="Manual Sync",
            )
        except EpochStaleError as exc:
            self._on_sync_epoch_stale(exc)
            return f"Sync aborted: host epoch is stale (server epoch={exc.current_epoch})."
        except CoordinatorError as exc:
            return f"Snapshot fallback sync failed: {exc}"
        return (
            f"Delta snapshots unavailable; ran v2 sync "
            f"(uploaded={report.uploaded}, skipped={report.skipped}, failed={len(report.failed)})."
        )

    async def _cmd_handoff(self, raw_target: str) -> str:
        token = self._active_token
        if not self._hosting_started or token is None:
            return "Handoff requires an active Host session."

        target_peer_id: str | None = None
        if raw_target:
            try:
                target_peer_id = validate_safe_identifier(raw_target, name="target_host_id")
            except ValueError as exc:
                return f"Invalid target peer id: {exc}"
            if target_peer_id == self.host_id:
                return "Cannot hand off session to self."

        request_fn = getattr(self._coordinator, "request_handoff", None)
        if callable(request_fn):
            kwargs: dict[str, Any] = {
                "target_host_id": target_peer_id,
                "expected_epoch": self._host_epoch,
            }
            if _supports_kwarg(request_fn, "reason"):
                kwargs["reason"] = "cli"
            try:
                handoff_res = await request_fn(token, **kwargs)
            except EpochStaleError as exc:
                self._on_sync_epoch_stale(exc)
                return f"Handoff aborted: host epoch is stale (server epoch={exc.current_epoch})."
            except CoordinatorError as exc:
                if exc.status_code not in _UNSUPPORTED_V3_STATUS_CODES:
                    return f"Handoff request failed: {exc}"
                self._log.info(
                    "[Handoff] Coordinated handoff endpoint unavailable (HTTP %s); "
                    "falling back to local flush and session release.",
                    exc.status_code,
                )
            else:
                dest = target_peer_id or "auto"
                if getattr(handoff_res, "phase", None) == "ABORT":
                    err_detail = getattr(handoff_res, "error", None)
                    if err_detail:
                        safe_err = sanitize_terminal_text(
                            str(err_detail), allow_newlines=False
                        ).strip()[:256]
                        return f"Coordinated handoff aborted: {safe_err}"
                    return f"Coordinated handoff to {dest} aborted (epoch={self._host_epoch})."
                return f"Requested coordinated handoff to {dest} (epoch={self._host_epoch})."

        async with self._handoff_lock:
            if self._game_server is not None and self._game_server.is_running():
                with contextlib.suppress(ValueError, OSError):
                    await self._game_server.send_command(
                        "say Host handoff initiated; saving world..."
                    )
            dest = target_peer_id or "auto"
            try:
                final_rev = await self._flush_world_for_handoff(
                    token,
                    note=f"handoff->{dest}",
                )
            except EpochStaleError as exc:
                self._on_sync_epoch_stale(exc)
                return f"Handoff aborted: host epoch is stale (server epoch={exc.current_epoch})."
            except (SnapshotError, CoordinatorError) as exc:
                return f"Handoff flush failed: {exc}"

            self._handoff_flushed = True
            self._handoff_cooldown_until = time.monotonic() + self._handoff_cooldown_seconds
            self._signal_hosting_lost(
                "handoff_demote",
                offline_mode=False,
                skip_session_release=False,
            )
            return (
                f"Handoff flushed (rev={final_rev}, target={dest}, epoch={self._host_epoch}); "
                "releasing lease and stepping down to Participant mode."
            )

    async def _run_interactive_commands(self) -> None:
        if os.name != "posix" or not sys.stdin.isatty():
            return

        def _poll_stdin() -> str | None:
            ready, _, _ = select.select([sys.stdin], [], [], 0.25)
            if not ready:
                return None
            return sys.stdin.readline()

        while not self._stop_requested.is_set():
            try:
                line = await anyio.to_thread.run_sync(_poll_stdin)
            except (OSError, ValueError):
                return
            if line is None:
                continue
            if line == "":
                return
            reply = await self.handle_command(line)
            if reply:
                self._log.info("[Console] %s", reply)

    # --- Top-level start / stop lifecycle ---

    async def start(self) -> None:
        """Run orphan cleanup, open HTTP/SSE/WS channels, and execute the state machine."""
        self._loop = asyncio.get_running_loop()
        diag = self.ensure_diagnostics()
        diag.install_exception_hooks()
        self._ensure_managers()
        if self._cleanup_orphans_on_start and self._process_tracker is not None:
            orphans = await anyio.to_thread.run_sync(self._process_tracker.cleanup_orphans)
            if orphans:
                self._log.info("[ProcessTracker] Cleaned up %d orphan process(es).", len(orphans))

        if self._clear_on_start:
            self._ui.clear()
        self._ui.render_banner(self.host_id, server_url=self._settings.server_url)
        self._log.info("[Client] Starting PeerHost client...")

        remove_signals = self._install_signal_handlers(self._loop)
        await self._coordinator.open()
        await diag.start()
        self.start_sse_listener()
        self.start_ws_control()
        if self._enable_interactive_commands:
            self._command_task = asyncio.create_task(
                self._run_interactive_commands(),
                name="peerhost-interactive-cli",
            )
        try:
            await self.state_machine.run()
        finally:
            remove_signals()
            await self.stop()

    async def stop(self) -> None:
        """Gracefully stop CLI, background SSE/WS, standby, hosting services, and HTTP pool."""
        self._stop_requested.set()
        self.trigger_wakeup("stop")
        cmd_task = self._command_task
        self._command_task = None
        if cmd_task is not None:
            if not cmd_task.done():
                cmd_task.cancel()
            await asyncio.gather(cmd_task, return_exceptions=True)

        prewarm = self._prewarm_task
        self._prewarm_task = None
        if prewarm is not None:
            if not prewarm.done():
                prewarm.cancel()
            await asyncio.gather(prewarm, return_exceptions=True)

        await self.stop_sse_listener()
        if self._hosting_started or self._active_token is not None:
            # Active Host: flush final snapshot and release the lease BEFORE closing WS so
            # Coordinator does not misdiagnose clean shutdown as a crash (ws_disconnect).
            # _stop_requested is already set above, blocking any late promote frames.
            await self.stop_hosting_services(shutdown_access=True)
            await self.stop_ws_control()
        else:
            # Non-hosting Participant/Standby: close WS first so no late promote frame can
            # race shutdown, wait for any in-flight promotion to settle, then clean up.
            await self.stop_ws_control()
            async with self._handoff_lock:
                pass
            await self.stop_hosting_services(shutdown_access=True)
        if self._standby_manager is not None:
            await self._standby_manager.close()
        if self._diagnostics is not None:
            diag = self._diagnostics
            self._diagnostics = None
            await diag.aclose()
            self._ui.detach_handler(diag.handler)
        await self._coordinator.close()

    def _install_signal_handlers(self, loop: asyncio.AbstractEventLoop) -> Callable[[], None]:
        installed: list[signal.Signals] = []
        if sys.platform != "win32":
            for sig in (signal.SIGINT, signal.SIGTERM):
                try:
                    loop.add_signal_handler(sig, self.request_stop)
                    installed.append(sig)
                except (NotImplementedError, RuntimeError, ValueError):
                    continue

            def _remove_posix() -> None:
                for sig in installed:
                    with contextlib.suppress(NotImplementedError, RuntimeError, ValueError):
                        loop.remove_signal_handler(sig)

            return _remove_posix

        return _install_win32_close_handler(self, loop)


def _install_win32_close_handler(
    app: ClientApp,
    loop: asyncio.AbstractEventLoop,
) -> Callable[[], None]:
    if sys.platform != "win32":
        return lambda: None

    ctrl_close_event = 2
    windll: Any = getattr(ctypes, "windll", None)
    winfunctype: Any = getattr(ctypes, "WINFUNCTYPE", None)
    if windll is None or winfunctype is None:
        return lambda: None

    handler_type = winfunctype(ctypes.c_bool, ctypes.c_uint)

    def _emergency_kill() -> None:
        try:
            app.force_kill_game_server_sync()
        finally:
            app.force_kill_tunnels_sync()

    def _handler(ctrl_type: int) -> bool:
        if ctrl_type != ctrl_close_event:
            return False
        if loop.is_running():
            try:
                future = asyncio.run_coroutine_threadsafe(app.fast_flush_stop(), loop)
                future.result(timeout=6.0)
            except Exception:
                _emergency_kill()
        else:
            _emergency_kill()
        return True

    callback = handler_type(_handler)
    kernel32 = windll.kernel32
    kernel32.SetConsoleCtrlHandler(callback, True)

    def _remove() -> None:
        with contextlib.suppress(Exception):
            kernel32.SetConsoleCtrlHandler(callback, False)

    return _remove


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="peerhost-client",
        description="Run the PeerHost distributed Minecraft peer client.",
        allow_abbrev=False,
    )
    parser.add_argument(
        "--settings",
        type=Path,
        default=None,
        help="Optional path to client settings.json file.",
    )
    parser.add_argument(
        "--server-url",
        type=str,
        default=None,
        help="Override Coordinator Server base HTTPS URL.",
    )
    parser.add_argument(
        "--host-id",
        type=str,
        default=None,
        help="Override safe peer host_id identifier.",
    )
    parser.add_argument(
        "--watch-dir",
        type=Path,
        default=None,
        help="Override local World directory path.",
    )
    parser.add_argument(
        "--debug",
        action="store_true",
        default=None,
        help="Enable verbose DEBUG logging.",
    )
    parser.add_argument(
        "--allow-insecure-http",
        action="store_true",
        default=None,
        help="Allow cleartext http:// for non-localhost Coordinator URLs.",
    )
    parser.add_argument(
        "--clear",
        action="store_true",
        default=False,
        help="Clear the terminal screen before rendering the banner.",
    )
    parser.add_argument(
        "--no-interactive",
        action="store_true",
        default=False,
        help="Disable interactive terminal command prompt.",
    )
    parser.add_argument(
        "--export-diagnostics",
        nargs="?",
        const="",
        default=None,
        metavar="PATH",
        help="Export a redacted diagnostic .zip bundle (optionally to PATH) and exit.",
    )
    return parser


def _build_prune_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="peerhost-client prune-world",
        description=(
            "Offline safe Anvil chunk pruner and lossless .mca compactor "
            "(dry-run by default; pass --apply to write changes)."
        ),
        allow_abbrev=False,
    )
    parser.add_argument(
        "--world-dir",
        type=Path,
        default=None,
        help=(
            "Path to the offline Minecraft world directory "
            "(default: PEERHOST_WATCH_DIR or client/world)."
        ),
    )
    parser.add_argument(
        "--mode",
        choices=("safe", "aggressive"),
        default="safe",
        help=(
            "Pruning mode: 'safe' (InhabitedTime == 0) or "
            "'aggressive' (protected <= max seconds)."
        ),
    )
    parser.add_argument(
        "--max-inhabited-seconds",
        type=int,
        default=None,
        help=(
            "Maximum InhabitedTime in seconds eligible for pruning "
            "(default: 0 in safe mode, 60 in aggressive mode)."
        ),
    )
    parser.add_argument(
        "--buffer-radius",
        type=int,
        default=1,
        help="Cross-region Chebyshev neighbor buffer radius in chunks (default: 1).",
    )
    parser.add_argument(
        "--spawn-protect-radius",
        type=int,
        default=16,
        help="Spawn chunk protection radius in chunks (default: 16; 0 disables).",
    )
    parser.add_argument(
        "--max-delete-ratio",
        type=float,
        default=0.90,
        help="Abort before mutating any file if deletion ratio exceeds this limit (default: 0.90).",
    )
    mode_group = parser.add_mutually_exclusive_group()
    mode_group.add_argument(
        "--apply",
        action="store_true",
        default=False,
        help="Apply planned deletions and .mca compactions to disk (default is read-only dry-run).",
    )
    mode_group.add_argument(
        "--dry-run",
        action="store_true",
        default=False,
        help="Run in read-only dry-run mode without modifying any files (default).",
    )
    parser.add_argument(
        "--allow-high-delete",
        action="store_true",
        default=False,
        help="Override the max-delete-ratio safety abort limit.",
    )
    parser.add_argument(
        "--ignore-stale-lock",
        action="store_true",
        default=False,
        help=(
            "Proceed if an unlocked stale session.lock file exists "
            "(still refuses actively locked session.lock or running Java server)."
        ),
    )
    return parser


def _run_prune_world_cli(argv: Sequence[str]) -> None:
    """Execute the ``peerhost-client prune-world`` offline maintenance subcommand."""
    args = _build_prune_arg_parser().parse_args(argv)
    if args.world_dir is not None:
        world_dir: Path = args.world_dir
    else:
        env_watch = os.environ.get("PEERHOST_WATCH_DIR", "").strip()
        world_dir = Path(env_watch) if env_watch else default_client_base_dir() / "world"

    max_seconds = args.max_inhabited_seconds
    if max_seconds is None:
        max_seconds = 60 if args.mode == "aggressive" else 0
    if max_seconds < 0:
        print(
            "[Pruner] Invalid --max-inhabited-seconds: must be a non-negative integer.",
            file=sys.stderr,
        )
        raise SystemExit(2)

    try:
        options = PruneOptions(
            mode=args.mode,
            max_inhabited_ticks=max_seconds * 20,
            buffer_radius=args.buffer_radius,
            spawn_protect_radius=args.spawn_protect_radius,
            max_delete_ratio=args.max_delete_ratio,
            allow_high_delete=bool(args.allow_high_delete),
            dry_run=not bool(args.apply),
            ignore_stale_session_lock=bool(args.ignore_stale_lock),
        )
    except ValueError as exc:
        print(f"[Pruner] Invalid options: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc

    try:
        report = prune_world_offline(world_dir, options)
    except PrunerSafetyError as exc:
        safe_msg = sanitize_terminal_text(str(exc), allow_newlines=False)
        print(f"[Pruner] Safety error: {safe_msg}", file=sys.stderr)
        raise SystemExit(1) from exc
    except (ValueError, OSError) as exc:
        safe_msg = sanitize_terminal_text(str(exc), allow_newlines=False)
        print(f"[Pruner] Error: {safe_msg}", file=sys.stderr)
        raise SystemExit(1) from exc

    mode_banner = "DRY-RUN" if report.dry_run else "APPLY"
    safe_world = sanitize_terminal_text(str(report.world_dir), allow_newlines=False)
    print(f"PeerHost Offline Anvil Chunk Pruner [{mode_banner}]")
    print(f"World: {safe_world}")
    print(
        f"Mode: {report.mode} (max_inhabited_ticks={options.max_inhabited_ticks}, "
        f"buffer_radius={options.buffer_radius}, "
        f"spawn_protect_radius={options.spawn_protect_radius})"
    )
    for dim in report.dimensions:
        safe_name = sanitize_terminal_text(dim.name, allow_newlines=False)
        print(
            f"Dimension {safe_name}: regions_scanned={dim.regions_scanned}, "
            f"chunks={dim.chunks_total} (kept={dim.chunks_kept}, "
            f"buffered={dim.chunks_buffered}, deleted={dim.chunks_deleted}), "
            f"compacted={dim.regions_compacted}, deleted_regions={dim.regions_deleted}, "
            f"corrupt_regions={dim.regions_corrupt}, mcc_deleted={dim.mcc_deleted}, "
            f"bytes_saved={dim.bytes_saved}"
        )
    print(
        f"Summary: dimensions={len(report.dimensions)}, chunks={report.chunks_total}, "
        f"kept={report.chunks_kept}, buffered={report.chunks_buffered}, "
        f"deleted={report.chunks_deleted} ({report.delete_ratio * 100.0:.1f}%), "
        f"regions_compacted={report.regions_compacted}, "
        f"regions_deleted={report.regions_deleted}, "
        f"regions_corrupt={report.regions_corrupt}, mcc_deleted={report.mcc_deleted}, "
        f"bytes_before={report.bytes_before}, bytes_after={report.bytes_after}, "
        f"bytes_saved={report.bytes_saved}"
    )
    if report.dry_run and report.exceeds_max_delete_ratio:
        print(
            f"Warning: planned deletion ratio ({report.delete_ratio * 100.0:.1f}%) "
            f"exceeds max_delete_ratio ({options.max_delete_ratio * 100.0:.1f}%); "
            "--apply will abort unless --allow-high-delete is specified."
        )
    if report.dry_run:
        print("Dry-run only: no files were modified. Re-run with --apply to write changes.")


def main(argv: Sequence[str] | None = None) -> None:
    """Console script entrypoint for ``peerhost-client`` and ``client/client.py``."""
    raw_argv = list(sys.argv[1:] if argv is None else argv)
    if raw_argv and raw_argv[0] == "prune-world":
        _run_prune_world_cli(raw_argv[1:])
        return

    args = _build_arg_parser().parse_args(raw_argv)
    overrides: dict[str, Any] = {}
    if args.server_url is not None:
        overrides["server_url"] = args.server_url
    if args.host_id is not None:
        overrides["host_id"] = args.host_id
    if args.watch_dir is not None:
        overrides["watch_dir"] = args.watch_dir
    if args.debug is not None:
        overrides["debug"] = args.debug
    if args.allow_insecure_http is not None:
        overrides["allow_insecure_http"] = args.allow_insecure_http

    ui = ClientUI(debug=bool(args.debug))
    log = ui.get_logger("peerhost.client")

    try:
        settings = ClientSettings.load(args.settings, **overrides)
    except (ValidationError, ValueError, OSError) as exc:
        log.critical("[Client] Invalid configuration: %s", exc)
        raise SystemExit(2) from exc

    if args.export_diagnostics is not None:
        diag = ClientDiagnostics(settings, auto_open=False)
        try:
            out_path = Path(args.export_diagnostics) if args.export_diagnostics else None
            bundle = diag.export_diagnostic_bundle(out_path)
        except OSError as exc:
            log.critical("[Client] Failed to export diagnostic bundle: %s", exc)
            raise SystemExit(1) from exc
        finally:
            diag.close()
        ui.console.print(f"Diagnostic bundle written to: {bundle}")
        return

    ui.set_debug_mode(settings.debug)
    app = ClientApp(
        settings,
        ui=ui,
        clear_on_start=args.clear,
        enable_interactive_commands=not args.no_interactive,
    )

    try:
        asyncio.run(app.start())
    except KeyboardInterrupt:
        pass
    except Exception as exc:
        log.critical("[Client] Fatal error: %s", exc)
        raise SystemExit(1) from exc


__all__ = [
    "ClientApp",
    "main",
]
