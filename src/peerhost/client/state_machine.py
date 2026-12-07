"""PeerHost client finite-state machine coordinating Discovery, Participant, and Host modes.

Fixes over legacy ``client/state_machine.py``:
- Operates strictly through the public :class:`ClientContext` protocol (zero ``_private`` access).
- Implements an explicit ``_handle_error`` handler with bounded exponential backoff and
  automatic recovery to :attr:`ClientState.DISCOVERY` (eliminates tight infinite spin).
- Guarantees :meth:`ClientContext.stop_hosting_services` runs on **every** exit from
  :attr:`ClientState.HOSTING` (heartbeat lost, tunnel exited, server crashed, exception,
  stop request, or cancellation).
- Reacts immediately to :attr:`ClientContext.hosting_lost` set by the background heartbeat
  task instead of self-cancelling mid-cleanup.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable, Callable, Mapping
from enum import Enum, auto
from typing import Protocol, runtime_checkable

from peerhost.client.sync import SyncReport
from peerhost.shared.protocol import SessionStatusResponse

_default_logger = logging.getLogger(__name__)


class ClientState(Enum):
    """Lifecycle states of a PeerHost peer node."""

    INIT = auto()
    DISCOVERY = auto()
    PARTICIPANT = auto()
    PRE_HOST_SYNC = auto()
    CLAIM_HOST = auto()
    HOSTING = auto()
    ERROR = auto()
    STOPPING = auto()


@runtime_checkable
class ClientContext(Protocol):
    """Public interface required by :class:`StateMachine` from its hosting application."""

    @property
    def host_id(self) -> str: ...

    @property
    def participant_poll_interval(self) -> float: ...

    @property
    def error_backoff_seconds(self) -> float: ...

    @property
    def hosting_lost(self) -> asyncio.Event: ...

    @property
    def stop_requested(self) -> asyncio.Event: ...

    async def initialize_environment(self) -> None: ...

    async def check_session_status(self) -> SessionStatusResponse | None: ...

    async def sync_world(self) -> SyncReport: ...

    async def ensure_participant_tunnel(self) -> None: ...

    async def claim_host_session(self) -> bool: ...

    async def start_hosting_services(
        self,
        known_server_hashes: Mapping[str, str] | None = None,
    ) -> bool: ...

    async def stop_hosting_services(
        self,
        *,
        shutdown_access: bool = False,
        offline_mode: bool = False,
        skip_session_release: bool = False,
    ) -> None: ...

    def is_host_tunnel_running(self) -> bool: ...

    def is_game_server_running(self) -> bool: ...

    async def restart_game_server(self) -> bool: ...

    def is_heartbeat_running(self) -> bool: ...

    def consume_hosting_lost_reason(self) -> tuple[str | None, bool, bool]:
        """Return ``(reason, offline_mode, skip_session_release)`` and clear pending state."""
        ...


class StateMachine:
    """Drives transitions across :class:`ClientState` until :attr:`ClientState.STOPPING`."""

    def __init__(
        self,
        context: ClientContext,
        *,
        max_error_backoff_seconds: float = 60.0,
        max_game_restart_attempts: int = 3,
        hosting_poll_interval: float = 2.0,
        logger: logging.Logger | None = None,
    ) -> None:
        self._context = context
        self._max_error_backoff = max(0.0, max_error_backoff_seconds)
        self._max_game_restarts = max(0, max_game_restart_attempts)
        self._hosting_poll_interval = max(0.05, hosting_poll_interval)
        self._log = logger or _default_logger

        self.current_state: ClientState = ClientState.INIT
        self._cached_manifest_hashes: dict[str, str] | None = None
        self._consecutive_errors: int = 0
        self._last_error: str | None = None
        self._game_restart_attempts: int = 0
        self._hosting_active: bool = False
        self._pending_exit_flags: tuple[bool, bool] = (False, False)

        self._handlers: dict[ClientState, Callable[[], Awaitable[ClientState]]] = {
            ClientState.INIT: self._handle_init,
            ClientState.DISCOVERY: self._handle_discovery,
            ClientState.PARTICIPANT: self._handle_participant,
            ClientState.PRE_HOST_SYNC: self._handle_pre_host_sync,
            ClientState.CLAIM_HOST: self._handle_claim_host,
            ClientState.HOSTING: self._handle_hosting,
            ClientState.ERROR: self._handle_error,
            ClientState.STOPPING: self._handle_stopping,
        }

    @property
    def consecutive_errors(self) -> int:
        """Number of consecutive error cycles awaiting healthy recovery."""
        return self._consecutive_errors

    async def _sleep_or_stop(self, seconds: float) -> bool:
        """Sleep up to ``seconds``; return ``True`` immediately if ``stop_requested`` fires."""
        if self._context.stop_requested.is_set():
            return True
        if seconds <= 0:
            return False
        try:
            await asyncio.wait_for(self._context.stop_requested.wait(), timeout=seconds)
            return True
        except TimeoutError:
            return False

    async def _wait_hosting_tick(self, seconds: float) -> None:
        """Wait for a hosting health interval, waking early on stop or ``hosting_lost``."""
        if self._context.stop_requested.is_set() or self._context.hosting_lost.is_set():
            return
        stop_wait = asyncio.create_task(self._context.stop_requested.wait())
        lost_wait = asyncio.create_task(self._context.hosting_lost.wait())
        try:
            await asyncio.wait(
                {stop_wait, lost_wait},
                timeout=seconds,
                return_when=asyncio.FIRST_COMPLETED,
            )
        finally:
            for task in (stop_wait, lost_wait):
                if not task.done():
                    task.cancel()
            await asyncio.gather(stop_wait, lost_wait, return_exceptions=True)

    async def _exit_hosting(
        self,
        *,
        shutdown_access: bool = False,
        offline_mode: bool = False,
        skip_session_release: bool = False,
    ) -> None:
        """Idempotently tear down hosting services whenever leaving :attr:`ClientState.HOSTING`."""
        if not self._hosting_active:
            return
        self._hosting_active = False
        self._game_restart_attempts = 0
        self._pending_exit_flags = (False, False)
        await self._context.stop_hosting_services(
            shutdown_access=shutdown_access,
            offline_mode=offline_mode,
            skip_session_release=skip_session_release,
        )

    async def step(self) -> ClientState:
        """Execute a single state handler and apply guaranteed teardown invariants."""
        if self._context.stop_requested.is_set() and self.current_state != ClientState.STOPPING:
            if self._hosting_active:
                await self._exit_hosting(shutdown_access=False)
            self.current_state = ClientState.STOPPING
            return self.current_state

        previous = self.current_state
        handler = self._handlers[previous]
        try:
            next_state = await handler()
        except asyncio.CancelledError:
            if self._hosting_active:
                await self._exit_hosting(shutdown_access=False)
            raise
        except Exception as exc:
            self._last_error = f"{type(exc).__name__}: {exc}"
            self._log.error(
                "[StateMachine] Unhandled error in %s: %s",
                previous.name,
                self._last_error,
            )
            next_state = ClientState.ERROR

        if previous == ClientState.HOSTING and next_state != ClientState.HOSTING:
            offline_mode, skip_release = self._pending_exit_flags
            await self._exit_hosting(
                shutdown_access=(next_state == ClientState.STOPPING),
                offline_mode=offline_mode,
                skip_session_release=skip_release,
            )

        if next_state != previous:
            self._log.debug("[StateMachine] %s -> %s", previous.name, next_state.name)
            self.current_state = next_state
        return self.current_state

    async def run(self) -> None:
        """Run the state machine loop until :attr:`ClientState.STOPPING` is reached."""
        self._log.info("[StateMachine] Started.")
        try:
            while self.current_state != ClientState.STOPPING:
                await self.step()
        finally:
            if self._hosting_active:
                await self._exit_hosting(shutdown_access=False)
            self._log.info("[StateMachine] Stopped.")

    async def _handle_init(self) -> ClientState:
        await self._context.initialize_environment()
        if self._context.stop_requested.is_set():
            return ClientState.STOPPING
        self._consecutive_errors = 0
        return ClientState.DISCOVERY

    async def _handle_discovery(self) -> ClientState:
        status = await self._context.check_session_status()
        if status is None:
            self._last_error = "Unable to reach Coordinator Server during discovery."
            self._log.warning("[Discovery] %s", self._last_error)
            return ClientState.ERROR

        self._consecutive_errors = 0
        self._last_error = None

        if status.is_locked and status.host_id != self._context.host_id:
            self._log.info(
                "[Discovery] Active Host is '%s'. Entering Participant mode.",
                status.host_id or "unknown",
            )
            await self._context.ensure_participant_tunnel()
            return ClientState.PARTICIPANT

        if status.is_locked and status.host_id == self._context.host_id:
            self._log.info(
                "[Discovery] Existing lease matches our host_id; verifying World before resume."
            )
            return ClientState.PRE_HOST_SYNC

        self._log.info("[Discovery] Session is unlocked. Preparing Pre-Host sync.")
        return ClientState.PRE_HOST_SYNC

    async def _handle_participant(self) -> ClientState:
        self._log.debug("[Participant] Polling World manifest for updates...")
        report = await self._context.sync_world()
        if not report.success:
            self._log.warning(
                "[Participant] Sync completed with %d failed file(s).",
                len(report.failed),
            )

        if await self._sleep_or_stop(self._context.participant_poll_interval):
            return ClientState.STOPPING

        status = await self._context.check_session_status()
        if status is None:
            self._last_error = "Lost connection to Coordinator Server in Participant mode."
            return ClientState.ERROR

        if not status.is_locked:
            self._log.info("[Participant] Host disconnected; returning to Discovery.")
            return ClientState.DISCOVERY

        if status.host_id == self._context.host_id:
            return ClientState.DISCOVERY

        return ClientState.PARTICIPANT

    async def _handle_pre_host_sync(self) -> ClientState:
        self._log.debug("[PreHostSync] Verifying World integrity with Coordinator...")
        report = await self._context.sync_world()
        if report.success:
            self._cached_manifest_hashes = dict(report.manifest_hashes)
            self._log.info("[PreHostSync] Local World matches Coordinator manifest.")
            return ClientState.CLAIM_HOST

        self._last_error = (
            f"Pre-host sync incomplete ({len(report.failed)} file(s) failed)."
        )
        self._log.warning("[PreHostSync] %s", self._last_error)
        return ClientState.ERROR

    async def _handle_claim_host(self) -> ClientState:
        claimed = await self._context.claim_host_session()
        if claimed:
            self._hosting_active = True
            self._game_restart_attempts = 0
            self._pending_exit_flags = (False, False)
            return ClientState.HOSTING
        self._cached_manifest_hashes = None
        return ClientState.DISCOVERY

    async def _handle_hosting(self) -> ClientState:
        self._hosting_active = True
        known_hashes = self._cached_manifest_hashes
        self._cached_manifest_hashes = None

        started = await self._context.start_hosting_services(known_server_hashes=known_hashes)
        if not started:
            if self._context.hosting_lost.is_set():
                reason, offline_mode, skip_release = self._context.consume_hosting_lost_reason()
                self._log.warning(
                    "[Hosting] Hosting lease lost during startup (%s); stepping down.",
                    reason or "session signal",
                )
                self._pending_exit_flags = (offline_mode, skip_release)
            else:
                self._log.error("[Hosting] Hosting services failed to start; stepping down.")
                self._pending_exit_flags = (False, False)
            return ClientState.DISCOVERY

        await self._wait_hosting_tick(self._hosting_poll_interval)

        if self._context.stop_requested.is_set():
            self._pending_exit_flags = (False, False)
            return ClientState.STOPPING

        if self._context.hosting_lost.is_set():
            reason, offline_mode, skip_release = self._context.consume_hosting_lost_reason()
            self._log.warning(
                "[Hosting] Hosting lease lost (%s); stopping hosting services.",
                reason or "heartbeat signal",
            )
            self._pending_exit_flags = (offline_mode, skip_release)
            return ClientState.DISCOVERY

        if not self._context.is_heartbeat_running():
            self._log.warning("[Hosting] Heartbeat monitor task stopped unexpectedly.")
            self._pending_exit_flags = (False, False)
            return ClientState.DISCOVERY

        if not self._context.is_host_tunnel_running():
            self._log.error("[Hosting] Host Cloudflare Tunnel exited unexpectedly.")
            self._pending_exit_flags = (False, False)
            return ClientState.DISCOVERY

        if not self._context.is_game_server_running():
            self._log.error("[Hosting] Game server exited unexpectedly.")
            if self._game_restart_attempts < self._max_game_restarts:
                self._game_restart_attempts += 1
                self._log.info(
                    "[Hosting] Attempting game server restart (%d/%d)...",
                    self._game_restart_attempts,
                    self._max_game_restarts,
                )
                restarted = await self._context.restart_game_server()
                if restarted:
                    if await self._sleep_or_stop(min(5.0, self._hosting_poll_interval * 2)):
                        return ClientState.STOPPING
                    return ClientState.HOSTING
            self._log.error("[Hosting] Unable to keep game server running; stepping down.")
            self._pending_exit_flags = (False, False)
            return ClientState.DISCOVERY

        self._game_restart_attempts = 0
        return ClientState.HOSTING

    async def _handle_error(self) -> ClientState:
        self._consecutive_errors += 1
        base = max(0.0, self._context.error_backoff_seconds)
        delay = min(base * (2 ** min(self._consecutive_errors - 1, 10)), self._max_error_backoff)
        self._log.warning(
            "[Error] Recovery attempt #%d in %.1fs (%s).",
            self._consecutive_errors,
            delay,
            self._last_error or "unspecified error",
        )
        if await self._sleep_or_stop(delay):
            return ClientState.STOPPING
        return ClientState.DISCOVERY

    async def _handle_stopping(self) -> ClientState:
        return ClientState.STOPPING


__all__ = [
    "ClientContext",
    "ClientState",
    "StateMachine",
]
