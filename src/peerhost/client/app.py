"""PeerHost client application runtime, signal lifecycle, and console script entrypoint.

Implements :class:`~peerhost.client.state_machine.ClientContext` cleanly without
import-time side effects (no disk writes, no ``os.system("cls")``, no subprocess calls
at import or ``__init__`` time).
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import ctypes
import logging
import os
import select
import signal
import sys
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

import anyio
from pydantic import ValidationError

from peerhost.client.api_client import (
    ConflictError,
    CoordinatorError,
    CoordinatorPort,
    ForbiddenError,
    HttpxCoordinatorAdapter,
    NetworkError,
    NotFoundError,
    ServerError,
    SessionStoreFile,
    UnauthorizedError,
)
from peerhost.client.config import ClientSettings
from peerhost.client.game_server import CommandValidationError, GameServerManager
from peerhost.client.state_machine import StateMachine
from peerhost.client.sync import SyncEngine, SyncReport
from peerhost.client.tunnel import ClientTunnelManager, TunnelConfig
from peerhost.client.ui import ClientUI
from peerhost.shared.files import StatCache
from peerhost.shared.process import ProcessTracker
from peerhost.shared.protocol import SessionStatusResponse, WorldSyncConfigResponse

_DEFAULT_HEARTBEAT_INTERVAL = 5
_DEFAULT_LOCK_TIMEOUT = 15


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
        cleanup_orphans_on_start: bool = True,
        clear_on_start: bool = False,
        enable_interactive_commands: bool = False,
    ) -> None:
        self._settings = settings
        self._ui = ui if ui is not None else ClientUI(debug=settings.debug)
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
                allow_world_cloudflared=settings.allow_world_cloudflared,
                max_download_bytes=settings.max_download_bytes,
                max_manifest_entries=settings.max_manifest_entries,
                logger=self._ui.get_logger("peerhost.client.sync"),
            )
        )
        self._game_server: GameServerManager | None = game_server
        self._tunnel_manager: ClientTunnelManager | None = tunnel_manager

        self._world_config: WorldSyncConfigResponse | None = None
        self._active_token: str | None = None
        self._heartbeat_interval: int = _DEFAULT_HEARTBEAT_INTERVAL
        self._lock_timeout: int = _DEFAULT_LOCK_TIMEOUT

        self._hosting_started = False
        self._heartbeat_task: asyncio.Task[None] | None = None
        self._watch_task: asyncio.Task[None] | None = None
        self._watch_stop_event = asyncio.Event()
        self._command_task: asyncio.Task[None] | None = None
        self._teardown_lock = asyncio.Lock()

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
                logger=self._ui.get_logger("peerhost.client.game_server"),
            )
        if self._tunnel_manager is None:
            self._tunnel_manager = ClientTunnelManager(
                self._settings.watch_dir,
                runtime_dir=self._settings.runtime_dir,
                tunnel_token=self._settings.tunnel_token,
                config_file=self._settings.tunnel_config_file,
                origincert_file=self._settings.tunnel_origincert_file,
                allow_world_cloudflared=self._settings.allow_world_cloudflared,
                cloudflared_sha256=self._settings.cloudflared_sha256,
                process_tracker=self._process_tracker,
                debug=self._settings.debug,
                logger=self._ui.get_logger("peerhost.client.tunnel"),
            )
        return self._game_server, self._tunnel_manager

    # --- ClientContext protocol properties ---

    @property
    def settings(self) -> ClientSettings:
        """Validated client configuration."""
        return self._settings

    @property
    def host_id(self) -> str:
        """Unique identifier for this peer node."""
        return self._settings.host_id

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
        """Event signalled when heartbeat or watcher detects loss of Host lease."""
        return self._hosting_lost

    @property
    def stop_requested(self) -> asyncio.Event:
        """Event signalled when graceful shutdown has been requested."""
        return self._stop_requested

    def request_stop(self) -> None:
        """Request graceful termination of the state machine and background tasks."""
        self._stop_requested.set()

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
            self._hosting_lost.set()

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

    # --- ClientContext lifecycle methods ---

    async def initialize_environment(self) -> None:
        """Fetch Coordinator config, sync ``cloudflared`` if opted in, start Participant tunnel."""
        _, tunnel_manager = self._ensure_managers()
        await anyio.to_thread.run_sync(
            lambda: self._settings.watch_dir.mkdir(parents=True, exist_ok=True)
        )

        config = await self._refresh_world_config()
        if not tunnel_manager.has_cloudflared() and self._settings.allow_world_cloudflared:
            self._log.info("[Init] cloudflared binary not found; running priority sync...")
            try:
                await self._sync_engine.sync_priority(["cloudflared-tunnel/*"], config=config)
            except CoordinatorError as exc:
                self._log.warning("[Init] Priority sync failed: %s", exc)

        await tunnel_manager.start_participant_mode()

    async def _refresh_world_config(self) -> WorldSyncConfigResponse | None:
        _, tunnel_manager = self._ensure_managers()
        try:
            config = await self._coordinator.get_world_config()
        except CoordinatorError as exc:
            self._log.warning("[Config] Unable to fetch world config from server: %s", exc)
            return self._world_config

        self._world_config = config
        self._sync_engine.update_policy(config)
        try:
            tunnel_manager.update_config(TunnelConfig.from_world_config(config))
        except ValueError as exc:
            self._log.error("[Config] Ignoring invalid tunnel config from server: %s", exc)
        return config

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
        """Download World updates using the shared :class:`StatCache` and mirror policy."""
        config = await self._refresh_world_config()
        mirror = bool(config.mirror_sync) if config is not None else False
        try:
            return await self._sync_engine.sync_from_server(config, mirror=mirror)
        except CoordinatorError as exc:
            self._log.error("[Sync] World sync failed: %s", exc)
            return SyncReport(success=False, failed=["<sync>"])

    async def ensure_participant_tunnel(self) -> None:
        """Ensure the Participant TCP access listener is active."""
        _, tunnel_manager = self._ensure_managers()
        await tunnel_manager.start_participant_mode()

    async def claim_host_session(self) -> bool:
        """Claim the exclusive Lease Lock (or resume our own active lease on HTTP 409)."""
        try:
            claimed = await self._coordinator.claim_session(self.host_id)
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
        self._heartbeat_interval = claimed.heartbeat_interval
        self._lock_timeout = claimed.lock_timeout
        try:
            await anyio.to_thread.run_sync(self._token_store.save, cleaned_token)
        except (OSError, ValueError) as exc:
            self._log.warning("[Session] Unable to persist session token file: %s", exc)

        self._log.info(
            "[Session] Claimed host lease (heartbeat=%ds, lock_timeout=%ds).",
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
            hb = await self._coordinator.heartbeat(existing_token)
        except UnauthorizedError:
            await anyio.to_thread.run_sync(self._token_store.clear)
            return False
        except CoordinatorError as exc:
            self._log.debug("[Session] Resume heartbeat failed: %s", exc)
            return False

        if hb.host_id != self.host_id:
            self._log.warning("[Session] Existing token belongs to a different host_id.")
            return False

        self._active_token = existing_token
        self._log.info("[Session] Resumed existing host session successfully.")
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
                    response = await self._coordinator.heartbeat(token)
                except UnauthorizedError:
                    self._log.error("[Heartbeat] Session expired or revoked (401).")
                    await anyio.to_thread.run_sync(self._token_store.clear)
                    self._signal_hosting_lost(
                        "session unauthorized (401)",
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
        except asyncio.CancelledError:
            raise

    async def start_hosting_services(
        self,
        known_server_hashes: Mapping[str, str] | None = None,
    ) -> bool:
        """Idempotently start World sync watcher, Minecraft server, and Host tunnel."""
        if self._hosting_started:
            return True

        token = self._active_token or await anyio.to_thread.run_sync(self._token_store.load)
        if not token:
            self._log.error("[Client] Cannot start hosting services: missing session token.")
            return False
        self._active_token = token

        game_server, tunnel_manager = self._ensure_managers()
        config = await self._refresh_world_config()
        if config is None:
            self._log.error("[Client] Cannot start hosting services without world config.")
            return False

        try:
            scan_report = await self._sync_engine.scan_and_upload(
                token,
                known_hashes=known_server_hashes,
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

        self._watch_stop_event = asyncio.Event()
        self._watch_task = asyncio.create_task(
            self._sync_engine.watch_and_sync(
                token,
                self._watch_stop_event,
                on_session_lost=lambda: self._signal_hosting_lost(
                    "watcher upload unauthorized (401)",
                    offline_mode=True,
                    skip_session_release=True,
                ),
            ),
            name="peerhost-sync-watch",
        )

        try:
            await game_server.start(config)
        except (CommandValidationError, FileNotFoundError, OSError) as exc:
            self._log.error("[GameServer] Failed to start server: %s", exc)
            return False

        tunnel_ok = await tunnel_manager.start_host_mode()
        if not tunnel_ok:
            self._log.error("[Cloudflare] Host tunnel failed to start.")
            return False

        self._hosting_started = True
        self._log.info("[Client] Hosting services are active.")
        return True

    async def stop_hosting_services(
        self,
        *,
        shutdown_access: bool = False,
        offline_mode: bool = False,
        skip_session_release: bool = False,
    ) -> None:
        """Stop all Host services cleanly in deterministic shutdown order."""
        async with self._teardown_lock:
            token = self._active_token
            has_work = (
                self._hosting_started
                or self._watch_task is not None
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
                return

            self._log.info("[Client] Stopping hosting services (offline_mode=%s)...", offline_mode)

            # 1. If offline, halt watcher & discard pending uploads immediately.
            if offline_mode:
                self._watch_stop_event.set()
                self._sync_engine.cancel_pending_uploads()

            # 2. Stop incoming player tunnel connections first.
            if self._tunnel_manager is not None:
                await self._tunnel_manager.stop_host()
                if shutdown_access:
                    await self._tunnel_manager.stop_access()

            # 3. Stop Minecraft server so all chunks flush to disk.
            if self._game_server is not None:
                await self._game_server.stop()

            # 4. Wait for pending debounced uploads and run final sync while lease is alive.
            if not offline_mode and token is not None and self._hosting_started:
                await self._sync_engine.wait_for_pending_uploads(timeout=30.0)
                try:
                    report = await self._sync_engine.scan_and_upload(
                        token,
                        phase_name="Final Sync",
                    )
                    self._log.info(
                        "[FinalSync] Uploaded %d file(s), skipped %d, failed %d.",
                        report.uploaded,
                        report.skipped,
                        len(report.failed),
                    )
                except UnauthorizedError:
                    self._log.warning("[FinalSync] Aborted: session unauthorized (401).")
                except CoordinatorError as exc:
                    self._log.warning("[FinalSync] Failed: %s", exc)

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
            self._active_token = None

    async def _stop_watch_task(self) -> None:
        self._watch_stop_event.set()
        task = self._watch_task
        self._watch_task = None
        if task is not None:
            if not task.done():
                task.cancel()
            await asyncio.gather(task, return_exceptions=True)

    def is_host_tunnel_running(self) -> bool:
        """Return ``True`` when the Host tunnel process is alive."""
        return self._tunnel_manager is not None and self._tunnel_manager.is_host_running()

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
                f"host_tunnel={self.is_host_tunnel_running()}"
            )
        if cmd == "help":
            return "Commands: status, mc <server-command>, stop"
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
        return f"Unknown command: {cmd}. Type 'help' for options."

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
        """Run orphan cleanup, display banner, open HTTP pool, and execute the state machine."""
        self._loop = asyncio.get_running_loop()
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
        """Gracefully stop interactive loop, Host & Participant tunnels, game server, and HTTP."""
        self._stop_requested.set()
        cmd_task = self._command_task
        self._command_task = None
        if cmd_task is not None:
            if not cmd_task.done():
                cmd_task.cancel()
            await asyncio.gather(cmd_task, return_exceptions=True)

        await self.stop_hosting_services(shutdown_access=True)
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
                future = asyncio.run_coroutine_threadsafe(app.stop(), loop)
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
    return parser


def main(argv: Sequence[str] | None = None) -> None:
    """Console script entrypoint for ``peerhost-client`` and ``client/client.py``."""
    args = _build_arg_parser().parse_args(argv)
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
