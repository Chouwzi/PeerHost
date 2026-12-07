"""Cross-platform lifecycle manager for the server-side Cloudflare API Tunnel.

Runs ``cloudflared`` directly via ``asyncio.create_subprocess_exec`` (never
``shell=True``), validates tunnel identifiers and config paths, drains both
``stdout`` and ``stderr`` to prevent pipe deadlocks, and stops cleanly with
:func:`peerhost.shared.process.terminate_process_tree`.
"""

from __future__ import annotations

import asyncio
import contextlib
import functools
import logging
from pathlib import Path

import anyio

from peerhost.shared.paths import (
    PathTraversalError,
    executable_name,
    resolve_within,
    validate_safe_identifier,
)
from peerhost.shared.process import (
    drain_stream,
    sanitized_subprocess_env,
    terminate_process_tree,
)

logger = logging.getLogger(__name__)


class ApiTunnelManager:
    """Manages an optional ``cloudflared`` subprocess exposing the Coordinator HTTP API."""

    def __init__(
        self,
        tunnel_dir: Path,
        *,
        tunnel_name: str = "PeerHost-API",
        config_filename: str = "api_config.yaml",
        stop_timeout: float = 5.0,
    ) -> None:
        self._tunnel_dir = tunnel_dir
        self._tunnel_name = validate_safe_identifier(tunnel_name, name="tunnel_name")
        self._config_filename = config_filename
        self._stop_timeout = max(0.5, float(stop_timeout))
        self._process: asyncio.subprocess.Process | None = None
        self._drain_tasks: list[asyncio.Task[None]] = []

    @property
    def is_running(self) -> bool:
        """Return ``True`` if the managed ``cloudflared`` process is currently alive."""
        return self._process is not None and self._process.returncode is None

    @property
    def pid(self) -> int | None:
        """Return the active subprocess PID, or ``None`` when stopped."""
        if self._process is None or self._process.returncode is not None:
            return None
        return self._process.pid

    def _resolve_assets(self) -> tuple[Path, Path] | None:
        if self._tunnel_dir.is_symlink() or not self._tunnel_dir.is_dir():
            return None
        exe_name = executable_name("cloudflared")
        try:
            exe_path = resolve_within(self._tunnel_dir, exe_name, reject_symlinks=True)
            config_path = resolve_within(
                self._tunnel_dir, self._config_filename, reject_symlinks=True
            )
        except PathTraversalError:
            logger.error("Invalid API tunnel asset path inside %s.", self._tunnel_dir)
            return None
        if (
            exe_path.is_symlink()
            or config_path.is_symlink()
            or not exe_path.is_file()
            or not config_path.is_file()
        ):
            return None
        return exe_path, config_path

    async def start(self) -> bool:
        """Start the ``cloudflared`` API tunnel process; returns ``True`` if running."""
        if self.is_running:
            logger.warning("API tunnel is already running (pid=%s).", self.pid)
            return True

        assets = self._resolve_assets()
        if assets is None:
            logger.warning(
                "Missing cloudflared binary or %s in %s; API tunnel will not start.",
                self._config_filename,
                self._tunnel_dir,
            )
            return False

        exe_path, config_path = assets
        cmd = [
            str(exe_path),
            "tunnel",
            "--config",
            str(config_path),
            "run",
            self._tunnel_name,
        ]
        logger.info("Starting API tunnel '%s' from %s.", self._tunnel_name, self._tunnel_dir)

        try:
            process = await asyncio.create_subprocess_exec(
                *cmd,
                cwd=str(self._tunnel_dir.resolve()),
                env=sanitized_subprocess_env(),
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
            )
        except OSError as exc:
            logger.error("Failed to start API tunnel: %s", exc)
            return False

        self._process = process
        self._drain_tasks = [
            asyncio.create_task(
                drain_stream(process.stdout, lambda line: logger.debug("[tunnel stdout] %s", line)),
                name="peerhost-api-tunnel-stdout",
            ),
            asyncio.create_task(
                drain_stream(process.stderr, lambda line: logger.debug("[tunnel stderr] %s", line)),
                name="peerhost-api-tunnel-stderr",
            ),
        ]
        logger.info("API tunnel started (pid=%d).", process.pid)
        return True

    async def stop(self) -> None:
        """Stop the ``cloudflared`` process tree cleanly and cancel stream drain tasks."""
        process = self._process
        drain_tasks = self._drain_tasks
        self._process = None
        self._drain_tasks = []

        try:
            if process is not None and process.returncode is None:
                logger.info("Stopping API tunnel (pid=%d).", process.pid)
                await anyio.to_thread.run_sync(
                    functools.partial(
                        terminate_process_tree,
                        process.pid,
                        timeout=self._stop_timeout,
                    )
                )
                with contextlib.suppress(TimeoutError, OSError):
                    await asyncio.wait_for(process.wait(), timeout=self._stop_timeout)
        finally:
            for task in drain_tasks:
                if not task.done():
                    task.cancel()
            for task in drain_tasks:
                with contextlib.suppress(asyncio.CancelledError):
                    await task


__all__ = ["ApiTunnelManager"]
