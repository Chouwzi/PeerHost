"""Cross-platform Cloudflare Tunnel lifecycle manager for Host and Participant modes.

Security guarantees:
- Validates ``tunnel_name`` and ``game_hostname`` via :func:`validate_safe_identifier`
  (blocks leading ``-`` CLI flag injection) and checks ``1 <= game_local_port <= 65535``.
- Never reads host tunnel credentials (``cert.pem``, ``config.yaml``) from inside
  ``world_dir``. Host mode passes ``PEERHOST_TUNNEL_TOKEN`` via the ``TUNNEL_TOKEN``
  environment variable (never on the command line where ``ps`` can expose it), or uses
  an explicit local config file strictly outside ``world_dir``.
- Participant TCP access mode requires only the ``cloudflared`` binary and no host secrets.
- Drains both ``stdout`` and ``stderr`` with :func:`drain_stream` to prevent pipe deadlocks.
- Terminates child process trees cleanly via :func:`terminate_process_tree` (no ``shell=True``).
"""

from __future__ import annotations

import asyncio
import contextlib
import logging
import os
import shutil
import sys
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import anyio

from peerhost.shared.paths import executable_name, validate_safe_identifier
from peerhost.shared.process import ProcessTracker, drain_stream, terminate_process_tree
from peerhost.shared.protocol import WorldSyncConfigResponse

_default_logger = logging.getLogger(__name__)

_WIN_CREATE_NO_WINDOW = 0x08000000
_WIN_CREATE_NEW_CONSOLE = 0x00000010
_STDERR_TAIL_LINES = 20
_HOSTNAME_PATTERN = r"^[A-Za-z0-9](?:[A-Za-z0-9._-]{0,251}[A-Za-z0-9])?$"


def _validate_port(port: int) -> int:
    if isinstance(port, bool) or not isinstance(port, int) or not (1 <= port <= 65535):
        raise ValueError(f"Invalid game_local_port {port!r}: must be an integer in 1..65535.")
    return port


def _ensure_outside_world_dir(path: Path, world_dir: Path, *, label: str) -> Path:
    resolved_file = path.expanduser().resolve()
    resolved_world = world_dir.expanduser().resolve()
    if resolved_file == resolved_world or resolved_file.is_relative_to(resolved_world):
        raise ValueError(
            f"Refusing to load host tunnel {label} from inside world_dir ({resolved_file}). "
            "Store host credentials outside the synced World directory or use "
            "PEERHOST_TUNNEL_TOKEN."
        )
    if not resolved_file.is_file():
        raise FileNotFoundError(f"Host tunnel {label} not found: {resolved_file}")
    return resolved_file


@dataclass(frozen=True, slots=True)
class TunnelConfig:
    """Validated Cloudflare Tunnel coordinates shared from the Coordinator Server."""

    tunnel_name: str = "PeerHost"
    game_hostname: str = ""
    game_local_port: int = 2812

    def __post_init__(self) -> None:
        if self.tunnel_name:
            validate_safe_identifier(self.tunnel_name, name="tunnel_name")
        if self.game_hostname:
            validate_safe_identifier(
                self.game_hostname,
                pattern=_HOSTNAME_PATTERN,
                name="game_hostname",
            )
        _validate_port(self.game_local_port)

    @classmethod
    def from_world_config(cls, config: WorldSyncConfigResponse) -> TunnelConfig:
        """Build a validated :class:`TunnelConfig` from a server config response."""
        return cls(
            tunnel_name=config.tunnel_name.strip(),
            game_hostname=config.game_hostname.strip(),
            game_local_port=config.game_local_port,
        )


@dataclass(slots=True)
class _ManagedTunnel:
    process: asyncio.subprocess.Process
    stdout_task: asyncio.Task[None]
    stderr_task: asyncio.Task[None]
    registration_key: str
    stderr_tail: deque[str]


class ClientTunnelManager:
    """Manages Host (public tunnel) and Participant (local TCP access) ``cloudflared`` processes."""

    def __init__(
        self,
        world_dir: Path,
        *,
        tunnel_config: TunnelConfig | None = None,
        tunnel_token: str = "",
        config_file: Path | None = None,
        origincert_file: Path | None = None,
        cloudflared_path: Path | None = None,
        process_tracker: ProcessTracker | None = None,
        debug: bool = False,
        startup_grace_seconds: float = 0.5,
        logger: logging.Logger | None = None,
    ) -> None:
        self._world_dir = world_dir.resolve()
        self._tunnel_config = tunnel_config or TunnelConfig()
        self._tunnel_token = tunnel_token.strip()
        if any(ch in self._tunnel_token for ch in ("\x00", "\r", "\n")):
            raise ValueError("tunnel_token must not contain control characters.")
        self._config_file = config_file
        self._origincert_file = origincert_file
        self._exe_name = executable_name("cloudflared")
        self._cloudflared_path = (
            cloudflared_path
            if cloudflared_path is not None
            else self._world_dir / "cloudflared-tunnel" / self._exe_name
        )
        self._process_tracker = process_tracker
        self._debug = debug
        self._startup_grace_seconds = max(0.0, startup_grace_seconds)
        self._log = logger or _default_logger
        self._host: _ManagedTunnel | None = None
        self._access: _ManagedTunnel | None = None

    @property
    def cloudflared_path(self) -> Path:
        """Expected path to the synced ``cloudflared`` binary inside the World tunnel folder."""
        return self._cloudflared_path

    @property
    def tunnel_config(self) -> TunnelConfig:
        """Current validated :class:`TunnelConfig`."""
        return self._tunnel_config

    def resolve_executable(self) -> Path | None:
        """Return the ``cloudflared`` binary path (world bundle first, then system ``PATH``)."""
        if self._cloudflared_path.is_file():
            return self._cloudflared_path.resolve()
        system_exe = shutil.which(self._exe_name) or shutil.which("cloudflared")
        return Path(system_exe).resolve() if system_exe else None

    def has_cloudflared(self) -> bool:
        """Return ``True`` when a ``cloudflared`` executable is available locally."""
        return self.resolve_executable() is not None

    def update_config(self, tunnel_config: TunnelConfig) -> None:
        """Replace the active validated tunnel configuration."""
        self._tunnel_config = tunnel_config
        self._log.debug(
            "[Cloudflare] Updated tunnel config: %s:%d",
            tunnel_config.game_hostname or "<unset>",
            tunnel_config.game_local_port,
        )

    def build_host_command(self, executable: Path) -> tuple[list[str], dict[str, str], Path]:
        """Construct validated ``(argv, env, cwd)`` for Host tunnel mode.

        Prefers token authentication via ``TUNNEL_TOKEN`` environment variable so the
        credential never appears in process argument listings. Falls back to an explicit
        ``config_file`` stored strictly outside ``world_dir``.
        """
        env = dict(os.environ)
        if self._tunnel_token:
            env["TUNNEL_TOKEN"] = self._tunnel_token
            return [str(executable), "tunnel", "run"], env, executable.parent

        if self._config_file is not None:
            resolved_cfg = _ensure_outside_world_dir(
                self._config_file,
                self._world_dir,
                label="config file",
            )
            tunnel_name = validate_safe_identifier(
                self._tunnel_config.tunnel_name,
                name="tunnel_name",
            )
            cmd = [str(executable), "tunnel"]
            if self._origincert_file is not None:
                resolved_cert = _ensure_outside_world_dir(
                    self._origincert_file,
                    self._world_dir,
                    label="origin cert",
                )
                cmd.extend(["--origincert", str(resolved_cert)])
            cmd.extend(["--config", str(resolved_cfg), "run", tunnel_name])
            return cmd, env, resolved_cfg.parent

        raise ValueError(
            "Host tunnel credentials are not configured. Set PEERHOST_TUNNEL_TOKEN or provide "
            "an explicit tunnel_config_file outside world_dir."
        )

    def build_participant_command(self, executable: Path) -> list[str]:
        """Construct validated argv for Participant TCP access mode (no host secrets needed)."""
        hostname = self._tunnel_config.game_hostname.strip()
        if not hostname:
            raise ValueError("game_hostname is not configured by the Coordinator Server.")
        validate_safe_identifier(hostname, pattern=_HOSTNAME_PATTERN, name="game_hostname")
        port = _validate_port(self._tunnel_config.game_local_port)
        return [
            str(executable),
            "access",
            "tcp",
            "--hostname",
            hostname,
            "--url",
            f"127.0.0.1:{port}",
        ]

    async def start_host_mode(self) -> bool:
        """Start the Host public tunnel (idempotent when already running)."""
        if self.is_host_running():
            return True
        await self.stop_host()

        executable = self.resolve_executable()
        if executable is None:
            self._log.error("[Cloudflare] cloudflared executable not found for Host mode.")
            return False

        try:
            cmd, env, cwd = self.build_host_command(executable)
        except (ValueError, FileNotFoundError) as exc:
            self._log.error("[Cloudflare] Cannot start Host mode: %s", exc)
            return False

        managed = await self._spawn(
            cmd,
            env=env,
            cwd=cwd,
            mode_name="Host-Mode",
            registration_key="cloudflared_host",
        )
        self._host = managed
        return managed is not None

    async def start_participant_mode(self) -> bool:
        """Start the Participant TCP access listener (idempotent, requires no host creds)."""
        if self.is_access_running():
            return True
        await self.stop_access()

        executable = self.resolve_executable()
        if executable is None:
            self._log.warning(
                "[Cloudflare] cloudflared executable not found yet; waiting for sync."
            )
            return False

        try:
            cmd = self.build_participant_command(executable)
        except ValueError as exc:
            self._log.warning("[Cloudflare] Skipping Participant mode: %s", exc)
            return False

        managed = await self._spawn(
            cmd,
            env=dict(os.environ),
            cwd=executable.parent,
            mode_name="Access-Mode",
            registration_key="cloudflared_access",
        )
        self._access = managed
        return managed is not None

    def is_host_running(self) -> bool:
        """Return ``True`` if the Host tunnel process is currently alive."""
        return self._host is not None and self._host.process.returncode is None

    def is_access_running(self) -> bool:
        """Return ``True`` if the Participant access process is currently alive."""
        return self._access is not None and self._access.process.returncode is None

    async def stop_host(self) -> None:
        """Stop the Host tunnel process and clean up drain tasks and tracking state."""
        managed = self._host
        self._host = None
        if managed is not None:
            self._log.info("[Cloudflare] Stopping Host-Mode (PID: %s)...", managed.process.pid)
            await self._stop_managed(managed)

    async def stop_access(self) -> None:
        """Stop the Participant access process and clean up drain tasks and tracking state."""
        managed = self._access
        self._access = None
        if managed is not None:
            self._log.info("[Cloudflare] Stopping Access-Mode (PID: %s)...", managed.process.pid)
            await self._stop_managed(managed)

    async def stop_all(self) -> None:
        """Stop both Host and Participant tunnel processes."""
        await self.stop_host()
        await self.stop_access()

    async def _spawn(
        self,
        cmd: list[str],
        *,
        env: dict[str, str],
        cwd: Path,
        mode_name: str,
        registration_key: str,
    ) -> _ManagedTunnel | None:
        self._log.info("[Cloudflare] Starting %s...", mode_name)
        kwargs: dict[str, Any] = {}
        if sys.platform == "win32":
            kwargs["creationflags"] = (
                _WIN_CREATE_NEW_CONSOLE if self._debug else _WIN_CREATE_NO_WINDOW
            )

        try:
            process = await asyncio.create_subprocess_exec(
                *cmd,
                stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE,
                cwd=str(cwd),
                env=env,
                **kwargs,
            )
        except OSError as exc:
            self._log.error("[Cloudflare] Failed to launch %s: %s", mode_name, exc)
            return None

        stderr_tail: deque[str] = deque(maxlen=_STDERR_TAIL_LINES)

        def _on_stdout(line: str) -> None:
            if line:
                self._log.debug("[Cloudflare:%s] %s", mode_name, line)

        def _on_stderr(line: str) -> None:
            if line:
                stderr_tail.append(line)
                self._log.debug("[Cloudflare:%s:err] %s", mode_name, line)

        stdout_task = asyncio.create_task(
            drain_stream(process.stdout, _on_stdout),
            name=f"peerhost-{registration_key}-stdout",
        )
        stderr_task = asyncio.create_task(
            drain_stream(process.stderr, _on_stderr),
            name=f"peerhost-{registration_key}-stderr",
        )
        managed = _ManagedTunnel(
            process=process,
            stdout_task=stdout_task,
            stderr_task=stderr_task,
            registration_key=registration_key,
            stderr_tail=stderr_tail,
        )

        if self._startup_grace_seconds > 0:
            await asyncio.sleep(self._startup_grace_seconds)

        if process.returncode is not None:
            await self._cancel_drains(managed)
            tail_text = " | ".join(stderr_tail) if stderr_tail else "<no stderr>"
            self._log.error(
                "[Cloudflare] %s exited immediately (code=%s): %s",
                mode_name,
                process.returncode,
                tail_text,
            )
            return None

        if self._process_tracker is not None and process.pid:
            self._process_tracker.register(registration_key, process.pid, self._exe_name)

        self._log.info("[Cloudflare] %s started (PID: %s).", mode_name, process.pid)
        return managed

    async def _cancel_drains(self, managed: _ManagedTunnel) -> None:
        for task in (managed.stdout_task, managed.stderr_task):
            if not task.done():
                task.cancel()
        await asyncio.gather(
            managed.stdout_task,
            managed.stderr_task,
            return_exceptions=True,
        )

    async def _stop_managed(self, managed: _ManagedTunnel) -> None:
        proc = managed.process
        try:
            if proc.returncode is None:
                with contextlib.suppress(ProcessLookupError, OSError):
                    proc.terminate()
                try:
                    await asyncio.wait_for(proc.wait(), timeout=3.0)
                except TimeoutError:
                    if proc.pid:
                        await anyio.to_thread.run_sync(
                            terminate_process_tree,
                            proc.pid,
                        )
                    with contextlib.suppress(TimeoutError, OSError):
                        await asyncio.wait_for(proc.wait(), timeout=3.0)
        except OSError as exc:
            self._log.warning("[Cloudflare] Error while stopping process: %s", exc)
        finally:
            await self._cancel_drains(managed)
            if self._process_tracker is not None:
                self._process_tracker.unregister(managed.registration_key)


__all__ = [
    "ClientTunnelManager",
    "TunnelConfig",
]
