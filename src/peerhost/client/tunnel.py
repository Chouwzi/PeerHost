"""Cross-platform Cloudflare Tunnel lifecycle manager for Host and Participant modes.

Security guarantees:
- Validates ``tunnel_name`` via :func:`validate_safe_identifier`, ``game_hostname`` via
  :func:`validate_hostname` (blocks leading ``-`` CLI flag injection), and checks
  ``1024 <= game_local_port <= 65535``.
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
import re
import shutil
import stat
import sys
from collections import deque
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import anyio

from peerhost.shared.files import is_valid_sha256, sha256_file, verify_sha256
from peerhost.shared.paths import (
    executable_name,
    has_symlink_component,
    validate_hostname,
    validate_safe_identifier,
)
from peerhost.shared.process import (
    ProcessTracker,
    drain_stream,
    sanitized_subprocess_env,
    terminate_process_tree,
)
from peerhost.shared.protocol import WorldSyncConfigResponse

_default_logger = logging.getLogger(__name__)

_WIN_CREATE_NO_WINDOW = 0x08000000
_WIN_CREATE_NEW_CONSOLE = 0x00000010
_STDERR_TAIL_LINES = 20
_MIN_UNPRIVILEGED_PORT = 1024
_MAX_PORT = 65535
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")


def _is_within(path: Path, root: Path) -> bool:
    return path == root or path.is_relative_to(root)


def _is_regular_non_symlink(path: Path) -> bool:
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISREG(st.st_mode)


def _validate_port(port: int) -> int:
    if (
        isinstance(port, bool)
        or not isinstance(port, int)
        or not (_MIN_UNPRIVILEGED_PORT <= port <= _MAX_PORT)
    ):
        raise ValueError(
            f"Invalid game_local_port {port!r}: must be an unprivileged integer in "
            f"{_MIN_UNPRIVILEGED_PORT}..{_MAX_PORT}."
        )
    return port


def _ensure_outside_world_dir(path: Path, world_dir: Path, *, label: str) -> Path:
    expanded_file = path.expanduser()
    expanded_world = world_dir.expanduser()
    resolved_world = expanded_world.resolve()
    abs_file = Path(os.path.abspath(expanded_file))
    abs_world = Path(os.path.abspath(expanded_world))

    if _is_within(abs_file, abs_world) or _is_within(abs_file, resolved_world):
        raise ValueError(
            f"Refusing to load host tunnel {label} from inside world_dir ({abs_file}). "
            "Store host credentials outside the synced World directory or use "
            "PEERHOST_TUNNEL_TOKEN."
        )
    resolved_file = expanded_file.resolve()
    if _is_within(resolved_file, resolved_world) or _is_within(resolved_file, abs_world):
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
            validate_hostname(self.game_hostname, name="game_hostname")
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
        runtime_dir: Path | None = None,
        tunnel_config: TunnelConfig | None = None,
        tunnel_token: str = "",
        config_file: Path | None = None,
        origincert_file: Path | None = None,
        cloudflared_path: Path | None = None,
        allow_world_cloudflared: bool = False,
        cloudflared_sha256: str | None = None,
        process_tracker: ProcessTracker | None = None,
        debug: bool = False,
        startup_grace_seconds: float = 0.5,
        logger: logging.Logger | None = None,
    ) -> None:
        self._world_dir = world_dir.expanduser().resolve()
        self._runtime_dir = (
            runtime_dir.expanduser().resolve() if runtime_dir is not None else None
        )
        self._tunnel_config = tunnel_config or TunnelConfig()
        self._tunnel_token = tunnel_token.strip()
        if _CONTROL_CHAR_RE.search(self._tunnel_token):
            raise ValueError("tunnel_token must not contain control characters.")
        self._config_file = config_file
        self._origincert_file = origincert_file
        self._exe_name = executable_name("cloudflared")
        self._explicit_cloudflared_path = cloudflared_path
        self._world_cloudflared_path = self._world_dir / "cloudflared-tunnel" / self._exe_name
        self._cloudflared_path = (
            cloudflared_path if cloudflared_path is not None else self._world_cloudflared_path
        )
        self._allow_world_cloudflared = bool(allow_world_cloudflared)
        self._cloudflared_sha256: str | None = None
        if cloudflared_sha256 is not None:
            if not isinstance(cloudflared_sha256, str):
                raise ValueError("cloudflared_sha256 must be a string.")
            cleaned_pin = cloudflared_sha256.strip().lower()
            if cleaned_pin:
                if not is_valid_sha256(cleaned_pin):
                    raise ValueError(
                        "cloudflared_sha256 must be a 64-character hexadecimal SHA-256 digest."
                    )
                self._cloudflared_sha256 = cleaned_pin
        self._process_tracker = process_tracker
        self._debug = debug
        self._startup_grace_seconds = max(0.0, startup_grace_seconds)
        self._log = logger or _default_logger
        self._host: _ManagedTunnel | None = None
        self._access: _ManagedTunnel | None = None

    @property
    def cloudflared_path(self) -> Path:
        """Configured explicit or world-bundle path for the ``cloudflared`` binary."""
        return self._cloudflared_path

    @property
    def tunnel_config(self) -> TunnelConfig:
        """Current validated :class:`TunnelConfig`."""
        return self._tunnel_config

    def resolve_executable(self) -> Path | None:
        """Return the ``cloudflared`` binary path in strict trust priority order.

        Priority:
        1. Explicit ``cloudflared_path`` constructor argument (rejects symlinks; fails closed).
        2. ``runtime_dir / cloudflared[.exe]`` or ``runtime_dir / "cloudflared" / ...``
           (rejects any symlink component beneath ``runtime_dir``).
        3. System ``PATH`` via ``shutil.which`` (must resolve to a regular file, and must not
           reside inside ``world_dir`` unless ``allow_world_cloudflared=True``).
        4. ``world_dir / "cloudflared-tunnel" / cloudflared[.exe]`` **only** when
           ``allow_world_cloudflared=True`` (rejects any symlink component beneath ``world_dir``).
        """
        if self._explicit_cloudflared_path is not None:
            candidate = self._explicit_cloudflared_path.expanduser()
            try:
                if candidate.is_symlink():
                    self._log.error(
                        "[Cloudflare] Refusing symlinked explicit cloudflared executable: %s",
                        candidate,
                    )
                    return None
            except OSError:
                return None
            if _is_regular_non_symlink(candidate):
                return candidate.resolve()
            return None

        if self._runtime_dir is not None:
            for rel in (self._exe_name, f"cloudflared/{self._exe_name}"):
                if has_symlink_component(self._runtime_dir, rel):
                    self._log.warning(
                        "[Cloudflare] Skipping symlinked runtime cloudflared path: %s",
                        rel,
                    )
                    continue
                candidate = self._runtime_dir.joinpath(*rel.split("/"))
                if _is_regular_non_symlink(candidate):
                    return candidate

        system_exe = shutil.which(self._exe_name) or shutil.which("cloudflared")
        if system_exe:
            which_path = Path(system_exe)
            abs_which = Path(os.path.abspath(which_path))
            try:
                resolved = which_path.resolve(strict=True)
                st = resolved.stat()
            except (OSError, RuntimeError):
                resolved = None
                st = None
            if resolved is not None and st is not None and stat.S_ISREG(st.st_mode):
                in_world = _is_within(abs_which, self._world_dir) or _is_within(
                    resolved, self._world_dir
                )
                if in_world and not self._allow_world_cloudflared:
                    self._log.warning(
                        "[Cloudflare] Ignoring PATH cloudflared inside world_dir "
                        "(allow_world_cloudflared=False): %s",
                        abs_which,
                    )
                elif in_world and (
                    which_path.is_symlink()
                    or (
                        _is_within(abs_which, self._world_dir)
                        and has_symlink_component(
                            self._world_dir,
                            abs_which.relative_to(self._world_dir).as_posix(),
                        )
                    )
                ):
                    self._log.warning(
                        "[Cloudflare] Ignoring symlinked PATH cloudflared inside world_dir: %s",
                        abs_which,
                    )
                else:
                    return resolved

        if self._allow_world_cloudflared:
            world_rel = f"cloudflared-tunnel/{self._exe_name}"
            if has_symlink_component(self._world_dir, world_rel):
                self._log.error(
                    "[Cloudflare] Refusing symlinked cloudflared binary inside world_dir."
                )
                return None
            if _is_regular_non_symlink(self._world_cloudflared_path):
                return self._world_cloudflared_path

        return None

    def _verify_executable_ready(self, executable: Path) -> bool:
        """Re-verify symlink safety and optional SHA-256 pin immediately before spawning."""
        if self._explicit_cloudflared_path is not None:
            candidate = self._explicit_cloudflared_path.expanduser()
            try:
                if candidate.is_symlink() or not _is_regular_non_symlink(candidate):
                    self._log.error(
                        "[Cloudflare] Refusing unsafe explicit cloudflared path: %s",
                        candidate,
                    )
                    return False
            except OSError:
                return False
        elif _is_within(executable, self._world_dir):
            if not self._allow_world_cloudflared:
                self._log.error(
                    "[Cloudflare] Refusing world_dir cloudflared "
                    "(allow_world_cloudflared=False)."
                )
                return False
            try:
                rel = executable.relative_to(self._world_dir).as_posix()
            except ValueError:
                return False
            if has_symlink_component(self._world_dir, rel) or not _is_regular_non_symlink(
                executable
            ):
                self._log.error(
                    "[Cloudflare] Refusing symlinked cloudflared binary inside world_dir."
                )
                return False
        elif self._runtime_dir is not None and _is_within(executable, self._runtime_dir):
            try:
                rel = executable.relative_to(self._runtime_dir).as_posix()
            except ValueError:
                return False
            if has_symlink_component(self._runtime_dir, rel) or not _is_regular_non_symlink(
                executable
            ):
                self._log.error(
                    "[Cloudflare] Refusing symlinked cloudflared binary inside runtime_dir."
                )
                return False

        if self._cloudflared_sha256 is not None:
            try:
                actual = sha256_file(executable)
            except OSError as exc:
                self._log.error(
                    "[Cloudflare] Unable to hash cloudflared executable %s: %s",
                    executable,
                    exc,
                )
                return False
            if not verify_sha256(actual, self._cloudflared_sha256):
                self._log.error(
                    "[Cloudflare] cloudflared SHA-256 mismatch for %s "
                    "(refusing to start unverified binary).",
                    executable,
                )
                return False
        return True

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

        Scrubs ``PEERHOST_*`` and inherited ``TUNNEL_TOKEN`` via
        :func:`sanitized_subprocess_env`. Prefers token authentication via
        ``TUNNEL_TOKEN`` environment variable so the credential never appears in
        process argument listings. Falls back to an explicit ``config_file`` stored
        strictly outside ``world_dir``.
        """
        if self._tunnel_token:
            env = sanitized_subprocess_env(extra={"TUNNEL_TOKEN": self._tunnel_token})
            return [str(executable), "tunnel", "run"], env, executable.parent

        env = sanitized_subprocess_env()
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
        validate_hostname(hostname, name="game_hostname")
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

        if not await anyio.to_thread.run_sync(self._verify_executable_ready, executable):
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
                "[Cloudflare] cloudflared executable not found; install cloudflared in "
                "runtime_dir or system PATH."
            )
            return False

        if not await anyio.to_thread.run_sync(self._verify_executable_ready, executable):
            return False

        try:
            cmd = self.build_participant_command(executable)
        except ValueError as exc:
            self._log.warning("[Cloudflare] Skipping Participant mode: %s", exc)
            return False

        managed = await self._spawn(
            cmd,
            env=sanitized_subprocess_env(),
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

    def force_kill_all_sync(self, *, timeout: float = 5.0) -> None:
        """Synchronously terminate Host and Participant tunnel process trees."""
        for attr in ("_host", "_access"):
            managed: _ManagedTunnel | None = getattr(self, attr)
            setattr(self, attr, None)
            if managed is None:
                continue
            try:
                proc = managed.process
                if proc.pid and proc.returncode is None:
                    terminate_process_tree(proc.pid, timeout=timeout)
                    self._log.warning(
                        "[Cloudflare] Force-killed %s process tree (PID: %s).",
                        managed.registration_key,
                        proc.pid,
                    )
            finally:
                if self._process_tracker is not None:
                    self._process_tracker.unregister(managed.registration_key)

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

        try:
            if self._startup_grace_seconds > 0:
                await asyncio.sleep(self._startup_grace_seconds)
        except BaseException:
            try:
                with anyio.CancelScope(shield=True):
                    await self._stop_managed(managed)
            finally:
                for task in (managed.stdout_task, managed.stderr_task):
                    if not task.done():
                        task.cancel()
                if process.pid and process.returncode is None:
                    with contextlib.suppress(OSError):
                        terminate_process_tree(process.pid, timeout=2.0)
            raise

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
