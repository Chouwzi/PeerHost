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
import atexit
import contextlib
import hashlib
import ipaddress
import logging
import os
import re
import secrets
import shutil
import stat
import sys
import threading
from collections import deque
from dataclasses import dataclass
from pathlib import Path, PurePath, PurePosixPath, PureWindowsPath
from typing import Any

import anyio

from peerhost.client.config import TunnelProvider
from peerhost.shared.files import (
    atomic_write_bytes,
    is_valid_sha256,
    sha256_file,
    unlink_quietly,
    verify_sha256,
)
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
_WINERROR_VIRUS_OR_PUA = 225
_WINERROR_VIRUS_DELETED = 226
_STDERR_TAIL_LINES = 20
_MIN_UNPRIVILEGED_PORT = 1024
_MAX_PORT = 65535
_DEFAULT_SLOT_PORT_BASE = 25600
_DEFAULT_SLOT_PORT_POOL_SIZE = 32
_MAX_SLOT_NAME_LENGTH = 128
_SLOT_HASH_HEX_LEN = 16
_RATHOLE_SLOT_NAME_RE = re.compile(r"^slot-[0-9]+$")
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_WIN_DRIVE_RELATIVE_RE = re.compile(r"^[A-Za-z]:(?![/\\])")
_FORBIDDEN_TOML_CHARS: frozenset[str] = frozenset({"\r", "\n", '"', "[", "]", "\\"})
_FORBIDDEN_FRPC_TEMPLATE_CHARS: frozenset[str] = frozenset({"{", "}"})
_TEMP_TOML_PREFIXES: tuple[str, ...] = ("rathole-e", "frpc-e")
_MAX_REGISTERED_CACHE_DIRS = 64
_TEMP_TOML_LOCK = threading.Lock()
_ACTIVE_TEMP_TOML_PATHS: set[Path] = set()
_REGISTERED_CACHE_DIRS: set[Path] = set()
_ATEXIT_REGISTERED = False
_PROVIDER_BINARY_STEMS: dict[str, str] = {
    "cloudflared": "cloudflared",
    "rathole": "rathole",
    "frp": "frpc",
}
_VALID_PROVIDERS: frozenset[str] = frozenset({"cloudflared", "rathole", "frp", "none"})


def _is_windows_os() -> bool:
    return os.name == "nt"


def _is_windows_defender_pua_error(exc: OSError) -> bool:
    """Return ``True`` when ``exc`` indicates Windows Defender PUA block (WinError 225/226)."""
    return getattr(exc, "winerror", None) in (_WINERROR_VIRUS_OR_PUA, _WINERROR_VIRUS_DELETED)


def _format_defender_pua_guidance(
    executable: Path,
    provider: str,
    *,
    active_sha256: str | None = None,
) -> str:
    """Build actionable, security-first recovery steps for Windows Defender PUA false positives."""
    pin_hint = (
        f"confirm PEERHOST_TUNNEL_BIN_SHA256={active_sha256}"
        if active_sha256
        else "pin the verified digest via PEERHOST_TUNNEL_BIN_SHA256=<64-hex>"
    )
    return (
        f"Windows Defender frequently flags open-source {provider} tunnel binaries "
        f"({executable.name}) as PUA. Recovery options: "
        f"(1) Verify the official release checksum in PowerShell "
        f"(`Get-FileHash '{executable}' -Algorithm SHA256`) and {pin_hint}; "
        f"(2) If verified against the official release, allow '{executable}' (or its parent "
        f"runtime folder) in Windows Security -> Protection history / Exclusions; "
        f"(3) Or set PEERHOST_TUNNEL_PROVIDER=none when connecting over WireGuard/Tailscale/LAN."
    )


def _is_within(path: Path, root: Path) -> bool:
    return path == root or path.is_relative_to(root)


def _is_regular_non_symlink(path: Path) -> bool:
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISREG(st.st_mode)


def _is_temp_tunnel_toml_name(name: str) -> bool:
    return name.endswith(".toml") and name.startswith(_TEMP_TOML_PREFIXES)


def _normalize_tracking_path(path: Path) -> Path:
    return Path(os.path.abspath(path))


def _atexit_cleanup_temp_tomls() -> None:
    """Best-effort interpreter-exit cleanup for ephemeral rathole/frpc TOML files."""
    with _TEMP_TOML_LOCK:
        active = list(_ACTIVE_TEMP_TOML_PATHS)
        _ACTIVE_TEMP_TOML_PATHS.clear()
        cache_dirs = list(_REGISTERED_CACHE_DIRS)
        _REGISTERED_CACHE_DIRS.clear()
    for path in active:
        unlink_quietly(path)
    for cache_dir in cache_dirs:
        with contextlib.suppress(OSError):
            sweep_stale_tunnel_configs(cache_dir)


def _ensure_atexit_registered() -> None:
    global _ATEXIT_REGISTERED
    if not _ATEXIT_REGISTERED:
        atexit.register(_atexit_cleanup_temp_tomls)
        _ATEXIT_REGISTERED = True


def _track_temp_toml(path: Path, cache_dir: Path) -> None:
    norm_path = _normalize_tracking_path(path)
    norm_cache = _normalize_tracking_path(cache_dir)
    with _TEMP_TOML_LOCK:
        _ensure_atexit_registered()
        _ACTIVE_TEMP_TOML_PATHS.add(norm_path)
        if len(_REGISTERED_CACHE_DIRS) < _MAX_REGISTERED_CACHE_DIRS:
            _REGISTERED_CACHE_DIRS.add(norm_cache)


def _register_cache_dir_for_atexit(cache_dir: Path) -> None:
    norm_cache = _normalize_tracking_path(cache_dir)
    with _TEMP_TOML_LOCK:
        _ensure_atexit_registered()
        if len(_REGISTERED_CACHE_DIRS) < _MAX_REGISTERED_CACHE_DIRS:
            _REGISTERED_CACHE_DIRS.add(norm_cache)


def _unlink_temp_toml(path: Path) -> None:
    norm_path = _normalize_tracking_path(path)
    try:
        unlink_quietly(path)
    finally:
        with _TEMP_TOML_LOCK:
            _ACTIVE_TEMP_TOML_PATHS.discard(norm_path)


def sweep_stale_tunnel_configs(
    cache_dir: Path,
    *,
    exclude: set[Path] | None = None,
    log: logging.Logger | None = None,
) -> int:
    """Remove stale ``rathole-e*.toml`` and ``frpc-e*.toml`` regular files from ``cache_dir``.

    Never follows symlinks and skips any path currently tracked as active.
    """
    expanded = cache_dir.expanduser()
    try:
        dir_stat = os.lstat(expanded)
    except OSError:
        return 0
    if not stat.S_ISDIR(dir_stat.st_mode):
        return 0

    with _TEMP_TOML_LOCK:
        excluded: set[Path] = set(_ACTIVE_TEMP_TOML_PATHS)
    if exclude:
        excluded.update(_normalize_tracking_path(p) for p in exclude)

    removed = 0
    try:
        with os.scandir(expanded) as entries:
            for entry in entries:
                if not _is_temp_tunnel_toml_name(entry.name):
                    continue
                try:
                    st = entry.stat(follow_symlinks=False)
                except OSError:
                    continue
                if not stat.S_ISREG(st.st_mode):
                    continue
                candidate = Path(entry.path)
                if _normalize_tracking_path(candidate) in excluded:
                    continue
                unlink_quietly(candidate)
                if not candidate.exists():
                    removed += 1
    except OSError:
        return removed
    if removed and log is not None:
        log.debug("[Tunnel] Swept %d stale tunnel TOML config(s) from %s.", removed, expanded)
    return removed


def _validate_port(port: int, *, label: str = "game_local_port") -> int:
    if (
        isinstance(port, bool)
        or not isinstance(port, int)
        or not (_MIN_UNPRIVILEGED_PORT <= port <= _MAX_PORT)
    ):
        raise ValueError(
            f"Invalid {label} {port!r}: must be an unprivileged integer in "
            f"{_MIN_UNPRIVILEGED_PORT}..{_MAX_PORT}."
        )
    return port


def _validate_epoch(epoch: int) -> int:
    if isinstance(epoch, bool) or not isinstance(epoch, int) or epoch < 0:
        raise ValueError(f"Invalid epoch {epoch!r}: must be a non-negative integer.")
    return epoch


def _validate_toml_scalar(value: str, *, name: str) -> str:
    """Reject empty strings, control chars, and TOML-injection metacharacters."""
    if not isinstance(value, str) or not value:
        raise ValueError(f"Invalid {name}: must be a non-empty string.")
    if _CONTROL_CHAR_RE.search(value):
        raise ValueError(f"Invalid {name}: contains forbidden control characters.")
    if any(ch in _FORBIDDEN_TOML_CHARS for ch in value):
        raise ValueError(
            f"Invalid {name}: contains forbidden TOML characters "
            "(CR/LF, quotes, brackets, or '\\')."
        )
    return value


def _validate_frpc_scalar(value: str, *, name: str) -> str:
    """Reject TOML metacharacters plus Go ``text/template`` braces (``{`` / ``}``)."""
    cleaned = _validate_toml_scalar(value, name=name)
    if any(ch in _FORBIDDEN_FRPC_TEMPLATE_CHARS for ch in cleaned):
        raise ValueError(
            f"Invalid {name}: must not contain '{{' or '}}' (Go template characters)."
        )
    return cleaned


def _parse_tunnel_server_addr(addr: str, *, name: str = "tunnel_server_addr") -> tuple[str, int]:
    """Validate and split a ``host:port`` remote tunnel server endpoint (no brackets/TOML chars)."""
    cleaned = _validate_toml_scalar(addr.strip(), name=name)
    if any(ch.isspace() for ch in cleaned):
        raise ValueError(f"Invalid {name}: must not contain whitespace.")
    if ":" not in cleaned:
        raise ValueError(f"Invalid {name}: expected 'host:port'.")
    host_part, port_part = cleaned.rsplit(":", 1)
    if not host_part or ":" in host_part:
        raise ValueError(f"Invalid {name}: expected 'host:port' without bare colons.")
    if not port_part.isdigit() or port_part.startswith("0"):
        raise ValueError(f"Invalid {name}: invalid port {port_part!r}.")
    port = int(port_part)
    if not (1 <= port <= _MAX_PORT):
        raise ValueError(f"Invalid {name}: port {port} out of range 1..{_MAX_PORT}.")
    try:
        ipaddress.IPv4Address(host_part)
    except ValueError:
        validate_hostname(host_part, name=name)
    return host_part, port


def _validate_sha256_pin(value: str | None, *, name: str) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError(f"{name} must be a string.")
    cleaned = value.strip().lower()
    if not cleaned:
        return None
    if not is_valid_sha256(cleaned):
        raise ValueError(f"{name} must be a 64-character hexadecimal SHA-256 digest.")
    return cleaned


def _format_service_name(host_id: str, epoch: int) -> str:
    """Build canonical ``host-<host_id>-e<epoch>`` matching ``server.proxy.format_slot_name``."""
    safe_host = validate_safe_identifier(host_id.strip(), name="host_id")
    safe_epoch = _validate_epoch(epoch)
    candidate = f"host-{safe_host}-e{safe_epoch}"
    if len(candidate) > _MAX_SLOT_NAME_LENGTH:
        host_digest = hashlib.sha256(safe_host.encode()).hexdigest()[:_SLOT_HASH_HEX_LEN]
        epoch_suffix = f"-e{safe_epoch}"
        keep_len = (
            _MAX_SLOT_NAME_LENGTH - len("host-") - 1 - _SLOT_HASH_HEX_LEN - len(epoch_suffix)
        )
        if keep_len >= 1:
            prefix = safe_host[:keep_len].rstrip("._-")
            if prefix:
                candidate = f"host-{prefix}-{host_digest}{epoch_suffix}"
            else:
                candidate = f"host-{host_digest}{epoch_suffix}"
        elif len(f"host-{host_digest}{epoch_suffix}") <= _MAX_SLOT_NAME_LENGTH:
            candidate = f"host-{host_digest}{epoch_suffix}"
        else:
            pair_digest = hashlib.sha256(f"{safe_host}\0{safe_epoch}".encode()).hexdigest()[:32]
            candidate = f"host-{pair_digest}"
    return _validate_toml_scalar(
        validate_safe_identifier(candidate, name="service_name"),
        name="service_name",
    )


def _format_rathole_service_name(
    *,
    epoch: int,
    slot_port: int | None = None,
    slot_port_start: int = _DEFAULT_SLOT_PORT_BASE,
    slot_port_count: int = _DEFAULT_SLOT_PORT_POOL_SIZE,
    service_name: str | None = None,
) -> str:
    """Compute a deterministic ``rathole`` service name matching ``slot-0``..``slot-31``."""
    if service_name is not None:
        return _validate_toml_scalar(
            validate_safe_identifier(service_name.strip(), name="service_name"),
            name="service_name",
        )
    safe_epoch = _validate_epoch(epoch)
    safe_start = _validate_port(slot_port_start, label="slot_port_start")
    if (
        isinstance(slot_port_count, bool)
        or not isinstance(slot_port_count, int)
        or slot_port_count < 1
    ):
        raise ValueError("slot_port_count must be a positive integer.")
    if slot_port is not None:
        safe_slot_port = _validate_port(slot_port, label="slot_port")
        if safe_start <= safe_slot_port < safe_start + slot_port_count:
            return f"slot-{(safe_slot_port - safe_start) % slot_port_count}"
    return f"slot-{safe_epoch % slot_port_count}"


def render_rathole_client_toml(
    *,
    remote_addr: str,
    remote_public_key: str,
    auth_token: str,
    host_id: str,
    epoch: int,
    local_port: int = 25565,
    slot_port: int | None = None,
    slot_port_start: int = _DEFAULT_SLOT_PORT_BASE,
    slot_port_count: int = _DEFAULT_SLOT_PORT_POOL_SIZE,
    service_name: str | None = None,
) -> str:
    """Render a strict, injection-guarded ``rathole`` client TOML configuration."""
    host_part, port_num = _parse_tunnel_server_addr(remote_addr, name="remote_addr")
    validated_addr = _validate_toml_scalar(f"{host_part}:{port_num}", name="remote_addr")
    validated_key = _validate_toml_scalar(
        remote_public_key.strip(), name="rathole_remote_public_key"
    )
    validated_token = _validate_toml_scalar(auth_token.strip(), name="auth_token")
    validate_safe_identifier(host_id.strip(), name="host_id")
    safe_epoch = _validate_epoch(epoch)
    resolved_service = _format_rathole_service_name(
        epoch=safe_epoch,
        slot_port=slot_port,
        slot_port_start=slot_port_start,
        slot_port_count=slot_port_count,
        service_name=service_name,
    )
    safe_local_port = _validate_port(local_port, label="local_port")
    return (
        "[client]\n"
        f'remote_addr = "{validated_addr}"\n'
        "heartbeat_timeout = 5\n"
        "retry_interval = 1\n"
        "\n"
        "[client.transport]\n"
        'type = "noise"\n'
        "\n"
        "[client.transport.noise]\n"
        f'remote_public_key = "{validated_key}"\n'
        "\n"
        f'[client.services."{resolved_service}"]\n'
        f'token = "{validated_token}"\n'
        f'local_addr = "127.0.0.1:{safe_local_port}"\n'
    )


def _normalize_trusted_ca_path(trusted_ca_file: str | PurePath) -> str:
    """Normalize a trusted CA file path for ``frpc`` TOML (converting Windows ``\\`` on NT)."""
    raw_value = (
        trusted_ca_file.as_posix()
        if isinstance(trusted_ca_file, PurePath)
        else str(trusted_ca_file)
    )
    if _CONTROL_CHAR_RE.search(raw_value) or "\u2028" in raw_value or "\u2029" in raw_value:
        raise ValueError("Invalid trusted_ca_file: contains forbidden control characters.")
    raw = raw_value.strip()
    if not raw:
        return ""
    if any(ch in ('"', "[", "]", "{", "}") for ch in raw):
        raise ValueError(
            "Invalid trusted_ca_file: contains forbidden TOML or Go template characters."
        )
    if raw.startswith(("\\\\", "//")) or raw.endswith(("\\", "/")):
        raise ValueError("Invalid trusted_ca_file: must be a regular local file path.")
    if _WIN_DRIVE_RELATIVE_RE.match(raw):
        raise ValueError("Invalid trusted_ca_file: must not be a drive-relative Windows path.")
    if _is_windows_os() and "\\" in raw:
        raw = PureWindowsPath(raw).as_posix()
    if (
        raw.startswith("-")
        or ".." in PurePosixPath(raw).parts
        or ".." in PureWindowsPath(raw).parts
    ):
        raise ValueError("Invalid trusted_ca_file: must not contain '..' or start with '-'.")
    return _validate_frpc_scalar(raw, name="trusted_ca_file")


def render_frpc_toml(
    *,
    server_addr: str,
    auth_token: str,
    host_id: str,
    epoch: int,
    slot_port: int,
    local_port: int = 25565,
    trusted_ca_file: str | PurePath | None = None,
) -> str:
    """Render a strict, injection-guarded TLS-enforced ``frpc`` TOML configuration."""
    server_host, server_port = _parse_tunnel_server_addr(server_addr, name="server_addr")
    validated_token = _validate_frpc_scalar(auth_token.strip(), name="auth_token")
    proxy_name = _format_service_name(host_id, epoch)
    safe_slot_port = _validate_port(slot_port, label="slot_port")
    safe_local_port = _validate_port(local_port, label="local_port")
    tls_ca_line = ""
    if trusted_ca_file is not None:
        validated_ca = _normalize_trusted_ca_path(trusted_ca_file)
        if validated_ca:
            tls_ca_line = f'transport.tls.trustedCaFile = "{validated_ca}"\n'
    return (
        f'serverAddr = "{server_host}"\n'
        f"serverPort = {server_port}\n"
        "\n"
        'auth.method = "token"\n'
        'auth.additionalScopes = ["HeartBeats", "NewWorkConns"]\n'
        f'auth.token = "{validated_token}"\n'
        "\n"
        "transport.tls.enable = true\n"
        f"{tls_ca_line}"
        "transport.heartbeatInterval = 2\n"
        "transport.heartbeatTimeout = 5\n"
        "\n"
        "[[proxies]]\n"
        f'name = "{proxy_name}"\n'
        'type = "tcp"\n'
        'localIP = "127.0.0.1"\n'
        f"localPort = {safe_local_port}\n"
        f"remotePort = {safe_slot_port}\n"
    )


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


def _ensure_dir_outside_world_dir(path: Path, world_dir: Path, *, label: str) -> Path:
    expanded_dir = path.expanduser()
    if expanded_dir.is_symlink():
        raise ValueError(f"Refusing symlinked tunnel {label}: {expanded_dir}")
    expanded_world = world_dir.expanduser()
    resolved_world = expanded_world.resolve()
    abs_dir = Path(os.path.abspath(expanded_dir))
    abs_world = Path(os.path.abspath(expanded_world))
    resolved_dir = expanded_dir.resolve()
    if (
        _is_within(abs_dir, abs_world)
        or _is_within(abs_dir, resolved_world)
        or _is_within(resolved_dir, abs_world)
        or _is_within(resolved_dir, resolved_world)
    ):
        raise ValueError(
            f"Refusing to write tunnel {label} inside world_dir ({abs_dir}). "
            "Store ephemeral tunnel configs in cache_dir strictly outside world_dir."
        )
    return resolved_dir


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
    temp_config_path: Path | None = None


class ClientTunnelManager:
    """Manages Host and Participant reverse-tunnel processes across supported providers."""

    def __init__(
        self,
        world_dir: Path,
        *,
        runtime_dir: Path | None = None,
        cache_dir: Path | None = None,
        provider: TunnelProvider = "cloudflared",
        tunnel_config: TunnelConfig | None = None,
        tunnel_token: str = "",
        config_file: Path | None = None,
        origincert_file: Path | None = None,
        cloudflared_path: Path | None = None,
        binary_path: Path | None = None,
        allow_world_cloudflared: bool = False,
        cloudflared_sha256: str | None = None,
        tunnel_bin_sha256: str | None = None,
        server_addr: str = "",
        auth_token: str = "",
        rathole_remote_public_key: str = "",
        trusted_ca_file: str | PurePath | None = None,
        frp_require_trusted_ca: bool = True,
        host_id: str = "host",
        epoch: int = 0,
        slot_port: int | None = None,
        local_game_port: int = 25565,
        process_tracker: ProcessTracker | None = None,
        debug: bool = False,
        startup_grace_seconds: float = 0.5,
        logger: logging.Logger | None = None,
    ) -> None:
        normalized_provider = provider.strip().lower() if isinstance(provider, str) else ""
        if normalized_provider not in _VALID_PROVIDERS:
            raise ValueError(
                f"Unsupported tunnel provider {provider!r}; expected one of "
                "cloudflared, rathole, frp, none."
            )
        self._provider: TunnelProvider = normalized_provider  # type: ignore[assignment]
        self._world_dir = world_dir.expanduser().resolve()
        self._runtime_dir = (
            runtime_dir.expanduser().resolve() if runtime_dir is not None else None
        )
        self._cache_dir = (
            cache_dir.expanduser()
            if cache_dir is not None
            else self._world_dir.parent / "cache"
        )
        self._tunnel_config = tunnel_config or TunnelConfig()
        self._tunnel_token = tunnel_token.strip()
        if _CONTROL_CHAR_RE.search(self._tunnel_token):
            raise ValueError("tunnel_token must not contain control characters.")
        self._auth_token = auth_token.strip()
        if _CONTROL_CHAR_RE.search(self._auth_token):
            raise ValueError("auth_token must not contain control characters.")
        self._rathole_remote_public_key = rathole_remote_public_key.strip()
        if _CONTROL_CHAR_RE.search(self._rathole_remote_public_key):
            raise ValueError("rathole_remote_public_key must not contain control characters.")
        self._frp_require_trusted_ca = bool(frp_require_trusted_ca)
        self._trusted_ca_file: Path | None = None
        if trusted_ca_file is not None:
            ca_str = _normalize_trusted_ca_path(trusted_ca_file)
            if ca_str:
                self._trusted_ca_file = Path(ca_str)
        self._server_addr = server_addr.strip()
        if _CONTROL_CHAR_RE.search(self._server_addr):
            raise ValueError("server_addr must not contain control characters.")
        self._host_id = validate_safe_identifier(host_id.strip(), name="host_id")
        self._epoch = _validate_epoch(epoch)
        self._slot_port = (
            _validate_port(slot_port, label="slot_port") if slot_port is not None else None
        )
        self._local_game_port = _validate_port(local_game_port, label="local_game_port")
        self._config_file = config_file
        self._origincert_file = origincert_file

        stem = _PROVIDER_BINARY_STEMS.get(self._provider, "cloudflared")
        self._exe_stem = stem
        self._exe_name = executable_name(stem)
        self._explicit_binary_path = (
            binary_path if binary_path is not None else cloudflared_path
        )
        self._explicit_cloudflared_path = cloudflared_path
        self._world_cloudflared_path = (
            self._world_dir / "cloudflared-tunnel" / executable_name("cloudflared")
        )
        self._cloudflared_path = (
            cloudflared_path if cloudflared_path is not None else self._world_cloudflared_path
        )
        self._allow_world_cloudflared = bool(allow_world_cloudflared)
        validated_cf_pin = _validate_sha256_pin(cloudflared_sha256, name="cloudflared_sha256")
        validated_bin_pin = _validate_sha256_pin(tunnel_bin_sha256, name="tunnel_bin_sha256")
        if (
            self._provider == "cloudflared"
            and validated_cf_pin is not None
            and validated_bin_pin is not None
            and validated_cf_pin != validated_bin_pin
        ):
            raise ValueError(
                "Conflicting cloudflared_sha256 and tunnel_bin_sha256 values supplied."
            )
        self._cloudflared_sha256 = validated_cf_pin
        self._active_sha256: str | None = (
            validated_cf_pin or validated_bin_pin
            if self._provider == "cloudflared"
            else validated_bin_pin
        )
        self._process_tracker = process_tracker
        self._debug = debug
        self._startup_grace_seconds = max(0.0, startup_grace_seconds)
        self._log = logger or _default_logger
        self._host: _ManagedTunnel | None = None
        self._access: _ManagedTunnel | None = None
        self._host_lock = asyncio.Lock()
        if self._provider in ("rathole", "frp"):
            self.sweep_stale_configs()

    @property
    def provider(self) -> TunnelProvider:
        """Configured reverse tunnel provider name."""
        return self._provider

    @property
    def cloudflared_path(self) -> Path:
        """Configured explicit or world-bundle path for the ``cloudflared`` binary."""
        return self._cloudflared_path

    @property
    def tunnel_config(self) -> TunnelConfig:
        """Current validated :class:`TunnelConfig`."""
        return self._tunnel_config

    @property
    def active_temp_config_path(self) -> Path | None:
        """Return the active ephemeral TOML config path for ``rathole``/``frp``, if running."""
        return self._host.temp_config_path if self._host is not None else None

    def sweep_stale_configs(self) -> int:
        """Remove leftover ``rathole-e*.toml`` / ``frpc-e*.toml`` files in ``cache_dir``."""
        try:
            resolved_cache = _ensure_dir_outside_world_dir(
                self._cache_dir,
                self._world_dir,
                label="cache_dir",
            )
        except (ValueError, OSError):
            return 0
        _register_cache_dir_for_atexit(resolved_cache)
        exclude: set[Path] = set()
        if self._host is not None and self._host.temp_config_path is not None:
            exclude.add(self._host.temp_config_path)
        return sweep_stale_tunnel_configs(resolved_cache, exclude=exclude, log=self._log)

    def _log_tag(self) -> str:
        return "Cloudflare" if self._provider == "cloudflared" else f"Tunnel:{self._provider}"

    def resolve_executable(self) -> Path | None:
        """Return the configured tunnel binary path in strict trust priority order.

        Priority:
        1. Explicit ``binary_path`` / ``cloudflared_path`` argument (rejects symlinks; fail-closed).
        2. ``runtime_dir / <exe>`` or ``runtime_dir / <provider> / <exe>``
           (rejects any symlink component beneath ``runtime_dir``).
        3. System ``PATH`` via ``shutil.which`` (must resolve to a regular file, and must not
           reside inside ``world_dir`` unless ``provider == "cloudflared"`` and
           ``allow_world_cloudflared=True``).
        4. ``world_dir / "cloudflared-tunnel" / cloudflared[.exe]`` **only** when
           ``provider == "cloudflared"`` and ``allow_world_cloudflared=True``.
        """
        if self._provider == "none":
            return None

        tag = self._log_tag()
        allow_world = self._provider == "cloudflared" and self._allow_world_cloudflared

        if self._explicit_binary_path is not None:
            candidate = self._explicit_binary_path.expanduser()
            try:
                if candidate.is_symlink():
                    self._log.error(
                        "[%s] Refusing symlinked explicit %s executable: %s",
                        tag,
                        self._exe_stem,
                        candidate,
                    )
                    return None
            except OSError:
                return None
            if _is_regular_non_symlink(candidate):
                return candidate.resolve()
            return None

        if self._runtime_dir is not None:
            runtime_rels = (self._exe_name, f"{self._provider}/{self._exe_name}")
            for rel in runtime_rels:
                if has_symlink_component(self._runtime_dir, rel):
                    self._log.warning(
                        "[%s] Skipping symlinked runtime %s path: %s",
                        tag,
                        self._exe_stem,
                        rel,
                    )
                    continue
                candidate = self._runtime_dir.joinpath(*rel.split("/"))
                if _is_regular_non_symlink(candidate):
                    return candidate

        system_exe = shutil.which(self._exe_name) or shutil.which(self._exe_stem)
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
                if in_world and not allow_world:
                    self._log.warning(
                        "[%s] Ignoring PATH %s inside world_dir "
                        "(allow_world_cloudflared=False): %s",
                        tag,
                        self._exe_stem,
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
                        "[%s] Ignoring symlinked PATH %s inside world_dir: %s",
                        tag,
                        self._exe_stem,
                        abs_which,
                    )
                else:
                    return resolved

        if allow_world:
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
        tag = self._log_tag()
        allow_world = self._provider == "cloudflared" and self._allow_world_cloudflared
        if self._explicit_binary_path is not None:
            candidate = self._explicit_binary_path.expanduser()
            try:
                if candidate.is_symlink() or not _is_regular_non_symlink(candidate):
                    self._log.error(
                        "[%s] Refusing unsafe explicit %s path: %s",
                        tag,
                        self._exe_stem,
                        candidate,
                    )
                    return False
            except OSError:
                return False
        elif _is_within(executable, self._world_dir):
            if not allow_world:
                self._log.error(
                    "[%s] Refusing world_dir %s (not permitted).",
                    tag,
                    self._exe_stem,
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
                    "[%s] Refusing symlinked %s binary inside runtime_dir.",
                    tag,
                    self._exe_stem,
                )
                return False

        if self._active_sha256 is not None:
            try:
                actual = sha256_file(executable)
            except OSError as exc:
                if _is_windows_defender_pua_error(exc):
                    winerror = getattr(exc, "winerror", None)
                    self._log.error(
                        "[%s] %s blocked by Windows Defender / SmartScreen while hashing "
                        "(WinError %s): %s",
                        tag,
                        self._exe_stem,
                        winerror,
                        _format_defender_pua_guidance(
                            executable,
                            self._provider,
                            active_sha256=self._active_sha256,
                        ),
                    )
                else:
                    self._log.error(
                        "[%s] Unable to hash %s executable %s: %s",
                        tag,
                        self._exe_stem,
                        executable,
                        exc,
                    )
                return False
            if not verify_sha256(actual, self._active_sha256):
                self._log.error(
                    "[%s] %s SHA-256 mismatch for %s (refusing to start unverified binary).",
                    tag,
                    self._exe_stem,
                    executable,
                )
                return False
        return True

    def has_cloudflared(self) -> bool:
        """Return ``True`` when the configured tunnel executable is available locally."""
        if self._provider == "none":
            return False
        return self.resolve_executable() is not None

    def update_config(self, tunnel_config: TunnelConfig) -> None:
        """Replace the active validated tunnel configuration."""
        self._tunnel_config = tunnel_config
        self._log.debug(
            "[%s] Updated tunnel config: %s:%d",
            self._log_tag(),
            tunnel_config.game_hostname or "<unset>",
            tunnel_config.game_local_port,
        )

    def _write_temp_toml_config(self, prefix: str, content: str) -> Path:
        """Write an ephemeral ``0o600`` TOML config strictly inside ``cache_dir``."""
        resolved_cache = _ensure_dir_outside_world_dir(
            self._cache_dir,
            self._world_dir,
            label="cache_dir",
        )
        existed = resolved_cache.exists()
        resolved_cache.mkdir(parents=True, mode=0o700, exist_ok=True)
        if os.name == "posix" and not existed:
            with contextlib.suppress(PermissionError):
                os.chmod(resolved_cache, 0o700)
        filename = f"{prefix}-{secrets.token_hex(8)}.toml"
        target = resolved_cache / filename
        _track_temp_toml(target, resolved_cache)
        try:
            atomic_write_bytes(target, content.encode("utf-8"), mode=0o600)
        except BaseException:
            _unlink_temp_toml(target)
            raise
        return target

    def build_host_command(self, executable: Path) -> tuple[list[str], dict[str, str], Path]:
        """Construct validated ``(argv, env, cwd)`` for Host ``cloudflared`` tunnel mode.

        Scrubs ``PEERHOST_*`` and inherited ``TUNNEL_TOKEN`` via
        :func:`sanitized_subprocess_env`. Prefers token authentication via
        ``TUNNEL_TOKEN`` environment variable so the credential never appears in
        process argument listings. Falls back to an explicit ``config_file`` stored
        strictly outside ``world_dir``.
        """
        if self._provider != "cloudflared":
            raise ValueError(
                f"build_host_command() is for provider='cloudflared'; use start_host_mode() "
                f"for provider={self._provider!r}."
            )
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

    def _prepare_provider_host_command(
        self,
        executable: Path,
        *,
        host_id: str,
        epoch: int,
        slot_port: int | None,
        local_game_port: int,
        slot_name: str | None = None,
        created_temp: list[Path] | None = None,
    ) -> tuple[list[str], dict[str, str], Path, Path | None, str]:
        """Return ``(argv, env, cwd, temp_config_path, registration_key)`` for Host mode."""
        if self._provider == "cloudflared":
            cmd, env, cwd = self.build_host_command(executable)
            return cmd, env, cwd, None, "cloudflared_host"

        if self._provider == "rathole":
            rathole_service: str | None = None
            if slot_name is not None:
                cleaned_slot = slot_name.strip()
                if _RATHOLE_SLOT_NAME_RE.fullmatch(cleaned_slot):
                    rathole_service = cleaned_slot
            toml_text = render_rathole_client_toml(
                remote_addr=self._server_addr,
                remote_public_key=self._rathole_remote_public_key,
                auth_token=self._auth_token,
                host_id=host_id,
                epoch=epoch,
                local_port=local_game_port,
                slot_port=slot_port,
                service_name=rathole_service,
            )
            temp_path = self._write_temp_toml_config(f"rathole-e{epoch}", toml_text)
            if created_temp is not None:
                created_temp.append(temp_path)
            return (
                [str(executable), "--client", str(temp_path)],
                sanitized_subprocess_env(),
                temp_path.parent,
                temp_path,
                "rathole_host",
            )

        if self._provider == "frp":
            effective_slot_port = (
                slot_port
                if slot_port is not None
                else _DEFAULT_SLOT_PORT_BASE + (epoch % _DEFAULT_SLOT_PORT_POOL_SIZE)
            )
            if self._frp_require_trusted_ca and self._trusted_ca_file is None:
                raise ValueError(
                    "frp_tls_trusted_ca_file is required when frp_require_trusted_ca=True "
                    "(refusing unverified opportunistic frpc TLS). Configure "
                    "frp_tls_trusted_ca_file to your VPS ca.crt or set "
                    "frp_require_trusted_ca=False explicitly for insecure testing."
                )
            resolved_ca: Path | None = None
            if self._trusted_ca_file is not None:
                resolved_ca = _ensure_outside_world_dir(
                    self._trusted_ca_file,
                    self._world_dir,
                    label="TLS CA file",
                )
            toml_text = render_frpc_toml(
                server_addr=self._server_addr,
                auth_token=self._auth_token,
                host_id=host_id,
                epoch=epoch,
                slot_port=effective_slot_port,
                local_port=local_game_port,
                trusted_ca_file=resolved_ca,
            )
            temp_path = self._write_temp_toml_config(f"frpc-e{epoch}", toml_text)
            if created_temp is not None:
                created_temp.append(temp_path)
            return (
                [str(executable), "-c", str(temp_path)],
                sanitized_subprocess_env(),
                temp_path.parent,
                temp_path,
                "frp_host",
            )

        raise ValueError(f"Unsupported tunnel provider: {self._provider!r}")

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

    async def start_host_mode(
        self,
        *,
        host_id: str | None = None,
        epoch: int | None = None,
        slot_port: int | None = None,
        slot_name: str | None = None,
        local_game_port: int | None = None,
    ) -> bool:
        """Start the Host reverse tunnel (idempotent when already running)."""
        if self._provider == "none":
            self._log.debug("[Tunnel:none] Host tunnel disabled (provider=none); no-op.")
            return True
        async with self._host_lock:
            if self.is_host_running():
                return True
            await self._stop_host_unlocked()
            if self._provider in ("rathole", "frp"):
                await anyio.to_thread.run_sync(self.sweep_stale_configs)

            tag = self._log_tag()
            executable = self.resolve_executable()
            if executable is None:
                hint_dir = self._runtime_dir if self._runtime_dir is not None else Path("runtime")
                self._log.error(
                    "[%s] %s executable not found for Host mode. Place '%s' in '%s' (or PATH), "
                    "optionally verify/pin with PEERHOST_TUNNEL_BIN_SHA256 (run "
                    "`peerhost-launcher --check-tunnel --tunnel-provider %s`), or set "
                    "PEERHOST_TUNNEL_PROVIDER=none for WireGuard/Tailscale/LAN.",
                    tag,
                    self._exe_stem,
                    self._exe_name,
                    hint_dir,
                    self._provider,
                )
                return False

            if not await anyio.to_thread.run_sync(self._verify_executable_ready, executable):
                return False

            eff_host_id = self._host_id if host_id is None else host_id
            eff_epoch = self._epoch if epoch is None else epoch
            eff_slot_port = self._slot_port if slot_port is None else slot_port
            eff_local_port = (
                self._local_game_port if local_game_port is None else local_game_port
            )

            temp_config_path: Path | None = None
            created_temp: list[Path] = []
            try:
                cmd, env, cwd, temp_config_path, reg_key = await anyio.to_thread.run_sync(
                    lambda: self._prepare_provider_host_command(
                        executable,
                        host_id=eff_host_id,
                        epoch=eff_epoch,
                        slot_port=eff_slot_port,
                        slot_name=slot_name,
                        local_game_port=eff_local_port,
                        created_temp=created_temp,
                    )
                )
            except (ValueError, FileNotFoundError, OSError) as exc:
                for candidate in created_temp:
                    _unlink_temp_toml(candidate)
                if temp_config_path is not None:
                    _unlink_temp_toml(temp_config_path)
                self._log.error("[%s] Cannot start Host mode: %s", tag, exc)
                return False
            except BaseException:
                for candidate in created_temp:
                    _unlink_temp_toml(candidate)
                if temp_config_path is not None:
                    _unlink_temp_toml(temp_config_path)
                raise

            try:
                managed = await self._spawn(
                    cmd,
                    env=env,
                    cwd=cwd,
                    mode_name="Host-Mode",
                    registration_key=reg_key,
                    temp_config_path=temp_config_path,
                )
            except BaseException:
                if temp_config_path is not None:
                    _unlink_temp_toml(temp_config_path)
                raise
            if managed is None and temp_config_path is not None:
                _unlink_temp_toml(temp_config_path)
            self._host = managed
            return managed is not None

    async def start_participant_mode(self) -> bool:
        """Start the Participant TCP access listener (no-op when provider != ``cloudflared``)."""
        if self._provider != "cloudflared":
            self._log.debug(
                "[%s] Participant local tunnel is a no-op (players connect directly to VPS Gate).",
                self._log_tag(),
            )
            return True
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

    async def _stop_host_unlocked(self) -> None:
        managed = self._host
        self._host = None
        if managed is not None:
            self._log.info(
                "[%s] Stopping Host-Mode (PID: %s)...",
                self._log_tag(),
                managed.process.pid,
            )
            await self._stop_managed(managed)

    async def stop_host(self) -> None:
        """Stop the Host tunnel process and clean up drain tasks, temp TOML, and tracker."""
        async with self._host_lock:
            await self._stop_host_unlocked()

    async def stop_access(self) -> None:
        """Stop the Participant access process and clean up drain tasks and tracking state."""
        managed = self._access
        self._access = None
        if managed is not None:
            self._log.info(
                "[%s] Stopping Access-Mode (PID: %s)...",
                self._log_tag(),
                managed.process.pid,
            )
            await self._stop_managed(managed)

    async def stop_all(self) -> None:
        """Stop both Host and Participant tunnel processes."""
        await self.stop_host()
        await self.stop_access()

    def force_kill_all_sync(self, *, timeout: float = 5.0) -> None:
        """Synchronously terminate Host and Participant tunnel process trees and temp files."""
        tag = self._log_tag()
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
                        "[%s] Force-killed %s process tree (PID: %s).",
                        tag,
                        managed.registration_key,
                        proc.pid,
                    )
            finally:
                if managed.temp_config_path is not None:
                    _unlink_temp_toml(managed.temp_config_path)
                    managed.temp_config_path = None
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
        temp_config_path: Path | None = None,
    ) -> _ManagedTunnel | None:
        tag = self._log_tag()
        self._log.info("[%s] Starting %s...", tag, mode_name)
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
            if temp_config_path is not None:
                _unlink_temp_toml(temp_config_path)
            if _is_windows_defender_pua_error(exc):
                winerror = getattr(exc, "winerror", None)
                exe_path = Path(cmd[0]) if cmd else Path(self._exe_name)
                self._log.error(
                    "[%s] %s blocked by Windows Defender / SmartScreen (WinError %s): %s",
                    tag,
                    mode_name,
                    winerror,
                    _format_defender_pua_guidance(
                        exe_path,
                        self._provider,
                        active_sha256=self._active_sha256,
                    ),
                )
            else:
                self._log.error("[%s] Failed to launch %s: %s", tag, mode_name, exc)
            return None
        except BaseException:
            if temp_config_path is not None:
                _unlink_temp_toml(temp_config_path)
            raise

        stderr_tail: deque[str] = deque(maxlen=_STDERR_TAIL_LINES)

        def _on_stdout(line: str) -> None:
            if line:
                self._log.debug("[%s:%s] %s", tag, mode_name, line)

        def _on_stderr(line: str) -> None:
            if line:
                stderr_tail.append(line)
                self._log.debug("[%s:%s:err] %s", tag, mode_name, line)

        stdout_task: asyncio.Task[None] | None = None
        stderr_task: asyncio.Task[None] | None = None
        managed: _ManagedTunnel | None = None
        try:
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
                temp_config_path=temp_config_path,
            )
            if self._startup_grace_seconds > 0:
                await asyncio.sleep(self._startup_grace_seconds)
        except BaseException:
            try:
                if managed is not None:
                    with anyio.CancelScope(shield=True):
                        await self._stop_managed(managed)
            finally:
                for task in (stdout_task, stderr_task):
                    if task is not None and not task.done():
                        task.cancel()
                if process.pid and process.returncode is None:
                    with contextlib.suppress(OSError):
                        terminate_process_tree(process.pid, timeout=2.0)
                if temp_config_path is not None:
                    _unlink_temp_toml(temp_config_path)
            raise

        if process.returncode is not None:
            await self._cancel_drains(managed)
            if temp_config_path is not None:
                _unlink_temp_toml(temp_config_path)
            tail_text = " | ".join(stderr_tail) if stderr_tail else "<no stderr>"
            self._log.error(
                "[%s] %s exited immediately (code=%s): %s",
                tag,
                mode_name,
                process.returncode,
                tail_text,
            )
            return None

        if self._process_tracker is not None and process.pid:
            try:
                self._process_tracker.register(registration_key, process.pid, self._exe_name)
            except BaseException:
                with anyio.CancelScope(shield=True):
                    await self._stop_managed(managed)
                raise

        self._log.info("[%s] %s started (PID: %s).", tag, mode_name, process.pid)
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
            self._log.warning("[%s] Error while stopping process: %s", self._log_tag(), exc)
        finally:
            await self._cancel_drains(managed)
            if managed.temp_config_path is not None:
                _unlink_temp_toml(managed.temp_config_path)
                managed.temp_config_path = None
            if self._process_tracker is not None:
                self._process_tracker.unregister(managed.registration_key)


__all__ = [
    "ClientTunnelManager",
    "TunnelConfig",
    "TunnelProvider",
    "render_frpc_toml",
    "render_rathole_client_toml",
    "sweep_stale_tunnel_configs",
]
