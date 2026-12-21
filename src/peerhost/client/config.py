"""Client runtime settings loaded from environment variables and optional JSON config.

Zero disk I/O occurs at module import time. Use :meth:`ClientSettings.load` to merge
an optional ``settings.json`` file with ``PEERHOST_*`` environment overrides.
"""

from __future__ import annotations

import os
import re
import socket
import tempfile
from collections.abc import Mapping
from pathlib import Path, PurePath, PurePosixPath, PureWindowsPath
from typing import Any, Literal

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from peerhost.shared.files import is_valid_sha256, read_json
from peerhost.shared.paths import (
    default_repo_root,
    validate_safe_identifier,
    validate_server_url,
)

DEFAULT_MAX_DOWNLOAD_BYTES: int = 512 * 1024 * 1024  # 512 MiB
DEFAULT_MAX_MANIFEST_ENTRIES: int = 100_000
DEFAULT_MAX_MANIFEST_BYTES: int = 16 * 1024 * 1024  # 16 MiB
DEFAULT_UPLOAD_BATCH_TARGET_BYTES: int = 32 * 1024 * 1024  # 32 MiB
DEFAULT_MAX_COLD_ARCHIVE_BYTES: int = 64 * 1024 * 1024 * 1024  # 64 GiB
DEFAULT_SYNC_RAM_BUDGET_BYTES: int = 64 * 1024 * 1024  # 64 MiB

TunnelProvider = Literal["cloudflared", "rathole", "frp", "none"]
StandbyMode = Literal["off", "warm", "hot_paper"]

_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_WIN_DRIVE_RELATIVE_RE = re.compile(r"^[A-Za-z]:(?![/\\])")
_DISALLOWED_HOST_ID_CHARS_RE = re.compile(r"[^A-Za-z0-9._-]+")
_WORLD_NAME_PATTERN = r"^[A-Za-z0-9._-]{1,64}$"


def _canonical_os_symlink_prefixes() -> frozenset[Path]:
    """Return canonical OS root symlink aliases (e.g. macOS ``/var``, ``/tmp``, ``/etc``)."""
    aliases: set[Path] = set()
    if os.name == "posix":
        for name in ("var", "tmp", "etc"):
            root_alias = Path(os.sep, name)
            try:
                if root_alias.is_symlink() and root_alias.resolve().is_relative_to(
                    Path(os.sep, "private")
                ):
                    aliases.add(root_alias)
            except OSError:
                continue
    try:
        raw_tmp = Path(os.path.abspath(tempfile.gettempdir()))
        resolved_tmp = raw_tmp.resolve()
        if raw_tmp != resolved_tmp:
            current = Path(raw_tmp.anchor) if raw_tmp.anchor else Path(".")
            parts = raw_tmp.parts[1:] if raw_tmp.anchor else raw_tmp.parts
            for part in parts:
                current = current / part
                try:
                    is_sym = current.is_symlink()
                except OSError:
                    break
                if is_sym:
                    aliases.add(current)
    except OSError:
        pass
    return frozenset(aliases)


def default_client_base_dir() -> Path:
    """Return the default client directory without consulting process CWD.

    Supports both:
    - Standalone downloaded client bundle: ``<client_dir>/peerhost/client/config.py``
    - Repository ``src/`` layout: ``<repo_root>/src/peerhost/client/config.py``
    """
    here = Path(__file__).resolve()
    package_parent = here.parents[2]
    if package_parent.name == "src":
        return default_repo_root() / "client"
    return package_parent


def default_host_id() -> str:
    """Derive a valid, identifier-safe default Host ID from the local hostname."""
    raw = socket.gethostname().strip()
    sanitized = _DISALLOWED_HOST_ID_CHARS_RE.sub("-", raw).strip("-.")
    if not sanitized or sanitized in (".", ".."):
        sanitized = "peerhost-node"
    truncated = sanitized[:128]
    return validate_safe_identifier(truncated, name="host_id")


def _is_windows_os() -> bool:
    return os.name == "nt"


def _validate_safe_watch_dir(resolved_watch: Path) -> None:
    """Reject overly broad ``watch_dir`` roots (filesystem root or exact user ``$HOME``)."""
    if resolved_watch == resolved_watch.parent:
        raise ValueError(
            f"Refusing unsafe watch_dir pointing to filesystem root: {resolved_watch}"
        )
    try:
        resolved_home = Path.home().resolve()
    except (RuntimeError, OSError):
        resolved_home = None
    if resolved_home is not None and resolved_watch == resolved_home:
        raise ValueError(
            f"Refusing unsafe watch_dir pointing to user home directory: {resolved_watch}"
        )


class ClientSettings(BaseSettings):
    """Typed, validated configuration for the PeerHost client runtime."""

    model_config = SettingsConfigDict(
        env_prefix="PEERHOST_",
        env_file=None,
        extra="ignore",
        validate_assignment=True,
    )

    server_url: str = Field(..., description="Base HTTPS URL of the Coordinator Server.")
    allow_insecure_http: bool = Field(
        default=False,
        description="Explicit opt-in permitting cleartext http:// to non-localhost hosts.",
    )
    api_key: str = Field(
        default="",
        repr=False,
        description="Optional shared API key sent via the X-API-Key request header.",
    )
    host_id: str = Field(
        default_factory=default_host_id,
        description="Unique safe identifier for this peer node.",
    )
    base_dir: Path = Field(
        default_factory=default_client_base_dir,
        description="Anchor directory for relative watch/cache/runtime paths.",
    )
    watch_dir: Path = Field(
        default=Path("world"),
        description="Local World directory mirrored with the Coordinator Server.",
    )
    cache_dir: Path = Field(
        default=Path("cache"),
        description="Local directory for session token and process tracker state.",
    )
    runtime_dir: Path = Field(
        default=Path("runtime"),
        description="Local directory containing portable runtime tools (e.g. Java).",
    )
    debug: bool = Field(default=False, description="Enable verbose DEBUG logging.")

    request_timeout: float = Field(
        default=30.0,
        gt=0,
        description="Timeout in seconds for Coordinator control-plane HTTP requests.",
    )
    transfer_timeout: float = Field(
        default=300.0,
        gt=0,
        description="Timeout in seconds for streaming World file downloads and uploads.",
    )
    sync_concurrency: int = Field(
        default=5,
        ge=1,
        le=64,
        description="Maximum concurrent file uploads or downloads.",
    )
    max_download_bytes: int = Field(
        default=DEFAULT_MAX_DOWNLOAD_BYTES,
        ge=1,
        description="Hard per-file byte limit enforced while streaming World file downloads.",
    )
    max_manifest_entries: int = Field(
        default=DEFAULT_MAX_MANIFEST_ENTRIES,
        ge=1,
        description="Maximum number of file entries accepted in a World manifest response.",
    )
    max_manifest_bytes: int = Field(
        default=DEFAULT_MAX_MANIFEST_BYTES,
        ge=1,
        description="Maximum JSON body size in bytes accepted for World manifest responses.",
    )
    participant_poll_interval: float = Field(
        default=2.0,
        gt=0,
        description="Seconds between Participant sync/status polls.",
    )
    upload_debounce_seconds: float = Field(
        default=1.0,
        ge=0,
        description="Debounce window in seconds before uploading a modified file.",
    )
    upload_max_retries: int = Field(
        default=3,
        ge=1,
        le=20,
        description="Maximum attempts for uploading a single file on transient/integrity failure.",
    )
    heartbeat_max_retries: int = Field(
        default=3,
        ge=1,
        le=20,
        description="Consecutive transient heartbeat failures tolerated before stepping down.",
    )
    error_backoff_seconds: float = Field(
        default=5.0,
        ge=0,
        description="Base backoff delay in seconds when the client enters ERROR state.",
    )
    allow_legacy_start_command: bool = Field(
        default=False,
        description=(
            "Opt-in flag allowing validated legacy start_command strings instead of "
            "structured jvm_min_memory/jvm_max_memory/server_jar launch settings."
        ),
    )

    allow_world_cloudflared: bool = Field(
        default=False,
        description=(
            "Explicit opt-in allowing execution (and POSIX chmod +x) of a cloudflared binary "
            "synced inside watch_dir/cloudflared-tunnel."
        ),
    )
    cloudflared_sha256: str | None = Field(
        default=None,
        description=(
            "Optional pinned 64-character hexadecimal SHA-256 digest required before spawning "
            "cloudflared."
        ),
    )
    tunnel_token: str = Field(
        default="",
        repr=False,
        description="Optional Cloudflare tunnel token passed via TUNNEL_TOKEN env var for Hosts.",
    )
    tunnel_config_file: Path | None = Field(
        default=None,
        description="Optional local cloudflared config file path stored outside watch_dir.",
    )
    tunnel_origincert_file: Path | None = Field(
        default=None,
        description="Optional local cloudflared origin cert path stored outside watch_dir.",
    )

    # --- v3 Phase 1: Anvil Delta Sync, Atomic Snapshots & RCON ---
    delta_sync_enabled: bool = Field(
        default=True,
        description="Enable v3 content-addressed Anvil delta sync when supported by Coordinator.",
    )
    snapshot_interval_seconds: int = Field(
        default=60,
        ge=1,
        description="Interval in seconds between periodic quiesced Host snapshots.",
    )
    snapshot_disk_margin_mb: int = Field(
        default=256,
        ge=0,
        description="Minimum free disk space in MiB required before issuing save-off/snapshot.",
    )
    upload_batch_target_bytes: int = Field(
        default=DEFAULT_UPLOAD_BATCH_TARGET_BYTES,
        ge=1024,
        le=64 * 1024 * 1024,
        description="Target raw/wire byte budget per PHB1 blob upload batch (default 32 MiB).",
    )
    download_max_retries: int = Field(
        default=3,
        ge=1,
        le=20,
        description=(
            "Maximum attempts for downloading a World file or blob batch on transient error."
        ),
    )
    server_jar_sha256: str | None = Field(
        default=None,
        description=(
            "Optional pinned 64-character hexadecimal SHA-256 digest required before spawning "
            "the Minecraft server JAR."
        ),
    )
    trust_env_proxy: bool = Field(
        default=False,
        description=(
            "Explicit opt-in permitting HTTP/WebSocket clients to honor proxy environment "
            "variables (HTTP_PROXY/HTTPS_PROXY/ALL_PROXY)."
        ),
    )
    use_http2: bool = Field(
        default=True,
        description="Enable HTTP/2 multiplexing when the optional 'h2' package is installed.",
    )
    keepalive_expiry_seconds: float = Field(
        default=60.0,
        gt=0,
        allow_inf_nan=False,
        description="Idle HTTP connection keepalive expiry in seconds.",
    )
    rcon_enabled: bool = Field(
        default=False,
        description="Enable local loopback Source RCON for save-off / save-all flush / save-on.",
    )
    rcon_host: str = Field(
        default="127.0.0.1",
        description="Loopback host used by local Source RCON quiescing.",
    )
    rcon_port: int = Field(
        default=25575,
        ge=1,
        le=65535,
        description="TCP port used by local Source RCON quiescing.",
    )
    rcon_password: str = Field(
        default="",
        repr=False,
        description="Local Source RCON password (loaded via PEERHOST_RCON_PASSWORD, never synced).",
    )

    # --- v3 Phase 2: Real-Time WS Control, Failover & Tunnel Providers ---
    ws_enabled: bool = Field(
        default=True,
        description="Enable persistent WebSocket control channel to Coordinator.",
    )
    ws_heartbeat_interval: float = Field(
        default=1.0,
        gt=0,
        allow_inf_nan=False,
        description="Expected WebSocket control heartbeat interval in seconds.",
    )
    ws_local_lease_timeout: float = Field(
        default=4.0,
        gt=0,
        allow_inf_nan=False,
        description=(
            "Asymmetric local Host lease watchdog timeout in seconds (strictly < T_coord=5.0s)."
        ),
    )
    opt_in_host: bool = Field(
        default=True,
        description="Whether this peer participates in automated Host/Standby election.",
    )
    reported_upload_mbps: float = Field(
        default=20.0,
        ge=0.0,
        allow_inf_nan=False,
        description="Self-reported upstream bandwidth in Mbps for Standby ranking.",
    )
    allow_remote_console: bool = Field(
        default=False,
        description=(
            "Explicit opt-in allowing authenticated VPS Admin console commands when active Host "
            "(fail-closed default)."
        ),
    )
    tunnel_provider: TunnelProvider = Field(
        default="frp",
        description="Reverse tunnel provider used in Host mode (frp|rathole|none|cloudflared).",
    )
    tunnel_server_addr: str = Field(
        default="",
        description="Remote tunnel server host:port for rathole or frp providers.",
    )
    tunnel_auth_token: str = Field(
        default="",
        repr=False,
        description="Shared auth token for rathole or frp (loaded via PEERHOST_TUNNEL_AUTH_TOKEN).",
    )
    rathole_remote_public_key: str = Field(
        default="",
        repr=False,
        description="Noise NK X25519 remote public key for rathole host tunnels.",
    )
    tunnel_bin_sha256: str | None = Field(
        default=None,
        description=(
            "Optional pinned 64-character hexadecimal SHA-256 digest required before spawning "
            "the configured tunnel binary."
        ),
    )
    frp_tls_trusted_ca_file: str = Field(
        default="",
        description=(
            "CA certificate file path used by frpc (transport.tls.trustedCaFile) "
            "to verify the remote frps TLS certificate."
        ),
    )
    frp_require_trusted_ca: bool = Field(
        default=True,
        description=(
            "Fail closed if frp_tls_trusted_ca_file is unset when starting an frp Host tunnel "
            "(prevents opportunistic unverified TLS MITM; NV-02)."
        ),
    )
    allow_non_loopback_proxy_backend: bool = Field(
        default=False,
        description=(
            "Explicit unsafe opt-in permitting online-mode=false backend servers to bind "
            "non-loopback server-ip while proxy_enabled=True (NV-03)."
        ),
    )
    local_game_port: int | None = Field(
        default=None,
        ge=1024,
        le=65535,
        description=(
            "Optional local Minecraft server TCP port forwarded by Host tunnels (1024..65535). "
            "When unset, auto-detects server-port from <watch_dir>/server.properties "
            "(fallback: 25565)."
        ),
    )

    # --- v3 Phase 3: Standby JVM / Hot-Paper Plugin ---
    standby_mode: StandbyMode = Field(
        default="off",
        description="Standby prewarm mode (off|warm|hot_paper).",
    )
    standby_control_port: int = Field(
        default=25590,
        ge=1024,
        le=65535,
        description="Loopback TCP port of the PeerHostStandby Paper plugin LocalControlServer.",
    )
    standby_dummy_world: str = Field(
        default="peerhost_void_standby",
        description="Protected void dummy world name kept loaded during hot_paper standby.",
    )

    # --- v3.1 World Scaling & Storage Optimization ---
    canonical_nbt_compression: bool = Field(
        default=False,
        description=(
            "Opt-in client-side canonical NBT (codec=1) chunk upload compression for "
            "Zstd-packed storage and cross-encoder deduplication."
        ),
    )
    max_cold_archive_bytes: int = Field(
        default=DEFAULT_MAX_COLD_ARCHIVE_BYTES,
        ge=1,
        description=(
            "Maximum cold-clone archive size in bytes before falling back to bounded blob sync."
        ),
    )
    sync_ram_budget_bytes: int = Field(
        default=DEFAULT_SYNC_RAM_BUDGET_BYTES,
        ge=1024,
        description=(
            "Target per-wave RAM budget in bytes for bounded streaming snapshot synchronization."
        ),
    )

    # --- Structured local JSONL logging & remote error diagnostics ---
    log_dir: Path = Field(
        default=Path("logs"),
        description="Local directory for rotated JSONL logs, crash reports, and diagnostic zips.",
    )
    log_file_enabled: bool = Field(
        default=True,
        description="Write structured redacted JSONL logs to log_dir/client.jsonl.",
    )
    log_file_max_bytes: int = Field(
        default=5 * 1024 * 1024,
        ge=4096,
        le=100 * 1024 * 1024,
        description="Maximum size in bytes per rotated client.jsonl file (default 5 MiB).",
    )
    log_file_backup_count: int = Field(
        default=5,
        ge=0,
        le=20,
        description="Number of rotated client.jsonl backup files retained locally.",
    )
    remote_log_enabled: bool = Field(
        default=True,
        description="Ship WARNING+ errors and crash reports to POST /world/client-logs.",
    )
    remote_log_level: Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"] = Field(
        default="WARNING",
        description="Minimum log level shipped remotely to Coordinator.",
    )
    remote_log_flush_interval: float = Field(
        default=5.0,
        ge=0.5,
        le=300.0,
        allow_inf_nan=False,
        description="Seconds between automatic remote diagnostic log batch flushes.",
    )
    remote_log_batch_size: int = Field(
        default=25,
        ge=1,
        le=50,
        description="Maximum log entries shipped per POST /world/client-logs batch.",
    )

    @field_validator("host_id", mode="before")
    @classmethod
    def _normalize_host_id(cls, value: Any) -> str:
        if value is None or (isinstance(value, str) and not value.strip()):
            return default_host_id()
        if not isinstance(value, str):
            raise ValueError("host_id must be a string.")
        return validate_safe_identifier(value.strip(), name="host_id")

    @field_validator(
        "api_key",
        "tunnel_token",
        "rcon_password",
        "tunnel_auth_token",
        "rathole_remote_public_key",
        mode="before",
    )
    @classmethod
    def _strip_secret(cls, value: Any) -> str:
        if value is None:
            return ""
        if not isinstance(value, str):
            raise ValueError("Secret setting must be a string.")
        stripped = value.strip()
        if _CONTROL_CHAR_RE.search(stripped):
            raise ValueError("Secret setting must not contain control characters.")
        return stripped

    @field_validator("cloudflared_sha256", "tunnel_bin_sha256", "server_jar_sha256", mode="before")
    @classmethod
    def _validate_cloudflared_sha256(cls, value: Any) -> str | None:
        if value is None:
            return None
        if not isinstance(value, str):
            raise ValueError("SHA-256 pin must be a string.")
        cleaned = value.strip().lower()
        if not cleaned:
            return None
        if not is_valid_sha256(cleaned):
            raise ValueError(
                "SHA-256 pin must be a 64-character hexadecimal SHA-256 digest."
            )
        return cleaned

    @field_validator("local_game_port", mode="before")
    @classmethod
    def _normalize_local_game_port(cls, value: Any) -> Any:
        if value is None:
            return None
        if isinstance(value, bool):
            raise ValueError("local_game_port must be an integer in 1024..65535.")
        if isinstance(value, str):
            cleaned = value.strip()
            if not cleaned:
                return None
            return cleaned
        return value

    @field_validator("frp_tls_trusted_ca_file", mode="before")
    @classmethod
    def _validate_frp_tls_trusted_ca_file(cls, value: Any) -> str:
        if value is None:
            return ""
        if isinstance(value, PurePath):
            value = value.as_posix()
        if not isinstance(value, str):
            raise ValueError("frp_tls_trusted_ca_file must be a string path.")
        if _CONTROL_CHAR_RE.search(value) or "\u2028" in value or "\u2029" in value:
            raise ValueError(
                "frp_tls_trusted_ca_file must not contain newlines or control characters."
            )
        cleaned = value.strip()
        if not cleaned:
            return ""
        if any(ch in ('"', "[", "]", "{", "}") for ch in cleaned):
            raise ValueError(
                "frp_tls_trusted_ca_file must not contain quotes, brackets, braces, or '\\'."
            )
        if cleaned.startswith(("\\\\", "//")):
            raise ValueError(
                "frp_tls_trusted_ca_file must not be a UNC network path."
            )
        if cleaned.endswith(("\\", "/")):
            raise ValueError(
                "frp_tls_trusted_ca_file must reference a file, not a trailing slash."
            )
        if _WIN_DRIVE_RELATIVE_RE.match(cleaned):
            raise ValueError(
                "frp_tls_trusted_ca_file must not be a drive-relative Windows path."
            )
        if _is_windows_os() and "\\" in cleaned:
            cleaned = PureWindowsPath(cleaned).as_posix()
        if "\\" in cleaned:
            raise ValueError(
                "frp_tls_trusted_ca_file must not contain quotes, brackets, braces, or '\\'."
            )
        if (
            cleaned.startswith("-")
            or ".." in Path(cleaned).parts
            or ".." in PurePosixPath(cleaned).parts
            or ".." in PureWindowsPath(cleaned).parts
        ):
            raise ValueError(
                "frp_tls_trusted_ca_file must not contain '..' segments or start with '-'."
            )
        return cleaned

    @field_validator("tunnel_provider", "standby_mode", mode="before")
    @classmethod
    def _normalize_enum_str(cls, value: Any) -> Any:
        if isinstance(value, str):
            return value.strip().lower()
        return value

    @field_validator("remote_log_level", mode="before")
    @classmethod
    def _normalize_remote_log_level(cls, value: Any) -> Any:
        if isinstance(value, str):
            cleaned = value.strip().upper()
            return "WARNING" if cleaned == "WARN" else cleaned
        return value

    @field_validator("rcon_host", "tunnel_server_addr", mode="before")
    @classmethod
    def _validate_network_endpoint_str(cls, value: Any) -> str:
        if value is None:
            return ""
        if not isinstance(value, str):
            raise ValueError("Endpoint setting must be a string.")
        cleaned = value.strip()
        if _CONTROL_CHAR_RE.search(cleaned) or any(ch.isspace() for ch in cleaned):
            raise ValueError("Endpoint setting must not contain whitespace or control characters.")
        return cleaned

    @field_validator("standby_dummy_world", mode="before")
    @classmethod
    def _validate_standby_dummy_world(cls, value: Any) -> str:
        if not isinstance(value, str):
            raise ValueError("standby_dummy_world must be a string.")
        return validate_safe_identifier(
            value.strip(),
            pattern=_WORLD_NAME_PATTERN,
            name="standby_dummy_world",
        )

    @model_validator(mode="after")
    def _validate_url_and_resolve_paths(self) -> ClientSettings:
        validated_url = validate_server_url(
            self.server_url,
            allow_insecure_http=self.allow_insecure_http,
        )
        raw_base = Path(os.path.abspath(self.base_dir.expanduser()))
        resolved_base = self.base_dir.expanduser().resolve()
        os_aliases = _canonical_os_symlink_prefixes()

        def _resolve_rel(path: Path) -> Path:
            expanded = path.expanduser()
            if expanded.is_absolute():
                return expanded.resolve()
            return (resolved_base / expanded).resolve()

        def _anchor_unresolved(path: Path) -> Path:
            expanded = path.expanduser()
            if expanded.is_absolute():
                return Path(os.path.abspath(expanded))
            return Path(os.path.abspath(resolved_base / expanded))

        def _check_parts(
            start: Path,
            parts: tuple[str, ...],
            *,
            label: str,
            allow_os_aliases: bool,
        ) -> None:
            current = start
            last_idx = len(parts) - 1
            for idx, part in enumerate(parts):
                if not part or part == ".":
                    continue
                current = current / part
                if part == "..":
                    continue
                try:
                    is_sym = current.is_symlink()
                except OSError:
                    is_sym = False
                if is_sym:
                    if allow_os_aliases and idx < last_idx and current in os_aliases:
                        continue
                    raise ValueError(
                        f"{label} must not reference or traverse a symlink: {current}"
                    )

        def _check_absolute_candidate(candidate: Path, *, label: str) -> None:
            start = Path(candidate.anchor) if candidate.anchor else Path(".")
            parts = candidate.parts[1:] if candidate.anchor else candidate.parts
            _check_parts(start, parts, label=label, allow_os_aliases=True)

        def _reject_symlink_path(path: Path, *, label: str) -> Path:
            expanded = path.expanduser()
            if not expanded.is_absolute():
                _check_parts(
                    resolved_base,
                    expanded.parts,
                    label=label,
                    allow_os_aliases=False,
                )
                norm_anchored = Path(os.path.abspath(resolved_base / expanded))
                if norm_anchored.is_relative_to(resolved_base):
                    rel_parts = norm_anchored.relative_to(resolved_base).parts
                    _check_parts(
                        resolved_base,
                        rel_parts,
                        label=label,
                        allow_os_aliases=False,
                    )
                else:
                    _check_absolute_candidate(norm_anchored, label=label)
                return norm_anchored.resolve()

            norm_anchored = Path(os.path.abspath(expanded))
            if norm_anchored.is_relative_to(raw_base):
                if (
                    len(expanded.parts) >= len(raw_base.parts)
                    and expanded.parts[: len(raw_base.parts)] == raw_base.parts
                ):
                    _check_parts(
                        resolved_base,
                        expanded.parts[len(raw_base.parts) :],
                        label=label,
                        allow_os_aliases=False,
                    )
                elif ".." in expanded.parts:
                    _check_absolute_candidate(expanded, label=label)
                rebased_rel = norm_anchored.relative_to(raw_base)
                _check_parts(
                    resolved_base,
                    rebased_rel.parts,
                    label=label,
                    allow_os_aliases=False,
                )
                return (resolved_base / rebased_rel).resolve()

            if norm_anchored.is_relative_to(resolved_base):
                if (
                    len(expanded.parts) >= len(resolved_base.parts)
                    and expanded.parts[: len(resolved_base.parts)] == resolved_base.parts
                ):
                    _check_parts(
                        resolved_base,
                        expanded.parts[len(resolved_base.parts) :],
                        label=label,
                        allow_os_aliases=False,
                    )
                elif ".." in expanded.parts:
                    _check_absolute_candidate(expanded, label=label)
                rel_parts = norm_anchored.relative_to(resolved_base).parts
                _check_parts(
                    resolved_base,
                    rel_parts,
                    label=label,
                    allow_os_aliases=False,
                )
                return norm_anchored.resolve()

            if expanded != norm_anchored:
                _check_absolute_candidate(expanded, label=label)
            _check_absolute_candidate(norm_anchored, label=label)
            return norm_anchored.resolve()

        resolved_watch = _resolve_rel(self.watch_dir)
        _validate_safe_watch_dir(resolved_watch)

        resolved_log = _reject_symlink_path(self.log_dir, label="log_dir")
        if (
            resolved_log == resolved_watch
            or resolved_log.is_relative_to(resolved_watch)
            or resolved_watch.is_relative_to(resolved_log)
        ):
            raise ValueError(
                f"log_dir must be strictly disjoint from watch_dir (got {resolved_log})."
            )

        resolved_cache = _reject_symlink_path(self.cache_dir, label="cache_dir")
        if (
            resolved_cache == resolved_watch
            or resolved_cache.is_relative_to(resolved_watch)
            or resolved_watch.is_relative_to(resolved_cache)
        ):
            raise ValueError(
                f"cache_dir must be strictly disjoint from watch_dir (got {resolved_cache})."
            )

        runtime_explicit = (
            "runtime_dir" in self.model_fields_set or "PEERHOST_RUNTIME_DIR" in os.environ
        )
        resolved_runtime = _resolve_rel(self.runtime_dir)
        if not runtime_explicit and not self.runtime_dir.is_absolute():
            sibling_runtime = (resolved_base.parent / "runtime").resolve()
            if not resolved_runtime.exists() and sibling_runtime.is_dir():
                resolved_runtime = sibling_runtime

        object.__setattr__(self, "server_url", validated_url)
        object.__setattr__(self, "base_dir", resolved_base)
        object.__setattr__(self, "watch_dir", resolved_watch)
        object.__setattr__(self, "cache_dir", resolved_cache)
        object.__setattr__(self, "log_dir", resolved_log)
        object.__setattr__(self, "runtime_dir", resolved_runtime)
        if self.tunnel_config_file is not None:
            object.__setattr__(
                self,
                "tunnel_config_file",
                _anchor_unresolved(self.tunnel_config_file),
            )
        if self.tunnel_origincert_file is not None:
            object.__setattr__(
                self,
                "tunnel_origincert_file",
                _anchor_unresolved(self.tunnel_origincert_file),
            )
        if self.frp_tls_trusted_ca_file:
            anchored_ca = _anchor_unresolved(Path(self.frp_tls_trusted_ca_file))
            resolved_ca = anchored_ca.resolve()
            if (
                anchored_ca == resolved_watch
                or anchored_ca.is_relative_to(resolved_watch)
                or resolved_ca == resolved_watch
                or resolved_ca.is_relative_to(resolved_watch)
            ):
                raise ValueError(
                    "frp_tls_trusted_ca_file must be stored strictly outside watch_dir "
                    f"(got {anchored_ca})."
                )
            object.__setattr__(self, "frp_tls_trusted_ca_file", anchored_ca.as_posix())
        return self

    @property
    def token_file(self) -> Path:
        """Path where the Host lease JWT is stored with ``0o600`` permissions."""
        return self.cache_dir / ".session_token"

    @property
    def process_state_file(self) -> Path:
        """Path where managed child process PIDs and creation times are tracked."""
        return self.cache_dir / "processes.json"

    @property
    def log_file(self) -> Path:
        """Path to the primary rotated JSONL client log file."""
        return self.log_dir / "client.jsonl"

    @property
    def pending_logs_file(self) -> Path:
        """Path to the bounded offline disk spool for unsent remote log batches."""
        return self.cache_dir / "pending_logs.jsonl"

    @classmethod
    def load(
        cls,
        path: Path | None = None,
        *,
        base_dir: Path | None = None,
        **overrides: Any,
    ) -> ClientSettings:
        """Load settings from optional JSON file, ``PEERHOST_*`` env vars, and overrides.

        Precedence (highest to lowest):
        1. Explicit ``overrides`` keyword arguments
        2. ``PEERHOST_*`` environment variables
        3. JSON file at ``path``, ``PEERHOST_SETTINGS_FILE``, ``PEERHOST_SETTINGS_PATH``,
           or ``<base_dir>/settings.json``
        4. Field defaults
        """
        resolved_base = (base_dir or default_client_base_dir()).expanduser().resolve()

        settings_path: Path | None
        if path is not None:
            settings_path = path.expanduser().resolve()
            if base_dir is None:
                resolved_base = settings_path.parent
        else:
            env_path = (
                os.environ.get("PEERHOST_SETTINGS_FILE", "").strip()
                or os.environ.get("PEERHOST_SETTINGS_PATH", "").strip()
            )
            if env_path:
                settings_path = Path(env_path).expanduser().resolve()
            else:
                settings_path = resolved_base / "settings.json"

        raw_file_data = read_json(settings_path, default={})
        if raw_file_data is None:
            raw_file_data = {}
        if not isinstance(raw_file_data, Mapping):
            raise ValueError(f"Settings file must contain a JSON object: {settings_path}")

        prefix = str(cls.model_config.get("env_prefix", "PEERHOST_"))
        merged: dict[str, Any] = {}
        for field_name in cls.model_fields:
            env_key = f"{prefix}{field_name.upper()}"
            if field_name in overrides and overrides[field_name] is not None:
                merged[field_name] = overrides[field_name]
            elif env_key in os.environ and (
                field_name
                not in (
                    "cloudflared_sha256",
                    "tunnel_bin_sha256",
                    "server_jar_sha256",
                    "local_game_port",
                )
                or os.environ[env_key].strip()
            ):
                # Defer to BaseSettings environment parsing (handles bool/int/float/Path).
                continue
            elif field_name in raw_file_data and raw_file_data[field_name] is not None:
                merged[field_name] = raw_file_data[field_name]

        if "base_dir" not in merged and f"{prefix}BASE_DIR" not in os.environ:
            merged["base_dir"] = resolved_base

        return cls(**merged)


__all__ = [
    "DEFAULT_MAX_COLD_ARCHIVE_BYTES",
    "DEFAULT_MAX_DOWNLOAD_BYTES",
    "DEFAULT_MAX_MANIFEST_BYTES",
    "DEFAULT_MAX_MANIFEST_ENTRIES",
    "DEFAULT_SYNC_RAM_BUDGET_BYTES",
    "DEFAULT_UPLOAD_BATCH_TARGET_BYTES",
    "ClientSettings",
    "StandbyMode",
    "TunnelProvider",
    "default_client_base_dir",
    "default_host_id",
    "validate_server_url",
]
