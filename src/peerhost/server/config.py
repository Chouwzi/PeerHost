"""Runtime configuration for the PeerHost Coordinator Server.

All settings load lazily with zero import-time filesystem side effects.
Environment variables (prefixed with ``PEERHOST_``) take precedence over values
loaded from an optional JSON settings file via :meth:`ServerSettings.load`.
"""

from __future__ import annotations

import ipaddress
import json
import logging
import os
import re
import shlex
from collections.abc import Mapping
from pathlib import Path
from typing import Annotated, Any, Literal

from pydantic import Field, PrivateAttr, field_validator, model_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

from peerhost.shared.files import atomic_write_json, read_json
from peerhost.shared.paths import (
    default_repo_root,
    validate_hostname,
    validate_java_version,
    validate_jvm_memory,
    validate_loopback_url,
    validate_safe_identifier,
    validate_server_jar,
)
from peerhost.shared.policy import DEFAULT_SYNC_POLICY, SyncPolicy
from peerhost.shared.protocol import WorldSyncConfigResponse

logger = logging.getLogger(__name__)

MIN_SECRET_KEY_LENGTH: int = 32
MIN_API_KEY_LENGTH: int = 24
DEFAULT_MAX_UPLOAD_BYTES: int = 512 * 1024 * 1024  # 512 MiB
DEFAULT_TOKEN_TTL_SECONDS: int = 86_400  # 24 hours
DEFAULT_MAX_CONCURRENT_UPLOADS: int = 16
DEFAULT_UPLOAD_CHUNK_TIMEOUT_SECONDS: float = 60.0
DEFAULT_MAX_CONCURRENT_CONNECTIONS: int = 256
DEFAULT_TRUSTED_PROXY_IPS: tuple[str, ...] = ("127.0.0.1", "::1")
# Configurable server bind address default (overridable via PEERHOST_HOST / PEERHOST_SERVER_HOST).
DEFAULT_BIND_HOST: str = "0.0.0.0"  # noqa: S104  # nosec B104

DEFAULT_RETAIN_SNAPSHOTS: int = 30
DEFAULT_MAX_ORPHAN_BLOB_BYTES: int = 512 * 1024 * 1024  # 512 MiB
DEFAULT_ORPHAN_STAGING_GRACE_SECONDS: float = 600.0
DEFAULT_MAX_BATCH_WIRE_BYTES: int = 64 * 1024 * 1024  # 64 MiB
DEFAULT_MAX_BATCH_RAW_BYTES: int = 128 * 1024 * 1024  # 128 MiB
DEFAULT_SNAPSHOT_INTERVAL_SECONDS: int = 60
DEFAULT_WS_HEARTBEAT_INTERVAL: float = 1.0
DEFAULT_WS_LEASE_TIMEOUT: float = 5.0
DEFAULT_SLOT_PORT_START: int = 25600
DEFAULT_SLOT_PORT_COUNT: int = 32
DEFAULT_ADMIN_SESSION_TTL_SECONDS: int = 28_800  # 8 hours
DEFAULT_ADMIN_AUDIT_MAX_ROWS: int = 10_000
DEFAULT_LIMBO_SERVER: str = "limbo"
DEFAULT_AUTO_GC_INTERVAL_SECONDS: float = 300.0
DEFAULT_PACK_TARGET_BYTES: int = 16 * 1024 * 1024  # 16 MiB
DEFAULT_MAX_SNAPSHOT_COMMIT_RAW_BYTES: int = 64 * 1024 * 1024  # 64 MiB
DEFAULT_PACK_S3_REGION: str = "auto"
DEFAULT_PACK_S3_PREFIX: str = "peerhost/packs/"
DEFAULT_STANDBY_MAX_SYNC_PEERS: int = 2

ADMIN_SETTINGS_FILENAME: str = "admin_settings.json"
ADMIN_MUTABLE_SETTING_KEYS: tuple[str, ...] = (
    "mirror_sync",
    "heartbeat_interval",
    "lock_timeout",
    "max_upload_bytes",
    "max_world_bytes",
    "max_world_files",
    "jvm_min_memory",
    "jvm_max_memory",
    "java_version",
    "server_jar",
    "game_hostname",
    "game_local_port",
    "tunnel_provider",
    "snapshot_interval_seconds",
)
_ADMIN_MUTABLE_KEY_SET: frozenset[str] = frozenset(ADMIN_MUTABLE_SETTING_KEYS)
_CONTROL_CHAR_RE: re.Pattern[str] = re.compile(r"[\x00-\x1f\x7f-\x9f]")

ProxyNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network
TunnelProvider = Literal["cloudflared", "rathole", "frp", "none"]
PackBackendKind = Literal["loose", "local", "s3"]

_PLACEHOLDER_SECRET_MARKERS: tuple[str, ...] = (
    "change_this_to_a_secure_key",
    "change-this-to-a-secure-key",
    "changeme",
    "change-me",
    "your-secret-key",
    "your_secret_key",
    "your-api-key",
    "your_api_key",
    "replace-with-secure-key",
    "replace_with_secure_key",
    "replace-me",
    "replace_me",
    "default-secret",
    "default_secret",
    "default-api-key",
    "default_api_key",
    "insecure-secret",
    "insecure-api-key",
    "example-secret",
    "example-api-key",
)

# Maps `.env.example` aliases to canonical ServerSettings field names.
_ENV_FIELD_ALIASES: dict[str, tuple[str, ...]] = {
    "storage_dir": ("PEERHOST_STORAGE_DIR", "PEERHOST_STORAGE_PATH"),
    "host": ("PEERHOST_HOST", "PEERHOST_SERVER_HOST"),
    "port": ("PEERHOST_PORT", "PEERHOST_SERVER_PORT"),
}


def _default_storage_dir() -> Path:
    return default_repo_root() / "app" / "storage"


def _is_placeholder_secret(value: str) -> bool:
    folded = value.strip().casefold()
    return any(marker in folded for marker in _PLACEHOLDER_SECRET_MARKERS)


def jvm_memory_to_mib(spec: str) -> int:
    """Convert a validated JVM memory specifier (e.g. ``'4G'``, ``'2048M'``) into MiB."""
    normalized = validate_jvm_memory(spec, field_name="JVM memory")
    amount = int(normalized[:-1])
    return amount * 1024 if normalized.endswith("G") else amount


def _extract_start_command_jars(start_command: str | None) -> list[str]:
    """Extract ``-jar <target>`` values from a legacy ``start_command`` when parseable."""
    if not start_command or not start_command.strip():
        return []
    try:
        parsed_args = shlex.split(start_command, posix=True)
    except ValueError:
        logger.warning("Unable to parse start_command while extracting -jar targets.")
        return []

    targets: list[str] = []
    for idx, arg in enumerate(parsed_args[:-1]):
        if arg == "-jar":
            candidate = parsed_args[idx + 1].strip()
            if candidate and not candidate.startswith("-"):
                targets.append(candidate)
    return targets


def build_world_sync_policy(settings: ServerSettings) -> SyncPolicy:
    """Derive the active ``WorldStore`` :class:`SyncPolicy` with dynamic JAR restrictions."""
    policy = DEFAULT_SYNC_POLICY.with_profile(settings.policy_profile)
    extra_restricted: list[str] = []
    if settings.server_jar and settings.server_jar.strip():
        extra_restricted.append(settings.server_jar.strip())
    extra_restricted.extend(_extract_start_command_jars(settings.start_command))
    if not extra_restricted:
        return policy
    return policy.with_extra_restricted(extra_restricted)


def _paths_overlap(left: Path, right: Path) -> bool:
    return left == right or left.is_relative_to(right) or right.is_relative_to(left)


class ServerSettings(BaseSettings):
    """Typed Coordinator Server settings backed by env vars and optional JSON file."""

    model_config = SettingsConfigDict(
        env_prefix="PEERHOST_",
        env_file=None,
        extra="ignore",
        populate_by_name=True,
    )

    _trusted_proxy_networks: tuple[ProxyNetwork, ...] = PrivateAttr(default=())

    # --- Security & Authentication ---
    secret_key: str = Field(default="", repr=False)
    api_key: str = Field(default="", repr=False)
    admin_key: str = Field(default="", repr=False)
    require_api_key: bool = Field(default=True)
    legacy_api_key_role: Literal["host", "participant", "disabled"] = Field(default="host")
    frps_hook_secret: str = Field(default="", repr=False)
    allow_anonymous_read: bool = Field(default=False)
    algorithm: Literal["HS256"] = Field(default="HS256")
    token_ttl_seconds: int = Field(default=DEFAULT_TOKEN_TTL_SECONDS, ge=1)
    admin_session_ttl_seconds: int = Field(default=DEFAULT_ADMIN_SESSION_TTL_SECONDS, ge=1)
    admin_audit_max_rows: int = Field(default=DEFAULT_ADMIN_AUDIT_MAX_ROWS, ge=1)
    client_log_max_rows: int = Field(default=20_000, ge=1)
    client_log_rate_limit_per_minute: int = Field(default=20, ge=1)
    server_log_file_enabled: bool = Field(default=True)
    policy_profile: Literal["balanced", "strict_world_allowlist"] = Field(default="balanced")
    nbt_audit_mode: Literal["alert_and_pin", "enforce", "off"] = Field(default="alert_and_pin")

    # --- Session Lease & Limits ---
    heartbeat_interval: int = Field(default=10, ge=1)
    lock_timeout: int = Field(default=60, ge=5)
    max_upload_bytes: int = Field(default=DEFAULT_MAX_UPLOAD_BYTES, ge=1)
    max_concurrent_uploads: int = Field(default=DEFAULT_MAX_CONCURRENT_UPLOADS, ge=1)
    upload_chunk_timeout_seconds: float = Field(
        default=DEFAULT_UPLOAD_CHUNK_TIMEOUT_SECONDS,
        gt=0,
        allow_inf_nan=False,
    )
    body_read_idle_timeout_seconds: float = Field(
        default=5.0,
        gt=0,
        allow_inf_nan=False,
    )
    body_read_total_timeout_seconds: float = Field(
        default=15.0,
        gt=0,
        allow_inf_nan=False,
    )
    max_concurrent_blob_fetches: int = Field(default=2, ge=1, le=64)
    blob_fetch_acquire_timeout_seconds: float = Field(
        default=5.0,
        gt=0,
        allow_inf_nan=False,
    )
    max_world_bytes: int | None = Field(default=None, ge=1)
    max_world_files: int | None = Field(default=None, ge=1)
    rate_limit_requests: int = Field(default=120, ge=1)
    rate_limit_window_seconds: int = Field(default=60, ge=1)

    # --- v3 Delta Sync, Snapshots, WS Failover & Game Proxy ---
    retain_snapshots: int = Field(default=DEFAULT_RETAIN_SNAPSHOTS, ge=1)
    max_commits_per_minute: int = Field(default=12, ge=1)
    max_orphan_blob_bytes: int = Field(default=DEFAULT_MAX_ORPHAN_BLOB_BYTES, ge=0)
    max_staging_blob_bytes: int | None = Field(default=None, ge=1)
    orphan_staging_grace_seconds: float = Field(
        default=DEFAULT_ORPHAN_STAGING_GRACE_SECONDS,
        ge=0.0,
        allow_inf_nan=False,
    )
    orphan_gc_interval_seconds: float = Field(default=300.0, ge=0.0, allow_inf_nan=False)
    orphan_gc_grace_seconds: float = Field(default=600.0, ge=0.0, allow_inf_nan=False)
    max_batch_wire_bytes: int = Field(default=DEFAULT_MAX_BATCH_WIRE_BYTES, ge=8)
    max_batch_raw_bytes: int = Field(default=DEFAULT_MAX_BATCH_RAW_BYTES, ge=1)
    snapshot_interval_seconds: int = Field(default=DEFAULT_SNAPSHOT_INTERVAL_SECONDS, ge=1)
    ws_heartbeat_interval: float = Field(
        default=DEFAULT_WS_HEARTBEAT_INTERVAL,
        gt=0.0,
        allow_inf_nan=False,
    )
    ws_lease_timeout: float = Field(
        default=DEFAULT_WS_LEASE_TIMEOUT,
        gt=0.0,
        allow_inf_nan=False,
    )
    gate_api_url: str = Field(default="")
    allow_remote_gate_api: bool = Field(default=False)
    tunnel_provider: TunnelProvider = Field(default="frp")
    proxy_enabled: bool = Field(default=False)
    limbo_server: str = Field(default=DEFAULT_LIMBO_SERVER)
    slot_port_start: int = Field(default=DEFAULT_SLOT_PORT_START, ge=1024, le=65535)
    slot_port_count: int = Field(default=DEFAULT_SLOT_PORT_COUNT, ge=1, le=1024)

    # --- v3.1 World Scaling, Packfiles, Auto-GC & Top-K Standby ---
    auto_gc_interval_seconds: float = Field(
        default=DEFAULT_AUTO_GC_INTERVAL_SECONDS,
        ge=0.0,
        allow_inf_nan=False,
    )
    pack_backend: PackBackendKind = Field(default="local")
    pack_target_bytes: int = Field(default=DEFAULT_PACK_TARGET_BYTES, ge=1)
    max_snapshot_commit_raw_bytes: int = Field(
        default=DEFAULT_MAX_SNAPSHOT_COMMIT_RAW_BYTES,
        ge=1,
    )
    pack_s3_endpoint: str = Field(default="")
    pack_s3_bucket: str = Field(default="")
    pack_s3_region: str = Field(default=DEFAULT_PACK_S3_REGION)
    pack_s3_prefix: str = Field(default=DEFAULT_PACK_S3_PREFIX)
    pack_s3_access_key_id: str = Field(default="", repr=False)
    pack_s3_secret_access_key: str = Field(default="", repr=False)
    pack_s3_allow_insecure_http: bool = Field(default=False)
    standby_max_sync_peers: int = Field(default=DEFAULT_STANDBY_MAX_SYNC_PEERS, ge=1, le=16)

    # --- World Launch & Sync Metadata ---
    start_command: str | None = Field(default=None)
    jvm_min_memory: str = Field(default="4G")
    jvm_max_memory: str = Field(default="4G")
    server_jar: str = Field(default="server.jar")
    mirror_sync: bool = Field(default=False)

    # --- Tunnel & Runtime ---
    tunnel_name: str = Field(default="PeerHost")
    api_tunnel_name: str = Field(default="PeerHost-API")
    game_hostname: str = Field(default="")
    game_local_port: int = Field(default=2812, ge=1, le=65535)
    java_version: str = Field(default="21")

    # --- Filesystem Anchors ---
    repo_root: Path = Field(default_factory=default_repo_root)
    storage_dir: Path = Field(default_factory=_default_storage_dir)
    world_dir: Path | None = Field(default=None)
    meta_dir: Path | None = Field(default=None)
    blobs_dir: Path | None = Field(default=None)
    tunnel_dir: Path | None = Field(default=None)
    log_dir: Path | None = Field(default=None)

    # --- HTTP Server & Features ---
    enable_tunnel: bool = Field(default=False)
    enable_docs: bool = Field(default=False)
    host: str = Field(default=DEFAULT_BIND_HOST)
    port: int = Field(default=8000, ge=1, le=65535)
    max_concurrent_connections: int | None = Field(
        default=DEFAULT_MAX_CONCURRENT_CONNECTIONS,
        ge=1,
    )
    trusted_proxy_headers: bool = Field(default=False)
    trusted_proxy_ips: Annotated[tuple[str, ...], NoDecode] = Field(
        default=DEFAULT_TRUSTED_PROXY_IPS
    )
    trust_cf_connecting_ip: bool = Field(default=False)

    @field_validator(
        "secret_key",
        "api_key",
        "pack_s3_endpoint",
        "pack_s3_bucket",
        "pack_s3_region",
        "pack_s3_prefix",
        "pack_s3_access_key_id",
        "pack_s3_secret_access_key",
    )
    @classmethod
    def _strip_secrets(cls, value: str) -> str:
        return value.strip()

    @field_validator("admin_key")
    @classmethod
    def _clean_admin_key(cls, value: str) -> str:
        if _CONTROL_CHAR_RE.search(value):
            raise ValueError("PEERHOST_ADMIN_KEY must not contain control characters.")
        return value.strip()

    @field_validator("tunnel_name")
    @classmethod
    def _validate_tunnel_name(cls, value: str) -> str:
        return validate_safe_identifier(value, name="tunnel_name")

    @field_validator("api_tunnel_name")
    @classmethod
    def _validate_api_tunnel_name(cls, value: str) -> str:
        return validate_safe_identifier(value, name="api_tunnel_name")

    @field_validator("limbo_server")
    @classmethod
    def _validate_limbo_server(cls, value: str) -> str:
        return validate_safe_identifier(value, name="limbo_server")

    @field_validator("game_hostname")
    @classmethod
    def _validate_game_hostname(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            return ""
        return validate_hostname(cleaned, name="game_hostname")

    @field_validator("java_version", mode="before")
    @classmethod
    def _validate_java_version(cls, value: Any) -> str:
        return validate_java_version(value)

    @field_validator("jvm_min_memory", "jvm_max_memory")
    @classmethod
    def _validate_jvm_memory(cls, value: str) -> str:
        return validate_jvm_memory(value, field_name="JVM memory")

    @field_validator("server_jar")
    @classmethod
    def _validate_server_jar(cls, value: str) -> str:
        return validate_server_jar(value)

    @field_validator("trusted_proxy_ips", mode="before")
    @classmethod
    def _validate_trusted_proxy_ips(cls, value: Any) -> tuple[str, ...]:
        raw_items: list[Any]
        if isinstance(value, str):
            stripped = value.strip()
            if not stripped:
                return ()
            if stripped.startswith("["):
                try:
                    decoded = json.loads(stripped)
                except json.JSONDecodeError as exc:
                    raise ValueError(
                        "Invalid trusted_proxy_ips: malformed JSON array."
                    ) from exc
                if not isinstance(decoded, list):
                    raise ValueError(
                        "Invalid trusted_proxy_ips: JSON value must be an array of IP/CIDR strings."
                    )
                raw_items = decoded
            else:
                raw_items = [part.strip() for part in stripped.split(",")]
        elif isinstance(value, (list, tuple, set, frozenset)):
            raw_items = list(value)
        else:
            raise ValueError(
                "Invalid trusted_proxy_ips: expected a sequence or comma-separated "
                "string of IPs/CIDRs."
            )

        validated: list[str] = []
        for item in raw_items:
            if not isinstance(item, str):
                raise ValueError(
                    f"Invalid trusted_proxy_ips entry {item!r}: expected an IP or CIDR string."
                )
            cleaned = item.strip()
            if not cleaned or "%" in cleaned:
                raise ValueError(f"Invalid trusted_proxy_ips entry {item!r}.")
            try:
                ipaddress.ip_network(cleaned, strict=False)
            except ValueError as exc:
                raise ValueError(
                    f"Invalid trusted_proxy_ips entry {item!r}: must be a valid IP or CIDR."
                ) from exc
            validated.append(cleaned)
        return tuple(validated)

    @model_validator(mode="after")
    def _validate_and_resolve(self) -> ServerSettings:
        if self.lock_timeout <= self.heartbeat_interval:
            raise ValueError(
                f"lock_timeout ({self.lock_timeout}) must be greater than "
                f"heartbeat_interval ({self.heartbeat_interval})."
            )
        if jvm_memory_to_mib(self.jvm_min_memory) > jvm_memory_to_mib(self.jvm_max_memory):
            raise ValueError(
                f"jvm_min_memory ({self.jvm_min_memory}) must be less than or equal to "
                f"jvm_max_memory ({self.jvm_max_memory})."
            )
        if self.ws_lease_timeout <= self.ws_heartbeat_interval:
            raise ValueError(
                f"ws_lease_timeout ({self.ws_lease_timeout}) must be greater than "
                f"ws_heartbeat_interval ({self.ws_heartbeat_interval})."
            )
        if self.slot_port_start + self.slot_port_count - 1 > 65535:
            raise ValueError(
                f"Slot port pool {self.slot_port_start}.."
                f"{self.slot_port_start + self.slot_port_count - 1} exceeds 65535."
            )

        cleaned_gate_url = self.gate_api_url.strip()
        if cleaned_gate_url:
            self.gate_api_url = validate_loopback_url(
                cleaned_gate_url,
                allow_remote=self.allow_remote_gate_api,
                name="gate_api_url",
            )
        else:
            self.gate_api_url = ""

        self._trusted_proxy_networks = tuple(
            ipaddress.ip_network(entry, strict=False) for entry in self.trusted_proxy_ips
        )

        resolved_root = self.repo_root.expanduser().resolve()
        self.repo_root = resolved_root

        if "storage_dir" not in self.model_fields_set:
            self.storage_dir = (resolved_root / "app" / "storage").resolve()
        else:
            raw_storage = self.storage_dir.expanduser()
            self.storage_dir = (
                raw_storage.resolve()
                if raw_storage.is_absolute()
                else (resolved_root / raw_storage).resolve()
            )

        for attr in ("world_dir", "meta_dir", "blobs_dir", "tunnel_dir", "log_dir"):
            raw_path: Path | None = getattr(self, attr)
            if raw_path is not None:
                expanded = raw_path.expanduser()
                resolved = (
                    expanded.resolve()
                    if expanded.is_absolute()
                    else (resolved_root / expanded).resolve()
                )
                setattr(self, attr, resolved)

        world = self.resolved_world_dir.resolve()
        meta = self.resolved_meta_dir.resolve()
        blobs = self.resolved_blobs_dir.resolve()
        tunnel = self.resolved_tunnel_dir.resolve()
        logs = self.resolved_log_dir.resolve()

        if _paths_overlap(meta, world):
            raise ValueError("meta_dir and world_dir must be disjoint directories.")
        if _paths_overlap(tunnel, world):
            raise ValueError("tunnel_dir and world_dir must be disjoint directories.")
        if _paths_overlap(logs, world):
            raise ValueError("log_dir and world_dir must be disjoint directories.")
        if resolved_root == world or resolved_root.is_relative_to(world):
            raise ValueError("world_dir must not equal or contain repo_root.")

        # Threat model T4: CAS blobs_dir must be strictly disjoint from world, meta, tunnel,
        # and must not equal or contain repo_root.
        if _paths_overlap(blobs, world):
            raise ValueError("blobs_dir and world_dir must be disjoint directories.")
        if _paths_overlap(blobs, meta):
            raise ValueError("blobs_dir and meta_dir must be disjoint directories.")
        if _paths_overlap(blobs, tunnel):
            raise ValueError("blobs_dir and tunnel_dir must be disjoint directories.")
        if resolved_root == blobs or resolved_root.is_relative_to(blobs):
            raise ValueError("blobs_dir must not equal or contain repo_root.")

        return self

    @property
    def trusted_proxy_networks(self) -> tuple[ProxyNetwork, ...]:
        """Pre-parsed IP/CIDR networks allowed to supply forwarding headers."""
        return self._trusted_proxy_networks

    @property
    def resolved_world_dir(self) -> Path:
        """Concrete path to the World file storage directory."""
        return self.world_dir if self.world_dir is not None else self.storage_dir / "world_data"

    @property
    def resolved_meta_dir(self) -> Path:
        """Concrete path to the server metadata directory (holds ``session.json``)."""
        return self.meta_dir if self.meta_dir is not None else self.storage_dir / "meta"

    @property
    def resolved_blobs_dir(self) -> Path:
        """Concrete path to the sharded BLAKE3 CAS blob storage directory."""
        return self.blobs_dir if self.blobs_dir is not None else self.storage_dir / "blobs"

    @property
    def resolved_packs_dir(self) -> Path:
        """Concrete path to the local ``.phpack`` packfile directory (lazily created)."""
        return self.resolved_blobs_dir / "packs"

    @property
    def resolved_tunnel_dir(self) -> Path:
        """Concrete path to the server-side API tunnel configuration directory."""
        if self.tunnel_dir is not None:
            return self.tunnel_dir
        return self.storage_dir / "server_tunnel"

    @property
    def resolved_log_dir(self) -> Path:
        """Concrete path to the Coordinator server structured JSONL log directory."""
        return self.log_dir if self.log_dir is not None else self.storage_dir / "logs"

    def validate_runtime(self) -> None:
        """Fail fast on missing, short, or placeholder secrets before serving traffic."""
        secret = self.secret_key.strip()
        if not secret:
            raise ValueError(
                "PEERHOST_SECRET_KEY is required and must not be empty. "
                "Generate one with: python3 -c 'import secrets; print(secrets.token_hex(32))'"
            )
        if _is_placeholder_secret(secret):
            raise ValueError(
                "PEERHOST_SECRET_KEY matches a known insecure placeholder value. "
                "Set a unique, randomly generated secret key of at least 32 characters."
            )
        if len(secret) < MIN_SECRET_KEY_LENGTH:
            raise ValueError(
                f"PEERHOST_SECRET_KEY must be at least {MIN_SECRET_KEY_LENGTH} characters long "
                f"(got {len(secret)})."
            )

        api_key = self.api_key.strip()
        if self.require_api_key and not api_key:
            raise ValueError(
                "PEERHOST_API_KEY is required when require_api_key=True. "
                "Set PEERHOST_API_KEY to a strong random token or explicitly set "
                "PEERHOST_REQUIRE_API_KEY=false for local development."
            )
        if api_key:
            if _is_placeholder_secret(api_key):
                raise ValueError(
                    "PEERHOST_API_KEY matches a known insecure placeholder value. "
                    "Set a unique, randomly generated API key of at least "
                    f"{MIN_API_KEY_LENGTH} characters."
                )
            if len(api_key) < MIN_API_KEY_LENGTH:
                raise ValueError(
                    f"PEERHOST_API_KEY must be at least {MIN_API_KEY_LENGTH} characters long "
                    f"(got {len(api_key)})."
                )

        admin_key = self.admin_key.strip()
        if admin_key:
            from peerhost.server.admin_auth import validate_admin_key

            validate_admin_key(
                admin_key,
                api_key=api_key,
                secret_key=secret,
            )

        if self.proxy_enabled and not self.gate_api_url:
            raise ValueError(
                "PEERHOST_GATE_API_URL is required when PEERHOST_PROXY_ENABLED is true."
            )

        if self.pack_backend == "s3":
            if not self.pack_s3_endpoint:
                raise ValueError(
                    "PEERHOST_PACK_S3_ENDPOINT is required when PEERHOST_PACK_BACKEND is 's3'."
                )
            if not self.pack_s3_bucket:
                raise ValueError(
                    "PEERHOST_PACK_S3_BUCKET is required when PEERHOST_PACK_BACKEND is 's3'."
                )
            if not self.pack_s3_access_key_id:
                raise ValueError(
                    "PEERHOST_PACK_S3_ACCESS_KEY_ID is required when "
                    "PEERHOST_PACK_BACKEND is 's3'."
                )
            if not self.pack_s3_secret_access_key:
                raise ValueError(
                    "PEERHOST_PACK_S3_SECRET_ACCESS_KEY is required when "
                    "PEERHOST_PACK_BACKEND is 's3'."
                )

        if not self.require_api_key:
            logger.warning(
                "SECURITY WARNING: PEERHOST_REQUIRE_API_KEY is disabled (require_api_key=False). "
                "%sDo not expose this server to untrusted networks.",
                "No PEERHOST_API_KEY is configured; any caller can claim a Host session. "
                if not api_key
                else "Configured PEERHOST_API_KEY is still enforced. ",
            )

        if self.allow_anonymous_read:
            logger.warning(
                "SECURITY WARNING: PEERHOST_ALLOW_ANONYMOUS_READ is enabled "
                "(allow_anonymous_read=True). World files, snapshots, and SSE events are "
                "readable without authentication. Disable unless intentionally hosting a "
                "public read-only mirror."
            )

    def to_sync_config(self, policy: SyncPolicy = DEFAULT_SYNC_POLICY) -> WorldSyncConfigResponse:
        """Build the ``GET /world/config`` payload from these settings and ``policy``."""
        return WorldSyncConfigResponse(
            restricted=list(policy.restricted),
            ignored=list(policy.ignored),
            readonly=list(policy.readonly),
            start_command=self.start_command,
            mirror_sync=self.mirror_sync,
            tunnel_name=self.tunnel_name,
            game_hostname=self.game_hostname,
            game_local_port=self.game_local_port,
            java_version=self.java_version,
            max_upload_bytes=self.max_upload_bytes,
            jvm_min_memory=self.jvm_min_memory,
            jvm_max_memory=self.jvm_max_memory,
            server_jar=self.server_jar,
            protocol_version=3,
            delta_sync_enabled=True,
            tunnel_provider=self.tunnel_provider,
            proxy_enabled=self.proxy_enabled,
            snapshot_interval_seconds=self.snapshot_interval_seconds,
            ws_heartbeat_interval=self.ws_heartbeat_interval,
            ws_lease_timeout=self.ws_lease_timeout,
            policy_profile=policy.policy_profile,
        )

    def to_mutable_admin_dict(self) -> dict[str, Any]:
        """Return the exact 14 safe operator-mutable settings (zero secrets or paths)."""
        return {key: getattr(self, key) for key in ADMIN_MUTABLE_SETTING_KEYS}

    @classmethod
    def load(
        cls,
        settings_file: Path | str | None = None,
        **overrides: Any,
    ) -> ServerSettings:
        """Load settings from optional JSON file, overridden by ``PEERHOST_*`` env and kwargs.

        If ``settings_file`` is passed explicitly and does not exist, raises
        ``FileNotFoundError``. If discovered via ``PEERHOST_SETTINGS_FILE`` or
        ``PEERHOST_SETTINGS_PATH`` and absent, logs a warning and proceeds with
        environment variables and defaults.
        """
        root = (
            Path(overrides["repo_root"]).resolve()
            if "repo_root" in overrides
            else default_repo_root()
        )
        file_values: dict[str, Any] = {}

        if settings_file is not None:
            raw_file = Path(settings_file).expanduser()
            candidate = raw_file if raw_file.is_absolute() else root / raw_file
            if not candidate.is_file():
                raise FileNotFoundError(f"Settings file not found: {candidate}")
            loaded = read_json(candidate)
            if not isinstance(loaded, dict):
                raise ValueError(f"Settings file must contain a JSON object: {candidate}")
            file_values = dict(loaded)
        else:
            env_file_raw = os.environ.get("PEERHOST_SETTINGS_FILE") or os.environ.get(
                "PEERHOST_SETTINGS_PATH"
            )
            if env_file_raw and env_file_raw.strip():
                raw_file = Path(env_file_raw.strip()).expanduser()
                candidate = raw_file if raw_file.is_absolute() else root / raw_file
                if candidate.is_file():
                    loaded = read_json(candidate)
                    if not isinstance(loaded, dict):
                        raise ValueError(f"Settings file must contain a JSON object: {candidate}")
                    file_values = dict(loaded)
                else:
                    logger.warning(
                        "Configured settings file not found (%s); using env and defaults.",
                        candidate,
                    )

        env_upper = {key.upper(): value for key, value in os.environ.items()}
        merged: dict[str, Any] = {}

        # Populate JSON file values only where no environment variable overrides them.
        for key, value in file_values.items():
            if key not in cls.model_fields:
                continue
            env_names = _ENV_FIELD_ALIASES.get(key, (f"PEERHOST_{key.upper()}",))
            if any(name in env_upper for name in env_names):
                continue
            merged[key] = value

        # Support `.env.example` alias env vars when the canonical name is unset.
        for field_name, aliases in _ENV_FIELD_ALIASES.items():
            canonical, fallback = aliases[0], aliases[1]
            if canonical not in env_upper and fallback in env_upper:
                merged[field_name] = env_upper[fallback]

        merged.update(overrides)
        return cls(**merged)


def apply_admin_settings_overrides(
    settings: ServerSettings,
    overrides: Mapping[str, Any],
) -> ServerSettings:
    """Return a validated copy of ``settings`` with strictly allowlisted mutable keys applied."""
    unknown = sorted(set(overrides) - _ADMIN_MUTABLE_KEY_SET)
    if unknown:
        raise ValueError(f"Unsupported mutable setting key(s): {', '.join(unknown)}.")
    base_data = settings.model_dump()
    base_data.update({key: overrides[key] for key in overrides})
    return ServerSettings(**base_data)


def load_admin_settings_overrides(meta_dir: Path) -> dict[str, Any]:
    """Safely read persisted allowlisted admin overrides from ``meta_dir/admin_settings.json``."""
    target = meta_dir / ADMIN_SETTINGS_FILENAME
    try:
        if target.is_symlink() or not target.is_file():
            if target.is_symlink():
                logger.warning("Ignoring symlinked admin settings file at %s.", target)
            return {}
        loaded = read_json(target, default=None)
    except (OSError, ValueError) as exc:
        logger.warning("Ignoring unreadable admin settings override file %s: %s", target, exc)
        return {}
    if not isinstance(loaded, dict):
        logger.warning("Ignoring malformed admin settings file %s (expected JSON object).", target)
        return {}
    return {key: value for key, value in loaded.items() if key in _ADMIN_MUTABLE_KEY_SET}


def save_admin_settings_overrides(meta_dir: Path, overrides: Mapping[str, Any]) -> Path:
    """Atomically persist strictly allowlisted admin overrides with mode ``0o600``."""
    target = meta_dir / ADMIN_SETTINGS_FILENAME
    if target.is_symlink():
        raise ValueError("Refusing to write to symlinked admin_settings.json.")
    filtered = {key: overrides[key] for key in ADMIN_MUTABLE_SETTING_KEYS if key in overrides}
    atomic_write_json(target, filtered, mode=0o600)
    return target


__all__ = [
    "ADMIN_MUTABLE_SETTING_KEYS",
    "ADMIN_SETTINGS_FILENAME",
    "DEFAULT_ADMIN_AUDIT_MAX_ROWS",
    "DEFAULT_ADMIN_SESSION_TTL_SECONDS",
    "DEFAULT_AUTO_GC_INTERVAL_SECONDS",
    "DEFAULT_BIND_HOST",
    "DEFAULT_LIMBO_SERVER",
    "DEFAULT_MAX_BATCH_RAW_BYTES",
    "DEFAULT_MAX_BATCH_WIRE_BYTES",
    "DEFAULT_MAX_CONCURRENT_CONNECTIONS",
    "DEFAULT_MAX_CONCURRENT_UPLOADS",
    "DEFAULT_MAX_ORPHAN_BLOB_BYTES",
    "DEFAULT_MAX_SNAPSHOT_COMMIT_RAW_BYTES",
    "DEFAULT_MAX_UPLOAD_BYTES",
    "DEFAULT_ORPHAN_STAGING_GRACE_SECONDS",
    "DEFAULT_PACK_S3_PREFIX",
    "DEFAULT_PACK_S3_REGION",
    "DEFAULT_PACK_TARGET_BYTES",
    "DEFAULT_RETAIN_SNAPSHOTS",
    "DEFAULT_SLOT_PORT_COUNT",
    "DEFAULT_SLOT_PORT_START",
    "DEFAULT_SNAPSHOT_INTERVAL_SECONDS",
    "DEFAULT_STANDBY_MAX_SYNC_PEERS",
    "DEFAULT_TOKEN_TTL_SECONDS",
    "DEFAULT_TRUSTED_PROXY_IPS",
    "DEFAULT_UPLOAD_CHUNK_TIMEOUT_SECONDS",
    "DEFAULT_WS_HEARTBEAT_INTERVAL",
    "DEFAULT_WS_LEASE_TIMEOUT",
    "MIN_API_KEY_LENGTH",
    "MIN_SECRET_KEY_LENGTH",
    "PackBackendKind",
    "ProxyNetwork",
    "ServerSettings",
    "TunnelProvider",
    "apply_admin_settings_overrides",
    "build_world_sync_policy",
    "jvm_memory_to_mib",
    "load_admin_settings_overrides",
    "save_admin_settings_overrides",
]
