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
from pathlib import Path
from typing import Annotated, Any, Literal

from pydantic import Field, PrivateAttr, field_validator, model_validator
from pydantic_settings import BaseSettings, NoDecode, SettingsConfigDict

from peerhost.shared.files import read_json
from peerhost.shared.paths import (
    default_repo_root,
    validate_hostname,
    validate_java_version,
    validate_jvm_memory,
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

ProxyNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network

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
    require_api_key: bool = Field(default=True)
    allow_anonymous_read: bool = Field(default=False)
    algorithm: Literal["HS256"] = Field(default="HS256")
    token_ttl_seconds: int = Field(default=DEFAULT_TOKEN_TTL_SECONDS, ge=1)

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
    max_world_bytes: int | None = Field(default=None, ge=1)
    max_world_files: int | None = Field(default=None, ge=1)
    rate_limit_requests: int = Field(default=120, ge=1)
    rate_limit_window_seconds: int = Field(default=60, ge=1)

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
    tunnel_dir: Path | None = Field(default=None)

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

    @field_validator("secret_key", "api_key")
    @classmethod
    def _strip_secrets(cls, value: str) -> str:
        return value.strip()

    @field_validator("tunnel_name")
    @classmethod
    def _validate_tunnel_name(cls, value: str) -> str:
        return validate_safe_identifier(value, name="tunnel_name")

    @field_validator("api_tunnel_name")
    @classmethod
    def _validate_api_tunnel_name(cls, value: str) -> str:
        return validate_safe_identifier(value, name="api_tunnel_name")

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

        for attr in ("world_dir", "meta_dir", "tunnel_dir"):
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
        tunnel = self.resolved_tunnel_dir.resolve()

        if meta == world or meta.is_relative_to(world) or world.is_relative_to(meta):
            raise ValueError("meta_dir and world_dir must be disjoint directories.")
        if tunnel == world or tunnel.is_relative_to(world) or world.is_relative_to(tunnel):
            raise ValueError("tunnel_dir and world_dir must be disjoint directories.")
        if resolved_root == world or resolved_root.is_relative_to(world):
            raise ValueError("world_dir must not equal or contain repo_root.")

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
    def resolved_tunnel_dir(self) -> Path:
        """Concrete path to the server-side API tunnel configuration directory."""
        if self.tunnel_dir is not None:
            return self.tunnel_dir
        return self.storage_dir / "server_tunnel"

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
        if not self.require_api_key:
            logger.warning(
                "SECURITY WARNING: PEERHOST_REQUIRE_API_KEY is disabled (require_api_key=False). "
                "%sDo not expose this server to untrusted networks.",
                "No PEERHOST_API_KEY is configured; any caller can claim a Host session. "
                if not api_key
                else "Configured PEERHOST_API_KEY is still enforced. ",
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
        )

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


__all__ = [
    "DEFAULT_BIND_HOST",
    "DEFAULT_MAX_CONCURRENT_CONNECTIONS",
    "DEFAULT_MAX_CONCURRENT_UPLOADS",
    "DEFAULT_MAX_UPLOAD_BYTES",
    "DEFAULT_TOKEN_TTL_SECONDS",
    "DEFAULT_TRUSTED_PROXY_IPS",
    "DEFAULT_UPLOAD_CHUNK_TIMEOUT_SECONDS",
    "MIN_API_KEY_LENGTH",
    "MIN_SECRET_KEY_LENGTH",
    "ProxyNetwork",
    "ServerSettings",
]
