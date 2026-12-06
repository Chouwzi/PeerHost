"""Runtime configuration for the PeerHost Coordinator Server.

All settings load lazily with zero import-time filesystem side effects.
Environment variables (prefixed with ``PEERHOST_``) take precedence over values
loaded from an optional JSON settings file via :meth:`ServerSettings.load`.
"""

from __future__ import annotations

import logging
import os
import re
from pathlib import Path
from typing import Any, Literal

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from peerhost.shared.files import read_json
from peerhost.shared.paths import (
    default_repo_root,
    normalize_rel_path,
    validate_java_version,
    validate_safe_identifier,
)
from peerhost.shared.policy import DEFAULT_SYNC_POLICY, SyncPolicy
from peerhost.shared.protocol import WorldSyncConfigResponse

logger = logging.getLogger(__name__)

MIN_SECRET_KEY_LENGTH: int = 32
DEFAULT_MAX_UPLOAD_BYTES: int = 512 * 1024 * 1024  # 512 MiB
DEFAULT_TOKEN_TTL_SECONDS: int = 86_400  # 24 hours
# Configurable server bind address default (overridable via PEERHOST_HOST / PEERHOST_SERVER_HOST).
DEFAULT_BIND_HOST: str = "0.0.0.0"  # noqa: S104  # nosec B104

_JVM_MEMORY_RE = re.compile(r"^[1-9][0-9]*[MGmg]$")
_PLACEHOLDER_SECRET_MARKERS: tuple[str, ...] = (
    "change_this_to_a_secure_key",
    "change-this-to-a-secure-key",
    "changeme",
    "change-me",
    "your-secret-key",
    "your_secret_key",
    "replace-with-secure-key",
    "replace_with_secure_key",
    "replace-me",
    "replace_me",
    "default-secret",
    "default_secret",
    "insecure-secret",
    "example-secret",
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

    # --- Security & Authentication ---
    secret_key: str = Field(default="")
    api_key: str = Field(default="")
    require_api_key: bool = Field(default=True)
    allow_anonymous_read: bool = Field(default=False)
    algorithm: Literal["HS256"] = Field(default="HS256")
    token_ttl_seconds: int = Field(default=DEFAULT_TOKEN_TTL_SECONDS, ge=1)

    # --- Session Lease & Limits ---
    heartbeat_interval: int = Field(default=10, ge=1)
    lock_timeout: int = Field(default=60, ge=5)
    max_upload_bytes: int = Field(default=DEFAULT_MAX_UPLOAD_BYTES, ge=1)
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
    trusted_proxy_headers: bool = Field(default=False)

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
        return validate_safe_identifier(cleaned, name="game_hostname")

    @field_validator("java_version", mode="before")
    @classmethod
    def _validate_java_version(cls, value: Any) -> str:
        return validate_java_version(value)

    @field_validator("jvm_min_memory", "jvm_max_memory")
    @classmethod
    def _validate_jvm_memory(cls, value: str) -> str:
        cleaned = value.strip()
        if _JVM_MEMORY_RE.fullmatch(cleaned) is None:
            raise ValueError(
                f"Invalid JVM memory specifier {value!r}; expected format like '4G' or '2048M'."
            )
        return cleaned.upper()

    @field_validator("server_jar")
    @classmethod
    def _validate_server_jar(cls, value: str) -> str:
        if any(ch in value for ch in ("\x00", "\r", "\n")):
            raise ValueError("Invalid server_jar: contains forbidden control characters.")
        cleaned = value.strip()
        if cleaned.startswith(("@", "-")):
            raise ValueError("Invalid server_jar: must not start with '@' or '-'.")
        normalized = normalize_rel_path(cleaned)
        if normalized.startswith(("@", "-")):
            raise ValueError("Invalid server_jar: must not start with '@' or '-'.")
        filename = normalized.rsplit("/", 1)[-1]
        if not filename.casefold().endswith(".jar") or len(filename) <= 4:
            raise ValueError("Invalid server_jar: must reference a '.jar' file.")
        return normalized

    @model_validator(mode="after")
    def _validate_and_resolve(self) -> ServerSettings:
        if self.lock_timeout <= self.heartbeat_interval:
            raise ValueError(
                f"lock_timeout ({self.lock_timeout}) must be greater than "
                f"heartbeat_interval ({self.heartbeat_interval})."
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

        return self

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

        if self.require_api_key and not self.api_key.strip():
            raise ValueError(
                "PEERHOST_API_KEY is required when require_api_key=True. "
                "Set PEERHOST_API_KEY to a strong random token or explicitly set "
                "PEERHOST_REQUIRE_API_KEY=false for local development."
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
    "DEFAULT_MAX_UPLOAD_BYTES",
    "DEFAULT_TOKEN_TTL_SECONDS",
    "MIN_SECRET_KEY_LENGTH",
    "ServerSettings",
]
