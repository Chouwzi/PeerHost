"""Client runtime settings loaded from environment variables and optional JSON config.

Zero disk I/O occurs at module import time. Use :meth:`ClientSettings.load` to merge
an optional ``settings.json`` file with ``PEERHOST_*`` environment overrides.
"""

from __future__ import annotations

import os
import re
import socket
import urllib.parse
from collections.abc import Mapping
from pathlib import Path
from typing import Any

from pydantic import Field, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from peerhost.shared.files import read_json
from peerhost.shared.paths import default_repo_root, validate_safe_identifier

_LOCALHOST_HOSTS: frozenset[str] = frozenset({"localhost", "127.0.0.1", "::1"})
_CONTROL_OR_SPACE_RE = re.compile(r"[\s\x00-\x1f\x7f]")
_DISALLOWED_HOST_ID_CHARS_RE = re.compile(r"[^A-Za-z0-9._-]+")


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


def validate_server_url(url: str, *, allow_insecure_http: bool = False) -> str:
    """Normalize and validate the Coordinator Server base URL.

    Enforces ``https://`` by default. Permits ``http://`` only for loopback hosts
    (``localhost``, ``127.0.0.1``, ``[::1]``) or when ``allow_insecure_http=True``.
    Always strips trailing slashes.
    """
    if not isinstance(url, str):
        raise ValueError("server_url must be a string.")
    cleaned = url.strip().rstrip("/")
    if not cleaned:
        raise ValueError(
            "server_url must not be empty. Configure PEERHOST_SERVER_URL or client/settings.json."
        )
    if _CONTROL_OR_SPACE_RE.search(cleaned):
        raise ValueError("server_url must not contain whitespace or control characters.")

    parsed = urllib.parse.urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError(f"Unsupported server_url scheme {parsed.scheme!r}; use 'https'.")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("server_url must not embed userinfo credentials.")
    if parsed.query or parsed.fragment:
        raise ValueError("server_url must not contain query parameters or fragments.")

    hostname = parsed.hostname
    if not hostname:
        raise ValueError("server_url must include a valid hostname.")

    # Triggers ValueError on out-of-range or non-numeric ports (e.g. :abc or :99999).
    _ = parsed.port

    if scheme == "http" and not allow_insecure_http and hostname.lower() not in _LOCALHOST_HOSTS:
        raise ValueError(
            "Insecure 'http://' server_url is rejected for non-localhost hosts. "
            "Use 'https://' or set PEERHOST_ALLOW_INSECURE_HTTP=true explicitly."
        )

    return cleaned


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

    tunnel_token: str = Field(
        default="",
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

    @field_validator("host_id", mode="before")
    @classmethod
    def _normalize_host_id(cls, value: Any) -> str:
        if value is None or (isinstance(value, str) and not value.strip()):
            return default_host_id()
        if not isinstance(value, str):
            raise ValueError("host_id must be a string.")
        return validate_safe_identifier(value.strip(), name="host_id")

    @field_validator("api_key", "tunnel_token", mode="before")
    @classmethod
    def _strip_secret(cls, value: Any) -> str:
        if value is None:
            return ""
        if not isinstance(value, str):
            raise ValueError("Secret setting must be a string.")
        stripped = value.strip()
        if any(ch in stripped for ch in ("\x00", "\r", "\n")):
            raise ValueError("Secret setting must not contain control characters.")
        return stripped

    @model_validator(mode="after")
    def _validate_url_and_resolve_paths(self) -> ClientSettings:
        validated_url = validate_server_url(
            self.server_url,
            allow_insecure_http=self.allow_insecure_http,
        )
        resolved_base = self.base_dir.expanduser().resolve()

        def _resolve_rel(path: Path) -> Path:
            expanded = path.expanduser()
            if expanded.is_absolute():
                return expanded.resolve()
            return (resolved_base / expanded).resolve()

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
        object.__setattr__(self, "watch_dir", _resolve_rel(self.watch_dir))
        object.__setattr__(self, "cache_dir", _resolve_rel(self.cache_dir))
        object.__setattr__(self, "runtime_dir", resolved_runtime)
        if self.tunnel_config_file is not None:
            object.__setattr__(self, "tunnel_config_file", _resolve_rel(self.tunnel_config_file))
        if self.tunnel_origincert_file is not None:
            object.__setattr__(
                self,
                "tunnel_origincert_file",
                _resolve_rel(self.tunnel_origincert_file),
            )
        return self

    @property
    def token_file(self) -> Path:
        """Path where the Host lease JWT is stored with ``0o600`` permissions."""
        return self.cache_dir / ".session_token"

    @property
    def process_state_file(self) -> Path:
        """Path where managed child process PIDs and creation times are tracked."""
        return self.cache_dir / "processes.json"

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
            elif env_key in os.environ:
                # Defer to BaseSettings environment parsing (handles bool/int/float/Path).
                continue
            elif field_name in raw_file_data and raw_file_data[field_name] is not None:
                merged[field_name] = raw_file_data[field_name]

        if "base_dir" not in merged and f"{prefix}BASE_DIR" not in os.environ:
            merged["base_dir"] = resolved_base

        return cls(**merged)


__all__ = [
    "ClientSettings",
    "default_client_base_dir",
    "default_host_id",
    "validate_server_url",
]
