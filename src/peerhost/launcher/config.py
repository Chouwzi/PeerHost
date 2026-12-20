"""Launcher configuration loading and strict URL/checksum validation.

Performs zero I/O or environment reads at import time; callers explicitly invoke
:meth:`LauncherConfig.load` with an optional config path, base directory, CLI
overrides, and environment mapping.
"""

from __future__ import annotations

import base64
import math
import os
import re
from collections.abc import Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from peerhost.shared.files import is_valid_sha256, read_json
from peerhost.shared.paths import validate_java_version, validate_server_url
from peerhost.shared.protocol import API_KEY_HEADER

DEFAULT_REQUEST_TIMEOUT: float = 30.0
DEFAULT_CONNECT_TIMEOUT: float = 10.0
DEFAULT_TRANSFER_TIMEOUT: float = 300.0
DEFAULT_MAX_RETRIES: int = 3
DEFAULT_CONFIG_FILENAME: str = "launcher.json"

LOCALHOST_HOSTS: frozenset[str] = frozenset({"localhost", "127.0.0.1", "::1"})

ENV_SERVER_URL: str = "PEERHOST_SERVER_URL"
ENV_API_KEY: str = "PEERHOST_API_KEY"
ENV_LAUNCHER_SHA256: str = "PEERHOST_LAUNCHER_SHA256"
ENV_REQUIRE_PINNED_LAUNCHER_HASH: str = "PEERHOST_REQUIRE_PINNED_LAUNCHER_HASH"
ENV_ALLOW_INSECURE_HTTP: str = "PEERHOST_ALLOW_INSECURE_HTTP"
ENV_PYTHON_EMBED_SHA256: str = "PEERHOST_PYTHON_EMBED_SHA256"
ENV_GET_PIP_SHA256: str = "PEERHOST_GET_PIP_SHA256"
ENV_REQUIRE_PINNED_RUNTIME_HASHES: str = "PEERHOST_REQUIRE_PINNED_RUNTIME_HASHES"
ENV_JAVA_VERSION: str = "PEERHOST_JAVA_VERSION"
ENV_MANIFEST_PUBLIC_KEY: str = "PEERHOST_MANIFEST_PUBLIC_KEY"
ENV_REQUIRE_SIGNED_MANIFEST: str = "PEERHOST_REQUIRE_SIGNED_MANIFEST"
ENV_REQUIRE_PIP_HASHES: str = "PEERHOST_REQUIRE_PIP_HASHES"

_TRUTHY = frozenset({"1", "true", "yes", "on"})
_FALSY = frozenset({"0", "false", "no", "off"})
_FORBIDDEN_SECRET_CHARS = ("\x00", "\r", "\n")
_URLSAFE_B64_RE = re.compile(r"^[A-Za-z0-9_-]+={0,2}$")


def _validate_api_key(value: str) -> str:
    if not isinstance(value, str):
        raise ValueError("api_key must be a string.")
    if any(ch in value for ch in _FORBIDDEN_SECRET_CHARS):
        raise ValueError("api_key must not contain null bytes or newline characters.")
    return value.strip()


def decode_ed25519_public_key_bytes(value: str) -> bytes:
    """Decode a 32-byte raw Ed25519 public key from 64-char hex or base64/urlsafe-base64."""
    if not isinstance(value, str):
        raise ValueError("Ed25519 public key must be a string.")
    if any(ch in value for ch in _FORBIDDEN_SECRET_CHARS):
        raise ValueError("Ed25519 public key must not contain control characters.")
    cleaned = value.strip()
    if not cleaned:
        raise ValueError("Ed25519 public key must not be empty.")
    if len(cleaned) == 64:
        try:
            raw_hex = bytes.fromhex(cleaned)
        except ValueError:
            raw_hex = b""
        if len(raw_hex) == 32:
            return raw_hex
    padded = cleaned + "=" * (-len(cleaned) % 4)
    try:
        raw_std = base64.b64decode(padded.encode("ascii"), validate=True)
    except (ValueError, UnicodeEncodeError):
        raw_std = b""
    if len(raw_std) == 32:
        return raw_std
    if _URLSAFE_B64_RE.fullmatch(padded) is not None:
        try:
            raw_url = base64.urlsafe_b64decode(padded.encode("ascii"))
        except (ValueError, UnicodeEncodeError):
            raw_url = b""
        if len(raw_url) == 32:
            return raw_url
    raise ValueError(
        "Invalid Ed25519 public key: expected 32 raw bytes encoded as 64-char hex or base64."
    )


def validate_optional_ed25519_public_key(
    value: str | None,
    *,
    name: str = "manifest_public_key",
) -> str | None:
    """Validate an optional Ed25519 public key string (hex or base64)."""
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError(f"{name} must be a hex or base64 Ed25519 public key string.")
    if any(ch in value for ch in _FORBIDDEN_SECRET_CHARS):
        raise ValueError(f"{name} must not contain control characters.")
    normalized = value.strip()
    if not normalized:
        return None
    decode_ed25519_public_key_bytes(normalized)
    return normalized


def validate_optional_sha256(value: str | None, *, name: str = "sha256") -> str | None:
    """Normalize an optional 64-character hexadecimal SHA-256 digest."""
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError(f"{name} must be a 64-character hexadecimal SHA-256 string.")
    normalized = value.strip().lower()
    if not normalized:
        return None
    if not is_valid_sha256(normalized):
        raise ValueError(f"Invalid {name}: expected 64 hexadecimal SHA-256 characters.")
    return normalized


def _parse_bool(value: Any, *, name: str) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in _TRUTHY:
            return True
        if lowered in _FALSY:
            return False
    raise ValueError(f"Invalid boolean value for {name}: {value!r}.")


def _pick_str(
    explicit: str | None,
    env: Mapping[str, str],
    env_key: str,
    file_data: Mapping[str, Any],
    file_key: str,
    default: str | None = None,
) -> str | None:
    if explicit is not None:
        return explicit
    env_val = env.get(env_key)
    if env_val is not None and (
        env_val.strip() != "" or any(ch in env_val for ch in _FORBIDDEN_SECRET_CHARS)
    ):
        return env_val
    file_val = file_data.get(file_key)
    if file_val is not None:
        if not isinstance(file_val, str):
            raise ValueError(f"Config field {file_key!r} must be a string.")
        if file_val.strip() != "" or any(ch in file_val for ch in _FORBIDDEN_SECRET_CHARS):
            return file_val
    return default


def _pick_java_version(
    explicit: str | None,
    env: Mapping[str, str],
    env_key: str,
    file_data: Mapping[str, Any],
    file_key: str,
) -> str | None:
    if explicit is not None:
        return validate_java_version(explicit)
    env_val = env.get(env_key)
    if env_val is not None and env_val.strip() != "":
        return validate_java_version(env_val)
    file_val = file_data.get(file_key)
    if file_val is None:
        return None
    if isinstance(file_val, bool) or not isinstance(file_val, (str, int)):
        raise ValueError(f"Unsupported Java version: {file_val!r}.")
    if isinstance(file_val, str) and not file_val.strip():
        return None
    return validate_java_version(file_val)


def _pick_bool(
    explicit: bool | None,
    env: Mapping[str, str],
    env_key: str,
    file_data: Mapping[str, Any],
    file_key: str,
    default: bool = False,
) -> bool:
    if explicit is not None:
        return explicit
    env_val = env.get(env_key)
    if env_val is not None and env_val.strip() != "":
        return _parse_bool(env_val, name=env_key)
    file_val = file_data.get(file_key)
    if file_val is not None:
        return _parse_bool(file_val, name=file_key)
    return default


def _pick_float(
    file_data: Mapping[str, Any],
    file_key: str,
    default: float,
) -> float:
    raw = file_data.get(file_key)
    if raw is None:
        return default
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        raise ValueError(f"Config field {file_key!r} must be a positive number.")
    value = float(raw)
    if not math.isfinite(value) or value <= 0:
        raise ValueError(f"Config field {file_key!r} must be a positive finite number.")
    return value


def _pick_int(
    file_data: Mapping[str, Any],
    file_key: str,
    default: int,
) -> int:
    raw = file_data.get(file_key)
    if raw is None:
        return default
    if isinstance(raw, bool) or not isinstance(raw, int):
        raise ValueError(f"Config field {file_key!r} must be an integer.")
    return raw


@dataclass(frozen=True, slots=True)
class LauncherConfig:
    """Validated runtime settings for the PeerHost Launcher and Bootstrapper."""

    server_url: str
    base_dir: Path
    api_key: str = field(default="", repr=False)
    allow_insecure_http: bool = False
    launcher_sha256: str | None = None
    require_pinned_launcher_hash: bool = False
    python_embed_sha256: str | None = None
    get_pip_sha256: str | None = None
    require_pinned_runtime_hashes: bool = False
    java_version: str | None = None
    manifest_public_key: str | None = None
    require_signed_manifest: bool = False
    require_pip_hashes: bool = False
    request_timeout: float = DEFAULT_REQUEST_TIMEOUT
    connect_timeout: float = DEFAULT_CONNECT_TIMEOUT
    transfer_timeout: float = DEFAULT_TRANSFER_TIMEOUT
    max_retries: int = DEFAULT_MAX_RETRIES

    def __post_init__(self) -> None:
        normalized_url = validate_server_url(
            self.server_url,
            allow_insecure_http=self.allow_insecure_http,
        )
        object.__setattr__(self, "server_url", normalized_url)
        object.__setattr__(self, "base_dir", Path(self.base_dir).resolve())
        object.__setattr__(self, "api_key", _validate_api_key(self.api_key))
        object.__setattr__(
            self,
            "launcher_sha256",
            validate_optional_sha256(self.launcher_sha256, name="launcher_sha256"),
        )
        object.__setattr__(
            self,
            "python_embed_sha256",
            validate_optional_sha256(self.python_embed_sha256, name="python_embed_sha256"),
        )
        object.__setattr__(
            self,
            "get_pip_sha256",
            validate_optional_sha256(self.get_pip_sha256, name="get_pip_sha256"),
        )
        object.__setattr__(
            self,
            "manifest_public_key",
            validate_optional_ed25519_public_key(
                self.manifest_public_key, name="manifest_public_key"
            ),
        )
        if not isinstance(self.require_signed_manifest, bool):
            raise ValueError("require_signed_manifest must be a boolean.")
        if not isinstance(self.require_pip_hashes, bool):
            raise ValueError("require_pip_hashes must be a boolean.")
        if self.java_version is not None:
            object.__setattr__(self, "java_version", validate_java_version(self.java_version))
        for field_name in ("request_timeout", "connect_timeout", "transfer_timeout"):
            timeout_val = getattr(self, field_name)
            if (
                isinstance(timeout_val, bool)
                or not isinstance(timeout_val, (int, float))
                or not math.isfinite(float(timeout_val))
                or float(timeout_val) <= 0
            ):
                raise ValueError(f"{field_name} must be positive.")
        if (
            isinstance(self.max_retries, bool)
            or not isinstance(self.max_retries, int)
            or self.max_retries < 1
        ):
            raise ValueError("max_retries must be at least 1.")

    @property
    def runtime_dir(self) -> Path:
        """Directory holding portable Python and Java runtimes."""
        return self.base_dir / "runtime"

    @property
    def java_dir(self) -> Path:
        """Directory holding the portable Adoptium JDK installation."""
        return self.runtime_dir / "java"

    @property
    def use_system_java_marker(self) -> Path:
        """Marker file indicating the system Java binary satisfies the server version."""
        return self.runtime_dir / ".use_system_java"

    @property
    def client_dir(self) -> Path:
        """Directory holding downloaded Client Distribution files."""
        return self.base_dir / "client"

    @property
    def client_script(self) -> Path:
        """Path to the compatibility entrypoint inside ``client_dir``."""
        return self.client_dir / "client.py"

    @property
    def requirements_file(self) -> Path:
        """Path to ``requirements.txt`` inside ``client_dir``."""
        return self.client_dir / "requirements.txt"

    @property
    def launcher_script(self) -> Path:
        """Path where ``bootstrap.py`` stores the fetched ``launcher.py``."""
        return self.base_dir / "client_launcher" / "launcher.py"

    @property
    def transfer_timeout_tuple(self) -> tuple[float, float]:
        """``(connect, read)`` timeout pair for streaming HTTP transfers."""
        return (self.connect_timeout, self.transfer_timeout)

    def auth_headers(self) -> dict[str, str]:
        """Return HTTP headers containing ``X-API-Key`` when configured."""
        if not self.api_key:
            return {}
        return {API_KEY_HEADER: self.api_key}

    @classmethod
    def load(
        cls,
        *,
        config_path: Path | None = None,
        base_dir: Path | None = None,
        server_url: str | None = None,
        api_key: str | None = None,
        allow_insecure_http: bool | None = None,
        java_version: str | None = None,
        launcher_sha256: str | None = None,
        require_pinned_launcher_hash: bool | None = None,
        manifest_public_key: str | None = None,
        require_signed_manifest: bool | None = None,
        require_pip_hashes: bool | None = None,
        environ: Mapping[str, str] | None = None,
    ) -> LauncherConfig:
        """Load configuration from explicit overrides, environment variables, and ``launcher.json``.

        Precedence (highest to lowest): explicit arguments > environment variables >
        JSON config file > safe defaults. Never mutates process state or reads a
        hardcoded production domain.
        """
        env = os.environ if environ is None else environ
        resolved_base = (Path.cwd() if base_dir is None else base_dir).resolve()
        json_path = (
            resolved_base / DEFAULT_CONFIG_FILENAME
            if config_path is None
            else config_path.resolve()
        )

        raw_file = read_json(json_path, default={})
        if not isinstance(raw_file, dict):
            raise ValueError(f"Expected JSON object in launcher config: {json_path}")

        resolved_allow_insecure = _pick_bool(
            allow_insecure_http,
            env,
            ENV_ALLOW_INSECURE_HTTP,
            raw_file,
            "allow_insecure_http",
            default=False,
        )
        resolved_server_url = _pick_str(
            server_url,
            env,
            ENV_SERVER_URL,
            raw_file,
            "server_url",
            default="",
        )
        resolved_api_key = _pick_str(
            api_key,
            env,
            ENV_API_KEY,
            raw_file,
            "api_key",
            default="",
        )
        resolved_launcher_sha = _pick_str(
            launcher_sha256,
            env,
            ENV_LAUNCHER_SHA256,
            raw_file,
            "launcher_sha256",
            default=None,
        )
        resolved_require_launcher_hash = _pick_bool(
            require_pinned_launcher_hash,
            env,
            ENV_REQUIRE_PINNED_LAUNCHER_HASH,
            raw_file,
            "require_pinned_launcher_hash",
            default=False,
        )
        resolved_python_sha = _pick_str(
            None,
            env,
            ENV_PYTHON_EMBED_SHA256,
            raw_file,
            "python_embed_sha256",
            default=None,
        )
        resolved_get_pip_sha = _pick_str(
            None,
            env,
            ENV_GET_PIP_SHA256,
            raw_file,
            "get_pip_sha256",
            default=None,
        )
        resolved_require_runtime_hashes = _pick_bool(
            None,
            env,
            ENV_REQUIRE_PINNED_RUNTIME_HASHES,
            raw_file,
            "require_pinned_runtime_hashes",
            default=False,
        )
        resolved_java_version = _pick_java_version(
            java_version,
            env,
            ENV_JAVA_VERSION,
            raw_file,
            "java_version",
        )
        resolved_manifest_pub_key = _pick_str(
            manifest_public_key,
            env,
            ENV_MANIFEST_PUBLIC_KEY,
            raw_file,
            "manifest_public_key",
            default=None,
        )
        resolved_require_signed_manifest = _pick_bool(
            require_signed_manifest,
            env,
            ENV_REQUIRE_SIGNED_MANIFEST,
            raw_file,
            "require_signed_manifest",
            default=False,
        )
        resolved_require_pip_hashes = _pick_bool(
            require_pip_hashes,
            env,
            ENV_REQUIRE_PIP_HASHES,
            raw_file,
            "require_pip_hashes",
            default=False,
        )

        return cls(
            server_url=resolved_server_url or "",
            base_dir=resolved_base,
            api_key=resolved_api_key or "",
            allow_insecure_http=resolved_allow_insecure,
            launcher_sha256=resolved_launcher_sha,
            require_pinned_launcher_hash=resolved_require_launcher_hash,
            python_embed_sha256=resolved_python_sha,
            get_pip_sha256=resolved_get_pip_sha,
            require_pinned_runtime_hashes=resolved_require_runtime_hashes,
            java_version=resolved_java_version,
            manifest_public_key=resolved_manifest_pub_key,
            require_signed_manifest=resolved_require_signed_manifest,
            require_pip_hashes=resolved_require_pip_hashes,
            request_timeout=_pick_float(raw_file, "request_timeout", DEFAULT_REQUEST_TIMEOUT),
            connect_timeout=_pick_float(raw_file, "connect_timeout", DEFAULT_CONNECT_TIMEOUT),
            transfer_timeout=_pick_float(raw_file, "transfer_timeout", DEFAULT_TRANSFER_TIMEOUT),
            max_retries=_pick_int(raw_file, "max_retries", DEFAULT_MAX_RETRIES),
        )


__all__ = [
    "DEFAULT_CONFIG_FILENAME",
    "DEFAULT_CONNECT_TIMEOUT",
    "DEFAULT_MAX_RETRIES",
    "DEFAULT_REQUEST_TIMEOUT",
    "DEFAULT_TRANSFER_TIMEOUT",
    "ENV_ALLOW_INSECURE_HTTP",
    "ENV_API_KEY",
    "ENV_GET_PIP_SHA256",
    "ENV_JAVA_VERSION",
    "ENV_LAUNCHER_SHA256",
    "ENV_MANIFEST_PUBLIC_KEY",
    "ENV_PYTHON_EMBED_SHA256",
    "ENV_REQUIRE_PINNED_LAUNCHER_HASH",
    "ENV_REQUIRE_PINNED_RUNTIME_HASHES",
    "ENV_REQUIRE_PIP_HASHES",
    "ENV_REQUIRE_SIGNED_MANIFEST",
    "ENV_SERVER_URL",
    "LOCALHOST_HOSTS",
    "LauncherConfig",
    "decode_ed25519_public_key_bytes",
    "validate_optional_ed25519_public_key",
    "validate_optional_sha256",
    "validate_server_url",
]
