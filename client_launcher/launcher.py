"""Hardened standalone PeerHost launcher served by ``GET /launcher/source``.

When ``peerhost.launcher.main`` is already importable in the active Python
environment, :func:`main` delegates directly to it. Otherwise this script runs
a self-contained implementation using only the Python standard library plus
``requests`` (never installed at import time; :func:`ensure_requests` executes
only inside :func:`main`).
"""

from __future__ import annotations

import argparse
import base64
import contextlib
import fnmatch
import gzip
import hashlib
import hmac
import importlib.util
import json
import logging
import math
import os
import platform
import re
import runpy
import shutil
import stat

# subprocess is invoked strictly with list arguments and shell=False.
import subprocess  # nosec B404
import sys
import tarfile
import tempfile
import time
import urllib.parse
import zipfile
from collections.abc import Callable, Mapping, MutableMapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, cast

logger = logging.getLogger(__name__)

ALLOWED_JAVA_VERSIONS: frozenset[str] = frozenset({"17", "21", "25"})
_MAX_SYMLINK_HOPS: int = 40
LOCALHOST_HOSTS: frozenset[str] = frozenset({"localhost", "127.0.0.1", "::1"})
HASH_CHUNK_SIZE: int = 65536  # 64 KiB
MAX_REL_PATH_LENGTH: int = 4096
MAX_REL_PATH_DEPTH: int = 64
MAX_PATH_SEGMENT_BYTES: int = 255
_MAX_RAW_REL_PATH_LENGTH: int = MAX_REL_PATH_LENGTH * 4
DEFAULT_MAX_JDK_BYTES: int = 1024 * 1024 * 1024  # 1 GiB
DEFAULT_MAX_ARCHIVE_FILES: int = 10_000
DEFAULT_MAX_DOWNLOAD_BYTES: int = 512 * 1024 * 1024  # 512 MiB
DEFAULT_MAX_CLIENT_FILE_BYTES: int = 32 * 1024 * 1024  # 32 MiB
DEFAULT_MAX_MANIFEST_BYTES: int = 16 * 1024 * 1024  # 16 MiB
DEFAULT_MAX_MANIFEST_ENTRIES: int = 10_000
DEFAULT_MAX_CONFIG_JSON_BYTES: int = 1 * 1024 * 1024  # 1 MiB
DEFAULT_MAX_METADATA_JSON_BYTES: int = 1 * 1024 * 1024  # 1 MiB
DEFAULT_MAX_REQUIREMENTS_BYTES: int = 1 * 1024 * 1024  # 1 MiB
DEFAULT_MAX_REDIRECTS: int = 5
DEFAULT_REQUEST_TIMEOUT: float = 30.0
DEFAULT_CONNECT_TIMEOUT: float = 10.0
DEFAULT_TRANSFER_TIMEOUT: float = 300.0
DEFAULT_MAX_RETRIES: int = 3
_MAX_TAR_EXTENDED_HEADER_BYTES: int = 64 * 1024  # 64 KiB
_TAR_METADATA_HEADROOM_BYTES: int = 32 * 1024 * 1024  # 32 MiB

API_KEY_HEADER: str = "X-API-Key"
MANIFEST_SIGNATURE_HEADER: str = "X-Manifest-Signature"
ADOPTIUM_ASSETS_URL_TEMPLATE: str = "https://api.adoptium.net/v3/assets/latest/{version}/hotspot"
ALLOWED_ADOPTIUM_METADATA_HOSTS: frozenset[str] = frozenset({"api.adoptium.net", "adoptium.net"})
ALLOWED_ADOPTIUM_DOWNLOAD_HOSTS: frozenset[str] = frozenset(
    {
        "api.adoptium.net",
        "adoptium.net",
        "github.com",
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
    }
)
_ALLOWED_CLIENT_DIST_ROOT_FILES: frozenset[str] = frozenset({"client.py", "requirements.txt"})
_ALLOWED_CLIENT_DIST_PREFIXES: tuple[str, ...] = ("peerhost/",)
_DIST_EXCLUDED_DIRS: tuple[str, ...] = (
    "__pycache__",
    ".git",
    ".venv",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "world",
    "logs",
    "cache",
    "runtime",
    "dist",
    "build",
    "*.egg-info",
)
_DIST_EXCLUDED_FILES: tuple[str, ...] = (
    "settings.json",
    "host-settings.json",
    "participant-settings.json",
    "launcher.json",
    "velocity-forwarding.secret",
    "CONNECT_GUIDE.txt",
    "launcher.py",
    ".env",
    ".env.*",
    ".session_token",
    "processes.json",
    "pending_logs.jsonl",
    ".DS_Store",
    "desktop.ini",
    "Thumbs.db",
)
_DIST_EXCLUDED_GLOBS: tuple[str, ...] = (
    "*.tmp",
    "*.log",
    "*.pyc",
    "*.pyo",
    "*.db",
    "*.sqlite",
    "*.sqlite*",
    "*.pem",
    "*.key",
)

_SHA256_ASCII_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_URLSAFE_B64_RE = re.compile(r"^[A-Za-z0-9_-]+={0,2}$")
_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_CONTROL_OR_SPACE_RE = re.compile(r"[\s\x00-\x1f\x7f-\x9f]")
_NTFS_ILLEGAL_CHARS_RE = re.compile(r'[<>:"|?*]')
_WINDOWS_RESERVED_NAMES: frozenset[str] = frozenset(
    {
        "con",
        "prn",
        "aux",
        "nul",
        *(f"com{idx}" for idx in range(1, 10)),
        *(f"lpt{idx}" for idx in range(1, 10)),
    }
)
_ANSI_ESCAPE_RE = re.compile(
    r"(?:\x1b\]|\x9d)[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c)"
    r"|(?:\x1b[PX^_]|[\x90\x98\x9e\x9f])[^\x1b\x9c]*(?:\x1b\\|\x9c)"
    r"|(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]"
    r"|\x1b[ -/]+[@-~]"
    r"|\x1b(?:[@-Z\\-_]|c)"
)
_NON_NEWLINE_CONTROL_RE = re.compile(r"[\x00-\x09\x0b-\x1f\x7f-\x9f]")
_SINGLE_LINE_WHITESPACE_RE = re.compile(r"\r\n|[\r\n\t]")
_AUTH_HEADER_RE = re.compile(
    r"(?i)(?P<q>[\"']?)\b(Authorization)(?P=q)[ \t]*([=:])[ \t]*"
    r"(?P<vq>[\"']?)(Bearer|Basic|Token|ApiKey)[ \t]+[A-Za-z0-9._~+/=-]+(?P=vq)"
)
_BEARER_RE = re.compile(r"(?i)\bBearer[ \t]+[A-Za-z0-9._~+/=-]+")
_PEER_TOKEN_RE = re.compile(r"\bphk_([A-Za-z0-9._-]{1,128})\.[A-Za-z0-9._~+/-]{4,}\b")
_URL_CREDS_RE = re.compile(r"(?i)((?:https?|wss?)://)([^/\s@:]+:[^/\s@]+)@")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b")
_SECRET_KV_RE = re.compile(
    r"(?i)(?P<q>[\"']?)\b("
    r"[A-Za-z0-9_]*(?:"
    r"rcon\.password|admin_key|api_key|secret_key|password|passwd|secret|"
    r"token|csrf_token|ph_admin|x-api-key|x-csrf-token|authorization|velocity_secret|"
    r"tunnel_auth_token|tunnel_token|private_key|frps_hook_secret|set-cookie|cookie"
    r"))(?P=q)\s*([=:])\s*(?![\"']?(?:Bearer|Basic|Token|ApiKey)[ \t]+\[REDACTED\])"
    r"(\"[^\"]*\"|'[^']*'|[^\s,;\"']+)"
)
_JAVA_VERSION_DIGITS_RE = re.compile(r"^\d{1,3}$")
_JAVA_VERSION_OUTPUT_RE = re.compile(r'version "(\d+)')
_JAVA_ENV_VARS: frozenset[str] = frozenset(
    {"JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS", "CLASSPATH"}
)
_STRIPPED_ENV_VARS: frozenset[str] = frozenset(
    {"TUNNEL_TOKEN", "RCON_PASSWORD", "FRP_AUTH_TOKEN", "RATHOLE_TOKEN"}
)
_FORBIDDEN_SECRET_CHARS = ("\x00", "\r", "\n")
_STRIPPED_REDIRECT_HEADERS: frozenset[str] = frozenset({"x-api-key", "authorization"})
_REDIRECT_STATUS_CODES: frozenset[int] = frozenset({301, 302, 303, 307, 308})
_POSIX_TYPE_MASK = 0o170000
_POSIX_SYMLINK_TYPE = 0o120000
_ALLOWED_POSIX_TYPES = frozenset({0, stat.S_IFREG, stat.S_IFDIR})
_TRUTHY = frozenset({"1", "true", "yes", "on"})
_FALSY = frozenset({"0", "false", "no", "off"})

_REQ_MAX_SPEC_LENGTH: int = 2048
_REQ_CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u2028\u2029]")
_REQ_PEP263_CODING_RE = re.compile(r"coding[:=]\s*[-\w.]+", re.IGNORECASE)
_REQ_PEP263_CODING_BYTES_RE = re.compile(rb"coding[:=]\s*[-\w.]+", re.IGNORECASE)
_REQ_INLINE_COMMENT_RE = re.compile(r"(?:^|\s+)#.*$")
_REQ_SINGLE_HASH_RE = re.compile(r"^--hash=sha256:[0-9a-fA-F]{64}$")
_REQ_VCS_PREFIX_RE = re.compile(r"(?:^|[\s=;,(])(?:git|hg|svn|bzr)\+", re.IGNORECASE)
_REQ_INLINE_OPTION_RE = re.compile(r"(?:^|\s)-")
_REQ_DISALLOWED_NAME_SUFFIXES: tuple[str, ...] = (
    ".whl",
    ".tar",
    ".tar.gz",
    ".tgz",
    ".tar.bz2",
    ".tbz",
    ".tbz2",
    ".tar.xz",
    ".txz",
    ".tlz",
    ".tar.lz",
    ".tar.lzma",
    ".zip",
    ".egg",
    ".py",
)
_PEP508_IDENT = r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?"
_PEP440_VERSION = (
    r"(?:\d+!)?"
    r"[A-Za-z0-9]+(?:[._-][A-Za-z0-9]+)*"
    r"(?:\.\*)?"
    r"(?:\+[A-Za-z0-9]+(?:[._-][A-Za-z0-9]+)*)?"
)
_PEP508_VERSION_CLAUSE = rf"(?:==|!=|<=|>=|~=|<(?!>)|>)\s*{_PEP440_VERSION}"
_PEP508_VERSION_LIST = rf"{_PEP508_VERSION_CLAUSE}(?:\s*,\s*{_PEP508_VERSION_CLAUSE})*"
_PEP508_SPEC_RE = re.compile(
    rf"^(?P<name>{_PEP508_IDENT})"
    rf"(?:\s*\[\s*{_PEP508_IDENT}(?:\s*,\s*{_PEP508_IDENT})*\s*\])?"
    rf"(?:\s*(?:\(\s*{_PEP508_VERSION_LIST}\s*\)|{_PEP508_VERSION_LIST}))?$"
)
_PEP508_MARKER_VARS: frozenset[str] = frozenset(
    {
        "os_name",
        "sys_platform",
        "platform_machine",
        "platform_python_implementation",
        "platform_release",
        "platform_system",
        "platform_version",
        "python_version",
        "python_full_version",
        "implementation_name",
        "implementation_version",
        "extra",
    }
)
_PEP508_MARKER_TOKEN_RE = re.compile(
    r"\s*(?:"
    r"(?P<lparen>\()"
    r"|(?P<rparen>\))"
    r"|(?P<cmp>===|==|!=|<=|>=|~=|<(?!>)|>|\bnot\s+in\b|\bin\b)"
    r"|(?P<bool>\band\b|\bor\b)"
    r"|(?P<str>'[A-Za-z0-9._*+, -]*'|\"[A-Za-z0-9._*+, -]*\")"
    r"|(?P<var>[a-z_]+)"
    r")"
)
_MAX_MARKER_PAREN_DEPTH: int = 16

_OS_MAP: dict[str, str] = {
    "win32": "windows",
    "windows": "windows",
    "linux": "linux",
    "darwin": "mac",
    "mac": "mac",
    "macos": "mac",
}
_ARCH_MAP: dict[str, str] = {
    "x86_64": "x64",
    "amd64": "x64",
    "x64": "x64",
    "aarch64": "aarch64",
    "arm64": "aarch64",
}

ManifestVerifier = Callable[[bytes, str | None], bool]


class PathTraversalError(ValueError):
    """Raised when a relative path or archive entry escapes its anchor directory."""


class IntegrityError(RuntimeError):
    """Raised when a downloaded payload fails SHA-256 or signature verification."""


class LauncherError(RuntimeError):
    """Raised on unrecoverable standalone launcher failures."""


def sanitize_terminal_text(text: str, *, allow_newlines: bool = False) -> str:
    """Strip ANSI/VT/C1 escape sequences and C0/C1 control characters from untrusted text."""
    if not text:
        return ""
    cleaned = _ANSI_ESCAPE_RE.sub("", text)
    if allow_newlines:
        cleaned = cleaned.replace("\r\n", "\n").replace("\r", "\n")
        return _NON_NEWLINE_CONTROL_RE.sub("", cleaned)
    cleaned = _SINGLE_LINE_WHITESPACE_RE.sub(" ", cleaned)
    return _CONTROL_CHAR_RE.sub("", cleaned)


def redact_log_text(value: str, *, allow_newlines: bool = False) -> str:
    """Strip terminal escape/control chars and redact secrets/credentials from log text."""
    if not value:
        return ""
    cleaned = sanitize_terminal_text(value, allow_newlines=allow_newlines)
    if not allow_newlines:
        cleaned = cleaned.strip()
    cleaned = _AUTH_HEADER_RE.sub(
        lambda m: (
            f"{m.group('q')}{m.group(2)}{m.group('q')}{m.group(3)} "
            f"{m.group('vq')}{m.group(5)} [REDACTED]{m.group('vq')}"
        ),
        cleaned,
    )
    cleaned = _BEARER_RE.sub("Bearer [REDACTED]", cleaned)
    cleaned = _PEER_TOKEN_RE.sub(lambda m: f"phk_{m.group(1)}.[REDACTED]", cleaned)
    cleaned = _URL_CREDS_RE.sub(r"\1[REDACTED]@", cleaned)
    cleaned = _JWT_RE.sub("[REDACTED]", cleaned)
    cleaned = _SECRET_KV_RE.sub(
        lambda m: f"{m.group('q')}{m.group(2)}{m.group('q')}{m.group(3)}[REDACTED]",
        cleaned,
    )
    return cleaned


class SanitizingFormatter(logging.Formatter):
    """Log formatter stripping ANSI/C0/C1 control sequences, flattening newlines & redacting."""

    def formatException(self, ei: Any) -> str:
        return redact_log_text(super().formatException(ei), allow_newlines=False)

    def format(self, record: logging.LogRecord) -> str:
        return redact_log_text(super().format(record), allow_newlines=False)


def _sanitized_subprocess_env(
    *,
    strip_java_opts: bool = False,
    extra: Mapping[str, str] | None = None,
    base_env: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Return a child-process environment stripped of PeerHost secrets and tokens."""
    source = os.environ if base_env is None else base_env
    cleaned: dict[str, str] = {}
    for key, value in source.items():
        upper_key = key.upper()
        if upper_key.startswith("PEERHOST_") or upper_key in _STRIPPED_ENV_VARS:
            continue
        if strip_java_opts and upper_key in _JAVA_ENV_VARS:
            continue
        cleaned[key] = value
    if extra is not None:
        cleaned.update(extra)
    return cleaned


def _validate_api_key(value: str) -> str:
    if not isinstance(value, str):
        raise ValueError("api_key must be a string.")
    if any(ch in value for ch in _FORBIDDEN_SECRET_CHARS):
        raise ValueError("api_key must not contain null bytes or newline characters.")
    return value.strip()


def _decode_ed25519_public_key_bytes(value: str) -> bytes:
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


def _validate_optional_ed25519_public_key(
    value: str | None,
    *,
    name: str = "manifest_public_key",
) -> str | None:
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError(f"{name} must be a hex or base64 Ed25519 public key string.")
    if any(ch in value for ch in _FORBIDDEN_SECRET_CHARS):
        raise ValueError(f"{name} must not contain control characters.")
    normalized = value.strip()
    if not normalized:
        return None
    _decode_ed25519_public_key_bytes(normalized)
    return normalized


@dataclass(frozen=True, slots=True)
class StandaloneConfig:
    """Validated runtime settings for standalone launcher execution."""

    server_url: str
    base_dir: Path
    api_key: str = field(default="", repr=False)
    allow_insecure_http: bool = False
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
            "manifest_public_key",
            _validate_optional_ed25519_public_key(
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
        return self.base_dir / "runtime"

    @property
    def client_dir(self) -> Path:
        return self.base_dir / "client"

    @property
    def client_script(self) -> Path:
        return self.client_dir / "client.py"

    @property
    def requirements_file(self) -> Path:
        return self.client_dir / "requirements.txt"

    @property
    def transfer_timeout_tuple(self) -> tuple[float, float]:
        return (self.connect_timeout, self.transfer_timeout)

    def auth_headers(self) -> dict[str, str]:
        return {API_KEY_HEADER: self.api_key} if self.api_key else {}


def _unlink_quietly(path: Path) -> None:
    with contextlib.suppress(OSError):
        path.unlink(missing_ok=True)


def _rmtree_quietly(path: Path) -> None:
    with contextlib.suppress(OSError):
        if path.is_symlink():
            path.unlink(missing_ok=True)
        elif path.exists():
            shutil.rmtree(path)


def _ensure_private_dir(path: Path) -> None:
    """Create ``path`` if absent, applying ``0o700`` on newly created POSIX directories."""
    existed = path.exists()
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    if not existed and os.name == "posix":
        with contextlib.suppress(OSError):
            os.chmod(path, 0o700)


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


def validate_server_url(url: str, *, allow_insecure_http: bool = False) -> str:
    """Validate and normalize ``server_url`` (HTTPS required except localhost)."""
    if not isinstance(url, str):
        raise ValueError("server_url must be a string.")
    if _CONTROL_CHAR_RE.search(url):
        raise ValueError("server_url must not contain whitespace or control characters.")
    cleaned = url.strip().rstrip("/")
    if not cleaned:
        raise ValueError(
            "server_url is required. Set PEERHOST_SERVER_URL, configure launcher.json, "
            "or pass --server-url."
        )
    if _CONTROL_OR_SPACE_RE.search(cleaned):
        raise ValueError("server_url must not contain whitespace or control characters.")
    if "\\" in cleaned:
        raise ValueError("server_url must not contain backslashes.")
    if "?" in cleaned or "#" in cleaned:
        raise ValueError("server_url must not contain query parameters or fragments.")

    parsed = urllib.parse.urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in ("https", "http"):
        raise ValueError(f"server_url must use https:// (got {parsed.scheme!r}).")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("server_url must not include embedded credentials.")
    if parsed.query or parsed.fragment:
        raise ValueError("server_url must not include a query string or fragment.")
    hostname = parsed.hostname
    if not hostname:
        raise ValueError(f"server_url is missing a hostname: {url!r}.")
    _ = parsed.port
    if scheme == "http" and not allow_insecure_http and hostname.lower() not in LOCALHOST_HOSTS:
        raise ValueError(
            f"Refusing insecure http:// server_url {cleaned!r}. Use https://, localhost, "
            "or explicitly enable allow_insecure_http."
        )
    return cleaned


def validate_java_version(
    value: str | int,
    *,
    allowed: frozenset[str] = ALLOWED_JAVA_VERSIONS,
) -> str:
    """Validate a Java major version strictly against ``allowed`` (prevents URL injection)."""
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        raise ValueError(f"Unsupported Java version: {value!r}.")
    normalized = str(value).strip()
    if _JAVA_VERSION_DIGITS_RE.fullmatch(normalized) is None or normalized not in allowed:
        raise ValueError(
            f"Unsupported Java version {value!r}; allowed: {', '.join(sorted(allowed))}."
        )
    return normalized


def normalize_rel_path(relative_path: str) -> str:
    """Normalize a relative POSIX path while rejecting traversal and NTFS/DOS hazards."""
    if not isinstance(relative_path, str):
        raise PathTraversalError("Relative path must be a string.")
    if not relative_path or not relative_path.strip():
        raise PathTraversalError("Relative path must not be empty.")
    if len(relative_path) > _MAX_RAW_REL_PATH_LENGTH:
        raise PathTraversalError(
            f"Relative path exceeds maximum raw length of {_MAX_RAW_REL_PATH_LENGTH} characters."
        )
    if "\x00" in relative_path:
        raise PathTraversalError("Relative path must not contain null bytes.")
    if _CONTROL_CHAR_RE.search(relative_path):
        raise PathTraversalError("Relative path must not contain control characters.")
    if relative_path.startswith(("/", "\\")):
        raise PathTraversalError("Relative path must not be absolute.")
    if _WINDOWS_DRIVE_RE.match(relative_path):
        raise PathTraversalError("Relative path must not contain a Windows drive prefix.")
    if _NTFS_ILLEGAL_CHARS_RE.search(relative_path):
        raise PathTraversalError("Relative path must not contain illegal path characters.")

    parts: list[str] = []
    for segment in relative_path.replace("\\", "/").split("/"):
        if segment in ("", "."):
            continue
        if segment == "..":
            raise PathTraversalError("Relative path must not contain '..' segments.")
        if segment.endswith((".", " ")):
            raise PathTraversalError("Relative path segments must not end with '.' or space.")
        try:
            segment_bytes = len(segment.encode("utf-8"))
        except UnicodeEncodeError as exc:
            raise PathTraversalError("Relative path must contain valid UTF-8 characters.") from exc
        if segment_bytes > MAX_PATH_SEGMENT_BYTES:
            raise PathTraversalError(
                f"Relative path segment exceeds maximum length of {MAX_PATH_SEGMENT_BYTES} bytes."
            )
        stem = segment.split(".", 1)[0].rstrip(" ").casefold()
        if stem in _WINDOWS_RESERVED_NAMES:
            raise PathTraversalError(
                f"Relative path segment uses reserved Windows device name: {segment!r}."
            )
        parts.append(segment)
        if len(parts) > MAX_REL_PATH_DEPTH:
            raise PathTraversalError(
                f"Relative path exceeds maximum depth of {MAX_REL_PATH_DEPTH} segments."
            )
    if not parts:
        raise PathTraversalError("Relative path must not resolve to base directory.")
    normalized = "/".join(parts)
    if len(normalized) > MAX_REL_PATH_LENGTH:
        raise PathTraversalError(
            f"Relative path exceeds maximum length of {MAX_REL_PATH_LENGTH} characters."
        )
    return normalized


def _is_reparse_link(path: Path) -> bool:
    """Return ``True`` for POSIX/Windows symlinks and Windows NTFS junctions."""
    if path.is_symlink():
        return True
    is_junction = getattr(path, "is_junction", None)
    if callable(is_junction):
        return bool(is_junction())
    if os.name == "nt":
        try:
            st = os.lstat(path)
        except (FileNotFoundError, NotADirectoryError):
            return False
        mount_point_tag = getattr(stat, "IO_REPARSE_TAG_MOUNT_POINT", 0xA0000003)
        return bool(getattr(st, "st_reparse_tag", 0) == mount_point_tag)
    return False


def has_symlink_component(resolved_base: Path, normalized_rel: str) -> bool:
    """Return ``True`` if any path segment under ``resolved_base`` is a symlink or NTFS junction."""
    if not normalized_rel:
        return True
    current = resolved_base
    for segment in normalized_rel.split("/"):
        if segment in ("", ".", ".."):
            return True
        current = current / segment
        try:
            if _is_reparse_link(current):
                return True
        except OSError:
            return True
    return False


def _strip_windows_extended_prefix(raw_target: str) -> str:
    if raw_target.startswith("\\\\?\\UNC\\"):
        return "\\\\" + raw_target[8:]
    if raw_target.startswith("\\\\?\\"):
        return raw_target[4:]
    return raw_target


def _check_no_symlink_loop(
    resolved_base: Path,
    normalized_rel: str,
    relative_path: str,
    *,
    max_hops: int = _MAX_SYMLINK_HOPS,
) -> None:
    current = resolved_base
    remaining = normalized_rel.split("/")
    hops = 0
    while remaining:
        segment = remaining.pop(0)
        if segment in ("", "."):
            continue
        if segment == "..":
            current = current.parent
            continue
        nxt = current / segment
        try:
            is_link = _is_reparse_link(nxt)
        except OSError as exc:
            raise PathTraversalError(f"Cannot safely resolve path: {relative_path!r}") from exc
        if not is_link:
            current = nxt
            continue
        hops += 1
        if hops > max_hops:
            raise PathTraversalError(f"Symlink loop detected in path: {relative_path!r}")
        try:
            raw_target = os.readlink(nxt)
        except OSError as exc:
            raise PathTraversalError(f"Cannot safely resolve path: {relative_path!r}") from exc
        target_path = Path(_strip_windows_extended_prefix(raw_target))
        if target_path.is_absolute():
            current = Path(target_path.anchor)
            remaining = list(target_path.parts[1:]) + remaining
        elif target_path.anchor:
            if target_path.root:
                current = Path(current.drive + target_path.anchor)
                remaining = list(target_path.parts[1:]) + remaining
            else:
                raise PathTraversalError(f"Cannot safely resolve path: {relative_path!r}")
        else:
            remaining = list(target_path.parts) + remaining


def resolve_within(
    base: Path,
    relative_path: str,
    *,
    reject_symlinks: bool = False,
) -> Path:
    """Resolve ``relative_path`` strictly inside ``base`` using ``Path.is_relative_to``."""
    normalized = normalize_rel_path(relative_path)
    try:
        resolved_base = base.resolve()
        candidate = resolved_base.joinpath(*normalized.split("/"))
        has_symlink = has_symlink_component(resolved_base, normalized)
        if reject_symlinks and has_symlink:
            raise PathTraversalError(f"Path contains a symlink component: {relative_path!r}")
        if has_symlink:
            _check_no_symlink_loop(resolved_base, normalized, relative_path)
        resolved_target = candidate.resolve()
    except PathTraversalError:
        raise
    except (OSError, RuntimeError) as exc:
        raise PathTraversalError(f"Cannot safely resolve path: {relative_path!r}") from exc

    if resolved_target == resolved_base or not resolved_target.is_relative_to(resolved_base):
        raise PathTraversalError(f"Path escapes base directory: {relative_path!r}")
    return candidate if reject_symlinks else resolved_target


def sha256_file(path: Path, chunk_size: int = HASH_CHUNK_SIZE) -> str:
    """Stream-compute the lowercase SHA-256 hex digest of ``path``."""
    hasher = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(chunk_size):
            hasher.update(chunk)
    return hasher.hexdigest()


def is_valid_sha256(value: str) -> bool:
    """Return ``True`` if ``value`` is a strict 64-character ASCII hexadecimal SHA-256 digest."""
    if not isinstance(value, str):
        return False
    return _SHA256_ASCII_HEX_RE.fullmatch(value) is not None


def verify_sha256(actual: str, expected: str) -> bool:
    """Constant-time comparison of two 64-character hexadecimal SHA-256 digests."""
    if not is_valid_sha256(actual) or not is_valid_sha256(expected):
        return False
    return hmac.compare_digest(actual.lower(), expected.lower())


def atomic_write_bytes(path: Path, data: bytes) -> None:
    """Write ``data`` atomically via a unique sibling temp file and ``os.replace``."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=path.parent,
            prefix=".ph-",
            suffix=".tmp",
            delete=False,
        ) as handle:
            tmp_path = Path(handle.name)
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
        tmp_path = None
    finally:
        if tmp_path is not None:
            _unlink_quietly(tmp_path)


def _ensure_dir_tracked(
    resolved_dest: Path,
    rel_parts: Sequence[str],
    created_dirs: list[Path],
) -> Path:
    """Create missing directories under ``resolved_dest`` without following symlinks."""
    current = resolved_dest
    for part in rel_parts:
        current = current / part
        try:
            if current.is_symlink():
                raise PathTraversalError(
                    f"Destination path contains a symlink component: {current}"
                )
        except OSError as exc:
            raise PathTraversalError(f"Unable to inspect destination path: {current}") from exc
        if not current.exists():
            current.mkdir()
            created_dirs.append(current)
        elif not current.is_dir():
            raise PathTraversalError(f"Destination parent path is not a directory: {current}")
    return current


def _rollback_extracted(created_files: Sequence[Path], created_dirs: Sequence[Path]) -> None:
    """Delete newly extracted files and empty directories without touching pre-existing entries."""
    for file_path in reversed(created_files):
        _unlink_quietly(file_path)
    for dir_path in reversed(created_dirs):
        with contextlib.suppress(OSError):
            dir_path.rmdir()


def safe_extract_zip(
    zip_path: Path,
    dest_dir: Path,
    *,
    max_total_bytes: int = DEFAULT_MAX_JDK_BYTES,
    max_files: int = DEFAULT_MAX_ARCHIVE_FILES,
) -> list[Path]:
    """Safely extract a ZIP archive with zip-slip, symlink, duplicate, and zip-bomb checks."""
    if (
        isinstance(max_total_bytes, bool)
        or not isinstance(max_total_bytes, int)
        or max_total_bytes < 0
    ):
        raise ValueError("max_total_bytes must be non-negative.")
    if isinstance(max_files, bool) or not isinstance(max_files, int) or max_files < 0:
        raise ValueError("max_files must be non-negative.")

    dest_dir.mkdir(parents=True, exist_ok=True)
    resolved_dest = dest_dir.resolve()
    extracted: list[Path] = []
    created_files: list[Path] = []
    created_dirs: list[Path] = []
    total_bytes = 0

    with zipfile.ZipFile(zip_path, "r") as archive:
        infos = archive.infolist()
        if len(infos) > max_files:
            raise ValueError(f"ZIP exceeds maximum file count ({max_files}).")

        plan: list[tuple[zipfile.ZipInfo, str, Path, int]] = []
        seen_entries: set[str] = set()
        declared_bytes = 0
        for info in infos:
            unix_attr = info.external_attr >> 16
            unix_type = unix_attr & _POSIX_TYPE_MASK
            if unix_type == _POSIX_SYMLINK_TYPE:
                raise PathTraversalError(f"ZIP contains disallowed symlink: {info.filename!r}")
            if unix_type not in _ALLOWED_POSIX_TYPES:
                raise PathTraversalError(f"ZIP contains disallowed special file: {info.filename!r}")
            if info.is_dir() and info.filename in (".", "./"):
                continue

            normalized = normalize_rel_path(info.filename)
            folded = normalized.casefold()
            if folded in seen_entries:
                raise ValueError(f"ZIP contains duplicate entry: {info.filename!r}")
            seen_entries.add(folded)

            if not info.is_dir():
                if info.file_size < 0 or declared_bytes + info.file_size > max_total_bytes:
                    raise ValueError(
                        f"ZIP exceeds maximum decompressed size ({max_total_bytes} bytes)."
                    )
                declared_bytes += info.file_size

            candidate = resolve_within(resolved_dest, normalized, reject_symlinks=True)
            plan.append((info, normalized, candidate, unix_attr))

        try:
            for info, normalized, target_file, unix_attr in plan:
                parts = normalized.split("/")
                if info.is_dir():
                    _ensure_dir_tracked(resolved_dest, parts, created_dirs)
                    continue

                parent_dir = _ensure_dir_tracked(resolved_dest, parts[:-1], created_dirs)
                if has_symlink_component(resolved_dest, normalized):
                    raise PathTraversalError(
                        f"Destination path contains a symlink component: {info.filename!r}"
                    )
                if target_file.is_dir():
                    raise PathTraversalError(
                        f"Destination path is an existing directory: {info.filename!r}"
                    )

                existed_before = target_file.exists()
                tmp_path: Path | None = None
                try:
                    with (
                        archive.open(info, "r") as src,
                        tempfile.NamedTemporaryFile(
                            mode="wb",
                            dir=parent_dir,
                            prefix=".ph-",
                            suffix=".tmp",
                            delete=False,
                        ) as dst,
                    ):
                        tmp_path = Path(dst.name)
                        while chunk := src.read(HASH_CHUNK_SIZE):
                            total_bytes += len(chunk)
                            if total_bytes > max_total_bytes:
                                raise ValueError(
                                    "ZIP exceeds maximum decompressed size "
                                    f"({max_total_bytes} bytes)."
                                )
                            dst.write(chunk)
                    if os.name == "posix" and (unix_attr & stat.S_IXUSR):
                        os.chmod(tmp_path, stat.S_IRUSR | stat.S_IWUSR | stat.S_IXUSR)
                    if has_symlink_component(resolved_dest, normalized):
                        raise PathTraversalError(
                            f"Destination path contains a symlink component: {info.filename!r}"
                        )
                    os.replace(tmp_path, target_file)
                    tmp_path = None
                finally:
                    if tmp_path is not None:
                        _unlink_quietly(tmp_path)

                if not existed_before:
                    created_files.append(target_file)
                extracted.append(target_file)
        except BaseException:
            _rollback_extracted(created_files, created_dirs)
            raise
    return extracted


def _has_symlink_ancestor(path: Path, *, stop_at: Path) -> bool:
    """Return ``True`` if ``path`` or any unresolved ancestor below ``stop_at`` is a symlink."""
    current = path
    while current != stop_at and current != current.parent:
        if current.is_symlink():
            return True
        current = current.parent
    return False


def _resolve_symlink_strictly_within(
    link_path: Path,
    *,
    resolved_dest: Path,
    max_hops: int = 40,
    override_target: str | None = None,
) -> Path:
    """Resolve ``link_path`` hop-by-hop strictly within ``resolved_dest``."""
    prefix = resolved_dest
    pending = list(link_path.relative_to(resolved_dest).parts)
    hops = 0

    while pending:
        part = pending.pop(0)
        if part in ("", "."):
            continue
        if part == "..":
            if prefix == resolved_dest:
                raise PathTraversalError(f"TAR contains escaping symlink chain: {link_path}")
            prefix = prefix.parent
            continue

        next_path = prefix / part
        if override_target is not None and next_path == link_path:
            hops += 1
            if hops > max_hops:
                raise PathTraversalError(f"TAR contains symlink loop: {link_path}")
            raw_target = override_target
        elif next_path.is_symlink():
            hops += 1
            if hops > max_hops:
                raise PathTraversalError(f"TAR contains symlink loop: {link_path}")
            try:
                raw_target = os.readlink(next_path)
            except OSError as exc:
                raise PathTraversalError(f"TAR symlink unreadable: {next_path}") from exc
        else:
            prefix = next_path
            continue

        if (
            not raw_target
            or "\x00" in raw_target
            or raw_target.startswith(("/", "\\"))
            or _WINDOWS_DRIVE_RE.match(raw_target)
        ):
            raise PathTraversalError(
                f"TAR contains unsafe symlink target: {next_path} -> {raw_target!r}"
            )
        pending = raw_target.replace("\\", "/").split("/") + pending

    if prefix == resolved_dest or not prefix.is_relative_to(resolved_dest):
        raise PathTraversalError(f"TAR contains escaping symlink: {link_path}")
    return prefix


def _validate_tree_symlinks_within(root: Path) -> None:
    """Verify every symlink beneath ``root`` resolves strictly inside ``root``."""
    if root.is_symlink():
        raise PathTraversalError(f"Extracted root directory must not be a symlink: {root}")
    resolved_root = root.resolve()
    for dirpath, dirnames, filenames in os.walk(resolved_root, followlinks=False):
        current_dir = Path(dirpath)
        for name in (*dirnames, *filenames):
            entry = current_dir / name
            if entry.is_symlink():
                _resolve_symlink_strictly_within(entry, resolved_dest=resolved_root)


def _cleanup_partial_tar_extraction(created_files: list[Path], created_dirs: list[Path]) -> None:
    for path in reversed(created_files):
        _unlink_quietly(path)
    for directory in reversed(created_dirs):
        with contextlib.suppress(OSError):
            directory.rmdir()


class _BoundedGzipStream:
    """Byte-counting wrapper around ``gzip.GzipFile`` enforcing a hard decompressed ceiling."""

    def __init__(self, raw: gzip.GzipFile, *, max_bytes: int) -> None:
        self._raw = raw
        self._max_bytes = max_bytes
        self._bytes_read = 0

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def tell(self) -> int:
        return int(self._raw.tell())

    def read(self, size: int = -1) -> bytes:
        remaining = self._max_bytes - self._bytes_read
        if remaining < 0:
            raise ValueError(
                "TAR.GZ decompressed stream exceeds maximum allowed size "
                f"({self._max_bytes} bytes)."
            )
        to_read = remaining + 1 if size < 0 else min(size, remaining + 1)
        chunk = self._raw.read(to_read)
        self._bytes_read += len(chunk)
        if self._bytes_read > self._max_bytes:
            raise ValueError(
                "TAR.GZ decompressed stream exceeds maximum allowed size "
                f"({self._max_bytes} bytes)."
            )
        return chunk

    def seek(self, offset: int, whence: int = os.SEEK_SET) -> int:
        current = int(self._raw.tell())
        if whence == os.SEEK_SET:
            target = offset
        elif whence == os.SEEK_CUR:
            target = current + offset
        else:
            raise ValueError("Unsupported seek whence for bounded gzip stream.")
        if target < 0:
            raise ValueError("Negative seek position.")
        if target > self._max_bytes:
            raise ValueError(
                "TAR.GZ decompressed stream exceeds maximum allowed size "
                f"({self._max_bytes} bytes)."
            )
        if target > current:
            delta = target - current
            if self._bytes_read + delta > self._max_bytes:
                raise ValueError(
                    "TAR.GZ decompressed stream exceeds maximum allowed size "
                    f"({self._max_bytes} bytes)."
                )
            self._bytes_read += delta
        return int(self._raw.seek(target, os.SEEK_SET))

    def close(self) -> None:
        self._raw.close()

    def __enter__(self) -> _BoundedGzipStream:
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()


class _StrictTarInfo(tarfile.TarInfo):
    """Hardened ``TarInfo`` rejecting XGLTYPE, GNU sparse, and oversized metadata headers."""

    def _proc_member(self, tarfile_obj: tarfile.TarFile) -> tarfile.TarInfo:
        if self.type == tarfile.XGLTYPE:
            raise ValueError("TAR contains disallowed global PAX header (XGLTYPE).")
        if self.type == tarfile.GNUTYPE_SPARSE:
            raise ValueError("TAR contains disallowed GNU sparse member.")
        if self.type in (
            tarfile.XHDTYPE,
            tarfile.SOLARIS_XHDTYPE,
            tarfile.GNUTYPE_LONGNAME,
            tarfile.GNUTYPE_LONGLINK,
        ) and (self.size < 0 or self.size > _MAX_TAR_EXTENDED_HEADER_BYTES):
            raise ValueError(
                "TAR metadata header exceeds maximum allowed size "
                f"({_MAX_TAR_EXTENDED_HEADER_BYTES} bytes)."
            )
        member: tarfile.TarInfo = super()._proc_member(tarfile_obj)  # type: ignore[misc]
        pax_headers = getattr(member, "pax_headers", None)
        if isinstance(pax_headers, Mapping):
            for key in pax_headers:
                if isinstance(key, str) and key.startswith("GNU.sparse."):
                    raise ValueError(
                        f"TAR contains disallowed GNU sparse PAX header: {key!r}."
                    )
        if getattr(member, "sparse", None) is not None or member.type == tarfile.GNUTYPE_SPARSE:
            raise ValueError("TAR contains disallowed GNU sparse member.")
        return member

    def _proc_pax(self, tarfile_obj: tarfile.TarFile) -> tarfile.TarInfo:
        if self.type == tarfile.XGLTYPE:
            raise ValueError("TAR contains disallowed global PAX header (XGLTYPE).")
        if self.size < 0 or self.size > _MAX_TAR_EXTENDED_HEADER_BYTES:
            raise ValueError(
                "TAR PAX header exceeds maximum allowed size "
                f"({_MAX_TAR_EXTENDED_HEADER_BYTES} bytes)."
            )
        return super()._proc_pax(tarfile_obj)  # type: ignore[misc, no-any-return]

    def _proc_gnusparse_00(self, *args: Any, **kwargs: Any) -> Any:
        raise ValueError("TAR contains disallowed GNU sparse PAX header.")

    def _proc_gnusparse_01(self, *args: Any, **kwargs: Any) -> Any:
        raise ValueError("TAR contains disallowed GNU sparse PAX header.")

    def _proc_gnusparse_10(self, *args: Any, **kwargs: Any) -> Any:
        raise ValueError("TAR contains disallowed GNU sparse PAX header.")

    def _proc_sparse(self, *args: Any, **kwargs: Any) -> Any:
        raise ValueError("TAR contains disallowed GNU sparse member.")


def safe_extract_tar_gz(
    archive_path: Path,
    dest_dir: Path,
    *,
    max_total_bytes: int = DEFAULT_MAX_JDK_BYTES,
    max_files: int = DEFAULT_MAX_ARCHIVE_FILES,
) -> list[Path]:
    """Safely extract a ``.tar.gz`` archive via streaming ``next()`` without ``extractall()``."""
    if (
        isinstance(max_total_bytes, bool)
        or not isinstance(max_total_bytes, int)
        or max_total_bytes < 0
    ):
        raise ValueError("max_total_bytes must be non-negative.")
    if isinstance(max_files, bool) or not isinstance(max_files, int) or max_files < 0:
        raise ValueError("max_files must be non-negative.")

    dest_dir.mkdir(parents=True, exist_ok=True)
    resolved_dest = dest_dir.resolve()
    extracted: list[Path] = []
    created_files: list[Path] = []
    created_dirs: list[Path] = []
    created_symlinks: list[Path] = []
    file_count = 0
    total_bytes = 0

    def _ensure_tar_dir_tracked(directory: Path) -> None:
        missing: list[Path] = []
        cursor = directory
        while cursor != resolved_dest and not cursor.exists():
            if cursor.is_symlink():
                raise PathTraversalError(f"TAR writes through symlink parent: {cursor}")
            missing.append(cursor)
            cursor = cursor.parent
        for new_dir in reversed(missing):
            new_dir.mkdir()
            created_dirs.append(new_dir)

    try:
        with (
            gzip.GzipFile(filename=archive_path, mode="rb") as raw_gz,
            _BoundedGzipStream(
                raw_gz, max_bytes=max_total_bytes + _TAR_METADATA_HEADROOM_BYTES
            ) as bounded_gz,
            tarfile.open(
                fileobj=cast(Any, bounded_gz),
                mode="r:",
                tarinfo=_StrictTarInfo,
            ) as archive,
        ):
            while (member := archive.next()) is not None:
                try:
                    file_count += 1
                    if file_count > max_files:
                        raise ValueError(f"TAR exceeds maximum file count ({max_files}).")

                    raw_name = member.name
                    if raw_name in ("", ".", "./"):
                        continue
                    if member.isdev() or member.ischr() or member.isblk() or member.isfifo():
                        raise PathTraversalError(
                            f"TAR contains disallowed special file: {raw_name!r}"
                        )

                    normalized = normalize_rel_path(raw_name)
                    candidate = resolved_dest.joinpath(*normalized.split("/"))
                    if _has_symlink_ancestor(candidate.parent, stop_at=resolved_dest):
                        raise PathTraversalError(f"TAR writes through symlink parent: {raw_name!r}")

                    if member.isdir():
                        if candidate.is_symlink():
                            raise PathTraversalError(
                                f"TAR directory collides with symlink: {raw_name!r}"
                            )
                        resolve_within(resolved_dest, normalized, reject_symlinks=True)
                        _ensure_tar_dir_tracked(candidate)
                        continue

                    if member.issym():
                        link_name = member.linkname
                        if (
                            not link_name
                            or "\x00" in link_name
                            or link_name.startswith(("/", "\\"))
                            or _WINDOWS_DRIVE_RE.match(link_name)
                        ):
                            raise PathTraversalError(
                                f"TAR contains unsafe link target: {raw_name!r}"
                            )
                        if candidate.is_dir() and not candidate.is_symlink():
                            raise PathTraversalError(
                                f"TAR symlink collides with directory: {raw_name!r}"
                            )
                        _resolve_symlink_strictly_within(
                            candidate,
                            resolved_dest=resolved_dest,
                            override_target=link_name,
                        )
                        _ensure_tar_dir_tracked(candidate.parent)
                        existed_before = candidate.exists() or candidate.is_symlink()
                        if existed_before:
                            candidate.unlink()
                        os.symlink(link_name, candidate)
                        if not existed_before:
                            created_files.append(candidate)
                        extracted.append(candidate)
                        created_symlinks.append(candidate)
                        continue

                    if member.islnk():
                        link_name = member.linkname
                        if (
                            not link_name
                            or "\x00" in link_name
                            or link_name.startswith(("/", "\\"))
                            or _WINDOWS_DRIVE_RE.match(link_name)
                        ):
                            raise PathTraversalError(
                                f"TAR contains unsafe link target: {raw_name!r}"
                            )
                        norm_link = normalize_rel_path(link_name)
                        if has_symlink_component(resolved_dest, norm_link):
                            raise PathTraversalError(
                                f"TAR hardlink targets or traverses symlink: "
                                f"{raw_name!r} -> {link_name!r}"
                            )
                        link_dest = resolve_within(resolved_dest, norm_link, reject_symlinks=True)
                        if not link_dest.is_file() or link_dest.is_symlink():
                            raise PathTraversalError(
                                f"TAR hardlink targets invalid entry: {raw_name!r} -> {link_name!r}"
                            )
                        if candidate.is_dir() and not candidate.is_symlink():
                            raise PathTraversalError(
                                f"TAR hardlink collides with directory: {raw_name!r}"
                            )
                        _ensure_tar_dir_tracked(candidate.parent)
                        existed_before = candidate.exists() or candidate.is_symlink()
                        if existed_before:
                            candidate.unlink()
                        os.link(link_dest, candidate)
                        if not existed_before:
                            created_files.append(candidate)
                        extracted.append(candidate)
                        continue

                    if not member.isreg():
                        raise PathTraversalError(f"TAR contains unsupported member: {raw_name!r}")
                    if candidate.is_dir() and not candidate.is_symlink():
                        raise PathTraversalError(f"TAR file collides with directory: {raw_name!r}")
                    if not candidate.is_symlink():
                        resolve_within(resolved_dest, normalized, reject_symlinks=True)

                    if member.size < 0 or total_bytes + member.size > max_total_bytes:
                        raise ValueError(
                            f"TAR exceeds maximum decompressed size ({max_total_bytes} bytes)."
                        )

                    src = archive.extractfile(member)
                    if src is None:
                        continue
                    _ensure_tar_dir_tracked(candidate.parent)
                    if _has_symlink_ancestor(candidate.parent, stop_at=resolved_dest):
                        raise PathTraversalError(f"TAR writes through symlink parent: {raw_name!r}")
                    existed_before = candidate.exists() or candidate.is_symlink()
                    tmp_path: Path | None = None
                    try:
                        with (
                            src,
                            tempfile.NamedTemporaryFile(
                                mode="wb",
                                dir=candidate.parent,
                                prefix=".ph-",
                                suffix=".tmp",
                                delete=False,
                            ) as dst,
                        ):
                            tmp_path = Path(dst.name)
                            while chunk := src.read(HASH_CHUNK_SIZE):
                                total_bytes += len(chunk)
                                if total_bytes > max_total_bytes:
                                    raise ValueError(
                                        "TAR exceeds maximum decompressed size "
                                        f"({max_total_bytes} bytes)."
                                    )
                                dst.write(chunk)
                        if os.name == "posix" and (member.mode & stat.S_IXUSR):
                            os.chmod(tmp_path, stat.S_IRUSR | stat.S_IWUSR | stat.S_IXUSR)
                        if _has_symlink_ancestor(candidate.parent, stop_at=resolved_dest):
                            raise PathTraversalError(
                                f"TAR writes through symlink parent: {raw_name!r}"
                            )
                        os.replace(tmp_path, candidate)
                        tmp_path = None
                    finally:
                        if tmp_path is not None:
                            _unlink_quietly(tmp_path)
                    if not existed_before:
                        created_files.append(candidate)
                    extracted.append(candidate)
                finally:
                    cached_members = getattr(archive, "members", None)
                    if isinstance(cached_members, list):
                        cached_members.clear()

        for link_path in created_symlinks:
            if link_path.is_symlink():
                _resolve_symlink_strictly_within(link_path, resolved_dest=resolved_dest)
    except BaseException:
        _cleanup_partial_tar_extraction(created_files, created_dirs)
        raise

    return extracted


def _new_hardened_session(requests_mod: Any) -> Any:
    """Create a ``requests.Session`` with ``trust_env=False`` and ``Accept-Encoding: identity``."""
    session = requests_mod.Session()
    session.trust_env = False
    headers = getattr(session, "headers", None)
    if isinstance(headers, MutableMapping):
        headers["Accept-Encoding"] = "identity"
    return session


def _host_matches_allowlist(hostname: str, allowed_hosts: frozenset[str]) -> bool:
    """Return ``True`` when ``hostname`` matches an entry in ``allowed_hosts`` (exact or suffix)."""
    folded = hostname.strip().rstrip(".").lower()
    if not folded:
        return False
    for raw_entry in allowed_hosts:
        cleaned = raw_entry.strip().rstrip(".").lower()
        if not cleaned:
            continue
        if cleaned.startswith("."):
            suffix = cleaned.lstrip(".")
            if not suffix:
                continue
            if folded.endswith(f".{suffix}") and len(folded) > len(suffix) + 1:
                return True
        elif folded == cleaned or folded.endswith(f".{cleaned}"):
            return True
    return False


def _lookup_header_ci(headers: Mapping[str, str], name: str) -> str | None:
    target = name.lower()
    for key, value in headers.items():
        if key.lower() == target:
            return value
    return None


def _parse_content_length(headers: Mapping[str, str]) -> int | None:
    raw = _lookup_header_ci(headers, "content-length")
    if raw is None:
        return None
    try:
        parsed = int(raw.strip())
    except (ValueError, AttributeError):
        return None
    return parsed if parsed >= 0 else None


def _close_quietly(response: Any) -> None:
    close_fn = getattr(response, "close", None)
    if callable(close_fn):
        with contextlib.suppress(Exception):
            close_fn()


def _strip_auth_headers(headers: Mapping[str, str] | None) -> dict[str, str] | None:
    if headers is None:
        return None
    return {
        key: value
        for key, value in headers.items()
        if key.lower() not in _STRIPPED_REDIRECT_HEADERS
    }


def _require_https_url(
    url: str,
    *,
    label: str = "download URL",
    allowed_hosts: frozenset[str] | None = None,
) -> str:
    if not isinstance(url, str) or not url or _CONTROL_OR_SPACE_RE.search(url) or "\\" in url:
        raise LauncherError(f"Refusing non-HTTPS {label}: {url!r}.")
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        raise LauncherError(f"Refusing non-HTTPS {label}: {url!r}.")
    if parsed.username is not None or parsed.password is not None:
        raise LauncherError(f"Refusing {label} with embedded credentials: {url!r}.")
    try:
        _ = parsed.port
    except ValueError as exc:
        raise LauncherError(f"Refusing {label} with invalid port: {url!r}.") from exc
    if allowed_hosts is not None and not _host_matches_allowlist(parsed.hostname, allowed_hosts):
        raise LauncherError(
            f"Refusing {label} with disallowed host {parsed.hostname!r}: {url!r}."
        )
    return url


def _get_no_redirects(
    session: Any,
    url: str,
    *,
    headers: Mapping[str, str] | None = None,
    stream: bool = False,
    timeout: float | tuple[float, float] | None = None,
) -> Any:
    """Perform a Coordinator GET with ``allow_redirects=False`` and reject HTTP 3xx explicitly."""
    response = session.get(
        url,
        headers=headers,
        stream=stream,
        timeout=timeout,
        allow_redirects=False,
    )
    status = getattr(response, "status_code", None)
    if isinstance(status, int) and 300 <= status < 400:
        _close_quietly(response)
        raise LauncherError(
            f"Unexpected HTTP {status} redirect from {url}; redirects are disabled."
        )
    return response


def _get_https_with_redirects(
    session: Any,
    url: str,
    *,
    params: Mapping[str, str] | None = None,
    headers: Mapping[str, str] | None = None,
    stream: bool = False,
    timeout: float | tuple[float, float] | None = None,
    max_redirects: int = DEFAULT_MAX_REDIRECTS,
    label: str = "download URL",
    allowed_hosts: frozenset[str] | None = None,
) -> Any:
    """Perform an HTTPS-only GET with bounded manual redirects and auth-header stripping."""
    current_url = _require_https_url(url, label=label, allowed_hosts=allowed_hosts)
    current_params = params
    safe_headers = _strip_auth_headers(headers)

    for hop in range(max_redirects + 1):
        safe_headers = _strip_auth_headers(safe_headers)
        response = session.get(
            current_url,
            params=current_params,
            headers=safe_headers,
            stream=stream,
            timeout=timeout,
            allow_redirects=False,
        )
        status = getattr(response, "status_code", None)
        if isinstance(status, int) and 300 <= status < 400:
            resp_headers = getattr(response, "headers", {}) or {}
            location = _lookup_header_ci(resp_headers, "location")
            _close_quietly(response)
            if hop >= max_redirects:
                raise LauncherError(
                    f"Too many redirects (exceeded {max_redirects}) while fetching {url!r}."
                )
            if status not in _REDIRECT_STATUS_CODES or not isinstance(location, str):
                raise LauncherError(
                    f"Unsupported HTTP {status} redirect without Location for {current_url!r}."
                )
            if _CONTROL_CHAR_RE.search(location) or not location.strip():
                raise LauncherError(f"Invalid redirect Location header for {current_url!r}.")
            next_url = urllib.parse.urljoin(current_url, location.strip())
            current_url = _require_https_url(
                next_url,
                label="redirect target URL",
                allowed_hosts=allowed_hosts,
            )
            current_params = None
            continue
        return response

    raise LauncherError(f"Too many redirects (exceeded {max_redirects}) while fetching {url!r}.")


def _read_response_bytes_bounded(
    response: Any,
    *,
    max_bytes: int,
    label: str,
) -> bytes:
    """Stream-read an HTTP response body while enforcing a hard byte cap."""
    resp_headers = getattr(response, "headers", {}) or {}
    declared_len = _parse_content_length(resp_headers)
    if declared_len is not None and declared_len > max_bytes:
        raise LauncherError(f"{label} exceeds maximum allowed size ({max_bytes} bytes).")

    buf = bytearray()
    for chunk in response.iter_content(chunk_size=HASH_CHUNK_SIZE):
        if not chunk:
            continue
        if len(buf) + len(chunk) > max_bytes:
            raise LauncherError(f"{label} exceeds maximum allowed size ({max_bytes} bytes).")
        buf.extend(chunk)
    return bytes(buf)


def _ensure_dir_no_symlinks(resolved_base: Path, rel_parts: Sequence[str]) -> Path:
    """Create missing directories under ``resolved_base`` without traversing symlinks."""
    current = resolved_base
    for part in rel_parts:
        current = current / part
        try:
            if current.is_symlink():
                raise PathTraversalError(f"Client path contains a symlink component: {current}")
        except OSError as exc:
            raise PathTraversalError(f"Unable to inspect client path: {current}") from exc
        if not current.exists():
            current.mkdir()
        elif not current.is_dir():
            raise PathTraversalError(f"Client parent path is not a directory: {current}")
    return current


def _is_valid_pep508_marker(marker: str) -> bool:
    """Validate a PEP 508 environment marker expression in linear time."""
    pos = 0
    length = len(marker)
    depth = 0
    state = "expect_expr"

    while pos < length:
        if marker[pos:].isspace():
            break
        match = _PEP508_MARKER_TOKEN_RE.match(marker, pos)
        if match is None:
            return False
        pos = match.end()
        kind = match.lastgroup
        if kind == "lparen":
            if state != "expect_expr" or depth >= _MAX_MARKER_PAREN_DEPTH:
                return False
            depth += 1
        elif kind == "rparen":
            if state != "expect_bool_or_end" or depth <= 0:
                return False
            depth -= 1
        elif kind in ("str", "var"):
            if kind == "var" and match.group("var") not in _PEP508_MARKER_VARS:
                return False
            if state == "expect_expr":
                state = "expect_cmp"
            elif state == "expect_rhs":
                state = "expect_bool_or_end"
            else:
                return False
        elif kind == "cmp":
            if state != "expect_cmp":
                return False
            state = "expect_rhs"
        elif kind == "bool":
            if state != "expect_bool_or_end":
                return False
            state = "expect_expr"
        else:
            return False

    return state == "expect_bool_or_end" and depth == 0


def validate_requirements_file(
    req_file: Path,
    *,
    max_bytes: int | None = None,
    require_hashes: bool = False,
) -> bool:
    """Validate every logical line of ``req_file`` before invoking ``pip install -r``.

    Returns ``True`` when every requirement entry carries ``--hash=sha256:...``
    (caller must append ``--require-hashes``), and ``False`` when all entries are
    unhashed. Rejects mixed hashed/unhashed files, PEP-263 encoding declarations
    on lines 1-2, pip options, URLs/schemes, direct references (``@``), VCS
    prefixes, path separators, and archive names. When ``require_hashes=True``,
    fails closed if any entry omits ``--hash=sha256:...``.
    """
    limit = DEFAULT_MAX_REQUIREMENTS_BYTES if max_bytes is None else max_bytes
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 0:
        raise ValueError("max_bytes must be non-negative.")
    if req_file.is_symlink():
        raise LauncherError(f"Refusing symlinked requirements file: {req_file}")

    try:
        with req_file.open("rb") as handle:
            raw_bytes = handle.read(limit + 1)
    except OSError as exc:
        raise LauncherError(f"Unable to read requirements file {req_file}: {exc}") from exc

    if len(raw_bytes) > limit:
        raise LauncherError(
            f"Requirements file {req_file} exceeds maximum allowed size ({limit} bytes)."
        )

    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise LauncherError(f"Requirements file {req_file} is not valid UTF-8.") from exc

    if text.startswith("\ufeff"):
        text = text[1:]
    normalized_text = text.replace("\r\n", "\n")
    if _REQ_CONTROL_CHAR_RE.search(normalized_text):
        raise LauncherError(
            f"Requirements file {req_file} contains disallowed control characters."
        )

    for raw_header_line in raw_bytes.split(b"\n")[:2]:
        if raw_header_line.lstrip().startswith(b"#") and _REQ_PEP263_CODING_BYTES_RE.search(
            raw_header_line
        ):
            raise LauncherError(
                f"Requirements file {req_file} contains disallowed PEP-263 encoding declaration."
            )

    logical_lines: list[tuple[int, str]] = []
    physical_lines = (
        normalized_text[:-1].split("\n")
        if normalized_text.endswith("\n")
        else normalized_text.split("\n")
    )
    for raw_line in physical_lines[:2]:
        if raw_line.lstrip().startswith("#") and _REQ_PEP263_CODING_RE.search(raw_line):
            raise LauncherError(
                f"Requirements file {req_file} contains disallowed PEP-263 encoding declaration."
            )
    buf = ""
    continuing = False
    start_lineno = 1
    for lineno, raw_line in enumerate(physical_lines, start=1):
        if not continuing:
            start_lineno = lineno
        if raw_line.endswith("\\"):
            prefix_line = raw_line[:-1]
            if (not continuing and prefix_line.lstrip().startswith("#")) or (
                _REQ_INLINE_COMMENT_RE.search(prefix_line) is not None
            ):
                raise LauncherError(
                    f"Disallowed line continuation inside comment at requirements line {lineno}."
                )
            buf += prefix_line
            continuing = True
            continue
        buf += raw_line
        logical_lines.append((start_lineno, buf))
        buf = ""
        continuing = False

    if continuing:
        raise LauncherError(
            f"Dangling backslash continuation at end of requirements file (line {start_lineno})."
        )

    hashed_count = 0
    unhashed_count = 0
    for lineno, logical in logical_lines:
        cleaned = _REQ_INLINE_COMMENT_RE.sub("", logical).strip()
        if not cleaned:
            continue
        if cleaned.startswith("-"):
            raise LauncherError(
                f"Disallowed pip option on requirements line {lineno}: {cleaned!r}"
            )
        if "://" in cleaned:
            raise LauncherError(
                f"Disallowed URL reference on requirements line {lineno}: {cleaned!r}"
            )
        if "@" in cleaned:
            raise LauncherError(
                f"Disallowed direct reference on requirements line {lineno}: {cleaned!r}"
            )
        if _REQ_VCS_PREFIX_RE.search(cleaned):
            raise LauncherError(
                f"Disallowed VCS prefix on requirements line {lineno}: {cleaned!r}"
            )
        if "/" in cleaned or "\\" in cleaned:
            raise LauncherError(
                f"Disallowed path separator on requirements line {lineno}: {cleaned!r}"
            )

        hash_count = 0
        req_part = cleaned
        while True:
            tail_split = req_part.rsplit(None, 1)
            if len(tail_split) == 2 and _REQ_SINGLE_HASH_RE.fullmatch(tail_split[1]) is not None:
                hash_count += 1
                req_part = tail_split[0]
                continue
            break

        if len(req_part) > _REQ_MAX_SPEC_LENGTH:
            raise LauncherError(f"Requirements line {lineno} exceeds maximum specifier length.")
        if ":" in req_part or _REQ_INLINE_OPTION_RE.search(req_part):
            raise LauncherError(
                f"Disallowed inline option or scheme on requirements line {lineno}: {cleaned!r}"
            )

        spec_part, sep, marker_part = req_part.partition(";")
        spec_clean = spec_part.strip()
        spec_match = _PEP508_SPEC_RE.fullmatch(spec_clean)
        if spec_match is None:
            raise LauncherError(
                f"Invalid PEP 508 requirement on requirements line {lineno}: {cleaned!r}"
            )
        dist_name = spec_match.group("name")
        if ".." in dist_name or dist_name.casefold().endswith(_REQ_DISALLOWED_NAME_SUFFIXES):
            raise LauncherError(
                f"Disallowed distribution name on requirements line {lineno}: {dist_name!r}"
            )

        if sep == ";":
            marker_clean = marker_part.strip()
            if not marker_clean or ";" in marker_clean or not _is_valid_pep508_marker(marker_clean):
                raise LauncherError(
                    f"Invalid environment marker on requirements line {lineno}: {cleaned!r}"
                )

        if hash_count > 0:
            hashed_count += 1
        else:
            unhashed_count += 1

    if hashed_count > 0 and unhashed_count > 0:
        raise LauncherError(
            "Requirements file mixes hashed and unhashed entries; "
            "either hash every entry with --hash=sha256:... or omit hashes on all entries."
        )
    if unhashed_count > 0:
        if require_hashes:
            raise LauncherError(
                f"Requirements file {req_file} contains unhashed entries, but require_pip_hashes "
                "is enabled; every package must carry --hash=sha256:..."
            )
        logger.warning(
            "SECURITY WARNING: Installing unhashed pip requirements from %s. "
            "Pin --hash=sha256:... entries and set require_pip_hashes=true for supply-chain "
            "integrity.",
            req_file,
        )

    return hashed_count > 0


def is_allowed_client_dist_path(rel_path: str) -> bool:
    """Return ``True`` iff ``rel_path`` passes client distribution policy and path allowlist."""
    try:
        normalized = normalize_rel_path(rel_path)
    except PathTraversalError:
        return False

    folded = normalized.casefold()
    parts = folded.split("/")
    for segment in parts:
        for dir_pat in _DIST_EXCLUDED_DIRS:
            if fnmatch.fnmatchcase(segment, dir_pat.casefold()):
                return False

    filename = parts[-1]
    for file_pat in _DIST_EXCLUDED_FILES:
        if fnmatch.fnmatchcase(filename, file_pat.casefold()):
            return False

    for glob_pat in _DIST_EXCLUDED_GLOBS:
        folded_pat = glob_pat.casefold()
        if fnmatch.fnmatchcase(folded, folded_pat) or fnmatch.fnmatchcase(filename, folded_pat):
            return False

    if folded in _ALLOWED_CLIENT_DIST_ROOT_FILES:
        return True
    return any(folded.startswith(prefix) for prefix in _ALLOWED_CLIENT_DIST_PREFIXES)


def _decode_ed25519_signature(signature: str) -> bytes | None:
    cleaned = signature.strip()
    if not cleaned:
        return None
    if cleaned.lower().startswith("ed25519:"):
        cleaned = cleaned[8:].strip()
    if not cleaned:
        return None
    if len(cleaned) == 128:
        try:
            raw_hex = bytes.fromhex(cleaned)
        except ValueError:
            raw_hex = b""
        if len(raw_hex) == 64:
            return raw_hex
    padded = cleaned + "=" * (-len(cleaned) % 4)
    try:
        raw_std = base64.b64decode(padded.encode("ascii"), validate=True)
    except (ValueError, UnicodeEncodeError):
        raw_std = b""
    if len(raw_std) == 64:
        return raw_std
    if _URLSAFE_B64_RE.fullmatch(padded) is not None:
        try:
            raw_url = base64.urlsafe_b64decode(padded.encode("ascii"))
        except (ValueError, UnicodeEncodeError):
            raw_url = b""
        if len(raw_url) == 64:
            return raw_url
    return None


def build_ed25519_manifest_verifier(public_key: str) -> ManifestVerifier:
    """Build a :data:`ManifestVerifier` validating Ed25519 signatures over raw manifest bytes."""
    raw_pub = _decode_ed25519_public_key_bytes(public_key)
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError as exc:
        raise IntegrityError(
            "Ed25519 manifest verification requires the 'cryptography' package."
        ) from exc

    key_obj = Ed25519PublicKey.from_public_bytes(raw_pub)

    def _verify(payload: bytes, signature: str | None) -> bool:
        if not isinstance(signature, str) or not signature.strip():
            return False
        sig_bytes = _decode_ed25519_signature(signature)
        if sig_bytes is None:
            return False
        try:
            key_obj.verify(sig_bytes, payload)
        except InvalidSignature:
            return False
        return True

    return _verify


def ensure_requests(*, runner: Callable[..., Any] | None = None) -> None:
    """Install ``requests`` on demand (called strictly inside :func:`main`, never at import)."""
    if importlib.util.find_spec("requests") is not None:
        return
    if getattr(sys, "frozen", False):
        raise LauncherError("requests library is missing from the frozen bundle.")
    logger.info("Installing required library: requests...")
    run_fn = subprocess.run if runner is None else runner
    run_fn(
        [
            sys.executable,
            "-m",
            "pip",
            "install",
            "--only-binary=:all:",
            "--disable-pip-version-check",
            "requests>=2.32,<3",
        ],
        env=_sanitized_subprocess_env(),
        timeout=300,
        check=True,
    )


def _import_requests() -> Any:
    import requests

    return requests


def detect_adoptium_platform(
    *,
    system: str | None = None,
    machine: str | None = None,
) -> tuple[str, str]:
    """Map host OS and architecture to Adoptium v3 identifiers."""
    raw_os = (sys.platform if system is None else system).strip().lower()
    raw_arch = (platform.machine() if machine is None else machine).strip().lower()
    os_name = _OS_MAP.get(raw_os)
    arch = _ARCH_MAP.get(raw_arch)
    if os_name is None:
        raise LauncherError(f"Unsupported OS for Adoptium JDK: {raw_os!r}.")
    if arch is None:
        raise LauncherError(f"Unsupported CPU architecture for Adoptium JDK: {raw_arch!r}.")
    return os_name, arch


def check_system_java(
    required_version: str | int,
    *,
    which: Callable[[str], str | None] = shutil.which,
    runner: Callable[..., subprocess.CompletedProcess[str]] | None = None,
) -> bool:
    """Return ``True`` when system ``java`` matches ``required_version``."""
    validated = validate_java_version(required_version)
    java_path = which("java")
    if not java_path:
        return False
    run_fn = subprocess.run if runner is None else runner
    try:
        result = run_fn(
            [java_path, "-version"],
            capture_output=True,
            text=True,
            env=_sanitized_subprocess_env(strip_java_opts=True),
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    output = result.stderr or result.stdout or ""
    match = _JAVA_VERSION_OUTPUT_RE.search(output)
    return bool(match and match.group(1) == validated)


def _locate_extracted_jdk_root(extract_dir: Path, *, java_bin_name: str) -> Path:
    entries: list[Path] = []
    for entry in sorted(extract_dir.iterdir()):
        if entry.is_symlink():
            raise PathTraversalError(
                f"Extracted JDK archive contains disallowed top-level symlink: {entry.name!r}."
            )
        if entry.is_dir():
            entries.append(entry)
    if not entries:
        raise LauncherError("Extracted JDK archive contains no top-level directory.")
    root = entries[0]
    contents_dir = root / "Contents"
    if contents_dir.is_symlink():
        raise PathTraversalError("Extracted JDK Contents directory must not be a symlink.")
    macos_home = contents_dir / "Home"
    if macos_home.is_symlink():
        raise PathTraversalError("Extracted JDK Contents/Home directory must not be a symlink.")
    macos_bin = macos_home / "bin"
    if macos_bin.is_symlink():
        raise PathTraversalError("Extracted JDK Contents/Home/bin directory must not be a symlink.")
    if macos_home.is_dir() and (macos_bin / java_bin_name).is_file():
        return macos_home
    root_bin = root / "bin"
    if root_bin.is_symlink():
        raise PathTraversalError("Extracted JDK bin directory must not be a symlink.")
    if (root_bin / java_bin_name).is_file():
        return root
    return root


def setup_java(
    runtime_dir: Path,
    java_version: str | int = "21",
    *,
    session: Any | None = None,
    os_name: str | None = None,
    arch: str | None = None,
    system_java_checker: Callable[[str], bool] | None = None,
    max_metadata_bytes: int | None = None,
) -> Path:
    """Provision a verified Java runtime matching ``java_version`` (allowlist: 17, 21, 25)."""
    validated = validate_java_version(java_version)
    meta_limit = (
        DEFAULT_MAX_METADATA_JSON_BYTES if max_metadata_bytes is None else max_metadata_bytes
    )
    if isinstance(meta_limit, bool) or not isinstance(meta_limit, int) or meta_limit < 0:
        raise ValueError("max_metadata_bytes must be non-negative.")

    resolved_runtime = runtime_dir.resolve()
    use_system_marker = resolved_runtime / ".use_system_java"
    java_dir = resolved_runtime / "java"
    version_file = java_dir / ".version"

    checker = check_system_java if system_java_checker is None else system_java_checker
    if checker(validated):
        _ensure_private_dir(resolved_runtime)
        if use_system_marker.is_symlink():
            raise PathTraversalError(
                f"Refusing to write symlinked Java marker: {use_system_marker}"
            )
        atomic_write_bytes(use_system_marker, validated.encode("utf-8"))
        found = shutil.which("java")
        return Path(found) if found else Path("java.exe" if sys.platform == "win32" else "java")

    _unlink_quietly(use_system_marker)

    detected_os, detected_arch = detect_adoptium_platform()
    target_os = detected_os if os_name is None else _OS_MAP.get(os_name.strip().lower(), "")
    target_arch = detected_arch if arch is None else _ARCH_MAP.get(arch.strip().lower(), "")
    if not target_os or not target_arch:
        raise LauncherError(f"Unsupported Adoptium target: {os_name!r}/{arch!r}.")

    java_bin_name = "java.exe" if target_os == "windows" else "java"
    java_exe = java_dir / "bin" / java_bin_name
    if java_dir.is_symlink():
        raise PathTraversalError(f"Java runtime directory must not be a symlink: {java_dir}")
    if (
        not (java_dir / "bin").is_symlink()
        and not version_file.is_symlink()
        and java_exe.is_file()
        and version_file.is_file()
        and version_file.read_text(encoding="utf-8").strip() == validated
    ):
        return java_exe

    requests_mod = _import_requests()
    active_session = _new_hardened_session(requests_mod) if session is None else session
    owns_session = session is None
    tmp_archive: Path | None = None
    tmp_extract: Path | None = None
    backup_parent: Path | None = None

    try:
        meta_url = ADOPTIUM_ASSETS_URL_TEMPLATE.format(version=validated)
        with _get_https_with_redirects(
            active_session,
            meta_url,
            params={
                "architecture": target_arch,
                "image_type": "jdk",
                "os": target_os,
                "vendor": "eclipse",
            },
            stream=True,
            timeout=DEFAULT_REQUEST_TIMEOUT,
            label="Adoptium metadata URL",
            allowed_hosts=ALLOWED_ADOPTIUM_METADATA_HOSTS,
        ) as meta_resp:
            meta_resp.raise_for_status()
            meta_bytes = _read_response_bytes_bounded(
                meta_resp,
                max_bytes=meta_limit,
                label="Adoptium metadata response",
            )
        try:
            payload = json.loads(meta_bytes.decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise LauncherError(
                f"Malformed JSON from Adoptium metadata endpoint for Java {validated}."
            ) from exc
        if not isinstance(payload, list) or not payload:
            raise LauncherError(
                f"No Adoptium JDK {validated} build found for {target_os}/{target_arch}."
            )
        first = payload[0]
        binary = first.get("binary") if isinstance(first, dict) else None
        package = binary.get("package") if isinstance(binary, dict) else None
        if not isinstance(package, dict):
            raise LauncherError("Adoptium asset metadata is missing binary.package fields.")

        download_url = package.get("link")
        expected_sha = package.get("checksum")
        raw_name = package.get("name")
        filename = (
            Path(raw_name).name
            if isinstance(raw_name, str) and raw_name.strip()
            else f"jdk-{validated}.zip"
        )
        if not isinstance(download_url, str) or not download_url.strip():
            raise LauncherError(f"Refusing non-HTTPS Adoptium download URL: {download_url!r}.")
        _require_https_url(
            download_url,
            label="Adoptium download URL",
            allowed_hosts=ALLOWED_ADOPTIUM_DOWNLOAD_HOSTS,
        )
        if not isinstance(expected_sha, str) or not is_valid_sha256(expected_sha):
            raise IntegrityError("Adoptium metadata missing valid 64-hex SHA-256 checksum.")

        _ensure_private_dir(resolved_runtime)
        suffix = (
            ".tar.gz" if filename.lower().endswith(".tar.gz") else (Path(filename).suffix or ".zip")
        )
        fd, raw_archive = tempfile.mkstemp(
            dir=resolved_runtime, prefix=f".jdk-{validated}-", suffix=suffix
        )
        os.close(fd)
        tmp_archive = Path(raw_archive)

        hasher = hashlib.sha256()
        downloaded = 0
        with _get_https_with_redirects(
            active_session,
            download_url,
            stream=True,
            timeout=(10.0, 600.0),
            label="Adoptium download URL",
            allowed_hosts=ALLOWED_ADOPTIUM_DOWNLOAD_HOSTS,
        ) as resp:
            resp.raise_for_status()
            declared_len = _parse_content_length(getattr(resp, "headers", {}) or {})
            if declared_len is not None and declared_len > DEFAULT_MAX_DOWNLOAD_BYTES:
                raise LauncherError("Adoptium archive exceeded maximum allowed download size.")
            with tmp_archive.open("wb") as handle:
                for chunk in resp.iter_content(chunk_size=HASH_CHUNK_SIZE):
                    if not chunk:
                        continue
                    downloaded += len(chunk)
                    if downloaded > DEFAULT_MAX_DOWNLOAD_BYTES:
                        raise LauncherError(
                            "Adoptium archive exceeded maximum allowed download size."
                        )
                    hasher.update(chunk)
                    handle.write(chunk)
                handle.flush()
                os.fsync(handle.fileno())

        actual_sha = hasher.hexdigest()
        if not verify_sha256(actual_sha, expected_sha):
            raise IntegrityError(
                f"Adoptium JDK SHA-256 mismatch: expected {expected_sha.lower()}, got {actual_sha}."
            )

        tmp_extract = Path(tempfile.mkdtemp(dir=resolved_runtime, prefix=f".jdk-{validated}-ext-"))
        if filename.lower().endswith(".zip"):
            safe_extract_zip(tmp_archive, tmp_extract, max_total_bytes=DEFAULT_MAX_JDK_BYTES)
        elif filename.lower().endswith((".tar.gz", ".tgz")):
            safe_extract_tar_gz(tmp_archive, tmp_extract, max_total_bytes=DEFAULT_MAX_JDK_BYTES)
        else:
            raise LauncherError(f"Unsupported Adoptium archive format: {filename!r}.")

        extracted_root = _locate_extracted_jdk_root(tmp_extract, java_bin_name=java_bin_name)
        _validate_tree_symlinks_within(extracted_root)

        if java_dir.is_symlink():
            raise PathTraversalError(f"Refusing to replace symlinked Java directory: {java_dir}")
        backup_dir: Path | None = None
        if java_dir.exists():
            if not java_dir.is_dir():
                raise PathTraversalError(
                    f"Refusing to replace non-directory Java path: {java_dir}"
                )
            backup_parent = Path(tempfile.mkdtemp(dir=resolved_runtime, prefix=".jdk-old-"))
            backup_dir = backup_parent / "java"
            shutil.move(str(java_dir), str(backup_dir))

        try:
            shutil.move(str(extracted_root), str(java_dir))
            if java_dir.is_symlink():
                raise PathTraversalError(
                    f"Installed Java directory must not be a symlink: {java_dir}"
                )
            _validate_tree_symlinks_within(java_dir)
            if version_file.is_symlink():
                raise PathTraversalError(
                    f"Refusing to write symlinked Java version file: {version_file}"
                )
            atomic_write_bytes(version_file, validated.encode("utf-8"))
        except BaseException:
            _rmtree_quietly(java_dir)
            if backup_dir is not None and backup_dir.exists() and not java_dir.exists():
                with contextlib.suppress(OSError):
                    shutil.move(str(backup_dir), str(java_dir))
            raise

        return java_exe
    finally:
        if tmp_archive is not None:
            _unlink_quietly(tmp_archive)
        if tmp_extract is not None:
            _rmtree_quietly(tmp_extract)
        if backup_parent is not None:
            _rmtree_quietly(backup_parent)
        if owns_session and hasattr(active_session, "close"):
            active_session.close()


def _fetch_world_java_version(
    config: StandaloneConfig,
    session: Any,
    *,
    max_bytes: int | None = None,
) -> str:
    """Fetch and strictly validate ``java_version`` from ``GET /world/config``."""
    limit = DEFAULT_MAX_CONFIG_JSON_BYTES if max_bytes is None else max_bytes
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 0:
        raise ValueError("max_bytes must be non-negative.")

    url = f"{config.server_url}/world/config"
    with _get_no_redirects(
        session,
        url,
        headers=config.auth_headers(),
        stream=True,
        timeout=config.request_timeout,
    ) as cfg_resp:
        cfg_resp.raise_for_status()
        raw_bytes = _read_response_bytes_bounded(
            cfg_resp,
            max_bytes=limit,
            label="/world/config response",
        )
    try:
        cfg_payload = json.loads(raw_bytes.decode("utf-8"))
    except (json.JSONDecodeError, UnicodeDecodeError) as exc:
        raise LauncherError("Server returned invalid JSON for /world/config.") from exc

    if not isinstance(cfg_payload, dict):
        raise LauncherError("Server /world/config response must be a JSON object.")

    raw_java = cfg_payload.get("java_version", "21")
    return validate_java_version(raw_java)


def check_for_updates(
    config: StandaloneConfig,
    *,
    session: Any | None = None,
    manifest_verifier: ManifestVerifier | None = None,
    check_only: bool = False,
    sleep: Callable[[float], None] = time.sleep,
    max_manifest_bytes: int | None = None,
    max_manifest_entries: int | None = None,
    max_file_bytes: int | None = None,
) -> tuple[bool, bool]:
    """Sync client files against ``GET /client/manifest``.

    Returns ``(updates_applied, requirements_updated)``. Raises
    :class:`PathTraversalError` on escaping paths or in-tree symlinks and
    :class:`IntegrityError` on SHA-256, size, or signature mismatch BEFORE calling
    ``os.replace``.
    """
    manifest_limit = (
        DEFAULT_MAX_MANIFEST_BYTES if max_manifest_bytes is None else max_manifest_bytes
    )
    entry_limit = (
        DEFAULT_MAX_MANIFEST_ENTRIES if max_manifest_entries is None else max_manifest_entries
    )
    file_limit = DEFAULT_MAX_CLIENT_FILE_BYTES if max_file_bytes is None else max_file_bytes
    if (
        isinstance(manifest_limit, bool)
        or not isinstance(manifest_limit, int)
        or manifest_limit < 0
    ):
        raise ValueError("max_manifest_bytes must be non-negative.")
    if isinstance(entry_limit, bool) or not isinstance(entry_limit, int) or entry_limit < 0:
        raise ValueError("max_manifest_entries must be non-negative.")
    if isinstance(file_limit, bool) or not isinstance(file_limit, int) or file_limit < 0:
        raise ValueError("max_file_bytes must be non-negative.")

    requests_mod = _import_requests()
    active_session = _new_hardened_session(requests_mod) if session is None else session
    owns_session = session is None

    active_verifier: ManifestVerifier | None = manifest_verifier
    if active_verifier is None:
        if config.manifest_public_key is not None:
            active_verifier = build_ed25519_manifest_verifier(config.manifest_public_key)
        elif config.require_signed_manifest:
            raise IntegrityError(
                "Client manifest signature verification is required "
                "(require_signed_manifest=True), but manifest_public_key is not configured."
            )
        else:
            logger.warning(
                "SECURITY WARNING: Fetching client manifest without Ed25519 signature verification "
                "(manifest_public_key is not configured)."
            )

    try:
        manifest_url = f"{config.server_url}/client/manifest"
        with _get_no_redirects(
            active_session,
            manifest_url,
            headers=config.auth_headers(),
            stream=True,
            timeout=config.request_timeout,
        ) as resp:
            resp.raise_for_status()
            resp_headers = dict(getattr(resp, "headers", {}) or {})
            raw_bytes = _read_response_bytes_bounded(
                resp,
                max_bytes=manifest_limit,
                label="Client manifest response",
            )

        if active_verifier is not None:
            sig = _lookup_header_ci(resp_headers, MANIFEST_SIGNATURE_HEADER)
            if not active_verifier(raw_bytes, sig):
                raise IntegrityError("Client manifest signature verification failed.")

        try:
            manifest = json.loads(raw_bytes.decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise LauncherError("Malformed JSON in client manifest response.") from exc
        if not isinstance(manifest, dict) or not isinstance(manifest.get("files"), list):
            raise LauncherError("Malformed client manifest response.")
        raw_version = manifest.get("version")
        if not isinstance(raw_version, str):
            raise LauncherError("Malformed client manifest response: 'version' must be a string.")
        version = raw_version

        if len(manifest["files"]) > entry_limit:
            raise LauncherError(
                f"Client manifest exceeds maximum entry count ({entry_limit})."
            )

        if config.client_dir.is_symlink():
            raise PathTraversalError(f"Client directory must not be a symlink: {config.client_dir}")
        resolved_client = config.client_dir.resolve()

        seen: dict[str, str] = {}
        to_download: list[tuple[str, str, int | None]] = []
        up_to_date = 0

        for item in manifest["files"]:
            if not isinstance(item, dict):
                raise LauncherError("Malformed manifest entry.")
            raw_path = item.get("path")
            raw_hash = item.get("hash")
            raw_size = item.get("size")
            if not isinstance(raw_path, str) or not isinstance(raw_hash, str):
                raise LauncherError("Manifest entry missing string path or hash.")
            norm_path = normalize_rel_path(raw_path)
            if not is_allowed_client_dist_path(norm_path):
                raise PathTraversalError(
                    "Manifest entry path is disallowed by client distribution policy: "
                    f"{norm_path!r}"
                )
            target = resolve_within(resolved_client, norm_path, reject_symlinks=True)
            if not is_valid_sha256(raw_hash):
                raise IntegrityError(f"Manifest entry {norm_path!r} has invalid SHA-256 hash.")
            if raw_size is None:
                size: int | None = None
            elif isinstance(raw_size, bool) or not isinstance(raw_size, int) or raw_size < 0:
                raise LauncherError(f"Manifest entry {norm_path!r} has invalid size: {raw_size!r}.")
            else:
                size = raw_size

            norm_hash = raw_hash.lower()
            folded_path = norm_path.casefold()
            prev = seen.get(folded_path)
            if prev is not None:
                if prev != norm_hash:
                    raise IntegrityError(f"Conflicting manifest hashes for {norm_path!r}.")
                continue
            seen[folded_path] = norm_hash
            if not target.is_symlink() and target.is_file() and verify_sha256(
                sha256_file(target), norm_hash
            ):
                up_to_date += 1
            else:
                to_download.append((norm_path, norm_hash, size))

        if check_only:
            logger.info(
                "Manifest v%s: %d up-to-date, %d pending download(s).",
                version,
                up_to_date,
                len(to_download),
            )
            return (False, False)

        if not to_download:
            logger.info("Client is up to date (manifest v%s).", version)
            return (False, False)

        requirements_updated = False
        for norm_path, expected_hash, expected_size in to_download:
            if not is_allowed_client_dist_path(norm_path):
                raise PathTraversalError(
                    f"Refusing disallowed client distribution path: {norm_path!r}"
                )
            if config.client_dir.is_symlink():
                raise PathTraversalError(
                    f"Client directory must not be a symlink: {config.client_dir}"
                )
            target = resolve_within(resolved_client, norm_path, reject_symlinks=True)
            if expected_size is not None:
                if expected_size > file_limit:
                    raise IntegrityError(
                        f"Manifest entry {norm_path!r} exceeds maximum allowed size "
                        f"({file_limit} bytes)."
                    )
                effective_max = min(expected_size, file_limit)
            else:
                effective_max = file_limit

            encoded = urllib.parse.quote(norm_path, safe="/")
            file_url = f"{config.server_url}/client/files/{encoded}"
            resolved_client.mkdir(parents=True, exist_ok=True)
            parent_dir = _ensure_dir_no_symlinks(resolved_client, norm_path.split("/")[:-1])
            if target.is_dir():
                raise PathTraversalError(
                    f"Client destination path is an existing directory: {norm_path!r}"
                )

            downloaded_ok = False
            last_exc: Exception | None = None
            for attempt in range(1, config.max_retries + 1):
                tmp_path: Path | None = None
                hasher = hashlib.sha256()
                bytes_written = 0
                try:
                    with _get_no_redirects(
                        active_session,
                        file_url,
                        headers=config.auth_headers(),
                        stream=True,
                        timeout=config.transfer_timeout_tuple,
                    ) as file_resp:
                        file_resp.raise_for_status()
                        declared_len = _parse_content_length(
                            getattr(file_resp, "headers", {}) or {}
                        )
                        if declared_len is not None and declared_len > effective_max:
                            raise IntegrityError(
                                f"Remote file {norm_path!r} exceeds maximum allowed size "
                                f"({effective_max} bytes)."
                            )
                        if has_symlink_component(resolved_client, norm_path):
                            raise PathTraversalError(
                                f"Client destination contains a symlink component: {norm_path!r}"
                            )
                        with tempfile.NamedTemporaryFile(
                            mode="wb",
                            dir=parent_dir,
                            prefix=".ph-",
                            suffix=".tmp",
                            delete=False,
                        ) as handle:
                            tmp_path = Path(handle.name)
                            for chunk in file_resp.iter_content(chunk_size=HASH_CHUNK_SIZE):
                                if not chunk:
                                    continue
                                bytes_written += len(chunk)
                                if bytes_written > effective_max:
                                    raise IntegrityError(
                                        f"Download for {norm_path!r} exceeded maximum allowed "
                                        f"size ({effective_max} bytes)."
                                    )
                                hasher.update(chunk)
                                handle.write(chunk)
                            handle.flush()
                            os.fsync(handle.fileno())

                    if expected_size is not None and bytes_written != expected_size:
                        raise IntegrityError(
                            f"Size mismatch for {norm_path!r}: expected {expected_size}, "
                            f"got {bytes_written}."
                        )
                    actual_hash = hasher.hexdigest()
                    if not verify_sha256(actual_hash, expected_hash):
                        raise IntegrityError(
                            f"SHA-256 mismatch for {norm_path!r}: expected {expected_hash}, "
                            f"got {actual_hash}."
                        )
                    if has_symlink_component(resolved_client, norm_path):
                        raise PathTraversalError(
                            f"Client destination contains a symlink component: {norm_path!r}"
                        )
                    os.replace(tmp_path, target)
                    tmp_path = None
                    downloaded_ok = True
                    break
                except requests_mod.RequestException as exc:
                    last_exc = exc
                    logger.warning(
                        "Failed downloading %s (attempt %d/%d): %s",
                        norm_path,
                        attempt,
                        config.max_retries,
                        exc,
                    )
                    if attempt < config.max_retries:
                        sleep(float(2 * attempt))
                finally:
                    if tmp_path is not None:
                        _unlink_quietly(tmp_path)

            if not downloaded_ok:
                raise LauncherError(f"Could not download {norm_path!r}: {last_exc}")
            if norm_path.casefold() == "requirements.txt":
                requirements_updated = True

        logger.info("Updated %d file(s) to manifest v%s.", len(to_download), version)
        return (True, requirements_updated)
    finally:
        if owns_session and hasattr(active_session, "close"):
            active_session.close()


def install_dependencies(
    req_file: Path,
    *,
    python_exe: Path | None = None,
    runner: Callable[..., Any] | None = None,
    require_hashes: bool = False,
) -> bool:
    """Validate and install ``requirements.txt`` with safe ``pip`` list arguments."""
    if getattr(sys, "frozen", False):
        return False
    if req_file.is_symlink():
        raise LauncherError(f"Refusing symlinked requirements file: {req_file}")
    if not req_file.is_file():
        return False

    use_require_hashes = validate_requirements_file(req_file, require_hashes=require_hashes)
    interpreter = Path(sys.executable) if python_exe is None else python_exe
    cmd = [
        str(interpreter),
        "-m",
        "pip",
        "install",
        "--only-binary=:all:",
        "--disable-pip-version-check",
    ]
    if use_require_hashes:
        cmd.append("--require-hashes")
    cmd.extend(["-r", str(req_file)])

    run_fn = subprocess.run if runner is None else runner
    run_fn(
        cmd,
        env=_sanitized_subprocess_env(),
        timeout=600,
        check=True,
    )
    return True


def _pick_str(
    explicit: str | None,
    env: Mapping[str, str],
    env_key: str,
    file_data: Mapping[str, Any],
    file_key: str,
    default: str | None = None,
) -> str | None:
    if explicit is not None:
        if not isinstance(explicit, str):
            raise ValueError(f"Config field {file_key!r} must be a string.")
        return explicit
    env_val = env.get(env_key)
    if isinstance(env_val, str) and (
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
    if isinstance(env_val, str) and env_val.strip() != "":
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


def load_config(
    *,
    config_path: Path | None = None,
    base_dir: Path | None = None,
    server_url: str | None = None,
    api_key: str | None = None,
    allow_insecure_http: bool | None = None,
    java_version: str | None = None,
    manifest_public_key: str | None = None,
    require_signed_manifest: bool | None = None,
    require_pip_hashes: bool | None = None,
    environ: Mapping[str, str] | None = None,
) -> StandaloneConfig:
    """Load standalone launcher configuration from args, env vars, and ``launcher.json``."""
    env = os.environ if environ is None else environ
    resolved_base = (Path.cwd() if base_dir is None else base_dir).resolve()
    json_path = resolved_base / "launcher.json" if config_path is None else config_path.resolve()

    raw_file: dict[str, Any] = {}
    if json_path.is_file():
        loaded = json.loads(json_path.read_text(encoding="utf-8"))
        if not isinstance(loaded, dict):
            raise ValueError(f"Expected JSON object in {json_path}.")
        raw_file = loaded

    allow_http = _pick_bool(
        allow_insecure_http,
        env,
        "PEERHOST_ALLOW_INSECURE_HTTP",
        raw_file,
        "allow_insecure_http",
        default=False,
    )
    resolved_url = (
        _pick_str(server_url, env, "PEERHOST_SERVER_URL", raw_file, "server_url", default="") or ""
    )
    resolved_key = (
        _pick_str(api_key, env, "PEERHOST_API_KEY", raw_file, "api_key", default="") or ""
    )
    resolved_manifest_pub_key = _pick_str(
        manifest_public_key,
        env,
        "PEERHOST_MANIFEST_PUBLIC_KEY",
        raw_file,
        "manifest_public_key",
        default=None,
    )
    resolved_require_signed = _pick_bool(
        require_signed_manifest,
        env,
        "PEERHOST_REQUIRE_SIGNED_MANIFEST",
        raw_file,
        "require_signed_manifest",
        default=False,
    )
    resolved_require_pip_hashes = _pick_bool(
        require_pip_hashes,
        env,
        "PEERHOST_REQUIRE_PIP_HASHES",
        raw_file,
        "require_pip_hashes",
        default=False,
    )

    raw_java: str | int | None
    if java_version is not None:
        raw_java = java_version
    elif isinstance(env.get("PEERHOST_JAVA_VERSION"), str) and env["PEERHOST_JAVA_VERSION"].strip():
        raw_java = env["PEERHOST_JAVA_VERSION"].strip()
    elif raw_file.get("java_version") is not None:
        file_java = raw_file["java_version"]
        if isinstance(file_java, bool) or not isinstance(file_java, (str, int)):
            raise ValueError(f"Unsupported Java version: {file_java!r}.")
        raw_java = file_java.strip() if isinstance(file_java, str) else file_java
        if raw_java == "":
            raw_java = None
    else:
        raw_java = None
    validated_java = validate_java_version(raw_java) if raw_java is not None else None

    return StandaloneConfig(
        server_url=resolved_url,
        base_dir=resolved_base,
        api_key=resolved_key,
        allow_insecure_http=allow_http,
        java_version=validated_java,
        manifest_public_key=resolved_manifest_pub_key,
        require_signed_manifest=resolved_require_signed,
        require_pip_hashes=resolved_require_pip_hashes,
        request_timeout=_pick_float(raw_file, "request_timeout", DEFAULT_REQUEST_TIMEOUT),
        connect_timeout=_pick_float(raw_file, "connect_timeout", DEFAULT_CONNECT_TIMEOUT),
        transfer_timeout=_pick_float(raw_file, "transfer_timeout", DEFAULT_TRANSFER_TIMEOUT),
        max_retries=_pick_int(raw_file, "max_retries", DEFAULT_MAX_RETRIES),
    )


def _try_delegate_package_main(argv: Sequence[str] | None) -> int | None:
    try:
        from peerhost.launcher.main import main as package_main
    except ImportError as exc:
        if exc.name in {"peerhost", "peerhost.launcher", "peerhost.launcher.main"}:
            return None
        raise
    return int(package_main(argv))


def _configure_logging(*, verbose: bool) -> None:
    level = logging.DEBUG if verbose else logging.INFO
    handler = logging.StreamHandler()
    handler.setFormatter(SanitizingFormatter("[Launcher] %(levelname)s: %(message)s"))
    logging.basicConfig(level=level, handlers=[handler])


def _has_standalone_flag(argv: Sequence[str]) -> bool:
    for arg in argv:
        if arg == "--":
            return False
        if arg == "--standalone":
            return True
    return False


_TUNNEL_PROVIDER_STEMS: dict[str, str] = {
    "frp": "frpc",
    "rathole": "rathole",
    "cloudflared": "cloudflared",
}
_WINERROR_DEFENDER_PUA: frozenset[int] = frozenset({225, 226})


def check_tunnel_binary(
    runtime_dir: Path,
    *,
    provider: str = "frp",
    expected_sha256: str | None = None,
    which: Callable[[str], str | None] = shutil.which,
    hasher: Callable[[Path], str] | None = None,
) -> tuple[bool, str]:
    """Verify local reverse-tunnel binary availability, SHA-256 pin, and Defender accessibility."""
    norm_provider = provider.strip().lower() if isinstance(provider, str) else ""
    if norm_provider not in {"frp", "rathole", "cloudflared", "none"}:
        raise ValueError(
            f"Unsupported tunnel provider {provider!r}; "
            "expected frp, rathole, cloudflared, or none."
        )

    cleaned_pin: str | None = None
    if expected_sha256 is not None:
        if not isinstance(expected_sha256, str):
            raise ValueError("expected_sha256 must be a string.")
        stripped_pin = expected_sha256.strip().lower()
        if stripped_pin:
            if not is_valid_sha256(stripped_pin):
                raise ValueError(
                    "PEERHOST_TUNNEL_BIN_SHA256 must be a 64-character hexadecimal SHA-256 digest."
                )
            cleaned_pin = stripped_pin

    if norm_provider == "none":
        return (
            True,
            "Tunnel provider 'none' selected; no external tunnel binary required "
            "(use WireGuard/Tailscale/LAN).",
        )

    stem = _TUNNEL_PROVIDER_STEMS[norm_provider]
    exe_name = f"{stem}.exe" if sys.platform == "win32" else stem
    resolved_runtime = runtime_dir.expanduser().resolve()

    located: Path | None = None
    for rel in (exe_name, f"{norm_provider}/{exe_name}"):
        if has_symlink_component(resolved_runtime, rel):
            return (False, f"Refusing symlinked {stem} binary under runtime_dir: {rel}")
        candidate = resolved_runtime.joinpath(*rel.split("/"))
        try:
            st = os.lstat(candidate)
        except OSError:
            continue
        if stat.S_ISREG(st.st_mode):
            located = candidate
            break

    if located is None:
        found_in_path = which(exe_name) or which(stem)
        if found_in_path:
            path_candidate = Path(found_in_path)
            try:
                resolved_path = path_candidate.resolve(strict=True)
                if stat.S_ISREG(resolved_path.stat().st_mode):
                    located = resolved_path
            except (OSError, RuntimeError):
                located = None

    if located is None:
        return (
            False,
            f"Tunnel binary '{exe_name}' for provider '{norm_provider}' not found in "
            f"'{resolved_runtime}' or PATH. Download the official release into "
            f"'{resolved_runtime / exe_name}', verify its checksum and pin "
            f"PEERHOST_TUNNEL_BIN_SHA256, or set PEERHOST_TUNNEL_PROVIDER=none. "
            f"(Note: Windows Defender may quarantine official {exe_name} as PUA; verify "
            f"its SHA-256 before adding a scoped exclusion in Windows Security.)",
        )

    hash_fn = sha256_file if hasher is None else hasher
    try:
        actual_sha = hash_fn(located).lower()
    except OSError as exc:
        winerror = getattr(exc, "winerror", None)
        if winerror in _WINERROR_DEFENDER_PUA:
            return (
                False,
                f"Blocked reading '{located}' by Windows Defender / SmartScreen "
                f"(WinError {winerror}). Verify the official release checksum "
                f"(`Get-FileHash '{located}' -Algorithm SHA256`), pin "
                f"PEERHOST_TUNNEL_BIN_SHA256, allow the verified binary in Windows Security, "
                f"or set PEERHOST_TUNNEL_PROVIDER=none.",
            )
        return (False, f"Unable to read tunnel binary '{located}': {exc}")

    if cleaned_pin is not None:
        if not verify_sha256(actual_sha, cleaned_pin):
            return (
                False,
                f"Tunnel binary '{located}' SHA-256 mismatch: expected {cleaned_pin}, "
                f"got {actual_sha}.",
            )
        return (
            True,
            f"Tunnel binary '{located}' OK (provider={norm_provider}, "
            f"SHA-256 verified={actual_sha}).",
        )

    return (
        True,
        f"Tunnel binary '{located}' OK (provider={norm_provider}, SHA-256={actual_sha}; "
        f"set PEERHOST_TUNNEL_BIN_SHA256={actual_sha} to pin).",
    )


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="launcher.py",
        description="PeerHost standalone launcher.",
        allow_abbrev=False,
    )
    parser.add_argument("--server-url", default=None)
    parser.add_argument("--api-key", default=None)
    parser.add_argument("--config", type=Path, default=None)
    parser.add_argument("--base-dir", type=Path, default=None)
    parser.add_argument("--java-version", default=None)
    parser.add_argument("--allow-insecure-http", action="store_true", default=None)
    parser.add_argument("--manifest-public-key", default=None)
    parser.add_argument("--require-signed-manifest", action="store_true", default=None)
    parser.add_argument("--require-pip-hashes", action="store_true", default=None)
    parser.add_argument("--skip-java", action="store_true")
    parser.add_argument("--skip-update", action="store_true")
    parser.add_argument("--skip-deps", action="store_true")
    parser.add_argument("--check-only", action="store_true")
    parser.add_argument("--check-tunnel", action="store_true")
    parser.add_argument("--tunnel-provider", default=None)
    parser.add_argument("--tunnel-bin-sha256", default=None)
    parser.add_argument(
        "--standalone",
        action="store_true",
        help="Run the standalone launcher directly without delegating to peerhost.launcher.",
    )
    parser.add_argument("-v", "--verbose", action="store_true")
    return parser


def main(argv: Sequence[str] | None = None, *, standalone: bool = False) -> int:
    """Delegate to ``peerhost.launcher.main`` when installed; otherwise run standalone."""
    argv_list = list(sys.argv[1:] if argv is None else argv)
    if not standalone and not _has_standalone_flag(argv_list):
        delegated = _try_delegate_package_main(argv_list)
        if delegated is not None:
            return delegated

    if sys.platform == "win32":
        for stream in (sys.stdout, sys.stderr):
            reconfigure = getattr(stream, "reconfigure", None)
            if callable(reconfigure):
                reconfigure(encoding="utf-8")

    args = _build_parser().parse_args(argv_list)
    _configure_logging(verbose=bool(args.verbose))

    if args.api_key is not None:
        logger.warning(
            "SECURITY WARNING: Passing --api-key via CLI arguments is deprecated and exposes "
            "secrets in process listings; set PEERHOST_API_KEY or configure api_key in "
            "launcher.json instead."
        )

    if args.check_tunnel:
        base_dir = (Path.cwd() if args.base_dir is None else args.base_dir).expanduser().resolve()
        provider = (
            args.tunnel_provider
            if args.tunnel_provider is not None
            else os.environ.get("PEERHOST_TUNNEL_PROVIDER", "frp")
        )
        expected_sha = (
            args.tunnel_bin_sha256
            if args.tunnel_bin_sha256 is not None
            else os.environ.get("PEERHOST_TUNNEL_BIN_SHA256")
        )
        try:
            ok, message = check_tunnel_binary(
                base_dir / "runtime",
                provider=provider,
                expected_sha256=expected_sha,
            )
        except ValueError as exc:
            logger.error("Invalid tunnel check options: %s", exc)
            return 2
        if ok:
            logger.info("%s", message)
            return 0
        logger.error("%s", message)
        return 1

    try:
        config = load_config(
            config_path=args.config,
            base_dir=args.base_dir,
            server_url=args.server_url,
            api_key=args.api_key,
            allow_insecure_http=args.allow_insecure_http,
            java_version=args.java_version,
            manifest_public_key=args.manifest_public_key,
            require_signed_manifest=args.require_signed_manifest,
            require_pip_hashes=args.require_pip_hashes,
        )
    except (ValueError, OSError) as exc:
        logger.error("Invalid launcher configuration: %s", exc)
        return 2

    try:
        ensure_requests()
        requests_mod = _import_requests()
    except (LauncherError, OSError, subprocess.SubprocessError) as exc:
        logger.error("Failed to prepare requests library: %s", exc)
        return 1

    with _new_hardened_session(requests_mod) as session:
        if args.check_only:
            if args.skip_update:
                return 0
            try:
                check_for_updates(config, session=session, check_only=True)
            except (IntegrityError, PathTraversalError, LauncherError, ValueError) as exc:
                logger.error("Update check failed: %s", exc)
                return 1
            except requests_mod.RequestException as exc:
                logger.error("Update check network error: %s", exc)
                return 1
            return 0

        if not args.skip_java:
            java_version = config.java_version
            if java_version is None:
                try:
                    java_version = _fetch_world_java_version(config, session)
                except (
                    json.JSONDecodeError,
                    UnicodeDecodeError,
                    LauncherError,
                    requests_mod.RequestException,
                ) as exc:
                    logger.warning(
                        "Could not fetch server config (%s); defaulting to Java 21.", exc
                    )
                    java_version = "21"
                except ValueError as exc:
                    logger.error("Rejected unsafe Java version from server: %s", exc)
                    return 1

            try:
                java_exe = setup_java(config.runtime_dir, java_version, session=session)
                logger.info("Java %s ready (%s).", java_version, java_exe)
            except (IntegrityError, PathTraversalError, ValueError) as exc:
                logger.error("Java verification failed: %s", exc)
                return 1
            except (LauncherError, requests_mod.RequestException, OSError) as exc:
                logger.warning("Java setup failed: %s", exc)

        if not args.skip_update:
            try:
                updates_applied, reqs_updated = check_for_updates(config, session=session)
            except (IntegrityError, PathTraversalError, LauncherError, ValueError) as exc:
                logger.error("Client update failed: %s", exc)
                return 1
            except requests_mod.RequestException as exc:
                logger.error("Client update network error: %s", exc)
                return 1

            if updates_applied and reqs_updated and not args.skip_deps:
                try:
                    install_dependencies(
                        config.requirements_file,
                        require_hashes=config.require_pip_hashes,
                    )
                except (
                    LauncherError,
                    IntegrityError,
                    ValueError,
                    OSError,
                    subprocess.SubprocessError,
                ) as exc:
                    logger.error("Dependency installation failed: %s", exc)
                    return 1

    if has_symlink_component(config.base_dir, "client/client.py"):
        logger.error("Refusing to execute symlinked client script: %s", config.client_script)
        return 1
    if not config.client_script.is_file():
        logger.error("Client script missing: %s", config.client_script)
        return 1

    resolved_client_dir = str(config.client_dir.resolve())
    resolved_script = str(config.client_script.resolve())

    env_updates: dict[str, str] = {
        "PEERHOST_SERVER_URL": config.server_url,
        "PEERHOST_ALLOW_INSECURE_HTTP": "true" if config.allow_insecure_http else "false",
        "PEERHOST_RUNTIME_DIR": str(config.runtime_dir.resolve()),
    }
    if config.api_key:
        env_updates["PEERHOST_API_KEY"] = config.api_key

    logger.info("Starting PeerHost client...")
    if not getattr(sys, "frozen", False):
        child_env = os.environ.copy()
        child_env.update(env_updates)
        existing_pythonpath = child_env.get("PYTHONPATH", "")
        child_env["PYTHONPATH"] = (
            f"{resolved_client_dir}{os.pathsep}{existing_pythonpath}"
            if existing_pythonpath
            else resolved_client_dir
        )
        try:
            proc = subprocess.run(  # noqa: S603  # nosec B603
                [sys.executable, resolved_script],
                env=child_env,
                check=False,
            )
            return int(proc.returncode)
        except KeyboardInterrupt:
            logger.info("Stopping...")
            return 0

    if resolved_client_dir not in sys.path:
        sys.path.insert(0, resolved_client_dir)

    saved_argv = sys.argv[:]
    saved_env: dict[str, str | None] = {key: os.environ.get(key) for key in env_updates}
    sys.argv = [resolved_script]
    for key, value in env_updates.items():
        os.environ[key] = value

    try:
        runpy.run_path(resolved_script, run_name="__main__")
    except KeyboardInterrupt:
        logger.info("Stopping...")
        return 0
    finally:
        sys.argv = saved_argv
        for key, previous in saved_env.items():
            if previous is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = previous
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
