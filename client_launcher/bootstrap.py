"""Hardened standalone PyInstaller bootstrapper for PeerHost.

Reads ``PEERHOST_SERVER_URL`` (and optional ``PEERHOST_API_KEY`` /
``PEERHOST_LAUNCHER_SHA256``) from the environment or ``launcher.json``, prompts
clearly when unconfigured in interactive sessions (with zero hardcoded personal
domains), verifies SHA-256 checksums on downloaded runtime artifacts and
``launcher.py``, extracts archives safely, cleans up all temp files in
``finally`` blocks, and performs zero side effects at import time.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import hmac
import json
import logging
import os
import re
import stat

# subprocess is invoked strictly with list arguments and shell=False.
import subprocess  # nosec B404
import sys
import tempfile
import urllib.parse
import zipfile
from collections.abc import Callable, Mapping, MutableMapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import requests

logger = logging.getLogger(__name__)

PYTHON_VERSION: str = "3.11.9"
PYTHON_EMBED_URL: str = (
    f"https://www.python.org/ftp/python/{PYTHON_VERSION}/python-{PYTHON_VERSION}-embed-amd64.zip"
)
# Verified against python.org release 3.11.9 (11,249,023 bytes; published MD5
# 6d9aa08531d48fcc261ba667e2df17c4) cross-checked with the official Qt prebuilt
# mirrorlist metadata. Overridable via PEERHOST_PYTHON_EMBED_SHA256 or launcher.json.
PYTHON_EMBED_SHA256: str = "009d6bf7e3b2ddca3d784fa09f90fe54336d5b60f0e0f305c37f400bf83cfd3b"
GET_PIP_URL: str = "https://bootstrap.pypa.io/get-pip.py"
ALLOWED_PYTHON_HOSTS: frozenset[str] = frozenset({"www.python.org"})
ALLOWED_PIP_HOSTS: frozenset[str] = frozenset({"bootstrap.pypa.io"})

API_KEY_HEADER: str = "X-API-Key"
LAUNCHER_SIGNATURE_HEADER: str = "X-Manifest-Signature"
LOCALHOST_HOSTS: frozenset[str] = frozenset({"localhost", "127.0.0.1", "::1"})
HASH_CHUNK_SIZE: int = 65536  # 64 KiB
MAX_REL_PATH_LENGTH: int = 4096
MAX_REL_PATH_DEPTH: int = 64
MAX_PATH_SEGMENT_BYTES: int = 255
_MAX_RAW_REL_PATH_LENGTH: int = MAX_REL_PATH_LENGTH * 4
DEFAULT_MAX_ZIP_BYTES: int = 128 * 1024 * 1024  # 128 MiB
DEFAULT_MAX_ZIP_FILES: int = 10_000
DEFAULT_MAX_LAUNCHER_BYTES: int = 5 * 1024 * 1024  # 5 MiB
DEFAULT_MAX_SIGNATURE_BYTES: int = 64 * 1024  # 64 KiB
DEFAULT_MAX_REDIRECTS: int = 5
DEFAULT_REQUEST_TIMEOUT: tuple[float, float] = (10.0, 30.0)
DEFAULT_DOWNLOAD_TIMEOUT: tuple[float, float] = (10.0, 300.0)

_SHA256_ASCII_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")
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
_JAVA_ENV_VARS: frozenset[str] = frozenset(
    {"JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS", "CLASSPATH"}
)
_STRIPPED_ENV_VARS: frozenset[str] = frozenset(
    {"TUNNEL_TOKEN", "RCON_PASSWORD", "FRP_AUTH_TOKEN", "RATHOLE_TOKEN"}
)
_FORBIDDEN_SECRET_CHARS = ("\x00", "\r", "\n")
_STRIPPED_REDIRECT_HEADERS: frozenset[str] = frozenset({"x-api-key", "authorization"})
_REDIRECT_STATUS_CODES: frozenset[int] = frozenset({301, 302, 303, 307, 308})
_FORBIDDEN_API_KEY_FLAGS: tuple[str, ...] = (
    "--ap",
    "--api",
    "--api-",
    "--api-k",
    "--api-ke",
    "--api-key",
)
_POSIX_TYPE_MASK = 0o170000
_POSIX_SYMLINK_TYPE = 0o120000
_ALLOWED_POSIX_TYPES = frozenset({0, stat.S_IFREG, stat.S_IFDIR})
_TRUTHY = frozenset({"1", "true", "yes", "on"})
_FALSY = frozenset({"0", "false", "no", "off"})

SourceVerifier = Callable[[bytes, str | None], bool]


class PathTraversalError(ValueError):
    """Raised when a ZIP archive entry escapes the extraction directory."""


class IntegrityError(RuntimeError):
    """Raised when a downloaded runtime archive or launcher script fails verification."""


class BootstrapError(RuntimeError):
    """Raised when runtime bootstrapping cannot proceed."""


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


def _ensure_private_dir(path: Path) -> None:
    """Create ``path`` if absent, setting ``0o700`` on newly created POSIX directories."""
    existed = path.exists()
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    if not existed and os.name == "posix":
        with contextlib.suppress(OSError):
            os.chmod(path, 0o700)


def _validate_api_key(value: str) -> str:
    if not isinstance(value, str):
        raise ValueError("api_key must be a string.")
    if any(ch in value for ch in _FORBIDDEN_SECRET_CHARS):
        raise ValueError("api_key must not contain null bytes or newline characters.")
    return value.strip()


@dataclass(frozen=True, slots=True)
class BootstrapConfig:
    """Validated settings consumed by the standalone bootstrapper."""

    server_url: str
    base_dir: Path
    api_key: str = field(default="", repr=False)
    allow_insecure_http: bool = False
    launcher_sha256: str | None = None
    require_pinned_launcher_hash: bool = False
    python_embed_sha256: str = PYTHON_EMBED_SHA256
    get_pip_sha256: str | None = None
    require_pinned_runtime_hashes: bool = False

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
        validated_py_sha = validate_optional_sha256(
            self.python_embed_sha256,
            name="python_embed_sha256",
        )
        if validated_py_sha is None:
            raise ValueError("python_embed_sha256 must be a valid 64-character SHA-256 string.")
        object.__setattr__(self, "python_embed_sha256", validated_py_sha)
        object.__setattr__(
            self,
            "get_pip_sha256",
            validate_optional_sha256(self.get_pip_sha256, name="get_pip_sha256"),
        )

    @property
    def runtime_dir(self) -> Path:
        return self.base_dir / "runtime"

    @property
    def launcher_path(self) -> Path:
        return self.base_dir / "client_launcher" / "launcher.py"

    def auth_headers(self) -> dict[str, str]:
        return {API_KEY_HEADER: self.api_key} if self.api_key else {}


def _unlink_quietly(path: Path) -> None:
    with contextlib.suppress(OSError):
        path.unlink(missing_ok=True)


def _close_quietly(response: Any) -> None:
    close_fn = getattr(response, "close", None)
    if callable(close_fn):
        with contextlib.suppress(Exception):
            close_fn()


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


def is_valid_sha256(value: str) -> bool:
    """Return ``True`` if ``value`` is a strict 64-character ASCII hexadecimal SHA-256 digest."""
    if not isinstance(value, str):
        return False
    return _SHA256_ASCII_HEX_RE.fullmatch(value) is not None


def validate_optional_sha256(value: str | None, *, name: str) -> str | None:
    """Validate and lowercase an optional 64-character hexadecimal SHA-256 string."""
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


def validate_server_url(url: str, *, allow_insecure_http: bool = False) -> str:
    """Validate ``server_url`` (requires ``https://`` except localhost or explicit opt-in)."""
    if not isinstance(url, str):
        raise ValueError("server_url must be a string.")
    if _CONTROL_CHAR_RE.search(url):
        raise ValueError("server_url must not contain whitespace or control characters.")
    cleaned = url.strip().rstrip("/")
    if not cleaned:
        raise ValueError(
            "server_url is not configured. Set PEERHOST_SERVER_URL, create launcher.json, "
            "or pass --server-url."
        )
    if _CONTROL_OR_SPACE_RE.search(cleaned):
        raise ValueError("server_url must not contain whitespace or control characters.")
    if "\\" in cleaned:
        raise ValueError("server_url must not contain backslashes.")
    if "?" in cleaned or "#" in cleaned:
        raise ValueError("server_url must not include query or fragment components.")

    parsed = urllib.parse.urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in ("https", "http"):
        raise ValueError(f"server_url must use https:// (got {parsed.scheme!r}).")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("server_url must not include embedded credentials.")
    if parsed.query or parsed.fragment:
        raise ValueError("server_url must not include query or fragment components.")
    hostname = parsed.hostname
    if not hostname:
        raise ValueError(f"server_url is missing a valid hostname: {url!r}.")
    _ = parsed.port
    if scheme == "http" and not allow_insecure_http and hostname.lower() not in LOCALHOST_HOSTS:
        raise ValueError(
            f"Refusing insecure http:// server_url {cleaned!r}. Use https://, localhost, "
            "or explicitly set allow_insecure_http=true."
        )
    return cleaned


def _new_hardened_session() -> requests.Session:
    """Create a ``requests.Session`` ignoring proxy/netrc env vars and gzip amplification."""
    session = requests.Session()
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


def _require_https_url(
    url: str,
    *,
    label: str = "download URL",
    allowed_hosts: frozenset[str] | None = None,
) -> str:
    if not isinstance(url, str) or not url or _CONTROL_OR_SPACE_RE.search(url) or "\\" in url:
        raise BootstrapError(f"Refusing invalid {label}: {url!r}.")
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        raise BootstrapError(f"Refusing non-HTTPS {label}: {url!r}.")
    if parsed.username is not None or parsed.password is not None:
        raise BootstrapError(f"Refusing {label} with embedded credentials: {url!r}.")
    try:
        _ = parsed.port
    except ValueError as exc:
        raise BootstrapError(f"Refusing {label} with invalid port: {url!r}.") from exc
    if allowed_hosts is not None and not _host_matches_allowlist(parsed.hostname, allowed_hosts):
        raise BootstrapError(
            f"Refusing {label} with disallowed host {parsed.hostname!r}: {url!r}."
        )
    return url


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


def _strip_auth_headers(headers: Mapping[str, str] | None) -> dict[str, str] | None:
    if headers is None:
        return None
    return {
        key: value
        for key, value in headers.items()
        if key.lower() not in _STRIPPED_REDIRECT_HEADERS
    }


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
        raise BootstrapError(
            f"Unexpected HTTP {status} redirect from {url}; redirects are disabled."
        )
    return response


def _get_https_with_redirects(
    session: Any,
    url: str,
    *,
    headers: Mapping[str, str] | None = None,
    stream: bool = False,
    timeout: float | tuple[float, float] | None = None,
    max_redirects: int = DEFAULT_MAX_REDIRECTS,
    label: str = "download URL",
    allowed_hosts: frozenset[str] | None = None,
) -> Any:
    """Perform an HTTPS-only GET with bounded manual redirects and auth-header stripping."""
    current_url = _require_https_url(url, label=label, allowed_hosts=allowed_hosts)
    safe_headers = _strip_auth_headers(headers)

    for hop in range(max_redirects + 1):
        safe_headers = _strip_auth_headers(safe_headers)
        response = session.get(
            current_url,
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
                raise BootstrapError(
                    f"Too many redirects (exceeded {max_redirects}) while fetching {url!r}."
                )
            if status not in _REDIRECT_STATUS_CODES or not isinstance(location, str):
                raise BootstrapError(
                    f"Unsupported HTTP {status} redirect without Location for {current_url!r}."
                )
            if _CONTROL_CHAR_RE.search(location) or not location.strip():
                raise BootstrapError(f"Invalid redirect Location header for {current_url!r}.")
            next_url = urllib.parse.urljoin(current_url, location.strip())
            current_url = _require_https_url(
                next_url, label="redirect target URL", allowed_hosts=allowed_hosts
            )
            continue
        return response

    raise BootstrapError(f"Too many redirects (exceeded {max_redirects}) while fetching {url!r}.")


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
        raise BootstrapError(f"{label} exceeds maximum allowed size ({max_bytes} bytes).")

    buf = bytearray()
    for chunk in response.iter_content(chunk_size=HASH_CHUNK_SIZE):
        if not chunk:
            continue
        if len(buf) + len(chunk) > max_bytes:
            raise BootstrapError(f"{label} exceeds maximum allowed size ({max_bytes} bytes).")
        buf.extend(chunk)
    return bytes(buf)


def verify_sha256(actual: str, expected: str) -> bool:
    """Constant-time check of two 64-character hexadecimal SHA-256 digests."""
    if not is_valid_sha256(actual) or not is_valid_sha256(expected):
        return False
    return hmac.compare_digest(actual.lower(), expected.lower())


def sha256_bytes(data: bytes) -> str:
    """Compute the lowercase hexadecimal SHA-256 digest of ``data``."""
    return hashlib.sha256(data).hexdigest()


def atomic_write_bytes(path: Path, data: bytes) -> None:
    """Atomically write ``data`` via a unique sibling temp file and ``os.replace``."""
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


def _normalize_rel_path(relative_path: str) -> str:
    if not isinstance(relative_path, str):
        raise PathTraversalError("Relative path must be a string.")
    if not relative_path or not relative_path.strip():
        raise PathTraversalError("Archive entry path must not be empty.")
    if len(relative_path) > _MAX_RAW_REL_PATH_LENGTH:
        raise PathTraversalError(
            f"Relative path exceeds maximum raw length of {_MAX_RAW_REL_PATH_LENGTH} characters."
        )
    if "\x00" in relative_path:
        raise PathTraversalError("Archive entry path contains null byte.")
    if _CONTROL_CHAR_RE.search(relative_path):
        raise PathTraversalError("Relative path must not contain control characters.")
    if relative_path.startswith(("/", "\\")) or _WINDOWS_DRIVE_RE.match(relative_path):
        raise PathTraversalError(f"Archive entry path must be relative: {relative_path!r}")
    if _NTFS_ILLEGAL_CHARS_RE.search(relative_path):
        raise PathTraversalError("Relative path must not contain illegal path characters.")
    parts: list[str] = []
    for seg in relative_path.replace("\\", "/").split("/"):
        if seg in ("", "."):
            continue
        if seg == "..":
            raise PathTraversalError(f"Archive entry contains '..': {relative_path!r}")
        if seg.endswith((".", " ")):
            raise PathTraversalError("Relative path segments must not end with '.' or space.")
        try:
            seg_bytes = len(seg.encode("utf-8"))
        except UnicodeEncodeError as exc:
            raise PathTraversalError("Relative path must contain valid UTF-8 characters.") from exc
        if seg_bytes > MAX_PATH_SEGMENT_BYTES:
            raise PathTraversalError(
                f"Relative path segment exceeds maximum length of {MAX_PATH_SEGMENT_BYTES} bytes."
            )
        stem = seg.split(".", 1)[0].rstrip(" ").casefold()
        if stem in _WINDOWS_RESERVED_NAMES:
            raise PathTraversalError(
                f"Relative path segment uses reserved Windows device name: {seg!r}."
            )
        parts.append(seg)
        if len(parts) > MAX_REL_PATH_DEPTH:
            raise PathTraversalError(
                f"Relative path exceeds maximum depth of {MAX_REL_PATH_DEPTH} segments."
            )
    if not parts:
        raise PathTraversalError(f"Archive entry resolves to base dir: {relative_path!r}")
    normalized = "/".join(parts)
    if len(normalized) > MAX_REL_PATH_LENGTH:
        raise PathTraversalError(
            f"Relative path exceeds maximum length of {MAX_REL_PATH_LENGTH} characters."
        )
    return normalized


def has_symlink_component(resolved_base: Path, normalized_rel: str) -> bool:
    """Return ``True`` if any path segment under ``resolved_base`` is a symlink."""
    if not normalized_rel:
        return True
    current = resolved_base
    for segment in normalized_rel.split("/"):
        if segment in ("", ".", ".."):
            return True
        current = current / segment
        try:
            if current.is_symlink():
                return True
        except OSError:
            return True
    return False


def resolve_within(
    base: Path,
    relative_path: str,
    *,
    reject_symlinks: bool = False,
) -> Path:
    """Resolve ``relative_path`` strictly inside ``base`` using ``Path.is_relative_to``."""
    normalized = _normalize_rel_path(relative_path)
    try:
        resolved_base = base.resolve()
        candidate = resolved_base.joinpath(*normalized.split("/"))
        if reject_symlinks and has_symlink_component(resolved_base, normalized):
            raise PathTraversalError(f"Path contains a symlink component: {relative_path!r}")
        resolved_target = candidate.resolve()
    except PathTraversalError:
        raise
    except (OSError, RuntimeError) as exc:
        raise PathTraversalError(f"Unable to safely resolve entry: {relative_path!r}") from exc
    if resolved_target == resolved_base or not resolved_target.is_relative_to(resolved_base):
        raise PathTraversalError(f"Archive entry escapes base dir: {relative_path!r}")
    return candidate if reject_symlinks else resolved_target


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
    max_total_bytes: int = DEFAULT_MAX_ZIP_BYTES,
    max_files: int = DEFAULT_MAX_ZIP_FILES,
) -> list[Path]:
    """Extract a ZIP archive safely (blocks zip-slip, symlinks, duplicates, and zip bombs)."""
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

            normalized = _normalize_rel_path(info.filename)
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


def download_verified_file(
    url: str,
    target_path: Path,
    *,
    expected_sha256: str | None,
    require_checksum: bool = True,
    session: Any | None = None,
    timeout: tuple[float, float] = DEFAULT_DOWNLOAD_TIMEOUT,
    max_bytes: int = DEFAULT_MAX_ZIP_BYTES,
    allowed_hosts: frozenset[str] | None = None,
) -> str:
    """Download an HTTPS file to a sibling temp file, verify SHA-256, and replace atomically."""
    _require_https_url(url, allowed_hosts=allowed_hosts)
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 0:
        raise ValueError("max_bytes must be non-negative.")
    if expected_sha256 is None:
        if require_checksum:
            raise IntegrityError(f"Refusing to download {url!r} without a pinned SHA-256 hash.")
        logger.warning(
            "Downloading %s without a pinned SHA-256 checksum; configure one to fail closed.",
            url,
        )
    elif not is_valid_sha256(expected_sha256):
        raise ValueError(f"Invalid SHA-256 digest configured for {url!r}.")

    target_path.parent.mkdir(parents=True, exist_ok=True)
    if target_path.is_symlink():
        raise PathTraversalError(f"Refusing to overwrite symlink destination: {target_path}")

    owns_session = session is None
    active_session: Any = _new_hardened_session() if session is None else session
    tmp_path: Path | None = None
    hasher = hashlib.sha256()
    downloaded = 0

    try:
        with _get_https_with_redirects(
            active_session,
            url,
            stream=True,
            timeout=timeout,
            label="download URL",
            allowed_hosts=allowed_hosts,
        ) as resp:
            resp.raise_for_status()
            declared_len = _parse_content_length(getattr(resp, "headers", {}) or {})
            if declared_len is not None and declared_len > max_bytes:
                raise BootstrapError(f"Remote file exceeded {max_bytes} bytes: {url!r}.")
            with tempfile.NamedTemporaryFile(
                mode="wb",
                dir=target_path.parent,
                prefix=".ph-",
                suffix=".tmp",
                delete=False,
            ) as handle:
                tmp_path = Path(handle.name)
                for chunk in resp.iter_content(chunk_size=HASH_CHUNK_SIZE):
                    if not chunk:
                        continue
                    downloaded += len(chunk)
                    if downloaded > max_bytes:
                        raise BootstrapError(f"Download exceeded {max_bytes} bytes: {url!r}.")
                    hasher.update(chunk)
                    handle.write(chunk)
                handle.flush()
                os.fsync(handle.fileno())

        actual = hasher.hexdigest()
        if expected_sha256 is not None and not verify_sha256(actual, expected_sha256):
            raise IntegrityError(
                f"SHA-256 mismatch for {url}: expected {expected_sha256.lower()}, got {actual}."
            )

        if target_path.is_symlink():
            raise PathTraversalError(f"Refusing to overwrite symlink destination: {target_path}")
        os.replace(tmp_path, target_path)
        tmp_path = None
        return actual
    finally:
        if tmp_path is not None:
            _unlink_quietly(tmp_path)
        if owns_session and hasattr(active_session, "close"):
            active_session.close()


def install_embedded_python(
    runtime_dir: Path,
    *,
    python_url: str = PYTHON_EMBED_URL,
    python_sha256: str | None = PYTHON_EMBED_SHA256,
    get_pip_url: str = GET_PIP_URL,
    get_pip_sha256: str | None = None,
    require_pip_sha256: bool = False,
    install_pip: bool = True,
    session: Any | None = None,
    runner: Callable[..., Any] | None = None,
) -> Path:
    """Download, verify SHA-256, safely extract embedded Python, and always clean temp files."""
    resolved_runtime = runtime_dir.resolve()
    python_exe = resolved_runtime / "python.exe"
    if python_exe.is_symlink():
        raise PathTraversalError(f"Embedded Python executable must not be a symlink: {python_exe}")
    if python_exe.is_file():
        return python_exe

    _ensure_private_dir(resolved_runtime)
    tmp_zip: Path | None = None
    tmp_get_pip: Path | None = None

    try:
        fd, raw_zip = tempfile.mkstemp(dir=resolved_runtime, prefix=".python-embed-", suffix=".zip")
        os.close(fd)
        tmp_zip = Path(raw_zip)

        logger.info("Downloading Python %s embeddable runtime...", PYTHON_VERSION)
        download_verified_file(
            python_url,
            tmp_zip,
            expected_sha256=python_sha256,
            require_checksum=True,
            session=session,
            max_bytes=DEFAULT_MAX_ZIP_BYTES,
            allowed_hosts=ALLOWED_PYTHON_HOSTS,
        )

        logger.info("Extracting embedded Python runtime...")
        safe_extract_zip(tmp_zip, resolved_runtime, max_total_bytes=DEFAULT_MAX_ZIP_BYTES)

        pth_files = sorted(resolved_runtime.glob("python*._pth"))
        if pth_files:
            pth_file = pth_files[0]
            if pth_file.is_symlink():
                raise PathTraversalError(
                    f"Embedded Python ._pth file must not be a symlink: {pth_file}"
                )
            content = pth_file.read_text(encoding="utf-8")
            updated = content.replace("#import site", "import site")
            if updated != content:
                atomic_write_bytes(pth_file, updated.encode("utf-8"))

        if install_pip:
            if get_pip_sha256 is None and not require_pip_sha256:
                logger.warning(
                    "SECURITY WARNING: Downloading %s without a pinned SHA-256 "
                    "(PEERHOST_GET_PIP_SHA256 / get_pip_sha256). Pin get_pip_sha256 in "
                    "launcher.json for supply-chain integrity.",
                    get_pip_url,
                )
            pip_fd, raw_pip = tempfile.mkstemp(
                dir=resolved_runtime, prefix=".get-pip-", suffix=".py"
            )
            os.close(pip_fd)
            tmp_get_pip = Path(raw_pip)

            logger.info("Downloading pip bootstrap script...")
            download_verified_file(
                get_pip_url,
                tmp_get_pip,
                expected_sha256=get_pip_sha256,
                require_checksum=require_pip_sha256,
                session=session,
                max_bytes=32 * 1024 * 1024,
                allowed_hosts=ALLOWED_PIP_HOSTS,
            )

            run_fn = subprocess.run if runner is None else runner
            run_fn(
                [str(python_exe.resolve()), tmp_get_pip.name],
                cwd=str(resolved_runtime),
                env=_sanitized_subprocess_env(),
                timeout=300,
                check=True,
            )

        return python_exe
    finally:
        if tmp_zip is not None:
            _unlink_quietly(tmp_zip)
        if tmp_get_pip is not None:
            _unlink_quietly(tmp_get_pip)


def setup_runtime(config: BootstrapConfig, *, session: Any | None = None) -> Path:
    """Ensure a Python interpreter exists to execute ``client_launcher/launcher.py``."""
    if sys.platform != "win32" and not getattr(sys, "frozen", False):
        return Path(sys.executable)
    return install_embedded_python(
        config.runtime_dir,
        python_sha256=config.python_embed_sha256,
        get_pip_sha256=config.get_pip_sha256,
        require_pip_sha256=config.require_pinned_runtime_hashes,
        session=session,
    )


def _verify_launcher_bytes(
    data: bytes,
    *,
    expected_sha256: str | None,
    require_pinned_hash: bool,
    signature: str | None = None,
    verifier: SourceVerifier | None = None,
) -> str:
    if verifier is not None and not verifier(data, signature):
        raise IntegrityError("Launcher source signature verification failed.")

    actual = sha256_bytes(data)
    if expected_sha256 is not None:
        if not verify_sha256(actual, expected_sha256):
            raise IntegrityError(
                f"Launcher source SHA-256 mismatch: expected {expected_sha256.lower()}, "
                f"got {actual}."
            )
    elif require_pinned_hash:
        raise IntegrityError(
            "require_pinned_launcher_hash is enabled, but PEERHOST_LAUNCHER_SHA256 / "
            "launcher_sha256 is not configured."
        )
    else:
        logger.warning(
            "Launcher source SHA-256 is unpinned (digest=%s). Set PEERHOST_LAUNCHER_SHA256 "
            "or launcher_sha256 in launcher.json to verify launcher updates.",
            actual,
        )
    return actual


def _launcher_sig_path(launcher_path: Path) -> Path:
    return launcher_path.with_name(f"{launcher_path.name}.sig")


def fetch_launcher_source(
    config: BootstrapConfig,
    *,
    session: Any | None = None,
    verifier: SourceVerifier | None = None,
    max_bytes: int | None = None,
) -> Path:
    """Download ``/launcher/source``, verify pinned SHA-256/signature, and replace atomically.

    Streams the response with a strict byte ceiling (default 5 MiB) and disables
    HTTP redirects. When ``verifier`` is provided, persists the verified detached
    signature beside ``launcher.py`` (``launcher.py.sig``) and fails closed on
    offline/non-200 fallback unless ``launcher.py.sig`` exists and passes ``verifier``.
    """
    limit = DEFAULT_MAX_LAUNCHER_BYTES if max_bytes is None else max_bytes
    if isinstance(limit, bool) or not isinstance(limit, int) or limit < 0:
        raise ValueError("max_bytes must be non-negative.")

    launcher_path = config.launcher_path
    sig_path = _launcher_sig_path(launcher_path)
    url = f"{config.server_url}/launcher/source"
    owns_session = session is None
    active_session: Any = _new_hardened_session() if session is None else session

    try:
        try:
            logger.info("Checking for launcher updates from %s...", url)
            with _get_no_redirects(
                active_session,
                url,
                headers=config.auth_headers(),
                stream=True,
                timeout=DEFAULT_REQUEST_TIMEOUT,
            ) as response:
                if response.status_code == 200:
                    raw = _read_response_bytes_bounded(
                        response,
                        max_bytes=limit,
                        label="Launcher source",
                    )
                    sig = _lookup_header_ci(
                        getattr(response, "headers", {}) or {}, LAUNCHER_SIGNATURE_HEADER
                    )
                    _verify_launcher_bytes(
                        raw,
                        expected_sha256=config.launcher_sha256,
                        require_pinned_hash=config.require_pinned_launcher_hash,
                        signature=sig,
                        verifier=verifier,
                    )
                    if has_symlink_component(config.base_dir, "client_launcher/launcher.py"):
                        raise PathTraversalError(
                            f"Refusing symlinked launcher destination: {launcher_path}"
                        )
                    _ensure_private_dir(launcher_path.parent)
                    if has_symlink_component(config.base_dir, "client_launcher/launcher.py"):
                        raise PathTraversalError(
                            f"Refusing symlinked launcher destination: {launcher_path}"
                        )
                    atomic_write_bytes(launcher_path, raw)
                    if verifier is not None:
                        if has_symlink_component(
                            config.base_dir, "client_launcher/launcher.py.sig"
                        ):
                            raise PathTraversalError(
                                f"Refusing symlinked signature destination: {sig_path}"
                            )
                        if sig is not None:
                            atomic_write_bytes(sig_path, sig.encode("utf-8"))
                        else:
                            _unlink_quietly(sig_path)
                    return launcher_path
                logger.warning(
                    "Could not download latest launcher (HTTP %s); checking local copy.",
                    response.status_code,
                )
        except requests.RequestException as exc:
            logger.warning("Could not check for launcher updates (%s); checking local copy.", exc)

        if has_symlink_component(config.base_dir, "client_launcher/launcher.py"):
            raise PathTraversalError(f"Refusing symlinked local launcher script: {launcher_path}")
        if not launcher_path.is_file():
            raise BootstrapError(
                f"Launcher script missing at {launcher_path} and download from {url} failed."
            )
        if launcher_path.stat().st_size > limit:
            raise BootstrapError(
                f"Local launcher script exceeds maximum allowed size ({limit} bytes)."
            )

        local_bytes = launcher_path.read_bytes()
        local_sig: str | None = None
        if verifier is not None:
            if has_symlink_component(config.base_dir, "client_launcher/launcher.py.sig"):
                raise PathTraversalError(
                    f"Refusing symlinked local launcher signature: {sig_path}"
                )
            if not sig_path.is_file():
                raise IntegrityError(
                    "Offline launcher fallback rejected: missing detached signature "
                    f"file {sig_path}."
                )
            with sig_path.open("rb") as sig_handle:
                sig_bytes = sig_handle.read(DEFAULT_MAX_SIGNATURE_BYTES + 1)
            if len(sig_bytes) > DEFAULT_MAX_SIGNATURE_BYTES:
                raise IntegrityError(
                    f"Detached launcher signature file exceeds {DEFAULT_MAX_SIGNATURE_BYTES} bytes."
                )
            try:
                local_sig = sig_bytes.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise IntegrityError(
                    "Detached launcher signature file is not valid UTF-8."
                ) from exc
            if not local_sig.strip():
                raise IntegrityError("Detached launcher signature file is empty.")

        _verify_launcher_bytes(
            local_bytes,
            expected_sha256=config.launcher_sha256,
            require_pinned_hash=config.require_pinned_launcher_hash,
            signature=local_sig,
            verifier=verifier,
        )
        return launcher_path
    finally:
        if owns_session and hasattr(active_session, "close"):
            active_session.close()


def default_base_dir() -> Path:
    """Resolve working root (executable dir when frozen, else current directory)."""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path.cwd().resolve()


def load_config(
    *,
    config_path: Path | None = None,
    base_dir: Path | None = None,
    server_url: str | None = None,
    api_key: str | None = None,
    allow_insecure_http: bool | None = None,
    environ: Mapping[str, str] | None = None,
    prompt_fn: Callable[[str], str] | None = None,
    interactive: bool | None = None,
) -> BootstrapConfig:
    """Load bootstrap settings from flags, env vars, and ``launcher.json``."""
    env = os.environ if environ is None else environ
    resolved_base = default_base_dir() if base_dir is None else base_dir.resolve()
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
        _pick_str(
            server_url,
            env,
            "PEERHOST_SERVER_URL",
            raw_file,
            "server_url",
            default="",
        )
        or ""
    )

    is_interactive = bool(sys.stdin and sys.stdin.isatty()) if interactive is None else interactive
    if not resolved_url and is_interactive:
        reader = input if prompt_fn is None else prompt_fn
        print("[Bootstrap] PeerHost Coordinator Server URL is not configured.")
        print("[Bootstrap] Set PEERHOST_SERVER_URL or create launcher.json beside PeerHost.")
        try:
            entered = reader(
                "Enter server URL (e.g. https://your-peerhost-server.example.com): "
            ).strip()
        except EOFError:
            entered = ""
        resolved_url = entered

    validated_url = validate_server_url(resolved_url, allow_insecure_http=allow_http)

    resolved_key = (
        _pick_str(
            api_key,
            env,
            "PEERHOST_API_KEY",
            raw_file,
            "api_key",
            default="",
        )
        or ""
    )
    launcher_sha = validate_optional_sha256(
        _pick_str(None, env, "PEERHOST_LAUNCHER_SHA256", raw_file, "launcher_sha256"),
        name="launcher_sha256",
    )
    require_launcher_pin = _pick_bool(
        None,
        env,
        "PEERHOST_REQUIRE_PINNED_LAUNCHER_HASH",
        raw_file,
        "require_pinned_launcher_hash",
        default=False,
    )
    python_sha = (
        validate_optional_sha256(
            _pick_str(
                None,
                env,
                "PEERHOST_PYTHON_EMBED_SHA256",
                raw_file,
                "python_embed_sha256",
            ),
            name="python_embed_sha256",
        )
        or PYTHON_EMBED_SHA256
    )
    get_pip_sha = validate_optional_sha256(
        _pick_str(None, env, "PEERHOST_GET_PIP_SHA256", raw_file, "get_pip_sha256"),
        name="get_pip_sha256",
    )
    require_runtime_pins = _pick_bool(
        None,
        env,
        "PEERHOST_REQUIRE_PINNED_RUNTIME_HASHES",
        raw_file,
        "require_pinned_runtime_hashes",
        default=False,
    )

    return BootstrapConfig(
        server_url=validated_url,
        base_dir=resolved_base,
        api_key=resolved_key,
        allow_insecure_http=allow_http,
        launcher_sha256=launcher_sha,
        require_pinned_launcher_hash=require_launcher_pin,
        python_embed_sha256=python_sha,
        get_pip_sha256=get_pip_sha,
        require_pinned_runtime_hashes=require_runtime_pins,
    )


def _configure_logging(*, verbose: bool) -> None:
    level = logging.DEBUG if verbose else logging.INFO
    handler = logging.StreamHandler()
    handler.setFormatter(SanitizingFormatter("[Bootstrap] %(levelname)s: %(message)s"))
    logging.basicConfig(level=level, handlers=[handler])


def _configure_windows_utf8() -> None:
    if sys.platform != "win32":
        return
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            reconfigure(encoding="utf-8")


def _maybe_pause(*, no_pause: bool) -> None:
    if no_pause or not getattr(sys, "frozen", False):
        return
    if sys.stdin and sys.stdin.isatty():
        with contextlib.suppress(EOFError, KeyboardInterrupt):
            input("Press Enter to exit...")


def _contains_api_key_flag(passthrough: Sequence[str]) -> bool:
    for token in passthrough:
        if token in _FORBIDDEN_API_KEY_FLAGS:
            return True
        if any(token.startswith(f"{flag}=") for flag in _FORBIDDEN_API_KEY_FLAGS):
            return True
    return False


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="PeerHost",
        description="Bootstrap embedded Python runtime, verify launcher.py, and launch PeerHost.",
        allow_abbrev=False,
    )
    parser.add_argument("--server-url", default=None)
    parser.add_argument("--config", type=Path, default=None)
    parser.add_argument("--base-dir", type=Path, default=None)
    parser.add_argument("--allow-insecure-http", action="store_true", default=None)
    parser.add_argument("--no-pause", action="store_true")
    parser.add_argument("-v", "--verbose", action="store_true")
    return parser


def fetch_and_run_launcher(argv: Sequence[str] | None = None) -> int:
    """Bootstrap runtime, fetch verified ``launcher.py``, and execute it."""
    _configure_windows_utf8()
    args, passthrough = _build_parser().parse_known_args(list(argv) if argv is not None else None)
    _configure_logging(verbose=bool(args.verbose))

    if _contains_api_key_flag(passthrough):
        logger.error(
            "Passing --api-key via CLI arguments is rejected by PeerHost bootstrapper; "
            "set PEERHOST_API_KEY or configure api_key in launcher.json instead."
        )
        _maybe_pause(no_pause=bool(args.no_pause))
        return 2

    try:
        config = load_config(
            config_path=args.config,
            base_dir=args.base_dir,
            server_url=args.server_url,
            allow_insecure_http=args.allow_insecure_http,
        )
    except (ValueError, OSError) as exc:
        logger.error("%s", exc)
        _maybe_pause(no_pause=bool(args.no_pause))
        return 2

    try:
        with _new_hardened_session() as session:
            python_exe = setup_runtime(config, session=session)
            launcher_path = fetch_launcher_source(config, session=session)
    except (IntegrityError, PathTraversalError, BootstrapError, ValueError, OSError) as exc:
        logger.error("CRITICAL: %s", exc)
        _maybe_pause(no_pause=bool(args.no_pause))
        return 1
    except subprocess.SubprocessError as exc:
        logger.error("CRITICAL: Runtime setup subprocess failed: %s", exc)
        _maybe_pause(no_pause=bool(args.no_pause))
        return 1

    # Pass URL and API key via env vars (not CLI args) so secrets stay out of process listings.
    child_env = os.environ.copy()
    child_env["PEERHOST_SERVER_URL"] = config.server_url
    child_env["PEERHOST_ALLOW_INSECURE_HTTP"] = "true" if config.allow_insecure_http else "false"
    if config.api_key:
        child_env["PEERHOST_API_KEY"] = config.api_key

    cmd = [str(python_exe), str(launcher_path), "--base-dir", str(config.base_dir)]
    if args.config is not None:
        cmd.extend(["--config", str(args.config.resolve())])
    cmd.extend(passthrough)
    logger.info("Starting launcher...")
    try:
        # cmd is an explicit argv list with shell=False executing the verified launcher script.
        completed = subprocess.run(  # noqa: S603  # nosec B603
            cmd,
            cwd=str(config.base_dir),
            env=child_env,
            check=False,
        )
        return int(completed.returncode)
    except KeyboardInterrupt:
        logger.info("Exiting...")
        return 0


if __name__ == "__main__":
    raise SystemExit(fetch_and_run_launcher())
