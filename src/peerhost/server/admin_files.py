"""Confined Admin Console file manager, chunked uploader, JAR metadata inspector, and player lists.

Every path operation enforces strict containment under ``world_dir`` via
:func:`peerhost.shared.paths.resolve_within` with ``reject_symlinks=True``, refuses
POSIX hardlinks (``st_nlink > 1``), FIFOs, sockets, and device nodes (re-checked
immediately prior to ``os.replace``, ``os.unlink``, ``os.rename``, and ``os.rmdir``),
and enforces :class:`peerhost.shared.policy.SyncPolicy` admin hard-deny rules.
"""

from __future__ import annotations

import contextlib
import fnmatch
import hashlib
import ipaddress
import json
import os
import re
import secrets
import stat
import tempfile
import threading
import time
import tomllib
import urllib.parse
import uuid
import zipfile
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, BinaryIO, Literal, NoReturn

import yaml

from peerhost.shared.anvil import is_mca_path
from peerhost.shared.files import (
    HASH_CHUNK_SIZE,
    atomic_write_json,
    unlink_quietly,
    validate_blake3_hex,
    verify_blake3,
)
from peerhost.shared.paths import (
    PathTraversalError,
    has_symlink_component,
    normalize_rel_path,
    resolve_within,
    sanitize_terminal_text,
)
from peerhost.shared.policy import DEFAULT_SYNC_POLICY, SyncPolicy

MAX_INLINE_EDIT_BYTES: int = 2 * 1024 * 1024  # 2 MiB
MAX_CHUNK_BYTES: int = 4 * 1024 * 1024  # 4 MiB
MAX_UPLOAD_CHUNKS: int = 4096
MAX_CONCURRENT_UPLOAD_SESSIONS: int = 16
MAX_PENDING_UPLOAD_BYTES: int = 512 * 1024 * 1024  # 512 MiB
UPLOAD_SESSION_TTL_SECONDS: float = 3600.0  # 1 hour
WORLD_USAGE_CACHE_TTL_SECONDS: float = 5.0
DEFAULT_MAX_UPLOAD_BYTES: int = 512 * 1024 * 1024  # 512 MiB
MAX_ADDON_JAR_BYTES: int = 256 * 1024 * 1024  # 256 MiB
MAX_JAR_ENTRIES: int = 20_000  # amendment #16
MAX_JAR_DESCRIPTOR_BYTES: int = 256 * 1024  # 256 KiB
MAX_JAR_DESCRIPTOR_READ: int = MAX_JAR_DESCRIPTOR_BYTES + 1  # 262,145 bytes
MAX_ADDON_DESCRIPTION_CHARS: int = 1000
MAX_ADDON_FIELD_CHARS: int = 256
MAX_ADDON_URL_CHARS: int = 512
ZIP_LOCAL_HEADER_MAGIC: bytes = b"PK\x03\x04"

UPLOAD_ID_RE: re.Pattern[str] = re.compile(r"^[0-9a-f]{32}$", re.ASCII)
MC_USERNAME_RE: re.Pattern[str] = re.compile(r"^[A-Za-z0-9_]{1,16}$", re.ASCII)
_CONTROL_CHAR_RE: re.Pattern[str] = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_UNICODE_ESCAPE_RE: re.Pattern[str] = re.compile(r"\\u([0-9a-fA-F]{4})")
_PROPERTIES_LINE_SPLIT_RE: re.Pattern[str] = re.compile(r"\r\n|\n|\r")
_TEMP_PREFIX: str = ".ph-"
_TEMP_SUFFIX: str = ".tmp"
_POSIX_TYPE_MASK: int = 0o170000
_ALLOWED_ZIP_POSIX_TYPES: frozenset[int] = frozenset({0, stat.S_IFREG})
_EXTRA_DENIED_BASENAMES: tuple[str, ...] = ("frp*.toml", "frp*.ini")

EDITABLE_TEXT_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".properties",
        ".json",
        ".yml",
        ".yaml",
        ".txt",
        ".toml",
        ".cfg",
        ".conf",
        ".mcmeta",
        ".ini",
        ".md",
    }
)

FilePolicyKind = Literal["mutable", "readonly", "restricted", "ignored"]
TextFileFormat = Literal["properties", "json", "yaml", "toml", "text"]
AddonKind = Literal["plugins", "mods"]
AddonLoader = Literal[
    "paper",
    "spigot",
    "bukkit",
    "fabric",
    "quilt",
    "neoforge",
    "forge",
    "velocity",
    "bungee",
    "unknown",
]
PlayerListName = Literal["whitelist", "ops", "banned-players", "banned-ips"]

PLAYER_LIST_FILES: dict[PlayerListName, str] = {
    "whitelist": "whitelist.json",
    "ops": "ops.json",
    "banned-players": "banned-players.json",
    "banned-ips": "banned-ips.json",
}

JAR_DESCRIPTOR_PRIORITY: tuple[tuple[str, AddonLoader], ...] = (
    ("paper-plugin.yml", "paper"),
    ("plugin.yml", "spigot"),
    ("fabric.mod.json", "fabric"),
    ("quilt.mod.json", "quilt"),
    ("META-INF/neoforge.mods.toml", "neoforge"),
    ("META-INF/mods.toml", "forge"),
)
_MANIFEST_ENTRY_NAME: str = "META-INF/MANIFEST.MF"
_PROXY_DESCRIPTOR_NAMES: tuple[tuple[str, AddonLoader], ...] = (
    ("velocity-plugin.json", "velocity"),
    ("bungee.yml", "bungee"),
)
_TRACKED_JAR_ENTRIES_FOLDED: dict[str, str] = {
    name.casefold(): name
    for name in (
        *(item[0] for item in JAR_DESCRIPTOR_PRIORITY),
        _MANIFEST_ENTRY_NAME,
        *(item[0] for item in _PROXY_DESCRIPTOR_NAMES),
    )
}
_VALID_ADDON_KINDS: frozenset[str] = frozenset({"plugins", "mods"})


class AdminFileError(Exception):
    """Base domain exception for Admin File Manager operations."""

    status_code: int = 400
    code: str = "ADMIN_FILE_ERROR"

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = None,
        code: str | None = None,
    ) -> None:
        super().__init__(message)
        if status_code is not None:
            self.status_code = status_code
        if code is not None:
            self.code = code


class AdminPathError(AdminFileError):
    """Raised on traversal attempts, symlinks, hardlinks, special files, or invalid IDs."""

    status_code = 400
    code = "INVALID_PATH"


class AdminPolicyDeniedError(AdminFileError):
    """Raised when an Admin Console path fails hard-deny or executable/JAR policy checks."""

    status_code = 403
    code = "POLICY_DENIED"


class AdminFileNotFoundError(AdminFileError):
    """Raised when a requested file, directory, upload session, or player entry is absent."""

    status_code = 404
    code = "NOT_FOUND"


class AdminConflictError(AdminFileError):
    """Raised on destination collision, non-empty delete without recursive, or mtime mismatch."""

    status_code = 409
    code = "CONFLICT"


class LiveWorldConflictError(AdminConflictError):
    """Raised when mutating or deleting a live ``.mca``/``.mcc`` file while a Host lease is held."""

    status_code = 409
    code = "LIVE_WORLD_CONFLICT"


class AdminPayloadTooLargeError(AdminFileError):
    """Raised when inline content, chunk payload, JAR, or file size exceeds configured bounds."""

    status_code = 413
    code = "PAYLOAD_TOO_LARGE"


class AdminTooManyUploadsError(AdminFileError):
    """Raised when concurrent pending chunked upload sessions reach capacity."""

    status_code = 429
    code = "TOO_MANY_UPLOADS"


class AdminQuotaExceededError(AdminFileError):
    """Raised when aggregate world or pending upload byte/file quotas would be exceeded."""

    status_code = 507
    code = "QUOTA_EXCEEDED"


class AdminValidationError(AdminFileError):
    """Raised when text syntax, ``server.properties``, JAR metadata, or player data is invalid."""

    status_code = 400
    code = "VALIDATION_ERROR"

    def __init__(
        self,
        message: str,
        *,
        line: int | None = None,
        column: int | None = None,
        code: str | None = None,
    ) -> None:
        super().__init__(message, code=code)
        self.line = line
        self.column = column


@dataclass(frozen=True, slots=True)
class FileEntry:
    """Single file or directory row inside an Admin Console directory listing."""

    name: str
    path: str
    is_dir: bool
    size_bytes: int
    modified_at: str
    mtime_ns: int
    policy: FilePolicyKind
    editable: bool

    def to_dict(self) -> dict[str, Any]:
        """Serialize to JSON-compatible dict matching the Admin API contract."""
        return {
            "name": self.name,
            "path": self.path,
            "is_dir": self.is_dir,
            "size_bytes": self.size_bytes,
            "modified_at": self.modified_at,
            "mtime_ns": self.mtime_ns,
            "policy": self.policy,
            "editable": self.editable,
        }


@dataclass(frozen=True, slots=True)
class DirectoryListing:
    """Listing payload for a directory beneath ``world_dir``."""

    path: str
    parent: str | None
    entries: tuple[FileEntry, ...]
    world_bytes: int
    world_files: int
    max_world_bytes: int | None
    max_world_files: int | None
    active_host_locked: bool

    def to_dict(self) -> dict[str, Any]:
        """Serialize to JSON-compatible dict matching the Admin API contract."""
        return {
            "path": self.path,
            "parent": self.parent,
            "entries": [entry.to_dict() for entry in self.entries],
            "world_bytes": self.world_bytes,
            "world_files": self.world_files,
            "max_world_bytes": self.max_world_bytes,
            "max_world_files": self.max_world_files,
            "active_host_locked": self.active_host_locked,
        }


@dataclass(frozen=True, slots=True)
class TextFileContent:
    """UTF-8 text file payload for the inline Admin Console editor."""

    path: str
    content: str
    size_bytes: int
    mtime_ns: int
    encoding: str
    policy: FilePolicyKind
    format: TextFileFormat

    def to_dict(self) -> dict[str, Any]:
        """Serialize to JSON-compatible dict matching the Admin API contract."""
        return {
            "path": self.path,
            "content": self.content,
            "size_bytes": self.size_bytes,
            "mtime_ns": self.mtime_ns,
            "encoding": self.encoding,
            "policy": self.policy,
            "format": self.format,
        }


@dataclass(frozen=True, slots=True)
class WriteFileResult:
    """Result returned after saving an inline text file."""

    path: str
    size_bytes: int
    mtime_ns: int


@dataclass(frozen=True, slots=True)
class DeleteResult:
    """Result returned after deleting a file or validated directory subtree."""

    deleted: str
    count: int


@dataclass(frozen=True, slots=True)
class UploadInitResult:
    """Result returned when initializing a chunked upload session."""

    upload_id: str
    chunk_size: int
    expected_chunks: int


@dataclass(frozen=True, slots=True)
class UploadChunkResult:
    """Result returned after writing one chunk to a pending upload session."""

    upload_id: str
    chunk_index: int
    received_bytes: int


@dataclass(frozen=True, slots=True)
class UploadCompleteResult:
    """Result returned after atomically assembling and placing a chunked upload."""

    path: str
    size_bytes: int
    mtime_ns: int


@dataclass(frozen=True, slots=True)
class AddonMetadata:
    """Sanitized metadata parsed read-only from a Minecraft plugin or mod ``.jar`` archive."""

    id: str | None
    name: str
    version: str | None
    loader: AddonLoader
    descriptor: str | None
    main: str | None
    description: str | None
    authors: tuple[str, ...]
    api_version: str | None
    license: str | None
    dependencies: tuple[str, ...]
    homepage: str | None
    source_url: str | None
    environment: str | None
    is_client_only: bool
    is_proxy_plugin: bool
    warnings: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class AddonItem:
    """On-disk addon entry combining filesystem metadata with parsed :class:`AddonMetadata`."""

    filename: str
    enabled: bool
    size_bytes: int
    modified_at: str
    metadata: AddonMetadata

    def to_dict(self) -> dict[str, Any]:
        """Serialize to JSON-compatible dict matching the Admin API contract."""
        meta = self.metadata
        return {
            "filename": self.filename,
            "enabled": self.enabled,
            "size_bytes": self.size_bytes,
            "modified_at": self.modified_at,
            "id": meta.id,
            "name": meta.name,
            "version": meta.version,
            "loader": meta.loader,
            "descriptor": meta.descriptor,
            "description": meta.description,
            "authors": list(meta.authors),
            "api_version": meta.api_version,
            "license": meta.license,
            "dependencies": list(meta.dependencies),
            "homepage": meta.homepage,
            "source_url": meta.source_url,
            "environment": meta.environment,
            "is_client_only": meta.is_client_only,
            "is_proxy_plugin": meta.is_proxy_plugin,
            "warnings": list(meta.warnings),
        }


class _NoAliasSafeLoader(yaml.SafeLoader):
    """``yaml.SafeLoader`` subclass blocking YAML anchors and aliases (billion-laughs guard)."""

    def compose_node(self, parent: yaml.Node | None, index: Any) -> yaml.Node | None:
        if self.check_event(yaml.AliasEvent):
            event = self.peek_event()
            raise yaml.composer.ComposerError(
                None,
                None,
                "YAML aliases are disallowed for security reasons.",
                event.start_mark,
            )
        event = self.peek_event()
        if getattr(event, "anchor", None) is not None:
            raise yaml.composer.ComposerError(
                None,
                None,
                "YAML anchors are disallowed for security reasons.",
                event.start_mark,
            )
        return super().compose_node(parent, index)


def safe_load_yaml_no_aliases(text: str) -> Any:
    """Parse a single YAML document strictly without anchors, aliases, or unsafe tags."""
    loader = _NoAliasSafeLoader(text)
    try:
        return loader.get_single_data()
    except RecursionError as exc:
        raise AdminValidationError("YAML content exceeds maximum nesting depth.") from exc
    finally:
        loader.dispose()


def _reject_json_constant(token: str) -> NoReturn:
    raise ValueError(f"Non-standard JSON constant {token!r} is disallowed.")


def safe_load_json_strict(text: str) -> Any:
    """Parse JSON while rejecting non-standard ``NaN``, ``Infinity``, and ``-Infinity`` tokens."""
    try:
        return json.loads(text, parse_constant=_reject_json_constant)
    except RecursionError as exc:
        raise AdminValidationError("JSON content exceeds maximum nesting depth.") from exc


def _format_utc_iso(mtime_ns: int) -> str:
    return datetime.fromtimestamp(mtime_ns / 1_000_000_000, tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _is_temp_name(name: str) -> bool:
    return name.startswith(_TEMP_PREFIX) and name.endswith(_TEMP_SUFFIX)


def _is_live_region_path(rel_path: str) -> bool:
    if is_mca_path(rel_path):
        return True
    basename = rel_path.rsplit("/", 1)[-1].casefold()
    return basename.endswith((".mca", ".mcc"))


def _matches_extra_denied(normalized_rel: str) -> bool:
    basename = normalized_rel.rsplit("/", 1)[-1].casefold()
    return any(fnmatch.fnmatchcase(basename, pat) for pat in _EXTRA_DENIED_BASENAMES)


def _format_for_extension(suffix: str) -> TextFileFormat:
    folded = suffix.casefold()
    if folded == ".properties":
        return "properties"
    if folded in (".json", ".mcmeta"):
        return "json"
    if folded in (".yml", ".yaml"):
        return "yaml"
    if folded == ".toml":
        return "toml"
    return "text"


def _extension_of(normalized_rel: str) -> str:
    basename = normalized_rel.rsplit("/", 1)[-1]
    dot = basename.rfind(".")
    if dot <= 0:
        return ""
    return basename[dot:].casefold()


def _unescape_properties_key(raw_key: str) -> str:
    """Decode Java ``.properties`` backslash and ``\\uXXXX`` escapes inside a key."""

    def _replace_unicode(match: re.Match[str]) -> str:
        return chr(int(match.group(1), 16))

    decoded = _UNICODE_ESCAPE_RE.sub(_replace_unicode, raw_key)
    out: list[str] = []
    idx = 0
    length = len(decoded)
    while idx < length:
        ch = decoded[idx]
        if ch == "\\" and idx + 1 < length:
            nxt = decoded[idx + 1]
            if nxt == "t":
                out.append("\t")
            elif nxt == "n":
                out.append("\n")
            elif nxt == "r":
                out.append("\r")
            elif nxt == "f":
                out.append("\f")
            else:
                out.append(nxt)
            idx += 2
        else:
            out.append(ch)
            idx += 1
    return "".join(out)


def _has_odd_trailing_backslashes(line: str) -> bool:
    count = 0
    for ch in reversed(line):
        if ch == "\\":
            count += 1
        else:
            break
    return (count % 2) == 1


def _split_properties_key_value(logical_line: str) -> tuple[str, str]:
    """Split a stripped Java ``.properties`` logical line into ``(raw_key, raw_value)``."""
    idx = 0
    length = len(logical_line)
    escaped = False
    while idx < length:
        ch = logical_line[idx]
        if escaped:
            escaped = False
            idx += 1
            continue
        if ch == "\\":
            escaped = True
            idx += 1
            continue
        if ch in ("=", ":", " ", "\t", "\f"):
            break
        idx += 1
    raw_key = logical_line[:idx]
    rest = logical_line[idx:].lstrip(" \t\f")
    if rest.startswith(("=", ":")):
        rest = rest[1:].lstrip(" \t\f")
    return raw_key, rest


def validate_server_properties_no_rcon_password(content: str) -> None:
    """Reject any non-empty ``rcon.password`` entry in ``server.properties`` (amendment #9 / T1).

    Matches ``java.util.Properties.load()`` line boundaries strictly (``\\r\\n``,
    ``\\n``, ``\\r`` only — never ``splitlines()`` which splits on ``\\f`` and Unicode
    line separators), treats ``\\f`` as whitespace/separator, preserves Unicode
    whitespace values such as ``\\u00a0`` as non-empty, handles case-insensitive keys,
    backslash/``\\uXXXX`` key escapes, and trailing-backslash logical line
    continuations while ignoring ``#`` and ``!`` comment lines.
    """
    lines = _PROPERTIES_LINE_SPLIT_RE.split(content)
    idx = 0
    total = len(lines)
    while idx < total:
        start_line_no = idx + 1
        stripped = lines[idx].lstrip(" \t\f")
        idx += 1
        if not stripped or stripped.startswith(("#", "!")):
            continue

        parts = [stripped]
        while _has_odd_trailing_backslashes(parts[-1]):
            parts[-1] = parts[-1][:-1]
            if idx >= total:
                break
            parts.append(lines[idx].lstrip(" \t\f"))
            idx += 1

        logical = "".join(parts)
        raw_key, raw_value = _split_properties_key_value(logical)
        key = _unescape_properties_key(raw_key).strip(" \t\f").casefold()
        if key == "rcon.password" and bool(raw_value.strip(" \t\f")):
            raise AdminValidationError(
                "Non-empty 'rcon.password' is disallowed in server.properties because "
                "server.properties is synced to all Participants. Leave 'rcon.password=' empty.",
                line=start_line_no,
                code="RCON_PASSWORD_DISALLOWED",
            )


def validate_text_syntax(rel_path: str, content: str) -> None:
    """Validate inline editor syntax for ``.json``, ``.mcmeta``, ``.yml``, ``.yaml``, ``.toml``."""
    suffix = _extension_of(rel_path)
    basename = rel_path.rsplit("/", 1)[-1].casefold()

    if suffix in (".json", ".mcmeta"):
        try:
            safe_load_json_strict(content)
        except json.JSONDecodeError as exc:
            raise AdminValidationError(
                f"Invalid JSON syntax: {exc.msg}.",
                line=exc.lineno,
                column=exc.colno,
            ) from exc
        except (ValueError, RecursionError) as exc:
            raise AdminValidationError(f"Invalid JSON content: {exc}") from exc
    elif suffix in (".yml", ".yaml"):
        try:
            safe_load_yaml_no_aliases(content)
        except yaml.YAMLError as exc:
            mark = getattr(exc, "problem_mark", None)
            line = int(mark.line) + 1 if mark is not None else None
            column = int(mark.column) + 1 if mark is not None else None
            problem = getattr(exc, "problem", None) or str(exc)
            raise AdminValidationError(
                f"Invalid YAML syntax: {problem}",
                line=line,
                column=column,
            ) from exc
        except RecursionError as exc:
            raise AdminValidationError("YAML content exceeds maximum nesting depth.") from exc
    elif suffix == ".toml":
        try:
            tomllib.loads(content)
        except tomllib.TOMLDecodeError as exc:
            msg = str(exc)
            match = re.search(r"\(at line (\d+), column (\d+)\)", msg)
            line = int(match.group(1)) if match else None
            column = int(match.group(2)) if match else None
            raise AdminValidationError(
                f"Invalid TOML syntax: {msg}",
                line=line,
                column=column,
            ) from exc
        except RecursionError as exc:
            raise AdminValidationError("TOML content exceeds maximum nesting depth.") from exc

    if basename == "server.properties":
        validate_server_properties_no_rcon_password(content)


def _inspect_lstat(
    path: Path,
    *,
    allow_dir: bool = False,
    reject_hardlinks: bool = True,
) -> os.stat_result:
    st = os.lstat(path)
    mode = st.st_mode
    if stat.S_ISLNK(mode):
        raise AdminPathError(f"Symlink paths are disallowed: '{path.name}'.")
    if stat.S_ISDIR(mode):
        if not allow_dir:
            raise AdminPathError(f"Path is a directory, expected a regular file: '{path.name}'.")
        return st
    if not stat.S_ISREG(mode):
        raise AdminPathError(
            f"Special filesystem objects (FIFO, socket, device) are disallowed: '{path.name}'."
        )
    if reject_hardlinks and os.name == "posix" and st.st_nlink > 1:
        raise AdminPathError(f"Hardlinked files are disallowed: '{path.name}'.")
    return st


def _is_safe_regular_or_dir_stat(st: os.stat_result) -> bool:
    mode = st.st_mode
    if stat.S_ISLNK(mode):
        return False
    if stat.S_ISDIR(mode):
        return True
    if not stat.S_ISREG(mode):
        return False
    return not (os.name == "posix" and st.st_nlink > 1)


def _ensure_parent_dirs_no_symlink(resolved_base: Path, normalized_rel: str) -> Path:
    parts = normalized_rel.split("/")
    current = resolved_base
    for segment in parts[:-1]:
        current = current / segment
        try:
            st = os.lstat(current)
        except FileNotFoundError:
            current.mkdir()
            continue
        except OSError as exc:
            raise AdminPathError(f"Unable to inspect parent directory '{segment}'.") from exc
        if stat.S_ISLNK(st.st_mode):
            raise AdminPathError(f"Path contains a symlink component: '{normalized_rel}'.")
        if not stat.S_ISDIR(st.st_mode):
            raise AdminConflictError(
                f"Parent path segment '{segment}' conflicts with an existing file."
            )
    return current


def _clean_text(value: Any, *, max_chars: int = MAX_ADDON_FIELD_CHARS) -> str | None:
    if value is None:
        return None
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        text = str(value)
    elif isinstance(value, str):
        text = value
    else:
        return None
    cleaned = sanitize_terminal_text(text, allow_newlines=False).strip()
    if not cleaned:
        return None
    return cleaned[:max_chars]


def _clean_string_list(raw: Any, *, limit: int = 128) -> tuple[str, ...]:
    items: list[str] = []
    seen: set[str] = set()

    def _add(val: Any) -> None:
        if len(items) >= limit:
            return
        cleaned = _clean_text(val)
        if cleaned is not None:
            folded = cleaned.casefold()
            if folded not in seen:
                seen.add(folded)
                items.append(cleaned)

    if isinstance(raw, str):
        for part in raw.split(","):
            _add(part)
    elif isinstance(raw, (list, tuple)):
        for entry in raw:
            if isinstance(entry, Mapping):
                _add(entry.get("name") or entry.get("id") or entry.get("modId"))
            else:
                _add(entry)
    elif isinstance(raw, Mapping):
        for key in raw:
            _add(key)
    return tuple(items)


def _sanitize_http_url(raw: Any) -> str | None:
    """Allow strictly ``http:`` / ``https:`` URLs without control characters."""
    if not isinstance(raw, str):
        return None
    if _CONTROL_CHAR_RE.search(raw):
        return None
    cleaned = raw.strip()
    if not cleaned or len(cleaned) > MAX_ADDON_URL_CHARS:
        return None
    parsed = urllib.parse.urlsplit(cleaned)
    if parsed.scheme.lower() not in ("http", "https"):
        return None
    if not parsed.hostname:
        return None
    return cleaned


def _parse_manifest_implementation_version(raw_bytes: bytes) -> str | None:
    """Extract ``Implementation-Version`` from a JAR ``META-INF/MANIFEST.MF`` payload."""
    text = raw_bytes.decode("utf-8", errors="replace")
    unfolded: list[str] = []
    for raw_line in text.splitlines():
        if raw_line.startswith(" ") and unfolded:
            unfolded[-1] += raw_line[1:]
        else:
            unfolded.append(raw_line)
    for line in unfolded:
        if ":" not in line:
            continue
        key, val = line.split(":", 1)
        if key.strip().casefold() == "implementation-version":
            return _clean_text(val)
    return None


def _read_zip_entry_bounded(
    archive: zipfile.ZipFile,
    info: zipfile.ZipInfo,
    *,
    max_bytes: int = MAX_JAR_DESCRIPTOR_BYTES,
) -> bytes:
    """Stream-read a ZIP entry up to ``max_bytes + 1`` bytes, never trusting ``file_size``."""
    unix_type = (info.external_attr >> 16) & _POSIX_TYPE_MASK
    if unix_type not in _ALLOWED_ZIP_POSIX_TYPES:
        raise AdminValidationError(
            f"JAR archive contains disallowed special descriptor entry: {info.filename!r}."
        )
    try:
        with archive.open(info, "r") as handle:
            data = handle.read(max_bytes + 1)
    except (zipfile.BadZipFile, RuntimeError, OSError, EOFError, ValueError) as exc:
        raise AdminValidationError(
            f"Unable to read JAR descriptor {info.filename!r}: archive entry is invalid."
        ) from exc
    if len(data) > max_bytes:
        raise AdminValidationError(
            f"JAR entry {info.filename!r} exceeds maximum allowed size ({max_bytes} bytes)."
        )
    return data


def _resolve_jar_version(raw_version: str | None, manifest_version: str | None) -> str | None:
    if raw_version is None:
        return None
    if "${file.jarVersion}" in raw_version:
        if manifest_version is None:
            replaced = raw_version.replace("${file.jarVersion}", "").strip()
            return replaced or None
        return _clean_text(raw_version.replace("${file.jarVersion}", manifest_version))
    return raw_version


def _fallback_addon_name(jar_path: Path) -> str:
    name = jar_path.name
    folded = name.casefold()
    if folded.endswith(".jar.disabled"):
        name = name[: -len(".jar.disabled")]
    elif folded.endswith(".jar"):
        name = name[: -len(".jar")]
    return _clean_text(name) or "unknown"


def _normalize_zip_descriptor_name(raw_name: str) -> str:
    cleaned = raw_name.replace("\\", "/")
    while cleaned.startswith("./"):
        cleaned = cleaned[2:]
    return cleaned


def _parse_paper_or_spigot_yml(
    data: bytes,
    *,
    loader: AddonLoader,
    descriptor: str,
    fallback_name: str,
) -> dict[str, Any]:
    try:
        doc = safe_load_yaml_no_aliases(data.decode("utf-8"))
    except (UnicodeDecodeError, yaml.YAMLError) as exc:
        raise AdminValidationError(f"Malformed {descriptor} inside JAR archive.") from exc
    if not isinstance(doc, Mapping):
        raise AdminValidationError(f"{descriptor} must contain a YAML mapping.")

    authors_raw: list[Any] = []
    if doc.get("author") is not None:
        authors_raw.append(doc.get("author"))
    extra_authors = doc.get("authors")
    if isinstance(extra_authors, (list, tuple)):
        authors_raw.extend(extra_authors)
    elif extra_authors is not None:
        authors_raw.append(extra_authors)

    deps: list[Any] = []
    if loader == "paper":
        raw_deps = doc.get("dependencies")
        if isinstance(raw_deps, Mapping):
            for section in ("server", "bootstrap"):
                sub = raw_deps.get(section)
                if isinstance(sub, Mapping):
                    deps.extend(sub.keys())
                elif isinstance(sub, (list, tuple)):
                    deps.extend(sub)
        elif isinstance(raw_deps, (list, tuple)):
            deps.extend(raw_deps)
    else:
        for key in ("depend", "softdepend"):
            val = doc.get(key)
            if isinstance(val, (list, tuple)):
                deps.extend(val)
            elif val is not None:
                deps.append(val)

    name = _clean_text(doc.get("name")) or fallback_name
    return {
        "id": _clean_text(doc.get("name")),
        "name": name,
        "version": _clean_text(doc.get("version")),
        "loader": loader,
        "descriptor": descriptor,
        "main": _clean_text(doc.get("main")),
        "description": _clean_text(doc.get("description"), max_chars=MAX_ADDON_DESCRIPTION_CHARS),
        "authors": _clean_string_list(authors_raw),
        "api_version": _clean_text(doc.get("api-version")),
        "license": _clean_text(doc.get("license")),
        "dependencies": _clean_string_list(deps),
        "homepage": _sanitize_http_url(doc.get("website") or doc.get("homepage")),
        "source_url": _sanitize_http_url(doc.get("source") or doc.get("sources")),
        "environment": None,
    }


def _parse_fabric_mod_json(data: bytes, *, fallback_name: str) -> dict[str, Any]:
    try:
        doc = safe_load_json_strict(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise AdminValidationError("Malformed fabric.mod.json inside JAR archive.") from exc
    if not isinstance(doc, Mapping):
        raise AdminValidationError("fabric.mod.json must contain a JSON object.")

    mod_id = _clean_text(doc.get("id"))
    name = _clean_text(doc.get("name")) or mod_id or fallback_name
    raw_license = doc.get("license")
    license_str: str | None
    if isinstance(raw_license, (list, tuple)):
        parts = _clean_string_list(raw_license, limit=16)
        license_str = ", ".join(parts)[:MAX_ADDON_FIELD_CHARS] if parts else None
    else:
        license_str = _clean_text(raw_license)

    contact = doc.get("contact")
    homepage = None
    source_url = None
    if isinstance(contact, Mapping):
        homepage = _sanitize_http_url(contact.get("homepage") or contact.get("website"))
        source_url = _sanitize_http_url(contact.get("sources") or contact.get("source"))

    env = _clean_text(doc.get("environment"))
    return {
        "id": mod_id,
        "name": name,
        "version": _clean_text(doc.get("version")),
        "loader": "fabric",
        "descriptor": "fabric.mod.json",
        "main": None,
        "description": _clean_text(doc.get("description"), max_chars=MAX_ADDON_DESCRIPTION_CHARS),
        "authors": _clean_string_list(doc.get("authors")),
        "api_version": None,
        "license": license_str,
        "dependencies": _clean_string_list(doc.get("depends")),
        "homepage": homepage,
        "source_url": source_url,
        "environment": env.casefold() if env is not None else None,
    }


def _parse_quilt_mod_json(data: bytes, *, fallback_name: str) -> dict[str, Any]:
    try:
        doc = safe_load_json_strict(data.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise AdminValidationError("Malformed quilt.mod.json inside JAR archive.") from exc
    if not isinstance(doc, Mapping):
        raise AdminValidationError("quilt.mod.json must contain a JSON object.")

    ql = doc.get("quilt_loader")
    ql_map: Mapping[str, Any] = ql if isinstance(ql, Mapping) else {}
    meta_raw = ql_map.get("metadata")
    meta: Mapping[str, Any] = meta_raw if isinstance(meta_raw, Mapping) else {}

    mod_id = _clean_text(ql_map.get("id"))
    name = _clean_text(meta.get("name")) or mod_id or fallback_name

    raw_license = meta.get("license")
    license_str: str | None
    if isinstance(raw_license, Mapping):
        license_str = _clean_text(raw_license.get("id") or raw_license.get("name"))
    elif isinstance(raw_license, (list, tuple)):
        parts = _clean_string_list(raw_license, limit=16)
        license_str = ", ".join(parts)[:MAX_ADDON_FIELD_CHARS] if parts else None
    else:
        license_str = _clean_text(raw_license)

    contact = meta.get("contact")
    homepage = None
    source_url = None
    if isinstance(contact, Mapping):
        homepage = _sanitize_http_url(contact.get("homepage") or contact.get("website"))
        source_url = _sanitize_http_url(contact.get("sources") or contact.get("source"))

    mc_section = doc.get("minecraft")
    raw_env = mc_section.get("environment") if isinstance(mc_section, Mapping) else None
    env = _clean_text(raw_env)

    return {
        "id": mod_id,
        "name": name,
        "version": _clean_text(ql_map.get("version")),
        "loader": "quilt",
        "descriptor": "quilt.mod.json",
        "main": None,
        "description": _clean_text(meta.get("description"), max_chars=MAX_ADDON_DESCRIPTION_CHARS),
        "authors": _clean_string_list(meta.get("contributors")),
        "api_version": None,
        "license": license_str,
        "dependencies": _clean_string_list(ql_map.get("depends")),
        "homepage": homepage,
        "source_url": source_url,
        "environment": env.casefold() if env is not None else None,
    }


def _parse_forge_mods_toml(
    data: bytes,
    *,
    loader: AddonLoader,
    descriptor: str,
    manifest_version: str | None,
    fallback_name: str,
) -> dict[str, Any]:
    try:
        doc = tomllib.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, tomllib.TOMLDecodeError, RecursionError) as exc:
        raise AdminValidationError(f"Malformed {descriptor} inside JAR archive.") from exc

    mods_list = doc.get("mods")
    first_mod: Mapping[str, Any] = {}
    if isinstance(mods_list, list) and mods_list and isinstance(mods_list[0], Mapping):
        first_mod = mods_list[0]

    mod_id = _clean_text(first_mod.get("modId"))
    name = _clean_text(first_mod.get("displayName")) or mod_id or fallback_name
    raw_version = _clean_text(first_mod.get("version"))
    resolved_version = _resolve_jar_version(raw_version, manifest_version)

    deps_raw: list[Any] = []
    deps_table = doc.get("dependencies")
    if isinstance(deps_table, Mapping):
        key_id = first_mod.get("modId")
        if isinstance(key_id, str) and isinstance(deps_table.get(key_id), list):
            deps_raw.extend(deps_table[key_id])
        else:
            for val in deps_table.values():
                if isinstance(val, list):
                    deps_raw.extend(val)
    elif isinstance(deps_table, list):
        deps_raw.extend(deps_table)

    environment: str | None = None
    if doc.get("clientSideOnly") is True or first_mod.get("clientSideOnly") is True:
        environment = "client"

    homepage = _sanitize_http_url(
        first_mod.get("displayURL") or doc.get("displayURL") or first_mod.get("homepage")
    )
    source_url = _sanitize_http_url(doc.get("issueTrackerURL") or first_mod.get("source"))

    return {
        "id": mod_id,
        "name": name,
        "version": resolved_version,
        "loader": loader,
        "descriptor": descriptor,
        "main": None,
        "description": _clean_text(
            first_mod.get("description"), max_chars=MAX_ADDON_DESCRIPTION_CHARS
        ),
        "authors": _clean_string_list(first_mod.get("authors")),
        "api_version": None,
        "license": _clean_text(doc.get("license")),
        "dependencies": _clean_string_list(deps_raw),
        "homepage": homepage,
        "source_url": source_url,
        "environment": environment,
    }


def _parse_proxy_descriptor(
    data: bytes,
    *,
    loader: AddonLoader,
    descriptor: str,
    fallback_name: str,
) -> dict[str, Any]:
    if descriptor == "velocity-plugin.json":
        try:
            doc = safe_load_json_strict(data.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise AdminValidationError(f"Malformed {descriptor} inside JAR archive.") from exc
    else:
        try:
            doc = safe_load_yaml_no_aliases(data.decode("utf-8"))
        except (UnicodeDecodeError, yaml.YAMLError) as exc:
            raise AdminValidationError(f"Malformed {descriptor} inside JAR archive.") from exc
    if not isinstance(doc, Mapping):
        raise AdminValidationError(f"{descriptor} must contain a mapping/object.")
    mod_id = _clean_text(doc.get("id") or doc.get("name"))
    name = _clean_text(doc.get("name")) or mod_id or fallback_name
    authors_raw = doc.get("authors") if doc.get("authors") is not None else doc.get("author")
    return {
        "id": mod_id,
        "name": name,
        "version": _clean_text(doc.get("version")),
        "loader": loader,
        "descriptor": descriptor,
        "main": _clean_text(doc.get("main")),
        "description": _clean_text(doc.get("description"), max_chars=MAX_ADDON_DESCRIPTION_CHARS),
        "authors": _clean_string_list(authors_raw),
        "api_version": None,
        "license": None,
        "dependencies": _clean_string_list(doc.get("dependencies") or doc.get("depends")),
        "homepage": _sanitize_http_url(doc.get("url") or doc.get("website") or doc.get("homepage")),
        "source_url": None,
        "environment": None,
    }


def parse_jar_metadata(jar_path: Path) -> AddonMetadata:
    """Safely inspect a Minecraft plugin/mod ``.jar`` file read-only without extracting to disk.

    Enforces:
    - regular non-symlink file check via ``os.lstat``
    - ``PK\\x03\\x04`` ZIP local-header magic check
    - central directory entry count ``<= 20,000`` (amendment #16)
    - duplicate descriptor rejection including case-folded / ``./`` aliases (amendment #11)
    - hard ``256 KiB`` (``read(262_145)``) decompression cap on every allowlisted descriptor
      **and** ``META-INF/MANIFEST.MF`` (never trusting ``ZipInfo.file_size``)
    - alias/anchor-disabled ``yaml.SafeLoader`` for YAML descriptors and strict JSON decoding
    - strict ``http:`` / ``https:`` allowlist on extracted URLs
    - control-character stripping and ``description <= 1000`` chars truncation
    """
    try:
        st = os.lstat(jar_path)
    except OSError as exc:
        raise AdminFileNotFoundError(f"JAR file not found: '{jar_path.name}'.") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise AdminPathError(f"JAR path must be a regular non-symlink file: '{jar_path.name}'.")

    try:
        with jar_path.open("rb") as handle:
            magic = handle.read(4)
    except OSError as exc:
        raise AdminValidationError(f"Unable to read JAR file '{jar_path.name}'.") from exc
    if magic != ZIP_LOCAL_HEADER_MAGIC:
        raise AdminValidationError(
            f"Invalid JAR archive '{jar_path.name}': missing ZIP magic header."
        )

    fallback_name = _fallback_addon_name(jar_path)
    try:
        with zipfile.ZipFile(jar_path, "r") as archive:
            infos = archive.infolist()
            if len(infos) > MAX_JAR_ENTRIES:
                raise AdminValidationError(
                    f"JAR archive exceeds maximum allowed ZIP entry count ({MAX_JAR_ENTRIES})."
                )

            matched: dict[str, zipfile.ZipInfo] = {}
            for info in infos:
                if info.is_dir():
                    continue
                normalized_name = _normalize_zip_descriptor_name(info.filename)
                canonical = _TRACKED_JAR_ENTRIES_FOLDED.get(normalized_name.casefold())
                if canonical is None:
                    continue
                if canonical in matched:
                    raise AdminValidationError(
                        f"Duplicate descriptor entry in JAR archive: {canonical!r}."
                    )
                matched[canonical] = info

            manifest_version: str | None = None
            manifest_info = matched.get(_MANIFEST_ENTRY_NAME)
            if manifest_info is not None:
                manifest_bytes = _read_zip_entry_bounded(archive, manifest_info)
                manifest_version = _parse_manifest_implementation_version(manifest_bytes)

            is_proxy_plugin = "bungee.yml" in matched or "velocity-plugin.json" in matched
            parsed: dict[str, Any] | None = None

            for descriptor, loader in JAR_DESCRIPTOR_PRIORITY:
                desc_info = matched.get(descriptor)
                if desc_info is None:
                    continue
                raw_bytes = _read_zip_entry_bounded(archive, desc_info)
                if descriptor in ("paper-plugin.yml", "plugin.yml"):
                    parsed = _parse_paper_or_spigot_yml(
                        raw_bytes,
                        loader=loader,
                        descriptor=descriptor,
                        fallback_name=fallback_name,
                    )
                elif descriptor == "fabric.mod.json":
                    parsed = _parse_fabric_mod_json(raw_bytes, fallback_name=fallback_name)
                elif descriptor == "quilt.mod.json":
                    parsed = _parse_quilt_mod_json(raw_bytes, fallback_name=fallback_name)
                else:
                    parsed = _parse_forge_mods_toml(
                        raw_bytes,
                        loader=loader,
                        descriptor=descriptor,
                        manifest_version=manifest_version,
                        fallback_name=fallback_name,
                    )
                break

            if parsed is None:
                for descriptor, loader in _PROXY_DESCRIPTOR_NAMES:
                    desc_info = matched.get(descriptor)
                    if desc_info is None:
                        continue
                    raw_bytes = _read_zip_entry_bounded(archive, desc_info)
                    parsed = _parse_proxy_descriptor(
                        raw_bytes,
                        loader=loader,
                        descriptor=descriptor,
                        fallback_name=fallback_name,
                    )
                    break
    except zipfile.BadZipFile as exc:
        raise AdminValidationError(
            f"Corrupt or invalid ZIP/JAR archive: '{jar_path.name}'."
        ) from exc

    if parsed is None:
        parsed = {
            "id": None,
            "name": fallback_name,
            "version": manifest_version,
            "loader": "unknown",
            "descriptor": None,
            "main": None,
            "description": None,
            "authors": (),
            "api_version": None,
            "license": None,
            "dependencies": (),
            "homepage": None,
            "source_url": None,
            "environment": None,
        }

    environment: str | None = parsed["environment"]
    is_client_only = environment is not None and environment.casefold() == "client"
    warnings: list[str] = []
    if is_client_only:
        warnings.append("client_only")
    if is_proxy_plugin:
        warnings.append("proxy_plugin")

    return AddonMetadata(
        id=parsed["id"],
        name=parsed["name"],
        version=parsed["version"],
        loader=parsed["loader"],
        descriptor=parsed["descriptor"],
        main=parsed["main"],
        description=parsed["description"],
        authors=parsed["authors"],
        api_version=parsed["api_version"],
        license=parsed["license"],
        dependencies=parsed["dependencies"],
        homepage=parsed["homepage"],
        source_url=parsed["source_url"],
        environment=environment,
        is_client_only=is_client_only,
        is_proxy_plugin=is_proxy_plugin,
        warnings=tuple(warnings),
    )


def _offline_minecraft_uuid(username: str) -> str:
    """Compute Minecraft's standard deterministic offline-mode UUIDv3 for ``username``."""
    digest = bytearray(
        hashlib.md5(f"OfflinePlayer:{username}".encode(), usedforsecurity=False).digest()
    )
    digest[6] = (digest[6] & 0x0F) | 0x30
    digest[8] = (digest[8] & 0x3F) | 0x80
    return str(uuid.UUID(bytes=bytes(digest)))


def _validate_mc_username(raw: Any) -> str:
    if not isinstance(raw, str):
        raise AdminValidationError("Player username must be a string.")
    cleaned = raw.strip()
    if MC_USERNAME_RE.fullmatch(cleaned) is None:
        raise AdminValidationError(
            "Invalid Minecraft username: expected 1..16 ASCII letters, digits, or '_'."
        )
    return cleaned


def _validate_or_derive_uuid(
    raw_uuid: Any,
    username: str,
    *,
    allow_offline_uuid: bool = True,
) -> str:
    if raw_uuid is None or (isinstance(raw_uuid, str) and not raw_uuid.strip()):
        if not allow_offline_uuid:
            raise AdminValidationError(
                "Player UUID is required in online/proxy mode when the player cannot be "
                "resolved from the live proxy or usercache.json (pass uuid explicitly or "
                "set allow_offline_uuid=true).",
                code="UUID_REQUIRED",
            )
        return _offline_minecraft_uuid(username)
    if not isinstance(raw_uuid, str) or _CONTROL_CHAR_RE.search(raw_uuid):
        raise AdminValidationError("Invalid player UUID.")
    try:
        return str(uuid.UUID(raw_uuid.strip()))
    except ValueError as exc:
        raise AdminValidationError(f"Invalid player UUID: {raw_uuid!r}.") from exc


def _normalize_ip_or_cidr(raw_ip: Any) -> str:
    if not isinstance(raw_ip, str) or _CONTROL_CHAR_RE.search(raw_ip):
        raise AdminValidationError("IP/CIDR entry must be a valid string.")
    cleaned = raw_ip.strip()
    if not cleaned or "%" in cleaned or any(ch.isspace() for ch in cleaned):
        raise AdminValidationError(f"Invalid IP or CIDR entry: {raw_ip!r}.")
    try:
        if "/" in cleaned:
            return str(ipaddress.ip_network(cleaned, strict=False))
        return str(ipaddress.ip_address(cleaned))
    except ValueError as exc:
        raise AdminValidationError(f"Invalid IP or CIDR entry: {raw_ip!r}.") from exc


def _validate_upload_id(upload_id: str) -> str:
    if not isinstance(upload_id, str) or UPLOAD_ID_RE.fullmatch(upload_id) is None:
        raise AdminPathError("Invalid upload_id: expected 32 lowercase hexadecimal characters.")
    return upload_id


def _remove_upload_session_dir(session_dir: Path) -> None:
    """Safely remove a flat upload session directory without using ``shutil.rmtree``."""
    try:
        st = os.lstat(session_dir)
    except FileNotFoundError:
        return
    except OSError:
        return
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
        return
    with contextlib.suppress(OSError):
        with os.scandir(session_dir) as entries:
            for entry in entries:
                entry_path = Path(entry.path)
                try:
                    entry_st = os.lstat(entry_path)
                except OSError:
                    continue
                if stat.S_ISLNK(entry_st.st_mode) or stat.S_ISREG(entry_st.st_mode):
                    unlink_quietly(entry_path)
        session_dir.rmdir()


class AdminFileStore:
    """Deep module owning safe Admin Console file, upload, addon, and player-list operations."""

    def __init__(
        self,
        world_dir: Path,
        meta_dir: Path,
        *,
        policy: SyncPolicy = DEFAULT_SYNC_POLICY,
        server_jar: str = "server.jar",
        max_upload_bytes: int = DEFAULT_MAX_UPLOAD_BYTES,
        max_world_bytes: int | None = None,
        max_world_files: int | None = None,
        max_concurrent_uploads: int = MAX_CONCURRENT_UPLOAD_SESSIONS,
        max_pending_upload_bytes: int = MAX_PENDING_UPLOAD_BYTES,
        upload_ttl_seconds: float = UPLOAD_SESSION_TTL_SECONDS,
        usage_cache_ttl_seconds: float = WORLD_USAGE_CACHE_TTL_SECONDS,
        is_host_locked: Callable[[], bool] | None = None,
        on_mutated: Callable[[str], None] | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        if isinstance(max_upload_bytes, bool) or max_upload_bytes < 1:
            raise ValueError("max_upload_bytes must be at least 1.")
        if isinstance(max_concurrent_uploads, bool) or max_concurrent_uploads < 1:
            raise ValueError("max_concurrent_uploads must be at least 1.")
        if isinstance(max_pending_upload_bytes, bool) or max_pending_upload_bytes < 1:
            raise ValueError("max_pending_upload_bytes must be at least 1.")
        if isinstance(upload_ttl_seconds, bool) or upload_ttl_seconds <= 0:
            raise ValueError("upload_ttl_seconds must be positive.")
        if (
            isinstance(usage_cache_ttl_seconds, bool)
            or not isinstance(usage_cache_ttl_seconds, (int, float))
            or usage_cache_ttl_seconds < 0.0
        ):
            raise ValueError("usage_cache_ttl_seconds must be non-negative.")

        self._world_dir = world_dir
        self._meta_dir = meta_dir
        self._uploads_dir = meta_dir / "admin_uploads"
        self._policy = policy
        self._server_jar = server_jar
        self._max_upload_bytes = int(max_upload_bytes)
        self._max_world_bytes = max_world_bytes
        self._max_world_files = max_world_files
        self._max_concurrent_uploads = int(max_concurrent_uploads)
        self._max_pending_upload_bytes = int(max_pending_upload_bytes)
        self._upload_ttl_seconds = float(upload_ttl_seconds)
        self._usage_cache_ttl_seconds = float(usage_cache_ttl_seconds)
        self._is_host_locked = is_host_locked
        self._on_mutated = on_mutated
        self._clock = clock if clock is not None else time.time
        self._upload_lock = threading.Lock()
        self._usage_cache_lock = threading.Lock()
        self._usage_cache: tuple[float, int, int] | None = None
        self._usage_cache_gen: int = 0

    @property
    def world_dir(self) -> Path:
        """Configured root World directory."""
        return self._world_dir

    @property
    def uploads_dir(self) -> Path:
        """Directory under ``meta_dir`` holding pending chunked upload sessions."""
        return self._uploads_dir

    @property
    def policy(self) -> SyncPolicy:
        """Active :class:`SyncPolicy` governing admin hard-deny and upload rules."""
        return self._policy

    @property
    def server_jar(self) -> str:
        """Configured relative path to the Minecraft server JAR."""
        return self._server_jar

    def update_policy(
        self,
        policy: SyncPolicy,
        *,
        server_jar: str | None = None,
        max_upload_bytes: int | None = None,
        max_world_bytes: int | None = None,
        max_world_files: int | None = None,
        update_world_quotas: bool = False,
    ) -> None:
        """Refresh policy and runtime limits (e.g. after ``PATCH /admin/api/settings``)."""
        self._policy = policy
        if server_jar is not None:
            self._server_jar = server_jar
        if max_upload_bytes is not None:
            if isinstance(max_upload_bytes, bool) or max_upload_bytes < 1:
                raise ValueError("max_upload_bytes must be at least 1.")
            self._max_upload_bytes = int(max_upload_bytes)
        if update_world_quotas:
            self._max_world_bytes = max_world_bytes
            self._max_world_files = max_world_files

    def _resolved_world(self) -> Path:
        return self._world_dir.resolve()

    def _host_active(self) -> bool:
        return bool(self._is_host_locked()) if self._is_host_locked is not None else False

    def invalidate_usage_cache(self) -> None:
        """Discard any cached :meth:`compute_world_usage` totals."""
        with self._usage_cache_lock:
            self._usage_cache = None
            self._usage_cache_gen += 1

    def _notify_mutated(self, rel_path: str) -> None:
        self.invalidate_usage_cache()
        if self._on_mutated is not None:
            self._on_mutated(rel_path)

    def _classify_policy(self, rel_path: str) -> FilePolicyKind:
        if self._policy.is_restricted(rel_path):
            return "restricted"
        if self._policy.is_readonly(rel_path):
            return "readonly"
        if self._policy.is_ignored(rel_path):
            return "ignored"
        return "mutable"

    def _check_access(self, normalized: str) -> None:
        allowed, reason = self._policy.can_admin_access(normalized)
        if not allowed:
            raise AdminPolicyDeniedError(reason or f"Access denied: '{normalized}'.")
        if _matches_extra_denied(normalized):
            raise AdminPolicyDeniedError(f"File '{normalized}' is a protected host credential.")

    def _check_upload_policy(self, normalized: str) -> None:
        self._check_access(normalized)
        allowed, reason = self._policy.can_admin_upload(normalized, server_jar=self._server_jar)
        if not allowed:
            raise AdminPolicyDeniedError(reason or f"Upload denied: '{normalized}'.")

    def _resolve_rel(self, rel_path: str) -> tuple[str, Path, Path]:
        try:
            normalized = normalize_rel_path(rel_path)
            resolved_world = self._resolved_world()
            target = resolve_within(resolved_world, normalized, reject_symlinks=True)
        except PathTraversalError as exc:
            raise AdminPathError(str(exc)) from exc
        return normalized, target, resolved_world

    def _check_live_mca(self, rel_path: str, *, force: bool) -> None:
        if not force and _is_live_region_path(rel_path) and self._host_active():
            raise LiveWorldConflictError(
                f"Cannot modify or delete active region file '{rel_path}' while a Host lease "
                "is held. Pass force=true to override."
            )

    def _recheck_no_symlink_and_target(
        self,
        resolved_world: Path,
        normalized: str,
        target: Path,
        *,
        must_exist: bool = False,
        allow_dir: bool = False,
    ) -> os.stat_result | None:
        if has_symlink_component(resolved_world, normalized):
            raise AdminPathError(f"Path contains a symlink component: '{normalized}'.")
        try:
            return _inspect_lstat(target, allow_dir=allow_dir, reject_hardlinks=True)
        except FileNotFoundError as exc:
            if must_exist:
                raise AdminFileNotFoundError(f"File not found: '{normalized}'.") from exc
            return None

    def compute_world_usage(self, use_cache: bool = True) -> tuple[int, int]:
        """Return ``(total_bytes, file_count)`` for regular non-symlink files in ``world_dir``.

        When ``use_cache=True`` (used by directory listings and telemetry), caches totals
        for ``usage_cache_ttl_seconds`` (default 5s) until invalidated by mutations.
        Quota enforcement passes ``use_cache=False`` to read live on-disk totals.
        """
        now = float(self._clock())
        with self._usage_cache_lock:
            if use_cache and self._usage_cache_ttl_seconds > 0.0 and self._usage_cache is not None:
                cached_at, cached_bytes, cached_files = self._usage_cache
                if 0.0 <= (now - cached_at) < self._usage_cache_ttl_seconds:
                    return cached_bytes, cached_files
            gen_before = self._usage_cache_gen

        resolved_world = self._resolved_world()
        if not resolved_world.exists():
            total_bytes = 0
            file_count = 0
        else:
            total_bytes = 0
            file_count = 0
            for root, dirs, files in os.walk(resolved_world, topdown=True, followlinks=False):
                root_path = Path(root)
                kept_dirs: list[str] = []
                for dname in dirs:
                    dpath = root_path / dname
                    try:
                        dst = os.lstat(dpath)
                    except OSError:
                        continue
                    if stat.S_ISDIR(dst.st_mode) and not stat.S_ISLNK(dst.st_mode):
                        kept_dirs.append(dname)
                dirs[:] = kept_dirs
                for fname in files:
                    if _is_temp_name(fname):
                        continue
                    fpath = root_path / fname
                    try:
                        fst = os.lstat(fpath)
                    except OSError:
                        continue
                    if stat.S_ISREG(fst.st_mode) and not stat.S_ISLNK(fst.st_mode):
                        total_bytes += fst.st_size
                        file_count += 1

        with self._usage_cache_lock:
            if self._usage_cache_gen == gen_before:
                self._usage_cache = (float(self._clock()), total_bytes, file_count)
        return total_bytes, file_count

    def _check_world_quota(self, *, delta_bytes: int, delta_files: int) -> None:
        if self._max_world_bytes is None and self._max_world_files is None:
            return
        cur_bytes, cur_files = self.compute_world_usage(use_cache=False)
        if self._max_world_bytes is not None and cur_bytes + delta_bytes > self._max_world_bytes:
            raise AdminQuotaExceededError(
                f"Operation exceeds max_world_bytes quota ({self._max_world_bytes} bytes)."
            )
        if self._max_world_files is not None and cur_files + delta_files > self._max_world_files:
            raise AdminQuotaExceededError(
                f"Operation exceeds max_world_files quota ({self._max_world_files} files)."
            )

    def _open_regular_readonly(self, rel_path: str) -> tuple[BinaryIO, str, os.stat_result]:
        normalized, target, _ = self._resolve_rel(rel_path)
        self._check_access(normalized)
        flags = (
            os.O_RDONLY
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_NONBLOCK", 0)
        )
        try:
            fd = os.open(target, flags)
        except FileNotFoundError as exc:
            raise AdminFileNotFoundError(f"File not found: '{normalized}'.") from exc
        except OSError as exc:
            # ELOOP indicates a symlink leaf under O_NOFOLLOW.
            if getattr(exc, "errno", None) == getattr(os, "ELOOP", 40):
                raise AdminPathError(f"Symlink paths are disallowed: '{normalized}'.") from exc
            raise AdminPathError(f"Unable to open path '{normalized}'.") from exc

        try:
            st = os.fstat(fd)
            if stat.S_ISDIR(st.st_mode):
                raise AdminPathError(f"Path is a directory, expected a file: '{normalized}'.")
            if not stat.S_ISREG(st.st_mode):
                raise AdminPathError(f"Special filesystem objects are disallowed: '{normalized}'.")
            if os.name == "posix" and st.st_nlink > 1:
                raise AdminPathError(f"Hardlinked files are disallowed: '{normalized}'.")
            handle = os.fdopen(fd, "rb")
        except BaseException:
            with contextlib.suppress(OSError):
                os.close(fd)
            raise
        return handle, normalized, st

    def _atomic_write_target_bytes(
        self,
        resolved_world: Path,
        normalized: str,
        target: Path,
        data: bytes,
    ) -> os.stat_result:
        resolved_world.mkdir(parents=True, exist_ok=True)
        parent = _ensure_parent_dirs_no_symlink(resolved_world, normalized)
        tmp_path: Path | None = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="wb",
                dir=parent,
                prefix=_TEMP_PREFIX,
                suffix=_TEMP_SUFFIX,
                delete=False,
            ) as handle:
                tmp_path = Path(handle.name)
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            self._recheck_no_symlink_and_target(resolved_world, normalized, target, allow_dir=False)
            os.replace(tmp_path, target)
            tmp_path = None
        except BaseException:
            if tmp_path is not None:
                unlink_quietly(tmp_path)
            raise
        return _inspect_lstat(target, allow_dir=False, reject_hardlinks=True)

    # ------------------------------------------------------------------
    # Directory browsing & downloads
    # ------------------------------------------------------------------

    def list_directory(self, rel_path: str = "") -> DirectoryListing:
        """List visible, safe files and directories under ``rel_path`` (empty = root)."""
        if not isinstance(rel_path, str):
            raise AdminPathError("Directory path must be a string.")
        stripped = rel_path.strip()
        resolved_world = self._resolved_world()
        if stripped in ("", "."):
            normalized = ""
            parent: str | None = None
            target_dir = resolved_world
            if not target_dir.exists():
                return DirectoryListing(
                    path="",
                    parent=None,
                    entries=(),
                    world_bytes=0,
                    world_files=0,
                    max_world_bytes=self._max_world_bytes,
                    max_world_files=self._max_world_files,
                    active_host_locked=self._host_active(),
                )
        else:
            normalized, target_dir, resolved_world = self._resolve_rel(stripped)
            self._check_access(normalized)
            try:
                st = _inspect_lstat(target_dir, allow_dir=True, reject_hardlinks=False)
            except FileNotFoundError as exc:
                raise AdminFileNotFoundError(f"Directory not found: '{normalized}'.") from exc
            if not stat.S_ISDIR(st.st_mode):
                raise AdminPathError(f"Path is not a directory: '{normalized}'.")
            parent = normalized.rsplit("/", 1)[0] if "/" in normalized else ""

        items: list[FileEntry] = []
        with os.scandir(target_dir) as scanner:
            for entry in scanner:
                if _is_temp_name(entry.name):
                    continue
                try:
                    est = os.lstat(entry.path)
                except OSError:
                    continue
                if not _is_safe_regular_or_dir_stat(est):
                    continue
                child_raw = f"{normalized}/{entry.name}" if normalized else entry.name
                try:
                    child_norm = normalize_rel_path(child_raw)
                except PathTraversalError:
                    continue
                allowed, _ = self._policy.can_admin_access(child_norm)
                if not allowed or _matches_extra_denied(child_norm):
                    continue

                is_dir = stat.S_ISDIR(est.st_mode)
                size_bytes = 0 if is_dir else est.st_size
                suffix = _extension_of(child_norm)
                editable = (
                    not is_dir
                    and suffix in EDITABLE_TEXT_EXTENSIONS
                    and size_bytes <= MAX_INLINE_EDIT_BYTES
                )
                items.append(
                    FileEntry(
                        name=entry.name,
                        path=child_norm,
                        is_dir=is_dir,
                        size_bytes=size_bytes,
                        modified_at=_format_utc_iso(est.st_mtime_ns),
                        mtime_ns=est.st_mtime_ns,
                        policy=self._classify_policy(child_norm),
                        editable=editable,
                    )
                )

        items.sort(key=lambda item: (not item.is_dir, item.name.casefold()))
        world_bytes, world_files = self.compute_world_usage()
        return DirectoryListing(
            path=normalized,
            parent=parent,
            entries=tuple(items),
            world_bytes=world_bytes,
            world_files=world_files,
            max_world_bytes=self._max_world_bytes,
            max_world_files=self._max_world_files,
            active_host_locked=self._host_active(),
        )

    def open_download_file(self, rel_path: str) -> tuple[BinaryIO, str, int, int]:
        """Open a confined regular file read-only via ``O_NOFOLLOW`` and return handle + stat."""
        handle, normalized, st = self._open_regular_readonly(rel_path)
        return handle, normalized, st.st_size, st.st_mtime_ns

    # ------------------------------------------------------------------
    # Inline text editor (<= 2 MiB)
    # ------------------------------------------------------------------

    def read_text_file(self, rel_path: str) -> TextFileContent:
        """Read an allowlisted UTF-8 text file (``<= 2 MiB``) for inline editing."""
        normalized, _, _ = self._resolve_rel(rel_path)
        suffix = _extension_of(normalized)
        if suffix not in EDITABLE_TEXT_EXTENSIONS:
            raise AdminValidationError(
                f"File extension {suffix or '(none)'!r} is not editable inline."
            )
        handle, normalized, st = self._open_regular_readonly(normalized)
        with handle:
            if st.st_size > MAX_INLINE_EDIT_BYTES:
                raise AdminPayloadTooLargeError(
                    f"File '{normalized}' exceeds the {MAX_INLINE_EDIT_BYTES} byte inline limit."
                )
            raw = handle.read(MAX_INLINE_EDIT_BYTES + 1)
        if len(raw) > MAX_INLINE_EDIT_BYTES:
            raise AdminPayloadTooLargeError(
                f"File '{normalized}' exceeds the {MAX_INLINE_EDIT_BYTES} byte inline limit."
            )
        try:
            content = raw.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise AdminValidationError(
                f"File '{normalized}' is not valid UTF-8 text."
            ) from exc

        return TextFileContent(
            path=normalized,
            content=content,
            size_bytes=len(raw),
            mtime_ns=st.st_mtime_ns,
            encoding="utf-8",
            policy=self._classify_policy(normalized),
            format=_format_for_extension(suffix),
        )

    def write_text_file(
        self,
        rel_path: str,
        content: str,
        *,
        expected_mtime_ns: int | None = None,
        force: bool = False,
    ) -> WriteFileResult:
        """Validate and atomically save an allowlisted UTF-8 text file (``<= 2 MiB``)."""
        if not isinstance(content, str):
            raise AdminValidationError("File content must be a UTF-8 string.")
        normalized, target, resolved_world = self._resolve_rel(rel_path)
        self._check_upload_policy(normalized)
        self._check_live_mca(normalized, force=force)

        suffix = _extension_of(normalized)
        if suffix not in EDITABLE_TEXT_EXTENSIONS:
            raise AdminValidationError(
                f"File extension {suffix or '(none)'!r} is not allowed in the inline text editor."
            )

        try:
            encoded = content.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise AdminValidationError("File content contains invalid UTF-8 surrogates.") from exc
        if len(encoded) > MAX_INLINE_EDIT_BYTES:
            raise AdminPayloadTooLargeError(
                f"Inline edit payload exceeds maximum size ({MAX_INLINE_EDIT_BYTES} bytes)."
            )

        validate_text_syntax(normalized, content)

        existing = self._recheck_no_symlink_and_target(
            resolved_world, normalized, target, allow_dir=False
        )
        if (
            expected_mtime_ns is not None
            and existing is not None
            and existing.st_mtime_ns != expected_mtime_ns
        ):
            raise AdminConflictError(
                f"File '{normalized}' was modified on disk; reload before saving."
            )

        prev_size = existing.st_size if existing is not None else 0
        delta_files = 0 if existing is not None else 1
        self._check_world_quota(delta_bytes=len(encoded) - prev_size, delta_files=delta_files)

        new_st = self._atomic_write_target_bytes(resolved_world, normalized, target, encoded)
        self._notify_mutated(normalized)
        return WriteFileResult(
            path=normalized,
            size_bytes=len(encoded),
            mtime_ns=new_st.st_mtime_ns,
        )

    # ------------------------------------------------------------------
    # Directory creation, rename/move, and safe recursive delete
    # ------------------------------------------------------------------

    def mkdir(self, rel_path: str) -> str:
        """Create a directory inside ``world_dir`` after access and symlink validation."""
        normalized, target, resolved_world = self._resolve_rel(rel_path)
        self._check_access(normalized)
        resolved_world.mkdir(parents=True, exist_ok=True)
        _ensure_parent_dirs_no_symlink(resolved_world, normalized)
        existing = self._recheck_no_symlink_and_target(
            resolved_world, normalized, target, allow_dir=True
        )
        if existing is not None:
            if stat.S_ISDIR(existing.st_mode):
                raise AdminConflictError(f"Directory already exists: '{normalized}'.")
            raise AdminConflictError(f"A file already exists at '{normalized}'.")
        target.mkdir()
        self._notify_mutated(normalized)
        return normalized

    def _relocate_path(
        self,
        source: str,
        destination: str,
        *,
        force: bool = False,
    ) -> tuple[str, str]:
        src_norm, src_path, resolved_world = self._resolve_rel(source)
        dst_norm, dst_path, _ = self._resolve_rel(destination)

        if src_norm == dst_norm:
            raise AdminConflictError("Source and destination paths are identical.")

        self._check_access(src_norm)
        self._check_access(dst_norm)

        src_st = self._recheck_no_symlink_and_target(
            resolved_world, src_norm, src_path, must_exist=True, allow_dir=True
        )
        if src_st is None:  # pragma: no cover - guarded by must_exist=True
            raise AdminFileNotFoundError(f"Source path not found: '{src_norm}'.")

        existing_dst = self._recheck_no_symlink_and_target(
            resolved_world, dst_norm, dst_path, allow_dir=True
        )
        if existing_dst is not None:
            raise AdminConflictError(f"Destination already exists: '{dst_norm}'.")

        if stat.S_ISDIR(src_st.st_mode):
            if dst_norm.casefold().startswith(f"{src_norm.casefold()}/"):
                raise AdminConflictError("Cannot move a directory inside itself.")
            self._validate_directory_relocation(
                resolved_world, src_path, src_norm, dst_norm, force=force
            )
        else:
            # Amendment #11: enforce hard-deny + .jar/executable policy on BOTH source and dest.
            self._check_upload_policy(src_norm)
            self._check_upload_policy(dst_norm)
            self._check_live_mca(src_norm, force=force)
            self._check_live_mca(dst_norm, force=force)
            self._validate_relocated_file_content(src_path, dst_norm)

        _ensure_parent_dirs_no_symlink(resolved_world, dst_norm)
        self._recheck_no_symlink_and_target(
            resolved_world, src_norm, src_path, must_exist=True, allow_dir=True
        )
        if self._recheck_no_symlink_and_target(
            resolved_world, dst_norm, dst_path, allow_dir=True
        ) is not None:
            raise AdminConflictError(f"Destination already exists: '{dst_norm}'.")

        os.rename(src_path, dst_path)
        self._notify_mutated(dst_norm)
        return src_norm, dst_norm

    def _validate_relocated_file_content(self, src_path: Path, dst_norm: str) -> None:
        dst_base = dst_norm.rsplit("/", 1)[-1].casefold()
        if dst_base == "server.properties":
            st = _inspect_lstat(src_path, allow_dir=False, reject_hardlinks=True)
            if st.st_size > MAX_INLINE_EDIT_BYTES:
                raise AdminPayloadTooLargeError(
                    "server.properties exceeds maximum allowed inline size."
                )
            try:
                text = src_path.read_bytes().decode("utf-8")
            except (OSError, UnicodeDecodeError) as exc:
                raise AdminValidationError(
                    "server.properties must contain valid UTF-8 text."
                ) from exc
            validate_server_properties_no_rcon_password(text)
        elif dst_base.endswith((".jar", ".jar.disabled")):
            parts = dst_norm.casefold().split("/")
            if len(parts) == 2 and parts[0] in _VALID_ADDON_KINDS:
                parse_jar_metadata(src_path)

    def _validate_directory_relocation(
        self,
        resolved_world: Path,
        src_dir: Path,
        src_norm: str,
        dst_norm: str,
        *,
        force: bool,
    ) -> None:
        def _on_walk_error(exc: OSError) -> NoReturn:
            raise AdminPathError(f"Unable to inspect directory subtree: '{src_norm}'.") from exc

        for root, dirs, files in os.walk(
            src_dir, topdown=True, onerror=_on_walk_error, followlinks=False
        ):
            root_path = Path(root)
            for dname in dirs:
                dpath = root_path / dname
                _inspect_lstat(dpath, allow_dir=True, reject_hardlinks=False)
                rel_src = dpath.relative_to(resolved_world).as_posix()
                suffix_rel = dpath.relative_to(src_dir).as_posix()
                rel_dst = f"{dst_norm}/{suffix_rel}"
                self._check_access(rel_src)
                self._check_access(rel_dst)
            for fname in files:
                fpath = root_path / fname
                _inspect_lstat(fpath, allow_dir=False, reject_hardlinks=True)
                rel_src = fpath.relative_to(resolved_world).as_posix()
                suffix_rel = fpath.relative_to(src_dir).as_posix()
                rel_dst = f"{dst_norm}/{suffix_rel}"
                self._check_upload_policy(rel_src)
                self._check_upload_policy(rel_dst)
                self._check_live_mca(rel_src, force=force)
                self._check_live_mca(rel_dst, force=force)
                self._validate_relocated_file_content(fpath, rel_dst)

    def rename_path(
        self,
        source: str,
        destination: str,
        *,
        force: bool = False,
    ) -> tuple[str, str]:
        """Rename a file or directory after enforcing policy on both source and destination."""
        return self._relocate_path(source, destination, force=force)

    def move_path(
        self,
        source: str,
        destination: str,
        *,
        force: bool = False,
    ) -> tuple[str, str]:
        """Move a file or directory after enforcing policy on both source and destination."""
        return self._relocate_path(source, destination, force=force)

    def delete_path(
        self,
        rel_path: str,
        *,
        recursive: bool = False,
        force: bool = False,
    ) -> DeleteResult:
        """Delete a file or directory without ``shutil.rmtree``.

        Refuses empty / root paths (``""``, ``"."``). When ``recursive=True``, pre-walks
        the entire subtree with ``followlinks=False`` before deleting anything, rejecting
        symlinks, special files, POSIX hardlinks (``st_nlink > 1``), protected/credential
        files, and live ``.mca`` region files (unless ``force=True``), then deletes
        regular files and directories strictly bottom-up.
        """
        if not isinstance(rel_path, str) or rel_path.strip() in ("", ".", "./", "/"):
            raise AdminPathError("Refusing to delete the world root directory.")

        normalized, target, resolved_world = self._resolve_rel(rel_path)
        self._check_access(normalized)

        st = self._recheck_no_symlink_and_target(
            resolved_world, normalized, target, must_exist=True, allow_dir=True
        )
        if st is None:  # pragma: no cover - guarded by must_exist=True
            raise AdminFileNotFoundError(f"Path not found: '{normalized}'.")

        if not stat.S_ISDIR(st.st_mode):
            self._check_live_mca(normalized, force=force)
            self._recheck_no_symlink_and_target(
                resolved_world, normalized, target, must_exist=True, allow_dir=False
            )
            os.unlink(target)
            self._notify_mutated(normalized)
            return DeleteResult(deleted=normalized, count=1)

        if not recursive:
            with os.scandir(target) as scanner:
                if next(scanner, None) is not None:
                    raise AdminConflictError(
                        f"Directory '{normalized}' is not empty; pass recursive=true to delete it."
                    )
            self._recheck_no_symlink_and_target(
                resolved_world, normalized, target, must_exist=True, allow_dir=True
            )
            os.rmdir(target)
            self._notify_mutated(normalized)
            return DeleteResult(deleted=normalized, count=1)

        def _on_walk_error(exc: OSError) -> NoReturn:
            raise AdminPathError(f"Unable to inspect directory subtree: '{normalized}'.") from exc

        files_to_unlink: list[tuple[Path, str]] = []
        dirs_to_rmdir: list[tuple[Path, str]] = []

        for root, dirs, files in os.walk(
            target, topdown=True, onerror=_on_walk_error, followlinks=False
        ):
            root_path = Path(root)
            for dname in dirs:
                dpath = root_path / dname
                _inspect_lstat(dpath, allow_dir=True, reject_hardlinks=False)
                child_rel = normalize_rel_path(dpath.relative_to(resolved_world).as_posix())
                self._check_access(child_rel)
                dirs_to_rmdir.append((dpath, child_rel))
            for fname in files:
                fpath = root_path / fname
                _inspect_lstat(fpath, allow_dir=False, reject_hardlinks=True)
                child_rel = normalize_rel_path(fpath.relative_to(resolved_world).as_posix())
                self._check_access(child_rel)
                self._check_live_mca(child_rel, force=force)
                files_to_unlink.append((fpath, child_rel))

        deleted_count = 0
        for fpath, child_rel in files_to_unlink:
            self._recheck_no_symlink_and_target(
                resolved_world, child_rel, fpath, must_exist=True, allow_dir=False
            )
            os.unlink(fpath)
            deleted_count += 1

        for dpath, child_rel in reversed(dirs_to_rmdir):
            dst = self._recheck_no_symlink_and_target(
                resolved_world, child_rel, dpath, must_exist=True, allow_dir=True
            )
            if dst is None or not stat.S_ISDIR(dst.st_mode):
                raise AdminPathError(f"Expected directory during recursive delete: '{child_rel}'.")
            os.rmdir(dpath)
            deleted_count += 1

        root_st = self._recheck_no_symlink_and_target(
            resolved_world, normalized, target, must_exist=True, allow_dir=True
        )
        if root_st is None or not stat.S_ISDIR(root_st.st_mode):
            raise AdminPathError(f"Expected directory during recursive delete: '{normalized}'.")
        os.rmdir(target)
        deleted_count += 1

        self._notify_mutated(normalized)
        return DeleteResult(deleted=normalized, count=deleted_count)

    # ------------------------------------------------------------------
    # Chunked uploads (meta/admin_uploads/<upload_id>/)
    # ------------------------------------------------------------------

    def _effective_max_file_bytes(self, normalized_rel: str) -> int:
        basename = normalized_rel.rsplit("/", 1)[-1].casefold()
        if basename.endswith((".jar", ".jar.disabled")):
            return min(self._max_upload_bytes, MAX_ADDON_JAR_BYTES)
        return self._max_upload_bytes

    def _session_dir(self, upload_id: str) -> Path:
        validated = _validate_upload_id(upload_id)
        self._uploads_dir.mkdir(parents=True, exist_ok=True)
        if self._uploads_dir.is_symlink():
            raise AdminPathError("Upload staging directory must not be a symlink.")
        try:
            return resolve_within(self._uploads_dir, validated, reject_symlinks=True)
        except PathTraversalError as exc:
            raise AdminPathError(str(exc)) from exc

    def _load_session_meta_locked(self, session_dir: Path) -> dict[str, Any] | None:
        meta_path = session_dir / "session.json"
        try:
            st = os.lstat(meta_path)
            if not stat.S_ISREG(st.st_mode) or stat.S_ISLNK(st.st_mode):
                return None
            raw = meta_path.read_text(encoding="utf-8")
            parsed = safe_load_json_strict(raw)
        except (OSError, ValueError, AdminValidationError):
            return None
        return parsed if isinstance(parsed, dict) else None

    def _cleanup_stale_uploads_locked(self, now: float) -> int:
        if not self._uploads_dir.exists() or self._uploads_dir.is_symlink():
            return 0
        cleaned = 0
        with os.scandir(self._uploads_dir) as scanner:
            for entry in scanner:
                entry_path = Path(entry.path)
                try:
                    st = os.lstat(entry_path)
                except OSError:
                    continue
                if stat.S_ISLNK(st.st_mode):
                    continue
                if not stat.S_ISDIR(st.st_mode):
                    if now - st.st_mtime >= self._upload_ttl_seconds:
                        unlink_quietly(entry_path)
                        cleaned += 1
                    continue
                meta = self._load_session_meta_locked(entry_path)
                if meta is None:
                    if now - st.st_mtime >= self._upload_ttl_seconds:
                        _remove_upload_session_dir(entry_path)
                        cleaned += 1
                    continue
                updated_at = meta.get("updated_at")
                if not isinstance(updated_at, (int, float)) or isinstance(updated_at, bool):
                    _remove_upload_session_dir(entry_path)
                    cleaned += 1
                    continue
                if now - float(updated_at) >= self._upload_ttl_seconds:
                    _remove_upload_session_dir(entry_path)
                    cleaned += 1
        return cleaned

    def cleanup_stale_uploads(self, *, now: float | None = None) -> int:
        """Delete expired chunked upload sessions older than ``upload_ttl_seconds``."""
        ts = self._clock() if now is None else float(now)
        with self._upload_lock:
            return self._cleanup_stale_uploads_locked(ts)

    def _active_upload_totals_locked(self) -> tuple[int, int, int]:
        """Return ``(session_count, reserved_total_bytes, actual_received_bytes)``."""
        if not self._uploads_dir.exists() or self._uploads_dir.is_symlink():
            return 0, 0, 0
        sessions = 0
        reserved = 0
        received = 0
        with os.scandir(self._uploads_dir) as scanner:
            for entry in scanner:
                entry_path = Path(entry.path)
                if UPLOAD_ID_RE.fullmatch(entry.name) is None:
                    continue
                meta = self._load_session_meta_locked(entry_path)
                if meta is None:
                    continue
                sessions += 1
                total = meta.get("total_bytes", 0)
                if isinstance(total, int) and not isinstance(total, bool) and total > 0:
                    reserved += total
                rec_map = meta.get("received_chunks", {})
                if isinstance(rec_map, Mapping):
                    for size in rec_map.values():
                        if isinstance(size, int) and not isinstance(size, bool) and size > 0:
                            received += size
        return sessions, reserved, received

    def init_upload(
        self,
        path: str,
        total_bytes: int,
        chunk_size: int = MAX_CHUNK_BYTES,
        *,
        overwrite: bool = True,
        force: bool = False,
    ) -> UploadInitResult:
        """Initialize a bounded chunked upload session under ``meta/admin_uploads/<id>/``."""
        if isinstance(total_bytes, bool) or not isinstance(total_bytes, int) or total_bytes < 0:
            raise AdminValidationError("total_bytes must be a non-negative integer.")
        if isinstance(chunk_size, bool) or not isinstance(chunk_size, int) or chunk_size < 1:
            raise AdminValidationError("chunk_size must be a positive integer.")
        if chunk_size > MAX_CHUNK_BYTES:
            raise AdminPayloadTooLargeError(
                f"chunk_size exceeds maximum allowed chunk size ({MAX_CHUNK_BYTES} bytes)."
            )

        normalized, target, resolved_world = self._resolve_rel(path)
        self._check_upload_policy(normalized)
        self._check_live_mca(normalized, force=force)

        max_file_bytes = self._effective_max_file_bytes(normalized)
        if total_bytes > max_file_bytes:
            raise AdminPayloadTooLargeError(
                f"Upload size ({total_bytes} bytes) exceeds maximum allowed ({max_file_bytes})."
            )

        existing = self._recheck_no_symlink_and_target(
            resolved_world, normalized, target, allow_dir=False
        )
        if existing is not None and not overwrite:
            raise AdminConflictError(f"Destination file already exists: '{normalized}'.")

        expected_chunks = 0 if total_bytes == 0 else (total_bytes + chunk_size - 1) // chunk_size
        if expected_chunks > MAX_UPLOAD_CHUNKS:
            raise AdminValidationError(
                f"chunk_size ({chunk_size} bytes) yields {expected_chunks} chunks, "
                f"exceeding maximum allowed ({MAX_UPLOAD_CHUNKS})."
            )
        now = self._clock()

        with self._upload_lock:
            self._cleanup_stale_uploads_locked(now)
            count, reserved, _ = self._active_upload_totals_locked()
            if count >= self._max_concurrent_uploads:
                raise AdminTooManyUploadsError(
                    "Maximum concurrent upload sessions "
                    f"({self._max_concurrent_uploads}) reached."
                )
            if reserved + total_bytes > self._max_pending_upload_bytes:
                raise AdminQuotaExceededError(
                    "Pending chunked uploads exceed cumulative cap "
                    f"({self._max_pending_upload_bytes} bytes)."
                )

            upload_id = secrets.token_hex(16)
            session_dir = self._session_dir(upload_id)
            session_dir.mkdir(mode=0o700, parents=False, exist_ok=False)
            meta = {
                "upload_id": upload_id,
                "target_path": normalized,
                "total_bytes": total_bytes,
                "chunk_size": chunk_size,
                "expected_chunks": expected_chunks,
                "overwrite": bool(overwrite),
                "force": bool(force),
                "created_at": now,
                "updated_at": now,
                "received_chunks": {},
            }
            atomic_write_json(session_dir / "session.json", meta, mode=0o600)

        return UploadInitResult(
            upload_id=upload_id,
            chunk_size=chunk_size,
            expected_chunks=expected_chunks,
        )

    def write_upload_chunk(
        self,
        upload_id: str,
        chunk_index: int,
        data: bytes,
    ) -> UploadChunkResult:
        """Persist a single verified chunk for an active chunked upload session."""
        validated_id = _validate_upload_id(upload_id)
        if isinstance(chunk_index, bool) or not isinstance(chunk_index, int) or chunk_index < 0:
            raise AdminValidationError("chunk_index must be a non-negative integer.")
        if not isinstance(data, (bytes, bytearray)):
            raise AdminValidationError("Chunk data must be raw bytes.")
        payload = bytes(data)
        if len(payload) > MAX_CHUNK_BYTES:
            raise AdminPayloadTooLargeError(
                f"Chunk payload exceeds maximum allowed size ({MAX_CHUNK_BYTES} bytes)."
            )

        now = self._clock()
        with self._upload_lock:
            session_dir = self._session_dir(validated_id)
            meta = self._load_session_meta_locked(session_dir)
            if meta is None:
                raise AdminFileNotFoundError(f"Upload session not found: '{validated_id}'.")

            updated_at = float(meta["updated_at"])
            if now - updated_at >= self._upload_ttl_seconds:
                _remove_upload_session_dir(session_dir)
                raise AdminFileNotFoundError(f"Upload session expired: '{validated_id}'.")

            expected_chunks = int(meta["expected_chunks"])
            chunk_size = int(meta["chunk_size"])
            total_bytes = int(meta["total_bytes"])
            if chunk_index >= expected_chunks:
                raise AdminValidationError(
                    f"chunk_index {chunk_index} out of range (expected 0..{expected_chunks - 1})."
                )

            if chunk_index < expected_chunks - 1:
                expected_len = chunk_size
            else:
                expected_len = total_bytes - chunk_index * chunk_size
            if len(payload) != expected_len:
                raise AdminValidationError(
                    f"Unexpected chunk length for index {chunk_index}: "
                    f"got {len(payload)} bytes, expected {expected_len}."
                )

            rec_map = dict(meta.get("received_chunks", {}))
            prev_chunk_len = int(rec_map.get(str(chunk_index), 0))
            _, _, total_received = self._active_upload_totals_locked()
            if total_received - prev_chunk_len + len(payload) > self._max_pending_upload_bytes:
                raise AdminQuotaExceededError(
                    "Pending chunked uploads exceed cumulative cap "
                    f"({self._max_pending_upload_bytes} bytes)."
                )

            chunk_path = session_dir / f"chunk_{chunk_index:06d}.part"
            if chunk_path.is_symlink():
                raise AdminPathError("Upload chunk path must not be a symlink.")
            tmp_path: Path | None = None
            try:
                with tempfile.NamedTemporaryFile(
                    mode="wb",
                    dir=session_dir,
                    prefix=_TEMP_PREFIX,
                    suffix=_TEMP_SUFFIX,
                    delete=False,
                ) as handle:
                    tmp_path = Path(handle.name)
                    handle.write(payload)
                    handle.flush()
                    os.fsync(handle.fileno())
                if os.name == "posix":
                    os.chmod(tmp_path, 0o600)
                os.replace(tmp_path, chunk_path)
                tmp_path = None
            except BaseException:
                if tmp_path is not None:
                    unlink_quietly(tmp_path)
                raise

            rec_map[str(chunk_index)] = len(payload)
            meta["received_chunks"] = rec_map
            meta["updated_at"] = now
            atomic_write_json(session_dir / "session.json", meta, mode=0o600)
            session_received = sum(int(val) for val in rec_map.values())

        return UploadChunkResult(
            upload_id=validated_id,
            chunk_index=chunk_index,
            received_bytes=session_received,
        )

    def peek_upload_session(self, upload_id: str) -> tuple[str, bool]:
        """Return ``(target_path, force)`` for a live pending upload session (FIX-R1-02)."""
        validated_id = _validate_upload_id(upload_id)
        now = self._clock()
        with self._upload_lock:
            session_dir = self._session_dir(validated_id)
            meta = self._load_session_meta_locked(session_dir)
            if meta is None:
                raise AdminFileNotFoundError(f"Upload session not found: '{validated_id}'.")
            if now - float(meta["updated_at"]) >= self._upload_ttl_seconds:
                _remove_upload_session_dir(session_dir)
                raise AdminFileNotFoundError(f"Upload session expired: '{validated_id}'.")
            return str(meta["target_path"]), bool(meta.get("force", False))

    def complete_upload(
        self,
        upload_id: str,
        *,
        blake3_hex: str | None = None,
    ) -> UploadCompleteResult:
        """Atomically assemble verified chunks, run policy/content checks, and replace target."""
        validated_id = _validate_upload_id(upload_id)
        expected_hash: str | None = None
        if blake3_hex is not None:
            try:
                expected_hash = validate_blake3_hex(blake3_hex, name="blake3_hex")
            except ValueError as exc:
                raise AdminValidationError(str(exc)) from exc

        now = self._clock()
        with self._upload_lock:
            session_dir = self._session_dir(validated_id)
            meta = self._load_session_meta_locked(session_dir)
            if meta is None:
                raise AdminFileNotFoundError(f"Upload session not found: '{validated_id}'.")

            if now - float(meta["updated_at"]) >= self._upload_ttl_seconds:
                _remove_upload_session_dir(session_dir)
                raise AdminFileNotFoundError(f"Upload session expired: '{validated_id}'.")

            target_rel = str(meta["target_path"])
            total_bytes = int(meta["total_bytes"])
            expected_chunks = int(meta["expected_chunks"])
            overwrite = bool(meta.get("overwrite", True))
            force = bool(meta.get("force", False))
            rec_map = meta.get("received_chunks", {})
            missing = [idx for idx in range(expected_chunks) if str(idx) not in rec_map]
            if missing:
                raise AdminValidationError(
                    f"Upload incomplete: missing chunk(s) {missing[:8]}."
                )

            normalized, target, resolved_world = self._resolve_rel(target_rel)
            self._check_upload_policy(normalized)
            self._check_live_mca(normalized, force=force)

            existing = self._recheck_no_symlink_and_target(
                resolved_world, normalized, target, allow_dir=False
            )
            if existing is not None and not overwrite:
                raise AdminConflictError(f"Destination file already exists: '{normalized}'.")

            prev_size = existing.st_size if existing is not None else 0
            delta_files = 0 if existing is not None else 1
            self._check_world_quota(delta_bytes=total_bytes - prev_size, delta_files=delta_files)

            hasher: Any = None
            if expected_hash is not None:
                try:
                    import blake3
                except ImportError as exc:
                    raise AdminValidationError(
                        "BLAKE3 verification requested but 'blake3' package is unavailable."
                    ) from exc
                hasher = blake3.blake3()

            resolved_world.mkdir(parents=True, exist_ok=True)
            parent = _ensure_parent_dirs_no_symlink(resolved_world, normalized)
            tmp_path: Path | None = None
            assembled = 0
            try:
                with tempfile.NamedTemporaryFile(
                    mode="wb",
                    dir=parent,
                    prefix=_TEMP_PREFIX,
                    suffix=_TEMP_SUFFIX,
                    delete=False,
                ) as dst:
                    tmp_path = Path(dst.name)
                    for idx in range(expected_chunks):
                        chunk_path = session_dir / f"chunk_{idx:06d}.part"
                        _inspect_lstat(chunk_path, allow_dir=False, reject_hardlinks=True)
                        with chunk_path.open("rb") as src:
                            while buf := src.read(HASH_CHUNK_SIZE):
                                assembled += len(buf)
                                if assembled > total_bytes:
                                    raise AdminPayloadTooLargeError(
                                        "Assembled upload exceeds declared total_bytes."
                                    )
                                if hasher is not None:
                                    hasher.update(buf)
                                dst.write(buf)
                    dst.flush()
                    os.fsync(dst.fileno())

                if assembled != total_bytes:
                    raise AdminValidationError(
                        f"Assembled size ({assembled}) does not match total_bytes ({total_bytes})."
                    )
                if hasher is not None and expected_hash is not None:
                    actual_hash = hasher.hexdigest()
                    if not verify_blake3(actual_hash, expected_hash):
                        raise AdminValidationError("Uploaded file BLAKE3 checksum mismatch.")

                # Amendment #9 (T1): reject non-empty rcon.password on chunked upload too!
                basename_folded = normalized.rsplit("/", 1)[-1].casefold()
                if basename_folded == "server.properties":
                    if assembled > MAX_INLINE_EDIT_BYTES:
                        raise AdminPayloadTooLargeError(
                            "server.properties exceeds maximum allowed size."
                        )
                    try:
                        prop_text = tmp_path.read_bytes().decode("utf-8")
                    except UnicodeDecodeError as exc:
                        raise AdminValidationError(
                            "server.properties must contain valid UTF-8 text."
                        ) from exc
                    validate_server_properties_no_rcon_password(prop_text)
                elif basename_folded.endswith((".jar", ".jar.disabled")):
                    parts = normalized.casefold().split("/")
                    if (
                        len(parts) == 2 and parts[0] in _VALID_ADDON_KINDS
                    ) or basename_folded.endswith(".jar.disabled"):
                        parse_jar_metadata(tmp_path)
                    else:
                        with tmp_path.open("rb") as check_fh:
                            if check_fh.read(4) != ZIP_LOCAL_HEADER_MAGIC:
                                raise AdminValidationError(
                                    "Invalid server JAR: missing ZIP magic header."
                                )

                self._recheck_no_symlink_and_target(
                    resolved_world, normalized, target, allow_dir=False
                )
                os.replace(tmp_path, target)
                tmp_path = None
            except BaseException:
                if tmp_path is not None:
                    unlink_quietly(tmp_path)
                raise

            _remove_upload_session_dir(session_dir)

        new_st = _inspect_lstat(target, allow_dir=False, reject_hardlinks=True)
        self._notify_mutated(normalized)
        return UploadCompleteResult(
            path=normalized,
            size_bytes=assembled,
            mtime_ns=new_st.st_mtime_ns,
        )

    def abort_upload(self, upload_id: str) -> bool:
        """Abort and remove a pending chunked upload session."""
        validated_id = _validate_upload_id(upload_id)
        with self._upload_lock:
            session_dir = self._session_dir(validated_id)
            if not session_dir.exists():
                return False
            _remove_upload_session_dir(session_dir)
            return True

    # ------------------------------------------------------------------
    # Addons CRUD (plugins / mods)
    # ------------------------------------------------------------------

    @staticmethod
    def _validate_addon_kind(kind: str) -> AddonKind:
        if kind not in _VALID_ADDON_KINDS:
            raise AdminValidationError(
                f"Invalid addon kind {kind!r}; expected 'plugins' or 'mods'."
            )
        return "plugins" if kind == "plugins" else "mods"

    @staticmethod
    def _validate_addon_filename(name: str, *, allow_disabled: bool) -> str:
        if not isinstance(name, str) or not name.strip():
            raise AdminPathError("Addon filename must not be empty.")
        if "/" in name or "\\" in name:
            raise AdminPathError("Addon filename must not contain path separators.")
        try:
            normalized = normalize_rel_path(name)
        except PathTraversalError as exc:
            raise AdminPathError(str(exc)) from exc
        if "/" in normalized:
            raise AdminPathError("Addon filename must be a direct filename.")
        folded = normalized.casefold()
        if folded.endswith(".jar"):
            if len(normalized) <= 4:
                raise AdminValidationError("Invalid JAR filename.")
            return normalized
        if allow_disabled and folded.endswith(".jar.disabled"):
            if len(normalized) <= len(".jar.disabled"):
                raise AdminValidationError("Invalid disabled JAR filename.")
            return normalized
        expected = "'.jar' or '.jar.disabled'" if allow_disabled else "'.jar'"
        raise AdminValidationError(f"Addon filename must end with {expected}: '{normalized}'.")

    def _build_addon_item(
        self,
        file_path: Path,
        filename: str,
        st: os.stat_result,
        *,
        metadata: AddonMetadata | None = None,
    ) -> AddonItem:
        enabled = not filename.casefold().endswith(".jar.disabled")
        if metadata is None:
            try:
                metadata = parse_jar_metadata(file_path)
            except AdminFileError:
                metadata = AddonMetadata(
                    id=None,
                    name=_fallback_addon_name(file_path),
                    version=None,
                    loader="unknown",
                    descriptor=None,
                    main=None,
                    description=None,
                    authors=(),
                    api_version=None,
                    license=None,
                    dependencies=(),
                    homepage=None,
                    source_url=None,
                    environment=None,
                    is_client_only=False,
                    is_proxy_plugin=False,
                    warnings=("invalid_jar",),
                )
        return AddonItem(
            filename=filename,
            enabled=enabled,
            size_bytes=st.st_size,
            modified_at=_format_utc_iso(st.st_mtime_ns),
            metadata=metadata,
        )

    def list_addons(self, kind: AddonKind) -> list[AddonItem]:
        """List direct ``.jar`` and ``.jar.disabled`` files under ``plugins/`` or ``mods/``."""
        valid_kind = self._validate_addon_kind(kind)
        _, addon_dir, _ = self._resolve_rel(valid_kind)
        if not addon_dir.exists():
            return []
        st = _inspect_lstat(addon_dir, allow_dir=True, reject_hardlinks=False)
        if not stat.S_ISDIR(st.st_mode):
            raise AdminPathError(f"'{valid_kind}' exists and is not a directory.")

        items: list[AddonItem] = []
        with os.scandir(addon_dir) as scanner:
            for entry in scanner:
                if _is_temp_name(entry.name):
                    continue
                folded = entry.name.casefold()
                if not folded.endswith((".jar", ".jar.disabled")):
                    continue
                entry_path = Path(entry.path)
                try:
                    est = _inspect_lstat(entry_path, allow_dir=False, reject_hardlinks=True)
                except (OSError, AdminPathError):
                    continue
                items.append(self._build_addon_item(entry_path, entry.name, est))
        items.sort(key=lambda item: item.filename.casefold())
        return items

    def save_addon(
        self,
        kind: AddonKind,
        filename: str,
        stream: bytes | bytearray | BinaryIO | Iterable[bytes],
    ) -> AddonItem:
        """Stream, inspect, and atomically save a direct ``.jar`` addon (``<= 256 MiB``)."""
        valid_kind = self._validate_addon_kind(kind)
        clean_name = self._validate_addon_filename(filename, allow_disabled=False)
        rel_path = f"{valid_kind}/{clean_name}"
        normalized, target, resolved_world = self._resolve_rel(rel_path)
        self._check_upload_policy(normalized)

        max_bytes = min(self._max_upload_bytes, MAX_ADDON_JAR_BYTES)
        resolved_world.mkdir(parents=True, exist_ok=True)
        parent = _ensure_parent_dirs_no_symlink(resolved_world, normalized)

        existing = self._recheck_no_symlink_and_target(
            resolved_world, normalized, target, allow_dir=False
        )
        prev_size = existing.st_size if existing is not None else 0
        delta_files = 0 if existing is not None else 1

        tmp_path: Path | None = None
        written = 0
        try:
            with tempfile.NamedTemporaryFile(
                mode="wb",
                dir=parent,
                prefix=_TEMP_PREFIX,
                suffix=".jar.tmp",
                delete=False,
            ) as dst:
                tmp_path = Path(dst.name)
                if isinstance(stream, (bytes, bytearray)):
                    if len(stream) > max_bytes:
                        raise AdminPayloadTooLargeError(
                            f"Addon JAR exceeds maximum allowed size ({max_bytes} bytes)."
                        )
                    dst.write(stream)
                    written = len(stream)
                elif hasattr(stream, "read"):
                    reader: Any = stream
                    while chunk := reader.read(HASH_CHUNK_SIZE):
                        written += len(chunk)
                        if written > max_bytes:
                            raise AdminPayloadTooLargeError(
                                f"Addon JAR exceeds maximum allowed size ({max_bytes} bytes)."
                            )
                        dst.write(chunk)
                else:
                    for chunk in stream:
                        written += len(chunk)
                        if written > max_bytes:
                            raise AdminPayloadTooLargeError(
                                f"Addon JAR exceeds maximum allowed size ({max_bytes} bytes)."
                            )
                        dst.write(chunk)
                dst.flush()
                os.fsync(dst.fileno())

            self._check_world_quota(delta_bytes=written - prev_size, delta_files=delta_files)
            metadata = parse_jar_metadata(tmp_path)
            if metadata.name == _fallback_addon_name(tmp_path):
                metadata = AddonMetadata(
                    id=metadata.id,
                    name=_fallback_addon_name(target),
                    version=metadata.version,
                    loader=metadata.loader,
                    descriptor=metadata.descriptor,
                    main=metadata.main,
                    description=metadata.description,
                    authors=metadata.authors,
                    api_version=metadata.api_version,
                    license=metadata.license,
                    dependencies=metadata.dependencies,
                    homepage=metadata.homepage,
                    source_url=metadata.source_url,
                    environment=metadata.environment,
                    is_client_only=metadata.is_client_only,
                    is_proxy_plugin=metadata.is_proxy_plugin,
                    warnings=metadata.warnings,
                )

            self._recheck_no_symlink_and_target(
                resolved_world, normalized, target, allow_dir=False
            )
            os.replace(tmp_path, target)
            tmp_path = None
        except BaseException:
            if tmp_path is not None:
                unlink_quietly(tmp_path)
            raise

        new_st = _inspect_lstat(target, allow_dir=False, reject_hardlinks=True)
        self._notify_mutated(normalized)
        return self._build_addon_item(target, clean_name, new_st, metadata=metadata)

    def toggle_addon(
        self,
        kind: AddonKind,
        name: str,
        *,
        enabled: bool | None = None,
    ) -> AddonItem:
        """Toggle an addon between ``.jar`` and ``.jar.disabled`` (``409`` on collision)."""
        valid_kind = self._validate_addon_kind(kind)
        clean_name = self._validate_addon_filename(name, allow_disabled=True)
        src_rel = f"{valid_kind}/{clean_name}"
        src_norm, src_path, resolved_world = self._resolve_rel(src_rel)
        self._check_upload_policy(src_norm)

        src_st = self._recheck_no_symlink_and_target(
            resolved_world, src_norm, src_path, must_exist=True, allow_dir=False
        )
        if src_st is None:  # pragma: no cover - guarded by must_exist=True
            raise AdminFileNotFoundError(f"Addon not found: '{src_norm}'.")

        currently_enabled = not clean_name.casefold().endswith(".jar.disabled")
        if enabled is not None and bool(enabled) == currently_enabled:
            return self._build_addon_item(src_path, clean_name, src_st)

        if currently_enabled:
            target_name = f"{clean_name}.disabled"
        else:
            target_name = clean_name[: -len(".disabled")]

        dst_rel = f"{valid_kind}/{target_name}"
        dst_norm, dst_path, _ = self._resolve_rel(dst_rel)
        self._check_upload_policy(dst_norm)

        if self._recheck_no_symlink_and_target(
            resolved_world, dst_norm, dst_path, allow_dir=True
        ) is not None:
            raise AdminConflictError(
                f"Cannot toggle addon '{clean_name}': '{target_name}' already exists."
            )

        self._recheck_no_symlink_and_target(
            resolved_world, src_norm, src_path, must_exist=True, allow_dir=False
        )
        validated_meta: AddonMetadata | None = None
        if not currently_enabled:
            validated_meta = parse_jar_metadata(src_path)
        os.rename(src_path, dst_path)
        new_st = _inspect_lstat(dst_path, allow_dir=False, reject_hardlinks=True)
        self._notify_mutated(dst_norm)
        return self._build_addon_item(dst_path, target_name, new_st, metadata=validated_meta)

    def delete_addon(self, kind: AddonKind, name: str) -> str:
        """Delete a direct ``.jar`` or ``.jar.disabled`` addon file."""
        valid_kind = self._validate_addon_kind(kind)
        clean_name = self._validate_addon_filename(name, allow_disabled=True)
        rel_path = f"{valid_kind}/{clean_name}"
        normalized, target, resolved_world = self._resolve_rel(rel_path)
        self._check_upload_policy(normalized)
        self._recheck_no_symlink_and_target(
            resolved_world, normalized, target, must_exist=True, allow_dir=False
        )
        os.unlink(target)
        self._notify_mutated(normalized)
        return clean_name

    # ------------------------------------------------------------------
    # Player lists CRUD (whitelist, ops, banned-players, banned-ips)
    # ------------------------------------------------------------------

    @staticmethod
    def _player_list_filename(list_name: str) -> tuple[PlayerListName, str]:
        if list_name not in PLAYER_LIST_FILES:
            allowed = ", ".join(sorted(PLAYER_LIST_FILES))
            raise AdminValidationError(
                f"Unknown player list {list_name!r}; expected one of: {allowed}."
            )
        typed_name: PlayerListName = list_name
        return typed_name, PLAYER_LIST_FILES[typed_name]

    def read_player_list(self, list_name: PlayerListName) -> list[dict[str, Any]]:
        """Read and validate a Minecraft player-list JSON file (returns ``[]`` if absent)."""
        _, filename = self._player_list_filename(list_name)
        try:
            handle, _, st = self._open_regular_readonly(filename)
        except AdminFileNotFoundError:
            return []
        with handle:
            if st.st_size > MAX_INLINE_EDIT_BYTES:
                raise AdminPayloadTooLargeError(
                    f"Player list '{filename}' exceeds maximum readable size."
                )
            raw = handle.read(MAX_INLINE_EDIT_BYTES + 1)
        if len(raw) > MAX_INLINE_EDIT_BYTES:
            raise AdminPayloadTooLargeError(
                f"Player list '{filename}' exceeds maximum readable size."
            )
        if not raw.strip():
            return []
        try:
            parsed = safe_load_json_strict(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise AdminValidationError(f"Player list '{filename}' contains invalid JSON.") from exc
        if not isinstance(parsed, list) or not all(isinstance(row, dict) for row in parsed):
            raise AdminValidationError(
                f"Player list '{filename}' must contain a JSON array of objects."
            )
        return [dict(row) for row in parsed]

    def _write_player_list(
        self,
        filename: str,
        entries: list[dict[str, Any]],
    ) -> list[dict[str, Any]]:
        normalized, target, resolved_world = self._resolve_rel(filename)
        self._check_upload_policy(normalized)
        encoded = (json.dumps(entries, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
        if len(encoded) > MAX_INLINE_EDIT_BYTES:
            raise AdminPayloadTooLargeError(
                f"Player list '{filename}' exceeds maximum allowed size."
            )
        existing = self._recheck_no_symlink_and_target(
            resolved_world, normalized, target, allow_dir=False
        )
        prev_size = existing.st_size if existing is not None else 0
        delta_files = 0 if existing is not None else 1
        self._check_world_quota(delta_bytes=len(encoded) - prev_size, delta_files=delta_files)
        self._atomic_write_target_bytes(resolved_world, normalized, target, encoded)
        self._notify_mutated(normalized)
        return entries

    def add_player_list_entry(
        self,
        list_name: PlayerListName,
        entry: Mapping[str, Any],
        *,
        allow_offline_uuid: bool = True,
    ) -> list[dict[str, Any]]:
        """Validate and atomically add (or update by key) an entry in a player list."""
        typed_name, filename = self._player_list_filename(list_name)
        if not isinstance(entry, Mapping):
            raise AdminValidationError("Player list entry must be a JSON object.")

        current = self.read_player_list(typed_name)
        now_iso = datetime.now(UTC).strftime("%Y-%m-%d %H:%M:%S +0000")

        if typed_name == "whitelist":
            name = _validate_mc_username(entry.get("name"))
            player_uuid = _validate_or_derive_uuid(
                entry.get("uuid"), name, allow_offline_uuid=allow_offline_uuid
            )
            record: dict[str, Any] = {"uuid": player_uuid, "name": name}
            updated = [
                row
                for row in current
                if str(row.get("uuid", "")).lower() != player_uuid
                and str(row.get("name", "")).casefold() != name.casefold()
            ]
            updated.append(record)
            return self._write_player_list(filename, updated)

        if typed_name == "ops":
            name = _validate_mc_username(entry.get("name"))
            player_uuid = _validate_or_derive_uuid(
                entry.get("uuid"), name, allow_offline_uuid=allow_offline_uuid
            )
            level = entry.get("level", 4)
            if isinstance(level, bool) or not isinstance(level, int) or not (1 <= level <= 4):
                raise AdminValidationError("Operator level must be an integer between 1 and 4.")
            bypasses = entry.get("bypassesPlayerLimit", False)
            if not isinstance(bypasses, bool):
                raise AdminValidationError("bypassesPlayerLimit must be a boolean.")
            record = {
                "uuid": player_uuid,
                "name": name,
                "level": level,
                "bypassesPlayerLimit": bypasses,
            }
            updated = [
                row
                for row in current
                if str(row.get("uuid", "")).lower() != player_uuid
                and str(row.get("name", "")).casefold() != name.casefold()
            ]
            updated.append(record)
            return self._write_player_list(filename, updated)

        if typed_name == "banned-players":
            name = _validate_mc_username(entry.get("name"))
            player_uuid = _validate_or_derive_uuid(
                entry.get("uuid"), name, allow_offline_uuid=allow_offline_uuid
            )
            reason = (
                _clean_text(entry.get("reason"), max_chars=500) or "Banned by an operator."
            )
            expires = _clean_text(entry.get("expires"), max_chars=64) or "forever"
            source = _clean_text(entry.get("source"), max_chars=64) or "PeerHost Admin"
            record = {
                "uuid": player_uuid,
                "name": name,
                "created": now_iso,
                "source": source,
                "expires": expires,
                "reason": reason,
            }
            updated = [
                row
                for row in current
                if str(row.get("uuid", "")).lower() != player_uuid
                and str(row.get("name", "")).casefold() != name.casefold()
            ]
            updated.append(record)
            return self._write_player_list(filename, updated)

        # banned-ips (supports both single IPs and CIDR targets like 10.0.0.0/8)
        normalized_ip = _normalize_ip_or_cidr(entry.get("ip"))
        reason = _clean_text(entry.get("reason"), max_chars=500) or "Banned by an operator."
        expires = _clean_text(entry.get("expires"), max_chars=64) or "forever"
        source = _clean_text(entry.get("source"), max_chars=64) or "PeerHost Admin"
        record = {
            "ip": normalized_ip,
            "created": now_iso,
            "source": source,
            "expires": expires,
            "reason": reason,
        }
        updated = []
        for row in current:
            row_ip = row.get("ip")
            try:
                same = _normalize_ip_or_cidr(row_ip) == normalized_ip
            except AdminValidationError:
                same = isinstance(row_ip, str) and row_ip.strip() == normalized_ip
            if not same:
                updated.append(row)
        updated.append(record)
        return self._write_player_list(filename, updated)

    def remove_player_list_entry(
        self,
        list_name: PlayerListName,
        target: str,
    ) -> list[dict[str, Any]]:
        """Remove an entry by username, UUID, IP, or CIDR (e.g. ``10.0.0.0/8``)."""
        typed_name, filename = self._player_list_filename(list_name)
        if not isinstance(target, str) or _CONTROL_CHAR_RE.search(target) or not target.strip():
            raise AdminValidationError("Removal target must be a non-empty string.")
        cleaned = target.strip()
        current = self.read_player_list(typed_name)

        if typed_name == "banned-ips":
            normalized_target = _normalize_ip_or_cidr(cleaned)
            kept: list[dict[str, Any]] = []
            removed = False
            for row in current:
                row_ip = row.get("ip")
                try:
                    matches = _normalize_ip_or_cidr(row_ip) == normalized_target
                except AdminValidationError:
                    matches = isinstance(row_ip, str) and row_ip.strip() == cleaned
                if matches:
                    removed = True
                else:
                    kept.append(row)
            if not removed:
                raise AdminFileNotFoundError(
                    f"IP/CIDR entry {normalized_target!r} not found in {typed_name}."
                )
            return self._write_player_list(filename, kept)

        target_uuid: str | None = None
        try:
            target_uuid = str(uuid.UUID(cleaned))
        except ValueError:
            target_uuid = None

        target_folded = cleaned.casefold()
        kept = []
        removed = False
        for row in current:
            row_uuid = str(row.get("uuid", "")).strip().lower()
            row_name = str(row.get("name", "")).strip().casefold()
            if (target_uuid is not None and row_uuid == target_uuid) or row_name == target_folded:
                removed = True
            else:
                kept.append(row)
        if not removed:
            raise AdminFileNotFoundError(f"Entry {cleaned!r} not found in {typed_name}.")
        return self._write_player_list(filename, kept)


__all__ = [
    "DEFAULT_MAX_UPLOAD_BYTES",
    "EDITABLE_TEXT_EXTENSIONS",
    "JAR_DESCRIPTOR_PRIORITY",
    "MAX_ADDON_DESCRIPTION_CHARS",
    "MAX_ADDON_FIELD_CHARS",
    "MAX_ADDON_JAR_BYTES",
    "MAX_ADDON_URL_CHARS",
    "MAX_CHUNK_BYTES",
    "MAX_CONCURRENT_UPLOAD_SESSIONS",
    "MAX_INLINE_EDIT_BYTES",
    "MAX_JAR_DESCRIPTOR_BYTES",
    "MAX_JAR_DESCRIPTOR_READ",
    "MAX_JAR_ENTRIES",
    "MAX_PENDING_UPLOAD_BYTES",
    "MC_USERNAME_RE",
    "PLAYER_LIST_FILES",
    "UPLOAD_ID_RE",
    "UPLOAD_SESSION_TTL_SECONDS",
    "WORLD_USAGE_CACHE_TTL_SECONDS",
    "ZIP_LOCAL_HEADER_MAGIC",
    "AddonItem",
    "AddonKind",
    "AddonLoader",
    "AddonMetadata",
    "AdminConflictError",
    "AdminFileError",
    "AdminFileNotFoundError",
    "AdminFileStore",
    "AdminPathError",
    "AdminPayloadTooLargeError",
    "AdminPolicyDeniedError",
    "AdminQuotaExceededError",
    "AdminTooManyUploadsError",
    "AdminValidationError",
    "DeleteResult",
    "DirectoryListing",
    "FileEntry",
    "FilePolicyKind",
    "LiveWorldConflictError",
    "PlayerListName",
    "TextFileContent",
    "TextFileFormat",
    "UploadChunkResult",
    "UploadCompleteResult",
    "UploadInitResult",
    "WriteFileResult",
    "parse_jar_metadata",
    "safe_load_json_strict",
    "safe_load_yaml_no_aliases",
    "validate_server_properties_no_rcon_password",
    "validate_text_syntax",
]
