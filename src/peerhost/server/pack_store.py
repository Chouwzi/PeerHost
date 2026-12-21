"""Immutable ``.phpack`` packfile engine and synchronous Local / S3-compatible backends.

Binary ``.phpack`` format (version 1):
    - Pack header (8 bytes): ``!4sBBH`` -> ``(b"PHPK", 1, 0, 0)``.
    - Repeated entries (0 or more):
        ``!B32sII`` -> ``(flags, blake3_digest_32b, raw_len, wire_len)`` (41 bytes)
        followed immediately by ``wire_len`` bytes of payload slice, where ``flags`` is
        strictly :data:`BLOB_FLAG_RAW` (``0x00``) or :data:`BLOB_FLAG_ZSTD` (``0x01``).
    - Compressed footer: single zstd frame containing a compact UTF-8 JSON array of
      ``{"h": blake3_hex, "o": data_offset, "wl": wire_len, "rl": raw_len, "f": flags}``.
    - Pack trailer (8 bytes): ``!I4s`` -> ``(footer_wire_len, b"PKFT")``.

All backend methods are strictly synchronous so callers can run them off the async
event loop in worker threads without introducing nested loops or new dependencies.
"""

from __future__ import annotations

import contextlib
import errno
import hashlib
import hmac
import html
import json
import math
import os
import re
import stat
import struct
import tempfile
import time
import urllib.parse
from collections.abc import Callable, Iterator, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol, Self, runtime_checkable

import httpx

from peerhost.shared.files import blake3_bytes, unlink_quietly, validate_blake3_hex, verify_blake3
from peerhost.shared.paths import PathTraversalError, resolve_within
from peerhost.shared.phb1 import (
    BLOB_FLAG_RAW,
    BLOB_FLAG_ZSTD,
    DEFAULT_ZSTD_LEVEL,
    MAX_PHB1_BLOB_BYTES,
    ZSTD_MAX_EXPANSION_RATIO,
    ZSTD_RATIO_FLOOR_BYTES,
    Phb1Error,
    compress_blob_if_smaller,
    decompress_zstd_strict,
)

PACK_MAGIC: bytes = b"PHPK"
PACK_FOOTER_MAGIC: bytes = b"PKFT"
PACK_VERSION: int = 1
DEFAULT_PACK_TARGET_BYTES: int = 16 * 1024 * 1024
PACK_ID_RE: str = r"^[0-9a-f]{32}$"

_PACK_ID_PATTERN: re.Pattern[str] = re.compile(PACK_ID_RE, re.ASCII)
_PACK_HEADER_STRUCT: struct.Struct = struct.Struct("!4sBBH")
_PACK_ENTRY_STRUCT: struct.Struct = struct.Struct("!B32sII")
_PACK_FOOTER_TRAILER_STRUCT: struct.Struct = struct.Struct("!I4s")

_PACK_HEADER_BYTES: int = _PACK_HEADER_STRUCT.size  # 8
_PACK_ENTRY_HEADER_BYTES: int = _PACK_ENTRY_STRUCT.size  # 41
_PACK_TRAILER_BYTES: int = _PACK_FOOTER_TRAILER_STRUCT.size  # 8
_MIN_PACK_BYTES: int = _PACK_HEADER_BYTES + _PACK_TRAILER_BYTES  # 16
_MIN_DATA_OFFSET: int = _PACK_HEADER_BYTES + _PACK_ENTRY_HEADER_BYTES  # 49
_MAX_PACK_FOOTER_WIRE_BYTES: int = 4 * 1024 * 1024  # 4 MiB
_MAX_PACK_FOOTER_RAW_BYTES: int = 16 * 1024 * 1024  # 16 MiB
_VALID_PACK_FLAGS: frozenset[int] = frozenset({BLOB_FLAG_RAW, BLOB_FLAG_ZSTD})
_EXPECTED_FOOTER_KEYS: frozenset[str] = frozenset({"h", "o", "wl", "rl", "f"})
_PACK_SUFFIX: str = ".phpack"

_MIN_PRESIGN_EXPIRES_SECONDS: int = 1
_MAX_PRESIGN_EXPIRES_SECONDS: int = 3600
_MAX_LIST_PAGE_BYTES: int = 16 * 1024 * 1024
_MAX_LIST_PAGES: int = 10_000
_MAX_ERROR_BODY_SCAN_CHARS: int = 4096
_MAX_ERROR_BODY_BYTES: int = _MAX_ERROR_BODY_SCAN_CHARS * 4
_MAX_SUCCESS_DRAIN_BYTES: int = 4096
_CONTENT_RANGE_RE: re.Pattern[str] = re.compile(r"^bytes\s+(\d+)-(\d+)/(\d+|\*)$")

_CONTROL_CHAR_RE: re.Pattern[str] = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_CONTROL_OR_SPACE_RE: re.Pattern[str] = re.compile(r"[\s\x00-\x1f\x7f-\x9f]")
_BUCKET_RE: re.Pattern[str] = re.compile(r"^[A-Za-z0-9._-]{1,63}$", re.ASCII)
_REGION_RE: re.Pattern[str] = re.compile(r"^[A-Za-z0-9_-]{1,64}$", re.ASCII)

# Linear-time regexes (zero backtracking, zero stdlib XML parser -> Bandit B314 clean).
_S3_ERROR_CODE_RE: re.Pattern[str] = re.compile(r"<Code(?:\s[^>]*)?>([^<]{1,128})</Code>")
_XML_KEY_RE: re.Pattern[str] = re.compile(r"<Key(?:\s[^>]*)?>([^<]*)</Key>")
_XML_IS_TRUNCATED_RE: re.Pattern[str] = re.compile(
    r"<IsTruncated(?:\s[^>]*)?>\s*(true|false)\s*</IsTruncated>",
    re.IGNORECASE,
)
_XML_NEXT_TOKEN_RE: re.Pattern[str] = re.compile(
    r"<NextContinuationToken(?:\s[^>]*)?>([^<]+)</NextContinuationToken>"
)

_PreadFunc = Callable[[int, int, int], bytes]


class PackStoreError(Exception):
    """Base error raised for ``.phpack`` format or pack backend operations."""


class PackFormatError(PackStoreError, ValueError):
    """Raised on malformed ``.phpack`` framing, invalid IDs, hash mismatch, or zstd abuse."""


class PackBackendError(PackStoreError):
    """Raised on local filesystem, symlink, S3 protocol, TLS, redirect, or transport errors."""


class PackNotFoundError(PackBackendError):
    """Raised when a requested ``.phpack`` object does not exist in the backend."""


@dataclass(frozen=True, slots=True)
class PackEntryMeta:
    """Index metadata describing one content-addressed blob stored inside a ``.phpack`` file."""

    blob_hash: str
    data_offset: int
    wire_len: int
    raw_len: int
    flags: int


@dataclass(frozen=True, slots=True)
class _S3Credentials:
    """Credential holder with ``repr=False`` to prevent accidental secret leakage."""

    access_key_id: str = field(repr=False)
    secret_access_key: str = field(repr=False)


def _import_zstandard() -> Any:
    try:
        import zstandard
    except ImportError as exc:
        raise RuntimeError(
            "The 'zstandard' package is required for .phpack compression. "
            "Install server dependencies ('pip install zstandard')."
        ) from exc
    return zstandard


def _validate_pack_id(pack_id: str) -> str:
    """Validate and return a strict lowercase 32-hex pack identifier."""
    if not isinstance(pack_id, str) or _PACK_ID_PATTERN.fullmatch(pack_id) is None:
        raise PackFormatError(
            "Invalid pack_id: expected strict lowercase 32-character hexadecimal identifier."
        )
    return pack_id


def _validate_non_negative_int(value: Any, *, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise PackFormatError(f"{name} must be a non-negative integer, got {value!r}.")
    return value


def _as_bytes(data: bytes | bytearray | memoryview, *, name: str) -> bytes:
    if isinstance(data, bytes):
        return data
    if isinstance(data, (bytearray, memoryview)):
        return bytes(data)
    raise TypeError(f"{name} must be bytes-like, got {type(data).__name__}.")


def _as_byte_view(data: bytes | bytearray | memoryview, *, name: str) -> memoryview:
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise PackFormatError(f"{name} must be bytes-like, got {type(data).__name__}.")
    view = memoryview(data)
    if view.format != "B" or view.ndim != 1:
        view = view.cast("B")
    return view


def _reject_json_constant(token: str) -> Any:
    raise PackFormatError(f"Unsupported non-finite JSON constant in pack footer: {token!r}.")


def build_pack_bytes(
    items: Sequence[tuple[str, bytes, bool]],
    *,
    zstd_level: int = DEFAULT_ZSTD_LEVEL,
) -> tuple[bytes, tuple[PackEntryMeta, ...]]:
    """Build an immutable ``.phpack`` v1 byte buffer and its ordered entry index.

    Each item is ``(blob_hash, raw_bytes, compress_zstd)``. When ``compress_zstd`` is
    true, payloads are compressed with zstd only when strictly smaller, within
    :data:`MAX_PHB1_BLOB_BYTES`, and within :func:`decompress_zstd_strict` expansion
    ratio bounds so every emitted slice decodes strictly via :func:`decode_pack_slice`.
    """
    if isinstance(zstd_level, bool) or not isinstance(zstd_level, int):
        raise PackFormatError(f"zstd_level must be an integer, got {zstd_level!r}.")

    zstd = _import_zstandard()
    compressor = zstd.ZstdCompressor(level=zstd_level)

    parts: list[bytes] = [_PACK_HEADER_STRUCT.pack(PACK_MAGIC, PACK_VERSION, 0, 0)]
    offset = _PACK_HEADER_BYTES
    entries: list[PackEntryMeta] = []
    seen_hashes: set[str] = set()

    for blob_hash, raw_data, use_zstd in items:
        try:
            digest_hex = validate_blake3_hex(blob_hash, name="blob_hash")
        except ValueError as exc:
            raise PackFormatError(str(exc)) from exc

        if digest_hex in seen_hashes:
            raise PackFormatError(f"Duplicate blob hash in pack: {digest_hex}.")
        seen_hashes.add(digest_hex)

        raw_bytes = _as_bytes(raw_data, name="raw_data")
        raw_len = len(raw_bytes)
        if raw_len > MAX_PHB1_BLOB_BYTES:
            raise PackFormatError(
                f"Pack blob '{digest_hex}' size ({raw_len}) exceeds maximum "
                f"({MAX_PHB1_BLOB_BYTES} bytes)."
            )

        if use_zstd and raw_bytes:
            flags, wire = compress_blob_if_smaller(
                raw_bytes,
                zstd_level=zstd_level,
                max_wire_blob_bytes=MAX_PHB1_BLOB_BYTES,
                compressor=compressor,
            )
            if flags == BLOB_FLAG_ZSTD and raw_len > max(
                ZSTD_RATIO_FLOOR_BYTES,
                len(wire) * ZSTD_MAX_EXPANSION_RATIO,
            ):
                flags = BLOB_FLAG_RAW
                wire = raw_bytes
        else:
            flags = BLOB_FLAG_RAW
            wire = raw_bytes

        wire_len = len(wire)
        entry_header = _PACK_ENTRY_STRUCT.pack(flags, bytes.fromhex(digest_hex), raw_len, wire_len)
        data_offset = offset + _PACK_ENTRY_HEADER_BYTES

        parts.append(entry_header)
        if wire:
            parts.append(wire)
        offset = data_offset + wire_len

        entries.append(
            PackEntryMeta(
                blob_hash=digest_hex,
                data_offset=data_offset,
                wire_len=wire_len,
                raw_len=raw_len,
                flags=flags,
            )
        )

    footer_payload = [
        {
            "h": entry.blob_hash,
            "o": entry.data_offset,
            "wl": entry.wire_len,
            "rl": entry.raw_len,
            "f": entry.flags,
        }
        for entry in entries
    ]
    footer_raw = json.dumps(
        footer_payload,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")
    if len(footer_raw) > _MAX_PACK_FOOTER_RAW_BYTES:
        raise PackFormatError(
            f"Pack footer raw JSON ({len(footer_raw)} bytes) exceeds maximum "
            f"({_MAX_PACK_FOOTER_RAW_BYTES} bytes)."
        )

    footer_wire = bytes(compressor.compress(footer_raw))
    footer_len = len(footer_wire)
    if footer_len == 0 or footer_len > _MAX_PACK_FOOTER_WIRE_BYTES:
        raise PackFormatError(
            f"Pack footer compressed size ({footer_len} bytes) out of bounds "
            f"(1..{_MAX_PACK_FOOTER_WIRE_BYTES})."
        )

    parts.append(footer_wire)
    parts.append(_PACK_FOOTER_TRAILER_STRUCT.pack(footer_len, PACK_FOOTER_MAGIC))
    return b"".join(parts), tuple(entries)


def parse_pack_footer(pack_bytes: bytes | bytearray | memoryview) -> tuple[PackEntryMeta, ...]:
    """Parse and strictly validate a ``.phpack`` v1 header, compressed footer, and index."""
    view = _as_byte_view(pack_bytes, name="pack_bytes")
    total_len = len(view)
    if total_len < _MIN_PACK_BYTES:
        raise PackFormatError(
            f"Truncated .phpack buffer: expected at least {_MIN_PACK_BYTES} bytes, got {total_len}."
        )

    magic, version, hdr_flags, reserved = _PACK_HEADER_STRUCT.unpack_from(view, 0)
    if magic != PACK_MAGIC:
        raise PackFormatError(f"Invalid .phpack magic: {magic!r}.")
    if version != PACK_VERSION:
        raise PackFormatError(f"Unsupported .phpack version: {version}.")
    if hdr_flags != 0 or reserved != 0:
        raise PackFormatError(
            f"Unsupported non-zero .phpack header flags/reserved ({hdr_flags}, {reserved})."
        )

    footer_len, footer_magic = _PACK_FOOTER_TRAILER_STRUCT.unpack_from(
        view, total_len - _PACK_TRAILER_BYTES
    )
    if footer_magic != PACK_FOOTER_MAGIC:
        raise PackFormatError(f"Invalid .phpack footer magic: {footer_magic!r}.")
    if footer_len == 0 or footer_len > _MAX_PACK_FOOTER_WIRE_BYTES:
        raise PackFormatError(
            f"Invalid .phpack footer length {footer_len}: "
            f"expected 1..{_MAX_PACK_FOOTER_WIRE_BYTES}."
        )
    if _PACK_HEADER_BYTES + footer_len + _PACK_TRAILER_BYTES > total_len:
        raise PackFormatError(
            f".phpack footer length ({footer_len}) exceeds payload bounds "
            f"({total_len} total bytes)."
        )

    footer_start = total_len - _PACK_TRAILER_BYTES - footer_len
    footer_wire = view[footer_start : total_len - _PACK_TRAILER_BYTES]
    try:
        footer_raw = decompress_zstd_strict(
            footer_wire,
            max_raw_bytes=_MAX_PACK_FOOTER_RAW_BYTES,
        )
    except Phb1Error as exc:
        raise PackFormatError(f"Invalid .phpack footer zstd payload: {exc}") from exc

    try:
        footer_text = footer_raw.decode("utf-8")
        decoded_json = json.loads(footer_text, parse_constant=_reject_json_constant)
    except RecursionError as exc:
        raise PackFormatError("Invalid .phpack footer JSON: excessive nesting depth.") from exc
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
        raise PackFormatError(f"Invalid .phpack footer JSON: {exc}") from exc

    if not isinstance(decoded_json, list):
        raise PackFormatError(".phpack footer JSON must be a list of entry objects.")

    entries: list[PackEntryMeta] = []
    occupied_spans: list[tuple[int, int, str]] = []
    seen_hashes: set[str] = set()

    for idx, item in enumerate(decoded_json):
        if not isinstance(item, dict):
            raise PackFormatError(f".phpack footer entry #{idx} must be a JSON object.")
        if set(item.keys()) != _EXPECTED_FOOTER_KEYS:
            raise PackFormatError(f".phpack footer entry #{idx} has invalid keys.")

        raw_hash = item["h"]
        if not isinstance(raw_hash, str):
            raise PackFormatError(f".phpack footer entry #{idx} hash must be a string.")
        try:
            blob_hash = validate_blake3_hex(raw_hash, name="blob_hash")
        except ValueError as exc:
            raise PackFormatError(f".phpack footer entry #{idx}: {exc}") from exc

        if blob_hash in seen_hashes:
            raise PackFormatError(f"Duplicate blob hash in .phpack footer: {blob_hash}.")
        seen_hashes.add(blob_hash)

        data_offset = _validate_non_negative_int(item["o"], name="data_offset")
        wire_len = _validate_non_negative_int(item["wl"], name="wire_len")
        raw_len = _validate_non_negative_int(item["rl"], name="raw_len")
        flags = _validate_non_negative_int(item["f"], name="flags")

        if flags not in _VALID_PACK_FLAGS:
            raise PackFormatError(f"Unsupported .phpack entry flags: {flags}.")
        if data_offset < _MIN_DATA_OFFSET:
            raise PackFormatError(
                f".phpack entry '{blob_hash}' data_offset ({data_offset}) is below "
                f"minimum ({_MIN_DATA_OFFSET})."
            )
        if wire_len > MAX_PHB1_BLOB_BYTES:
            raise PackFormatError(
                f".phpack entry '{blob_hash}' wire_len ({wire_len}) exceeds maximum "
                f"({MAX_PHB1_BLOB_BYTES})."
            )
        if raw_len > MAX_PHB1_BLOB_BYTES:
            raise PackFormatError(
                f".phpack entry '{blob_hash}' raw_len ({raw_len}) exceeds maximum "
                f"({MAX_PHB1_BLOB_BYTES})."
            )
        if data_offset + wire_len > footer_start:
            raise PackFormatError(
                f".phpack entry '{blob_hash}' range [{data_offset}, {data_offset + wire_len}) "
                f"exceeds footer start ({footer_start})."
            )
        if flags == BLOB_FLAG_RAW and raw_len != wire_len:
            raise PackFormatError(
                f".phpack raw entry '{blob_hash}' has mismatched raw_len ({raw_len}) "
                f"and wire_len ({wire_len})."
            )
        if flags == BLOB_FLAG_ZSTD and wire_len == 0:
            raise PackFormatError(
                f".phpack zstd entry '{blob_hash}' must have non-zero wire_len."
            )

        occupied_spans.append(
            (data_offset - _PACK_ENTRY_HEADER_BYTES, data_offset + wire_len, blob_hash)
        )
        entries.append(
            PackEntryMeta(
                blob_hash=blob_hash,
                data_offset=data_offset,
                wire_len=wire_len,
                raw_len=raw_len,
                flags=flags,
            )
        )

    if len(occupied_spans) > 1:
        occupied_spans.sort(key=lambda span: (span[0], span[1]))
        prev_start, prev_end, prev_hash = occupied_spans[0]
        for curr_start, curr_end, curr_hash in occupied_spans[1:]:
            if curr_start < prev_end:
                raise PackFormatError(
                    f".phpack entries '{prev_hash}' [{prev_start}, {prev_end}) and "
                    f"'{curr_hash}' [{curr_start}, {curr_end}) overlap."
                )
            prev_start, prev_end, prev_hash = curr_start, curr_end, curr_hash

    return tuple(entries)


def decode_pack_slice(
    wire_bytes: bytes | bytearray | memoryview,
    *,
    flags: int,
    expected_raw_len: int,
    expected_hash: str | None = None,
) -> bytes:
    """Decode and strictly verify one blob payload slice read from a ``.phpack`` file."""
    wire = _as_bytes(wire_bytes, name="wire_bytes")
    if len(wire) > MAX_PHB1_BLOB_BYTES:
        raise PackFormatError(
            f"Pack slice wire length ({len(wire)}) exceeds maximum ({MAX_PHB1_BLOB_BYTES} bytes)."
        )

    validated_flags = _validate_non_negative_int(flags, name="flags")
    if validated_flags not in _VALID_PACK_FLAGS:
        raise PackFormatError(f"Unsupported pack slice flags: {validated_flags}.")

    validated_raw_len = _validate_non_negative_int(expected_raw_len, name="expected_raw_len")
    if validated_raw_len > MAX_PHB1_BLOB_BYTES:
        raise PackFormatError(
            f"expected_raw_len ({validated_raw_len}) exceeds maximum ({MAX_PHB1_BLOB_BYTES} bytes)."
        )

    validated_hash: str | None = None
    if expected_hash is not None:
        try:
            validated_hash = validate_blake3_hex(expected_hash, name="expected_hash")
        except ValueError as exc:
            raise PackFormatError(str(exc)) from exc

    if validated_flags == BLOB_FLAG_RAW:
        if len(wire) != validated_raw_len:
            raise PackFormatError(
                f"Raw pack slice length mismatch: expected {validated_raw_len}, got {len(wire)}."
            )
        raw = wire
    else:
        try:
            raw = decompress_zstd_strict(wire, max_raw_bytes=validated_raw_len)
        except Phb1Error as exc:
            raise PackFormatError(f"Invalid zstd pack slice: {exc}") from exc
        if len(raw) != validated_raw_len:
            raise PackFormatError(
                f"Decoded pack slice length mismatch: expected {validated_raw_len}, got {len(raw)}."
            )

    if validated_hash is not None:
        actual_hash = blake3_bytes(raw)
        if not verify_blake3(actual_hash, validated_hash):
            raise PackFormatError(
                f"Pack slice BLAKE3 mismatch: expected {validated_hash}, got {actual_hash}."
            )

    return raw


@runtime_checkable
class PackBackend(Protocol):
    """Strictly synchronous storage backend protocol for immutable ``.phpack`` objects."""

    def put_pack(self, pack_id: str, data: bytes) -> None:
        """Persist immutable ``.phpack`` bytes under ``pack_id``."""
        ...

    def read_range(self, pack_id: str, offset: int, length: int) -> bytes:
        """Read exactly ``length`` bytes starting at ``offset`` from ``pack_id``."""
        ...

    def delete_pack(self, pack_id: str) -> None:
        """Delete ``pack_id`` if present (idempotent if already absent)."""
        ...

    def list_packs(self) -> list[str]:
        """Return sorted bare 32-hex pack IDs currently stored in this backend."""
        ...

    def presign_get_url(self, pack_id: str, expires_seconds: int = 300) -> str | None:
        """Return a presigned GET URL for ``pack_id``, or ``None`` if unsupported."""
        ...

    def close(self) -> None:
        """Release any underlying I/O or network resources."""
        ...


class LocalPackBackend:
    """Synchronous local-disk ``.phpack`` backend with lazy directory creation.

    ``__init__`` performs zero filesystem I/O (never calls ``mkdir()``). Directories
    are created lazily on :meth:`put_pack`, writes use sibling temp files with a
    single ``os.fsync`` + ``os.replace``, and reads reject symlinks via both
    :func:`resolve_within` and ``O_RDONLY | O_NOFOLLOW`` with a short-read loop.
    """

    def __init__(self, packs_dir: Path) -> None:
        self._packs_dir: Path = Path(packs_dir)

    @property
    def packs_dir(self) -> Path:
        """Configured root directory for local ``.phpack`` files."""
        return self._packs_dir

    def _assert_packs_dir_safe(self) -> None:
        try:
            if self._packs_dir.is_symlink():
                raise PackBackendError(f"Packs directory must not be a symlink: {self._packs_dir}")
        except OSError as exc:
            raise PackBackendError(f"Unable to inspect packs directory: {exc}") from exc

    def _resolve_pack_path(self, pack_id: str) -> tuple[str, Path]:
        validated = _validate_pack_id(pack_id)
        self._assert_packs_dir_safe()
        try:
            target = resolve_within(
                self._packs_dir,
                f"{validated}{_PACK_SUFFIX}",
                reject_symlinks=True,
            )
        except PathTraversalError as exc:
            raise PackBackendError(str(exc)) from exc
        return validated, target

    def put_pack(self, pack_id: str, data: bytes) -> None:
        """Lazily create ``packs_dir`` and atomically persist ``pack_id`` with 1 ``fsync``."""
        validated = _validate_pack_id(pack_id)
        payload = _as_bytes(data, name="data")
        self._assert_packs_dir_safe()

        try:
            self._packs_dir.mkdir(parents=True, exist_ok=True)
        except OSError as exc:
            raise PackBackendError(f"Unable to create packs directory: {exc}") from exc

        self._assert_packs_dir_safe()
        if not self._packs_dir.is_dir():
            raise PackBackendError(f"Packs path is not a directory: {self._packs_dir}")

        _, target = self._resolve_pack_path(validated)
        if target.is_dir():
            raise PackBackendError(f"Pack target path is an existing directory: {validated}")

        tmp_path: Path | None = None
        try:
            with tempfile.NamedTemporaryFile(
                mode="wb",
                dir=target.parent,
                prefix=".ph-",
                suffix=".tmp",
                delete=False,
            ) as handle:
                tmp_path = Path(handle.name)
                handle.write(payload)
                handle.flush()
                os.fsync(handle.fileno())
            if target.is_symlink():
                raise PackBackendError(f"Refusing to replace symlink pack target: {validated}")
            os.replace(tmp_path, target)
            tmp_path = None
        except PackStoreError:
            if tmp_path is not None:
                unlink_quietly(tmp_path)
            raise
        except OSError as exc:
            if tmp_path is not None:
                unlink_quietly(tmp_path)
            raise PackBackendError(f"Failed to write pack '{validated}': {exc}") from exc
        except BaseException:
            if tmp_path is not None:
                unlink_quietly(tmp_path)
            raise

    def read_range(self, pack_id: str, offset: int, length: int) -> bytes:
        """Read ``length`` bytes at ``offset`` using ``O_NOFOLLOW`` and a short-read loop."""
        validated, target = self._resolve_pack_path(pack_id)
        start = _validate_non_negative_int(offset, name="offset")
        size = _validate_non_negative_int(length, name="length")

        open_flags = (
            os.O_RDONLY
            | getattr(os, "O_NOFOLLOW", 0)
            | getattr(os, "O_NONBLOCK", 0)
            | getattr(os, "O_BINARY", 0)
        )
        try:
            fd = os.open(target, open_flags)
        except FileNotFoundError as exc:
            raise PackNotFoundError(f"Pack not found: {validated}") from exc
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise PackBackendError(f"Refusing to follow symlink packfile: {validated}") from exc
            raise PackBackendError(f"Unable to open pack '{validated}': {exc}") from exc

        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise PackBackendError(f"Pack target is not a regular file: {validated}")
            if start > st.st_size or start + size > st.st_size:
                raise PackBackendError(
                    f"Requested range [{start}, {start + size}) exceeds pack '{validated}' "
                    f"size ({st.st_size} bytes)."
                )
            if size == 0:
                return b""
            return self._read_exact_fd(fd, validated, start, size)
        except OSError as exc:
            raise PackBackendError(f"Failed reading pack '{validated}': {exc}") from exc
        finally:
            os.close(fd)

    @staticmethod
    def _read_exact_fd(fd: int, pack_id: str, offset: int, length: int) -> bytes:
        pread_fn: _PreadFunc | None = getattr(os, "pread", None)
        remaining = length
        cursor = offset
        chunks: list[bytes] = []

        if pread_fn is not None:
            while remaining > 0:
                chunk = pread_fn(fd, remaining, cursor)
                if not chunk:
                    raise PackBackendError(
                        f"Unexpected EOF reading pack '{pack_id}' at offset {cursor} "
                        f"(expected {length} bytes, read {length - remaining})."
                    )
                chunks.append(chunk)
                read_len = len(chunk)
                cursor += read_len
                remaining -= read_len
        else:
            os.lseek(fd, offset, os.SEEK_SET)
            while remaining > 0:
                chunk = os.read(fd, remaining)
                if not chunk:
                    raise PackBackendError(
                        f"Unexpected EOF reading pack '{pack_id}' at offset "
                        f"{offset + (length - remaining)} "
                        f"(expected {length} bytes, read {length - remaining})."
                    )
                chunks.append(chunk)
                remaining -= len(chunk)

        return chunks[0] if len(chunks) == 1 else b"".join(chunks)

    def delete_pack(self, pack_id: str) -> None:
        """Delete ``pack_id`` if present without creating ``packs_dir``."""
        validated, target = self._resolve_pack_path(pack_id)
        if not self._packs_dir.exists():
            return
        try:
            target.unlink()
        except FileNotFoundError:
            return
        except OSError as exc:
            raise PackBackendError(f"Failed to delete pack '{validated}': {exc}") from exc

    def list_packs(self) -> list[str]:
        """Return sorted bare 32-hex pack IDs in ``packs_dir`` without creating it."""
        self._assert_packs_dir_safe()
        if not self._packs_dir.exists():
            return []
        if not self._packs_dir.is_dir():
            raise PackBackendError(f"Packs path is not a directory: {self._packs_dir}")

        pack_ids: list[str] = []
        try:
            with os.scandir(self._packs_dir) as entries:
                for entry in entries:
                    if entry.is_symlink() or not entry.is_file(follow_symlinks=False):
                        continue
                    name = entry.name
                    if not name.endswith(_PACK_SUFFIX):
                        continue
                    stem = name[: -len(_PACK_SUFFIX)]
                    if _PACK_ID_PATTERN.fullmatch(stem) is not None:
                        pack_ids.append(stem)
        except OSError as exc:
            raise PackBackendError(f"Failed listing packs directory: {exc}") from exc

        pack_ids.sort()
        return pack_ids

    def presign_get_url(self, pack_id: str, expires_seconds: int = 300) -> str | None:
        """Local disk backend does not issue presigned URLs (always returns ``None``)."""
        _validate_pack_id(pack_id)
        if isinstance(expires_seconds, bool) or not isinstance(expires_seconds, int):
            raise ValueError(f"expires_seconds must be an integer, got {expires_seconds!r}.")
        return None

    def close(self) -> None:
        """No-op resource cleanup hook matching :class:`PackBackend`."""

    def __enter__(self) -> Self:
        return self

    def __exit__(self, exc_type: object, exc_val: object, exc_tb: object) -> None:
        self.close()

    def __repr__(self) -> str:
        return f"LocalPackBackend(packs_dir={self._packs_dir!r})"


def _validate_s3_endpoint(
    endpoint_url: str,
    *,
    allow_insecure_http: bool,
) -> tuple[str, str, str, str]:
    """Validate an S3/R2/B2 endpoint URL and return ``(scheme, host_header, base_path, clean_url)``.

    Rejects plain ``http://`` endpoints (including loopback) unless
    ``allow_insecure_http=True``. Omits default ports (``:443`` for HTTPS, ``:80``
    for HTTP) from both ``host_header`` and ``clean_url`` for AWS SigV4 compliance.
    """
    if not isinstance(allow_insecure_http, bool):
        raise ValueError("allow_insecure_http must be a boolean.")
    if not isinstance(endpoint_url, str):
        raise ValueError("endpoint_url must be a string.")
    if _CONTROL_CHAR_RE.search(endpoint_url):
        raise ValueError("endpoint_url must not contain control characters.")
    cleaned = endpoint_url.strip().rstrip("/")
    if not cleaned:
        raise ValueError("endpoint_url must not be empty.")
    if _CONTROL_OR_SPACE_RE.search(cleaned):
        raise ValueError("endpoint_url must not contain whitespace or control characters.")
    if "\\" in cleaned:
        raise ValueError("endpoint_url must not contain backslashes.")
    if "?" in cleaned or "#" in cleaned:
        raise ValueError("endpoint_url must not contain query parameters or fragments.")

    parsed = urllib.parse.urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    if scheme == "http":
        if not allow_insecure_http:
            raise ValueError(
                "Insecure 'http://' S3 endpoint_url is rejected unless allow_insecure_http=True."
            )
    elif scheme != "https":
        raise ValueError(f"Unsupported S3 endpoint_url scheme {parsed.scheme!r}; use 'https'.")

    if parsed.username is not None or parsed.password is not None:
        raise ValueError("endpoint_url must not embed userinfo credentials.")
    if parsed.query or parsed.fragment:
        raise ValueError("endpoint_url must not contain query parameters or fragments.")

    hostname = parsed.hostname
    if not hostname:
        raise ValueError("endpoint_url must include a valid hostname.")

    port = parsed.port  # Validates range 0..65535 and numeric syntax.
    if port is not None and not (1 <= port <= 65535):
        raise ValueError(f"endpoint_url port {port} is out of valid range 1..65535.")
    host_part = f"[{hostname}]" if ":" in hostname else hostname
    is_default_port = (
        port is None
        or (scheme == "https" and port == 443)
        or (scheme == "http" and port == 80)
    )
    host_header = host_part if is_default_port else f"{host_part}:{port}"

    base_path = parsed.path.rstrip("/")
    if base_path:
        if not base_path.startswith("/"):
            raise ValueError("endpoint_url path must start with '/'.")
        path_segments = base_path[1:].split("/")
        if any(seg in ("", ".", "..") for seg in path_segments):
            raise ValueError("endpoint_url path contains invalid path segments.")

    normalized_url = f"{scheme}://{host_header}{base_path}"
    return scheme, host_header, base_path, normalized_url


def _validate_s3_bucket(bucket: str) -> str:
    if not isinstance(bucket, str) or not bucket:
        raise ValueError("S3 bucket must be a non-empty string.")
    if bucket in (".", "..") or _BUCKET_RE.fullmatch(bucket) is None:
        raise ValueError(f"Invalid S3 bucket name: {bucket!r}.")
    return bucket


def _validate_s3_region(region: str) -> str:
    if not isinstance(region, str) or _REGION_RE.fullmatch(region) is None:
        raise ValueError(f"Invalid S3 region: {region!r}.")
    return region


def _validate_s3_prefix(prefix: str) -> str:
    if not isinstance(prefix, str):
        raise ValueError("S3 prefix must be a string.")
    if _CONTROL_CHAR_RE.search(prefix):
        raise ValueError("S3 prefix must not contain control characters.")
    if "\\" in prefix or "?" in prefix or "#" in prefix:
        raise ValueError("S3 prefix must not contain backslashes, '?', or '#'.")
    stripped = prefix.strip("/")
    if not stripped:
        return ""
    segments = stripped.split("/")
    if any(seg in ("", ".", "..") for seg in segments):
        raise ValueError(f"Invalid S3 prefix path segments: {prefix!r}.")
    return "/".join(segments) + "/"


def _validate_s3_credential(value: str, *, name: str) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError(f"{name} must be a non-empty string.")
    if _CONTROL_CHAR_RE.search(value):
        raise ValueError(f"{name} must not contain control characters.")
    return value


def _rfc3986_quote_path(path: str) -> str:
    return urllib.parse.quote(path, safe="-_.~/", encoding="utf-8")


def _rfc3986_quote_param(value: str) -> str:
    return urllib.parse.quote(value, safe="-_.~", encoding="utf-8")


def _canonical_query_string(params: Sequence[tuple[str, str]]) -> str:
    if not params:
        return ""
    encoded = [(_rfc3986_quote_param(k), _rfc3986_quote_param(v)) for k, v in params]
    encoded.sort()
    return "&".join(f"{k}={v}" for k, v in encoded)


def _hmac_sha256(key: bytes, message: str) -> bytes:
    return hmac.new(key, message.encode("utf-8"), hashlib.sha256).digest()


def _derive_sigv4_signing_key(
    secret_access_key: str,
    date_stamp: str,
    region: str,
    service: str = "s3",
) -> bytes:
    k_date = _hmac_sha256(f"AWS4{secret_access_key}".encode(), date_stamp)
    k_region = _hmac_sha256(k_date, region)
    k_service = _hmac_sha256(k_region, service)
    return _hmac_sha256(k_service, "aws4_request")


def _require_identity_content_encoding(response: httpx.Response, *, context: str) -> None:
    """Fail closed if an S3 response declares a non-identity ``Content-Encoding`` header."""
    for raw_enc in response.headers.get_list("content-encoding"):
        for token in raw_enc.split(","):
            cleaned = token.strip().lower()
            if cleaned not in ("", "identity"):
                raise PackBackendError(
                    f"S3 {context} returned disallowed Content-Encoding {raw_enc!r} "
                    "(expected 'identity')."
                )


def _iter_raw_response_chunks(
    response: httpx.Response,
    *,
    chunk_size: int | None = None,
) -> Iterator[bytes]:
    """Yield raw wire chunks without invoking ``httpx`` content decoders.

    Live streaming responses iterate ``response.iter_raw(chunk_size=chunk_size)``
    (defaulting to ``chunk_size=None`` so ``ByteChunker`` never buffers past small
    byte caps). Pre-buffered in-memory responses (such as ``httpx.MockTransport``
    returning ``Response(content=...)``, where ``is_stream_consumed=True``) yield
    slices of ``response.content`` after callers enforce
    :func:`_require_identity_content_encoding`.
    """
    if not response.is_stream_consumed:
        yield from response.iter_raw(chunk_size=chunk_size)
        return
    try:
        raw = response.content
    except httpx.ResponseNotRead:
        return
    step = max(1, chunk_size if chunk_size is not None else 65_536)
    for offset in range(0, len(raw), step):
        yield raw[offset : offset + step]


def _drain_small_response_body(
    response: httpx.Response,
    *,
    max_bytes: int = _MAX_SUCCESS_DRAIN_BYTES,
) -> None:
    """Drain tiny success bodies so HTTP/1.1 keep-alive sockets can be cleanly reused."""
    drained = 0
    for chunk in _iter_raw_response_chunks(response):
        if not chunk:
            continue
        drained += len(chunk)
        if drained > max_bytes:
            break


def _read_bounded_bytes(
    response: httpx.Response,
    *,
    max_bytes: int,
    error_context: str,
) -> bytes:
    """Stream raw response bytes with a hard memory cap before buffering past ``max_bytes``."""
    content_length = response.headers.get("content-length")
    if content_length is not None:
        try:
            declared = int(content_length.strip())
        except ValueError:
            declared = -1
        if declared > max_bytes:
            raise PackBackendError(
                f"{error_context} exceeded maximum allowed size ({max_bytes} bytes)."
            )

    buf = bytearray()
    for chunk in _iter_raw_response_chunks(response):
        if not chunk:
            continue
        if len(buf) + len(chunk) > max_bytes:
            raise PackBackendError(
                f"{error_context} exceeded maximum allowed size ({max_bytes} bytes)."
            )
        buf.extend(chunk)
    return bytes(buf)


def _read_error_body_sample(response: httpx.Response) -> str:
    """Read at most ``_MAX_ERROR_BODY_BYTES`` raw wire bytes from an S3 error stream."""
    buf = bytearray()
    for chunk in _iter_raw_response_chunks(response):
        if not chunk:
            continue
        remaining = _MAX_ERROR_BODY_BYTES - len(buf)
        if remaining <= 0:
            break
        if len(chunk) >= remaining:
            buf.extend(chunk[:remaining])
            break
        buf.extend(chunk)
    return buf.decode("utf-8", errors="replace")[:_MAX_ERROR_BODY_SCAN_CHARS]


def _extract_s3_error_code(response: httpx.Response, body_sample: str) -> str:
    header_code = response.headers.get("x-amz-err-code", "").strip()
    if header_code:
        return _CONTROL_CHAR_RE.sub("", header_code)[:128]
    match = _S3_ERROR_CODE_RE.search(body_sample)
    if match is None:
        return ""
    return _CONTROL_CHAR_RE.sub("", html.unescape(match.group(1)).strip())[:128]


class S3PackBackend:
    """Zero-dependency synchronous S3/R2/B2 packfile backend using AWS SigV4.

    Uses a dedicated synchronous :class:`httpx.Client` with ``trust_env=False``,
    ``follow_redirects=False``, and ``Accept-Encoding: identity``, streaming responses
    with hard byte caps, path-style RFC 3986 SigV4 signing, ``UNSIGNED-PAYLOAD``
    presigned ``GET`` URLs (``1..3600s``), and regex + :func:`html.unescape` paginated
    ``ListObjectsV2`` parsing (zero stdlib XML parser / XXE surface).
    """

    def __init__(
        self,
        endpoint_url: str,
        bucket: str,
        access_key_id: str,
        secret_access_key: str,
        *,
        region: str = "auto",
        prefix: str = "peerhost/packs/",
        allow_insecure_http: bool = False,
        timeout_seconds: float = 60.0,
        transport: httpx.BaseTransport | None = None,
        clock: Callable[[], float] | None = None,
    ) -> None:
        scheme, host_header, base_path, normalized_url = _validate_s3_endpoint(
            endpoint_url,
            allow_insecure_http=allow_insecure_http,
        )
        validated_bucket = _validate_s3_bucket(bucket)
        validated_region = _validate_s3_region(region)
        validated_prefix = _validate_s3_prefix(prefix)
        validated_ak = _validate_s3_credential(access_key_id, name="access_key_id")
        validated_sk = _validate_s3_credential(secret_access_key, name="secret_access_key")

        if (
            isinstance(timeout_seconds, bool)
            or not isinstance(timeout_seconds, (int, float))
            or not math.isfinite(timeout_seconds)
            or timeout_seconds <= 0
        ):
            raise ValueError("timeout_seconds must be a finite positive number.")

        self._scheme: str = scheme
        self._host_header: str = host_header
        self._base_path: str = base_path
        self._endpoint_url: str = normalized_url
        self._bucket: str = validated_bucket
        self._region: str = validated_region
        self._prefix: str = validated_prefix
        self._credentials: _S3Credentials = _S3Credentials(
            access_key_id=validated_ak,
            secret_access_key=validated_sk,
        )
        self._clock: Callable[[], float] = time.time if clock is None else clock
        self._client: httpx.Client = httpx.Client(
            timeout=httpx.Timeout(float(timeout_seconds)),
            follow_redirects=False,
            trust_env=False,
            headers={"Accept-Encoding": "identity"},
            transport=transport,
        )

    def _object_key(self, validated_pack_id: str) -> str:
        return f"{self._prefix}{validated_pack_id}{_PACK_SUFFIX}"

    def _bucket_uri(self) -> str:
        return _rfc3986_quote_path(f"{self._base_path}/{self._bucket}")

    def _object_uri(self, validated_pack_id: str) -> str:
        raw_path = f"{self._base_path}/{self._bucket}/{self._object_key(validated_pack_id)}"
        return _rfc3986_quote_path(raw_path)

    def _utc_stamps(self) -> tuple[str, str]:
        dt = datetime.fromtimestamp(float(self._clock()), tz=UTC)
        return dt.strftime("%Y%m%dT%H%M%SZ"), dt.strftime("%Y%m%d")

    def _build_signed_headers(
        self,
        *,
        method: str,
        canonical_uri: str,
        canonical_query: str,
        payload_hash: str,
        extra_headers: dict[str, str] | None = None,
    ) -> dict[str, str]:
        amz_date, date_stamp = self._utc_stamps()
        credential_scope = f"{date_stamp}/{self._region}/s3/aws4_request"

        headers_to_send: dict[str, str] = {
            "Host": self._host_header,
            "X-Amz-Content-Sha256": payload_hash,
            "X-Amz-Date": amz_date,
        }
        if extra_headers:
            headers_to_send.update(extra_headers)

        canonical_pairs = sorted(
            (name.lower(), " ".join(val.strip().split()))
            for name, val in headers_to_send.items()
        )
        canonical_headers = "".join(f"{k}:{v}\n" for k, v in canonical_pairs)
        signed_headers = ";".join(k for k, _ in canonical_pairs)

        canonical_request = "\n".join(
            (
                method,
                canonical_uri,
                canonical_query,
                canonical_headers,
                signed_headers,
                payload_hash,
            )
        )
        canonical_hash = hashlib.sha256(canonical_request.encode("utf-8")).hexdigest()
        string_to_sign = "\n".join(
            (
                "AWS4-HMAC-SHA256",
                amz_date,
                credential_scope,
                canonical_hash,
            )
        )
        signing_key = _derive_sigv4_signing_key(
            self._credentials.secret_access_key,
            date_stamp,
            self._region,
            "s3",
        )
        signature = hmac.new(
            signing_key,
            string_to_sign.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()

        headers_to_send["Authorization"] = (
            f"AWS4-HMAC-SHA256 Credential={self._credentials.access_key_id}/{credential_scope}, "
            f"SignedHeaders={signed_headers}, Signature={signature}"
        )
        return headers_to_send

    @contextlib.contextmanager
    def _stream_signed(
        self,
        *,
        method: str,
        canonical_uri: str,
        query_params: Sequence[tuple[str, str]] = (),
        body: bytes = b"",
        extra_headers: dict[str, str] | None = None,
    ) -> Iterator[httpx.Response]:
        canonical_query = _canonical_query_string(query_params)
        payload_hash = hashlib.sha256(body).hexdigest()
        headers = self._build_signed_headers(
            method=method,
            canonical_uri=canonical_uri,
            canonical_query=canonical_query,
            payload_hash=payload_hash,
            extra_headers=extra_headers,
        )
        url = f"{self._scheme}://{self._host_header}{canonical_uri}"
        if canonical_query:
            url = f"{url}?{canonical_query}"

        content: bytes | None = body if method == "PUT" else None
        try:
            with self._client.stream(method, url, content=content, headers=headers) as response:
                if 300 <= response.status_code < 400:
                    raise PackBackendError(
                        f"S3 endpoint returned disallowed redirect HTTP {response.status_code} "
                        f"for {method}."
                    )
                _require_identity_content_encoding(response, context=method)
                yield response
        except httpx.HTTPError as exc:
            raise PackBackendError(
                f"S3 transport error during {method}: {type(exc).__name__}."
            ) from exc

    @staticmethod
    def _raise_http_error(method: str, response: httpx.Response, *, context: str) -> None:
        header_code = _CONTROL_CHAR_RE.sub(
            "", response.headers.get("x-amz-err-code", "").strip()
        )[:128]
        if header_code == "RequestTimeTooSkewed":
            raise PackBackendError(
                "S3 request rejected with RequestTimeTooSkewed: check server clock / NTP sync."
            )
        body_sample = _read_error_body_sample(response)
        err_code = header_code or _extract_s3_error_code(response, body_sample)
        if err_code == "RequestTimeTooSkewed" or "RequestTimeTooSkewed" in body_sample:
            raise PackBackendError(
                "S3 request rejected with RequestTimeTooSkewed: check server clock / NTP sync."
            )
        if err_code:
            raise PackBackendError(
                f"S3 {method} failed for {context} with HTTP {response.status_code} ({err_code})."
            )
        raise PackBackendError(
            f"S3 {method} failed for {context} with HTTP {response.status_code}."
        )

    def put_pack(self, pack_id: str, data: bytes) -> None:
        """Upload an immutable ``.phpack`` object to S3/R2/B2 via signed ``PUT``."""
        validated = _validate_pack_id(pack_id)
        payload = _as_bytes(data, name="data")
        with self._stream_signed(
            method="PUT",
            canonical_uri=self._object_uri(validated),
            body=payload,
            extra_headers={"Content-Type": "application/octet-stream"},
        ) as response:
            if response.status_code not in (200, 201, 204):
                self._raise_http_error("PUT", response, context=f"pack '{validated}'")
            _drain_small_response_body(response)

    def read_range(self, pack_id: str, offset: int, length: int) -> bytes:
        """Download ``length`` bytes at ``offset`` via signed ``GET`` with ``Range``."""
        validated = _validate_pack_id(pack_id)
        start = _validate_non_negative_int(offset, name="offset")
        size = _validate_non_negative_int(length, name="length")
        if size == 0:
            return b""

        end = start + size - 1
        with self._stream_signed(
            method="GET",
            canonical_uri=self._object_uri(validated),
            extra_headers={"Range": f"bytes={start}-{end}"},
        ) as response:
            if response.status_code == 404:
                raise PackNotFoundError(f"Pack not found in S3: {validated}")
            if response.status_code == 200:
                raise PackBackendError(
                    f"S3 endpoint returned HTTP 200 instead of 206 Partial Content for range "
                    f"request on pack '{validated}'."
                )
            if response.status_code == 416:
                raise PackBackendError(
                    f"Requested range [{start}, {start + size}) out of bounds for pack "
                    f"'{validated}'."
                )
            if response.status_code != 206:
                self._raise_http_error("GET", response, context=f"pack '{validated}'")

            raw_cr = response.headers.get("content-range")
            if raw_cr is not None:
                cr_match = _CONTENT_RANGE_RE.fullmatch(raw_cr.strip())
                if cr_match is None:
                    raise PackBackendError(
                        f"S3 range response for pack '{validated}' returned malformed "
                        "Content-Range header."
                    )
                cr_start = int(cr_match.group(1))
                cr_end = int(cr_match.group(2))
                cr_total = cr_match.group(3)
                if (
                    cr_start != start
                    or cr_end != end
                    or (cr_total != "*" and cr_end >= int(cr_total))
                ):
                    raise PackBackendError(
                        f"S3 range response for pack '{validated}' returned mismatched "
                        f"Content-Range header (expected bytes {start}-{end})."
                    )

            content = _read_bounded_bytes(
                response,
                max_bytes=size,
                error_context=f"S3 range response for pack '{validated}'",
            )
            if len(content) != size:
                raise PackBackendError(
                    f"S3 range response length mismatch for pack '{validated}': "
                    f"expected {size} bytes, got {len(content)}."
                )
            return content

    def delete_pack(self, pack_id: str) -> None:
        """Delete ``pack_id`` via signed ``DELETE`` (idempotent on 200/204/404)."""
        validated = _validate_pack_id(pack_id)
        with self._stream_signed(
            method="DELETE",
            canonical_uri=self._object_uri(validated),
        ) as response:
            if response.status_code not in (200, 204, 404):
                self._raise_http_error("DELETE", response, context=f"pack '{validated}'")
            _drain_small_response_body(response)

    def list_packs(self) -> list[str]:
        """List all 32-hex pack IDs via paginated ``ListObjectsV2`` without an XML parser."""
        pack_ids: set[str] = set()
        continuation_token: str | None = None
        seen_tokens: set[str] = set()
        bucket_uri = self._bucket_uri()

        for _ in range(_MAX_LIST_PAGES):
            params: list[tuple[str, str]] = [("list-type", "2")]
            if self._prefix:
                params.append(("prefix", self._prefix))
            if continuation_token is not None:
                params.append(("continuation-token", continuation_token))

            with self._stream_signed(
                method="GET",
                canonical_uri=bucket_uri,
                query_params=params,
            ) as response:
                if response.status_code != 200:
                    self._raise_http_error("GET", response, context="ListObjectsV2")
                page_bytes = _read_bounded_bytes(
                    response,
                    max_bytes=_MAX_LIST_PAGE_BYTES,
                    error_context="S3 ListObjectsV2 page",
                )

            body_text = page_bytes.decode("utf-8", errors="replace")
            if "<ListBucketResult" not in body_text or "</ListBucketResult>" not in body_text:
                raise PackBackendError(
                    "S3 ListObjectsV2 response is incomplete or malformed "
                    "(missing ListBucketResult envelope)."
                )

            trunc_match = _XML_IS_TRUNCATED_RE.search(body_text)
            if trunc_match is None:
                raise PackBackendError(
                    "S3 ListObjectsV2 response is malformed (missing IsTruncated element)."
                )

            for key_match in _XML_KEY_RE.finditer(body_text):
                key = html.unescape(key_match.group(1))
                if not key.startswith(self._prefix) or not key.endswith(_PACK_SUFFIX):
                    continue
                rel_name = key[len(self._prefix) :]
                stem = rel_name[: -len(_PACK_SUFFIX)]
                if _PACK_ID_PATTERN.fullmatch(stem) is not None:
                    pack_ids.add(stem)

            is_truncated = trunc_match.group(1).lower() == "true"
            if not is_truncated:
                return sorted(pack_ids)

            token_match = _XML_NEXT_TOKEN_RE.search(body_text)
            if token_match is None:
                raise PackBackendError(
                    "S3 ListObjectsV2 response indicated IsTruncated=true without "
                    "NextContinuationToken."
                )
            next_token = html.unescape(token_match.group(1))
            if next_token in seen_tokens:
                raise PackBackendError(
                    "S3 ListObjectsV2 pagination loop detected: repeated continuation token."
                )
            seen_tokens.add(next_token)
            continuation_token = next_token

        raise PackBackendError(
            f"S3 ListObjectsV2 exceeded maximum page limit ({_MAX_LIST_PAGES} pages)."
        )

    def presign_get_url(self, pack_id: str, expires_seconds: int = 300) -> str:
        """Generate an ``UNSIGNED-PAYLOAD`` AWS SigV4 presigned ``GET`` URL (``1..3600s``)."""
        validated = _validate_pack_id(pack_id)
        if isinstance(expires_seconds, bool) or not isinstance(expires_seconds, int):
            raise ValueError(f"expires_seconds must be an integer, got {expires_seconds!r}.")
        clamped_expires = max(
            _MIN_PRESIGN_EXPIRES_SECONDS,
            min(_MAX_PRESIGN_EXPIRES_SECONDS, expires_seconds),
        )

        amz_date, date_stamp = self._utc_stamps()
        credential_scope = f"{date_stamp}/{self._region}/s3/aws4_request"
        canonical_uri = self._object_uri(validated)

        query_params: list[tuple[str, str]] = [
            ("X-Amz-Algorithm", "AWS4-HMAC-SHA256"),
            ("X-Amz-Credential", f"{self._credentials.access_key_id}/{credential_scope}"),
            ("X-Amz-Date", amz_date),
            ("X-Amz-Expires", str(clamped_expires)),
            ("X-Amz-SignedHeaders", "host"),
        ]
        canonical_query = _canonical_query_string(query_params)
        canonical_headers = f"host:{self._host_header}\n"
        canonical_request = "\n".join(
            (
                "GET",
                canonical_uri,
                canonical_query,
                canonical_headers,
                "host",
                "UNSIGNED-PAYLOAD",
            )
        )
        canonical_hash = hashlib.sha256(canonical_request.encode("utf-8")).hexdigest()
        string_to_sign = "\n".join(
            (
                "AWS4-HMAC-SHA256",
                amz_date,
                credential_scope,
                canonical_hash,
            )
        )
        signing_key = _derive_sigv4_signing_key(
            self._credentials.secret_access_key,
            date_stamp,
            self._region,
            "s3",
        )
        signature = hmac.new(
            signing_key,
            string_to_sign.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()

        return (
            f"{self._scheme}://{self._host_header}{canonical_uri}"
            f"?{canonical_query}&X-Amz-Signature={signature}"
        )

    def close(self) -> None:
        """Close the underlying synchronous ``httpx.Client`` connection pool."""
        self._client.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, exc_type: object, exc_val: object, exc_tb: object) -> None:
        self.close()

    def __repr__(self) -> str:
        return (
            f"S3PackBackend(endpoint_url={self._endpoint_url!r}, "
            f"bucket={self._bucket!r}, region={self._region!r}, "
            f"prefix={self._prefix!r})"
        )

    def __str__(self) -> str:
        return repr(self)


__all__ = [
    "DEFAULT_PACK_TARGET_BYTES",
    "PACK_FOOTER_MAGIC",
    "PACK_ID_RE",
    "PACK_MAGIC",
    "PACK_VERSION",
    "LocalPackBackend",
    "PackBackend",
    "PackBackendError",
    "PackEntryMeta",
    "PackFormatError",
    "PackNotFoundError",
    "PackStoreError",
    "S3PackBackend",
    "build_pack_bytes",
    "decode_pack_slice",
    "parse_pack_footer",
]
