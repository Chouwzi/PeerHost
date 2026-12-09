"""Canonical ``PHB1`` binary blob batch codec with strict single-frame zstd guards.

This module intentionally does **not** import ``zstandard`` or ``blake3`` at module
import time, and must **not** be imported by ``peerhost.shared.__init__``, so the
lightweight launcher extra stays free of optional native dependencies.

Binary wire format:
    - Batch header: ``!4sBBH`` -> ``(b"PHB1", 1, 0, 0)`` (8 bytes)
    - Repeated frames: ``!B32sI`` -> ``(flags, blake3_digest_32b, wire_len)`` (37 bytes)
      followed by ``wire_len`` payload bytes, where ``flags`` is strictly
      :data:`BLOB_FLAG_RAW` (``0x00``) or :data:`BLOB_FLAG_ZSTD` (``0x01``).
"""

from __future__ import annotations

import struct
from collections.abc import Iterable
from collections.abc import Set as AbstractSet
from typing import Any

from peerhost.shared.files import blake3_bytes, validate_blake3_hex, verify_blake3
from peerhost.shared.protocol import (
    BLOB_BATCH_MAGIC,
    BLOB_BATCH_VERSION,
    BLOB_FLAG_RAW,
    BLOB_FLAG_ZSTD,
    MAX_BLOBS_FETCH_REQUEST,
)

PHB1_HEADER_STRUCT: struct.Struct = struct.Struct("!4sBBH")
PHB1_FRAME_STRUCT: struct.Struct = struct.Struct("!B32sI")
VALID_BLOB_FLAGS: frozenset[int] = frozenset({BLOB_FLAG_RAW, BLOB_FLAG_ZSTD})

MAX_PHB1_FRAMES: int = MAX_BLOBS_FETCH_REQUEST  # 4,096 frames
MAX_PHB1_BLOB_BYTES: int = 16 * 1024 * 1024  # 16 MiB per blob (wire & raw)
DEFAULT_MAX_BATCH_WIRE_BYTES: int = 64 * 1024 * 1024  # 64 MiB per PHB1 wire batch
DEFAULT_MAX_BATCH_RAW_BYTES: int = 128 * 1024 * 1024  # 128 MiB per PHB1 decoded batch
DEFAULT_ZSTD_LEVEL: int = 3

ZSTD_MAGIC: bytes = b"\x28\xb5\x2f\xfd"  # RFC 8878 standard frame magic (0xFD2FB528 LE)
ZSTD_RATIO_FLOOR_BYTES: int = 65_536  # 64 KiB floor (Amendment #5)
ZSTD_MAX_EXPANSION_RATIO: int = 100
ZSTD_MAX_WINDOW_BYTES: int = 16 * 1024 * 1024  # 16 MiB max zstd window

_MAX_UINT32: int = 0xFFFFFFFF
_ZSTD_DECOMPRESS_WRITE_SIZE: int = 65_536
_ZSTD_COUNT_WRITE_SIZE: int = 32_768
_ZSTD_SKIPPABLE_SUFFIX: bytes = b"\x2a\x4d\x18"  # 0x184D2A50..0x184D2A5F LE bytes 1..3


class Phb1Error(ValueError):
    """Base error raised for ``PHB1`` binary framing, compression, or integrity failures."""


class Phb1FormatError(Phb1Error):
    """Raised on malformed framing, invalid zstd payloads, ratio abuse, or unexpected digests."""


class Phb1TooLargeError(Phb1Error):
    """Raised when a ``PHB1`` blob or batch exceeds configured wire, raw, or frame limits."""


class Phb1HashMismatchError(Phb1Error):
    """Raised when a decoded ``PHB1`` blob payload fails constant-time BLAKE3 verification."""


class _LimitExceededError(Exception):
    """Internal sentinel raised by :class:`_CountingSink` when streamed output exceeds cap."""

    def __init__(self, observed: int) -> None:
        super().__init__("Output limit exceeded")
        self.observed = observed


class _CountingSink:
    """Zero-retention writable sink bounding unknown-size zstd expansion in O(1) memory."""

    __slots__ = ("_limit", "total")

    def __init__(self, limit: int) -> None:
        self._limit = limit
        self.total = 0

    def write(self, data: bytes | bytearray | memoryview) -> int:
        length = len(data)
        self.total += length
        if self.total > self._limit:
            raise _LimitExceededError(self.total)
        return length


def _import_zstandard() -> Any:
    try:
        import zstandard
    except ImportError as exc:
        raise RuntimeError(
            "The 'zstandard' package is required for PHB1 zstd blob compression. "
            "Install it via server or client dependencies ('pip install zstandard')."
        ) from exc
    return zstandard


def _validate_int_bound(value: int, *, name: str, minimum: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise ValueError(f"{name} must be an integer >= {minimum}, got {value!r}.")
    return value


def _validate_zstd_level(zstd_level: int) -> int:
    if isinstance(zstd_level, bool) or not isinstance(zstd_level, int):
        raise ValueError(f"zstd_level must be an integer, got {zstd_level!r}.")
    return zstd_level


def _as_bytes(data: bytes | bytearray | memoryview, *, name: str) -> bytes:
    if isinstance(data, bytes):
        return data
    if isinstance(data, (bytearray, memoryview)):
        return bytes(data)
    raise TypeError(f"{name} must be bytes-like, got {type(data).__name__}.")


def _as_byte_view(data: bytes | bytearray | memoryview, *, name: str) -> memoryview:
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError(f"{name} must be bytes-like, got {type(data).__name__}.")
    view = memoryview(data)
    if view.format != "B" or view.ndim != 1:
        view = view.cast("B")
    return view


def _is_skippable_zstd_magic(prefix: bytes) -> bool:
    return (
        len(prefix) >= 4
        and 0x50 <= prefix[0] <= 0x5F
        and prefix[1:4] == _ZSTD_SKIPPABLE_SUFFIX
    )


def pack_batch_header() -> bytes:
    """Return the canonical 8-byte ``PHB1`` batch header."""
    return PHB1_HEADER_STRUCT.pack(BLOB_BATCH_MAGIC, BLOB_BATCH_VERSION, 0, 0)


def unpack_batch_header(header: bytes | bytearray | memoryview) -> None:
    """Validate an 8-byte ``PHB1`` batch header or raise :class:`Phb1FormatError`."""
    view = _as_byte_view(header, name="header")
    if len(view) < PHB1_HEADER_STRUCT.size:
        raise Phb1FormatError("Truncated PHB1 batch header.")
    if len(view) != PHB1_HEADER_STRUCT.size:
        raise Phb1FormatError(
            f"Invalid PHB1 batch header length: expected {PHB1_HEADER_STRUCT.size}, "
            f"got {len(view)}."
        )
    magic, version, hdr_flags, reserved = PHB1_HEADER_STRUCT.unpack_from(view, 0)
    if magic != BLOB_BATCH_MAGIC:
        raise Phb1FormatError(f"Invalid PHB1 magic: {magic!r}.")
    if version != BLOB_BATCH_VERSION:
        raise Phb1FormatError(f"Unsupported PHB1 version: {version}.")
    if hdr_flags != 0 or reserved != 0:
        raise Phb1FormatError(
            f"Unsupported non-zero PHB1 header flags/reserved ({hdr_flags}, {reserved})."
        )


def pack_blob_frame(blob_hash: str, flags: int, wire: bytes | bytearray | memoryview) -> bytes:
    """Pack a single validated ``PHB1`` frame header followed by its wire payload."""
    try:
        validated = validate_blake3_hex(blob_hash, name="blob_hash")
    except ValueError as exc:
        raise Phb1FormatError(str(exc)) from exc
    if isinstance(flags, bool) or not isinstance(flags, int) or flags not in VALID_BLOB_FLAGS:
        raise Phb1FormatError(f"Unsupported PHB1 frame flags: {flags!r}.")
    wire_bytes = _as_bytes(wire, name="wire")
    if len(wire_bytes) > _MAX_UINT32:
        raise Phb1TooLargeError("PHB1 frame wire payload exceeds uint32 maximum length.")
    header = PHB1_FRAME_STRUCT.pack(flags, bytes.fromhex(validated), len(wire_bytes))
    return header + wire_bytes if wire_bytes else header


def unpack_frame_header(header: bytes | bytearray | memoryview) -> tuple[int, str, int]:
    """Validate a 37-byte ``PHB1`` frame header, returning ``(flags, blake3_hex, wire_len)``."""
    view = _as_byte_view(header, name="header")
    if len(view) < PHB1_FRAME_STRUCT.size:
        raise Phb1FormatError("Truncated PHB1 frame header.")
    if len(view) != PHB1_FRAME_STRUCT.size:
        raise Phb1FormatError(
            f"Invalid PHB1 frame header length: expected {PHB1_FRAME_STRUCT.size}, got {len(view)}."
        )
    flags, digest_bytes, wire_len = PHB1_FRAME_STRUCT.unpack_from(view, 0)
    if flags not in VALID_BLOB_FLAGS:
        raise Phb1FormatError(f"Unsupported PHB1 frame flags: 0x{flags:02x}.")
    return flags, digest_bytes.hex(), wire_len


def check_aggregate_batch_ratio(
    wire_total: int,
    raw_total: int,
    *,
    ratio_floor_bytes: int = ZSTD_RATIO_FLOOR_BYTES,
    max_ratio: int = ZSTD_MAX_EXPANSION_RATIO,
) -> None:
    """Enforce ``raw_total <= max(ratio_floor_bytes, wire_total * max_ratio)`` across a batch."""
    _validate_int_bound(wire_total, name="wire_total", minimum=0)
    _validate_int_bound(raw_total, name="raw_total", minimum=0)
    _validate_int_bound(ratio_floor_bytes, name="ratio_floor_bytes", minimum=0)
    _validate_int_bound(max_ratio, name="max_ratio", minimum=1)
    ratio_limit = max(ratio_floor_bytes, wire_total * max_ratio)
    if raw_total > ratio_limit:
        raise Phb1FormatError(
            f"PHB1 batch aggregate expansion ({raw_total} raw bytes from {wire_total} wire bytes) "
            f"exceeds ratio limit ({ratio_limit} bytes)."
        )


def decompress_zstd_strict(
    wire: bytes | bytearray | memoryview,
    *,
    max_raw_bytes: int,
    max_window_bytes: int = ZSTD_MAX_WINDOW_BYTES,
    ratio_floor_bytes: int = ZSTD_RATIO_FLOOR_BYTES,
    max_ratio: int = ZSTD_MAX_EXPANSION_RATIO,
) -> bytes:
    """Decompress strictly one standard zstd frame with ratio, size, window, and trailing guards.

    Enforces:
    - non-empty input with exact 4-byte :data:`ZSTD_MAGIC` (rejects skippable frames
      ``0x184D2A50..0x184D2A5F`` and invalid magic)
    - ``dict_id == 0`` (no external zstd dictionaries)
    - rejects ``CONTENTSIZE_ERROR`` and ``window_size > max_window_bytes``
    - expansion ratio ``raw_len <= max(ratio_floor_bytes, wire_len * max_ratio)``
      (:class:`Phb1FormatError`) for both known and unknown ``content_size`` (using an
      O(1)-memory :class:`_CountingSink` pre-gate when ``content_size == CONTENTSIZE_UNKNOWN``)
    - output size ``raw_len <= max_raw_bytes`` (:class:`Phb1TooLargeError`)
    - single-frame decode (``read_across_frames=False``) with ``dobj.flush()``,
      ``dobj.eof is True``, and empty ``dobj.unused_data`` / ``dobj.unconsumed_tail``.
    """
    _validate_int_bound(max_raw_bytes, name="max_raw_bytes", minimum=0)
    _validate_int_bound(max_window_bytes, name="max_window_bytes", minimum=1)
    _validate_int_bound(ratio_floor_bytes, name="ratio_floor_bytes", minimum=0)
    _validate_int_bound(max_ratio, name="max_ratio", minimum=1)

    wire_bytes = _as_bytes(wire, name="wire")
    wire_len = len(wire_bytes)
    if wire_len == 0:
        raise Phb1FormatError("PHB1 zstd frame payload must not be empty.")
    if wire_len < 4:
        raise Phb1FormatError("Invalid zstd frame header in PHB1 payload (truncated magic).")
    if wire_bytes[:4] != ZSTD_MAGIC:
        if _is_skippable_zstd_magic(wire_bytes):
            raise Phb1FormatError("Skippable zstd frames are not permitted in PHB1 payloads.")
        raise Phb1FormatError("Invalid zstd frame header in PHB1 payload.")

    zstd = _import_zstandard()
    try:
        params = zstd.get_frame_parameters(wire_bytes)
    except zstd.ZstdError as exc:
        raise Phb1FormatError(f"Malformed zstd frame header: {exc}") from exc

    if params.dict_id != 0:
        raise Phb1FormatError("zstd dictionaries are not permitted in PHB1 blobs.")
    if params.content_size == zstd.CONTENTSIZE_ERROR:
        raise Phb1FormatError("Invalid zstd frame content size.")
    if params.window_size > max_window_bytes:
        raise Phb1FormatError(
            f"zstd frame window size ({params.window_size}) exceeds {max_window_bytes} bytes."
        )

    ratio_limit = max(ratio_floor_bytes, wire_len * max_ratio)
    dctx = zstd.ZstdDecompressor(max_window_size=max_window_bytes)

    if params.content_size != zstd.CONTENTSIZE_UNKNOWN:
        declared = int(params.content_size)
        if declared > ratio_limit:
            raise Phb1FormatError(
                f"zstd blob expansion ({declared} bytes from {wire_len} wire bytes) "
                f"exceeds ratio limit ({ratio_limit} bytes)."
            )
        if declared > max_raw_bytes:
            raise Phb1TooLargeError(
                f"Decompressed blob size ({declared}) exceeds maximum ({max_raw_bytes} bytes)."
            )
    else:
        # Unknown content size: pre-gate via streaming O(1)-memory sink so a
        # decompression bomb aborts after at most hard_cap + 32 KiB.
        hard_cap = min(ratio_limit, max_raw_bytes)
        sink = _CountingSink(hard_cap)
        try:
            with dctx.stream_writer(
                sink,
                write_size=_ZSTD_COUNT_WRITE_SIZE,
                closefd=False,
            ) as writer:
                writer.write(wire_bytes)
                writer.flush()
        except _LimitExceededError as exc:
            if exc.observed > ratio_limit:
                raise Phb1FormatError(
                    "zstd blob expansion exceeds maximum allowed ratio."
                ) from exc
            raise Phb1TooLargeError(
                f"Decompressed zstd blob exceeds maximum allowed size ({max_raw_bytes} bytes)."
            ) from exc
        except zstd.ZstdError as exc:
            raise Phb1FormatError(f"Invalid zstd blob payload: {exc}") from exc

    dobj = dctx.decompressobj(
        write_size=_ZSTD_DECOMPRESS_WRITE_SIZE,
        read_across_frames=False,
    )
    try:
        decoded = bytes(dobj.decompress(wire_bytes))
        tail = bytes(dobj.flush())
    except zstd.ZstdError as exc:
        raise Phb1FormatError(f"Invalid zstd blob payload: {exc}") from exc

    if tail:
        decoded += tail

    if not dobj.eof:
        raise Phb1FormatError("Truncated zstd frame inside PHB1 blob payload.")
    if dobj.unused_data or dobj.unconsumed_tail:
        raise Phb1FormatError(
            "Trailing bytes or multiple zstd frames found inside PHB1 blob payload."
        )

    raw_len = len(decoded)
    if raw_len > ratio_limit:
        raise Phb1FormatError(
            f"zstd blob expansion ({raw_len} bytes from {wire_len} wire bytes) "
            f"exceeds ratio limit ({ratio_limit} bytes)."
        )
    if raw_len > max_raw_bytes:
        raise Phb1TooLargeError(
            f"Decompressed blob size ({raw_len}) exceeds maximum ({max_raw_bytes} bytes)."
        )
    return decoded


def compress_blob_if_smaller(
    raw: bytes | bytearray | memoryview,
    *,
    zstd_level: int = DEFAULT_ZSTD_LEVEL,
    max_wire_blob_bytes: int = MAX_PHB1_BLOB_BYTES,
    compressor: Any | None = None,
) -> tuple[int, bytes]:
    """Compress ``raw`` with zstd only when strictly smaller and within ``max_wire_blob_bytes``.

    Falls back to ``(BLOB_FLAG_RAW, raw_bytes)`` whenever zstd fails to shrink the
    payload (e.g., empty, tiny, or incompressible near-16 MiB blobs) or expands past
    ``max_wire_blob_bytes``.
    """
    _validate_zstd_level(zstd_level)
    _validate_int_bound(max_wire_blob_bytes, name="max_wire_blob_bytes", minimum=0)
    raw_bytes = _as_bytes(raw, name="raw")
    if not raw_bytes:
        return BLOB_FLAG_RAW, raw_bytes

    cctx = compressor
    if cctx is None:
        zstd = _import_zstandard()
        cctx = zstd.ZstdCompressor(level=zstd_level)
    compressed = bytes(cctx.compress(raw_bytes))
    if len(compressed) < len(raw_bytes) and len(compressed) <= max_wire_blob_bytes:
        return BLOB_FLAG_ZSTD, compressed
    return BLOB_FLAG_RAW, raw_bytes


def encode_blob_batch(
    items: Iterable[tuple[str, bytes, bool]],
    *,
    zstd_level: int = DEFAULT_ZSTD_LEVEL,
    max_frames: int = MAX_PHB1_FRAMES,
    max_blob_bytes: int = MAX_PHB1_BLOB_BYTES,
    max_wire_bytes: int = DEFAULT_MAX_BATCH_WIRE_BYTES,
    max_raw_bytes: int = DEFAULT_MAX_BATCH_RAW_BYTES,
) -> bytes:
    """Encode ``(blake3_hex, raw_bytes, compress_zstd)`` entries into a ``PHB1`` batch.

    Automatically falls back to :data:`BLOB_FLAG_RAW` when zstd compression does not
    strictly shrink a blob or would exceed ``max_blob_bytes``.
    """
    _validate_zstd_level(zstd_level)
    _validate_int_bound(max_frames, name="max_frames", minimum=0)
    _validate_int_bound(max_blob_bytes, name="max_blob_bytes", minimum=0)
    _validate_int_bound(max_wire_bytes, name="max_wire_bytes", minimum=0)
    _validate_int_bound(max_raw_bytes, name="max_raw_bytes", minimum=0)

    header = pack_batch_header()
    total_wire = len(header)
    if total_wire > max_wire_bytes:
        raise Phb1TooLargeError(
            f"PHB1 batch header ({total_wire} bytes) exceeds max_wire_bytes ({max_wire_bytes})."
        )

    parts: list[bytes] = [header]
    total_raw = 0
    compressor: Any | None = None

    for frame_count, (blob_hash, raw_data, use_zstd) in enumerate(items, start=1):
        if frame_count > max_frames:
            raise Phb1TooLargeError(
                f"PHB1 batch frame count exceeds maximum of {max_frames} frames."
            )
        try:
            digest_hex = validate_blake3_hex(blob_hash, name="blob_hash")
        except ValueError as exc:
            raise Phb1FormatError(str(exc)) from exc

        raw_bytes = _as_bytes(raw_data, name="raw_data")
        if len(raw_bytes) > max_blob_bytes:
            raise Phb1TooLargeError(
                f"PHB1 blob '{digest_hex}' size ({len(raw_bytes)}) exceeds maximum "
                f"({max_blob_bytes} bytes)."
            )
        total_raw += len(raw_bytes)
        if total_raw > max_raw_bytes:
            raise Phb1TooLargeError(
                f"PHB1 batch raw size ({total_raw}) exceeds maximum ({max_raw_bytes} bytes)."
            )

        if use_zstd and raw_bytes:
            if compressor is None:
                zstd = _import_zstandard()
                compressor = zstd.ZstdCompressor(level=zstd_level)
            flags, wire = compress_blob_if_smaller(
                raw_bytes,
                zstd_level=zstd_level,
                max_wire_blob_bytes=max_blob_bytes,
                compressor=compressor,
            )
        else:
            flags = BLOB_FLAG_RAW
            wire = raw_bytes

        if len(wire) > _MAX_UINT32:
            raise Phb1TooLargeError("PHB1 frame wire payload exceeds uint32 maximum length.")
        frame_wire = PHB1_FRAME_STRUCT.size + len(wire)
        if total_wire + frame_wire > max_wire_bytes:
            raise Phb1TooLargeError(
                f"PHB1 batch wire size exceeds maximum ({max_wire_bytes} bytes)."
            )
        parts.append(PHB1_FRAME_STRUCT.pack(flags, bytes.fromhex(digest_hex), len(wire)))
        if wire:
            parts.append(wire)
        total_wire += frame_wire

    return b"".join(parts)


def decode_blob_batch(
    data: bytes | bytearray | memoryview,
    *,
    verify_hashes: bool = True,
    max_frames: int = MAX_PHB1_FRAMES,
    max_blob_bytes: int = MAX_PHB1_BLOB_BYTES,
    max_wire_bytes: int = DEFAULT_MAX_BATCH_WIRE_BYTES,
    max_raw_bytes: int = DEFAULT_MAX_BATCH_RAW_BYTES,
    max_window_bytes: int = ZSTD_MAX_WINDOW_BYTES,
    ratio_floor_bytes: int = ZSTD_RATIO_FLOOR_BYTES,
    max_ratio: int = ZSTD_MAX_EXPANSION_RATIO,
    expected_hashes: AbstractSet[str] | None = None,
) -> list[tuple[str, bytes]]:
    """Decode and strictly verify a ``PHB1`` binary blob batch stream.

    Enforces wire/raw/per-blob/frame caps, strict flag allowlist (``0x00``/``0x01``),
    optional ``expected_hashes`` membership (checked before decompression), strict
    single-frame zstd guards, aggregate batch expansion ratio
    ``raw_total <= max(ratio_floor_bytes, wire_total * max_ratio)``, and constant-time
    BLAKE3 digest verification.
    """
    _validate_int_bound(max_frames, name="max_frames", minimum=0)
    _validate_int_bound(max_blob_bytes, name="max_blob_bytes", minimum=0)
    _validate_int_bound(max_wire_bytes, name="max_wire_bytes", minimum=0)
    _validate_int_bound(max_raw_bytes, name="max_raw_bytes", minimum=0)
    _validate_int_bound(max_window_bytes, name="max_window_bytes", minimum=1)
    _validate_int_bound(ratio_floor_bytes, name="ratio_floor_bytes", minimum=0)
    _validate_int_bound(max_ratio, name="max_ratio", minimum=1)
    if expected_hashes is not None and not isinstance(expected_hashes, AbstractSet):
        raise TypeError(
            f"expected_hashes must be a set or None, got {type(expected_hashes).__name__}."
        )

    view = _as_byte_view(data, name="data")
    total_len = len(view)
    if total_len > max_wire_bytes:
        raise Phb1TooLargeError(
            f"PHB1 batch wire size ({total_len}) exceeds maximum ({max_wire_bytes} bytes)."
        )
    if total_len < PHB1_HEADER_STRUCT.size:
        raise Phb1FormatError("Truncated PHB1 batch header.")
    unpack_batch_header(view[: PHB1_HEADER_STRUCT.size])

    pos = PHB1_HEADER_STRUCT.size
    raw_total = 0
    wire_total = 0
    results: list[tuple[str, bytes]] = []

    while pos < total_len:
        if len(results) >= max_frames:
            raise Phb1FormatError(f"PHB1 batch exceeds maximum of {max_frames} frames.")
        if total_len - pos < PHB1_FRAME_STRUCT.size:
            raise Phb1FormatError("Truncated PHB1 frame header.")

        flags, expected_hex, wire_len = unpack_frame_header(
            view[pos : pos + PHB1_FRAME_STRUCT.size]
        )
        pos += PHB1_FRAME_STRUCT.size

        if wire_len > max_blob_bytes:
            raise Phb1TooLargeError(
                f"PHB1 frame wire length ({wire_len}) exceeds maximum ({max_blob_bytes} bytes)."
            )
        if total_len - pos < wire_len:
            raise Phb1FormatError(
                f"Truncated PHB1 frame payload: expected {wire_len} bytes, "
                f"got {total_len - pos}."
            )
        if expected_hashes is not None and expected_hex not in expected_hashes:
            raise Phb1FormatError(
                f"Unexpected PHB1 blob hash not in requested set: {expected_hex}."
            )

        wire = view[pos : pos + wire_len].tobytes()
        pos += wire_len

        remaining_raw = max_raw_bytes - raw_total
        size_cap = min(max_blob_bytes, remaining_raw)
        if flags == BLOB_FLAG_RAW:
            if wire_len > size_cap:
                raise Phb1TooLargeError(
                    f"PHB1 raw payload ({wire_len}) exceeds batch/blob cap ({size_cap} bytes)."
                )
            raw = wire
        else:
            raw = decompress_zstd_strict(
                wire,
                max_raw_bytes=size_cap,
                max_window_bytes=max_window_bytes,
                ratio_floor_bytes=ratio_floor_bytes,
                max_ratio=max_ratio,
            )

        wire_total += wire_len
        raw_total += len(raw)
        check_aggregate_batch_ratio(
            wire_total,
            raw_total,
            ratio_floor_bytes=ratio_floor_bytes,
            max_ratio=max_ratio,
        )

        if verify_hashes:
            actual_hex = blake3_bytes(raw)
            if not verify_blake3(actual_hex, expected_hex):
                raise Phb1HashMismatchError(
                    f"PHB1 blob BLAKE3 mismatch: expected {expected_hex}, got {actual_hex}."
                )
        results.append((expected_hex, raw))

    return results


__all__ = [
    "BLOB_BATCH_MAGIC",
    "BLOB_BATCH_VERSION",
    "BLOB_FLAG_RAW",
    "BLOB_FLAG_ZSTD",
    "DEFAULT_MAX_BATCH_RAW_BYTES",
    "DEFAULT_MAX_BATCH_WIRE_BYTES",
    "DEFAULT_ZSTD_LEVEL",
    "MAX_PHB1_BLOB_BYTES",
    "MAX_PHB1_FRAMES",
    "PHB1_FRAME_STRUCT",
    "PHB1_HEADER_STRUCT",
    "Phb1Error",
    "Phb1FormatError",
    "Phb1HashMismatchError",
    "Phb1TooLargeError",
    "VALID_BLOB_FLAGS",
    "ZSTD_MAGIC",
    "ZSTD_MAX_EXPANSION_RATIO",
    "ZSTD_MAX_WINDOW_BYTES",
    "ZSTD_RATIO_FLOOR_BYTES",
    "check_aggregate_batch_ratio",
    "compress_blob_if_smaller",
    "decode_blob_batch",
    "decompress_zstd_strict",
    "encode_blob_batch",
    "pack_batch_header",
    "pack_blob_frame",
    "unpack_batch_header",
    "unpack_frame_header",
]
