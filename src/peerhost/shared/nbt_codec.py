"""Strictly client-side bounded Anvil chunk codec and structural NBT readers.

This module MUST NOT be invoked for untrusted decompression on the Coordinator
server (decompression bomb defense on low-RAM VPS nodes), and MUST NOT import
``blake3`` or ``zstandard`` at module import time.
"""

from __future__ import annotations

import importlib
import struct
import zlib
from dataclasses import dataclass
from typing import Any

from peerhost.shared.anvil import (
    COMPRESSION_GZIP,
    COMPRESSION_LZ4,
    COMPRESSION_UNCOMPRESSED,
    COMPRESSION_ZLIB,
    EXTERNAL_CHUNK_FLAG,
    LZ4_JAVA_MAGIC,
)

MAX_RAW_NBT_BYTES: int = 16 * 1024 * 1024  # 16 MiB
MAX_NBT_DEPTH: int = 64

_DECOMPRESS_CHUNK_BYTES: int = 65_536  # 64 KiB streaming step
_MAX_GZIP_MEMBERS: int = 64
_MAX_LZ4_BLOCKS: int = 4096
_LZ4_JAVA_HEADER_BYTES: int = 21
_LZ4_METHOD_RAW: int = 0x10
_LZ4_METHOD_LZ4: int = 0x20
_LZ4_HEADER_FIELDS_STRUCT = struct.Struct("<BIII")
_CHUNK_POS_LONG_PACK = struct.Struct("<q")
_CHUNK_POS_INT_PAIR = struct.Struct("<ii")
_GZIP_MAGIC: bytes = b"\x1f\x8b"

# Binary NBT tag identifiers (Java Edition big-endian format)
_TAG_END: int = 0
_TAG_BYTE: int = 1
_TAG_SHORT: int = 2
_TAG_INT: int = 3
_TAG_LONG: int = 4
_TAG_FLOAT: int = 5
_TAG_DOUBLE: int = 6
_TAG_BYTE_ARRAY: int = 7
_TAG_STRING: int = 8
_TAG_LIST: int = 9
_TAG_COMPOUND: int = 10
_TAG_INT_ARRAY: int = 11
_TAG_LONG_ARRAY: int = 12

_FIXED_TAG_SIZES: dict[int, int] = {
    _TAG_BYTE: 1,
    _TAG_SHORT: 2,
    _TAG_INT: 4,
    _TAG_LONG: 8,
    _TAG_FLOAT: 4,
    _TAG_DOUBLE: 8,
}

# Minimum byte size per element for TAG_List count pre-validation (blocks count DoS).
_MIN_TAG_SIZES: dict[int, int] = {
    _TAG_BYTE: 1,
    _TAG_SHORT: 2,
    _TAG_INT: 4,
    _TAG_LONG: 8,
    _TAG_FLOAT: 4,
    _TAG_DOUBLE: 8,
    _TAG_BYTE_ARRAY: 4,
    _TAG_STRING: 2,
    _TAG_LIST: 5,
    _TAG_COMPOUND: 1,
    _TAG_INT_ARRAY: 4,
    _TAG_LONG_ARRAY: 4,
}

_PROTECTED_VANILLA_ENTITIES: frozenset[str] = frozenset(
    {
        "minecraft:villager",
        "minecraft:zombie_villager",
        "minecraft:wandering_trader",
        "minecraft:iron_golem",
        "minecraft:snow_golem",
        "minecraft:allay",
        "minecraft:sniffer",
        "minecraft:happy_ghast",
        "minecraft:armor_stand",
        "minecraft:item_frame",
        "minecraft:glow_item_frame",
        "minecraft:painting",
        "minecraft:leash_knot",
        "minecraft:end_crystal",
        "minecraft:marker",
        "minecraft:item_display",
        "minecraft:block_display",
        "minecraft:text_display",
        "minecraft:interaction",
        "minecraft:shulker",
        "minecraft:ender_dragon",
        "minecraft:wither",
        "minecraft:warden",
        "minecraft:elder_guardian",
        "minecraft:boat",
        "minecraft:chest_boat",
    }
)

_FORCED_TICKET_TYPES: frozenset[str] = frozenset({"minecraft:forced", "forced"})

_ZLIB_BACKEND: Any | None = None


class NbtCodecError(ValueError):
    """Base error raised for Anvil NBT decompression or binary parsing failures."""


class NbtDecompressionLimitError(NbtCodecError):
    """Raised when a compressed or raw NBT payload exceeds ``max_raw_bytes``."""


class NbtFormatError(NbtCodecError):
    """Raised when compressed framing or binary NBT structure is invalid."""


@dataclass(frozen=True, slots=True)
class ChunkPruneInfo:
    """Pruner-relevant structural metadata extracted from a single chunk NBT payload."""

    inhabited_time: int | None
    has_block_entities: bool
    palette_blocks: frozenset[str]
    status: str | None


def _as_byte_view(data: bytes | bytearray | memoryview) -> memoryview:
    if not isinstance(data, (bytes, bytearray, memoryview)):
        raise TypeError(f"Expected bytes-like object, got {type(data).__name__}.")
    view = memoryview(data)
    if view.format != "B" or view.ndim != 1:
        view = view.cast("B")
    return view


def _validate_max_raw_bytes(max_raw_bytes: int) -> int:
    if isinstance(max_raw_bytes, bool) or not isinstance(max_raw_bytes, int) or max_raw_bytes < 0:
        raise ValueError(f"max_raw_bytes must be a non-negative integer, got {max_raw_bytes!r}.")
    return max_raw_bytes


def _get_zlib_backend() -> Any:
    """Lazily resolve optional ``isal.isal_zlib`` with clean fallback to stdlib ``zlib``."""
    global _ZLIB_BACKEND
    if _ZLIB_BACKEND is not None:
        return _ZLIB_BACKEND
    try:
        isal_mod = importlib.import_module("isal.isal_zlib")
    except ImportError:
        _ZLIB_BACKEND = zlib
        return zlib
    if hasattr(isal_mod, "compress") and hasattr(isal_mod, "decompressobj"):
        _ZLIB_BACKEND = isal_mod
        return isal_mod
    _ZLIB_BACKEND = zlib
    return zlib


def _decompress_zlib_stream(
    view: memoryview,
    *,
    wbits: int,
    max_raw_bytes: int,
    allow_concatenated_members: bool,
) -> bytes:
    """Stream-decompress a ZLIB or GZIP buffer under a strict ``max_raw_bytes`` ceiling."""
    if len(view) == 0:
        raise NbtFormatError("Compressed payload must not be empty.")

    out = bytearray()
    pending_buf: bytes | memoryview = view
    members = 0

    try:
        while True:
            members += 1
            if members > _MAX_GZIP_MEMBERS:
                raise NbtFormatError(
                    f"Compressed stream exceeds maximum member count ({_MAX_GZIP_MEMBERS})."
                )
            dobj = zlib.decompressobj(wbits)
            pos = 0
            total_in = len(pending_buf)

            while pos < total_in or dobj.unconsumed_tail:
                if dobj.unconsumed_tail:
                    in_chunk: bytes | memoryview = dobj.unconsumed_tail
                else:
                    in_chunk = pending_buf[pos : pos + _DECOMPRESS_CHUNK_BYTES]
                    pos += len(in_chunk)

                remaining = max_raw_bytes - len(out)
                step = min(remaining + 1, _DECOMPRESS_CHUNK_BYTES)
                piece = dobj.decompress(in_chunk, step)
                if len(out) + len(piece) > max_raw_bytes:
                    raise NbtDecompressionLimitError(
                        f"Decompressed payload exceeds maximum allowed {max_raw_bytes} bytes."
                    )
                if piece:
                    out.extend(piece)
                elif dobj.unconsumed_tail:
                    raise NbtFormatError("Stalled compressed stream without forward progress.")

                if dobj.eof:
                    break

            if not dobj.eof:
                tail = dobj.flush()
                if len(out) + len(tail) > max_raw_bytes:
                    raise NbtDecompressionLimitError(
                        f"Decompressed payload exceeds maximum allowed {max_raw_bytes} bytes."
                    )
                if tail:
                    out.extend(tail)
                if not dobj.eof:
                    raise NbtFormatError("Truncated compressed stream (EOF not reached).")

            unused = dobj.unused_data
            has_more = bool(unused) or pos < total_in
            if not has_more:
                break
            if not allow_concatenated_members:
                raise NbtFormatError("Unexpected trailing bytes after compressed stream.")
            if unused and pos < total_in:
                pending_buf = unused + bytes(pending_buf[pos:])
            elif unused:
                pending_buf = unused
            else:
                pending_buf = pending_buf[pos:]
    except zlib.error as exc:
        raise NbtFormatError(f"Malformed compressed stream: {exc}") from exc

    return bytes(out)


def decompress_gzip_bounded(
    data: bytes | bytearray | memoryview,
    max_raw_bytes: int = MAX_RAW_NBT_BYTES,
) -> bytes:
    """Decompress a GZIP payload via bounded streaming capped at ``max_raw_bytes``."""
    _validate_max_raw_bytes(max_raw_bytes)
    view = _as_byte_view(data)
    return _decompress_zlib_stream(
        view,
        wbits=16 + zlib.MAX_WBITS,
        max_raw_bytes=max_raw_bytes,
        allow_concatenated_members=True,
    )


def _decompress_lz4_raw_block(src: memoryview, expected_len: int) -> bytes:
    """Decode one raw LZ4 block with strict bounds and overlapping RLE match support."""
    src_len = len(src)
    src_pos = 0
    out = bytearray()

    while src_pos < src_len:
        token = src[src_pos]
        src_pos += 1

        literal_len = (token >> 4) & 0x0F
        match_base = token & 0x0F

        if literal_len == 15:
            while True:
                if src_pos >= src_len:
                    raise NbtFormatError("Truncated LZ4 literal length extension.")
                ext = src[src_pos]
                src_pos += 1
                literal_len += ext
                if len(out) + literal_len > expected_len:
                    raise NbtFormatError("LZ4 literal length exceeds declared block size.")
                if ext != 255:
                    break

        if src_pos + literal_len > src_len:
            raise NbtFormatError("Truncated LZ4 literal payload.")
        if len(out) + literal_len > expected_len:
            raise NbtFormatError("LZ4 literal payload exceeds declared block size.")
        if literal_len:
            out.extend(src[src_pos : src_pos + literal_len])
            src_pos += literal_len

        if src_pos == src_len:
            if match_base != 0:
                raise NbtFormatError("Non-zero match length in terminal LZ4 sequence.")
            break

        if src_pos + 2 > src_len:
            raise NbtFormatError("Truncated LZ4 match offset.")
        offset = src[src_pos] | (src[src_pos + 1] << 8)
        src_pos += 2
        if offset == 0 or offset > len(out):
            raise NbtFormatError(f"Invalid LZ4 match offset {offset} at output length {len(out)}.")

        match_len = match_base + 4
        if match_base == 15:
            while True:
                if src_pos >= src_len:
                    raise NbtFormatError("Truncated LZ4 match length extension.")
                ext = src[src_pos]
                src_pos += 1
                match_len += ext
                if len(out) + match_len > expected_len:
                    raise NbtFormatError("LZ4 match length exceeds declared block size.")
                if ext != 255:
                    break

        if len(out) + match_len > expected_len:
            raise NbtFormatError("LZ4 match exceeds declared block size.")

        if offset >= match_len:
            start = len(out) - offset
            out.extend(out[start : start + match_len])
        else:
            pattern = bytes(out[-offset:])
            full_repeats, remainder = divmod(match_len, offset)
            if full_repeats:
                out.extend(pattern * full_repeats)
            if remainder:
                out.extend(pattern[:remainder])

    if len(out) != expected_len:
        raise NbtFormatError(
            f"LZ4 block decompressed length mismatch: expected {expected_len}, got {len(out)}."
        )
    return bytes(out)


def _decompress_lz4_java_bounded(view: memoryview, *, max_raw_bytes: int) -> bytes:
    """Decode ``lz4-java`` ``LZ4BlockOutputStream`` framing under a strict byte ceiling."""
    total_len = len(view)
    if total_len < _LZ4_JAVA_HEADER_BYTES:
        raise NbtFormatError("Truncated LZ4Block header.")

    pos = 0
    blocks = 0
    out = bytearray()

    while pos < total_len:
        if blocks >= _MAX_LZ4_BLOCKS:
            raise NbtFormatError(f"LZ4Block stream exceeds maximum of {_MAX_LZ4_BLOCKS} blocks.")
        if total_len - pos < _LZ4_JAVA_HEADER_BYTES:
            raise NbtFormatError("Truncated LZ4Block header.")
        if view[pos : pos + 8] != LZ4_JAVA_MAGIC:
            raise NbtFormatError("Invalid LZ4Block magic bytes.")

        token, compressed_len, decompressed_len, _checksum = _LZ4_HEADER_FIELDS_STRUCT.unpack_from(
            view, pos + 8
        )
        method = token & 0xF0
        if method not in (_LZ4_METHOD_RAW, _LZ4_METHOD_LZ4):
            raise NbtFormatError(f"Unsupported LZ4Block method: 0x{method:02x}.")

        pos += _LZ4_JAVA_HEADER_BYTES
        blocks += 1

        if compressed_len == 0 and decompressed_len == 0:
            if pos != total_len:
                raise NbtFormatError("Trailing bytes after LZ4Block terminal EOF block.")
            break
        if compressed_len == 0 or decompressed_len == 0:
            raise NbtFormatError("Invalid zero length in non-terminal LZ4Block header.")

        if len(out) + decompressed_len > max_raw_bytes:
            raise NbtDecompressionLimitError(
                f"Decompressed LZ4Block payload exceeds maximum allowed {max_raw_bytes} bytes."
            )
        if pos + compressed_len > total_len:
            raise NbtFormatError("Truncated LZ4Block payload.")

        block_wire = view[pos : pos + compressed_len]
        pos += compressed_len

        if method == _LZ4_METHOD_RAW:
            if compressed_len != decompressed_len:
                raise NbtFormatError(
                    "Raw LZ4Block length mismatch between compressed and decompressed lengths."
                )
            out.extend(block_wire)
        else:
            out.extend(_decompress_lz4_raw_block(block_wire, decompressed_len))

    return bytes(out)


def decode_anvil_chunk_nbt(
    compression_type: int,
    payload: bytes | bytearray | memoryview,
    *,
    max_raw_bytes: int = MAX_RAW_NBT_BYTES,
) -> bytes:
    """Decompress one inline Anvil chunk payload to raw NBT with strict bomb guards."""
    _validate_max_raw_bytes(max_raw_bytes)
    if isinstance(compression_type, bool) or not isinstance(compression_type, int):
        raise NbtFormatError(
            f"compression_type must be an integer, got {type(compression_type).__name__}."
        )
    if compression_type >= 0 and (compression_type & EXTERNAL_CHUNK_FLAG):
        raise NbtFormatError("External chunk (.mcc) marker cannot be decoded inline.")

    view = _as_byte_view(payload)
    if compression_type == COMPRESSION_GZIP:
        return decompress_gzip_bounded(view, max_raw_bytes=max_raw_bytes)
    if compression_type == COMPRESSION_ZLIB:
        return _decompress_zlib_stream(
            view,
            wbits=zlib.MAX_WBITS,
            max_raw_bytes=max_raw_bytes,
            allow_concatenated_members=False,
        )
    if compression_type == COMPRESSION_UNCOMPRESSED:
        if len(view) > max_raw_bytes:
            raise NbtDecompressionLimitError(
                f"Uncompressed chunk payload ({len(view)}) exceeds maximum {max_raw_bytes} bytes."
            )
        return view.tobytes()
    if compression_type == COMPRESSION_LZ4:
        return _decompress_lz4_java_bounded(view, max_raw_bytes=max_raw_bytes)

    raise NbtFormatError(f"Unsupported Anvil chunk compression type: {compression_type}.")


def encode_anvil_chunk_zlib(
    raw_nbt: bytes | bytearray | memoryview,
    *,
    level: int = 6,
) -> bytes:
    """Compress raw NBT bytes to RFC 1950 ZLIB (Anvil type 2), using ``isal`` if available."""
    if isinstance(level, bool) or not isinstance(level, int) or not (-1 <= level <= 9):
        raise ValueError(f"ZLIB compression level must be an integer in -1..9, got {level!r}.")
    view = _as_byte_view(raw_nbt)
    backend = _get_zlib_backend()
    if backend is zlib:
        return zlib.compress(view, level)

    # python-isal caps compression level at ISAL_BEST_COMPRESSION (3).
    effective_level = level
    if effective_level == -1:
        effective_level = int(getattr(backend, "ISAL_DEFAULT_COMPRESSION", 2))
    else:
        max_isal = int(getattr(backend, "ISAL_BEST_COMPRESSION", 3))
        if effective_level > max_isal:
            effective_level = max_isal
    return bytes(backend.compress(view, effective_level))


# ---------------------------------------------------------------------------
# Bounded structural Java Edition binary NBT reader
# ---------------------------------------------------------------------------


class _NbtReader:
    """Zero-copy big-endian NBT cursor with strict depth and bounds enforcement."""

    __slots__ = ("_view", "_len", "_pos", "_max_depth")

    def __init__(
        self,
        data: bytes | bytearray | memoryview,
        *,
        max_depth: int = MAX_NBT_DEPTH,
    ) -> None:
        view = _as_byte_view(data)
        if len(view) > MAX_RAW_NBT_BYTES:
            raise NbtDecompressionLimitError(
                f"Raw NBT size ({len(view)}) exceeds maximum {MAX_RAW_NBT_BYTES} bytes."
            )
        self._view = view
        self._len = len(view)
        self._pos = 0
        self._max_depth = max_depth

    def _ensure(self, count: int) -> None:
        if count < 0 or self._pos + count > self._len:
            raise NbtFormatError("Unexpected end of binary NBT stream.")

    def _check_depth(self, depth: int) -> None:
        if depth > self._max_depth:
            raise NbtFormatError(f"NBT nesting depth exceeds maximum of {self._max_depth}.")

    def read_u8(self) -> int:
        self._ensure(1)
        val = self._view[self._pos]
        self._pos += 1
        return val

    def read_i8(self) -> int:
        self._ensure(1)
        val = struct.unpack_from(">b", self._view, self._pos)[0]
        self._pos += 1
        return int(val)

    def read_u16(self) -> int:
        self._ensure(2)
        val = struct.unpack_from(">H", self._view, self._pos)[0]
        self._pos += 2
        return int(val)

    def read_i32(self) -> int:
        self._ensure(4)
        val = struct.unpack_from(">i", self._view, self._pos)[0]
        self._pos += 4
        return int(val)

    def read_i64(self) -> int:
        self._ensure(8)
        val = struct.unpack_from(">q", self._view, self._pos)[0]
        self._pos += 8
        return int(val)

    def read_string(self) -> str:
        length = self.read_u16()
        self._ensure(length)
        raw = self._view[self._pos : self._pos + length].tobytes()
        self._pos += length
        return raw.decode("utf-8", errors="replace")

    def read_int_array_prefix(self, limit: int) -> tuple[int, ...]:
        """Read up to ``limit`` leading int32 values from ``TAG_Int_Array`` and skip the rest."""
        count = self.read_i32()
        if count < 0:
            raise NbtFormatError(f"Negative TAG_Int_Array length: {count}.")
        byte_len = count * 4
        self._ensure(byte_len)
        take = min(count, limit) if limit > 0 else 0
        if take == 0:
            vals: tuple[int, ...] = ()
        else:
            vals = tuple(int(v) for v in struct.unpack_from(f">{take}i", self._view, self._pos))
        self._pos += byte_len
        return vals

    def skip_int_array_non_empty(self) -> bool:
        """Skip a ``TAG_Int_Array`` in O(1) time/RAM and return whether it has ``count > 0``."""
        count = self.read_i32()
        if count < 0:
            raise NbtFormatError(f"Negative TAG_Int_Array length: {count}.")
        byte_len = count * 4
        self._ensure(byte_len)
        self._pos += byte_len
        return count > 0

    def read_long_array(self) -> list[int]:
        count = self.read_i32()
        if count < 0:
            raise NbtFormatError(f"Negative TAG_Long_Array length: {count}.")
        byte_len = count * 8
        self._ensure(byte_len)
        if count == 0:
            return []
        vals = list(struct.unpack_from(f">{count}q", self._view, self._pos))
        self._pos += byte_len
        return vals

    def read_list_header(self, depth: int) -> tuple[int, int]:
        self._check_depth(depth)
        elem_type = self.read_u8()
        count = self.read_i32()
        if count < 0:
            raise NbtFormatError(f"Negative TAG_List length: {count}.")
        if count == 0:
            if elem_type != _TAG_END and elem_type not in _MIN_TAG_SIZES:
                raise NbtFormatError(f"Unknown NBT list element tag id: {elem_type}.")
            return elem_type, 0
        min_size = _MIN_TAG_SIZES.get(elem_type)
        if min_size is None:
            raise NbtFormatError(f"Invalid NBT list element tag id {elem_type} for non-empty list.")
        if count * min_size > self._len - self._pos:
            raise NbtFormatError("NBT TAG_List element count exceeds remaining input bytes.")
        return elem_type, count

    def skip_list_elements(self, elem_type: int, count: int, depth: int) -> None:
        """Skip ``count`` ``TAG_List`` elements using an O(1) jump for fixed-size primitives."""
        if count < 0:
            raise NbtFormatError(f"Negative TAG_List length: {count}.")
        if count == 0:
            return
        elem_fixed = _FIXED_TAG_SIZES.get(elem_type)
        if elem_fixed is not None:
            self._ensure(count * elem_fixed)
            self._pos += count * elem_fixed
            return
        if elem_type not in _MIN_TAG_SIZES:
            raise NbtFormatError(f"Invalid NBT list element tag id {elem_type} for non-empty list.")
        for _ in range(count):
            self.skip_payload(elem_type, depth)

    def open_root_compound(self) -> str:
        root_type = self.read_u8()
        if root_type != _TAG_COMPOUND:
            raise NbtFormatError(
                f"Expected root TAG_Compound ({_TAG_COMPOUND}), got tag id {root_type}."
            )
        return self.read_string()

    def skip_payload(self, tag_id: int, depth: int) -> None:
        fixed = _FIXED_TAG_SIZES.get(tag_id)
        if fixed is not None:
            self._ensure(fixed)
            self._pos += fixed
            return
        if tag_id == _TAG_STRING:
            length = self.read_u16()
            self._ensure(length)
            self._pos += length
            return
        if tag_id == _TAG_BYTE_ARRAY:
            count = self.read_i32()
            if count < 0:
                raise NbtFormatError(f"Negative TAG_Byte_Array length: {count}.")
            self._ensure(count)
            self._pos += count
            return
        if tag_id == _TAG_INT_ARRAY:
            count = self.read_i32()
            if count < 0:
                raise NbtFormatError(f"Negative TAG_Int_Array length: {count}.")
            self._ensure(count * 4)
            self._pos += count * 4
            return
        if tag_id == _TAG_LONG_ARRAY:
            count = self.read_i32()
            if count < 0:
                raise NbtFormatError(f"Negative TAG_Long_Array length: {count}.")
            self._ensure(count * 8)
            self._pos += count * 8
            return
        if tag_id == _TAG_LIST:
            elem_type, count = self.read_list_header(depth)
            self.skip_list_elements(elem_type, count, depth + 1)
            return
        if tag_id == _TAG_COMPOUND:
            self._check_depth(depth)
            while True:
                child_type = self.read_u8()
                if child_type == _TAG_END:
                    return
                _ = self.read_string()
                self.skip_payload(child_type, depth + 1)
            return
        raise NbtFormatError(f"Unknown NBT tag id: {tag_id}.")


def _maybe_decompress_nbt_file(raw_bytes: bytes | bytearray | memoryview) -> bytes:
    """Decompress GZIP-wrapped Minecraft ``.dat`` files under ``MAX_RAW_NBT_BYTES``."""
    view = _as_byte_view(raw_bytes)
    if len(view) >= 2 and view[:2] == _GZIP_MAGIC:
        return decompress_gzip_bounded(view, max_raw_bytes=MAX_RAW_NBT_BYTES)
    if len(view) > MAX_RAW_NBT_BYTES:
        raise NbtDecompressionLimitError(
            f"Raw NBT payload ({len(view)}) exceeds maximum {MAX_RAW_NBT_BYTES} bytes."
        )
    if isinstance(raw_bytes, bytes):
        return raw_bytes
    return view.tobytes()


# ---------------------------------------------------------------------------
# Pruner & world metadata NBT parsers
# ---------------------------------------------------------------------------


def _read_palette_list(reader: _NbtReader, palette: set[str], depth: int) -> None:
    elem_type, count = reader.read_list_header(depth)
    if elem_type != _TAG_COMPOUND:
        reader.skip_list_elements(elem_type, count, depth + 1)
        return
    for _ in range(count):
        reader._check_depth(depth + 1)
        while True:
            child_type = reader.read_u8()
            if child_type == _TAG_END:
                break
            name = reader.read_string()
            if name == "Name" and child_type == _TAG_STRING:
                palette.add(reader.read_string())
            else:
                reader.skip_payload(child_type, depth + 2)


def _read_block_states_compound(reader: _NbtReader, palette: set[str], depth: int) -> None:
    reader._check_depth(depth)
    while True:
        child_type = reader.read_u8()
        if child_type == _TAG_END:
            return
        name = reader.read_string()
        if name == "palette" and child_type == _TAG_LIST:
            _read_palette_list(reader, palette, depth + 1)
        else:
            reader.skip_payload(child_type, depth + 1)


def _read_sections_list(reader: _NbtReader, palette: set[str], depth: int) -> None:
    elem_type, count = reader.read_list_header(depth)
    if elem_type != _TAG_COMPOUND:
        reader.skip_list_elements(elem_type, count, depth + 1)
        return
    for _ in range(count):
        reader._check_depth(depth + 1)
        while True:
            child_type = reader.read_u8()
            if child_type == _TAG_END:
                break
            name = reader.read_string()
            if name == "block_states" and child_type == _TAG_COMPOUND:
                _read_block_states_compound(reader, palette, depth + 2)
            elif name in ("Palette", "palette") and child_type == _TAG_LIST:
                _read_palette_list(reader, palette, depth + 2)
            else:
                reader.skip_payload(child_type, depth + 2)


def _scan_chunk_compound(
    reader: _NbtReader,
    depth: int,
    *,
    allow_level_descent: bool,
) -> tuple[int | None, bool, set[str], str | None]:
    reader._check_depth(depth)
    inhabited_time: int | None = None
    has_block_entities = False
    palette: set[str] = set()
    status: str | None = None

    while True:
        child_type = reader.read_u8()
        if child_type == _TAG_END:
            break
        name = reader.read_string()

        if name == "InhabitedTime" and child_type == _TAG_LONG:
            inhabited_time = reader.read_i64()
        elif name == "InhabitedTime" and child_type == _TAG_INT:
            inhabited_time = reader.read_i32()
        elif name in ("Status", "status") and child_type == _TAG_STRING:
            status = reader.read_string()
        elif name in ("block_entities", "TileEntities") and child_type == _TAG_LIST:
            elem_type, count = reader.read_list_header(depth + 1)
            if count > 0:
                has_block_entities = True
            reader.skip_list_elements(elem_type, count, depth + 2)
        elif name in ("sections", "Sections") and child_type == _TAG_LIST:
            _read_sections_list(reader, palette, depth + 1)
        elif allow_level_descent and name == "Level" and child_type == _TAG_COMPOUND:
            lvl_inh, lvl_be, lvl_pal, lvl_status = _scan_chunk_compound(
                reader, depth + 1, allow_level_descent=False
            )
            if inhabited_time is None and lvl_inh is not None:
                inhabited_time = lvl_inh
            if lvl_be:
                has_block_entities = True
            palette.update(lvl_pal)
            if status is None and lvl_status is not None:
                status = lvl_status
        else:
            reader.skip_payload(child_type, depth + 1)

    return inhabited_time, has_block_entities, palette, status


def parse_chunk_prune_metadata(raw_nbt: bytes | bytearray | memoryview) -> ChunkPruneInfo:
    """Extract pruner metadata from raw uncompressed chunk NBT (MC 1.13 through 26.1+)."""
    reader = _NbtReader(raw_nbt)
    reader.open_root_compound()
    inhabited_time, has_block_entities, palette, status = _scan_chunk_compound(
        reader, depth=1, allow_level_descent=True
    )
    return ChunkPruneInfo(
        inhabited_time=inhabited_time,
        has_block_entities=has_block_entities,
        palette_blocks=frozenset(palette),
        status=status,
    )


def _is_protected_entity_id(entity_id: str) -> bool:
    lowered = entity_id.strip().lower()
    if not lowered:
        return False
    normalized = lowered if ":" in lowered else f"minecraft:{lowered}"
    if normalized in _PROTECTED_VANILLA_ENTITIES:
        return True
    if not normalized.startswith("minecraft:"):
        return True
    local = normalized.split(":", 1)[1]
    return (
        local.endswith("_boat")
        or local.endswith("_raft")
        or local.endswith("minecart")
    )


def _compound_is_non_empty(reader: _NbtReader, depth: int) -> bool:
    reader._check_depth(depth)
    non_empty = False
    while True:
        child_type = reader.read_u8()
        if child_type == _TAG_END:
            return non_empty
        non_empty = True
        _ = reader.read_string()
        reader.skip_payload(child_type, depth + 1)


def _equipment_has_protected_slot(reader: _NbtReader, depth: int) -> bool:
    """Return ``True`` if MC 1.21.5+ ``equipment`` contains non-empty ``saddle`` or ``body``."""
    reader._check_depth(depth)
    protected = False
    while True:
        child_type = reader.read_u8()
        if child_type == _TAG_END:
            return protected
        slot_name = reader.read_string()
        if slot_name in ("saddle", "body") and child_type == _TAG_COMPOUND:
            if _compound_is_non_empty(reader, depth + 1):
                protected = True
        else:
            reader.skip_payload(child_type, depth + 1)


def _scan_entity_compound(reader: _NbtReader, depth: int) -> bool:
    reader._check_depth(depth)
    protected = False

    while True:
        child_type = reader.read_u8()
        if child_type == _TAG_END:
            return protected
        name = reader.read_string()

        if name == "id" and child_type == _TAG_STRING:
            entity_id = reader.read_string()
            if _is_protected_entity_id(entity_id):
                protected = True
        elif name == "CustomName":
            if child_type == _TAG_STRING:
                if reader.read_string().strip():
                    protected = True
            elif child_type == _TAG_COMPOUND:
                if _compound_is_non_empty(reader, depth + 1):
                    protected = True
            elif child_type == _TAG_LIST:
                elem_type, count = reader.read_list_header(depth + 1)
                if count > 0:
                    protected = True
                reader.skip_list_elements(elem_type, count, depth + 2)
            else:
                reader.skip_payload(child_type, depth + 1)
        elif name in (
            "PersistenceRequired",
            "Tame",
            "Saddle",
            "ChestedHorse",
            "FromBucket",
        ) and child_type == _TAG_BYTE:
            if reader.read_i8() != 0:
                protected = True
        elif name == "equipment" and child_type == _TAG_COMPOUND:
            if _equipment_has_protected_slot(reader, depth + 1):
                protected = True
        elif name in ("Owner", "OwnerUUID", "SaddleItem", "Leash", "leash"):
            if child_type == _TAG_STRING:
                if reader.read_string().strip():
                    protected = True
            elif child_type == _TAG_COMPOUND:
                if _compound_is_non_empty(reader, depth + 1):
                    protected = True
            elif child_type == _TAG_INT_ARRAY:
                if reader.skip_int_array_non_empty():
                    protected = True
            else:
                reader.skip_payload(child_type, depth + 1)
        elif name == "Passengers" and child_type == _TAG_LIST:
            if _scan_entities_list(reader, depth + 1):
                protected = True
        else:
            reader.skip_payload(child_type, depth + 1)


def _scan_entities_list(reader: _NbtReader, depth: int) -> bool:
    elem_type, count = reader.read_list_header(depth)
    if elem_type != _TAG_COMPOUND:
        reader.skip_list_elements(elem_type, count, depth + 1)
        return False
    protected = False
    for _ in range(count):
        if _scan_entity_compound(reader, depth + 1):
            protected = True
    return protected


def _scan_entities_container(
    reader: _NbtReader, depth: int, *, allow_level_descent: bool
) -> bool:
    reader._check_depth(depth)
    protected = False
    while True:
        child_type = reader.read_u8()
        if child_type == _TAG_END:
            return protected
        name = reader.read_string()
        if name in ("Entities", "entities") and child_type == _TAG_LIST:
            if _scan_entities_list(reader, depth + 1):
                protected = True
        elif allow_level_descent and name == "Level" and child_type == _TAG_COMPOUND:
            if _scan_entities_container(reader, depth + 1, allow_level_descent=False):
                protected = True
        else:
            reader.skip_payload(child_type, depth + 1)


def parse_entities_have_protected(raw_nbt: bytes | bytearray | memoryview) -> bool:
    """Return ``True`` if raw entity-chunk NBT contains any player-valuable entity."""
    reader = _NbtReader(raw_nbt)
    reader.open_root_compound()
    return _scan_entities_container(reader, depth=1, allow_level_descent=True)


def _read_spawn_pos_compound(reader: _NbtReader, depth: int) -> tuple[int, int] | None:
    reader._check_depth(depth)
    spawn_chunk: tuple[int, int] | None = None
    while True:
        child_type = reader.read_u8()
        if child_type == _TAG_END:
            return spawn_chunk
        name = reader.read_string()
        if name == "pos" and child_type == _TAG_INT_ARRAY:
            coords = reader.read_int_array_prefix(3)
            if len(coords) >= 3:
                spawn_chunk = (coords[0] >> 4, coords[2] >> 4)
        else:
            reader.skip_payload(child_type, depth + 1)


def _read_level_data_spawn(reader: _NbtReader, depth: int) -> tuple[int, int] | None:
    reader._check_depth(depth)
    modern_spawn: tuple[int, int] | None = None
    spawn_x: int | None = None
    spawn_z: int | None = None

    while True:
        child_type = reader.read_u8()
        if child_type == _TAG_END:
            break
        name = reader.read_string()
        if name == "spawn" and child_type == _TAG_COMPOUND:
            modern_spawn = _read_spawn_pos_compound(reader, depth + 1)
        elif name == "SpawnX" and child_type == _TAG_INT:
            spawn_x = reader.read_i32()
        elif name == "SpawnZ" and child_type == _TAG_INT:
            spawn_z = reader.read_i32()
        else:
            reader.skip_payload(child_type, depth + 1)

    if modern_spawn is not None:
        return modern_spawn
    if spawn_x is not None and spawn_z is not None:
        return (spawn_x >> 4, spawn_z >> 4)
    return None


def parse_level_dat_spawn(raw_bytes: bytes | bytearray | memoryview) -> tuple[int, int] | None:
    """Parse world spawn chunk ``(cx, cz)`` from GZIP or raw ``level.dat`` bytes.

    Supports both legacy ``Data.SpawnX``/``Data.SpawnZ`` (floor ``>> 4``) and
    Minecraft 1.21.9+/26.1+ ``Data.spawn.pos`` (``TAG_Int_Array``).
    """
    nbt_bytes = _maybe_decompress_nbt_file(raw_bytes)
    reader = _NbtReader(nbt_bytes)
    reader.open_root_compound()
    reader._check_depth(1)

    spawn_chunk: tuple[int, int] | None = None
    while True:
        child_type = reader.read_u8()
        if child_type == _TAG_END:
            return spawn_chunk
        name = reader.read_string()
        if name == "Data" and child_type == _TAG_COMPOUND:
            spawn_chunk = _read_level_data_spawn(reader, depth=2)
        else:
            reader.skip_payload(child_type, depth=2)


def _unpack_chunk_pos_long(val: int) -> tuple[int, int]:
    """Unpack signed 32-bit ``(cx, cz)`` from Minecraft's 64-bit ``ChunkPos.asLong``."""
    cx, cz = _CHUNK_POS_INT_PAIR.unpack(_CHUNK_POS_LONG_PACK.pack(val))
    return int(cx), int(cz)


def _read_forced_chunks_data(reader: _NbtReader, depth: int) -> set[tuple[int, int]]:
    reader._check_depth(depth)
    coords: set[tuple[int, int]] = set()
    while True:
        child_type = reader.read_u8()
        if child_type == _TAG_END:
            return coords
        name = reader.read_string()
        if name == "Forced" and child_type == _TAG_LONG_ARRAY:
            for packed in reader.read_long_array():
                coords.add(_unpack_chunk_pos_long(packed))
        else:
            reader.skip_payload(child_type, depth + 1)


def parse_forced_chunks(raw_bytes: bytes | bytearray | memoryview) -> set[tuple[int, int]]:
    """Parse ``/forceload`` chunk coordinates from GZIP or raw ``data/chunks.dat`` bytes."""
    nbt_bytes = _maybe_decompress_nbt_file(raw_bytes)
    reader = _NbtReader(nbt_bytes)
    reader.open_root_compound()
    reader._check_depth(1)

    coords: set[tuple[int, int]] = set()
    while True:
        child_type = reader.read_u8()
        if child_type == _TAG_END:
            return coords
        name = reader.read_string()
        if name in ("data", "Data") and child_type == _TAG_COMPOUND:
            coords.update(_read_forced_chunks_data(reader, depth=2))
        else:
            reader.skip_payload(child_type, depth=2)


def _read_ticket_compound(
    reader: _NbtReader, depth: int
) -> tuple[str | None, tuple[int, int] | None]:
    reader._check_depth(depth)
    ticket_type: str | None = None
    pos: tuple[int, int] | None = None

    while True:
        child_type = reader.read_u8()
        if child_type == _TAG_END:
            return ticket_type, pos
        name = reader.read_string()
        if name == "type" and child_type == _TAG_STRING:
            ticket_type = reader.read_string().strip().lower()
        elif name == "chunk_pos":
            if child_type == _TAG_INT_ARRAY:
                arr = reader.read_int_array_prefix(2)
                if len(arr) >= 2:
                    pos = (arr[0], arr[1])
            elif child_type == _TAG_LONG:
                pos = _unpack_chunk_pos_long(reader.read_i64())
            elif child_type == _TAG_LIST:
                elem_type, count = reader.read_list_header(depth + 1)
                if elem_type == _TAG_INT and count >= 2:
                    cx = reader.read_i32()
                    cz = reader.read_i32()
                    pos = (cx, cz)
                    if count > 2:
                        reader.skip_list_elements(_TAG_INT, count - 2, depth + 2)
                else:
                    reader.skip_list_elements(elem_type, count, depth + 2)
            else:
                reader.skip_payload(child_type, depth + 1)
        else:
            reader.skip_payload(child_type, depth + 1)


def _read_tickets_list(reader: _NbtReader, depth: int) -> set[tuple[int, int]]:
    elem_type, count = reader.read_list_header(depth)
    if elem_type != _TAG_COMPOUND:
        reader.skip_list_elements(elem_type, count, depth + 1)
        return set()
    coords: set[tuple[int, int]] = set()
    for _ in range(count):
        ticket_type, pos = _read_ticket_compound(reader, depth + 1)
        if ticket_type in _FORCED_TICKET_TYPES and pos is not None:
            coords.add(pos)
    return coords


def _read_tickets_data_compound(reader: _NbtReader, depth: int) -> set[tuple[int, int]]:
    reader._check_depth(depth)
    coords: set[tuple[int, int]] = set()
    while True:
        child_type = reader.read_u8()
        if child_type == _TAG_END:
            return coords
        name = reader.read_string()
        if name == "tickets" and child_type == _TAG_LIST:
            coords.update(_read_tickets_list(reader, depth + 1))
        else:
            reader.skip_payload(child_type, depth + 1)


def parse_chunk_tickets_forced(raw_bytes: bytes | bytearray | memoryview) -> set[tuple[int, int]]:
    """Parse forced chunk coordinates from MC 1.21.5+/26.1+ ``chunk_tickets.dat`` bytes."""
    nbt_bytes = _maybe_decompress_nbt_file(raw_bytes)
    reader = _NbtReader(nbt_bytes)
    reader.open_root_compound()
    reader._check_depth(1)

    coords: set[tuple[int, int]] = set()
    while True:
        child_type = reader.read_u8()
        if child_type == _TAG_END:
            return coords
        name = reader.read_string()
        if name in ("data", "Data") and child_type == _TAG_COMPOUND:
            coords.update(_read_tickets_data_compound(reader, depth=2))
        elif name == "tickets" and child_type == _TAG_LIST:
            coords.update(_read_tickets_list(reader, depth=2))
        else:
            reader.skip_payload(child_type, depth=2)


__all__ = [
    "ChunkPruneInfo",
    "MAX_NBT_DEPTH",
    "MAX_RAW_NBT_BYTES",
    "NbtCodecError",
    "NbtDecompressionLimitError",
    "NbtFormatError",
    "decode_anvil_chunk_nbt",
    "decompress_gzip_bounded",
    "encode_anvil_chunk_zlib",
    "parse_chunk_prune_metadata",
    "parse_chunk_tickets_forced",
    "parse_entities_have_protected",
    "parse_forced_chunks",
    "parse_level_dat_spawn",
]
