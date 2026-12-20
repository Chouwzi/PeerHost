"""Pure-Python lossless Minecraft Anvil ``.mca`` and fixed 4 KiB block chunker.

Splits region files strictly at their 4 KiB sector and chunk-header boundaries
without decompressing NBT payloads, producing deterministic content-addressed
BLAKE3 blobs (strict lowercase 64-hex digests) and automatically compacting stale
internal sector holes on reassembly.
"""

from __future__ import annotations

import os
import stat
import struct
from collections.abc import Callable, Iterable, Sequence
from dataclasses import dataclass
from pathlib import Path

from peerhost.shared.files import (
    EMPTY_BLAKE3,
    blake3_bytes,
    validate_blake3_hex,
    verify_blake3,
)
from peerhost.shared.paths import (
    PathTraversalError,
    normalize_rel_path,
    validate_mca_name,
)

SECTOR_BYTES: int = 4096
HEADER_BYTES: int = 8192
SLOT_COUNT: int = 1024
MAX_SECTOR_COUNT: int = 255
MAX_SECTOR_OFFSET: int = (1 << 24) - 1
MAX_INLINE_CHUNK_BYTES: int = MAX_SECTOR_COUNT * SECTOR_BYTES  # 1,044,480 B
MAX_INLINE_PAYLOAD_BYTES: int = MAX_INLINE_CHUNK_BYTES - 5  # 1,044,475 B
DEFAULT_MAX_MCA_BYTES: int = 256 * 1024 * 1024  # 256 MiB

EXTERNAL_CHUNK_FLAG: int = 0x80
COMPRESSION_GZIP: int = 1
COMPRESSION_ZLIB: int = 2
COMPRESSION_UNCOMPRESSED: int = 3
COMPRESSION_LZ4: int = 4
VALID_COMPRESSION_TYPES: frozenset[int] = frozenset({1, 2, 3, 4, 129, 130, 131, 132})

FIXED_BLOCK_BYTES: int = 4096
FIXED_64K_BLOCK_BYTES: int = 65_536  # 64 KiB
FIXED_CHUNK_THRESHOLD_BYTES: int = 65_536  # 64 KiB
DEFAULT_MAX_FIXED_BLOCKS: int = 131_072  # 512 MiB @ 4 KiB

BLOB_CODEC_RAW: int = 0
BLOB_CODEC_CANONICAL_NBT: int = 1

LZ4_JAVA_MAGIC: bytes = b"LZ4Block"
_LZ4_JAVA_HEADER_BYTES: int = 21
_LZ4_METHOD_RAW: int = 0x10
_LZ4_METHOD_LZ4: int = 0x20
DEFAULT_MAX_LZ4_BLOCK_BYTES: int = 32 * 1024 * 1024  # 32 MiB

_HEADER_UINT32_STRUCT = struct.Struct("!1024I")
_CHUNK_PREFIX_STRUCT = struct.Struct("!IB")
_LZ4_HEADER_FIELDS_STRUCT = struct.Struct("<BIII")
_MAX_UINT32: int = 0xFFFFFFFF


class AnvilFormatError(ValueError):
    """Raised when an Anvil ``.mca`` region or chunk descriptor violates format invariants."""


@dataclass(frozen=True, slots=True)
class McaHeaderInfo:
    """Summary extracted from at most the first 8 KiB of an ``.mca`` region file."""

    size_bytes: int
    is_empty: bool
    header_blake3: str
    max_timestamp: int
    occupied_slots: int


@dataclass(frozen=True, slots=True)
class ChunkSlot:
    """Canonical metadata for one occupied chunk slot inside a 1,024-slot ``.mca`` table."""

    slot_idx: int
    compression_type: int
    timestamp: int
    blob_hash: str
    payload_size: int

    @property
    def is_external(self) -> bool:
        """Return ``True`` when the chunk payload resides in a sibling ``.mcc`` file."""
        return bool(self.compression_type & EXTERNAL_CHUNK_FLAG)


@dataclass(frozen=True, slots=True)
class SplitMcaResult:
    """Result of splitting an ``.mca`` buffer into 1,024 slots and unique chunk blobs."""

    is_empty: bool
    slots: tuple[ChunkSlot | None, ...]
    blobs: dict[str, bytes]
    raw_size: int
    compacted_size: int

    @property
    def occupied_slots(self) -> tuple[ChunkSlot, ...]:
        """Return sparse occupied :class:`ChunkSlot` entries in ascending ``slot_idx`` order."""
        return tuple(slot for slot in self.slots if slot is not None)


@dataclass(frozen=True, slots=True)
class FixedBlockSplitResult:
    """Result of splitting an arbitrary byte buffer into fixed-size content-addressed blocks."""

    block_size: int
    total_size: int
    block_hashes: tuple[str, ...]
    blobs: dict[str, bytes]
    blake3_hex: str


def _as_byte_view(data: bytes | bytearray | memoryview) -> memoryview:
    view = memoryview(data)
    if view.format != "B" or view.ndim != 1:
        view = view.cast("B")
    return view


def _validate_positive_limit(value: int, *, name: str, minimum: int = 1) -> None:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise ValueError(f"{name} must be an integer >= {minimum}.")


def inspect_mca_header(path: Path) -> McaHeaderInfo:
    """Read at most 8,192 bytes from ``path`` and return its Anvil header fingerprint.

    Handles zero-byte freshly created ``.mca`` files cleanly (``is_empty=True``) and
    raises :class:`AnvilFormatError` when ``0 < size < 8192`` or if truncated mid-read.
    Reading the header directly defeats stale NTFS ``mtime`` reports on open files.
    """
    if path.is_symlink():
        raise OSError(f"Refusing to open symlink .mca file: {path}")
    nonblock_flag = getattr(os, "O_NONBLOCK", 0)
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | nonblock_flag
        | getattr(os, "O_BINARY", 0)
    )
    fd = os.open(os.fspath(path), flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(f"Refusing to inspect non-regular .mca file: {path}")
        if nonblock_flag and hasattr(os, "set_blocking"):
            os.set_blocking(fd, True)
    except BaseException:
        os.close(fd)
        raise

    with os.fdopen(fd, "rb") as handle:
        size = st.st_size
        if size == 0:
            return McaHeaderInfo(
                size_bytes=0,
                is_empty=True,
                header_blake3=EMPTY_BLAKE3,
                max_timestamp=0,
                occupied_slots=0,
            )
        if size < HEADER_BYTES:
            raise AnvilFormatError(
                f"Truncated .mca header: {size} bytes (expected 0 or >= {HEADER_BYTES})."
            )
        header = handle.read(HEADER_BYTES)

    if len(header) < HEADER_BYTES:
        raise AnvilFormatError(
            f"Truncated .mca header read: got {len(header)} bytes (expected {HEADER_BYTES})."
        )

    locations = _HEADER_UINT32_STRUCT.unpack_from(header, 0)
    timestamps = _HEADER_UINT32_STRUCT.unpack_from(header, SECTOR_BYTES)
    occupied_slots = sum(1 for loc in locations if loc != 0)
    max_timestamp = max(timestamps)
    return McaHeaderInfo(
        size_bytes=size,
        is_empty=False,
        header_blake3=blake3_bytes(header),
        max_timestamp=max_timestamp,
        occupied_slots=occupied_slots,
    )


def split_mca_chunks(
    data: bytes | bytearray | memoryview,
    *,
    max_bytes: int = DEFAULT_MAX_MCA_BYTES,
) -> SplitMcaResult:
    """Split a raw Anvil ``.mca`` byte buffer into 1,024 slots and deduplicated BLAKE3 blobs.

    Validates sector bounds (accepting real Minecraft/Paper unpadded trailing 4 KiB
    sector tails whenever ``raw_size >= 8192`` and every occupied chunk satisfies
    ``pos + 4 + declared_len <= raw_size``), non-overlapping sector occupancy
    (blocking aliasing amplification bombs), chunk length bounds, compression code
    allowlist, and external ``0x80`` chunk marker invariants without decompressing NBT.
    """
    _validate_positive_limit(max_bytes, name="max_bytes", minimum=HEADER_BYTES)
    view = _as_byte_view(data)
    raw_size = len(view)

    if raw_size == 0:
        return SplitMcaResult(
            is_empty=True,
            slots=(None,) * SLOT_COUNT,
            blobs={},
            raw_size=0,
            compacted_size=0,
        )
    if raw_size > max_bytes:
        raise AnvilFormatError(f".mca size {raw_size} exceeds maximum allowed {max_bytes} bytes.")
    if raw_size < HEADER_BYTES:
        raise AnvilFormatError(
            f"Truncated .mca file: {raw_size} bytes (expected 0 or >= {HEADER_BYTES})."
        )

    total_sectors = (raw_size + SECTOR_BYTES - 1) // SECTOR_BYTES
    locations = _HEADER_UINT32_STRUCT.unpack_from(view, 0)
    timestamps = _HEADER_UINT32_STRUCT.unpack_from(view, SECTOR_BYTES)

    occupied = bytearray(total_sectors)
    occupied[0] = 1
    occupied[1] = 1

    slots: list[ChunkSlot | None] = [None] * SLOT_COUNT
    blobs: dict[str, bytes] = {}
    compacted_sectors = 0

    for slot_idx in range(SLOT_COUNT):
        loc = locations[slot_idx]
        offset = loc >> 8
        sector_count = loc & 0xFF
        if offset == 0 and sector_count == 0:
            continue
        if (offset == 0) != (sector_count == 0):
            raise AnvilFormatError(
                f"Half-empty location table entry at slot {slot_idx}: "
                f"offset={offset}, sector_count={sector_count}."
            )
        if offset < 2:
            raise AnvilFormatError(
                f"Invalid sector offset {offset} at slot {slot_idx}: overlaps 8 KiB header."
            )
        end_sector = offset + sector_count
        if end_sector > total_sectors:
            raise AnvilFormatError(
                f"Chunk at slot {slot_idx} extends past EOF "
                f"(sectors {offset}..{end_sector} > {total_sectors})."
            )
        if any(occupied[offset:end_sector]):
            raise AnvilFormatError(
                f"Overlapping sector allocation at slot {slot_idx} "
                f"(sectors {offset}..{end_sector})."
            )
        occupied[offset:end_sector] = b"\x01" * sector_count

        pos = offset * SECTOR_BYTES
        if pos + _CHUNK_PREFIX_STRUCT.size > raw_size:
            raise AnvilFormatError(
                f"Chunk header at slot {slot_idx} extends past EOF "
                f"({pos + _CHUNK_PREFIX_STRUCT.size} > {raw_size})."
            )
        declared_len, comp_type = _CHUNK_PREFIX_STRUCT.unpack_from(view, pos)
        if declared_len == 0:
            raise AnvilFormatError(f"Zero chunk byte length at slot {slot_idx}.")
        if 4 + declared_len > sector_count * SECTOR_BYTES:
            raise AnvilFormatError(
                f"Chunk declared length {declared_len} exceeds allocated "
                f"{sector_count} sector(s) at slot {slot_idx}."
            )
        if pos + 4 + declared_len > raw_size:
            raise AnvilFormatError(
                f"Chunk payload at slot {slot_idx} extends past EOF "
                f"({pos + 4 + declared_len} > {raw_size})."
            )
        if comp_type not in VALID_COMPRESSION_TYPES:
            raise AnvilFormatError(
                f"Unsupported chunk compression type {comp_type} at slot {slot_idx}."
            )

        if comp_type & EXTERNAL_CHUNK_FLAG:
            if declared_len != 1:
                raise AnvilFormatError(
                    f"External chunk marker at slot {slot_idx} must have length 1, "
                    f"got {declared_len}."
                )
            payload_size = 0
            blob_hash = EMPTY_BLAKE3
            compacted_sectors += 1
        else:
            payload_size = declared_len - 1
            if payload_size == 0:
                blob_hash = EMPTY_BLAKE3
            else:
                payload = view[pos + 5 : pos + 4 + declared_len].tobytes()
                blob_hash = blake3_bytes(payload)
                blobs.setdefault(blob_hash, payload)
            compacted_sectors += (4 + declared_len + SECTOR_BYTES - 1) // SECTOR_BYTES

        slots[slot_idx] = ChunkSlot(
            slot_idx=slot_idx,
            compression_type=comp_type,
            timestamp=timestamps[slot_idx],
            blob_hash=blob_hash,
            payload_size=payload_size,
        )

    if compacted_sectors == 0 and raw_size % SECTOR_BYTES != 0:
        raise AnvilFormatError(
            f"Unaligned .mca size {raw_size} with no occupied chunks: "
            f"must be an exact multiple of {SECTOR_BYTES} bytes."
        )

    compacted_size = (2 + compacted_sectors) * SECTOR_BYTES
    return SplitMcaResult(
        is_empty=False,
        slots=tuple(slots),
        blobs=blobs,
        raw_size=raw_size,
        compacted_size=compacted_size,
    )


def slots_from_sparse(occupied: Iterable[ChunkSlot]) -> tuple[ChunkSlot | None, ...]:
    """Expand sparse :class:`ChunkSlot` entries into a validated 1,024-slot tuple."""
    slots: list[ChunkSlot | None] = [None] * SLOT_COUNT
    for slot in occupied:
        if not isinstance(slot, ChunkSlot):
            raise AnvilFormatError(f"Expected ChunkSlot entry, got {type(slot).__name__}.")
        idx = slot.slot_idx
        if isinstance(idx, bool) or not isinstance(idx, int) or not (0 <= idx < SLOT_COUNT):
            raise AnvilFormatError(f"ChunkSlot index out of range 0..{SLOT_COUNT - 1}: {idx!r}.")
        if slots[idx] is not None:
            raise AnvilFormatError(f"Duplicate ChunkSlot entry for slot index {idx}.")
        slots[idx] = slot
    return tuple(slots)


def assemble_mca(
    slots: Sequence[ChunkSlot | None],
    get_blob: Callable[[str], bytes],
    *,
    is_empty: bool = False,
    max_bytes: int = DEFAULT_MAX_MCA_BYTES,
    pad_final_sector: bool = True,
) -> bytes:
    """Reassemble a compacted, zero-padded Anvil ``.mca`` region file from 1,024 slots.

    Packs occupied slots sequentially starting at sector 2 (eliminating internal
    holes and zeroing trailing sector slack deterministically) and verifies the
    length and BLAKE3 digest of every fetched blob before emitting the output.
    """
    _validate_positive_limit(max_bytes, name="max_bytes", minimum=HEADER_BYTES)
    if len(slots) != SLOT_COUNT:
        raise AnvilFormatError(f"Expected exactly {SLOT_COUNT} chunk slots, got {len(slots)}.")
    if is_empty:
        if any(slot is not None for slot in slots):
            raise AnvilFormatError("Cannot assemble empty .mca with occupied chunk slots.")
        return b""

    plan: list[tuple[int, ChunkSlot, int, int]] = []
    next_sector = 2

    for idx, slot in enumerate(slots):
        if slot is None:
            continue
        if not isinstance(slot, ChunkSlot):
            raise AnvilFormatError(
                f"Expected ChunkSlot or None at slot {idx}, got {type(slot).__name__}."
            )
        if slot.slot_idx != idx:
            raise AnvilFormatError(
                f"ChunkSlot.slot_idx mismatch at index {idx}: got {slot.slot_idx}."
            )
        if (
            isinstance(slot.compression_type, bool)
            or not isinstance(slot.compression_type, int)
            or slot.compression_type not in VALID_COMPRESSION_TYPES
        ):
            raise AnvilFormatError(
                f"Unsupported chunk compression type {slot.compression_type!r} at slot {idx}."
            )
        if (
            isinstance(slot.timestamp, bool)
            or not isinstance(slot.timestamp, int)
            or not (0 <= slot.timestamp <= _MAX_UINT32)
        ):
            raise AnvilFormatError(
                f"Chunk timestamp out of uint32 range at slot {idx}: {slot.timestamp!r}."
            )
        if (
            isinstance(slot.payload_size, bool)
            or not isinstance(slot.payload_size, int)
            or slot.payload_size < 0
        ):
            raise AnvilFormatError(
                f"Invalid chunk payload_size at slot {idx}: {slot.payload_size!r}."
            )
        try:
            validate_blake3_hex(slot.blob_hash, name=f"slot[{idx}].blob_hash")
        except ValueError as exc:
            raise AnvilFormatError(str(exc)) from exc

        if slot.is_external:
            if slot.payload_size != 0 or slot.blob_hash != EMPTY_BLAKE3:
                raise AnvilFormatError(
                    f"External chunk slot {idx} must have payload_size=0 and EMPTY_BLAKE3."
                )
        elif slot.payload_size == 0 and slot.blob_hash != EMPTY_BLAKE3:
            raise AnvilFormatError(
                f"Zero-byte chunk slot {idx} must reference EMPTY_BLAKE3, got {slot.blob_hash!r}."
            )

        declared_len = 1 + slot.payload_size
        sector_count = (4 + declared_len + SECTOR_BYTES - 1) // SECTOR_BYTES
        if sector_count < 1 or sector_count > MAX_SECTOR_COUNT:
            raise AnvilFormatError(
                f"Chunk at slot {idx} requires {sector_count} sectors (max {MAX_SECTOR_COUNT})."
            )
        if next_sector > MAX_SECTOR_OFFSET:
            raise AnvilFormatError(
                f"Sector offset {next_sector} at slot {idx} exceeds 24-bit Anvil limit."
            )
        end_sector = next_sector + sector_count
        if end_sector * SECTOR_BYTES > max_bytes:
            raise AnvilFormatError(
                f"Assembled .mca size {end_sector * SECTOR_BYTES} exceeds max_bytes {max_bytes}."
            )
        plan.append((idx, slot, next_sector, sector_count))
        next_sector = end_sector

    if not pad_final_sector and plan:
        _, last_slot, last_offset, _ = plan[-1]
        output_size = last_offset * SECTOR_BYTES + 5 + last_slot.payload_size
    else:
        output_size = next_sector * SECTOR_BYTES
    output = bytearray(output_size)
    locations = [0] * SLOT_COUNT
    timestamps = [0] * SLOT_COUNT

    for idx, slot, offset, sector_count in plan:
        pos = offset * SECTOR_BYTES
        _CHUNK_PREFIX_STRUCT.pack_into(output, pos, 1 + slot.payload_size, slot.compression_type)
        if slot.payload_size > 0:
            payload = get_blob(slot.blob_hash)
            if not isinstance(payload, (bytes, bytearray, memoryview)):
                raise AnvilFormatError(
                    f"Blob loader returned non-bytes object for slot {idx}: "
                    f"{type(payload).__name__}."
                )
            payload_view = _as_byte_view(payload)
            if len(payload_view) != slot.payload_size:
                raise AnvilFormatError(
                    f"Blob size mismatch at slot {idx}: expected {slot.payload_size}, "
                    f"got {len(payload_view)}."
                )
            actual_hash = blake3_bytes(payload_view)
            if not verify_blake3(actual_hash, slot.blob_hash):
                raise AnvilFormatError(
                    f"Blob BLAKE3 mismatch at slot {idx}: expected {slot.blob_hash}, "
                    f"got {actual_hash}."
                )
            output[pos + 5 : pos + 5 + slot.payload_size] = payload_view

        locations[idx] = (offset << 8) | sector_count
        timestamps[idx] = slot.timestamp

    _HEADER_UINT32_STRUCT.pack_into(output, 0, *locations)
    _HEADER_UINT32_STRUCT.pack_into(output, SECTOR_BYTES, *timestamps)
    return bytes(output)


def is_valid_lz4_java_block(
    payload: bytes | bytearray | memoryview,
    *,
    max_blocks: int = 4096,
    max_block_bytes: int = DEFAULT_MAX_LZ4_BLOCK_BYTES,
) -> bool:
    """Validate ``lz4-java`` ``LZ4BlockOutputStream`` framing without decompressing.

    Never allocates ``decompressed_len`` and caps block iteration at ``max_blocks``
    to prevent CPU or memory exhaustion on adversarial payloads.
    """
    _validate_positive_limit(max_blocks, name="max_blocks", minimum=1)
    _validate_positive_limit(max_block_bytes, name="max_block_bytes", minimum=1)
    view = _as_byte_view(payload)
    total_len = len(view)
    if total_len < _LZ4_JAVA_HEADER_BYTES:
        return False

    pos = 0
    blocks = 0
    while pos < total_len:
        if blocks >= max_blocks:
            return False
        if total_len - pos < _LZ4_JAVA_HEADER_BYTES:
            return False
        if view[pos : pos + 8] != LZ4_JAVA_MAGIC:
            return False
        token, compressed_len, decompressed_len, _checksum = _LZ4_HEADER_FIELDS_STRUCT.unpack_from(
            view, pos + 8
        )
        method = token & 0xF0
        if method not in (_LZ4_METHOD_RAW, _LZ4_METHOD_LZ4):
            return False
        if compressed_len > max_block_bytes or decompressed_len > max_block_bytes:
            return False
        pos += _LZ4_JAVA_HEADER_BYTES
        blocks += 1

        if compressed_len == 0 and decompressed_len == 0:
            return pos == total_len
        if compressed_len == 0 or decompressed_len == 0:
            return False
        if method == _LZ4_METHOD_RAW and compressed_len != decompressed_len:
            return False
        if pos + compressed_len > total_len:
            return False
        pos += compressed_len

    return blocks > 0


def should_zstd_compress_chunk(compression_type: int) -> bool:
    """Return ``True`` when wire-level zstd saves bandwidth for ``compression_type``.

    Applies only to uncompressed (``3``) and Minecraft 1.20.5+ LZ4 (``4``) chunk
    payloads; avoids wasting CPU recompressing gzip (``1``) or zlib (``2``).
    """
    if isinstance(compression_type, bool) or not isinstance(compression_type, int):
        return False
    return compression_type in (COMPRESSION_UNCOMPRESSED, COMPRESSION_LZ4)


def external_mcc_name(mca_filename: str, slot_idx: int) -> str:
    """Derive the sibling ``c.<cx>.<cz>.mcc`` filename strictly from validated coords."""
    if (
        isinstance(slot_idx, bool)
        or not isinstance(slot_idx, int)
        or not (0 <= slot_idx < SLOT_COUNT)
    ):
        raise ValueError(f"slot_idx must be an integer in 0..{SLOT_COUNT - 1}, got {slot_idx!r}.")
    region_x, region_z = validate_mca_name(mca_filename)
    local_x = slot_idx & 31
    local_z = slot_idx >> 5
    return f"c.{region_x * 32 + local_x}.{region_z * 32 + local_z}.mcc"


def is_mca_path(rel_path: str) -> bool:
    """Return ``True`` if ``rel_path`` is a valid relative path whose basename is ``r.x.z.mca``.

    Matching is case-insensitive on the basename and recursive across all directory
    layouts (vanilla ``<=1.21``, Paper sibling dimensions, modded, and ``>=26.1``).
    """
    try:
        normalized = normalize_rel_path(rel_path)
    except PathTraversalError:
        return False
    basename = normalized.rsplit("/", 1)[-1].casefold()
    try:
        validate_mca_name(basename)
    except ValueError:
        return False
    return True


def split_fixed_blocks(
    data: bytes | bytearray | memoryview,
    *,
    block_size: int = FIXED_BLOCK_BYTES,
    max_bytes: int = DEFAULT_MAX_MCA_BYTES,
    max_blocks: int = DEFAULT_MAX_FIXED_BLOCKS,
) -> FixedBlockSplitResult:
    """Split ``data`` into sequential fixed-size content-addressed BLAKE3 blocks."""
    _validate_positive_limit(block_size, name="block_size", minimum=1)
    _validate_positive_limit(max_bytes, name="max_bytes", minimum=0)
    _validate_positive_limit(max_blocks, name="max_blocks", minimum=0)

    view = _as_byte_view(data)
    total_size = len(view)
    if total_size > max_bytes:
        raise AnvilFormatError(f"Input size {total_size} exceeds maximum allowed {max_bytes}.")
    if total_size == 0:
        return FixedBlockSplitResult(
            block_size=block_size,
            total_size=0,
            block_hashes=(),
            blobs={},
            blake3_hex=EMPTY_BLAKE3,
        )

    block_count = (total_size + block_size - 1) // block_size
    if block_count > max_blocks:
        raise AnvilFormatError(
            f"Block count {block_count} exceeds maximum allowed {max_blocks}."
        )

    hashes: list[str] = []
    blobs: dict[str, bytes] = {}
    for start in range(0, total_size, block_size):
        chunk = view[start : start + block_size].tobytes()
        digest = blake3_bytes(chunk)
        hashes.append(digest)
        blobs.setdefault(digest, chunk)

    return FixedBlockSplitResult(
        block_size=block_size,
        total_size=total_size,
        block_hashes=tuple(hashes),
        blobs=blobs,
        blake3_hex=blake3_bytes(view),
    )


def assemble_fixed_blocks(
    block_hashes: Sequence[str],
    get_blob: Callable[[str], bytes],
    *,
    expected_size: int | None = None,
    max_bytes: int = DEFAULT_MAX_MCA_BYTES,
) -> bytes:
    """Reassemble bytes from fixed-block BLAKE3 digests while verifying each block."""
    _validate_positive_limit(max_bytes, name="max_bytes", minimum=0)
    if expected_size is not None:
        _validate_positive_limit(expected_size, name="expected_size", minimum=0)
        if expected_size > max_bytes:
            raise AnvilFormatError(
                f"expected_size {expected_size} exceeds maximum allowed {max_bytes}."
            )

    parts: list[bytes] = []
    total = 0
    for idx, digest in enumerate(block_hashes):
        try:
            validate_blake3_hex(digest, name=f"block_hashes[{idx}]")
        except ValueError as exc:
            raise AnvilFormatError(str(exc)) from exc

        if digest == EMPTY_BLAKE3:
            continue
        raw = get_blob(digest)
        if not isinstance(raw, (bytes, bytearray, memoryview)):
            raise AnvilFormatError(
                f"Blob loader returned non-bytes object for block {idx}: {type(raw).__name__}."
            )
        chunk = bytes(raw)
        if total + len(chunk) > max_bytes:
            raise AnvilFormatError(
                f"Assembled fixed-block payload exceeds maximum allowed {max_bytes} bytes."
            )
        actual_hash = blake3_bytes(chunk)
        if not verify_blake3(actual_hash, digest):
            raise AnvilFormatError(
                f"Fixed block {idx} BLAKE3 mismatch: expected {digest}, got {actual_hash}."
            )
        parts.append(chunk)
        total += len(chunk)

    if expected_size is not None and total != expected_size:
        raise AnvilFormatError(
            f"Assembled fixed-block size mismatch: expected {expected_size}, got {total}."
        )
    return b"".join(parts)


__all__ = [
    "AnvilFormatError",
    "BLOB_CODEC_CANONICAL_NBT",
    "BLOB_CODEC_RAW",
    "COMPRESSION_GZIP",
    "COMPRESSION_LZ4",
    "COMPRESSION_UNCOMPRESSED",
    "COMPRESSION_ZLIB",
    "ChunkSlot",
    "DEFAULT_MAX_FIXED_BLOCKS",
    "DEFAULT_MAX_LZ4_BLOCK_BYTES",
    "DEFAULT_MAX_MCA_BYTES",
    "EMPTY_BLAKE3",
    "EXTERNAL_CHUNK_FLAG",
    "FIXED_64K_BLOCK_BYTES",
    "FIXED_BLOCK_BYTES",
    "FIXED_CHUNK_THRESHOLD_BYTES",
    "FixedBlockSplitResult",
    "HEADER_BYTES",
    "LZ4_JAVA_MAGIC",
    "MAX_INLINE_CHUNK_BYTES",
    "MAX_INLINE_PAYLOAD_BYTES",
    "MAX_SECTOR_COUNT",
    "MAX_SECTOR_OFFSET",
    "McaHeaderInfo",
    "SECTOR_BYTES",
    "SLOT_COUNT",
    "SplitMcaResult",
    "VALID_COMPRESSION_TYPES",
    "assemble_fixed_blocks",
    "assemble_mca",
    "external_mcc_name",
    "inspect_mca_header",
    "is_mca_path",
    "is_valid_lz4_java_block",
    "should_zstd_compress_chunk",
    "slots_from_sparse",
    "split_fixed_blocks",
    "split_mca_chunks",
]
