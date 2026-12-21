"""Content-addressed BLAKE3 blob store, atomic SQLite snapshots, and streaming archives.

Stores uncompressed immutable blobs under ``<blobs_dir>/<h[:2]>/<h>`` after
strict lowercase 64-hex :func:`peerhost.shared.files.validate_blake3_hex`
validation and symlink-rejecting :func:`peerhost.shared.paths.resolve_within`.
Snapshot metadata lives in an isolated WAL-mode SQLite database opened lazily
via :func:`peerhost.shared.files.open_sqlite_wal` (zero disk I/O in ``__init__``).

Global lock acquisition order (Amendment #2):
    ``SessionStore._async_lock`` -> ``.session.lock`` ->
    ``SnapshotStore._write_lock`` -> ``WorldStore._quota_lock``
"""

from __future__ import annotations

import asyncio
import contextlib
import errno
import functools
import hashlib
import math
import os
import secrets
import sqlite3
import stat
import struct
import tarfile
import tempfile
import threading
import time
import zlib
from collections import Counter, OrderedDict, deque
from collections.abc import (
    AsyncIterable,
    AsyncIterator,
    Awaitable,
    Callable,
    Iterable,
    Iterator,
    Sequence,
)
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any

import anyio

from peerhost.server.pack_store import (
    DEFAULT_PACK_TARGET_BYTES,
    LocalPackBackend,
    PackBackend,
    PackBackendError,
    PackEntryMeta,
    PackFormatError,
    PackNotFoundError,
    build_pack_bytes,
    decode_pack_slice,
)
from peerhost.server.session_store import EpochStaleError
from peerhost.shared.anvil import (
    BLOB_CODEC_CANONICAL_NBT,
    BLOB_CODEC_RAW,
    COMPRESSION_ZLIB,
    DEFAULT_MAX_FIXED_BLOCKS,
    DEFAULT_MAX_MCA_BYTES,
    EXTERNAL_CHUNK_FLAG,
    FIXED_64K_BLOCK_BYTES,
    FIXED_BLOCK_BYTES,
    HEADER_BYTES,
    MAX_INLINE_PAYLOAD_BYTES,
    MAX_SECTOR_COUNT,
    MAX_SECTOR_OFFSET,
    SECTOR_BYTES,
    SLOT_COUNT,
    VALID_COMPRESSION_TYPES,
    ChunkSlot,
    assemble_fixed_blocks,
    assemble_mca,
    slots_from_sparse,
)
from peerhost.shared.files import (
    EMPTY_BLAKE3,
    blake3_bytes,
    open_sqlite_wal,
    unlink_quietly,
    validate_blake3_hex,
    verify_blake3,
)
from peerhost.shared.paths import PathTraversalError, normalize_rel_path, resolve_within
from peerhost.shared.phb1 import (
    DEFAULT_MAX_BATCH_RAW_BYTES,
    DEFAULT_MAX_BATCH_WIRE_BYTES,
    DEFAULT_ZSTD_LEVEL,
    ZSTD_MAX_EXPANSION_RATIO,
    ZSTD_MAX_WINDOW_BYTES,
    ZSTD_RATIO_FLOOR_BYTES,
    Phb1FormatError,
    Phb1HashMismatchError,
    Phb1TooLargeError,
    check_aggregate_batch_ratio,
    compress_blob_if_smaller,
    decompress_zstd_strict,
    pack_batch_header,
    pack_blob_frame,
    unpack_batch_header,
    unpack_frame_header,
)
from peerhost.shared.phb1 import (
    MAX_PHB1_BLOB_BYTES as DEFAULT_MAX_BLOB_BYTES,
)
from peerhost.shared.phb1 import (
    PHB1_FRAME_STRUCT as _FRAME_HEADER_STRUCT,
)
from peerhost.shared.phb1 import (
    PHB1_HEADER_STRUCT as _BATCH_HEADER_STRUCT,
)
from peerhost.shared.phb1 import (
    encode_blob_batch as _phb1_encode_blob_batch,
)
from peerhost.shared.policy import DEFAULT_SYNC_POLICY, SyncPolicy
from peerhost.shared.protocol import (
    BLOB_FLAG_RAW,
    MAX_BLOBS_FETCH_REQUEST,
    MAX_BLOBS_MISSING_REQUEST,
    MAX_SQLITE_INT64,
    BlobBatchUploadResponse,
    BlobPresignResponse,
    PresignedPackEntry,
    PresignedPackRange,
    SnapshotChunkSpec,
    SnapshotDeltaResponse,
    SnapshotDetailResponse,
    SnapshotDiffEntry,
    SnapshotDiffResponse,
    SnapshotFileMode,
    SnapshotFileSpec,
    SnapshotKind,
    SnapshotListResponse,
    SnapshotSummary,
)

if TYPE_CHECKING:
    from peerhost.server.world_store import CommitGuard, WorldStore

DEFAULT_MAX_BATCH_FRAMES: int = MAX_BLOBS_FETCH_REQUEST  # 4,096 frames
DEFAULT_MAX_ORPHAN_BLOB_BYTES: int = 512 * 1024 * 1024  # 512 MiB unreferenced blob cap
DEFAULT_MAX_STAGING_BLOB_BYTES: int = 4 * 1024 * 1024 * 1024  # 4 GiB active staging cap
DEFAULT_ORPHAN_STAGING_GRACE_SECONDS: float = 600.0
DEFAULT_MAX_CACHED_SNAPSHOT_CHUNKS: int = 25_000
DEFAULT_PRESIGN_TTL_SECONDS: int = 300
DEFAULT_RETAIN_SNAPSHOTS: int = 30
DEFAULT_MAX_PINNED_SNAPSHOTS: int = 32
DEFAULT_EPOCH_PIN_TTL_SECONDS: float = 86_400.0
DEFAULT_DAILY_ANCHOR_TTL_SECONDS: float = 7.0 * 86_400.0
DEFAULT_SNAPSHOT_CACHE_SIZE: int = 4
DEFAULT_CHECKPOINT_INTERVAL: int = 50
DEFAULT_COLD_ARCHIVE_CHUNK_SIZE: int = 65_536
DEFAULT_MAX_CONCURRENT_BLOB_BATCHES: int = 4
DEFAULT_BLOB_BATCH_CHUNK_TIMEOUT_SECONDS: float = 30.0
DEFAULT_BLOB_BATCH_ACQUIRE_TIMEOUT_SECONDS: float = 5.0
DEFAULT_BLOB_BATCH_MAX_DURATION_SECONDS: float = 300.0
DEFAULT_MAX_CONCURRENT_COLD_ARCHIVES: int = 3
DEFAULT_MAX_CONCURRENT_MANIFEST_ZSTD: int = 4
DEFAULT_COLD_ARCHIVE_IDLE_TIMEOUT_SECONDS: float = 30.0
DEFAULT_COLD_ARCHIVE_MAX_DURATION_SECONDS: float = 600.0
MAX_COMMIT_TOTAL_CHUNKS: int = 100_000
_LEASE_CHECK_INTERVAL_SECONDS: float = 5.0
_MAX_CONCURRENT_VERIFY_FIXED_4K: int = 4
_VERIFY_FIXED_4K_BLOB_CACHE_MAX: int = 256

_UNSET: Any = object()
_VALID_SNAPSHOT_KINDS: frozenset[str] = frozenset({"commit", "rollback", "import", "admin"})
_VALID_FILE_MODES: frozenset[str] = frozenset(
    {"whole", "fixed_4k", "fixed_64k", "anvil_mca", "anvil_empty"}
)
_MAX_UINT32: int = 0xFFFFFFFF
_TEMP_PREFIX: str = ".ph-"
_TEMP_SUFFIX: str = ".tmp"
_TRASH_DIR_NAME: str = ".trash"
_SCHEMA_VERSION: str = "2"
_MAX_LIST_LIMIT: int = 200
_READER_COMPACT_THRESHOLD: int = 65_536
_STREAM_IO_CHUNK_SIZE: int = 65_536
_SQLITE_IN_CHUNK: int = 500
_HEX_CHARS: frozenset[str] = frozenset("0123456789abcdef")
_MCA_HEADER_UINT32_STRUCT = struct.Struct("!1024I")
_MCA_CHUNK_PREFIX_STRUCT = struct.Struct("!IB")
_MAX_RAW_NBT_BYTES: int = 16 * 1024 * 1024  # 16 MiB (matches client nbt_codec cap)
_MAX_PRECOMPUTED_MCA_ZLIB_BYTES: int = 4 * 1024 * 1024  # 4 MiB cache cap per codec=1 .mca stream
_S3_OBSOLETE_PACK_EXTRA_GRACE_SECONDS: float = 60.0
_PACK_ENTRY_OVERHEAD_BYTES: int = 41
_MANIFEST_STREAM_FILE_BATCH: int = 32
_FV_MAGIC: bytes = b"FV01"
_FV_HEADER_STRUCT = struct.Struct("!4sI")
_FV_CHUNK_STRUCT = struct.Struct("!QBIQ32sBQ")

_CREATE_PACKS_SQL: str = """
    CREATE TABLE IF NOT EXISTS packs (
        pack_id TEXT PRIMARY KEY,
        total_bytes INTEGER NOT NULL CHECK (total_bytes >= 0),
        live_bytes INTEGER NOT NULL CHECK (live_bytes >= 0),
        blob_count INTEGER NOT NULL CHECK (blob_count >= 0),
        created_at REAL NOT NULL,
        sealed INTEGER NOT NULL DEFAULT 1 CHECK (sealed IN (0, 1)),
        obsolete_at REAL NULL
    ) WITHOUT ROWID
    """

_CREATE_IDX_PACKS_OBSOLETE_SQL: str = """
    CREATE INDEX IF NOT EXISTS idx_packs_obsolete
        ON packs (obsolete_at)
        WHERE obsolete_at IS NOT NULL
    """

_CREATE_BLOBS_SQL: str = """
    CREATE TABLE IF NOT EXISTS blobs (
        hash TEXT PRIMARY KEY,
        size_bytes INTEGER NOT NULL CHECK (size_bytes >= 0),
        ref_count INTEGER NOT NULL CHECK (ref_count >= 0),
        created_at REAL NOT NULL,
        codec INTEGER NOT NULL DEFAULT 0 CHECK (codec IN (0, 1)),
        raw_size INTEGER NOT NULL DEFAULT 0 CHECK (raw_size >= 0),
        pack_id TEXT NULL REFERENCES packs(pack_id),
        pack_offset INTEGER NULL CHECK (pack_offset IS NULL OR pack_offset >= 0),
        pack_wire_len INTEGER NULL CHECK (pack_wire_len IS NULL OR pack_wire_len >= 0),
        pack_flags INTEGER NULL CHECK (pack_flags IS NULL OR pack_flags IN (0, 1))
    ) WITHOUT ROWID
    """

_CREATE_ORPHAN_REFRESHES_SQL: str = """
    CREATE TABLE IF NOT EXISTS orphan_refreshes (
        hash TEXT PRIMARY KEY REFERENCES blobs(hash) ON DELETE CASCADE
    ) WITHOUT ROWID
    """

_CREATE_IDX_BLOBS_ORPHAN_SQL: str = """
    CREATE INDEX IF NOT EXISTS idx_blobs_orphan
        ON blobs (created_at)
        WHERE ref_count = 0
    """

_CREATE_IDX_BLOBS_PACK_SQL: str = """
    CREATE INDEX IF NOT EXISTS idx_blobs_pack
        ON blobs (pack_id)
        WHERE pack_id IS NOT NULL
    """

_CREATE_FILE_VERSIONS_SQL: str = """
    CREATE TABLE IF NOT EXISTS file_versions (
        version_id TEXT PRIMARY KEY,
        mode TEXT NOT NULL CHECK (
            mode IN ('whole', 'fixed_4k', 'fixed_64k', 'anvil_mca', 'anvil_empty')
        ),
        size_bytes INTEGER NOT NULL CHECK (size_bytes >= 0),
        sha256_hex TEXT NOT NULL DEFAULT '',
        blake3_hex TEXT NOT NULL,
        blob_hash TEXT NULL REFERENCES blobs(hash),
        chunk_count INTEGER NOT NULL DEFAULT 0 CHECK (chunk_count >= 0),
        chunks_zstd BLOB NOT NULL DEFAULT X'',
        ref_count INTEGER NOT NULL DEFAULT 0 CHECK (ref_count >= 0)
    ) WITHOUT ROWID
    """

_CREATE_SNAPSHOT_FILES_SQL: str = """
    CREATE TABLE IF NOT EXISTS snapshot_files (
        rev INTEGER NOT NULL REFERENCES snapshots(rev) ON DELETE CASCADE,
        path TEXT NOT NULL,
        mode TEXT NOT NULL CHECK (
            mode IN ('whole', 'fixed_4k', 'fixed_64k', 'anvil_mca', 'anvil_empty')
        ),
        size_bytes INTEGER NOT NULL CHECK (size_bytes >= 0),
        sha256_hex TEXT NOT NULL DEFAULT '',
        blake3_hex TEXT NOT NULL,
        blob_hash TEXT NULL REFERENCES blobs(hash),
        mtime_ns INTEGER NOT NULL DEFAULT 0 CHECK (mtime_ns >= 0),
        version_id TEXT NULL REFERENCES file_versions(version_id),
        PRIMARY KEY (rev, path)
    ) WITHOUT ROWID
    """

_CREATE_IDX_SNAPSHOT_FILES_VERSION_SQL: str = """
    CREATE INDEX IF NOT EXISTS idx_snapshot_files_version
        ON snapshot_files (version_id)
        WHERE version_id IS NOT NULL
    """

_SCHEMA_SQL: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS schema_meta (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
    )
    """,
    _CREATE_PACKS_SQL,
    _CREATE_IDX_PACKS_OBSOLETE_SQL,
    _CREATE_BLOBS_SQL,
    _CREATE_ORPHAN_REFRESHES_SQL,
    _CREATE_IDX_BLOBS_ORPHAN_SQL,
    _CREATE_IDX_BLOBS_PACK_SQL,
    _CREATE_FILE_VERSIONS_SQL,
    """
    CREATE TABLE IF NOT EXISTS snapshots (
        rev INTEGER PRIMARY KEY,
        parent_rev INTEGER NOT NULL DEFAULT 0,
        host_epoch INTEGER NOT NULL DEFAULT 0,
        host_id TEXT NOT NULL,
        actor TEXT NOT NULL DEFAULT '',
        kind TEXT NOT NULL CHECK (kind IN ('commit', 'rollback', 'import', 'admin')),
        note TEXT NOT NULL DEFAULT '',
        tree_digest TEXT NOT NULL,
        file_count INTEGER NOT NULL CHECK (file_count >= 0),
        total_raw_bytes INTEGER NOT NULL CHECK (total_raw_bytes >= 0),
        raw_bytes_equivalent INTEGER NOT NULL DEFAULT 0 CHECK (raw_bytes_equivalent >= 0),
        uploaded_bytes INTEGER NOT NULL DEFAULT 0 CHECK (uploaded_bytes >= 0),
        changed_files INTEGER NOT NULL DEFAULT 0 CHECK (changed_files >= 0),
        deleted_files INTEGER NOT NULL DEFAULT 0 CHECK (deleted_files >= 0),
        created_at TEXT NOT NULL,
        pinned_until REAL,
        pin_reason TEXT NOT NULL DEFAULT ''
    )
    """,
    _CREATE_SNAPSHOT_FILES_SQL,
    _CREATE_IDX_SNAPSHOT_FILES_VERSION_SQL,
    """
    CREATE TABLE IF NOT EXISTS snapshot_chunks (
        rev INTEGER NOT NULL,
        path TEXT NOT NULL,
        slot_idx INTEGER NOT NULL CHECK (slot_idx >= 0),
        compression_type INTEGER NOT NULL DEFAULT 0 CHECK (compression_type BETWEEN 0 AND 255),
        timestamp_sec INTEGER NOT NULL DEFAULT 0 CHECK (timestamp_sec >= 0),
        payload_size INTEGER NOT NULL CHECK (payload_size >= 0),
        blob_hash TEXT NOT NULL REFERENCES blobs(hash),
        PRIMARY KEY (rev, path, slot_idx),
        FOREIGN KEY (rev, path) REFERENCES snapshot_files(rev, path) ON DELETE CASCADE
    ) WITHOUT ROWID
    """,
)


class SnapshotStoreError(Exception):
    """Base domain exception for :class:`SnapshotStore` operations."""


class ManifestStreamBusyError(SnapshotStoreError):
    """Raised when too many concurrent ``manifest.zst`` streams are active (HTTP 503)."""


class InvalidBlobHashError(SnapshotStoreError):
    """Raised when a caller supplies a malformed or unsafe BLAKE3 blob hash (HTTP 400)."""


class BlobNotFoundError(SnapshotStoreError):
    """Raised when a requested content-addressed blob does not exist (HTTP 404)."""


class BlobFormatError(SnapshotStoreError):
    """Raised on malformed ``PHB1`` framing, unknown flags, or zstd abuse (HTTP 400)."""


class BlobHashMismatchError(SnapshotStoreError):
    """Raised when a decoded blob's BLAKE3 digest does not match its header (HTTP 400)."""


class BlobTooLargeError(SnapshotStoreError):
    """Raised when a blob or batch exceeds configured wire/raw size bounds (HTTP 413)."""


class BlobQuotaExceededError(SnapshotStoreError):
    """Raised when unreferenced orphan blobs would exceed ``max_orphan_blob_bytes`` (HTTP 507)."""


class StorageBusyError(SnapshotStoreError):
    """Raised when a storage concurrency semaphore cannot be acquired before timeout (HTTP 503)."""


class SnapshotNotFoundError(SnapshotStoreError):
    """Raised when a requested snapshot revision does not exist (HTTP 404)."""


class SnapshotValidationError(SnapshotStoreError):
    """Raised when snapshot commit metadata or file descriptors are invalid (HTTP 400)."""


class SnapshotPolicyError(SnapshotStoreError):
    """Raised when a snapshot path violates :class:`SyncPolicy` (HTTP 403)."""


class BaseRevMismatchError(SnapshotStoreError):
    """Raised on optimistic-concurrency ``base_rev != head_rev`` mismatch (HTTP 409)."""

    def __init__(self, base_rev: int, head_rev: int) -> None:
        super().__init__(
            f"Snapshot base_rev mismatch: expected head rev {head_rev}, got {base_rev}."
        )
        self.base_rev = base_rev
        self.head_rev = head_rev


class MissingBlobsError(SnapshotStoreError):
    """Raised when a snapshot commit references absent CAS blobs (HTTP 422)."""

    def __init__(self, missing: Sequence[str]) -> None:
        self.missing: list[str] = list(missing)
        super().__init__(f"Snapshot references {len(self.missing)} missing blob(s).")


@dataclass(frozen=True, slots=True)
class BlobLocation:
    """Storage location metadata for a single content-addressed BLAKE3 blob."""

    blob_hash: str
    size_bytes: int
    codec: int
    raw_size: int
    pack_id: str | None
    pack_offset: int | None
    pack_wire_len: int | None
    pack_flags: int | None

    @property
    def is_packed(self) -> bool:
        """Return ``True`` when the blob is stored inside an immutable ``.phpack`` object."""
        return self.pack_id is not None


@dataclass(frozen=True, slots=True)
class PackCompactResult:
    """Outcome summary returned by :meth:`SnapshotStore.compact_packs`."""

    compacted_packs: int
    new_packs: int
    moved_blobs: int
    reclaimed_bytes: int
    deleted_obsolete_packs: int
    dry_run: bool


@dataclass(frozen=True, slots=True)
class GcResult:
    """Outcome summary returned by :meth:`SnapshotStore.gc_unreferenced_blobs`."""

    deleted_blobs: int
    reclaimed_bytes: int
    dry_run: bool
    hashes: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class MaterializeResult:
    """Outcome summary returned by :meth:`SnapshotStore.materialize_to_world_dir`."""

    rev: int
    written_files: int
    skipped_files: int
    deleted_files: int
    written_bytes: int


@dataclass(frozen=True, slots=True)
class SnapshotStats:
    """Aggregate storage and deduplication metrics returned by :meth:`SnapshotStore.get_stats`."""

    head_rev: int
    total_snapshots: int
    total_blobs: int
    total_blob_bytes: int
    orphan_blobs: int
    orphan_bytes: int
    total_raw_bytes: int
    total_raw_bytes_equivalent: int
    total_uploaded_bytes: int
    bytes_saved: int
    dedup_ratio: float
    pinned_revs: tuple[int, ...]

    def to_dict(self) -> dict[str, Any]:
        """Serialize statistics into a plain JSON-ready dictionary."""
        return {
            "head_rev": self.head_rev,
            "total_snapshots": self.total_snapshots,
            "total_blobs": self.total_blobs,
            "total_blob_bytes": self.total_blob_bytes,
            "orphan_blobs": self.orphan_blobs,
            "orphan_bytes": self.orphan_bytes,
            "total_raw_bytes": self.total_raw_bytes,
            "total_raw_bytes_equivalent": self.total_raw_bytes_equivalent,
            "total_uploaded_bytes": self.total_uploaded_bytes,
            "bytes_saved": self.bytes_saved,
            "dedup_ratio": self.dedup_ratio,
            "pinned_revs": list(self.pinned_revs),
        }


def _import_zstandard() -> Any:
    try:
        import zstandard
    except ImportError as exc:
        raise RuntimeError(
            "The 'zstandard' package is required for PHB1 compression and cold archives. "
            "Install it via server dependencies ('pip install zstandard')."
        ) from exc
    return zstandard


def _validate_int_bound(value: int, *, name: str, minimum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise ValueError(f"{name} must be an integer >= {minimum}.")
    return value


def _validate_non_negative_float(value: float, *, name: str) -> float:
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(value)
        or value < 0.0
    ):
        raise ValueError(f"{name} must be a finite non-negative number.")
    return float(value)


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _format_snapshot_etag(rev: int, tree_digest: str) -> str:
    return f'"{rev}-{tree_digest[:16]}"'


def _is_temp_name(name: str) -> bool:
    return name.startswith(_TEMP_PREFIX) and name.endswith(_TEMP_SUFFIX)


def _format_chunk_digest_token(
    slot_idx: int,
    compression_type: int,
    timestamp_sec: int,
    payload_size: int,
    blob_hash: str,
    codec: int,
    raw_size: int,
) -> bytes:
    if codec == BLOB_CODEC_RAW and raw_size == 0:
        return f"{slot_idx}:{compression_type}:{timestamp_sec}:{payload_size}:{blob_hash}".encode(
            "ascii"
        )
    return (
        f"{slot_idx}:{compression_type}:{timestamp_sec}:{payload_size}:{blob_hash}"
        f":{codec}:{raw_size}"
    ).encode("ascii")


def _feed_file_to_tree_digest(
    hasher: Any,
    *,
    path: str,
    mode: str,
    size_bytes: int,
    blake3_hex: str,
    blob_hash: str | None,
    chunk_tuples: Iterable[tuple[int, int, int, int, str, int, int]],
) -> None:
    """Stream one file's canonical digest representation into ``hasher`` (< 1 MiB RAM)."""
    blob_part = blob_hash if blob_hash is not None else ""
    hasher.update(f"{path}\0{mode}\0{size_bytes}\0{blake3_hex}\0{blob_part}\0".encode())
    first = True
    for slot_idx, comp_type, ts_sec, payload_size, c_hash, codec, raw_size in chunk_tuples:
        if not first:
            hasher.update(b",")
        hasher.update(
            _format_chunk_digest_token(
                slot_idx, comp_type, ts_sec, payload_size, c_hash, codec, raw_size
            )
        )
        first = False
    hasher.update(b"\n")


def _compute_tree_digest(tree: dict[str, SnapshotFileSpec]) -> str:
    """Compute a deterministic lowercase 64-hex BLAKE3 digest over a sorted snapshot tree."""
    from blake3 import blake3 as blake3_hasher

    hasher = blake3_hasher()
    for path in sorted(tree):
        spec = tree[path]
        ordered = sorted(spec.chunks, key=lambda item: item.slot_idx)
        _feed_file_to_tree_digest(
            hasher,
            path=spec.path,
            mode=spec.mode,
            size_bytes=spec.size_bytes,
            blake3_hex=spec.blake3_hex,
            blob_hash=spec.blob_hash,
            chunk_tuples=(
                (
                    c.slot_idx,
                    c.compression_type,
                    c.timestamp_sec,
                    c.payload_size,
                    c.blob_hash,
                    c.codec,
                    c.raw_size,
                )
                for c in ordered
            ),
        )
    return str(hasher.hexdigest())


def _compute_file_version_id(spec: SnapshotFileSpec) -> str:
    """Compute a deterministic 64-hex BLAKE3 content key for a deduplicated file version."""
    from blake3 import blake3 as blake3_hasher

    blob_part = spec.blob_hash if spec.blob_hash is not None else ""
    hasher = blake3_hasher(
        f"{spec.mode}\0{spec.size_bytes}\0{spec.sha256_hex}\0{spec.blake3_hex}\0{blob_part}\0".encode()
    )
    if spec.chunks:
        for c in sorted(spec.chunks, key=lambda item: item.slot_idx):
            hasher.update(
                _format_chunk_digest_token(
                    c.slot_idx,
                    c.compression_type,
                    c.timestamp_sec,
                    c.payload_size,
                    c.blob_hash,
                    c.codec,
                    c.raw_size,
                )
            )
            hasher.update(b",")
    return str(hasher.hexdigest())


def _encode_file_version_chunks(chunks: Sequence[SnapshotChunkSpec]) -> bytes:
    """Serialize sorted ``SnapshotChunkSpec`` entries into a compact zstd-compressed binary blob."""
    count = len(chunks)
    if count == 0:
        return b""
    ordered = sorted(chunks, key=lambda item: item.slot_idx)
    buf = bytearray(_FV_HEADER_STRUCT.size + count * _FV_CHUNK_STRUCT.size)
    _FV_HEADER_STRUCT.pack_into(buf, 0, _FV_MAGIC, count)
    pos = _FV_HEADER_STRUCT.size
    for c in ordered:
        _FV_CHUNK_STRUCT.pack_into(
            buf,
            pos,
            c.slot_idx,
            c.compression_type,
            c.timestamp_sec,
            c.payload_size,
            bytes.fromhex(c.blob_hash),
            c.codec,
            c.raw_size,
        )
        pos += _FV_CHUNK_STRUCT.size
    zstd = _import_zstandard()
    return bytes(zstd.ZstdCompressor(level=DEFAULT_ZSTD_LEVEL).compress(bytes(buf)))


def _decompress_file_version_raw(chunks_zstd: bytes, chunk_count: int) -> bytes:
    if chunk_count == 0:
        return b""
    expected_len = _FV_HEADER_STRUCT.size + chunk_count * _FV_CHUNK_STRUCT.size
    zstd = _import_zstandard()
    try:
        raw = bytes(zstd.ZstdDecompressor().decompress(chunks_zstd, max_output_size=expected_len))
    except Exception as exc:
        raise SnapshotStoreError(f"Corrupted file_versions.chunks_zstd payload: {exc}") from exc
    if len(raw) != expected_len:
        raise SnapshotStoreError(
            f"Corrupted file_versions.chunks_zstd size: expected {expected_len}, got {len(raw)}."
        )
    magic, stored_count = _FV_HEADER_STRUCT.unpack_from(raw, 0)
    if magic != _FV_MAGIC or stored_count != chunk_count:
        raise SnapshotStoreError(
            f"Corrupted file_versions header: magic={magic!r}, count={stored_count}."
        )
    return raw


def _iter_file_version_chunk_tuples(
    chunks_zstd: bytes,
    chunk_count: int,
) -> Iterator[tuple[int, int, int, int, str, int, int]]:
    """Yield ``(slot_idx, comp_type, ts_sec, payload_size, blob_hash, codec, raw_size)`` tuples."""
    if chunk_count == 0:
        return
    raw = _decompress_file_version_raw(chunks_zstd, chunk_count)
    view = memoryview(raw)[_FV_HEADER_STRUCT.size :]
    for slot_idx, comp_type, ts_sec, payload_size, digest_bytes, codec, raw_size in (
        _FV_CHUNK_STRUCT.iter_unpack(view)
    ):
        yield (
            int(slot_idx),
            int(comp_type),
            int(ts_sec),
            int(payload_size),
            digest_bytes.hex(),
            int(codec),
            int(raw_size),
        )


def _decode_file_version_chunks(chunks_zstd: bytes, chunk_count: int) -> list[SnapshotChunkSpec]:
    """Decode ``file_versions.chunks_zstd`` back into ``SnapshotChunkSpec`` models."""
    return [
        SnapshotChunkSpec(
            slot_idx=slot_idx,
            compression_type=comp_type,
            timestamp_sec=ts_sec,
            payload_size=payload_size,
            blob_hash=blob_hash,
            codec=codec,
            raw_size=raw_size,
        )
        for slot_idx, comp_type, ts_sec, payload_size, blob_hash, codec, raw_size in (
            _iter_file_version_chunk_tuples(chunks_zstd, chunk_count)
        )
    ]


def _iter_file_version_chunk_hashes(chunks_zstd: bytes, chunk_count: int) -> Iterator[str]:
    """Yield blob hashes referenced by ``chunks_zstd`` without allocating Pydantic models."""
    if chunk_count == 0:
        return
    raw = _decompress_file_version_raw(chunks_zstd, chunk_count)
    view = memoryview(raw)[_FV_HEADER_STRUCT.size :]
    for _slot, _comp, _ts, _psz, digest_bytes, _codec, _rsz in _FV_CHUNK_STRUCT.iter_unpack(view):
        yield digest_bytes.hex()


def _compute_initial_pack_live_bytes(
    pack_total_bytes: int,
    entries: Sequence[PackEntryMeta],
    used_hashes: set[str],
) -> int:
    """Compute initial ``packs.live_bytes`` accounting proportionally for header/footer bytes."""
    total_count = len(entries)
    used_count = len(used_hashes)
    if total_count <= 0 or used_count <= 0:
        return 0
    if used_count >= total_count:
        return pack_total_bytes
    all_entry_bytes = sum(e.wire_len + _PACK_ENTRY_OVERHEAD_BYTES for e in entries)
    used_entry_bytes = sum(
        e.wire_len + _PACK_ENTRY_OVERHEAD_BYTES
        for e in entries
        if e.blob_hash in used_hashes
    )
    overhead = max(0, pack_total_bytes - all_entry_bytes)
    return min(pack_total_bytes, used_entry_bytes + (overhead * used_count) // total_count)


def _decrement_pack_live_bytes_locked(
    conn: sqlite3.Connection,
    pack_id: str,
    removed_entry_bytes: int,
    now_ts: float,
) -> int:
    """Recompute ``packs.blob_count`` & ``live_bytes`` after removing blobs from ``pack_id``.

    Must be called inside an active SQLite write transaction after the ``blobs``
    rows referencing ``pack_id`` have already been deleted or reassigned.
    Returns the remaining live blob count for ``pack_id``.
    """
    row = conn.execute(
        "SELECT total_bytes, live_bytes, blob_count FROM packs WHERE pack_id = ?",
        (pack_id,),
    ).fetchone()
    if row is None:
        return 0
    total_b = int(row["total_bytes"])
    old_live = int(row["live_bytes"])
    old_cnt = int(row["blob_count"])
    rem_row = conn.execute(
        "SELECT COUNT(*) AS cnt, "
        "COALESCE(SUM(COALESCE(pack_wire_len, 0) + ?), 0) AS rem_entry_bytes "
        "FROM blobs WHERE pack_id = ?",
        (_PACK_ENTRY_OVERHEAD_BYTES, pack_id),
    ).fetchone()
    rem_cnt = int(rem_row["cnt"]) if rem_row is not None else 0
    rem_entry_bytes = int(rem_row["rem_entry_bytes"]) if rem_row is not None else 0
    if rem_cnt <= 0:
        conn.execute(
            "UPDATE packs SET blob_count = 0, live_bytes = 0, "
            "obsolete_at = COALESCE(obsolete_at, ?) WHERE pack_id = ?",
            (now_ts, pack_id),
        )
        return 0
    if old_cnt > 0:
        prev_overhead = max(0, old_live - removed_entry_bytes - rem_entry_bytes)
        rem_overhead = (prev_overhead * rem_cnt) // old_cnt
        new_live = min(total_b, rem_entry_bytes + rem_overhead)
    else:
        new_live = min(total_b, rem_entry_bytes)
    conn.execute(
        "UPDATE packs SET blob_count = ?, live_bytes = ? WHERE pack_id = ?",
        (rem_cnt, new_live, pack_id),
    )
    return rem_cnt


def _ensure_dir_no_symlinks(resolved_root: Path, rel_parts: Sequence[str]) -> Path:
    current = resolved_root
    for part in rel_parts:
        current = current / part
        if current.is_symlink():
            raise PathTraversalError(f"Path contains a symlink component: {current}")
        if not current.exists():
            current.mkdir()
        elif not current.is_dir():
            raise PathTraversalError(f"Parent path is not a directory: {current}")
    return current


def _write_verified_temp_blob(target: Path, raw_bytes: bytes) -> Path:
    """Write already-verified ``raw_bytes`` to a sibling temp file, fsync, and return its path."""
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, raw_name = tempfile.mkstemp(
        dir=target.parent,
        prefix=_TEMP_PREFIX,
        suffix=_TEMP_SUFFIX,
    )
    tmp_path = Path(raw_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            if raw_bytes:
                handle.write(raw_bytes)
            handle.flush()
            os.fsync(handle.fileno())
    except BaseException:
        unlink_quietly(tmp_path)
        raise
    return tmp_path


def _validate_optional_positive_timeout(value: float | None, *, name: str) -> float | None:
    if value is None:
        return None
    if (
        isinstance(value, bool)
        or not isinstance(value, (int, float))
        or not math.isfinite(value)
        or value <= 0
    ):
        raise ValueError(f"{name} must be a positive finite number or None.")
    return float(value)


def _validate_optional_limit(value: Any, *, name: str) -> int | None:
    if value is None:
        return None
    return _validate_int_bound(value, name=name, minimum=1)


def _hash_file_b3_and_sha256(
    path: Path,
    chunk_size: int = _STREAM_IO_CHUNK_SIZE,
) -> tuple[str, str]:
    """Compute ``(blake3_hex, sha256_hex)`` in a single streaming ``O_NOFOLLOW`` read pass."""
    from blake3 import blake3 as blake3_hasher

    b3 = blake3_hasher()
    sha = hashlib.sha256()
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(errno.EINVAL, "Target is not a regular file", str(path))
        with os.fdopen(fd, "rb") as handle:
            fd = -1
            while True:
                chunk = handle.read(chunk_size)
                if not chunk:
                    break
                b3.update(chunk)
                sha.update(chunk)
    finally:
        if fd >= 0:
            with contextlib.suppress(OSError):
                os.close(fd)
    return b3.hexdigest(), sha.hexdigest()


async def _next_async_chunk(iterator: AsyncIterator[bytes]) -> bytes:
    return await iterator.__anext__()


class _AsyncByteReader:
    """Buffered streaming reader enforcing wire-byte cap, idle/total deadlines, and lease checks."""

    def __init__(
        self,
        chunks: AsyncIterable[bytes],
        *,
        max_wire_bytes: int,
        chunk_timeout_seconds: float | None = DEFAULT_BLOB_BATCH_CHUNK_TIMEOUT_SECONDS,
        max_duration_seconds: float | None = None,
        lease_check: Callable[[], Awaitable[None]] | None = None,
        lease_check_interval_seconds: float | None = None,
        started_at: float | None = None,
    ) -> None:
        now = time.monotonic() if started_at is None else started_at
        self._iter = chunks.__aiter__()
        self._max_wire_bytes = max_wire_bytes
        self._chunk_timeout_seconds = chunk_timeout_seconds
        self._deadline: float | None = (
            (now + max_duration_seconds) if max_duration_seconds is not None else None
        )
        self._lease_check = lease_check
        eff_lease_interval = (
            _LEASE_CHECK_INTERVAL_SECONDS
            if lease_check_interval_seconds is None
            else lease_check_interval_seconds
        )
        self._lease_check_interval = max(0.01, float(eff_lease_interval))
        self._last_lease_check = now
        self._buf = bytearray()
        self._offset = 0
        self._eof = False
        self.wire_bytes_read = 0

    def check_deadline(self) -> None:
        """Raise ``TimeoutError`` if the total stream duration deadline has expired."""
        if self._deadline is not None and time.monotonic() >= self._deadline:
            raise TimeoutError("PHB1 upload stream exceeded maximum duration.")

    async def maybe_check_lease(self, *, force: bool = False) -> None:
        """Invoke ``lease_check`` when forced or after the check interval elapses."""
        if self._lease_check is None:
            return
        now = time.monotonic()
        if force or (now - self._last_lease_check) >= self._lease_check_interval:
            await self._lease_check()
            self._last_lease_check = time.monotonic()

    def _available(self) -> int:
        return len(self._buf) - self._offset

    def _compact_if_needed(self) -> None:
        if self._offset == len(self._buf):
            self._buf.clear()
            self._offset = 0
        elif self._offset >= _READER_COMPACT_THRESHOLD:
            del self._buf[: self._offset]
            self._offset = 0

    async def _read_next_chunk(self) -> bytes:
        self.check_deadline()
        now = time.monotonic()
        chunk_deadline = (
            (now + self._chunk_timeout_seconds)
            if self._chunk_timeout_seconds is not None
            else None
        )

        if self._lease_check is None:
            timeout: float | None = None
            timeout_is_total = False
            if self._deadline is not None:
                rem_total = self._deadline - now
                if rem_total <= 0:
                    raise TimeoutError("PHB1 upload stream exceeded maximum duration.")
                timeout = rem_total
                timeout_is_total = True
            if self._chunk_timeout_seconds is not None and (
                timeout is None or self._chunk_timeout_seconds < timeout
            ):
                timeout = self._chunk_timeout_seconds
                timeout_is_total = False
            try:
                if timeout is not None:
                    with anyio.fail_after(timeout):
                        return await self._iter.__anext__()
                return await self._iter.__anext__()
            except TimeoutError as exc:
                if timeout_is_total or (
                    self._deadline is not None and time.monotonic() >= self._deadline
                ):
                    raise TimeoutError("PHB1 upload stream exceeded maximum duration.") from exc
                raise BlobFormatError(
                    "PHB1 upload stream timed out waiting for chunk data."
                ) from exc

        chunk_task: asyncio.Task[bytes] = asyncio.create_task(_next_async_chunk(self._iter))
        try:
            while not chunk_task.done():
                cur = time.monotonic()
                wait_candidates: list[tuple[float, str]] = []
                if self._deadline is not None:
                    rem_total = self._deadline - cur
                    if rem_total <= 0:
                        raise TimeoutError("PHB1 upload stream exceeded maximum duration.")
                    wait_candidates.append((rem_total, "total"))
                if chunk_deadline is not None:
                    rem_chunk = chunk_deadline - cur
                    if rem_chunk <= 0:
                        raise BlobFormatError(
                            "PHB1 upload stream timed out waiting for chunk data."
                        )
                    wait_candidates.append((rem_chunk, "chunk"))
                rem_lease = (self._last_lease_check + self._lease_check_interval) - cur
                if rem_lease <= 0:
                    await self._lease_check()
                    self._last_lease_check = time.monotonic()
                    continue
                wait_candidates.append((rem_lease, "lease"))

                wait_s, reason = min(wait_candidates, key=lambda item: item[0])
                done, _ = await asyncio.wait({chunk_task}, timeout=wait_s)
                if done:
                    break
                if reason == "lease":
                    await self._lease_check()
                    self._last_lease_check = time.monotonic()
                elif reason == "total":
                    raise TimeoutError("PHB1 upload stream exceeded maximum duration.")
                else:
                    raise BlobFormatError(
                        "PHB1 upload stream timed out waiting for chunk data."
                    )
            return chunk_task.result()
        except BaseException:
            if not chunk_task.done():
                chunk_task.cancel()
                with contextlib.suppress(BaseException):
                    await chunk_task
            else:
                with contextlib.suppress(BaseException):
                    chunk_task.exception()
            raise

    async def _fill(self, target_bytes: int) -> None:
        while not self._eof and self._available() < target_bytes:
            try:
                chunk = await self._read_next_chunk()
            except StopAsyncIteration:
                self._eof = True
                break
            await self.maybe_check_lease()
            self.check_deadline()
            if not chunk:
                continue
            self.wire_bytes_read += len(chunk)
            if self.wire_bytes_read > self._max_wire_bytes:
                raise BlobTooLargeError(
                    f"PHB1 batch exceeds maximum wire size ({self._max_wire_bytes} bytes)."
                )
            self._buf.extend(chunk)

    async def read_exact(self, n: int, *, allow_eof_at_start: bool = False) -> bytes | None:
        """Read exactly ``n`` bytes; return ``None`` on clean EOF when allowed."""
        if n == 0:
            return b""
        await self._fill(n)
        avail = self._available()
        if avail == 0 and allow_eof_at_start:
            return None
        if avail < n:
            raise BlobFormatError(
                f"Truncated PHB1 stream: expected {n} byte(s), got {avail}."
            )
        start = self._offset
        end = start + n
        out = bytes(self._buf[start:end])
        self._offset = end
        self._compact_if_needed()
        return out


def _decompress_zstd_single_frame(
    wire_payload: bytes,
    *,
    max_blob_bytes: int,
    remaining_batch_raw: int,
) -> bytes:
    """Decompress strictly one zstd frame via ``peerhost.shared.phb1.decompress_zstd_strict``."""
    try:
        return decompress_zstd_strict(
            wire_payload,
            max_raw_bytes=max(0, min(max_blob_bytes, remaining_batch_raw)),
            max_window_bytes=ZSTD_MAX_WINDOW_BYTES,
            ratio_floor_bytes=ZSTD_RATIO_FLOOR_BYTES,
            max_ratio=ZSTD_MAX_EXPANSION_RATIO,
        )
    except Phb1TooLargeError as exc:
        raise BlobTooLargeError(str(exc)) from exc
    except Phb1HashMismatchError as exc:
        raise BlobHashMismatchError(str(exc)) from exc
    except Phb1FormatError as exc:
        raise BlobFormatError(str(exc)) from exc


def encode_blob_batch(
    items: Iterable[tuple[str, bytes, bool]],
    *,
    zstd_level: int = DEFAULT_ZSTD_LEVEL,
    max_frames: int = DEFAULT_MAX_BATCH_FRAMES,
    max_blob_bytes: int = DEFAULT_MAX_BLOB_BYTES,
    max_wire_bytes: int = DEFAULT_MAX_BATCH_WIRE_BYTES,
    max_raw_bytes: int = DEFAULT_MAX_BATCH_RAW_BYTES,
) -> bytes:
    """Encode ``(blake3_hex, raw_bytes, compress_zstd)`` entries via ``peerhost.shared.phb1``."""
    _validate_int_bound(max_frames, name="max_frames", minimum=0)

    def _validated_items() -> Iterator[tuple[str, bytes, bool]]:
        for count, (blob_hash, raw_data, use_zstd) in enumerate(items, start=1):
            if count > max_frames:
                raise BlobFormatError(f"PHB1 batch exceeds maximum frame count ({max_frames}).")
            try:
                validated = validate_blake3_hex(blob_hash, name="blob_hash")
            except ValueError as exc:
                raise InvalidBlobHashError(str(exc)) from exc
            if not isinstance(raw_data, (bytes, bytearray, memoryview)):
                raise TypeError(
                    f"Blob payload must be bytes-like, got {type(raw_data).__name__}."
                )
            yield validated, bytes(raw_data), use_zstd

    try:
        return _phb1_encode_blob_batch(
            _validated_items(),
            zstd_level=zstd_level,
            max_frames=max_frames,
            max_blob_bytes=max_blob_bytes,
            max_wire_bytes=max_wire_bytes,
            max_raw_bytes=max_raw_bytes,
        )
    except Phb1TooLargeError as exc:
        raise BlobTooLargeError(str(exc)) from exc
    except Phb1HashMismatchError as exc:
        raise BlobHashMismatchError(str(exc)) from exc
    except Phb1FormatError as exc:
        raise BlobFormatError(str(exc)) from exc


def _validate_no_ancestor_collisions(folded_paths: dict[str, str]) -> None:
    """Reject file-vs-directory ancestor-prefix collisions (case-folded segments)."""
    for folded_path, orig_path in folded_paths.items():
        slash_idx = folded_path.find("/")
        while slash_idx != -1:
            parent_folded = folded_path[:slash_idx]
            colliding_file = folded_paths.get(parent_folded)
            if colliding_file is not None:
                raise SnapshotValidationError(
                    f"Path ancestor-prefix collision between file {colliding_file!r} "
                    f"and descendant {orig_path!r}."
                )
            slash_idx = folded_path.find("/", slash_idx + 1)


@dataclass(slots=True)
class _StagedBlob:
    blob_hash: str
    target_path: Path
    size_bytes: int
    tmp_path: Path | None
    raw_bytes: bytes | None = None


@dataclass(slots=True)
class _PreparedFileEntry:
    spec: SnapshotFileSpec
    version_id: str
    chunks_zstd: bytes


@dataclass(slots=True)
class _PreparedCommitInputs:
    base_rev: int
    host_epoch: int
    host_id: str
    actor: str
    kind: SnapshotKind
    note: str
    raw_bytes_equivalent: int
    uploaded_bytes: int
    files: list[_PreparedFileEntry]
    deleted: list[str]
    referenced_sizes: dict[str, int]
    canonical_nbt_blobs: dict[str, int]


class SnapshotStore:
    """CAS BLAKE3 blob store and atomic SQLite snapshot metadata repository."""

    def __init__(
        self,
        db_path: Path,
        blobs_dir: Path,
        *,
        policy: SyncPolicy = DEFAULT_SYNC_POLICY,
        max_blob_bytes: int = DEFAULT_MAX_BLOB_BYTES,
        max_batch_wire_bytes: int = DEFAULT_MAX_BATCH_WIRE_BYTES,
        max_batch_raw_bytes: int = DEFAULT_MAX_BATCH_RAW_BYTES,
        max_batch_frames: int = DEFAULT_MAX_BATCH_FRAMES,
        max_orphan_blob_bytes: int = DEFAULT_MAX_ORPHAN_BLOB_BYTES,
        retain_snapshots: int = DEFAULT_RETAIN_SNAPSHOTS,
        max_pinned_snapshots: int = DEFAULT_MAX_PINNED_SNAPSHOTS,
        snapshot_cache_size: int = DEFAULT_SNAPSHOT_CACHE_SIZE,
        checkpoint_interval: int = DEFAULT_CHECKPOINT_INTERVAL,
        max_file_assembly_bytes: int = DEFAULT_MAX_MCA_BYTES,
        max_world_bytes: int | None = None,
        max_world_files: int | None = None,
        max_concurrent_blob_batches: int = DEFAULT_MAX_CONCURRENT_BLOB_BATCHES,
        blob_batch_chunk_timeout_seconds: float | None = DEFAULT_BLOB_BATCH_CHUNK_TIMEOUT_SECONDS,
        max_concurrent_cold_archives: int = DEFAULT_MAX_CONCURRENT_COLD_ARCHIVES,
        cold_archive_idle_timeout_seconds: float | None = (
            DEFAULT_COLD_ARCHIVE_IDLE_TIMEOUT_SECONDS
        ),
        cold_archive_max_duration_seconds: float | None = (
            DEFAULT_COLD_ARCHIVE_MAX_DURATION_SECONDS
        ),
        pack_backend: PackBackend | None = None,
        pack_target_bytes: int = DEFAULT_PACK_TARGET_BYTES,
        max_staging_blob_bytes: int | None = None,
        orphan_staging_grace_seconds: float = DEFAULT_ORPHAN_STAGING_GRACE_SECONDS,
        max_cached_snapshot_chunks: int = DEFAULT_MAX_CACHED_SNAPSHOT_CHUNKS,
        presign_ttl_seconds: int = DEFAULT_PRESIGN_TTL_SECONDS,
        owns_pack_backend: bool = True,
    ) -> None:
        """Configure paths and bounds without performing any filesystem or SQLite I/O."""
        self._db_path = db_path
        self._blobs_dir = blobs_dir
        self._policy = policy
        self._max_blob_bytes = _validate_int_bound(
            max_blob_bytes, name="max_blob_bytes", minimum=1
        )
        self._max_batch_wire_bytes = _validate_int_bound(
            max_batch_wire_bytes, name="max_batch_wire_bytes", minimum=8
        )
        self._max_batch_raw_bytes = _validate_int_bound(
            max_batch_raw_bytes, name="max_batch_raw_bytes", minimum=1
        )
        self._max_batch_frames = _validate_int_bound(
            max_batch_frames, name="max_batch_frames", minimum=1
        )
        self._max_orphan_blob_bytes = _validate_int_bound(
            max_orphan_blob_bytes, name="max_orphan_blob_bytes", minimum=0
        )
        self._retain_snapshots = _validate_int_bound(
            retain_snapshots, name="retain_snapshots", minimum=1
        )
        self._max_pinned_snapshots = _validate_int_bound(
            max_pinned_snapshots, name="max_pinned_snapshots", minimum=1
        )
        self._snapshot_cache_size = _validate_int_bound(
            snapshot_cache_size, name="snapshot_cache_size", minimum=0
        )
        self._checkpoint_interval = _validate_int_bound(
            checkpoint_interval, name="checkpoint_interval", minimum=1
        )
        self._max_file_assembly_bytes = _validate_int_bound(
            max_file_assembly_bytes, name="max_file_assembly_bytes", minimum=8192
        )
        self._max_world_bytes = _validate_optional_limit(max_world_bytes, name="max_world_bytes")
        self._max_world_files = _validate_optional_limit(max_world_files, name="max_world_files")
        self._max_concurrent_blob_batches = _validate_int_bound(
            max_concurrent_blob_batches, name="max_concurrent_blob_batches", minimum=1
        )
        self._blob_batch_chunk_timeout_seconds = _validate_optional_positive_timeout(
            blob_batch_chunk_timeout_seconds, name="blob_batch_chunk_timeout_seconds"
        )
        self._max_concurrent_cold_archives = _validate_int_bound(
            max_concurrent_cold_archives, name="max_concurrent_cold_archives", minimum=1
        )
        self._cold_archive_idle_timeout_seconds = _validate_optional_positive_timeout(
            cold_archive_idle_timeout_seconds, name="cold_archive_idle_timeout_seconds"
        )
        self._cold_archive_max_duration_seconds = _validate_optional_positive_timeout(
            cold_archive_max_duration_seconds, name="cold_archive_max_duration_seconds"
        )
        self._pack_backend: PackBackend | None = pack_backend
        self._owns_pack_backend: bool = bool(owns_pack_backend)
        self._pack_target_bytes = _validate_int_bound(
            pack_target_bytes, name="pack_target_bytes", minimum=1
        )
        self._max_staging_blob_bytes: int | None = (
            None
            if max_staging_blob_bytes is None
            else _validate_int_bound(
                max_staging_blob_bytes, name="max_staging_blob_bytes", minimum=0
            )
        )
        self._orphan_staging_grace_seconds = _validate_non_negative_float(
            orphan_staging_grace_seconds, name="orphan_staging_grace_seconds"
        )
        self._max_cached_snapshot_chunks = _validate_int_bound(
            max_cached_snapshot_chunks, name="max_cached_snapshot_chunks", minimum=0
        )
        self._presign_ttl_seconds = _validate_int_bound(
            presign_ttl_seconds, name="presign_ttl_seconds", minimum=1
        )
        if self._presign_ttl_seconds > 3600:
            raise ValueError("presign_ttl_seconds must be <= 3600.")
        self._backend_supports_presign_cache: bool | None = None

        self._write_lock = threading.Lock()
        self._inflight_lock = threading.Lock()
        self._pin_lock = threading.Lock()
        self._cache_lock = threading.Lock()
        self._blob_batch_semaphore = asyncio.Semaphore(self._max_concurrent_blob_batches)
        self._cold_archive_semaphore = asyncio.Semaphore(self._max_concurrent_cold_archives)
        self._manifest_zstd_semaphore = asyncio.Semaphore(DEFAULT_MAX_CONCURRENT_MANIFEST_ZSTD)
        self._verify_fixed_4k_semaphore = asyncio.Semaphore(_MAX_CONCURRENT_VERIFY_FIXED_4K)
        self._inflight_orphan_bytes: int = 0
        self._conn: sqlite3.Connection | None = None
        self._commits_since_checkpoint: int = 0
        self._pinned_revs: dict[int, int] = {}
        self._snapshot_cache: OrderedDict[int, tuple[SnapshotDetailResponse, str]] = OrderedDict()

    @property
    def db_path(self) -> Path:
        """Path to the SQLite WAL snapshot database."""
        return self._db_path

    @property
    def blobs_dir(self) -> Path:
        """Root directory holding sharded content-addressed BLAKE3 blobs."""
        return self._blobs_dir

    @property
    def pack_backend(self) -> PackBackend | None:
        """Optional immutable ``.phpack`` storage backend (``None`` for loose shard mode)."""
        return self._pack_backend

    @property
    def pack_target_bytes(self) -> int:
        """Target byte ceiling for newly sealed ``.phpack`` packfiles."""
        return self._pack_target_bytes

    @property
    def presign_ttl_seconds(self) -> int:
        """Default expiry TTL in seconds for presigned packfile ``Range`` URLs."""
        return self._presign_ttl_seconds

    @property
    def max_cached_snapshot_chunks(self) -> int:
        """Maximum chunk count permitted inside an in-memory cached snapshot detail."""
        return self._max_cached_snapshot_chunks

    @property
    def orphan_staging_grace_seconds(self) -> float:
        """Grace window during which active multi-GB uploads use ``max_staging_blob_bytes``."""
        return self._orphan_staging_grace_seconds

    @property
    def max_staging_blob_bytes(self) -> int:
        """Effective active staging byte limit for uncommitted uploads within grace."""
        return self._effective_staging_blob_limit()

    def _effective_staging_blob_limit(self) -> int:
        if self._max_staging_blob_bytes is not None:
            return self._max_staging_blob_bytes
        if (
            self._orphan_staging_grace_seconds > 0.0
            and self._max_orphan_blob_bytes >= DEFAULT_MAX_ORPHAN_BLOB_BYTES
        ):
            auto_limit = max(self._max_orphan_blob_bytes, DEFAULT_MAX_STAGING_BLOB_BYTES)
            if self._max_world_bytes is not None:
                return max(self._max_orphan_blob_bytes, min(auto_limit, self._max_world_bytes))
            return auto_limit
        return self._max_orphan_blob_bytes

    def _backend_requires_presign_grace(self) -> bool:
        if self._pack_backend is None or isinstance(self._pack_backend, LocalPackBackend):
            return False
        if self._backend_supports_presign_cache is None:
            try:
                probe = self._pack_backend.presign_get_url("0" * 32, expires_seconds=60)
            except Exception:
                return True
            self._backend_supports_presign_cache = probe is not None
        return self._backend_supports_presign_cache

    def _default_pack_obsolete_grace(self) -> float:
        if self._backend_requires_presign_grace():
            return float(self._presign_ttl_seconds) + _S3_OBSOLETE_PACK_EXTRA_GRACE_SECONDS
        return 0.0

    @property
    def policy(self) -> SyncPolicy:
        """Active :class:`SyncPolicy` enforced on commits and cold archives."""
        return self._policy

    @policy.setter
    def policy(self, new_policy: SyncPolicy) -> None:
        self._policy = new_policy

    @property
    def is_open(self) -> bool:
        """Return ``True`` if the SQLite connection has been initialized."""
        return self._conn is not None

    @property
    def retain_snapshots(self) -> int:
        """Maximum unpinned snapshot revisions retained automatically on commit."""
        return self._retain_snapshots

    @property
    def max_pinned_snapshots(self) -> int:
        """Maximum durably pinned snapshot revisions retained concurrently."""
        return self._max_pinned_snapshots

    @property
    def max_orphan_blob_bytes(self) -> int:
        """Maximum aggregate byte size allowed for unreferenced (orphan) blobs."""
        return self._max_orphan_blob_bytes

    @property
    def max_world_bytes(self) -> int | None:
        """Optional aggregate byte quota enforced on snapshot commit and materialization."""
        return self._max_world_bytes

    @property
    def max_world_files(self) -> int | None:
        """Optional aggregate file-count quota enforced on snapshot commit and materialization."""
        return self._max_world_files

    @property
    def cold_archive_idle_timeout_seconds(self) -> float | None:
        """Per-chunk idle timeout enforced on cold archive streaming responses."""
        return self._cold_archive_idle_timeout_seconds

    @property
    def cold_archive_max_duration_seconds(self) -> float | None:
        """Total wall/monotonic duration deadline enforced on cold archive streaming responses."""
        return self._cold_archive_max_duration_seconds

    @property
    def inflight_orphan_bytes(self) -> int:
        """Current aggregate bytes reserved by in-flight ``PHB1`` staging streams."""
        with self._inflight_lock:
            return self._inflight_orphan_bytes

    def update_limits(
        self,
        *,
        max_world_bytes: Any = _UNSET,
        max_world_files: Any = _UNSET,
    ) -> None:
        """Update runtime aggregate world byte/file quotas atomically under ``_write_lock``."""
        new_bytes = (
            _validate_optional_limit(max_world_bytes, name="max_world_bytes")
            if max_world_bytes is not _UNSET
            else _UNSET
        )
        new_files = (
            _validate_optional_limit(max_world_files, name="max_world_files")
            if max_world_files is not _UNSET
            else _UNSET
        )
        with self._write_lock:
            if new_bytes is not _UNSET:
                self._max_world_bytes = new_bytes
            if new_files is not _UNSET:
                self._max_world_files = new_files

    def _resolve_blob_path(self, blob_hash: str) -> tuple[str, Path]:
        """Validate strict lowercase 64-hex hash BEFORE slicing ``h[:2]`` and resolve safely."""
        try:
            validated = validate_blake3_hex(blob_hash, name="blob_hash")
        except ValueError as exc:
            raise InvalidBlobHashError(str(exc)) from exc
        shard_rel = f"{validated[:2]}/{validated}"
        try:
            target = resolve_within(self._blobs_dir, shard_rel, reject_symlinks=True)
        except PathTraversalError as exc:
            raise InvalidBlobHashError(f"Unsafe blob shard path for {validated!r}.") from exc
        return validated, target

    def _trash_dir_path(self) -> Path:
        trash_dir = self._blobs_dir / _TRASH_DIR_NAME
        if trash_dir.is_symlink():
            raise PathTraversalError(f"Refusing to use symlinked trash directory: {trash_dir}")
        return trash_dir

    def _cleanup_trash_dir(self) -> int:
        trash_dir = self._trash_dir_path()
        if not trash_dir.exists():
            return 0
        if not trash_dir.is_dir():
            raise SnapshotStoreError(f"Blob trash path is not a directory: {trash_dir}")
        removed = 0
        with os.scandir(trash_dir) as entries:
            for entry in entries:
                candidate = Path(entry.path)
                try:
                    if entry.is_symlink() or not entry.is_file(follow_symlinks=False):
                        continue
                except OSError:
                    continue
                unlink_quietly(candidate)
                removed += 1
        return removed

    def _cleanup_stale_temp_blobs(self) -> int:
        """Sweep crash-orphaned ``.ph-*.tmp`` staging files under ``blobs/<xx>/``."""
        if not self._blobs_dir.exists() or self._blobs_dir.is_symlink():
            return 0
        removed = 0
        try:
            top_entries = list(os.scandir(self._blobs_dir))
        except OSError:
            return 0
        for entry in top_entries:
            name = entry.name
            try:
                if entry.is_symlink():
                    continue
                if entry.is_file(follow_symlinks=False) and _is_temp_name(name):
                    unlink_quietly(Path(entry.path))
                    removed += 1
                    continue
                if not entry.is_dir(follow_symlinks=False):
                    continue
            except OSError:
                continue
            if len(name) != 2 or name[0] not in _HEX_CHARS or name[1] not in _HEX_CHARS:
                continue
            try:
                with os.scandir(entry.path) as shard_entries:
                    for shard_entry in shard_entries:
                        if not _is_temp_name(shard_entry.name):
                            continue
                        try:
                            if shard_entry.is_symlink() or not shard_entry.is_file(
                                follow_symlinks=False
                            ):
                                continue
                        except OSError:
                            continue
                        unlink_quietly(Path(shard_entry.path))
                        removed += 1
            except OSError:
                continue
        return removed

    def _ensure_empty_blob_file(self) -> None:
        _, empty_path = self._resolve_blob_path(EMPTY_BLAKE3)
        if empty_path.is_symlink():
            raise PathTraversalError("EMPTY_BLAKE3 shard path must not be a symlink.")
        if empty_path.is_file():
            return
        tmp = _write_verified_temp_blob(empty_path, b"")
        try:
            os.replace(tmp, empty_path)
        except BaseException:
            unlink_quietly(tmp)
            raise

    @staticmethod
    def _migrate_v1_to_v2_locked(conn: sqlite3.Connection) -> None:
        """Idempotently migrate a schema v1 ``snapshots.db`` to v2 without CASCADE-wiping chunks.

        Runs ``PRAGMA foreign_keys = OFF`` strictly outside any transaction so rebuilding
        ``snapshot_files`` (to add ``fixed_64k`` and ``version_id``) does not cascade-delete
        legacy ``snapshot_chunks`` rows, then validates all FKs with ``PRAGMA foreign_key_check``
        before ``COMMIT`` and restores ``PRAGMA foreign_keys = ON`` in ``finally:``.
        """
        conn.execute("PRAGMA foreign_keys = OFF")
        try:
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute(_CREATE_PACKS_SQL)
                conn.execute(_CREATE_IDX_PACKS_OBSOLETE_SQL)

                existing_blob_cols = {
                    str(r["name"]) for r in conn.execute("PRAGMA table_info(blobs)").fetchall()
                }
                blob_alters: tuple[tuple[str, str], ...] = (
                    (
                        "codec",
                        "ALTER TABLE blobs ADD COLUMN codec INTEGER NOT NULL DEFAULT 0 "
                        "CHECK (codec IN (0, 1))",
                    ),
                    (
                        "raw_size",
                        "ALTER TABLE blobs ADD COLUMN raw_size INTEGER NOT NULL DEFAULT 0 "
                        "CHECK (raw_size >= 0)",
                    ),
                    (
                        "pack_id",
                        "ALTER TABLE blobs ADD COLUMN pack_id TEXT NULL REFERENCES packs(pack_id)",
                    ),
                    (
                        "pack_offset",
                        "ALTER TABLE blobs ADD COLUMN pack_offset INTEGER NULL "
                        "CHECK (pack_offset IS NULL OR pack_offset >= 0)",
                    ),
                    (
                        "pack_wire_len",
                        "ALTER TABLE blobs ADD COLUMN pack_wire_len INTEGER NULL "
                        "CHECK (pack_wire_len IS NULL OR pack_wire_len >= 0)",
                    ),
                    (
                        "pack_flags",
                        "ALTER TABLE blobs ADD COLUMN pack_flags INTEGER NULL "
                        "CHECK (pack_flags IS NULL OR pack_flags IN (0, 1))",
                    ),
                )
                for col_name, alter_sql in blob_alters:
                    if col_name not in existing_blob_cols:
                        conn.execute(alter_sql)
                conn.execute(_CREATE_IDX_BLOBS_PACK_SQL)

                conn.execute(_CREATE_FILE_VERSIONS_SQL)

                sf_cols = {
                    str(r["name"])
                    for r in conn.execute("PRAGMA table_info(snapshot_files)").fetchall()
                }
                sf_sql_row = conn.execute(
                    "SELECT sql FROM sqlite_master WHERE type = 'table' AND name = 'snapshot_files'"
                ).fetchone()
                sf_sql = str(sf_sql_row["sql"]) if sf_sql_row is not None else ""
                if sf_cols and ("version_id" not in sf_cols or "fixed_64k" not in sf_sql):
                    conn.execute("DROP TABLE IF EXISTS snapshot_files_v2")
                    conn.execute(
                        """
                        CREATE TABLE snapshot_files_v2 (
                            rev INTEGER NOT NULL REFERENCES snapshots(rev) ON DELETE CASCADE,
                            path TEXT NOT NULL,
                            mode TEXT NOT NULL CHECK (
                                mode IN (
                                    'whole', 'fixed_4k', 'fixed_64k', 'anvil_mca', 'anvil_empty'
                                )
                            ),
                            size_bytes INTEGER NOT NULL CHECK (size_bytes >= 0),
                            sha256_hex TEXT NOT NULL DEFAULT '',
                            blake3_hex TEXT NOT NULL,
                            blob_hash TEXT NULL REFERENCES blobs(hash),
                            mtime_ns INTEGER NOT NULL DEFAULT 0 CHECK (mtime_ns >= 0),
                            version_id TEXT NULL REFERENCES file_versions(version_id),
                            PRIMARY KEY (rev, path)
                        ) WITHOUT ROWID
                        """
                    )
                    if "version_id" in sf_cols:
                        conn.execute(
                            "INSERT INTO snapshot_files_v2 "
                            "(rev, path, mode, size_bytes, sha256_hex, blake3_hex, "
                            "blob_hash, mtime_ns, version_id) "
                            "SELECT rev, path, mode, size_bytes, sha256_hex, blake3_hex, "
                            "blob_hash, mtime_ns, version_id FROM snapshot_files"
                        )
                    else:
                        conn.execute(
                            "INSERT INTO snapshot_files_v2 "
                            "(rev, path, mode, size_bytes, sha256_hex, blake3_hex, "
                            "blob_hash, mtime_ns, version_id) "
                            "SELECT rev, path, mode, size_bytes, sha256_hex, blake3_hex, "
                            "blob_hash, mtime_ns, NULL FROM snapshot_files"
                        )
                    conn.execute("DROP TABLE snapshot_files")
                    conn.execute("ALTER TABLE snapshot_files_v2 RENAME TO snapshot_files")

                conn.execute(_CREATE_IDX_SNAPSHOT_FILES_VERSION_SQL)

                fk_violations = conn.execute("PRAGMA foreign_key_check").fetchall()
                if fk_violations:
                    raise SnapshotStoreError(
                        f"Schema v1->v2 migration failed foreign_key_check "
                        f"({len(fk_violations)} violation(s))."
                    )

                conn.execute(
                    "INSERT OR REPLACE INTO schema_meta (key, value) VALUES ('schema_version', ?)",
                    (_SCHEMA_VERSION,),
                )
                conn.execute("COMMIT")
            except BaseException:
                with contextlib.suppress(sqlite3.Error):
                    conn.execute("ROLLBACK")
                raise
        finally:
            conn.execute("PRAGMA foreign_keys = ON")

    def _ensure_open_locked(self) -> sqlite3.Connection:
        if self._conn is not None:
            return self._conn

        if self._blobs_dir.is_symlink():
            raise PathTraversalError(f"Refusing to use symlinked blobs_dir: {self._blobs_dir}")
        self._blobs_dir.mkdir(parents=True, exist_ok=True)
        self._cleanup_trash_dir()
        self._cleanup_stale_temp_blobs()
        self._ensure_empty_blob_file()

        conn = open_sqlite_wal(self._db_path)
        conn.isolation_level = None  # Explicit BEGIN IMMEDIATE / COMMIT / ROLLBACK
        try:
            has_meta = (
                conn.execute(
                    "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = 'schema_meta'"
                ).fetchone()
                is not None
            )
            needs_migration = False
            if has_meta:
                ver_row = conn.execute(
                    "SELECT value FROM schema_meta WHERE key = 'schema_version'"
                ).fetchone()
                if ver_row is not None:
                    existing_ver = str(ver_row["value"])
                    if existing_ver == "1":
                        needs_migration = True
                    elif existing_ver != _SCHEMA_VERSION:
                        raise SnapshotStoreError(
                            f"Unsupported snapshots.db schema_version: {existing_ver!r}."
                        )
            if not needs_migration:
                has_sf = (
                    conn.execute(
                        "SELECT 1 FROM sqlite_master "
                        "WHERE type = 'table' AND name = 'snapshot_files'"
                    ).fetchone()
                    is not None
                )
                if has_sf:
                    sf_cols = {
                        str(r["name"])
                        for r in conn.execute("PRAGMA table_info(snapshot_files)").fetchall()
                    }
                    if "version_id" not in sf_cols:
                        needs_migration = True

            if needs_migration:
                self._migrate_v1_to_v2_locked(conn)

            conn.execute("BEGIN IMMEDIATE")
            for stmt in _SCHEMA_SQL:
                conn.execute(stmt)
            # F-05: Backward-compatible migration for existing snapshots.db files.
            snap_cols = {
                str(r[1]) for r in conn.execute("PRAGMA table_info(snapshots)").fetchall()
            }
            if "pinned_until" not in snap_cols:
                conn.execute("ALTER TABLE snapshots ADD COLUMN pinned_until REAL")
            if "pin_reason" not in snap_cols:
                conn.execute("ALTER TABLE snapshots ADD COLUMN pin_reason TEXT NOT NULL DEFAULT ''")
            conn.execute(
                "INSERT OR IGNORE INTO schema_meta (key, value) VALUES ('schema_version', ?)",
                (_SCHEMA_VERSION,),
            )
            # Amendment #4: Seed GC-exempt EMPTY_BLAKE3 row so foreign keys hold.
            conn.execute(
                "INSERT OR IGNORE INTO blobs (hash, size_bytes, ref_count, created_at) "
                "VALUES (?, 0, 1, ?)",
                (EMPTY_BLAKE3, time.time()),
            )
            conn.execute("COMMIT")
        except BaseException:
            with contextlib.suppress(sqlite3.Error):
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
            conn.close()
            raise

        self._conn = conn
        return conn

    def open_sync(self) -> None:
        """Lazily initialize ``blobs_dir``, clean ``.trash/``, and open ``snapshots.db``."""
        with self._write_lock:
            self._ensure_open_locked()

    async def open(self) -> None:
        """Async wrapper around :meth:`open_sync` for FastAPI lifespan startup."""
        await anyio.to_thread.run_sync(self.open_sync)

    def close_sync(self) -> None:
        """Close SQLite connection, owned ``pack_backend``, and clear the snapshot LRU cache."""
        with self._write_lock:
            conn = self._conn
            self._conn = None
            if conn is not None:
                with contextlib.suppress(sqlite3.Error):
                    conn.close()
            if self._pack_backend is not None and self._owns_pack_backend:
                with contextlib.suppress(Exception):
                    self._pack_backend.close()
        with self._cache_lock:
            self._snapshot_cache.clear()

    async def close(self) -> None:
        """Async wrapper around :meth:`close_sync` for FastAPI lifespan shutdown."""
        await anyio.to_thread.run_sync(self.close_sync)

    @contextlib.contextmanager
    def pin_rev(self, rev: int) -> Iterator[None]:
        """Pin ``rev`` in memory so retention pruning and GC cannot remove it mid-read."""
        _validate_int_bound(rev, name="rev", minimum=1)
        with self._pin_lock:
            self._pinned_revs[rev] = self._pinned_revs.get(rev, 0) + 1
        try:
            yield
        finally:
            with self._pin_lock:
                remaining = self._pinned_revs.get(rev, 0) - 1
                if remaining <= 0:
                    self._pinned_revs.pop(rev, None)
                else:
                    self._pinned_revs[rev] = remaining

    def _pinned_rev_snapshot(self) -> set[int]:
        with self._pin_lock:
            return set(self._pinned_revs.keys())

    def _maybe_checkpoint_locked(self, conn: sqlite3.Connection) -> None:
        self._commits_since_checkpoint += 1
        if self._commits_since_checkpoint >= self._checkpoint_interval:
            self._commits_since_checkpoint = 0
            with contextlib.suppress(sqlite3.Error):
                conn.execute("PRAGMA wal_checkpoint(PASSIVE)")

    def _query_existing_blobs_locked(
        self,
        conn: sqlite3.Connection,
        hashes: Iterable[str],
    ) -> dict[str, tuple[int, int]]:
        """Return ``hash -> (size_bytes, ref_count)`` for blobs present in ``blobs``."""
        unique = list(dict.fromkeys(hashes))
        found: dict[str, tuple[int, int]] = {}
        for digest in unique:
            row = conn.execute(
                "SELECT hash, size_bytes, ref_count FROM blobs WHERE hash = ?",
                (digest,),
            ).fetchone()
            if row is not None:
                found[str(row["hash"])] = (int(row["size_bytes"]), int(row["ref_count"]))
        return found

    def _query_orphan_bytes_locked(
        self,
        conn: sqlite3.Connection,
        now_ts: float,
    ) -> tuple[int, int]:
        """Return ``(total_orphan_bytes, stale_orphan_bytes)`` across unreferenced blobs."""
        stale_cutoff = now_ts - self._orphan_staging_grace_seconds
        row = conn.execute(
            "SELECT "
            "  COALESCE(SUM(size_bytes), 0) AS total, "
            "  COALESCE(SUM(CASE WHEN created_at < ? THEN size_bytes ELSE 0 END), 0) AS stale "
            "FROM blobs WHERE ref_count = 0 AND hash != ?",
            (stale_cutoff, EMPTY_BLAKE3),
        ).fetchone()
        if row is None:
            return 0, 0
        return int(row["total"]), int(row["stale"])

    def _check_orphan_quota(
        self,
        total_orphan: int,
        stale_orphan: int,
        adding_bytes: int,
    ) -> None:
        if adding_bytes <= 0:
            return
        if self._orphan_staging_grace_seconds == 0.0:
            if total_orphan + adding_bytes > self._max_orphan_blob_bytes:
                raise BlobQuotaExceededError(
                    "Unreferenced orphan blob storage quota exceeded "
                    f"({self._max_orphan_blob_bytes} bytes)."
                )
            return
        staging_limit = self._effective_staging_blob_limit()
        if total_orphan + adding_bytes > staging_limit:
            raise BlobQuotaExceededError(
                f"Unreferenced orphan blob storage quota exceeded ({staging_limit} bytes)."
            )
        if stale_orphan > 0 and stale_orphan >= self._max_orphan_blob_bytes:
            raise BlobQuotaExceededError(
                "Expired unreferenced orphan blob storage quota exceeded "
                f"({self._max_orphan_blob_bytes} bytes)."
            )

    def _collect_pinned_hashes_and_packs_locked(
        self,
        conn: sqlite3.Connection,
        pinned_revs: set[int],
    ) -> tuple[set[str], set[str]]:
        """Collect all blob hashes and ``pack_id``s referenced by ``pinned_revs``."""
        pinned_hashes: set[str] = set()
        for pinned_rev in pinned_revs:
            for frow in conn.execute(
                "SELECT blob_hash FROM snapshot_files WHERE rev = ? AND blob_hash IS NOT NULL",
                (pinned_rev,),
            ):
                pinned_hashes.add(str(frow["blob_hash"]))
            for crow in conn.execute(
                "SELECT blob_hash FROM snapshot_chunks WHERE rev = ?",
                (pinned_rev,),
            ):
                pinned_hashes.add(str(crow["blob_hash"]))
            for fvrow in conn.execute(
                "SELECT DISTINCT fv.blob_hash, fv.chunk_count, fv.chunks_zstd "
                "FROM snapshot_files sf "
                "JOIN file_versions fv ON sf.version_id = fv.version_id "
                "WHERE sf.rev = ?",
                (pinned_rev,),
            ):
                if fvrow["blob_hash"] is not None:
                    pinned_hashes.add(str(fvrow["blob_hash"]))
                ccount = int(fvrow["chunk_count"])
                if ccount > 0:
                    raw_zst = bytes(fvrow["chunks_zstd"])
                    for chash in _iter_file_version_chunk_hashes(raw_zst, ccount):
                        pinned_hashes.add(chash)

        pinned_packs: set[str] = set()
        for digest in pinned_hashes:
            prow = conn.execute(
                "SELECT pack_id FROM blobs WHERE hash = ? AND pack_id IS NOT NULL",
                (digest,),
            ).fetchone()
            if prow is not None and prow["pack_id"] is not None:
                pinned_packs.add(str(prow["pack_id"]))
        return pinned_hashes, pinned_packs

    def _head_rev_locked(self, conn: sqlite3.Connection) -> int:
        row = conn.execute("SELECT COALESCE(MAX(rev), 0) AS head_rev FROM snapshots").fetchone()
        return int(row["head_rev"]) if row is not None else 0

    def _max_epoch_locked(self, conn: sqlite3.Connection) -> int:
        row = conn.execute(
            "SELECT COALESCE(MAX(host_epoch), 0) AS max_epoch FROM snapshots"
        ).fetchone()
        return int(row["max_epoch"]) if row is not None else 0

    async def head_rev(self) -> int:
        """Return the latest committed snapshot revision number (``0`` if empty)."""

        def _read() -> int:
            with self._write_lock:
                conn = self._ensure_open_locked()
                return self._head_rev_locked(conn)

        return await anyio.to_thread.run_sync(_read)

    async def max_epoch(self) -> int:
        """Return the highest ``host_epoch`` recorded in ``snapshots`` (``0`` if empty)."""

        def _read() -> int:
            with self._write_lock:
                conn = self._ensure_open_locked()
                return self._max_epoch_locked(conn)

        return await anyio.to_thread.run_sync(_read)

    async def find_missing_blobs(self, hashes: Sequence[str]) -> list[str]:
        """Return the deduplicated subset of ``hashes`` not yet stored in CAS (``<= 10,000``)."""
        if len(hashes) > MAX_BLOBS_MISSING_REQUEST:
            raise BlobFormatError(
                f"find_missing_blobs accepts at most {MAX_BLOBS_MISSING_REQUEST} hashes."
            )
        ordered: list[str] = []
        seen: set[str] = set()
        for raw in hashes:
            try:
                validated = validate_blake3_hex(raw, name="hash")
            except ValueError as exc:
                raise InvalidBlobHashError(str(exc)) from exc
            if validated not in seen:
                seen.add(validated)
                ordered.append(validated)

        if not ordered:
            return []

        def _probe() -> list[str]:
            now_ts = time.time()
            with self._write_lock:
                conn = self._ensure_open_locked()
                existing = self._query_existing_blobs_locked(conn, ordered)
                # F-09: Touch aging orphan timestamps on matched probes (at most once per orphan
                # and only below max_orphan_blob_bytes) so slow in-flight uploads survive
                # background Auto-GC without burning the one-time refresh slot on fresh blobs or
                # allowing infinite orphan TTL extension.
                orphan_hits = [h for h, (_sz, rc) in existing.items() if rc == 0]
                if orphan_hits:
                    aging_cutoff = now_ts - 1.0
                    aging_orphans: list[str] = []
                    for i in range(0, len(orphan_hits), _SQLITE_IN_CHUNK):
                        chunk = orphan_hits[i : i + _SQLITE_IN_CHUNK]
                        placeholders = ",".join("?" for _ in chunk)
                        rows = conn.execute(
                            f"SELECT hash FROM blobs "  # noqa: S608  # nosec B608
                            f"WHERE ref_count = 0 AND created_at <= ? AND hash IN ({placeholders})",
                            [aging_cutoff, *chunk],
                        ).fetchall()
                        aging_orphans.extend(str(r["hash"]) for r in rows)
                    if aging_orphans:
                        conn.execute("BEGIN IMMEDIATE")
                        try:
                            current_orphan, current_stale = self._query_orphan_bytes_locked(
                                conn, now_ts
                            )
                            if (
                                current_orphan <= self._max_orphan_blob_bytes
                                and current_stale < self._max_orphan_blob_bytes
                            ):
                                refreshed: list[str] = []
                                for h in aging_orphans:
                                    cur = conn.execute(
                                        "INSERT OR IGNORE INTO orphan_refreshes (hash) VALUES (?)",
                                        (h,),
                                    )
                                    if cur.rowcount == 1:
                                        refreshed.append(h)
                                for i in range(0, len(refreshed), _SQLITE_IN_CHUNK):
                                    chunk = refreshed[i : i + _SQLITE_IN_CHUNK]
                                    placeholders = ",".join("?" for _ in chunk)
                                    conn.execute(
                                        f"UPDATE blobs SET created_at = ? "  # noqa: S608  # nosec B608
                                        f"WHERE ref_count = 0 AND hash IN ({placeholders})",
                                        [now_ts, *chunk],
                                    )
                            conn.execute("COMMIT")
                        except BaseException:
                            with contextlib.suppress(sqlite3.Error):
                                conn.execute("ROLLBACK")
                            raise
                return [item for item in ordered if item not in existing]

        return await anyio.to_thread.run_sync(_probe)

    async def put_blob_batch(
        self,
        chunks: AsyncIterable[bytes],
        *,
        commit_guard: CommitGuard | None = None,
        max_wire_bytes: int | None = None,
        max_raw_bytes: int | None = None,
        max_frames: int | None = None,
        bypass_semaphore: bool = False,
        acquire_timeout_seconds: float | None = DEFAULT_BLOB_BATCH_ACQUIRE_TIMEOUT_SECONDS,
        max_duration_seconds: float | None = DEFAULT_BLOB_BATCH_MAX_DURATION_SECONDS,
        lease_check: Callable[[], Awaitable[None]] | None = None,
    ) -> BlobBatchUploadResponse:
        """Ingest a ``PHB1`` binary batch atomically with decompression & hash guards.

        All frames are decoded and verified against their 32-byte BLAKE3 digests
        in constant time **before** any ``os.fsync()``, ``pack_backend.put_pack()``,
        or SQLite commit. When ``pack_backend`` is configured, new blobs are sealed
        into immutable ``<= pack_target_bytes`` ``.phpack`` files outside
        ``SessionStore._async_lock`` (skipping pack writes when all hashes already
        exist) and committed atomically inside Phase 2.
        """
        eff_wire = (
            self._max_batch_wire_bytes
            if max_wire_bytes is None
            else _validate_int_bound(max_wire_bytes, name="max_wire_bytes", minimum=8)
        )
        eff_raw = (
            self._max_batch_raw_bytes
            if max_raw_bytes is None
            else _validate_int_bound(max_raw_bytes, name="max_batch_raw_bytes", minimum=1)
        )
        eff_frames = (
            self._max_batch_frames
            if max_frames is None
            else _validate_int_bound(max_frames, name="max_frames", minimum=1)
        )
        eff_acquire_timeout = _validate_optional_positive_timeout(
            acquire_timeout_seconds, name="acquire_timeout_seconds"
        )
        eff_max_duration = _validate_optional_positive_timeout(
            max_duration_seconds, name="max_duration_seconds"
        )

        acquired_sem = False
        if not bypass_semaphore:
            if eff_acquire_timeout is not None:
                try:
                    await asyncio.wait_for(
                        self._blob_batch_semaphore.acquire(),
                        timeout=eff_acquire_timeout,
                    )
                except TimeoutError as exc:
                    raise StorageBusyError(
                        "Too many concurrent blob batch uploads in progress; please retry."
                    ) from exc
            else:
                await self._blob_batch_semaphore.acquire()
            acquired_sem = True

        try:
            started_at = time.monotonic()
            await self.open()
            reader = _AsyncByteReader(
                chunks,
                max_wire_bytes=eff_wire,
                chunk_timeout_seconds=self._blob_batch_chunk_timeout_seconds,
                max_duration_seconds=eff_max_duration,
                lease_check=lease_check,
                started_at=started_at,
            )
            staged: dict[str, _StagedBlob] = {}
            staged_tmp_paths: list[Path] = []
            uncommitted_pack_ids: list[str] = []
            unused_packs_to_delete: list[str] = []
            reserved_ref: list[int] = [0]
            ordered_hashes: list[str] = []
            dup_in_batch = 0
            total_raw_bytes = 0
            total_payload_wire_bytes = 0
            frame_count = 0
            use_packs = self._pack_backend is not None

            def _release_reservation() -> None:
                with self._inflight_lock:
                    amt = reserved_ref[0]
                    if amt > 0:
                        self._inflight_orphan_bytes = max(0, self._inflight_orphan_bytes - amt)
                        reserved_ref[0] = 0

            # Hoist orphan SUM query once per batch instead of repeating on every frame.
            def _fetch_initial_orphan_bytes() -> tuple[int, int]:
                with self._write_lock:
                    conn = self._ensure_open_locked()
                    return self._query_orphan_bytes_locked(conn, time.time())

            base_total_orphan, base_stale_orphan = await anyio.to_thread.run_sync(
                _fetch_initial_orphan_bytes
            )

            try:
                header = await reader.read_exact(
                    _BATCH_HEADER_STRUCT.size, allow_eof_at_start=False
                )
                if header is None:
                    raise BlobFormatError("Truncated PHB1 batch header.")
                try:
                    unpack_batch_header(header)
                except Phb1FormatError as exc:
                    raise BlobFormatError(str(exc)) from exc

                while True:
                    reader.check_deadline()
                    if frame_count > 0:
                        await reader.maybe_check_lease()
                    frame_hdr = await reader.read_exact(
                        _FRAME_HEADER_STRUCT.size, allow_eof_at_start=True
                    )
                    if frame_hdr is None:
                        break

                    frame_count += 1
                    if frame_count > eff_frames:
                        raise BlobFormatError(
                            f"PHB1 batch exceeds maximum frame count ({eff_frames})."
                        )

                    try:
                        flags, digest_hex, wire_len = unpack_frame_header(frame_hdr)
                    except Phb1FormatError as exc:
                        raise BlobFormatError(str(exc)) from exc

                    if wire_len > self._max_blob_bytes:
                        raise BlobTooLargeError(
                            f"PHB1 frame wire size ({wire_len}) exceeds maximum "
                            f"({self._max_blob_bytes} bytes)."
                        )
                    expected_hex, target_path = self._resolve_blob_path(digest_hex)
                    wire_payload = await reader.read_exact(wire_len, allow_eof_at_start=False)
                    if wire_payload is None:
                        raise BlobFormatError("Truncated PHB1 frame payload.")
                    reader.check_deadline()

                    remaining_raw = eff_raw - total_raw_bytes
                    already_staged = expected_hex in staged
                    prior_wire = total_payload_wire_bytes
                    prior_raw = total_raw_bytes

                    def _decode_verify_and_stage(
                        _flags: int = flags,
                        _wire: bytes = wire_payload,
                        _expected: str = expected_hex,
                        _target: Path = target_path,
                        _remaining: int = remaining_raw,
                        _already_staged: bool = already_staged,
                        _prior_wire: int = prior_wire,
                        _prior_raw: int = prior_raw,
                    ) -> tuple[int, Path | None, bytes | None]:
                        if _flags == BLOB_FLAG_RAW:
                            if len(_wire) > _remaining:
                                raise BlobTooLargeError(
                                    "PHB1 batch exceeds maximum decompressed raw size."
                                )
                            raw_bytes = _wire
                        else:
                            raw_bytes = _decompress_zstd_single_frame(
                                _wire,
                                max_blob_bytes=self._max_blob_bytes,
                                remaining_batch_raw=_remaining,
                            )

                        try:
                            check_aggregate_batch_ratio(
                                _prior_wire + len(_wire),
                                _prior_raw + len(raw_bytes),
                                ratio_floor_bytes=ZSTD_RATIO_FLOOR_BYTES,
                                max_ratio=ZSTD_MAX_EXPANSION_RATIO,
                            )
                        except Phb1FormatError as exc:
                            raise BlobFormatError(str(exc)) from exc

                        # Verify BLAKE3 BEFORE reserving/writing or calling os.fsync().
                        actual_hex = blake3_bytes(raw_bytes)
                        if not verify_blake3(actual_hex, _expected):
                            raise BlobHashMismatchError(
                                f"BLAKE3 mismatch for blob {_expected}: got {actual_hex}."
                            )

                        raw_size = len(raw_bytes)
                        if _already_staged or _expected == EMPTY_BLAKE3:
                            return raw_size, None, None

                        if use_packs:
                            try:
                                with self._inflight_lock:
                                    self._check_orphan_quota(
                                        base_total_orphan + self._inflight_orphan_bytes,
                                        base_stale_orphan,
                                        raw_size,
                                    )
                                    self._inflight_orphan_bytes += raw_size
                                    reserved_ref[0] += raw_size
                            except BlobQuotaExceededError:
                                with self._write_lock:
                                    conn = self._ensure_open_locked()
                                    if conn.execute(
                                        "SELECT 1 FROM blobs WHERE hash = ?",
                                        (_expected,),
                                    ).fetchone():
                                        return raw_size, None, None
                                raise
                            return raw_size, None, raw_bytes

                        if _target.is_symlink():
                            raise InvalidBlobHashError(
                                f"Refusing symlinked blob shard for {_expected}."
                            )
                        if _target.is_file():
                            return raw_size, None, None

                        with self._inflight_lock:
                            self._check_orphan_quota(
                                base_total_orphan + self._inflight_orphan_bytes,
                                base_stale_orphan,
                                raw_size,
                            )
                            self._inflight_orphan_bytes += raw_size
                            reserved_ref[0] += raw_size

                        try:
                            tmp_path = _write_verified_temp_blob(_target, raw_bytes)
                        except BaseException:
                            with self._inflight_lock:
                                self._inflight_orphan_bytes = max(
                                    0, self._inflight_orphan_bytes - raw_size
                                )
                                reserved_ref[0] = max(0, reserved_ref[0] - raw_size)
                            raise
                        staged_tmp_paths.append(tmp_path)
                        return raw_size, tmp_path, None

                    raw_len, tmp_path, raw_buf = await anyio.to_thread.run_sync(
                        _decode_verify_and_stage
                    )
                    total_payload_wire_bytes += wire_len
                    total_raw_bytes += raw_len
                    if already_staged:
                        dup_in_batch += 1
                        continue
                    staged[expected_hex] = _StagedBlob(
                        blob_hash=expected_hex,
                        target_path=target_path,
                        size_bytes=raw_len,
                        tmp_path=tmp_path,
                        raw_bytes=raw_buf,
                    )
                    ordered_hashes.append(expected_hex)

                if not ordered_hashes:
                    return BlobBatchUploadResponse(
                        stored=0,
                        deduplicated=dup_in_batch,
                        stored_bytes=0,
                        wire_bytes=reader.wire_bytes_read,
                        hashes=[],
                    )

                # Phase 1 (packed mode): build & persist immutable .phpack file(s) strictly
                # outside SessionStore._async_lock and SnapshotStore._write_lock.
                written_packs: list[tuple[str, int, tuple[PackEntryMeta, ...]]] = []
                pack_backend_ref = self._pack_backend
                if pack_backend_ref is not None:
                    pack_backend = pack_backend_ref

                    def _write_new_packs() -> list[tuple[str, int, tuple[PackEntryMeta, ...]]]:
                        with self._write_lock:
                            conn = self._ensure_open_locked()
                            existing_pre = self._query_existing_blobs_locked(conn, ordered_hashes)

                        to_pack: list[tuple[str, bytes]] = []
                        for digest in ordered_hashes:
                            entry = staged[digest]
                            if digest == EMPTY_BLAKE3 or digest in existing_pre:
                                entry.raw_bytes = None
                                continue
                            if entry.raw_bytes is not None:
                                to_pack.append((digest, entry.raw_bytes))

                        if not to_pack:
                            return []

                        built: list[tuple[str, int, tuple[PackEntryMeta, ...]]] = []
                        partition: list[tuple[str, bytes, bool]] = []
                        partition_bytes = 0

                        def _flush_partition() -> None:
                            nonlocal partition, partition_bytes
                            if not partition:
                                return
                            pack_id = secrets.token_hex(16)
                            try:
                                pack_bytes, entries = build_pack_bytes(partition)
                                pack_backend.put_pack(pack_id, pack_bytes)
                            except PackFormatError as exc:
                                raise BlobFormatError(str(exc)) from exc
                            except PackBackendError as exc:
                                raise SnapshotStoreError(str(exc)) from exc
                            uncommitted_pack_ids.append(pack_id)
                            built.append((pack_id, len(pack_bytes), entries))
                            for h_packed, _, _ in partition:
                                staged[h_packed].raw_bytes = None
                            partition = []
                            partition_bytes = 0

                        for digest, raw_data in to_pack:
                            item_len = len(raw_data)
                            if partition and partition_bytes + item_len > self._pack_target_bytes:
                                _flush_partition()
                            partition.append((digest, raw_data, True))
                            partition_bytes += item_len
                        _flush_partition()
                        return built

                    written_packs = await anyio.to_thread.run_sync(_write_new_packs)

                def _commit_staged() -> BlobBatchUploadResponse:
                    now_ts = time.time()
                    moved_targets: list[Path] = []
                    with self._write_lock:
                        conn = self._ensure_open_locked()
                        conn.execute("BEGIN IMMEDIATE")
                        try:
                            existing = self._query_existing_blobs_locked(conn, ordered_hashes)
                            current_orphan, current_stale = self._query_orphan_bytes_locked(
                                conn, now_ts
                            )
                            new_orphan_bytes = sum(
                                staged[h].size_bytes
                                for h in ordered_hashes
                                if h != EMPTY_BLAKE3 and h not in existing
                            )
                            self._check_orphan_quota(
                                current_orphan, current_stale, new_orphan_bytes
                            )

                            def _maybe_refresh_orphan_once(target_digest: str) -> None:
                                _, existing_ref_count = existing[target_digest]
                                if (
                                    existing_ref_count == 0
                                    and current_orphan <= self._max_orphan_blob_bytes
                                    and current_stale < self._max_orphan_blob_bytes
                                ):
                                    cur = conn.execute(
                                        "INSERT OR IGNORE INTO orphan_refreshes (hash) VALUES (?)",
                                        (target_digest,),
                                    )
                                    if cur.rowcount == 1:
                                        conn.execute(
                                            "UPDATE blobs SET created_at = ? "
                                            "WHERE hash = ? AND ref_count = 0",
                                            (now_ts, target_digest),
                                        )

                            stored_count = 0
                            dedup_count = dup_in_batch
                            stored_bytes = 0

                            if use_packs:
                                packed_lookup: dict[str, tuple[str, PackEntryMeta]] = {}
                                for pack_id, _pack_total_bytes, entries in written_packs:
                                    for meta in entries:
                                        packed_lookup[meta.blob_hash] = (pack_id, meta)

                                pack_used_entries: dict[str, list[PackEntryMeta]] = {}
                                for digest in ordered_hashes:
                                    if digest == EMPTY_BLAKE3:
                                        conn.execute(
                                            "UPDATE blobs SET created_at = ? WHERE hash = ?",
                                            (now_ts, EMPTY_BLAKE3),
                                        )
                                        dedup_count += 1
                                        continue
                                    if digest in existing:
                                        _maybe_refresh_orphan_once(digest)
                                        dedup_count += 1
                                        continue
                                    located = packed_lookup.get(digest)
                                    if located is None:
                                        raise SnapshotStoreError(
                                            f"Blob {digest} disappeared during concurrent GC; "
                                            "retry upload."
                                        )
                                    pid, meta = located
                                    pack_used_entries.setdefault(pid, []).append(meta)

                                for pack_id, pack_total_bytes, entries in written_packs:
                                    used = pack_used_entries.get(pack_id)
                                    if not used:
                                        unused_packs_to_delete.append(pack_id)
                                        continue
                                    used_set = {m.blob_hash for m in used}
                                    live_bytes = _compute_initial_pack_live_bytes(
                                        pack_total_bytes, entries, used_set
                                    )
                                    conn.execute(
                                        "INSERT INTO packs "
                                        "(pack_id, total_bytes, live_bytes, blob_count, "
                                        "created_at, sealed, obsolete_at) "
                                        "VALUES (?, ?, ?, ?, ?, 1, NULL)",
                                        (
                                            pack_id,
                                            pack_total_bytes,
                                            live_bytes,
                                            len(used),
                                            now_ts,
                                        ),
                                    )
                                    for meta in used:
                                        conn.execute(
                                            "INSERT INTO blobs "
                                            "(hash, size_bytes, ref_count, created_at, "
                                            "codec, raw_size, pack_id, pack_offset, "
                                            "pack_wire_len, pack_flags) "
                                            "VALUES (?, ?, 0, ?, 0, 0, ?, ?, ?, ?)",
                                            (
                                                meta.blob_hash,
                                                meta.raw_len,
                                                now_ts,
                                                pack_id,
                                                meta.data_offset,
                                                meta.wire_len,
                                                meta.flags,
                                            ),
                                        )
                                        stored_count += 1
                                        stored_bytes += meta.raw_len
                            else:
                                for digest in ordered_hashes:
                                    entry = staged[digest]
                                    if digest == EMPTY_BLAKE3:
                                        conn.execute(
                                            "UPDATE blobs SET created_at = ? WHERE hash = ?",
                                            (now_ts, EMPTY_BLAKE3),
                                        )
                                        dedup_count += 1
                                        continue

                                    # Re-validate containment & non-symlink before commit.
                                    _, final_target = self._resolve_blob_path(digest)
                                    already_on_disk = final_target.is_file()
                                    if not already_on_disk:
                                        if entry.tmp_path is None:
                                            raise SnapshotStoreError(
                                                f"Blob {digest} disappeared during concurrent GC; "
                                                "retry upload."
                                            )
                                        final_target.parent.mkdir(parents=True, exist_ok=True)
                                        os.replace(entry.tmp_path, final_target)
                                        entry.tmp_path = None
                                        moved_targets.append(final_target)

                                    if digest in existing:
                                        _maybe_refresh_orphan_once(digest)
                                        dedup_count += 1
                                    else:
                                        conn.execute(
                                            "INSERT INTO blobs (hash, size_bytes, ref_count, "
                                            "created_at) VALUES (?, ?, 0, ?) "
                                            "ON CONFLICT(hash) DO NOTHING",
                                            (digest, entry.size_bytes, now_ts),
                                        )
                                        stored_count += 1
                                        stored_bytes += entry.size_bytes

                            conn.execute("COMMIT")
                            uncommitted_pack_ids.clear()
                            _release_reservation()
                            self._maybe_checkpoint_locked(conn)
                        except BaseException:
                            with contextlib.suppress(sqlite3.Error):
                                conn.execute("ROLLBACK")
                            for created_target in reversed(moved_targets):
                                unlink_quietly(created_target)
                            raise

                    return BlobBatchUploadResponse(
                        stored=stored_count,
                        deduplicated=dedup_count,
                        stored_bytes=stored_bytes,
                        wire_bytes=reader.wire_bytes_read,
                        hashes=ordered_hashes,
                    )

                result: BlobBatchUploadResponse
                if commit_guard is not None:
                    raw_result = await commit_guard(_commit_staged)
                    if not isinstance(raw_result, BlobBatchUploadResponse):
                        raise SnapshotStoreError("commit_guard returned unexpected batch result.")
                    result = raw_result
                else:
                    result = await anyio.to_thread.run_sync(_commit_staged)

                return result
            finally:
                with anyio.CancelScope(shield=True):
                    _release_reservation()
                    moved_none = {
                        entry.tmp_path for entry in staged.values() if entry.tmp_path is not None
                    }
                    leftover_set = set(staged_tmp_paths)
                    leftover_set.update(moved_none)
                    if leftover_set:
                        leftover = list(leftover_set)

                        def _cleanup_leftovers(paths: list[Path] = leftover) -> None:
                            for path in paths:
                                unlink_quietly(path)

                        await anyio.to_thread.run_sync(_cleanup_leftovers)
                    packs_to_drop = list(
                        dict.fromkeys([*uncommitted_pack_ids, *unused_packs_to_delete])
                    )
                    if packs_to_drop and self._pack_backend is not None:
                        pb_cleanup = self._pack_backend

                        def _cleanup_packs(pids: list[str] = packs_to_drop) -> None:
                            for pid in pids:
                                with contextlib.suppress(Exception):
                                    pb_cleanup.delete_pack(pid)

                        await anyio.to_thread.run_sync(_cleanup_packs)
        finally:
            if acquired_sem:
                self._blob_batch_semaphore.release()

    def _get_blob_location_locked(
        self,
        conn: sqlite3.Connection,
        blob_hash: str,
    ) -> BlobLocation:
        try:
            validated = validate_blake3_hex(blob_hash, name="blob_hash")
        except ValueError as exc:
            raise InvalidBlobHashError(str(exc)) from exc
        row = conn.execute(
            "SELECT hash, size_bytes, codec, raw_size, "
            "pack_id, pack_offset, pack_wire_len, pack_flags "
            "FROM blobs WHERE hash = ?",
            (validated,),
        ).fetchone()
        if row is None:
            raise BlobNotFoundError(f"Blob not found: {validated}.")
        return BlobLocation(
            blob_hash=str(row["hash"]),
            size_bytes=int(row["size_bytes"]),
            codec=int(row["codec"]),
            raw_size=int(row["raw_size"]),
            pack_id=str(row["pack_id"]) if row["pack_id"] is not None else None,
            pack_offset=int(row["pack_offset"]) if row["pack_offset"] is not None else None,
            pack_wire_len=(
                int(row["pack_wire_len"]) if row["pack_wire_len"] is not None else None
            ),
            pack_flags=int(row["pack_flags"]) if row["pack_flags"] is not None else None,
        )

    async def get_blob_location(self, blob_hash: str) -> BlobLocation:
        """Return full storage location metadata for a loose or packed CAS blob."""
        try:
            validated = validate_blake3_hex(blob_hash, name="blob_hash")
        except ValueError as exc:
            raise InvalidBlobHashError(str(exc)) from exc

        def _lookup() -> BlobLocation:
            with self._write_lock:
                conn = self._ensure_open_locked()
                return self._get_blob_location_locked(conn, validated)

        return await anyio.to_thread.run_sync(_lookup)

    async def get_blob_info(self, blob_hash: str) -> tuple[int, bool]:
        """Return ``(size_bytes, is_packed)`` for a loose or packed CAS blob."""
        loc = await self.get_blob_location(blob_hash)
        return loc.size_bytes, loc.is_packed

    def _read_packed_blob_sync(self, loc: BlobLocation) -> bytes:
        if loc.pack_id is None or loc.pack_offset is None or loc.pack_wire_len is None:
            raise SnapshotStoreError(f"Corrupted packed blob metadata for {loc.blob_hash}.")
        if loc.pack_flags is None:
            raise SnapshotStoreError(f"Missing pack_flags metadata for {loc.blob_hash}.")
        if loc.size_bytes > self._max_blob_bytes:
            raise BlobTooLargeError(f"Blob {loc.blob_hash} exceeds maximum allowed size.")
        if self._pack_backend is None:
            raise SnapshotStoreError(
                f"Blob {loc.blob_hash} resides in pack '{loc.pack_id}', "
                "but no pack_backend is configured."
            )
        try:
            wire = self._pack_backend.read_range(loc.pack_id, loc.pack_offset, loc.pack_wire_len)
        except PackNotFoundError as exc:
            raise BlobNotFoundError(
                f"Pack '{loc.pack_id}' missing for blob {loc.blob_hash}."
            ) from exc
        except PackFormatError as exc:
            raise BlobFormatError(str(exc)) from exc
        except PackBackendError as exc:
            raise SnapshotStoreError(str(exc)) from exc

        try:
            return decode_pack_slice(
                wire,
                flags=loc.pack_flags,
                expected_raw_len=loc.size_bytes,
                expected_hash=loc.blob_hash,
            )
        except PackFormatError as exc:
            if "BLAKE3 mismatch" in str(exc):
                raise BlobHashMismatchError(str(exc)) from exc
            raise BlobFormatError(str(exc)) from exc

    def _lookup_packed_blob_location(
        self,
        validated: str,
        *,
        conn: sqlite3.Connection | None = None,
    ) -> tuple[bool, BlobLocation | None]:
        """Look up ``validated`` in ``blobs`` returning ``(row_found, packed_loc_or_none)``."""
        if conn is not None:
            row = conn.execute(
                "SELECT hash, size_bytes, codec, raw_size, "
                "pack_id, pack_offset, pack_wire_len, pack_flags "
                "FROM blobs WHERE hash = ?",
                (validated,),
            ).fetchone()
        else:
            with self._write_lock:
                open_conn = self._ensure_open_locked()
                row = open_conn.execute(
                    "SELECT hash, size_bytes, codec, raw_size, "
                    "pack_id, pack_offset, pack_wire_len, pack_flags "
                    "FROM blobs WHERE hash = ?",
                    (validated,),
                ).fetchone()
        if row is None:
            return False, None
        if row["pack_id"] is None:
            return True, None
        return True, BlobLocation(
            blob_hash=str(row["hash"]),
            size_bytes=int(row["size_bytes"]),
            codec=int(row["codec"]),
            raw_size=int(row["raw_size"]),
            pack_id=str(row["pack_id"]),
            pack_offset=(
                int(row["pack_offset"]) if row["pack_offset"] is not None else None
            ),
            pack_wire_len=(
                int(row["pack_wire_len"]) if row["pack_wire_len"] is not None else None
            ),
            pack_flags=int(row["pack_flags"]) if row["pack_flags"] is not None else None,
        )

    def _read_blob_bytes_sync(
        self,
        blob_hash: str,
        *,
        conn: sqlite3.Connection | None = None,
    ) -> bytes:
        """Read and verify a loose or packed blob (called in worker thread).

        Retries up to 2 times when ``PackNotFoundError`` occurs because concurrent
        ``LocalPackBackend`` compaction relocated the blob to a new pack and unlinked
        the superseded pack between SQLite lookup and ``read_range()``. When ``conn``
        is supplied, the caller already holds ``_write_lock``.
        """
        validated, target = self._resolve_blob_path(blob_hash)
        if validated == EMPTY_BLAKE3:
            return b""

        max_relocation_retries = 0 if conn is not None else 2
        prev_failed_pack_id: str | None = None
        for attempt in range(max_relocation_retries + 1):
            row_found, packed_loc = self._lookup_packed_blob_location(validated, conn=conn)

            if prev_failed_pack_id is not None and (
                not row_found
                or (packed_loc is not None and packed_loc.pack_id == prev_failed_pack_id)
            ):
                raise BlobNotFoundError(
                    f"Pack '{prev_failed_pack_id}' missing for blob {validated}."
                )

            if packed_loc is not None:
                try:
                    return self._read_packed_blob_sync(packed_loc)
                except BlobNotFoundError as exc:
                    if (
                        isinstance(exc.__cause__, PackNotFoundError)
                        and attempt < max_relocation_retries
                    ):
                        prev_failed_pack_id = packed_loc.pack_id
                        continue
                    raise

            break

        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(target, flags)
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.EMLINK):
                raise InvalidBlobHashError(f"Symlinked blob shard rejected: {validated}.") from exc
            raise BlobNotFoundError(f"Blob not found: {validated}.") from exc
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise BlobNotFoundError(f"Blob is not a regular file: {validated}.")
            if st.st_size > self._max_blob_bytes:
                raise BlobTooLargeError(f"Blob {validated} exceeds maximum allowed size.")
            with os.fdopen(fd, "rb") as handle:
                fd = -1
                return handle.read()
        finally:
            if fd >= 0:
                with contextlib.suppress(OSError):
                    os.close(fd)

    async def read_blob_bytes(self, blob_hash: str) -> bytes:
        """Read the raw bytes of a loose or packed CAS blob off the event loop."""
        try:
            validated = validate_blake3_hex(blob_hash, name="blob_hash")
        except ValueError as exc:
            raise InvalidBlobHashError(str(exc)) from exc
        return await anyio.to_thread.run_sync(self._read_blob_bytes_sync, validated)

    async def presign_blob_ranges(
        self,
        hashes: Sequence[str],
        *,
        expires_seconds: int | None = None,
    ) -> BlobPresignResponse:
        """Return grouped presigned ``Range`` descriptors for packed blobs and fallbacks."""
        if len(hashes) > MAX_BLOBS_FETCH_REQUEST:
            raise BlobFormatError(
                f"presign_blob_ranges accepts at most {MAX_BLOBS_FETCH_REQUEST} hashes."
            )
        ttl = (
            self._presign_ttl_seconds
            if expires_seconds is None
            else min(_validate_int_bound(expires_seconds, name="expires_seconds", minimum=1), 3600)
        )
        ordered: list[str] = []
        seen: set[str] = set()
        for raw in hashes:
            try:
                validated = validate_blake3_hex(raw, name="hash")
            except ValueError as exc:
                raise InvalidBlobHashError(str(exc)) from exc
            if validated not in seen:
                seen.add(validated)
                ordered.append(validated)

        if not ordered:
            return BlobPresignResponse(
                packs=[],
                fallback_hashes=[],
                missing_hashes=[],
                expires_in=0,
            )

        def _presign() -> BlobPresignResponse:
            fallback: list[str] = []
            missing: list[str] = []
            pack_groups: dict[str, list[PresignedPackRange]] = {}

            with self._write_lock:
                conn = self._ensure_open_locked()
                for digest in ordered:
                    row = conn.execute(
                        "SELECT size_bytes, pack_id, pack_offset, pack_wire_len, pack_flags "
                        "FROM blobs WHERE hash = ?",
                        (digest,),
                    ).fetchone()
                    if row is None:
                        missing.append(digest)
                        continue
                    pack_id = row["pack_id"]
                    if (
                        digest == EMPTY_BLAKE3
                        or pack_id is None
                        or self._pack_backend is None
                        or row["pack_offset"] is None
                        or row["pack_wire_len"] is None
                        or row["pack_flags"] is None
                    ):
                        fallback.append(digest)
                        continue
                    pack_groups.setdefault(str(pack_id), []).append(
                        PresignedPackRange(
                            blob_hash=digest,
                            offset=int(row["pack_offset"]),
                            wire_len=int(row["pack_wire_len"]),
                            raw_len=int(row["size_bytes"]),
                            flags=int(row["pack_flags"]),
                        )
                    )

            packs: list[PresignedPackEntry] = []
            if pack_groups and self._pack_backend is not None:
                for pack_id, ranges in pack_groups.items():
                    ranges.sort(key=lambda item: item.offset)
                    url = self._pack_backend.presign_get_url(pack_id, expires_seconds=ttl)
                    if url is None:
                        fallback.extend(r.blob_hash for r in ranges)
                    else:
                        packs.append(PresignedPackEntry(pack_id=pack_id, url=url, ranges=ranges))

            return BlobPresignResponse(
                packs=packs,
                fallback_hashes=fallback,
                missing_hashes=missing,
                expires_in=ttl if packs else 0,
            )

        return await anyio.to_thread.run_sync(_presign)

    def read_blob_bytes_bounded_sync(self, blob_hash: str, *, max_bytes: int) -> bytes:
        """Read a loose or packed CAS blob via ``O_NOFOLLOW`` capped at ``max_bytes``."""
        if max_bytes < 0:
            raise ValueError("max_bytes must be non-negative.")
        validated, target = self._resolve_blob_path(blob_hash)
        if validated == EMPTY_BLAKE3:
            return b""
        cap = min(self._max_blob_bytes, max_bytes)
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(target, flags)
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.EMLINK):
                raise InvalidBlobHashError(f"Symlinked blob shard rejected: {validated}.") from exc
            if exc.errno == errno.ENOENT and (self._conn is not None or self._db_path.exists()):
                max_relocation_retries = 2
                prev_failed_pack_id: str | None = None
                for attempt in range(max_relocation_retries + 1):
                    row_found, packed_loc = self._lookup_packed_blob_location(validated)
                    if prev_failed_pack_id is not None and (
                        not row_found
                        or (packed_loc is not None and packed_loc.pack_id == prev_failed_pack_id)
                    ):
                        raise BlobNotFoundError(
                            f"Pack '{prev_failed_pack_id}' missing for blob {validated}."
                        ) from exc
                    if packed_loc is None:
                        break
                    if packed_loc.size_bytes > cap:
                        raise BlobTooLargeError(
                            f"Blob {validated} ({packed_loc.size_bytes} bytes) exceeds "
                            f"audit read cap ({cap} bytes)."
                        ) from exc
                    try:
                        data = self._read_packed_blob_sync(packed_loc)
                    except BlobNotFoundError as pack_exc:
                        if (
                            isinstance(pack_exc.__cause__, PackNotFoundError)
                            and attempt < max_relocation_retries
                        ):
                            prev_failed_pack_id = packed_loc.pack_id
                            continue
                        raise
                    if len(data) > cap:
                        raise BlobTooLargeError(
                            f"Blob {validated} exceeds audit read cap ({cap} bytes)."
                        ) from exc
                    return data
            raise BlobNotFoundError(f"Blob not found: {validated}.") from exc
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise BlobNotFoundError(f"Blob is not a regular file: {validated}.")
            if st.st_size > cap:
                raise BlobTooLargeError(
                    f"Blob {validated} ({st.st_size} bytes) exceeds audit read cap ({cap} bytes)."
                )
            with os.fdopen(fd, "rb") as handle:
                fd = -1
                data = handle.read(cap + 1)
                if len(data) > cap:
                    raise BlobTooLargeError(
                        f"Blob {validated} exceeds audit read cap ({cap} bytes)."
                    )
                return data
        finally:
            if fd >= 0:
                with contextlib.suppress(OSError):
                    os.close(fd)

    def read_blob_slice_sync(self, blob_hash: str, *, offset: int, length: int) -> bytes:
        """Read a bounded byte slice ``[offset, offset + length)`` from a loose or packed blob."""
        if offset < 0 or length < 0:
            raise ValueError("offset and length must be non-negative.")
        if length == 0:
            return b""
        validated, target = self._resolve_blob_path(blob_hash)
        if validated == EMPTY_BLAKE3:
            raise BlobFormatError("Slice read extends past empty blob.")
        if length > self._max_blob_bytes:
            raise BlobTooLargeError(f"Slice length ({length}) exceeds maximum blob size.")
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(target, flags)
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.EMLINK):
                raise InvalidBlobHashError(f"Symlinked blob shard rejected: {validated}.") from exc
            if exc.errno == errno.ENOENT and (self._conn is not None or self._db_path.exists()):
                max_relocation_retries = 2
                prev_failed_pack_id: str | None = None
                for attempt in range(max_relocation_retries + 1):
                    row_found, packed_loc = self._lookup_packed_blob_location(validated)
                    if prev_failed_pack_id is not None and (
                        not row_found
                        or (packed_loc is not None and packed_loc.pack_id == prev_failed_pack_id)
                    ):
                        raise BlobNotFoundError(
                            f"Pack '{prev_failed_pack_id}' missing for blob {validated}."
                        ) from exc
                    if packed_loc is None:
                        break
                    if packed_loc.size_bytes > self._max_blob_bytes:
                        raise BlobTooLargeError(
                            f"Blob {validated} exceeds maximum allowed size."
                        ) from exc
                    if offset + length > packed_loc.size_bytes:
                        raise BlobFormatError(
                            f"Slice [{offset}:{offset + length}] extends past blob size "
                            f"({packed_loc.size_bytes})."
                        ) from exc
                    try:
                        if (
                            self._pack_backend is not None
                            and packed_loc.pack_id is not None
                            and packed_loc.pack_offset is not None
                            and packed_loc.pack_flags == BLOB_FLAG_RAW
                            and packed_loc.pack_wire_len == packed_loc.size_bytes
                        ):
                            try:
                                slice_data = self._pack_backend.read_range(
                                    packed_loc.pack_id,
                                    packed_loc.pack_offset + offset,
                                    length,
                                )
                            except PackNotFoundError as pack_nf:
                                raise BlobNotFoundError(
                                    f"Pack '{packed_loc.pack_id}' missing for blob {validated}."
                                ) from pack_nf
                            except PackFormatError as pack_fmt:
                                raise BlobFormatError(str(pack_fmt)) from pack_fmt
                            except PackBackendError as pack_err:
                                raise SnapshotStoreError(str(pack_err)) from pack_err
                            if len(slice_data) != length:
                                raise BlobFormatError(
                                    f"Short read on blob {validated}: "
                                    f"expected {length}, got {len(slice_data)}."
                                ) from exc
                            return slice_data
                        full_data = self._read_packed_blob_sync(packed_loc)
                        return full_data[offset : offset + length]
                    except BlobNotFoundError as pack_exc:
                        if (
                            isinstance(pack_exc.__cause__, PackNotFoundError)
                            and attempt < max_relocation_retries
                        ):
                            prev_failed_pack_id = packed_loc.pack_id
                            continue
                        raise
            raise BlobNotFoundError(f"Blob not found: {validated}.") from exc
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise BlobNotFoundError(f"Blob is not a regular file: {validated}.")
            if st.st_size > self._max_blob_bytes:
                raise BlobTooLargeError(f"Blob {validated} exceeds maximum allowed size.")
            if offset + length > st.st_size:
                raise BlobFormatError(
                    f"Slice [{offset}:{offset + length}] extends past blob size ({st.st_size})."
                )
            with os.fdopen(fd, "rb") as handle:
                fd = -1
                handle.seek(offset)
                data = handle.read(length)
                if len(data) != length:
                    raise BlobFormatError(
                        f"Short read on blob {validated}: expected {length}, got {len(data)}."
                    )
                return data
        finally:
            if fd >= 0:
                with contextlib.suppress(OSError):
                    os.close(fd)

    async def get_blob_path(self, blob_hash: str) -> Path:
        """Validate ``blob_hash`` and return the resolved path to its immutable shard file."""

        def _get() -> Path:
            with self._write_lock:
                self._ensure_open_locked()
            validated, target = self._resolve_blob_path(blob_hash)
            if target.is_symlink():
                raise InvalidBlobHashError(f"Symlinked blob shard rejected: {validated}.")
            if not target.is_file():
                raise BlobNotFoundError(f"Blob not found: {validated}.")
            return target

        return await anyio.to_thread.run_sync(_get)

    async def open_blob_handle(self, blob_hash: str) -> tuple[int, int]:
        """Open a blob shard with ``O_NOFOLLOW`` off the event loop; return ``(fd, size)``."""

        def _open_fd() -> tuple[int, int]:
            with self._write_lock:
                self._ensure_open_locked()
            validated, target = self._resolve_blob_path(blob_hash)
            flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
            try:
                fd = os.open(target, flags)
            except OSError as exc:
                if exc.errno in (errno.ELOOP, errno.EMLINK):
                    raise InvalidBlobHashError(
                        f"Symlinked blob shard rejected: {validated}."
                    ) from exc
                raise BlobNotFoundError(f"Blob not found: {validated}.") from exc
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode):
                    raise BlobNotFoundError(f"Blob not found: {validated}.")
                return fd, st.st_size
            except BaseException:
                with contextlib.suppress(OSError):
                    os.close(fd)
                raise

        return await anyio.to_thread.run_sync(_open_fd)

    async def iter_blobs_batch(
        self,
        hashes: Sequence[str],
        *,
        zstd_hashes: Iterable[str] = (),
        max_response_bytes: int | None = None,
        zstd_level: int = DEFAULT_ZSTD_LEVEL,
    ) -> AsyncIterator[bytes]:
        """Stream requested blobs as a ``PHB1`` binary batch (``<= 4,096`` frames).

        Pre-checks blob presence, per-blob size, and wire bounds **before** yielding
        the 8-byte ``PHB1`` header so callers receive a clean ``BlobNotFoundError``
        or ``BlobTooLargeError`` prior to byte 0. Automatically falls back to
        ``BLOB_FLAG_RAW`` via :func:`peerhost.shared.phb1.compress_blob_if_smaller`
        when zstd does not strictly shrink a blob or would exceed ``max_blob_bytes``.
        """
        if len(hashes) > MAX_BLOBS_FETCH_REQUEST:
            raise BlobFormatError(
                f"iter_blobs_batch accepts at most {MAX_BLOBS_FETCH_REQUEST} hashes."
            )
        eff_cap = (
            self._max_batch_wire_bytes
            if max_response_bytes is None
            else _validate_int_bound(max_response_bytes, name="max_response_bytes", minimum=8)
        )

        ordered: list[str] = []
        seen: set[str] = set()
        for raw in hashes:
            try:
                validated = validate_blake3_hex(raw, name="hash")
            except ValueError as exc:
                raise InvalidBlobHashError(str(exc)) from exc
            if validated not in seen:
                seen.add(validated)
                ordered.append(validated)

        zstd_set: set[str] = set()
        for raw in zstd_hashes:
            try:
                zstd_set.add(validate_blake3_hex(raw, name="zstd_hash"))
            except ValueError as exc:
                raise InvalidBlobHashError(str(exc)) from exc

        header = pack_batch_header()
        if len(header) > eff_cap:
            raise BlobTooLargeError("PHB1 fetch response exceeds max_response_bytes.")

        # Pre-verify presence and size bounds before emitting byte 0.
        def _verify_present_and_bounds() -> int:
            with self._write_lock:
                conn = self._ensure_open_locked()
                existing = self._query_existing_blobs_locked(conn, ordered)
                missing = [h for h in ordered if h not in existing]
                if missing:
                    raise BlobNotFoundError(f"Blob not found: {missing[0]}.")
                max_wire = len(header)
                for h in ordered:
                    sz = existing[h][0]
                    if sz > self._max_blob_bytes:
                        raise BlobTooLargeError(f"Blob {h} exceeds maximum allowed size.")
                    max_wire += _FRAME_HEADER_STRUCT.size + sz
                return max_wire

        max_wire = await anyio.to_thread.run_sync(_verify_present_and_bounds)
        if max_wire > eff_cap:
            raise BlobTooLargeError(
                f"PHB1 fetch response exceeds maximum allowed size ({eff_cap} bytes)."
            )

        compressor: Any | None = None
        if zstd_set:
            zstd = _import_zstandard()
            compressor = zstd.ZstdCompressor(level=zstd_level)

        def _build_frame(digest: str, use_zstd: bool) -> bytes:
            raw = self._read_blob_bytes_sync(digest)
            if use_zstd and compressor is not None:
                flag, wire = compress_blob_if_smaller(
                    raw,
                    zstd_level=zstd_level,
                    max_wire_blob_bytes=self._max_blob_bytes,
                    compressor=compressor,
                )
            else:
                flag = BLOB_FLAG_RAW
                wire = raw
            try:
                return pack_blob_frame(digest, flag, wire)
            except Phb1TooLargeError as exc:
                raise BlobTooLargeError(str(exc)) from exc
            except Phb1FormatError as exc:
                raise BlobFormatError(str(exc)) from exc

        # F-08: Always stream one frame at a time (never buffer up to 64 MiB in RAM).
        yield header
        emitted = len(header)
        for digest in ordered:
            frame = await anyio.to_thread.run_sync(_build_frame, digest, digest in zstd_set)
            emitted += len(frame)
            if emitted > eff_cap:
                raise BlobTooLargeError(
                    f"PHB1 fetch response exceeds maximum allowed size ({eff_cap} bytes)."
                )
            yield frame

    def _validate_and_normalize_file_spec(
        self,
        spec: SnapshotFileSpec,
        *,
        bypass_host_policy: bool,
    ) -> SnapshotFileSpec:
        try:
            norm_path = normalize_rel_path(spec.path)
        except PathTraversalError as exc:
            raise SnapshotValidationError(f"Invalid snapshot path: {spec.path!r}.") from exc

        if bypass_host_policy:
            allowed, reason = self._policy.can_admin_access(norm_path)
            if not allowed:
                raise SnapshotPolicyError(reason or f"Path blocked by policy: {norm_path!r}.")
        else:
            allowed, reason = self._policy.can_upload(norm_path)
            if not allowed:
                raise SnapshotPolicyError(reason or f"Upload blocked by policy: {norm_path!r}.")

        if spec.mode not in _VALID_FILE_MODES:
            raise SnapshotValidationError(f"Unsupported snapshot file mode: {spec.mode!r}.")
        if (
            isinstance(spec.size_bytes, bool)
            or not isinstance(spec.size_bytes, int)
            or spec.size_bytes < 0
            or spec.size_bytes > MAX_SQLITE_INT64
        ):
            raise SnapshotValidationError(
                f"Invalid size_bytes ({spec.size_bytes!r}) for snapshot file {norm_path!r}."
            )
        if (
            isinstance(spec.mtime_ns, bool)
            or not isinstance(spec.mtime_ns, int)
            or spec.mtime_ns < 0
            or spec.mtime_ns > MAX_SQLITE_INT64
        ):
            raise SnapshotValidationError(
                f"Invalid mtime_ns ({spec.mtime_ns!r}) for snapshot file {norm_path!r}."
            )
        try:
            blake3_hex = validate_blake3_hex(spec.blake3_hex, name="blake3_hex")
        except ValueError as exc:
            raise SnapshotValidationError(str(exc)) from exc

        blob_hash: str | None = spec.blob_hash
        if blob_hash is not None:
            try:
                blob_hash = validate_blake3_hex(blob_hash, name="blob_hash")
            except ValueError as exc:
                raise SnapshotValidationError(str(exc)) from exc

        normalized_chunks: list[SnapshotChunkSpec] = []
        if spec.mode == "whole":
            if spec.chunks:
                raise SnapshotValidationError(
                    f"Whole-mode file {norm_path!r} must not include chunks."
                )
            if spec.size_bytes == 0:
                if blake3_hex != EMPTY_BLAKE3:
                    raise SnapshotValidationError(
                        f"Empty file {norm_path!r} must have EMPTY_BLAKE3 digest."
                    )
                if blob_hash not in (None, EMPTY_BLAKE3):
                    raise SnapshotValidationError(
                        f"Empty file {norm_path!r} must have blob_hash=None or EMPTY_BLAKE3."
                    )
                blob_hash = None
            else:
                if spec.size_bytes > self._max_blob_bytes:
                    raise SnapshotValidationError(
                        f"Whole-mode file {norm_path!r} size ({spec.size_bytes}) exceeds "
                        f"max_blob_bytes ({self._max_blob_bytes})."
                    )
                if blob_hash is None:
                    raise SnapshotValidationError(
                        f"Non-empty whole-mode file {norm_path!r} requires blob_hash."
                    )
                if blob_hash != blake3_hex:
                    raise SnapshotValidationError(
                        f"Whole-mode file {norm_path!r} blob_hash must match blake3_hex."
                    )
        elif spec.mode == "anvil_empty":
            if spec.size_bytes != 0 or spec.chunks:
                raise SnapshotValidationError(
                    f"anvil_empty file {norm_path!r} must have size_bytes=0 and no chunks."
                )
            if blake3_hex != EMPTY_BLAKE3:
                raise SnapshotValidationError(
                    f"anvil_empty file {norm_path!r} must have EMPTY_BLAKE3 digest."
                )
            if blob_hash not in (None, EMPTY_BLAKE3):
                raise SnapshotValidationError(
                    f"anvil_empty file {norm_path!r} must have blob_hash=None or EMPTY_BLAKE3."
                )
            blob_hash = None
        elif spec.mode == "anvil_mca":
            if blob_hash is not None:
                raise SnapshotValidationError(
                    f"anvil_mca file {norm_path!r} must have blob_hash=None."
                )
            max_mca_bytes = min(DEFAULT_MAX_MCA_BYTES, self._max_file_assembly_bytes)
            max_nbt_bytes = min(_MAX_RAW_NBT_BYTES, self._max_blob_bytes)
            next_sector = 2
            total_codec1_raw_bytes = 0
            seen_slots: set[int] = set()
            for chunk in sorted(spec.chunks, key=lambda c: c.slot_idx):
                if not (0 <= chunk.slot_idx < SLOT_COUNT):
                    raise SnapshotValidationError(
                        f"anvil_mca slot_idx out of range 0..{SLOT_COUNT - 1} in {norm_path!r}."
                    )
                if chunk.slot_idx in seen_slots:
                    raise SnapshotValidationError(
                        f"Duplicate anvil_mca slot_idx {chunk.slot_idx} in {norm_path!r}."
                    )
                seen_slots.add(chunk.slot_idx)
                if chunk.compression_type not in VALID_COMPRESSION_TYPES:
                    raise SnapshotValidationError(
                        f"Unsupported compression_type {chunk.compression_type} in {norm_path!r}."
                    )
                if not (0 <= chunk.timestamp_sec <= _MAX_UINT32):
                    raise SnapshotValidationError(
                        f"Chunk timestamp_sec out of uint32 range in {norm_path!r}."
                    )
                if (
                    isinstance(chunk.payload_size, bool)
                    or not isinstance(chunk.payload_size, int)
                    or not (0 <= chunk.payload_size <= MAX_INLINE_PAYLOAD_BYTES)
                ):
                    raise SnapshotValidationError(
                        f"anvil_mca chunk slot {chunk.slot_idx} payload_size "
                        f"({chunk.payload_size!r}) exceeds maximum inline size "
                        f"({MAX_INLINE_PAYLOAD_BYTES} bytes) in {norm_path!r}."
                    )
                if isinstance(chunk.codec, bool) or chunk.codec not in (
                    BLOB_CODEC_RAW,
                    BLOB_CODEC_CANONICAL_NBT,
                ):
                    raise SnapshotValidationError(
                        f"Unsupported chunk codec {chunk.codec!r} in {norm_path!r}."
                    )
                if isinstance(chunk.raw_size, bool) or not isinstance(chunk.raw_size, int):
                    raise SnapshotValidationError(
                        f"Invalid chunk raw_size {chunk.raw_size!r} in {norm_path!r}."
                    )
                try:
                    c_hash = validate_blake3_hex(chunk.blob_hash, name="chunk.blob_hash")
                except ValueError as exc:
                    raise SnapshotValidationError(str(exc)) from exc

                if chunk.codec == BLOB_CODEC_CANONICAL_NBT:
                    if chunk.compression_type & EXTERNAL_CHUNK_FLAG:
                        raise SnapshotValidationError(
                            f"External chunk slot {chunk.slot_idx} in {norm_path!r} "
                            "cannot use codec=1."
                        )
                    if chunk.payload_size <= 0:
                        raise SnapshotValidationError(
                            f"anvil_mca codec=1 chunk slot {chunk.slot_idx} payload_size "
                            f"({chunk.payload_size}) must be > 0 in {norm_path!r}."
                        )
                    if not (0 < chunk.raw_size <= max_nbt_bytes):
                        raise SnapshotValidationError(
                            f"anvil_mca codec=1 chunk slot {chunk.slot_idx} raw_size "
                            f"({chunk.raw_size}) must be in 1..{max_nbt_bytes} in {norm_path!r}."
                        )
                    total_codec1_raw_bytes += chunk.raw_size
                    if total_codec1_raw_bytes > max_mca_bytes:
                        raise SnapshotValidationError(
                            f"anvil_mca aggregate codec=1 raw_size ({total_codec1_raw_bytes} B) "
                            f"exceeds maximum ({max_mca_bytes} B) in {norm_path!r}."
                        )
                    if c_hash == EMPTY_BLAKE3:
                        raise SnapshotValidationError(
                            f"anvil_mca codec=1 chunk slot {chunk.slot_idx} in {norm_path!r} "
                            "must not reference EMPTY_BLAKE3."
                        )
                else:
                    if chunk.raw_size != 0:
                        raise SnapshotValidationError(
                            f"anvil_mca codec=0 chunk slot {chunk.slot_idx} in {norm_path!r} "
                            "must have raw_size=0."
                        )
                    if chunk.compression_type & EXTERNAL_CHUNK_FLAG:
                        if chunk.payload_size != 0 or c_hash != EMPTY_BLAKE3:
                            raise SnapshotValidationError(
                                f"External chunk slot {chunk.slot_idx} in {norm_path!r} "
                                "must have payload_size=0 and EMPTY_BLAKE3."
                            )
                    elif chunk.payload_size == 0 and c_hash != EMPTY_BLAKE3:
                        raise SnapshotValidationError(
                            f"Zero-byte chunk slot {chunk.slot_idx} in {norm_path!r} "
                            "must reference EMPTY_BLAKE3."
                        )

                sector_count = (4 + 1 + chunk.payload_size + SECTOR_BYTES - 1) // SECTOR_BYTES
                if sector_count < 1 or sector_count > MAX_SECTOR_COUNT:
                    raise SnapshotValidationError(
                        f"anvil_mca chunk slot {chunk.slot_idx} requires {sector_count} sectors "
                        f"(max {MAX_SECTOR_COUNT}) in {norm_path!r}."
                    )
                if next_sector > MAX_SECTOR_OFFSET:
                    raise SnapshotValidationError(
                        f"anvil_mca sector offset {next_sector} exceeds 24-bit limit "
                        f"in {norm_path!r}."
                    )
                next_sector += sector_count
                if next_sector * SECTOR_BYTES > max_mca_bytes:
                    raise SnapshotValidationError(
                        f"anvil_mca compacted size ({next_sector * SECTOR_BYTES} bytes) exceeds "
                        f"maximum ({max_mca_bytes} bytes) in {norm_path!r}."
                    )
                normalized_chunks.append(
                    SnapshotChunkSpec(
                        slot_idx=chunk.slot_idx,
                        compression_type=chunk.compression_type,
                        timestamp_sec=chunk.timestamp_sec,
                        payload_size=chunk.payload_size,
                        blob_hash=c_hash,
                        codec=chunk.codec,
                        raw_size=chunk.raw_size,
                    )
                )
            compacted_size = next_sector * SECTOR_BYTES
            if not normalized_chunks:
                if (
                    spec.size_bytes < compacted_size
                    or spec.size_bytes > max_mca_bytes
                    or (spec.size_bytes % SECTOR_BYTES) != 0
                ):
                    raise SnapshotValidationError(
                        f"anvil_mca file {norm_path!r} size_bytes ({spec.size_bytes}) must be a "
                        f"multiple of {SECTOR_BYTES} between {compacted_size} and {max_mca_bytes}."
                    )
            else:
                max_tail_slack = max(
                    ((4 + 1 + c.payload_size + SECTOR_BYTES - 1) // SECTOR_BYTES) * SECTOR_BYTES
                    - (5 + c.payload_size)
                    for c in normalized_chunks
                )
                min_unpadded_size = compacted_size - max_tail_slack
                if spec.size_bytes < min_unpadded_size or spec.size_bytes > max_mca_bytes:
                    raise SnapshotValidationError(
                        f"anvil_mca file {norm_path!r} size_bytes ({spec.size_bytes}) must be "
                        f"between {min_unpadded_size} and {max_mca_bytes}."
                    )
        elif spec.mode in ("fixed_4k", "fixed_64k"):
            block_limit = FIXED_BLOCK_BYTES if spec.mode == "fixed_4k" else FIXED_64K_BLOCK_BYTES
            block_limit_name = (
                "FIXED_BLOCK_BYTES" if spec.mode == "fixed_4k" else "FIXED_64K_BLOCK_BYTES"
            )
            if blob_hash is not None:
                raise SnapshotValidationError(
                    f"{spec.mode} file {norm_path!r} must have blob_hash=None."
                )
            if len(spec.chunks) > DEFAULT_MAX_FIXED_BLOCKS:
                raise SnapshotValidationError(
                    f"{spec.mode} file {norm_path!r} chunk count ({len(spec.chunks)}) exceeds "
                    f"maximum ({DEFAULT_MAX_FIXED_BLOCKS})."
                )
            if spec.size_bytes > self._max_file_assembly_bytes:
                raise SnapshotValidationError(
                    f"{spec.mode} file {norm_path!r} size_bytes ({spec.size_bytes}) exceeds "
                    f"max_file_assembly_bytes ({self._max_file_assembly_bytes})."
                )
            sorted_chunks = sorted(spec.chunks, key=lambda c: c.slot_idx)
            total_chunk_bytes = 0
            for expected_idx, chunk in enumerate(sorted_chunks):
                if chunk.slot_idx != expected_idx:
                    raise SnapshotValidationError(
                        f"{spec.mode} chunks for {norm_path!r} must be contiguous from 0."
                    )
                if chunk.codec != BLOB_CODEC_RAW or chunk.raw_size != 0:
                    raise SnapshotValidationError(
                        f"Non-zero codec/raw_size is not permitted in {spec.mode} mode "
                        f"for {norm_path!r}."
                    )
                if (
                    isinstance(chunk.payload_size, bool)
                    or not isinstance(chunk.payload_size, int)
                    or not (0 <= chunk.payload_size <= block_limit)
                ):
                    raise SnapshotValidationError(
                        f"{spec.mode} block {chunk.slot_idx} payload_size ({chunk.payload_size!r}) "
                        f"exceeds {block_limit_name} ({block_limit}) in {norm_path!r}."
                    )
                try:
                    c_hash = validate_blake3_hex(chunk.blob_hash, name="chunk.blob_hash")
                except ValueError as exc:
                    raise SnapshotValidationError(str(exc)) from exc
                if chunk.payload_size == 0 and c_hash != EMPTY_BLAKE3:
                    raise SnapshotValidationError(
                        f"Zero-byte block {chunk.slot_idx} in {norm_path!r} "
                        "must reference EMPTY_BLAKE3."
                    )
                total_chunk_bytes += chunk.payload_size
                normalized_chunks.append(
                    SnapshotChunkSpec(
                        slot_idx=chunk.slot_idx,
                        compression_type=chunk.compression_type,
                        timestamp_sec=chunk.timestamp_sec,
                        payload_size=chunk.payload_size,
                        blob_hash=c_hash,
                    )
                )
            if total_chunk_bytes != spec.size_bytes:
                raise SnapshotValidationError(
                    f"{spec.mode} file {norm_path!r} chunk sum ({total_chunk_bytes}) "
                    f"!= size_bytes ({spec.size_bytes})."
                )
            if spec.size_bytes == 0 and blake3_hex != EMPTY_BLAKE3:
                raise SnapshotValidationError(
                    f"Empty {spec.mode} file {norm_path!r} must have EMPTY_BLAKE3 digest."
                )

        return SnapshotFileSpec(
            path=norm_path,
            mode=spec.mode,
            size_bytes=spec.size_bytes,
            blake3_hex=blake3_hex,
            sha256_hex=spec.sha256_hex.lower() if spec.sha256_hex else "",
            blob_hash=blob_hash,
            mtime_ns=spec.mtime_ns,
            chunks=normalized_chunks,
        )

    def _row_to_summary(self, row: sqlite3.Row) -> SnapshotSummary:
        rev = int(row["rev"])
        tree_digest = str(row["tree_digest"])
        kind_raw = str(row["kind"])
        kind: SnapshotKind = (
            kind_raw if kind_raw in _VALID_SNAPSHOT_KINDS else "commit"  # type: ignore[assignment]
        )
        return SnapshotSummary(
            rev=rev,
            parent_rev=int(row["parent_rev"]),
            host_epoch=int(row["host_epoch"]),
            host_id=str(row["host_id"]),
            actor=str(row["actor"]),
            kind=kind,
            note=str(row["note"]),
            tree_digest=tree_digest,
            file_count=int(row["file_count"]),
            total_raw_bytes=int(row["total_raw_bytes"]),
            raw_bytes_equivalent=int(row["raw_bytes_equivalent"]),
            uploaded_bytes=int(row["uploaded_bytes"]),
            changed_files=int(row["changed_files"]),
            deleted_files=int(row["deleted_files"]),
            created_at=str(row["created_at"]),
            etag=_format_snapshot_etag(rev, tree_digest),
        )

    def _load_file_spec_from_row_locked(
        self,
        conn: sqlite3.Connection,
        rev: int,
        frow: sqlite3.Row,
        legacy_chunk_map: dict[str, list[SnapshotChunkSpec]] | None = None,
    ) -> SnapshotFileSpec:
        fpath = str(frow["path"])
        mode_val: SnapshotFileMode = str(frow["mode"])  # type: ignore[assignment]
        raw_blob = frow["blob_hash"]
        if frow["version_id"] is not None:
            ccount = int(frow["chunk_count"]) if frow["chunk_count"] is not None else 0
            chunks = (
                _decode_file_version_chunks(bytes(frow["chunks_zstd"]), ccount)
                if ccount > 0
                else []
            )
        elif legacy_chunk_map is not None:
            chunks = legacy_chunk_map.get(fpath, [])
        else:
            crows = conn.execute(
                "SELECT slot_idx, compression_type, timestamp_sec, payload_size, blob_hash "
                "FROM snapshot_chunks WHERE rev = ? AND path = ? ORDER BY slot_idx ASC",
                (rev, fpath),
            ).fetchall()
            chunks = [
                SnapshotChunkSpec(
                    slot_idx=int(cr["slot_idx"]),
                    compression_type=int(cr["compression_type"]),
                    timestamp_sec=int(cr["timestamp_sec"]),
                    payload_size=int(cr["payload_size"]),
                    blob_hash=str(cr["blob_hash"]),
                )
                for cr in crows
            ]
        return SnapshotFileSpec(
            path=fpath,
            mode=mode_val,
            size_bytes=int(frow["size_bytes"]),
            sha256_hex=str(frow["sha256_hex"]),
            blake3_hex=str(frow["blake3_hex"]),
            blob_hash=str(raw_blob) if raw_blob is not None else None,
            mtime_ns=int(frow["mtime_ns"]),
            chunks=chunks,
        )

    def _load_file_spec_lazy_locked(
        self,
        conn: sqlite3.Connection,
        rev: int,
        frow: sqlite3.Row,
    ) -> SnapshotFileSpec:
        """Load a ``SnapshotFileSpec`` from lightweight ``snapshot_files`` columns.

        Fetches ``file_versions.chunks_zstd`` lazily by primary key ONLY when the file
        uses a chunked mode, keeping delta/diff queries strictly ``O(dirty_files)`` RAM.
        """
        fpath = str(frow["path"])
        mode_val: SnapshotFileMode = str(frow["mode"])  # type: ignore[assignment]
        raw_blob = frow["blob_hash"]
        vid = frow["version_id"]
        if mode_val in ("whole", "anvil_empty"):
            chunks: list[SnapshotChunkSpec] = []
        elif vid is not None:
            fv = conn.execute(
                "SELECT chunk_count, chunks_zstd FROM file_versions WHERE version_id = ?",
                (str(vid),),
            ).fetchone()
            if fv is not None and int(fv["chunk_count"]) > 0:
                chunks = _decode_file_version_chunks(
                    bytes(fv["chunks_zstd"]), int(fv["chunk_count"])
                )
            else:
                chunks = []
        else:
            crows = conn.execute(
                "SELECT slot_idx, compression_type, timestamp_sec, payload_size, blob_hash "
                "FROM snapshot_chunks WHERE rev = ? AND path = ? ORDER BY slot_idx ASC",
                (rev, fpath),
            ).fetchall()
            chunks = [
                SnapshotChunkSpec(
                    slot_idx=int(cr["slot_idx"]),
                    compression_type=int(cr["compression_type"]),
                    timestamp_sec=int(cr["timestamp_sec"]),
                    payload_size=int(cr["payload_size"]),
                    blob_hash=str(cr["blob_hash"]),
                )
                for cr in crows
            ]
        return SnapshotFileSpec(
            path=fpath,
            mode=mode_val,
            size_bytes=int(frow["size_bytes"]),
            sha256_hex=str(frow["sha256_hex"]),
            blake3_hex=str(frow["blake3_hex"]),
            blob_hash=str(raw_blob) if raw_blob is not None else None,
            mtime_ns=int(frow["mtime_ns"]),
            chunks=chunks,
        )

    def _load_tree_locked(
        self,
        conn: sqlite3.Connection,
        rev: int,
    ) -> dict[str, SnapshotFileSpec]:
        if rev == 0:
            return {}
        file_rows = conn.execute(
            "SELECT sf.path, sf.mode, sf.size_bytes, sf.sha256_hex, sf.blake3_hex, "
            "       sf.blob_hash, sf.mtime_ns, sf.version_id, "
            "       fv.chunk_count, fv.chunks_zstd "
            "FROM snapshot_files sf "
            "LEFT JOIN file_versions fv ON sf.version_id = fv.version_id "
            "WHERE sf.rev = ? ORDER BY sf.path ASC",
            (rev,),
        ).fetchall()

        has_legacy = any(frow["version_id"] is None for frow in file_rows)
        legacy_chunk_map: dict[str, list[SnapshotChunkSpec]] | None = None
        if has_legacy:
            legacy_chunk_map = {}
            chunk_rows = conn.execute(
                "SELECT path, slot_idx, compression_type, timestamp_sec, payload_size, blob_hash "
                "FROM snapshot_chunks WHERE rev = ? ORDER BY path ASC, slot_idx ASC",
                (rev,),
            ).fetchall()
            for crow in chunk_rows:
                cpath = str(crow["path"])
                legacy_chunk_map.setdefault(cpath, []).append(
                    SnapshotChunkSpec(
                        slot_idx=int(crow["slot_idx"]),
                        compression_type=int(crow["compression_type"]),
                        timestamp_sec=int(crow["timestamp_sec"]),
                        payload_size=int(crow["payload_size"]),
                        blob_hash=str(crow["blob_hash"]),
                    )
                )

        tree: dict[str, SnapshotFileSpec] = {}
        for frow in file_rows:
            spec = self._load_file_spec_from_row_locked(conn, rev, frow, legacy_chunk_map)
            tree[spec.path] = spec
        return tree

    def _compute_rev_tree_digest_locked(self, conn: sqlite3.Connection, rev: int) -> str:
        """Stream exact v1-compatible BLAKE3 ``tree_digest`` 1 file at a time (< 1 MiB RAM)."""
        from blake3 import blake3 as blake3_hasher

        hasher = blake3_hasher()
        cursor = conn.execute(
            "SELECT sf.path, sf.mode, sf.size_bytes, sf.blake3_hex, sf.blob_hash, "
            "       sf.version_id, fv.chunk_count, fv.chunks_zstd "
            "FROM snapshot_files sf "
            "LEFT JOIN file_versions fv ON sf.version_id = fv.version_id "
            "WHERE sf.rev = ? ORDER BY sf.path ASC",
            (rev,),
        )
        for row in cursor:
            fpath = str(row["path"])
            raw_blob = row["blob_hash"]
            blob_str = str(raw_blob) if raw_blob is not None else None
            if row["version_id"] is not None:
                ccount = int(row["chunk_count"]) if row["chunk_count"] is not None else 0
                chunk_tuples: Iterable[tuple[int, int, int, int, str, int, int]] = (
                    _iter_file_version_chunk_tuples(bytes(row["chunks_zstd"]), ccount)
                    if ccount > 0
                    else ()
                )
            else:
                crows = conn.execute(
                    "SELECT slot_idx, compression_type, timestamp_sec, payload_size, blob_hash "
                    "FROM snapshot_chunks WHERE rev = ? AND path = ? ORDER BY slot_idx ASC",
                    (rev, fpath),
                ).fetchall()
                chunk_tuples = (
                    (
                        int(cr["slot_idx"]),
                        int(cr["compression_type"]),
                        int(cr["timestamp_sec"]),
                        int(cr["payload_size"]),
                        str(cr["blob_hash"]),
                        BLOB_CODEC_RAW,
                        0,
                    )
                    for cr in crows
                )
            _feed_file_to_tree_digest(
                hasher,
                path=fpath,
                mode=str(row["mode"]),
                size_bytes=int(row["size_bytes"]),
                blake3_hex=str(row["blake3_hex"]),
                blob_hash=blob_str,
                chunk_tuples=chunk_tuples,
            )
        return str(hasher.hexdigest())

    def _ensure_file_version_locked(
        self,
        conn: sqlite3.Connection,
        *,
        spec: SnapshotFileSpec,
        version_id: str,
        chunks_zstd: bytes,
        created_versions: set[str],
        new_blob_refs: Counter[str],
    ) -> None:
        if version_id in created_versions:
            return
        exists = conn.execute(
            "SELECT 1 FROM file_versions WHERE version_id = ?",
            (version_id,),
        ).fetchone()
        if exists is not None:
            created_versions.add(version_id)
            return
        conn.execute(
            "INSERT INTO file_versions "
            "(version_id, mode, size_bytes, sha256_hex, blake3_hex, blob_hash, "
            "chunk_count, chunks_zstd, ref_count) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, 0)",
            (
                version_id,
                spec.mode,
                spec.size_bytes,
                spec.sha256_hex,
                spec.blake3_hex,
                spec.blob_hash,
                len(spec.chunks),
                chunks_zstd,
            ),
        )
        created_versions.add(version_id)
        if spec.blob_hash is not None:
            new_blob_refs[spec.blob_hash] += 1
        for chunk in spec.chunks:
            new_blob_refs[chunk.blob_hash] += 1

    def _bump_rev_version_and_blob_refs_locked(
        self,
        conn: sqlite3.Connection,
        new_rev: int,
        new_blob_refs: Counter[str],
    ) -> None:
        ver_rows = conn.execute(
            "SELECT version_id, COUNT(*) AS cnt FROM snapshot_files "
            "WHERE rev = ? AND version_id IS NOT NULL GROUP BY version_id",
            (new_rev,),
        ).fetchall()
        if ver_rows:
            conn.executemany(
                "UPDATE file_versions SET ref_count = ref_count + ? WHERE version_id = ?",
                [(int(r["cnt"]), str(r["version_id"])) for r in ver_rows],
            )
        if new_blob_refs:
            conn.executemany(
                "UPDATE blobs SET ref_count = ref_count + ? WHERE hash = ?",
                [(count, digest) for digest, count in new_blob_refs.items()],
            )
            conn.executemany(
                "DELETE FROM orphan_refreshes WHERE hash = ?",
                [(digest,) for digest in new_blob_refs],
            )

    def _cache_put(self, detail: SnapshotDetailResponse, etag: str) -> None:
        if self._snapshot_cache_size <= 0:
            return
        total_chunks = sum(len(f.chunks) for f in detail.files)
        if total_chunks > self._max_cached_snapshot_chunks:
            return
        rev = detail.summary.rev
        with self._cache_lock:
            self._snapshot_cache[rev] = (detail, etag)
            self._snapshot_cache.move_to_end(rev)
            while len(self._snapshot_cache) > self._snapshot_cache_size:
                self._snapshot_cache.popitem(last=False)

    def _cache_evict(self, revs: Iterable[int]) -> None:
        with self._cache_lock:
            for rev in revs:
                self._snapshot_cache.pop(rev, None)

    def _enforce_max_pinned_snapshots_locked(
        self,
        conn: sqlite3.Connection,
        now_ts: float,
        *,
        protect_rev: int | None = None,
        allow_evict_admin: bool = True,
    ) -> int:
        """Evict oldest non-HEAD durable pins when active pins exceed ``max_pinned_snapshots``."""
        active_rows = conn.execute(
            "SELECT rev, pin_reason FROM snapshots "
            "WHERE pinned_until IS NOT NULL AND pinned_until > ? "
            "ORDER BY rev ASC",
            (float(now_ts),),
        ).fetchall()
        excess = len(active_rows) - self._max_pinned_snapshots
        if excess <= 0:
            return 0
        head_rev = self._head_rev_locked(conn)
        candidates = [
            (int(row["rev"]), str(row["pin_reason"] or ""))
            for row in active_rows
            if allow_evict_admin or str(row["pin_reason"] or "") != "admin"
        ]
        ordered_candidates = sorted(
            candidates,
            key=lambda item: (
                1 if item[1] == "admin" else 0,
                1 if (protect_rev is not None and item[0] == protect_rev) else 0,
                1 if item[0] == head_rev else 0,
                item[0],
            ),
        )
        evict_revs = [rev for rev, _reason in ordered_candidates[:excess]]
        if evict_revs:
            conn.executemany(
                "UPDATE snapshots SET pinned_until = NULL, pin_reason = '' WHERE rev = ?",
                [(rev,) for rev in evict_revs],
            )
        return len(evict_revs)

    def _pin_snapshot_durable_locked(
        self,
        conn: sqlite3.Connection,
        rev: int,
        *,
        pinned_until: float,
        reason: str,
        now_ts: float | None = None,
    ) -> bool:
        cur_now = time.time() if now_ts is None else float(now_ts)
        existing = conn.execute(
            "SELECT pinned_until, pin_reason FROM snapshots WHERE rev = ?",
            (rev,),
        ).fetchone()
        if existing is None:
            return False
        raw_existing_until = existing["pinned_until"]
        existing_reason = str(existing["pin_reason"] or "")
        is_already_active = raw_existing_until is not None and float(raw_existing_until) > cur_now
        clean_reason = reason[:64]
        if clean_reason == "epoch_boundary" and is_already_active:
            return False

        # Host-triggered automatic pins must NEVER evict active administrator pins.
        if clean_reason != "admin" and not is_already_active:
            admin_row = conn.execute(
                "SELECT COUNT(*) AS cnt FROM snapshots "
                "WHERE pinned_until IS NOT NULL AND pinned_until > ? "
                "  AND pin_reason = 'admin'",
                (cur_now,),
            ).fetchone()
            active_admin_count = int(admin_row["cnt"]) if admin_row is not None else 0
            if active_admin_count >= self._max_pinned_snapshots:
                return False

        if (
            clean_reason == "admin"
            or not is_already_active
            or existing_reason in ("", "daily_anchor", "epoch_boundary")
        ):
            new_reason = clean_reason
        else:
            new_reason = existing_reason

        new_until = (
            max(float(raw_existing_until), float(pinned_until))
            if is_already_active and raw_existing_until is not None
            else float(pinned_until)
        )
        cur = conn.execute(
            "UPDATE snapshots SET pinned_until = ?, pin_reason = ? WHERE rev = ?",
            (new_until, new_reason, rev),
        )
        if cur.rowcount > 0:
            self._enforce_max_pinned_snapshots_locked(
                conn,
                cur_now,
                protect_rev=rev,
                allow_evict_admin=(clean_reason == "admin"),
            )
            return True
        return False

    def pin_snapshot_durable_sync(
        self,
        rev: int,
        *,
        ttl_seconds: float,
        reason: str = "admin",
    ) -> bool:
        """Durably pin ``rev`` in SQLite for ``ttl_seconds`` so retention pruning keeps it."""
        _validate_int_bound(rev, name="rev", minimum=1)
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be positive.")
        now_ts = time.time()
        pinned_until = now_ts + float(ttl_seconds)
        with self._write_lock:
            conn = self._ensure_open_locked()
            conn.execute("BEGIN IMMEDIATE")
            try:
                updated = self._pin_snapshot_durable_locked(
                    conn,
                    rev,
                    pinned_until=pinned_until,
                    reason=reason,
                    now_ts=now_ts,
                )
                conn.execute("COMMIT")
            except BaseException:
                with contextlib.suppress(sqlite3.Error):
                    conn.execute("ROLLBACK")
                raise
        return updated

    async def pin_snapshot_durable(
        self,
        rev: int,
        *,
        ttl_seconds: float,
        reason: str = "admin",
    ) -> bool:
        """Async wrapper around :meth:`pin_snapshot_durable_sync`."""
        return await anyio.to_thread.run_sync(
            lambda: self.pin_snapshot_durable_sync(rev, ttl_seconds=ttl_seconds, reason=reason)
        )

    def _prune_excess_snapshots_locked(self, conn: sqlite3.Connection, now_ts: float) -> list[int]:
        """Prune oldest unpinned snapshots exceeding ``retain_snapshots`` and adjust ref_counts."""
        self._enforce_max_pinned_snapshots_locked(conn, now_ts)
        rows = conn.execute(
            "SELECT rev, pinned_until FROM snapshots ORDER BY rev DESC"
        ).fetchall()
        if len(rows) <= self._retain_snapshots:
            return []

        pinned = self._pinned_rev_snapshot()
        keep_revs: set[int] = set()
        for row in rows[: self._retain_snapshots]:
            keep_revs.add(int(row["rev"]))

        pruned: list[int] = []
        for row in rows[self._retain_snapshots :]:
            candidate_rev = int(row["rev"])
            raw_pinned_until = row["pinned_until"]
            is_durably_pinned = (
                raw_pinned_until is not None and float(raw_pinned_until) > now_ts
            )
            if candidate_rev in keep_revs or candidate_rev in pinned or is_durably_pinned:
                continue
            ref_deltas: Counter[str] = Counter()
            # Legacy v1 rows (version_id IS NULL) own their blob refs directly.
            for frow in conn.execute(
                "SELECT blob_hash, COUNT(*) AS cnt FROM snapshot_files "
                "WHERE rev = ? AND version_id IS NULL AND blob_hash IS NOT NULL "
                "GROUP BY blob_hash",
                (candidate_rev,),
            ):
                ref_deltas[str(frow["blob_hash"])] += int(frow["cnt"])
            for crow in conn.execute(
                "SELECT blob_hash, COUNT(*) AS cnt FROM snapshot_chunks "
                "WHERE rev = ? GROUP BY blob_hash",
                (candidate_rev,),
            ):
                ref_deltas[str(crow["blob_hash"])] += int(crow["cnt"])

            # Schema v2 rows reference deduplicated file_versions rows.
            ver_deltas = [
                (int(vrow["cnt"]), str(vrow["version_id"]))
                for vrow in conn.execute(
                    "SELECT version_id, COUNT(*) AS cnt FROM snapshot_files "
                    "WHERE rev = ? AND version_id IS NOT NULL GROUP BY version_id",
                    (candidate_rev,),
                ).fetchall()
            ]

            conn.execute("DELETE FROM snapshots WHERE rev = ?", (candidate_rev,))

            for cnt, vid in ver_deltas:
                conn.execute(
                    "UPDATE file_versions SET ref_count = ref_count - ? WHERE version_id = ?",
                    (cnt, vid),
                )
                dead_fv = conn.execute(
                    "SELECT blob_hash, chunk_count, chunks_zstd "
                    "FROM file_versions WHERE version_id = ? AND ref_count = 0",
                    (vid,),
                ).fetchone()
                if dead_fv is not None:
                    if dead_fv["blob_hash"] is not None:
                        ref_deltas[str(dead_fv["blob_hash"])] += 1
                    ccount = int(dead_fv["chunk_count"])
                    if ccount > 0:
                        for chash in _iter_file_version_chunk_hashes(
                            bytes(dead_fv["chunks_zstd"]), ccount
                        ):
                            ref_deltas[chash] += 1
                    conn.execute(
                        "DELETE FROM file_versions WHERE version_id = ? AND ref_count = 0",
                        (vid,),
                    )

            for digest, count in ref_deltas.items():
                if digest == EMPTY_BLAKE3:
                    conn.execute(
                        "UPDATE blobs SET ref_count = MAX(1, ref_count - ?) WHERE hash = ?",
                        (count, EMPTY_BLAKE3),
                    )
                else:
                    conn.execute(
                        "UPDATE blobs "
                        "SET ref_count = ref_count - ?, "
                        "    created_at = CASE WHEN ref_count - ? = 0 THEN ? ELSE created_at END "
                        "WHERE hash = ?",
                        (count, count, now_ts, digest),
                    )
            pruned.append(candidate_rev)
        return pruned

    @staticmethod
    def _fixed_4k_fingerprint(
        spec: SnapshotFileSpec,
    ) -> tuple[str, int, str, tuple[tuple[int, int, str], ...]]:
        """Return an immutable verification key for a normalized ``fixed_4k``/``fixed_64k`` spec."""
        return (
            spec.path,
            spec.size_bytes,
            spec.blake3_hex,
            tuple((c.slot_idx, c.payload_size, c.blob_hash) for c in spec.chunks),
        )

    @staticmethod
    def _validate_commit_total_chunks(files: Sequence[SnapshotFileSpec]) -> None:
        total_chunks = 0
        for spec in files:
            total_chunks += len(spec.chunks)
            if total_chunks > MAX_COMMIT_TOTAL_CHUNKS:
                raise SnapshotValidationError(
                    f"Snapshot commit total chunk descriptors ({total_chunks}) exceeds "
                    f"maximum allowed ({MAX_COMMIT_TOTAL_CHUNKS})."
                )

    def _verify_fixed_4k_spec_sync(
        self,
        spec: SnapshotFileSpec,
        *,
        blob_cache: OrderedDict[str, bytes] | None = None,
        missing_cache: set[str] | None = None,
        conn: sqlite3.Connection | None = None,
    ) -> None:
        """Stream-verify that concatenated ``fixed_4k``/``fixed_64k`` blobs match ``blake3_hex``."""
        try:
            import blake3
        except ImportError as exc:  # pragma: no cover - required server dependency
            raise RuntimeError("The 'blake3' package is required for BLAKE3 hashing.") from exc

        local_cache: OrderedDict[str, bytes] = (
            blob_cache if blob_cache is not None else OrderedDict()
        )
        local_missing: set[str] = missing_cache if missing_cache is not None else set()
        max_cache_bytes = _VERIFY_FIXED_4K_BLOB_CACHE_MAX * FIXED_BLOCK_BYTES  # 1 MiB
        cached_bytes = sum(len(v) for v in local_cache.values())

        hasher = blake3.blake3()
        missing: set[str] = set()
        total_bytes = 0
        for chunk in spec.chunks:
            digest = chunk.blob_hash
            if digest in local_missing:
                missing.add(digest)
                continue
            cached = local_cache.get(digest)
            if cached is not None:
                local_cache.move_to_end(digest)
                chunk_bytes = cached
            else:
                try:
                    chunk_bytes = (
                        self._read_blob_bytes_sync(digest)
                        if conn is None
                        else self._read_blob_bytes_sync(digest, conn=conn)
                    )
                except BlobNotFoundError:
                    local_missing.add(digest)
                    missing.add(digest)
                    continue
                if len(chunk_bytes) <= FIXED_64K_BLOCK_BYTES:
                    local_cache[digest] = chunk_bytes
                    cached_bytes += len(chunk_bytes)
                    local_cache.move_to_end(digest)
                    while len(local_cache) > _VERIFY_FIXED_4K_BLOB_CACHE_MAX or (
                        cached_bytes > max_cache_bytes and len(local_cache) > 1
                    ):
                        _, evicted = local_cache.popitem(last=False)
                        cached_bytes -= len(evicted)

            if len(chunk_bytes) != chunk.payload_size:
                raise SnapshotValidationError(
                    f"{spec.mode} file {spec.path!r} block {chunk.slot_idx} blob "
                    f"{digest} size mismatch: declared {chunk.payload_size}, "
                    f"stored {len(chunk_bytes)}."
                )
            total_bytes += len(chunk_bytes)
            if not missing:
                hasher.update(chunk_bytes)

        if missing:
            raise MissingBlobsError(sorted(missing))
        if total_bytes != spec.size_bytes:
            raise SnapshotValidationError(
                f"{spec.mode} file {spec.path!r} assembled byte count ({total_bytes}) "
                f"!= size_bytes ({spec.size_bytes})."
            )
        actual_hex = hasher.hexdigest()
        if not verify_blake3(actual_hex, spec.blake3_hex):
            raise SnapshotValidationError(
                f"{spec.mode} file {spec.path!r} blake3_hex mismatch: "
                f"declared {spec.blake3_hex}, computed {actual_hex}."
            )

    async def verify_fixed_4k_specs(
        self,
        files: Sequence[SnapshotFileSpec],
        *,
        bypass_host_policy: bool = False,
    ) -> frozenset[tuple[str, int, str, tuple[tuple[int, int, str], ...]]]:
        """Pre-verify ``fixed_4k``/``fixed_64k`` whole-file BLAKE3 outside ``_write_lock`` (F-07).

        Must be called BEFORE acquiring ``.session.lock`` / ``_write_lock`` so streaming
        disk reads never stall concurrent Host heartbeats or leases.
        """
        self._validate_commit_total_chunks(files)
        fixed_raw = [spec for spec in files if spec.mode in ("fixed_4k", "fixed_64k")]
        if not fixed_raw:
            return frozenset()
        await self.open()

        def _verify_all() -> frozenset[tuple[str, int, str, tuple[tuple[int, int, str], ...]]]:
            verified: set[tuple[str, int, str, tuple[tuple[int, int, str], ...]]] = set()
            all_missing: set[str] = set()
            blob_cache: OrderedDict[str, bytes] = OrderedDict()
            missing_cache: set[str] = set()
            for raw_spec in fixed_raw:
                norm_spec = self._validate_and_normalize_file_spec(
                    raw_spec, bypass_host_policy=bypass_host_policy
                )
                try:
                    self._verify_fixed_4k_spec_sync(
                        norm_spec,
                        blob_cache=blob_cache,
                        missing_cache=missing_cache,
                    )
                except MissingBlobsError as exc:
                    all_missing.update(exc.missing)
                    continue
                verified.add(self._fixed_4k_fingerprint(norm_spec))
            if all_missing:
                raise MissingBlobsError(sorted(all_missing))
            return frozenset(verified)

        async with self._verify_fixed_4k_semaphore:
            return await anyio.to_thread.run_sync(_verify_all)

    def _prepare_commit_inputs(
        self,
        *,
        base_rev: int,
        host_epoch: int,
        host_id: str,
        files: Sequence[SnapshotFileSpec],
        deleted: Sequence[str],
        actor: str,
        kind: SnapshotKind,
        note: str,
        raw_bytes_equivalent: int,
        uploaded_bytes: int,
        bypass_host_policy: bool,
    ) -> _PreparedCommitInputs:
        """Phase-1 CPU-only validation and ``file_versions`` encoding outside all locks."""
        _validate_int_bound(base_rev, name="base_rev", minimum=0)
        _validate_int_bound(host_epoch, name="host_epoch", minimum=0)
        _validate_int_bound(raw_bytes_equivalent, name="raw_bytes_equivalent", minimum=0)
        _validate_int_bound(uploaded_bytes, name="uploaded_bytes", minimum=0)
        if kind not in _VALID_SNAPSHOT_KINDS:
            raise SnapshotValidationError(f"Invalid snapshot kind: {kind!r}.")
        if not isinstance(host_id, str) or not host_id.strip():
            raise SnapshotValidationError("host_id must be a non-empty string.")
        if len(note) > 512:
            raise SnapshotValidationError("note must be at most 512 characters.")
        self._validate_commit_total_chunks(files)

        prepared_files: list[_PreparedFileEntry] = []
        seen_file_folded: set[str] = set()
        referenced_sizes: dict[str, int] = {}
        canonical_nbt_blobs: dict[str, int] = {}

        for raw_spec in files:
            spec = self._validate_and_normalize_file_spec(
                raw_spec, bypass_host_policy=bypass_host_policy
            )
            folded = spec.path.casefold()
            if folded in seen_file_folded:
                raise SnapshotValidationError(
                    f"Duplicate case-folded path in snapshot files: {spec.path!r}."
                )
            seen_file_folded.add(folded)
            if spec.blob_hash is not None:
                prev_sz = referenced_sizes.get(spec.blob_hash)
                if prev_sz is not None and prev_sz != spec.size_bytes:
                    raise SnapshotValidationError(
                        f"Conflicting size declarations for blob {spec.blob_hash}."
                    )
                referenced_sizes[spec.blob_hash] = spec.size_bytes
            for chunk in spec.chunks:
                expected_blob_sz = (
                    chunk.raw_size
                    if chunk.codec == BLOB_CODEC_CANONICAL_NBT
                    else chunk.payload_size
                )
                prev_sz = referenced_sizes.get(chunk.blob_hash)
                if prev_sz is not None and prev_sz != expected_blob_sz:
                    raise SnapshotValidationError(
                        f"Conflicting size declarations for blob {chunk.blob_hash}."
                    )
                referenced_sizes[chunk.blob_hash] = expected_blob_sz
                if chunk.codec == BLOB_CODEC_CANONICAL_NBT:
                    canonical_nbt_blobs[chunk.blob_hash] = chunk.raw_size

            version_id = _compute_file_version_id(spec)
            chunks_zstd = _encode_file_version_chunks(spec.chunks) if spec.chunks else b""
            prepared_files.append(
                _PreparedFileEntry(spec=spec, version_id=version_id, chunks_zstd=chunks_zstd)
            )

        normalized_deleted: list[str] = []
        seen_del_folded: set[str] = set()
        for raw_del in deleted:
            try:
                norm_del = normalize_rel_path(raw_del)
            except PathTraversalError as exc:
                raise SnapshotValidationError(f"Invalid deleted path: {raw_del!r}.") from exc
            if bypass_host_policy:
                allowed, reason = self._policy.can_admin_access(norm_del)
                if not allowed:
                    raise SnapshotPolicyError(reason or f"Path blocked by policy: {norm_del!r}.")
            else:
                allowed, reason = self._policy.can_upload(norm_del)
                if not allowed:
                    raise SnapshotPolicyError(reason or f"Delete blocked by policy: {norm_del!r}.")
            folded = norm_del.casefold()
            if folded in seen_del_folded:
                raise SnapshotValidationError(
                    f"Duplicate case-folded path in deleted list: {norm_del!r}."
                )
            if folded in seen_file_folded:
                raise SnapshotValidationError(
                    f"Path cannot appear in both files and deleted: {norm_del!r}."
                )
            seen_del_folded.add(folded)
            normalized_deleted.append(norm_del)

        cleaned_host = host_id.strip()
        cleaned_actor = actor.strip() if actor else cleaned_host
        return _PreparedCommitInputs(
            base_rev=base_rev,
            host_epoch=host_epoch,
            host_id=cleaned_host,
            actor=cleaned_actor,
            kind=kind,
            note=note,
            raw_bytes_equivalent=raw_bytes_equivalent,
            uploaded_bytes=uploaded_bytes,
            files=prepared_files,
            deleted=normalized_deleted,
            referenced_sizes=referenced_sizes,
            canonical_nbt_blobs=canonical_nbt_blobs,
        )

    def _commit_prepared_sync(
        self,
        prepared: _PreparedCommitInputs,
        *,
        include_files: bool = True,
        verified_fixed_4k: frozenset[tuple[str, int, str, tuple[tuple[int, int, str], ...]]]
        | None = None,
    ) -> SnapshotDetailResponse:
        """Phase-2 atomic SQLite commit in ``O(dirty_files)`` with monotonic epoch check."""
        pruned_revs: list[int] = []
        with self._write_lock:
            conn = self._ensure_open_locked()
            conn.execute("BEGIN IMMEDIATE")
            try:
                head = self._head_rev_locked(conn)
                if prepared.base_rev != head:
                    raise BaseRevMismatchError(prepared.base_rev, head)

                max_ep = self._max_epoch_locked(conn)
                if prepared.host_epoch < max_ep:
                    raise EpochStaleError(prepared.host_epoch, max_ep)

                if prepared.referenced_sizes:
                    existing_blobs = self._query_existing_blobs_locked(
                        conn, prepared.referenced_sizes.keys()
                    )
                    missing = sorted(
                        digest
                        for digest in prepared.referenced_sizes
                        if digest not in existing_blobs
                    )
                    if missing:
                        raise MissingBlobsError(missing)
                    for digest, expected_size in prepared.referenced_sizes.items():
                        actual_size, _ = existing_blobs[digest]
                        if actual_size != expected_size:
                            raise SnapshotValidationError(
                                f"Blob {digest} size mismatch: descriptor says {expected_size}, "
                                f"stored blob is {actual_size} bytes."
                            )

                # F-07 defense-in-depth: ensure every fixed_4k / fixed_64k whole-file BLAKE3
                # digest was verified (either pre-lock via verify_fixed_4k_specs or here for
                # direct callers, passing conn so _write_lock is never re-acquired).
                fallback_blob_cache: OrderedDict[str, bytes] = OrderedDict()
                fallback_missing_cache: set[str] = set()
                for entry in prepared.files:
                    spec = entry.spec
                    if spec.mode in ("fixed_4k", "fixed_64k"):
                        fp = self._fixed_4k_fingerprint(spec)
                        if verified_fixed_4k is None or fp not in verified_fixed_4k:
                            self._verify_fixed_4k_spec_sync(
                                spec,
                                blob_cache=fallback_blob_cache,
                                missing_cache=fallback_missing_cache,
                                conn=conn,
                            )

                # Load lightweight parent path/size/version map (zero chunk decoding!).
                folded_existing: dict[str, str] = {}
                existing_sizes: dict[str, int] = {}
                legacy_parent_paths: list[str] = []
                if head > 0:
                    for prow in conn.execute(
                        "SELECT path, size_bytes, version_id FROM snapshot_files WHERE rev = ?",
                        (head,),
                    ):
                        p_str = str(prow["path"])
                        folded_existing[p_str.casefold()] = p_str
                        existing_sizes[p_str] = int(prow["size_bytes"])
                        if prow["version_id"] is None:
                            legacy_parent_paths.append(p_str)

                deleted_count = 0
                excluded_paths: set[str] = set()
                for del_path in prepared.deleted:
                    folded = del_path.casefold()
                    existing_path = folded_existing.get(folded)
                    if existing_path is None:
                        continue
                    if existing_path != del_path:
                        raise SnapshotValidationError(
                            f"Case-folded path mismatch on delete: {del_path!r} vs "
                            f"{existing_path!r}."
                        )
                    del folded_existing[folded]
                    del existing_sizes[existing_path]
                    excluded_paths.add(existing_path)
                    deleted_count += 1

                for entry in prepared.files:
                    spec = entry.spec
                    folded = spec.path.casefold()
                    existing_path = folded_existing.get(folded)
                    if existing_path is not None and existing_path != spec.path:
                        raise SnapshotValidationError(
                            f"Case-folded path collision with existing file: "
                            f"{spec.path!r} vs {existing_path!r}."
                        )
                    folded_existing[folded] = spec.path
                    existing_sizes[spec.path] = spec.size_bytes
                    excluded_paths.add(spec.path)

                _validate_no_ancestor_collisions(folded_existing)

                next_file_count = len(existing_sizes)
                next_total_bytes = sum(existing_sizes.values())
                if next_total_bytes > MAX_SQLITE_INT64:
                    raise SnapshotValidationError(
                        "Snapshot total_raw_bytes exceeds maximum 64-bit integer limit."
                    )
                if self._max_world_files is not None and next_file_count > self._max_world_files:
                    raise BlobQuotaExceededError(
                        f"Snapshot file count ({next_file_count}) exceeds configured "
                        f"max_world_files quota ({self._max_world_files} files)."
                    )
                if self._max_world_bytes is not None and next_total_bytes > self._max_world_bytes:
                    raise BlobQuotaExceededError(
                        f"Snapshot aggregate size ({next_total_bytes} bytes) exceeds configured "
                        f"max_world_bytes quota ({self._max_world_bytes} bytes)."
                    )

                prev_meta = (
                    conn.execute(
                        "SELECT host_id, host_epoch, tree_digest FROM snapshots WHERE rev = ?",
                        (head,),
                    ).fetchone()
                    if head > 0
                    else None
                )
                new_rev = head + 1
                created_at = _utc_now_iso()
                conn.execute(
                    "INSERT INTO snapshots ("
                    "rev, parent_rev, host_epoch, host_id, actor, kind, note, tree_digest, "
                    "file_count, total_raw_bytes, raw_bytes_equivalent, uploaded_bytes, "
                    "changed_files, deleted_files, created_at"
                    ") VALUES (?, ?, ?, ?, ?, ?, ?, '', ?, ?, ?, ?, ?, ?, ?)",
                    (
                        new_rev,
                        head,
                        prepared.host_epoch,
                        prepared.host_id,
                        prepared.actor,
                        prepared.kind,
                        prepared.note,
                        next_file_count,
                        next_total_bytes,
                        prepared.raw_bytes_equivalent,
                        prepared.uploaded_bytes,
                        len(prepared.files),
                        deleted_count,
                        created_at,
                    ),
                )
                # Copy unchanged schema-v2 rows in SQL without touching chunks_zstd or blobs!
                if head > 0:
                    conn.execute(
                        "INSERT INTO snapshot_files ("
                        "rev, path, mode, size_bytes, sha256_hex, blake3_hex, "
                        "blob_hash, mtime_ns, version_id"
                        ") SELECT ?, path, mode, size_bytes, sha256_hex, blake3_hex, "
                        "blob_hash, mtime_ns, version_id "
                        "FROM snapshot_files WHERE rev = ? AND version_id IS NOT NULL",
                        (new_rev, head),
                    )
                    if excluded_paths:
                        conn.executemany(
                            "DELETE FROM snapshot_files WHERE rev = ? AND path = ?",
                            [(new_rev, p) for p in excluded_paths],
                        )

                created_versions: set[str] = set()
                new_blob_refs: Counter[str] = Counter()

                # Upgrade any inherited legacy v1 rows (only on first commit after v1->v2).
                if head > 0 and legacy_parent_paths:
                    legacy_to_keep = [p for p in legacy_parent_paths if p not in excluded_paths]
                    if legacy_to_keep:
                        legacy_tree = self._load_tree_locked(conn, head)
                        legacy_rows: list[tuple[Any, ...]] = []
                        for lp in legacy_to_keep:
                            lspec = legacy_tree[lp]
                            lvid = _compute_file_version_id(lspec)
                            lzst = (
                                _encode_file_version_chunks(lspec.chunks) if lspec.chunks else b""
                            )
                            self._ensure_file_version_locked(
                                conn,
                                spec=lspec,
                                version_id=lvid,
                                chunks_zstd=lzst,
                                created_versions=created_versions,
                                new_blob_refs=new_blob_refs,
                            )
                            legacy_rows.append(
                                (
                                    new_rev,
                                    lspec.path,
                                    lspec.mode,
                                    lspec.size_bytes,
                                    lspec.sha256_hex,
                                    lspec.blake3_hex,
                                    lspec.blob_hash,
                                    lspec.mtime_ns,
                                    lvid,
                                )
                            )
                        conn.executemany(
                            "INSERT INTO snapshot_files ("
                            "rev, path, mode, size_bytes, sha256_hex, blake3_hex, "
                            "blob_hash, mtime_ns, version_id"
                            ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                            legacy_rows,
                        )

                # Upsert dirty file_versions and insert dirty snapshot_files rows (O(dirty_files)).
                dirty_rows: list[tuple[Any, ...]] = []
                for entry in prepared.files:
                    spec = entry.spec
                    self._ensure_file_version_locked(
                        conn,
                        spec=spec,
                        version_id=entry.version_id,
                        chunks_zstd=entry.chunks_zstd,
                        created_versions=created_versions,
                        new_blob_refs=new_blob_refs,
                    )
                    dirty_rows.append(
                        (
                            new_rev,
                            spec.path,
                            spec.mode,
                            spec.size_bytes,
                            spec.sha256_hex,
                            spec.blake3_hex,
                            spec.blob_hash,
                            spec.mtime_ns,
                            entry.version_id,
                        )
                    )
                if dirty_rows:
                    conn.executemany(
                        "INSERT INTO snapshot_files ("
                        "rev, path, mode, size_bytes, sha256_hex, blake3_hex, "
                        "blob_hash, mtime_ns, version_id"
                        ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                        dirty_rows,
                    )

                self._bump_rev_version_and_blob_refs_locked(conn, new_rev, new_blob_refs)

                if prepared.canonical_nbt_blobs:
                    conn.executemany(
                        "UPDATE blobs SET codec = ?, raw_size = ? WHERE hash = ?",
                        [
                            (BLOB_CODEC_CANONICAL_NBT, rsz, digest)
                            for digest, rsz in prepared.canonical_nbt_blobs.items()
                        ],
                    )

                tree_digest = self._compute_rev_tree_digest_locked(conn, new_rev)
                conn.execute(
                    "UPDATE snapshots SET tree_digest = ? WHERE rev = ?",
                    (tree_digest, new_rev),
                )

                etag = _format_snapshot_etag(new_rev, tree_digest)
                summary = SnapshotSummary(
                    rev=new_rev,
                    parent_rev=head,
                    host_epoch=prepared.host_epoch,
                    host_id=prepared.host_id,
                    actor=prepared.actor,
                    kind=prepared.kind,
                    note=prepared.note,
                    tree_digest=tree_digest,
                    file_count=next_file_count,
                    total_raw_bytes=next_total_bytes,
                    raw_bytes_equivalent=prepared.raw_bytes_equivalent,
                    uploaded_bytes=prepared.uploaded_bytes,
                    changed_files=len(prepared.files),
                    deleted_files=deleted_count,
                    created_at=created_at,
                    etag=etag,
                )
                if include_files:
                    loaded_tree = self._load_tree_locked(conn, new_rev)
                    result_files = [loaded_tree[p] for p in sorted(loaded_tree)]
                else:
                    result_files = []
                detail = SnapshotDetailResponse(summary=summary, files=result_files)

                now_ts = time.time()
                # F-05: Epoch-boundary auto-pinning (24h TTL), deduplicated on tree_digest change.
                if prev_meta is not None:
                    prev_host_id = str(prev_meta["host_id"])
                    prev_epoch = int(prev_meta["host_epoch"])
                    prev_digest = str(prev_meta["tree_digest"])
                    if (
                        (
                            prev_host_id != detail.summary.host_id
                            or prev_epoch != prepared.host_epoch
                        )
                        and detail.summary.tree_digest != prev_digest
                    ):
                        self._pin_snapshot_durable_locked(
                            conn,
                            head,
                            pinned_until=now_ts + DEFAULT_EPOCH_PIN_TTL_SECONDS,
                            reason="epoch_boundary",
                            now_ts=now_ts,
                        )
                # F-05: Daily anchor auto-pin (7d TTL, once/24h) when retain_snapshots >= 2.
                if self._retain_snapshots >= 2 and detail.summary.file_count > 0:
                    recent_anchor = conn.execute(
                        "SELECT 1 FROM snapshots "
                        "WHERE pin_reason = 'daily_anchor' AND pinned_until > ? LIMIT 1",
                        (now_ts + (DEFAULT_DAILY_ANCHOR_TTL_SECONDS - 86_400.0),),
                    ).fetchone()
                    if recent_anchor is None:
                        self._pin_snapshot_durable_locked(
                            conn,
                            new_rev,
                            pinned_until=now_ts + DEFAULT_DAILY_ANCHOR_TTL_SECONDS,
                            reason="daily_anchor",
                            now_ts=now_ts,
                        )
                pruned_revs = self._prune_excess_snapshots_locked(conn, now_ts)
                conn.execute("COMMIT")
                self._maybe_checkpoint_locked(conn)
            except BaseException:
                with contextlib.suppress(sqlite3.Error):
                    conn.execute("ROLLBACK")
                raise

        if pruned_revs:
            self._cache_evict(pruned_revs)
        if include_files:
            self._cache_put(detail, detail.summary.etag)
        return detail

    def commit_snapshot_sync(
        self,
        *,
        base_rev: int,
        host_epoch: int,
        host_id: str,
        files: Sequence[SnapshotFileSpec],
        deleted: Sequence[str] = (),
        actor: str = "",
        kind: SnapshotKind = "commit",
        note: str = "",
        raw_bytes_equivalent: int = 0,
        uploaded_bytes: int = 0,
        bypass_host_policy: bool = False,
        include_files: bool = True,
        verified_fixed_4k: frozenset[tuple[str, int, str, tuple[tuple[int, int, str], ...]]]
        | None = None,
    ) -> SnapshotDetailResponse:
        """Atomically commit a new snapshot revision synchronously under ``_write_lock``.

        Designed to be invoked directly inside
        ``session_store.run_if_active_host(token, ..., expected_epoch=...)`` so
        the global lock order holds strictly without epoch TOCTOU (Amendment #2).
        """
        prepared = self._prepare_commit_inputs(
            base_rev=base_rev,
            host_epoch=host_epoch,
            host_id=host_id,
            files=files,
            deleted=deleted,
            actor=actor,
            kind=kind,
            note=note,
            raw_bytes_equivalent=raw_bytes_equivalent,
            uploaded_bytes=uploaded_bytes,
            bypass_host_policy=bypass_host_policy,
        )
        return self._commit_prepared_sync(
            prepared,
            include_files=include_files,
            verified_fixed_4k=verified_fixed_4k,
        )

    async def commit_snapshot(
        self,
        *,
        base_rev: int,
        host_epoch: int,
        host_id: str,
        files: Sequence[SnapshotFileSpec],
        deleted: Sequence[str] = (),
        actor: str = "",
        kind: SnapshotKind = "commit",
        note: str = "",
        raw_bytes_equivalent: int = 0,
        uploaded_bytes: int = 0,
        bypass_host_policy: bool = False,
        commit_guard: CommitGuard | None = None,
        include_files: bool = True,
        verified_fixed_4k: frozenset[tuple[str, int, str, tuple[tuple[int, int, str], ...]]]
        | None = None,
    ) -> SnapshotDetailResponse:
        """2-phase async commit: validates/encodes outside ``commit_guard``, commits inside it."""
        prepared = await anyio.to_thread.run_sync(
            functools.partial(
                self._prepare_commit_inputs,
                base_rev=base_rev,
                host_epoch=host_epoch,
                host_id=host_id,
                files=files,
                deleted=deleted,
                actor=actor,
                kind=kind,
                note=note,
                raw_bytes_equivalent=raw_bytes_equivalent,
                uploaded_bytes=uploaded_bytes,
                bypass_host_policy=bypass_host_policy,
            )
        )
        fn = functools.partial(
            self._commit_prepared_sync,
            prepared,
            include_files=include_files,
            verified_fixed_4k=verified_fixed_4k,
        )
        if commit_guard is not None:
            result = await commit_guard(fn)
            if not isinstance(result, SnapshotDetailResponse):
                raise SnapshotStoreError("commit_guard returned unexpected snapshot result.")
            return result
        return await anyio.to_thread.run_sync(fn)

    async def get_snapshot_summary(self, rev: int | None = None) -> SnapshotSummary:
        """Return only the lightweight ``SnapshotSummary`` for ``rev`` (latest when ``None``)."""
        if rev is not None:
            _validate_int_bound(rev, name="rev", minimum=1)

        def _fetch_summary() -> SnapshotSummary:
            with self._write_lock:
                conn = self._ensure_open_locked()
                target_rev = self._head_rev_locked(conn) if rev is None else rev
                if target_rev == 0:
                    raise SnapshotNotFoundError("No snapshots have been committed yet.")
                row = conn.execute(
                    "SELECT rev, parent_rev, host_epoch, host_id, actor, kind, note, "
                    "tree_digest, file_count, total_raw_bytes, raw_bytes_equivalent, "
                    "uploaded_bytes, changed_files, deleted_files, created_at "
                    "FROM snapshots WHERE rev = ?",
                    (target_rev,),
                ).fetchone()
                if row is None:
                    raise SnapshotNotFoundError(f"Snapshot rev {target_rev} not found.")
                return self._row_to_summary(row)

        return await anyio.to_thread.run_sync(_fetch_summary)

    async def get_snapshot(
        self,
        rev: int | None = None,
    ) -> tuple[SnapshotDetailResponse, str]:
        """Return ``(SnapshotDetailResponse, etag)`` for ``rev`` (latest when ``None``)."""
        if rev is not None:
            _validate_int_bound(rev, name="rev", minimum=1)
            with self._cache_lock:
                cached = self._snapshot_cache.get(rev)
                if cached is not None:
                    self._snapshot_cache.move_to_end(rev)
                    return cached

        def _fetch() -> tuple[SnapshotDetailResponse, str]:
            with self._write_lock:
                conn = self._ensure_open_locked()
                target_rev = self._head_rev_locked(conn) if rev is None else rev
                if target_rev == 0:
                    raise SnapshotNotFoundError("No snapshots have been committed yet.")
                if rev is None:
                    with self._cache_lock:
                        cached_head = self._snapshot_cache.get(target_rev)
                        if cached_head is not None:
                            self._snapshot_cache.move_to_end(target_rev)
                            return cached_head
                row = conn.execute(
                    "SELECT rev, parent_rev, host_epoch, host_id, actor, kind, note, "
                    "tree_digest, file_count, total_raw_bytes, raw_bytes_equivalent, "
                    "uploaded_bytes, changed_files, deleted_files, created_at "
                    "FROM snapshots WHERE rev = ?",
                    (target_rev,),
                ).fetchone()
                if row is None:
                    raise SnapshotNotFoundError(f"Snapshot rev {target_rev} not found.")
                summary = self._row_to_summary(row)
                tree = self._load_tree_locked(conn, target_rev)
                detail = SnapshotDetailResponse(
                    summary=summary,
                    files=[tree[p] for p in sorted(tree)],
                )
                return detail, summary.etag

        detail, etag = await anyio.to_thread.run_sync(_fetch)
        self._cache_put(detail, etag)
        return detail, etag

    async def get_snapshot_delta(
        self,
        base_rev: int,
        target_rev: int | None = None,
    ) -> SnapshotDeltaResponse:
        """Return added/modified files and deleted paths from ``base_rev`` to ``target_rev``."""
        _validate_int_bound(base_rev, name="base_rev", minimum=0)
        if target_rev is not None:
            _validate_int_bound(target_rev, name="target_rev", minimum=1)

        def _compute_delta() -> SnapshotDeltaResponse:
            with self._write_lock:
                conn = self._ensure_open_locked()
                eff_target = self._head_rev_locked(conn) if target_rev is None else target_rev
                if eff_target == 0:
                    raise SnapshotNotFoundError("No snapshots have been committed yet.")
                target_row = conn.execute(
                    "SELECT rev, parent_rev, host_epoch, host_id, actor, kind, note, "
                    "tree_digest, file_count, total_raw_bytes, raw_bytes_equivalent, "
                    "uploaded_bytes, changed_files, deleted_files, created_at "
                    "FROM snapshots WHERE rev = ?",
                    (eff_target,),
                ).fetchone()
                if target_row is None:
                    raise SnapshotNotFoundError(f"Snapshot rev {eff_target} not found.")
                if base_rev > 0:
                    base_exists = conn.execute(
                        "SELECT 1 FROM snapshots WHERE rev = ?", (base_rev,)
                    ).fetchone()
                    if base_exists is None:
                        raise SnapshotNotFoundError(f"Snapshot rev {base_rev} not found.")

                summary = self._row_to_summary(target_row)
                if base_rev == eff_target:
                    return SnapshotDeltaResponse(
                        base_rev=base_rev,
                        summary=summary,
                        files=[],
                        deleted=[],
                    )

                base_rows: dict[str, sqlite3.Row] = {}
                if base_rev > 0:
                    for brow in conn.execute(
                        "SELECT path, mode, size_bytes, sha256_hex, blake3_hex, "
                        "       blob_hash, mtime_ns, version_id "
                        "FROM snapshot_files WHERE rev = ?",
                        (base_rev,),
                    ).fetchall():
                        base_rows[str(brow["path"])] = brow

                target_rows = conn.execute(
                    "SELECT path, mode, size_bytes, sha256_hex, blake3_hex, "
                    "       blob_hash, mtime_ns, version_id "
                    "FROM snapshot_files WHERE rev = ? ORDER BY path ASC",
                    (eff_target,),
                ).fetchall()

                target_paths: set[str] = set()
                changed_specs: list[SnapshotFileSpec] = []
                for trow in target_rows:
                    path = str(trow["path"])
                    target_paths.add(path)
                    brow = base_rows.get(path)
                    if brow is None:
                        changed_specs.append(
                            self._load_file_spec_lazy_locked(conn, eff_target, trow)
                        )
                        continue
                    # Fast O(1) skip when both rows share the same deduplicated file_version!
                    if (
                        brow["version_id"] is not None
                        and trow["version_id"] is not None
                        and brow["version_id"] == trow["version_id"]
                        and int(brow["mtime_ns"]) == int(trow["mtime_ns"])
                    ):
                        continue
                    tspec = self._load_file_spec_lazy_locked(conn, eff_target, trow)
                    if brow["version_id"] is not None and trow["version_id"] is not None:
                        changed_specs.append(tspec)
                    else:
                        bspec = self._load_file_spec_lazy_locked(conn, base_rev, brow)
                        if bspec != tspec:
                            changed_specs.append(tspec)

                deleted_paths = sorted(p for p in base_rows if p not in target_paths)
                return SnapshotDeltaResponse(
                    base_rev=base_rev,
                    summary=summary,
                    files=changed_specs,
                    deleted=deleted_paths,
                )

        return await anyio.to_thread.run_sync(_compute_delta)

    async def iter_snapshot_manifest_zstd(
        self,
        rev: int | None = None,
        *,
        chunk_size: int = DEFAULT_COLD_ARCHIVE_CHUNK_SIZE,
        zstd_level: int = DEFAULT_ZSTD_LEVEL,
    ) -> AsyncIterator[bytes]:
        """Stream a ``zstd``-compressed ``SnapshotDetailResponse`` JSON manifest in bounded RAM."""
        if rev is not None:
            _validate_int_bound(rev, name="rev", minimum=1)
        _validate_int_bound(chunk_size, name="chunk_size", minimum=1024)

        if self._manifest_zstd_semaphore.locked():
            raise ManifestStreamBusyError(
                "Too many concurrent manifest.zst streams in progress; please retry."
            )
        await self._manifest_zstd_semaphore.acquire()

        pinned_holder: list[int | None] = [None]

        def _pin_and_load_summary() -> tuple[int, SnapshotSummary]:
            with self._write_lock:
                conn = self._ensure_open_locked()
                target_rev = self._head_rev_locked(conn) if rev is None else rev
                if target_rev == 0:
                    raise SnapshotNotFoundError("No snapshots have been committed yet.")
                row = conn.execute(
                    "SELECT rev, parent_rev, host_epoch, host_id, actor, kind, note, "
                    "tree_digest, file_count, total_raw_bytes, raw_bytes_equivalent, "
                    "uploaded_bytes, changed_files, deleted_files, created_at "
                    "FROM snapshots WHERE rev = ?",
                    (target_rev,),
                ).fetchone()
                if row is None:
                    raise SnapshotNotFoundError(f"Snapshot rev {target_rev} not found.")
                with self._pin_lock:
                    self._pinned_revs[target_rev] = self._pinned_revs.get(target_rev, 0) + 1
                    pinned_holder[0] = target_rev
                return target_rev, self._row_to_summary(row)

        try:
            pinned_rev, summary = await anyio.to_thread.run_sync(_pin_and_load_summary)
            zstd = _import_zstandard()
            compressor = zstd.ZstdCompressor(level=zstd_level).compressobj()

            def _compress(raw: bytes) -> bytes:
                return bytes(compressor.compress(raw)) if raw else b""

            prefix = b'{"summary":' + summary.model_dump_json().encode("utf-8") + b',"files":['
            out = await anyio.to_thread.run_sync(_compress, prefix)
            for pos in range(0, len(out), chunk_size):
                yield out[pos : pos + chunk_size]

            last_path: str | None = None
            emitted_any = False

            def _fetch_batch(after_path: str | None) -> list[SnapshotFileSpec]:
                with self._write_lock:
                    conn = self._ensure_open_locked()
                    if after_path is None:
                        rows = conn.execute(
                            "SELECT sf.path, sf.mode, sf.size_bytes, sf.sha256_hex, "
                            "       sf.blake3_hex, sf.blob_hash, sf.mtime_ns, sf.version_id, "
                            "       fv.chunk_count, fv.chunks_zstd "
                            "FROM snapshot_files sf "
                            "LEFT JOIN file_versions fv ON sf.version_id = fv.version_id "
                            "WHERE sf.rev = ? ORDER BY sf.path ASC LIMIT ?",
                            (pinned_rev, _MANIFEST_STREAM_FILE_BATCH),
                        ).fetchall()
                    else:
                        rows = conn.execute(
                            "SELECT sf.path, sf.mode, sf.size_bytes, sf.sha256_hex, "
                            "       sf.blake3_hex, sf.blob_hash, sf.mtime_ns, sf.version_id, "
                            "       fv.chunk_count, fv.chunks_zstd "
                            "FROM snapshot_files sf "
                            "LEFT JOIN file_versions fv ON sf.version_id = fv.version_id "
                            "WHERE sf.rev = ? AND sf.path > ? ORDER BY sf.path ASC LIMIT ?",
                            (pinned_rev, after_path, _MANIFEST_STREAM_FILE_BATCH),
                        ).fetchall()
                    return [
                        self._load_file_spec_from_row_locked(conn, pinned_rev, r) for r in rows
                    ]

            while True:
                batch = await anyio.to_thread.run_sync(_fetch_batch, last_path)
                if not batch:
                    break
                last_path = batch[-1].path
                for spec in batch:
                    item_raw = (b"," if emitted_any else b"") + spec.model_dump_json().encode(
                        "utf-8"
                    )
                    emitted_any = True
                    comp = await anyio.to_thread.run_sync(_compress, item_raw)
                    for pos in range(0, len(comp), chunk_size):
                        yield comp[pos : pos + chunk_size]

            def _finish() -> bytes:
                return bytes(compressor.compress(b"]}")) + bytes(compressor.flush())

            tail = await anyio.to_thread.run_sync(_finish)
            for pos in range(0, len(tail), chunk_size):
                yield tail[pos : pos + chunk_size]
        finally:
            with anyio.CancelScope(shield=True):
                if pinned_holder[0] is not None:
                    self._unpin_rev(pinned_holder[0])
                    pinned_holder[0] = None
                self._manifest_zstd_semaphore.release()

    async def list_snapshots(
        self,
        limit: int = 50,
        *,
        offset: int = 0,
    ) -> SnapshotListResponse:
        """Return newest-first paginated snapshot summaries."""
        _validate_int_bound(limit, name="limit", minimum=1)
        _validate_int_bound(offset, name="offset", minimum=0)
        capped_limit = min(limit, _MAX_LIST_LIMIT)

        def _list() -> SnapshotListResponse:
            with self._write_lock:
                conn = self._ensure_open_locked()
                head = self._head_rev_locked(conn)
                total_row = conn.execute("SELECT COUNT(*) AS cnt FROM snapshots").fetchone()
                total = int(total_row["cnt"]) if total_row is not None else 0
                rows = conn.execute(
                    "SELECT rev, parent_rev, host_epoch, host_id, actor, kind, note, "
                    "tree_digest, file_count, total_raw_bytes, raw_bytes_equivalent, "
                    "uploaded_bytes, changed_files, deleted_files, created_at "
                    "FROM snapshots ORDER BY rev DESC LIMIT ? OFFSET ?",
                    (capped_limit, offset),
                ).fetchall()
                summaries = [self._row_to_summary(r) for r in rows]
                return SnapshotListResponse(head_rev=head, snapshots=summaries, total=total)

        return await anyio.to_thread.run_sync(_list)

    async def diff_snapshots(self, rev_a: int, rev_b: int) -> SnapshotDiffResponse:
        """Compute added, modified, deleted files and estimated delta bytes between two revs."""
        _validate_int_bound(rev_a, name="rev_a", minimum=0)
        _validate_int_bound(rev_b, name="rev_b", minimum=0)

        def _chunk_blob_bytes(chunk: SnapshotChunkSpec) -> int:
            return (
                chunk.raw_size
                if chunk.codec == BLOB_CODEC_CANONICAL_NBT
                else chunk.payload_size
            )

        def _diff() -> SnapshotDiffResponse:
            chunked_modes = ("anvil_mca", "fixed_4k", "fixed_64k")
            with self._write_lock:
                conn = self._ensure_open_locked()
                for target_rev in (rev_a, rev_b):
                    if target_rev > 0:
                        exists = conn.execute(
                            "SELECT 1 FROM snapshots WHERE rev = ?", (target_rev,)
                        ).fetchone()
                        if exists is None:
                            raise SnapshotNotFoundError(f"Snapshot rev {target_rev} not found.")
                rows_a: dict[str, sqlite3.Row] = {}
                if rev_a > 0:
                    for r in conn.execute(
                        "SELECT path, mode, size_bytes, sha256_hex, blake3_hex, "
                        "       blob_hash, mtime_ns, version_id "
                        "FROM snapshot_files WHERE rev = ?",
                        (rev_a,),
                    ).fetchall():
                        rows_a[str(r["path"])] = r

                rows_b_list = (
                    conn.execute(
                        "SELECT path, mode, size_bytes, sha256_hex, blake3_hex, "
                        "       blob_hash, mtime_ns, version_id "
                        "FROM snapshot_files WHERE rev = ? ORDER BY path ASC",
                        (rev_b,),
                    ).fetchall()
                    if rev_b > 0
                    else []
                )

                rows_b_paths = {str(r["path"]) for r in rows_b_list}
                deleted = sorted(path for path in rows_a if path not in rows_b_paths)
                added: list[SnapshotDiffEntry] = []
                modified: list[SnapshotDiffEntry] = []

                for rb in rows_b_list:
                    path = str(rb["path"])
                    ra = rows_a.get(path)
                    if (
                        ra is not None
                        and ra["version_id"] is not None
                        and rb["version_id"] is not None
                        and ra["version_id"] == rb["version_id"]
                    ):
                        continue

                    fb = self._load_file_spec_lazy_locked(conn, rev_b, rb)
                    if ra is None:
                        if fb.mode in chunked_modes:
                            unique_bytes: dict[str, int] = {}
                            for chunk in fb.chunks:
                                if chunk.blob_hash != EMPTY_BLAKE3:
                                    unique_bytes[chunk.blob_hash] = _chunk_blob_bytes(chunk)
                            chunk_count = len(fb.chunks)
                            delta = sum(unique_bytes.values())
                        else:
                            chunk_count = 1 if fb.size_bytes > 0 else 0
                            delta = fb.size_bytes
                        added.append(
                            SnapshotDiffEntry(
                                path=path,
                                mode=fb.mode,
                                old_size_bytes=None,
                                new_size_bytes=fb.size_bytes,
                                changed_chunks=chunk_count,
                                delta_bytes=delta,
                            )
                        )
                        continue

                    fa = self._load_file_spec_lazy_locked(conn, rev_a, ra)
                    if fa.mode == fb.mode and fb.mode in chunked_modes:
                        slots_a = {
                            c.slot_idx: (
                                c.compression_type,
                                c.timestamp_sec,
                                c.payload_size,
                                c.blob_hash,
                                c.codec,
                                c.raw_size,
                            )
                            for c in fa.chunks
                        }
                        slots_b = {
                            c.slot_idx: (
                                c.compression_type,
                                c.timestamp_sec,
                                c.payload_size,
                                c.blob_hash,
                                c.codec,
                                c.raw_size,
                            )
                            for c in fb.chunks
                        }
                        if (
                            fa.size_bytes == fb.size_bytes
                            and fa.blake3_hex == fb.blake3_hex
                            and slots_a == slots_b
                        ):
                            continue
                        hashes_a = {c.blob_hash for c in fa.chunks}
                        changed = 0
                        new_blobs: dict[str, int] = {}
                        for idx in set(slots_a) | set(slots_b):
                            va = slots_a.get(idx)
                            vb = slots_b.get(idx)
                            if va != vb:
                                changed += 1
                                if (
                                    vb is not None
                                    and vb[3] != EMPTY_BLAKE3
                                    and vb[3] not in hashes_a
                                ):
                                    new_blobs[vb[3]] = (
                                        vb[5] if vb[4] == BLOB_CODEC_CANONICAL_NBT else vb[2]
                                    )
                        modified.append(
                            SnapshotDiffEntry(
                                path=path,
                                mode=fb.mode,
                                old_size_bytes=fa.size_bytes,
                                new_size_bytes=fb.size_bytes,
                                changed_chunks=changed,
                                delta_bytes=sum(new_blobs.values()),
                            )
                        )
                    elif (
                        fa.mode != fb.mode
                        or fa.size_bytes != fb.size_bytes
                        or fa.blake3_hex != fb.blake3_hex
                        or fa.blob_hash != fb.blob_hash
                    ):
                        if fb.mode in chunked_modes:
                            unique_bytes = {
                                c.blob_hash: _chunk_blob_bytes(c)
                                for c in fb.chunks
                                if c.blob_hash != EMPTY_BLAKE3
                            }
                            changed = len(fb.chunks)
                            delta = sum(unique_bytes.values())
                        else:
                            changed = 1 if fb.size_bytes > 0 else 0
                            delta = fb.size_bytes
                        modified.append(
                            SnapshotDiffEntry(
                                path=path,
                                mode=fb.mode,
                                old_size_bytes=fa.size_bytes,
                                new_size_bytes=fb.size_bytes,
                                changed_chunks=changed,
                                delta_bytes=delta,
                            )
                        )

            total_changed_chunks = sum(e.changed_chunks for e in added) + sum(
                e.changed_chunks for e in modified
            )
            total_delta_bytes = sum(e.delta_bytes for e in added) + sum(
                e.delta_bytes for e in modified
            )
            return SnapshotDiffResponse(
                rev_a=rev_a,
                rev_b=rev_b,
                added=added,
                modified=modified,
                deleted=deleted,
                changed_chunks=total_changed_chunks,
                estimated_delta_bytes=total_delta_bytes,
            )

        return await anyio.to_thread.run_sync(_diff)

    async def rollback_snapshot(
        self,
        target_rev: int,
        *,
        actor: str,
        note: str | None = None,
        host_id: str | None = None,
        host_epoch: int | None = None,
        commit_guard: CommitGuard | None = None,
        include_files: bool = True,
    ) -> SnapshotDetailResponse:
        """Non-destructively commit ``head_rev + 1`` mirroring ``target_rev``'s tree."""
        _validate_int_bound(target_rev, name="target_rev", minimum=1)
        if not isinstance(actor, str) or not actor.strip():
            raise SnapshotValidationError("actor must be a non-empty string.")
        if host_epoch is not None:
            _validate_int_bound(host_epoch, name="host_epoch", minimum=0)
        resolved_note = note if note is not None else f"Rollback to rev {target_rev}"
        if len(resolved_note) > 512:
            raise SnapshotValidationError("note must be at most 512 characters.")
        cleaned_actor = actor.strip()
        cleaned_host = host_id.strip() if host_id and host_id.strip() else cleaned_actor

        def _rollback() -> SnapshotDetailResponse:
            pruned_revs: list[int] = []
            with self._write_lock:
                conn = self._ensure_open_locked()
                conn.execute("BEGIN IMMEDIATE")
                try:
                    target_snap = conn.execute(
                        "SELECT tree_digest FROM snapshots WHERE rev = ?", (target_rev,)
                    ).fetchone()
                    if target_snap is None:
                        raise SnapshotNotFoundError(f"Snapshot rev {target_rev} not found.")
                    head = self._head_rev_locked(conn)
                    max_ep = self._max_epoch_locked(conn)
                    if host_epoch is not None and host_epoch < max_ep:
                        raise EpochStaleError(host_epoch, max_ep)
                    effective_epoch = host_epoch if host_epoch is not None else max_ep

                    target_rows = conn.execute(
                        "SELECT path, size_bytes, mtime_ns, version_id "
                        "FROM snapshot_files WHERE rev = ?",
                        (target_rev,),
                    ).fetchall()
                    _validate_no_ancestor_collisions(
                        {str(r["path"]).casefold(): str(r["path"]) for r in target_rows}
                    )
                    target_file_count = len(target_rows)
                    target_total_bytes = sum(int(r["size_bytes"]) for r in target_rows)
                    if target_total_bytes > MAX_SQLITE_INT64:
                        raise SnapshotValidationError(
                            "Snapshot total_raw_bytes exceeds maximum 64-bit integer limit."
                        )
                    if (
                        self._max_world_files is not None
                        and target_file_count > self._max_world_files
                    ):
                        raise BlobQuotaExceededError(
                            f"Snapshot file count ({target_file_count}) exceeds configured "
                            f"max_world_files quota ({self._max_world_files} files)."
                        )
                    if (
                        self._max_world_bytes is not None
                        and target_total_bytes > self._max_world_bytes
                    ):
                        raise BlobQuotaExceededError(
                            f"Snapshot aggregate size ({target_total_bytes} bytes) exceeds "
                            f"configured max_world_bytes quota ({self._max_world_bytes} bytes)."
                        )

                    head_meta: dict[str, tuple[str | None, int]] = {}
                    if head > 0:
                        for hr in conn.execute(
                            "SELECT path, version_id, mtime_ns FROM snapshot_files WHERE rev = ?",
                            (head,),
                        ):
                            head_meta[str(hr["path"])] = (
                                str(hr["version_id"]) if hr["version_id"] is not None else None,
                                int(hr["mtime_ns"]),
                            )

                    target_paths: set[str] = set()
                    has_legacy_target = False
                    changed_files = 0
                    for tr in target_rows:
                        tp = str(tr["path"])
                        target_paths.add(tp)
                        t_vid = str(tr["version_id"]) if tr["version_id"] is not None else None
                        t_mtime = int(tr["mtime_ns"])
                        if t_vid is None:
                            has_legacy_target = True
                        hm = head_meta.get(tp)
                        if hm is None:
                            changed_files += 1
                        elif t_vid is not None and hm[0] is not None:
                            if t_vid != hm[0] or t_mtime != hm[1]:
                                changed_files += 1
                        else:
                            has_legacy_target = True
                    deleted_files = sum(1 for p in head_meta if p not in target_paths)

                    if has_legacy_target:
                        target_tree_cmp = self._load_tree_locked(conn, target_rev)
                        head_tree_cmp = self._load_tree_locked(conn, head)
                        changed_files = sum(
                            1
                            for path, spec in target_tree_cmp.items()
                            if path not in head_tree_cmp or head_tree_cmp[path] != spec
                        )

                    new_rev = head + 1
                    created_at = _utc_now_iso()
                    tree_digest = str(target_snap["tree_digest"])
                    conn.execute(
                        "INSERT INTO snapshots ("
                        "rev, parent_rev, host_epoch, host_id, actor, kind, note, tree_digest, "
                        "file_count, total_raw_bytes, raw_bytes_equivalent, uploaded_bytes, "
                        "changed_files, deleted_files, created_at"
                        ") VALUES (?, ?, ?, ?, ?, 'rollback', ?, ?, ?, ?, 0, 0, ?, ?, ?)",
                        (
                            new_rev,
                            head,
                            effective_epoch,
                            cleaned_host,
                            cleaned_actor,
                            resolved_note,
                            tree_digest,
                            target_file_count,
                            target_total_bytes,
                            changed_files,
                            deleted_files,
                            created_at,
                        ),
                    )

                    # Copy all schema-v2 rows directly in SQL.
                    conn.execute(
                        "INSERT INTO snapshot_files ("
                        "rev, path, mode, size_bytes, sha256_hex, blake3_hex, "
                        "blob_hash, mtime_ns, version_id"
                        ") SELECT ?, path, mode, size_bytes, sha256_hex, blake3_hex, "
                        "blob_hash, mtime_ns, version_id "
                        "FROM snapshot_files WHERE rev = ? AND version_id IS NOT NULL",
                        (new_rev, target_rev),
                    )

                    created_versions: set[str] = set()
                    new_blob_refs: Counter[str] = Counter()
                    legacy_rows_to_convert = [
                        str(r["path"]) for r in target_rows if r["version_id"] is None
                    ]
                    if legacy_rows_to_convert:
                        legacy_tree = self._load_tree_locked(conn, target_rev)
                        conv_rows: list[tuple[Any, ...]] = []
                        for lp in legacy_rows_to_convert:
                            lspec = legacy_tree[lp]
                            lvid = _compute_file_version_id(lspec)
                            lzst = (
                                _encode_file_version_chunks(lspec.chunks) if lspec.chunks else b""
                            )
                            self._ensure_file_version_locked(
                                conn,
                                spec=lspec,
                                version_id=lvid,
                                chunks_zstd=lzst,
                                created_versions=created_versions,
                                new_blob_refs=new_blob_refs,
                            )
                            conv_rows.append(
                                (
                                    new_rev,
                                    lspec.path,
                                    lspec.mode,
                                    lspec.size_bytes,
                                    lspec.sha256_hex,
                                    lspec.blake3_hex,
                                    lspec.blob_hash,
                                    lspec.mtime_ns,
                                    lvid,
                                )
                            )
                        conn.executemany(
                            "INSERT INTO snapshot_files ("
                            "rev, path, mode, size_bytes, sha256_hex, blake3_hex, "
                            "blob_hash, mtime_ns, version_id"
                            ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                            conv_rows,
                        )

                    self._bump_rev_version_and_blob_refs_locked(conn, new_rev, new_blob_refs)

                    etag = _format_snapshot_etag(new_rev, tree_digest)
                    summary = SnapshotSummary(
                        rev=new_rev,
                        parent_rev=head,
                        host_epoch=effective_epoch,
                        host_id=cleaned_host,
                        actor=cleaned_actor,
                        kind="rollback",
                        note=resolved_note,
                        tree_digest=tree_digest,
                        file_count=target_file_count,
                        total_raw_bytes=target_total_bytes,
                        raw_bytes_equivalent=0,
                        uploaded_bytes=0,
                        changed_files=changed_files,
                        deleted_files=deleted_files,
                        created_at=created_at,
                        etag=etag,
                    )
                    if include_files:
                        loaded_tree = self._load_tree_locked(conn, new_rev)
                        result_files = [loaded_tree[p] for p in sorted(loaded_tree)]
                    else:
                        result_files = []
                    detail = SnapshotDetailResponse(summary=summary, files=result_files)

                    pruned_revs = self._prune_excess_snapshots_locked(conn, time.time())
                    conn.execute("COMMIT")
                    self._maybe_checkpoint_locked(conn)
                except BaseException:
                    with contextlib.suppress(sqlite3.Error):
                        conn.execute("ROLLBACK")
                    raise

            if pruned_revs:
                self._cache_evict(pruned_revs)
            if include_files:
                self._cache_put(detail, detail.summary.etag)
            return detail

        if commit_guard is not None:
            result = await commit_guard(_rollback)
            if not isinstance(result, SnapshotDetailResponse):
                raise SnapshotStoreError("commit_guard returned unexpected rollback result.")
            return result
        return await anyio.to_thread.run_sync(_rollback)

    def _sweep_obsolete_packs_sync(
        self,
        *,
        grace_seconds: float,
        now_ts: float,
    ) -> tuple[int, int]:
        """Delete eligible obsolete packs outside ``_write_lock``, then remove ``packs`` rows."""
        if self._pack_backend is None:
            return 0, 0
        pack_cutoff = now_ts - grace_seconds
        with self._write_lock:
            conn = self._ensure_open_locked()
            _, pinned_packs = self._collect_pinned_hashes_and_packs_locked(
                conn, self._pinned_rev_snapshot()
            )
            obsolete_rows = conn.execute(
                "SELECT p.pack_id, p.total_bytes FROM packs p "
                "WHERE p.obsolete_at IS NOT NULL "
                "  AND p.obsolete_at <= ? "
                "  AND NOT EXISTS (SELECT 1 FROM blobs b WHERE b.pack_id = p.pack_id)",
                (pack_cutoff,),
            ).fetchall()
            eligible = [
                (str(r["pack_id"]), int(r["total_bytes"]))
                for r in obsolete_rows
                if str(r["pack_id"]) not in pinned_packs
            ]

        if not eligible:
            return 0, 0

        deleted_ids: list[str] = []
        deleted_bytes = 0
        for pid, pbytes in eligible:
            try:
                self._pack_backend.delete_pack(pid)
            except PackBackendError:
                continue
            deleted_ids.append(pid)
            deleted_bytes += pbytes

        if deleted_ids:
            with self._write_lock:
                conn = self._ensure_open_locked()
                conn.execute("BEGIN IMMEDIATE")
                try:
                    for pid in deleted_ids:
                        conn.execute(
                            "DELETE FROM packs WHERE pack_id = ? "
                            "AND obsolete_at IS NOT NULL "
                            "AND NOT EXISTS (SELECT 1 FROM blobs WHERE pack_id = ?)",
                            (pid, pid),
                        )
                    conn.execute("COMMIT")
                except BaseException:
                    with contextlib.suppress(sqlite3.Error):
                        conn.execute("ROLLBACK")
                    raise
        return len(deleted_ids), deleted_bytes

    async def gc_unreferenced_blobs(
        self,
        grace_seconds: float = 60.0,
        *,
        dry_run: bool = False,
    ) -> GcResult:
        """Reclaim loose & packed orphan blobs and sweep eligible obsolete packs.

        Preserves Amendment #3 (``.trash/`` move-then-commit-then-unlink) for loose
        shards, updates ``packs.live_bytes`` / ``packs.blob_count`` / ``packs.obsolete_at``
        for packed orphans, protects all blobs in pinned revisions (including
        ``file_versions``), and honors ``presign_ttl + 60s`` grace before deleting
        obsolete S3/R2 packfiles.
        """
        eff_grace = _validate_non_negative_float(grace_seconds, name="grace_seconds")

        def _run_gc() -> GcResult:
            trash_to_unlink: list[Path] = []
            pruned_revs: list[int] = []
            now_ts = time.time()
            cutoff = now_ts - eff_grace

            with self._write_lock:
                conn = self._ensure_open_locked()
                conn.execute("BEGIN IMMEDIATE")
                try:
                    if not dry_run:
                        pruned_revs = self._prune_excess_snapshots_locked(conn, now_ts)

                    if eff_grace == 0.0:
                        rows = conn.execute(
                            "SELECT hash, size_bytes, pack_id, pack_wire_len FROM blobs "
                            "WHERE ref_count = 0 AND hash != ? AND created_at <= ?",
                            (EMPTY_BLAKE3, cutoff),
                        ).fetchall()
                    else:
                        rows = conn.execute(
                            "SELECT hash, size_bytes, pack_id, pack_wire_len FROM blobs "
                            "WHERE ref_count = 0 AND hash != ? AND created_at < ?",
                            (EMPTY_BLAKE3, cutoff),
                        ).fetchall()

                    pinned_hashes, _ = self._collect_pinned_hashes_and_packs_locked(
                        conn, self._pinned_rev_snapshot()
                    )

                    candidates: list[tuple[str, int, str | None, int]] = [
                        (
                            str(r["hash"]),
                            int(r["size_bytes"]),
                            str(r["pack_id"]) if r["pack_id"] is not None else None,
                            int(r["pack_wire_len"]) if r["pack_wire_len"] is not None else 0,
                        )
                        for r in rows
                        if str(r["hash"]) not in pinned_hashes
                    ]

                    early_result: GcResult | None = None
                    if dry_run or not candidates:
                        if pruned_revs:
                            conn.execute("COMMIT")
                        else:
                            conn.execute("ROLLBACK")
                        early_result = GcResult(
                            deleted_blobs=len(candidates),
                            reclaimed_bytes=sum(sz for _, sz, _, _ in candidates),
                            dry_run=dry_run,
                            hashes=tuple(h for h, _, _, _ in candidates),
                        )
                    else:
                        loose_candidates = [
                            (h, sz) for h, sz, pid, _ in candidates if pid is None
                        ]
                        packed_deltas: dict[str, list[int]] = {}
                        for _, _, pid, wlen in candidates:
                            if pid is not None:
                                acc = packed_deltas.setdefault(pid, [0, 0])
                                acc[0] += 1
                                acc[1] += wlen + _PACK_ENTRY_OVERHEAD_BYTES

                        moved: list[tuple[Path, Path]] = []
                        try:
                            if loose_candidates:
                                trash_dir = self._trash_dir_path()
                                trash_dir.mkdir(parents=True, exist_ok=True)
                                nonce = secrets.token_hex(8)
                                for digest, _ in loose_candidates:
                                    _, blob_path = self._resolve_blob_path(digest)
                                    trash_path = trash_dir / f"{digest}.{nonce}"
                                    if blob_path.exists() and not blob_path.is_symlink():
                                        os.replace(blob_path, trash_path)
                                        moved.append((blob_path, trash_path))

                            conn.executemany(
                                "DELETE FROM blobs WHERE hash = ? AND ref_count = 0",
                                [(digest,) for digest, _, _, _ in candidates],
                            )

                            for pid, (_del_cnt, del_bytes) in packed_deltas.items():
                                _decrement_pack_live_bytes_locked(conn, pid, del_bytes, now_ts)

                            conn.execute("COMMIT")
                            self._maybe_checkpoint_locked(conn)
                        except BaseException:
                            with contextlib.suppress(sqlite3.Error):
                                conn.execute("ROLLBACK")
                            for orig_path, trash_path in reversed(moved):
                                with contextlib.suppress(OSError):
                                    os.replace(trash_path, orig_path)
                            raise

                        trash_to_unlink = [tp for _, tp in moved]
                except BaseException:
                    with contextlib.suppress(sqlite3.Error):
                        if conn.in_transaction:
                            conn.execute("ROLLBACK")
                    raise

            if pruned_revs:
                self._cache_evict(pruned_revs)

            if not dry_run and self._pack_backend is not None:
                self._sweep_obsolete_packs_sync(
                    grace_seconds=self._default_pack_obsolete_grace(),
                    now_ts=now_ts,
                )

            if early_result is not None:
                return early_result

            # Unlink trashed files strictly OUTSIDE _write_lock.
            for trash_path in trash_to_unlink:
                unlink_quietly(trash_path)

            return GcResult(
                deleted_blobs=len(candidates),
                reclaimed_bytes=sum(sz for _, sz, _, _ in candidates),
                dry_run=False,
                hashes=tuple(h for h, _, _, _ in candidates),
            )

        return await anyio.to_thread.run_sync(_run_gc)

    async def compact_packs(
        self,
        *,
        dead_ratio_threshold: float = 0.40,
        min_small_packs: int = 64,
        target_pack_bytes: int | None = None,
        grace_seconds: float | None = None,
        dry_run: bool = False,
    ) -> PackCompactResult:
        """Compact sparse or numerous small ``.phpack`` files in bounded RAM (<= 24 MiB).

        Streams live blobs from candidate packs into new ``<= target_pack_bytes`` packs,
        atomically updates ``blobs`` locations, marks superseded packs ``obsolete_at``,
        skips packs referenced by currently pinned revisions, and deletes obsolete packs
        only after ``grace_seconds`` (``0s`` local, ``presign_ttl + 60s`` S3 by default).
        """
        if (
            isinstance(dead_ratio_threshold, bool)
            or not isinstance(dead_ratio_threshold, (int, float))
            or not math.isfinite(dead_ratio_threshold)
            or not (0.0 < float(dead_ratio_threshold) <= 1.0)
        ):
            raise ValueError("dead_ratio_threshold must be a finite number in (0.0, 1.0].")
        eff_threshold = float(dead_ratio_threshold)
        eff_min_small = _validate_int_bound(min_small_packs, name="min_small_packs", minimum=2)
        eff_target = (
            self._pack_target_bytes
            if target_pack_bytes is None
            else _validate_int_bound(target_pack_bytes, name="target_pack_bytes", minimum=1)
        )
        eff_grace = (
            self._default_pack_obsolete_grace()
            if grace_seconds is None
            else _validate_non_negative_float(grace_seconds, name="grace_seconds")
        )

        if self._pack_backend is None:
            return PackCompactResult(
                compacted_packs=0,
                new_packs=0,
                moved_blobs=0,
                reclaimed_bytes=0,
                deleted_obsolete_packs=0,
                dry_run=dry_run,
            )

        pack_backend = self._pack_backend

        def _compact_sync() -> PackCompactResult:
            now_ts = time.time()
            small_threshold = max(1, eff_target // 2)

            with self._write_lock:
                conn = self._ensure_open_locked()
                _, pinned_packs = self._collect_pinned_hashes_and_packs_locked(
                    conn, self._pinned_rev_snapshot()
                )
                pack_rows = conn.execute(
                    "SELECT pack_id, total_bytes, live_bytes, blob_count "
                    "FROM packs WHERE obsolete_at IS NULL AND sealed = 1 "
                    "ORDER BY created_at ASC"
                ).fetchall()

                dead_candidates: list[tuple[str, int, int, int]] = []
                small_candidates: list[tuple[str, int, int, int]] = []
                for row in pack_rows:
                    pid = str(row["pack_id"])
                    if pid in pinned_packs:
                        continue
                    total_b = int(row["total_bytes"])
                    live_b = int(row["live_bytes"])
                    bcnt = int(row["blob_count"])
                    dead_b = max(0, total_b - live_b)
                    if bcnt == 0 or (
                        total_b > 0 and dead_b > 0 and (dead_b / total_b) >= eff_threshold
                    ):
                        dead_candidates.append((pid, total_b, live_b, bcnt))
                    elif total_b < small_threshold:
                        small_candidates.append((pid, total_b, live_b, bcnt))

                candidates = list(dead_candidates)
                if len(small_candidates) >= eff_min_small:
                    candidates.extend(small_candidates)

                pack_cutoff = now_ts - eff_grace
                already_obsolete = [
                    (str(r["pack_id"]), int(r["total_bytes"]))
                    for r in conn.execute(
                        "SELECT p.pack_id, p.total_bytes FROM packs p "
                        "WHERE p.obsolete_at IS NOT NULL "
                        "  AND p.obsolete_at <= ? "
                        "  AND NOT EXISTS (SELECT 1 FROM blobs b WHERE b.pack_id = p.pack_id)",
                        (pack_cutoff,),
                    ).fetchall()
                    if str(r["pack_id"]) not in pinned_packs
                ]

                if dry_run:
                    est_moved = sum(bcnt for _, _, _, bcnt in candidates)
                    est_live = sum(live_b for _, _, live_b, _ in candidates)
                    est_new = (
                        max(1, (est_live + eff_target - 1) // eff_target)
                        if est_moved > 0
                        else 0
                    )
                    est_reclaimed = sum(
                        max(0, tot - live_b) for _, tot, live_b, _ in candidates
                    ) + sum(tb for _, tb in already_obsolete)
                    est_del = len(already_obsolete) + (len(candidates) if eff_grace == 0.0 else 0)
                    return PackCompactResult(
                        compacted_packs=len(candidates),
                        new_packs=est_new,
                        moved_blobs=est_moved,
                        reclaimed_bytes=est_reclaimed,
                        deleted_obsolete_packs=est_del,
                        dry_run=True,
                    )

            pending_items: list[tuple[str, bytes, bool]] = []
            pending_sources: dict[str, tuple[str, int]] = {}
            pending_raw_bytes = 0
            empty_candidate_ids: list[str] = []
            compacted_old_ids: set[str] = set()
            old_total_by_id: dict[str, int] = {pid: tot for pid, tot, _, _ in candidates}
            new_packs_created = 0
            new_packs_bytes = 0
            total_moved_blobs = 0

            def _flush_compacted_pack() -> None:
                nonlocal pending_items, pending_sources, pending_raw_bytes
                nonlocal new_packs_created, new_packs_bytes, total_moved_blobs
                if not pending_items:
                    return
                new_pack_id = secrets.token_hex(16)
                try:
                    pack_bytes, entries = build_pack_bytes(pending_items)
                    pack_backend.put_pack(new_pack_id, pack_bytes)
                except PackFormatError as exc:
                    raise BlobFormatError(str(exc)) from exc
                except PackBackendError as exc:
                    raise SnapshotStoreError(str(exc)) from exc

                batch_sources = pending_sources
                pending_items = []
                pending_sources = {}
                pending_raw_bytes = 0

                pack_total = len(pack_bytes)
                moved_this_pack = 0
                touched_old_packs: set[str] = set()
                unused_new_pack = False

                try:
                    with self._write_lock:
                        conn = self._ensure_open_locked()
                        conn.execute("BEGIN IMMEDIATE")
                        try:
                            _, live_pinned_packs = self._collect_pinned_hashes_and_packs_locked(
                                conn, self._pinned_rev_snapshot()
                            )
                            conn.execute(
                                "INSERT INTO packs "
                                "(pack_id, total_bytes, live_bytes, blob_count, "
                                "created_at, sealed, obsolete_at) "
                                "VALUES (?, ?, ?, ?, ?, 1, NULL)",
                                (new_pack_id, pack_total, pack_total, len(entries), now_ts),
                            )
                            moved_hashes: set[str] = set()
                            old_pack_deltas: dict[str, int] = {}
                            for entry in entries:
                                old_pid, old_wlen = batch_sources[entry.blob_hash]
                                if old_pid in live_pinned_packs:
                                    continue
                                cur = conn.execute(
                                    "UPDATE blobs "
                                    "SET pack_id = ?, pack_offset = ?, "
                                    "    pack_wire_len = ?, pack_flags = ? "
                                    "WHERE hash = ? AND pack_id = ?",
                                    (
                                        new_pack_id,
                                        entry.data_offset,
                                        entry.wire_len,
                                        entry.flags,
                                        entry.blob_hash,
                                        old_pid,
                                    ),
                                )
                                if cur.rowcount > 0:
                                    moved_this_pack += 1
                                    moved_hashes.add(entry.blob_hash)
                                    touched_old_packs.add(old_pid)
                                    old_pack_deltas[old_pid] = (
                                        old_pack_deltas.get(old_pid, 0)
                                        + old_wlen
                                        + _PACK_ENTRY_OVERHEAD_BYTES
                                    )

                            if moved_this_pack == 0:
                                conn.execute("DELETE FROM packs WHERE pack_id = ?", (new_pack_id,))
                                unused_new_pack = True
                            elif moved_this_pack < len(entries):
                                new_live = _compute_initial_pack_live_bytes(
                                    pack_total, entries, moved_hashes
                                )
                                conn.execute(
                                    "UPDATE packs SET blob_count = ?, live_bytes = ? "
                                    "WHERE pack_id = ?",
                                    (moved_this_pack, new_live, new_pack_id),
                                )

                            for old_pid, m_bytes in old_pack_deltas.items():
                                rem_cnt = _decrement_pack_live_bytes_locked(
                                    conn, old_pid, m_bytes, now_ts
                                )
                                if rem_cnt == 0:
                                    compacted_old_ids.add(old_pid)

                            conn.execute("COMMIT")
                        except BaseException:
                            with contextlib.suppress(sqlite3.Error):
                                conn.execute("ROLLBACK")
                            raise
                except BaseException:
                    with contextlib.suppress(Exception):
                        pack_backend.delete_pack(new_pack_id)
                    raise

                if unused_new_pack:
                    with contextlib.suppress(Exception):
                        pack_backend.delete_pack(new_pack_id)
                else:
                    new_packs_created += 1
                    new_packs_bytes += pack_total
                    total_moved_blobs += moved_this_pack

            for pid, _, _, _ in candidates:
                with self._write_lock:
                    conn = self._ensure_open_locked()
                    blob_rows = conn.execute(
                        "SELECT hash, size_bytes, pack_offset, pack_wire_len, pack_flags "
                        "FROM blobs WHERE pack_id = ?",
                        (pid,),
                    ).fetchall()
                if not blob_rows:
                    empty_candidate_ids.append(pid)
                    continue
                for brow in blob_rows:
                    bhash = str(brow["hash"])
                    if bhash in pending_sources:
                        continue
                    bsize = int(brow["size_bytes"])
                    boff = int(brow["pack_offset"])
                    bwlen = int(brow["pack_wire_len"])
                    bflags = int(brow["pack_flags"])
                    loc = BlobLocation(
                        blob_hash=bhash,
                        size_bytes=bsize,
                        codec=BLOB_CODEC_RAW,
                        raw_size=0,
                        pack_id=pid,
                        pack_offset=boff,
                        pack_wire_len=bwlen,
                        pack_flags=bflags,
                    )
                    try:
                        raw_blob = self._read_packed_blob_sync(loc)
                    except BlobNotFoundError:
                        with self._write_lock:
                            conn = self._ensure_open_locked()
                            still_present = conn.execute(
                                "SELECT 1 FROM blobs WHERE hash = ? AND pack_id = ?",
                                (bhash, pid),
                            ).fetchone()
                        if still_present is None:
                            continue
                        raise
                    if pending_items and pending_raw_bytes + len(raw_blob) > eff_target:
                        _flush_compacted_pack()
                    pending_items.append((bhash, raw_blob, True))
                    pending_sources[bhash] = (pid, bwlen)
                    pending_raw_bytes += len(raw_blob)

            _flush_compacted_pack()

            if empty_candidate_ids:
                with self._write_lock:
                    conn = self._ensure_open_locked()
                    conn.execute("BEGIN IMMEDIATE")
                    try:
                        _, live_pinned_packs = self._collect_pinned_hashes_and_packs_locked(
                            conn, self._pinned_rev_snapshot()
                        )
                        for pid in empty_candidate_ids:
                            if pid in live_pinned_packs:
                                continue
                            cur = conn.execute(
                                "UPDATE packs SET blob_count = 0, live_bytes = 0, "
                                "obsolete_at = COALESCE(obsolete_at, ?) "
                                "WHERE pack_id = ? "
                                "AND NOT EXISTS (SELECT 1 FROM blobs WHERE pack_id = ?)",
                                (now_ts, pid, pid),
                            )
                            if cur.rowcount > 0:
                                compacted_old_ids.add(pid)
                        conn.execute("COMMIT")
                    except BaseException:
                        with contextlib.suppress(sqlite3.Error):
                            conn.execute("ROLLBACK")
                        raise

            deleted_obsolete_count, deleted_obsolete_bytes = self._sweep_obsolete_packs_sync(
                grace_seconds=eff_grace,
                now_ts=now_ts,
            )
            compacted_old_bytes = sum(old_total_by_id.get(pid, 0) for pid in compacted_old_ids)
            if eff_grace == 0.0:
                reclaimed = max(0, deleted_obsolete_bytes - new_packs_bytes)
            else:
                reclaimed = max(0, compacted_old_bytes - new_packs_bytes) + deleted_obsolete_bytes
            return PackCompactResult(
                compacted_packs=len(compacted_old_ids),
                new_packs=new_packs_created,
                moved_blobs=total_moved_blobs,
                reclaimed_bytes=reclaimed,
                deleted_obsolete_packs=deleted_obsolete_count,
                dry_run=False,
            )

        return await anyio.to_thread.run_sync(_compact_sync)

    def _assemble_file_bytes_sync(self, spec: SnapshotFileSpec) -> bytes:
        if spec.mode == "anvil_empty":
            return b""
        if spec.mode == "whole":
            if spec.size_bytes == 0:
                return b""
            if spec.blob_hash is None:
                raise SnapshotValidationError(f"Missing blob_hash for whole file {spec.path!r}.")
            raw = self._read_blob_bytes_sync(spec.blob_hash)
            if len(raw) != spec.size_bytes:
                raise BlobHashMismatchError(
                    f"Blob size mismatch for {spec.path!r}: expected {spec.size_bytes}, "
                    f"got {len(raw)}."
                )
            actual = blake3_bytes(raw)
            if not verify_blake3(actual, spec.blake3_hex):
                raise BlobHashMismatchError(
                    f"Blob BLAKE3 mismatch for {spec.path!r}: expected {spec.blake3_hex}, "
                    f"got {actual}."
                )
            return raw
        if spec.mode == "anvil_mca":
            if any(c.codec == BLOB_CODEC_CANONICAL_NBT for c in spec.chunks):
                _, chunk_iter = self._prepare_spec_chunk_stream_sync(spec)
                return b"".join(chunk_iter)
            sparse = [
                ChunkSlot(
                    slot_idx=c.slot_idx,
                    compression_type=c.compression_type,
                    timestamp=c.timestamp_sec,
                    blob_hash=c.blob_hash,
                    payload_size=c.payload_size,
                )
                for c in spec.chunks
            ]
            slots = slots_from_sparse(sparse)
            return assemble_mca(
                slots,
                self._read_blob_bytes_sync,
                is_empty=False,
                max_bytes=self._max_file_assembly_bytes,
            )
        if spec.mode in ("fixed_4k", "fixed_64k"):
            block_hashes = [
                c.blob_hash for c in sorted(spec.chunks, key=lambda item: item.slot_idx)
            ]
            assembled = assemble_fixed_blocks(
                block_hashes,
                self._read_blob_bytes_sync,
                expected_size=spec.size_bytes,
                max_bytes=self._max_file_assembly_bytes,
            )
            actual = blake3_bytes(assembled)
            if not verify_blake3(actual, spec.blake3_hex):
                raise BlobHashMismatchError(
                    f"Fixed-block BLAKE3 mismatch for {spec.path!r}: expected {spec.blake3_hex}, "
                    f"got {actual}."
                )
            return assembled
        raise SnapshotValidationError(f"Unsupported snapshot file mode: {spec.mode!r}.")

    async def read_snapshot_file_bytes(
        self,
        rel_path: str,
        *,
        rev: int | None = None,
        max_bytes: int | None = None,
    ) -> tuple[bytes, SnapshotFileSpec] | None:
        """Assemble and return ``(raw_bytes, spec)`` for ``rel_path`` in snapshot ``rev`` (or head).

        Returns ``None`` when no snapshots exist or ``rel_path`` is absent from the snapshot.
        Raises :class:`BlobTooLargeError` when ``max_bytes`` is set and ``spec.size_bytes``
        exceeds it before reading blobs from disk.
        """
        norm = normalize_rel_path(rel_path)
        try:
            detail, _ = await self.get_snapshot(rev)
        except SnapshotNotFoundError:
            return None
        target_spec: SnapshotFileSpec | None = None
        for spec in detail.files:
            if spec.path == norm:
                target_spec = spec
                break
        if target_spec is None:
            return None
        if max_bytes is not None and target_spec.size_bytes > max_bytes:
            raise BlobTooLargeError(
                f"Snapshot file '{norm}' ({target_spec.size_bytes} bytes) exceeds limit "
                f"({max_bytes} bytes)."
            )
        raw = await anyio.to_thread.run_sync(self._assemble_file_bytes_sync, target_spec)
        if max_bytes is not None and len(raw) > max_bytes:
            raise BlobTooLargeError(
                f"Snapshot file '{norm}' ({len(raw)} bytes) exceeds limit ({max_bytes} bytes)."
            )
        return raw, target_spec

    def iter_snapshot_file_chunks_sync(
        self,
        rel_path: str,
        *,
        rev: int | None = None,
        piece_size: int = _STREAM_IO_CHUNK_SIZE,
    ) -> Iterator[bytes]:
        """Stream raw bytes of ``rel_path`` from head/target snapshot without full-file buffering.

        Raises :class:`FileNotFoundError` when no snapshot exists or ``rel_path`` is absent.
        Pins the snapshot revision across the iterator lifetime so concurrent pruning/GC cannot
        reclaim blobs mid-stream.
        """
        norm = normalize_rel_path(rel_path)
        if rev is not None:
            _validate_int_bound(rev, name="rev", minimum=1)
        _validate_int_bound(piece_size, name="piece_size", minimum=1)
        try:
            pinned_rev, detail = self._pin_and_load_snapshot_sync(rev)
        except SnapshotNotFoundError as exc:
            raise FileNotFoundError(f"Snapshot file not found: {norm!r}") from exc

        target_spec: SnapshotFileSpec | None = None
        for spec in detail.files:
            if spec.path == norm:
                target_spec = spec
                break
        if target_spec is None:
            self._unpin_rev(pinned_rev)
            raise FileNotFoundError(f"Snapshot file not found: {norm!r}")

        try:
            _expected_size, chunk_iter = self._prepare_spec_chunk_stream_sync(
                target_spec, piece_size=piece_size
            )
        except BaseException:
            self._unpin_rev(pinned_rev)
            raise

        store_ref = self

        class _PinnedChunkIterator:
            def __init__(self) -> None:
                self._closed = False

            def __iter__(self) -> Iterator[bytes]:
                return self

            def __next__(self) -> bytes:
                if self._closed:
                    raise StopIteration
                try:
                    return next(chunk_iter)
                except BaseException:
                    self.close()
                    raise

            def close(self) -> None:
                if self._closed:
                    return
                self._closed = True
                close_iter = getattr(chunk_iter, "close", None)
                if callable(close_iter):
                    with contextlib.suppress(Exception):
                        close_iter()
                store_ref._unpin_rev(pinned_rev)

            def __del__(self) -> None:
                with contextlib.suppress(Exception):
                    self.close()

        return _PinnedChunkIterator()

    async def stream_snapshot_file_chunks(
        self,
        rel_path: str,
        *,
        rev: int | None = None,
        piece_size: int = _STREAM_IO_CHUNK_SIZE,
    ) -> AsyncIterator[bytes]:
        """Async generator streaming raw bytes of ``rel_path`` without assembling in RAM."""
        chunk_iter = await anyio.to_thread.run_sync(
            functools.partial(
                self.iter_snapshot_file_chunks_sync,
                rel_path,
                rev=rev,
                piece_size=piece_size,
            )
        )
        try:
            while True:
                piece: bytes | None = await anyio.to_thread.run_sync(next, chunk_iter, None)
                if piece is None:
                    break
                if piece:
                    yield piece
        finally:
            close_iter = getattr(chunk_iter, "close", None)
            if callable(close_iter):
                with anyio.CancelScope(shield=True), contextlib.suppress(Exception):
                    await anyio.to_thread.run_sync(close_iter)

    def _prepare_spec_chunk_stream_sync(
        self,
        spec: SnapshotFileSpec,
        *,
        piece_size: int = _STREAM_IO_CHUNK_SIZE,
        deadline: float | None = None,
    ) -> tuple[int, Iterator[bytes]]:
        """Return ``(exact_byte_size, streaming_chunk_iterator)`` without full-file buffering."""
        if deadline is not None and time.monotonic() > deadline:
            raise TimeoutError("Cold archive preparation exceeded max duration.")
        if spec.mode == "anvil_empty":
            return 0, iter(())

        if spec.mode == "whole":
            if spec.size_bytes == 0:
                return 0, iter(())
            if spec.blob_hash is None:
                raise SnapshotValidationError(f"Missing blob_hash for whole file {spec.path!r}.")
            validated, target = self._resolve_blob_path(spec.blob_hash)
            expected_size = spec.size_bytes
            expected_b3 = spec.blake3_hex

            is_packed = False
            if validated != EMPTY_BLAKE3:
                with self._write_lock:
                    conn = self._ensure_open_locked()
                    prow = conn.execute(
                        "SELECT pack_id FROM blobs WHERE hash = ?",
                        (validated,),
                    ).fetchone()
                    is_packed = prow is not None and prow["pack_id"] is not None

            if is_packed:

                def _whole_packed_iter() -> Iterator[bytes]:
                    raw = self._read_blob_bytes_sync(validated)
                    if len(raw) != expected_size:
                        raise BlobHashMismatchError(
                            f"Blob size mismatch for {spec.path!r}: expected {expected_size}, "
                            f"got {len(raw)}."
                        )
                    actual = blake3_bytes(raw)
                    if not verify_blake3(actual, expected_b3):
                        raise BlobHashMismatchError(
                            f"Blob BLAKE3 mismatch for {spec.path!r}: expected {expected_b3}, "
                            f"got {actual}."
                        )
                    for pos in range(0, len(raw), piece_size):
                        yield raw[pos : pos + piece_size]

                return expected_size, _whole_packed_iter()

            def _whole_iter() -> Iterator[bytes]:
                from blake3 import blake3 as blake3_hasher

                if validated == EMPTY_BLAKE3:
                    if expected_size != 0:
                        raise BlobHashMismatchError(
                            f"Blob size mismatch for {spec.path!r}: expected {expected_size}, "
                            "got 0."
                        )
                    return
                flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                try:
                    fd = os.open(target, flags)
                except OSError as exc:
                    if exc.errno in (errno.ELOOP, errno.EMLINK):
                        raise InvalidBlobHashError(
                            f"Symlinked blob shard rejected: {validated}."
                        ) from exc
                    raise BlobNotFoundError(f"Blob not found: {validated}.") from exc
                try:
                    st = os.fstat(fd)
                    if not stat.S_ISREG(st.st_mode):
                        raise BlobNotFoundError(f"Blob is not a regular file: {validated}.")
                    if st.st_size > self._max_blob_bytes:
                        raise BlobTooLargeError(f"Blob {validated} exceeds maximum allowed size.")
                    if st.st_size != expected_size:
                        raise BlobHashMismatchError(
                            f"Blob size mismatch for {spec.path!r}: expected {expected_size}, "
                            f"got {st.st_size}."
                        )
                    hasher = blake3_hasher()
                    total_read = 0
                    with os.fdopen(fd, "rb") as handle:
                        fd = -1
                        while True:
                            chunk = handle.read(piece_size)
                            if not chunk:
                                break
                            total_read += len(chunk)
                            if total_read > expected_size:
                                raise BlobHashMismatchError(
                                    f"Blob size exceeded {expected_size} for {spec.path!r}."
                                )
                            hasher.update(chunk)
                            yield chunk
                    if total_read != expected_size:
                        raise BlobHashMismatchError(
                            f"Blob size mismatch for {spec.path!r}: expected {expected_size}, "
                            f"got {total_read}."
                        )
                    actual = hasher.hexdigest()
                    if not verify_blake3(actual, expected_b3):
                        raise BlobHashMismatchError(
                            f"Blob BLAKE3 mismatch for {spec.path!r}: expected {expected_b3}, "
                            f"got {actual}."
                        )
                finally:
                    if fd >= 0:
                        with contextlib.suppress(OSError):
                            os.close(fd)

            return expected_size, _whole_iter()

        if spec.mode in ("fixed_4k", "fixed_64k"):
            block_limit = FIXED_BLOCK_BYTES if spec.mode == "fixed_4k" else FIXED_64K_BLOCK_BYTES
            if spec.size_bytes > self._max_file_assembly_bytes:
                raise SnapshotValidationError(
                    f"{spec.mode} file {spec.path!r} exceeds max_file_assembly_bytes."
                )
            ordered_chunks = sorted(spec.chunks, key=lambda item: item.slot_idx)
            expected_size = spec.size_bytes
            expected_b3 = spec.blake3_hex

            def _fixed_iter() -> Iterator[bytes]:
                from blake3 import blake3 as blake3_hasher

                whole_hasher = blake3_hasher()
                buf = bytearray()
                total = 0
                for idx, chunk_spec in enumerate(ordered_chunks):
                    digest = chunk_spec.blob_hash
                    if digest == EMPTY_BLAKE3:
                        continue
                    raw = self._read_blob_bytes_sync(digest)
                    if len(raw) != chunk_spec.payload_size or len(raw) > block_limit:
                        raise SnapshotValidationError(
                            f"Fixed block {idx} size mismatch in {spec.path!r}."
                        )
                    actual_block = blake3_bytes(raw)
                    if not verify_blake3(actual_block, digest):
                        raise BlobHashMismatchError(
                            f"Fixed block {idx} BLAKE3 mismatch in {spec.path!r}."
                        )
                    total += len(raw)
                    if total > expected_size:
                        raise SnapshotValidationError(
                            f"Assembled {spec.mode} size exceeds expected {expected_size} "
                            f"for {spec.path!r}."
                        )
                    whole_hasher.update(raw)
                    buf.extend(raw)
                    while len(buf) >= piece_size:
                        yield bytes(buf[:piece_size])
                        del buf[:piece_size]
                if buf:
                    yield bytes(buf)
                if total != expected_size:
                    raise SnapshotValidationError(
                        f"Assembled {spec.mode} size mismatch for {spec.path!r}: "
                        f"expected {expected_size}, got {total}."
                    )
                actual_whole = whole_hasher.hexdigest()
                if not verify_blake3(actual_whole, expected_b3):
                    raise BlobHashMismatchError(
                        f"Fixed-block BLAKE3 mismatch for {spec.path!r}: "
                        f"expected {expected_b3}, got {actual_whole}."
                    )

            return expected_size, _fixed_iter()

        if spec.mode == "anvil_mca":
            max_mca = min(DEFAULT_MAX_MCA_BYTES, self._max_file_assembly_bytes)
            ordered_slots = sorted(spec.chunks, key=lambda item: item.slot_idx)
            locations = [0] * SLOT_COUNT
            timestamps = [0] * SLOT_COUNT
            # (slot, eff_comp_type, eff_payload_size, precomputed_zlib_or_none, sector_count)
            plan: deque[tuple[SnapshotChunkSpec, int, int, bytes | None, int]] = deque()
            # Memoize codec=1 compression per (blob_hash, raw_size) within this .mca so duplicate
            # blob_hash slots are not re-read, re-hashed, or re-compressed up to 1,024x!
            codec1_memo: dict[tuple[str, int], tuple[int, bytes | None]] = {}
            precomputed_cache_bytes = 0
            next_sector = 2
            seen: set[int] = set()

            def _compress_canonical_nbt_slot(target_slot: SnapshotChunkSpec) -> bytes:
                raw_nbt = self._read_blob_bytes_sync(target_slot.blob_hash)
                if len(raw_nbt) != target_slot.raw_size:
                    raise BlobHashMismatchError(
                        f"Canonical NBT blob size mismatch at slot {target_slot.slot_idx} "
                        f"in {spec.path!r}: expected {target_slot.raw_size}, got {len(raw_nbt)}."
                    )
                actual_nbt_hash = blake3_bytes(raw_nbt)
                if not verify_blake3(actual_nbt_hash, target_slot.blob_hash):
                    raise BlobHashMismatchError(
                        f"Canonical NBT BLAKE3 mismatch at slot {target_slot.slot_idx} "
                        f"in {spec.path!r}."
                    )
                # Outbound ZLIB compression only (bounded, zero server decompression!);
                # deterministically fall back to level 9 if level 6 exceeds inline 1 MiB cap.
                compressed_out = zlib.compress(raw_nbt, level=6)
                if len(compressed_out) > MAX_INLINE_PAYLOAD_BYTES:
                    compressed_out = zlib.compress(raw_nbt, level=9)
                return compressed_out

            for slot in ordered_slots:
                if deadline is not None and time.monotonic() > deadline:
                    raise TimeoutError("Cold archive preparation exceeded max duration.")
                if not (0 <= slot.slot_idx < SLOT_COUNT) or slot.slot_idx in seen:
                    raise SnapshotValidationError(
                        f"Invalid or duplicate anvil_mca slot {slot.slot_idx} in {spec.path!r}."
                    )
                seen.add(slot.slot_idx)
                if slot.compression_type not in VALID_COMPRESSION_TYPES:
                    raise SnapshotValidationError(
                        f"Unsupported compression type {slot.compression_type} in {spec.path!r}."
                    )

                precomputed: bytes | None = None
                if slot.codec == BLOB_CODEC_CANONICAL_NBT:
                    if slot.compression_type & EXTERNAL_CHUNK_FLAG:
                        raise SnapshotValidationError(
                            f"External anvil_mca slot {slot.slot_idx} in {spec.path!r} "
                            "cannot use codec=1."
                        )
                    eff_comp_type = COMPRESSION_ZLIB
                    memo_key = (slot.blob_hash, slot.raw_size)
                    cached_entry = codec1_memo.get(memo_key)
                    if cached_entry is not None:
                        eff_payload_size, precomputed = cached_entry
                    else:
                        compressed = _compress_canonical_nbt_slot(slot)
                        eff_payload_size = len(compressed)
                        if eff_payload_size > MAX_INLINE_PAYLOAD_BYTES:
                            raise SnapshotValidationError(
                                f"Compressed codec=1 slot {slot.slot_idx} ({eff_payload_size} B) "
                                f"exceeds MAX_INLINE_PAYLOAD_BYTES in {spec.path!r}."
                            )
                        if (
                            precomputed_cache_bytes + eff_payload_size
                            <= _MAX_PRECOMPUTED_MCA_ZLIB_BYTES
                        ):
                            precomputed = compressed
                            precomputed_cache_bytes += eff_payload_size
                        codec1_memo[memo_key] = (eff_payload_size, precomputed)
                else:
                    if not (0 <= slot.payload_size <= MAX_INLINE_PAYLOAD_BYTES):
                        raise SnapshotValidationError(
                            f"Invalid anvil_mca payload_size {slot.payload_size} in {spec.path!r}."
                        )
                    eff_comp_type = slot.compression_type
                    eff_payload_size = slot.payload_size

                sector_count = (4 + 1 + eff_payload_size + SECTOR_BYTES - 1) // SECTOR_BYTES
                if sector_count < 1 or sector_count > MAX_SECTOR_COUNT:
                    raise SnapshotValidationError(
                        f"anvil_mca slot {slot.slot_idx} sector_count out of bounds "
                        f"in {spec.path!r}."
                    )
                if next_sector > MAX_SECTOR_OFFSET:
                    raise SnapshotValidationError(
                        f"anvil_mca sector offset overflow in {spec.path!r}."
                    )
                end_sector = next_sector + sector_count
                if end_sector * SECTOR_BYTES > max_mca:
                    raise SnapshotValidationError(
                        f"Assembled .mca size exceeds max_bytes ({max_mca}) for {spec.path!r}."
                    )
                locations[slot.slot_idx] = (next_sector << 8) | sector_count
                timestamps[slot.slot_idx] = slot.timestamp_sec
                plan.append((slot, eff_comp_type, eff_payload_size, precomputed, sector_count))
                next_sector = end_sector

            codec1_memo.clear()
            compacted_size = next_sector * SECTOR_BYTES
            header_buf = bytearray(HEADER_BYTES)
            _MCA_HEADER_UINT32_STRUCT.pack_into(header_buf, 0, *locations)
            _MCA_HEADER_UINT32_STRUCT.pack_into(header_buf, SECTOR_BYTES, *timestamps)
            header_bytes = bytes(header_buf)

            def _emit_slices(parts: Sequence[bytes]) -> Iterator[bytes]:
                buf = bytearray()
                for part in parts:
                    if not part:
                        continue
                    if not buf and len(part) >= piece_size:
                        pos = 0
                        end = len(part)
                        while end - pos >= piece_size:
                            yield part[pos : pos + piece_size]
                            pos += piece_size
                        if pos < end:
                            buf.extend(part[pos:])
                        continue
                    buf.extend(part)
                    while len(buf) >= piece_size:
                        yield bytes(buf[:piece_size])
                        del buf[:piece_size]
                if buf:
                    yield bytes(buf)

            def _mca_iter() -> Iterator[bytes]:
                yield from _emit_slices((header_bytes,))
                recompute_lru: OrderedDict[tuple[str, int], bytes] = OrderedDict()
                recompute_lru_bytes = 0
                while plan:
                    if deadline is not None and time.monotonic() > deadline:
                        raise TimeoutError("Cold archive preparation exceeded max duration.")
                    slot, eff_comp_type, eff_payload_size, precomputed, sector_count = (
                        plan.popleft()
                    )
                    prefix = _MCA_CHUNK_PREFIX_STRUCT.pack(1 + eff_payload_size, eff_comp_type)
                    pad_len = (sector_count * SECTOR_BYTES) - (5 + eff_payload_size)
                    pad_bytes = b"\x00" * pad_len if pad_len > 0 else b""
                    if eff_payload_size == 0:
                        yield from _emit_slices((prefix, pad_bytes))
                        continue
                    if precomputed is not None:
                        payload = precomputed
                        precomputed = None
                    elif slot.codec == BLOB_CODEC_CANONICAL_NBT:
                        lru_key = (slot.blob_hash, slot.raw_size)
                        cached_recomp = recompute_lru.get(lru_key)
                        if cached_recomp is not None:
                            recompute_lru.move_to_end(lru_key)
                            payload = cached_recomp
                        else:
                            payload = _compress_canonical_nbt_slot(slot)
                            if len(payload) != eff_payload_size:
                                raise BlobHashMismatchError(
                                    f"Recomputed codec=1 size mismatch at slot {slot.slot_idx} "
                                    f"in {spec.path!r}: expected {eff_payload_size}, "
                                    f"got {len(payload)}."
                                )
                            if eff_payload_size <= _MAX_PRECOMPUTED_MCA_ZLIB_BYTES:
                                while (
                                    recompute_lru
                                    and recompute_lru_bytes + eff_payload_size
                                    > _MAX_PRECOMPUTED_MCA_ZLIB_BYTES
                                ):
                                    _, evicted = recompute_lru.popitem(last=False)
                                    recompute_lru_bytes -= len(evicted)
                                recompute_lru[lru_key] = payload
                                recompute_lru_bytes += eff_payload_size
                    else:
                        payload = self._read_blob_bytes_sync(slot.blob_hash)
                        if len(payload) != eff_payload_size:
                            raise BlobHashMismatchError(
                                f"Blob size mismatch at slot {slot.slot_idx} in {spec.path!r}."
                            )
                        actual = blake3_bytes(payload)
                        if not verify_blake3(actual, slot.blob_hash):
                            raise BlobHashMismatchError(
                                f"Blob BLAKE3 mismatch at slot {slot.slot_idx} in {spec.path!r}."
                            )
                    yield from _emit_slices((prefix, payload, pad_bytes))

            return compacted_size, _mca_iter()

        raise SnapshotValidationError(f"Unsupported snapshot file mode: {spec.mode!r}.")

    def _pin_and_load_snapshot_sync(
        self,
        rev: int | None,
        pinned_holder: list[int | None] | None = None,
    ) -> tuple[int, SnapshotDetailResponse]:
        """Atomically verify ``rev`` exists and acquire a pin under ``_write_lock``."""
        with self._write_lock:
            conn = self._ensure_open_locked()
            target_rev = self._head_rev_locked(conn) if rev is None else rev
            if target_rev == 0:
                raise SnapshotNotFoundError("No snapshots have been committed yet.")
            row = conn.execute(
                "SELECT rev, parent_rev, host_epoch, host_id, actor, kind, note, "
                "tree_digest, file_count, total_raw_bytes, raw_bytes_equivalent, "
                "uploaded_bytes, changed_files, deleted_files, created_at "
                "FROM snapshots WHERE rev = ?",
                (target_rev,),
            ).fetchone()
            if row is None:
                raise SnapshotNotFoundError(f"Snapshot rev {target_rev} not found.")
            with self._pin_lock:
                self._pinned_revs[target_rev] = self._pinned_revs.get(target_rev, 0) + 1
                if pinned_holder is not None:
                    pinned_holder[0] = target_rev
            try:
                summary = self._row_to_summary(row)
                tree = self._load_tree_locked(conn, target_rev)
                detail = SnapshotDetailResponse(
                    summary=summary,
                    files=[tree[p] for p in sorted(tree)],
                )
            except BaseException:
                self._unpin_rev(target_rev)
                if pinned_holder is not None:
                    pinned_holder[0] = None
                raise
            return target_rev, detail

    def _unpin_rev(self, rev: int) -> None:
        with self._pin_lock:
            remaining = self._pinned_revs.get(rev, 0) - 1
            if remaining <= 0:
                self._pinned_revs.pop(rev, None)
            else:
                self._pinned_revs[rev] = remaining

    async def materialize_to_world_dir(
        self,
        rev: int | None,
        world_store: WorldStore,
    ) -> MaterializeResult:
        """Incrementally materialize snapshot ``rev`` into ``world_store.world_dir``.

        Writes only dirty/missing files atomically with ``reject_symlinks=True``,
        verifies on-disk BLAKE3 digests before skipping unchanged files (never
        trusting unverified client ``spec.sha256_hex``), computes real SHA-256
        before populating ``world_store.stat_cache``, enforces aggregate
        ``max_world_bytes`` / ``max_world_files`` quotas, invalidates the manifest
        cache, and **never** deletes ``restricted``, ``readonly``, ``ignored``,
        ``meta/*``, or host credential files.
        """
        if rev is not None:
            _validate_int_bound(rev, name="rev", minimum=1)

        pinned_holder: list[int | None] = [None]
        try:
            pinned_rev, detail = await anyio.to_thread.run_sync(
                self._pin_and_load_snapshot_sync, rev, pinned_holder
            )

            def _apply() -> MaterializeResult:
                with self._write_lock:
                    snap_max_bytes = self._max_world_bytes
                    snap_max_files = self._max_world_files
                with world_store.quota_lock:
                    ws_max_bytes = world_store.max_world_bytes
                    ws_max_files = world_store.max_world_files

                eff_max_bytes: int | None
                if snap_max_bytes is not None and ws_max_bytes is not None:
                    eff_max_bytes = min(snap_max_bytes, ws_max_bytes)
                else:
                    eff_max_bytes = snap_max_bytes if snap_max_bytes is not None else ws_max_bytes

                eff_max_files: int | None
                if snap_max_files is not None and ws_max_files is not None:
                    eff_max_files = min(snap_max_files, ws_max_files)
                else:
                    eff_max_files = snap_max_files if snap_max_files is not None else ws_max_files

                active_policy = world_store.policy
                eligible: list[tuple[str, SnapshotFileSpec]] = []
                for spec in detail.files:
                    norm_path = normalize_rel_path(spec.path)
                    if active_policy.is_meta(norm_path) or active_policy.is_host_credential_path(
                        norm_path
                    ):
                        continue
                    eligible.append((norm_path, spec))

                if eff_max_files is not None and len(eligible) > eff_max_files:
                    raise BlobQuotaExceededError(
                        f"Materializing rev {pinned_rev} ({len(eligible)} files) exceeds "
                        f"configured max_world_files quota ({eff_max_files} files)."
                    )
                declared_total_bytes = sum(spec.size_bytes for _, spec in eligible)
                if eff_max_bytes is not None and declared_total_bytes > eff_max_bytes:
                    raise BlobQuotaExceededError(
                        f"Materializing rev {pinned_rev} ({declared_total_bytes} bytes) exceeds "
                        f"configured max_world_bytes quota ({eff_max_bytes} bytes)."
                    )

                world_dir = world_store.world_dir
                if world_dir.is_symlink():
                    raise PathTraversalError(f"Refusing symlinked world_dir: {world_dir}")
                world_dir.mkdir(parents=True, exist_ok=True)
                resolved_root = world_dir.resolve()

                written_files = 0
                skipped_files = 0
                deleted_files = 0
                written_bytes = 0
                cumulative_bytes = 0
                snap_paths: set[str] = set()

                for norm_path, spec in eligible:
                    snap_paths.add(norm_path)
                    target = resolve_within(resolved_root, norm_path, reject_symlinks=True)

                    if target.is_file() and not target.is_symlink():
                        try:
                            existing_stat = target.stat()
                        except OSError:
                            existing_stat = None
                        if existing_stat is not None and existing_stat.st_size == spec.size_bytes:
                            existing_b3, existing_sha256 = _hash_file_b3_and_sha256(target)
                            if verify_blake3(existing_b3, spec.blake3_hex):
                                cumulative_bytes += existing_stat.st_size
                                if eff_max_bytes is not None and cumulative_bytes > eff_max_bytes:
                                    raise BlobQuotaExceededError(
                                        f"Materializing rev {pinned_rev} exceeds configured "
                                        f"max_world_bytes quota ({eff_max_bytes} bytes)."
                                    )
                                world_store.stat_cache.set(
                                    norm_path,
                                    existing_stat.st_mtime_ns,
                                    existing_stat.st_size,
                                    existing_sha256,
                                )
                                skipped_files += 1
                                continue

                    expected_size, chunk_iter = self._prepare_spec_chunk_stream_sync(spec)
                    try:
                        if (
                            eff_max_bytes is not None
                            and (cumulative_bytes + expected_size) > eff_max_bytes
                        ):
                            raise BlobQuotaExceededError(
                                f"Materializing rev {pinned_rev} exceeds configured "
                                f"max_world_bytes quota ({eff_max_bytes} bytes)."
                            )
                        rel_parts = norm_path.split("/")
                        _ensure_dir_no_symlinks(resolved_root, rel_parts[:-1])
                        target = resolve_within(resolved_root, norm_path, reject_symlinks=True)
                        if target.is_dir():
                            raise SnapshotValidationError(
                                f"Materialize target is an existing directory: {norm_path!r}."
                            )

                        target.parent.mkdir(parents=True, exist_ok=True)
                        fd, raw_name = tempfile.mkstemp(
                            dir=target.parent,
                            prefix=_TEMP_PREFIX,
                            suffix=_TEMP_SUFFIX,
                        )
                        stage_path = Path(raw_name)
                        tmp_path: Path | None = stage_path
                        file_bytes = 0
                        sha_hasher = hashlib.sha256()
                        try:
                            with os.fdopen(fd, "wb") as handle:
                                fd = -1
                                for piece in chunk_iter:
                                    if not piece:
                                        continue
                                    file_bytes += len(piece)
                                    if (
                                        eff_max_bytes is not None
                                        and (cumulative_bytes + file_bytes) > eff_max_bytes
                                    ):
                                        raise BlobQuotaExceededError(
                                            f"Materializing rev {pinned_rev} exceeds configured "
                                            f"max_world_bytes quota ({eff_max_bytes} bytes)."
                                        )
                                    sha_hasher.update(piece)
                                    handle.write(piece)
                                if file_bytes != expected_size:
                                    raise SnapshotValidationError(
                                        f"Streamed size mismatch for {norm_path!r}: "
                                        f"expected {expected_size}, got {file_bytes}."
                                    )
                                handle.flush()
                                os.fsync(handle.fileno())
                            actual_sha256 = sha_hasher.hexdigest()
                            with world_store.quota_lock:
                                target = resolve_within(
                                    resolved_root, norm_path, reject_symlinks=True
                                )
                                os.replace(stage_path, target)
                                tmp_path = None
                                committed_stat = target.stat()
                                world_store.stat_cache.set(
                                    norm_path,
                                    committed_stat.st_mtime_ns,
                                    committed_stat.st_size,
                                    actual_sha256,
                                )
                        finally:
                            if fd >= 0:
                                with contextlib.suppress(OSError):
                                    os.close(fd)
                            if tmp_path is not None:
                                unlink_quietly(tmp_path)
                    finally:
                        close_iter = getattr(chunk_iter, "close", None)
                        if callable(close_iter):
                            with contextlib.suppress(Exception):
                                close_iter()

                    cumulative_bytes += file_bytes
                    written_files += 1
                    written_bytes += file_bytes

                # Prune removed files ONLY when SyncPolicy.can_upload permits it
                # (never touches restricted, readonly, ignored, meta, or credentials).
                for current_dir, dirnames, filenames in os.walk(resolved_root, followlinks=False):
                    current_path = Path(current_dir)
                    dirnames[:] = [
                        d
                        for d in dirnames
                        if d.casefold() != "meta" and not (current_path / d).is_symlink()
                    ]
                    for filename in filenames:
                        if _is_temp_name(filename):
                            continue
                        candidate = current_path / filename
                        try:
                            if candidate.is_symlink() or not candidate.is_file():
                                continue
                            rel = normalize_rel_path(
                                candidate.relative_to(resolved_root).as_posix()
                            )
                        except (PathTraversalError, ValueError, OSError):
                            continue
                        if rel in snap_paths:
                            continue
                        allowed, _ = active_policy.can_upload(rel)
                        if not allowed:
                            continue
                        with world_store.quota_lock:
                            try:
                                if not candidate.is_symlink() and candidate.is_file():
                                    candidate.unlink()
                                    deleted_files += 1
                                    world_store.stat_cache.invalidate(rel)
                            except OSError:
                                continue

                world_store.invalidate_manifest_cache()
                return MaterializeResult(
                    rev=pinned_rev,
                    written_files=written_files,
                    skipped_files=skipped_files,
                    deleted_files=deleted_files,
                    written_bytes=written_bytes,
                )

            return await anyio.to_thread.run_sync(_apply)
        finally:
            if pinned_holder[0] is not None:
                self._unpin_rev(pinned_holder[0])
                pinned_holder[0] = None

    async def stream_cold_archive(
        self,
        rev: int | None = None,
        *,
        chunk_size: int = DEFAULT_COLD_ARCHIVE_CHUNK_SIZE,
        zstd_level: int = DEFAULT_ZSTD_LEVEL,
        idle_timeout_seconds: float | None = _UNSET,
        max_duration_seconds: float | None = _UNSET,
    ) -> AsyncIterator[bytes]:
        """Stream a ``zstd``-compressed POSIX PAX tar archive of snapshot ``rev``.

        Bounded by a concurrency semaphore (default 3), streams file payloads in
        64 KiB chunks without buffering whole files in RAM, enforces idle and
        maximum-duration timeouts so ``_pinned_revs`` cannot be held indefinitely,
        filters entries via :meth:`SyncPolicy.should_include_in_manifest`, and
        emits strictly regular files (zero symlinks, hardlinks, or special nodes).
        """
        if rev is not None:
            _validate_int_bound(rev, name="rev", minimum=1)
        _validate_int_bound(chunk_size, name="chunk_size", minimum=1024)
        idle_timeout = (
            self._cold_archive_idle_timeout_seconds
            if idle_timeout_seconds is _UNSET
            else _validate_optional_positive_timeout(
                idle_timeout_seconds, name="idle_timeout_seconds"
            )
        )
        max_duration = (
            self._cold_archive_max_duration_seconds
            if max_duration_seconds is _UNSET
            else _validate_optional_positive_timeout(
                max_duration_seconds, name="max_duration_seconds"
            )
        )

        started_at = time.monotonic()
        deadline = started_at + max_duration if max_duration is not None else None
        last_activity = started_at

        def _remaining_timeout() -> float | None:
            now = time.monotonic()
            rem_deadline: float | None = None
            if deadline is not None:
                rem_deadline = deadline - now
                if rem_deadline <= 0:
                    raise TimeoutError("Cold archive stream maximum duration exceeded.")
            if idle_timeout is None:
                return rem_deadline
            if rem_deadline is None:
                return idle_timeout
            return min(idle_timeout, rem_deadline)

        def _check_resume_timeouts() -> None:
            now = time.monotonic()
            if idle_timeout is not None and (now - last_activity) > idle_timeout:
                raise TimeoutError("Cold archive stream idle timeout exceeded.")
            if deadline is not None and now > deadline:
                raise TimeoutError("Cold archive stream maximum duration exceeded.")

        sem_timeout = _remaining_timeout()
        if sem_timeout is not None:
            with anyio.fail_after(sem_timeout):
                await self._cold_archive_semaphore.acquire()
        else:
            await self._cold_archive_semaphore.acquire()

        pinned_holder: list[int | None] = [None]
        try:
            zstd = _import_zstandard()
            step_timeout = _remaining_timeout()
            if step_timeout is not None:
                with anyio.fail_after(step_timeout):
                    _, detail = await anyio.to_thread.run_sync(
                        self._pin_and_load_snapshot_sync, rev, pinned_holder
                    )
            else:
                _, detail = await anyio.to_thread.run_sync(
                    self._pin_and_load_snapshot_sync, rev, pinned_holder
                )

            active_policy = self._policy
            compressor = zstd.ZstdCompressor(level=zstd_level).compressobj()
            tar_offset = 0
            io_piece_size = _STREAM_IO_CHUNK_SIZE

            def _compress_piece(raw: bytes) -> bytes:
                return bytes(compressor.compress(raw)) if raw else b""

            for spec in detail.files:
                if not active_policy.should_include_in_manifest(spec.path):
                    continue
                _check_resume_timeouts()

                expected_size, chunk_iter = await anyio.to_thread.run_sync(
                    functools.partial(
                        self._prepare_spec_chunk_stream_sync,
                        spec,
                        piece_size=io_piece_size,
                        deadline=deadline,
                    )
                )
                try:
                    info = tarfile.TarInfo(name=spec.path)
                    info.type = tarfile.REGTYPE
                    info.size = expected_size
                    info.mode = 0o644
                    info.uid = 0
                    info.gid = 0
                    info.uname = ""
                    info.gname = ""
                    info.mtime = spec.mtime_ns // 1_000_000_000 if spec.mtime_ns > 0 else 0
                    tar_hdr = info.tobuf(tarfile.PAX_FORMAT, tarfile.ENCODING, "surrogateescape")
                    tar_offset += len(tar_hdr)

                    hdr_out = await anyio.to_thread.run_sync(_compress_piece, tar_hdr)
                    for pos in range(0, len(hdr_out), chunk_size):
                        last_activity = time.monotonic()
                        yield hdr_out[pos : pos + chunk_size]
                        _check_resume_timeouts()

                    file_written = 0
                    while True:
                        step_timeout = _remaining_timeout()
                        if step_timeout is not None:
                            with anyio.fail_after(step_timeout):
                                piece: bytes | None = await anyio.to_thread.run_sync(
                                    next, chunk_iter, None
                                )
                        else:
                            piece = await anyio.to_thread.run_sync(next, chunk_iter, None)
                        if piece is None:
                            break
                        if not piece:
                            continue
                        file_written += len(piece)
                        tar_offset += len(piece)
                        if file_written > expected_size:
                            raise SnapshotValidationError(
                                f"Streamed size exceeded header size ({expected_size}) "
                                f"for {spec.path!r}."
                            )
                        comp_out = await anyio.to_thread.run_sync(_compress_piece, piece)
                        for pos in range(0, len(comp_out), chunk_size):
                            last_activity = time.monotonic()
                            yield comp_out[pos : pos + chunk_size]
                            _check_resume_timeouts()

                    if file_written != expected_size:
                        raise SnapshotValidationError(
                            f"Streamed size mismatch for {spec.path!r}: "
                            f"expected {expected_size}, got {file_written}."
                        )

                    remainder = expected_size % tarfile.BLOCKSIZE
                    if remainder > 0:
                        pad = tarfile.NUL * (tarfile.BLOCKSIZE - remainder)
                        tar_offset += len(pad)
                        pad_out = await anyio.to_thread.run_sync(_compress_piece, pad)
                        for pos in range(0, len(pad_out), chunk_size):
                            last_activity = time.monotonic()
                            yield pad_out[pos : pos + chunk_size]
                            _check_resume_timeouts()
                finally:
                    close_iter = getattr(chunk_iter, "close", None)
                    if callable(close_iter):
                        with contextlib.suppress(Exception):
                            close_iter()

            _check_resume_timeouts()

            def _finish_archive(offset: int = tar_offset) -> bytes:
                # Standard POSIX tar end-of-archive: two 512-byte NUL blocks + record padding.
                eof_blocks = tarfile.NUL * (tarfile.BLOCKSIZE * 2)
                end_offset = offset + len(eof_blocks)
                rec_rem = end_offset % tarfile.RECORDSIZE
                if rec_rem > 0:
                    eof_blocks += tarfile.NUL * (tarfile.RECORDSIZE - rec_rem)
                out = bytes(compressor.compress(eof_blocks))
                out += bytes(compressor.flush())
                return out

            step_timeout = _remaining_timeout()
            if step_timeout is not None:
                with anyio.fail_after(step_timeout):
                    final_bytes = await anyio.to_thread.run_sync(_finish_archive)
            else:
                final_bytes = await anyio.to_thread.run_sync(_finish_archive)
            for pos in range(0, len(final_bytes), chunk_size):
                last_activity = time.monotonic()
                yield final_bytes[pos : pos + chunk_size]
                _check_resume_timeouts()
        finally:
            if pinned_holder[0] is not None:
                self._unpin_rev(pinned_holder[0])
                pinned_holder[0] = None
            self._cold_archive_semaphore.release()

    async def get_stats(self) -> SnapshotStats:
        """Return aggregate snapshot, blob, deduplication ratio, and orphan-byte statistics."""

        def _compute() -> SnapshotStats:
            with self._write_lock:
                conn = self._ensure_open_locked()
                snap_rows = conn.execute(
                    "SELECT rev, total_raw_bytes, raw_bytes_equivalent, uploaded_bytes "
                    "FROM snapshots"
                ).fetchall()
                blob_row = conn.execute(
                    "SELECT "
                    "  COUNT(*) AS total_blobs, "
                    "  COALESCE(SUM(size_bytes), 0) AS total_blob_bytes, "
                    "  COALESCE(SUM(CASE WHEN ref_count = 0 THEN 1 ELSE 0 END), 0) "
                    "    AS orphan_blobs, "
                    "  COALESCE(SUM(CASE WHEN ref_count = 0 THEN size_bytes ELSE 0 END), 0) "
                    "    AS orphan_bytes "
                    "FROM blobs WHERE hash != ?",
                    (EMPTY_BLAKE3,),
                ).fetchone()

            total_snapshots = len(snap_rows)
            head_rev = max((int(row["rev"]) for row in snap_rows), default=0)
            total_raw_bytes = sum(int(row["total_raw_bytes"]) for row in snap_rows)
            total_raw_equiv = sum(int(row["raw_bytes_equivalent"]) for row in snap_rows)
            total_uploaded = sum(int(row["uploaded_bytes"]) for row in snap_rows)

            total_blobs = int(blob_row["total_blobs"]) if blob_row is not None else 0
            total_blob_bytes = int(blob_row["total_blob_bytes"]) if blob_row is not None else 0
            orphan_blobs = int(blob_row["orphan_blobs"]) if blob_row is not None else 0
            orphan_bytes = int(blob_row["orphan_bytes"]) if blob_row is not None else 0

            baseline = total_raw_equiv if total_raw_equiv > 0 else total_raw_bytes
            actual_stored = total_uploaded if total_raw_equiv > 0 else total_blob_bytes
            bytes_saved = max(0, baseline - actual_stored)
            dedup_ratio = (baseline / actual_stored) if actual_stored > 0 else 1.0

            return SnapshotStats(
                head_rev=head_rev,
                total_snapshots=total_snapshots,
                total_blobs=total_blobs,
                total_blob_bytes=total_blob_bytes,
                orphan_blobs=orphan_blobs,
                orphan_bytes=orphan_bytes,
                total_raw_bytes=total_raw_bytes,
                total_raw_bytes_equivalent=total_raw_equiv,
                total_uploaded_bytes=total_uploaded,
                bytes_saved=bytes_saved,
                dedup_ratio=dedup_ratio,
                pinned_revs=tuple(sorted(self._pinned_rev_snapshot())),
            )

        return await anyio.to_thread.run_sync(_compute)


__all__ = [
    "BaseRevMismatchError",
    "BlobFormatError",
    "BlobHashMismatchError",
    "BlobLocation",
    "BlobNotFoundError",
    "BlobQuotaExceededError",
    "BlobTooLargeError",
    "DEFAULT_CHECKPOINT_INTERVAL",
    "DEFAULT_COLD_ARCHIVE_CHUNK_SIZE",
    "DEFAULT_MAX_BATCH_FRAMES",
    "DEFAULT_MAX_BATCH_RAW_BYTES",
    "DEFAULT_MAX_BATCH_WIRE_BYTES",
    "DEFAULT_MAX_BLOB_BYTES",
    "DEFAULT_MAX_CACHED_SNAPSHOT_CHUNKS",
    "DEFAULT_MAX_CONCURRENT_MANIFEST_ZSTD",
    "DEFAULT_MAX_ORPHAN_BLOB_BYTES",
    "DEFAULT_MAX_PINNED_SNAPSHOTS",
    "DEFAULT_MAX_STAGING_BLOB_BYTES",
    "DEFAULT_ORPHAN_STAGING_GRACE_SECONDS",
    "DEFAULT_PRESIGN_TTL_SECONDS",
    "DEFAULT_RETAIN_SNAPSHOTS",
    "DEFAULT_SNAPSHOT_CACHE_SIZE",
    "DEFAULT_ZSTD_LEVEL",
    "GcResult",
    "InvalidBlobHashError",
    "MAX_COMMIT_TOTAL_CHUNKS",
    "ManifestStreamBusyError",
    "MaterializeResult",
    "MissingBlobsError",
    "PackCompactResult",
    "SnapshotNotFoundError",
    "SnapshotPolicyError",
    "SnapshotStats",
    "SnapshotStore",
    "SnapshotStoreError",
    "SnapshotValidationError",
    "StorageBusyError",
    "ZSTD_MAX_EXPANSION_RATIO",
    "ZSTD_MAX_WINDOW_BYTES",
    "ZSTD_RATIO_FLOOR_BYTES",
    "encode_blob_batch",
]
