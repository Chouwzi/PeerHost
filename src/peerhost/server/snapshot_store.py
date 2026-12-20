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
from collections import Counter, OrderedDict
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

from peerhost.shared.anvil import (
    DEFAULT_MAX_FIXED_BLOCKS,
    DEFAULT_MAX_MCA_BYTES,
    EXTERNAL_CHUNK_FLAG,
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
    SnapshotChunkSpec,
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
DEFAULT_COLD_ARCHIVE_IDLE_TIMEOUT_SECONDS: float = 30.0
DEFAULT_COLD_ARCHIVE_MAX_DURATION_SECONDS: float = 600.0
MAX_COMMIT_TOTAL_CHUNKS: int = 100_000
_LEASE_CHECK_INTERVAL_SECONDS: float = 5.0
_MAX_CONCURRENT_VERIFY_FIXED_4K: int = 4
_VERIFY_FIXED_4K_BLOB_CACHE_MAX: int = 256

_UNSET: Any = object()
_VALID_SNAPSHOT_KINDS: frozenset[str] = frozenset({"commit", "rollback", "import", "admin"})
_VALID_FILE_MODES: frozenset[str] = frozenset({"whole", "fixed_4k", "anvil_mca", "anvil_empty"})
_MAX_UINT32: int = 0xFFFFFFFF
_TEMP_PREFIX: str = ".ph-"
_TEMP_SUFFIX: str = ".tmp"
_TRASH_DIR_NAME: str = ".trash"
_SCHEMA_VERSION: str = "1"
_MAX_LIST_LIMIT: int = 200
_READER_COMPACT_THRESHOLD: int = 65_536
_STREAM_IO_CHUNK_SIZE: int = 65_536
_SQLITE_IN_CHUNK: int = 500
_HEX_CHARS: frozenset[str] = frozenset("0123456789abcdef")
_MCA_HEADER_UINT32_STRUCT = struct.Struct("!1024I")
_MCA_CHUNK_PREFIX_STRUCT = struct.Struct("!IB")

_SCHEMA_SQL: tuple[str, ...] = (
    """
    CREATE TABLE IF NOT EXISTS schema_meta (
        key TEXT PRIMARY KEY,
        value TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS blobs (
        hash TEXT PRIMARY KEY,
        size_bytes INTEGER NOT NULL CHECK (size_bytes >= 0),
        ref_count INTEGER NOT NULL CHECK (ref_count >= 0),
        created_at REAL NOT NULL
    ) WITHOUT ROWID
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_blobs_orphan
        ON blobs (created_at)
        WHERE ref_count = 0
    """,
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
    """
    CREATE TABLE IF NOT EXISTS snapshot_files (
        rev INTEGER NOT NULL REFERENCES snapshots(rev) ON DELETE CASCADE,
        path TEXT NOT NULL,
        mode TEXT NOT NULL CHECK (mode IN ('whole', 'fixed_4k', 'anvil_mca', 'anvil_empty')),
        size_bytes INTEGER NOT NULL CHECK (size_bytes >= 0),
        sha256_hex TEXT NOT NULL DEFAULT '',
        blake3_hex TEXT NOT NULL,
        blob_hash TEXT NULL REFERENCES blobs(hash),
        mtime_ns INTEGER NOT NULL DEFAULT 0 CHECK (mtime_ns >= 0),
        PRIMARY KEY (rev, path)
    ) WITHOUT ROWID
    """,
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


def _utc_now_iso() -> str:
    return datetime.now(UTC).isoformat().replace("+00:00", "Z")


def _format_snapshot_etag(rev: int, tree_digest: str) -> str:
    return f'"{rev}-{tree_digest[:16]}"'


def _is_temp_name(name: str) -> bool:
    return name.startswith(_TEMP_PREFIX) and name.endswith(_TEMP_SUFFIX)


def _compute_tree_digest(tree: dict[str, SnapshotFileSpec]) -> str:
    """Compute a deterministic lowercase 64-hex BLAKE3 digest over a sorted snapshot tree."""
    parts: list[bytes] = []
    for path in sorted(tree):
        spec = tree[path]
        blob_part = spec.blob_hash if spec.blob_hash is not None else ""
        parts.append(
            f"{spec.path}\0{spec.mode}\0{spec.size_bytes}\0{spec.blake3_hex}\0{blob_part}\0".encode()
        )
        if spec.chunks:
            chunk_tokens = ",".join(
                f"{c.slot_idx}:{c.compression_type}:{c.timestamp_sec}:{c.payload_size}:{c.blob_hash}"
                for c in sorted(spec.chunks, key=lambda item: item.slot_idx)
            )
            parts.append(chunk_tokens.encode("ascii"))
        parts.append(b"\n")
    return blake3_bytes(b"".join(parts))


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

        self._write_lock = threading.Lock()
        self._inflight_lock = threading.Lock()
        self._pin_lock = threading.Lock()
        self._cache_lock = threading.Lock()
        self._blob_batch_semaphore = asyncio.Semaphore(self._max_concurrent_blob_batches)
        self._cold_archive_semaphore = asyncio.Semaphore(self._max_concurrent_cold_archives)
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
        """Close the underlying SQLite connection and clear the snapshot LRU cache."""
        with self._write_lock:
            conn = self._conn
            self._conn = None
            if conn is not None:
                with contextlib.suppress(sqlite3.Error):
                    conn.close()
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
                # F-09: Touch orphan timestamps on matched probes so slow in-flight uploads
                # are not prematurely reaped by the background Auto-GC loop.
                orphan_hits = [h for h, (_sz, rc) in existing.items() if rc == 0]
                if orphan_hits:
                    conn.execute("BEGIN IMMEDIATE")
                    try:
                        for i in range(0, len(orphan_hits), _SQLITE_IN_CHUNK):
                            chunk = orphan_hits[i : i + _SQLITE_IN_CHUNK]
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
        in constant time **before** ``os.fsync()`` and before any shard file or
        SQLite row is committed. On any error or cancellation, all staged temp
        files are removed and in-flight orphan byte reservations are released
        inside a shielded cancel scope. Existing immutable shard files are never
        overwritten, and their ``created_at`` timestamp is bumped atomically to
        avoid races with background GC.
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
            reserved_ref: list[int] = [0]
            ordered_hashes: list[str] = []
            dup_in_batch = 0
            total_raw_bytes = 0
            total_payload_wire_bytes = 0
            frame_count = 0

            def _release_reservation() -> None:
                with self._inflight_lock:
                    amt = reserved_ref[0]
                    if amt > 0:
                        self._inflight_orphan_bytes = max(0, self._inflight_orphan_bytes - amt)
                        reserved_ref[0] = 0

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
                    ) -> tuple[int, Path | None]:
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

                        if _already_staged or _expected == EMPTY_BLAKE3:
                            return len(raw_bytes), None
                        if _target.is_symlink():
                            raise InvalidBlobHashError(
                                f"Refusing symlinked blob shard for {_expected}."
                            )
                        # Stage verified temp file if missing on disk. If already present on disk,
                        # skip overwriting/fsyncing immutable content; atomic commit below bumps
                        # created_at and protects against GC races.
                        if _target.is_file():
                            return len(raw_bytes), None

                        raw_size = len(raw_bytes)
                        with self._write_lock:
                            conn = self._ensure_open_locked()
                            orphan_row = conn.execute(
                                "SELECT COALESCE(SUM(size_bytes), 0) AS total "
                                "FROM blobs WHERE ref_count = 0 AND hash != ?",
                                (EMPTY_BLAKE3,),
                            ).fetchone()
                            current_orphan = (
                                int(orphan_row["total"]) if orphan_row is not None else 0
                            )
                            with self._inflight_lock:
                                if (
                                    current_orphan + self._inflight_orphan_bytes + raw_size
                                    > self._max_orphan_blob_bytes
                                ):
                                    raise BlobQuotaExceededError(
                                        "Unreferenced orphan blob storage quota exceeded "
                                        f"({self._max_orphan_blob_bytes} bytes)."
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
                        return raw_size, tmp_path

                    raw_len, tmp_path = await anyio.to_thread.run_sync(_decode_verify_and_stage)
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

                def _commit_staged() -> BlobBatchUploadResponse:
                    now_ts = time.time()
                    moved_targets: list[Path] = []
                    with self._write_lock:
                        conn = self._ensure_open_locked()
                        conn.execute("BEGIN IMMEDIATE")
                        try:
                            existing = self._query_existing_blobs_locked(conn, ordered_hashes)
                            orphan_row = conn.execute(
                                "SELECT COALESCE(SUM(size_bytes), 0) AS total "
                                "FROM blobs WHERE ref_count = 0 AND hash != ?",
                                (EMPTY_BLAKE3,),
                            ).fetchone()
                            current_orphan = (
                                int(orphan_row["total"]) if orphan_row is not None else 0
                            )

                            new_orphan_bytes = sum(
                                staged[h].size_bytes
                                for h in ordered_hashes
                                if h != EMPTY_BLAKE3 and h not in existing
                            )
                            if current_orphan + new_orphan_bytes > self._max_orphan_blob_bytes:
                                raise BlobQuotaExceededError(
                                    "Unreferenced orphan blob storage quota exceeded "
                                    f"({self._max_orphan_blob_bytes} bytes)."
                                )

                            stored_count = 0
                            dedup_count = dup_in_batch
                            stored_bytes = 0

                            for digest in ordered_hashes:
                                entry = staged[digest]
                                if digest == EMPTY_BLAKE3:
                                    conn.execute(
                                        "UPDATE blobs SET created_at = ? WHERE hash = ?",
                                        (now_ts, EMPTY_BLAKE3),
                                    )
                                    dedup_count += 1
                                    continue

                                # Re-validate target containment & non-symlink right before commit.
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
                                    conn.execute(
                                        "UPDATE blobs SET created_at = ? WHERE hash = ?",
                                        (now_ts, digest),
                                    )
                                    dedup_count += 1
                                else:
                                    conn.execute(
                                        "INSERT INTO blobs (hash, size_bytes, ref_count, "
                                        "created_at) VALUES (?, ?, 0, ?) "
                                        "ON CONFLICT(hash) DO UPDATE "
                                        "SET created_at = excluded.created_at",
                                        (digest, entry.size_bytes, now_ts),
                                    )
                                    stored_count += 1
                                    stored_bytes += entry.size_bytes

                            conn.execute("COMMIT")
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

                if commit_guard is not None:
                    result = await commit_guard(_commit_staged)
                    if not isinstance(result, BlobBatchUploadResponse):
                        raise SnapshotStoreError("commit_guard returned unexpected batch result.")
                    return result
                return await anyio.to_thread.run_sync(_commit_staged)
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
        finally:
            if acquired_sem:
                self._blob_batch_semaphore.release()

    def _read_blob_bytes_sync(self, blob_hash: str) -> bytes:
        """Read and verify a blob from disk via ``O_NOFOLLOW`` (called in worker thread)."""
        validated, target = self._resolve_blob_path(blob_hash)
        if validated == EMPTY_BLAKE3:
            return b""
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

    def read_blob_bytes_bounded_sync(self, blob_hash: str, *, max_bytes: int) -> bytes:
        """Read a CAS blob via ``O_NOFOLLOW`` capped at ``max_bytes`` (for bounded NBT audit)."""
        if max_bytes < 0:
            raise ValueError("max_bytes must be non-negative.")
        validated, target = self._resolve_blob_path(blob_hash)
        if validated == EMPTY_BLAKE3:
            return b""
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
            cap = min(self._max_blob_bytes, max_bytes)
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
        """Read a bounded byte slice ``[offset, offset + length)`` via ``O_NOFOLLOW``."""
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
            next_sector = 2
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
                try:
                    c_hash = validate_blake3_hex(chunk.blob_hash, name="chunk.blob_hash")
                except ValueError as exc:
                    raise SnapshotValidationError(str(exc)) from exc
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
                    )
                )
            compacted_size = next_sector * SECTOR_BYTES
            if (
                spec.size_bytes < compacted_size
                or spec.size_bytes > max_mca_bytes
                or (spec.size_bytes % SECTOR_BYTES) != 0
            ):
                raise SnapshotValidationError(
                    f"anvil_mca file {norm_path!r} size_bytes ({spec.size_bytes}) must be a "
                    f"multiple of {SECTOR_BYTES} between {compacted_size} and {max_mca_bytes}."
                )
        elif spec.mode == "fixed_4k":
            if blob_hash is not None:
                raise SnapshotValidationError(
                    f"fixed_4k file {norm_path!r} must have blob_hash=None."
                )
            if len(spec.chunks) > DEFAULT_MAX_FIXED_BLOCKS:
                raise SnapshotValidationError(
                    f"fixed_4k file {norm_path!r} chunk count ({len(spec.chunks)}) exceeds "
                    f"maximum ({DEFAULT_MAX_FIXED_BLOCKS})."
                )
            if spec.size_bytes > self._max_file_assembly_bytes:
                raise SnapshotValidationError(
                    f"fixed_4k file {norm_path!r} size_bytes ({spec.size_bytes}) exceeds "
                    f"max_file_assembly_bytes ({self._max_file_assembly_bytes})."
                )
            sorted_chunks = sorted(spec.chunks, key=lambda c: c.slot_idx)
            total_chunk_bytes = 0
            for expected_idx, chunk in enumerate(sorted_chunks):
                if chunk.slot_idx != expected_idx:
                    raise SnapshotValidationError(
                        f"fixed_4k chunks for {norm_path!r} must be contiguous from 0."
                    )
                if (
                    isinstance(chunk.payload_size, bool)
                    or not isinstance(chunk.payload_size, int)
                    or not (0 <= chunk.payload_size <= FIXED_BLOCK_BYTES)
                ):
                    raise SnapshotValidationError(
                        f"fixed_4k block {chunk.slot_idx} payload_size ({chunk.payload_size!r}) "
                        f"exceeds FIXED_BLOCK_BYTES ({FIXED_BLOCK_BYTES}) in {norm_path!r}."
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
                    f"fixed_4k file {norm_path!r} chunk sum ({total_chunk_bytes}) "
                    f"!= size_bytes ({spec.size_bytes})."
                )
            if spec.size_bytes == 0 and blake3_hex != EMPTY_BLAKE3:
                raise SnapshotValidationError(
                    f"Empty fixed_4k file {norm_path!r} must have EMPTY_BLAKE3 digest."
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

    def _load_tree_locked(
        self,
        conn: sqlite3.Connection,
        rev: int,
    ) -> dict[str, SnapshotFileSpec]:
        if rev == 0:
            return {}
        chunk_map: dict[str, list[SnapshotChunkSpec]] = {}
        chunk_rows = conn.execute(
            "SELECT path, slot_idx, compression_type, timestamp_sec, payload_size, blob_hash "
            "FROM snapshot_chunks WHERE rev = ? ORDER BY path ASC, slot_idx ASC",
            (rev,),
        ).fetchall()
        for crow in chunk_rows:
            cpath = str(crow["path"])
            chunk_map.setdefault(cpath, []).append(
                SnapshotChunkSpec(
                    slot_idx=int(crow["slot_idx"]),
                    compression_type=int(crow["compression_type"]),
                    timestamp_sec=int(crow["timestamp_sec"]),
                    payload_size=int(crow["payload_size"]),
                    blob_hash=str(crow["blob_hash"]),
                )
            )

        tree: dict[str, SnapshotFileSpec] = {}
        file_rows = conn.execute(
            "SELECT path, mode, size_bytes, sha256_hex, blake3_hex, blob_hash, mtime_ns "
            "FROM snapshot_files WHERE rev = ? ORDER BY path ASC",
            (rev,),
        ).fetchall()
        for frow in file_rows:
            fpath = str(frow["path"])
            mode_val: SnapshotFileMode = str(frow["mode"])  # type: ignore[assignment]
            raw_blob = frow["blob_hash"]
            tree[fpath] = SnapshotFileSpec(
                path=fpath,
                mode=mode_val,
                size_bytes=int(frow["size_bytes"]),
                sha256_hex=str(frow["sha256_hex"]),
                blake3_hex=str(frow["blake3_hex"]),
                blob_hash=str(raw_blob) if raw_blob is not None else None,
                mtime_ns=int(frow["mtime_ns"]),
                chunks=chunk_map.get(fpath, []),
            )
        return tree

    def _cache_put(self, detail: SnapshotDetailResponse, etag: str) -> None:
        if self._snapshot_cache_size <= 0:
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
            for frow in conn.execute(
                "SELECT blob_hash, COUNT(*) AS cnt FROM snapshot_files "
                "WHERE rev = ? AND blob_hash IS NOT NULL GROUP BY blob_hash",
                (candidate_rev,),
            ):
                ref_deltas[str(frow["blob_hash"])] += int(frow["cnt"])
            for crow in conn.execute(
                "SELECT blob_hash, COUNT(*) AS cnt FROM snapshot_chunks "
                "WHERE rev = ? GROUP BY blob_hash",
                (candidate_rev,),
            ):
                ref_deltas[str(crow["blob_hash"])] += int(crow["cnt"])

            conn.execute("DELETE FROM snapshots WHERE rev = ?", (candidate_rev,))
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

    def _insert_snapshot_tree_locked(
        self,
        conn: sqlite3.Connection,
        *,
        new_rev: int,
        parent_rev: int,
        host_epoch: int,
        host_id: str,
        actor: str,
        kind: SnapshotKind,
        note: str,
        tree: dict[str, SnapshotFileSpec],
        raw_bytes_equivalent: int,
        uploaded_bytes: int,
        changed_files: int,
        deleted_files: int,
    ) -> SnapshotDetailResponse:
        sorted_files = [tree[path] for path in sorted(tree)]
        tree_digest = _compute_tree_digest(tree)
        file_count = len(sorted_files)
        total_raw_bytes = sum(item.size_bytes for item in sorted_files)
        created_at = _utc_now_iso()

        conn.execute(
            "INSERT INTO snapshots ("
            "rev, parent_rev, host_epoch, host_id, actor, kind, note, tree_digest, "
            "file_count, total_raw_bytes, raw_bytes_equivalent, uploaded_bytes, "
            "changed_files, deleted_files, created_at"
            ") VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                new_rev,
                parent_rev,
                host_epoch,
                host_id,
                actor,
                kind,
                note,
                tree_digest,
                file_count,
                total_raw_bytes,
                raw_bytes_equivalent,
                uploaded_bytes,
                changed_files,
                deleted_files,
                created_at,
            ),
        )

        ref_counts: Counter[str] = Counter()
        file_rows: list[tuple[Any, ...]] = []
        chunk_rows: list[tuple[Any, ...]] = []

        for spec in sorted_files:
            file_rows.append(
                (
                    new_rev,
                    spec.path,
                    spec.mode,
                    spec.size_bytes,
                    spec.sha256_hex,
                    spec.blake3_hex,
                    spec.blob_hash,
                    spec.mtime_ns,
                )
            )
            if spec.blob_hash is not None:
                ref_counts[spec.blob_hash] += 1
            for chunk in spec.chunks:
                chunk_rows.append(
                    (
                        new_rev,
                        spec.path,
                        chunk.slot_idx,
                        chunk.compression_type,
                        chunk.timestamp_sec,
                        chunk.payload_size,
                        chunk.blob_hash,
                    )
                )
                ref_counts[chunk.blob_hash] += 1

        if file_rows:
            conn.executemany(
                "INSERT INTO snapshot_files ("
                "rev, path, mode, size_bytes, sha256_hex, blake3_hex, blob_hash, mtime_ns"
                ") VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                file_rows,
            )
        if chunk_rows:
            conn.executemany(
                "INSERT INTO snapshot_chunks ("
                "rev, path, slot_idx, compression_type, timestamp_sec, payload_size, blob_hash"
                ") VALUES (?, ?, ?, ?, ?, ?, ?)",
                chunk_rows,
            )
        if ref_counts:
            conn.executemany(
                "UPDATE blobs SET ref_count = ref_count + ? WHERE hash = ?",
                [(count, digest) for digest, count in ref_counts.items()],
            )

        etag = _format_snapshot_etag(new_rev, tree_digest)
        summary = SnapshotSummary(
            rev=new_rev,
            parent_rev=parent_rev,
            host_epoch=host_epoch,
            host_id=host_id,
            actor=actor,
            kind=kind,
            note=note,
            tree_digest=tree_digest,
            file_count=file_count,
            total_raw_bytes=total_raw_bytes,
            raw_bytes_equivalent=raw_bytes_equivalent,
            uploaded_bytes=uploaded_bytes,
            changed_files=changed_files,
            deleted_files=deleted_files,
            created_at=created_at,
            etag=etag,
        )
        return SnapshotDetailResponse(summary=summary, files=sorted_files)

    @staticmethod
    def _fixed_4k_fingerprint(
        spec: SnapshotFileSpec,
    ) -> tuple[str, int, str, tuple[tuple[int, int, str], ...]]:
        """Return an immutable verification key for a normalized ``fixed_4k`` file spec."""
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
    ) -> None:
        """Stream-verify that concatenated ``fixed_4k`` chunk blobs match ``spec.blake3_hex``."""
        try:
            import blake3
        except ImportError as exc:  # pragma: no cover - required server dependency
            raise RuntimeError("The 'blake3' package is required for BLAKE3 hashing.") from exc

        local_cache: OrderedDict[str, bytes] = (
            blob_cache if blob_cache is not None else OrderedDict()
        )
        local_missing: set[str] = missing_cache if missing_cache is not None else set()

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
                    chunk_bytes = self._read_blob_bytes_sync(digest)
                except BlobNotFoundError:
                    local_missing.add(digest)
                    missing.add(digest)
                    continue
                if len(chunk_bytes) <= FIXED_BLOCK_BYTES:
                    local_cache[digest] = chunk_bytes
                    local_cache.move_to_end(digest)
                    while len(local_cache) > _VERIFY_FIXED_4K_BLOB_CACHE_MAX:
                        local_cache.popitem(last=False)

            if len(chunk_bytes) != chunk.payload_size:
                raise SnapshotValidationError(
                    f"fixed_4k file {spec.path!r} block {chunk.slot_idx} blob "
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
                f"fixed_4k file {spec.path!r} assembled byte count ({total_bytes}) "
                f"!= size_bytes ({spec.size_bytes})."
            )
        actual_hex = hasher.hexdigest()
        if not verify_blake3(actual_hex, spec.blake3_hex):
            raise SnapshotValidationError(
                f"fixed_4k file {spec.path!r} blake3_hex mismatch: "
                f"declared {spec.blake3_hex}, computed {actual_hex}."
            )

    async def verify_fixed_4k_specs(
        self,
        files: Sequence[SnapshotFileSpec],
        *,
        bypass_host_policy: bool = False,
    ) -> frozenset[tuple[str, int, str, tuple[tuple[int, int, str], ...]]]:
        """Pre-verify ``fixed_4k`` whole-file BLAKE3 digests outside ``_write_lock`` (F-07).

        Must be called BEFORE acquiring ``.session.lock`` / ``_write_lock`` so streaming
        disk reads never stall concurrent Host heartbeats or leases.
        """
        self._validate_commit_total_chunks(files)
        fixed_raw = [spec for spec in files if spec.mode == "fixed_4k"]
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
        verified_fixed_4k: frozenset[tuple[str, int, str, tuple[tuple[int, int, str], ...]]]
        | None = None,
    ) -> SnapshotDetailResponse:
        """Atomically commit a new snapshot revision synchronously under ``_write_lock``.

        Designed to be invoked directly inside
        ``session_store.run_if_active_host(token, ..., expected_epoch=...)`` so
        the global lock order holds strictly without epoch TOCTOU (Amendment #2).
        """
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

        normalized_files: list[SnapshotFileSpec] = []
        seen_file_folded: set[str] = set()
        referenced_sizes: dict[str, int] = {}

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
                prev_sz = referenced_sizes.get(chunk.blob_hash)
                if prev_sz is not None and prev_sz != chunk.payload_size:
                    raise SnapshotValidationError(
                        f"Conflicting size declarations for blob {chunk.blob_hash}."
                    )
                referenced_sizes[chunk.blob_hash] = chunk.payload_size
            normalized_files.append(spec)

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

        pruned_revs: list[int] = []
        with self._write_lock:
            conn = self._ensure_open_locked()
            conn.execute("BEGIN IMMEDIATE")
            try:
                head = self._head_rev_locked(conn)
                if base_rev != head:
                    raise BaseRevMismatchError(base_rev, head)

                if referenced_sizes:
                    existing_blobs = self._query_existing_blobs_locked(
                        conn, referenced_sizes.keys()
                    )
                    missing = sorted(
                        digest for digest in referenced_sizes if digest not in existing_blobs
                    )
                    if missing:
                        raise MissingBlobsError(missing)
                    for digest, expected_size in referenced_sizes.items():
                        actual_size, _ = existing_blobs[digest]
                        if actual_size != expected_size:
                            raise SnapshotValidationError(
                                f"Blob {digest} size mismatch: descriptor says {expected_size}, "
                                f"stored blob is {actual_size} bytes."
                            )

                # F-07 defense-in-depth: ensure every fixed_4k whole-file BLAKE3 digest was
                # verified (either pre-lock via verify_fixed_4k_specs or here for direct callers).
                fallback_blob_cache: OrderedDict[str, bytes] = OrderedDict()
                fallback_missing_cache: set[str] = set()
                for spec in normalized_files:
                    if spec.mode == "fixed_4k":
                        fp = self._fixed_4k_fingerprint(spec)
                        if verified_fixed_4k is None or fp not in verified_fixed_4k:
                            self._verify_fixed_4k_spec_sync(
                                spec,
                                blob_cache=fallback_blob_cache,
                                missing_cache=fallback_missing_cache,
                            )

                next_tree = self._load_tree_locked(conn, head)
                folded_existing: dict[str, str] = {p.casefold(): p for p in next_tree}

                deleted_count = 0
                for del_path in normalized_deleted:
                    folded = del_path.casefold()
                    existing_path = folded_existing.get(folded)
                    if existing_path is None:
                        continue
                    if existing_path != del_path:
                        raise SnapshotValidationError(
                            f"Case-folded path mismatch on delete: {del_path!r} vs "
                            f"{existing_path!r}."
                        )
                    del next_tree[existing_path]
                    del folded_existing[folded]
                    deleted_count += 1

                for spec in normalized_files:
                    folded = spec.path.casefold()
                    existing_path = folded_existing.get(folded)
                    if existing_path is not None and existing_path != spec.path:
                        raise SnapshotValidationError(
                            f"Case-folded path collision with existing file: "
                            f"{spec.path!r} vs {existing_path!r}."
                        )
                    next_tree[spec.path] = spec
                    folded_existing[folded] = spec.path

                _validate_no_ancestor_collisions(folded_existing)

                next_file_count = len(next_tree)
                next_total_bytes = sum(item.size_bytes for item in next_tree.values())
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
                detail = self._insert_snapshot_tree_locked(
                    conn,
                    new_rev=new_rev,
                    parent_rev=head,
                    host_epoch=host_epoch,
                    host_id=host_id.strip(),
                    actor=actor.strip() if actor else host_id.strip(),
                    kind=kind,
                    note=note,
                    tree=next_tree,
                    raw_bytes_equivalent=raw_bytes_equivalent,
                    uploaded_bytes=uploaded_bytes,
                    changed_files=len(normalized_files),
                    deleted_files=deleted_count,
                )
                now_ts = time.time()
                # F-05: Epoch-boundary auto-pinning (24h TTL), deduplicated on tree_digest change.
                if prev_meta is not None:
                    prev_host_id = str(prev_meta["host_id"])
                    prev_epoch = int(prev_meta["host_epoch"])
                    prev_digest = str(prev_meta["tree_digest"])
                    if (
                        (prev_host_id != detail.summary.host_id or prev_epoch != host_epoch)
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
        self._cache_put(detail, detail.summary.etag)
        return detail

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
        verified_fixed_4k: frozenset[tuple[str, int, str, tuple[tuple[int, int, str], ...]]]
        | None = None,
    ) -> SnapshotDetailResponse:
        """Async wrapper around :meth:`commit_snapshot_sync`, optionally inside ``commit_guard``."""
        fn = functools.partial(
            self.commit_snapshot_sync,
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
            verified_fixed_4k=verified_fixed_4k,
        )
        if commit_guard is not None:
            result = await commit_guard(fn)
            if not isinstance(result, SnapshotDetailResponse):
                raise SnapshotStoreError("commit_guard returned unexpected snapshot result.")
            return result
        return await anyio.to_thread.run_sync(fn)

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

        def _diff() -> SnapshotDiffResponse:
            with self._write_lock:
                conn = self._ensure_open_locked()
                for target_rev in (rev_a, rev_b):
                    if target_rev > 0:
                        exists = conn.execute(
                            "SELECT 1 FROM snapshots WHERE rev = ?", (target_rev,)
                        ).fetchone()
                        if exists is None:
                            raise SnapshotNotFoundError(f"Snapshot rev {target_rev} not found.")
                tree_a = self._load_tree_locked(conn, rev_a)
                tree_b = self._load_tree_locked(conn, rev_b)

            added: list[SnapshotDiffEntry] = []
            modified: list[SnapshotDiffEntry] = []
            deleted: list[str] = sorted(path for path in tree_a if path not in tree_b)

            for path in sorted(tree_b):
                fb = tree_b[path]
                fa = tree_a.get(path)
                if fa is None:
                    if fb.mode in ("anvil_mca", "fixed_4k"):
                        unique_bytes: dict[str, int] = {}
                        for chunk in fb.chunks:
                            if chunk.blob_hash != EMPTY_BLAKE3:
                                unique_bytes[chunk.blob_hash] = chunk.payload_size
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

                if fa.mode == fb.mode and fb.mode in ("anvil_mca", "fixed_4k"):
                    slots_a = {
                        c.slot_idx: (
                            c.compression_type,
                            c.timestamp_sec,
                            c.payload_size,
                            c.blob_hash,
                        )
                        for c in fa.chunks
                    }
                    slots_b = {
                        c.slot_idx: (
                            c.compression_type,
                            c.timestamp_sec,
                            c.payload_size,
                            c.blob_hash,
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
                            if vb is not None and vb[3] != EMPTY_BLAKE3 and vb[3] not in hashes_a:
                                new_blobs[vb[3]] = vb[2]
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
                    if fb.mode in ("anvil_mca", "fixed_4k"):
                        unique_bytes = {
                            c.blob_hash: c.payload_size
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
                    exists = conn.execute(
                        "SELECT 1 FROM snapshots WHERE rev = ?", (target_rev,)
                    ).fetchone()
                    if exists is None:
                        raise SnapshotNotFoundError(f"Snapshot rev {target_rev} not found.")
                    head = self._head_rev_locked(conn)
                    effective_epoch = (
                        host_epoch if host_epoch is not None else self._max_epoch_locked(conn)
                    )
                    target_tree = self._load_tree_locked(conn, target_rev)
                    _validate_no_ancestor_collisions({p.casefold(): p for p in target_tree})
                    target_file_count = len(target_tree)
                    target_total_bytes = sum(item.size_bytes for item in target_tree.values())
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
                    head_tree = self._load_tree_locked(conn, head)

                    changed_files = sum(
                        1
                        for path, spec in target_tree.items()
                        if path not in head_tree or head_tree[path] != spec
                    )
                    deleted_files = sum(1 for path in head_tree if path not in target_tree)
                    new_rev = head + 1
                    detail = self._insert_snapshot_tree_locked(
                        conn,
                        new_rev=new_rev,
                        parent_rev=head,
                        host_epoch=effective_epoch,
                        host_id=cleaned_host,
                        actor=cleaned_actor,
                        kind="rollback",
                        note=resolved_note,
                        tree=target_tree,
                        raw_bytes_equivalent=0,
                        uploaded_bytes=0,
                        changed_files=changed_files,
                        deleted_files=deleted_files,
                    )
                    pruned_revs = self._prune_excess_snapshots_locked(conn, time.time())
                    conn.execute("COMMIT")
                    self._maybe_checkpoint_locked(conn)
                except BaseException:
                    with contextlib.suppress(sqlite3.Error):
                        conn.execute("ROLLBACK")
                    raise

            if pruned_revs:
                self._cache_evict(pruned_revs)
            self._cache_put(detail, detail.summary.etag)
            return detail

        if commit_guard is not None:
            result = await commit_guard(_rollback)
            if not isinstance(result, SnapshotDetailResponse):
                raise SnapshotStoreError("commit_guard returned unexpected rollback result.")
            return result
        return await anyio.to_thread.run_sync(_rollback)

    async def gc_unreferenced_blobs(
        self,
        grace_seconds: float = 60.0,
        *,
        dry_run: bool = False,
    ) -> GcResult:
        """Reclaim orphan blobs safely via ``blobs/.trash/`` move-then-commit-then-unlink.

        Implements Amendment #3: while holding ``_write_lock``, moves expired
        ``ref_count = 0`` shards into ``blobs/.trash/<hash>.<nonce>``, commits
        the SQLite ``DELETE``, and unlinks trash files **after** releasing
        ``_write_lock`` so concurrent uploads of the same hash can never lose
        newly written blobs. Never deletes ``EMPTY_BLAKE3`` or blobs belonging
        to pinned revisions.
        """
        if (
            isinstance(grace_seconds, bool)
            or not isinstance(grace_seconds, (int, float))
            or not math.isfinite(grace_seconds)
            or grace_seconds < 0
        ):
            raise ValueError("grace_seconds must be a finite non-negative number.")

        def _run_gc() -> GcResult:
            trash_to_unlink: list[Path] = []
            pruned_revs: list[int] = []
            now_ts = time.time()
            cutoff = now_ts - float(grace_seconds)

            with self._write_lock:
                conn = self._ensure_open_locked()
                conn.execute("BEGIN IMMEDIATE")
                try:
                    if not dry_run:
                        pruned_revs = self._prune_excess_snapshots_locked(conn, now_ts)

                    if grace_seconds == 0:
                        rows = conn.execute(
                            "SELECT hash, size_bytes FROM blobs "
                            "WHERE ref_count = 0 AND hash != ? AND created_at <= ?",
                            (EMPTY_BLAKE3, cutoff),
                        ).fetchall()
                    else:
                        rows = conn.execute(
                            "SELECT hash, size_bytes FROM blobs "
                            "WHERE ref_count = 0 AND hash != ? AND created_at < ?",
                            (EMPTY_BLAKE3, cutoff),
                        ).fetchall()

                    pinned = self._pinned_rev_snapshot()
                    pinned_hashes: set[str] = set()
                    for pinned_rev in pinned:
                        for frow in conn.execute(
                            "SELECT blob_hash FROM snapshot_files "
                            "WHERE rev = ? AND blob_hash IS NOT NULL",
                            (pinned_rev,),
                        ):
                            pinned_hashes.add(str(frow["blob_hash"]))
                        for crow in conn.execute(
                            "SELECT blob_hash FROM snapshot_chunks WHERE rev = ?",
                            (pinned_rev,),
                        ):
                            pinned_hashes.add(str(crow["blob_hash"]))

                    candidates = [
                        (str(r["hash"]), int(r["size_bytes"]))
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
                            reclaimed_bytes=sum(sz for _, sz in candidates),
                            dry_run=dry_run,
                            hashes=tuple(h for h, _ in candidates),
                        )
                    else:
                        trash_dir = self._trash_dir_path()
                        trash_dir.mkdir(parents=True, exist_ok=True)
                        nonce = secrets.token_hex(8)
                        moved: list[tuple[Path, Path]] = []
                        try:
                            for digest, _ in candidates:
                                _, blob_path = self._resolve_blob_path(digest)
                                trash_path = trash_dir / f"{digest}.{nonce}"
                                if blob_path.exists() and not blob_path.is_symlink():
                                    os.replace(blob_path, trash_path)
                                    moved.append((blob_path, trash_path))
                            conn.executemany(
                                "DELETE FROM blobs WHERE hash = ? AND ref_count = 0",
                                [(digest,) for digest, _ in candidates],
                            )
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
                        conn.execute("ROLLBACK")
                    raise

            if pruned_revs:
                self._cache_evict(pruned_revs)

            if early_result is not None:
                return early_result

            # Unlink trashed files strictly OUTSIDE _write_lock.
            for trash_path in trash_to_unlink:
                unlink_quietly(trash_path)

            return GcResult(
                deleted_blobs=len(candidates),
                reclaimed_bytes=sum(sz for _, sz in candidates),
                dry_run=False,
                hashes=tuple(h for h, _ in candidates),
            )

        return await anyio.to_thread.run_sync(_run_gc)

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
        if spec.mode == "fixed_4k":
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
    ) -> tuple[int, Iterator[bytes]]:
        """Return ``(exact_byte_size, streaming_chunk_iterator)`` without full-file buffering."""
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

        if spec.mode == "fixed_4k":
            if spec.size_bytes > self._max_file_assembly_bytes:
                raise SnapshotValidationError(
                    f"fixed_4k file {spec.path!r} exceeds max_file_assembly_bytes."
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
                    if len(raw) != chunk_spec.payload_size or len(raw) > FIXED_BLOCK_BYTES:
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
                            f"Assembled fixed_4k size exceeds expected {expected_size} "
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
                        f"Assembled fixed_4k size mismatch for {spec.path!r}: "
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
            plan: list[tuple[SnapshotChunkSpec, int]] = []
            next_sector = 2
            seen: set[int] = set()
            for slot in ordered_slots:
                if not (0 <= slot.slot_idx < SLOT_COUNT) or slot.slot_idx in seen:
                    raise SnapshotValidationError(
                        f"Invalid or duplicate anvil_mca slot {slot.slot_idx} in {spec.path!r}."
                    )
                seen.add(slot.slot_idx)
                if slot.compression_type not in VALID_COMPRESSION_TYPES:
                    raise SnapshotValidationError(
                        f"Unsupported compression type {slot.compression_type} in {spec.path!r}."
                    )
                if not (0 <= slot.payload_size <= MAX_INLINE_PAYLOAD_BYTES):
                    raise SnapshotValidationError(
                        f"Invalid anvil_mca payload_size {slot.payload_size} in {spec.path!r}."
                    )
                sector_count = (4 + 1 + slot.payload_size + SECTOR_BYTES - 1) // SECTOR_BYTES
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
                plan.append((slot, sector_count))
                next_sector = end_sector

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
                for slot, sector_count in plan:
                    prefix = _MCA_CHUNK_PREFIX_STRUCT.pack(
                        1 + slot.payload_size, slot.compression_type
                    )
                    pad_len = (sector_count * SECTOR_BYTES) - (5 + slot.payload_size)
                    pad_bytes = b"\x00" * pad_len if pad_len > 0 else b""
                    if slot.payload_size == 0:
                        yield from _emit_slices((prefix, pad_bytes))
                        continue
                    payload = self._read_blob_bytes_sync(slot.blob_hash)
                    if len(payload) != slot.payload_size:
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

    def _pin_and_load_snapshot_sync(self, rev: int | None) -> tuple[int, SnapshotDetailResponse]:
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
            try:
                summary = self._row_to_summary(row)
                tree = self._load_tree_locked(conn, target_rev)
                detail = SnapshotDetailResponse(
                    summary=summary,
                    files=[tree[p] for p in sorted(tree)],
                )
            except BaseException:
                self._unpin_rev(target_rev)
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

        pinned_rev, detail = await anyio.to_thread.run_sync(self._pin_and_load_snapshot_sync, rev)
        try:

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
            self._unpin_rev(pinned_rev)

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

        pinned_rev: int | None = None
        try:
            zstd = _import_zstandard()
            step_timeout = _remaining_timeout()
            if step_timeout is not None:
                with anyio.fail_after(step_timeout):
                    pinned_rev, detail = await anyio.to_thread.run_sync(
                        self._pin_and_load_snapshot_sync, rev
                    )
            else:
                pinned_rev, detail = await anyio.to_thread.run_sync(
                    self._pin_and_load_snapshot_sync, rev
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
            if pinned_rev is not None:
                self._unpin_rev(pinned_rev)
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
    "BlobNotFoundError",
    "BlobQuotaExceededError",
    "BlobTooLargeError",
    "DEFAULT_CHECKPOINT_INTERVAL",
    "DEFAULT_COLD_ARCHIVE_CHUNK_SIZE",
    "DEFAULT_MAX_BATCH_FRAMES",
    "DEFAULT_MAX_BATCH_RAW_BYTES",
    "DEFAULT_MAX_BATCH_WIRE_BYTES",
    "DEFAULT_MAX_BLOB_BYTES",
    "DEFAULT_MAX_ORPHAN_BLOB_BYTES",
    "DEFAULT_MAX_PINNED_SNAPSHOTS",
    "DEFAULT_RETAIN_SNAPSHOTS",
    "DEFAULT_SNAPSHOT_CACHE_SIZE",
    "DEFAULT_ZSTD_LEVEL",
    "GcResult",
    "InvalidBlobHashError",
    "MAX_COMMIT_TOTAL_CHUNKS",
    "MaterializeResult",
    "MissingBlobsError",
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
