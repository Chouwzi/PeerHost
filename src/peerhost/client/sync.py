"""Deep World synchronization engine decoupled from HTTP transport and terminal UI.

Replaces the legacy 923-line God-module with a single :class:`SyncEngine` operating across
two clean seams:
- :class:`~peerhost.client.api_client.CoordinatorPort` for remote Coordinator I/O.
- :class:`ProgressSink` (defaulting to :class:`NullProgressSink`) for optional UI feedback.

Key invariants and fixes:
- Shares one :class:`~peerhost.shared.files.StatCache` across both Host and Participant modes.
- Validates every manifest and local relative path via :func:`resolve_within` before touching disk.
- Streams downloads to unique sibling temp files and verifies SHA-256 **before** ``os.replace``.
- Re-computes SHA-256 **inside** the upload retry loop so mid-upload mutations retry with fresh
  digests.
- Reverts restricted/read-only local modifications via streaming chunks (never buffers full file
  in RAM).
- Unifies initial and final Host directory scans into one concurrent :meth:`scan_and_upload`.
"""

from __future__ import annotations

import asyncio
import contextlib
import errno
import fnmatch
import hashlib
import inspect
import logging
import math
import os
import re
import secrets
import stat
import struct
import sys
import tarfile
import tempfile
import time
import zlib
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, BinaryIO, Protocol, runtime_checkable

import anyio
from watchfiles import Change, awatch

from peerhost.client.api_client import (
    DEFAULT_MAX_BATCH_WIRE_BYTES,
    MAX_PHB1_FRAMES,
    CoordinatorError,
    CoordinatorPort,
    DeltaCoordinatorPort,
    EpochStaleError,
    ForbiddenError,
    IntegrityError,
    NetworkError,
    NotFoundError,
    PayloadTooLargeError,
    RateLimitedError,
    ScalingCoordinatorPort,
    ServerError,
    UnauthorizedError,
)
from peerhost.client.config import (
    DEFAULT_MAX_COLD_ARCHIVE_BYTES,
    DEFAULT_MAX_DOWNLOAD_BYTES,
    DEFAULT_MAX_MANIFEST_ENTRIES,
    DEFAULT_SYNC_RAM_BUDGET_BYTES,
)
from peerhost.client.snapshot import compute_logical_spec_digest
from peerhost.shared.anvil import (
    BLOB_CODEC_CANONICAL_NBT,
    COMPRESSION_ZLIB,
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
    AnvilFormatError,
    ChunkSlot,
    assemble_fixed_blocks,
    assemble_mca,
    should_zstd_compress_chunk,
    slots_from_sparse,
    split_fixed_blocks,
    split_mca_chunks,
)
from peerhost.shared.files import (
    EMPTY_BLAKE3,
    HASH_CHUNK_SIZE,
    StatCache,
    blake3_bytes,
    is_valid_blake3,
    is_valid_sha256,
    unlink_quietly,
    verify_blake3,
    verify_sha256,
)
from peerhost.shared.nbt_codec import (
    MAX_RAW_NBT_BYTES,
    NbtCodecError,
    decode_anvil_chunk_nbt,
    encode_anvil_chunk_zlib,
)
from peerhost.shared.paths import (
    PathTraversalError,
    executable_name,
    has_symlink_component,
    normalize_rel_path,
    resolve_within,
)
from peerhost.shared.phb1 import ZSTD_MAGIC
from peerhost.shared.policy import DEFAULT_SYNC_POLICY, SyncPolicy
from peerhost.shared.protocol import (
    ManifestFileEntry,
    SnapshotDetailResponse,
    SnapshotFileSpec,
    WorldManifestResponse,
    WorldSyncConfigResponse,
)

_default_logger = logging.getLogger(__name__)

DEFAULT_DOWNLOAD_MAX_RETRIES: int = 3
DEFAULT_WATCH_DEBOUNCE_MS: int = 300
DEFAULT_MAX_SYNC_RAM_BYTES: int = 256 * 1024 * 1024  # 256 MiB aggregate RAM cap for snapshot blobs
_MAX_RETRY_AFTER_SECONDS: float = 30.0
_MAX_FETCH_BATCH_EST_BYTES: int = 32 * 1024 * 1024  # 32 MiB (< 64 MiB PHB1 wire cap)
_MAX_COLD_ARCHIVE_ZSTD_WINDOW: int = 16 * 1024 * 1024  # 16 MiB
_COLD_ARCHIVE_RATIO_FLOOR_BYTES: int = 16 * 1024 * 1024  # 16 MiB (allows sparse zero .mca headers)
_COLD_ARCHIVE_MAX_EXPANSION_RATIO: int = 200
_DEFAULT_MAX_COLD_ARCHIVE_BYTES: int = DEFAULT_MAX_COLD_ARCHIVE_BYTES  # 64 GiB
_MAX_COLD_PAX_HEADERS: int = 32
_MAX_COLD_PAX_BYTES: int = 16 * 1024  # 16 KiB
_MAX_COLD_GNULONG_BYTES: int = 16 * 1024  # 16 KiB
_MAX_COLD_EXT_HEADER_DEPTH: int = 2
_COLD_ZSTD_VERIFY_SLICE_BYTES: int = 64
_PAX_RECORD_LEN_RE = re.compile(rb"([0-9]{1,8}) ")
_UNSUPPORTED_V3_STATUS_CODES: frozenset[int] = frozenset({404, 405, 501})
_MAX_STANDALONE_DIRTY_PASSES: int = 3


@dataclass(frozen=True, slots=True)
class _SnapshotFileMeta:
    """Local O(1) snapshot file fingerprint avoiding full re-reads and codec=1 thrash."""

    mtime_ns: int
    size_bytes: int
    blake3_hex: str
    header_blake3: str | None
    logical_spec_digest: str


@runtime_checkable
class ProgressSink(Protocol):
    """UI-agnostic progress callback seam for streaming sync transfers."""

    def on_phase(self, name: str, total: int) -> None:
        """Begin a transfer phase whose expected total size is ``total`` bytes."""
        ...

    def on_advance(self, path: str, bytes_delta: int) -> None:
        """Record ``bytes_delta`` newly transferred bytes for ``path``."""
        ...

    def on_complete(self, name: str) -> None:
        """Close out a previously started transfer phase."""
        ...


class NullProgressSink:
    """Default no-op :class:`ProgressSink` used when running headless or in tests."""

    def on_phase(self, name: str, total: int) -> None:
        return None

    def on_advance(self, path: str, bytes_delta: int) -> None:
        return None

    def on_complete(self, name: str) -> None:
        return None


@dataclass(slots=True)
class SyncReport:
    """Observable outcome summary returned by :meth:`SyncEngine.sync_from_server` and uploads."""

    success: bool
    downloaded: int = 0
    uploaded: int = 0
    skipped: int = 0
    deleted: int = 0
    reverted: int = 0
    failed: list[str] = field(default_factory=list)
    manifest_hashes: dict[str, str] = field(default_factory=dict)
    bytes_transferred: int = 0
    total_candidates: int = 0


def _matches_any_glob(rel_path: str, patterns: Sequence[str]) -> bool:
    folded = rel_path.casefold()
    basename = folded.rsplit("/", 1)[-1]
    for raw in patterns:
        pat = raw.replace("\\", "/").strip().casefold()
        if not pat:
            continue
        if "/" in pat:
            if fnmatch.fnmatchcase(folded, pat):
                return True
        elif fnmatch.fnmatchcase(folded, pat) or fnmatch.fnmatchcase(basename, pat):
            return True
    return False


def _ensure_safe_parent_dirs(
    resolved_root: Path,
    normalized_rel: str,
    *,
    created_dirs: list[Path] | None = None,
) -> None:
    """Create missing parent directories under ``resolved_root`` without following symlinks."""
    if resolved_root.is_symlink():
        raise PathTraversalError(f"Root path is a symlink: {resolved_root!r}")
    resolved_root.mkdir(parents=True, exist_ok=True)
    parts = normalized_rel.split("/")
    current = resolved_root
    for segment in parts[:-1]:
        current = current / segment
        if current.is_symlink():
            raise PathTraversalError(f"Path contains a symlink component: {normalized_rel!r}")
        if current.exists():
            if not current.is_dir():
                raise PathTraversalError(
                    f"Parent path is not a directory for {normalized_rel!r}: {current}"
                )
        else:
            current.mkdir(exist_ok=True)
            if current.is_symlink():
                raise PathTraversalError(f"Path contains a symlink component: {normalized_rel!r}")
            if created_dirs is not None:
                created_dirs.append(current)
    if has_symlink_component(resolved_root, normalized_rel):
        raise PathTraversalError(f"Path contains a symlink component: {normalized_rel!r}")


def _scan_safe_local_files(watch_dir: Path) -> list[tuple[str, Path, int]]:
    """Walk ``watch_dir`` returning ``(rel_path, candidate_path, size)`` strictly inside root."""
    if not watch_dir.exists():
        return []
    resolved_root = watch_dir.resolve()
    results: list[tuple[str, Path, int]] = []

    for dirpath, dirnames, filenames in os.walk(resolved_root, followlinks=False):
        current = Path(dirpath)
        # Do not descend into symlinked directories that might loop or escape root.
        dirnames[:] = [d for d in sorted(dirnames) if not (current / d).is_symlink()]
        for filename in sorted(filenames):
            candidate = current / filename
            if candidate.is_symlink():
                continue
            try:
                raw_rel = candidate.relative_to(resolved_root).as_posix()
                normalized = normalize_rel_path(raw_rel)
                safe_candidate = resolve_within(
                    resolved_root,
                    normalized,
                    reject_symlinks=True,
                )
                file_stat = os.lstat(safe_candidate)
            except (ValueError, PathTraversalError, OSError):
                continue
            if not stat.S_ISREG(file_stat.st_mode):
                continue
            results.append((normalized, safe_candidate, file_stat.st_size))
    return results


def _supports_kwarg(fn: Callable[..., Any], name: str) -> bool:
    """Return ``True`` if ``fn`` accepts keyword argument ``name`` (or ``**kwargs``)."""
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return False
    for param in sig.parameters.values():
        if param.kind is inspect.Parameter.VAR_KEYWORD:
            return True
        if param.name == name and param.kind in (
            inspect.Parameter.POSITIONAL_OR_KEYWORD,
            inspect.Parameter.KEYWORD_ONLY,
        ):
            return True
    return False


def _is_transient_permission_error(exc: BaseException) -> bool:
    """Return ``True`` for transient file lock errors (e.g. Windows WinError 32)."""
    return isinstance(exc, PermissionError) or getattr(exc, "winerror", None) == 32


def _import_zstandard() -> Any:
    try:
        import zstandard
    except ImportError as exc:
        raise RuntimeError(
            "The 'zstandard' package is required for cold-clone zstd archive extraction. "
            "Install it via client dependencies ('pip install zstandard')."
        ) from exc
    return zstandard


def _import_blake3() -> Any:
    try:
        import blake3
    except ImportError as exc:
        raise RuntimeError(
            "The 'blake3' package is required for cold-clone archive BLAKE3 verification. "
            "Install it via client dependencies ('pip install blake3')."
        ) from exc
    return blake3


def _is_server_managed(policy: SyncPolicy, rel_path: str) -> bool:
    """Return ``True`` when ``rel_path`` is server-owned (manifest-included, non-uploadable)."""
    checker = getattr(policy, "is_server_managed", None)
    if callable(checker):
        return bool(checker(rel_path))
    return policy.should_include_in_manifest(rel_path) and not policy.can_upload(rel_path)[0]


def _read_regular_bytes_nofollow(
    resolved_root: Path,
    normalized_rel: str,
    *,
    max_bytes: int = DEFAULT_MAX_DOWNLOAD_BYTES,
) -> bytes | None:
    """Read a bounded regular non-symlink file strictly under ``resolved_root``, or ``None``."""
    safe_target = resolve_within(resolved_root, normalized_rel, reject_symlinks=True)
    if has_symlink_component(resolved_root, normalized_rel):
        raise PathTraversalError(f"Path contains a symlink component: {normalized_rel!r}")
    nonblock_flag = getattr(os, "O_NONBLOCK", 0)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | nonblock_flag
    try:
        fd = os.open(safe_target, flags)
    except FileNotFoundError:
        return None
    except OSError:
        return None
    transferred = False
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None
        if st.st_size > max_bytes:
            raise PayloadTooLargeError(
                f"Local file '{normalized_rel}' ({st.st_size} B) exceeds max_bytes={max_bytes}."
            )
        if nonblock_flag and hasattr(os, "set_blocking"):
            os.set_blocking(fd, True)
        handle = os.fdopen(fd, "rb")
        transferred = True
    finally:
        if not transferred:
            with contextlib.suppress(OSError):
                os.close(fd)
    with handle:
        data = handle.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise PayloadTooLargeError(
            f"Local file '{normalized_rel}' grew past max_bytes={max_bytes} while reading."
        )
    return data


class _BoundedBlobStore:
    """Snapshot blob store keeping RAM strictly within ``max_ram_bytes`` via temp spill files."""

    def __init__(
        self,
        *,
        max_ram_bytes: int,
        max_blob_bytes: int,
        spill_parent: Path | None = None,
    ) -> None:
        self._max_ram_bytes = max(1, max_ram_bytes)
        self._max_blob_bytes = max(1, max_blob_bytes)
        self._spill_parent = spill_parent
        self._ram_blobs: dict[str, bytes] = {}
        self._ram_bytes: int = 0
        self._spilled: dict[str, Path] = {}
        self._spill_dir: Path | None = None

    @property
    def ram_bytes(self) -> int:
        return self._ram_bytes

    @property
    def spilled_count(self) -> int:
        return len(self._spilled)

    def __contains__(self, digest: object) -> bool:
        return isinstance(digest, str) and (digest in self._ram_blobs or digest in self._spilled)

    def keys(self) -> set[str]:
        return set(self._ram_blobs) | set(self._spilled)

    def _ensure_spill_dir(self) -> Path:
        if self._spill_dir is not None:
            return self._spill_dir
        parent = self._spill_parent
        if parent is not None:
            if parent.is_symlink():
                parent = None
            else:
                parent.mkdir(parents=True, mode=0o700, exist_ok=True)
                if parent.is_symlink():
                    parent = None
        raw_dir = (
            tempfile.mkdtemp(dir=parent, prefix=".ph-sync-spill-")
            if parent is not None
            else tempfile.mkdtemp(prefix=".ph-sync-spill-")
        )
        spill_dir = Path(raw_dir)
        if os.name == "posix":
            with contextlib.suppress(OSError):
                os.chmod(spill_dir, 0o700)
        self._spill_dir = spill_dir
        return spill_dir

    def put(self, digest: str, data: bytes) -> None:
        if digest == EMPTY_BLAKE3 or digest in self._ram_blobs or digest in self._spilled:
            return
        if not is_valid_blake3(digest):
            raise IntegrityError(f"Refusing to store blob with invalid BLAKE3 digest: {digest!r}.")
        size = len(data)
        if size > self._max_blob_bytes:
            raise PayloadTooLargeError(
                f"Snapshot blob '{digest}' ({size} B) exceeds "
                f"max_blob_bytes={self._max_blob_bytes}."
            )
        if self._ram_bytes + size <= self._max_ram_bytes:
            self._ram_blobs[digest] = data
            self._ram_bytes += size
            return

        spill_dir = self._ensure_spill_dir()
        spill_path = spill_dir / f"{digest}.blob"
        open_flags = (
            os.O_WRONLY
            | os.O_CREAT
            | os.O_EXCL
            | getattr(os, "O_NOFOLLOW", 0)
        )
        fd = os.open(spill_path, open_flags, 0o600)
        transferred = False
        try:
            handle = os.fdopen(fd, "wb")
            transferred = True
        finally:
            if not transferred:
                with contextlib.suppress(OSError):
                    os.close(fd)
        try:
            with handle:
                handle.write(data)
        except BaseException:
            unlink_quietly(spill_path)
            raise
        self._spilled[digest] = spill_path

    def get(self, digest: str) -> bytes:
        if digest == EMPTY_BLAKE3:
            return b""
        ram_payload = self._ram_blobs.get(digest)
        if ram_payload is not None:
            return ram_payload
        spill_path = self._spilled.get(digest)
        if spill_path is None:
            raise IntegrityError(f"Missing required snapshot blob '{digest}'.")
        if self._spill_dir is None or self._spill_dir.is_symlink() or spill_path.is_symlink():
            raise IntegrityError(f"Spilled snapshot blob '{digest}' path is unsafe.")
        nonblock_flag = getattr(os, "O_NONBLOCK", 0)
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | nonblock_flag
        try:
            fd = os.open(spill_path, flags)
        except OSError as exc:
            raise IntegrityError(
                f"Unable to read spilled snapshot blob '{digest}': {exc}"
            ) from exc
        transferred = False
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise IntegrityError(f"Spilled snapshot blob '{digest}' is not a regular file.")
            if st.st_size > self._max_blob_bytes:
                raise PayloadTooLargeError(
                    f"Spilled snapshot blob '{digest}' ({st.st_size} B) exceeds limit."
                )
            if nonblock_flag and hasattr(os, "set_blocking"):
                os.set_blocking(fd, True)
            handle = os.fdopen(fd, "rb")
            transferred = True
        finally:
            if not transferred:
                with contextlib.suppress(OSError):
                    os.close(fd)
        with handle:
            data = handle.read(self._max_blob_bytes + 1)
        if len(data) > self._max_blob_bytes:
            raise PayloadTooLargeError(f"Spilled snapshot blob '{digest}' exceeded size limit.")
        actual = blake3_bytes(data) if data else EMPTY_BLAKE3
        if not verify_blake3(actual, digest):
            raise IntegrityError(f"Spilled snapshot blob '{digest}' failed BLAKE3 verification.")
        return data

    def cleanup(self) -> None:
        spilled_paths = list(self._spilled.values())
        self._spilled.clear()
        self._ram_blobs.clear()
        self._ram_bytes = 0
        for path in spilled_paths:
            unlink_quietly(path)
        spill_dir = self._spill_dir
        self._spill_dir = None
        if spill_dir is not None:
            with contextlib.suppress(OSError):
                spill_dir.rmdir()


def _atomic_write_target_bytes(
    resolved_root: Path,
    normalized_rel: str,
    target: Path,
    payload: bytes,
    *,
    allow_world_cloudflared: bool = False,
) -> tuple[os.stat_result, str]:
    """Atomically write ``payload`` to ``target`` via sibling temp file, fsync, and replace."""
    _ensure_safe_parent_dirs(resolved_root, normalized_rel)
    safe_target = resolve_within(resolved_root, normalized_rel, reject_symlinks=True)
    if safe_target != target or has_symlink_component(resolved_root, normalized_rel):
        raise PathTraversalError(f"Path contains a symlink component: {normalized_rel!r}")
    sha256_hex = hashlib.sha256(payload).hexdigest()
    fd, raw_tmp = tempfile.mkstemp(dir=target.parent, prefix=".ph-", suffix=".tmp")
    tmp_path = Path(raw_tmp)
    try:
        try:
            handle = os.fdopen(fd, "wb")
        except BaseException:
            with contextlib.suppress(OSError):
                os.close(fd)
            raise
        with handle:
            handle.write(payload)
            handle.flush()
            os.fsync(handle.fileno())
        safe_after = resolve_within(resolved_root, normalized_rel, reject_symlinks=True)
        if safe_after != target or has_symlink_component(resolved_root, normalized_rel):
            raise PathTraversalError(f"Path contains a symlink component: {normalized_rel!r}")
        _maybe_mark_executable(
            tmp_path,
            normalized_rel,
            allow_world_cloudflared=allow_world_cloudflared,
        )
        os.replace(tmp_path, target)
        return os.lstat(target), sha256_hex
    except BaseException:
        unlink_quietly(tmp_path)
        raise


def _is_world_dir_cold_sync(watch_dir: Path, policy: SyncPolicy) -> bool:
    """Return ``True`` when ``watch_dir`` has no existing managed World files."""
    if not watch_dir.exists():
        return True
    for rel_path, _, _ in _scan_safe_local_files(watch_dir):
        if policy.should_include_in_manifest(rel_path):
            return False
    return True


class _BoundedStreamReader:
    """Wraps a raw decompression stream to enforce a strict cumulative byte limit."""

    def __init__(self, inner: Any, *, max_bytes: int) -> None:
        self._inner = inner
        self._max_bytes = max_bytes
        self._read_bytes = 0

    def read(self, size: int = -1) -> bytes:
        if size is None or size < 0:
            to_read = HASH_CHUNK_SIZE
        elif size == 0:
            return b""
        else:
            to_read = size
        chunk: bytes = self._inner.read(to_read)
        if not chunk:
            return b""
        self._read_bytes += len(chunk)
        if self._read_bytes > self._max_bytes:
            raise PayloadTooLargeError(
                f"Cold archive uncompressed stream exceeded limit ({self._max_bytes} bytes)."
            )
        return chunk


def _pax_headers_utf8_size(headers: Mapping[str, Any]) -> int:
    """Return total serialized UTF-8 byte length of POSIX PAX header records."""
    total = 0
    for key, value in headers.items():
        key_bytes = str(key).encode("utf-8", errors="surrogateescape")
        val_bytes = str(value).encode("utf-8", errors="surrogateescape")
        body_len = len(key_bytes) + len(val_bytes) + 3  # space + '=' + '\n'
        rec_len = body_len + len(str(body_len))
        if len(str(rec_len)) != len(str(body_len)):
            rec_len = body_len + len(str(rec_len))
        total += rec_len
    return total


def _validate_pax_headers(headers: Mapping[str, Any]) -> None:
    """Enforce count, UTF-8 byte cap, and GNU sparse header rejection on PAX headers."""
    if len(headers) > _MAX_COLD_PAX_HEADERS:
        raise PayloadTooLargeError(
            f"Cold archive PAX header count {len(headers)} exceeds limit "
            f"({_MAX_COLD_PAX_HEADERS})."
        )
    if _pax_headers_utf8_size(headers) > _MAX_COLD_PAX_BYTES:
        raise PayloadTooLargeError(
            f"Cold archive PAX headers exceed limit ({_MAX_COLD_PAX_BYTES} bytes)."
        )
    for key in headers:
        key_str = str(key)
        if key_str == "GNU.sparse" or key_str.startswith("GNU.sparse."):
            raise IntegrityError(
                f"Cold archive contains forbidden GNU sparse PAX header: {key_str!r}"
            )


class _PrependBytesReader:
    """Replay already-inspected bytes ahead of a streaming or seekable ``TarFile`` reader."""

    def __init__(self, prefix: bytes, inner: Any) -> None:
        self._prefix = prefix
        self._pos = 0
        self._inner = inner

    def read(self, size: int = -1) -> bytes:
        rem = len(self._prefix) - self._pos
        if rem <= 0:
            return self._inner.read(size)  # type: ignore[no-any-return]
        if size < 0:
            head = self._prefix[self._pos :]
            self._pos = len(self._prefix)
            return head + self._inner.read(size)  # type: ignore[no-any-return]
        if size <= rem:
            end = self._pos + size
            head = self._prefix[self._pos : end]
            self._pos = end
            return head
        head = self._prefix[self._pos :]
        self._pos = len(self._prefix)
        return head + self._inner.read(size - rem)  # type: ignore[no-any-return]

    def tell(self) -> int:
        rem = len(self._prefix) - self._pos
        return int(self._inner.tell()) - rem

    def __getattr__(self, name: str) -> Any:
        return getattr(self._inner, name)


def _check_raw_pax_bytes(buf: bytes, *, declared_size: int, errors: str) -> None:
    """Reject ``GNU.sparse`` keys and excessive PAX record counts before stdlib parsing."""
    if len(buf) < declared_size:
        raise IntegrityError("Cold archive PAX header is truncated.")
    pos = 0
    count = 0
    buf_len = len(buf)
    while pos < buf_len and buf[pos] != 0x00:
        match = _PAX_RECORD_LEN_RE.match(buf, pos)
        if match is None:
            raise IntegrityError("Cold archive contains malformed PAX header record.")
        length = int(match.group(1))
        if length < 5 or pos + length > buf_len:
            raise IntegrityError("Cold archive contains malformed PAX header length.")
        end_offset = pos + length - 1
        if buf[end_offset] != 0x0A:
            raise IntegrityError("Cold archive contains unterminated PAX header record.")
        raw_keyword, equals, _ = buf[match.end(1) + 1 : end_offset].partition(b"=")
        if not raw_keyword or equals != b"=":
            raise IntegrityError("Cold archive contains malformed PAX header entry.")
        count += 1
        if count > _MAX_COLD_PAX_HEADERS:
            raise PayloadTooLargeError(
                f"Cold archive PAX header count {count} exceeds limit ({_MAX_COLD_PAX_HEADERS})."
            )
        decoded_key = raw_keyword.decode("utf-8", errors)
        if (
            raw_keyword == b"GNU.sparse"
            or raw_keyword.startswith(b"GNU.sparse.")
            or decoded_key == "GNU.sparse"
            or decoded_key.startswith("GNU.sparse.")
        ):
            raise IntegrityError(
                f"Cold archive contains forbidden GNU sparse PAX header: {decoded_key!r}"
            )
        pos += length


class _StrictColdTarInfo(tarfile.TarInfo):
    """Hardened ``TarInfo`` rejecting global PAX, sparse entries, and oversized metadata."""

    @staticmethod
    def _enter_ext_header(tarfile_obj: tarfile.TarFile) -> int:
        depth = int(getattr(tarfile_obj, "_peerhost_ext_header_depth", 0)) + 1
        if depth > _MAX_COLD_EXT_HEADER_DEPTH:
            raise IntegrityError(
                "Cold archive chained extended/long header depth exceeds limit "
                f"({_MAX_COLD_EXT_HEADER_DEPTH})."
            )
        tarfile_obj._peerhost_ext_header_depth = depth  # type: ignore[attr-defined]
        return depth

    @staticmethod
    def _exit_ext_header(tarfile_obj: tarfile.TarFile, depth: int) -> None:
        tarfile_obj._peerhost_ext_header_depth = depth - 1  # type: ignore[attr-defined]

    def _proc_member(self, tarfile_obj: tarfile.TarFile) -> tarfile.TarInfo:
        if self.type == tarfile.XGLTYPE:
            raise IntegrityError("Cold archive contains forbidden global PAX header (XGLTYPE).")
        if self.type == tarfile.SOLARIS_XHDTYPE:
            raise IntegrityError("Cold archive contains forbidden Solaris extended PAX header.")
        if self.type == tarfile.GNUTYPE_SPARSE:
            raise IntegrityError(
                f"Cold archive contains forbidden GNU sparse entry: {self.name!r}"
            )
        if self.type == tarfile.XHDTYPE and (self.size < 0 or self.size > _MAX_COLD_PAX_BYTES):
            raise PayloadTooLargeError(
                f"Cold archive PAX header size {self.size} exceeds limit "
                f"({_MAX_COLD_PAX_BYTES} bytes)."
            )
        if self.type in (tarfile.GNUTYPE_LONGNAME, tarfile.GNUTYPE_LONGLINK) and (
            self.size < 0 or self.size > _MAX_COLD_GNULONG_BYTES
        ):
            raise PayloadTooLargeError(
                f"Cold archive GNU long header size {self.size} exceeds limit "
                f"({_MAX_COLD_GNULONG_BYTES} bytes)."
            )
        return super()._proc_member(tarfile_obj)  # type: ignore[misc,no-any-return]

    def _proc_pax(self, tarfile_obj: tarfile.TarFile) -> tarfile.TarInfo:
        depth = self._enter_ext_header(tarfile_obj)
        orig_fileobj = tarfile_obj.fileobj
        if orig_fileobj is None:
            self._exit_ext_header(tarfile_obj, depth)
            raise IntegrityError("Cold archive tar stream is missing underlying file object.")
        try:
            if tarfile_obj.pax_headers:
                raise IntegrityError("Cold archive contains forbidden global PAX headers.")
            block_len = int(self._block(self.size))  # type: ignore[attr-defined]
            buf = orig_fileobj.read(block_len)
            _check_raw_pax_bytes(
                buf,
                declared_size=self.size,
                errors=tarfile_obj.errors or "surrogateescape",
            )
            tarfile_obj.fileobj = _PrependBytesReader(buf, orig_fileobj)
            return super()._proc_pax(tarfile_obj)  # type: ignore[misc,no-any-return]
        finally:
            tarfile_obj.fileobj = orig_fileobj
            self._exit_ext_header(tarfile_obj, depth)

    def _proc_gnulong(self, tarfile_obj: tarfile.TarFile) -> tarfile.TarInfo:
        depth = self._enter_ext_header(tarfile_obj)
        try:
            return super()._proc_gnulong(tarfile_obj)  # type: ignore[misc,no-any-return]
        finally:
            self._exit_ext_header(tarfile_obj, depth)

    def _proc_gnusparse_00(self, next_info: Any, raw_pax_headers: Any) -> None:
        raise IntegrityError("Cold archive contains forbidden GNU sparse PAX header (0.0).")

    def _proc_gnusparse_01(self, next_info: Any, pax_headers: Any) -> None:
        raise IntegrityError("Cold archive contains forbidden GNU sparse PAX header (0.1).")

    def _proc_gnusparse_10(self, next_info: Any, pax_headers: Any, tarfile_obj: Any) -> None:
        raise IntegrityError("Cold archive contains forbidden GNU sparse PAX header (1.0).")

    def _apply_pax_info(
        self,
        pax_headers: Mapping[str, str],
        encoding: str,
        errors: str,
    ) -> None:
        _validate_pax_headers(pax_headers)
        super()._apply_pax_info(pax_headers, encoding, errors)  # type: ignore[misc]


def _verify_cold_zstd_header_sync(
    raw_fh: BinaryIO,
    zstd: Any,
    *,
    effective_stream_limit: int,
) -> None:
    """Validate leading 4-byte standard ``ZSTD_MAGIC`` and single-frame header bounds."""
    raw_fh.seek(0)
    head = raw_fh.read(32)
    if len(head) < 4:
        raise IntegrityError("Cold archive is empty or truncated before zstd frame magic.")
    if head[:4] != ZSTD_MAGIC:
        if 0x50 <= head[0] <= 0x5F and head[1:4] == b"\x2a\x4d\x18":
            raise IntegrityError("Cold archive must not contain skippable zstd frames.")
        raise IntegrityError("Cold archive does not start with valid zstd frame magic.")
    params = zstd.get_frame_parameters(head)
    if params.dict_id != 0:
        raise IntegrityError("Cold archive must not require a zstd dictionary.")
    if params.content_size == zstd.CONTENTSIZE_ERROR:
        raise IntegrityError("Cold archive has invalid zstd frame content size.")
    if params.window_size > _MAX_COLD_ARCHIVE_ZSTD_WINDOW:
        raise PayloadTooLargeError(
            f"Cold archive zstd window size ({params.window_size}) exceeds limit "
            f"({_MAX_COLD_ARCHIVE_ZSTD_WINDOW} bytes)."
        )
    if (
        params.content_size != zstd.CONTENTSIZE_UNKNOWN
        and int(params.content_size) > effective_stream_limit
    ):
        raise PayloadTooLargeError(
            f"Cold archive declared uncompressed size ({int(params.content_size)}) "
            f"exceeds limit ({effective_stream_limit} bytes)."
        )
    raw_fh.seek(0)


def _verify_single_zstd_frame_sync(
    raw_fh: BinaryIO,
    zstd: Any,
    *,
    effective_stream_limit: int,
) -> None:
    """Verify ``raw_fh`` holds strictly one complete zstd frame with zero trailing bytes."""
    raw_fh.seek(0)
    dctx = zstd.ZstdDecompressor(max_window_size=_MAX_COLD_ARCHIVE_ZSTD_WINDOW)
    dobj = dctx.decompressobj(write_size=HASH_CHUNK_SIZE, read_across_frames=False)
    total_out = 0
    while not dobj.eof:
        raw_chunk = raw_fh.read(HASH_CHUNK_SIZE)
        if not raw_chunk:
            break
        view = memoryview(raw_chunk)
        chunk_len = len(view)
        offset = 0
        while offset < chunk_len and not dobj.eof:
            next_offset = offset + _COLD_ZSTD_VERIFY_SLICE_BYTES
            piece = dobj.decompress(view[offset:next_offset])
            total_out += len(piece)
            if total_out > effective_stream_limit:
                raise PayloadTooLargeError(
                    "Cold archive uncompressed stream exceeded limit "
                    f"({effective_stream_limit} bytes)."
                )
            offset = next_offset
        if dobj.eof and offset < chunk_len:
            raise IntegrityError(
                "Cold archive contains trailing bytes or multiple zstd frames after frame EOF."
            )
    tail = dobj.flush()
    if tail:
        total_out += len(tail)
        if total_out > effective_stream_limit:
            raise PayloadTooLargeError(
                f"Cold archive uncompressed stream exceeded limit ({effective_stream_limit} bytes)."
            )
    if not dobj.eof:
        raise IntegrityError("Cold archive zstd frame is truncated before end-of-frame.")
    if dobj.unused_data or dobj.unconsumed_tail or raw_fh.read(1):
        raise IntegrityError(
            "Cold archive contains trailing bytes or multiple zstd frames after frame EOF."
        )


class _SingleFrameZstdReader:
    """Single-pass streaming single-frame Zstd reader enforcing EOF, trailing, and byte caps.

    Eliminates the Pass-2 full re-decompression on multi-GB cold-clone archives while
    still rejecting truncated frames, multi-frame streams, skippable trailing frames,
    and decompression bombs immediately in one linear pass.
    """

    def __init__(
        self,
        raw_fh: BinaryIO,
        zstd: Any,
        *,
        max_window_size: int,
        max_bytes: int,
    ) -> None:
        self._raw_fh = raw_fh
        self._max_bytes = max_bytes
        dctx = zstd.ZstdDecompressor(max_window_size=max_window_size)
        self._dobj = dctx.decompressobj(write_size=HASH_CHUNK_SIZE, read_across_frames=False)
        self._out_buf = bytearray()
        self._out_pos = 0
        self._total_out = 0
        self._in_chunk = b""
        self._in_pos = 0
        self._slice_size = _COLD_ZSTD_VERIFY_SLICE_BYTES
        self._eof_verified = False

    def _check_post_eof_clean(self) -> None:
        if self._in_pos < len(self._in_chunk):
            raise IntegrityError(
                "Cold archive contains trailing bytes or multiple zstd frames after frame EOF."
            )
        if self._dobj.unused_data or self._dobj.unconsumed_tail or self._raw_fh.read(1):
            raise IntegrityError(
                "Cold archive contains trailing bytes or multiple zstd frames after frame EOF."
            )
        self._eof_verified = True

    def _fill_until(self, target_available: int) -> None:
        while (len(self._out_buf) - self._out_pos) < target_available and not self._eof_verified:
            if self._dobj.eof:
                self._check_post_eof_clean()
                return
            if self._in_pos >= len(self._in_chunk):
                raw_chunk = self._raw_fh.read(HASH_CHUNK_SIZE)
                if not raw_chunk:
                    tail = self._dobj.flush()
                    if tail:
                        self._total_out += len(tail)
                        if self._total_out > self._max_bytes:
                            raise PayloadTooLargeError(
                                "Cold archive uncompressed stream exceeded limit "
                                f"({self._max_bytes} bytes)."
                            )
                        self._out_buf.extend(tail)
                    if not self._dobj.eof:
                        raise IntegrityError(
                            "Cold archive zstd frame is truncated before end-of-frame."
                        )
                    self._check_post_eof_clean()
                    return
                self._in_chunk = raw_chunk
                self._in_pos = 0

            view = memoryview(self._in_chunk)
            chunk_len = len(view)
            step = min(self._slice_size, chunk_len - self._in_pos)
            piece = self._dobj.decompress(view[self._in_pos : self._in_pos + step])
            self._in_pos += step
            if piece:
                self._total_out += len(piece)
                if self._total_out > self._max_bytes:
                    raise PayloadTooLargeError(
                        "Cold archive uncompressed stream exceeded limit "
                        f"({self._max_bytes} bytes)."
                    )
                self._out_buf.extend(piece)
            if len(piece) > step * 4:
                self._slice_size = _COLD_ZSTD_VERIFY_SLICE_BYTES
            else:
                self._slice_size = min(512, self._slice_size * 2)
            if self._dobj.eof:
                self._check_post_eof_clean()
                return

    def read(self, size: int = -1) -> bytes:
        if size == 0:
            return b""
        want = HASH_CHUNK_SIZE if (size is None or size < 0) else size
        self._fill_until(want)
        avail = len(self._out_buf) - self._out_pos
        if avail <= 0:
            return b""
        take = min(want, avail)
        out = bytes(self._out_buf[self._out_pos : self._out_pos + take])
        self._out_pos += take
        if self._out_pos >= len(self._out_buf):
            self._out_buf.clear()
            self._out_pos = 0
        elif self._out_pos >= HASH_CHUNK_SIZE:
            del self._out_buf[: self._out_pos]
            self._out_pos = 0
        return out

    def verify_eof(self) -> None:
        """Guarantee single-frame EOF and zero trailing bytes after tar draining."""
        if not self._eof_verified:
            self._fill_until(1)
            if not self._eof_verified:
                raise IntegrityError("Cold archive zstd frame is truncated before end-of-frame.")


def _verify_cold_entry_against_spec(
    normalized_rel: str,
    staged_path: Path,
    written: int,
    actual_blake3: str,
    spec: SnapshotFileSpec,
    *,
    max_file_bytes: int,
) -> None:
    """Verify a staged cold-archive file against its authoritative :class:`SnapshotFileSpec`."""
    if spec.mode == "anvil_empty":
        if spec.size_bytes != 0 or written != 0 or not verify_blake3(actual_blake3, EMPTY_BLAKE3):
            raise IntegrityError(
                f"Cold archive anvil_empty entry '{normalized_rel}' integrity mismatch "
                f"(expected 0 bytes, got {written})."
            )
        return

    if spec.mode == "whole":
        expected_b3 = spec.blob_hash or spec.blake3_hex
        if written != spec.size_bytes:
            raise IntegrityError(
                f"Cold archive entry '{normalized_rel}' size mismatch "
                f"(expected {spec.size_bytes}, got {written})."
            )
        if not verify_blake3(actual_blake3, expected_b3) or not verify_blake3(
            actual_blake3, spec.blake3_hex
        ):
            raise IntegrityError(f"Cold archive entry '{normalized_rel}' BLAKE3 mismatch.")
        return

    if spec.mode in ("fixed_4k", "fixed_64k"):
        if written != spec.size_bytes:
            raise IntegrityError(
                f"Cold archive entry '{normalized_rel}' size mismatch "
                f"(expected {spec.size_bytes}, got {written})."
            )
        if not verify_blake3(actual_blake3, spec.blake3_hex):
            raise IntegrityError(
                f"Cold archive {spec.mode} entry '{normalized_rel}' BLAKE3 mismatch."
            )
        return

    if spec.mode == "anvil_mca":
        if not is_valid_blake3(spec.blake3_hex):
            raise IntegrityError(
                f"Cold archive anvil_mca entry '{normalized_rel}' has invalid expected BLAKE3."
            )
        has_canonical = any(c.codec == BLOB_CODEC_CANONICAL_NBT for c in spec.chunks)
        if not has_canonical and written == spec.size_bytes and verify_blake3(
            actual_blake3, spec.blake3_hex
        ):
            return
        # Server cold archives stream canonically compacted 4 KiB-aligned .mca files (and
        # re-compress codec=1 canonical NBT chunks using ZLIB), whereas snapshots of fragmented
        # Host regions, different ZLIB levels, or unpadded final sector tails (up to
        # SECTOR_BYTES - 1 bytes smaller) may record different byte sizes and digests.
        padded_expected_size = (
            (spec.size_bytes + SECTOR_BYTES - 1) // SECTOR_BYTES
        ) * SECTOR_BYTES
        if not spec.chunks:
            if written <= spec.size_bytes:
                # F-17: Fragmented empty .mca (size_bytes >= 8192, chunks=[]) compacts to an
                # exact 8192-byte zeroed Anvil header on cold-clone export.
                if written != 8192:
                    raise IntegrityError(
                        f"Cold archive anvil_mca entry '{normalized_rel}' size/BLAKE3 mismatch "
                        f"(expected 8192-byte empty header, got {written})."
                    )
                try:
                    raw_mca = staged_path.read_bytes()
                except OSError as exc:
                    raise IntegrityError(
                        f"Cold archive anvil_mca entry '{normalized_rel}' is unreadable: {exc}"
                    ) from exc
                if raw_mca == (b"\x00" * 8192):
                    return
        elif has_canonical or written <= padded_expected_size:
            try:
                raw_mca = staged_path.read_bytes()
            except OSError as exc:
                raise IntegrityError(
                    f"Cold archive anvil_mca entry '{normalized_rel}' is unreadable: {exc}"
                ) from exc
            try:
                parsed = split_mca_chunks(raw_mca, max_bytes=max_file_bytes)
            except AnvilFormatError as exc:
                raise IntegrityError(
                    f"Cold archive anvil_mca entry '{normalized_rel}' is malformed: {exc}"
                ) from exc
            sorted_expected = sorted(spec.chunks, key=lambda c: c.slot_idx)
            if not parsed.is_empty and len(parsed.occupied_slots) == len(sorted_expected):
                all_match = True
                for ls, es in zip(parsed.occupied_slots, sorted_expected, strict=True):
                    if ls.slot_idx != es.slot_idx or ls.timestamp != es.timestamp_sec:
                        all_match = False
                        break
                    if es.codec == BLOB_CODEC_CANONICAL_NBT:
                        if (
                            ls.compression_type != COMPRESSION_ZLIB
                            or ls.is_external
                            or ls.payload_size <= 0
                        ):
                            all_match = False
                            break
                        try:
                            decoded_nbt = decode_anvil_chunk_nbt(
                                ls.compression_type,
                                parsed.blobs[ls.blob_hash],
                                max_raw_bytes=MAX_RAW_NBT_BYTES,
                            )
                        except (NbtCodecError, KeyError, ValueError):
                            all_match = False
                            break
                        if len(decoded_nbt) != es.raw_size or not verify_blake3(
                            blake3_bytes(decoded_nbt), es.blob_hash
                        ):
                            all_match = False
                            break
                    else:
                        if (
                            ls.compression_type != es.compression_type
                            or ls.payload_size != es.payload_size
                            or not verify_blake3(ls.blob_hash, es.blob_hash)
                        ):
                            all_match = False
                            break
                if all_match:
                    canonical = assemble_mca(
                        slots_from_sparse(parsed.occupied_slots),
                        lambda h: b"" if h == EMPTY_BLAKE3 else parsed.blobs[h],
                        is_empty=False,
                        max_bytes=max_file_bytes,
                    )
                    if raw_mca == canonical:
                        return
        raise IntegrityError(
            f"Cold archive anvil_mca entry '{normalized_rel}' size/BLAKE3 mismatch "
            f"(expected {spec.size_bytes} bytes, got {written})."
        )

    raise IntegrityError(
        f"Unsupported snapshot mode {spec.mode!r} for cold archive entry '{normalized_rel}'."
    )


def _reserve_sibling_backup_path(target: Path) -> Path:
    fd, raw_bak = tempfile.mkstemp(dir=target.parent, prefix=".ph-bak-", suffix=".tmp")
    os.close(fd)
    return Path(raw_bak)


def _extract_cold_archive_sync(
    archive_path: Path,
    resolved_root: Path,
    policy: SyncPolicy,
    *,
    max_file_bytes: int,
    max_entries: int,
    max_uncompressed_bytes: int,
    allow_world_cloudflared: bool,
    expected_specs: Mapping[str, SnapshotFileSpec] | None = None,
    meta_out: dict[str, _SnapshotFileMeta] | None = None,
) -> tuple[list[tuple[str, os.stat_result, str]], int]:
    """Safely extract a single-frame ``zstd``-compressed POSIX tar archive into ``resolved_root``.

    Rejects skippable/multi-frame zstd payloads, trailing bytes after frame EOF, path traversal,
    symlinks, hardlinks, devices, FIFOs, GNU sparse entries/PAX headers, global PAX headers
    (``XGLTYPE``), oversized per-member PAX headers, duplicate or case-colliding paths on all
    platforms, and decompression bombs in a single streaming pass. Stages regular files matching
    :meth:`SyncPolicy.should_include_in_manifest`, verifies completeness, sizes, and BLAKE3
    hashes against ``expected_specs`` when provided, and commits with full backup rollback on any
    failure.
    """
    zstd = _import_zstandard()
    blake3_mod = _import_blake3() if (expected_specs is not None or meta_out is not None) else None
    compressed_size = archive_path.stat().st_size
    ratio_limit = max(
        _COLD_ARCHIVE_RATIO_FLOOR_BYTES,
        compressed_size * _COLD_ARCHIVE_MAX_EXPANSION_RATIO,
    )
    effective_stream_limit = min(max_uncompressed_bytes, ratio_limit)

    if resolved_root.is_symlink():
        raise PathTraversalError(f"Root path is a symlink: {resolved_root!r}")

    seen_paths: set[str] = set()
    seen_folded: set[str] = set()
    extracted_paths: set[str] = set()
    staged: list[tuple[str, Path, Path, str, str, str | None]] = []
    remaining_staged: list[Path] = []
    created_dirs: list[Path] = []
    newly_created: list[Path] = []
    backups: list[tuple[Path, Path]] = []
    extracted: list[tuple[str, os.stat_result, str]] = []
    skipped = 0
    entry_count = 0
    cumulative_extracted = 0

    try:
        try:
            with archive_path.open("rb") as raw_fh:
                _verify_cold_zstd_header_sync(
                    raw_fh,
                    zstd,
                    effective_stream_limit=effective_stream_limit,
                )
                zstd_reader = _SingleFrameZstdReader(
                    raw_fh,
                    zstd,
                    max_window_size=_MAX_COLD_ARCHIVE_ZSTD_WINDOW,
                    max_bytes=effective_stream_limit,
                )
                with tarfile.open(  # type: ignore[call-overload]
                    fileobj=zstd_reader,
                    mode="r|",
                    tarinfo=_StrictColdTarInfo,
                ) as tar:
                    for member in tar:
                        try:
                            if tar.pax_headers:
                                raise IntegrityError(
                                    "Cold archive contains forbidden global PAX headers."
                                )
                            if member.type == tarfile.XGLTYPE:
                                raise IntegrityError(
                                    "Cold archive contains forbidden global PAX header (XGLTYPE)."
                                )
                            member_pax = member.pax_headers or {}
                            if member_pax:
                                _validate_pax_headers(member_pax)
                            if (
                                member.issparse()
                                or getattr(member, "sparse", None) is not None
                                or member.type == tarfile.GNUTYPE_SPARSE
                            ):
                                raise IntegrityError(
                                    "Cold archive contains forbidden GNU sparse entry: "
                                    f"{member.name!r}"
                                )

                            entry_count += 1
                            if entry_count > max_entries:
                                raise PayloadTooLargeError(
                                    "Cold archive entry count exceeds "
                                    f"max_manifest_entries={max_entries}."
                                )

                            raw_name = member.name
                            if (
                                not raw_name
                                or raw_name.startswith("/")
                                or raw_name.startswith("\\")
                            ):
                                raise PathTraversalError(
                                    f"Cold archive contains absolute or empty path: {raw_name!r}"
                                )
                            if member.issym() or member.islnk():
                                raise PathTraversalError(
                                    f"Cold archive contains forbidden link entry: {raw_name!r}"
                                )
                            if (
                                member.isdev()
                                or member.ischr()
                                or member.isblk()
                                or member.isfifo()
                            ):
                                raise PathTraversalError(
                                    "Cold archive contains forbidden special device entry: "
                                    f"{raw_name!r}"
                                )
                            if member.isdir():
                                stripped_dir = raw_name.rstrip("/")
                                if stripped_dir and stripped_dir != ".":
                                    norm_dir = normalize_rel_path(stripped_dir)
                                    resolve_within(resolved_root, norm_dir, reject_symlinks=True)
                                continue
                            if not member.isreg():
                                raise PathTraversalError(
                                    f"Cold archive contains non-regular tar entry: {raw_name!r}"
                                )

                            normalized_rel = normalize_rel_path(raw_name)
                            target = resolve_within(
                                resolved_root, normalized_rel, reject_symlinks=True
                            )

                            if normalized_rel in seen_paths:
                                raise IntegrityError(
                                    f"Cold archive contains duplicate entry: {normalized_rel!r}"
                                )
                            # Reject case-colliding paths unconditionally (even on Linux).
                            folded = normalized_rel.casefold()
                            if folded in seen_folded:
                                raise IntegrityError(
                                    "Cold archive contains case-colliding entry: "
                                    f"{normalized_rel!r}"
                                )
                            seen_folded.add(folded)
                            seen_paths.add(normalized_rel)

                            if member.size < 0 or member.size > max_file_bytes:
                                raise PayloadTooLargeError(
                                    f"Cold archive entry '{normalized_rel}' size {member.size} "
                                    f"exceeds max_download_bytes={max_file_bytes}."
                                )
                            if cumulative_extracted + member.size > effective_stream_limit:
                                raise PayloadTooLargeError(
                                    "Cold archive cumulative extracted bytes exceed limit "
                                    f"({effective_stream_limit} bytes)."
                                )

                            member_stream = tar.extractfile(member)
                            if member_stream is None:
                                raise IntegrityError(
                                    f"Cold archive regular entry '{normalized_rel}' "
                                    "missing payload."
                                )

                            if not policy.should_include_in_manifest(normalized_rel):
                                # Drain unread bytes cleanly on streaming tar reader while
                                # counting strictly against the cumulative extraction cap.
                                drained = 0
                                while True:
                                    chunk = member_stream.read(HASH_CHUNK_SIZE)
                                    if not chunk:
                                        break
                                    drained += len(chunk)
                                    cumulative_extracted += len(chunk)
                                    if (
                                        drained > max_file_bytes
                                        or drained > member.size
                                        or cumulative_extracted > effective_stream_limit
                                    ):
                                        raise PayloadTooLargeError(
                                            f"Cold archive skipped entry '{normalized_rel}' "
                                            "exceeded extraction size limit."
                                        )
                                if drained != member.size:
                                    raise IntegrityError(
                                        f"Cold archive skipped entry '{normalized_rel}' "
                                        f"truncated (expected {member.size}, got {drained})."
                                    )
                                skipped += 1
                                continue

                            if (
                                expected_specs is not None
                                and normalized_rel not in expected_specs
                            ):
                                raise IntegrityError(
                                    "Cold archive contains unexpected entry not in snapshot: "
                                    f"{normalized_rel!r}"
                                )

                            _ensure_safe_parent_dirs(
                                resolved_root,
                                normalized_rel,
                                created_dirs=created_dirs,
                            )
                            fd, raw_tmp = tempfile.mkstemp(
                                dir=target.parent,
                                prefix=".ph-",
                                suffix=".tmp",
                            )
                            tmp_path = Path(raw_tmp)
                            remaining_staged.append(tmp_path)
                            sha256_hasher = hashlib.sha256()
                            blake3_hasher = (
                                blake3_mod.blake3() if blake3_mod is not None else None
                            )
                            spec_for_entry = (
                                expected_specs.get(normalized_rel)
                                if expected_specs is not None
                                else None
                            )
                            capture_hdr = (
                                spec_for_entry is not None
                                and spec_for_entry.mode == "anvil_mca"
                            )
                            hdr_buf = bytearray()
                            written = 0
                            try:
                                out_fh = os.fdopen(fd, "wb")
                            except BaseException:
                                with contextlib.suppress(OSError):
                                    os.close(fd)
                                raise
                            with out_fh:
                                while True:
                                    chunk = member_stream.read(HASH_CHUNK_SIZE)
                                    if not chunk:
                                        break
                                    written += len(chunk)
                                    cumulative_extracted += len(chunk)
                                    if (
                                        written > max_file_bytes
                                        or written > member.size
                                        or cumulative_extracted > effective_stream_limit
                                    ):
                                        raise PayloadTooLargeError(
                                            f"Cold archive entry '{normalized_rel}' exceeded "
                                            "declared or cumulative extraction size limit."
                                        )
                                    out_fh.write(chunk)
                                    sha256_hasher.update(chunk)
                                    if blake3_hasher is not None:
                                        blake3_hasher.update(chunk)
                                    if capture_hdr and len(hdr_buf) < HEADER_BYTES:
                                        need_hdr = HEADER_BYTES - len(hdr_buf)
                                        hdr_buf.extend(chunk[:need_hdr])
                                out_fh.flush()
                                os.fsync(out_fh.fileno())
                            if written != member.size:
                                raise IntegrityError(
                                    f"Cold archive entry '{normalized_rel}' truncated "
                                    f"(expected {member.size}, got {written})."
                                )
                            actual_b3 = (
                                blake3_hasher.hexdigest()
                                if (blake3_hasher is not None and written > 0)
                                else EMPTY_BLAKE3
                            )
                            if expected_specs is not None and spec_for_entry is not None:
                                _verify_cold_entry_against_spec(
                                    normalized_rel,
                                    tmp_path,
                                    written,
                                    actual_b3,
                                    spec_for_entry,
                                    max_file_bytes=max_file_bytes,
                                )
                            header_b3: str | None = None
                            if spec_for_entry is not None:
                                if spec_for_entry.mode == "anvil_empty":
                                    header_b3 = EMPTY_BLAKE3
                                elif (
                                    spec_for_entry.mode == "anvil_mca"
                                    and len(hdr_buf) == HEADER_BYTES
                                ):
                                    header_b3 = blake3_bytes(hdr_buf)
                            _maybe_mark_executable(
                                tmp_path,
                                normalized_rel,
                                allow_world_cloudflared=allow_world_cloudflared,
                            )
                            staged.append(
                                (
                                    normalized_rel,
                                    target,
                                    tmp_path,
                                    sha256_hasher.hexdigest(),
                                    actual_b3,
                                    header_b3,
                                )
                            )
                            extracted_paths.add(normalized_rel)
                        finally:
                            tar.members.clear()
                # Drain any remaining tar EOF zero-padding inside the single zstd frame and
                # reject non-zero trailing bytes, truncated frames, or extra zstd frames.
                while True:
                    rem = zstd_reader.read(HASH_CHUNK_SIZE)
                    if not rem:
                        break
                    if rem.strip(b"\x00"):
                        raise IntegrityError(
                            "Cold archive contains trailing non-zero bytes after tar EOF."
                        )
                zstd_reader.verify_eof()
        except (tarfile.TarError, zstd.ZstdError, RecursionError) as exc:
            raise IntegrityError(f"Malformed cold-clone zstd tar archive: {exc}") from exc

        if expected_specs is not None:
            missing = sorted(set(expected_specs.keys()) - extracted_paths)
            if missing:
                raise IntegrityError(
                    f"Cold archive missing {len(missing)} expected snapshot file(s), "
                    f"starting with {missing[0]!r}."
                )

        if staged:
            resolved_root.mkdir(parents=True, exist_ok=True)
        # Phase 2: commit verified staged files with sibling backups for full rollback on error.
        for normalized_rel, target, tmp_path, sha256_hex, actual_b3, header_b3 in staged:
            safe_after = resolve_within(
                resolved_root,
                normalized_rel,
                reject_symlinks=True,
            )
            if safe_after != target or has_symlink_component(resolved_root, normalized_rel):
                raise PathTraversalError(f"Path contains a symlink component: {normalized_rel!r}")
            try:
                existing_stat = os.lstat(target)
            except FileNotFoundError:
                existing_stat = None
            if existing_stat is not None:
                if stat.S_ISLNK(existing_stat.st_mode):
                    raise PathTraversalError(
                        f"Path contains a symlink component: {normalized_rel!r}"
                    )
                if not stat.S_ISREG(existing_stat.st_mode):
                    raise IntegrityError(
                        f"Cold archive target is not a regular file: {normalized_rel!r}"
                    )
                bak_path = _reserve_sibling_backup_path(target)
                try:
                    os.replace(target, bak_path)
                except BaseException:
                    unlink_quietly(bak_path)
                    raise
                backups.append((target, bak_path))
            else:
                newly_created.append(target)

            os.replace(tmp_path, target)
            with contextlib.suppress(ValueError):
                remaining_staged.remove(tmp_path)
            st = os.lstat(target)
            extracted.append((normalized_rel, st, sha256_hex))
            if (
                meta_out is not None
                and expected_specs is not None
                and normalized_rel in expected_specs
            ):
                meta_out[normalized_rel] = _SnapshotFileMeta(
                    mtime_ns=st.st_mtime_ns,
                    size_bytes=st.st_size,
                    blake3_hex=actual_b3,
                    header_blake3=header_b3,
                    logical_spec_digest=compute_logical_spec_digest(
                        expected_specs[normalized_rel]
                    ),
                )
    except BaseException:
        for leftover in remaining_staged:
            unlink_quietly(leftover)
        for created_target in reversed(newly_created):
            unlink_quietly(created_target)
        for orig_target, bak_path in reversed(backups):
            if bak_path.exists():
                with contextlib.suppress(OSError):
                    os.replace(bak_path, orig_target)
        for created_dir in reversed(created_dirs):
            with contextlib.suppress(OSError):
                created_dir.rmdir()
        raise

    for _, bak_path in backups:
        unlink_quietly(bak_path)
    return extracted, skipped


def _prune_stale_local_files(
    watch_dir: Path,
    valid_server_paths: set[str],
    policy: SyncPolicy,
    *,
    delete_user_safe: bool,
    preserve_protected: bool = False,
    only_protected: bool = False,
) -> list[str]:
    """Delete local files absent from ``valid_server_paths``, honoring policy protections."""
    removed: list[str] = []
    resolved_root = watch_dir.resolve()
    case_insensitive = sys.platform in {"win32", "darwin"}
    valid_lookup = (
        {path.casefold() for path in valid_server_paths} if case_insensitive else valid_server_paths
    )
    for rel_path, target, _ in _scan_safe_local_files(resolved_root):
        lookup_key = rel_path.casefold() if case_insensitive else rel_path
        if lookup_key in valid_lookup:
            continue
        if policy.is_ignored(rel_path) or policy.is_meta(rel_path):
            continue
        if policy.is_host_credential_path(rel_path):
            continue
        is_protected = _is_server_managed(policy, rel_path)
        if only_protected and not is_protected:
            continue
        if preserve_protected and is_protected:
            continue
        if not delete_user_safe and policy.is_user_safe(rel_path):
            continue
        try:
            # Re-verify containment and absence of symlinks directly before unlinking.
            safe_target = resolve_within(resolved_root, rel_path, reject_symlinks=True)
            if safe_target != target or has_symlink_component(resolved_root, rel_path):
                continue
            st = os.lstat(safe_target)
            if not stat.S_ISREG(st.st_mode):
                continue
            safe_target.unlink()
            removed.append(rel_path)
        except (PathTraversalError, OSError):
            continue
    return removed


def _maybe_mark_executable(
    tmp_path: Path,
    normalized_rel: str,
    *,
    allow_world_cloudflared: bool = False,
) -> None:
    """Restore owner-execute bit on POSIX for ``cloudflared`` only when explicitly opted in."""
    if not allow_world_cloudflared or os.name != "posix":
        return
    cloudflared_rel = f"cloudflared-tunnel/{executable_name('cloudflared')}".casefold()
    if normalized_rel.casefold() == cloudflared_rel:
        os.chmod(tmp_path, stat.S_IRUSR | stat.S_IWUSR | stat.S_IXUSR)


def _is_revert_only(flag: bool | Callable[[], bool]) -> bool:
    """Evaluate a static boolean or dynamic zero-arg ``revert_only`` predicate."""
    if callable(flag):
        return bool(flag())
    return bool(flag)


@dataclass(slots=True)
class _ActiveWatchContext:
    token: str
    stop_event: asyncio.Event
    on_session_lost: Callable[[], None] | None
    on_epoch_stale: Callable[[EpochStaleError], None] | None
    revert_only: bool | Callable[[], bool] = False


class SyncEngine:
    """Bidirectional streaming World synchronizer shared by Host and Participant modes."""

    def __init__(
        self,
        coordinator: CoordinatorPort,
        watch_dir: Path,
        *,
        policy: SyncPolicy = DEFAULT_SYNC_POLICY,
        stat_cache: StatCache | None = None,
        progress: ProgressSink | None = None,
        sync_concurrency: int = 5,
        upload_debounce_seconds: float = 1.0,
        upload_max_retries: int = 3,
        download_max_retries: int = DEFAULT_DOWNLOAD_MAX_RETRIES,
        watch_debounce_ms: int = DEFAULT_WATCH_DEBOUNCE_MS,
        retry_base_delay_seconds: float = 0.5,
        max_upload_bytes: int | None = None,
        max_download_bytes: int = DEFAULT_MAX_DOWNLOAD_BYTES,
        max_manifest_entries: int = DEFAULT_MAX_MANIFEST_ENTRIES,
        max_cold_archive_bytes: int = DEFAULT_MAX_COLD_ARCHIVE_BYTES,
        sync_ram_budget_bytes: int = DEFAULT_SYNC_RAM_BUDGET_BYTES,
        max_sync_ram_bytes: int = DEFAULT_MAX_SYNC_RAM_BYTES,
        allow_world_cloudflared: bool = False,
        expected_epoch: int | None = None,
        epoch_provider: Callable[[], int | None] | None = None,
        on_epoch_stale: Callable[[EpochStaleError], None] | None = None,
        logger: logging.Logger | None = None,
    ) -> None:
        if sync_concurrency < 1:
            raise ValueError("sync_concurrency must be >= 1.")
        if upload_max_retries < 1:
            raise ValueError("upload_max_retries must be >= 1.")
        if (
            isinstance(download_max_retries, bool)
            or not isinstance(download_max_retries, int)
            or download_max_retries < 1
        ):
            raise ValueError("download_max_retries must be >= 1.")
        if (
            isinstance(watch_debounce_ms, bool)
            or not isinstance(watch_debounce_ms, int)
            or watch_debounce_ms < 0
        ):
            raise ValueError("watch_debounce_ms must be >= 0.")
        if upload_debounce_seconds < 0:
            raise ValueError("upload_debounce_seconds must be >= 0.")
        if retry_base_delay_seconds < 0:
            raise ValueError("retry_base_delay_seconds must be >= 0.")
        if (
            isinstance(max_download_bytes, bool)
            or not isinstance(max_download_bytes, int)
            or max_download_bytes < 1
        ):
            raise ValueError("max_download_bytes must be >= 1.")
        if (
            isinstance(max_manifest_entries, bool)
            or not isinstance(max_manifest_entries, int)
            or max_manifest_entries < 1
        ):
            raise ValueError("max_manifest_entries must be >= 1.")
        if (
            isinstance(max_cold_archive_bytes, bool)
            or not isinstance(max_cold_archive_bytes, int)
            or max_cold_archive_bytes < 1
        ):
            raise ValueError("max_cold_archive_bytes must be >= 1.")
        if (
            isinstance(sync_ram_budget_bytes, bool)
            or not isinstance(sync_ram_budget_bytes, int)
            or sync_ram_budget_bytes < 1
        ):
            raise ValueError("sync_ram_budget_bytes must be >= 1.")
        if (
            isinstance(max_sync_ram_bytes, bool)
            or not isinstance(max_sync_ram_bytes, int)
            or max_sync_ram_bytes < 1
        ):
            raise ValueError("max_sync_ram_bytes must be >= 1.")
        if expected_epoch is not None and (
            isinstance(expected_epoch, bool)
            or not isinstance(expected_epoch, int)
            or expected_epoch < 0
        ):
            raise ValueError("expected_epoch must be a non-negative integer.")

        self._coordinator = coordinator
        self._watch_dir = watch_dir.resolve()
        self._policy = policy
        self._stat_cache = stat_cache if stat_cache is not None else StatCache()
        self._progress: ProgressSink = progress if progress is not None else NullProgressSink()
        self._sync_concurrency = sync_concurrency
        self._upload_debounce_seconds = upload_debounce_seconds
        self._upload_max_retries = upload_max_retries
        self._download_max_retries = download_max_retries
        self._watch_debounce_ms = watch_debounce_ms
        self._retry_base_delay = retry_base_delay_seconds
        self._max_upload_bytes = max_upload_bytes
        self._max_download_bytes = max_download_bytes
        self._max_manifest_entries = max_manifest_entries
        self._max_cold_archive_bytes = max_cold_archive_bytes
        self._sync_ram_budget_bytes = sync_ram_budget_bytes
        self._max_sync_ram_bytes = max_sync_ram_bytes
        self._allow_world_cloudflared = bool(allow_world_cloudflared)
        self._expected_epoch: int | None = expected_epoch
        self._epoch_provider = epoch_provider
        self._on_epoch_stale = on_epoch_stale
        self._epoch_halted: bool = False
        self._log = logger or _default_logger

        self._upload_accepts_epoch = _supports_kwarg(
            coordinator.upload_world_file,
            "expected_epoch",
        )
        self._upload_accepts_file_obj = _supports_kwarg(
            coordinator.upload_world_file,
            "file_obj",
        )
        self._upload_accepts_content_length = _supports_kwarg(
            coordinator.upload_world_file,
            "content_length",
        )
        self._upload_semaphore = asyncio.Semaphore(sync_concurrency)
        self._in_flight: set[str] = set()
        self._dirty_while_in_flight: set[str] = set()
        self._deleted_while_in_flight: set[str] = set()
        self._suppress_until: dict[str, float] = {}
        self._pending_tasks: dict[str, asyncio.Task[None]] = {}
        self._revert_tasks: dict[str, asyncio.Task[None]] = {}
        self._delete_tasks: dict[str, asyncio.Task[None]] = {}
        self._delete_unsupported: bool = False
        self._active_watch_ctx: _ActiveWatchContext | None = None
        self._known_server_hashes: dict[str, str] = {}
        self._known_server_sizes: dict[str, int] = {}
        self._last_snapshot_etag: str | None = None
        self._last_snapshot_rev: int = 0
        self._last_snapshot_detail: SnapshotDetailResponse | None = None
        self._snapshot_meta_cache: dict[str, _SnapshotFileMeta] = {}
        self._last_static_manifest_etag: str | None = None
        self._last_static_manifest_entries: list[ManifestFileEntry] | None = None
        self._presign_unsupported: bool = False
        self._delta_unsupported: bool = False
        self._last_sync_used_v2_fallback: bool = False
        self._last_protected_manifest_etag: str | None = None
        self._last_protected_entries: dict[str, tuple[str, int]] | None = None

    @property
    def watch_dir(self) -> Path:
        """Resolved root directory of the synchronized World."""
        return self._watch_dir

    @property
    def policy(self) -> SyncPolicy:
        """Active :class:`SyncPolicy` applied to downloads, uploads, and mirror pruning."""
        return self._policy

    @property
    def stat_cache(self) -> StatCache:
        """Shared :class:`StatCache` avoiding redundant disk hashing across polls."""
        return self._stat_cache

    @property
    def last_snapshot_rev(self) -> int:
        """Most recent snapshot revision synchronized via :meth:`sync_from_snapshot`."""
        return self._last_snapshot_rev

    @property
    def last_snapshot_detail(self) -> SnapshotDetailResponse | None:
        """Most recent :class:`SnapshotDetailResponse` fetched during snapshot sync."""
        return self._last_snapshot_detail

    @property
    def last_sync_used_v2_fallback(self) -> bool:
        """``True`` when the latest :meth:`sync_from_snapshot` degraded to v2 manifest sync."""
        return self._last_sync_used_v2_fallback

    def get_snapshot_meta(self, rel_path: str) -> _SnapshotFileMeta | None:
        """Return cached local O(1) snapshot metadata for ``rel_path``, if present."""
        return self._snapshot_meta_cache.get(rel_path)

    @property
    def epoch_halted(self) -> bool:
        """``True`` when uploads were halted immediately after an :class:`EpochStaleError`."""
        return self._epoch_halted

    def set_expected_epoch(self, epoch: int | None) -> None:
        """Update the fenced ``expected_epoch`` and clear any prior stale-epoch halt."""
        if epoch is not None and (
            isinstance(epoch, bool) or not isinstance(epoch, int) or epoch < 0
        ):
            raise ValueError("expected_epoch must be a non-negative integer.")
        self._expected_epoch = epoch
        self._epoch_halted = False

    def invalidate_protected_manifest_cache(self) -> None:
        """Clear cached protected manifest ETag/entries so the next sync re-fetches."""
        self._last_protected_manifest_etag = None
        self._last_protected_entries = None

    def invalidate_snapshot_cache(self) -> None:
        """Clear cached snapshot, static, and protected manifest ETags for a fresh sync."""
        self._last_snapshot_etag = None
        self._last_static_manifest_etag = None
        self._last_static_manifest_entries = None
        self._snapshot_meta_cache.clear()
        self._last_protected_manifest_etag = None
        self._last_protected_entries = None

    def _current_expected_epoch(self, explicit: int | None = None) -> int | None:
        if explicit is not None:
            return explicit
        if self._epoch_provider is not None:
            return self._epoch_provider()
        return self._expected_epoch

    def _handle_epoch_stale(
        self,
        exc: EpochStaleError,
        *,
        stop_event: asyncio.Event | None = None,
        on_epoch_stale: Callable[[EpochStaleError], None] | None = None,
    ) -> None:
        self._epoch_halted = True
        self._dirty_while_in_flight.clear()
        self._deleted_while_in_flight.clear()
        self.cancel_pending_uploads()
        if stop_event is not None:
            stop_event.set()
        callback = on_epoch_stale or self._on_epoch_stale
        if callback is not None:
            callback(exc)

    def _retry_after_delay(self, retry_after: float | None, attempt: int) -> float:
        """Compute bounded retry delay honoring ``Retry-After`` with small jitter."""
        if retry_after is not None and math.isfinite(retry_after) and retry_after >= 0.0:
            capped = min(float(retry_after), _MAX_RETRY_AFTER_SECONDS)
            if self._retry_base_delay <= 0:
                return capped
            max_jitter_ms = max(1, int(min(100.0, capped * 100.0)))
            jitter = secrets.randbelow(max_jitter_ms) / 1000.0
            return min(_MAX_RETRY_AFTER_SECONDS, capped + jitter)
        if self._retry_base_delay <= 0:
            return 0.0
        return float(min(self._retry_base_delay * (2**attempt), 10.0))

    def _permission_retry_delay(self, attempt: int) -> float:
        """Return bounded backoff delay for transient ``PermissionError`` (WinError 32)."""
        if self._retry_base_delay <= 0:
            return 0.0
        return float(min(self._retry_base_delay * 0.3 * (2**attempt), 2.0))

    def update_policy(self, config: WorldSyncConfigResponse) -> SyncPolicy:
        """Derive and apply the active :class:`SyncPolicy` from server config."""
        new_policy = SyncPolicy.from_server_config(config)
        if new_policy != self._policy:
            self._policy = new_policy
            self.invalidate_protected_manifest_cache()
        self._max_upload_bytes = config.max_upload_bytes
        return self._policy

    def _is_excluded_path(self, normalized_rel: str) -> bool:
        return (
            self._policy.is_host_credential_path(normalized_rel)
            or self._policy.is_meta(normalized_rel)
            or self._policy.is_ignored(normalized_rel)
        )

    def _is_suppressed(self, normalized_rel: str) -> bool:
        deadline = self._suppress_until.get(normalized_rel)
        if deadline is None:
            return False
        if time.monotonic() < deadline:
            return True
        self._suppress_until.pop(normalized_rel, None)
        return False

    def _suppress_watcher_briefly(self, normalized_rel: str) -> None:
        window = max(0.5, self._upload_debounce_seconds)
        self._suppress_until[normalized_rel] = time.monotonic() + window

    def _check_manifest_entry_count(self, entries: Sequence[ManifestFileEntry]) -> None:
        if len(entries) > self._max_manifest_entries:
            raise PayloadTooLargeError(
                f"World manifest contains {len(entries)} entries, exceeding "
                f"max_manifest_entries={self._max_manifest_entries}."
            )

    async def _download_to_target(
        self,
        normalized_rel: str,
        target: Path,
        expected_hash: str,
        *,
        expected_size: int | None = None,
        report_progress: bool,
    ) -> int:
        """Stream a file to a unique sibling temp file and verify SHA-256 before ``os.replace``."""
        if not is_valid_sha256(expected_hash):
            raise IntegrityError(
                f"Refusing to download '{normalized_rel}': invalid SHA-256 hash in manifest."
            )

        if expected_size is not None and expected_size >= 0:
            if expected_size > self._max_download_bytes:
                raise PayloadTooLargeError(
                    f"File '{normalized_rel}' declared size {expected_size} exceeds "
                    f"max_download_bytes={self._max_download_bytes}."
                )
            limit = min(expected_size, self._max_download_bytes)
        else:
            limit = self._max_download_bytes

        def _prepare_and_mkstemp() -> tuple[int, str]:
            _ensure_safe_parent_dirs(self._watch_dir, normalized_rel)
            safe_target = resolve_within(self._watch_dir, normalized_rel, reject_symlinks=True)
            if safe_target != target or has_symlink_component(self._watch_dir, normalized_rel):
                raise PathTraversalError(f"Path contains a symlink component: {normalized_rel!r}")
            return tempfile.mkstemp(
                dir=target.parent,
                prefix=".ph-",
                suffix=".tmp",
            )

        def _commit_temp(src_tmp: Path) -> os.stat_result:
            safe_target = resolve_within(self._watch_dir, normalized_rel, reject_symlinks=True)
            if safe_target != target or has_symlink_component(self._watch_dir, normalized_rel):
                raise PathTraversalError(f"Path contains a symlink component: {normalized_rel!r}")
            _maybe_mark_executable(
                src_tmp,
                normalized_rel,
                allow_world_cloudflared=self._allow_world_cloudflared,
            )
            os.replace(src_tmp, target)
            return os.lstat(target)

        for attempt in range(self._download_max_retries):
            hasher = hashlib.sha256()
            tmp_path: Path | None = None
            handle: BinaryIO | None = None
            written_bytes = 0
            try:
                fd, raw_tmp = await anyio.to_thread.run_sync(_prepare_and_mkstemp)
                tmp_path = Path(raw_tmp)
                try:
                    handle = os.fdopen(fd, "wb")
                except BaseException:
                    with contextlib.suppress(OSError):
                        os.close(fd)
                    raise

                active_handle = handle

                async def _on_chunk(
                    chunk: bytes,
                    _handle: BinaryIO = active_handle,
                    _hasher: Any = hasher,
                ) -> None:
                    nonlocal written_bytes
                    if not chunk:
                        return
                    next_total = written_bytes + len(chunk)
                    if next_total > limit:
                        raise PayloadTooLargeError(
                            f"Downloaded file '{normalized_rel}' exceeded size limit "
                            f"({limit} bytes)."
                        )
                    await anyio.to_thread.run_sync(_handle.write, chunk)
                    _hasher.update(chunk)
                    written_bytes = next_total
                    if report_progress:
                        self._progress.on_advance(normalized_rel, len(chunk))

                await self._coordinator.download_world_file(normalized_rel, _on_chunk)
                await anyio.to_thread.run_sync(active_handle.flush)
                await anyio.to_thread.run_sync(os.fsync, active_handle.fileno())
                await anyio.to_thread.run_sync(active_handle.close)
                handle = None

                if (
                    expected_size is not None
                    and expected_size >= 0
                    and written_bytes != expected_size
                ):
                    raise IntegrityError(
                        f"Downloaded file '{normalized_rel}' size mismatch "
                        f"(expected {expected_size}, got {written_bytes})."
                    )

                actual_hash = hasher.hexdigest()
                if not verify_sha256(actual_hash, expected_hash):
                    raise IntegrityError(
                        f"Downloaded file '{normalized_rel}' failed SHA-256 verification."
                    )

                file_stat = await anyio.to_thread.run_sync(_commit_temp, tmp_path)
                tmp_path = None

                self._stat_cache.set(
                    normalized_rel,
                    file_stat.st_mtime_ns,
                    file_stat.st_size,
                    actual_hash,
                )
                self._known_server_hashes[normalized_rel] = actual_hash
                self._known_server_sizes[normalized_rel] = file_stat.st_size
                return written_bytes
            except (RateLimitedError, ServerError, NetworkError) as exc:
                try:
                    with anyio.CancelScope(shield=True):
                        if handle is not None:
                            with contextlib.suppress(OSError):
                                await anyio.to_thread.run_sync(handle.close)
                            handle = None
                        if tmp_path is not None:
                            await anyio.to_thread.run_sync(unlink_quietly, tmp_path)
                            tmp_path = None
                finally:
                    if handle is not None:
                        with contextlib.suppress(OSError):
                            handle.close()
                    if tmp_path is not None:
                        unlink_quietly(tmp_path)
                if attempt + 1 >= self._download_max_retries:
                    raise
                delay = (
                    self._retry_after_delay(exc.retry_after, attempt)
                    if isinstance(exc, RateLimitedError)
                    else (
                        min(self._retry_base_delay * (2**attempt), 10.0)
                        if self._retry_base_delay > 0
                        else 0.0
                    )
                )
                self._log.warning(
                    "[Sync] Transient download error for %s (attempt %d/%d): %s",
                    normalized_rel,
                    attempt + 1,
                    self._download_max_retries,
                    exc,
                )
                if delay > 0:
                    await asyncio.sleep(delay)
            except BaseException:
                try:
                    with anyio.CancelScope(shield=True):
                        if handle is not None:
                            with contextlib.suppress(OSError):
                                await anyio.to_thread.run_sync(handle.close)
                            handle = None
                        if tmp_path is not None:
                            await anyio.to_thread.run_sync(unlink_quietly, tmp_path)
                            tmp_path = None
                finally:
                    if handle is not None:
                        with contextlib.suppress(OSError):
                            handle.close()
                    if tmp_path is not None:
                        unlink_quietly(tmp_path)
                raise
        raise NetworkError(  # pragma: no cover - loop always returns or raises
            f"Exhausted {self._download_max_retries} download attempts for '{normalized_rel}'."
        )

    async def sync_from_server(
        self,
        config: WorldSyncConfigResponse | None = None,
        *,
        mirror: bool = False,
        delete_user_safe: bool = False,
        include_patterns: Sequence[str] | None = None,
        phase_name: str = "Downloading",
    ) -> SyncReport:
        """Compare local World files against the Coordinator manifest and download diffs.

        Validates every manifest entry with :func:`resolve_within` (rejecting symlinks)
        before touching disk, deduplicates normalized entries (rejecting conflicting
        hashes), pre-validates SHA-256 digests and size bounds, skips ignored/meta/
        host-credential entries, verifies SHA-256 before ``os.replace``, and bounds
        concurrency via ``asyncio.Semaphore``.
        """
        policy = self.update_policy(config) if config is not None else self._policy
        manifest = await self._coordinator.get_world_manifest()
        self._check_manifest_entry_count(manifest.files)

        report = SyncReport(success=True)
        valid_manifest_paths: set[str] = set()
        seen_entries: dict[str, tuple[str, int]] = {}
        seen_folded: dict[str, tuple[str, str, int]] = {}
        conflicting_paths: set[str] = set()
        manifest_sizes: dict[str, int] = {}
        to_download: list[tuple[str, Path, ManifestFileEntry]] = []
        case_insensitive = sys.platform in {"win32", "darwin"}

        def _mark_conflict(conflict_rel: str) -> None:
            nonlocal to_download
            if conflict_rel not in conflicting_paths:
                conflicting_paths.add(conflict_rel)
                report.failed.append(conflict_rel)
            report.manifest_hashes.pop(conflict_rel, None)
            manifest_sizes.pop(conflict_rel, None)
            to_download = [item for item in to_download if item[0] != conflict_rel]

        for entry in manifest.files:
            try:
                normalized_rel = normalize_rel_path(entry.path)
                target = resolve_within(self._watch_dir, normalized_rel, reject_symlinks=True)
            except PathTraversalError as exc:
                self._log.error(
                    "[Sync] Rejected unsafe manifest path %r: %s",
                    entry.path,
                    exc,
                )
                report.failed.append(entry.path)
                continue

            if not policy.should_include_in_manifest(normalized_rel):
                if policy.is_host_credential_path(normalized_rel):
                    self._log.warning(
                        "[Sync] Skipping protected host credential path from manifest: %s",
                        normalized_rel,
                    )
                else:
                    self._log.debug("[Sync] Skipping excluded manifest path: %s", normalized_rel)
                report.skipped += 1
                continue

            if not is_valid_sha256(entry.hash):
                self._log.error(
                    "[Sync] Rejected manifest entry %r with invalid SHA-256 hash.",
                    normalized_rel,
                )
                valid_manifest_paths.add(normalized_rel)
                _mark_conflict(normalized_rel)
                continue

            if normalized_rel in conflicting_paths:
                continue

            digest_lower = entry.hash.lower()
            previous = seen_entries.get(normalized_rel)
            if previous is not None:
                if previous == (digest_lower, entry.size):
                    self._log.debug("[Sync] Skipping duplicate manifest entry: %s", normalized_rel)
                    continue
                self._log.error(
                    "[Sync] Conflicting duplicate manifest entries for path: %s",
                    normalized_rel,
                )
                _mark_conflict(normalized_rel)
                continue

            if case_insensitive:
                folded = normalized_rel.casefold()
                prev_folded = seen_folded.get(folded)
                if prev_folded is not None:
                    prev_rel, prev_hash, prev_size = prev_folded
                    if prev_hash == digest_lower and prev_size == entry.size:
                        self._log.debug(
                            "[Sync] Skipping case-colliding identical manifest entry: %s",
                            normalized_rel,
                        )
                        continue
                    self._log.error(
                        "[Sync] Conflicting case-colliding manifest entries: %s vs %s",
                        prev_rel,
                        normalized_rel,
                    )
                    _mark_conflict(prev_rel)
                    _mark_conflict(normalized_rel)
                    continue
                seen_folded[folded] = (normalized_rel, digest_lower, entry.size)

            seen_entries[normalized_rel] = (digest_lower, entry.size)
            valid_manifest_paths.add(normalized_rel)

            if entry.size > self._max_download_bytes:
                self._log.error(
                    "[Sync] Rejected manifest entry %s (%d B exceeds max_download_bytes=%d).",
                    normalized_rel,
                    entry.size,
                    self._max_download_bytes,
                )
                report.failed.append(normalized_rel)
                continue

            report.manifest_hashes[normalized_rel] = digest_lower
            manifest_sizes[normalized_rel] = entry.size

            if include_patterns is not None and not _matches_any_glob(
                normalized_rel,
                include_patterns,
            ):
                continue

            def _check_regular_file(p: Path = target, rel: str = normalized_rel) -> bool:
                if has_symlink_component(self._watch_dir, rel):
                    raise PathTraversalError(f"Path contains a symlink component: {rel!r}")
                try:
                    st = os.lstat(p)
                except OSError:
                    return False
                return stat.S_ISREG(st.st_mode)

            try:
                is_existing_file = await anyio.to_thread.run_sync(_check_regular_file)
            except PathTraversalError as exc:
                self._log.error("[Sync] Rejected symlinked path %r: %s", normalized_rel, exc)
                report.failed.append(normalized_rel)
                continue

            if not is_existing_file:
                to_download.append((normalized_rel, target, entry))
                continue

            try:
                local_hash = await self._stat_cache.async_get_or_hash(target, normalized_rel)
            except OSError:
                to_download.append((normalized_rel, target, entry))
                continue

            if verify_sha256(local_hash, digest_lower):
                report.skipped += 1
            else:
                to_download.append((normalized_rel, target, entry))

        if include_patterns is None:
            self._known_server_hashes = dict(report.manifest_hashes)
            self._known_server_sizes = dict(manifest_sizes)
            if mirror:
                removed = await anyio.to_thread.run_sync(
                    lambda: _prune_stale_local_files(
                        self._watch_dir,
                        valid_manifest_paths,
                        policy,
                        delete_user_safe=delete_user_safe,
                    )
                )
                for rel_path in removed:
                    self._stat_cache.invalidate(rel_path)
                    self._log.info("[Prune] Removed stale file: %s", rel_path)
                report.deleted = len(removed)
            self._stat_cache.prune(valid_manifest_paths)

        report.total_candidates = len(to_download)
        if to_download:
            total_bytes = sum(max(0, entry.size) for _, _, entry in to_download)
            download_sem = asyncio.Semaphore(self._sync_concurrency)
            self._progress.on_phase(phase_name, total_bytes)

            async def _worker(normalized_rel: str, target: Path, entry: ManifestFileEntry) -> int:
                async with download_sem:
                    self._in_flight.add(normalized_rel)
                    try:
                        return await self._download_to_target(
                            normalized_rel,
                            target,
                            entry.hash,
                            expected_size=entry.size,
                            report_progress=True,
                        )
                    finally:
                        self._in_flight.discard(normalized_rel)

            try:
                results = await asyncio.gather(
                    *(_worker(rel, tgt, ent) for rel, tgt, ent in to_download),
                    return_exceptions=True,
                )
            finally:
                self._progress.on_complete(phase_name)

            for (normalized_rel, _, _), result in zip(to_download, results, strict=True):
                if isinstance(result, UnauthorizedError):
                    raise result
                if isinstance(result, BaseException):
                    if isinstance(result, asyncio.CancelledError):
                        raise result
                    self._log.error("[Sync] Failed downloading %s: %s", normalized_rel, result)
                    report.failed.append(normalized_rel)
                else:
                    report.downloaded += 1
                    report.bytes_transferred += result

        report.success = len(report.failed) == 0
        return report

    async def sync_priority(
        self,
        patterns: Sequence[str],
        config: WorldSyncConfigResponse | None = None,
    ) -> SyncReport:
        """Download only manifest entries matching ``patterns`` (e.g. ``cloudflared-tunnel/*``)."""
        return await self.sync_from_server(
            config,
            mirror=False,
            include_patterns=patterns,
            phase_name="Priority Sync",
        )

    async def sync_static_files_from_server(
        self,
        config: WorldSyncConfigResponse | None = None,
        *,
        phase_name: str = "Static File Sync",
    ) -> SyncReport:
        """Synchronize restricted/read-only static files (e.g. ``server.jar``, ``ops.json``).

        Strictly filters manifest entries by ``policy.should_include_in_manifest(p)`` and
        ``(policy.is_restricted(p) or policy.is_readonly(p))`` so host credentials (``.env``,
        ``*.key``), ignored logs, and mutable world ``.mca``/``.dat`` files are never downloaded
        via static sync. Uses ETag / HTTP 304 when supported by the coordinator and updates
        ``_known_server_hashes`` / ``_known_server_sizes`` in place.
        """
        policy = self.update_policy(config) if config is not None else self._policy
        cached_manifest_fn = getattr(self._coordinator, "get_world_manifest_cached", None)
        pending_etag: str | None = None
        entries: Sequence[ManifestFileEntry]
        if callable(cached_manifest_fn):
            manifest_opt, pending_etag = await cached_manifest_fn(
                if_none_match=self._last_static_manifest_etag
            )
            if manifest_opt is None and self._last_static_manifest_entries is not None:
                entries = self._last_static_manifest_entries
            elif manifest_opt is None:
                manifest = await self._coordinator.get_world_manifest()
                entries = manifest.files
            else:
                entries = manifest_opt.files
        else:
            manifest = await self._coordinator.get_world_manifest()
            entries = manifest.files

        self._check_manifest_entry_count(entries)

        report = SyncReport(success=True)
        seen_entries: dict[str, tuple[str, int]] = {}
        seen_folded: dict[str, tuple[str, str, int]] = {}
        conflicting_paths: set[str] = set()
        manifest_sizes: dict[str, int] = {}
        to_download: list[tuple[str, Path, ManifestFileEntry]] = []
        case_insensitive = sys.platform in {"win32", "darwin"}

        def _mark_conflict(conflict_rel: str) -> None:
            nonlocal to_download
            if conflict_rel not in conflicting_paths:
                conflicting_paths.add(conflict_rel)
                report.failed.append(conflict_rel)
            report.manifest_hashes.pop(conflict_rel, None)
            manifest_sizes.pop(conflict_rel, None)
            to_download = [item for item in to_download if item[0] != conflict_rel]

        for entry in entries:
            try:
                normalized_rel = normalize_rel_path(entry.path)
                target = resolve_within(self._watch_dir, normalized_rel, reject_symlinks=True)
            except PathTraversalError as exc:
                self._log.error(
                    "[StaticSync] Rejected unsafe manifest path %r: %s",
                    entry.path,
                    exc,
                )
                report.failed.append(entry.path)
                continue

            if not (
                policy.should_include_in_manifest(normalized_rel)
                and (policy.is_restricted(normalized_rel) or policy.is_readonly(normalized_rel))
            ):
                continue

            if not is_valid_sha256(entry.hash):
                self._log.error(
                    "[StaticSync] Rejected manifest entry %r with invalid SHA-256 hash.",
                    normalized_rel,
                )
                _mark_conflict(normalized_rel)
                continue

            if normalized_rel in conflicting_paths:
                continue

            digest_lower = entry.hash.lower()
            previous = seen_entries.get(normalized_rel)
            if previous is not None:
                if previous == (digest_lower, entry.size):
                    continue
                self._log.error(
                    "[StaticSync] Conflicting duplicate manifest entries for path: %s",
                    normalized_rel,
                )
                _mark_conflict(normalized_rel)
                continue

            if case_insensitive:
                folded = normalized_rel.casefold()
                prev_folded = seen_folded.get(folded)
                if prev_folded is not None:
                    prev_rel, prev_hash, prev_size = prev_folded
                    if prev_hash == digest_lower and prev_size == entry.size:
                        continue
                    self._log.error(
                        "[StaticSync] Conflicting case-colliding manifest entries: %s vs %s",
                        prev_rel,
                        normalized_rel,
                    )
                    _mark_conflict(prev_rel)
                    _mark_conflict(normalized_rel)
                    continue
                seen_folded[folded] = (normalized_rel, digest_lower, entry.size)

            seen_entries[normalized_rel] = (digest_lower, entry.size)
            if entry.size > self._max_download_bytes:
                self._log.error(
                    "[StaticSync] Rejected entry %s (%d B exceeds max_download_bytes=%d).",
                    normalized_rel,
                    entry.size,
                    self._max_download_bytes,
                )
                report.failed.append(normalized_rel)
                continue

            report.manifest_hashes[normalized_rel] = digest_lower
            manifest_sizes[normalized_rel] = entry.size

            def _check_regular_file(p: Path = target, rel: str = normalized_rel) -> bool:
                if has_symlink_component(self._watch_dir, rel):
                    raise PathTraversalError(f"Path contains a symlink component: {rel!r}")
                try:
                    st = os.lstat(p)
                except OSError:
                    return False
                return stat.S_ISREG(st.st_mode)

            try:
                is_existing_file = await anyio.to_thread.run_sync(_check_regular_file)
            except PathTraversalError as exc:
                self._log.error("[StaticSync] Rejected symlinked path %r: %s", normalized_rel, exc)
                report.failed.append(normalized_rel)
                continue

            if not is_existing_file:
                to_download.append((normalized_rel, target, entry))
                continue

            try:
                local_hash = await self._stat_cache.async_get_or_hash(target, normalized_rel)
            except OSError:
                to_download.append((normalized_rel, target, entry))
                continue

            if verify_sha256(local_hash, digest_lower):
                report.skipped += 1
            else:
                to_download.append((normalized_rel, target, entry))

        self._known_server_hashes.update(report.manifest_hashes)
        self._known_server_sizes.update(manifest_sizes)
        report.total_candidates = len(to_download)

        if to_download:
            total_bytes = sum(max(0, entry.size) for _, _, entry in to_download)
            download_sem = asyncio.Semaphore(self._sync_concurrency)
            self._progress.on_phase(phase_name, total_bytes)

            async def _worker(normalized_rel: str, target: Path, entry: ManifestFileEntry) -> int:
                async with download_sem:
                    self._in_flight.add(normalized_rel)
                    try:
                        return await self._download_to_target(
                            normalized_rel,
                            target,
                            entry.hash,
                            expected_size=entry.size,
                            report_progress=True,
                        )
                    finally:
                        self._in_flight.discard(normalized_rel)

            try:
                results = await asyncio.gather(
                    *(_worker(rel, tgt, ent) for rel, tgt, ent in to_download),
                    return_exceptions=True,
                )
            finally:
                self._progress.on_complete(phase_name)

            for (normalized_rel, _, _), result in zip(to_download, results, strict=True):
                if isinstance(result, UnauthorizedError):
                    raise result
                if isinstance(result, BaseException):
                    if isinstance(result, asyncio.CancelledError):
                        raise result
                    self._log.error(
                        "[StaticSync] Failed downloading %s: %s", normalized_rel, result
                    )
                    report.failed.append(normalized_rel)
                else:
                    report.downloaded += 1
                    report.bytes_transferred += result

        report.success = len(report.failed) == 0
        if report.success and pending_etag:
            self._last_static_manifest_etag = pending_etag
            self._last_static_manifest_entries = list(entries)
        return report

    async def sync_protected_from_server(
        self,
        config: WorldSyncConfigResponse | None = None,
        *,
        mirror: bool = False,
        delete_user_safe: bool = False,
        phase_name: str = "Syncing Protected Policy",
    ) -> SyncReport:
        """Synchronize server-owned protected (restricted/readonly) files alongside v3 snapshots.

        Uses ``get_world_manifest_cached`` (ETag / HTTP 304) when supported by the
        Coordinator adapter so steady-state polls transfer zero manifest bytes, while
        still verifying every cached protected path on local disk so tampered or
        deleted policy files (``ops.json``, ``banned-players.json``,
        ``server.properties``, addons) are always overwritten before hosting.
        """
        policy = self.update_policy(config) if config is not None else self._policy
        report = SyncReport(success=True)

        cached_getter = getattr(self._coordinator, "get_world_manifest_cached", None)
        manifest: WorldManifestResponse | None = None
        new_etag: str | None = None
        if callable(cached_getter):
            etag_arg = (
                self._last_protected_manifest_etag
                if self._last_protected_entries is not None
                else None
            )
            manifest, new_etag = await cached_getter(if_none_match=etag_arg)
        else:
            manifest = await self._coordinator.get_world_manifest()

        protected_entries: dict[str, tuple[str, int]] = {}
        if manifest is None:
            if self._last_protected_entries is None:
                manifest = await self._coordinator.get_world_manifest()
            else:
                protected_entries = dict(self._last_protected_entries)

        if manifest is not None:
            self._check_manifest_entry_count(manifest.files)
            seen_folded: dict[str, tuple[str, str, int]] = {}
            conflicting_paths: set[str] = set()
            case_insensitive = sys.platform in {"win32", "darwin"}

            def _mark_conflict(conflict_rel: str) -> None:
                if conflict_rel not in conflicting_paths:
                    conflicting_paths.add(conflict_rel)
                    report.failed.append(conflict_rel)
                protected_entries.pop(conflict_rel, None)

            for entry in manifest.files:
                try:
                    normalized_rel = normalize_rel_path(entry.path)
                    resolve_within(self._watch_dir, normalized_rel, reject_symlinks=True)
                except PathTraversalError as exc:
                    self._log.error(
                        "[Sync] Rejected unsafe protected manifest path %r: %s",
                        entry.path,
                        exc,
                    )
                    report.failed.append(entry.path)
                    continue

                if not policy.should_include_in_manifest(normalized_rel):
                    continue
                if not _is_server_managed(policy, normalized_rel):
                    continue

                if not is_valid_sha256(entry.hash):
                    self._log.error(
                        "[Sync] Rejected protected manifest entry %r with invalid SHA-256 hash.",
                        normalized_rel,
                    )
                    _mark_conflict(normalized_rel)
                    continue
                if normalized_rel in conflicting_paths:
                    continue

                digest_lower = entry.hash.lower()
                previous = protected_entries.get(normalized_rel)
                if previous is not None:
                    if previous == (digest_lower, entry.size):
                        continue
                    _mark_conflict(normalized_rel)
                    continue

                if case_insensitive:
                    folded = normalized_rel.casefold()
                    prev_folded = seen_folded.get(folded)
                    if prev_folded is not None:
                        prev_rel, prev_hash, prev_size = prev_folded
                        if prev_hash == digest_lower and prev_size == entry.size:
                            continue
                        _mark_conflict(prev_rel)
                        _mark_conflict(normalized_rel)
                        continue
                    seen_folded[folded] = (normalized_rel, digest_lower, entry.size)

                if entry.size > self._max_download_bytes:
                    self._log.error(
                        "[Sync] Rejected protected entry %s (%d B exceeds max_download_bytes=%d).",
                        normalized_rel,
                        entry.size,
                        self._max_download_bytes,
                    )
                    report.failed.append(normalized_rel)
                    continue

                protected_entries[normalized_rel] = (digest_lower, entry.size)

            if not report.failed:
                self._last_protected_entries = dict(protected_entries)
                if new_etag:
                    self._last_protected_manifest_etag = new_etag

        to_download: list[tuple[str, Path, str, int]] = []
        for normalized_rel, (digest_lower, size) in sorted(protected_entries.items()):
            try:
                target = resolve_within(self._watch_dir, normalized_rel, reject_symlinks=True)
            except PathTraversalError as exc:
                self._log.error(
                    "[Sync] Rejected unsafe protected target path %r: %s",
                    normalized_rel,
                    exc,
                )
                report.failed.append(normalized_rel)
                continue

            report.manifest_hashes[normalized_rel] = digest_lower
            self._known_server_hashes[normalized_rel] = digest_lower
            self._known_server_sizes[normalized_rel] = size

            def _check_regular_file(p: Path = target, rel: str = normalized_rel) -> bool:
                if has_symlink_component(self._watch_dir, rel):
                    raise PathTraversalError(f"Path contains a symlink component: {rel!r}")
                try:
                    st = os.lstat(p)
                except OSError:
                    return False
                return stat.S_ISREG(st.st_mode)

            try:
                is_existing = await anyio.to_thread.run_sync(_check_regular_file)
            except PathTraversalError as exc:
                self._log.error(
                    "[Sync] Rejected symlinked protected path %r: %s", normalized_rel, exc
                )
                report.failed.append(normalized_rel)
                continue

            if not is_existing:
                to_download.append((normalized_rel, target, digest_lower, size))
                continue

            try:
                local_hash = await self._stat_cache.async_get_or_hash(target, normalized_rel)
            except OSError:
                to_download.append((normalized_rel, target, digest_lower, size))
                continue

            if verify_sha256(local_hash, digest_lower):
                report.skipped += 1
            else:
                to_download.append((normalized_rel, target, digest_lower, size))

        if mirror and not report.failed:
            valid_protected_paths = set(protected_entries)
            removed = await anyio.to_thread.run_sync(
                lambda: _prune_stale_local_files(
                    self._watch_dir,
                    valid_protected_paths,
                    policy,
                    delete_user_safe=delete_user_safe,
                    only_protected=True,
                )
            )
            for rel_path in removed:
                self._stat_cache.invalidate(rel_path)
                self._known_server_hashes.pop(rel_path, None)
                self._known_server_sizes.pop(rel_path, None)
                self._log.info("[Prune] Removed stale protected file: %s", rel_path)
            report.deleted = len(removed)

        report.total_candidates = len(to_download)
        if to_download:
            total_bytes = sum(max(0, size) for _, _, _, size in to_download)
            download_sem = asyncio.Semaphore(self._sync_concurrency)
            self._progress.on_phase(phase_name, total_bytes)

            async def _worker(normalized_rel: str, target: Path, digest: str, size: int) -> int:
                async with download_sem:
                    self._in_flight.add(normalized_rel)
                    try:
                        return await self._download_to_target(
                            normalized_rel,
                            target,
                            digest,
                            expected_size=size,
                            report_progress=True,
                        )
                    finally:
                        self._in_flight.discard(normalized_rel)

            try:
                results = await asyncio.gather(
                    *(_worker(rel, tgt, dig, sz) for rel, tgt, dig, sz in to_download),
                    return_exceptions=True,
                )
            finally:
                self._progress.on_complete(phase_name)

            for (normalized_rel, _, _, _), result in zip(to_download, results, strict=True):
                if isinstance(result, UnauthorizedError):
                    raise result
                if isinstance(result, BaseException):
                    if isinstance(result, asyncio.CancelledError):
                        raise result
                    self._log.error(
                        "[Sync] Failed downloading protected file %s: %s",
                        normalized_rel,
                        result,
                    )
                    report.failed.append(normalized_rel)
                else:
                    report.downloaded += 1
                    report.bytes_transferred += result

        report.success = len(report.failed) == 0
        return report

    async def _fetch_blob_batch_with_retry(
        self,
        coordinator: DeltaCoordinatorPort,
        hashes: Sequence[str],
        *,
        zstd_hashes: Sequence[str] = (),
        token: str | None = None,
    ) -> dict[str, bytes]:
        """Fetch a ``PHB1`` blob batch with bounded retries and strict BLAKE3 verification."""
        for attempt in range(self._download_max_retries):
            try:
                batch = await coordinator.fetch_blob_batch(
                    hashes,
                    zstd_hashes=zstd_hashes,
                    token=token,
                )
            except (RateLimitedError, ServerError, NetworkError) as exc:
                if attempt + 1 >= self._download_max_retries:
                    raise
                delay = (
                    self._retry_after_delay(exc.retry_after, attempt)
                    if isinstance(exc, RateLimitedError)
                    else (
                        min(self._retry_base_delay * (2**attempt), 10.0)
                        if self._retry_base_delay > 0
                        else 0.0
                    )
                )
                self._log.warning(
                    "[Sync] Transient blob batch fetch error (attempt %d/%d): %s",
                    attempt + 1,
                    self._download_max_retries,
                    exc,
                )
                if delay > 0:
                    await asyncio.sleep(delay)
                continue

            verified: dict[str, bytes] = {}
            for expected_hash, raw_payload in batch.items():
                if not is_valid_blake3(expected_hash):
                    raise IntegrityError(
                        f"Blob batch returned invalid BLAKE3 hash key: {expected_hash!r}."
                    )
                payload = bytes(raw_payload)
                actual = blake3_bytes(payload) if payload else EMPTY_BLAKE3
                if not verify_blake3(actual, expected_hash):
                    raise IntegrityError(
                        f"Blob '{expected_hash}' failed BLAKE3 verification "
                        f"(got '{actual}')."
                    )
                verified[expected_hash] = payload
            return verified
        raise NetworkError(  # pragma: no cover - loop always returns or raises
            f"Exhausted {self._download_max_retries} blob batch fetch attempts."
        )

    async def _sync_via_cold_archive(
        self,
        coordinator: DeltaCoordinatorPort,
        policy: SyncPolicy,
        *,
        rev: int | None,
        cache_dir: Path | None,
        token: str | None,
        phase_name: str,
        snapshot_detail: SnapshotDetailResponse | None = None,
    ) -> SyncReport | None:
        """Attempt cold-clone via ``zstd`` tar stream; return ``None`` on supported fallback.

        Falls back to bounded blob sync ONLY on:
        - Pre-download size cap check (``total_raw_bytes > max_cold_archive_bytes``)
        - Wire-phase ``PayloadTooLargeError``, ``NetworkError``, transient errors, or 404/405/501

        Extraction-phase security errors (path traversal, symlinks, tar/PAX/zstd bombs,
        trailing bytes, hash mismatch) remain strictly fail-closed.
        """
        stage_parent: Path | None = None
        if cache_dir is not None:
            candidate_cache = cache_dir.expanduser()
            if not candidate_cache.is_symlink():
                resolved_cache = candidate_cache.resolve()
                if resolved_cache != self._watch_dir and not resolved_cache.is_relative_to(
                    self._watch_dir
                ):
                    stage_parent = resolved_cache

        def _create_temp_archive() -> tuple[int, str]:
            if stage_parent is not None:
                stage_parent.mkdir(parents=True, mode=0o700, exist_ok=True)
                return tempfile.mkstemp(dir=stage_parent, prefix=".ph-cold-", suffix=".tar.zst")
            return tempfile.mkstemp(prefix=".ph-cold-", suffix=".tar.zst")

        max_archive_bytes = self._max_cold_archive_bytes
        tmp_archive: Path | None = None
        handle: BinaryIO | None = None
        downloaded_wire = 0
        try:
            expected_specs: dict[str, SnapshotFileSpec] | None = None
            if snapshot_detail is not None:
                expected_specs = {}
                seen_expected_folded: set[str] = set()
                for spec in snapshot_detail.files:
                    norm = normalize_rel_path(spec.path)
                    resolve_within(self._watch_dir, norm, reject_symlinks=True)
                    if not policy.should_include_in_manifest(norm):
                        continue
                    if norm in expected_specs:
                        raise IntegrityError(
                            f"Snapshot contains duplicate entry for cold clone: {norm!r}"
                        )
                    folded = norm.casefold()
                    if folded in seen_expected_folded:
                        raise IntegrityError(
                            f"Snapshot contains case-colliding entry for cold clone: {norm!r}"
                        )
                    seen_expected_folded.add(folded)
                    if spec.size_bytes < 0 or spec.size_bytes > self._max_download_bytes:
                        raise PayloadTooLargeError(
                            f"Snapshot entry '{norm}' size {spec.size_bytes} exceeds "
                            f"max_download_bytes={self._max_download_bytes}."
                        )
                    expected_specs[norm] = spec

                tar_overhead = len(expected_specs) * 1024 + 1024
                estimated_total = (
                    max(
                        snapshot_detail.summary.total_raw_bytes,
                        sum(s.size_bytes for s in expected_specs.values()),
                    )
                    + tar_overhead
                )
                if estimated_total > max_archive_bytes:
                    self._log.info(
                        "[Sync] Snapshot size (%d B) exceeds max_cold_archive_bytes (%d B); "
                        "falling back to bounded blob sync.",
                        estimated_total,
                        max_archive_bytes,
                    )
                    return None

            fd, raw_tmp = await anyio.to_thread.run_sync(_create_temp_archive)
            tmp_archive = Path(raw_tmp)
            try:
                handle = os.fdopen(fd, "wb")
            except BaseException:
                with contextlib.suppress(OSError):
                    os.close(fd)
                raise

            active_handle = handle
            self._progress.on_phase(f"{phase_name} (Cold Clone)", 0)

            async def _write_archive_chunk(chunk: bytes) -> None:
                nonlocal downloaded_wire
                if not chunk:
                    return
                await anyio.to_thread.run_sync(active_handle.write, chunk)
                downloaded_wire += len(chunk)
                self._progress.on_advance("<cold-archive>", len(chunk))

            # Download phase: wire PayloadTooLargeError, NetworkError, and 404/405/501
            # cleanly fall back to bounded blob sync.
            try:
                for attempt in range(self._download_max_retries):
                    try:
                        if attempt > 0:
                            await anyio.to_thread.run_sync(active_handle.seek, 0)
                            await anyio.to_thread.run_sync(active_handle.truncate, 0)
                            downloaded_wire = 0
                        await coordinator.download_cold_archive(
                            _write_archive_chunk,
                            rev=rev,
                            token=token,
                            max_bytes=max_archive_bytes,
                        )
                        break
                    except (RateLimitedError, ServerError, NetworkError) as exc:
                        if attempt + 1 >= self._download_max_retries:
                            raise
                        delay = (
                            self._retry_after_delay(exc.retry_after, attempt)
                            if isinstance(exc, RateLimitedError)
                            else (
                                min(self._retry_base_delay * (2**attempt), 10.0)
                                if self._retry_base_delay > 0
                                else 0.0
                            )
                        )
                        if delay > 0:
                            await asyncio.sleep(delay)
            except UnauthorizedError:
                raise
            except PayloadTooLargeError as exc:
                self._log.info(
                    "[Sync] Cold-clone download exceeded cap (%s); falling back to bounded "
                    "blob sync.",
                    exc,
                )
                return None
            except IntegrityError as exc:
                self._log.error("[Sync] Rejected cold-clone download: %s", exc)
                return SyncReport(success=False, failed=["<cold-archive>"])
            except CoordinatorError as exc:
                if exc.status_code in _UNSUPPORTED_V3_STATUS_CODES:
                    self._log.debug(
                        "[Sync] Cold-clone archive endpoint unavailable (HTTP %s); falling back "
                        "to blob fetch.",
                        exc.status_code,
                    )
                    return None
                self._log.warning(
                    "[Sync] Cold-clone download failed (%s); falling back to blob fetch.",
                    exc,
                )
                return None
            finally:
                self._progress.on_complete(f"{phase_name} (Cold Clone)")

            await anyio.to_thread.run_sync(active_handle.flush)
            await anyio.to_thread.run_sync(active_handle.close)
            handle = None

            # Extraction phase: all security / integrity / bomb errors are strictly fail-closed.
            archive_file = tmp_archive
            specs_for_extract = expected_specs
            extracted_meta: dict[str, _SnapshotFileMeta] = {}
            extracted, skipped = await anyio.to_thread.run_sync(
                lambda: _extract_cold_archive_sync(
                    archive_file,
                    self._watch_dir,
                    policy,
                    max_file_bytes=self._max_download_bytes,
                    max_entries=self._max_manifest_entries,
                    max_uncompressed_bytes=max_archive_bytes,
                    allow_world_cloudflared=self._allow_world_cloudflared,
                    expected_specs=specs_for_extract,
                    meta_out=extracted_meta,
                )
            )
            report = SyncReport(
                success=True,
                downloaded=len(extracted),
                skipped=skipped,
                bytes_transferred=downloaded_wire,
                total_candidates=len(extracted),
            )
            for rel_path, st, sha256_hex in extracted:
                self._stat_cache.set(rel_path, st.st_mtime_ns, st.st_size, sha256_hex)
                self._known_server_hashes[rel_path] = sha256_hex
                self._known_server_sizes[rel_path] = st.st_size
                report.manifest_hashes[rel_path] = sha256_hex
            self._snapshot_meta_cache.update(extracted_meta)
            return report
        except UnauthorizedError:
            raise
        except (
            IntegrityError,
            PayloadTooLargeError,
            PathTraversalError,
            ValueError,
            OSError,
        ) as exc:
            self._log.error("[Sync] Rejected unsafe or failed cold-clone archive: %s", exc)
            return SyncReport(success=False, failed=["<cold-archive>"])
        finally:
            try:
                with anyio.CancelScope(shield=True):
                    if handle is not None:
                        with contextlib.suppress(OSError):
                            await anyio.to_thread.run_sync(handle.close)
                        handle = None
                    if tmp_archive is not None:
                        await anyio.to_thread.run_sync(unlink_quietly, tmp_archive)
                        tmp_archive = None
            finally:
                if handle is not None:
                    with contextlib.suppress(OSError):
                        handle.close()
                if tmp_archive is not None:
                    unlink_quietly(tmp_archive)

    @staticmethod
    def _load_optional_cache_blob(
        cache_dir: Path | None,
        blob_hash: str,
        *,
        max_bytes: int = DEFAULT_MAX_DOWNLOAD_BYTES,
    ) -> bytes | None:
        if cache_dir is None or not is_valid_blake3(blob_hash):
            return None
        blobs_root = cache_dir / "blobs"
        bucket_dir = blobs_root / blob_hash[:2]
        candidate = bucket_dir / blob_hash
        try:
            for comp in (cache_dir, blobs_root, bucket_dir, candidate):
                if comp.is_symlink():
                    return None
            nonblock_flag = getattr(os, "O_NONBLOCK", 0)
            flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | nonblock_flag
            fd = os.open(candidate, flags)
        except OSError:
            return None
        transferred = False
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_size > max_bytes:
                return None
            if nonblock_flag and hasattr(os, "set_blocking"):
                os.set_blocking(fd, True)
            handle = os.fdopen(fd, "rb")
            transferred = True
        except OSError:
            return None
        finally:
            if not transferred:
                with contextlib.suppress(OSError):
                    os.close(fd)
        try:
            with handle:
                data = handle.read(max_bytes + 1)
        except OSError:
            return None
        if len(data) > max_bytes:
            return None
        actual = blake3_bytes(data) if data else EMPTY_BLAKE3
        return data if verify_blake3(actual, blob_hash) else None

    @staticmethod
    def _plan_fetch_batches(
        needed_hashes: Sequence[str],
        size_hints: Mapping[str, int],
        *,
        max_batch_bytes: int | None = None,
    ) -> list[list[str]]:
        batches: list[list[str]] = []
        current: list[str] = []
        current_est = 0
        budget = min(_MAX_FETCH_BATCH_EST_BYTES, DEFAULT_MAX_BATCH_WIRE_BYTES)
        if max_batch_bytes is not None and max_batch_bytes > 0:
            budget = min(budget, max_batch_bytes)
        for digest in needed_hashes:
            est = max(0, size_hints.get(digest, 0)) + 64
            if current and (len(current) >= MAX_PHB1_FRAMES or current_est + est > budget):
                batches.append(current)
                current = []
                current_est = 0
            current.append(digest)
            current_est += est
        if current:
            batches.append(current)
        return batches

    @staticmethod
    def _estimate_spec_blob_bytes(spec: SnapshotFileSpec) -> int:
        if spec.mode == "anvil_empty":
            return 0
        if spec.mode == "whole":
            return max(0, spec.size_bytes)
        seen: dict[str, int] = {}
        for chunk in spec.chunks:
            if chunk.blob_hash == EMPTY_BLAKE3:
                continue
            sz = (
                chunk.raw_size
                if chunk.codec == BLOB_CODEC_CANONICAL_NBT and chunk.raw_size > 0
                else chunk.payload_size
            )
            if sz > 0:
                seen[chunk.blob_hash] = max(seen.get(chunk.blob_hash, 0), sz)
        return sum(seen.values())

    async def _fetch_wave_blobs(
        self,
        coordinator: DeltaCoordinatorPort,
        ordered_needed: Sequence[str],
        size_hints: Mapping[str, int],
        zstd_wanted: set[str],
        *,
        token: str | None,
        report: SyncReport,
    ) -> dict[str, bytes]:
        """Fetch wave blobs via presigned pack ranges (when supported) + PHB1 batch fallback."""
        fetched: dict[str, bytes] = {}
        if not ordered_needed:
            return fetched

        needed_set = set(ordered_needed)
        remaining_for_batch: list[str] = list(ordered_needed)

        if isinstance(coordinator, ScalingCoordinatorPort) and not self._presign_unsupported:
            scaling_coord: ScalingCoordinatorPort = coordinator
            presign_resps: list[Any] = []
            for start_idx in range(0, len(ordered_needed), MAX_PHB1_FRAMES):
                chunk_hashes = ordered_needed[start_idx : start_idx + MAX_PHB1_FRAMES]
                try:
                    presign_resps.append(
                        await scaling_coord.presign_blob_ranges(
                            chunk_hashes,
                            token=token,
                        )
                    )
                except UnauthorizedError:
                    raise
                except CoordinatorError as exc:
                    if exc.status_code in _UNSUPPORTED_V3_STATUS_CODES:
                        self._presign_unsupported = True
                        self._log.debug(
                            "[Sync] Presigned blob range endpoint unavailable (HTTP %s); using "
                            "coordinator blob batches.",
                            exc.status_code,
                        )
                    else:
                        self._log.warning(
                            "[Sync] Presign request failed (%s); falling back to blob batches.",
                            exc,
                        )
                    break

            if presign_resps:
                range_tasks: list[tuple[str, Any]] = []
                scheduled_hashes: set[str] = set()
                missing_on_server: set[str] = set()
                presign_fallbacks: list[str] = []
                for presign_resp in presign_resps:
                    missing_on_server.update(presign_resp.missing_hashes)
                    presign_fallbacks.extend(presign_resp.fallback_hashes)
                    for pack in presign_resp.packs:
                        for rng in pack.ranges:
                            if (
                                rng.blob_hash in needed_set
                                and rng.blob_hash not in scheduled_hashes
                                and rng.offset >= 0
                                and rng.wire_len > 0
                            ):
                                scheduled_hashes.add(rng.blob_hash)
                                range_tasks.append((pack.url, rng))

                failed_presigned: set[str] = set()
                if range_tasks:
                    dl_sem = asyncio.Semaphore(self._sync_concurrency)

                    async def _fetch_range(url: str, rng: Any) -> tuple[str, bytes]:
                        async with dl_sem:
                            payload = await scaling_coord.download_presigned_range(
                                url,
                                rng.offset,
                                rng.offset + rng.wire_len - 1,
                                expected_hash=rng.blob_hash,
                                flags=rng.flags,
                                raw_len=rng.raw_len,
                            )
                            actual = blake3_bytes(payload) if payload else EMPTY_BLAKE3
                            if not verify_blake3(actual, rng.blob_hash):
                                raise IntegrityError(
                                    f"Presigned blob '{rng.blob_hash}' failed BLAKE3 verification."
                                )
                            return rng.blob_hash, payload

                    results = await asyncio.gather(
                        *(_fetch_range(url, rng) for url, rng in range_tasks),
                        return_exceptions=True,
                    )
                    for (_, rng), res in zip(range_tasks, results, strict=True):
                        if isinstance(res, asyncio.CancelledError):
                            raise res
                        if isinstance(res, (UnauthorizedError, IntegrityError)):
                            raise res
                        if isinstance(res, ForbiddenError):
                            if res.status_code is None or (300 <= res.status_code < 400):
                                raise res
                            self._log.warning(
                                "[Sync] Presigned URL returned HTTP %s for %s; falling back to "
                                "coordinator batch.",
                                res.status_code,
                                rng.blob_hash[:12],
                            )
                            failed_presigned.add(rng.blob_hash)
                        elif isinstance(res, BaseException):
                            self._log.warning(
                                "[Sync] Presigned range download failed for %s (%s); falling "
                                "back to coordinator batch.",
                                rng.blob_hash[:12],
                                res,
                            )
                            failed_presigned.add(rng.blob_hash)
                        else:
                            h, payload = res
                            fetched[h] = payload
                            report.bytes_transferred += len(payload)
                            self._progress.on_advance(h[:12], len(payload))

                ordered_fallback: list[str] = []
                seen_fb: set[str] = set()
                for h in presign_fallbacks:
                    if h in needed_set and h not in fetched and h not in seen_fb:
                        seen_fb.add(h)
                        ordered_fallback.append(h)
                for h in ordered_needed:
                    if h in fetched or h in seen_fb:
                        continue
                    if h in failed_presigned or h not in missing_on_server:
                        seen_fb.add(h)
                        ordered_fallback.append(h)
                remaining_for_batch = ordered_fallback

        if remaining_for_batch:
            for batch in self._plan_fetch_batches(
                remaining_for_batch,
                size_hints,
                max_batch_bytes=min(self._sync_ram_budget_bytes, self._max_sync_ram_bytes),
            ):
                batch_zstd = [h for h in batch if h in zstd_wanted]
                got = await self._fetch_blob_batch_with_retry(
                    coordinator,
                    batch,
                    zstd_hashes=batch_zstd,
                    token=token,
                )
                for h, payload in got.items():
                    fetched[h] = payload
                    report.bytes_transferred += len(payload)
                    self._progress.on_advance(h[:12], len(payload))

        return fetched

    async def _sync_large_fixed_file(
        self,
        coordinator: DeltaCoordinatorPort,
        normalized_rel: str,
        target: Path,
        spec: SnapshotFileSpec,
        *,
        resolved_cache_dir: Path | None,
        token: str | None,
        report: SyncReport,
    ) -> None:
        """Stream-assemble a single ``fixed_4k``/``fixed_64k`` file larger than RAM budget."""
        block_size = FIXED_64K_BLOCK_BYTES if spec.mode == "fixed_64k" else FIXED_BLOCK_BYTES
        sorted_chunks = sorted(spec.chunks, key=lambda c: c.slot_idx)
        for expected_idx, chunk in enumerate(sorted_chunks):
            if chunk.slot_idx != expected_idx:
                raise AnvilFormatError(
                    f"Non-contiguous {spec.mode} slot index for '{normalized_rel}': "
                    f"expected {expected_idx}, got {chunk.slot_idx}."
                )

        def _prepare_tmp() -> tuple[int, str]:
            _ensure_safe_parent_dirs(self._watch_dir, normalized_rel)
            safe_target = resolve_within(self._watch_dir, normalized_rel, reject_symlinks=True)
            if safe_target != target or has_symlink_component(self._watch_dir, normalized_rel):
                raise PathTraversalError(f"Path contains a symlink component: {normalized_rel!r}")
            return tempfile.mkstemp(dir=target.parent, prefix=".ph-", suffix=".tmp")

        blake3_mod = _import_blake3()
        sha256_hasher = hashlib.sha256()
        blake3_hasher = blake3_mod.blake3()
        written_total = 0
        written_offsets: dict[str, tuple[int, int]] = {}
        tmp_path: Path | None = None
        out_handle: BinaryIO | None = None
        self._in_flight.add(normalized_rel)
        try:
            fd_out, raw_tmp = await anyio.to_thread.run_sync(_prepare_tmp)
            tmp_path = Path(raw_tmp)
            try:
                out_handle = os.fdopen(fd_out, "w+b")
            except BaseException:
                with contextlib.suppress(OSError):
                    os.close(fd_out)
                raise

            active_out = out_handle

            def _read_local_window(window_chunks: Sequence[Any]) -> dict[str, bytes]:
                reused: dict[str, bytes] = {}
                wanted = {
                    c.blob_hash
                    for c in window_chunks
                    if c.payload_size > 0 and c.blob_hash != EMPTY_BLAKE3
                }
                if not wanted:
                    return reused
                # 1. Reuse deduplicated blocks already written & verified earlier in this file.
                for h in wanted:
                    loc = written_offsets.get(h)
                    if loc is not None:
                        off, blen = loc
                        active_out.seek(off)
                        block = active_out.read(blen)
                        if len(block) == blen and verify_blake3(blake3_bytes(block), h):
                            reused[h] = block
                if reused:
                    active_out.seek(written_total)

                remaining = wanted - reused.keys()
                if not remaining:
                    return reused

                # 2. Reuse matching blocks from existing local file via O(1) seek/read.
                try:
                    if has_symlink_component(self._watch_dir, normalized_rel):
                        return reused
                    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                    fd_in = os.open(target, flags)
                except OSError:
                    fd_in = -1
                if fd_in >= 0:
                    transferred = False
                    try:
                        st_in = os.fstat(fd_in)
                        if stat.S_ISREG(st_in.st_mode):
                            in_fh = os.fdopen(fd_in, "rb")
                            transferred = True
                            with in_fh:
                                for c in window_chunks:
                                    if c.blob_hash in reused or c.blob_hash not in remaining:
                                        continue
                                    in_fh.seek(c.slot_idx * block_size)
                                    block = in_fh.read(block_size)
                                    if block and verify_blake3(blake3_bytes(block), c.blob_hash):
                                        reused[c.blob_hash] = block
                    except OSError:
                        pass
                    finally:
                        if not transferred:
                            with contextlib.suppress(OSError):
                                os.close(fd_in)
                for h in wanted:
                    if h not in reused:
                        cached = self._load_optional_cache_blob(
                            resolved_cache_dir,
                            h,
                            max_bytes=self._max_download_bytes,
                        )
                        if cached is not None:
                            reused[h] = cached
                return reused

            idx = 0
            n_chunks = len(sorted_chunks)
            budget = min(self._sync_ram_budget_bytes, self._max_sync_ram_bytes)
            while idx < n_chunks:
                window: list[Any] = []
                win_bytes = 0
                while idx < n_chunks:
                    c = sorted_chunks[idx]
                    c_sz = max(0, c.payload_size)
                    if window and win_bytes + c_sz > budget:
                        break
                    window.append(c)
                    win_bytes += c_sz
                    idx += 1

                local_win = await anyio.to_thread.run_sync(_read_local_window, window)
                needed_hints: dict[str, int] = {}
                for c in window:
                    if (
                        c.payload_size > 0
                        and c.blob_hash != EMPTY_BLAKE3
                        and c.blob_hash not in local_win
                    ):
                        needed_hints[c.blob_hash] = max(
                            needed_hints.get(c.blob_hash, 0), c.payload_size
                        )
                fetched_win = await self._fetch_wave_blobs(
                    coordinator,
                    sorted(needed_hints.keys()),
                    needed_hints,
                    set(),
                    token=token,
                    report=report,
                )

                def _write_window(
                    _win: Sequence[Any] = window,
                    _local: Mapping[str, bytes] = local_win,
                    _fetched: Mapping[str, bytes] = fetched_win,
                    _fh: BinaryIO = active_out,
                    _start_off: int = written_total,
                ) -> int:
                    added = 0
                    _fh.seek(_start_off)
                    for c in _win:
                        if c.blob_hash == EMPTY_BLAKE3:
                            continue
                        raw = _local.get(c.blob_hash)
                        if raw is None:
                            raw = _fetched.get(c.blob_hash)
                        if raw is None:
                            raise IntegrityError(f"Missing required snapshot blob '{c.blob_hash}'.")
                        actual = blake3_bytes(raw) if raw else EMPTY_BLAKE3
                        if not verify_blake3(actual, c.blob_hash):
                            raise IntegrityError(
                                f"Fixed block {c.slot_idx} BLAKE3 mismatch for '{normalized_rel}'."
                            )
                        cur_off = _start_off + added
                        _fh.write(raw)
                        if c.blob_hash not in written_offsets and len(written_offsets) < 4096:
                            written_offsets[c.blob_hash] = (cur_off, len(raw))
                        sha256_hasher.update(raw)
                        blake3_hasher.update(raw)
                        added += len(raw)
                    return added

                written_total += await anyio.to_thread.run_sync(_write_window)
                local_win.clear()
                fetched_win.clear()

            if written_total != spec.size_bytes:
                raise IntegrityError(
                    f"Snapshot {spec.mode} file '{normalized_rel}' size mismatch "
                    f"(expected {spec.size_bytes}, got {written_total})."
                )
            actual_b3 = blake3_hasher.hexdigest() if written_total > 0 else EMPTY_BLAKE3
            if not verify_blake3(actual_b3, spec.blake3_hex):
                raise IntegrityError(
                    f"Snapshot {spec.mode} file '{normalized_rel}' BLAKE3 mismatch."
                )

            final_out = out_handle
            final_tmp = tmp_path

            def _commit_large() -> os.stat_result:
                try:
                    final_out.flush()
                    os.fsync(final_out.fileno())
                finally:
                    final_out.close()
                safe_after = resolve_within(self._watch_dir, normalized_rel, reject_symlinks=True)
                if safe_after != target or has_symlink_component(self._watch_dir, normalized_rel):
                    raise PathTraversalError(
                        f"Path contains a symlink component: {normalized_rel!r}"
                    )
                _maybe_mark_executable(
                    final_tmp,
                    normalized_rel,
                    allow_world_cloudflared=self._allow_world_cloudflared,
                )
                os.replace(final_tmp, target)
                return os.lstat(target)

            out_handle = None
            st = await anyio.to_thread.run_sync(_commit_large)
            tmp_path = None
            sha_hex = sha256_hasher.hexdigest()
            self._stat_cache.set(normalized_rel, st.st_mtime_ns, st.st_size, sha_hex)
            self._known_server_hashes[normalized_rel] = sha_hex
            self._known_server_sizes[normalized_rel] = st.st_size
            self._snapshot_meta_cache[normalized_rel] = _SnapshotFileMeta(
                mtime_ns=st.st_mtime_ns,
                size_bytes=st.st_size,
                blake3_hex=actual_b3,
                header_blake3=None,
                logical_spec_digest=compute_logical_spec_digest(spec),
            )
            report.manifest_hashes[normalized_rel] = sha_hex
            report.downloaded += 1
        finally:
            self._in_flight.discard(normalized_rel)
            if out_handle is not None:
                with contextlib.suppress(OSError):
                    out_handle.close()
            if tmp_path is not None:
                unlink_quietly(tmp_path)

    async def _sync_large_mca_file(
        self,
        coordinator: DeltaCoordinatorPort,
        normalized_rel: str,
        target: Path,
        spec: SnapshotFileSpec,
        *,
        resolved_cache_dir: Path | None,
        token: str | None,
        report: SyncReport,
    ) -> None:
        """Stream-assemble a single ``anvil_mca`` file larger than ``sync_ram_budget_bytes``.

        Reuses matching local slots via O(1) 8 KiB header + per-slot ``seek``/``read`` (never
        reading the whole local ``.mca``), fetches missing blobs in bounded windows
        (``<= sync_ram_budget_bytes``), encodes ``codec=1`` chunks via ``encode_anvil_chunk_zlib``
        (always ``COMPRESSION_ZLIB = 2``), writes 4 KiB-padded sectors sequentially, and writes
        the finalized 8 KiB location/timestamp table at offset 0 before ``fsync`` + ``os.replace``.
        """
        sorted_chunks = sorted(spec.chunks, key=lambda c: c.slot_idx)
        seen_slots: set[int] = set()
        for c in sorted_chunks:
            if (
                isinstance(c.slot_idx, bool)
                or not isinstance(c.slot_idx, int)
                or not (0 <= c.slot_idx < SLOT_COUNT)
            ):
                raise AnvilFormatError(
                    f"Invalid slot index {c.slot_idx!r} in '{normalized_rel}'."
                )
            if c.slot_idx in seen_slots:
                raise AnvilFormatError(
                    f"Duplicate slot index {c.slot_idx} in '{normalized_rel}'."
                )
            seen_slots.add(c.slot_idx)
            if (
                isinstance(c.timestamp_sec, bool)
                or not isinstance(c.timestamp_sec, int)
                or not (0 <= c.timestamp_sec <= 0xFFFFFFFF)
            ):
                raise AnvilFormatError(
                    f"Chunk timestamp out of uint32 range at slot {c.slot_idx} "
                    f"in '{normalized_rel}'."
                )
            if not is_valid_blake3(c.blob_hash):
                raise AnvilFormatError(
                    f"Invalid BLAKE3 digest at slot {c.slot_idx} in '{normalized_rel}'."
                )
            if c.codec == BLOB_CODEC_CANONICAL_NBT:
                if c.raw_size <= 0 or c.raw_size > MAX_RAW_NBT_BYTES:
                    raise IntegrityError(
                        f"Snapshot codec=1 chunk slot {c.slot_idx} in '{normalized_rel}' "
                        f"has invalid raw_size={c.raw_size}."
                    )
            else:
                if c.compression_type not in VALID_COMPRESSION_TYPES:
                    raise AnvilFormatError(
                        f"Unsupported chunk compression type {c.compression_type!r} "
                        f"at slot {c.slot_idx} in '{normalized_rel}'."
                    )
                is_external = bool(c.compression_type & EXTERNAL_CHUNK_FLAG)
                if is_external and (c.payload_size != 0 or c.blob_hash != EMPTY_BLAKE3):
                    raise AnvilFormatError(
                        f"External chunk slot {c.slot_idx} in '{normalized_rel}' must have "
                        "payload_size=0 and EMPTY_BLAKE3."
                    )
                if not is_external and c.payload_size == 0 and c.blob_hash != EMPTY_BLAKE3:
                    raise AnvilFormatError(
                        f"Zero-byte chunk slot {c.slot_idx} in '{normalized_rel}' must "
                        "reference EMPTY_BLAKE3."
                    )

        def _prepare_tmp_and_local_header() -> tuple[int, str, tuple[int, ...] | None, int]:
            _ensure_safe_parent_dirs(self._watch_dir, normalized_rel)
            safe_target = resolve_within(self._watch_dir, normalized_rel, reject_symlinks=True)
            if safe_target != target or has_symlink_component(self._watch_dir, normalized_rel):
                raise PathTraversalError(f"Path contains a symlink component: {normalized_rel!r}")

            local_locs: tuple[int, ...] | None = None
            local_sz = 0
            flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
            try:
                fd_in = os.open(target, flags)
            except OSError:
                fd_in = -1
            if fd_in >= 0:
                transferred = False
                try:
                    st_in = os.fstat(fd_in)
                    if stat.S_ISREG(st_in.st_mode) and st_in.st_size >= HEADER_BYTES:
                        in_fh = os.fdopen(fd_in, "rb")
                        transferred = True
                        with in_fh:
                            hdr_bytes = in_fh.read(HEADER_BYTES)
                        if len(hdr_bytes) == HEADER_BYTES:
                            local_locs = struct.unpack("!1024I", hdr_bytes[:SECTOR_BYTES])
                            local_sz = st_in.st_size
                except OSError:
                    local_locs = None
                    local_sz = 0
                finally:
                    if not transferred:
                        with contextlib.suppress(OSError):
                            os.close(fd_in)

            fd_out_local, raw_tmp_local = tempfile.mkstemp(
                dir=target.parent,
                prefix=".ph-",
                suffix=".tmp",
            )
            return fd_out_local, raw_tmp_local, local_locs, local_sz

        blake3_mod = _import_blake3()
        tmp_path: Path | None = None
        out_handle: BinaryIO | None = None
        self._in_flight.add(normalized_rel)
        try:
            fd_out, raw_tmp, local_locations, local_file_size = await anyio.to_thread.run_sync(
                _prepare_tmp_and_local_header
            )
            tmp_path = Path(raw_tmp)
            try:
                out_handle = os.fdopen(fd_out, "w+b")
            except BaseException:
                with contextlib.suppress(OSError):
                    os.close(fd_out)
                raise

            active_out = out_handle
            await anyio.to_thread.run_sync(active_out.write, b"\x00" * HEADER_BYTES)
            locations = [0] * SLOT_COUNT
            timestamps = [0] * SLOT_COUNT
            next_sector = 2

            def _read_local_mca_window(
                window_chunks: Sequence[Any],
            ) -> tuple[dict[int, tuple[int, bytes]], dict[str, bytes]]:
                reused_encoded: dict[int, tuple[int, bytes]] = {}
                local_blobs: dict[str, bytes] = {}
                if local_locations is not None and not has_symlink_component(
                    self._watch_dir, normalized_rel
                ):
                    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                    try:
                        fd_in = os.open(target, flags)
                    except OSError:
                        fd_in = -1
                    if fd_in >= 0:
                        transferred = False
                        try:
                            st_in = os.fstat(fd_in)
                            if stat.S_ISREG(st_in.st_mode) and st_in.st_size == local_file_size:
                                in_fh = os.fdopen(fd_in, "rb")
                                transferred = True
                                with in_fh:
                                    for c in window_chunks:
                                        loc = local_locations[c.slot_idx]
                                        if loc == 0:
                                            continue
                                        sec_off = loc >> 8
                                        sec_cnt = loc & 0xFF
                                        if sec_off < 2 or sec_cnt < 1:
                                            continue
                                        pos = sec_off * SECTOR_BYTES
                                        max_slot_bytes = sec_cnt * SECTOR_BYTES
                                        if (
                                            pos + 5 > local_file_size
                                            or pos + max_slot_bytes > local_file_size
                                        ):
                                            continue
                                        in_fh.seek(pos)
                                        prefix = in_fh.read(5)
                                        if len(prefix) != 5:
                                            continue
                                        decl_len, comp_type = struct.unpack("!IB", prefix)
                                        pay_len = decl_len - 1
                                        if decl_len < 1 or 4 + decl_len > max_slot_bytes:
                                            continue
                                        local_payload = in_fh.read(pay_len) if pay_len > 0 else b""
                                        if len(local_payload) != pay_len:
                                            continue
                                        if c.codec == BLOB_CODEC_CANONICAL_NBT:
                                            if (
                                                comp_type == COMPRESSION_ZLIB
                                                and not (comp_type & EXTERNAL_CHUNK_FLAG)
                                                and 0 < pay_len <= MAX_INLINE_PAYLOAD_BYTES
                                            ):
                                                try:
                                                    dec_nbt = decode_anvil_chunk_nbt(
                                                        comp_type,
                                                        local_payload,
                                                        max_raw_bytes=MAX_RAW_NBT_BYTES,
                                                    )
                                                except (NbtCodecError, ValueError):
                                                    continue
                                                dec_b3 = (
                                                    blake3_bytes(dec_nbt)
                                                    if dec_nbt
                                                    else EMPTY_BLAKE3
                                                )
                                                if len(dec_nbt) == c.raw_size and verify_blake3(
                                                    dec_b3, c.blob_hash
                                                ):
                                                    reused_encoded[c.slot_idx] = (
                                                        COMPRESSION_ZLIB,
                                                        local_payload,
                                                    )
                                        else:
                                            if (
                                                comp_type == c.compression_type
                                                and pay_len == c.payload_size
                                            ):
                                                actual_h = (
                                                    blake3_bytes(local_payload)
                                                    if local_payload
                                                    else EMPTY_BLAKE3
                                                )
                                                if verify_blake3(actual_h, c.blob_hash):
                                                    reused_encoded[c.slot_idx] = (
                                                        comp_type,
                                                        local_payload,
                                                    )
                        except OSError:
                            pass
                        finally:
                            if not transferred:
                                with contextlib.suppress(OSError):
                                    os.close(fd_in)

                for c in window_chunks:
                    if c.slot_idx in reused_encoded or c.blob_hash == EMPTY_BLAKE3:
                        continue
                    is_canon = c.codec == BLOB_CODEC_CANONICAL_NBT
                    needed_sz = c.raw_size if is_canon else c.payload_size
                    if needed_sz <= 0 or c.blob_hash in local_blobs:
                        continue
                    cached = self._load_optional_cache_blob(
                        resolved_cache_dir,
                        c.blob_hash,
                        max_bytes=self._max_download_bytes,
                    )
                    if cached is not None:
                        local_blobs[c.blob_hash] = cached
                return reused_encoded, local_blobs

            idx = 0
            n_chunks = len(sorted_chunks)
            budget = min(self._sync_ram_budget_bytes, self._max_sync_ram_bytes)
            while idx < n_chunks:
                window: list[Any] = []
                win_bytes = 0
                while idx < n_chunks:
                    c = sorted_chunks[idx]
                    c_sz = (
                        max(c.raw_size, c.payload_size)
                        if c.codec == BLOB_CODEC_CANONICAL_NBT
                        else max(0, c.payload_size)
                    )
                    if window and win_bytes + c_sz > budget:
                        break
                    window.append(c)
                    win_bytes += c_sz
                    idx += 1

                reused_encoded, local_blobs = await anyio.to_thread.run_sync(
                    _read_local_mca_window, window
                )
                needed_hints: dict[str, int] = {}
                zstd_wanted: set[str] = set()
                for c in window:
                    if c.slot_idx in reused_encoded or c.blob_hash == EMPTY_BLAKE3:
                        continue
                    is_canon = c.codec == BLOB_CODEC_CANONICAL_NBT
                    needed_sz = c.raw_size if is_canon else c.payload_size
                    if needed_sz <= 0 or c.blob_hash in local_blobs:
                        continue
                    needed_hints[c.blob_hash] = max(needed_hints.get(c.blob_hash, 0), needed_sz)
                    if is_canon or should_zstd_compress_chunk(c.compression_type):
                        zstd_wanted.add(c.blob_hash)

                fetched_win = await self._fetch_wave_blobs(
                    coordinator,
                    sorted(needed_hints.keys()),
                    needed_hints,
                    zstd_wanted,
                    token=token,
                    report=report,
                )

                def _write_mca_window(
                    _win: Sequence[Any] = window,
                    _reused: Mapping[int, tuple[int, bytes]] = reused_encoded,
                    _local: Mapping[str, bytes] = local_blobs,
                    _fetched: Mapping[str, bytes] = fetched_win,
                    _fh: BinaryIO = active_out,
                ) -> None:
                    nonlocal next_sector
                    for c in _win:
                        if c.slot_idx in _reused:
                            comp_type, payload_bytes = _reused[c.slot_idx]
                        elif c.codec == BLOB_CODEC_CANONICAL_NBT:
                            raw_nbt = _local.get(c.blob_hash)
                            if raw_nbt is None:
                                raw_nbt = _fetched.get(c.blob_hash)
                            if raw_nbt is None:
                                raise IntegrityError(
                                    f"Missing required snapshot blob '{c.blob_hash}'."
                                )
                            if len(raw_nbt) != c.raw_size:
                                raise IntegrityError(
                                    f"Snapshot codec=1 chunk slot {c.slot_idx} in "
                                    f"'{normalized_rel}' size mismatch (expected {c.raw_size}, "
                                    f"got {len(raw_nbt)})."
                                )
                            actual_nbt_b3 = blake3_bytes(raw_nbt) if raw_nbt else EMPTY_BLAKE3
                            if not verify_blake3(actual_nbt_b3, c.blob_hash):
                                raise IntegrityError(
                                    f"Snapshot codec=1 chunk slot {c.slot_idx} in "
                                    f"'{normalized_rel}' BLAKE3 mismatch."
                                )
                            try:
                                payload_bytes = encode_anvil_chunk_zlib(raw_nbt)
                                if len(payload_bytes) > MAX_INLINE_PAYLOAD_BYTES:
                                    payload_bytes = zlib.compress(raw_nbt, level=9)
                            except (NbtCodecError, ValueError) as exc:
                                raise IntegrityError(
                                    f"Failed re-encoding codec=1 chunk slot {c.slot_idx} in "
                                    f"'{normalized_rel}': {exc}"
                                ) from exc
                            if len(payload_bytes) > MAX_INLINE_PAYLOAD_BYTES:
                                raise IntegrityError(
                                    f"Re-encoded codec=1 chunk slot {c.slot_idx} in "
                                    f"'{normalized_rel}' exceeds inline Anvil payload cap "
                                    f"({len(payload_bytes)} B)."
                                )
                            comp_type = COMPRESSION_ZLIB
                        else:
                            comp_type = c.compression_type
                            if c.payload_size == 0:
                                payload_bytes = b""
                            else:
                                raw_chunk = _local.get(c.blob_hash)
                                if raw_chunk is None:
                                    raw_chunk = _fetched.get(c.blob_hash)
                                if raw_chunk is None:
                                    raise IntegrityError(
                                        f"Missing required snapshot blob '{c.blob_hash}'."
                                    )
                                if len(raw_chunk) != c.payload_size:
                                    raise AnvilFormatError(
                                        f"Blob size mismatch at slot {c.slot_idx} in "
                                        f"'{normalized_rel}': expected {c.payload_size}, "
                                        f"got {len(raw_chunk)}."
                                    )
                                actual_h = blake3_bytes(raw_chunk)
                                if not verify_blake3(actual_h, c.blob_hash):
                                    raise AnvilFormatError(
                                        f"Blob BLAKE3 mismatch at slot {c.slot_idx} in "
                                        f"'{normalized_rel}'."
                                    )
                                payload_bytes = raw_chunk

                        declared_len = 1 + len(payload_bytes)
                        sector_count = (4 + declared_len + SECTOR_BYTES - 1) // SECTOR_BYTES
                        if sector_count < 1 or sector_count > MAX_SECTOR_COUNT:
                            raise AnvilFormatError(
                                f"Chunk at slot {c.slot_idx} requires {sector_count} sectors "
                                f"(max {MAX_SECTOR_COUNT})."
                            )
                        if next_sector > MAX_SECTOR_OFFSET:
                            raise AnvilFormatError(
                                f"Sector offset {next_sector} at slot {c.slot_idx} exceeds "
                                "24-bit Anvil limit."
                            )
                        end_sector = next_sector + sector_count
                        if end_sector * SECTOR_BYTES > self._max_download_bytes:
                            raise AnvilFormatError(
                                f"Assembled .mca size {end_sector * SECTOR_BYTES} exceeds "
                                f"max_bytes {self._max_download_bytes}."
                            )
                        _fh.write(struct.pack("!IB", declared_len, comp_type))
                        if payload_bytes:
                            _fh.write(payload_bytes)
                        pad_len = sector_count * SECTOR_BYTES - 5 - len(payload_bytes)
                        if pad_len > 0:
                            _fh.write(b"\x00" * pad_len)
                        locations[c.slot_idx] = (next_sector << 8) | sector_count
                        timestamps[c.slot_idx] = c.timestamp_sec
                        next_sector = end_sector

                await anyio.to_thread.run_sync(_write_mca_window)
                reused_encoded.clear()
                local_blobs.clear()
                fetched_win.clear()

            final_out = out_handle
            final_tmp = tmp_path

            def _commit_large_mca() -> tuple[os.stat_result, str, str, str]:
                try:
                    header_bytes = struct.pack("!1024I", *locations) + struct.pack(
                        "!1024I", *timestamps
                    )
                    header_b3 = blake3_bytes(header_bytes)
                    final_out.seek(0)
                    final_out.write(header_bytes)
                    final_out.flush()
                    os.fsync(final_out.fileno())

                    sha256_h = hashlib.sha256()
                    b3_h = blake3_mod.blake3()
                    final_out.seek(0)
                    total_len = 0
                    while True:
                        buf = final_out.read(HASH_CHUNK_SIZE)
                        if not buf:
                            break
                        total_len += len(buf)
                        sha256_h.update(buf)
                        b3_h.update(buf)
                finally:
                    final_out.close()

                safe_after = resolve_within(self._watch_dir, normalized_rel, reject_symlinks=True)
                if safe_after != target or has_symlink_component(self._watch_dir, normalized_rel):
                    raise PathTraversalError(
                        f"Path contains a symlink component: {normalized_rel!r}"
                    )
                _maybe_mark_executable(
                    final_tmp,
                    normalized_rel,
                    allow_world_cloudflared=self._allow_world_cloudflared,
                )
                os.replace(final_tmp, target)
                actual_b3 = b3_h.hexdigest() if total_len > 0 else EMPTY_BLAKE3
                return os.lstat(target), sha256_h.hexdigest(), actual_b3, header_b3

            out_handle = None
            st, sha_hex, actual_b3, header_b3 = await anyio.to_thread.run_sync(_commit_large_mca)
            tmp_path = None
            self._stat_cache.set(normalized_rel, st.st_mtime_ns, st.st_size, sha_hex)
            self._known_server_hashes[normalized_rel] = sha_hex
            self._known_server_sizes[normalized_rel] = st.st_size
            self._snapshot_meta_cache[normalized_rel] = _SnapshotFileMeta(
                mtime_ns=st.st_mtime_ns,
                size_bytes=st.st_size,
                blake3_hex=actual_b3,
                header_blake3=header_b3,
                logical_spec_digest=compute_logical_spec_digest(spec),
            )
            report.manifest_hashes[normalized_rel] = sha_hex
            report.downloaded += 1
        finally:
            self._in_flight.discard(normalized_rel)
            if out_handle is not None:
                with contextlib.suppress(OSError):
                    out_handle.close()
            if tmp_path is not None:
                unlink_quietly(tmp_path)

    async def sync_from_snapshot(
        self,
        snapshot_detail: SnapshotDetailResponse | None = None,
        *,
        config: WorldSyncConfigResponse | None = None,
        rev: int | None = None,
        mirror: bool = True,
        delete_user_safe: bool = False,
        cold_clone_fallback: bool = True,
        cache_dir: Path | None = None,
        token: str | None = None,
        phase_name: str = "Snapshot Sync",
    ) -> SyncReport:
        """Synchronize local World files from a v3 atomic Snapshot with O(1) skip and bounded RAM.

        - Prefers delta manifests (``get_snapshot_delta``) when a local base revision is known,
          falling back to full JSON or ``manifest.zst`` on HTTP 404 or ``PayloadTooLargeError``.
        - Pass 1 performs O(1) ``os.lstat`` + local metadata/logical-spec-digest checks to skip
          unchanged files with zero full ``.mca`` reads (preventing ``codec=1`` 60s re-sync thrash).
        - Pass 2 processes changed files in memory-bounded waves (``<= sync_ram_budget_bytes``),
          offloading packed blobs via presigned HTTP Range downloads when supported, restoring
          ``codec=1`` canonical NBT chunks via ``encode_anvil_chunk_zlib`` (always ZLIB type 2),
          supporting ``fixed_64k``, and immediately clearing each wave's blobs after atomic write.
        """
        self._last_sync_used_v2_fallback = False
        policy = self.update_policy(config) if config is not None else self._policy
        if not isinstance(self._coordinator, DeltaCoordinatorPort):
            self._last_sync_used_v2_fallback = True
            return await self.sync_from_server(
                config=None,
                mirror=mirror,
                delete_user_safe=delete_user_safe,
                phase_name=phase_name,
            )

        coordinator: DeltaCoordinatorPort = self._coordinator
        scaling_coord: ScalingCoordinatorPort | None = (
            coordinator if isinstance(coordinator, ScalingCoordinatorPort) else None
        )
        is_cold = await anyio.to_thread.run_sync(
            _is_world_dir_cold_sync, self._watch_dir, policy
        )
        pending_etag: str | None = None

        if snapshot_detail is None:
            force_zstd_manifest = False
            delta_detail: SnapshotDetailResponse | None = None
            if (
                scaling_coord is not None
                and not self._delta_unsupported
                and not is_cold
                and self._last_snapshot_rev > 0
                and self._last_snapshot_detail is not None
                and (rev is None or rev > self._last_snapshot_rev)
            ):
                delta_etag_req = self._last_snapshot_etag if rev is None else None
                try:
                    delta_opt, delta_etag = await scaling_coord.get_snapshot_delta(
                        self._last_snapshot_rev,
                        target_rev=rev,
                        if_none_match=delta_etag_req,
                        token=token,
                    )
                except UnauthorizedError:
                    raise
                except PayloadTooLargeError:
                    self._log.info(
                        "[Sync] Snapshot delta response exceeded JSON limit; falling back to "
                        "manifest.zst."
                    )
                    force_zstd_manifest = True
                except NotFoundError:
                    self._log.debug(
                        "[Sync] Snapshot delta for base_rev=%d returned 404; fetching full "
                        "manifest.",
                        self._last_snapshot_rev,
                    )
                except CoordinatorError as exc:
                    if exc.status_code in (405, 501):
                        self._delta_unsupported = True
                    else:
                        self._log.debug(
                            "[Sync] Snapshot delta failed (%s); fetching full manifest.",
                            exc,
                        )
                else:
                    if delta_opt is None:
                        return SyncReport(
                            success=True,
                            skipped=len(self._known_server_hashes),
                            manifest_hashes=dict(self._known_server_hashes),
                        )
                    if delta_opt.base_rev == self._last_snapshot_rev:
                        if (
                            len(delta_opt.files) > self._max_manifest_entries
                            or len(delta_opt.deleted) > self._max_manifest_entries
                        ):
                            raise PayloadTooLargeError(
                                f"Snapshot delta exceeds max_manifest_entries="
                                f"{self._max_manifest_entries}."
                            )
                        merged_files: dict[str, SnapshotFileSpec] = {}
                        for prev_spec in self._last_snapshot_detail.files:
                            try:
                                prev_norm = normalize_rel_path(prev_spec.path)
                            except PathTraversalError:
                                continue
                            merged_files[prev_norm] = prev_spec
                        for del_path in delta_opt.deleted:
                            try:
                                del_norm = normalize_rel_path(del_path)
                            except PathTraversalError:
                                continue
                            merged_files.pop(del_norm, None)
                        extra_invalid: list[SnapshotFileSpec] = []
                        seen_delta_paths: set[str] = set()
                        for upd_spec in delta_opt.files:
                            try:
                                upd_norm = normalize_rel_path(upd_spec.path)
                            except PathTraversalError:
                                extra_invalid.append(upd_spec)
                                continue
                            if upd_norm in seen_delta_paths:
                                extra_invalid.append(upd_spec)
                                continue
                            seen_delta_paths.add(upd_norm)
                            merged_files[upd_norm] = upd_spec
                        delta_detail = SnapshotDetailResponse(
                            summary=delta_opt.summary,
                            files=[*merged_files.values(), *extra_invalid],
                        )
                        pending_etag = delta_etag or (delta_opt.summary.etag or None)

            if delta_detail is not None:
                snapshot_detail = delta_detail
            else:
                if_none_match = self._last_snapshot_etag if (rev is None and not is_cold) else None
                fetched_detail: SnapshotDetailResponse | None = None
                if force_zstd_manifest and scaling_coord is not None:
                    fetched_detail, pending_etag = await scaling_coord.get_snapshot_manifest_zstd(
                        rev=rev,
                        if_none_match=if_none_match,
                        token=token,
                    )
                else:
                    try:
                        fetched_detail, pending_etag = await coordinator.get_snapshot(
                            rev=rev,
                            if_none_match=if_none_match,
                            token=token,
                        )
                    except UnauthorizedError:
                        raise
                    except PayloadTooLargeError:
                        if scaling_coord is None:
                            raise
                        self._log.info(
                            "[Sync] Snapshot JSON manifest exceeded limit; retrying via "
                            "manifest.zst."
                        )
                        (
                            fetched_detail,
                            pending_etag,
                        ) = await scaling_coord.get_snapshot_manifest_zstd(
                            rev=rev,
                            if_none_match=if_none_match,
                            token=token,
                        )
                    except CoordinatorError as exc:
                        if exc.status_code in _UNSUPPORTED_V3_STATUS_CODES:
                            self._log.debug(
                                "[Sync] Snapshot endpoint unavailable (HTTP %s); falling back to "
                                "v2 manifest sync.",
                                exc.status_code,
                            )
                            self._last_sync_used_v2_fallback = True
                            return await self.sync_from_server(
                                config=None,
                                mirror=mirror,
                                delete_user_safe=delete_user_safe,
                                phase_name=phase_name,
                            )
                        raise
                if fetched_detail is None:
                    return SyncReport(
                        success=True,
                        skipped=len(self._known_server_hashes),
                        manifest_hashes=dict(self._known_server_hashes),
                    )
                snapshot_detail = fetched_detail
        else:
            pending_etag = snapshot_detail.summary.etag or None

        if len(snapshot_detail.files) > self._max_manifest_entries:
            raise PayloadTooLargeError(
                f"Snapshot contains {len(snapshot_detail.files)} entries, exceeding "
                f"max_manifest_entries={self._max_manifest_entries}."
            )

        if cold_clone_fallback and is_cold and snapshot_detail.files:
            target_rev = rev if rev is not None else snapshot_detail.summary.rev
            cold_report = await self._sync_via_cold_archive(
                coordinator,
                policy,
                rev=target_rev if target_rev > 0 else None,
                cache_dir=cache_dir,
                token=token,
                phase_name=phase_name,
                snapshot_detail=snapshot_detail,
            )
            if cold_report is not None:
                if cold_report.success:
                    self._last_snapshot_rev = snapshot_detail.summary.rev
                    self._last_snapshot_detail = snapshot_detail
                    if pending_etag:
                        self._last_snapshot_etag = pending_etag
                return cold_report

        report = SyncReport(success=True)
        valid_snapshot_paths: set[str] = set()
        seen_paths: set[str] = set()
        seen_folded: dict[str, str] = {}
        conflicting_paths: set[str] = set()
        case_insensitive = sys.platform in {"win32", "darwin"}
        validated_specs: list[tuple[str, Path, SnapshotFileSpec]] = []

        for spec in snapshot_detail.files:
            try:
                normalized_rel = normalize_rel_path(spec.path)
                target = resolve_within(self._watch_dir, normalized_rel, reject_symlinks=True)
            except PathTraversalError as exc:
                self._log.error("[Sync] Rejected unsafe snapshot path %r: %s", spec.path, exc)
                report.failed.append(spec.path)
                continue

            if not policy.should_include_in_manifest(normalized_rel):
                report.skipped += 1
                continue

            if normalized_rel in seen_paths:
                self._log.error("[Sync] Duplicate snapshot entry for path: %s", normalized_rel)
                conflicting_paths.add(normalized_rel)
                if normalized_rel not in report.failed:
                    report.failed.append(normalized_rel)
                continue
            if case_insensitive:
                folded = normalized_rel.casefold()
                prev = seen_folded.get(folded)
                if prev is not None:
                    self._log.error(
                        "[Sync] Case-colliding snapshot entries: %s vs %s",
                        prev,
                        normalized_rel,
                    )
                    conflicting_paths.add(prev)
                    conflicting_paths.add(normalized_rel)
                    if normalized_rel not in report.failed:
                        report.failed.append(normalized_rel)
                    continue
                seen_folded[folded] = normalized_rel

            seen_paths.add(normalized_rel)
            valid_snapshot_paths.add(normalized_rel)

            if spec.size_bytes > self._max_download_bytes:
                self._log.error(
                    "[Sync] Rejected snapshot entry %s (%d B > max_download_bytes=%d).",
                    normalized_rel,
                    spec.size_bytes,
                    self._max_download_bytes,
                )
                report.failed.append(normalized_rel)
                continue

            validated_specs.append((normalized_rel, target, spec))

        if conflicting_paths:
            validated_specs = [
                item for item in validated_specs if item[0] not in conflicting_paths
            ]

        resolved_cache_dir: Path | None = None
        spill_parent: Path | None = None
        if cache_dir is not None:
            expanded = cache_dir.expanduser()
            if not expanded.is_symlink():
                resolved_cache_dir = expanded.resolve()
                if (
                    resolved_cache_dir != self._watch_dir
                    and not resolved_cache_dir.is_relative_to(self._watch_dir)
                    and not self._watch_dir.is_relative_to(resolved_cache_dir)
                ):
                    spill_parent = resolved_cache_dir

        budget = min(self._sync_ram_budget_bytes, self._max_sync_ram_bytes)
        blob_store = _BoundedBlobStore(
            max_ram_bytes=budget,
            max_blob_bytes=self._max_download_bytes,
            spill_parent=spill_parent,
        )

        # Pass 1: O(1) os.lstat + local snapshot metadata/logical_spec_digest skip (0 full reads).
        def _pass1_stat_filter() -> tuple[
            list[tuple[str, Path, SnapshotFileSpec]],
            list[str],
            dict[str, str],
            dict[str, int],
            int,
        ]:
            changed: list[tuple[str, Path, SnapshotFileSpec]] = []
            failed_p1: list[str] = []
            unchanged_h: dict[str, str] = {}
            unchanged_s: dict[str, int] = {}
            skipped_p1 = 0
            empty_sha256 = hashlib.sha256(b"").hexdigest()

            for normalized_rel, target, spec in validated_specs:
                if has_symlink_component(self._watch_dir, normalized_rel):
                    self._log.error(
                        "[Sync] Rejected symlinked path %r during snapshot sync.",
                        normalized_rel,
                    )
                    failed_p1.append(normalized_rel)
                    continue
                try:
                    st = os.lstat(target)
                except FileNotFoundError:
                    changed.append((normalized_rel, target, spec))
                    continue
                except OSError:
                    changed.append((normalized_rel, target, spec))
                    continue

                if stat.S_ISLNK(st.st_mode):
                    self._log.error(
                        "[Sync] Rejected symlink target %r during snapshot sync.",
                        normalized_rel,
                    )
                    failed_p1.append(normalized_rel)
                    continue

                if not stat.S_ISREG(st.st_mode):
                    changed.append((normalized_rel, target, spec))
                    continue

                spec_digest = compute_logical_spec_digest(spec)
                if spec.mode == "anvil_empty" and st.st_size == 0:
                    unchanged_h[normalized_rel] = empty_sha256
                    unchanged_s[normalized_rel] = 0
                    self._stat_cache.set(normalized_rel, st.st_mtime_ns, 0, empty_sha256)
                    self._snapshot_meta_cache[normalized_rel] = _SnapshotFileMeta(
                        mtime_ns=st.st_mtime_ns,
                        size_bytes=0,
                        blake3_hex=EMPTY_BLAKE3,
                        header_blake3=EMPTY_BLAKE3,
                        logical_spec_digest=spec_digest,
                    )
                    skipped_p1 += 1
                    continue

                meta = self._snapshot_meta_cache.get(normalized_rel)
                if (
                    meta is not None
                    and meta.mtime_ns == st.st_mtime_ns
                    and meta.size_bytes == st.st_size
                    and meta.logical_spec_digest == spec_digest
                ):
                    cached_sha = self._stat_cache.get(normalized_rel, st.st_mtime_ns, st.st_size)
                    if cached_sha is None:
                        cached_sha = self._known_server_hashes.get(normalized_rel)
                    if cached_sha is not None:
                        unchanged_h[normalized_rel] = cached_sha
                        unchanged_s[normalized_rel] = st.st_size
                    skipped_p1 += 1
                    continue

                changed.append((normalized_rel, target, spec))

            return changed, failed_p1, unchanged_h, unchanged_s, skipped_p1

        (
            changed_specs,
            failed_p1,
            unchanged_hashes,
            unchanged_sizes,
            skipped_p1,
        ) = await anyio.to_thread.run_sync(_pass1_stat_filter)

        report.skipped += skipped_p1
        report.failed.extend(failed_p1)
        report.manifest_hashes.update(unchanged_hashes)
        self._known_server_hashes.update(unchanged_hashes)
        self._known_server_sizes.update(unchanged_sizes)

        # Pass 2: Bounded-RAM per-wave inspection, presigned/PHB1 fetch, atomic assembly & write.
        def _inspect_single_file(
            normalized_rel: str,
            target: Path,
            spec: SnapshotFileSpec,
        ) -> tuple[
            str,
            dict[str, bytes],
            dict[str, int],
            set[str],
            tuple[os.stat_result, str, _SnapshotFileMeta] | None,
        ]:
            """Inspect one changed file; return status ('unchanged'|'materialize'|'failed')."""
            try:
                local_data = _read_regular_bytes_nofollow(
                    self._watch_dir,
                    normalized_rel,
                    max_bytes=self._max_download_bytes,
                )
            except PayloadTooLargeError as exc:
                self._log.warning(
                    "[Sync] Local file %r exceeds max_download_bytes=%d; "
                    "skipping local reuse and replacing from snapshot: %s",
                    normalized_rel,
                    self._max_download_bytes,
                    exc,
                )
                local_data = None
            except PathTraversalError as exc:
                self._log.error("[Sync] Rejected symlinked path %r: %s", normalized_rel, exc)
                return ("failed", {}, {}, set(), None)

            spec_digest = compute_logical_spec_digest(spec)
            local_stat: os.stat_result | None = None
            if local_data is not None:
                with contextlib.suppress(OSError):
                    local_stat = os.lstat(target)

            if spec.mode == "anvil_empty":
                if local_data is not None and len(local_data) == 0 and local_stat is not None:
                    sha_hex = hashlib.sha256(b"").hexdigest()
                    meta = _SnapshotFileMeta(
                        mtime_ns=local_stat.st_mtime_ns,
                        size_bytes=0,
                        blake3_hex=EMPTY_BLAKE3,
                        header_blake3=EMPTY_BLAKE3,
                        logical_spec_digest=spec_digest,
                    )
                    return ("unchanged", {}, {}, set(), (local_stat, sha_hex, meta))
                return ("materialize", {}, {}, set(), None)

            if spec.mode == "whole":
                target_hash = spec.blob_hash or spec.blake3_hex
                if local_data is not None and len(local_data) == spec.size_bytes:
                    local_b3 = blake3_bytes(local_data) if local_data else EMPTY_BLAKE3
                    if verify_blake3(local_b3, target_hash) and local_stat is not None:
                        sha_hex = hashlib.sha256(local_data).hexdigest()
                        meta = _SnapshotFileMeta(
                            mtime_ns=local_stat.st_mtime_ns,
                            size_bytes=local_stat.st_size,
                            blake3_hex=local_b3,
                            header_blake3=None,
                            logical_spec_digest=spec_digest,
                        )
                        return ("unchanged", {}, {}, set(), (local_stat, sha_hex, meta))
                file_local: dict[str, bytes] = {}
                file_needed: dict[str, int] = {}
                if spec.size_bytes > 0 and target_hash != EMPTY_BLAKE3:
                    cached_blob = self._load_optional_cache_blob(
                        resolved_cache_dir,
                        target_hash,
                        max_bytes=self._max_download_bytes,
                    )
                    if cached_blob is not None:
                        file_local[target_hash] = cached_blob
                    else:
                        file_needed[target_hash] = spec.size_bytes
                return ("materialize", file_local, file_needed, set(), None)

            if spec.mode == "anvil_mca":
                raw_refs: set[str] = set()
                canonical_refs: set[str] = set()
                for c in spec.chunks:
                    if c.blob_hash == EMPTY_BLAKE3:
                        continue
                    if c.codec == BLOB_CODEC_CANONICAL_NBT:
                        if c.raw_size > 0:
                            canonical_refs.add(c.blob_hash)
                    elif c.payload_size > 0:
                        raw_refs.add(c.blob_hash)

                file_local = {}
                file_needed = {}
                file_zstd: set[str] = set()

                if local_data is not None and local_stat is not None:
                    local_b3 = blake3_bytes(local_data) if local_data else EMPTY_BLAKE3
                    header_b3 = (
                        blake3_bytes(local_data[:HEADER_BYTES])
                        if len(local_data) >= HEADER_BYTES
                        else None
                    )
                    if (
                        not canonical_refs
                        and len(local_data) == spec.size_bytes
                        and verify_blake3(local_b3, spec.blake3_hex)
                    ):
                        sha_hex = hashlib.sha256(local_data).hexdigest()
                        meta = _SnapshotFileMeta(
                            mtime_ns=local_stat.st_mtime_ns,
                            size_bytes=local_stat.st_size,
                            blake3_hex=local_b3,
                            header_blake3=header_b3,
                            logical_spec_digest=spec_digest,
                        )
                        return ("unchanged", {}, {}, set(), (local_stat, sha_hex, meta))
                    try:
                        local_split = split_mca_chunks(
                            local_data,
                            max_bytes=self._max_download_bytes,
                        )
                    except AnvilFormatError:
                        local_split = None
                    if local_split is not None and not local_split.is_empty:
                        decoded_local_nbt: dict[int, tuple[bytes, str]] = {}
                        if canonical_refs:
                            for ls in local_split.occupied_slots:
                                if ls.compression_type == COMPRESSION_ZLIB and not ls.is_external:
                                    raw_comp = local_split.blobs.get(ls.blob_hash)
                                    if raw_comp is not None:
                                        try:
                                            nbt_bytes = decode_anvil_chunk_nbt(
                                                ls.compression_type,
                                                raw_comp,
                                                max_raw_bytes=MAX_RAW_NBT_BYTES,
                                            )
                                        except (NbtCodecError, ValueError):
                                            continue
                                        nbt_h = (
                                            blake3_bytes(nbt_bytes) if nbt_bytes else EMPTY_BLAKE3
                                        )
                                        decoded_local_nbt[ls.slot_idx] = (nbt_bytes, nbt_h)
                                        if nbt_h in canonical_refs and nbt_h not in file_local:
                                            file_local[nbt_h] = nbt_bytes

                        sorted_expected = sorted(spec.chunks, key=lambda c: c.slot_idx)
                        if len(local_split.occupied_slots) == len(sorted_expected):
                            logical_match = True
                            for ls, es in zip(
                                local_split.occupied_slots, sorted_expected, strict=True
                            ):
                                if ls.slot_idx != es.slot_idx or ls.timestamp != es.timestamp_sec:
                                    logical_match = False
                                    break
                                if es.codec == BLOB_CODEC_CANONICAL_NBT:
                                    dec = decoded_local_nbt.get(ls.slot_idx)
                                    if (
                                        dec is None
                                        or len(dec[0]) != es.raw_size
                                        or not verify_blake3(dec[1], es.blob_hash)
                                    ):
                                        logical_match = False
                                        break
                                else:
                                    if (
                                        ls.compression_type != es.compression_type
                                        or ls.payload_size != es.payload_size
                                        or ls.blob_hash != es.blob_hash
                                    ):
                                        logical_match = False
                                        break
                            if logical_match:
                                sha_hex = hashlib.sha256(local_data).hexdigest()
                                meta = _SnapshotFileMeta(
                                    mtime_ns=local_stat.st_mtime_ns,
                                    size_bytes=local_stat.st_size,
                                    blake3_hex=local_b3,
                                    header_blake3=header_b3,
                                    logical_spec_digest=spec_digest,
                                )
                                return ("unchanged", {}, {}, set(), (local_stat, sha_hex, meta))

                        for b_hash, b_bytes in local_split.blobs.items():
                            if b_hash in raw_refs and b_hash not in file_local:
                                file_local[b_hash] = b_bytes

                for chunk in spec.chunks:
                    if chunk.blob_hash == EMPTY_BLAKE3:
                        continue
                    is_canon = chunk.codec == BLOB_CODEC_CANONICAL_NBT
                    needed_sz = chunk.raw_size if is_canon else chunk.payload_size
                    if needed_sz <= 0:
                        continue
                    if chunk.blob_hash not in file_local:
                        cached_blob = self._load_optional_cache_blob(
                            resolved_cache_dir,
                            chunk.blob_hash,
                            max_bytes=self._max_download_bytes,
                        )
                        if cached_blob is not None:
                            file_local[chunk.blob_hash] = cached_blob
                        else:
                            file_needed[chunk.blob_hash] = max(
                                file_needed.get(chunk.blob_hash, 0), needed_sz
                            )
                            if is_canon or should_zstd_compress_chunk(chunk.compression_type):
                                file_zstd.add(chunk.blob_hash)
                return ("materialize", file_local, file_needed, file_zstd, None)

            if spec.mode in ("fixed_4k", "fixed_64k"):
                block_size = (
                    FIXED_64K_BLOCK_BYTES if spec.mode == "fixed_64k" else FIXED_BLOCK_BYTES
                )
                file_refs = {
                    c.blob_hash
                    for c in spec.chunks
                    if c.payload_size > 0 and c.blob_hash != EMPTY_BLAKE3
                }
                file_local = {}
                file_needed = {}
                if local_data is not None and local_stat is not None:
                    local_b3 = blake3_bytes(local_data) if local_data else EMPTY_BLAKE3
                    if len(local_data) == spec.size_bytes and verify_blake3(
                        local_b3, spec.blake3_hex
                    ):
                        sha_hex = hashlib.sha256(local_data).hexdigest()
                        meta = _SnapshotFileMeta(
                            mtime_ns=local_stat.st_mtime_ns,
                            size_bytes=local_stat.st_size,
                            blake3_hex=local_b3,
                            header_blake3=None,
                            logical_spec_digest=spec_digest,
                        )
                        return ("unchanged", {}, {}, set(), (local_stat, sha_hex, meta))
                    try:
                        local_fb = split_fixed_blocks(
                            local_data,
                            block_size=block_size,
                            max_bytes=self._max_download_bytes,
                        )
                    except AnvilFormatError:
                        local_fb = None
                    if local_fb is not None:
                        for b_hash, b_bytes in local_fb.blobs.items():
                            if b_hash in file_refs and b_hash not in file_local:
                                file_local[b_hash] = b_bytes

                for chunk in spec.chunks:
                    if chunk.payload_size == 0 or chunk.blob_hash == EMPTY_BLAKE3:
                        continue
                    if chunk.blob_hash not in file_local:
                        cached_blob = self._load_optional_cache_blob(
                            resolved_cache_dir,
                            chunk.blob_hash,
                            max_bytes=self._max_download_bytes,
                        )
                        if cached_blob is not None:
                            file_local[chunk.blob_hash] = cached_blob
                        else:
                            file_needed[chunk.blob_hash] = max(
                                file_needed.get(chunk.blob_hash, 0), chunk.payload_size
                            )
                return ("materialize", file_local, file_needed, set(), None)

            return ("failed", {}, {}, set(), None)

        def _assemble_and_write_item(
            normalized_rel: str,
            target: Path,
            spec: SnapshotFileSpec,
            store: _BoundedBlobStore,
        ) -> tuple[os.stat_result, str, str, str | None]:
            def _get_blob(digest: str) -> bytes:
                return store.get(digest)

            header_b3: str | None = None
            if spec.mode == "anvil_empty":
                payload = b""
                actual_b3 = EMPTY_BLAKE3
                header_b3 = EMPTY_BLAKE3
            elif spec.mode == "whole":
                target_hash = spec.blob_hash or spec.blake3_hex
                if spec.size_bytes == 0 or target_hash == EMPTY_BLAKE3:
                    payload = b""
                else:
                    payload = _get_blob(target_hash)
                if len(payload) != spec.size_bytes:
                    raise IntegrityError(
                        f"Snapshot whole file '{normalized_rel}' size mismatch "
                        f"(expected {spec.size_bytes}, got {len(payload)})."
                    )
                actual_b3 = blake3_bytes(payload) if payload else EMPTY_BLAKE3
                if not verify_blake3(actual_b3, target_hash):
                    raise IntegrityError(
                        f"Snapshot whole file '{normalized_rel}' BLAKE3 mismatch."
                    )
            elif spec.mode == "anvil_mca":
                sparse_slots: list[ChunkSlot] = []
                encoded_chunks: dict[str, bytes] = {}
                for c in spec.chunks:
                    if c.codec == BLOB_CODEC_CANONICAL_NBT:
                        if c.raw_size <= 0 or c.raw_size > MAX_RAW_NBT_BYTES:
                            raise IntegrityError(
                                f"Snapshot codec=1 chunk slot {c.slot_idx} in '{normalized_rel}' "
                                f"has invalid raw_size={c.raw_size}."
                            )
                        raw_nbt = _get_blob(c.blob_hash)
                        if len(raw_nbt) != c.raw_size:
                            raise IntegrityError(
                                f"Snapshot codec=1 chunk slot {c.slot_idx} in '{normalized_rel}' "
                                f"size mismatch (expected {c.raw_size}, got {len(raw_nbt)})."
                            )
                        actual_nbt_b3 = blake3_bytes(raw_nbt) if raw_nbt else EMPTY_BLAKE3
                        if not verify_blake3(actual_nbt_b3, c.blob_hash):
                            raise IntegrityError(
                                f"Snapshot codec=1 chunk slot {c.slot_idx} in '{normalized_rel}' "
                                "BLAKE3 mismatch."
                            )
                        try:
                            zlib_payload = encode_anvil_chunk_zlib(raw_nbt)
                            if len(zlib_payload) > MAX_INLINE_PAYLOAD_BYTES:
                                zlib_payload = zlib.compress(raw_nbt, level=9)
                        except (NbtCodecError, ValueError) as exc:
                            raise IntegrityError(
                                f"Failed re-encoding codec=1 chunk slot {c.slot_idx} in "
                                f"'{normalized_rel}': {exc}"
                            ) from exc
                        if len(zlib_payload) > MAX_INLINE_PAYLOAD_BYTES:
                            raise IntegrityError(
                                f"Re-encoded codec=1 chunk slot {c.slot_idx} in '{normalized_rel}' "
                                f"exceeds inline Anvil payload cap ({len(zlib_payload)} B)."
                            )
                        zlib_b3 = blake3_bytes(zlib_payload)
                        encoded_chunks[zlib_b3] = zlib_payload
                        sparse_slots.append(
                            ChunkSlot(
                                slot_idx=c.slot_idx,
                                compression_type=COMPRESSION_ZLIB,
                                timestamp=c.timestamp_sec,
                                blob_hash=zlib_b3,
                                payload_size=len(zlib_payload),
                            )
                        )
                    else:
                        sparse_slots.append(
                            ChunkSlot(
                                slot_idx=c.slot_idx,
                                compression_type=c.compression_type,
                                timestamp=c.timestamp_sec,
                                blob_hash=c.blob_hash,
                                payload_size=c.payload_size,
                            )
                        )

                def _mca_lookup(digest: str) -> bytes:
                    if digest in encoded_chunks:
                        return encoded_chunks[digest]
                    return _get_blob(digest)

                slots = slots_from_sparse(sparse_slots)
                payload = assemble_mca(
                    slots,
                    _mca_lookup,
                    is_empty=False,
                    max_bytes=self._max_download_bytes,
                )
                actual_b3 = blake3_bytes(payload) if payload else EMPTY_BLAKE3
                if len(payload) >= HEADER_BYTES:
                    header_b3 = blake3_bytes(payload[:HEADER_BYTES])
            elif spec.mode in ("fixed_4k", "fixed_64k"):
                sorted_chunks = sorted(spec.chunks, key=lambda c: c.slot_idx)
                for expected_idx, chunk in enumerate(sorted_chunks):
                    if chunk.slot_idx != expected_idx:
                        raise AnvilFormatError(
                            f"Non-contiguous {spec.mode} slot index for '{normalized_rel}': "
                            f"expected {expected_idx}, got {chunk.slot_idx}."
                        )
                block_hashes = [c.blob_hash for c in sorted_chunks]
                payload = assemble_fixed_blocks(
                    block_hashes,
                    _get_blob,
                    expected_size=spec.size_bytes,
                    max_bytes=self._max_download_bytes,
                )
                actual_b3 = blake3_bytes(payload) if payload else EMPTY_BLAKE3
                if not verify_blake3(actual_b3, spec.blake3_hex):
                    raise IntegrityError(
                        f"Snapshot {spec.mode} file '{normalized_rel}' BLAKE3 mismatch."
                    )
            else:
                raise IntegrityError(
                    f"Unsupported snapshot mode {spec.mode!r} for '{normalized_rel}'."
                )

            st, sha_hex = _atomic_write_target_bytes(
                self._watch_dir,
                normalized_rel,
                target,
                payload,
                allow_world_cloudflared=self._allow_world_cloudflared,
            )
            return st, sha_hex, actual_b3, header_b3

        wave_items: list[tuple[str, Path, SnapshotFileSpec]] = []
        wave_local_blobs: dict[str, bytes] = {}
        wave_needed_blobs: dict[str, int] = {}
        wave_zstd_wanted: set[str] = set()
        wave_needed_bytes = 0
        wave_ram_bytes = 0
        wave_assembled_bytes = 0
        progress_started = False

        def _stage_wave_into_blob_store(
            local_map: dict[str, bytes],
            fetched_map: dict[str, bytes],
        ) -> None:
            for h, payload in local_map.items():
                blob_store.put(h, payload)
            local_map.clear()
            for h, payload in fetched_map.items():
                blob_store.put(h, payload)
            fetched_map.clear()

        async def _flush_wave() -> None:
            nonlocal wave_needed_bytes, wave_ram_bytes, wave_assembled_bytes, progress_started
            if not wave_items:
                return
            ordered_needed = sorted(wave_needed_blobs.keys() - wave_local_blobs.keys())
            fetched_blobs: dict[str, bytes] = {}
            try:
                if ordered_needed:
                    if not progress_started:
                        est_total = sum(
                            self._estimate_spec_blob_bytes(sp) for _, _, sp in changed_specs
                        )
                        self._progress.on_phase(phase_name, est_total)
                        progress_started = True
                    fetched_blobs = await self._fetch_wave_blobs(
                        coordinator,
                        ordered_needed,
                        wave_needed_blobs,
                        wave_zstd_wanted,
                        token=token,
                        report=report,
                    )

                await anyio.to_thread.run_sync(
                    _stage_wave_into_blob_store,
                    wave_local_blobs,
                    fetched_blobs,
                )

                for norm_rel, tgt, sp in wave_items:
                    self._in_flight.add(norm_rel)
                    try:
                        st, sha_hex, actual_b3, hdr_b3 = await anyio.to_thread.run_sync(
                            _assemble_and_write_item,
                            norm_rel,
                            tgt,
                            sp,
                            blob_store,
                        )
                    except (
                        AnvilFormatError,
                        IntegrityError,
                        PayloadTooLargeError,
                        PathTraversalError,
                        OSError,
                    ) as exc:
                        self._log.error(
                            "[Sync] Failed assembling snapshot file %s: %s",
                            norm_rel,
                            exc,
                        )
                        report.failed.append(norm_rel)
                    else:
                        self._stat_cache.set(norm_rel, st.st_mtime_ns, st.st_size, sha_hex)
                        self._known_server_hashes[norm_rel] = sha_hex
                        self._known_server_sizes[norm_rel] = st.st_size
                        self._snapshot_meta_cache[norm_rel] = _SnapshotFileMeta(
                            mtime_ns=st.st_mtime_ns,
                            size_bytes=st.st_size,
                            blake3_hex=actual_b3,
                            header_blake3=hdr_b3,
                            logical_spec_digest=compute_logical_spec_digest(sp),
                        )
                        report.manifest_hashes[norm_rel] = sha_hex
                        report.downloaded += 1
                    finally:
                        self._in_flight.discard(norm_rel)
            finally:
                fetched_blobs.clear()
                wave_local_blobs.clear()
                wave_needed_blobs.clear()
                wave_zstd_wanted.clear()
                wave_items.clear()
                wave_needed_bytes = 0
                wave_ram_bytes = 0
                wave_assembled_bytes = 0
                with anyio.CancelScope(shield=True):
                    await anyio.to_thread.run_sync(blob_store.cleanup)

        try:
            for normalized_rel, target, spec in changed_specs:
                sum_chunk_bytes = sum(
                    max(
                        c.raw_size if c.codec == BLOB_CODEC_CANONICAL_NBT else 0,
                        c.payload_size,
                    )
                    for c in spec.chunks
                )
                est_file_ram = max(
                    spec.size_bytes,
                    self._estimate_spec_blob_bytes(spec),
                    sum_chunk_bytes,
                )
                if spec.mode in ("fixed_4k", "fixed_64k") and est_file_ram > budget:
                    await _flush_wave()
                    if not progress_started:
                        est_total = sum(
                            self._estimate_spec_blob_bytes(sp) for _, _, sp in changed_specs
                        )
                        self._progress.on_phase(phase_name, est_total)
                        progress_started = True
                    report.total_candidates += 1
                    try:
                        await self._sync_large_fixed_file(
                            coordinator,
                            normalized_rel,
                            target,
                            spec,
                            resolved_cache_dir=resolved_cache_dir,
                            token=token,
                            report=report,
                        )
                    except (
                        AnvilFormatError,
                        IntegrityError,
                        PayloadTooLargeError,
                        PathTraversalError,
                        OSError,
                    ) as exc:
                        self._log.error(
                            "[Sync] Failed streaming large snapshot file %s: %s",
                            normalized_rel,
                            exc,
                        )
                        report.failed.append(normalized_rel)
                    continue

                if spec.mode == "anvil_mca" and est_file_ram > budget:
                    await _flush_wave()
                    if not progress_started:
                        est_total = sum(
                            self._estimate_spec_blob_bytes(sp) for _, _, sp in changed_specs
                        )
                        self._progress.on_phase(phase_name, est_total)
                        progress_started = True
                    report.total_candidates += 1
                    try:
                        await self._sync_large_mca_file(
                            coordinator,
                            normalized_rel,
                            target,
                            spec,
                            resolved_cache_dir=resolved_cache_dir,
                            token=token,
                            report=report,
                        )
                    except (
                        AnvilFormatError,
                        IntegrityError,
                        PayloadTooLargeError,
                        PathTraversalError,
                        OSError,
                    ) as exc:
                        self._log.error(
                            "[Sync] Failed streaming large snapshot .mca file %s: %s",
                            normalized_rel,
                            exc,
                        )
                        report.failed.append(normalized_rel)
                    continue

                (
                    status,
                    file_local,
                    file_needed,
                    file_zstd,
                    unchanged_info,
                ) = await anyio.to_thread.run_sync(
                    _inspect_single_file,
                    normalized_rel,
                    target,
                    spec,
                )
                if status == "failed":
                    report.failed.append(normalized_rel)
                    continue
                if status == "unchanged" and unchanged_info is not None:
                    st_u, sha_u, meta_u = unchanged_info
                    self._stat_cache.set(normalized_rel, st_u.st_mtime_ns, st_u.st_size, sha_u)
                    self._known_server_hashes[normalized_rel] = sha_u
                    self._known_server_sizes[normalized_rel] = st_u.st_size
                    self._snapshot_meta_cache[normalized_rel] = meta_u
                    report.manifest_hashes[normalized_rel] = sha_u
                    report.skipped += 1
                    continue

                report.total_candidates += 1
                # Compute incremental wave RAM and fetch footprint before admitting this file.
                new_needed = {
                    h: sz
                    for h, sz in file_needed.items()
                    if h not in wave_local_blobs and h not in wave_needed_blobs
                }
                new_local_bytes = sum(
                    len(b) for h, b in file_local.items() if h not in wave_local_blobs
                )
                new_needed_bytes = sum(new_needed.values())
                file_assembled_est = max(0, spec.size_bytes)
                if wave_items and (
                    wave_needed_bytes + new_needed_bytes > budget
                    or wave_ram_bytes + new_local_bytes + new_needed_bytes > budget
                    or wave_assembled_bytes + file_assembled_est > budget
                ):
                    await _flush_wave()
                    new_needed = dict(file_needed)
                    new_local_bytes = sum(len(b) for b in file_local.values())
                    new_needed_bytes = sum(new_needed.values())

                for h, b in file_local.items():
                    if h not in wave_local_blobs:
                        wave_local_blobs[h] = b
                        wave_ram_bytes += len(b)
                    if h in wave_needed_blobs:
                        removed_sz = wave_needed_blobs.pop(h)
                        wave_needed_bytes = max(0, wave_needed_bytes - removed_sz)
                        wave_ram_bytes = max(0, wave_ram_bytes - removed_sz)
                for h, sz in new_needed.items():
                    if h not in wave_local_blobs and h not in wave_needed_blobs:
                        wave_needed_blobs[h] = sz
                        wave_needed_bytes += sz
                        wave_ram_bytes += sz
                wave_assembled_bytes += file_assembled_est
                wave_zstd_wanted.update(file_zstd)
                wave_items.append((normalized_rel, target, spec))

            await _flush_wave()
        finally:
            if progress_started:
                self._progress.on_complete(phase_name)
            try:
                with anyio.CancelScope(shield=True):
                    await anyio.to_thread.run_sync(blob_store.cleanup)
            finally:
                blob_store.cleanup()

        if mirror:
            removed = await anyio.to_thread.run_sync(
                lambda: _prune_stale_local_files(
                    self._watch_dir,
                    valid_snapshot_paths,
                    policy,
                    delete_user_safe=delete_user_safe,
                    preserve_protected=True,
                )
            )
            for rel_path in removed:
                self._stat_cache.invalidate(rel_path)
                self._snapshot_meta_cache.pop(rel_path, None)
                self._known_server_hashes.pop(rel_path, None)
                self._known_server_sizes.pop(rel_path, None)
                self._log.info("[Prune] Removed stale snapshot file: %s", rel_path)
            report.deleted = len(removed)

        for stale_key in list(self._snapshot_meta_cache.keys()):
            if stale_key not in valid_snapshot_paths:
                self._snapshot_meta_cache.pop(stale_key, None)

        keep_stat_paths = valid_snapshot_paths | {
            p
            for p in self._known_server_hashes
            if policy.is_restricted(p) or policy.is_readonly(p)
        }
        self._stat_cache.prune(keep_stat_paths)
        report.success = len(report.failed) == 0
        if report.success:
            self._last_snapshot_rev = snapshot_detail.summary.rev
            self._last_snapshot_detail = snapshot_detail
            if pending_etag:
                self._last_snapshot_etag = pending_etag
        return report

    async def _resolve_expected_hash(self, normalized_rel: str) -> str | None:
        if not self._policy.should_include_in_manifest(normalized_rel):
            return None
        cached = self._known_server_hashes.get(normalized_rel)
        if cached is not None:
            return cached if is_valid_sha256(cached) else None
        manifest = await self._coordinator.get_world_manifest()
        self._check_manifest_entry_count(manifest.files)
        refreshed_hashes: dict[str, str] = {}
        refreshed_sizes: dict[str, int] = {}
        conflicts: set[str] = set()
        for entry in manifest.files:
            try:
                key = normalize_rel_path(entry.path)
            except PathTraversalError:
                continue
            if not self._policy.should_include_in_manifest(key):
                continue
            if not is_valid_sha256(entry.hash):
                conflicts.add(key)
                refreshed_hashes.pop(key, None)
                refreshed_sizes.pop(key, None)
                continue
            digest_lower = entry.hash.lower()
            prev = refreshed_hashes.get(key)
            if key in conflicts or (
                prev is not None
                and (prev != digest_lower or refreshed_sizes.get(key) != entry.size)
            ):
                conflicts.add(key)
                refreshed_hashes.pop(key, None)
                refreshed_sizes.pop(key, None)
                continue
            refreshed_hashes[key] = digest_lower
            refreshed_sizes[key] = entry.size
        self._known_server_hashes = refreshed_hashes
        self._known_server_sizes = refreshed_sizes
        return refreshed_hashes.get(normalized_rel)

    async def revert_file(
        self,
        relative_path: str,
        *,
        expected_hash: str | None = None,
    ) -> bool:
        """Stream the authoritative copy of a restricted/read-only file back to disk.

        Never buffers the full file in RAM, refuses excluded/host-credential paths and
        symlinks, uses a unique sibling temporary file, enforces byte caps mid-stream,
        and verifies SHA-256 before replacing the local file.
        """
        try:
            normalized_rel = normalize_rel_path(relative_path)
            target = resolve_within(self._watch_dir, normalized_rel, reject_symlinks=True)
        except PathTraversalError as exc:
            self._log.warning("[Sync] Refusing to revert unsafe path %r: %s", relative_path, exc)
            return False

        if self._is_excluded_path(normalized_rel):
            self._log.warning(
                "[Sync] Refusing to revert excluded/credential path: %s",
                normalized_rel,
            )
            return False

        added = normalized_rel not in self._in_flight
        self._in_flight.add(normalized_rel)
        try:
            digest = expected_hash or await self._resolve_expected_hash(normalized_rel)
            if digest is None:
                self._log.warning(
                    "[Sync] Cannot verify revert for %s: file absent from server manifest.",
                    normalized_rel,
                )
                return False
            if not is_valid_sha256(digest):
                self._log.warning(
                    "[Sync] Cannot verify revert for %s: invalid expected SHA-256 hash.",
                    normalized_rel,
                )
                return False

            cached_hash = self._known_server_hashes.get(normalized_rel)
            matches_cached = cached_hash is not None and verify_sha256(digest, cached_hash)
            expected_size = (
                self._known_server_sizes.get(normalized_rel)
                if expected_hash is None or matches_cached
                else None
            )

            await self._download_to_target(
                normalized_rel,
                target,
                digest,
                expected_size=expected_size,
                report_progress=False,
            )
            self._suppress_watcher_briefly(normalized_rel)
            self._log.info("[Sync] Reverted protected file: %s", normalized_rel)
            return True
        except UnauthorizedError:
            raise
        except (CoordinatorError, PathTraversalError, OSError) as exc:
            self._log.warning("[Sync] Failed to revert %s: %s", normalized_rel, exc)
            return False
        finally:
            if added:
                self._in_flight.discard(normalized_rel)

    async def _call_upload_world_file(
        self,
        normalized_rel: str,
        target: Path,
        file_hash: str,
        token: str,
        epoch: int | None,
        *,
        file_obj: BinaryIO | None = None,
        content_length: int | None = None,
    ) -> Any:
        upload_fn: Any = self._coordinator.upload_world_file
        kwargs: dict[str, Any] = {}
        if epoch is not None and self._upload_accepts_epoch:
            kwargs["expected_epoch"] = epoch
        if file_obj is not None and self._upload_accepts_file_obj:
            kwargs["file_obj"] = file_obj
            if content_length is not None and self._upload_accepts_content_length:
                kwargs["content_length"] = content_length
        return await upload_fn(
            normalized_rel,
            target,
            file_hash,
            token,
            **kwargs,
        )

    async def upload_file(
        self,
        relative_path: str,
        token: str,
        *,
        known_hash: str | None = None,
        revert_on_policy_violation: bool = False,
        expected_epoch: int | None = None,
    ) -> bool:
        """Upload a single local World file with bounded retries and fresh per-attempt hashing.

        Re-computes SHA-256 **inside** the retry loop from the exact open file descriptor
        passed to the upload transport so mid-upload symlink swaps are impossible and HTTP 400
        integrity mismatches caused by concurrent Minecraft saves retry with an up-to-date digest.
        Retries transient HTTP ``429`` (honoring ``Retry-After``), HTTP ``408`` / network
        errors, HTTP ``5xx``, and transient file lock ``PermissionError`` (e.g. WinError 32).
        Marks concurrent or mid-upload mutations in ``_dirty_while_in_flight`` and
        re-schedules / re-uploads so updates are never silently dropped.
        Halts immediately on :class:`EpochStaleError` and raises :class:`UnauthorizedError`
        immediately on HTTP 401.
        """
        if self._epoch_halted:
            return False

        try:
            normalized_rel = normalize_rel_path(relative_path)
            target = resolve_within(self._watch_dir, normalized_rel, reject_symlinks=True)
        except PathTraversalError as exc:
            self._log.warning("[Upload] Rejected unsafe path %r: %s", relative_path, exc)
            return False

        if self._is_excluded_path(normalized_rel):
            self._log.debug("[Upload] Blocked excluded/credential path: %s", normalized_rel)
            return False

        allowed, reason = self._policy.can_upload(normalized_rel)
        if not allowed:
            self._log.debug("[Upload] Blocked by policy (%s): %s", normalized_rel, reason)
            if revert_on_policy_violation and _is_server_managed(self._policy, normalized_rel):
                await self.revert_file(normalized_rel)
            return False

        def _stat_regular_no_symlink() -> os.stat_result | None:
            if has_symlink_component(self._watch_dir, normalized_rel):
                return None
            safe_target = resolve_within(self._watch_dir, normalized_rel, reject_symlinks=True)
            if safe_target != target:
                return None
            try:
                st = os.lstat(target)
            except OSError:
                return None
            return st if stat.S_ISREG(st.st_mode) else None

        def _open_and_hash_single_fd() -> tuple[os.stat_result, str, int, BinaryIO] | None:
            if has_symlink_component(self._watch_dir, normalized_rel):
                raise PathTraversalError(f"Path contains a symlink component: {normalized_rel!r}")
            safe_target = resolve_within(self._watch_dir, normalized_rel, reject_symlinks=True)
            if safe_target != target:
                raise PathTraversalError(f"Path escaped watch_dir: {normalized_rel!r}")
            nonblock_flag = getattr(os, "O_NONBLOCK", 0)
            open_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | nonblock_flag
            try:
                fd = os.open(safe_target, open_flags)
            except FileNotFoundError:
                return None
            except OSError as exc:
                if getattr(exc, "errno", None) == errno.ELOOP:
                    raise PathTraversalError(
                        f"Path contains a symlink component: {normalized_rel!r}"
                    ) from exc
                raise
            transferred = False
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode):
                    return None
                if self._max_upload_bytes is not None and st.st_size > self._max_upload_bytes:
                    raise PayloadTooLargeError(
                        f"File '{normalized_rel}' ({st.st_size} B) exceeds "
                        f"max_upload_bytes={self._max_upload_bytes}."
                    )
                if nonblock_flag and hasattr(os, "set_blocking"):
                    os.set_blocking(fd, True)
                hasher = hashlib.sha256()
                total_read = 0
                while True:
                    chunk = os.read(fd, HASH_CHUNK_SIZE)
                    if not chunk:
                        break
                    total_read += len(chunk)
                    if (
                        self._max_upload_bytes is not None
                        and total_read > self._max_upload_bytes
                    ):
                        raise PayloadTooLargeError(
                            f"File '{normalized_rel}' exceeded "
                            f"max_upload_bytes={self._max_upload_bytes} while hashing."
                        )
                    hasher.update(chunk)
                os.lseek(fd, 0, os.SEEK_SET)
                handle = os.fdopen(fd, "rb")
                transferred = True
                return st, hasher.hexdigest(), total_read, handle
            finally:
                if not transferred:
                    with contextlib.suppress(OSError):
                        os.close(fd)

        async def _close_upload_handle(handle: BinaryIO | None) -> None:
            if handle is not None and not handle.closed:
                try:
                    with anyio.CancelScope(shield=True):
                        with contextlib.suppress(OSError):
                            await anyio.to_thread.run_sync(handle.close)
                finally:
                    if not handle.closed:
                        with contextlib.suppress(OSError):
                            handle.close()

        try:
            initial_stat = await anyio.to_thread.run_sync(_stat_regular_no_symlink)
        except PathTraversalError:
            return False
        if initial_stat is None:
            return False

        if normalized_rel in self._in_flight:
            self._dirty_while_in_flight.add(normalized_rel)
            self._deleted_while_in_flight.discard(normalized_rel)
            self._log.debug(
                "[Upload] Marked already in-flight file dirty for re-schedule: %s",
                normalized_rel,
            )
            return False

        self._in_flight.add(normalized_rel)
        fatal_stop = False
        uploaded_any = False
        effective_known_hash = known_hash
        dirty_pass = 0
        try:
            async with self._upload_semaphore:
                while True:
                    pass_uploaded = False
                    for attempt in range(self._upload_max_retries):
                        if self._epoch_halted:
                            return uploaded_any
                        upload_handle: BinaryIO | None = None
                        handle_to_close: BinaryIO | None = None
                        try:
                            try:
                                opened = await anyio.to_thread.run_sync(_open_and_hash_single_fd)
                            except PayloadTooLargeError as exc:
                                self._log.warning("[Upload] Skipping %s: %s", normalized_rel, exc)
                                return uploaded_any
                            except (FileNotFoundError, PathTraversalError) as exc:
                                self._log.debug(
                                    "[Upload] File unavailable (%s): %s",
                                    normalized_rel,
                                    exc,
                                )
                                return uploaded_any
                            except OSError as exc:
                                if _is_transient_permission_error(exc):
                                    self._log.debug(
                                        "[Upload] Locked file %s during hash (attempt %d/%d): %s",
                                        normalized_rel,
                                        attempt + 1,
                                        self._upload_max_retries,
                                        exc,
                                    )
                                    if attempt + 1 < self._upload_max_retries:
                                        delay = self._permission_retry_delay(attempt)
                                        if delay > 0:
                                            await asyncio.sleep(delay)
                                        continue
                                    return uploaded_any
                                self._log.debug(
                                    "[Upload] File unavailable (%s): %s",
                                    normalized_rel,
                                    exc,
                                )
                                return uploaded_any

                            if opened is None:
                                return uploaded_any
                            before_stat, file_hash, hashed_size, upload_handle = opened

                            if effective_known_hash is not None and verify_sha256(
                                file_hash, effective_known_hash
                            ):
                                self._stat_cache.set(
                                    normalized_rel,
                                    before_stat.st_mtime_ns,
                                    hashed_size,
                                    file_hash,
                                )
                                return uploaded_any

                            if not self._upload_accepts_file_obj:
                                handle_to_close = upload_handle
                                upload_handle = None
                                await _close_upload_handle(handle_to_close)

                            epoch = self._current_expected_epoch(expected_epoch)
                            try:
                                try:
                                    await self._call_upload_world_file(
                                        normalized_rel,
                                        target,
                                        file_hash,
                                        token,
                                        epoch,
                                        file_obj=upload_handle,
                                        content_length=hashed_size,
                                    )
                                finally:
                                    handle_to_close = upload_handle
                                    upload_handle = None
                                    await _close_upload_handle(handle_to_close)
                                after_stat = await anyio.to_thread.run_sync(
                                    _stat_regular_no_symlink
                                )
                                if (
                                    after_stat is not None
                                    and after_stat.st_ino == before_stat.st_ino
                                    and after_stat.st_mtime_ns == before_stat.st_mtime_ns
                                    and after_stat.st_size == hashed_size
                                ):
                                    self._stat_cache.set(
                                        normalized_rel,
                                        before_stat.st_mtime_ns,
                                        hashed_size,
                                        file_hash,
                                    )
                                elif after_stat is None:
                                    self._stat_cache.invalidate(normalized_rel)
                                    if self._active_watch_ctx is not None:
                                        self._deleted_while_in_flight.add(normalized_rel)
                                else:
                                    self._stat_cache.invalidate(normalized_rel)
                                    self._dirty_while_in_flight.add(normalized_rel)
                                self._known_server_hashes[normalized_rel] = file_hash
                                self._known_server_sizes[normalized_rel] = hashed_size
                                self._log.debug("[Upload] Uploaded %s", normalized_rel)
                                uploaded_any = True
                                pass_uploaded = True
                                break
                            except UnauthorizedError:
                                fatal_stop = True
                                raise
                            except EpochStaleError as exc:
                                fatal_stop = True
                                self._log.warning(
                                    "[Upload] Epoch stale uploading %s (server epoch=%d); halting.",
                                    normalized_rel,
                                    exc.current_epoch,
                                )
                                ctx = self._active_watch_ctx
                                self._handle_epoch_stale(
                                    exc,
                                    stop_event=ctx.stop_event if ctx is not None else None,
                                    on_epoch_stale=ctx.on_epoch_stale if ctx is not None else None,
                                )
                                raise
                            except ForbiddenError:
                                self._log.warning(
                                    "[Upload] Server rejected protected file: %s",
                                    normalized_rel,
                                )
                                if revert_on_policy_violation:
                                    await self.revert_file(normalized_rel)
                                return uploaded_any
                            except PayloadTooLargeError as exc:
                                self._log.error(
                                    "[Upload] File too large (%s): %s", normalized_rel, exc
                                )
                                return uploaded_any
                            except RateLimitedError as exc:
                                self._log.warning(
                                    "[Upload] Rate limited uploading %s (attempt %d/%d, "
                                    "retry_after=%s): %s",
                                    normalized_rel,
                                    attempt + 1,
                                    self._upload_max_retries,
                                    exc.retry_after,
                                    exc,
                                )
                                if attempt + 1 < self._upload_max_retries:
                                    delay = self._retry_after_delay(exc.retry_after, attempt)
                                    if delay > 0:
                                        await asyncio.sleep(delay)
                            except IntegrityError:
                                self._stat_cache.invalidate(normalized_rel)
                                self._log.warning(
                                    "[Upload] Integrity mismatch for %s (attempt %d/%d); "
                                    "re-hashing.",
                                    normalized_rel,
                                    attempt + 1,
                                    self._upload_max_retries,
                                )
                                if (
                                    attempt + 1 < self._upload_max_retries
                                    and self._retry_base_delay > 0
                                ):
                                    await asyncio.sleep(
                                        min(self._retry_base_delay * (attempt + 1), 5.0)
                                    )
                            except (ServerError, NetworkError) as exc:
                                self._log.warning(
                                    "[Upload] Transient error uploading %s (attempt %d/%d): %s",
                                    normalized_rel,
                                    attempt + 1,
                                    self._upload_max_retries,
                                    exc,
                                )
                                if (
                                    attempt + 1 < self._upload_max_retries
                                    and self._retry_base_delay > 0
                                ):
                                    delay = min(self._retry_base_delay * (2**attempt), 10.0)
                                    await asyncio.sleep(delay)
                            except FileNotFoundError as exc:
                                self._log.debug(
                                    "[Upload] Vanished file %s: %s", normalized_rel, exc
                                )
                                return uploaded_any
                            except OSError as exc:
                                if _is_transient_permission_error(exc):
                                    self._log.debug(
                                        "[Upload] Locked file %s during upload (attempt %d/%d): %s",
                                        normalized_rel,
                                        attempt + 1,
                                        self._upload_max_retries,
                                        exc,
                                    )
                                    if attempt + 1 < self._upload_max_retries:
                                        delay = self._permission_retry_delay(attempt)
                                        if delay > 0:
                                            await asyncio.sleep(delay)
                                        continue
                                self._log.debug(
                                    "[Upload] OS error reading %s: %s", normalized_rel, exc
                                )
                                return uploaded_any
                            except CoordinatorError as exc:
                                self._log.error(
                                    "[Upload] Unexpected error for %s: %s", normalized_rel, exc
                                )
                                return uploaded_any
                        finally:
                            handle_to_close = upload_handle
                            upload_handle = None
                            await _close_upload_handle(handle_to_close)

                    if not pass_uploaded:
                        self._log.error(
                            "[Upload] Exhausted %d retries for %s.",
                            self._upload_max_retries,
                            normalized_rel,
                        )
                        return uploaded_any

                    # When running under watch_and_sync, yield _in_flight and re-schedule via
                    # _pending_tasks in finally so concurrent paths aren't starved.
                    if self._active_watch_ctx is not None:
                        return uploaded_any

                    if (
                        normalized_rel in self._dirty_while_in_flight
                        and dirty_pass < _MAX_STANDALONE_DIRTY_PASSES
                    ):
                        self._dirty_while_in_flight.discard(normalized_rel)
                        effective_known_hash = self._known_server_hashes.get(normalized_rel)
                        dirty_pass += 1
                        continue
                    return uploaded_any
        except asyncio.CancelledError:
            fatal_stop = True
            raise
        finally:
            self._in_flight.discard(normalized_rel)
            if fatal_stop or self._epoch_halted:
                self._dirty_while_in_flight.discard(normalized_rel)
                self._deleted_while_in_flight.discard(normalized_rel)
            else:
                ctx = self._active_watch_ctx
                if (
                    ctx is not None
                    and not ctx.stop_event.is_set()
                    and not _is_revert_only(ctx.revert_only)
                ):
                    if normalized_rel in self._dirty_while_in_flight:
                        self._dirty_while_in_flight.discard(normalized_rel)
                        self._schedule_debounced_upload(
                            normalized_rel,
                            ctx.token,
                            ctx.stop_event,
                            ctx.on_session_lost,
                            on_epoch_stale=ctx.on_epoch_stale,
                            delay=0.0,
                        )
                    elif normalized_rel in self._deleted_while_in_flight:
                        self._deleted_while_in_flight.discard(normalized_rel)
                        self._schedule_debounced_delete(
                            normalized_rel,
                            ctx.token,
                            ctx.stop_event,
                            ctx.on_session_lost,
                            on_epoch_stale=ctx.on_epoch_stale,
                            delay=0.0,
                        )

    async def delete_file(
        self,
        relative_path: str,
        token: str,
        *,
        expected_epoch: int | None = None,
    ) -> bool:
        """Delete a removed local World file on the Coordinator when supported (v3).

        Gracefully returns ``False`` (no-op) when connected to a v2 Coordinator without
        ``delete_world_file`` or receiving HTTP ``404``/``405``/``501``. Skips deletion if
        the file reappeared locally (e.g. atomic rename save).
        """
        if self._epoch_halted or self._delete_unsupported:
            return False

        delete_fn: Any = getattr(self._coordinator, "delete_world_file", None)
        if not isinstance(self._coordinator, DeltaCoordinatorPort) and not callable(delete_fn):
            return False

        try:
            normalized_rel = normalize_rel_path(relative_path)
            target = resolve_within(self._watch_dir, normalized_rel, reject_symlinks=True)
        except PathTraversalError as exc:
            self._log.warning("[Delete] Rejected unsafe path %r: %s", relative_path, exc)
            return False

        if self._is_excluded_path(normalized_rel):
            return False
        allowed, _ = self._policy.can_upload(normalized_rel)
        if not allowed:
            return False

        # Re-check the file is still absent so atomic rename saves never delete live data.
        still_present = await anyio.to_thread.run_sync(
            lambda: target.exists() or target.is_symlink()
        )
        if still_present:
            return False

        if normalized_rel in self._in_flight:
            self._deleted_while_in_flight.add(normalized_rel)
            self._dirty_while_in_flight.discard(normalized_rel)
            return False

        accepts_epoch = _supports_kwarg(delete_fn, "expected_epoch")
        self._in_flight.add(normalized_rel)
        try:
            async with self._upload_semaphore:
                for attempt in range(self._upload_max_retries):
                    if self._epoch_halted:
                        return False
                    epoch = self._current_expected_epoch(expected_epoch)
                    try:
                        if epoch is not None and accepts_epoch:
                            await delete_fn(normalized_rel, token, expected_epoch=epoch)
                        else:
                            await delete_fn(normalized_rel, token)
                    except UnauthorizedError:
                        raise
                    except EpochStaleError as exc:
                        self._log.warning(
                            "[Delete] Epoch stale deleting %s (server epoch=%d); halting.",
                            normalized_rel,
                            exc.current_epoch,
                        )
                        ctx = self._active_watch_ctx
                        self._handle_epoch_stale(
                            exc,
                            stop_event=ctx.stop_event if ctx is not None else None,
                            on_epoch_stale=ctx.on_epoch_stale if ctx is not None else None,
                        )
                        raise
                    except NotFoundError:
                        self._stat_cache.invalidate(normalized_rel)
                        self._known_server_hashes.pop(normalized_rel, None)
                        self._known_server_sizes.pop(normalized_rel, None)
                        return False
                    except RateLimitedError as exc:
                        if attempt + 1 < self._upload_max_retries:
                            delay = self._retry_after_delay(exc.retry_after, attempt)
                            if delay > 0:
                                await asyncio.sleep(delay)
                            continue
                        return False
                    except (ServerError, NetworkError) as exc:
                        if exc.status_code == 501:
                            self._delete_unsupported = True
                            return False
                        if attempt + 1 < self._upload_max_retries:
                            if self._retry_base_delay > 0:
                                await asyncio.sleep(
                                    min(self._retry_base_delay * (2**attempt), 10.0)
                                )
                            continue
                        return False
                    except CoordinatorError as exc:
                        if exc.status_code in (404, 405, 501):
                            if exc.status_code in (405, 501):
                                self._delete_unsupported = True
                            return False
                        self._log.warning(
                            "[Delete] Failed deleting %s on Coordinator: %s",
                            normalized_rel,
                            exc,
                        )
                        return False

                    self._stat_cache.invalidate(normalized_rel)
                    self._known_server_hashes.pop(normalized_rel, None)
                    self._known_server_sizes.pop(normalized_rel, None)
                    self._log.debug("[Delete] Removed remote file: %s", normalized_rel)
                    return True
            return False
        finally:
            self._in_flight.discard(normalized_rel)
            ctx = self._active_watch_ctx
            if (
                not self._epoch_halted
                and ctx is not None
                and not ctx.stop_event.is_set()
                and not _is_revert_only(ctx.revert_only)
                and normalized_rel in self._dirty_while_in_flight
            ):
                self._dirty_while_in_flight.discard(normalized_rel)
                self._schedule_debounced_upload(
                    normalized_rel,
                    ctx.token,
                    ctx.stop_event,
                    ctx.on_session_lost,
                    on_epoch_stale=ctx.on_epoch_stale,
                    delay=0.0,
                )

    async def scan_and_upload(
        self,
        token: str,
        *,
        known_hashes: Mapping[str, str] | None = None,
        expected_epoch: int | None = None,
        phase_name: str = "Uploading",
    ) -> SyncReport:
        """Scan ``watch_dir`` and upload new or modified files concurrently.

        Used for both initial Host scan and final shutdown flush. Aborts safely without
        blindly uploading if the server manifest cannot be fetched.
        """
        report = SyncReport(success=True)
        server_hashes: dict[str, str]
        if known_hashes is not None:
            server_hashes = {}
            for raw_path, digest in known_hashes.items():
                try:
                    key = normalize_rel_path(raw_path)
                except PathTraversalError:
                    continue
                if not self._policy.should_include_in_manifest(key):
                    continue
                if not is_valid_sha256(digest):
                    continue
                server_hashes[key] = digest.lower()
        else:
            try:
                manifest = await self._coordinator.get_world_manifest()
                self._check_manifest_entry_count(manifest.files)
            except UnauthorizedError:
                raise
            except CoordinatorError as exc:
                self._log.error("[Sync] Cannot fetch manifest for scan_and_upload: %s", exc)
                report.success = False
                report.failed.append("<manifest>")
                return report
            server_hashes = {}
            server_sizes: dict[str, int] = {}
            conflicts: set[str] = set()
            for entry in manifest.files:
                try:
                    key = normalize_rel_path(entry.path)
                except PathTraversalError:
                    continue
                if not self._policy.should_include_in_manifest(key):
                    continue
                if not is_valid_sha256(entry.hash):
                    conflicts.add(key)
                    server_hashes.pop(key, None)
                    server_sizes.pop(key, None)
                    continue
                digest_lower = entry.hash.lower()
                prev = server_hashes.get(key)
                if key in conflicts or (
                    prev is not None
                    and (prev != digest_lower or server_sizes.get(key) != entry.size)
                ):
                    conflicts.add(key)
                    server_hashes.pop(key, None)
                    server_sizes.pop(key, None)
                    continue
                server_hashes[key] = digest_lower
                server_sizes[key] = entry.size
            self._known_server_hashes = dict(server_hashes)
            self._known_server_sizes = dict(server_sizes)

        report.manifest_hashes = dict(server_hashes)
        local_files = await anyio.to_thread.run_sync(_scan_safe_local_files, self._watch_dir)
        dirty_files: list[tuple[str, int, str | None]] = []

        for rel_path, resolved_file, size in local_files:
            allowed, _ = self._policy.can_upload(rel_path)
            if not allowed:
                report.skipped += 1
                continue

            expected_hash = server_hashes.get(rel_path)
            if expected_hash is not None:
                try:
                    local_hash = await self._stat_cache.async_get_or_hash(resolved_file, rel_path)
                except OSError:
                    report.skipped += 1
                    continue
                if verify_sha256(local_hash, expected_hash):
                    report.skipped += 1
                    continue

            dirty_files.append((rel_path, size, expected_hash))

        report.total_candidates = len(dirty_files)
        if not dirty_files:
            return report

        total_bytes = sum(size for _, size, _ in dirty_files)
        self._progress.on_phase(phase_name, total_bytes)

        async def _upload_worker(rel_path: str, size: int, expected_hash: str | None) -> bool:
            uploaded = await self.upload_file(
                rel_path,
                token,
                known_hash=expected_hash,
                expected_epoch=expected_epoch,
            )
            if uploaded:
                self._progress.on_advance(rel_path, size)
            return uploaded

        try:
            results = await asyncio.gather(
                *(_upload_worker(rel, size, expected) for rel, size, expected in dirty_files),
                return_exceptions=True,
            )
        finally:
            self._progress.on_complete(phase_name)

        for (rel_path, size, _), result in zip(dirty_files, results, strict=True):
            if isinstance(result, (UnauthorizedError, EpochStaleError)):
                raise result
            if isinstance(result, asyncio.CancelledError):
                raise result
            if isinstance(result, BaseException) or result is False:
                report.failed.append(rel_path)
            else:
                report.uploaded += 1
                report.bytes_transferred += size

        report.success = len(report.failed) == 0
        return report

    def _schedule_debounced_upload(
        self,
        normalized_rel: str,
        token: str,
        stop_event: asyncio.Event,
        on_session_lost: Callable[[], None] | None,
        *,
        on_epoch_stale: Callable[[EpochStaleError], None] | None = None,
        delay: float | None = None,
    ) -> None:
        if self._epoch_halted:
            return
        pending_del = self._delete_tasks.pop(normalized_rel, None)
        if pending_del is not None and not pending_del.done():
            pending_del.cancel()

        existing = self._pending_tasks.pop(normalized_rel, None)
        if existing is not None and not existing.done():
            existing.cancel()

        wait_seconds = self._upload_debounce_seconds if delay is None else max(0.0, delay)

        async def _delayed() -> None:
            try:
                if wait_seconds > 0:
                    await asyncio.sleep(wait_seconds)
                if self._epoch_halted or stop_event.is_set():
                    return
                known_hash = self._known_server_hashes.get(normalized_rel)
                await self.upload_file(
                    normalized_rel,
                    token,
                    known_hash=known_hash,
                    revert_on_policy_violation=True,
                )
            except UnauthorizedError:
                self._log.error("[Sync] Session unauthorized (401) during upload.")
                stop_event.set()
                if on_session_lost is not None:
                    on_session_lost()
            except EpochStaleError as exc:
                # _handle_epoch_stale handles active watcher contexts; cover direct calls too.
                if self._active_watch_ctx is None:
                    stop_event.set()
                    if on_epoch_stale is not None:
                        on_epoch_stale(exc)
                return
            except asyncio.CancelledError:
                raise
            finally:
                current = asyncio.current_task()
                if self._pending_tasks.get(normalized_rel) is current:
                    self._pending_tasks.pop(normalized_rel, None)

        self._pending_tasks[normalized_rel] = asyncio.create_task(
            _delayed(),
            name=f"peerhost-upload-{normalized_rel}",
        )

    def _schedule_debounced_delete(
        self,
        normalized_rel: str,
        token: str,
        stop_event: asyncio.Event,
        on_session_lost: Callable[[], None] | None,
        *,
        on_epoch_stale: Callable[[EpochStaleError], None] | None = None,
        delay: float | None = None,
    ) -> None:
        if self._epoch_halted or self._delete_unsupported:
            return
        delete_fn = getattr(self._coordinator, "delete_world_file", None)
        if not isinstance(self._coordinator, DeltaCoordinatorPort) and not callable(delete_fn):
            return

        pending_up = self._pending_tasks.pop(normalized_rel, None)
        if pending_up is not None and not pending_up.done():
            pending_up.cancel()

        existing = self._delete_tasks.pop(normalized_rel, None)
        if existing is not None and not existing.done():
            existing.cancel()

        wait_seconds = self._upload_debounce_seconds if delay is None else max(0.0, delay)

        async def _delayed_delete() -> None:
            try:
                if wait_seconds > 0:
                    await asyncio.sleep(wait_seconds)
                if self._epoch_halted or stop_event.is_set():
                    return
                await self.delete_file(normalized_rel, token)
            except UnauthorizedError:
                self._log.error("[Sync] Session unauthorized (401) during delete.")
                stop_event.set()
                if on_session_lost is not None:
                    on_session_lost()
            except EpochStaleError as exc:
                if self._active_watch_ctx is None:
                    stop_event.set()
                    if on_epoch_stale is not None:
                        on_epoch_stale(exc)
                return
            except asyncio.CancelledError:
                raise
            finally:
                current = asyncio.current_task()
                if self._delete_tasks.get(normalized_rel) is current:
                    self._delete_tasks.pop(normalized_rel, None)

        self._delete_tasks[normalized_rel] = asyncio.create_task(
            _delayed_delete(),
            name=f"peerhost-delete-{normalized_rel}",
        )

    def _schedule_revert(
        self,
        normalized_rel: str,
        stop_event: asyncio.Event,
        on_session_lost: Callable[[], None] | None,
    ) -> None:
        existing = self._revert_tasks.get(normalized_rel)
        if existing is not None and not existing.done():
            return

        async def _run_revert() -> None:
            try:
                await self.revert_file(normalized_rel)
            except UnauthorizedError:
                stop_event.set()
                if on_session_lost is not None:
                    on_session_lost()
            except asyncio.CancelledError:
                raise
            finally:
                current = asyncio.current_task()
                if self._revert_tasks.get(normalized_rel) is current:
                    self._revert_tasks.pop(normalized_rel, None)

        self._revert_tasks[normalized_rel] = asyncio.create_task(
            _run_revert(),
            name=f"peerhost-revert-{normalized_rel}",
        )

    def _build_watch_filter(self) -> Callable[[Change, str], bool]:
        """Return an early ``watchfiles`` filter rejecting ignored paths and protected deletes."""
        watch_dir = self._watch_dir

        def _filter(change: Change, raw_path: str) -> bool:
            if change not in (Change.added, Change.modified, Change.deleted):
                return False
            candidate = Path(os.path.abspath(raw_path))
            if change != Change.deleted:
                try:
                    if candidate.is_symlink() or candidate.is_dir():
                        return False
                except OSError:
                    return False
            try:
                raw_rel = candidate.relative_to(watch_dir).as_posix()
                normalized_rel = normalize_rel_path(raw_rel)
                resolve_within(watch_dir, normalized_rel, reject_symlinks=True)
            except (ValueError, PathTraversalError, OSError):
                return False
            if self._is_excluded_path(normalized_rel):
                return False
            if _is_server_managed(self._policy, normalized_rel):
                # F-21: Pass deletions through too so _handle_watch_changes reverts them.
                return True
            return True

        return _filter

    def _handle_watch_changes(
        self,
        changes: Iterable[tuple[Change, str]],
        token: str,
        stop_event: asyncio.Event,
        on_session_lost: Callable[[], None] | None,
        *,
        on_epoch_stale: Callable[[EpochStaleError], None] | None = None,
        revert_only: bool | Callable[[], bool] = False,
    ) -> None:
        if self._epoch_halted:
            return
        self._active_watch_ctx = _ActiveWatchContext(
            token=token,
            stop_event=stop_event,
            on_session_lost=on_session_lost,
            on_epoch_stale=on_epoch_stale,
            revert_only=revert_only,
        )
        for change, raw_path in changes:
            if change not in (Change.added, Change.modified, Change.deleted):
                continue
            candidate = Path(os.path.abspath(raw_path))
            if change != Change.deleted and candidate.is_symlink():
                continue
            try:
                raw_rel = candidate.relative_to(self._watch_dir).as_posix()
                normalized_rel = normalize_rel_path(raw_rel)
                resolve_within(self._watch_dir, normalized_rel, reject_symlinks=True)
            except (ValueError, PathTraversalError, OSError):
                continue

            if self._is_suppressed(normalized_rel):
                continue
            if self._is_excluded_path(normalized_rel):
                continue

            if _is_server_managed(self._policy, normalized_rel):
                verb = "deleted" if change == Change.deleted else "modified"
                self._log.warning(
                    "[Sync] Protected file %s locally; scheduling revert: %s",
                    verb,
                    normalized_rel,
                )
                self._schedule_revert(normalized_rel, stop_event, on_session_lost)
                continue

            if _is_revert_only(revert_only):
                continue

            if change == Change.deleted:
                if normalized_rel in self._in_flight:
                    self._deleted_while_in_flight.add(normalized_rel)
                    self._dirty_while_in_flight.discard(normalized_rel)
                    continue
                self._schedule_debounced_delete(
                    normalized_rel,
                    token,
                    stop_event,
                    on_session_lost,
                    on_epoch_stale=on_epoch_stale,
                )
                continue

            if normalized_rel in self._in_flight:
                self._dirty_while_in_flight.add(normalized_rel)
                self._deleted_while_in_flight.discard(normalized_rel)
                self._log.debug(
                    "[Sync] Queued dirty flag for in-flight file: %s",
                    normalized_rel,
                )
                continue

            self._schedule_debounced_upload(
                normalized_rel,
                token,
                stop_event,
                on_session_lost,
                on_epoch_stale=on_epoch_stale,
            )

    async def watch_and_sync(
        self,
        token: str,
        stop_event: asyncio.Event,
        *,
        on_session_lost: Callable[[], None] | None = None,
        on_epoch_stale: Callable[[EpochStaleError], None] | None = None,
        revert_only: bool | Callable[[], bool] = False,
    ) -> None:
        """Watch ``watch_dir`` for changes, debouncing uploads/deletes with early filtering.

        When ``revert_only`` (static bool or zero-arg callable) evaluates ``True``, tampered
        restricted/read-only files are still reverted immediately while v2 mutable file
        uploads and deletes are skipped (allowing v3 delta snapshots to own world uploads
        while seamlessly falling back to v2 if the predicate flips to ``False``).
        """
        self._log.debug("[Sync] Watching directory: %s", self._watch_dir)
        await anyio.to_thread.run_sync(
            lambda: self._watch_dir.mkdir(parents=True, exist_ok=True),
        )
        self._active_watch_ctx = _ActiveWatchContext(
            token=token,
            stop_event=stop_event,
            on_session_lost=on_session_lost,
            on_epoch_stale=on_epoch_stale,
            revert_only=revert_only,
        )
        try:
            async for changes in awatch(
                self._watch_dir,
                watch_filter=self._build_watch_filter(),
                debounce=self._watch_debounce_ms,
                stop_event=stop_event,
            ):
                if stop_event.is_set() or self._epoch_halted:
                    break
                self._handle_watch_changes(
                    changes,
                    token,
                    stop_event,
                    on_session_lost,
                    on_epoch_stale=on_epoch_stale,
                    revert_only=revert_only,
                )
        finally:
            if (
                self._active_watch_ctx is not None
                and self._active_watch_ctx.stop_event is stop_event
            ):
                self._active_watch_ctx = None

    async def wait_for_pending_uploads(self, timeout: float = 30.0) -> int:
        """Await all currently scheduled debounced uploads, deletes, and reverts up to timeout.

        Loops until re-scheduled ``_dirty_while_in_flight`` follow-up tasks finish as well.
        """
        deadline = time.monotonic() + max(0.0, timeout)
        total_awaited = 0
        logged = False
        while True:
            tasks = [
                *self._pending_tasks.values(),
                *self._delete_tasks.values(),
                *self._revert_tasks.values(),
            ]
            if not tasks:
                return total_awaited
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                self._log.warning("[Sync] Timed out waiting for pending sync tasks.")
                self.cancel_pending_uploads()
                return total_awaited
            if not logged:
                self._log.info(
                    "[Sync] Waiting for %d pending sync task(s) (timeout=%.1fs)...",
                    len(tasks),
                    timeout,
                )
                logged = True
            total_awaited += len(tasks)
            try:
                await asyncio.wait_for(
                    asyncio.gather(*tasks, return_exceptions=True),
                    timeout=remaining,
                )
            except TimeoutError:
                self._log.warning("[Sync] Timed out waiting for pending sync tasks.")
                self.cancel_pending_uploads()
                return total_awaited

    def cancel_pending_uploads(self) -> int:
        """Cancel all queued debounced upload, delete, and revert tasks immediately."""
        tasks = [
            *self._pending_tasks.values(),
            *self._delete_tasks.values(),
            *self._revert_tasks.values(),
        ]
        self._pending_tasks.clear()
        self._delete_tasks.clear()
        self._revert_tasks.clear()
        for task in tasks:
            if not task.done():
                task.cancel()
        if tasks:
            self._log.info("[Sync] Cancelled %d pending sync task(s).", len(tasks))
        return len(tasks)


__all__ = [
    "DEFAULT_DOWNLOAD_MAX_RETRIES",
    "DEFAULT_MAX_SYNC_RAM_BYTES",
    "DEFAULT_WATCH_DEBOUNCE_MS",
    "NullProgressSink",
    "ProgressSink",
    "SyncEngine",
    "SyncReport",
]
