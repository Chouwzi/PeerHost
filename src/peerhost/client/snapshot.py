"""Phase 1 decoupled dirty-only outbox snapshot manager for atomic Host backups.

Workflow:
1. Pre-flight **before** ``save-off``: verify free disk margin (``>= snapshot_disk_margin_mb``)
   and probe Coordinator reachability so Minecraft auto-save is never disabled while offline
   or low on disk.
2. Short quiesce window: ``save-off`` -> ``save-all flush`` (via loopback Source RCON when
   ``rcon_enabled=True``, else :class:`GameServerManager` stdin fallback) wrapped in a
   shielded ``try / finally { save-on }`` so ``save-on`` always runs even on cancellation.
3. Copy volatile ``MC-3208`` files first (``playerdata/*.dat``, ``players/data/*.dat``,
   ``level.dat``) with up to 3x retry if ``(mtime_ns, size)`` changes mid-read.
4. Scan ``watch_dir`` (no symlink traversal, honoring :meth:`SyncPolicy.can_upload`):
   - ``*.mca``: **always** inspect the 8 KiB Anvil header (:func:`inspect_mca_header`) to
     defeat stale NTFS ``mtime`` reports; skip only when ``(size, header_blake3)`` matches
     AND ``max_timestamp < now - 2`` (racy-second guard). Falls back to ``fixed_4k`` on
     :class:`AnvilFormatError`.
   - Non-``.mca`` ``>= 64 KiB``: fixed 4 KiB block splitting.
   - Non-``.mca`` ``< 64 KiB``: whole BLAKE3 blob.
   - Mass-delete guard: abort if ``> 50%`` of files vanish when the previous snapshot had
     ``>= 20`` files (unless ``allow_mass_delete=True``).
5. Stage **only dirty** blobs into ``cache_dir/outbox`` and immediately release ``save-on``.
6. Async upload phase (outside quiesce): ``find_missing_blobs`` -> pack ``<= 32 MiB``
   ``PHB1`` batches (``zstd`` only on Anvil chunk compression types ``3``/``4`` and
   compressible text extensions — never re-compressing ``zlib`` type ``2`` chunks!) ->
   ``commit_snapshot``. On :class:`EpochStaleError`, move the staged outbox to
   ``cache_dir/conflict_backups/epoch-<epoch>-<ts>/`` without deleting user data.
"""

from __future__ import annotations

import contextlib
import inspect
import json
import logging
import os
import secrets
import shutil
import stat
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal

import anyio

from peerhost.client.api_client import (
    DEFAULT_MAX_BATCH_RAW_BYTES,
    DEFAULT_MAX_BATCH_WIRE_BYTES,
    MAX_PHB1_FRAMES,
    PHB1_FRAME_STRUCT,
    PHB1_HEADER_STRUCT,
    DeltaCoordinatorPort,
    EpochStaleError,
)
from peerhost.client.game_server import GameServerManager
from peerhost.shared.anvil import (
    BLOB_CODEC_CANONICAL_NBT,
    BLOB_CODEC_RAW,
    COMPRESSION_ZLIB,
    FIXED_64K_BLOCK_BYTES,
    FIXED_BLOCK_BYTES,
    FIXED_CHUNK_THRESHOLD_BYTES,
    AnvilFormatError,
    inspect_mca_header,
    is_mca_path,
    should_zstd_compress_chunk,
    split_fixed_blocks,
    split_mca_chunks,
)
from peerhost.shared.files import (
    EMPTY_BLAKE3,
    atomic_write_bytes,
    blake3_bytes,
    blake3_file,
    validate_blake3_hex,
)
from peerhost.shared.nbt_codec import MAX_RAW_NBT_BYTES, NbtCodecError, decode_anvil_chunk_nbt
from peerhost.shared.paths import (
    PathTraversalError,
    has_symlink_component,
    normalize_rel_path,
    resolve_within,
)
from peerhost.shared.policy import SyncPolicy
from peerhost.shared.protocol import (
    MAX_BLOBS_MISSING_REQUEST,
    SnapshotChunkSpec,
    SnapshotCommitRequest,
    SnapshotDetailResponse,
    SnapshotFileSpec,
    SnapshotSummary,
)
from peerhost.shared.rcon import AsyncRconClient, RconConfig, RconError

_default_logger = logging.getLogger(__name__)

DEFAULT_DISK_MARGIN_MB: int = 256
DEFAULT_UPLOAD_BATCH_TARGET_BYTES: int = 32 * 1024 * 1024  # 32 MiB
DEFAULT_MAX_SNAPSHOT_FILE_BYTES: int = 512 * 1024 * 1024  # 512 MiB
MAX_CONFLICT_BACKUP_DIRS: int = 5
MAX_CONFLICT_BACKUP_TOTAL_BYTES: int = 512 * 1024 * 1024  # 512 MiB
MASS_DELETE_MIN_PREVIOUS_FILES: int = 20
MASS_DELETE_THRESHOLD_RATIO: float = 0.5
VOLATILE_READ_MAX_ATTEMPTS: int = 3
RACY_SECOND_WINDOW: int = 2

_COMPRESSIBLE_TEXT_EXTENSIONS: frozenset[str] = frozenset(
    {
        ".json",
        ".txt",
        ".yml",
        ".yaml",
        ".properties",
        ".toml",
        ".mcmeta",
        ".cfg",
        ".conf",
        ".xml",
        ".csv",
        ".md",
    }
)


class SnapshotError(RuntimeError):
    """Base error raised during snapshot pre-flight, staging, or commit."""


class SnapshotDiskSpaceError(SnapshotError):
    """Raised when free disk space is below ``snapshot_disk_margin_mb``."""


class MassDeleteGuardError(SnapshotError):
    """Raised when a snapshot would delete >50% of a >=20-file world unexpectedly."""


class VolatileFileMutationError(SnapshotError):
    """Raised when a volatile ``MC-3208`` file keeps mutating across all read retries."""


@dataclass(frozen=True, slots=True)
class _CachedFileEntry:
    spec: SnapshotFileSpec
    mtime_ns: int
    size_bytes: int
    header_blake3: str | None = None
    max_timestamp: int = 0


@dataclass(slots=True)
class _StagedSnapshot:
    stage_dir: Path
    dirty_specs: list[SnapshotFileSpec]
    all_entries: dict[str, _CachedFileEntry]
    deleted: list[str]
    staged_blob_sizes: dict[str, int]
    compress_hints: dict[str, bool]
    raw_bytes_equivalent: int


@dataclass(frozen=True, slots=True)
class SnapshotResult:
    """Summary returned by :meth:`SnapshotManager.take_snapshot`."""

    committed: bool
    summary: SnapshotSummary | None
    changed_files: int
    deleted_files: int
    staged_blobs: int
    uploaded_blobs: int
    uploaded_bytes: int
    raw_bytes_equivalent: int
    quiesce_seconds: float
    conflict_backup_dir: Path | None = None


def is_volatile_mc3208_path(rel_path: str) -> bool:
    """Return ``True`` for ``level.dat``, ``playerdata/*.dat``, or ``players/data/*.dat``."""
    folded = rel_path.replace("\\", "/").casefold()
    parts = folded.split("/")
    filename = parts[-1]
    if filename == "level.dat":
        return True
    if not filename.endswith(".dat"):
        return False
    if len(parts) >= 2 and parts[-2] == "playerdata":
        return True
    return len(parts) >= 3 and parts[-3] == "players" and parts[-2] == "data"


def is_compressible_text_path(rel_path: str) -> bool:
    """Return ``True`` when ``rel_path`` carries a text extension worth zstd compression."""
    basename = rel_path.rsplit("/", 1)[-1].casefold()
    dot = basename.rfind(".")
    if dot <= 0:
        return False
    return basename[dot:] in _COMPRESSIBLE_TEXT_EXTENSIONS


def _is_within(path: Path, root: Path) -> bool:
    return path == root or path.is_relative_to(root)


def _read_regular_nofollow(
    path: Path,
    *,
    max_bytes: int = DEFAULT_MAX_SNAPSHOT_FILE_BYTES,
) -> tuple[bytes, os.stat_result]:
    """Open ``path`` with ``O_NOFOLLOW | O_NONBLOCK``, verify regular & size, and read bounded."""
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes <= 0:
        raise ValueError("max_bytes must be a positive integer.")
    nonblock_flag = getattr(os, "O_NONBLOCK", 0)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | nonblock_flag
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(f"Refusing non-regular file during snapshot: {path}")
        if st.st_size > max_bytes:
            raise SnapshotError(
                f"File '{path.name}' ({st.st_size} bytes) exceeds snapshot file limit "
                f"({max_bytes} bytes)."
            )
        if nonblock_flag and hasattr(os, "set_blocking"):
            os.set_blocking(fd, True)
        handle = os.fdopen(fd, "rb")
    except BaseException:
        with contextlib.suppress(OSError):
            os.close(fd)
        raise
    with handle:
        data = handle.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise SnapshotError(
            f"File '{path.name}' exceeded snapshot file limit ({max_bytes} bytes) while reading."
        )
    return data, st


def _read_volatile_with_retry(
    path: Path,
    *,
    rel_path: str,
    max_attempts: int = VOLATILE_READ_MAX_ATTEMPTS,
    max_bytes: int = DEFAULT_MAX_SNAPSHOT_FILE_BYTES,
    read_fn: Callable[[Path], tuple[bytes, os.stat_result]] | None = None,
    stat_fn: Callable[[Path], os.stat_result] | None = None,
) -> tuple[bytes, os.stat_result]:
    """Read a volatile ``MC-3208`` file up to ``max_attempts`` times until stable."""
    reader: Callable[[Path], tuple[bytes, os.stat_result]] = (
        read_fn
        if read_fn is not None
        else (lambda p: _read_regular_nofollow(p, max_bytes=max_bytes))
    )
    statter = stat_fn or os.lstat
    for _attempt in range(max_attempts):
        before = statter(path)
        data, during = reader(path)
        after = statter(path)
        if (
            before.st_mtime_ns == during.st_mtime_ns == after.st_mtime_ns
            and before.st_size == during.st_size == after.st_size
            and len(data) == after.st_size
        ):
            return data, after
    raise VolatileFileMutationError(
        f"Volatile file '{rel_path}' mutated on all {max_attempts} snapshot read attempts."
    )


def _write_outbox_blob(stage_dir: Path, blob_hash: str, payload: bytes) -> None:
    safe_hash = validate_blake3_hex(blob_hash, name="blob_hash")
    target = stage_dir / f"{safe_hash}.blob"
    if not target.exists():
        atomic_write_bytes(target, payload, mode=0o600)


def _read_outbox_blob(stage_dir: Path, blob_hash: str) -> bytes:
    safe_hash = validate_blake3_hex(blob_hash, name="blob_hash")
    if safe_hash == EMPTY_BLAKE3:
        target = stage_dir / f"{safe_hash}.blob"
        if not target.exists():
            return b""
    target = stage_dir / f"{safe_hash}.blob"
    return target.read_bytes()


def _spec_blob_hashes(spec: SnapshotFileSpec) -> set[str]:
    hashes: set[str] = set()
    if spec.blob_hash is not None:
        hashes.add(spec.blob_hash)
    for chunk in spec.chunks:
        hashes.add(chunk.blob_hash)
    return hashes


def _chunk_semantically_equal(x: SnapshotChunkSpec, y: SnapshotChunkSpec) -> bool:
    if x.slot_idx != y.slot_idx or x.codec != y.codec:
        return False
    if x.codec == BLOB_CODEC_CANONICAL_NBT:
        return (
            x.timestamp_sec == y.timestamp_sec
            and x.raw_size == y.raw_size
            and x.blob_hash == y.blob_hash
        )
    return (
        x.compression_type == y.compression_type
        and x.timestamp_sec == y.timestamp_sec
        and x.payload_size == y.payload_size
        and x.raw_size == y.raw_size
        and x.blob_hash == y.blob_hash
    )


def _chunks_equal(a: list[SnapshotChunkSpec], b: list[SnapshotChunkSpec]) -> bool:
    if len(a) != len(b):
        return False
    return all(_chunk_semantically_equal(x, y) for x, y in zip(a, b, strict=True))


def _specs_semantically_equal(a: SnapshotFileSpec, b: SnapshotFileSpec) -> bool:
    if a.mode != b.mode:
        return False
    if a.mode == "anvil_mca" and (
        any(c.codec == BLOB_CODEC_CANONICAL_NBT for c in a.chunks)
        or any(c.codec == BLOB_CODEC_CANONICAL_NBT for c in b.chunks)
    ):
        return a.blob_hash == b.blob_hash and _chunks_equal(a.chunks, b.chunks)
    return (
        a.size_bytes == b.size_bytes
        and a.blake3_hex == b.blake3_hex
        and a.blob_hash == b.blob_hash
        and _chunks_equal(a.chunks, b.chunks)
    )


def compute_logical_spec_digest(spec: SnapshotFileSpec) -> str:
    """Compute a deterministic BLAKE3 digest of a snapshot file's logical content.

    For ``anvil_mca`` files containing ``codec=1`` canonical NBT chunks, hashes the
    canonical raw NBT digests and sizes rather than encoder-dependent ZLIB byte sizes
    so cross-encoder (``isal`` vs stdlib, ZLIB level 1 vs 6 vs 9) restores match
    without re-sync thrash.
    """
    if spec.mode == "anvil_empty":
        return blake3_bytes(b"anvil_empty")
    if spec.mode == "whole":
        target_h = spec.blob_hash or spec.blake3_hex
        return blake3_bytes(f"whole:{spec.size_bytes}:{target_h}".encode("ascii"))
    if spec.mode in ("fixed_4k", "fixed_64k"):
        parts = [f"{spec.mode}:{spec.size_bytes}:{spec.blake3_hex}"]
        for chunk in sorted(spec.chunks, key=lambda c: c.slot_idx):
            parts.append(f"{chunk.slot_idx}:{chunk.payload_size}:{chunk.blob_hash}")
        return blake3_bytes("|".join(parts).encode("ascii"))
    if spec.mode == "anvil_mca":
        parts = ["anvil_mca"]
        if not spec.chunks:
            parts.append(f"empty:{spec.size_bytes}:{spec.blake3_hex}")
        else:
            for chunk in sorted(spec.chunks, key=lambda c: c.slot_idx):
                if chunk.codec == BLOB_CODEC_CANONICAL_NBT:
                    parts.append(
                        f"{chunk.slot_idx}:{chunk.timestamp_sec}:1:{chunk.raw_size}:{chunk.blob_hash}"
                    )
                else:
                    parts.append(
                        f"{chunk.slot_idx}:{chunk.compression_type}:{chunk.timestamp_sec}:0:"
                        f"{chunk.payload_size}:{chunk.blob_hash}"
                    )
        return blake3_bytes("|".join(parts).encode("ascii"))
    return blake3_bytes(f"{spec.mode}:{spec.size_bytes}:{spec.blake3_hex}".encode("ascii"))


def _remove_dir_quietly(path: Path) -> None:
    if path.exists() and not path.is_symlink():
        with contextlib.suppress(OSError):
            shutil.rmtree(path)


class SnapshotManager:
    """Coordinates pre-flight checks, shielded save quiescing, dirty staging, and PHB1 upload."""

    def __init__(
        self,
        watch_dir: Path,
        cache_dir: Path,
        coordinator: DeltaCoordinatorPort,
        *,
        policy: SyncPolicy | None = None,
        game_server: GameServerManager | None = None,
        rcon_enabled: bool = False,
        rcon_host: str = "127.0.0.1",
        rcon_port: int = 25575,
        rcon_password: str = "",
        rcon_client: AsyncRconClient | None = None,
        snapshot_disk_margin_mb: int = DEFAULT_DISK_MARGIN_MB,
        upload_batch_target_bytes: int = DEFAULT_UPLOAD_BATCH_TARGET_BYTES,
        canonical_nbt_compression: bool = False,
        snapshot_meta_provider: Callable[[str], Any] | None = None,
        max_file_bytes: int = DEFAULT_MAX_SNAPSHOT_FILE_BYTES,
        max_conflict_backups: int = MAX_CONFLICT_BACKUP_DIRS,
        max_conflict_backup_bytes: int = MAX_CONFLICT_BACKUP_TOTAL_BYTES,
        flush_timeout: float = 30.0,
        base_rev: int = 0,
        probe_fn: Callable[[], Awaitable[Any]] | None = None,
        disk_usage_fn: Callable[[Path], Any] | None = None,
        clock: Callable[[], float] | None = None,
        volatile_read_fn: Callable[[Path], tuple[bytes, os.stat_result]] | None = None,
        volatile_stat_fn: Callable[[Path], os.stat_result] | None = None,
        logger: logging.Logger | None = None,
    ) -> None:
        resolved_watch = watch_dir.expanduser().resolve()
        expanded_cache = cache_dir.expanduser()
        if expanded_cache.is_symlink():
            raise ValueError(f"Refusing symlinked cache_dir: {expanded_cache}")
        resolved_cache = expanded_cache.resolve()
        if _is_within(resolved_cache, resolved_watch):
            raise ValueError(
                f"cache_dir ({resolved_cache}) must be strictly outside watch_dir "
                f"({resolved_watch})."
            )
        if (
            isinstance(snapshot_disk_margin_mb, bool)
            or not isinstance(snapshot_disk_margin_mb, int)
            or snapshot_disk_margin_mb < 0
        ):
            raise ValueError("snapshot_disk_margin_mb must be a non-negative integer.")
        if (
            isinstance(upload_batch_target_bytes, bool)
            or not isinstance(upload_batch_target_bytes, int)
            or upload_batch_target_bytes < 1024
        ):
            raise ValueError("upload_batch_target_bytes must be an integer >= 1024.")
        if (
            isinstance(max_file_bytes, bool)
            or not isinstance(max_file_bytes, int)
            or max_file_bytes <= 0
        ):
            raise ValueError("max_file_bytes must be a positive integer.")
        if (
            isinstance(max_conflict_backups, bool)
            or not isinstance(max_conflict_backups, int)
            or max_conflict_backups < 1
        ):
            raise ValueError("max_conflict_backups must be a positive integer.")
        if (
            isinstance(max_conflict_backup_bytes, bool)
            or not isinstance(max_conflict_backup_bytes, int)
            or max_conflict_backup_bytes <= 0
        ):
            raise ValueError("max_conflict_backup_bytes must be a positive integer.")
        if isinstance(base_rev, bool) or not isinstance(base_rev, int) or base_rev < 0:
            raise ValueError("base_rev must be a non-negative integer.")

        self._watch_dir = resolved_watch
        self._cache_dir = resolved_cache
        self._outbox_dir = resolved_cache / "outbox"
        self._conflict_backups_dir = resolved_cache / "conflict_backups"
        self._coordinator = coordinator
        self._policy = policy or SyncPolicy()
        self._game_server = game_server
        self._rcon_enabled = bool(rcon_enabled)
        self._rcon_host = rcon_host
        self._rcon_port = rcon_port
        self._rcon_password = rcon_password
        self._rcon_client = rcon_client
        self._disk_margin_bytes = snapshot_disk_margin_mb * 1024 * 1024
        self._upload_batch_target_bytes = min(
            upload_batch_target_bytes,
            DEFAULT_MAX_BATCH_WIRE_BYTES,
        )
        self._canonical_nbt_compression = bool(canonical_nbt_compression)
        self._snapshot_meta_provider = snapshot_meta_provider
        self._max_file_bytes = max_file_bytes
        self._max_conflict_backups = max_conflict_backups
        self._max_conflict_backup_bytes = max_conflict_backup_bytes
        self._flush_timeout = float(flush_timeout)
        self._base_rev = base_rev
        self._probe_fn = probe_fn
        self._disk_usage_fn = disk_usage_fn or shutil.disk_usage
        self._clock = clock or time.time
        self._volatile_read_fn = volatile_read_fn
        self._volatile_stat_fn = volatile_stat_fn
        self._log = logger or _default_logger

        self._file_cache: dict[str, _CachedFileEntry] = {}
        self._last_conflict_backup: Path | None = None

    @property
    def watch_dir(self) -> Path:
        """Resolved World directory being snapshotted."""
        return self._watch_dir

    @property
    def outbox_dir(self) -> Path:
        """Staging directory for dirty snapshot blobs (``cache_dir/outbox``)."""
        return self._outbox_dir

    @property
    def conflict_backups_dir(self) -> Path:
        """Archive directory for outboxes preserved on :class:`EpochStaleError`."""
        return self._conflict_backups_dir

    @property
    def base_rev(self) -> int:
        """Last committed or seeded snapshot revision."""
        return self._base_rev

    @property
    def last_conflict_backup(self) -> Path | None:
        """Most recent conflict archive directory created after ``EPOCH_STALE``, if any."""
        return self._last_conflict_backup

    def seed_from_snapshot(self, detail: SnapshotDetailResponse) -> None:
        """Seed dirty-detection cache from ``detail`` while preserving matching ``.mca`` headers."""
        prev_cache = self._file_cache
        self._base_rev = detail.summary.rev
        next_cache: dict[str, _CachedFileEntry] = {}
        for spec in detail.files:
            if self._policy.can_upload(spec.path)[0] is not True:
                continue
            mtime_ns = spec.mtime_ns
            size_bytes = spec.size_bytes
            header_blake3: str | None = None
            max_ts = max((c.timestamp_sec for c in spec.chunks), default=0)

            prev = prev_cache.get(spec.path)
            if (
                prev is not None
                and _specs_semantically_equal(prev.spec, spec)
                and (prev.header_blake3 is not None or spec.mode != "anvil_mca")
            ):
                mtime_ns = prev.mtime_ns
                size_bytes = prev.size_bytes
                header_blake3 = prev.header_blake3
                max_ts = prev.max_timestamp
            else:
                meta = (
                    self._snapshot_meta_provider(spec.path)
                    if self._snapshot_meta_provider is not None
                    else None
                )
                seeded_from_meta = False
                if meta is not None:
                    try:
                        norm_rel = normalize_rel_path(spec.path)
                        local_path = resolve_within(
                            self._watch_dir, norm_rel, reject_symlinks=True
                        )
                        if not has_symlink_component(self._watch_dir, norm_rel):
                            lst = os.lstat(local_path)
                            if (
                                stat.S_ISREG(lst.st_mode)
                                and lst.st_mtime_ns == meta.mtime_ns
                                and lst.st_size == meta.size_bytes
                                and (
                                    (
                                        meta.size_bytes == spec.size_bytes
                                        and meta.blake3_hex == spec.blake3_hex
                                    )
                                    or meta.logical_spec_digest
                                    == compute_logical_spec_digest(spec)
                                )
                            ):
                                mtime_ns = meta.mtime_ns
                                size_bytes = meta.size_bytes
                                header_blake3 = meta.header_blake3
                                seeded_from_meta = True
                    except (PathTraversalError, OSError, AttributeError):
                        seeded_from_meta = False

                if not seeded_from_meta and spec.mode in ("anvil_mca", "anvil_empty"):
                    try:
                        norm_rel = normalize_rel_path(spec.path)
                        local_path = resolve_within(
                            self._watch_dir, norm_rel, reject_symlinks=True
                        )
                        if not has_symlink_component(self._watch_dir, norm_rel):
                            lst = os.lstat(local_path)
                            if stat.S_ISREG(lst.st_mode):
                                if spec.mode == "anvil_empty" and lst.st_size == 0:
                                    mtime_ns = lst.st_mtime_ns
                                    size_bytes = 0
                                    header_blake3 = EMPTY_BLAKE3
                                    max_ts = 0
                                elif (
                                    spec.mode == "anvil_mca"
                                    and lst.st_size == spec.size_bytes
                                    and blake3_file(local_path) == spec.blake3_hex
                                ):
                                    hdr = inspect_mca_header(local_path)
                                    mtime_ns = lst.st_mtime_ns
                                    size_bytes = lst.st_size
                                    header_blake3 = hdr.header_blake3
                                    max_ts = hdr.max_timestamp
                    except (PathTraversalError, AnvilFormatError, OSError):
                        pass

            next_cache[spec.path] = _CachedFileEntry(
                spec=spec,
                mtime_ns=mtime_ns,
                size_bytes=size_bytes,
                header_blake3=header_blake3,
                max_timestamp=max_ts,
            )
        self._file_cache = next_cache

    def _check_disk_margin_sync(self) -> None:
        if self._disk_margin_bytes <= 0:
            return
        probe = self._cache_dir
        while not probe.exists() and probe != probe.parent:
            probe = probe.parent
        usage = self._disk_usage_fn(probe)
        free_bytes = int(usage.free)
        if free_bytes < self._disk_margin_bytes:
            raise SnapshotDiskSpaceError(
                f"Insufficient free disk space for snapshot outbox: "
                f"{free_bytes // (1024 * 1024)} MiB free < "
                f"{self._disk_margin_bytes // (1024 * 1024)} MiB required."
            )

    async def _probe_coordinator(self) -> None:
        if self._probe_fn is not None:
            await self._probe_fn()
            return
        await self._coordinator.get_session_status()

    def _resolve_rcon_client(self) -> tuple[AsyncRconClient | None, bool]:
        """Return ``(client, owns_connection)`` when RCON quiescing is enabled."""
        if not self._rcon_enabled:
            return None, False
        if self._rcon_client is not None:
            return self._rcon_client, False
        if not self._rcon_password:
            return None, False
        cfg = RconConfig(
            host=self._rcon_host,
            port=self._rcon_port,
            password=self._rcon_password,
        )
        return AsyncRconClient(cfg), True

    def _collect_eligible_paths_sync(self) -> list[tuple[str, Path]]:
        if not self._watch_dir.is_dir():
            return []
        collected: list[tuple[str, Path]] = []
        for root_str, dir_names, file_names in os.walk(self._watch_dir, followlinks=False):
            root_path = Path(root_str)
            # Prune symlinked directories in-place so os.walk never traverses them.
            kept_dirs: list[str] = []
            for dname in dir_names:
                dpath = root_path / dname
                try:
                    if dpath.is_symlink():
                        continue
                except OSError:
                    continue
                kept_dirs.append(dname)
            dir_names[:] = sorted(kept_dirs)

            for fname in sorted(file_names):
                fpath = root_path / fname
                try:
                    lst = os.lstat(fpath)
                except OSError:
                    continue
                if not stat.S_ISREG(lst.st_mode):
                    continue
                try:
                    raw_rel = fpath.relative_to(self._watch_dir).as_posix()
                    rel_path = normalize_rel_path(raw_rel)
                except (ValueError, PathTraversalError):
                    continue
                allowed, _reason = self._policy.can_upload(rel_path)
                if allowed:
                    collected.append((rel_path, fpath))

        # Copy volatile MC-3208 files FIRST to minimize skew between level.dat and playerdata.
        collected.sort(key=lambda item: (0 if is_volatile_mc3208_path(item[0]) else 1, item[0]))
        return collected

    def _stage_fixed_blocks(
        self,
        *,
        rel_path: str,
        data: bytes,
        mtime_ns: int,
        compress: bool,
        cached_hashes: set[str],
        stage_dir: Path,
        staged_blob_sizes: dict[str, int],
        compress_hints: dict[str, bool],
        block_size: int = FIXED_BLOCK_BYTES,
        mode: Literal["fixed_4k", "fixed_64k"] = "fixed_4k",
    ) -> SnapshotFileSpec:
        fb = split_fixed_blocks(data, block_size=block_size)
        chunks: list[SnapshotChunkSpec] = []
        for idx, block_hash in enumerate(fb.block_hashes):
            block_bytes = fb.blobs[block_hash]
            chunks.append(
                SnapshotChunkSpec(
                    slot_idx=idx,
                    compression_type=0,
                    timestamp_sec=0,
                    payload_size=len(block_bytes),
                    blob_hash=block_hash,
                )
            )
            if block_hash not in cached_hashes and block_hash != EMPTY_BLAKE3:
                _write_outbox_blob(stage_dir, block_hash, block_bytes)
                staged_blob_sizes[block_hash] = len(block_bytes)
                prev_hint = compress_hints.get(block_hash)
                compress_hints[block_hash] = (
                    compress if prev_hint is None else (prev_hint and compress)
                )
        return SnapshotFileSpec(
            path=rel_path,
            mode=mode,
            size_bytes=len(data),
            blake3_hex=fb.blake3_hex,
            blob_hash=None,
            mtime_ns=mtime_ns,
            chunks=chunks,
        )

    def _stage_fixed_4k(
        self,
        *,
        rel_path: str,
        data: bytes,
        mtime_ns: int,
        compress: bool,
        cached_hashes: set[str],
        stage_dir: Path,
        staged_blob_sizes: dict[str, int],
        compress_hints: dict[str, bool],
    ) -> SnapshotFileSpec:
        return self._stage_fixed_blocks(
            rel_path=rel_path,
            data=data,
            mtime_ns=mtime_ns,
            compress=compress,
            cached_hashes=cached_hashes,
            stage_dir=stage_dir,
            staged_blob_sizes=staged_blob_sizes,
            compress_hints=compress_hints,
            block_size=FIXED_BLOCK_BYTES,
            mode="fixed_4k",
        )

    def _stage_dirty_files_sync(
        self,
        *,
        expected_epoch: int,
        allow_mass_delete: bool,
    ) -> _StagedSnapshot:
        self._outbox_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
        stage_name = f"stage-e{expected_epoch}-{int(self._clock() * 1000)}-{secrets.token_hex(4)}"
        stage_dir = self._outbox_dir / stage_name
        stage_dir.mkdir(parents=True, mode=0o700, exist_ok=False)

        try:
            now_sec = self._clock()
            now_int = int(now_sec)
            eligible = self._collect_eligible_paths_sync()
            current_paths = {rel for rel, _ in eligible}
            prev_paths = set(self._file_cache.keys())
            deleted = sorted(prev_paths - current_paths)

            if (
                not allow_mass_delete
                and len(prev_paths) >= MASS_DELETE_MIN_PREVIOUS_FILES
                and len(deleted) > len(prev_paths) * MASS_DELETE_THRESHOLD_RATIO
            ):
                raise MassDeleteGuardError(
                    f"Mass-delete guard tripped: {len(deleted)}/{len(prev_paths)} tracked files "
                    "would be deleted (>50%). Pass allow_mass_delete=True to override."
                )

            all_entries: dict[str, _CachedFileEntry] = {}
            dirty_specs: list[SnapshotFileSpec] = []
            staged_blob_sizes: dict[str, int] = {}
            compress_hints: dict[str, bool] = {}
            raw_bytes_equivalent = 0

            for rel_path, abs_path in eligible:
                cached = self._file_cache.get(rel_path)
                cached_hashes = _spec_blob_hashes(cached.spec) if cached is not None else set()

                if is_mca_path(rel_path):
                    hdr_info = None
                    try:
                        hdr_info = inspect_mca_header(abs_path)
                    except AnvilFormatError:
                        hdr_info = None

                    if (
                        hdr_info is not None
                        and cached is not None
                        and cached.spec.mode in ("anvil_mca", "anvil_empty")
                        and cached.header_blake3 is not None
                        and cached.size_bytes == hdr_info.size_bytes
                        and cached.header_blake3 == hdr_info.header_blake3
                        and (
                            hdr_info.is_empty
                            or hdr_info.max_timestamp < now_int - RACY_SECOND_WINDOW
                        )
                    ):
                        all_entries[rel_path] = cached
                        continue

                    data, st = _read_regular_nofollow(abs_path, max_bytes=self._max_file_bytes)
                    file_blake3 = blake3_bytes(data) if data else EMPTY_BLAKE3
                    try:
                        split = split_mca_chunks(data)
                    except AnvilFormatError as exc:
                        self._log.warning(
                            "[Snapshot] Falling back to fixed_4k for malformed .mca '%s': %s",
                            rel_path,
                            exc,
                        )
                        if not data:
                            spec = SnapshotFileSpec(
                                path=rel_path,
                                mode="whole",
                                size_bytes=0,
                                blake3_hex=EMPTY_BLAKE3,
                                blob_hash=EMPTY_BLAKE3,
                                mtime_ns=st.st_mtime_ns,
                                chunks=[],
                            )
                        else:
                            spec = self._stage_fixed_4k(
                                rel_path=rel_path,
                                data=data,
                                mtime_ns=st.st_mtime_ns,
                                compress=False,
                                cached_hashes=cached_hashes,
                                stage_dir=stage_dir,
                                staged_blob_sizes=staged_blob_sizes,
                                compress_hints=compress_hints,
                            )
                        entry = _CachedFileEntry(
                            spec=spec,
                            mtime_ns=st.st_mtime_ns,
                            size_bytes=len(data),
                            header_blake3=None,
                            max_timestamp=0,
                        )
                    else:
                        if split.is_empty:
                            spec = SnapshotFileSpec(
                                path=rel_path,
                                mode="anvil_empty",
                                size_bytes=0,
                                blake3_hex=EMPTY_BLAKE3,
                                blob_hash=None,
                                mtime_ns=st.st_mtime_ns,
                                chunks=[],
                            )
                            entry = _CachedFileEntry(
                                spec=spec,
                                mtime_ns=st.st_mtime_ns,
                                size_bytes=0,
                                header_blake3=EMPTY_BLAKE3,
                                max_timestamp=0,
                            )
                        else:
                            chunks: list[SnapshotChunkSpec] = []
                            blob_comp_map: dict[str, bool] = {}
                            blobs_to_stage: dict[str, bytes] = {}
                            max_ts = 0
                            for slot in split.occupied_slots:
                                if slot.timestamp > max_ts:
                                    max_ts = slot.timestamp
                                use_canonical = False
                                if (
                                    self._canonical_nbt_compression
                                    and not slot.is_external
                                    and slot.payload_size > 0
                                    and slot.blob_hash != EMPTY_BLAKE3
                                ):
                                    wire_chunk = split.blobs[slot.blob_hash]
                                    try:
                                        raw_nbt = decode_anvil_chunk_nbt(
                                            slot.compression_type,
                                            wire_chunk,
                                            max_raw_bytes=MAX_RAW_NBT_BYTES,
                                        )
                                    except (NbtCodecError, ValueError) as exc:
                                        self._log.debug(
                                            "[Snapshot] Corrupt/oversized chunk at slot %d in '%s'"
                                            " (%s); falling back to codec=0.",
                                            slot.slot_idx,
                                            rel_path,
                                            exc,
                                        )
                                    else:
                                        if 0 < len(raw_nbt) <= MAX_RAW_NBT_BYTES:
                                            nbt_hash = blake3_bytes(raw_nbt)
                                            chunks.append(
                                                SnapshotChunkSpec(
                                                    slot_idx=slot.slot_idx,
                                                    compression_type=COMPRESSION_ZLIB,
                                                    timestamp_sec=slot.timestamp,
                                                    payload_size=slot.payload_size,
                                                    blob_hash=nbt_hash,
                                                    codec=BLOB_CODEC_CANONICAL_NBT,
                                                    raw_size=len(raw_nbt),
                                                )
                                            )
                                            blobs_to_stage.setdefault(nbt_hash, raw_nbt)
                                            prev_want = blob_comp_map.get(nbt_hash)
                                            blob_comp_map[nbt_hash] = (
                                                True if prev_want is None else prev_want
                                            )
                                            use_canonical = True

                                if not use_canonical:
                                    chunks.append(
                                        SnapshotChunkSpec(
                                            slot_idx=slot.slot_idx,
                                            compression_type=slot.compression_type,
                                            timestamp_sec=slot.timestamp,
                                            payload_size=slot.payload_size,
                                            blob_hash=slot.blob_hash,
                                            codec=BLOB_CODEC_RAW,
                                            raw_size=0,
                                        )
                                    )
                                    if slot.payload_size > 0 and slot.blob_hash != EMPTY_BLAKE3:
                                        blobs_to_stage.setdefault(
                                            slot.blob_hash, split.blobs[slot.blob_hash]
                                        )
                                        want_zstd = should_zstd_compress_chunk(
                                            slot.compression_type
                                        )
                                        prev_want = blob_comp_map.get(slot.blob_hash)
                                        blob_comp_map[slot.blob_hash] = (
                                            want_zstd
                                            if prev_want is None
                                            else (prev_want and want_zstd)
                                        )

                            for b_hash, b_bytes in blobs_to_stage.items():
                                if b_hash not in cached_hashes and b_hash != EMPTY_BLAKE3:
                                    _write_outbox_blob(stage_dir, b_hash, b_bytes)
                                    staged_blob_sizes[b_hash] = len(b_bytes)
                                    want_zstd = blob_comp_map.get(b_hash, False)
                                    prev_hint = compress_hints.get(b_hash)
                                    compress_hints[b_hash] = (
                                        want_zstd
                                        if prev_hint is None
                                        else (prev_hint and want_zstd)
                                    )

                            spec = SnapshotFileSpec(
                                path=rel_path,
                                mode="anvil_mca",
                                size_bytes=len(data),
                                blake3_hex=file_blake3,
                                blob_hash=None,
                                mtime_ns=st.st_mtime_ns,
                                chunks=chunks,
                            )
                            entry = _CachedFileEntry(
                                spec=spec,
                                mtime_ns=st.st_mtime_ns,
                                size_bytes=len(data),
                                header_blake3=blake3_bytes(memoryview(data)[:8192]),
                                max_timestamp=max_ts,
                            )

                    all_entries[rel_path] = entry
                    if cached is None or not _specs_semantically_equal(cached.spec, spec):
                        dirty_specs.append(spec)
                        raw_bytes_equivalent += spec.size_bytes
                    continue

                # Non-.mca files
                volatile = is_volatile_mc3208_path(rel_path)
                if not volatile and cached is not None:
                    lst = os.lstat(abs_path)
                    racy_cutoff_ns = int((now_sec - RACY_SECOND_WINDOW) * 1_000_000_000)
                    if (
                        lst.st_mtime_ns == cached.mtime_ns
                        and lst.st_size == cached.size_bytes
                        and lst.st_mtime_ns < racy_cutoff_ns
                    ):
                        all_entries[rel_path] = cached
                        continue

                if volatile:
                    data, st = _read_volatile_with_retry(
                        abs_path,
                        rel_path=rel_path,
                        max_bytes=self._max_file_bytes,
                        read_fn=self._volatile_read_fn,
                        stat_fn=self._volatile_stat_fn,
                    )
                else:
                    data, st = _read_regular_nofollow(abs_path, max_bytes=self._max_file_bytes)

                file_blake3 = blake3_bytes(data) if data else EMPTY_BLAKE3
                if (
                    cached is not None
                    and cached.spec.size_bytes == len(data)
                    and cached.spec.blake3_hex == file_blake3
                ):
                    all_entries[rel_path] = _CachedFileEntry(
                        spec=cached.spec,
                        mtime_ns=st.st_mtime_ns,
                        size_bytes=len(data),
                    )
                    continue

                want_text_zstd = is_compressible_text_path(rel_path)
                if len(data) >= FIXED_CHUNK_THRESHOLD_BYTES:
                    spec = self._stage_fixed_blocks(
                        rel_path=rel_path,
                        data=data,
                        mtime_ns=st.st_mtime_ns,
                        compress=want_text_zstd,
                        cached_hashes=cached_hashes,
                        stage_dir=stage_dir,
                        staged_blob_sizes=staged_blob_sizes,
                        compress_hints=compress_hints,
                        block_size=FIXED_64K_BLOCK_BYTES,
                        mode="fixed_64k",
                    )
                else:
                    if data and file_blake3 not in cached_hashes:
                        _write_outbox_blob(stage_dir, file_blake3, data)
                        staged_blob_sizes[file_blake3] = len(data)
                        prev_hint = compress_hints.get(file_blake3)
                        compress_hints[file_blake3] = (
                            want_text_zstd
                            if prev_hint is None
                            else (prev_hint and want_text_zstd)
                        )
                    spec = SnapshotFileSpec(
                        path=rel_path,
                        mode="whole",
                        size_bytes=len(data),
                        blake3_hex=file_blake3,
                        blob_hash=file_blake3,
                        mtime_ns=st.st_mtime_ns,
                        chunks=[],
                    )

                all_entries[rel_path] = _CachedFileEntry(
                    spec=spec,
                    mtime_ns=st.st_mtime_ns,
                    size_bytes=len(data),
                )
                dirty_specs.append(spec)
                raw_bytes_equivalent += spec.size_bytes

            manifest_payload = {
                "expected_epoch": expected_epoch,
                "base_rev": self._base_rev,
                "files": [spec.model_dump(mode="json") for spec in dirty_specs],
                "deleted": deleted,
                "raw_bytes_equivalent": raw_bytes_equivalent,
                "staged_blobs": sorted(staged_blob_sizes.keys()),
            }
            atomic_write_bytes(
                stage_dir / "manifest.json",
                json.dumps(manifest_payload, indent=2, sort_keys=True).encode("utf-8"),
                mode=0o600,
            )
            return _StagedSnapshot(
                stage_dir=stage_dir,
                dirty_specs=dirty_specs,
                all_entries=all_entries,
                deleted=deleted,
                staged_blob_sizes=staged_blob_sizes,
                compress_hints=compress_hints,
                raw_bytes_equivalent=raw_bytes_equivalent,
            )
        except BaseException:
            _remove_dir_quietly(stage_dir)
            raise

    @staticmethod
    def _dir_size_nofollow(root: Path) -> int:
        total = 0
        for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
            current = Path(dirpath)
            dirnames[:] = [d for d in dirnames if not (current / d).is_symlink()]
            for fname in filenames:
                fpath = current / fname
                try:
                    st = os.lstat(fpath)
                except OSError:
                    continue
                if stat.S_ISREG(st.st_mode):
                    total += st.st_size
        return total

    def _prune_conflict_backups_sync(self, *, keep: Path) -> None:
        if not self._conflict_backups_dir.is_dir() or self._conflict_backups_dir.is_symlink():
            return
        entries: list[tuple[int, str, int, Path]] = []
        try:
            children = list(self._conflict_backups_dir.iterdir())
        except OSError:
            return
        for child in children:
            try:
                lst = os.lstat(child)
            except OSError:
                continue
            if stat.S_ISLNK(lst.st_mode) or not stat.S_ISDIR(lst.st_mode):
                continue
            size = self._dir_size_nofollow(child)
            entries.append((lst.st_mtime_ns, child.name, size, child))

        entries.sort(key=lambda item: (item[0], item[1]))
        total_bytes = sum(item[2] for item in entries)
        idx = 0
        while (
            len(entries) > self._max_conflict_backups
            or total_bytes > self._max_conflict_backup_bytes
        ) and idx < len(entries):
            _, _, size, candidate = entries[idx]
            if candidate == keep and len(entries) == 1:
                break
            if candidate == keep:
                idx += 1
                continue
            _remove_dir_quietly(candidate)
            total_bytes -= size
            entries.pop(idx)

    def _archive_conflict_outbox_sync(self, stage_dir: Path, expected_epoch: int) -> Path:
        if self._cache_dir.is_symlink() or self._conflict_backups_dir.is_symlink():
            raise SnapshotError(
                f"Refusing symlinked conflict_backups directory: {self._conflict_backups_dir}"
            )
        self._conflict_backups_dir.mkdir(parents=True, mode=0o700, exist_ok=True)
        if self._conflict_backups_dir.is_symlink():
            raise SnapshotError(
                f"Refusing symlinked conflict_backups directory: {self._conflict_backups_dir}"
            )
        ts_ms = int(self._clock() * 1000)
        dest = self._conflict_backups_dir / f"epoch-{expected_epoch}-{ts_ms}"
        if dest.exists() or dest.is_symlink():
            suffix = secrets.token_hex(3)
            dest = self._conflict_backups_dir / f"epoch-{expected_epoch}-{ts_ms}-{suffix}"
        if dest.is_symlink():
            raise SnapshotError(f"Refusing symlinked conflict backup destination: {dest}")
        shutil.move(str(stage_dir), str(dest))
        self._last_conflict_backup = dest
        self._prune_conflict_backups_sync(keep=dest)
        return dest

    async def _stage_with_quiesce(
        self,
        *,
        expected_epoch: int,
        allow_mass_delete: bool,
    ) -> tuple[_StagedSnapshot, float]:
        rcon_client, owns_rcon = self._resolve_rcon_client()
        use_rcon = False
        if rcon_client is not None:
            if self._game_server is not None and not self._game_server.is_running():
                self._log.debug(
                    "[Snapshot] Skipping RCON quiesce because game server is not running."
                )
            else:
                try:
                    if not rcon_client.is_connected:
                        await rcon_client.connect()
                    use_rcon = True
                except RconError as exc:
                    if self._game_server is not None and self._game_server.is_running():
                        self._log.warning(
                            "[Snapshot] RCON connect failed (%s); falling back to stdin quiesce.",
                            exc,
                        )
                    else:
                        raise SnapshotError(f"RCON connect failed: {exc}") from exc

        t0 = time.monotonic()
        if use_rcon and rcon_client is not None:
            save_off_attempted = False
            try:
                save_off_attempted = True
                await rcon_client.save_off()
                await rcon_client.save_all_flush(timeout=self._flush_timeout)
                staged = await anyio.to_thread.run_sync(
                    lambda: self._stage_dirty_files_sync(
                        expected_epoch=expected_epoch,
                        allow_mass_delete=allow_mass_delete,
                    )
                )
            finally:
                with anyio.CancelScope(shield=True):
                    if save_off_attempted:
                        try:
                            await rcon_client.save_on()
                        except Exception as exc:
                            self._log.error(
                                "[Snapshot] Failed to re-enable save-on via RCON: %s",
                                exc,
                            )
                    if owns_rcon:
                        with contextlib.suppress(Exception):
                            await rcon_client.close()
            return staged, max(0.0, time.monotonic() - t0)

        if self._game_server is not None and self._game_server.is_running():
            save_off_attempted = False
            try:
                save_off_attempted = True
                save_off_ok = await self._game_server.save_off()
                if not save_off_ok:
                    raise SnapshotError(
                        "Failed to disable Minecraft auto-save (save-off) via stdin "
                        "before snapshot."
                    )
                flushed_ok = await self._game_server.flush_save_via_stdin(
                    timeout=self._flush_timeout
                )
                if not flushed_ok:
                    raise SnapshotError(
                        "Failed to flush Minecraft world save (save-all flush) via stdin "
                        "before snapshot."
                    )
                staged = await anyio.to_thread.run_sync(
                    lambda: self._stage_dirty_files_sync(
                        expected_epoch=expected_epoch,
                        allow_mass_delete=allow_mass_delete,
                    )
                )
            finally:
                with anyio.CancelScope(shield=True):
                    if save_off_attempted:
                        try:
                            await self._game_server.save_on()
                        except Exception as exc:
                            self._log.error(
                                "[Snapshot] Failed to re-enable save-on via stdin: %s", exc
                            )
            return staged, max(0.0, time.monotonic() - t0)

        staged = await anyio.to_thread.run_sync(
            lambda: self._stage_dirty_files_sync(
                expected_epoch=expected_epoch,
                allow_mass_delete=allow_mass_delete,
            )
        )
        return staged, max(0.0, time.monotonic() - t0)

    def _plan_upload_batches(
        self,
        missing_hashes: list[str],
        staged_blob_sizes: dict[str, int],
    ) -> list[list[str]]:
        """Partition missing blob hashes into batches bounded by target/wire/raw/frame limits."""
        batches: list[list[str]] = []
        current: list[str] = []
        current_bytes = PHB1_HEADER_STRUCT.size
        current_raw = 0
        target = self._upload_batch_target_bytes

        for b_hash in missing_hashes:
            raw_size = staged_blob_sizes.get(b_hash, 0)
            frame_est = PHB1_FRAME_STRUCT.size + raw_size
            if current and (
                len(current) >= MAX_PHB1_FRAMES
                or current_bytes + frame_est > target
                or current_raw + raw_size > DEFAULT_MAX_BATCH_RAW_BYTES
            ):
                batches.append(current)
                current = []
                current_bytes = PHB1_HEADER_STRUCT.size
                current_raw = 0
            current.append(b_hash)
            current_bytes += frame_est
            current_raw += raw_size

        if current:
            batches.append(current)
        return batches

    @staticmethod
    def _load_outbox_batch(
        stage_dir: Path,
        batch_hashes: list[str],
        compress_hints: dict[str, bool],
    ) -> list[tuple[str, bytes, bool]]:
        return [
            (
                h,
                _read_outbox_blob(stage_dir, h),
                compress_hints.get(h, False),
            )
            for h in batch_hashes
        ]

    async def take_snapshot(
        self,
        token: str,
        *,
        expected_epoch: int,
        note: str = "",
        allow_mass_delete: bool = False,
        force: bool = False,
    ) -> SnapshotResult:
        """Execute a complete pre-checked, quiesced, dirty-only snapshot and commit."""
        if (
            isinstance(expected_epoch, bool)
            or not isinstance(expected_epoch, int)
            or expected_epoch < 0
        ):
            raise ValueError("expected_epoch must be a non-negative integer.")

        # 1. Pre-flight guards strictly BEFORE save-off!
        await anyio.to_thread.run_sync(self._check_disk_margin_sync)
        await self._probe_coordinator()

        # 2. Short copy-only quiesce window with shielded save-on.
        staged, quiesce_seconds = await self._stage_with_quiesce(
            expected_epoch=expected_epoch,
            allow_mass_delete=allow_mass_delete,
        )

        # 3. Skip empty no-op commits once an initial snapshot exists.
        if not staged.dirty_specs and not staged.deleted and not force and self._base_rev > 0:
            await anyio.to_thread.run_sync(_remove_dir_quietly, staged.stage_dir)
            self._file_cache = staged.all_entries
            return SnapshotResult(
                committed=False,
                summary=None,
                changed_files=0,
                deleted_files=0,
                staged_blobs=0,
                uploaded_blobs=0,
                uploaded_bytes=0,
                raw_bytes_equivalent=0,
                quiesce_seconds=quiesce_seconds,
            )

        # 4. Async deduplicated PHB1 batch upload + commit outside save-off window.
        try:
            candidate_hashes = sorted(staged.staged_blob_sizes.keys())
            missing: list[str] = []
            find_fn: Any = self._coordinator.find_missing_blobs
            find_accepts_epoch = False
            with contextlib.suppress(TypeError, ValueError):
                find_sig = inspect.signature(find_fn)
                find_accepts_epoch = "expected_epoch" in find_sig.parameters or any(
                    p.kind is inspect.Parameter.VAR_KEYWORD for p in find_sig.parameters.values()
                )
            for start in range(0, len(candidate_hashes), MAX_BLOBS_MISSING_REQUEST):
                chunk = candidate_hashes[start : start + MAX_BLOBS_MISSING_REQUEST]
                resp = (
                    await find_fn(chunk, token, expected_epoch=expected_epoch)
                    if find_accepts_epoch
                    else await self._coordinator.find_missing_blobs(chunk, token)
                )
                missing.extend(resp.missing)

            # Deduplicate while preserving deterministic order.
            seen_missing: set[str] = set()
            unique_missing: list[str] = []
            for item in missing:
                if item not in seen_missing and item in staged.staged_blob_sizes:
                    seen_missing.add(item)
                    unique_missing.append(item)

            uploaded_bytes = 0
            uploaded_blobs = 0
            for batch_hashes in self._plan_upload_batches(unique_missing, staged.staged_blob_sizes):
                items = await anyio.to_thread.run_sync(
                    self._load_outbox_batch,
                    staged.stage_dir,
                    batch_hashes,
                    staged.compress_hints,
                )
                upload_resp = await self._coordinator.upload_blob_batch(
                    items,
                    token,
                    expected_epoch=expected_epoch,
                )
                uploaded_blobs += len(items)
                uploaded_bytes += (
                    upload_resp.wire_bytes
                    if upload_resp.wire_bytes > 0
                    else sum(len(raw) for _, raw, _ in items)
                )

            commit_req = SnapshotCommitRequest(
                expected_epoch=expected_epoch,
                base_rev=self._base_rev,
                files=staged.dirty_specs,
                deleted=staged.deleted,
                raw_bytes_equivalent=staged.raw_bytes_equivalent,
                uploaded_bytes=uploaded_bytes,
                note=note,
            )
            summary = await self._coordinator.commit_snapshot(commit_req, token)
        except EpochStaleError:
            backup_dir = await anyio.to_thread.run_sync(
                self._archive_conflict_outbox_sync,
                staged.stage_dir,
                expected_epoch,
            )
            self._log.warning(
                "[Snapshot] Preserved stale-epoch outbox under %s without deleting user data.",
                backup_dir,
            )
            raise
        except BaseException:
            await anyio.to_thread.run_sync(_remove_dir_quietly, staged.stage_dir)
            raise

        await anyio.to_thread.run_sync(_remove_dir_quietly, staged.stage_dir)
        self._base_rev = summary.rev
        self._file_cache = staged.all_entries
        return SnapshotResult(
            committed=True,
            summary=summary,
            changed_files=len(staged.dirty_specs),
            deleted_files=len(staged.deleted),
            staged_blobs=len(staged.staged_blob_sizes),
            uploaded_blobs=uploaded_blobs,
            uploaded_bytes=uploaded_bytes,
            raw_bytes_equivalent=staged.raw_bytes_equivalent,
            quiesce_seconds=quiesce_seconds,
        )


__all__ = [
    "DEFAULT_DISK_MARGIN_MB",
    "DEFAULT_UPLOAD_BATCH_TARGET_BYTES",
    "MASS_DELETE_MIN_PREVIOUS_FILES",
    "MASS_DELETE_THRESHOLD_RATIO",
    "RACY_SECOND_WINDOW",
    "VOLATILE_READ_MAX_ATTEMPTS",
    "MassDeleteGuardError",
    "SnapshotDiskSpaceError",
    "SnapshotError",
    "SnapshotManager",
    "SnapshotResult",
    "VolatileFileMutationError",
    "compute_logical_spec_digest",
    "is_compressible_text_path",
    "is_volatile_mc3208_path",
]
