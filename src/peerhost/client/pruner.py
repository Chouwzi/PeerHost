"""Strictly offline, safety-guarded Minecraft Anvil chunk pruner and ``.mca`` compactor.

Operates strictly offline against local world directories (Vanilla, Paper sibling
dimensions, modded dimensions, and Minecraft 26.1+ ``dimensions/<ns>/<dim>`` layouts)
with fail-closed protection against running servers, symlinks, corrupt payloads,
negative ``InhabitedTime`` (MC-304719), external ``.mcc`` chunks, cross-region neighbor
buffers, spawn radius, ``/forceload`` tickets, and high-deletion thresholds.
"""

from __future__ import annotations

import contextlib
import errno
import logging
import math
import os
import secrets
import stat
import sys
from collections.abc import Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Literal

from peerhost.shared.anvil import (
    DEFAULT_MAX_MCA_BYTES,
    SECTOR_BYTES,
    AnvilFormatError,
    SplitMcaResult,
    assemble_mca,
    is_mca_path,
    split_mca_chunks,
)
from peerhost.shared.files import unlink_quietly
from peerhost.shared.nbt_codec import (
    MAX_RAW_NBT_BYTES,
    NbtCodecError,
    decode_anvil_chunk_nbt,
    parse_chunk_prune_metadata,
    parse_chunk_tickets_forced,
    parse_entities_have_protected,
    parse_forced_chunks,
    parse_level_dat_spawn,
)
from peerhost.shared.paths import validate_mca_name, validate_mcc_name

try:
    import psutil as _psutil  # type: ignore[import-untyped]
except ImportError:  # pragma: no cover - optional when client extra is not installed
    _psutil = None

logger = logging.getLogger(__name__)

PruneMode = Literal["safe", "aggressive"]

_MAX_BUFFER_RADIUS: int = 64
_MAX_DISCOVERY_DEPTH: int = 6
_READ_CHUNK_BYTES: int = 256 * 1024
_JAVA_PROCESS_NAMES: frozenset[str] = frozenset({"java", "java.exe", "javaw", "javaw.exe"})
_SKIP_WALK_DIRS: frozenset[str] = frozenset(
    {
        ".git",
        "advancements",
        "backups",
        "cache",
        "cloudflared-tunnel",
        "config",
        "crash-reports",
        "data",
        "datapacks",
        "entities",
        "generated",
        "libraries",
        "logs",
        "mods",
        "peerhost_void_standby",
        "playerdata",
        "plugins",
        "poi",
        "region",
        "simplebackups",
        "stats",
        "versions",
    }
)

# High-precision vanilla player infrastructure blocks protected in aggressive mode
# (modded blocks outside the minecraft: namespace are always protected too).
_PROTECTED_VANILLA_BLOCKS: frozenset[str] = frozenset(
    {
        "minecraft:activator_rail",
        "minecraft:beacon",
        "minecraft:blue_ice",
        "minecraft:conduit",
        "minecraft:detector_rail",
        "minecraft:dragon_egg",
        "minecraft:end_gateway",
        "minecraft:end_portal",
        "minecraft:ender_chest",
        "minecraft:honey_block",
        "minecraft:lodestone",
        "minecraft:nether_portal",
        "minecraft:note_block",
        "minecraft:observer",
        "minecraft:piston",
        "minecraft:piston_head",
        "minecraft:powered_rail",
        "minecraft:redstone_block",
        "minecraft:redstone_lamp",
        "minecraft:respawn_anchor",
        "minecraft:scaffolding",
        "minecraft:slime_block",
        "minecraft:sticky_piston",
    }
)


class PrunerSafetyError(RuntimeError):
    """Raised when an offline safety invariant blocks pruning before any disk mutation."""


class _FileTooLargeError(ValueError):
    """Internal marker raised when a file exceeds its bounded read ceiling."""


@dataclass(frozen=True, slots=True)
class PruneOptions:
    """Configuration controlling offline Anvil chunk pruning and safety guards."""

    mode: PruneMode = "safe"
    max_inhabited_ticks: int = 0
    buffer_radius: int = 1
    spawn_protect_radius: int = 16
    max_delete_ratio: float = 0.90
    allow_high_delete: bool = False
    dry_run: bool = True
    ignore_stale_session_lock: bool = False

    def __post_init__(self) -> None:
        if self.mode not in ("safe", "aggressive"):
            raise ValueError(
                f"Unsupported prune mode {self.mode!r}; expected 'safe' or 'aggressive'."
            )
        if (
            isinstance(self.max_inhabited_ticks, bool)
            or not isinstance(self.max_inhabited_ticks, int)
            or self.max_inhabited_ticks < 0
        ):
            raise ValueError("max_inhabited_ticks must be a non-negative integer.")
        if self.mode == "safe" and self.max_inhabited_ticks > 0:
            raise ValueError(
                "max_inhabited_ticks > 0 requires mode='aggressive' "
                "(safe mode only prunes strictly uninhabited InhabitedTime == 0 chunks)."
            )
        if (
            isinstance(self.buffer_radius, bool)
            or not isinstance(self.buffer_radius, int)
            or not (0 <= self.buffer_radius <= _MAX_BUFFER_RADIUS)
        ):
            raise ValueError(f"buffer_radius must be an integer in 0..{_MAX_BUFFER_RADIUS}.")
        if (
            isinstance(self.spawn_protect_radius, bool)
            or not isinstance(self.spawn_protect_radius, int)
            or self.spawn_protect_radius < 0
        ):
            raise ValueError("spawn_protect_radius must be a non-negative integer.")
        if (
            isinstance(self.max_delete_ratio, bool)
            or not isinstance(self.max_delete_ratio, (int, float))
            or not math.isfinite(self.max_delete_ratio)
            or not (0.0 <= float(self.max_delete_ratio) <= 1.0)
        ):
            raise ValueError("max_delete_ratio must be a finite float in 0.0..1.0.")
        for flag_name in ("allow_high_delete", "dry_run", "ignore_stale_session_lock"):
            if not isinstance(getattr(self, flag_name), bool):
                raise ValueError(f"{flag_name} must be a boolean.")


@dataclass(frozen=True, slots=True)
class PruneDimensionStats:
    """Per-dimension chunk pruning and compaction statistics."""

    name: str
    root_dir: Path
    region_dir: Path
    regions_scanned: int
    regions_compacted: int
    regions_deleted: int
    regions_corrupt: int
    chunks_total: int
    chunks_kept: int
    chunks_deleted: int
    chunks_buffered: int
    mcc_deleted: int
    bytes_before: int
    bytes_after: int

    @property
    def bytes_saved(self) -> int:
        """Total bytes reclaimed (or planned to be reclaimed in dry-run) for this dimension."""
        return max(0, self.bytes_before - self.bytes_after)


@dataclass(frozen=True, slots=True)
class PruneReport:
    """Aggregate report returned by :func:`prune_world_offline` across all dimensions."""

    world_dir: Path
    mode: PruneMode
    dry_run: bool
    dimensions: tuple[PruneDimensionStats, ...]
    regions_scanned: int
    regions_compacted: int
    regions_deleted: int
    regions_corrupt: int
    chunks_total: int
    chunks_kept: int
    chunks_deleted: int
    chunks_buffered: int
    mcc_deleted: int
    bytes_before: int
    bytes_after: int
    delete_ratio: float
    exceeds_max_delete_ratio: bool

    @property
    def bytes_saved(self) -> int:
        """Total bytes reclaimed (or planned to be reclaimed in dry-run) across all dimensions."""
        return max(0, self.bytes_before - self.bytes_after)


# ---------------------------------------------------------------------------
# Internal planning records
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class _DiscoveredDimension:
    name: str
    root_dir: Path
    region_dir: Path
    entities_dir: Path
    poi_dir: Path
    level_dat_candidates: tuple[Path, ...]
    data_roots: tuple[Path, ...]


_FileStatFingerprint = tuple[int, int, int, int]
_HeldLockInfo = tuple[int, int]


@dataclass(frozen=True, slots=True)
class _RegionMeta:
    rx: int
    rz: int
    path: Path
    raw_size: int
    compacted_size: int
    is_empty: bool
    slot_sectors: dict[int, int]
    stat_fp: _FileStatFingerprint


@dataclass(frozen=True, slots=True)
class _AuxRegionMeta:
    path: Path
    raw_size: int
    slot_sectors: dict[int, int]
    stat_fp: _FileStatFingerprint


_McaAction = Literal["keep", "compact", "delete"]


@dataclass(frozen=True, slots=True)
class _PlannedMcaMutation:
    path: Path
    action: _McaAction
    deleted_slot_indices: frozenset[int]
    expected_stat: _FileStatFingerprint | None = None


@dataclass(frozen=True, slots=True)
class _DimensionPlan:
    stats: PruneDimensionStats
    mca_mutations: tuple[_PlannedMcaMutation, ...]
    mccs_to_delete: tuple[tuple[Path, _FileStatFingerprint], ...]


# ---------------------------------------------------------------------------
# Low-level symlink-safe & atomic I/O helpers
# ---------------------------------------------------------------------------


def _stat_fingerprint(st: os.stat_result) -> _FileStatFingerprint:
    return (st.st_dev, st.st_ino, st.st_mtime_ns, st.st_size)


def _assert_not_symlink(path: Path, *, label: str) -> None:
    try:
        if path.is_symlink():
            raise PrunerSafetyError(f"Refusing symlinked {label}: {path}")
    except PrunerSafetyError:
        raise
    except OSError as exc:
        raise PrunerSafetyError(f"Unable to inspect {label} at {path}: {exc}") from exc


def _assert_world_dir_no_symlink(world_dir: Path) -> None:
    """Reject symlinked ``world_dir`` and symlinked intermediate relative segments before ``..``."""
    _assert_not_symlink(world_dir, label="world directory")
    if not world_dir.is_absolute() and ".." in world_dir.parts:
        prefix = Path()
        for part in world_dir.parts:
            if part in ("", "."):
                continue
            if part == "..":
                break
            prefix = prefix / part
            _assert_not_symlink(prefix, label="world directory component")


def _verify_unchanged_before_mutation(
    path: Path,
    expected_stat: _FileStatFingerprint | None,
    *,
    label: str,
) -> None:
    """Verify ``path`` is a regular non-symlink file whose stat still matches ``expected_stat``."""
    _assert_not_symlink(path, label=label)
    if expected_stat is None:
        return
    try:
        st = path.lstat()
    except FileNotFoundError as exc:
        raise PrunerSafetyError(
            f"Refusing to mutate {label} modified concurrently since scan (removed): {path}"
        ) from exc
    except OSError as exc:
        raise PrunerSafetyError(f"Unable to inspect {label} at {path}: {exc}") from exc

    if stat.S_ISLNK(st.st_mode):
        raise PrunerSafetyError(f"Refusing symlinked {label}: {path}")
    if not stat.S_ISREG(st.st_mode):
        raise PrunerSafetyError(f"Refusing non-regular {label}: {path}")
    if _stat_fingerprint(st) != expected_stat:
        raise PrunerSafetyError(
            f"Refusing to mutate {label} modified concurrently since scan: {path}"
        )


def _read_file_nofollow_with_stat(
    path: Path,
    *,
    max_bytes: int,
    label: str,
) -> tuple[bytes, _FileStatFingerprint]:
    """Read a regular non-symlink file via ``O_NOFOLLOW`` and return ``(data, stat_fp)``."""
    _assert_not_symlink(path, label=label)
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_NONBLOCK", 0)
        | getattr(os, "O_BINARY", 0)
    )
    try:
        fd = os.open(os.fspath(path), flags)
    except OSError as exc:
        if exc.errno == errno.ELOOP:
            raise PrunerSafetyError(f"Refusing symlinked {label}: {path}") from exc
        raise

    try:
        st_before = os.fstat(fd)
        if not stat.S_ISREG(st_before.st_mode):
            raise PrunerSafetyError(f"Refusing non-regular {label}: {path}")
        if st_before.st_size > max_bytes:
            raise _FileTooLargeError(
                f"{label} {path} size {st_before.st_size} exceeds maximum "
                f"allowed {max_bytes} bytes."
            )
        chunks: list[bytes] = []
        total = 0
        while True:
            piece = os.read(fd, min(_READ_CHUNK_BYTES, max_bytes - total + 1))
            if not piece:
                break
            total += len(piece)
            if total > max_bytes:
                raise _FileTooLargeError(
                    f"{label} {path} grew beyond maximum allowed {max_bytes} bytes."
                )
            chunks.append(piece)
        st_after = os.fstat(fd)
        fp_before = _stat_fingerprint(st_before)
        if _stat_fingerprint(st_after) != fp_before:
            raise PrunerSafetyError(f"{label} modified concurrently while reading: {path}")
        return b"".join(chunks), fp_before
    finally:
        os.close(fd)


def _read_file_nofollow(path: Path, *, max_bytes: int, label: str) -> bytes:
    """Read a regular non-symlink file bounded at ``max_bytes`` using ``O_NOFOLLOW``."""
    data, _ = _read_file_nofollow_with_stat(path, max_bytes=max_bytes, label=label)
    return data


def _fsync_directory_best_effort(directory: Path) -> None:
    if sys.platform == "win32":
        return
    flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    try:
        dir_fd = os.open(os.fspath(directory), flags)
    except OSError:
        return
    try:
        with contextlib.suppress(OSError):
            os.fsync(dir_fd)
    finally:
        os.close(dir_fd)


def _atomic_write_nofollow(
    target: Path,
    data: bytes,
    *,
    expected_stat: _FileStatFingerprint | None = None,
) -> None:
    """Atomically replace ``target`` via ``O_NOFOLLOW`` temp file, ``fsync``, and replace."""
    parent = target.parent
    _assert_not_symlink(parent, label="region directory")
    _verify_unchanged_before_mutation(target, expected_stat, label=".mca file")

    tmp_path = parent / f".ph-prune-{secrets.token_hex(8)}.tmp"
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | getattr(os, "O_NOFOLLOW", 0)
        | getattr(os, "O_BINARY", 0)
    )
    fd: int | None = None
    try:
        fd = os.open(os.fspath(tmp_path), flags, 0o600)
        view = memoryview(data)
        written = 0
        total = len(view)
        while written < total:
            step = os.write(fd, view[written:])
            if step <= 0:
                raise OSError(f"Short write while compacting {target}")
            written += step
        os.fsync(fd)
        os.close(fd)
        fd = None

        _verify_unchanged_before_mutation(target, expected_stat, label=".mca file")
        os.replace(tmp_path, target)
        _fsync_directory_best_effort(parent)
    except BaseException:
        if fd is not None:
            with contextlib.suppress(OSError):
                os.close(fd)
        unlink_quietly(tmp_path)
        raise


def _safe_unlink(
    path: Path,
    *,
    label: str,
    expected_stat: _FileStatFingerprint | None = None,
) -> None:
    """Unlink ``path`` only after verifying it is regular, non-symlink, and unchanged."""
    if expected_stat is not None:
        _verify_unchanged_before_mutation(path, expected_stat, label=label)
        path.unlink()
        return

    _assert_not_symlink(path, label=label)
    try:
        st = path.lstat()
    except FileNotFoundError:
        return
    if stat.S_ISLNK(st.st_mode):
        raise PrunerSafetyError(f"Refusing to unlink symlinked {label}: {path}")
    if not stat.S_ISREG(st.st_mode):
        raise PrunerSafetyError(f"Refusing to unlink non-regular {label}: {path}")
    path.unlink()


# ---------------------------------------------------------------------------
# Strict offline lock & process verification
# ---------------------------------------------------------------------------


def _release_posix_lock(fd: int, *, flock_acquired: bool, lockf_acquired: bool) -> None:
    if sys.platform != "win32":
        import fcntl

        if lockf_acquired:
            with contextlib.suppress(OSError):
                fcntl.lockf(fd, fcntl.LOCK_UN)
        if flock_acquired:
            with contextlib.suppress(OSError):
                fcntl.flock(fd, fcntl.LOCK_UN)
    with contextlib.suppress(OSError):
        os.close(fd)


def _release_win32_lock(fd: int, *, locked: bool) -> None:
    if sys.platform == "win32":
        import msvcrt

        if locked:
            with contextlib.suppress(OSError):
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
    with contextlib.suppress(OSError):
        os.close(fd)


def _probe_session_lock(
    lock_path: Path,
    *,
    ignore_stale: bool,
    hold_stack: contextlib.ExitStack | None = None,
) -> _HeldLockInfo | None:
    """Verify ``session.lock`` is absent, or unlocked when ``ignore_stale=True``.

    When ``hold_stack`` is provided and an unlocked stale ``session.lock`` exists,
    keeps the non-truncating exclusive lock held in ``hold_stack`` until exit.
    """
    _assert_not_symlink(lock_path, label="session.lock")
    try:
        st = lock_path.lstat()
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise PrunerSafetyError(f"Unable to inspect session.lock at {lock_path}: {exc}") from exc

    if stat.S_ISLNK(st.st_mode):
        raise PrunerSafetyError(f"Refusing symlinked session.lock: {lock_path}")
    if not stat.S_ISREG(st.st_mode):
        raise PrunerSafetyError(f"Refusing non-regular session.lock: {lock_path}")

    if not ignore_stale:
        raise PrunerSafetyError(
            f"Refusing to prune while session.lock exists at {lock_path}. "
            "Stop the Minecraft server first, or pass ignore_stale_session_lock=True "
            "(--ignore-stale-lock) only if an unlocked stale lock remains after a crash."
        )

    if sys.platform != "win32":
        import fcntl

        nofollow = getattr(os, "O_NOFOLLOW", 0)
        nonblock = getattr(os, "O_NONBLOCK", 0)
        read_only = False
        try:
            fd = os.open(os.fspath(lock_path), os.O_RDWR | nofollow | nonblock)
        except PermissionError:
            read_only = True
            try:
                fd = os.open(os.fspath(lock_path), os.O_RDONLY | nofollow | nonblock)
            except OSError as exc:
                raise PrunerSafetyError(
                    f"Unable to probe session.lock at {lock_path}: {exc}"
                ) from exc
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise PrunerSafetyError(f"Refusing symlinked session.lock: {lock_path}") from exc
            raise PrunerSafetyError(f"Unable to probe session.lock at {lock_path}: {exc}") from exc

        flock_acquired = False
        lockf_acquired = False
        transferred = False
        try:
            fd_st = os.fstat(fd)
            if not stat.S_ISREG(fd_st.st_mode):
                raise PrunerSafetyError(f"Refusing non-regular session.lock: {lock_path}")
            # Test BOTH BSD flock and POSIX lockf/F_SETLK (Java FileChannel.tryLock).
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                flock_acquired = True
            except OSError as exc:
                raise PrunerSafetyError(
                    f"session.lock is actively locked by a running process: {lock_path}"
                ) from exc
            try:
                lockf_mode = fcntl.LOCK_SH if read_only else fcntl.LOCK_EX
                fcntl.lockf(fd, lockf_mode | fcntl.LOCK_NB)
                lockf_acquired = True
            except OSError as exc:
                raise PrunerSafetyError(
                    f"session.lock is actively locked by a running process: {lock_path}"
                ) from exc

            dev_ino = (fd_st.st_dev, fd_st.st_ino)
            if hold_stack is not None:
                hold_stack.callback(
                    _release_posix_lock,
                    fd,
                    flock_acquired=flock_acquired,
                    lockf_acquired=lockf_acquired,
                )
                transferred = True
            return dev_ino
        finally:
            if not transferred:
                _release_posix_lock(
                    fd,
                    flock_acquired=flock_acquired,
                    lockf_acquired=lockf_acquired,
                )
    else:
        import msvcrt

        flags = os.O_RDWR | getattr(os, "O_BINARY", 0)
        try:
            fd = os.open(os.fspath(lock_path), flags)
        except OSError as exc:
            raise PrunerSafetyError(
                f"session.lock is actively locked or inaccessible: {lock_path}"
            ) from exc

        locked = False
        transferred = False
        try:
            fd_st = os.fstat(fd)
            if not stat.S_ISREG(fd_st.st_mode):
                raise PrunerSafetyError(f"Refusing non-regular session.lock: {lock_path}")
            os.lseek(fd, 0, os.SEEK_SET)
            try:
                msvcrt.locking(fd, msvcrt.LK_NBLCK, 1)
                locked = True
            except OSError as exc:
                raise PrunerSafetyError(
                    f"session.lock is actively locked by a running process: {lock_path}"
                ) from exc

            dev_ino = (fd_st.st_dev, fd_st.st_ino)
            if hold_stack is not None:
                hold_stack.callback(_release_win32_lock, fd, locked=locked)
                transferred = True
            return dev_ino
        finally:
            if not transferred:
                _release_win32_lock(fd, locked=locked)


def _reverify_locks_before_apply(
    lock_roots: Sequence[Path],
    held_locks: dict[Path, _HeldLockInfo],
) -> None:
    """Re-verify offline lock and Java invariants right before Pass 3 mutates disk."""
    for lock_root in lock_roots:
        lock_path = lock_root / "session.lock"
        _assert_not_symlink(lock_path, label="session.lock")
        held_dev_ino = held_locks.get(lock_root.resolve())
        if held_dev_ino is not None:
            try:
                st = lock_path.lstat()
            except OSError as exc:
                raise PrunerSafetyError(
                    f"Held session.lock disappeared or became unreadable before apply: {lock_path}"
                ) from exc
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
                raise PrunerSafetyError(
                    f"Held session.lock replaced by non-regular entry before apply: {lock_path}"
                )
            if (st.st_dev, st.st_ino) != held_dev_ino:
                raise PrunerSafetyError(
                    f"Held session.lock was replaced concurrently before apply: {lock_path}"
                )
        else:
            try:
                lock_path.lstat()
            except FileNotFoundError:
                pass
            except OSError as exc:
                raise PrunerSafetyError(
                    f"Unable to re-check session.lock at {lock_path}: {exc}"
                ) from exc
            else:
                raise PrunerSafetyError(
                    f"Refusing to apply prune: session.lock appeared during scan at {lock_path}."
                )
    _check_running_java_processes(lock_roots)


def _check_running_java_processes(root_dirs: Sequence[Path]) -> None:
    """Refuse pruning if any running Java process holds an open file under ``root_dirs``."""
    if _psutil is None:
        return
    resolved_roots: list[Path] = []
    for root in root_dirs:
        try:
            resolved_roots.append(root.resolve())
        except OSError:
            continue
    if not resolved_roots:
        return

    proc_errors = (_psutil.NoSuchProcess, _psutil.AccessDenied, _psutil.ZombieProcess, OSError)
    try:
        iterator = _psutil.process_iter(["pid", "name"])
    except OSError:
        return

    for proc in iterator:
        try:
            raw_name = proc.info.get("name")
            name = str(raw_name).strip().lower() if raw_name else ""
            if name not in _JAVA_PROCESS_NAMES:
                continue
            open_files = proc.open_files()
        except proc_errors:
            continue

        for opened in open_files:
            opened_str = getattr(opened, "path", None)
            if not opened_str:
                continue
            try:
                opened_path = Path(opened_str).resolve()
            except OSError:
                continue
            for root in resolved_roots:
                if opened_path == root or opened_path.is_relative_to(root):
                    raise PrunerSafetyError(
                        f"Refusing to prune while Java process (pid={proc.pid}) "
                        f"holds world file open: {opened_str}"
                    )


# ---------------------------------------------------------------------------
# Dimension discovery & metadata parsing
# ---------------------------------------------------------------------------


def _looks_like_paper_sibling_world(candidate: Path) -> bool:
    """Return ``True`` if ``candidate`` is a non-symlink Paper sibling dimension root."""
    _assert_not_symlink(candidate, label="Paper sibling dimension directory")
    if not candidate.is_dir():
        return False
    markers = ("session.lock", "level.dat", "region", "DIM-1", "DIM1", "dimensions")
    found = False
    for marker in markers:
        marker_path = candidate / marker
        _assert_not_symlink(marker_path, label=f"Paper sibling entry ({marker})")
        if marker_path.exists():
            found = True
    return found


def _walk_dimension_tree(
    tree_root: Path,
    *,
    anchor_world: Path,
    paper_sibling_name: str | None,
    discovered: list[_DiscoveredDimension],
    seen_region_dirs: set[Path],
    lock_roots: list[Path],
) -> None:
    """Walk ``tree_root`` without following symlinks and collect dimensions with ``region/``."""
    lock_roots.append(tree_root)

    def _visit(current: Path, depth: int) -> None:
        _assert_not_symlink(current, label="world directory")
        # Check well-known dimension subdirectories/files for symlinks immediately
        # (including dangling symlinks that is_dir() would miss).
        for child_name in ("session.lock", "level.dat", "region", "entities", "poi", "data"):
            _assert_not_symlink(current / child_name, label=f"world entry ({child_name})")

        if (current / "session.lock").exists():
            lock_roots.append(current)

        region_dir = current / "region"
        if region_dir.is_dir():
            resolved_region = region_dir.resolve()
            if resolved_region not in seen_region_dirs:
                seen_region_dirs.add(resolved_region)
                lock_roots.append(current)

                if paper_sibling_name is not None:
                    if current == tree_root:
                        dim_name = paper_sibling_name
                        lvl_candidates: tuple[Path, ...] = (current / "level.dat",)
                        data_roots: tuple[Path, ...] = (current,)
                    else:
                        rel = current.relative_to(tree_root).as_posix()
                        dim_name = f"{paper_sibling_name}/{rel}"
                        lvl_candidates = (current / "level.dat", tree_root / "level.dat")
                        data_roots = (current, tree_root)
                elif current == anchor_world:
                    dim_name = "overworld"
                    lvl_candidates = (anchor_world / "level.dat",)
                    data_roots = (anchor_world,)
                else:
                    rel = current.relative_to(anchor_world).as_posix()
                    dim_name = rel
                    if rel == "dimensions/minecraft/overworld" or rel.endswith(
                        "/dimensions/minecraft/overworld"
                    ):
                        owner_world = current.parents[2]
                        lvl_candidates = (current / "level.dat", owner_world / "level.dat")
                        data_roots = (current, owner_world)
                    elif (
                        current.name in ("DIM-1", "DIM1")
                        and current.parent != anchor_world
                        and not (current.parent / "region").is_dir()
                    ):
                        # Paper world_nether/DIM-1 or world_the_end/DIM1 scanned under server root.
                        lvl_candidates = (current / "level.dat", current.parent / "level.dat")
                        data_roots = (current, current.parent)
                    else:
                        lvl_candidates = (current / "level.dat",)
                        data_roots = (current,)

                discovered.append(
                    _DiscoveredDimension(
                        name=dim_name,
                        root_dir=current,
                        region_dir=region_dir,
                        entities_dir=current / "entities",
                        poi_dir=current / "poi",
                        level_dat_candidates=lvl_candidates,
                        data_roots=data_roots,
                    )
                )

        if depth >= _MAX_DISCOVERY_DEPTH:
            return

        try:
            entries = sorted(os.scandir(current), key=lambda e: e.name)
        except OSError as exc:
            raise PrunerSafetyError(f"Unable to scan directory {current}: {exc}") from exc

        for entry in entries:
            if entry.name in _SKIP_WALK_DIRS:
                # Symlinks for region/entities/poi/data were already checked above.
                continue
            entry_path = Path(entry.path)
            if entry.is_symlink():
                # Reject any symlinked dimension directory or .mca/.mcc/.dat/.lock entry.
                if (
                    entry_path.is_dir()
                    or entry.name.lower().endswith((".mca", ".mcc", ".dat", ".lock"))
                    or entry.name in ("DIM-1", "DIM1", "dimensions")
                    or depth >= 1
                ):
                    raise PrunerSafetyError(f"Refusing symlink inside world tree: {entry_path}")
                continue
            if entry.is_dir(follow_symlinks=False):
                _visit(entry_path, depth + 1)

    _visit(tree_root, 0)


def _discover_dimensions(
    world_dir: Path,
    *,
    resolved_world: Path | None = None,
) -> tuple[list[_DiscoveredDimension], list[Path]]:
    """Discover Vanilla, Paper, modded, and MC 26.1+ dimensions without following symlinks."""
    discovered: list[_DiscoveredDimension] = []
    seen_region_dirs: set[Path] = set()
    lock_roots: list[Path] = []

    _walk_dimension_tree(
        world_dir,
        anchor_world=world_dir,
        paper_sibling_name=None,
        discovered=discovered,
        seen_region_dirs=seen_region_dirs,
        lock_roots=lock_roots,
    )

    # Paper / Spigot sibling dimensions: <world>_nether and <world>_the_end in the same parent.
    # Resolve from canonical_world so relative/dot paths (Path("."), Path("sub/..")) work.
    canonical_world = world_dir.resolve() if resolved_world is None else resolved_world
    base_name = canonical_world.name
    parent_dir = canonical_world.parent
    if (
        parent_dir != canonical_world
        and base_name
        and base_name not in (".", "..")
        and not base_name.endswith(("_nether", "_the_end"))
    ):
        for suffix in ("_nether", "_the_end"):
            sibling = parent_dir / f"{base_name}{suffix}"
            if _looks_like_paper_sibling_world(sibling):
                _walk_dimension_tree(
                    sibling,
                    anchor_world=world_dir,
                    paper_sibling_name=sibling.name,
                    discovered=discovered,
                    seen_region_dirs=seen_region_dirs,
                    lock_roots=lock_roots,
                )

    # Deduplicate lock_roots preserving order.
    deduped_locks: list[Path] = []
    seen_locks: set[Path] = set()
    for root in lock_roots:
        resolved = root.resolve()
        if resolved not in seen_locks:
            seen_locks.add(resolved)
            deduped_locks.append(root)

    discovered.sort(key=lambda d: d.name)
    return discovered, deduped_locks


def _load_dimension_metadata(
    dim: _DiscoveredDimension,
    *,
    spawn_protect_radius: int,
) -> tuple[tuple[int, int] | None, set[tuple[int, int]]]:
    """Load spawn chunk and forced chunks for ``dim``, rejecting symlinks and corrupt metadata."""
    # Always verify level.dat candidates are not symlinks or special files (e.g. FIFOs).
    level_dat_path: Path | None = None
    for cand in dim.level_dat_candidates:
        _assert_not_symlink(cand, label="level.dat")
        try:
            st_cand = cand.lstat()
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise PrunerSafetyError(
                f"Fail-closed abort: unable to inspect level.dat at {cand}: {exc}"
            ) from exc
        if not stat.S_ISREG(st_cand.st_mode):
            raise PrunerSafetyError(f"Refusing non-regular level.dat: {cand}")
        if level_dat_path is None:
            level_dat_path = cand

    spawn_chunk: tuple[int, int] | None = None
    if spawn_protect_radius > 0 and level_dat_path is not None:
        try:
            raw_level = _read_file_nofollow(
                level_dat_path, max_bytes=MAX_RAW_NBT_BYTES, label="level.dat"
            )
            spawn_chunk = parse_level_dat_spawn(raw_level)
        except (NbtCodecError, _FileTooLargeError, OSError) as exc:
            raise PrunerSafetyError(
                f"Fail-closed abort: unable to parse level.dat at {level_dat_path}: {exc}"
            ) from exc

    forced_chunks: set[tuple[int, int]] = set()
    seen_data_files: set[Path] = set()

    for data_root in dim.data_roots:
        data_dir = data_root / "data"
        _assert_not_symlink(data_dir, label="data directory")
        if not data_dir.is_dir():
            continue

        search_dirs: list[Path] = [data_dir]
        mc_subdir = data_dir / "minecraft"
        _assert_not_symlink(mc_subdir, label="data/minecraft directory")
        if mc_subdir.is_dir():
            search_dirs.append(mc_subdir)

        for folder in search_dirs:
            chunks_dat = folder / "chunks.dat"
            _assert_not_symlink(chunks_dat, label="chunks.dat")
            try:
                st_cd: os.stat_result | None = chunks_dat.lstat()
            except FileNotFoundError:
                st_cd = None
            except OSError as exc:
                raise PrunerSafetyError(
                    f"Fail-closed abort: unable to inspect chunks.dat at {chunks_dat}: {exc}"
                ) from exc
            if st_cd is not None:
                if not stat.S_ISREG(st_cd.st_mode):
                    raise PrunerSafetyError(f"Refusing non-regular chunks.dat: {chunks_dat}")
                resolved_cd = chunks_dat.resolve()
                if resolved_cd not in seen_data_files:
                    seen_data_files.add(resolved_cd)
                    try:
                        raw_cd = _read_file_nofollow(
                            chunks_dat, max_bytes=MAX_RAW_NBT_BYTES, label="chunks.dat"
                        )
                        forced_chunks.update(parse_forced_chunks(raw_cd))
                    except (NbtCodecError, _FileTooLargeError, OSError) as exc:
                        raise PrunerSafetyError(
                            f"Fail-closed abort: unable to parse chunks.dat at {chunks_dat}: {exc}"
                        ) from exc

            tickets_dat = folder / "chunk_tickets.dat"
            _assert_not_symlink(tickets_dat, label="chunk_tickets.dat")
            try:
                st_td: os.stat_result | None = tickets_dat.lstat()
            except FileNotFoundError:
                st_td = None
            except OSError as exc:
                raise PrunerSafetyError(
                    f"Fail-closed abort: unable to inspect chunk_tickets.dat at "
                    f"{tickets_dat}: {exc}"
                ) from exc
            if st_td is not None:
                if not stat.S_ISREG(st_td.st_mode):
                    raise PrunerSafetyError(
                        f"Refusing non-regular chunk_tickets.dat: {tickets_dat}"
                    )
                resolved_td = tickets_dat.resolve()
                if resolved_td not in seen_data_files:
                    seen_data_files.add(resolved_td)
                    try:
                        raw_td = _read_file_nofollow(
                            tickets_dat, max_bytes=MAX_RAW_NBT_BYTES, label="chunk_tickets.dat"
                        )
                        forced_chunks.update(parse_chunk_tickets_forced(raw_td))
                    except (NbtCodecError, _FileTooLargeError, OSError) as exc:
                        raise PrunerSafetyError(
                            f"Fail-closed abort: unable to parse chunk_tickets.dat at "
                            f"{tickets_dat}: {exc}"
                        ) from exc

    return spawn_chunk, forced_chunks


# ---------------------------------------------------------------------------
# Protection predicates & Anvil directory scanning
# ---------------------------------------------------------------------------


def _is_protected_palette_block(block_id: str) -> bool:
    """Return ``True`` for player-critical vanilla blocks or any non-``minecraft:`` modded block."""
    lowered = block_id.strip().lower()
    if not lowered:
        return False
    if ":" in lowered:
        namespace, _local = lowered.split(":", 1)
        if namespace != "minecraft":
            return True
        normalized = lowered
    else:
        normalized = f"minecraft:{lowered}"
    return normalized in _PROTECTED_VANILLA_BLOCKS


def _scan_anvil_dir(
    directory: Path,
    *,
    label: str,
) -> tuple[dict[tuple[int, int], Path], dict[tuple[int, int], Path]]:
    """Index valid ``r.<rx>.<rz>.mca`` and ``c.<cx>.<cz>.mcc`` files, rejecting any symlink."""
    _assert_not_symlink(directory, label=label)
    if not directory.exists():
        return {}, {}
    if not directory.is_dir():
        raise PrunerSafetyError(f"Expected directory for {label}, found non-directory: {directory}")

    mca_map: dict[tuple[int, int], Path] = {}
    mcc_map: dict[tuple[int, int], Path] = {}

    try:
        entries = sorted(os.scandir(directory), key=lambda e: e.name)
    except OSError as exc:
        raise PrunerSafetyError(f"Unable to scan {label} at {directory}: {exc}") from exc

    for entry in entries:
        entry_path = Path(entry.path)
        if entry.is_symlink():
            raise PrunerSafetyError(f"Refusing symlink inside {label}: {entry_path}")
        if not entry.is_file(follow_symlinks=False):
            continue

        folded = entry.name.casefold()
        if is_mca_path(entry.name):
            coords = validate_mca_name(folded)
            if coords in mca_map:
                raise PrunerSafetyError(
                    f"Duplicate case-colliding .mca files in {label}: "
                    f"{mca_map[coords].name} and {entry.name}"
                )
            mca_map[coords] = entry_path
            continue

        if folded.endswith(".mcc"):
            try:
                mcc_coords = validate_mcc_name(folded)
            except ValueError:
                continue
            if mcc_coords in mcc_map:
                raise PrunerSafetyError(
                    f"Duplicate case-colliding .mcc files in {label}: "
                    f"{mcc_map[mcc_coords].name} and {entry.name}"
                )
            mcc_map[mcc_coords] = entry_path

    return mca_map, mcc_map


def _slot_sectors_from_split(split_res: SplitMcaResult) -> dict[int, int]:
    """Compute exact Anvil sector count occupied by each slot when compacted."""
    sectors: dict[int, int] = {}
    for slot in split_res.occupied_slots:
        if slot.is_external:
            sectors[slot.slot_idx] = 1
        else:
            declared_len = 1 + slot.payload_size
            sectors[slot.slot_idx] = (4 + declared_len + SECTOR_BYTES - 1) // SECTOR_BYTES
    return sectors


def _region_perimeter_coords(rx: int, rz: int) -> list[tuple[int, int]]:
    """Return global chunk coordinates along the outer perimeter of region ``(rx, rz)``."""
    base_x = rx * 32
    base_z = rz * 32
    coords: list[tuple[int, int]] = []
    for offset in range(32):
        coords.append((base_x + offset, base_z))
        coords.append((base_x + offset, base_z + 31))
    for offset in range(1, 31):
        coords.append((base_x, base_z + offset))
        coords.append((base_x + 31, base_z + offset))
    return coords


def _expand_chebyshev_buffer(
    seeds: set[tuple[int, int]],
    candidates: set[tuple[int, int]],
    radius: int,
) -> set[tuple[int, int]]:
    """Return ``candidates`` within Chebyshev distance ``<= radius`` of any coord in ``seeds``."""
    if radius <= 0 or not seeds or not candidates:
        return set()

    buffered: set[tuple[int, int]] = set()
    offsets = range(-radius, radius + 1)

    if len(candidates) < len(seeds):
        for cx, cz in candidates:
            found = False
            for dx in offsets:
                nx = cx + dx
                for dz in offsets:
                    if (nx, cz + dz) in seeds:
                        buffered.add((cx, cz))
                        found = True
                        break
                if found:
                    break
    else:
        for sx, sz in seeds:
            for dx in offsets:
                nx = sx + dx
                for dz in offsets:
                    nb = (nx, sz + dz)
                    if nb in candidates:
                        buffered.add(nb)
    return buffered


def _plan_aux_from_meta(
    meta: _AuxRegionMeta,
    deleted_slot_indices: frozenset[int],
) -> tuple[_PlannedMcaMutation, int, int]:
    """Plan lockstep deletion/compaction from already-scanned auxiliary region metadata."""
    aux_deleted = frozenset(idx for idx in meta.slot_sectors if idx in deleted_slot_indices)
    kept_indices = [idx for idx in meta.slot_sectors if idx not in deleted_slot_indices]
    raw_size = meta.raw_size

    if not kept_indices:
        return (
            _PlannedMcaMutation(meta.path, "delete", aux_deleted, meta.stat_fp),
            raw_size,
            0,
        )

    new_size = (2 + sum(meta.slot_sectors[idx] for idx in kept_indices)) * SECTOR_BYTES
    if aux_deleted or new_size < raw_size:
        return (
            _PlannedMcaMutation(meta.path, "compact", aux_deleted, meta.stat_fp),
            raw_size,
            new_size,
        )

    return _PlannedMcaMutation(meta.path, "keep", frozenset(), meta.stat_fp), raw_size, raw_size


# ---------------------------------------------------------------------------
# 2-Pass planning per dimension + atomic Pass-3 apply
# ---------------------------------------------------------------------------


def _plan_dimension(
    dim: _DiscoveredDimension,
    options: PruneOptions,
) -> _DimensionPlan:
    """Run Pass 1 (streaming scan) and Pass 2 (cross-region buffer + sizing) for one dimension."""
    spawn_chunk, forced_chunks = _load_dimension_metadata(
        dim,
        spawn_protect_radius=options.spawn_protect_radius,
    )

    region_mcas, region_mccs = _scan_anvil_dir(dim.region_dir, label="region directory")
    entities_mcas, entities_mccs = _scan_anvil_dir(dim.entities_dir, label="entities directory")
    poi_mcas, poi_mccs = _scan_anvil_dir(dim.poi_dir, label="poi directory")

    regions_scanned = 0
    regions_corrupt = 0
    bytes_before = 0
    bytes_after = 0

    region_metas: list[_RegionMeta] = []
    entities_metas: dict[tuple[int, int], _AuxRegionMeta] = {}
    poi_metas: dict[tuple[int, int], _AuxRegionMeta] = {}
    corrupt_region_regions: set[tuple[int, int]] = set()
    corrupt_entities_regions: set[tuple[int, int]] = set()
    corrupt_poi_regions: set[tuple[int, int]] = set()
    corrupt_aux_sizes: dict[tuple[str, int, int], int] = {}

    all_chunks: set[tuple[int, int]] = set()
    core_kept: set[tuple[int, int]] = set()
    buffer_extra_seeds: set[tuple[int, int]] = set()

    # Pass 1: stream one region at a time so RAM stays O(1 region).
    for (rx, rz), reg_path in sorted(region_mcas.items()):
        regions_scanned += 1
        try:
            raw_bytes, reg_stat_fp = _read_file_nofollow_with_stat(
                reg_path, max_bytes=DEFAULT_MAX_MCA_BYTES, label="region .mca file"
            )
            reg_split = split_mca_chunks(raw_bytes)
        except (AnvilFormatError, _FileTooLargeError, OSError) as exc:
            logger.warning("Keeping corrupt region .mca %s untouched: %s", reg_path, exc)
            regions_corrupt += 1
            corrupt_region_regions.add((rx, rz))
            buffer_extra_seeds.update(_region_perimeter_coords(rx, rz))
            try:
                corrupt_size = reg_path.lstat().st_size
            except OSError:
                corrupt_size = 0
            bytes_before += corrupt_size
            bytes_after += corrupt_size
            continue

        # Load sibling entities/ and poi/ .mca for this region in BOTH safe and aggressive
        # modes so corrupt auxiliary files and external .mcc slots fail closed.
        ent_split: SplitMcaResult | None = None
        entities_corrupt = False
        ent_path = entities_mcas.get((rx, rz))
        if ent_path is not None:
            try:
                ent_raw, ent_stat_fp = _read_file_nofollow_with_stat(
                    ent_path, max_bytes=DEFAULT_MAX_MCA_BYTES, label="entities .mca file"
                )
                ent_split = split_mca_chunks(ent_raw)
                entities_metas[(rx, rz)] = _AuxRegionMeta(
                    path=ent_path,
                    raw_size=ent_split.raw_size,
                    slot_sectors=_slot_sectors_from_split(ent_split),
                    stat_fp=ent_stat_fp,
                )
            except (AnvilFormatError, _FileTooLargeError, OSError) as exc:
                logger.warning(
                    "Entities .mca %s is unreadable; protecting region (%d, %d): %s",
                    ent_path,
                    rx,
                    rz,
                    exc,
                )
                entities_corrupt = True
                corrupt_entities_regions.add((rx, rz))
                try:
                    corrupt_aux_sizes[("entities", rx, rz)] = ent_path.lstat().st_size
                except OSError:
                    corrupt_aux_sizes[("entities", rx, rz)] = 0

        poi_split: SplitMcaResult | None = None
        poi_path = poi_mcas.get((rx, rz))
        if poi_path is not None:
            try:
                poi_raw, poi_stat_fp = _read_file_nofollow_with_stat(
                    poi_path, max_bytes=DEFAULT_MAX_MCA_BYTES, label="poi .mca file"
                )
                poi_split = split_mca_chunks(poi_raw)
                poi_metas[(rx, rz)] = _AuxRegionMeta(
                    path=poi_path,
                    raw_size=poi_split.raw_size,
                    slot_sectors=_slot_sectors_from_split(poi_split),
                    stat_fp=poi_stat_fp,
                )
            except (AnvilFormatError, _FileTooLargeError, OSError) as exc:
                logger.warning(
                    "Skipping corrupt auxiliary .mca %s (fail-closed): %s",
                    poi_path,
                    exc,
                )
                corrupt_poi_regions.add((rx, rz))
                try:
                    corrupt_aux_sizes[("poi", rx, rz)] = poi_path.lstat().st_size
                except OSError:
                    corrupt_aux_sizes[("poi", rx, rz)] = 0

        region_metas.append(
            _RegionMeta(
                rx=rx,
                rz=rz,
                path=reg_path,
                raw_size=reg_split.raw_size,
                compacted_size=reg_split.compacted_size,
                is_empty=reg_split.is_empty,
                slot_sectors=_slot_sectors_from_split(reg_split),
                stat_fp=reg_stat_fp,
            )
        )

        for slot in reg_split.occupied_slots:
            local_x = slot.slot_idx & 31
            local_z = slot.slot_idx >> 5
            gx = rx * 32 + local_x
            gz = rz * 32 + local_z
            coord = (gx, gz)
            all_chunks.add(coord)

            # Fail-safe KEEP rules (both safe and aggressive modes)
            if slot.is_external:
                core_kept.add(coord)
                continue
            if entities_corrupt:
                core_kept.add(coord)
                continue
            ent_slot = ent_split.slots[slot.slot_idx] if ent_split is not None else None
            if ent_slot is not None and ent_slot.is_external:
                core_kept.add(coord)
                continue
            poi_slot = poi_split.slots[slot.slot_idx] if poi_split is not None else None
            if poi_slot is not None and poi_slot.is_external:
                core_kept.add(coord)
                continue
            if coord in forced_chunks:
                core_kept.add(coord)
                continue
            if (
                spawn_chunk is not None
                and options.spawn_protect_radius > 0
                and max(abs(gx - spawn_chunk[0]), abs(gz - spawn_chunk[1]))
                <= options.spawn_protect_radius
            ):
                core_kept.add(coord)
                continue
            if slot.payload_size == 0:
                core_kept.add(coord)
                continue

            try:
                raw_nbt = decode_anvil_chunk_nbt(
                    slot.compression_type,
                    reg_split.blobs[slot.blob_hash],
                    max_raw_bytes=MAX_RAW_NBT_BYTES,
                )
                info = parse_chunk_prune_metadata(raw_nbt)
            except (NbtCodecError, AnvilFormatError, KeyError, OSError):
                core_kept.add(coord)
                continue

            # Fail-safe KEEP for missing InhabitedTime, MC-304719 negative values, or above limit
            if (
                info.inhabited_time is None
                or info.inhabited_time < 0
                or info.inhabited_time > options.max_inhabited_ticks
            ):
                core_kept.add(coord)
                continue

            # Aggressive mode content protections: TileEntities, Palette, Entities
            if options.mode == "aggressive":
                if info.has_block_entities:
                    core_kept.add(coord)
                    continue
                if any(_is_protected_palette_block(block) for block in info.palette_blocks):
                    core_kept.add(coord)
                    continue
                try:
                    if parse_entities_have_protected(raw_nbt):
                        core_kept.add(coord)
                        continue
                except NbtCodecError:
                    core_kept.add(coord)
                    continue

                if ent_split is not None and ent_slot is not None:
                    if ent_slot.payload_size == 0:
                        core_kept.add(coord)
                        continue
                    try:
                        ent_nbt = decode_anvil_chunk_nbt(
                            ent_slot.compression_type,
                            ent_split.blobs[ent_slot.blob_hash],
                            max_raw_bytes=MAX_RAW_NBT_BYTES,
                        )
                        if parse_entities_have_protected(ent_nbt):
                            core_kept.add(coord)
                            continue
                    except (NbtCodecError, AnvilFormatError, KeyError, OSError):
                        core_kept.add(coord)
                        continue

    # Pass 2: cross-region Chebyshev buffer expansion across the entire dimension
    candidate_deletes = all_chunks - core_kept
    buffer_seeds = core_kept | buffer_extra_seeds
    buffered_chunks = _expand_chebyshev_buffer(
        buffer_seeds,
        candidate_deletes,
        options.buffer_radius,
    )
    final_kept = core_kept | buffered_chunks
    deleted_chunks = all_chunks - final_kept

    # Build exact mutation plan and compute exact dry-run/apply byte totals
    regions_compacted = 0
    regions_deleted = 0
    mca_mutations: list[_PlannedMcaMutation] = []

    for meta in region_metas:
        reg_key = (meta.rx, meta.rz)
        reg_deleted_slots = frozenset(
            idx
            for idx in meta.slot_sectors
            if (meta.rx * 32 + (idx & 31), meta.rz * 32 + (idx >> 5)) in deleted_chunks
        )
        kept_indices = [idx for idx in meta.slot_sectors if idx not in reg_deleted_slots]

        bytes_before += meta.raw_size
        if not kept_indices:
            regions_deleted += 1
            mca_mutations.append(
                _PlannedMcaMutation(meta.path, "delete", reg_deleted_slots, meta.stat_fp)
            )
        else:
            new_size = (2 + sum(meta.slot_sectors[idx] for idx in kept_indices)) * SECTOR_BYTES
            if reg_deleted_slots or new_size < meta.raw_size:
                regions_compacted += 1
                bytes_after += new_size
                mca_mutations.append(
                    _PlannedMcaMutation(meta.path, "compact", reg_deleted_slots, meta.stat_fp)
                )
            else:
                bytes_after += meta.raw_size

        # Plan lockstep mutations for sibling entities/ and poi/ .mca files
        for aux_kind, aux_metas, corrupt_aux_set in (
            ("entities", entities_metas, corrupt_entities_regions),
            ("poi", poi_metas, corrupt_poi_regions),
        ):
            if reg_key in corrupt_aux_set:
                c_size = corrupt_aux_sizes.get((aux_kind, meta.rx, meta.rz), 0)
                bytes_before += c_size
                bytes_after += c_size
                continue
            aux_meta = aux_metas.get(reg_key)
            if aux_meta is None:
                continue
            aux_mut, aux_before, aux_after = _plan_aux_from_meta(aux_meta, reg_deleted_slots)
            bytes_before += aux_before
            bytes_after += aux_after
            if aux_mut.action != "keep":
                mca_mutations.append(aux_mut)

    # Plan sibling .mcc removals strictly for deleted chunks across non-corrupt directories
    mccs_to_delete: list[tuple[Path, _FileStatFingerprint]] = []
    for coord in sorted(deleted_chunks):
        reg_key = (coord[0] >> 5, coord[1] >> 5)
        for mcc_map, corrupt_set in (
            (region_mccs, corrupt_region_regions),
            (entities_mccs, corrupt_entities_regions),
            (poi_mccs, corrupt_poi_regions),
        ):
            if reg_key in corrupt_set:
                continue
            mcc_path = mcc_map.get(coord)
            if mcc_path is None:
                continue
            _assert_not_symlink(mcc_path, label=".mcc file")
            try:
                mcc_st = mcc_path.lstat()
            except OSError as exc:
                raise PrunerSafetyError(
                    f"Unable to inspect .mcc file at {mcc_path}: {exc}"
                ) from exc
            if stat.S_ISLNK(mcc_st.st_mode) or not stat.S_ISREG(mcc_st.st_mode):
                raise PrunerSafetyError(f"Refusing non-regular .mcc file: {mcc_path}")
            bytes_before += mcc_st.st_size
            mccs_to_delete.append((mcc_path, _stat_fingerprint(mcc_st)))

    stats = PruneDimensionStats(
        name=dim.name,
        root_dir=dim.root_dir,
        region_dir=dim.region_dir,
        regions_scanned=regions_scanned,
        regions_compacted=regions_compacted,
        regions_deleted=regions_deleted,
        regions_corrupt=regions_corrupt,
        chunks_total=len(all_chunks),
        chunks_kept=len(final_kept),
        chunks_deleted=len(deleted_chunks),
        chunks_buffered=len(buffered_chunks),
        mcc_deleted=len(mccs_to_delete),
        bytes_before=bytes_before,
        bytes_after=bytes_after,
    )
    return _DimensionPlan(
        stats=stats,
        mca_mutations=tuple(mca_mutations),
        mccs_to_delete=tuple(mccs_to_delete),
    )


def _apply_mca_mutation(mutation: _PlannedMcaMutation) -> None:
    """Execute one planned ``.mca`` deletion or lossless atomic compaction."""
    if mutation.action == "keep":
        return
    if mutation.action == "delete":
        _safe_unlink(
            mutation.path,
            label=".mca file",
            expected_stat=mutation.expected_stat,
        )
        return

    try:
        raw, current_stat = _read_file_nofollow_with_stat(
            mutation.path, max_bytes=DEFAULT_MAX_MCA_BYTES, label=".mca file"
        )
    except FileNotFoundError as exc:
        raise PrunerSafetyError(
            f"Refusing to compact .mca file removed concurrently since scan: {mutation.path}"
        ) from exc
    if mutation.expected_stat is not None and current_stat != mutation.expected_stat:
        raise PrunerSafetyError(
            f"Refusing to compact .mca file modified concurrently since scan: {mutation.path}"
        )
    split_res = split_mca_chunks(raw)
    kept_slots = tuple(
        None if idx in mutation.deleted_slot_indices else slot
        for idx, slot in enumerate(split_res.slots)
    )
    if all(slot is None for slot in kept_slots):
        _safe_unlink(
            mutation.path,
            label=".mca file",
            expected_stat=mutation.expected_stat,
        )
        return

    compacted = assemble_mca(kept_slots, split_res.blobs.__getitem__)
    _atomic_write_nofollow(
        mutation.path,
        compacted,
        expected_stat=mutation.expected_stat,
    )


# ---------------------------------------------------------------------------
# Public API
# ---------------------------------------------------------------------------


def prune_world_offline(
    world_dir: Path,
    options: PruneOptions = PruneOptions(),
) -> PruneReport:
    """Safely prune uninhabited/low-activity Anvil chunks and compact ``.mca`` files offline.

    Performs strict pre-flight symlink, ``session.lock`` (``flock`` + ``lockf`` / Windows
    ``msvcrt.locking``), and running-Java checks, executes a read-only 2-pass cross-region
    plan across all discovered dimensions, enforces ``options.max_delete_ratio`` BEFORE any
    disk write/delete, and mutates disk only when ``options.dry_run=False``.
    """
    if not isinstance(options, PruneOptions):
        raise TypeError(f"Expected PruneOptions, got {type(options).__name__}.")
    if not isinstance(world_dir, Path):
        world_dir = Path(world_dir)

    # 1. Validate world_dir itself (symlink check BEFORE exists/is_dir)
    _assert_world_dir_no_symlink(world_dir)
    if not world_dir.exists() or not world_dir.is_dir():
        raise PrunerSafetyError(
            f"World directory does not exist or is not a directory: {world_dir}"
        )
    resolved_world = world_dir.resolve()
    if resolved_world == resolved_world.parent:
        raise PrunerSafetyError(f"Refusing to prune filesystem root: {resolved_world}")

    # 2. Discover dimensions & lock roots (rejects symlinks everywhere)
    dimensions, lock_roots = _discover_dimensions(world_dir, resolved_world=resolved_world)

    with contextlib.ExitStack() as lock_stack:
        # 3. Strict offline safety verification across all lock roots; when dry_run=False
        # and ignore_stale_session_lock=True, keep exclusive lock fd(s) held until Pass 3 ends.
        held_locks: dict[Path, _HeldLockInfo] = {}
        hold_for_apply = lock_stack if not options.dry_run else None
        for lock_root in lock_roots:
            held = _probe_session_lock(
                lock_root / "session.lock",
                ignore_stale=options.ignore_stale_session_lock,
                hold_stack=hold_for_apply,
            )
            if held is not None and hold_for_apply is not None:
                held_locks[lock_root.resolve()] = held
        _check_running_java_processes(lock_roots)

        # 4. Pass 1 + Pass 2: read-only scan and plan across ALL dimensions (zero mutations)
        dim_plans = [_plan_dimension(dim, options) for dim in dimensions]

        dim_stats = tuple(plan.stats for plan in dim_plans)
        total_regions_scanned = sum(s.regions_scanned for s in dim_stats)
        total_regions_compacted = sum(s.regions_compacted for s in dim_stats)
        total_regions_deleted = sum(s.regions_deleted for s in dim_stats)
        total_regions_corrupt = sum(s.regions_corrupt for s in dim_stats)
        total_chunks = sum(s.chunks_total for s in dim_stats)
        total_kept = sum(s.chunks_kept for s in dim_stats)
        total_deleted = sum(s.chunks_deleted for s in dim_stats)
        total_buffered = sum(s.chunks_buffered for s in dim_stats)
        total_mcc_deleted = sum(s.mcc_deleted for s in dim_stats)
        total_bytes_before = sum(s.bytes_before for s in dim_stats)
        total_bytes_after = sum(s.bytes_after for s in dim_stats)

        delete_ratio = (total_deleted / total_chunks) if total_chunks > 0 else 0.0
        exceeds_max = total_chunks > 0 and delete_ratio > float(options.max_delete_ratio)

        # 5. Global max_delete_ratio abort BEFORE touching a single file on disk
        if not options.dry_run and exceeds_max and not options.allow_high_delete:
            raise PrunerSafetyError(
                f"Aborting prune before modifying any files: planned deletion "
                f"{total_deleted}/{total_chunks} chunks ({delete_ratio * 100.0:.1f}%) "
                f"exceeds max_delete_ratio ({float(options.max_delete_ratio) * 100.0:.1f}%). "
                "Pass allow_high_delete=True (--allow-high-delete) to override."
            )

        # 6. Pass 3: re-verify offline invariants and apply atomic mutations only if dry_run=False
        if not options.dry_run:
            _reverify_locks_before_apply(lock_roots, held_locks)
            for plan in dim_plans:
                for mutation in plan.mca_mutations:
                    _apply_mca_mutation(mutation)
                for mcc_path, mcc_stat in plan.mccs_to_delete:
                    _safe_unlink(mcc_path, label=".mcc file", expected_stat=mcc_stat)

    return PruneReport(
        world_dir=world_dir,
        mode=options.mode,
        dry_run=options.dry_run,
        dimensions=dim_stats,
        regions_scanned=total_regions_scanned,
        regions_compacted=total_regions_compacted,
        regions_deleted=total_regions_deleted,
        regions_corrupt=total_regions_corrupt,
        chunks_total=total_chunks,
        chunks_kept=total_kept,
        chunks_deleted=total_deleted,
        chunks_buffered=total_buffered,
        mcc_deleted=total_mcc_deleted,
        bytes_before=total_bytes_before,
        bytes_after=total_bytes_after,
        delete_ratio=delete_ratio,
        exceeds_max_delete_ratio=exceeds_max,
    )


__all__ = [
    "PruneDimensionStats",
    "PruneMode",
    "PruneOptions",
    "PruneReport",
    "PrunerSafetyError",
    "prune_world_offline",
]
