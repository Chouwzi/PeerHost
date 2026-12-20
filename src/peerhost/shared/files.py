"""Streaming SHA-256 hashing, stat-based hash caching, atomic file I/O, and safe zip extraction."""

from __future__ import annotations

import contextlib
import ctypes
import functools
import hashlib
import hmac
import json
import logging
import os
import re
import sqlite3
import stat
import tempfile
import threading
import zipfile
from collections.abc import Iterable, Sequence
from pathlib import Path
from typing import Any

import anyio

from peerhost.shared.paths import (
    PathTraversalError,
    has_symlink_component,
    normalize_rel_path,
    resolve_within,
)

logger = logging.getLogger(__name__)

HASH_CHUNK_SIZE: int = 65536  # 64 KiB
DEFAULT_MAX_ZIP_BYTES: int = 512 * 1024 * 1024  # 512 MiB
DEFAULT_MAX_ZIP_FILES: int = 10_000
EMPTY_BLAKE3: str = "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262"
BLAKE3_HEX_RE: re.Pattern[str] = re.compile(r"^[0-9a-f]{64}$", re.ASCII)

_SHA256_ASCII_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")
_POSIX_TYPE_MASK = 0o170000
_POSIX_SYMLINK_TYPE = 0o120000
_ALLOWED_POSIX_TYPES = frozenset({0, stat.S_IFREG, stat.S_IFDIR})
_SQLITE_PRAGMA_MODE = 0o600
_WIN_SDDL_REVISION_1: int = 1
_WIN_SE_FILE_OBJECT: int = 1
_WIN_DACL_SECURITY_INFORMATION: int = 0x00000004
_WIN_PROTECTED_DACL_SECURITY_INFORMATION: int = 0x80000000
_WIN_PRIVATE_FILE_SDDL: str = "D:P(A;;FA;;;OW)(A;;FA;;;SY)(A;;FA;;;BA)"
_WIN_PRIVATE_DIR_SDDL: str = "D:P(A;OICI;FA;;;OW)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)"


def _open_regular_readonly(path: Path) -> Any:
    """Open ``path`` read-only without following symlinks or blocking on FIFOs/devices."""
    if path.is_symlink():
        raise OSError(f"Refusing to open symlink: {path}")
    nonblock_flag = getattr(os, "O_NONBLOCK", 0)
    flags = (
        os.O_RDONLY
        | getattr(os, "O_NOFOLLOW", 0)
        | nonblock_flag
        | getattr(os, "O_BINARY", 0)
    )
    fd = os.open(os.fspath(path), flags)
    try:
        if not stat.S_ISREG(os.fstat(fd).st_mode):
            raise OSError(f"Refusing to read non-regular file: {path}")
        if nonblock_flag and hasattr(os, "set_blocking"):
            os.set_blocking(fd, True)
    except BaseException:
        os.close(fd)
        raise
    return os.fdopen(fd, "rb")


def sha256_file(path: Path, chunk_size: int = HASH_CHUNK_SIZE) -> str:
    """Compute the lowercase hexadecimal SHA-256 digest of ``path`` via streaming reads."""
    if chunk_size <= 0:
        raise ValueError("chunk_size must be a positive integer.")
    hasher = hashlib.sha256()
    with _open_regular_readonly(path) as handle:
        while chunk := handle.read(chunk_size):
            hasher.update(chunk)
    return hasher.hexdigest()


async def async_sha256_file(path: Path, chunk_size: int = HASH_CHUNK_SIZE) -> str:
    """Compute the SHA-256 digest of ``path`` off the active async event loop."""
    return await anyio.to_thread.run_sync(sha256_file, path, chunk_size)


def sha256_bytes(data: bytes) -> str:
    """Compute the lowercase hexadecimal SHA-256 digest of an in-memory byte buffer."""
    return hashlib.sha256(data).hexdigest()


def is_valid_sha256(value: str) -> bool:
    """Return ``True`` if ``value`` is a strict 64-character ASCII hexadecimal SHA-256 digest."""
    if not isinstance(value, str):
        return False
    return _SHA256_ASCII_HEX_RE.fullmatch(value) is not None


def verify_sha256(actual: str, expected: str) -> bool:
    """Compare two 64-character hexadecimal SHA-256 digests in constant time."""
    if not is_valid_sha256(actual) or not is_valid_sha256(expected):
        return False
    return hmac.compare_digest(actual.lower(), expected.lower())


def is_valid_blake3(value: str) -> bool:
    """Return ``True`` if ``value`` is a strict lowercase 64-char ASCII hex BLAKE3 digest.

    Uppercase hex digits are explicitly rejected to prevent case-aliasing across
    case-insensitive NTFS and case-sensitive POSIX blob shard paths.
    """
    if not isinstance(value, str):
        return False
    return BLAKE3_HEX_RE.fullmatch(value) is not None


def validate_blake3_hex(value: str, *, name: str = "blob_hash") -> str:
    """Validate and return a strict lowercase 64-character ASCII hex BLAKE3 digest."""
    if not is_valid_blake3(value):
        raise ValueError(
            f"Invalid {name}: expected strict lowercase 64-character hexadecimal BLAKE3 digest."
        )
    return value


def verify_blake3(actual: str, expected: str) -> bool:
    """Compare two strict lowercase 64-hex BLAKE3 digests in constant time."""
    if not is_valid_blake3(actual) or not is_valid_blake3(expected):
        return False
    return hmac.compare_digest(actual.encode("ascii"), expected.encode("ascii"))


def blake3_bytes(data: bytes | bytearray | memoryview) -> str:
    """Compute the lowercase 64-hex BLAKE3 digest of an in-memory byte buffer.

    Imports ``blake3`` lazily so minimal ``launcher`` installations remain usable
    without the native BLAKE3 extension.
    """
    try:
        import blake3
    except ImportError as exc:
        raise RuntimeError(
            "The 'blake3' package is required for BLAKE3 hashing. "
            "Install it via the server/client dependencies ('pip install blake3')."
        ) from exc
    return blake3.blake3(data).hexdigest()


def blake3_file(path: Path, chunk_size: int = HASH_CHUNK_SIZE) -> str:
    """Compute the lowercase 64-hex BLAKE3 digest of ``path`` via streaming reads."""
    if isinstance(chunk_size, bool) or chunk_size <= 0:
        raise ValueError("chunk_size must be a positive integer.")
    try:
        import blake3
    except ImportError as exc:
        raise RuntimeError(
            "The 'blake3' package is required for BLAKE3 hashing. "
            "Install it via the server/client dependencies ('pip install blake3')."
        ) from exc
    hasher = blake3.blake3()
    with _open_regular_readonly(path) as handle:
        while chunk := handle.read(chunk_size):
            hasher.update(chunk)
    return hasher.hexdigest()


async def async_blake3_file(path: Path, chunk_size: int = HASH_CHUNK_SIZE) -> str:
    """Compute the BLAKE3 digest of ``path`` off the active async event loop."""
    return await anyio.to_thread.run_sync(blake3_file, path, chunk_size)


class StatCache:
    """Thread-safe, instance-scoped SHA-256 cache keyed by normalized relative path.

    Each entry records ``(mtime_ns, size, sha256)`` and recomputes the digest only
    when either ``mtime_ns`` or ``size`` changes. Concurrent cache misses for the
    same relative path are coalesced via a ref-counted per-key single-flight lock
    so large files (such as freshly uploaded ``.mca`` regions) are hashed once.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._entries: dict[str, tuple[int, int, str]] = {}
        self._key_locks: dict[str, tuple[threading.Lock, int]] = {}

    def get(self, rel_path: str, mtime_ns: int, size: int) -> str | None:
        """Return the cached digest when ``(mtime_ns, size)`` matches, else ``None``."""
        key = normalize_rel_path(rel_path)
        with self._lock:
            entry = self._entries.get(key)
            if entry is not None and entry[0] == mtime_ns and entry[1] == size:
                return entry[2]
        return None

    def set(self, rel_path: str, mtime_ns: int, size: int, digest: str) -> None:
        """Store or overwrite the cached digest for ``rel_path``."""
        key = normalize_rel_path(rel_path)
        with self._lock:
            self._entries[key] = (mtime_ns, size, digest.lower())

    def get_or_hash(self, path: Path, rel_path: str, *, chunk_size: int = HASH_CHUNK_SIZE) -> str:
        """Return a cached SHA-256 digest for ``path`` or hash and cache it on miss.

        Hashing runs outside the global cache lock so concurrent readers of distinct
        paths proceed in parallel, while concurrent misses for the same ``rel_path``
        serialize behind a per-key lock (single-flight deduplication). If the file
        stat changes mid-hash, the digest is returned without caching a torn tuple.
        """
        key = normalize_rel_path(rel_path)
        before = path.stat()
        with self._lock:
            entry = self._entries.get(key)
            if entry is not None and entry[0] == before.st_mtime_ns and entry[1] == before.st_size:
                return entry[2]
            existing = self._key_locks.get(key)
            if existing is None:
                key_lock = threading.Lock()
                self._key_locks[key] = (key_lock, 1)
            else:
                key_lock, waiters = existing
                self._key_locks[key] = (key_lock, waiters + 1)

        try:
            with key_lock:
                before = path.stat()
                with self._lock:
                    entry = self._entries.get(key)
                    if (
                        entry is not None
                        and entry[0] == before.st_mtime_ns
                        and entry[1] == before.st_size
                    ):
                        return entry[2]

                digest = sha256_file(path, chunk_size=chunk_size)
                after = path.stat()
                if after.st_mtime_ns == before.st_mtime_ns and after.st_size == before.st_size:
                    with self._lock:
                        self._entries[key] = (before.st_mtime_ns, before.st_size, digest)
                return digest
        finally:
            with self._lock:
                cur_lock, cur_waiters = self._key_locks[key]
                if cur_waiters <= 1:
                    del self._key_locks[key]
                else:
                    self._key_locks[key] = (cur_lock, cur_waiters - 1)

    async def async_get_or_hash(
        self,
        path: Path,
        rel_path: str,
        *,
        chunk_size: int = HASH_CHUNK_SIZE,
    ) -> str:
        """Async wrapper over :meth:`get_or_hash` executed in a worker thread."""
        return await anyio.to_thread.run_sync(
            functools.partial(self.get_or_hash, path, rel_path, chunk_size=chunk_size)
        )

    def invalidate(self, rel_path: str) -> None:
        """Remove a cached entry if present."""
        key = normalize_rel_path(rel_path)
        with self._lock:
            self._entries.pop(key, None)

    def prune(self, valid_rel_paths: Iterable[str]) -> int:
        """Drop all cached entries not listed in ``valid_rel_paths``; return removed count."""
        valid_keys = {normalize_rel_path(item) for item in valid_rel_paths}
        with self._lock:
            stale = [key for key in self._entries if key not in valid_keys]
            for key in stale:
                del self._entries[key]
        return len(stale)

    def clear(self) -> None:
        """Remove all cached entries."""
        with self._lock:
            self._entries.clear()

    def __len__(self) -> int:
        with self._lock:
            return len(self._entries)


def unlink_quietly(path: Path) -> None:
    """Remove ``path`` if it exists, suppressing ``OSError``."""
    with contextlib.suppress(OSError):
        path.unlink(missing_ok=True)


def _apply_private_windows_acl(path: Path, is_dir: bool = False) -> None:
    """Apply a best-effort owner-only NTFS DACL on Windows; no-op on POSIX."""
    if os.name != "nt":
        return
    win_dll = getattr(ctypes, "WinDLL", None)
    if win_dll is None:
        return

    sddl = _WIN_PRIVATE_DIR_SDDL if is_dir else _WIN_PRIVATE_FILE_SDDL
    sd = ctypes.c_void_p()
    kernel32: Any = None
    try:
        advapi32: Any = win_dll("advapi32", use_last_error=True)
        kernel32 = win_dll("kernel32", use_last_error=True)

        convert_sd = advapi32.ConvertStringSecurityDescriptorToSecurityDescriptorW
        convert_sd.argtypes = [
            ctypes.c_wchar_p,
            ctypes.c_uint32,
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.c_void_p,
        ]
        convert_sd.restype = ctypes.c_int

        get_dacl = advapi32.GetSecurityDescriptorDacl
        get_dacl.argtypes = [
            ctypes.c_void_p,
            ctypes.POINTER(ctypes.c_int),
            ctypes.POINTER(ctypes.c_void_p),
            ctypes.POINTER(ctypes.c_int),
        ]
        get_dacl.restype = ctypes.c_int

        set_named_sec = advapi32.SetNamedSecurityInfoW
        set_named_sec.argtypes = [
            ctypes.c_wchar_p,
            ctypes.c_uint32,
            ctypes.c_uint32,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_void_p,
            ctypes.c_void_p,
        ]
        set_named_sec.restype = ctypes.c_uint32

        local_free = kernel32.LocalFree
        local_free.argtypes = [ctypes.c_void_p]
        local_free.restype = ctypes.c_void_p

        if not convert_sd(sddl, _WIN_SDDL_REVISION_1, ctypes.byref(sd), None):
            return

        dacl_present = ctypes.c_int(0)
        dacl = ctypes.c_void_p()
        dacl_defaulted = ctypes.c_int(0)
        if not get_dacl(
            sd,
            ctypes.byref(dacl_present),
            ctypes.byref(dacl),
            ctypes.byref(dacl_defaulted),
        ):
            return
        if not dacl_present.value:
            return

        set_named_sec(
            str(path),
            _WIN_SE_FILE_OBJECT,
            _WIN_DACL_SECURITY_INFORMATION | _WIN_PROTECTED_DACL_SECURITY_INFORMATION,
            None,
            None,
            dacl,
            None,
        )
    except Exception:
        logger.debug("Best-effort Windows private ACL failed for %s.", path, exc_info=True)
    finally:
        if sd.value and kernel32 is not None:
            with contextlib.suppress(Exception):
                kernel32.LocalFree(sd)


def atomic_write_bytes(path: Path, data: bytes, *, mode: int | None = None) -> None:
    """Atomically write ``data`` to ``path`` via a unique sibling temp file and ``os.replace``.

    Creates parent directories if absent, applies ``os.chmod(tmp, mode)`` on POSIX
    (or a best-effort owner-only NTFS DACL on Windows) before replacing, flushes
    and fsyncs the descriptor, and deletes the temporary file if any error occurs.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=path.parent,
            prefix=".ph-",
            suffix=".tmp",
            delete=False,
        ) as handle:
            tmp_path = Path(handle.name)
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        if mode is not None and os.name == "posix":
            os.chmod(tmp_path, mode)
        elif mode is not None and (mode & 0o077) == 0 and os.name == "nt":
            _apply_private_windows_acl(tmp_path, is_dir=False)
        os.replace(tmp_path, path)
    except BaseException:
        if tmp_path is not None:
            unlink_quietly(tmp_path)
        raise


def atomic_write_json(
    path: Path,
    payload: Any,
    *,
    mode: int | None = None,
    indent: int = 2,
) -> None:
    """Serialize ``payload`` as UTF-8 JSON and persist it atomically."""
    encoded = (json.dumps(payload, indent=indent, ensure_ascii=False) + "\n").encode("utf-8")
    atomic_write_bytes(path, encoded, mode=mode)


def read_json(path: Path, default: Any = None, *, max_bytes: int | None = None) -> Any:
    """Read and decode a UTF-8 JSON file, returning ``default`` if the file does not exist.

    Opens ``path`` with ``O_NOFOLLOW | O_NONBLOCK`` and verifies ``S_ISREG`` to
    prevent symlink following and FIFO/device hangs. Enforces ``max_bytes`` when
    specified. Raises ``json.JSONDecodeError`` on malformed JSON and ``OSError``
    on I/O failures so callers handle corruption explicitly rather than masking it.
    """
    if max_bytes is not None and (
        isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 0
    ):
        raise ValueError("max_bytes must be a non-negative integer.")
    try:
        with _open_regular_readonly(path) as handle:
            if max_bytes is None:
                raw_bytes = handle.read()
            else:
                raw_bytes = handle.read(max_bytes + 1)
                if len(raw_bytes) > max_bytes:
                    raise OSError(
                        f"JSON file exceeds maximum allowed size ({max_bytes} bytes): {path}"
                    )
    except FileNotFoundError:
        return default
    return json.loads(raw_bytes.decode("utf-8"))


async def async_read_json(
    path: Path,
    default: Any = None,
    *,
    max_bytes: int | None = None,
) -> Any:
    """Read and decode a UTF-8 JSON file in a worker thread."""
    return await anyio.to_thread.run_sync(
        functools.partial(read_json, path, default, max_bytes=max_bytes)
    )


async def async_write_json(
    path: Path,
    payload: Any,
    *,
    mode: int | None = None,
    indent: int = 2,
) -> None:
    """Atomically write UTF-8 JSON in a worker thread."""
    await anyio.to_thread.run_sync(
        functools.partial(atomic_write_json, path, payload, mode=mode, indent=indent)
    )


def _ensure_dir_tracked(
    resolved_dest: Path,
    rel_parts: Sequence[str],
    created_dirs: list[Path],
) -> Path:
    """Create missing directories under ``resolved_dest`` without following symlinks."""
    current = resolved_dest
    for part in rel_parts:
        current = current / part
        try:
            if current.is_symlink():
                raise PathTraversalError(
                    f"Destination path contains a symlink component: {current}"
                )
        except OSError as exc:
            raise PathTraversalError(f"Unable to inspect destination path: {current}") from exc
        if not current.exists():
            current.mkdir()
            created_dirs.append(current)
        elif not current.is_dir():
            raise PathTraversalError(f"Destination parent path is not a directory: {current}")
    return current


def _rollback_extracted(created_files: Sequence[Path], created_dirs: Sequence[Path]) -> None:
    """Delete newly extracted files and empty directories without touching pre-existing entries."""
    for file_path in reversed(created_files):
        unlink_quietly(file_path)
    for dir_path in reversed(created_dirs):
        with contextlib.suppress(OSError):
            dir_path.rmdir()


def safe_extract_zip(
    zip_path: Path,
    dest_dir: Path,
    *,
    max_total_bytes: int = DEFAULT_MAX_ZIP_BYTES,
    max_files: int = DEFAULT_MAX_ZIP_FILES,
) -> list[Path]:
    """Extract a ZIP archive into ``dest_dir`` with zip-slip, symlink, and zip-bomb defenses.

    Counts directory entries against ``max_files``, rejects duplicate normalized
    entries (case-insensitively), refuses pre-existing symlink components inside
    ``dest_dir``, writes only to unresolved candidate paths beneath
    ``dest_dir.resolve()``, and rolls back newly created files and directories on
    any ``BaseException`` while preserving pre-existing entries in ``dest_dir``.

    Raises:
        PathTraversalError: If any entry attempts path traversal, collides with a
            symlink component, or represents a symlink / special POSIX file node.
        ValueError: If limits are negative, entry count or actual decompressed size
            exceeds the limits, or duplicate normalized entries exist.
    """
    if isinstance(max_total_bytes, bool) or max_total_bytes < 0:
        raise ValueError("max_total_bytes must be non-negative.")
    if isinstance(max_files, bool) or max_files < 0:
        raise ValueError("max_files must be non-negative.")

    dest_dir.mkdir(parents=True, exist_ok=True)
    resolved_dest = dest_dir.resolve()

    extracted: list[Path] = []
    created_files: list[Path] = []
    created_dirs: list[Path] = []
    total_bytes = 0

    with zipfile.ZipFile(zip_path, "r") as archive:
        infos = archive.infolist()
        if len(infos) > max_files:
            raise ValueError(f"ZIP archive exceeds maximum file count ({max_files}).")

        # Pre-validate all entries before touching the destination tree.
        plan: list[tuple[zipfile.ZipInfo, str, Path, int]] = []
        seen_entries: set[str] = set()
        declared_bytes = 0
        for info in infos:
            unix_attr = info.external_attr >> 16
            unix_type = unix_attr & _POSIX_TYPE_MASK
            if unix_type == _POSIX_SYMLINK_TYPE:
                raise PathTraversalError(
                    f"ZIP archive contains disallowed symlink entry: {info.filename!r}"
                )
            if unix_type not in _ALLOWED_POSIX_TYPES:
                raise PathTraversalError(
                    f"ZIP archive contains unsupported special file entry: {info.filename!r}"
                )
            if info.is_dir() and info.filename in (".", "./"):
                continue

            normalized = normalize_rel_path(info.filename)
            folded = normalized.casefold()
            if folded in seen_entries:
                raise ValueError(f"ZIP archive contains duplicate entry: {info.filename!r}")
            seen_entries.add(folded)

            if not info.is_dir():
                if info.file_size < 0 or declared_bytes + info.file_size > max_total_bytes:
                    raise ValueError(
                        f"ZIP archive exceeds maximum decompressed size ({max_total_bytes} bytes)."
                    )
                declared_bytes += info.file_size

            candidate = resolve_within(resolved_dest, normalized, reject_symlinks=True)
            plan.append((info, normalized, candidate, unix_attr))

        try:
            for info, normalized, target, unix_attr in plan:
                parts = normalized.split("/")
                if info.is_dir():
                    _ensure_dir_tracked(resolved_dest, parts, created_dirs)
                    continue

                parent_dir = _ensure_dir_tracked(resolved_dest, parts[:-1], created_dirs)
                if has_symlink_component(resolved_dest, normalized):
                    raise PathTraversalError(
                        f"Destination path contains a symlink component: {info.filename!r}"
                    )
                if target.is_dir():
                    raise PathTraversalError(
                        f"Destination path is an existing directory: {info.filename!r}"
                    )

                existed_before = target.exists()
                tmp_path: Path | None = None
                try:
                    with (
                        archive.open(info, "r") as src,
                        tempfile.NamedTemporaryFile(
                            mode="wb",
                            dir=parent_dir,
                            prefix=".ph-",
                            suffix=".tmp",
                            delete=False,
                        ) as dst,
                    ):
                        tmp_path = Path(dst.name)
                        while chunk := src.read(HASH_CHUNK_SIZE):
                            total_bytes += len(chunk)
                            if total_bytes > max_total_bytes:
                                raise ValueError(
                                    "ZIP archive exceeds maximum decompressed size "
                                    f"({max_total_bytes} bytes)."
                                )
                            dst.write(chunk)
                    if os.name == "posix" and (unix_attr & stat.S_IXUSR):
                        os.chmod(tmp_path, stat.S_IRUSR | stat.S_IWUSR | stat.S_IXUSR)
                    if has_symlink_component(resolved_dest, normalized):
                        raise PathTraversalError(
                            f"Destination path contains a symlink component: {info.filename!r}"
                        )
                    os.replace(tmp_path, target)
                    tmp_path = None
                except BaseException:
                    if tmp_path is not None:
                        unlink_quietly(tmp_path)
                    raise

                if not existed_before:
                    created_files.append(target)
                extracted.append(target)
        except BaseException:
            _rollback_extracted(created_files, created_dirs)
            raise

    return extracted


def _validate_sqlite_int(value: int, *, name: str, minimum: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise ValueError(f"{name} must be an integer >= {minimum}.")
    return value


def _tighten_sqlite_permissions(db_path: Path) -> None:
    """Apply owner-only ``0o600`` POSIX permissions on ``db_path`` and WAL sidecars."""
    if os.name != "posix":
        return
    for candidate in (db_path, Path(f"{db_path}-wal"), Path(f"{db_path}-shm")):
        with contextlib.suppress(OSError):
            if candidate.exists() and not candidate.is_symlink():
                os.chmod(candidate, _SQLITE_PRAGMA_MODE)


def open_sqlite_wal(
    db_path: Path,
    *,
    readonly: bool = False,
    cache_kib: int = 4096,
    journal_size_limit: int = 16 * 1024 * 1024,
    busy_timeout_ms: int = 5000,
    wal_autocheckpoint: int = 1000,
) -> sqlite3.Connection:
    """Open a SQLite database configured for WAL concurrency and safe POSIX permissions.

    When ``readonly=False``, creates missing parent directories, pre-creates new DB
    files with ``0o600`` permissions (``O_NOFOLLOW``), enables ``WAL`` journal mode,
    ``synchronous=NORMAL``, ``foreign_keys=ON``, ``busy_timeout``, ``cache_size``,
    ``journal_size_limit``, and ``wal_autocheckpoint``, and tightens ``0o600`` on the
    database and any ``-wal`` / ``-shm`` sidecar files.

    When ``readonly=True``, opens via a ``?mode=ro`` URI and sets ``query_only=ON``
    plus read-safe PRAGMAs without mutating the filesystem.
    """
    cache_kib = _validate_sqlite_int(cache_kib, name="cache_kib", minimum=1)
    journal_size_limit = _validate_sqlite_int(
        journal_size_limit, name="journal_size_limit", minimum=0
    )
    busy_timeout_ms = _validate_sqlite_int(busy_timeout_ms, name="busy_timeout_ms", minimum=0)
    wal_autocheckpoint = _validate_sqlite_int(
        wal_autocheckpoint, name="wal_autocheckpoint", minimum=0
    )

    if db_path.is_symlink():
        raise PathTraversalError(f"Refusing to open symlink SQLite database: {db_path}")

    if readonly:
        uri = f"{db_path.resolve().as_uri()}?mode=ro"
        conn = sqlite3.connect(uri, uri=True, check_same_thread=False)
    else:
        db_path.parent.mkdir(parents=True, exist_ok=True)
        if os.name == "posix":
            flags = os.O_CREAT | os.O_EXCL | os.O_RDWR | getattr(os, "O_NOFOLLOW", 0)
            try:
                fd = os.open(db_path, flags, _SQLITE_PRAGMA_MODE)
            except FileExistsError:
                pass
            else:
                os.close(fd)
        conn = sqlite3.connect(db_path, check_same_thread=False)

    try:
        conn.row_factory = sqlite3.Row
        if readonly:
            conn.execute("PRAGMA query_only=ON")
            conn.execute("PRAGMA foreign_keys=ON")
            conn.execute(f"PRAGMA busy_timeout={busy_timeout_ms}")
            conn.execute("PRAGMA temp_store=MEMORY")
            conn.execute(f"PRAGMA cache_size=-{cache_kib}")
        else:
            conn.execute("PRAGMA journal_mode=WAL")
            conn.execute("PRAGMA synchronous=NORMAL")
            conn.execute("PRAGMA foreign_keys=ON")
            conn.execute(f"PRAGMA busy_timeout={busy_timeout_ms}")
            conn.execute("PRAGMA temp_store=MEMORY")
            conn.execute(f"PRAGMA cache_size=-{cache_kib}")
            conn.execute(f"PRAGMA journal_size_limit={journal_size_limit}")
            conn.execute(f"PRAGMA wal_autocheckpoint={wal_autocheckpoint}")
            _tighten_sqlite_permissions(db_path)
    except BaseException:
        conn.close()
        raise

    return conn


__all__ = [
    "BLAKE3_HEX_RE",
    "DEFAULT_MAX_ZIP_BYTES",
    "DEFAULT_MAX_ZIP_FILES",
    "EMPTY_BLAKE3",
    "HASH_CHUNK_SIZE",
    "StatCache",
    "async_blake3_file",
    "async_read_json",
    "async_sha256_file",
    "async_write_json",
    "atomic_write_bytes",
    "atomic_write_json",
    "blake3_bytes",
    "blake3_file",
    "is_valid_blake3",
    "is_valid_sha256",
    "open_sqlite_wal",
    "read_json",
    "safe_extract_zip",
    "sha256_bytes",
    "sha256_file",
    "unlink_quietly",
    "validate_blake3_hex",
    "verify_blake3",
    "verify_sha256",
]
