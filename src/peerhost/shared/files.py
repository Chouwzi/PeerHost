"""Streaming SHA-256 hashing, stat-based hash caching, atomic file I/O, and safe zip extraction."""

from __future__ import annotations

import contextlib
import functools
import hashlib
import hmac
import json
import os
import re
import stat
import tempfile
import threading
import zipfile
from collections.abc import Iterable
from pathlib import Path
from typing import Any

import anyio

from peerhost.shared.paths import PathTraversalError, normalize_rel_path, resolve_within

HASH_CHUNK_SIZE: int = 65536  # 64 KiB
DEFAULT_MAX_ZIP_BYTES: int = 512 * 1024 * 1024  # 512 MiB
DEFAULT_MAX_ZIP_FILES: int = 10_000

_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_POSIX_TYPE_MASK = 0o170000
_POSIX_SYMLINK_TYPE = 0o120000
_ALLOWED_POSIX_TYPES = frozenset({0, stat.S_IFREG, stat.S_IFDIR})


def sha256_file(path: Path, chunk_size: int = HASH_CHUNK_SIZE) -> str:
    """Compute the lowercase hexadecimal SHA-256 digest of ``path`` via streaming reads."""
    if chunk_size <= 0:
        raise ValueError("chunk_size must be a positive integer.")
    hasher = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(chunk_size):
            hasher.update(chunk)
    return hasher.hexdigest()


async def async_sha256_file(path: Path, chunk_size: int = HASH_CHUNK_SIZE) -> str:
    """Compute the SHA-256 digest of ``path`` off the active async event loop."""
    return await anyio.to_thread.run_sync(sha256_file, path, chunk_size)


def sha256_bytes(data: bytes) -> str:
    """Compute the lowercase hexadecimal SHA-256 digest of an in-memory byte buffer."""
    return hashlib.sha256(data).hexdigest()


def verify_sha256(actual: str, expected: str) -> bool:
    """Compare two 64-character hexadecimal SHA-256 digests in constant time."""
    if not isinstance(actual, str) or not isinstance(expected, str):
        return False
    actual_norm = actual.lower()
    expected_norm = expected.lower()
    if (
        _SHA256_HEX_RE.fullmatch(actual_norm) is None
        or _SHA256_HEX_RE.fullmatch(expected_norm) is None
    ):
        return False
    return hmac.compare_digest(actual_norm, expected_norm)


class StatCache:
    """Thread-safe, instance-scoped SHA-256 cache keyed by normalized relative path.

    Each entry records ``(mtime_ns, size, sha256)`` and recomputes the digest only
    when either ``mtime_ns`` or ``size`` changes.
    """

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._entries: dict[str, tuple[int, int, str]] = {}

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

        Hashing runs outside the cache lock so concurrent readers are not blocked.
        If the file stat changes mid-hash, the digest is returned without caching a
        potentially torn tuple.
        """
        key = normalize_rel_path(rel_path)
        before = path.stat()
        with self._lock:
            entry = self._entries.get(key)
            if entry is not None and entry[0] == before.st_mtime_ns and entry[1] == before.st_size:
                return entry[2]

        digest = sha256_file(path, chunk_size=chunk_size)
        after = path.stat()
        if after.st_mtime_ns == before.st_mtime_ns and after.st_size == before.st_size:
            with self._lock:
                self._entries[key] = (before.st_mtime_ns, before.st_size, digest)
        return digest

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


def _unlink_quietly(path: Path) -> None:
    with contextlib.suppress(OSError):
        path.unlink(missing_ok=True)


def atomic_write_bytes(path: Path, data: bytes, *, mode: int | None = None) -> None:
    """Atomically write ``data`` to ``path`` via a unique sibling temp file and ``os.replace``.

    Creates parent directories if absent, applies ``os.chmod(tmp, mode)`` on POSIX
    before replacing, flushes and fsyncs the descriptor, and deletes the temporary
    file if any error occurs.
    """
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=path.parent,
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as handle:
            tmp_path = Path(handle.name)
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        if mode is not None and os.name == "posix":
            os.chmod(tmp_path, mode)
        os.replace(tmp_path, path)
    except BaseException:
        if tmp_path is not None:
            _unlink_quietly(tmp_path)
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


def read_json(path: Path, default: Any = None) -> Any:
    """Read and decode a UTF-8 JSON file, returning ``default`` if the file does not exist.

    Raises ``json.JSONDecodeError`` on malformed JSON and ``OSError`` on I/O failures
    so callers handle corruption explicitly rather than masking it.
    """
    try:
        content = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return default
    return json.loads(content)


async def async_read_json(path: Path, default: Any = None) -> Any:
    """Read and decode a UTF-8 JSON file in a worker thread."""
    return await anyio.to_thread.run_sync(read_json, path, default)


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


def safe_extract_zip(
    zip_path: Path,
    dest_dir: Path,
    *,
    max_total_bytes: int = DEFAULT_MAX_ZIP_BYTES,
    max_files: int = DEFAULT_MAX_ZIP_FILES,
) -> list[Path]:
    """Extract a ZIP archive into ``dest_dir`` with zip-slip, symlink, and zip-bomb defenses.

    Raises:
        PathTraversalError: If any entry attempts path traversal or represents a
            symlink / special POSIX file node.
        ValueError: If entry count or actual decompressed size exceeds the limits.
    """
    if max_total_bytes < 0:
        raise ValueError("max_total_bytes must be non-negative.")
    if max_files < 0:
        raise ValueError("max_files must be non-negative.")

    dest_dir.mkdir(parents=True, exist_ok=True)
    extracted: list[Path] = []
    file_count = 0
    total_bytes = 0

    with zipfile.ZipFile(zip_path, "r") as archive:
        for info in archive.infolist():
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

            if info.is_dir():
                if info.filename in (".", "./"):
                    continue
                target_dir = resolve_within(dest_dir, info.filename)
                target_dir.mkdir(parents=True, exist_ok=True)
                continue

            file_count += 1
            if file_count > max_files:
                raise ValueError(f"ZIP archive exceeds maximum file count ({max_files}).")
            if info.file_size < 0 or total_bytes + info.file_size > max_total_bytes:
                raise ValueError(
                    f"ZIP archive exceeds maximum decompressed size ({max_total_bytes} bytes)."
                )

            target_file = resolve_within(dest_dir, info.filename)
            target_file.parent.mkdir(parents=True, exist_ok=True)

            tmp_path: Path | None = None
            try:
                with (
                    archive.open(info, "r") as src,
                    tempfile.NamedTemporaryFile(
                        mode="wb",
                        dir=target_file.parent,
                        prefix=f".{target_file.name}.",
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
                os.replace(tmp_path, target_file)
            except BaseException:
                if tmp_path is not None:
                    _unlink_quietly(tmp_path)
                raise

            extracted.append(target_file)

    return extracted


__all__ = [
    "DEFAULT_MAX_ZIP_BYTES",
    "DEFAULT_MAX_ZIP_FILES",
    "HASH_CHUNK_SIZE",
    "StatCache",
    "async_read_json",
    "async_sha256_file",
    "async_write_json",
    "atomic_write_bytes",
    "atomic_write_json",
    "read_json",
    "safe_extract_zip",
    "sha256_bytes",
    "sha256_file",
    "verify_sha256",
]
