"""Policy-enforced World file storage, streaming upload/download, and cached manifests.

All path operations pass through :func:`peerhost.shared.paths.resolve_within` and
:class:`peerhost.shared.policy.SyncPolicy` so traversal, escaping symlinks,
host-credential leaks, and uploads to ``restricted`` / ``readonly`` / ``ignored`` /
``meta`` paths are rejected uniformly.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import math
import os
import tempfile
import threading
from collections.abc import AsyncIterable, Awaitable, Callable
from pathlib import Path
from typing import Any, BinaryIO

import anyio

from peerhost.shared.files import (
    HASH_CHUNK_SIZE,
    StatCache,
    is_valid_sha256,
    unlink_quietly,
    verify_sha256,
)
from peerhost.shared.paths import (
    PathTraversalError,
    has_symlink_component,
    normalize_rel_path,
    resolve_within,
)
from peerhost.shared.policy import DEFAULT_SYNC_POLICY, SyncPolicy
from peerhost.shared.protocol import ManifestFileEntry, WorldManifestResponse

_TEMP_FILE_PREFIX: str = ".ph-"
_TEMP_FILE_SUFFIX: str = ".tmp"

CommitGuard = Callable[[Callable[[], Any]], Awaitable[Any]]


class WorldStoreError(Exception):
    """Base domain exception for World file store operations."""


class InvalidWorldPathError(WorldStoreError):
    """Raised when a relative path is malformed or attempts to escape ``world_dir``."""


class PolicyViolationError(WorldStoreError):
    """Raised when a requested upload or download is blocked by :class:`SyncPolicy`."""


class WorldFileNotFoundError(WorldStoreError):
    """Raised when a requested World file does not exist or is a directory."""


class PayloadTooLargeError(WorldStoreError):
    """Raised when an upload stream exceeds ``max_upload_bytes``."""


class IntegrityMismatchError(WorldStoreError):
    """Raised when ``X-File-Hash`` is malformed or does not match streamed bytes."""


class PathConflictError(WorldStoreError):
    """Raised when an upload path collides with an existing file or directory component."""


class UploadTimeoutError(WorldStoreError):
    """Raised when an upload stream stalls past ``upload_chunk_timeout_seconds``."""


class StorageQuotaExceededError(WorldStoreError):
    """Raised when committing an upload would exceed configured aggregate world quotas."""


def _is_temp_upload_name(filename: str) -> bool:
    return filename.startswith(_TEMP_FILE_PREFIX) and filename.endswith(_TEMP_FILE_SUFFIX)


def _create_sibling_temp_file(target: Path) -> tuple[Path, int]:
    """Ensure parent directory exists and open a unique sibling temp file descriptor."""
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        fd, raw_name = tempfile.mkstemp(
            dir=target.parent,
            prefix=_TEMP_FILE_PREFIX,
            suffix=_TEMP_FILE_SUFFIX,
        )
    except (FileExistsError, NotADirectoryError, IsADirectoryError) as exc:
        raise PathConflictError(
            "Upload path conflicts with an existing file or directory."
        ) from exc
    return Path(raw_name), fd


class WorldStore:
    """Deep module encapsulating World file persistence, downloads, and manifest scans."""

    def __init__(
        self,
        world_dir: Path,
        *,
        policy: SyncPolicy = DEFAULT_SYNC_POLICY,
        stat_cache: StatCache | None = None,
        max_upload_bytes: int = 512 * 1024 * 1024,
        max_concurrent_uploads: int = 16,
        upload_chunk_timeout_seconds: float | None = 60.0,
        max_world_bytes: int | None = None,
        max_world_files: int | None = None,
    ) -> None:
        if max_upload_bytes < 1:
            raise ValueError("max_upload_bytes must be at least 1.")
        if max_concurrent_uploads < 1:
            raise ValueError("max_concurrent_uploads must be at least 1.")
        if upload_chunk_timeout_seconds is not None and (
            isinstance(upload_chunk_timeout_seconds, bool)
            or not math.isfinite(upload_chunk_timeout_seconds)
            or upload_chunk_timeout_seconds <= 0
        ):
            raise ValueError("upload_chunk_timeout_seconds must be a positive finite number.")
        if max_world_bytes is not None and max_world_bytes < 1:
            raise ValueError("max_world_bytes must be at least 1 when set.")
        if max_world_files is not None and max_world_files < 1:
            raise ValueError("max_world_files must be at least 1 when set.")

        self._world_dir = world_dir
        self._policy = policy
        self._stat_cache = stat_cache if stat_cache is not None else StatCache()
        self._max_upload_bytes = max_upload_bytes
        self._max_concurrent_uploads = max_concurrent_uploads
        self._upload_chunk_timeout_seconds = upload_chunk_timeout_seconds
        self._max_world_bytes = max_world_bytes
        self._max_world_files = max_world_files
        self._upload_semaphore = asyncio.Semaphore(max_concurrent_uploads)
        self._quota_lock = threading.Lock()

    @property
    def world_dir(self) -> Path:
        """Root directory holding synchronized World files."""
        return self._world_dir

    @property
    def policy(self) -> SyncPolicy:
        """Active :class:`SyncPolicy` enforced on uploads, downloads, and manifests."""
        return self._policy

    @property
    def stat_cache(self) -> StatCache:
        """Instance-scoped stat-based SHA-256 cache."""
        return self._stat_cache

    @property
    def max_upload_bytes(self) -> int:
        """Maximum accepted byte size for a single uploaded World file."""
        return self._max_upload_bytes

    @property
    def max_concurrent_uploads(self) -> int:
        """Maximum concurrent in-flight upload streams."""
        return self._max_concurrent_uploads

    @property
    def upload_chunk_timeout_seconds(self) -> float | None:
        """Maximum idle seconds allowed between streamed upload chunks."""
        return self._upload_chunk_timeout_seconds

    @property
    def max_world_bytes(self) -> int | None:
        """Optional aggregate byte quota for files inside ``world_dir``."""
        return self._max_world_bytes

    @property
    def max_world_files(self) -> int | None:
        """Optional aggregate file-count quota for files inside ``world_dir``."""
        return self._max_world_files

    async def save_stream(
        self,
        relative_path: str,
        expected_hash: str,
        chunks: AsyncIterable[bytes],
        *,
        commit_guard: CommitGuard | None = None,
    ) -> Path:
        """Stream an uploaded file to a sibling temp file, verify SHA-256, and replace atomically.

        Enforces path containment, ``SyncPolicy.can_upload`` (blocking ``meta/*``,
        host credentials, ``restricted``, ``readonly``, and ``ignored`` paths),
        upload concurrency limits, per-chunk idle timeout, incremental
        ``max_upload_bytes`` accounting, optional aggregate world quotas,
        constant-time SHA-256 checks, and an optional ``commit_guard`` wrapping
        the final ``os.replace``.
        """
        cleaned_hash = expected_hash.strip() if isinstance(expected_hash, str) else ""
        if not is_valid_sha256(cleaned_hash):
            raise IntegrityMismatchError(
                "Invalid X-File-Hash header; expected 64-char SHA-256 hex."
            )

        try:
            normalized = normalize_rel_path(relative_path)
        except PathTraversalError as exc:
            raise InvalidWorldPathError("Invalid file path.") from exc

        allowed, reason = self._policy.can_upload(normalized)
        if not allowed:
            raise PolicyViolationError(reason or "Upload blocked by server policy.")

        target = self._resolve_upload_target(normalized)

        async with self._upload_semaphore:
            raw_fd: int | None = None
            tmp_path: Path | None = None
            handle: BinaryIO | None = None
            try:
                created_tmp, fd = await anyio.to_thread.run_sync(
                    _create_sibling_temp_file, target
                )
                raw_fd = fd
                tmp_path = created_tmp
                stream_handle = os.fdopen(fd, "wb")
                handle = stream_handle
                raw_fd = None

                # Re-verify containment, symlinks, and policy after parent creation.
                target = self._resolve_upload_target(normalized)

                hasher = hashlib.sha256()
                total_bytes = 0
                iterator = chunks.__aiter__()
                while True:
                    try:
                        if self._upload_chunk_timeout_seconds is not None:
                            with anyio.fail_after(self._upload_chunk_timeout_seconds):
                                chunk = await iterator.__anext__()
                        else:
                            chunk = await iterator.__anext__()
                    except StopAsyncIteration:
                        break
                    except TimeoutError as exc:
                        raise UploadTimeoutError(
                            "Upload timed out waiting for chunk data."
                        ) from exc

                    if not chunk:
                        continue
                    total_bytes += len(chunk)
                    if total_bytes > self._max_upload_bytes:
                        raise PayloadTooLargeError(
                            f"Upload exceeds maximum allowed size ({self._max_upload_bytes} bytes)."
                        )
                    if self._max_world_bytes is not None and total_bytes > self._max_world_bytes:
                        raise StorageQuotaExceededError(
                            f"Upload exceeds configured world storage quota "
                            f"({self._max_world_bytes} bytes)."
                        )
                    hasher.update(chunk)
                    await anyio.to_thread.run_sync(stream_handle.write, chunk)

                await anyio.to_thread.run_sync(self._flush_and_close, stream_handle)
                handle = None

                actual_hash = hasher.hexdigest()
                if not verify_sha256(actual_hash, cleaned_hash):
                    raise IntegrityMismatchError(
                        "Integrity mismatch: uploaded content does not match X-File-Hash."
                    )

                def _commit() -> Path:
                    with self._quota_lock:
                        final_target = self._resolve_upload_target(normalized)
                        self._enforce_world_quotas_locked(final_target, total_bytes)
                        try:
                            os.replace(created_tmp, final_target)
                        except (FileExistsError, NotADirectoryError, IsADirectoryError) as exc:
                            raise PathConflictError(
                                "Upload path conflicts with an existing file or directory."
                            ) from exc
                        return final_target

                if commit_guard is not None:
                    committed_target = await commit_guard(_commit)
                    target = committed_target if isinstance(committed_target, Path) else target
                else:
                    target = await anyio.to_thread.run_sync(_commit)
                tmp_path = None
            except BaseException:
                with anyio.CancelScope(shield=True):
                    if handle is not None:
                        with contextlib.suppress(OSError):
                            await anyio.to_thread.run_sync(handle.close)
                    elif raw_fd is not None:
                        with contextlib.suppress(OSError):
                            os.close(raw_fd)
                    if tmp_path is not None:
                        await anyio.to_thread.run_sync(unlink_quietly, tmp_path)
                raise

        self._stat_cache.invalidate(normalized)
        return target

    def _enforce_world_quotas_locked(self, target: Path, incoming_bytes: int) -> None:
        if self._max_world_bytes is None and self._max_world_files is None:
            return
        if not self._world_dir.is_dir():
            total_bytes = 0
            total_files = 0
        else:
            resolved_root = self._world_dir.resolve()
            total_bytes, total_files = self._measure_world_usage(
                resolved_root, exclude_target=target
            )

        if self._max_world_files is not None and (total_files + 1) > self._max_world_files:
            raise StorageQuotaExceededError(
                f"Upload exceeds configured world file count quota ({self._max_world_files} files)."
            )
        if self._max_world_bytes is not None and (
            total_bytes + incoming_bytes
        ) > self._max_world_bytes:
            raise StorageQuotaExceededError(
                f"Upload exceeds configured world storage quota ({self._max_world_bytes} bytes)."
            )

    @staticmethod
    def _measure_world_usage(
        resolved_root: Path,
        *,
        exclude_target: Path | None = None,
    ) -> tuple[int, int]:
        total_bytes = 0
        total_files = 0
        for current_dir, dirnames, filenames in os.walk(resolved_root, followlinks=False):
            current_path = Path(current_dir)
            dirnames[:] = [
                dirname
                for dirname in dirnames
                if dirname.casefold() != "meta" and not (current_path / dirname).is_symlink()
            ]
            for filename in filenames:
                if _is_temp_upload_name(filename):
                    continue
                candidate = current_path / filename
                try:
                    if candidate.is_symlink() or not candidate.is_file():
                        continue
                    if exclude_target is not None and candidate == exclude_target:
                        continue
                    total_bytes += candidate.stat().st_size
                    total_files += 1
                except OSError:
                    continue
        return total_bytes, total_files

    def cleanup_stale_temp_files(self) -> int:
        """Remove stale regular non-symlink ``.ph-*.tmp`` files inside ``world_dir``."""
        if not self._world_dir.is_dir() or self._world_dir.is_symlink():
            return 0
        resolved_root = self._world_dir.resolve()
        removed = 0
        for current_dir, dirnames, filenames in os.walk(resolved_root, followlinks=False):
            current_path = Path(current_dir)
            dirnames[:] = [
                dirname
                for dirname in dirnames
                if dirname.casefold() != "meta" and not (current_path / dirname).is_symlink()
            ]
            for filename in filenames:
                if not _is_temp_upload_name(filename):
                    continue
                candidate = current_path / filename
                try:
                    if candidate.is_symlink() or not candidate.is_file():
                        continue
                except OSError:
                    continue
                unlink_quietly(candidate)
                removed += 1
        return removed

    def _resolve_upload_target(self, normalized: str) -> Path:
        """Resolve an upload target, blocking escaping/in-tree symlinks and policy bypasses."""
        try:
            resolved_root = self._world_dir.resolve()
            target = resolve_within(resolved_root, normalized)
            resolved_rel = normalize_rel_path(target.relative_to(resolved_root).as_posix())
        except (PathTraversalError, ValueError, OSError) as exc:
            raise InvalidWorldPathError("Invalid file path.") from exc

        allowed, reason = self._policy.can_upload(resolved_rel)
        if not allowed:
            raise PolicyViolationError(reason or "Upload blocked by server policy.")

        if has_symlink_component(resolved_root, normalized):
            raise PolicyViolationError("Symlinks are not permitted in world storage.")

        if target.is_dir():
            raise InvalidWorldPathError("Target path refers to a directory.")

        return target

    @staticmethod
    def _flush_and_close(handle: BinaryIO) -> None:
        try:
            handle.flush()
            os.fsync(handle.fileno())
        finally:
            handle.close()

    def open_download(self, relative_path: str) -> tuple[Path, int]:
        """Validate ``relative_path`` for download and return ``(resolved_path, size_bytes)``.

        Rejects traversal paths, symlinks (both escaping and in-tree), ``meta/*``
        paths, host tunnel credentials, ``ignored`` files (via the same
        :meth:`SyncPolicy.should_include_in_manifest` predicate used for
        manifests), missing files, and directories.
        """
        try:
            normalized = normalize_rel_path(relative_path)
        except PathTraversalError as exc:
            raise InvalidWorldPathError("Invalid file path.") from exc

        if not self._policy.should_include_in_manifest(normalized):
            raise PolicyViolationError("Access denied.")

        try:
            resolved_root = self._world_dir.resolve()
            target = resolve_within(resolved_root, normalized)
            resolved_rel = normalize_rel_path(target.relative_to(resolved_root).as_posix())
        except (PathTraversalError, ValueError, OSError) as exc:
            raise InvalidWorldPathError("Invalid file path.") from exc

        if not self._policy.should_include_in_manifest(resolved_rel) or has_symlink_component(
            resolved_root, normalized
        ):
            raise PolicyViolationError("Access denied.")

        if not target.is_file():
            raise WorldFileNotFoundError("File not found.")

        try:
            size = target.stat().st_size
        except OSError as exc:
            raise WorldFileNotFoundError("File not found.") from exc

        return target, size

    async def build_manifest(self) -> WorldManifestResponse:
        """Scan ``world_dir`` off the event loop and return a deterministically sorted manifest."""
        return await anyio.to_thread.run_sync(self._build_manifest_sync)

    def _build_manifest_sync(self) -> WorldManifestResponse:
        if not self._world_dir.is_dir():
            self._stat_cache.clear()
            return WorldManifestResponse(files=[], total_files=0, total_size=0)

        resolved_root = self._world_dir.resolve()
        entries: list[ManifestFileEntry] = []
        seen_paths: list[str] = []

        for current_dir, dirnames, filenames in os.walk(resolved_root, followlinks=False):
            current_path = Path(current_dir)
            # Prune symlinked subdirectories and meta folders early without following them.
            safe_dirs: list[str] = []
            for dirname in dirnames:
                if dirname.casefold() == "meta":
                    continue
                subdir = current_path / dirname
                if subdir.is_symlink():
                    continue
                safe_dirs.append(dirname)
            dirnames[:] = sorted(safe_dirs)

            for filename in sorted(filenames):
                candidate = current_path / filename
                try:
                    if candidate.is_symlink():
                        continue
                    rel_path = candidate.relative_to(resolved_root).as_posix()
                    normalized = normalize_rel_path(rel_path)
                    if has_symlink_component(resolved_root, normalized):
                        continue
                    if not self._policy.should_include_in_manifest(normalized):
                        continue
                    resolved_file = resolve_within(resolved_root, normalized)
                    resolved_rel = normalize_rel_path(
                        resolved_file.relative_to(resolved_root).as_posix()
                    )
                    if not self._policy.should_include_in_manifest(resolved_rel):
                        continue
                    if resolved_file.is_symlink() or not resolved_file.is_file():
                        continue
                    stat_info = resolved_file.stat()
                    digest = self._stat_cache.get_or_hash(
                        resolved_file,
                        normalized,
                        chunk_size=HASH_CHUNK_SIZE,
                    )
                except (PathTraversalError, ValueError, OSError):
                    continue

                seen_paths.append(normalized)
                entries.append(
                    ManifestFileEntry(
                        path=normalized,
                        hash=digest,
                        size=stat_info.st_size,
                    )
                )

        self._stat_cache.prune(seen_paths)
        entries.sort(key=lambda item: item.path)
        total_size = sum(item.size for item in entries)
        return WorldManifestResponse(
            files=entries,
            total_files=len(entries),
            total_size=total_size,
        )


__all__ = [
    "CommitGuard",
    "IntegrityMismatchError",
    "InvalidWorldPathError",
    "PathConflictError",
    "PayloadTooLargeError",
    "PolicyViolationError",
    "StorageQuotaExceededError",
    "UploadTimeoutError",
    "WorldFileNotFoundError",
    "WorldStore",
    "WorldStoreError",
]
