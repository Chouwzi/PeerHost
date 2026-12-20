"""Policy-enforced World file storage, streaming upload/download, and cached manifests.

All path operations pass through :func:`peerhost.shared.paths.resolve_within` and
:class:`peerhost.shared.policy.SyncPolicy` so traversal, escaping symlinks,
host-credential leaks, and uploads to ``restricted`` / ``readonly`` / ``ignored`` /
``meta`` paths are rejected uniformly.
"""

from __future__ import annotations

import asyncio
import contextlib
import errno
import hashlib
import math
import os
import stat
import tempfile
import threading
import time
from collections.abc import AsyncIterable, AsyncIterator, Awaitable, Callable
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
_WRITE_BUFFER_BYTES: int = 256 * 1024  # 256 KiB coalesced write buffer
DEFAULT_UPLOAD_ACQUIRE_TIMEOUT_SECONDS: float = 5.0
DEFAULT_UPLOAD_MAX_DURATION_SECONDS: float = 300.0
_LEASE_CHECK_INTERVAL_SECONDS: float = 5.0

_TreeSignature = tuple[tuple[str, int, int, int, int, bool], ...]
CommitGuard = Callable[[Callable[[], Any]], Awaitable[Any]]
_UNSET: Any = object()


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
    """Raised when an upload stream stalls past idle or total duration timeouts."""


class WorldUploadBusyError(WorldStoreError):
    """Raised when an upload cannot acquire an upload concurrency slot before timeout."""


class StorageQuotaExceededError(WorldStoreError):
    """Raised when committing an upload would exceed configured aggregate world quotas."""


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


async def _next_async_chunk(iterator: AsyncIterator[bytes]) -> bytes:
    return await iterator.__anext__()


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


def _write_and_hash(handle: BinaryIO, hasher: hashlib._Hash, data: bytes) -> None:
    """Update SHA-256 digest and write a coalesced buffer in a worker thread."""
    hasher.update(data)
    handle.write(data)


def _compute_manifest_etag(entries: list[ManifestFileEntry]) -> str:
    """Compute a deterministic strong quoted ETag for sorted manifest entries."""
    digest = hashlib.sha256()
    for entry in entries:
        digest.update(f"{entry.path}\0{entry.hash}\0{entry.size}\n".encode())
    return f'"{digest.hexdigest()[:32]}"'


def _scan_tree_signature(resolved_root: Path) -> _TreeSignature:
    """Build a lightweight stat signature across ``resolved_root`` without following symlinks.

    Captures directory and entry metadata (``st_ino``, ``st_size``, ``st_mtime_ns``,
    ``st_ctime_ns``, ``is_symlink``) so cached manifests detect out-of-band filesystem
    writes, deletes, overwrites, and symlink replacements immediately.
    """
    records: list[tuple[str, int, int, int, int, bool]] = []
    stack: list[tuple[Path, str]] = [(resolved_root, "")]
    while stack:
        current_dir, rel_prefix = stack.pop()
        try:
            dir_stat = current_dir.lstat()
        except OSError:
            continue
        records.append(
            (rel_prefix, dir_stat.st_ino, 0, dir_stat.st_mtime_ns, dir_stat.st_ctime_ns, False)
        )
        try:
            with os.scandir(current_dir) as it:
                entries = sorted(it, key=lambda e: e.name)
        except OSError:
            continue
        for entry in entries:
            name = entry.name
            if _is_temp_upload_name(name):
                continue
            rel_name = f"{rel_prefix}/{name}" if rel_prefix else name
            try:
                is_link = entry.is_symlink()
                st = entry.stat(follow_symlinks=False)
            except OSError:
                continue
            if not is_link and stat.S_ISDIR(st.st_mode):
                if name.casefold() == "meta":
                    continue
                stack.append((Path(entry.path), rel_name))
                continue
            records.append(
                (rel_name, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns, is_link)
            )
    records.sort(key=lambda item: item[0])
    return tuple(records)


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
        self._inflight_bytes: int = 0
        self._manifest_lock = threading.Lock()
        self._manifest_cache: (
            tuple[_TreeSignature | None, SyncPolicy, WorldManifestResponse, str] | None
        ) = None

    @property
    def world_dir(self) -> Path:
        """Root directory holding synchronized World files."""
        return self._world_dir

    @property
    def policy(self) -> SyncPolicy:
        """Active :class:`SyncPolicy` enforced on uploads, downloads, and manifests."""
        return self._policy

    @policy.setter
    def policy(self, new_policy: SyncPolicy) -> None:
        self._policy = new_policy
        self.invalidate_manifest_cache()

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

    @property
    def quota_lock(self) -> threading.Lock:
        """Lock serializing quota enforcement and atomic file replacement inside ``world_dir``."""
        return self._quota_lock

    @property
    def inflight_bytes(self) -> int:
        """Current aggregate bytes reserved by in-flight streaming uploads."""
        with self._quota_lock:
            return self._inflight_bytes

    def update_limits(
        self,
        *,
        max_upload_bytes: Any = _UNSET,
        max_world_bytes: Any = _UNSET,
        max_world_files: Any = _UNSET,
    ) -> None:
        """Update runtime upload size and aggregate world quota limits atomically."""
        if max_upload_bytes is not _UNSET and (
            isinstance(max_upload_bytes, bool)
            or not isinstance(max_upload_bytes, int)
            or max_upload_bytes < 1
        ):
            raise ValueError("max_upload_bytes must be at least 1.")
        if (
            max_world_bytes is not _UNSET
            and max_world_bytes is not None
            and (
                isinstance(max_world_bytes, bool)
                or not isinstance(max_world_bytes, int)
                or max_world_bytes < 1
            )
        ):
            raise ValueError("max_world_bytes must be at least 1 when set.")
        if (
            max_world_files is not _UNSET
            and max_world_files is not None
            and (
                isinstance(max_world_files, bool)
                or not isinstance(max_world_files, int)
                or max_world_files < 1
            )
        ):
            raise ValueError("max_world_files must be at least 1 when set.")

        with self._quota_lock:
            if max_upload_bytes is not _UNSET:
                self._max_upload_bytes = max_upload_bytes
            if max_world_bytes is not _UNSET:
                self._max_world_bytes = max_world_bytes
            if max_world_files is not _UNSET:
                self._max_world_files = max_world_files

    def invalidate_manifest_cache(self) -> None:
        """Discard any cached World manifest and ETag."""
        with self._manifest_lock:
            self._manifest_cache = None

    async def save_stream(
        self,
        relative_path: str,
        expected_hash: str,
        chunks: AsyncIterable[bytes],
        *,
        commit_guard: CommitGuard | None = None,
        acquire_timeout_seconds: float | None = DEFAULT_UPLOAD_ACQUIRE_TIMEOUT_SECONDS,
        max_duration_seconds: float | None = DEFAULT_UPLOAD_MAX_DURATION_SECONDS,
        lease_check: Callable[[], Awaitable[None]] | None = None,
        pre_commit_hook: Callable[[Path, int], Awaitable[None]] | None = None,
    ) -> Path:
        """Stream an uploaded file to a sibling temp file, verify SHA-256, and replace atomically.

        Coalesces small stream chunks into 256 KiB buffers and performs both
        SHA-256 hashing and file writes off the event loop. Verifies the digest
        in constant time **before** calling ``os.fsync()``, tracks in-flight
        bytes against ``max_world_bytes``, populates :attr:`stat_cache` on
        commit, and invalidates the cached manifest.
        """
        cleaned_hash = expected_hash.strip() if isinstance(expected_hash, str) else ""
        if not is_valid_sha256(cleaned_hash):
            raise IntegrityMismatchError(
                "Invalid X-File-Hash header; expected 64-char SHA-256 hex."
            )

        eff_acquire_timeout = _validate_optional_positive_timeout(
            acquire_timeout_seconds, name="acquire_timeout_seconds"
        )
        eff_max_duration = _validate_optional_positive_timeout(
            max_duration_seconds, name="max_duration_seconds"
        )

        try:
            normalized = normalize_rel_path(relative_path)
        except PathTraversalError as exc:
            raise InvalidWorldPathError("Invalid file path.") from exc

        allowed, reason = self._policy.can_upload(normalized)
        if not allowed:
            raise PolicyViolationError(reason or "Upload blocked by server policy.")

        target = self._resolve_upload_target(normalized)

        if eff_acquire_timeout is not None:
            try:
                await asyncio.wait_for(
                    self._upload_semaphore.acquire(),
                    timeout=eff_acquire_timeout,
                )
            except TimeoutError as exc:
                raise WorldUploadBusyError(
                    "Too many concurrent world uploads in progress; please retry."
                ) from exc
        else:
            await self._upload_semaphore.acquire()

        try:
            started_at = time.monotonic()
            deadline: float | None = (
                (started_at + eff_max_duration) if eff_max_duration is not None else None
            )
            last_lease_check = started_at
            lease_interval = max(0.01, float(_LEASE_CHECK_INTERVAL_SECONDS))

            def _check_deadline() -> None:
                if deadline is not None and time.monotonic() >= deadline:
                    raise UploadTimeoutError("Upload exceeded maximum total duration.")

            async def _maybe_check_lease(*, force: bool = False) -> None:
                nonlocal last_lease_check
                if lease_check is None:
                    return
                now = time.monotonic()
                if force or (now - last_lease_check) >= lease_interval:
                    await lease_check()
                    last_lease_check = time.monotonic()

            async def _read_next_chunk(iterator: AsyncIterator[bytes]) -> bytes:
                nonlocal last_lease_check
                _check_deadline()
                now = time.monotonic()
                chunk_deadline = (
                    (now + self._upload_chunk_timeout_seconds)
                    if self._upload_chunk_timeout_seconds is not None
                    else None
                )
                if lease_check is None:
                    timeout: float | None = None
                    timeout_is_total = False
                    if deadline is not None:
                        rem_total = deadline - now
                        if rem_total <= 0:
                            raise UploadTimeoutError("Upload exceeded maximum total duration.")
                        timeout = rem_total
                        timeout_is_total = True
                    if self._upload_chunk_timeout_seconds is not None and (
                        timeout is None or self._upload_chunk_timeout_seconds < timeout
                    ):
                        timeout = self._upload_chunk_timeout_seconds
                        timeout_is_total = False
                    try:
                        if timeout is not None:
                            with anyio.fail_after(timeout):
                                return await iterator.__anext__()
                        return await iterator.__anext__()
                    except TimeoutError as exc:
                        if timeout_is_total or (
                            deadline is not None and time.monotonic() >= deadline
                        ):
                            raise UploadTimeoutError(
                                "Upload exceeded maximum total duration."
                            ) from exc
                        raise UploadTimeoutError(
                            "Upload timed out waiting for chunk data."
                        ) from exc

                chunk_task: asyncio.Task[bytes] = asyncio.create_task(_next_async_chunk(iterator))
                try:
                    while not chunk_task.done():
                        cur = time.monotonic()
                        wait_candidates: list[tuple[float, str]] = []
                        if deadline is not None:
                            rem_total = deadline - cur
                            if rem_total <= 0:
                                raise UploadTimeoutError("Upload exceeded maximum total duration.")
                            wait_candidates.append((rem_total, "total"))
                        if chunk_deadline is not None:
                            rem_chunk = chunk_deadline - cur
                            if rem_chunk <= 0:
                                raise UploadTimeoutError(
                                    "Upload timed out waiting for chunk data."
                                )
                            wait_candidates.append((rem_chunk, "chunk"))
                        rem_lease = (last_lease_check + lease_interval) - cur
                        if rem_lease <= 0:
                            await lease_check()
                            last_lease_check = time.monotonic()
                            continue
                        wait_candidates.append((rem_lease, "lease"))

                        wait_s, reason_key = min(wait_candidates, key=lambda item: item[0])
                        done, _ = await asyncio.wait({chunk_task}, timeout=wait_s)
                        if done:
                            break
                        if reason_key == "lease":
                            await lease_check()
                            last_lease_check = time.monotonic()
                        elif reason_key == "total":
                            raise UploadTimeoutError("Upload exceeded maximum total duration.")
                        else:
                            raise UploadTimeoutError("Upload timed out waiting for chunk data.")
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

            raw_fd: int | None = None
            tmp_path: Path | None = None
            handle: BinaryIO | None = None
            reserved_bytes = 0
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
                pending = bytearray()
                total_bytes = 0
                iterator = chunks.__aiter__()
                while True:
                    try:
                        chunk = await _read_next_chunk(iterator)
                    except StopAsyncIteration:
                        break

                    await _maybe_check_lease()
                    _check_deadline()
                    if not chunk:
                        continue
                    chunk_len = len(chunk)
                    total_bytes += chunk_len
                    with self._quota_lock:
                        cur_max_upload = self._max_upload_bytes
                        cur_max_world = self._max_world_bytes
                        if total_bytes > cur_max_upload:
                            raise PayloadTooLargeError(
                                f"Upload exceeds maximum allowed size ({cur_max_upload} bytes)."
                            )
                        if cur_max_world is not None:
                            if (
                                total_bytes > cur_max_world
                                or (self._inflight_bytes + chunk_len) > cur_max_world
                            ):
                                raise StorageQuotaExceededError(
                                    "Upload exceeds configured world storage quota "
                                    f"({cur_max_world} bytes)."
                                )
                            self._inflight_bytes += chunk_len
                            reserved_bytes += chunk_len
                    pending.extend(chunk)
                    if len(pending) >= _WRITE_BUFFER_BYTES:
                        batch = bytes(pending)
                        pending.clear()
                        await anyio.to_thread.run_sync(
                            _write_and_hash, stream_handle, hasher, batch
                        )
                        await _maybe_check_lease()

                if pending:
                    batch = bytes(pending)
                    pending.clear()
                    await anyio.to_thread.run_sync(
                        _write_and_hash, stream_handle, hasher, batch
                    )

                await _maybe_check_lease(force=True)
                _check_deadline()

                # Verify SHA-256 BEFORE invoking os.fsync() so mismatched uploads
                # avoid wasted synchronous disk flushes.
                actual_hash = hasher.hexdigest()
                if not verify_sha256(actual_hash, cleaned_hash):
                    raise IntegrityMismatchError(
                        "Integrity mismatch: uploaded content does not match X-File-Hash."
                    )

                await anyio.to_thread.run_sync(self._flush_and_close, stream_handle)
                handle = None

                if pre_commit_hook is not None:
                    await pre_commit_hook(created_tmp, total_bytes)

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
                        try:
                            committed_stat = final_target.stat()
                        except OSError:
                            self._stat_cache.invalidate(normalized)
                        else:
                            self._stat_cache.set(
                                normalized,
                                committed_stat.st_mtime_ns,
                                committed_stat.st_size,
                                actual_hash,
                            )
                        self.invalidate_manifest_cache()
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
            finally:
                if reserved_bytes > 0:
                    with self._quota_lock:
                        self._inflight_bytes = max(0, self._inflight_bytes - reserved_bytes)
        finally:
            self._upload_semaphore.release()

        return target

    async def delete_file(
        self,
        relative_path: str,
        *,
        commit_guard: CommitGuard | None = None,
    ) -> bool:
        """Delete a single World file allowed by :meth:`SyncPolicy.can_upload`.

        Rejects traversal paths, symlinks, directories, ``meta/*``, host
        credentials, ``restricted``, ``readonly``, and ``ignored`` paths.
        Returns ``True`` if the file was deleted or ``False`` if it did not exist.
        """
        try:
            normalized = normalize_rel_path(relative_path)
        except PathTraversalError as exc:
            raise InvalidWorldPathError("Invalid file path.") from exc

        allowed, reason = self._policy.can_upload(normalized)
        if not allowed:
            raise PolicyViolationError(reason or "Delete blocked by server policy.")

        self._resolve_upload_target(normalized)

        def _delete() -> bool:
            with self._quota_lock:
                target = self._resolve_upload_target(normalized)
                try:
                    st = target.lstat()
                except FileNotFoundError:
                    return False
                except OSError as exc:
                    raise InvalidWorldPathError("Unable to inspect target path.") from exc
                if stat.S_ISLNK(st.st_mode):
                    raise PolicyViolationError("Symlinks are not permitted in world storage.")
                if stat.S_ISDIR(st.st_mode):
                    raise InvalidWorldPathError("Target path refers to a directory.")
                try:
                    target.unlink()
                except FileNotFoundError:
                    return False
                self._stat_cache.invalidate(normalized)
                self.invalidate_manifest_cache()
                return True

        if commit_guard is not None:
            result = await commit_guard(_delete)
            return bool(result)
        return await anyio.to_thread.run_sync(_delete)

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

    def _validate_download_target(self, relative_path: str) -> Path:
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
        return target

    def open_download(self, relative_path: str) -> tuple[Path, int]:
        """Validate ``relative_path`` for download and return ``(resolved_path, size_bytes)``.

        Rejects traversal paths, symlinks (both escaping and in-tree), ``meta/*``
        paths, host tunnel credentials, ``ignored`` files (via the same
        :meth:`SyncPolicy.should_include_in_manifest` predicate used for
        manifests), missing files, and directories.
        """
        target = self._validate_download_target(relative_path)

        if not target.is_file():
            raise WorldFileNotFoundError("File not found.")

        try:
            size = target.stat().st_size
        except OSError as exc:
            raise WorldFileNotFoundError("File not found.") from exc

        return target, size

    async def open_download_handle(self, relative_path: str) -> tuple[int, int]:
        """Open a validated World file descriptor with ``O_NOFOLLOW`` off the event loop.

        Returns ``(fd, size_bytes)`` obtained via ``os.fstat(fd)`` so callers
        can stream directly from the pinned descriptor without stat/open TOCTOU.
        Caller owns closing ``fd``.
        """
        return await anyio.to_thread.run_sync(self._open_download_handle_sync, relative_path)

    def _open_download_handle_sync(self, relative_path: str) -> tuple[int, int]:
        target = self._validate_download_target(relative_path)
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
        try:
            fd = os.open(target, flags)
        except OSError as exc:
            if exc.errno in (errno.ELOOP, errno.EMLINK):
                raise PolicyViolationError("Access denied.") from exc
            if exc.errno in (errno.ENOENT, errno.ENOTDIR, errno.EISDIR):
                raise WorldFileNotFoundError("File not found.") from exc
            raise WorldFileNotFoundError("File not found.") from exc

        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise WorldFileNotFoundError("File not found.")
            return fd, st.st_size
        except BaseException:
            with contextlib.suppress(OSError):
                os.close(fd)
            raise

    async def build_manifest_with_etag(self) -> tuple[WorldManifestResponse, str]:
        """Return ``(manifest, etag)`` using a cache guarded by a live tree signature."""
        return await anyio.to_thread.run_sync(self._build_manifest_with_etag_sync)

    async def build_manifest(self) -> WorldManifestResponse:
        """Scan ``world_dir`` off the event loop and return a deterministically sorted manifest."""
        manifest, _ = await self.build_manifest_with_etag()
        return manifest

    def _build_manifest_with_etag_sync(self) -> tuple[WorldManifestResponse, str]:
        policy = self._policy
        if not self._world_dir.is_dir():
            with self._manifest_lock:
                cached = self._manifest_cache
                if cached is not None and cached[0] is None and cached[1] is policy:
                    return cached[2], cached[3]
            self._stat_cache.clear()
            empty = WorldManifestResponse(files=[], total_files=0, total_size=0)
            etag = _compute_manifest_etag([])
            with self._manifest_lock:
                self._manifest_cache = (None, policy, empty, etag)
            return empty, etag

        resolved_root = self._world_dir.resolve()
        signature = _scan_tree_signature(resolved_root)
        with self._manifest_lock:
            cached = self._manifest_cache
            if cached is not None and cached[0] == signature and cached[1] is policy:
                return cached[2], cached[3]

        manifest = self._build_manifest_sync(resolved_root=resolved_root, policy=policy)
        etag = _compute_manifest_etag(manifest.files)
        # Re-read signature only if we want strict race safety; caching under the
        # pre-scan signature ensures any concurrent mutation mismatches on next call.
        with self._manifest_lock:
            self._manifest_cache = (signature, policy, manifest, etag)
        return manifest, etag

    def _build_manifest_sync(
        self,
        *,
        resolved_root: Path | None = None,
        policy: SyncPolicy | None = None,
    ) -> WorldManifestResponse:
        active_policy = policy if policy is not None else self._policy
        if resolved_root is None:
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
                    if not active_policy.should_include_in_manifest(normalized):
                        continue
                    resolved_file = resolve_within(resolved_root, normalized)
                    resolved_rel = normalize_rel_path(
                        resolved_file.relative_to(resolved_root).as_posix()
                    )
                    if not active_policy.should_include_in_manifest(resolved_rel):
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
    "DEFAULT_UPLOAD_ACQUIRE_TIMEOUT_SECONDS",
    "DEFAULT_UPLOAD_MAX_DURATION_SECONDS",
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
    "WorldUploadBusyError",
]
