"""Policy-enforced World file storage, streaming upload/download, and cached manifests.

All path operations pass through :func:`peerhost.shared.paths.resolve_within` and
:class:`peerhost.shared.policy.SyncPolicy` so traversal, escaping symlinks,
host-credential leaks, and uploads to ``restricted`` / ``readonly`` / ``ignored`` /
``meta`` paths are rejected uniformly.
"""

from __future__ import annotations

import contextlib
import hashlib
import os
import re
import tempfile
from collections.abc import AsyncIterable
from pathlib import Path
from typing import BinaryIO

import anyio

from peerhost.shared.files import HASH_CHUNK_SIZE, StatCache, verify_sha256
from peerhost.shared.paths import PathTraversalError, normalize_rel_path, resolve_within
from peerhost.shared.policy import DEFAULT_SYNC_POLICY, SyncPolicy
from peerhost.shared.protocol import ManifestFileEntry, WorldManifestResponse

_SHA256_HEX_RE = re.compile(r"^[0-9a-fA-F]{64}$")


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


def _unlink_quietly(path: Path) -> None:
    with contextlib.suppress(OSError):
        path.unlink(missing_ok=True)


def _has_symlink_component(resolved_root: Path, normalized_rel: str) -> bool:
    """Return ``True`` if any path segment under ``resolved_root`` is a symlink."""
    current = resolved_root
    for segment in normalized_rel.split("/"):
        current = current / segment
        try:
            if current.is_symlink():
                return True
        except OSError:
            return True
    return False


def _create_sibling_temp_file(target: Path) -> tuple[Path, int]:
    """Ensure parent directory exists and open a unique sibling temp file descriptor."""
    target.parent.mkdir(parents=True, exist_ok=True)
    fd, raw_name = tempfile.mkstemp(
        dir=target.parent,
        prefix=f".{target.name}.",
        suffix=".tmp",
    )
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
    ) -> None:
        if max_upload_bytes < 1:
            raise ValueError("max_upload_bytes must be at least 1.")

        self._world_dir = world_dir
        self._policy = policy
        self._stat_cache = stat_cache if stat_cache is not None else StatCache()
        self._max_upload_bytes = max_upload_bytes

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

    async def save_stream(
        self,
        relative_path: str,
        expected_hash: str,
        chunks: AsyncIterable[bytes],
    ) -> Path:
        """Stream an uploaded file to a sibling temp file, verify SHA-256, and replace atomically.

        Enforces path containment, ``SyncPolicy.can_upload`` (blocking ``meta/*``,
        host credentials, ``restricted``, ``readonly``, and ``ignored`` paths),
        incremental ``max_upload_bytes`` accounting, and constant-time SHA-256 checks.
        """
        cleaned_hash = expected_hash.strip() if isinstance(expected_hash, str) else ""
        if _SHA256_HEX_RE.fullmatch(cleaned_hash) is None:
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

        tmp_path: Path | None = None
        handle = None
        try:
            created_tmp, fd = await anyio.to_thread.run_sync(_create_sibling_temp_file, target)
            tmp_path = created_tmp
            handle = os.fdopen(fd, "wb")

            # Re-verify containment, symlinks, and policy after parent creation.
            target = self._resolve_upload_target(normalized)

            hasher = hashlib.sha256()
            total_bytes = 0
            async for chunk in chunks:
                if not chunk:
                    continue
                total_bytes += len(chunk)
                if total_bytes > self._max_upload_bytes:
                    raise PayloadTooLargeError(
                        f"Upload exceeds maximum allowed size ({self._max_upload_bytes} bytes)."
                    )
                hasher.update(chunk)
                await anyio.to_thread.run_sync(handle.write, chunk)

            await anyio.to_thread.run_sync(self._flush_and_close, handle)
            handle = None

            actual_hash = hasher.hexdigest()
            if not verify_sha256(actual_hash, cleaned_hash):
                raise IntegrityMismatchError(
                    "Integrity mismatch: uploaded content does not match X-File-Hash."
                )

            await anyio.to_thread.run_sync(os.replace, created_tmp, target)
            tmp_path = None
        except BaseException:
            if handle is not None:
                with contextlib.suppress(OSError):
                    await anyio.to_thread.run_sync(handle.close)
            if tmp_path is not None:
                await anyio.to_thread.run_sync(_unlink_quietly, tmp_path)
            raise

        self._stat_cache.invalidate(normalized)
        return target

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

        if _has_symlink_component(resolved_root, normalized):
            raise PolicyViolationError("Symlinks are not permitted in world storage.")

        if target.is_dir():
            raise InvalidWorldPathError("Target path refers to a directory.")

        return target

    @staticmethod
    def _flush_and_close(handle: BinaryIO) -> None:
        handle.flush()
        os.fsync(handle.fileno())
        handle.close()

    def open_download(self, relative_path: str) -> tuple[Path, int]:
        """Validate ``relative_path`` for download and return ``(resolved_path, size_bytes)``.

        Rejects traversal paths, symlinks (both escaping and in-tree), ``meta/*``
        paths, host tunnel credentials (``cert.pem``, ``*.pem``, ``*.key``,
        ``config.yaml``, ``cloudflared-tunnel/*.json``), missing files, and
        directories.
        """
        try:
            normalized = normalize_rel_path(relative_path)
        except PathTraversalError as exc:
            raise InvalidWorldPathError("Invalid file path.") from exc

        if self._policy.is_meta(normalized) or self._policy.is_host_credential_path(normalized):
            raise PolicyViolationError("Access denied.")

        try:
            resolved_root = self._world_dir.resolve()
            target = resolve_within(resolved_root, normalized)
            resolved_rel = normalize_rel_path(target.relative_to(resolved_root).as_posix())
        except (PathTraversalError, ValueError, OSError) as exc:
            raise InvalidWorldPathError("Invalid file path.") from exc

        if (
            self._policy.is_meta(resolved_rel)
            or self._policy.is_host_credential_path(resolved_rel)
            or _has_symlink_component(resolved_root, normalized)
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
                    if _has_symlink_component(resolved_root, normalized):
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
    "IntegrityMismatchError",
    "InvalidWorldPathError",
    "PayloadTooLargeError",
    "PolicyViolationError",
    "WorldFileNotFoundError",
    "WorldStore",
    "WorldStoreError",
]
