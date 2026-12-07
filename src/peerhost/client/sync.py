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
import fnmatch
import hashlib
import logging
import os
import stat
import sys
import tempfile
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO, Protocol, runtime_checkable

import anyio
from watchfiles import Change, awatch

from peerhost.client.api_client import (
    CoordinatorError,
    CoordinatorPort,
    ForbiddenError,
    IntegrityError,
    NetworkError,
    PayloadTooLargeError,
    ServerError,
    UnauthorizedError,
)
from peerhost.client.config import DEFAULT_MAX_DOWNLOAD_BYTES, DEFAULT_MAX_MANIFEST_ENTRIES
from peerhost.shared.files import (
    StatCache,
    async_sha256_file,
    is_valid_sha256,
    unlink_quietly,
    verify_sha256,
)
from peerhost.shared.paths import (
    PathTraversalError,
    executable_name,
    has_symlink_component,
    normalize_rel_path,
    resolve_within,
)
from peerhost.shared.policy import DEFAULT_SYNC_POLICY, SyncPolicy
from peerhost.shared.protocol import ManifestFileEntry, WorldSyncConfigResponse

_default_logger = logging.getLogger(__name__)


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


def _ensure_safe_parent_dirs(resolved_root: Path, normalized_rel: str) -> None:
    """Create missing parent directories under ``resolved_root`` without following symlinks."""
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


def _prune_stale_local_files(
    watch_dir: Path,
    valid_server_paths: set[str],
    policy: SyncPolicy,
    *,
    delete_user_safe: bool,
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
        retry_base_delay_seconds: float = 0.5,
        max_upload_bytes: int | None = None,
        max_download_bytes: int = DEFAULT_MAX_DOWNLOAD_BYTES,
        max_manifest_entries: int = DEFAULT_MAX_MANIFEST_ENTRIES,
        allow_world_cloudflared: bool = False,
        logger: logging.Logger | None = None,
    ) -> None:
        if sync_concurrency < 1:
            raise ValueError("sync_concurrency must be >= 1.")
        if upload_max_retries < 1:
            raise ValueError("upload_max_retries must be >= 1.")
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

        self._coordinator = coordinator
        self._watch_dir = watch_dir.resolve()
        self._policy = policy
        self._stat_cache = stat_cache if stat_cache is not None else StatCache()
        self._progress: ProgressSink = progress if progress is not None else NullProgressSink()
        self._sync_concurrency = sync_concurrency
        self._upload_debounce_seconds = upload_debounce_seconds
        self._upload_max_retries = upload_max_retries
        self._retry_base_delay = retry_base_delay_seconds
        self._max_upload_bytes = max_upload_bytes
        self._max_download_bytes = max_download_bytes
        self._max_manifest_entries = max_manifest_entries
        self._allow_world_cloudflared = bool(allow_world_cloudflared)
        self._log = logger or _default_logger

        self._upload_semaphore = asyncio.Semaphore(sync_concurrency)
        self._in_flight: set[str] = set()
        self._suppress_until: dict[str, float] = {}
        self._pending_tasks: dict[str, asyncio.Task[None]] = {}
        self._revert_tasks: dict[str, asyncio.Task[None]] = {}
        self._known_server_hashes: dict[str, str] = {}
        self._known_server_sizes: dict[str, int] = {}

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

    def update_policy(self, config: WorldSyncConfigResponse) -> SyncPolicy:
        """Derive and apply the active :class:`SyncPolicy` from server config."""
        self._policy = SyncPolicy.from_server_config(config)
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

            async def _on_chunk(chunk: bytes) -> None:
                nonlocal written_bytes
                if not chunk:
                    return
                next_total = written_bytes + len(chunk)
                if next_total > limit:
                    raise PayloadTooLargeError(
                        f"Downloaded file '{normalized_rel}' exceeded size limit ({limit} bytes)."
                    )
                await anyio.to_thread.run_sync(active_handle.write, chunk)
                hasher.update(chunk)
                written_bytes = next_total
                if report_progress:
                    self._progress.on_advance(normalized_rel, len(chunk))

            await self._coordinator.download_world_file(normalized_rel, _on_chunk)
            await anyio.to_thread.run_sync(active_handle.flush)
            await anyio.to_thread.run_sync(os.fsync, active_handle.fileno())
            await anyio.to_thread.run_sync(active_handle.close)
            handle = None

            if expected_size is not None and expected_size >= 0 and written_bytes != expected_size:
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

    async def upload_file(
        self,
        relative_path: str,
        token: str,
        *,
        known_hash: str | None = None,
        revert_on_policy_violation: bool = False,
    ) -> bool:
        """Upload a single local World file with bounded retries and fresh per-attempt hashing.

        Re-computes SHA-256 **inside** the retry loop so HTTP 400 integrity mismatches
        caused by concurrent Minecraft saves retry with an up-to-date digest.
        Rejects excluded/host-credential paths and symlinks. Raises
        :class:`UnauthorizedError` immediately on HTTP 401.
        """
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
            if revert_on_policy_violation and (
                self._policy.is_restricted(normalized_rel)
                or self._policy.is_readonly(normalized_rel)
            ):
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

        try:
            initial_stat = await anyio.to_thread.run_sync(_stat_regular_no_symlink)
        except PathTraversalError:
            return False
        if initial_stat is None:
            return False

        if normalized_rel in self._in_flight:
            self._log.debug("[Upload] Skipping already in-flight file: %s", normalized_rel)
            return False

        self._in_flight.add(normalized_rel)
        try:
            async with self._upload_semaphore:
                for attempt in range(self._upload_max_retries):
                    try:
                        before_stat = await anyio.to_thread.run_sync(_stat_regular_no_symlink)
                        if before_stat is None:
                            return False
                        if (
                            self._max_upload_bytes is not None
                            and before_stat.st_size > self._max_upload_bytes
                        ):
                            self._log.warning(
                                "[Upload] Skipping %s (%d B exceeds max_upload_bytes=%d).",
                                normalized_rel,
                                before_stat.st_size,
                                self._max_upload_bytes,
                            )
                            return False

                        # Always hash freshly inside the retry loop to avoid stale digests.
                        file_hash = await async_sha256_file(target)
                        if await anyio.to_thread.run_sync(
                            has_symlink_component, self._watch_dir, normalized_rel
                        ):
                            self._log.warning(
                                "[Upload] Aborting upload for symlinked path: %s",
                                normalized_rel,
                            )
                            return False
                    except (FileNotFoundError, PermissionError, PathTraversalError, OSError) as exc:
                        self._log.debug(
                            "[Upload] File unavailable (%s): %s",
                            normalized_rel,
                            exc,
                        )
                        return False

                    if known_hash is not None and verify_sha256(file_hash, known_hash):
                        self._stat_cache.set(
                            normalized_rel,
                            before_stat.st_mtime_ns,
                            before_stat.st_size,
                            file_hash,
                        )
                        return False

                    try:
                        await self._coordinator.upload_world_file(
                            normalized_rel,
                            target,
                            file_hash,
                            token,
                        )
                        after_stat = await anyio.to_thread.run_sync(_stat_regular_no_symlink)
                        if (
                            after_stat is not None
                            and after_stat.st_mtime_ns == before_stat.st_mtime_ns
                            and after_stat.st_size == before_stat.st_size
                        ):
                            self._stat_cache.set(
                                normalized_rel,
                                before_stat.st_mtime_ns,
                                before_stat.st_size,
                                file_hash,
                            )
                        else:
                            self._stat_cache.invalidate(normalized_rel)
                        self._known_server_hashes[normalized_rel] = file_hash
                        self._known_server_sizes[normalized_rel] = before_stat.st_size
                        self._log.debug("[Upload] Uploaded %s", normalized_rel)
                        return True
                    except UnauthorizedError:
                        raise
                    except ForbiddenError:
                        self._log.warning(
                            "[Upload] Server rejected protected file: %s",
                            normalized_rel,
                        )
                        if revert_on_policy_violation:
                            await self.revert_file(normalized_rel)
                        return False
                    except PayloadTooLargeError as exc:
                        self._log.error("[Upload] File too large (%s): %s", normalized_rel, exc)
                        return False
                    except IntegrityError:
                        self._stat_cache.invalidate(normalized_rel)
                        self._log.warning(
                            "[Upload] Integrity mismatch for %s (attempt %d/%d); re-hashing.",
                            normalized_rel,
                            attempt + 1,
                            self._upload_max_retries,
                        )
                        if attempt + 1 < self._upload_max_retries and self._retry_base_delay > 0:
                            await asyncio.sleep(min(self._retry_base_delay * (attempt + 1), 5.0))
                    except (ServerError, NetworkError) as exc:
                        self._log.warning(
                            "[Upload] Transient error uploading %s (attempt %d/%d): %s",
                            normalized_rel,
                            attempt + 1,
                            self._upload_max_retries,
                            exc,
                        )
                        if attempt + 1 < self._upload_max_retries and self._retry_base_delay > 0:
                            delay = min(self._retry_base_delay * (2**attempt), 10.0)
                            await asyncio.sleep(delay)
                    except (FileNotFoundError, PermissionError) as exc:
                        self._log.debug("[Upload] Locked/vanished file %s: %s", normalized_rel, exc)
                        return False
                    except CoordinatorError as exc:
                        self._log.error("[Upload] Unexpected error for %s: %s", normalized_rel, exc)
                        return False

                self._log.error(
                    "[Upload] Exhausted %d retries for %s.",
                    self._upload_max_retries,
                    normalized_rel,
                )
                return False
        finally:
            self._in_flight.discard(normalized_rel)

    async def scan_and_upload(
        self,
        token: str,
        *,
        known_hashes: Mapping[str, str] | None = None,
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
            uploaded = await self.upload_file(rel_path, token, known_hash=expected_hash)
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
            if isinstance(result, UnauthorizedError):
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
    ) -> None:
        existing = self._pending_tasks.pop(normalized_rel, None)
        if existing is not None and not existing.done():
            existing.cancel()

        async def _delayed() -> None:
            try:
                if self._upload_debounce_seconds > 0:
                    await asyncio.sleep(self._upload_debounce_seconds)
                await self.upload_file(
                    normalized_rel,
                    token,
                    revert_on_policy_violation=True,
                )
            except UnauthorizedError:
                self._log.error("[Sync] Session unauthorized (401) during upload.")
                stop_event.set()
                if on_session_lost is not None:
                    on_session_lost()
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

    def _handle_watch_changes(
        self,
        changes: Iterable[tuple[Change, str]],
        token: str,
        stop_event: asyncio.Event,
        on_session_lost: Callable[[], None] | None,
    ) -> None:
        for change, raw_path in changes:
            if change not in (Change.added, Change.modified):
                continue
            candidate = Path(os.path.abspath(raw_path))
            if candidate.is_symlink():
                continue
            try:
                raw_rel = candidate.relative_to(self._watch_dir).as_posix()
                normalized_rel = normalize_rel_path(raw_rel)
                resolve_within(self._watch_dir, normalized_rel, reject_symlinks=True)
            except (ValueError, PathTraversalError, OSError):
                continue

            if normalized_rel in self._in_flight or self._is_suppressed(normalized_rel):
                continue
            if self._is_excluded_path(normalized_rel):
                continue

            if self._policy.is_restricted(normalized_rel) or self._policy.is_readonly(
                normalized_rel
            ):
                self._log.warning(
                    "[Sync] Protected file modified locally; scheduling revert: %s",
                    normalized_rel,
                )
                self._schedule_revert(normalized_rel, stop_event, on_session_lost)
                continue

            self._schedule_debounced_upload(normalized_rel, token, stop_event, on_session_lost)

    async def watch_and_sync(
        self,
        token: str,
        stop_event: asyncio.Event,
        *,
        on_session_lost: Callable[[], None] | None = None,
    ) -> None:
        """Watch ``watch_dir`` for changes, debouncing uploads and reverting protected files."""
        self._log.debug("[Sync] Watching directory: %s", self._watch_dir)
        await anyio.to_thread.run_sync(
            lambda: self._watch_dir.mkdir(parents=True, exist_ok=True),
        )
        async for changes in awatch(self._watch_dir, stop_event=stop_event):
            if stop_event.is_set():
                break
            self._handle_watch_changes(changes, token, stop_event, on_session_lost)

    async def wait_for_pending_uploads(self, timeout: float = 30.0) -> int:
        """Await all currently scheduled debounced uploads and reverts up to ``timeout`` seconds."""
        tasks = [
            *self._pending_tasks.values(),
            *self._revert_tasks.values(),
        ]
        if not tasks:
            return 0
        self._log.info(
            "[Sync] Waiting for %d pending sync task(s) (timeout=%.1fs)...",
            len(tasks),
            timeout,
        )
        try:
            await asyncio.wait_for(
                asyncio.gather(*tasks, return_exceptions=True),
                timeout=timeout,
            )
        except TimeoutError:
            self._log.warning("[Sync] Timed out waiting for pending sync tasks.")
            self.cancel_pending_uploads()
        return len(tasks)

    def cancel_pending_uploads(self) -> int:
        """Cancel all queued debounced upload and revert tasks immediately."""
        tasks = [
            *self._pending_tasks.values(),
            *self._revert_tasks.values(),
        ]
        self._pending_tasks.clear()
        self._revert_tasks.clear()
        for task in tasks:
            if not task.done():
                task.cancel()
        if tasks:
            self._log.info("[Sync] Cancelled %d pending sync task(s).", len(tasks))
        return len(tasks)


__all__ = [
    "NullProgressSink",
    "ProgressSink",
    "SyncEngine",
    "SyncReport",
]
