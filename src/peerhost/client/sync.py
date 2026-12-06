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
import tempfile
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Protocol, runtime_checkable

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
from peerhost.shared.files import StatCache, async_sha256_file, verify_sha256
from peerhost.shared.paths import (
    PathTraversalError,
    executable_name,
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


def _unlink_quietly(path: Path) -> None:
    with contextlib.suppress(OSError):
        path.unlink(missing_ok=True)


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


def _scan_safe_local_files(watch_dir: Path) -> list[tuple[str, Path, int]]:
    """Walk ``watch_dir`` returning ``(rel_path, resolved_path, size)`` strictly inside root."""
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
                resolved_file = resolve_within(resolved_root, normalized)
                file_stat = resolved_file.stat()
            except (ValueError, PathTraversalError, OSError):
                continue
            if not stat.S_ISREG(file_stat.st_mode):
                continue
            results.append((normalized, resolved_file, file_stat.st_size))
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
    for rel_path, target, _ in _scan_safe_local_files(watch_dir):
        if rel_path in valid_server_paths:
            continue
        if policy.is_ignored(rel_path) or policy.is_meta(rel_path):
            continue
        if policy.is_host_credential_path(rel_path):
            continue
        if not delete_user_safe and policy.is_user_safe(rel_path):
            continue
        try:
            # Re-verify containment directly before unlinking.
            safe_target = resolve_within(watch_dir, rel_path)
            if safe_target != target:
                continue
            safe_target.unlink()
            removed.append(rel_path)
        except (PathTraversalError, OSError):
            continue
    return removed


def _maybe_mark_executable(tmp_path: Path, normalized_rel: str) -> None:
    """Restore owner-execute bit on POSIX when syncing the ``cloudflared`` binary."""
    if os.name != "posix":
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
        self._log = logger or _default_logger

        self._upload_semaphore = asyncio.Semaphore(sync_concurrency)
        self._in_flight: set[str] = set()
        self._suppress_until: dict[str, float] = {}
        self._pending_tasks: dict[str, asyncio.Task[None]] = {}
        self._revert_tasks: dict[str, asyncio.Task[None]] = {}
        self._known_server_hashes: dict[str, str] = {}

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

    async def _download_to_target(
        self,
        normalized_rel: str,
        target: Path,
        expected_hash: str,
        *,
        report_progress: bool,
    ) -> int:
        """Stream a file to a unique sibling temp file and verify SHA-256 before ``os.replace``."""
        await anyio.to_thread.run_sync(
            lambda: target.parent.mkdir(parents=True, exist_ok=True),
        )
        hasher = hashlib.sha256()
        tmp_path: Path | None = None
        written_bytes = 0
        try:
            fd, raw_tmp = await anyio.to_thread.run_sync(
                lambda: tempfile.mkstemp(
                    dir=target.parent,
                    prefix=f".{target.name}.",
                    suffix=".tmp",
                )
            )
            tmp_path = Path(raw_tmp)
            with os.fdopen(fd, "wb") as handle:

                async def _on_chunk(chunk: bytes) -> None:
                    nonlocal written_bytes
                    await anyio.to_thread.run_sync(handle.write, chunk)
                    hasher.update(chunk)
                    written_bytes += len(chunk)
                    if report_progress:
                        self._progress.on_advance(normalized_rel, len(chunk))

                await self._coordinator.download_world_file(normalized_rel, _on_chunk)
                await anyio.to_thread.run_sync(handle.flush)
                await anyio.to_thread.run_sync(os.fsync, handle.fileno())

            actual_hash = hasher.hexdigest()
            if not verify_sha256(actual_hash, expected_hash):
                raise IntegrityError(
                    f"Downloaded file '{normalized_rel}' failed SHA-256 verification."
                )

            await anyio.to_thread.run_sync(_maybe_mark_executable, tmp_path, normalized_rel)
            await anyio.to_thread.run_sync(os.replace, tmp_path, target)
            tmp_path = None

            file_stat = await anyio.to_thread.run_sync(target.stat)
            self._stat_cache.set(
                normalized_rel,
                file_stat.st_mtime_ns,
                file_stat.st_size,
                actual_hash,
            )
            self._known_server_hashes[normalized_rel] = actual_hash
            return written_bytes
        except BaseException:
            if tmp_path is not None:
                await anyio.to_thread.run_sync(_unlink_quietly, tmp_path)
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

        Validates every manifest entry with :func:`resolve_within` before touching disk,
        skips ignored/meta/host-credential entries, verifies SHA-256 on every downloaded
        file before ``os.replace``, and bounds concurrency via ``asyncio.Semaphore``.
        """
        policy = self.update_policy(config) if config is not None else self._policy
        manifest = await self._coordinator.get_world_manifest()
        report = SyncReport(success=True)
        valid_manifest_paths: set[str] = set()
        to_download: list[tuple[str, Path, ManifestFileEntry]] = []

        for entry in manifest.files:
            try:
                normalized_rel = normalize_rel_path(entry.path)
                target = resolve_within(self._watch_dir, normalized_rel)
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

            valid_manifest_paths.add(normalized_rel)
            report.manifest_hashes[normalized_rel] = entry.hash.lower()

            if include_patterns is not None and not _matches_any_glob(
                normalized_rel,
                include_patterns,
            ):
                continue

            is_existing_file = await anyio.to_thread.run_sync(
                lambda p=target: p.is_file() and not p.is_symlink()  # type: ignore[misc]
            )
            if not is_existing_file:
                to_download.append((normalized_rel, target, entry))
                continue

            try:
                local_hash = await self._stat_cache.async_get_or_hash(target, normalized_rel)
            except OSError:
                to_download.append((normalized_rel, target, entry))
                continue

            if verify_sha256(local_hash, entry.hash):
                report.skipped += 1
            else:
                to_download.append((normalized_rel, target, entry))

        if include_patterns is None:
            self._known_server_hashes = dict(report.manifest_hashes)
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
        cached = self._known_server_hashes.get(normalized_rel)
        if cached is not None:
            return cached
        manifest = await self._coordinator.get_world_manifest()
        refreshed: dict[str, str] = {}
        for entry in manifest.files:
            try:
                key = normalize_rel_path(entry.path)
            except PathTraversalError:
                continue
            refreshed[key] = entry.hash.lower()
        self._known_server_hashes = refreshed
        return refreshed.get(normalized_rel)

    async def revert_file(
        self,
        relative_path: str,
        *,
        expected_hash: str | None = None,
    ) -> bool:
        """Stream the authoritative copy of a restricted/read-only file back to disk.

        Never buffers the full file in RAM, uses a unique sibling temporary file, and
        verifies SHA-256 before replacing the local file.
        """
        try:
            normalized_rel = normalize_rel_path(relative_path)
            target = resolve_within(self._watch_dir, normalized_rel)
        except PathTraversalError as exc:
            self._log.warning("[Sync] Refusing to revert unsafe path %r: %s", relative_path, exc)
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

            await self._download_to_target(
                normalized_rel,
                target,
                digest,
                report_progress=False,
            )
            self._suppress_watcher_briefly(normalized_rel)
            self._log.info("[Sync] Reverted protected file: %s", normalized_rel)
            return True
        except UnauthorizedError:
            raise
        except (CoordinatorError, OSError) as exc:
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
        Raises :class:`UnauthorizedError` immediately on HTTP 401.
        """
        try:
            normalized_rel = normalize_rel_path(relative_path)
            target = resolve_within(self._watch_dir, normalized_rel)
        except PathTraversalError as exc:
            self._log.warning("[Upload] Rejected unsafe path %r: %s", relative_path, exc)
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

        is_regular = await anyio.to_thread.run_sync(
            lambda: target.is_file() and not target.is_symlink()
        )
        if not is_regular:
            return False

        if normalized_rel in self._in_flight:
            self._log.debug("[Upload] Skipping already in-flight file: %s", normalized_rel)
            return False

        self._in_flight.add(normalized_rel)
        try:
            async with self._upload_semaphore:
                for attempt in range(self._upload_max_retries):
                    try:
                        before_stat = await anyio.to_thread.run_sync(target.stat)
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
                    except (FileNotFoundError, PermissionError, OSError) as exc:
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
                        after_stat = await anyio.to_thread.run_sync(target.stat)
                        if (
                            after_stat.st_mtime_ns == before_stat.st_mtime_ns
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
                with contextlib.suppress(PathTraversalError):
                    server_hashes[normalize_rel_path(raw_path)] = digest.lower()
        else:
            try:
                manifest = await self._coordinator.get_world_manifest()
            except UnauthorizedError:
                raise
            except CoordinatorError as exc:
                self._log.error("[Sync] Cannot fetch manifest for scan_and_upload: %s", exc)
                report.success = False
                report.failed.append("<manifest>")
                return report
            server_hashes = {}
            for entry in manifest.files:
                with contextlib.suppress(PathTraversalError):
                    server_hashes[normalize_rel_path(entry.path)] = entry.hash.lower()
            self._known_server_hashes = dict(server_hashes)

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
            candidate = Path(raw_path)
            if candidate.is_symlink():
                continue
            try:
                raw_rel = candidate.resolve().relative_to(self._watch_dir).as_posix()
                normalized_rel = normalize_rel_path(raw_rel)
                resolve_within(self._watch_dir, normalized_rel)
            except (ValueError, PathTraversalError, OSError):
                continue

            if normalized_rel in self._in_flight or self._is_suppressed(normalized_rel):
                continue
            if (
                self._policy.is_ignored(normalized_rel)
                or self._policy.is_meta(normalized_rel)
                or self._policy.is_host_credential_path(normalized_rel)
            ):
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
