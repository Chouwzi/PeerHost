"""Unit tests for Wave 4B client v3 sync, state machine failover, and app orchestration.

Pure unit / mock-coordinator tests with zero dependency on live HTTP/server wiring.
"""

from __future__ import annotations

import ast
import asyncio
import io
import json
import os
import struct
import tarfile
import time
from collections.abc import AsyncIterator, Callable, Iterable, Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from types import TracebackType
from typing import Any

import httpx
import pytest
import zstandard
from rich.console import Console
from watchfiles import Change

from peerhost.client import app as app_mod
from peerhost.client import sync as sync_mod
from peerhost.client.api_client import (
    ConflictError,
    CoordinatorError,
    CoordinatorPort,
    DeltaCoordinatorPort,
    DownloadSink,
    EpochStaleError,
    HttpxCoordinatorAdapter,
    IntegrityError,
    NetworkError,
    NotFoundError,
    PayloadTooLargeError,
    RateLimitedError,
    ServerError,
    SseEvent,
)
from peerhost.client.app import ClientApp, _build_arg_parser
from peerhost.client.config import ClientSettings
from peerhost.client.snapshot import SnapshotResult
from peerhost.client.standby import STANDBY_SECRET_ENV, StandbyManager
from peerhost.client.state_machine import (
    ClientContext,
    ClientState,
    FailoverClientContext,
    StateMachine,
    compute_failover_claim_delay,
)
from peerhost.client.sync import (
    DEFAULT_WATCH_DEBOUNCE_MS,
    SyncEngine,
    SyncReport,
    _extract_cold_archive_sync,
    _read_regular_bytes_nofollow,
)
from peerhost.client.ui import ClientUI
from peerhost.client.ws_control import WsControlClient
from peerhost.shared.anvil import (
    COMPRESSION_LZ4,
    COMPRESSION_UNCOMPRESSED,
    COMPRESSION_ZLIB,
    ChunkSlot,
    assemble_mca,
    slots_from_sparse,
    split_fixed_blocks,
    split_mca_chunks,
)
from peerhost.shared.files import EMPTY_BLAKE3, blake3_bytes, sha256_bytes
from peerhost.shared.protocol import (
    BlobBatchUploadResponse,
    BlobsMissingResponse,
    FileUploadResponse,
    HandoffStateResponse,
    ManifestFileEntry,
    PeerRankRole,
    SessionClaimResponse,
    SessionHeartbeatResponse,
    SessionStatusResponse,
    SessionTimestamps,
    SnapshotChunkSpec,
    SnapshotCommitRequest,
    SnapshotDetailResponse,
    SnapshotFileSpec,
    SnapshotSummary,
    WorldManifestResponse,
    WorldSyncConfigResponse,
)

# ---------------------------------------------------------------------------
# Helpers & in-memory doubles
# ---------------------------------------------------------------------------


def _make_ui() -> ClientUI:
    return ClientUI(console=Console(file=io.StringIO(), force_terminal=False, no_color=True))


def _make_world_config(**overrides: Any) -> WorldSyncConfigResponse:
    defaults: dict[str, Any] = {
        "restricted": ["server.properties", "server.jar"],
        "readonly": ["libraries/*"],
        "ignored": ["logs/*", "*.log", "session.lock", "*.dat_old"],
        "user_safe": ["ops.json", "whitelist.json"],
        "mirror_sync": True,
        "max_upload_bytes": 64 * 1024 * 1024,
        "protocol_version": 3,
        "delta_sync_enabled": True,
        "snapshot_interval_seconds": 60,
    }
    defaults.update(overrides)
    return WorldSyncConfigResponse(**defaults)


def _make_mca(slot_payloads: dict[int, tuple[int, int, bytes]]) -> bytes:
    """Build a valid compacted Anvil .mca buffer from ``slot_idx -> (comp_type, ts, payload)``."""
    sparse: list[ChunkSlot] = []
    blob_map: dict[str, bytes] = {}
    for idx, (comp_type, ts, payload) in sorted(slot_payloads.items()):
        digest = blake3_bytes(payload) if payload else EMPTY_BLAKE3
        blob_map[digest] = payload
        sparse.append(
            ChunkSlot(
                slot_idx=idx,
                compression_type=comp_type,
                timestamp=ts,
                blob_hash=digest,
                payload_size=len(payload),
            )
        )
    return assemble_mca(slots_from_sparse(sparse), lambda h: blob_map[h])


def _make_summary(
    rev: int = 1, *, epoch: int = 1, file_count: int = 1, total_bytes: int = 0
) -> SnapshotSummary:
    return SnapshotSummary(
        rev=rev,
        parent_rev=max(0, rev - 1),
        host_epoch=epoch,
        host_id="host-a",
        tree_digest=blake3_bytes(f"tree-{rev}".encode()),
        file_count=file_count,
        total_raw_bytes=total_bytes,
        created_at=datetime.now(UTC).isoformat(),
        etag=f'"{rev}-abcdef0123456789"',
    )


def _build_zstd_tar(entries: Sequence[tuple[str, bytes | None, bytes]]) -> bytes:
    """Build a zstd-compressed tar stream.

    Each entry is ``(name, data_or_none, tar_type)``; for symlinks/hardlinks,
    pass linkname encoded in ``data_or_none``.
    """
    tar_buf = io.BytesIO()
    with tarfile.open(fileobj=tar_buf, mode="w|", format=tarfile.PAX_FORMAT) as tar:
        for name, data, tar_type in entries:
            info = tarfile.TarInfo(name=name)
            info.type = tar_type
            if tar_type in (tarfile.SYMTYPE, tarfile.LNKTYPE):
                info.linkname = (data or b"target").decode("utf-8")
                info.size = 0
                tar.addfile(info)
            elif tar_type == tarfile.REGTYPE:
                payload = data or b""
                info.size = len(payload)
                info.mode = 0o644
                tar.addfile(info, io.BytesIO(payload))
            else:
                info.size = 0
                tar.addfile(info)
    return zstandard.ZstdCompressor(level=3).compress(tar_buf.getvalue())


class FakeV2Coordinator:
    """Minimal v2 CoordinatorPort (intentionally lacks DeltaCoordinatorPort methods)."""

    def __init__(self, files: dict[str, bytes] | None = None) -> None:
        self.files: dict[str, bytes] = dict(files or {})
        self.world_config = _make_world_config(delta_sync_enabled=False, protocol_version=2)
        self.config_calls = 0
        self.upload_calls: list[tuple[str, bytes]] = []
        self.download_calls: list[str] = []
        self.release_calls = 0
        self.claim_epoch = 0
        self.events_log: list[str] = []
        self.download_error_queue: list[Exception] = []
        self.upload_error_queue: list[Exception] = []
        self.on_upload: Callable[[str, Path, bytes], Any] | None = None
        self.locked_host: str | None = None
        self.active_token: str | None = None

    async def open(self) -> None:
        return None

    async def close(self) -> None:
        return None

    async def __aenter__(self) -> FakeV2Coordinator:
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        return None

    async def claim_session(self, host_id: str) -> SessionClaimResponse:
        if self.locked_host is not None:
            raise ConflictError("locked", status_code=409)
        self.locked_host = host_id
        self.active_token = f"tok-{host_id}"
        self.events_log.append("claim_session")
        return SessionClaimResponse(
            token=self.active_token,
            heartbeat_interval=5,
            lock_timeout=15,
            host_epoch=self.claim_epoch,
        )

    async def heartbeat(self, token: str) -> SessionHeartbeatResponse:
        del token
        return SessionHeartbeatResponse(
            timestamps=SessionTimestamps(),
            host_id=self.locked_host or "host-a",
            host_epoch=self.claim_epoch,
        )

    async def get_session_status(self) -> SessionStatusResponse:
        return SessionStatusResponse(
            is_locked=self.locked_host is not None,
            host_id=self.locked_host,
        )

    async def release_session(self, token: str) -> None:
        del token
        self.release_calls += 1
        self.locked_host = None
        self.active_token = None
        self.events_log.append("release_session")

    async def get_world_config(self) -> WorldSyncConfigResponse:
        self.config_calls += 1
        return self.world_config

    async def get_world_manifest(self) -> WorldManifestResponse:
        entries = [
            ManifestFileEntry(path=p, hash=sha256_bytes(b), size=len(b))
            for p, b in sorted(self.files.items())
        ]
        return WorldManifestResponse(
            files=entries,
            total_files=len(entries),
            total_size=sum(e.size for e in entries),
        )

    async def download_world_file(
        self,
        relative_path: str,
        dest: DownloadSink,
        *,
        token: str | None = None,
        max_bytes: int | None = None,
    ) -> int:
        del token, max_bytes
        self.download_calls.append(relative_path)
        if self.download_error_queue:
            raise self.download_error_queue.pop(0)
        if relative_path not in self.files:
            raise NotFoundError("not found", status_code=404)
        data = self.files[relative_path]
        if callable(dest):
            res = dest(data)
            if asyncio.iscoroutine(res):
                await res
        else:
            dest.write(data)
        return len(data)

    async def upload_world_file(
        self,
        relative_path: str,
        file_path: Path,
        file_hash: str,
        token: str,
    ) -> FileUploadResponse:
        del token
        if self.upload_error_queue:
            raise self.upload_error_queue.pop(0)
        data = file_path.read_bytes()
        if self.on_upload is not None:
            res = self.on_upload(relative_path, file_path, data)
            if asyncio.iscoroutine(res):
                await res
        if sha256_bytes(data) != file_hash:
            raise IntegrityError("hash mismatch", status_code=400)
        self.files[relative_path] = data
        self.upload_calls.append((relative_path, data))
        self.events_log.append(f"upload:{relative_path}")
        return FileUploadResponse(message="ok")


class FakeDeltaCoordinator(FakeV2Coordinator):
    """Full DeltaCoordinatorPort test fake recording epochs, deletes, blobs, snapshots, SSE."""

    def __init__(self, files: dict[str, bytes] | None = None) -> None:
        super().__init__(files=files)
        self.world_config = _make_world_config()
        self.claim_epoch = 1
        self.upload_epochs: list[int | None] = []
        self.delete_calls: list[tuple[str, int | None]] = []
        self.delete_error: Exception | None = None
        self.heartbeat_epochs: list[int | None] = []
        self.heartbeat_responses: list[SessionHeartbeatResponse | Exception] = []
        self.blobs: dict[str, bytes] = {}
        self.fetch_requests: list[tuple[list[str], list[str]]] = []
        self.snapshot_detail: SnapshotDetailResponse | None = None
        self.snapshot_etag: str | None = None
        self.snapshot_error: Exception | None = None
        self.cold_archive_bytes: bytes | None = None
        self.cold_archive_error: Exception | None = None
        self.cold_archive_calls = 0
        self.sse_batches: list[list[SseEvent] | Exception] = []
        self.sse_last_event_ids: list[int | str | None] = []

    async def claim_session(self, host_id: str) -> SessionClaimResponse:
        if self.locked_host is not None:
            raise ConflictError("locked", status_code=409)
        self.locked_host = host_id
        self.active_token = f"tok-{host_id}-e{self.claim_epoch}"
        self.events_log.append(f"claim:{host_id}:e{self.claim_epoch}")
        return SessionClaimResponse(
            token=self.active_token,
            heartbeat_interval=5,
            lock_timeout=15,
            host_epoch=self.claim_epoch,
        )

    async def heartbeat(
        self,
        token: str,
        *,
        expected_epoch: int | None = None,
    ) -> SessionHeartbeatResponse:
        del token
        self.heartbeat_epochs.append(expected_epoch)
        if self.heartbeat_responses:
            nxt = self.heartbeat_responses.pop(0)
            if isinstance(nxt, Exception):
                raise nxt
            return nxt
        return SessionHeartbeatResponse(
            timestamps=SessionTimestamps(),
            host_id=self.locked_host or "host-a",
            host_epoch=self.claim_epoch,
            heartbeat_interval=5,
            lock_timeout=15,
        )

    async def upload_world_file(
        self,
        relative_path: str,
        file_path: Path,
        file_hash: str,
        token: str,
        *,
        expected_epoch: int | None = None,
    ) -> FileUploadResponse:
        self.upload_epochs.append(expected_epoch)
        return await super().upload_world_file(relative_path, file_path, file_hash, token)

    async def delete_world_file(
        self,
        relative_path: str,
        token: str,
        *,
        expected_epoch: int | None = None,
    ) -> None:
        del token
        self.delete_calls.append((relative_path, expected_epoch))
        if self.delete_error is not None:
            raise self.delete_error
        self.files.pop(relative_path, None)

    async def find_missing_blobs(
        self,
        hashes: Sequence[str],
        token: str,
    ) -> BlobsMissingResponse:
        del token
        return BlobsMissingResponse(missing=[h for h in hashes if h not in self.blobs])

    async def upload_blob_batch(
        self,
        items: Iterable[tuple[str, bytes, bool]],
        token: str,
        *,
        expected_epoch: int | None = None,
    ) -> BlobBatchUploadResponse:
        del token, expected_epoch
        stored = 0
        stored_bytes = 0
        hashes: list[str] = []
        for digest, raw, _compress in items:
            if digest not in self.blobs:
                self.blobs[digest] = raw
                stored += 1
                stored_bytes += len(raw)
            hashes.append(digest)
        return BlobBatchUploadResponse(
            stored=stored,
            deduplicated=len(hashes) - stored,
            stored_bytes=stored_bytes,
            wire_bytes=stored_bytes,
            hashes=hashes,
        )

    async def fetch_blob_batch(
        self,
        hashes: Sequence[str],
        *,
        zstd_hashes: Sequence[str] = (),
        token: str | None = None,
    ) -> dict[str, bytes]:
        del token
        self.fetch_requests.append((list(hashes), list(zstd_hashes)))
        return {h: self.blobs[h] for h in hashes if h in self.blobs}

    async def commit_snapshot(
        self,
        request: SnapshotCommitRequest,
        token: str,
    ) -> SnapshotSummary:
        del token
        rev = request.base_rev + 1
        summary = _make_summary(
            rev=rev,
            epoch=request.expected_epoch,
            file_count=len(request.files),
            total_bytes=request.raw_bytes_equivalent,
        )
        self.snapshot_detail = SnapshotDetailResponse(summary=summary, files=list(request.files))
        self.snapshot_etag = summary.etag
        return summary

    async def get_snapshot(
        self,
        rev: int | None = None,
        *,
        if_none_match: str | None = None,
        token: str | None = None,
    ) -> tuple[SnapshotDetailResponse | None, str | None]:
        del rev, token
        if self.snapshot_error is not None:
            raise self.snapshot_error
        if self.snapshot_detail is None:
            raise NotFoundError("no snapshots", status_code=404)
        etag = self.snapshot_etag or self.snapshot_detail.summary.etag or None
        if if_none_match is not None and etag is not None and if_none_match == etag:
            return None, etag
        return self.snapshot_detail, etag

    async def download_cold_archive(
        self,
        dest: DownloadSink,
        *,
        rev: int | None = None,
        token: str | None = None,
        max_bytes: int | None = None,
    ) -> int:
        del rev, token, max_bytes
        self.cold_archive_calls += 1
        if self.cold_archive_error is not None:
            raise self.cold_archive_error
        if self.cold_archive_bytes is None:
            raise NotFoundError("archive disabled", status_code=404)
        data = self.cold_archive_bytes
        if callable(dest):
            res = dest(data)
            if asyncio.iscoroutine(res):
                await res
        else:
            dest.write(data)
        return len(data)

    async def stream_events(
        self,
        *,
        last_event_id: int | str | None = None,
        token: str | None = None,
    ) -> AsyncIterator[SseEvent]:
        del token
        self.sse_last_event_ids.append(last_event_id)
        if not self.sse_batches:
            await asyncio.sleep(3600)
            return
        nxt = self.sse_batches.pop(0)
        if isinstance(nxt, Exception):
            raise nxt
        for ev in nxt:
            yield ev


class FakeGameServer:
    """Minimal GameServerManager double recording lifecycle order and commands."""

    def __init__(self, world_dir: Path, events: list[str] | None = None) -> None:
        self.world_dir = world_dir
        self._runtime_dir = world_dir.parent / "runtime"
        self._running = False
        self.events = events if events is not None else []
        self.commands: list[str] = []
        self.extra_envs: list[Mapping[str, str] | None] = []
        self.world_overrides: list[str | None] = []
        self.start_count = 0

    def is_running(self) -> bool:
        return self._running

    async def start(
        self,
        config: WorldSyncConfigResponse,
        *,
        java_executable: str | None = None,
        extra_jvm_flags: Sequence[str] = (),
        extra_env: Mapping[str, str] | None = None,
        world_override: str | None = None,
    ) -> bool:
        del config, java_executable, extra_jvm_flags
        self._running = True
        self.start_count += 1
        self.extra_envs.append(extra_env)
        self.world_overrides.append(world_override)
        self.events.append("game_start")
        return True

    async def stop(self, *, save_timeout: float = 15.0, exit_timeout: float = 15.0) -> None:
        del save_timeout, exit_timeout
        self._running = False
        self.events.append("game_stop")

    async def send_command(self, command: str) -> bool:
        self.commands.append(command)
        return True

    async def flush_save_via_stdin(self, timeout: float = 30.0) -> bool:
        del timeout
        self.events.append("game_flush_save")
        return True

    def force_kill_sync(self) -> None:
        self._running = False


class FakeTunnelManager:
    """Minimal ClientTunnelManager double recording lifecycle order and slot ports."""

    def __init__(
        self,
        events: list[str] | None = None,
        *,
        provider: str = "cloudflared",
    ) -> None:
        self.provider = provider
        self._host_running = False
        self._access_running = False
        self.events = events if events is not None else []
        self.start_host_kwargs: list[dict[str, Any]] = []

    def has_cloudflared(self) -> bool:
        return True

    def update_config(self, cfg: Any) -> None:
        del cfg

    async def start_participant_mode(self) -> bool:
        self._access_running = self.provider == "cloudflared"
        return True

    async def start_host_mode(
        self,
        *,
        host_id: str | None = None,
        epoch: int | None = None,
        slot_port: int | None = None,
        local_game_port: int | None = None,
    ) -> bool:
        self.start_host_kwargs.append(
            {
                "host_id": host_id,
                "epoch": epoch,
                "slot_port": slot_port,
                "local_game_port": local_game_port,
            }
        )
        self._host_running = self.provider != "none"
        self.events.append("tunnel_start_host")
        return True

    def is_host_running(self) -> bool:
        return self._host_running

    def is_access_running(self) -> bool:
        return self._access_running

    async def stop_host(self) -> None:
        self._host_running = False
        self.events.append("tunnel_stop_host")

    async def stop_access(self) -> None:
        self._access_running = False

    def force_kill_all_sync(self) -> None:
        self._host_running = False
        self._access_running = False


class FakeSnapshotManager:
    """Lightweight SnapshotManager stand-in for shutdown-order / CLI / loop tests."""

    def __init__(
        self,
        events: list[str] | None = None,
        *,
        next_rev: int = 1,
        error: Exception | None = None,
    ) -> None:
        self.events = events if events is not None else []
        self.next_rev = next_rev
        self.error = error
        self.calls: list[dict[str, Any]] = []
        self._policy: Any = None
        self.seeded_revs: list[int] = []

    def seed_from_snapshot(self, detail: SnapshotDetailResponse) -> None:
        self.seeded_revs.append(detail.summary.rev)

    async def take_snapshot(
        self,
        token: str,
        *,
        expected_epoch: int,
        note: str = "",
        allow_mass_delete: bool = False,
        force: bool = False,
    ) -> SnapshotResult:
        self.calls.append(
            {
                "token": token,
                "expected_epoch": expected_epoch,
                "note": note,
                "allow_mass_delete": allow_mass_delete,
                "force": force,
            }
        )
        self.events.append(f"take_snapshot:{note}")
        if self.error is not None:
            raise self.error
        rev = self.next_rev
        self.next_rev += 1
        return SnapshotResult(
            committed=True,
            summary=_make_summary(rev=rev, epoch=expected_epoch, file_count=2, total_bytes=128),
            changed_files=2,
            deleted_files=0,
            staged_blobs=2,
            uploaded_blobs=1,
            uploaded_bytes=64,
            raw_bytes_equivalent=128,
            quiesce_seconds=0.05,
        )


class RecordingSocket:
    """Fake WsSocketLike collecting outbound JSON frames."""

    def __init__(self) -> None:
        self.sent: list[dict[str, Any]] = []

    async def send(self, message: str) -> None:
        self.sent.append(json.loads(message))

    async def recv(self) -> str:
        await asyncio.sleep(3600)
        return ""

    async def close(self, code: int = 1000, reason: str = "") -> None:
        del code, reason


# ---------------------------------------------------------------------------
# 1. SyncEngine Phase 1 silent drop bug fixes
# ---------------------------------------------------------------------------


class TestSyncEngineBugFixes:
    """Verify all 5 Phase 1 silent drop fixes, watch filter, retries, and epoch fencing."""

    async def test_dirty_while_in_flight_watcher_reschedules_and_uploads_latest(
        self, tmp_path: Path
    ) -> None:
        watch_dir = tmp_path / "world"
        watch_dir.mkdir()
        target = watch_dir / "region" / "r.0.0.mca"
        target.parent.mkdir()
        target.write_bytes(b"version-1")

        coord = FakeDeltaCoordinator()
        entered = asyncio.Event()
        release = asyncio.Event()
        call_num = 0

        async def _hook(rel: str, path: Path, _data: bytes) -> None:
            nonlocal call_num
            del rel, path
            call_num += 1
            if call_num == 1:
                entered.set()
                await release.wait()

        coord.on_upload = _hook
        engine = SyncEngine(
            coord,
            watch_dir,
            upload_debounce_seconds=0.0,
            retry_base_delay_seconds=0.0,
        )
        stop_event = asyncio.Event()
        engine._handle_watch_changes([(Change.modified, str(target))], "tok", stop_event, None)
        await asyncio.wait_for(entered.wait(), timeout=2.0)

        # File mutates while first upload is still in flight.
        target.write_bytes(b"version-2-longer")
        engine._handle_watch_changes([(Change.modified, str(target))], "tok", stop_event, None)
        assert "region/r.0.0.mca" in engine._dirty_while_in_flight

        release.set()
        await engine.wait_for_pending_uploads(timeout=3.0)

        assert coord.files["region/r.0.0.mca"] == b"version-2-longer"
        assert len(coord.upload_calls) == 2

    async def test_after_stat_mismatch_during_upload_triggers_reupload(
        self, tmp_path: Path
    ) -> None:
        watch_dir = tmp_path / "world"
        watch_dir.mkdir()
        target = watch_dir / "level.dat"
        target.write_bytes(b"v1")

        coord = FakeDeltaCoordinator()
        mutated = False

        def _mutate_after_read(rel: str, path: Path, _data: bytes) -> None:
            nonlocal mutated
            del rel
            if not mutated:
                mutated = True
                # Succeed upload of v1 while file changes on disk before upload returns.
                path.write_bytes(b"v2-mutated-size")

        coord.on_upload = _mutate_after_read
        engine = SyncEngine(coord, watch_dir, retry_base_delay_seconds=0.0)
        ok = await engine.upload_file("level.dat", "tok")

        assert ok is True
        assert coord.files["level.dat"] == b"v2-mutated-size"
        assert [data for _, data in coord.upload_calls] == [b"v1", b"v2-mutated-size"]

    async def test_watcher_passes_known_hash_and_skips_identical_content(
        self, tmp_path: Path
    ) -> None:
        watch_dir = tmp_path / "world"
        watch_dir.mkdir()
        payload = b"unchanged-chunk"
        target = watch_dir / "data" / "state.dat"
        target.parent.mkdir()
        target.write_bytes(payload)

        coord = FakeDeltaCoordinator(files={"data/state.dat": payload})
        engine = SyncEngine(
            coord,
            watch_dir,
            upload_debounce_seconds=0.0,
            retry_base_delay_seconds=0.0,
        )
        await engine.sync_from_server(coord.world_config)

        stop_event = asyncio.Event()
        engine._handle_watch_changes([(Change.modified, str(target))], "tok", stop_event, None)
        await engine.wait_for_pending_uploads(timeout=2.0)

        assert coord.upload_calls == []

    async def test_upload_retries_429_honoring_retry_after_and_caps_delay(
        self, tmp_path: Path
    ) -> None:
        watch_dir = tmp_path / "world"
        watch_dir.mkdir()
        (watch_dir / "level.dat").write_bytes(b"data")

        coord = FakeDeltaCoordinator()
        coord.upload_error_queue = [
            RateLimitedError("slow down", status_code=429, retry_after=0.04),
            RateLimitedError("slow down again", status_code=429, retry_after=0.04),
        ]
        engine = SyncEngine(
            coord,
            watch_dir,
            upload_max_retries=3,
            retry_base_delay_seconds=0.0,
        )
        t0 = time.monotonic()
        ok = await engine.upload_file("level.dat", "tok")
        elapsed = time.monotonic() - t0

        assert ok is True
        assert elapsed >= 0.07
        assert coord.files["level.dat"] == b"data"
        # Huge Retry-After must be capped strictly to _MAX_RETRY_AFTER_SECONDS (30s).
        assert engine._retry_after_delay(99_999.0, 0) == 30.0

    async def test_upload_retries_408_network_error(self, tmp_path: Path) -> None:
        watch_dir = tmp_path / "world"
        watch_dir.mkdir()
        (watch_dir / "level.dat").write_bytes(b"payload-408")

        coord = FakeDeltaCoordinator()
        coord.upload_error_queue = [
            NetworkError("HTTP 408 timeout", status_code=408),
            NetworkError("HTTP 408 timeout", status_code=408),
        ]
        engine = SyncEngine(
            coord,
            watch_dir,
            upload_max_retries=3,
            retry_base_delay_seconds=0.0,
        )
        assert await engine.upload_file("level.dat", "tok") is True
        assert coord.files["level.dat"] == b"payload-408"

    async def test_upload_retries_permission_error_winerror_32(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        watch_dir = tmp_path / "world"
        watch_dir.mkdir()
        (watch_dir / "level.dat").write_bytes(b"locked-then-ready")

        coord = FakeDeltaCoordinator()
        real_open = sync_mod.os.open
        open_attempts = 0
        target_str = str(watch_dir / "level.dat")

        def _flaky_open(path: Any, flags: int, *args: Any, **kwargs: Any) -> int:
            nonlocal open_attempts
            if str(path) == target_str:
                open_attempts += 1
                if open_attempts <= 2:
                    err = PermissionError("sharing violation")
                    err.winerror = 32  # type: ignore[attr-defined]
                    raise err
            return real_open(path, flags, *args, **kwargs)

        monkeypatch.setattr(sync_mod.os, "open", _flaky_open)
        engine = SyncEngine(
            coord,
            watch_dir,
            upload_max_retries=4,
            retry_base_delay_seconds=0.0,
        )
        assert await engine.upload_file("level.dat", "tok") is True
        assert open_attempts == 3
        assert coord.files["level.dat"] == b"locked-then-ready"

    async def test_change_deleted_calls_delete_world_file_with_epoch_and_skips_recreated(
        self, tmp_path: Path
    ) -> None:
        watch_dir = tmp_path / "world"
        watch_dir.mkdir()
        removed = watch_dir / "data" / "old.dat"
        removed.parent.mkdir()
        recreated = watch_dir / "data" / "atomic.dat"
        recreated.write_bytes(b"recreated")

        coord = FakeDeltaCoordinator(files={"data/old.dat": b"old", "data/atomic.dat": b"orig"})
        engine = SyncEngine(
            coord,
            watch_dir,
            upload_debounce_seconds=0.0,
            retry_base_delay_seconds=0.0,
            expected_epoch=7,
        )
        stop_event = asyncio.Event()
        engine._handle_watch_changes(
            [(Change.deleted, str(removed)), (Change.deleted, str(recreated))],
            "tok",
            stop_event,
            None,
        )
        await engine.wait_for_pending_uploads(timeout=2.0)

        assert coord.delete_calls == [("data/old.dat", 7)]
        assert "data/old.dat" not in coord.files
        assert "data/atomic.dat" in coord.files

    async def test_change_deleted_graceful_noop_on_v2_and_404_405(self, tmp_path: Path) -> None:
        watch_dir = tmp_path / "world"
        watch_dir.mkdir()

        # v2 coordinator without delete_world_file
        v2_coord = FakeV2Coordinator()
        assert not isinstance(v2_coord, DeltaCoordinatorPort)
        v2_engine = SyncEngine(v2_coord, watch_dir, retry_base_delay_seconds=0.0)
        assert await v2_engine.delete_file("data/gone.dat", "tok") is False

        # v3 coordinator returning 404 (graceful no-op)
        delta_404 = FakeDeltaCoordinator()
        delta_404.delete_error = NotFoundError("missing", status_code=404)
        eng_404 = SyncEngine(delta_404, watch_dir, retry_base_delay_seconds=0.0)
        assert await eng_404.delete_file("data/gone.dat", "tok") is False

        # v3 coordinator returning 405 disables further deletes permanently
        delta_405 = FakeDeltaCoordinator()
        delta_405.delete_error = CoordinatorError("method not allowed", status_code=405)
        eng_405 = SyncEngine(delta_405, watch_dir, retry_base_delay_seconds=0.0)
        assert await eng_405.delete_file("data/a.dat", "tok") is False
        assert await eng_405.delete_file("data/b.dat", "tok") is False
        assert len(delta_405.delete_calls) == 1

    async def test_early_watch_filter_and_300ms_debounce(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        watch_dir = tmp_path / "world"
        watch_dir.mkdir()
        (watch_dir / "region").mkdir()
        mca = watch_dir / "region" / "r.0.0.mca"
        mca.write_bytes(b"ok")
        outside = tmp_path / "secret.txt"
        outside.write_bytes(b"no")
        sym = watch_dir / "link.dat"
        sym.symlink_to(outside)

        coord = FakeDeltaCoordinator()
        engine = SyncEngine(coord, watch_dir)
        engine.update_policy(coord.world_config)
        flt = engine._build_watch_filter()

        assert flt(Change.modified, str(mca)) is True
        assert flt(Change.deleted, str(watch_dir / "data" / "removed.dat")) is True
        assert flt(Change.modified, str(watch_dir / "logs" / "latest.log")) is False
        assert flt(Change.modified, str(watch_dir / "level.dat_old")) is False
        assert flt(Change.modified, str(watch_dir / "session.lock")) is False
        assert flt(Change.modified, str(watch_dir / "server.properties")) is True
        assert flt(Change.added, str(watch_dir / "server.properties")) is True
        assert flt(Change.deleted, str(watch_dir / "server.properties")) is True
        assert flt(Change.modified, str(watch_dir / "libraries" / "core.jar")) is True
        assert flt(Change.added, str(watch_dir / "libraries" / "core.jar")) is True
        assert flt(Change.deleted, str(watch_dir / "libraries" / "core.jar")) is True
        assert flt(Change.modified, str(watch_dir / "rathole.toml")) is False
        assert flt(Change.modified, str(watch_dir / "meta" / "snapshots.db")) is False
        assert flt(Change.modified, str(sym)) is False
        assert flt(Change.modified, str(watch_dir / "region")) is False

        captured: dict[str, Any] = {}

        async def _fake_awatch(*paths: Any, **kwargs: Any) -> AsyncIterator[set[Any]]:
            captured["paths"] = paths
            captured.update(kwargs)
            if False:
                yield set()

        monkeypatch.setattr(sync_mod, "awatch", _fake_awatch)
        stop_event = asyncio.Event()
        await engine.watch_and_sync("tok", stop_event)
        assert captured["debounce"] == DEFAULT_WATCH_DEBOUNCE_MS == 300
        assert callable(captured["watch_filter"])

    async def test_download_max_retries_transient_errors(self, tmp_path: Path) -> None:
        watch_dir = tmp_path / "world"
        watch_dir.mkdir()
        coord = FakeDeltaCoordinator(files={"level.dat": b"hello-world"})
        coord.download_error_queue = [
            NetworkError("HTTP 408", status_code=408),
            ServerError("HTTP 503", status_code=503),
        ]
        engine = SyncEngine(
            coord,
            watch_dir,
            download_max_retries=3,
            retry_base_delay_seconds=0.0,
        )
        report = await engine.sync_from_server(coord.world_config)
        assert report.success is True
        assert (watch_dir / "level.dat").read_bytes() == b"hello-world"
        assert len(coord.download_calls) == 3

    async def test_epoch_stale_halts_uploads_immediately_without_retrying(
        self, tmp_path: Path
    ) -> None:
        watch_dir = tmp_path / "world"
        watch_dir.mkdir()
        (watch_dir / "a.dat").write_bytes(b"aaa")
        (watch_dir / "b.dat").write_bytes(b"bbb")

        coord = FakeDeltaCoordinator()
        coord.upload_error_queue = [EpochStaleError("stale", current_epoch=9)]
        seen_stale: list[int] = []
        engine = SyncEngine(
            coord,
            watch_dir,
            upload_max_retries=5,
            retry_base_delay_seconds=0.0,
            expected_epoch=4,
            on_epoch_stale=lambda exc: seen_stale.append(exc.current_epoch),
        )

        with pytest.raises(EpochStaleError) as exc_info:
            await engine.upload_file("a.dat", "tok")
        assert exc_info.value.current_epoch == 9
        # Halted immediately on attempt 1 (no retry loop!).
        assert coord.upload_epochs == [4]
        assert seen_stale == [9]
        assert engine.epoch_halted is True

        # Subsequent uploads are suppressed until a fresh epoch is applied.
        assert await engine.upload_file("b.dat", "tok") is False
        assert len(coord.upload_epochs) == 1

        engine.set_expected_epoch(10)
        assert engine.epoch_halted is False
        assert await engine.upload_file("b.dat", "tok") is True
        assert coord.upload_epochs == [4, 10]


# ---------------------------------------------------------------------------
# 2. SyncEngine.sync_from_snapshot & cold-clone archive
# ---------------------------------------------------------------------------


class TestSyncFromSnapshot:
    """Verify Anvil .mca slot reuse, fixed_4k reuse, protected prune, and cold archive guards."""

    async def test_reuses_unchanged_mca_slots_and_requests_zstd_only_for_raw_lz4(
        self, tmp_path: Path
    ) -> None:
        watch_dir = tmp_path / "world"
        watch_dir.mkdir()
        p_unchanged = b"zlib-chunk-slot-0" * 20
        p_old_slot1 = b"old-slot-1" * 20
        p_new_slot1 = b"LZ4Block-new-slot-1" * 20
        p_new_slot2 = b"raw-uncompressed-slot-2" * 20

        local_mca = _make_mca(
            {
                0: (COMPRESSION_ZLIB, 100, p_unchanged),
                1: (COMPRESSION_ZLIB, 100, p_old_slot1),
            }
        )
        mca_path = watch_dir / "region" / "r.0.0.mca"
        mca_path.parent.mkdir()
        mca_path.write_bytes(local_mca)

        remote_mca = _make_mca(
            {
                0: (COMPRESSION_ZLIB, 100, p_unchanged),
                1: (COMPRESSION_LZ4, 200, p_new_slot1),
                2: (COMPRESSION_UNCOMPRESSED, 201, p_new_slot2),
            }
        )
        split = split_mca_chunks(remote_mca)
        coord = FakeDeltaCoordinator()
        coord.blobs.update(split.blobs)
        spec = SnapshotFileSpec(
            path="region/r.0.0.mca",
            mode="anvil_mca",
            size_bytes=len(remote_mca),
            blake3_hex=blake3_bytes(remote_mca),
            chunks=[
                SnapshotChunkSpec(
                    slot_idx=s.slot_idx,
                    compression_type=s.compression_type,
                    timestamp_sec=s.timestamp,
                    payload_size=s.payload_size,
                    blob_hash=s.blob_hash,
                )
                for s in split.occupied_slots
            ],
        )
        detail = SnapshotDetailResponse(summary=_make_summary(rev=2), files=[spec])
        engine = SyncEngine(coord, watch_dir, retry_base_delay_seconds=0.0)
        report = await engine.sync_from_snapshot(detail, cold_clone_fallback=False)

        assert report.success is True
        assert report.downloaded == 1
        assert len(coord.fetch_requests) == 1
        requested, zstd_req = coord.fetch_requests[0]
        h0 = blake3_bytes(p_unchanged)
        h1 = blake3_bytes(p_new_slot1)
        h2 = blake3_bytes(p_new_slot2)
        assert h0 not in requested
        assert set(requested) == {h1, h2}
        assert set(zstd_req) == {h1, h2}

        assembled = split_mca_chunks(mca_path.read_bytes())
        assert assembled.blobs[h0] == p_unchanged
        assert assembled.blobs[h1] == p_new_slot1
        assert assembled.blobs[h2] == p_new_slot2

    async def test_reuses_unchanged_fixed_4k_blocks(self, tmp_path: Path) -> None:
        watch_dir = tmp_path / "world"
        watch_dir.mkdir()
        b0 = b"A" * 4096
        b1 = b"B" * 4096
        b2_old = b"C" * 4096
        b2_new = b"Z" * 4096
        b3 = b"D" * 4096

        target = watch_dir / "data" / "big.bin"
        target.parent.mkdir()
        target.write_bytes(b0 + b1 + b2_old + b3)

        remote_bytes = b0 + b1 + b2_new + b3
        fb = split_fixed_blocks(remote_bytes)
        coord = FakeDeltaCoordinator()
        coord.blobs.update(fb.blobs)
        spec = SnapshotFileSpec(
            path="data/big.bin",
            mode="fixed_4k",
            size_bytes=len(remote_bytes),
            blake3_hex=fb.blake3_hex,
            chunks=[
                SnapshotChunkSpec(
                    slot_idx=i,
                    compression_type=0,
                    timestamp_sec=0,
                    payload_size=len(fb.blobs[h]),
                    blob_hash=h,
                )
                for i, h in enumerate(fb.block_hashes)
            ],
        )
        detail = SnapshotDetailResponse(summary=_make_summary(rev=3), files=[spec])
        engine = SyncEngine(coord, watch_dir, retry_base_delay_seconds=0.0)
        report = await engine.sync_from_snapshot(detail, cold_clone_fallback=False)

        assert report.success is True
        assert target.read_bytes() == remote_bytes
        assert len(coord.fetch_requests) == 1
        assert coord.fetch_requests[0][0] == [blake3_bytes(b2_new)]

    async def test_deletes_stale_managed_files_and_preserves_protected(
        self, tmp_path: Path
    ) -> None:
        watch_dir = tmp_path / "world"
        watch_dir.mkdir()
        keep = watch_dir / "level.dat"
        keep.write_bytes(b"live")
        stale = watch_dir / "region" / "r.9.9.mca"
        stale.parent.mkdir()
        stale.write_bytes(b"stale")
        restricted = watch_dir / "server.properties"
        restricted.write_text("motd=protected\n", encoding="utf-8")
        readonly = watch_dir / "libraries" / "core.jar"
        readonly.parent.mkdir()
        readonly.write_bytes(b"jar")
        ignored = watch_dir / "logs" / "latest.log"
        ignored.parent.mkdir()
        ignored.write_text("log\n", encoding="utf-8")
        meta = watch_dir / "meta" / "state.json"
        meta.parent.mkdir()
        meta.write_text("{}", encoding="utf-8")
        cred = watch_dir / "rathole.toml"
        cred.write_text("secret=1\n", encoding="utf-8")
        user_safe = watch_dir / "options.txt"
        user_safe.write_text("lang:en_us\n", encoding="utf-8")

        coord = FakeDeltaCoordinator()
        keep_hash = blake3_bytes(b"live")
        spec = SnapshotFileSpec(
            path="level.dat",
            mode="whole",
            size_bytes=4,
            blake3_hex=keep_hash,
            blob_hash=keep_hash,
        )
        detail = SnapshotDetailResponse(summary=_make_summary(rev=4), files=[spec])
        engine = SyncEngine(coord, watch_dir, retry_base_delay_seconds=0.0)
        engine.update_policy(coord.world_config)
        report = await engine.sync_from_snapshot(detail, mirror=True, cold_clone_fallback=False)

        assert report.success is True
        assert report.deleted == 1
        assert not stale.exists()
        assert keep.is_file()
        assert restricted.is_file()
        assert readonly.is_file()
        assert ignored.is_file()
        assert meta.is_file()
        assert cred.is_file()
        assert user_safe.is_file()

    async def test_rejects_corrupt_fetched_blob_and_supports_304_etag(self, tmp_path: Path) -> None:
        watch_dir = tmp_path / "world"
        watch_dir.mkdir()
        (watch_dir / "seed.dat").write_bytes(b"seed")

        good_payload = b"authentic"
        good_hash = blake3_bytes(good_payload)
        coord = FakeDeltaCoordinator()
        coord.blobs[good_hash] = b"tampered!"
        spec = SnapshotFileSpec(
            path="level.dat",
            mode="whole",
            size_bytes=len(good_payload),
            blake3_hex=good_hash,
            blob_hash=good_hash,
        )
        coord.snapshot_detail = SnapshotDetailResponse(summary=_make_summary(rev=5), files=[spec])
        engine = SyncEngine(coord, watch_dir, retry_base_delay_seconds=0.0)

        with pytest.raises(IntegrityError):
            await engine.sync_from_snapshot(cold_clone_fallback=False)
        assert not (watch_dir / "level.dat").exists()

        # Repair blob -> sync succeeds -> second call hits HTTP 304 no-op.
        coord.blobs[good_hash] = good_payload
        rep1 = await engine.sync_from_snapshot(cold_clone_fallback=False)
        assert rep1.success is True
        assert (watch_dir / "level.dat").read_bytes() == good_payload

        prev_fetches = len(coord.fetch_requests)
        rep2 = await engine.sync_from_snapshot(cold_clone_fallback=False)
        assert rep2.success is True
        assert rep2.downloaded == 0
        assert len(coord.fetch_requests) == prev_fetches

    async def test_cold_clone_zstd_archive_extraction_and_policy_filtering(
        self, tmp_path: Path
    ) -> None:
        watch_dir = tmp_path / "world"
        cache_dir = tmp_path / "cache"
        archive = _build_zstd_tar(
            [
                ("level.dat", b"cold-level", tarfile.REGTYPE),
                ("region/r.0.0.mca", b"cold-region", tarfile.REGTYPE),
                ("logs/latest.log", b"ignored-log", tarfile.REGTYPE),
                ("rathole.toml", b"secret-token", tarfile.REGTYPE),
            ]
        )
        h = blake3_bytes(b"cold-level")
        h_reg = blake3_bytes(b"cold-region")
        coord = FakeDeltaCoordinator()
        coord.cold_archive_bytes = archive
        coord.snapshot_detail = SnapshotDetailResponse(
            summary=_make_summary(rev=1, file_count=2),
            files=[
                SnapshotFileSpec(
                    path="level.dat",
                    mode="whole",
                    size_bytes=len(b"cold-level"),
                    blake3_hex=h,
                    blob_hash=h,
                ),
                SnapshotFileSpec(
                    path="region/r.0.0.mca",
                    mode="whole",
                    size_bytes=len(b"cold-region"),
                    blake3_hex=h_reg,
                    blob_hash=h_reg,
                ),
            ],
        )
        engine = SyncEngine(coord, watch_dir, retry_base_delay_seconds=0.0)
        report = await engine.sync_from_snapshot(
            config=coord.world_config,
            cold_clone_fallback=True,
            cache_dir=cache_dir,
        )

        assert report.success is True
        assert coord.cold_archive_calls == 1
        assert coord.fetch_requests == []
        assert (watch_dir / "level.dat").read_bytes() == b"cold-level"
        assert (watch_dir / "region" / "r.0.0.mca").read_bytes() == b"cold-region"
        assert not (watch_dir / "logs" / "latest.log").exists()
        assert not (watch_dir / "rathole.toml").exists()
        assert list(cache_dir.glob(".ph-cold-*")) == []

    @pytest.mark.parametrize(
        ("bad_name", "bad_data", "bad_type"),
        [
            ("../escape.txt", b"pwn", tarfile.REGTYPE),
            ("/etc/passwd", b"pwn", tarfile.REGTYPE),
            ("evil_sym", b"/etc/passwd", tarfile.SYMTYPE),
            ("evil_hard", b"level.dat", tarfile.LNKTYPE),
            ("evil_fifo", None, tarfile.FIFOTYPE),
        ],
    )
    async def test_cold_clone_rejects_traversal_symlink_hardlink_and_device(
        self,
        tmp_path: Path,
        bad_name: str,
        bad_data: bytes | None,
        bad_type: bytes,
    ) -> None:
        watch_dir = tmp_path / "world"
        coord = FakeDeltaCoordinator()
        coord.cold_archive_bytes = _build_zstd_tar([(bad_name, bad_data, bad_type)])
        h = blake3_bytes(b"x")
        coord.snapshot_detail = SnapshotDetailResponse(
            summary=_make_summary(rev=1),
            files=[
                SnapshotFileSpec(
                    path="level.dat", mode="whole", size_bytes=1, blake3_hex=h, blob_hash=h
                )
            ],
        )
        engine = SyncEngine(coord, watch_dir, retry_base_delay_seconds=0.0)
        report = await engine.sync_from_snapshot(cold_clone_fallback=True)

        assert report.success is False
        assert "<cold-archive>" in report.failed
        # Must NOT silently swallow security failure by falling back to blob fetch.
        assert coord.fetch_requests == []
        assert not (tmp_path / "escape.txt").exists()
        assert not (watch_dir / "evil_sym").exists()
        assert not (watch_dir / "evil_hard").exists()
        assert not (watch_dir / "evil_fifo").exists()

    async def test_fallbacks_on_404_405_501_and_v2_adapter(self, tmp_path: Path) -> None:
        # 1. Cold archive 404 -> falls back smoothly to fetch_blob_batch.
        w1 = tmp_path / "w1"
        payload = b"via-blob"
        h = blake3_bytes(payload)
        c1 = FakeDeltaCoordinator()
        c1.blobs[h] = payload
        c1.cold_archive_error = NotFoundError("no archive", status_code=404)
        c1.snapshot_detail = SnapshotDetailResponse(
            summary=_make_summary(rev=1),
            files=[
                SnapshotFileSpec(
                    path="level.dat",
                    mode="whole",
                    size_bytes=len(payload),
                    blake3_hex=h,
                    blob_hash=h,
                )
            ],
        )
        e1 = SyncEngine(c1, w1, retry_base_delay_seconds=0.0)
        r1 = await e1.sync_from_snapshot(cold_clone_fallback=True)
        assert r1.success is True
        assert (w1 / "level.dat").read_bytes() == payload

        # 2. get_snapshot 501 -> falls back smoothly to v2 sync_from_server.
        w2 = tmp_path / "w2"
        c2 = FakeDeltaCoordinator(files={"level.dat": b"via-v2"})
        c2.snapshot_error = ServerError("not implemented", status_code=501)
        e2 = SyncEngine(c2, w2, retry_base_delay_seconds=0.0)
        r2 = await e2.sync_from_snapshot()
        assert r2.success is True
        assert (w2 / "level.dat").read_bytes() == b"via-v2"

        # 3. Pure v2 CoordinatorPort -> sync_from_server.
        w3 = tmp_path / "w3"
        c3 = FakeV2Coordinator(files={"level.dat": b"pure-v2"})
        e3 = SyncEngine(c3, w3, retry_base_delay_seconds=0.0)
        r3 = await e3.sync_from_snapshot()
        assert r3.success is True
        assert (w3 / "level.dat").read_bytes() == b"pure-v2"


# ---------------------------------------------------------------------------
# 3. StateMachine & FailoverClientContext
# ---------------------------------------------------------------------------


class _V2OnlyContext:
    def __init__(self, host_id: str = "peer-v2") -> None:
        self._host_id = host_id
        self.hosting_lost = asyncio.Event()
        self.stop_requested = asyncio.Event()
        self.status: SessionStatusResponse | None = SessionStatusResponse(
            is_locked=False, host_id=None
        )
        self.stop_calls: list[dict[str, bool]] = []
        self.claim_calls = 0
        self.lost_reason: tuple[str | None, bool, bool] = (None, False, False)

    @property
    def host_id(self) -> str:
        return self._host_id

    @property
    def participant_poll_interval(self) -> float:
        return 0.05

    @property
    def error_backoff_seconds(self) -> float:
        return 0.05

    async def initialize_environment(self) -> None:
        return None

    async def check_session_status(self) -> SessionStatusResponse | None:
        return self.status

    async def sync_world(self) -> SyncReport:
        return SyncReport(success=True)

    async def ensure_participant_tunnel(self) -> None:
        return None

    async def claim_host_session(self) -> bool:
        self.claim_calls += 1
        return True

    async def start_hosting_services(
        self, known_server_hashes: Mapping[str, str] | None = None
    ) -> bool:
        del known_server_hashes
        return True

    async def stop_hosting_services(
        self,
        *,
        shutdown_access: bool = False,
        offline_mode: bool = False,
        skip_session_release: bool = False,
    ) -> None:
        self.stop_calls.append(
            {
                "shutdown_access": shutdown_access,
                "offline_mode": offline_mode,
                "skip_session_release": skip_session_release,
            }
        )

    def is_host_tunnel_running(self) -> bool:
        return True

    def is_game_server_running(self) -> bool:
        return True

    async def restart_game_server(self) -> bool:
        return True

    def is_heartbeat_running(self) -> bool:
        return True

    def consume_hosting_lost_reason(self) -> tuple[str | None, bool, bool]:
        self.hosting_lost.clear()
        return self.lost_reason


class _V3FailoverContext(_V2OnlyContext):
    def __init__(
        self,
        host_id: str = "peer-v3",
        *,
        rank: PeerRankRole | int | None = "standby",
        poll_interval: float = 30.0,
        can_claim: bool = True,
    ) -> None:
        super().__init__(host_id=host_id)
        self._rank = rank
        self._poll = poll_interval
        self._can_claim = can_claim
        self._wake = asyncio.Event()
        self._wake_reason: str | None = None
        self.transitions: list[tuple[ClientState, ClientState]] = []

    @property
    def participant_poll_interval(self) -> float:
        return self._poll

    def wake(self, reason: str) -> None:
        self._wake_reason = reason
        self._wake.set()

    async def wait_for_wakeup(self, timeout: float) -> str | None:
        try:
            await asyncio.wait_for(self._wake.wait(), timeout=timeout)
        except TimeoutError:
            return None
        self._wake.clear()
        return self._wake_reason

    def get_failover_rank(self) -> PeerRankRole | int | None:
        return self._rank

    def should_claim_host(self) -> bool:
        return self._can_claim

    async def on_state_transition(self, previous: ClientState, current: ClientState) -> None:
        self.transitions.append((previous, current))


class TestStateMachineFailover:
    """Verify v2 ClientContext compat, SSE wakeup, deterministic jitter, and demotions."""

    async def test_client_context_untouched_and_v2_compat(self) -> None:
        v2_ctx = _V2OnlyContext()
        v3_ctx = _V3FailoverContext()
        assert isinstance(v2_ctx, ClientContext)
        assert not isinstance(v2_ctx, FailoverClientContext)
        assert isinstance(v3_ctx, ClientContext)
        assert isinstance(v3_ctx, FailoverClientContext)

        sm = StateMachine(v2_ctx)
        assert await sm.step() == ClientState.DISCOVERY
        assert await sm.step() == ClientState.PRE_HOST_SYNC
        assert await sm.step() == ClientState.CLAIM_HOST
        t0 = time.monotonic()
        assert await sm.step() == ClientState.HOSTING
        assert time.monotonic() - t0 < 0.2

    async def test_event_driven_wakeup_replaces_long_poll_wait(self) -> None:
        ctx = _V3FailoverContext(poll_interval=30.0)
        ctx.status = SessionStatusResponse(is_locked=True, host_id="host-1")
        sm = StateMachine(ctx)
        sm.current_state = ClientState.PARTICIPANT

        async def _fire() -> None:
            await asyncio.sleep(0.02)
            ctx.wake("session_released")

        fire_task = asyncio.create_task(_fire())
        t0 = time.monotonic()
        next_state = await sm.step()
        elapsed = time.monotonic() - t0
        await fire_task

        assert next_state == ClientState.DISCOVERY
        assert elapsed < 0.5

        # Instant promote jumps straight to PRE_HOST_SYNC with zero jitter.
        sm.current_state = ClientState.PARTICIPANT
        ctx.wake("promote")
        assert await sm.step() == ClientState.PRE_HOST_SYNC

    async def test_deterministic_failover_jitter_ordering_and_abort_on_claim(self) -> None:
        assert compute_failover_claim_delay("standby", host_id="p2") == 0.0
        assert compute_failover_claim_delay(2, host_id="p2") == 0.0
        assert compute_failover_claim_delay("candidate", host_id="p9", promoted=True) == 0.0
        assert compute_failover_claim_delay(None, host_id="v2") == 0.0
        assert compute_failover_claim_delay("fallback", host_id="p3") == pytest.approx(0.4)
        assert compute_failover_claim_delay(3, host_id="p3") == pytest.approx(0.4)

        c1 = compute_failover_claim_delay("candidate", host_id="peer-alpha")
        c2 = compute_failover_claim_delay("candidate", host_id="peer-alpha")
        c3 = compute_failover_claim_delay("candidate", host_id="peer-beta")
        assert 1.0 <= c1 <= 1.8
        assert c1 == c2
        assert 1.0 <= c3 <= 1.8
        assert c1 != c3

        # #3 fallback waits, sees #2 already claimed lock, skips conflicting claim_host_session().
        ctx = _V3FailoverContext(host_id="peer-3", rank="fallback")
        ctx.status = SessionStatusResponse(is_locked=True, host_id="peer-2")
        sm = StateMachine(ctx, fallback_claim_delay_seconds=0.05)
        sm.current_state = ClientState.CLAIM_HOST
        assert await sm.step() == ClientState.DISCOVERY
        assert ctx.claim_calls == 0

    @pytest.mark.parametrize(
        ("reason", "offline", "skip_release"),
        [
            ("epoch_stale (server=5)", True, True),
            ("local_lease_timeout", True, True),
            ("handoff_demote", False, True),
        ],
    )
    async def test_graceful_demotion_transitions_to_participant_without_crash(
        self, reason: str, offline: bool, skip_release: bool
    ) -> None:
        ctx = _V3FailoverContext(can_claim=False)
        ctx.lost_reason = (reason, offline, skip_release)
        ctx.hosting_lost.set()
        sm = StateMachine(ctx, hosting_poll_interval=0.05)
        sm.current_state = ClientState.HOSTING

        nxt = await sm.step()
        assert nxt == ClientState.PARTICIPANT
        assert ctx.stop_calls == [
            {
                "shutdown_access": False,
                "offline_mode": offline,
                "skip_session_release": skip_release,
            }
        ]
        assert (ClientState.HOSTING, ClientState.PARTICIPANT) in ctx.transitions

        # Unlocked session while yielding (should_claim_host=False) stays PARTICIPANT.
        sm.current_state = ClientState.DISCOVERY
        ctx.status = SessionStatusResponse(is_locked=False, host_id=None)
        assert await sm.step() == ClientState.PARTICIPANT


# ---------------------------------------------------------------------------
# 4. ClientApp Phase 1-3 Orchestration
# ---------------------------------------------------------------------------


class TestClientAppOrchestration:
    """Verify ClientApp epoch propagation, shutdown order, SSE, WS lease/handoff, standby, CLI."""

    def test_implements_failover_context_and_zero_server_imports(self, tmp_path: Path) -> None:
        settings = ClientSettings.load(
            base_dir=tmp_path,
            server_url="https://coord.example.com",
            host_id="node-1",
        )
        app = ClientApp(
            settings,
            coordinator=FakeDeltaCoordinator(),
            ui=_make_ui(),
            cleanup_orphans_on_start=False,
        )
        assert isinstance(app, ClientContext)
        assert isinstance(app, FailoverClientContext)
        assert isinstance(app._coordinator, CoordinatorPort)

        client_dir = Path("src/peerhost/client")
        for py_file in sorted(client_dir.glob("*.py")):
            tree = ast.parse(py_file.read_text(encoding="utf-8"), filename=str(py_file))
            for node in ast.walk(tree):
                if isinstance(node, ast.Import):
                    for alias in node.names:
                        assert not alias.name.startswith("peerhost.server"), py_file
                elif isinstance(node, ast.ImportFrom) and node.module:
                    assert not node.module.startswith("peerhost.server"), py_file

    async def test_epoch_propagation_on_claim_resume_and_heartbeat_and_stale_demote(
        self, tmp_path: Path
    ) -> None:
        settings = ClientSettings.load(
            base_dir=tmp_path,
            server_url="https://coord.example.com",
            host_id="node-ep",
        )
        coord = FakeDeltaCoordinator()
        coord.claim_epoch = 3
        app = ClientApp(
            settings,
            coordinator=coord,
            ui=_make_ui(),
            cleanup_orphans_on_start=False,
        )
        assert await app.claim_host_session() is True
        assert app.host_epoch == 3
        await app.stop_heartbeat_monitor()

        # Simulate restart / 409 resume propagating interval, lock_timeout, and higher epoch.
        coord.heartbeat_responses = [
            SessionHeartbeatResponse(
                timestamps=SessionTimestamps(),
                host_id="node-ep",
                host_epoch=4,
                heartbeat_interval=1,
                lock_timeout=45,
            ),
            EpochStaleError("fenced", current_epoch=7),
        ]
        app2 = ClientApp(
            settings,
            coordinator=coord,
            ui=_make_ui(),
            cleanup_orphans_on_start=False,
        )
        assert await app2.claim_host_session() is True
        assert app2.host_epoch == 4
        assert app2.heartbeat_interval == 1
        assert app2.lock_timeout == 45

        await asyncio.wait_for(app2.hosting_lost.wait(), timeout=3.0)
        assert app2.host_epoch == 7
        assert not settings.token_file.exists()
        reason, offline, skip_rel = app2.consume_hosting_lost_reason()
        assert reason is not None and "epoch_stale" in reason
        assert offline is True
        assert skip_rel is True
        await app2.stop_heartbeat_monitor()

    async def test_world_config_cached_across_cycles_and_invalidated_by_sse(
        self, tmp_path: Path
    ) -> None:
        settings = ClientSettings.load(
            base_dir=tmp_path,
            server_url="https://coord.example.com",
            host_id="node-cfg",
            delta_sync_enabled=False,
        )
        coord = FakeDeltaCoordinator()
        app = ClientApp(
            settings,
            coordinator=coord,
            tunnel_manager=FakeTunnelManager(),  # type: ignore[arg-type]
            ui=_make_ui(),
            cleanup_orphans_on_start=False,
            world_config_cache_ttl=60.0,
        )
        await app.initialize_environment()
        await app.sync_world()
        await app.sync_world()
        assert coord.config_calls == 1

        await app.handle_sse_event(SseEvent(id="10", event="resync_required", data="{}"))
        assert app.last_sse_event_id == "10"
        await app.sync_world()
        assert coord.config_calls == 2

    async def test_safe_shutdown_order_save_before_tunnel_stop_and_release_delta_and_v2(
        self, tmp_path: Path
    ) -> None:
        # 1. Delta mode: take_snapshot BEFORE tunnel_stop_host BEFORE release_session.
        delta_events: list[str] = []
        s1 = ClientSettings.load(
            base_dir=tmp_path / "delta",
            server_url="https://coord.example.com",
            host_id="host-delta",
            ws_enabled=False,
        )
        s1.watch_dir.mkdir(parents=True)
        c1 = FakeDeltaCoordinator()
        c1.events_log = delta_events
        gs1 = FakeGameServer(s1.watch_dir, delta_events)
        tm1 = FakeTunnelManager(delta_events)
        sm1 = FakeSnapshotManager(delta_events, next_rev=5)
        app1 = ClientApp(
            s1,
            coordinator=c1,
            game_server=gs1,  # type: ignore[arg-type]
            tunnel_manager=tm1,  # type: ignore[arg-type]
            snapshot_manager=sm1,  # type: ignore[arg-type]
            ui=_make_ui(),
            cleanup_orphans_on_start=False,
        )
        assert await app1.claim_host_session() is True
        assert await app1.start_hosting_services() is True
        delta_events.clear()

        await app1.stop_hosting_services()
        assert delta_events.index("take_snapshot:shutdown-flush") < delta_events.index(
            "tunnel_stop_host"
        )
        assert delta_events.index("tunnel_stop_host") < delta_events.index("game_stop")
        assert delta_events.index("game_stop") < delta_events.index("release_session")

        # 2. v2 mode: flush_save + scan_and_upload BEFORE tunnel_stop_host BEFORE release_session.
        v2_events: list[str] = []
        s2 = ClientSettings.load(
            base_dir=tmp_path / "v2",
            server_url="https://coord.example.com",
            host_id="host-v2",
            delta_sync_enabled=False,
            ws_enabled=False,
        )
        s2.watch_dir.mkdir(parents=True)
        c2 = FakeV2Coordinator()
        c2.events_log = v2_events
        gs2 = FakeGameServer(s2.watch_dir, v2_events)
        tm2 = FakeTunnelManager(v2_events)
        app2 = ClientApp(
            s2,
            coordinator=c2,
            game_server=gs2,  # type: ignore[arg-type]
            tunnel_manager=tm2,  # type: ignore[arg-type]
            ui=_make_ui(),
            cleanup_orphans_on_start=False,
        )
        assert await app2.claim_host_session() is True
        assert await app2.start_hosting_services() is True
        (s2.watch_dir / "dirty.dat").write_bytes(b"unsaved")
        v2_events.clear()

        await app2.stop_hosting_services()
        assert v2_events.index("game_flush_save") < v2_events.index("upload:dirty.dat")
        assert v2_events.index("upload:dirty.dat") < v2_events.index("tunnel_stop_host")
        assert v2_events.index("tunnel_stop_host") < v2_events.index("release_session")

    async def test_periodic_snapshot_loop_degrades_gracefully_on_404(self, tmp_path: Path) -> None:
        settings = ClientSettings.load(
            base_dir=tmp_path,
            server_url="https://coord.example.com",
            host_id="host-snap",
            snapshot_interval_seconds=1,
            ws_enabled=False,
        )
        settings.watch_dir.mkdir(parents=True)
        coord = FakeDeltaCoordinator()
        snap_mgr = FakeSnapshotManager(error=NotFoundError("no snapshots", status_code=404))
        app = ClientApp(
            settings,
            coordinator=coord,
            game_server=FakeGameServer(settings.watch_dir),  # type: ignore[arg-type]
            tunnel_manager=FakeTunnelManager(),  # type: ignore[arg-type]
            snapshot_manager=snap_mgr,  # type: ignore[arg-type]
            ui=_make_ui(),
            cleanup_orphans_on_start=False,
        )
        app._hosting_started = True
        app._active_token = "tok"
        await app._run_snapshot_loop("tok", 0.01)
        assert app.snapshots_unsupported is True
        assert app.hosting_lost.is_set() is False

    async def test_sse_loop_resumes_with_last_event_id_and_updates_rank(
        self, tmp_path: Path
    ) -> None:
        settings = ClientSettings.load(
            base_dir=tmp_path,
            server_url="https://coord.example.com",
            host_id="peer-2",
            ws_enabled=False,
        )
        coord = FakeDeltaCoordinator()
        coord.sse_batches = [
            [
                SseEvent(
                    id="41",
                    event="standby_ranked",
                    data=json.dumps(
                        {
                            "rankings": [
                                {"host_id": "peer-1", "rank": 1, "role": "active"},
                                {"host_id": "peer-2", "rank": 2, "role": "standby"},
                            ]
                        }
                    ),
                )
            ],
            NetworkError("transient disconnect"),
            [
                SseEvent(
                    id="42",
                    event="session_released",
                    data=json.dumps({"host_epoch": 6}),
                )
            ],
            NotFoundError("stop loop via 404", status_code=404),
        ]
        app = ClientApp(
            settings,
            coordinator=coord,
            ui=_make_ui(),
            cleanup_orphans_on_start=False,
            sse_reconnect_base_delay=0.01,
            sse_reconnect_max_delay=0.02,
        )
        await app._run_sse_loop()

        assert coord.sse_last_event_ids == [None, "41", "41", "42"]
        assert app.failover_rank == "standby"
        assert app.host_epoch == 6
        assert app.sse_unsupported is True
        reason = await app.wait_for_wakeup(0.1)
        assert reason == "session_released"

    async def test_asymmetric_local_lease_t_local_self_demotion(self, tmp_path: Path) -> None:
        now = 100.0
        settings = ClientSettings.load(
            base_dir=tmp_path,
            server_url="https://coord.example.com",
            host_id="host-lease",
            ws_local_lease_timeout=4.0,
        )
        settings.watch_dir.mkdir(parents=True)
        events: list[str] = []
        coord = FakeDeltaCoordinator()
        coord.events_log = events
        gs = FakeGameServer(settings.watch_dir, events)
        tm = FakeTunnelManager(events)
        app = ClientApp(
            settings,
            coordinator=coord,
            game_server=gs,  # type: ignore[arg-type]
            tunnel_manager=tm,  # type: ignore[arg-type]
            ui=_make_ui(),
            cleanup_orphans_on_start=False,
        )
        ws = WsControlClient(
            settings.server_url,
            settings.host_id,
            role="host",
            epoch=2,
            local_lease_timeout=4.0,
            on_lease_lost=app._on_ws_lease_lost,
            clock=lambda: now,
        )
        app._ws_client = ws
        assert await app.claim_host_session() is True
        assert await app.start_hosting_services() is True
        events.clear()

        # Still inside T_local = 4.0s -> stays host.
        now = 103.5
        assert await ws.check_local_lease() is True
        assert app.hosting_lost.is_set() is False

        # Crosses T_local = 4.0s (< T_coord = 5.0s) -> self-demote without releasing lock.
        now = 104.1
        assert await ws.check_local_lease() is False
        assert app.hosting_lost.is_set() is True
        reason, offline, skip_rel = app.consume_hosting_lost_reason()
        assert reason == "local_lease_timeout"
        assert offline is True
        assert skip_rel is True

        await app.stop_hosting_services(offline_mode=offline, skip_session_release=skip_rel)
        assert "game_flush_save" in events
        assert events.index("game_flush_save") < events.index("tunnel_stop_host")
        assert coord.release_calls == 0

    async def test_remote_console_fail_closed_and_ansi_stdout_streaming(
        self, tmp_path: Path
    ) -> None:
        settings = ClientSettings.load(
            base_dir=tmp_path,
            server_url="https://coord.example.com",
            host_id="host-con",
        )
        assert settings.allow_remote_console is False
        gs = FakeGameServer(settings.watch_dir)
        gs._running = True
        app = ClientApp(
            settings,
            coordinator=FakeDeltaCoordinator(),
            game_server=gs,  # type: ignore[arg-type]
            ui=_make_ui(),
            cleanup_orphans_on_start=False,
        )
        app._hosting_started = True
        app._host_epoch = 2
        ws = app._ensure_ws_client()
        sock = RecordingSocket()
        ws._socket = sock
        ws._connected = True
        ws.update_state(role="host", epoch=2)

        # Fail closed via WS frame.
        await ws.handle_server_message(
            json.dumps(
                {
                    "type": "console_exec",
                    "req_id": "req-1",
                    "command": "say hi",
                    "epoch": 2,
                    "actor": "admin",
                }
            ),
            socket=sock,
        )
        assert sock.sent[-1]["ok"] is False
        assert sock.sent[-1]["error"] == "remote_console_disabled"
        assert gs.commands == []

        # Defense-in-depth directly on app handler.
        with pytest.raises(PermissionError, match="remote_console_disabled"):
            await app._on_ws_console_command("list")

        # ANSI-sanitized stdout streaming while Host.
        app._handle_game_stdout_line("\x1b[32m[Server] Player joined\x1b[0m")
        queued = json.loads(ws._outbound.get_nowait())
        assert queued["type"] == "console_log"
        assert queued["line"] == "[Server] Player joined"
        assert "\x1b" not in queued["line"]

        # Opt-in allow_remote_console=True executes validated command.
        settings_on = ClientSettings.load(
            base_dir=tmp_path / "on",
            server_url="https://coord.example.com",
            host_id="host-con",
            allow_remote_console=True,
        )
        app_on = ClientApp(
            settings_on,
            coordinator=FakeDeltaCoordinator(),
            game_server=gs,  # type: ignore[arg-type]
            ui=_make_ui(),
            cleanup_orphans_on_start=False,
        )
        app_on._hosting_started = True
        app_on._host_epoch = 3
        ws_on = app_on._ensure_ws_client()
        sock_on = RecordingSocket()
        ws_on.update_state(role="host", epoch=3)
        await ws_on.handle_server_message(
            json.dumps(
                {
                    "type": "console_exec",
                    "req_id": "req-2",
                    "command": "list",
                    "epoch": 3,
                    "actor": "admin",
                }
            ),
            socket=sock_on,
        )
        assert sock_on.sent[-1]["ok"] is True
        assert gs.commands == ["list"]

    async def test_graceful_handoff_source_flush_and_target_claim_before_ack(
        self, tmp_path: Path
    ) -> None:
        # Source Host A: handoff_start (drain + flush) -> snapshot -> acks -> demote + cooldown.
        src_settings = ClientSettings.load(
            base_dir=tmp_path / "src",
            server_url="https://coord.example.com",
            host_id="host-a",
        )
        src_settings.watch_dir.mkdir(parents=True)
        src_coord = FakeDeltaCoordinator()
        src_coord.claim_epoch = 2
        src_snap = FakeSnapshotManager(next_rev=11)
        src_app = ClientApp(
            src_settings,
            coordinator=src_coord,
            game_server=FakeGameServer(src_settings.watch_dir),  # type: ignore[arg-type]
            tunnel_manager=FakeTunnelManager(),  # type: ignore[arg-type]
            snapshot_manager=src_snap,  # type: ignore[arg-type]
            ui=_make_ui(),
            cleanup_orphans_on_start=False,
            handoff_cooldown_seconds=15.0,
        )
        src_ws = src_app._ensure_ws_client()
        assert await src_app.claim_host_session() is True
        assert await src_app.start_hosting_services() is True

        await src_app.handle_handoff_start({"target_host_id": "host-b", "epoch": 2})
        ack_drain = json.loads(src_ws._outbound.get_nowait())
        ack_flush = json.loads(src_ws._outbound.get_nowait())
        assert ack_drain == {
            "type": "handoff_ack",
            "phase": "DRAINING",
            "ok": True,
            "rev": 0,
            "error": None,
        }
        assert ack_flush == {
            "type": "handoff_ack",
            "phase": "FLUSHING",
            "ok": True,
            "rev": 11,
            "error": None,
        }
        assert src_app.should_claim_host() is False
        reason, offline, skip_rel = src_app.consume_hosting_lost_reason()
        assert reason == "handoff_demote"
        assert offline is False
        assert skip_rel is True
        await src_app.stop_hosting_services(offline_mode=offline, skip_session_release=skip_rel)
        # Already flushed during handoff; must NOT double-snapshot during teardown.
        assert len(src_snap.calls) == 1

        # Target Host B: promote -> claim_session() STRICTLY BEFORE handoff_ack(PROMOTING, ok=True).
        order: list[str] = []
        tgt_settings = ClientSettings.load(
            base_dir=tmp_path / "tgt",
            server_url="https://coord.example.com",
            host_id="host-b",
            delta_sync_enabled=False,
        )
        tgt_settings.watch_dir.mkdir(parents=True)
        tgt_coord = FakeDeltaCoordinator()
        tgt_coord.claim_epoch = 3
        tgt_coord.events_log = order
        tgt_tm = FakeTunnelManager(order)
        tgt_app = ClientApp(
            tgt_settings,
            coordinator=tgt_coord,
            game_server=FakeGameServer(tgt_settings.watch_dir, order),  # type: ignore[arg-type]
            tunnel_manager=tgt_tm,  # type: ignore[arg-type]
            ui=_make_ui(),
            cleanup_orphans_on_start=False,
        )
        tgt_ws = tgt_app._ensure_ws_client()
        orig_ack = tgt_ws.send_handoff_ack

        async def _tracked_ack(phase: Any, **kwargs: Any) -> bool:
            order.append(f"ack:{phase}:{kwargs.get('ok')}")
            return await orig_ack(phase, **kwargs)

        tgt_ws.send_handoff_ack = _tracked_ack  # type: ignore[method-assign]
        await tgt_app._on_ws_promote(
            {
                "type": "promote",
                "reason": "handoff",
                "phase": "PROMOTING",
                "target_rev": 11,
                "slot_port": 25605,
            }
        )
        assert order.index("claim:host-b:e3") < order.index("ack:PROMOTING:True")
        assert tgt_tm.start_host_kwargs[-1]["slot_port"] == 25605
        assert tgt_tm.start_host_kwargs[-1]["epoch"] == 3
        await tgt_app.stop_hosting_services()

    async def test_hot_paper_standby_prewarm_and_cold_fallback(self, tmp_path: Path) -> None:
        settings = ClientSettings.load(
            base_dir=tmp_path,
            server_url="https://coord.example.com",
            host_id="standby-2",
            standby_mode="hot_paper",
            delta_sync_enabled=False,
            ws_enabled=False,
        )
        settings.watch_dir.mkdir(parents=True)
        (settings.watch_dir / "server.properties").write_text(
            "level-name=survival_main\n", encoding="utf-8"
        )

        # 1. Prewarm injects PEERHOST_STANDBY_SECRET via extra_env.
        fail_transport = httpx.MockTransport(
            lambda _req: httpx.Response(503, json={"ok": False, "error": "booting"})
        )
        standby = StandbyManager(mode="hot_paper", transport=fail_transport)
        gs = FakeGameServer(settings.watch_dir)
        tm = FakeTunnelManager()
        coord = FakeDeltaCoordinator()
        app = ClientApp(
            settings,
            coordinator=coord,
            game_server=gs,  # type: ignore[arg-type]
            tunnel_manager=tm,  # type: ignore[arg-type]
            standby_manager=standby,
            ui=_make_ui(),
            cleanup_orphans_on_start=False,
        )
        assert await app.prewarm_standby() is True
        assert gs.extra_envs[-1] is not None
        assert STANDBY_SECRET_ENV in gs.extra_envs[-1]
        assert len(gs.extra_envs[-1][STANDBY_SECRET_ENV]) >= 32
        assert gs.world_overrides[-1] == "peerhost_void_standby"

        # 2. On promotion with unreachable/503 plugin, falls back cleanly to cold start.
        assert await app.claim_host_session() is True
        assert await app.start_hosting_services() is True
        assert gs.start_count == 2  # 1 prewarm + 1 cold fallback
        assert gs.world_overrides[-1] is None
        await app.stop()

        # 3. Healthy hot_paper plugin loads world without cold restart.
        seen_paths: list[tuple[str, dict[str, Any] | None]] = []

        def _ok_handler(req: httpx.Request) -> httpx.Response:
            body = json.loads(req.content.decode("utf-8")) if req.content else None
            seen_paths.append((req.url.path, body))
            return httpx.Response(200, json={"ok": True})

        standby_ok = StandbyManager(mode="hot_paper", transport=httpx.MockTransport(_ok_handler))
        gs_ok = FakeGameServer(settings.watch_dir)
        gs_ok._running = True
        app_ok = ClientApp(
            settings,
            coordinator=FakeDeltaCoordinator(),
            game_server=gs_ok,  # type: ignore[arg-type]
            tunnel_manager=FakeTunnelManager(),  # type: ignore[arg-type]
            standby_manager=standby_ok,
            ui=_make_ui(),
            cleanup_orphans_on_start=False,
        )
        assert await app_ok.claim_host_session() is True
        assert await app_ok.start_hosting_services() is True
        assert gs_ok.start_count == 0
        assert seen_paths == [
            ("/status", None),
            ("/load-world", {"world_name": "survival_main", "sync_playerdata": False}),
        ]
        await app_ok.stop()

    async def test_hot_paper_dummy_world_override_and_collision_guard(
        self, tmp_path: Path
    ) -> None:
        from peerhost.client.game_server import CommandValidationError, build_java_command
        from peerhost.shared.policy import DEFAULT_SYNC_POLICY

        world_dir = tmp_path / "world_dir"
        world_dir.mkdir()
        (world_dir / "paper.jar").write_bytes(b"PK\x03\x04")
        cfg = WorldSyncConfigResponse(
            restricted=[],
            ignored=[],
            readonly=[],
            jvm_min_memory="1G",
            jvm_max_memory="2G",
            server_jar="paper.jar",
        )

        # 1. Structured & legacy build_java_command append --world <dummy_world> safely.
        cmd = build_java_command(cfg, world_dir, "java", world_override="peerhost_void_standby")
        assert cmd[-2:] == ["--world", "peerhost_void_standby"]

        for bad_world in ("-evil", "@argfile", "../escape", "world.", ".hidden", "", "a/b"):
            with pytest.raises(CommandValidationError):
                build_java_command(cfg, world_dir, "java", world_override=bad_world)

        # 2. Promoting with level-name colliding with dummy_world fails fast -> cold fallback.
        http_calls: list[str] = []

        def _should_not_load(req: httpx.Request) -> httpx.Response:
            http_calls.append(req.url.path)
            return httpx.Response(200, json={"ok": True})

        standby = StandbyManager(
            mode="hot_paper",
            dummy_world="peerhost_void_standby",
            transport=httpx.MockTransport(_should_not_load),
        )
        with pytest.raises(ValueError, match="dummy_world"):
            await standby.load_world("peerhost_void_standby")
        assert http_calls == []

        gs = FakeGameServer(world_dir)
        gs._running = True
        mode_used = await standby.ensure_warm_or_fallback(
            gs,  # type: ignore[arg-type]
            cfg,
            world_name="peerhost_void_standby",
        )
        assert mode_used == "cold_fallback"
        assert gs.start_count == 1
        assert gs.world_overrides == [None]
        assert "/load-world" not in http_calls

        # 3. Ephemeral standby void dummy world folders are ignored by SyncPolicy.
        assert DEFAULT_SYNC_POLICY.is_ignored("peerhost_void_standby/level.dat") is True
        assert DEFAULT_SYNC_POLICY.is_ignored("peerhost_void_standby_nether/level.dat") is True
        assert DEFAULT_SYNC_POLICY.is_ignored("peerhost_void_standby_the_end/level.dat") is True
        assert DEFAULT_SYNC_POLICY.is_ignored("world/level.dat") is False

    async def test_cli_snapshot_handoff_commands_and_allow_abbrev_false(
        self, tmp_path: Path
    ) -> None:
        settings = ClientSettings.load(
            base_dir=tmp_path,
            server_url="https://coord.example.com",
            host_id="host-cli",
            ws_enabled=False,
        )
        settings.watch_dir.mkdir(parents=True)
        coord = FakeDeltaCoordinator()
        coord.claim_epoch = 4
        snap_mgr = FakeSnapshotManager(next_rev=8)
        app = ClientApp(
            settings,
            coordinator=coord,
            game_server=FakeGameServer(settings.watch_dir),  # type: ignore[arg-type]
            tunnel_manager=FakeTunnelManager(provider="none"),  # type: ignore[arg-type]
            snapshot_manager=snap_mgr,  # type: ignore[arg-type]
            ui=_make_ui(),
            cleanup_orphans_on_start=False,
        )

        # Inactive host guards.
        assert "active Host" in await app.handle_command("/snapshot test")
        assert "active Host" in await app.handle_command("/handoff peer-2")
        assert "/snapshot" in await app.handle_command("help")
        assert "/handoff" in await app.handle_command("help")

        # Activate host; provider="none" keeps is_host_tunnel_running() True.
        assert await app.claim_host_session() is True
        assert await app.start_hosting_services() is True
        assert app.is_host_tunnel_running() is True

        # /snapshot validation & commit.
        assert "Invalid snapshot note" in await app.handle_command("/snapshot bad\x00note")
        snap_reply = await app.handle_command("/snapshot pre-boss")
        assert "rev=8" in snap_reply
        assert snap_mgr.calls[-1]["note"] == "pre-boss"
        assert snap_mgr.calls[-1]["expected_epoch"] == 4

        status_reply = await app.handle_command("status")
        assert "epoch=4" in status_reply
        assert "rev=8" in status_reply

        # /handoff validation & graceful flush + demote.
        assert "Invalid target" in await app.handle_command("/handoff bad/id")
        assert "to self" in await app.handle_command("/handoff host-cli")
        handoff_reply = await app.handle_command("/handoff peer-2")
        assert "rev=9" in handoff_reply
        assert "peer-2" in handoff_reply
        assert app.should_claim_host() is False
        reason, offline, skip_rel = app.consume_hosting_lost_reason()
        assert reason == "handoff_demote"
        assert offline is False
        assert skip_rel is False
        await app.stop_hosting_services(offline_mode=offline, skip_session_release=skip_rel)
        assert coord.release_calls == 1

        # CLI parser preserves flags and sets allow_abbrev=False.
        parser = _build_arg_parser()
        assert parser.allow_abbrev is False
        with pytest.raises(SystemExit):
            parser.parse_args(["--ser", "https://example.com"])
        parsed = parser.parse_args(
            [
                "--server-url",
                "https://example.com",
                "--host-id",
                "p1",
                "--debug",
                "--no-interactive",
            ]
        )
        assert parsed.server_url == "https://example.com"
        assert parsed.host_id == "p1"
        assert parsed.debug is True
        assert parsed.no_interactive is True

    async def test_fast_flush_stop_flushes_before_tunnel_stop(self, tmp_path: Path) -> None:
        events: list[str] = []
        settings = ClientSettings.load(
            base_dir=tmp_path,
            server_url="https://coord.example.com",
            host_id="host-win32",
            ws_enabled=False,
        )
        settings.watch_dir.mkdir(parents=True)
        coord = FakeDeltaCoordinator()
        coord.events_log = events
        app = ClientApp(
            settings,
            coordinator=coord,
            game_server=FakeGameServer(settings.watch_dir, events),  # type: ignore[arg-type]
            tunnel_manager=FakeTunnelManager(events),  # type: ignore[arg-type]
            snapshot_manager=FakeSnapshotManager(events, next_rev=2),  # type: ignore[arg-type]
            ui=_make_ui(),
            cleanup_orphans_on_start=False,
        )
        assert await app.claim_host_session() is True
        assert await app.start_hosting_services() is True
        events.clear()

        await app.fast_flush_stop(save_timeout=2.0, exit_timeout=2.0)
        assert events.index("take_snapshot:win32-close-flush") < events.index("tunnel_stop_host")
        assert events.index("tunnel_stop_host") < events.index("release_session")
        assert app.stop_requested.is_set() is True

    async def test_ws_unsupported_404_degrades_gracefully(self, tmp_path: Path) -> None:
        settings = ClientSettings.load(
            base_dir=tmp_path,
            server_url="https://coord.example.com",
            host_id="host-nows",
            ws_enabled=True,
        )
        app = ClientApp(
            settings,
            coordinator=FakeDeltaCoordinator(),
            ui=_make_ui(),
            cleanup_orphans_on_start=False,
        )

        class _Http404Error(Exception):
            status_code = 404

        def _reject_404(_url: str) -> Any:
            raise _Http404Error("Not Found")

        ws = WsControlClient(
            settings.server_url,
            settings.host_id,
            connect_fn=_reject_404,
            on_unsupported_ws=app._on_ws_unsupported,
        )
        app._ws_client = ws
        await ws.run_forever()
        assert ws.ws_unsupported is True
        assert app.start_ws_control() is None
        assert app.hosting_lost.is_set() is False

    async def test_standalone_concurrent_dirty_and_cache_dir_reuse_and_scan_epoch_stale(
        self, tmp_path: Path
    ) -> None:
        # 1. Standalone concurrent upload_file marks _dirty_while_in_flight and uploads latest.
        w1 = tmp_path / "w1"
        w1.mkdir()
        f1 = w1 / "level.dat"
        f1.write_bytes(b"first")
        c1 = FakeDeltaCoordinator()
        entered = asyncio.Event()
        proceed = asyncio.Event()
        seen = 0

        async def _pause(rel: str, path: Path, _data: bytes) -> None:
            nonlocal seen
            del rel, path
            seen += 1
            if seen == 1:
                entered.set()
                await proceed.wait()

        c1.on_upload = _pause
        e1 = SyncEngine(c1, w1, retry_base_delay_seconds=0.0)
        t1 = asyncio.create_task(e1.upload_file("level.dat", "tok"))
        await asyncio.wait_for(entered.wait(), timeout=2.0)
        f1.write_bytes(b"second-concurrent")
        assert await e1.upload_file("level.dat", "tok") is False
        proceed.set()
        assert await t1 is True
        assert c1.files["level.dat"] == b"second-concurrent"

        # 2. cache_dir blob reuse + anvil_empty 0-byte creation.
        w2 = tmp_path / "w2"
        w2.mkdir()
        cache_dir = tmp_path / "cache"
        cached_payload = b"from-local-cache"
        cached_hash = blake3_bytes(cached_payload)
        shard = cache_dir / "blobs" / cached_hash[:2] / cached_hash
        shard.parent.mkdir(parents=True)
        shard.write_bytes(cached_payload)
        c2 = FakeDeltaCoordinator()
        detail = SnapshotDetailResponse(
            summary=_make_summary(rev=1),
            files=[
                SnapshotFileSpec(
                    path="data/cached.dat",
                    mode="whole",
                    size_bytes=len(cached_payload),
                    blake3_hex=cached_hash,
                    blob_hash=cached_hash,
                ),
                SnapshotFileSpec(
                    path="region/r.0.0.mca",
                    mode="anvil_empty",
                    size_bytes=0,
                    blake3_hex=EMPTY_BLAKE3,
                ),
            ],
        )
        e2 = SyncEngine(c2, w2, retry_base_delay_seconds=0.0)
        rep = await e2.sync_from_snapshot(detail, cold_clone_fallback=False, cache_dir=cache_dir)
        assert rep.success is True
        assert c2.fetch_requests == []
        assert (w2 / "data" / "cached.dat").read_bytes() == cached_payload
        assert (w2 / "region" / "r.0.0.mca").read_bytes() == b""

        # 3. scan_and_upload propagates EpochStaleError immediately.
        w3 = tmp_path / "w3"
        w3.mkdir()
        (w3 / "dirty.dat").write_bytes(b"x")
        c3 = FakeDeltaCoordinator()
        c3.upload_error_queue = [EpochStaleError("stale", current_epoch=12)]
        e3 = SyncEngine(c3, w3, retry_base_delay_seconds=0.0, expected_epoch=11)
        with pytest.raises(EpochStaleError):
            await e3.scan_and_upload("tok")
        assert e3.epoch_halted is True


# ---------------------------------------------------------------------------
# 5. Wave 7B Sync & App Security / Wire-Parity Hardening Regressions
# ---------------------------------------------------------------------------


def _format_pax_record(key: str, value: str) -> bytes:
    """Build a valid POSIX.1-2008 PAX extended header record ``<len> <key>=<value>\\n``."""
    body = f" {key}={value}\n".encode()
    length = len(body) + len(str(len(body)))
    while len(str(length)) + len(body) != length:
        length = len(str(length)) + len(body)
    return str(length).encode("ascii") + body


def _pad_tar_block(data: bytes) -> bytes:
    rem = len(data) % tarfile.BLOCKSIZE
    return data if rem == 0 else data + b"\x00" * (tarfile.BLOCKSIZE - rem)


def _build_gnu_sparse_1_0_pax_tar(name: str, virtual_size: int) -> bytes:
    """Build a real GNU sparse 1.0 PAX tar stream accepted as sparse by stdlib ``tarfile``."""
    pax_payload = b"".join(
        [
            _format_pax_record("GNU.sparse.major", "1"),
            _format_pax_record("GNU.sparse.minor", "0"),
            _format_pax_record("GNU.sparse.name", name),
            _format_pax_record("GNU.sparse.realsize", str(virtual_size)),
        ]
    )
    pax_hdr = tarfile.TarInfo(name=f"PaxHeaders.0/{name}")
    pax_hdr.type = tarfile.XHDTYPE
    pax_hdr.size = len(pax_payload)

    # Sparse map block: 0 data segments -> entire virtual_size synthesized as zeroes.
    sparse_map = _pad_tar_block(b"0\n")
    reg_hdr = tarfile.TarInfo(name=f"GNUSparseFile.0/{name}")
    reg_hdr.type = tarfile.REGTYPE
    reg_hdr.mode = 0o644
    reg_hdr.size = len(sparse_map)

    return (
        pax_hdr.tobuf(tarfile.USTAR_FORMAT)
        + _pad_tar_block(pax_payload)
        + reg_hdr.tobuf(tarfile.USTAR_FORMAT)
        + sparse_map
        + b"\x00" * (tarfile.BLOCKSIZE * 2)
    )


def _build_xgltype_tar(pax_records: Mapping[str, str], filename: str = "level.dat") -> bytes:
    """Build a tar stream containing a global PAX header (``XGLTYPE``)."""
    gl_payload = b"".join(_format_pax_record(k, v) for k, v in pax_records.items())
    gl_hdr = tarfile.TarInfo(name="pax_global_header")
    gl_hdr.type = tarfile.XGLTYPE
    gl_hdr.size = len(gl_payload)

    body = b"ok"
    reg_hdr = tarfile.TarInfo(name=filename)
    reg_hdr.type = tarfile.REGTYPE
    reg_hdr.mode = 0o644
    reg_hdr.size = len(body)

    return (
        gl_hdr.tobuf(tarfile.USTAR_FORMAT)
        + _pad_tar_block(gl_payload)
        + reg_hdr.tobuf(tarfile.USTAR_FORMAT)
        + _pad_tar_block(body)
        + b"\x00" * (tarfile.BLOCKSIZE * 2)
    )


def _build_member_pax_tar(pax_records: Mapping[str, str], filename: str = "level.dat") -> bytes:
    """Build a tar stream with custom per-member PAX ``XHDTYPE`` records."""
    pax_payload = b"".join(_format_pax_record(k, v) for k, v in pax_records.items())
    pax_hdr = tarfile.TarInfo(name=f"PaxHeaders.0/{filename}")
    pax_hdr.type = tarfile.XHDTYPE
    pax_hdr.size = len(pax_payload)

    body = b"ok"
    reg_hdr = tarfile.TarInfo(name=filename)
    reg_hdr.type = tarfile.REGTYPE
    reg_hdr.mode = 0o644
    reg_hdr.size = len(body)

    return (
        pax_hdr.tobuf(tarfile.USTAR_FORMAT)
        + _pad_tar_block(pax_payload)
        + reg_hdr.tobuf(tarfile.USTAR_FORMAT)
        + _pad_tar_block(body)
        + b"\x00" * (tarfile.BLOCKSIZE * 2)
    )


class _HandoffDeltaCoordinator(FakeDeltaCoordinator):
    """FakeDeltaCoordinator exposing ``request_handoff`` for CR-04 CLI tests."""

    def __init__(self) -> None:
        super().__init__()
        self.handoff_calls: list[dict[str, Any]] = []
        self.handoff_error: Exception | None = None
        self.handoff_response: HandoffStateResponse = HandoffStateResponse(phase="COMPLETE")

    async def request_handoff(
        self,
        token: str,
        *,
        target_host_id: str | None = None,
        reason: str = "",
        expected_epoch: int | None = None,
    ) -> HandoffStateResponse:
        self.handoff_calls.append(
            {
                "token": token,
                "target_host_id": target_host_id,
                "reason": reason,
                "expected_epoch": expected_epoch,
            }
        )
        if self.handoff_error is not None:
            raise self.handoff_error
        return self.handoff_response


class TestWave7BClientSyncAppHardening:
    """Regression coverage for Wave 7B client sync & app hardening (#161)."""

    async def test_cold_clone_rejects_real_gnu_sparse_1_0_pax_tar_bomb_zero_bytes_written(
        self, tmp_path: Path
    ) -> None:
        virtual_size = 1024 * 1024  # 1 MiB synthesized from a 3 KiB tar stream.
        raw_tar = _build_gnu_sparse_1_0_pax_tar("level.dat", virtual_size)
        assert len(raw_tar) <= 4096

        # Prove our fixture is a genuine GNU sparse 1.0 PAX tar-bomb under stdlib tarfile.
        with tarfile.open(fileobj=io.BytesIO(raw_tar), mode="r|") as std_tar:
            members = list(std_tar)
            assert len(members) == 1
            assert members[0].isreg() is True
            assert members[0].issparse() is True
            assert members[0].size == virtual_size

        watch_dir = tmp_path / "world"
        coord = FakeDeltaCoordinator()
        coord.cold_archive_bytes = zstandard.ZstdCompressor(level=3).compress(raw_tar)
        zero_b3 = blake3_bytes(b"\x00" * virtual_size)
        coord.snapshot_detail = SnapshotDetailResponse(
            summary=_make_summary(rev=1),
            files=[
                SnapshotFileSpec(
                    path="level.dat",
                    mode="whole",
                    size_bytes=virtual_size,
                    blake3_hex=zero_b3,
                    blob_hash=zero_b3,
                )
            ],
        )
        engine = SyncEngine(coord, watch_dir, retry_base_delay_seconds=0.0)
        report = await engine.sync_from_snapshot(cold_clone_fallback=True)

        assert report.success is False
        assert "<cold-archive>" in report.failed
        assert coord.fetch_requests == []
        assert not watch_dir.exists() or list(watch_dir.rglob("*")) == []

        # Also reject legacy GNUTYPE_SPARSE ('S') header.
        legacy_hdr = tarfile.TarInfo(name="legacy.dat")
        legacy_hdr.type = tarfile.GNUTYPE_SPARSE
        legacy_hdr.size = 0
        legacy_tar = legacy_hdr.tobuf(tarfile.GNU_FORMAT) + b"\x00" * (tarfile.BLOCKSIZE * 2)
        archive_path = tmp_path / "legacy_sparse.tar.zst"
        archive_path.write_bytes(zstandard.ZstdCompressor(level=3).compress(legacy_tar))
        with pytest.raises(IntegrityError, match="sparse"):
            _extract_cold_archive_sync(
                archive_path,
                watch_dir,
                engine.policy,
                max_file_bytes=2 * 1024 * 1024,
                max_entries=100,
                max_uncompressed_bytes=4 * 1024 * 1024,
                allow_world_cloudflared=False,
            )
        assert not watch_dir.exists() or list(watch_dir.rglob("*")) == []

    @pytest.mark.parametrize(
        "variant",
        [
            "leading_skippable",
            "trailing_skippable",
            "two_frames",
            "trailing_junk",
            "truncated_frame",
            "bad_magic",
        ],
    )
    async def test_cold_clone_rejects_skippable_multi_frame_and_trailing_zstd(
        self, tmp_path: Path, variant: str
    ) -> None:
        valid_frame = _build_zstd_tar([("level.dat", b"ok", tarfile.REGTYPE)])
        skippable = struct.pack("<II", 0x184D2A50, 4) + b"SKIP"
        if variant == "leading_skippable":
            payload = skippable + valid_frame
        elif variant == "trailing_skippable":
            payload = valid_frame + skippable
        elif variant == "two_frames":
            payload = valid_frame + valid_frame
        elif variant == "trailing_junk":
            payload = valid_frame + b"TRAILING"
        elif variant == "truncated_frame":
            payload = valid_frame[:-3]
        else:
            payload = b"NOTZSTD!"

        watch_dir = tmp_path / "world"
        h = blake3_bytes(b"ok")
        coord = FakeDeltaCoordinator()
        coord.cold_archive_bytes = payload
        coord.snapshot_detail = SnapshotDetailResponse(
            summary=_make_summary(rev=1),
            files=[
                SnapshotFileSpec(
                    path="level.dat", mode="whole", size_bytes=2, blake3_hex=h, blob_hash=h
                )
            ],
        )
        engine = SyncEngine(coord, watch_dir, retry_base_delay_seconds=0.0)
        report = await engine.sync_from_snapshot(cold_clone_fallback=True)
        assert report.success is False
        assert "<cold-archive>" in report.failed
        assert not (watch_dir / "level.dat").exists()

    def test_cold_clone_rejects_xgltype_and_oversized_pax_headers(self, tmp_path: Path) -> None:
        watch_dir = tmp_path / "world"
        policy = SyncEngine(FakeDeltaCoordinator(), watch_dir).policy
        comp = zstandard.ZstdCompressor(level=3)

        # 1. Both non-empty and empty global PAX headers (XGLTYPE) rejected.
        for label, recs in [("nonempty", {"comment": "global"}), ("empty", {})]:
            arch = tmp_path / f"xgl_{label}.tar.zst"
            arch.write_bytes(comp.compress(_build_xgltype_tar(recs)))
            with pytest.raises(IntegrityError, match="XGLTYPE"):
                _extract_cold_archive_sync(
                    arch,
                    watch_dir,
                    policy,
                    max_file_bytes=1024 * 1024,
                    max_entries=100,
                    max_uncompressed_bytes=4 * 1024 * 1024,
                    allow_world_cloudflared=False,
                )
            assert not (watch_dir / "level.dat").exists()

        # 2. > 32 per-member PAX headers rejected.
        too_many_recs = {f"USER.k{i}": "v" for i in range(33)}
        arch_cnt = tmp_path / "pax_many.tar.zst"
        arch_cnt.write_bytes(comp.compress(_build_member_pax_tar(too_many_recs)))
        with pytest.raises(PayloadTooLargeError, match="PAX header count"):
            _extract_cold_archive_sync(
                arch_cnt,
                watch_dir,
                policy,
                max_file_bytes=1024 * 1024,
                max_entries=100,
                max_uncompressed_bytes=4 * 1024 * 1024,
                allow_world_cloudflared=False,
            )

        # 3. > 16 KiB serialized PAX header rejected before parsing.
        big_recs = {"comment": "A" * (16 * 1024 + 64)}
        arch_big = tmp_path / "pax_big.tar.zst"
        arch_big.write_bytes(comp.compress(_build_member_pax_tar(big_recs)))
        with pytest.raises(PayloadTooLargeError, match="PAX header"):
            _extract_cold_archive_sync(
                arch_big,
                watch_dir,
                policy,
                max_file_bytes=1024 * 1024,
                max_entries=100,
                max_uncompressed_bytes=4 * 1024 * 1024,
                allow_world_cloudflared=False,
            )

    def test_cold_clone_counts_dirs_clears_members_and_caps_skipped_bytes(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        watch_dir = tmp_path / "world"
        policy = SyncEngine(FakeDeltaCoordinator(), watch_dir).policy

        # 1. Directory entries count toward max_entries.
        dirs_arch = tmp_path / "dirs.tar.zst"
        dirs_arch.write_bytes(
            _build_zstd_tar(
                [
                    ("d1", None, tarfile.DIRTYPE),
                    ("d2", None, tarfile.DIRTYPE),
                    ("d3", None, tarfile.DIRTYPE),
                    ("level.dat", b"ok", tarfile.REGTYPE),
                ]
            )
        )
        with pytest.raises(PayloadTooLargeError, match="max_manifest_entries=3"):
            _extract_cold_archive_sync(
                dirs_arch,
                watch_dir,
                policy,
                max_file_bytes=1024 * 1024,
                max_entries=3,
                max_uncompressed_bytes=4 * 1024 * 1024,
                allow_world_cloudflared=False,
            )

        # 2. Policy-skipped entry bytes count strictly toward cumulative extraction limit.
        skipped_arch = tmp_path / "skipped_big.tar.zst"
        skipped_arch.write_bytes(
            _build_zstd_tar(
                [
                    ("logs/huge.log", b"x" * 2048, tarfile.REGTYPE),
                    ("level.dat", b"y" * 2048, tarfile.REGTYPE),
                ]
            )
        )
        with pytest.raises(PayloadTooLargeError):
            _extract_cold_archive_sync(
                skipped_arch,
                watch_dir,
                policy,
                max_file_bytes=1024 * 1024,
                max_entries=10,
                max_uncompressed_bytes=3072,
                allow_world_cloudflared=False,
            )
        assert not (watch_dir / "level.dat").exists()

        # 3. tar.members is cleared after every member (never accumulates across files).
        observed_member_lens: list[int] = []

        class _SpyTarFile(tarfile.TarFile):
            def next(self) -> tarfile.TarInfo | None:
                observed_member_lens.append(len(self.members))
                return super().next()

        monkeypatch.setattr(sync_mod.tarfile, "open", _SpyTarFile.open)
        ok_arch = tmp_path / "ok.tar.zst"
        ok_arch.write_bytes(
            _build_zstd_tar(
                [
                    ("a.dat", b"1", tarfile.REGTYPE),
                    ("b.dat", b"2", tarfile.REGTYPE),
                    ("c.dat", b"3", tarfile.REGTYPE),
                    ("d.dat", b"4", tarfile.REGTYPE),
                ]
            )
        )
        _extract_cold_archive_sync(
            ok_arch,
            watch_dir,
            policy,
            max_file_bytes=1024 * 1024,
            max_entries=10,
            max_uncompressed_bytes=1024 * 1024,
            allow_world_cloudflared=False,
        )
        # Call 0 (__init__) sees 0 and caches firstmember; call 1 (__iter__) pops firstmember
        # before loop body calls tar.members.clear(); every subsequent next() sees 0 (not 1,2,3,4).
        assert observed_member_lens == [0, 1, 0, 0, 0, 0]

    async def test_cold_clone_rejects_case_collision_even_on_linux(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(sync_mod.sys, "platform", "linux")
        watch_dir = tmp_path / "world"
        h1 = blake3_bytes(b"first")
        h2 = blake3_bytes(b"second")
        coord = FakeDeltaCoordinator()
        coord.cold_archive_bytes = _build_zstd_tar(
            [
                ("level.dat", b"first", tarfile.REGTYPE),
                ("Level.DAT", b"second", tarfile.REGTYPE),
            ]
        )
        coord.snapshot_detail = SnapshotDetailResponse(
            summary=_make_summary(rev=1, file_count=2),
            files=[
                SnapshotFileSpec(
                    path="level.dat", mode="whole", size_bytes=5, blake3_hex=h1, blob_hash=h1
                ),
                SnapshotFileSpec(
                    path="Level.DAT", mode="whole", size_bytes=6, blake3_hex=h2, blob_hash=h2
                ),
            ],
        )
        engine = SyncEngine(coord, watch_dir, retry_base_delay_seconds=0.0)
        report = await engine.sync_from_snapshot(cold_clone_fallback=True)
        assert report.success is False
        assert "<cold-archive>" in report.failed
        assert not (watch_dir / "level.dat").exists()
        assert not (watch_dir / "Level.DAT").exists()

        # Also directly on _extract_cold_archive_sync without snapshot_detail.
        arch = tmp_path / "case.tar.zst"
        arch.write_bytes(coord.cold_archive_bytes)
        with pytest.raises(IntegrityError, match="case-colliding"):
            _extract_cold_archive_sync(
                arch,
                watch_dir,
                engine.policy,
                max_file_bytes=1024 * 1024,
                max_entries=100,
                max_uncompressed_bytes=1024 * 1024,
                allow_world_cloudflared=False,
            )

    async def test_cold_clone_integrity_verification_and_full_rollback(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        h_a = blake3_bytes(b"alpha")
        h_b = blake3_bytes(b"bravo")
        detail = SnapshotDetailResponse(
            summary=_make_summary(rev=2, file_count=2),
            files=[
                SnapshotFileSpec(
                    path="a.dat", mode="whole", size_bytes=5, blake3_hex=h_a, blob_hash=h_a
                ),
                SnapshotFileSpec(
                    path="sub/b.dat", mode="whole", size_bytes=5, blake3_hex=h_b, blob_hash=h_b
                ),
            ],
        )

        # 1. Missing file, extra file, wrong BLAKE3 hash, and trailing corrupt tar header.
        bad_cases: list[bytes] = [
            _build_zstd_tar([("a.dat", b"alpha", tarfile.REGTYPE)]),
            _build_zstd_tar(
                [
                    ("a.dat", b"alpha", tarfile.REGTYPE),
                    ("sub/b.dat", b"bravo", tarfile.REGTYPE),
                    ("extra.dat", b"sneaky", tarfile.REGTYPE),
                ]
            ),
            _build_zstd_tar(
                [
                    ("a.dat", b"alpha", tarfile.REGTYPE),
                    ("sub/b.dat", b"BRAVO", tarfile.REGTYPE),
                ]
            ),
        ]
        # Corrupt non-zero header right after a valid tar EOF block.
        good_tar_buf = io.BytesIO()
        with tarfile.open(fileobj=good_tar_buf, mode="w|", format=tarfile.PAX_FORMAT) as t:
            for nm, data in [("a.dat", b"alpha"), ("sub/b.dat", b"bravo")]:
                ti = tarfile.TarInfo(name=nm)
                ti.size = len(data)
                t.addfile(ti, io.BytesIO(data))
        bad_cases.append(
            zstandard.ZstdCompressor(level=3).compress(good_tar_buf.getvalue() + b"CORRUPT" * 80)
        )

        for idx, bad_archive in enumerate(bad_cases):
            w = tmp_path / f"bad-{idx}"
            coord = FakeDeltaCoordinator()
            coord.cold_archive_bytes = bad_archive
            coord.snapshot_detail = detail
            engine = SyncEngine(coord, w, retry_base_delay_seconds=0.0)
            rep = await engine.sync_from_snapshot(cold_clone_fallback=True)
            assert rep.success is False
            assert "<cold-archive>" in rep.failed
            assert not (w / "a.dat").exists()
            assert not (w / "sub" / "b.dat").exists()
            assert not w.exists() or list(w.rglob(".ph-*")) == []

        # 2. Mid-commit OSError during Phase 2 rolls back overwritten targets & removes new files.
        w_rb = tmp_path / "rollback"
        w_rb.mkdir()
        existing_a = w_rb / "a.dat"
        existing_a.write_bytes(b"ORIG-A")
        arch_rb = tmp_path / "good_rb.tar.zst"
        arch_rb.write_bytes(
            _build_zstd_tar(
                [
                    ("a.dat", b"alpha", tarfile.REGTYPE),
                    ("sub/b.dat", b"bravo", tarfile.REGTYPE),
                ]
            )
        )
        policy = SyncEngine(FakeDeltaCoordinator(), w_rb).policy
        orig_replace = os.replace
        replace_calls = 0

        def _fail_on_third_replace(src: Any, dst: Any) -> None:
            nonlocal replace_calls
            replace_calls += 1
            # 1: a.dat -> backup, 2: tmp_a -> a.dat, 3: tmp_b -> sub/b.dat (fail!)
            if replace_calls == 3:
                raise OSError("simulated disk error mid-commit")
            orig_replace(src, dst)

        monkeypatch.setattr(sync_mod.os, "replace", _fail_on_third_replace)
        with pytest.raises(OSError, match="simulated disk error"):
            _extract_cold_archive_sync(
                arch_rb,
                w_rb,
                policy,
                max_file_bytes=1024 * 1024,
                max_entries=100,
                max_uncompressed_bytes=1024 * 1024,
                allow_world_cloudflared=False,
                expected_specs={s.path: s for s in detail.files},
            )
        monkeypatch.setattr(sync_mod.os, "replace", orig_replace)
        assert existing_a.read_bytes() == b"ORIG-A"
        assert not (w_rb / "sub" / "b.dat").exists()
        assert not (w_rb / "sub").exists()
        assert list(w_rb.rglob(".ph-*")) == []

        # 3. Fragmented anvil_mca snapshot accepts canonically compacted archive, rejects tampered.
        compacted_mca = _make_mca({0: (COMPRESSION_ZLIB, 100, b"chunk-zero-payload")})
        fragmented_mca = compacted_mca + b"\x00" * 4096
        split = split_mca_chunks(compacted_mca)
        mca_spec = SnapshotFileSpec(
            path="region/r.0.0.mca",
            mode="anvil_mca",
            size_bytes=len(fragmented_mca),
            blake3_hex=blake3_bytes(fragmented_mca),
            chunks=[
                SnapshotChunkSpec(
                    slot_idx=s.slot_idx,
                    compression_type=s.compression_type,
                    timestamp_sec=s.timestamp,
                    payload_size=s.payload_size,
                    blob_hash=s.blob_hash,
                )
                for s in split.occupied_slots
            ],
        )
        w_mca = tmp_path / "mca-ok"
        c_mca = FakeDeltaCoordinator()
        c_mca.cold_archive_bytes = _build_zstd_tar(
            [("region/r.0.0.mca", compacted_mca, tarfile.REGTYPE)]
        )
        c_mca.snapshot_detail = SnapshotDetailResponse(
            summary=_make_summary(rev=3),
            files=[mca_spec],
        )
        e_mca = SyncEngine(c_mca, w_mca, retry_base_delay_seconds=0.0)
        assert (await e_mca.sync_from_snapshot(cold_clone_fallback=True)).success is True
        assert (w_mca / "region" / "r.0.0.mca").read_bytes() == compacted_mca

        tampered_mca = bytearray(compacted_mca)
        tampered_mca[-1] ^= 0xFF
        w_mca_bad = tmp_path / "mca-bad"
        c_mca.cold_archive_bytes = _build_zstd_tar(
            [("region/r.0.0.mca", bytes(tampered_mca), tarfile.REGTYPE)]
        )
        e_mca_bad = SyncEngine(c_mca, w_mca_bad, retry_base_delay_seconds=0.0)
        assert (await e_mca_bad.sync_from_snapshot(cold_clone_fallback=True)).success is False
        assert not (w_mca_bad / "region" / "r.0.0.mca").exists()

    def test_read_regular_bytes_nofollow_closes_fd_on_early_return_none(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        root = tmp_path / "world"
        subdir = root / "not_a_file"
        subdir.mkdir(parents=True)

        opened_fds: list[int] = []
        closed_fds: list[int] = []
        orig_open = os.open
        orig_close = os.close

        def _spy_open(path: Any, flags: int, *args: Any, **kwargs: Any) -> int:
            fd = orig_open(path, flags, *args, **kwargs)
            opened_fds.append(fd)
            return fd

        def _spy_close(fd: int) -> None:
            closed_fds.append(fd)
            orig_close(fd)

        monkeypatch.setattr(sync_mod.os, "open", _spy_open)
        monkeypatch.setattr(sync_mod.os, "close", _spy_close)

        result = _read_regular_bytes_nofollow(root.resolve(), "not_a_file")
        assert result is None
        assert len(opened_fds) == 1
        assert opened_fds[0] in closed_fds

    async def test_sync_from_snapshot_ignores_forged_spec_sha256_hex(self, tmp_path: Path) -> None:
        watch_dir = tmp_path / "world"
        (watch_dir / "region").mkdir(parents=True)
        (watch_dir / "data").mkdir(parents=True)

        whole_bytes = b"authentic-whole"
        mca_bytes = _make_mca({0: (COMPRESSION_ZLIB, 50, b"mca-payload")})
        fixed_bytes = b"F" * 4096 + b"G" * 100
        (watch_dir / "level.dat").write_bytes(whole_bytes)
        (watch_dir / "region" / "r.0.0.mca").write_bytes(mca_bytes)
        (watch_dir / "data" / "fixed.bin").write_bytes(fixed_bytes)

        forged_sha = "f" * 64
        mca_split = split_mca_chunks(mca_bytes)
        fb_split = split_fixed_blocks(fixed_bytes)
        detail = SnapshotDetailResponse(
            summary=_make_summary(rev=7, file_count=3),
            files=[
                SnapshotFileSpec(
                    path="level.dat",
                    mode="whole",
                    size_bytes=len(whole_bytes),
                    blake3_hex=blake3_bytes(whole_bytes),
                    blob_hash=blake3_bytes(whole_bytes),
                    sha256_hex=forged_sha,
                ),
                SnapshotFileSpec(
                    path="region/r.0.0.mca",
                    mode="anvil_mca",
                    size_bytes=len(mca_bytes),
                    blake3_hex=blake3_bytes(mca_bytes),
                    sha256_hex=forged_sha,
                    chunks=[
                        SnapshotChunkSpec(
                            slot_idx=s.slot_idx,
                            compression_type=s.compression_type,
                            timestamp_sec=s.timestamp,
                            payload_size=s.payload_size,
                            blob_hash=s.blob_hash,
                        )
                        for s in mca_split.occupied_slots
                    ],
                ),
                SnapshotFileSpec(
                    path="data/fixed.bin",
                    mode="fixed_4k",
                    size_bytes=len(fixed_bytes),
                    blake3_hex=fb_split.blake3_hex,
                    sha256_hex=forged_sha,
                    chunks=[
                        SnapshotChunkSpec(
                            slot_idx=i,
                            compression_type=0,
                            timestamp_sec=0,
                            payload_size=len(fb_split.blobs[h]),
                            blob_hash=h,
                        )
                        for i, h in enumerate(fb_split.block_hashes)
                    ],
                ),
            ],
        )
        engine = SyncEngine(FakeDeltaCoordinator(), watch_dir, retry_base_delay_seconds=0.0)
        report = await engine.sync_from_snapshot(detail, cold_clone_fallback=False)
        assert report.success is True
        assert report.skipped == 3
        assert report.manifest_hashes["level.dat"] == sha256_bytes(whole_bytes)
        assert report.manifest_hashes["region/r.0.0.mca"] == sha256_bytes(mca_bytes)
        assert report.manifest_hashes["data/fixed.bin"] == sha256_bytes(fixed_bytes)
        assert forged_sha not in engine._known_server_hashes.values()

    async def test_ws_reauth_sent_on_claim_resume_and_handoff_before_promoting_ack(
        self, tmp_path: Path
    ) -> None:
        # 1. Cold claim sends reauth frame immediately when WS is connected.
        s1 = ClientSettings.load(
            base_dir=tmp_path / "claim",
            server_url="https://coord.example.com",
            host_id="node-a",
        )
        c1 = FakeDeltaCoordinator()
        c1.claim_epoch = 2
        app1 = ClientApp(s1, coordinator=c1, ui=_make_ui(), cleanup_orphans_on_start=False)
        ws1 = app1._ensure_ws_client()
        sock1 = RecordingSocket()
        ws1._socket = sock1
        ws1._connected = True
        assert await app1.claim_host_session() is True
        assert sock1.sent == [{"type": "reauth", "session_token": "tok-node-a-e2"}]
        await app1.stop_hosting_services()
        assert app1._active_token is None
        assert ws1._session_token is None
        assert ws1.is_host is False

        # 2. Resume after 409 conflict also sends reauth when WS is connected.
        c1.locked_host = "node-a"
        s1.token_file.write_text("tok-resumed", encoding="utf-8")
        app2 = ClientApp(s1, coordinator=c1, ui=_make_ui(), cleanup_orphans_on_start=False)
        ws2 = app2._ensure_ws_client()
        sock2 = RecordingSocket()
        ws2._socket = sock2
        ws2._connected = True
        assert await app2.claim_host_session() is True
        assert sock2.sent == [{"type": "reauth", "session_token": "tok-resumed"}]
        await app2.stop_heartbeat_monitor()

        # 3. Coordinated handoff sends reauth strictly before handoff_ack("PROMOTING", ok=True).
        order: list[str] = []
        s3 = ClientSettings.load(
            base_dir=tmp_path / "handoff",
            server_url="https://coord.example.com",
            host_id="node-b",
            delta_sync_enabled=False,
        )
        s3.watch_dir.mkdir(parents=True)
        c3 = FakeDeltaCoordinator()
        c3.claim_epoch = 4
        c3.events_log = order
        app3 = ClientApp(
            s3,
            coordinator=c3,
            game_server=FakeGameServer(s3.watch_dir, order),  # type: ignore[arg-type]
            tunnel_manager=FakeTunnelManager(order),  # type: ignore[arg-type]
            ui=_make_ui(),
            cleanup_orphans_on_start=False,
        )
        ws3 = app3._ensure_ws_client()
        sock3 = RecordingSocket()
        ws3._socket = sock3
        ws3._connected = True
        orig_reauth = ws3.send_reauth
        orig_ack = ws3.send_handoff_ack

        async def _tracked_reauth(tok: str) -> bool:
            order.append(f"reauth:{tok}")
            return await orig_reauth(tok)

        async def _tracked_ack(phase: Any, **kwargs: Any) -> bool:
            order.append(f"ack:{phase}:{kwargs.get('ok')}")
            return await orig_ack(phase, **kwargs)

        ws3.send_reauth = _tracked_reauth  # type: ignore[method-assign]
        ws3.send_handoff_ack = _tracked_ack  # type: ignore[method-assign]
        await app3._on_ws_promote({"type": "promote", "reason": "handoff", "phase": "PROMOTING"})
        assert order.index("claim:node-b:e4") < order.index("reauth:tok-node-b-e4")
        assert order.index("reauth:tok-node-b-e4") < order.index("ack:PROMOTING:True")
        assert sock3.sent == [{"type": "reauth", "session_token": "tok-node-b-e4"}]
        await app3.stop_hosting_services()

    async def test_java_ready_probe_once_and_non_fatal_when_missing(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        calls = 0

        async def _fake_java_ok(runtime_dir: Path, *, verify: bool = True, log: Any = None) -> str:
            nonlocal calls
            del runtime_dir, log
            assert verify is True
            calls += 1
            return "/usr/bin/java"

        monkeypatch.setattr(app_mod, "resolve_java_executable", _fake_java_ok)
        s1 = ClientSettings.load(
            base_dir=tmp_path / "ok",
            server_url="https://coord.example.com",
            host_id="peer-java-ok",
        )
        app1 = ClientApp(
            s1,
            coordinator=FakeDeltaCoordinator(),
            tunnel_manager=FakeTunnelManager(),  # type: ignore[arg-type]
            ui=_make_ui(),
            cleanup_orphans_on_start=False,
        )
        ws1 = app1._ensure_ws_client()
        assert json.loads(ws1.build_auth_frame())["java_ready"] is False

        await app1.initialize_environment()
        await app1.initialize_environment()
        assert calls == 1
        assert app1.java_ready is True
        assert json.loads(ws1.build_auth_frame())["java_ready"] is True

        # Missing Java is non-fatal and marks java_ready=False.
        async def _fake_java_missing(
            runtime_dir: Path, *, verify: bool = True, log: Any = None
        ) -> str:
            del runtime_dir, verify, log
            raise FileNotFoundError("no java")

        monkeypatch.setattr(app_mod, "resolve_java_executable", _fake_java_missing)
        s2 = ClientSettings.load(
            base_dir=tmp_path / "missing",
            server_url="https://coord.example.com",
            host_id="peer-java-no",
        )
        app2 = ClientApp(
            s2,
            coordinator=FakeDeltaCoordinator(),
            tunnel_manager=FakeTunnelManager(),  # type: ignore[arg-type]
            ui=_make_ui(),
            cleanup_orphans_on_start=False,
        )
        await app2.initialize_environment()
        assert app2.java_ready is False
        ws2 = app2._ensure_ws_client()
        assert json.loads(ws2.build_auth_frame())["java_ready"] is False

    async def test_ws_snapshot_request_triggers_only_when_actively_hosting(
        self, tmp_path: Path
    ) -> None:
        settings = ClientSettings.load(
            base_dir=tmp_path,
            server_url="https://coord.example.com",
            host_id="host-snap-req",
        )
        snap = FakeSnapshotManager(next_rev=12)
        app = ClientApp(
            settings,
            coordinator=FakeDeltaCoordinator(),
            snapshot_manager=snap,  # type: ignore[arg-type]
            ui=_make_ui(),
            cleanup_orphans_on_start=False,
        )
        ws = app._ensure_ws_client()
        frame = json.dumps({"type": "snapshot_request", "note": "admin-backup", "actor": "admin"})

        # Inactive host -> ignored.
        await ws.handle_server_message(frame)
        assert snap.calls == []

        # Active host -> takes forced snapshot.
        app._hosting_started = True
        app._active_token = "tok-snap"
        app._host_epoch = 6
        await ws.handle_server_message(frame)
        assert len(snap.calls) == 1
        assert snap.calls[0] == {
            "token": "tok-snap",
            "expected_epoch": 6,
            "note": "admin-backup",
            "allow_mass_delete": False,
            "force": True,
        }
        assert app.last_synced_rev == 12

        # Demoting (_hosting_lost) or already flushed (_handoff_flushed) -> ignored.
        app._hosting_lost.set()
        await ws.handle_server_message(frame)
        assert len(snap.calls) == 1
        app._hosting_lost.clear()
        app._handoff_flushed = True
        await ws.handle_server_message(frame)
        assert len(snap.calls) == 1

    async def test_cmd_handoff_calls_request_handoff_and_falls_back_only_on_404_405_501(
        self, tmp_path: Path
    ) -> None:
        settings = ClientSettings.load(
            base_dir=tmp_path,
            server_url="https://coord.example.com",
            host_id="host-ho",
            ws_enabled=False,
        )
        settings.watch_dir.mkdir(parents=True)
        coord = _HandoffDeltaCoordinator()
        coord.claim_epoch = 5
        snap = FakeSnapshotManager(next_rev=3)
        app = ClientApp(
            settings,
            coordinator=coord,
            game_server=FakeGameServer(settings.watch_dir),  # type: ignore[arg-type]
            tunnel_manager=FakeTunnelManager(provider="none"),  # type: ignore[arg-type]
            snapshot_manager=snap,  # type: ignore[arg-type]
            ui=_make_ui(),
            cleanup_orphans_on_start=False,
        )
        assert await app.claim_host_session() is True
        assert await app.start_hosting_services() is True

        # 1. Happy path calls request_handoff with reason="cli" and expected_epoch=5.
        reply = await app.handle_command("/handoff peer-2")
        assert "Requested coordinated handoff to peer-2" in reply
        assert coord.handoff_calls[-1] == {
            "token": "tok-host-ho-e5",
            "target_host_id": "peer-2",
            "reason": "cli",
            "expected_epoch": 5,
        }
        assert snap.calls == []
        assert app.hosting_lost.is_set() is False

        # 2. Synchronous ABORT response reports error without uncoordinated fallback.
        coord.handoff_response = HandoffStateResponse(phase="ABORT", error="no_eligible_standby")
        abort_reply = await app.handle_command("/handoff")
        assert "aborted" in abort_reply.lower()
        assert "no_eligible_standby" in abort_reply
        assert snap.calls == []

        # 3. Non-fallback HTTP 409 returns failure without local flush/release.
        coord.handoff_error = ConflictError("handoff busy", status_code=409)
        err_reply = await app.handle_command("/handoff peer-2")
        assert "Handoff request failed" in err_reply
        assert snap.calls == []
        assert app.hosting_lost.is_set() is False

        # 4. HTTP 404/405/501 falls back cleanly to local flush + lease release.
        for code in (404, 405, 501):
            app._handoff_flushed = False
            app.consume_hosting_lost_reason()
            prev_snaps = len(snap.calls)
            coord.handoff_error = CoordinatorError(f"http {code}", status_code=code)
            fb_reply = await app.handle_command("/handoff peer-2")
            assert "Handoff flushed" in fb_reply
            assert len(snap.calls) == prev_snaps + 1
            reason, offline, skip_rel = app.consume_hosting_lost_reason()
            assert (reason, offline, skip_rel) == ("handoff_demote", False, False)

        await app.stop_hosting_services()

    async def test_cr12_heartbeat_epoch_cr13_wiring_and_cr17_world_default(
        self, tmp_path: Path
    ) -> None:
        ca_file = tmp_path / "frp-ca.pem"
        ca_file.write_text("dummy-ca\n", encoding="utf-8")
        settings = ClientSettings.load(
            base_dir=tmp_path,
            server_url="https://coord.example.com",
            host_id="node-wire",
            standby_mode="warm",
            frp_tls_trusted_ca_file=str(ca_file),
        )
        app = ClientApp(settings, ui=_make_ui(), cleanup_orphans_on_start=False)
        assert isinstance(app._coordinator, HttpxCoordinatorAdapter)
        assert app._coordinator.node_id == "node-wire"
        assert app._heartbeat_accepts_epoch is True
        _, tm = app._ensure_managers()
        assert tm._trusted_ca_file == ca_file
        ws = app._ensure_ws_client()
        assert json.loads(ws.build_auth_frame())["standby_mode"] == "warm"
        assert app._resolve_active_world_name() == "world"

        # 1-arg v2 heartbeat fake works without TypeError; v3 delta fake receives expected_epoch.
        v2_app = ClientApp(
            settings,
            coordinator=FakeV2Coordinator(),
            ui=_make_ui(),
            cleanup_orphans_on_start=False,
        )
        v2_app._active_token = "tok"
        v2_app._host_epoch = 3
        await v2_app._call_heartbeat("tok")

        delta_coord = FakeDeltaCoordinator()
        delta_app = ClientApp(
            settings,
            coordinator=delta_coord,
            ui=_make_ui(),
            cleanup_orphans_on_start=False,
        )
        delta_app._active_token = "tok"
        delta_app._host_epoch = 9
        await delta_app._call_heartbeat("tok")
        assert delta_coord.heartbeat_epochs == [9]

    async def test_sse_same_host_id_higher_epoch_demotes_active_host(self, tmp_path: Path) -> None:
        settings = ClientSettings.load(
            base_dir=tmp_path,
            server_url="https://coord.example.com",
            host_id="host-dup",
        )
        app = ClientApp(
            settings,
            coordinator=FakeDeltaCoordinator(),
            ui=_make_ui(),
            cleanup_orphans_on_start=False,
        )
        ws = app._ensure_ws_client()
        app._hosting_started = True
        app._active_token = "tok-e3"
        app._host_epoch = 3
        ws.update_state(role="host", epoch=3, session_token="tok-e3")

        # Same host_id & same epoch (our own claim echo) must NOT demote.
        await app.handle_sse_event(
            SseEvent(
                id="1",
                event="session_claimed",
                data=json.dumps({"host_id": "host-dup", "host_epoch": 3}),
            )
        )
        assert app.hosting_lost.is_set() is False

        # Same host_id & strictly higher epoch -> clean demotion + clear WS token.
        await app.handle_sse_event(
            SseEvent(
                id="2",
                event="session_claimed",
                data=json.dumps({"host_id": "host-dup", "host_epoch": 5}),
            )
        )
        assert app.host_epoch == 5
        assert app.hosting_lost.is_set() is True
        reason, offline, skip_rel = app.consume_hosting_lost_reason()
        assert reason == "epoch_stale (server=5)"
        assert offline is True
        assert skip_rel is True
        assert ws._session_token is None
        assert ws.is_host is False

    async def test_remote_console_rejected_when_demoting_or_handoff_flushed(
        self, tmp_path: Path
    ) -> None:
        settings = ClientSettings.load(
            base_dir=tmp_path,
            server_url="https://coord.example.com",
            host_id="host-con-gate",
            allow_remote_console=True,
        )
        gs = FakeGameServer(settings.watch_dir)
        gs._running = True
        app = ClientApp(
            settings,
            coordinator=FakeDeltaCoordinator(),
            game_server=gs,  # type: ignore[arg-type]
            ui=_make_ui(),
            cleanup_orphans_on_start=False,
        )
        app._hosting_started = True

        # Active -> allowed.
        assert await app._on_ws_console_command("list") == "Sent command: list"

        # _hosting_lost set -> rejected.
        app._hosting_lost.set()
        with pytest.raises(RuntimeError, match="not_active_host"):
            await app._on_ws_console_command("list")
        app._hosting_lost.clear()

        # _handoff_flushed set -> rejected.
        app._handoff_flushed = True
        with pytest.raises(RuntimeError, match="not_active_host"):
            await app._on_ws_console_command("list")
        app._handoff_flushed = False

        # Not hosting -> rejected.
        app._hosting_started = False
        with pytest.raises(RuntimeError, match="not_active_host"):
            await app._on_ws_console_command("list")
        assert gs.commands == ["list"]

    async def test_promote_rejected_when_opt_in_host_false(self, tmp_path: Path) -> None:
        settings = ClientSettings.load(
            base_dir=tmp_path,
            server_url="https://coord.example.com",
            host_id="observer-1",
            opt_in_host=False,
        )
        coord = FakeDeltaCoordinator()
        app = ClientApp(
            settings,
            coordinator=coord,
            ui=_make_ui(),
            cleanup_orphans_on_start=False,
        )
        ws = app._ensure_ws_client()

        for payload in (
            {"type": "promote", "reason": "handoff", "phase": "PROMOTING", "slot_port": 25610},
            {"type": "promote", "epoch": 2},
        ):
            await app._on_ws_promote(payload)
            ack = json.loads(ws._outbound.get_nowait())
            assert ack == {
                "type": "handoff_ack",
                "phase": "PROMOTING",
                "ok": False,
                "rev": None,
                "error": "opt_in_host_disabled",
            }
            assert app.should_claim_host() is False
            assert app._pending_promote_payload is None
            assert app._pending_slot_port is None
            assert await app.wait_for_wakeup(0.0) is None
        assert coord.locked_host is None
        # Defense-in-depth: even with stale pending promote payload, opt_in_host=False wins.
        app._pending_promote_payload = {"type": "promote"}
        assert app.should_claim_host() is False


class TestDifferentialReviewClientSyncAppFixes:
    """Focused regression tests for DRC-01, DRC-03, DRC-04, DRC-08, DRA-07(c), and DRA-10."""

    async def test_watch_and_sync_live_reverts_modified_protected_files(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """DRC-01: watch_and_sync filter passes restricted/readonly edits through to revert."""
        watch_dir = tmp_path / "world"
        (watch_dir / "libraries").mkdir(parents=True)
        props = watch_dir / "server.properties"
        jar = watch_dir / "libraries" / "core.jar"
        props.write_bytes(b"tampered-props")
        jar.write_bytes(b"tampered-jar")

        coord = FakeDeltaCoordinator(
            files={
                "server.properties": b"authoritative-props",
                "libraries/core.jar": b"authoritative-jar",
            }
        )
        engine = SyncEngine(coord, watch_dir, retry_base_delay_seconds=0.0)
        engine.update_policy(coord.world_config)
        stop_event = asyncio.Event()
        filtered_out: list[tuple[Change, str]] = []

        async def _fake_awatch(*_paths: Any, **kwargs: Any) -> AsyncIterator[set[Any]]:
            watch_filter = kwargs["watch_filter"]
            candidates = [
                (Change.modified, str(props)),
                (Change.modified, str(jar)),
                (Change.deleted, str(props)),
            ]
            kept = set()
            for chg, raw_p in candidates:
                if watch_filter(chg, raw_p):
                    kept.add((chg, raw_p))
                else:
                    filtered_out.append((chg, raw_p))
            yield kept
            await stop_event.wait()

        monkeypatch.setattr(sync_mod, "awatch", _fake_awatch)
        watcher = asyncio.create_task(engine.watch_and_sync("tok", stop_event))
        try:
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline and (
                props.read_bytes() != b"authoritative-props"
                or jar.read_bytes() != b"authoritative-jar"
            ):
                await asyncio.sleep(0.01)
            assert props.read_bytes() == b"authoritative-props"
            assert jar.read_bytes() == b"authoritative-jar"
            assert filtered_out == []
            assert coord.upload_calls == []
            assert coord.delete_calls == []
        finally:
            stop_event.set()
            await asyncio.wait_for(watcher, timeout=2.0)

    def test_cold_archive_chained_headers_sparse_preparse_and_recursion_error(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """DRC-03: Cap header depth <= 2, block GNU.sparse pre-parse, and map RecursionError."""
        watch_dir = tmp_path / "world"
        policy = SyncEngine(FakeDeltaCoordinator(), watch_dir).policy
        comp = zstandard.ZstdCompressor(level=3)

        def _extract(raw_tar: bytes, name: str) -> Any:
            arch = tmp_path / f"{name}.tar.zst"
            arch.write_bytes(comp.compress(raw_tar))
            target = tmp_path / f"out_{name}"
            return _extract_cold_archive_sync(
                arch,
                target,
                policy,
                max_file_bytes=1024 * 1024,
                max_entries=100,
                max_uncompressed_bytes=4 * 1024 * 1024,
                allow_world_cloudflared=False,
            )

        def _empty_hdr(hdr_type: bytes, name: str = "x") -> bytes:
            info = tarfile.TarInfo(name=name)
            info.type = hdr_type
            info.size = 0
            fmt = tarfile.PAX_FORMAT if hdr_type == tarfile.XHDTYPE else tarfile.GNU_FORMAT
            return info.tobuf(fmt)

        def _reg_entry(name: str, data: bytes) -> bytes:
            info = tarfile.TarInfo(name=name)
            info.type = tarfile.REGTYPE
            info.size = len(data)
            pad = (-len(data)) % tarfile.BLOCKSIZE
            return info.tobuf(tarfile.USTAR_FORMAT) + data + (b"\x00" * pad)

        eof_blocks = b"\x00" * (tarfile.BLOCKSIZE * 2)

        # 1. 260 chained zero-size XHDTYPE headers -> IntegrityError (never RecursionError).
        chained_pax = (_empty_hdr(tarfile.XHDTYPE) * 260) + _reg_entry("a.dat", b"ok") + eof_blocks
        with pytest.raises(IntegrityError, match="depth exceeds limit"):
            _extract(chained_pax, "chained_pax")

        # 2. 260 chained GNUTYPE_LONGNAME headers -> IntegrityError.
        chained_gnu = (
            (_empty_hdr(tarfile.GNUTYPE_LONGNAME, "././@LongLink") * 260)
            + _reg_entry("a.dat", b"ok")
            + eof_blocks
        )
        with pytest.raises(IntegrityError, match="depth exceeds limit"):
            _extract(chained_gnu, "chained_gnu")

        # 3. 3 alternating extended/long headers -> IntegrityError.
        alt3 = (
            _empty_hdr(tarfile.XHDTYPE)
            + _empty_hdr(tarfile.GNUTYPE_LONGNAME, "././@LongLink")
            + _empty_hdr(tarfile.XHDTYPE)
            + _reg_entry("a.dat", b"ok")
            + eof_blocks
        )
        with pytest.raises(IntegrityError, match="depth exceeds limit"):
            _extract(alt3, "alt3")

        # 4. Depth == 2 (XHDTYPE + GNUTYPE_LONGNAME + REGTYPE) succeeds cleanly.
        long_name_bytes = b"sub/valid_name.dat\x00"
        gnu_hdr = tarfile.TarInfo(name="././@LongLink")
        gnu_hdr.type = tarfile.GNUTYPE_LONGNAME
        gnu_hdr.size = len(long_name_bytes)
        gnu_block = (
            gnu_hdr.tobuf(tarfile.GNU_FORMAT)
            + long_name_bytes
            + b"\x00" * ((-len(long_name_bytes)) % tarfile.BLOCKSIZE)
        )
        pax_rec = b"18 comment=hello!\n"
        pax_hdr = tarfile.TarInfo(name="PaxHeaders/x")
        pax_hdr.type = tarfile.XHDTYPE
        pax_hdr.size = len(pax_rec)
        pax_block = (
            pax_hdr.tobuf(tarfile.PAX_FORMAT)
            + pax_rec
            + b"\x00" * ((-len(pax_rec)) % tarfile.BLOCKSIZE)
        )
        valid_depth2 = pax_block + gnu_block + _reg_entry("ignored.dat", b"hi") + eof_blocks
        _extract(valid_depth2, "depth2")
        assert (tmp_path / "out_depth2" / "sub" / "valid_name.dat").read_bytes() == b"hi"

        # 5. Filename value containing "GNU.sparse" is NOT falsely flagged as a sparse key.
        ok_sparse_val = _build_member_pax_tar({"path": "world/GNU.sparse.dat"})
        _extract(ok_sparse_val, "val_ok")
        assert (tmp_path / "out_val_ok" / "world" / "GNU.sparse.dat").is_file()

        # 6. GNU.sparse 1.0 rejected BEFORE stdlib _proc_gnusparse_10 runs.
        def _boom(*_a: Any, **_kw: Any) -> None:
            raise AssertionError("stdlib _proc_gnusparse_10 must never execute")

        monkeypatch.setattr(tarfile.TarInfo, "_proc_gnusparse_10", _boom)
        sparse_tar = _build_gnu_sparse_1_0_pax_tar("level.dat", 1024 * 1024)
        with pytest.raises(IntegrityError, match="GNU sparse"):
            _extract(sparse_tar, "sparse_preparse")

        # 7. Defense-in-depth: unexpected RecursionError maps to IntegrityError.
        def _raise_rec(*_a: Any, **_kw: Any) -> Any:
            raise RecursionError("synthetic depth")

        monkeypatch.setattr(sync_mod._StrictColdTarInfo, "_proc_member", _raise_rec)
        with pytest.raises(IntegrityError, match="Malformed cold-clone"):
            _extract(_reg_entry("b.dat", b"x") + eof_blocks, "rec_err")

    def test_verify_single_zstd_frame_uses_64b_slices_and_catches_trailing_bytes(self) -> None:
        """DRC-04: Pass-2 zstd verifier feeds <=64 B slices and rejects trailing bytes in chunk."""
        comp = zstandard.ZstdCompressor(level=3).compress(b"\x00" * (4 * 1024 * 1024))
        max_in_slice = 0
        max_out_piece = 0
        real_decompressor = zstandard.ZstdDecompressor

        class _CountingDobj:
            def __init__(self, inner: Any) -> None:
                self._inner = inner

            def decompress(self, data: Any) -> bytes:
                nonlocal max_in_slice, max_out_piece
                max_in_slice = max(max_in_slice, len(data))
                out = self._inner.decompress(data)
                max_out_piece = max(max_out_piece, len(out))
                return out  # type: ignore[no-any-return]

            def flush(self) -> bytes:
                return self._inner.flush()  # type: ignore[no-any-return]

            def __getattr__(self, name: str) -> Any:
                return getattr(self._inner, name)

        class _CountingZstd:
            def ZstdDecompressor(self, **kwargs: Any) -> Any:  # noqa: N802
                inner_ctx = real_decompressor(**kwargs)

                class _Ctx:
                    def decompressobj(self, **dkw: Any) -> _CountingDobj:
                        return _CountingDobj(inner_ctx.decompressobj(**dkw))

                return _Ctx()

        sync_mod._verify_single_zstd_frame_sync(
            io.BytesIO(comp),
            _CountingZstd(),
            effective_stream_limit=4 * 1024 * 1024,
        )
        assert 0 < max_in_slice <= 64
        assert max_out_piece < 4 * 1024 * 1024

        # Exceeding limit mid-chunk raises PayloadTooLargeError.
        with pytest.raises(PayloadTooLargeError):
            sync_mod._verify_single_zstd_frame_sync(
                io.BytesIO(comp),
                zstandard,
                effective_stream_limit=1024 * 1024,
            )

        # Trailing byte inside same 64 KiB read chunk (including >64 B past frame EOF) fails closed.
        for extra in (b"\x01", b"\x00" * 128):
            with pytest.raises(IntegrityError, match="trailing bytes"):
                sync_mod._verify_single_zstd_frame_sync(
                    io.BytesIO(comp + extra),
                    zstandard,
                    effective_stream_limit=8 * 1024 * 1024,
                )

    async def test_app_handle_sse_event_ignores_control_char_ids(self, tmp_path: Path) -> None:
        """DRC-08: ClientApp.handle_sse_event never stores control-char event IDs."""
        settings = ClientSettings.load(
            base_dir=tmp_path,
            server_url="https://coord.example.com",
            host_id="sse-guard",
        )
        app = ClientApp(
            settings,
            coordinator=FakeDeltaCoordinator(),
            ui=_make_ui(),
            cleanup_orphans_on_start=False,
        )
        await app.handle_sse_event(SseEvent(id=" 42 ", event="snapshot_committed", data="{}"))
        assert app._last_sse_event_id == "42"

        for bad_id in ("43\x07", "44\x1b[31m", "45\x7f", "\x0046", "47\n"):
            await app.handle_sse_event(
                SseEvent(id=bad_id, event="snapshot_committed", data="{}")
            )
            assert app._last_sse_event_id == "42"

    async def test_claim_and_dead_host_promote_propagate_slot_port_and_name(
        self,
        tmp_path: Path,
    ) -> None:
        """DRA-07(c): Propagate slot_port/slot_name from claim response and dead-host promote."""

        class _SlotAwareTunnel(FakeTunnelManager):
            async def start_host_mode(
                self,
                *,
                host_id: str | None = None,
                epoch: int | None = None,
                slot_port: int | None = None,
                slot_name: str | None = None,
                local_game_port: int | None = None,
            ) -> bool:
                self.start_host_kwargs.append(
                    {
                        "host_id": host_id,
                        "epoch": epoch,
                        "slot_port": slot_port,
                        "slot_name": slot_name,
                        "local_game_port": local_game_port,
                    }
                )
                self._host_running = True
                return True

        class _SlotClaimCoordinator(FakeDeltaCoordinator):
            def __init__(self) -> None:
                super().__init__()
                self.next_slot_port: int | None = None
                self.next_slot_name: str | None = None

            async def claim_session(self, host_id: str) -> SessionClaimResponse:
                base = await super().claim_session(host_id)
                return base.model_copy(
                    update={
                        "slot_port": self.next_slot_port,
                        "slot_name": self.next_slot_name,
                    }
                )

        # 1. Direct non-handoff claim returns slot_port & slot_name.
        settings = ClientSettings.load(
            base_dir=tmp_path / "c1",
            server_url="https://coord.example.com",
            host_id="peer-slot-1",
            ws_enabled=False,
        )
        coord = _SlotClaimCoordinator()
        coord.next_slot_port = 25614
        coord.next_slot_name = "host-peer-slot-1-e1"
        gs = FakeGameServer(settings.watch_dir)
        tm = _SlotAwareTunnel()
        app = ClientApp(
            settings,
            coordinator=coord,
            game_server=gs,  # type: ignore[arg-type]
            tunnel_manager=tm,  # type: ignore[arg-type]
            ui=_make_ui(),
            cleanup_orphans_on_start=False,
        )
        try:
            assert await app.claim_host_session() is True
            assert await app.start_hosting_services() is True
            assert tm.start_host_kwargs[-1]["slot_port"] == 25614
            assert tm.start_host_kwargs[-1]["slot_name"] == "host-peer-slot-1-e1"
            assert app._pending_slot_port is None
            assert app._pending_slot_name is None
        finally:
            await app.stop_hosting_services(offline_mode=True, skip_session_release=True)

        # 2. Dead-host WS promote preserves slot_port/slot_name when claim omits them.
        coord.locked_host = None
        coord.next_slot_port = None
        coord.next_slot_name = None
        await app._on_ws_promote(
            {"type": "promote", "epoch": 7, "slot_port": 25619, "slot_name": "slot-19"}
        )
        try:
            assert await app.claim_host_session() is True
            assert await app.start_hosting_services() is True
            assert tm.start_host_kwargs[-1]["slot_port"] == 25619
            assert tm.start_host_kwargs[-1]["slot_name"] == "slot-19"
        finally:
            await app.stop_hosting_services(offline_mode=True, skip_session_release=True)

        # 3. Authoritative claim slot_port overrides stale promote slot_port and clears old name.
        coord.locked_host = None
        coord.next_slot_port = 25620
        coord.next_slot_name = None
        await app._on_ws_promote(
            {"type": "promote", "epoch": 8, "slot_port": 25619, "slot_name": "slot-19"}
        )
        try:
            assert await app.claim_host_session() is True
            assert await app.start_hosting_services() is True
            assert tm.start_host_kwargs[-1]["slot_port"] == 25620
            assert tm.start_host_kwargs[-1]["slot_name"] is None
        finally:
            await app.stop_hosting_services(offline_mode=True, skip_session_release=True)

    async def test_app_ws_console_command_guards_rcon_with_is_running(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """DRA-10: Never connect/send plaintext RCON password when game_server is stopped."""
        rcon_created = 0

        class _FakeRconClient:
            def __init__(self, _cfg: Any) -> None:
                nonlocal rcon_created
                rcon_created += 1

            async def __aenter__(self) -> _FakeRconClient:
                return self

            async def __aexit__(self, *_a: Any) -> None:
                return None

            async def command(self, cmd: str) -> str:
                return f"rcon:{cmd}"

        monkeypatch.setattr(app_mod, "AsyncRconClient", _FakeRconClient)
        settings = ClientSettings.load(
            base_dir=tmp_path,
            server_url="https://coord.example.com",
            host_id="host-rcon-guard",
            allow_remote_console=True,
            rcon_enabled=True,
            rcon_password="plaintext-secret-password",
        )
        gs = FakeGameServer(settings.watch_dir)
        gs._running = False
        app = ClientApp(
            settings,
            coordinator=FakeDeltaCoordinator(),
            game_server=gs,  # type: ignore[arg-type]
            ui=_make_ui(),
            cleanup_orphans_on_start=False,
        )
        app._hosting_started = True

        with pytest.raises(RuntimeError, match="game_server_not_running"):
            await app._on_ws_console_command("list")
        assert rcon_created == 0

        gs._running = True
        assert await app._on_ws_console_command("list") == "rcon:list"
        assert rcon_created == 1

    async def test_client_app_resolves_local_game_port_precedence_and_passes_to_tunnel(
        self,
        tmp_path: Path,
    ) -> None:
        """BUG-V3-06: local_game_port uses explicit setting -> server.properties -> 25565."""
        # 1. Fallback to 25565 when neither setting nor server.properties specifies server-port.
        s1 = ClientSettings.load(
            base_dir=tmp_path / "p1",
            server_url="https://coord.example.com",
            host_id="host-port-default",
            ws_enabled=False,
        )
        app1 = ClientApp(
            s1,
            coordinator=FakeDeltaCoordinator(),
            ui=_make_ui(),
            cleanup_orphans_on_start=False,
        )
        _, tm1 = app1._ensure_managers()
        assert tm1._local_game_port == 25565

        # 2. Reads server-port from <watch_dir>/server.properties when setting is unset.
        s2 = ClientSettings.load(
            base_dir=tmp_path / "p2",
            server_url="https://coord.example.com",
            host_id="host-port-props",
            ws_enabled=False,
        )
        s2.watch_dir.mkdir(parents=True, exist_ok=True)
        (s2.watch_dir / "server.properties").write_text(
            "# comment\nlevel-name=world\nserver-port=25567\n",
            encoding="utf-8",
        )
        app2 = ClientApp(
            s2,
            coordinator=FakeDeltaCoordinator(),
            ui=_make_ui(),
            cleanup_orphans_on_start=False,
        )
        _, tm2 = app2._ensure_managers()
        assert tm2._local_game_port == 25567

        # 3. Explicit PEERHOST_LOCAL_GAME_PORT overrides server.properties for start_host_mode.
        s3 = ClientSettings.load(
            base_dir=tmp_path / "p3",
            server_url="https://coord.example.com",
            host_id="host-port-explicit",
            local_game_port=25568,
            ws_enabled=False,
        )
        s3.watch_dir.mkdir(parents=True, exist_ok=True)
        (s3.watch_dir / "server.properties").write_text("server-port=25567\n", encoding="utf-8")
        fake_tm3 = FakeTunnelManager()
        app3 = ClientApp(
            s3,
            coordinator=FakeDeltaCoordinator(),
            game_server=FakeGameServer(s3.watch_dir),  # type: ignore[arg-type]
            tunnel_manager=fake_tm3,  # type: ignore[arg-type]
            ui=_make_ui(),
            cleanup_orphans_on_start=False,
        )
        try:
            assert await app3.claim_host_session() is True
            assert await app3.start_hosting_services() is True
            assert fake_tm3.start_host_kwargs[-1]["local_game_port"] == 25568
        finally:
            await app3.stop_hosting_services(offline_mode=True, skip_session_release=True)

        # 4. Out-of-range / invalid server-port falls back safely to 25565.
        s4 = ClientSettings.load(
            base_dir=tmp_path / "p4",
            server_url="https://coord.example.com",
            host_id="host-port-badprops",
            ws_enabled=False,
        )
        s4.watch_dir.mkdir(parents=True, exist_ok=True)
        (s4.watch_dir / "server.properties").write_text("server-port=80\n", encoding="utf-8")
        app4 = ClientApp(
            s4,
            coordinator=FakeDeltaCoordinator(),
            ui=_make_ui(),
            cleanup_orphans_on_start=False,
        )
        _, tm4 = app4._ensure_managers()
        assert tm4._local_game_port == 25565

    async def test_v3_delta_sync_does_not_start_concurrent_v2_watch_and_sync(
        self,
        tmp_path: Path,
    ) -> None:
        """BUG-V3-16: Prevent concurrent v2 uploads in v3 mode; enable v2 watcher in v2/fallback."""
        # 1a. V3 delta-sync mode with revert_only-capable SyncEngine:
        #     starts watcher ONLY in dynamic revert_only mode (never concurrent v2 uploads).
        s_v3 = ClientSettings.load(
            base_dir=tmp_path / "v3",
            server_url="https://coord.example.com",
            host_id="host-v3-delta",
            delta_sync_enabled=True,
            snapshot_interval_seconds=60,
            ws_enabled=False,
        )
        app_v3 = ClientApp(
            s_v3,
            coordinator=FakeDeltaCoordinator(),
            game_server=FakeGameServer(s_v3.watch_dir),  # type: ignore[arg-type]
            tunnel_manager=FakeTunnelManager(),  # type: ignore[arg-type]
            ui=_make_ui(),
            cleanup_orphans_on_start=False,
        )
        v3_revert_preds: list[Any] = []

        async def _track_v3_revert_watch(
            _token: str,
            stop_ev: asyncio.Event,
            *,
            on_session_lost: Any = None,
            on_epoch_stale: Any = None,
            revert_only: Any = False,
        ) -> None:
            del on_session_lost, on_epoch_stale
            v3_revert_preds.append(revert_only)
            await stop_ev.wait()

        app_v3._sync_engine.watch_and_sync = _track_v3_revert_watch  # type: ignore[method-assign]
        try:
            assert await app_v3.claim_host_session() is True
            assert await app_v3.start_hosting_services() is True
            await asyncio.sleep(0)
            assert app_v3._snapshot_task is not None
            assert app_v3._watch_task is not None
            assert len(v3_revert_preds) == 1
            assert callable(v3_revert_preds[0])
            assert v3_revert_preds[0]() is True  # v2 uploads suppressed while v3 snapshots active
        finally:
            await app_v3.stop_hosting_services(offline_mode=True, skip_session_release=True)

        # 1b. V3 delta-sync mode with legacy watch_and_sync (no revert_only kwarg):
        #     must NOT start concurrent v2 watcher at all.
        s_v3_legacy = ClientSettings.load(
            base_dir=tmp_path / "v3_legacy",
            server_url="https://coord.example.com",
            host_id="host-v3-legacy-watch",
            delta_sync_enabled=True,
            snapshot_interval_seconds=60,
            ws_enabled=False,
        )
        app_v3_legacy = ClientApp(
            s_v3_legacy,
            coordinator=FakeDeltaCoordinator(),
            game_server=FakeGameServer(s_v3_legacy.watch_dir),  # type: ignore[arg-type]
            tunnel_manager=FakeTunnelManager(),  # type: ignore[arg-type]
            ui=_make_ui(),
            cleanup_orphans_on_start=False,
        )
        legacy_v3_watch_calls = 0

        async def _track_legacy_v3_watch(
            _token: str,
            stop_ev: asyncio.Event,
            *,
            on_session_lost: Any = None,
            on_epoch_stale: Any = None,
        ) -> None:
            del on_session_lost, on_epoch_stale
            nonlocal legacy_v3_watch_calls
            legacy_v3_watch_calls += 1
            await stop_ev.wait()

        app_v3_legacy._sync_engine.watch_and_sync = _track_legacy_v3_watch  # type: ignore[method-assign]
        try:
            assert await app_v3_legacy.claim_host_session() is True
            assert await app_v3_legacy.start_hosting_services() is True
            await asyncio.sleep(0)
            assert app_v3_legacy._snapshot_task is not None
            assert app_v3_legacy._watch_task is None
            assert legacy_v3_watch_calls == 0
        finally:
            await app_v3_legacy.stop_hosting_services(offline_mode=True, skip_session_release=True)

        # 2. V2 mode (delta_sync_enabled=False): watch_and_sync starts with revert_only=False.
        s_v2 = ClientSettings.load(
            base_dir=tmp_path / "v2",
            server_url="https://coord.example.com",
            host_id="host-v2-fallback",
            delta_sync_enabled=False,
            ws_enabled=False,
        )
        app_v2 = ClientApp(
            s_v2,
            coordinator=FakeDeltaCoordinator(),
            game_server=FakeGameServer(s_v2.watch_dir),  # type: ignore[arg-type]
            tunnel_manager=FakeTunnelManager(),  # type: ignore[arg-type]
            ui=_make_ui(),
            cleanup_orphans_on_start=False,
        )
        v2_revert_preds: list[Any] = []

        async def _track_v2_watch(
            _token: str,
            stop_ev: asyncio.Event,
            *,
            on_session_lost: Any = None,
            on_epoch_stale: Any = None,
            revert_only: Any = False,
        ) -> None:
            del on_session_lost, on_epoch_stale
            v2_revert_preds.append(revert_only)
            await stop_ev.wait()

        app_v2._sync_engine.watch_and_sync = _track_v2_watch  # type: ignore[method-assign]
        try:
            assert await app_v2.claim_host_session() is True
            assert await app_v2.start_hosting_services() is True
            await asyncio.sleep(0)
            assert app_v2._snapshot_task is None
            assert app_v2._watch_task is not None
            assert len(v2_revert_preds) == 1
            pred = v2_revert_preds[0]
            assert (pred() if callable(pred) else pred) is False
        finally:
            await app_v2.stop_hosting_services(offline_mode=True, skip_session_release=True)

        # 3. Runtime degradation: Coordinator returning 404 in snapshot loop starts/activates v2.
        s_deg = ClientSettings.load(
            base_dir=tmp_path / "deg",
            server_url="https://coord.example.com",
            host_id="host-v3-degrade",
            delta_sync_enabled=True,
            snapshot_interval_seconds=1,
            ws_enabled=False,
        )
        app_deg = ClientApp(
            s_deg,
            coordinator=FakeDeltaCoordinator(),
            game_server=FakeGameServer(s_deg.watch_dir),  # type: ignore[arg-type]
            tunnel_manager=FakeTunnelManager(),  # type: ignore[arg-type]
            ui=_make_ui(),
            cleanup_orphans_on_start=False,
        )
        deg_watch_calls = 0

        async def _track_deg_watch(
            _token: str,
            stop_ev: asyncio.Event,
            *,
            on_session_lost: Any = None,
            on_epoch_stale: Any = None,
        ) -> None:
            del on_session_lost, on_epoch_stale
            nonlocal deg_watch_calls
            deg_watch_calls += 1
            await stop_ev.wait()

        async def _fail_404_snapshot(*_a: Any, **_kw: Any) -> Any:
            raise CoordinatorError("Not found", status_code=404)

        app_deg._sync_engine.watch_and_sync = _track_deg_watch  # type: ignore[method-assign]
        app_deg._take_snapshot_locked = _fail_404_snapshot  # type: ignore[method-assign]
        try:
            assert await app_deg.claim_host_session() is True
            app_deg._hosting_started = True
            app_deg._snapshot_stop_event = asyncio.Event()
            await app_deg._run_snapshot_loop(app_deg._active_token or "tok", 0.01)
            await asyncio.sleep(0)
            assert app_deg._snapshots_unsupported is True
            assert app_deg._watch_task is not None
            assert deg_watch_calls == 1
        finally:
            await app_deg.stop_hosting_services(offline_mode=True, skip_session_release=True)

    def test_cold_archive_verify_accepts_canonical_4k_padded_mca_from_unpadded_snapshot(
        self,
        tmp_path: Path,
    ) -> None:
        """BUG-V3-15 (#65): Accept canonical 4 KiB-padded .mca for unpadded snapshot tails."""
        from peerhost.client import sync as sync_mod
        from peerhost.shared.anvil import (
            COMPRESSION_ZLIB,
            SECTOR_BYTES,
            SLOT_COUNT,
            ChunkSlot,
            assemble_mca,
        )
        from peerhost.shared.protocol import SnapshotChunkSpec, SnapshotFileSpec

        payload = b"x" * 700
        payload_hash = blake3_bytes(payload)
        slots: list[ChunkSlot | None] = [None] * SLOT_COUNT
        slots[0] = ChunkSlot(
            slot_idx=0,
            compression_type=COMPRESSION_ZLIB,
            timestamp=1700000000,
            payload_size=len(payload),
            blob_hash=payload_hash,
        )
        canonical_mca = assemble_mca(slots, lambda _h: payload)
        assert len(canonical_mca) == 3 * SECTOR_BYTES  # 12288 B

        # Simulate real Paper unpadded final sector size (8192 + 5 + 700 = 8897 B < 12288 B).
        unpadded_size = 2 * SECTOR_BYTES + 5 + len(payload)
        assert unpadded_size < len(canonical_mca)

        staged = tmp_path / "r.0.0.mca.tmp"
        staged.write_bytes(canonical_mca)
        spec = SnapshotFileSpec(
            path="world/region/r.0.0.mca",
            mode="anvil_mca",
            size_bytes=unpadded_size,
            blake3_hex=blake3_bytes(canonical_mca[:unpadded_size]),
            chunks=[
                SnapshotChunkSpec(
                    slot_idx=0,
                    compression_type=COMPRESSION_ZLIB,
                    timestamp_sec=1700000000,
                    payload_size=len(payload),
                    blob_hash=payload_hash,
                )
            ],
        )

        # Must pass verification when written == 12288 <= ceil_4k(8897) == 12288.
        sync_mod._verify_cold_entry_against_spec(
            "world/region/r.0.0.mca",
            staged,
            len(canonical_mca),
            blake3_bytes(canonical_mca),
            spec,
            max_file_bytes=64 * 1024 * 1024,
        )

        # Must still reject an oversized .mca (> ceil_4k(unpadded_size)).
        oversized = canonical_mca + (b"\x00" * SECTOR_BYTES)
        staged.write_bytes(oversized)
        with pytest.raises(IntegrityError):
            sync_mod._verify_cold_entry_against_spec(
                "world/region/r.0.0.mca",
                staged,
                len(oversized),
                blake3_bytes(oversized),
                spec,
                max_file_bytes=64 * 1024 * 1024,
            )

    async def test_start_hosting_services_serializes_concurrent_calls(
        self,
        tmp_path: Path,
    ) -> None:
        """OBS-V3-01: Concurrent start_hosting_services calls invoke game/tunnel start once."""
        settings = ClientSettings.load(
            base_dir=tmp_path / "race",
            server_url="https://coord.example.com",
            host_id="host-race",
            delta_sync_enabled=True,
            snapshot_interval_seconds=60,
            ws_enabled=False,
        )
        gs = FakeGameServer(settings.watch_dir)
        tm = FakeTunnelManager()

        orig_gs_start = gs.start
        orig_tm_start = tm.start_host_mode

        async def _slow_gs_start(cfg: Any) -> None:
            await asyncio.sleep(0.05)
            await orig_gs_start(cfg)

        async def _slow_tm_start(**kwargs: Any) -> bool:
            await asyncio.sleep(0.05)
            return await orig_tm_start(**kwargs)

        gs.start = _slow_gs_start  # type: ignore[method-assign]
        tm.start_host_mode = _slow_tm_start  # type: ignore[method-assign]

        app = ClientApp(
            settings,
            coordinator=FakeDeltaCoordinator(),
            game_server=gs,  # type: ignore[arg-type]
            tunnel_manager=tm,  # type: ignore[arg-type]
            ui=_make_ui(),
            cleanup_orphans_on_start=False,
        )
        try:
            assert await app.claim_host_session() is True
            r1, r2 = await asyncio.gather(
                app.start_hosting_services(),
                app.start_hosting_services(),
            )
            assert (r1, r2) == (True, True)
            assert gs.start_count == 1
            assert len(tm.start_host_kwargs) == 1
        finally:
            await app.stop_hosting_services(offline_mode=True, skip_session_release=True)




