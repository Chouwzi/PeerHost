"""Unit tests for Task 5: Client Sync, Snapshot, App & ws_control scaling overhaul.

Covers:
- ClientSettings additive scaling fields (preserving all existing v3 defaults)
- Frozen DeltaCoordinatorPort + additive ScalingCoordinatorPort
- HttpxCoordinatorAdapter: commit_snapshot zstd (>256 KiB) + 415 fallback,
  get_snapshot_delta, get_snapshot_manifest_zstd (CONTENTSIZE_UNKNOWN bounded streaming),
  presign_blob_ranges, download_presigned_range (unauthenticated, trust_env=False,
  follow_redirects=False, SSRF IP/DNS rejection, HTTP 200 rejection, BLAKE3 verification)
- SnapshotManager: fixed_64k for non-.mca >= 64 KiB, malformed .mca staying fixed_4k,
  canonical_nbt_compression (codec=1 + corrupt fallback to codec=0), seed_from_snapshot
  preserving .mca header_blake3 cache
- SyncEngine: O(1) unchanged skip (0 full .mca reads across revs), bounded RAM wave
  batching (<= sync_ram_budget_bytes), delta manifest + 404 fallback + manifest.zst fallback,
  presigned pack range offload + fallback_hashes, pre-download >cap cold-clone fallback vs
  extraction security fail-closed, codec=1 cross-encoder failover (0 re-uploads + 0 60s
  re-sync thrash + cold-clone codec=1 verification), dynamic revert_only in watch_and_sync,
  sync_static_files_from_server excluding credentials/logs/.mca while pulling server.jar/ops.json
- ws_control + app + state_machine: cached local_world_mb (60s TTL, zero per-tick walk),
  v3 hosting skipping v2 scan_and_upload while reverting tampered server.properties + dynamic
  fallback when _snapshots_unsupported flips, sync_world syncing static files alongside snapshots,
  sync_lease=False retaining cache, skipping 60s sync, suppressing 2s HTTP poll when WS+SSE
  healthy, and defaulting sync_lease=True when omitted by older servers.
"""

from __future__ import annotations

import asyncio
import gzip
import hashlib
import io
import json
import os
import socket
import tarfile
import threading
import zlib
from collections.abc import AsyncIterator, Callable, Iterable, Sequence
from datetime import UTC, datetime
from pathlib import Path
from types import TracebackType
from typing import Any

import httpx
import pytest
import zstandard
from rich.console import Console
from watchfiles import Change

from peerhost.client import api_client as api_mod
from peerhost.client import sync as sync_mod
from peerhost.client import ws_control as ws_mod
from peerhost.client.api_client import (
    DEFAULT_MAX_MANIFEST_ZSTD_WIRE_BYTES,
    ConflictError,
    CoordinatorPort,
    DeltaCoordinatorPort,
    DownloadSink,
    ForbiddenError,
    HttpxCoordinatorAdapter,
    IntegrityError,
    NotFoundError,
    PayloadTooLargeError,
    SseEvent,
)
from peerhost.client.app import ClientApp
from peerhost.client.config import ClientSettings
from peerhost.client.snapshot import SnapshotManager
from peerhost.client.state_machine import ClientState, StateMachine
from peerhost.client.sync import SyncEngine, SyncReport
from peerhost.client.ui import ClientUI
from peerhost.client.ws_control import WsControlClient, collect_local_metrics
from peerhost.shared.anvil import (
    BLOB_CODEC_CANONICAL_NBT,
    BLOB_CODEC_RAW,
    COMPRESSION_ZLIB,
    FIXED_64K_BLOCK_BYTES,
    ChunkSlot,
    assemble_mca,
    slots_from_sparse,
    split_fixed_blocks,
    split_mca_chunks,
)
from peerhost.shared.files import EMPTY_BLAKE3, blake3_bytes, sha256_bytes
from peerhost.shared.nbt_codec import decode_anvil_chunk_nbt, encode_anvil_chunk_zlib
from peerhost.shared.phb1 import decompress_zstd_strict
from peerhost.shared.protocol import (
    API_KEY_HEADER,
    BLOB_FLAG_RAW,
    BLOB_FLAG_ZSTD,
    BlobBatchUploadResponse,
    BlobPresignResponse,
    BlobsMissingResponse,
    FileUploadResponse,
    ManifestFileEntry,
    PresignedPackEntry,
    PresignedPackRange,
    SessionClaimResponse,
    SessionHeartbeatResponse,
    SessionStatusResponse,
    SessionTimestamps,
    SnapshotChunkSpec,
    SnapshotCommitRequest,
    SnapshotDeltaResponse,
    SnapshotDetailResponse,
    SnapshotFileSpec,
    SnapshotSummary,
    WorldManifestResponse,
    WorldSyncConfigResponse,
)


def _make_ui() -> ClientUI:
    return ClientUI(console=Console(file=io.StringIO(), force_terminal=False, no_color=True))


def _make_world_config(**overrides: Any) -> WorldSyncConfigResponse:
    defaults: dict[str, Any] = {
        "restricted": ["server.properties", "server.jar", "ops.json", ".env", "*.key"],
        "readonly": ["libraries/*", "logs/*"],
        "ignored": ["logs/*", "*.log", "session.lock", "*.dat_old"],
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
    rev: int = 1,
    *,
    epoch: int = 1,
    file_count: int = 1,
    total_bytes: int = 0,
    etag: str | None = None,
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
        etag=etag or f'"{rev}-scalingtest00001"',
    )


def _build_zstd_tar(
    entries: Sequence[tuple[str, bytes | None, bytes]],
    *,
    streaming_unknown_size: bool = False,
) -> bytes:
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
    cctx = zstandard.ZstdCompressor(level=3)
    if streaming_unknown_size:
        co = cctx.compressobj()
        return bytes(co.compress(tar_buf.getvalue()) + co.flush())
    return bytes(cctx.compress(tar_buf.getvalue()))


class FakeScalingCoordinator:
    """In-memory ScalingCoordinatorPort double for testing all Task 5 client flows."""

    def __init__(self, files: dict[str, bytes] | None = None) -> None:
        self.files: dict[str, bytes] = dict(files or {})
        self.world_config = _make_world_config()
        self.claim_epoch = 1
        self.locked_host: str | None = None
        self.active_token: str | None = None
        self.session_status_calls = 0
        self.upload_calls: list[tuple[str, bytes]] = []
        self.download_calls: list[str] = []
        self.manifest_calls = 0
        self.blobs: dict[str, bytes] = {}
        self.uploaded_blob_items: list[tuple[str, bytes, bool]] = []
        self.fetch_requests: list[tuple[list[str], list[str]]] = []
        self.commits: list[SnapshotCommitRequest] = []
        self.snapshots: dict[int, SnapshotDetailResponse] = {}
        self.deltas: dict[tuple[int, int | None], SnapshotDeltaResponse | Exception] = {}
        self.get_snapshot_calls: list[tuple[int | None, str | None]] = []
        self.get_snapshot_error: Exception | None = None
        self.get_delta_calls: list[tuple[int, int | None, str | None]] = []
        self.get_zstd_calls: list[tuple[int | None, str | None]] = []
        self.presign_calls: list[list[str]] = []
        self.presign_response_fn: Callable[[Sequence[str]], BlobPresignResponse] | None = None
        self.presign_error: Exception | None = None
        self.presigned_downloads: list[tuple[str, int, int, str | None, int, int | None]] = []
        self.presigned_payloads: dict[tuple[str, int, int], bytes] = {}
        self.presigned_download_errors: dict[tuple[str, int, int], Exception] = {}
        self.cold_archive_bytes: bytes | None = None
        self.cold_archive_error: Exception | None = None
        self.cold_archive_calls = 0
        self.sse_events: list[SseEvent] = []
        self.sse_keep_open: asyncio.Event | None = None

    async def open(self) -> None:
        return None

    async def close(self) -> None:
        return None

    async def __aenter__(self) -> FakeScalingCoordinator:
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
        self.active_token = f"tok-{host_id}-e{self.claim_epoch}"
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
        del token, expected_epoch
        return SessionHeartbeatResponse(
            timestamps=SessionTimestamps(),
            host_id=self.locked_host or "host-a",
            host_epoch=self.claim_epoch,
            heartbeat_interval=5,
            lock_timeout=15,
        )

    async def get_session_status(self) -> SessionStatusResponse:
        self.session_status_calls += 1
        return SessionStatusResponse(
            is_locked=self.locked_host is not None,
            host_id=self.locked_host,
        )

    async def release_session(self, token: str) -> None:
        del token
        self.locked_host = None
        self.active_token = None

    async def get_world_config(self) -> WorldSyncConfigResponse:
        return self.world_config

    async def get_world_manifest(self) -> WorldManifestResponse:
        self.manifest_calls += 1
        entries = [
            ManifestFileEntry(path=p, hash=sha256_bytes(data), size=len(data))
            for p, data in sorted(self.files.items())
        ]
        return WorldManifestResponse(
            files=entries,
            total_files=len(entries),
            total_size=sum(len(d) for d in self.files.values()),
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
        if relative_path not in self.files:
            raise NotFoundError(f"missing {relative_path}", status_code=404)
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
        *,
        expected_epoch: int | None = None,
    ) -> FileUploadResponse:
        del file_hash, token, expected_epoch
        data = file_path.read_bytes()
        self.files[relative_path] = data
        self.upload_calls.append((relative_path, data))
        return FileUploadResponse(message="ok")

    async def delete_world_file(
        self,
        relative_path: str,
        token: str,
        *,
        expected_epoch: int | None = None,
    ) -> None:
        del token, expected_epoch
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
        for digest, raw, use_zstd in items:
            self.uploaded_blob_items.append((digest, raw, use_zstd))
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
        self.commits.append(request)
        next_rev = max(self.snapshots.keys(), default=0) + 1
        prev_files = (
            {f.path: f for f in self.snapshots[request.base_rev].files}
            if request.base_rev in self.snapshots
            else {}
        )
        for d in request.deleted:
            prev_files.pop(d, None)
        for spec in request.files:
            prev_files[spec.path] = spec
        all_files = list(prev_files.values())
        summary = _make_summary(
            rev=next_rev,
            epoch=request.expected_epoch,
            file_count=len(all_files),
            total_bytes=sum(f.size_bytes for f in all_files),
        )
        self.snapshots[next_rev] = SnapshotDetailResponse(summary=summary, files=all_files)
        return summary

    async def get_snapshot(
        self,
        rev: int | None = None,
        *,
        if_none_match: str | None = None,
        token: str | None = None,
    ) -> tuple[SnapshotDetailResponse | None, str | None]:
        del token
        self.get_snapshot_calls.append((rev, if_none_match))
        if self.get_snapshot_error is not None:
            raise self.get_snapshot_error
        target_rev = max(self.snapshots.keys()) if rev is None else rev
        if target_rev not in self.snapshots:
            raise NotFoundError("no snapshot", status_code=404)
        detail = self.snapshots[target_rev]
        if if_none_match and if_none_match == detail.summary.etag:
            return None, detail.summary.etag
        return detail, detail.summary.etag

    async def download_cold_archive(
        self,
        dest: DownloadSink,
        *,
        rev: int | None = None,
        token: str | None = None,
        max_bytes: int | None = None,
    ) -> int:
        del rev, token
        self.cold_archive_calls += 1
        if self.cold_archive_error is not None:
            raise self.cold_archive_error
        if self.cold_archive_bytes is None:
            raise NotFoundError("no archive", status_code=404)
        if max_bytes is not None and len(self.cold_archive_bytes) > max_bytes:
            raise PayloadTooLargeError("archive exceeds max_bytes", status_code=413)
        if callable(dest):
            res = dest(self.cold_archive_bytes)
            if asyncio.iscoroutine(res):
                await res
        else:
            dest.write(self.cold_archive_bytes)
        return len(self.cold_archive_bytes)

    async def stream_events(
        self,
        *,
        last_event_id: int | str | None = None,
        token: str | None = None,
    ) -> AsyncIterator[SseEvent]:
        del last_event_id, token
        for ev in list(self.sse_events):
            yield ev
        if self.sse_keep_open is not None:
            await self.sse_keep_open.wait()

    # --- ScalingCoordinatorPort methods ---

    async def get_snapshot_delta(
        self,
        base_rev: int,
        *,
        target_rev: int | None = None,
        if_none_match: str | None = None,
        token: str | None = None,
    ) -> tuple[SnapshotDeltaResponse | None, str | None]:
        del token
        self.get_delta_calls.append((base_rev, target_rev, if_none_match))
        key = (base_rev, target_rev)
        if key not in self.deltas:
            raise NotFoundError(f"base_rev {base_rev} pruned", status_code=404)
        entry = self.deltas[key]
        if isinstance(entry, Exception):
            raise entry
        if if_none_match and if_none_match == entry.summary.etag:
            return None, entry.summary.etag
        return entry, entry.summary.etag

    async def get_snapshot_manifest_zstd(
        self,
        rev: int | None = None,
        *,
        if_none_match: str | None = None,
        token: str | None = None,
        max_raw_bytes: int | None = None,
    ) -> tuple[SnapshotDetailResponse | None, str | None]:
        del token, max_raw_bytes
        self.get_zstd_calls.append((rev, if_none_match))
        target_rev = max(self.snapshots.keys()) if rev is None else rev
        if target_rev not in self.snapshots:
            raise NotFoundError("no zstd snapshot", status_code=404)
        detail = self.snapshots[target_rev]
        if if_none_match and if_none_match == detail.summary.etag:
            return None, detail.summary.etag
        return detail, detail.summary.etag

    async def presign_blob_ranges(
        self,
        hashes: Sequence[str],
        *,
        token: str | None = None,
    ) -> BlobPresignResponse:
        del token
        self.presign_calls.append(list(hashes))
        if self.presign_error is not None:
            raise self.presign_error
        if self.presign_response_fn is not None:
            return self.presign_response_fn(hashes)
        return BlobPresignResponse(packs=[], fallback_hashes=list(hashes), missing_hashes=[])

    async def download_presigned_range(
        self,
        url: str,
        start: int,
        end: int,
        *,
        expected_hash: str | None = None,
        flags: int = BLOB_FLAG_RAW,
        raw_len: int | None = None,
    ) -> bytes:
        self.presigned_downloads.append((url, start, end, expected_hash, flags, raw_len))
        err = self.presigned_download_errors.get((url, start, end))
        if err is not None:
            raise err
        payload = self.presigned_payloads[(url, start, end)]
        if expected_hash is not None and blake3_bytes(payload) != expected_hash:
            raise IntegrityError("hash mismatch")
        return payload


class _FakeGameServer:
    def __init__(self, watch_dir: Path) -> None:
        self.watch_dir = watch_dir
        self._running = False
        self.start_count = 0

    def is_running(self) -> bool:
        return self._running

    async def start(self, config: Any, **_kwargs: Any) -> bool:
        del config
        self._running = True
        self.start_count += 1
        return True

    async def stop(self) -> None:
        self._running = False

    async def save_off(self) -> bool:
        return True

    async def save_on(self) -> bool:
        return True

    async def flush_save_via_stdin(self, *, timeout: float = 15.0) -> bool:
        del timeout
        return True


class _FakeTunnelManager:
    def __init__(self) -> None:
        self.provider = "frp"
        self._host_running = False
        self._access_running = False

    def update_config(self, cfg: Any) -> None:
        del cfg

    def has_cloudflared(self) -> bool:
        return True

    async def start_participant_mode(self) -> bool:
        self._access_running = True
        return True

    async def start_host_mode(self, **_kwargs: Any) -> bool:
        self._host_running = True
        return True

    async def stop_host(self) -> None:
        self._host_running = False

    async def stop_access(self) -> None:
        self._access_running = False

    def is_host_running(self) -> bool:
        return self._host_running

    def is_access_running(self) -> bool:
        return self._access_running


# ---------------------------------------------------------------------------
# 1. Config & Protocol Seams
# ---------------------------------------------------------------------------


class TestScalingConfigAndProtocols:
    def test_client_settings_additive_scaling_defaults(self, tmp_path: Path) -> None:
        settings = ClientSettings.load(base_dir=tmp_path, server_url="https://coord.example.com")
        assert settings.canonical_nbt_compression is False
        assert settings.max_cold_archive_bytes == 64 * 1024 * 1024 * 1024
        assert settings.sync_ram_budget_bytes == 64 * 1024 * 1024
        # Existing defaults remain intact.
        assert settings.delta_sync_enabled is True
        assert settings.snapshot_interval_seconds == 60
        assert settings.upload_batch_target_bytes == 32 * 1024 * 1024

    def test_delta_coordinator_port_frozen_and_scaling_port_additive(self) -> None:
        scaling_port = api_mod.ScalingCoordinatorPort
        adapter = HttpxCoordinatorAdapter("https://coord.example.com")
        assert isinstance(adapter, CoordinatorPort)
        assert isinstance(adapter, DeltaCoordinatorPort)
        assert isinstance(adapter, scaling_port)
        # DeltaCoordinatorPort stays frozen at v3.0.0 method set.
        assert "get_snapshot_delta" not in dir(DeltaCoordinatorPort)
        assert "get_snapshot_manifest_zstd" not in dir(DeltaCoordinatorPort)
        assert "presign_blob_ranges" not in dir(DeltaCoordinatorPort)
        assert "download_presigned_range" not in dir(DeltaCoordinatorPort)
        # FakeScalingCoordinator satisfies ScalingCoordinatorPort.
        assert isinstance(FakeScalingCoordinator(), scaling_port)


# ---------------------------------------------------------------------------
# 2. HttpxCoordinatorAdapter: zstd commit, manifest.zst, delta, presigned range
# ---------------------------------------------------------------------------


class TestScalingHttpxAdapter:
    async def test_commit_snapshot_zstd_above_256k_and_415_fallback(self) -> None:
        seen_requests: list[tuple[str | None, bytes]] = []
        reject_zstd_once = {"enabled": True}

        def _handler(request: httpx.Request) -> httpx.Response:
            enc = request.headers.get("content-encoding")
            body = request.content
            seen_requests.append((enc, body))
            if enc == "zstd" and reject_zstd_once["enabled"]:
                return httpx.Response(415, json={"detail": "Unsupported Content-Encoding"})
            if enc == "zstd":
                # Verify against the real Coordinator max_ratio=20 rule!
                raw = decompress_zstd_strict(
                    body,
                    max_raw_bytes=16 * 1024 * 1024,
                    max_ratio=20,
                )
                parsed = json.loads(raw.decode("utf-8"))
            else:
                parsed = json.loads(body.decode("utf-8"))
            assert parsed["expected_epoch"] == 1
            return httpx.Response(201, json=_make_summary(rev=2).model_dump(mode="json"))

        # Build a realistic >256 KiB SnapshotCommitRequest with unique BLAKE3 digests (<20x ratio).
        big_files = []
        for i in range(1600):
            unique_h = blake3_bytes(f"unique-file-payload-{i:06d}".encode())
            big_files.append(
                SnapshotFileSpec(
                    path=f"data/file_{i:04d}.dat",
                    mode="whole",
                    size_bytes=7,
                    blake3_hex=unique_h,
                    blob_hash=unique_h,
                )
            )
        big_req = SnapshotCommitRequest(expected_epoch=1, base_rev=1, files=big_files)
        raw_bytes = big_req.model_dump_json().encode("utf-8")
        assert len(raw_bytes) > 256 * 1024

        # 1. Server supports zstd -> sends Content-Encoding: zstd on first try (<20x ratio).
        reject_zstd_once["enabled"] = False
        async with HttpxCoordinatorAdapter(
            "https://coord.example.com",
            transport=httpx.MockTransport(_handler),
        ) as adapter:
            summary = await adapter.commit_snapshot(big_req, "tok-1")
            assert summary.rev == 2
            assert len(seen_requests) == 1
            assert seen_requests[0][0] == "zstd"
            assert len(seen_requests[0][1]) < len(raw_bytes)

        # 2. Older v3.0.0 server returns 415 -> retries uncompressed and remembers fallback.
        seen_requests.clear()
        reject_zstd_once["enabled"] = True
        async with HttpxCoordinatorAdapter(
            "https://coord.example.com",
            transport=httpx.MockTransport(_handler),
        ) as adapter:
            s1 = await adapter.commit_snapshot(big_req, "tok-1")
            assert s1.rev == 2
            assert [enc for enc, _ in seen_requests] == ["zstd", None]

            seen_requests.clear()
            s2 = await adapter.commit_snapshot(big_req, "tok-1")
            assert s2.rev == 2
            assert [enc for enc, _ in seen_requests] == [None]

    async def test_commit_snapshot_skips_zstd_when_ratio_exceeds_20x(self) -> None:
        seen_encodings: list[str | None] = []

        def _handler(request: httpx.Request) -> httpx.Response:
            enc = request.headers.get("content-encoding")
            seen_encodings.append(enc)
            if enc == "zstd":
                decompress_zstd_strict(
                    request.content,
                    max_raw_bytes=16 * 1024 * 1024,
                    max_ratio=20,
                )
            return httpx.Response(201, json=_make_summary(rev=3).model_dump(mode="json"))

        # Identical hashes across 1600 files compress >100x (>20x Coordinator ratio limit).
        same_h = blake3_bytes(b"repeated")
        sparse_files = [
            SnapshotFileSpec(
                path=f"data/dup_{i:04d}.dat",
                mode="whole",
                size_bytes=8,
                blake3_hex=same_h,
                blob_hash=same_h,
            )
            for i in range(1600)
        ]
        sparse_req = SnapshotCommitRequest(expected_epoch=1, base_rev=1, files=sparse_files)
        raw_bytes = sparse_req.model_dump_json().encode("utf-8")
        assert len(raw_bytes) > 256 * 1024
        comp_bytes = bytes(zstandard.ZstdCompressor(level=3).compress(raw_bytes))
        assert len(raw_bytes) > len(comp_bytes) * 20

        async with HttpxCoordinatorAdapter(
            "https://coord.example.com",
            transport=httpx.MockTransport(_handler),
        ) as adapter:
            summary = await adapter.commit_snapshot(sparse_req, "tok-1")
            assert summary.rev == 3
            assert seen_encodings == [None]

    async def test_get_snapshot_manifest_zstd_streaming_unknown_size_and_caps(self) -> None:
        h = blake3_bytes(b"ok")
        detail = SnapshotDetailResponse(
            summary=_make_summary(rev=5, file_count=1, total_bytes=2),
            files=[
                SnapshotFileSpec(
                    path="level.dat", mode="whole", size_bytes=2, blake3_hex=h, blob_hash=h
                )
            ],
        )
        raw_json = detail.model_dump_json().encode("utf-8")
        # Streaming Zstd frame WITHOUT frame content size (compressobj(), matching server).
        co = zstandard.ZstdCompressor(level=3).compressobj()
        zst_frame = bytes(co.compress(raw_json) + co.flush())
        frame_params = zstandard.get_frame_parameters(zst_frame)
        assert frame_params.content_size == zstandard.CONTENTSIZE_UNKNOWN

        mode = {"kind": "ok"}

        def _handler(request: httpx.Request) -> httpx.Response:
            assert request.url.path == "/world/snapshots/latest/manifest.zst"
            if mode["kind"] == "ok":
                return httpx.Response(
                    200,
                    content=zst_frame,
                    headers={"Content-Type": "application/zstd", "ETag": detail.summary.etag},
                )
            if mode["kind"] == "trailing":
                return httpx.Response(200, content=zst_frame + b"JUNK")
            if mode["kind"] == "truncated":
                return httpx.Response(200, content=zst_frame[:-4])
            # Oversized streaming bomb (unknown size, expands to 2 MiB)
            bco = zstandard.ZstdCompressor(level=3).compressobj()
            bomb = bytes(bco.compress(b" " * (2 * 1024 * 1024)) + bco.flush())
            return httpx.Response(200, content=bomb)

        async with HttpxCoordinatorAdapter(
            "https://coord.example.com",
            transport=httpx.MockTransport(_handler),
        ) as adapter:
            got, etag = await adapter.get_snapshot_manifest_zstd()
            assert got is not None
            assert got.summary.rev == 5
            assert etag == detail.summary.etag

            # Enforce hard max_raw_bytes cap on streaming CONTENTSIZE_UNKNOWN frame.
            mode["kind"] = "bomb"
            with pytest.raises(PayloadTooLargeError):
                await adapter.get_snapshot_manifest_zstd(max_raw_bytes=128 * 1024)

            # Reject trailing bytes / multi-frame and truncated frames.
            mode["kind"] = "trailing"
            with pytest.raises(IntegrityError):
                await adapter.get_snapshot_manifest_zstd()

            mode["kind"] = "truncated"
            with pytest.raises(IntegrityError):
                await adapter.get_snapshot_manifest_zstd()

    async def test_get_snapshot_manifest_zstd_ratio_bomb_and_wire_cap(self) -> None:
        # 1. Tiny streaming Zstd RLE bomb (~100 B expanding to 10 MiB) must fail closed early
        #    on expansion ratio (IntegrityError) even with default 256 MiB max_raw_bytes.
        bco = zstandard.ZstdCompressor(level=3).compressobj()
        tiny_bomb = bytes(bco.compress(b" " * (10 * 1024 * 1024)) + bco.flush())
        assert len(tiny_bomb) < 1024

        mode = {"kind": "ratio_bomb"}

        def _handler(request: httpx.Request) -> httpx.Response:
            del request
            if mode["kind"] == "ratio_bomb":
                return httpx.Response(
                    200,
                    content=tiny_bomb,
                    headers={"Content-Type": "application/zstd"},
                )
            # 2. Declared Content-Length exceeding DEFAULT_MAX_MANIFEST_ZSTD_WIRE_BYTES (64 MiB)
            #    must be rejected even though default max_raw_bytes is 256 MiB.
            return httpx.Response(
                200,
                content=b"",
                headers={
                    "Content-Type": "application/zstd",
                    "Content-Length": str(DEFAULT_MAX_MANIFEST_ZSTD_WIRE_BYTES + 1),
                },
            )

        async with HttpxCoordinatorAdapter(
            "https://coord.example.com",
            transport=httpx.MockTransport(_handler),
        ) as adapter:
            with pytest.raises(IntegrityError, match="ratio"):
                await adapter.get_snapshot_manifest_zstd()

            mode["kind"] = "oversized_wire"
            with pytest.raises(PayloadTooLargeError):
                await adapter.get_snapshot_manifest_zstd()

    async def test_content_encoding_gzip_rejected_on_presigned_and_manifest_zstd(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        # Build a ~10 KiB gzip bomb that would expand to 10 MiB if httpx decoded it.
        gzip_bomb = gzip.compress(b"A" * (10 * 1024 * 1024))
        assert len(gzip_bomb) < 32 * 1024
        chunks_pulled = {"manifest": 0, "presigned": 0, "ok_manifest": 0, "ok_presigned": 0}

        async def _forbid_aiter_bytes(
            self: httpx.Response, chunk_size: int | None = None
        ) -> AsyncIterator[bytes]:
            del self, chunk_size
            raise AssertionError("aiter_bytes() must never be used on raw-wire streaming paths!")
            yield b""  # pragma: no cover

        monkeypatch.setattr(httpx.Response, "aiter_bytes", _forbid_aiter_bytes)

        class _CountingStream(httpx.AsyncByteStream):
            def __init__(self, payload: bytes, bucket: str) -> None:
                self._payload = payload
                self._bucket = bucket

            async def __aiter__(self) -> AsyncIterator[bytes]:
                chunks_pulled[self._bucket] += 1
                yield self._payload

            async def aclose(self) -> None:
                return None

        valid_detail = SnapshotDetailResponse(
            summary=_make_summary(rev=3, file_count=0, total_bytes=0),
            files=[],
        )
        co = zstandard.ZstdCompressor(level=3).compressobj()
        valid_manifest_zst = bytes(
            co.compress(valid_detail.model_dump_json().encode("utf-8")) + co.flush()
        )
        valid_blob = b"raw-streaming-pack-payload"
        valid_blob_hash = blake3_bytes(valid_blob)
        mode = {"gzip": True}

        def _manifest_handler(request: httpx.Request) -> httpx.Response:
            del request
            if mode["gzip"]:
                return httpx.Response(
                    200,
                    stream=_CountingStream(gzip_bomb, "manifest"),
                    headers={"Content-Type": "application/zstd", "Content-Encoding": "gzip"},
                )
            return httpx.Response(
                200,
                stream=_CountingStream(valid_manifest_zst, "ok_manifest"),
                headers={"Content-Type": "application/zstd", "Content-Encoding": "identity"},
            )

        def _presigned_handler(request: httpx.Request) -> httpx.Response:
            del request
            if mode["gzip"]:
                return httpx.Response(
                    206,
                    stream=_CountingStream(gzip_bomb, "presigned"),
                    headers={
                        "Content-Encoding": "gzip",
                        "Content-Length": str(len(gzip_bomb)),
                        "Content-Range": f"bytes 0-{len(gzip_bomb) - 1}/100000",
                    },
                )
            return httpx.Response(
                206,
                stream=_CountingStream(valid_blob, "ok_presigned"),
                headers={
                    "Content-Encoding": "identity",
                    "Content-Length": str(len(valid_blob)),
                    "Content-Range": f"bytes 0-{len(valid_blob) - 1}/100000",
                },
            )

        async with HttpxCoordinatorAdapter(
            "https://coord.example.com",
            transport=httpx.MockTransport(_manifest_handler),
            presigned_transport=httpx.MockTransport(_presigned_handler),
        ) as adapter:
            with pytest.raises(IntegrityError, match="Content-Encoding"):
                await adapter.get_snapshot_manifest_zstd()

            with pytest.raises(IntegrityError, match="Content-Encoding"):
                await adapter.download_presigned_range(
                    "https://93.184.216.34/packs/bomb.phpack",
                    0,
                    len(gzip_bomb) - 1,
                    expected_hash=blake3_bytes(b"anything"),
                    flags=BLOB_FLAG_RAW,
                    raw_len=len(gzip_bomb),
                )

            # Must fail closed on headers before pulling or decompressing a single byte.
            assert chunks_pulled["manifest"] == 0
            assert chunks_pulled["presigned"] == 0

            # Live AsyncByteStream responses with Content-Encoding: identity stream via aiter_raw.
            mode["gzip"] = False
            got_detail, _ = await adapter.get_snapshot_manifest_zstd()
            assert got_detail is not None
            assert got_detail.summary.rev == 3
            got_blob = await adapter.download_presigned_range(
                "https://93.184.216.34/packs/ok.phpack",
                0,
                len(valid_blob) - 1,
                expected_hash=valid_blob_hash,
                flags=BLOB_FLAG_RAW,
                raw_len=len(valid_blob),
            )
            assert got_blob == valid_blob
            assert chunks_pulled["ok_manifest"] == 1
            assert chunks_pulled["ok_presigned"] == 1

    async def test_download_presigned_range_ssrf_no_auth_200_rejection_and_blake3(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        raw_payload = b"canonical-chunk-data-" * 64
        expected_hash = blake3_bytes(raw_payload)
        zstd_wire = bytes(zstandard.ZstdCompressor(level=3).compress(raw_payload))

        captured_headers: list[dict[str, str]] = []
        resp_mode = {"status": 206, "body": zstd_wire, "flags": BLOB_FLAG_ZSTD}

        def _presigned_handler(request: httpx.Request) -> httpx.Response:
            captured_headers.append(dict(request.headers))
            status = int(resp_mode["status"])
            body = bytes(resp_mode["body"])
            if status == 302:
                return httpx.Response(302, headers={"Location": "http://169.254.169.254/latest"})
            headers = {"Content-Length": str(len(body))}
            if status == 206:
                headers["Content-Range"] = f"bytes 100-{100 + len(body) - 1}/10000"
            return httpx.Response(status, content=body, headers=headers)

        async with HttpxCoordinatorAdapter(
            "https://coord.example.com",
            api_key="secret-api-key-never-leak",
            allow_insecure_http=False,
            presigned_transport=httpx.MockTransport(_presigned_handler),
        ) as adapter:
            # 1. Valid HTTPS 206 Partial Content: NO auth/API-key/cookie headers, BLAKE3 verified.
            got = await adapter.download_presigned_range(
                "https://93.184.216.34/packs/deadbeef.phpack?X-Amz-Signature=abc",
                100,
                100 + len(zstd_wire) - 1,
                expected_hash=expected_hash,
                flags=BLOB_FLAG_ZSTD,
                raw_len=len(raw_payload),
            )
            assert got == raw_payload
            assert len(captured_headers) == 1
            hdrs_lower = {k.lower(): v for k, v in captured_headers[0].items()}
            assert hdrs_lower.get("range") == f"bytes=100-{100 + len(zstd_wire) - 1}"
            assert hdrs_lower.get("accept-encoding") == "identity"
            assert "authorization" not in hdrs_lower
            assert API_KEY_HEADER.lower() not in hdrs_lower
            assert "cookie" not in hdrs_lower
            # Dedicated unauthenticated client has trust_env=False and follow_redirects=False.
            assert adapter._presigned_client is not None
            assert adapter._presigned_client is not adapter._client
            assert adapter._presigned_client.follow_redirects is False

            # 2. HTTP 200 OK (ignoring Range header) MUST be rejected.
            resp_mode["status"] = 200
            with pytest.raises(IntegrityError):
                await adapter.download_presigned_range(
                    "https://93.184.216.34/packs/deadbeef.phpack",
                    100,
                    100 + len(zstd_wire) - 1,
                    expected_hash=expected_hash,
                    flags=BLOB_FLAG_ZSTD,
                    raw_len=len(raw_payload),
                )

            # 3. 302 redirect MUST NOT be followed and MUST be rejected.
            resp_mode["status"] = 302
            with pytest.raises(ForbiddenError):
                await adapter.download_presigned_range(
                    "https://93.184.216.34/packs/deadbeef.phpack",
                    100,
                    100 + len(zstd_wire) - 1,
                    expected_hash=expected_hash,
                    flags=BLOB_FLAG_ZSTD,
                    raw_len=len(raw_payload),
                )

            # 4. Tampered bytes failing BLAKE3 MUST raise IntegrityError.
            resp_mode["status"] = 206
            tampered_raw = b"X" * len(raw_payload)
            tampered_wire = bytes(zstandard.ZstdCompressor(level=3).compress(tampered_raw))
            resp_mode["body"] = tampered_wire
            with pytest.raises(IntegrityError):
                await adapter.download_presigned_range(
                    "https://93.184.216.34/packs/deadbeef.phpack",
                    100,
                    100 + len(tampered_wire) - 1,
                    expected_hash=expected_hash,
                    flags=BLOB_FLAG_ZSTD,
                    raw_len=len(raw_payload),
                )

            # 5. SSRF & URL scheme/credential/fragment rejections (never touches transport!).
            captured_headers.clear()
            ssrf_urls = [
                "http://93.184.216.34/packs/p.phpack",
                "https://user:pass@93.184.216.34/packs/p.phpack",
                "https://93.184.216.34/packs/p.phpack#frag",
                "https://127.0.0.1/packs/p.phpack",
                "https://localhost/packs/p.phpack",
                "https://169.254.169.254/latest/meta-data/",
                "https://10.0.0.5/packs/p.phpack",
                "https://192.168.1.10/packs/p.phpack",
                "https://100.64.0.1/packs/p.phpack",
                "https://[::1]/packs/p.phpack",
                "https://[::ffff:127.0.0.1]/packs/p.phpack",
            ]
            for bad_url in ssrf_urls:
                with pytest.raises((ForbiddenError, ValueError)):
                    await adapter.download_presigned_range(
                        bad_url,
                        0,
                        15,
                        expected_hash=expected_hash,
                        flags=BLOB_FLAG_RAW,
                        raw_len=16,
                    )
            assert captured_headers == []

            # 6. DNS rebinding / private IP resolution rejection via socket.getaddrinfo.
            def _evil_getaddrinfo(host: str, port: Any, *_a: Any, **_kw: Any) -> list[Any]:
                assert host == "evil-rebind.example.com"
                return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("169.254.169.254", int(port)))]

            monkeypatch.setattr(socket, "getaddrinfo", _evil_getaddrinfo)
            with pytest.raises(ForbiddenError):
                await adapter.download_presigned_range(
                    "https://evil-rebind.example.com/packs/p.phpack",
                    0,
                    15,
                    expected_hash=expected_hash,
                    flags=BLOB_FLAG_RAW,
                    raw_len=16,
                )
            assert captured_headers == []


# ---------------------------------------------------------------------------
# 3. SnapshotManager: fixed_64k, malformed .mca -> fixed_4k, codec=1, seed cache
# ---------------------------------------------------------------------------


class TestScalingSnapshotManager:
    async def test_fixed_64k_for_large_non_mca_and_fixed_4k_for_malformed_mca(
        self, tmp_path: Path
    ) -> None:
        world = tmp_path / "world"
        (world / "data").mkdir(parents=True)
        (world / "region").mkdir(parents=True)
        # Non-.mca file >= 64 KiB -> fixed_64k
        large_dat = world / "data" / "large.bin"
        large_dat.write_bytes(b"A" * FIXED_64K_BLOCK_BYTES + b"B" * 1024)
        # Malformed .mca -> MUST stay fixed_4k
        bad_mca = world / "region" / "r.0.0.mca"
        bad_mca.write_bytes(b"corrupt-mca-bytes" * 100)

        coord = FakeScalingCoordinator()
        mgr = SnapshotManager(world, tmp_path / "cache", coord, snapshot_disk_margin_mb=0)
        res = await mgr.take_snapshot("tok", expected_epoch=1)
        assert res.committed is True
        by_path = {f.path: f for f in coord.commits[0].files}
        assert by_path["data/large.bin"].mode == "fixed_64k"
        assert len(by_path["data/large.bin"].chunks) == 2
        assert by_path["region/r.0.0.mca"].mode == "fixed_4k"

    async def test_canonical_nbt_codec1_with_corrupt_chunk_fallback_and_cross_encoder_failover(
        self, tmp_path: Path
    ) -> None:
        raw_nbt_0 = (b"\x0a\x00\x00\x08\x00\x04name\x00\x05chunk" + b"BLOCKDATA" * 400 + b"\x00")
        raw_nbt_1 = (b"\x0a\x00\x00\x08\x00\x04name\x00\x06chunk2" + b"MOREDATA!" * 400 + b"\x00")
        # Host A encodes chunk 0 with zlib level 9, chunk 1 with zlib level 1, chunk 2 corrupt zlib.
        zlib_lvl9 = zlib.compress(raw_nbt_0, level=9)
        zlib_lvl1 = zlib.compress(raw_nbt_1, level=1)
        corrupt_zlib = b"\x78\x9c\xff\xff\xffNOT_VALID_ZLIB"

        mca_bytes = _make_mca(
            {
                0: (COMPRESSION_ZLIB, 1000, zlib_lvl9),
                1: (COMPRESSION_ZLIB, 1001, zlib_lvl1),
                2: (COMPRESSION_ZLIB, 1002, corrupt_zlib),
            }
        )
        host_a_world = tmp_path / "host_a_world"
        (host_a_world / "region").mkdir(parents=True)
        (host_a_world / "region" / "r.0.0.mca").write_bytes(mca_bytes)

        coord = FakeScalingCoordinator()
        mgr_a = SnapshotManager(
            host_a_world,
            tmp_path / "cache_a",
            coord,
            snapshot_disk_margin_mb=0,
            canonical_nbt_compression=True,
            clock=lambda: 5000.0,
        )
        res_a = await mgr_a.take_snapshot("tok-a", expected_epoch=1)
        assert res_a.committed is True
        mca_spec = coord.commits[0].files[0]
        chunks_by_slot = {c.slot_idx: c for c in mca_spec.chunks}
        assert chunks_by_slot[0].codec == BLOB_CODEC_CANONICAL_NBT
        assert chunks_by_slot[0].raw_size == len(raw_nbt_0)
        assert chunks_by_slot[0].blob_hash == blake3_bytes(raw_nbt_0)
        assert chunks_by_slot[1].codec == BLOB_CODEC_CANONICAL_NBT
        assert chunks_by_slot[1].raw_size == len(raw_nbt_1)
        assert chunks_by_slot[1].blob_hash == blake3_bytes(raw_nbt_1)
        # Corrupt slot 2 cleanly falls back to codec=0.
        assert chunks_by_slot[2].codec == BLOB_CODEC_RAW
        assert chunks_by_slot[2].raw_size == 0
        assert chunks_by_slot[2].blob_hash == blake3_bytes(corrupt_zlib)

        # Verify uploaded codec=1 blobs requested zstd wire compression.
        hint_map = {h: z for h, _, z in coord.uploaded_blob_items}
        assert hint_map[blake3_bytes(raw_nbt_0)] is True
        assert hint_map[blake3_bytes(raw_nbt_1)] is True

        # Standby B syncs rev 1 (restores codec=1 chunks via encode_anvil_chunk_zlib -> ZLIB lvl 6,
        # producing DIFFERENT on-disk .mca bytes than Host A's level 9 / level 1!).
        standby_world = tmp_path / "standby_world"
        standby_world.mkdir()
        engine_b = SyncEngine(coord, standby_world, retry_base_delay_seconds=0.0)
        rep1 = await engine_b.sync_from_snapshot(cold_clone_fallback=False)
        assert rep1.success is True
        assert rep1.downloaded == 1
        restored_mca = (standby_world / "region" / "r.0.0.mca").read_bytes()
        assert restored_mca != mca_bytes  # Different ZLIB level produces different .mca bytes!
        # Restored chunks are strictly ZLIB type 2 (never LZ4).
        restored_split = split_mca_chunks(restored_mca)
        for s in restored_split.occupied_slots:
            assert s.compression_type == COMPRESSION_ZLIB

        # 60s later: re-syncing rev 1 (even with ETag invalidated!) MUST NOT re-download or rewrite
        # (0 60s re-sync thrash via logical_spec_digest cache!).
        coord.fetch_requests.clear()
        engine_b.invalidate_snapshot_cache()
        mtime_before = (standby_world / "region" / "r.0.0.mca").stat().st_mtime_ns
        rep2 = await engine_b.sync_from_snapshot(cold_clone_fallback=False)
        assert rep2.success is True
        assert rep2.downloaded == 0
        assert rep2.skipped >= 1
        assert coord.fetch_requests == []
        assert (standby_world / "region" / "r.0.0.mca").stat().st_mtime_ns == mtime_before

        # Standby B promotes to Host B with canonical_nbt_compression=True -> 0 chunk re-uploads!
        coord.uploaded_blob_items.clear()
        detail_rev1 = coord.snapshots[1]
        mgr_b = SnapshotManager(
            standby_world,
            tmp_path / "cache_b",
            coord,
            snapshot_disk_margin_mb=0,
            canonical_nbt_compression=True,
            clock=lambda: 6000.0,
        )
        mgr_b.seed_from_snapshot(detail_rev1)
        res_b = await mgr_b.take_snapshot("tok-b", expected_epoch=2)
        assert res_b.uploaded_blobs == 0
        assert coord.uploaded_blob_items == []

    async def test_seed_from_snapshot_preserves_mca_header_blake3_cache(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        world = tmp_path / "world"
        (world / "region").mkdir(parents=True)
        mca_bytes = _make_mca({0: (COMPRESSION_ZLIB, 100, b"chunk-payload" * 40)})
        (world / "region" / "r.0.0.mca").write_bytes(mca_bytes)

        coord = FakeScalingCoordinator()
        mgr = SnapshotManager(
            world,
            tmp_path / "cache",
            coord,
            snapshot_disk_margin_mb=0,
            clock=lambda: 5000.0,
        )
        res = await mgr.take_snapshot("tok", expected_epoch=1)
        assert res.committed is True
        detail = coord.snapshots[1]

        # Re-seeding from snapshot MUST preserve header_blake3 so next snapshot does 0 full reads.
        mgr.seed_from_snapshot(detail)
        cached_entry = mgr._file_cache["region/r.0.0.mca"]
        assert cached_entry.header_blake3 is not None

        def _forbid_full_read(*_a: Any, **_kw: Any) -> Any:
            raise AssertionError("Expected 8 KiB header check only; full .mca read forbidden!")

        monkeypatch.setattr("peerhost.client.snapshot._read_regular_nofollow", _forbid_full_read)
        res2 = await mgr.take_snapshot("tok", expected_epoch=1)
        assert res2.committed is False


# ---------------------------------------------------------------------------
# 4. SyncEngine: O(1) skip, bounded RAM, delta + 404 + zstd, cold clone, static
# ---------------------------------------------------------------------------


class TestScalingSyncEngine:
    async def test_o1_unchanged_skip_performs_zero_full_mca_reads_across_revs(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        watch_dir = tmp_path / "world"
        watch_dir.mkdir()
        mca1 = _make_mca({0: (COMPRESSION_ZLIB, 100, b"r0-chunk" * 80)})
        mca2 = _make_mca({0: (COMPRESSION_ZLIB, 100, b"r1-chunk" * 80)})
        split1 = split_mca_chunks(mca1)
        split2 = split_mca_chunks(mca2)

        coord = FakeScalingCoordinator()
        coord.blobs.update(split1.blobs)
        coord.blobs.update(split2.blobs)

        def _spec_for(path: str, data: bytes, split: Any) -> SnapshotFileSpec:
            return SnapshotFileSpec(
                path=path,
                mode="anvil_mca",
                size_bytes=len(data),
                blake3_hex=blake3_bytes(data),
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

        spec_r0 = _spec_for("region/r.0.0.mca", mca1, split1)
        spec_r1 = _spec_for("region/r.1.0.mca", mca2, split2)
        coord.snapshots[1] = SnapshotDetailResponse(
            summary=_make_summary(rev=1, file_count=2, total_bytes=len(mca1) + len(mca2)),
            files=[spec_r0, spec_r1],
        )

        engine = SyncEngine(coord, watch_dir, retry_base_delay_seconds=0.0)
        rep1 = await engine.sync_from_snapshot(cold_clone_fallback=False)
        assert rep1.success is True
        assert rep1.downloaded == 2

        # Rev 2 modifies ONLY level.dat; neither .mca changed.
        lvl_bytes = b"level-v2"
        lvl_h = blake3_bytes(lvl_bytes)
        coord.blobs[lvl_h] = lvl_bytes
        spec_lvl = SnapshotFileSpec(
            path="level.dat",
            mode="whole",
            size_bytes=len(lvl_bytes),
            blake3_hex=lvl_h,
            blob_hash=lvl_h,
        )
        coord.snapshots[2] = SnapshotDetailResponse(
            summary=_make_summary(
                rev=2,
                file_count=3,
                total_bytes=len(mca1) + len(mca2) + len(lvl_bytes),
            ),
            files=[spec_r0, spec_r1, spec_lvl],
        )

        # Spy on _read_regular_bytes_nofollow: MUST NEVER read unchanged .mca files!
        read_paths: list[str] = []
        orig_read = sync_mod._read_regular_bytes_nofollow

        def _spy_read(root: Path, rel: str, **kwargs: Any) -> bytes | None:
            read_paths.append(rel)
            return orig_read(root, rel, **kwargs)

        monkeypatch.setattr(sync_mod, "_read_regular_bytes_nofollow", _spy_read)
        rep2 = await engine.sync_from_snapshot(cold_clone_fallback=False)
        assert rep2.success is True
        assert rep2.downloaded == 1
        assert rep2.skipped == 2
        assert "region/r.0.0.mca" not in read_paths
        assert "region/r.1.0.mca" not in read_paths

    async def test_bounded_ram_batching_splits_waves_within_budget(self, tmp_path: Path) -> None:
        watch_dir = tmp_path / "world"
        watch_dir.mkdir()
        coord = FakeScalingCoordinator()

        # 6 files of 128 KiB each = 768 KiB total; set sync_ram_budget_bytes = 256 KiB.
        # Expect multiple bounded fetch waves (each <= 256 KiB of requested blobs).
        specs: list[SnapshotFileSpec] = []
        for i in range(6):
            data = bytes([65 + i]) * (128 * 1024)
            fb = split_fixed_blocks(data, block_size=FIXED_64K_BLOCK_BYTES)
            coord.blobs.update(fb.blobs)
            specs.append(
                SnapshotFileSpec(
                    path=f"data/blob_{i}.bin",
                    mode="fixed_64k",
                    size_bytes=len(data),
                    blake3_hex=fb.blake3_hex,
                    chunks=[
                        SnapshotChunkSpec(
                            slot_idx=idx,
                            compression_type=0,
                            timestamp_sec=0,
                            payload_size=len(fb.blobs[h]),
                            blob_hash=h,
                        )
                        for idx, h in enumerate(fb.block_hashes)
                    ],
                )
            )
        detail = SnapshotDetailResponse(
            summary=_make_summary(rev=1, file_count=6, total_bytes=6 * 128 * 1024),
            files=specs,
        )
        budget = 256 * 1024
        engine = SyncEngine(
            coord,
            watch_dir,
            retry_base_delay_seconds=0.0,
            sync_ram_budget_bytes=budget,
        )
        report = await engine.sync_from_snapshot(detail, cold_clone_fallback=False)
        assert report.success is True
        assert report.downloaded == 6
        # Must have split into >= 3 waves, and every single fetch batch <= budget.
        assert len(coord.fetch_requests) >= 3
        for req_hashes, _ in coord.fetch_requests:
            batch_bytes = sum(len(coord.blobs[h]) for h in req_hashes)
            assert batch_bytes <= budget
        for i in range(6):
            assert (watch_dir / "data" / f"blob_{i}.bin").read_bytes() == bytes([65 + i]) * (
                128 * 1024
            )

    async def test_fetch_wave_blobs_caps_batch_by_min_ram_budget(self, tmp_path: Path) -> None:
        watch_dir = tmp_path / "world"
        watch_dir.mkdir()
        coord = FakeScalingCoordinator()

        blobs = {blake3_bytes(bytes([10 + i]) * 65_536): bytes([10 + i]) * 65_536 for i in range(4)}
        coord.blobs.update(blobs)
        ordered = sorted(blobs)
        size_hints = {h: len(blobs[h]) for h in ordered}

        engine = SyncEngine(
            coord,
            watch_dir,
            retry_base_delay_seconds=0.0,
            sync_ram_budget_bytes=512 * 1024,
            max_sync_ram_bytes=128 * 1024,
        )
        rep = SyncReport(success=True)
        fetched = await engine._fetch_wave_blobs(
            coord,
            ordered,
            size_hints,
            set(),
            token=None,
            report=rep,
        )
        assert set(fetched) == set(ordered)
        assert len(coord.fetch_requests) >= 2
        for req_hashes, _ in coord.fetch_requests:
            assert sum(len(coord.blobs[h]) for h in req_hashes) <= 128 * 1024

    async def test_single_large_fixed_64k_file_streams_within_ram_budget(
        self, tmp_path: Path
    ) -> None:
        watch_dir = tmp_path / "world"
        watch_dir.mkdir()
        coord = FakeScalingCoordinator()

        # Single 512 KiB file (8 distinct 64 KiB blocks) synced with a 256 KiB RAM budget.
        blocks = [bytes([0x30 + i]) * FIXED_64K_BLOCK_BYTES for i in range(8)]
        full_data = b"".join(blocks)
        fb = split_fixed_blocks(full_data, block_size=FIXED_64K_BLOCK_BYTES)
        coord.blobs.update(fb.blobs)
        spec = SnapshotFileSpec(
            path="data/huge.bin",
            mode="fixed_64k",
            size_bytes=len(full_data),
            blake3_hex=fb.blake3_hex,
            chunks=[
                SnapshotChunkSpec(
                    slot_idx=idx,
                    compression_type=0,
                    timestamp_sec=0,
                    payload_size=len(fb.blobs[h]),
                    blob_hash=h,
                )
                for idx, h in enumerate(fb.block_hashes)
            ],
        )
        detail = SnapshotDetailResponse(
            summary=_make_summary(rev=1, file_count=1, total_bytes=len(full_data)),
            files=[spec],
        )
        budget = 256 * 1024
        engine = SyncEngine(
            coord,
            watch_dir,
            retry_base_delay_seconds=0.0,
            sync_ram_budget_bytes=budget,
        )
        report = await engine.sync_from_snapshot(detail, cold_clone_fallback=False)
        assert report.success is True
        assert report.downloaded == 1
        assert (watch_dir / "data" / "huge.bin").read_bytes() == full_data
        assert len(coord.fetch_requests) >= 2
        for req_hashes, _ in coord.fetch_requests:
            assert sum(len(coord.blobs[h]) for h in req_hashes) <= budget

        # Next sync with identical rev skips in O(1) with zero fetches.
        coord.fetch_requests.clear()
        rep2 = await engine.sync_from_snapshot(detail, cold_clone_fallback=False)
        assert rep2.success is True
        assert rep2.downloaded == 0
        assert rep2.skipped == 1
        assert coord.fetch_requests == []

    async def test_delta_manifest_and_404_fallback_and_zstd_manifest_fallback(
        self, tmp_path: Path
    ) -> None:
        watch_dir = tmp_path / "world"
        watch_dir.mkdir()
        coord = FakeScalingCoordinator()

        d1 = b"v1-file-a"
        h1 = blake3_bytes(d1)
        d2 = b"v1-file-b"
        h2 = blake3_bytes(d2)
        coord.blobs[h1] = d1
        coord.blobs[h2] = d2
        s1 = SnapshotFileSpec(
            path="a.dat", mode="whole", size_bytes=len(d1), blake3_hex=h1, blob_hash=h1
        )
        s2 = SnapshotFileSpec(
            path="b.dat", mode="whole", size_bytes=len(d2), blake3_hex=h2, blob_hash=h2
        )
        coord.snapshots[1] = SnapshotDetailResponse(
            summary=_make_summary(rev=1, file_count=2, total_bytes=len(d1) + len(d2)),
            files=[s1, s2],
        )

        engine = SyncEngine(coord, watch_dir, retry_base_delay_seconds=0.0)
        assert (await engine.sync_from_snapshot(cold_clone_fallback=False)).success is True
        assert engine.last_snapshot_rev == 1

        # 1. Rev 1 -> Rev 2 served via delta manifest (adds c.dat, deletes b.dat).
        d3 = b"v2-file-c"
        h3 = blake3_bytes(d3)
        coord.blobs[h3] = d3
        s3 = SnapshotFileSpec(
            path="c.dat", mode="whole", size_bytes=len(d3), blake3_hex=h3, blob_hash=h3
        )
        coord.deltas[(1, None)] = SnapshotDeltaResponse(
            base_rev=1,
            summary=_make_summary(rev=2, file_count=2, total_bytes=len(d1) + len(d3)),
            files=[s3],
            deleted=["b.dat"],
        )
        coord.get_snapshot_calls.clear()
        rep2 = await engine.sync_from_snapshot(mirror=True, cold_clone_fallback=False)
        assert rep2.success is True
        assert engine.last_snapshot_rev == 2
        assert len(coord.get_delta_calls) == 1
        assert coord.get_snapshot_calls == []  # Never fell back to full manifest!
        assert (watch_dir / "c.dat").read_bytes() == d3
        assert not (watch_dir / "b.dat").exists()

        # 2. Rev 2 -> Rev 3: delta returns 404 (pruned base_rev) and full JSON raises
        #    PayloadTooLargeError -> falls back cleanly to get_snapshot_manifest_zstd!
        d4 = b"v3-file-d"
        h4 = blake3_bytes(d4)
        coord.blobs[h4] = d4
        s4 = SnapshotFileSpec(
            path="d.dat", mode="whole", size_bytes=len(d4), blake3_hex=h4, blob_hash=h4
        )
        coord.snapshots[3] = SnapshotDetailResponse(
            summary=_make_summary(rev=3, file_count=3, total_bytes=len(d1) + len(d3) + len(d4)),
            files=[s1, s3, s4],
        )
        # No entry in coord.deltas for (2, None) -> 404 NotFoundError.
        coord.get_snapshot_error = PayloadTooLargeError("manifest > 16 MiB", status_code=413)
        rep3 = await engine.sync_from_snapshot(cold_clone_fallback=False)
        assert rep3.success is True
        assert engine.last_snapshot_rev == 3
        assert len(coord.get_zstd_calls) == 1
        assert (watch_dir / "d.dat").read_bytes() == d4

    async def test_cold_clone_pre_download_cap_fallback_vs_extraction_security_fail_closed(
        self, tmp_path: Path
    ) -> None:
        # Case A: pre-download total_raw_bytes > max_cold_archive_bytes -> falls back to blob sync
        # without ever calling download_cold_archive!
        d = b"hello-world-data" * 10
        h = blake3_bytes(d)
        coord_a = FakeScalingCoordinator()
        coord_a.blobs[h] = d
        coord_a.cold_archive_bytes = _build_zstd_tar([("level.dat", d, tarfile.REGTYPE)])
        lvl_spec = SnapshotFileSpec(
            path="level.dat", mode="whole", size_bytes=len(d), blake3_hex=h, blob_hash=h
        )
        coord_a.snapshots[1] = SnapshotDetailResponse(
            summary=_make_summary(rev=1, file_count=1, total_bytes=10_000),
            files=[lvl_spec],
        )
        watch_a = tmp_path / "world_a"
        engine_a = SyncEngine(
            coord_a,
            watch_a,
            retry_base_delay_seconds=0.0,
            max_cold_archive_bytes=1024,  # 10_000 > 1024 -> pre-download fallback!
        )
        rep_a = await engine_a.sync_from_snapshot(cold_clone_fallback=True)
        assert rep_a.success is True
        assert coord_a.cold_archive_calls == 0  # Pre-download check skipped archive completely!
        assert (watch_a / "level.dat").read_bytes() == d

        # Case B: wire PayloadTooLargeError during download -> falls back to blob sync.
        coord_b = FakeScalingCoordinator()
        coord_b.blobs[h] = d
        coord_b.cold_archive_error = PayloadTooLargeError("Content-Length > cap", status_code=413)
        coord_b.snapshots[1] = SnapshotDetailResponse(
            summary=_make_summary(rev=1, file_count=1, total_bytes=len(d)),
            files=[lvl_spec],
        )
        watch_b = tmp_path / "world_b"
        engine_b = SyncEngine(coord_b, watch_b, retry_base_delay_seconds=0.0)
        rep_b = await engine_b.sync_from_snapshot(cold_clone_fallback=True)
        assert rep_b.success is True
        assert coord_b.cold_archive_calls == 1
        assert (watch_b / "level.dat").read_bytes() == d

        # Case C: extraction security violation (symlink / hash mismatch / trailing zstd)
        # MUST remain strictly fail-closed (NEVER fall back to blob sync!).
        for label, bad_archive in [
            ("symlink", _build_zstd_tar([("evil", b"/etc/passwd", tarfile.SYMTYPE)])),
            ("hash_mismatch", _build_zstd_tar([("level.dat", b"TAMPERED" * 20, tarfile.REGTYPE)])),
            (
                "trailing_zstd",
                _build_zstd_tar([("level.dat", d, tarfile.REGTYPE)]) + b"TRAILING",
            ),
        ]:
            coord_c = FakeScalingCoordinator()
            coord_c.blobs[h] = d
            coord_c.cold_archive_bytes = bad_archive
            coord_c.snapshots[1] = SnapshotDetailResponse(
                summary=_make_summary(rev=1, file_count=1, total_bytes=len(d)),
                files=[
                    SnapshotFileSpec(
                        path="level.dat", mode="whole", size_bytes=len(d), blake3_hex=h, blob_hash=h
                    )
                ],
            )
            watch_c = tmp_path / f"world_c_{label}"
            engine_c = SyncEngine(coord_c, watch_c, retry_base_delay_seconds=0.0)
            rep_c = await engine_c.sync_from_snapshot(cold_clone_fallback=True)
            assert rep_c.success is False, label
            assert "<cold-archive>" in rep_c.failed, label
            assert coord_c.fetch_requests == [], label
            assert not (watch_c / "level.dat").exists(), label

    async def test_cold_clone_verifies_codec1_mca_with_different_zlib_encoder(
        self, tmp_path: Path
    ) -> None:
        raw_nbt = b"\x0a\x00\x00\x08\x00\x03key\x00\x05value" + b"TERRAIN" * 200 + b"\x00"
        host_zlib = zlib.compress(raw_nbt, level=9)
        server_zlib = encode_anvil_chunk_zlib(raw_nbt, level=1)
        assert host_zlib != server_zlib

        host_mca = _make_mca({0: (COMPRESSION_ZLIB, 500, host_zlib)})
        server_mca = _make_mca({0: (COMPRESSION_ZLIB, 500, server_zlib)})

        spec = SnapshotFileSpec(
            path="region/r.0.0.mca",
            mode="anvil_mca",
            size_bytes=len(host_mca),
            blake3_hex=blake3_bytes(host_mca),
            chunks=[
                SnapshotChunkSpec(
                    slot_idx=0,
                    compression_type=COMPRESSION_ZLIB,
                    timestamp_sec=500,
                    payload_size=len(host_zlib),
                    blob_hash=blake3_bytes(raw_nbt),
                    codec=BLOB_CODEC_CANONICAL_NBT,
                    raw_size=len(raw_nbt),
                )
            ],
        )

        # Valid server-materialized codec=1 cold archive succeeds!
        coord = FakeScalingCoordinator()
        coord.cold_archive_bytes = _build_zstd_tar(
            [("region/r.0.0.mca", server_mca, tarfile.REGTYPE)],
            streaming_unknown_size=True,
        )
        coord.snapshots[1] = SnapshotDetailResponse(
            summary=_make_summary(rev=1, file_count=1, total_bytes=len(host_mca)),
            files=[spec],
        )
        watch_dir = tmp_path / "world_ok"
        engine = SyncEngine(coord, watch_dir, retry_base_delay_seconds=0.0)
        rep = await engine.sync_from_snapshot(cold_clone_fallback=True)
        assert rep.success is True
        assert (watch_dir / "region" / "r.0.0.mca").read_bytes() == server_mca

        # Tampered NBT inside codec=1 cold archive fails closed!
        bad_zlib = zlib.compress(b"\x0a\x00\x00TAMPERED" + b"X" * (len(raw_nbt) - 11), level=6)
        bad_mca = _make_mca({0: (COMPRESSION_ZLIB, 500, bad_zlib)})
        coord_bad = FakeScalingCoordinator()
        coord_bad.cold_archive_bytes = _build_zstd_tar(
            [("region/r.0.0.mca", bad_mca, tarfile.REGTYPE)]
        )
        coord_bad.snapshots[1] = coord.snapshots[1]
        watch_bad = tmp_path / "world_bad"
        engine_bad = SyncEngine(coord_bad, watch_bad, retry_base_delay_seconds=0.0)
        rep_bad = await engine_bad.sync_from_snapshot(cold_clone_fallback=True)
        assert rep_bad.success is False
        assert "<cold-archive>" in rep_bad.failed

    async def test_presigned_range_offload_and_fallback_hashes_in_sync_engine(
        self, tmp_path: Path
    ) -> None:
        watch_dir = tmp_path / "world"
        watch_dir.mkdir()
        d1 = b"packed-blob-one" * 10
        d2 = b"loose-blob-two" * 10
        h1, h2 = blake3_bytes(d1), blake3_bytes(d2)
        pack_url = "https://93.184.216.34/packs/" + ("a" * 32) + ".phpack"

        coord = FakeScalingCoordinator()
        coord.blobs[h1] = d1
        coord.blobs[h2] = d2
        coord.presigned_payloads[(pack_url, 64, 64 + len(d1) - 1)] = d1

        def _presign(hashes: Sequence[str]) -> BlobPresignResponse:
            packs = []
            fallback = []
            for h in hashes:
                if h == h1:
                    packs.append(
                        PresignedPackEntry(
                            pack_id="a" * 32,
                            url=pack_url,
                            ranges=[
                                PresignedPackRange(
                                    blob_hash=h1,
                                    offset=64,
                                    wire_len=len(d1),
                                    raw_len=len(d1),
                                    flags=BLOB_FLAG_RAW,
                                )
                            ],
                        )
                    )
                else:
                    fallback.append(h)
            return BlobPresignResponse(packs=packs, fallback_hashes=fallback, expires_in=300)

        coord.presign_response_fn = _presign
        detail = SnapshotDetailResponse(
            summary=_make_summary(rev=1, file_count=2, total_bytes=len(d1) + len(d2)),
            files=[
                SnapshotFileSpec(
                    path="one.dat",
                    mode="whole",
                    size_bytes=len(d1),
                    blake3_hex=h1,
                    blob_hash=h1,
                ),
                SnapshotFileSpec(
                    path="two.dat",
                    mode="whole",
                    size_bytes=len(d2),
                    blake3_hex=h2,
                    blob_hash=h2,
                ),
            ],
        )
        engine = SyncEngine(coord, watch_dir, retry_base_delay_seconds=0.0)
        rep = await engine.sync_from_snapshot(detail, cold_clone_fallback=False)
        assert rep.success is True
        assert (watch_dir / "one.dat").read_bytes() == d1
        assert (watch_dir / "two.dat").read_bytes() == d2
        assert len(coord.presigned_downloads) == 1
        assert coord.fetch_requests == [([h2], [])]

    async def test_presigned_range_403_falls_back_while_ssrf_and_redirect_fail_closed(
        self, tmp_path: Path
    ) -> None:
        d1 = b"expired-presigned-blob" * 10
        h1 = blake3_bytes(d1)
        pack_url = "https://93.184.216.34/packs/" + ("b" * 32) + ".phpack"
        spec = SnapshotFileSpec(
            path="one.dat", mode="whole", size_bytes=len(d1), blake3_hex=h1, blob_hash=h1
        )
        detail = SnapshotDetailResponse(
            summary=_make_summary(rev=1, file_count=1, total_bytes=len(d1)),
            files=[spec],
        )

        def _make_presign(hashes: Sequence[str]) -> BlobPresignResponse:
            return BlobPresignResponse(
                packs=[
                    PresignedPackEntry(
                        pack_id="b" * 32,
                        url=pack_url,
                        ranges=[
                            PresignedPackRange(
                                blob_hash=h1,
                                offset=0,
                                wire_len=len(d1),
                                raw_len=len(d1),
                                flags=BLOB_FLAG_RAW,
                            )
                        ],
                    )
                ],
                fallback_hashes=[h for h in hashes if h != h1],
                expires_in=300,
            )

        # 1. HTTP 403 from object storage (expired presigned URL) falls back cleanly.
        coord_403 = FakeScalingCoordinator()
        coord_403.blobs[h1] = d1
        coord_403.presign_response_fn = _make_presign
        coord_403.presigned_download_errors[(pack_url, 0, len(d1) - 1)] = ForbiddenError(
            "Request has expired", status_code=403
        )
        w403 = tmp_path / "w403"
        w403.mkdir()
        eng_403 = SyncEngine(coord_403, w403, retry_base_delay_seconds=0.0)
        rep_403 = await eng_403.sync_from_snapshot(detail, cold_clone_fallback=False)
        assert rep_403.success is True
        assert (w403 / "one.dat").read_bytes() == d1
        assert coord_403.fetch_requests == [([h1], [])]

        # 2. SSRF rejection (status_code=None) MUST stay fail-closed (never fall back).
        coord_ssrf = FakeScalingCoordinator()
        coord_ssrf.blobs[h1] = d1
        coord_ssrf.presign_response_fn = _make_presign
        coord_ssrf.presigned_download_errors[(pack_url, 0, len(d1) - 1)] = ForbiddenError(
            "SSRF blocked", status_code=None
        )
        w_ssrf = tmp_path / "w_ssrf"
        w_ssrf.mkdir()
        eng_ssrf = SyncEngine(coord_ssrf, w_ssrf, retry_base_delay_seconds=0.0)
        with pytest.raises(ForbiddenError):
            await eng_ssrf.sync_from_snapshot(detail, cold_clone_fallback=False)
        assert coord_ssrf.fetch_requests == []

        # 3. Redirect rejection (status_code=302) MUST stay fail-closed (never fall back).
        coord_redir = FakeScalingCoordinator()
        coord_redir.blobs[h1] = d1
        coord_redir.presign_response_fn = _make_presign
        coord_redir.presigned_download_errors[(pack_url, 0, len(d1) - 1)] = ForbiddenError(
            "Redirect rejected", status_code=302
        )
        w_redir = tmp_path / "w_redir"
        w_redir.mkdir()
        eng_redir = SyncEngine(coord_redir, w_redir, retry_base_delay_seconds=0.0)
        with pytest.raises(ForbiddenError):
            await eng_redir.sync_from_snapshot(detail, cold_clone_fallback=False)
        assert coord_redir.fetch_requests == []

    async def test_deduplicated_large_fixed_64k_streams_within_ram_budget(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        watch_dir = tmp_path / "world"
        watch_dir.mkdir()
        coord = FakeScalingCoordinator()

        # 512 KiB file made of 8 identical 64 KiB blocks: unique blob size is only 64 KiB
        # (<= 128 KiB budget), but total size_bytes is 512 KiB (> 128 KiB budget).
        block = b"\x00" * FIXED_64K_BLOCK_BYTES
        full_data = block * 8
        fb = split_fixed_blocks(full_data, block_size=FIXED_64K_BLOCK_BYTES)
        assert len(fb.blobs) == 1
        coord.blobs.update(fb.blobs)
        spec = SnapshotFileSpec(
            path="data/sparse_512k.bin",
            mode="fixed_64k",
            size_bytes=len(full_data),
            blake3_hex=fb.blake3_hex,
            chunks=[
                SnapshotChunkSpec(
                    slot_idx=idx,
                    compression_type=0,
                    timestamp_sec=0,
                    payload_size=len(block),
                    blob_hash=h,
                )
                for idx, h in enumerate(fb.block_hashes)
            ],
        )
        detail = SnapshotDetailResponse(
            summary=_make_summary(rev=1, file_count=1, total_bytes=len(full_data)),
            files=[spec],
        )

        def _forbid_in_memory(*_a: Any, **_kw: Any) -> Any:
            raise AssertionError("Deduplicated large fixed_64k must stream, not buffer in RAM!")

        monkeypatch.setattr(sync_mod, "assemble_fixed_blocks", _forbid_in_memory)
        monkeypatch.setattr(sync_mod, "_read_regular_bytes_nofollow", _forbid_in_memory)

        budget = 128 * 1024
        engine = SyncEngine(
            coord,
            watch_dir,
            retry_base_delay_seconds=0.0,
            sync_ram_budget_bytes=budget,
        )
        rep = await engine.sync_from_snapshot(detail, cold_clone_fallback=False)
        assert rep.success is True
        assert rep.downloaded == 1
        assert (watch_dir / "data" / "sparse_512k.bin").read_bytes() == full_data
        # Unique block should only be fetched once over the network!
        assert len(coord.fetch_requests) == 1
        for req_hashes, _ in coord.fetch_requests:
            assert sum(len(coord.blobs[h]) for h in req_hashes) <= budget

        # Second sync skips in O(1) with zero reads and zero fetches.
        coord.fetch_requests.clear()
        rep2 = await engine.sync_from_snapshot(detail, cold_clone_fallback=False)
        assert rep2.success is True
        assert rep2.downloaded == 0
        assert rep2.skipped == 1
        assert coord.fetch_requests == []

    async def test_large_anvil_mca_streams_within_ram_budget_with_codec1_and_local_reuse(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        watch_dir = tmp_path / "world"
        (watch_dir / "region").mkdir(parents=True)
        coord = FakeScalingCoordinator()

        # Build 16 chunk slots (~12 KiB compressed each -> >200 KiB .mca), mixing codec=0 & codec=1.
        # Pre-populate slots 0..3 on disk so streaming path reuses them via O(1) seek/read.
        local_slot_payloads: dict[int, tuple[int, int, bytes]] = {}
        expected_nbt_by_slot: dict[int, bytes] = {}
        expected_raw_by_slot: dict[int, bytes] = {}
        chunk_specs: list[SnapshotChunkSpec] = []
        reused_hashes: set[str] = set()

        for slot_idx in range(16):
            # High-entropy deterministic payload so each compressed chunk is ~12 KiB (3-4 sectors).
            seed_block = hashlib.shake_128(f"mca-slot-{slot_idx}".encode()).digest(12_000)
            raw_nbt = b"\x0a\x00\x00" + seed_block + b"\x00"
            z_payload = zlib.compress(raw_nbt, level=6)
            assert len(z_payload) >= 10_000

            if slot_idx % 2 == 0:
                # codec=1 canonical NBT
                raw_h = blake3_bytes(raw_nbt)
                coord.blobs[raw_h] = raw_nbt
                expected_nbt_by_slot[slot_idx] = raw_nbt
                chunk_specs.append(
                    SnapshotChunkSpec(
                        slot_idx=slot_idx,
                        compression_type=COMPRESSION_ZLIB,
                        timestamp_sec=1000 + slot_idx,
                        payload_size=len(z_payload),
                        blob_hash=raw_h,
                        codec=BLOB_CODEC_CANONICAL_NBT,
                        raw_size=len(raw_nbt),
                    )
                )
                if slot_idx < 4:
                    # Local disk holds level-1 ZLIB encoding of the exact same NBT!
                    local_slot_payloads[slot_idx] = (
                        COMPRESSION_ZLIB,
                        1000 + slot_idx,
                        zlib.compress(raw_nbt, level=1),
                    )
                    reused_hashes.add(raw_h)
            else:
                # codec=0 raw ZLIB chunk
                z_h = blake3_bytes(z_payload)
                coord.blobs[z_h] = z_payload
                expected_raw_by_slot[slot_idx] = z_payload
                chunk_specs.append(
                    SnapshotChunkSpec(
                        slot_idx=slot_idx,
                        compression_type=COMPRESSION_ZLIB,
                        timestamp_sec=1000 + slot_idx,
                        payload_size=len(z_payload),
                        blob_hash=z_h,
                        codec=BLOB_CODEC_RAW,
                        raw_size=0,
                    )
                )
                if slot_idx < 4:
                    local_slot_payloads[slot_idx] = (
                        COMPRESSION_ZLIB,
                        1000 + slot_idx,
                        z_payload,
                    )
                    reused_hashes.add(z_h)

        # Write existing partial local .mca with slots 0..3.
        local_mca = _make_mca(local_slot_payloads)
        (watch_dir / "region" / "r.0.0.mca").write_bytes(local_mca)

        # Compute realistic full size > budget (64 KiB).
        full_ref_mca = _make_mca(
            {
                s.slot_idx: (
                    COMPRESSION_ZLIB,
                    s.timestamp_sec,
                    expected_raw_by_slot[s.slot_idx]
                    if s.slot_idx in expected_raw_by_slot
                    else encode_anvil_chunk_zlib(expected_nbt_by_slot[s.slot_idx]),
                )
                for s in chunk_specs
            }
        )
        budget = 64 * 1024
        assert len(full_ref_mca) > budget * 3

        mca_spec = SnapshotFileSpec(
            path="region/r.0.0.mca",
            mode="anvil_mca",
            size_bytes=len(full_ref_mca),
            blake3_hex=blake3_bytes(full_ref_mca),
            chunks=chunk_specs,
        )
        detail = SnapshotDetailResponse(
            summary=_make_summary(rev=1, file_count=1, total_bytes=len(full_ref_mca)),
            files=[mca_spec],
        )

        # Forbid in-memory full-file read or full assemble_mca allocation!
        def _forbid_full_mca(*_a: Any, **_kw: Any) -> Any:
            raise AssertionError("Large anvil_mca must stream, never buffer full .mca in RAM!")

        monkeypatch.setattr(sync_mod, "assemble_mca", _forbid_full_mca)
        monkeypatch.setattr(sync_mod, "_read_regular_bytes_nofollow", _forbid_full_mca)

        engine = SyncEngine(
            coord,
            watch_dir,
            retry_base_delay_seconds=0.0,
            sync_ram_budget_bytes=budget,
        )
        rep = await engine.sync_from_snapshot(detail, cold_clone_fallback=False)
        assert rep.success is True
        assert rep.downloaded == 1

        # Multiple bounded waves, every fetch batch <= budget, and 4 reused slots NOT fetched!
        assert len(coord.fetch_requests) >= 3
        fetched_all: set[str] = set()
        for req_hashes, _ in coord.fetch_requests:
            batch_bytes = sum(len(coord.blobs[h]) for h in req_hashes)
            assert batch_bytes <= budget
            fetched_all.update(req_hashes)
        assert fetched_all.isdisjoint(reused_hashes)

        # Verify streamed .mca is 100% valid Anvil with exact chunks & COMPRESSION_ZLIB!
        restored_bytes = (watch_dir / "region" / "r.0.0.mca").read_bytes()
        parsed = split_mca_chunks(restored_bytes)
        assert len(parsed.occupied_slots) == 16
        for slot in parsed.occupied_slots:
            assert slot.compression_type == COMPRESSION_ZLIB
            assert slot.timestamp == 1000 + slot.slot_idx
            payload = parsed.blobs[slot.blob_hash]
            if slot.slot_idx in expected_nbt_by_slot:
                assert decode_anvil_chunk_nbt(slot.compression_type, payload) == (
                    expected_nbt_by_slot[slot.slot_idx]
                )
            else:
                assert payload == expected_raw_by_slot[slot.slot_idx]

        # Metadata cache populated with header_blake3; re-sync skips in O(1) with 0 fetches.
        meta = engine.get_snapshot_meta("region/r.0.0.mca")
        assert meta is not None
        assert meta.header_blake3 is not None
        coord.fetch_requests.clear()
        rep2 = await engine.sync_from_snapshot(detail, cold_clone_fallback=False)
        assert rep2.success is True
        assert rep2.downloaded == 0
        assert rep2.skipped == 1
        assert coord.fetch_requests == []

    async def test_delta_manifest_rejects_duplicate_normalized_paths(
        self, tmp_path: Path
    ) -> None:
        watch_dir = tmp_path / "world"
        watch_dir.mkdir()
        coord = FakeScalingCoordinator()

        d1 = b"base-file"
        h1 = blake3_bytes(d1)
        coord.blobs[h1] = d1
        s1 = SnapshotFileSpec(
            path="a.dat", mode="whole", size_bytes=len(d1), blake3_hex=h1, blob_hash=h1
        )
        coord.snapshots[1] = SnapshotDetailResponse(
            summary=_make_summary(rev=1, file_count=1, total_bytes=len(d1)),
            files=[s1],
        )
        engine = SyncEngine(coord, watch_dir, retry_base_delay_seconds=0.0)
        assert (await engine.sync_from_snapshot(cold_clone_fallback=False)).success is True
        assert engine.last_snapshot_rev == 1

        # Delta rev 1 -> rev 2 contains duplicate normalized paths: "level.dat" and "./level.dat".
        da, db = b"copy-one", b"copy-two"
        ha, hb = blake3_bytes(da), blake3_bytes(db)
        coord.blobs[ha] = da
        coord.blobs[hb] = db
        coord.deltas[(1, None)] = SnapshotDeltaResponse(
            base_rev=1,
            summary=_make_summary(rev=2, file_count=2, total_bytes=len(d1) + len(da)),
            files=[
                SnapshotFileSpec(
                    path="level.dat",
                    mode="whole",
                    size_bytes=len(da),
                    blake3_hex=ha,
                    blob_hash=ha,
                ),
                SnapshotFileSpec(
                    path="./level.dat",
                    mode="whole",
                    size_bytes=len(db),
                    blake3_hex=hb,
                    blob_hash=hb,
                ),
            ],
            deleted=[],
        )
        rep2 = await engine.sync_from_snapshot(cold_clone_fallback=False)
        assert rep2.success is False
        assert "level.dat" in rep2.failed
        assert engine.last_snapshot_rev == 1
        assert not (watch_dir / "level.dat").exists()

    async def test_static_file_sync_pulls_restricted_readonly_and_excludes_creds_logs_mca(
        self, tmp_path: Path
    ) -> None:
        watch_dir = tmp_path / "world"
        watch_dir.mkdir()
        coord = FakeScalingCoordinator(
            files={
                "server.jar": b"PK\x03\x04server-jar",
                "ops.json": b'[{"name":"admin"}]',
                "server.properties": b"motd=PeerHost\n",
                "libraries/core.jar": b"lib-bytes",
                ".env": b"SECRET_KEY=leaked",
                "tls/private.key": b"PRIVATE KEY",
                "logs/latest.log": b"some log line",
                "world/region/r.0.0.mca": b"raw-region-bytes",
                "level.dat": b"world-level",
            }
        )
        engine = SyncEngine(coord, watch_dir, retry_base_delay_seconds=0.0)
        report = await engine.sync_static_files_from_server(coord.world_config)
        assert report.success is True
        assert (watch_dir / "server.jar").read_bytes() == b"PK\x03\x04server-jar"
        assert (watch_dir / "ops.json").read_bytes() == b'[{"name":"admin"}]'
        assert (watch_dir / "server.properties").read_bytes() == b"motd=PeerHost\n"
        assert (watch_dir / "libraries" / "core.jar").read_bytes() == b"lib-bytes"

        # Credentials, logs, and world .mca/.dat MUST NEVER be downloaded by static sync!
        assert not (watch_dir / ".env").exists()
        assert not (watch_dir / "tls" / "private.key").exists()
        assert not (watch_dir / "logs" / "latest.log").exists()
        assert not (watch_dir / "world" / "region" / "r.0.0.mca").exists()
        assert not (watch_dir / "level.dat").exists()
        assert set(coord.download_calls) == {
            "server.jar",
            "ops.json",
            "server.properties",
            "libraries/core.jar",
        }


# ---------------------------------------------------------------------------
# 5. App, ws_control & StateMachine: v3 hosting, revert_only, local_world_mb, sync_lease
# ---------------------------------------------------------------------------


class TestScalingAppWsAndStateMachine:
    def test_collect_local_metrics_caches_local_world_mb_with_60s_ttl(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        world = tmp_path / "world"
        world.mkdir()
        (world / "chunk.bin").write_bytes(b"\x00" * (3 * 1024 * 1024))  # 3 MiB

        now = {"t": 100.0}
        scan_calls = {"n": 0}
        orig_scandir = os.scandir

        def _counting_scandir(path: Any = ".") -> Any:
            if Path(path).resolve() == world.resolve():
                scan_calls["n"] += 1
            return orig_scandir(path)

        monkeypatch.setattr(os, "scandir", _counting_scandir)
        ws_mod.clear_local_world_size_cache()

        m1 = collect_local_metrics(watch_dir=world, clock=lambda: now["t"])
        assert m1.local_world_mb == 3
        assert scan_calls["n"] == 1

        # Repeated calls within 60s TTL MUST NOT re-walk the directory!
        now["t"] = 130.0
        m2 = collect_local_metrics(watch_dir=world, clock=lambda: now["t"])
        assert m2.local_world_mb == 3
        assert scan_calls["n"] == 1

        # After 60s TTL expires, re-scans cleanly and reflects updated world size.
        (world / "chunk2.bin").write_bytes(b"\x00" * (2 * 1024 * 1024))  # +2 MiB -> 5 MiB
        now["t"] = 161.0
        m3 = collect_local_metrics(watch_dir=world, clock=lambda: now["t"])
        assert m3.local_world_mb == 5
        assert scan_calls["n"] == 2

    async def test_ws_control_send_metrics_offloads_off_event_loop_thread(
        self, tmp_path: Path
    ) -> None:
        world = tmp_path / "world"
        world.mkdir()
        (world / "chunk.bin").write_bytes(b"\x00" * (2 * 1024 * 1024))
        ws_mod.clear_local_world_size_cache()

        loop_thread = threading.get_ident()
        observed_threads: list[int] = []

        def _provider() -> Any:
            observed_threads.append(threading.get_ident())
            return collect_local_metrics(watch_dir=world)

        ws = WsControlClient(
            "https://coord.example.com",
            "peer-ws",
            watch_dir=world,
            metrics_provider=_provider,
        )
        ok = await ws.send_metrics()
        assert ok is True
        assert len(observed_threads) == 1
        assert observed_threads[0] != loop_thread

    async def test_v3_hosting_skips_v2_upload_reverts_tampered_properties_and_flips_on_fallback(
        self, tmp_path: Path
    ) -> None:
        settings = ClientSettings.load(
            base_dir=tmp_path,
            server_url="https://coord.example.com",
            host_id="host-v3",
            ws_enabled=False,
            upload_debounce_seconds=0.01,
        )
        settings.watch_dir.mkdir(parents=True)
        (settings.watch_dir / "region").mkdir()
        mca_path = settings.watch_dir / "region" / "r.0.0.mca"
        mca_path.write_bytes(b"v3-mca-data")
        props_path = settings.watch_dir / "server.properties"
        props_path.write_text("motd=Authoritative\n", encoding="utf-8")

        coord = FakeScalingCoordinator(
            files={"server.properties": b"motd=Authoritative\n"}
        )
        app = ClientApp(
            settings,
            coordinator=coord,
            game_server=_FakeGameServer(settings.watch_dir),  # type: ignore[arg-type]
            tunnel_manager=_FakeTunnelManager(),  # type: ignore[arg-type]
            ui=_make_ui(),
            cleanup_orphans_on_start=False,
        )
        try:
            assert await app.claim_host_session() is True
            assert await app.start_hosting_services() is True

            # 1. v3 hosting MUST NOT run initial v2 scan_and_upload!
            assert coord.upload_calls == []

            # 2. Watcher in v3 mode skips v2 upload of .mca while reverting server.properties!
            props_path.write_text("motd=TAMPERED\n", encoding="utf-8")
            mca_path.write_bytes(b"v3-mca-data-updated")
            stop_ev = asyncio.Event()
            app._sync_engine._handle_watch_changes(
                [
                    (Change.modified, str(mca_path)),
                    (Change.modified, str(props_path)),
                ],
                app._active_token or "tok",
                stop_ev,
                None,
                revert_only=app._should_use_delta_snapshots,
            )
            await app._sync_engine.wait_for_pending_uploads(timeout=5.0)
            assert coord.upload_calls == []
            assert props_path.read_text(encoding="utf-8") == "motd=Authoritative\n"

            # 3. Dynamic runtime fallback: when _snapshots_unsupported flips to True,
            #    revert_only() immediately returns False and v2 uploads resume seamlessly!
            app._snapshots_unsupported = True
            app._sync_engine._handle_watch_changes(
                [(Change.modified, str(mca_path))],
                app._active_token or "tok",
                stop_ev,
                None,
                revert_only=app._should_use_delta_snapshots,
            )
            await app._sync_engine.wait_for_pending_uploads(timeout=5.0)
            assert [p for p, _ in coord.upload_calls] == ["region/r.0.0.mca"]
        finally:
            await app.stop_hosting_services(offline_mode=True, skip_session_release=True)

    async def test_sync_world_in_delta_mode_also_syncs_static_files(self, tmp_path: Path) -> None:
        settings = ClientSettings.load(
            base_dir=tmp_path,
            server_url="https://coord.example.com",
            host_id="peer-static",
            ws_enabled=False,
        )
        settings.watch_dir.mkdir(parents=True)
        lvl_bytes = b"snapshot-level"
        lvl_h = blake3_bytes(lvl_bytes)
        coord = FakeScalingCoordinator(
            files={
                "server.jar": b"jar-v2",
                "ops.json": b'[{"name":"op"}]',
                ".env": b"TOP_SECRET=1",
            }
        )
        coord.blobs[lvl_h] = lvl_bytes
        coord.snapshots[1] = SnapshotDetailResponse(
            summary=_make_summary(rev=1, file_count=1, total_bytes=len(lvl_bytes)),
            files=[
                SnapshotFileSpec(
                    path="level.dat",
                    mode="whole",
                    size_bytes=len(lvl_bytes),
                    blake3_hex=lvl_h,
                    blob_hash=lvl_h,
                )
            ],
        )
        app = ClientApp(
            settings,
            coordinator=coord,
            tunnel_manager=_FakeTunnelManager(),  # type: ignore[arg-type]
            ui=_make_ui(),
            cleanup_orphans_on_start=False,
        )
        report = await app.sync_world()
        assert report.success is True
        assert (settings.watch_dir / "level.dat").read_bytes() == lvl_bytes
        assert (settings.watch_dir / "server.jar").read_bytes() == b"jar-v2"
        assert (settings.watch_dir / "ops.json").read_bytes() == b'[{"name":"op"}]'
        assert not (settings.watch_dir / ".env").exists()

    async def test_sync_lease_false_retains_cache_skips_60s_sync_and_suppresses_2s_poll(
        self, tmp_path: Path
    ) -> None:
        settings = ClientSettings.load(
            base_dir=tmp_path,
            server_url="https://coord.example.com",
            host_id="peer-3",
            participant_poll_interval=0.05,
            ws_enabled=False,
        )
        settings.watch_dir.mkdir(parents=True)
        cached_mca = settings.watch_dir / "region" / "r.0.0.mca"
        cached_mca.parent.mkdir()
        cached_mca.write_bytes(b"existing-local-cache")

        coord = FakeScalingCoordinator()
        coord.locked_host = "host-1"
        d = b"rev2-world"
        h = blake3_bytes(d)
        coord.blobs[h] = d
        coord.snapshots[2] = SnapshotDetailResponse(
            summary=_make_summary(rev=2, file_count=1, total_bytes=len(d)),
            files=[
                SnapshotFileSpec(
                    path="level.dat",
                    mode="whole",
                    size_bytes=len(d),
                    blake3_hex=h,
                    blob_hash=h,
                )
            ],
        )
        sse_hold = asyncio.Event()
        coord.sse_keep_open = sse_hold
        rankings = [
            {"host_id": "host-1", "rank": 1, "role": "active", "sync_lease": True},
            {"host_id": "peer-2", "rank": 2, "role": "standby", "sync_lease": True},
            {"host_id": "peer-3", "rank": 3, "role": "candidate", "sync_lease": False},
        ]
        coord.sse_events = [
            SseEvent(
                id="1",
                event="standby_ranked",
                data=json.dumps({"rankings": rankings}),
            )
        ]

        app = ClientApp(
            settings,
            coordinator=coord,
            tunnel_manager=_FakeTunnelManager(),  # type: ignore[arg-type]
            ui=_make_ui(),
            cleanup_orphans_on_start=False,
        )
        # Simulate healthy connected WS control channel.
        ws = WsControlClient(settings.server_url, settings.host_id)
        ws._connected = True
        ws._socket = object()  # type: ignore[assignment]
        app._ws_client = ws

        # Default sync_lease is True before receiving standby_ranked.
        assert app.sync_lease is True

        # Start SSE so standby_ranked(sync_lease=False) is delivered over a healthy SSE stream.
        app.start_sse_listener()
        for _ in range(50):
            if app.sync_lease is False:
                break
            await asyncio.sleep(0.01)
        assert app.sync_lease is False
        # Existing local .mca cache MUST be preserved on disk!
        assert cached_mca.read_bytes() == b"existing-local-cache"

        # Consume the standby_ranked wakeup then verify snapshot_committed does NOT wake us.
        await app.wait_for_wakeup(0.01)
        await app.handle_sse_event(
            SseEvent(id="2", event="snapshot_committed", data=json.dumps({"rev": 2}))
        )
        assert await app.wait_for_wakeup(0.01) is None

        # Step StateMachine in PARTICIPANT mode: MUST skip sync_world AND suppress 2s HTTP poll!
        sm = StateMachine(app)
        sm.current_state = ClientState.PARTICIPANT
        next_state = await sm.step()
        assert next_state == ClientState.PARTICIPANT
        assert coord.get_snapshot_calls == []
        assert coord.session_status_calls == 0
        assert cached_mca.read_bytes() == b"existing-local-cache"

        # When WS disconnects, 2s HTTP session status poll MUST automatically resume.
        ws._connected = False
        next_state2 = await sm.step()
        assert next_state2 == ClientState.PARTICIPANT
        assert coord.session_status_calls == 1
        assert coord.get_snapshot_calls == []  # Still no 60s sync while sync_lease=False!

        # Older server omitting sync_lease defaults back to sync_lease=True.
        await app.handle_sse_event(
            SseEvent(
                id="3",
                event="standby_ranked",
                data=json.dumps(
                    {"rankings": [{"host_id": "peer-3", "rank": 2, "role": "standby"}]}
                ),
            )
        )
        assert app.sync_lease is True

        sse_hold.set()
        await app.stop_sse_listener()


class TestFinalAuditFixWaveClient:
    async def test_presigned_ssrf_blocks_imds_with_allow_insecure_http_and_invalid_idna(
        self,
    ) -> None:
        # 1. IMDS / link-local MUST be blocked EVEN when allow_insecure_http=True!
        for imds_url in (
            "http://169.254.169.254/latest/meta-data/",
            "https://169.254.169.254/latest/meta-data/",
            "http://[fe80::1]/pack.phpack",
            "http://[::ffff:169.254.169.254]/latest/meta-data/",
        ):
            with pytest.raises(ForbiddenError):
                api_mod._validate_presigned_url_sync(
                    imds_url,
                    allow_insecure_http=True,
                    dns_resolver=None,
                    has_custom_transport=True,
                )

        # DNS resolving to 169.254.169.254 MUST also be blocked when allow_insecure_http=True!
        with pytest.raises(ForbiddenError):
            api_mod._validate_presigned_url_sync(
                "http://metadata.internal/pack.phpack",
                allow_insecure_http=True,
                dns_resolver=lambda _h, _p: ["169.254.169.254"],
                has_custom_transport=False,
            )

        # Loopback and LAN private IPs remain allowed when allow_insecure_http=True.
        loop_target = api_mod._validate_presigned_url_sync(
            "http://127.0.0.1:9000/bucket/pack.phpack",
            allow_insecure_http=True,
            dns_resolver=None,
            has_custom_transport=True,
        )
        assert loop_target.pinned_ip == "127.0.0.1"
        lan_target = api_mod._validate_presigned_url_sync(
            "http://192.168.1.50:9000/bucket/pack.phpack",
            allow_insecure_http=True,
            dns_resolver=None,
            has_custom_transport=True,
        )
        assert lan_target.pinned_ip == "192.168.1.50"

        # 2. Invalid IDNA label (>63 chars) must not leak uncaught UnicodeError.
        bad_idna_url = f"https://{'a' * 70}.example.com/bucket/pack.phpack"
        with pytest.raises((ValueError, api_mod.NetworkError, ForbiddenError)):
            api_mod._validate_presigned_url_sync(
                bad_idna_url,
                allow_insecure_http=False,
                dns_resolver=None,
                has_custom_transport=False,
            )

    async def test_presigned_dns_pinning_prevents_rebinding_and_rejects_cookies(self) -> None:
        # 1. DNS rebinding: resolver returns public IP on 1st call, 127.0.0.1 on 2nd call.
        # Validation MUST pin the 1st lookup IP into connect_url + Host + sni_hostname!
        lookups = {"count": 0}

        def _rebinding_resolver(host: str, port: int) -> list[str]:
            lookups["count"] += 1
            if lookups["count"] == 1:
                return ["93.184.216.34"]
            return ["127.0.0.1"]

        target = api_mod._validate_presigned_url_sync(
            "https://acct.r2.example.com/world/p.phpack?X-Amz-Signature=deadbeef",
            allow_insecure_http=False,
            dns_resolver=_rebinding_resolver,
            has_custom_transport=False,
        )
        assert lookups["count"] == 1
        assert target.pinned_ip == "93.184.216.34"
        assert target.connect_url == "https://93.184.216.34/world/p.phpack?X-Amz-Signature=deadbeef"
        assert target.host_header == "acct.r2.example.com"
        assert target.sni_hostname == "acct.r2.example.com"

        req_url, req_hdrs, req_ext = api_mod._build_presigned_request_params(
            target,
            start=10,
            end=19,
            pin_ip=True,
        )
        assert req_url == "https://93.184.216.34/world/p.phpack?X-Amz-Signature=deadbeef"
        assert req_hdrs["Host"] == "acct.r2.example.com"
        assert req_hdrs["Range"] == "bytes=10-19"
        assert req_ext == {"sni_hostname": "acct.r2.example.com"}

        # 2. Set-Cookie on presigned origin must NEVER be stored or echoed on subsequent calls.
        seen_cookie_headers: list[str | None] = []
        payload = b"0123456789"
        h = blake3_bytes(payload)

        def _cookie_handler(request: httpx.Request) -> httpx.Response:
            seen_cookie_headers.append(request.headers.get("cookie"))
            return httpx.Response(
                206,
                headers={
                    "Set-Cookie": "session=evil-tracker; Path=/",
                    "Content-Range": "bytes 0-9/10",
                },
                content=payload,
            )

        async with HttpxCoordinatorAdapter(
            "https://coord.example.com",
            presigned_transport=httpx.MockTransport(_cookie_handler),
            presigned_dns_resolver=lambda _h, _p: ["93.184.216.34"],
        ) as adapter:
            got1 = await adapter.download_presigned_range(
                "https://acct.r2.example.com/world/p.phpack",
                0,
                9,
                expected_hash=h,
                flags=BLOB_FLAG_RAW,
                raw_len=10,
            )
            assert got1 == payload
            assert adapter._presigned_client is not None
            assert len(adapter._presigned_client.cookies.jar) == 0
            got2 = await adapter.download_presigned_range(
                "https://acct.r2.example.com/world/p.phpack",
                0,
                9,
                expected_hash=h,
                flags=BLOB_FLAG_RAW,
                raw_len=10,
            )
            assert got2 == payload
            assert seen_cookie_headers == [None, None]
            assert len(adapter._presigned_client.cookies.jar) == 0

    async def test_codec1_zlib_level9_fallback_in_wave_and_large_mca_sync(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from peerhost.shared.anvil import MAX_INLINE_PAYLOAD_BYTES

        raw_nbt = b"\x0a\x00\x00" + (b"compressible-nbt-" * 300) + b"\x00"
        raw_h = blake3_bytes(raw_nbt)
        z9 = zlib.compress(raw_nbt, level=9)
        assert len(z9) < MAX_INLINE_PAYLOAD_BYTES

        # Simulate isal level-3 returning > MAX_INLINE_PAYLOAD_BYTES while stdlib level-9 fits!
        monkeypatch.setattr(
            sync_mod,
            "encode_anvil_chunk_zlib",
            lambda _data, level=6: b"x" * (MAX_INLINE_PAYLOAD_BYTES + 1),
        )

        # Case 1: Regular wave sync path (small .mca <= sync_ram_budget_bytes)
        w1 = tmp_path / "wave_world"
        w1.mkdir()
        coord1 = FakeScalingCoordinator()
        coord1.blobs[raw_h] = raw_nbt
        spec1 = SnapshotFileSpec(
            path="region/r.0.0.mca",
            mode="anvil_mca",
            size_bytes=16_384,
            blake3_hex=blake3_bytes(b"wave"),
            chunks=[
                SnapshotChunkSpec(
                    slot_idx=0,
                    compression_type=COMPRESSION_ZLIB,
                    timestamp_sec=100,
                    payload_size=len(z9),
                    blob_hash=raw_h,
                    codec=BLOB_CODEC_CANONICAL_NBT,
                    raw_size=len(raw_nbt),
                )
            ],
        )
        detail1 = SnapshotDetailResponse(
            summary=_make_summary(rev=1, file_count=1, total_bytes=16_384),
            files=[spec1],
        )
        eng1 = SyncEngine(coord1, w1, retry_base_delay_seconds=0.0)
        rep1 = await eng1.sync_from_snapshot(detail1, cold_clone_fallback=False)
        assert rep1.success is True
        parsed1 = split_mca_chunks((w1 / "region" / "r.0.0.mca").read_bytes())
        assert decode_anvil_chunk_nbt(
            parsed1.occupied_slots[0].compression_type,
            parsed1.blobs[parsed1.occupied_slots[0].blob_hash],
        ) == raw_nbt

        # Case 2: Large streaming _sync_large_mca_file path (budget < spec.size_bytes)
        w2 = tmp_path / "large_world"
        w2.mkdir()
        coord2 = FakeScalingCoordinator()
        coord2.blobs[raw_h] = raw_nbt
        spec2 = SnapshotFileSpec(
            path="region/r.0.0.mca",
            mode="anvil_mca",
            size_bytes=131_072,
            blake3_hex=blake3_bytes(b"large"),
            chunks=[
                SnapshotChunkSpec(
                    slot_idx=0,
                    compression_type=COMPRESSION_ZLIB,
                    timestamp_sec=200,
                    payload_size=len(z9),
                    blob_hash=raw_h,
                    codec=BLOB_CODEC_CANONICAL_NBT,
                    raw_size=len(raw_nbt),
                )
            ],
        )
        detail2 = SnapshotDetailResponse(
            summary=_make_summary(rev=1, file_count=1, total_bytes=131_072),
            files=[spec2],
        )
        eng2 = SyncEngine(
            coord2,
            w2,
            retry_base_delay_seconds=0.0,
            sync_ram_budget_bytes=64 * 1024,
        )
        rep2 = await eng2.sync_from_snapshot(detail2, cold_clone_fallback=False)
        assert rep2.success is True
        parsed2 = split_mca_chunks((w2 / "region" / "r.0.0.mca").read_bytes())
        assert decode_anvil_chunk_nbt(
            parsed2.occupied_slots[0].compression_type,
            parsed2.blobs[parsed2.occupied_slots[0].blob_hash],
        ) == raw_nbt

    async def test_sync_cache_invalidation_tar_overhead_and_commit_close_on_oserror(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from peerhost.shared.policy import DEFAULT_SYNC_POLICY

        # 1. invalidate_snapshot_cache clears _snapshot_meta_cache.
        w = tmp_path / "world"
        w.mkdir()
        coord = FakeScalingCoordinator()
        d = b"hello-cache"
        h = blake3_bytes(d)
        coord.blobs[h] = d
        spec = SnapshotFileSpec(
            path="level.dat", mode="whole", size_bytes=len(d), blake3_hex=h, blob_hash=h
        )
        detail = SnapshotDetailResponse(
            summary=_make_summary(rev=1, file_count=1, total_bytes=len(d)),
            files=[spec],
        )
        eng = SyncEngine(coord, w, retry_base_delay_seconds=0.0)
        assert (await eng.sync_from_snapshot(detail, cold_clone_fallback=False)).success is True
        assert eng.get_snapshot_meta("level.dat") is not None
        eng.invalidate_snapshot_cache()
        assert eng.get_snapshot_meta("level.dat") is None

        # 2. Cold-clone pre-download cap accounts for POSIX tar overhead (len(specs)*1024 + 1024).
        w_cc = tmp_path / "cold"
        w_cc.mkdir()
        coord_cc = FakeScalingCoordinator()
        coord_cc.blobs[h] = d
        eng_cc = SyncEngine(
            coord_cc,
            w_cc,
            retry_base_delay_seconds=0.0,
            # File is 11 bytes, tar overhead for 1 file is 2048 -> estimated_total = 2059 > 500!
            max_cold_archive_bytes=500,
        )
        cold_res = await eng_cc._sync_via_cold_archive(
            coord_cc,
            DEFAULT_SYNC_POLICY,
            rev=1,
            cache_dir=None,
            token=None,
            phase_name="Sync",
            snapshot_detail=detail,
        )
        assert cold_res is None

        # 3. _commit_large closes final_out even when os.fsync raises OSError (ENOSPC).
        w_err = tmp_path / "err_world"
        w_err.mkdir()
        big = b"Z" * (128 * 1024)
        fsplit = split_fixed_blocks(big, block_size=FIXED_64K_BLOCK_BYTES)
        coord_err = FakeScalingCoordinator()
        for bh, blk in fsplit.blobs.items():
            coord_err.blobs[bh] = blk
        big_spec = SnapshotFileSpec(
            path="data/big.bin",
            mode="fixed_64k",
            size_bytes=len(big),
            blake3_hex=blake3_bytes(big),
            chunks=[
                SnapshotChunkSpec(
                    slot_idx=i,
                    payload_size=len(fsplit.blobs[bh]),
                    blob_hash=bh,
                )
                for i, bh in enumerate(fsplit.block_hashes)
            ],
        )
        detail_err = SnapshotDetailResponse(
            summary=_make_summary(rev=1, file_count=1, total_bytes=len(big)),
            files=[big_spec],
        )
        opened_handles: list[Any] = []
        orig_fdopen = os.fdopen

        def _track_fdopen(fd: int, *args: Any, **kwargs: Any) -> Any:
            fh = orig_fdopen(fd, *args, **kwargs)
            opened_handles.append(fh)
            return fh

        def _fail_fsync(_fd: int) -> None:
            raise OSError("simulated ENOSPC")

        monkeypatch.setattr(sync_mod.os, "fdopen", _track_fdopen)
        monkeypatch.setattr(sync_mod.os, "fsync", _fail_fsync)
        eng_err = SyncEngine(
            coord_err,
            w_err,
            retry_base_delay_seconds=0.0,
            sync_ram_budget_bytes=64 * 1024,
        )
        rep_err = await eng_err.sync_from_snapshot(detail_err, cold_clone_fallback=False)
        assert rep_err.success is False
        assert len(opened_handles) >= 1
        assert all(hnd.closed for hnd in opened_handles)

    async def test_ws_control_and_client_app_clamp_local_world_mb_backward_clock_and_v2_clear(
        self, tmp_path: Path
    ) -> None:
        from peerhost.shared.protocol import MAX_PEER_DISK_MB

        # 1. collect_local_metrics & WsControlClient.update_state clamp to MAX_PEER_DISK_MB.
        m = collect_local_metrics(local_world_mb=MAX_PEER_DISK_MB + 50_000)
        assert m.local_world_mb == MAX_PEER_DISK_MB

        ws = WsControlClient("https://coord.example.com", "peer-1")
        ws.update_state(local_world_mb=MAX_PEER_DISK_MB + 999)
        assert ws._local_world_mb == MAX_PEER_DISK_MB

        # Passing local_world_mb=None explicitly clears tracked value!
        ws.update_state(local_world_mb=None)
        assert ws._local_world_mb is None

        # 2. Backward clock in _cached_local_world_mb must refresh instead of returning stale cache!
        w_dir = tmp_path / "clock_world"
        w_dir.mkdir()
        (w_dir / "a.bin").write_bytes(b"0" * (2 * 1024 * 1024))
        ws_mod._WORLD_SIZE_CACHE.clear()
        now_box = [1000.0]
        assert ws_mod._cached_local_world_mb(w_dir, ttl_seconds=60.0, clock=lambda: now_box[0]) == 2
        (w_dir / "b.bin").write_bytes(b"1" * (2 * 1024 * 1024))
        # Jump clock backward -> (now - cached[0]) < 0 -> MUST refresh to 4 MiB!
        now_box[0] = 500.0
        assert ws_mod._cached_local_world_mb(w_dir, ttl_seconds=60.0, clock=lambda: now_box[0]) == 4

        # 3. ClientApp.sync_world clears local_world_mb on v2 fallback instead of keeping stale v3!
        settings = ClientSettings(
            server_url="https://coord.example.com",
            host_id="peer-fallback",
            base_dir=tmp_path / "app_base",
            watch_dir=tmp_path / "app_base" / "world",
            cache_dir=tmp_path / "app_base" / "cache",
            runtime_dir=tmp_path / "app_base" / "runtime",
            delta_sync_enabled=True,
        )
        (tmp_path / "app_base" / "world").mkdir(parents=True)
        coord = FakeScalingCoordinator(files={"level.dat": b"v2-level"})
        coord.get_snapshot_error = NotFoundError("no snapshots yet", status_code=404)
        coord.delta_error = NotFoundError("no deltas", status_code=404)
        app = ClientApp(
            settings,
            coordinator=coord,
            tunnel_manager=_FakeTunnelManager(),  # type: ignore[arg-type]
            ui=_make_ui(),
            cleanup_orphans_on_start=False,
        )
        ws_app = WsControlClient(settings.server_url, settings.host_id)
        ws_app.update_state(local_world_mb=4096)
        app._ws_client = ws_app
        # Simulate stale v3 state left on sync_engine before v2 fallback happens.
        app._sync_engine._last_snapshot_rev = 5
        app._sync_engine._last_snapshot_detail = SnapshotDetailResponse(
            summary=_make_summary(rev=5, file_count=1, total_bytes=4096 * 1024 * 1024),
            files=[],
        )
        rep = await app.sync_world()
        assert rep.success is True
        assert app._sync_engine.last_sync_used_v2_fallback is True
        assert ws_app._local_world_mb is None

