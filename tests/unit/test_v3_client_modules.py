"""Unit tests for Wave 4A v3 client modules (Phase 1-3).

Covers:
- ClientSettings v3 defaulted fields, PEERHOST_* env stripping, secret masking
- api_client PHB1 encode/decode + decompression bomb/junk guards, 429/409-EPOCH_STALE/408,
  HTTP/2 conditional config & keepalive limits, Content-Length, ETag/304, SSE stream_events
- game_server anchored Paper/Vanilla/Fabric/MC 26.3+ save regex rejecting chat spoofs,
  fast-exit race vs save_timeout, stdin save helpers, cached java -version, on_stdout_line
- tunnel rathole/frp 0o600 temp TOML generation, TOML injection rejection, cleanup, none no-op
- snapshot SnapshotManager pre-flight before save-off, shielded save-on on error/cancel,
  Windows NTFS stale mtime .mca 8 KiB header check, racy-second guard, malformed .mca fallback,
  MC-3208 retry, zstd rules (skip zlib type 2), mass-delete guard, EpochStaleError backup
- ws_control WsControlClient zero query secrets, first-frame auth, asymmetric T_local timeout,
  fail-closed allow_remote_console=False, epoch/role/command validation, 404 HTTP fallback
- standby StandbyManager byte-for-byte LocalControlServer HMAC verification, flat JSON rules,
  ensure_warm_or_fallback, zero -XX:AOTCache
"""

from __future__ import annotations

import asyncio
import email.utils
import hashlib
import hmac
import inspect
import io
import json
import os
import stat
import struct
import sys
import time
import tomllib
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock

import httpx
import pytest
import zstandard as zstd

from peerhost.client import api_client, config, game_server, snapshot, standby, tunnel, ws_control
from peerhost.client.api_client import (
    PHB1_FRAME_STRUCT,
    PHB1_HEADER_STRUCT,
    ConflictError,
    CoordinatorPort,
    DeltaCoordinatorPort,
    EpochStaleError,
    HttpxCoordinatorAdapter,
    IntegrityError,
    NetworkError,
    PayloadTooLargeError,
    RateLimitedError,
    decode_blob_batch,
    encode_blob_batch,
)
from peerhost.client.config import ClientSettings
from peerhost.client.game_server import (
    _WORLD_SAVED_LOG_RE,
    GameServerManager,
    build_java_command,
    clear_java_verify_cache,
    verify_java_executable,
)
from peerhost.client.snapshot import (
    MassDeleteGuardError,
    SnapshotDiskSpaceError,
    SnapshotManager,
    VolatileFileMutationError,
    is_compressible_text_path,
    is_volatile_mc3208_path,
)
from peerhost.client.standby import (
    HEADER_NONCE,
    HEADER_SIGNATURE,
    HEADER_TIMESTAMP,
    STANDBY_SECRET_ENV,
    StandbyError,
    StandbyManager,
    build_standby_hmac_headers,
    generate_standby_secret,
)
from peerhost.client.tunnel import (
    ClientTunnelManager,
    render_frpc_toml,
    render_rathole_client_toml,
)
from peerhost.client.ws_control import (
    WsControlClient,
    build_ws_control_url,
    collect_local_metrics,
)
from peerhost.shared.anvil import (
    COMPRESSION_GZIP,
    COMPRESSION_LZ4,
    COMPRESSION_UNCOMPRESSED,
    COMPRESSION_ZLIB,
    SECTOR_BYTES,
    SLOT_COUNT,
    ChunkSlot,
    assemble_mca,
)
from peerhost.shared.files import EMPTY_BLAKE3, blake3_bytes, sha256_bytes, sha256_file
from peerhost.shared.process import sanitized_subprocess_env
from peerhost.shared.protocol import (
    BLOB_BATCH_CONTENT_TYPE,
    BLOB_BATCH_MAGIC,
    BLOB_BATCH_VERSION,
    BLOB_FLAG_RAW,
    BLOB_FLAG_ZSTD,
    EPOCH_HEADER,
    BlobBatchUploadResponse,
    BlobsMissingResponse,
    FileUploadResponse,
    SessionClaimResponse,
    SessionHeartbeatResponse,
    SessionStatusResponse,
    SessionTimestamps,
    SnapshotCommitRequest,
    SnapshotDetailResponse,
    SnapshotFileSpec,
    SnapshotSummary,
    WorldManifestResponse,
    WorldSyncConfigResponse,
)


def _write_exec_script(directory: Path, name: str, body: str) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / name
    path.write_text(f"#!{sys.executable}\n{body}", encoding="utf-8")
    path.chmod(0o755)
    return path


def _make_world_config() -> WorldSyncConfigResponse:
    return WorldSyncConfigResponse(
        restricted=["server.jar"],
        ignored=["*.tmp"],
        readonly=["libraries/*"],
        jvm_min_memory="512M",
        jvm_max_memory="1G",
        server_jar="server.jar",
    )


def _make_mca_bytes(chunks: dict[int, tuple[int, int, bytes]]) -> bytes:
    """Build a valid compacted Anvil .mca buffer from ``{slot_idx: (comp_type, ts, payload)}``."""
    blobs: dict[str, bytes] = {}
    slots: list[ChunkSlot | None] = [None] * SLOT_COUNT
    for slot_idx, (comp_type, ts, payload) in chunks.items():
        digest = blake3_bytes(payload) if payload else EMPTY_BLAKE3
        if payload:
            blobs[digest] = payload
        slots[slot_idx] = ChunkSlot(
            slot_idx=slot_idx,
            compression_type=comp_type,
            timestamp=ts,
            blob_hash=digest,
            payload_size=len(payload),
        )
    return assemble_mca(slots, lambda h: blobs[h])


# ---------------------------------------------------------------------------
# 1. ClientSettings v3 fields & secret hygiene
# ---------------------------------------------------------------------------


class TestV3ClientSettings:
    def test_defaults_and_fail_closed_flags(self, tmp_path: Path) -> None:
        settings = ClientSettings.load(base_dir=tmp_path, server_url="https://coord.example.com")
        assert settings.delta_sync_enabled is True
        assert settings.snapshot_interval_seconds == 60
        assert settings.snapshot_disk_margin_mb == 256
        assert settings.upload_batch_target_bytes == 32 * 1024 * 1024
        assert settings.download_max_retries == 3
        assert settings.use_http2 is True
        assert settings.keepalive_expiry_seconds == 60.0
        assert settings.rcon_enabled is False
        assert settings.rcon_host == "127.0.0.1"
        assert settings.rcon_port == 25575
        assert settings.rcon_password == ""

        assert settings.ws_enabled is True
        assert settings.ws_heartbeat_interval == 1.0
        assert settings.ws_local_lease_timeout == 4.0
        assert settings.ws_local_lease_timeout < 5.0
        assert settings.opt_in_host is True
        assert settings.reported_upload_mbps == 20.0
        assert settings.allow_remote_console is False
        assert settings.tunnel_provider == "frp"
        assert settings.tunnel_server_addr == ""
        assert settings.tunnel_auth_token == ""
        assert settings.rathole_remote_public_key == ""
        assert settings.tunnel_bin_sha256 is None

        assert settings.frp_tls_trusted_ca_file == ""
        assert settings.standby_mode == "off"
        assert settings.standby_control_port == 25590
        assert settings.standby_dummy_world == "peerhost_void_standby"

    def test_secrets_masked_and_stripped_by_sanitized_env(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        monkeypatch.setenv("PEERHOST_RCON_PASSWORD", "super-rcon-secret-123")
        monkeypatch.setenv("PEERHOST_TUNNEL_AUTH_TOKEN", "super-tunnel-tok-456")
        monkeypatch.setenv("PEERHOST_RATHOLE_REMOTE_PUBLIC_KEY", "noise-pubkey-789")
        monkeypatch.setenv("PEERHOST_STANDBY_SECRET", "a" * 64)
        monkeypatch.setenv("PEERHOST_TUNNEL_PROVIDER", "FRP")
        monkeypatch.setenv("PEERHOST_STANDBY_MODE", "HOT_PAPER")
        monkeypatch.setenv("PEERHOST_TUNNEL_BIN_SHA256", "")

        settings = ClientSettings.load(base_dir=tmp_path, server_url="https://coord.example.com")
        assert settings.rcon_password == "super-rcon-secret-123"
        assert settings.tunnel_auth_token == "super-tunnel-tok-456"
        assert settings.rathole_remote_public_key == "noise-pubkey-789"
        assert settings.tunnel_provider == "frp"
        assert settings.standby_mode == "hot_paper"
        assert settings.tunnel_bin_sha256 is None

        rendered = repr(settings)
        assert "super-rcon-secret-123" not in rendered
        assert "super-tunnel-tok-456" not in rendered
        assert "noise-pubkey-789" not in rendered

        child_env = sanitized_subprocess_env()
        for key in (
            "PEERHOST_RCON_PASSWORD",
            "PEERHOST_TUNNEL_AUTH_TOKEN",
            "PEERHOST_RATHOLE_REMOTE_PUBLIC_KEY",
            "PEERHOST_STANDBY_SECRET",
        ):
            assert key not in child_env

    def test_invalid_tunnel_pin_and_dummy_world_rejected(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError, match="SHA-256"):
            ClientSettings.load(
                base_dir=tmp_path,
                server_url="https://coord.example.com",
                tunnel_bin_sha256="not-a-hash",
            )
        with pytest.raises(ValueError, match="standby_dummy_world"):
            ClientSettings.load(
                base_dir=tmp_path,
                server_url="https://coord.example.com",
                standby_dummy_world="../escape",
            )
        assert "AOTCache" not in inspect.getsource(config)
        assert "AOTCache" not in inspect.getsource(standby)


# ---------------------------------------------------------------------------
# 2. api_client: PHB1, status mapping, HTTP/2 & keepalive, v3 endpoints, SSE
# ---------------------------------------------------------------------------


class TestV3ApiClient:
    def test_protocol_hierarchy_and_exception_inheritance(self) -> None:
        assert issubclass(EpochStaleError, ConflictError)
        assert issubclass(RateLimitedError, api_client.CoordinatorError)
        adapter = HttpxCoordinatorAdapter("https://coord.example.com")
        assert isinstance(adapter, CoordinatorPort)
        assert isinstance(adapter, DeltaCoordinatorPort)
        assert "upload_blob_batch" not in dir(CoordinatorPort)

    def test_phb1_roundtrip_empty_raw_and_zstd(self) -> None:
        empty_wire = encode_blob_batch([])
        assert empty_wire == PHB1_HEADER_STRUCT.pack(BLOB_BATCH_MAGIC, BLOB_BATCH_VERSION, 0, 0)
        assert decode_blob_batch(empty_wire) == []

        raw_a = b"raw-binary-chunk-\x00\x01\x02"
        raw_b = (b'{"level":"overworld","players":["steve"]}\n') * 50
        hash_a = blake3_bytes(raw_a)
        hash_b = blake3_bytes(raw_b)

        wire = encode_blob_batch([(hash_a, raw_a, False), (hash_b, raw_b, True)])
        assert len(wire) < len(raw_a) + len(raw_b)
        decoded = decode_blob_batch(wire)
        assert decoded == [(hash_a, raw_a), (hash_b, raw_b)]

        # Confirm exact frame flags emitted: first RAW, second ZSTD.
        f1_flags, _, f1_len = PHB1_FRAME_STRUCT.unpack_from(wire, PHB1_HEADER_STRUCT.size)
        assert f1_flags == BLOB_FLAG_RAW
        f2_flags, _, _ = PHB1_FRAME_STRUCT.unpack_from(
            wire, PHB1_HEADER_STRUCT.size + PHB1_FRAME_STRUCT.size + f1_len
        )
        assert f2_flags == BLOB_FLAG_ZSTD

    def test_phb1_security_and_bomb_guards(self) -> None:
        sample = b"hello peerhost"
        h = blake3_bytes(sample)

        # Bad magic / version / non-zero header flags
        with pytest.raises(IntegrityError, match="magic"):
            decode_blob_batch(b"NOPE\x01\x00\x00\x00")
        with pytest.raises(IntegrityError, match="version"):
            decode_blob_batch(PHB1_HEADER_STRUCT.pack(b"PHB1", 2, 0, 0))
        with pytest.raises(IntegrityError, match="non-zero"):
            decode_blob_batch(PHB1_HEADER_STRUCT.pack(b"PHB1", 1, 1, 0))
        with pytest.raises(IntegrityError, match="Truncated"):
            decode_blob_batch(b"PHB1")

        # Reserved flag 0xFE rejected
        bad_flag_wire = (
            PHB1_HEADER_STRUCT.pack(b"PHB1", 1, 0, 0)
            + PHB1_FRAME_STRUCT.pack(0xFE, bytes.fromhex(h), len(sample))
            + sample
        )
        with pytest.raises(IntegrityError, match="flags"):
            decode_blob_batch(bad_flag_wire)

        # BLAKE3 digest mismatch rejected
        wrong_hash_wire = (
            PHB1_HEADER_STRUCT.pack(b"PHB1", 1, 0, 0)
            + PHB1_FRAME_STRUCT.pack(BLOB_FLAG_RAW, bytes.fromhex("0" * 64), len(sample))
            + sample
        )
        with pytest.raises(IntegrityError, match="BLAKE3 mismatch"):
            decode_blob_batch(wrong_hash_wire)

        # Trailing junk inside wire_len after valid zstd frame rejected
        comp = zstd.ZstdCompressor(level=3).compress(sample)
        junk = comp + b"\x99"
        junk_wire = (
            PHB1_HEADER_STRUCT.pack(b"PHB1", 1, 0, 0)
            + PHB1_FRAME_STRUCT.pack(BLOB_FLAG_ZSTD, bytes.fromhex(h), len(junk))
            + junk
        )
        with pytest.raises(IntegrityError, match="(?i)trailing"):
            decode_blob_batch(junk_wire)

        # Concatenated second zstd frame rejected (read_across_frames=False)
        two_frames = comp + comp
        two_wire = (
            PHB1_HEADER_STRUCT.pack(b"PHB1", 1, 0, 0)
            + PHB1_FRAME_STRUCT.pack(
                BLOB_FLAG_ZSTD,
                bytes.fromhex(blake3_bytes(sample + sample)),
                len(two_frames),
            )
            + two_frames
        )
        with pytest.raises(IntegrityError, match="(?i)trailing"):
            decode_blob_batch(two_wire)

        # Truncated zstd frame rejected
        trunc = comp[:-2]
        trunc_wire = (
            PHB1_HEADER_STRUCT.pack(b"PHB1", 1, 0, 0)
            + PHB1_FRAME_STRUCT.pack(BLOB_FLAG_ZSTD, bytes.fromhex(h), len(trunc))
            + trunc
        )
        with pytest.raises(IntegrityError):
            decode_blob_batch(trunc_wire)

        # Known-size zstd bomb (2 MiB zeros -> ~100 bytes wire, ratio >> 100x and > 64 KiB floor)
        bomb_raw = b"\x00" * (2 * 1024 * 1024)
        bomb_hash = blake3_bytes(bomb_raw)
        bomb_comp = zstd.ZstdCompressor(level=3).compress(bomb_raw)
        bomb_wire = (
            PHB1_HEADER_STRUCT.pack(b"PHB1", 1, 0, 0)
            + PHB1_FRAME_STRUCT.pack(BLOB_FLAG_ZSTD, bytes.fromhex(bomb_hash), len(bomb_comp))
            + bomb_comp
        )
        with pytest.raises(IntegrityError, match="ratio"):
            decode_blob_batch(bomb_wire)

        # Unknown content-size zstd bomb (write_content_size=False) also blocked without OOM!
        c_nosz = zstd.ZstdCompressor(level=3, write_content_size=False)
        chunker = c_nosz.chunker()
        bomb_nosz = b"".join(list(chunker.compress(bomb_raw)) + list(chunker.finish()))
        assert zstd.get_frame_parameters(bomb_nosz).content_size == zstd.CONTENTSIZE_UNKNOWN
        bomb_nosz_wire = (
            PHB1_HEADER_STRUCT.pack(b"PHB1", 1, 0, 0)
            + PHB1_FRAME_STRUCT.pack(BLOB_FLAG_ZSTD, bytes.fromhex(bomb_hash), len(bomb_nosz))
            + bomb_nosz
        )
        with pytest.raises(IntegrityError, match="ratio"):
            decode_blob_batch(bomb_nosz_wire)

        # Wire & raw caps enforced
        good_wire = encode_blob_batch([(h, sample, False)])
        with pytest.raises(PayloadTooLargeError):
            decode_blob_batch(good_wire, max_wire_bytes=len(good_wire) - 1)
        with pytest.raises(PayloadTooLargeError):
            decode_blob_batch(good_wire, max_raw_bytes=len(sample) - 1)

    async def test_status_mapping_429_409_epoch_stale_and_408(self) -> None:
        future_date = email.utils.format_datetime(datetime.now(UTC) + timedelta(seconds=12))
        case = {"mode": "429_num"}

        def handler(_req: httpx.Request) -> httpx.Response:
            mode = case["mode"]
            if mode == "429_num":
                return httpx.Response(429, headers={"Retry-After": "4.5"}, json={"detail": "slow"})
            if mode == "429_date":
                return httpx.Response(429, headers={"Retry-After": future_date}, text="slow")
            if mode == "429_bad":
                return httpx.Response(429, headers={"Retry-After": "bogus"}, text="slow")
            if mode == "409_stale_top":
                return httpx.Response(409, json={"code": "EPOCH_STALE", "current_epoch": 7})
            if mode == "409_stale_nested":
                return httpx.Response(
                    409,
                    json={"detail": {"code": "EPOCH_STALE", "current_epoch": 11}},
                )
            if mode == "409_plain":
                return httpx.Response(409, json={"detail": "Already locked"})
            if mode == "408":
                return httpx.Response(408, json={"detail": "Request timeout"})
            return httpx.Response(200, json={"is_locked": False, "host_id": None})

        async with HttpxCoordinatorAdapter(
            "https://coord.example.com",
            transport=httpx.MockTransport(handler),
        ) as adapter:
            with pytest.raises(RateLimitedError) as exc_num:
                await adapter.get_session_status()
            assert exc_num.value.retry_after == pytest.approx(4.5)

            case["mode"] = "429_date"
            with pytest.raises(RateLimitedError) as exc_date:
                await adapter.get_session_status()
            assert exc_date.value.retry_after is not None
            assert 1.0 <= exc_date.value.retry_after <= 20.0

            case["mode"] = "429_bad"
            with pytest.raises(RateLimitedError) as exc_bad:
                await adapter.get_session_status()
            assert exc_bad.value.retry_after is None

            case["mode"] = "409_stale_top"
            with pytest.raises(EpochStaleError) as exc_top:
                await adapter.get_session_status()
            assert isinstance(exc_top.value, ConflictError)
            assert exc_top.value.current_epoch == 7

            case["mode"] = "409_stale_nested"
            with pytest.raises(EpochStaleError) as exc_nested:
                await adapter.get_session_status()
            assert exc_nested.value.current_epoch == 11

            case["mode"] = "409_plain"
            with pytest.raises(ConflictError) as exc_plain:
                await adapter.get_session_status()
            assert not isinstance(exc_plain.value, EpochStaleError)

            case["mode"] = "408"
            with pytest.raises(NetworkError) as exc_408:
                await adapter.get_session_status()
            assert exc_408.value.status_code == 408

    async def test_http2_fallback_and_keepalive_limits(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        # Custom transport forces http2=False cleanly.
        async with HttpxCoordinatorAdapter(
            "https://coord.example.com",
            transport=httpx.MockTransport(lambda _r: httpx.Response(200)),
        ) as adapter_mock:
            assert adapter_mock.http2_active is False
            assert adapter_mock.limits.max_connections == 100
            assert adapter_mock.limits.max_keepalive_connections == 20
            assert adapter_mock.limits.keepalive_expiry == 60.0

        # Real pool with h2 present enables HTTP/2.
        async with HttpxCoordinatorAdapter("https://coord.example.com", use_http2=True) as a_h2:
            assert a_h2.http2_active is True

        # Missing h2 degrades gracefully to HTTP/1.1.
        monkeypatch.setattr(api_client, "_is_h2_available", lambda: False)
        async with HttpxCoordinatorAdapter("https://coord.example.com", use_http2=True) as a_no_h2:
            assert a_no_h2.http2_active is False

    async def test_v3_endpoints_content_length_etag_and_sse(self, tmp_path: Path) -> None:
        upload_file = tmp_path / "level.dat"
        payload = b"minecraft-level-data"
        upload_file.write_bytes(payload)
        blob_bytes = b"chunk-blob-payload"
        blob_hash = blake3_bytes(blob_bytes)
        seen: list[httpx.Request] = []

        summary_json = {
            "rev": 3,
            "parent_rev": 2,
            "host_epoch": 5,
            "host_id": "node-a",
            "tree_digest": blob_hash,
            "file_count": 1,
            "total_raw_bytes": len(blob_bytes),
            "created_at": "2026-12-08T00:00:00Z",
            "etag": '"snap-3"',
        }
        detail_json = {
            "summary": summary_json,
            "files": [
                {
                    "path": "region/r.0.0.mca",
                    "mode": "whole",
                    "size_bytes": len(blob_bytes),
                    "blake3_hex": blob_hash,
                    "blob_hash": blob_hash,
                }
            ],
        }

        def handler(req: httpx.Request) -> httpx.Response:
            seen.append(req)
            if req.method == "POST" and req.url.path == "/world/files/level.dat":
                assert req.headers.get("content-length") == str(len(payload))
                assert req.headers.get(EPOCH_HEADER.lower()) == "5"
                return httpx.Response(200, json={"message": "ok"})
            if req.method == "DELETE" and req.url.path == "/world/files/old.dat":
                assert req.headers.get(EPOCH_HEADER.lower()) == "5"
                return httpx.Response(204)
            if req.method == "POST" and req.url.path == "/world/blobs/missing":
                return httpx.Response(200, json={"missing": [blob_hash]})
            if req.method == "POST" and req.url.path == "/world/blobs/batch":
                assert req.headers.get("content-type") == BLOB_BATCH_CONTENT_TYPE
                assert req.headers.get(EPOCH_HEADER.lower()) == "5"
                items = decode_blob_batch(req.content)
                assert items == [(blob_hash, blob_bytes)]
                return httpx.Response(
                    200,
                    json={
                        "stored": 1,
                        "deduplicated": 0,
                        "stored_bytes": len(blob_bytes),
                        "wire_bytes": len(req.content),
                        "hashes": [blob_hash],
                    },
                )
            if req.method == "POST" and req.url.path == "/world/blobs/fetch":
                wire = encode_blob_batch([(blob_hash, blob_bytes, True)])
                return httpx.Response(
                    200,
                    headers={"Content-Type": BLOB_BATCH_CONTENT_TYPE},
                    content=wire,
                )
            if req.method == "POST" and req.url.path == "/world/snapshots":
                assert req.headers.get(EPOCH_HEADER.lower()) == "5"
                return httpx.Response(201, json=summary_json)
            if req.method == "GET" and req.url.path == "/world/snapshots/latest":
                if req.headers.get("if-none-match") == '"snap-3"':
                    return httpx.Response(304, headers={"ETag": '"snap-3"'})
                return httpx.Response(200, headers={"ETag": '"snap-3"'}, json=detail_json)
            if req.method == "GET" and req.url.path == "/world/manifest":
                if req.headers.get("if-none-match") == '"m-1"':
                    return httpx.Response(304, headers={"ETag": '"m-1"'})
                return httpx.Response(
                    200,
                    headers={"ETag": '"m-1"'},
                    json={"files": [], "total_files": 0, "total_size": 0},
                )
            if req.method == "GET" and req.url.path == "/world/snapshots/3/archive":
                return httpx.Response(200, content=b"zstd-tar-bytes")
            if req.method == "GET" and req.url.path == "/world/events":
                assert req.headers.get("last-event-id") == "41"
                sse_body = (
                    ": keepalive\n"
                    "id: 42\n"
                    "event: snapshot_committed\n"
                    'data: {"rev":3}\n'
                    "\n"
                    "id: 43\n"
                    "data: line1\n"
                    "data: line2\n"
                    "\n"
                )
                return httpx.Response(
                    200,
                    headers={"Content-Type": "text/event-stream"},
                    text=sse_body,
                )
            raise AssertionError(f"Unexpected request: {req.method} {req.url}")

        async with HttpxCoordinatorAdapter(
            "https://coord.example.com",
            transport=httpx.MockTransport(handler),
        ) as adapter:
            await adapter.upload_world_file(
                "level.dat", upload_file, sha256_bytes(payload), "tok", expected_epoch=5
            )
            await adapter.delete_world_file("old.dat", "tok", expected_epoch=5)
            miss = await adapter.find_missing_blobs([blob_hash], "tok")
            assert miss.missing == [blob_hash]
            up = await adapter.upload_blob_batch(
                [(blob_hash, blob_bytes, False)], "tok", expected_epoch=5
            )
            assert up.stored == 1
            fetched = await adapter.fetch_blob_batch([blob_hash], zstd_hashes=[blob_hash])
            assert fetched == {blob_hash: blob_bytes}
            committed = await adapter.commit_snapshot(
                SnapshotCommitRequest(expected_epoch=5, base_rev=2), "tok"
            )
            assert committed.rev == 3

            detail, etag = await adapter.get_snapshot()
            assert detail is not None and detail.summary.rev == 3 and etag == '"snap-3"'
            detail_304, etag_304 = await adapter.get_snapshot(if_none_match=etag)
            assert detail_304 is None and etag_304 == '"snap-3"'

            mf, m_etag = await adapter.get_world_manifest_cached()
            assert mf is not None and m_etag == '"m-1"'
            mf_304, m_etag_304 = await adapter.get_world_manifest_cached(if_none_match=m_etag)
            assert mf_304 is None and m_etag_304 == '"m-1"'

            buf = io.BytesIO()
            written = await adapter.download_cold_archive(buf, rev=3)
            assert written == len(b"zstd-tar-bytes")
            assert buf.getvalue() == b"zstd-tar-bytes"

            events = [ev async for ev in adapter.stream_events(last_event_id=41)]
            assert len(events) == 2
            assert events[0].id == "42"
            assert events[0].event == "snapshot_committed"
            assert events[0].data == '{"rev":3}'
            assert events[1].id == "43"
            assert events[1].event == "message"
            assert events[1].data == "line1\nline2"


# ---------------------------------------------------------------------------
# 3. game_server: anchored regex, fast-exit race, stdin save helpers, java cache
# ---------------------------------------------------------------------------


class TestV3GameServer:
    @pytest.mark.parametrize(
        "line",
        [
            "[Server thread/INFO]: All dimensions are saved",
            "[12:34:56] [Server thread/INFO]: All dimensions are saved",
            "[12:34:56] [Server thread/INFO]: ThreadedAnvilChunkStorage: All dimensions are saved",
            "[12:34:56] [Server thread/INFO]: ChunkMap: All dimensions are saved",
            "[12:34:56] [Server thread/INFO]: Saved the game",
            "[12:34:56] [Server thread/INFO]: Saved the world",
            "[12:34:56] [main/INFO]: Saved the game",
            "[12:34:56] [Server thread/INFO] [minecraft/MinecraftServer]: Saved the game",
            "[12:34:56] [Server thread/INFO]: System chat: Saved the game",
            "[12:34:56 INFO]: Saved the game",
            "[2026-12-08 12:34:56.123] [Server thread/INFO]: Saved the world",
        ],
    )
    def test_world_saved_regex_accepts_legit_formats(self, line: str) -> None:
        assert _WORLD_SAVED_LOG_RE.match(line) is not None

    @pytest.mark.parametrize(
        "line",
        [
            "<Player> Saved the game",
            "<Player> Saved the world",
            "<Player> All dimensions are saved",
            "[12:00:00] [Server thread/INFO]: <Player> Saved the game",
            "[12:00:00] [Server thread/INFO]: <Player> Saved the world",
            "[12:00:00] [Server thread/INFO]: [Not Secure] <Player> Saved the game",
            "[12:00:00] [Server thread/INFO]: [Server] Saved the game",
            "[12:00:00 INFO]: <Player> Saved the game",
            "[12:00:00 INFO]: [Server] Saved the game",
            "[12:00:00] [Async Chat Thread - #0/INFO]: Saved the game",
            "[12:00:00] [Server thread/INFO]: System chat: <Player> Saved the game",
            "[12:00:00] [Server thread/INFO]: Saved the game extra",
        ],
    )
    def test_world_saved_regex_rejects_chat_spoofs(self, line: str) -> None:
        assert _WORLD_SAVED_LOG_RE.match(line) is None

    async def test_stop_fast_exit_does_not_stall_on_save_timeout(self, tmp_path: Path) -> None:
        world_dir = tmp_path / "world"
        world_dir.mkdir()
        fake_java = _write_exec_script(
            tmp_path / "bin",
            "fake_java_fast_exit",
            """
import sys
sys.stdout.write('[12:00:00] [Server thread/INFO]: Done (0.1s)! For help, type "help"\\n')
sys.stdout.flush()
for line in sys.stdin:
    if line.strip() == "stop":
        sys.exit(0)
""",
        )
        mgr = GameServerManager(world_dir)
        assert await mgr.start(_make_world_config(), java_executable=str(fake_java)) is True
        await asyncio.wait_for(mgr.server_ready.wait(), timeout=3.0)

        t0 = time.monotonic()
        await mgr.stop(save_timeout=15.0, exit_timeout=5.0)
        elapsed = time.monotonic() - t0
        assert elapsed < 2.0, f"stop() stalled instead of racing proc.wait(): {elapsed:.2f}s"

    async def test_flush_save_via_stdin_and_stdout_callback_and_validation(
        self,
        tmp_path: Path,
    ) -> None:
        world_dir = tmp_path / "world"
        world_dir.mkdir()
        received_cmds_file = tmp_path / "cmds.log"
        fake_java = _write_exec_script(
            tmp_path / "bin",
            "fake_java_save",
            f"""
import sys
log_path = {str(received_cmds_file)!r}
sys.stdout.write('\\x1b[32m[12:00:00 INFO]: Done (0.1s)! For help, type "help"\\x1b[0m\\n')
sys.stdout.flush()
for line in sys.stdin:
    cmd = line.strip()
    with open(log_path, "a", encoding="utf-8") as fh:
        fh.write(cmd + "\\n")
    if cmd == "save-all flush":
        sys.stdout.write('[12:00:01] [Server thread/INFO]: System chat: Saved the game\\n')
        sys.stdout.flush()
    elif cmd == "stop":
        break
""",
        )
        forwarded: list[str] = []
        mgr = GameServerManager(world_dir, on_stdout_line=forwarded.append)
        assert await mgr.start(_make_world_config(), java_executable=str(fake_java)) is True
        try:
            await asyncio.wait_for(mgr.server_ready.wait(), timeout=3.0)
            assert any("\x1b" not in line and "Done" in line for line in forwarded)
            assert await mgr.save_off() is True
            assert await mgr.flush_save_via_stdin(timeout=5.0) is True
            assert await mgr.save_on() is True
            with pytest.raises(ValueError, match="control"):
                await mgr.send_command("say hi\nstop")
            with pytest.raises(ValueError, match="512"):
                await mgr.send_command("a" * 600)
        finally:
            await mgr.stop(save_timeout=2.0, exit_timeout=2.0)

        cmds = received_cmds_file.read_text(encoding="utf-8").splitlines()
        assert cmds[:3] == ["save-off", "save-all flush", "save-on"]

    async def test_verify_java_executable_caches_by_stat(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        clear_java_verify_cache()
        fake_java = _write_exec_script(
            tmp_path / "bin",
            "fake_java_ver",
            """
import sys
sys.stderr.write('openjdk version "21.0.5"\\n')
sys.exit(0)
""",
        )
        calls = 0
        real_exec = asyncio.create_subprocess_exec

        async def counting_exec(*args: Any, **kwargs: Any) -> Any:
            nonlocal calls
            calls += 1
            return await real_exec(*args, **kwargs)

        monkeypatch.setattr(game_server.asyncio, "create_subprocess_exec", counting_exec)
        assert await verify_java_executable(str(fake_java)) is True
        assert await verify_java_executable(str(fake_java)) is True
        assert calls == 1

        # Changing file size/content invalidates cache key.
        fake_java.write_text(fake_java.read_text(encoding="utf-8") + "\n# bump\n", encoding="utf-8")
        fake_java.chmod(0o755)
        assert await verify_java_executable(str(fake_java)) is True
        assert calls == 2


# ---------------------------------------------------------------------------
# 4. tunnel: rathole, frp, none, 0o600 TOML, injection guard, cleanup
# ---------------------------------------------------------------------------


class TestV3TunnelManager:
    def test_render_rathole_and_frpc_toml_valid_and_injection_guarded(self) -> None:
        rh = render_rathole_client_toml(
            remote_addr="vps.example.com:2333",
            remote_public_key="pubKeyBase64Value123456=",
            auth_token="tok-secret-abc",
            host_id="node-1",
            epoch=4,
            local_port=25565,
        )
        parsed_rh = tomllib.loads(rh)
        assert parsed_rh["client"]["remote_addr"] == "vps.example.com:2333"
        assert parsed_rh["client"]["heartbeat_timeout"] == 5
        assert parsed_rh["client"]["transport"]["noise"]["remote_public_key"] == (
            "pubKeyBase64Value123456="
        )
        svc = parsed_rh["client"]["services"]["slot-4"]
        assert svc["token"] == "tok-secret-abc"
        assert svc["local_addr"] == "127.0.0.1:25565"

        frp = render_frpc_toml(
            server_addr="198.51.100.10:7000",
            auth_token="frp-secret-xyz",
            host_id="node-2",
            epoch=9,
            slot_port=25609,
            local_port=25565,
        )
        parsed_frp = tomllib.loads(frp)
        assert parsed_frp["serverAddr"] == "198.51.100.10"
        assert parsed_frp["serverPort"] == 7000
        assert parsed_frp["auth"]["method"] == "token"
        assert parsed_frp["auth"]["additionalScopes"] == ["HeartBeats", "NewWorkConns"]
        assert parsed_frp["auth"]["token"] == "frp-secret-xyz"
        assert parsed_frp["transport"]["tls"]["enable"] is True
        assert parsed_frp["transport"]["heartbeatInterval"] == 2
        assert parsed_frp["transport"]["heartbeatTimeout"] == 5
        assert parsed_frp["proxies"][0] == {
            "name": "host-node-2-e9",
            "type": "tcp",
            "localIP": "127.0.0.1",
            "localPort": 25565,
            "remotePort": 25609,
        }

        for bad in ('a"b', "a\nb", "a\rb", "a[b", "a]b", "a\\b"):
            with pytest.raises(ValueError):
                render_rathole_client_toml(
                    remote_addr="vps.example.com:2333",
                    remote_public_key="validkey",
                    auth_token=bad,
                    host_id="node-1",
                    epoch=1,
                )
            with pytest.raises(ValueError):
                render_frpc_toml(
                    server_addr="vps.example.com:7000",
                    auth_token=bad,
                    host_id="node-1",
                    epoch=1,
                    slot_port=25601,
                )

    @pytest.mark.parametrize("provider", ["rathole", "frp"])
    async def test_rathole_and_frp_lifecycle_0600_toml_and_cleanup(
        self,
        tmp_path: Path,
        provider: str,
    ) -> None:
        world_dir = tmp_path / "world"
        world_dir.mkdir()
        cache_dir = tmp_path / "cache"
        args_file = tmp_path / f"{provider}_args.json"
        fake_bin = _write_exec_script(
            tmp_path / "bin",
            "rathole" if provider == "rathole" else "frpc",
            f"""
import json, sys, time
with open({str(args_file)!r}, "w", encoding="utf-8") as fh:
    json.dump(sys.argv[1:], fh)
while True:
    time.sleep(0.1)
""",
        )
        pin = sha256_file(fake_bin)
        ca_file = tmp_path / "ca.crt"
        ca_file.write_text(
            "-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n",
            encoding="utf-8",
        )
        mgr = ClientTunnelManager(
            world_dir,
            cache_dir=cache_dir,
            provider=provider,  # type: ignore[arg-type]
            binary_path=fake_bin,
            tunnel_bin_sha256=pin,
            server_addr="vps.example.com:2333",
            auth_token="shared-secret-token",
            rathole_remote_public_key="noise-pubkey-value",
            trusted_ca_file=ca_file if provider == "frp" else None,
            host_id="hostA",
            epoch=3,
            slot_port=25603,
            startup_grace_seconds=0.1,
        )
        # Participant mode is a clean no-op for non-cloudflared providers.
        assert await mgr.start_participant_mode() is True
        assert mgr.is_access_running() is False

        assert await mgr.start_host_mode() is True
        temp_cfg = mgr.active_temp_config_path
        assert temp_cfg is not None
        assert temp_cfg.is_file()
        assert not temp_cfg.is_relative_to(world_dir)
        assert temp_cfg.is_relative_to(cache_dir)
        if os.name == "posix":
            assert stat.S_IMODE(temp_cfg.stat().st_mode) == 0o600
        parsed = tomllib.loads(temp_cfg.read_text(encoding="utf-8"))
        assert parsed

        argv = json.loads(args_file.read_text(encoding="utf-8"))
        expected_argv = (
            ["--client", str(temp_cfg)] if provider == "rathole" else ["-c", str(temp_cfg)]
        )
        assert argv == expected_argv

        await mgr.stop_host()
        assert not temp_cfg.exists()

    async def test_tunnel_none_noop_and_cache_inside_world_rejected(self, tmp_path: Path) -> None:
        world_dir = tmp_path / "world"
        world_dir.mkdir()
        none_mgr = ClientTunnelManager(world_dir, provider="none")
        assert await none_mgr.start_host_mode() is True
        assert await none_mgr.start_participant_mode() is True
        assert none_mgr.is_host_running() is False
        assert none_mgr.is_access_running() is False
        await none_mgr.stop_all()

        fake_bin = _write_exec_script(tmp_path / "bin", "frpc", "import time; time.sleep(5)\n")
        bad_mgr = ClientTunnelManager(
            world_dir,
            cache_dir=world_dir / "nested-cache",
            provider="frp",
            binary_path=fake_bin,
            server_addr="vps.example.com:7000",
            auth_token="secret",
            startup_grace_seconds=0.05,
        )
        assert await bad_mgr.start_host_mode() is False
        assert list((world_dir).glob("**/*.toml")) == []

        # SHA-256 pin mismatch refuses launch.
        bad_pin = ClientTunnelManager(
            world_dir,
            cache_dir=tmp_path / "cache",
            provider="frp",
            binary_path=fake_bin,
            tunnel_bin_sha256="0" * 64,
            server_addr="vps.example.com:7000",
            auth_token="secret",
            startup_grace_seconds=0.05,
        )
        assert await bad_pin.start_host_mode() is False
        assert tunnel.ClientTunnelManager is ClientTunnelManager


# ---------------------------------------------------------------------------
# 5. snapshot: SnapshotManager
# ---------------------------------------------------------------------------


class _FakeDeltaCoordinator:
    def __init__(self) -> None:
        self.blobs: dict[str, bytes] = {}
        self.uploaded_items: list[tuple[str, bytes, bool]] = []
        self.batch_sizes: list[int] = []
        self.commits: list[SnapshotCommitRequest] = []
        self.rev = 0
        self.probe_error: Exception | None = None
        self.upload_error: Exception | None = None
        self.commit_error: Exception | None = None

    async def open(self) -> None: ...
    async def close(self) -> None: ...
    async def __aenter__(self) -> _FakeDeltaCoordinator:
        return self

    async def __aexit__(self, *_: object) -> None: ...
    async def claim_session(self, host_id: str) -> SessionClaimResponse:
        return SessionClaimResponse(token="t", heartbeat_interval=10, lock_timeout=30)

    async def heartbeat(self, token: str) -> SessionHeartbeatResponse:
        return SessionHeartbeatResponse(host_id="h", timestamps=SessionTimestamps())

    async def get_session_status(self) -> SessionStatusResponse:
        if self.probe_error is not None:
            raise self.probe_error
        return SessionStatusResponse(is_locked=True, host_id="h")

    async def release_session(self, token: str) -> None: ...
    async def get_world_config(self) -> WorldSyncConfigResponse:
        return _make_world_config()

    async def get_world_manifest(self) -> WorldManifestResponse:
        return WorldManifestResponse(files=[], total_files=0, total_size=0)

    async def download_world_file(self, relative_path: str, dest: Any, **_: Any) -> int:
        return 0

    async def upload_world_file(
        self, relative_path: str, file_path: Path, file_hash: str, token: str
    ) -> FileUploadResponse:
        return FileUploadResponse(message="ok")

    async def delete_world_file(
        self, relative_path: str, token: str, *, expected_epoch: int | None = None
    ) -> None: ...

    async def find_missing_blobs(
        self, hashes: Sequence[str], token: str
    ) -> BlobsMissingResponse:
        return BlobsMissingResponse(missing=[h for h in hashes if h not in self.blobs])

    async def upload_blob_batch(
        self,
        items: Iterable[tuple[str, bytes, bool]],
        token: str,
        *,
        expected_epoch: int | None = None,
    ) -> BlobBatchUploadResponse:
        if self.upload_error is not None:
            raise self.upload_error
        materialized = list(items)
        self.batch_sizes.append(len(materialized))
        for b_hash, raw, comp in materialized:
            self.uploaded_items.append((b_hash, raw, comp))
            self.blobs[b_hash] = raw
        wire_bytes = len(encode_blob_batch(materialized))
        return BlobBatchUploadResponse(
            stored=len(materialized),
            deduplicated=0,
            stored_bytes=sum(len(r) for _, r, _ in materialized),
            wire_bytes=wire_bytes,
            hashes=[h for h, _, _ in materialized],
        )

    async def fetch_blob_batch(
        self, hashes: Sequence[str], *, zstd_hashes: Sequence[str] = (), token: str | None = None
    ) -> dict[str, bytes]:
        return {h: self.blobs[h] for h in hashes if h in self.blobs}

    async def commit_snapshot(
        self, request: SnapshotCommitRequest, token: str
    ) -> SnapshotSummary:
        if self.commit_error is not None:
            raise self.commit_error
        self.commits.append(request)
        self.rev += 1
        return SnapshotSummary(
            rev=self.rev,
            parent_rev=request.base_rev,
            host_epoch=request.expected_epoch,
            host_id="host-a",
            tree_digest=EMPTY_BLAKE3,
            file_count=len(request.files),
            total_raw_bytes=request.raw_bytes_equivalent,
            raw_bytes_equivalent=request.raw_bytes_equivalent,
            uploaded_bytes=request.uploaded_bytes,
            changed_files=len(request.files),
            deleted_files=len(request.deleted),
            created_at="2026-12-08T00:00:00Z",
        )

    async def get_snapshot(
        self,
        rev: int | None = None,
        *,
        if_none_match: str | None = None,
        token: str | None = None,
    ) -> tuple[SnapshotDetailResponse | None, str | None]:
        return None, None

    async def download_cold_archive(self, dest: Any, **_: Any) -> int:
        return 0

    async def stream_events(self, **_: Any) -> Any:
        if False:  # pragma: no cover
            yield


class _FakeRcon:
    def __init__(self, *, fail_flush: bool = False) -> None:
        self.is_connected = True
        self.events: list[str] = []
        self.fail_flush = fail_flush

    async def connect(self) -> None:
        self.is_connected = True
        self.events.append("connect")

    async def close(self) -> None:
        self.is_connected = False
        self.events.append("close")

    async def save_off(self) -> str:
        self.events.append("save-off")
        return "Automatic saving is now disabled"

    async def save_all_flush(self, *, timeout: float = 30.0) -> str:
        self.events.append("save-all flush")
        if self.fail_flush:
            raise RuntimeError("boom during flush")
        return "Saved the game"

    async def save_on(self) -> str:
        self.events.append("save-on")
        return "Automatic saving is now enabled"


@dataclass
class _DiskUsage:
    total: int
    used: int
    free: int


class TestV3SnapshotManager:
    async def test_preflight_blocks_before_save_off(self, tmp_path: Path) -> None:
        world = tmp_path / "world"
        world.mkdir()
        cache = tmp_path / "cache"
        coord = _FakeDeltaCoordinator()
        rcon = _FakeRcon()

        # Low disk space aborts before save-off
        mgr_low_disk = SnapshotManager(
            world,
            cache,
            coord,
            rcon_enabled=True,
            rcon_client=rcon,  # type: ignore[arg-type]
            snapshot_disk_margin_mb=256,
            disk_usage_fn=lambda _p: _DiskUsage(10**9, 9 * 10**8, 100 * 1024 * 1024),
        )
        with pytest.raises(SnapshotDiskSpaceError):
            await mgr_low_disk.take_snapshot("tok", expected_epoch=1)
        assert rcon.events == []

        # Coordinator unreachable aborts before save-off
        coord.probe_error = NetworkError("offline")
        mgr_offline = SnapshotManager(
            world,
            cache,
            coord,
            rcon_enabled=True,
            rcon_client=rcon,  # type: ignore[arg-type]
            snapshot_disk_margin_mb=0,
        )
        with pytest.raises(NetworkError):
            await mgr_offline.take_snapshot("tok", expected_epoch=1)
        assert rcon.events == []

    async def test_save_on_always_runs_on_failure_and_cancellation(self, tmp_path: Path) -> None:
        world = tmp_path / "world"
        world.mkdir()
        cache = tmp_path / "cache"
        coord = _FakeDeltaCoordinator()
        rcon_fail = _FakeRcon(fail_flush=True)

        mgr = SnapshotManager(
            world,
            cache,
            coord,
            rcon_enabled=True,
            rcon_client=rcon_fail,  # type: ignore[arg-type]
            snapshot_disk_margin_mb=0,
        )
        with pytest.raises(RuntimeError, match="boom"):
            await mgr.take_snapshot("tok", expected_epoch=1)
        assert rcon_fail.events == ["save-off", "save-all flush", "save-on"]

        # Shielded save-on even under asyncio.CancelledError!
        rcon_cancel = _FakeRcon()

        async def cancel_flush(*, timeout: float = 30.0) -> str:
            rcon_cancel.events.append("save-all flush")
            raise asyncio.CancelledError

        rcon_cancel.save_all_flush = cancel_flush  # type: ignore[method-assign]
        mgr2 = SnapshotManager(
            world,
            cache,
            coord,
            rcon_enabled=True,
            rcon_client=rcon_cancel,  # type: ignore[arg-type]
            snapshot_disk_margin_mb=0,
        )
        with pytest.raises(asyncio.CancelledError):
            await mgr2.take_snapshot("tok", expected_epoch=1)
        assert rcon_cancel.events == ["save-off", "save-all flush", "save-on"]

    async def test_ntfs_stale_mtime_mca_header_and_zstd_rules(self, tmp_path: Path) -> None:
        world = tmp_path / "world"
        (world / "region").mkdir(parents=True)
        cache = tmp_path / "cache"
        old_ts = 1_700_000_000
        now_clock = [float(old_ts + 100)]

        zlib_payload = b"Z" * 128
        raw_payload = b"U" * 128
        lz4_payload = b"L" * 128
        gzip_payload = b"G" * 128
        mca_path = world / "region" / "r.0.0.mca"
        mca_v1 = _make_mca_bytes(
            {
                0: (COMPRESSION_ZLIB, old_ts, zlib_payload),
                1: (COMPRESSION_UNCOMPRESSED, old_ts, raw_payload),
                2: (COMPRESSION_LZ4, old_ts, lz4_payload),
                3: (COMPRESSION_GZIP, old_ts, gzip_payload),
            }
        )
        mca_path.write_bytes(mca_v1)
        (world / "advancements.json").write_text('{"ok": true}\n', encoding="utf-8")
        (world / "level.dat").write_bytes(b"\x1f\x8bNBT")
        fixed_mtime_ns = old_ts * 1_000_000_000
        os.utime(mca_path, ns=(fixed_mtime_ns, fixed_mtime_ns))

        coord = _FakeDeltaCoordinator()
        mgr = SnapshotManager(
            world,
            cache,
            coord,
            snapshot_disk_margin_mb=0,
            clock=lambda: now_clock[0],
        )
        res1 = await mgr.take_snapshot("tok", expected_epoch=1)
        assert res1.committed is True
        assert res1.summary is not None and res1.summary.rev == 1

        hints = {h: comp for h, _, comp in coord.uploaded_items}
        assert hints[blake3_bytes(zlib_payload)] is False  # NEVER recompress zlib type 2!
        assert hints[blake3_bytes(gzip_payload)] is False  # NEVER recompress gzip type 1!
        assert hints[blake3_bytes(raw_payload)] is True  # type 3 uncompressed -> zstd
        assert hints[blake3_bytes(lz4_payload)] is True  # type 4 LZ4 -> zstd
        assert hints[blake3_bytes(b'{"ok": true}\n')] is True  # .json -> zstd
        assert hints[blake3_bytes(b"\x1f\x8bNBT")] is False  # .dat -> raw

        # Unchanged snapshot is a clean no-op.
        coord.uploaded_items.clear()
        res_noop = await mgr.take_snapshot("tok", expected_epoch=1)
        assert res_noop.committed is False
        assert coord.uploaded_items == []

        # Mutate chunk slot 0 with SAME file size AND restore identical NTFS stale mtime!
        new_zlib_payload = b"X" * 128
        mca_v2 = _make_mca_bytes(
            {
                0: (COMPRESSION_ZLIB, old_ts + 5, new_zlib_payload),
                1: (COMPRESSION_UNCOMPRESSED, old_ts, raw_payload),
                2: (COMPRESSION_LZ4, old_ts, lz4_payload),
                3: (COMPRESSION_GZIP, old_ts, gzip_payload),
            }
        )
        assert len(mca_v2) == len(mca_v1)
        mca_path.write_bytes(mca_v2)
        os.utime(mca_path, ns=(fixed_mtime_ns, fixed_mtime_ns))

        res2 = await mgr.take_snapshot("tok", expected_epoch=1)
        assert res2.committed is True
        assert [h for h, _, _ in coord.uploaded_items] == [blake3_bytes(new_zlib_payload)]
        assert coord.uploaded_items[0][2] is False

    async def test_malformed_mca_falls_back_to_fixed_4k(self, tmp_path: Path) -> None:
        world = tmp_path / "world"
        (world / "region").mkdir(parents=True)
        bad_mca = world / "region" / "r.1.2.mca"
        bad_mca.write_bytes(b"corrupt" * 200)  # < 8192 bytes -> AnvilFormatError

        coord = _FakeDeltaCoordinator()
        mgr = SnapshotManager(world, tmp_path / "cache", coord, snapshot_disk_margin_mb=0)
        res = await mgr.take_snapshot("tok", expected_epoch=1)
        assert res.committed is True
        assert coord.commits[0].files[0].mode == "fixed_4k"

    async def test_mc3208_volatile_retry_and_ordering(self, tmp_path: Path) -> None:
        assert is_volatile_mc3208_path("level.dat") is True
        assert is_volatile_mc3208_path("world/playerdata/abc.dat") is True
        assert is_volatile_mc3208_path("players/data/abc.dat") is True
        assert is_volatile_mc3208_path("region/r.0.0.mca") is False
        assert is_compressible_text_path("ops.json") is True
        assert is_compressible_text_path("data/map_0.dat") is False

        world = tmp_path / "world"
        (world / "players" / "data").mkdir(parents=True)
        pfile = world / "players" / "data" / "uuid-1.dat"
        pfile.write_bytes(b"player-v1")
        (world / "aaa_regular.txt").write_text("hello", encoding="utf-8")

        attempts = {"n": 0}
        real_stat = os.lstat

        def flaky_read(path: Path) -> tuple[bytes, os.stat_result]:
            attempts["n"] += 1
            data = path.read_bytes()
            st = real_stat(path)
            if attempts["n"] < 3:
                # Mutate file right after read so post-read stat mismatches pre-read stat!
                path.write_bytes(f"player-v{attempts['n'] + 1}".encode() + b"x" * attempts["n"])
            return data, st

        coord = _FakeDeltaCoordinator()
        mgr = SnapshotManager(
            world,
            tmp_path / "cache",
            coord,
            snapshot_disk_margin_mb=0,
            volatile_read_fn=flaky_read,
        )
        res = await mgr.take_snapshot("tok", expected_epoch=1)
        assert res.committed is True
        assert attempts["n"] == 3
        # Volatile file was scanned and listed before regular aaa_regular.txt.
        assert coord.commits[0].files[0].path == "players/data/uuid-1.dat"

        # Always mutating fails after 3 attempts.
        def always_mutating(path: Path) -> tuple[bytes, os.stat_result]:
            data = path.read_bytes()
            st = real_stat(path)
            path.write_bytes(data + b"!")
            return data, st

        mgr_fail = SnapshotManager(
            world,
            tmp_path / "cache2",
            _FakeDeltaCoordinator(),
            snapshot_disk_margin_mb=0,
            volatile_read_fn=always_mutating,
        )
        with pytest.raises(VolatileFileMutationError):
            await mgr_fail.take_snapshot("tok", expected_epoch=1)

    async def test_mass_delete_guard_and_epoch_stale_conflict_backup(
        self,
        tmp_path: Path,
    ) -> None:
        world = tmp_path / "world"
        world.mkdir()
        cache = tmp_path / "cache"
        for i in range(20):
            (world / f"file_{i:02d}.txt").write_text(f"payload-{i}", encoding="utf-8")

        coord = _FakeDeltaCoordinator()
        rcon = _FakeRcon()
        mgr = SnapshotManager(
            world,
            cache,
            coord,
            rcon_enabled=True,
            rcon_client=rcon,  # type: ignore[arg-type]
            snapshot_disk_margin_mb=0,
        )
        await mgr.take_snapshot("tok", expected_epoch=2)

        # Delete 11 of 20 files (> 50%) -> guard blocks AND save-on still runs!
        for i in range(11):
            (world / f"file_{i:02d}.txt").unlink()
        rcon.events.clear()
        with pytest.raises(MassDeleteGuardError):
            await mgr.take_snapshot("tok", expected_epoch=2)
        assert rcon.events[-1] == "save-on"

        # Explicit override commits deletions.
        res_del = await mgr.take_snapshot("tok", expected_epoch=2, allow_mass_delete=True)
        assert res_del.committed is True
        assert res_del.deleted_files == 11

        # EpochStaleError preserves staged outbox under conflict_backups/epoch-<epoch>-<ts>/!
        (world / "important.txt").write_text("do-not-lose-me", encoding="utf-8")
        coord.commit_error = EpochStaleError("stale", current_epoch=3)
        with pytest.raises(EpochStaleError):
            await mgr.take_snapshot("tok", expected_epoch=2)
        backup = mgr.last_conflict_backup
        assert backup is not None
        assert backup.is_dir()
        assert backup.parent == cache / "conflict_backups"
        assert backup.name.startswith("epoch-2-")
        manifest_data = json.loads((backup / "manifest.json").read_text(encoding="utf-8"))
        assert manifest_data["expected_epoch"] == 2
        blob_hex = blake3_bytes(b"do-not-lose-me")
        assert (backup / f"{blob_hex}.blob").read_bytes() == b"do-not-lose-me"
        assert (world / "important.txt").read_text(encoding="utf-8") == "do-not-lose-me"
        assert snapshot.SECTOR_BYTES if hasattr(snapshot, "SECTOR_BYTES") else SECTOR_BYTES == 4096


# ---------------------------------------------------------------------------
# 6. ws_control: WsControlClient
# ---------------------------------------------------------------------------


class _FakeWsSocket:
    def __init__(self, incoming: list[str] | None = None) -> None:
        self.sent: list[str] = []
        self._incoming: asyncio.Queue[str | None] = asyncio.Queue()
        for item in incoming or []:
            self._incoming.put_nowait(item)
        self.closed = False

    def push(self, msg: str) -> None:
        self._incoming.put_nowait(msg)

    async def send(self, message: str) -> None:
        self.sent.append(message)

    async def recv(self) -> str:
        item = await self._incoming.get()
        if item is None:
            raise ConnectionResetError("closed")
        return item

    async def close(self, code: int = 1000, reason: str = "") -> None:
        self.closed = True
        self._incoming.put_nowait(None)

    async def __aenter__(self) -> _FakeWsSocket:
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.close()


class TestV3WsControlClient:
    def test_ws_url_derivation_has_zero_query_secrets(self) -> None:
        assert (
            build_ws_control_url("https://coord.example.com/sub/")
            == "wss://coord.example.com/sub/world/ws/control"
        )
        assert (
            build_ws_control_url("http://127.0.0.1:8000")
            == "ws://127.0.0.1:8000/world/ws/control"
        )
        with pytest.raises(ValueError):
            build_ws_control_url("http://remote.example.com")
        with pytest.raises(ValueError):
            build_ws_control_url("https://coord.example.com?api_key=leak")

        client = WsControlClient(
            "https://coord.example.com",
            "peer-1",
            api_key="super-secret-api-key",
            session_token="jwt-secret-token",
        )
        assert "?" not in client.ws_url
        assert "super-secret-api-key" not in client.ws_url
        assert "jwt-secret-token" not in client.ws_url
        auth = json.loads(client.build_auth_frame())
        assert auth["type"] == "auth"
        assert auth["host_id"] == "peer-1"
        assert auth["api_key"] == "super-secret-api-key"
        assert auth["session_token"] == "jwt-secret-token"
        assert "super-secret-api-key" not in repr(client)

    async def test_asymmetric_local_lease_timeout_and_ping_pong(self) -> None:
        now = [100.0]
        reasons: list[str] = []
        client = WsControlClient(
            "https://coord.example.com",
            "host-1",
            role="host",
            epoch=4,
            last_synced_rev=12,
            local_lease_timeout=4.0,
            on_lease_lost=reasons.append,
            clock=lambda: now[0],
        )
        sock = _FakeWsSocket()
        now[0] = 103.5
        assert await client.check_local_lease() is True
        assert reasons == []

        # Server ping refreshes activity and triggers immediate pong!
        await client.handle_server_message(json.dumps({"type": "ping", "seq": 9}), socket=sock)
        pong = json.loads(sock.sent[-1])
        assert pong == {
            "type": "pong",
            "seq": 9,
            "epoch": 4,
            "last_synced_rev": 12,
            "role": "host",
        }

        now[0] = 107.0  # 3.5s after ping -> still valid
        assert await client.check_local_lease() is True
        now[0] = 107.6  # 4.1s > T_local=4.0s -> self-demote fires ONCE
        assert await client.check_local_lease() is False
        assert await client.check_local_lease() is False
        assert reasons == ["local_lease_timeout"]

    async def test_remote_console_fail_closed_and_validation(self) -> None:
        executed: list[str] = []
        sock = _FakeWsSocket()

        # Default allow_remote_console=False blocks command execution!
        blocked = WsControlClient(
            "https://coord.example.com",
            "host-1",
            role="host",
            epoch=5,
            on_console_command=lambda cmd: (executed.append(cmd) or "ok"),
        )
        assert blocked.allow_remote_console is False
        await blocked.handle_server_message(
            json.dumps({"type": "console_command", "req_id": "r1", "epoch": 5, "command": "list"}),
            socket=sock,
        )
        assert executed == []
        resp1 = json.loads(sock.sent[-1])
        assert resp1["ok"] is False and resp1["error"] == "remote_console_disabled"

        # Opted-in client enforces role, epoch, and single-line command validation.
        allowed = WsControlClient(
            "https://coord.example.com",
            "host-1",
            role="host",
            epoch=5,
            allow_remote_console=True,
            on_console_command=lambda cmd: (executed.append(cmd) or f"ran:{cmd}"),
        )
        await allowed.handle_server_message(
            json.dumps({"type": "console_command", "req_id": "r2", "epoch": 4, "command": "list"}),
            socket=sock,
        )
        assert json.loads(sock.sent[-1])["error"] == "epoch_mismatch"

        await allowed.handle_server_message(
            json.dumps(
                {"type": "console_command", "req_id": "r3", "epoch": 5, "command": "say hi\nop bob"}
            ),
            socket=sock,
        )
        assert json.loads(sock.sent[-1])["error"].startswith("invalid_command")

        allowed.update_state(role="participant")
        await allowed.handle_server_message(
            json.dumps({"type": "console_command", "req_id": "r4", "epoch": 5, "command": "list"}),
            socket=sock,
        )
        assert json.loads(sock.sent[-1])["error"] == "not_active_host"

        allowed.update_state(role="host", epoch=5)
        await allowed.handle_server_message(
            json.dumps({"type": "console_command", "req_id": "r5", "epoch": 5, "command": "list"}),
            socket=sock,
        )
        ok_resp = json.loads(sock.sent[-1])
        assert ok_resp == {
            "type": "console_result",
            "req_id": "r5",
            "ok": True,
            "output": "ran:list",
            "error": None,
        }
        await allowed.handle_server_message(
            json.dumps(
                {"type": "console_exec", "req_id": "r6", "epoch": 5, "command": "tps", "actor": "a"}
            ),
            socket=sock,
        )
        assert json.loads(sock.sent[-1])["output"] == "ran:tps"
        assert executed == ["list", "tps"]

    async def test_ws_404_signals_http_fallback_and_session_first_frame_auth(
        self,
        tmp_path: Path,
    ) -> None:
        class _FakeInvalidStatus(Exception):
            def __init__(self, code: int) -> None:
                self.status_code = code

        seen_codes: list[int] = []
        client_404 = WsControlClient(
            "https://coord.example.com",
            "peer-1",
            connect_fn=lambda _url: (_ for _ in ()).throw(_FakeInvalidStatus(404)),
            on_unsupported_ws=seen_codes.append,
        )
        await asyncio.wait_for(client_404.run_forever(), timeout=2.0)
        assert client_404.ws_unsupported is True
        assert seen_codes == [404]

        # Connected session sends auth frame first, then handles promote/epoch_stale.
        sock = _FakeWsSocket()
        promoted: list[dict[str, Any]] = []
        client = WsControlClient(
            "https://coord.example.com",
            "peer-2",
            api_key="k-123",
            connect_fn=lambda _url: sock,
            on_promote=promoted.append,
            watch_dir=tmp_path,
        )
        client.start()
        try:
            sock.push(json.dumps({"type": "promote", "epoch": 8}))
            deadline = time.monotonic() + 2.0
            while not promoted and time.monotonic() < deadline:
                await asyncio.sleep(0.02)
            assert promoted == [{"type": "promote", "epoch": 8}]
            first_frame = json.loads(sock.sent[0])
            assert first_frame["type"] == "auth"
            assert first_frame["api_key"] == "k-123"
        finally:
            await client.stop()

        report = collect_local_metrics(watch_dir=tmp_path, java_ready=True, upload_mbps=50.0)
        assert report.java_ready is True and report.upload_mbps == 50.0
        assert ws_control.WsControlClient is WsControlClient


# ---------------------------------------------------------------------------
# 7. standby: StandbyManager & exact Java LocalControlServer HMAC wire contract
# ---------------------------------------------------------------------------


class TestV3StandbyManager:
    def test_generate_secret_and_hmac_headers_match_java_contract(self) -> None:
        secret = generate_standby_secret()
        assert len(secret) == 64
        assert len(set(secret)) >= 8

        body = b'{"world_name":"survival","sync_playerdata":true}'
        headers = build_standby_hmac_headers(
            secret,
            "POST",
            "/load-world",
            body,
            timestamp=1733650000,
            nonce="nonce-0123456789abcdef",
        )
        body_sha256 = hashlib.sha256(body).hexdigest()
        expected_canonical = (
            f"POST\n/load-world\n1733650000\nnonce-0123456789abcdef\n{body_sha256}"
        ).encode()
        expected_sig = hmac.new(
            secret.encode("utf-8"), expected_canonical, hashlib.sha256
        ).hexdigest()
        assert headers[HEADER_TIMESTAMP] == "1733650000"
        assert headers[HEADER_NONCE] == "nonce-0123456789abcdef"
        assert headers[HEADER_SIGNATURE] == expected_sig
        assert headers[HEADER_SIGNATURE] == headers[HEADER_SIGNATURE].lower()

    async def test_all_endpoints_verified_via_mock_transport(self, tmp_path: Path) -> None:
        secret = generate_standby_secret()
        seen_nonces: set[str] = set()
        fixed_ts = 1733651234

        def verify_and_respond(req: httpx.Request) -> httpx.Response:
            assert req.url.host == "127.0.0.1"
            assert req.url.port == 25590
            assert not req.url.query
            assert "origin" not in req.headers
            assert req.headers.get("host") == "127.0.0.1:25590"

            ts = req.headers[HEADER_TIMESTAMP]
            nonce = req.headers[HEADER_NONCE]
            sig = req.headers[HEADER_SIGNATURE]
            assert ts == str(fixed_ts)
            assert nonce not in seen_nonces
            seen_nonces.add(nonce)

            body = req.content
            body_hash = hashlib.sha256(body).hexdigest()
            canonical = f"{req.method}\n{req.url.path}\n{ts}\n{nonce}\n{body_hash}".encode()
            expected = hmac.new(secret.encode("utf-8"), canonical, hashlib.sha256).hexdigest()
            assert hmac.compare_digest(sig, expected)

            if req.method == "GET" and req.url.path == "/status":
                assert body == b""
                return httpx.Response(200, json={"ok": True, "action": "STATUS", "state": "idle"})

            assert req.headers.get("content-type") == "application/json"
            parsed = json.loads(body.decode("utf-8"))
            assert isinstance(parsed, dict)
            for v in parsed.values():
                assert isinstance(v, (str, bool))

            if req.url.path == "/load-world":
                assert parsed == {
                    "world_name": "survival",
                    "sync_playerdata": True,
                    "rel_path": "worlds/survival",
                }
                return httpx.Response(
                    200,
                    json={"ok": True, "action": "LOAD_WORLD", "elapsed_ms": 120},
                )
            if req.url.path == "/unload-world":
                if parsed["world_name"] == "world":
                    return httpx.Response(
                        400,
                        json={"ok": False, "error": "dummy_world_protected", "detail": "protected"},
                    )
                return httpx.Response(
                    200,
                    json={"ok": True, "action": "UNLOAD_WORLD", "saved": True},
                )
            if req.url.path == "/save-flush":
                return httpx.Response(
                    200,
                    json={"ok": True, "action": "SAVE_FLUSH", "saved_worlds": []},
                )
            if req.url.path == "/sync-playerdata":
                assert parsed == {"source_rel_path": "staging/playerdata", "world_name": "survival"}
                return httpx.Response(
                    200,
                    json={"ok": True, "action": "SYNC_PLAYERDATA", "copied": 2},
                )
            raise AssertionError(f"Unexpected route: {req.method} {req.url.path}")

        async with StandbyManager(
            mode="hot_paper",
            control_port=25590,
            dummy_world="world",
            secret=secret,
            transport=httpx.MockTransport(verify_and_respond),
            clock=lambda: float(fixed_ts),
        ) as mgr:
            assert secret not in repr(mgr)
            env_vars = mgr.subprocess_env_vars(tmp_path)
            assert env_vars[STANDBY_SECRET_ENV] == secret
            assert (await mgr.status())["state"] == "idle"
            assert (
                await mgr.load_world("survival", rel_path="worlds/survival", sync_playerdata=True)
            )["elapsed_ms"] == 120
            assert (await mgr.unload_world("survival", save=True))["saved"] is True
            with pytest.raises(StandbyError) as exc_dummy:
                await mgr.unload_world("world")
            assert exc_dummy.value.status_code == 400
            assert exc_dummy.value.error_code == "dummy_world_protected"
            assert (await mgr.save_flush())["ok"] is True
            assert (
                await mgr.sync_playerdata("staging/playerdata", world_name="survival")
            )["copied"] == 2

    async def test_ensure_warm_or_fallback_hot_and_cold(self, tmp_path: Path) -> None:
        cfg = _make_world_config()
        world_dir = tmp_path / "world"
        world_dir.mkdir()
        gs = GameServerManager(world_dir)
        gs.start = AsyncMock(return_value=True)  # type: ignore[method-assign]
        gs.stop = AsyncMock(return_value=None)  # type: ignore[method-assign]

        # Healthy hot_paper loads world without cold start.
        def ok_handler(req: httpx.Request) -> httpx.Response:
            return httpx.Response(200, json={"ok": True, "path": req.url.path})

        async with StandbyManager(
            mode="hot_paper",
            transport=httpx.MockTransport(ok_handler),
        ) as hot_ok:
            outcome = await hot_ok.ensure_warm_or_fallback(gs, cfg, world_name="survival")
            assert outcome == "hot_paper"
            gs.start.assert_not_awaited()

        # Unreachable hot_paper falls back cleanly to cold GameServerManager.start().
        def fail_handler(_req: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("connection refused")

        async with StandbyManager(
            mode="hot_paper",
            transport=httpx.MockTransport(fail_handler),
        ) as hot_fail:
            outcome = await hot_fail.ensure_warm_or_fallback(gs, cfg, world_name="survival")
            assert outcome == "cold_fallback"
            gs.start.assert_awaited_once()

        # Mode "off" starts cold directly.
        gs.start.reset_mock()
        async with StandbyManager(mode="off") as off_mgr:
            assert await off_mgr.ensure_warm_or_fallback(gs, cfg, world_name="survival") == "cold"
            gs.start.assert_awaited_once()

        # Oversized body check (>16 KiB) rejected locally without sending.
        with pytest.raises(StandbyError, match="exceeds"):
            standby._encode_flat_json({"k": "x" * 20_000})
        assert struct.calcsize("!4sBBH") == 8
        assert SnapshotFileSpec(
            path="a.txt", mode="whole", size_bytes=0, blake3_hex=EMPTY_BLAKE3
        ).mode == "whole"


# ---------------------------------------------------------------------------
# 8. Wave 7B client network / transport / security hardening regressions
# ---------------------------------------------------------------------------


class TestWave7BClientNetHardening:
    def test_config_frp_tls_ca_validation_and_dummy_world_default(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        ca_path = tmp_path / "frps-ca.pem"
        monkeypatch.setenv("PEERHOST_FRP_TLS_TRUSTED_CA_FILE", str(ca_path))
        settings = ClientSettings.load(base_dir=tmp_path, server_url="https://coord.example.com")
        assert settings.frp_tls_trusted_ca_file == ca_path.as_posix()
        assert settings.standby_dummy_world == "peerhost_void_standby"

        bad_values = [
            "ca.pem\nevil = true",
            "ca.pem\revil = true",
            "ca.pem\u2028evil",
            "ca\x00.pem",
            'ca"bad.pem',
            "ca[0].pem",
            "ca]0.pem",
            "{{.Envs.SECRET}}",
            "../escape.pem",
            "-flag.pem",
        ]
        if os.name == "nt":
            bad_values.extend(
                [
                    r"..\escape.pem",
                    r"\\server\share\ca.pem",
                    "ca\\bad.pem\\",
                ]
            )
        else:
            bad_values.append("ca\\bad.pem")
        for bad in bad_values:
            with pytest.raises(ValueError, match="frp_tls_trusted_ca_file"):
                ClientSettings.load(
                    base_dir=tmp_path,
                    server_url="https://coord.example.com",
                    frp_tls_trusted_ca_file=bad,
                )

    def test_session_store_file_load_closes_fd_on_early_return(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        # 1) Non-regular path (directory) early return closes fd.
        dir_tok = tmp_path / "token_dir"
        dir_tok.mkdir()
        # 2) Oversized regular file early return closes fd.
        big_tok = tmp_path / "token_big"
        big_tok.write_bytes(b"a" * (api_client._MAX_SESSION_TOKEN_BYTES + 16))

        opened: list[int] = []
        closed: list[int] = []
        real_open = os.open
        real_close = os.close

        def tracked_open(path: Any, flags: int, mode: int = 0o777) -> int:
            fd = real_open(path, flags, mode)
            opened.append(fd)
            return fd

        def tracked_close(fd: int) -> None:
            closed.append(fd)
            real_close(fd)

        monkeypatch.setattr(api_client.os, "open", tracked_open)
        monkeypatch.setattr(api_client.os, "close", tracked_close)

        assert api_client.SessionStoreFile(dir_tok).load() is None
        assert api_client.SessionStoreFile(big_tok).load() is None
        assert len(opened) == 2
        assert sorted(opened) == sorted(closed)

    async def test_api_client_handoff_heartbeat_epoch_node_id_and_identity(
        self,
        tmp_path: Path,
    ) -> None:
        assert "request_handoff" not in dir(CoordinatorPort)
        hb_params = list(inspect.signature(CoordinatorPort.heartbeat).parameters)
        assert hb_params == ["self", "token"]

        req_a = b"requested-blob-payload"
        req_hash = blake3_bytes(req_a)
        unreq = b"unrequested-blob-payload"
        unreq_hash = blake3_bytes(unreq)
        seen_headers: dict[str, dict[str, str]] = {}
        seen_handoff_body: list[dict[str, Any]] = []
        fetch_mode = {"unexpected": False}

        summary_json = {
            "rev": 5,
            "parent_rev": 4,
            "host_id": "node-a",
            "host_epoch": 7,
            "created_at": "2026-12-08T00:00:00+00:00",
            "file_count": 0,
            "total_raw_bytes": 0,
            "tree_digest": EMPTY_BLAKE3,
            "etag": '"rev-5"',
        }

        def handler(req: httpx.Request) -> httpx.Response:
            seen_headers[f"{req.method} {req.url.path}"] = dict(req.headers)
            if req.method == "POST" and req.url.path == "/world/session/heartbeat":
                return httpx.Response(
                    200,
                    json={"host_id": "node-a", "timestamps": {}, "host_epoch": 7},
                )
            if req.method == "POST" and req.url.path == "/world/session/handoff":
                body = json.loads(req.content.decode("utf-8"))
                seen_handoff_body.append(body)
                if body.get("reason") == "v2":
                    return httpx.Response(404, json={"detail": "Not found"})
                return httpx.Response(
                    200,
                    json={
                        "phase": "COMPLETE",
                        "source_host_id": "node-a",
                        "target_host_id": body.get("target_host_id"),
                        "source_epoch": 7,
                        "target_epoch": 8,
                        "target_rev": 5,
                        "reason": body.get("reason", ""),
                    },
                )
            if req.method == "GET" and req.url.path == "/world/snapshots/latest":
                return httpx.Response(
                    200,
                    headers={"ETag": '"rev-5"'},
                    json={"summary": summary_json, "files": []},
                )
            if req.method == "POST" and req.url.path == "/world/blobs/fetch":
                if fetch_mode["unexpected"]:
                    wire = encode_blob_batch([(unreq_hash, unreq, False)])
                else:
                    wire = encode_blob_batch([(req_hash, req_a, False)])
                return httpx.Response(200, content=wire)
            if req.method == "GET" and req.url.path == "/world/snapshots/5/archive":
                return httpx.Response(200, content=b"archive-bytes")
            if req.method == "GET" and req.url.path == "/world/files/level.dat":
                return httpx.Response(200, content=b"level-bytes")
            if req.method == "GET" and req.url.path == "/world/events":
                return httpx.Response(200, content=b"\xef\xbb\xbfdata: hi\r\n\r\n")
            raise AssertionError(f"Unexpected: {req.method} {req.url}")

        async with HttpxCoordinatorAdapter(
            "https://coord.example.com",
            node_id="peer-alpha",
            transport=httpx.MockTransport(handler),
        ) as adapter:
            hb = await adapter.heartbeat("tok-1", expected_epoch=7)
            assert hb.host_epoch == 7
            assert seen_headers["POST /world/session/heartbeat"]["x-peerhost-epoch"] == "7"

            await adapter.heartbeat("tok-1")
            assert "x-peerhost-epoch" not in seen_headers["POST /world/session/heartbeat"]

            state = await adapter.request_handoff(
                "tok-1",
                target_host_id="peer-beta",
                reason="cli",
                expected_epoch=7,
            )
            assert state.phase == "COMPLETE"
            assert state.target_host_id == "peer-beta"
            assert state.target_epoch == 8
            assert seen_headers["POST /world/session/handoff"]["authorization"] == "Bearer tok-1"
            assert seen_headers["POST /world/session/handoff"]["x-peerhost-epoch"] == "7"
            assert seen_handoff_body[0] == {
                "target_host_id": "peer-beta",
                "reason": "cli",
                "expected_epoch": 7,
            }

            with pytest.raises(api_client.NotFoundError) as exc_404:
                await adapter.request_handoff("tok-1", reason="v2")
            assert exc_404.value.status_code == 404

            detail, _ = await adapter.get_snapshot()
            assert detail is not None
            assert seen_headers["GET /world/snapshots/latest"]["x-peerhost-node-id"] == "peer-alpha"

            assert await adapter.fetch_blob_batch([req_hash]) == {req_hash: req_a}
            assert seen_headers["POST /world/blobs/fetch"]["accept-encoding"] == "identity"

            fetch_mode["unexpected"] = True
            with pytest.raises(IntegrityError, match="Unexpected PHB1 blob hash"):
                await adapter.fetch_blob_batch([req_hash])

            await adapter.download_cold_archive(io.BytesIO(), rev=5)
            assert seen_headers["GET /world/snapshots/5/archive"]["accept-encoding"] == "identity"

            await adapter.download_world_file("level.dat", io.BytesIO())
            assert seen_headers["GET /world/files/level.dat"]["accept-encoding"] == "identity"

            events = [ev async for ev in adapter.stream_events()]
            assert [ev.data for ev in events] == ["hi"]
            assert seen_headers["GET /world/events"]["accept-encoding"] == "identity"
            assert seen_headers["GET /world/events"]["x-peerhost-node-id"] == "peer-alpha"

        settings = ClientSettings.load(
            base_dir=tmp_path,
            server_url="https://coord.example.com",
            host_id="node-from-settings",
        )
        assert HttpxCoordinatorAdapter.from_settings(settings).node_id == "node-from-settings"

    def test_phb1_delegates_skippable_frame_and_incompressible_raw_fallback(self) -> None:
        # Skippable zstd frame magic (0x184D2A50 LE) rejected by shared phb1 guard.
        skippable = b"\x50\x2a\x4d\x18\x00\x00\x00\x00"
        wire = (
            PHB1_HEADER_STRUCT.pack(BLOB_BATCH_MAGIC, BLOB_BATCH_VERSION, 0, 0)
            + PHB1_FRAME_STRUCT.pack(BLOB_FLAG_ZSTD, bytes.fromhex(EMPTY_BLAKE3), len(skippable))
            + skippable
        )
        with pytest.raises(IntegrityError, match="(?i)skippable"):
            decode_blob_batch(wire)
        with pytest.raises(IntegrityError, match="(?i)skippable"):
            api_client._decompress_zstd_strict(skippable, ratio_cap=65_536, size_cap=65_536)

        # Tiny/incompressible payload falls back to BLOB_FLAG_RAW when zstd does not shrink.
        tiny = b"ab"
        encoded = encode_blob_batch([(blake3_bytes(tiny), tiny, True)])
        flags, _, _ = PHB1_FRAME_STRUCT.unpack_from(encoded, PHB1_HEADER_STRUCT.size)
        assert flags == BLOB_FLAG_RAW

    async def test_sse_bounded_line_length_and_split_crlf(self) -> None:
        class _ChunkedStream(httpx.AsyncByteStream):
            def __init__(self, chunks: list[bytes]) -> None:
                self._chunks = chunks
                self.read_count = 0

            async def __aiter__(self) -> Any:
                for chunk in self._chunks:
                    self.read_count += 1
                    yield chunk

        split_stream = _ChunkedStream([b"event: ping\r", b"\ndata: one\r", b"\n\rdata: two\r\r"])
        oversized_comment = _ChunkedStream([b":" + b"x" * 16_384] * 40)  # 640 KiB > 256 KiB
        mode = {"cur": "split"}

        def handler(_req: httpx.Request) -> httpx.Response:
            stream = split_stream if mode["cur"] == "split" else oversized_comment
            return httpx.Response(
                200,
                headers={"Content-Type": "text/event-stream"},
                stream=stream,
            )

        async with HttpxCoordinatorAdapter(
            "https://coord.example.com",
            transport=httpx.MockTransport(handler),
        ) as adapter:
            events = [ev async for ev in adapter.stream_events()]
            assert [(ev.event, ev.data) for ev in events] == [
                ("ping", "one"),
                ("message", "two"),
            ]

            mode["cur"] = "oversized"
            with pytest.raises(PayloadTooLargeError, match="max_line_bytes"):
                _ = [ev async for ev in adapter.stream_events()]
            assert oversized_comment.read_count <= 20

    async def test_ws_reauth_snapshot_handoff_abort_ping_epoch_and_standby_mode(self) -> None:
        now = [50.0]
        snap_calls: list[tuple[str, str]] = []
        stale_calls: list[dict[str, Any]] = []
        lost_calls: list[str] = []
        sock = _FakeWsSocket()

        client = WsControlClient(
            "https://coord.example.com",
            "host-a",
            role="participant",
            epoch=3,
            standby_mode="warm",
            on_snapshot_request=lambda note, actor: snap_calls.append((note, actor)),
            on_epoch_stale=stale_calls.append,
            on_lease_lost=lost_calls.append,
            clock=lambda: now[0],
        )

        # standby_mode in auth & metrics frames and after update_state.
        assert json.loads(client.build_auth_frame())["standby_mode"] == "warm"
        assert client.build_metrics_report().standby_mode == "warm"
        client.update_state(standby_mode="hot_paper")
        assert json.loads(client.build_auth_frame())["standby_mode"] == "hot_paper"
        assert client.build_metrics_report().standby_mode == "hot_paper"

        # Disconnected send_reauth stores token and returns False; invalid token raises.
        assert await client.send_reauth("jwt-tok-1") is False
        assert json.loads(client.build_auth_frame())["session_token"] == "jwt-tok-1"
        with pytest.raises(ValueError, match="session_token"):
            await client.send_reauth("bad\ntoken")

        # Connected send_reauth sends WsReauthMessage directly.
        client._socket = sock
        client._connected = True
        assert await client.send_reauth("jwt-tok-2") is True
        assert json.loads(sock.sent[-1]) == {"type": "reauth", "session_token": "jwt-tok-2"}

        # reauth_ok updates _is_host, role, and _epoch.
        await client.handle_server_message(
            json.dumps({"type": "reauth_ok", "epoch": 10}),
            socket=sock,
        )
        assert client.is_host is True
        assert client.role == "host"
        assert client.epoch == 10

        # snapshot_request dispatches sanitized (note, actor).
        await client.handle_server_message(
            json.dumps(
                {
                    "type": "snapshot_request",
                    "note": "manual\x1b[31m\nbackup",
                    "actor": "admin\x1b[0m",
                }
            ),
            socket=sock,
        )
        assert snap_calls == [("manual backup", "admin")]

        # ping with higher epoch while host triggers epoch_stale WITHOUT refreshing lease or pong.
        last_activity_before = client._last_server_activity_mono
        sent_before = len(sock.sent)
        now[0] = 52.5
        await client.handle_server_message(
            json.dumps({"type": "ping", "seq": 99, "epoch": 11}),
            socket=sock,
        )
        assert client._last_server_activity_mono == last_activity_before
        assert len(sock.sent) == sent_before
        assert stale_calls[-1]["current_epoch"] == 11
        assert lost_calls == ["epoch_stale"]

        # handoff_abort triggers on_epoch_stale with current_epoch & on_lease_lost.
        client.update_state(role="host", epoch=12)
        await client.handle_server_message(
            json.dumps(
                {
                    "type": "handoff_abort",
                    "current_epoch": 13,
                    "reason": "flush_timeout",
                }
            ),
            socket=sock,
        )
        assert stale_calls[-1]["current_epoch"] == 13
        assert lost_calls == ["epoch_stale", "handoff_abort"]

        # Console result truncates by full serialized UTF-8 JSON bytes <= MAX_WS_FRAME_BYTES.
        client.update_state(role="host", epoch=13)
        # 4-byte emoji + escaped '\n' (>120 KiB UTF-8 JSON before truncation).
        multi_byte_out = "\U0001f600\n" * 20_000
        await client._send_console_result(
            sock,
            req_id="req-big",
            ok=True,
            output=multi_byte_out,
        )
        raw_frame = sock.sent[-1]
        assert len(raw_frame.encode("utf-8")) <= ws_control.MAX_WS_FRAME_BYTES
        parsed_res = json.loads(raw_frame)
        assert parsed_res["req_id"] == "req-big"
        assert parsed_res["ok"] is True
        assert parsed_res["output"].startswith("\U0001f600\n")

    async def test_ws_reader_background_callbacks_do_not_stall_ping_and_cancel_on_stop(
        self,
        tmp_path: Path,
    ) -> None:
        sock = _FakeWsSocket()
        gate = asyncio.Event()
        started = 0
        cancelled = 0

        async def slow_cmd(_cmd: str) -> str:
            nonlocal started, cancelled
            started += 1
            try:
                await gate.wait()
            except asyncio.CancelledError:
                cancelled += 1
                raise
            return "done"

        client = WsControlClient(
            "https://coord.example.com",
            "host-bg",
            role="host",
            epoch=5,
            allow_remote_console=True,
            console_timeout=30.0,
            connect_fn=lambda _url: sock,
            on_console_command=slow_cmd,
            watch_dir=tmp_path,
        )
        client.start()
        try:
            # Push 9 slow console_exec frames (cap is 8 -> 9th rejected with console_busy).
            for i in range(9):
                sock.push(
                    json.dumps(
                        {
                            "type": "console_exec",
                            "req_id": f"r{i}",
                            "epoch": 5,
                            "command": "list",
                        }
                    )
                )
            # Push a ping while all 8 slow tasks are blocked.
            sock.push(json.dumps({"type": "ping", "seq": 77, "epoch": 5}))

            deadline = time.monotonic() + 2.0
            got_pong = False
            got_busy = False
            while time.monotonic() < deadline and not (got_pong and got_busy and started == 8):
                for raw in list(sock.sent):
                    msg = json.loads(raw)
                    if msg.get("type") == "pong" and msg.get("seq") == 77:
                        got_pong = True
                    if msg.get("type") == "console_result" and msg.get("error") == "console_busy":
                        got_busy = True
                await asyncio.sleep(0.01)

            assert got_pong is True
            assert got_busy is True
            assert started == 8
        finally:
            await client.stop()

        assert len(client._callback_tasks) == 0
        assert cancelled == 8

    async def test_standby_trust_env_identity_streaming_cap_and_err_code_sanitization(
        self,
        tmp_path: Path,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        # 1) trust_env=False verified on constructed httpx.AsyncClient.
        async with StandbyManager(mode="hot_paper") as default_mgr:
            assert default_mgr.dummy_world == "peerhost_void_standby"
            assert default_mgr._client is not None
            assert default_mgr._client._trust_env is False

        # 2) Streaming 256 KiB cap aborts early without reading entire huge stream.
        class _HugeStream(httpx.AsyncByteStream):
            def __init__(self) -> None:
                self.chunks_yielded = 0

            async def __aiter__(self) -> Any:
                for _ in range(100):  # 100 * 16 KiB = 1.6 MiB >> 256 KiB
                    self.chunks_yielded += 1
                    yield b"a" * 16_384

        huge = _HugeStream()
        seen_accept_encoding: list[str | None] = []
        mode = {"cur": "huge"}

        def handler(req: httpx.Request) -> httpx.Response:
            seen_accept_encoding.append(req.headers.get("accept-encoding"))
            if mode["cur"] == "huge":
                return httpx.Response(200, stream=huge)
            return httpx.Response(
                400,
                json={
                    "ok": False,
                    "error": "bad\x1b[31m\r\ncode",
                    "detail": "oops\x1b]52;c;YQ==\x1b\\\nline2",
                },
            )

        async with StandbyManager(
            mode="hot_paper",
            transport=httpx.MockTransport(handler),
        ) as mgr:
            with pytest.raises(StandbyError, match="exceeded size cap"):
                await mgr.status()
            assert seen_accept_encoding[-1] == "identity"
            assert huge.chunks_yielded <= 20

            mode["cur"] = "dirty_err"
            with pytest.raises(StandbyError) as exc_dirty:
                await mgr.status()
            assert exc_dirty.value.error_code == "bad code"
            assert "\x1b" not in str(exc_dirty.value)
            assert "\n" not in str(exc_dirty.value)
            assert "\r" not in str(exc_dirty.value)

            world_dir = tmp_path / "world"
            world_dir.mkdir()
            gs = GameServerManager(world_dir)
            gs.start = AsyncMock(return_value=True)  # type: ignore[method-assign]
            with caplog.at_level("WARNING"):
                outcome = await mgr.ensure_warm_or_fallback(
                    gs,
                    _make_world_config(),
                    world_name="survival",
                )
            assert outcome == "cold_fallback"
            assert all("\x1b" not in rec.getMessage() for rec in caplog.records)

    async def test_tunnel_frpc_braces_ca_file_stale_sweep_and_cancel_cleanup(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        # Go template braces rejected in frpc auth_token and trusted_ca_file.
        for bad_tok in ("tok{{.Envs.SECRET}}", "tok{x}", "tok}x"):
            with pytest.raises(ValueError, match="Go template"):
                render_frpc_toml(
                    server_addr="vps.example.com:7000",
                    auth_token=bad_tok,
                    host_id="node-1",
                    epoch=1,
                    slot_port=25601,
                )

        ca_file = tmp_path / "certs" / "frps-ca.pem"
        ca_file.parent.mkdir(parents=True)
        ca_file.write_text("DUMMY-CA", encoding="utf-8")
        rendered = render_frpc_toml(
            server_addr="vps.example.com:7000",
            auth_token="clean-token",
            host_id="node-1",
            epoch=2,
            slot_port=25602,
            trusted_ca_file=ca_file,
        )
        parsed = tomllib.loads(rendered)
        assert parsed["transport"]["tls"]["trustedCaFile"] == ca_file.as_posix()

        # Reject CA file inside world_dir.
        world_dir = tmp_path / "world"
        world_dir.mkdir()
        cache_dir = tmp_path / "cache"
        cache_dir.mkdir()
        bad_ca = world_dir / "ca.pem"
        bad_ca.write_text("UNTRUSTED", encoding="utf-8")
        fake_frpc = _write_exec_script(tmp_path / "bin", "frpc", "import time; time.sleep(5)\n")
        mgr_bad_ca = ClientTunnelManager(
            world_dir,
            cache_dir=cache_dir,
            provider="frp",
            binary_path=fake_frpc,
            server_addr="vps.example.com:7000",
            auth_token="clean-token",
            trusted_ca_file=bad_ca,
            startup_grace_seconds=0.0,
        )
        assert await mgr_bad_ca.start_host_mode(host_id="node-1", epoch=2) is False

        # Stale rathole-e*.toml / frpc-e*.toml swept on startup; unrelated & symlink preserved.
        stale_rh = cache_dir / "rathole-e1-deadbeef.toml"
        stale_frp = cache_dir / "frpc-e2-cafebabe.toml"
        keep_other = cache_dir / "keep.toml"
        target_outside = tmp_path / "outside.toml"
        for p in (stale_rh, stale_frp, keep_other, target_outside):
            p.write_text("x", encoding="utf-8")
        symlink_toml = cache_dir / "frpc-e9-symlink.toml"
        symlink_toml.symlink_to(target_outside)

        mgr = ClientTunnelManager(
            world_dir,
            cache_dir=cache_dir,
            provider="frp",
            binary_path=fake_frpc,
            server_addr="vps.example.com:7000",
            auth_token="clean-token",
            trusted_ca_file=ca_file,
            startup_grace_seconds=0.0,
        )
        assert not stale_rh.exists()
        assert not stale_frp.exists()
        assert keep_other.exists()
        assert symlink_toml.is_symlink() and target_outside.exists()

        # CancelledError during create_subprocess_exec unlinks ephemeral TOML.
        async def raise_cancel(*_args: Any, **_kwargs: Any) -> Any:
            raise asyncio.CancelledError

        monkeypatch.setattr(asyncio, "create_subprocess_exec", raise_cancel)
        with pytest.raises(asyncio.CancelledError):
            await mgr.start_host_mode(host_id="node-1", epoch=3)
        leftovers = [
            p.name
            for p in cache_dir.iterdir()
            if p.name.startswith("frpc-e3-") and not p.is_symlink()
        ]
        assert leftovers == []

        # atexit cleanup helper removes tracked leftover TOML files cleanly.
        atexit_stale = cache_dir / "rathole-e7-leftover.toml"
        atexit_stale.write_text("secret", encoding="utf-8")
        tunnel._register_cache_dir_for_atexit(cache_dir)
        tunnel._atexit_cleanup_temp_tomls()
        assert not atexit_stale.exists()

    def test_game_server_sanitizes_stdout_and_stderr_before_logging(
        self,
        tmp_path: Path,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        world_dir = tmp_path / "world"
        world_dir.mkdir()
        seen_cb: list[tuple[str, bool]] = []
        gs = GameServerManager(world_dir, on_log_line=lambda line, err: seen_cb.append((line, err)))

        with caplog.at_level("DEBUG", logger="peerhost.client.game_server"):
            gs._handle_stdout_line("INFO Done (1.0s)! \x1b[31m\x1b]52;c;YQ==\x1b\\\r\nspoof")
            gs._handle_stdout_line("plain debug \x9b31m\x1bc line")
            gs._handle_stderr_line("stderr boom \x1b[2J\x1bP1$r0m\x1b\\\r\nforged")
            gs._handle_stdout_line("\x1b[31m\x1b[0m")

        messages = [rec.getMessage() for rec in caplog.records]
        assert any("Done (1.0s)!" in m and "spoof" in m for m in messages)
        assert any("plain debug" in m for m in messages)
        assert any("stderr boom" in m and "forged" in m for m in messages)
        for msg in messages:
            assert "\x1b" not in msg
            assert "\x9b" not in msg
            assert "\r" not in msg
            assert "\n" not in msg
            assert "52;c;YQ==" not in msg
            assert "1$r0m" not in msg
        assert len(seen_cb) == 3
        assert all("\x1b" not in text for text, _ in seen_cb)


class TestDifferentialReviewClientModuleFixes:
    """Focused regression tests for DRC-02, DRC-05, DRC-07, DRC-08, DRA-07, and DRA-10."""

    @pytest.mark.parametrize("trigger", ["epoch_stale", "handoff_abort", "ping_higher_epoch"])
    async def test_ws_fencing_bypasses_saturated_callback_pool_with_async_callbacks(
        self,
        tmp_path: Path,
        trigger: str,
    ) -> None:
        """DRC-02: 8 blocked slow callbacks must never drop async fencing callbacks."""
        sock = _FakeWsSocket()
        gate = asyncio.Event()
        started = 0
        fenced_payloads: list[dict[str, Any]] = []
        lease_lost_reasons: list[str] = []
        fenced_event = asyncio.Event()

        async def slow_cmd(_cmd: str) -> str:
            nonlocal started
            started += 1
            await gate.wait()
            return "ok"

        async def on_epoch_stale(payload: dict[str, Any]) -> None:
            await asyncio.sleep(0)
            fenced_payloads.append(payload)

        async def on_lease_lost(reason: str) -> None:
            await asyncio.sleep(0)
            lease_lost_reasons.append(reason)
            fenced_event.set()

        client = WsControlClient(
            "https://coord.example.com",
            "host-fence",
            role="host",
            epoch=5,
            allow_remote_console=True,
            console_timeout=30.0,
            connect_fn=lambda _url: sock,
            on_console_command=slow_cmd,
            on_epoch_stale=on_epoch_stale,
            on_lease_lost=on_lease_lost,
            watch_dir=tmp_path,
        )
        client.start()
        try:
            for i in range(8):
                sock.push(
                    json.dumps(
                        {
                            "type": "console_exec",
                            "req_id": f"slow-{i}",
                            "epoch": 5,
                            "command": "list",
                        }
                    )
                )
            deadline = time.monotonic() + 2.0
            while started < 8 and time.monotonic() < deadline:
                await asyncio.sleep(0.01)
            assert started == 8
            assert len(client._callback_tasks) == 8

            if trigger == "ping_higher_epoch":
                sock.push(json.dumps({"type": "ping", "seq": 99, "epoch": 6}))
                expected_reason = "epoch_stale"
            else:
                sock.push(json.dumps({"type": trigger, "current_epoch": 6}))
                expected_reason = trigger

            await asyncio.wait_for(fenced_event.wait(), timeout=2.0)
            assert len(fenced_payloads) == 1
            assert lease_lost_reasons == [expected_reason]
            assert client._lease_lost_fired is True
        finally:
            await client.stop()
        assert len(client._callback_tasks) == 0
        assert len(client._fencing_tasks) == 0

    async def test_ws_lease_lost_not_latched_when_fencing_dispatch_fails(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """DRC-02: Dropped fencing dispatch must leave _lease_lost_fired False for watchdog."""
        now = [100.0]
        reasons: list[str] = []
        client = WsControlClient(
            "https://coord.example.com",
            "host-latch",
            role="host",
            epoch=5,
            local_lease_timeout=4.0,
            on_lease_lost=reasons.append,
            clock=lambda: now[0],
        )
        monkeypatch.setattr(client, "_spawn_callback_task", lambda *_a, **_kw: False)

        await client.handle_server_message(
            json.dumps({"type": "epoch_stale", "current_epoch": 6}),
            _dispatch_background=True,
        )
        assert client._lease_lost_fired is False
        assert reasons == []

        now[0] = 105.0
        assert await client.check_local_lease() is False
        assert client._lease_lost_fired is True
        assert reasons == ["local_lease_timeout"]

    async def test_ws_unauthenticated_101_close_does_not_reset_backoff_or_refresh_lease(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """DRC-05: Raw HTTP 101 upgrade before auth_ok/reauth_ok/ping never resets delay/lease."""
        now = [10.0]
        lease_lost: list[str] = []
        observed_timeouts: list[float] = []
        attempts = {"n": 0}

        class _PreAuthCloseSocket:
            async def __aenter__(self) -> _PreAuthCloseSocket:
                return self

            async def __aexit__(self, *_a: Any) -> None:
                return None

            async def send(self, _message: str) -> None:
                return None

            async def recv(self) -> str:
                raise ConnectionResetError("4001 auth failed")

            async def close(self, code: int = 1000, reason: str = "") -> None:
                del code, reason

        def connect_fn(_url: str) -> Any:
            attempts["n"] += 1
            now[0] += 2.0
            if attempts["n"] <= 3:
                return _PreAuthCloseSocket()
            if attempts["n"] == 4:

                class _AuthThenCloseSocket:
                    def __init__(self) -> None:
                        self._sent_auth_ok = False

                    async def __aenter__(self) -> _AuthThenCloseSocket:
                        return self

                    async def __aexit__(self, *_a: Any) -> None:
                        return None

                    async def send(self, _message: str) -> None:
                        return None

                    async def recv(self) -> str:
                        if not self._sent_auth_ok:
                            self._sent_auth_ok = True
                            return json.dumps({"type": "auth_ok"})
                        raise ConnectionResetError("post-auth drop")

                    async def close(self, code: int = 1000, reason: str = "") -> None:
                        del code, reason

                return _AuthThenCloseSocket()
            sock = _FakeWsSocket()
            sock.push(json.dumps({"type": "auth_ok"}))
            return sock

        client = WsControlClient(
            "https://coord.example.com",
            "host-101",
            role="host",
            epoch=1,
            local_lease_timeout=4.0,
            metrics_interval=999.0,
            reconnect_base_delay=0.5,
            reconnect_max_delay=4.0,
            connect_fn=connect_fn,
            on_lease_lost=lease_lost.append,
            clock=lambda: now[0],
            watch_dir=tmp_path,
        )
        initial_activity = client._last_server_activity_mono
        real_wait_for = asyncio.wait_for
        checked_preauth_lease = {"done": False}

        async def _capture_wait_for(aw: Any, *, timeout: float | None = None) -> Any:
            if timeout is not None and 0.5 <= timeout <= 4.0:
                observed_timeouts.append(timeout)
                if inspect.iscoroutine(aw):
                    aw.close()
                if attempts["n"] == 3 and not checked_preauth_lease["done"]:
                    checked_preauth_lease["done"] = True
                    # 3 raw HTTP 101 upgrades must NOT have refreshed server activity.
                    assert client._last_server_activity_mono == initial_activity
                    assert await client.check_local_lease() is False
                await asyncio.sleep(0)
                raise TimeoutError
            return await real_wait_for(aw, timeout=timeout)

        monkeypatch.setattr(ws_control.asyncio, "wait_for", _capture_wait_for)

        task = client.start()
        try:
            deadline = time.monotonic() + 2.0
            while len(observed_timeouts) < 4 and time.monotonic() < deadline:
                await asyncio.sleep(0.01)
            while client._last_server_activity_mono < 20.0 and time.monotonic() < deadline:
                await asyncio.sleep(0.01)
            # Pre-auth 101 closes double 0.5 -> 1.0 -> 2.0; post-auth drop resets back to 0.5.
            assert observed_timeouts[:4] == [0.5, 1.0, 2.0, 0.5]
            assert client._last_server_activity_mono == 20.0
            assert lease_lost == ["local_lease_timeout"]
        finally:
            await client.stop()
            await asyncio.gather(task, return_exceptions=True)

        # Clean _run_session exit before authentication must also sleep/backoff (no 0-sleep spin).
        clean_timeouts: list[float] = []
        clean_attempts = {"n": 0}

        class _NoopCtx:
            async def __aenter__(self) -> _NoopCtx:
                return self

            async def __aexit__(self, *_a: Any) -> None:
                return None

        clean_client = WsControlClient(
            "https://coord.example.com",
            "host-clean",
            metrics_interval=999.0,
            reconnect_base_delay=0.6,
            reconnect_max_delay=4.0,
            connect_fn=lambda _u: _NoopCtx(),
            watch_dir=tmp_path,
        )

        async def _clean_exit(_ws: Any) -> None:
            clean_attempts["n"] += 1
            if clean_attempts["n"] >= 3:
                clean_client._stop_event.set()

        async def _capture_clean(aw: Any, *, timeout: float | None = None) -> Any:
            if timeout is not None and 0.6 <= timeout <= 4.0:
                clean_timeouts.append(timeout)
                if inspect.iscoroutine(aw):
                    aw.close()
                await asyncio.sleep(0)
                raise TimeoutError
            return await real_wait_for(aw, timeout=timeout)

        monkeypatch.setattr(clean_client, "_run_session", _clean_exit)
        monkeypatch.setattr(ws_control.asyncio, "wait_for", _capture_clean)
        await real_wait_for(clean_client.run_forever(), timeout=2.0)
        assert clean_timeouts == [0.6, 1.2]

        # reauth_ok and valid ping also mark the session authenticated and refresh activity.
        now_auth = [50.0]
        auth_client = WsControlClient(
            "https://coord.example.com",
            "host-auth",
            role="participant",
            epoch=2,
            clock=lambda: now_auth[0],
        )
        now_auth[0] = 55.0
        # CLI-19: Unsolicited reauth_ok without pending send_reauth + session_token is ignored.
        await auth_client.handle_server_message(json.dumps({"type": "reauth_ok", "epoch": 3}))
        assert auth_client._session_authenticated is False

        # Solicited reauth_ok (pending send_reauth with active session_token) marks authenticated.
        auth_client._session_token = "tok"
        auth_client._reauth_pending = True
        await auth_client.handle_server_message(json.dumps({"type": "reauth_ok", "epoch": 3}))
        assert auth_client._session_authenticated is True
        assert auth_client._last_server_activity_mono == 55.0

        auth_client._session_authenticated = False
        now_auth[0] = 60.0
        await auth_client.handle_server_message(json.dumps({"type": "ping", "seq": 1, "epoch": 3}))
        assert auth_client._session_authenticated is True
        assert auth_client._last_server_activity_mono == 60.0

    async def test_snapshot_seed_from_snapshot_filters_non_uploadable_paths(
        self,
        tmp_path: Path,
    ) -> None:
        """DRC-07: seed_from_snapshot omits restricted/readonly/ignored/credential entries."""
        world = tmp_path / "world"
        world.mkdir()
        (world / "level.dat").write_bytes(b"v2-level")
        coord = _FakeDeltaCoordinator()
        mgr = SnapshotManager(world, tmp_path / "cache", coord, snapshot_disk_margin_mb=0)

        h_old = blake3_bytes(b"v1")
        detail = SnapshotDetailResponse(
            summary=SnapshotSummary(
                rev=4,
                parent_rev=3,
                host_id="host-a",
                host_epoch=1,
                created_at="2026-12-08T00:00:00Z",
                kind="commit",
                file_count=7,
                total_raw_bytes=14,
                tree_digest=h_old,
            ),
            files=[
                SnapshotFileSpec(
                    path=p, mode="whole", size_bytes=2, blake3_hex=h_old, blob_hash=h_old
                )
                for p in (
                    "level.dat",
                    "server.properties",
                    "spigot.yml",
                    "bukkit.yml",
                    "libraries/core.jar",
                    "logs/latest.log",
                    "config/FabricProxy-Lite.toml",
                )
            ],
        )
        mgr.seed_from_snapshot(detail)
        assert sorted(mgr._file_cache.keys()) == ["level.dat"]

        res = await mgr.take_snapshot("tok", expected_epoch=2)
        assert res.committed is True
        assert coord.commits[0].deleted == []

    async def test_sse_rejects_control_chars_in_id_and_resets_blank_line_state(self) -> None:
        """DRC-08: Ignore SSE id: with C0/C1 control chars and reset event/bytes on blank lines."""
        dataless_pings = "event: ping\n\n" * 12  # > 64 bytes total if buffered_bytes leaks
        body = (
            "id: 10\n"
            "event: snapshot_committed\n"
            'data: {"rev":1}\n\n'
            "id: 11\x07bell\n"
            "id: 12\x1b[31m\n"
            "id: 13\x7f\n"
            'data: {"rev":2}\n\n'
            "event: session_claimed\n\n"
            'data: {"plain":true}\n\n'
            f"{dataless_pings}"
            'data: {"tail":1}\n\n'
        ).encode()

        def handler(_request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                headers={"Content-Type": "text/event-stream"},
                content=body,
            )

        transport = httpx.MockTransport(handler)
        async with HttpxCoordinatorAdapter(
            "https://coord.example.com",
            transport=transport,
        ) as adapter:
            events = [ev async for ev in adapter.stream_events(max_event_bytes=64)]

        assert [(e.id, e.event, e.data) for e in events] == [
            ("10", "snapshot_committed", '{"rev":1}'),
            ("10", "message", '{"rev":2}'),
            ("10", "message", '{"plain":true}'),
            ("10", "message", '{"tail":1}'),
        ]

    def test_tunnel_frpc_scopes_rathole_slots_and_long_host_id_parity(
        self,
        tmp_path: Path,
    ) -> None:
        """DRA-07(a)(b)(d): frpc scopes, rathole slot-{index}, and 128-char SHA-256 truncation."""
        # (a) frpc emits additionalScopes matching deploy/frps.toml.example.
        frp_toml = render_frpc_toml(
            server_addr="vps.example.com:7000",
            auth_token="tok-frp",
            host_id="node-1",
            epoch=3,
            slot_port=25603,
        )
        parsed_frp = tomllib.loads(frp_toml)
        assert parsed_frp["auth"]["additionalScopes"] == ["HeartBeats", "NewWorkConns"]
        assert parsed_frp["proxies"][0]["name"] == "host-node-1-e3"

        # (b) rathole slot-{index} from slot_port, pool bounds, fallback, and override.
        rh_probed = tomllib.loads(
            render_rathole_client_toml(
                remote_addr="vps.example.com:2333",
                remote_public_key="pubKey=",
                auth_token="tok-rh",
                host_id="node-1",
                epoch=2,
                slot_port=25607,
            )
        )
        assert list(rh_probed["client"]["services"].keys()) == ["slot-7"]

        rh_custom = tomllib.loads(
            render_rathole_client_toml(
                remote_addr="vps.example.com:2333",
                remote_public_key="pubKey=",
                auth_token="tok-rh",
                host_id="node-1",
                epoch=2,
                slot_port=26005,
                slot_port_start=26000,
                slot_port_count=16,
            )
        )
        assert list(rh_custom["client"]["services"].keys()) == ["slot-5"]

        rh_oob = tomllib.loads(
            render_rathole_client_toml(
                remote_addr="vps.example.com:2333",
                remote_public_key="pubKey=",
                auth_token="tok-rh",
                host_id="node-1",
                epoch=35,
                slot_port=27000,
            )
        )
        assert list(rh_oob["client"]["services"].keys()) == ["slot-3"]

        rh_explicit = tomllib.loads(
            render_rathole_client_toml(
                remote_addr="vps.example.com:2333",
                remote_public_key="pubKey=",
                auth_token="tok-rh",
                host_id="node-1",
                epoch=2,
                service_name="slot-19",
            )
        )
        assert list(rh_explicit["client"]["services"].keys()) == ["slot-19"]

        for bad_svc in ("", 'slot-1"bad', "slot-1\n[evil]"):
            with pytest.raises(ValueError):
                render_rathole_client_toml(
                    remote_addr="vps.example.com:2333",
                    remote_public_key="pubKey=",
                    auth_token="tok-rh",
                    host_id="node-1",
                    epoch=1,
                    service_name=bad_svc,
                )

        # Rathole derives slot-11 from slot_port even when Gate slot_name is host-*.
        world_dir = tmp_path / "world"
        world_dir.mkdir()
        cache_dir = tmp_path / "cache"
        mgr = ClientTunnelManager(
            world_dir,
            cache_dir=cache_dir,
            provider="rathole",
            server_addr="vps.example.com:2333",
            auth_token="tok-rh",
            rathole_remote_public_key="pubKey=",
            host_id="nodeA",
            epoch=3,
        )
        _, _, _, cfg1, _ = mgr._prepare_provider_host_command(
            tmp_path / "rathole",
            host_id="nodeA",
            epoch=3,
            slot_port=25611,
            slot_name="host-nodeA-e3",
            local_game_port=25565,
        )
        assert cfg1 is not None
        try:
            assert list(tomllib.loads(cfg1.read_text(encoding="utf-8"))["client"]["services"]) == [
                "slot-11"
            ]
        finally:
            cfg1.unlink(missing_ok=True)

        _, _, _, cfg2, _ = mgr._prepare_provider_host_command(
            tmp_path / "rathole",
            host_id="nodeA",
            epoch=3,
            slot_port=27000,
            slot_name="slot-9",
            local_game_port=25565,
        )
        assert cfg2 is not None
        try:
            assert list(tomllib.loads(cfg2.read_text(encoding="utf-8"))["client"]["services"]) == [
                "slot-9"
            ]
        finally:
            cfg2.unlink(missing_ok=True)

        # (d) Exact 128-char SHA-256 truncation parity with server/proxy.py format_slot_name.
        assert tunnel._format_service_name("node-1", 5) == "host-node-1-e5"
        long_a = "a" * 124 + "1111"
        long_b = "a" * 124 + "2222"
        name_a = tunnel._format_service_name(long_a, 42)
        name_b = tunnel._format_service_name(long_b, 42)
        assert len(name_a) <= 128 and len(name_b) <= 128
        assert name_a != name_b
        digest_a = hashlib.sha256(long_a.encode()).hexdigest()[:16]
        keep_len = 128 - len("host-") - 1 - 16 - len("-e42")
        assert name_a == f"host-{long_a[:keep_len]}-{digest_a}-e42"

        sep_host = "a" * (keep_len - 2) + "._-" + "b" * (128 - keep_len - 1)
        sep_digest = hashlib.sha256(sep_host.encode()).hexdigest()[:16]
        assert (
            tunnel._format_service_name(sep_host, 42)
            == f"host-{'a' * (keep_len - 2)}-{sep_digest}-e42"
        )

    async def test_snapshot_skips_rcon_when_game_server_not_running(
        self,
        tmp_path: Path,
    ) -> None:
        """DRA-10: Do not open RCON when game_server exists and is_running() is False."""

        class _StoppedGameServer:
            def is_running(self) -> bool:
                return False

        class _RecordingRcon:
            def __init__(self) -> None:
                self.is_connected = False
                self.connect_calls = 0

            async def connect(self) -> None:
                self.connect_calls += 1
                self.is_connected = True

            async def save_off(self) -> str:
                return "ok"

            async def save_all_flush(self, *, timeout: float = 30.0) -> str:
                del timeout
                return "ok"

            async def save_on(self) -> str:
                return "ok"

            async def close(self) -> None:
                self.is_connected = False

        world = tmp_path / "world"
        world.mkdir()
        (world / "level.dat").write_bytes(b"data")

        rcon_stopped = _RecordingRcon()
        coord1 = _FakeDeltaCoordinator()
        mgr_stopped = SnapshotManager(
            world,
            tmp_path / "cache1",
            coord1,
            game_server=_StoppedGameServer(),  # type: ignore[arg-type]
            rcon_enabled=True,
            rcon_client=rcon_stopped,  # type: ignore[arg-type]
            snapshot_disk_margin_mb=0,
        )
        res1 = await mgr_stopped.take_snapshot("tok", expected_epoch=1)
        assert res1.committed is True
        assert rcon_stopped.connect_calls == 0

        # Standalone mode (game_server=None) preserves mock rcon_client usage.
        rcon_standalone = _RecordingRcon()
        coord2 = _FakeDeltaCoordinator()
        mgr_standalone = SnapshotManager(
            world,
            tmp_path / "cache2",
            coord2,
            game_server=None,
            rcon_enabled=True,
            rcon_client=rcon_standalone,  # type: ignore[arg-type]
            snapshot_disk_margin_mb=0,
        )
        res2 = await mgr_standalone.take_snapshot("tok", expected_epoch=1)
        assert res2.committed is True
        assert rcon_standalone.connect_calls == 1

    async def test_iter_bounded_sse_lines_yields_live_event_before_stream_eof(self) -> None:
        from collections.abc import AsyncIterator

        from peerhost.client.api_client import _iter_bounded_sse_lines

        queue: asyncio.Queue[bytes | None] = asyncio.Queue()

        class _QueueStream(httpx.AsyncByteStream):
            async def __aiter__(self) -> AsyncIterator[bytes]:
                while True:
                    chunk = await queue.get()
                    if chunk is None:
                        return
                    yield chunk

            async def aclose(self) -> None:
                pass

        response = httpx.Response(
            200,
            headers={"Content-Type": "text/event-stream"},
            stream=_QueueStream(),
        )
        # Push a single live SSE event (< 64 KiB) WITHOUT closing the stream (no EOF)!
        await queue.put(b"event: snapshot_committed\ndata: {\"rev\":7}\n\n")

        line_iter = _iter_bounded_sse_lines(
            response, max_line_bytes=4096, action="Stream events"
        ).__aiter__()
        got_lines: list[str] = []
        for _ in range(3):
            got_lines.append(await asyncio.wait_for(line_iter.__anext__(), timeout=1.0))

        assert got_lines == [
            "event: snapshot_committed",
            'data: {"rev":7}',
            "",
        ]
        # Stream is still open (no EOF sent yet); close cleanly.
        await queue.put(None)
        await response.aclose()



class TestV3Track4And5Regressions:
    def test_build_java_command_strips_zgenerational_on_jdk_24_plus(self, tmp_path: Path) -> None:
        """BUG-V3-12: Strip removed -XX:+ZGenerational on JDK 24+/25 (JEP 490), keep -XX:+UseZGC."""
        world = tmp_path / "world"
        world.mkdir()
        (world / "server.jar").write_bytes(b"jar")

        cfg_25 = _make_world_config().model_copy(update={"java_version": "25"})
        argv_25 = build_java_command(
            cfg_25,
            world,
            "java",
            extra_jvm_flags=["-XX:+UseZGC", "-XX:+ZGenerational"],
        )
        assert "-XX:+UseZGC" in argv_25
        assert "-XX:+ZGenerational" not in argv_25

        # Explicit java_major_version >= 24 overrides config.java_version="21".
        cfg_21 = _make_world_config().model_copy(update={"java_version": "21"})
        argv_override_24 = build_java_command(
            cfg_21,
            world,
            "java",
            extra_jvm_flags=["-XX:+UseZGC", "-XX:+ZGenerational"],
            java_major_version=24,
        )
        assert "-XX:+UseZGC" in argv_override_24
        assert "-XX:+ZGenerational" not in argv_override_24

        # JDK 21 preserves -XX:+ZGenerational for backward compatibility.
        argv_21 = build_java_command(
            cfg_21,
            world,
            "java",
            extra_jvm_flags=["-XX:+UseZGC", "-XX:+ZGenerational"],
        )
        assert "-XX:+UseZGC" in argv_21
        assert "-XX:+ZGenerational" in argv_21

        # Legacy start_command also strips -XX:+ZGenerational on JDK 24+/25.
        legacy_25 = _make_world_config().model_copy(
            update={
                "java_version": "25",
                "start_command": (
                    "java -Xms4G -Xmx4G -XX:+UseZGC -XX:+ZGenerational -jar server.jar nogui"
                ),
            }
        )
        legacy_argv_25 = build_java_command(
            legacy_25,
            world,
            "java",
            allow_legacy_start_command=True,
        )
        assert "-XX:+UseZGC" in legacy_argv_25
        assert "-XX:+ZGenerational" not in legacy_argv_25

        legacy_21 = _make_world_config().model_copy(
            update={
                "java_version": "21",
                "start_command": (
                    "java -Xms4G -Xmx4G -XX:+UseZGC -XX:+ZGenerational -jar server.jar nogui"
                ),
            }
        )
        legacy_argv_21 = build_java_command(
            legacy_21,
            world,
            "java",
            allow_legacy_start_command=True,
            java_major_version=21,
        )
        assert "-XX:+UseZGC" in legacy_argv_21
        assert "-XX:+ZGenerational" in legacy_argv_21

    async def test_game_server_start_probes_jdk25_and_strips_zgenerational(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """BUG-V3-12: GameServerManager.start strips -XX:+ZGenerational when actual JDK is 25."""
        from peerhost.client import game_server as gs_mod

        assert gs_mod.parse_java_major_version('openjdk version "25.0.5" 2026-10-20 LTS') == 25
        assert gs_mod.parse_java_major_version('openjdk version "25" 2025-09-16 LTS') == 25
        assert gs_mod.parse_java_major_version('openjdk version "21.0.4" 2024-07-16 LTS') == 21
        assert gs_mod.parse_java_major_version('java version "1.8.0_401"') == 8
        assert gs_mod.parse_java_major_version("not java") is None

        world = tmp_path / "world"
        world.mkdir()
        (world / "server.jar").write_bytes(b"jar")

        captured_argv: list[str] = []

        class _DummyStream:
            async def readline(self) -> bytes:
                return b""

        class _DummyProc:
            pid = 42424
            returncode: int | None = None
            stdout = _DummyStream()
            stderr = _DummyStream()
            stdin = None

            async def wait(self) -> int:
                self.returncode = 0
                return 0

        async def fake_detect_major(_java_path: str, **_kwargs: Any) -> int | None:
            return 25

        async def fake_exec(*cmd: str, **_kwargs: Any) -> _DummyProc:
            captured_argv.extend(cmd)
            return _DummyProc()

        monkeypatch.setattr(gs_mod, "detect_java_major_version", fake_detect_major)
        monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)

        mgr = GameServerManager(world)
        ok = await mgr.start(
            _make_world_config().model_copy(update={"java_version": "21"}),
            java_executable="java",
            extra_jvm_flags=["-XX:+UseZGC", "-XX:+ZGenerational"],
        )
        assert ok is True
        assert "-XX:+UseZGC" in captured_argv
        assert "-XX:+ZGenerational" not in captured_argv
        await mgr._cancel_drains()

    def test_frp_tls_ca_windows_backslash_normalization_and_injection_guards(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """BUG-V3-03: Windows backslash CA paths normalize to POSIX without TOML injection."""
        from pathlib import PureWindowsPath

        # Test Windows normalization semantics explicitly even on POSIX CI
        # without mutating global os.name (which breaks pathlib.Path on Linux).
        monkeypatch.setattr("peerhost.client.config._is_windows_os", lambda: True)
        monkeypatch.setattr("peerhost.client.tunnel._is_windows_os", lambda: True)

        win_abs = r"C:\Users\alice\peerhost\frps-ca.pem"
        normalized_abs = ClientSettings._validate_frp_tls_trusted_ca_file(win_abs)
        assert normalized_abs == "C:/Users/alice/peerhost/frps-ca.pem"
        assert "\\" not in normalized_abs

        win_rel = r".\certs\frps-ca.pem"
        normalized_rel = ClientSettings._validate_frp_tls_trusted_ca_file(win_rel)
        assert normalized_rel == "certs/frps-ca.pem"
        assert "\\" not in normalized_rel

        assert (
            ClientSettings._validate_frp_tls_trusted_ca_file(PureWindowsPath(win_abs))
            == "C:/Users/alice/peerhost/frps-ca.pem"
        )

        # ClientTunnelManager also normalizes Windows str paths and emits backslash-free TOML.
        mgr = ClientTunnelManager(
            tmp_path / "world",
            cache_dir=tmp_path / "cache",
            provider="frp",
            server_addr="vps.example.com:7000",
            auth_token="clean-token",
            trusted_ca_file=win_abs,
        )
        assert mgr._trusted_ca_file is not None
        assert "\\" not in mgr._trusted_ca_file.as_posix()
        rendered = render_frpc_toml(
            server_addr="vps.example.com:7000",
            auth_token="clean-token",
            host_id="win-host",
            epoch=1,
            slot_port=25600,
            trusted_ca_file=win_abs,
        )
        assert 'transport.tls.trustedCaFile = "C:/Users/alice/peerhost/frps-ca.pem"' in rendered
        assert "\\" not in rendered

        # Traversal, UNC, trailing slash, quotes, brackets, braces, control chars remain blocked.
        for bad in (
            r"..\escape.pem",
            r"certs\..\escape.pem",
            r"\\evil-smb\share\ca.pem",
            "//evil-smb/share/ca.pem",
            r'C:\Users\bob\"evil.pem',
            r"C:\Users\bob\[bad]\ca.pem",
            r"C:\Users\bob\{{.Envs.SECRET}}",
            "C:\\Users\\bob\\ca.pem\\",
            "C:\\Users\\bob\\ca.pem\nevil = true",
            "-leading-dash\\ca.pem",
        ):
            with pytest.raises(ValueError, match="frp_tls_trusted_ca_file"):
                ClientSettings._validate_frp_tls_trusted_ca_file(bad)

        # On POSIX, backslashes remain strictly rejected.
        monkeypatch.setattr("peerhost.client.config._is_windows_os", lambda: False)
        with pytest.raises(ValueError, match="frp_tls_trusted_ca_file"):
            ClientSettings._validate_frp_tls_trusted_ca_file(r"ca\bad.pem")

    def test_client_settings_local_game_port_validation_and_env(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """BUG-V3-06: ClientSettings supports validated optional PEERHOST_LOCAL_GAME_PORT."""
        default_cfg = ClientSettings.load(base_dir=tmp_path, server_url="https://coord.example.com")
        assert default_cfg.local_game_port is None

        monkeypatch.setenv("PEERHOST_LOCAL_GAME_PORT", "25566")
        env_cfg = ClientSettings.load(base_dir=tmp_path, server_url="https://coord.example.com")
        assert env_cfg.local_game_port == 25566

        monkeypatch.setenv("PEERHOST_LOCAL_GAME_PORT", "   ")
        blank_cfg = ClientSettings.load(base_dir=tmp_path, server_url="https://coord.example.com")
        assert blank_cfg.local_game_port is None
        monkeypatch.delenv("PEERHOST_LOCAL_GAME_PORT", raising=False)

        for bad_port in (0, 80, 1023, 65536, -1, True, False, "abc"):
            with pytest.raises(ValueError):
                ClientSettings.load(
                    base_dir=tmp_path,
                    server_url="https://coord.example.com",
                    local_game_port=bad_port,  # type: ignore[arg-type]
                )

    async def test_tunnel_spawn_and_hash_detect_winerror_225_defender_pua(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        """BUG-V3-05: WinError 225 Defender PUA emits actionable guidance & cleans temp TOML."""
        import logging

        world = tmp_path / "world"
        world.mkdir()
        cache = tmp_path / "cache"
        cache.mkdir()
        runtime = tmp_path / "runtime"
        runtime.mkdir()
        fake_frpc = runtime / ("frpc.exe" if sys.platform == "win32" else "frpc")
        fake_frpc.write_bytes(b"fake-frpc-binary")
        expected_sha = sha256_file(fake_frpc)
        ca_file = tmp_path / "frps-ca.crt"
        ca_file.write_text(
            "-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n",
            encoding="utf-8",
        )

        def _make_winerror_225() -> OSError:
            err = OSError(
                22,
                "Operation did not complete successfully because the file contains a virus "
                "or potentially unwanted software",
            )
            err.winerror = 225  # type: ignore[attr-defined]
            return err

        async def _raise_225_spawn(*_args: Any, **_kwargs: Any) -> Any:
            raise _make_winerror_225()

        monkeypatch.setattr(asyncio, "create_subprocess_exec", _raise_225_spawn)

        mgr = ClientTunnelManager(
            world,
            runtime_dir=runtime,
            cache_dir=cache,
            provider="frp",
            server_addr="vps.example.com:7000",
            auth_token="valid-token",
            trusted_ca_file=ca_file,
            tunnel_bin_sha256=expected_sha,
            host_id="win-host",
            epoch=7,
            startup_grace_seconds=0.0,
        )
        with caplog.at_level(logging.ERROR):
            started = await mgr.start_host_mode()
        assert started is False
        # Ephemeral TOML must be cleaned up on WinError 225 failure.
        assert list(cache.glob("frpc-e*.toml")) == []
        joined_spawn_logs = "\n".join(caplog.messages)
        assert "WinError 225" in joined_spawn_logs
        assert "Defender" in joined_spawn_logs
        assert "PEERHOST_TUNNEL_BIN_SHA256" in joined_spawn_logs
        assert "Get-FileHash" in joined_spawn_logs
        assert "PEERHOST_TUNNEL_PROVIDER=none" in joined_spawn_logs

        # Also detect WinError 225 when Defender blocks reading the binary during SHA-256 check.
        caplog.clear()

        def _raise_225_hash(_path: Path) -> str:
            raise _make_winerror_225()

        monkeypatch.setattr("peerhost.client.tunnel.sha256_file", _raise_225_hash)
        with caplog.at_level(logging.ERROR):
            verified = mgr._verify_executable_ready(fake_frpc)
        assert verified is False
        joined_hash_logs = "\n".join(caplog.messages)
        assert "WinError 225" in joined_hash_logs
        assert "Defender" in joined_hash_logs

    def test_frp_tls_ca_blocks_drive_relative_dotdot_and_prestrip_control_chars(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """SEC-R1-04: Reject drive-relative Windows paths, Windows '..', and pre-strip controls."""
        from pathlib import PureWindowsPath

        from peerhost.client.tunnel import _normalize_trusted_ca_path

        for win_flag in (True, False):
            monkeypatch.setattr("peerhost.client.config._is_windows_os", lambda f=win_flag: f)
            monkeypatch.setattr("peerhost.client.tunnel._is_windows_os", lambda f=win_flag: f)

            bad_inputs: list[str | PureWindowsPath] = [
                r"C:..\evil.crt",
                "C:../evil.crt",
                "C:evil.crt",
                "d:certs/ca.pem",
                "C:",
                PureWindowsPath(r"C:..\evil.crt"),
                PureWindowsPath(r"C:evil.crt"),
                "ca.pem\r\n",
                "ca.pem\n",
                "\tca.pem",
                "\r\n",
                "\n",
                "\u2028ca.pem",
                "ca.pem\u2029",
                "C:\\Users\\alice\\ca.pem\r\n",
            ]
            for bad in bad_inputs:
                with pytest.raises(ValueError, match="frp_tls_trusted_ca_file"):
                    ClientSettings._validate_frp_tls_trusted_ca_file(bad)
                with pytest.raises(ValueError, match="trusted_ca_file"):
                    _normalize_trusted_ca_path(bad)
                with pytest.raises(ValueError, match="trusted_ca_file"):
                    render_frpc_toml(
                        server_addr="vps.example.com:7000",
                        auth_token="clean-token",
                        host_id="win-host",
                        epoch=1,
                        slot_port=25600,
                        trusted_ca_file=bad,
                    )

        # Valid paths with ASCII spaces still strip cleanly.
        monkeypatch.setattr("peerhost.client.config._is_windows_os", lambda: True)
        monkeypatch.setattr("peerhost.client.tunnel._is_windows_os", lambda: True)
        assert ClientSettings._validate_frp_tls_trusted_ca_file("   ") == ""
        assert _normalize_trusted_ca_path("   ") == ""
        assert (
            ClientSettings._validate_frp_tls_trusted_ca_file(r"  C:\Users\alice\frps-ca.pem  ")
            == "C:/Users/alice/frps-ca.pem"
        )
        assert (
            _normalize_trusted_ca_path(r"  C:\Users\alice\frps-ca.pem  ")
            == "C:/Users/alice/frps-ca.pem"
        )

    async def test_tunnel_start_host_mode_serializes_concurrent_spawns(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """OBS-V3-01: Concurrent start_host_mode calls spawn exactly one tunnel process."""
        world = tmp_path / "world"
        world.mkdir()
        cache = tmp_path / "cache"
        cache.mkdir()
        ca_file = tmp_path / "ca.crt"
        ca_file.write_text("DUMMY CA", encoding="utf-8")
        fake_frpc = tmp_path / ("frpc.exe" if sys.platform == "win32" else "frpc")
        fake_frpc.write_bytes(b"fake-binary")

        mgr = ClientTunnelManager(
            world,
            cache_dir=cache,
            provider="frp",
            binary_path=fake_frpc,
            server_addr="vps.example.com:7000",
            auth_token="clean-token",
            trusted_ca_file=ca_file,
            host_id="host-race",
            epoch=5,
            slot_port=25611,
            startup_grace_seconds=0.05,
        )

        spawned_pids: list[int] = []
        stopped_pids: list[int] = []
        next_pid = 1000

        class _FakeProc:
            def __init__(self, pid: int) -> None:
                self.pid = pid
                self.returncode: int | None = None
                self.stdout = None
                self.stderr = None

            def terminate(self) -> None:
                self.returncode = 0
                stopped_pids.append(self.pid)

            async def wait(self) -> int:
                self.returncode = 0
                return 0

        async def _fake_create_subprocess_exec(*_args: Any, **_kwargs: Any) -> _FakeProc:
            nonlocal next_pid
            next_pid += 1
            proc = _FakeProc(next_pid)
            spawned_pids.append(proc.pid)
            return proc

        monkeypatch.setattr(asyncio, "create_subprocess_exec", _fake_create_subprocess_exec)

        results = await asyncio.gather(
            mgr.start_host_mode(host_id="host-race", epoch=5, slot_port=25611),
            mgr.start_host_mode(host_id="host-race", epoch=5, slot_port=25611),
        )
        try:
            assert results == [True, True]
            assert len(spawned_pids) == 1
            assert mgr.is_host_running() is True
            assert mgr._host is not None
            assert mgr._host.process.pid == spawned_pids[0]
        finally:
            await mgr.stop_host()

        assert stopped_pids == spawned_pids







