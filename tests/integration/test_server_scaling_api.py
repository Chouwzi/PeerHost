"""Integration and unit tests for Task 4 world-scaling server upgrades.

Covers:
- Additive ``ServerSettings`` fields (pack backend, S3 repr=False, auto-GC, Top-K)
- Lazy ``blobs_dir`` / ``packs_dir`` creation invariants
- Exact backward-compat API invariants (2-key session, 27-key telemetry, 14-key mutable settings,
  10-name SSE tuple)
- ``POST /world/blobs/presign``, packed + loose ``GET /world/blobs/{hash}`` + ETag 304
- ``GET /world/snapshots/{base_rev}/delta/{latest|target_rev}``
- ``GET /world/snapshots/{latest|rev}/manifest.zst``
- ``POST /world/snapshots`` ``Content-Encoding: zstd`` / ``identity`` / 415 / zstd bomb 400 & 413
  and 2-phase host lease check
- Lifespan ``peerhost-storage-maintenance`` auto-GC (initial sleep, reclaim, handoff skip)
- Admin usage 5s TTL cache, ``_check_world_quota(use_cache=False)``, >10K chunked admin snapshot
  scan, and static-only rollback ``.mca`` materialization skip vs legacy preservation
- Top-K Standby ``sync_lease`` (K=2), dynamic disk with ``local_world_mb``, incumbency hysteresis
  (+0.08 / 900s dwell), ``sum(breakdown) == score``, and ``WsHub`` world-bytes propagation
- Parallel ``GateConnectRpcAdapter.move_all_to_server`` with ``asyncio.Semaphore(20)``
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import sqlite3
import time
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any
from unittest.mock import patch

import httpx
import pytest
import zstandard

from peerhost.server.admin_files import AdminFileStore, AdminQuotaExceededError
from peerhost.server.app import create_app
from peerhost.server.config import ADMIN_MUTABLE_SETTING_KEYS, ServerSettings
from peerhost.server.election import StandbyElection
from peerhost.server.pack_store import LocalPackBackend, S3PackBackend
from peerhost.server.proxy import GateConnectRpcAdapter
from peerhost.server.snapshot_store import SnapshotStore, encode_blob_batch
from peerhost.shared.anvil import (
    COMPRESSION_ZLIB,
    ChunkSlot,
    assemble_mca,
)
from peerhost.shared.files import blake3_bytes, sha256_bytes
from peerhost.shared.protocol import (
    API_KEY_HEADER,
    BLOB_BATCH_CONTENT_TYPE,
    EPOCH_HEADER,
    FILE_HASH_HEADER,
    NODE_ID_HEADER,
    ROUTE_ADMIN_API_PREFIX,
    ROUTE_WORLD_BLOBS,
    ROUTE_WORLD_BLOBS_BATCH,
    ROUTE_WORLD_BLOBS_PRESIGN,
    ROUTE_WORLD_FILES,
    ROUTE_WORLD_SESSION,
    ROUTE_WORLD_SNAPSHOTS,
    SSE_EVENT_NAMES,
    PeerMetricsReport,
    SnapshotDetailResponse,
)

TEST_SECRET_KEY = "s" * 48
TEST_API_KEY = "k" * 36
TEST_ADMIN_KEY = "AdminKey-Scaling-0123456789-XYZ"
TEST_BASE_URL = "http://testserver"
TEST_ORIGIN = "http://testserver"


def _make_settings(tmp_path: Path, **overrides: Any) -> ServerSettings:
    repo = tmp_path / "repo"
    repo.mkdir(parents=True, exist_ok=True)
    defaults: dict[str, Any] = {
        "secret_key": TEST_SECRET_KEY,
        "api_key": TEST_API_KEY,
        "admin_key": TEST_ADMIN_KEY,
        "require_api_key": True,
        "allow_anonymous_read": False,
        "repo_root": repo,
        "storage_dir": tmp_path / "storage",
        "rate_limit_requests": 10_000,
        "rate_limit_window_seconds": 60,
        "enable_tunnel": False,
        "enable_docs": False,
        "auto_gc_interval_seconds": 300.0,
    }
    defaults.update(overrides)
    return ServerSettings(**defaults)


@contextlib.asynccontextmanager
async def _open_client(
    app: Any,
    *,
    client_ip: str = "127.0.0.1",
) -> AsyncIterator[httpx.AsyncClient]:
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app, client=(client_ip, 50000))
        async with httpx.AsyncClient(transport=transport, base_url=TEST_BASE_URL) as client:
            yield client


def _origin_headers(*, csrf: str | None = None) -> dict[str, str]:
    headers = {"Origin": TEST_ORIGIN, "Sec-Fetch-Site": "same-origin"}
    if csrf is not None:
        headers["X-CSRF-Token"] = csrf
    return headers


async def _admin_login(client: httpx.AsyncClient) -> dict[str, Any]:
    resp = await client.post(
        f"{ROUTE_ADMIN_API_PREFIX}/auth/login",
        json={"admin_key": TEST_ADMIN_KEY},
        headers=_origin_headers(),
    )
    assert resp.status_code == 200, resp.text
    return dict(resp.json())


async def _claim_host(
    client: httpx.AsyncClient, host_id: str = "host-alpha"
) -> tuple[str, int, dict[str, str]]:
    resp = await client.post(
        ROUTE_WORLD_SESSION,
        json={"host_id": host_id},
        headers={API_KEY_HEADER: TEST_API_KEY},
    )
    assert resp.status_code == 201, resp.text
    data = resp.json()
    token = data["token"]
    epoch = int(data["host_epoch"])
    return token, epoch, {"Authorization": f"Bearer {token}", EPOCH_HEADER: str(epoch)}


def _build_tiny_mca(chunks: dict[int, bytes]) -> tuple[bytes, dict[str, bytes]]:
    slots: list[ChunkSlot | None] = [None] * 1024
    blobs: dict[str, bytes] = {}
    for slot_idx, payload in sorted(chunks.items()):
        digest = blake3_bytes(payload)
        blobs[digest] = payload
        slots[slot_idx] = ChunkSlot(
            slot_idx=slot_idx,
            compression_type=COMPRESSION_ZLIB,
            timestamp=1_700_000_000 + slot_idx,
            blob_hash=digest,
            payload_size=len(payload),
        )
    return assemble_mca(slots, blobs.__getitem__), blobs


# ---------------------------------------------------------------------------
# 1. ServerSettings additive fields, lazy dirs & backward-compat invariants
# ---------------------------------------------------------------------------


class TestServerSettingsScalingAndInvariants:
    def test_scaling_settings_defaults_bounds_repr_and_s3_validation(self, tmp_path: Path) -> None:
        s = _make_settings(tmp_path)
        assert s.auto_gc_interval_seconds == 300.0
        assert s.pack_backend == "local"
        assert s.pack_target_bytes == 16 * 1024 * 1024
        assert s.max_snapshot_commit_raw_bytes == 64 * 1024 * 1024
        assert s.pack_s3_endpoint == ""
        assert s.pack_s3_bucket == ""
        assert s.pack_s3_region == "auto"
        assert s.pack_s3_prefix == "peerhost/packs/"
        assert s.pack_s3_access_key_id == ""
        assert s.pack_s3_secret_access_key == ""
        assert s.pack_s3_allow_insecure_http is False
        assert s.standby_max_sync_peers == 2

        with pytest.raises(ValueError):
            _make_settings(tmp_path, standby_max_sync_peers=0)
        with pytest.raises(ValueError):
            _make_settings(tmp_path, standby_max_sync_peers=17)

        s3_settings = _make_settings(
            tmp_path,
            pack_backend="s3",
            pack_s3_endpoint="https://r2.example.com",
            pack_s3_bucket="peerhost-bucket",
            pack_s3_access_key_id="AKIA_SUPER_SECRET_ID_123",
            pack_s3_secret_access_key="SECRET_ACCESS_VALUE_987654",
        )
        rendered = repr(s3_settings)
        assert "AKIA_SUPER_SECRET_ID_123" not in rendered
        assert "SECRET_ACCESS_VALUE_987654" not in rendered

        missing_s3 = _make_settings(tmp_path, pack_backend="s3")
        with pytest.raises(ValueError, match="PEERHOST_PACK_S3"):
            missing_s3.validate_runtime()

    async def test_lazy_dirs_and_exact_backward_compat_contracts(self, tmp_path: Path) -> None:
        settings = _make_settings(tmp_path)
        app = create_app(settings)

        # Neither blobs_dir nor packs_dir may be created by create_app().
        assert not settings.resolved_meta_dir.exists()
        assert not settings.resolved_blobs_dir.exists()
        assert not settings.resolved_packs_dir.exists()
        assert isinstance(app.state.snapshot_store.pack_backend, LocalPackBackend)

        # Frozen contract tuples untouched.
        assert len(ADMIN_MUTABLE_SETTING_KEYS) == 14
        assert len(SSE_EVENT_NAMES) == 11
        assert "client_log" in SSE_EVENT_NAMES

        async with _open_client(app) as client:
            # Even after lifespan startup, packs_dir stays lazy until first write.
            assert not settings.resolved_packs_dir.exists()

            # GET /world/session exact 2 keys.
            sess = await client.get(ROUTE_WORLD_SESSION, headers={API_KEY_HEADER: TEST_API_KEY})
            assert sess.status_code == 200
            assert set(sess.json().keys()) == {"is_locked", "host_id"}

            # GET /admin/api/telemetry exact 27 keys.
            await _admin_login(client)
            tel = await client.get(f"{ROUTE_ADMIN_API_PREFIX}/telemetry")
            assert tel.status_code == 200
            assert len(tel.json()) == 27

            # Admin mutable settings exact 14 keys.
            cfg = await client.get(f"{ROUTE_ADMIN_API_PREFIX}/settings")
            assert cfg.status_code == 200
            assert tuple(cfg.json()["mutable"].keys()) == ADMIN_MUTABLE_SETTING_KEYS

    def test_pack_backend_modes_loose_local_s3(self, tmp_path: Path) -> None:
        app_loose = create_app(_make_settings(tmp_path / "loose", pack_backend="loose"))
        assert app_loose.state.snapshot_store.pack_backend is None

        app_local = create_app(_make_settings(tmp_path / "local", pack_backend="local"))
        assert isinstance(app_local.state.snapshot_store.pack_backend, LocalPackBackend)

        app_s3 = create_app(
            _make_settings(
                tmp_path / "s3",
                pack_backend="s3",
                pack_s3_endpoint="https://s3.example.com",
                pack_s3_bucket="my-bucket",
                pack_s3_access_key_id="ak-id",
                pack_s3_secret_access_key="sk-secret",
            )
        )
        assert isinstance(app_s3.state.snapshot_store.pack_backend, S3PackBackend)
        app_s3.state.snapshot_store.close_sync()

    def test_snapshot_commit_body_limit_honors_settings_and_none_fallback(
        self, tmp_path: Path
    ) -> None:
        from peerhost.server.app import _SNAPSHOT_COMMIT_BODY_LIMIT_BYTES, _resolve_body_limit

        assert _SNAPSHOT_COMMIT_BODY_LIMIT_BYTES == 8 * 1024 * 1024
        assert _resolve_body_limit("POST", ROUTE_WORLD_SNAPSHOTS, None) == 8 * 1024 * 1024

        default_settings = _make_settings(tmp_path / "default")
        assert (
            _resolve_body_limit("POST", ROUTE_WORLD_SNAPSHOTS, default_settings)
            == default_settings.max_snapshot_commit_raw_bytes
            == 64 * 1024 * 1024
        )

        custom_settings = _make_settings(
            tmp_path / "custom",
            max_snapshot_commit_raw_bytes=16 * 1024 * 1024,
        )
        assert (
            _resolve_body_limit("POST", ROUTE_WORLD_SNAPSHOTS, custom_settings)
            == 16 * 1024 * 1024
        )

    def test_orphan_gc_grace_alias_propagates_to_snapshot_store_staging_grace(
        self, tmp_path: Path
    ) -> None:
        settings = _make_settings(tmp_path / "alias", orphan_gc_grace_seconds=45.0)
        app = create_app(settings)
        assert app.state.snapshot_store._orphan_staging_grace_seconds == 45.0

    async def test_blob_batch_midstream_lease_check_uses_lock_free_fast_path(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import peerhost.server.snapshot_store as snap_mod

        monkeypatch.setattr(snap_mod, "_LEASE_CHECK_INTERVAL_SECONDS", 0.0)
        app = create_app(_make_settings(tmp_path / "fast_lease"))
        async with _open_client(app) as client:
            _token, _epoch, bearer = await _claim_host(client, host_id="host-fast-lease")

            fast_calls = 0
            orig_fast = app.state.session_store.verify_active_host_epoch_fast

            async def _spy_fast(*args: Any, **kwargs: Any) -> int:
                nonlocal fast_calls
                fast_calls += 1
                return await orig_fast(*args, **kwargs)

            async def _forbid_claims(*args: Any, **kwargs: Any) -> Any:
                raise AssertionError(
                    "Mid-stream _lease_check must use lock-free verify_active_host_epoch_fast"
                )

            monkeypatch.setattr(
                app.state.session_store, "verify_active_host_epoch_fast", _spy_fast
            )
            monkeypatch.setattr(
                app.state.session_store, "verify_active_host_claims", _forbid_claims
            )

            payload = b"lock-free-midstream-check-" * 64
            digest = blake3_bytes(payload)
            wire = encode_blob_batch([(digest, payload, False)])

            async def _chunked_body() -> AsyncIterator[bytes]:
                mid = len(wire) // 2
                yield wire[:mid]
                await asyncio.sleep(0.03)
                yield wire[mid:]

            resp = await client.post(
                ROUTE_WORLD_BLOBS_BATCH,
                content=_chunked_body(),
                headers={**bearer, "Content-Type": BLOB_BATCH_CONTENT_TYPE},
            )
            assert resp.status_code == 201, resp.text
            # Phase-1 auth check + at least 1 mid-stream _lease_check via fast path.
            assert fast_calls >= 2


# ---------------------------------------------------------------------------
# 2. Packed blobs, presign, delta, manifest.zst, Content-Encoding: zstd
# ---------------------------------------------------------------------------


class TestScalingBlobAndSnapshotRoutes:
    async def test_packed_and_loose_blob_get_304_and_presign(self, tmp_path: Path) -> None:
        settings = _make_settings(tmp_path)

        # Pre-seed a loose blob directly via SnapshotStore(pack_backend=None).
        loose_raw = b"legacy-loose-blob-content-" * 10
        loose_hash = blake3_bytes(loose_raw)
        pre = SnapshotStore(
            settings.resolved_meta_dir / "snapshots.db",
            settings.resolved_blobs_dir,
            pack_backend=None,
        )
        await pre.open()

        async def _loose_wire() -> AsyncIterator[bytes]:
            yield encode_blob_batch([(loose_hash, loose_raw, False)])

        await pre.put_blob_batch(_loose_wire())
        await pre.close()

        app = create_app(settings)
        api_hdr = {API_KEY_HEADER: TEST_API_KEY}

        async with _open_client(app) as client:
            _, _, bearer = await _claim_host(client)

            packed_raw = b"packed-blob-payload-data-" * 30
            packed_hash = blake3_bytes(packed_raw)
            missing_hash = blake3_bytes(b"never-uploaded")

            up = await client.post(
                ROUTE_WORLD_BLOBS_BATCH,
                content=encode_blob_batch([(packed_hash, packed_raw, True)]),
                headers={**bearer, "Content-Type": BLOB_BATCH_CONTENT_TYPE},
            )
            assert up.status_code == 201
            assert settings.resolved_packs_dir.is_dir()
            assert list(settings.resolved_packs_dir.glob("*.phpack"))

            # Both loose and packed blobs return 200 OK with immutable Cache-Control.
            r_loose = await client.get(f"{ROUTE_WORLD_BLOBS}/{loose_hash}", headers=api_hdr)
            assert r_loose.status_code == 200
            assert r_loose.content == loose_raw
            assert "immutable" in r_loose.headers["cache-control"]

            r_packed = await client.get(f"{ROUTE_WORLD_BLOBS}/{packed_hash}", headers=api_hdr)
            assert r_packed.status_code == 200
            assert r_packed.content == packed_raw
            assert "immutable" in r_packed.headers["cache-control"]

            # Packed ETag 304 must NOT read the packfile.
            with patch.object(
                app.state.snapshot_store,
                "read_blob_bytes",
                side_effect=AssertionError("read_blob_bytes must not run on 304"),
            ):
                r_304 = await client.get(
                    f"{ROUTE_WORLD_BLOBS}/{packed_hash}",
                    headers={**api_hdr, "If-None-Match": r_packed.headers["etag"]},
                )
            assert r_304.status_code == 304

            # POST /world/blobs/presign is routed before GET /world/blobs/{blob_hash}.
            presign_local = await client.post(
                ROUTE_WORLD_BLOBS_PRESIGN,
                json={"hashes": [packed_hash, loose_hash, missing_hash]},
                headers=api_hdr,
            )
            assert presign_local.status_code == 200
            pl_body = presign_local.json()
            assert pl_body["packs"] == []
            assert set(pl_body["fallback_hashes"]) == {packed_hash, loose_hash}
            assert pl_body["missing_hashes"] == [missing_hash]
            assert pl_body["expires_in"] == 0

    async def test_presign_route_with_s3_pack_backend(self, tmp_path: Path) -> None:
        stored_objects: dict[str, bytes] = {}

        def _s3_handler(req: httpx.Request) -> httpx.Response:
            if req.method == "PUT":
                stored_objects[req.url.path] = req.content
                return httpx.Response(200)
            if req.method == "GET":
                data = stored_objects.get(req.url.path)
                if data is None:
                    return httpx.Response(404)
                return httpx.Response(200, content=data)
            return httpx.Response(204)

        settings = _make_settings(
            tmp_path,
            pack_backend="s3",
            pack_s3_endpoint="https://r2.example.com",
            pack_s3_bucket="world-packs",
            pack_s3_access_key_id="ak-test",
            pack_s3_secret_access_key="sk-test",
        )
        app = create_app(settings)
        # Replace S3 transport with in-memory mock transport for deterministic offline test.
        s3_backend = S3PackBackend(
            endpoint_url="https://r2.example.com",
            bucket="world-packs",
            access_key_id="ak-test",
            secret_access_key="sk-test",
            transport=httpx.MockTransport(_s3_handler),
        )
        app.state.snapshot_store.close_sync()
        app.state.snapshot_store = SnapshotStore(
            settings.resolved_meta_dir / "snapshots.db",
            settings.resolved_blobs_dir,
            policy=app.state.world_store.policy,
            pack_backend=s3_backend,
        )

        api_hdr = {API_KEY_HEADER: TEST_API_KEY}
        async with _open_client(app) as client:
            _, _, bearer = await _claim_host(client)
            raw = b"s3-packed-payload-" * 20
            digest = blake3_bytes(raw)
            up = await client.post(
                ROUTE_WORLD_BLOBS_BATCH,
                content=encode_blob_batch([(digest, raw, True)]),
                headers={**bearer, "Content-Type": BLOB_BATCH_CONTENT_TYPE},
            )
            assert up.status_code == 201
            assert len(stored_objects) == 1

            resp = await client.post(
                ROUTE_WORLD_BLOBS_PRESIGN,
                json={"hashes": [digest]},
                headers=api_hdr,
            )
            assert resp.status_code == 200
            body = resp.json()
            assert body["fallback_hashes"] == []
            assert body["missing_hashes"] == []
            assert body["expires_in"] > 0
            assert len(body["packs"]) == 1
            pack_entry = body["packs"][0]
            assert pack_entry["url"].startswith("https://r2.example.com/world-packs/")
            assert "X-Amz-Signature=" in pack_entry["url"]
            assert pack_entry["ranges"][0]["blob_hash"] == digest
            assert resp.headers.get("cache-control") == "no-store"

    async def test_delta_manifest_zst_and_zstd_commit_routes(self, tmp_path: Path) -> None:
        settings = _make_settings(tmp_path, max_snapshot_commit_raw_bytes=16 * 1024)
        app = create_app(settings)
        api_hdr = {API_KEY_HEADER: TEST_API_KEY}

        async with _open_client(app) as client:
            token, epoch, bearer = await _claim_host(client)
            raw_a = b"file-alpha-v1-" * 20
            raw_b = b"file-beta-v1-" * 20
            raw_a2 = b"file-alpha-v2-" * 20
            raw_c = b"file-gamma-v3-" * 20
            ha, hb, ha2, hc = (
                blake3_bytes(raw_a),
                blake3_bytes(raw_b),
                blake3_bytes(raw_a2),
                blake3_bytes(raw_c),
            )
            assert (
                await client.post(
                    ROUTE_WORLD_BLOBS_BATCH,
                    content=encode_blob_batch(
                        [
                            (ha, raw_a, False),
                            (hb, raw_b, False),
                            (ha2, raw_a2, False),
                            (hc, raw_c, False),
                        ]
                    ),
                    headers={**bearer, "Content-Type": BLOB_BATCH_CONTENT_TYPE},
                )
            ).status_code == 201

            # Commit rev 1 with explicit Content-Encoding: identity (case-insensitive).
            c1_payload = {
                "expected_epoch": epoch,
                "base_rev": 0,
                "files": [
                    {
                        "path": "world/a.dat",
                        "mode": "whole",
                        "size_bytes": len(raw_a),
                        "blake3_hex": ha,
                        "sha256_hex": sha256_bytes(raw_a),
                        "blob_hash": ha,
                    },
                    {
                        "path": "world/b.dat",
                        "mode": "whole",
                        "size_bytes": len(raw_b),
                        "blake3_hex": hb,
                        "sha256_hex": sha256_bytes(raw_b),
                        "blob_hash": hb,
                    },
                ],
            }
            r1 = await client.post(
                ROUTE_WORLD_SNAPSHOTS,
                content=json.dumps(c1_payload).encode("utf-8"),
                headers={
                    **bearer,
                    "Content-Type": "application/json",
                    "Content-Encoding": "IDENTITY",
                },
            )
            assert r1.status_code == 201, r1.text
            assert r1.json()["rev"] == 1

            # Unsupported Content-Encoding rejected with HTTP 415.
            r_415 = await client.post(
                ROUTE_WORLD_SNAPSHOTS,
                content=b"irrelevant",
                headers={
                    **bearer,
                    "Content-Type": "application/json",
                    "Content-Encoding": "gzip",
                },
            )
            assert r_415.status_code == 415

            # Corrupt zstd payload rejected with HTTP 400.
            r_corrupt = await client.post(
                ROUTE_WORLD_SNAPSHOTS,
                content=b"not-a-zstd-frame",
                headers={
                    **bearer,
                    "Content-Type": "application/json",
                    "Content-Encoding": "zstd",
                },
            )
            assert r_corrupt.status_code == 400

            # Zstd ratio bomb (2 MiB of zeros -> ratio >> 20) rejected with HTTP 400.
            cctx = zstandard.ZstdCompressor(level=3)
            bomb_wire = cctx.compress(b"\x00" * (2 * 1024 * 1024))
            r_bomb = await client.post(
                ROUTE_WORLD_SNAPSHOTS,
                content=bomb_wire,
                headers={
                    **bearer,
                    "Content-Type": "application/json",
                    "Content-Encoding": "zstd",
                },
            )
            assert r_bomb.status_code == 400

            # Oversized raw payload (ratio < 20, raw > max_snapshot_commit_raw_bytes=16 KiB) -> 413.
            # Semi-random hex bytes: compressed ~12 KiB (ratio ~2x), raw 24 KiB.
            incompressible = "".join(f"{(i * 2654435761) & 0xFFFFFFFF:08x}" for i in range(3072))
            oversized_raw = json.dumps({"note": incompressible}).encode("utf-8")
            oversized_wire = cctx.compress(oversized_raw)
            assert len(oversized_wire) < settings.max_snapshot_commit_raw_bytes
            assert len(oversized_raw) > settings.max_snapshot_commit_raw_bytes
            r_413 = await client.post(
                ROUTE_WORLD_SNAPSHOTS,
                content=oversized_wire,
                headers={
                    **bearer,
                    "Content-Type": "application/json",
                    "Content-Encoding": "zstd",
                },
            )
            assert r_413.status_code == 413

            # Valid zstd-compressed commit rev 2 (update a.dat, delete b.dat).
            c2_payload = {
                "expected_epoch": epoch,
                "base_rev": 1,
                "files": [
                    {
                        "path": "world/a.dat",
                        "mode": "whole",
                        "size_bytes": len(raw_a2),
                        "blake3_hex": ha2,
                        "sha256_hex": sha256_bytes(raw_a2),
                        "blob_hash": ha2,
                    }
                ],
                "deleted": ["world/b.dat"],
            }
            c2_wire = cctx.compress(json.dumps(c2_payload).encode("utf-8"))
            r2 = await client.post(
                ROUTE_WORLD_SNAPSHOTS,
                content=c2_wire,
                headers={
                    **bearer,
                    "Content-Type": "application/json",
                    "Content-Encoding": "ZSTD",
                },
            )
            assert r2.status_code == 201, r2.text
            assert r2.json()["rev"] == 2

            # Commit rev 3 adding c.dat.
            r3 = await client.post(
                ROUTE_WORLD_SNAPSHOTS,
                json={
                    "expected_epoch": epoch,
                    "base_rev": 2,
                    "files": [
                        {
                            "path": "world/c.dat",
                            "mode": "whole",
                            "size_bytes": len(raw_c),
                            "blake3_hex": hc,
                            "sha256_hex": sha256_bytes(raw_c),
                            "blob_hash": hc,
                        }
                    ],
                },
                headers=bearer,
            )
            assert r3.status_code == 201
            assert r3.json()["rev"] == 3

            # Delta routes: /{base_rev}/delta/{target_rev} and /{base_rev}/delta/latest.
            d12 = await client.get(f"{ROUTE_WORLD_SNAPSHOTS}/1/delta/2", headers=api_hdr)
            assert d12.status_code == 200
            d12_body = d12.json()
            assert d12_body["base_rev"] == 1
            assert d12_body["summary"]["rev"] == 2
            assert [f["path"] for f in d12_body["files"]] == ["world/a.dat"]
            assert d12_body["deleted"] == ["world/b.dat"]

            app.state.election.register_peer("peer-delta", opt_in_host=True, java_ready=True)
            d1_lat = await client.get(
                f"{ROUTE_WORLD_SNAPSHOTS}/1/delta/latest",
                headers={**api_hdr, NODE_ID_HEADER: "peer-delta"},
            )
            assert d1_lat.status_code == 200
            d1_lat_body = d1_lat.json()
            assert d1_lat_body["base_rev"] == 1
            assert d1_lat_body["summary"]["rev"] == 3
            assert [f["path"] for f in d1_lat_body["files"]] == ["world/a.dat", "world/c.dat"]
            assert d1_lat_body["deleted"] == ["world/b.dat"]
            peer_delta = next(
                p for p in app.state.election.rank("host-alpha", 3) if p.host_id == "peer-delta"
            )
            assert peer_delta.last_synced_rev == 3

            # Missing base_rev -> 404.
            assert (
                await client.get(f"{ROUTE_WORLD_SNAPSHOTS}/999/delta/latest", headers=api_hdr)
            ).status_code == 404

            # manifest.zst routes (both /latest/manifest.zst and /{rev}/manifest.zst).
            dctx = zstandard.ZstdDecompressor()
            mz_latest = await client.get(
                f"{ROUTE_WORLD_SNAPSHOTS}/latest/manifest.zst", headers=api_hdr
            )
            assert mz_latest.status_code == 200
            assert mz_latest.headers["content-type"] == "application/zstd"
            parsed_latest = SnapshotDetailResponse.model_validate_json(
                dctx.decompress(mz_latest.content, max_output_size=1024 * 1024)
            )
            assert parsed_latest.summary.rev == 3
            assert [f.path for f in parsed_latest.files] == ["world/a.dat", "world/c.dat"]

            # ETag 304 on manifest.zst.
            mz_304 = await client.get(
                f"{ROUTE_WORLD_SNAPSHOTS}/latest/manifest.zst",
                headers={**api_hdr, "If-None-Match": mz_latest.headers["etag"]},
            )
            assert mz_304.status_code == 304

            mz_rev1 = await client.get(f"{ROUTE_WORLD_SNAPSHOTS}/1/manifest.zst", headers=api_hdr)
            assert mz_rev1.status_code == 200
            parsed_rev1 = SnapshotDetailResponse.model_validate_json(
                dctx.decompress(mz_rev1.content, max_output_size=1024 * 1024)
            )
            assert parsed_rev1.summary.rev == 1
            assert [f.path for f in parsed_rev1.files] == ["world/a.dat", "world/b.dat"]

            assert (
                await client.get(f"{ROUTE_WORLD_SNAPSHOTS}/999/manifest.zst", headers=api_hdr)
            ).status_code == 404

            # Release token so session isn't left locked.
            assert (
                await client.delete(
                    ROUTE_WORLD_SESSION,
                    headers={"Authorization": f"Bearer {token}", EPOCH_HEADER: str(epoch)},
                )
            ).status_code == 204


# ---------------------------------------------------------------------------
# 3. Lifespan auto-GC background task (initial sleep, reclaim, handoff skip)
# ---------------------------------------------------------------------------


class TestLifespanAutoGc:
    async def test_auto_gc_sleeps_before_first_cycle_and_reclaims_aged_orphans(
        self, tmp_path: Path
    ) -> None:
        # 1) Long interval: must NOT reclaim immediately on startup.
        app_slow = create_app(_make_settings(tmp_path / "slow", auto_gc_interval_seconds=60.0))
        async with _open_client(app_slow):
            task = getattr(app_slow.state, "maintenance_task", None)
            assert task is not None
            assert task.get_name() == "peerhost-storage-maintenance"
            assert not task.done()

            orphan = b"slow-interval-orphan-blob"
            oh = blake3_bytes(orphan)

            async def _w1() -> AsyncIterator[bytes]:
                yield encode_blob_batch([(oh, orphan, False)])

            await app_slow.state.snapshot_store.put_blob_batch(_w1())
            conn = sqlite3.connect(app_slow.state.snapshot_store.db_path)
            try:
                conn.execute(
                    "UPDATE blobs SET created_at = ? WHERE hash = ?", (time.time() - 7200, oh)
                )
                conn.commit()
            finally:
                conn.close()

            def _blob_exists(db_path: Path, digest: str) -> bool:
                c = sqlite3.connect(db_path)
                try:
                    return (
                        c.execute("SELECT 1 FROM blobs WHERE hash = ?", (digest,)).fetchone()
                        is not None
                    )
                finally:
                    c.close()

            await asyncio.sleep(0.05)
            # Still present because initial sleep is 60s.
            assert _blob_exists(app_slow.state.snapshot_store.db_path, oh) is True

        # 2) Short interval: automatically reclaims aged orphan & obsolete pack after initial sleep.
        settings_fast = _make_settings(tmp_path / "fast", auto_gc_interval_seconds=0.05)
        app_fast = create_app(settings_fast)
        async with _open_client(app_fast):
            orphan = b"fast-auto-gc-orphan-blob-" * 10
            oh = blake3_bytes(orphan)

            async def _w2() -> AsyncIterator[bytes]:
                yield encode_blob_batch([(oh, orphan, False)])

            await app_fast.state.snapshot_store.put_blob_batch(_w2())
            assert len(list(settings_fast.resolved_packs_dir.glob("*.phpack"))) == 1

            # Age blob past staging grace so auto-GC reclaims it on next cycle.
            conn = sqlite3.connect(app_fast.state.snapshot_store.db_path)
            try:
                conn.execute(
                    "UPDATE blobs SET created_at = ? WHERE hash = ?", (time.time() - 7200, oh)
                )
                conn.commit()
            finally:
                conn.close()

            deadline = time.monotonic() + 2.0
            reclaimed = False
            while time.monotonic() < deadline:
                if not _blob_exists(app_fast.state.snapshot_store.db_path, oh):
                    reclaimed = True
                    break
                await asyncio.sleep(0.03)
            assert reclaimed is True
            assert list(settings_fast.resolved_packs_dir.glob("*.phpack")) == []

        assert app_fast.state.maintenance_task is None

    async def test_auto_gc_skips_when_handoff_is_active(self, tmp_path: Path) -> None:
        settings = _make_settings(tmp_path, auto_gc_interval_seconds=0.03)
        app = create_app(settings)
        async with _open_client(app):
            # Mark handoff active before aging the orphan blob.
            app.state.ws_hub._set_handoff_phase("FLUSHING")

            orphan = b"handoff-protected-orphan"
            oh = blake3_bytes(orphan)

            async def _w() -> AsyncIterator[bytes]:
                yield encode_blob_batch([(oh, orphan, False)])

            await app.state.snapshot_store.put_blob_batch(_w())
            conn = sqlite3.connect(app.state.snapshot_store.db_path)
            try:
                conn.execute(
                    "UPDATE blobs SET created_at = ? WHERE hash = ?", (time.time() - 7200, oh)
                )
                conn.commit()
            finally:
                conn.close()

            def _blob_exists(digest: str) -> bool:
                c = sqlite3.connect(app.state.snapshot_store.db_path)
                try:
                    return (
                        c.execute("SELECT 1 FROM blobs WHERE hash = ?", (digest,)).fetchone()
                        is not None
                    )
                finally:
                    c.close()

            await asyncio.sleep(0.15)
            # Still present while handoff is active!
            assert _blob_exists(oh) is True

            # Return handoff to IDLE -> next cycle reclaims it.
            app.state.ws_hub._set_handoff_phase("IDLE")
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline:
                if not _blob_exists(oh):
                    break
                await asyncio.sleep(0.03)
            assert _blob_exists(oh) is False


# ---------------------------------------------------------------------------
# 4. Admin usage cache, >10K chunked admin snapshot scan & rollback split
# ---------------------------------------------------------------------------


class TestAdminScalingAndPlaneSplit:
    def test_admin_usage_5s_ttl_cache_invalidation_and_live_quota_check(
        self, tmp_path: Path
    ) -> None:
        now = [1000.0]
        world_dir = tmp_path / "world_data"
        meta_dir = tmp_path / "meta"
        world_dir.mkdir()
        meta_dir.mkdir()
        (world_dir / "note.txt").write_bytes(b"12345")

        store = AdminFileStore(
            world_dir,
            meta_dir,
            max_world_bytes=100,
            clock=lambda: now[0],
        )

        # First call populates cache.
        assert store.compute_world_usage(use_cache=True) == (5, 1)

        # Out-of-band file added while cache is warm (< 5s):
        (world_dir / "external.bin").write_bytes(b"x" * 90)
        now[0] += 2.0
        assert store.compute_world_usage(use_cache=True) == (5, 1)
        assert store.list_directory().world_bytes == 5

        # use_cache=False reads live disk immediately.
        assert store.compute_world_usage(use_cache=False) == (95, 2)

        # Quota check MUST use use_cache=False even if cache is stale.
        now[0] += 10.0  # expire cache
        (world_dir / "external.bin").unlink()
        assert store.compute_world_usage(use_cache=True) == (5, 1)
        # Now drop 90 bytes externally while cache says 5 bytes:
        (world_dir / "external.bin").write_bytes(b"x" * 90)
        with pytest.raises(AdminQuotaExceededError):
            store.write_text_file("second.txt", "0123456789")  # 95 + 10 = 105 > 100!

        # Advancing clock >= 5s expires cache.
        now[0] += 5.1
        assert store.compute_world_usage(use_cache=True) == (95, 2)

        # Admin mutation invalidates cache immediately.
        (world_dir / "external.bin").unlink()
        store.write_text_file("note.txt", "ab")
        assert store.compute_world_usage(use_cache=True) == (2, 1)

    async def test_world_store_upload_and_delete_invalidate_admin_usage_cache(
        self, tmp_path: Path
    ) -> None:
        app = create_app(_make_settings(tmp_path))
        async with _open_client(app) as client:
            _, _, bearer = await _claim_host(client)
            # Prime cache at 0 bytes.
            assert app.state.admin_files.compute_world_usage(use_cache=True) == (0, 0)

            payload = b"hello-world-usage-cache"
            up = await client.post(
                f"{ROUTE_WORLD_FILES}/world/info.dat",
                content=payload,
                headers={**bearer, FILE_HASH_HEADER: sha256_bytes(payload)},
            )
            assert up.status_code == 201
            # Cache must be invalidated immediately so use_cache=True sees new size.
            assert app.state.admin_files.compute_world_usage(use_cache=True) == (len(payload), 1)

            dl = await client.delete(f"{ROUTE_WORLD_FILES}/world/info.dat", headers=bearer)
            assert dl.status_code == 204
            assert app.state.admin_files.compute_world_usage(use_cache=True) == (0, 0)

    async def test_admin_trigger_snapshot_handles_over_10k_unique_chunks(
        self, tmp_path: Path
    ) -> None:
        app = create_app(_make_settings(tmp_path))
        async with _open_client(app) as client:
            csrf = (await _admin_login(client))["csrf_token"]
            hdr = _origin_headers(csrf=csrf)

            # Create 11 tiny valid .mca files x 1000 unique chunks = 11,000 blobs (> 10,000).
            region_dir = app.state.settings.resolved_world_dir / "world" / "region"
            region_dir.mkdir(parents=True, exist_ok=True)
            for reg_idx in range(11):
                chunk_map = {
                    slot: f"reg={reg_idx}:slot={slot}:payload".encode() for slot in range(1000)
                }
                mca_bytes, _ = _build_tiny_mca(chunk_map)
                (region_dir / f"r.{reg_idx}.0.mca").write_bytes(mca_bytes)

            probe_sizes: list[int] = []
            orig_find = app.state.snapshot_store.find_missing_blobs

            async def _spy_find(hashes: Any) -> list[str]:
                probe_sizes.append(len(hashes))
                return await orig_find(hashes)

            with patch.object(
                app.state.snapshot_store, "find_missing_blobs", side_effect=_spy_find
            ):
                resp = await client.post(
                    f"{ROUTE_ADMIN_API_PREFIX}/snapshots/trigger",
                    json={"note": "over-10k-chunks"},
                    headers=hdr,
                )
            assert resp.status_code == 200, resp.text
            assert resp.json()["status"] == "committed"
            assert resp.json()["rev"] == 1
            assert len(probe_sizes) >= 2
            assert all(sz <= 10_000 for sz in probe_sizes)
            assert sum(probe_sizes) >= 11_000

    async def test_admin_rollback_skips_mca_when_world_dir_static_only_and_preserves_legacy_mca(
        self, tmp_path: Path
    ) -> None:
        app = create_app(_make_settings(tmp_path))
        async with _open_client(app) as client:
            csrf = (await _admin_login(client))["csrf_token"]
            hdr = _origin_headers(csrf=csrf)
            _, epoch, bearer = await _claim_host(client)

            # Build rev 1 containing both world/region/r.0.0.mca and world/level.dat.
            mca_v1, mca_v1_blobs = _build_tiny_mca({0: b"chunk-v1-data"})
            mca_v1_b3 = blake3_bytes(mca_v1)
            level_v1 = b"level-v1"
            level_v1_b3 = blake3_bytes(level_v1)
            level_v2 = b"level-v2"
            level_v2_b3 = blake3_bytes(level_v2)

            items = [(h, b, False) for h, b in mca_v1_blobs.items()]
            items.extend([(level_v1_b3, level_v1, False), (level_v2_b3, level_v2, False)])
            assert (
                await client.post(
                    ROUTE_WORLD_BLOBS_BATCH,
                    content=encode_blob_batch(items),
                    headers={**bearer, "Content-Type": BLOB_BATCH_CONTENT_TYPE},
                )
            ).status_code == 201

            chunk_hash = next(iter(mca_v1_blobs))
            assert (
                await client.post(
                    ROUTE_WORLD_SNAPSHOTS,
                    json={
                        "expected_epoch": epoch,
                        "base_rev": 0,
                        "files": [
                            {
                                "path": "world/region/r.0.0.mca",
                                "mode": "anvil_mca",
                                "size_bytes": len(mca_v1),
                                "blake3_hex": mca_v1_b3,
                                "sha256_hex": sha256_bytes(mca_v1),
                                "chunks": [
                                    {
                                        "slot_idx": 0,
                                        "compression_type": COMPRESSION_ZLIB,
                                        "timestamp_sec": 1_700_000_000,
                                        "payload_size": len(mca_v1_blobs[chunk_hash]),
                                        "blob_hash": chunk_hash,
                                    }
                                ],
                            },
                            {
                                "path": "world/level.dat",
                                "mode": "whole",
                                "size_bytes": len(level_v1),
                                "blake3_hex": level_v1_b3,
                                "sha256_hex": sha256_bytes(level_v1),
                                "blob_hash": level_v1_b3,
                            },
                        ],
                    },
                    headers=bearer,
                )
            ).status_code == 201

            assert (
                await client.post(
                    ROUTE_WORLD_SNAPSHOTS,
                    json={
                        "expected_epoch": epoch,
                        "base_rev": 1,
                        "files": [
                            {
                                "path": "world/level.dat",
                                "mode": "whole",
                                "size_bytes": len(level_v2),
                                "blake3_hex": level_v2_b3,
                                "sha256_hex": sha256_bytes(level_v2),
                                "blob_hash": level_v2_b3,
                            }
                        ],
                    },
                    headers=bearer,
                )
            ).status_code == 201

            # Release lock so rollback triggers unlocked materialization path.
            assert (await client.delete(ROUTE_WORLD_SESSION, headers=bearer)).status_code == 204

            world_dir = app.state.settings.resolved_world_dir
            (world_dir / "server.properties").write_text("motd=Static\n", encoding="utf-8")
            (world_dir / "world").mkdir(parents=True, exist_ok=True)
            (world_dir / "world" / "level.dat").write_bytes(level_v2)

            # Case A: world_data/ has NO .mca files -> rollback skips .mca materialization!
            rb1 = await client.post(
                f"{ROUTE_ADMIN_API_PREFIX}/snapshots/1/rollback",
                json={"confirm_rev": 1},
                headers=hdr,
            )
            assert rb1.status_code == 200, rb1.text
            assert rb1.json()["new_rev"] == 3
            assert (world_dir / "world" / "level.dat").read_bytes() == level_v1
            assert not (world_dir / "world" / "region" / "r.0.0.mca").exists()

            # Case B: world_data/ ALREADY has an .mca file -> legacy rollback materializes .mca!
            mca_path = world_dir / "world" / "region" / "r.0.0.mca"
            mca_path.parent.mkdir(parents=True, exist_ok=True)
            mca_path.write_bytes(b"stale-v2-mca")
            rb2 = await client.post(
                f"{ROUTE_ADMIN_API_PREFIX}/snapshots/1/rollback",
                json={"confirm_rev": 1},
                headers=hdr,
            )
            assert rb2.status_code == 200, rb2.text
            assert rb2.json()["new_rev"] == 4
            assert mca_path.read_bytes() == mca_v1


# ---------------------------------------------------------------------------
# 5. Top-K Standby sync_lease, dynamic disk, hysteresis & WsHub propagation
# ---------------------------------------------------------------------------


class TestTopKStandbyElectionAndPropagation:
    def test_top_k_sync_lease_dynamic_disk_and_hysteresis(self) -> None:
        now = [1000.0]
        election = StandbyElection(max_sync_standbys=2, clock=lambda: now[0])

        # World size = 10 GiB -> ceil(10240 * 1.5) + max(1024, 2048) = 17408 MiB, floor = 2048 MiB.
        election.set_world_bytes(10 * 1024 * 1024 * 1024)

        # Register active + 4 eligible + 2 disk-ineligible peers.
        election.update_peer_metrics(
            "host-active",
            PeerMetricsReport(
                opt_in_host=True,
                java_ready=True,
                ram_free_mb=8192,
                disk_free_mb=30_000,
                upload_mbps=100.0,
                uptime_seconds=3600.0,
            ),
        )
        # p1 & p2: eligible via disk_free_mb + local_world_mb >= 17408 (with disk_free_mb >= 2048).
        election.update_peer_metrics(
            "peer-1",
            PeerMetricsReport(
                opt_in_host=True,
                java_ready=True,
                ram_free_mb=6144,
                disk_free_mb=8000,
                local_world_mb=10_240,  # 8000 + 10240 = 18240 >= 17408!
                upload_mbps=80.0,
                uptime_seconds=3600.0,
            ),
        )
        election.update_peer_metrics(
            "peer-2",
            PeerMetricsReport(
                opt_in_host=True,
                java_ready=True,
                ram_free_mb=6144,
                disk_free_mb=20_000,
                local_world_mb=0,
                upload_mbps=60.0,
                uptime_seconds=3600.0,
            ),
        )
        election.update_peer_metrics(
            "peer-3",
            PeerMetricsReport(
                opt_in_host=True,
                java_ready=True,
                ram_free_mb=4096,
                disk_free_mb=25_000,
                local_world_mb=0,
                upload_mbps=40.0,
                uptime_seconds=1800.0,
            ),
        )
        election.update_peer_metrics(
            "peer-4",
            PeerMetricsReport(
                opt_in_host=True,
                java_ready=True,
                ram_free_mb=4096,
                disk_free_mb=25_000,
                local_world_mb=0,
                upload_mbps=20.0,
                uptime_seconds=1800.0,
            ),
        )
        # Insufficient total disk (12000 + 0 < 17408).
        election.update_peer_metrics(
            "peer-low-total",
            PeerMetricsReport(
                opt_in_host=True,
                java_ready=True,
                ram_free_mb=8192,
                disk_free_mb=12_000,
                local_world_mb=0,
                upload_mbps=100.0,
                uptime_seconds=3600.0,
            ),
        )
        # Fails hard floor (disk_free_mb=1500 < 2048 even though local_world_mb=20000).
        election.update_peer_metrics(
            "peer-low-floor",
            PeerMetricsReport(
                opt_in_host=True,
                java_ready=True,
                ram_free_mb=8192,
                disk_free_mb=1500,
                local_world_mb=20_000,
                upload_mbps=100.0,
                uptime_seconds=3600.0,
            ),
        )
        for pid in ("host-active", "peer-1", "peer-2", "peer-3", "peer-4"):
            election.record_rtt(pid, 20.0)
            election.record_synced_rev(pid, 10)

        ranked1 = {r.host_id: r for r in election.rank("host-active", head_rev=10)}
        assert ranked1["host-active"].sync_lease is True
        assert ranked1["peer-1"].eligible is True
        assert ranked1["peer-1"].sync_lease is True
        assert ranked1["peer-2"].sync_lease is True
        assert ranked1["peer-3"].eligible is True
        assert ranked1["peer-3"].sync_lease is False
        assert ranked1["peer-4"].eligible is True
        assert ranked1["peer-4"].sync_lease is False
        assert ranked1["peer-low-total"].eligible is False
        assert ranked1["peer-low-total"].ineligible_reason == "insufficient_disk"
        assert ranked1["peer-low-total"].sync_lease is False
        assert ranked1["peer-low-floor"].eligible is False
        assert ranked1["peer-low-floor"].ineligible_reason == "insufficient_disk"
        assert ranked1["peer-low-floor"].sync_lease is False

        # During 900s dwell: peer-3 improves strongly, yet incumbents peer-1 & peer-2 keep lease.
        now[0] += 300.0
        election.update_peer_metrics(
            "peer-3",
            PeerMetricsReport(
                opt_in_host=True,
                java_ready=True,
                ram_free_mb=8192,
                disk_free_mb=30_000,
                upload_mbps=100.0,
                uptime_seconds=3600.0,
            ),
        )
        election.record_rtt("peer-3", 5.0)
        ranked_dwell = {r.host_id: r for r in election.rank("host-active", head_rev=10)}
        assert ranked_dwell["peer-1"].sync_lease is True
        assert ranked_dwell["peer-2"].sync_lease is True
        assert ranked_dwell["peer-3"].sync_lease is False

        # Past 900s dwell: give peer-3 only +0.04 advantage over peer-2 (< +0.08 hysteresis).
        now[0] += 700.0  # total 1000s >= 900s
        election.update_peer_metrics(
            "peer-3",
            PeerMetricsReport(
                opt_in_host=True,
                java_ready=True,
                ram_free_mb=6144,
                disk_free_mb=25_000,
                upload_mbps=80.0,  # +0.04 over peer-2's 60 Mbps
                uptime_seconds=3600.0,
            ),
        )
        election.record_rtt("peer-3", 20.0)
        ranked_hyst = {r.host_id: r for r in election.rank("host-active", head_rev=10)}
        assert ranked_hyst["peer-3"].score - ranked_hyst["peer-2"].score == pytest.approx(
            0.04, abs=1e-4
        )
        assert ranked_hyst["peer-2"].sync_lease is True
        assert ranked_hyst["peer-3"].sync_lease is False

        # Now peer-3 beats peer-2 by > +0.08 after dwell -> peer-3 takes sync_lease!
        election.update_peer_metrics(
            "peer-3",
            PeerMetricsReport(
                opt_in_host=True,
                java_ready=True,
                ram_free_mb=8192,
                disk_free_mb=30_000,
                upload_mbps=100.0,
                uptime_seconds=3600.0,
            ),
        )
        election.record_rtt("peer-3", 0.0)
        ranked_evict = {r.host_id: r for r in election.rank("host-active", head_rev=10)}
        assert ranked_evict["peer-3"].score - ranked_evict["peer-2"].score > 0.08
        assert ranked_evict["peer-3"].sync_lease is True
        assert ranked_evict["peer-2"].sync_lease is False

    async def test_telemetry_breakdown_sum_and_world_bytes_propagation(
        self, tmp_path: Path
    ) -> None:
        settings = _make_settings(tmp_path, standby_max_sync_peers=2)
        app = create_app(settings)
        api_hdr = {API_KEY_HEADER: TEST_API_KEY}

        async with _open_client(app) as client:
            await _admin_login(client)
            _, epoch, bearer = await _claim_host(client, "host-a")

            raw = b"world-bytes-propagation-" * 50
            digest = blake3_bytes(raw)
            assert (
                await client.post(
                    ROUTE_WORLD_BLOBS_BATCH,
                    content=encode_blob_batch([(digest, raw, False)]),
                    headers={**bearer, "Content-Type": BLOB_BATCH_CONTENT_TYPE},
                )
            ).status_code == 201
            assert (
                await client.post(
                    ROUTE_WORLD_SNAPSHOTS,
                    json={
                        "expected_epoch": epoch,
                        "base_rev": 0,
                        "files": [
                            {
                                "path": "world/data.dat",
                                "mode": "whole",
                                "size_bytes": len(raw),
                                "blake3_hex": digest,
                                "sha256_hex": sha256_bytes(raw),
                                "blob_hash": digest,
                            }
                        ],
                    },
                    headers=bearer,
                )
            ).status_code == 201

            assert app.state.election.world_bytes == len(raw)

            # Register 3 peers -> verify Top-K sync_lease via /world/session/peers and breakdown.
            for idx, (pid, up) in enumerate([("p1", 90.0), ("p2", 70.0), ("p3", 50.0)]):
                app.state.election.register_peer(pid, opt_in_host=True, java_ready=True)
                app.state.election.update_peer_metrics(
                    pid,
                    free_ram_mb=6144,
                    free_disk_mb=10_000,
                    upload_mbps=up,
                    uptime_seconds=3600.0 - idx * 100.0,
                )
                app.state.election.record_rtt(pid, 20.0 + idx * 5.0)
                app.state.election.record_synced_rev(pid, 1)

            peers_resp = await client.get(f"{ROUTE_WORLD_SESSION}/peers", headers=api_hdr)
            assert peers_resp.status_code == 200
            by_id = {p["host_id"]: p for p in peers_resp.json()}
            assert by_id["p1"]["sync_lease"] is True
            assert by_id["p2"]["sync_lease"] is True
            assert by_id["p3"]["sync_lease"] is False

            tel = await client.get(f"{ROUTE_ADMIN_API_PREFIX}/telemetry")
            assert tel.status_code == 200
            assert len(tel.json()) == 27
            for cand in tel.json()["standby"]:
                assert sum(cand["breakdown"].values()) == pytest.approx(cand["score"], abs=1e-4)

        # Fresh app startup seeds election.world_bytes from head snapshot summary!
        app2 = create_app(settings)
        async with _open_client(app2):
            assert app2.state.election.world_bytes == len(raw)


# ---------------------------------------------------------------------------
# 6. Parallel GateConnectRpcAdapter.move_all_to_server (40 players, Sem(20))
# ---------------------------------------------------------------------------


class TestParallelGateMove:
    async def test_move_all_to_server_parallelizes_40_players_bounded_by_20(self) -> None:
        in_flight = 0
        max_in_flight = 0
        moved_players: list[str] = []
        failing_ids = {"player-05", "player-19", "player-33"}

        players_payload = [
            {
                "id": f"player-{i:02d}",
                "username": f"User{i:02d}",
                "server": "host-b-e2" if i in (0, 1) else "host-a-e1",
                "pingMs": 20,
            }
            for i in range(40)
        ]

        async def _async_handler(request: httpx.Request) -> httpx.Response:
            nonlocal in_flight, max_in_flight
            if request.url.path.endswith("/ListPlayers"):
                return httpx.Response(200, json={"players": players_payload})
            if request.url.path.endswith("/ConnectPlayer"):
                body = json.loads(request.content.decode("utf-8"))
                pid = body["player"]
                in_flight += 1
                if in_flight > max_in_flight:
                    max_in_flight = in_flight
                try:
                    await asyncio.sleep(0.03)
                finally:
                    in_flight -= 1
                if pid in failing_ids:
                    return httpx.Response(500, json={"code": "internal", "message": "disconnect"})
                moved_players.append(pid)
                return httpx.Response(200, json={})
            return httpx.Response(200, json={})

        adapter = GateConnectRpcAdapter(
            "http://127.0.0.1:8080",
            transport=httpx.MockTransport(_async_handler),
        )
        t0 = time.monotonic()
        moved = await adapter.move_all_to_server("host-b-e2")
        elapsed = time.monotonic() - t0
        await adapter.close()

        # 40 total - 2 already on target - 3 failed = 35 moved.
        assert moved == 35
        assert len(moved_players) == 35
        # Concurrency bounded by Semaphore(20) and genuinely parallel (> 1 in flight).
        assert 2 <= max_in_flight <= 20
        # 38 players at 30ms each sequentially would take >= 1.14s; 2 waves takes ~0.06-0.25s.
        assert elapsed < 0.7


# ---------------------------------------------------------------------------
# 7. Fix Round 1 regressions (bounded manifest.zst, rollback pin/finally, TOCTOU)
# ---------------------------------------------------------------------------


class TestReviewFixRound1Hardening:
    async def test_manifest_zstd_uses_bounded_streaming_response_and_unpins_on_stall(
        self, tmp_path: Path
    ) -> None:
        from fastapi import HTTPException

        from peerhost.server.api.world import BoundedStreamingResponse, _serve_manifest_zstd

        settings = _make_settings(tmp_path)
        app = create_app(settings)
        app.state.snapshot_store.close_sync()
        app.state.snapshot_store = SnapshotStore(
            settings.resolved_meta_dir / "snapshots.db",
            settings.resolved_blobs_dir,
            policy=app.state.world_store.policy,
            cold_archive_idle_timeout_seconds=0.05,
            cold_archive_max_duration_seconds=0.3,
        )

        async with _open_client(app) as client:
            _, epoch, bearer = await _claim_host(client)
            raw = b"manifest-stream-file-" * 50
            digest = blake3_bytes(raw)
            assert (
                await client.post(
                    ROUTE_WORLD_BLOBS_BATCH,
                    content=encode_blob_batch([(digest, raw, False)]),
                    headers={**bearer, "Content-Type": BLOB_BATCH_CONTENT_TYPE},
                )
            ).status_code == 201
            assert (
                await client.post(
                    ROUTE_WORLD_SNAPSHOTS,
                    json={
                        "expected_epoch": epoch,
                        "base_rev": 0,
                        "files": [
                            {
                                "path": "world/level.dat",
                                "mode": "whole",
                                "size_bytes": len(raw),
                                "blake3_hex": digest,
                                "sha256_hex": sha256_bytes(raw),
                                "blob_hash": digest,
                            }
                        ],
                    },
                    headers=bearer,
                )
            ).status_code == 201

            store = app.state.snapshot_store
            resp = await _serve_manifest_zstd(
                rev=1,
                settings=settings,
                session_store=app.state.session_store,
                snapshot_store=store,
                ws_hub=app.state.ws_hub,
                if_none_match=None,
                node_id=None,
                x_api_key=TEST_API_KEY,
                authorization=None,
            )
            assert isinstance(resp, BoundedStreamingResponse)
            assert resp._idle_timeout_seconds == pytest.approx(0.05)
            assert resp._max_duration_seconds is not None
            assert 0.0 < resp._max_duration_seconds <= 0.3
            assert 1 in (await store.get_stats()).pinned_revs

            async def _stalled_send(message: Any) -> None:
                if message.get("type") == "http.response.body":
                    await asyncio.sleep(5.0)

            t0 = time.monotonic()
            with pytest.raises(TimeoutError):
                await resp.stream_response(_stalled_send)
            assert (time.monotonic() - t0) < 0.5
            assert 1 not in (await store.get_stats()).pinned_revs

            # Pre-fetch elapsed exceeding max_duration returns 503 and unpins rev cleanly.
            orig_iter = store.iter_snapshot_manifest_zstd

            async def _slow_first_chunk(
                rev: int | None = None, **kwargs: Any
            ) -> AsyncIterator[bytes]:
                gen = orig_iter(rev, **kwargs).__aiter__()
                try:
                    chunk = await gen.__anext__()
                    await asyncio.sleep(0.06)
                    yield chunk
                    async for rest in gen:
                        yield rest
                finally:
                    aclose = getattr(gen, "aclose", None)
                    if callable(aclose):
                        await aclose()

            with (
                patch.object(store, "_cold_archive_max_duration_seconds", 0.03),
                patch.object(store, "iter_snapshot_manifest_zstd", side_effect=_slow_first_chunk),
            ):
                with pytest.raises(HTTPException) as exc_info:
                    await _serve_manifest_zstd(
                        rev=1,
                        settings=settings,
                        session_store=app.state.session_store,
                        snapshot_store=store,
                        ws_hub=app.state.ws_hub,
                        if_none_match=None,
                        node_id=None,
                        x_api_key=TEST_API_KEY,
                        authorization=None,
                    )
                assert exc_info.value.status_code == 503
                assert (exc_info.value.headers or {}).get("Retry-After") == "5"
            assert 1 not in (await store.get_stats()).pinned_revs

    async def test_materialize_static_files_only_pins_rev_and_unpins_on_success_and_error(
        self, tmp_path: Path
    ) -> None:
        from peerhost.server.api.admin import _materialize_static_files_only
        from peerhost.server.snapshot_store import SnapshotStoreError

        app = create_app(_make_settings(tmp_path))
        async with _open_client(app) as client:
            _, epoch, bearer = await _claim_host(client)
            mca_v1, mca_blobs = _build_tiny_mca({0: b"chunk-pin-test"})
            chunk_hash = next(iter(mca_blobs))
            level_bytes = b"static-level-pin-test"
            level_hash = blake3_bytes(level_bytes)

            batch = [(h, b, False) for h, b in mca_blobs.items()]
            batch.append((level_hash, level_bytes, False))
            assert (
                await client.post(
                    ROUTE_WORLD_BLOBS_BATCH,
                    content=encode_blob_batch(batch),
                    headers={**bearer, "Content-Type": BLOB_BATCH_CONTENT_TYPE},
                )
            ).status_code == 201
            assert (
                await client.post(
                    ROUTE_WORLD_SNAPSHOTS,
                    json={
                        "expected_epoch": epoch,
                        "base_rev": 0,
                        "files": [
                            {
                                "path": "world/region/r.0.0.mca",
                                "mode": "anvil_mca",
                                "size_bytes": len(mca_v1),
                                "blake3_hex": blake3_bytes(mca_v1),
                                "sha256_hex": sha256_bytes(mca_v1),
                                "chunks": [
                                    {
                                        "slot_idx": 0,
                                        "compression_type": COMPRESSION_ZLIB,
                                        "timestamp_sec": 1_700_000_000,
                                        "payload_size": len(mca_blobs[chunk_hash]),
                                        "blob_hash": chunk_hash,
                                    }
                                ],
                            },
                            {
                                "path": "world/level.dat",
                                "mode": "whole",
                                "size_bytes": len(level_bytes),
                                "blake3_hex": level_hash,
                                "sha256_hex": sha256_bytes(level_bytes),
                                "blob_hash": level_hash,
                            },
                        ],
                    },
                    headers=bearer,
                )
            ).status_code == 201

            store = app.state.snapshot_store
            world_store = app.state.world_store
            orig_read = store.read_blob_bytes
            pinned_on_read: list[bool] = []

            async def _spy_read(blob_hash: str) -> bytes:
                pinned_on_read.append(1 in (await store.get_stats()).pinned_revs)
                return await orig_read(blob_hash)

            # Success path: rev 1 must be pinned during read_blob_bytes and unpinned on exit.
            with patch.object(store, "read_blob_bytes", side_effect=_spy_read):
                await _materialize_static_files_only(store, 1, world_store)
            assert pinned_on_read == [True]
            assert 1 not in (await store.get_stats()).pinned_revs
            assert (world_store.world_dir / "world" / "level.dat").read_bytes() == level_bytes
            assert not (world_store.world_dir / "world" / "region" / "r.0.0.mca").exists()

            # Error path: remove static file so blob read runs, inject error, verify unpin.
            (world_store.world_dir / "world" / "level.dat").unlink()
            pinned_on_err: list[bool] = []

            async def _failing_read(_blob_hash: str) -> bytes:
                pinned_on_err.append(1 in (await store.get_stats()).pinned_revs)
                raise SnapshotStoreError("simulated mid-materialize failure")

            with (
                patch.object(store, "read_blob_bytes", side_effect=_failing_read),
                pytest.raises(SnapshotStoreError, match="simulated mid-materialize failure"),
            ):
                await _materialize_static_files_only(store, 1, world_store)
            assert pinned_on_err == [True]
            assert 1 not in (await store.get_stats()).pinned_revs

    async def test_admin_rollback_invalidates_both_caches_on_mid_rollback_snapshot_store_error(
        self, tmp_path: Path
    ) -> None:
        from peerhost.server.snapshot_store import SnapshotStoreError

        app = create_app(_make_settings(tmp_path))
        transport = httpx.ASGITransport(app=app, raise_app_exceptions=False)
        async with (
            app.router.lifespan_context(app),
            httpx.AsyncClient(transport=transport, base_url="http://testserver") as client,
        ):
            csrf = (await _admin_login(client))["csrf_token"]
            hdr = _origin_headers(csrf=csrf)
            _, epoch, bearer = await _claim_host(client)

            mca_v1, mca_blobs = _build_tiny_mca({0: b"chunk-rollback-cache"})
            chunk_hash = next(iter(mca_blobs))
            a_v1 = b"alpha-v1-longer-payload-bytes"
            b_v1 = b"beta-v1-payload"
            a_v2 = b"a2"
            b_v2 = b"b2"
            ha1, hb1, ha2, hb2 = (
                blake3_bytes(a_v1),
                blake3_bytes(b_v1),
                blake3_bytes(a_v2),
                blake3_bytes(b_v2),
            )
            batch = [(h, b, False) for h, b in mca_blobs.items()]
            batch.extend(
                [(ha1, a_v1, False), (hb1, b_v1, False), (ha2, a_v2, False), (hb2, b_v2, False)]
            )
            assert (
                await client.post(
                    ROUTE_WORLD_BLOBS_BATCH,
                    content=encode_blob_batch(batch),
                    headers={**bearer, "Content-Type": BLOB_BATCH_CONTENT_TYPE},
                )
            ).status_code == 201

            # Rev 1: .mca + a.txt (v1) + b.txt (v1).
            assert (
                await client.post(
                    ROUTE_WORLD_SNAPSHOTS,
                    json={
                        "expected_epoch": epoch,
                        "base_rev": 0,
                        "files": [
                            {
                                "path": "world/region/r.0.0.mca",
                                "mode": "anvil_mca",
                                "size_bytes": len(mca_v1),
                                "blake3_hex": blake3_bytes(mca_v1),
                                "sha256_hex": sha256_bytes(mca_v1),
                                "chunks": [
                                    {
                                        "slot_idx": 0,
                                        "compression_type": COMPRESSION_ZLIB,
                                        "timestamp_sec": 1_700_000_000,
                                        "payload_size": len(mca_blobs[chunk_hash]),
                                        "blob_hash": chunk_hash,
                                    }
                                ],
                            },
                            {
                                "path": "world/a.txt",
                                "mode": "whole",
                                "size_bytes": len(a_v1),
                                "blake3_hex": ha1,
                                "sha256_hex": sha256_bytes(a_v1),
                                "blob_hash": ha1,
                            },
                            {
                                "path": "world/b.txt",
                                "mode": "whole",
                                "size_bytes": len(b_v1),
                                "blake3_hex": hb1,
                                "sha256_hex": sha256_bytes(b_v1),
                                "blob_hash": hb1,
                            },
                        ],
                    },
                    headers=bearer,
                )
            ).status_code == 201

            # Rev 2: update a.txt and b.txt to shorter v2 contents.
            assert (
                await client.post(
                    ROUTE_WORLD_SNAPSHOTS,
                    json={
                        "expected_epoch": epoch,
                        "base_rev": 1,
                        "files": [
                            {
                                "path": "world/a.txt",
                                "mode": "whole",
                                "size_bytes": len(a_v2),
                                "blake3_hex": ha2,
                                "sha256_hex": sha256_bytes(a_v2),
                                "blob_hash": ha2,
                            },
                            {
                                "path": "world/b.txt",
                                "mode": "whole",
                                "size_bytes": len(b_v2),
                                "blake3_hex": hb2,
                                "sha256_hex": sha256_bytes(b_v2),
                                "blob_hash": hb2,
                            },
                        ],
                    },
                    headers=bearer,
                )
            ).status_code == 201

            # Release lock and populate static-only world_dir with v2 files.
            assert (await client.delete(ROUTE_WORLD_SESSION, headers=bearer)).status_code == 204
            world_dir = app.state.settings.resolved_world_dir
            (world_dir / "world").mkdir(parents=True, exist_ok=True)
            (world_dir / "world" / "a.txt").write_bytes(a_v2)
            (world_dir / "world" / "b.txt").write_bytes(b_v2)

            # Prime BOTH world_store manifest cache and admin_files usage cache.
            manifest_before = await app.state.world_store.build_manifest()
            assert {f.path: f.size for f in manifest_before.files}["world/a.txt"] == len(a_v2)
            assert app.state.world_store._manifest_cache is not None
            assert app.state.admin_files.compute_world_usage(use_cache=True) == (
                len(a_v2) + len(b_v2),
                2,
            )

            # Succeed on 1st blob (writes a.txt v1), fail with SnapshotStoreError on 2nd blob.
            orig_read = app.state.snapshot_store.read_blob_bytes
            read_calls = 0

            async def _fail_second_blob(blob_hash: str) -> bytes:
                nonlocal read_calls
                read_calls += 1
                if read_calls == 2:
                    raise SnapshotStoreError("simulated mid-rollback I/O failure")
                return await orig_read(blob_hash)

            with patch.object(
                app.state.snapshot_store, "read_blob_bytes", side_effect=_fail_second_blob
            ):
                rb = await client.post(
                    f"{ROUTE_ADMIN_API_PREFIX}/snapshots/1/rollback",
                    json={"confirm_rev": 1},
                    headers=hdr,
                )
            assert rb.status_code == 500
            # Partial write of a.txt landed on disk; BOTH caches must be invalidated!
            assert (world_dir / "world" / "a.txt").read_bytes() == a_v1
            assert app.state.world_store._manifest_cache is None
            assert app.state.admin_files.compute_world_usage(use_cache=True) == (
                len(a_v1) + len(b_v2),
                2,
            )
            manifest_after = await app.state.world_store.build_manifest()
            assert {f.path: f.size for f in manifest_after.files}["world/a.txt"] == len(a_v1)

    def test_election_rank_does_not_resurrect_peer_removed_mid_rank(self) -> None:
        now = [1000.0]
        election = StandbyElection(max_sync_standbys=2, clock=lambda: now[0])
        for pid, up in [("peer-1", 100.0), ("peer-2", 80.0), ("peer-3", 60.0)]:
            election.register_peer(pid, opt_in_host=True, java_ready=True)
            election.update_peer_metrics(
                pid,
                PeerMetricsReport(
                    opt_in_host=True,
                    java_ready=True,
                    ram_free_mb=6144,
                    disk_free_mb=20_000,
                    upload_mbps=up,
                    uptime_seconds=3600.0,
                ),
            )
            election.record_rtt(pid, 20.0)
            election.record_synced_rev(pid, 10)

        # Deterministically simulate remove_peer("peer-1") on another thread between
        # the initial snapshot lock and _assign_sync_leases_locked().
        orig_ineligible = election._ineligibility_reason
        removed_once = False

        def _remove_peer1_mid_rank(peer: Any, cooldown_rem: float, **kwargs: Any) -> str | None:
            nonlocal removed_once
            if not removed_once and peer.host_id == "peer-1":
                removed_once = True
                election.remove_peer("peer-1")
            return orig_ineligible(peer, cooldown_rem, **kwargs)

        with patch.object(election, "_ineligibility_reason", side_effect=_remove_peer1_mid_rank):
            ranked = election.rank(None, head_rev=10)

        assert removed_once is True
        # Disconnected peer-1 MUST NOT be resurrected in _sync_lease_holders!
        assert "peer-1" not in election._sync_lease_holders
        assert set(election._sync_lease_holders.keys()) == {"peer-2", "peer-3"}

        by_id = {entry.host_id: entry for entry in ranked}
        assert by_id["peer-1"].sync_lease is False
        assert by_id["peer-2"].sync_lease is True
        assert by_id["peer-3"].sync_lease is True


class TestFinalAuditFixWaveServerApi:
    async def test_manifest_zstd_concurrency_cap_returns_503_and_caps_duration_120s(
        self, tmp_path: Path
    ) -> None:
        from fastapi import HTTPException

        from peerhost.server.api.world import BoundedStreamingResponse, _serve_manifest_zstd

        settings = _make_settings(tmp_path)
        app = create_app(settings)
        async with _open_client(app) as client:
            _, epoch, bearer = await _claim_host(client)
            raw = b"manifest-concurrency-" * 40
            digest = blake3_bytes(raw)
            assert (
                await client.post(
                    ROUTE_WORLD_BLOBS_BATCH,
                    content=encode_blob_batch([(digest, raw, False)]),
                    headers={**bearer, "Content-Type": BLOB_BATCH_CONTENT_TYPE},
                )
            ).status_code == 201
            assert (
                await client.post(
                    ROUTE_WORLD_SNAPSHOTS,
                    json={
                        "expected_epoch": epoch,
                        "base_rev": 0,
                        "files": [
                            {
                                "path": "world/level.dat",
                                "mode": "whole",
                                "size_bytes": len(raw),
                                "blake3_hex": digest,
                                "sha256_hex": sha256_bytes(raw),
                                "blob_hash": digest,
                            }
                        ],
                    },
                    headers=bearer,
                )
            ).status_code == 201

            store = app.state.snapshot_store
            responses: list[BoundedStreamingResponse] = []
            try:
                for _ in range(4):
                    resp = await _serve_manifest_zstd(
                        rev=1,
                        settings=settings,
                        session_store=app.state.session_store,
                        snapshot_store=store,
                        ws_hub=app.state.ws_hub,
                        if_none_match=None,
                        node_id=None,
                        x_api_key=TEST_API_KEY,
                        authorization=None,
                    )
                    assert isinstance(resp, BoundedStreamingResponse)
                    # Capped at <= 120s instead of 600s!
                    assert resp._max_duration_seconds is not None
                    assert resp._max_duration_seconds <= 120.0
                    responses.append(resp)

                # 5th concurrent manifest.zst MUST immediately reject with HTTP 503 + Retry-After: 5
                with pytest.raises(HTTPException) as exc_info:
                    await _serve_manifest_zstd(
                        rev=1,
                        settings=settings,
                        session_store=app.state.session_store,
                        snapshot_store=store,
                        ws_hub=app.state.ws_hub,
                        if_none_match=None,
                        node_id=None,
                        x_api_key=TEST_API_KEY,
                        authorization=None,
                    )
                assert exc_info.value.status_code == 503
                assert (exc_info.value.headers or {}).get("Retry-After") == "5"
            finally:
                for r in responses:
                    aclose = getattr(r.body_iterator, "aclose", None)
                    if callable(aclose):
                        await aclose()

            # Permits & pins cleanly released -> subsequent request succeeds!
            assert 1 not in (await store.get_stats()).pinned_revs
            ok_resp = await _serve_manifest_zstd(
                rev=1,
                settings=settings,
                session_store=app.state.session_store,
                snapshot_store=store,
                ws_hub=app.state.ws_hub,
                if_none_match=None,
                node_id=None,
                x_api_key=TEST_API_KEY,
                authorization=None,
            )
            aclose = getattr(ok_resp.body_iterator, "aclose", None)
            if callable(aclose):
                await aclose()
            assert 1 not in (await store.get_stats()).pinned_revs

    async def test_snapshot_commit_415_static_detail_and_handoff_syncs_head_world_bytes(
        self, tmp_path: Path
    ) -> None:
        settings = _make_settings(tmp_path)
        app = create_app(settings)
        async with _open_client(app) as client:
            _, epoch, bearer = await _claim_host(client)
            # 1. Unsupported Content-Encoding must return static 415 detail without echoing header.
            bad_enc = "evil-reflected-token-xyz"
            res = await client.post(
                ROUTE_WORLD_SNAPSHOTS,
                content=b"{}",
                headers={
                    **bearer,
                    "Content-Type": "application/json",
                    "Content-Encoding": bad_enc,
                },
            )
            assert res.status_code == 415
            detail = res.json()["detail"]
            assert bad_enc not in detail
            assert detail == "Unsupported Content-Encoding; expected 'identity' or 'zstd'."

            # 2. WsHub.initiate_handoff calls sync_head_world_bytes() before election.rank().
            ws_hub = app.state.ws_hub
            call_order: list[str] = []
            orig_sync = ws_hub.sync_head_world_bytes
            orig_rank = ws_hub._election.rank

            def _tracked_sync(*args: Any, **kwargs: Any) -> int:
                call_order.append("sync_head_world_bytes")
                return orig_sync(*args, **kwargs)

            def _tracked_rank(*args: Any, **kwargs: Any) -> Any:
                call_order.append("election.rank")
                return orig_rank(*args, **kwargs)

            from peerhost.server.ws_hub import HandoffConflictError, _PeerConnection

            ws_hub._connections["host-alpha"] = _PeerConnection(
                host_id="host-alpha",
                client_ip="127.0.0.1",
                websocket=None,  # type: ignore[arg-type]
                is_host=True,
                host_epoch=epoch,
                session_jti="jti-a",
                last_pong_at=time.monotonic(),
                queue=asyncio.Queue(),
            )
            ws_hub._connections["peer-b"] = _PeerConnection(
                host_id="peer-b",
                client_ip="127.0.0.2",
                websocket=None,  # type: ignore[arg-type]
                is_host=False,
                host_epoch=0,
                session_jti=None,
                last_pong_at=time.monotonic(),
                queue=asyncio.Queue(),
            )
            ws_hub._election.register_peer("peer-b", opt_in_host=False, java_ready=True)
            with (
                patch.object(ws_hub, "sync_head_world_bytes", side_effect=_tracked_sync),
                patch.object(ws_hub._election, "rank", side_effect=_tracked_rank),
                pytest.raises(HandoffConflictError, match="opted out"),
            ):
                await ws_hub.initiate_handoff(
                    target_host_id="peer-b",
                    expected_epoch=epoch,
                    caller_is_admin=True,
                )
            assert call_order[:2] == ["sync_head_world_bytes", "election.rank"]

