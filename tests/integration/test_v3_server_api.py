"""Comprehensive integration tests for PeerHost v3 server API, SSE, WS, and Admin Console."""

from __future__ import annotations

import asyncio
import contextlib
import io
import json
import stat
import tarfile
import urllib.parse
import zipfile
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import httpx
import pytest
import zstandard
from fastapi import FastAPI
from fastapi.testclient import TestClient
from starlette.testclient import WebSocketDenialResponse
from starlette.websockets import WebSocketDisconnect

from peerhost.server.app import create_app
from peerhost.server.config import ADMIN_MUTABLE_SETTING_KEYS, ServerSettings
from peerhost.server.proxy import ProxyPlayer, ProxyStatus
from peerhost.server.snapshot_store import SnapshotStore, encode_blob_batch
from peerhost.shared.files import blake3_bytes, sha256_bytes
from peerhost.shared.protocol import (
    ADMIN_COOKIE_NAME,
    API_KEY_HEADER,
    BLOB_BATCH_CONTENT_TYPE,
    CSRF_HEADER,
    EPOCH_HEADER,
    FILE_HASH_HEADER,
    ROUTE_ADMIN_API_PREFIX,
    ROUTE_ADMIN_PREFIX,
    ROUTE_WORLD_BLOBS,
    ROUTE_WORLD_BLOBS_BATCH,
    ROUTE_WORLD_BLOBS_FETCH,
    ROUTE_WORLD_BLOBS_MISSING,
    ROUTE_WORLD_CONFIG,
    ROUTE_WORLD_EVENTS,
    ROUTE_WORLD_FILES,
    ROUTE_WORLD_MANIFEST,
    ROUTE_WORLD_SESSION,
    ROUTE_WORLD_SESSION_HEARTBEAT,
    ROUTE_WORLD_SNAPSHOTS,
    ROUTE_WORLD_WS_CONTROL,
    SnapshotFileSpec,
)

TEST_SECRET_KEY = "v3-test-secret-key-9f8e7d6c5b4a3210fedcba9876543210"
TEST_API_KEY = "v3-test-peer-api-key-1234567890abcdef"
TEST_ADMIN_KEY = "v3-test-isolated-admin-key-0987654321zyxwvu"
TEST_BASE_URL = "http://testserver"
EXPECTED_CSP = (
    "default-src 'self'; "
    "script-src 'self'; "
    "style-src 'self'; "
    "img-src 'self' data:; "
    "font-src 'self'; "
    "connect-src 'self'; "
    "object-src 'none'; "
    "base-uri 'none'; "
    "form-action 'self'; "
    "frame-ancestors 'none'"
)


def _make_settings(tmp_path: Path, **overrides: Any) -> ServerSettings:
    storage = tmp_path / "storage"
    defaults: dict[str, Any] = {
        "secret_key": TEST_SECRET_KEY,
        "api_key": TEST_API_KEY,
        "admin_key": TEST_ADMIN_KEY,
        "storage_dir": storage,
        "heartbeat_interval": 10,
        "lock_timeout": 60,
        "ws_heartbeat_interval": 0.5,
        "ws_lease_timeout": 2.0,
    }
    defaults.update(overrides)
    return ServerSettings(**defaults)


@contextlib.asynccontextmanager
async def _open_client(
    app: FastAPI,
    *,
    base_url: str = TEST_BASE_URL,
    client_addr: tuple[str, int] = ("127.0.0.1", 50000),
) -> AsyncIterator[httpx.AsyncClient]:
    async with app.router.lifespan_context(app):
        transport = httpx.ASGITransport(app=app, client=client_addr)
        async with httpx.AsyncClient(transport=transport, base_url=base_url) as client:
            yield client


def _origin_headers(base_url: str = TEST_BASE_URL, csrf: str | None = None) -> dict[str, str]:
    headers = {"Origin": base_url}
    if csrf is not None:
        headers[CSRF_HEADER] = csrf
    return headers


async def _admin_login(
    client: httpx.AsyncClient,
    admin_key: str = TEST_ADMIN_KEY,
    *,
    base_url: str = TEST_BASE_URL,
) -> dict[str, Any]:
    resp = await client.post(
        f"{ROUTE_ADMIN_API_PREFIX}/auth/login",
        json={"admin_key": admin_key},
        headers=_origin_headers(base_url),
    )
    assert resp.status_code == 200, resp.text
    return dict(resp.json())


def _build_plugin_jar(
    *,
    name: str = "SamplePlugin",
    version: str = "1.2.3",
    descriptor: str = "paper-plugin.yml",
    extra_yaml: str = "",
) -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        content = (
            f"name: {name}\nversion: '{version}'\n"
            "main: dev.example.Main\napi-version: '1.21'\n"
        )
        if extra_yaml:
            content += extra_yaml
        zf.writestr(descriptor, content)
    return buf.getvalue()


def _decompress_zstd_tar(payload: bytes) -> dict[str, bytes]:
    raw_tar = zstandard.ZstdDecompressor().stream_reader(io.BytesIO(payload)).read()
    extracted: dict[str, bytes] = {}
    with tarfile.open(fileobj=io.BytesIO(raw_tar), mode="r:") as tar:
        for member in tar.getmembers():
            assert member.isfile()
            fh = tar.extractfile(member)
            assert fh is not None
            extracted[member.name] = fh.read()
    return extracted


class _FakeProxy:
    """In-memory ProxyPort stub enforcing Gate v0.84.17 409 already_exists on duplicates."""

    def __init__(self, *, limbo_server: str = "limbo") -> None:
        self.limbo_server = limbo_server
        self.registered: list[tuple[str, str]] = []
        self.active_servers: dict[str, str] = {}
        self.unregistered: list[str] = []
        self.connected: list[tuple[str, str]] = []
        self.disconnected: list[tuple[str, str]] = []
        self.players: list[ProxyPlayer] = [
            ProxyPlayer(id="player-uuid-1", username="Steve", server="host-a-e1", ping_ms=22),
            ProxyPlayer(id="player-uuid-2", username="Alex", server=limbo_server, ping_ms=48),
        ]
        self.closed = False

    async def register_server(self, name: str, address: str) -> None:
        if name in self.active_servers:
            from peerhost.server.proxy import ProxyUnavailableError

            raise ProxyUnavailableError(
                "Gate API RegisterServer failed: HTTP 409 - already_exists - "
                f'server "{name}" already exists'
            )
        self.active_servers[name] = address
        self.registered.append((name, address))

    async def unregister_server(self, name: str) -> None:
        self.active_servers.pop(name, None)
        self.unregistered.append(name)

    async def connect_player(self, player_id: str, server_name: str) -> None:
        self.connected.append((player_id, server_name))

    async def disconnect_player(self, player_id: str, reason: str = "") -> None:
        self.disconnected.append((player_id, reason))

    async def move_all_to_server(self, server_name: str) -> int:
        moved = 0
        for p in self.players:
            if p.server != server_name:
                self.connected.append((p.id, server_name))
                moved += 1
        return moved

    async def list_players(self) -> list[ProxyPlayer]:
        return list(self.players)

    async def status(self) -> ProxyStatus:
        active = self.registered[-1][0] if self.registered else None
        return ProxyStatus(
            enabled=True,
            healthy=True,
            backend_count=len(self.registered),
            player_count=len(self.players),
            active_slot=active,
            limbo_server=self.limbo_server,
        )

    async def close(self) -> None:
        self.closed = True


def _parse_sse_frames(raw_text: str) -> list[dict[str, Any]]:
    frames: list[dict[str, Any]] = []
    event = "message"
    event_id: str | None = None
    data_lines: list[str] = []
    for raw_line in raw_text.splitlines():
        if not raw_line:
            if data_lines:
                frames.append(
                    {
                        "event": event,
                        "id": event_id,
                        "data": json.loads("\n".join(data_lines)),
                    }
                )
                event = "message"
                event_id = None
                data_lines = []
            continue
        if raw_line.startswith(":"):
            continue
        field, sep, value = raw_line.partition(":")
        if sep and value.startswith(" "):
            value = value[1:]
        if field == "event":
            event = value
        elif field == "id":
            event_id = value
        elif field == "data":
            data_lines.append(value)
    if data_lines:
        frames.append(
            {
                "event": event,
                "id": event_id,
                "data": json.loads("\n".join(data_lines)),
            }
        )
    return frames


# ---------------------------------------------------------------------------
# 1. ServerSettings v3 validation & lazy initialization
# ---------------------------------------------------------------------------


class TestV3ServerSettings:
    def test_defaults_and_repr_hides_admin_key(self, tmp_path: Path) -> None:
        settings = _make_settings(tmp_path)
        assert settings.resolved_blobs_dir == (tmp_path / "storage" / "blobs").resolve()
        assert settings.tunnel_provider == "frp"
        assert settings.proxy_enabled is False
        assert settings.limbo_server == "limbo"
        assert settings.retain_snapshots == 30
        assert settings.max_orphan_blob_bytes == 512 * 1024 * 1024
        assert settings.max_batch_wire_bytes == 64 * 1024 * 1024
        assert settings.max_batch_raw_bytes == 128 * 1024 * 1024
        assert settings.snapshot_interval_seconds == 60
        assert settings.slot_port_start == 25600
        assert settings.slot_port_count == 32
        assert settings.admin_session_ttl_seconds == 28_800
        assert settings.admin_audit_max_rows == 10_000

        rendered = repr(settings)
        assert TEST_ADMIN_KEY not in rendered
        assert TEST_API_KEY not in rendered
        assert TEST_SECRET_KEY not in rendered

    @pytest.mark.parametrize("target_kind", ["world", "world_sub", "meta", "tunnel", "repo"])
    def test_blobs_dir_disjoint_guard_t4(self, tmp_path: Path, target_kind: str) -> None:
        storage = tmp_path / "storage"
        repo = tmp_path / "repo"
        mapping = {
            "world": storage / "world_data",
            "world_sub": storage / "world_data" / "nested_blobs",
            "meta": storage / "meta",
            "tunnel": storage / "server_tunnel",
            "repo": repo,
        }
        with pytest.raises(ValueError, match="blobs_dir"):
            _make_settings(tmp_path, repo_root=repo, blobs_dir=mapping[target_kind])

    @pytest.mark.parametrize(
        "bad_admin_key",
        [
            "too-short-key",
            "replace-with-secure-key-1234567890",
            "your-admin-key-12345678901234567890",
            TEST_API_KEY,
            TEST_SECRET_KEY,
        ],
    )
    def test_admin_key_runtime_validation(self, tmp_path: Path, bad_admin_key: str) -> None:
        settings = _make_settings(tmp_path, admin_key=bad_admin_key)
        with pytest.raises(ValueError, match="PEERHOST_ADMIN_KEY"):
            settings.validate_runtime()

    def test_gate_api_url_loopback_guard(self, tmp_path: Path) -> None:
        ok_local = _make_settings(tmp_path, gate_api_url="http://127.0.0.1:8080")
        assert ok_local.gate_api_url == "http://127.0.0.1:8080"

        for bad in (
            "http://169.254.169.254/latest/meta-data",
            "http://10.0.0.5:8080",
            "http://0.0.0.0:8080",
            "http://[::ffff:127.0.0.1]:8080",
            "http://localhost.:8080",
        ):
            with pytest.raises(ValueError):
                _make_settings(tmp_path, gate_api_url=bad)

        with pytest.raises(ValueError):
            _make_settings(
                tmp_path,
                gate_api_url="http://gate.example.com:8080",
                allow_remote_gate_api=True,
            )

        ok_remote = _make_settings(
            tmp_path,
            gate_api_url="https://gate.example.com:8443",
            allow_remote_gate_api=True,
        )
        assert ok_remote.gate_api_url == "https://gate.example.com:8443"

    def test_cross_field_validators_and_proxy_requirement(self, tmp_path: Path) -> None:
        with pytest.raises(ValueError, match="jvm_min_memory"):
            _make_settings(tmp_path, jvm_min_memory="8G", jvm_max_memory="4G")
        with pytest.raises(ValueError, match="ws_lease_timeout"):
            _make_settings(tmp_path, ws_heartbeat_interval=5.0, ws_lease_timeout=5.0)
        with pytest.raises(ValueError, match="Slot port pool"):
            _make_settings(tmp_path, slot_port_start=65520, slot_port_count=32)

        no_url = _make_settings(tmp_path, proxy_enabled=True, gate_api_url="")
        with pytest.raises(ValueError, match="PEERHOST_GATE_API_URL"):
            no_url.validate_runtime()

    async def test_lazy_sqlite_open_and_t2_epoch_seeding_on_startup(self, tmp_path: Path) -> None:
        # create_app(None) and create_app(settings) do ZERO disk I/O before lifespan.
        uninit = create_app(None)
        assert uninit.state.initialized is False

        settings = _make_settings(tmp_path)
        app = create_app(settings)
        assert not settings.resolved_meta_dir.exists()
        assert not settings.resolved_blobs_dir.exists()

        # Pre-seed a snapshot committed at epoch 7 directly via SnapshotStore.
        pre_store = SnapshotStore(
            settings.resolved_meta_dir / "snapshots.db",
            settings.resolved_blobs_dir,
        )
        await pre_store.open()
        raw = b"seeded-world-data"
        digest = blake3_bytes(raw)
        wire = encode_blob_batch([(digest, raw, False)])

        async def _chunks() -> AsyncIterator[bytes]:
            yield wire

        await pre_store.put_blob_batch(_chunks())
        await pre_store.commit_snapshot(
            base_rev=0,
            host_epoch=7,
            host_id="seed-host",
            files=[
                SnapshotFileSpec(
                    path="level.dat",
                    mode="whole",
                    size_bytes=len(raw),
                    blake3_hex=digest,
                    sha256_hex=sha256_bytes(raw),
                    blob_hash=digest,
                )
            ],
        )
        await pre_store.close()

        async with _open_client(app) as client:
            headers = {API_KEY_HEADER: TEST_API_KEY}
            status_resp = await client.get(ROUTE_WORLD_SESSION, headers=headers)
            assert status_resp.status_code == 200
            assert status_resp.json() == {"is_locked": False, "host_id": None}
            assert status_resp.headers[EPOCH_HEADER] == "7"

            claim = await client.post(
                ROUTE_WORLD_SESSION, json={"host_id": "new-host"}, headers=headers
            )
            assert claim.status_code == 201
            assert claim.json()["host_epoch"] == 8
            assert claim.headers[EPOCH_HEADER] == "8"


# ---------------------------------------------------------------------------
# 2. v3 World files delete, blobs, snapshots, ETag 304, epoch fencing & peers
# ---------------------------------------------------------------------------


class TestV3WorldAndSessionApi:
    async def test_session_exact_two_keys_epoch_header_and_world_config(
        self, tmp_path: Path
    ) -> None:
        settings = _make_settings(tmp_path, tunnel_provider="rathole", snapshot_interval_seconds=45)
        app = create_app(settings)
        api_hdr = {API_KEY_HEADER: TEST_API_KEY}

        async with _open_client(app) as client:
            health = await client.get("/health")
            assert health.status_code == 200
            assert health.json() == {"status": "ok"}

            s0 = await client.get(ROUTE_WORLD_SESSION, headers=api_hdr)
            assert s0.json() == {"is_locked": False, "host_id": None}
            assert s0.headers[EPOCH_HEADER] == "0"

            c1 = await client.post(
                ROUTE_WORLD_SESSION, json={"host_id": "host-one"}, headers=api_hdr
            )
            assert c1.status_code == 201
            assert c1.json()["host_epoch"] == 1
            tok1 = c1.json()["token"]

            s1 = await client.get(ROUTE_WORLD_SESSION, headers=api_hdr)
            assert list(s1.json().keys()) == ["is_locked", "host_id"]
            assert s1.json() == {"is_locked": True, "host_id": "host-one"}
            assert s1.headers[EPOCH_HEADER] == "1"

            cfg = await client.get(ROUTE_WORLD_CONFIG, headers=api_hdr)
            assert cfg.status_code == 200
            cfg_body = cfg.json()
            assert cfg_body["protocol_version"] == 3
            assert cfg_body["delta_sync_enabled"] is True
            assert cfg_body["tunnel_provider"] == "rathole"
            assert cfg_body["proxy_enabled"] is False
            assert cfg_body["snapshot_interval_seconds"] == 45

            rel = await client.delete(
                ROUTE_WORLD_SESSION, headers={"Authorization": f"Bearer {tok1}"}
            )
            assert rel.status_code == 204

            # Epoch preserved across release (T2).
            s2 = await client.get(ROUTE_WORLD_SESSION, headers=api_hdr)
            assert s2.json() == {"is_locked": False, "host_id": None}
            assert s2.headers[EPOCH_HEADER] == "1"

    async def test_manifest_etag_304_and_delete_world_file(self, tmp_path: Path) -> None:
        app = create_app(_make_settings(tmp_path))
        api_hdr = {API_KEY_HEADER: TEST_API_KEY}

        async with _open_client(app) as client:
            claim = await client.post(
                ROUTE_WORLD_SESSION, json={"host_id": "host-a"}, headers=api_hdr
            )
            token = claim.json()["token"]
            epoch = claim.json()["host_epoch"]
            bearer = {"Authorization": f"Bearer {token}", EPOCH_HEADER: str(epoch)}

            data = b"hello-world-level"
            up = await client.post(
                f"{ROUTE_WORLD_FILES}/world/level.dat",
                content=data,
                headers={**bearer, FILE_HASH_HEADER: sha256_bytes(data)},
            )
            assert up.status_code == 201

            m1 = await client.get(ROUTE_WORLD_MANIFEST, headers=api_hdr)
            assert m1.status_code == 200
            etag1 = m1.headers["etag"]
            assert [f["path"] for f in m1.json()["files"]] == ["world/level.dat"]

            m304 = await client.get(
                ROUTE_WORLD_MANIFEST, headers={**api_hdr, "If-None-Match": etag1}
            )
            assert m304.status_code == 304
            assert m304.headers["etag"] == etag1

            # Download uses fd-pinned handle cleanly.
            dl = await client.get(f"{ROUTE_WORLD_FILES}/world/level.dat", headers=api_hdr)
            assert dl.status_code == 200
            assert dl.content == data

            # Policy-protected paths cannot be deleted by peer Host.
            bad_del = await client.delete(f"{ROUTE_WORLD_FILES}/server.jar", headers=bearer)
            assert bad_del.status_code == 403
            bad_props = await client.delete(
                f"{ROUTE_WORLD_FILES}/server.properties", headers=bearer
            )
            assert bad_props.status_code == 403

            # Delete file -> 204 and manifest ETag changes.
            d1 = await client.delete(f"{ROUTE_WORLD_FILES}/world/level.dat", headers=bearer)
            assert d1.status_code == 204
            # Idempotent delete of already-absent path -> 204.
            d2 = await client.delete(f"{ROUTE_WORLD_FILES}/world/level.dat", headers=bearer)
            assert d2.status_code == 204

            dl_gone = await client.get(f"{ROUTE_WORLD_FILES}/world/level.dat", headers=api_hdr)
            assert dl_gone.status_code == 404

            m2 = await client.get(
                ROUTE_WORLD_MANIFEST, headers={**api_hdr, "If-None-Match": etag1}
            )
            assert m2.status_code == 200
            assert m2.json()["total_files"] == 0
            assert m2.headers["etag"] != etag1

    async def test_blobs_snapshots_diff_etag_and_zstd_archive(self, tmp_path: Path) -> None:
        app = create_app(_make_settings(tmp_path))
        api_hdr = {API_KEY_HEADER: TEST_API_KEY}

        async with _open_client(app) as client:
            claim = await client.post(
                ROUTE_WORLD_SESSION, json={"host_id": "host-a"}, headers=api_hdr
            )
            token = claim.json()["token"]
            epoch = claim.json()["host_epoch"]
            bearer = {"Authorization": f"Bearer {token}", EPOCH_HEADER: str(epoch)}

            raw_a = b"alpha-chunk-payload-" * 80
            raw_b = b"beta-chunk-payload-" * 60
            raw_c = b"gamma-updated-payload-" * 50
            ha, hb, hc = blake3_bytes(raw_a), blake3_bytes(raw_b), blake3_bytes(raw_c)

            # Empty snapshot listing & 404 on latest / archive before first commit.
            assert (
                await client.get(f"{ROUTE_WORLD_SNAPSHOTS}/latest", headers=api_hdr)
            ).status_code == 404
            assert (
                await client.get(f"{ROUTE_WORLD_SNAPSHOTS}/latest/archive", headers=api_hdr)
            ).status_code == 404

            # Missing probe.
            miss = await client.post(
                ROUTE_WORLD_BLOBS_MISSING,
                json={"hashes": [ha, hb]},
                headers=bearer,
            )
            assert miss.status_code == 200
            assert set(miss.json()["missing"]) == {ha, hb}

            # Wrong Content-Type rejected.
            bad_ct = await client.post(
                ROUTE_WORLD_BLOBS_BATCH,
                content=b"PHB1",
                headers={**bearer, "Content-Type": "text/plain"},
            )
            assert bad_ct.status_code == 415

            # Malformed PHB1 magic rejected with 400.
            bad_wire = await client.post(
                ROUTE_WORLD_BLOBS_BATCH,
                content=b"BAD!0000",
                headers={**bearer, "Content-Type": BLOB_BATCH_CONTENT_TYPE},
            )
            assert bad_wire.status_code == 400

            # Upload raw + zstd PHB1 batch.
            wire1 = encode_blob_batch([(ha, raw_a, False), (hb, raw_b, True)])
            up1 = await client.post(
                ROUTE_WORLD_BLOBS_BATCH,
                content=wire1,
                headers={**bearer, "Content-Type": BLOB_BATCH_CONTENT_TYPE},
            )
            assert up1.status_code == 201
            assert up1.json()["stored"] == 2
            assert up1.json()["deduplicated"] == 0

            # Re-uploading deduplicates.
            up_dup = await client.post(
                ROUTE_WORLD_BLOBS_BATCH,
                content=wire1,
                headers={**bearer, "Content-Type": BLOB_BATCH_CONTENT_TYPE},
            )
            assert up_dup.status_code == 201
            assert up_dup.json()["deduplicated"] == 2

            # GET single blob + immutable cache + ETag 304 + invalid uppercase hash 400.
            g_blob = await client.get(f"{ROUTE_WORLD_BLOBS}/{ha}", headers=api_hdr)
            assert g_blob.status_code == 200
            assert g_blob.content == raw_a
            assert "immutable" in g_blob.headers["cache-control"]
            g_304 = await client.get(
                f"{ROUTE_WORLD_BLOBS}/{ha}",
                headers={**api_hdr, "If-None-Match": g_blob.headers["etag"]},
            )
            assert g_304.status_code == 304
            assert (
                await client.get(f"{ROUTE_WORLD_BLOBS}/{ha.upper()}", headers=api_hdr)
            ).status_code == 400
            assert (
                await client.get(f"{ROUTE_WORLD_BLOBS}/{hc}", headers=api_hdr)
            ).status_code == 404

            # POST /world/blobs/fetch missing blob fails cleanly with 404 before streaming!
            fetch_miss = await client.post(
                ROUTE_WORLD_BLOBS_FETCH,
                json={"hashes": [ha, hc]},
                headers=api_hdr,
            )
            assert fetch_miss.status_code == 404

            fetch_ok = await client.post(
                ROUTE_WORLD_BLOBS_FETCH,
                json={"hashes": [ha, hb], "zstd_hashes": [hb]},
                headers=api_hdr,
            )
            assert fetch_ok.status_code == 200
            assert fetch_ok.headers["content-type"] == BLOB_BATCH_CONTENT_TYPE
            assert fetch_ok.content.startswith(b"PHB1")

            # Commit with missing blob -> 422 MISSING_BLOBS.
            c_miss = await client.post(
                ROUTE_WORLD_SNAPSHOTS,
                json={
                    "expected_epoch": epoch,
                    "base_rev": 0,
                    "files": [
                        {
                            "path": "world/missing.dat",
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
            assert c_miss.status_code == 422
            assert c_miss.json()["code"] == "MISSING_BLOBS"
            assert c_miss.json()["missing"] == [hc]

            # Header/body epoch conflict -> 400.
            c_conflict_hdr = await client.post(
                ROUTE_WORLD_SNAPSHOTS,
                json={"expected_epoch": epoch, "base_rev": 0, "files": []},
                headers={"Authorization": f"Bearer {token}", EPOCH_HEADER: str(epoch + 5)},
            )
            assert c_conflict_hdr.status_code == 400

            # Commit rev 1.
            c1 = await client.post(
                ROUTE_WORLD_SNAPSHOTS,
                json={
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
                    "raw_bytes_equivalent": len(raw_a) + len(raw_b),
                    "uploaded_bytes": len(wire1),
                    "note": "initial commit",
                },
                headers=bearer,
            )
            assert c1.status_code == 201
            assert c1.json()["rev"] == 1
            etag_r1 = c1.headers["etag"]

            # Stale base_rev -> 409 BASE_REV_MISMATCH.
            c_stale_base = await client.post(
                ROUTE_WORLD_SNAPSHOTS,
                json={"expected_epoch": epoch, "base_rev": 0, "files": []},
                headers=bearer,
            )
            assert c_stale_base.status_code == 409
            assert c_stale_base.json()["code"] == "BASE_REV_MISMATCH"
            assert c_stale_base.json()["head_rev"] == 1

            # Upload blob C and commit rev 2 (modify a.dat, delete b.dat).
            wire2 = encode_blob_batch([(hc, raw_c, True)])
            assert (
                await client.post(
                    ROUTE_WORLD_BLOBS_BATCH,
                    content=wire2,
                    headers={**bearer, "Content-Type": BLOB_BATCH_CONTENT_TYPE},
                )
            ).status_code == 201
            c2 = await client.post(
                ROUTE_WORLD_SNAPSHOTS,
                json={
                    "expected_epoch": epoch,
                    "base_rev": 1,
                    "files": [
                        {
                            "path": "world/a.dat",
                            "mode": "whole",
                            "size_bytes": len(raw_c),
                            "blake3_hex": hc,
                            "sha256_hex": sha256_bytes(raw_c),
                            "blob_hash": hc,
                        }
                    ],
                    "deleted": ["world/b.dat"],
                    "raw_bytes_equivalent": len(raw_c),
                    "uploaded_bytes": len(wire2),
                },
                headers=bearer,
            )
            assert c2.status_code == 201
            assert c2.json()["rev"] == 2

            # List snapshots newest-first.
            listed = await client.get(f"{ROUTE_WORLD_SNAPSHOTS}?limit=10&offset=0", headers=api_hdr)
            assert listed.status_code == 200
            assert listed.json()["head_rev"] == 2
            assert [s["rev"] for s in listed.json()["snapshots"]] == [2, 1]

            # Latest and rev 1 detail with ETag 304.
            r1 = await client.get(f"{ROUTE_WORLD_SNAPSHOTS}/1", headers=api_hdr)
            assert r1.status_code == 200
            assert r1.headers["etag"] == etag_r1
            assert (
                await client.get(
                    f"{ROUTE_WORLD_SNAPSHOTS}/1",
                    headers={**api_hdr, "If-None-Match": etag_r1},
                )
            ).status_code == 304

            latest = await client.get(f"{ROUTE_WORLD_SNAPSHOTS}/latest", headers=api_hdr)
            assert latest.status_code == 200
            assert latest.json()["summary"]["rev"] == 2
            assert (
                await client.get(
                    f"{ROUTE_WORLD_SNAPSHOTS}/latest",
                    headers={**api_hdr, "If-None-Match": latest.headers["etag"]},
                )
            ).status_code == 304

            # Diff rev 1 -> rev 2.
            diff = await client.get(f"{ROUTE_WORLD_SNAPSHOTS}/1/diff/2", headers=api_hdr)
            assert diff.status_code == 200
            diff_body = diff.json()
            assert [e["path"] for e in diff_body["modified"]] == ["world/a.dat"]
            assert diff_body["deleted"] == ["world/b.dat"]

            # Cold archive zstd stream verification for rev 1 and latest.
            arch1 = await client.get(f"{ROUTE_WORLD_SNAPSHOTS}/1/archive", headers=api_hdr)
            assert arch1.status_code == 200
            assert arch1.headers["content-type"] == "application/zstd"
            assert _decompress_zstd_tar(arch1.content) == {
                "world/a.dat": raw_a,
                "world/b.dat": raw_b,
            }

            arch_latest = await client.get(
                f"{ROUTE_WORLD_SNAPSHOTS}/latest/archive", headers=api_hdr
            )
            assert arch_latest.status_code == 200
            assert _decompress_zstd_tar(arch_latest.content) == {"world/a.dat": raw_c}

            assert (
                await client.get(f"{ROUTE_WORLD_SNAPSHOTS}/999/archive", headers=api_hdr)
            ).status_code == 404

    async def test_stale_epoch_409_across_heartbeat_files_blobs_snapshots_and_handoff(
        self, tmp_path: Path
    ) -> None:
        app = create_app(_make_settings(tmp_path))
        api_hdr = {API_KEY_HEADER: TEST_API_KEY}

        async with _open_client(app) as client:
            c_a = await client.post(
                ROUTE_WORLD_SESSION, json={"host_id": "host-a"}, headers=api_hdr
            )
            tok_a = c_a.json()["token"]
            assert c_a.json()["host_epoch"] == 1

            # Invalid header format -> 400.
            bad_ep = await client.post(
                ROUTE_WORLD_SESSION_HEARTBEAT,
                headers={"Authorization": f"Bearer {tok_a}", EPOCH_HEADER: "-1"},
            )
            assert bad_ep.status_code == 400

            # Release A and let B claim epoch 2.
            await client.delete(ROUTE_WORLD_SESSION, headers={"Authorization": f"Bearer {tok_a}"})
            c_b = await client.post(
                ROUTE_WORLD_SESSION, json={"host_id": "host-b"}, headers=api_hdr
            )
            assert c_b.json()["host_epoch"] == 2
            tok_b = c_b.json()["token"]

            zombie_hdr = {"Authorization": f"Bearer {tok_a}", EPOCH_HEADER: "1"}
            for resp in (
                await client.post(ROUTE_WORLD_SESSION_HEARTBEAT, headers=zombie_hdr),
                await client.post(
                    f"{ROUTE_WORLD_FILES}/world/x.dat",
                    content=b"x",
                    headers={**zombie_hdr, FILE_HASH_HEADER: sha256_bytes(b"x")},
                ),
                await client.delete(f"{ROUTE_WORLD_FILES}/world/x.dat", headers=zombie_hdr),
                await client.post(
                    ROUTE_WORLD_BLOBS_BATCH,
                    content=encode_blob_batch([(blake3_bytes(b"x"), b"x", False)]),
                    headers={**zombie_hdr, "Content-Type": BLOB_BATCH_CONTENT_TYPE},
                ),
                # Body-only expected_epoch without X-PeerHost-Epoch header still returns 409!
                await client.post(
                    ROUTE_WORLD_SNAPSHOTS,
                    json={"expected_epoch": 1, "base_rev": 0, "files": []},
                    headers={"Authorization": f"Bearer {tok_a}"},
                ),
                await client.post(
                    f"{ROUTE_WORLD_SESSION}/handoff",
                    json={"expected_epoch": 1},
                    headers={"Authorization": f"Bearer {tok_a}"},
                ),
            ):
                assert resp.status_code == 409, resp.text
                body = resp.json()
                assert body["code"] == "EPOCH_STALE"
                assert body["current_epoch"] == 2
                assert "detail" in body

            # Active host B handoff with no connected standby returns 409 HANDOFF_CONFLICT.
            no_target = await client.post(
                f"{ROUTE_WORLD_SESSION}/handoff",
                json={"reason": "manual"},
                headers={"Authorization": f"Bearer {tok_b}"},
            )
            assert no_target.status_code == 409
            assert no_target.json()["code"] == "HANDOFF_CONFLICT"

            # Unauthenticated / wrong caller handoff -> 401.
            unauth = await client.post(
                f"{ROUTE_WORLD_SESSION}/handoff",
                json={},
                headers={"Authorization": f"Bearer {tok_a}"},
            )
            assert unauth.status_code == 401

    async def test_proxy_slot_registration_on_claim_and_peer_rank_roles(
        self, tmp_path: Path
    ) -> None:
        settings = _make_settings(
            tmp_path,
            proxy_enabled=True,
            gate_api_url="http://127.0.0.1:8080",
        )
        app = create_app(settings)
        fake_proxy = _FakeProxy()
        app.state.proxy = fake_proxy
        app.state.ws_hub._proxy = fake_proxy

        api_hdr = {API_KEY_HEADER: TEST_API_KEY}
        async with _open_client(app) as client:
            claim = await client.post(
                ROUTE_WORLD_SESSION, json={"host_id": "node-1"}, headers=api_hdr
            )
            assert claim.status_code == 201
            assert len(fake_proxy.registered) == 1
            slot_name, slot_addr = fake_proxy.registered[0]
            assert slot_name == "host-node-1-e1"
            assert slot_addr.startswith("127.0.0.1:")

            # Populate election with all 5 PeerRankRole categories.
            el = app.state.election
            for pid, ram, upload, ready in (
                ("node-1", 8192, 90.0, True),
                ("node-2", 8192, 85.0, True),
                ("node-3", 6144, 60.0, True),
                ("node-4", 4096, 40.0, True),
                ("node-5", 1024, 10.0, False),
            ):
                el.register_peer(pid, opt_in_host=True, java_ready=ready)
                el.update_peer_metrics(
                    pid,
                    free_ram_mb=ram,
                    free_disk_mb=8192,
                    upload_mbps=upload,
                    uptime_seconds=3600.0,
                )

            peers_resp = await client.get(f"{ROUTE_WORLD_SESSION}/peers", headers=api_hdr)
            assert peers_resp.status_code == 200
            roles = {item["host_id"]: item["role"] for item in peers_resp.json()}
            assert roles == {
                "node-1": "active",
                "node-2": "standby",
                "node-3": "fallback",
                "node-4": "candidate",
                "node-5": "ineligible",
            }
        assert fake_proxy.closed is True


# ---------------------------------------------------------------------------
# 3. SSE /world/events + Last-Event-ID + 503 cap & WS /world/ws/control
# ---------------------------------------------------------------------------


class TestV3SseAndWebSocket:
    async def test_world_sse_replay_channel_isolation_and_503_capacity(
        self, tmp_path: Path
    ) -> None:
        app = create_app(_make_settings(tmp_path))
        api_hdr = {API_KEY_HEADER: TEST_API_KEY}

        async with _open_client(app) as client:
            bus = app.state.event_bus
            # Publish world + admin events before connecting with Last-Event-ID: 0.
            id1 = bus.publish(
                "session_claimed", {"host_id": "h1", "host_epoch": 1}, channel="world"
            )
            bus.publish("console_line", {"line": "SECRET_ADMIN_LOG"}, channel="admin")
            bus.publish("audit_event", {"action": "auth.login", "result": "ok"}, channel="admin")
            id4 = bus.publish("snapshot_committed", {"rev": 1, "host_id": "h1"}, channel="world")

            async def _close_soon() -> None:
                await asyncio.sleep(0.05)
                bus.close_all()

            closer = asyncio.create_task(_close_soon())
            resp = await client.get(
                ROUTE_WORLD_EVENTS,
                headers={**api_hdr, "Last-Event-ID": "0"},
            )
            await closer
            assert resp.status_code == 200
            assert resp.headers["content-type"].startswith("text/event-stream")
            assert resp.headers["cache-control"] == "no-store"
            assert resp.headers.get("x-accel-buffering") == "no"

            frames = _parse_sse_frames(resp.text)
            assert [f["event"] for f in frames] == ["session_claimed", "snapshot_committed"]
            assert [f["id"] for f in frames] == [str(id1), str(id4)]
            assert "SECRET_ADMIN_LOG" not in resp.text

            # Replay with Last-Event-ID = id1 only yields id4.
            closer2 = asyncio.create_task(_close_soon())
            resp2 = await client.get(
                ROUTE_WORLD_EVENTS,
                headers={**api_hdr, "Last-Event-ID": str(id1)},
            )
            await closer2
            frames2 = _parse_sse_frames(resp2.text)
            assert [f["id"] for f in frames2] == [str(id4)]

            # Capacity exhaustion returns clean HTTP 503 BEFORE streaming starts.
            from peerhost.server.event_bus import EventBus

            app.state.event_bus = EventBus(max_subscribers=1, max_per_ip=1)
            async with app.state.event_bus.subscribe("world", "127.0.0.1"):
                full_resp = await client.get(ROUTE_WORLD_EVENTS, headers=api_hdr)
                assert full_resp.status_code == 503

    def test_ws_control_guards_auth_ping_metrics_and_handoff(self, tmp_path: Path) -> None:
        settings = _make_settings(tmp_path, ws_heartbeat_interval=5.0, ws_lease_timeout=20.0)
        app = create_app(settings)
        api_hdr = {API_KEY_HEADER: TEST_API_KEY}

        with TestClient(app) as tc:
            ws_reject_errors = (WebSocketDisconnect, WebSocketDenialResponse)
            # Origin header rejected pre-accept.
            with (
                pytest.raises(ws_reject_errors),
                tc.websocket_connect(
                    ROUTE_WORLD_WS_CONTROL, headers={"Origin": "https://evil.example"}
                ),
            ):
                pass

            # Query-string secret rejected pre-accept.
            with (
                pytest.raises(ws_reject_errors),
                tc.websocket_connect(f"{ROUTE_WORLD_WS_CONTROL}?api_key={TEST_API_KEY}"),
            ):
                pass

            # Claim Host A lease over HTTP.
            claim_a = tc.post(ROUTE_WORLD_SESSION, json={"host_id": "host-a"}, headers=api_hdr)
            assert claim_a.status_code == 201
            tok_a = claim_a.json()["token"]

            with tc.websocket_connect(ROUTE_WORLD_WS_CONTROL) as ws_a:
                ws_a.send_json(
                    {
                        "type": "auth",
                        "host_id": "host-a",
                        "api_key": TEST_API_KEY,
                        "session_token": tok_a,
                        "opt_in_host": True,
                        "java_ready": True,
                    }
                )
                auth_ok_a = ws_a.receive_json()
                assert auth_ok_a["type"] == "auth_ok"
                assert auth_ok_a["role"] == "host"
                assert auth_ok_a["epoch"] == 1

                ws_a.send_json(
                    {
                        "type": "metrics",
                        "metrics": {
                            "opt_in_host": True,
                            "java_ready": True,
                            "ram_free_mb": 6144,
                            "ram_total_mb": 16384,
                            "disk_free_mb": 20480,
                            "upload_mbps": 80.0,
                            "uptime_seconds": 1200.0,
                            "crash_count_recent": 0,
                        },
                    }
                )

                with tc.websocket_connect(ROUTE_WORLD_WS_CONTROL) as ws_b:
                    ws_b.send_json(
                        {
                            "type": "auth",
                            "host_id": "host-b",
                            "api_key": TEST_API_KEY,
                            "opt_in_host": True,
                            "java_ready": True,
                        }
                    )
                    auth_ok_b = ws_b.receive_json()
                    assert auth_ok_b["type"] == "auth_ok"
                    assert auth_ok_b["role"] == "participant"

                    ws_b.send_json(
                        {
                            "type": "metrics",
                            "metrics": {
                                "opt_in_host": True,
                                "java_ready": True,
                                "ram_free_mb": 8192,
                                "ram_total_mb": 16384,
                                "disk_free_mb": 30000,
                                "upload_mbps": 95.0,
                                "uptime_seconds": 3600.0,
                                "crash_count_recent": 0,
                            },
                        }
                    )

                    # Verify peers endpoint reflects active + standby.
                    peers = tc.get(f"{ROUTE_WORLD_SESSION}/peers", headers=api_hdr)
                    assert peers.status_code == 200
                    by_id = {p["host_id"]: p["role"] for p in peers.json()}
                    assert by_id == {"host-a": "active", "host-b": "standby"}

                    # Run admin login and relay a live console command to host-a.
                    login = tc.post(
                        f"{ROUTE_ADMIN_API_PREFIX}/auth/login",
                        json={"admin_key": TEST_ADMIN_KEY},
                        headers=_origin_headers(str(tc.base_url)),
                    )
                    assert login.status_code == 200
                    csrf = login.json()["csrf_token"]

                    import concurrent.futures

                    def _call_console() -> Any:
                        return tc.post(
                            f"{ROUTE_ADMIN_API_PREFIX}/console/command",
                            json={"command": "list"},
                            headers=_origin_headers(str(tc.base_url), csrf),
                        )

                    with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                        fut_cmd = pool.submit(_call_console)
                        exec_frame = ws_a.receive_json()
                        assert exec_frame["type"] == "console_exec"
                        assert exec_frame["command"] == "list"
                        ws_a.send_json(
                            {
                                "type": "console_result",
                                "req_id": exec_frame["req_id"],
                                "ok": True,
                                "output": "There are 2 of a max of 20 players online: Steve, Alex",
                            }
                        )
                        cmd_resp = fut_cmd.result(timeout=5)
                        assert cmd_resp.status_code == 200
                        assert cmd_resp.json()["ok"] is True
                        assert cmd_resp.json()["host_id"] == "host-a"
                        assert "Steve" in cmd_resp.json()["output"]

                        # Trigger full coordinated handoff host-a -> host-b!
                        def _call_handoff() -> Any:
                            return tc.post(
                                f"{ROUTE_ADMIN_API_PREFIX}/failover/handoff",
                                json={"target_host_id": "host-b", "reason": "maintenance"},
                                headers=_origin_headers(str(tc.base_url), csrf),
                            )

                        fut_ho = pool.submit(_call_handoff)
                        f_drain = ws_a.receive_json()
                        assert f_drain["type"] == "handoff_drain"
                        ws_a.send_json({"type": "handoff_ack", "phase": "DRAINING", "ok": True})

                        f_flush = ws_a.receive_json()
                        assert f_flush["type"] == "handoff_flush"
                        ws_a.send_json(
                            {"type": "handoff_ack", "phase": "FLUSHING", "ok": True, "rev": 0}
                        )

                        f_promote = ws_b.receive_json()
                        assert f_promote["type"] == "promote"
                        # Target host-b claims the lease lock before acking PROMOTING.
                        claim_b = tc.post(
                            ROUTE_WORLD_SESSION,
                            json={"host_id": "host-b"},
                            headers=api_hdr,
                        )
                        assert claim_b.status_code == 201
                        ws_b.send_json({"type": "handoff_ack", "phase": "PROMOTING", "ok": True})

                        ho_resp = fut_ho.result(timeout=5)
                        assert ho_resp.status_code == 200
                        ho_body = ho_resp.json()
                        assert ho_body["state"] == "COMPLETE"
                        assert ho_body["from_host_id"] == "host-a"
                        assert ho_body["to_host_id"] == "host-b"
                        assert ho_body["target_epoch"] == 2


# ---------------------------------------------------------------------------
# 4. Admin fail-closed 404 (T3), cookie flags, CSRF, same-origin & rate limit
# ---------------------------------------------------------------------------


class TestV3AdminAuthAndSecurity:
    async def test_fail_closed_404_when_admin_key_unset_even_with_open_peer_settings(
        self, tmp_path: Path
    ) -> None:
        settings = _make_settings(
            tmp_path,
            admin_key="",
            api_key="",
            require_api_key=False,
            allow_anonymous_read=True,
        )
        app = create_app(settings)

        async with _open_client(app) as client:
            for method, path in (
                ("GET", ROUTE_ADMIN_PREFIX),
                ("GET", f"{ROUTE_ADMIN_PREFIX}/failover"),
                ("GET", f"{ROUTE_ADMIN_PREFIX}/assets/anything.js"),
                ("GET", f"{ROUTE_ADMIN_API_PREFIX}/auth/me"),
                ("POST", f"{ROUTE_ADMIN_API_PREFIX}/auth/login"),
                ("GET", f"{ROUTE_ADMIN_API_PREFIX}/telemetry"),
                ("GET", f"{ROUTE_ADMIN_API_PREFIX}/settings"),
                ("GET", f"{ROUTE_ADMIN_API_PREFIX}/events"),
                ("GET", f"{ROUTE_ADMIN_API_PREFIX}/nope"),
            ):
                resp = await client.request(method, path)
                assert resp.status_code == 404, f"{method} {path} returned {resp.status_code}"

    async def test_peer_credentials_rejected_and_cookie_logout_csrf_origin_rate_limit(
        self, tmp_path: Path
    ) -> None:
        settings = _make_settings(
            tmp_path,
            trusted_proxy_headers=True,
            trusted_proxy_ips=("127.0.0.1",),
        )
        app = create_app(settings)

        async with _open_client(app) as client:
            # Peer X-API-Key and active Host JWT both return 401 on admin routes.
            claim = await client.post(
                ROUTE_WORLD_SESSION,
                json={"host_id": "peer-host"},
                headers={API_KEY_HEADER: TEST_API_KEY},
            )
            host_jwt = claim.json()["token"]

            assert (
                await client.get(
                    f"{ROUTE_ADMIN_API_PREFIX}/auth/me",
                    headers={API_KEY_HEADER: TEST_API_KEY},
                )
            ).status_code == 401
            assert (
                await client.get(
                    f"{ROUTE_ADMIN_API_PREFIX}/telemetry",
                    headers={"Authorization": f"Bearer {host_jwt}"},
                )
            ).status_code == 401

            # Login same-origin & Content-Type guards.
            assert (
                await client.post(
                    f"{ROUTE_ADMIN_API_PREFIX}/auth/login",
                    json={"admin_key": TEST_ADMIN_KEY},
                )
            ).status_code == 403
            assert (
                await client.post(
                    f"{ROUTE_ADMIN_API_PREFIX}/auth/login",
                    json={"admin_key": TEST_ADMIN_KEY},
                    headers={"Origin": "null"},
                )
            ).status_code == 403
            assert (
                await client.post(
                    f"{ROUTE_ADMIN_API_PREFIX}/auth/login",
                    json={"admin_key": TEST_ADMIN_KEY},
                    headers={"Origin": "https://evil.example"},
                )
            ).status_code == 403
            assert (
                await client.post(
                    f"{ROUTE_ADMIN_API_PREFIX}/auth/login",
                    json={"admin_key": TEST_ADMIN_KEY},
                    headers={"Origin": TEST_BASE_URL, "Sec-Fetch-Site": "cross-site"},
                )
            ).status_code == 403
            assert (
                await client.post(
                    f"{ROUTE_ADMIN_API_PREFIX}/auth/login",
                    content=json.dumps({"admin_key": TEST_ADMIN_KEY}),
                    headers={"Origin": TEST_BASE_URL, "Content-Type": "text/plain"},
                )
            ).status_code == 403

            # Successful HTTP login: cookie flags without Secure.
            login_resp = await client.post(
                f"{ROUTE_ADMIN_API_PREFIX}/auth/login",
                json={"admin_key": TEST_ADMIN_KEY},
                headers=_origin_headers(),
            )
            assert login_resp.status_code == 200
            set_cookie = login_resp.headers["set-cookie"]
            lowered_cookie = set_cookie.lower()
            assert f"{ADMIN_COOKIE_NAME}=" in set_cookie
            assert "httponly" in lowered_cookie
            assert "samesite=strict" in lowered_cookie
            assert "path=/admin" in lowered_cookie
            assert "max-age=28800" in lowered_cookie
            assert "; secure" not in lowered_cookie

            csrf = login_resp.json()["csrf_token"]
            raw_cookie = client.cookies.get(ADMIN_COOKIE_NAME)
            assert raw_cookie

            # /auth/me returns matching csrf_token.
            me = await client.get(f"{ROUTE_ADMIN_API_PREFIX}/auth/me")
            assert me.status_code == 200
            assert me.json()["authenticated"] is True
            assert me.json()["csrf_token"] == csrf

            # Authenticated mutation without CSRF token -> 403.
            assert (
                await client.post(
                    f"{ROUTE_ADMIN_API_PREFIX}/files/mkdir",
                    json={"path": "nope"},
                    headers=_origin_headers(),
                )
            ).status_code == 403
            # Wrong CSRF token -> 403.
            assert (
                await client.post(
                    f"{ROUTE_ADMIN_API_PREFIX}/files/mkdir",
                    json={"path": "nope"},
                    headers=_origin_headers(csrf="deadbeef"),
                )
            ).status_code == 403
            # Wrong Content-Type -> 403.
            assert (
                await client.post(
                    f"{ROUTE_ADMIN_API_PREFIX}/files/mkdir",
                    content='{"path":"nope"}',
                    headers={**_origin_headers(csrf=csrf), "Content-Type": "text/plain"},
                )
            ).status_code == 403

            # Bodyless logout (matches frontend/src/api/client.ts!) revokes jti.
            logout = await client.post(
                f"{ROUTE_ADMIN_API_PREFIX}/auth/logout",
                headers=_origin_headers(csrf=csrf),
            )
            assert logout.status_code == 200
            assert logout.json() == {"authenticated": False}

            # Replaying the revoked cookie immediately yields 401.
            replayed = await client.get(
                f"{ROUTE_ADMIN_API_PREFIX}/auth/me",
                headers={"Cookie": f"{ADMIN_COOKIE_NAME}={raw_cookie}"},
            )
            assert replayed.status_code == 401

            # Trusted proxy X-Forwarded-Proto: https sets Secure cookie flag!
            https_login = await client.post(
                f"{ROUTE_ADMIN_API_PREFIX}/auth/login",
                json={"admin_key": TEST_ADMIN_KEY},
                headers={
                    "X-Forwarded-Proto": "https",
                    "X-Forwarded-Host": "panel.example.com",
                    "Origin": "https://panel.example.com",
                },
            )
            assert https_login.status_code == 200
            assert "; secure" in https_login.headers["set-cookie"].lower()

        # Login brute-force rate limiter (5/60s -> 6th gets 429 + Retry-After).
        app_rl = create_app(_make_settings(tmp_path / "rl"))
        async with _open_client(app_rl) as client_rl:
            for _ in range(5):
                bad = await client_rl.post(
                    f"{ROUTE_ADMIN_API_PREFIX}/auth/login",
                    json={"admin_key": "wrong-key-xxxxxxxxxxxxxxxxxxxxxxxxxx"},
                    headers=_origin_headers(),
                )
                assert bad.status_code == 401
            throttled = await client_rl.post(
                f"{ROUTE_ADMIN_API_PREFIX}/auth/login",
                json={"admin_key": TEST_ADMIN_KEY},
                headers=_origin_headers(),
            )
            assert throttled.status_code == 429
            assert int(throttled.headers["retry-after"]) >= 1


# ---------------------------------------------------------------------------
# 5. All 8 Admin Dashboard API families + Static SPA & strict CSP
# ---------------------------------------------------------------------------


class TestV3AdminDashboardApis:
    async def test_overview_failover_and_release_lock(self, tmp_path: Path) -> None:
        app = create_app(_make_settings(tmp_path))
        api_hdr = {API_KEY_HEADER: TEST_API_KEY}

        async with _open_client(app) as client:
            auth = await _admin_login(client)
            csrf = auth["csrf_token"]

            claim = await client.post(
                ROUTE_WORLD_SESSION, json={"host_id": "host-alpha"}, headers=api_hdr
            )
            assert claim.status_code == 201

            app.state.election.register_peer(
                "host-beta", opt_in_host=True, java_ready=True, standby_mode="warm"
            )
            app.state.election.update_peer_metrics(
                "host-beta",
                free_ram_mb=6144,
                free_disk_mb=10240,
                upload_mbps=75.0,
                uptime_seconds=1800.0,
            )
            app.state.election.record_rtt("host-beta", 25.0)

            tel = await client.get(f"{ROUTE_ADMIN_API_PREFIX}/telemetry")
            assert tel.status_code == 200
            tel_text = tel.text
            assert TEST_SECRET_KEY not in tel_text
            assert TEST_API_KEY not in tel_text
            assert TEST_ADMIN_KEY not in tel_text
            tel_body = tel.json()
            assert tel_body["session"]["is_locked"] is True
            assert tel_body["session"]["host_id"] == "host-alpha"
            assert tel_body["session"]["host_epoch"] == 1
            assert tel_body["handoff"]["state"] == "IDLE"
            assert len(tel_body["history"]) >= 1
            assert len(tel_body["standby"]) == 1
            cand = tel_body["standby"][0]
            assert cand["host_id"] == "host-beta"
            assert cand["role"] == "standby"
            assert cand["standby_mode"] == "warm"
            assert set(cand["breakdown"]) == {"freshness", "rtt", "upload", "ram", "stability"}
            assert sum(cand["breakdown"].values()) == pytest.approx(cand["score"], abs=1e-4)

            fo = await client.get(f"{ROUTE_ADMIN_API_PREFIX}/failover")
            assert fo.status_code == 200
            fo_body = fo.json()
            assert fo_body["proxy"]["enabled"] is False
            assert fo_body["tunnel"]["provider"] == "frp"
            assert fo_body["ws_clients"] == 0

            rel = await client.post(
                f"{ROUTE_ADMIN_API_PREFIX}/failover/release-lock",
                json={"reason": "operator override"},
                headers=_origin_headers(csrf=csrf),
            )
            assert rel.status_code == 200
            assert rel.json() == {
                "released": True,
                "host_epoch": 2,
                "previous_host_id": "host-alpha",
            }
            s_after = await client.get(ROUTE_WORLD_SESSION, headers=api_hdr)
            assert s_after.json() == {"is_locked": False, "host_id": None}
            assert s_after.headers[EPOCH_HEADER] == "2"

            # Releasing an already-unlocked session does NOT bump epoch again.
            rel_idle = await client.post(
                f"{ROUTE_ADMIN_API_PREFIX}/failover/release-lock",
                json={"reason": "redundant"},
                headers=_origin_headers(csrf=csrf),
            )
            assert rel_idle.status_code == 200
            assert rel_idle.json() == {
                "released": False,
                "host_epoch": 2,
                "previous_host_id": None,
            }

    async def test_admin_snapshots_trigger_diff_rollback_archive_and_gc(
        self, tmp_path: Path
    ) -> None:
        app = create_app(_make_settings(tmp_path))

        async with _open_client(app) as client:
            csrf = (await _admin_login(client))["csrf_token"]
            hdr = _origin_headers(csrf=csrf)

            world_dir = app.state.settings.resolved_world_dir
            (world_dir / "world").mkdir(parents=True, exist_ok=True)
            (world_dir / "world" / "data.txt").write_bytes(b"version-1")
            (world_dir / "world" / "temp.txt").write_bytes(b"remove-me")

            t1 = await client.post(
                f"{ROUTE_ADMIN_API_PREFIX}/snapshots/trigger",
                json={"note": "snap one"},
                headers=hdr,
            )
            assert t1.status_code == 200
            assert t1.json()["status"] == "committed"
            assert t1.json()["rev"] == 1

            (world_dir / "world" / "data.txt").write_bytes(b"version-2-updated")
            (world_dir / "world" / "temp.txt").unlink()

            t2 = await client.post(
                f"{ROUTE_ADMIN_API_PREFIX}/snapshots/trigger",
                json={"note": "snap two"},
                headers=hdr,
            )
            assert t2.status_code == 200
            assert t2.json()["rev"] == 2

            listing = await client.get(f"{ROUTE_ADMIN_API_PREFIX}/snapshots")
            assert listing.status_code == 200
            lb = listing.json()
            assert lb["head_rev"] == 2
            assert set(lb["stats"]) == {
                "snapshot_count",
                "blob_count",
                "blob_bytes",
                "orphan_blob_count",
                "orphan_blob_bytes",
                "total_saved_bytes",
                "total_raw_equivalent_bytes",
            }

            # Diff matches frontend types.ts shape (deleted is list of SnapshotDiffEntry objects!).
            diff = await client.get(f"{ROUTE_ADMIN_API_PREFIX}/snapshots/1/diff/2")
            assert diff.status_code == 200
            db = diff.json()
            assert db["from_rev"] == 1
            assert db["to_rev"] == 2
            assert db["modified"][0]["path"] == "world/data.txt"
            assert db["deleted"] == [
                {
                    "path": "world/temp.txt",
                    "size_before": None,
                    "size_after": None,
                    "changed_chunks": None,
                }
            ]

            # Latest route precedence before /{rev:int}.
            lat = await client.get(f"{ROUTE_ADMIN_API_PREFIX}/snapshots/latest")
            assert lat.status_code == 200
            assert lat.json()["summary"]["rev"] == 2

            # Rollback rejects mismatched confirm_rev.
            bad_rb = await client.post(
                f"{ROUTE_ADMIN_API_PREFIX}/snapshots/1/rollback",
                json={"confirm_rev": 2},
                headers=hdr,
            )
            assert bad_rb.status_code == 400

            # Valid non-destructive rollback creates rev 3 and materializes to world_dir!
            rb = await client.post(
                f"{ROUTE_ADMIN_API_PREFIX}/snapshots/1/rollback",
                json={"confirm_rev": 1, "note": "restore v1"},
                headers=hdr,
            )
            assert rb.status_code == 200
            assert rb.json()["new_rev"] == 3
            assert rb.json()["restored_from_rev"] == 1
            assert (world_dir / "world" / "data.txt").read_bytes() == b"version-1"
            assert (world_dir / "world" / "temp.txt").read_bytes() == b"remove-me"

            # Admin archive downloads valid zstd tar.
            arch = await client.get(f"{ROUTE_ADMIN_API_PREFIX}/snapshots/3/archive")
            assert arch.status_code == 200
            assert _decompress_zstd_tar(arch.content) == {
                "world/data.txt": b"version-1",
                "world/temp.txt": b"remove-me",
            }

            # Seed an orphan blob, verify GC dry-run then real GC.
            orphan = b"unreferenced-orphan-blob-data"
            oh = blake3_bytes(orphan)

            async def _wire() -> AsyncIterator[bytes]:
                yield encode_blob_batch([(oh, orphan, False)])

            await app.state.snapshot_store.put_blob_batch(_wire())

            gc_dry = await client.post(
                f"{ROUTE_ADMIN_API_PREFIX}/snapshots/gc",
                json={"dry_run": True, "grace_seconds": 0},
                headers=hdr,
            )
            assert gc_dry.status_code == 200
            assert gc_dry.json()["dry_run"] is True
            assert gc_dry.json()["reclaimable_blobs"] == 1
            assert gc_dry.json()["reclaimable_bytes"] == len(orphan)
            assert gc_dry.json()["deleted_blobs"] == 0

            gc_real = await client.post(
                f"{ROUTE_ADMIN_API_PREFIX}/snapshots/gc",
                json={"dry_run": False, "grace_seconds": 0},
                headers=hdr,
            )
            assert gc_real.status_code == 200
            assert gc_real.json()["deleted_blobs"] == 1
            assert gc_real.json()["deleted_bytes"] == len(orphan)
            assert gc_real.json()["skipped_pinned"] is False

    async def test_admin_files_crud_rcon_guard_live_mca_conflict_and_chunked_upload(
        self, tmp_path: Path
    ) -> None:
        app = create_app(_make_settings(tmp_path))
        api_hdr = {API_KEY_HEADER: TEST_API_KEY}

        async with _open_client(app) as client:
            csrf = (await _admin_login(client))["csrf_token"]
            hdr = _origin_headers(csrf=csrf)

            # Reject non-empty rcon.password in server.properties (T1).
            bad_rcon = await client.put(
                f"{ROUTE_ADMIN_API_PREFIX}/files/content",
                json={
                    "path": "server.properties",
                    "content": "motd=Hi\nrcon.password=supersecret\n",
                },
                headers=hdr,
            )
            assert bad_rcon.status_code == 400

            # Allow empty rcon.password.
            ok_props = await client.put(
                f"{ROUTE_ADMIN_API_PREFIX}/files/content",
                json={
                    "path": "server.properties",
                    "content": "motd=PeerHost\nrcon.password=\n",
                },
                headers=hdr,
            )
            assert ok_props.status_code == 200
            saved_mtime = ok_props.json()["mtime_ns"]

            # Stale expected_mtime_ns triggers 409 conflict.
            stale_save = await client.put(
                f"{ROUTE_ADMIN_API_PREFIX}/files/content",
                json={
                    "path": "server.properties",
                    "content": "motd=Stale\n",
                    "expected_mtime_ns": saved_mtime - 1,
                },
                headers=hdr,
            )
            assert stale_save.status_code == 409

            # Read text content back.
            read_resp = await client.get(
                f"{ROUTE_ADMIN_API_PREFIX}/files/content",
                params={"path": "server.properties"},
            )
            assert read_resp.status_code == 200
            assert read_resp.json()["format"] == "properties"
            assert "PeerHost" in read_resp.json()["content"]

            # YAML alias bomb rejected with 400.
            bad_yaml = await client.put(
                f"{ROUTE_ADMIN_API_PREFIX}/files/content",
                json={"path": "bukkit.yml", "content": "a: &x [1, 2]\nb: *x\n"},
                headers=hdr,
            )
            assert bad_yaml.status_code == 400

            # mkdir, write, rename (block .txt -> .sh!), move, download, delete.
            assert (
                await client.post(
                    f"{ROUTE_ADMIN_API_PREFIX}/files/mkdir",
                    json={"path": "configs"},
                    headers=hdr,
                )
            ).status_code == 201

            assert (
                await client.put(
                    f"{ROUTE_ADMIN_API_PREFIX}/files/content",
                    json={"path": "configs/note.txt", "content": "hello"},
                    headers=hdr,
                )
            ).status_code == 200

            # Disallow renaming .txt into blocked executable .sh!
            assert (
                await client.post(
                    f"{ROUTE_ADMIN_API_PREFIX}/files/rename",
                    json={"source": "configs/note.txt", "destination": "configs/run.sh"},
                    headers=hdr,
                )
            ).status_code == 403

            assert (
                await client.post(
                    f"{ROUTE_ADMIN_API_PREFIX}/files/rename",
                    json={"source": "configs/note.txt", "destination": "configs/readme.txt"},
                    headers=hdr,
                )
            ).status_code == 200

            assert (
                await client.post(
                    f"{ROUTE_ADMIN_API_PREFIX}/files/move",
                    json={"source": "configs/readme.txt", "destination": "readme.txt"},
                    headers=hdr,
                )
            ).status_code == 200

            dl = await client.get(
                f"{ROUTE_ADMIN_API_PREFIX}/files/download", params={"path": "readme.txt"}
            )
            assert dl.status_code == 200
            assert dl.content == b"hello"
            assert "attachment;" in dl.headers["content-disposition"]

            # Refuse deleting root "".
            assert (
                await client.delete(
                    f"{ROUTE_ADMIN_API_PREFIX}/files",
                    params={"path": "", "recursive": "true"},
                    headers=hdr,
                )
            ).status_code == 400

            # Delete file (bodyless DELETE matching client.ts).
            del_resp = await client.delete(
                f"{ROUTE_ADMIN_API_PREFIX}/files",
                params={"path": "readme.txt"},
                headers=hdr,
            )
            assert del_resp.status_code == 200
            assert del_resp.json() == {"deleted": "readme.txt", "count": 1}

            # Chunked octet-stream upload (2 chunks) + manifest cache refresh.
            payload = b"ABCD" * 512 + b"EFG"
            chunk_size = 1024
            init_resp = await client.post(
                f"{ROUTE_ADMIN_API_PREFIX}/files/upload/init",
                json={
                    "path": "world/uploaded.bin",
                    "total_bytes": len(payload),
                    "chunk_size": chunk_size,
                },
                headers=hdr,
            )
            assert init_resp.status_code == 201
            upload_id = init_resp.json()["upload_id"]
            assert init_resp.json()["expected_chunks"] == 3

            # Reject multipart/form-data on chunk upload.
            assert (
                await client.post(
                    f"{ROUTE_ADMIN_API_PREFIX}/files/upload/chunk",
                    content=payload[:chunk_size],
                    headers={
                        **hdr,
                        "Content-Type": "multipart/form-data",
                        "X-Upload-Id": upload_id,
                        "X-Chunk-Index": "0",
                    },
                )
            ).status_code == 403

            for idx in range(3):
                piece = payload[idx * chunk_size : (idx + 1) * chunk_size]
                ch = await client.post(
                    f"{ROUTE_ADMIN_API_PREFIX}/files/upload/chunk",
                    content=piece,
                    headers={
                        **hdr,
                        "Content-Type": "application/octet-stream",
                        "X-Upload-Id": upload_id,
                        "X-Chunk-Index": str(idx),
                    },
                )
                assert ch.status_code == 200

            comp = await client.post(
                f"{ROUTE_ADMIN_API_PREFIX}/files/upload/complete",
                json={"upload_id": upload_id, "blake3_hex": blake3_bytes(payload)},
                headers=hdr,
            )
            assert comp.status_code == 200
            comp_body = comp.json()
            assert comp_body["path"] == "world/uploaded.bin"
            assert comp_body["size_bytes"] == len(payload)
            assert isinstance(comp_body["rev"], int) and comp_body["rev"] >= 1

            manifest = await client.get(ROUTE_WORLD_MANIFEST, headers=api_hdr)
            assert any(f["path"] == "world/uploaded.bin" for f in manifest.json()["files"])

            # Live .mca delete blocked with 409 while Host session is active unless force=true.
            mca_path = app.state.settings.resolved_world_dir / "world" / "region" / "r.0.0.mca"
            mca_path.parent.mkdir(parents=True, exist_ok=True)
            mca_path.write_bytes(b"")
            await client.post(
                ROUTE_WORLD_SESSION, json={"host_id": "live-host"}, headers=api_hdr
            )
            blocked_mca = await client.delete(
                f"{ROUTE_ADMIN_API_PREFIX}/files",
                params={"path": "world/region/r.0.0.mca"},
                headers=hdr,
            )
            assert blocked_mca.status_code == 409
            assert blocked_mca.json()["code"] == "LIVE_WORLD_CONFLICT"

            forced_mca = await client.delete(
                f"{ROUTE_ADMIN_API_PREFIX}/files",
                params={"path": "world/region/r.0.0.mca", "force": "true"},
                headers=hdr,
            )
            assert forced_mca.status_code == 200

    async def test_addons_players_cidr_settings_audit_admin_sse_and_spa_csp(
        self, tmp_path: Path
    ) -> None:
        settings = _make_settings(tmp_path)
        app = create_app(settings)
        fake_proxy = _FakeProxy()
        app.state.proxy = fake_proxy
        api_hdr = {API_KEY_HEADER: TEST_API_KEY}

        async with _open_client(app) as client:
            csrf = (await _admin_login(client))["csrf_token"]
            hdr = _origin_headers(csrf=csrf)

            # --- Addons (plugins JAR upload via octet-stream + percent-encoded X-Filename) ---
            jar_bytes = _build_plugin_jar(name="CoolPlugin", version="2.4.0")
            # Path traversal in X-Filename rejected.
            assert (
                await client.post(
                    f"{ROUTE_ADMIN_API_PREFIX}/addons/plugins/upload",
                    content=jar_bytes,
                    headers={
                        **hdr,
                        "Content-Type": "application/octet-stream",
                        "X-Filename": urllib.parse.quote("../evil.jar", safe=""),
                    },
                )
            ).status_code == 400

            up_addon = await client.post(
                f"{ROUTE_ADMIN_API_PREFIX}/addons/plugins/upload",
                content=jar_bytes,
                headers={
                    **hdr,
                    "Content-Type": "application/octet-stream",
                    "X-Filename": "CoolPlugin-2.4.0.jar",
                },
            )
            assert up_addon.status_code == 201
            item = up_addon.json()["item"]
            assert item["filename"] == "CoolPlugin-2.4.0.jar"
            assert item["name"] == "CoolPlugin"
            assert item["version"] == "2.4.0"
            assert item["loader"] == "paper"
            assert item["enabled"] is True

            listed_addons = await client.get(f"{ROUTE_ADMIN_API_PREFIX}/addons/plugins")
            assert listed_addons.status_code == 200
            assert len(listed_addons.json()["items"]) == 1

            toggled = await client.patch(
                f"{ROUTE_ADMIN_API_PREFIX}/addons/plugins/CoolPlugin-2.4.0.jar/toggle",
                json={"enabled": False},
                headers=hdr,
            )
            assert toggled.status_code == 200
            assert toggled.json()["item"]["filename"] == "CoolPlugin-2.4.0.jar.disabled"
            assert toggled.json()["item"]["enabled"] is False

            deleted_addon = await client.delete(
                f"{ROUTE_ADMIN_API_PREFIX}/addons/plugins/CoolPlugin-2.4.0.jar.disabled",
                headers=hdr,
            )
            assert deleted_addon.status_code == 200
            assert deleted_addon.json()["deleted"] == "CoolPlugin-2.4.0.jar.disabled"

            # --- Players: live (before /{list_name}) + CIDR query delete ---
            live = await client.get(f"{ROUTE_ADMIN_API_PREFIX}/players/live")
            assert live.status_code == 200
            assert live.json()["proxy_enabled"] is True
            assert len(live.json()["players"]) == 2

            assert (
                await client.post(
                    f"{ROUTE_ADMIN_API_PREFIX}/players/live/player-uuid-1/limbo",
                    json={"reason": "maintenance"},
                    headers=hdr,
                )
            ).status_code == 200
            assert fake_proxy.connected == [("player-uuid-1", "limbo")]

            assert (
                await client.post(
                    f"{ROUTE_ADMIN_API_PREFIX}/players/live/player-uuid-1/kick",
                    json={"reason": "bye"},
                    headers=hdr,
                )
            ).status_code == 200
            assert fake_proxy.disconnected == [("player-uuid-1", "bye")]

            wl = await client.post(
                f"{ROUTE_ADMIN_API_PREFIX}/players/whitelist",
                json={"name": "Notch"},
                headers=hdr,
            )
            assert wl.status_code == 200
            assert [e["name"] for e in wl.json()["entries"]] == ["Notch"]

            ban_ip = await client.post(
                f"{ROUTE_ADMIN_API_PREFIX}/players/banned-ips",
                json={"ip": "10.0.0.0/8", "reason": "subnet ban"},
                headers=hdr,
            )
            assert ban_ip.status_code == 200
            assert ban_ip.json()["entries"][0]["ip"] == "10.0.0.0/8"

            # CIDR slash in query param ?target= works cleanly!
            unban_ip = await client.delete(
                f"{ROUTE_ADMIN_API_PREFIX}/players/banned-ips",
                params={"target": "10.0.0.0/8"},
                headers=hdr,
            )
            assert unban_ip.status_code == 200
            assert unban_ip.json()["entries"] == []

            # --- Settings: 14-field allowlist + extra="forbid" + server_jar policy rebuild ---
            get_cfg = await client.get(f"{ROUTE_ADMIN_API_PREFIX}/settings")
            assert get_cfg.status_code == 200
            cfg_body = get_cfg.json()
            assert tuple(cfg_body["mutable"].keys()) == ADMIN_MUTABLE_SETTING_KEYS
            assert TEST_SECRET_KEY not in get_cfg.text
            assert TEST_API_KEY not in get_cfg.text
            assert TEST_ADMIN_KEY not in get_cfg.text

            for forbidden_field, val in (
                ("secret_key", "x" * 40),
                ("api_key", "y" * 40),
                ("admin_key", "z" * 40),
                ("gate_api_url", "http://169.254.169.254/"),
                ("start_command", "rm -rf /"),
                ("require_api_key", False),
                ("allow_anonymous_read", True),
                ("world_dir", "/etc"),
            ):
                rej = await client.patch(
                    f"{ROUTE_ADMIN_API_PREFIX}/settings",
                    json={forbidden_field: val},
                    headers=hdr,
                )
                assert rej.status_code == 422, f"{forbidden_field} was not forbidden!"

            # Cross-field validation failure -> 400.
            assert (
                await client.patch(
                    f"{ROUTE_ADMIN_API_PREFIX}/settings",
                    json={"heartbeat_interval": 100, "lock_timeout": 50},
                    headers=hdr,
                )
            ).status_code == 400
            assert (
                await client.patch(
                    f"{ROUTE_ADMIN_API_PREFIX}/settings",
                    json={"jvm_min_memory": "8G", "jvm_max_memory": "4G"},
                    headers=hdr,
                )
            ).status_code == 400

            # Valid patch changes server_jar -> rebuilds world_store.policy & persists 0o600 JSON.
            patched = await client.patch(
                f"{ROUTE_ADMIN_API_PREFIX}/settings",
                json={
                    "server_jar": "paper.jar",
                    "heartbeat_interval": 12,
                    "max_world_bytes": 100_000_000,
                },
                headers=hdr,
            )
            assert patched.status_code == 200
            assert patched.json()["mutable"]["server_jar"] == "paper.jar"
            assert patched.json()["mutable"]["heartbeat_interval"] == 12
            assert app.state.admin_files.server_jar == "paper.jar"

            # Peer host cannot upload newly configured server_jar!
            claim = await client.post(
                ROUTE_WORLD_SESSION, json={"host_id": "host-p"}, headers=api_hdr
            )
            tok_p = claim.json()["token"]
            blocked_jar = await client.post(
                f"{ROUTE_WORLD_FILES}/paper.jar",
                content=b"PK\x03\x04",
                headers={
                    "Authorization": f"Bearer {tok_p}",
                    FILE_HASH_HEADER: sha256_bytes(b"PK\x03\x04"),
                },
            )
            assert blocked_jar.status_code == 403

            # Nullable field can be cleared back to null.
            cleared = await client.patch(
                f"{ROUTE_ADMIN_API_PREFIX}/settings",
                json={"max_world_bytes": None},
                headers=hdr,
            )
            assert cleared.status_code == 200
            assert cleared.json()["mutable"]["max_world_bytes"] is None

            override_file = settings.resolved_meta_dir / "admin_settings.json"
            assert override_file.is_file()
            assert stat.S_IMODE(override_file.stat().st_mode) == 0o600

            # --- Console command guards & rate limit ---
            assert (
                await client.post(
                    f"{ROUTE_ADMIN_API_PREFIX}/console/command",
                    json={"command": "say hi\nop evil"},
                    headers=hdr,
                )
            ).status_code == 400
            assert (
                await client.post(
                    f"{ROUTE_ADMIN_API_PREFIX}/console/command",
                    json={"command": "list"},
                    headers=hdr,
                )
            ).status_code == 409  # Host not connected on WS

            # --- Audit log query + append-only ---
            audit = await client.get(
                f"{ROUTE_ADMIN_API_PREFIX}/audit", params={"limit": 20, "action": "settings.update"}
            )
            assert audit.status_code == 200
            ab = audit.json()
            assert ab["total"] >= 2
            assert "settings.update" in ab["actions"]
            assert all(row["action"] == "settings.update" for row in ab["items"])
            # No delete endpoint on audit log (returns JSON 404 via /admin/api/* catch-all).
            del_audit = await client.delete(f"{ROUTE_ADMIN_API_PREFIX}/audit", headers=hdr)
            assert del_audit.status_code in (404, 405)

            # --- Admin SSE receives both world + admin events ---
            bus = app.state.event_bus
            start_id = bus.last_event_id
            bus.publish("session_claimed", {"host_id": "h-sse", "host_epoch": 3}, channel="world")
            bus.publish(
                "console_line", {"line": "Server started", "stream": "stdout"}, channel="admin"
            )

            async def _close_bus() -> None:
                await asyncio.sleep(0.05)
                bus.close_all()

            closer = asyncio.create_task(_close_bus())
            sse_resp = await client.get(
                f"{ROUTE_ADMIN_API_PREFIX}/events",
                headers={"Last-Event-ID": str(start_id)},
            )
            await closer
            assert sse_resp.status_code == 200
            assert sse_resp.headers["cache-control"] == "no-store"
            sse_frames = _parse_sse_frames(sse_resp.text)
            names = [f["event"] for f in sse_frames]
            assert "session_claimed" in names
            assert "console_line" in names
            console_frame = next(f for f in sse_frames if f["event"] == "console_line")
            assert console_frame["data"]["level"] == "INFO"

            # --- Static SPA, strict CSP, symlink guard & unknown /admin/api/* JSON 404 ---
            spa_root = await client.get(ROUTE_ADMIN_PREFIX)
            assert spa_root.status_code == 200
            assert spa_root.headers["content-type"].startswith("text/html")
            assert spa_root.headers["cache-control"] == "no-store"
            assert spa_root.headers["content-security-policy"] == EXPECTED_CSP
            assert spa_root.headers["x-frame-options"] == "DENY"
            assert spa_root.headers["referrer-policy"] == "no-referrer"
            assert spa_root.headers["x-content-type-options"] == "nosniff"

            spa_sub = await client.get(f"{ROUTE_ADMIN_PREFIX}/snapshots")
            assert spa_sub.status_code == 200
            assert spa_sub.content == spa_root.content

            assets_dir = app.state.admin_static_dir / "assets"
            js_files = sorted(assets_dir.glob("*.js"))
            assert js_files
            asset_resp = await client.get(f"{ROUTE_ADMIN_PREFIX}/assets/{js_files[0].name}")
            assert asset_resp.status_code == 200
            assert "immutable" in asset_resp.headers["cache-control"]
            assert asset_resp.headers["content-security-policy"] == EXPECTED_CSP

            miss_asset = await client.get(f"{ROUTE_ADMIN_PREFIX}/assets/does-not-exist.js")
            assert miss_asset.status_code == 404
            assert miss_asset.headers["content-type"].startswith("application/json")

            for method in ("GET", "POST"):
                unknown_api = await client.request(method, f"{ROUTE_ADMIN_API_PREFIX}/nope")
                assert unknown_api.status_code == 404
                assert unknown_api.headers["content-type"].startswith("application/json")
                assert unknown_api.headers["cache-control"] == "no-store"

            # Symlink escape inside custom static_dir is rejected with 404.
            outside = tmp_path / "secret.txt"
            outside.write_text("TOP_SECRET", encoding="utf-8")
            fake_static = tmp_path / "static"
            (fake_static / "assets").mkdir(parents=True)
            (fake_static / "index.html").write_text("<html>ok</html>", encoding="utf-8")
            (fake_static / "assets" / "leak.js").symlink_to(outside)
            app.state.admin_static_dir = fake_static
            leak = await client.get(f"{ROUTE_ADMIN_PREFIX}/assets/leak.js")
            assert leak.status_code == 404
            assert "TOP_SECRET" not in leak.text

        # Fresh server instance reloads persisted admin_settings.json overrides safely on startup!
        app2 = create_app(_make_settings(tmp_path))
        async with _open_client(app2) as client2:
            cfg2 = await client2.get(ROUTE_WORLD_CONFIG, headers=api_hdr)
            assert cfg2.status_code == 200
            assert cfg2.json()["server_jar"] == "paper.jar"
            assert app2.state.settings.heartbeat_interval == 12

    async def test_console_rate_limit_15_per_minute(self, tmp_path: Path) -> None:
        app = create_app(_make_settings(tmp_path))
        async with _open_client(app) as client:
            csrf = (await _admin_login(client))["csrf_token"]
            hdr = _origin_headers(csrf=csrf)
            for _ in range(15):
                resp = await client.post(
                    f"{ROUTE_ADMIN_API_PREFIX}/console/command",
                    json={"command": "list"},
                    headers=hdr,
                )
                assert resp.status_code == 409
            limited = await client.post(
                f"{ROUTE_ADMIN_API_PREFIX}/console/command",
                json={"command": "list"},
                headers=hdr,
            )
            assert limited.status_code == 429
            assert int(limited.headers["retry-after"]) >= 1


# ---------------------------------------------------------------------------
# 6. Wave 7B server API security & correctness regression tests
# ---------------------------------------------------------------------------


class TestWave7ServerApiHardening:
    async def test_admin_fail_closed_404_all_methods_and_malformed_json(
        self, tmp_path: Path
    ) -> None:
        settings = _make_settings(
            tmp_path,
            admin_key="",
            require_api_key=False,
            allow_anonymous_read=True,
        )
        app = create_app(settings)
        async with _open_client(app) as client:
            for method in ("GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS", "TRACE"):
                for target in (
                    ROUTE_ADMIN_PREFIX,
                    f"{ROUTE_ADMIN_PREFIX}/",
                    f"{ROUTE_ADMIN_PREFIX}/assets/x.js",
                    ROUTE_ADMIN_API_PREFIX,
                    f"{ROUTE_ADMIN_API_PREFIX}/auth/login",
                ):
                    resp = await client.request(method, target)
                    assert resp.status_code == 404, (method, target, resp.status_code)
                    if method == "HEAD":
                        assert resp.content == b""
                    else:
                        assert resp.json() == {"detail": "Not found."}

            # Malformed JSON must still return 404 (never 422 json_invalid).
            for method, target in (
                ("POST", f"{ROUTE_ADMIN_API_PREFIX}/auth/login"),
                ("PUT", f"{ROUTE_ADMIN_API_PREFIX}/files/content"),
                ("PATCH", f"{ROUTE_ADMIN_API_PREFIX}/settings"),
                ("POST", f"{ROUTE_ADMIN_API_PREFIX}/console/command"),
            ):
                bad = await client.request(
                    method,
                    target,
                    content=b"{not-valid-json",
                    headers={"Content-Type": "application/json"},
                )
                assert bad.status_code == 404, (method, target, bad.status_code)
                assert bad.json() == {"detail": "Not found."}

    async def test_preauth_http_body_size_cap_declared_and_streamed_413(
        self, tmp_path: Path
    ) -> None:
        app = create_app(_make_settings(tmp_path, max_upload_bytes=1024))
        async with _open_client(app) as client:
            # 1) Unauthenticated declared Content-Length > 4 MiB on default JSON route -> 413.
            r_decl = await client.post(
                ROUTE_WORLD_SESSION,
                content=b"{}",
                headers={
                    "Content-Type": "application/json",
                    "Content-Length": str(4 * 1024 * 1024 + 1),
                },
            )
            assert r_decl.status_code == 413

            # 2) Unauthenticated streamed/chunked body (no Content-Length) is rejected BEFORE
            #    reading the stream (F-06 / DRA-01 -> 401), while an authenticated oversized
            #    stream is capped at 64 KiB -> 413.
            async def _gen_over_cap() -> AsyncIterator[bytes]:
                chunk = b" " * (32 * 1024)
                for _ in range(3):
                    yield chunk
                yield b"xx"

            r_stream_unauth = await client.post(
                ROUTE_WORLD_SESSION,
                content=_gen_over_cap(),
                headers={"Content-Type": "application/json"},
            )
            assert r_stream_unauth.status_code == 401

            r_stream = await client.post(
                ROUTE_WORLD_SESSION,
                content=_gen_over_cap(),
                headers={"Content-Type": "application/json", API_KEY_HEADER: TEST_API_KEY},
            )
            assert r_stream.status_code == 413

            # 3) Unauthenticated streamed PUT /admin/api/files/content -> 401 before body read;
            #    authenticated streamed PUT > 3 MiB -> 413 PAYLOAD_TOO_LARGE.
            async def _gen_over_3m() -> AsyncIterator[bytes]:
                chunk = b"a" * (1024 * 1024)
                for _ in range(3):
                    yield chunk
                yield b"bb"

            r_admin_unauth = await client.put(
                f"{ROUTE_ADMIN_API_PREFIX}/files/content",
                content=_gen_over_3m(),
                headers={"Content-Type": "application/json"},
            )
            assert r_admin_unauth.status_code == 401

            csrf = (await _admin_login(client))["csrf_token"]
            r_admin = await client.put(
                f"{ROUTE_ADMIN_API_PREFIX}/files/content",
                content=_gen_over_3m(),
                headers={**_origin_headers(csrf=csrf), "Content-Type": "application/json"},
            )
            assert r_admin.status_code == 413
            assert r_admin.json().get("code") == "PAYLOAD_TOO_LARGE"

            # 4) AdminSaveFileContentRequest enforces 2 MiB max_length on content string.
            r_field = await client.put(
                f"{ROUTE_ADMIN_API_PREFIX}/files/content",
                json={"path": "server.properties", "content": "a" * (2 * 1024 * 1024 + 1)},
                headers=_origin_headers(csrf=csrf),
            )
            assert r_field.status_code == 422

            # 5) Dynamic POST /world/files/* cap reads app.state.settings.max_upload_bytes.
            r_file_big = await client.post(
                f"{ROUTE_WORLD_FILES}/big.bin",
                content=b"z" * 1025,
                headers={"Content-Type": "application/octet-stream"},
            )
            assert r_file_big.status_code == 413

    async def test_epoch_stale_error_charges_auth_failure_limiter(
        self, tmp_path: Path
    ) -> None:
        app = create_app(_make_settings(tmp_path, rate_limit_requests=3))
        api_hdr = {API_KEY_HEADER: TEST_API_KEY}
        async with _open_client(app) as client:
            c1 = await client.post(
                ROUTE_WORLD_SESSION, json={"host_id": "host-old"}, headers=api_hdr
            )
            assert c1.status_code == 201
            old_token = c1.json()["token"]
            del1 = await client.delete(
                ROUTE_WORLD_SESSION,
                headers={"Authorization": f"Bearer {old_token}", EPOCH_HEADER: "1"},
            )
            assert del1.status_code == 204

            # Claim epoch 2 so old_token (epoch 1) hits EpochStaleError with X-PeerHost-Epoch: 1.
            c2 = await client.post(
                ROUTE_WORLD_SESSION, json={"host_id": "host-new"}, headers=api_hdr
            )
            assert c2.status_code == 201
            assert c2.json()["host_epoch"] == 2

            stale_hdr = {"Authorization": f"Bearer {old_token}", EPOCH_HEADER: "1"}
            r1 = await client.post(ROUTE_WORLD_SESSION_HEARTBEAT, headers=stale_hdr)
            assert r1.status_code == 409
            assert r1.json()["code"] == "EPOCH_STALE"

            r2 = await client.post(
                f"{ROUTE_WORLD_FILES}/notes.txt",
                content=b"hi",
                headers={**stale_hdr, FILE_HASH_HEADER: sha256_bytes(b"hi")},
            )
            assert r2.status_code == 409
            assert r2.json()["code"] == "EPOCH_STALE"

            r3 = await client.delete(ROUTE_WORLD_SESSION, headers=stale_hdr)
            assert r3.status_code == 409
            assert r3.json()["code"] == "EPOCH_STALE"

            # 4th stale-epoch attempt exceeds rate_limit_requests=3 and returns 429!
            r4 = await client.post(ROUTE_WORLD_SESSION_HEARTBEAT, headers=stale_hdr)
            assert r4.status_code == 429
            assert int(r4.headers["retry-after"]) >= 1

    async def test_audit_log_not_polluted_by_preauth_origin_or_repeated_429(
        self, tmp_path: Path
    ) -> None:
        app = create_app(_make_settings(tmp_path))
        async with _open_client(app) as client:
            # 20 unauthenticated missing/mismatched Origin attempts must write 0 audit rows.
            for idx in range(20):
                hdrs = {"Origin": "https://evil.example"} if idx % 2 == 0 else {}
                bad_origin = await client.post(
                    f"{ROUTE_ADMIN_API_PREFIX}/auth/login",
                    json={"admin_key": TEST_ADMIN_KEY},
                    headers=hdrs,
                )
                assert bad_origin.status_code == 403
            _, total_after_origin = app.state.audit_log.query(limit=200, offset=0)
            assert total_after_origin == 0

            # F-13: Neither unauthenticated 401 invalid-key logins nor repeated 429 hits
            # pollute audit_log (tracked via warning logs + bounded admin_login_failures counter).
            for _ in range(5):
                bad_key = await client.post(
                    f"{ROUTE_ADMIN_API_PREFIX}/auth/login",
                    json={"admin_key": "wrong-key-xxxxxxxxxxxxxxxxxxxxxxxxxx"},
                    headers=_origin_headers(),
                )
                assert bad_key.status_code == 401
            _, total_after_5 = app.state.audit_log.query(limit=200, offset=0)
            assert total_after_5 == 0
            assert app.state.admin_login_failures == 5

            for _ in range(15):
                limited = await client.post(
                    f"{ROUTE_ADMIN_API_PREFIX}/auth/login",
                    json={"admin_key": "wrong-key-xxxxxxxxxxxxxxxxxxxxxxxxxx"},
                    headers=_origin_headers(),
                )
                assert limited.status_code == 429
            _, total_after_429 = app.state.audit_log.query(limit=200, offset=0)
            assert total_after_429 == 0

    async def test_slot_release_on_delete_session_admin_release_and_monitor_expiry(
        self, tmp_path: Path
    ) -> None:
        from peerhost.server.app import _monitor_sessions

        class _FakeProxy:
            def __init__(self) -> None:
                self.unregistered: list[str] = []

            async def register_server(self, name: str, address: str) -> None:
                _ = (name, address)

            async def unregister_server(self, name: str) -> None:
                self.unregistered.append(name)

            async def list_players(self) -> list[ProxyPlayer]:
                return []

            async def move_player(self, player_id: str, target_server: str) -> None:
                _ = (player_id, target_server)

            async def move_all_to_server(self, target_server: str) -> int:
                _ = target_server
                return 0

            async def disconnect_player(self, player_id: str, reason: str = "") -> None:
                _ = (player_id, reason)

            async def status(self) -> ProxyStatus:
                return ProxyStatus(enabled=True, healthy=True, limbo_server="limbo")

            async def close(self) -> None:
                return None

        settings = _make_settings(
            tmp_path,
            proxy_enabled=True,
            gate_api_url="http://127.0.0.1:8080",
            slot_port_count=2,
        )
        app = create_app(settings)
        fake_proxy = _FakeProxy()
        app.state.proxy = fake_proxy
        app.state.ws_hub._proxy = fake_proxy
        api_hdr = {API_KEY_HEADER: TEST_API_KEY}

        async with _open_client(app) as client:
            csrf = (await _admin_login(client))["csrf_token"]

            # 4 normal claim + DELETE /world/session cycles on a 2-slot pool must never exhaust.
            for cycle in range(4):
                c = await client.post(
                    ROUTE_WORLD_SESSION, json={"host_id": f"h-{cycle}"}, headers=api_hdr
                )
                assert c.status_code == 201
                tok = c.json()["token"]
                ep = c.json()["host_epoch"]
                # Mismatched X-PeerHost-Epoch on DELETE returns 409 EPOCH_STALE without releasing!
                bad_del = await client.delete(
                    ROUTE_WORLD_SESSION,
                    headers={"Authorization": f"Bearer {tok}", EPOCH_HEADER: str(ep + 9)},
                )
                assert bad_del.status_code == 409
                ok_del = await client.delete(
                    ROUTE_WORLD_SESSION,
                    headers={"Authorization": f"Bearer {tok}", EPOCH_HEADER: str(ep)},
                )
                assert ok_del.status_code == 204
                assert len(app.state.slot_allocator.active_slots()) == 0

            # Admin release-lock releases slot AND bumps epoch (fencing late Host commit -> 409).
            c_adm = await client.post(
                ROUTE_WORLD_SESSION, json={"host_id": "h-frozen"}, headers=api_hdr
            )
            assert c_adm.status_code == 201
            frozen_tok = c_adm.json()["token"]
            frozen_ep = c_adm.json()["host_epoch"]
            assert len(app.state.slot_allocator.active_slots()) == 1

            rel = await client.post(
                f"{ROUTE_ADMIN_API_PREFIX}/failover/release-lock",
                json={"reason": "frozen"},
                headers=_origin_headers(csrf=csrf),
            )
            assert rel.status_code == 200
            assert rel.json()["released"] is True
            assert rel.json()["host_epoch"] == frozen_ep + 1
            assert len(app.state.slot_allocator.active_slots()) == 0

            # Late frozen Host snapshot commit receives 409 EPOCH_STALE (preserves client outbox).
            late_commit = await client.post(
                ROUTE_WORLD_SNAPSHOTS,
                json={"expected_epoch": frozen_ep, "base_rev": 0, "files": [], "deleted": []},
                headers={"Authorization": f"Bearer {frozen_tok}", EPOCH_HEADER: str(frozen_ep)},
            )
            assert late_commit.status_code == 409
            assert late_commit.json()["code"] == "EPOCH_STALE"

            # Expired session swept by _monitor_sessions also frees the allocated slot!
            c_exp = await client.post(
                ROUTE_WORLD_SESSION, json={"host_id": "h-expire"}, headers=api_hdr
            )
            assert c_exp.status_code == 201
            assert len(app.state.slot_allocator.active_slots()) == 1
            raw_sess = json.loads(app.state.session_store.session_file.read_text(encoding="utf-8"))
            raw_sess["timestamps"]["expires_at"] = "2000-01-01T00:00:00+00:00"
            app.state.session_store.session_file.write_text(
                json.dumps(raw_sess), encoding="utf-8"
            )
            mon = asyncio.create_task(
                _monitor_sessions(app, app.state.session_store, app.state.event_bus, 60)
            )
            await asyncio.sleep(0.05)
            mon.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await mon
            assert len(app.state.slot_allocator.active_slots()) == 0
            assert (await app.state.session_store.status()).is_locked is False

    async def test_settings_live_propagation_restart_reload_and_snapshot_quota_507(
        self, tmp_path: Path
    ) -> None:
        app = create_app(_make_settings(tmp_path))
        api_hdr = {API_KEY_HEADER: TEST_API_KEY}
        async with _open_client(app) as client:
            csrf = (await _admin_login(client))["csrf_token"]
            patch_resp = await client.patch(
                f"{ROUTE_ADMIN_API_PREFIX}/settings",
                json={
                    "heartbeat_interval": 14,
                    "lock_timeout": 84,
                    "max_upload_bytes": 4096,
                    "max_world_bytes": 16,
                    "max_world_files": 2,
                },
                headers=_origin_headers(csrf=csrf),
            )
            assert patch_resp.status_code == 200

            assert app.state.session_store.heartbeat_interval == 14
            assert app.state.session_store.lock_timeout == 84
            assert app.state.world_store.max_upload_bytes == 4096
            assert app.state.world_store.max_world_bytes == 16
            assert app.state.world_store.max_world_files == 2
            assert app.state.snapshot_store.max_world_bytes == 16
            assert app.state.snapshot_store.max_world_files == 2

            # Newly claimed lease receives updated timers immediately.
            claim = await client.post(
                ROUTE_WORLD_SESSION, json={"host_id": "host-q"}, headers=api_hdr
            )
            assert claim.status_code == 201
            assert claim.json()["heartbeat_interval"] == 14
            assert claim.json()["lock_timeout"] == 84
            tok = claim.json()["token"]
            auth_hdr = {"Authorization": f"Bearer {tok}", EPOCH_HEADER: "1"}

            # Upload 32-byte blob and commit snapshot exceeding max_world_bytes=16 -> HTTP 507!
            blob = b"x" * 32
            b3 = blake3_bytes(blob)
            wire = encode_blob_batch([(b3, blob, False)])
            up = await client.post(
                ROUTE_WORLD_BLOBS_BATCH,
                content=wire,
                headers={**auth_hdr, "Content-Type": BLOB_BATCH_CONTENT_TYPE},
            )
            assert up.status_code == 201

            commit_507 = await client.post(
                ROUTE_WORLD_SNAPSHOTS,
                json={
                    "expected_epoch": 1,
                    "base_rev": 0,
                    "files": [
                        SnapshotFileSpec(
                            path="big.dat",
                            mode="whole",
                            size_bytes=len(blob),
                            blake3_hex=b3,
                            blob_hash=b3,
                        ).model_dump()
                    ],
                    "deleted": [],
                },
                headers=auth_hdr,
            )
            assert commit_507.status_code == 507

            # Raise quota, commit rev 1 (32B), lower quota back to 16B -> rollback returns 507!
            assert (
                await client.patch(
                    f"{ROUTE_ADMIN_API_PREFIX}/settings",
                    json={"max_world_bytes": 1024},
                    headers=_origin_headers(csrf=csrf),
                )
            ).status_code == 200
            commit_ok = await client.post(
                ROUTE_WORLD_SNAPSHOTS,
                json={
                    "expected_epoch": 1,
                    "base_rev": 0,
                    "files": [
                        SnapshotFileSpec(
                            path="big.dat",
                            mode="whole",
                            size_bytes=len(blob),
                            blake3_hex=b3,
                            blob_hash=b3,
                        ).model_dump()
                    ],
                    "deleted": [],
                },
                headers=auth_hdr,
            )
            assert commit_ok.status_code == 201
            assert (await client.delete(ROUTE_WORLD_SESSION, headers=auth_hdr)).status_code == 204

            assert (
                await client.patch(
                    f"{ROUTE_ADMIN_API_PREFIX}/settings",
                    json={"max_world_bytes": 16},
                    headers=_origin_headers(csrf=csrf),
                )
            ).status_code == 200
            rb_507 = await client.post(
                f"{ROUTE_ADMIN_API_PREFIX}/snapshots/1/rollback",
                json={"confirm_rev": 1},
                headers=_origin_headers(csrf=csrf),
            )
            assert rb_507.status_code == 507
            assert rb_507.json()["code"] == "STORAGE_QUOTA_EXCEEDED"

        # Fresh server restart reloads admin_settings.json into Session/World/SnapshotStore!
        app2 = create_app(_make_settings(tmp_path))
        async with _open_client(app2):
            assert app2.state.session_store.heartbeat_interval == 14
            assert app2.state.session_store.lock_timeout == 84
            assert app2.state.world_store.max_upload_bytes == 4096
            assert app2.state.world_store.max_world_bytes == 16
            assert app2.state.world_store.max_world_files == 2
            assert app2.state.snapshot_store.max_world_bytes == 16
            assert app2.state.snapshot_store.max_world_files == 2

    async def test_blob_cache_control_int64_bounds_synced_rev_sse_comment_and_uvicorn_flags(
        self, tmp_path: Path
    ) -> None:
        from unittest.mock import patch

        from peerhost.server.app import main as server_main
        from peerhost.server.ws_hub import WS_MAX_FRAME_BYTES
        from peerhost.shared.protocol import MAX_SQLITE_INT64, NODE_ID_HEADER

        # 1) Authenticated blob GET emits Cache-Control: private, immutable; SSE emits : connected.
        app_priv = create_app(
            _make_settings(tmp_path / "priv", allow_anonymous_read=False, max_batch_wire_bytes=200)
        )
        assert not hasattr(app_priv.state, "telemetry_snapshot_cache")
        api_hdr = {API_KEY_HEADER: TEST_API_KEY}

        async with _open_client(app_priv) as client:
            claim = await client.post(
                ROUTE_WORLD_SESSION, json={"host_id": "host-1"}, headers=api_hdr
            )
            tok = claim.json()["token"]
            auth_hdr = {"Authorization": f"Bearer {tok}", EPOCH_HEADER: "1"}
            raw = b"hello-blob-payload"
            b3 = blake3_bytes(raw)
            wire = encode_blob_batch([(b3, raw, False)])
            assert (
                await client.post(
                    ROUTE_WORLD_BLOBS_BATCH,
                    content=wire,
                    headers={**auth_hdr, "Content-Type": BLOB_BATCH_CONTENT_TYPE},
                )
            ).status_code == 201

            g_priv = await client.get(f"{ROUTE_WORLD_BLOBS}/{b3}", headers=api_hdr)
            assert g_priv.status_code == 200
            assert g_priv.headers["cache-control"] == "private, max-age=31536000, immutable"

            # Commit rev 1 and verify authenticated GET with X-PeerHost-Node-Id updates synced rev.
            assert (
                await client.post(
                    ROUTE_WORLD_SNAPSHOTS,
                    json={
                        "expected_epoch": 1,
                        "base_rev": 0,
                        "files": [
                            SnapshotFileSpec(
                                path="a.txt",
                                mode="whole",
                                size_bytes=len(raw),
                                blake3_hex=b3,
                                blob_hash=b3,
                            ).model_dump()
                        ],
                        "deleted": [],
                    },
                    headers=auth_hdr,
                )
            ).status_code == 201

            app_priv.state.election.register_peer("peer-b", opt_in_host=True, java_ready=True)
            assert (
                await client.get(
                    f"{ROUTE_WORLD_SNAPSHOTS}/latest",
                    headers={**api_hdr, NODE_ID_HEADER: "peer-b"},
                )
            ).status_code == 200
            entry_b = next(
                e for e in app_priv.state.election.rank("host-1", 1) if e.host_id == "peer-b"
            )
            assert entry_b.last_synced_rev == 1

            # MAX_SQLITE_INT64 overflow rejected with 422 (not 500 OverflowError).
            too_big = MAX_SQLITE_INT64 + 1
            assert (
                await client.get(f"{ROUTE_WORLD_SNAPSHOTS}/{too_big}", headers=api_hdr)
            ).status_code == 422
            assert (
                await client.get(f"{ROUTE_WORLD_SNAPSHOTS}?offset={too_big}", headers=api_hdr)
            ).status_code == 422
            assert (
                await client.get(f"{ROUTE_WORLD_SNAPSHOTS}/{too_big}/diff/1", headers=api_hdr)
            ).status_code == 422

            await _admin_login(client)
            assert (
                await client.get(f"{ROUTE_ADMIN_API_PREFIX}/snapshots/{too_big}")
            ).status_code == 422
            assert (
                await client.get(f"{ROUTE_ADMIN_API_PREFIX}/audit?offset={too_big}")
            ).status_code == 422

            # Concurrent GET /admin/api/telemetry succeeds with isolated ContextVar snapshots.
            t1, t2 = await asyncio.gather(
                client.get(f"{ROUTE_ADMIN_API_PREFIX}/telemetry"),
                client.get(f"{ROUTE_ADMIN_API_PREFIX}/telemetry"),
            )
            assert t1.status_code == 200 and t2.status_code == 200
            assert len(t1.json()) == 27

            # Initial ': connected' SSE comment emitted immediately on both SSE endpoints.
            async def _close_bus() -> None:
                await asyncio.sleep(0.04)
                app_priv.state.event_bus.close_all()

            c_w = asyncio.create_task(_close_bus())
            w_sse = await client.get(ROUTE_WORLD_EVENTS, headers=api_hdr)
            await c_w
            assert w_sse.status_code == 200
            assert ": connected" in w_sse.text

            c_a = asyncio.create_task(_close_bus())
            a_sse = await client.get(f"{ROUTE_ADMIN_API_PREFIX}/events")
            await c_a
            assert a_sse.status_code == 200
            assert ": connected" in a_sse.text

        # 2) Anonymous blob GET emits public Cache-Control, and unauth snapshot read skips sync rev.
        app_pub = create_app(_make_settings(tmp_path / "pub", allow_anonymous_read=True))
        async with _open_client(app_pub) as client_pub:
            claim_p = await client_pub.post(
                ROUTE_WORLD_SESSION, json={"host_id": "host-p"}, headers=api_hdr
            )
            tok_p = claim_p.json()["token"]
            hdr_p = {"Authorization": f"Bearer {tok_p}", EPOCH_HEADER: "1"}
            raw_p = b"public-blob"
            b3_p = blake3_bytes(raw_p)
            assert (
                await client_pub.post(
                    ROUTE_WORLD_BLOBS_BATCH,
                    content=encode_blob_batch([(b3_p, raw_p, False)]),
                    headers={**hdr_p, "Content-Type": BLOB_BATCH_CONTENT_TYPE},
                )
            ).status_code == 201
            g_pub = await client_pub.get(f"{ROUTE_WORLD_BLOBS}/{b3_p}")
            assert g_pub.status_code == 200
            assert g_pub.headers["cache-control"] == "public, max-age=31536000, immutable"

            assert (
                await client_pub.post(
                    ROUTE_WORLD_SNAPSHOTS,
                    json={
                        "expected_epoch": 1,
                        "base_rev": 0,
                        "files": [
                            SnapshotFileSpec(
                                path="p.txt",
                                mode="whole",
                                size_bytes=len(raw_p),
                                blake3_hex=b3_p,
                                blob_hash=b3_p,
                            ).model_dump()
                        ],
                        "deleted": [],
                    },
                    headers=hdr_p,
                )
            ).status_code == 201
            app_pub.state.election.register_peer("spoof-peer", opt_in_host=True, java_ready=True)
            assert (
                await client_pub.get(
                    f"{ROUTE_WORLD_SNAPSHOTS}/1",
                    headers={NODE_ID_HEADER: "spoof-peer"},
                )
            ).status_code == 200
            spoof_entry = next(
                e for e in app_pub.state.election.rank("host-p", 1) if e.host_id == "spoof-peer"
            )
            assert spoof_entry.last_synced_rev == 0

        # 3) uvicorn.run receives proxy_headers=False and ws_max_size=WS_MAX_FRAME_BYTES.
        fake_cfg = _make_settings(tmp_path / "cli", trusted_proxy_headers=True)
        with (
            patch.object(ServerSettings, "load", return_value=fake_cfg),
            patch("uvicorn.run") as mock_run,
        ):
            server_main([])
        mock_run.assert_called_once()
        assert mock_run.call_args.kwargs["proxy_headers"] is False
        assert mock_run.call_args.kwargs["ws_max_size"] == WS_MAX_FRAME_BYTES


class TestDifferentialReviewServerApiRegressions:
    """Integration regression tests for differential-review server API fixes."""

    async def test_dra01_unauth_snapshot_commit_returns_401_without_reading_body(
        self, tmp_path: Path
    ) -> None:
        app = create_app(_make_settings(tmp_path))
        async with app.router.lifespan_context(app):
            # 1) Direct ASGI check: unauthenticated malformed large JSON -> 401 and 0 receive calls!
            receive_calls = 0

            async def _counting_receive() -> dict[str, Any]:
                nonlocal receive_calls
                receive_calls += 1
                return {"type": "http.request", "body": b"{" * 524_288, "more_body": False}

            sent: list[dict[str, Any]] = []

            async def _capture_send(message: dict[str, Any]) -> None:
                sent.append(message)

            scope: dict[str, Any] = {
                "type": "http",
                "asgi": {"version": "3.0", "spec_version": "2.3"},
                "http_version": "1.1",
                "method": "POST",
                "scheme": "http",
                "path": ROUTE_WORLD_SNAPSHOTS,
                "raw_path": ROUTE_WORLD_SNAPSHOTS.encode("ascii"),
                "query_string": b"",
                "headers": [
                    (b"host", b"testserver"),
                    (b"content-type", b"application/json"),
                ],
                "client": ("198.51.100.77", 41234),
                "server": ("testserver", 80),
            }
            await app(scope, _counting_receive, _capture_send)
            start_msg = next(m for m in sent if m["type"] == "http.response.start")
            assert start_msg["status"] == 401
            assert receive_calls == 0

            # 2) Invalid Bearer JWT with malformed JSON -> 401 (never 422) and 0 receive calls.
            sent.clear()
            scope_bad_jwt = {
                **scope,
                "headers": [
                    (b"host", b"testserver"),
                    (b"content-type", b"application/json"),
                    (b"authorization", b"Bearer not-a-real-jwt"),
                ],
            }
            await app(scope_bad_jwt, _counting_receive, _capture_send)
            start_bad = next(m for m in sent if m["type"] == "http.response.start")
            assert start_bad["status"] == 401
            assert receive_calls == 0

            # 3) Authenticated active host with malformed JSON still returns clean 422.
            transport = httpx.ASGITransport(app=app, client=("127.0.0.1", 50001))
            async with httpx.AsyncClient(transport=transport, base_url=TEST_BASE_URL) as client:
                claim = await client.post(
                    ROUTE_WORLD_SESSION,
                    json={"host_id": "host-a"},
                    headers={API_KEY_HEADER: TEST_API_KEY},
                )
                assert claim.status_code == 201
                token = claim.json()["token"]
                bad_resp = await client.post(
                    ROUTE_WORLD_SNAPSHOTS,
                    content=b"{not valid json",
                    headers={
                        "Authorization": f"Bearer {token}",
                        "Content-Type": "application/json",
                    },
                )
                assert bad_resp.status_code == 422

    async def test_drs03_cold_archive_blocked_send_timeout_and_503_mapping(
        self, tmp_path: Path
    ) -> None:
        from unittest.mock import patch

        from peerhost.server.api.world import BoundedStreamingResponse
        from peerhost.server.snapshot_store import BlobHashMismatchError

        app = create_app(_make_settings(tmp_path))
        api_hdr = {API_KEY_HEADER: TEST_API_KEY}
        async with _open_client(app) as client:
            claim = await client.post(
                ROUTE_WORLD_SESSION, json={"host_id": "host-a"}, headers=api_hdr
            )
            tok = claim.json()["token"]
            raw = b"archive-stream-data" * 512
            b3 = blake3_bytes(raw)
            assert (
                await client.post(
                    ROUTE_WORLD_BLOBS_BATCH,
                    content=encode_blob_batch([(b3, raw, False)]),
                    headers={
                        "Authorization": f"Bearer {tok}",
                        EPOCH_HEADER: "1",
                        "Content-Type": BLOB_BATCH_CONTENT_TYPE,
                    },
                )
            ).status_code == 201
            assert (
                await client.post(
                    ROUTE_WORLD_SNAPSHOTS,
                    json={
                        "expected_epoch": 1,
                        "base_rev": 0,
                        "files": [
                            SnapshotFileSpec(
                                path="world/data.bin",
                                mode="whole",
                                size_bytes=len(raw),
                                blake3_hex=b3,
                                blob_hash=b3,
                            ).model_dump()
                        ],
                        "deleted": [],
                    },
                    headers={"Authorization": f"Bearer {tok}", EPOCH_HEADER: "1"},
                )
            ).status_code == 201

            # 1) Stalled ASGI send() triggers idle timeout and closes stream_cold_archive generator
            # (releasing both _cold_archive_semaphore and _pinned_revs).
            store = app.state.snapshot_store
            agen = store.stream_cold_archive(1, chunk_size=1024)
            resp_obj = BoundedStreamingResponse(
                agen,
                idle_timeout_seconds=0.05,
                max_duration_seconds=1.0,
                media_type="application/zstd",
            )
            stall_event = asyncio.Event()

            async def _stalled_send(message: dict[str, Any]) -> None:
                if message.get("type") == "http.response.body":
                    await stall_event.wait()

            with pytest.raises(TimeoutError):
                await asyncio.wait_for(resp_obj.stream_response(_stalled_send), timeout=1.0)
            assert store._pinned_rev_snapshot() == set()
            assert store._cold_archive_semaphore._value == store._max_concurrent_cold_archives

            # 2) TimeoutError during archive start -> HTTP 503 with Retry-After: 5 (world & admin).
            async def _timeout_gen(*_args: Any, **_kwargs: Any) -> AsyncIterator[bytes]:
                raise TimeoutError("busy")
                yield b""  # pragma: no cover

            admin_info = await _admin_login(client)
            assert admin_info["csrf_token"]
            with patch.object(store, "stream_cold_archive", side_effect=_timeout_gen):
                r_world_503 = await client.get(
                    f"{ROUTE_WORLD_SNAPSHOTS}/1/archive", headers=api_hdr
                )
                assert r_world_503.status_code == 503
                assert r_world_503.headers.get("retry-after") == "5"
                r_admin_503 = await client.get(f"{ROUTE_ADMIN_API_PREFIX}/snapshots/1/archive")
                assert r_admin_503.status_code == 503
                assert r_admin_503.headers.get("retry-after") == "5"

            # 3) BlobHashMismatchError during archive start -> clean JSON 500 (no traceback leak).
            async def _corrupt_gen(*_args: Any, **_kwargs: Any) -> AsyncIterator[bytes]:
                raise BlobHashMismatchError("internal-secret-hash")
                yield b""  # pragma: no cover

            with patch.object(store, "stream_cold_archive", side_effect=_corrupt_gen):
                r_world_500 = await client.get(
                    f"{ROUTE_WORLD_SNAPSHOTS}/1/archive", headers=api_hdr
                )
                assert r_world_500.status_code == 500
                assert "internal-secret-hash" not in r_world_500.text
                r_admin_500 = await client.get(f"{ROUTE_ADMIN_API_PREFIX}/snapshots/1/archive")
                assert r_admin_500.status_code == 500
                assert r_admin_500.json()["code"] == "INTEGRITY_ERROR"
                assert "internal-secret-hash" not in r_admin_500.text

    async def test_dra08_admin_sse_unstarved_when_world_pool_full_and_rate_limited(
        self, tmp_path: Path
    ) -> None:
        from peerhost.server.event_bus import EventBus

        app = create_app(_make_settings(tmp_path, rate_limit_requests=3, rate_limit_window=60))
        api_hdr = {API_KEY_HEADER: TEST_API_KEY}
        async with _open_client(app) as client:
            await _admin_login(client)
            app.state.event_bus = EventBus(
                max_subscribers=1,
                max_per_ip=1,
                max_admin_subscribers=2,
                max_admin_per_ip=2,
            )
            # Saturate world SSE from same IP (127.0.0.1).
            async with app.state.event_bus.subscribe("world", "127.0.0.1"):
                r_world = await client.get(ROUTE_WORLD_EVENTS, headers=api_hdr)
                assert r_world.status_code == 503

                # Admin SSE connects cleanly on its dedicated pool despite full world cap!
                async def _close_soon() -> None:
                    await asyncio.sleep(0.05)
                    app.state.event_bus.close_all()

                closer = asyncio.create_task(_close_soon())
                r_admin = await client.get(f"{ROUTE_ADMIN_API_PREFIX}/events")
                await closer
                assert r_admin.status_code == 200

            # GET /world/events enforces check_rate_limit("world_events") -> 429 on burst.
            app.state.event_bus = EventBus(max_subscribers=1, max_per_ip=1)
            async with app.state.event_bus.subscribe("world", "127.0.0.1"):
                statuses = [
                    (await client.get(ROUTE_WORLD_EVENTS, headers=api_hdr)).status_code
                    for _ in range(4)
                ]
            assert 429 in statuses

    async def test_dra07c_claim_slot_fields_drs04_wildcard_304_and_drs05_head_rev(
        self, tmp_path: Path
    ) -> None:
        from peerhost.server.proxy import NullProxyAdapter
        from peerhost.shared.protocol import NODE_ID_HEADER

        # 1) proxy_enabled=False -> slot_port and slot_name remain None; GET /world/session 2 keys.
        app_off = create_app(_make_settings(tmp_path / "off", proxy_enabled=False))
        api_hdr = {API_KEY_HEADER: TEST_API_KEY}
        async with _open_client(app_off) as client:
            c_off = await client.post(
                ROUTE_WORLD_SESSION, json={"host_id": "node-1"}, headers=api_hdr
            )
            assert c_off.status_code == 201
            body_off = c_off.json()
            assert body_off["slot_port"] is None
            assert body_off["slot_name"] is None
            s_off = await client.get(ROUTE_WORLD_SESSION, headers=api_hdr)
            assert set(s_off.json().keys()) == {"is_locked", "host_id"}

        # 2) proxy_enabled=True -> slot_port and slot_name populated on claim response.
        app_on = create_app(
            _make_settings(
                tmp_path / "on",
                proxy_enabled=True,
                gate_api_url="http://127.0.0.1:8080",
                slot_port_start=25700,
                slot_port_count=8,
            )
        )
        app_on.state.proxy = NullProxyAdapter()
        app_on.state.ws_hub._proxy = app_on.state.proxy
        async with _open_client(app_on) as client:
            c_on = await client.post(
                ROUTE_WORLD_SESSION, json={"host_id": "node-1"}, headers=api_hdr
            )
            assert c_on.status_code == 201
            body_on = c_on.json()
            assert body_on["slot_name"] == "host-node-1-e1"
            assert 25700 <= body_on["slot_port"] < 25708

            # DRS-04: wildcard If-None-Match: * 304 must NOT record last_synced_rev.
            tok = body_on["token"]
            hdr = {"Authorization": f"Bearer {tok}", EPOCH_HEADER: "1"}
            raw = b"w" * 40
            b3 = blake3_bytes(raw)
            assert (
                await client.post(
                    ROUTE_WORLD_BLOBS_BATCH,
                    content=encode_blob_batch([(b3, raw, False)]),
                    headers={**hdr, "Content-Type": BLOB_BATCH_CONTENT_TYPE},
                )
            ).status_code == 201
            assert (
                await client.post(
                    ROUTE_WORLD_SNAPSHOTS,
                    json={
                        "expected_epoch": 1,
                        "base_rev": 0,
                        "files": [
                            SnapshotFileSpec(
                                path="world/w.dat",
                                mode="whole",
                                size_bytes=len(raw),
                                blake3_hex=b3,
                                blob_hash=b3,
                            ).model_dump()
                        ],
                        "deleted": [],
                    },
                    headers=hdr,
                )
            ).status_code == 201
            app_on.state.election.register_peer("peer-x", opt_in_host=True, java_ready=True)
            r_304 = await client.get(
                f"{ROUTE_WORLD_SNAPSHOTS}/latest",
                headers={**api_hdr, NODE_ID_HEADER: "peer-x", "If-None-Match": "*"},
            )
            assert r_304.status_code == 304
            entry_x = next(
                e for e in app_on.state.election.rank("node-1", 1) if e.host_id == "peer-x"
            )
            assert entry_x.last_synced_rev == 0

            # BUG-V3-04 + DRS-05: rollback is blocked with 409 SESSION_LOCKED while Host holds
            # the lock; once released, over-quota rollback returns 507 leaving head_rev at 1!
            csrf = (await _admin_login(client))["csrf_token"]
            assert (
                await client.patch(
                    f"{ROUTE_ADMIN_API_PREFIX}/settings",
                    json={"max_world_bytes": 16},
                    headers=_origin_headers(csrf=csrf),
                )
            ).status_code == 200
            rb_locked = await client.post(
                f"{ROUTE_ADMIN_API_PREFIX}/snapshots/1/rollback",
                json={"confirm_rev": 1},
                headers=_origin_headers(csrf=csrf),
            )
            assert rb_locked.status_code == 409
            assert rb_locked.json()["code"] == "SESSION_LOCKED"
            assert await app_on.state.snapshot_store.head_rev() == 1
            assert app_on.state.head_rev == 1

            assert (
                await client.delete(ROUTE_WORLD_SESSION, headers=hdr)
            ).status_code == 204
            rb = await client.post(
                f"{ROUTE_ADMIN_API_PREFIX}/snapshots/1/rollback",
                json={"confirm_rev": 1},
                headers=_origin_headers(csrf=csrf),
            )
            assert rb.status_code == 507
            assert await app_on.state.snapshot_store.head_rev() == 1
            assert app_on.state.head_rev == 1

    async def test_drs07_monitor_sessions_reads_dynamic_heartbeat_interval(
        self, tmp_path: Path
    ) -> None:
        from unittest.mock import patch

        from peerhost.server.app import _monitor_sessions

        app = create_app(_make_settings(tmp_path, heartbeat_interval=30, lock_timeout=120))
        recorded_sleeps: list[float] = []

        async def _fake_sleep(delay: float) -> None:
            recorded_sleeps.append(delay)
            if len(recorded_sleeps) == 1:
                app.state.session_store.update_timers(heartbeat_interval=5, lock_timeout=30)
            else:
                raise asyncio.CancelledError

        async with app.router.lifespan_context(app):
            with (
                patch("peerhost.server.app.asyncio.sleep", side_effect=_fake_sleep),
                pytest.raises(asyncio.CancelledError),
            ):
                await _monitor_sessions(
                    app, app.state.session_store, app.state.event_bus, 30
                )
        assert recorded_sleeps == [30, 5]

    async def test_admin_file_content_string_mtime_ns_precision_roundtrip(
        self, tmp_path: Path
    ) -> None:
        settings = _make_settings(tmp_path, admin_key=TEST_ADMIN_KEY)
        world = settings.resolved_world_dir
        world.mkdir(parents=True, exist_ok=True)
        target = world / "server.properties"
        target.write_text("motd=before\n", encoding="utf-8")

        app = create_app(settings)
        async with _open_client(app) as client:
            csrf = (await _admin_login(client))["csrf_token"]
            got = await client.get(
                f"{ROUTE_ADMIN_API_PREFIX}/files/content",
                params={"path": "server.properties"},
            )
            assert got.status_code == 200
            body = got.json()
            assert body["mtime_ns_str"] == str(body["mtime_ns"])

            # Valid exact decimal string succeeds (avoids JS 53-bit Number rounding)
            saved = await client.put(
                f"{ROUTE_ADMIN_API_PREFIX}/files/content",
                json={
                    "path": "server.properties",
                    "content": "motd=after\n",
                    "expected_mtime_ns": body["mtime_ns_str"],
                },
                headers=_origin_headers(csrf=csrf),
            )
            assert saved.status_code == 200
            saved_body = saved.json()
            assert saved_body["mtime_ns_str"] == str(saved_body["mtime_ns"])

            # Stale decimal string triggers optimistic-lock 409 Conflict
            stale = await client.put(
                f"{ROUTE_ADMIN_API_PREFIX}/files/content",
                json={
                    "path": "server.properties",
                    "content": "motd=stale\n",
                    "expected_mtime_ns": "1",
                },
                headers=_origin_headers(csrf=csrf),
            )
            assert stale.status_code == 409

            # Non-digit, empty, >20-char, non-ASCII digit, and boolean values rejected with 422
            for bad_val in ("-1", "", "9" * 21, "١٢٣", "12²", True):
                bad = await client.put(
                    f"{ROUTE_ADMIN_API_PREFIX}/files/content",
                    json={
                        "path": "server.properties",
                        "content": "motd=bad\n",
                        "expected_mtime_ns": bad_val,
                    },
                    headers=_origin_headers(csrf=csrf),
                )
                assert bad.status_code == 422, (
                    f"Expected 422 for {bad_val!r}, got {bad.status_code}"
                )

    def test_bug_v3_13_14_qa05_strict_gate_handoff_live_players_and_target_console(
        self, tmp_path: Path
    ) -> None:
        """Integration: strict Gate v0.84.17 + /players/live + /handoff + target console."""
        import concurrent.futures

        from peerhost.server.proxy import GateConnectRpcAdapter

        gate_servers: dict[str, str] = {"limbo": "127.0.0.1:25570"}
        player_locations: dict[str, str] = {"uuid-alice": "limbo", "uuid-bob": "limbo"}
        player_names: dict[str, str] = {"uuid-alice": "Alice", "uuid-bob": "Bob"}
        register_calls: list[tuple[str, str]] = []

        def strict_v084_gate(request: httpx.Request) -> httpx.Response:
            method = request.url.path.rsplit("/", 1)[-1]
            body = json.loads(request.content.decode("utf-8"))
            if method == "RegisterServer":
                name, addr = body["name"], body["address"]
                register_calls.append((name, addr))
                if name in gate_servers:
                    return httpx.Response(
                        409,
                        json={
                            "code": "already_exists",
                            "message": f'server "{name}" already exists',
                        },
                    )
                gate_servers[name] = addr
                return httpx.Response(200, json={})
            if method == "UnregisterServer":
                name = body["name"]
                if name not in gate_servers:
                    return httpx.Response(
                        404, json={"code": "not_found", "message": "server not found by name"}
                    )
                del gate_servers[name]
                return httpx.Response(200, json={})
            if method == "ListServers":
                counts: dict[str, int] = {}
                for srv in player_locations.values():
                    counts[srv] = counts.get(srv, 0) + 1
                return httpx.Response(
                    200,
                    json={
                        "servers": [
                            {"name": n, "address": a, "players": counts.get(n, 0)}
                            for n, a in gate_servers.items()
                        ]
                    },
                )
            if method == "ListPlayers":
                # Mimic real Gate v0.84.17: omit server and ping fields!
                filter_srvs = body.get("servers") or []
                out = []
                for pid, srv in player_locations.items():
                    if not filter_srvs or srv in filter_srvs:
                        out.append({"id": pid, "username": player_names[pid]})
                return httpx.Response(200, json={"players": out})
            if method == "ConnectPlayer":
                pid, srv = body["player"], body["server"]
                if pid not in player_locations or srv not in gate_servers:
                    return httpx.Response(404, json={"code": "not_found"})
                player_locations[pid] = srv
                return httpx.Response(200, json={})
            return httpx.Response(200, json={})

        settings = _make_settings(
            tmp_path,
            proxy_enabled=True,
            gate_api_url="http://127.0.0.1:8080",
            ws_heartbeat_interval=5.0,
            ws_lease_timeout=20.0,
        )
        app = create_app(settings)
        gate_adapter = GateConnectRpcAdapter(
            "http://127.0.0.1:8080",
            transport=httpx.MockTransport(strict_v084_gate),
        )
        app.state.proxy = gate_adapter
        app.state.ws_hub._proxy = gate_adapter
        api_hdr = {API_KEY_HEADER: TEST_API_KEY}

        with TestClient(app) as tc:
            claim_a = tc.post(ROUTE_WORLD_SESSION, json={"host_id": "host-a"}, headers=api_hdr)
            assert claim_a.status_code == 201
            tok_a = claim_a.json()["token"]
            slot_a = claim_a.json()["slot_name"]
            assert slot_a == "host-host-a-e1"
            player_locations["uuid-alice"] = slot_a

            login = tc.post(
                f"{ROUTE_ADMIN_API_PREFIX}/auth/login",
                json={"admin_key": TEST_ADMIN_KEY},
                headers=_origin_headers(str(tc.base_url)),
            )
            assert login.status_code == 200
            csrf = login.json()["csrf_token"]

            # BUG-V3-14: /admin/api/players/live populates accurate server & in_limbo!
            live = tc.get(f"{ROUTE_ADMIN_API_PREFIX}/players/live")
            assert live.status_code == 200
            by_name = {p["name"]: p for p in live.json()["players"]}
            assert by_name["Alice"]["server"] == slot_a
            assert by_name["Alice"]["in_limbo"] is False
            assert by_name["Bob"]["server"] == "limbo"
            assert by_name["Bob"]["in_limbo"] is True

            with (
                tc.websocket_connect(ROUTE_WORLD_WS_CONTROL) as ws_a,
                tc.websocket_connect(ROUTE_WORLD_WS_CONTROL) as ws_b,
            ):
                ws_a.send_json(
                    {
                        "type": "auth",
                        "host_id": "host-a",
                        "api_key": TEST_API_KEY,
                        "session_token": tok_a,
                        "opt_in_host": True,
                        "java_ready": True,
                    }
                )
                assert ws_a.receive_json()["role"] == "host"

                ws_b.send_json(
                    {
                        "type": "auth",
                        "host_id": "host-b",
                        "api_key": TEST_API_KEY,
                        "opt_in_host": True,
                        "java_ready": True,
                    }
                )
                assert ws_b.receive_json()["role"] == "participant"

                with concurrent.futures.ThreadPoolExecutor(max_workers=2) as pool:
                    fut_ho = pool.submit(
                        lambda: tc.post(
                            f"{ROUTE_ADMIN_API_PREFIX}/failover/handoff",
                            json={"target_host_id": "host-b", "reason": "bug13-live"},
                            headers=_origin_headers(str(tc.base_url), csrf),
                        )
                    )
                    assert ws_a.receive_json()["type"] == "handoff_drain"
                    ws_a.send_json({"type": "handoff_ack", "phase": "DRAINING", "ok": True})
                    assert ws_a.receive_json()["type"] == "handoff_flush"
                    ws_a.send_json({"type": "handoff_ack", "phase": "FLUSHING", "ok": True})

                    promote = ws_b.receive_json()
                    assert promote["type"] == "promote"
                    # Real POST /world/session claims epoch 2 and registers host-host-b-e2 on Gate!
                    claim_b = tc.post(
                        ROUTE_WORLD_SESSION, json={"host_id": "host-b"}, headers=api_hdr
                    )
                    assert claim_b.status_code == 201
                    tok_b = claim_b.json()["token"]
                    ws_b.send_json({"type": "reauth", "session_token": tok_b})
                    assert ws_b.receive_json() == {"type": "reauth_ok", "epoch": 2}
                    ws_b.send_json({"type": "handoff_ack", "phase": "PROMOTING", "ok": True})

                    ho_resp = fut_ho.result(timeout=5)
                    assert ho_resp.status_code == 200, ho_resp.text
                    assert ho_resp.json()["state"] == "COMPLETE", ho_resp.json()
                    expected_b_addr = f"127.0.0.1:{promote['slot_port']}"
                    assert register_calls.count(("host-host-b-e2", expected_b_addr)) == 1
                    assert len([n for n, _ in register_calls if n == "host-host-b-e2"]) == 1
                    assert player_locations == {
                        "uuid-alice": "host-host-b-e2",
                        "uuid-bob": "host-host-b-e2",
                    }
                    assert ws_b.receive_json()["type"] == "handoff_complete"

                    # QA-05: Immediate /admin/api/console/command succeeds on promoted Host B!
                    fut_cmd = pool.submit(
                        lambda: tc.post(
                            f"{ROUTE_ADMIN_API_PREFIX}/console/command",
                            json={"command": "list"},
                            headers=_origin_headers(str(tc.base_url), csrf),
                        )
                    )
                    exec_frame = ws_b.receive_json()
                    assert exec_frame["type"] == "console_exec"
                    assert exec_frame["epoch"] == 2
                    ws_b.send_json(
                        {
                            "type": "console_result",
                            "req_id": exec_frame["req_id"],
                            "ok": True,
                            "output": "2 players online",
                        }
                    )
                    cmd_resp = fut_cmd.result(timeout=5)
                    assert cmd_resp.status_code == 200, cmd_resp.text
                    assert cmd_resp.json()["host_id"] == "host-b"
                    assert cmd_resp.json()["output"] == "2 players online"

    async def test_bug_v3_04_admin_split_state_locked_rollback_and_auto_snapshot_commit(
        self, tmp_path: Path
    ) -> None:
        """BUG-V3-04: Block locked rollback/writes (409 SESSION_LOCKED) & auto-commit mutations."""
        settings = _make_settings(tmp_path)
        app = create_app(settings)
        api_hdr = {API_KEY_HEADER: TEST_API_KEY}

        async with _open_client(app) as client:
            csrf = (await _admin_login(client))["csrf_token"]
            hdr = _origin_headers(csrf=csrf)

            # 1. Host claims lock & commits V3 snapshot rev 1 with world/data/snap_only.txt.
            claim = await client.post(
                ROUTE_WORLD_SESSION, json={"host_id": "host-live"}, headers=api_hdr
            )
            assert claim.status_code == 201
            tok = claim.json()["token"]
            host_hdr = {
                "Authorization": f"Bearer {tok}",
                EPOCH_HEADER: str(claim.json()["host_epoch"]),
            }

            snap_bytes = b"from-v3-snapshot-rev-1\n"
            snap_b3 = blake3_bytes(snap_bytes)
            wire = encode_blob_batch([(snap_b3, snap_bytes, False)])
            assert (
                await client.post(
                    ROUTE_WORLD_BLOBS_BATCH,
                    content=wire,
                    headers={**host_hdr, "Content-Type": "application/octet-stream"},
                )
            ).status_code == 201
            commit1 = await client.post(
                ROUTE_WORLD_SNAPSHOTS,
                json={
                    "expected_epoch": 1,
                    "base_rev": 0,
                    "files": [
                        SnapshotFileSpec(
                            path="world/data/snap_only.txt",
                            mode="whole",
                            size_bytes=len(snap_bytes),
                            mtime_ns=1_700_000_000_000_000_000,
                            blake3_hex=snap_b3,
                            blob_hash=snap_b3,
                            chunks=[],
                        ).model_dump()
                    ],
                    "deleted": [],
                },
                headers=host_hdr,
            )
            assert commit1.status_code == 201
            assert commit1.json()["rev"] == 1

            # 2. Admin Files immediately reads V3 snapshot file (HTTP 200, not 404).
            ls_resp = await client.get(
                f"{ROUTE_ADMIN_API_PREFIX}/files", params={"path": "world/data"}
            )
            assert ls_resp.status_code == 200
            assert any(e["name"] == "snap_only.txt" for e in ls_resp.json()["entries"])

            read_resp = await client.get(
                f"{ROUTE_ADMIN_API_PREFIX}/files/content",
                params={"path": "world/data/snap_only.txt"},
            )
            assert read_resp.status_code == 200
            assert read_resp.json()["content"] == "from-v3-snapshot-rev-1\n"

            # 3. While active Host holds lock, Admin rollback is blocked with 409 SESSION_LOCKED
            #    so head_rev stays at 1 and Host's next commit (base_rev=1) succeeds!
            locked_rb = await client.post(
                f"{ROUTE_ADMIN_API_PREFIX}/snapshots/1/rollback",
                json={"confirm_rev": 1},
                headers=hdr,
            )
            assert locked_rb.status_code == 409, locked_rb.text
            assert locked_rb.json()["code"] == "SESSION_LOCKED"
            assert await app.state.snapshot_store.head_rev() == 1

            # Locked Admin text edit (without force) is also cleanly fenced with 409 SESSION_LOCKED.
            locked_write = await client.put(
                f"{ROUTE_ADMIN_API_PREFIX}/files/content",
                json={"path": "server.properties", "content": "motd=LockedEdit\n"},
                headers=hdr,
            )
            assert locked_write.status_code == 409, locked_write.text
            assert locked_write.json()["code"] == "SESSION_LOCKED"

            # Host's next snapshot commit at base_rev=1 succeeds (no silent BASE_REV_MISMATCH)!
            snap2_bytes = b"from-v3-snapshot-rev-2\n"
            snap2_b3 = blake3_bytes(snap2_bytes)
            assert (
                await client.post(
                    ROUTE_WORLD_BLOBS_BATCH,
                    content=encode_blob_batch([(snap2_b3, snap2_bytes, False)]),
                    headers={**host_hdr, "Content-Type": "application/octet-stream"},
                )
            ).status_code == 201
            commit2 = await client.post(
                ROUTE_WORLD_SNAPSHOTS,
                json={
                    "expected_epoch": 1,
                    "base_rev": 1,
                    "files": [
                        SnapshotFileSpec(
                            path="world/data/snap_only.txt",
                            mode="whole",
                            size_bytes=len(snap2_bytes),
                            mtime_ns=1_700_000_000_000_000_001,
                            blake3_hex=snap2_b3,
                            blob_hash=snap2_b3,
                            chunks=[],
                        ).model_dump()
                    ],
                    "deleted": [],
                },
                headers=host_hdr,
            )
            assert commit2.status_code == 201
            assert commit2.json()["rev"] == 2

            # 4. Release Host lock -> Admin mutations now auto-commit snapshots & emit SSE!
            assert (
                await client.delete(ROUTE_WORLD_SESSION, headers=host_hdr)
            ).status_code == 204

            app.state.recent_events.clear()
            save_props = await client.put(
                f"{ROUTE_ADMIN_API_PREFIX}/files/content",
                json={"path": "server.properties", "content": "motd=UnifiedV3\n"},
                headers=hdr,
            )
            assert save_props.status_code == 200, save_props.text
            rev_after_props = save_props.json()["rev"]
            assert isinstance(rev_after_props, int) and rev_after_props == 3
            events_props = [ev["event"] for ev in app.state.recent_events]
            assert "snapshot_committed" in events_props
            assert "resync_required" in events_props

            # Latest snapshot includes BOTH server.properties & preserved world/data/snap_only.txt!
            snap3, _ = await app.state.snapshot_store.get_snapshot(rev_after_props)
            snap3_paths = {f.path for f in snap3.files}
            assert "world/data/snap_only.txt" in snap3_paths
            assert "server.properties" in snap3_paths

            # Chunked upload auto-commits rev 4.
            up_data = b"uploaded-admin-asset"
            init_r = await client.post(
                f"{ROUTE_ADMIN_API_PREFIX}/files/upload/init",
                json={
                    "path": "world/admin_note.bin",
                    "total_bytes": len(up_data),
                    "chunk_size": 64,
                },
                headers=hdr,
            )
            assert init_r.status_code == 201
            uid = init_r.json()["upload_id"]
            assert (
                await client.post(
                    f"{ROUTE_ADMIN_API_PREFIX}/files/upload/chunk",
                    content=up_data,
                    headers={
                        **hdr,
                        "Content-Type": "application/octet-stream",
                        "X-Upload-Id": uid,
                        "X-Chunk-Index": "0",
                    },
                )
            ).status_code == 200
            comp_r = await client.post(
                f"{ROUTE_ADMIN_API_PREFIX}/files/upload/complete",
                json={"upload_id": uid, "blake3_hex": blake3_bytes(up_data)},
                headers=hdr,
            )
            assert comp_r.status_code == 200
            assert comp_r.json()["rev"] == 4

            # Addon upload + toggle + delete each auto-commit snapshots.
            jar_bytes = _build_plugin_jar(name="UnifiedPlugin", version="1.0.0")
            addon_up = await client.post(
                f"{ROUTE_ADMIN_API_PREFIX}/addons/plugins/upload",
                content=jar_bytes,
                headers={
                    **hdr,
                    "Content-Type": "application/octet-stream",
                    "X-Filename": "UnifiedPlugin-1.0.0.jar",
                },
            )
            assert addon_up.status_code == 201
            assert addon_up.json()["rev"] == 5

            # Player list mutation auto-commits snapshot rev 6.
            wl_resp = await client.post(
                f"{ROUTE_ADMIN_API_PREFIX}/players/whitelist",
                json={"name": "Notch"},
                headers=hdr,
            )
            assert wl_resp.status_code == 200
            assert await app.state.snapshot_store.head_rev() == 6

            # 5. Unlocked rollback to rev 1 succeeds, commits rev 7, and materializes world_data!
            rb_ok = await client.post(
                f"{ROUTE_ADMIN_API_PREFIX}/snapshots/1/rollback",
                json={"confirm_rev": 1},
                headers=hdr,
            )
            assert rb_ok.status_code == 200, rb_ok.text
            assert rb_ok.json()["new_rev"] == 7
            assert (
                settings.resolved_world_dir / "world" / "data" / "snap_only.txt"
            ).read_bytes() == snap_bytes

    async def test_round2_audit_fixes_dr01_dr02_dr03_dr04_admin_lock_fencing_and_64k_chunks(
        self, tmp_path: Path
    ) -> None:
        """FIX-R1-01..04: fixed_64k chunks, upload/complete TOCTOU, dir tombstones, mkdir lock."""
        from unittest.mock import patch

        from peerhost.server.snapshot_store import SnapshotValidationError

        settings = _make_settings(tmp_path)
        app = create_app(settings)
        api_hdr = {API_KEY_HEADER: TEST_API_KEY}

        async with _open_client(app) as client:
            csrf = (await _admin_login(client))["csrf_token"]
            hdr = _origin_headers(csrf=csrf)

            # Seed V3 commit history (rev 1) with a nested folder containing uploadable files.
            claim = await client.post(
                ROUTE_WORLD_SESSION, json={"host_id": "host-r2"}, headers=api_hdr
            )
            assert claim.status_code == 201
            tok = claim.json()["token"]
            host_hdr = {
                "Authorization": f"Bearer {tok}",
                EPOCH_HEADER: str(claim.json()["host_epoch"]),
            }
            a_bytes = b"nested-a"
            b_bytes = b"nested-b"
            a_b3 = blake3_bytes(a_bytes)
            b_b3 = blake3_bytes(b_bytes)
            assert (
                await client.post(
                    ROUTE_WORLD_BLOBS_BATCH,
                    content=encode_blob_batch([(a_b3, a_bytes, False), (b_b3, b_bytes, False)]),
                    headers={**host_hdr, "Content-Type": "application/octet-stream"},
                )
            ).status_code == 201
            assert (
                await client.post(
                    ROUTE_WORLD_SNAPSHOTS,
                    json={
                        "expected_epoch": 1,
                        "base_rev": 0,
                        "files": [
                            SnapshotFileSpec(
                                path="world/dir_del/a.txt",
                                mode="whole",
                                size_bytes=len(a_bytes),
                                mtime_ns=1_700_000_000_000_000_000,
                                blake3_hex=a_b3,
                                blob_hash=a_b3,
                                chunks=[],
                            ).model_dump(),
                            SnapshotFileSpec(
                                path="world/dir_ren/b.txt",
                                mode="whole",
                                size_bytes=len(b_bytes),
                                mtime_ns=1_700_000_000_000_000_000,
                                blake3_hex=b_b3,
                                blob_hash=b_b3,
                                chunks=[],
                            ).model_dump(),
                        ],
                        "deleted": [],
                    },
                    headers=host_hdr,
                )
            ).status_code == 201

            # FIX-R1-04 (DR-04): POST /admin/api/files/mkdir blocked with 409 SESSION_LOCKED.
            locked_mkdir = await client.post(
                f"{ROUTE_ADMIN_API_PREFIX}/files/mkdir",
                json={"path": "locked_dir"},
                headers=hdr,
            )
            assert locked_mkdir.status_code == 409, locked_mkdir.text
            assert locked_mkdir.json()["code"] == "SESSION_LOCKED"
            assert not (settings.resolved_world_dir / "locked_dir").exists()

            # Release lock so upload/init + upload/chunk succeed.
            assert (
                await client.delete(ROUTE_WORLD_SESSION, headers=host_hdr)
            ).status_code == 204

            # FIX-R1-02 (DR-02 / SEC-R1-01): TOCTOU upload/init (unlocked) -> Host claims lock
            # -> upload/complete MUST fail with 409 SESSION_LOCKED without mutating world_data!
            toctou_data = b"toctou-payload"
            init_r = await client.post(
                f"{ROUTE_ADMIN_API_PREFIX}/files/upload/init",
                json={
                    "path": "world/toctou.txt",
                    "total_bytes": len(toctou_data),
                    "chunk_size": 64,
                },
                headers=hdr,
            )
            assert init_r.status_code == 201
            uid = init_r.json()["upload_id"]
            assert (
                await client.post(
                    f"{ROUTE_ADMIN_API_PREFIX}/files/upload/chunk",
                    content=toctou_data,
                    headers={
                        **hdr,
                        "Content-Type": "application/octet-stream",
                        "X-Upload-Id": uid,
                        "X-Chunk-Index": "0",
                    },
                )
            ).status_code == 200

            # Host claims lock between upload/chunk and upload/complete!
            claim2 = await client.post(
                ROUTE_WORLD_SESSION, json={"host_id": "host-r2"}, headers=api_hdr
            )
            assert claim2.status_code == 201
            host_hdr2 = {
                "Authorization": f"Bearer {claim2.json()['token']}",
                EPOCH_HEADER: str(claim2.json()["host_epoch"]),
            }
            comp_locked = await client.post(
                f"{ROUTE_ADMIN_API_PREFIX}/files/upload/complete",
                json={"upload_id": uid, "blake3_hex": blake3_bytes(toctou_data)},
                headers=hdr,
            )
            assert comp_locked.status_code == 409, comp_locked.text
            assert comp_locked.json()["code"] == "SESSION_LOCKED"
            assert not (settings.resolved_world_dir / "world" / "toctou.txt").exists()

            # Release lock; completing the upload now succeeds and auto-commits a snapshot!
            assert (
                await client.delete(ROUTE_WORLD_SESSION, headers=host_hdr2)
            ).status_code == 204
            comp_ok = await client.post(
                f"{ROUTE_ADMIN_API_PREFIX}/files/upload/complete",
                json={"upload_id": uid, "blake3_hex": blake3_bytes(toctou_data)},
                headers=hdr,
            )
            assert comp_ok.status_code == 200, comp_ok.text
            assert isinstance(comp_ok.json()["rev"], int)

            # FIX-R1-03 (DR-03): Recursive dir delete & dir rename tombstone nested v3 children!
            (settings.resolved_world_dir / "world" / "dir_del").mkdir(parents=True, exist_ok=True)
            (settings.resolved_world_dir / "world" / "dir_del" / "a.txt").write_bytes(a_bytes)
            (settings.resolved_world_dir / "world" / "dir_ren").mkdir(parents=True, exist_ok=True)
            (settings.resolved_world_dir / "world" / "dir_ren" / "b.txt").write_bytes(b_bytes)

            del_dir = await client.delete(
                f"{ROUTE_ADMIN_API_PREFIX}/files",
                params={"path": "world/dir_del", "recursive": "true"},
                headers=hdr,
            )
            assert del_dir.status_code == 200, del_dir.text
            snap_after_del, _ = await app.state.snapshot_store.get_snapshot(None)
            assert "world/dir_del/a.txt" not in {f.path for f in snap_after_del.files}

            ren_dir = await client.post(
                f"{ROUTE_ADMIN_API_PREFIX}/files/rename",
                json={"source": "world/dir_ren", "destination": "world/dir_renamed"},
                headers=hdr,
            )
            assert ren_dir.status_code == 200, ren_dir.text
            snap_after_ren, _ = await app.state.snapshot_store.get_snapshot(None)
            ren_paths = {f.path for f in snap_after_ren.files}
            assert "world/dir_ren/b.txt" not in ren_paths
            assert "world/dir_renamed/b.txt" in ren_paths

            # FIX-R1-01 (DR-01 / SEC-R1-02): Large non-.mca uses fixed_64k (16x fewer chunks),
            # SnapshotStore max_file_assembly_bytes >= settings.max_upload_bytes, and
            # SnapshotValidationError returns clean 400 (never unhandled HTTP 500).
            assert app.state.snapshot_store._max_file_assembly_bytes >= settings.max_upload_bytes
            big_payload = b"Z" * (140 * 1024 + 17)
            init_big = await client.post(
                f"{ROUTE_ADMIN_API_PREFIX}/files/upload/init",
                json={
                    "path": "world/large_asset.bin",
                    "total_bytes": len(big_payload),
                    "chunk_size": 256 * 1024,
                },
                headers=hdr,
            )
            assert init_big.status_code == 201
            uid_big = init_big.json()["upload_id"]
            assert (
                await client.post(
                    f"{ROUTE_ADMIN_API_PREFIX}/files/upload/chunk",
                    content=big_payload,
                    headers={
                        **hdr,
                        "Content-Type": "application/octet-stream",
                        "X-Upload-Id": uid_big,
                        "X-Chunk-Index": "0",
                    },
                )
            ).status_code == 200
            comp_big = await client.post(
                f"{ROUTE_ADMIN_API_PREFIX}/files/upload/complete",
                json={"upload_id": uid_big, "blake3_hex": blake3_bytes(big_payload)},
                headers=hdr,
            )
            assert comp_big.status_code == 200, comp_big.text
            snap_big, _ = await app.state.snapshot_store.get_snapshot(comp_big.json()["rev"])
            big_spec = next(f for f in snap_big.files if f.path == "world/large_asset.bin")
            assert big_spec.mode == "fixed_64k"
            assert len(big_spec.chunks) == 3  # 64K + 64K + 12K+17 (instead of 36 fixed_4k chunks)

            # Simulated SnapshotValidationError inside commit returns structured 400, never 500!
            with patch.object(
                app.state.snapshot_store,
                "commit_snapshot",
                side_effect=SnapshotValidationError("simulated chunk cap exceeded"),
            ):
                bad_snap = await client.put(
                    f"{ROUTE_ADMIN_API_PREFIX}/files/content",
                    json={"path": "server.properties", "content": "motd=ValidationErr\n"},
                    headers=hdr,
                )
            assert bad_snap.status_code == 400, bad_snap.text
            assert bad_snap.json()["code"] == "VALIDATION_ERROR"

