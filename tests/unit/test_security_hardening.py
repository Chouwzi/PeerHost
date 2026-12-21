"""TDD security hardening tests covering Waves 1-3 (F-01..F-21, NV-01..NV-04)."""

from __future__ import annotations

import json
import os
import uuid
from collections.abc import AsyncIterator, Sequence
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from peerhost.client.app import ClientApp
from peerhost.client.config import ClientSettings
from peerhost.client.sync import SyncEngine
from peerhost.server.app import create_app
from peerhost.server.config import ServerSettings
from peerhost.server.proxy import NullProxyAdapter, ProxyPlayer
from peerhost.shared.files import blake3_bytes, sha256_bytes
from peerhost.shared.phb1 import encode_blob_batch
from peerhost.shared.protocol import (
    ROUTE_ADMIN_API_PREFIX,
    BlobsMissingResponse,
    ManifestFileEntry,
    SnapshotDetailResponse,
    SnapshotFileSpec,
    SnapshotSummary,
    WorldManifestResponse,
    WorldSyncConfigResponse,
)


def _server_settings(tmp_path: Path, **overrides: Any) -> ServerSettings:
    defaults: dict[str, Any] = {
        "storage_dir": tmp_path / "storage",
        "secret_key": "s" * 40,
        "api_key": "k" * 32,
        "admin_key": "a" * 32,
        "require_api_key": True,
    }
    defaults.update(overrides)
    return ServerSettings(**defaults)


def _admin_login(client: TestClient) -> dict[str, str]:
    resp = client.post(
        f"{ROUTE_ADMIN_API_PREFIX}/auth/login",
        json={"admin_key": "a" * 32},
        headers={"Origin": "https://testserver"},
    )
    assert resp.status_code == 200, resp.text
    csrf = resp.json()["csrf_token"]
    return {"X-CSRF-Token": csrf, "Origin": "https://testserver"}


def _commit_v3_file(
    client: TestClient,
    *,
    rel_path: str,
    data: bytes,
    host_id: str = "host1",
    base_rev: int = 0,
    api_key: str = "k" * 32,
) -> tuple[int, int]:
    claim = client.post(
        "/world/session",
        json={"host_id": host_id},
        headers={"X-API-Key": api_key},
    )
    assert claim.status_code == 201, claim.text
    tok = claim.json()["token"]
    epoch = claim.json()["host_epoch"]
    digest = blake3_bytes(data)
    wire = encode_blob_batch([(digest, data, False)])
    put = client.post(
        "/world/blobs/batch",
        content=wire,
        headers={
            "Authorization": f"Bearer {tok}",
            "X-PeerHost-Epoch": str(epoch),
            "Content-Type": "application/octet-stream",
        },
    )
    assert put.status_code in (200, 201), put.text
    commit = client.post(
        "/world/snapshots",
        json={
            "base_rev": base_rev,
            "expected_epoch": epoch,
            "files": [
                {
                    "path": rel_path,
                    "mode": "whole",
                    "size_bytes": len(data),
                    "blake3_hex": digest,
                    "sha256_hex": sha256_bytes(data),
                    "blob_hash": digest,
                    "mtime_ns": 1_000_000,
                    "chunks": [],
                }
            ],
            "deleted": [],
        },
        headers={
            "Authorization": f"Bearer {tok}",
            "X-PeerHost-Epoch": str(epoch),
        },
    )
    assert commit.status_code == 201, commit.text
    rev = int(commit.json()["rev"])
    rel = client.delete(
        "/world/session",
        headers={"Authorization": f"Bearer {tok}", "X-PeerHost-Epoch": str(epoch)},
    )
    assert rel.status_code == 204, rel.text
    return rev, epoch


class _DualStoreFakeCoordinator:
    """Minimal DeltaCoordinatorPort with both v3 snapshots and v2 protected manifest files."""

    def __init__(self, snapshot_files: dict[str, bytes], manifest_files: dict[str, bytes]) -> None:
        self.snapshot_files = dict(snapshot_files)
        self.manifest_files = dict(manifest_files)
        self.manifest_etag = '"etag-v1"'
        self.manifest_calls = 0
        self.download_calls: list[str] = []
        from peerhost.shared.policy import DEFAULT_SYNC_POLICY

        self.world_config = WorldSyncConfigResponse(
            restricted=list(DEFAULT_SYNC_POLICY.restricted),
            ignored=list(DEFAULT_SYNC_POLICY.ignored),
            readonly=list(DEFAULT_SYNC_POLICY.readonly),
            delta_sync_enabled=True,
            mirror_sync=True,
        )
        self._blobs: dict[str, bytes] = {}
        specs: list[SnapshotFileSpec] = []
        for path, raw in sorted(snapshot_files.items()):
            b3 = blake3_bytes(raw)
            self._blobs[b3] = raw
            specs.append(
                SnapshotFileSpec(
                    path=path,
                    mode="whole",
                    size_bytes=len(raw),
                    blake3_hex=b3,
                    sha256_hex=sha256_bytes(raw),
                    blob_hash=b3,
                    mtime_ns=1_000_000,
                    chunks=[],
                )
            )
        self._detail = SnapshotDetailResponse(
            summary=SnapshotSummary(
                rev=1,
                parent_rev=0,
                host_epoch=1,
                host_id="honest-host",
                actor="honest-host",
                kind="commit",
                note="",
                tree_digest="a" * 64,
                file_count=len(specs),
                total_raw_bytes=sum(s.size_bytes for s in specs),
                raw_bytes_equivalent=0,
                uploaded_bytes=0,
                changed_files=len(specs),
                deleted_files=0,
                created_at="2026-12-10T00:00:00Z",
                etag='"rev-1"',
            ),
            files=specs,
        )

    async def get_world_config(self) -> WorldSyncConfigResponse:
        return self.world_config

    async def get_world_manifest(self) -> WorldManifestResponse:
        self.manifest_calls += 1
        entries = [
            ManifestFileEntry(
                path=p,
                hash=sha256_bytes(raw),
                size=len(raw),
                mtime_ns=1_000_000,
            )
            for p, raw in sorted(self.manifest_files.items())
        ]
        return WorldManifestResponse(
            files=entries,
            total_files=len(entries),
            total_size=sum(e.size for e in entries),
        )

    async def get_world_manifest_cached(
        self, *, if_none_match: str | None = None
    ) -> tuple[WorldManifestResponse | None, str | None]:
        self.manifest_calls += 1
        if if_none_match is not None and if_none_match == self.manifest_etag:
            return None, self.manifest_etag
        entries = [
            ManifestFileEntry(
                path=p,
                hash=sha256_bytes(raw),
                size=len(raw),
                mtime_ns=1_000_000,
            )
            for p, raw in sorted(self.manifest_files.items())
        ]
        return (
            WorldManifestResponse(
                files=entries,
                total_files=len(entries),
                total_size=sum(e.size for e in entries),
            ),
            self.manifest_etag,
        )

    async def download_world_file(
        self,
        relative_path: str,
        dest: Any,
        *,
        token: str | None = None,
        max_bytes: int | None = None,
    ) -> int:
        import inspect

        self.download_calls.append(relative_path)
        raw = self.manifest_files[relative_path]
        if callable(dest):
            res = dest(raw)
            if inspect.isawaitable(res):
                await res
        else:
            dest.write(raw)
        return len(raw)

    async def get_latest_snapshot(
        self,
        *,
        if_none_match: str | None = None,
        token: str | None = None,
        node_id: str | None = None,
    ) -> tuple[SnapshotDetailResponse | None, str | None]:
        if if_none_match == '"rev-1"':
            return None, '"rev-1"'
        return self._detail, '"rev-1"'

    async def get_snapshot(
        self,
        rev: int | None = None,
        *,
        if_none_match: str | None = None,
        token: str | None = None,
    ) -> tuple[SnapshotDetailResponse | None, str | None]:
        if if_none_match == '"rev-1"':
            return None, '"rev-1"'
        return self._detail, '"rev-1"'

    async def list_snapshots(self, *, limit: int = 50, offset: int = 0) -> Any:
        raise NotImplementedError

    async def fetch_blob_batch(
        self, hashes: Sequence[str], *, zstd_hashes: Sequence[str] = (), token: str | None = None
    ) -> dict[str, bytes]:
        return {h: self._blobs[h] for h in hashes}

    async def download_cold_archive(
        self,
        dest: Any,
        *,
        rev: int | None = None,
        token: str | None = None,
        max_bytes: int | None = None,
    ) -> int:
        from peerhost.client.api_client import CoordinatorError

        raise CoordinatorError("Force delta sync in test", status_code=404)

    async def open(self) -> None:
        return None

    async def find_missing_blobs(
        self, hashes: Sequence[str], token: str
    ) -> BlobsMissingResponse:
        return BlobsMissingResponse(missing=[])

    async def upload_blob_batch(self, *args: Any, **kwargs: Any) -> Any:
        raise NotImplementedError

    async def commit_snapshot(self, *args: Any, **kwargs: Any) -> Any:
        raise NotImplementedError

    async def upload_world_file(self, *args: Any, **kwargs: Any) -> Any:
        raise NotImplementedError

    async def delete_world_file(self, *args: Any, **kwargs: Any) -> Any:
        raise NotImplementedError

    async def get_session_status(self) -> Any:
        raise NotImplementedError

    async def claim_session(self, *args: Any, **kwargs: Any) -> Any:
        raise NotImplementedError

    async def heartbeat(self, *args: Any, **kwargs: Any) -> Any:
        raise NotImplementedError

    async def release_session(self, *args: Any, **kwargs: Any) -> Any:
        raise NotImplementedError

    async def initiate_handoff(self, *args: Any, **kwargs: Any) -> Any:
        raise NotImplementedError

    async def list_peers(self) -> list[Any]:
        return []

    async def close(self) -> None:
        return None

    async def aclose(self) -> None:
        return None

    async def __aenter__(self) -> _DualStoreFakeCoordinator:
        return self

    async def __aexit__(self, *args: Any) -> None:
        return None

    async def stream_events(self, *args: Any, **kwargs: Any) -> AsyncIterator[Any]:
        if False:
            yield None


class _FakeOnlineProxy(NullProxyAdapter):
    def __init__(self, players: list[ProxyPlayer]) -> None:
        super().__init__()
        self._players = players

    async def list_players(self) -> list[ProxyPlayer]:
        return list(self._players)


class TestTask1SplitBrainAndOnlineUuidBans:
    """Task 1 (Wave 1): F-02 v3 Dual-Store Split-Brain & F-15 Online UUIDv4 Bans."""

    async def test_f02_v3_client_syncs_protected_files_and_overwrites_local_tampering(
        self, tmp_path: Path
    ) -> None:
        watch_dir = tmp_path / "world"
        watch_dir.mkdir()
        server_ops = b'[{"uuid":"11111111-1111-4111-8111-111111111111","name":"Admin","level":4}]\n'
        server_bans = b'[{"uuid":"22222222-2222-4222-8222-222222222222","name":"BadGuy"}]\n'
        server_props = b"online-mode=false\nserver-ip=127.0.0.1\n"
        level_dat = b"snapshot-level-dat"

        # Locally tamper with ops.json BEFORE sync_world (simulating rogue client pre-host edit)
        (watch_dir / "ops.json").write_bytes(b'[{"name":"Attacker","level":4}]\n')

        coord = _DualStoreFakeCoordinator(
            snapshot_files={"world/level.dat": level_dat},
            manifest_files={
                "ops.json": server_ops,
                "banned-players.json": server_bans,
                "server.properties": server_props,
            },
        )
        settings = ClientSettings(
            server_url="https://coord.example",
            api_key="k" * 32,
            watch_dir=watch_dir,
            cache_dir=tmp_path / "cache",
            delta_sync_enabled=True,
        )
        engine = SyncEngine(coord, watch_dir)
        app = ClientApp(settings, coordinator=coord, sync_engine=engine)

        report = await app.sync_world()
        assert report.success is True
        assert (watch_dir / "world" / "level.dat").read_bytes() == level_dat
        assert (watch_dir / "ops.json").read_bytes() == server_ops
        assert (watch_dir / "banned-players.json").read_bytes() == server_bans
        assert (watch_dir / "server.properties").read_bytes() == server_props

        # Second sync with 304 manifest ETag MUST STILL overwrite fresh local tampering!
        (watch_dir / "ops.json").write_bytes(b'[{"name":"AttackerAgain","level":4}]\n')
        (watch_dir / "banned-players.json").unlink()
        report2 = await app.sync_world()
        assert report2.success is True
        assert (watch_dir / "ops.json").read_bytes() == server_ops
        assert (watch_dir / "banned-players.json").read_bytes() == server_bans

    def test_f02_admin_trigger_snapshot_preserves_v3_files_when_unlocked(
        self, tmp_path: Path
    ) -> None:
        settings = _server_settings(tmp_path)
        app = create_app(settings)
        with TestClient(app, base_url="https://testserver") as client:
            _commit_v3_file(client, rel_path="world/level.dat", data=b"v3-world-data")
            hdr = _admin_login(client)

            trig = client.post(
                f"{ROUTE_ADMIN_API_PREFIX}/snapshots/trigger",
                json={"note": "manual admin snap"},
                headers=hdr,
            )
            assert trig.status_code == 200, trig.text
            latest = client.get("/world/snapshots/latest", headers={"X-API-Key": "k" * 32})
            assert latest.status_code == 200
            paths = {f["path"] for f in latest.json()["files"]}
            assert "world/level.dat" in paths

    def test_f02_admin_files_view_sees_v3_snapshot_files_and_emits_resync_required(
        self, tmp_path: Path
    ) -> None:
        settings = _server_settings(tmp_path)
        app = create_app(settings)
        with TestClient(app, base_url="https://testserver") as client:
            payload = b'{"pack":{"pack_format":48,"description":"v3-file"}}'
            _commit_v3_file(client, rel_path="world/data/custom.json", data=payload)
            hdr = _admin_login(client)

            # Admin FilesView listing must reveal v3 snapshot directory & file!
            root_ls = client.get(f"{ROUTE_ADMIN_API_PREFIX}/files?path=")
            assert root_ls.status_code == 200
            root_names = {e["name"] for e in root_ls.json()["entries"]}
            assert "world" in root_names

            sub_ls = client.get(f"{ROUTE_ADMIN_API_PREFIX}/files?path=world/data")
            assert sub_ls.status_code == 200
            sub_names = {e["name"] for e in sub_ls.json()["entries"]}
            assert "custom.json" in sub_names

            # Admin inline text viewer and download must read v3 snapshot content!
            content_resp = client.get(
                f"{ROUTE_ADMIN_API_PREFIX}/files/content?path=world/data/custom.json"
            )
            assert content_resp.status_code == 200, content_resp.text
            assert content_resp.json()["content"] == payload.decode("utf-8")

            dl_resp = client.get(
                f"{ROUTE_ADMIN_API_PREFIX}/files/download?path=world/data/custom.json"
            )
            assert dl_resp.status_code == 200, dl_resp.text
            assert dl_resp.content == payload

            # Admin editing ops.json / banning a player must publish SSE resync_required!
            save = client.put(
                f"{ROUTE_ADMIN_API_PREFIX}/files/content",
                json={"path": "server.properties", "content": "online-mode=false\n"},
                headers=hdr,
            )
            assert save.status_code == 200, save.text
            events = [ev["event"] for ev in app.state.recent_events]
            assert "resync_required" in events

    def test_f15_online_proxy_mode_enforces_uuid_and_resolves_proxy_or_usercache(
        self, tmp_path: Path
    ) -> None:
        settings = _server_settings(
            tmp_path, proxy_enabled=True, gate_api_url="http://127.0.0.1:8080"
        )
        app = create_app(settings)
        online_uuid = str(uuid.uuid4())
        cached_uuid = str(uuid.uuid4())
        app.state.proxy = _FakeOnlineProxy(
            [ProxyPlayer(id=online_uuid, username="OnlineGriefer", server="host1")]
        )
        with TestClient(app, base_url="https://testserver") as client:
            # Write usercache.json in world_dir
            (settings.resolved_world_dir / "usercache.json").write_text(
                json.dumps([{"name": "CachedGriefer", "uuid": cached_uuid}]),
                encoding="utf-8",
            )
            hdr = _admin_login(client)

            # 1. Unknown player without UUID in online proxy mode -> HTTP 400 UUID_REQUIRED!
            bad = client.post(
                f"{ROUTE_ADMIN_API_PREFIX}/players/banned-players",
                json={"name": "UnknownGhost", "reason": "grief"},
                headers=hdr,
            )
            assert bad.status_code == 400, bad.text
            assert bad.json()["code"] == "UUID_REQUIRED"

            # 2. Online player resolved from proxy.list_players() -> uses real UUIDv4!
            ok_online = client.post(
                f"{ROUTE_ADMIN_API_PREFIX}/players/banned-players",
                json={"name": "OnlineGriefer", "reason": "grief"},
                headers=hdr,
            )
            assert ok_online.status_code == 200, ok_online.text
            by_name = {e["name"]: e["uuid"] for e in ok_online.json()["entries"]}
            assert by_name["OnlineGriefer"] == online_uuid

            # 3. SRV-05: Host-writable usercache.json is NOT trusted for UUID resolution;
            #    offline players require an explicit verified Mojang UUID (or allow_offline_uuid).
            rejected_cached = client.post(
                f"{ROUTE_ADMIN_API_PREFIX}/players/banned-players",
                json={"name": "CachedGriefer", "reason": "grief"},
                headers=hdr,
            )
            assert rejected_cached.status_code == 400, rejected_cached.text
            assert rejected_cached.json()["code"] == "UUID_REQUIRED"

            ok_explicit_uuid = client.post(
                f"{ROUTE_ADMIN_API_PREFIX}/players/banned-players",
                json={"name": "CachedGriefer", "uuid": cached_uuid, "reason": "grief"},
                headers=hdr,
            )
            assert ok_explicit_uuid.status_code == 200, ok_explicit_uuid.text
            by_name = {e["name"]: e["uuid"] for e in ok_explicit_uuid.json()["entries"]}
            assert by_name["CachedGriefer"] == cached_uuid

            # 4. Explicit allow_offline_uuid=True permits offline UUIDv3 fallback.
            ok_opt_in = client.post(
                f"{ROUTE_ADMIN_API_PREFIX}/players/banned-players",
                json={"name": "OfflinePlayer", "allow_offline_uuid": True},
                headers=hdr,
            )
            assert ok_opt_in.status_code == 200, ok_opt_in.text


class TestTask2DosOomAndHsts:
    """Task 2 (Wave 1): F-06 Pre-Auth Body DoS, F-08 blobs/fetch OOM, and F-18 HSTS."""

    def test_f06_preauth_malformed_json_rejected_before_body_parse_and_64kib_cap(
        self, tmp_path: Path
    ) -> None:
        settings = _server_settings(tmp_path)
        app = create_app(settings)
        with TestClient(app, base_url="https://testserver") as client:
            # All JSON endpoints must reject unauthenticated requests with 401 BEFORE parsing JSON!
            r1 = client.post(
                "/world/session",
                content=b"{malformed",
                headers={"Content-Type": "application/json"},
            )
            assert r1.status_code == 401, r1.text

            r2 = client.post(
                "/world/blobs/fetch",
                content=b"{malformed",
                headers={"Content-Type": "application/json"},
            )
            assert r2.status_code == 401, r2.text

            r3 = client.post(
                "/world/blobs/missing",
                content=b"{malformed",
                headers={"Content-Type": "application/json"},
            )
            assert r3.status_code == 401, r3.text

            r4 = client.post(
                f"{ROUTE_ADMIN_API_PREFIX}/files/mkdir",
                content=b"{malformed",
                headers={"Content-Type": "application/json", "Origin": "https://testserver"},
            )
            assert r4.status_code == 401, r4.text

            # Default non-streaming JSON route body cap must be <= 64 KiB (not 4 MiB).
            oversized = b'{"host_id":"' + (b"a" * 70_000) + b'"}'
            r5 = client.post(
                "/world/session",
                content=oversized,
                headers={"Content-Type": "application/json", "X-API-Key": "k" * 32},
            )
            assert r5.status_code == 413, r5.text

    async def test_f06_slow_body_read_times_out_with_408(self, tmp_path: Path) -> None:
        import asyncio

        settings = _server_settings(
            tmp_path,
            body_read_idle_timeout_seconds=0.05,
            body_read_total_timeout_seconds=0.2,
        )
        app = create_app(settings)
        sent: list[dict[str, Any]] = []

        async def _stalled_receive() -> dict[str, Any]:
            await asyncio.sleep(5.0)
            return {"type": "http.request", "body": b"", "more_body": False}

        async def _send(msg: dict[str, Any]) -> None:
            sent.append(msg)

        scope = {
            "type": "http",
            "asgi": {"version": "3.0"},
            "http_version": "1.1",
            "method": "POST",
            "scheme": "https",
            "path": "/world/session",
            "raw_path": b"/world/session",
            "query_string": b"",
            "headers": [
                (b"host", b"testserver"),
                (b"content-type", b"application/json"),
                (b"x-api-key", (b"k" * 32)),
            ],
            "client": ("127.0.0.1", 12345),
            "server": ("testserver", 443),
        }
        await app(scope, _stalled_receive, _send)
        starts = [m for m in sent if m.get("type") == "http.response.start"]
        assert starts and starts[0]["status"] == 408

    async def test_f08_blobs_fetch_no_prebuilt_buffering_and_semaphore_cap(
        self, tmp_path: Path
    ) -> None:
        import asyncio

        import pytest

        from peerhost.server.snapshot_store import BlobTooLargeError, SnapshotStore

        # 1. Highly compressible zeros exceeding max_response_bytes uncompressed MUST fail up-front
        #    with BlobTooLargeError (zero 64 MiB prebuilt RAM buffering!).
        store = SnapshotStore(tmp_path / "snapshots.db", tmp_path / "blobs")
        await store.open()
        try:
            zeros = b"\x00" * 8192
            zh = blake3_bytes(zeros)
            wire = encode_blob_batch([(zh, zeros, True)])

            async def _it() -> AsyncIterator[bytes]:
                yield wire

            await store.put_blob_batch(_it())
            with pytest.raises(BlobTooLargeError):
                async for _ in store.iter_blobs_batch(
                    [zh], zstd_hashes=[zh], max_response_bytes=1024
                ):
                    pytest.fail("Expected BlobTooLargeError before yielding header")
        finally:
            await store.close()

        # 2. HTTP endpoint enforces blob_fetch_semaphore cap (returns 503 when saturated).
        settings = _server_settings(
            tmp_path / "srv",
            max_concurrent_blob_fetches=1,
            blob_fetch_acquire_timeout_seconds=0.05,
        )
        app = create_app(settings)
        with TestClient(app, base_url="https://testserver") as client:
            _commit_v3_file(client, rel_path="world/a.dat", data=b"hello-world")
            digest = blake3_bytes(b"hello-world")
            sem: asyncio.Semaphore = app.state.blob_fetch_semaphore
            # Exhaust semaphore synchronously via internal counter for deterministic test
            sem._value = 0  # noqa: SLF001
            try:
                resp = client.post(
                    "/world/blobs/fetch",
                    json={"hashes": [digest]},
                    headers={"X-API-Key": "k" * 32},
                )
                assert resp.status_code == 503, resp.text
            finally:
                sem._value = 1  # noqa: SLF001

    def test_f18_hsts_header_emitted_over_https_and_in_caddyfile(self, tmp_path: Path) -> None:
        from peerhost.setup.models import SetupPlan
        from peerhost.setup.render import render_caddyfile

        settings = _server_settings(tmp_path)
        app = create_app(settings)
        with TestClient(app, base_url="https://testserver") as https_client:
            r_https = https_client.get("/health")
            assert r_https.status_code == 200
            hsts = r_https.headers.get("strict-transport-security", "")
            assert "max-age=" in hsts and "includeSubDomains" in hsts

        with TestClient(app, base_url="http://testserver") as http_client:
            r_http = http_client.get("/health")
            assert r_http.status_code == 200
            assert "strict-transport-security" not in r_http.headers

        caddy_example = Path("deploy/Caddyfile.example").read_text(encoding="utf-8")
        assert "Strict-Transport-Security" in caddy_example

        plan = SetupPlan(
            language="en",
            public_mode="domain",
            domain="mc.example.com",
            public_api_host="mc.example.com",
            game_hostname="mc.example.com",
            vps_public_ip="203.0.113.10",
            anti_kick=True,
            tunnel_provider="frp",
            backend_flavor="paper",
            enable_admin=False,
        )
        rendered_caddy = render_caddyfile(plan)
        assert "Strict-Transport-Security" in rendered_caddy


class TestTask3IntegrityAutoGcAndColdClone:
    """Task 3 (Wave 1): F-07 fixed_4k BLAKE3 verification, F-09 Auto-GC, F-17 empty .mca."""

    async def test_f07_fixed_4k_forged_blake3_hex_rejected_prelock_and_direct(
        self, tmp_path: Path
    ) -> None:
        import pytest

        from peerhost.server.snapshot_store import SnapshotStore, SnapshotValidationError
        from peerhost.shared.protocol import SnapshotChunkSpec

        block_a = b"A" * 4096
        block_b = b"B" * 1024
        ha = blake3_bytes(block_a)
        hb = blake3_bytes(block_b)
        good_b3 = blake3_bytes(block_a + block_b)
        bogus_b3 = "f" * 64

        # 1. Direct SnapshotStore.commit_snapshot rejects forged fixed_4k blake3_hex.
        store = SnapshotStore(tmp_path / "s.db", tmp_path / "blobs")
        await store.open()
        try:
            wire = encode_blob_batch([(ha, block_a, False), (hb, block_b, False)])

            async def _it() -> AsyncIterator[bytes]:
                yield wire

            await store.put_blob_batch(_it())
            bad_spec = SnapshotFileSpec(
                path="world/data/big.dat",
                mode="fixed_4k",
                size_bytes=len(block_a) + len(block_b),
                blake3_hex=bogus_b3,
                sha256_hex="",
                blob_hash=None,
                mtime_ns=1,
                chunks=[
                    SnapshotChunkSpec(
                        slot_idx=0,
                        compression_type=0,
                        timestamp_sec=0,
                        payload_size=len(block_a),
                        blob_hash=ha,
                    ),
                    SnapshotChunkSpec(
                        slot_idx=1,
                        compression_type=0,
                        timestamp_sec=0,
                        payload_size=len(block_b),
                        blob_hash=hb,
                    ),
                ],
            )
            with pytest.raises(SnapshotValidationError, match="fixed_4k"):
                await store.commit_snapshot(
                    base_rev=0, host_epoch=1, host_id="evil", files=[bad_spec], deleted=[]
                )

            # Valid whole-file BLAKE3 succeeds cleanly.
            good_spec = bad_spec.model_copy(update={"blake3_hex": good_b3})
            committed = await store.commit_snapshot(
                base_rev=0, host_epoch=1, host_id="honest", files=[good_spec], deleted=[]
            )
            assert committed.summary.rev == 1
        finally:
            await store.close()

        # 2. HTTP POST /world/snapshots rejects forged fixed_4k with HTTP 400.
        settings = _server_settings(tmp_path / "srv")
        app = create_app(settings)
        with TestClient(app, base_url="https://testserver") as client:
            claim = client.post(
                "/world/session", json={"host_id": "evil"}, headers={"X-API-Key": "k" * 32}
            )
            tok = claim.json()["token"]
            epoch = claim.json()["host_epoch"]
            wire = encode_blob_batch([(ha, block_a, False), (hb, block_b, False)])
            put = client.post(
                "/world/blobs/batch",
                content=wire,
                headers={
                    "Authorization": f"Bearer {tok}",
                    "X-PeerHost-Epoch": str(epoch),
                    "Content-Type": "application/octet-stream",
                },
            )
            assert put.status_code in (200, 201)
            bad_commit = client.post(
                "/world/snapshots",
                json={
                    "base_rev": 0,
                    "expected_epoch": epoch,
                    "files": [
                        {
                            "path": "world/data/big.dat",
                            "mode": "fixed_4k",
                            "size_bytes": len(block_a) + len(block_b),
                            "blake3_hex": bogus_b3,
                            "sha256_hex": "",
                            "blob_hash": None,
                            "mtime_ns": 1,
                            "chunks": [
                                {
                                    "slot_idx": 0,
                                    "compression_type": 0,
                                    "timestamp_sec": 0,
                                    "payload_size": len(block_a),
                                    "blob_hash": ha,
                                },
                                {
                                    "slot_idx": 1,
                                    "compression_type": 0,
                                    "timestamp_sec": 0,
                                    "payload_size": len(block_b),
                                    "blob_hash": hb,
                                },
                            ],
                        }
                    ],
                    "deleted": [],
                },
                headers={"Authorization": f"Bearer {tok}", "X-PeerHost-Epoch": str(epoch)},
            )
            assert bad_commit.status_code == 400, bad_commit.text

    async def test_f09_auto_gc_background_loop_and_find_missing_touches_orphan(
        self, tmp_path: Path
    ) -> None:
        import time

        from peerhost.server.snapshot_store import SnapshotStore

        # 1. find_missing_blobs refreshes created_at on matched orphan blobs
        #    so slow uploads survive Auto-GC.
        store = SnapshotStore(tmp_path / "s.db", tmp_path / "blobs")
        await store.open()
        try:
            payload = b"staged-slow-upload-blob"
            digest = blake3_bytes(payload)
            wire = encode_blob_batch([(digest, payload, False)])

            async def _it() -> AsyncIterator[bytes]:
                yield wire

            await store.put_blob_batch(_it())
            # Backdate created_at to 1000s ago
            old_ts = time.time() - 1000.0
            with store._write_lock:  # noqa: SLF001
                conn = store._ensure_open_locked()  # noqa: SLF001
                conn.execute("UPDATE blobs SET created_at = ? WHERE hash = ?", (old_ts, digest))
                conn.commit()

            # Client probes find_missing_blobs -> must touch created_at so GC(grace=600) keeps it!
            missing = await store.find_missing_blobs([digest])
            assert missing == []
            gc_res = await store.gc_unreferenced_blobs(grace_seconds=600.0)
            assert gc_res.deleted_blobs == 0
        finally:
            await store.close()

        # 2. Server lifespan launches background gc_task that reaps expired orphans automatically.
        settings = _server_settings(
            tmp_path / "srv",
            orphan_gc_interval_seconds=0.05,
            orphan_gc_grace_seconds=0.0,
        )
        app = create_app(settings)
        with TestClient(app, base_url="https://testserver") as client:
            assert getattr(app.state, "gc_task", None) is not None
            claim = client.post(
                "/world/session", json={"host_id": "h1"}, headers={"X-API-Key": "k" * 32}
            )
            tok = claim.json()["token"]
            epoch = claim.json()["host_epoch"]
            orphan = b"orphan-data-to-reap"
            oh = blake3_bytes(orphan)
            wire = encode_blob_batch([(oh, orphan, False)])
            put = client.post(
                "/world/blobs/batch",
                content=wire,
                headers={
                    "Authorization": f"Bearer {tok}",
                    "X-PeerHost-Epoch": str(epoch),
                    "Content-Type": "application/octet-stream",
                },
            )
            assert put.status_code in (200, 201)
            # Wait briefly for background GC loop to reap the orphan blob
            deadline = time.monotonic() + 2.0
            reaped = False
            while time.monotonic() < deadline:
                stats = client.get("/world/snapshots", headers={"X-API-Key": "k" * 32})
                assert stats.status_code == 200
                r_blob = client.get(f"/world/blobs/{oh}", headers={"X-API-Key": "k" * 32})
                if r_blob.status_code == 404:
                    reaped = True
                    break
                time.sleep(0.05)
            assert reaped is True

    def test_f17_empty_slot_fragmented_mca_cold_clone_verifies_cleanly(
        self, tmp_path: Path
    ) -> None:
        import pytest

        from peerhost.client.api_client import IntegrityError
        from peerhost.client.sync import _verify_cold_entry_against_spec

        mca_path = tmp_path / "r.0.0.mca"
        compacted_empty = b"\x00" * 8192
        mca_path.write_bytes(compacted_empty)

        spec = SnapshotFileSpec(
            path="world/region/r.0.0.mca",
            mode="anvil_mca",
            size_bytes=16384,  # fragmented empty .mca recorded at 16 KiB
            blake3_hex=blake3_bytes(b"\x00" * 16384),
            sha256_hex="",
            blob_hash=None,
            mtime_ns=1,
            chunks=[],
        )
        # Must verify cleanly without raising IntegrityError!
        _verify_cold_entry_against_spec(
            "world/region/r.0.0.mca",
            mca_path,
            len(compacted_empty),
            blake3_bytes(compacted_empty),
            spec,
            max_file_bytes=64 * 1024 * 1024,
        )

        # Non-zero corrupted payload for empty-slot spec must STILL be rejected!
        corrupt_path = tmp_path / "corrupt.mca"
        corrupt_bytes = b"\x01" + (b"\x00" * 8191)
        corrupt_path.write_bytes(corrupt_bytes)
        with pytest.raises(IntegrityError):
            _verify_cold_entry_against_spec(
                "world/region/r.0.0.mca",
                corrupt_path,
                len(corrupt_bytes),
                blake3_bytes(corrupt_bytes),
                spec,
                max_file_bytes=64 * 1024 * 1024,
            )


class TestTask4PolicyAndProtectedDeleteRevert:
    """Task 4 (Wave 2): Hardened SyncPolicy (F-03, NV-01) and Protected Delete Revert (F-21)."""

    def test_f03_nv01_balanced_policy_blocks_all_escalation_and_rce_vectors(self) -> None:
        from peerhost.shared.policy import DEFAULT_SYNC_POLICY

        must_block = [
            "world/datapacks/evil.zip",
            "world/datapacks/backdoor/data/x/functions/tick.mcfunction",
            "world_nether/datapacks/evil/pack.mcmeta",
            "datapacks/root_pack.zip",
            "permissions.yml",
            "world/paper-world.yml",
            "world_nether/paper-world.yml",
            "pufferfish.yml",
            "leaf.yml",
            "gale-global.yml",
            "gale-world-defaults.yml",
            "config/paper-global.yml",
            "config/custom-mod.toml",
            "defaultconfigs/mod-server.toml",
            "world/serverconfig/forge-server.toml",
            "serverconfig/neoforge-server.toml",
            "kubejs/server_scripts/op_me.js",
            "scripts/crafttweaker.zs",
            "mods/backdoor.jar",
            "mods/mymod/config.json",
            "plugins/LuckPerms/yaml-storage/users/attacker.yml",
            "plugins/Skript/scripts/backdoor.sk",
            "plugins/Denizen/scripts/backdoor.dsc",
            "plugins/AuthMe/config.yml",
            "plugins/PlugManX/config.yml",
            "plugins/Essentials/config.yml",
            "plugins/MyPlugin/settings.yml",
            "world/data/backdoor.mcfunction",
            "world/dropper.js",
            "world/dropper.py",
            "world/dropper.sk",
            "world/dropper.dsc",
            "world/dropper.zs",
            "world/dropper.vbs",
            "world/dropper.hta",
            "world/dropper.scr",
            "world/dropper.lnk",
        ]
        for path in must_block:
            allowed, reason = DEFAULT_SYNC_POLICY.can_upload(path)
            assert allowed is False, f"Expected balanced policy to block {path!r}"
            assert reason

        # Balanced profile must still permit legitimate world saves and stateful plugin userdata.
        must_allow = [
            "world/level.dat",
            "world/region/r.0.0.mca",
            "world/entities/r.0.0.mca",
            "world/playerdata/550e8400-e29b-41d4-a716-446655440000.dat",
            "world_nether/DIM-1/region/r.0.0.mca",
            "plugins/Essentials/userdata/550e8400-e29b-41d4-a716-446655440000.yml",
            "plugins/myplugin/data.json",
        ]
        for path in must_allow:
            allowed, reason = DEFAULT_SYNC_POLICY.can_upload(path)
            assert allowed is True, f"Expected balanced policy to allow {path!r}, got {reason}"

        # Restricted files must still remain downloadable in manifests (Admin -> Host).
        assert DEFAULT_SYNC_POLICY.should_include_in_manifest("world/datapacks/official.zip")
        assert DEFAULT_SYNC_POLICY.should_include_in_manifest("plugins/Essentials/config.yml")
        assert DEFAULT_SYNC_POLICY.should_include_in_manifest("permissions.yml")

    def test_f03_strict_world_allowlist_profile_blocks_non_world_paths_and_propagates(
        self, tmp_path: Path
    ) -> None:
        from peerhost.server.config import build_world_sync_policy
        from peerhost.shared.policy import SyncPolicy

        strict = SyncPolicy(policy_profile="strict_world_allowlist")
        assert strict.can_upload("world/level.dat")[0] is True
        assert strict.can_upload("world/region/r.0.0.mca")[0] is True
        assert strict.can_upload("world_nether/DIM-1/region/r.0.0.mca")[0] is True
        assert strict.can_upload("world/datapacks/evil.zip")[0] is False
        assert strict.can_upload("world/paper-world.yml")[0] is False
        assert strict.can_upload("plugins/Essentials/userdata/u.yml")[0] is False
        assert strict.can_upload("custom_root.txt")[0] is False

        # Propagates through ServerSettings -> /world/config -> SyncPolicy.from_server_config.
        settings = _server_settings(tmp_path, policy_profile="strict_world_allowlist")
        srv_policy = build_world_sync_policy(settings)
        assert srv_policy.policy_profile == "strict_world_allowlist"
        cfg = settings.to_sync_config(srv_policy)
        assert cfg.policy_profile == "strict_world_allowlist"
        client_policy = SyncPolicy.from_server_config(cfg)
        assert client_policy.policy_profile == "strict_world_allowlist"
        assert client_policy.can_upload("plugins/Essentials/userdata/u.yml")[0] is False
        assert client_policy.can_upload("world/level.dat")[0] is True

    async def test_f21_deleted_protected_file_triggers_revert_and_no_remote_delete(
        self, tmp_path: Path, monkeypatch: Any
    ) -> None:
        import asyncio
        import time

        from watchfiles import Change

        import peerhost.client.sync as sync_mod
        from peerhost.client.sync import SyncEngine

        watch_dir = tmp_path / "world"
        watch_dir.mkdir(parents=True)
        ops_path = watch_dir / "ops.json"
        ops_path.write_bytes(b"[]")

        coord = _DualStoreFakeCoordinator(
            manifest_files={"ops.json": b'[{"name":"Admin"}]'},
            snapshot_files={},
        )
        engine = SyncEngine(coord, watch_dir, retry_base_delay_seconds=0.0)
        engine.update_policy(coord.world_config)

        # Watch filter MUST allow deleted protected files through so handler can revert them.
        flt = engine._build_watch_filter()  # noqa: SLF001
        assert flt(Change.deleted, str(ops_path)) is True

        # Deleting ops.json locally must trigger revert back to authoritative server bytes.
        ops_path.unlink()
        stop_event = asyncio.Event()

        async def _fake_awatch(*_paths: Any, **kwargs: Any) -> AsyncIterator[set[Any]]:
            wf = kwargs["watch_filter"]
            ev = (Change.deleted, str(ops_path))
            if wf(*ev):
                yield {ev}
            await stop_event.wait()

        monkeypatch.setattr(sync_mod, "awatch", _fake_awatch)
        task = asyncio.create_task(engine.watch_and_sync("tok", stop_event))
        try:
            deadline = time.monotonic() + 2.0
            while time.monotonic() < deadline and (
                not ops_path.exists() or ops_path.read_bytes() != b'[{"name":"Admin"}]'
            ):
                await asyncio.sleep(0.01)
            assert ops_path.exists()
            assert ops_path.read_bytes() == b'[{"name":"Admin"}]'
        finally:
            stop_event.set()
            await asyncio.wait_for(task, timeout=2.0)


class TestTask5PeerRbacHandoffMaintenanceAndSlots:
    """Task 5 (Wave 2): F-01 Peer RBAC, Handoff Reservation, F-16 Maintenance Lock, F-10/F-11."""

    def test_f01_f11_per_peer_rbac_identity_binding_and_revoke_fences_host(
        self, tmp_path: Path
    ) -> None:
        settings = _server_settings(tmp_path)
        app = create_app(settings)
        with TestClient(app, base_url="https://testserver") as client:
            admin_hdr = _admin_login(client)

            # 1. Create a 'host' peer (alice) and a 'participant' peer (bob).
            r_alice = client.post(
                f"{ROUTE_ADMIN_API_PREFIX}/peers",
                json={"peer_id": "alice", "role": "host", "display_name": "Alice PC"},
                headers=admin_hdr,
            )
            assert r_alice.status_code == 201, r_alice.text
            alice_token = r_alice.json()["token"]
            assert alice_token.startswith("phk_alice.")

            r_bob = client.post(
                f"{ROUTE_ADMIN_API_PREFIX}/peers",
                json={"peer_id": "bob", "role": "participant", "display_name": "Bob PC"},
                headers=admin_hdr,
            )
            assert r_bob.status_code == 201, r_bob.text
            bob_token = r_bob.json()["token"]
            assert bob_token.startswith("phk_bob.")

            # List peers never leaks token hashes or secrets.
            r_list = client.get(f"{ROUTE_ADMIN_API_PREFIX}/peers")
            assert r_list.status_code == 200, r_list.text
            peers_by_id = {p["peer_id"]: p for p in r_list.json()["peers"]}
            assert set(peers_by_id) == {"alice", "bob"}
            assert "token_hash" not in peers_by_id["alice"]
            assert "token" not in peers_by_id["alice"]

            # 2. Participant 'bob' CAN read world status/config, CANNOT claim Host session (403).
            assert client.get("/world/session", headers={"X-API-Key": bob_token}).status_code == 200
            bob_claim = client.post(
                "/world/session",
                json={"host_id": "bob"},
                headers={"X-API-Key": bob_token},
            )
            assert bob_claim.status_code == 403, bob_claim.text

            # 3. Host 'alice' CANNOT spoof another host_id ('charlie') -> 403.
            spoof_claim = client.post(
                "/world/session",
                json={"host_id": "charlie"},
                headers={"X-API-Key": alice_token},
            )
            assert spoof_claim.status_code == 403, spoof_claim.text

            # 4. Host 'alice' CAN claim her own host_id ('alice') and commit rev 1.
            alice_claim = client.post(
                "/world/session",
                json={"host_id": "alice"},
                headers={"X-API-Key": alice_token},
            )
            assert alice_claim.status_code == 201, alice_claim.text
            alice_jwt = alice_claim.json()["token"]
            alice_epoch = alice_claim.json()["host_epoch"]

            # Commit rev 1 as alice so snapshots/latest exists for F-11 check.
            data = b"world-data"
            h = blake3_bytes(data)
            wire = encode_blob_batch([(h, data, False)])
            put = client.post(
                "/world/blobs/batch",
                content=wire,
                headers={
                    "Authorization": f"Bearer {alice_jwt}",
                    "X-PeerHost-Epoch": str(alice_epoch),
                    "Content-Type": "application/octet-stream",
                },
            )
            assert put.status_code in (200, 201), put.text
            c1 = client.post(
                "/world/snapshots",
                json={
                    "base_rev": 0,
                    "expected_epoch": alice_epoch,
                    "files": [
                        {
                            "path": "world/level.dat",
                            "mode": "whole",
                            "size_bytes": len(data),
                            "blake3_hex": h,
                            "sha256_hex": sha256_bytes(data),
                            "blob_hash": h,
                            "mtime_ns": 1,
                            "chunks": [],
                        }
                    ],
                    "deleted": [],
                },
                headers={
                    "Authorization": f"Bearer {alice_jwt}",
                    "X-PeerHost-Epoch": str(alice_epoch),
                },
            )
            assert c1.status_code == 201, c1.text

            # F-11: bob sending forged X-PeerHost-Node-Id must NOT update charlie.
            r_snap = client.get(
                "/world/snapshots/latest",
                headers={"X-API-Key": bob_token, "X-PeerHost-Node-Id": "charlie"},
            )
            assert r_snap.status_code == 200, r_snap.text
            election = app.state.election
            assert election._synced_revs.get("charlie", 0) == 0  # noqa: SLF001
            assert election._synced_revs.get("bob", 0) == 1  # noqa: SLF001

            # 5. Revoking active Host 'alice' immediately fences lock & rejects old token.
            r_rev = client.delete(f"{ROUTE_ADMIN_API_PREFIX}/peers/alice", headers=admin_hdr)
            assert r_rev.status_code == 200, r_rev.text
            assert r_rev.json()["fenced_host"] is True
            st = client.get("/world/session", headers={"X-API-Key": bob_token})
            assert st.json()["is_locked"] is False
            r_old_alice = client.get("/world/session", headers={"X-API-Key": alice_token})
            assert r_old_alice.status_code == 401

            # 6. Rotating bob's token invalidates old token and activates new one.
            r_rot = client.post(
                f"{ROUTE_ADMIN_API_PREFIX}/peers/bob/rotate",
                headers=admin_hdr,
            )
            assert r_rot.status_code == 200, r_rot.text
            new_bob_token = r_rot.json()["token"]
            assert new_bob_token != bob_token
            r_old_bob = client.get("/world/session", headers={"X-API-Key": bob_token})
            assert r_old_bob.status_code == 401
            r_new_bob = client.get("/world/session", headers={"X-API-Key": new_bob_token})
            assert r_new_bob.status_code == 200

    async def test_f01_f16_handoff_reservation_and_nonblocking_maintenance_lock(
        self, tmp_path: Path
    ) -> None:
        import pytest

        from peerhost.server.session_store import SessionConflictError

        settings = _server_settings(tmp_path)
        app = create_app(settings)
        with TestClient(app, base_url="https://testserver") as client:
            session_store = app.state.session_store

            # 1. Handoff reservation blocks unauthorized sniping while allowing reserved target.
            await session_store.reserve_handoff("promoted-host", ttl_seconds=30.0)
            sniper = client.post(
                "/world/session",
                json={"host_id": "sniper-host"},
                headers={"X-API-Key": "k" * 32},
            )
            assert sniper.status_code == 409, sniper.text

            legit = client.post(
                "/world/session",
                json={"host_id": "promoted-host"},
                headers={"X-API-Key": "k" * 32},
            )
            assert legit.status_code == 201, legit.text
            # Release so we can test maintenance_lock
            rel = client.delete(
                "/world/session",
                headers={
                    "Authorization": f"Bearer {legit.json()['token']}",
                    "X-PeerHost-Epoch": str(legit.json()["host_epoch"]),
                },
            )
            assert rel.status_code == 204

            # 2. Non-blocking maintenance_lock rejects POST /world/session with 409
            #    ADMIN_OPERATION_IN_PROGRESS while GET /world/session remains non-blocking!
            async with session_store.maintenance_lock("admin_rollback"):
                status_resp = client.get("/world/session", headers={"X-API-Key": "k" * 32})
                assert status_resp.status_code == 200
                claim_during_maint = client.post(
                    "/world/session",
                    json={"host_id": "racer"},
                    headers={"X-API-Key": "k" * 32},
                )
                assert claim_during_maint.status_code == 409, claim_during_maint.text
                assert claim_during_maint.json().get("code") == "ADMIN_OPERATION_IN_PROGRESS"

                # Direct store call also raises SessionConflictError
                with pytest.raises(SessionConflictError):
                    await session_store.claim("racer", "127.0.0.1")

            # Once maintenance_lock exits, claims succeed normally again.
            after_maint = client.post(
                "/world/session",
                json={"host_id": "after-maint"},
                headers={"X-API-Key": "k" * 32},
            )
            assert after_maint.status_code == 201, after_maint.text

    def test_f16_admin_release_lock_moves_players_to_limbo_and_kicks_ws(
        self, tmp_path: Path
    ) -> None:
        settings = _server_settings(
            tmp_path, proxy_enabled=True, gate_api_url="http://127.0.0.1:8080"
        )
        app = create_app(settings)
        moved_targets: list[str] = []

        class _TrackingProxy:
            async def register_server(self, name: str, address: str) -> None:
                return None

            async def unregister_server(self, name: str) -> None:
                return None

            async def connect_player(self, player_id: str, server_name: str) -> None:
                return None

            async def disconnect_player(self, player_id: str, reason: str = "") -> None:
                return None

            async def move_all_to_server(self, server_name: str) -> int:
                moved_targets.append(server_name)
                return 2

            async def list_players(self) -> list[Any]:
                return []

            async def status(self) -> Any:
                from peerhost.server.proxy import ProxyStatus

                return ProxyStatus(
                    enabled=True,
                    healthy=True,
                    backend_count=1,
                    player_count=0,
                    active_slot=None,
                    limbo_server="limbo",
                )

            async def close(self) -> None:
                return None

        with TestClient(app, base_url="https://testserver") as client:
            app.state.proxy = _TrackingProxy()
            app.state.ws_hub._proxy = app.state.proxy  # noqa: SLF001

            claim = client.post(
                "/world/session",
                json={"host_id": "rogue-host"},
                headers={"X-API-Key": "k" * 32},
            )
            assert claim.status_code == 201
            tok = claim.json()["token"]

            # Connect rogue-host on WS control channel, then admin force-releases lock.
            with client.websocket_connect("/world/ws/control") as ws:
                ws.send_json(
                    {
                        "type": "auth",
                        "host_id": "rogue-host",
                        "api_key": "k" * 32,
                        "session_token": tok,
                    }
                )
                auth_ok = ws.receive_json()
                assert auth_ok["type"] == "auth_ok"
                assert app.state.ws_hub.is_connected("rogue-host") is True

                admin_hdr = _admin_login(client)
                rel = client.post(
                    f"{ROUTE_ADMIN_API_PREFIX}/failover/release-lock",
                    json={"reason": "evict_rogue"},
                    headers=admin_hdr,
                )
                assert rel.status_code == 200, rel.text
                assert rel.json()["released"] is True
                assert "limbo" in moved_targets
                assert app.state.ws_hub.is_connected("rogue-host") is False

    def test_f10_randomized_slot_allocator_frps_hook_and_participant_bundle(
        self, tmp_path: Path
    ) -> None:
        from peerhost.server.proxy import SlotAllocator
        from peerhost.setup.models import SetupPlan
        from peerhost.setup.render import render_participant_settings_payload

        # 1. Randomized SlotAllocator does not deterministically pick base_port + (epoch % pool).
        alloc = SlotAllocator(base_port=25600, pool_size=32)
        picks = [alloc.allocate(f"h-{i}", i).port for i in range(16)]
        assert len(set(picks)) == 16
        assert all(25600 <= p < 25632 for p in picks)
        # Probability of 16 random draws matching 25600..25615 sequentially is < 1e-22.
        assert picks != [25600 + i for i in range(16)]

        # 2. Loopback-only /internal/frps/hook rejects remote IPs (403) and authorizes
        #    ONLY active allocated Host slot ports from loopback.
        settings = _server_settings(
            tmp_path,
            proxy_enabled=True,
            gate_api_url="http://127.0.0.1:8080",
            frps_hook_secret="h" * 32,
        )
        from peerhost.server.proxy import NullProxyAdapter

        app_remote = create_app(settings)
        with TestClient(
            app_remote, base_url="https://testserver", client=("203.0.113.5", 50000)
        ) as remote:
            r_remote = remote.post(
                "/internal/frps/hook",
                json={"op": "NewProxy", "content": {"proxy_name": "x", "remote_port": 25600}},
                headers={"X-PeerHost-Hook-Secret": "h" * 32},
            )
            assert r_remote.status_code == 403

        app = create_app(settings)
        with TestClient(app, base_url="https://testserver", client=("127.0.0.1", 50000)) as client:
            app.state.proxy = NullProxyAdapter()
            app.state.ws_hub._proxy = app.state.proxy  # noqa: SLF001
            # Missing secret -> 401
            r_no_sec = client.post(
                "/internal/frps/hook",
                json={"op": "NewProxy", "content": {"proxy_name": "x", "remote_port": 25600}},
            )
            assert r_no_sec.status_code == 401

            # Unallocated port -> {"reject": True}
            hook_hdr = {"X-PeerHost-Hook-Secret": "h" * 32}
            r_unalloc = client.post(
                "/internal/frps/hook",
                json={"op": "NewProxy", "content": {"proxy_name": "evil", "remote_port": 25605}},
                headers=hook_hdr,
            )
            assert r_unalloc.status_code == 200
            assert r_unalloc.json()["reject"] is True

            # Claim Host session -> allocates a random slot -> hook allows THAT exact port & name!
            claim = client.post(
                "/world/session",
                json={"host_id": "good-host"},
                headers={"X-API-Key": "k" * 32},
            )
            assert claim.status_code == 201
            slot_port = claim.json()["slot_port"]
            slot_name = claim.json()["slot_name"]
            assert isinstance(slot_port, int) and isinstance(slot_name, str)

            r_ok = client.post(
                "/internal/frps/hook",
                json={
                    "op": "NewProxy",
                    "content": {"proxy_name": slot_name, "remote_port": slot_port},
                },
                headers=hook_hdr,
            )
            assert r_ok.status_code == 200
            assert r_ok.json()["reject"] is False

            # Wrong proxy_name on that port -> rejected!
            r_wrong_name = client.post(
                "/internal/frps/hook",
                json={
                    "op": "NewProxy",
                    "content": {"proxy_name": "spoofed-slot", "remote_port": slot_port},
                },
                headers=hook_hdr,
            )
            assert r_wrong_name.status_code == 200
            assert r_wrong_name.json()["reject"] is True

        # 3. Participant onboarding payload omits Host tunnel credentials & sets opt_in_host=False.
        plan = SetupPlan(
            language="en",
            public_mode="domain",
            domain="mc.example.com",
            public_api_host="mc.example.com",
            game_hostname="mc.example.com",
            vps_public_ip="203.0.113.10",
            anti_kick=True,
            tunnel_provider="frp",
            backend_flavor="paper",
            enable_admin=False,
        )
        participant_payload = render_participant_settings_payload(
            plan, participant_api_key="phk_player1.secretvalue"
        )
        assert participant_payload["api_key"] == "phk_player1.secretvalue"
        assert "tunnel_auth_token" not in participant_payload
        assert participant_payload.get("opt_in_host") is False


class TestTask6PinningWsPreAuthAuditRateLimitAndRevocations:
    """Task 6 (Wave 2): F-05 Pinning, F-12 WS Pre-Auth, F-13 Audit, F-14 RateLimit, F-19 Revoke."""

    async def test_f05_durable_epoch_pinning_retention_30_empty_commit_and_rate_limit(
        self, tmp_path: Path
    ) -> None:
        from peerhost.server.snapshot_store import DEFAULT_RETAIN_SNAPSHOTS, SnapshotStore

        assert DEFAULT_RETAIN_SNAPSHOTS == 30
        default_settings = _server_settings(tmp_path / "defaults")
        assert default_settings.retain_snapshots == 30

        # 1. Durable epoch-boundary pin survives > retain_snapshots commits AND store restart.
        store = SnapshotStore(
            tmp_path / "pin.db",
            tmp_path / "blobs",
            retain_snapshots=3,
        )
        await store.open()
        try:
            b0 = b"clean-world-before-rogue"
            h0 = blake3_bytes(b0)
            w0 = encode_blob_batch([(h0, b0, False)])

            async def _it0() -> AsyncIterator[bytes]:
                yield w0

            await store.put_blob_batch(_it0())
            rev1 = await store.commit_snapshot(
                base_rev=0,
                host_epoch=1,
                host_id="honest-host",
                files=[
                    SnapshotFileSpec(
                        path="world/level.dat",
                        mode="whole",
                        size_bytes=len(b0),
                        blake3_hex=h0,
                        sha256_hex=sha256_bytes(b0),
                        blob_hash=h0,
                        mtime_ns=1,
                        chunks=[],
                    )
                ],
            )
            assert rev1.summary.rev == 1

            # Rogue host takes over on epoch 2 and commits 6 different revisions (> retain=3).
            prev = 1
            for i in range(6):
                payload = f"rogue-spam-{i}".encode()
                hi = blake3_bytes(payload)
                wi = encode_blob_batch([(hi, payload, False)])

                async def _iti(data: bytes = wi) -> AsyncIterator[bytes]:
                    yield data

                await store.put_blob_batch(_iti())
                c = await store.commit_snapshot(
                    base_rev=prev,
                    host_epoch=2,
                    host_id="rogue-host",
                    files=[
                        SnapshotFileSpec(
                            path="world/level.dat",
                            mode="whole",
                            size_bytes=len(payload),
                            blake3_hex=hi,
                            sha256_hex=sha256_bytes(payload),
                            blob_hash=hi,
                            mtime_ns=i + 2,
                            chunks=[],
                        )
                    ],
                )
                prev = c.summary.rev
        finally:
            await store.close()

        # Re-open store from disk -> rev 1 (epoch boundary!) MUST still exist and be readable!
        reopened = SnapshotStore(tmp_path / "pin.db", tmp_path / "blobs", retain_snapshots=3)
        await reopened.open()
        try:
            detail_1, _ = await reopened.get_snapshot(1)
            assert detail_1.summary.rev == 1
            assert detail_1.summary.host_id == "honest-host"
        finally:
            await reopened.close()

        # 2. HTTP POST /world/snapshots rejects empty no-op commit (base_rev > 0) with 400
        #    EMPTY_SNAPSHOT and enforces per-host commit rate limit (429).
        settings = _server_settings(tmp_path / "srv", max_commits_per_minute=2)
        app = create_app(settings)
        with TestClient(app, base_url="https://testserver") as client:
            claim = client.post(
                "/world/session", json={"host_id": "h1"}, headers={"X-API-Key": "k" * 32}
            )
            tok = claim.json()["token"]
            epoch = claim.json()["host_epoch"]
            hdr = {"Authorization": f"Bearer {tok}", "X-PeerHost-Epoch": str(epoch)}

            # Upload 3 distinct blobs
            blobs = [f"v-{i}".encode() for i in range(3)]
            hashes = [blake3_bytes(b) for b in blobs]
            wire = encode_blob_batch([(h, b, False) for h, b in zip(hashes, blobs, strict=True)])
            assert (
                client.post(
                    "/world/blobs/batch",
                    content=wire,
                    headers={**hdr, "Content-Type": "application/octet-stream"},
                ).status_code
                in (200, 201)
            )

            # Commit rev 1 succeeds
            r1 = client.post(
                "/world/snapshots",
                json={
                    "base_rev": 0,
                    "expected_epoch": epoch,
                    "files": [
                        {
                            "path": "world/a.dat",
                            "mode": "whole",
                            "size_bytes": len(blobs[0]),
                            "blake3_hex": hashes[0],
                            "sha256_hex": sha256_bytes(blobs[0]),
                            "blob_hash": hashes[0],
                            "mtime_ns": 1,
                            "chunks": [],
                        }
                    ],
                    "deleted": [],
                },
                headers=hdr,
            )
            assert r1.status_code == 201, r1.text

            # Empty no-op commit when base_rev > 0 -> 400 EMPTY_SNAPSHOT
            r_empty = client.post(
                "/world/snapshots",
                json={"base_rev": 1, "expected_epoch": epoch, "files": [], "deleted": []},
                headers=hdr,
            )
            assert r_empty.status_code == 400, r_empty.text
            assert r_empty.json().get("code") == "EMPTY_SNAPSHOT"

            # Second real commit succeeds, third within 1 min hits 429 per-host commit limit
            r2 = client.post(
                "/world/snapshots",
                json={
                    "base_rev": 1,
                    "expected_epoch": epoch,
                    "files": [
                        {
                            "path": "world/a.dat",
                            "mode": "whole",
                            "size_bytes": len(blobs[1]),
                            "blake3_hex": hashes[1],
                            "sha256_hex": sha256_bytes(blobs[1]),
                            "blob_hash": hashes[1],
                            "mtime_ns": 2,
                            "chunks": [],
                        }
                    ],
                    "deleted": [],
                },
                headers=hdr,
            )
            assert r2.status_code == 201, r2.text

            r3 = client.post(
                "/world/snapshots",
                json={
                    "base_rev": 2,
                    "expected_epoch": epoch,
                    "files": [
                        {
                            "path": "world/a.dat",
                            "mode": "whole",
                            "size_bytes": len(blobs[2]),
                            "blake3_hex": hashes[2],
                            "sha256_hex": sha256_bytes(blobs[2]),
                            "blob_hash": hashes[2],
                            "mtime_ns": 3,
                            "chunks": [],
                        }
                    ],
                    "deleted": [],
                },
                headers=hdr,
            )
            assert r3.status_code == 429, r3.text

    def test_f12_ws_preauth_caps_and_authenticated_upgrade_header_bypass(
        self, tmp_path: Path
    ) -> None:
        from peerhost.server.ws_hub import WS_AUTH_TIMEOUT_SECONDS, WS_MAX_PREAUTH_PER_IP

        assert WS_MAX_PREAUTH_PER_IP == 4
        assert WS_AUTH_TIMEOUT_SECONDS == 2.0

        settings = _server_settings(tmp_path)
        app = create_app(settings)
        with TestClient(app, base_url="https://testserver", client=("127.0.0.1", 50000)) as client:
            hub = app.state.ws_hub
            # Simulate attacker saturating the unauthenticated global & per-IP pre-auth pool.
            hub._preauth_by_ip["127.0.0.1"] = hub._max_preauth_per_ip  # noqa: SLF001
            hub._preauth_by_ip["203.0.113.99"] = hub._max_preauth_global  # noqa: SLF001

            # Legitimate peer supplying valid X-API-Key on WS upgrade bypasses unauth pool!
            with client.websocket_connect(
                "/world/ws/control",
                headers={"X-API-Key": "k" * 32},
            ) as ws:
                ws.send_json({"type": "auth", "host_id": "legit-peer", "api_key": "k" * 32})
                reply = ws.receive_json()
                assert reply["type"] == "auth_ok"
                assert reply["host_id"] == "legit-peer"

    def test_f13_unauth_admin_login_failures_do_not_pollute_audit_or_sse(
        self, tmp_path: Path
    ) -> None:
        settings = _server_settings(tmp_path)
        app = create_app(settings)
        with TestClient(app, base_url="https://testserver") as client:
            # 3 failed unauthenticated admin login attempts
            for _ in range(3):
                r_bad = client.post(
                    f"{ROUTE_ADMIN_API_PREFIX}/auth/login",
                    json={"admin_key": "wrong-key-value-1234567890"},
                    headers={"Origin": "https://testserver"},
                )
                assert r_bad.status_code == 401

            # Audit DB and admin EventBus history must NOT contain any denied auth.login flood!
            audit_rows, _ = app.state.audit_log.query(limit=50)
            denied_logins = [
                row for row in audit_rows if row.action == "auth.login" and row.result == "denied"
            ]
            assert denied_logins == []
            admin_hist = list(app.state.event_bus._admin_history)  # noqa: SLF001
            assert not any(
                ev.event == "audit_event" and ev.data.get("result") == "denied"
                for ev in admin_hist
            )

    def test_f14_ipv6_slash64_bucketing_split_jti_limiter_and_bounded_evict(
        self, tmp_path: Path
    ) -> None:
        from peerhost.server.rate_limit import RateLimiter, normalize_rate_limit_ip

        # 1. IPv6 addresses in the same /64 collapse to the same key; IPv4 preserved.
        assert normalize_rate_limit_ip("2001:db8:1:2::1") == "2001:db8:1:2::/64"
        assert normalize_rate_limit_ip("2001:db8:1:2:dead:beef::99") == "2001:db8:1:2::/64"
        assert normalize_rate_limit_ip("203.0.113.10") == "203.0.113.10"
        assert normalize_rate_limit_ip("::ffff:203.0.113.10") == "203.0.113.10"

        # 2. Dedicated revoked_jti_limiter is completely isolated from auth_failure_limiter.
        settings = _server_settings(tmp_path)
        app = create_app(settings)
        with TestClient(app, base_url="https://testserver") as client:
            assert app.state.revoked_jti_limiter is not app.state.auth_failure_limiter
            # Fill auth_failure_limiter to capacity with distinct IPs
            app.state.revoked_jti_limiter.allow("revoked_jti:victim-jti", max_requests=1)
            for i in range(50):
                app.state.auth_failure_limiter.allow(f"auth_failure:198.51.100.{i}")
            # victim-jti in revoked_jti_limiter MUST still be blocked (never evicted)!
            allowed, _ = app.state.revoked_jti_limiter.check(
                "revoked_jti:victim-jti", max_requests=1
            )
            assert allowed is False
            _ = client

        # 3. Bounded eviction keeps len <= max_keys without scanning entire huge map.
        now = [100.0]
        rl = RateLimiter(max_requests=5, window_seconds=10.0, max_keys=100, clock=lambda: now[0])
        for i in range(100):
            rl.allow(f"k-{i}")
        now[0] = 200.0  # all expired
        rl.allow("k-new")
        assert len(rl) <= 100

    def test_f19_revoked_admin_session_persists_across_coordinator_restart(
        self, tmp_path: Path
    ) -> None:
        settings = _server_settings(tmp_path)
        app1 = create_app(settings)
        with TestClient(app1, base_url="https://testserver") as client1:
            admin_hdr = _admin_login(client1)
            cookie_val = client1.cookies.get("ph_admin")
            assert cookie_val
            # Sanity check: raw Cookie header authenticates cleanly BEFORE logout.
            r_pre = client1.get(
                f"{ROUTE_ADMIN_API_PREFIX}/auth/me",
                headers={"Cookie": f"ph_admin={cookie_val}"},
            )
            assert r_pre.status_code == 200
            # Logout revokes the admin cookie JTI and persists it to SQLite.
            r_out = client1.post(f"{ROUTE_ADMIN_API_PREFIX}/auth/logout", headers=admin_hdr)
            assert r_out.status_code == 200

        # Restart Coordinator with a brand-new FastAPI app sharing the same storage_dir.
        app2 = create_app(settings)
        with TestClient(app2, base_url="https://testserver") as client2:
            r_me = client2.get(
                f"{ROUTE_ADMIN_API_PREFIX}/auth/me",
                headers={"Cookie": f"ph_admin={cookie_val}"},
            )
            assert r_me.status_code == 401, r_me.text


class TestTask8EdgeAndSupplyChainHardening:
    """Wave 3 Task 8: NV-02 frp CA pin, NV-03 loopback proxy guard, F-20 & NV-04."""

    def test_nv02_frp_requires_trusted_ca_by_default_and_allows_explicit_opt_out(
        self, tmp_path: Path
    ) -> None:
        from peerhost.client.config import ClientSettings
        from peerhost.client.tunnel import ClientTunnelManager

        world_dir = tmp_path / "world"
        world_dir.mkdir()
        cache_dir = tmp_path / "cache"
        cache_dir.mkdir()
        fake_frpc = tmp_path / "frpc"
        fake_frpc.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")

        cs = ClientSettings(server_url="https://coord.example.com", base_dir=tmp_path)
        assert cs.frp_require_trusted_ca is True

        # Default frp_require_trusted_ca=True MUST refuse launching frpc without a CA file.
        mgr_no_ca = ClientTunnelManager(
            world_dir,
            cache_dir=cache_dir,
            provider="frp",
            binary_path=fake_frpc,
            server_addr="vps.example.com:7000",
            auth_token="shared-token",
            trusted_ca_file=None,
        )
        with pytest.raises(ValueError, match="frp_tls_trusted_ca_file"):
            mgr_no_ca._prepare_provider_host_command(
                fake_frpc,
                host_id="h1",
                epoch=1,
                slot_port=25600,
                local_game_port=25565,
            )

        # Supplying a valid CA file outside world_dir succeeds.
        ca_file = tmp_path / "ca.crt"
        ca_file.write_text("-----BEGIN CERTIFICATE-----\nTEST\n-----END CERTIFICATE-----\n")
        mgr_with_ca = ClientTunnelManager(
            world_dir,
            cache_dir=cache_dir,
            provider="frp",
            binary_path=fake_frpc,
            server_addr="vps.example.com:7000",
            auth_token="shared-token",
            trusted_ca_file=ca_file,
        )
        _, _, _, cfg_ca, _ = mgr_with_ca._prepare_provider_host_command(
            fake_frpc,
            host_id="h1",
            epoch=1,
            slot_port=25600,
            local_game_port=25565,
        )
        assert cfg_ca is not None
        cfg_ca.unlink(missing_ok=True)

        # Explicit opt-out permits legacy unverified TLS for local testing.
        mgr_opt_out = ClientTunnelManager(
            world_dir,
            cache_dir=cache_dir,
            provider="frp",
            binary_path=fake_frpc,
            server_addr="vps.example.com:7000",
            auth_token="shared-token",
            trusted_ca_file=None,
            frp_require_trusted_ca=False,
        )
        _, _, _, cfg_opt, _ = mgr_opt_out._prepare_provider_host_command(
            fake_frpc,
            host_id="h1",
            epoch=1,
            slot_port=25600,
            local_game_port=25565,
        )
        assert cfg_opt is not None
        cfg_opt.unlink(missing_ok=True)

    @pytest.mark.asyncio
    async def test_nv03_proxy_online_mode_false_requires_loopback_server_ip(
        self, tmp_path: Path
    ) -> None:
        from peerhost.client.game_server import (
            CommandValidationError,
            GameServerManager,
            validate_server_properties_for_proxy,
        )
        from peerhost.shared.protocol import WorldSyncConfigResponse

        world_dir = tmp_path / "world"
        world_dir.mkdir()
        (world_dir / "server.jar").write_bytes(b"PK\x03\x04fakejar")

        # Unsafe: online-mode=false with blank or wildcard server-ip under proxy_enabled=True
        for unsafe_ip in ("", "0.0.0.0", "192.168.1.50"):  # noqa: S104
            (world_dir / "server.properties").write_text(
                f"online-mode=false\nserver-ip={unsafe_ip}\nserver-port=25565\n",
                encoding="utf-8",
            )
            with pytest.raises(CommandValidationError, match="server-ip"):
                validate_server_properties_for_proxy(world_dir, proxy_enabled=True)

        # GameServerManager.start() MUST enforce this guard before spawning java!
        (world_dir / "server.properties").write_text(
            "online-mode=false\nserver-ip=\nserver-port=25565\n",
            encoding="utf-8",
        )
        mgr = GameServerManager(world_dir)
        proxy_cfg = WorldSyncConfigResponse(
            restricted=[],
            ignored=[],
            readonly=[],
            proxy_enabled=True,
            server_jar="server.jar",
        )
        with pytest.raises(CommandValidationError, match="server-ip"):
            await mgr.start(proxy_cfg, java_executable="/usr/bin/java")

        # Safe cases: loopback IPs, online-mode=true, proxy_enabled=False, or explicit opt-out.
        for safe_ip in ("127.0.0.1", "::1", "localhost"):
            (world_dir / "server.properties").write_text(
                f"online-mode=false\nserver-ip={safe_ip}\n",
                encoding="utf-8",
            )
            validate_server_properties_for_proxy(world_dir, proxy_enabled=True)

        (world_dir / "server.properties").write_text(
            "online-mode=true\nserver-ip=\n",
            encoding="utf-8",
        )
        validate_server_properties_for_proxy(world_dir, proxy_enabled=True)

        (world_dir / "server.properties").write_text(
            "online-mode=false\nserver-ip=0.0.0.0\n",
            encoding="utf-8",
        )
        validate_server_properties_for_proxy(world_dir, proxy_enabled=False)
        validate_server_properties_for_proxy(
            world_dir, proxy_enabled=True, allow_non_loopback=True
        )

    def test_f20_and_nv04_setup_pins_launcher_sha256_and_warns_on_insecure_modes(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        import logging

        from peerhost.setup.crypto import generate_secrets
        from peerhost.setup.models import SetupPlan
        from peerhost.setup.render import (
            compute_launcher_sha256,
            render_launcher_config_payload,
            write_setup_files,
        )
        from peerhost.shared.policy import DEFAULT_DISTRIBUTION_POLICY, DEFAULT_SYNC_POLICY

        # Setup repo_root with a real client_launcher/launcher.py file to hash-pin.
        repo_root = tmp_path / "repo"
        (repo_root / "client_launcher").mkdir(parents=True)
        launcher_bytes = b"print('peerhost-launcher-v3')\n"
        (repo_root / "client_launcher" / "launcher.py").write_bytes(launcher_bytes)
        expected_sha = sha256_bytes(launcher_bytes)
        assert compute_launcher_sha256(repo_root) == expected_sha

        lan_plan = SetupPlan(
            language="en",
            public_mode="lan",
            anti_kick=False,
            tunnel_provider="none",
            coordinator_runtime="manual",
            public_api_host="192.168.1.10",
            game_hostname="192.168.1.10",
            target_uid=os.getuid(),
            target_gid=os.getgid(),
        )
        secrets = generate_secrets(lan_plan)
        with caplog.at_level(logging.WARNING):
            rendered = write_setup_files(repo_root, lan_plan, secrets)

        # F-20: onboarding launcher.json is generated with pinned launcher_sha256!
        launcher_json_path = rendered.onboarding_dir / "launcher.json"
        assert launcher_json_path.is_file()
        launcher_cfg = json.loads(launcher_json_path.read_text(encoding="utf-8"))
        assert launcher_cfg["launcher_sha256"] == expected_sha
        assert launcher_cfg["require_pinned_launcher_hash"] is True

        # Optional get_pip_sha256 pinning sets require_pinned_runtime_hashes=True.
        pip_sha = "a" * 64
        pinned_payload = render_launcher_config_payload(
            lan_plan, repo_root, get_pip_sha256=pip_sha
        )
        assert pinned_payload["get_pip_sha256"] == pip_sha
        assert pinned_payload["require_pinned_runtime_hashes"] is True

        # Policy blocks launcher.json and participant-settings.json from sync/dist leaks.
        for secret_file in ("launcher.json", "participant-settings.json"):
            assert DEFAULT_SYNC_POLICY.can_upload(secret_file)[0] is False
            assert DEFAULT_DISTRIBUTION_POLICY.is_allowed(secret_file) is False

        # NV-04: public_mode="lan" emits SECURITY WARNING in logs & CONNECT_GUIDE.txt.
        assert any("SECURITY WARNING" in rec.getMessage() for rec in caplog.records)
        guide_text = rendered.guide_path.read_text(encoding="utf-8")
        assert "HTTP" in guide_text and "WARNING" in guide_text.upper()

        # NV-04: ServerSettings.validate_runtime() warns loudly on allow_anonymous_read=True.
        caplog.clear()
        anon_settings = _server_settings(tmp_path / "anon", allow_anonymous_read=True)
        with caplog.at_level(logging.WARNING):
            anon_settings.validate_runtime()
        assert any(
            "SECURITY WARNING" in rec.getMessage() and "ALLOW_ANONYMOUS_READ" in rec.getMessage()
            for rec in caplog.records
        )




