"""TDD security hardening tests covering Waves 1-3 (F-01..F-21, NV-01..NV-04)."""

from __future__ import annotations

import json
import uuid
from collections.abc import AsyncIterator, Sequence
from pathlib import Path
from typing import Any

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

            # 3. Offline-now player resolved from usercache.json -> uses real UUIDv4!
            ok_cached = client.post(
                f"{ROUTE_ADMIN_API_PREFIX}/players/banned-players",
                json={"name": "CachedGriefer", "reason": "grief"},
                headers=hdr,
            )
            assert ok_cached.status_code == 200, ok_cached.text
            by_name = {e["name"]: e["uuid"] for e in ok_cached.json()["entries"]}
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

