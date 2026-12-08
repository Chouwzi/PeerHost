"""Cross-stack v3 end-to-end integration tests wiring real client and server stacks.

Tests real :class:`HttpxCoordinatorAdapter`, :class:`SnapshotManager`, :class:`SyncEngine`,
:class:`WsControlClient`, and :class:`ClientApp` against :func:`peerhost.server.app.create_app`
using isolated ``tmp_path`` directories (zero writes to repository ``app/storage``).
"""

from __future__ import annotations

import asyncio
import contextlib
import io
import json
import socket
import time
from collections.abc import AsyncIterator, Mapping, Sequence
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import httpx
import pytest
import uvicorn
from fastapi import FastAPI
from rich.console import Console

from peerhost.client.api_client import (
    EpochStaleError,
    HttpxCoordinatorAdapter,
)
from peerhost.client.app import ClientApp
from peerhost.client.config import ClientSettings
from peerhost.client.snapshot import SnapshotManager
from peerhost.client.sync import SyncEngine
from peerhost.client.ui import ClientUI
from peerhost.client.ws_control import WsControlClient
from peerhost.server.app import create_app
from peerhost.server.config import ServerSettings
from peerhost.shared.anvil import (
    COMPRESSION_LZ4,
    COMPRESSION_ZLIB,
    ChunkSlot,
    assemble_mca,
    slots_from_sparse,
    split_mca_chunks,
)
from peerhost.shared.files import EMPTY_BLAKE3, blake3_bytes
from peerhost.shared.paths import default_repo_root
from peerhost.shared.protocol import (
    API_KEY_HEADER,
    CSRF_HEADER,
    EPOCH_HEADER,
    PeerMetricsReport,
    WorldSyncConfigResponse,
)

E2E_SECRET_KEY: str = "9a8b7c6d5e4f30219a8b7c6d5e4f30219a8b7c6d5e4f30219a8b7c6d5e4f3021"
E2E_API_KEY: str = "peerhost-v3-e2e-api-key-abcdef1234567890"
E2E_ADMIN_KEY: str = "peerhost-v3-e2e-admin-key-zyxwvu9876543210"
REPO_ROOT: Path = default_repo_root()


def _build_v3_settings(storage_dir: Path, *, admin_key: str = E2E_ADMIN_KEY) -> ServerSettings:
    return ServerSettings(
        secret_key=E2E_SECRET_KEY,
        api_key=E2E_API_KEY,
        admin_key=admin_key,
        require_api_key=True,
        allow_anonymous_read=False,
        heartbeat_interval=10,
        lock_timeout=60,
        max_upload_bytes=8 * 1024 * 1024,
        rate_limit_requests=600,
        rate_limit_window_seconds=60,
        repo_root=REPO_ROOT,
        storage_dir=storage_dir,
        world_dir=storage_dir / "world_data",
        meta_dir=storage_dir / "meta",
        blobs_dir=storage_dir / "blobs",
        tunnel_dir=storage_dir / "server_tunnel",
        enable_tunnel=False,
        enable_docs=False,
        ws_heartbeat_interval=0.5,
        ws_lease_timeout=5.0,
    )


@asynccontextmanager
async def _running_asgi_server(
    storage_dir: Path,
    *,
    admin_key: str = E2E_ADMIN_KEY,
) -> AsyncIterator[tuple[FastAPI, ServerSettings]]:
    settings = _build_v3_settings(storage_dir, admin_key=admin_key)
    app = create_app(settings)
    async with app.router.lifespan_context(app):
        yield app, settings


@asynccontextmanager
async def _running_loopback_server(
    storage_dir: Path,
    *,
    admin_key: str = E2E_ADMIN_KEY,
) -> AsyncIterator[tuple[str, FastAPI, ServerSettings]]:
    """Run ``create_app`` on an ephemeral ``127.0.0.1`` TCP port on the active event loop."""
    settings = _build_v3_settings(storage_dir, admin_key=admin_key)
    app = create_app(settings)
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    port = int(sock.getsockname()[1])
    sock.listen(128)
    sock.setblocking(False)

    config = uvicorn.Config(
        app,
        host="127.0.0.1",
        port=port,
        log_level="warning",
        access_log=False,
        lifespan="on",
    )
    server = uvicorn.Server(config)
    serve_task = asyncio.create_task(server.serve(sockets=[sock]))
    base_url = f"http://127.0.0.1:{port}"
    try:
        deadline = time.monotonic() + 10.0
        async with httpx.AsyncClient(base_url=base_url, timeout=2.0) as probe:
            while time.monotonic() < deadline:
                if serve_task.done():
                    exc = serve_task.exception()
                    raise RuntimeError(f"Loopback uvicorn exited early: {exc}")
                try:
                    resp = await probe.get("/health")
                    if resp.status_code == 200:
                        break
                except httpx.HTTPError:
                    await asyncio.sleep(0.03)
            else:
                raise TimeoutError("Timed out waiting for ephemeral loopback server /health")
        yield base_url, app, settings
    finally:
        server.should_exit = True
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(serve_task, timeout=10.0)
        if not serve_task.done():
            serve_task.cancel()
            await asyncio.gather(serve_task, return_exceptions=True)
        with contextlib.suppress(OSError):
            sock.close()


def _make_asgi_adapter(
    app: FastAPI,
    *,
    api_key: str = E2E_API_KEY,
    client_port: int = 51000,
) -> HttpxCoordinatorAdapter:
    return HttpxCoordinatorAdapter(
        "http://localhost:8000",
        api_key=api_key,
        use_http2=False,
        transport=httpx.ASGITransport(app=app, client=("127.0.0.1", client_port)),
    )


def _make_mca(slot_payloads: dict[int, tuple[int, int, bytes]]) -> bytes:
    """Build a valid compacted Anvil ``.mca`` region file."""
    sparse: list[ChunkSlot] = []
    blobs: dict[str, bytes] = {}
    for idx, (comp_type, ts, payload) in sorted(slot_payloads.items()):
        digest = blake3_bytes(payload) if payload else EMPTY_BLAKE3
        blobs[digest] = payload
        sparse.append(
            ChunkSlot(
                slot_idx=idx,
                compression_type=comp_type,
                timestamp=ts,
                blob_hash=digest,
                payload_size=len(payload),
            )
        )
    return assemble_mca(slots_from_sparse(sparse), lambda h: blobs[h])


def _make_ui() -> ClientUI:
    return ClientUI(console=Console(file=io.StringIO(), force_terminal=False, no_color=True))


class _FakeGameServer:
    """In-process game server stub avoiding a real Java/Minecraft subprocess in E2E."""

    def __init__(self, world_dir: Path) -> None:
        self.world_dir = world_dir
        self._runtime_dir = world_dir.parent / "runtime"
        self._running = False
        self.commands: list[str] = []

    def is_running(self) -> bool:
        return self._running

    async def start(
        self,
        config: WorldSyncConfigResponse,
        *,
        java_executable: str | None = None,
        extra_jvm_flags: Sequence[str] = (),
        extra_env: Mapping[str, str] | None = None,
    ) -> bool:
        del config, java_executable, extra_jvm_flags, extra_env
        self._running = True
        return True

    async def stop(self, *, save_timeout: float = 15.0, exit_timeout: float = 15.0) -> None:
        del save_timeout, exit_timeout
        self._running = False

    async def send_command(self, command: str) -> bool:
        self.commands.append(command)
        return True

    async def save_off(self) -> bool:
        return True

    async def save_on(self) -> bool:
        return True

    async def flush_save_via_stdin(self, timeout: float = 30.0) -> bool:
        del timeout
        return True

    def force_kill_sync(self) -> None:
        self._running = False


async def _wait_until(
    predicate: Any,
    *,
    timeout: float = 8.0,
    interval: float = 0.05,
    desc: str = "condition",
) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        val = predicate()
        if asyncio.iscoroutine(val):
            val = await val
        if val:
            return
        await asyncio.sleep(interval)
    raise AssertionError(f"Timed out waiting for {desc} after {timeout}s.")


async def _admin_login(
    client: httpx.AsyncClient,
    origin: str,
    *,
    admin_key: str = E2E_ADMIN_KEY,
) -> dict[str, str]:
    resp = await client.post(
        "/admin/api/auth/login",
        json={"admin_key": admin_key},
        headers={
            "Origin": origin,
            "Sec-Fetch-Site": "same-origin",
            "Content-Type": "application/json",
        },
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["authenticated"] is True
    csrf_token = str(body["csrf_token"])
    return {
        "Origin": origin,
        "Sec-Fetch-Site": "same-origin",
        "Content-Type": "application/json",
        CSRF_HEADER: csrf_token,
    }


# ---------------------------------------------------------------------------
# 1. Phase 1 Realtime Anvil .mca Delta Sync, Cold Clone & Legacy Delete
# ---------------------------------------------------------------------------


async def test_e2e_v3_anvil_delta_sync_cold_clone_and_delete_roundtrip(tmp_path: Path) -> None:
    """Real Host A -> SnapshotStore -> Standby B delta reuse -> Peer C cold archive -> DELETE."""
    storage_dir = tmp_path / "server_storage"
    world_a = tmp_path / "host_a" / "world"
    cache_a = tmp_path / "host_a" / "cache"
    world_b = tmp_path / "standby_b" / "world"
    cache_b = tmp_path / "standby_b" / "cache"
    world_c = tmp_path / "cold_c" / "world"
    cache_c = tmp_path / "cold_c" / "cache"
    world_a.mkdir(parents=True)

    chunk_0 = b"chunk-slot-0-zlib-immutable-" * 60
    chunk_1 = b"chunk-slot-1-zlib-immutable-" * 60
    chunk_2_v1 = b"chunk-slot-2-zlib-v1-before-" * 60
    chunk_2_v2 = b"chunk-slot-2-zlib-v2-mutated" * 60
    chunk_3 = b"LZ4Block-slot-3-immutable---" * 60
    mca_v1 = _make_mca(
        {
            0: (COMPRESSION_ZLIB, 1000, chunk_0),
            1: (COMPRESSION_ZLIB, 1001, chunk_1),
            2: (COMPRESSION_ZLIB, 1002, chunk_2_v1),
            3: (COMPRESSION_LZ4, 1003, chunk_3),
        }
    )
    player_rel = "playerdata/550e8400-e29b-41d4-a716-446655440000.dat"
    initial_files: dict[str, bytes] = {
        "region/r.0.0.mca": mca_v1,
        "level.dat": b"level-nbt-v1" * 16,
        player_rel: b"player-nbt-v1" * 12,
        "config/app-settings.json": json.dumps({"difficulty": "hard", "view": 12}).encode("utf-8"),
        "data/removable.dat": b"delete-me-in-rev-2",
    }
    for rel, content in initial_files.items():
        dst = world_a / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(content)

    # Protected & ignored local files on Standby B that mirror snapshot sync must NEVER delete.
    protected_b: dict[str, bytes] = {
        "server.properties": b"motd=local-standby\n",
        "libraries/paper-api.jar": b"readonly-jar",
        "logs/latest.log": b"ignored-log\n",
        "options.txt": b"lang:en_us\n",
        "rathole.toml": b"secret = 'keep'\n",
    }
    for rel, content in protected_b.items():
        dst = world_b / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(content)

    async with (
        _running_asgi_server(storage_dir) as (app, _settings),
        _make_asgi_adapter(app, client_port=51001) as adapter_a,
        _make_asgi_adapter(app, client_port=51002) as adapter_b,
        _make_asgi_adapter(app, client_port=51003) as adapter_c,
    ):
        config = await adapter_a.get_world_config()
        assert config.protocol_version == 3
        assert config.delta_sync_enabled is True

        # Host A claims session (epoch 1) and commits snapshot rev 1.
        claim_a = await adapter_a.claim_session("host-a")
        assert claim_a.host_epoch == 1

        snap_a = SnapshotManager(
            world_a,
            cache_a,
            adapter_a,
            snapshot_disk_margin_mb=0,
            clock=lambda: 5000.0,
        )
        res1 = await snap_a.take_snapshot(
            claim_a.token,
            expected_epoch=claim_a.host_epoch,
            note="rev-1-initial",
        )
        assert res1.committed is True
        assert res1.summary is not None
        assert res1.summary.rev == 1

        # Standby B pulls rev 1 via delta snapshot sync -> byte-identical files.
        engine_b = SyncEngine(adapter_b, world_b, retry_base_delay_seconds=0.0)
        rep_b1 = await engine_b.sync_from_snapshot(
            config=config,
            mirror=True,
            cold_clone_fallback=False,
            cache_dir=cache_b,
        )
        assert rep_b1.success is True
        assert engine_b.last_snapshot_rev == 1
        for rel, expected in initial_files.items():
            assert (world_b / rel).read_bytes() == expected

        # Spy on Host A's find_missing_blobs & upload_blob_batch during rev 2 commit.
        uploaded_hashes_rev2: list[str] = []
        missing_queries_rev2: list[list[str]] = []
        orig_find_missing = adapter_a.find_missing_blobs
        orig_upload_batch = adapter_a.upload_blob_batch

        async def _spy_find_missing(hashes: Sequence[str], token: str) -> Any:
            missing_queries_rev2.append(list(hashes))
            return await orig_find_missing(hashes, token)

        async def _spy_upload_batch(
            items: Any,
            token: str,
            *,
            expected_epoch: int | None = None,
        ) -> Any:
            materialized = list(items)
            uploaded_hashes_rev2.extend(h for h, _, _ in materialized)
            return await orig_upload_batch(materialized, token, expected_epoch=expected_epoch)

        adapter_a.find_missing_blobs = _spy_find_missing  # type: ignore[method-assign]
        adapter_a.upload_blob_batch = _spy_upload_batch  # type: ignore[method-assign]

        # Host A mutates ONLY slot 2 of .mca + deletes removable.dat + adds added.dat.
        mca_v2 = _make_mca(
            {
                0: (COMPRESSION_ZLIB, 1000, chunk_0),
                1: (COMPRESSION_ZLIB, 1001, chunk_1),
                2: (COMPRESSION_ZLIB, 2002, chunk_2_v2),
                3: (COMPRESSION_LZ4, 1003, chunk_3),
            }
        )
        (world_a / "region" / "r.0.0.mca").write_bytes(mca_v2)
        (world_a / "data" / "removable.dat").unlink()
        added_bytes = b"brand-new-file-rev-2"
        (world_a / "data" / "added.dat").write_bytes(added_bytes)

        res2 = await snap_a.take_snapshot(
            claim_a.token,
            expected_epoch=claim_a.host_epoch,
            note="rev-2-single-chunk-delta",
        )
        assert res2.committed is True
        assert res2.summary is not None
        assert res2.summary.rev == 2
        assert res2.deleted_files == 1

        h_chunk_0 = blake3_bytes(chunk_0)
        h_chunk_1 = blake3_bytes(chunk_1)
        h_chunk_3 = blake3_bytes(chunk_3)
        h_chunk_2_v2 = blake3_bytes(chunk_2_v2)
        h_added = blake3_bytes(added_bytes)
        assert missing_queries_rev2
        assert set(uploaded_hashes_rev2) == {h_chunk_2_v2, h_added}
        assert h_chunk_0 not in uploaded_hashes_rev2
        assert h_chunk_1 not in uploaded_hashes_rev2
        assert h_chunk_3 not in uploaded_hashes_rev2

        # Standby B pulls rev 2 -> reuses unchanged local .mca chunks, fetches ONLY delta blobs!
        fetched_hashes_b2: list[str] = []
        orig_fetch_b = adapter_b.fetch_blob_batch

        async def _spy_fetch_b(
            hashes: Sequence[str],
            *,
            zstd_hashes: Sequence[str] = (),
            token: str | None = None,
        ) -> dict[str, bytes]:
            fetched_hashes_b2.extend(hashes)
            return await orig_fetch_b(hashes, zstd_hashes=zstd_hashes, token=token)

        adapter_b.fetch_blob_batch = _spy_fetch_b  # type: ignore[method-assign]
        rep_b2 = await engine_b.sync_from_snapshot(
            config=config,
            mirror=True,
            cold_clone_fallback=False,
            cache_dir=cache_b,
        )
        assert rep_b2.success is True
        assert engine_b.last_snapshot_rev == 2
        assert set(fetched_hashes_b2) == {h_chunk_2_v2, h_added}
        assert (world_b / "region" / "r.0.0.mca").read_bytes() == mca_v2
        assert (world_b / "data" / "added.dat").read_bytes() == added_bytes
        assert not (world_b / "data" / "removable.dat").exists()
        for rel, expected in protected_b.items():
            assert (world_b / rel).read_bytes() == expected

        # Verify lossless Anvil round-trip on Standby B.
        split_b = split_mca_chunks((world_b / "region" / "r.0.0.mca").read_bytes())
        assert split_b.blobs[h_chunk_0] == chunk_0
        assert split_b.blobs[h_chunk_1] == chunk_1
        assert split_b.blobs[h_chunk_2_v2] == chunk_2_v2
        assert split_b.blobs[h_chunk_3] == chunk_3

        # Fresh Peer C cold-clones rev 2 via streaming zstd tar archive.
        c_blob_fetches = 0
        orig_fetch_c = adapter_c.fetch_blob_batch

        async def _spy_fetch_c(*args: Any, **kwargs: Any) -> dict[str, bytes]:
            nonlocal c_blob_fetches
            c_blob_fetches += 1
            return await orig_fetch_c(*args, **kwargs)

        adapter_c.fetch_blob_batch = _spy_fetch_c  # type: ignore[method-assign]
        engine_c = SyncEngine(adapter_c, world_c, retry_base_delay_seconds=0.0)
        rep_c = await engine_c.sync_from_snapshot(
            config=config,
            cold_clone_fallback=True,
            cache_dir=cache_c,
        )
        assert rep_c.success is True
        assert c_blob_fetches == 0
        assert (world_c / "region" / "r.0.0.mca").read_bytes() == mca_v2
        assert (world_c / "level.dat").read_bytes() == initial_files["level.dat"]
        assert (world_c / player_rel).read_bytes() == initial_files[player_rel]
        assert (world_c / "config" / "app-settings.json").read_bytes() == initial_files[
            "config/app-settings.json"
        ]
        assert (world_c / "data" / "added.dat").read_bytes() == added_bytes
        assert not (world_c / "data" / "removable.dat").exists()

        # Legacy DELETE /world/files/{path} round-trip with expected_epoch.
        legacy_file = world_a / "data" / "legacy.dat"
        legacy_file.write_bytes(b"legacy-v2-payload")
        engine_a = SyncEngine(
            adapter_a,
            world_a,
            expected_epoch=claim_a.host_epoch,
            retry_base_delay_seconds=0.0,
        )
        assert await engine_a.upload_file("data/legacy.dat", claim_a.token) is True
        manifest_before = await adapter_a.get_world_manifest()
        assert any(e.path == "data/legacy.dat" for e in manifest_before.files)

        legacy_file.unlink()
        assert await engine_a.delete_file("data/legacy.dat", claim_a.token) is True
        manifest_after = await adapter_a.get_world_manifest()
        assert all(e.path != "data/legacy.dat" for e in manifest_after.files)


# ---------------------------------------------------------------------------
# 2. Phase 2 Epoch Fencing, Split-Brain Prevention & Startup Epoch Seeding
# ---------------------------------------------------------------------------


async def test_e2e_v3_epoch_fencing_split_brain_and_restart_epoch_seed(tmp_path: Path) -> None:
    """Zombie Host A writes fail 409 EPOCH_STALE with outbox backup; restart preserves epoch."""
    storage_dir = tmp_path / "server_storage"
    world_a = tmp_path / "host_a" / "world"
    cache_a = tmp_path / "host_a" / "cache"
    world_b = tmp_path / "host_b" / "world"
    cache_b = tmp_path / "host_b" / "cache"
    world_a.mkdir(parents=True)
    world_b.mkdir(parents=True)

    (world_a / "level.dat").write_bytes(b"epoch-1-state")

    async with (
        _running_asgi_server(storage_dir) as (app, settings),
        _make_asgi_adapter(app, client_port=51101) as adapter_a,
        _make_asgi_adapter(app, client_port=51102) as adapter_b,
    ):
        claim_a = await adapter_a.claim_session("host-a")
        assert claim_a.host_epoch == 1
        snap_a = SnapshotManager(
            world_a,
            cache_a,
            adapter_a,
            snapshot_disk_margin_mb=0,
        )
        r1 = await snap_a.take_snapshot(claim_a.token, expected_epoch=1, note="e1")
        assert r1.committed is True and r1.summary is not None and r1.summary.rev == 1

        # Host A releases; Host B claims epoch 2 and commits rev 2.
        await adapter_a.release_session(claim_a.token)
        claim_b = await adapter_b.claim_session("host-b")
        assert claim_b.host_epoch == 2

        (world_b / "level.dat").write_bytes(b"epoch-2-authoritative")
        snap_b = SnapshotManager(
            world_b,
            cache_b,
            adapter_b,
            snapshot_disk_margin_mb=0,
            base_rev=1,
        )
        r2 = await snap_b.take_snapshot(claim_b.token, expected_epoch=2, note="e2")
        assert r2.committed is True and r2.summary is not None and r2.summary.rev == 2

        # Zombie Host A attempts upload_world_file with stale expected_epoch=1 -> 409 EPOCH_STALE.
        zombie_file = world_a / "level.dat"
        zombie_file.write_bytes(b"zombie-epoch-1-split-brain")
        engine_a = SyncEngine(
            adapter_a,
            world_a,
            expected_epoch=1,
            upload_max_retries=3,
            retry_base_delay_seconds=0.0,
        )
        with pytest.raises(EpochStaleError) as exc_upload:
            await engine_a.upload_file("level.dat", claim_a.token, expected_epoch=1)
        assert exc_upload.value.status_code == 409
        assert exc_upload.value.current_epoch == 2
        assert engine_a.epoch_halted is True

        # Zombie Host A attempts POST /world/blobs/batch with expected_epoch=1 -> 409 EPOCH_STALE.
        stale_blob = b"zombie-blob-payload"
        with pytest.raises(EpochStaleError) as exc_batch:
            await adapter_a.upload_blob_batch(
                [(blake3_bytes(stale_blob), stale_blob, False)],
                claim_a.token,
                expected_epoch=1,
            )
        assert exc_batch.value.status_code == 409
        assert exc_batch.value.current_epoch == 2

        # Zombie Host A attempts SnapshotManager.take_snapshot with expected_epoch=1:
        # must fail with EpochStaleError AND preserve staged outbox under conflict_backups/epoch-1-*
        with pytest.raises(EpochStaleError) as exc_snap:
            await snap_a.take_snapshot(claim_a.token, expected_epoch=1, force=True)
        assert exc_snap.value.status_code == 409
        assert exc_snap.value.current_epoch == 2
        backups = sorted((cache_a / "conflict_backups").glob("epoch-1-*"))
        assert len(backups) == 1
        assert (backups[0] / "manifest.json").is_file()

        # Verify authoritative snapshot rev 2 remained untouched.
        latest, _ = await adapter_b.get_snapshot()
        assert latest is not None
        assert latest.summary.rev == 2
        assert latest.summary.host_epoch == 2

        session_file = settings.meta_dir / "session.json"
        assert session_file.is_file()

    # Delete session.json and restart create_app -> seed_min_epoch(snapshots.max_epoch()) keeps >=2.
    session_file.unlink()
    assert not session_file.exists()

    async with (
        _running_asgi_server(storage_dir) as (app2, _settings2),
        httpx.AsyncClient(
            base_url="http://localhost:8000",
            headers={API_KEY_HEADER: E2E_API_KEY},
            transport=httpx.ASGITransport(app=app2, client=("127.0.0.1", 51103)),
        ) as raw_client,
        _make_asgi_adapter(app2, client_port=51104) as adapter_c,
    ):
        status_resp = await raw_client.get("/world/session")
        assert status_resp.status_code == 200
        # Exact 2-key v2 JSON compatibility + X-PeerHost-Epoch header.
        assert status_resp.json() == {"is_locked": False, "host_id": None}
        assert int(status_resp.headers[EPOCH_HEADER]) >= 2

        claim_c = await adapter_c.claim_session("host-c")
        assert claim_c.host_epoch >= 3


# ---------------------------------------------------------------------------
# 3. Phase 2 WS Control, Election, Graceful Handoff & Remote Console Gate
# ---------------------------------------------------------------------------


async def test_e2e_v3_ws_control_election_handoff_and_remote_console(tmp_path: Path) -> None:
    """Real loopback WS control: ranking, graceful handoff A->B (claim before ack), console gate."""
    storage_dir = tmp_path / "server_storage"

    async with _running_loopback_server(storage_dir) as (base_url, _app, _settings):
        settings_a = ClientSettings.load(
            base_dir=tmp_path / "peer_a",
            server_url=base_url,
            api_key=E2E_API_KEY,
            host_id="host-a",
            tunnel_provider="none",
            snapshot_disk_margin_mb=0,
            use_http2=False,
            allow_remote_console=False,
        )
        settings_b = ClientSettings.load(
            base_dir=tmp_path / "peer_b",
            server_url=base_url,
            api_key=E2E_API_KEY,
            host_id="host-b",
            tunnel_provider="none",
            snapshot_disk_margin_mb=0,
            use_http2=False,
            allow_remote_console=False,
        )
        settings_c = ClientSettings.load(
            base_dir=tmp_path / "peer_c",
            server_url=base_url,
            api_key=E2E_API_KEY,
            host_id="host-c",
            tunnel_provider="none",
            snapshot_disk_margin_mb=0,
            use_http2=False,
            allow_remote_console=True,
        )
        settings_a.watch_dir.mkdir(parents=True)
        settings_b.watch_dir.mkdir(parents=True)
        settings_c.watch_dir.mkdir(parents=True)
        (settings_a.watch_dir / "level.dat").write_bytes(b"world-from-host-a-before-handoff")

        gs_a = _FakeGameServer(settings_a.watch_dir)
        gs_b = _FakeGameServer(settings_b.watch_dir)
        gs_c = _FakeGameServer(settings_c.watch_dir)

        app_a = ClientApp(
            settings_a,
            game_server=gs_a,  # type: ignore[arg-type]
            ui=_make_ui(),
            cleanup_orphans_on_start=False,
        )
        app_b = ClientApp(
            settings_b,
            game_server=gs_b,  # type: ignore[arg-type]
            ui=_make_ui(),
            cleanup_orphans_on_start=False,
        )
        app_c = ClientApp(
            settings_c,
            game_server=gs_c,  # type: ignore[arg-type]
            ui=_make_ui(),
            cleanup_orphans_on_start=False,
        )

        # Deterministic eligible capability reports so election never depends on VM free RAM.
        metrics_a = PeerMetricsReport(
            opt_in_host=True,
            java_ready=True,
            ram_free_mb=8192,
            ram_total_mb=16384,
            disk_free_mb=20480,
            upload_mbps=60.0,
            uptime_seconds=600.0,
            crash_count_recent=0,
        )
        metrics_b = PeerMetricsReport(
            opt_in_host=True,
            java_ready=True,
            ram_free_mb=6144,
            ram_total_mb=16384,
            disk_free_mb=20480,
            upload_mbps=45.0,
            uptime_seconds=600.0,
            crash_count_recent=0,
        )

        ws_a = WsControlClient(
            base_url,
            "host-a",
            api_key=E2E_API_KEY,
            opt_in_host=True,
            java_ready=True,
            allow_remote_console=False,
            on_lease_lost=app_a._on_ws_lease_lost,
            on_prepare_standby=app_a._on_ws_prepare_standby,
            on_promote=app_a._on_ws_promote,
            on_handoff_drain=app_a._on_ws_handoff_drain,
            on_handoff_flush=app_a._on_ws_handoff_flush,
            on_epoch_stale=app_a._on_ws_epoch_stale,
            on_console_command=app_a._on_ws_console_command,
            metrics_provider=lambda: metrics_a,
        )
        ws_b = WsControlClient(
            base_url,
            "host-b",
            api_key=E2E_API_KEY,
            opt_in_host=True,
            java_ready=True,
            allow_remote_console=False,
            on_lease_lost=app_b._on_ws_lease_lost,
            on_prepare_standby=app_b._on_ws_prepare_standby,
            on_promote=app_b._on_ws_promote,
            on_handoff_drain=app_b._on_ws_handoff_drain,
            on_handoff_flush=app_b._on_ws_handoff_flush,
            on_epoch_stale=app_b._on_ws_epoch_stale,
            on_console_command=app_b._on_ws_console_command,
            metrics_provider=lambda: metrics_b,
        )
        app_a._ws_client = ws_a
        app_b._ws_client = ws_b

        try:
            await app_a._coordinator.open()
            await app_b._coordinator.open()
            assert await app_a.claim_host_session() is True
            assert app_a.host_epoch == 1
            assert await app_a.start_hosting_services() is True
            token_a = app_a._active_token
            assert token_a is not None

            # Connect both peers to real WS /world/ws/control.
            app_a.start_ws_control()
            app_b.start_ws_control()
            await _wait_until(lambda: ws_a.is_connected and ws_b.is_connected, desc="WS auth")
            await ws_a.send_metrics()
            await ws_b.send_metrics()

            async with httpx.AsyncClient(
                base_url=base_url,
                headers={API_KEY_HEADER: E2E_API_KEY},
                timeout=15.0,
            ) as http:
                peers_data: list[dict[str, Any]] = []

                async def _peers_ranked() -> bool:
                    nonlocal peers_data
                    r = await http.get("/world/session/peers")
                    if r.status_code != 200:
                        return False
                    peers_data = r.json()
                    by_id = {p["host_id"]: p for p in peers_data}
                    return (
                        "host-a" in by_id
                        and "host-b" in by_id
                        and by_id["host-a"]["role"] == "active"
                        and by_id["host-b"]["role"] == "standby"
                        and by_id["host-b"]["eligible"] is True
                    )

                await _wait_until(_peers_ranked, desc="election ranking host-a active / host-b #2")

                # Track exact ordering on Host B: claim_session MUST precede PROMOTING ack.
                b_order: list[str] = []
                orig_claim_b = app_b._coordinator.claim_session
                orig_ack_b = ws_b.send_handoff_ack

                async def _spy_claim_b(host_id: str) -> Any:
                    b_order.append("claim_session")
                    return await orig_claim_b(host_id)

                async def _spy_ack_b(phase: Any, **kwargs: Any) -> bool:
                    b_order.append(f"handoff_ack:{phase}:{kwargs.get('ok')}")
                    return await orig_ack_b(phase, **kwargs)

                app_b._coordinator.claim_session = _spy_claim_b  # type: ignore[method-assign]
                ws_b.send_handoff_ack = _spy_ack_b  # type: ignore[method-assign]

                # Add a fresh change on Host A right before handoff so FLUSHING commits it.
                (settings_a.watch_dir / "data").mkdir(exist_ok=True)
                (settings_a.watch_dir / "data" / "final-save.dat").write_bytes(b"zero-data-loss")

                # Initiate real coordinated handoff A -> B via POST /world/session/handoff.
                handoff_resp = await http.post(
                    "/world/session/handoff",
                    headers={"Authorization": f"Bearer {token_a}"},
                    json={
                        "target_host_id": "host-b",
                        "reason": "e2e-graceful-handoff",
                        "expected_epoch": 1,
                    },
                )
                assert handoff_resp.status_code == 200, handoff_resp.text
                handoff_state = handoff_resp.json()
                assert handoff_state["phase"] == "COMPLETE", handoff_state
                assert handoff_state["source_host_id"] == "host-a"
                assert handoff_state["target_host_id"] == "host-b"

                # Verify strict ordering (#127 note #3): claim before PROMOTING ack.
                assert "claim_session" in b_order
                assert "handoff_ack:PROMOTING:True" in b_order
                assert b_order.index("claim_session") < b_order.index("handoff_ack:PROMOTING:True")

                # Verify active session moved to host-b at epoch 2 with zero data loss.
                sess_resp = await http.get("/world/session")
                assert sess_resp.status_code == 200
                assert sess_resp.json() == {"is_locked": True, "host_id": "host-b"}
                assert int(sess_resp.headers[EPOCH_HEADER]) == 2
                assert app_b.host_epoch == 2
                assert (
                    settings_b.watch_dir / "data" / "final-save.dat"
                ).read_bytes() == b"zero-data-loss"
                assert app_a.hosting_lost.is_set() is True

                # Stop demoted Host A cleanly.
                await app_a.stop_hosting_services(offline_mode=False, skip_session_release=True)

                # Remote console MUST fail closed on Host B (allow_remote_console=False default).
                async with httpx.AsyncClient(base_url=base_url, timeout=15.0) as admin_http:
                    csrf_headers = await _admin_login(admin_http, base_url)
                    denied_resp = await admin_http.post(
                        "/admin/api/console/command",
                        json={"command": "list"},
                        headers=csrf_headers,
                    )
                    assert denied_resp.status_code in (400, 403, 502) or (
                        denied_resp.status_code == 200 and denied_resp.json().get("ok") is False
                    ), denied_resp.text
                    assert "remote_console_disabled" in denied_resp.text
                    assert gs_b.commands == []

                    # Release Host B; bring up Host C with allow_remote_console=True at epoch 3.
                    await app_b.stop()
                    await app_c._coordinator.open()
                    assert await app_c.claim_host_session() is True
                    assert app_c.host_epoch == 3
                    assert await app_c.start_hosting_services() is True
                    app_c.start_ws_control()
                    ws_c = app_c.ws_client
                    assert ws_c is not None
                    await _wait_until(lambda: ws_c.is_connected, desc="Host C WS auth")
                    # Wait briefly until WsHub processes first-frame auth frame for Host C.
                    await _wait_until(
                        lambda: _host_c_registered(http),
                        desc="Host C registered in WsHub",
                    )

                    ok_resp = await admin_http.post(
                        "/admin/api/console/command",
                        json={"command": "list"},
                        headers=csrf_headers,
                    )
                    assert ok_resp.status_code == 200, ok_resp.text
                    assert gs_c.commands == ["list"]

                    # Stale-epoch console_exec frame on Host C is rejected with epoch_mismatch.
                    captured_frames: list[dict[str, Any]] = []

                    class _CaptureSock:
                        async def send(self, msg: str) -> None:
                            captured_frames.append(json.loads(msg))

                        async def recv(self) -> str:
                            return ""

                        async def close(self, code: int = 1000, reason: str = "") -> None:
                            del code, reason

                    await ws_c.handle_server_message(
                        json.dumps(
                            {
                                "type": "console_exec",
                                "req_id": "stale-req-1",
                                "command": "say bad",
                                "epoch": 1,
                                "actor": "admin",
                            }
                        ),
                        socket=_CaptureSock(),
                    )
                    assert captured_frames[-1]["ok"] is False
                    assert captured_frames[-1]["error"] == "epoch_mismatch"
                    assert gs_c.commands == ["list"]
        finally:
            await app_c.stop()
            await app_b.stop()
            await app_a.stop()


async def _host_c_registered(http: httpx.AsyncClient) -> bool:
    resp = await http.get("/world/session/peers")
    if resp.status_code != 200:
        return False
    return any(p["host_id"] == "host-c" and p["role"] == "active" for p in resp.json())


# ---------------------------------------------------------------------------
# 4. Admin Mutation -> Manifest ETag Cache Invalidation -> Client Sync
# ---------------------------------------------------------------------------


async def test_e2e_v3_admin_file_mutation_invalidates_manifest_and_syncs_client(
    tmp_path: Path,
) -> None:
    """Admin PUT /admin/api/files/content invalidates ETag immediately for client sync."""
    storage_dir = tmp_path / "server_storage"
    world_dir = storage_dir / "world_data"
    world_dir.mkdir(parents=True)
    (world_dir / "server.properties").write_text(
        "motd=Initial MOTD\nmax-players=10\n", encoding="utf-8"
    )

    peer_world = tmp_path / "peer_world"
    origin = "http://localhost:8000"

    async with (
        _running_asgi_server(storage_dir) as (app, _settings),
        _make_asgi_adapter(app, client_port=51201) as peer_adapter,
        httpx.AsyncClient(
            base_url=origin,
            transport=httpx.ASGITransport(app=app, client=("127.0.0.1", 51202)),
        ) as admin_client,
    ):
        # Initial cached manifest & HTTP 304 confirmation.
        manifest_1, etag_1 = await peer_adapter.get_world_manifest_cached()
        assert manifest_1 is not None
        assert etag_1 is not None
        not_modified, etag_304 = await peer_adapter.get_world_manifest_cached(if_none_match=etag_1)
        assert not_modified is None
        assert etag_304 == etag_1

        engine = SyncEngine(peer_adapter, peer_world, retry_base_delay_seconds=0.0)
        rep1 = await engine.sync_from_server(await peer_adapter.get_world_config())
        assert rep1.success is True
        assert "Initial MOTD" in (peer_world / "server.properties").read_text(encoding="utf-8")

        # Admin login (cookie + CSRF + same-origin).
        csrf_headers = await _admin_login(admin_client, origin)

        # Reject non-empty rcon.password write (T1 security amendment #9).
        bad_rcon = await admin_client.put(
            "/admin/api/files/content",
            json={
                "path": "server.properties",
                "content": "motd=Updated\nrcon.password=leak-me\n",
            },
            headers=csrf_headers,
        )
        assert bad_rcon.status_code == 400

        # Valid admin edit updates server.properties and invalidates manifest ETag immediately.
        updated_text = "motd=Admin Updated v3\nmax-players=20\n"
        edit_resp = await admin_client.put(
            "/admin/api/files/content",
            json={"path": "server.properties", "content": updated_text},
            headers=csrf_headers,
        )
        assert edit_resp.status_code == 200, edit_resp.text

        manifest_2, etag_2 = await peer_adapter.get_world_manifest_cached(if_none_match=etag_1)
        assert manifest_2 is not None
        assert etag_2 is not None
        assert etag_2 != etag_1

        # Client sync immediately downloads the updated content.
        rep2 = await engine.sync_from_server()
        assert rep2.success is True
        assert rep2.downloaded == 1
        assert (peer_world / "server.properties").read_text(encoding="utf-8") == updated_text
