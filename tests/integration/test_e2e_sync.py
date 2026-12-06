"""End-to-end integration tests wiring real client adapters directly to the FastAPI server.

Connects :class:`HttpxCoordinatorAdapter` (with ``httpx.ASGITransport(app=app)``) and
:class:`SyncEngine` against :func:`peerhost.server.app.create_app` using isolated
``tmp_path`` directories so zero files are written to the repository's ``app/storage``.
"""

from __future__ import annotations

import ast
import io
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from pathlib import Path

import httpx
import pytest
from fastapi import FastAPI

from peerhost.client.api_client import (
    ForbiddenError,
    HttpxCoordinatorAdapter,
    UnauthorizedError,
)
from peerhost.client.sync import SyncEngine
from peerhost.server.app import create_app
from peerhost.server.config import ServerSettings
from peerhost.shared.files import StatCache, sha256_bytes, sha256_file
from peerhost.shared.paths import default_repo_root
from peerhost.shared.protocol import (
    API_KEY_HEADER,
    ROUTE_CLIENT_FILES,
    ROUTE_CLIENT_MANIFEST,
    ROUTE_LAUNCHER_SOURCE,
    ClientManifestResponse,
    encode_url_path,
)

E2E_SECRET_KEY: str = "1b2c3d4e5f60718293a4b5c6d7e8f9011b2c3d4e5f60718293a4b5c6d7e8f901"
E2E_API_KEY: str = "peerhost-e2e-api-key-1234567890abcdef"
REPO_ROOT: Path = default_repo_root()


def _build_isolated_settings(tmp_path: Path) -> ServerSettings:
    storage_dir = tmp_path / "server_storage"
    return ServerSettings(
        secret_key=E2E_SECRET_KEY,
        api_key=E2E_API_KEY,
        require_api_key=True,
        allow_anonymous_read=False,
        heartbeat_interval=10,
        lock_timeout=60,
        max_upload_bytes=2 * 1024 * 1024,
        rate_limit_requests=300,
        rate_limit_window_seconds=60,
        repo_root=REPO_ROOT,
        storage_dir=storage_dir,
        world_dir=storage_dir / "world_data",
        meta_dir=storage_dir / "meta",
        tunnel_dir=storage_dir / "server_tunnel",
        enable_tunnel=False,
        enable_docs=False,
    )


@asynccontextmanager
async def _running_server(tmp_path: Path) -> AsyncIterator[tuple[FastAPI, ServerSettings]]:
    settings = _build_isolated_settings(tmp_path)
    app = create_app(settings)
    async with app.router.lifespan_context(app):
        yield app, settings


def _make_adapter(app: FastAPI, *, api_key: str = E2E_API_KEY) -> HttpxCoordinatorAdapter:
    return HttpxCoordinatorAdapter(
        "http://localhost:8000",
        api_key=api_key,
        transport=httpx.ASGITransport(app=app, client=("127.0.0.1", 51000)),
    )


async def test_e2e_host_flow_claim_heartbeat_concurrent_upload_policy_and_release(
    tmp_path: Path,
) -> None:
    """Full Host flow: claim -> heartbeat -> scan_and_upload -> server 403 checks -> release."""
    host_world = tmp_path / "host_world"
    host_world.mkdir()

    expected_uploads: dict[str, bytes] = {
        "level.dat": b"minecraft-level-header-v1" * 100,
        "world..dat": b"double-dot-inside-filename-must-be-allowed",
        "my saves/region file #1.mca": b"chunk-payload-with-spaces-and-hash" * 64,
        "backup notes 2026.txt": b"notes with spaces\n",
        "region/r.0.0.mca": b"\x00\x01\x02\x03" * 2048,
        "region/r.-1.2.mca": b"\xfe\xed\xfa\xce" * 1024,
    }
    for rel_path, content in expected_uploads.items():
        dst = host_world / rel_path
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(content)

    # Local protected/ignored files that scan_and_upload must skip automatically.
    protected_local: dict[str, bytes] = {
        "server.properties": b"online-mode=true\n",
        "eula.txt": b"eula=true\n",
        "libraries/paper-api.jar": b"readonly-jar-bytes",
        "cloudflared-tunnel/cloudflared": b"readonly-binary",
        "session.lock": b"lock-bytes",
        "latest.log": b"ignored-log-line\n",
        "cert.pem": b"host-origin-cert",
    }
    for rel_path, content in protected_local.items():
        dst = host_world / rel_path
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(content)

    async with _running_server(tmp_path) as (app, settings), _make_adapter(app) as host_adapter:
        # 1. Fresh server is unlocked.
        initial_status = await host_adapter.get_session_status()
        assert initial_status.is_locked is False
        assert initial_status.host_id is None

        # 2. Claim exclusive session.
        claim = await host_adapter.claim_session("e2e-host-alpha")
        assert claim.token
        assert claim.heartbeat_interval == settings.heartbeat_interval
        assert claim.lock_timeout == settings.lock_timeout

        locked_status = await host_adapter.get_session_status()
        assert locked_status.is_locked is True
        assert locked_status.host_id == "e2e-host-alpha"

        # 3. Heartbeat extends active lease.
        hb = await host_adapter.heartbeat(claim.token)
        assert hb.host_id == "e2e-host-alpha"
        assert hb.timestamps.last_heartbeat is not None

        # 4. Fetch world config & run concurrent scan_and_upload.
        world_config = await host_adapter.get_world_config()
        engine = SyncEngine(host_adapter, host_world, sync_concurrency=4)
        engine.update_policy(world_config)

        report = await engine.scan_and_upload(claim.token)
        assert report.success is True
        assert report.failed == []
        assert report.uploaded == len(expected_uploads)
        assert report.skipped == len(protected_local)

        # Verify uploaded bytes and SHA-256 on server disk & manifest.
        server_world = settings.resolved_world_dir
        for rel_path, expected_bytes in expected_uploads.items():
            stored = server_world / rel_path
            assert stored.is_file(), f"Missing uploaded file on server: {rel_path}"
            assert sha256_file(stored) == sha256_bytes(expected_bytes)

        manifest = await host_adapter.get_world_manifest()
        manifest_map = {entry.path: entry for entry in manifest.files}
        assert set(manifest_map.keys()) == set(expected_uploads.keys())
        for rel_path, expected_bytes in expected_uploads.items():
            assert manifest_map[rel_path].hash == sha256_bytes(expected_bytes)
            assert manifest_map[rel_path].size == len(expected_bytes)

        # 5. Direct adapter uploads for readonly and restricted files are blocked server-side (403).
        probe_cases = [
            ("server.properties", host_world / "server.properties"),  # restricted
            ("OPS.JSON", host_world / "eula.txt"),  # restricted (case-folded)
            ("libraries/paper-api.jar", host_world / "libraries" / "paper-api.jar"),  # readonly
            (
                "cloudflared-tunnel/cloudflared",
                host_world / "cloudflared-tunnel" / "cloudflared",
            ),  # readonly
            ("cert.pem", host_world / "cert.pem"),  # host credential
        ]
        for rel_path, local_path in probe_cases:
            with pytest.raises(ForbiddenError) as exc_info:
                await host_adapter.upload_world_file(
                    rel_path,
                    local_path,
                    sha256_file(local_path),
                    claim.token,
                )
            assert exc_info.value.status_code == 403
            assert not (server_world / rel_path).exists()

        # 6. Release session cleanly; old token must immediately fail heartbeat with 401.
        await host_adapter.release_session(claim.token)
        released_status = await host_adapter.get_session_status()
        assert released_status.is_locked is False
        assert released_status.host_id is None

        with pytest.raises(UnauthorizedError):
            await host_adapter.heartbeat(claim.token)


async def test_e2e_participant_sync_verifies_sha256_and_skips_host_credentials(
    tmp_path: Path,
) -> None:
    """Full Participant flow: sync downloads verified files and never receives host credentials."""
    host_world = tmp_path / "host_world"
    participant_world = tmp_path / "participant_world"
    host_world.mkdir()
    participant_world.mkdir()

    world_files: dict[str, bytes] = {
        "level.dat": b"authoritative-level-data" * 50,
        "world..dat": b"double-dot-file-content",
        "dimensions/my nether/r.0.0.mca": b"nether-region-bytes" * 40,
    }
    for rel_path, content in world_files.items():
        dst = host_world / rel_path
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(content)

    # Seed participant stale + user_safe files to verify mirror mode end-to-end.
    (participant_world / "obsolete.dat").write_bytes(b"remove-on-mirror")
    (participant_world / "options.txt").write_text("renderDistance:12\n", encoding="utf-8")

    async with (
        _running_server(tmp_path) as (app, settings),
        _make_adapter(app) as host_adapter,
        _make_adapter(app) as participant_adapter,
    ):
        # Host uploads world files through the real API.
        claim = await host_adapter.claim_session("e2e-host-beta")
        host_cfg = await host_adapter.get_world_config()
        host_engine = SyncEngine(host_adapter, host_world, sync_concurrency=4)
        host_engine.update_policy(host_cfg)
        upload_report = await host_engine.scan_and_upload(claim.token)
        assert upload_report.success is True
        assert upload_report.uploaded == len(world_files)

        # Plant authoritative server-owned files (incl. nested mod config.yaml which is allowed in
        # manifests, unlike root config.yaml) plus sensitive host credentials in server world_dir.
        server_world = settings.resolved_world_dir
        server_owned_files = {
            "server.properties": b"motd=Authoritative\n",
            "plugins/SampleMod/config.yaml": b"difficulty: hard\n",
        }
        for rel_path, content in server_owned_files.items():
            dst = server_world / rel_path
            dst.parent.mkdir(parents=True, exist_ok=True)
            dst.write_bytes(content)

        planted_credentials = {
            "cert.pem": b"-----BEGIN CERTIFICATE-----\nSECRET\n-----END CERTIFICATE-----\n",
            "private.key": b"SECRET-PRIVATE-KEY",
            "config.yaml": b"tunnel: root-secret\n",
            "cloudflared-tunnel/config.yaml": b"tunnel: uuid\ncredentials-file: secret.json\n",
            "cloudflared-tunnel/abc-123.json": b'{"TunnelSecret":"super-secret"}\n',
        }
        for rel_path, secret_bytes in planted_credentials.items():
            cred_path = server_world / rel_path
            cred_path.parent.mkdir(parents=True, exist_ok=True)
            cred_path.write_bytes(secret_bytes)

        # Participant performs full sync (mirror=True).
        part_cache = StatCache()
        part_engine = SyncEngine(
            participant_adapter,
            participant_world,
            stat_cache=part_cache,
            sync_concurrency=4,
        )
        part_cfg = await participant_adapter.get_world_config()
        sync_report = await part_engine.sync_from_server(part_cfg, mirror=True)

        expected_downloaded = {**world_files, **server_owned_files}
        assert sync_report.success is True
        assert sync_report.failed == []
        assert sync_report.downloaded == len(expected_downloaded)
        assert sync_report.deleted == 1  # obsolete.dat pruned
        assert not (participant_world / "obsolete.dat").exists()
        assert (participant_world / "options.txt").read_text(encoding="utf-8") == (
            "renderDistance:12\n"
        )

        for rel_path, expected_bytes in expected_downloaded.items():
            local_file = participant_world / rel_path
            assert local_file.is_file()
            assert sha256_file(local_file) == sha256_bytes(expected_bytes)

        # Zero host credential files appear in manifest or participant directory,
        # and direct downloads are blocked with HTTP 403.
        manifest = await participant_adapter.get_world_manifest()
        manifest_paths = {e.path for e in manifest.files}
        for cred_rel in planted_credentials:
            assert cred_rel not in manifest_paths
            assert not (participant_world / cred_rel).exists()
            with pytest.raises(ForbiddenError) as dl_exc:
                await participant_adapter.download_world_file(cred_rel, io.BytesIO())
            assert dl_exc.value.status_code == 403

        # Second poll with unchanged files downloads nothing.
        repeat_report = await part_engine.sync_from_server(part_cfg, mirror=True)
        assert repeat_report.success is True
        assert repeat_report.downloaded == 0
        assert repeat_report.skipped == len(expected_downloaded)

        # Host modifies local restricted server.properties and streaming revert_file restores it.
        (host_world / "server.properties").write_bytes(b"motd=TamperedLocally\n")
        assert await host_engine.revert_file("server.properties") is True
        assert (host_world / "server.properties").read_bytes() == b"motd=Authoritative\n"

        # Host pushes an incremental update -> Participant picks up only the changed file.
        updated_level = b"authoritative-level-data-v2-updated!"
        (host_world / "level.dat").write_bytes(updated_level)
        inc_upload = await host_engine.scan_and_upload(claim.token)
        assert inc_upload.uploaded == 1

        inc_sync = await part_engine.sync_from_server(part_cfg, mirror=True)
        assert inc_sync.success is True
        assert inc_sync.downloaded == 1
        assert (participant_world / "level.dat").read_bytes() == updated_level

        await host_adapter.release_session(claim.token)


async def test_e2e_client_distribution_manifest_downloads_and_launcher_source(
    tmp_path: Path,
) -> None:
    """Full Client Distribution flow against the real repository tree."""
    auth_headers = {API_KEY_HEADER: E2E_API_KEY}

    async with (
        _running_server(tmp_path) as (app, _settings),
        httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app, client=("127.0.0.1", 51001)),
            base_url="http://localhost:8000",
        ) as http_client,
    ):
        # Unauthenticated access rejected with 401.
        unauth_resp = await http_client.get(ROUTE_CLIENT_MANIFEST)
        assert unauth_resp.status_code == 401

        # Fetch and validate Client Distribution manifest.
        manifest_resp = await http_client.get(ROUTE_CLIENT_MANIFEST, headers=auth_headers)
        assert manifest_resp.status_code == 200
        manifest = ClientManifestResponse.model_validate(manifest_resp.json())
        paths = [entry.path for entry in manifest.files]

        # requirements.txt appears exactly once.
        assert paths.count("requirements.txt") == 1
        # Required bundle entrypoints are present.
        assert "peerhost/__init__.py" in paths
        assert "client.py" in paths
        assert "peerhost/client/app.py" in paths
        assert "peerhost/shared/paths.py" in paths
        # Zero server code, secrets, settings, or runtime directories exposed.
        assert not any(p.startswith("peerhost/server/") for p in paths)
        assert not any(Path(p).name == "settings.json" for p in paths)
        assert not any(Path(p).name.startswith(".env") for p in paths)
        assert not any(".session_token" in p for p in paths)
        assert not any("__pycache__" in p.split("/") for p in paths)

        # Download EVERY manifest file and verify exact SHA-256 and byte length.
        assert len(manifest.files) > 0
        for entry in manifest.files:
            encoded = encode_url_path(entry.path)
            file_resp = await http_client.get(
                f"{ROUTE_CLIENT_FILES}/{encoded}",
                headers=auth_headers,
            )
            assert file_resp.status_code == 200, f"Failed downloading {entry.path}"
            if entry.size is not None:
                assert len(file_resp.content) == entry.size
            assert sha256_bytes(file_resp.content) == entry.hash, (
                f"SHA-256 mismatch for distributed file {entry.path}"
            )
            if entry.path.endswith(".py"):
                ast.parse(file_resp.text, filename=entry.path)

        # Direct downloads of excluded server/config files are denied (404).
        for denied_path in (
            "peerhost/server/app.py",
            "peerhost/server/__init__.py",
            "settings.json",
            "client/settings.json",
            ".env",
        ):
            denied_resp = await http_client.get(
                f"{ROUTE_CLIENT_FILES}/{denied_path}",
                headers=auth_headers,
            )
            assert denied_resp.status_code == 404, f"Expected 404 for {denied_path}"

        # GET /launcher/source matches client_launcher/launcher.py verbatim and parses cleanly.
        launcher_resp = await http_client.get(ROUTE_LAUNCHER_SOURCE, headers=auth_headers)
        assert launcher_resp.status_code == 200
        disk_launcher = (REPO_ROOT / "client_launcher" / "launcher.py").read_text(encoding="utf-8")
        assert launcher_resp.text == disk_launcher
        assert sha256_bytes(launcher_resp.content) == sha256_bytes(disk_launcher.encode("utf-8"))
        ast.parse(launcher_resp.text, filename="client_launcher/launcher.py")
