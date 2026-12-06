"""FastAPI ASGI integration and security regression tests for ``peerhost.server``.

Covers audit findings C1-C4, H1, H5-H6, M2-M5, L3-L4, and L7-L8 through the
public HTTP and configuration interfaces with zero writes to repo ``app/storage/``.
"""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import stat
import subprocess
import sys
from collections.abc import AsyncIterator, Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import jwt
import pytest
from fastapi import FastAPI
from pydantic import ValidationError

from peerhost.server.app import create_app
from peerhost.server.auth import TokenService
from peerhost.server.config import ServerSettings
from peerhost.server.session_store import SessionStore
from peerhost.shared.files import sha256_bytes
from peerhost.shared.paths import default_repo_root
from peerhost.shared.protocol import (
    API_KEY_HEADER,
    FILE_HASH_HEADER,
    ROUTE_CLIENT_FILES,
    ROUTE_CLIENT_MANIFEST,
    ROUTE_LAUNCHER_SOURCE,
    ROUTE_WORLD_CONFIG,
    ROUTE_WORLD_FILES,
    ROUTE_WORLD_MANIFEST,
    ROUTE_WORLD_SESSION,
    ROUTE_WORLD_SESSION_HEARTBEAT,
    WorldSyncConfigResponse,
    encode_url_path,
)

# ---------------------------------------------------------------------------
# Configuration validation & zero import-time side effects (C4, M4)
# ---------------------------------------------------------------------------


class TestConfigAndStartup:
    @pytest.mark.parametrize(
        "bad_secret",
        [
            "",
            "   ",
            "short-secret-under-32-chars",
            "x" * 31,
            "CHANGE_THIS_TO_A_SECURE_KEY",
            "change_this_to_a_secure_key_padded_to_48_chars!!",
            "changeme-123456789012345678901234567890123456789",
            "replace_with_secure_key_123456789012345678901234",
        ],
    )
    def test_validate_runtime_rejects_missing_short_or_placeholder_secret(
        self, settings_factory: Callable[..., ServerSettings], bad_secret: str
    ) -> None:
        settings = settings_factory(secret_key=bad_secret)
        with pytest.raises(ValueError, match="PEERHOST_SECRET_KEY"):
            settings.validate_runtime()
        with pytest.raises(ValueError, match="PEERHOST_SECRET_KEY"):
            create_app(settings)

    def test_validate_runtime_rejects_missing_api_key_when_required(
        self, settings_factory: Callable[..., ServerSettings]
    ) -> None:
        settings = settings_factory(api_key="", require_api_key=True)
        with pytest.raises(ValueError, match="PEERHOST_API_KEY"):
            settings.validate_runtime()

        dev_settings = settings_factory(api_key="", require_api_key=False)
        dev_settings.validate_runtime()

    def test_algorithm_is_pinned_to_hs256_and_lease_bounds_checked(
        self,
        settings_factory: Callable[..., ServerSettings],
        server_settings: ServerSettings,
    ) -> None:
        with pytest.raises(ValidationError):
            settings_factory(algorithm="HS512")
        with pytest.raises(ValueError, match="HS256"):
            TokenService(server_settings.secret_key, algorithm="none")  # type: ignore[arg-type]
        with pytest.raises(ValidationError):
            settings_factory(heartbeat_interval=30, lock_timeout=30)

    def test_settings_load_env_precedence_and_aliases(
        self,
        tmp_path: Path,
        server_settings: ServerSettings,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        cfg_file = tmp_path / "settings.json"
        cfg_file.write_text(
            json.dumps(
                {
                    "secret_key": server_settings.secret_key,
                    "api_key": "json-api-key",
                    "port": 8001,
                    "game_local_port": 25565,
                    "jvm_min_memory": "2g",
                }
            ),
            encoding="utf-8",
        )
        alt_storage = tmp_path / "alias_storage"
        monkeypatch.setenv("PEERHOST_API_KEY", "env-override-key")
        monkeypatch.setenv("PEERHOST_SERVER_PORT", "9090")
        monkeypatch.setenv("PEERHOST_STORAGE_PATH", str(alt_storage))

        loaded = ServerSettings.load(settings_file=cfg_file)
        assert loaded.api_key == "env-override-key"
        assert loaded.port == 9090
        assert loaded.storage_dir == alt_storage.resolve()
        assert loaded.game_local_port == 25565
        assert loaded.jvm_min_memory == "2G"

    def test_import_app_main_has_zero_side_effects(self, tmp_path: Path) -> None:
        repo_root = default_repo_root()
        repo_storage = repo_root / "app" / "storage"
        before_storage = sorted(
            p.relative_to(repo_storage).as_posix() for p in repo_storage.rglob("*")
        )

        env = {k: v for k, v in os.environ.items() if not k.upper().startswith("PEERHOST_")}
        env["PYTHONPATH"] = f"{repo_root}{os.pathsep}{repo_root / 'src'}"
        snippet = (
            "import app.main as m; "
            "assert m.app is not None; "
            "assert not m.app.state.initialized"
        )
        result = subprocess.run(  # noqa: S603
            [sys.executable, "-c", snippet],
            cwd=str(tmp_path),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert result.returncode == 0, result.stderr
        assert list(tmp_path.iterdir()) == []

        after_storage = sorted(
            p.relative_to(repo_storage).as_posix() for p in repo_storage.rglob("*")
        )
        assert after_storage == before_storage

    @pytest.mark.parametrize(
        "bad_jar",
        [
            "@evil.jar",
            "./@evil.jar",
            " @evil.jar",
            "-agent.jar",
            "./-agent.jar",
            "server\r.jar",
            "server\n.jar",
            "server\x00.jar",
            "../evil.jar",
            "sub/../../evil.jar",
            "/abs/server.jar",
            ".jar",
            "sub/.jar",
            "server.sh",
            "server.jar.txt",
            "",
        ],
    )
    def test_b2_server_jar_rejects_unsafe_values(
        self, settings_factory: Callable[..., ServerSettings], bad_jar: str
    ) -> None:
        with pytest.raises(ValidationError):
            settings_factory(server_jar=bad_jar)

    @pytest.mark.parametrize(
        ("raw_jar", "expected"),
        [
            ("server.jar", "server.jar"),
            ("./server.jar", "server.jar"),
            ("jars/paper-1.21.JAR", "jars/paper-1.21.JAR"),
        ],
    )
    def test_b2_server_jar_accepts_valid_jar_paths(
        self,
        settings_factory: Callable[..., ServerSettings],
        raw_jar: str,
        expected: str,
    ) -> None:
        settings = settings_factory(server_jar=raw_jar)
        assert settings.server_jar == expected

    def test_peerhost_server_help_exits_zero_without_secrets(self, tmp_path: Path) -> None:
        cli_exe = Path(sys.executable).with_name("peerhost-server")
        cmd = (
            [str(cli_exe), "--help"]
            if cli_exe.is_file()
            else [sys.executable, "-c", "from peerhost.server.app import main; main(['--help'])"]
        )
        env = {k: v for k, v in os.environ.items() if not k.upper().startswith("PEERHOST_")}
        result = subprocess.run(  # noqa: S603
            cmd,
            cwd=str(tmp_path),
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert result.returncode == 0, result.stderr
        assert "--host" in result.stdout
        assert "--port" in result.stdout
        assert "--settings-file" in result.stdout
        assert list(tmp_path.iterdir()) == []


# ---------------------------------------------------------------------------
# Health probe & docs gating (M3)
# ---------------------------------------------------------------------------


class TestHealthAndDocs:
    async def test_health_is_anonymous_and_docs_disabled_by_default(
        self, client: httpx.AsyncClient
    ) -> None:
        health = await client.get("/health")
        assert health.status_code == 200
        assert health.json() == {"status": "ok"}

        for doc_path in ("/docs", "/redoc", "/openapi.json"):
            resp = await client.get(doc_path)
            assert resp.status_code == 404, f"{doc_path} must be disabled by default"

    async def test_docs_can_be_explicitly_enabled(
        self,
        settings_factory: Callable[..., ServerSettings],
        client_factory: Callable[..., Any],
    ) -> None:
        app = create_app(settings_factory(enable_docs=True))
        async with client_factory(app) as ac:
            assert (await ac.get("/docs")).status_code == 200
            assert (await ac.get("/openapi.json")).status_code == 200


# ---------------------------------------------------------------------------
# Full 401 unauthorized matrix (C4, H5, M4)
# ---------------------------------------------------------------------------


PROTECTED_ROUTES: list[tuple[str, str, dict[str, Any]]] = [
    ("POST", ROUTE_WORLD_SESSION, {"json": {"host_id": "attacker"}}),
    ("POST", ROUTE_WORLD_SESSION_HEARTBEAT, {}),
    ("GET", ROUTE_WORLD_SESSION, {}),
    ("DELETE", ROUTE_WORLD_SESSION, {}),
    (
        "POST",
        f"{ROUTE_WORLD_FILES}/world/level.dat",
        {"content": b"abc", "headers": {FILE_HASH_HEADER: sha256_bytes(b"abc")}},
    ),
    ("GET", f"{ROUTE_WORLD_FILES}/world/level.dat", {}),
    ("GET", ROUTE_WORLD_CONFIG, {}),
    ("GET", ROUTE_WORLD_MANIFEST, {}),
    ("GET", ROUTE_CLIENT_MANIFEST, {}),
    ("GET", f"{ROUTE_CLIENT_FILES}/requirements.txt", {}),
    ("GET", ROUTE_LAUNCHER_SOURCE, {}),
]


class TestAuthMatrix:
    @pytest.mark.parametrize(("method", "path", "kwargs"), PROTECTED_ROUTES)
    async def test_missing_credentials_returns_401(
        self,
        client: httpx.AsyncClient,
        method: str,
        path: str,
        kwargs: dict[str, Any],
    ) -> None:
        resp = await client.request(method, path, **kwargs)
        assert resp.status_code == 401

    @pytest.mark.parametrize(("method", "path", "kwargs"), PROTECTED_ROUTES)
    async def test_wrong_api_key_returns_401(
        self,
        client: httpx.AsyncClient,
        method: str,
        path: str,
        kwargs: dict[str, Any],
    ) -> None:
        req_kwargs = dict(kwargs)
        headers = dict(req_kwargs.pop("headers", {}))
        headers[API_KEY_HEADER] = "wrong-api-key"
        resp = await client.request(method, path, headers=headers, **req_kwargs)
        assert resp.status_code == 401

    @pytest.mark.parametrize(
        "token_kind",
        ["malformed", "three-parts", "wrong-secret", "missing-jti", "alg-none"],
    )
    async def test_invalid_jwt_returns_401_not_500(
        self,
        client: httpx.AsyncClient,
        server_settings: ServerSettings,
        claimed_session: dict[str, Any],
        token_kind: str,
    ) -> None:
        now = datetime.now(UTC)
        host_id = claimed_session["host_id"]
        tokens = {
            "malformed": "not-a-jwt",
            "three-parts": "aaa.bbb.ccc",
            "wrong-secret": jwt.encode(
                {
                    "sub": host_id,
                    "iat": int(now.timestamp()),
                    "exp": int((now + timedelta(hours=1)).timestamp()),
                    "jti": "wrong-secret-jti",
                },
                "different-secret-key-at-least-32-characters-long!!",
                algorithm="HS256",
            ),
            "missing-jti": jwt.encode(
                {
                    "sub": host_id,
                    "iat": int(now.timestamp()),
                    "exp": int((now + timedelta(hours=1)).timestamp()),
                },
                server_settings.secret_key,
                algorithm="HS256",
            ),
            "alg-none": "eyJhbGciOiJub25lIiwidHlwIjoiSldUIn0.eyJzdWIiOiJ0ZXN0In0.",
        }
        headers = {"Authorization": f"Bearer {tokens[token_kind]}"}
        hb = await client.post(ROUTE_WORLD_SESSION_HEARTBEAT, headers=headers)
        assert hb.status_code == 401
        assert (await client.delete(ROUTE_WORLD_SESSION, headers=headers)).status_code == 401
        assert (
            await client.post(
                f"{ROUTE_WORLD_FILES}/world/level.dat",
                content=b"data",
                headers={**headers, FILE_HASH_HEADER: sha256_bytes(b"data")},
            )
        ).status_code == 401
        assert (await client.get(ROUTE_WORLD_MANIFEST, headers=headers)).status_code == 401

    async def test_api_key_alone_cannot_use_host_bearer_routes(
        self,
        client: httpx.AsyncClient,
        auth_headers: dict[str, str],
        claimed_session: dict[str, Any],
    ) -> None:
        _ = claimed_session
        assert (
            await client.post(ROUTE_WORLD_SESSION_HEARTBEAT, headers=auth_headers)
        ).status_code == 401
        assert (await client.delete(ROUTE_WORLD_SESSION, headers=auth_headers)).status_code == 401
        assert (
            await client.post(
                f"{ROUTE_WORLD_FILES}/world/level.dat",
                content=b"x",
                headers={**auth_headers, FILE_HASH_HEADER: sha256_bytes(b"x")},
            )
        ).status_code == 401

    async def test_expired_jwt_rejected_even_when_hash_matches_session_file(
        self,
        test_app: FastAPI,
        client: httpx.AsyncClient,
        server_settings: ServerSettings,
    ) -> None:
        token_service: TokenService = test_app.state.token_service
        host_id = "expired-host"
        past = datetime.now(UTC) - timedelta(seconds=120)
        expired = token_service.mint_token(host_id, ttl_seconds=10, now=past)

        # Persist matching jti and token_hash so rejection proves cryptographic exp check.
        now = datetime.now(UTC)
        session_file = server_settings.resolved_meta_dir / "session.json"
        session_file.write_text(
            json.dumps(
                {
                    "is_locked": True,
                    "host": {
                        "host_id": host_id,
                        "ip_address": "127.0.0.1",
                        "jti": expired.jti,
                        "token_hash": expired.token_hash,
                    },
                    "timestamps": {
                        "started_at": now.isoformat(),
                        "last_heartbeat": now.isoformat(),
                        "expires_at": (now + timedelta(minutes=10)).isoformat(),
                    },
                }
            ),
            encoding="utf-8",
        )

        headers = {"Authorization": f"Bearer {expired.token}"}
        hb = await client.post(ROUTE_WORLD_SESSION_HEARTBEAT, headers=headers)
        assert hb.status_code == 401
        assert (await client.delete(ROUTE_WORLD_SESSION, headers=headers)).status_code == 401
        assert (
            await client.post(
                f"{ROUTE_WORLD_FILES}/world/test.dat",
                content=b"hi",
                headers={**headers, FILE_HASH_HEADER: sha256_bytes(b"hi")},
            )
        ).status_code == 401
        assert (await client.get(ROUTE_WORLD_SESSION, headers=headers)).status_code == 401

    async def test_released_jwt_is_immediately_revoked(
        self,
        client: httpx.AsyncClient,
        claimed_session: dict[str, Any],
    ) -> None:
        bearer = claimed_session["headers"]
        assert (await client.delete(ROUTE_WORLD_SESSION, headers=bearer)).status_code == 204
        assert (await client.post(ROUTE_WORLD_SESSION_HEARTBEAT, headers=bearer)).status_code == 401
        assert (await client.delete(ROUTE_WORLD_SESSION, headers=bearer)).status_code == 401
        assert (
            await client.post(
                f"{ROUTE_WORLD_FILES}/world/level.dat",
                content=b"abc",
                headers={**bearer, FILE_HASH_HEADER: sha256_bytes(b"abc")},
            )
        ).status_code == 401
        assert (await client.get(ROUTE_WORLD_SESSION, headers=bearer)).status_code == 401

    async def test_active_bearer_token_valid_across_client_ips(
        self,
        test_app: FastAPI,
        claimed_session: dict[str, Any],
        client_factory: Callable[..., Any],
    ) -> None:
        # Simulates requests arriving from a different IP behind a tunnel/NAT.
        async with client_factory(
            test_app, run_lifespan=False, client_addr=("10.99.0.42", 41234)
        ) as other_ip_client:
            hb = await other_ip_client.post(
                ROUTE_WORLD_SESSION_HEARTBEAT,
                headers=claimed_session["headers"],
            )
            assert hb.status_code == 200
            status_resp = await other_ip_client.get(
                ROUTE_WORLD_SESSION,
                headers=claimed_session["headers"],
            )
            assert status_resp.status_code == 200


# ---------------------------------------------------------------------------
# Session lifecycle, persistence permissions & concurrency (C4, M5, L3, L8)
# ---------------------------------------------------------------------------


class TestSessionLifecycle:
    async def test_full_session_lifecycle_and_hashed_0600_storage(
        self,
        client: httpx.AsyncClient,
        auth_headers: dict[str, str],
        server_settings: ServerSettings,
    ) -> None:
        initial = await client.get(ROUTE_WORLD_SESSION, headers=auth_headers)
        assert initial.status_code == 200
        assert initial.json() == {"is_locked": False, "host_id": None}

        claim = await client.post(
            ROUTE_WORLD_SESSION,
            json={"host_id": "host-alpha"},
            headers=auth_headers,
        )
        assert claim.status_code == 201
        claim_body = claim.json()
        raw_token = claim_body["token"]
        assert claim_body["heartbeat_interval"] == server_settings.heartbeat_interval
        assert claim_body["lock_timeout"] == server_settings.lock_timeout

        # Duplicate claim returns 409 Conflict.
        dup = await client.post(
            ROUTE_WORLD_SESSION,
            json={"host_id": "host-beta"},
            headers=auth_headers,
        )
        assert dup.status_code == 409

        # Status reflects active lock.
        status_resp = await client.get(ROUTE_WORLD_SESSION, headers=auth_headers)
        assert status_resp.status_code == 200
        assert status_resp.json() == {"is_locked": True, "host_id": "host-alpha"}

        # session.json has 0o600 mode and stores ONLY token_hash (never raw JWT).
        session_file = server_settings.resolved_meta_dir / "session.json"
        assert session_file.is_file()
        assert stat.S_IMODE(session_file.stat().st_mode) == 0o600
        raw_disk_text = session_file.read_text(encoding="utf-8")
        assert raw_token not in raw_disk_text
        persisted = json.loads(raw_disk_text)
        assert "token" not in persisted["host"]
        assert persisted["host"]["token_hash"] == TokenService.hash_token(raw_token)
        assert persisted["host"]["jti"]

        # Heartbeat succeeds and returns timestamps.
        bearer = {"Authorization": f"Bearer {raw_token}"}
        hb = await client.post(ROUTE_WORLD_SESSION_HEARTBEAT, headers=bearer)
        assert hb.status_code == 200
        hb_body = hb.json()
        assert hb_body["host_id"] == "host-alpha"
        assert set(hb_body["timestamps"]) == {"started_at", "last_heartbeat", "expires_at"}

        # Release returns 204 and clears lock.
        rel = await client.delete(ROUTE_WORLD_SESSION, headers=bearer)
        assert rel.status_code == 204
        after = await client.get(ROUTE_WORLD_SESSION, headers=auth_headers)
        assert after.status_code == 200
        assert after.json() == {"is_locked": False, "host_id": None}

    async def test_lease_expiry_sweep_and_reclaim(
        self,
        settings_factory: Callable[..., ServerSettings],
        client_factory: Callable[..., Any],
        auth_headers: dict[str, str],
    ) -> None:
        current_time = [datetime.now(UTC)]
        settings = settings_factory(heartbeat_interval=5, lock_timeout=15)
        app = create_app(settings)
        # Swap in a SessionStore driven by a deterministic test clock anchored near now
        # so the JWT's cryptographic `exp` remains valid while the lease expires.
        app.state.session_store = SessionStore(
            settings.resolved_meta_dir,
            app.state.token_service,
            heartbeat_interval=settings.heartbeat_interval,
            lock_timeout=settings.lock_timeout,
            clock=lambda: current_time[0],
        )

        async with client_factory(app) as ac:
            claim_a = await ac.post(
                ROUTE_WORLD_SESSION, json={"host_id": "host-a"}, headers=auth_headers
            )
            assert claim_a.status_code == 201
            token_a = claim_a.json()["token"]

            # Advance clock beyond lock_timeout.
            current_time[0] += timedelta(seconds=16)

            # Old host can no longer heartbeat once expired.
            hb_expired = await ac.post(
                ROUTE_WORLD_SESSION_HEARTBEAT,
                headers={"Authorization": f"Bearer {token_a}"},
            )
            assert hb_expired.status_code == 401

            # New host reclaims cleanly.
            claim_b = await ac.post(
                ROUTE_WORLD_SESSION, json={"host_id": "host-b"}, headers=auth_headers
            )
            assert claim_b.status_code == 201

            # Expire again and verify background sweep helper clears the lock.
            current_time[0] += timedelta(seconds=16)
            assert await app.state.session_store.sweep_expired() is True
            assert await app.state.session_store.sweep_expired() is False
            status_resp = await ac.get(ROUTE_WORLD_SESSION, headers=auth_headers)
            assert status_resp.json() == {"is_locked": False, "host_id": None}

    async def test_concurrent_claims_allow_strictly_one_winner(
        self,
        client: httpx.AsyncClient,
        auth_headers: dict[str, str],
    ) -> None:
        results = await asyncio.gather(
            *(
                client.post(
                    ROUTE_WORLD_SESSION,
                    json={"host_id": f"peer-{idx}"},
                    headers=auth_headers,
                )
                for idx in range(8)
            )
        )
        codes = sorted(r.status_code for r in results)
        assert codes == [201] + [409] * 7

    async def test_claim_handles_missing_asgi_client_without_error(
        self,
        test_app: FastAPI,
        server_settings: ServerSettings,
        auth_headers: dict[str, str],
        raw_asgi: Callable[..., Any],
    ) -> None:
        body = json.dumps({"host_id": "no-client-host"}).encode("utf-8")
        status_code, _, raw_resp = await raw_asgi(
            test_app,
            "POST",
            ROUTE_WORLD_SESSION,
            headers={**auth_headers, "content-type": "application/json"},
            body=body,
            client=None,
        )
        assert status_code == 201, raw_resp
        persisted = json.loads(
            (server_settings.resolved_meta_dir / "session.json").read_text(encoding="utf-8")
        )
        assert persisted["host"]["ip_address"] == "unknown"

    async def test_invalid_host_id_rejected_with_422(
        self,
        client: httpx.AsyncClient,
        auth_headers: dict[str, str],
    ) -> None:
        resp = await client.post(
            ROUTE_WORLD_SESSION,
            json={"host_id": "--flag-injection"},
            headers=auth_headers,
        )
        assert resp.status_code == 422

    async def test_lifespan_cancels_monitor_task_on_shutdown(
        self, settings_factory: Callable[..., ServerSettings]
    ) -> None:
        app = create_app(settings_factory())
        async with app.router.lifespan_context(app):
            task = app.state.monitor_task
            assert task is not None
            assert not task.done()
        assert task.done()
        assert app.state.monitor_task is None


# ---------------------------------------------------------------------------
# World files, traversal, credential isolation & upload policy (C1-C3, H1, M2, L7)
# ---------------------------------------------------------------------------


class TestWorldFilesAndSecurity:
    async def test_c1_traversal_encoded_leading_slash_and_symlinks_rejected(
        self,
        test_app: FastAPI,
        client: httpx.AsyncClient,
        auth_headers: dict[str, str],
        server_settings: ServerSettings,
        raw_asgi: Callable[..., Any],
        tmp_path: Path,
    ) -> None:
        outside_secret = tmp_path / "outside_secret.txt"
        outside_secret.write_text("TOP_SECRET_OUTSIDE_CONTENT", encoding="utf-8")
        outside_dir = tmp_path / "outside_dir"
        outside_dir.mkdir()
        (outside_dir / "leak.txt").write_text("TOP_SECRET_DIR_LEAK", encoding="utf-8")

        world_dir = server_settings.resolved_world_dir
        (world_dir / "escape.txt").symlink_to(outside_secret)
        (world_dir / "escape_dir").symlink_to(outside_dir)

        # Standard HTTPX requests (including encoded traversal and leading slash).
        for path in (
            f"{ROUTE_WORLD_FILES}/../../app/settings.example.json",
            f"{ROUTE_WORLD_FILES}/%2e%2e/%2e%2e/app/settings.example.json",
            f"{ROUTE_WORLD_FILES}/%2e%2e%2f%2e%2e%2fapp%2fsettings.example.json",
            f"{ROUTE_WORLD_FILES}/..%5c..%5capp%5csettings.example.json",
            f"{ROUTE_WORLD_FILES}//etc/passwd",
            f"{ROUTE_WORLD_FILES}/C:/Windows/win.ini",
            f"{ROUTE_WORLD_FILES}/escape.txt",
            f"{ROUTE_WORLD_FILES}/escape_dir/leak.txt",
        ):
            resp = await client.get(path, headers=auth_headers)
            assert resp.status_code in (400, 403, 404), f"Unexpected {resp.status_code} for {path}"
            assert "TOP_SECRET" not in resp.text
            assert "secret_key" not in resp.text

        # Raw un-normalized ASGI path (simulates `curl --path-as-is`).
        for raw in (
            f"{ROUTE_WORLD_FILES}/../../app/settings.example.json",
            f"{ROUTE_WORLD_FILES}/../../outside_secret.txt",
            f"{ROUTE_WORLD_FILES}//etc/passwd",
        ):
            status_code, _, body = await raw_asgi(
                test_app,
                "GET",
                raw,
                headers=auth_headers,
            )
            assert status_code == 400, f"Expected 400 for raw path {raw}, got {status_code}"
            assert b"TOP_SECRET" not in body
            assert b"secret_key" not in body

        # Escaping symlinks must also never appear in the World manifest.
        manifest = await client.get(ROUTE_WORLD_MANIFEST, headers=auth_headers)
        assert manifest.status_code == 200
        manifest_paths = [entry["path"] for entry in manifest.json()["files"]]
        assert "escape.txt" not in manifest_paths
        assert "escape_dir/leak.txt" not in manifest_paths

    async def test_c2_host_credentials_excluded_from_manifest_and_downloads(
        self,
        client: httpx.AsyncClient,
        auth_headers: dict[str, str],
        server_settings: ServerSettings,
    ) -> None:
        world_dir = server_settings.resolved_world_dir
        secret_files = (
            "cert.pem",
            "extra.pem",
            "tunnel.key",
            "config.yaml",
            "cloudflared-tunnel/config.yaml",
            "cloudflared-tunnel/config.yml",
            "cloudflared-tunnel/1234.json",
            "api_config.yaml",
            "server_tunnel/api_config.yaml",
            "meta/session.json",
        )
        allowed_files = {
            "world/level.dat": b"level-data",
            "plugins/myplugin/config.yaml": b"enabled: true\n",
            "cloudflared-tunnel/cloudflared": b"binary-stub",
        }
        for rel in secret_files:
            path = world_dir / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("SECRET-CREDENTIAL", encoding="utf-8")
        for rel, data in allowed_files.items():
            path = world_dir / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)

        manifest_resp = await client.get(ROUTE_WORLD_MANIFEST, headers=auth_headers)
        assert manifest_resp.status_code == 200
        manifest = manifest_resp.json()
        paths = [item["path"] for item in manifest["files"]]
        assert paths == sorted(allowed_files.keys())
        assert manifest["total_files"] == len(allowed_files)
        assert manifest["total_size"] == sum(len(v) for v in allowed_files.values())
        for rel in secret_files:
            assert rel not in paths

        for rel in secret_files:
            dl = await client.get(f"{ROUTE_WORLD_FILES}/{rel}", headers=auth_headers)
            assert dl.status_code == 403, f"Expected 403 for {rel}, got {dl.status_code}"
            assert "SECRET-CREDENTIAL" not in dl.text

        for rel, expected in allowed_files.items():
            dl = await client.get(f"{ROUTE_WORLD_FILES}/{rel}", headers=auth_headers)
            assert dl.status_code == 200
            assert dl.content == expected

    async def test_in_tree_symlinks_rejected_on_download_upload_and_manifest(
        self,
        client: httpx.AsyncClient,
        auth_headers: dict[str, str],
        claimed_session: dict[str, Any],
        server_settings: ServerSettings,
        tmp_path: Path,
    ) -> None:
        world_dir = server_settings.resolved_world_dir
        (world_dir / "cert.pem").write_bytes(b"PRIVATE-ORIGIN-CERT")
        (world_dir / "server.jar").write_bytes(b"ORIGINAL-SERVER-JAR")
        tunnel_dir = world_dir / "cloudflared-tunnel"
        tunnel_dir.mkdir(parents=True, exist_ok=True)
        (tunnel_dir / "config.yaml").write_bytes(b"tunnel: secret\n")
        (tunnel_dir / "cloudflared.exe").write_bytes(b"ORIGINAL-CLOUDFLARED")
        level_file = world_dir / "world" / "level.dat"
        level_file.parent.mkdir(parents=True, exist_ok=True)
        level_file.write_bytes(b"ORIGINAL-LEVEL")

        outside_file = tmp_path / "outside.dat"
        outside_file.write_bytes(b"OUTSIDE-DATA")

        # In-tree file, directory, dangling, and escaping symlinks.
        (world_dir / "alias_cert.txt").symlink_to(world_dir / "cert.pem")
        (world_dir / "alias_jar.dat").symlink_to(world_dir / "server.jar")
        (world_dir / "alias_world.dat").symlink_to(level_file)
        (world_dir / "linked_tunnel").symlink_to(tunnel_dir)
        (world_dir / "dangling_in.dat").symlink_to(world_dir / "world" / "missing.dat")
        (world_dir / "escaping.dat").symlink_to(outside_file)

        tamper = b"TAMPERED-PAYLOAD"
        upload_headers = {
            **claimed_session["headers"],
            FILE_HASH_HEADER: sha256_bytes(tamper),
        }

        in_tree_paths = (
            "alias_cert.txt",
            "alias_jar.dat",
            "alias_world.dat",
            "linked_tunnel/config.yaml",
            "linked_tunnel/cloudflared.exe",
            "dangling_in.dat",
        )
        for rel in in_tree_paths:
            dl = await client.get(f"{ROUTE_WORLD_FILES}/{rel}", headers=auth_headers)
            assert dl.status_code == 403, f"Expected 403 download for {rel}, got {dl.status_code}"
            assert b"PRIVATE-ORIGIN-CERT" not in dl.content
            assert b"tunnel: secret" not in dl.content

            up = await client.post(
                f"{ROUTE_WORLD_FILES}/{rel}",
                content=tamper,
                headers=upload_headers,
            )
            assert up.status_code == 403, f"Expected 403 upload for {rel}, got {up.status_code}"

        # Escaping symlink remains 400 (path traversal).
        esc_dl = await client.get(f"{ROUTE_WORLD_FILES}/escaping.dat", headers=auth_headers)
        assert esc_dl.status_code == 400
        esc_up = await client.post(
            f"{ROUTE_WORLD_FILES}/escaping.dat", content=tamper, headers=upload_headers
        )
        assert esc_up.status_code == 400

        # No target file was modified, no dangling target was created, and no .tmp files remain.
        assert (world_dir / "cert.pem").read_bytes() == b"PRIVATE-ORIGIN-CERT"
        assert (world_dir / "server.jar").read_bytes() == b"ORIGINAL-SERVER-JAR"
        assert (tunnel_dir / "cloudflared.exe").read_bytes() == b"ORIGINAL-CLOUDFLARED"
        assert level_file.read_bytes() == b"ORIGINAL-LEVEL"
        assert outside_file.read_bytes() == b"OUTSIDE-DATA"
        assert not (world_dir / "world" / "missing.dat").exists()
        assert list(world_dir.rglob("*.tmp")) == []

        # Manifest excludes every symlink entry while keeping legitimate real files.
        manifest = await client.get(ROUTE_WORLD_MANIFEST, headers=auth_headers)
        assert manifest.status_code == 200
        manifest_paths = [entry["path"] for entry in manifest.json()["files"]]
        assert manifest_paths == [
            "cloudflared-tunnel/cloudflared.exe",
            "server.jar",
            "world/level.dat",
        ]

    @pytest.mark.parametrize(
        "blocked_rel",
        [
            # readonly
            "cloudflared-tunnel/cloudflared.exe",
            "cloudflared-tunnel/cloudflared",
            "libraries/foo.jar",
            "versions/1.21/server.jar",
            "bundler/manifest.json",
            # restricted (including mixed case)
            "Server.Jar",
            "OPS.JSON",
            "server.properties",
            "EULA.TXT",
            # meta & host credentials
            "meta/session.json",
            "sub/meta/session.json",
            "cert.pem",
            "CERT.PEM",
            "cloudflared-tunnel/config.yaml",
            "cloudflared-tunnel/1234.json",
            "private.key",
            # ignored (including nested)
            "sub/desktop.ini",
            "session.lock",
            "scratch.tmp",
            "latest.log",
        ],
    )
    async def test_c3_h1_upload_policy_rejects_forbidden_paths_with_403(
        self,
        client: httpx.AsyncClient,
        claimed_session: dict[str, Any],
        blocked_rel: str,
    ) -> None:
        payload = b"blocked-upload"
        resp = await client.post(
            f"{ROUTE_WORLD_FILES}/{blocked_rel}",
            content=payload,
            headers={
                **claimed_session["headers"],
                FILE_HASH_HEADER: sha256_bytes(payload),
            },
        )
        assert resp.status_code == 403, f"Expected 403 for {blocked_rel!r}, got {resp.status_code}"

    async def test_upload_and_download_world_double_dot_and_cache_invalidation(
        self,
        client: httpx.AsyncClient,
        auth_headers: dict[str, str],
        claimed_session: dict[str, Any],
    ) -> None:
        data_v1 = b"first-version-of-world..dat"
        up1 = await client.post(
            f"{ROUTE_WORLD_FILES}/world..dat",
            content=data_v1,
            headers={
                **claimed_session["headers"],
                FILE_HASH_HEADER: sha256_bytes(data_v1),
            },
        )
        assert up1.status_code == 201

        dl1 = await client.get(f"{ROUTE_WORLD_FILES}/world..dat", headers=auth_headers)
        assert dl1.status_code == 200
        assert dl1.content == data_v1
        assert dl1.headers["content-length"] == str(len(data_v1))
        assert dl1.headers["content-type"] == "application/octet-stream"

        # Prime manifest cache, then atomically overwrite and verify updated hash.
        m1 = (await client.get(ROUTE_WORLD_MANIFEST, headers=auth_headers)).json()
        assert m1["files"][0]["hash"] == sha256_bytes(data_v1)

        data_v2 = b"second-version-of-world..dat-updated"
        up2 = await client.post(
            f"{ROUTE_WORLD_FILES}/world..dat",
            content=data_v2,
            headers={
                **claimed_session["headers"],
                FILE_HASH_HEADER: sha256_bytes(data_v2),
            },
        )
        assert up2.status_code == 201
        m2 = (await client.get(ROUTE_WORLD_MANIFEST, headers=auth_headers)).json()
        assert m2["files"][0]["hash"] == sha256_bytes(data_v2)

        # Spaces in nested path work with URL encoding.
        spaced_path = encode_url_path("world/my save/file 1.dat")
        spaced_bytes = b"multi chunk " * 12_000  # >128 KiB streaming download check
        up_sp = await client.post(
            f"{ROUTE_WORLD_FILES}/{spaced_path}",
            content=spaced_bytes,
            headers={
                **claimed_session["headers"],
                FILE_HASH_HEADER: sha256_bytes(spaced_bytes),
            },
        )
        assert up_sp.status_code == 201
        dl_sp = await client.get(f"{ROUTE_WORLD_FILES}/{spaced_path}", headers=auth_headers)
        assert dl_sp.status_code == 200
        assert dl_sp.content == spaced_bytes

    async def test_hash_mismatch_and_oversized_uploads_cleanup_temp_files(
        self,
        settings_factory: Callable[..., ServerSettings],
        client_factory: Callable[..., Any],
        auth_headers: dict[str, str],
    ) -> None:
        max_bytes = 256
        settings = settings_factory(max_upload_bytes=max_bytes)
        app = create_app(settings)

        async with client_factory(app) as ac:
            claim = await ac.post(
                ROUTE_WORLD_SESSION, json={"host_id": "upload-host"}, headers=auth_headers
            )
            bearer = {"Authorization": f"Bearer {claim.json()['token']}"}

            # Missing X-File-Hash -> 400
            r_missing = await ac.post(
                f"{ROUTE_WORLD_FILES}/world/a.dat", content=b"abc", headers=bearer
            )
            assert r_missing.status_code == 400

            # Malformed X-File-Hash -> 400
            r_bad_hdr = await ac.post(
                f"{ROUTE_WORLD_FILES}/world/a.dat",
                content=b"abc",
                headers={**bearer, FILE_HASH_HEADER: "not-hex"},
            )
            assert r_bad_hdr.status_code == 400

            # Hash mismatch -> 400 + no target created + no temp files left
            r_mismatch = await ac.post(
                f"{ROUTE_WORLD_FILES}/world/mismatch.dat",
                content=b"actual-bytes",
                headers={**bearer, FILE_HASH_HEADER: sha256_bytes(b"wrong-bytes")},
            )
            assert r_mismatch.status_code == 400
            assert not (settings.resolved_world_dir / "world" / "mismatch.dat").exists()
            assert list(settings.resolved_world_dir.rglob("*.tmp")) == []

            # Exact boundary size -> 201
            exact_data = b"b" * max_bytes
            r_exact = await ac.post(
                f"{ROUTE_WORLD_FILES}/world/exact.dat",
                content=exact_data,
                headers={**bearer, FILE_HASH_HEADER: sha256_bytes(exact_data)},
            )
            assert r_exact.status_code == 201

            # Oversized declared Content-Length -> 413 + no temp files left
            too_big = b"x" * (max_bytes + 1)
            r_decl = await ac.post(
                f"{ROUTE_WORLD_FILES}/world/declared_big.dat",
                content=too_big,
                headers={**bearer, FILE_HASH_HEADER: sha256_bytes(too_big)},
            )
            assert r_decl.status_code == 413
            assert not (settings.resolved_world_dir / "world" / "declared_big.dat").exists()
            assert list(settings.resolved_world_dir.rglob("*.tmp")) == []

            # Oversized chunked stream (no Content-Length header) -> 413 + no temp files left
            async def oversized_chunks() -> AsyncIterator[bytes]:
                for _ in range(5):
                    yield b"z" * 100

            r_chunked = await ac.post(
                f"{ROUTE_WORLD_FILES}/world/chunked_big.dat",
                content=oversized_chunks(),
                headers={**bearer, FILE_HASH_HEADER: sha256_bytes(b"z" * 500)},
            )
            assert r_chunked.status_code == 413
            assert not (settings.resolved_world_dir / "world" / "chunked_big.dat").exists()
            assert list(settings.resolved_world_dir.rglob("*.tmp")) == []

    async def test_download_directory_or_missing_returns_404_not_500(
        self,
        client: httpx.AsyncClient,
        auth_headers: dict[str, str],
        server_settings: ServerSettings,
    ) -> None:
        subdir = server_settings.resolved_world_dir / "region"
        subdir.mkdir(parents=True, exist_ok=True)

        dir_resp = await client.get(f"{ROUTE_WORLD_FILES}/region", headers=auth_headers)
        assert dir_resp.status_code == 404
        assert (
            await client.get(f"{ROUTE_WORLD_FILES}/region/missing.mca", headers=auth_headers)
        ).status_code == 404

    async def test_world_config_returns_legacy_and_structured_jvm_fields(
        self,
        client: httpx.AsyncClient,
        auth_headers: dict[str, str],
    ) -> None:
        resp = await client.get(ROUTE_WORLD_CONFIG, headers=auth_headers)
        assert resp.status_code == 200
        body = resp.json()

        legacy_fields = {
            "restricted",
            "ignored",
            "readonly",
            "start_command",
            "mirror_sync",
            "tunnel_name",
            "game_hostname",
            "game_local_port",
            "java_version",
        }
        structured_fields = {
            "max_upload_bytes",
            "jvm_min_memory",
            "jvm_max_memory",
            "server_jar",
        }
        assert legacy_fields.issubset(body.keys())
        assert structured_fields.issubset(body.keys())

        parsed = WorldSyncConfigResponse.model_validate(body)
        assert parsed.server_jar == "server.jar"
        assert parsed.jvm_min_memory == "4G"
        assert parsed.jvm_max_memory == "4G"


# ---------------------------------------------------------------------------
# Client distribution & anonymous read toggle (H6, L4)
# ---------------------------------------------------------------------------


class TestDistribution:
    async def test_distribution_manifest_dedupes_requirements_and_enforces_exclusions(
        self,
        settings_factory: Callable[..., ServerSettings],
        client_factory: Callable[..., Any],
        auth_headers: dict[str, str],
        dist_repo_root: Path,
    ) -> None:
        settings = settings_factory(repo_root=dist_repo_root)
        app = create_app(settings)

        async with client_factory(app) as ac:
            manifest_resp = await ac.get(ROUTE_CLIENT_MANIFEST, headers=auth_headers)
            assert manifest_resp.status_code == 200
            entries = manifest_resp.json()["files"]
            paths = [entry["path"] for entry in entries]

            assert paths.count("requirements.txt") == 1
            assert "client.py" in paths
            assert "peerhost/__init__.py" in paths
            assert "peerhost/client/world_sync.py" in paths
            assert "peerhost/shared/catalogs.py" in paths

            # Excluded files and server source must never appear.
            assert not any(p.startswith("peerhost/server/") for p in paths)
            for forbidden in (
                "settings.json",
                "client/settings.json",
                "peerhost/client/settings.json",
                ".env",
                "peerhost/client/.env",
                ".session_token",
                "cache/.session_token",
                "peerhost/client/notes.txt",
                "peerhost/client/world/level.py",
                "peerhost/client/logs/trace.py",
                "peerhost/client/cache/cached.py",
            ):
                assert forbidden not in paths

            # Allowed downloads match manifest hashes.
            by_path = {entry["path"]: entry for entry in entries}
            for allowed in (
                "requirements.txt",
                "peerhost/client/world_sync.py",
                "peerhost/shared/catalogs.py",
            ):
                dl = await ac.get(f"{ROUTE_CLIENT_FILES}/{allowed}", headers=auth_headers)
                assert dl.status_code == 200
                assert sha256_bytes(dl.content) == by_path[allowed]["hash"]

            # Direct download bypass attempts return 404.
            for blocked in (
                "settings.json",
                "client/settings.json",
                "peerhost/client/settings.json",
                "peerhost/server/app.py",
                ".session_token",
                "cache/.session_token",
                ".env",
                "world/level.dat",
                "logs/a.log",
                "peerhost/client/notes.txt",
                "peerhost/client/world/level.py",
                "../app/settings.example.json",
                "%2e%2e/app/settings.example.json",
                "peerhost/client/%2e%2e/server/app.py",
            ):
                dl = await ac.get(f"{ROUTE_CLIENT_FILES}/{blocked}", headers=auth_headers)
                assert dl.status_code == 404, f"Expected 404 for {blocked!r}, got {dl.status_code}"
                assert "SECRET" not in dl.text
                assert "must-not-leak" not in dl.text

            launcher = await ac.get(ROUTE_LAUNCHER_SOURCE, headers=auth_headers)
            assert launcher.status_code == 200
            assert "text/plain" in launcher.headers["content-type"]
            assert "launcher source" in launcher.text

    async def test_distribution_rejects_in_tree_and_single_file_symlinks(
        self,
        settings_factory: Callable[..., ServerSettings],
        client_factory: Callable[..., Any],
        auth_headers: dict[str, str],
        dist_repo_root: Path,
    ) -> None:
        client_pkg = dist_repo_root / "src" / "peerhost" / "client"
        (client_pkg / "leak.py").symlink_to(client_pkg / "settings.json")
        (client_pkg / "alias.py").symlink_to(client_pkg / "app.py")
        (client_pkg / "safe_dir").symlink_to(client_pkg / "world")

        # Replace single-file allowlisted targets with in-tree symlinks.
        client_entry = dist_repo_root / "client" / "client.py"
        client_entry.unlink()
        client_entry.symlink_to(dist_repo_root / "client" / "settings.json")

        launcher_entry = dist_repo_root / "client_launcher" / "launcher.py"
        alt_launcher = dist_repo_root / "client_launcher" / "other.py"
        alt_launcher.write_text("print('symlinked')\n", encoding="utf-8")
        launcher_entry.unlink()
        launcher_entry.symlink_to(alt_launcher)

        app = create_app(settings_factory(repo_root=dist_repo_root))
        async with client_factory(app) as ac:
            manifest = await ac.get(ROUTE_CLIENT_MANIFEST, headers=auth_headers)
            assert manifest.status_code == 200
            paths = [entry["path"] for entry in manifest.json()["files"]]

            for excluded in (
                "peerhost/client/leak.py",
                "peerhost/client/alias.py",
                "peerhost/client/safe_dir/level.py",
                "client.py",
            ):
                assert excluded not in paths
                dl = await ac.get(f"{ROUTE_CLIENT_FILES}/{excluded}", headers=auth_headers)
                assert dl.status_code == 404, f"Expected 404 for {excluded}, got {dl.status_code}"
                assert "must-not-leak" not in dl.text
                assert "secret" not in dl.text

            # Real regular sibling file remains served normally.
            ok_dl = await ac.get(
                f"{ROUTE_CLIENT_FILES}/peerhost/client/app.py", headers=auth_headers
            )
            assert ok_dl.status_code == 200

            # Symlinked launcher.py is also rejected.
            launcher_resp = await ac.get(ROUTE_LAUNCHER_SOURCE, headers=auth_headers)
            assert launcher_resp.status_code == 404

    async def test_distribution_rejects_symlinked_anchor_and_source_dirs(
        self,
        settings_factory: Callable[..., ServerSettings],
        client_factory: Callable[..., Any],
        auth_headers: dict[str, str],
        dist_repo_root: Path,
        tmp_path: Path,
    ) -> None:
        # Move real directories aside and replace roots with symlinks.
        relocated = tmp_path / "relocated_roots"
        relocated.mkdir()
        for rel in ("src/peerhost/client", "client", "client_launcher"):
            original = dist_repo_root / rel
            target = relocated / rel.replace("/", "_")
            shutil.copytree(original, target)
            shutil.rmtree(original)
            original.symlink_to(target)

        app = create_app(settings_factory(repo_root=dist_repo_root))
        async with client_factory(app) as ac:
            manifest = await ac.get(ROUTE_CLIENT_MANIFEST, headers=auth_headers)
            assert manifest.status_code == 200
            paths = [entry["path"] for entry in manifest.json()["files"]]

            assert not any(p.startswith("peerhost/client/") for p in paths)
            assert "client.py" not in paths
            assert "requirements.txt" not in paths
            assert "peerhost/shared/paths.py" in paths

            for blocked in (
                "peerhost/client/app.py",
                "client.py",
                "requirements.txt",
            ):
                dl = await ac.get(f"{ROUTE_CLIENT_FILES}/{blocked}", headers=auth_headers)
                assert dl.status_code == 404, f"Expected 404 for {blocked}, got {dl.status_code}"

            assert (await ac.get(ROUTE_LAUNCHER_SOURCE, headers=auth_headers)).status_code == 404
            ok = await ac.get(
                f"{ROUTE_CLIENT_FILES}/peerhost/shared/paths.py", headers=auth_headers
            )
            assert ok.status_code == 200

    async def test_real_repo_distribution_manifest_has_single_requirements_and_no_server(
        self,
        client: httpx.AsyncClient,
        auth_headers: dict[str, str],
    ) -> None:
        resp = await client.get(ROUTE_CLIENT_MANIFEST, headers=auth_headers)
        assert resp.status_code == 200
        paths = [entry["path"] for entry in resp.json()["files"]]
        assert paths.count("requirements.txt") <= 1
        assert not any(p.startswith("peerhost/server/") for p in paths)
        assert not any(p.endswith("settings.json") for p in paths)

    async def test_allow_anonymous_read_opens_reads_but_protects_writes(
        self,
        settings_factory: Callable[..., ServerSettings],
        client_factory: Callable[..., Any],
        dist_repo_root: Path,
    ) -> None:
        settings = settings_factory(repo_root=dist_repo_root, allow_anonymous_read=True)
        app = create_app(settings)

        async with client_factory(app) as ac:
            sample = settings.resolved_world_dir / "world" / "level.dat"
            sample.parent.mkdir(parents=True, exist_ok=True)
            sample.write_bytes(b"public-read")

            for get_path in (
                ROUTE_WORLD_SESSION,
                ROUTE_WORLD_CONFIG,
                ROUTE_WORLD_MANIFEST,
                f"{ROUTE_WORLD_FILES}/world/level.dat",
                ROUTE_CLIENT_MANIFEST,
                f"{ROUTE_CLIENT_FILES}/requirements.txt",
                ROUTE_LAUNCHER_SOURCE,
            ):
                resp = await ac.get(get_path)
                assert resp.status_code == 200, f"Anonymous read failed on {get_path}"

            # Write routes still require authentication.
            assert (await ac.post(ROUTE_WORLD_SESSION, json={"host_id": "anon"})).status_code == 401
            assert (await ac.post(ROUTE_WORLD_SESSION_HEARTBEAT)).status_code == 401
            assert (await ac.delete(ROUTE_WORLD_SESSION)).status_code == 401
            assert (
                await ac.post(
                    f"{ROUTE_WORLD_FILES}/world/level.dat",
                    content=b"x",
                    headers={FILE_HASH_HEADER: sha256_bytes(b"x")},
                )
            ).status_code == 401


# ---------------------------------------------------------------------------
# Rate limiting & sanitized 500 handler (M3)
# ---------------------------------------------------------------------------


class TestRateLimitAndErrorSanitization:
    async def test_rate_limit_returns_429_with_retry_after_header(
        self,
        settings_factory: Callable[..., ServerSettings],
        client_factory: Callable[..., Any],
        auth_headers: dict[str, str],
    ) -> None:
        settings = settings_factory(rate_limit_requests=3, rate_limit_window_seconds=60)
        app = create_app(settings)

        async with client_factory(app) as ac:
            for _ in range(3):
                ok = await ac.get(ROUTE_WORLD_MANIFEST, headers=auth_headers)
                assert ok.status_code == 200

            limited = await ac.get(ROUTE_WORLD_MANIFEST, headers=auth_headers)
            assert limited.status_code == 429
            assert "retry-after" in limited.headers
            assert int(limited.headers["retry-after"]) >= 1

            # Different rate-limit scope remains available.
            claim = await ac.post(
                ROUTE_WORLD_SESSION, json={"host_id": "other-scope"}, headers=auth_headers
            )
            assert claim.status_code == 201

    async def test_unhandled_exception_returns_sanitized_500(
        self,
        settings_factory: Callable[..., ServerSettings],
        client_factory: Callable[..., Any],
        auth_headers: dict[str, str],
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        app = create_app(settings_factory())

        async def boom() -> Any:
            raise RuntimeError("SUPER_SECRET_INTERNAL_EXCEPTION_TEXT")

        monkeypatch.setattr(app.state.world_store, "build_manifest", boom)

        async with client_factory(app, raise_app_exceptions=False) as ac:
            resp = await ac.get(ROUTE_WORLD_MANIFEST, headers=auth_headers)

        assert resp.status_code == 500
        assert resp.json() == {"detail": "Internal server error"}
        assert "SUPER_SECRET_INTERNAL_EXCEPTION_TEXT" not in resp.text
