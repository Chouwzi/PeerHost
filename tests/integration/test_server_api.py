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
from collections.abc import AsyncIterable, AsyncIterator, Callable, Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import anyio
import httpx
import jwt
import pytest
from fastapi import FastAPI
from pydantic import ValidationError

from peerhost.server.app import create_app
from peerhost.server.auth import TokenService
from peerhost.server.config import ServerSettings
from peerhost.server.rate_limit import RateLimiter
from peerhost.server.session_store import SessionStore
from peerhost.server.tunnel import ApiTunnelManager
from peerhost.server.world_store import WorldStore
from peerhost.shared.files import sha256_bytes
from peerhost.shared.paths import default_repo_root, executable_name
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


async def _send_streaming_asgi_request(
    app: FastAPI,
    method: str,
    path: str,
    *,
    headers: Sequence[tuple[str, str]] = (),
    chunks: AsyncIterable[bytes] | None = None,
    body: bytes = b"",
    client: tuple[str, int] | None = ("127.0.0.1", 50000),
) -> tuple[int, dict[str, str], bytes]:
    """Send an ASGI request supporting duplicate headers and truly incremental streaming bodies."""
    encoded_headers = [
        (k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in headers
    ]
    if chunks is None and body and not any(k == b"content-length" for k, _ in encoded_headers):
        encoded_headers.append((b"content-length", str(len(body)).encode("latin-1")))

    scope: dict[str, Any] = {
        "type": "http",
        "asgi": {"version": "3.0", "spec_version": "2.3"},
        "http_version": "1.1",
        "method": method.upper(),
        "scheme": "http",
        "path": path,
        "raw_path": path.encode("latin-1"),
        "query_string": b"",
        "root_path": "",
        "headers": encoded_headers,
        "client": client,
        "server": ("testserver", 80),
    }

    chunk_iter = chunks.__aiter__() if chunks is not None else None
    sent_single = False
    stream_done = False

    async def receive() -> dict[str, Any]:
        nonlocal sent_single, stream_done
        if chunk_iter is None:
            if not sent_single:
                sent_single = True
                return {"type": "http.request", "body": body, "more_body": False}
            return {"type": "http.disconnect"}
        if stream_done:
            return {"type": "http.disconnect"}
        try:
            data = await chunk_iter.__anext__()
        except StopAsyncIteration:
            stream_done = True
            return {"type": "http.request", "body": b"", "more_body": False}
        return {"type": "http.request", "body": data, "more_body": True}

    status_code = 0
    response_headers: dict[str, str] = {}
    out_chunks: list[bytes] = []

    async def send(message: dict[str, Any]) -> None:
        nonlocal status_code
        if message["type"] == "http.response.start":
            status_code = int(message["status"])
            for raw_k, raw_v in message.get("headers", []):
                response_headers[raw_k.decode("latin-1").lower()] = raw_v.decode("latin-1")
        elif message["type"] == "http.response.body":
            part = message.get("body", b"")
            if part:
                out_chunks.append(part)

    await app(scope, receive, send)
    return status_code, response_headers, b"".join(out_chunks)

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


# ---------------------------------------------------------------------------
# v2 security & architecture hardening regressions (F-01, F-02, F-12, F-13,
# F-17, F-18, F-19, F-20, headers, config & tunnel isolation)
# ---------------------------------------------------------------------------


class TestUploadHardeningAndQuotas:
    async def test_f01_dynamic_server_jar_and_legacy_start_command_restricted(
        self,
        settings_factory: Callable[..., ServerSettings],
        client_factory: Callable[..., Any],
        auth_headers: dict[str, str],
    ) -> None:
        settings = settings_factory(
            server_jar="paper-1.21.jar",
            start_command="java -Xmx4G -jar custom.jar -jar custom-boot.bin nogui",
        )
        app = create_app(settings)

        async with client_factory(app) as ac:
            cfg = await ac.get(ROUTE_WORLD_CONFIG, headers=auth_headers)
            assert cfg.status_code == 200
            restricted = cfg.json()["restricted"]
            assert "paper-1.21.jar" in restricted
            assert "custom.jar" in restricted
            assert "custom-boot.bin" in restricted

            claim = await ac.post(
                ROUTE_WORLD_SESSION, json={"host_id": "jar-host"}, headers=auth_headers
            )
            assert claim.status_code == 201
            bearer = {"Authorization": f"Bearer {claim.json()['token']}"}

            payload = b"evil-payload"
            headers = {**bearer, FILE_HASH_HEADER: sha256_bytes(payload)}
            for blocked in (
                "paper-1.21.jar",
                "custom.jar",
                "custom-boot.bin",
                "plugins/evil.jar",
                "mods/evil.jar",
            ):
                resp = await ac.post(
                    f"{ROUTE_WORLD_FILES}/{blocked}", content=payload, headers=headers
                )
                assert resp.status_code == 403, (
                    f"Expected 403 for {blocked!r}, got {resp.status_code}"
                )

            # Plugin JSON data remains uploadable.
            plugin_data = b'{"enabled": true}'
            ok = await ac.post(
                f"{ROUTE_WORLD_FILES}/plugins/myplugin/data.json",
                content=plugin_data,
                headers={**bearer, FILE_HASH_HEADER: sha256_bytes(plugin_data)},
            )
            assert ok.status_code == 201

            # Server-owned JARs stay downloadable and visible in the World manifest.
            jar_file = settings.resolved_world_dir / "paper-1.21.jar"
            jar_file.write_bytes(b"real-paper-jar")
            dl = await ac.get(f"{ROUTE_WORLD_FILES}/paper-1.21.jar", headers=auth_headers)
            assert dl.status_code == 200
            assert dl.content == b"real-paper-jar"
            manifest = await ac.get(ROUTE_WORLD_MANIFEST, headers=auth_headers)
            assert "paper-1.21.jar" in [entry["path"] for entry in manifest.json()["files"]]

    @pytest.mark.parametrize(
        "raw_rel",
        [
            "server.jar.",
            "ops.json ",
            "CON.txt",
            "cert.pem::$DATA",
            "cloudflared-tunnel./cloudflared.exe",
            "...",
        ],
    )
    async def test_f02_ntfs_and_dos_upload_paths_rejected_with_400(
        self,
        test_app: FastAPI,
        claimed_session: dict[str, Any],
        auth_headers: dict[str, str],
        raw_asgi: Callable[..., Any],
        raw_rel: str,
    ) -> None:
        payload = b"ntfs-bypass"
        status_code, _, _ = await raw_asgi(
            test_app,
            "POST",
            f"{ROUTE_WORLD_FILES}/{raw_rel}",
            headers={
                **claimed_session["headers"],
                FILE_HASH_HEADER: sha256_bytes(payload),
            },
            body=payload,
        )
        assert status_code == 400, f"Expected 400 for POST {raw_rel!r}, got {status_code}"

        dl_status, _, _ = await raw_asgi(
            test_app,
            "GET",
            f"{ROUTE_WORLD_FILES}/{raw_rel}",
            headers=auth_headers,
        )
        assert dl_status == 400, f"Expected 400 for GET {raw_rel!r}, got {dl_status}"

    async def test_f12_streaming_upload_fails_401_after_release_and_host_b_claim(
        self,
        test_app: FastAPI,
        client: httpx.AsyncClient,
        auth_headers: dict[str, str],
        server_settings: ServerSettings,
    ) -> None:
        world_dir = server_settings.resolved_world_dir
        claim_a = await client.post(
            ROUTE_WORLD_SESSION, json={"host_id": "host-a"}, headers=auth_headers
        )
        assert claim_a.status_code == 201
        token_a = claim_a.json()["token"]

        part1 = b"host-a-stale-chunk-1-"
        part2 = b"host-a-stale-chunk-2"
        full_a = part1 + part2
        chunk1_pulled = asyncio.Event()
        allow_finish = asyncio.Event()

        async def paused_stream() -> AsyncIterator[bytes]:
            yield part1
            chunk1_pulled.set()
            await allow_finish.wait()
            yield part2

        upload_task = asyncio.create_task(
            _send_streaming_asgi_request(
                test_app,
                "POST",
                f"{ROUTE_WORLD_FILES}/world/level.dat",
                headers=[
                    ("Authorization", f"Bearer {token_a}"),
                    (FILE_HASH_HEADER, sha256_bytes(full_a)),
                ],
                chunks=paused_stream(),
            )
        )
        await asyncio.wait_for(chunk1_pulled.wait(), timeout=5.0)
        assert len(list(world_dir.rglob(".ph-*.tmp"))) == 1

        # Release Host A's lease, then Host B claims and writes the canonical file.
        rel = await client.delete(
            ROUTE_WORLD_SESSION, headers={"Authorization": f"Bearer {token_a}"}
        )
        assert rel.status_code == 204

        claim_b = await client.post(
            ROUTE_WORLD_SESSION, json={"host_id": "host-b"}, headers=auth_headers
        )
        assert claim_b.status_code == 201
        host_b_bytes = b"host-b-authoritative-world-data"
        up_b = await client.post(
            f"{ROUTE_WORLD_FILES}/world/level.dat",
            content=host_b_bytes,
            headers={
                "Authorization": f"Bearer {claim_b.json()['token']}",
                FILE_HASH_HEADER: sha256_bytes(host_b_bytes),
            },
        )
        assert up_b.status_code == 201

        allow_finish.set()
        status_a, headers_a, _ = await asyncio.wait_for(upload_task, timeout=5.0)
        assert status_a == 401
        assert headers_a.get("www-authenticate") == "Bearer"
        assert (world_dir / "world" / "level.dat").read_bytes() == host_b_bytes
        assert list(world_dir.rglob("*.tmp")) == []

    async def test_f12_streaming_upload_fails_401_after_lease_expiry_and_host_b_claim(
        self,
        settings_factory: Callable[..., ServerSettings],
        client_factory: Callable[..., Any],
        auth_headers: dict[str, str],
    ) -> None:
        # Start 20s in the past so advancing +16s keeps Host B's JWT iat <= wall clock (leeway=0).
        current_time = [datetime.now(UTC) - timedelta(seconds=20)]
        settings = settings_factory(heartbeat_interval=5, lock_timeout=15)
        app = create_app(settings)
        app.state.session_store = SessionStore(
            settings.resolved_meta_dir,
            app.state.token_service,
            heartbeat_interval=settings.heartbeat_interval,
            lock_timeout=settings.lock_timeout,
            clock=lambda: current_time[0],
        )
        world_dir = settings.resolved_world_dir

        async with client_factory(app) as ac:
            claim_a = await ac.post(
                ROUTE_WORLD_SESSION, json={"host_id": "host-a"}, headers=auth_headers
            )
            assert claim_a.status_code == 201
            token_a = claim_a.json()["token"]

            part1 = b"expired-host-part-1-"
            part2 = b"expired-host-part-2"
            chunk1_pulled = asyncio.Event()
            allow_finish = asyncio.Event()

            async def paused_stream() -> AsyncIterator[bytes]:
                yield part1
                chunk1_pulled.set()
                await allow_finish.wait()
                yield part2

            upload_task = asyncio.create_task(
                _send_streaming_asgi_request(
                    app,
                    "POST",
                    f"{ROUTE_WORLD_FILES}/world/level.dat",
                    headers=[
                        ("Authorization", f"Bearer {token_a}"),
                        (FILE_HASH_HEADER, sha256_bytes(part1 + part2)),
                    ],
                    chunks=paused_stream(),
                )
            )
            await asyncio.wait_for(chunk1_pulled.wait(), timeout=5.0)
            assert len(list(world_dir.rglob(".ph-*.tmp"))) == 1

            # Expire Host A's lease, let Host B claim and commit its own world file.
            current_time[0] += timedelta(seconds=16)
            claim_b = await ac.post(
                ROUTE_WORLD_SESSION, json={"host_id": "host-b"}, headers=auth_headers
            )
            assert claim_b.status_code == 201
            host_b_bytes = b"host-b-fresh-level"
            up_b = await ac.post(
                f"{ROUTE_WORLD_FILES}/world/level.dat",
                content=host_b_bytes,
                headers={
                    "Authorization": f"Bearer {claim_b.json()['token']}",
                    FILE_HASH_HEADER: sha256_bytes(host_b_bytes),
                },
            )
            assert up_b.status_code == 201

            allow_finish.set()
            status_a, headers_a, _ = await asyncio.wait_for(upload_task, timeout=5.0)
            assert status_a == 401
            assert headers_a.get("www-authenticate") == "Bearer"
            assert (world_dir / "world" / "level.dat").read_bytes() == host_b_bytes
            assert list(world_dir.rglob("*.tmp")) == []

    @pytest.mark.parametrize(
        "blocked_rel",
        [
            "logs/latest.log",
            "crash-reports/r.txt",
            "cert.pem.bak",
            "api_config.yml",
            "config.yaml~",
            "scratch.tmp",
            "cloudflared-tunnel/alt.yaml",
            ".cloudflared/cert",
            ".env",
            "keystore.p12",
        ],
    )
    async def test_f17_download_rejects_ignored_and_extended_credential_files_with_403(
        self,
        client: httpx.AsyncClient,
        auth_headers: dict[str, str],
        server_settings: ServerSettings,
        blocked_rel: str,
    ) -> None:
        world_dir = server_settings.resolved_world_dir
        target = world_dir / blocked_rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("SENSITIVE-INTERNAL-DATA", encoding="utf-8")

        resp = await client.get(f"{ROUTE_WORLD_FILES}/{blocked_rel}", headers=auth_headers)
        assert resp.status_code == 403, f"Expected 403 for {blocked_rel!r}, got {resp.status_code}"
        assert "SENSITIVE-INTERNAL-DATA" not in resp.text

        manifest = await client.get(ROUTE_WORLD_MANIFEST, headers=auth_headers)
        assert blocked_rel not in [entry["path"] for entry in manifest.json()["files"]]

    async def test_f19_cancel_scope_cleanup_path_conflict_and_stale_tmp_sweep(
        self,
        tmp_path: Path,
        settings_factory: Callable[..., ServerSettings],
        client_factory: Callable[..., Any],
        auth_headers: dict[str, str],
    ) -> None:
        # 1. Shielded cleanup under anyio.CancelScope removes .ph-*.tmp on cancellation.
        direct_world = tmp_path / "cancel_world"
        store = WorldStore(direct_world)
        chunk_received = anyio.Event()

        async def stalling_chunks() -> AsyncIterator[bytes]:
            yield b"partial-data"
            chunk_received.set()
            await anyio.sleep(60)

        with anyio.CancelScope() as scope:

            async def _run_save() -> None:
                await store.save_stream(
                    "world/cancelled.dat",
                    sha256_bytes(b"partial-data"),
                    stalling_chunks(),
                )

            async with anyio.create_task_group() as tg:
                tg.start_soon(_run_save)
                await chunk_received.wait()
                assert len(list(direct_world.rglob(".ph-*.tmp"))) == 1
                scope.cancel()

        assert scope.cancelled_caught is True
        assert list(direct_world.rglob(".ph-*.tmp")) == []
        assert not (direct_world / "world" / "cancelled.dat").exists()

        # 2. cleanup_stale_temp_files removes regular .ph-*.tmp, preserves symlinks & other files.
        outside_target = tmp_path / "outside_keep.txt"
        outside_target.write_bytes(b"do-not-delete")
        (direct_world / ".ph-root.tmp").write_bytes(b"stale-1")
        nested = direct_world / "region"
        nested.mkdir(parents=True, exist_ok=True)
        (nested / ".ph-nested.tmp").write_bytes(b"stale-2")
        regular_file = nested / "r.0.0.mca"
        regular_file.write_bytes(b"keep-region")
        other_tmp = nested / "other.tmp"
        other_tmp.write_bytes(b"keep-other-tmp")
        sym_tmp = nested / ".ph-symlink.tmp"
        sym_tmp.symlink_to(outside_target)
        linked_dir_target = tmp_path / "linked_dir_real"
        linked_dir_target.mkdir()
        linked_dir_tmp = linked_dir_target / ".ph-linked.tmp"
        linked_dir_tmp.write_bytes(b"keep-outside-dir")
        (direct_world / "linked_dir").symlink_to(linked_dir_target)

        removed = store.cleanup_stale_temp_files()
        assert removed == 2
        assert not (direct_world / ".ph-root.tmp").exists()
        assert not (nested / ".ph-nested.tmp").exists()
        assert regular_file.read_bytes() == b"keep-region"
        assert other_tmp.read_bytes() == b"keep-other-tmp"
        assert sym_tmp.is_symlink()
        assert outside_target.read_bytes() == b"do-not-delete"
        assert linked_dir_tmp.read_bytes() == b"keep-outside-dir"

        # 3. Uploading foo/bar when foo is an existing regular file returns 409 (not 500),
        #    and lifespan startup sweeps stale .ph-*.tmp files automatically.
        settings = settings_factory()
        settings.resolved_world_dir.mkdir(parents=True, exist_ok=True)
        startup_stale = settings.resolved_world_dir / ".ph-startup.tmp"
        startup_stale.write_bytes(b"stale-at-boot")
        existing_file = settings.resolved_world_dir / "foo"
        existing_file.write_bytes(b"regular-file")

        app = create_app(settings)
        async with client_factory(app) as ac:
            assert not startup_stale.exists()
            claim = await ac.post(
                ROUTE_WORLD_SESSION, json={"host_id": "conflict-host"}, headers=auth_headers
            )
            assert claim.status_code == 201
            payload = b"nested-under-file"
            conflict = await ac.post(
                f"{ROUTE_WORLD_FILES}/foo/bar",
                content=payload,
                headers={
                    "Authorization": f"Bearer {claim.json()['token']}",
                    FILE_HASH_HEADER: sha256_bytes(payload),
                },
            )
            assert conflict.status_code == 409
            assert existing_file.read_bytes() == b"regular-file"
            assert list(settings.resolved_world_dir.rglob("*.tmp")) == []

    async def test_f20_upload_chunk_idle_timeout_returns_408_and_cleans_tmp(
        self,
        settings_factory: Callable[..., ServerSettings],
        client_factory: Callable[..., Any],
        auth_headers: dict[str, str],
    ) -> None:
        settings = settings_factory(upload_chunk_timeout_seconds=0.05)
        app = create_app(settings)

        async with client_factory(app) as ac:
            claim = await ac.post(
                ROUTE_WORLD_SESSION, json={"host_id": "slow-host"}, headers=auth_headers
            )
            assert claim.status_code == 201
            token = claim.json()["token"]

            async def slow_chunks() -> AsyncIterator[bytes]:
                yield b"first-"
                await asyncio.sleep(0.3)
                yield b"too-late"

            status_code, _, _ = await _send_streaming_asgi_request(
                app,
                "POST",
                f"{ROUTE_WORLD_FILES}/world/slow.dat",
                headers=[
                    ("Authorization", f"Bearer {token}"),
                    (FILE_HASH_HEADER, sha256_bytes(b"first-too-late")),
                ],
                chunks=slow_chunks(),
            )
            assert status_code == 408
            assert not (settings.resolved_world_dir / "world" / "slow.dat").exists()
            assert list(settings.resolved_world_dir.rglob("*.tmp")) == []

    async def test_f20_world_byte_and_file_quotas_return_507_and_handle_overwrites(
        self,
        settings_factory: Callable[..., ServerSettings],
        client_factory: Callable[..., Any],
        auth_headers: dict[str, str],
    ) -> None:
        settings = settings_factory(max_world_bytes=100, max_world_files=2)
        app = create_app(settings)

        async with client_factory(app) as ac:
            claim = await ac.post(
                ROUTE_WORLD_SESSION, json={"host_id": "quota-host"}, headers=auth_headers
            )
            assert claim.status_code == 201
            bearer = {"Authorization": f"Bearer {claim.json()['token']}"}

            # Single upload exceeding max_world_bytes via Content-Length -> 507.
            oversized = b"x" * 101
            r_decl = await ac.post(
                f"{ROUTE_WORLD_FILES}/world/too_big.dat",
                content=oversized,
                headers={**bearer, FILE_HASH_HEADER: sha256_bytes(oversized)},
            )
            assert r_decl.status_code == 507

            # Chunked upload exceeding max_world_bytes without Content-Length -> 507.
            async def big_chunks() -> AsyncIterator[bytes]:
                yield b"y" * 60
                yield b"y" * 45

            r_chunked_status, _, _ = await _send_streaming_asgi_request(
                app,
                "POST",
                f"{ROUTE_WORLD_FILES}/world/chunked_big.dat",
                headers=[
                    ("Authorization", bearer["Authorization"]),
                    (FILE_HASH_HEADER, sha256_bytes(b"y" * 105)),
                ],
                chunks=big_chunks(),
            )
            assert r_chunked_status == 507

            # Upload 80-byte file a.dat -> 201.
            data_a1 = b"a" * 80
            assert (
                await ac.post(
                    f"{ROUTE_WORLD_FILES}/world/a.dat",
                    content=data_a1,
                    headers={**bearer, FILE_HASH_HEADER: sha256_bytes(data_a1)},
                )
            ).status_code == 201

            # Overwriting a.dat with 90 bytes succeeds (80 prior bytes excluded: 0 + 90 <= 100).
            data_a2 = b"A" * 90
            assert (
                await ac.post(
                    f"{ROUTE_WORLD_FILES}/world/a.dat",
                    content=data_a2,
                    headers={**bearer, FILE_HASH_HEADER: sha256_bytes(data_a2)},
                )
            ).status_code == 201
            assert (settings.resolved_world_dir / "world" / "a.dat").read_bytes() == data_a2

            # Adding 20-byte b.dat pushes total to 110 > 100 -> 507.
            data_b_big = b"b" * 20
            assert (
                await ac.post(
                    f"{ROUTE_WORLD_FILES}/world/b.dat",
                    content=data_b_big,
                    headers={**bearer, FILE_HASH_HEADER: sha256_bytes(data_b_big)},
                )
            ).status_code == 507

            # Adding 10-byte b.dat fits exactly (100 bytes, 2 files) -> 201.
            data_b_ok = b"b" * 10
            assert (
                await ac.post(
                    f"{ROUTE_WORLD_FILES}/world/b.dat",
                    content=data_b_ok,
                    headers={**bearer, FILE_HASH_HEADER: sha256_bytes(data_b_ok)},
                )
            ).status_code == 201

            # Adding a 3rd file (even 0 bytes) exceeds max_world_files=2 -> 507.
            assert (
                await ac.post(
                    f"{ROUTE_WORLD_FILES}/world/c.dat",
                    content=b"",
                    headers={**bearer, FILE_HASH_HEADER: sha256_bytes(b"")},
                )
            ).status_code == 507

            # Overwriting existing b.dat still succeeds at max_world_files=2 -> 201.
            data_b2 = b"B" * 10
            assert (
                await ac.post(
                    f"{ROUTE_WORLD_FILES}/world/b.dat",
                    content=data_b2,
                    headers={**bearer, FILE_HASH_HEADER: sha256_bytes(data_b2)},
                )
            ).status_code == 201
            assert list(settings.resolved_world_dir.rglob("*.tmp")) == []


class TestProxyAndRateLimitHardening:
    async def test_f13_trusted_proxy_headers_xff_right_to_left_and_cf_opt_in(
        self,
        settings_factory: Callable[..., ServerSettings],
        client_factory: Callable[..., Any],
        auth_headers: dict[str, str],
    ) -> None:
        settings = settings_factory(
            trusted_proxy_headers=True,
            trusted_proxy_ips=("127.0.0.1", "10.0.0.0/8"),
            trust_cf_connecting_ip=False,
        )
        app = create_app(settings)
        session_file = settings.resolved_meta_dir / "session.json"

        async with client_factory(app) as ac:
            # 1. Untrusted peer IP: spoofed XFF and CF-Connecting-IP are ignored.
            untrusted_status, _, body = await _send_streaming_asgi_request(
                app,
                "POST",
                ROUTE_WORLD_SESSION,
                headers=[
                    (API_KEY_HEADER, auth_headers[API_KEY_HEADER]),
                    ("content-type", "application/json"),
                    ("x-forwarded-for", "203.0.113.50"),
                    ("cf-connecting-ip", "203.0.113.99"),
                ],
                body=json.dumps({"host_id": "untrusted-peer"}).encode("utf-8"),
                client=("198.51.100.9", 44444),
            )
            assert untrusted_status == 201
            persisted = json.loads(session_file.read_text(encoding="utf-8"))
            assert persisted["host"]["ip_address"] == "198.51.100.9"
            token = json.loads(body.decode("utf-8"))["token"]
            assert (
                await ac.delete(ROUTE_WORLD_SESSION, headers={"Authorization": f"Bearer {token}"})
            ).status_code == 204

            # 2. Trusted peer with multiple X-Forwarded-For headers: walk right-to-left skipping
            #    trusted proxies; CF-Connecting-IP ignored when trust_cf_connecting_ip=False.
            multi_status, _, body = await _send_streaming_asgi_request(
                app,
                "POST",
                ROUTE_WORLD_SESSION,
                headers=[
                    (API_KEY_HEADER, auth_headers[API_KEY_HEADER]),
                    ("content-type", "application/json"),
                    ("cf-connecting-ip", "203.0.113.77"),
                    ("x-forwarded-for", "203.0.113.1, 198.51.100.22"),
                    ("x-forwarded-for", "10.0.0.5, 127.0.0.1"),
                ],
                body=json.dumps({"host_id": "multi-xff"}).encode("utf-8"),
                client=("127.0.0.1", 50000),
            )
            assert multi_status == 201
            persisted = json.loads(session_file.read_text(encoding="utf-8"))
            assert persisted["host"]["ip_address"] == "198.51.100.22"
            token = json.loads(body.decode("utf-8"))["token"]
            assert (
                await ac.delete(ROUTE_WORLD_SESSION, headers={"Authorization": f"Bearer {token}"})
            ).status_code == 204

            # 3. Malformed rightmost untrusted hop halts walk and falls back to peer IP.
            bad_hop_status, _, body = await _send_streaming_asgi_request(
                app,
                "POST",
                ROUTE_WORLD_SESSION,
                headers=[
                    (API_KEY_HEADER, auth_headers[API_KEY_HEADER]),
                    ("content-type", "application/json"),
                    ("x-forwarded-for", "203.0.113.8, not-an-ip, 127.0.0.1"),
                ],
                body=json.dumps({"host_id": "bad-hop"}).encode("utf-8"),
                client=("127.0.0.1", 50000),
            )
            assert bad_hop_status == 201
            persisted = json.loads(session_file.read_text(encoding="utf-8"))
            assert persisted["host"]["ip_address"] == "127.0.0.1"
            token = json.loads(body.decode("utf-8"))["token"]
            assert (
                await ac.delete(ROUTE_WORLD_SESSION, headers={"Authorization": f"Bearer {token}"})
            ).status_code == 204

        # 4. trust_cf_connecting_ip=True honors single valid CF-Connecting-IP from trusted peer,
        #    rejects duplicate CF-Connecting-IP headers (falls back to XFF), and still ignores
        #    headers from untrusted peers.
        cf_settings = settings_factory(
            trusted_proxy_headers=True,
            trusted_proxy_ips="127.0.0.1, 10.0.0.0/8",
            trust_cf_connecting_ip=True,
        )
        cf_app = create_app(cf_settings)
        cf_session_file = cf_settings.resolved_meta_dir / "session.json"
        async with client_factory(cf_app) as cf_ac:
            cf_ok, _, body = await _send_streaming_asgi_request(
                cf_app,
                "POST",
                ROUTE_WORLD_SESSION,
                headers=[
                    (API_KEY_HEADER, auth_headers[API_KEY_HEADER]),
                    ("content-type", "application/json"),
                    ("cf-connecting-ip", "203.0.113.77"),
                    ("x-forwarded-for", "198.51.100.33"),
                ],
                body=json.dumps({"host_id": "cf-single"}).encode("utf-8"),
                client=("10.1.2.3", 50000),
            )
            assert cf_ok == 201
            cf_persisted = json.loads(cf_session_file.read_text(encoding="utf-8"))
            assert cf_persisted["host"]["ip_address"] == "203.0.113.77"
            token = json.loads(body.decode("utf-8"))["token"]
            assert (
                await cf_ac.delete(
                    ROUTE_WORLD_SESSION, headers={"Authorization": f"Bearer {token}"}
                )
            ).status_code == 204

            # Duplicate CF-Connecting-IP headers are ambiguous -> falls through to XFF.
            cf_dup, _, body = await _send_streaming_asgi_request(
                cf_app,
                "POST",
                ROUTE_WORLD_SESSION,
                headers=[
                    (API_KEY_HEADER, auth_headers[API_KEY_HEADER]),
                    ("content-type", "application/json"),
                    ("cf-connecting-ip", "203.0.113.77"),
                    ("cf-connecting-ip", "203.0.113.88"),
                    ("x-forwarded-for", "198.51.100.33"),
                ],
                body=json.dumps({"host_id": "cf-dup"}).encode("utf-8"),
                client=("127.0.0.1", 50000),
            )
            assert cf_dup == 201
            cf_dup_persisted = json.loads(cf_session_file.read_text(encoding="utf-8"))
            assert cf_dup_persisted["host"]["ip_address"] == "198.51.100.33"

    async def test_f13_401_flood_triggers_429_without_starving_active_host_heartbeat(
        self,
        settings_factory: Callable[..., ServerSettings],
        client_factory: Callable[..., Any],
        auth_headers: dict[str, str],
    ) -> None:
        settings = settings_factory(rate_limit_requests=3, rate_limit_window_seconds=60)
        app = create_app(settings)

        async with client_factory(app) as ac:
            claim = await ac.post(
                ROUTE_WORLD_SESSION, json={"host_id": "active-host"}, headers=auth_headers
            )
            assert claim.status_code == 201
            bearer = {"Authorization": f"Bearer {claim.json()['token']}"}

            # Flood unauthenticated 401 requests from the exact same IP until throttled.
            bad_headers = {"Authorization": "Bearer invalid.jwt.token"}
            for _ in range(3):
                r = await ac.post(ROUTE_WORLD_SESSION_HEARTBEAT, headers=bad_headers)
                assert r.status_code == 401

            throttled = await ac.post(ROUTE_WORLD_SESSION_HEARTBEAT, headers=bad_headers)
            assert throttled.status_code == 429
            assert int(throttled.headers["retry-after"]) >= 1

            # Active Host's heartbeat and upload from the SAME IP still succeed.
            hb = await ac.post(ROUTE_WORLD_SESSION_HEARTBEAT, headers=bearer)
            assert hb.status_code == 200
            assert hb.json()["host_id"] == "active-host"

            save_data = b"world-save-during-flood"
            up = await ac.post(
                f"{ROUTE_WORLD_FILES}/world/save.dat",
                content=save_data,
                headers={**bearer, FILE_HASH_HEADER: sha256_bytes(save_data)},
            )
            assert up.status_code == 201

    def test_f13_rate_limiter_evicts_expired_buckets_before_active_ones(self) -> None:
        now = [0.0]
        limiter = RateLimiter(max_requests=1, window_seconds=10.0, max_keys=2, clock=lambda: now[0])

        # t=0: exhaust k_exp.
        assert limiter.allow("k_exp") == (True, 0)
        # t=6: exhaust k_act. Order: [k_exp (LRU), k_act (MRU)].
        now[0] = 6.0
        assert limiter.allow("k_act") == (True, 0)
        # t=7: rejected hit on k_exp moves k_exp to MRU without refreshing its timestamp (still 0).
        # Order is now [k_act (LRU, ts=6), k_exp (MRU, ts=0)].
        now[0] = 7.0
        allowed, _ = limiter.allow("k_exp")
        assert allowed is False

        # t=11: cutoff=1.0 -> k_exp is fully expired (ts=0), k_act is still active (ts=6).
        now[0] = 11.0
        assert limiter.allow("k_new") == (True, 0)
        assert len(limiter) == 2

        # k_act (even though LRU) must NOT have been evicted and remains rate-limited.
        act_allowed, retry_after = limiter.check("k_act")
        assert act_allowed is False
        assert retry_after >= 1

    async def test_f18_api_key_validation_download_quota_and_endpoint_throttling(
        self,
        settings_factory: Callable[..., ServerSettings],
        client_factory: Callable[..., Any],
        auth_headers: dict[str, str],
        dist_repo_root: Path,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        # 1. Short (<24 chars) and placeholder API keys are rejected.
        for bad_api_key in (
            "short",
            "x" * 23,
            "changeme-12345678901234567890",
            "your-api-key-123456789012345",
            "example-api-key-123456789012",
            "default_api_key_123456789012",
            "insecure-api-key-12345678901",
        ):
            with pytest.raises(ValueError, match="PEERHOST_API_KEY"):
                settings_factory(api_key=bad_api_key, require_api_key=True).validate_runtime()
            with pytest.raises(ValueError, match="PEERHOST_API_KEY"):
                settings_factory(api_key=bad_api_key, require_api_key=False).validate_runtime()

        # Exactly 24 non-placeholder chars passes (and leading/trailing whitespace is stripped).
        valid = settings_factory(api_key="  " + "k" * 24 + "  ", require_api_key=True)
        assert valid.api_key == "k" * 24
        valid.validate_runtime()

        with caplog.at_level("WARNING", logger="peerhost.server.config"):
            settings_factory(api_key="", require_api_key=False).validate_runtime()
        assert any("PEERHOST_REQUIRE_API_KEY" in rec.message for rec in caplog.records)

        # 2. Previously unthrottled endpoints enforce rate limits.
        settings = settings_factory(
            repo_root=dist_repo_root,
            rate_limit_requests=2,
            rate_limit_window_seconds=60,
        )
        app = create_app(settings)
        sample = settings.resolved_world_dir / "world" / "tiny.dat"
        sample.parent.mkdir(parents=True, exist_ok=True)
        sample.write_bytes(b"ok")

        async with client_factory(app) as ac:
            for route in (ROUTE_WORLD_SESSION, ROUTE_WORLD_CONFIG, ROUTE_LAUNCHER_SOURCE):
                assert (await ac.get(route, headers=auth_headers)).status_code == 200
                assert (await ac.get(route, headers=auth_headers)).status_code == 200
                limited = await ac.get(route, headers=auth_headers)
                assert limited.status_code == 429, f"Expected 429 for {route}"
                assert int(limited.headers["retry-after"]) >= 1

            # session_release: 2 allowed releases, 3rd hits 429 and keeps the lock intact.
            for idx in range(2):
                claimed = await app.state.session_store.claim(f"rel-host-{idx}", "127.0.0.1")
                rel = await ac.delete(
                    ROUTE_WORLD_SESSION,
                    headers={"Authorization": f"Bearer {claimed.token}"},
                )
                assert rel.status_code == 204

            third = await app.state.session_store.claim("rel-host-2", "127.0.0.1")
            rel_limited = await ac.delete(
                ROUTE_WORLD_SESSION,
                headers={"Authorization": f"Bearer {third.token}"},
            )
            assert rel_limited.status_code == 429
            assert int(rel_limited.headers["retry-after"]) >= 1
            status_after = await app.state.session_store.status()
            assert status_after.is_locked is True
            assert status_after.host_id == "rel-host-2"

            # world_download allows generous floor (>= 600 even when rate_limit_requests=2)
            # and throttles once 600 hits are consumed.
            for _ in range(10):
                assert (
                    await ac.get(f"{ROUTE_WORLD_FILES}/world/tiny.dat", headers=auth_headers)
                ).status_code == 200
            for _ in range(589):
                allowed, _ = app.state.rate_limiter.allow(
                    "world_download:127.0.0.1", max_requests=600
                )
                assert allowed is True
            assert (
                await ac.get(f"{ROUTE_WORLD_FILES}/world/tiny.dat", headers=auth_headers)
            ).status_code == 200
            dl_limited = await ac.get(
                f"{ROUTE_WORLD_FILES}/world/tiny.dat", headers=auth_headers
            )
            assert dl_limited.status_code == 429
            assert int(dl_limited.headers["retry-after"]) >= 1

        # 3. world_download scales to 5x when rate_limit_requests * 5 > 600 (150 * 5 = 750).
        scaled_settings = settings_factory(rate_limit_requests=150, rate_limit_window_seconds=60)
        scaled_app = create_app(scaled_settings)
        async with client_factory(scaled_app) as sac:
            for _ in range(749):
                allowed, _ = scaled_app.state.rate_limiter.allow(
                    "world_download:127.0.0.1", max_requests=750
                )
                assert allowed is True
            assert (
                await sac.get(f"{ROUTE_WORLD_FILES}/world/tiny.dat", headers=auth_headers)
            ).status_code == 200
            assert (
                await sac.get(f"{ROUTE_WORLD_FILES}/world/tiny.dat", headers=auth_headers)
            ).status_code == 429


class TestSecurityHeadersConfigAndTunnel:
    async def test_security_headers_present_and_no_store_on_session_routes(
        self,
        client: httpx.AsyncClient,
        auth_headers: dict[str, str],
    ) -> None:
        health = await client.get("/health")
        assert health.status_code == 200
        assert health.headers.get("x-content-type-options") == "nosniff"
        assert "no-store" not in health.headers.get("cache-control", "")

        cfg = await client.get(ROUTE_WORLD_CONFIG, headers=auth_headers)
        assert cfg.status_code == 200
        assert cfg.headers.get("x-content-type-options") == "nosniff"

        unauth = await client.get(ROUTE_WORLD_SESSION)
        assert unauth.status_code == 401
        assert unauth.headers.get("x-content-type-options") == "nosniff"
        assert unauth.headers.get("cache-control") == "no-store"

        claim = await client.post(
            ROUTE_WORLD_SESSION, json={"host_id": "hdr-host"}, headers=auth_headers
        )
        assert claim.status_code == 201
        assert claim.headers.get("x-content-type-options") == "nosniff"
        assert claim.headers.get("cache-control") == "no-store"

        bearer = {"Authorization": f"Bearer {claim.json()['token']}"}
        hb = await client.post(ROUTE_WORLD_SESSION_HEARTBEAT, headers=bearer)
        assert hb.status_code == 200
        assert hb.headers.get("x-content-type-options") == "nosniff"
        assert hb.headers.get("cache-control") == "no-store"

        rel = await client.delete(ROUTE_WORLD_SESSION, headers=bearer)
        assert rel.status_code == 204
        assert rel.headers.get("x-content-type-options") == "nosniff"
        assert rel.headers.get("cache-control") == "no-store"

    def test_disjoint_storage_dirs_and_repr_hides_secrets(
        self,
        tmp_path: Path,
        settings_factory: Callable[..., ServerSettings],
    ) -> None:
        world = tmp_path / "world"
        meta = tmp_path / "meta"
        tunnel = tmp_path / "tunnel"
        fake_repo = tmp_path / "repo"

        # Overlapping world_dir vs meta_dir / tunnel_dir / repo_root must fail validation.
        for bad_kwargs in (
            {"world_dir": world, "meta_dir": world, "tunnel_dir": tunnel},
            {"world_dir": world, "meta_dir": world / "meta", "tunnel_dir": tunnel},
            {"world_dir": meta / "world", "meta_dir": meta, "tunnel_dir": tunnel},
            {"world_dir": world, "meta_dir": meta, "tunnel_dir": world},
            {"world_dir": world, "meta_dir": meta, "tunnel_dir": world / "tunnel"},
            {"world_dir": tunnel / "world", "meta_dir": meta, "tunnel_dir": tunnel},
            {
                "repo_root": fake_repo,
                "world_dir": fake_repo,
                "meta_dir": meta,
                "tunnel_dir": tunnel,
            },
            {
                "repo_root": fake_repo / "nested",
                "world_dir": fake_repo,
                "meta_dir": meta,
                "tunnel_dir": tunnel,
            },
        ):
            with pytest.raises(ValidationError):
                settings_factory(**bad_kwargs)

        # repr(settings) must redact secret_key and api_key.
        secret = "ultra-secret-jwt-signing-key-9876543210abcdef"
        api_key = "ultra-secret-api-key-9876543210abcdef"
        settings = settings_factory(secret_key=secret, api_key=api_key)
        rendered = repr(settings)
        assert secret not in rendered
        assert api_key not in rendered
        assert "secret_key=" not in rendered
        assert "(api_key=" not in rendered
        assert " api_key=" not in rendered

    def test_create_app_none_respects_peerhost_enable_docs_env(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.delenv("PEERHOST_ENABLE_DOCS", raising=False)
        disabled_app = create_app(None)
        assert disabled_app.docs_url is None
        assert disabled_app.redoc_url is None
        assert disabled_app.openapi_url is None
        assert disabled_app.state.initialized is False

        monkeypatch.setenv("PEERHOST_ENABLE_DOCS", "true")
        enabled_app = create_app(None)
        assert enabled_app.docs_url == "/docs"
        assert enabled_app.redoc_url == "/redoc"
        assert enabled_app.openapi_url == "/openapi.json"
        assert enabled_app.state.initialized is False

    async def test_api_tunnel_manager_strips_peerhost_env_and_rejects_symlinks(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        real_dir = tmp_path / "real_tunnel"
        real_dir.mkdir()
        exe = real_dir / executable_name("cloudflared")
        exe.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
        cfg = real_dir / "api_config.yaml"
        cfg.write_text("tunnel: test\n", encoding="utf-8")

        spawned: list[dict[str, Any]] = []

        class _FakeProc:
            pid = 424242
            returncode: int | None = 0
            stdout = None
            stderr = None

            async def wait(self) -> int:
                return 0

        async def fake_exec(*args: Any, **kwargs: Any) -> _FakeProc:
            spawned.append({"args": args, "kwargs": kwargs})
            return _FakeProc()

        monkeypatch.setattr(asyncio, "create_subprocess_exec", fake_exec)
        monkeypatch.setenv("PEERHOST_SECRET_KEY", "must-not-leak-secret")
        monkeypatch.setenv("PEERHOST_API_KEY", "must-not-leak-api-key")
        monkeypatch.setenv("TUNNEL_TOKEN", "must-not-leak-token")
        monkeypatch.setenv("PEERHOST_SAFE_PROBE_NON_PREFIX", "nope")
        monkeypatch.setenv("SAFE_TUNNEL_MARKER", "keep-me")

        # Symlinked tunnel_dir is rejected before spawning cloudflared.
        sym_dir = tmp_path / "symlink_tunnel"
        sym_dir.symlink_to(real_dir)
        assert await ApiTunnelManager(sym_dir).start() is False
        assert spawned == []

        # Symlinked binary or config inside a real directory is also rejected.
        sym_asset_dir = tmp_path / "sym_assets"
        sym_asset_dir.mkdir()
        (sym_asset_dir / executable_name("cloudflared")).symlink_to(exe)
        (sym_asset_dir / "api_config.yaml").write_text("tunnel: test\n", encoding="utf-8")
        assert await ApiTunnelManager(sym_asset_dir).start() is False
        assert spawned == []

        # Real tunnel_dir starts with sanitized environment stripping PEERHOST_* and TUNNEL_TOKEN.
        manager = ApiTunnelManager(real_dir, tunnel_name="PeerHost-API")
        assert await manager.start() is True
        await manager.stop()
        assert len(spawned) == 1
        child_env = spawned[0]["kwargs"]["env"]
        assert child_env is not None
        assert not any(k.upper().startswith("PEERHOST_") for k in child_env)
        assert "TUNNEL_TOKEN" not in child_env
        assert child_env.get("SAFE_TUNNEL_MARKER") == "keep-me"

    def test_settings_example_json_loads_cleanly(
        self, tmp_path: Path, server_settings: ServerSettings
    ) -> None:
        example_file = default_repo_root() / "app" / "settings.example.json"
        loaded = ServerSettings.load(
            settings_file=example_file,
            storage_dir=tmp_path / "example_storage",
        )
        assert loaded.algorithm == "HS256"
        assert loaded.server_jar == "server.jar"
        assert loaded.secret_key == ""
        assert loaded.start_command is not None
        assert "-Dusing.aikars.flags" not in loaded.start_command
        assert "-Daikars.new.flags" not in loaded.start_command

        with_secrets = ServerSettings.load(
            settings_file=example_file,
            storage_dir=tmp_path / "example_storage",
            secret_key=server_settings.secret_key,
            api_key=server_settings.api_key,
        )
        with_secrets.validate_runtime()

