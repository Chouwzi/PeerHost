"""Shared pytest fixtures for PeerHost unit and integration test suites.

All filesystem state is isolated inside pytest's ``tmp_path`` so running tests
never creates or modifies files under the repository's ``app/storage/`` directory.
"""

from __future__ import annotations

import os
from collections.abc import AsyncIterator, Callable, Iterator
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi import FastAPI

from peerhost.server.app import create_app
from peerhost.server.config import ServerSettings
from peerhost.shared.protocol import API_KEY_HEADER, ROUTE_WORLD_SESSION

TEST_SECRET_KEY: str = "a9f8e7d6c5b4a39281706f5e4d3c2b1a9f8e7d6c5b4a39281706f5e4d3c2b1a0"
TEST_API_KEY: str = "peerhost-test-api-key-9f8e7d6c5b4a3210"
TEST_HOST_ID: str = "test-host-1"


@pytest.fixture(autouse=True)
def clean_peerhost_env(monkeypatch: pytest.MonkeyPatch) -> Iterator[None]:
    """Strip any ambient ``PEERHOST_*`` environment variables during each test."""
    for key in list(os.environ):
        if key.upper().startswith("PEERHOST_"):
            monkeypatch.delenv(key, raising=False)
    yield


def make_server_settings(tmp_path: Path, **overrides: Any) -> ServerSettings:
    """Build an isolated :class:`ServerSettings` rooted under ``tmp_path``."""
    storage_dir = tmp_path / "storage"
    defaults: dict[str, Any] = {
        "secret_key": TEST_SECRET_KEY,
        "api_key": TEST_API_KEY,
        "require_api_key": True,
        "allow_anonymous_read": False,
        "heartbeat_interval": 10,
        "lock_timeout": 60,
        "max_upload_bytes": 1024 * 1024,
        "rate_limit_requests": 120,
        "rate_limit_window_seconds": 60,
        "storage_dir": storage_dir,
        "world_dir": storage_dir / "world_data",
        "meta_dir": storage_dir / "meta",
        "tunnel_dir": storage_dir / "server_tunnel",
        "enable_tunnel": False,
        "enable_docs": False,
    }
    defaults.update(overrides)
    return ServerSettings(**defaults)


@asynccontextmanager
async def open_test_client(
    app: FastAPI,
    *,
    raise_app_exceptions: bool = True,
    client_addr: tuple[str, int] = ("127.0.0.1", 50000),
    base_url: str = "http://testserver",
    run_lifespan: bool = True,
) -> AsyncIterator[httpx.AsyncClient]:
    """Open an ``httpx.AsyncClient`` bound directly to a FastAPI ASGI app."""
    transport = httpx.ASGITransport(
        app=app,
        raise_app_exceptions=raise_app_exceptions,
        client=client_addr,
    )
    if run_lifespan:
        async with (
            app.router.lifespan_context(app),
            httpx.AsyncClient(transport=transport, base_url=base_url) as async_client,
        ):
            yield async_client
    else:
        async with httpx.AsyncClient(transport=transport, base_url=base_url) as async_client:
            yield async_client


async def send_raw_asgi_request(
    app: FastAPI,
    method: str,
    path: str,
    *,
    raw_path: bytes | None = None,
    headers: dict[str, str] | None = None,
    body: bytes = b"",
    client: tuple[str, int] | None = ("127.0.0.1", 50000),
) -> tuple[int, dict[str, str], bytes]:
    """Send an un-normalized raw ASGI HTTP request directly to ``app``.

    Useful for exercising path-traversal payloads without client-side dot-segment
    normalization and for simulating ``request.client is None``.
    """
    encoded_headers = [
        (k.lower().encode("latin-1"), v.encode("latin-1"))
        for k, v in (headers or {}).items()
    ]
    if body and not any(k == b"content-length" for k, _ in encoded_headers):
        encoded_headers.append((b"content-length", str(len(body)).encode("latin-1")))

    scope: dict[str, Any] = {
        "type": "http",
        "asgi": {"version": "3.0", "spec_version": "2.3"},
        "http_version": "1.1",
        "method": method.upper(),
        "scheme": "http",
        "path": path,
        "raw_path": raw_path if raw_path is not None else path.encode("ascii"),
        "query_string": b"",
        "root_path": "",
        "headers": encoded_headers,
        "client": client,
        "server": ("testserver", 80),
    }

    sent = False

    async def receive() -> dict[str, Any]:
        nonlocal sent
        if not sent:
            sent = True
            return {"type": "http.request", "body": body, "more_body": False}
        return {"type": "http.disconnect"}

    status_code = 0
    response_headers: dict[str, str] = {}
    chunks: list[bytes] = []

    async def send(message: dict[str, Any]) -> None:
        nonlocal status_code
        if message["type"] == "http.response.start":
            status_code = int(message["status"])
            for raw_k, raw_v in message.get("headers", []):
                response_headers[raw_k.decode("latin-1").lower()] = raw_v.decode("latin-1")
        elif message["type"] == "http.response.body":
            chunk = message.get("body", b"")
            if chunk:
                chunks.append(chunk)

    await app(scope, receive, send)
    return status_code, response_headers, b"".join(chunks)


@pytest.fixture
def server_settings(tmp_path: Path) -> ServerSettings:
    """Isolated runtime-valid :class:`ServerSettings` with storage under ``tmp_path``."""
    return make_server_settings(tmp_path)


@pytest.fixture
def settings_factory(tmp_path: Path) -> Callable[..., ServerSettings]:
    """Return a factory creating isolated :class:`ServerSettings` under ``tmp_path``."""

    def _build(**overrides: Any) -> ServerSettings:
        return make_server_settings(tmp_path, **overrides)

    return _build


@pytest.fixture
def client_factory() -> Callable[..., Any]:
    """Return the async context manager helper for opening ASGI ``httpx.AsyncClient`` instances."""
    return open_test_client


@pytest.fixture
def raw_asgi() -> Callable[..., Any]:
    """Return the raw un-normalized ASGI HTTP request helper."""
    return send_raw_asgi_request


@pytest.fixture
async def test_app(server_settings: ServerSettings) -> AsyncIterator[FastAPI]:
    """FastAPI application instance with managed lifespan active for the test."""
    app = create_app(server_settings)
    async with app.router.lifespan_context(app):
        yield app


@pytest.fixture
async def client(test_app: FastAPI) -> AsyncIterator[httpx.AsyncClient]:
    """Async HTTPX client connected via ASGI transport to ``test_app``."""
    async with open_test_client(test_app, run_lifespan=False) as async_client:
        yield async_client


@pytest.fixture
def auth_headers(server_settings: ServerSettings) -> dict[str, str]:
    """HTTP headers supplying the configured ``X-API-Key``."""
    return {API_KEY_HEADER: server_settings.api_key}


@pytest.fixture
async def claimed_session(
    client: httpx.AsyncClient,
    auth_headers: dict[str, str],
) -> dict[str, Any]:
    """Claim an exclusive Host session and return token metadata plus Bearer headers."""
    response = await client.post(
        ROUTE_WORLD_SESSION,
        json={"host_id": TEST_HOST_ID},
        headers=auth_headers,
    )
    assert response.status_code == 201, response.text
    payload = response.json()
    return {
        "host_id": TEST_HOST_ID,
        "token": payload["token"],
        "heartbeat_interval": payload["heartbeat_interval"],
        "lock_timeout": payload["lock_timeout"],
        "headers": {"Authorization": f"Bearer {payload['token']}"},
    }


@pytest.fixture
def dist_repo_root(tmp_path: Path) -> Path:
    """Create a minimal isolated repository layout for distribution security tests."""
    root = tmp_path / "fake_repo"
    files: dict[str, str] = {
        "src/peerhost/__init__.py": '__version__ = "1.0.0"\n',
        "src/peerhost/shared/__init__.py": "",
        "src/peerhost/shared/paths.py": "# shared paths\n",
        "src/peerhost/shared/catalogs.py": "# allowed filename containing 'logs'\n",
        "src/peerhost/shared/__pycache__/paths.cpython-312.pyc": "bytecode",
        "src/peerhost/client/__init__.py": "",
        "src/peerhost/client/app.py": "# client app\n",
        "src/peerhost/client/world_sync.py": "# allowed filename containing 'world'\n",
        "src/peerhost/client/notes.txt": "non-python file must be excluded\n",
        "src/peerhost/client/world/level.py": "# inside excluded 'world' dir\n",
        "src/peerhost/client/logs/trace.py": "# inside excluded 'logs' dir\n",
        "src/peerhost/client/cache/cached.py": "# inside excluded 'cache' dir\n",
        "src/peerhost/client/settings.json": '{"secret": true}\n',
        "src/peerhost/client/.env": "PEERHOST_API_KEY=leaked\n",
        "src/peerhost/server/__init__.py": "",
        "src/peerhost/server/app.py": "# SERVER SECRET CODE MUST NOT BE SERVED\n",
        "client/client.py": "print('client entrypoint')\n",
        "client/requirements.txt": "httpx>=0.27,<1\nrich>=13.7\n",
        "client/settings.json": '{"api_key": "must-not-leak"}\n',
        "client/.env": "SECRET=must-not-leak\n",
        "client/cache/.session_token": "raw.jwt.token\n",
        "client/world/level.dat": "world-bytes",
        "client/logs/a.log": "log-line\n",
        "client_launcher/launcher.py": "print('launcher source')\n",
        "app/settings.example.json": '{"secret_key": "example"}\n',
    }
    for rel, content in files.items():
        path = root / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    return root
