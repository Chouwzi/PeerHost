"""Unit tests for ``peerhost.client`` and the ``client/client.py`` compatibility shim.

Uses a clean :class:`InMemoryCoordinatorAdapter` implementing :class:`CoordinatorPort`
(per ``.agents/skills/codebase-design/DEEPENING.md``) to exercise :class:`SyncEngine`
and :class:`ClientApp` across their real seam without network mocks, alongside
``httpx.MockTransport`` tests verifying the production :class:`HttpxCoordinatorAdapter`.
"""

from __future__ import annotations

import asyncio
import inspect
import io
import json
import logging
import os
import stat
import subprocess
import sys
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from types import TracebackType
from typing import Any

import httpx
import pytest
from pydantic import ValidationError
from rich.console import Console

import peerhost.shared.files as shared_files
from peerhost.client.api_client import (
    ConflictError,
    CoordinatorError,
    CoordinatorPort,
    DownloadSink,
    ForbiddenError,
    HttpxCoordinatorAdapter,
    IntegrityError,
    NetworkError,
    NotFoundError,
    PayloadTooLargeError,
    ServerError,
    SessionStoreFile,
    UnauthorizedError,
)
from peerhost.client.app import ClientApp
from peerhost.client.config import ClientSettings
from peerhost.client.game_server import (
    CommandValidationError,
    GameServerManager,
    build_java_command,
    validate_server_jar,
)
from peerhost.client.state_machine import ClientContext, ClientState, StateMachine
from peerhost.client.sync import SyncEngine, SyncReport
from peerhost.client.tunnel import ClientTunnelManager, TunnelConfig
from peerhost.client.ui import ClientUI, RichProgressSink, escape_markup
from peerhost.shared.files import StatCache, sha256_bytes, verify_sha256
from peerhost.shared.paths import default_repo_root
from peerhost.shared.policy import (
    DEFAULT_IGNORED_PATTERNS,
    DEFAULT_READONLY_PATTERNS,
    DEFAULT_RESTRICTED_PATTERNS,
    DEFAULT_SYNC_POLICY,
    SyncPolicy,
)
from peerhost.shared.process import ProcessTracker
from peerhost.shared.protocol import (
    API_KEY_HEADER,
    FILE_HASH_HEADER,
    ROUTE_WORLD_CONFIG,
    ROUTE_WORLD_FILES,
    ROUTE_WORLD_MANIFEST,
    ROUTE_WORLD_SESSION,
    ROUTE_WORLD_SESSION_HEARTBEAT,
    FileUploadResponse,
    ManifestFileEntry,
    SessionClaimResponse,
    SessionHeartbeatResponse,
    SessionStatusResponse,
    SessionTimestamps,
    WorldManifestResponse,
    WorldSyncConfigResponse,
)

REPO_ROOT: Path = default_repo_root()
FORBIDDEN_LEGACY_DOMAIN: str = "peerhost.chouwzi.io.vn"


def _make_world_config(**overrides: Any) -> WorldSyncConfigResponse:
    """Build a default :class:`WorldSyncConfigResponse` with optional overrides."""
    defaults: dict[str, Any] = {
        "restricted": list(DEFAULT_RESTRICTED_PATTERNS),
        "ignored": list(DEFAULT_IGNORED_PATTERNS),
        "readonly": list(DEFAULT_READONLY_PATTERNS),
        "start_command": None,
        "mirror_sync": False,
        "tunnel_name": "PeerHost",
        "game_hostname": "play.example.com",
        "game_local_port": 2812,
        "java_version": "21",
        "max_upload_bytes": 10 * 1024 * 1024,
        "jvm_min_memory": "2G",
        "jvm_max_memory": "4G",
        "server_jar": "server.jar",
    }
    defaults.update(overrides)
    return WorldSyncConfigResponse(**defaults)


def _write_exec_python_wrapper(directory: Path, name: str, script_body: str) -> Path:
    """Create a POSIX owner-executable wrapper that ``exec``s ``sys.executable``.

    Using ``exec`` keeps the registered child PID identical to the Python process so
    ``ProcessTracker`` and tree termination observe a single clean process.
    """
    directory.mkdir(parents=True, exist_ok=True)
    script_path = directory / f"{name}.py"
    script_path.write_text(script_body, encoding="utf-8")

    wrapper_path = directory / name
    wrapper_content = f'#!/bin/sh\nexec "{sys.executable}" -u "{script_path}" "$@"\n'
    wrapper_path.write_text(wrapper_content, encoding="utf-8")
    os.chmod(wrapper_path, stat.S_IRWXU)
    return wrapper_path


# ---------------------------------------------------------------------------
# In-memory CoordinatorPort adapter (real seam double per DEEPENING.md)
# ---------------------------------------------------------------------------


class InMemoryCoordinatorAdapter:
    """In-memory :class:`CoordinatorPort` implementation for deterministic unit tests."""

    def __init__(
        self,
        *,
        files: Mapping[str, bytes] | None = None,
        world_config: WorldSyncConfigResponse | None = None,
        policy: SyncPolicy = DEFAULT_SYNC_POLICY,
        heartbeat_interval: int = 1,
        lock_timeout: int = 15,
        chunk_size: int = 16,
    ) -> None:
        self.files: dict[str, bytes] = dict(files or {})
        self.corrupted_downloads: dict[str, bytes] = {}
        self.extra_manifest_entries: list[ManifestFileEntry] = []
        self.world_config: WorldSyncConfigResponse = world_config or _make_world_config()
        self.policy: SyncPolicy = policy
        self.heartbeat_interval = heartbeat_interval
        self.lock_timeout = lock_timeout
        self.chunk_size = chunk_size

        self.is_open = False
        self.active_host_id: str | None = None
        self.active_token: str | None = None
        self._token_seq = 0

        self.download_requests: list[str] = []
        self.upload_attempts: list[tuple[str, str]] = []
        self.heartbeat_calls: int = 0
        self.release_calls: int = 0
        self.force_heartbeat_error: CoordinatorError | None = None
        self.before_upload_read: Callable[[str, Path, str, int], Any] | None = None

    async def open(self) -> None:
        self.is_open = True

    async def close(self) -> None:
        self.is_open = False

    async def __aenter__(self) -> InMemoryCoordinatorAdapter:
        await self.open()
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        await self.close()

    async def claim_session(self, host_id: str) -> SessionClaimResponse:
        if self.active_token is not None:
            raise ConflictError("Session already locked.", status_code=409)
        self._token_seq += 1
        self.active_host_id = host_id
        self.active_token = f"inmem-jwt-token-{self._token_seq}"
        return SessionClaimResponse(
            token=self.active_token,
            heartbeat_interval=self.heartbeat_interval,
            lock_timeout=self.lock_timeout,
        )

    async def heartbeat(self, token: str) -> SessionHeartbeatResponse:
        self.heartbeat_calls += 1
        if self.force_heartbeat_error is not None:
            raise self.force_heartbeat_error
        if self.active_token is None or token != self.active_token or self.active_host_id is None:
            raise UnauthorizedError("Invalid or expired lease token.", status_code=401)
        return SessionHeartbeatResponse(
            host_id=self.active_host_id,
            timestamps=SessionTimestamps(
                started_at="2026-01-01T00:00:00Z",
                last_heartbeat="2026-01-01T00:00:01Z",
                expires_at="2026-01-01T00:00:16Z",
            ),
        )

    async def get_session_status(self) -> SessionStatusResponse:
        return SessionStatusResponse(
            is_locked=self.active_token is not None,
            host_id=self.active_host_id,
        )

    async def release_session(self, token: str) -> None:
        self.release_calls += 1
        if self.active_token is None or token != self.active_token:
            raise UnauthorizedError("Invalid or expired lease token.", status_code=401)
        self.active_token = None
        self.active_host_id = None

    async def get_world_config(self) -> WorldSyncConfigResponse:
        return self.world_config

    async def get_world_manifest(self) -> WorldManifestResponse:
        entries = [
            ManifestFileEntry(path=path, hash=sha256_bytes(data), size=len(data))
            for path, data in sorted(self.files.items())
        ]
        entries.extend(self.extra_manifest_entries)
        return WorldManifestResponse(
            files=entries,
            total_files=len(entries),
            total_size=sum(e.size for e in entries),
        )

    async def download_world_file(self, relative_path: str, dest: DownloadSink) -> int:
        self.download_requests.append(relative_path)
        if relative_path in self.corrupted_downloads:
            payload = self.corrupted_downloads[relative_path]
        elif relative_path in self.files:
            payload = self.files[relative_path]
        else:
            raise NotFoundError(f"Missing world file: {relative_path}", status_code=404)

        written = 0
        step = max(1, self.chunk_size)
        for offset in range(0, len(payload), step):
            chunk = payload[offset : offset + step]
            if callable(dest):
                maybe_awaitable = dest(chunk)
                if inspect.isawaitable(maybe_awaitable):
                    await maybe_awaitable
            else:
                dest.write(chunk)
            written += len(chunk)
        return written

    async def upload_world_file(
        self,
        relative_path: str,
        file_path: Path,
        file_hash: str,
        token: str,
    ) -> FileUploadResponse:
        if self.active_token is None or token != self.active_token:
            raise UnauthorizedError("Invalid or expired lease token.", status_code=401)
        allowed, reason = self.policy.can_upload(relative_path)
        if not allowed:
            raise ForbiddenError(f"Blocked by policy: {reason}", status_code=403)

        attempt_num = sum(1 for p, _ in self.upload_attempts if p == relative_path) + 1
        self.upload_attempts.append((relative_path, file_hash.lower()))

        if self.before_upload_read is not None:
            hook_result = self.before_upload_read(relative_path, file_path, file_hash, attempt_num)
            if inspect.isawaitable(hook_result):
                await hook_result

        body = file_path.read_bytes()
        if len(body) > self.world_config.max_upload_bytes:
            raise PayloadTooLargeError("File exceeds max_upload_bytes.", status_code=413)

        actual_hash = sha256_bytes(body)
        if not verify_sha256(actual_hash, file_hash):
            raise IntegrityError(
                f"SHA-256 mismatch for {relative_path}: expected {file_hash}, got {actual_hash}",
                status_code=400,
            )

        self.files[relative_path] = body
        return FileUploadResponse(message="Uploaded")


def test_in_memory_adapter_satisfies_coordinator_port() -> None:
    """Confirm the in-memory test adapter satisfies the runtime-checkable CoordinatorPort seam."""
    adapter = InMemoryCoordinatorAdapter()
    assert isinstance(adapter, CoordinatorPort)


# ---------------------------------------------------------------------------
# ClientSettings.load()
# ---------------------------------------------------------------------------


class TestClientSettings:
    """Verify HTTPS validation, loopback exemptions, precedence, and zero legacy domain."""

    def test_https_enforced_and_trailing_slashes_stripped(self, tmp_path: Path) -> None:
        settings = ClientSettings.load(
            base_dir=tmp_path,
            server_url="https://coord.example.com///",
        )
        assert settings.server_url == "https://coord.example.com"
        assert settings.watch_dir == (tmp_path / "world").resolve()
        assert settings.cache_dir == (tmp_path / "cache").resolve()

    @pytest.mark.parametrize(
        "bad_url",
        [
            "",
            "   ",
            "http://coord.example.com",
            "http://coord.example.com:8000",
            "ftp://coord.example.com",
            "https://user:pass@coord.example.com",
            "https://coord.example.com?token=abc",
            "https://coord.example.com#section",
            "https://coord.example.com/has space",
            "https://coord.example.com\nheader",
            "https://",
        ],
    )
    def test_rejects_insecure_or_malformed_urls(self, tmp_path: Path, bad_url: str) -> None:
        with pytest.raises((ValidationError, ValueError)):
            ClientSettings.load(base_dir=tmp_path, server_url=bad_url)

    @pytest.mark.parametrize(
        ("loopback_url", "expected"),
        [
            ("http://localhost:8000/", "http://localhost:8000"),
            ("http://127.0.0.1:9000///", "http://127.0.0.1:9000"),
            ("http://[::1]:8080/", "http://[::1]:8080"),
        ],
    )
    def test_localhost_http_exemption(
        self,
        tmp_path: Path,
        loopback_url: str,
        expected: str,
    ) -> None:
        settings = ClientSettings.load(base_dir=tmp_path, server_url=loopback_url)
        assert settings.server_url == expected

    def test_allow_insecure_http_opt_in(self, tmp_path: Path) -> None:
        settings = ClientSettings.load(
            base_dir=tmp_path,
            server_url="http://lan-peer.internal:8000/",
            allow_insecure_http=True,
        )
        assert settings.server_url == "http://lan-peer.internal:8000"
        assert settings.allow_insecure_http is True

    def test_json_env_and_override_precedence(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        cfg_file = tmp_path / "settings.json"
        cfg_file.write_text(
            json.dumps(
                {
                    "server_url": "https://from-json.example.com/",
                    "api_key": "json-key",
                    "host_id": "json-host",
                    "sync_concurrency": 3,
                    "debug": False,
                }
            ),
            encoding="utf-8",
        )

        # JSON alone
        from_json = ClientSettings.load(cfg_file)
        assert from_json.server_url == "https://from-json.example.com"
        assert from_json.api_key == "json-key"
        assert from_json.host_id == "json-host"
        assert from_json.sync_concurrency == 3
        assert from_json.debug is False

        # Env overrides JSON
        monkeypatch.setenv("PEERHOST_SERVER_URL", "https://from-env.example.com/")
        monkeypatch.setenv("PEERHOST_API_KEY", "env-key")
        monkeypatch.setenv("PEERHOST_SYNC_CONCURRENCY", "8")
        monkeypatch.setenv("PEERHOST_DEBUG", "true")
        from_env = ClientSettings.load(cfg_file)
        assert from_env.server_url == "https://from-env.example.com"
        assert from_env.api_key == "env-key"
        assert from_env.host_id == "json-host"
        assert from_env.sync_concurrency == 8
        assert from_env.debug is True

        # Explicit kwargs override env and JSON
        from_override = ClientSettings.load(
            cfg_file,
            server_url="https://from-override.example.com/",
            host_id="override-host",
        )
        assert from_override.server_url == "https://from-override.example.com"
        assert from_override.api_key == "env-key"
        assert from_override.host_id == "override-host"

    def test_missing_server_url_has_no_hardcoded_default(self, tmp_path: Path) -> None:
        with pytest.raises((ValidationError, ValueError)):
            ClientSettings.load(base_dir=tmp_path)

    def test_zero_hardcoded_legacy_domain_in_client_sources(self) -> None:
        client_dirs = [REPO_ROOT / "src" / "peerhost" / "client", REPO_ROOT / "client"]
        for root in client_dirs:
            for file_path in root.rglob("*"):
                if not file_path.is_file() or "__pycache__" in file_path.parts:
                    continue
                content = file_path.read_text(encoding="utf-8", errors="ignore")
                assert FORBIDDEN_LEGACY_DOMAIN not in content, (
                    f"Forbidden legacy domain found in {file_path}"
                )

    def test_b4_runtime_dir_sibling_fallback_and_precedence(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """B4: fall back to ../runtime when client/runtime is absent; local and env win."""
        install_root = tmp_path / "install"
        client_dir = install_root / "client"
        sibling_runtime = install_root / "runtime"
        local_runtime = client_dir / "runtime"
        explicit_runtime = tmp_path / "custom_runtime"
        client_dir.mkdir(parents=True)
        sibling_runtime.mkdir()

        # 1. Sibling ../runtime fallback when client/runtime does not exist.
        s_fallback = ClientSettings.load(
            base_dir=client_dir,
            server_url="https://coord.example.com",
        )
        assert s_fallback.runtime_dir == sibling_runtime.resolve()
        # validate_assignment re-validation preserves resolved runtime_dir.
        s_fallback.debug = True
        assert s_fallback.runtime_dir == sibling_runtime.resolve()

        # 2. Local client/runtime takes precedence over sibling ../runtime when present.
        local_runtime.mkdir()
        s_local = ClientSettings.load(
            base_dir=client_dir,
            server_url="https://coord.example.com",
        )
        assert s_local.runtime_dir == local_runtime.resolve()

        # 3. Explicit PEERHOST_RUNTIME_DIR takes precedence over both local and sibling.
        monkeypatch.setenv("PEERHOST_RUNTIME_DIR", str(explicit_runtime))
        s_env = ClientSettings.load(
            base_dir=client_dir,
            server_url="https://coord.example.com",
        )
        assert s_env.runtime_dir == explicit_runtime.resolve()

    def test_settings_file_env_takes_precedence_over_settings_path(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        base_dir = tmp_path / "client"
        base_dir.mkdir()
        (base_dir / "settings.json").write_text(
            json.dumps({"server_url": "https://default-file.example.com", "host_id": "default"}),
            encoding="utf-8",
        )
        path_cfg = tmp_path / "via_path.json"
        path_cfg.write_text(
            json.dumps({"server_url": "https://via-path.example.com", "host_id": "from-path"}),
            encoding="utf-8",
        )
        file_cfg = tmp_path / "via_file.json"
        file_cfg.write_text(
            json.dumps({"server_url": "https://via-file.example.com", "host_id": "from-file"}),
            encoding="utf-8",
        )

        monkeypatch.setenv("PEERHOST_SETTINGS_PATH", str(path_cfg))
        loaded_path = ClientSettings.load(base_dir=base_dir)
        assert loaded_path.server_url == "https://via-path.example.com"
        assert loaded_path.host_id == "from-path"

        monkeypatch.setenv("PEERHOST_SETTINGS_FILE", str(file_cfg))
        loaded_file = ClientSettings.load(base_dir=base_dir)
        assert loaded_file.server_url == "https://via-file.example.com"
        assert loaded_file.host_id == "from-file"


# ---------------------------------------------------------------------------
# SessionStoreFile
# ---------------------------------------------------------------------------


class TestSessionStoreFile:
    """Verify 0o600 permissions, atomic persistence, and zero DEBUG token leakage."""

    def test_atomic_save_load_clear_and_posix_0600_perms(
        self,
        tmp_path: Path,
        caplog: pytest.LogCaptureFixture,
    ) -> None:
        token_path = tmp_path / "cache" / ".session_token"
        test_logger = logging.getLogger("test.peerhost.session_store")
        test_logger.propagate = True
        store = SessionStoreFile(token_path, log=test_logger)

        assert store.load() is None

        secret_token = "eyJhbGciOiJIUzI1NiJ9.SuperSecretPayloadTokenValue.SignatureXYZ987"
        token_prefix = secret_token[:8]

        with caplog.at_level(logging.DEBUG, logger=test_logger.name):
            store.save(secret_token)
            loaded = store.load()
            store.save(secret_token + "Updated")
            reloaded = store.load()
            store.clear()
            after_clear = store.load()

        assert loaded == secret_token
        assert reloaded == secret_token + "Updated"
        assert after_clear is None
        assert not token_path.exists()
        assert list(token_path.parent.glob("*.tmp")) == []

        # Re-save to verify POSIX file permissions directly on disk.
        store.save(secret_token)
        if os.name == "posix":
            mode = stat.S_IMODE(token_path.stat().st_mode)
            assert mode == 0o600

        full_log_text = "\n".join(record.getMessage() for record in caplog.records)
        assert secret_token not in full_log_text
        assert token_prefix not in full_log_text
        assert "SuperSecretPayload" not in full_log_text

    @pytest.mark.parametrize("bad_token", ["", "   ", "line1\nline2", "tok\ren", "tok\x00en"])
    def test_rejects_empty_or_multiline_tokens(self, tmp_path: Path, bad_token: str) -> None:
        store = SessionStoreFile(tmp_path / ".session_token")
        with pytest.raises(ValueError):
            store.save(bad_token)


# ---------------------------------------------------------------------------
# HttpxCoordinatorAdapter via httpx.MockTransport
# ---------------------------------------------------------------------------


class TestHttpxCoordinatorAdapter:
    """Verify connection pooling, auth headers, URL path quoting, and HTTP status mapping."""

    async def test_single_pooled_client_and_headers(self) -> None:
        seen_headers: list[httpx.Headers] = []

        def handler(request: httpx.Request) -> httpx.Response:
            seen_headers.append(request.headers)
            if request.url.path == ROUTE_WORLD_SESSION and request.method == "POST":
                return httpx.Response(
                    201,
                    json={"token": "tok-abc", "heartbeat_interval": 5, "lock_timeout": 15},
                )
            if request.url.path == ROUTE_WORLD_SESSION_HEARTBEAT and request.method == "POST":
                return httpx.Response(
                    200,
                    json={"host_id": "node-1", "timestamps": {}},
                )
            if request.url.path == ROUTE_WORLD_SESSION and request.method == "GET":
                return httpx.Response(200, json={"is_locked": True, "host_id": "node-1"})
            if request.url.path == ROUTE_WORLD_SESSION and request.method == "DELETE":
                return httpx.Response(204)
            return httpx.Response(404, json={"detail": "not found"})

        transport = httpx.MockTransport(handler)
        adapter = HttpxCoordinatorAdapter(
            "https://coord.example.com/",
            api_key="my-shared-api-key",
            transport=transport,
        )
        assert adapter.base_url == "https://coord.example.com"

        async with adapter:
            pooled_client = adapter._client
            assert pooled_client is not None
            assert not pooled_client.is_closed

            claim = await adapter.claim_session("node-1")
            assert claim.token == "tok-abc"
            assert adapter._client is pooled_client

            hb = await adapter.heartbeat(claim.token)
            assert hb.host_id == "node-1"
            assert adapter._client is pooled_client

            status = await adapter.get_session_status()
            assert status.is_locked is True
            assert adapter._client is pooled_client

            await adapter.release_session(claim.token)
            assert adapter._client is pooled_client

        assert pooled_client.is_closed
        assert adapter._client is None

        # All 4 calls carried X-API-Key; heartbeat & release carried Bearer token.
        assert len(seen_headers) == 4
        for hdrs in seen_headers:
            assert hdrs.get(API_KEY_HEADER) == "my-shared-api-key"
        assert "authorization" not in seen_headers[0]
        assert seen_headers[1].get("authorization") == "Bearer tok-abc"
        assert "authorization" not in seen_headers[2]
        assert seen_headers[3].get("authorization") == "Bearer tok-abc"

    async def test_url_path_quoting_for_spaces_and_special_chars(self, tmp_path: Path) -> None:
        recorded_raw_paths: list[str] = []
        file_bytes = b"chunk-data-with-spaces"
        file_hash = sha256_bytes(file_bytes)
        src_file = tmp_path / "level name.dat"
        src_file.write_bytes(file_bytes)

        def handler(request: httpx.Request) -> httpx.Response:
            recorded_raw_paths.append(request.url.raw_path.decode("ascii"))
            if request.method == "POST":
                assert request.headers.get(FILE_HASH_HEADER) == file_hash
                assert request.headers.get("authorization") == "Bearer host-tok"
                assert request.content == file_bytes
                return httpx.Response(201, json={"message": "ok"})
            if request.method == "GET":
                return httpx.Response(200, content=file_bytes)
            return httpx.Response(405)

        rel_path = "my world/region #1/level name+v2%.dat"
        expected_encoded = (
            f"{ROUTE_WORLD_FILES}/my%20world/region%20%231/level%20name%2Bv2%25.dat"
        )

        async with HttpxCoordinatorAdapter(
            "https://coord.example.com",
            api_key="k",
            transport=httpx.MockTransport(handler),
        ) as adapter:
            upload_resp = await adapter.upload_world_file(rel_path, src_file, file_hash, "host-tok")
            assert upload_resp.message == "ok"

            sink = io.BytesIO()
            total = await adapter.download_world_file(rel_path, sink)
            assert total == len(file_bytes)
            assert sink.getvalue() == file_bytes

        assert recorded_raw_paths == [expected_encoded, expected_encoded]

    @pytest.mark.parametrize("success_code", [200, 201])
    async def test_upload_accepts_200_and_201(self, tmp_path: Path, success_code: int) -> None:
        payload = b"hello-world"
        digest = sha256_bytes(payload)
        file_path = tmp_path / "a.dat"
        file_path.write_bytes(payload)

        transport = httpx.MockTransport(
            lambda _req: httpx.Response(success_code, json={"message": "saved"})
        )
        async with HttpxCoordinatorAdapter(
            "https://coord.example.com",
            transport=transport,
        ) as adapter:
            resp = await adapter.upload_world_file("a.dat", file_path, digest, "tok-1")
            assert resp.message == "saved"

    async def test_upload_rejects_legacy_210_typo_status(self, tmp_path: Path) -> None:
        """Regression test: legacy code checked ``status == 210`` instead of 200/201."""
        payload = b"hello-world"
        digest = sha256_bytes(payload)
        file_path = tmp_path / "a.dat"
        file_path.write_bytes(payload)

        transport = httpx.MockTransport(
            lambda _req: httpx.Response(210, json={"detail": "bogus legacy status"})
        )
        async with HttpxCoordinatorAdapter(
            "https://coord.example.com",
            transport=transport,
        ) as adapter:
            with pytest.raises(CoordinatorError) as exc_info:
                await adapter.upload_world_file("a.dat", file_path, digest, "tok-1")
            assert exc_info.value.status_code == 210

    @pytest.mark.parametrize("release_code", [200, 204])
    async def test_release_session_accepts_200_and_204(self, release_code: int) -> None:
        transport = httpx.MockTransport(lambda _req: httpx.Response(release_code))
        async with HttpxCoordinatorAdapter(
            "https://coord.example.com",
            transport=transport,
        ) as adapter:
            await adapter.release_session("tok-1")

    @pytest.mark.parametrize(
        ("status_code", "expected_exc"),
        [
            (400, IntegrityError),
            (401, UnauthorizedError),
            (403, ForbiddenError),
            (404, NotFoundError),
            (409, ConflictError),
            (413, PayloadTooLargeError),
            (500, ServerError),
            (503, ServerError),
        ],
    )
    async def test_http_error_status_mapping(
        self,
        tmp_path: Path,
        status_code: int,
        expected_exc: type[CoordinatorError],
    ) -> None:
        payload = b"data"
        digest = sha256_bytes(payload)
        file_path = tmp_path / "world.dat"
        file_path.write_bytes(payload)

        transport = httpx.MockTransport(
            lambda _req: httpx.Response(status_code, json={"detail": f"err-{status_code}"})
        )
        async with HttpxCoordinatorAdapter(
            "https://coord.example.com",
            transport=transport,
        ) as adapter:
            with pytest.raises(expected_exc) as exc_info:
                await adapter.upload_world_file("world.dat", file_path, digest, "tok-1")
            assert exc_info.value.status_code == status_code
            assert f"err-{status_code}" in str(exc_info.value)

            # Streaming download path applies identical status mapping.
            with pytest.raises(expected_exc) as dl_exc:
                await adapter.download_world_file("world.dat", io.BytesIO())
            assert dl_exc.value.status_code == status_code

    async def test_transport_error_maps_to_network_error(self) -> None:
        def failing_handler(request: httpx.Request) -> httpx.Response:
            raise httpx.ConnectError("refused", request=request)

        async with HttpxCoordinatorAdapter(
            "https://coord.example.com",
            transport=httpx.MockTransport(failing_handler),
        ) as adapter:
            with pytest.raises(NetworkError):
                await adapter.get_world_config()
            with pytest.raises(NetworkError):
                await adapter.download_world_file("level.dat", io.BytesIO())

    async def test_config_and_manifest_200_parsing(self) -> None:
        def handler(request: httpx.Request) -> httpx.Response:
            if request.url.path == ROUTE_WORLD_CONFIG:
                return httpx.Response(
                    200,
                    json={"restricted": ["ops.json"], "ignored": ["*.log"], "readonly": []},
                )
            if request.url.path == ROUTE_WORLD_MANIFEST:
                digest = sha256_bytes(b"abc")
                return httpx.Response(
                    200,
                    json={
                        "files": [{"path": "level.dat", "hash": digest, "size": 3}],
                        "total_files": 1,
                        "total_size": 3,
                    },
                )
            return httpx.Response(404)

        async with HttpxCoordinatorAdapter(
            "https://coord.example.com",
            transport=httpx.MockTransport(handler),
        ) as adapter:
            cfg = await adapter.get_world_config()
            assert cfg.restricted == ["ops.json"]
            manifest = await adapter.get_world_manifest()
            assert manifest.total_files == 1
            assert manifest.files[0].path == "level.dat"


# ---------------------------------------------------------------------------
# SyncEngine (tested through InMemoryCoordinatorAdapter seam)
# ---------------------------------------------------------------------------


class TestSyncEngine:
    """Verify SyncEngine traversal defenses, integrity checks, caching, pruning, and retries."""

    async def test_path_traversal_manifest_entries_rejected_before_disk_io(
        self,
        tmp_path: Path,
    ) -> None:
        watch_dir = tmp_path / "world"
        watch_dir.mkdir()
        sibling_dir = tmp_path / "world_evil"
        safe_data = b"legit-level-bytes"
        bad_hash = sha256_bytes(b"evil")

        adapter = InMemoryCoordinatorAdapter(files={"level.dat": safe_data})
        traversal_paths = [
            "../escape.txt",
            "/abs/path",
            "nested/../../escape2.txt",
            "../world_evil/pwn.txt",
        ]
        adapter.extra_manifest_entries = [
            ManifestFileEntry(path=p, hash=bad_hash, size=4) for p in traversal_paths
        ]

        engine = SyncEngine(adapter, watch_dir)
        report = await engine.sync_from_server(adapter.world_config)

        assert report.success is False
        assert set(report.failed) == set(traversal_paths)
        assert report.downloaded == 1
        assert (watch_dir / "level.dat").read_bytes() == safe_data
        assert not (tmp_path / "escape.txt").exists()
        assert not (tmp_path / "escape2.txt").exists()
        assert not sibling_dir.exists()
        # Traversal entries must never even reach download_world_file.
        assert adapter.download_requests == ["level.dat"]

    async def test_host_credential_paths_skipped_on_download(self, tmp_path: Path) -> None:
        watch_dir = tmp_path / "world"
        watch_dir.mkdir()
        adapter = InMemoryCoordinatorAdapter(
            files={
                "cert.pem": b"PRIVATE-CERT",
                "cloudflared-tunnel/config.yaml": b"tunnel: secret",
                "cloudflared-tunnel/abc.json": b'{"AccountTag":"secret"}',
                "plugins/MyMod/config.yaml": b"enabled: true\n",
                "level.dat": b"world-state",
            }
        )

        engine = SyncEngine(adapter, watch_dir)
        report = await engine.sync_from_server(adapter.world_config)

        assert report.success is True
        assert report.downloaded == 2
        assert report.skipped == 3
        assert sorted(adapter.download_requests) == ["level.dat", "plugins/MyMod/config.yaml"]
        assert not (watch_dir / "cert.pem").exists()
        assert not (watch_dir / "cloudflared-tunnel" / "config.yaml").exists()
        assert not (watch_dir / "cloudflared-tunnel" / "abc.json").exists()
        assert (watch_dir / "plugins" / "MyMod" / "config.yaml").read_bytes() == b"enabled: true\n"

    async def test_download_sha256_mismatch_preserves_existing_file_and_cleans_tmp(
        self,
        tmp_path: Path,
    ) -> None:
        watch_dir = tmp_path / "world"
        watch_dir.mkdir()
        existing = watch_dir / "level.dat"
        existing.write_bytes(b"original-good-data")

        adapter = InMemoryCoordinatorAdapter(
            files={
                "level.dat": b"expected-new-data",
                "brand_new.dat": b"expected-brand-new",
            }
        )
        adapter.corrupted_downloads["level.dat"] = b"tampered-evil-data"
        adapter.corrupted_downloads["brand_new.dat"] = b"tampered-new-file"

        engine = SyncEngine(adapter, watch_dir)
        report = await engine.sync_from_server(adapter.world_config)

        assert report.success is False
        assert sorted(report.failed) == ["brand_new.dat", "level.dat"]
        assert report.downloaded == 0
        assert existing.read_bytes() == b"original-good-data"
        assert not (watch_dir / "brand_new.dat").exists()
        assert list(watch_dir.rglob("*.tmp")) == []

    async def test_shared_stat_cache_avoids_rehashing_unchanged_files_across_polls(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        watch_dir = tmp_path / "world"
        watch_dir.mkdir()
        content = b"stable-region-data-0123456789"
        local_file = watch_dir / "region" / "r.0.0.mca"
        local_file.parent.mkdir(parents=True)
        local_file.write_bytes(content)

        adapter = InMemoryCoordinatorAdapter(files={"region/r.0.0.mca": content})
        shared_cache = StatCache()
        engine = SyncEngine(adapter, watch_dir, stat_cache=shared_cache)

        hash_calls: list[Path] = []
        real_sha256_file = shared_files.sha256_file

        def counting_sha256_file(path: Path, chunk_size: int = shared_files.HASH_CHUNK_SIZE) -> str:
            hash_calls.append(path)
            return real_sha256_file(path, chunk_size=chunk_size)

        monkeypatch.setattr(shared_files, "sha256_file", counting_sha256_file)

        # Poll 1: hashes once to populate the shared StatCache.
        r1 = await engine.sync_from_server(adapter.world_config)
        assert r1.success is True
        assert r1.downloaded == 0
        assert r1.skipped == 1
        assert len(hash_calls) == 1

        # Polls 2 & 3 (repeated Participant polls): zero re-hashes!
        r2 = await engine.sync_from_server(adapter.world_config)
        r3 = await engine.sync_from_server(adapter.world_config)
        assert r2.skipped == 1 and r3.skipped == 1
        assert len(hash_calls) == 1

        # A second SyncEngine sharing the same StatCache also hits cache without re-hashing.
        engine_b = SyncEngine(adapter, watch_dir, stat_cache=shared_cache)
        r4 = await engine_b.sync_from_server(adapter.world_config)
        assert r4.skipped == 1
        assert len(hash_calls) == 1

        # Mutating the file size/content triggers exactly one re-hash and re-download.
        local_file.write_bytes(b"changed!")
        r5 = await engine.sync_from_server(adapter.world_config)
        assert r5.downloaded == 1
        assert len(hash_calls) == 2
        assert local_file.read_bytes() == content

        # Subsequent poll hits the cache entry updated by _download_to_target (still 2 calls).
        r6 = await engine.sync_from_server(adapter.world_config)
        assert r6.skipped == 1
        assert len(hash_calls) == 2

    async def test_mirror_pruning_preserves_user_safe_and_ignored_inside_watch_dir(
        self,
        tmp_path: Path,
    ) -> None:
        watch_dir = tmp_path / "world"
        watch_dir.mkdir()
        outside_file = tmp_path / "outside_secret.txt"
        outside_file.write_text("must survive", encoding="utf-8")

        (watch_dir / "level.dat").write_bytes(b"keep-me")
        (watch_dir / "stale_chunk.dat").write_bytes(b"delete-me")
        (watch_dir / "options.txt").write_text("fov:90", encoding="utf-8")
        (watch_dir / "screenshots").mkdir()
        (watch_dir / "screenshots" / "view.png").write_bytes(b"png")
        (watch_dir / "session.lock").write_bytes(b"lock")
        (watch_dir / "logs").mkdir()
        (watch_dir / "logs" / "latest.log").write_text("log", encoding="utf-8")
        (watch_dir / "debug.log").write_text("ignored-glob", encoding="utf-8")
        (watch_dir / "escape_link.dat").symlink_to(outside_file)

        adapter = InMemoryCoordinatorAdapter(files={"level.dat": b"keep-me"})
        engine = SyncEngine(adapter, watch_dir)
        report = await engine.sync_from_server(
            adapter.world_config,
            mirror=True,
            delete_user_safe=False,
        )

        assert report.success is True
        assert report.deleted == 1
        assert not (watch_dir / "stale_chunk.dat").exists()
        assert (watch_dir / "level.dat").exists()
        assert (watch_dir / "options.txt").exists()
        assert (watch_dir / "screenshots" / "view.png").exists()
        assert (watch_dir / "session.lock").exists()
        assert (watch_dir / "logs" / "latest.log").exists()
        assert (watch_dir / "debug.log").exists()
        assert outside_file.read_text(encoding="utf-8") == "must survive"

        # With delete_user_safe=True, user_safe files are pruned while ignored stay intact.
        report2 = await engine.sync_from_server(
            adapter.world_config,
            mirror=True,
            delete_user_safe=True,
        )
        assert report2.deleted == 2
        assert not (watch_dir / "options.txt").exists()
        assert not (watch_dir / "screenshots" / "view.png").exists()
        assert (watch_dir / "session.lock").exists()
        assert (watch_dir / "logs" / "latest.log").exists()
        assert (watch_dir / "debug.log").exists()

    async def test_upload_file_recomputes_sha256_inside_retry_loop_after_mutation(
        self,
        tmp_path: Path,
    ) -> None:
        watch_dir = tmp_path / "world"
        watch_dir.mkdir()
        target = watch_dir / "region" / "r.0.0.mca"
        target.parent.mkdir(parents=True)
        initial_bytes = b"AAAA-1111"
        mutated_bytes = b"BBBB-2222"  # Same byte length to prove digest (not size) is recomputed.
        target.write_bytes(initial_bytes)

        adapter = InMemoryCoordinatorAdapter()
        claim = await adapter.claim_session("host-1")

        def mutate_on_first_attempt(
            rel_path: str,
            file_path: Path,
            _file_hash: str,
            attempt: int,
        ) -> None:
            if rel_path == "region/r.0.0.mca" and attempt == 1:
                file_path.write_bytes(mutated_bytes)

        adapter.before_upload_read = mutate_on_first_attempt

        engine = SyncEngine(
            adapter,
            watch_dir,
            upload_max_retries=3,
            retry_base_delay_seconds=0.0,
        )
        uploaded = await engine.upload_file("region/r.0.0.mca", claim.token)

        assert uploaded is True
        assert adapter.upload_attempts == [
            ("region/r.0.0.mca", sha256_bytes(initial_bytes)),
            ("region/r.0.0.mca", sha256_bytes(mutated_bytes)),
        ]
        assert adapter.files["region/r.0.0.mca"] == mutated_bytes

    async def test_streaming_revert_file_restores_protected_files_with_sha256_check(
        self,
        tmp_path: Path,
    ) -> None:
        watch_dir = tmp_path / "world"
        watch_dir.mkdir()
        good_props = b"motd=Official PeerHost Server\n" * 10
        good_lib = b"JAR-BINARY-PAYLOAD-" * 10

        (watch_dir / "server.properties").write_bytes(b"motd=HACKED")
        (watch_dir / "libraries").mkdir()
        (watch_dir / "libraries" / "core.jar").write_bytes(b"TAMPERED-JAR")

        adapter = InMemoryCoordinatorAdapter(
            files={
                "server.properties": good_props,
                "libraries/core.jar": good_lib,
            },
            chunk_size=13,
        )
        engine = SyncEngine(adapter, watch_dir)

        assert await engine.revert_file("server.properties") is True
        assert (watch_dir / "server.properties").read_bytes() == good_props

        assert await engine.revert_file("libraries/core.jar") is True
        assert (watch_dir / "libraries" / "core.jar").read_bytes() == good_lib

        # Corrupted revert payload must fail SHA-256 verification and leave disk untouched.
        adapter.corrupted_downloads["server.properties"] = b"corrupted-stream"
        (watch_dir / "server.properties").write_bytes(b"local-before-bad-revert")
        assert await engine.revert_file("server.properties") is False
        assert (watch_dir / "server.properties").read_bytes() == b"local-before-bad-revert"
        assert list(watch_dir.rglob("*.tmp")) == []

        # Unsafe traversal path rejected cleanly.
        assert await engine.revert_file("../escape.txt") is False

    async def test_concurrent_scan_and_upload_uploads_valid_and_skips_protected(
        self,
        tmp_path: Path,
    ) -> None:
        watch_dir = tmp_path / "world"
        watch_dir.mkdir()
        (watch_dir / "region").mkdir()
        (watch_dir / "libraries").mkdir()

        valid_files = {
            "level.dat": b"level-v2",
            "world..dat": b"double-dot-allowed",
            "region/chunk 1.mca": b"chunk-1",
            "region/chunk 2.mca": b"chunk-2",
            "region/chunk 3.mca": b"chunk-3",
        }
        for rel, data in valid_files.items():
            (watch_dir / rel).write_bytes(data)

        # Already matching on server -> must be skipped.
        (watch_dir / "unchanged.dat").write_bytes(b"same")

        # Protected / excluded files -> must be skipped.
        (watch_dir / "server.properties").write_text("pvp=true", encoding="utf-8")  # restricted
        (watch_dir / "libraries" / "dep.jar").write_bytes(b"jar")  # readonly
        (watch_dir / "session.lock").write_bytes(b"lock")  # ignored
        (watch_dir / "runtime.log").write_text("log", encoding="utf-8")  # ignored
        (watch_dir / "cert.pem").write_text("cert", encoding="utf-8")  # host cred

        adapter = InMemoryCoordinatorAdapter(files={"unchanged.dat": b"same"})
        claim = await adapter.claim_session("host-1")

        in_flight = 0
        max_seen_concurrency = 0

        async def track_concurrency(
            _rel: str,
            _path: Path,
            _digest: str,
            _attempt: int,
        ) -> None:
            nonlocal in_flight, max_seen_concurrency
            in_flight += 1
            max_seen_concurrency = max(max_seen_concurrency, in_flight)
            await asyncio.sleep(0.02)
            in_flight -= 1

        adapter.before_upload_read = track_concurrency

        engine = SyncEngine(adapter, watch_dir, sync_concurrency=3)
        report = await engine.scan_and_upload(claim.token)

        assert report.success is True
        assert report.uploaded == len(valid_files)
        assert report.skipped == 6  # 1 unchanged + 5 protected/ignored
        assert report.failed == []
        assert max_seen_concurrency >= 2
        assert max_seen_concurrency <= 3
        for rel, data in valid_files.items():
            assert adapter.files[rel] == data
        for blocked in (
            "server.properties",
            "libraries/dep.jar",
            "session.lock",
            "runtime.log",
            "cert.pem",
        ):
            assert blocked not in adapter.files


# ---------------------------------------------------------------------------
# GameServerManager & build_java_command
# ---------------------------------------------------------------------------


class TestGameServerManager:
    """Verify JVM allowlist validation, large stderr draining, and ProcessTracker unregistration."""

    def test_build_java_command_structured_allowlist_accepts_valid_inputs(
        self,
        tmp_path: Path,
    ) -> None:
        world_dir = tmp_path / "world"
        world_dir.mkdir()
        cfg = _make_world_config(
            jvm_min_memory="2048m",
            jvm_max_memory="6g",
            server_jar="bin/paper.jar",
            # Must be completely ignored unless allow_legacy_start_command=True.
            start_command="bash -c 'rm -rf /' ; evil",
        )
        argv = build_java_command(
            cfg,
            world_dir,
            "/usr/bin/java",
            extra_jvm_flags=("-XX:+UseG1GC", "-XX:MaxGCPauseMillis=200"),
        )
        assert argv == [
            "/usr/bin/java",
            "-Xms2048M",
            "-Xmx6G",
            "-XX:+UseG1GC",
            "-XX:MaxGCPauseMillis=200",
            "--disable-@files",
            "-jar",
            "bin/paper.jar",
            "nogui",
        ]

    @pytest.mark.parametrize(
        "bad_flag",
        [
            "-javaagent:/tmp/evil.jar",
            "-agentlib:jdwp=transport=dt_socket",
            "-XX:OnError=id",
            "-XX:OnOutOfMemoryError=calc",
            "-cp",
            "-Djava.rmi.server.codebase=http://evil/",
            "-Xms0G",
            "@argfile",
            "@/tmp/jvm_opts.txt",
        ],
    )
    def test_build_java_command_rejects_dangerous_jvm_flags(
        self,
        tmp_path: Path,
        bad_flag: str,
    ) -> None:
        world_dir = tmp_path / "world"
        world_dir.mkdir()
        cfg = _make_world_config()
        with pytest.raises(CommandValidationError):
            build_java_command(cfg, world_dir, "/usr/bin/java", extra_jvm_flags=(bad_flag,))

    @pytest.mark.parametrize(
        ("field_name", "bad_value"),
        [
            ("server_jar", "../escape.jar"),
            ("server_jar", "/etc/evil.jar"),
            ("server_jar", "server.sh"),
            ("server_jar", ""),
            ("server_jar", "@evil.jar"),
            ("server_jar", "@/tmp/x.jar"),
            ("server_jar", "./@evil.jar"),
            ("server_jar", ".\\@evil.jar"),
            ("server_jar", " @evil.jar "),
            ("server_jar", "-evil.jar"),
            ("server_jar", "./-evil.jar"),
            ("server_jar", "server.jar\r"),
            ("server_jar", "server.jar\n"),
            ("server_jar", "server\x00.jar"),
            ("server_jar", "sub/evil\n.jar"),
            ("jvm_min_memory", "0G"),
            ("jvm_max_memory", "-4G"),
            ("jvm_max_memory", "4T"),
            ("jvm_min_memory", "4G;id"),
        ],
    )
    def test_build_java_command_rejects_bad_jar_and_memory(
        self,
        tmp_path: Path,
        field_name: str,
        bad_value: str,
    ) -> None:
        world_dir = tmp_path / "world"
        world_dir.mkdir()
        cfg = _make_world_config(**{field_name: bad_value})
        if field_name == "server_jar":
            with pytest.raises(CommandValidationError):
                validate_server_jar(world_dir, bad_value)
        with pytest.raises(CommandValidationError):
            build_java_command(cfg, world_dir, "/usr/bin/java")

    def test_build_java_command_legacy_mode_validation(self, tmp_path: Path) -> None:
        world_dir = tmp_path / "world"
        world_dir.mkdir()

        valid_cfg = _make_world_config(
            start_command="java -Xms1G -Xmx2G -XX:+UseG1GC -jar server.jar nogui"
        )
        assert build_java_command(
            valid_cfg,
            world_dir,
            "/opt/jdk/bin/java",
            allow_legacy_start_command=True,
        ) == [
            "/opt/jdk/bin/java",
            "-Xms1G",
            "-Xmx2G",
            "-XX:+UseG1GC",
            "--disable-@files",
            "-jar",
            "server.jar",
            "nogui",
        ]

        dangerous_commands = [
            "java -javaagent:evil.jar -jar server.jar nogui",
            "java -XX:OnError=sh -jar server.jar nogui",
            "java -jar ../evil.jar nogui",
            "java -jar @evil.jar nogui",
            "java -jar @/tmp/x.jar nogui",
            "java -jar ./@evil.jar nogui",
            "java -jar -evil.jar nogui",
            "java @argfile -jar server.jar nogui",
            "java -Xms1G -Xmx2G -jar server.jar @trailing",
            "java -jar server.jar nogui; whoami",
            "java -jar server.jar nogui && id",
            "java -jar server.jar nogui | cat",
            "java -jar $(whoami).jar nogui",
            "java -jar `id`.jar nogui",
            "java -jar server.jar > /tmp/out",
            "bash -jar server.jar nogui",
            "java -Xms1G -Xmx2G",
        ]
        for raw in dangerous_commands:
            bad_cfg = _make_world_config(start_command=raw)
            with pytest.raises(CommandValidationError, match="."):
                build_java_command(
                    bad_cfg,
                    world_dir,
                    "/opt/jdk/bin/java",
                    allow_legacy_start_command=True,
                )

    async def test_large_stderr_output_does_not_deadlock_and_graceful_stop_unregisters(
        self,
        tmp_path: Path,
    ) -> None:
        world_dir = tmp_path / "world"
        world_dir.mkdir()
        tracker = ProcessTracker(tmp_path / "cache" / "processes.json")

        # Writes >160 KiB to stderr (exceeds Linux 64 KiB pipe buffer by >2.5x),
        # signals readiness, then waits for 'stop' on stdin and exits cleanly.
        fake_java = _write_exec_python_wrapper(
            tmp_path / "bin",
            "fake_java_graceful",
            """
import sys
chunk = ("E" * 1023) + "\\n"
for _ in range(180):  # 180 KiB > 128 KiB
    sys.stderr.write(chunk)
sys.stderr.flush()
sys.stdout.write("[Server thread/INFO]: Done (0.1s)! For help, type \\"help\\"\\n")
sys.stdout.flush()
for line in sys.stdin:
    if line.strip() == "stop":
        sys.stdout.write("[Server thread/INFO]: All dimensions are saved\\n")
        sys.stdout.flush()
        break
""",
        )

        stderr_bytes = 0

        def on_log(line: str, is_stderr: bool) -> None:
            nonlocal stderr_bytes
            if is_stderr:
                stderr_bytes += len(line) + 1

        manager = GameServerManager(
            world_dir,
            process_tracker=tracker,
            on_log_line=on_log,
        )
        cfg = _make_world_config(jvm_min_memory="1G", jvm_max_memory="1G", server_jar="server.jar")
        assert await manager.start(cfg, java_executable=str(fake_java)) is True
        assert "game_server" in tracker.tracked()

        try:
            await asyncio.wait_for(manager.server_ready.wait(), timeout=5.0)
        finally:
            await asyncio.wait_for(
                manager.stop(save_timeout=3.0, exit_timeout=3.0),
                timeout=8.0,
            )

        assert stderr_bytes >= 128 * 1024
        assert not manager.is_running()
        assert "game_server" not in tracker.tracked()
        # Re-loading tracker from disk confirms unregistration was persisted atomically.
        reloaded = ProcessTracker(tracker.state_file)
        assert "game_server" not in reloaded.tracked()

    async def test_forced_kill_unregisters_game_server(self, tmp_path: Path) -> None:
        world_dir = tmp_path / "world"
        world_dir.mkdir()
        tracker = ProcessTracker(tmp_path / "cache" / "processes.json")

        # Ignores 'stop' on stdin so stop() must escalate to force_kill_sync().
        stubborn_java = _write_exec_python_wrapper(
            tmp_path / "bin",
            "fake_java_stubborn",
            """
import time
while True:
    time.sleep(0.5)
""",
        )

        manager = GameServerManager(world_dir, process_tracker=tracker)
        cfg = _make_world_config(jvm_min_memory="1G", jvm_max_memory="1G", server_jar="server.jar")
        assert await manager.start(cfg, java_executable=str(stubborn_java)) is True
        assert "game_server" in tracker.tracked()

        await asyncio.wait_for(
            manager.stop(save_timeout=0.1, exit_timeout=0.2),
            timeout=8.0,
        )
        assert not manager.is_running()
        assert "game_server" not in tracker.tracked()
        assert "game_server" not in ProcessTracker(tracker.state_file).tracked()


# ---------------------------------------------------------------------------
# ClientTunnelManager & TunnelConfig
# ---------------------------------------------------------------------------


class TestClientTunnelManager:
    """Verify flag-injection rejection, credential isolation, and TUNNEL_TOKEN env delivery."""

    @pytest.mark.parametrize("bad_name", ["-evil", "--config", "bad name", "a;b", "a/b", ".."])
    def test_rejects_flag_or_unsafe_tunnel_name(self, bad_name: str) -> None:
        with pytest.raises(ValueError):
            TunnelConfig(tunnel_name=bad_name)

    @pytest.mark.parametrize(
        "bad_host",
        ["-evil.example.com", "--url", "bad host", "a;b.com", ".leading.dot"],
    )
    def test_rejects_flag_or_unsafe_game_hostname(self, bad_host: str) -> None:
        with pytest.raises(ValueError):
            TunnelConfig(game_hostname=bad_host)

    @pytest.mark.parametrize("bad_port", [0, -1, 65536, 99999, True, False, "2812"])
    def test_rejects_invalid_port(self, bad_port: Any) -> None:
        with pytest.raises(ValueError):
            TunnelConfig(game_local_port=bad_port)

    def test_rejects_config_file_and_origincert_inside_world_dir(self, tmp_path: Path) -> None:
        world_dir = tmp_path / "world"
        (world_dir / "cloudflared-tunnel").mkdir(parents=True)
        inner_cfg = world_dir / "cloudflared-tunnel" / "config.yaml"
        inner_cfg.write_text("tunnel: test\n", encoding="utf-8")
        inner_cert = world_dir / "cert.pem"
        inner_cert.write_text("CERT", encoding="utf-8")

        outside_dir = tmp_path / "host_secrets"
        outside_dir.mkdir()
        outside_cfg = outside_dir / "config.yaml"
        outside_cfg.write_text("tunnel: test\n", encoding="utf-8")
        symlink_to_inner = outside_dir / "link.yaml"
        symlink_to_inner.symlink_to(inner_cfg)
        fake_exe = tmp_path / "cloudflared"

        mgr_inner_cfg = ClientTunnelManager(world_dir, config_file=inner_cfg)
        with pytest.raises(ValueError, match="world_dir"):
            mgr_inner_cfg.build_host_command(fake_exe)

        mgr_symlink = ClientTunnelManager(world_dir, config_file=symlink_to_inner)
        with pytest.raises(ValueError, match="world_dir"):
            mgr_symlink.build_host_command(fake_exe)

        mgr_inner_cert = ClientTunnelManager(
            world_dir,
            config_file=outside_cfg,
            origincert_file=inner_cert,
        )
        with pytest.raises(ValueError, match="world_dir"):
            mgr_inner_cert.build_host_command(fake_exe)

        # Valid config + cert strictly outside world_dir succeed.
        outside_cert = outside_dir / "cert.pem"
        outside_cert.write_text("CERT", encoding="utf-8")
        mgr_valid = ClientTunnelManager(
            world_dir,
            tunnel_config=TunnelConfig(tunnel_name="MyTunnel"),
            config_file=outside_cfg,
            origincert_file=outside_cert,
        )
        cmd, _env, cwd = mgr_valid.build_host_command(fake_exe)
        assert cmd == [
            str(fake_exe),
            "tunnel",
            "--origincert",
            str(outside_cert.resolve()),
            "--config",
            str(outside_cfg.resolve()),
            "run",
            "MyTunnel",
        ]
        assert cwd == outside_dir.resolve()

    async def test_tunnel_token_passed_via_env_not_cli_args(self, tmp_path: Path) -> None:
        world_dir = tmp_path / "world"
        world_dir.mkdir()
        capture_file = tmp_path / "captured.json"
        token = "cf-secret-tunnel-token-987654321"

        fake_cloudflared = _write_exec_python_wrapper(
            tmp_path / "bin",
            "fake_cloudflared",
            f"""
import json, os, sys, time
from pathlib import Path
Path({str(capture_file)!r}).write_text(
    json.dumps({{"argv": sys.argv[1:], "tunnel_token": os.environ.get("TUNNEL_TOKEN")}}),
    encoding="utf-8",
)
while True:
    time.sleep(0.2)
""",
        )

        tracker = ProcessTracker(tmp_path / "cache" / "processes.json")
        mgr = ClientTunnelManager(
            world_dir,
            tunnel_token=token,
            cloudflared_path=fake_cloudflared,
            process_tracker=tracker,
            startup_grace_seconds=0.15,
        )

        cmd, env, _cwd = mgr.build_host_command(fake_cloudflared)
        assert env["TUNNEL_TOKEN"] == token
        assert all(token not in arg for arg in cmd)
        assert "--token" not in cmd

        started = await mgr.start_host_mode()
        try:
            assert started is True
            assert "cloudflared_host" in tracker.tracked()
            deadline = time.monotonic() + 3.0
            while not capture_file.exists() and time.monotonic() < deadline:
                await asyncio.sleep(0.05)
            captured = json.loads(capture_file.read_text(encoding="utf-8"))
            assert captured["tunnel_token"] == token
            assert captured["argv"] == ["tunnel", "run"]
            assert all(token not in arg for arg in captured["argv"])
        finally:
            await mgr.stop_all()

        assert "cloudflared_host" not in tracker.tracked()

    def test_participant_command_requires_no_host_credentials(self, tmp_path: Path) -> None:
        world_dir = tmp_path / "world"
        world_dir.mkdir()
        mgr = ClientTunnelManager(
            world_dir,
            tunnel_config=TunnelConfig(game_hostname="mc.example.com", game_local_port=25565),
        )
        cmd = mgr.build_participant_command(Path("/usr/bin/cloudflared"))
        assert cmd == [
            "/usr/bin/cloudflared",
            "access",
            "tcp",
            "--hostname",
            "mc.example.com",
            "--url",
            "127.0.0.1:25565",
        ]


# ---------------------------------------------------------------------------
# StateMachine & heartbeat 401 non-self-cancelling teardown
# ---------------------------------------------------------------------------


@dataclass
class FakeClientContext:
    """Lightweight fake :class:`ClientContext` for deterministic :class:`StateMachine` tests."""

    host_id: str = "fake-host-1"
    participant_poll_interval: float = 0.01
    error_backoff_seconds: float = 0.02
    hosting_lost: asyncio.Event = field(default_factory=asyncio.Event)
    stop_requested: asyncio.Event = field(default_factory=asyncio.Event)

    session_status: SessionStatusResponse | None = None
    sync_report: SyncReport = field(default_factory=lambda: SyncReport(success=True))
    claim_result: bool = True
    start_hosting_result: bool = True
    start_hosting_exc: Exception | None = None
    host_tunnel_alive: bool = True
    game_server_alive: bool = True
    heartbeat_alive: bool = True
    restart_game_result: bool = False
    lost_reason: tuple[str | None, bool, bool] = (None, False, False)

    stop_hosting_calls: list[dict[str, bool]] = field(default_factory=list)
    discovery_calls: int = 0

    async def initialize_environment(self) -> None:
        return None

    async def check_session_status(self) -> SessionStatusResponse | None:
        self.discovery_calls += 1
        return self.session_status

    async def sync_world(self) -> SyncReport:
        return self.sync_report

    async def ensure_participant_tunnel(self) -> None:
        return None

    async def claim_host_session(self) -> bool:
        return self.claim_result

    async def start_hosting_services(
        self,
        known_server_hashes: Mapping[str, str] | None = None,
    ) -> bool:
        if self.start_hosting_exc is not None:
            raise self.start_hosting_exc
        return self.start_hosting_result

    async def stop_hosting_services(
        self,
        *,
        shutdown_access: bool = False,
        offline_mode: bool = False,
        skip_session_release: bool = False,
    ) -> None:
        self.stop_hosting_calls.append(
            {
                "shutdown_access": shutdown_access,
                "offline_mode": offline_mode,
                "skip_session_release": skip_session_release,
            }
        )

    def is_host_tunnel_running(self) -> bool:
        return self.host_tunnel_alive

    def is_game_server_running(self) -> bool:
        return self.game_server_alive

    async def restart_game_server(self) -> bool:
        return self.restart_game_result

    def is_heartbeat_running(self) -> bool:
        return self.heartbeat_alive

    def consume_hosting_lost_reason(self) -> tuple[str | None, bool, bool]:
        result = self.lost_reason
        self.hosting_lost.clear()
        self.lost_reason = (None, False, False)
        return result


class TestStateMachine:
    """Verify ERROR backoff/recovery, guaranteed HOSTING teardown, and 401 heartbeat signaling."""

    def test_fake_context_satisfies_protocol(self) -> None:
        assert isinstance(FakeClientContext(), ClientContext)

    async def test_error_state_executes_exponential_backoff_and_recovers_to_discovery(
        self,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        ctx = FakeClientContext(error_backoff_seconds=2.0, session_status=None)
        sm = StateMachine(ctx, max_error_backoff_seconds=5.0)
        recorded_delays: list[float] = []

        async def fake_sleep_or_stop(seconds: float) -> bool:
            recorded_delays.append(seconds)
            return ctx.stop_requested.is_set()

        monkeypatch.setattr(sm, "_sleep_or_stop", fake_sleep_or_stop)

        assert await sm.step() == ClientState.DISCOVERY
        # Cycle 1: DISCOVERY fails -> ERROR (delay 2.0) -> DISCOVERY
        assert await sm.step() == ClientState.ERROR
        assert await sm.step() == ClientState.DISCOVERY
        assert sm.consecutive_errors == 1

        # Cycle 2: DISCOVERY fails -> ERROR (delay 4.0) -> DISCOVERY
        assert await sm.step() == ClientState.ERROR
        assert await sm.step() == ClientState.DISCOVERY
        assert sm.consecutive_errors == 2

        # Cycle 3: DISCOVERY fails -> ERROR (capped at 5.0) -> DISCOVERY
        assert await sm.step() == ClientState.ERROR
        assert await sm.step() == ClientState.DISCOVERY
        assert sm.consecutive_errors == 3
        assert recorded_delays == [2.0, 4.0, 5.0]

        # Recovery resets consecutive_errors counter.
        ctx.session_status = SessionStatusResponse(is_locked=False, host_id=None)
        assert await sm.step() == ClientState.PRE_HOST_SYNC
        assert sm.consecutive_errors == 0

    async def test_error_state_real_timer_prevents_tight_spin(self) -> None:
        ctx = FakeClientContext(error_backoff_seconds=0.06, session_status=None)
        sm = StateMachine(ctx, max_error_backoff_seconds=0.2)
        sm.current_state = ClientState.ERROR
        t0 = time.monotonic()
        next_state = await sm.step()
        elapsed = time.monotonic() - t0
        assert next_state == ClientState.DISCOVERY
        assert elapsed >= 0.045

    async def test_hosting_exit_always_calls_stop_hosting_services_normal_stop(self) -> None:
        ctx = FakeClientContext(
            session_status=SessionStatusResponse(is_locked=False, host_id=None),
        )
        sm = StateMachine(ctx, hosting_poll_interval=0.05)

        assert await sm.step() == ClientState.DISCOVERY
        assert await sm.step() == ClientState.PRE_HOST_SYNC
        assert await sm.step() == ClientState.CLAIM_HOST
        assert await sm.step() == ClientState.HOSTING

        async def request_stop_soon() -> None:
            await asyncio.sleep(0.01)
            ctx.stop_requested.set()

        trigger = asyncio.create_task(request_stop_soon())
        try:
            assert await sm.step() == ClientState.STOPPING
        finally:
            await trigger

        assert ctx.stop_hosting_calls == [
            {
                "shutdown_access": True,
                "offline_mode": False,
                "skip_session_release": False,
            }
        ]

    async def test_hosting_exit_always_calls_stop_hosting_services_on_loss_and_error(self) -> None:
        # Case A: hosting_lost event set (propagates offline_mode & skip_session_release).
        ctx_lost = FakeClientContext()
        ctx_lost.lost_reason = ("session unauthorized (401)", True, True)
        ctx_lost.hosting_lost.set()
        sm_lost = StateMachine(ctx_lost, hosting_poll_interval=0.05)
        sm_lost.current_state = ClientState.HOSTING

        assert await sm_lost.step() == ClientState.DISCOVERY
        assert ctx_lost.stop_hosting_calls == [
            {
                "shutdown_access": False,
                "offline_mode": True,
                "skip_session_release": True,
            }
        ]

        # Case B: unhandled exception during HOSTING -> ERROR still stops services.
        ctx_err = FakeClientContext(start_hosting_exc=RuntimeError("boom"))
        sm_err = StateMachine(ctx_err, hosting_poll_interval=0.05)
        sm_err.current_state = ClientState.HOSTING

        assert await sm_err.step() == ClientState.ERROR
        assert len(ctx_err.stop_hosting_calls) == 1

        # Case C: start_hosting_services returns False -> DISCOVERY still stops services.
        ctx_fail = FakeClientContext(start_hosting_result=False)
        sm_fail = StateMachine(ctx_fail, hosting_poll_interval=0.05)
        sm_fail.current_state = ClientState.HOSTING

        assert await sm_fail.step() == ClientState.DISCOVERY
        assert len(ctx_fail.stop_hosting_calls) == 1

        # Case D: task CancelledError while waiting inside HOSTING still stops services.
        ctx_cancel = FakeClientContext()
        sm_cancel = StateMachine(ctx_cancel, hosting_poll_interval=5.0)
        sm_cancel.current_state = ClientState.HOSTING
        step_task = asyncio.create_task(sm_cancel.step())
        await asyncio.sleep(0.02)
        step_task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await step_task
        assert len(ctx_cancel.stop_hosting_calls) == 1

    async def test_heartbeat_401_sets_hosting_lost_without_self_cancelling(
        self,
        tmp_path: Path,
    ) -> None:
        settings = ClientSettings.load(
            base_dir=tmp_path,
            server_url="https://coord.example.com",
            host_id="node-hb",
        )
        adapter = InMemoryCoordinatorAdapter(heartbeat_interval=1, lock_timeout=10)
        ui = ClientUI(console=Console(file=io.StringIO(), force_terminal=False, no_color=True))
        app = ClientApp(
            settings,
            coordinator=adapter,
            ui=ui,
            cleanup_orphans_on_start=False,
        )

        # Claim succeeds and persists token + starts background heartbeat task.
        assert await app.claim_host_session() is True
        assert settings.token_file.is_file()
        assert app.is_heartbeat_running() is True

        # Revoke the token server-side so the next heartbeat returns HTTP 401.
        adapter.force_heartbeat_error = UnauthorizedError("token revoked", status_code=401)

        await asyncio.wait_for(app.hosting_lost.wait(), timeout=3.0)
        assert app.hosting_lost.is_set() is True
        # Token file cleared on 401.
        assert not settings.token_file.exists()

        # Heartbeat task exited cleanly (not via CancelledError self-cancellation).
        hb_task = app._heartbeat_task
        if hb_task is not None:
            await asyncio.wait_for(hb_task, timeout=2.0)
            assert hb_task.done() and not hb_task.cancelled()

        reason, offline_mode, skip_release = app.consume_hosting_lost_reason()
        assert reason is not None and "401" in reason
        assert offline_mode is True
        assert skip_release is True

        # Teardown completes without raising CancelledError or calling release_session.
        await app.stop_hosting_services(
            offline_mode=offline_mode,
            skip_session_release=skip_release,
        )
        assert adapter.release_calls == 0

        # Also verify stop_heartbeat_monitor() called from inside the heartbeat task never
        # cancels the currently executing task.
        self_cancelled = False

        async def self_stop_probe() -> None:
            nonlocal self_cancelled
            try:
                await app.stop_heartbeat_monitor()
            except asyncio.CancelledError:
                self_cancelled = True
                raise

        probe_task = asyncio.create_task(self_stop_probe())
        app._heartbeat_task = probe_task
        await probe_task
        assert self_cancelled is False


# ---------------------------------------------------------------------------
# ClientUI markup escaping & zero import-time side effects
# ---------------------------------------------------------------------------


class TestClientUIAndImports:
    """Verify Rich markup escaping and zero import-time side effects."""

    def test_escape_markup_and_banner_and_logger_neutralize_untrusted_tags(self) -> None:
        evil = "[bold red]evil[/bold red]"
        assert escape_markup(evil) == r"\[bold red]evil\[/bold red]"

        # Render inside a recording Console to confirm literal brackets survive unparsed.
        buf = io.StringIO()
        console = Console(file=buf, record=True, force_terminal=True, width=140)
        ui = ClientUI(console=console, debug=True)

        ui.render_banner(evil, server_url=f"https://example.com/{evil}")
        plain_banner = console.export_text(clear=True)
        assert evil in plain_banner

        # Logger must keep markup=False so untrusted messages print verbatim.
        log = ui.get_logger("test.peerhost.ui.escape")
        log.info("Untrusted payload: %s", evil)
        plain_log = console.export_text(clear=True)
        assert evil in plain_log

        # Progress sink escapes both phase name and filename without raising MarkupError.
        sink = RichProgressSink(console, transient=False)
        sink.on_phase(evil, 100)
        sink.on_advance(f"dir/{evil}.dat", 50)
        sink.on_complete(evil)

    @pytest.mark.parametrize(
        "import_snippet",
        [
            "import peerhost.client.app",
            (
                "import importlib.util, pathlib; "
                f"p = pathlib.Path({str(REPO_ROOT / 'client' / 'client.py')!r}); "
                "spec = importlib.util.spec_from_file_location('client_shim', p); "
                "mod = importlib.util.module_from_spec(spec); "
                "spec.loader.exec_module(mod)"
            ),
        ],
    )
    def test_zero_import_time_side_effects(self, tmp_path: Path, import_snippet: str) -> None:
        guard = (
            "import os, subprocess; "
            "os.system = lambda *a, **k: (_ for _ in ()).throw(AssertionError('os.system')); "
            "subprocess.run = lambda *a, **k: (_ for _ in ()).throw(AssertionError('subproc')); "
            f"{import_snippet}"
        )
        completed = subprocess.run(  # noqa: S603
            [sys.executable, "-c", guard],
            cwd=str(tmp_path),
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        assert completed.returncode == 0, completed.stderr
        assert completed.stdout == ""
        assert completed.stderr == ""
        assert list(tmp_path.iterdir()) == []
