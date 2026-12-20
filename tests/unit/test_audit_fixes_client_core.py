"""Regression tests for Fixer 3 security audit hardening across client core modules.

Covers:
- CLI-03 / SA-C-06: Bounded HTTP decompression & Accept-Encoding: identity
- CR-C-01: Handoff promotion StateMachine ownership & teardown invariants
- CLI-05 / DR-C-01 / SA-C-08: Java Properties.load()-compliant server.properties parser
- CLI-06 / DR-C-02 / SA-C-10: Configured-secret & log redaction across diagnostics & Rich UI
- CLI-07 & CLI-17: Diagnostic bundle symlink/O_EXCL hardening & cache_dir/log_dir validation
- CLI-08 / DR-C-05 / SA-C-03: WebSocket 3xx redirect blocking & proxy opt-in
- CLI-09 / DR-C-06: Diagnostics batch byte budget & HTTP 413/400/422 HOL deadlock prevention
- CLI-10 / DR-C-07: strict_world_allowlist server-managed parity & policy cache invalidation
- CLI-11 / SA-C-02: Optional server_jar_sha256 pinning
- CLI-12 / SA-C-07: Bounded sync reads & snapshot blob RAM budget with disk spilling
- CR-C-03: Standby prewarm lock serialization & stale standby JVM recycling
- CR-C-04: HttpxCoordinatorAdapter trust_env=False default
- CR-C-06: SnapshotManager stdin quiesce checks, O_NONBLOCK bounded read, conflict_backups cap
- CR-C-07: Single-FD TOCTOU-free v2 file uploads
- CR-C-08: Bounded/validated SSE Last-Event-ID & HTTP 400/431 clearing
- CLI-13, CLI-14, CLI-16, CLI-19, CR-C-10: Low-severity client hardening regressions
"""

from __future__ import annotations

import asyncio
import gzip
import hashlib
import io
import json
import logging
import os
import stat
import time
import zipfile
import zlib
from collections.abc import AsyncIterator, Mapping
from pathlib import Path
from typing import Any

import httpx
import pytest
from rich.console import Console
from watchfiles import Change

from peerhost.client import config as config_mod
from peerhost.client import diagnostics as diag_mod
from peerhost.client import game_server as gs_mod
from peerhost.client import sync as sync_mod
from peerhost.client.api_client import (
    CoordinatorError,
    ForbiddenError,
    HttpxCoordinatorAdapter,
    IntegrityError,
    PayloadTooLargeError,
    ServerError,
    SseEvent,
    _open_regular_file_nofollow,
    validate_sse_event_id,
)
from peerhost.client.app import ClientApp, _read_level_name_from_properties
from peerhost.client.config import ClientSettings
from peerhost.client.diagnostics import (
    ClientDiagnostics,
    _read_regular_file_tail_bytes,
    _reject_symlinks_in_path,
)
from peerhost.client.game_server import (
    CommandValidationError,
    GameServerManager,
    parse_java_properties_file,
    parse_java_properties_text,
    resolve_java_executable,
    validate_server_properties_for_proxy,
    verify_server_jar_sha256,
)
from peerhost.client.snapshot import SnapshotError, SnapshotManager, _read_regular_nofollow
from peerhost.client.state_machine import ClientState, StateMachine
from peerhost.client.sync import (
    SyncEngine,
    SyncReport,
    _BoundedBlobStore,
    _read_regular_bytes_nofollow,
    _verify_cold_entry_against_spec,
)
from peerhost.client.ui import ClientUI, PeerHostRichHandler
from peerhost.client.ws_control import WsControlClient
from peerhost.shared.files import blake3_bytes
from peerhost.shared.protocol import (
    ClientLogBatchRequest,
    ClientLogBatchResponse,
    FileUploadResponse,
    ManifestFileEntry,
    SessionClaimResponse,
    SessionHeartbeatResponse,
    SessionStatusResponse,
    SessionTimestamps,
    SnapshotDetailResponse,
    SnapshotFileSpec,
    SnapshotSummary,
    WorldManifestResponse,
    WorldSyncConfigResponse,
)

# ---------------------------------------------------------------------------
# Shared test helpers
# ---------------------------------------------------------------------------


def _make_ui() -> ClientUI:
    return ClientUI(
        console=Console(file=io.StringIO(), force_terminal=False, no_color=True),
        debug=True,
    )


class _ChunkedAsyncStream(httpx.AsyncByteStream):
    """Stream raw bytes without triggering httpx eager content consumption."""

    def __init__(self, payload: bytes, *, chunk_size: int = 1024) -> None:
        self._payload = payload
        self._chunk_size = chunk_size

    async def __aiter__(self) -> AsyncIterator[bytes]:
        for i in range(0, len(self._payload), self._chunk_size):
            yield self._payload[i : i + self._chunk_size]


class _FakeGameServer:
    def __init__(
        self,
        *,
        running: bool = False,
        save_off_ok: bool = True,
        flush_ok: bool = True,
    ) -> None:
        self._running = running
        self.save_off_ok = save_off_ok
        self.flush_ok = flush_ok
        self.save_off_calls = 0
        self.save_on_calls = 0
        self.flush_calls = 0
        self.start_calls = 0
        self.stop_calls = 0
        self.server_ready = asyncio.Event()
        self.server_ready.set()

    def is_running(self) -> bool:
        return self._running

    async def start(
        self,
        config: WorldSyncConfigResponse,
        *,
        world_override: str | None = None,
        extra_env: Mapping[str, str] | None = None,
    ) -> bool:
        del config, world_override, extra_env
        self.start_calls += 1
        self._running = True
        return True

    async def stop(self) -> None:
        self.stop_calls += 1
        self._running = False

    async def save_off(self) -> bool:
        self.save_off_calls += 1
        return self.save_off_ok

    async def save_on(self) -> bool:
        self.save_on_calls += 1
        return True

    async def flush_save_via_stdin(self, *, timeout: float = 15.0) -> bool:
        del timeout
        self.flush_calls += 1
        return self.flush_ok

    async def send_command(self, cmd: str) -> bool:
        del cmd
        return True


class _FakeTunnel:
    provider = "none"

    def __init__(self) -> None:
        self.host_running = False
        self.stop_host_calls = 0

    def update_config(self, cfg: Any) -> None:
        del cfg

    def has_cloudflared(self) -> bool:
        return True

    async def start_participant_mode(self) -> bool:
        return True

    async def start_host_mode(self, **_kwargs: Any) -> bool:
        self.host_running = True
        return True

    async def stop_host(self) -> None:
        self.stop_host_calls += 1
        self.host_running = False

    async def stop_access(self) -> None:
        return None

    def is_host_running(self) -> bool:
        return self.host_running

    def is_access_running(self) -> bool:
        return False


def _make_world_config(**overrides: Any) -> WorldSyncConfigResponse:
    base: dict[str, Any] = {
        "restricted": [],
        "ignored": [],
        "readonly": [],
    }
    base.update(overrides)
    return WorldSyncConfigResponse(**base)


class _StubCoordinator:
    def __init__(
        self,
        *,
        config: WorldSyncConfigResponse | None = None,
        files: dict[str, bytes] | None = None,
        manifest_etag: str = '"etag-1"',
    ) -> None:
        self.config = config or _make_world_config(delta_sync_enabled=False)
        self.files: dict[str, bytes] = dict(files or {})
        self.manifest_etag = manifest_etag
        self.manifest_fetches = 0
        self.last_if_none_match: str | None = None
        self.released_tokens: list[str] = []
        self.claimed_count = 0
        self.fail_stream_status: int | None = None
        self.seen_last_event_ids: list[str | None] = []
        self.snapshots: dict[int, SnapshotDetailResponse] = {}
        self.blobs: dict[str, bytes] = {}
        self.uploaded_via_file_obj = 0

    async def open(self) -> None:
        return None

    async def close(self) -> None:
        return None

    async def __aenter__(self) -> _StubCoordinator:
        return self

    async def __aexit__(self, *_a: Any) -> None:
        return None

    async def get_world_config(self) -> WorldSyncConfigResponse:
        return self.config

    async def get_session_status(self) -> SessionStatusResponse:
        return SessionStatusResponse(is_locked=False)

    async def claim_session(self, host_id: str) -> SessionClaimResponse:
        self.claimed_count += 1
        return SessionClaimResponse(
            token=f"tok-{host_id}-{self.claimed_count}",
            host_epoch=self.claimed_count,
            heartbeat_interval=5,
            lock_timeout=15,
        )

    async def heartbeat(
        self, token: str, *, expected_epoch: int | None = None
    ) -> SessionHeartbeatResponse:
        del token
        return SessionHeartbeatResponse(
            host_id="peer-a",
            timestamps=SessionTimestamps(),
            host_epoch=expected_epoch or 1,
            heartbeat_interval=5,
            lock_timeout=15,
        )

    async def release_session(self, token: str) -> None:
        self.released_tokens.append(token)

    async def get_world_manifest(self) -> WorldManifestResponse:
        self.manifest_fetches += 1
        entries = [
            ManifestFileEntry(
                path=p,
                hash=hashlib.sha256(data).hexdigest(),
                size=len(data),
            )
            for p, data in sorted(self.files.items())
        ]
        return WorldManifestResponse(
            files=entries,
            total_files=len(entries),
            total_size=sum(e.size for e in entries),
        )

    async def get_world_manifest_cached(
        self,
        *,
        if_none_match: str | None = None,
    ) -> tuple[WorldManifestResponse | None, str | None]:
        self.last_if_none_match = if_none_match
        if if_none_match is not None and if_none_match == self.manifest_etag:
            return None, self.manifest_etag
        manifest = await self.get_world_manifest()
        return manifest, self.manifest_etag

    async def download_world_file(
        self,
        relative_path: str,
        dest: Any,
        *,
        token: str | None = None,
        max_bytes: int | None = None,
    ) -> int:
        del token, max_bytes
        data = self.files[relative_path]
        await dest(data)
        return len(data)

    async def upload_world_file(
        self,
        relative_path: str,
        file_path: Path,
        file_hash: str,
        token: str,
        *,
        expected_epoch: int | None = None,
        file_obj: Any = None,
        content_length: int | None = None,
    ) -> FileUploadResponse:
        del token, expected_epoch, content_length
        if file_obj is not None:
            self.uploaded_via_file_obj += 1
            data = file_obj.read()
        else:
            data = file_path.read_bytes()
        if hashlib.sha256(data).hexdigest() != file_hash:
            raise IntegrityError("hash mismatch")
        self.files[relative_path] = data
        return FileUploadResponse(message="ok")

    async def get_snapshot(
        self,
        *,
        rev: int | None = None,
        if_none_match: str | None = None,
        token: str | None = None,
    ) -> tuple[SnapshotDetailResponse | None, str | None]:
        del if_none_match, token
        if not self.snapshots:
            raise CoordinatorError("not supported", status_code=404)
        target = rev if rev is not None else max(self.snapshots)
        detail = self.snapshots[target]
        return detail, detail.summary.etag

    async def fetch_blob_batch(
        self,
        hashes: Any,
        *,
        zstd_hashes: Any = (),
        token: str | None = None,
    ) -> dict[str, bytes]:
        del zstd_hashes, token
        return {h: self.blobs[h] for h in hashes}

    async def download_cold_archive(
        self,
        dest: Any,
        *,
        rev: int | None = None,
        token: str | None = None,
        max_bytes: int | None = None,
    ) -> int:
        del dest, rev, token, max_bytes
        raise CoordinatorError("cold archive disabled", status_code=404)

    async def stream_events(
        self,
        *,
        last_event_id: str | None = None,
        token: str | None = None,
    ) -> AsyncIterator[SseEvent]:
        del token
        self.seen_last_event_ids.append(last_event_id)
        if self.fail_stream_status is not None and last_event_id is not None:
            raise CoordinatorError("bad last-event-id", status_code=self.fail_stream_status)
        if False:  # pragma: no cover - async generator marker
            yield SseEvent(event="noop", data="{}")

    async def find_missing_blobs(self, hashes: Any, token: str) -> Any:
        del hashes, token
        return None

    async def upload_blob_batch(
        self, blobs: Any, *, token: str, expected_epoch: int | None = None
    ) -> int:
        del blobs, token, expected_epoch
        return 0

    async def commit_snapshot(
        self, request: Any, *, token: str, expected_epoch: int | None = None
    ) -> Any:
        del request, token, expected_epoch
        raise NotImplementedError

    async def delete_world_file(
        self,
        relative_path: str,
        token: str,
        *,
        expected_epoch: int | None = None,
    ) -> None:
        del token, expected_epoch
        self.files.pop(relative_path, None)


# ---------------------------------------------------------------------------
# 1. CLI-03 & CR-C-04: Bounded HTTP decompression & trust_env=False
# ---------------------------------------------------------------------------


class TestCli03AndCrC04HttpHardening:
    @pytest.mark.asyncio
    async def test_default_accept_encoding_identity_and_trust_env_false(
        self, monkeypatch: pytest.MonkeyPatch, tmp_path: Path
    ) -> None:
        seen_headers: list[dict[str, str]] = []
        monkeypatch.setenv("HTTPS_PROXY", "http://127.0.0.1:9")
        monkeypatch.setenv("HTTP_PROXY", "http://127.0.0.1:9")

        def _handler(request: httpx.Request) -> httpx.Response:
            seen_headers.append(dict(request.headers))
            return httpx.Response(200, json={"is_locked": False})

        settings = ClientSettings.load(
            base_dir=tmp_path,
            server_url="https://coord.example.com",
            host_id="peer-http",
        )
        assert settings.trust_env_proxy is False

        adapter = HttpxCoordinatorAdapter.from_settings(
            settings, transport=httpx.MockTransport(_handler)
        )
        async with adapter:
            assert adapter._client is not None
            assert adapter._client._trust_env is False
            status = await adapter.get_session_status()
            assert status.is_locked is False

        assert seen_headers
        assert seen_headers[0].get("accept-encoding") == "identity"

        # Opt-in trust_env_proxy=True propagates to AsyncClient.
        settings_proxy = ClientSettings.load(
            base_dir=tmp_path / "p2",
            server_url="https://coord.example.com",
            host_id="peer-http2",
            trust_env_proxy=True,
        )
        adapter_proxy = HttpxCoordinatorAdapter.from_settings(
            settings_proxy, transport=httpx.MockTransport(_handler)
        )
        async with adapter_proxy:
            assert adapter_proxy._client is not None
            assert adapter_proxy._client._trust_env is True

    @pytest.mark.asyncio
    async def test_gzip_bomb_rejected_before_allocating_past_budget(self) -> None:
        # 2 MiB of zeros compresses to ~2 KiB; must fail with PayloadTooLargeError before full OOM.
        bomb_gz = gzip.compress(b"\x00" * (2 * 1024 * 1024))
        assert len(bomb_gz) < 8192

        def _handler(_request: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                headers={"Content-Encoding": "gzip"},
                stream=_ChunkedAsyncStream(bomb_gz, chunk_size=512),
            )

        adapter = HttpxCoordinatorAdapter(
            "https://coord.example.com",
            transport=httpx.MockTransport(_handler),
        )
        async with adapter:
            # Control JSON endpoint rejects bomb.
            with pytest.raises(PayloadTooLargeError):
                await adapter.get_session_status()

            # Streaming file download rejects bomb before writing past max_bytes.
            received = bytearray()

            async def _sink(chunk: bytes) -> None:
                received.extend(chunk)

            with pytest.raises(PayloadTooLargeError):
                await adapter.download_world_file("world/level.dat", _sink, max_bytes=128 * 1024)
            assert len(received) <= 128 * 1024

            # SSE stream rejects bomb.
            with pytest.raises(PayloadTooLargeError):
                async for _ in adapter.stream_events():
                    pass

    @pytest.mark.asyncio
    async def test_legitimate_small_gzip_accepted_and_stacked_or_unknown_rejected(self) -> None:
        body = json.dumps({"is_locked": False}).encode("utf-8")
        gz_ok = gzip.compress(body)

        def _ok_handler(_req: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                headers={"Content-Encoding": "gzip", "Content-Type": "application/json"},
                stream=_ChunkedAsyncStream(gz_ok, chunk_size=16),
            )

        adapter = HttpxCoordinatorAdapter(
            "https://coord.example.com",
            transport=httpx.MockTransport(_ok_handler),
        )
        async with adapter:
            st = await adapter.get_session_status()
            assert st.is_locked is False

        for bad_enc in ("gzip, gzip", "zstd", "br", "lz4"):
            def _bad_handler(_req: httpx.Request, enc: str = bad_enc) -> httpx.Response:
                return httpx.Response(
                    200,
                    headers={"Content-Encoding": enc},
                    stream=_ChunkedAsyncStream(gz_ok),
                )

            bad_adapter = HttpxCoordinatorAdapter(
                "https://coord.example.com",
                transport=httpx.MockTransport(_bad_handler),
            )
            async with bad_adapter:
                with pytest.raises(IntegrityError):
                    await bad_adapter.get_session_status()


# ---------------------------------------------------------------------------
# 2. CR-C-01: Handoff Promotion StateMachine Ownership
# ---------------------------------------------------------------------------


class TestCrC01HandoffPromotionOwnership:
    @pytest.mark.asyncio
    async def test_promote_rejects_when_stopping_or_already_hosting(self, tmp_path: Path) -> None:
        settings = ClientSettings.load(
            base_dir=tmp_path,
            server_url="https://coord.example.com",
            host_id="peer-prom",
            delta_sync_enabled=False,
        )
        coord = _StubCoordinator()
        app = ClientApp(
            settings,
            coordinator=coord,
            game_server=_FakeGameServer(),  # type: ignore[arg-type]
            tunnel_manager=_FakeTunnel(),  # type: ignore[arg-type]
            ui=_make_ui(),
            cleanup_orphans_on_start=False,
        )
        ws = app._ensure_ws_client()
        acks: list[tuple[str, bool, str | None]] = []

        async def _rec_ack(
            phase: str, *, ok: bool = True, rev: int | None = None, error: str | None = None
        ) -> bool:
            del rev
            acks.append((phase, ok, error))
            return True

        ws.send_handoff_ack = _rec_ack  # type: ignore[method-assign]

        # 1. Already hosting -> reject without clobbering _hosting_started.
        app._hosting_started = True
        await app._on_ws_promote({"type": "promote", "reason": "handoff", "phase": "PROMOTING"})
        assert acks[-1] == ("PROMOTING", False, "stopping_or_already_hosting")
        assert app.is_hosting_started is True
        assert coord.claimed_count == 0

        # 2. Stop requested -> reject immediately.
        app._hosting_started = False
        app._stop_requested.set()
        await app._on_ws_promote({"type": "promote", "reason": "handoff", "phase": "PROMOTING"})
        assert acks[-1] == ("PROMOTING", False, "stopping_or_already_hosting")
        assert coord.claimed_count == 0

    @pytest.mark.asyncio
    async def test_promote_failure_after_claim_always_tears_down_hosting(
        self, tmp_path: Path
    ) -> None:
        settings = ClientSettings.load(
            base_dir=tmp_path,
            server_url="https://coord.example.com",
            host_id="peer-prom-fail",
            delta_sync_enabled=False,
        )
        coord = _StubCoordinator()
        gs = _FakeGameServer()
        tm = _FakeTunnel()
        app = ClientApp(
            settings,
            coordinator=coord,
            game_server=gs,  # type: ignore[arg-type]
            tunnel_manager=tm,  # type: ignore[arg-type]
            ui=_make_ui(),
            cleanup_orphans_on_start=False,
        )
        ws = app._ensure_ws_client()
        acks: list[tuple[str, bool, str | None]] = []

        async def _flaky_ack(
            phase: str, *, ok: bool = True, rev: int | None = None, error: str | None = None
        ) -> bool:
            del rev
            acks.append((phase, ok, error))
            if ok:
                raise RuntimeError("ws dropped on ok ack")
            return True

        ws.send_handoff_ack = _flaky_ack  # type: ignore[method-assign]

        await app._on_ws_promote({"type": "promote", "reason": "handoff", "phase": "PROMOTING"})
        # Hosting must have been torn down & lease released when ok-ack raised!
        assert app.is_hosting_started is False
        assert app.is_handoff_promoted_active is False
        assert gs.is_running() is False
        assert len(coord.released_tokens) == 1
        assert acks[-1][1] is False

    @pytest.mark.asyncio
    async def test_stop_calls_stop_ws_control_before_stop_hosting_services(
        self, tmp_path: Path
    ) -> None:
        settings = ClientSettings.load(
            base_dir=tmp_path,
            server_url="https://coord.example.com",
            host_id="peer-stop-order",
            delta_sync_enabled=False,
        )
        app = ClientApp(
            settings,
            coordinator=_StubCoordinator(),
            game_server=_FakeGameServer(),  # type: ignore[arg-type]
            tunnel_manager=_FakeTunnel(),  # type: ignore[arg-type]
            ui=_make_ui(),
            cleanup_orphans_on_start=False,
        )
        order: list[str] = []
        orig_stop_ws = app.stop_ws_control
        orig_stop_host = app.stop_hosting_services

        async def _track_ws() -> None:
            order.append("stop_ws_control")
            await orig_stop_ws()

        async def _track_host(**kwargs: Any) -> None:
            order.append("stop_hosting_services")
            await orig_stop_host(**kwargs)

        app.stop_ws_control = _track_ws  # type: ignore[method-assign]
        app.stop_hosting_services = _track_host  # type: ignore[method-assign]
        await app.stop()
        assert order == ["stop_ws_control", "stop_hosting_services"]

        # Active Host must flush/release hosting services BEFORE closing WS so Coordinator
        # does not treat graceful shutdown as a ws_disconnect crash failover.
        order.clear()
        app._stop_requested.clear()
        app._hosting_started = True
        await app.stop()
        assert order == ["stop_hosting_services", "stop_ws_control"]

    @pytest.mark.asyncio
    async def test_state_machine_skips_redundant_sync_and_cleans_up_promoted_zombie(self) -> None:
        class _PromotedCtx:
            host_id = "peer-sm"
            participant_poll_interval = 0.01
            error_backoff_seconds = 0.0

            def __init__(self) -> None:
                self.hosting_lost = asyncio.Event()
                self.stop_requested = asyncio.Event()
                self.is_handoff_promoted_active = True
                self.is_hosting_started = True
                self.sync_calls = 0
                self.stop_calls: list[tuple[bool, bool]] = []
                self.lost_reason: tuple[str | None, bool, bool] = (None, False, False)

            async def initialize_environment(self) -> None:
                return None

            async def check_session_status(self) -> SessionStatusResponse | None:
                return SessionStatusResponse(is_locked=False)

            async def sync_world(self) -> SyncReport:
                self.sync_calls += 1
                return SyncReport(success=True)

            async def ensure_participant_tunnel(self) -> None:
                return None

            async def claim_host_session(self) -> bool:
                self.is_handoff_promoted_active = False
                return True

            async def start_hosting_services(
                self, known_server_hashes: Mapping[str, str] | None = None
            ) -> bool:
                del known_server_hashes
                return True

            async def stop_hosting_services(
                self,
                *,
                shutdown_access: bool = False,
                offline_mode: bool = False,
                skip_session_release: bool = False,
            ) -> None:
                del shutdown_access
                self.is_hosting_started = False
                self.is_handoff_promoted_active = False
                self.stop_calls.append((offline_mode, skip_session_release))

            def is_host_tunnel_running(self) -> bool:
                return True

            def is_game_server_running(self) -> bool:
                return True

            async def restart_game_server(self) -> bool:
                return True

            def is_heartbeat_running(self) -> bool:
                return True

            def consume_hosting_lost_reason(self) -> tuple[str | None, bool, bool]:
                self.hosting_lost.clear()
                return self.lost_reason

        # Case 1: Live promoted host skips redundant sync_world in PRE_HOST_SYNC.
        ctx1 = _PromotedCtx()
        sm1 = StateMachine(ctx1)
        sm1.current_state = ClientState.PRE_HOST_SYNC
        assert await sm1.step() == ClientState.CLAIM_HOST
        assert ctx1.sync_calls == 0

        # Case 2: hosting_lost during PRE_HOST_SYNC stops promoted host and demotes cleanly.
        ctx2 = _PromotedCtx()
        ctx2.lost_reason = ("handoff_abort", True, True)
        ctx2.hosting_lost.set()
        sm2 = StateMachine(ctx2)
        sm2.current_state = ClientState.PRE_HOST_SYNC
        assert await sm2.step() == ClientState.PARTICIPANT
        assert ctx2.is_hosting_started is False
        assert ctx2.stop_calls == [(True, True)]

        # Case 3: Transition to ERROR while hosting_started is True tears down zombie host.
        ctx3 = _PromotedCtx()
        ctx3.is_handoff_promoted_active = False
        sm3 = StateMachine(ctx3)
        sm3.current_state = ClientState.ERROR
        assert await sm3.step() == ClientState.DISCOVERY
        assert ctx3.is_hosting_started is False
        assert ctx3.stop_calls == [(True, True)]


# ---------------------------------------------------------------------------
# 3. CLI-05: Java .properties Parser Differentials
# ---------------------------------------------------------------------------


class TestCli05JavaPropertiesParser:
    def test_java_properties_syntax_and_case_sensitivity(self, tmp_path: Path) -> None:
        raw = (
            "# hash comment\n"
            "! bang comment \\\n"
            "online-mode:false\n"
            "Online-Mode=true\n"
            "server-ip 127.0.0.1\n"
            "motd=hello \\\n"
            "   world\\nline2\\u0021\n"
            "escaped\\=key=val\\:1\n"
            "level-name\fcustom_world\n"
        )
        props = parse_java_properties_text(raw)
        assert props["online-mode"] == "false"
        assert props["Online-Mode"] == "true"
        assert props["server-ip"] == "127.0.0.1"
        assert props["motd"] == "hello world\nline2!"
        assert props["escaped=key"] == "val:1"
        assert props["level-name"] == "custom_world"

        # Malformed unicode escape rejected strictly.
        with pytest.raises(ValueError, match="Malformed"):
            parse_java_properties_text("k=\\uZZZZ\n")

        # Symlink & oversized rejected.
        real = tmp_path / "real.properties"
        real.write_text("online-mode=true\n", encoding="utf-8")
        link = tmp_path / "link.properties"
        link.symlink_to(real)
        with pytest.raises(OSError):
            parse_java_properties_file(link)

        big = tmp_path / "big.properties"
        big.write_bytes(b"a=1\n" * (70 * 1024))
        with pytest.raises(ValueError, match="exceeds"):
            parse_java_properties_file(big)

    @pytest.mark.parametrize(
        "content",
        [
            "online-mode=false\nserver-ip=0.0.0.0\n",
            "online-mode=\nserver-ip=0.0.0.0\n",
            "online-mode=0\nserver-ip=0.0.0.0\n",
            "online-mode=no\nserver-ip=0.0.0.0\n",
            "online-mode=false # comment\nserver-ip=0.0.0.0\n",
            "online-mode=true # comment\nserver-ip=0.0.0.0\n",
            "online-mode:false\nserver-ip:0.0.0.0\n",
            "online-mode false\nserver-ip 0.0.0.0\n",
            "online-mode=false\nOnline-Mode=true\nserver-ip=0.0.0.0\n",
            "online-mode=\\\nfalse\nserver-ip=0.0.0.0\n",
        ],
    )
    def test_validate_server_properties_for_proxy_rejects_offline_non_loopback(
        self, tmp_path: Path, content: str
    ) -> None:
        (tmp_path / "server.properties").write_text(content, encoding="utf-8")
        with pytest.raises(CommandValidationError):
            validate_server_properties_for_proxy(tmp_path, proxy_enabled=True)

    def test_validate_server_properties_for_proxy_allows_safe_and_reuses_in_app(
        self, tmp_path: Path
    ) -> None:
        props_file = tmp_path / "server.properties"
        props_file.write_text(
            "online-mode:false\nserver-ip:127.0.0.1\nlevel-name:my_survival\n",
            encoding="utf-8",
        )
        validate_server_properties_for_proxy(tmp_path, proxy_enabled=True)
        assert _read_level_name_from_properties(tmp_path) == "my_survival"

        # Symlink server.properties fails closed in validator & defaults cleanly in app helper.
        props_file.unlink()
        outside = tmp_path / "outside.properties"
        outside.write_text("online-mode=true\nlevel-name=evil\n", encoding="utf-8")
        props_file.symlink_to(outside)
        with pytest.raises(CommandValidationError):
            validate_server_properties_for_proxy(tmp_path, proxy_enabled=True)
        assert _read_level_name_from_properties(tmp_path) == "world"


# ---------------------------------------------------------------------------
# 4. CLI-06, CLI-07, CLI-09, CLI-13, CLI-14, CLI-17: Diagnostics, UI, Config
# ---------------------------------------------------------------------------


class TestDiagnosticsUiAndConfigHardening:
    def test_cli06_secret_scrubbing_in_diagnostics_bundle_and_ui(self, tmp_path: Path) -> None:
        rcon_pw = "SuperSecretRconPass99!"
        tun_tok = "TunnelAuthTokenSecret88!"
        jwt_tok = "live-session-jwt-secret-777"
        api_key = "phk_peer-diag.MyUltraSecretApiKeyPart66"

        settings = ClientSettings.load(
            base_dir=tmp_path,
            server_url="https://coord.example.com",
            host_id="peer-diag",
            api_key=api_key,
            rcon_password=rcon_pw,
            tunnel_auth_token=tun_tok,
        )
        diag = ClientDiagnostics(settings, get_token=lambda: jwt_tok)
        try:
            # Write a launcher.log containing literal configured secrets.
            settings.log_dir.mkdir(parents=True, exist_ok=True)
            (settings.log_dir / "launcher.log").write_text(
                f"boot rcon={rcon_pw} tun={tun_tok} jwt={jwt_tok} key={api_key}\n",
                encoding="utf-8",
            )
            logger = logging.getLogger("peerhost.test.cli06")
            logger.addHandler(diag.handler)
            logger.setLevel(logging.DEBUG)
            try:
                logger.error(
                    "Leak test %s %s %s %s", rcon_pw, tun_tok, jwt_tok, api_key
                )
            finally:
                logger.removeHandler(diag.handler)

            bundle_path = diag.export_diagnostic_bundle(tmp_path / "diag.zip")
            with zipfile.ZipFile(bundle_path, "r") as zf:
                combined = "\n".join(
                    zf.read(name).decode("utf-8", errors="replace") for name in zf.namelist()
                )
            assert rcon_pw not in combined
            assert tun_tok not in combined
            assert jwt_tok not in combined
            assert "MyUltraSecretApiKeyPart66" not in combined
            assert "phk_peer-diag.[REDACTED]" in combined
            assert "[REDACTED]" in combined
        finally:
            diag.close()

        # Rich UI handler redacts secrets in terminal output too.
        handler = PeerHostRichHandler(
            console=Console(file=io.StringIO(), force_terminal=False, no_color=True)
        )
        record = logging.LogRecord(
            "peerhost.ui.test",
            logging.INFO,
            __file__,
            1,
            f"Authorization: Bearer {jwt_tok} key={api_key}",
            (),
            None,
        )
        rendered = str(handler.render_message(record, record.getMessage()))
        assert jwt_tok not in rendered
        assert "MyUltraSecretApiKeyPart66" not in rendered
        assert "[REDACTED]" in rendered

    def test_cli07_export_bundle_rejects_symlinks_and_uses_private_temp(
        self, tmp_path: Path
    ) -> None:
        settings = ClientSettings.load(
            base_dir=tmp_path,
            server_url="https://coord.example.com",
            host_id="peer-zip",
        )
        diag = ClientDiagnostics(settings)
        try:
            real_dir = tmp_path / "real_out"
            real_dir.mkdir()
            sym_dir = tmp_path / "sym_out"
            sym_dir.symlink_to(real_dir)
            with pytest.raises(OSError, match="symlink"):
                diag.export_diagnostic_bundle(sym_dir / "bundle.zip")

            victim = tmp_path / "victim.txt"
            victim.write_text("keep-me", encoding="utf-8")
            sym_file = tmp_path / "link.zip"
            sym_file.symlink_to(victim)
            with pytest.raises(OSError, match="symlink"):
                diag.export_diagnostic_bundle(sym_file)
            assert victim.read_text(encoding="utf-8") == "keep-me"

            ok_zip = diag.export_diagnostic_bundle(real_dir / "safe.zip")
            assert ok_zip.is_file()
            if os.name == "posix":
                assert stat.S_IMODE(ok_zip.stat().st_mode) == 0o600
        finally:
            diag.close()

    def test_cli17_config_rejects_symlink_dirs_and_overlapping_cache_dir(
        self, tmp_path: Path
    ) -> None:
        watch = tmp_path / "world"
        watch.mkdir()
        real_logs = tmp_path / "real_logs"
        real_logs.mkdir()
        sym_logs = tmp_path / "sym_logs"
        sym_logs.symlink_to(real_logs)

        with pytest.raises(ValueError, match="symlink"):
            ClientSettings(
                server_url="https://coord.example.com",
                host_id="peer-cfg",
                base_dir=tmp_path,
                watch_dir=watch,
                log_dir=sym_logs,
            )

        sym_cache = tmp_path / "sym_cache"
        sym_cache.symlink_to(real_logs)
        with pytest.raises(ValueError, match="symlink"):
            ClientSettings(
                server_url="https://coord.example.com",
                host_id="peer-cfg",
                base_dir=tmp_path,
                watch_dir=watch,
                cache_dir=sym_cache,
            )

        # cache_dir inside watch_dir rejected.
        with pytest.raises(ValueError, match="cache_dir"):
            ClientSettings(
                server_url="https://coord.example.com",
                host_id="peer-cfg",
                base_dir=tmp_path,
                watch_dir=watch,
                cache_dir=watch / "cache",
            )

        # watch_dir inside cache_dir rejected.
        with pytest.raises(ValueError, match="cache_dir"):
            ClientSettings(
                server_url="https://coord.example.com",
                host_id="peer-cfg",
                base_dir=tmp_path,
                watch_dir=watch / "subworld",
                cache_dir=watch,
            )

    @pytest.mark.asyncio
    async def test_cli09_batch_byte_cap_and_413_400_deadlock_prevention(
        self, tmp_path: Path
    ) -> None:
        settings = ClientSettings.load(
            base_dir=tmp_path,
            server_url="https://coord.example.com",
            host_id="peer-hol",
            remote_log_batch_size=10,
        )
        sent_batches: list[ClientLogBatchRequest] = []
        mode = {"behavior": "413_multi"}

        async def _ship(
            batch: ClientLogBatchRequest, _token: str | None
        ) -> ClientLogBatchResponse:
            sent_batches.append(batch)
            if mode["behavior"] == "413_multi" and len(batch.entries) > 1:
                raise PayloadTooLargeError("too large", status_code=413)
            if mode["behavior"] == "413_always":
                raise PayloadTooLargeError("always too large", status_code=413)
            if mode["behavior"] == "422_first" and len(sent_batches) == 1:
                raise CoordinatorError("validation error", status_code=422)
            return ClientLogBatchResponse(accepted=len(batch.entries))

        diag = ClientDiagnostics(settings, ship_fn=_ship, max_remote_batch_bytes=8192)
        try:
            logger = logging.getLogger("peerhost.test.cli09")
            logger.addHandler(diag.handler)
            logger.setLevel(logging.INFO)
            try:
                for i in range(4):
                    logger.error("Entry #%d %s", i, "x" * 1800)
            finally:
                logger.removeHandler(diag.handler)

            # First flush triggers 413 on multi-entry batch -> splits cleanly without stalling.
            assert await diag.flush_once(force=True) == 0
            flushed = await diag.flush_all(max_batches=10, force=True)
            assert flushed == 4
            assert diag.pending_remote_count == 0

            # Single entry rejected with persistent 413 is trimmed/dropped rather than looping.
            mode["behavior"] = "413_always"
            logger.addHandler(diag.handler)
            try:
                logger.error("Unsendable huge entry %s", "y" * 1500)
            finally:
                logger.removeHandler(diag.handler)
            for _ in range(5):
                await diag.flush_once(force=True)
            assert diag.pending_remote_count == 0

            # Non-retryable HTTP 422 drops poison batch instead of infinite requeue.
            sent_batches.clear()
            mode["behavior"] = "422_first"
            logger.addHandler(diag.handler)
            try:
                logger.error("Poison entry")
            finally:
                logger.removeHandler(diag.handler)
            assert await diag.flush_once(force=True) == 0
            assert diag.pending_remote_count == 0
        finally:
            await diag.aclose()

    def test_cli13_nonblocking_fifo_and_cli14_close_preserves_unloaded_spool(
        self, tmp_path: Path
    ) -> None:
        if os.name == "posix" and hasattr(os, "mkfifo"):
            fifo = tmp_path / "pipe.log"
            os.mkfifo(fifo)
            assert _read_regular_file_tail_bytes(fifo, max_bytes=1024) is None

        settings = ClientSettings.load(
            base_dir=tmp_path / "c14",
            server_url="https://coord.example.com",
            host_id="peer-spool",
        )
        spool = settings.pending_logs_file
        spool.parent.mkdir(parents=True, exist_ok=True)
        sentinel = '{"ts":"2026-01-01T00:00:00Z","level":"ERROR","logger":"x","message":"keep"}\n'
        spool.write_text(sentinel, encoding="utf-8")
        # Never called open() (so _spool_loaded is False) and pending_remote_count == 0.
        diag = ClientDiagnostics(settings, auto_open=False)
        diag.close()
        assert spool.read_text(encoding="utf-8") == sentinel


# ---------------------------------------------------------------------------
# 5. CLI-08 & CLI-19: WebSocket Control Redirects & Unsolicited reauth_ok
# ---------------------------------------------------------------------------


class TestCli08AndCli19WsControl:
    @pytest.mark.asyncio
    async def test_cli08_ws_connect_blocks_3xx_redirects_and_disables_env_proxy(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import websockets.asyncio.client as ws_client

        captured: list[dict[str, Any]] = []

        class _FakeBaseConnect:
            def __init__(self, uri: str, **kwargs: Any) -> None:
                captured.append({"uri": uri, "kwargs": kwargs})

            def process_redirect(self, exc: Any) -> Any:
                return "followed-redirect"

        monkeypatch.setattr(ws_client, "connect", _FakeBaseConnect)

        client = WsControlClient("https://coord.example.com", "peer-ws")
        conn = await client._default_connect("wss://coord.example.com/world/ws/control")
        assert captured[-1]["kwargs"]["proxy"] is None
        exc = RuntimeError("302 redirect")
        assert conn.process_redirect(exc) is exc

        client_proxy = WsControlClient(
            "https://coord.example.com", "peer-ws-p", trust_env_proxy=True
        )
        await client_proxy._default_connect("wss://coord.example.com/world/ws/control")
        assert captured[-1]["kwargs"]["proxy"] is True

    @pytest.mark.asyncio
    async def test_cli19_ignores_unsolicited_reauth_ok_and_accepts_pending(self) -> None:
        sent_frames: list[str] = []

        class _StubSocket:
            async def send(self, frame: str) -> None:
                sent_frames.append(frame)

            async def recv(self) -> str:
                return ""

            async def close(self, code: int = 1000, reason: str = "") -> None:
                del code, reason

        client = WsControlClient(
            "https://coord.example.com",
            "peer-reauth",
            role="participant",
            epoch=2,
        )
        # Unsolicited reauth_ok without send_reauth or token MUST be ignored.
        await client.handle_server_message(json.dumps({"type": "reauth_ok", "epoch": 9}))
        assert client._session_authenticated is False
        assert client._epoch == 2

        # With session token and explicit send_reauth(), reauth_ok is accepted once.
        client._socket = _StubSocket()
        client._connected = True
        assert await client.send_reauth("valid-session-token") is True
        assert client._reauth_pending is True
        await client.handle_server_message(json.dumps({"type": "reauth_ok", "epoch": 5}))
        assert client._session_authenticated is True
        assert client._reauth_pending is False
        assert client._epoch == 5

        # A second unsolicited reauth_ok is ignored again.
        await client.handle_server_message(json.dumps({"type": "reauth_ok", "epoch": 99}))
        assert client._epoch == 5


# ---------------------------------------------------------------------------
# 6. CLI-10, CLI-12, CLI-16, CR-C-07: SyncEngine Hardening
# ---------------------------------------------------------------------------


class TestSyncEngineAuditHardening:
    @pytest.mark.asyncio
    async def test_cli10_strict_world_allowlist_server_managed_and_cache_invalidation(
        self, tmp_path: Path
    ) -> None:
        watch = tmp_path / "world"
        watch.mkdir()
        strict_cfg = _make_world_config(policy_profile="strict_world_allowlist")
        balanced_cfg = _make_world_config(policy_profile="balanced")

        # File outside strict world allowlist, NOT in default restricted/readonly patterns!
        managed_path = "plugins/CustomPlugin/data.yml"
        server_bytes = b"authoritative: true\n"
        coord = _StubCoordinator(config=strict_cfg, files={managed_path: server_bytes})

        engine = SyncEngine(coord, watch, retry_base_delay_seconds=0.0)
        engine.update_policy(balanced_cfg)
        # Seed protected cache under balanced policy.
        rep_bal = await engine.sync_protected_from_server(config=balanced_cfg, mirror=True)
        assert rep_bal.success is True
        assert engine._last_protected_manifest_etag == '"etag-1"'
        assert not (watch / managed_path).exists()

        # Steady-state poll with identical balanced config retains ETag 304 cache.
        fetches_before = coord.manifest_fetches
        await engine.sync_protected_from_server(config=balanced_cfg, mirror=True)
        assert coord.manifest_fetches == fetches_before
        assert coord.last_if_none_match == '"etag-1"'

        # Switching to strict_world_allowlist invalidates protected manifest cache and downloads!
        engine.update_policy(strict_cfg)
        assert engine._last_protected_manifest_etag is None
        rep_strict = await engine.sync_protected_from_server(config=strict_cfg, mirror=True)
        assert rep_strict.success is True
        assert rep_strict.downloaded == 1
        assert (watch / managed_path).read_bytes() == server_bytes

        # Tampering locally triggers revert via upload_file(revert_on_policy_violation=True).
        (watch / managed_path).write_bytes(b"tampered: true\n")
        assert (
            await engine.upload_file(managed_path, "tok", revert_on_policy_violation=True) is False
        )
        assert (watch / managed_path).read_bytes() == server_bytes

        # Watch handler also treats it as server-managed and schedules revert on modification.
        engine._suppress_until.clear()
        (watch / managed_path).write_bytes(b"tampered-watch: true\n")
        stop_ev = asyncio.Event()
        engine._handle_watch_changes(
            [(Change.modified, str(watch / managed_path))], "tok", stop_ev, None
        )
        await engine.wait_for_pending_uploads(timeout=5.0)
        assert (watch / managed_path).read_bytes() == server_bytes

    @pytest.mark.asyncio
    async def test_cli12_bounded_reads_and_snapshot_ram_spilling(self, tmp_path: Path) -> None:
        watch = tmp_path / "world"
        cache = tmp_path / "cache"
        watch.mkdir()
        cache.mkdir()

        # _read_regular_bytes_nofollow enforces max_bytes before reading.
        big_file = watch / "big.dat"
        big_file.write_bytes(b"Z" * 4096)
        with pytest.raises(PayloadTooLargeError):
            _read_regular_bytes_nofollow(watch, "big.dat", max_bytes=1024)

        if os.name == "posix" and hasattr(os, "mkfifo"):
            fifo = watch / "fifo.dat"
            os.mkfifo(fifo)
            assert _read_regular_bytes_nofollow(watch, "fifo.dat", max_bytes=1024) is None
            fifo.unlink()

        # _load_optional_cache_blob enforces max_bytes and rejects symlinks.
        blob_a = b"A" * 2048
        hash_a = blake3_bytes(blob_a)
        bucket = cache / "blobs" / hash_a[:2]
        bucket.mkdir(parents=True)
        (bucket / hash_a).write_bytes(blob_a)
        assert SyncEngine._load_optional_cache_blob(cache, hash_a, max_bytes=1024) is None
        assert SyncEngine._load_optional_cache_blob(cache, hash_a, max_bytes=4096) == blob_a

        # sync_from_snapshot spills to disk under tight max_sync_ram_bytes and cleans up spill dir.
        blobs = {blake3_bytes(bytes([i]) * 2048): bytes([i]) * 2048 for i in range(1, 5)}
        specs = [
            SnapshotFileSpec(
                path=f"world/data/f{idx}.dat",
                mode="whole",
                size_bytes=len(data),
                blake3_hex=h,
                blob_hash=h,
            )
            for idx, (h, data) in enumerate(blobs.items())
        ]
        detail = SnapshotDetailResponse(
            summary=SnapshotSummary(
                rev=1,
                etag='"s1"',
                host_id="host-1",
                tree_digest="a" * 64,
                file_count=len(specs),
                total_raw_bytes=sum(s.size_bytes for s in specs),
                created_at="2026-01-01T00:00:00Z",
            ),
            files=specs,
        )
        coord = _StubCoordinator(config=_make_world_config(delta_sync_enabled=True))
        coord.snapshots[1] = detail
        coord.blobs.update(blobs)

        engine = SyncEngine(
            coord,
            watch,
            max_sync_ram_bytes=2048,  # fits only 1 blob in RAM; 3 must spill to cache_dir!
            retry_base_delay_seconds=0.0,
        )
        rep = await engine.sync_from_snapshot(
            detail, cold_clone_fallback=False, cache_dir=cache, mirror=False
        )
        assert rep.success is True
        assert rep.downloaded == 4
        for idx, (_, data) in enumerate(blobs.items()):
            assert (watch / f"world/data/f{idx}.dat").read_bytes() == data
        # Spill directory cleaned up in finally.
        leftovers = list(cache.glob(".ph-sync-spill-*"))
        assert leftovers == []

    def test_cli16_empty_chunks_mca_checked_before_read_bytes(self, tmp_path: Path) -> None:
        staged = tmp_path / "r.0.0.mca"
        staged.write_bytes(b"\x00" * 16384)
        spec = SnapshotFileSpec(
            path="world/region/r.0.0.mca",
            mode="anvil_mca",
            size_bytes=32768,
            blake3_hex="a" * 64,
            chunks=[],
        )

        class _NoReadPath(type(staged)):  # type: ignore[misc]
            def read_bytes(self) -> bytes:
                raise AssertionError("read_bytes() must NOT be called when written != 8192")

        with pytest.raises(IntegrityError, match="expected 8192-byte empty header"):
            _verify_cold_entry_against_spec(
                "world/region/r.0.0.mca",
                _NoReadPath(staged),
                16384,
                "b" * 64,
                spec,
                max_file_bytes=64 * 1024 * 1024,
            )

    @pytest.mark.asyncio
    async def test_crc07_single_fd_upload_blocks_toctou_and_retries_winerror32(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        watch = tmp_path / "world"
        watch.mkdir()
        target = watch / "world" / "level.dat"
        target.parent.mkdir()
        original = b"original-authoritative-bytes"
        target.write_bytes(original)
        secret_outside = tmp_path / "secret.txt"
        secret_outside.write_bytes(b"SECRET-OUTSIDE-CONTENT")

        # 1. Swap path to symlink during upload_world_file -> HttpxCoordinatorAdapter streams
        #    from the already-open file_obj FD, never following the newly swapped symlink!
        uploaded_bodies: list[bytes] = []

        def _upload_handler(request: httpx.Request) -> httpx.Response:
            uploaded_bodies.append(request.content)
            return httpx.Response(200, json={"message": "ok"})

        adapter = HttpxCoordinatorAdapter(
            "https://coord.example.com",
            transport=httpx.MockTransport(_upload_handler),
        )
        orig_upload = adapter.upload_world_file

        async def _swap_then_upload(
            relative_path: str,
            file_path: Path,
            file_hash: str,
            token: str,
            **kwargs: Any,
        ) -> Any:
            assert kwargs.get("file_obj") is not None
            # Atomically replace target path with a symlink to outside secret!
            target.unlink()
            target.symlink_to(secret_outside)
            return await orig_upload(relative_path, file_path, file_hash, token, **kwargs)

        adapter.upload_world_file = _swap_then_upload  # type: ignore[method-assign]
        async with adapter:
            engine = SyncEngine(adapter, watch, retry_base_delay_seconds=0.0)
            assert await engine.upload_file("world/level.dat", "host-tok") is True
            assert uploaded_bodies == [original]

            # Direct HttpxCoordinatorAdapter.upload_world_file rejects symlinked path.
            with pytest.raises(OSError, match="symlink"):
                await orig_upload(
                    "world/level.dat",
                    target,
                    hashlib.sha256(original).hexdigest(),
                    "host-tok",
                )

        # 2. WinError 32 PermissionError during os.open retries cleanly via single-FD path.
        target.unlink()
        target.write_bytes(b"retry-win32")
        coord = _StubCoordinator()
        real_open = sync_mod.os.open
        attempts = {"n": 0}

        def _flaky_open(path: Any, flags: int, *args: Any, **kwargs: Any) -> int:
            if Path(path) == target:
                attempts["n"] += 1
                if attempts["n"] <= 2:
                    err = PermissionError("sharing violation")
                    err.winerror = 32  # type: ignore[attr-defined]
                    raise err
            return real_open(path, flags, *args, **kwargs)

        monkeypatch.setattr(sync_mod.os, "open", _flaky_open)
        engine2 = SyncEngine(coord, watch, upload_max_retries=4, retry_base_delay_seconds=0.0)
        assert await engine2.upload_file("world/level.dat", "tok") is True
        assert attempts["n"] == 3
        assert coord.uploaded_via_file_obj == 1
        assert coord.files["world/level.dat"] == b"retry-win32"


# ---------------------------------------------------------------------------
# 7. CLI-11 & CR-C-10: server_jar_sha256 Pinning & Java Resolution Hardening
# ---------------------------------------------------------------------------


class TestCli11AndCrC10GameServerHardening:
    @pytest.mark.asyncio
    async def test_cli11_server_jar_sha256_pinning_enforced_before_spawn(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        watch = tmp_path / "world"
        watch.mkdir()
        jar = watch / "server.jar"
        jar_bytes = b"PK\x03\x04fake-paper-jar-bytes"
        jar.write_bytes(jar_bytes)
        good_hash = hashlib.sha256(jar_bytes).hexdigest()
        bad_hash = "0" * 64

        # Settings validation accepts 64-hex (normalizing lowercase) and rejects malformed.
        s = ClientSettings.load(
            base_dir=tmp_path,
            server_url="https://coord.example.com",
            host_id="peer-jar",
            server_jar_sha256=good_hash.upper(),
        )
        assert s.server_jar_sha256 == good_hash

        with pytest.raises(ValueError):
            ClientSettings(
                server_url="https://coord.example.com",
                host_id="peer-jar",
                base_dir=tmp_path,
                server_jar_sha256="not-a-sha256",
            )

        spawn_calls = 0

        async def _fake_resolve(*_a: Any, **_kw: Any) -> str:
            return "/usr/bin/java"

        async def _fake_spawn(*_a: Any, **_kw: Any) -> Any:
            nonlocal spawn_calls
            spawn_calls += 1
            raise RuntimeError("spawn_reached")

        monkeypatch.setattr(gs_mod, "resolve_java_executable", _fake_resolve)
        monkeypatch.setattr(gs_mod.asyncio, "create_subprocess_exec", _fake_spawn)

        cfg = _make_world_config(server_jar="server.jar")

        # Mismatched hash MUST abort before spawning Java.
        mgr_bad = GameServerManager(watch, server_jar_sha256=bad_hash)
        with pytest.raises(CommandValidationError, match="SHA-256 mismatch"):
            await mgr_bad.start(cfg)
        assert spawn_calls == 0

        # Matching hash passes verification and reaches subprocess launch.
        mgr_ok = GameServerManager(watch, server_jar_sha256=good_hash)
        with pytest.raises(RuntimeError, match="spawn_reached"):
            await mgr_ok.start(cfg)
        assert spawn_calls == 1

    @pytest.mark.asyncio
    async def test_crc10_resolve_java_rejects_symlinks_and_world_dir_binaries(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        runtime_dir = tmp_path / "runtime"
        world_dir = tmp_path / "world"
        runtime_dir.mkdir()
        world_dir.mkdir()

        # 1. Symlinked .use_system_java marker is refused (never bypasses portable Java).
        bin_dir = runtime_dir / "java" / "bin"
        bin_dir.mkdir(parents=True)
        real_portable = bin_dir / "java"
        real_portable.write_text("#!/bin/sh\n", encoding="utf-8")
        marker_target = tmp_path / "marker"
        marker_target.write_text("", encoding="utf-8")
        (runtime_dir / ".use_system_java").symlink_to(marker_target)
        monkeypatch.setattr(gs_mod.shutil, "which", lambda _name: "/usr/bin/system-java")
        resolved = await resolve_java_executable(runtime_dir, verify=False, world_dir=world_dir)
        assert resolved == str(real_portable.resolve())
        (runtime_dir / ".use_system_java").unlink()

        # 2. Symlinked portable runtime_dir/java/bin/java is refused.
        real_portable.unlink()
        fake_java = tmp_path / "evil_java"
        fake_java.write_text("#!/bin/sh\n", encoding="utf-8")
        real_portable.symlink_to(fake_java)
        monkeypatch.setattr(gs_mod.shutil, "which", lambda _name: None)
        with pytest.raises(FileNotFoundError):
            await resolve_java_executable(runtime_dir, verify=False, world_dir=world_dir)
        real_portable.unlink()

        # 3. shutil.which returning a binary inside world_dir is refused.
        world_java = world_dir / "java"
        world_java.write_text("#!/bin/sh\n", encoding="utf-8")
        monkeypatch.setattr(gs_mod.shutil, "which", lambda _name: str(world_java))
        with pytest.raises(FileNotFoundError):
            await resolve_java_executable(runtime_dir, verify=False, world_dir=world_dir)


# ---------------------------------------------------------------------------
# 8. CR-C-03 & CR-C-08: Standby Recycling & SSE Last-Event-ID Hardening
# ---------------------------------------------------------------------------


class TestCrC03AndCrC08StandbyAndSse:
    @pytest.mark.asyncio
    async def test_crc03_standby_jvm_recycled_on_protected_update_and_resync_required(
        self, tmp_path: Path
    ) -> None:
        settings = ClientSettings.load(
            base_dir=tmp_path,
            server_url="https://coord.example.com",
            host_id="peer-standby",
            standby_mode="hot_paper",
            delta_sync_enabled=True,
        )
        ops_data = b'[{"name":"admin"}]'
        level_data = b"world-state-v1"
        level_hash = blake3_bytes(level_data)
        detail = SnapshotDetailResponse(
            summary=SnapshotSummary(
                rev=1,
                etag='"rev-1"',
                host_id="host-1",
                tree_digest="b" * 64,
                file_count=1,
                total_raw_bytes=len(level_data),
                created_at="2026-01-01T00:00:00Z",
            ),
            files=[
                SnapshotFileSpec(
                    path="world/level.dat",
                    mode="whole",
                    size_bytes=len(level_data),
                    blake3_hex=level_hash,
                    blob_hash=level_hash,
                )
            ],
        )
        coord = _StubCoordinator(
            config=_make_world_config(delta_sync_enabled=True),
            files={"ops.json": ops_data},
        )
        coord.snapshots[1] = detail
        coord.blobs[level_hash] = level_data

        gs = _FakeGameServer(running=True)
        app = ClientApp(
            settings,
            coordinator=coord,
            game_server=gs,  # type: ignore[arg-type]
            tunnel_manager=_FakeTunnel(),  # type: ignore[arg-type]
            ui=_make_ui(),
            cleanup_orphans_on_start=False,
        )

        # Idle prewarmed standby JVM MUST be stopped when protected ops.json is downloaded.
        rep = await app.sync_world()
        assert rep.success is True
        assert gs.stop_calls == 1
        assert gs.is_running() is False

        # Re-start idle standby JVM; resync_required SSE event MUST also recycle it.
        gs._running = True
        await app.handle_sse_event(SseEvent(event="resync_required", data="{}", id="10"))
        assert gs.stop_calls == 2
        assert gs.is_running() is False

        # When actively hosting, resync_required must NOT stop the live host JVM!
        gs._running = True
        app._hosting_started = True
        await app.handle_sse_event(SseEvent(event="resync_required", data="{}", id="11"))
        assert gs.stop_calls == 2
        assert gs.is_running() is True

    @pytest.mark.asyncio
    async def test_crc08_sse_event_id_validation_and_400_431_clear(self, tmp_path: Path) -> None:
        assert validate_sse_event_id("evt-123_45.6:7") == "evt-123_45.6:7"
        assert validate_sse_event_id("a" * 64) == "a" * 64
        assert validate_sse_event_id("a" * 65) is None
        assert validate_sse_event_id("has space") is None
        assert validate_sse_event_id("bad\r\nid") is None
        assert validate_sse_event_id("non-ascii-é") is None

        # Streaming SSE parser ignores oversized id: lines and drops oversized outbound IDs.
        sse_wire = (
            f"id: {'x' * 80}\nevent: ping\ndata: {{}}\n\n"
            "id: ok-42\nevent: ping\ndata: {}\n\n"
        ).encode()
        seen_headers: list[dict[str, str]] = []

        def _sse_handler(req: httpx.Request) -> httpx.Response:
            seen_headers.append(dict(req.headers))
            return httpx.Response(
                200,
                headers={"Content-Type": "text/event-stream"},
                stream=_ChunkedAsyncStream(sse_wire, chunk_size=32),
            )

        adapter = HttpxCoordinatorAdapter(
            "https://coord.example.com",
            transport=httpx.MockTransport(_sse_handler),
        )
        async with adapter:
            with pytest.raises(ValueError, match="control characters"):
                async for _ in adapter.stream_events(last_event_id="invalid\r\nheader"):
                    pass
            with pytest.raises(ValueError, match="<= 64"):
                async for _ in adapter.stream_events(last_event_id="x" * 80):
                    pass
            events = [ev async for ev in adapter.stream_events()]
        assert "last-event-id" not in seen_headers[0]
        assert events[0].id is None
        assert events[1].id == "ok-42"

        # ClientApp clears _last_sse_event_id on HTTP 431 (and 400) so reconnect recovers.
        settings = ClientSettings.load(
            base_dir=tmp_path,
            server_url="https://coord.example.com",
            host_id="peer-sse",
        )
        coord = _StubCoordinator()
        coord.fail_stream_status = 431
        app = ClientApp(
            settings,
            coordinator=coord,
            ui=_make_ui(),
            sse_reconnect_base_delay=0.01,
            sse_reconnect_max_delay=0.02,
            cleanup_orphans_on_start=False,
        )
        await app.handle_sse_event(SseEvent(id="z" * 100, event="noop", data="{}"))
        assert app.last_sse_event_id is None
        await app.handle_sse_event(SseEvent(id="evt-9", event="noop", data="{}"))
        assert app.last_sse_event_id == "evt-9"

        # Let _run_sse_loop observe HTTP 431 once and retry with None.
        async def _stop_after_second() -> None:
            while len(coord.seen_last_event_ids) < 2:
                await asyncio.sleep(0.01)
            app._sse_stop_event.set()

        await asyncio.wait_for(
            asyncio.gather(app._run_sse_loop(), _stop_after_second()),
            timeout=3.0,
        )
        assert coord.seen_last_event_ids[0] == "evt-9"
        assert coord.seen_last_event_ids[1] is None
        assert app.last_sse_event_id is None


# ---------------------------------------------------------------------------
# 9. CR-C-06: SnapshotManager Quiesce Checks, Bounded Read, Conflict Backups
# ---------------------------------------------------------------------------


class TestCrC06SnapshotManagerHardening:
    @pytest.mark.asyncio
    async def test_stdin_quiesce_aborts_on_save_off_or_flush_false_and_calls_save_on(
        self, tmp_path: Path
    ) -> None:
        watch = tmp_path / "world"
        cache = tmp_path / "cache"
        watch.mkdir()
        cache.mkdir()
        (watch / "world").mkdir()
        (watch / "world" / "level.dat").write_bytes(b"data")

        # 1. save_off() returns False -> raises SnapshotError, still calls save_on().
        gs_off_fail = _FakeGameServer(running=True, save_off_ok=False, flush_ok=True)
        mgr1 = SnapshotManager(
            watch,
            cache,
            _StubCoordinator(),  # type: ignore[arg-type]
            game_server=gs_off_fail,  # type: ignore[arg-type]
        )
        with pytest.raises(SnapshotError, match="save-off"):
            await mgr1._stage_with_quiesce(expected_epoch=1, allow_mass_delete=False)
        assert gs_off_fail.save_off_calls == 1
        assert gs_off_fail.save_on_calls == 1

        # 2. flush_save_via_stdin() returns False -> raises SnapshotError, still calls save_on().
        gs_flush_fail = _FakeGameServer(running=True, save_off_ok=True, flush_ok=False)
        mgr2 = SnapshotManager(
            watch,
            cache,
            _StubCoordinator(),  # type: ignore[arg-type]
            game_server=gs_flush_fail,  # type: ignore[arg-type]
        )
        with pytest.raises(SnapshotError, match="save-all flush"):
            await mgr2._stage_with_quiesce(expected_epoch=1, allow_mass_delete=False)
        assert gs_flush_fail.flush_calls == 1
        assert gs_flush_fail.save_on_calls == 1

    def test_read_regular_nofollow_enforces_max_bytes_and_nonblocking_fifo(
        self, tmp_path: Path
    ) -> None:
        big = tmp_path / "huge.dat"
        big.write_bytes(b"B" * 4096)
        with pytest.raises(SnapshotError, match="exceeds snapshot file limit"):
            _read_regular_nofollow(big, max_bytes=1024)

        if os.name == "posix" and hasattr(os, "mkfifo"):
            fifo = tmp_path / "snap.fifo"
            os.mkfifo(fifo)
            with pytest.raises(OSError, match="non-regular"):
                _read_regular_nofollow(fifo, max_bytes=1024)

    def test_conflict_backups_rejects_symlink_and_prunes_oldest(self, tmp_path: Path) -> None:
        watch = tmp_path / "world"
        cache = tmp_path / "cache"
        watch.mkdir()
        cache.mkdir()

        mgr = SnapshotManager(
            watch,
            cache,
            _StubCoordinator(),  # type: ignore[arg-type]
            max_conflict_backups=3,
            max_conflict_backup_bytes=4096,
        )
        # Create 5 archived conflict backups sequentially; only newest <= 3 must survive.
        for i in range(5):
            stage = cache / f"stage_{i}"
            stage.mkdir(parents=True, exist_ok=True)
            (stage / f"file_{i}.dat").write_bytes(b"x" * 100)
            dest = mgr._archive_conflict_outbox_sync(stage, expected_epoch=i + 1)
            assert dest.is_dir()

        surviving = sorted(mgr._conflict_backups_dir.iterdir())
        assert len(surviving) <= 3

        # Symlinked conflict_backups dir rejected.
        outside = tmp_path / "outside_bak"
        outside.mkdir()
        for child in mgr._conflict_backups_dir.iterdir():
            for sub in child.iterdir():
                sub.unlink()
            child.rmdir()
        mgr._conflict_backups_dir.rmdir()
        mgr._conflict_backups_dir.symlink_to(outside)
        stage_bad = cache / "stage_bad"
        stage_bad.mkdir(parents=True, exist_ok=True)
        (stage_bad / "file.dat").write_bytes(b"abc")
        with pytest.raises(SnapshotError, match="symlink"):
            mgr._archive_conflict_outbox_sync(stage_bad, expected_epoch=99)


# ---------------------------------------------------------------------------
# 17. Round 2 Critic Regressions (BLOCKER-1..3, MAJOR-4..6, MINOR-7..9)
# ---------------------------------------------------------------------------


class TestRound2WindowsSetBlockingGate:
    """BLOCKER-1: Windows Python 3.12+ has os.set_blocking (pipes only) without O_NONBLOCK."""

    @pytest.mark.asyncio
    async def test_all_nine_fd_openers_skip_set_blocking_when_o_nonblock_absent(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        set_blocking_calls: list[tuple[int, bool]] = []

        def _win32_set_blocking(fd: int, blocking: bool) -> None:
            set_blocking_calls.append((fd, blocking))
            raise OSError(1, "WinError 1: Incorrect function")

        monkeypatch.delattr(os, "O_NONBLOCK", raising=False)
        monkeypatch.setattr(os, "set_blocking", _win32_set_blocking, raising=False)

        # 1. api_client._open_regular_file_nofollow
        f1 = tmp_path / "upload.dat"
        f1.write_bytes(b"upload-payload")
        handle, st = _open_regular_file_nofollow(f1)
        try:
            assert handle.read() == b"upload-payload"
            assert st.st_size == len(b"upload-payload")
        finally:
            handle.close()

        # 2. diagnostics._read_regular_file_tail_bytes
        assert _read_regular_file_tail_bytes(f1, max_bytes=64) == b"upload-payload"

        # 3. game_server.verify_server_jar_sha256
        jar = tmp_path / "server.jar"
        jar.write_bytes(b"fake-jar-bytes")
        verify_server_jar_sha256(
            tmp_path, "server.jar", hashlib.sha256(b"fake-jar-bytes").hexdigest()
        )

        # 4. game_server.parse_java_properties_file
        props_file = tmp_path / "server.properties"
        props_file.write_text("online-mode=true\nlevel-name=world\n", encoding="utf-8")
        assert parse_java_properties_file(props_file)["level-name"] == "world"

        # 5. snapshot._read_regular_nofollow
        snap_bytes, snap_st = _read_regular_nofollow(f1, max_bytes=64)
        assert snap_bytes == b"upload-payload"
        assert snap_st.st_size == len(b"upload-payload")

        # 6. sync._read_regular_bytes_nofollow
        read_bytes = _read_regular_bytes_nofollow(tmp_path, "upload.dat", max_bytes=64)
        assert read_bytes == b"upload-payload"

        # 7. sync._BoundedBlobStore.get (spilled blob)
        spill_parent = tmp_path / "spill"
        spill_parent.mkdir()
        blob_data = b"spilled-blob-body"
        blob_hash = blake3_bytes(blob_data)
        store = _BoundedBlobStore(
            max_ram_bytes=1,
            spill_parent=spill_parent,
            max_blob_bytes=1024,
        )
        try:
            store.put(blob_hash, blob_data)
            assert store.get(blob_hash) == blob_data
        finally:
            store.cleanup()

        # 8. sync.SyncEngine._load_optional_cache_blob
        cache_dir = tmp_path / "cache"
        bucket = cache_dir / "blobs" / blob_hash[:2]
        bucket.mkdir(parents=True)
        (bucket / blob_hash).write_bytes(blob_data)
        assert (
            SyncEngine._load_optional_cache_blob(cache_dir, blob_hash, max_bytes=1024)
            == blob_data
        )

        # 9. sync.SyncEngine.upload_file (_open_and_hash_single_fd)
        world_dir = tmp_path / "world"
        world_dir.mkdir()
        (world_dir / "level.dat").write_bytes(b"level-bytes")
        coord = _StubCoordinator()
        engine = SyncEngine(coord, world_dir)
        assert await engine.upload_file("level.dat", token="tok") is True
        assert coord.files["level.dat"] == b"level-bytes"

        assert set_blocking_calls == []


class TestRound2PromotionStateMachineOwnership:
    """BLOCKER-2: Live promoted host preservation, fast hosting_lost wakeup, and ack checks."""

    @pytest.mark.asyncio
    async def test_participant_and_discovery_preserve_promoted_host_on_stale_poll(self) -> None:
        for start_state in (ClientState.PARTICIPANT, ClientState.DISCOVERY):

            class _RacingPromotedCtx:
                host_id = "peer-target"
                participant_poll_interval = 0.01
                error_backoff_seconds = 0.01

                def __init__(self) -> None:
                    self.stop_requested = asyncio.Event()
                    self.hosting_lost = asyncio.Event()
                    self.is_handoff_promoted_active = False
                    self.is_hosting_started = False
                    self.sync_calls = 0
                    self.stop_calls: list[tuple[bool, bool]] = []

                async def initialize_environment(self) -> None:
                    return None

                async def check_session_status(self) -> SessionStatusResponse | None:
                    # Simulate _on_ws_promote() completing concurrently during status poll,
                    # while this older HTTP poll still reports the previous host as active.
                    self.is_handoff_promoted_active = True
                    self.is_hosting_started = True
                    return SessionStatusResponse(is_locked=True, host_id="old-host")

                async def sync_world(self) -> SyncReport:
                    self.sync_calls += 1
                    return SyncReport(success=True)

                async def claim_host_session(self) -> bool:
                    return True

                async def start_hosting_services(
                    self, known_server_hashes: Mapping[str, str] | None = None
                ) -> bool:
                    del known_server_hashes
                    self.is_hosting_started = True
                    return True

                async def stop_hosting_services(
                    self,
                    *,
                    shutdown_access: bool = False,
                    offline_mode: bool = False,
                    skip_session_release: bool = False,
                ) -> None:
                    del shutdown_access
                    self.stop_calls.append((offline_mode, skip_session_release))
                    self.is_hosting_started = False
                    self.is_handoff_promoted_active = False

                async def ensure_participant_tunnel(self) -> None:
                    return None

                def is_host_tunnel_running(self) -> bool:
                    return True

                def is_game_server_running(self) -> bool:
                    return True

                async def restart_game_server(self) -> bool:
                    return True

                def is_heartbeat_running(self) -> bool:
                    return True

                def consume_hosting_lost_reason(self) -> tuple[str | None, bool, bool]:
                    self.hosting_lost.clear()
                    return (None, False, False)

            ctx = _RacingPromotedCtx()
            sm = StateMachine(ctx)
            sm.current_state = start_state

            # Stale poll returns PARTICIPANT while promoted host is already live:
            # MUST redirect to PRE_HOST_SYNC without tearing down hosting services!
            next_state = await sm.step()
            assert next_state == ClientState.PRE_HOST_SYNC
            assert ctx.is_hosting_started is True
            assert ctx.stop_calls == []

            # Next step in PRE_HOST_SYNC skips redundant sync_world and advances to CLAIM_HOST.
            sync_before = ctx.sync_calls
            assert await sm.step() == ClientState.CLAIM_HOST
            assert ctx.sync_calls == sync_before

    @pytest.mark.asyncio
    async def test_participant_tears_down_immediately_on_hosting_lost_wakeup(
        self, tmp_path: Path
    ) -> None:
        # Part 1: ClientApp._signal_hosting_lost triggers high-priority "hosting_lost" wakeup
        # that preempts even an existing "promote" wakeup without waiting.
        settings = ClientSettings.load(
            base_dir=tmp_path,
            server_url="https://coord.example.com",
            host_id="peer-wake",
        )
        app = ClientApp(settings, coordinator=_StubCoordinator(), ui=_make_ui())
        app.trigger_wakeup("promote")
        app._signal_hosting_lost(
            "handoff_abort",
            offline_mode=True,
            skip_session_release=True,
        )
        t0 = time.monotonic()
        reason = await app.wait_for_wakeup(timeout=30.0)
        assert reason == "hosting_lost"
        assert (time.monotonic() - t0) < 1.0

        # Part 2: StateMachine in PARTICIPANT wakes immediately when hosting_lost fires and
        # tears down hosting services without sleeping participant_poll_interval (30s).
        class _WakeupCtx:
            host_id = "peer-target"
            participant_poll_interval = 30.0
            error_backoff_seconds = 0.01

            def __init__(self) -> None:
                self.stop_requested = asyncio.Event()
                self.hosting_lost = asyncio.Event()
                self.is_handoff_promoted_active = False
                self.is_hosting_started = False
                self._wake = asyncio.Event()
                self._wake_reason: str | None = None
                self.stop_calls: list[tuple[bool, bool]] = []

            async def initialize_environment(self) -> None:
                return None

            async def check_session_status(self) -> SessionStatusResponse | None:
                return SessionStatusResponse(is_locked=True, host_id="other")

            async def sync_world(self) -> SyncReport:
                return SyncReport(success=True)

            async def wait_for_wakeup(self, timeout: float) -> str | None:
                try:
                    await asyncio.wait_for(self._wake.wait(), timeout=timeout)
                except TimeoutError:
                    return None
                self._wake.clear()
                return self._wake_reason

            async def claim_host_session(self) -> bool:
                return True

            async def start_hosting_services(
                self, known_server_hashes: Mapping[str, str] | None = None
            ) -> bool:
                del known_server_hashes
                return True

            async def stop_hosting_services(
                self,
                *,
                shutdown_access: bool = False,
                offline_mode: bool = False,
                skip_session_release: bool = False,
            ) -> None:
                del shutdown_access
                self.stop_calls.append((offline_mode, skip_session_release))
                self.is_hosting_started = False

            async def ensure_participant_tunnel(self) -> None:
                return None

            def is_host_tunnel_running(self) -> bool:
                return True

            def is_game_server_running(self) -> bool:
                return True

            async def restart_game_server(self) -> bool:
                return True

            def is_heartbeat_running(self) -> bool:
                return True

            def consume_hosting_lost_reason(self) -> tuple[str | None, bool, bool]:
                self.hosting_lost.clear()
                return ("handoff_abort", True, True)

        wctx = _WakeupCtx()
        sm = StateMachine(wctx)
        sm.current_state = ClientState.PARTICIPANT

        async def _fire_lost() -> None:
            await asyncio.sleep(0.02)
            wctx.is_hosting_started = True
            wctx.hosting_lost.set()
            wctx._wake_reason = "hosting_lost"
            wctx._wake.set()

        t_start = time.monotonic()
        trigger_task = asyncio.create_task(_fire_lost())
        try:
            next_state = await sm.step()
        finally:
            await trigger_task

        assert (time.monotonic() - t_start) < 2.0
        assert next_state == ClientState.PARTICIPANT
        assert wctx.is_hosting_started is False
        assert wctx.stop_calls == [(True, True)]

    @pytest.mark.asyncio
    async def test_on_ws_promote_tears_down_when_ack_fails_or_hosting_lost_fires(
        self, tmp_path: Path
    ) -> None:
        # Case A: ws.send_handoff_ack(..., ok=True) returns False -> MUST tear down and release!
        base_a = tmp_path / "a"
        base_a.mkdir()
        settings_a = ClientSettings.load(
            base_dir=base_a,
            server_url="https://coord.example.com",
            host_id="peer-a",
        )
        coord_a = _StubCoordinator()
        app_a = ClientApp(settings_a, coordinator=coord_a, ui=_make_ui())

        acks_a: list[tuple[str, bool, str | None]] = []

        class _FailingAckWs:
            is_connected = False

            def update_state(self, **kwargs: Any) -> None:
                del kwargs

            async def send_handoff_ack(
                self,
                phase: str,
                *,
                ok: bool,
                rev: int | None = None,
                error: str | None = None,
            ) -> bool:
                del rev
                acks_a.append((phase, ok, error))
                return not ok  # fail ok=True enqueue, accept ok=False

        app_a._ws_client = _FailingAckWs()  # type: ignore[assignment]

        async def _fake_sync() -> SyncReport:
            return SyncReport(success=True)

        async def _fake_start(known_server_hashes: Any = None) -> bool:
            del known_server_hashes
            app_a._hosting_started = True
            return True

        stop_calls_a: list[tuple[bool, bool]] = []

        async def _fake_stop(
            *,
            shutdown_access: bool = False,
            offline_mode: bool = False,
            skip_session_release: bool = False,
        ) -> None:
            del shutdown_access
            stop_calls_a.append((offline_mode, skip_session_release))
            app_a._hosting_started = False
            app_a._handoff_promoted_active = False
            app_a._active_token = None

        app_a.sync_world = _fake_sync  # type: ignore[method-assign]
        app_a.start_hosting_services = _fake_start  # type: ignore[method-assign]
        app_a.stop_hosting_services = _fake_stop  # type: ignore[method-assign]

        await app_a._on_ws_promote({"reason": "handoff", "phase": "PROMOTING"})
        assert stop_calls_a == [(False, False)]
        assert app_a.is_hosting_started is False
        assert app_a.is_handoff_promoted_active is False
        assert any(phase == "PROMOTING" and ok is False for phase, ok, _ in acks_a)

        # Case B: _hosting_lost fires during start_hosting_services -> MUST abort before ok=True!
        base_b = tmp_path / "b"
        base_b.mkdir()
        settings_b = ClientSettings.load(
            base_dir=base_b,
            server_url="https://coord.example.com",
            host_id="peer-b",
        )
        coord_b = _StubCoordinator()
        app_b = ClientApp(settings_b, coordinator=coord_b, ui=_make_ui())
        acks_b: list[tuple[str, bool, str | None]] = []

        class _RecordingWs:
            is_connected = False

            def update_state(self, **kwargs: Any) -> None:
                del kwargs

            async def send_handoff_ack(
                self,
                phase: str,
                *,
                ok: bool,
                rev: int | None = None,
                error: str | None = None,
            ) -> bool:
                del rev
                acks_b.append((phase, ok, error))
                return True

        app_b._ws_client = _RecordingWs()  # type: ignore[assignment]

        async def _fake_start_with_loss(known_server_hashes: Any = None) -> bool:
            del known_server_hashes
            app_b._hosting_started = True
            app_b._signal_hosting_lost(
                "handoff_abort",
                offline_mode=True,
                skip_session_release=True,
            )
            return True

        stop_calls_b: list[tuple[bool, bool]] = []

        async def _fake_stop_b(
            *,
            shutdown_access: bool = False,
            offline_mode: bool = False,
            skip_session_release: bool = False,
        ) -> None:
            del shutdown_access
            stop_calls_b.append((offline_mode, skip_session_release))
            app_b._hosting_started = False
            app_b._handoff_promoted_active = False
            app_b._active_token = None

        app_b.sync_world = _fake_sync  # type: ignore[method-assign]
        app_b.start_hosting_services = _fake_start_with_loss  # type: ignore[method-assign]
        app_b.stop_hosting_services = _fake_stop_b  # type: ignore[method-assign]

        await app_b._on_ws_promote({"reason": "handoff", "phase": "PROMOTING"})
        assert stop_calls_b == [(True, True)]
        assert app_b.is_hosting_started is False
        assert app_b.is_handoff_promoted_active is False
        assert all(ok is False for _, ok, _ in acks_b)
        assert len(acks_b) == 1


class TestRound2SymlinkOsAliases:
    """MAJOR-4: Canonical OS root aliases (macOS /var -> /private/var) vs user symlinks."""

    def test_config_and_diagnostics_allow_os_alias_but_reject_user_symlinks(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        real_var = tmp_path / "private_var"
        real_var.mkdir()
        var_alias = tmp_path / "var_alias"
        var_alias.symlink_to(real_var)

        monkeypatch.setattr(
            config_mod,
            "_canonical_os_symlink_prefixes",
            lambda: frozenset({var_alias}),
        )
        monkeypatch.setattr(
            diag_mod,
            "_canonical_os_symlink_prefixes",
            lambda: frozenset({var_alias}),
        )

        # 1. Valid config under OS alias prefix (both relative and absolute paths).
        app_base = var_alias / "peerhost_app"
        app_base.mkdir()
        ext_logs = var_alias / "ext_logs"
        ext_cache = var_alias / "ext_cache"
        cfg = ClientSettings(
            server_url="https://coord.example.com",
            base_dir=app_base,
            watch_dir=Path("world"),
            log_dir=ext_logs,
            cache_dir=ext_cache,
        )
        assert cfg.log_dir == ext_logs.resolve()
        assert cfg.cache_dir == ext_cache.resolve()

        # 2. Valid config when base_dir itself is a user symlink and log_dir is under raw_base.
        real_base = tmp_path / "real_base"
        real_base.mkdir()
        sym_base = tmp_path / "sym_base"
        sym_base.symlink_to(real_base)
        cfg_rebased = ClientSettings(
            server_url="https://coord.example.com",
            base_dir=sym_base,
            watch_dir=Path("world"),
            log_dir=sym_base / "logs",
            cache_dir=sym_base / "cache",
        )
        assert cfg_rebased.log_dir == (real_base / "logs").resolve()

        # 3. Lexical '..' through a symlink inside raw_base MUST STILL be rejected.
        outside = tmp_path / "outside"
        outside.mkdir()
        (real_base / "evil_link").symlink_to(outside)
        with pytest.raises(ValueError, match="symlink"):
            ClientSettings(
                server_url="https://coord.example.com",
                base_dir=sym_base,
                watch_dir=Path("world"),
                log_dir=sym_base / "evil_link" / ".." / "logs",
                cache_dir=Path("cache"),
            )

        # 4. User symlink below OS alias MUST STILL be rejected.
        user_link = real_var / "user_link"
        user_link.symlink_to(outside)
        with pytest.raises(ValueError, match="symlink"):
            ClientSettings(
                server_url="https://coord.example.com",
                base_dir=app_base,
                watch_dir=Path("world"),
                log_dir=var_alias / "user_link" / "logs",
                cache_dir=Path("cache"),
            )

        # 5. OS alias itself as leaf MUST STILL be rejected.
        with pytest.raises(ValueError, match="symlink"):
            ClientSettings(
                server_url="https://coord.example.com",
                base_dir=real_base,
                watch_dir=Path("world"),
                log_dir=var_alias,
                cache_dir=Path("cache"),
            )

        # 6. Diagnostics _reject_symlinks_in_path allows OS alias prefix & relative cwd paths,
        #    while rejecting user symlinks and leaf symlinks.
        ok_bundle = _reject_symlinks_in_path(var_alias / "peerhost_app" / "diag.zip")
        assert ok_bundle == Path(os.path.abspath(var_alias / "peerhost_app" / "diag.zip"))

        monkeypatch.chdir(sym_base)
        rel_bundle = _reject_symlinks_in_path(Path("nested/diag.zip"))
        assert rel_bundle == (real_base / "nested" / "diag.zip").resolve()

        with pytest.raises(OSError, match="symlink"):
            _reject_symlinks_in_path(var_alias / "user_link" / "diag.zip")
        with pytest.raises(OSError, match="symlink"):
            _reject_symlinks_in_path(var_alias)


class _ExplicitChunksStream(httpx.AsyncByteStream):
    """Yield caller-provided raw byte chunks verbatim (for boundary/1-byte tests)."""

    def __init__(self, chunks: list[bytes]) -> None:
        self._chunks = chunks

    async def __aiter__(self) -> AsyncIterator[bytes]:
        for chunk in self._chunks:
            yield chunk


class TestRound2MultiMemberGzipAndDeflateProbe:
    """MAJOR-5: Multi-member RFC 1952 gzip & 1-byte split raw deflate probing."""

    @pytest.mark.asyncio
    async def test_multimember_gzip_and_one_byte_chunked_raw_deflate(self) -> None:
        m1 = gzip.compress(b"hello ")
        m2 = gzip.compress(b"peerhost!")
        combined = m1 + m2

        # 1. Single-chunk multi-member gzip
        async def _single_chunk(_req: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                headers={"Content-Encoding": "gzip"},
                stream=_ExplicitChunksStream([combined]),
            )

        async with HttpxCoordinatorAdapter(
            "https://coord.example.com",
            transport=httpx.MockTransport(_single_chunk),
        ) as adapter1:
            out1 = io.BytesIO()
            written1 = await adapter1.download_world_file("a.txt", out1, max_bytes=1024)
            assert written1 == len(b"hello peerhost!")
            assert out1.getvalue() == b"hello peerhost!"

        # 2. Split right at member boundary
        async def _split_chunks(_req: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                headers={"Content-Encoding": "gzip"},
                stream=_ExplicitChunksStream([m1, m2[:4], m2[4:]]),
            )

        async with HttpxCoordinatorAdapter(
            "https://coord.example.com",
            transport=httpx.MockTransport(_split_chunks),
        ) as adapter2:
            out2 = io.BytesIO()
            written2 = await adapter2.download_world_file("b.txt", out2, max_bytes=1024)
            assert written2 == len(b"hello peerhost!")
            assert out2.getvalue() == b"hello peerhost!"

        # 3. Exceeding 64 gzip members MUST fail with IntegrityError
        too_many = b"".join(gzip.compress(b"x") for _ in range(65))

        async def _too_many_members(_req: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                headers={"Content-Encoding": "gzip"},
                stream=_ExplicitChunksStream([too_many]),
            )

        async with HttpxCoordinatorAdapter(
            "https://coord.example.com",
            transport=httpx.MockTransport(_too_many_members),
        ) as adapter3:
            with pytest.raises(IntegrityError, match="gzip member count"):
                await adapter3.download_world_file("c.txt", io.BytesIO(), max_bytes=1024)

        # 4. Multi-member gzip bomb (cumulative ratio / max_bytes enforced across members)
        bomb_member = gzip.compress(b"\x00" * (2 * 1024 * 1024))

        async def _bomb_second_member(_req: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                headers={"Content-Encoding": "gzip"},
                stream=_ExplicitChunksStream([m1, bomb_member]),
            )

        async with HttpxCoordinatorAdapter(
            "https://coord.example.com",
            transport=httpx.MockTransport(_bomb_second_member),
        ) as adapter4:
            with pytest.raises(PayloadTooLargeError):
                await adapter4.download_world_file(
                    "d.txt", io.BytesIO(), max_bytes=10 * 1024 * 1024
                )

        # 5. Raw RFC 1951 deflate split across 1-byte chunks decodes cleanly
        raw_comp = zlib.compressobj(wbits=-zlib.MAX_WBITS)
        raw_deflate_payload = raw_comp.compress(b"split-raw-deflate-ok") + raw_comp.flush()
        one_byte_chunks = [bytes([b]) for b in raw_deflate_payload]

        async def _raw_deflate_1byte(_req: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                headers={"Content-Encoding": "deflate"},
                stream=_ExplicitChunksStream(one_byte_chunks),
            )

        async with HttpxCoordinatorAdapter(
            "https://coord.example.com",
            transport=httpx.MockTransport(_raw_deflate_1byte),
        ) as adapter5:
            out5 = io.BytesIO()
            written5 = await adapter5.download_world_file("e.txt", out5, max_bytes=1024)
            assert written5 == len(b"split-raw-deflate-ok")
            assert out5.getvalue() == b"split-raw-deflate-ok"

        # 6. Trailing data after deflate EOF MUST STILL be rejected with IntegrityError
        zlib_payload = zlib.compress(b"clean-deflate") + b"TRAILING"

        async def _deflate_trailing(_req: httpx.Request) -> httpx.Response:
            return httpx.Response(
                200,
                headers={"Content-Encoding": "deflate"},
                stream=_ExplicitChunksStream([zlib_payload]),
            )

        async with HttpxCoordinatorAdapter(
            "https://coord.example.com",
            transport=httpx.MockTransport(_deflate_trailing),
        ) as adapter6:
            with pytest.raises(IntegrityError, match="trailing data"):
                await adapter6.download_world_file("f.txt", io.BytesIO(), max_bytes=1024)


class TestRound2UploadHandleClosedBeforeRevertAndRetry:
    """MAJOR-6: upload_handle must be closed before revert_file() and retry sleeps."""

    @pytest.mark.asyncio
    async def test_upload_handle_closed_before_revert_and_retry_sleep(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        world = tmp_path / "world"
        world.mkdir()
        target = world / "level.dat"
        target.write_bytes(b"payload-data")

        # Subcase 1: ForbiddenError triggers revert_file() — handle MUST already be closed.
        seen_handles_forbid: list[Any] = []
        closed_at_revert: list[bool] = []

        class _ForbidCoord(_StubCoordinator):
            async def upload_world_file(
                self,
                relative_path: str,
                file_path: Path,
                file_hash: str,
                token: str,
                *,
                expected_epoch: int | None = None,
                file_obj: Any = None,
                content_length: int | None = None,
            ) -> FileUploadResponse:
                del relative_path, file_path, file_hash, token, expected_epoch, content_length
                seen_handles_forbid.append(file_obj)
                raise ForbiddenError("protected")

        engine1 = SyncEngine(_ForbidCoord(), world, upload_max_retries=1)

        async def _check_revert(
            relative_path: str, *, expected_hash: str | None = None
        ) -> bool:
            del relative_path, expected_hash
            assert seen_handles_forbid and seen_handles_forbid[-1] is not None
            closed_at_revert.append(bool(seen_handles_forbid[-1].closed))
            return True

        engine1.revert_file = _check_revert  # type: ignore[method-assign]
        await engine1.upload_file("level.dat", token="tok", revert_on_policy_violation=True)
        assert closed_at_revert == [True]

        # Subcase 2: ServerError triggers retry sleep — handle MUST already be closed during sleep.
        seen_handles_retry: list[Any] = []
        closed_during_sleep: list[bool] = []

        class _TransientCoord(_StubCoordinator):
            async def upload_world_file(
                self,
                relative_path: str,
                file_path: Path,
                file_hash: str,
                token: str,
                *,
                expected_epoch: int | None = None,
                file_obj: Any = None,
                content_length: int | None = None,
            ) -> FileUploadResponse:
                seen_handles_retry.append(file_obj)
                if len(seen_handles_retry) == 1:
                    raise ServerError("temporary 503", status_code=503)
                return await super().upload_world_file(
                    relative_path,
                    file_path,
                    file_hash,
                    token,
                    expected_epoch=expected_epoch,
                    file_obj=file_obj,
                    content_length=content_length,
                )

        real_sleep = asyncio.sleep

        async def _spy_sleep(delay: float) -> None:
            del delay
            if seen_handles_retry and seen_handles_retry[-1] is not None:
                closed_during_sleep.append(bool(seen_handles_retry[-1].closed))
            await real_sleep(0)

        monkeypatch.setattr(sync_mod.asyncio, "sleep", _spy_sleep)
        engine2 = SyncEngine(
            _TransientCoord(),
            world,
            upload_max_retries=2,
            retry_base_delay_seconds=0.05,
        )
        assert await engine2.upload_file("level.dat", token="tok") is True
        assert closed_during_sleep == [True]


class TestRound2DiagnosticsSecretScrubAndFlushAll:
    """MINOR-7 & MINOR-9: Backslash/URL secret scrubbing and flush_all recovery continuation."""

    def test_minor7_backslash_and_url_encoded_secrets_preserve_valid_json(
        self, tmp_path: Path
    ) -> None:
        bs_secret = "BackslashPass99\\"
        url_secret = "secret/key=with&chars"
        settings = ClientSettings.load(
            base_dir=tmp_path,
            server_url="https://coord.example.com",
            host_id="peer-minor7",
            rcon_password=bs_secret,
            tunnel_auth_token=url_secret,
            log_file_enabled=True,
        )
        diag = ClientDiagnostics(settings, auto_open=True)
        try:
            logger = logging.getLogger("peerhost.test.minor7")
            logger.addHandler(diag.handler)
            logger.setLevel(logging.DEBUG)
            try:
                logger.error(
                    "Auth failed pass=%s encoded=https://h/?k=secret%%2Fkey%%3Dwith%%26chars",
                    bs_secret,
                )
            finally:
                logger.removeHandler(diag.handler)

            diag.close()
            jsonl_text = settings.log_file.read_text(encoding="utf-8")
            assert jsonl_text.strip()
            for line in jsonl_text.splitlines():
                parsed = json.loads(line)
                assert bs_secret not in parsed["message"]
                assert "secret%2Fkey" not in parsed["message"]
                assert "[REDACTED]" in parsed["message"]

            bundle = diag.export_diagnostic_bundle(tmp_path / "diag_minor7.zip")
            with zipfile.ZipFile(bundle, "r") as zf:
                summary_text = zf.read("summary.json").decode("utf-8")
                summary_parsed = json.loads(summary_text)
                assert summary_parsed["host_id"] == settings.host_id
                assert bs_secret not in summary_text
                assert "secret%2Fkey" not in summary_text
        finally:
            diag.close()

    @pytest.mark.asyncio
    async def test_minor9_flush_all_continues_after_413_split_and_422_drop(
        self, tmp_path: Path
    ) -> None:
        # Case 1: 413 splits a 4-entry batch into two 2-entry batches; flush_all drains all 4.
        base1 = tmp_path / "f1"
        base1.mkdir()
        settings1 = ClientSettings.load(
            base_dir=base1,
            server_url="https://coord.example.com",
            host_id="peer-f1",
            remote_log_enabled=True,
            remote_log_batch_size=10,
        )
        shipped_sizes: list[int] = []

        async def _ship_split(
            batch: ClientLogBatchRequest, token: str | None
        ) -> ClientLogBatchResponse:
            del token
            shipped_sizes.append(len(batch.entries))
            if len(batch.entries) > 2:
                raise PayloadTooLargeError("too big", status_code=413)
            return ClientLogBatchResponse(accepted=len(batch.entries), dropped=0)

        diag1 = ClientDiagnostics(
            settings1,
            ship_fn=_ship_split,
            get_token=lambda: "tok",
            auto_open=False,
        )
        logger1 = logging.getLogger("peerhost.test.minor9.split")
        logger1.addHandler(diag1.handler)
        logger1.setLevel(logging.INFO)
        try:
            for i in range(4):
                logger1.error("entry-%d", i)
        finally:
            logger1.removeHandler(diag1.handler)

        sent1 = await diag1.flush_all(max_batches=5, force=True)
        assert sent1 == 4
        assert diag1.pending_remote_count == 0
        assert shipped_sizes == [4, 2, 2]

        # Case 2: 422 drops poison batch 1; flush_all continues and flushes batch 2.
        base2 = tmp_path / "f2"
        base2.mkdir()
        settings2 = ClientSettings.load(
            base_dir=base2,
            server_url="https://coord.example.com",
            host_id="peer-f2",
            remote_log_enabled=True,
            remote_log_batch_size=2,
        )
        calls = 0

        async def _ship_drop_then_ok(
            batch: ClientLogBatchRequest, token: str | None
        ) -> ClientLogBatchResponse:
            nonlocal calls
            del token
            calls += 1
            if calls == 1:
                raise CoordinatorError("unprocessable", status_code=422)
            return ClientLogBatchResponse(accepted=len(batch.entries), dropped=0)

        diag2 = ClientDiagnostics(
            settings2,
            ship_fn=_ship_drop_then_ok,
            get_token=lambda: "tok",
            auto_open=False,
        )
        logger2 = logging.getLogger("peerhost.test.minor9.drop")
        logger2.addHandler(diag2.handler)
        logger2.setLevel(logging.INFO)
        try:
            for i in range(4):
                logger2.error("entry-%d", i)
        finally:
            logger2.removeHandler(diag2.handler)

        sent2 = await diag2.flush_all(max_batches=5, force=True)
        assert sent2 == 2
        assert diag2.pending_remote_count == 0
        assert diag2.dropped_remote_count == 2


class TestRound2PrewarmTaskCancelledOnStartHosting:
    """MINOR-8: start_hosting_services cancels & awaits any in-flight _prewarm_task."""

    @pytest.mark.asyncio
    async def test_in_flight_prewarm_task_cancelled_before_game_server_start(
        self, tmp_path: Path
    ) -> None:
        settings = ClientSettings.load(
            base_dir=tmp_path,
            server_url="https://coord.example.com",
            host_id="peer-prewarm-cancel",
            standby_mode="off",
        )
        coord = _StubCoordinator()
        app = ClientApp(settings, coordinator=coord, ui=_make_ui())
        app._active_token = "tok-host"

        events: list[str] = []
        prewarm_started = asyncio.Event()

        async def _slow_prewarm() -> bool:
            prewarm_started.set()
            try:
                await asyncio.sleep(60.0)
                return True
            except asyncio.CancelledError:
                events.append("prewarm_cancelled")
                raise

        app._prewarm_task = asyncio.create_task(_slow_prewarm())
        await prewarm_started.wait()

        class _StubGameServer:
            is_running = False

            async def start(self, config: Any) -> None:
                del config
                events.append("game_server_start")
                self.is_running = True

            async def stop(self) -> None:
                self.is_running = False

        app._game_server = _StubGameServer()  # type: ignore[assignment]
        app._tunnel_manager = _FakeTunnel()  # type: ignore[assignment]

        async def _fake_scan_and_upload(*args: Any, **kwargs: Any) -> SyncReport:
            del args, kwargs
            return SyncReport(success=True)

        async def _fake_watch(*args: Any, **kwargs: Any) -> None:
            del args, kwargs
            if app._watch_stop_event is not None:
                await app._watch_stop_event.wait()

        app._sync_engine.scan_and_upload = _fake_scan_and_upload  # type: ignore[method-assign]
        app._sync_engine.watch_and_sync = _fake_watch  # type: ignore[method-assign]

        try:
            started = await app.start_hosting_services()
            assert started is True
            assert app._prewarm_task is None
            assert events == ["prewarm_cancelled", "game_server_start"]
        finally:
            await app._stop_watch_task()

