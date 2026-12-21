"""Unit tests for Wave 3B server failover components.

Covers:
- :mod:`peerhost.server.auth`: optional monotonic ``epoch`` JWT claims & validation.
- :mod:`peerhost.server.session_store`: T2 ``host_epoch`` persistence across release/expiry,
  legacy file upgrade, :class:`EpochStaleError`, atomic ``force_release_and_bump_epoch()``,
  single-decode ``verified`` pass-through, and chmod-once lockfile.
- :mod:`peerhost.server.election`: deterministic scoring, tie-breaking, anti-spoofing,
  ``NaN``/``Inf``/negative/bool rejection, eligibility filtering, and reconnect-safe cooldowns.
- :mod:`peerhost.server.proxy`: ``ProxyPort`` protocol conformance, ``SlotAllocator``
  epoch-wrap collision protection, and ``GateConnectRpcAdapter`` (all 5 ConnectRPC calls,
  SSRF rejection, redirect rejection, 1 MiB response cap, reason sanitization).
- :mod:`peerhost.server.ws_hub`: pre-accept ``Origin`` & query-secret rejection, auth timeout,
  anti-eviction DoS ``4009``, inbound 30 msg/s rate limit, slow-consumer queue disconnect,
  server-measured RTT (anti-spoof), suspect/dead failover + debounce, ``/handoff`` FSM
  happy path & abort calling ``force_release_and_bump_epoch()``, and admin-only console relay.
"""

from __future__ import annotations

import asyncio
import json
import math
import os
import stat
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal
from unittest.mock import patch

import httpx
import jwt
import pytest
from fastapi import FastAPI, WebSocket, WebSocketDisconnect
from fastapi.testclient import TestClient
from pydantic import ValidationError

from peerhost.server.auth import (
    TokenClaims,
    TokenService,
    TokenValidationError,
    VerifiedToken,
)
from peerhost.server.election import (
    StandbyElection,
    compute_stability,
    score_candidate,
)
from peerhost.server.proxy import (
    GateConnectRpcAdapter,
    NullProxyAdapter,
    ProxyError,
    ProxyPlayer,
    ProxyPort,
    ProxyUnavailableError,
    SlotAllocator,
    SlotExhaustedError,
    format_slot_name,
)
from peerhost.server.session_store import (
    EpochStaleError,
    SessionConflictError,
    SessionStore,
    SessionUnauthorizedError,
)
from peerhost.server.ws_hub import (
    WS_CLOSE_AUTH_FAILED,
    WS_CLOSE_DUPLICATE_HOST,
    WS_CLOSE_MESSAGE_TOO_BIG,
    WS_CLOSE_POLICY,
    WS_CLOSE_RATE_LIMITED,
    WS_CLOSE_REPLACED,
    WS_CLOSE_SLOW_CONSUMER,
    ConsoleNoActiveHostError,
    ConsoleRelayError,
    ConsoleTimeoutError,
    HandoffConflictError,
    HandoffInProgressError,
    HandoffUnauthorizedError,
    WsHub,
)
from peerhost.shared.protocol import PeerMetricsReport

_TEST_SECRET = "super-secret-jwt-key-for-peerhost-unit-tests-1234567890"
_TEST_API_KEY = "peerhost-api-key-unit-test-secret-0987654321"


# ---------------------------------------------------------------------------
# Test doubles for WsHub
# ---------------------------------------------------------------------------


class RecordingEventBus:
    """In-memory implementation of the pinned ``EventBus.publish`` signature."""

    def __init__(self) -> None:
        self.events: list[dict[str, Any]] = []
        self._seq = 0

    def publish(
        self,
        event: str,
        data: Mapping[str, Any],
        *,
        channel: Literal["world", "admin"] = "world",
        priority_peer_id: str | None = None,
    ) -> int:
        self._seq += 1
        self.events.append(
            {
                "id": self._seq,
                "event": event,
                "data": dict(data),
                "channel": channel,
                "priority_peer_id": priority_peer_id,
            }
        )
        return self._seq

    def by_event(self, event_name: str) -> list[dict[str, Any]]:
        return [item for item in self.events if item["event"] == event_name]


class RecordingProxy:
    """Minimal in-memory ``ProxyPort`` capturing calls for deterministic failover tests."""

    def __init__(self, *, players: list[ProxyPlayer] | None = None) -> None:
        self.calls: list[tuple[str, tuple[Any, ...]]] = []
        self.servers: dict[str, str] = {}
        self.players: list[ProxyPlayer] = list(players or [])
        self.fail_move_to: str | None = None

    async def register_server(self, name: str, address: str) -> None:
        self.calls.append(("register_server", (name, address)))
        if name in self.servers:
            raise ProxyUnavailableError(
                "Gate API RegisterServer failed: HTTP 409 - already_exists - "
                f'server "{name}" already exists'
            )
        self.servers[name] = address

    async def unregister_server(self, name: str) -> None:
        self.calls.append(("unregister_server", (name,)))
        self.servers.pop(name, None)

    async def connect_player(self, player_id: str, server_name: str) -> None:
        self.calls.append(("connect_player", (player_id, server_name)))
        self.players = [
            ProxyPlayer(p.id, p.username, server_name, p.ping_ms) if p.id == player_id else p
            for p in self.players
        ]

    async def disconnect_player(self, player_id: str, reason: str = "") -> None:
        self.calls.append(("disconnect_player", (player_id, reason)))
        self.players = [p for p in self.players if p.id != player_id]

    async def move_all_to_server(self, server_name: str) -> int:
        self.calls.append(("move_all_to_server", (server_name,)))
        if self.fail_move_to == server_name:
            raise ProxyUnavailableError(f"Simulated transfer failure to {server_name}")
        moved = sum(1 for p in self.players if p.server != server_name)
        self.players = [ProxyPlayer(p.id, p.username, server_name, p.ping_ms) for p in self.players]
        return moved

    async def list_players(self) -> list[ProxyPlayer]:
        self.calls.append(("list_players", ()))
        return list(self.players)

    async def status(self) -> Any:
        from peerhost.server.proxy import ProxyStatus

        return ProxyStatus(
            enabled=True,
            healthy=True,
            backend_count=len(self.servers),
            player_count=len(self.players),
            active_slot=next(iter(self.servers), None),
            limbo_server="limbo",
        )

    async def close(self) -> None:
        self.calls.append(("close", ()))


class _FakeClientAddr:
    def __init__(self, host: str = "127.0.0.1", port: int = 54321) -> None:
        self.host = host
        self.port = port


class FakeWebSocket:
    """Async in-memory WebSocket double exposing accept/close/sent/inbound queues."""

    def __init__(
        self,
        *,
        headers: dict[str, str] | None = None,
        query_params: dict[str, str] | None = None,
        client_host: str = "127.0.0.1",
        block_send: asyncio.Event | None = None,
        denial_extension: bool = False,
    ) -> None:
        self.headers: dict[str, str] = {k.lower(): v for k, v in (headers or {}).items()}
        self.query_params: dict[str, str] = dict(query_params or {})
        self.client = _FakeClientAddr(client_host)
        self.scope: dict[str, Any] = (
            {"extensions": {"websocket.http.response": {}}} if denial_extension else {}
        )
        self.accepted = False
        self.closed = False
        self.close_code: int | None = None
        self.close_reason: str | None = None
        self.denial_status_code: int | None = None
        self.inbound: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
        self.sent: asyncio.Queue[dict[str, Any]] = asyncio.Queue()
        self.sent_history: list[dict[str, Any]] = []
        self._block_send = block_send

    async def accept(self) -> None:
        self.accepted = True

    async def send_denial_response(self, response: Any) -> None:
        self.denial_status_code = response.status_code
        self.closed = True

    async def close(self, code: int = 1000, reason: str | None = None) -> None:
        if not self.closed:
            self.closed = True
            self.close_code = code
            self.close_reason = reason
            await self.inbound.put({"type": "websocket.disconnect", "code": code})

    async def receive(self) -> dict[str, Any]:
        return await self.inbound.get()

    async def send_text(self, data: str) -> None:
        if self._block_send is not None:
            await self._block_send.wait()
        decoded = json.loads(data)
        self.sent_history.append(decoded)
        await self.sent.put(decoded)

    def push_json(self, payload: dict[str, Any]) -> None:
        self.inbound.put_nowait({"type": "websocket.receive", "text": json.dumps(payload)})

    def push_text(self, raw: str) -> None:
        self.inbound.put_nowait({"type": "websocket.receive", "text": raw})

    def push_disconnect(self, code: int = 1000) -> None:
        self.inbound.put_nowait({"type": "websocket.disconnect", "code": code})

    async def next_sent(self, *, timeout: float = 2.0) -> dict[str, Any]:
        return await asyncio.wait_for(self.sent.get(), timeout=timeout)

    async def wait_sent_type(self, frame_type: str, *, timeout: float = 2.0) -> dict[str, Any]:
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout
        while True:
            remaining = deadline - loop.time()
            if remaining <= 0:
                raise TimeoutError(
                    f"Did not receive frame type {frame_type!r}; history={self.sent_history}"
                )
            frame = await asyncio.wait_for(self.sent.get(), timeout=remaining)
            if frame.get("type") == frame_type:
                return frame


async def _connect_peer(
    hub: WsHub,
    host_id: str,
    *,
    api_key: str = _TEST_API_KEY,
    session_token: str | None = None,
    opt_in_host: bool = True,
    java_ready: bool = True,
    client_host: str = "127.0.0.1",
    block_send: asyncio.Event | None = None,
) -> tuple[FakeWebSocket, asyncio.Task[None], dict[str, Any]]:
    ws = FakeWebSocket(client_host=client_host, block_send=block_send)
    auth_payload: dict[str, Any] = {
        "type": "auth",
        "host_id": host_id,
        "api_key": api_key,
        "opt_in_host": opt_in_host,
        "java_ready": java_ready,
    }
    if session_token is not None:
        auth_payload["session_token"] = session_token
    ws.push_json(auth_payload)
    task = asyncio.create_task(hub.handle_connection(ws))
    auth_ok = await ws.wait_sent_type("auth_ok")
    return ws, task, auth_ok


# ---------------------------------------------------------------------------
# 1. TokenService epoch claim tests
# ---------------------------------------------------------------------------


class TestTokenServiceEpoch:
    def test_token_claims_alias_and_legacy_token_without_epoch(self) -> None:
        assert TokenClaims is VerifiedToken
        svc = TokenService(_TEST_SECRET)
        minted = svc.mint_token("host-legacy")
        assert minted.epoch is None

        raw_payload = jwt.decode(minted.token, _TEST_SECRET, algorithms=["HS256"])
        assert "epoch" not in raw_payload

        verified = svc.decode_token(minted.token)
        assert verified.subject == "host-legacy"
        assert verified.epoch is None

    @pytest.mark.parametrize("epoch", [0, 1, 42, 100_000])
    def test_mint_and_decode_valid_epoch(self, epoch: int) -> None:
        svc = TokenService(_TEST_SECRET)
        minted = svc.mint_token("host-alpha", epoch=epoch)
        assert minted.epoch == epoch
        verified = svc.decode_token(minted.token)
        assert verified.epoch == epoch

    @pytest.mark.parametrize("bad_epoch", [-1, True, False, 1.5, "2"])
    def test_mint_rejects_invalid_epoch(self, bad_epoch: Any) -> None:
        svc = TokenService(_TEST_SECRET)
        with pytest.raises(ValueError, match="epoch"):
            svc.mint_token("host-alpha", epoch=bad_epoch)

    @pytest.mark.parametrize("bad_epoch", [None, True, False, -5, "1", 2.25, [1]])
    def test_decode_rejects_invalid_epoch_claim(self, bad_epoch: Any) -> None:
        svc = TokenService(_TEST_SECRET)
        now = int(datetime.now(UTC).timestamp())
        token = jwt.encode(
            {
                "sub": "host-alpha",
                "iat": now,
                "exp": now + 3600,
                "jti": "unique-jti-test",
                "epoch": bad_epoch,
            },
            _TEST_SECRET,
            algorithm="HS256",
        )
        with pytest.raises(TokenValidationError, match="epoch"):
            svc.decode_token(token)


# ---------------------------------------------------------------------------
# 2. SessionStore monotonic host_epoch & fencing tests
# ---------------------------------------------------------------------------


class TestSessionStoreEpochFencing:
    async def test_epoch_persists_across_release_expiry_and_force_release(
        self,
        tmp_path: Path,
    ) -> None:
        now = [datetime.now(UTC)]
        svc = TokenService(_TEST_SECRET)
        store = SessionStore(
            tmp_path / "meta",
            svc,
            heartbeat_interval=5,
            lock_timeout=15,
            clock=lambda: now[0],
        )

        assert await store.get_epoch() == 0
        assert await store.seed_min_epoch(0) == 0
        assert not store.session_file.exists()

        # Claim #1 -> epoch 1.
        c1 = await store.claim("host-a", "10.0.0.1")
        assert c1.host_epoch == 1
        assert svc.decode_token(c1.token).epoch == 1

        # status() keeps exact 2 fields!
        st = await store.status()
        assert st.model_dump() == {"is_locked": True, "host_id": "host-a"}

        # heartbeat() includes host_epoch, heartbeat_interval, and lock_timeout.
        hb = await store.heartbeat(c1.token)
        assert hb.host_epoch == 1
        assert hb.heartbeat_interval == 5
        assert hb.lock_timeout == 15

        # Release preserves epoch 1 (T2).
        await store.release(c1.token)
        assert await store.get_epoch() == 1
        persisted = json.loads(store.session_file.read_text(encoding="utf-8"))
        assert persisted["is_locked"] is False
        assert persisted["host_epoch"] == 1

        # Claim #2 -> epoch 2, then expire via sweep_expired().
        c2 = await store.claim("host-b", "10.0.0.2")
        assert c2.host_epoch == 2
        now[0] += timedelta(seconds=20)
        assert await store.sweep_expired() is True
        assert await store.get_epoch() == 2
        assert (await store.status()).model_dump() == {"is_locked": False, "host_id": None}

        # Claim #3 -> epoch 3, then force_release().
        c3 = await store.claim("host-c", "10.0.0.3")
        assert c3.host_epoch == 3
        preserved = await store.force_release("ws_timeout")
        assert preserved == 3
        assert await store.get_epoch() == 3
        assert (await store.status()).is_locked is False

        # Claim #4 -> epoch 4.
        c4 = await store.claim("host-d", "10.0.0.4")
        assert c4.host_epoch == 4

    async def test_legacy_session_file_upgrade_unlocked_and_locked(self, tmp_path: Path) -> None:
        meta = tmp_path / "meta"
        meta.mkdir()
        svc = TokenService(_TEST_SECRET)
        store = SessionStore(meta, svc, heartbeat_interval=5, lock_timeout=15)

        # Legacy unlocked session.json without host_epoch -> epoch 0.
        store.session_file.write_text(
            json.dumps({"is_locked": False, "host": {}, "timestamps": {}}),
            encoding="utf-8",
        )
        assert await store.get_epoch() == 0

        # Legacy locked session.json without host_epoch -> epoch 1.
        now = datetime.now(UTC)
        legacy_minted = svc.mint_token("legacy-host", now=now)  # no epoch claim
        assert legacy_minted.epoch is None
        store.session_file.write_text(
            json.dumps(
                {
                    "is_locked": True,
                    "host": {
                        "host_id": "legacy-host",
                        "ip_address": "127.0.0.1",
                        "jti": legacy_minted.jti,
                        "token_hash": legacy_minted.token_hash,
                    },
                    "timestamps": {
                        "started_at": now.isoformat(),
                        "last_heartbeat": now.isoformat(),
                        "expires_at": (now + timedelta(minutes=5)).isoformat(),
                    },
                }
            ),
            encoding="utf-8",
        )
        assert await store.get_epoch() == 1
        hb = await store.heartbeat(legacy_minted.token)
        assert hb.host_epoch == 1
        assert (
            await store.run_if_active_host(legacy_minted.token, lambda: "ok", expected_epoch=1)
            == "ok"
        )
        with pytest.raises(EpochStaleError) as stale_exc:
            await store.run_if_active_host(legacy_minted.token, lambda: "nope", expected_epoch=2)
        assert stale_exc.value.expected_epoch == 2
        assert stale_exc.value.current_epoch == 1

        await store.release(legacy_minted.token)
        assert await store.get_epoch() == 1
        next_claim = await store.claim("new-host", "127.0.0.1")
        assert next_claim.host_epoch == 2

    async def test_force_release_and_bump_epoch_is_atomic_single_lock_call(
        self,
        tmp_path: Path,
    ) -> None:
        svc = TokenService(_TEST_SECRET)
        store = SessionStore(tmp_path / "meta", svc)
        c1 = await store.claim("host-a", "127.0.0.1")
        assert c1.host_epoch == 1

        orig_run_locked = store._run_locked
        lock_calls = 0

        async def counting_run_locked(fn: Any) -> Any:
            nonlocal lock_calls
            lock_calls += 1
            return await orig_run_locked(fn)

        with patch.object(store, "_run_locked", side_effect=counting_run_locked):
            bumped = await store.force_release_and_bump_epoch("handoff_abort")

        assert lock_calls == 1
        assert bumped == 2
        assert (await store.status()).is_locked is False
        assert await store.get_epoch() == 2

        # Also works when already unlocked.
        bumped2 = await store.force_release_and_bump_epoch("handoff_abort")
        assert bumped2 == 3

        # Zombie epoch-1 token is fenced with EpochStaleError when supplying expected_epoch=1.
        called = False

        def _mut() -> str:
            nonlocal called
            called = True
            return "ran"

        with pytest.raises(EpochStaleError) as exc_info:
            await store.run_if_active_host(c1.token, _mut, expected_epoch=1)
        assert not called
        assert isinstance(exc_info.value, SessionConflictError)
        assert exc_info.value.expected_epoch == 1
        assert exc_info.value.current_epoch == 3
        body = exc_info.value.to_response_body()
        assert body["code"] == "EPOCH_STALE"
        assert body["current_epoch"] == 3

        # Without expected_epoch (v2), zombie token still raises 401 SessionUnauthorizedError.
        with pytest.raises(SessionUnauthorizedError):
            await store.run_if_active_host(c1.token, _mut)

    async def test_seed_min_epoch_and_jwt_epoch_mismatch(self, tmp_path: Path) -> None:
        svc = TokenService(_TEST_SECRET)
        store = SessionStore(tmp_path / "meta", svc)

        assert await store.seed_min_epoch(10) == 10
        assert await store.seed_min_epoch(5) == 10
        c1 = await store.claim("host-a", "127.0.0.1")
        assert c1.host_epoch == 11

        # Seeding above active token's JWT epoch fences that token via verified.epoch check.
        assert await store.seed_min_epoch(20) == 20
        with pytest.raises(EpochStaleError) as exc_info:
            await store.run_if_active_host(c1.token, lambda: None)
        assert exc_info.value.expected_epoch == 11
        assert exc_info.value.current_epoch == 20

        # Unowned epochless token cannot probe epoch via expected_epoch.
        stranger = svc.mint_token("stranger")
        with pytest.raises(SessionUnauthorizedError):
            await store.run_if_active_host(stranger.token, lambda: None, expected_epoch=999)

        with pytest.raises(ValueError, match="min_epoch"):
            await store.seed_min_epoch(-1)
        with pytest.raises(ValueError, match="min_epoch"):
            await store.seed_min_epoch(True)  # type: ignore[arg-type]

    async def test_single_decode_verified_passthrough_and_chmod_once(
        self,
        tmp_path: Path,
    ) -> None:
        svc = TokenService(_TEST_SECRET)
        store = SessionStore(tmp_path / "meta", svc)
        c1 = await store.claim("host-a", "127.0.0.1")
        claims = store.decode_token(c1.token)

        with patch.object(svc, "decode_token", wraps=svc.decode_token) as spy_decode:
            await store.verify_active_host_claims(c1.token, expected_epoch=1, verified=claims)
            await store.heartbeat(c1.token, expected_epoch=1, verified=claims)
            await store.run_if_active_host(c1.token, lambda: 123, expected_epoch=1, verified=claims)
            assert spy_decode.call_count == 0

            # Even without pre-decoded verified, only 1 decode happens (down from 2).
            await store.verify_active_host_claims(c1.token, expected_epoch=1)
            assert spy_decode.call_count == 1

            await store.release(c1.token, verified=claims)
            assert spy_decode.call_count == 1

        # Lockfile chmod runs once on first open, not on every subsequent call.
        store2 = SessionStore(tmp_path / "meta2", svc)
        chmod_targets: list[Path] = []
        real_chmod = os.chmod

        def tracking_chmod(path: Any, mode: int, *args: Any, **kwargs: Any) -> None:
            chmod_targets.append(Path(path))
            real_chmod(path, mode, *args, **kwargs)

        with patch("peerhost.server.session_store.os.chmod", side_effect=tracking_chmod):
            claim = await store2.claim("host-x", "127.0.0.1")
            await store2.heartbeat(claim.token)
            await store2.status()
            await store2.get_epoch()
            await store2.release(claim.token)

        lock_chmods = [p for p in chmod_targets if p.name == ".session.lock"]
        assert len(lock_chmods) == 1
        assert stat.S_IMODE((tmp_path / "meta2" / ".session.lock").stat().st_mode) == 0o600

    async def test_active_session_detail_never_exposes_secrets(self, tmp_path: Path) -> None:
        svc = TokenService(_TEST_SECRET)
        store = SessionStore(tmp_path / "meta", svc)

        empty = await store.get_active_session_detail()
        assert empty["is_locked"] is False
        assert empty["host_epoch"] == 0

        c1 = await store.claim("host-alpha", "192.0.2.10")
        detail = await store.get_active_session_detail()
        assert detail["is_locked"] is True
        assert detail["host_id"] == "host-alpha"
        assert detail["host_epoch"] == 1
        assert detail["ip_address"] == "192.0.2.10"
        assert "token" not in detail
        assert "token_hash" not in detail
        assert "jti" not in detail
        assert c1.token not in json.dumps(detail)


# ---------------------------------------------------------------------------
# 3. StandbyElection deterministic scoring & anti-spoofing tests
# ---------------------------------------------------------------------------


class TestStandbyElection:
    def test_score_candidate_weights_and_bounds(self) -> None:
        # Perfect peer.
        assert score_candidate(10, 10, 0.0, 100.0, 2048 + 6144, 1.0) == pytest.approx(1.0)
        # Worst peer.
        assert score_candidate(0, 10, 500.0, 0.0, 2048, 0.0) == pytest.approx(0.0)
        # Mid-range peer matches exact weighted sum.
        # freshness=0.8 (lag 2), rtt=0.6 (200ms), upload=0.5 (50mbps), ram=0.5 (+3072), stab=0.4
        expected = 0.35 * 0.8 + 0.20 * 0.6 + 0.20 * 0.5 + 0.15 * 0.5 + 0.10 * 0.4
        actual = score_candidate(8, 10, 200.0, 50.0, 2048 + 3072, 0.4)
        assert actual == pytest.approx(expected)
        # head_rev == 0 gives full freshness.
        assert score_candidate(0, 0, 500.0, 0.0, 0, 0.0) == pytest.approx(0.35)
        # compute_stability caps crash exponent at 5.
        assert compute_stability(3600.0, 0) == pytest.approx(1.0)
        assert compute_stability(3600.0, 1) == pytest.approx(0.5)
        assert compute_stability(3600.0, 10) == pytest.approx(0.5**5)

    @pytest.mark.parametrize("bad_float", [math.nan, math.inf, -math.inf, -0.1, True])
    def test_rejects_nan_inf_negative_and_bool(self, bad_float: Any) -> None:
        with pytest.raises(ValueError):
            score_candidate(1, 1, bad_float, 10.0, 4096, 1.0)
        with pytest.raises(ValueError):
            score_candidate(1, 1, 10.0, bad_float, 4096, 1.0)
        with pytest.raises(ValueError):
            score_candidate(1, 1, 10.0, 10.0, 4096, bad_float)

        election = StandbyElection()
        with pytest.raises(ValueError):
            election.update_peer_metrics("peer-a", upload_mbps=bad_float)
        with pytest.raises(ValueError):
            election.record_rtt("peer-a", bad_float)

    def test_anti_spoofing_cross_peer_and_server_only_fields(self) -> None:
        election = StandbyElection()
        election.register_peer("peer-a", opt_in_host=True, java_ready=True)
        election.register_peer("peer-b", opt_in_host=True, java_ready=True)

        # Peer cannot mutate another peer's metrics.
        with pytest.raises(PermissionError):
            election.update_peer_metrics(
                "peer-a",
                target_host_id="peer-b",
                free_ram_mb=999_999,
            )

        # PeerMetricsReport forbids rtt_ms and last_synced_rev injection.
        with pytest.raises(ValidationError):
            PeerMetricsReport.model_validate({"rtt_ms": 1.0})
        with pytest.raises(ValidationError):
            PeerMetricsReport.model_validate({"last_synced_rev": 999})

        # Unmeasured peer gets conservative default RTT (500ms), so measured 20ms peer wins.
        for peer in ("peer-a", "peer-b"):
            election.update_peer_metrics(
                peer,
                opt_in_host=True,
                java_ready=True,
                free_ram_mb=4096,
                free_disk_mb=4096,
                upload_mbps=50.0,
            )
        election.record_rtt("peer-b", 20.0)
        assert election.designated_standby(None, head_rev=10) == "peer-b"

        # Server-verified synced_rev moves peer-a ahead due to 0.35 freshness weight.
        election.record_synced_rev("peer-a", 10)
        election.record_synced_rev("peer-b", 0)
        assert election.designated_standby(None, head_rev=10) == "peer-a"

    def test_roles_tie_break_eligibility_and_reconnect_safe_cooldown(self) -> None:
        now = [100.0]
        election = StandbyElection(clock=lambda: now[0])

        # Identical metrics -> ascending host_id tie-break: peer-b < peer-c < peer-d.
        for pid in ("host-main", "peer-d", "peer-b", "peer-c"):
            election.update_peer_metrics(
                pid,
                opt_in_host=True,
                java_ready=True,
                free_ram_mb=4096,
                free_disk_mb=4096,
                upload_mbps=50.0,
                uptime_seconds=1800.0,
                standby_mode="warm",
            )
            election.record_rtt(pid, 30.0)
            election.record_synced_rev(pid, 5)

        assert election.get_peer_standby_mode("peer-b") == "warm"

        # Ineligible peers for every reason.
        election.update_peer_metrics(
            "bad-opt", opt_in_host=False, java_ready=True, free_ram_mb=8192, free_disk_mb=8192
        )
        election.update_peer_metrics(
            "bad-java", opt_in_host=True, java_ready=False, free_ram_mb=8192, free_disk_mb=8192
        )
        election.update_peer_metrics(
            "bad-ram", opt_in_host=True, java_ready=True, free_ram_mb=1024, free_disk_mb=8192
        )
        election.update_peer_metrics(
            "bad-disk", opt_in_host=True, java_ready=True, free_ram_mb=8192, free_disk_mb=512
        )

        ranked = election.rank("host-main", head_rev=5)
        assert [(r.rank, r.host_id, r.role, r.eligible) for r in ranked[:4]] == [
            (1, "host-main", "active", True),
            (2, "peer-b", "standby", True),
            (3, "peer-c", "fallback", True),
            (4, "peer-d", "candidate", True),
        ]
        assert election.designated_standby("host-main", head_rev=5) == "peer-b"
        assert election.designated_fallback("host-main", head_rev=5) == "peer-c"

        reasons = {r.host_id: r.ineligible_reason for r in ranked if not r.eligible}
        assert reasons == {
            "bad-opt": "opt_out",
            "bad-java": "java_not_ready",
            "bad-ram": "insufficient_ram",
            "bad-disk": "insufficient_disk",
        }

        # Put peer-b in cooldown; disconnect & reconnect MUST NOT clear cooldown.
        election.record_cooldown("peer-b", 60.0)
        election.remove_peer("peer-b")
        election.register_peer("peer-b", opt_in_host=True, java_ready=True)
        election.update_peer_metrics(
            "peer-b", free_ram_mb=8192, free_disk_mb=8192, upload_mbps=100.0
        )
        election.record_rtt("peer-b", 5.0)
        assert election.designated_standby("host-main", head_rev=5) == "peer-c"
        peer_b_entry = next(r for r in election.rank("host-main", 5) if r.host_id == "peer-b")
        assert peer_b_entry.ineligible_reason == "cooldown"
        assert peer_b_entry.cooldown_remaining_seconds == pytest.approx(60.0)

        # Advance past cooldown -> peer-b becomes standby again.
        now[0] += 61.0
        assert election.designated_standby("host-main", head_rev=5) == "peer-b"


# ---------------------------------------------------------------------------
# 4. ProxyPort, SlotAllocator & GateConnectRpcAdapter tests
# ---------------------------------------------------------------------------


class TestProxyAdaptersAndSlots:
    async def test_null_proxy_adapter_and_protocol_conformance(self) -> None:
        null_proxy = NullProxyAdapter()
        assert isinstance(null_proxy, ProxyPort)
        await null_proxy.register_server("host-a-e1", "127.0.0.1:25601")
        await null_proxy.connect_player("player1", "host-a-e1")
        await null_proxy.disconnect_player("player1", "bye")
        assert await null_proxy.move_all_to_server("limbo") == 0
        assert await null_proxy.list_players() == []
        st = await null_proxy.status()
        assert st.enabled is False
        assert st.healthy is True
        await null_proxy.unregister_server("host-a-e1")
        await null_proxy.close()

    def test_slot_allocator_wrap_collision_and_exhaustion(self) -> None:
        alloc = SlotAllocator(base_port=25600, pool_size=4)
        s0 = alloc.allocate("host-a", 0)
        assert s0.slot_name == "host-host-a-e0"
        assert 25600 <= s0.port <= 25603
        assert s0.address == f"127.0.0.1:{s0.port}"

        # Idempotent for identical (host_id, epoch).
        assert alloc.allocate("host-a", 0) == s0

        # Epoch wrap (4 % 4 == 0) MUST NOT collide with s0's occupied port!
        s4 = alloc.allocate("host-b", 4)
        assert s4.slot_name == "host-host-b-e4"
        assert 25600 <= s4.port <= 25603
        assert s4.port != s0.port

        s8 = alloc.allocate("host-c", 8)
        s12 = alloc.allocate("host-d", 12)
        assert {s0.port, s4.port, s8.port, s12.port} == {25600, 25601, 25602, 25603}

        with pytest.raises(SlotExhaustedError):
            alloc.allocate("host-e", 16)

        # Releasing s0 frees s0.port as the sole remaining slot for epoch 32.
        alloc.release(s0.slot_name)
        s32 = alloc.allocate("host-e", 32)
        assert s32.port == s0.port

        assert format_slot_name("node_1", 7) == "host-node_1-e7"
        with pytest.raises(ValueError):
            SlotAllocator(base_port=80, pool_size=4)
        with pytest.raises(ValueError):
            SlotAllocator(base_port=25600, pool_size=4, bind_host="10.0.0.1")
        with pytest.raises(ValueError):
            SlotAllocator(base_port=25600, pool_size=4, bind_host=".".join(["0", "0", "0", "0"]))

    @pytest.mark.parametrize(
        "bad_url",
        [
            "http://169.254.169.254",
            "https://169.254.169.254/latest/meta-data",
            "http://[::ffff:127.0.0.1]:8080",
            "https://[::ffff:127.0.0.1]:8080",
            "http://localhost.:8080",
            "https://localhost.:8080",
            "http://0.0.0.0:8080",
            "http://10.0.0.1:8080",
            "https://10.0.0.1:8080",
            "http://user:pass@127.0.0.1:8080",
            "http://127.0.0.1:8080?secret=1",
        ],
    )
    def test_gate_adapter_ssrf_rejections(self, bad_url: str) -> None:
        with pytest.raises(ValueError):
            GateConnectRpcAdapter(bad_url)

    async def test_gate_adapter_remote_requires_https(self) -> None:
        with pytest.raises(ValueError):
            GateConnectRpcAdapter("http://gate.example.com:8080", allow_remote_gate_api=True)
        remote = GateConnectRpcAdapter(
            "https://gate.example.com:8443",
            allow_remote_gate_api=True,
            transport=httpx.MockTransport(lambda _req: httpx.Response(200, json={})),
        )
        assert remote.base_url == "https://gate.example.com:8443"
        await remote.close()

    async def test_gate_adapter_all_five_connectrpc_calls_and_port_eviction(self) -> None:
        seen: list[tuple[str, dict[str, Any], str | None]] = []

        def handler(request: httpx.Request) -> httpx.Response:
            body = json.loads(request.content.decode("utf-8"))
            seen.append((request.url.path, body, request.headers.get("connect-protocol-version")))
            if request.url.path.endswith("/ListPlayers"):
                return httpx.Response(
                    200,
                    json={
                        "players": [
                            {
                                "id": "uuid-1",
                                "username": "Alice",
                                "server": "host-a-e1",
                                "pingMs": 24,
                            },
                            {
                                "id": "uuid-2",
                                "username": "Bob",
                                "server": "limbo",
                                "ping": 55,
                            },
                        ]
                    },
                )
            return httpx.Response(200, json={})

        adapter = GateConnectRpcAdapter(
            "http://127.0.0.1:8080",
            transport=httpx.MockTransport(handler),
        )
        assert isinstance(adapter, ProxyPort)

        # 1. RegisterServer + non-loopback rejection.
        with pytest.raises(ValueError):
            await adapter.register_server("bad-backend", "10.0.0.5:25600")
        await adapter.register_server("host-a-e1", "127.0.0.1:25601")

        # Registering a new slot on the same address auto-unregisters prior slot first!
        await adapter.register_server("host-b-e2", "127.0.0.1:25601")

        # 2. ListPlayers.
        players = await adapter.list_players()
        assert len(players) == 2
        assert players[0] == ProxyPlayer(
            id="uuid-1", username="Alice", server="host-a-e1", ping_ms=24
        )
        assert players[1].ping_ms == 55

        # 3. ConnectPlayer via move_all_to_server (skips Bob already in limbo).
        moved = await adapter.move_all_to_server("limbo")
        assert moved == 1

        # 4. DisconnectPlayer sanitizes ANSI/newlines.
        await adapter.disconnect_player("uuid-1", "\x1b[31mKicked!\r\nBye\x00")

        # 5. Status + UnregisterServer.
        st = await adapter.status()
        assert st.enabled is True
        assert st.healthy is True
        assert st.backend_count == 1
        assert st.player_count == 2
        assert st.active_slot == "host-b-e2"

        await adapter.unregister_server("host-b-e2")
        await adapter.close()

        prefix = "/minekube.gate.v1.GateService"
        paths_and_bodies = [(p, b) for p, b, _ in seen]
        assert paths_and_bodies == [
            (f"{prefix}/RegisterServer", {"name": "host-a-e1", "address": "127.0.0.1:25601"}),
            (f"{prefix}/UnregisterServer", {"name": "host-a-e1"}),
            (f"{prefix}/RegisterServer", {"name": "host-b-e2", "address": "127.0.0.1:25601"}),
            (f"{prefix}/ListPlayers", {}),
            (f"{prefix}/ListPlayers", {}),
            (f"{prefix}/ConnectPlayer", {"player": "uuid-1", "server": "limbo"}),
            (f"{prefix}/DisconnectPlayer", {"player": "uuid-1", "reason": "Kicked! Bye"}),
            (f"{prefix}/ListPlayers", {}),
            (f"{prefix}/UnregisterServer", {"name": "host-b-e2"}),
        ]
        assert all(ver == "1" for _, _, ver in seen)

    async def test_gate_adapter_rejects_redirect_oversized_and_timeout(self) -> None:
        # Redirect rejected.
        redir = GateConnectRpcAdapter(
            "http://127.0.0.1:8080",
            transport=httpx.MockTransport(
                lambda _req: httpx.Response(302, headers={"location": "http://169.254.169.254/"})
            ),
        )
        with pytest.raises(ProxyUnavailableError, match="redirect"):
            await redir.list_players()
        await redir.close()

        # Oversized body (> max_response_bytes) rejected.
        big_body = b'{"players":[],"pad":"' + (b"x" * 2048) + b'"}'
        big = GateConnectRpcAdapter(
            "http://127.0.0.1:8080",
            max_response_bytes=1024,
            transport=httpx.MockTransport(lambda _req: httpx.Response(200, content=big_body)),
        )
        with pytest.raises(ProxyError, match="byte limit"):
            await big.list_players()
        await big.close()

        # Timeout maps to ProxyUnavailableError & unhealthy status.
        def _raise_timeout(_req: httpx.Request) -> httpx.Response:
            raise httpx.ReadTimeout("timed out")

        slow = GateConnectRpcAdapter(
            "http://127.0.0.1:8080",
            transport=httpx.MockTransport(_raise_timeout),
        )
        with pytest.raises(ProxyUnavailableError, match="timed out"):
            await slow.list_players()
        assert (await slow.status()).healthy is False
        await slow.close()

    async def test_gate_adapter_register_server_idempotent_and_409_recovery(self) -> None:
        """BUG-V3-13: Same (name, addr) is idempotent; cold-cache 409 reconciles via ListServers."""
        servers: dict[str, str] = {}
        rpc_calls: list[tuple[str, dict[str, Any]]] = []

        def strict_gate(request: httpx.Request) -> httpx.Response:
            method = request.url.path.rsplit("/", 1)[-1]
            body = json.loads(request.content.decode("utf-8"))
            rpc_calls.append((method, body))
            if method == "RegisterServer":
                name, addr = body["name"], body["address"]
                if name in servers:
                    return httpx.Response(
                        409,
                        json={
                            "code": "already_exists",
                            "message": f'server "{name}" already exists',
                        },
                    )
                servers[name] = addr
                return httpx.Response(200, json={})
            if method == "UnregisterServer":
                name = body["name"]
                if name not in servers:
                    return httpx.Response(
                        404,
                        json={"code": "not_found", "message": "server not found by name"},
                    )
                del servers[name]
                return httpx.Response(200, json={})
            if method == "ListServers":
                return httpx.Response(
                    200,
                    json={
                        "servers": [
                            {"name": n, "address": a, "players": 0} for n, a in servers.items()
                        ]
                    },
                )
            return httpx.Response(200, json={})

        adapter = GateConnectRpcAdapter(
            "http://127.0.0.1:8080",
            transport=httpx.MockTransport(strict_gate),
        )
        # 1) Warm-cache duplicate (same name & addr) skips redundant RegisterServer RPC.
        await adapter.register_server("host-b-e2", "127.0.0.1:25602")
        await adapter.register_server("host-b-e2", "127.0.0.1:25602")
        reg_calls = [c for c in rpc_calls if c[0] == "RegisterServer"]
        assert len(reg_calls) == 1

        # 2) Cold-cache adapter hitting Gate 409 already_exists with matching address succeeds!
        rpc_calls.clear()
        cold = GateConnectRpcAdapter(
            "http://127.0.0.1:8080",
            transport=httpx.MockTransport(strict_gate),
        )
        await cold.register_server("host-b-e2", "127.0.0.1:25602")
        assert servers["host-b-e2"] == "127.0.0.1:25602"
        assert (await cold.status()).active_slot == "host-b-e2"

        # 3) Cold-cache adapter hitting 409 with DIFFERENT stale address unregisters + re-registers!
        rpc_calls.clear()
        cold2 = GateConnectRpcAdapter(
            "http://127.0.0.1:8080",
            transport=httpx.MockTransport(strict_gate),
        )
        await cold2.register_server("host-b-e2", "127.0.0.1:25609")
        assert servers["host-b-e2"] == "127.0.0.1:25609"

        # 4) WS-05: UnregisterServer 404 not_found is idempotent success; 500 still raises!
        await cold2.unregister_server("host-missing-e99")
        await adapter.close()
        await cold.close()
        await cold2.close()

        err_adapter = GateConnectRpcAdapter(
            "http://127.0.0.1:8080",
            transport=httpx.MockTransport(
                lambda _req: httpx.Response(
                    500, json={"code": "internal", "message": "boom"}
                )
            ),
        )
        with pytest.raises(ProxyUnavailableError, match="HTTP 500"):
            await err_adapter.unregister_server("host-x-e1")
        await err_adapter.close()

    async def test_gate_adapter_v084_list_players_enriches_server_via_list_servers(self) -> None:
        """BUG-V3-14: Reconcile player servers via ListServers + ListPlayers(servers=...)."""
        connect_calls: list[tuple[str, str]] = []

        def v084_gate(request: httpx.Request) -> httpx.Response:
            method = request.url.path.rsplit("/", 1)[-1]
            body = json.loads(request.content.decode("utf-8"))
            if method == "ListServers":
                return httpx.Response(
                    200,
                    json={
                        "servers": [
                            {"name": "limbo", "address": "127.0.0.1:25570", "players": 1},
                            {"name": "host-a-e1", "address": "127.0.0.1:25601", "players": 1},
                            {"name": "host-idle-e0", "address": "127.0.0.1:25600"},
                        ]
                    },
                )
            if method == "ListPlayers":
                filter_srvs = body.get("servers") or []
                if not filter_srvs:
                    return httpx.Response(
                        200,
                        json={
                            "players": [
                                {"id": "uuid-1", "username": "Alice"},
                                {"id": "uuid-2", "username": "Bob"},
                            ]
                        },
                    )
                out = []
                if "host-a-e1" in filter_srvs:
                    out.append({"id": "uuid-1", "username": "Alice"})
                if "limbo" in filter_srvs:
                    out.append({"id": "uuid-2", "username": "Bob"})
                return httpx.Response(200, json={"players": out})
            if method == "ConnectPlayer":
                connect_calls.append((body["player"], body["server"]))
                return httpx.Response(200, json={})
            return httpx.Response(200, json={})

        adapter = GateConnectRpcAdapter(
            "http://127.0.0.1:8080",
            transport=httpx.MockTransport(v084_gate),
        )
        players = await adapter.list_players()
        by_id = {p.id: p for p in players}
        assert by_id["uuid-1"].server == "host-a-e1"
        assert by_id["uuid-2"].server == "limbo"

        # move_all_to_server skips uuid-1 (already on host-a-e1) and moves only uuid-2!
        moved = await adapter.move_all_to_server("host-a-e1")
        assert moved == 1
        assert connect_calls == [("uuid-2", "host-a-e1")]
        await adapter.close()

        # Graceful fallback when ListServers fails: returns server="" and still moves safely.
        fallback_connects: list[tuple[str, str]] = []

        def no_list_servers(request: httpx.Request) -> httpx.Response:
            method = request.url.path.rsplit("/", 1)[-1]
            body = json.loads(request.content.decode("utf-8"))
            if method == "ListServers":
                return httpx.Response(404, json={"code": "unimplemented"})
            if method == "ListPlayers":
                return httpx.Response(200, json={"players": [{"id": "uuid-9", "username": "Zed"}]})
            if method == "ConnectPlayer":
                fallback_connects.append((body["player"], body["server"]))
                return httpx.Response(200, json={})
            return httpx.Response(200, json={})

        fb = GateConnectRpcAdapter(
            "http://127.0.0.1:8080",
            transport=httpx.MockTransport(no_list_servers),
        )
        fb_players = await fb.list_players()
        assert fb_players == [ProxyPlayer(id="uuid-9", username="Zed", server="", ping_ms=0)]
        assert await fb.move_all_to_server("host-a-e1") == 1
        assert fallback_connects == [("uuid-9", "host-a-e1")]
        await fb.close()

    async def test_gate_adapter_move_all_to_server_concurrent_fanout_25_players(self) -> None:
        """BUG-V3-17: Concurrent Semaphore(16) fan-out moves 25 players in ~2 waves (<0.5s)."""
        import time

        in_flight = 0
        max_in_flight = 0
        player_ids = [f"player-{i:02d}" for i in range(25)]

        async def slow_connect_handler(request: httpx.Request) -> httpx.Response:
            nonlocal in_flight, max_in_flight
            method = request.url.path.rsplit("/", 1)[-1]
            body = json.loads(request.content.decode("utf-8"))
            if method == "ListPlayers":
                return httpx.Response(
                    200,
                    json={
                        "players": [
                            {"id": pid, "username": pid, "server": "limbo"} for pid in player_ids
                        ]
                    },
                )
            if method == "ConnectPlayer":
                in_flight += 1
                max_in_flight = max(max_in_flight, in_flight)
                try:
                    await asyncio.sleep(0.06)
                    if body["player"] == "player-13":
                        return httpx.Response(
                            412,
                            json={"code": "failed_precondition", "message": "player busy"},
                        )
                    return httpx.Response(200, json={})
                finally:
                    in_flight -= 1
            return httpx.Response(200, json={})

        adapter = GateConnectRpcAdapter(
            "http://127.0.0.1:8080",
            transport=httpx.MockTransport(slow_connect_handler),
        )
        t0 = time.monotonic()
        moved = await adapter.move_all_to_server("host-b-e2")
        elapsed = time.monotonic() - t0
        await adapter.close()

        assert moved == 24  # 1 failed player skipped, 24 succeeded
        assert 8 <= max_in_flight <= 20
        assert elapsed < 0.6  # Sequential would take >= 1.5s!


# ---------------------------------------------------------------------------
# 5. WsHub security, heartbeat/failover, /handoff FSM & console relay tests
# ---------------------------------------------------------------------------


def _make_hub(
    tmp_path: Path,
    *,
    clock: list[float] | None = None,
    proxy: RecordingProxy | None = None,
    bus: RecordingEventBus | None = None,
    head_rev: list[int] | None = None,
    **kwargs: Any,
) -> tuple[WsHub, SessionStore, StandbyElection, RecordingProxy, RecordingEventBus]:
    svc = TokenService(_TEST_SECRET)
    store = SessionStore(tmp_path / "meta", svc)
    now_ref = clock if clock is not None else [1000.0]
    election = StandbyElection(clock=lambda: now_ref[0])
    rec_proxy = proxy if proxy is not None else RecordingProxy()
    rec_bus = bus if bus is not None else RecordingEventBus()
    rev_ref = head_rev if head_rev is not None else [10]
    hub = WsHub(
        store,
        election,
        rec_proxy,
        event_bus=rec_bus,
        api_key=_TEST_API_KEY,
        require_api_key=True,
        get_head_rev=lambda: rev_ref[0],
        clock=lambda: now_ref[0],
        **kwargs,
    )
    return hub, store, election, rec_proxy, rec_bus


class TestWsHubSecurity:
    @pytest.mark.parametrize("origin", ["https://evil.example", "null", ""])
    async def test_rejects_origin_header_before_accept(
        self,
        tmp_path: Path,
        origin: str,
    ) -> None:
        hub, *_ = _make_hub(tmp_path)
        ws = FakeWebSocket(headers={"Origin": origin})
        await hub.handle_connection(ws)
        assert ws.accepted is False
        assert ws.closed is True
        assert ws.close_code == WS_CLOSE_POLICY

        ws_denial = FakeWebSocket(headers={"Origin": origin}, denial_extension=True)
        await hub.handle_connection(ws_denial)
        assert ws_denial.accepted is False
        assert ws_denial.denial_status_code == 403

    @pytest.mark.parametrize(
        "param", ["api_key", "API_KEY", "token", "secret", "auth", "authorization"]
    )
    async def test_rejects_query_string_secrets_before_accept(
        self,
        tmp_path: Path,
        param: str,
    ) -> None:
        hub, *_ = _make_hub(tmp_path)
        ws = FakeWebSocket(query_params={param: "leaked-value"})
        await hub.handle_connection(ws)
        assert ws.accepted is False
        assert ws.closed is True
        assert ws.close_code == WS_CLOSE_POLICY

    def test_fastapi_endpoint_rejects_origin_and_query_secret(self, tmp_path: Path) -> None:
        hub, *_ = _make_hub(tmp_path)
        app = FastAPI()

        @app.websocket("/world/ws/control")
        async def _ws_route(websocket: WebSocket) -> None:
            await hub.handle_connection(websocket)

        client = TestClient(app)
        with (
            pytest.raises(WebSocketDisconnect),
            client.websocket_connect(
                "/world/ws/control", headers={"Origin": "https://attacker.example"}
            ),
        ):
            pass

        with (
            pytest.raises(WebSocketDisconnect),
            client.websocket_connect("/world/ws/control?api_key=secret"),
        ):
            pass

        # Clean connection without Origin or query secret authenticates via first frame.
        with client.websocket_connect("/world/ws/control") as ws:
            ws.send_json(
                {
                    "type": "auth",
                    "host_id": "peer-real",
                    "api_key": _TEST_API_KEY,
                    "opt_in_host": True,
                    "java_ready": True,
                }
            )
            msg = ws.receive_json()
            assert msg["type"] == "auth_ok"
            assert msg["host_id"] == "peer-real"
            assert msg["role"] == "participant"

    async def test_auth_timeout_and_invalid_first_frame(self, tmp_path: Path) -> None:
        hub, *_ = _make_hub(tmp_path, auth_timeout_seconds=0.05)

        ws_timeout = FakeWebSocket()
        await hub.handle_connection(ws_timeout)
        assert ws_timeout.accepted is True
        assert ws_timeout.close_code == WS_CLOSE_AUTH_FAILED

        # Extra forbidden field rejected.
        ws_extra = FakeWebSocket()
        ws_extra.push_json(
            {"type": "auth", "host_id": "peer-a", "api_key": _TEST_API_KEY, "evil": True}
        )
        await hub.handle_connection(ws_extra)
        assert ws_extra.close_code == WS_CLOSE_AUTH_FAILED

        # Oversized auth frame (> 64 KiB) rejected with 1009.
        ws_big = FakeWebSocket()
        ws_big.push_text(" " * 70_000)
        await hub.handle_connection(ws_big)
        assert ws_big.close_code == WS_CLOSE_MESSAGE_TOO_BIG

        # Global & pre-auth caps enforced pre-accept.
        hub_capped, *_ = _make_hub(
            tmp_path / "cap",
            max_connections=2,
            max_preauth_per_ip=1,
            auth_timeout_seconds=1.0,
        )
        ws1 = FakeWebSocket(client_host="198.51.100.1")
        t1 = asyncio.create_task(hub_capped.handle_connection(ws1))
        await asyncio.sleep(0.02)
        ws2 = FakeWebSocket(client_host="198.51.100.1")
        await hub_capped.handle_connection(ws2)
        assert ws2.accepted is False
        assert ws2.close_code == 1013
        ws1.push_disconnect()
        await t1

    async def test_host_id_eviction_dos_blocked_with_4009(self, tmp_path: Path) -> None:
        hub, store, _, proxy, bus = _make_hub(tmp_path, disconnect_debounce_seconds=0.08)
        claim = await store.claim("host-alpha", "127.0.0.1")

        host_ws, host_task, auth_ok = await _connect_peer(
            hub, "host-alpha", session_token=claim.token
        )
        assert auth_ok["role"] == "host"

        # Unprivileged participant spoofing host-alpha WITHOUT session_token -> 4009!
        eve_ws = FakeWebSocket(client_host="203.0.113.9")
        eve_ws.push_json({"type": "auth", "host_id": "host-alpha", "api_key": _TEST_API_KEY})
        await hub.handle_connection(eve_ws)
        assert eve_ws.close_code == WS_CLOSE_DUPLICATE_HOST
        assert host_ws.closed is False
        assert hub.is_connected("host-alpha") is True
        assert (await store.status()).host_id == "host-alpha"
        assert bus.by_event("session_expired") == []

        # Wrong-subject session_token -> 4001!
        wrong_sub = FakeWebSocket()
        wrong_sub.push_json(
            {
                "type": "auth",
                "host_id": "host-beta",
                "api_key": _TEST_API_KEY,
                "session_token": claim.token,
            }
        )
        await hub.handle_connection(wrong_sub)
        assert wrong_sub.close_code == WS_CLOSE_AUTH_FAILED

        # Legitimate host-alpha reconnecting WITH active session_token replaces old socket (4011)
        # without triggering failover!
        host_ws2, host_task2, auth_ok2 = await _connect_peer(
            hub, "host-alpha", session_token=claim.token
        )
        assert auth_ok2["role"] == "host"
        await asyncio.wait_for(host_task, timeout=2.0)
        assert host_ws.close_code == WS_CLOSE_REPLACED
        await asyncio.sleep(0.12)
        assert (await store.status()).host_id == "host-alpha"
        assert proxy.calls == []

        # Disconnect host-alpha briefly (inside debounce window): Eve STILL gets 4009!
        host_ws2.push_disconnect()
        await asyncio.wait_for(host_task2, timeout=2.0)
        eve_debounce = FakeWebSocket()
        eve_debounce.push_json({"type": "auth", "host_id": "host-alpha", "api_key": _TEST_API_KEY})
        await hub.handle_connection(eve_debounce)
        assert eve_debounce.close_code == WS_CLOSE_DUPLICATE_HOST

        await hub.stop()

    async def test_inbound_rate_limit_frame_size_and_slow_consumer(self, tmp_path: Path) -> None:
        clock = [500.0]
        hub, *_ = _make_hub(
            tmp_path,
            clock=clock,
            inbound_rate_limit=30,
            outbound_queue_size=4,
        )
        ws, task, _ = await _connect_peer(hub, "peer-flood")
        for idx in range(31):
            ws.push_json({"type": "pong", "seq": idx, "epoch": 0, "last_synced_rev": 0})
        await asyncio.wait_for(task, timeout=2.0)
        assert ws.close_code == WS_CLOSE_RATE_LIMITED

        # Oversized post-auth frame -> 1009.
        ws_big, task_big, _ = await _connect_peer(hub, "peer-big")
        ws_big.push_text('{"type":"pong","pad":"' + ("a" * 70_000) + '"}')
        await asyncio.wait_for(task_big, timeout=2.0)
        assert ws_big.close_code == WS_CLOSE_MESSAGE_TOO_BIG

        # Slow consumer outbound queue overflow -> 4010.
        gate = asyncio.Event()
        ws_slow = FakeWebSocket(block_send=gate)
        ws_slow.push_json({"type": "auth", "host_id": "peer-slow", "api_key": _TEST_API_KEY})
        task_slow = asyncio.create_task(hub.handle_connection(ws_slow))
        while not hub.is_connected("peer-slow"):
            await asyncio.sleep(0.01)
        # Allow writer to block on auth_ok, then overflow maxsize=4 queue.
        await asyncio.sleep(0.01)
        results = [hub.send_to_peer("peer-slow", {"type": "noop", "i": i}) for i in range(6)]
        assert False in results
        gate.set()
        await asyncio.wait_for(task_slow, timeout=2.0)
        assert ws_slow.close_code == WS_CLOSE_SLOW_CONSUMER


class TestWsHubFailoverAndHandoff:
    async def test_ping_pong_server_rtt_and_ignores_spoofed_rev(self, tmp_path: Path) -> None:
        clock = [1000.0]
        hub, _, election, _, _ = _make_hub(tmp_path, clock=clock, head_rev=[15])
        ws, task, _ = await _connect_peer(hub, "peer-a")
        election.update_peer_metrics(
            "peer-a",
            opt_in_host=True,
            java_ready=True,
            free_ram_mb=4096,
            free_disk_mb=4096,
            upload_mbps=50.0,
        )

        await hub.run_heartbeat_tick()
        ping = await ws.wait_sent_type("ping")
        assert isinstance(ping["seq"], int)
        assert not isinstance(ping["seq"], bool)
        assert 0 <= ping["seq"] < (1 << 53)
        assert ping["ping_ts"] == 1000.0

        # Advance 42ms and reply with spoofed last_synced_rev=999.
        clock[0] = 1000.042
        ws.push_json({"type": "pong", "seq": ping["seq"], "epoch": 0, "last_synced_rev": 999})
        await asyncio.sleep(0.02)

        ranked = election.rank(None, head_rev=15)
        assert ranked[0].rtt_ms == pytest.approx(42.0, abs=0.01)
        assert ranked[0].last_synced_rev == 0

        # Server-verified rev update takes effect.
        hub.record_synced_rev("peer-a", 15)
        assert election.rank(None, head_rev=15)[0].last_synced_rev == 15

        ws.push_disconnect()
        await asyncio.wait_for(task, timeout=2.0)

    async def test_suspect_and_dead_failover_moves_players_to_limbo_and_promotes(
        self,
        tmp_path: Path,
    ) -> None:
        clock = [2000.0]
        proxy = RecordingProxy(
            players=[ProxyPlayer(id="p1", username="Steve", server="host-host-a-e1", ping_ms=12)]
        )
        hub, store, election, proxy, bus = _make_hub(
            tmp_path, clock=clock, proxy=proxy, head_rev=[20]
        )
        claim = await store.claim("host-a", "127.0.0.1")
        await hub.register_host_slot("host-a", claim.host_epoch)

        ws_a, task_a, _ = await _connect_peer(hub, "host-a", session_token=claim.token)
        ws_b, task_b, _ = await _connect_peer(hub, "host-b")
        election.update_peer_metrics(
            "host-b",
            opt_in_host=True,
            java_ready=True,
            free_ram_mb=4096,
            free_disk_mb=4096,
            upload_mbps=60.0,
        )
        election.record_rtt("host-b", 15.0)
        hub.record_synced_rev("host-b", 20)

        # Send initial ping and keep host-b alive with valid solicited pongs while host-a is silent.
        await hub.run_heartbeat_tick()
        ping_b1 = await ws_b.wait_sent_type("ping")
        clock[0] = 2002.6
        ws_b.push_json({"type": "pong", "seq": ping_b1["seq"], "epoch": 1, "last_synced_rev": 0})
        await asyncio.sleep(0.02)
        await hub.run_heartbeat_tick()

        suspect_events = bus.by_event("peer_suspect")
        assert len(suspect_events) == 1
        assert suspect_events[0]["channel"] == "world"
        assert suspect_events[0]["priority_peer_id"] == "host-b"
        prep = await ws_b.wait_sent_type("prepare_standby")
        assert prep["host_id"] == "host-a"
        assert prep["target_rev"] == 20
        ping_b2 = await ws_b.wait_sent_type("ping")

        # Advance to >= 5.0s silence -> dead failover!
        clock[0] = 2005.1
        ws_b.push_json({"type": "pong", "seq": ping_b2["seq"], "epoch": 1, "last_synced_rev": 0})
        await asyncio.sleep(0.02)
        await hub.run_heartbeat_tick()

        await asyncio.wait_for(task_a, timeout=2.0)
        promote = await ws_b.wait_sent_type("promote")
        assert promote["reason"] == "failover"
        assert promote["previous_host_id"] == "host-a"
        assert promote["target_rev"] == 20

        # Players moved to limbo, old slot unregistered, lock released preserving epoch 1.
        assert ("move_all_to_server", ("limbo",)) in proxy.calls
        assert ("unregister_server", ("host-host-a-e1",)) in proxy.calls
        assert proxy.players[0].server == "limbo"
        assert (await store.status()).is_locked is False
        assert await store.get_epoch() == 1

        expired_events = bus.by_event("session_expired")
        assert len(expired_events) == 1
        assert expired_events[0]["data"]["reason"] == "ws_timeout"
        assert expired_events[0]["data"]["promoted_host_id"] == "host-b"

        # host-a is on crash cooldown even if it re-registers.
        election.register_peer("host-a", opt_in_host=True, java_ready=True)
        election.update_peer_metrics("host-a", free_ram_mb=8192, free_disk_mb=8192)
        entry_a = next(e for e in election.rank(None, 20) if e.host_id == "host-a")
        assert entry_a.ineligible_reason == "cooldown"

        ws_b.push_disconnect()
        await asyncio.wait_for(task_b, timeout=2.0)

    async def test_clean_fin_debounce_allows_fast_reconnect_and_fails_over_when_gone(
        self,
        tmp_path: Path,
    ) -> None:
        hub, store, election, proxy, bus = _make_hub(tmp_path, disconnect_debounce_seconds=0.06)
        claim = await store.claim("host-a", "127.0.0.1")
        ws_a, task_a, _ = await _connect_peer(hub, "host-a", session_token=claim.token)
        ws_b, task_b, _ = await _connect_peer(hub, "host-b")
        election.update_peer_metrics(
            "host-b", opt_in_host=True, java_ready=True, free_ram_mb=4096, free_disk_mb=4096
        )

        # Disconnect and reconnect before 60ms -> NO failover.
        ws_a.push_disconnect()
        await asyncio.wait_for(task_a, timeout=2.0)
        ws_a2, task_a2, _ = await _connect_peer(hub, "host-a", session_token=claim.token)
        await asyncio.sleep(0.1)
        assert (await store.status()).host_id == "host-a"
        assert bus.by_event("session_expired") == []

        # Disconnect and stay gone -> failover executes!
        ws_a2.push_disconnect()
        await asyncio.wait_for(task_a2, timeout=2.0)
        await asyncio.sleep(0.12)
        assert (await store.status()).is_locked is False
        assert ("move_all_to_server", ("limbo",)) in proxy.calls
        assert len(bus.by_event("session_expired")) == 1
        assert (await ws_b.wait_sent_type("promote"))["reason"] == "failover"

        ws_b.push_disconnect()
        await asyncio.wait_for(task_b, timeout=2.0)

    async def test_handoff_auth_conflict_and_happy_path(self, tmp_path: Path) -> None:
        proxy = RecordingProxy(
            players=[ProxyPlayer(id="p1", username="Alex", server="host-host-a-e1", ping_ms=10)]
        )
        head_rev = [7]
        hub, store, election, proxy, bus = _make_hub(tmp_path, proxy=proxy, head_rev=head_rev)
        claim_a = await store.claim("host-a", "127.0.0.1")
        await hub.register_host_slot("host-a", 1)

        ws_a, task_a, _ = await _connect_peer(hub, "host-a", session_token=claim_a.token)
        ws_b, task_b, _ = await _connect_peer(hub, "host-b")
        election.update_peer_metrics(
            "host-b", opt_in_host=True, java_ready=True, free_ram_mb=4096, free_disk_mb=4096
        )

        # Unauthorized caller (neither active Host nor Admin) rejected.
        with pytest.raises(HandoffUnauthorizedError):
            await hub.initiate_handoff(target_host_id="host-b")

        # Stale epoch rejected with EpochStaleError.
        with pytest.raises(EpochStaleError):
            await hub.initiate_handoff(caller_token=claim_a.token, expected_epoch=99)

        # Self-handoff rejected.
        with pytest.raises(HandoffConflictError):
            await hub.initiate_handoff(caller_is_admin=True, target_host_id="host-a")

        # Start happy-path handoff triggered by active Host A.
        handoff_task = asyncio.create_task(
            hub.initiate_handoff(
                caller_token=claim_a.token,
                expected_epoch=1,
                reason="host going offline",
            )
        )

        drain_msg = await ws_a.wait_sent_type("handoff_drain")
        assert drain_msg["target_host_id"] == "host-b"

        # Concurrent handoff rejected immediately with 409 HandoffInProgressError.
        with pytest.raises(HandoffInProgressError):
            await hub.initiate_handoff(caller_is_admin=True)

        ws_a.push_json({"type": "handoff_ack", "phase": "DRAINING", "ok": True})
        await ws_a.wait_sent_type("handoff_flush")
        # Server head_rev advances via committed snapshot; spoofed flush_ack.rev=99 is ignored.
        head_rev[0] = 8
        ws_a.push_json({"type": "handoff_ack", "phase": "FLUSHING", "ok": True, "rev": 99})

        promote_msg = await ws_b.wait_sent_type("promote")
        assert promote_msg["reason"] == "handoff"
        assert promote_msg["target_rev"] == 8
        assert promote_msg["expected_epoch"] == 2
        # Lease was already released BEFORE Host B promotes (zero dual-active Hosts!).
        assert (await store.status()).is_locked is False

        claim_b = await store.claim("host-b", "127.0.0.2")
        assert claim_b.host_epoch == 2
        ws_b.push_json({"type": "reauth", "session_token": claim_b.token})
        assert await ws_b.wait_sent_type("reauth_ok") == {"type": "reauth_ok", "epoch": 2}
        ws_b.push_json({"type": "handoff_ack", "phase": "PROMOTING", "ok": True})

        result = await asyncio.wait_for(handoff_task, timeout=2.0)
        assert result.phase == "COMPLETE"
        assert result.source_host_id == "host-a"
        assert result.target_host_id == "host-b"
        assert result.source_epoch == 1
        assert result.target_epoch == 2
        assert result.target_rev == 8
        assert proxy.players[0].server == "host-host-b-e2"
        assert hub._connections["host-b"].is_host is True
        assert hub._connections["host-b"].host_epoch == 2
        assert hub._connections["host-a"].is_host is False
        assert hub._connections["host-a"].session_jti is None

        phases = [e["data"]["phase"] for e in bus.by_event("handoff_state")]
        assert phases == ["DRAINING", "FLUSHING", "PROMOTING", "TRANSFERRING", "COMPLETE"]

        ws_a.push_disconnect()
        ws_b.push_disconnect()
        await asyncio.gather(task_a, task_b)

    async def test_handoff_abort_calls_force_release_and_bump_epoch_fencing_host_b(
        self,
        tmp_path: Path,
    ) -> None:
        hub, store, election, proxy, _ = _make_hub(
            tmp_path,
            promote_timeout_seconds=0.12,
        )
        claim_a = await store.claim("host-a", "127.0.0.1")
        ws_a, task_a, _ = await _connect_peer(hub, "host-a", session_token=claim_a.token)
        ws_b, task_b, _ = await _connect_peer(hub, "host-b")
        election.update_peer_metrics(
            "host-b", opt_in_host=True, java_ready=True, free_ram_mb=4096, free_disk_mb=4096
        )

        with patch.object(
            store,
            "force_release_and_bump_epoch",
            wraps=store.force_release_and_bump_epoch,
        ) as spy_bump:
            handoff_task = asyncio.create_task(
                hub.initiate_handoff(caller_is_admin=True, target_host_id="host-b")
            )
            await ws_a.wait_sent_type("handoff_drain")
            ws_a.push_json({"type": "handoff_ack", "phase": "DRAINING", "ok": True})
            await ws_a.wait_sent_type("handoff_flush")
            ws_a.push_json({"type": "handoff_ack", "phase": "FLUSHING", "ok": True, "rev": 11})

            await ws_b.wait_sent_type("promote")
            # Host B claims the lease (epoch 2), then hangs / never sends PROMOTING ack!
            late_claim_b = await store.claim("host-b", "127.0.0.2")
            assert late_claim_b.host_epoch == 2

            aborted = await asyncio.wait_for(handoff_task, timeout=2.0)

        assert spy_bump.call_count == 1
        assert aborted.phase == "ABORT"
        assert aborted.target_epoch == 3
        assert ("unregister_server", ("host-host-b-e2",)) in proxy.calls
        assert (await store.status()).is_locked is False
        assert await store.get_epoch() == 3

        # Late-starting Host B is permanently fenced by epoch bump (2 -> 3)!
        with pytest.raises(EpochStaleError) as stale:
            await store.run_if_active_host(late_claim_b.token, lambda: "bad", expected_epoch=2)
        assert stale.value.expected_epoch == 2
        assert stale.value.current_epoch == 3

        # Host B abort notice received & slot freed.
        assert (await ws_b.wait_sent_type("handoff_abort"))["current_epoch"] == 3
        assert hub.slot_allocator.get("host-host-b-e2") is None

        ws_a.push_disconnect()
        ws_b.push_disconnect()
        await asyncio.gather(task_a, task_b)

    async def test_handoff_aborts_immediately_on_target_disconnect(self, tmp_path: Path) -> None:
        hub, store, election, _, _ = _make_hub(tmp_path, promote_timeout_seconds=10.0)
        claim_a = await store.claim("host-a", "127.0.0.1")
        ws_a, task_a, _ = await _connect_peer(hub, "host-a", session_token=claim_a.token)
        ws_b, task_b, _ = await _connect_peer(hub, "host-b")
        election.update_peer_metrics(
            "host-b", opt_in_host=True, java_ready=True, free_ram_mb=4096, free_disk_mb=4096
        )

        handoff_task = asyncio.create_task(
            hub.initiate_handoff(caller_is_admin=True, target_host_id="host-b")
        )
        await ws_a.wait_sent_type("handoff_drain")
        ws_a.push_json({"type": "handoff_ack", "phase": "DRAINING", "ok": True})
        await ws_a.wait_sent_type("handoff_flush")
        ws_a.push_json({"type": "handoff_ack", "phase": "FLUSHING", "ok": True})
        await ws_b.wait_sent_type("promote")

        # Disconnect target mid-PROMOTING -> aborts fast without waiting 10s!
        ws_b.push_disconnect()
        aborted = await asyncio.wait_for(handoff_task, timeout=1.0)
        assert aborted.phase == "ABORT"
        assert await store.get_epoch() == 2

        ws_a.push_disconnect()
        await asyncio.gather(task_a, task_b)


class TestWsHubConsoleRelay:
    async def test_console_command_validation_relay_timeout_and_admin_channel(
        self,
        tmp_path: Path,
    ) -> None:
        hub, store, _, _, bus = _make_hub(tmp_path)

        # No active host -> ConsoleNoActiveHostError.
        with pytest.raises(ConsoleNoActiveHostError):
            await hub.send_console_command("list")

        # Invalid commands rejected via validate_console_command.
        with pytest.raises(ValueError):
            await hub.send_console_command("say hi\nstop")
        with pytest.raises(ValueError):
            await hub.send_console_command("x" * 513)

        claim = await store.claim("host-a", "127.0.0.1")
        ws_a, task_a, _ = await _connect_peer(hub, "host-a", session_token=claim.token)
        ws_p, task_p, _ = await _connect_peer(hub, "peer-observer")

        # Happy path relay + ANSI sanitization.
        cmd_task = asyncio.create_task(hub.send_console_command("list", actor="admin-1"))
        exec_frame = await ws_a.wait_sent_type("console_exec")
        assert exec_frame["command"] == "list"
        assert exec_frame["epoch"] == 1
        assert exec_frame["actor"] == "admin-1"

        ws_a.push_json(
            {
                "type": "console_result",
                "req_id": exec_frame["req_id"],
                "ok": True,
                "output": "\x1b[32mThere are 2 players online\x1b[0m\r\nAlice, Bob",
            }
        )
        output = await asyncio.wait_for(cmd_task, timeout=2.0)
        assert output == "There are 2 players online\nAlice, Bob"

        # Failed result -> ConsoleRelayError.
        fail_task = asyncio.create_task(hub.send_console_command("badcmd"))
        exec_fail = await ws_a.wait_sent_type("console_exec")
        ws_a.push_json(
            {
                "type": "console_result",
                "req_id": exec_fail["req_id"],
                "ok": False,
                "error": "Unknown command",
            }
        )
        with pytest.raises(ConsoleRelayError, match="Unknown command"):
            await asyncio.wait_for(fail_task, timeout=2.0)

        # Timeout -> ConsoleTimeoutError.
        with pytest.raises(ConsoleTimeoutError):
            await hub.send_console_command("slowcmd", timeout=0.05)

        # Console logs: active Host forwarded STRICTLY to channel="admin", Participant dropped!
        ws_a.push_json(
            {
                "type": "console_log",
                "stream": "stdout",
                "line": "\x1b[33m[Server thread/INFO]: Done!\x1b[0m",
            }
        )
        ws_p.push_json(
            {
                "type": "console_log",
                "stream": "stdout",
                "line": "spoofed-from-participant",
            }
        )
        await asyncio.sleep(0.05)

        console_events = bus.by_event("console_line")
        assert len(console_events) == 1
        assert console_events[0]["channel"] == "admin"
        assert console_events[0]["data"]["host_id"] == "host-a"
        assert console_events[0]["data"]["line"] == "[Server thread/INFO]: Done!"
        assert all(e["event"] != "console_line" for e in bus.events if e["channel"] == "world")

        # Stale socket epoch blocks console commands & logs.
        await store.seed_min_epoch(99)
        with pytest.raises(ConsoleNoActiveHostError, match="epoch"):
            await hub.send_console_command("list")

        ws_a.push_json({"type": "console_log", "stream": "stderr", "line": "stale-host-log"})
        await asyncio.sleep(0.05)
        assert len(bus.by_event("console_line")) == 1

        ws_a.push_disconnect()
        ws_p.push_disconnect()
        await asyncio.gather(task_a, task_p)

    async def test_console_output_64kib_defense_in_depth(self, tmp_path: Path) -> None:
        # Layer 1: Default 64 KiB WS frame cap closes oversized console_result with 1009.
        hub_strict, store_strict, *_ = _make_hub(tmp_path / "strict")
        claim1 = await store_strict.claim("host-a", "127.0.0.1")
        ws1, task1, _ = await _connect_peer(hub_strict, "host-a", session_token=claim1.token)
        cmd1 = asyncio.create_task(hub_strict.send_console_command("bigframe"))
        exec1 = await ws1.wait_sent_type("console_exec")
        ws1.push_text(
            json.dumps(
                {
                    "type": "console_result",
                    "req_id": exec1["req_id"],
                    "ok": True,
                    "output": "x" * 65_536,
                },
                ensure_ascii=False,
            )
        )
        with pytest.raises(ConsoleNoActiveHostError):
            await asyncio.wait_for(cmd1, timeout=2.0)
        await asyncio.wait_for(task1, timeout=2.0)
        assert ws1.close_code == WS_CLOSE_MESSAGE_TOO_BIG

        # Layer 2: Multi-byte UTF-8 output > 64 KiB rejected even with larger frame limit.
        hub_wide, store_wide, *_ = _make_hub(tmp_path / "wide", max_frame_bytes=262_144)
        claim2 = await store_wide.claim("host-a", "127.0.0.1")
        ws2, task2, _ = await _connect_peer(hub_wide, "host-a", session_token=claim2.token)
        cmd2 = asyncio.create_task(hub_wide.send_console_command("bigutf8"))
        exec2 = await ws2.wait_sent_type("console_exec")
        ws2.push_text(
            json.dumps(
                {
                    "type": "console_result",
                    "req_id": exec2["req_id"],
                    "ok": True,
                    "output": "é" * 40_000,  # 40k chars <= 65,536, 80,000 UTF-8 bytes > 64 KiB
                },
                ensure_ascii=False,
            )
        )
        with pytest.raises(ConsoleRelayError, match="64 KiB"):
            await asyncio.wait_for(cmd2, timeout=2.0)
        ws2.push_disconnect()
        await asyncio.wait_for(task2, timeout=2.0)


# ---------------------------------------------------------------------------
# 6. Wave 7B SessionStore & WsHub security hardening regression tests
# ---------------------------------------------------------------------------


class TestWave7FailoverHardening:
    async def test_session_store_update_timers_conditional_release_and_jti_match(
        self, tmp_path: Path
    ) -> None:
        now = [datetime.now(UTC)]
        tokens = TokenService("wave7-session-secret-0123456789abcdef")
        store = SessionStore(
            tmp_path / "meta",
            tokens,
            heartbeat_interval=10,
            lock_timeout=60,
            clock=lambda: now[0],
        )

        # Validation rejects invalid / boolean timers.
        with pytest.raises(ValueError):
            store.update_timers(heartbeat_interval=0)
        with pytest.raises(ValueError):
            store.update_timers(heartbeat_interval=60, lock_timeout=60)
        with pytest.raises(ValueError):
            store.update_timers(heartbeat_interval=True)

        store.update_timers(heartbeat_interval=15, lock_timeout=90)
        assert store.heartbeat_interval == 15
        assert store.lock_timeout == 90

        claim = await store.claim("host-a", "127.0.0.1")
        assert claim.heartbeat_interval == 15
        assert claim.lock_timeout == 90
        decoded = store.decode_token(claim.token)
        assert await store.matches_active_jti("host-a", decoded.jti, expected_epoch=1) is True
        assert await store.matches_active_jti("host-b", decoded.jti, expected_epoch=1) is False
        assert await store.matches_active_jti("host-a", "wrong-jti", expected_epoch=1) is False
        assert await store.matches_active_jti("host-a", decoded.jti, expected_epoch=2) is False
        detail = await store.get_active_session_detail()
        assert "jti" not in detail and "token_hash" not in detail

        # Non-matching expected_epoch / expected_host_id are strict no-ops.
        assert await store.force_release("race", expected_epoch=99) == 1
        assert await store.force_release("race", expected_host_id="host-other") == 1
        assert (await store.status()).is_locked is True

        assert await store.force_release_and_bump_epoch("race", expected_epoch=99) == 1
        assert await store.force_release_and_bump_epoch("race", expected_host_id="host-other") == 1
        assert (await store.status()).is_locked is True

        # Matching expected_epoch + expected_host_id releases & bumps atomically.
        assert (
            await store.force_release_and_bump_epoch(
                "admin", expected_epoch=1, expected_host_id="host-a"
            )
            == 2
        )
        assert (await store.status()).is_locked is False

        # Re-claim (epoch 3), expire, and verify sweep_expired_detail captures host + epoch.
        claim3 = await store.claim("host-c", "127.0.0.1")
        assert claim3.host_epoch == 3
        now[0] = now[0] + timedelta(seconds=95)
        expired, prev_host, epoch = await store.sweep_expired_detail()
        assert (expired, prev_host, epoch) == (True, "host-c", 3)

    async def test_ws_reauth_upgrade_demote_and_failure_close_4001(self, tmp_path: Path) -> None:
        from peerhost.server.rate_limit import RateLimiter

        limiter = RateLimiter(max_requests=2, window_seconds=60)
        hub, store, *_ = _make_hub(tmp_path, auth_failure_limiter=limiter)

        # Peer opens WS BEFORE claiming lease (CR-01 scenario) -> starts participant.
        ws_a, task_a, auth_ok = await _connect_peer(hub, "host-a")
        assert auth_ok["role"] == "participant"
        assert hub._connections["host-a"].is_host is False

        claim_a = await store.claim("host-a", "127.0.0.1")
        ws_a.push_json({"type": "reauth", "session_token": claim_a.token})
        reauth_ok = await ws_a.wait_sent_type("reauth_ok")
        assert reauth_ok == {"type": "reauth_ok", "epoch": 1}
        assert hub._connections["host-a"].is_host is True
        assert hub._connections["host-a"].host_epoch == 1
        assert hub._connections["host-a"].session_jti == store.decode_token(claim_a.token).jti

        # Remote console now works immediately over the re-authenticated socket!
        cmd_task = asyncio.create_task(hub.send_console_command("list"))
        exec_frame = await ws_a.wait_sent_type("console_exec")
        ws_a.push_json(
            {"type": "console_result", "req_id": exec_frame["req_id"], "ok": True, "output": "ok"}
        )
        assert await asyncio.wait_for(cmd_task, timeout=2.0) == "ok"

        # Another peer trying to reauth with host-a's token (subject mismatch) closes 4001!
        ws_evil, task_evil, _ = await _connect_peer(hub, "host-evil", client_host="198.51.100.9")
        ws_evil.push_json({"type": "reauth", "session_token": claim_a.token})
        await asyncio.wait_for(task_evil, timeout=2.0)
        assert ws_evil.close_code == WS_CLOSE_AUTH_FAILED

        # Malformed reauth frame closes 4001!
        ws_bad, task_bad, _ = await _connect_peer(hub, "host-bad", client_host="198.51.100.10")
        ws_bad.push_json({"type": "reauth", "extra": 1})
        await asyncio.wait_for(task_bad, timeout=2.0)
        assert ws_bad.close_code == WS_CLOSE_AUTH_FAILED

        # demote_host clears is_host, host_epoch, and session_jti.
        hub.demote_host("host-a", expected_epoch=1)
        assert hub._connections["host-a"].is_host is False
        assert hub._connections["host-a"].host_epoch is None
        assert hub._connections["host-a"].session_jti is None

        ws_a.push_disconnect()
        await asyncio.wait_for(task_a, timeout=2.0)

    async def test_handoff_refuses_to_promote_session_jti_none_and_checks_source_and_opt_out(
        self, tmp_path: Path
    ) -> None:
        head_rev = [12]
        hub, store, election, *_ = _make_hub(
            tmp_path, head_rev=head_rev, promote_timeout_seconds=0.15
        )

        # Un-reauthed host-a socket cannot initiate handoff (SEC-01).
        ws_a, task_a, _ = await _connect_peer(hub, "host-a")
        claim_a = await store.claim("host-a", "127.0.0.1")
        ws_b, task_b, _ = await _connect_peer(hub, "host-b")
        ws_optout, task_optout, _ = await _connect_peer(hub, "host-optout", opt_in_host=False)
        election.update_peer_metrics(
            "host-b", opt_in_host=True, java_ready=True, free_ram_mb=4096, free_disk_mb=4096
        )

        with pytest.raises(HandoffConflictError):
            await hub.initiate_handoff(caller_token=claim_a.token, target_host_id="host-b")

        # Upgrade host-a via reauth; explicit handoff to opt_in_host=False is rejected (SEC-30).
        ws_a.push_json({"type": "reauth", "session_token": claim_a.token})
        await ws_a.wait_sent_type("reauth_ok")
        with pytest.raises(HandoffConflictError, match="opted out"):
            await hub.initiate_handoff(caller_is_admin=True, target_host_id="host-optout")

        # Run handoff where target host-b claims via HTTP WITHOUT WS reauth (session_jti=None).
        ho_task = asyncio.create_task(
            hub.initiate_handoff(caller_token=claim_a.token, target_host_id="host-b")
        )
        await ws_a.wait_sent_type("handoff_drain")
        ws_a.push_json({"type": "handoff_ack", "phase": "DRAINING", "ok": True})
        await ws_a.wait_sent_type("handoff_flush")
        # Spoofed client flush_ack.rev=9999 must be ignored; server head_rev=12 wins.
        ws_a.push_json({"type": "handoff_ack", "phase": "FLUSHING", "ok": True, "rev": 9999})

        promote = await ws_b.wait_sent_type("promote")
        assert promote["target_rev"] == 12
        await store.claim("host-b", "127.0.0.2")
        ws_b.push_json({"type": "handoff_ack", "phase": "PROMOTING", "ok": True})

        res = await asyncio.wait_for(ho_task, timeout=2.0)
        assert res.phase == "COMPLETE"
        assert res.target_rev == 12
        # SEC-01: Squatter/un-reauthed socket with session_jti=None is NEVER promoted to is_host!
        assert hub._connections["host-b"].session_jti is None
        assert hub._connections["host-b"].is_host is False
        assert hub._connections["host-b"].host_epoch is None
        with pytest.raises(ConsoleNoActiveHostError):
            await hub.send_console_command("list")

        ws_a.push_disconnect()
        ws_b.push_disconnect()
        ws_optout.push_disconnect()
        await asyncio.gather(task_a, task_b, task_optout)

    async def test_ws_rejects_all_query_params_caps_and_preauth_failure_charging(
        self, tmp_path: Path
    ) -> None:
        from peerhost.server.rate_limit import RateLimiter

        # 1) Reject ALL query parameters (not just legacy secret allowlist) with close 1008.
        limiter = RateLimiter(max_requests=2, window_seconds=60)
        hub, store, *_ = _make_hub(
            tmp_path,
            auth_failure_limiter=limiter,
            max_connections=8,
            max_preauth_per_ip=4,
            max_postauth_per_ip=2,
            auth_timeout_seconds=1.0,
        )
        for param in ("foo", "session_token", "x-api-key", "admin_key", "debug"):
            ws_q = FakeWebSocket(query_params={param: "1"})
            await hub.handle_connection(ws_q)
            assert ws_q.accepted is False
            assert ws_q.close_code == WS_CLOSE_POLICY

        # 2) Oversized pre-auth frame + early unauth disconnect both charge auth_failure_limiter.
        ws_big = FakeWebSocket(client_host="203.0.113.5")
        ws_big.push_text("x" * 70_000)
        await hub.handle_connection(ws_big)
        assert ws_big.close_code == WS_CLOSE_MESSAGE_TOO_BIG

        ws_drop = FakeWebSocket(client_host="203.0.113.5")
        ws_drop.push_disconnect()
        await hub.handle_connection(ws_drop)

        # 3rd attempt from same IP is now rate-limited pre-accept (1013)!
        ws_blocked = FakeWebSocket(client_host="203.0.113.5")
        await hub.handle_connection(ws_blocked)
        assert ws_blocked.accepted is False
        assert ws_blocked.close_code == 1013

        # 3) Per-IP post-auth cap (=2) blocks 3rd peer from same IP, allowing Host self-replace.
        claim = await store.claim("p1", "198.51.100.7")
        ws1, t1, _ = await _connect_peer(
            hub, "p1", session_token=claim.token, client_host="198.51.100.7"
        )
        ws2, t2, _ = await _connect_peer(hub, "p2", client_host="198.51.100.7")
        ws3 = FakeWebSocket(client_host="198.51.100.7")
        ws3.push_json({"type": "auth", "host_id": "p3", "api_key": _TEST_API_KEY})
        await hub.handle_connection(ws3)
        assert ws3.close_code == 1013

        # Verified Host p1 self-replace still succeeds at post-auth cap!
        ws1_new, t1_new, _ = await _connect_peer(
            hub, "p1", session_token=claim.token, client_host="198.51.100.7"
        )
        await asyncio.wait_for(t1, timeout=2.0)
        assert ws1.close_code == WS_CLOSE_REPLACED

        # 4) Global pre-auth cap = max(4, 8 // 2) = 4 rejects 5th concurrent pre-auth socket.
        pending_ws: list[FakeWebSocket] = []
        pending_tasks: list[asyncio.Task[None]] = []
        for idx in range(4):
            w = FakeWebSocket(client_host=f"192.0.2.{idx + 1}")
            pending_ws.append(w)
            pending_tasks.append(asyncio.create_task(hub.handle_connection(w)))
        await asyncio.sleep(0.02)
        ws_extra = FakeWebSocket(client_host="192.0.2.99")
        await hub.handle_connection(ws_extra)
        assert ws_extra.accepted is False
        assert ws_extra.close_code == 1013

        for w in pending_ws:
            w.push_disconnect()
        ws1_new.push_disconnect()
        ws2.push_disconnect()
        await asyncio.gather(*pending_tasks, t1_new, t2)

    async def test_ws_randbits_ping_seq_and_unsolicited_pong_ignored(
        self, tmp_path: Path
    ) -> None:
        clock = [5000.0]
        hub, store, election, *_ = _make_hub(tmp_path, clock=clock)
        claim = await store.claim("host-a", "127.0.0.1")
        ws, task, _ = await _connect_peer(hub, "host-a", session_token=claim.token)

        seqs: list[int] = []
        for step in range(3):
            clock[0] = 5000.0 + step * 0.5
            await hub.run_heartbeat_tick()
            ping = await ws.wait_sent_type("ping")
            assert 0 <= ping["seq"] < (1 << 53)
            seqs.append(ping["seq"])
        assert len(set(seqs)) == 3
        assert seqs != [1, 2, 3]

        # Advance into suspect state; unsolicited pong with bogus seq MUST NOT clear suspect.
        clock[0] = 5002.6
        await hub.run_heartbeat_tick()
        assert hub._connections["host-a"].suspect is True
        prev_pong_at = hub._connections["host-a"].last_pong_at

        ws.push_json({"type": "pong", "seq": 999999999999, "epoch": 1, "last_synced_rev": 0})
        await asyncio.sleep(0.02)
        assert hub._connections["host-a"].suspect is True
        assert hub._connections["host-a"].last_pong_at == prev_pong_at

        # Valid solicited pong clears suspect and records RTT.
        clock[0] = 5002.65
        ws.push_json({"type": "pong", "seq": seqs[-1], "epoch": 1, "last_synced_rev": 0})
        await asyncio.sleep(0.02)
        assert hub._connections["host-a"].suspect is False
        assert hub._connections["host-a"].last_pong_at == 5002.65
        assert election.rank("host-a", 0)[0].rtt_ms >= 0.0

        ws.push_disconnect()
        await asyncio.wait_for(task, timeout=2.0)

    async def test_ws_standby_mode_console_cancel_dead_host_futures_and_revoked_jti(
        self, tmp_path: Path
    ) -> None:
        from peerhost.server.rate_limit import RateLimiter

        clock = [7000.0]
        limiter = RateLimiter(max_requests=1, window_seconds=60)
        hub, store, election, *_ = _make_hub(
            tmp_path, clock=clock, auth_failure_limiter=limiter
        )

        # standby_mode forwarded on auth and metrics (CR-13).
        ws_p = FakeWebSocket(client_host="198.51.100.20")
        ws_p.push_json(
            {
                "type": "auth",
                "host_id": "peer-warm",
                "api_key": _TEST_API_KEY,
                "opt_in_host": True,
                "java_ready": True,
                "standby_mode": "warm",
            }
        )
        tp = asyncio.create_task(hub.handle_connection(ws_p))
        await ws_p.wait_sent_type("auth_ok")
        assert election.get_peer_standby_mode("peer-warm") == "warm"

        ws_p.push_json(
            {
                "type": "metrics",
                "metrics": {
                    "opt_in_host": True,
                    "java_ready": True,
                    "ram_free_mb": 4096,
                    "ram_total_mb": 8192,
                    "disk_free_mb": 8192,
                    "upload_mbps": 50.0,
                    "uptime_seconds": 100.0,
                    "crash_count_recent": 0,
                    "standby_mode": "hot_paper",
                },
            }
        )
        await asyncio.sleep(0.02)
        assert election.get_peer_standby_mode("peer-warm") == "hot_paper"

        # Cancelled send_console_command cleans _pending_console (SEC-30).
        claim = await store.claim("host-a", "127.0.0.1")
        ws_a, ta, _ = await _connect_peer(hub, "host-a", session_token=claim.token)
        c_cancel = asyncio.create_task(hub.send_console_command("tps"))
        await ws_a.wait_sent_type("console_exec")
        assert len(hub._pending_console) == 1
        c_cancel.cancel()
        with pytest.raises(asyncio.CancelledError):
            await c_cancel
        assert len(hub._pending_console) == 0

        # Dead-host timeout (replaced=True) fails pending console future immediately (SEC-30).
        c_dead = asyncio.create_task(hub.send_console_command("list"))
        await ws_a.wait_sent_type("console_exec")
        clock[0] = 7010.0
        await hub.run_heartbeat_tick()
        with pytest.raises(ConsoleNoActiveHostError):
            await asyncio.wait_for(c_dead, timeout=2.0)
        await asyncio.wait_for(ta, timeout=2.0)

        # revoked_jti pre-check rejects throttled JWT without calling verify_active_host_claims.
        decoded = store.decode_token(claim.token)
        limiter.allow(f"revoked_jti:{decoded.jti}")
        ws_rev = FakeWebSocket(client_host="198.51.100.21")
        ws_rev.push_json(
            {
                "type": "auth",
                "host_id": "host-a",
                "api_key": _TEST_API_KEY,
                "session_token": claim.token,
            }
        )
        with patch.object(
            store, "verify_active_host_claims", side_effect=AssertionError("must not lock")
        ):
            await hub.handle_connection(ws_rev)
        assert ws_rev.close_code == WS_CLOSE_AUTH_FAILED

        ws_p.push_disconnect()
        await asyncio.wait_for(tp, timeout=2.0)


class TestDifferentialReviewFailoverRegressions:
    """Regression tests for DRS-01, DRS-02, DRS-04, DRS-06, DRA-07(c), and DRA-08."""

    async def test_drs01_phase1_and_phase2_abort_release_source_slot(
        self, tmp_path: Path
    ) -> None:
        hub, store, election, proxy, _ = _make_hub(
            tmp_path,
            drain_timeout_seconds=1.0,
            flush_timeout_seconds=1.0,
        )
        # Phase 1 (DRAINING) abort releases host-host-a-e1.
        claim1 = await store.claim("host-a", "127.0.0.1")
        slot1 = await hub.register_host_slot("host-a", claim1.host_epoch)
        ws_a, ta, _ = await _connect_peer(hub, "host-a", session_token=claim1.token)
        ws_b, tb, _ = await _connect_peer(hub, "host-b")
        election.update_peer_metrics(
            "host-b", opt_in_host=True, java_ready=True, free_ram_mb=4096, free_disk_mb=4096
        )

        h1 = asyncio.create_task(
            hub.initiate_handoff(caller_is_admin=True, target_host_id="host-b")
        )
        await ws_a.wait_sent_type("handoff_drain")
        ws_a.push_json({"type": "handoff_ack", "phase": "DRAINING", "ok": False, "error": "busy"})
        res1 = await asyncio.wait_for(h1, timeout=2.0)
        assert res1.phase == "ABORT"
        assert hub.slot_allocator.get(slot1.slot_name) is None
        assert ("unregister_server", (slot1.slot_name,)) in proxy.calls

        # Phase 2 (FLUSHING) abort releases host-host-a-e<epoch>.
        claim2 = await store.claim("host-a", "127.0.0.1")
        slot2 = await hub.register_host_slot("host-a", claim2.host_epoch)
        ws_a.push_json({"type": "reauth", "session_token": claim2.token})
        await ws_a.wait_sent_type("reauth_ok")

        h2 = asyncio.create_task(
            hub.initiate_handoff(caller_is_admin=True, target_host_id="host-b")
        )
        await ws_a.wait_sent_type("handoff_drain")
        ws_a.push_json({"type": "handoff_ack", "phase": "DRAINING", "ok": True})
        await ws_a.wait_sent_type("handoff_flush")
        ws_a.push_json({"type": "handoff_ack", "phase": "FLUSHING", "ok": False, "error": "io"})
        res2 = await asyncio.wait_for(h2, timeout=2.0)
        assert res2.phase == "ABORT"
        assert hub.slot_allocator.get(slot2.slot_name) is None
        assert ("unregister_server", (slot2.slot_name,)) in proxy.calls

        ws_a.push_disconnect()
        ws_b.push_disconnect()
        await asyncio.gather(ta, tb)

    async def test_drs01_phase3_epoch_drift_and_unexpected_owner_release_all_slots(
        self, tmp_path: Path
    ) -> None:
        hub, store, election, proxy, _ = _make_hub(tmp_path)
        claim_a = await store.claim("host-a", "127.0.0.1")
        await hub.register_host_slot("host-a", claim_a.host_epoch)
        ws_a, ta, _ = await _connect_peer(hub, "host-a", session_token=claim_a.token)
        ws_b, tb, _ = await _connect_peer(hub, "host-b")
        election.update_peer_metrics(
            "host-b", opt_in_host=True, java_ready=True, free_ram_mb=4096, free_disk_mb=4096
        )

        # Case 1: Target claims at drifted epoch (next_epoch_hint=2, actual=3).
        h1 = asyncio.create_task(
            hub.initiate_handoff(caller_is_admin=True, target_host_id="host-b")
        )
        await ws_a.wait_sent_type("handoff_drain")
        ws_a.push_json({"type": "handoff_ack", "phase": "DRAINING", "ok": True})
        await ws_a.wait_sent_type("handoff_flush")
        ws_a.push_json({"type": "handoff_ack", "phase": "FLUSHING", "ok": True})
        promote = await ws_b.wait_sent_type("promote")
        assert promote["expected_epoch"] == 2
        await store.force_release_and_bump_epoch("intervening")
        drifted_claim = await store.claim("host-b", "127.0.0.2")
        assert drifted_claim.host_epoch == 3
        drifted_slot = await hub.register_host_slot("host-b", drifted_claim.host_epoch)
        ws_b.push_json({"type": "handoff_ack", "phase": "PROMOTING", "ok": True})
        res1 = await asyncio.wait_for(h1, timeout=2.0)
        assert res1.phase == "ABORT"
        assert hub.slot_allocator.get(promote["slot_name"]) is None
        assert hub.slot_allocator.get(drifted_slot.slot_name) is None
        assert ("unregister_server", (drifted_slot.slot_name,)) in proxy.calls

        # Case 2: Unexpected owner claims during Phase 3.
        claim_a2 = await store.claim("host-a", "127.0.0.1")
        await hub.register_host_slot("host-a", claim_a2.host_epoch)
        ws_a.push_json({"type": "reauth", "session_token": claim_a2.token})
        await ws_a.wait_sent_type("reauth_ok")
        h2 = asyncio.create_task(
            hub.initiate_handoff(caller_is_admin=True, target_host_id="host-b")
        )
        await ws_a.wait_sent_type("handoff_drain")
        ws_a.push_json({"type": "handoff_ack", "phase": "DRAINING", "ok": True})
        await ws_a.wait_sent_type("handoff_flush")
        ws_a.push_json({"type": "handoff_ack", "phase": "FLUSHING", "ok": True})
        promote2 = await ws_b.wait_sent_type("promote")
        # F-01/F-16: Atomic handoff reservation blocks unauthorized sniping while active.
        with pytest.raises(SessionConflictError):
            await store.claim("host-c", "127.0.0.3")
        # Simulate reservation expiry to still verify DRS-01 fallback slot cleanup on ABORT.
        await store.clear_reservation()
        intruder_claim = await store.claim("host-c", "127.0.0.3")
        intruder_slot = await hub.register_host_slot("host-c", intruder_claim.host_epoch)
        ws_b.push_json({"type": "handoff_ack", "phase": "PROMOTING", "ok": True})
        res2 = await asyncio.wait_for(h2, timeout=2.0)
        assert res2.phase == "ABORT"
        assert hub.slot_allocator.get(promote2["slot_name"]) is None
        # CR-S-04: Scoped abort fencing preserves unrelated active host-c session & slot.
        assert hub.slot_allocator.get(intruder_slot.slot_name) is not None
        assert ("unregister_server", (intruder_slot.slot_name,)) not in proxy.calls

        ws_a.push_disconnect()
        ws_b.push_disconnect()
        await asyncio.gather(ta, tb)

    async def test_drs02_phase4_lease_loss_aborts_and_returns_players_to_limbo(
        self, tmp_path: Path
    ) -> None:
        hub, store, election, proxy, _ = _make_hub(tmp_path)
        claim_a = await store.claim("host-a", "127.0.0.1")
        ws_a, ta, _ = await _connect_peer(hub, "host-a", session_token=claim_a.token)
        ws_b, tb, _ = await _connect_peer(hub, "host-b")
        election.update_peer_metrics(
            "host-b", opt_in_host=True, java_ready=True, free_ram_mb=4096, free_disk_mb=4096
        )

        orig_move = proxy.move_all_to_server
        released_during_transfer = False

        async def _drop_lease_during_target_move(server_name: str) -> None:
            nonlocal released_during_transfer
            await orig_move(server_name)
            if server_name.startswith("host-host-b-") and not released_during_transfer:
                released_during_transfer = True
                await store.force_release("expired_mid_transfer")

        with patch.object(proxy, "move_all_to_server", side_effect=_drop_lease_during_target_move):
            h_task = asyncio.create_task(
                hub.initiate_handoff(caller_is_admin=True, target_host_id="host-b")
            )
            await ws_a.wait_sent_type("handoff_drain")
            ws_a.push_json({"type": "handoff_ack", "phase": "DRAINING", "ok": True})
            await ws_a.wait_sent_type("handoff_flush")
            ws_a.push_json({"type": "handoff_ack", "phase": "FLUSHING", "ok": True})
            promote = await ws_b.wait_sent_type("promote")
            claim_b = await store.claim("host-b", "127.0.0.2")
            assert claim_b.host_epoch == 2
            ws_b.push_json({"type": "handoff_ack", "phase": "PROMOTING", "ok": True})
            res = await asyncio.wait_for(h_task, timeout=2.0)

        assert res.phase == "ABORT"
        assert hub.slot_allocator.get(promote["slot_name"]) is None
        move_targets = [args[0] for name, args in proxy.calls if name == "move_all_to_server"]
        assert move_targets[-1] == "limbo"
        await ws_b.wait_sent_type("handoff_abort")
        assert all(m.get("type") != "handoff_complete" for m in ws_b.sent_history)

        ws_a.push_disconnect()
        ws_b.push_disconnect()
        await asyncio.gather(ta, tb)

    async def test_drs02_phase5_serializes_with_auth_lock_and_respects_demote(
        self, tmp_path: Path
    ) -> None:
        hub, store, election, _, _ = _make_hub(tmp_path)
        claim_a = await store.claim("host-a", "127.0.0.1")
        ws_a, ta, _ = await _connect_peer(hub, "host-a", session_token=claim_a.token)
        ws_b, tb, _ = await _connect_peer(hub, "host-b")
        election.update_peer_metrics(
            "host-b", opt_in_host=True, java_ready=True, free_ram_mb=4096, free_disk_mb=4096
        )

        orig_matches = store.matches_active_jti
        auth_lock_held = False

        async def _demote_mid_matches(
            host_id: str, jti: str, *, expected_epoch: int | None = None
        ) -> bool:
            nonlocal auth_lock_held
            auth_lock_held = hub._auth_lock.locked()
            ok = await orig_matches(host_id, jti, expected_epoch=expected_epoch)
            # Simulate synchronous demote_host() firing while matches_active_jti awaited.
            hub.demote_host(host_id, expected_epoch=expected_epoch)
            return ok

        with patch.object(store, "matches_active_jti", side_effect=_demote_mid_matches):
            h_task = asyncio.create_task(
                hub.initiate_handoff(caller_is_admin=True, target_host_id="host-b")
            )
            await ws_a.wait_sent_type("handoff_drain")
            ws_a.push_json({"type": "handoff_ack", "phase": "DRAINING", "ok": True})
            await ws_a.wait_sent_type("handoff_flush")
            ws_a.push_json({"type": "handoff_ack", "phase": "FLUSHING", "ok": True})
            await ws_b.wait_sent_type("promote")
            claim_b = await store.claim("host-b", "127.0.0.2")
            ws_b.push_json({"type": "reauth", "session_token": claim_b.token})
            await ws_b.wait_sent_type("reauth_ok")
            ws_b.push_json({"type": "handoff_ack", "phase": "PROMOTING", "ok": True})
            res = await asyncio.wait_for(h_task, timeout=2.0)

        assert res.phase == "COMPLETE"
        assert auth_lock_held is True
        # Phase 5 must NOT resurrect is_host=True after demote_host() cleared session_jti.
        assert hub._connections["host-b"].is_host is False

        ws_a.push_disconnect()
        ws_b.push_disconnect()
        await asyncio.gather(ta, tb)

    async def test_drs04_record_synced_rev_is_monotonic(self) -> None:
        election = StandbyElection()
        election.register_peer("peer-a", opt_in_host=True, java_ready=True)
        election.record_synced_rev("peer-a", 12)
        election.record_synced_rev("peer-a", 3)
        ranked = {e.host_id: e for e in election.rank(None, head_rev=12)}
        assert ranked["peer-a"].last_synced_rev == 12
        election.record_synced_rev("peer-a", 15)
        ranked2 = {e.host_id: e for e in election.rank(None, head_rev=15)}
        assert ranked2["peer-a"].last_synced_rev == 15

    async def test_drs06_assert_token_not_wall_expired_exact_boundary(self) -> None:
        from datetime import UTC, datetime

        from peerhost.server.auth import VerifiedToken

        fixed_now = datetime(2026, 12, 8, 12, 0, 0, tzinfo=UTC)
        exact_exp = int(fixed_now.timestamp())
        claims = VerifiedToken(
            subject="host-a",
            jti="jti-boundary",
            issued_at=exact_exp - 60,
            expires_at=exact_exp,
            epoch=1,
        )

        class _FrozenDatetime(datetime):
            @classmethod
            def now(cls, tz: object = None) -> datetime:
                return fixed_now

        with (
            patch("peerhost.server.session_store.datetime", _FrozenDatetime),
            pytest.raises(SessionUnauthorizedError),
        ):
            SessionStore._assert_token_not_wall_expired(claims)

        # Strictly before expiry passes.
        future_claims = VerifiedToken(
            subject="host-a",
            jti="jti-valid",
            issued_at=exact_exp - 60,
            expires_at=exact_exp + 1,
            epoch=1,
        )
        with patch("peerhost.server.session_store.datetime", _FrozenDatetime):
            SessionStore._assert_token_not_wall_expired(future_claims)

    async def test_dra07c_dead_host_promote_slot_hint_and_dra08_metrics_throttle(
        self, tmp_path: Path
    ) -> None:
        clock = [1000.0]
        hub, store, _, _, bus = _make_hub(
            tmp_path,
            clock=clock,
            dead_seconds=5.0,
            suspect_seconds=2.5,
        )
        ws_b, tb, _ = await _connect_peer(hub, "host-b")

        # DRA-08: Rapid metrics frames update in-memory state but throttle standby_ranked SSE.
        base_metrics = {
            "opt_in_host": True,
            "java_ready": True,
            "ram_free_mb": 4096,
            "ram_total_mb": 8192,
            "disk_free_mb": 8192,
            "upload_mbps": 50.0,
            "uptime_seconds": 100.0,
            "crash_count_recent": 0,
        }
        before = sum(1 for e in bus.events if e["event"] == "standby_ranked")
        ws_b.push_json({"type": "metrics", "metrics": base_metrics})
        ws_b.push_json({"type": "metrics", "metrics": {**base_metrics, "ram_free_mb": 6144}})
        ws_b.push_json({"type": "metrics", "metrics": {**base_metrics, "ram_free_mb": 7168}})
        await asyncio.sleep(0.05)
        after_burst = sum(1 for e in bus.events if e["event"] == "standby_ranked")
        assert after_burst - before == 1

        # Advance clock past 1.5s throttle -> next metrics frame publishes again.
        clock[0] = 1002.0
        ws_b.push_json({"type": "metrics", "metrics": {**base_metrics, "ram_free_mb": 7500}})
        await asyncio.sleep(0.05)
        after_window = sum(1 for e in bus.events if e["event"] == "standby_ranked")
        assert after_window - after_burst == 1

        # DRA-07(c): Dead-host failover promote includes slot_port & slot_name without leaking slot.
        claim_a = await store.claim("host-a", "127.0.0.1")
        ws_a, ta, _ = await _connect_peer(hub, "host-a", session_token=claim_a.token)
        await hub.run_heartbeat_tick()
        ping_b = await ws_b.wait_sent_type("ping")
        clock[0] = 1006.0
        ws_b.push_json({"type": "pong", "seq": ping_b["seq"], "epoch": 1, "last_synced_rev": 0})
        await asyncio.sleep(0.02)
        clock[0] = 1008.0
        await hub.run_heartbeat_tick()
        promote = await ws_b.wait_sent_type("promote")
        assert promote["reason"] == "failover"
        assert promote["expected_epoch"] == 2
        assert promote["slot_name"] == "host-host-b-e2"
        assert promote["slot_port"] == hub.slot_allocator.base_port + 2
        assert hub.slot_allocator.get("host-host-b-e2") is None

        ws_b.push_disconnect()
        await asyncio.gather(ta, tb)

    async def test_bug_v3_13_and_qa_05_handoff_no_duplicate_register_and_keeps_is_host(
        self, tmp_path: Path
    ) -> None:
        """BUG-V3-13 + QA-05: Handoff succeeds with pre-registered slot & keeps is_host."""
        proxy = RecordingProxy(
            players=[ProxyPlayer(id="p1", username="Alex", server="host-host-a-e1", ping_ms=10)]
        )
        hub, store, election, proxy, _ = _make_hub(tmp_path, proxy=proxy, head_rev=[7])
        claim_a = await store.claim("host-a", "127.0.0.1")
        await hub.register_host_slot("host-a", claim_a.host_epoch)

        ws_a, task_a, _ = await _connect_peer(hub, "host-a", session_token=claim_a.token)
        ws_b, task_b, _ = await _connect_peer(hub, "host-b")
        election.update_peer_metrics(
            "host-b", opt_in_host=True, java_ready=True, free_ram_mb=4096, free_disk_mb=4096
        )

        ho_task = asyncio.create_task(
            hub.initiate_handoff(caller_token=claim_a.token, expected_epoch=1, reason="bug13")
        )
        await ws_a.wait_sent_type("handoff_drain")
        ws_a.push_json({"type": "handoff_ack", "phase": "DRAINING", "ok": True})
        await ws_a.wait_sent_type("handoff_flush")
        ws_a.push_json({"type": "handoff_ack", "phase": "FLUSHING", "ok": True})
        await ws_b.wait_sent_type("promote")

        # Simulate real POST /world/session (api/session.py:98) registering target slot BEFORE ack!
        claim_b = await store.claim("host-b", "127.0.0.2")
        assert claim_b.host_epoch == 2
        await hub.register_host_slot("host-b", claim_b.host_epoch)
        ws_b.push_json({"type": "reauth", "session_token": claim_b.token})
        assert await ws_b.wait_sent_type("reauth_ok") == {"type": "reauth_ok", "epoch": 2}
        ws_b.push_json({"type": "handoff_ack", "phase": "PROMOTING", "ok": True})

        res = await asyncio.wait_for(ho_task, timeout=2.0)
        assert res.phase == "COMPLETE", res
        reg_b_calls = [
            args
            for fn, args in proxy.calls
            if fn == "register_server" and args[0] == "host-host-b-e2"
        ]
        assert len(reg_b_calls) == 1
        assert proxy.players[0].server == "host-host-b-e2"

        # QA-05: Target Host B remains is_host=True and immediately accepts console commands!
        assert hub._connections["host-b"].is_host is True
        assert hub._connections["host-b"].host_epoch == 2
        cmd_task = asyncio.create_task(hub.send_console_command("list"))
        exec_frame = await ws_b.wait_sent_type("console_exec")
        ws_b.push_json(
            {"type": "console_result", "req_id": exec_frame["req_id"], "ok": True, "output": "ok"}
        )
        assert await asyncio.wait_for(cmd_task, timeout=2.0) == "ok"

        ws_a.push_disconnect()
        ws_b.push_disconnect()
        await asyncio.gather(task_a, task_b)

    async def test_bug_v3_17_dead_host_limbo_timeout_logs_repr_not_blank(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        """BUG-V3-17: Empty-message TimeoutError in _handle_host_dead logs repr, not blank %s."""
        import logging

        hub, store, _, proxy, _ = _make_hub(tmp_path)
        claim_a = await store.claim("host-a", "127.0.0.1")
        await hub.register_host_slot("host-a", claim_a.host_epoch)

        async def _timeout_move(_srv: str) -> int:
            raise TimeoutError()

        with (
            patch.object(proxy, "move_all_to_server", side_effect=_timeout_move),
            caplog.at_level(logging.WARNING, logger="peerhost.server.ws_hub"),
        ):
            ok = await hub._handle_host_dead("host-a", claim_a.host_epoch, reason="ws_timeout")

        assert ok is True
        failover_logs = [
            rec.getMessage()
            for rec in caplog.records
            if "failed during failover:" in rec.getMessage()
        ]
        assert len(failover_logs) == 1
        assert "TimeoutError" in failover_logs[0]

    async def test_bug_v3_01_probe_tcp_backend_ready_refused_and_ssrf_rejected(self) -> None:
        """BUG-V3-01: probe_tcp_backend checks loopback TCP readiness and enforces NV-03."""
        from peerhost.server.proxy import probe_tcp_backend

        async def _noop_client(
            _reader: asyncio.StreamReader, writer: asyncio.StreamWriter
        ) -> None:
            writer.close()
            await writer.wait_closed()

        srv = await asyncio.start_server(_noop_client, "127.0.0.1", 0)
        port = srv.sockets[0].getsockname()[1]
        try:
            assert await probe_tcp_backend(f"127.0.0.1:{port}", timeout=0.5) is True
        finally:
            srv.close()
            await srv.wait_closed()

        assert await probe_tcp_backend(f"127.0.0.1:{port}", timeout=0.2) is False
        with pytest.raises(ValueError, match="loopback"):
            await probe_tcp_backend("192.168.1.50:25565", timeout=0.2)

    async def test_bug_v3_01_limbo_drain_cold_join_wake_crash_failover_and_handoff_guard(
        self, tmp_path: Path
    ) -> None:
        """BUG-V3-01: Drain limbo -> active Host on cold join, wake, and crash failover."""
        from peerhost.server.event_bus import EventBus
        from peerhost.server.proxy import ProxyServer
        from peerhost.shared.protocol import HandoffStateResponse

        now = [100.0]
        probe_ready = [True]
        probe_calls: list[str] = []

        async def _fake_probe(addr: str) -> bool:
            probe_calls.append(addr)
            return probe_ready[0]

        class _GateLikeProxy(RecordingProxy):
            async def list_servers(self) -> list[ProxyServer]:
                self.calls.append(("list_servers", ()))
                counts: dict[str, int] = {"limbo": 0}
                for name in self.servers:
                    counts[name] = 0
                for p in self.players:
                    counts[p.server] = counts.get(p.server, 0) + 1
                result = [ProxyServer("limbo", "127.0.0.1:25566", counts["limbo"])]
                for name, addr in self.servers.items():
                    result.append(ProxyServer(name, addr, counts.get(name, 0)))
                return result

        proxy = _GateLikeProxy(
            players=[
                ProxyPlayer("u-alice", "Alice", "limbo", 10),
                ProxyPlayer("u-bob", "Bob", "host-host-1-e1", 12),
            ]
        )
        store = SessionStore(tmp_path / "meta", TokenService(_TEST_SECRET))
        hub = WsHub(
            store,
            StandbyElection(),
            proxy=proxy,
            event_bus=EventBus(),
            clock=lambda: now[0],
            backend_probe=_fake_probe,
            limbo_drain_interval_seconds=1.0,
            limbo_drain_max_backoff_seconds=4.0,
        )

        # (a) Cold join while Host 1 is active and ready.
        claim1 = await store.claim("host-1", "127.0.0.1")
        slot1 = await hub.register_host_slot("host-1", claim1.host_epoch)
        moved = await hub.run_limbo_drain_tick()
        assert moved == 1
        assert probe_calls == [slot1.address]
        assert {p.id: p.server for p in proxy.players} == {
            "u-alice": slot1.slot_name,
            "u-bob": slot1.slot_name,
        }

        # Limbo now empty -> zero probe or move_all calls.
        now[0] += 2.0
        probe_calls.clear()
        proxy.calls.clear()
        assert await hub.run_limbo_drain_tick() == 0
        assert probe_calls == []
        assert not any(fn == "move_all_to_server" for fn, _ in proxy.calls)

        # (b) Standby->wake: backend not ready -> backs off, zero move_all spam, drains once ready.
        proxy.players.append(ProxyPlayer("u-charlie", "Charlie", "limbo", 20))
        probe_ready[0] = False
        assert await hub.run_limbo_drain_tick() == 0
        assert len(probe_calls) == 1
        assert not any(fn == "move_all_to_server" for fn, _ in proxy.calls)

        # Immediate tick within 1s backoff is skipped without re-probing.
        now[0] += 0.5
        assert await hub.run_limbo_drain_tick() == 0
        assert len(probe_calls) == 1

        # Advance past backoff; backend comes online -> Charlie routed automatically.
        now[0] += 1.0
        probe_ready[0] = True
        moved_wake = await hub.run_limbo_drain_tick()
        assert moved_wake == 1
        assert {p.id: p.server for p in proxy.players}["u-charlie"] == slot1.slot_name

        # (d) Active /handoff guard: NEVER fights DRAINING/FLUSHING moving players to limbo!
        proxy.players = [ProxyPlayer("u-alice", "Alice", "limbo", 10)]
        now[0] += 5.0
        hub._handoff_state = HandoffStateResponse(phase="DRAINING", source_host_id="host-1")
        probe_calls.clear()
        proxy.calls.clear()
        assert await hub.run_limbo_drain_tick() == 0
        assert probe_calls == []
        assert not any(fn == "move_all_to_server" for fn, _ in proxy.calls)
        hub._handoff_state = HandoffStateResponse(phase="IDLE")

        # (c) Crash failover: dead Host 1 rescues players to limbo; Host 2 claims & drains them!
        proxy.players = [
            ProxyPlayer("u-alice", "Alice", slot1.slot_name, 10),
            ProxyPlayer("u-bob", "Bob", slot1.slot_name, 12),
        ]
        assert await hub._handle_host_dead("host-1", claim1.host_epoch, reason="ws_timeout") is True
        assert all(p.server == "limbo" for p in proxy.players)
        now[0] += 10.0
        assert await hub.run_limbo_drain_tick() == 0  # No active host slot yet

        claim2 = await store.claim("host-2", "127.0.0.2")
        slot2 = await hub.register_host_slot("host-2", claim2.host_epoch)
        moved_failover = await hub.run_limbo_drain_tick()
        assert moved_failover == 2
        assert all(p.server == slot2.slot_name for p in proxy.players)

        # (e) Bounce backoff: after limbo drains cleanly, a bouncing player backs off 1s -> 2s.
        # First confirm limbo is empty so bounce streak starts cleanly at 0.
        now[0] += 10.0
        assert await hub.run_limbo_drain_tick() == 0

        async def _bouncing_move(_target: str) -> int:
            proxy.calls.append(("move_all_to_server", (_target,)))
            return 1  # Reported moved, but player bounces right back to limbo!

        proxy.players = [ProxyPlayer("u-banned", "Banned", "limbo", 15)]
        with patch.object(proxy, "move_all_to_server", side_effect=_bouncing_move):
            assert await hub.run_limbo_drain_tick() == 1  # attempt 1 -> 1s cooldown
            now[0] += 0.5
            assert await hub.run_limbo_drain_tick() == 0  # throttled
            now[0] += 0.6  # t+1.1s -> attempt 2 -> 2s cooldown
            assert await hub.run_limbo_drain_tick() == 1
            now[0] += 1.5  # still inside 2s backoff!
            assert await hub.run_limbo_drain_tick() == 0
            now[0] += 0.6  # past 2s backoff -> attempt 3
            assert await hub.run_limbo_drain_tick() == 1

    async def test_bug_v3_01_limbo_drain_background_loop_routes_with_real_tcp_listener(
        self, tmp_path: Path
    ) -> None:
        """BUG-V3-01: Live background loop routes limbo player once loopback TCP binds."""
        from peerhost.server.event_bus import EventBus
        from peerhost.server.proxy import ProxyServer

        class _LiveGateProxy(RecordingProxy):
            async def list_servers(self) -> list[ProxyServer]:
                counts: dict[str, int] = {"limbo": 0}
                for name in self.servers:
                    counts[name] = 0
                for p in self.players:
                    counts[p.server] = counts.get(p.server, 0) + 1
                out = [ProxyServer("limbo", "127.0.0.1:25566", counts["limbo"])]
                for name, addr in self.servers.items():
                    out.append(ProxyServer(name, addr, counts.get(name, 0)))
                return out

        async def _accept_and_close(
            _reader: asyncio.StreamReader, writer: asyncio.StreamWriter
        ) -> None:
            writer.close()
            await writer.wait_closed()

        srv = await asyncio.start_server(_accept_and_close, "127.0.0.1", 0)
        listen_port = srv.sockets[0].getsockname()[1]
        proxy = _LiveGateProxy(players=[ProxyPlayer("u-1", "Steve", "limbo", 8)])
        store = SessionStore(tmp_path / "meta", TokenService(_TEST_SECRET))
        allocator = SlotAllocator(base_port=listen_port, pool_size=1)
        hub = WsHub(
            store,
            StandbyElection(),
            proxy=proxy,
            event_bus=EventBus(),
            slot_allocator=allocator,
            limbo_drain_interval_seconds=0.05,
            limbo_drain_max_backoff_seconds=0.2,
        )
        try:
            await hub.start()
            claim = await store.claim("host-live", "127.0.0.1")
            slot = await hub.register_host_slot("host-live", claim.host_epoch)
            assert slot.port == listen_port

            deadline = asyncio.get_running_loop().time() + 2.0
            while proxy.players[0].server != slot.slot_name:
                if asyncio.get_running_loop().time() > deadline:
                    pytest.fail(f"Player stayed in {proxy.players[0].server!r}")
                await asyncio.sleep(0.02)
            assert proxy.players[0].server == slot.slot_name
        finally:
            await hub.stop()
            srv.close()
            await srv.wait_closed()

    async def test_bug_v3_01_limbo_drain_recovers_active_slot_after_coordinator_restart(
        self, tmp_path: Path
    ) -> None:
        """BUG-V3-01 (#79): Coordinator restart restores active slot from Gate ListServers."""
        from peerhost.server.event_bus import EventBus
        from peerhost.server.proxy import ProxyServer

        class _RestartedGateProxy(RecordingProxy):
            async def list_servers(self) -> list[ProxyServer]:
                self.calls.append(("list_servers", ()))
                counts: dict[str, int] = {"limbo": 0}
                for name in self.servers:
                    counts[name] = 0
                for p in self.players:
                    counts[p.server] = counts.get(p.server, 0) + 1
                out = [ProxyServer("limbo", "127.0.0.1:25566", counts["limbo"])]
                for name, addr in self.servers.items():
                    out.append(ProxyServer(name, addr, counts.get(name, 0)))
                return out

        store = SessionStore(tmp_path / "meta", TokenService(_TEST_SECRET))
        claim = await store.claim("host-surviving", "127.0.0.1")
        assert claim.host_epoch == 1
        # Simulate Gate still having the slot registered from BEFORE Coordinator restarted!
        proxy = _RestartedGateProxy(players=[ProxyPlayer("u-1", "Alex", "limbo", 12)])
        proxy.servers["host-host-surviving-e1"] = "127.0.0.1:25607"

        probed: list[str] = []

        async def _probe_ok(addr: str) -> bool:
            probed.append(addr)
            return True

        # Fresh WsHub after restart: _active_host_slot starts as None!
        hub = WsHub(
            store,
            StandbyElection(),
            proxy=proxy,
            event_bus=EventBus(),
            backend_probe=_probe_ok,
        )
        assert hub._active_host_slot is None

        moved = await hub.run_limbo_drain_tick()
        assert moved == 1
        assert probed == ["127.0.0.1:25607"]
        assert proxy.players[0].server == "host-host-surviving-e1"
        assert hub._active_host_slot is not None
        assert hub._active_host_slot.slot_name == "host-host-surviving-e1"
        assert hub._active_host_slot.port == 25607
        # SEC-R1-03: SlotAllocator is also synchronized for /internal/frps/hook lookups!
        assert hub.slot_allocator.get("host-host-surviving-e1") == hub._active_host_slot
        assert hub.slot_allocator.get_by_port(25607) == hub._active_host_slot

    async def test_sec_r1_03_recover_active_host_slot_rejects_port_outside_slot_pool(
        self, tmp_path: Path
    ) -> None:
        """FIX-R1-05 (SEC-R1-03): Reject out-of-pool loopback ports during restart recovery."""
        from peerhost.server.event_bus import EventBus
        from peerhost.server.proxy import ProxyServer

        class _MaliciousGateProxy(RecordingProxy):
            async def list_servers(self) -> list[ProxyServer]:
                return [
                    ProxyServer("limbo", "127.0.0.1:25566", 1),
                    # Out-of-pool local service port (8080 outside 25600..25631)!
                    ProxyServer("host-host-a-e1", "127.0.0.1:8080", 0),
                ]

        store = SessionStore(tmp_path / "meta", TokenService(_TEST_SECRET))
        await store.claim("host-a", "127.0.0.1")
        proxy = _MaliciousGateProxy(players=[ProxyPlayer("u-1", "Alice", "limbo", 10)])
        probed: list[str] = []

        async def _probe_trap(addr: str) -> bool:
            probed.append(addr)
            return True

        hub = WsHub(
            store,
            StandbyElection(),
            proxy=proxy,
            event_bus=EventBus(),
            backend_probe=_probe_trap,
        )
        moved = await hub.run_limbo_drain_tick()
        assert moved == 0
        assert probed == []
        assert hub._active_host_slot is None
        assert hub.slot_allocator.get("host-host-a-e1") is None
        assert hub.slot_allocator.get_by_port(8080) is None
