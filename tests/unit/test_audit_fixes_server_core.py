"""Regression tests for v3 security hardening & server-core audit fixes (Fixer 2).

Covers all 12 server-core / auth / WS hub / session / EventBus / Admin API / setup items:
- ``SRV-01``: ``/internal/frps/hook`` forwarded-header rejection, fail-closed empty secret,
  non-empty ``proxy_name``, per-IP rate limiting, caller ``metas``/``user`` identity binding,
  Caddy ``/internal/*`` block, and deterministic ``PEERHOST_FRPS_HOOK_SECRET`` emission.
- ``SRV-04``: WS ``_total_connections`` atomic accounting before async ``phk_`` verification,
  bounded per-IP/global pre-auth caps for ``upgrade_authed=True``, and ``4009`` loop throttling.
- ``CR-S-02``: ``SlotAllocator`` 32-port pool leak prevention via inline expiry capture
  (``_pending_expired`` / ``drain_expired_sessions``) and ``WsHub.reconcile_stale_slots``.
- ``CR-S-04``: Atomic ``SessionStore.force_release_checked()`` and strictly scoped
  ``WsHub._abort_handoff_and_fence()`` never evicting or fencing an unrelated active Host.
- ``CR-S-01``: Per-chunk idle & total timeouts (HTTP 408) on chunked/addon admin uploads and
  ``bypass_semaphore=True`` when committing admin snapshots under ``maintenance_lock``.
- ``CR-S-03`` & ``DR-C-06``: 8 MiB snapshot commit body limit, 256 KiB client-logs body limit,
  streaming ``admin_download_file`` via ``stream_snapshot_file_chunks``, streaming 4 KiB
  ``_build_single_file_snapshot_spec`` without ``Path.read_bytes``, and batched streaming
  ``admin_export_client_logs``.
- ``SRV-05``: Never trusting Host-writable ``usercache.json`` for ``ops``/``whitelist``/
  ``banned-players`` UUID resolution in online/proxy mode.
- ``SRV-08``: IPv6 ``/64`` normalization across ``EventBus`` (+ ``max_per_peer=4`` cap),
  ``WsHub`` (``_postauth_by_ip`` & ``_handle_reauth``), ``DELETE /world/session``, and
  ``POST /admin/api/console/command``.
- ``SRV-07``: ``revoked_jti_limiter`` isolation across all ``api/session.py`` routes.
- ``SRV-09``: Consecutive unlocked Admin snapshot triggers preserving v3-only mutable world files.
- ``SRV-13``: ``EventBus`` ``disconnect_peer`` / ``disconnect_session`` / ``expires_at`` closure,
  ``admin_rotate_peer`` active-host fencing + WS/SSE disconnect + ``reactivated_from_revoked``,
  ``admin_revoke_peer`` SSE disconnect, and ``admin_logout`` Admin SSE termination.
- ``CR-S-05``: ``StandbyElection.record_synced_rev`` ignoring untracked synthetic IDs and
  preserving connected peers over disconnected cache entries during LRU trimming.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import hmac
import json
import os
import time
import uuid
from collections.abc import AsyncIterator, Iterator, Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from peerhost.server.api import admin as admin_api
from peerhost.server.app import (
    _CLIENT_LOGS_BODY_LIMIT_BYTES,
    _SNAPSHOT_COMMIT_BODY_LIMIT_BYTES,
    _resolve_body_limit,
    create_app,
)
from peerhost.server.auth import TokenService
from peerhost.server.config import ServerSettings
from peerhost.server.election import StandbyElection
from peerhost.server.event_bus import (
    DEFAULT_MAX_SUBSCRIBERS_PER_PEER,
    EventBus,
    EventBusCapacityError,
)
from peerhost.server.peer_registry import PeerRegistryStore
from peerhost.server.proxy import NullProxyAdapter, ProxyPlayer, SlotAllocator
from peerhost.server.rate_limit import RateLimiter, normalize_rate_limit_ip
from peerhost.server.session_store import SessionConflictError, SessionStore
from peerhost.server.snapshot_store import (
    BlobTooLargeError,
    InvalidBlobHashError,
    SnapshotStore,
    encode_blob_batch,
)
from peerhost.server.ws_hub import (
    WS_CLOSE_DUPLICATE_HOST,
    WsHub,
)
from peerhost.setup.models import GeneratedSecrets, SetupPlan
from peerhost.setup.render import build_env_map, render_caddyfile, render_env_file
from peerhost.shared.files import blake3_bytes
from peerhost.shared.protocol import (
    ROUTE_ADMIN_API_PREFIX,
    ROUTE_WORLD_CLIENT_LOGS,
    ROUTE_WORLD_SNAPSHOTS,
    SnapshotFileSpec,
)

_SECRET_KEY = "s" * 40
_API_KEY = "k" * 40
_ADMIN_KEY = "a" * 40
_HOOK_SECRET = "h" * 40


def _make_settings(tmp_path: Path, **overrides: Any) -> ServerSettings:
    defaults: dict[str, Any] = {
        "secret_key": _SECRET_KEY,
        "api_key": _API_KEY,
        "admin_key": _ADMIN_KEY,
        "require_api_key": True,
        "allow_anonymous_read": False,
        "world_dir": tmp_path / "world",
        "meta_dir": tmp_path / "meta",
        "proxy_enabled": False,
        "gate_api_url": "",
        "frps_hook_secret": _HOOK_SECRET,
        "rate_limit_requests": 200,
        "rate_limit_window_seconds": 60,
    }
    defaults.update(overrides)
    return ServerSettings(**defaults)


def _make_store(
    tmp_path: Path,
    *,
    heartbeat_interval: int = 1,
    lock_timeout: int = 5,
    clock: Any = None,
) -> SessionStore:
    return SessionStore(
        tmp_path / "meta",
        TokenService(_SECRET_KEY),
        heartbeat_interval=heartbeat_interval,
        lock_timeout=lock_timeout,
        clock=clock,
    )


def _admin_login(client: TestClient, *, admin_key: str = _ADMIN_KEY) -> dict[str, str]:
    resp = client.post(
        f"{ROUTE_ADMIN_API_PREFIX}/auth/login",
        json={"admin_key": admin_key},
        headers={"Origin": "https://testserver", "Sec-Fetch-Site": "same-origin"},
    )
    assert resp.status_code == 200, resp.text
    csrf = resp.json()["csrf_token"]
    return {
        "Origin": "https://testserver",
        "Sec-Fetch-Site": "same-origin",
        "X-CSRF-Token": csrf,
    }


class _FakeOnlineProxy(NullProxyAdapter):
    """Test double returning configurable live players and recording limbo moves."""

    def __init__(self, players: list[ProxyPlayer] | None = None) -> None:
        super().__init__()
        self._players: list[ProxyPlayer] = list(players or [])
        self.moved_to_limbo: list[str] = []

    async def list_players(self) -> list[ProxyPlayer]:
        return list(self._players)

    async def move_all_to_server(self, target_server: str) -> int:
        self.moved_to_limbo.append(target_server)
        return len(self._players)


class _ScriptedWebSocket:
    """Minimal WebSocket double for direct ``WsHub.handle_connection`` tests."""

    def __init__(
        self,
        *,
        client_host: str = "127.0.0.1",
        headers: Mapping[str, str] | None = None,
        inbound: list[dict[str, Any] | str] | None = None,
        hold_open: bool = False,
    ) -> None:
        self.client = SimpleNamespace(host=client_host, port=50000)
        self.headers = {k.lower(): v for k, v in (headers or {}).items()}
        self.query_params: dict[str, str] = {}
        self.accepted = False
        self.closed_codes: list[tuple[int, str]] = []
        self.sent: list[dict[str, Any]] = []
        self._inbound: asyncio.Queue[dict[str, Any] | str | None] = asyncio.Queue()
        for item in inbound or []:
            self._inbound.put_nowait(item)
        if not hold_open:
            self._inbound.put_nowait(None)

    def push(self, payload: dict[str, Any] | str | None) -> None:
        self._inbound.put_nowait(payload)

    async def accept(self) -> None:
        self.accepted = True

    async def close(self, code: int = 1000, reason: str = "") -> None:
        self.closed_codes.append((code, reason))
        self._inbound.put_nowait(None)

    async def send_text(self, text: str) -> None:
        self.sent.append(json.loads(text))

    async def receive(self) -> dict[str, Any]:
        item = await self._inbound.get()
        if item is None:
            return {"type": "websocket.disconnect", "code": 1000}
        text = item if isinstance(item, str) else json.dumps(item)
        return {"type": "websocket.receive", "text": text}


# ---------------------------------------------------------------------------
# SRV-01: /internal/frps/hook hardening, Caddyfile & setup/render.py
# ---------------------------------------------------------------------------


class TestSrv01FrpsHookAndSetup:
    def test_caddyfile_example_and_rendered_caddyfile_block_internal_before_proxy(self) -> None:
        repo_root = Path(__file__).resolve().parents[2]
        example_text = (repo_root / "deploy" / "Caddyfile.example").read_text(encoding="utf-8")
        assert "/internal/*" in example_text
        assert example_text.index("/internal/*") < example_text.index("reverse_proxy")

        plan = SetupPlan(
            public_mode="domain",
            domain="mc.example.com",
            anti_kick=True,
            tunnel_provider="frp",
        )
        rendered = render_caddyfile(plan)
        assert "handle /internal/*" in rendered
        assert "respond 404" in rendered
        assert rendered.index("handle /internal/*") < rendered.index("reverse_proxy")

    def test_setup_render_emits_deterministic_frps_hook_secret(self) -> None:
        plan = SetupPlan(
            public_mode="domain",
            domain="mc.example.com",
            anti_kick=True,
            tunnel_provider="frp",
        )
        secrets = GeneratedSecrets(
            secret_key=_SECRET_KEY,
            api_key=_API_KEY,
            admin_key=_ADMIN_KEY,
            velocity_secret="v" * 32,
            frps_token="f" * 40,
        )
        env1 = build_env_map(plan, secrets)
        env2 = build_env_map(plan, secrets)
        expected = hmac.new(
            secrets.secret_key.encode("utf-8"),
            b"peerhost-frps-hook-secret-v1",
            hashlib.sha256,
        ).hexdigest()
        client_derived = hmac.new(
            secrets.frps_token.encode("utf-8"),
            b"peerhost-frps-hook-secret-v1",
            hashlib.sha256,
        ).hexdigest()
        assert env1["PEERHOST_FRPS_HOOK_SECRET"] == expected
        assert env1["PEERHOST_FRPS_HOOK_SECRET"] != client_derived
        assert env1["PEERHOST_FRPS_HOOK_SECRET"] == env2["PEERHOST_FRPS_HOOK_SECRET"]
        assert len(env1["PEERHOST_FRPS_HOOK_SECRET"]) == 64

        rendered_env = render_env_file(env1)
        assert f"PEERHOST_FRPS_HOOK_SECRET={expected}" in rendered_env

    def test_frps_hook_fail_closed_forwarded_headers_empty_proxy_name_identity_and_ratelimit(
        self, tmp_path: Path
    ) -> None:
        # 1. Empty frps_hook_secret fails closed with HTTP 503 (never skips secret verification).
        settings_empty = _make_settings(
            tmp_path / "empty",
            proxy_enabled=True,
            gate_api_url="http://127.0.0.1:8080",
            frps_hook_secret="",
        )
        app_empty = create_app(settings_empty)
        with TestClient(
            app_empty, base_url="https://testserver", client=("127.0.0.1", 50000)
        ) as client:
            r503 = client.post(
                "/internal/frps/hook",
                json={"op": "NewProxy", "content": {"proxy_name": "slot", "remote_port": 25600}},
            )
            assert r503.status_code == 503

        # 2. Configured secret: reject forwarded headers (403), empty proxy_name, mismatched
        #    metas/user host identity, stale prior-epoch slots, and enforce rate limiting (429).
        settings = _make_settings(
            tmp_path / "strict",
            proxy_enabled=True,
            gate_api_url="http://127.0.0.1:8080",
            frps_hook_secret=_HOOK_SECRET,
            rate_limit_requests=18,
            rate_limit_window_seconds=60,
        )
        app = create_app(settings)
        with TestClient(app, base_url="https://testserver", client=("127.0.0.1", 50000)) as client:
            app.state.proxy = NullProxyAdapter()
            app.state.ws_hub._proxy = app.state.proxy  # noqa: SLF001

            claim = client.post(
                "/world/session",
                json={"host_id": "host-alpha"},
                headers={"X-API-Key": _API_KEY},
            )
            assert claim.status_code == 201, claim.text
            slot_port = claim.json()["slot_port"]
            slot_name = claim.json()["slot_name"]
            active_epoch = int(claim.json()["host_epoch"])
            hook_hdr = {"X-PeerHost-Hook-Secret": _HOOK_SECRET}

            # Any forwarded header -> HTTP 403 even from loopback!
            for fwd_header, fwd_val in (
                ("X-Forwarded-For", "198.51.100.7"),
                ("Forwarded", "for=198.51.100.7"),
                ("X-Real-IP", "198.51.100.7"),
            ):
                r_fwd = client.post(
                    "/internal/frps/hook",
                    json={
                        "op": "NewProxy",
                        "content": {"proxy_name": slot_name, "remote_port": slot_port},
                    },
                    headers={**hook_hdr, fwd_header: fwd_val},
                )
                assert r_fwd.status_code == 403, f"expected 403 for {fwd_header}: {r_fwd.text}"

            # Empty / missing proxy_name -> reject!
            for bad_name in ("", "   ", None):
                content_payload: dict[str, Any] = {"remote_port": slot_port}
                if bad_name is not None:
                    content_payload["proxy_name"] = bad_name
                r_empty_name = client.post(
                    "/internal/frps/hook",
                    json={"op": "NewProxy", "content": content_payload},
                    headers=hook_hdr,
                )
                assert r_empty_name.status_code == 200
                assert r_empty_name.json()["reject"] is True

            # Mismatched metas.peerhost_host_id or user -> reject!
            for bad_identity in (
                {"metas": {"peerhost_host_id": "evil-host"}},
                {"user": "evil-host"},
                {"user": {"user": "evil-host", "metas": {"peerhost_host_id": "host-alpha"}}},
                {"user": {"user": "host-alpha", "metas": {"peerhost_host_id": "evil-host"}}},
            ):
                r_bad_id = client.post(
                    "/internal/frps/hook",
                    json={
                        "op": "NewProxy",
                        "content": {
                            "proxy_name": slot_name,
                            "remote_port": slot_port,
                            **bad_identity,
                        },
                    },
                    headers=hook_hdr,
                )
                assert r_bad_id.status_code == 200
                assert r_bad_id.json()["reject"] is True

            # Stale prior-epoch slot for the SAME host_id -> reject (exact epoch match required)!
            stale_slot = app.state.ws_hub.slot_allocator.allocate("host-alpha", active_epoch + 99)
            r_stale_epoch = client.post(
                "/internal/frps/hook",
                json={
                    "op": "NewProxy",
                    "content": {
                        "proxy_name": stale_slot.slot_name,
                        "remote_port": stale_slot.port,
                    },
                },
                headers=hook_hdr,
            )
            assert r_stale_epoch.status_code == 200
            assert r_stale_epoch.json()["reject"] is True

            # Matching metas.peerhost_host_id, user, and exact active epoch -> accept!
            r_good = client.post(
                "/internal/frps/hook",
                json={
                    "op": "NewProxy",
                    "content": {
                        "proxy_name": slot_name,
                        "remote_port": slot_port,
                        "metas": {"peerhost_host_id": "host-alpha"},
                        "user": {
                            "user": "host-alpha",
                            "metas": {"peerhost_host_id": "host-alpha"},
                        },
                    },
                },
                headers=hook_hdr,
            )
            assert r_good.status_code == 200
            assert r_good.json()["reject"] is False

            # Exhaust per-IP rate limit -> HTTP 429!
            statuses = [
                client.post(
                    "/internal/frps/hook",
                    json={
                        "op": "NewProxy",
                        "content": {"proxy_name": slot_name, "remote_port": slot_port},
                    },
                    headers=hook_hdr,
                ).status_code
                for _ in range(12)
            ]
            assert 429 in statuses


# ---------------------------------------------------------------------------
# SRV-04: WS connection exhaustion, async phk_ TOCTOU & 4009 throttling
# ---------------------------------------------------------------------------


class TestSrv04WsConnectionHardening:
    async def test_total_connections_atomic_across_slow_upgrade_key_verification(
        self, tmp_path: Path
    ) -> None:
        store = _make_store(tmp_path)
        registry = PeerRegistryStore(tmp_path / "peers.db")
        _, participant_token = await registry.issue_peer("viewer1", role="participant")

        orig_auth = registry.authenticate_token
        peak_total = 0

        async def _slow_auth(raw_token: str | None) -> Any:
            nonlocal peak_total
            peak_total = max(peak_total, hub._total_connections)  # noqa: SLF001
            await asyncio.sleep(0.03)
            return await orig_auth(raw_token)

        registry.authenticate_token = _slow_auth  # type: ignore[method-assign]

        hub = WsHub(
            session_store=store,
            election=StandbyElection(),
            proxy=NullProxyAdapter(),
            slot_allocator=SlotAllocator(),
            event_bus=EventBus(),
            peer_registry=registry,
            api_key=_API_KEY,
            require_api_key=True,
            max_connections=3,
            max_preauth_per_ip=3,
            auth_timeout_seconds=0.15,
        )

        sockets = [
            _ScriptedWebSocket(
                client_host=f"198.51.100.{i + 1}",
                headers={"x-api-key": participant_token},
                hold_open=True,
            )
            for i in range(8)
        ]

        tasks = [asyncio.create_task(hub.handle_connection(ws)) for ws in sockets]  # type: ignore[arg-type]
        await asyncio.sleep(0.08)
        assert hub._total_connections <= 3  # noqa: SLF001
        assert peak_total <= 3
        for ws in sockets:
            ws.push(None)
        await asyncio.gather(*tasks)

        assert hub._total_connections == 0  # noqa: SLF001
        rejected_1013 = [ws for ws in sockets if any(code == 1013 for code, _ in ws.closed_codes)]
        assert len(rejected_1013) >= 5

    async def test_upgrade_authed_participant_preauth_caps_prevent_slot_starvation(
        self, tmp_path: Path
    ) -> None:
        store = _make_store(tmp_path)
        registry = PeerRegistryStore(tmp_path / "peers.db")
        _, participant_token = await registry.issue_peer("p1", role="participant")

        hub = WsHub(
            session_store=store,
            election=StandbyElection(),
            proxy=NullProxyAdapter(),
            slot_allocator=SlotAllocator(),
            event_bus=EventBus(),
            peer_registry=registry,
            api_key=_API_KEY,
            require_api_key=True,
            max_connections=32,
            max_preauth_per_ip=2,
            auth_timeout_seconds=1.0,
        )
        # Per-IP cap for upgrade_authed is max(4, max_preauth_per_ip) == 4.
        sockets = [
            _ScriptedWebSocket(
                client_host="203.0.113.50",
                headers={"x-api-key": participant_token},
                hold_open=True,
            )
            for _ in range(6)
        ]
        tasks = [asyncio.create_task(hub.handle_connection(ws)) for ws in sockets]  # type: ignore[arg-type]
        await asyncio.sleep(0.06)

        accepted = [ws for ws in sockets if ws.accepted]
        rejected = [ws for ws in sockets if any(code == 1013 for code, _ in ws.closed_codes)]
        assert len(accepted) == 4
        assert len(rejected) == 2

        # Clean up and verify preauth counters drain back to zero.
        for ws in sockets:
            ws.push(None)
        await asyncio.gather(*tasks)
        assert hub._preauth_authed_total == 0  # noqa: SLF001
        assert hub._preauth_authed_by_ip == {}  # noqa: SLF001

    async def test_duplicate_host_4009_loop_gets_throttled(self, tmp_path: Path) -> None:
        store = _make_store(tmp_path)
        claim = await store.claim("active-host", "10.0.0.1")
        auth_limiter = RateLimiter(max_requests=3, window_seconds=60.0)
        hub = WsHub(
            session_store=store,
            election=StandbyElection(),
            proxy=NullProxyAdapter(),
            slot_allocator=SlotAllocator(),
            event_bus=EventBus(),
            auth_failure_limiter=auth_limiter,
            api_key=_API_KEY,
            require_api_key=True,
            max_connections=32,
            auth_timeout_seconds=1.0,
        )
        # Attach a live primary Host connection so duplicate Host auth gets 4009.
        primary_ws = _ScriptedWebSocket(
            client_host="10.0.0.1",
            headers={"x-api-key": _API_KEY},
            inbound=[
                {
                    "type": "auth",
                    "host_id": "active-host",
                    "api_key": _API_KEY,
                    "session_token": claim.token,
                }
            ],
            hold_open=True,
        )
        primary_task = asyncio.create_task(hub.handle_connection(primary_ws))  # type: ignore[arg-type]
        await asyncio.sleep(0.04)
        assert "active-host" in hub.connected_peer_ids()

        # Hammer duplicate Host connections WITHOUT session_token from the same /64 IPv6 subnet.
        codes: list[int] = []
        for idx in range(5):
            dup_ws = _ScriptedWebSocket(
                client_host=f"2001:db8:4009:1::{idx + 1}",
                headers={"x-api-key": _API_KEY},
                inbound=[
                    {
                        "type": "auth",
                        "host_id": "active-host",
                        "api_key": _API_KEY,
                    }
                ],
                hold_open=False,
            )
            await hub.handle_connection(dup_ws)  # type: ignore[arg-type]
            codes.append(dup_ws.closed_codes[-1][0])

        # First 3 hit 4009 and record auth failures; subsequent attempts get blocked pre-accept.
        assert codes[:3] == [WS_CLOSE_DUPLICATE_HOST] * 3
        assert codes[-1] == 1013

        primary_ws.push(None)
        await primary_task


# ---------------------------------------------------------------------------
# CR-S-02: SlotAllocator pool leak via inline lease expiry race
# ---------------------------------------------------------------------------


class TestCrS02InlineExpiryAndSlotReconciliation:
    async def test_inline_expiry_captured_for_drain_and_reconcile_stale_slots(
        self, tmp_path: Path
    ) -> None:
        now = [datetime(2026, 1, 1, 12, 0, 0, tzinfo=UTC)]
        store = _make_store(tmp_path, lock_timeout=5, clock=lambda: now[0])
        allocator = SlotAllocator(base_port=25600, pool_size=4)
        hub = WsHub(
            session_store=store,
            election=StandbyElection(),
            proxy=NullProxyAdapter(),
            slot_allocator=allocator,
            event_bus=EventBus(),
            api_key=_API_KEY,
        )

        # Host A claims and gets a slot; lease expires; inline read clears session.json.
        c1 = await store.claim("host-a", "127.0.0.1")
        slot_a = await hub.register_host_slot("host-a", c1.host_epoch)
        now[0] += timedelta(seconds=10)
        detail = await store.get_active_session_detail()
        assert detail["is_locked"] is False

        # Host B claims and ALSO expires inline before the 10s monitor runs!
        c2 = await store.claim("host-b", "127.0.0.1")
        slot_b = await hub.register_host_slot("host-b", c2.host_epoch)
        now[0] += timedelta(seconds=10)
        st = await store.status()
        assert st.is_locked is False

        # drain_expired_sessions MUST return BOTH expired leases!
        expired = await store.drain_expired_sessions()
        assert expired == [("host-a", c1.host_epoch), ("host-b", c2.host_epoch)]
        assert await store.drain_expired_sessions() == []

        # Reconcile stale slots frees BOTH leaked slots while keeping any new active slot!
        c3 = await store.claim("host-c", "127.0.0.1")
        slot_c = await hub.register_host_slot("host-c", c3.host_epoch)
        assert allocator.get_by_port(slot_a.port) is not None
        assert allocator.get_by_port(slot_b.port) is not None

        freed = await hub.reconcile_stale_slots("host-c", c3.host_epoch)
        assert freed == 2
        assert allocator.get_by_port(slot_a.port) is None
        assert allocator.get_by_port(slot_b.port) is None
        assert allocator.get_by_port(slot_c.port) is not None

    async def test_sweep_expired_detail_returns_inline_expired_once_then_false(
        self, tmp_path: Path
    ) -> None:
        now = [datetime(2026, 1, 1, 12, 0, 0, tzinfo=UTC)]
        store = _make_store(tmp_path, lock_timeout=5, clock=lambda: now[0])
        c1 = await store.claim("host-a", "127.0.0.1")
        now[0] += timedelta(seconds=10)
        assert (await store.status()).is_locked is False

        was_expired, host_id, epoch = await store.sweep_expired_detail()
        assert (was_expired, host_id, epoch) == (True, "host-a", c1.host_epoch)
        was_expired2, host_id2, _ = await store.sweep_expired_detail()
        assert (was_expired2, host_id2) == (False, None)


# ---------------------------------------------------------------------------
# CR-S-04: force_release_checked & scoped _abort_handoff_and_fence
# ---------------------------------------------------------------------------


class TestCrS04HandoffRaceAndScopedFence:
    async def test_force_release_checked_reserves_unlocked_epoch_and_refuses_other_owner(
        self, tmp_path: Path
    ) -> None:
        now = [datetime(2026, 1, 1, 12, 0, 0, tzinfo=UTC)]
        store = _make_store(tmp_path, lock_timeout=5, clock=lambda: now[0])
        c1 = await store.claim("host-a", "127.0.0.1")
        # Expire host-a inline so session is unlocked at epoch == c1.host_epoch.
        now[0] += timedelta(seconds=10)
        assert (await store.status()).is_locked is False

        released, cur_epoch = await store.force_release_checked(
            "handoff_flush_complete",
            expected_epoch=c1.host_epoch,
            expected_host_id="host-a",
            reserve_for_host_id="host-b",
            reserve_ttl_seconds=30.0,
        )
        assert released is True
        assert cur_epoch == c1.host_epoch

        # MAJOR-2: A competing failover/release at the same unlocked epoch MUST NOT clobber
        # the active unexpired handoff reservation for host-b!
        clobber_ok, clobber_epoch = await store.force_release_checked(
            "host_dead_failover",
            expected_epoch=c1.host_epoch,
            expected_host_id="host-a",
            reserve_for_host_id="host-d",
            reserve_ttl_seconds=30.0,
        )
        assert clobber_ok is False
        assert clobber_epoch == c1.host_epoch

        # Reservation for host-b remains active: host-c & host-d are blocked, host-b succeeds.
        with pytest.raises(SessionConflictError):
            await store.claim("host-c", "127.0.0.1")
        with pytest.raises(SessionConflictError):
            await store.claim("host-d", "127.0.0.1")
        c2 = await store.claim("host-b", "127.0.0.1")
        assert c2.host_epoch > c1.host_epoch

        # Now host-b owns lock: force_release_checked expecting host-a MUST return False untouched!
        released2, cur_epoch2 = await store.force_release_checked(
            "stale_handoff",
            expected_epoch=c1.host_epoch,
            expected_host_id="host-a",
            reserve_for_host_id="host-d",
        )
        assert released2 is False
        assert cur_epoch2 == c2.host_epoch
        detail = await store.get_active_session_detail()
        assert detail["is_locked"] is True
        assert detail["host_id"] == "host-b"

    async def test_abort_handoff_and_fence_never_evicts_unrelated_host_c(
        self, tmp_path: Path
    ) -> None:
        store = _make_store(tmp_path)
        allocator = SlotAllocator(base_port=25600, pool_size=8)
        hub = WsHub(
            session_store=store,
            election=StandbyElection(),
            proxy=NullProxyAdapter(),
            slot_allocator=allocator,
            event_bus=EventBus(),
            api_key=_API_KEY,
        )

        # Simulate Host A -> Host B handoff aborted AFTER Host C legitimately owns epoch 2!
        c_a = await store.claim("host-a", "127.0.0.1")
        slot_a = await hub.register_host_slot("host-a", c_a.host_epoch)
        await store.release(c_a.token)

        c_c = await store.claim("host-c", "127.0.0.1")
        slot_c = await hub.register_host_slot("host-c", c_c.host_epoch)

        await hub._abort_handoff_and_fence(  # noqa: SLF001
            "promote_timeout",
            source_host_id="host-a",
            target_host_id="host-b",
            target_slot_name=None,
            cooldown_target=False,
            source_epoch=c_a.host_epoch,
            target_epoch=c_a.host_epoch + 99,
            release_source_slot=True,
        )

        # Host A's stale slot is freed, but Host C's session lock, epoch, and slot stay INTACT!
        assert allocator.get_by_port(slot_a.port) is None
        assert allocator.get_by_port(slot_c.port) is not None
        detail = await store.get_active_session_detail()
        assert detail["is_locked"] is True
        assert detail["host_id"] == "host-c"
        assert detail["host_epoch"] == c_c.host_epoch


# ---------------------------------------------------------------------------
# CR-S-01: Admin upload timeouts (HTTP 408) & bypass_semaphore=True
# ---------------------------------------------------------------------------


class TestCrS01UploadTimeoutsAndMaintenanceLock:
    async def test_admin_chunk_and_addon_uploads_return_408_on_stalled_stream(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(admin_api, "_ADMIN_UPLOAD_CHUNK_IDLE_TIMEOUT_SECONDS", 0.05)
        monkeypatch.setattr(admin_api, "_ADMIN_UPLOAD_TOTAL_TIMEOUT_SECONDS", 0.15)

        settings = _make_settings(tmp_path)
        app = create_app(settings)

        async def _stalled_stream() -> AsyncIterator[bytes]:
            yield b"PK\x03\x04"
            await asyncio.sleep(5.0)
            yield b"never-reached"

        async with app.router.lifespan_context(app):
            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(
                transport=transport, base_url="https://testserver"
            ) as client:
                login = await client.post(
                    f"{ROUTE_ADMIN_API_PREFIX}/auth/login",
                    json={"admin_key": _ADMIN_KEY},
                    headers={"Origin": "https://testserver", "Sec-Fetch-Site": "same-origin"},
                )
                assert login.status_code == 200, login.text
                hdr = {
                    "Origin": "https://testserver",
                    "Sec-Fetch-Site": "same-origin",
                    "X-CSRF-Token": login.json()["csrf_token"],
                }

                # 1. Chunked file upload stalls -> HTTP 408 REQUEST_TIMEOUT
                init = await client.post(
                    f"{ROUTE_ADMIN_API_PREFIX}/files/upload/init",
                    json={"path": "notes.txt", "total_bytes": 100},
                    headers=hdr,
                )
                assert init.status_code == 201, init.text
                upload_id = init.json()["upload_id"]
                r_chunk = await client.post(
                    f"{ROUTE_ADMIN_API_PREFIX}/files/upload/chunk",
                    content=_stalled_stream(),
                    headers={
                        **hdr,
                        "Content-Type": "application/octet-stream",
                        "X-Upload-Id": upload_id,
                        "X-Chunk-Index": "0",
                    },
                )
                assert r_chunk.status_code == 408, r_chunk.text
                assert r_chunk.json()["code"] == "REQUEST_TIMEOUT"

                # 2. Addon JAR upload stalls -> HTTP 408 REQUEST_TIMEOUT & temp file cleaned up
                r_addon = await client.post(
                    f"{ROUTE_ADMIN_API_PREFIX}/addons/plugins/upload",
                    content=_stalled_stream(),
                    headers={
                        **hdr,
                        "Content-Type": "application/octet-stream",
                        "X-Filename": "stalled.jar",
                    },
                )
                assert r_addon.status_code == 408, r_addon.text
                assert r_addon.json()["code"] == "REQUEST_TIMEOUT"
                assert not (settings.resolved_world_dir / "plugins" / "stalled.jar").exists()

    def test_commit_admin_snapshot_passes_bypass_semaphore_when_supported(
        self, tmp_path: Path
    ) -> None:
        settings = _make_settings(tmp_path)
        app = create_app(settings)
        with TestClient(app, base_url="https://testserver") as client:
            world_sub = settings.resolved_world_dir / "world"
            world_sub.mkdir(parents=True, exist_ok=True)
            (world_sub / "notes.txt").write_text("Hello world\n", encoding="utf-8")
            seen_kwargs: list[dict[str, Any]] = []
            orig_put = app.state.snapshot_store.put_blob_batch

            async def _spy_put_blob_batch(
                chunk_iter: Any,
                *,
                bypass_semaphore: bool = False,
                **kwargs: Any,
            ) -> Any:
                seen_kwargs.append({"bypass_semaphore": bypass_semaphore, **kwargs})
                if admin_api._supports_kwarg(orig_put, "bypass_semaphore"):  # noqa: SLF001
                    return await orig_put(
                        chunk_iter, bypass_semaphore=bypass_semaphore, **kwargs
                    )
                return await orig_put(chunk_iter)

            app.state.snapshot_store.put_blob_batch = _spy_put_blob_batch
            hdr = _admin_login(client)
            r_trig = client.post(
                f"{ROUTE_ADMIN_API_PREFIX}/snapshots/trigger",
                json={"note": "bypass-check"},
                headers=hdr,
            )
            assert r_trig.status_code == 200, r_trig.text
            assert seen_kwargs and seen_kwargs[0]["bypass_semaphore"] is True


# ---------------------------------------------------------------------------
# CR-S-03 & DR-C-06: Body limits & streaming download / snapshot / log export
# ---------------------------------------------------------------------------


class TestCrS03AndDrC06BodyLimitsAndStreaming:
    def test_resolve_body_limits_for_snapshots_and_client_logs(self, tmp_path: Path) -> None:
        assert _SNAPSHOT_COMMIT_BODY_LIMIT_BYTES == 8 * 1024 * 1024
        assert _CLIENT_LOGS_BODY_LIMIT_BYTES == 256 * 1024
        assert _resolve_body_limit("POST", ROUTE_WORLD_SNAPSHOTS, None) == 8 * 1024 * 1024
        assert _resolve_body_limit("POST", ROUTE_WORLD_CLIENT_LOGS, None) == 256 * 1024

        # Middleware allows a >64 KiB (90 KiB) client-logs batch (DR-C-06) and rejects >256 KiB.
        settings = _make_settings(tmp_path)
        app = create_app(settings)
        with TestClient(app, base_url="https://testserver") as client:
            entries = [
                {
                    "ts": "2026-01-01T00:00:00Z",
                    "level": "INFO",
                    "logger": "peerhost.client.test",
                    "message": ("x" * 1800) + f"-{i}",
                }
                for i in range(45)
            ]
            body_ok = json.dumps({"session_id": "sess-1", "entries": entries}).encode("utf-8")
            assert 64 * 1024 < len(body_ok) < 256 * 1024
            r_ok = client.post(
                ROUTE_WORLD_CLIENT_LOGS,
                content=body_ok,
                headers={"X-API-Key": _API_KEY, "Content-Type": "application/json"},
            )
            assert r_ok.status_code == 202, r_ok.text

            body_too_big = b"{" + (b" " * (260 * 1024)) + b"}"
            r_413 = client.post(
                ROUTE_WORLD_CLIENT_LOGS,
                content=body_too_big,
                headers={"X-API-Key": _API_KEY, "Content-Type": "application/json"},
            )
            assert r_413.status_code == 413

    def test_admin_download_file_uses_stream_snapshot_file_chunks(self, tmp_path: Path) -> None:
        settings = _make_settings(tmp_path)
        app = create_app(settings)
        with TestClient(app, base_url="https://testserver") as client:
            hdr = _admin_login(client)
            streamed_paths: list[str] = []

            async def _fake_stream(rel_path: str) -> AsyncIterator[bytes]:
                streamed_paths.append(rel_path)
                if rel_path == "world/missing.dat":
                    raise FileNotFoundError(rel_path)
                if rel_path == "world/corrupt-hash.dat":
                    raise InvalidBlobHashError("corrupt blob hash")
                if rel_path == "world/oversize.dat":
                    raise BlobTooLargeError("blob exceeds cap")
                yield b"chunk-1-"
                yield b"chunk-2"

            async def _forbid_read_bytes(_rel_path: str) -> bytes:
                raise AssertionError("read_snapshot_file_bytes must not be called when streaming")

            app.state.snapshot_store.stream_snapshot_file_chunks = _fake_stream
            app.state.snapshot_store.read_snapshot_file_bytes = _forbid_read_bytes

            r_ok = client.get(
                f"{ROUTE_ADMIN_API_PREFIX}/files/download",
                params={"path": "world/level.dat"},
                headers=hdr,
            )
            assert r_ok.status_code == 200
            assert r_ok.content == b"chunk-1-chunk-2"
            assert streamed_paths == ["world/level.dat"]

            r_404 = client.get(
                f"{ROUTE_ADMIN_API_PREFIX}/files/download",
                params={"path": "world/missing.dat"},
                headers=hdr,
            )
            assert r_404.status_code == 404

            for err_path in ("world/corrupt-hash.dat", "world/oversize.dat"):
                r_500 = client.get(
                    f"{ROUTE_ADMIN_API_PREFIX}/files/download",
                    params={"path": err_path},
                    headers=hdr,
                )
                assert r_500.status_code == 500
                assert r_500.json()["code"] == "INTEGRITY_ERROR"

    def test_build_single_file_snapshot_spec_streams_large_non_mca_without_read_bytes(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        large_file = tmp_path / "big.dat"
        payload = os.urandom(80 * 1024 + 123)
        large_file.write_bytes(payload)
        st = os.lstat(large_file)

        orig_read_bytes = Path.read_bytes

        def _forbid_read_bytes(self: Path) -> bytes:
            if self == large_file:
                raise AssertionError("Large non-.mca files must stream-read instead of read_bytes")
            return orig_read_bytes(self)

        monkeypatch.setattr(Path, "read_bytes", _forbid_read_bytes)

        spec, blobs, total_len = admin_api._build_single_file_snapshot_spec(  # noqa: SLF001
            "big.dat", large_file, st, max_upload_bytes=1024 * 1024
        )
        assert total_len == len(payload)
        assert spec.mode == "fixed_64k"
        assert spec.size_bytes == len(payload)
        assert spec.blake3_hex == blake3_bytes(payload)
        reassembled = b"".join(blobs[c.blob_hash] for c in spec.chunks)
        assert reassembled == payload

        # Enforces max_upload_bytes cleanly.
        with pytest.raises(BlobTooLargeError):
            admin_api._build_single_file_snapshot_spec(  # noqa: SLF001
                "big.dat", large_file, st, max_upload_bytes=16 * 1024
            )

    def test_admin_export_client_logs_streams_in_batches_without_materializing_all(
        self, tmp_path: Path
    ) -> None:
        settings = _make_settings(tmp_path)
        app = create_app(settings)
        with TestClient(app, base_url="https://testserver") as client:
            hdr = _admin_login(client)
            yielded_count = 0

            def _fake_iter_jsonl(**kwargs: Any) -> Iterator[str]:
                nonlocal yielded_count
                if kwargs.get("min_level") == "BOGUS":
                    raise ValueError("Invalid log level 'BOGUS'.")
                for i in range(250):
                    yielded_count += 1
                    yield json.dumps({"seq": i}) + "\n"

            app.state.client_logs.iter_jsonl = _fake_iter_jsonl

            # Invalid filter still returns HTTP 400 before streaming headers commit.
            r_bad = client.get(
                f"{ROUTE_ADMIN_API_PREFIX}/client-logs/export",
                params={"min_level": "BOGUS"},
                headers=hdr,
            )
            assert r_bad.status_code == 400

            # Full export yields all 250 lines cleanly in incremental batches.
            r_ok = client.get(
                f"{ROUTE_ADMIN_API_PREFIX}/client-logs/export",
                params={"max_rows": 250},
                headers=hdr,
            )
            assert r_ok.status_code == 200
            lines = [line for line in r_ok.text.splitlines() if line.strip()]
            assert len(lines) == 250
            assert yielded_count == 250


# ---------------------------------------------------------------------------
# SRV-05: Never trust Host-writable usercache.json for ops/whitelist/banned-players
# ---------------------------------------------------------------------------


class TestSrv05NoUsercacheUuidPoisoning:
    def test_usercache_json_ignored_for_ops_whitelist_and_banned_players(
        self, tmp_path: Path
    ) -> None:
        settings = _make_settings(
            tmp_path,
            proxy_enabled=True,
            gate_api_url="http://127.0.0.1:8080",
        )
        app = create_app(settings)
        online_uuid = str(uuid.uuid4())
        poisoned_uuid = str(uuid.uuid4())
        explicit_uuid = str(uuid.uuid4())
        app.state.proxy = _FakeOnlineProxy(
            [ProxyPlayer(id=online_uuid, username="LivePlayer", server="host1")]
        )

        with TestClient(app, base_url="https://testserver") as client:
            # Compromised Host writes poisoned usercache.json mapping VictimAdmin -> attacker UUID!
            (settings.resolved_world_dir / "usercache.json").write_text(
                json.dumps([{"name": "VictimAdmin", "uuid": poisoned_uuid}]),
                encoding="utf-8",
            )
            hdr = _admin_login(client)

            for list_name in ("ops", "whitelist", "banned-players"):
                r_poison = client.post(
                    f"{ROUTE_ADMIN_API_PREFIX}/players/{list_name}",
                    json={"name": "VictimAdmin"},
                    headers=hdr,
                )
                assert r_poison.status_code == 400, (
                    f"{list_name} trusted usercache: {r_poison.text}"
                )
                body = r_poison.json()
                assert body["code"] == "UUID_REQUIRED"
                assert "Mojang UUID" in body["detail"]

            # Live proxy player still resolves cleanly.
            r_live = client.post(
                f"{ROUTE_ADMIN_API_PREFIX}/players/ops",
                json={"name": "LivePlayer"},
                headers=hdr,
            )
            assert r_live.status_code == 200, r_live.text
            assert r_live.json()["entries"][0]["uuid"] == online_uuid

            # Explicit operator-supplied UUID succeeds cleanly.
            r_explicit = client.post(
                f"{ROUTE_ADMIN_API_PREFIX}/players/whitelist",
                json={"name": "VictimAdmin", "uuid": explicit_uuid},
                headers=hdr,
            )
            assert r_explicit.status_code == 200, r_explicit.text
            assert r_explicit.json()["entries"][0]["uuid"] == explicit_uuid


# ---------------------------------------------------------------------------
# SRV-08 & SRV-07: IPv6 /64 normalization, EventBus per-peer cap, revoked_jti_limiter
# ---------------------------------------------------------------------------


class TestSrv08Ipv6AndSrv07RevokedJti:
    async def test_event_bus_ipv6_64_normalization_and_per_peer_cap(self) -> None:
        bus = EventBus(
            max_subscribers=32,
            max_per_ip=2,
            max_per_peer=DEFAULT_MAX_SUBSCRIBERS_PER_PEER,
        )
        assert bus.max_per_peer == 4

        # Same IPv6 /64 subnet shares the per-IP cap (2).
        async with contextlib.AsyncExitStack() as stack:
            await stack.enter_async_context(bus.subscribe("world", "2001:db8:aaaa:bbbb::1"))
            await stack.enter_async_context(bus.subscribe("world", "2001:db8:aaaa:bbbb::2"))
            with pytest.raises(EventBusCapacityError):
                await stack.enter_async_context(bus.subscribe("world", "2001:db8:aaaa:bbbb::3"))

        # Single peer_id across distinct IPs is capped at max_per_peer (4).
        async with contextlib.AsyncExitStack() as stack:
            for i in range(4):
                await stack.enter_async_context(
                    bus.subscribe("world", f"198.51.100.{i + 1}", peer_id="peer-x")
                )
            with pytest.raises(EventBusCapacityError):
                await stack.enter_async_context(
                    bus.subscribe("world", "198.51.100.99", peer_id="peer-x")
                )
        assert bus.subscriber_count == 0

    async def test_ws_hub_ipv6_64_postauth_and_reauth_normalization(self, tmp_path: Path) -> None:
        store = _make_store(tmp_path)
        auth_limiter = RateLimiter(max_requests=2, window_seconds=60.0)
        hub = WsHub(
            session_store=store,
            election=StandbyElection(),
            proxy=NullProxyAdapter(),
            slot_allocator=SlotAllocator(),
            event_bus=EventBus(),
            auth_failure_limiter=auth_limiter,
            api_key=_API_KEY,
            max_postauth_per_ip=1,
            auth_timeout_seconds=1.0,
        )

        # First standby from 2001:db8:cafe:1::1 fills postauth cap (1) for the whole /64.
        ws1 = _ScriptedWebSocket(
            client_host="2001:db8:cafe:1::1",
            headers={"x-api-key": _API_KEY},
            inbound=[{"type": "auth", "host_id": "node-1", "api_key": _API_KEY}],
            hold_open=True,
        )
        t1 = asyncio.create_task(hub.handle_connection(ws1))  # type: ignore[arg-type]
        await asyncio.sleep(0.04)
        norm = normalize_rate_limit_ip("2001:db8:cafe:1::1")
        assert hub._postauth_by_ip.get(norm) == 1  # noqa: SLF001

        # Second standby from sibling IPv6 in same /64 is rejected with 1013!
        ws2 = _ScriptedWebSocket(
            client_host="2001:db8:cafe:1::2",
            headers={"x-api-key": _API_KEY},
            inbound=[{"type": "auth", "host_id": "node-2", "api_key": _API_KEY}],
            hold_open=False,
        )
        await hub.handle_connection(ws2)  # type: ignore[arg-type]
        assert any(code == 1013 for code, _ in ws2.closed_codes)

        # Now claim session and exhaust auth_failure_limiter on the /64; reauth MUST be blocked!
        claim = await store.claim("node-1", "2001:db8:cafe:1::1")
        auth_limiter.allow(f"auth_failure:{norm}")
        auth_limiter.allow(f"auth_failure:{norm}")
        ws1.push({"type": "reauth", "session_token": claim.token})
        await asyncio.sleep(0.05)
        assert any(
            msg.get("type") == "error" and msg.get("code") == "RATE_LIMITED" for msg in ws1.sent
        ) or any(code in (1013, 4001) for code, _ in ws1.closed_codes)
        ws1.push(None)
        await asyncio.wait_for(t1, timeout=2.0)

    def test_session_release_and_admin_console_ipv6_64_rate_limits(self, tmp_path: Path) -> None:
        settings = _make_settings(
            tmp_path,
            trusted_proxy_headers=True,
            trusted_proxy_ips=("127.0.0.1/32",),
            rate_limit_requests=2,
            rate_limit_window_seconds=60,
        )
        app = create_app(settings)
        with TestClient(app, base_url="https://testserver", client=("127.0.0.1", 50000)) as client:
            # 1. Admin console rate limiter shares IPv6 /64 across ::1 .. ::16.
            hdr = _admin_login(client)
            console_statuses = [
                client.post(
                    f"{ROUTE_ADMIN_API_PREFIX}/console/command",
                    json={"command": "list"},
                    headers={**hdr, "X-Forwarded-For": f"2001:db8:9999:1::{i + 1}"},
                ).status_code
                for i in range(16)
            ]
            # First 15 return 409 NO_ACTIVE_HOST, 16th hits 429 because all share the same /64!
            assert 429 in console_statuses

            # 2. DELETE /world/session shares IPv6 /64 across ::1, ::2, ::3.
            claim = client.post(
                "/world/session",
                json={"host_id": "host-v6"},
                headers={"X-API-Key": _API_KEY, "X-Forwarded-For": "198.51.100.1"},
            )
            assert claim.status_code == 201
            tok = claim.json()["token"]
            rel_statuses = [
                client.delete(
                    "/world/session",
                    headers={
                        "Authorization": f"Bearer {tok}",
                        "X-Forwarded-For": f"2001:db8:8888:1::{i + 1}",
                    },
                ).status_code
                for i in range(4)
            ]
            assert 429 in rel_statuses

    def test_srv07_session_routes_isolate_revoked_jti_limiter(self, tmp_path: Path) -> None:
        settings = _make_settings(tmp_path)
        app = create_app(settings)
        with TestClient(app, base_url="https://testserver") as client:
            # Mint a valid JWT for a non-active host (revoked/stale JTI).
            ts = TokenService(_SECRET_KEY)
            minted = ts.mint_token("ghost-host", ttl_seconds=300, epoch=1)
            stale_jwt = minted.token
            stale_jti = minted.jti
            auth_hdr = {"Authorization": f"Bearer {stale_jwt}"}

            r_hb = client.post("/world/session/heartbeat", headers=auth_hdr)
            r_ho = client.post("/world/session/handoff", json={}, headers=auth_hdr)
            r_del = client.delete("/world/session", headers=auth_hdr)
            assert r_hb.status_code == 401
            assert r_ho.status_code == 401
            assert r_del.status_code == 401

            revoked_lim: RateLimiter = app.state.revoked_jti_limiter
            auth_lim: RateLimiter = app.state.auth_failure_limiter
            assert f"revoked_jti:{stale_jti}" in revoked_lim._buckets  # noqa: SLF001
            assert f"revoked_jti:{stale_jti}" not in auth_lim._buckets  # noqa: SLF001


# ---------------------------------------------------------------------------
# SRV-09: Consecutive Admin snapshot triggers preserve v3-only mutable world files
# ---------------------------------------------------------------------------


class TestSrv09AdminSnapshotPreservesV3WorldFiles:
    async def test_consecutive_admin_triggers_preserve_v3_mutable_world_files(
        self, tmp_path: Path
    ) -> None:
        settings = _make_settings(tmp_path)
        app = create_app(settings)
        with TestClient(app, base_url="https://testserver") as client:
            world_dir = settings.resolved_world_dir
            (world_dir / "world").mkdir(parents=True, exist_ok=True)
            (world_dir / "world" / "extra.txt").write_text("v0\n", encoding="utf-8")
            (world_dir / "banned-ips.json").write_text("[]\n", encoding="utf-8")

            # Seed Rev 1 realistically as a v3 Host commit (kind="commit") containing v3-only
            # mutable world/level.dat NOT present in world_dir.
            snap_store: SnapshotStore = app.state.snapshot_store
            level_bytes = b"NBT-WORLD-LEVEL-DATA"
            level_b3 = blake3_bytes(level_bytes)
            ban_bytes = b"[]\n"
            ban_b3 = blake3_bytes(ban_bytes)
            level_spec = SnapshotFileSpec(
                path="world/level.dat",
                mode="whole",
                size_bytes=len(level_bytes),
                mtime_ns=1,
                blake3_hex=level_b3,
                blob_hash=level_b3,
                chunks=[],
            )
            ban_spec = SnapshotFileSpec(
                path="banned-ips.json",
                mode="whole",
                size_bytes=len(ban_bytes),
                mtime_ns=1,
                blake3_hex=ban_b3,
                blob_hash=ban_b3,
                chunks=[],
            )
            wire = encode_blob_batch([(level_b3, level_bytes, False), (ban_b3, ban_bytes, False)])

            async def _wire_iter() -> AsyncIterator[bytes]:
                yield wire

            await snap_store.put_blob_batch(_wire_iter())
            await snap_store.commit_snapshot(
                base_rev=0,
                host_epoch=1,
                host_id="host-1",
                files=[level_spec],
                deleted=[],
                actor="host-1",
                kind="commit",
            )
            # Also seed an admin-managed entry in rev 2 to verify non-uploadable deletions work.
            await snap_store.commit_snapshot(
                base_rev=1,
                host_epoch=1,
                host_id="admin",
                files=[ban_spec],
                deleted=[],
                actor="admin",
                kind="admin",
                bypass_host_policy=True,
            )
            assert not (world_dir / "world" / "level.dat").exists()

            hdr = _admin_login(client)

            # Triggers #1..#3 while unlocked: v3-only world/level.dat MUST survive ALL 3!
            for idx in range(1, 4):
                (world_dir / "world" / "extra.txt").write_text(f"v{idx}\n", encoding="utf-8")
                r = client.post(
                    f"{ROUTE_ADMIN_API_PREFIX}/snapshots/trigger",
                    json={"note": f"trigger-{idx}"},
                    headers=hdr,
                )
                assert r.status_code == 200, r.text
                rev = r.json()["rev"]
                detail, _ = await snap_store.get_snapshot(rev)
                paths = {f.path for f in detail.files}
                assert "world/level.dat" in paths, f"world/level.dat wiped on trigger #{idx}!"
                assert "world/extra.txt" in paths
                assert "banned-ips.json" in paths
                assert detail.summary.deleted_files == 0

            # Removing a non-uploadable admin-managed file (banned-ips.json) IS properly deleted,
            # while v3-only world/level.dat STILL survives!
            (world_dir / "banned-ips.json").unlink()
            r4 = client.post(
                f"{ROUTE_ADMIN_API_PREFIX}/snapshots/trigger",
                json={"note": "trigger-4-delete-admin-file"},
                headers=hdr,
            )
            assert r4.status_code == 200, r4.text
            detail4, _ = await snap_store.get_snapshot(r4.json()["rev"])
            paths4 = {f.path for f in detail4.files}
            assert "world/level.dat" in paths4
            assert "world/extra.txt" in paths4
            assert "banned-ips.json" not in paths4

    async def test_pure_disk_admin_world_records_explicit_disk_deletions(
        self, tmp_path: Path
    ) -> None:
        settings = _make_settings(tmp_path)
        app = create_app(settings)
        with TestClient(app, base_url="https://testserver") as client:
            world_dir = settings.resolved_world_dir
            (world_dir / "world").mkdir(parents=True, exist_ok=True)
            (world_dir / "world" / "keep.txt").write_text("keep\n", encoding="utf-8")
            temp_file = world_dir / "world" / "temp.txt"
            temp_file.write_text("ephemeral\n", encoding="utf-8")

            hdr = _admin_login(client)
            r1 = client.post(
                f"{ROUTE_ADMIN_API_PREFIX}/snapshots/trigger",
                json={"note": "disk-only-1"},
                headers=hdr,
            )
            assert r1.status_code == 200, r1.text
            rev1 = r1.json()["rev"]

            # Delete world/temp.txt from pure-disk world (zero commit/import history).
            temp_file.unlink()
            r2 = client.post(
                f"{ROUTE_ADMIN_API_PREFIX}/snapshots/trigger",
                json={"note": "disk-only-2"},
                headers=hdr,
            )
            assert r2.status_code == 200, r2.text
            rev2 = r2.json()["rev"]

            snap_store: SnapshotStore = app.state.snapshot_store
            detail2, _ = await snap_store.get_snapshot(rev2)
            paths2 = {f.path for f in detail2.files}
            assert "world/keep.txt" in paths2
            assert "world/temp.txt" not in paths2
            assert detail2.summary.deleted_files == 1
            assert rev2 == rev1 + 1


# ---------------------------------------------------------------------------
# SRV-13: Peer rotate fencing, SSE disconnect on revoke/rotate/logout/expiry
# ---------------------------------------------------------------------------


class TestSrv13RotateFencingAndSseTermination:
    async def test_event_bus_disconnect_peer_session_and_expiry(self) -> None:
        bus = EventBus(max_subscribers=16, max_per_ip=8, max_per_peer=4)

        # 1. disconnect_peer drains buffered events and terminates peer SSE stream immediately.
        async with bus.subscribe("world", "127.0.0.1", peer_id="alice") as peer_stream:
            bus.publish("session_claimed", {"host_id": "alice"}, channel="world")
            bus.publish("snapshot_committed", {"rev": 2}, channel="world")
            assert bus.disconnect_peer("alice") == 1
            delivered = [ev async for ev in peer_stream]
            assert delivered == []
        assert bus.subscriber_count == 0

        # 2. disconnect_peer wakes an active awaiting iterator immediately.
        async with bus.subscribe("world", "127.0.0.1", peer_id="alice") as peer_stream2:
            peer_task = asyncio.create_task(anext(peer_stream2, None))
            await asyncio.sleep(0.02)
            assert bus.disconnect_peer("alice") == 1
            assert await asyncio.wait_for(peer_task, timeout=1.0) is None
        assert bus.subscriber_count == 0

        # 3. disconnect_session drains buffered events and terminates Admin SSE immediately.
        async with bus.subscribe(
            "admin", "127.0.0.1", session_id="jti-admin-1"
        ) as admin_stream:
            bus.publish("console_line", {"line": "secret-after-logout"}, channel="admin")
            assert bus.disconnect_session("jti-admin-1") == 1
            delivered_admin = [ev async for ev in admin_stream]
            assert delivered_admin == []
        assert bus.subscriber_count == 0

        # 4. disconnect_session wakes an active awaiting iterator immediately.
        async with bus.subscribe(
            "admin", "127.0.0.1", session_id="jti-admin-2"
        ) as admin_stream2:
            admin_task = asyncio.create_task(anext(admin_stream2, None))
            await asyncio.sleep(0.02)
            assert bus.disconnect_session("jti-admin-2") == 1
            assert await asyncio.wait_for(admin_task, timeout=1.0) is None
        assert bus.subscriber_count == 0

        # 5. expires_at auto-terminates an idle SSE stream once expired.
        async with bus.subscribe(
            "admin",
            "127.0.0.1",
            session_id="jti-expiring",
            expires_at=time.time() + 0.06,
            expiry_check_interval=0.02,
        ) as exp_stream:
            assert await asyncio.wait_for(anext(exp_stream, None), timeout=1.0) is None
        assert bus.subscriber_count == 0

    async def test_rotate_fences_active_host_kicks_ws_sse_audits_reactivation_and_logout_kicks_sse(
        self, tmp_path: Path
    ) -> None:
        settings = _make_settings(
            tmp_path,
            proxy_enabled=True,
            gate_api_url="http://127.0.0.1:8080",
        )
        app = create_app(settings)
        fake_proxy = _FakeOnlineProxy(
            [ProxyPlayer(id=str(uuid.uuid4()), username="P1", server="h")]
        )

        async def _drain_until_closed(stream: AsyncIterator[Any]) -> None:
            async for _ in stream:
                pass

        async with app.router.lifespan_context(app):
            app.state.proxy = fake_proxy
            app.state.ws_hub._proxy = fake_proxy  # noqa: SLF001

            transport = httpx.ASGITransport(app=app)
            async with httpx.AsyncClient(
                transport=transport, base_url="https://testserver"
            ) as client:
                login = await client.post(
                    f"{ROUTE_ADMIN_API_PREFIX}/auth/login",
                    json={"admin_key": _ADMIN_KEY},
                    headers={"Origin": "https://testserver", "Sec-Fetch-Site": "same-origin"},
                )
                assert login.status_code == 200, login.text
                hdr = {
                    "Origin": "https://testserver",
                    "Sec-Fetch-Site": "same-origin",
                    "X-CSRF-Token": login.json()["csrf_token"],
                }

                # Create host peer 'alice' & claim active session.
                r_create = await client.post(
                    f"{ROUTE_ADMIN_API_PREFIX}/peers",
                    json={"peer_id": "alice", "role": "host"},
                    headers=hdr,
                )
                assert r_create.status_code == 201
                alice_token = r_create.json()["token"]

                r_claim = await client.post(
                    "/world/session",
                    json={"host_id": "alice"},
                    headers={"X-API-Key": alice_token},
                )
                assert r_claim.status_code == 201
                slot_port = r_claim.json()["slot_port"]

                # Subscribe a peer SSE stream for alice & attach a live WS for alice.
                async with app.state.event_bus.subscribe(
                    "world", "127.0.0.1", peer_id="alice"
                ) as alice_sse:
                    alice_sse_task = asyncio.create_task(_drain_until_closed(alice_sse))
                    alice_ws = _ScriptedWebSocket(
                        client_host="127.0.0.1",
                        headers={"x-api-key": alice_token},
                        inbound=[
                            {
                                "type": "auth",
                                "host_id": "alice",
                                "api_key": alice_token,
                                "session_token": r_claim.json()["token"],
                            }
                        ],
                        hold_open=True,
                    )
                    ws_task = asyncio.create_task(app.state.ws_hub.handle_connection(alice_ws))
                    await asyncio.sleep(0.04)

                    # Rotate alice -> fences Host lease, moves players to limbo, releases slot,
                    # kicks WS + SSE!
                    r_rot = await client.post(
                        f"{ROUTE_ADMIN_API_PREFIX}/peers/alice/rotate",
                        headers=hdr,
                    )
                    assert r_rot.status_code == 200, r_rot.text
                    rot_body = r_rot.json()
                    assert rot_body["fenced_host"] is True
                    assert rot_body["kicked_ws"] is True
                    assert rot_body["kicked_sse"] == 1
                    assert rot_body["reactivated_from_revoked"] is False
                    assert fake_proxy.moved_to_limbo == [settings.limbo_server]
                    assert app.state.ws_hub.slot_allocator.get_by_port(slot_port) is None
                    await asyncio.wait_for(alice_sse_task, timeout=1.0)
                    await asyncio.wait_for(ws_task, timeout=1.0)

                # Revoke alice (with another SSE stream) -> kicks SSE too.
                async with app.state.event_bus.subscribe(
                    "world", "127.0.0.1", peer_id="alice"
                ) as alice_sse2:
                    alice_sse2_task = asyncio.create_task(_drain_until_closed(alice_sse2))
                    r_rev = await client.delete(
                        f"{ROUTE_ADMIN_API_PREFIX}/peers/alice",
                        headers=hdr,
                    )
                    assert r_rev.status_code == 200
                    assert r_rev.json()["kicked_sse"] == 1
                    await asyncio.wait_for(alice_sse2_task, timeout=1.0)

                # Rotating a revoked peer marks reactivated_from_revoked=True in response & audit!
                r_react = await client.post(
                    f"{ROUTE_ADMIN_API_PREFIX}/peers/alice/rotate",
                    headers=hdr,
                )
                assert r_react.status_code == 200
                assert r_react.json()["reactivated_from_revoked"] is True
                audit_items, _ = app.state.audit_log.query(limit=5, action="peer.rotate")
                assert "reactivated_from_revoked=True" in audit_items[0].detail

                # Admin logout terminates bound Admin SSE stream immediately!
                admin_cookie = client.cookies.get("ph_admin")
                assert admin_cookie is not None
                admin_session = app.state.admin_auth.verify_session(admin_cookie)
                async with app.state.event_bus.subscribe(
                    "admin",
                    "127.0.0.1",
                    session_id=admin_session.jti,
                    expires_at=float(admin_session.expires_at),
                ) as admin_sse:
                    admin_sse_task = asyncio.create_task(_drain_until_closed(admin_sse))
                    await asyncio.sleep(0.02)

                    r_out = await client.post(f"{ROUTE_ADMIN_API_PREFIX}/auth/logout", headers=hdr)
                    assert r_out.status_code == 200
                    await asyncio.wait_for(admin_sse_task, timeout=1.0)


# ---------------------------------------------------------------------------
# CR-S-05: election.record_synced_rev bounded memory & connected peer priority
# ---------------------------------------------------------------------------


class TestCrS05ElectionSyncedRevsHardening:
    def test_synthetic_untracked_ids_ignored_and_connected_peers_protected_from_eviction(
        self,
    ) -> None:
        election = StandbyElection()
        election.register_peer("real-host-1")
        election.register_peer("real-host-2")
        election.record_synced_rev("real-host-1", 10)
        election.record_synced_rev("real-host-2", 12)

        # Flood 5,000 synthetic unknown IDs -> ZERO inserted, real peers untouched!
        for i in range(5000):
            election.record_synced_rev(f"synthetic-attacker-{i}", 999)

        assert election._synced_revs == {"real-host-1": 10, "real-host-2": 12}  # noqa: SLF001

        # Registered (known_peer_ids) disconnected peers are tracked, but trimming ALWAYS
        # evicts disconnected entries BEFORE connected peers in self._peers!
        for i in range(4200):
            pid = f"registered-offline-{i}"
            election.record_synced_rev(pid, 5, known_peer_ids={pid})

        assert len(election._synced_revs) <= 4096  # noqa: SLF001
        assert election._synced_revs.get("real-host-1") == 10  # noqa: SLF001
        assert election._synced_revs.get("real-host-2") == 12  # noqa: SLF001

    async def test_ws_hub_record_synced_rev_avoids_sync_sqlite_io_on_event_loop(
        self, tmp_path: Path
    ) -> None:
        store = _make_store(tmp_path)
        registry = PeerRegistryStore(tmp_path / "peers.db")
        await registry.issue_peer("registered-peer", role="participant")

        def _forbid_sync_lookup(peer_id: str) -> Any:
            raise AssertionError(f"get_peer_sync({peer_id!r}) must not run on the event loop")

        registry.get_peer_sync = _forbid_sync_lookup  # type: ignore[method-assign]
        election = StandbyElection()
        hub = WsHub(
            session_store=store,
            election=election,
            proxy=NullProxyAdapter(),
            slot_allocator=SlotAllocator(),
            event_bus=EventBus(),
            peer_registry=registry,
            api_key=_API_KEY,
        )

        # Unknown peer -> ignored with ZERO SQLite lookup.
        hub.record_synced_rev("unknown-attacker", 99)
        assert "unknown-attacker" not in election._synced_revs  # noqa: SLF001

        # In-memory registered peer -> recorded cleanly with ZERO SQLite lookup.
        hub.register_known_peer("registered-peer")
        hub.record_synced_rev("registered-peer", 7)
        assert election._synced_revs.get("registered-peer") == 7  # noqa: SLF001

        # After unregister (revoke), unknown updates are ignored again.
        hub.unregister_known_peer("registered-peer")
        hub.record_synced_rev("registered-peer", 8)
        assert election._synced_revs.get("registered-peer") == 7  # noqa: SLF001

        # Optional known_peer=True hint works without touching SQLite.
        hub.record_synced_rev("hinted-peer", 11, known_peer=True)
        assert election._synced_revs.get("hinted-peer") == 11  # noqa: SLF001
