"""FastAPI application factory, managed lifespan, and ``peerhost-server`` entrypoint.

Calling :func:`create_app` with ``settings=None`` performs zero filesystem I/O
and defers settings loading + fail-fast runtime validation until FastAPI lifespan
startup so importing ``app.main`` has no side effects.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import json
import logging
import os
import secrets
import time
from collections import deque
from collections.abc import AsyncIterator, Awaitable, Callable, Sequence
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import anyio
from fastapi import FastAPI, Request, status
from fastapi.responses import JSONResponse
from pydantic import ValidationError
from starlette.requests import HTTPConnection

from peerhost import __version__
from peerhost.server.admin_auth import AdminAuthService
from peerhost.server.admin_files import AdminFileStore
from peerhost.server.api import (
    admin_router,
    distribution_router,
    session_router,
    world_router,
)
from peerhost.server.api.admin import AdminApiError
from peerhost.server.api.deps import (
    get_telemetry_context_section,
    is_https_request,
    record_recent_event,
    utc_now_iso,
)
from peerhost.server.audit_log import AuditLogStore
from peerhost.server.auth import TokenService
from peerhost.server.client_logs import ClientLogStore
from peerhost.server.config import (
    ServerSettings,
    apply_admin_settings_overrides,
    build_world_sync_policy,
    load_admin_settings_overrides,
)
from peerhost.server.distribution import ClientDistributionStore
from peerhost.server.election import StandbyElection
from peerhost.server.event_bus import EventBus
from peerhost.server.pack_store import LocalPackBackend, PackBackend, S3PackBackend
from peerhost.server.peer_registry import PeerRegistryStore
from peerhost.server.proxy import (
    GateConnectRpcAdapter,
    NullProxyAdapter,
    ProxyPort,
    SlotAllocator,
)
from peerhost.server.rate_limit import RateLimiter
from peerhost.server.session_store import EpochStaleError, SessionStore
from peerhost.server.snapshot_store import SnapshotNotFoundError, SnapshotStore
from peerhost.server.telemetry import TelemetryCollector
from peerhost.server.tunnel import ApiTunnelManager
from peerhost.server.world_store import WorldStore
from peerhost.server.ws_hub import WS_MAX_FRAME_BYTES, WsHub
from peerhost.shared.anvil import DEFAULT_MAX_MCA_BYTES
from peerhost.shared.files import StatCache, read_json
from peerhost.shared.logging_utils import NonBlockingJsonlLogWriter, request_id_var
from peerhost.shared.policy import DEFAULT_DISTRIBUTION_POLICY, SyncPolicy
from peerhost.shared.protocol import (
    REQUEST_ID_HEADER,
    ROUTE_ADMIN_API_PREFIX,
    ROUTE_ADMIN_PREFIX,
    ROUTE_WORLD_BLOBS_BATCH,
    ROUTE_WORLD_BLOBS_FETCH,
    ROUTE_WORLD_BLOBS_MISSING,
    ROUTE_WORLD_BLOBS_PRESIGN,
    ROUTE_WORLD_CLIENT_LOGS,
    ROUTE_WORLD_EVENTS,
    ROUTE_WORLD_FILES,
    ROUTE_WORLD_SESSION,
    ROUTE_WORLD_SNAPSHOTS,
)

logger = logging.getLogger(__name__)

_TRUTHY_ENV_VALUES: frozenset[str] = frozenset({"1", "true", "yes", "on"})
_ADMIN_CSP: bytes = (
    b"default-src 'self'; "
    b"script-src 'self'; "
    b"style-src 'self'; "
    b"img-src 'self' data:; "
    b"font-src 'self'; "
    b"connect-src 'self'; "
    b"object-src 'none'; "
    b"base-uri 'none'; "
    b"form-action 'self'; "
    b"frame-ancestors 'none'"
)
_ADMIN_PERMISSIONS_POLICY: bytes = b"camera=(), microphone=(), geolocation=()"
_CONSOLE_RATE_LIMIT_REQUESTS: int = 15
_CONSOLE_RATE_LIMIT_WINDOW_SECONDS: int = 60
_RECENT_EVENTS_MAXLEN: int = 50
_DEFAULT_ADMIN_STATIC_DIR: Path = (Path(__file__).resolve().parent / "static").resolve()

_DEFAULT_BODY_LIMIT_BYTES: int = 64 * 1024
_CLIENT_LOGS_BODY_LIMIT_BYTES: int = 256 * 1024
_BLOBS_JSON_BODY_LIMIT_BYTES: int = 512 * 1024
_SNAPSHOT_COMMIT_BODY_LIMIT_BYTES: int = 8 * 1024 * 1024
_ADMIN_FILE_CONTENT_BODY_LIMIT_BYTES: int = 3 * 1024 * 1024
_ADMIN_UPLOAD_CHUNK_BODY_LIMIT_BYTES: int = 5 * 1024 * 1024
_ADMIN_ADDON_BODY_LIMIT_BYTES: int = 256 * 1024 * 1024
_FALLBACK_BATCH_WIRE_LIMIT_BYTES: int = 64 * 1024 * 1024
_FALLBACK_WORLD_UPLOAD_LIMIT_BYTES: int = 100 * 1024 * 1024
_DEFAULT_BODY_IDLE_TIMEOUT_SECONDS: float = 5.0
_DEFAULT_BODY_TOTAL_TIMEOUT_SECONDS: float = 15.0
_HSTS_HEADER_VALUE: bytes = b"max-age=31536000; includeSubDomains"

_ASGIApp = Callable[
    [
        dict[str, Any],
        Callable[[], Awaitable[dict[str, Any]]],
        Callable[[dict[str, Any]], Awaitable[None]],
    ],
    Awaitable[None],
]


class _BodyTooLargeError(Exception):
    """Internal ASGI guard error raised when a streamed request body exceeds its route cap."""

    def __init__(self, max_bytes: int, *, is_admin_api: bool = False) -> None:
        self.max_bytes = max_bytes
        self.is_admin_api = is_admin_api
        super().__init__(f"Request body exceeds maximum allowed size ({max_bytes} bytes).")

    def to_response_body(self) -> dict[str, Any]:
        payload: dict[str, Any] = {"detail": str(self)}
        if self.is_admin_api:
            payload["code"] = "PAYLOAD_TOO_LARGE"
        return payload


class _BodyReadTimeoutError(Exception):
    """Internal ASGI guard error raised when a non-streaming request body stalls (F-06)."""

    def __init__(self, *, is_admin_api: bool = False) -> None:
        self.is_admin_api = is_admin_api
        super().__init__("Request body read timed out.")

    def to_response_body(self) -> dict[str, Any]:
        payload: dict[str, Any] = {"detail": str(self)}
        if self.is_admin_api:
            payload["code"] = "REQUEST_TIMEOUT"
        return payload


def _is_streaming_upload_route(method: str, path: str) -> bool:
    """Return ``True`` for large binary streaming routes that manage their own chunk timeouts."""
    if method == "POST" and path == ROUTE_WORLD_BLOBS_BATCH:
        return True
    if method in ("POST", "PUT") and path == f"{ROUTE_ADMIN_API_PREFIX}/files/upload/chunk":
        return True
    if method == "POST" and path.startswith(f"{ROUTE_ADMIN_API_PREFIX}/addons/"):
        return True
    return method == "POST" and path.startswith(f"{ROUTE_WORLD_FILES}/")


def _resolve_body_limit(
    method: str,
    path: str,
    settings: ServerSettings | None,
) -> int:
    """Resolve the pre-auth HTTP request body-size cap in bytes for ``(method, path)``."""
    if method == "POST" and path == ROUTE_WORLD_SNAPSHOTS:
        return (
            settings.max_snapshot_commit_raw_bytes
            if settings is not None
            else _SNAPSHOT_COMMIT_BODY_LIMIT_BYTES
        )
    if method == "POST" and path == ROUTE_WORLD_CLIENT_LOGS:
        return _CLIENT_LOGS_BODY_LIMIT_BYTES
    if method == "POST" and path in (
        ROUTE_WORLD_BLOBS_MISSING,
        ROUTE_WORLD_BLOBS_FETCH,
        ROUTE_WORLD_BLOBS_PRESIGN,
    ):
        return _BLOBS_JSON_BODY_LIMIT_BYTES
    if method == "PUT" and path == f"{ROUTE_ADMIN_API_PREFIX}/files/content":
        return _ADMIN_FILE_CONTENT_BODY_LIMIT_BYTES
    if method == "POST" and path == ROUTE_WORLD_BLOBS_BATCH:
        return (
            settings.max_batch_wire_bytes
            if settings is not None
            else _FALLBACK_BATCH_WIRE_LIMIT_BYTES
        )
    if method in ("POST", "PUT") and path == f"{ROUTE_ADMIN_API_PREFIX}/files/upload/chunk":
        return _ADMIN_UPLOAD_CHUNK_BODY_LIMIT_BYTES
    if method == "POST" and path.startswith(f"{ROUTE_ADMIN_API_PREFIX}/addons/"):
        return _ADMIN_ADDON_BODY_LIMIT_BYTES
    if method == "POST" and path.startswith(f"{ROUTE_WORLD_FILES}/"):
        return (
            settings.max_upload_bytes
            if settings is not None
            else _FALLBACK_WORLD_UPLOAD_LIMIT_BYTES
        )
    return _DEFAULT_BODY_LIMIT_BYTES


async def _send_asgi_json(
    send: Callable[[dict[str, Any]], Awaitable[None]],
    *,
    status_code: int,
    payload: dict[str, Any],
    head_only: bool = False,
) -> None:
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    await send(
        {
            "type": "http.response.start",
            "status": status_code,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(body)).encode("ascii")),
            ],
        }
    )
    await send(
        {
            "type": "http.response.body",
            "body": b"" if head_only else body,
            "more_body": False,
        }
    )


class _RequestGuardMiddleware:
    """Pure ASGI middleware for fail-closed admin 404 (SEC-09) and pre-auth body caps/timeouts."""

    def __init__(self, app: _ASGIApp, *, fastapi_app: FastAPI) -> None:
        self._app = app
        self._fastapi_app = fastapi_app

    async def __call__(
        self,
        scope: dict[str, Any],
        receive: Callable[[], Awaitable[dict[str, Any]]],
        send: Callable[[dict[str, Any]], Awaitable[None]],
    ) -> None:
        if scope.get("type") != "http":
            await self._app(scope, receive, send)
            return

        method = str(scope.get("method", "GET")).upper()
        path = str(scope.get("path", ""))
        is_admin_route = path == ROUTE_ADMIN_PREFIX or path.startswith(
            f"{ROUTE_ADMIN_PREFIX}/"
        )
        is_admin_api_route = path == ROUTE_ADMIN_API_PREFIX or path.startswith(
            f"{ROUTE_ADMIN_API_PREFIX}/"
        )

        # SEC-09: Fail closed with HTTP 404 for ANY HTTP method to /admin or /admin/*
        # whenever PEERHOST_ADMIN_KEY is unset (prevents 405 & 422 leaks before routing/parsing).
        if is_admin_route:
            admin_auth: AdminAuthService | None = getattr(
                self._fastapi_app.state, "admin_auth", None
            )
            if admin_auth is None or not admin_auth.enabled:
                await _send_asgi_json(
                    send,
                    status_code=status.HTTP_404_NOT_FOUND,
                    payload={"detail": "Not found."},
                    head_only=(method == "HEAD"),
                )
                return

        # SEC-02 / F-06: Enforce per-route pre-auth HTTP body-size cap and body-read timeouts.
        settings: ServerSettings | None = getattr(self._fastapi_app.state, "settings", None)
        max_bytes = _resolve_body_limit(method, path, settings)
        enforce_body_timeout = not _is_streaming_upload_route(method, path)
        idle_timeout = (
            settings.body_read_idle_timeout_seconds
            if settings is not None
            else _DEFAULT_BODY_IDLE_TIMEOUT_SECONDS
        )
        total_timeout = (
            settings.body_read_total_timeout_seconds
            if settings is not None
            else _DEFAULT_BODY_TOTAL_TIMEOUT_SECONDS
        )

        for raw_name, raw_value in scope.get("headers", ()):
            if raw_name.lower() == b"content-length":
                text_val = raw_value.decode("latin-1").strip()
                if text_val.isascii() and text_val.isdigit() and int(text_val) > max_bytes:
                    err = _BodyTooLargeError(max_bytes, is_admin_api=is_admin_api_route)
                    await _send_asgi_json(
                        send,
                        status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                        payload=err.to_response_body(),
                        head_only=(method == "HEAD"),
                    )
                    return

        received_bytes = 0
        response_started = False
        body_done = False
        body_started_mono: float | None = None
        too_large_error: _BodyTooLargeError | None = None
        timeout_error: _BodyReadTimeoutError | None = None

        async def _bounded_receive() -> dict[str, Any]:
            nonlocal received_bytes, too_large_error, timeout_error, body_done, body_started_mono
            if enforce_body_timeout and not body_done:
                now = time.monotonic()
                if body_started_mono is None:
                    body_started_mono = now
                remaining_total = total_timeout - (now - body_started_mono)
                if remaining_total <= 0:
                    timeout_error = _BodyReadTimeoutError(is_admin_api=is_admin_api_route)
                    raise timeout_error
                wait_limit = min(idle_timeout, remaining_total)
                try:
                    message = await asyncio.wait_for(receive(), timeout=wait_limit)
                except TimeoutError as exc:
                    timeout_error = _BodyReadTimeoutError(is_admin_api=is_admin_api_route)
                    raise timeout_error from exc
            else:
                message = await receive()

            if message.get("type") == "http.request":
                chunk = message.get("body", b"")
                if isinstance(chunk, (bytes, bytearray, memoryview)):
                    received_bytes += len(chunk)
                    if received_bytes > max_bytes:
                        too_large_error = _BodyTooLargeError(
                            max_bytes, is_admin_api=is_admin_api_route
                        )
                        raise too_large_error
                if not message.get("more_body", False):
                    body_done = True
            return message

        async def _tracked_send(message: dict[str, Any]) -> None:
            nonlocal response_started
            if (too_large_error is not None or timeout_error is not None) and not response_started:
                # Suppress FastAPI's generic 400 body-parse error so we always return 413/408.
                return
            if message.get("type") == "http.response.start":
                response_started = True
            await send(message)

        try:
            await self._app(scope, _bounded_receive, _tracked_send)
        except _BodyTooLargeError as exc:
            too_large_error = exc
            if response_started:
                raise
        except _BodyReadTimeoutError as exc:
            timeout_error = exc
            if response_started:
                raise

        if too_large_error is not None and not response_started:
            await _send_asgi_json(
                send,
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                payload=too_large_error.to_response_body(),
                head_only=(method == "HEAD"),
            )
        elif timeout_error is not None and not response_started:
            await _send_asgi_json(
                send,
                status_code=status.HTTP_408_REQUEST_TIMEOUT,
                payload=timeout_error.to_response_body(),
                head_only=(method == "HEAD"),
            )


class _SecurityHeadersMiddleware:
    """Pure ASGI middleware appending defensive HTTP response headers without buffering."""

    def __init__(self, app: _ASGIApp, *, fastapi_app: FastAPI | None = None) -> None:
        self._app = app
        self._fastapi_app = fastapi_app

    async def __call__(
        self,
        scope: dict[str, Any],
        receive: Callable[[], Awaitable[dict[str, Any]]],
        send: Callable[[dict[str, Any]], Awaitable[None]],
    ) -> None:
        if scope.get("type") != "http":
            await self._app(scope, receive, send)
            return

        path = str(scope.get("path", ""))
        is_session_route = path == ROUTE_WORLD_SESSION or path.startswith(
            f"{ROUTE_WORLD_SESSION}/"
        )
        is_admin_route = path == ROUTE_ADMIN_PREFIX or path.startswith(
            f"{ROUTE_ADMIN_PREFIX}/"
        )
        is_admin_api_route = path == ROUTE_ADMIN_API_PREFIX or path.startswith(
            f"{ROUTE_ADMIN_API_PREFIX}/"
        )
        is_world_events_route = path == ROUTE_WORLD_EVENTS

        settings: ServerSettings | None = (
            getattr(self._fastapi_app.state, "settings", None)
            if self._fastapi_app is not None
            else None
        )
        if settings is not None:
            https_active = is_https_request(HTTPConnection(scope), settings)
        else:
            https_active = str(scope.get("scheme", "")).lower() == "https"

        async def _send_with_headers(message: dict[str, Any]) -> None:
            if message.get("type") == "http.response.start":
                raw_headers: list[tuple[bytes, bytes]] = list(message.get("headers", []))
                present = {key.lower() for key, _ in raw_headers}
                if b"x-content-type-options" not in present:
                    raw_headers.append((b"x-content-type-options", b"nosniff"))
                if https_active and b"strict-transport-security" not in present:
                    raw_headers.append((b"strict-transport-security", _HSTS_HEADER_VALUE))
                if is_admin_route:
                    if b"content-security-policy" not in present:
                        raw_headers.append((b"content-security-policy", _ADMIN_CSP))
                    if b"x-frame-options" not in present:
                        raw_headers.append((b"x-frame-options", b"DENY"))
                    if b"referrer-policy" not in present:
                        raw_headers.append((b"referrer-policy", b"no-referrer"))
                    if b"permissions-policy" not in present:
                        raw_headers.append((b"permissions-policy", _ADMIN_PERMISSIONS_POLICY))
                if is_admin_api_route or is_world_events_route:
                    raw_headers = [
                        (k, v) for k, v in raw_headers if k.lower() != b"cache-control"
                    ]
                    raw_headers.append((b"cache-control", b"no-store"))
                elif is_session_route and b"cache-control" not in present:
                    raw_headers.append((b"cache-control", b"no-store"))
                message = {**message, "headers": raw_headers}
            await send(message)

        await self._app(scope, receive, _send_with_headers)


class _RequestIdMiddleware:
    """Pure ASGI middleware assigning a fresh server-generated ``X-Request-ID`` per HTTP call."""

    _HEADER_BYTES: bytes = REQUEST_ID_HEADER.lower().encode("ascii")

    def __init__(self, app: _ASGIApp) -> None:
        self._app = app

    async def __call__(
        self,
        scope: dict[str, Any],
        receive: Callable[[], Awaitable[dict[str, Any]]],
        send: Callable[[dict[str, Any]], Awaitable[None]],
    ) -> None:
        if scope.get("type") != "http":
            await self._app(scope, receive, send)
            return

        req_id = secrets.token_hex(8)
        state = scope.get("state")
        if isinstance(state, dict):
            state["request_id"] = req_id
        else:
            scope["state"] = {"request_id": req_id}

        req_id_bytes = req_id.encode("ascii")
        ctx_token = request_id_var.set(req_id)

        async def _send_with_req_id(message: dict[str, Any]) -> None:
            if message.get("type") == "http.response.start":
                raw_headers: list[tuple[bytes, bytes]] = [
                    (k, v)
                    for k, v in message.get("headers", [])
                    if k.lower() != self._HEADER_BYTES
                ]
                raw_headers.append((self._HEADER_BYTES, req_id_bytes))
                message = {**message, "headers": raw_headers}
            await send(message)

        try:
            await self._app(scope, receive, _send_with_req_id)
        finally:
            request_id_var.reset(ctx_token)


def _env_flag_enabled(name: str) -> bool:
    raw = os.environ.get(name)
    if not raw:
        return False
    return raw.strip().casefold() in _TRUTHY_ENV_VALUES


def _build_world_sync_policy(settings: ServerSettings) -> SyncPolicy:
    """Derive the active ``WorldStore`` :class:`SyncPolicy` with dynamic JAR restrictions."""
    return build_world_sync_policy(settings)


def _is_session_locked_sync(app: FastAPI) -> bool:
    """Non-blocking thread-safe snapshot check of whether ``session.json`` holds a live lock."""
    session_store: SessionStore | None = getattr(app.state, "session_store", None)
    if session_store is None:
        return False
    try:
        record = read_json(session_store.session_file, default=None)
    except (OSError, ValueError):
        return False
    if not isinstance(record, dict) or not record.get("is_locked"):
        return False
    timestamps = record.get("timestamps")
    if not isinstance(timestamps, dict):
        return False
    raw_exp = timestamps.get("expires_at")
    if not isinstance(raw_exp, str) or not raw_exp:
        return False
    try:
        expires_at = datetime.fromisoformat(raw_exp.replace("Z", "+00:00"))
    except ValueError:
        return False
    if expires_at.tzinfo is None:
        expires_at = expires_at.replace(tzinfo=UTC)
    return datetime.now(UTC) < expires_at.astimezone(UTC)


def _build_pack_backend(settings: ServerSettings) -> PackBackend | None:
    """Instantiate the configured ``PackBackend`` with zero filesystem writes."""
    if settings.pack_backend == "loose":
        return None
    if settings.pack_backend == "local":
        return LocalPackBackend(settings.resolved_packs_dir)
    if settings.pack_backend == "s3":
        return S3PackBackend(
            endpoint_url=settings.pack_s3_endpoint,
            bucket=settings.pack_s3_bucket,
            access_key_id=settings.pack_s3_access_key_id,
            secret_access_key=settings.pack_s3_secret_access_key,
            region=settings.pack_s3_region,
            prefix=settings.pack_s3_prefix,
            allow_insecure_http=settings.pack_s3_allow_insecure_http,
        )
    raise ValueError(f"Unsupported pack_backend: {settings.pack_backend!r}")


def _attach_services(app: FastAPI, settings: ServerSettings) -> None:
    """Instantiate and wire all v2 + v3 server modules onto ``app.state`` with zero disk I/O."""
    policy = build_world_sync_policy(settings)
    token_service = TokenService(
        settings.secret_key,
        algorithm=settings.algorithm,
        default_ttl_seconds=settings.token_ttl_seconds,
    )
    session_store = SessionStore(
        settings.resolved_meta_dir,
        token_service,
        heartbeat_interval=settings.heartbeat_interval,
        lock_timeout=settings.lock_timeout,
    )
    world_store = WorldStore(
        settings.resolved_world_dir,
        policy=policy,
        stat_cache=StatCache(),
        max_upload_bytes=settings.max_upload_bytes,
        max_concurrent_uploads=settings.max_concurrent_uploads,
        upload_chunk_timeout_seconds=settings.upload_chunk_timeout_seconds,
        max_world_bytes=settings.max_world_bytes,
        max_world_files=settings.max_world_files,
    )
    distribution_store = ClientDistributionStore(
        settings.repo_root,
        policy=DEFAULT_DISTRIBUTION_POLICY,
        stat_cache=StatCache(),
        version=__version__,
    )
    rate_limiter = RateLimiter(
        max_requests=settings.rate_limit_requests,
        window_seconds=settings.rate_limit_window_seconds,
    )
    auth_failure_limiter = RateLimiter(
        max_requests=settings.rate_limit_requests,
        window_seconds=settings.rate_limit_window_seconds,
    )
    revoked_jti_limiter = RateLimiter(
        max_requests=settings.rate_limit_requests,
        window_seconds=settings.rate_limit_window_seconds,
    )
    console_rate_limiter = RateLimiter(
        max_requests=_CONSOLE_RATE_LIMIT_REQUESTS,
        window_seconds=_CONSOLE_RATE_LIMIT_WINDOW_SECONDS,
    )
    peer_audit_limiter = RateLimiter(
        max_requests=30,
        window_seconds=60,
    )
    client_log_limiter = RateLimiter(
        max_requests=settings.client_log_rate_limit_per_minute,
        window_seconds=60,
    )
    tunnel_manager = ApiTunnelManager(
        settings.resolved_tunnel_dir,
        tunnel_name=settings.api_tunnel_name,
    )

    event_bus = EventBus()
    pack_backend = _build_pack_backend(settings)
    snapshot_store = SnapshotStore(
        settings.resolved_meta_dir / "snapshots.db",
        settings.resolved_blobs_dir,
        policy=policy,
        max_batch_wire_bytes=settings.max_batch_wire_bytes,
        max_batch_raw_bytes=settings.max_batch_raw_bytes,
        max_orphan_blob_bytes=settings.max_orphan_blob_bytes,
        max_staging_blob_bytes=settings.max_staging_blob_bytes,
        orphan_staging_grace_seconds=_resolve_maintenance_schedule(settings)[1],
        retain_snapshots=settings.retain_snapshots,
        max_world_bytes=settings.max_world_bytes,
        max_world_files=settings.max_world_files,
        max_file_assembly_bytes=max(DEFAULT_MAX_MCA_BYTES, settings.max_upload_bytes),
        pack_backend=pack_backend,
        pack_target_bytes=settings.pack_target_bytes,
    )
    election = StandbyElection(max_sync_standbys=settings.standby_max_sync_peers)
    slot_allocator = SlotAllocator(
        base_port=settings.slot_port_start,
        pool_size=settings.slot_port_count,
    )
    proxy: ProxyPort
    if settings.proxy_enabled and settings.gate_api_url:
        proxy = GateConnectRpcAdapter(
            settings.gate_api_url,
            allow_remote_gate_api=settings.allow_remote_gate_api,
            limbo_server=settings.limbo_server,
        )
    else:
        proxy = NullProxyAdapter(limbo_server=settings.limbo_server)

    dead_seconds = settings.ws_lease_timeout
    suspect_seconds = min(dead_seconds * 0.5, max(dead_seconds * 0.25, dead_seconds - 0.05))
    if suspect_seconds >= dead_seconds:
        suspect_seconds = dead_seconds * 0.5

    app.state.head_rev = 0
    app.state.head_world_bytes = 0
    peer_registry = PeerRegistryStore(settings.resolved_meta_dir / "peers.db")
    ws_hub = WsHub(
        session_store,
        election,
        proxy,
        event_bus=event_bus,
        slot_allocator=slot_allocator,
        api_key=settings.api_key,
        require_api_key=settings.require_api_key,
        peer_registry=peer_registry,
        legacy_api_key_role=settings.legacy_api_key_role,
        auth_failure_limiter=auth_failure_limiter,
        revoked_jti_limiter=revoked_jti_limiter,
        get_head_rev=lambda: int(getattr(app.state, "head_rev", 0)),
        get_head_world_bytes=lambda: int(getattr(app.state, "head_world_bytes", 0)),
        limbo_server=settings.limbo_server,
        ping_interval_seconds=settings.ws_heartbeat_interval,
        suspect_seconds=suspect_seconds,
        dead_seconds=dead_seconds,
    )
    audit_log = AuditLogStore(
        settings.resolved_meta_dir / "audit.db",
        max_rows=settings.admin_audit_max_rows,
        event_bus=event_bus,
    )
    client_logs = ClientLogStore(
        settings.resolved_meta_dir / "client_logs.db",
        max_rows=settings.client_log_max_rows,
        event_bus=event_bus,
    )
    admin_auth = AdminAuthService(
        secret_key=settings.secret_key,
        admin_key=settings.admin_key,
        api_key=settings.api_key,
        session_ttl_seconds=settings.admin_session_ttl_seconds,
        on_revoke_jti=audit_log.record_revoked_jti,
    )
    admin_files = AdminFileStore(
        settings.resolved_world_dir,
        settings.resolved_meta_dir,
        policy=policy,
        server_jar=settings.server_jar,
        max_upload_bytes=settings.max_upload_bytes,
        max_world_bytes=settings.max_world_bytes,
        max_world_files=settings.max_world_files,
        is_host_locked=lambda: _is_session_locked_sync(app),
        on_mutated=lambda _rel: app.state.world_store.invalidate_manifest_cache(),
    )

    telemetry = TelemetryCollector(
        settings.storage_dir,
        get_session_stats=lambda: get_telemetry_context_section("session", {}),
        get_snapshot_stats=lambda: get_telemetry_context_section("snapshots", {}),
        get_election_stats=lambda: get_telemetry_context_section("standby", []),
        get_proxy_stats=lambda: get_telemetry_context_section("proxy", {}),
        get_tunnel_stats=lambda: get_telemetry_context_section("tunnel", {}),
        get_world_stats=lambda: get_telemetry_context_section("world", {}),
        get_recent_events=lambda: get_telemetry_context_section("recent_events", []),
    )

    app.state.settings = settings
    app.state.token_service = token_service
    app.state.session_store = session_store
    app.state.world_store = world_store
    app.state.distribution_store = distribution_store
    app.state.rate_limiter = rate_limiter
    app.state.auth_failure_limiter = auth_failure_limiter
    app.state.revoked_jti_limiter = revoked_jti_limiter
    app.state.console_rate_limiter = console_rate_limiter
    app.state.peer_audit_limiter = peer_audit_limiter
    app.state.client_log_limiter = client_log_limiter
    app.state.peer_registry = peer_registry
    app.state.blob_fetch_semaphore = asyncio.Semaphore(settings.max_concurrent_blob_fetches)
    app.state.tunnel_manager = tunnel_manager
    app.state.event_bus = event_bus
    app.state.snapshot_store = snapshot_store
    app.state.election = election
    app.state.slot_allocator = slot_allocator
    app.state.proxy = proxy
    app.state.ws_hub = ws_hub
    app.state.admin_auth = admin_auth
    app.state.admin_files = admin_files
    app.state.audit_log = audit_log
    app.state.client_logs = client_logs
    app.state.telemetry = telemetry
    app.state.recent_events = deque(maxlen=_RECENT_EVENTS_MAXLEN)
    app.state.admin_static_dir = _DEFAULT_ADMIN_STATIC_DIR
    app.state.snapshot_commit_zstd_semaphore = asyncio.Semaphore(2)
    app.state.monitor_task = None
    app.state.maintenance_task = None
    app.state.gc_task = None
    app.state.server_log_writer = None
    app.state.background_tasks = set()
    app.state.initialized = True


async def _monitor_sessions(
    application: FastAPI,
    session_store: SessionStore,
    event_bus: EventBus,
    interval_seconds: int | None = None,
) -> None:
    """Background task periodically sweeping expired Lease Locks and publishing SSE alerts."""
    while True:
        try:
            expired_sessions = await session_store.drain_expired_sessions()
            ws_hub: WsHub | None = getattr(application.state, "ws_hub", None)
            for expired_host_id, epoch in expired_sessions:
                if ws_hub is not None:
                    ws_hub.demote_host(expired_host_id, expected_epoch=epoch)
                    if expired_host_id is not None:
                        await ws_hub.release_host_slot(expired_host_id, epoch)
                payload = {
                    "host_id": expired_host_id,
                    "host_epoch": epoch,
                    "reason": "lease_timeout",
                    "ts": utc_now_iso(),
                }
                event_id = event_bus.publish("session_expired", payload, channel="world")
                record_recent_event(
                    application.state,
                    event_id=event_id,
                    event="session_expired",
                    data=payload,
                )
            if ws_hub is not None and ws_hub.slot_allocator.active_slots():
                detail = await session_store.get_active_session_detail()
                active_host_id = (
                    detail["host_id"]
                    if detail["is_locked"] and isinstance(detail["host_id"], str)
                    else None
                )
                active_epoch = int(detail["host_epoch"])
                await ws_hub.reconcile_stale_slots(active_host_id, active_epoch)
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("Error while sweeping expired session lock.")
        dynamic_interval = session_store.heartbeat_interval
        sleep_seconds = (
            dynamic_interval
            if dynamic_interval >= 1
            else (interval_seconds if interval_seconds and interval_seconds >= 1 else 1)
        )
        await asyncio.sleep(sleep_seconds)


def _resolve_maintenance_schedule(settings: ServerSettings) -> tuple[float, float]:
    """Resolve effective ``(interval_seconds, grace_seconds)`` across v3 and v3.1 fields."""
    fields_set = settings.model_fields_set
    auto_set = "auto_gc_interval_seconds" in fields_set
    orphan_set = "orphan_gc_interval_seconds" in fields_set
    if orphan_set and not auto_set:
        interval = settings.orphan_gc_interval_seconds
    elif auto_set and not orphan_set:
        interval = settings.auto_gc_interval_seconds
    else:
        interval = min(
            settings.auto_gc_interval_seconds,
            settings.orphan_gc_interval_seconds,
        )

    staging_grace_set = "orphan_staging_grace_seconds" in fields_set
    orphan_grace_set = "orphan_gc_grace_seconds" in fields_set
    if orphan_grace_set and not staging_grace_set:
        grace = settings.orphan_gc_grace_seconds
    elif staging_grace_set and not orphan_grace_set:
        grace = settings.orphan_staging_grace_seconds
    else:
        grace = min(
            settings.orphan_staging_grace_seconds,
            settings.orphan_gc_grace_seconds,
        )
    return interval, grace


async def _storage_maintenance_loop(
    snapshot_store: SnapshotStore,
    ws_hub: WsHub,
    *,
    interval_seconds: float,
    grace_seconds: float,
) -> None:
    """Periodically reclaim orphan blobs and compact fragmented packfiles.

    Sleeps ``interval_seconds`` strictly before its first cycle so startup and tests
    never race, and skips cycles while a Host handoff is active.
    """
    while True:
        await asyncio.sleep(interval_seconds)
        try:
            phase = ws_hub.handoff_state.phase
            if phase not in ("IDLE", "COMPLETE", "ABORT"):
                logger.debug(
                    "Skipping storage maintenance cycle during active handoff phase %s.",
                    phase,
                )
                continue
            gc_res = await snapshot_store.gc_unreferenced_blobs(
                grace_seconds=grace_seconds,
            )
            compact_res = await snapshot_store.compact_packs()
            if (
                gc_res.deleted_blobs > 0
                or compact_res.compacted_packs > 0
                or compact_res.deleted_obsolete_packs > 0
            ):
                logger.info(
                    "Storage maintenance reclaimed %d blob(s) (%d bytes), "
                    "compacted %d pack(s) into %d pack(s), deleted %d obsolete pack(s).",
                    gc_res.deleted_blobs,
                    gc_res.reclaimed_bytes,
                    compact_res.compacted_packs,
                    compact_res.new_packs,
                    compact_res.deleted_obsolete_packs,
                )
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("Error during scheduled storage maintenance cycle.")


def create_app(settings: ServerSettings | None = None) -> FastAPI:
    """Create and configure the PeerHost Coordinator Server FastAPI application.

    When ``settings`` is supplied explicitly, :meth:`ServerSettings.validate_runtime`
    runs immediately and all modules are attached to ``app.state`` with zero SQLite or
    filesystem I/O. When omitted (e.g., compatibility shim ``app = create_app()``),
    settings loading and validation are deferred until lifespan startup so module
    import has zero side effects.
    """
    if settings is not None:
        settings.validate_runtime()

    @asynccontextmanager
    async def lifespan(application: FastAPI) -> AsyncIterator[None]:
        if not getattr(application.state, "initialized", False):
            loaded = ServerSettings.load()
            loaded.validate_runtime()
            _attach_services(application, loaded)

        active_settings: ServerSettings = application.state.settings
        session_store: SessionStore = application.state.session_store
        world_store: WorldStore = application.state.world_store
        snapshot_store: SnapshotStore = application.state.snapshot_store
        audit_log: AuditLogStore = application.state.audit_log
        client_logs: ClientLogStore = application.state.client_logs
        admin_files: AdminFileStore = application.state.admin_files
        event_bus: EventBus = application.state.event_bus
        ws_hub: WsHub = application.state.ws_hub
        proxy: ProxyPort = application.state.proxy
        tunnel_manager: ApiTunnelManager = application.state.tunnel_manager

        active_settings.resolved_world_dir.mkdir(parents=True, exist_ok=True)
        active_settings.resolved_meta_dir.mkdir(parents=True, exist_ok=True)
        active_settings.resolved_blobs_dir.mkdir(parents=True, exist_ok=True)

        server_logger = logging.getLogger("peerhost.server")
        prev_server_log_level: int | None = None
        server_log_writer: NonBlockingJsonlLogWriter | None = None
        if active_settings.server_log_file_enabled:
            try:
                server_log_path = active_settings.resolved_log_dir / "server.jsonl"
                server_log_writer = await anyio.to_thread.run_sync(
                    NonBlockingJsonlLogWriter,
                    server_log_path,
                )
            except (OSError, ValueError) as exc:
                logger.warning("Disabling server JSONL log writer: %s", exc)
                server_log_writer = None
            else:
                if server_logger.level == logging.NOTSET:
                    prev_server_log_level = server_logger.level
                    server_logger.setLevel(logging.INFO)
                server_logger.addHandler(server_log_writer.handler)
                application.state.server_log_writer = server_log_writer

        # Safely load persisted non-secret allowlisted admin settings overrides if present.
        persisted_overrides = await anyio.to_thread.run_sync(
            load_admin_settings_overrides,
            active_settings.resolved_meta_dir,
        )
        if persisted_overrides:
            try:
                active_settings = apply_admin_settings_overrides(
                    active_settings, persisted_overrides
                )
            except (ValidationError, ValueError) as exc:
                logger.warning("Ignoring invalid admin_settings.json overrides: %s", exc)
            else:
                application.state.settings = active_settings
                updated_policy = build_world_sync_policy(active_settings)
                world_store.policy = updated_policy
                snapshot_store.policy = updated_policy
                admin_files.update_policy(
                    updated_policy,
                    server_jar=active_settings.server_jar,
                    max_upload_bytes=active_settings.max_upload_bytes,
                    max_world_bytes=active_settings.max_world_bytes,
                    max_world_files=active_settings.max_world_files,
                    update_world_quotas=True,
                )

        # Propagate active timers/limits after loading admin_settings.json (SEC-11/CR-06).
        session_store.update_timers(
            heartbeat_interval=active_settings.heartbeat_interval,
            lock_timeout=active_settings.lock_timeout,
        )
        world_store.update_limits(
            max_upload_bytes=active_settings.max_upload_bytes,
            max_world_bytes=active_settings.max_world_bytes,
            max_world_files=active_settings.max_world_files,
        )
        snapshot_store.update_limits(
            max_world_bytes=active_settings.max_world_bytes,
            max_world_files=active_settings.max_world_files,
        )

        # Open isolated SQLite WAL stores lazily on lifespan startup.
        await snapshot_store.open()
        await anyio.to_thread.run_sync(audit_log.open)
        await anyio.to_thread.run_sync(client_logs.open)
        persisted_revoked = await anyio.to_thread.run_sync(audit_log.load_active_revoked_jtis)
        if persisted_revoked:
            application.state.admin_auth.load_revoked_jtis(persisted_revoked)
        startup_peer_registry: PeerRegistryStore | None = getattr(
            application.state, "peer_registry", None
        )
        if startup_peer_registry is not None and startup_peer_registry.db_path.exists():
            registered_peers = await startup_peer_registry.list_peers()
            ws_hub.seed_known_peers(p.peer_id for p in registered_peers if p.active)

        # Threat model T2: seed monotonic host_epoch from persisted snapshot history.
        max_snap_epoch = await snapshot_store.max_epoch()
        await session_store.seed_min_epoch(max_snap_epoch)
        head_rev = await snapshot_store.head_rev()
        application.state.head_rev = head_rev
        head_world_bytes = 0
        if head_rev > 0:
            with contextlib.suppress(SnapshotNotFoundError):
                head_summary = await snapshot_store.get_snapshot_summary(head_rev)
                head_world_bytes = head_summary.total_raw_bytes
        application.state.head_world_bytes = head_world_bytes
        ws_hub.sync_head_world_bytes(head_world_bytes)

        removed_tmp = await anyio.to_thread.run_sync(world_store.cleanup_stale_temp_files)
        if removed_tmp:
            logger.info(
                "Removed %d stale temporary upload file(s) from world storage.",
                removed_tmp,
            )

        removed_uploads = await anyio.to_thread.run_sync(admin_files.cleanup_stale_uploads)
        if removed_uploads:
            logger.info(
                "Removed %d stale admin chunked upload session(s).",
                removed_uploads,
            )

        logger.info("PeerHost Coordinator Server v%s starting.", __version__)
        monitor_task = asyncio.create_task(
            _monitor_sessions(
                application,
                session_store,
                event_bus,
                active_settings.heartbeat_interval,
            ),
            name="peerhost-session-monitor",
        )
        application.state.monitor_task = monitor_task
        maintenance_interval, maintenance_grace = _resolve_maintenance_schedule(active_settings)
        maintenance_task: asyncio.Task[None] | None = None
        if maintenance_interval > 0.0:
            maintenance_task = asyncio.create_task(
                _storage_maintenance_loop(
                    snapshot_store,
                    ws_hub,
                    interval_seconds=maintenance_interval,
                    grace_seconds=maintenance_grace,
                ),
                name="peerhost-storage-maintenance",
            )
        application.state.maintenance_task = maintenance_task
        application.state.gc_task = maintenance_task
        await ws_hub.start()

        if active_settings.enable_tunnel:
            await tunnel_manager.start()

        try:
            yield
        finally:
            logger.info("PeerHost Coordinator Server shutting down.")
            application.state.monitor_task = None
            application.state.maintenance_task = None
            application.state.gc_task = None
            if not monitor_task.done():
                monitor_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await monitor_task
            if maintenance_task is not None:
                if not maintenance_task.done():
                    maintenance_task.cancel()
                with contextlib.suppress(asyncio.CancelledError):
                    await maintenance_task
            bg_tasks: set[asyncio.Task[Any]] = getattr(application.state, "background_tasks", set())
            for task in list(bg_tasks):
                if not task.done():
                    task.cancel()
            for task in list(bg_tasks):
                with contextlib.suppress(asyncio.CancelledError, Exception):
                    await task
            bg_tasks.clear()
            await ws_hub.stop()
            event_bus.close_all()
            await proxy.close()
            await snapshot_store.close()
            await anyio.to_thread.run_sync(client_logs.close)
            await anyio.to_thread.run_sync(audit_log.close)
            peer_registry: PeerRegistryStore | None = getattr(
                application.state, "peer_registry", None
            )
            if peer_registry is not None:
                await peer_registry.close()
            await tunnel_manager.stop()
            if server_log_writer is not None:
                server_logger.removeHandler(server_log_writer.handler)
                if prev_server_log_level is not None:
                    server_logger.setLevel(prev_server_log_level)
                application.state.server_log_writer = None
                await anyio.to_thread.run_sync(server_log_writer.close)

    docs_enabled = (
        settings.enable_docs
        if settings is not None
        else _env_flag_enabled("PEERHOST_ENABLE_DOCS")
    )
    application = FastAPI(
        title="PeerHost",
        version=__version__,
        lifespan=lifespan,
        docs_url="/docs" if docs_enabled else None,
        redoc_url="/redoc" if docs_enabled else None,
        openapi_url="/openapi.json" if docs_enabled else None,
    )
    # Middleware order (LIFO): _RequestIdMiddleware runs outermost so every HTTP response
    # (including 404/408/413 from _RequestGuardMiddleware) gets a server-generated X-Request-ID.
    application.add_middleware(_RequestGuardMiddleware, fastapi_app=application)
    application.add_middleware(_SecurityHeadersMiddleware, fastapi_app=application)
    application.add_middleware(_RequestIdMiddleware)

    if settings is not None:
        _attach_services(application, settings)
    else:
        application.state.initialized = False

    @application.exception_handler(_BodyTooLargeError)
    async def _body_too_large_exception_handler(
        _request: Request,
        exc: _BodyTooLargeError,
    ) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            content=exc.to_response_body(),
        )

    @application.exception_handler(_BodyReadTimeoutError)
    async def _body_read_timeout_exception_handler(
        _request: Request,
        exc: _BodyReadTimeoutError,
    ) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_408_REQUEST_TIMEOUT,
            content=exc.to_response_body(),
        )

    @application.exception_handler(EpochStaleError)
    async def _epoch_stale_exception_handler(
        _request: Request,
        exc: EpochStaleError,
    ) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_409_CONFLICT,
            content=exc.to_response_body(),
        )

    @application.exception_handler(AdminApiError)
    async def _admin_api_exception_handler(
        _request: Request,
        exc: AdminApiError,
    ) -> JSONResponse:
        return JSONResponse(
            status_code=exc.status_code,
            content=exc.to_response_body(),
            headers=exc.headers,
        )

    @application.exception_handler(Exception)
    async def _unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
        logger.exception(
            "Unhandled server error on %s %s",
            request.method,
            request.url.path,
            exc_info=exc,
        )
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={"detail": "Internal server error"},
        )

    @application.get("/health", status_code=status.HTTP_200_OK, tags=["health"])
    async def health_check() -> dict[str, str]:
        """Anonymous liveness probe for load balancers and smoke checks."""
        return {"status": "ok"}

    application.include_router(session_router)
    application.include_router(world_router)
    application.include_router(distribution_router)
    application.include_router(admin_router)

    return application


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="peerhost-server",
        description="Run the PeerHost Coordinator Server.",
    )
    parser.add_argument(
        "--host",
        type=str,
        default=None,
        help="Bind host address override (defaults to PEERHOST_HOST / config).",
    )
    parser.add_argument(
        "--port",
        type=int,
        default=None,
        help="Bind port override (defaults to PEERHOST_PORT / config).",
    )
    parser.add_argument(
        "--settings-file",
        type=Path,
        default=None,
        help="Optional path to a JSON settings file.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> None:
    """Console script entrypoint for ``peerhost-server``."""
    args = _build_arg_parser().parse_args(argv)

    import uvicorn

    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s [%(name)s] %(message)s",
    )
    overrides: dict[str, Any] = {}
    if args.host is not None:
        overrides["host"] = args.host
    if args.port is not None:
        overrides["port"] = args.port

    settings = ServerSettings.load(settings_file=args.settings_file, **overrides)
    settings.validate_runtime()
    application = create_app(settings)
    uvicorn.run(
        application,
        host=settings.host,
        port=settings.port,
        proxy_headers=False,
        ws_max_size=WS_MAX_FRAME_BYTES,
        limit_concurrency=settings.max_concurrent_connections,
    )


__all__ = ["create_app", "main"]
