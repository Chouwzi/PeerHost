"""FastAPI application factory, managed lifespan, and ``peerhost-server`` entrypoint.

Calling :func:`create_app` with ``settings=None`` performs zero filesystem I/O
and defers settings loading + fail-fast runtime validation until FastAPI lifespan
startup so importing ``app.main`` has no side effects.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import logging
import os
import shlex
from collections.abc import AsyncIterator, Awaitable, Callable, Sequence
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import anyio
from fastapi import FastAPI, Request, status
from fastapi.responses import JSONResponse

from peerhost import __version__
from peerhost.server.api import distribution_router, session_router, world_router
from peerhost.server.auth import TokenService
from peerhost.server.config import ServerSettings
from peerhost.server.distribution import ClientDistributionStore
from peerhost.server.rate_limit import RateLimiter
from peerhost.server.session_store import SessionStore
from peerhost.server.tunnel import ApiTunnelManager
from peerhost.server.world_store import WorldStore
from peerhost.shared.files import StatCache
from peerhost.shared.policy import DEFAULT_DISTRIBUTION_POLICY, DEFAULT_SYNC_POLICY, SyncPolicy
from peerhost.shared.protocol import ROUTE_WORLD_SESSION

logger = logging.getLogger(__name__)

_TRUTHY_ENV_VALUES: frozenset[str] = frozenset({"1", "true", "yes", "on"})
_ASGIApp = Callable[
    [
        dict[str, Any],
        Callable[[], Awaitable[dict[str, Any]]],
        Callable[[dict[str, Any]], Awaitable[None]],
    ],
    Awaitable[None],
]


class _SecurityHeadersMiddleware:
    """Pure ASGI middleware appending defensive HTTP response headers without buffering."""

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

        path = str(scope.get("path", ""))
        is_session_route = path == ROUTE_WORLD_SESSION or path.startswith(
            f"{ROUTE_WORLD_SESSION}/"
        )

        async def _send_with_headers(message: dict[str, Any]) -> None:
            if message.get("type") == "http.response.start":
                raw_headers: list[tuple[bytes, bytes]] = list(message.get("headers", []))
                present = {key.lower() for key, _ in raw_headers}
                if b"x-content-type-options" not in present:
                    raw_headers.append((b"x-content-type-options", b"nosniff"))
                if is_session_route and b"cache-control" not in present:
                    raw_headers.append((b"cache-control", b"no-store"))
                message = {**message, "headers": raw_headers}
            await send(message)

        await self._app(scope, receive, _send_with_headers)


def _env_flag_enabled(name: str) -> bool:
    raw = os.environ.get(name)
    if not raw:
        return False
    return raw.strip().casefold() in _TRUTHY_ENV_VALUES


def _extract_start_command_jars(start_command: str | None) -> list[str]:
    """Extract ``-jar <target>`` values from a legacy ``start_command`` when parseable."""
    if not start_command or not start_command.strip():
        return []
    try:
        parsed_args = shlex.split(start_command, posix=True)
    except ValueError:
        logger.warning("Unable to parse start_command while extracting -jar targets.")
        return []

    targets: list[str] = []
    for idx, arg in enumerate(parsed_args[:-1]):
        if arg == "-jar":
            candidate = parsed_args[idx + 1].strip()
            if candidate and not candidate.startswith("-"):
                targets.append(candidate)
    return targets


def _build_world_sync_policy(settings: ServerSettings) -> SyncPolicy:
    """Derive the active ``WorldStore`` :class:`SyncPolicy` with dynamic JAR restrictions."""
    extra_restricted: list[str] = []
    if settings.server_jar and settings.server_jar.strip():
        extra_restricted.append(settings.server_jar.strip())
    extra_restricted.extend(_extract_start_command_jars(settings.start_command))
    if not extra_restricted:
        return DEFAULT_SYNC_POLICY
    return DEFAULT_SYNC_POLICY.with_extra_restricted(extra_restricted)


def _attach_services(app: FastAPI, settings: ServerSettings) -> None:
    """Instantiate and wire all server modules onto ``app.state``."""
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
        policy=_build_world_sync_policy(settings),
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
    tunnel_manager = ApiTunnelManager(
        settings.resolved_tunnel_dir,
        tunnel_name=settings.api_tunnel_name,
    )

    app.state.settings = settings
    app.state.token_service = token_service
    app.state.session_store = session_store
    app.state.world_store = world_store
    app.state.distribution_store = distribution_store
    app.state.rate_limiter = rate_limiter
    app.state.auth_failure_limiter = auth_failure_limiter
    app.state.tunnel_manager = tunnel_manager
    app.state.monitor_task = None
    app.state.initialized = True


async def _monitor_sessions(session_store: SessionStore, interval_seconds: int) -> None:
    """Background task periodically sweeping expired Lease Locks."""
    while True:
        try:
            await session_store.sweep_expired()
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.exception("Error while sweeping expired session lock.")
        await asyncio.sleep(interval_seconds)


def create_app(settings: ServerSettings | None = None) -> FastAPI:
    """Create and configure the PeerHost Coordinator Server FastAPI application.

    When ``settings`` is supplied explicitly, :meth:`ServerSettings.validate_runtime`
    runs immediately and all modules are attached to ``app.state``. When omitted
    (e.g., compatibility shim ``app = create_app()``), settings loading and
    validation are deferred until lifespan startup so module import has zero
    side effects.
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
        tunnel_manager: ApiTunnelManager = application.state.tunnel_manager

        active_settings.resolved_world_dir.mkdir(parents=True, exist_ok=True)
        active_settings.resolved_meta_dir.mkdir(parents=True, exist_ok=True)

        removed_tmp = await anyio.to_thread.run_sync(world_store.cleanup_stale_temp_files)
        if removed_tmp:
            logger.info(
                "Removed %d stale temporary upload file(s) from world storage.",
                removed_tmp,
            )

        logger.info("PeerHost Coordinator Server v%s starting.", __version__)
        monitor_task = asyncio.create_task(
            _monitor_sessions(session_store, active_settings.heartbeat_interval),
            name="peerhost-session-monitor",
        )
        application.state.monitor_task = monitor_task

        if active_settings.enable_tunnel:
            await tunnel_manager.start()

        try:
            yield
        finally:
            logger.info("PeerHost Coordinator Server shutting down.")
            application.state.monitor_task = None
            if not monitor_task.done():
                monitor_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await monitor_task
            await tunnel_manager.stop()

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
    application.add_middleware(_SecurityHeadersMiddleware)

    if settings is not None:
        _attach_services(application, settings)
    else:
        application.state.initialized = False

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
        proxy_headers=settings.trusted_proxy_headers,
        limit_concurrency=settings.max_concurrent_connections,
    )


__all__ = ["create_app", "main"]
