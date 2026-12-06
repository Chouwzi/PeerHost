"""FastAPI dependency providers pulling injected services from ``request.app.state``."""

from __future__ import annotations

from collections.abc import AsyncIterator, Callable
from pathlib import Path
from typing import Annotated, cast

import anyio
from fastapi import Depends, Header, HTTPException, Request, status
from fastapi.responses import StreamingResponse

from peerhost.server.auth import TokenService
from peerhost.server.config import ServerSettings
from peerhost.server.distribution import ClientDistributionStore
from peerhost.server.rate_limit import RateLimiter
from peerhost.server.session_store import SessionStore, SessionUnauthorizedError
from peerhost.server.world_store import WorldStore
from peerhost.shared.files import HASH_CHUNK_SIZE
from peerhost.shared.protocol import API_KEY_HEADER

_MAX_CLIENT_IP_LEN: int = 128


def _state_attr(request: Request, name: str) -> object:
    value = getattr(request.app.state, name, None)
    if value is None:
        raise RuntimeError(f"Application state is missing '{name}'; ensure lifespan startup ran.")
    return value


def get_settings(request: Request) -> ServerSettings:
    """Return the bound :class:`ServerSettings` instance."""
    return cast(ServerSettings, _state_attr(request, "settings"))


def get_token_service(request: Request) -> TokenService:
    """Return the bound :class:`TokenService` instance."""
    return cast(TokenService, _state_attr(request, "token_service"))


def get_session_store(request: Request) -> SessionStore:
    """Return the bound :class:`SessionStore` instance."""
    return cast(SessionStore, _state_attr(request, "session_store"))


def get_world_store(request: Request) -> WorldStore:
    """Return the bound :class:`WorldStore` instance."""
    return cast(WorldStore, _state_attr(request, "world_store"))


def get_distribution_store(request: Request) -> ClientDistributionStore:
    """Return the bound :class:`ClientDistributionStore` instance."""
    return cast(ClientDistributionStore, _state_attr(request, "distribution_store"))


def get_rate_limiter(request: Request) -> RateLimiter:
    """Return the bound :class:`RateLimiter` instance."""
    return cast(RateLimiter, _state_attr(request, "rate_limiter"))


def get_client_ip(
    request: Request,
    settings: Annotated[ServerSettings, Depends(get_settings)],
) -> str:
    """Extract client IP safely, optionally honoring proxy headers when explicitly trusted."""
    if settings.trusted_proxy_headers:
        cf_ip = request.headers.get("CF-Connecting-IP")
        if cf_ip and cf_ip.strip():
            return cf_ip.strip()[:_MAX_CLIENT_IP_LEN]
        xff = request.headers.get("X-Forwarded-For")
        if xff:
            first_hop = xff.split(",", 1)[0].strip()
            if first_hop:
                return first_hop[:_MAX_CLIENT_IP_LEN]

    if request.client is not None and request.client.host:
        return request.client.host[:_MAX_CLIENT_IP_LEN]
    return "unknown"


def _extract_bearer_token(authorization: str | None) -> str | None:
    if not authorization:
        return None
    parts = authorization.strip().split(None, 1)
    if len(parts) != 2 or parts[0].casefold() != "bearer":
        return None
    token = parts[1].strip()
    return token if token else None


def require_bearer_token(
    authorization: Annotated[str | None, Header(alias="Authorization")] = None,
) -> str:
    """Extract a non-empty Bearer token from ``Authorization`` or raise HTTP 401."""
    token = _extract_bearer_token(authorization)
    if token is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or invalid Bearer token.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return token


def require_api_key(
    settings: Annotated[ServerSettings, Depends(get_settings)],
    x_api_key: Annotated[str | None, Header(alias=API_KEY_HEADER)] = None,
) -> None:
    """Enforce ``X-API-Key`` when ``require_api_key`` is enabled or an API key is configured."""
    if not settings.require_api_key and not settings.api_key:
        return
    if not TokenService.verify_api_key(x_api_key, settings.api_key):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing API key.",
        )


async def require_host_token(
    token: Annotated[str, Depends(require_bearer_token)],
    session_store: Annotated[SessionStore, Depends(get_session_store)],
) -> str:
    """Verify the Bearer JWT atomically against the active Lease Lock; return ``host_id``."""
    try:
        return await session_store.verify_active_host(token)
    except SessionUnauthorizedError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(exc),
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc


async def require_read_auth(
    settings: Annotated[ServerSettings, Depends(get_settings)],
    session_store: Annotated[SessionStore, Depends(get_session_store)],
    x_api_key: Annotated[str | None, Header(alias=API_KEY_HEADER)] = None,
    authorization: Annotated[str | None, Header(alias="Authorization")] = None,
) -> None:
    """Authorize read routes via ``X-API-Key`` or active Bearer JWT unless anonymous."""
    if settings.allow_anonymous_read:
        return

    if settings.api_key and TokenService.verify_api_key(x_api_key, settings.api_key):
        return

    token = _extract_bearer_token(authorization)
    if token is not None:
        try:
            await session_store.verify_active_host(token)
            return
        except SessionUnauthorizedError:
            pass

    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Authentication required.",
        headers={"WWW-Authenticate": "Bearer"},
    )


def check_rate_limit(scope: str) -> Callable[..., None]:
    """Build a FastAPI dependency enforcing per-scope, per-client-IP sliding-window limits."""

    def _dependency(
        client_ip: Annotated[str, Depends(get_client_ip)],
        rate_limiter: Annotated[RateLimiter, Depends(get_rate_limiter)],
    ) -> None:
        allowed, retry_after = rate_limiter.allow(f"{scope}:{client_ip}")
        if not allowed:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Too many requests.",
                headers={"Retry-After": str(retry_after)},
            )

    return _dependency


async def iter_file_chunks(
    path: Path,
    *,
    chunk_size: int = HASH_CHUNK_SIZE,
) -> AsyncIterator[bytes]:
    """Stream ``path`` asynchronously in fixed-size chunks without buffering the full file."""
    async with await anyio.open_file(path, "rb") as handle:
        while True:
            chunk = await handle.read(chunk_size)
            if not chunk:
                break
            yield chunk


def stream_file_response(
    path: Path,
    size: int,
    *,
    media_type: str = "application/octet-stream",
) -> StreamingResponse:
    """Create a chunked :class:`StreamingResponse` with ``Content-Length`` header."""
    return StreamingResponse(
        iter_file_chunks(path, chunk_size=HASH_CHUNK_SIZE),
        media_type=media_type,
        headers={"Content-Length": str(size)},
    )


__all__ = [
    "check_rate_limit",
    "get_client_ip",
    "get_distribution_store",
    "get_rate_limiter",
    "get_session_store",
    "get_settings",
    "get_token_service",
    "get_world_store",
    "iter_file_chunks",
    "require_api_key",
    "require_bearer_token",
    "require_host_token",
    "require_read_auth",
    "stream_file_response",
]
