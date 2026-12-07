"""FastAPI dependency providers pulling injected services from ``request.app.state``."""

from __future__ import annotations

import ipaddress
from collections.abc import AsyncIterator, Callable
from pathlib import Path
from typing import Annotated, NoReturn, cast

import anyio
from fastapi import Depends, Header, HTTPException, Request, status
from fastapi.responses import StreamingResponse

from peerhost.server.auth import TokenService, VerifiedToken
from peerhost.server.config import ProxyNetwork, ServerSettings
from peerhost.server.distribution import ClientDistributionStore
from peerhost.server.rate_limit import RateLimiter
from peerhost.server.session_store import SessionStore, SessionUnauthorizedError
from peerhost.server.world_store import WorldStore
from peerhost.shared.files import HASH_CHUNK_SIZE
from peerhost.shared.protocol import API_KEY_HEADER

_MAX_CLIENT_IP_LEN: int = 128
_MIN_DOWNLOAD_RATE_LIMIT: int = 600
_DOWNLOAD_RATE_LIMIT_MULTIPLIER: int = 5

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


class RateLimitExceededError(Exception):
    """Internal signal raised inside locked callbacks when a rate limit is exceeded."""

    def __init__(self, retry_after: int) -> None:
        super().__init__("Too many requests.")
        self.retry_after = retry_after


def raise_rate_limited(retry_after: int) -> NoReturn:
    """Raise HTTP 429 Too Many Requests with ``Retry-After`` header."""
    raise HTTPException(
        status_code=status.HTTP_429_TOO_MANY_REQUESTS,
        detail="Too many requests.",
        headers={"Retry-After": str(retry_after)},
    )


def _state_attr(request: Request, name: str) -> object:
    value = getattr(request.app.state, name, None)
    if value is None:
        raise RuntimeError(f"Application state is missing '{name}'; ensure lifespan startup ran.")
    return value


def get_settings(request: Request) -> ServerSettings:
    """Return the bound :class:`ServerSettings` instance."""
    return cast(ServerSettings, _state_attr(request, "settings"))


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


def get_auth_failure_limiter(request: Request) -> RateLimiter:
    """Return the isolated :class:`RateLimiter` tracking failed auth attempts."""
    return cast(RateLimiter, _state_attr(request, "auth_failure_limiter"))


def _parse_ip(raw: str) -> IPAddress | None:
    cleaned = raw.strip()
    if not cleaned or "%" in cleaned:
        return None
    try:
        return ipaddress.ip_address(cleaned)
    except ValueError:
        return None


def _is_trusted_proxy(ip: IPAddress, networks: tuple[ProxyNetwork, ...]) -> bool:
    for network in networks:
        if ip.version == network.version and ip in network:
            return True
        if (
            isinstance(ip, ipaddress.IPv6Address)
            and ip.ipv4_mapped is not None
            and isinstance(network, ipaddress.IPv4Network)
            and ip.ipv4_mapped in network
        ):
            return True
    return False


def get_client_ip(
    request: Request,
    settings: Annotated[ServerSettings, Depends(get_settings)],
) -> str:
    """Extract client IP safely, honoring forwarding headers only from trusted proxies."""
    peer_raw = (
        request.client.host.strip()
        if request.client is not None and request.client.host and request.client.host.strip()
        else ""
    )
    if not peer_raw:
        return "unknown"

    peer_ip = _parse_ip(peer_raw)
    if (
        settings.trusted_proxy_headers
        and peer_ip is not None
        and _is_trusted_proxy(peer_ip, settings.trusted_proxy_networks)
    ):
        if settings.trust_cf_connecting_ip:
            cf_values = request.headers.getlist("cf-connecting-ip")
            if len(cf_values) == 1:
                cf_ip = _parse_ip(cf_values[0])
                if cf_ip is not None:
                    return str(cf_ip)

        xff_headers = request.headers.getlist("x-forwarded-for")
        if xff_headers:
            hops: list[str] = []
            for header_value in xff_headers:
                hops.extend(part.strip() for part in header_value.split(","))
            for raw_hop in reversed(hops):
                if not raw_hop:
                    continue
                hop_ip = _parse_ip(raw_hop)
                if hop_ip is None:
                    # Stop walking left past a malformed hop rather than trusting spoofed prefixes.
                    break
                if _is_trusted_proxy(hop_ip, settings.trusted_proxy_networks):
                    continue
                return str(hop_ip)

    if peer_ip is not None:
        return str(peer_ip)
    return peer_raw[:_MAX_CLIENT_IP_LEN]


def extract_bearer_token(authorization: str | None) -> str | None:
    """Parse the raw token string from an ``Authorization: Bearer <token>`` header."""
    if not authorization:
        return None
    parts = authorization.strip().split(None, 1)
    if len(parts) != 2 or parts[0].casefold() != "bearer":
        return None
    token = parts[1].strip()
    return token if token else None


def record_auth_failure(
    auth_failure_limiter: RateLimiter,
    client_ip: str,
    *,
    revoked_jti: str | None = None,
) -> None:
    """Record a failed authentication attempt; raise HTTP 429 once the budget is exceeded."""
    if revoked_jti:
        jti_allowed, jti_retry = auth_failure_limiter.allow(f"revoked_jti:{revoked_jti}")
    else:
        jti_allowed, jti_retry = True, 0

    ip_allowed, ip_retry = auth_failure_limiter.allow(f"auth_failure:{client_ip}")
    if not ip_allowed:
        raise_rate_limited(ip_retry)
    if not jti_allowed:
        raise_rate_limited(jti_retry)


def enforce_jti_rate_limit(rate_limiter: RateLimiter, scope: str, jti: str) -> None:
    """Apply a per-scope sliding-window limit keyed by verified JWT ``jti``."""
    allowed, retry_after = rate_limiter.allow(f"{scope}:jti:{jti}")
    if not allowed:
        raise_rate_limited(retry_after)


def require_bearer_token(
    client_ip: Annotated[str, Depends(get_client_ip)],
    auth_failure_limiter: Annotated[RateLimiter, Depends(get_auth_failure_limiter)],
    authorization: Annotated[str | None, Header(alias="Authorization")] = None,
) -> str:
    """Extract a non-empty Bearer token from ``Authorization`` or raise HTTP 401/429."""
    token = extract_bearer_token(authorization)
    if token is None:
        record_auth_failure(auth_failure_limiter, client_ip)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing or invalid Bearer token.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return token


def require_api_key(
    settings: Annotated[ServerSettings, Depends(get_settings)],
    client_ip: Annotated[str, Depends(get_client_ip)],
    auth_failure_limiter: Annotated[RateLimiter, Depends(get_auth_failure_limiter)],
    x_api_key: Annotated[str | None, Header(alias=API_KEY_HEADER)] = None,
) -> None:
    """Enforce ``X-API-Key`` when ``require_api_key`` is enabled or an API key is configured."""
    if not settings.require_api_key and not settings.api_key:
        return
    allowed, retry_after = auth_failure_limiter.check(f"auth_failure:{client_ip}")
    if not allowed:
        raise_rate_limited(retry_after)
    if not TokenService.verify_api_key(x_api_key, settings.api_key):
        record_auth_failure(auth_failure_limiter, client_ip)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing API key.",
        )


def decode_and_check_revoked_bearer(
    token: str,
    session_store: SessionStore,
    auth_failure_limiter: RateLimiter,
    client_ip: str,
) -> VerifiedToken:
    """Cryptographically decode ``token`` and reject throttled revoked JTIs without locking."""
    try:
        verified = session_store.decode_token(token)
    except SessionUnauthorizedError as exc:
        record_auth_failure(auth_failure_limiter, client_ip)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(exc),
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc

    jti_allowed, jti_retry = auth_failure_limiter.check(f"revoked_jti:{verified.jti}")
    if not jti_allowed:
        raise_rate_limited(jti_retry)
    return verified


async def require_host_session(
    token: Annotated[str, Depends(require_bearer_token)],
    client_ip: Annotated[str, Depends(get_client_ip)],
    session_store: Annotated[SessionStore, Depends(get_session_store)],
    auth_failure_limiter: Annotated[RateLimiter, Depends(get_auth_failure_limiter)],
) -> tuple[str, VerifiedToken]:
    """Verify the Bearer JWT atomically against the active Lease Lock."""
    verified = decode_and_check_revoked_bearer(
        token, session_store, auth_failure_limiter, client_ip
    )
    try:
        active_claims = await session_store.verify_active_host_claims(token)
    except SessionUnauthorizedError as exc:
        record_auth_failure(auth_failure_limiter, client_ip, revoked_jti=verified.jti)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(exc),
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc
    return token, active_claims


async def require_host_token(
    host_session: Annotated[tuple[str, VerifiedToken], Depends(require_host_session)],
) -> str:
    """Verify the Bearer JWT atomically against the active Lease Lock; return ``host_id``."""
    return host_session[1].subject


async def require_read_auth(
    settings: Annotated[ServerSettings, Depends(get_settings)],
    client_ip: Annotated[str, Depends(get_client_ip)],
    session_store: Annotated[SessionStore, Depends(get_session_store)],
    auth_failure_limiter: Annotated[RateLimiter, Depends(get_auth_failure_limiter)],
    x_api_key: Annotated[str | None, Header(alias=API_KEY_HEADER)] = None,
    authorization: Annotated[str | None, Header(alias="Authorization")] = None,
) -> None:
    """Authorize read routes via ``X-API-Key`` or active Bearer JWT unless anonymous."""
    if settings.allow_anonymous_read:
        return

    revoked_jti: str | None = None
    token = extract_bearer_token(authorization)
    if token is not None:
        try:
            verified = session_store.decode_token(token)
        except SessionUnauthorizedError:
            verified = None
        if verified is not None:
            jti_allowed, _ = auth_failure_limiter.check(f"revoked_jti:{verified.jti}")
            if jti_allowed:
                try:
                    await session_store.verify_active_host(token)
                    return
                except SessionUnauthorizedError:
                    revoked_jti = verified.jti
            else:
                revoked_jti = verified.jti

    ip_allowed, ip_retry = auth_failure_limiter.check(f"auth_failure:{client_ip}")
    if not ip_allowed:
        raise_rate_limited(ip_retry)

    if settings.api_key and TokenService.verify_api_key(x_api_key, settings.api_key):
        return

    record_auth_failure(auth_failure_limiter, client_ip, revoked_jti=revoked_jti)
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
            raise_rate_limited(retry_after)

    return _dependency


def check_download_rate_limit(scope: str) -> Callable[..., None]:
    """Build a higher-quota rate-limit dependency for file download routes."""

    def _dependency(
        client_ip: Annotated[str, Depends(get_client_ip)],
        settings: Annotated[ServerSettings, Depends(get_settings)],
        rate_limiter: Annotated[RateLimiter, Depends(get_rate_limiter)],
    ) -> None:
        download_limit = max(
            settings.rate_limit_requests * _DOWNLOAD_RATE_LIMIT_MULTIPLIER,
            _MIN_DOWNLOAD_RATE_LIMIT,
        )
        allowed, retry_after = rate_limiter.allow(
            f"{scope}:{client_ip}",
            max_requests=download_limit,
        )
        if not allowed:
            raise_rate_limited(retry_after)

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
    "RateLimitExceededError",
    "check_download_rate_limit",
    "check_rate_limit",
    "decode_and_check_revoked_bearer",
    "enforce_jti_rate_limit",
    "extract_bearer_token",
    "get_auth_failure_limiter",
    "get_client_ip",
    "get_distribution_store",
    "get_rate_limiter",
    "get_session_store",
    "get_settings",
    "get_world_store",
    "iter_file_chunks",
    "raise_rate_limited",
    "record_auth_failure",
    "require_api_key",
    "require_bearer_token",
    "require_host_session",
    "require_host_token",
    "require_read_auth",
    "stream_file_response",
]
