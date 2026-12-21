"""FastAPI dependency providers pulling injected services from ``request.app.state``."""

from __future__ import annotations

import asyncio
import contextlib
import contextvars
import ipaddress
import json
import os
import re
from collections.abc import AsyncIterator, Callable, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Any, BinaryIO, NoReturn, TypeVar, cast

import anyio
from fastapi import Depends, Header, HTTPException, Request, status
from fastapi.encoders import jsonable_encoder
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, ValidationError
from starlette.requests import HTTPConnection

from peerhost.server.admin_auth import AdminAuthService
from peerhost.server.admin_files import AdminFileStore
from peerhost.server.audit_log import AuditLogStore
from peerhost.server.auth import TokenService, VerifiedToken
from peerhost.server.client_logs import ClientLogStore
from peerhost.server.config import ProxyNetwork, ServerSettings
from peerhost.server.distribution import ClientDistributionStore
from peerhost.server.election import StandbyElection
from peerhost.server.event_bus import EventBus
from peerhost.server.peer_registry import (
    AuthPrincipal,
    PeerRegistryStore,
    is_peer_token_format,
)
from peerhost.server.proxy import ProxyPort
from peerhost.server.rate_limit import RateLimiter, normalize_rate_limit_ip
from peerhost.server.session_store import (
    EpochStaleError,
    SessionStore,
    SessionUnauthorizedError,
)
from peerhost.server.snapshot_store import SnapshotStore
from peerhost.server.telemetry import TelemetryCollector
from peerhost.server.world_store import WorldStore
from peerhost.server.ws_hub import WsHub
from peerhost.shared.files import HASH_CHUNK_SIZE
from peerhost.shared.protocol import API_KEY_HEADER, EPOCH_HEADER

_MAX_CLIENT_IP_LEN: int = 128
_MIN_DOWNLOAD_RATE_LIMIT: int = 600
_DOWNLOAD_RATE_LIMIT_MULTIPLIER: int = 5
_EPOCH_HEADER_RE: re.Pattern[str] = re.compile(r"^[0-9]{1,18}$", re.ASCII)
_CONTROL_CHAR_RE: re.Pattern[str] = re.compile(r"[\x00-\x1f\x7f-\x9f]")

IPAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


def utc_now_iso() -> str:
    """Return the current UTC timestamp formatted as ISO-8601 ending in ``Z``."""
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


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


def _state_attr(connection: HTTPConnection, name: str) -> object:
    value = getattr(connection.app.state, name, None)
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


def get_revoked_jti_limiter(request: Request) -> RateLimiter:
    """Return the dedicated :class:`RateLimiter` isolating ``revoked_jti`` keys (F-14)."""
    return cast(RateLimiter, _state_attr(request, "revoked_jti_limiter"))


def get_snapshot_store(request: Request) -> SnapshotStore:
    """Return the bound :class:`SnapshotStore` instance."""
    return cast(SnapshotStore, _state_attr(request, "snapshot_store"))


def get_event_bus(request: Request) -> EventBus:
    """Return the bound :class:`EventBus` instance."""
    return cast(EventBus, _state_attr(request, "event_bus"))


def get_election(request: Request) -> StandbyElection:
    """Return the bound :class:`StandbyElection` instance."""
    return cast(StandbyElection, _state_attr(request, "election"))


def get_proxy(request: Request) -> ProxyPort:
    """Return the bound :class:`ProxyPort` instance."""
    return cast(ProxyPort, _state_attr(request, "proxy"))


def get_ws_hub(request: Request) -> WsHub:
    """Return the bound :class:`WsHub` instance."""
    return cast(WsHub, _state_attr(request, "ws_hub"))


def get_admin_auth(request: Request) -> AdminAuthService:
    """Return the bound :class:`AdminAuthService` instance."""
    return cast(AdminAuthService, _state_attr(request, "admin_auth"))


def get_admin_files(request: Request) -> AdminFileStore:
    """Return the bound :class:`AdminFileStore` instance."""
    return cast(AdminFileStore, _state_attr(request, "admin_files"))


def get_audit_log(request: Request) -> AuditLogStore:
    """Return the bound :class:`AuditLogStore` instance."""
    return cast(AuditLogStore, _state_attr(request, "audit_log"))


def get_telemetry(request: Request) -> TelemetryCollector:
    """Return the bound :class:`TelemetryCollector` instance."""
    return cast(TelemetryCollector, _state_attr(request, "telemetry"))


def get_console_rate_limiter(request: Request) -> RateLimiter:
    """Return the dedicated admin console command :class:`RateLimiter` (15 req / 60s)."""
    return cast(RateLimiter, _state_attr(request, "console_rate_limiter"))


def get_peer_registry(request: Request) -> PeerRegistryStore:
    """Return the bound :class:`PeerRegistryStore` instance."""
    return cast(PeerRegistryStore, _state_attr(request, "peer_registry"))


def get_client_logs(request: Request) -> ClientLogStore:
    """Return the bound :class:`ClientLogStore` instance."""
    return cast(ClientLogStore, _state_attr(request, "client_logs"))


def get_client_log_limiter(request: Request) -> RateLimiter:
    """Return the dedicated per-peer rate limiter for ``POST /world/client-logs``."""
    return cast(RateLimiter, _state_attr(request, "client_log_limiter"))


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


def _peer_host_raw(connection: HTTPConnection) -> str:
    client = connection.client
    if client is None or not client.host:
        return ""
    return client.host.strip()


def _is_from_trusted_proxy(connection: HTTPConnection, settings: ServerSettings) -> bool:
    if not settings.trusted_proxy_headers:
        return False
    peer_raw = _peer_host_raw(connection)
    if not peer_raw:
        return False
    peer_ip = _parse_ip(peer_raw)
    return peer_ip is not None and _is_trusted_proxy(peer_ip, settings.trusted_proxy_networks)


def extract_client_ip(connection: HTTPConnection, settings: ServerSettings) -> str:
    """Extract client IP safely for HTTP or WebSocket connections honoring trusted proxies."""
    peer_raw = _peer_host_raw(connection)
    if not peer_raw:
        return "unknown"

    peer_ip = _parse_ip(peer_raw)
    if (
        settings.trusted_proxy_headers
        and peer_ip is not None
        and _is_trusted_proxy(peer_ip, settings.trusted_proxy_networks)
    ):
        if settings.trust_cf_connecting_ip:
            cf_values = connection.headers.getlist("cf-connecting-ip")
            if len(cf_values) == 1:
                cf_ip = _parse_ip(cf_values[0])
                if cf_ip is not None:
                    return str(cf_ip)

        xff_headers = connection.headers.getlist("x-forwarded-for")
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


def get_client_ip(
    request: Request,
    settings: Annotated[ServerSettings, Depends(get_settings)],
) -> str:
    """Extract client IP safely, honoring forwarding headers only from trusted proxies."""
    return extract_client_ip(request, settings)


def is_https_request(request: HTTPConnection, settings: ServerSettings) -> bool:
    """Return ``True`` when the request arrived over HTTPS directly or via a trusted proxy."""
    if request.url.scheme.lower() == "https":
        return True
    if _is_from_trusted_proxy(request, settings):
        proto_headers = request.headers.getlist("x-forwarded-proto")
        hops: list[str] = []
        for raw in proto_headers:
            if _CONTROL_CHAR_RE.search(raw):
                return False
            hops.extend(part.strip().lower() for part in raw.split(",") if part.strip())
        if hops:
            return hops[-1] == "https"
    return False


def get_expected_origin(request: Request, settings: ServerSettings) -> tuple[str, str]:
    """Return ``(expected_scheme, expected_host_port)`` honoring trusted reverse proxies."""
    scheme = "https" if is_https_request(request, settings) else "http"
    host_port = ""
    if _is_from_trusted_proxy(request, settings):
        xfh_headers = request.headers.getlist("x-forwarded-host")
        hops: list[str] = []
        valid_xfh = True
        for raw in xfh_headers:
            if _CONTROL_CHAR_RE.search(raw):
                valid_xfh = False
                break
            hops.extend(part.strip() for part in raw.split(",") if part.strip())
        if valid_xfh and hops:
            host_port = hops[-1]
    if not host_port:
        host_port = (request.headers.get("host") or request.url.netloc or "").strip()
    return scheme, host_port


def parse_optional_epoch_header(
    x_peerhost_epoch: Annotated[str | None, Header(alias=EPOCH_HEADER)] = None,
) -> int | None:
    """Parse an optional ``X-PeerHost-Epoch`` header into a strict non-negative integer."""
    if x_peerhost_epoch is None:
        return None
    if _CONTROL_CHAR_RE.search(x_peerhost_epoch):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid {EPOCH_HEADER} header; expected a non-negative integer.",
        )
    cleaned = x_peerhost_epoch.strip(" \t")
    if not cleaned or _EPOCH_HEADER_RE.fullmatch(cleaned) is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid {EPOCH_HEADER} header; expected a non-negative integer.",
        )
    return int(cleaned)


def etag_matches(if_none_match: str | None, current_etag: str) -> bool:
    """Return ``True`` if ``If-None-Match`` matches ``current_etag`` (RFC 9110 weak match)."""
    if not if_none_match or not current_etag:
        return False
    if _CONTROL_CHAR_RE.search(if_none_match):
        return False
    canonical_current = current_etag.strip()
    if canonical_current.startswith("W/"):
        canonical_current = canonical_current[2:].strip()
    for part in if_none_match.split(","):
        tag_item = part.strip()
        if not tag_item:
            continue
        if tag_item == "*":
            return True
        if tag_item.startswith("W/"):
            tag_item = tag_item[2:].strip()
        if tag_item == canonical_current:
            return True
    return False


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
    revoked_jti_limiter: RateLimiter | None = None,
) -> None:
    """Record a failed authentication attempt; raise HTTP 429 once the budget is exceeded."""
    jti_limiter = revoked_jti_limiter if revoked_jti_limiter is not None else auth_failure_limiter
    if revoked_jti:
        jti_allowed, jti_retry = jti_limiter.allow(f"revoked_jti:{revoked_jti}")
    else:
        jti_allowed, jti_retry = True, 0

    norm_ip = normalize_rate_limit_ip(client_ip)
    ip_allowed, ip_retry = auth_failure_limiter.allow(f"auth_failure:{norm_ip}")
    if not ip_allowed:
        raise_rate_limited(ip_retry)
    if not jti_allowed:
        raise_rate_limited(jti_retry)


def enforce_jti_rate_limit(rate_limiter: RateLimiter, scope: str, jti: str) -> None:
    """Apply a per-scope sliding-window limit keyed by verified JWT ``jti``."""
    allowed, retry_after = rate_limiter.allow(f"{scope}:jti:{jti}")
    if not allowed:
        raise_rate_limited(retry_after)


def enforce_jti_batch_rate_limit(
    rate_limiter: RateLimiter,
    settings: ServerSettings,
    scope: str,
    jti: str,
) -> None:
    """Apply a 5x higher-quota per-scope sliding-window limit keyed by verified JWT ``jti``."""
    batch_limit = max(
        settings.rate_limit_requests * _DOWNLOAD_RATE_LIMIT_MULTIPLIER,
        _MIN_DOWNLOAD_RATE_LIMIT,
    )
    allowed, retry_after = rate_limiter.allow(f"{scope}:jti:{jti}", max_requests=batch_limit)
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


async def resolve_api_key_principal(
    x_api_key: str | None,
    settings: ServerSettings,
    peer_registry: PeerRegistryStore | None,
) -> AuthPrincipal | None:
    """Resolve an ``X-API-Key`` header into an :class:`AuthPrincipal` (per-peer or legacy)."""
    if is_peer_token_format(x_api_key):
        if peer_registry is None:
            return None
        return await peer_registry.authenticate_token(x_api_key)
    if not settings.require_api_key and not settings.api_key:
        return AuthPrincipal(peer_id=None, role="host", is_legacy=True)
    if settings.legacy_api_key_role == "disabled":
        return None
    if settings.api_key and TokenService.verify_api_key(x_api_key, settings.api_key):
        return AuthPrincipal(
            peer_id=None,
            role=settings.legacy_api_key_role,
            is_legacy=True,
        )
    return None


async def require_api_key(
    settings: Annotated[ServerSettings, Depends(get_settings)],
    client_ip: Annotated[str, Depends(get_client_ip)],
    auth_failure_limiter: Annotated[RateLimiter, Depends(get_auth_failure_limiter)],
    peer_registry: Annotated[PeerRegistryStore, Depends(get_peer_registry)],
    x_api_key: Annotated[str | None, Header(alias=API_KEY_HEADER)] = None,
) -> AuthPrincipal:
    """Enforce ``X-API-Key`` (per-peer ``phk_`` token or legacy key) and return principal."""
    if (
        not settings.require_api_key
        and not settings.api_key
        and not is_peer_token_format(x_api_key)
    ):
        return AuthPrincipal(peer_id=None, role="host", is_legacy=True)
    norm_ip = normalize_rate_limit_ip(client_ip)
    allowed, retry_after = auth_failure_limiter.check(f"auth_failure:{norm_ip}")
    if not allowed:
        raise_rate_limited(retry_after)
    principal = await resolve_api_key_principal(x_api_key, settings, peer_registry)
    if principal is None:
        record_auth_failure(auth_failure_limiter, client_ip)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing API key.",
        )
    return principal


async def require_host_api_key(
    principal: Annotated[AuthPrincipal, Depends(require_api_key)],
) -> AuthPrincipal:
    """Require an authenticated caller with ``host`` RBAC role (F-01)."""
    if principal.role != "host":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Authenticated peer does not have 'host' privileges.",
        )
    return principal


def decode_and_check_revoked_bearer(
    token: str,
    session_store: SessionStore,
    auth_failure_limiter: RateLimiter,
    client_ip: str,
    *,
    revoked_jti_limiter: RateLimiter | None = None,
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

    jti_limiter = revoked_jti_limiter if revoked_jti_limiter is not None else auth_failure_limiter
    jti_allowed, jti_retry = jti_limiter.check(f"revoked_jti:{verified.jti}")
    if not jti_allowed:
        raise_rate_limited(jti_retry)
    return verified


async def require_host_session(
    token: Annotated[str, Depends(require_bearer_token)],
    client_ip: Annotated[str, Depends(get_client_ip)],
    session_store: Annotated[SessionStore, Depends(get_session_store)],
    auth_failure_limiter: Annotated[RateLimiter, Depends(get_auth_failure_limiter)],
    revoked_jti_limiter: Annotated[RateLimiter, Depends(get_revoked_jti_limiter)],
    expected_epoch: Annotated[int | None, Depends(parse_optional_epoch_header)] = None,
) -> tuple[str, VerifiedToken]:
    """Verify the Bearer JWT once atomically against the active Lease Lock and optional epoch."""
    verified = decode_and_check_revoked_bearer(
        token,
        session_store,
        auth_failure_limiter,
        client_ip,
        revoked_jti_limiter=revoked_jti_limiter,
    )
    try:
        active_claims = await session_store.verify_active_host_claims(
            token,
            expected_epoch=expected_epoch,
            verified=verified,
        )
    except EpochStaleError:
        record_auth_failure(
            auth_failure_limiter,
            client_ip,
            revoked_jti=verified.jti,
            revoked_jti_limiter=revoked_jti_limiter,
        )
        raise
    except SessionUnauthorizedError as exc:
        record_auth_failure(
            auth_failure_limiter,
            client_ip,
            revoked_jti=verified.jti,
            revoked_jti_limiter=revoked_jti_limiter,
        )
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
    revoked_jti_limiter: Annotated[RateLimiter, Depends(get_revoked_jti_limiter)],
    peer_registry: Annotated[PeerRegistryStore, Depends(get_peer_registry)],
    x_api_key: Annotated[str | None, Header(alias=API_KEY_HEADER)] = None,
    authorization: Annotated[str | None, Header(alias="Authorization")] = None,
) -> AuthPrincipal | None:
    """Authorize read routes via per-peer/legacy ``X-API-Key`` or active Bearer JWT."""
    if settings.allow_anonymous_read:
        if is_peer_token_format(x_api_key):
            return await peer_registry.authenticate_token(x_api_key)
        return None

    revoked_jti: str | None = None
    token = extract_bearer_token(authorization)
    if token is not None:
        try:
            verified = session_store.decode_token(token)
        except SessionUnauthorizedError:
            verified = None
        if verified is not None:
            jti_allowed, _ = revoked_jti_limiter.check(f"revoked_jti:{verified.jti}")
            if jti_allowed:
                try:
                    active_subject = await session_store.verify_active_host(
                        token, verified=verified
                    )
                    return AuthPrincipal(peer_id=active_subject, role="host", is_legacy=False)
                except (SessionUnauthorizedError, EpochStaleError):
                    revoked_jti = verified.jti
            else:
                revoked_jti = verified.jti

    norm_ip = normalize_rate_limit_ip(client_ip)
    ip_allowed, ip_retry = auth_failure_limiter.check(f"auth_failure:{norm_ip}")
    if not ip_allowed:
        raise_rate_limited(ip_retry)

    if is_peer_token_format(x_api_key):
        principal = await peer_registry.authenticate_token(x_api_key)
        if principal is not None:
            return principal
    elif (
        settings.legacy_api_key_role != "disabled"
        and settings.api_key
        and TokenService.verify_api_key(x_api_key, settings.api_key)
    ):
        return AuthPrincipal(
            peer_id=None,
            role=settings.legacy_api_key_role,
            is_legacy=True,
        )

    record_auth_failure(
        auth_failure_limiter,
        client_ip,
        revoked_jti=revoked_jti,
        revoked_jti_limiter=revoked_jti_limiter,
    )
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Authentication required.",
        headers={"WWW-Authenticate": "Bearer"},
    )


async def require_client_log_auth(
    settings: Annotated[ServerSettings, Depends(get_settings)],
    client_ip: Annotated[str, Depends(get_client_ip)],
    session_store: Annotated[SessionStore, Depends(get_session_store)],
    auth_failure_limiter: Annotated[RateLimiter, Depends(get_auth_failure_limiter)],
    revoked_jti_limiter: Annotated[RateLimiter, Depends(get_revoked_jti_limiter)],
    peer_registry: Annotated[PeerRegistryStore, Depends(get_peer_registry)],
    x_api_key: Annotated[str | None, Header(alias=API_KEY_HEADER)] = None,
    authorization: Annotated[str | None, Header(alias="Authorization")] = None,
) -> AuthPrincipal:
    """Authorize ``POST /world/client-logs`` (never permits anonymous callers)."""
    revoked_jti: str | None = None
    token = extract_bearer_token(authorization)
    if token is not None:
        try:
            verified = session_store.decode_token(token)
        except SessionUnauthorizedError:
            verified = None
        if verified is not None:
            jti_allowed, _ = revoked_jti_limiter.check(f"revoked_jti:{verified.jti}")
            if jti_allowed:
                try:
                    active_subject = await session_store.verify_active_host(
                        token, verified=verified
                    )
                    return AuthPrincipal(peer_id=active_subject, role="host", is_legacy=False)
                except (SessionUnauthorizedError, EpochStaleError):
                    revoked_jti = verified.jti
            else:
                revoked_jti = verified.jti

    norm_ip = normalize_rate_limit_ip(client_ip)
    ip_allowed, ip_retry = auth_failure_limiter.check(f"auth_failure:{norm_ip}")
    if not ip_allowed:
        raise_rate_limited(ip_retry)

    if is_peer_token_format(x_api_key):
        principal = await peer_registry.authenticate_token(x_api_key)
        if principal is not None:
            return principal
    elif (
        settings.legacy_api_key_role != "disabled"
        and settings.api_key
        and TokenService.verify_api_key(x_api_key, settings.api_key)
    ):
        return AuthPrincipal(
            peer_id=None,
            role=settings.legacy_api_key_role,
            is_legacy=True,
        )

    record_auth_failure(
        auth_failure_limiter,
        client_ip,
        revoked_jti=revoked_jti,
        revoked_jti_limiter=revoked_jti_limiter,
    )
    raise HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail="Authentication required to submit client logs.",
        headers={"WWW-Authenticate": "Bearer"},
    )


def check_rate_limit(scope: str) -> Callable[..., None]:
    """Build a FastAPI dependency enforcing per-scope, per-client-IP sliding-window limits."""

    def _dependency(
        client_ip: Annotated[str, Depends(get_client_ip)],
        rate_limiter: Annotated[RateLimiter, Depends(get_rate_limiter)],
    ) -> None:
        allowed, retry_after = rate_limiter.allow(f"{scope}:{normalize_rate_limit_ip(client_ip)}")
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
            f"{scope}:{normalize_rate_limit_ip(client_ip)}",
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


async def iter_binary_io_chunks(
    handle: BinaryIO,
    *,
    chunk_size: int = HASH_CHUNK_SIZE,
) -> AsyncIterator[bytes]:
    """Stream an already-opened ``BinaryIO`` handle off the event loop and close it safely."""
    try:
        while True:
            chunk = await anyio.to_thread.run_sync(handle.read, chunk_size)
            if not chunk:
                break
            yield chunk
    finally:
        with anyio.CancelScope(shield=True), contextlib.suppress(OSError):
            await anyio.to_thread.run_sync(handle.close)


async def iter_fd_chunks(
    fd: int,
    *,
    chunk_size: int = HASH_CHUNK_SIZE,
) -> AsyncIterator[bytes]:
    """Take ownership of an open OS file descriptor, stream in chunks off-loop, and close it."""
    try:
        handle = os.fdopen(fd, "rb")
    except BaseException:
        with contextlib.suppress(OSError):
            os.close(fd)
        raise
    async for chunk in iter_binary_io_chunks(handle, chunk_size=chunk_size):
        yield chunk


def stream_fd_response(
    fd: int,
    size: int,
    *,
    media_type: str = "application/octet-stream",
    headers: Mapping[str, str] | None = None,
) -> StreamingResponse:
    """Create a TOCTOU-safe chunked :class:`StreamingResponse` owning ``fd``."""
    response_headers = {"Content-Length": str(size)}
    if headers is not None:
        response_headers.update(headers)
    return StreamingResponse(
        iter_fd_chunks(fd, chunk_size=HASH_CHUNK_SIZE),
        media_type=media_type,
        headers=response_headers,
    )


class _PrependedAsyncIterator:
    """Async iterator yielding a pre-fetched first chunk then draining ``iterator``.

    Unlike an ``async def`` generator, :meth:`aclose` always closes the wrapped
    ``iterator`` under ``anyio.CancelScope(shield=True)`` even if called before
    ``__anext__`` is ever awaited (for example, on early client disconnect).
    """

    def __init__(
        self,
        first_chunk: bytes | None,
        iterator: AsyncIterator[bytes],
    ) -> None:
        self._first_chunk: bytes | None = first_chunk
        self._iterator: AsyncIterator[bytes] = iterator
        self._closed: bool = False

    def __aiter__(self) -> _PrependedAsyncIterator:
        return self

    async def __anext__(self) -> bytes:
        if self._closed:
            raise StopAsyncIteration
        if self._first_chunk:
            chunk = self._first_chunk
            self._first_chunk = None
            return chunk
        self._first_chunk = None
        try:
            while True:
                chunk = await self._iterator.__anext__()
                if chunk:
                    return chunk
        except BaseException:
            await self.aclose()
            raise

    async def aclose(self) -> None:
        if self._closed:
            return
        self._closed = True
        self._first_chunk = None
        aclose = getattr(self._iterator, "aclose", None)
        if callable(aclose):
            with anyio.CancelScope(shield=True), contextlib.suppress(Exception):
                await aclose()


def prepend_first_chunk(
    first_chunk: bytes | None,
    iterator: AsyncIterator[bytes],
) -> AsyncIterator[bytes]:
    """Yield a pre-fetched first chunk followed by ``iterator``, closing ``iterator`` on exit."""
    return _PrependedAsyncIterator(first_chunk, iterator)


def summarize_event_for_admin(event: str, data: Mapping[str, Any]) -> str:
    """Build a short human-readable summary string matching ``AdminEventRecord.summary``."""
    if event == "snapshot_committed":
        rev = data.get("rev", "?")
        host_id = data.get("host_id") or ""
        suffix = f" by {host_id}" if host_id else ""
        return f"rev {rev}{suffix}".strip()
    if event == "session_claimed":
        return f"{data.get('host_id') or 'host'} claimed epoch {data.get('host_epoch', '?')}"
    if event == "session_released":
        return f"{data.get('host_id') or 'host'} released lease lock"
    if event == "session_expired":
        epoch = data.get("host_epoch", data.get("epoch", "?"))
        return f"{data.get('host_id') or 'host'} lease expired at epoch {epoch}"
    if event == "peer_suspect":
        return f"{data.get('host_id') or 'host'} missed heartbeat"
    if event == "handoff_state":
        state = data.get("state") or data.get("phase") or "IDLE"
        src = data.get("from_host_id") or data.get("source_host_id")
        dst = data.get("to_host_id") or data.get("target_host_id")
        if src and dst:
            return f"{state} {src} to {dst}"
        return str(state)
    if event == "standby_ranked":
        count = data.get("count")
        if count is None and isinstance(data.get("peers"), list):
            count = len(data["peers"])
        return f"Standby ranking updated ({count or 0} peers)"
    if event == "audit_event":
        action = str(data.get("action") or "")
        target = str(data.get("target") or "")
        result = str(data.get("result") or "ok")
        return f"{action} {target} ({result})".strip()
    if event == "resync_required":
        return "Event stream buffer overflow; view refreshed"
    if event == "security_alert":
        host_id = str(data.get("host_id") or "peer")
        codes = data.get("codes")
        code_text = (
            ", ".join(str(c) for c in codes[:3])
            if isinstance(codes, list) and codes
            else "nbt"
        )
        return f"Security alert ({code_text}) from {host_id}"[:120]
    if event == "client_log":
        level = str(data.get("level") or "ERROR")
        peer = str(data.get("peer_id") or "peer")
        msg = str(data.get("message") or "")
        return f"[{level}] {peer}: {msg}"[:120]
    if event == "console_line":
        return str(data.get("line") or "")[:120]
    return event


async def record_peer_security_audit(
    app_state: Any,
    *,
    peer_id: str,
    action: str,
    target: str = "",
    client_ip: str = "",
    result: str = "ok",
    detail: str = "",
) -> None:
    """Append a rate-limited peer security event under ``actor='peer:<id>'`` (F-04)."""
    audit_log: AuditLogStore | None = getattr(app_state, "audit_log", None)
    if audit_log is None:
        return
    clean_peer = peer_id.strip() or "unknown"
    limiter: RateLimiter | None = getattr(app_state, "peer_audit_limiter", None)
    if limiter is not None:
        allowed, _ = limiter.allow(f"peer_audit:{clean_peer}")
        if not allowed:
            return
    safe_result = result if result in ("ok", "denied", "error") else "ok"

    def _write() -> None:
        audit_log.record(
            actor=f"peer:{clean_peer}",
            action=action,
            target=target,
            client_ip=client_ip,
            result=cast(Any, safe_result),
            detail=detail,
        )

    await anyio.to_thread.run_sync(_write)


def record_recent_event(
    app_state: Any,
    *,
    event_id: int,
    event: str,
    data: Mapping[str, Any],
) -> None:
    """Append a normalized ``AdminEventRecord`` into ``app.state.recent_events`` if present."""
    ring = getattr(app_state, "recent_events", None)
    if ring is None:
        return
    payload = dict(data)
    ts_raw = payload.get("ts")
    ts = ts_raw if isinstance(ts_raw, str) and ts_raw else utc_now_iso()
    ring.appendleft(
        {
            "id": str(event_id),
            "event": event,
            "ts": ts,
            "summary": summarize_event_for_admin(event, payload),
            "data": payload,
        }
    )


telemetry_request_snapshot: contextvars.ContextVar[Mapping[str, Any] | None] = (
    contextvars.ContextVar("peerhost_telemetry_request_snapshot", default=None)
)


def get_telemetry_context_section(key: str, default: Any) -> Any:
    """Return a section from the current request-scoped telemetry snapshot without shared state."""
    snap = telemetry_request_snapshot.get()
    if snap is None:
        return default
    return snap.get(key, default)


_ModelT = TypeVar("_ModelT", bound=BaseModel)


def get_blob_fetch_semaphore(request: Request) -> asyncio.Semaphore:
    """Return the bounded ``asyncio.Semaphore`` capping concurrent ``/world/blobs/fetch`` calls."""
    sem = getattr(request.app.state, "blob_fetch_semaphore", None)
    if sem is None:
        sem = asyncio.Semaphore(2)
        request.app.state.blob_fetch_semaphore = sem
    return cast(asyncio.Semaphore, sem)


async def parse_json_model(
    request: Request,
    model_cls: type[_ModelT],
    *,
    allow_empty: bool = False,
) -> _ModelT:
    """Read and validate a JSON Pydantic body strictly AFTER auth & rate-limit dependencies.

    Runs JSON decoding and Pydantic validation in a worker thread so malformed or large
    JSON payloads never block the asyncio event loop (F-06 / DRA-01).
    """
    raw = await request.body()
    if not raw.strip():
        if allow_empty:
            return model_cls()
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=[{"type": "missing", "loc": ["body"], "msg": "Field required", "input": None}],
        )
    try:
        return await anyio.to_thread.run_sync(model_cls.model_validate_json, raw)
    except ValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=jsonable_encoder(exc.errors(include_url=False)),
        ) from exc


async def parse_optional_json_model(
    request: Request,
    model_cls: type[_ModelT],
) -> _ModelT | None:
    """Read and validate an optional JSON body strictly AFTER auth & rate-limit dependencies."""
    raw = await request.body()
    if not raw.strip():
        return None
    try:
        return await anyio.to_thread.run_sync(model_cls.model_validate_json, raw)
    except ValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=jsonable_encoder(exc.errors(include_url=False)),
        ) from exc


async def parse_json_dict(request: Request) -> dict[str, Any]:
    """Read and validate a JSON object body strictly AFTER auth & rate-limit dependencies."""
    raw = await request.body()
    if not raw.strip():
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=[{"type": "missing", "loc": ["body"], "msg": "Field required", "input": None}],
        )
    try:
        parsed = await anyio.to_thread.run_sync(json.loads, raw)
    except (UnicodeDecodeError, ValueError) as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=[{"type": "json_invalid", "loc": ["body"], "msg": str(exc)}],
        ) from exc
    if not isinstance(parsed, dict):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=[
                {"type": "dict_type", "loc": ["body"], "msg": "Input should be a valid object"}
            ],
        )
    return parsed


__all__ = [
    "RateLimitExceededError",
    "check_download_rate_limit",
    "check_rate_limit",
    "decode_and_check_revoked_bearer",
    "enforce_jti_batch_rate_limit",
    "enforce_jti_rate_limit",
    "etag_matches",
    "extract_bearer_token",
    "extract_client_ip",
    "get_admin_auth",
    "get_admin_files",
    "get_audit_log",
    "get_auth_failure_limiter",
    "get_blob_fetch_semaphore",
    "get_client_ip",
    "get_client_log_limiter",
    "get_client_logs",
    "get_console_rate_limiter",
    "get_distribution_store",
    "get_election",
    "get_event_bus",
    "get_expected_origin",
    "get_peer_registry",
    "get_proxy",
    "get_rate_limiter",
    "get_session_store",
    "get_settings",
    "get_snapshot_store",
    "get_telemetry",
    "get_telemetry_context_section",
    "get_world_store",
    "get_ws_hub",
    "is_https_request",
    "iter_binary_io_chunks",
    "iter_fd_chunks",
    "iter_file_chunks",
    "parse_json_dict",
    "parse_json_model",
    "parse_optional_epoch_header",
    "parse_optional_json_model",
    "prepend_first_chunk",
    "raise_rate_limited",
    "record_auth_failure",
    "record_peer_security_audit",
    "record_recent_event",
    "require_api_key",
    "require_bearer_token",
    "require_client_log_auth",
    "require_host_session",
    "require_host_token",
    "require_read_auth",
    "stream_fd_response",
    "stream_file_response",
    "summarize_event_for_admin",
    "telemetry_request_snapshot",
    "utc_now_iso",
]
