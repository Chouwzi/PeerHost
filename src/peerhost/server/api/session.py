"""HTTP endpoints for the exclusive World Session Lease Lock."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Response, status

from peerhost.server.api.deps import (
    RateLimitExceededError,
    check_rate_limit,
    decode_and_check_revoked_bearer,
    get_auth_failure_limiter,
    get_client_ip,
    get_rate_limiter,
    get_session_store,
    raise_rate_limited,
    record_auth_failure,
    require_api_key,
    require_bearer_token,
    require_read_auth,
)
from peerhost.server.auth import VerifiedToken
from peerhost.server.rate_limit import RateLimiter
from peerhost.server.session_store import (
    SessionConflictError,
    SessionStore,
    SessionUnauthorizedError,
)
from peerhost.shared.protocol import (
    ROUTE_WORLD_SESSION,
    ROUTE_WORLD_SESSION_HEARTBEAT,
    SessionClaimResponse,
    SessionCreate,
    SessionHeartbeatResponse,
    SessionStatusResponse,
)

router = APIRouter(tags=["session"])


@router.post(
    ROUTE_WORLD_SESSION,
    status_code=status.HTTP_201_CREATED,
    response_model=SessionClaimResponse,
    dependencies=[
        Depends(check_rate_limit("session_claim")),
        Depends(require_api_key),
    ],
)
async def claim_session(
    payload: SessionCreate,
    client_ip: Annotated[str, Depends(get_client_ip)],
    session_store: Annotated[SessionStore, Depends(get_session_store)],
) -> SessionClaimResponse:
    """Atomically claim the exclusive Host Lease Lock for the World."""
    try:
        return await session_store.claim(payload.host_id, client_ip)
    except SessionConflictError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc


@router.post(
    ROUTE_WORLD_SESSION_HEARTBEAT,
    status_code=status.HTTP_200_OK,
    response_model=SessionHeartbeatResponse,
)
async def heartbeat_session(
    token: Annotated[str, Depends(require_bearer_token)],
    client_ip: Annotated[str, Depends(get_client_ip)],
    session_store: Annotated[SessionStore, Depends(get_session_store)],
    rate_limiter: Annotated[RateLimiter, Depends(get_rate_limiter)],
    auth_failure_limiter: Annotated[RateLimiter, Depends(get_auth_failure_limiter)],
) -> SessionHeartbeatResponse:
    """Atomically verify the Host Bearer JWT and extend the active Lease Lock."""
    verified = decode_and_check_revoked_bearer(
        token, session_store, auth_failure_limiter, client_ip
    )

    def _check_jti_limit(active_claims: VerifiedToken) -> None:
        allowed, retry_after = rate_limiter.allow(f"session_heartbeat:jti:{active_claims.jti}")
        if not allowed:
            raise RateLimitExceededError(retry_after)

    try:
        return await session_store.heartbeat(token, on_verified=_check_jti_limit)
    except RateLimitExceededError as exc:
        raise_rate_limited(exc.retry_after)
    except SessionUnauthorizedError as exc:
        record_auth_failure(auth_failure_limiter, client_ip, revoked_jti=verified.jti)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(exc),
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc


@router.get(
    ROUTE_WORLD_SESSION,
    status_code=status.HTTP_200_OK,
    response_model=SessionStatusResponse,
    dependencies=[
        Depends(check_rate_limit("session_status")),
        Depends(require_read_auth),
    ],
)
async def get_session_status(
    session_store: Annotated[SessionStore, Depends(get_session_store)],
) -> SessionStatusResponse:
    """Return current Lease Lock status (automatically resets expired locks)."""
    return await session_store.status()


@router.delete(
    ROUTE_WORLD_SESSION,
    status_code=status.HTTP_204_NO_CONTENT,
    response_class=Response,
)
async def release_session(
    token: Annotated[str, Depends(require_bearer_token)],
    client_ip: Annotated[str, Depends(get_client_ip)],
    session_store: Annotated[SessionStore, Depends(get_session_store)],
    rate_limiter: Annotated[RateLimiter, Depends(get_rate_limiter)],
    auth_failure_limiter: Annotated[RateLimiter, Depends(get_auth_failure_limiter)],
) -> Response:
    """Atomically verify the Host Bearer JWT and release the active Lease Lock."""
    verified = decode_and_check_revoked_bearer(
        token, session_store, auth_failure_limiter, client_ip
    )

    def _check_release_limit(_active_claims: VerifiedToken) -> None:
        allowed, retry_after = rate_limiter.allow(f"session_release:{client_ip}")
        if not allowed:
            raise RateLimitExceededError(retry_after)

    try:
        await session_store.release(token, on_verified=_check_release_limit)
    except RateLimitExceededError as exc:
        raise_rate_limited(exc.retry_after)
    except SessionUnauthorizedError as exc:
        record_auth_failure(auth_failure_limiter, client_ip, revoked_jti=verified.jti)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(exc),
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc
    return Response(status_code=status.HTTP_204_NO_CONTENT)


__all__ = ["router"]
