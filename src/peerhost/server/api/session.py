"""HTTP endpoints for the exclusive World Session Lease Lock."""

from __future__ import annotations

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Response, status

from peerhost.server.api.deps import (
    check_rate_limit,
    get_client_ip,
    get_session_store,
    require_api_key,
    require_bearer_token,
    require_read_auth,
)
from peerhost.server.session_store import (
    SessionConflictError,
    SessionNotFoundError,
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
    except SessionNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc


@router.post(
    ROUTE_WORLD_SESSION_HEARTBEAT,
    status_code=status.HTTP_200_OK,
    response_model=SessionHeartbeatResponse,
    dependencies=[Depends(check_rate_limit("session_heartbeat"))],
)
async def heartbeat_session(
    token: Annotated[str, Depends(require_bearer_token)],
    session_store: Annotated[SessionStore, Depends(get_session_store)],
) -> SessionHeartbeatResponse:
    """Atomically verify the Host Bearer JWT and extend the active Lease Lock."""
    try:
        return await session_store.heartbeat(token)
    except SessionUnauthorizedError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(exc),
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc
    except SessionNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc


@router.get(
    ROUTE_WORLD_SESSION,
    status_code=status.HTTP_200_OK,
    response_model=SessionStatusResponse,
    dependencies=[Depends(require_read_auth)],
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
    session_store: Annotated[SessionStore, Depends(get_session_store)],
) -> Response:
    """Atomically verify the Host Bearer JWT and release the active Lease Lock."""
    try:
        await session_store.release(token)
    except SessionUnauthorizedError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(exc),
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc
    except SessionNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    return Response(status_code=status.HTTP_204_NO_CONTENT)


__all__ = ["router"]
