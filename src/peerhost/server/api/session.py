"""HTTP endpoints for the exclusive World Session Lease Lock, handoff, and peer ranking."""

from __future__ import annotations

import logging
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from fastapi.responses import JSONResponse

from peerhost.server.api.deps import (
    RateLimitExceededError,
    check_rate_limit,
    decode_and_check_revoked_bearer,
    enforce_jti_rate_limit,
    get_auth_failure_limiter,
    get_client_ip,
    get_event_bus,
    get_rate_limiter,
    get_session_store,
    get_settings,
    get_snapshot_store,
    get_ws_hub,
    parse_json_model,
    parse_optional_epoch_header,
    parse_optional_json_model,
    raise_rate_limited,
    record_auth_failure,
    record_peer_security_audit,
    record_recent_event,
    require_bearer_token,
    require_host_api_key,
    require_read_auth,
    utc_now_iso,
)
from peerhost.server.auth import VerifiedToken
from peerhost.server.config import ServerSettings
from peerhost.server.event_bus import EventBus
from peerhost.server.peer_registry import AuthPrincipal
from peerhost.server.proxy import ProxyError
from peerhost.server.rate_limit import RateLimiter, normalize_rate_limit_ip
from peerhost.server.session_store import (
    AdminMaintenanceError,
    EpochStaleError,
    SessionConflictError,
    SessionStore,
    SessionUnauthorizedError,
)
from peerhost.server.snapshot_store import SnapshotStore
from peerhost.server.ws_hub import (
    HandoffConflictError,
    HandoffInProgressError,
    HandoffUnauthorizedError,
    WsHub,
)
from peerhost.shared.protocol import (
    EPOCH_HEADER,
    ROUTE_WORLD_SESSION,
    ROUTE_WORLD_SESSION_HEARTBEAT,
    HandoffRequest,
    HandoffStateResponse,
    PeerRankEntry,
    SessionClaimResponse,
    SessionCreate,
    SessionHeartbeatResponse,
    SessionStatusResponse,
)

logger = logging.getLogger(__name__)

router = APIRouter(tags=["session"])


@router.post(
    ROUTE_WORLD_SESSION,
    status_code=status.HTTP_201_CREATED,
    response_model=SessionClaimResponse,
    dependencies=[
        Depends(check_rate_limit("session_claim")),
    ],
)
async def claim_session(
    request: Request,
    response: Response,
    principal: Annotated[AuthPrincipal, Depends(require_host_api_key)],
    client_ip: Annotated[str, Depends(get_client_ip)],
    settings: Annotated[ServerSettings, Depends(get_settings)],
    session_store: Annotated[SessionStore, Depends(get_session_store)],
    event_bus: Annotated[EventBus, Depends(get_event_bus)],
    ws_hub: Annotated[WsHub, Depends(get_ws_hub)],
) -> SessionClaimResponse | JSONResponse:
    """Atomically claim the exclusive Host Lease Lock for the World."""
    payload = await parse_json_model(request, SessionCreate)
    if principal.peer_id is not None and payload.host_id != principal.peer_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="host_id must match authenticated peer_id.",
        )
    try:
        result = await session_store.claim(payload.host_id, client_ip)
    except AdminMaintenanceError as exc:
        return JSONResponse(
            status_code=status.HTTP_409_CONFLICT,
            content=exc.to_response_body(),
        )
    except SessionConflictError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc

    response.headers[EPOCH_HEADER] = str(result.host_epoch)

    if settings.proxy_enabled:
        try:
            allocated_slot = await ws_hub.register_host_slot(payload.host_id, result.host_epoch)
            result = result.model_copy(
                update={
                    "slot_port": allocated_slot.port,
                    "slot_name": allocated_slot.slot_name,
                }
            )
        except (ProxyError, ValueError) as exc:
            logger.warning(
                "Proxy slot registration failed for host=%r epoch=%d: %s",
                payload.host_id,
                result.host_epoch,
                exc,
            )

    event_payload = {
        "host_id": payload.host_id,
        "host_epoch": result.host_epoch,
        "ts": utc_now_iso(),
    }
    event_id = event_bus.publish("session_claimed", event_payload, channel="world")
    record_recent_event(
        request.app.state, event_id=event_id, event="session_claimed", data=event_payload
    )
    await record_peer_security_audit(
        request.app.state,
        peer_id=payload.host_id,
        action="peer_session_claim",
        target=payload.host_id,
        client_ip=client_ip,
        result="ok",
        detail=f"epoch={result.host_epoch}",
    )
    return result


@router.post(
    ROUTE_WORLD_SESSION_HEARTBEAT,
    status_code=status.HTTP_200_OK,
    response_model=SessionHeartbeatResponse,
)
async def heartbeat_session(
    request: Request,
    response: Response,
    token: Annotated[str, Depends(require_bearer_token)],
    client_ip: Annotated[str, Depends(get_client_ip)],
    session_store: Annotated[SessionStore, Depends(get_session_store)],
    rate_limiter: Annotated[RateLimiter, Depends(get_rate_limiter)],
    auth_failure_limiter: Annotated[RateLimiter, Depends(get_auth_failure_limiter)],
    expected_epoch: Annotated[int | None, Depends(parse_optional_epoch_header)] = None,
) -> SessionHeartbeatResponse:
    """Atomically verify the Host Bearer JWT and extend the active Lease Lock."""
    revoked_jti_limiter: RateLimiter | None = getattr(
        request.app.state, "revoked_jti_limiter", None
    )
    verified = decode_and_check_revoked_bearer(
        token,
        session_store,
        auth_failure_limiter,
        client_ip,
        revoked_jti_limiter=revoked_jti_limiter,
    )

    def _check_jti_limit(active_claims: VerifiedToken) -> None:
        allowed, retry_after = rate_limiter.allow(f"session_heartbeat:jti:{active_claims.jti}")
        if not allowed:
            raise RateLimitExceededError(retry_after)

    try:
        result = await session_store.heartbeat(
            token,
            on_verified=_check_jti_limit,
            expected_epoch=expected_epoch,
            verified=verified,
        )
    except RateLimitExceededError as exc:
        raise_rate_limited(exc.retry_after)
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

    response.headers[EPOCH_HEADER] = str(result.host_epoch)
    return result


@router.post(
    f"{ROUTE_WORLD_SESSION}/handoff",
    status_code=status.HTTP_200_OK,
    response_model=HandoffStateResponse,
)
async def initiate_session_handoff(
    request: Request,
    token: Annotated[str, Depends(require_bearer_token)],
    client_ip: Annotated[str, Depends(get_client_ip)],
    session_store: Annotated[SessionStore, Depends(get_session_store)],
    rate_limiter: Annotated[RateLimiter, Depends(get_rate_limiter)],
    auth_failure_limiter: Annotated[RateLimiter, Depends(get_auth_failure_limiter)],
    ws_hub: Annotated[WsHub, Depends(get_ws_hub)],
    header_epoch: Annotated[int | None, Depends(parse_optional_epoch_header)] = None,
) -> HandoffStateResponse | JSONResponse:
    """Initiate a coordinated zero-data-loss Lease Lock handoff as the active Host."""
    revoked_jti_limiter: RateLimiter | None = getattr(
        request.app.state, "revoked_jti_limiter", None
    )
    verified = decode_and_check_revoked_bearer(
        token,
        session_store,
        auth_failure_limiter,
        client_ip,
        revoked_jti_limiter=revoked_jti_limiter,
    )
    enforce_jti_rate_limit(rate_limiter, "session_handoff", verified.jti)
    payload = await parse_optional_json_model(request, HandoffRequest)
    req = payload if payload is not None else HandoffRequest()

    if (
        header_epoch is not None
        and req.expected_epoch is not None
        and header_epoch != req.expected_epoch
    ):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"{EPOCH_HEADER} header conflicts with expected_epoch in request body.",
        )
    effective_epoch = req.expected_epoch if req.expected_epoch is not None else header_epoch

    try:
        handoff_state = await ws_hub.initiate_handoff(
            target_host_id=req.target_host_id,
            reason=req.reason,
            expected_epoch=effective_epoch,
            caller_is_admin=False,
            caller_token=token,
            caller_verified=verified,
        )
    except EpochStaleError:
        record_auth_failure(
            auth_failure_limiter,
            client_ip,
            revoked_jti=verified.jti,
            revoked_jti_limiter=revoked_jti_limiter,
        )
        raise
    except HandoffUnauthorizedError as exc:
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
    except HandoffInProgressError as exc:
        return JSONResponse(
            status_code=status.HTTP_409_CONFLICT,
            content={"detail": str(exc), "code": "HANDOFF_IN_PROGRESS"},
        )
    except HandoffConflictError as exc:
        return JSONResponse(
            status_code=status.HTTP_409_CONFLICT,
            content={"detail": str(exc), "code": "HANDOFF_CONFLICT"},
        )

    await record_peer_security_audit(
        request.app.state,
        peer_id=verified.subject,
        action="peer_handoff_initiated",
        target=req.target_host_id or "auto",
        client_ip=client_ip,
        result="ok",
        detail=f"reason={req.reason}",
    )
    return handoff_state


@router.get(
    f"{ROUTE_WORLD_SESSION}/peers",
    status_code=status.HTTP_200_OK,
    response_model=list[PeerRankEntry],
    dependencies=[
        Depends(check_rate_limit("session_peers")),
        Depends(require_read_auth),
    ],
)
async def list_session_peers(
    session_store: Annotated[SessionStore, Depends(get_session_store)],
    snapshot_store: Annotated[SnapshotStore, Depends(get_snapshot_store)],
    ws_hub: Annotated[WsHub, Depends(get_ws_hub)],
) -> list[PeerRankEntry]:
    """Return deterministic Standby election rankings for currently connected peers."""
    detail = await session_store.get_active_session_detail()
    active_host_id = detail["host_id"] if detail["is_locked"] else None
    head_rev = await snapshot_store.head_rev()
    return ws_hub.rank_peers(
        active_host_id=active_host_id if isinstance(active_host_id, str) else None,
        head_rev=head_rev,
    )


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
    response: Response,
    session_store: Annotated[SessionStore, Depends(get_session_store)],
) -> SessionStatusResponse:
    """Return exact 2-key Lease Lock status with monotonic epoch in ``X-PeerHost-Epoch``."""
    detail = await session_store.get_active_session_detail()
    response.headers[EPOCH_HEADER] = str(int(detail["host_epoch"]))
    raw_host = detail["host_id"]
    host_id = raw_host if detail["is_locked"] and isinstance(raw_host, str) else None
    return SessionStatusResponse(is_locked=bool(detail["is_locked"]), host_id=host_id)


@router.delete(
    ROUTE_WORLD_SESSION,
    status_code=status.HTTP_204_NO_CONTENT,
    response_class=Response,
)
async def release_session(
    request: Request,
    token: Annotated[str, Depends(require_bearer_token)],
    client_ip: Annotated[str, Depends(get_client_ip)],
    session_store: Annotated[SessionStore, Depends(get_session_store)],
    rate_limiter: Annotated[RateLimiter, Depends(get_rate_limiter)],
    auth_failure_limiter: Annotated[RateLimiter, Depends(get_auth_failure_limiter)],
    event_bus: Annotated[EventBus, Depends(get_event_bus)],
    ws_hub: Annotated[WsHub, Depends(get_ws_hub)],
    expected_epoch: Annotated[int | None, Depends(parse_optional_epoch_header)] = None,
) -> Response:
    """Atomically verify the Host Bearer JWT and release the active Lease Lock."""
    revoked_jti_limiter: RateLimiter | None = getattr(
        request.app.state, "revoked_jti_limiter", None
    )
    verified = decode_and_check_revoked_bearer(
        token,
        session_store,
        auth_failure_limiter,
        client_ip,
        revoked_jti_limiter=revoked_jti_limiter,
    )

    def _check_release_limit(_active_claims: VerifiedToken) -> None:
        allowed, retry_after = rate_limiter.allow(
            f"session_release:{normalize_rate_limit_ip(client_ip)}"
        )
        if not allowed:
            raise RateLimitExceededError(retry_after)

    try:
        await session_store.release(
            token,
            on_verified=_check_release_limit,
            expected_epoch=expected_epoch,
            verified=verified,
        )
    except RateLimitExceededError as exc:
        raise_rate_limited(exc.retry_after)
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

    epoch = await session_store.get_epoch()
    released_epoch = verified.epoch if verified.epoch is not None else epoch
    ws_hub.demote_host(verified.subject, expected_epoch=released_epoch)
    await ws_hub.release_host_slot(verified.subject, released_epoch)
    event_payload = {
        "host_id": verified.subject,
        "host_epoch": epoch,
        "ts": utc_now_iso(),
    }
    event_id = event_bus.publish("session_released", event_payload, channel="world")
    record_recent_event(
        request.app.state, event_id=event_id, event="session_released", data=event_payload
    )
    await record_peer_security_audit(
        request.app.state,
        peer_id=verified.subject,
        action="peer_session_release",
        target=verified.subject,
        client_ip=client_ip,
        result="ok",
        detail=f"epoch={released_epoch}",
    )
    return Response(status_code=status.HTTP_204_NO_CONTENT)


__all__ = ["router"]
