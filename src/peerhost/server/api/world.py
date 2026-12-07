"""HTTP endpoints for World file uploads/downloads, sync config, and manifests."""

from __future__ import annotations

import functools
from typing import Annotated

from fastapi import APIRouter, Depends, Header, HTTPException, Request, status
from fastapi.responses import StreamingResponse

from peerhost.server.api.deps import (
    check_download_rate_limit,
    check_rate_limit,
    enforce_jti_rate_limit,
    get_auth_failure_limiter,
    get_client_ip,
    get_rate_limiter,
    get_session_store,
    get_settings,
    get_world_store,
    record_auth_failure,
    require_host_session,
    require_read_auth,
    stream_file_response,
)
from peerhost.server.auth import VerifiedToken
from peerhost.server.config import ServerSettings
from peerhost.server.rate_limit import RateLimiter
from peerhost.server.session_store import SessionStore, SessionUnauthorizedError
from peerhost.server.world_store import (
    IntegrityMismatchError,
    InvalidWorldPathError,
    PathConflictError,
    PayloadTooLargeError,
    PolicyViolationError,
    StorageQuotaExceededError,
    UploadTimeoutError,
    WorldFileNotFoundError,
    WorldStore,
)
from peerhost.shared.protocol import (
    FILE_HASH_HEADER,
    ROUTE_WORLD_CONFIG,
    ROUTE_WORLD_FILES,
    ROUTE_WORLD_MANIFEST,
    FileUploadResponse,
    WorldManifestResponse,
    WorldSyncConfigResponse,
)

router = APIRouter(tags=["world"])


@router.post(
    f"{ROUTE_WORLD_FILES}/{{relative_path:path}}",
    status_code=status.HTTP_201_CREATED,
    response_model=FileUploadResponse,
)
async def upload_world_file(
    relative_path: str,
    request: Request,
    host_session: Annotated[tuple[str, VerifiedToken], Depends(require_host_session)],
    client_ip: Annotated[str, Depends(get_client_ip)],
    session_store: Annotated[SessionStore, Depends(get_session_store)],
    world_store: Annotated[WorldStore, Depends(get_world_store)],
    rate_limiter: Annotated[RateLimiter, Depends(get_rate_limiter)],
    auth_failure_limiter: Annotated[RateLimiter, Depends(get_auth_failure_limiter)],
    x_file_hash: Annotated[str | None, Header(alias=FILE_HASH_HEADER)] = None,
    content_length: Annotated[str | None, Header(alias="Content-Length")] = None,
) -> FileUploadResponse:
    """Stream an uploaded World file from the active Host with SHA-256 verification."""
    token, verified = host_session
    enforce_jti_rate_limit(rate_limiter, "upload", verified.jti)

    if not x_file_hash or not x_file_hash.strip():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Missing {FILE_HASH_HEADER} header.",
        )

    if content_length is not None:
        try:
            declared_size = int(content_length)
        except ValueError:
            declared_size = -1
        if declared_size > world_store.max_upload_bytes:
            raise HTTPException(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                detail=(
                    f"Upload exceeds maximum allowed size ({world_store.max_upload_bytes} bytes)."
                ),
            )
        if world_store.max_world_bytes is not None and declared_size > world_store.max_world_bytes:
            raise HTTPException(
                status_code=status.HTTP_507_INSUFFICIENT_STORAGE,
                detail=(
                    f"Upload exceeds configured world storage quota "
                    f"({world_store.max_world_bytes} bytes)."
                ),
            )

    commit_guard = functools.partial(session_store.run_if_active_host, token)
    try:
        await world_store.save_stream(
            relative_path,
            x_file_hash,
            request.stream(),
            commit_guard=commit_guard,
        )
    except SessionUnauthorizedError as exc:
        record_auth_failure(auth_failure_limiter, client_ip, revoked_jti=verified.jti)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(exc),
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc
    except PolicyViolationError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    except PathConflictError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    except UploadTimeoutError as exc:
        raise HTTPException(status_code=status.HTTP_408_REQUEST_TIMEOUT, detail=str(exc)) from exc
    except PayloadTooLargeError as exc:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail=str(exc),
        ) from exc
    except StorageQuotaExceededError as exc:
        raise HTTPException(
            status_code=status.HTTP_507_INSUFFICIENT_STORAGE,
            detail=str(exc),
        ) from exc
    except (InvalidWorldPathError, IntegrityMismatchError) as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    return FileUploadResponse(message="File uploaded successfully")


@router.get(
    f"{ROUTE_WORLD_FILES}/{{relative_path:path}}",
    status_code=status.HTTP_200_OK,
    dependencies=[
        Depends(check_download_rate_limit("world_download")),
        Depends(require_read_auth),
    ],
)
async def download_world_file(
    relative_path: str,
    world_store: Annotated[WorldStore, Depends(get_world_store)],
) -> StreamingResponse:
    """Stream a World file in 64 KiB chunks after containment and policy checks."""
    try:
        target_path, size = world_store.open_download(relative_path)
    except InvalidWorldPathError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except PolicyViolationError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    except WorldFileNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc

    return stream_file_response(target_path, size)


@router.get(
    ROUTE_WORLD_CONFIG,
    status_code=status.HTTP_200_OK,
    response_model=WorldSyncConfigResponse,
    dependencies=[
        Depends(check_rate_limit("world_config")),
        Depends(require_read_auth),
    ],
)
async def get_world_config(
    settings: Annotated[ServerSettings, Depends(get_settings)],
    world_store: Annotated[WorldStore, Depends(get_world_store)],
) -> WorldSyncConfigResponse:
    """Return active Sync Policy rules and declarative launch/tunnel configuration."""
    return settings.to_sync_config(world_store.policy)


@router.get(
    ROUTE_WORLD_MANIFEST,
    status_code=status.HTTP_200_OK,
    response_model=WorldManifestResponse,
    dependencies=[
        Depends(check_rate_limit("manifest")),
        Depends(require_read_auth),
    ],
)
async def get_world_manifest(
    world_store: Annotated[WorldStore, Depends(get_world_store)],
) -> WorldManifestResponse:
    """Return the deterministically sorted SHA-256 manifest of synchronized World files."""
    return await world_store.build_manifest()


__all__ = ["router"]
