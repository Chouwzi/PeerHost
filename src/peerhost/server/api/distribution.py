"""HTTP endpoints for Client Distribution bundles and standalone Launcher source."""

from __future__ import annotations

from typing import Annotated

import anyio
from fastapi import APIRouter, Depends, HTTPException, status
from fastapi.responses import PlainTextResponse, StreamingResponse

from peerhost.server.api.deps import (
    check_download_rate_limit,
    check_rate_limit,
    get_distribution_store,
    require_read_auth,
    stream_file_response,
)
from peerhost.server.distribution import ClientDistributionStore
from peerhost.shared.protocol import (
    ROUTE_CLIENT_FILES,
    ROUTE_CLIENT_MANIFEST,
    ROUTE_LAUNCHER_SOURCE,
    ClientManifestResponse,
)

router = APIRouter(tags=["distribution"])


@router.get(
    ROUTE_CLIENT_MANIFEST,
    status_code=status.HTTP_200_OK,
    response_model=ClientManifestResponse,
    dependencies=[
        Depends(check_rate_limit("manifest")),
        Depends(require_read_auth),
    ],
)
async def get_client_manifest(
    dist_store: Annotated[ClientDistributionStore, Depends(get_distribution_store)],
) -> ClientManifestResponse:
    """Return the cached, allowlisted manifest of client distribution files."""
    return await dist_store.get_manifest()


@router.get(
    f"{ROUTE_CLIENT_FILES}/{{file_path:path}}",
    status_code=status.HTTP_200_OK,
    dependencies=[
        Depends(check_download_rate_limit("client_download")),
        Depends(require_read_auth),
    ],
)
async def get_client_file(
    file_path: str,
    dist_store: Annotated[ClientDistributionStore, Depends(get_distribution_store)],
) -> StreamingResponse:
    """Stream an allowlisted file from the Client Distribution bundle."""
    opened = dist_store.open_file(file_path)
    if opened is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="File not found or access denied.",
        )

    resolved, size = opened
    return stream_file_response(resolved, size)


@router.get(
    ROUTE_LAUNCHER_SOURCE,
    status_code=status.HTTP_200_OK,
    response_class=PlainTextResponse,
    dependencies=[
        Depends(check_rate_limit("launcher_source")),
        Depends(require_read_auth),
    ],
)
async def get_launcher_source(
    dist_store: Annotated[ClientDistributionStore, Depends(get_distribution_store)],
) -> PlainTextResponse:
    """Return the standalone ``client_launcher/launcher.py`` source as plain text."""
    launcher_path = dist_store.launcher_source_path()
    if launcher_path is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Launcher source not found.",
        )

    async with await anyio.open_file(launcher_path, "r", encoding="utf-8") as handle:
        content = await handle.read()

    return PlainTextResponse(content=content)


__all__ = ["router"]
