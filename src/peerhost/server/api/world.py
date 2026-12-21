"""HTTP, SSE, and WebSocket endpoints for World files, CAS blobs, and atomic snapshots."""

from __future__ import annotations

import asyncio
import contextlib
import functools
import hashlib
import logging
import os
import time
from collections import deque
from collections.abc import AsyncIterator, Mapping, Sequence
from pathlib import Path as FsPath
from typing import Annotated, Any

import anyio
from fastapi import (
    APIRouter,
    Depends,
    Header,
    HTTPException,
    Path,
    Query,
    Request,
    Response,
    WebSocket,
    status,
)
from fastapi.encoders import jsonable_encoder
from fastapi.responses import JSONResponse, StreamingResponse
from fastapi.sse import EventSourceResponse, ServerSentEvent
from pydantic import ValidationError
from starlette.types import Message, Send

from peerhost.server.api.deps import (
    check_download_rate_limit,
    check_rate_limit,
    decode_and_check_revoked_bearer,
    enforce_jti_batch_rate_limit,
    enforce_jti_rate_limit,
    etag_matches,
    extract_bearer_token,
    extract_client_ip,
    get_auth_failure_limiter,
    get_blob_fetch_semaphore,
    get_client_ip,
    get_client_log_limiter,
    get_client_logs,
    get_event_bus,
    get_peer_registry,
    get_rate_limiter,
    get_session_store,
    get_settings,
    get_snapshot_store,
    get_world_store,
    get_ws_hub,
    parse_json_model,
    parse_optional_epoch_header,
    prepend_first_chunk,
    raise_rate_limited,
    record_auth_failure,
    record_peer_security_audit,
    record_recent_event,
    require_bearer_token,
    require_client_log_auth,
    require_host_session,
    require_read_auth,
    stream_fd_response,
    utc_now_iso,
)
from peerhost.server.auth import TokenService, VerifiedToken
from peerhost.server.client_logs import ClientLogStore
from peerhost.server.config import ServerSettings
from peerhost.server.event_bus import (
    BusEvent,
    EventBus,
    EventBusCapacityError,
    parse_last_event_id,
)
from peerhost.server.nbt_audit import (
    NBT_MAX_DECOMPRESSED_BYTES,
    NBT_PARENT_PIN_TTL_SECONDS,
    NbtAuditResult,
    NbtFinding,
    audit_level_dat,
    audit_playerdata_dat,
    audit_snapshot_commit_sync,
    extract_playerdata_uuid,
    is_level_dat_path,
    is_mca_scan_target,
    load_authoritative_op_uuids,
    scan_mca_chunks_for_threats_sync,
)
from peerhost.server.peer_registry import (
    AuthPrincipal,
    PeerRegistryStore,
    is_peer_token_format,
)
from peerhost.server.rate_limit import RateLimiter, normalize_rate_limit_ip
from peerhost.server.session_store import EpochStaleError, SessionStore, SessionUnauthorizedError
from peerhost.server.snapshot_store import (
    BaseRevMismatchError,
    BlobFormatError,
    BlobHashMismatchError,
    BlobNotFoundError,
    BlobQuotaExceededError,
    BlobTooLargeError,
    InvalidBlobHashError,
    ManifestStreamBusyError,
    MissingBlobsError,
    SnapshotNotFoundError,
    SnapshotPolicyError,
    SnapshotStore,
    SnapshotStoreError,
    SnapshotValidationError,
    StorageBusyError,
)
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
    WorldUploadBusyError,
)
from peerhost.server.ws_hub import WsHub
from peerhost.shared.paths import (
    PathTraversalError,
    normalize_rel_path,
    validate_safe_identifier,
)
from peerhost.shared.phb1 import Phb1Error, Phb1TooLargeError, decompress_zstd_strict
from peerhost.shared.protocol import (
    API_KEY_HEADER,
    BLOB_BATCH_CONTENT_TYPE,
    EPOCH_HEADER,
    FILE_HASH_HEADER,
    MAX_SQLITE_INT64,
    NODE_ID_HEADER,
    ROUTE_WORLD_BLOBS,
    ROUTE_WORLD_BLOBS_BATCH,
    ROUTE_WORLD_BLOBS_FETCH,
    ROUTE_WORLD_BLOBS_MISSING,
    ROUTE_WORLD_BLOBS_PRESIGN,
    ROUTE_WORLD_CLIENT_LOGS,
    ROUTE_WORLD_CONFIG,
    ROUTE_WORLD_EVENTS,
    ROUTE_WORLD_FILES,
    ROUTE_WORLD_MANIFEST,
    ROUTE_WORLD_SNAPSHOTS,
    ROUTE_WORLD_WS_CONTROL,
    BlobBatchUploadResponse,
    BlobPresignRequest,
    BlobPresignResponse,
    BlobsFetchRequest,
    BlobsMissingRequest,
    BlobsMissingResponse,
    ClientLogBatchRequest,
    ClientLogBatchResponse,
    FileUploadResponse,
    SnapshotCommitRequest,
    SnapshotDeltaResponse,
    SnapshotDetailResponse,
    SnapshotDiffResponse,
    SnapshotListResponse,
    SnapshotSummary,
    WorldManifestResponse,
    WorldSyncConfigResponse,
)

_ALLOWED_BLOB_BATCH_MEDIA_TYPES: frozenset[str] = frozenset(
    {BLOB_BATCH_CONTENT_TYPE, "application/octet-stream"}
)
_ZSTD_MEDIA_TYPE: str = "application/zstd"
_SNAPSHOT_COMMIT_ZSTD_MAX_RATIO: int = 20
_SNAPSHOT_COMMIT_COMPRESSED_WIRE_CAP_BYTES: int = 32 * 1024 * 1024
_SNAPSHOT_COMMIT_COMPRESSED_OVERHEAD_BYTES: int = 128
_MAX_BG_MCA_SCAN_TASKS: int = 4
_MAX_PENDING_MCA_SCANS: int = 64
_BLOB_FETCH_IDLE_TIMEOUT_SECONDS: float = 30.0
_BLOB_FETCH_MAX_DURATION_SECONDS: float = 300.0

logger = logging.getLogger(__name__)
router = APIRouter(tags=["world"])


class _NbtUploadRejectedError(Exception):
    """Internal signal raised from ``pre_commit_hook`` when enforce-mode NBT audit rejects."""

    def __init__(self, findings: Sequence[NbtFinding]) -> None:
        super().__init__("Upload rejected by Coordinator NBT security policy.")
        self.findings: tuple[NbtFinding, ...] = tuple(findings)


async def _emit_nbt_security_alert(
    *,
    app_state: Any,
    event_bus: EventBus,
    host_id: str,
    client_ip: str,
    rev: int,
    parent_rev: int,
    pinned_rev: int | None,
    findings: Sequence[NbtFinding],
    action: str = "peer_nbt_alert",
    result: str = "ok",
    target: str | None = None,
) -> None:
    """Publish an admin-channel ``security_alert`` SSE and append a rate-limited peer audit row."""
    codes = list(dict.fromkeys(f.code for f in findings))
    summary_parts = [f"{f.code}({f.path})" for f in findings[:5]]
    detail_str = "; ".join(summary_parts)
    if len(findings) > 5:
        detail_str += f" (+{len(findings) - 5} more)"
    if pinned_rev is not None:
        detail_str = f"pinned_rev={pinned_rev}; {detail_str}"

    payload: dict[str, Any] = {
        "host_id": host_id,
        "rev": rev,
        "parent_rev": parent_rev,
        "pinned_rev": pinned_rev,
        "codes": codes,
        "findings": [f.to_dict() for f in findings[:20]],
        "ts": utc_now_iso(),
    }
    event_id = event_bus.publish("security_alert", payload, channel="admin")
    record_recent_event(app_state, event_id=event_id, event="security_alert", data=payload)
    await record_peer_security_audit(
        app_state,
        peer_id=host_id,
        action=action,
        target=target if target is not None else f"rev:{rev}",
        client_ip=client_ip,
        result=result,
        detail=detail_str,
    )


def _schedule_mca_nbt_scan(
    *,
    app_state: Any,
    snapshot_store: SnapshotStore,
    event_bus: EventBus,
    files: Sequence[Any],
    host_id: str,
    client_ip: str,
    rev: int,
    parent_rev: int,
) -> None:
    """Enqueue bounded post-commit ``.mca`` threat scanning off the commit critical path (F-04)."""
    mca_targets = tuple(
        f
        for f in files
        if f.mode in ("anvil_mca", "whole", "fixed_4k", "fixed_64k") and is_mca_scan_target(f.path)
    )
    if not mca_targets:
        return

    bg_tasks: set[asyncio.Task[Any]] | None = getattr(app_state, "background_tasks", None)
    if bg_tasks is None:
        bg_tasks = set()
        app_state.background_tasks = bg_tasks

    pending_queue: deque[tuple[Any, ...]] | None = getattr(app_state, "mca_nbt_scan_queue", None)
    if pending_queue is None:
        pending_queue = deque(maxlen=_MAX_PENDING_MCA_SCANS)
        app_state.mca_nbt_scan_queue = pending_queue

    mca_workers: set[asyncio.Task[Any]] | None = getattr(app_state, "mca_nbt_scan_workers", None)
    if mca_workers is None:
        mca_workers = set()
        app_state.mca_nbt_scan_workers = mca_workers

    if pending_queue.maxlen is not None and len(pending_queue) >= pending_queue.maxlen:
        logger.warning(
            "MCA NBT scan queue full (%d); evicting oldest pending scan to enqueue rev=%d.",
            pending_queue.maxlen,
            rev,
        )
    pending_queue.append(
        (snapshot_store, event_bus, mca_targets, host_id, client_ip, rev, parent_rev)
    )

    active_workers = sum(1 for t in mca_workers if not t.done())
    if active_workers >= _MAX_BG_MCA_SCAN_TASKS:
        return

    async def _drain_mca_queue() -> None:
        current_task = asyncio.current_task()
        try:
            while pending_queue:
                (
                    item_store,
                    item_bus,
                    item_targets,
                    item_host_id,
                    item_ip,
                    item_rev,
                    item_parent_rev,
                ) = pending_queue.popleft()
                try:
                    pin_cm = (
                        item_store.pin_rev(item_rev)
                        if item_rev >= 1
                        else contextlib.nullcontext()
                    )
                    with pin_cm:
                        parent_files: dict[str, Any] | None = None
                        if item_parent_rev >= 1:
                            try:
                                parent_detail, _ = await item_store.get_snapshot(item_parent_rev)
                                parent_files = {spec.path: spec for spec in parent_detail.files}
                            except SnapshotNotFoundError:
                                parent_files = None
                        findings = await anyio.to_thread.run_sync(
                            functools.partial(
                                scan_mca_chunks_for_threats_sync,
                                item_store,
                                item_targets,
                                parent_files=parent_files,
                            )
                        )
                    if not findings:
                        continue
                    pin_target = item_parent_rev if item_parent_rev >= 1 else item_rev
                    pinned_rev: int | None = None
                    if pin_target >= 1:
                        ok = await item_store.pin_snapshot_durable(
                            pin_target,
                            ttl_seconds=NBT_PARENT_PIN_TTL_SECONDS,
                            reason="mca_nbt_alert",
                        )
                        if ok:
                            pinned_rev = pin_target
                    await _emit_nbt_security_alert(
                        app_state=app_state,
                        event_bus=item_bus,
                        host_id=item_host_id,
                        client_ip=item_ip,
                        rev=item_rev,
                        parent_rev=item_parent_rev,
                        pinned_rev=pinned_rev,
                        findings=findings,
                    )
                except asyncio.CancelledError:
                    raise
                except Exception:
                    logger.exception("Background .mca NBT scan failed for rev=%d.", item_rev)
        finally:
            if current_task is not None:
                mca_workers.discard(current_task)

    task = asyncio.create_task(_drain_mca_queue(), name=f"peerhost-mca-nbt-scan-rev-{rev}")
    bg_tasks.add(task)
    mca_workers.add(task)

    def _on_done(done_task: asyncio.Task[Any]) -> None:
        bg_tasks.discard(done_task)
        mca_workers.discard(done_task)

    task.add_done_callback(_on_done)


async def _record_peer_snapshot_sync(
    *,
    node_id: str | None,
    rev: int,
    settings: ServerSettings,
    session_store: SessionStore,
    ws_hub: WsHub,
    x_api_key: str | None,
    authorization: str | None,
    peer_registry: PeerRegistryStore | None = None,
) -> None:
    """Record server-verified ``last_synced_rev`` bound to authenticated peer identity (F-11)."""
    if is_peer_token_format(x_api_key):
        if peer_registry is None:
            return
        principal = await peer_registry.authenticate_token(x_api_key)
        if principal is not None and principal.peer_id is not None:
            ws_hub.record_synced_rev(principal.peer_id, rev)
        return

    if node_id is None or not node_id.strip():
        return
    try:
        safe_peer_id = validate_safe_identifier(node_id.strip(), name="node_id")
    except ValueError:
        return

    if (
        settings.legacy_api_key_role == "host"
        and settings.api_key
        and TokenService.verify_api_key(x_api_key, settings.api_key)
    ):
        ws_hub.record_synced_rev(safe_peer_id, rev)
        return

    token = extract_bearer_token(authorization)
    if token is not None:
        try:
            active_host = await session_store.verify_active_host(token)
        except (SessionUnauthorizedError, EpochStaleError):
            return
        if active_host == safe_peer_id:
            ws_hub.record_synced_rev(safe_peer_id, rev)


async def _subscribe_world_events(
    client_ip: Annotated[str, Depends(get_client_ip)],
    event_bus: Annotated[EventBus, Depends(get_event_bus)],
    principal: Annotated[AuthPrincipal | None, Depends(require_read_auth)],
    last_event_id: Annotated[str | None, Header(alias="Last-Event-ID")] = None,
) -> AsyncIterator[AsyncIterator[BusEvent]]:
    """Enter the world ``EventBus`` subscription before streaming so capacity returns HTTP 503."""
    parsed_last_id = parse_last_event_id(last_event_id)
    # CR-S-05 / F-11: Bind SSE priority peer_id strictly to authenticated principal.peer_id;
    # never trust unauthenticated X-PeerHost-Node-Id headers for priority bucketing.
    safe_peer_id: str | None = (
        principal.peer_id if principal is not None and principal.peer_id is not None else None
    )
    try:
        async with event_bus.subscribe(
            "world",
            client_ip,
            peer_id=safe_peer_id,
            last_event_id=parsed_last_id,
        ) as stream:
            yield stream
    except EventBusCapacityError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=str(exc),
        ) from exc


class BoundedStreamingResponse(StreamingResponse):
    """``StreamingResponse`` bounding each ASGI ``send()`` and chunk read by idle & total deadlines.

    Ensures stalled TCP readers terminate promptly and shield-close ``body_iterator`` so
    shared cold-archive concurrency permits and GC revision pins cannot be held indefinitely.
    """

    def __init__(
        self,
        content: AsyncIterator[bytes],
        *,
        idle_timeout_seconds: float | None = None,
        max_duration_seconds: float | None = None,
        status_code: int = 200,
        headers: Mapping[str, str] | None = None,
        media_type: str | None = None,
    ) -> None:
        super().__init__(
            content,
            status_code=status_code,
            headers=headers,
            media_type=media_type,
        )
        self._idle_timeout_seconds = idle_timeout_seconds
        self._max_duration_seconds = max_duration_seconds

    def _next_timeout(self, deadline: float | None) -> float | None:
        rem_deadline: float | None = None
        if deadline is not None:
            rem_deadline = deadline - time.monotonic()
            if rem_deadline <= 0:
                raise TimeoutError("Bounded stream maximum duration exceeded.")
        if self._idle_timeout_seconds is None:
            return rem_deadline
        if rem_deadline is None:
            return self._idle_timeout_seconds
        return min(self._idle_timeout_seconds, rem_deadline)

    async def stream_response(self, send: Send) -> None:
        deadline = (
            time.monotonic() + self._max_duration_seconds
            if self._max_duration_seconds is not None
            else None
        )

        async def _bounded_send(message: Message) -> None:
            timeout = self._next_timeout(deadline)
            if timeout is not None:
                with anyio.fail_after(timeout):
                    await send(message)
            else:
                await send(message)

        body_iter = self.body_iterator.__aiter__()
        try:
            await _bounded_send(
                {
                    "type": "http.response.start",
                    "status": self.status_code,
                    "headers": self.raw_headers,
                }
            )
            while True:
                timeout = self._next_timeout(deadline)
                try:
                    if timeout is not None:
                        with anyio.fail_after(timeout):
                            chunk = await body_iter.__anext__()
                    else:
                        chunk = await body_iter.__anext__()
                except StopAsyncIteration:
                    break
                if not isinstance(chunk, (bytes, memoryview)):
                    chunk = chunk.encode(self.charset)
                await _bounded_send(
                    {
                        "type": "http.response.body",
                        "body": chunk,
                        "more_body": True,
                    }
                )
            await _bounded_send(
                {
                    "type": "http.response.body",
                    "body": b"",
                    "more_body": False,
                }
            )
        finally:
            aclose = getattr(body_iter, "aclose", None)
            if callable(aclose):
                with anyio.CancelScope(shield=True), contextlib.suppress(Exception):
                    await aclose()


async def _close_async_iter(iterator: AsyncIterator[bytes]) -> None:
    aclose = getattr(iterator, "aclose", None)
    if callable(aclose):
        with anyio.CancelScope(shield=True), contextlib.suppress(Exception):
            await aclose()


def _is_wildcard_if_none_match(if_none_match: str | None) -> bool:
    """Return ``True`` when ``If-None-Match`` contains the RFC 9110 ``*`` wildcard token."""
    if not if_none_match:
        return False
    return any(part.strip() == "*" for part in if_none_match.split(","))


async def _start_archive_stream(
    snapshot_store: SnapshotStore,
    rev: int | None,
    *,
    filename: str,
) -> StreamingResponse:
    """Pre-fetch the first compressed chunk so missing snapshots return clean HTTP 404."""
    started_at = time.monotonic()
    idle_timeout = snapshot_store.cold_archive_idle_timeout_seconds
    max_duration = snapshot_store.cold_archive_max_duration_seconds
    iterator = snapshot_store.stream_cold_archive(rev).__aiter__()
    try:
        first_chunk = await iterator.__anext__()
    except StopAsyncIteration:
        first_chunk = b""
    except SnapshotNotFoundError as exc:
        await _close_async_iter(iterator)
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except (BlobNotFoundError, SnapshotValidationError, ValueError) as exc:
        await _close_async_iter(iterator)
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except TimeoutError as exc:
        await _close_async_iter(iterator)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Cold archive stream busy or timed out; please retry.",
            headers={"Retry-After": "5"},
        ) from exc
    except BlobHashMismatchError as exc:
        await _close_async_iter(iterator)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Snapshot blob integrity verification failed.",
        ) from exc
    except BaseException:
        await _close_async_iter(iterator)
        raise

    remaining_max: float | None = None
    if max_duration is not None:
        remaining_max = max_duration - (time.monotonic() - started_at)
        if remaining_max <= 0:
            await _close_async_iter(iterator)
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Cold archive stream timed out; please retry.",
                headers={"Retry-After": "5"},
            )

    return BoundedStreamingResponse(
        prepend_first_chunk(first_chunk, iterator),
        idle_timeout_seconds=idle_timeout,
        max_duration_seconds=remaining_max,
        media_type=_ZSTD_MEDIA_TYPE,
        headers={
            "Content-Disposition": f'attachment; filename="{filename}"',
            "X-Content-Type-Options": "nosniff",
        },
    )


# ---------------------------------------------------------------------------
# v2 World files + v3 DELETE /world/files/{relative_path:path}
# ---------------------------------------------------------------------------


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
    settings: Annotated[ServerSettings, Depends(get_settings)],
    session_store: Annotated[SessionStore, Depends(get_session_store)],
    world_store: Annotated[WorldStore, Depends(get_world_store)],
    event_bus: Annotated[EventBus, Depends(get_event_bus)],
    rate_limiter: Annotated[RateLimiter, Depends(get_rate_limiter)],
    auth_failure_limiter: Annotated[RateLimiter, Depends(get_auth_failure_limiter)],
    x_file_hash: Annotated[str | None, Header(alias=FILE_HASH_HEADER)] = None,
    content_length: Annotated[str | None, Header(alias="Content-Length")] = None,
    expected_epoch: Annotated[int | None, Depends(parse_optional_epoch_header)] = None,
) -> FileUploadResponse | JSONResponse:
    """Stream an uploaded World file from the active Host with SHA-256 verification."""
    token, verified = host_session
    enforce_jti_rate_limit(rate_limiter, "upload", verified.jti)
    revoked_jti_limiter = getattr(request.app.state, "revoked_jti_limiter", None)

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

    try:
        norm_rel = normalize_rel_path(relative_path)
    except PathTraversalError:
        norm_rel = relative_path

    nbt_findings: list[NbtFinding] = []
    pre_commit_hook: Any = None
    if settings.nbt_audit_mode != "off" and (
        is_level_dat_path(norm_rel) or extract_playerdata_uuid(norm_rel) is not None
    ):

        def _audit_staged_file(staged_path: FsPath, staged_size: int) -> list[NbtFinding]:
            op_uuids: frozenset[str] = frozenset()
            if not is_level_dat_path(norm_rel):
                op_uuids = load_authoritative_op_uuids(world_store.world_dir)
                player_uuid = extract_playerdata_uuid(norm_rel)
                if player_uuid is not None and player_uuid in op_uuids:
                    return []
            if staged_size > NBT_MAX_DECOMPRESSED_BYTES:
                return [
                    NbtFinding(
                        code="NBT_PARSE_LIMIT",
                        severity="high",
                        path=norm_rel,
                        detail=(
                            f"Uploaded NBT file ({staged_size} bytes) exceeds maximum allowed "
                            f"audit size ({NBT_MAX_DECOMPRESSED_BYTES} bytes)."
                        ),
                        frameable=False,
                    )
                ]
            with staged_path.open("rb") as handle:
                raw = handle.read(NBT_MAX_DECOMPRESSED_BYTES + 1)
            if len(raw) > NBT_MAX_DECOMPRESSED_BYTES:
                return [
                    NbtFinding(
                        code="NBT_PARSE_LIMIT",
                        severity="high",
                        path=norm_rel,
                        detail=(
                            f"Uploaded NBT file exceeds maximum allowed audit size "
                            f"({NBT_MAX_DECOMPRESSED_BYTES} bytes)."
                        ),
                        frameable=False,
                    )
                ]
            if is_level_dat_path(norm_rel):
                return audit_level_dat(raw, path=norm_rel)
            return audit_playerdata_dat(raw, path=norm_rel, op_uuids=op_uuids)

        async def _nbt_pre_commit_hook(staged_path: FsPath, staged_size: int) -> None:
            findings = await anyio.to_thread.run_sync(_audit_staged_file, staged_path, staged_size)
            nbt_findings.extend(findings)
            if settings.nbt_audit_mode == "enforce":
                blocking = [f for f in findings if not f.frameable]
                if blocking:
                    raise _NbtUploadRejectedError(blocking)

        pre_commit_hook = _nbt_pre_commit_hook

    async def _lease_check() -> None:
        await session_store.verify_active_host_claims(
            token,
            expected_epoch=expected_epoch,
            verified=verified,
        )

    commit_guard = functools.partial(
        session_store.run_if_active_host,
        token,
        expected_epoch=expected_epoch,
        verified=verified,
    )
    try:
        await world_store.save_stream(
            relative_path,
            x_file_hash,
            request.stream(),
            commit_guard=commit_guard,
            lease_check=_lease_check,
            pre_commit_hook=pre_commit_hook,
        )
    except _NbtUploadRejectedError as exc:
        await _emit_nbt_security_alert(
            app_state=request.app.state,
            event_bus=event_bus,
            host_id=verified.subject,
            client_ip=client_ip,
            rev=0,
            parent_rev=0,
            pinned_rev=None,
            findings=exc.findings,
            action="peer_nbt_rejected",
            result="denied",
            target=norm_rel,
        )
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            content={
                "detail": "File upload rejected by Coordinator NBT security policy.",
                "code": "NBT_POLICY_VIOLATION",
                "findings": [f.to_dict() for f in exc.findings],
            },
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
    except PolicyViolationError as exc:
        await record_peer_security_audit(
            request.app.state,
            peer_id=verified.subject,
            action="peer_policy_denied",
            target=relative_path,
            client_ip=client_ip,
            result="denied",
            detail=str(exc),
        )
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    except PathConflictError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
    except WorldUploadBusyError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=str(exc),
            headers={"Retry-After": "5"},
        ) from exc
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

    admin_files = getattr(request.app.state, "admin_files", None)
    if admin_files is not None:
        admin_files.invalidate_usage_cache()
    if nbt_findings:
        await _emit_nbt_security_alert(
            app_state=request.app.state,
            event_bus=event_bus,
            host_id=verified.subject,
            client_ip=client_ip,
            rev=0,
            parent_rev=0,
            pinned_rev=None,
            findings=nbt_findings,
            action="peer_nbt_alert",
            result="ok",
            target=norm_rel,
        )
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
    """Stream a World file via an ``O_NOFOLLOW`` fd pinned off the event loop."""
    try:
        fd, size = await world_store.open_download_handle(relative_path)
    except InvalidWorldPathError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except PolicyViolationError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    except WorldFileNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc

    return stream_fd_response(fd, size)


@router.delete(
    f"{ROUTE_WORLD_FILES}/{{file_path:path}}",
    status_code=status.HTTP_204_NO_CONTENT,
    response_class=Response,
)
async def delete_world_file(
    file_path: str,
    request: Request,
    host_session: Annotated[tuple[str, VerifiedToken], Depends(require_host_session)],
    client_ip: Annotated[str, Depends(get_client_ip)],
    session_store: Annotated[SessionStore, Depends(get_session_store)],
    world_store: Annotated[WorldStore, Depends(get_world_store)],
    rate_limiter: Annotated[RateLimiter, Depends(get_rate_limiter)],
    auth_failure_limiter: Annotated[RateLimiter, Depends(get_auth_failure_limiter)],
    expected_epoch: Annotated[int | None, Depends(parse_optional_epoch_header)] = None,
) -> Response:
    """Delete a single policy-allowed World file as the active Host (idempotent 204)."""
    token, verified = host_session
    enforce_jti_rate_limit(rate_limiter, "upload", verified.jti)
    revoked_jti_limiter = getattr(request.app.state, "revoked_jti_limiter", None)

    commit_guard = functools.partial(
        session_store.run_if_active_host,
        token,
        expected_epoch=expected_epoch,
        verified=verified,
    )
    try:
        await world_store.delete_file(file_path, commit_guard=commit_guard)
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
    except PolicyViolationError as exc:
        await record_peer_security_audit(
            request.app.state,
            peer_id=verified.subject,
            action="peer_policy_denied",
            target=file_path,
            client_ip=client_ip,
            result="denied",
            detail=str(exc),
        )
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    except InvalidWorldPathError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    admin_files = getattr(request.app.state, "admin_files", None)
    if admin_files is not None:
        admin_files.invalidate_usage_cache()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


# ---------------------------------------------------------------------------
# v2 World config & cached ETag manifest
# ---------------------------------------------------------------------------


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
    """Return active Sync Policy rules and declarative launch/tunnel/v3 sync configuration."""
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
    response: Response,
    world_store: Annotated[WorldStore, Depends(get_world_store)],
    if_none_match: Annotated[str | None, Header(alias="If-None-Match")] = None,
) -> WorldManifestResponse | Response:
    """Return the deterministically sorted SHA-256 manifest with ETag / 304 support."""
    if "build_manifest" in world_store.__dict__:
        manifest = await world_store.build_manifest()
        digest = hashlib.sha256()
        for entry in manifest.files:
            digest.update(f"{entry.path}\0{entry.hash}\0{entry.size}\n".encode())
        etag = f'"{digest.hexdigest()[:32]}"'
    else:
        manifest, etag = await world_store.build_manifest_with_etag()
    if etag_matches(if_none_match, etag):
        return Response(status_code=status.HTTP_304_NOT_MODIFIED, headers={"ETag": etag})
    response.headers["ETag"] = etag
    return manifest


# ---------------------------------------------------------------------------
# v3 CAS BLAKE3 blob endpoints (static routes strictly before /{blob_hash})
# ---------------------------------------------------------------------------


@router.post(
    ROUTE_WORLD_BLOBS_MISSING,
    status_code=status.HTTP_200_OK,
    response_model=BlobsMissingResponse,
)
async def find_missing_blobs(
    request: Request,
    host_session: Annotated[tuple[str, VerifiedToken], Depends(require_host_session)],
    settings: Annotated[ServerSettings, Depends(get_settings)],
    rate_limiter: Annotated[RateLimiter, Depends(get_rate_limiter)],
    snapshot_store: Annotated[SnapshotStore, Depends(get_snapshot_store)],
) -> BlobsMissingResponse:
    """Return which lowercase 64-hex BLAKE3 digests are absent from the CAS store."""
    _, verified = host_session
    enforce_jti_batch_rate_limit(rate_limiter, settings, "blob_batch", verified.jti)
    payload = await parse_json_model(request, BlobsMissingRequest)
    try:
        missing = await snapshot_store.find_missing_blobs(payload.hashes)
    except InvalidBlobHashError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    return BlobsMissingResponse(missing=missing)


@router.post(
    ROUTE_WORLD_BLOBS_BATCH,
    status_code=status.HTTP_201_CREATED,
    response_model=BlobBatchUploadResponse,
)
async def upload_blob_batch(
    request: Request,
    token: Annotated[str, Depends(require_bearer_token)],
    client_ip: Annotated[str, Depends(get_client_ip)],
    settings: Annotated[ServerSettings, Depends(get_settings)],
    session_store: Annotated[SessionStore, Depends(get_session_store)],
    snapshot_store: Annotated[SnapshotStore, Depends(get_snapshot_store)],
    rate_limiter: Annotated[RateLimiter, Depends(get_rate_limiter)],
    auth_failure_limiter: Annotated[RateLimiter, Depends(get_auth_failure_limiter)],
    content_type: Annotated[str | None, Header(alias="Content-Type")] = None,
    content_length: Annotated[str | None, Header(alias="Content-Length")] = None,
    expected_epoch: Annotated[int | None, Depends(parse_optional_epoch_header)] = None,
) -> BlobBatchUploadResponse:
    """Ingest a ``PHB1`` binary blob batch using lock-free Phase-1 check and Phase-2 fencing."""
    revoked_jti_limiter = getattr(request.app.state, "revoked_jti_limiter", None)
    verified = decode_and_check_revoked_bearer(
        token,
        session_store,
        auth_failure_limiter,
        client_ip,
        revoked_jti_limiter=revoked_jti_limiter,
    )
    try:
        await session_store.verify_active_host_epoch_fast(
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

    enforce_jti_batch_rate_limit(rate_limiter, settings, "blob_batch", verified.jti)

    if content_type is not None and content_type.strip():
        media_type = content_type.split(";", 1)[0].strip().lower()
        if media_type not in _ALLOWED_BLOB_BATCH_MEDIA_TYPES:
            raise HTTPException(
                status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
                detail=f"Expected Content-Type '{BLOB_BATCH_CONTENT_TYPE}'.",
            )

    if content_length is not None:
        try:
            declared = int(content_length)
        except ValueError:
            declared = -1
        if declared > settings.max_batch_wire_bytes:
            raise HTTPException(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                detail=(
                    f"Blob batch exceeds maximum wire size "
                    f"({settings.max_batch_wire_bytes} bytes)."
                ),
            )

    async def _lease_check() -> None:
        await session_store.verify_active_host_epoch_fast(
            token,
            expected_epoch=expected_epoch,
            verified=verified,
        )

    commit_guard = functools.partial(
        session_store.run_if_active_host,
        token,
        expected_epoch=expected_epoch,
        verified=verified,
    )
    try:
        return await snapshot_store.put_blob_batch(
            request.stream(),
            commit_guard=commit_guard,
            max_wire_bytes=settings.max_batch_wire_bytes,
            max_raw_bytes=settings.max_batch_raw_bytes,
            lease_check=_lease_check,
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
    except StorageBusyError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=str(exc),
            headers={"Retry-After": "5"},
        ) from exc
    except TimeoutError as exc:
        raise HTTPException(
            status_code=status.HTTP_408_REQUEST_TIMEOUT,
            detail=str(exc),
        ) from exc
    except (InvalidBlobHashError, BlobFormatError, BlobHashMismatchError) as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except BlobTooLargeError as exc:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail=str(exc),
        ) from exc
    except BlobQuotaExceededError as exc:
        raise HTTPException(
            status_code=status.HTTP_507_INSUFFICIENT_STORAGE,
            detail=str(exc),
        ) from exc


class _GuardedBlobFetchStream(AsyncIterator[bytes]):
    """Async byte stream that deterministically closes ``iterator`` and releases semaphore.

    Unlike an async generator function, calling :meth:`aclose` before the first
    ``__anext__()`` (e.g. on client disconnect or ``http.response.start`` timeout)
    always closes the underlying iterator and releases ``fetch_semaphore`` exactly once.
    """

    def __init__(
        self,
        first_chunk: bytes,
        iterator: AsyncIterator[bytes],
        fetch_semaphore: asyncio.Semaphore,
    ) -> None:
        self._first_chunk: bytes | None = first_chunk
        self._iterator = iterator
        self._fetch_semaphore = fetch_semaphore
        self._closed = False

    def __aiter__(self) -> AsyncIterator[bytes]:
        return self

    async def __anext__(self) -> bytes:
        if self._closed:
            raise StopAsyncIteration
        if self._first_chunk is not None:
            chunk = self._first_chunk
            self._first_chunk = None
            if chunk:
                return chunk
        try:
            return await self._iterator.__anext__()
        except StopAsyncIteration:
            await self.aclose()
            raise
        except BaseException:
            await self.aclose()
            raise

    async def aclose(self) -> None:
        if self._closed:
            return
        self._closed = True
        try:
            await _close_async_iter(self._iterator)
        finally:
            self._fetch_semaphore.release()


@router.post(
    ROUTE_WORLD_BLOBS_FETCH,
    status_code=status.HTTP_200_OK,
    dependencies=[
        Depends(check_download_rate_limit("blob_fetch")),
        Depends(require_read_auth),
    ],
)
async def fetch_blob_batch(
    request: Request,
    settings: Annotated[ServerSettings, Depends(get_settings)],
    snapshot_store: Annotated[SnapshotStore, Depends(get_snapshot_store)],
    fetch_semaphore: Annotated[asyncio.Semaphore, Depends(get_blob_fetch_semaphore)],
) -> StreamingResponse:
    """Stream requested CAS blobs as a framed ``PHB1`` binary batch."""
    payload = await parse_json_model(request, BlobsFetchRequest)
    try:
        await asyncio.wait_for(
            fetch_semaphore.acquire(),
            timeout=settings.blob_fetch_acquire_timeout_seconds,
        )
    except TimeoutError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Too many concurrent blob fetch streams in progress. Please retry.",
        ) from exc

    iterator = snapshot_store.iter_blobs_batch(
        payload.hashes,
        zstd_hashes=payload.zstd_hashes,
        max_response_bytes=settings.max_batch_wire_bytes,
    ).__aiter__()
    try:
        first_chunk = await iterator.__anext__()
    except StopAsyncIteration:
        first_chunk = b""
    except (InvalidBlobHashError, BlobFormatError) as exc:
        await _close_async_iter(iterator)
        fetch_semaphore.release()
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except BlobNotFoundError as exc:
        await _close_async_iter(iterator)
        fetch_semaphore.release()
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except BlobTooLargeError as exc:
        await _close_async_iter(iterator)
        fetch_semaphore.release()
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail=str(exc),
        ) from exc
    except BaseException:
        await _close_async_iter(iterator)
        fetch_semaphore.release()
        raise

    return BoundedStreamingResponse(
        _GuardedBlobFetchStream(first_chunk, iterator, fetch_semaphore),
        idle_timeout_seconds=_BLOB_FETCH_IDLE_TIMEOUT_SECONDS,
        max_duration_seconds=_BLOB_FETCH_MAX_DURATION_SECONDS,
        media_type=BLOB_BATCH_CONTENT_TYPE,
    )


@router.post(
    ROUTE_WORLD_BLOBS_PRESIGN,
    status_code=status.HTTP_200_OK,
    response_model=BlobPresignResponse,
    dependencies=[
        Depends(check_download_rate_limit("blob_fetch")),
        Depends(require_read_auth),
    ],
)
async def presign_blobs(
    request: Request,
    response: Response,
    snapshot_store: Annotated[SnapshotStore, Depends(get_snapshot_store)],
) -> BlobPresignResponse:
    """Return grouped presigned pack ``Range`` descriptors and fallback/missing hashes."""
    payload = await parse_json_model(request, BlobPresignRequest)
    try:
        result = await snapshot_store.presign_blob_ranges(payload.hashes)
    except (InvalidBlobHashError, BlobFormatError) as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    response.headers["Cache-Control"] = "no-store"
    return result


@router.get(
    f"{ROUTE_WORLD_BLOBS}/{{blob_hash}}",
    status_code=status.HTTP_200_OK,
    dependencies=[
        Depends(check_download_rate_limit("blob_download")),
        Depends(require_read_auth),
    ],
)
async def get_blob(
    blob_hash: str,
    settings: Annotated[ServerSettings, Depends(get_settings)],
    snapshot_store: Annotated[SnapshotStore, Depends(get_snapshot_store)],
    if_none_match: Annotated[str | None, Header(alias="If-None-Match")] = None,
) -> Response:
    """Serve a single immutable uncompressed BLAKE3 blob from loose shard or packfile."""
    try:
        _size, is_packed = await snapshot_store.get_blob_info(blob_hash)
    except InvalidBlobHashError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except BlobNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc

    etag = f'"{blob_hash}"'
    cache_visibility = "public" if settings.allow_anonymous_read else "private"
    headers = {
        "Cache-Control": f"{cache_visibility}, max-age=31536000, immutable",
        "ETag": etag,
    }
    if is_packed:
        if etag_matches(if_none_match, etag):
            return Response(status_code=status.HTTP_304_NOT_MODIFIED, headers=headers)
        try:
            raw_bytes = await snapshot_store.read_blob_bytes(blob_hash)
        except InvalidBlobHashError as exc:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
        except BlobNotFoundError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
        except BlobTooLargeError as exc:
            raise HTTPException(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE, detail=str(exc)
            ) from exc
        except (BlobHashMismatchError, BlobFormatError, SnapshotStoreError) as exc:
            raise HTTPException(
                status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
                detail="Snapshot blob integrity verification failed.",
            ) from exc
        return Response(
            content=raw_bytes,
            status_code=status.HTTP_200_OK,
            media_type="application/octet-stream",
            headers={**headers, "Content-Length": str(len(raw_bytes))},
        )

    try:
        fd, size = await snapshot_store.open_blob_handle(blob_hash)
    except InvalidBlobHashError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except BlobNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc

    if etag_matches(if_none_match, etag):
        with contextlib.suppress(OSError):
            os.close(fd)
        return Response(status_code=status.HTTP_304_NOT_MODIFIED, headers=headers)

    return stream_fd_response(fd, size, headers=headers)


# ---------------------------------------------------------------------------
# v3 Atomic snapshot endpoints (static /latest* & /*/manifest.zst strictly before /{rev:int})
# ---------------------------------------------------------------------------


async def _serve_manifest_zstd(
    *,
    rev: int | None,
    settings: ServerSettings,
    session_store: SessionStore,
    snapshot_store: SnapshotStore,
    ws_hub: WsHub,
    peer_registry: PeerRegistryStore | None = None,
    if_none_match: str | None,
    node_id: str | None,
    x_api_key: str | None,
    authorization: str | None,
) -> Response:
    """Stream a ``zstd``-compressed ``SnapshotDetailResponse`` manifest with ETag / 304."""
    try:
        summary = await snapshot_store.get_snapshot_summary(rev)
    except SnapshotNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    etag = summary.etag
    is_not_modified = etag_matches(if_none_match, etag)
    if not (is_not_modified and _is_wildcard_if_none_match(if_none_match)):
        await _record_peer_snapshot_sync(
            node_id=node_id,
            rev=summary.rev,
            settings=settings,
            session_store=session_store,
            ws_hub=ws_hub,
            x_api_key=x_api_key,
            authorization=authorization,
            peer_registry=peer_registry,
        )
    if is_not_modified:
        return Response(status_code=status.HTTP_304_NOT_MODIFIED, headers={"ETag": etag})

    started_at = time.monotonic()
    idle_timeout = snapshot_store.cold_archive_idle_timeout_seconds
    raw_max_duration = snapshot_store.cold_archive_max_duration_seconds
    max_duration: float = min(raw_max_duration, 120.0) if raw_max_duration is not None else 120.0
    iterator = snapshot_store.iter_snapshot_manifest_zstd(summary.rev).__aiter__()
    try:
        first_chunk = await iterator.__anext__()
    except StopAsyncIteration:
        first_chunk = b""
    except SnapshotNotFoundError as exc:
        await _close_async_iter(iterator)
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ValueError as exc:
        await _close_async_iter(iterator)
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    except ManifestStreamBusyError as exc:
        await _close_async_iter(iterator)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Too many concurrent manifest.zst streams; please retry.",
            headers={"Retry-After": "5"},
        ) from exc
    except TimeoutError as exc:
        await _close_async_iter(iterator)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Snapshot manifest stream timed out; please retry.",
            headers={"Retry-After": "5"},
        ) from exc
    except BaseException:
        await _close_async_iter(iterator)
        raise

    remaining_max = max_duration - (time.monotonic() - started_at)
    if remaining_max <= 0:
        await _close_async_iter(iterator)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Snapshot manifest stream timed out; please retry.",
            headers={"Retry-After": "5"},
        )

    headers: dict[str, str] = {"X-Content-Type-Options": "nosniff"}
    if etag:
        headers["ETag"] = etag
    return BoundedStreamingResponse(
        prepend_first_chunk(first_chunk, iterator),
        idle_timeout_seconds=idle_timeout,
        max_duration_seconds=remaining_max,
        media_type=_ZSTD_MEDIA_TYPE,
        headers=headers,
    )


async def _serve_snapshot_delta(
    *,
    base_rev: int,
    target_rev: int | None,
    response: Response,
    settings: ServerSettings,
    session_store: SessionStore,
    snapshot_store: SnapshotStore,
    ws_hub: WsHub,
    peer_registry: PeerRegistryStore | None = None,
    if_none_match: str | None,
    node_id: str | None,
    x_api_key: str | None,
    authorization: str | None,
) -> SnapshotDeltaResponse | Response:
    """Return incremental snapshot delta between ``base_rev`` and ``target_rev``."""
    try:
        delta = await snapshot_store.get_snapshot_delta(base_rev, target_rev)
    except SnapshotNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except (SnapshotValidationError, ValueError) as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    etag = delta.summary.etag
    is_not_modified = etag_matches(if_none_match, etag)
    if not (is_not_modified and _is_wildcard_if_none_match(if_none_match)):
        await _record_peer_snapshot_sync(
            node_id=node_id,
            rev=delta.summary.rev,
            settings=settings,
            session_store=session_store,
            ws_hub=ws_hub,
            x_api_key=x_api_key,
            authorization=authorization,
            peer_registry=peer_registry,
        )
    if is_not_modified:
        return Response(status_code=status.HTTP_304_NOT_MODIFIED, headers={"ETag": etag})
    if etag:
        response.headers["ETag"] = etag
    return delta


@router.get(
    ROUTE_WORLD_SNAPSHOTS,
    status_code=status.HTTP_200_OK,
    response_model=SnapshotListResponse,
    dependencies=[
        Depends(check_rate_limit("manifest")),
        Depends(require_read_auth),
    ],
)
async def list_world_snapshots(
    snapshot_store: Annotated[SnapshotStore, Depends(get_snapshot_store)],
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0, le=MAX_SQLITE_INT64)] = 0,
) -> SnapshotListResponse:
    """Return newest-first paginated snapshot summaries."""
    return await snapshot_store.list_snapshots(limit=limit, offset=offset)


@router.post(
    ROUTE_WORLD_SNAPSHOTS,
    status_code=status.HTTP_201_CREATED,
    response_model=SnapshotSummary,
)
async def commit_world_snapshot(
    request: Request,
    response: Response,
    token: Annotated[str, Depends(require_bearer_token)],
    client_ip: Annotated[str, Depends(get_client_ip)],
    settings: Annotated[ServerSettings, Depends(get_settings)],
    session_store: Annotated[SessionStore, Depends(get_session_store)],
    snapshot_store: Annotated[SnapshotStore, Depends(get_snapshot_store)],
    event_bus: Annotated[EventBus, Depends(get_event_bus)],
    ws_hub: Annotated[WsHub, Depends(get_ws_hub)],
    rate_limiter: Annotated[RateLimiter, Depends(get_rate_limiter)],
    auth_failure_limiter: Annotated[RateLimiter, Depends(get_auth_failure_limiter)],
    content_encoding: Annotated[str | None, Header(alias="Content-Encoding")] = None,
    content_length: Annotated[str | None, Header(alias="Content-Length")] = None,
    header_epoch: Annotated[int | None, Depends(parse_optional_epoch_header)] = None,
) -> SnapshotSummary | JSONResponse:
    """Atomically commit a new Snapshot using 2-phase host fencing and optional zstd body."""
    # DRA-01: Run Bearer auth, revocation, Phase-1 lock-free host fencing, and JTI rate limit
    # strictly BEFORE reading or decompressing request body bytes.
    revoked_jti_limiter = getattr(request.app.state, "revoked_jti_limiter", None)
    verified = decode_and_check_revoked_bearer(
        token,
        session_store,
        auth_failure_limiter,
        client_ip,
        revoked_jti_limiter=revoked_jti_limiter,
    )
    enforce_jti_batch_rate_limit(rate_limiter, settings, "snapshot_commit", verified.jti)
    try:
        await session_store.verify_active_host_epoch_fast(
            token,
            expected_epoch=verified.epoch,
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

    encoding_normalized = (content_encoding or "").strip().lower()
    if encoding_normalized in ("", "identity"):
        is_zstd = False
    elif encoding_normalized == "zstd":
        is_zstd = True
    else:
        raise HTTPException(
            status_code=status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
            detail="Unsupported Content-Encoding; expected 'identity' or 'zstd'.",
        )

    max_raw_bytes = settings.max_snapshot_commit_raw_bytes
    max_wire_bytes = (
        min(
            _SNAPSHOT_COMMIT_COMPRESSED_WIRE_CAP_BYTES,
            max_raw_bytes + _SNAPSHOT_COMMIT_COMPRESSED_OVERHEAD_BYTES,
        )
        if is_zstd
        else max_raw_bytes
    )

    if content_length is not None:
        try:
            declared_len = int(content_length)
        except ValueError:
            declared_len = -1
        if declared_len > max_wire_bytes:
            raise HTTPException(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                detail=(
                    f"Snapshot commit body exceeds maximum allowed size ({max_wire_bytes} bytes)."
                ),
            )

    wire_buf = bytearray()
    async for chunk in request.stream():
        if not chunk:
            continue
        if len(wire_buf) + len(chunk) > max_wire_bytes:
            raise HTTPException(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                detail=(
                    f"Snapshot commit body exceeds maximum allowed size ({max_wire_bytes} bytes)."
                ),
            )
        wire_buf.extend(chunk)
    wire_bytes = bytes(wire_buf)
    del wire_buf

    if is_zstd:
        zstd_sem: asyncio.Semaphore | None = getattr(
            request.app.state, "snapshot_commit_zstd_semaphore", None
        )
        if zstd_sem is None:
            zstd_sem = asyncio.Semaphore(2)
            request.app.state.snapshot_commit_zstd_semaphore = zstd_sem
        try:
            async with zstd_sem:
                raw_body = await anyio.to_thread.run_sync(
                    functools.partial(
                        decompress_zstd_strict,
                        wire_bytes,
                        max_raw_bytes=max_raw_bytes,
                        max_ratio=_SNAPSHOT_COMMIT_ZSTD_MAX_RATIO,
                    )
                )
        except Phb1TooLargeError as exc:
            raise HTTPException(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                detail=str(exc),
            ) from exc
        except Phb1Error as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=str(exc),
            ) from exc
        finally:
            del wire_bytes
    else:
        raw_body = wire_bytes
        del wire_bytes

    try:
        payload = await anyio.to_thread.run_sync(
            SnapshotCommitRequest.model_validate_json, raw_body
        )
    except ValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=jsonable_encoder(exc.errors(include_url=False)),
        ) from exc
    finally:
        del raw_body

    if header_epoch is not None and header_epoch != payload.expected_epoch:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"{EPOCH_HEADER} header conflicts with expected_epoch in request body.",
        )

    # F-05: Reject empty no-op commits on non-genesis snapshots so a rogue Host cannot
    # rapidly roll snapshot retention without changing any world state.
    if payload.base_rev > 0 and not payload.files and not payload.deleted:
        return JSONResponse(
            status_code=status.HTTP_400_BAD_REQUEST,
            content={
                "detail": "Snapshot commit must include at least one changed or deleted file.",
                "code": "EMPTY_SNAPSHOT",
            },
        )

    # F-05: Bound per-host snapshot commit frequency independently of batch upload quota.
    commit_allowed, commit_retry = rate_limiter.allow(
        f"snapshot_commit_host:{verified.subject}",
        max_requests=settings.max_commits_per_minute,
    )
    if not commit_allowed:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many snapshot commits for this Host. Please wait before retrying.",
            headers={"Retry-After": str(commit_retry)},
        )

    # F-07: Stream-verify fixed_4k whole-file BLAKE3 digests strictly BEFORE acquiring
    # commit_guard (.session.lock -> _write_lock) so slow disk hashing never stalls Host leases.
    try:
        verified_fixed_4k = await snapshot_store.verify_fixed_4k_specs(payload.files)
    except SnapshotPolicyError as exc:
        await record_peer_security_audit(
            request.app.state,
            peer_id=verified.subject,
            action="peer_policy_denied",
            target="snapshot_commit",
            client_ip=client_ip,
            result="denied",
            detail=str(exc),
        )
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    except MissingBlobsError as exc:
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            content={
                "detail": str(exc),
                "code": "MISSING_BLOBS",
                "missing": exc.missing,
            },
        )
    except (SnapshotValidationError, BlobHashMismatchError) as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    # F-04: Pre-commit bounded NBT audit on level.dat & playerdata/*.dat (off lock!).
    nbt_audit_result = NbtAuditResult()
    if settings.nbt_audit_mode != "off":
        nbt_audit_result = await anyio.to_thread.run_sync(
            functools.partial(
                audit_snapshot_commit_sync,
                snapshot_store,
                payload.files,
                world_dir=settings.resolved_world_dir,
            )
        )
        if settings.nbt_audit_mode == "enforce" and nbt_audit_result.blocking_findings:
            blocking = nbt_audit_result.blocking_findings
            await _emit_nbt_security_alert(
                app_state=request.app.state,
                event_bus=event_bus,
                host_id=verified.subject,
                client_ip=client_ip,
                rev=payload.base_rev,
                parent_rev=payload.base_rev,
                pinned_rev=None,
                findings=blocking,
                action="peer_nbt_rejected",
                result="denied",
            )
            return JSONResponse(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                content={
                    "detail": "Snapshot rejected by Coordinator NBT security policy.",
                    "code": "NBT_POLICY_VIOLATION",
                    "findings": [f.to_dict() for f in blocking],
                },
            )

    # Amendment #2 global lock order:
    # SessionStore._async_lock -> .session.lock -> SnapshotStore._write_lock
    commit_guard = functools.partial(
        session_store.run_if_active_host,
        token,
        expected_epoch=payload.expected_epoch,
        verified=verified,
    )
    try:
        detail = await snapshot_store.commit_snapshot(
            base_rev=payload.base_rev,
            host_epoch=payload.expected_epoch,
            host_id=verified.subject,
            files=payload.files,
            deleted=payload.deleted,
            actor=verified.subject,
            kind="commit",
            note=payload.note,
            raw_bytes_equivalent=payload.raw_bytes_equivalent,
            uploaded_bytes=payload.uploaded_bytes,
            commit_guard=commit_guard,
            include_files=False,
            verified_fixed_4k=verified_fixed_4k,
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
    except BaseRevMismatchError as exc:
        return JSONResponse(
            status_code=status.HTTP_409_CONFLICT,
            content={
                "detail": str(exc),
                "code": "BASE_REV_MISMATCH",
                "head_rev": exc.head_rev,
            },
        )
    except MissingBlobsError as exc:
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            content={
                "detail": str(exc),
                "code": "MISSING_BLOBS",
                "missing": exc.missing,
            },
        )
    except BlobQuotaExceededError as exc:
        raise HTTPException(
            status_code=status.HTTP_507_INSUFFICIENT_STORAGE,
            detail=str(exc),
        ) from exc
    except SnapshotPolicyError as exc:
        await record_peer_security_audit(
            request.app.state,
            peer_id=verified.subject,
            action="peer_policy_denied",
            target="snapshot_commit",
            client_ip=client_ip,
            result="denied",
            detail=str(exc),
        )
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    except (SnapshotValidationError, InvalidBlobHashError) as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc

    summary = detail.summary
    request.app.state.head_rev = summary.rev
    request.app.state.head_world_bytes = summary.total_raw_bytes
    ws_hub.sync_head_world_bytes(summary.total_raw_bytes)
    ws_hub.record_synced_rev(verified.subject, summary.rev)
    standby_id = ws_hub.election.designated_standby(verified.subject, summary.rev)
    event_payload = {
        "rev": summary.rev,
        "parent_rev": summary.parent_rev,
        "host_epoch": summary.host_epoch,
        "host_id": summary.host_id,
        "kind": summary.kind,
        "tree_digest": summary.tree_digest,
        "file_count": summary.file_count,
        "total_raw_bytes": summary.total_raw_bytes,
        "uploaded_bytes": summary.uploaded_bytes,
        "changed_files": summary.changed_files,
        "deleted_files": summary.deleted_files,
        "ts": summary.created_at,
    }
    event_id = event_bus.publish(
        "snapshot_committed",
        event_payload,
        channel="world",
        priority_peer_id=standby_id,
    )
    record_recent_event(
        request.app.state, event_id=event_id, event="snapshot_committed", data=event_payload
    )

    # F-04: Durably pin parent_rev for 7 days and emit admin alert when NBT anomalies occurred.
    if nbt_audit_result.has_findings:
        pin_target = summary.parent_rev if summary.parent_rev >= 1 else summary.rev
        pinned_rev: int | None = None
        if pin_target >= 1:
            ok = await snapshot_store.pin_snapshot_durable(
                pin_target,
                ttl_seconds=NBT_PARENT_PIN_TTL_SECONDS,
                reason="nbt_alert",
            )
            if ok:
                pinned_rev = pin_target
        await _emit_nbt_security_alert(
            app_state=request.app.state,
            event_bus=event_bus,
            host_id=verified.subject,
            client_ip=client_ip,
            rev=summary.rev,
            parent_rev=summary.parent_rev,
            pinned_rev=pinned_rev,
            findings=nbt_audit_result.findings,
        )

    # F-04: Bounded async post-commit scanner for region/*.mca & entities/*.mca chunks.
    if settings.nbt_audit_mode != "off":
        _schedule_mca_nbt_scan(
            app_state=request.app.state,
            snapshot_store=snapshot_store,
            event_bus=event_bus,
            files=payload.files,
            host_id=verified.subject,
            client_ip=client_ip,
            rev=summary.rev,
            parent_rev=summary.parent_rev,
        )

    if summary.etag:
        response.headers["ETag"] = summary.etag
    response.headers[EPOCH_HEADER] = str(summary.host_epoch)
    return summary


@router.get(
    f"{ROUTE_WORLD_SNAPSHOTS}/latest/manifest.zst",
    status_code=status.HTTP_200_OK,
    dependencies=[
        Depends(check_rate_limit("manifest")),
        Depends(require_read_auth),
    ],
)
async def get_latest_world_snapshot_manifest_zstd(
    settings: Annotated[ServerSettings, Depends(get_settings)],
    session_store: Annotated[SessionStore, Depends(get_session_store)],
    snapshot_store: Annotated[SnapshotStore, Depends(get_snapshot_store)],
    ws_hub: Annotated[WsHub, Depends(get_ws_hub)],
    peer_registry: Annotated[PeerRegistryStore, Depends(get_peer_registry)],
    if_none_match: Annotated[str | None, Header(alias="If-None-Match")] = None,
    node_id: Annotated[str | None, Header(alias=NODE_ID_HEADER)] = None,
    x_api_key: Annotated[str | None, Header(alias=API_KEY_HEADER)] = None,
    authorization: Annotated[str | None, Header(alias="Authorization")] = None,
) -> Response:
    """Stream the latest Snapshot JSON manifest compressed with ``zstd``."""
    return await _serve_manifest_zstd(
        rev=None,
        settings=settings,
        session_store=session_store,
        snapshot_store=snapshot_store,
        ws_hub=ws_hub,
        peer_registry=peer_registry,
        if_none_match=if_none_match,
        node_id=node_id,
        x_api_key=x_api_key,
        authorization=authorization,
    )


@router.get(
    f"{ROUTE_WORLD_SNAPSHOTS}/latest/archive",
    status_code=status.HTTP_200_OK,
    dependencies=[
        Depends(check_download_rate_limit("snapshot_archive")),
        Depends(require_read_auth),
    ],
)
async def download_latest_world_snapshot_archive(
    snapshot_store: Annotated[SnapshotStore, Depends(get_snapshot_store)],
) -> StreamingResponse:
    """Stream the latest Snapshot revision as a linear ``zstd``-compressed POSIX tar."""
    return await _start_archive_stream(snapshot_store, None, filename="world-latest.tar.zst")


@router.get(
    f"{ROUTE_WORLD_SNAPSHOTS}/latest",
    status_code=status.HTTP_200_OK,
    response_model=SnapshotDetailResponse,
    dependencies=[
        Depends(check_rate_limit("manifest")),
        Depends(require_read_auth),
    ],
)
async def get_latest_world_snapshot(
    response: Response,
    settings: Annotated[ServerSettings, Depends(get_settings)],
    session_store: Annotated[SessionStore, Depends(get_session_store)],
    snapshot_store: Annotated[SnapshotStore, Depends(get_snapshot_store)],
    ws_hub: Annotated[WsHub, Depends(get_ws_hub)],
    peer_registry: Annotated[PeerRegistryStore, Depends(get_peer_registry)],
    if_none_match: Annotated[str | None, Header(alias="If-None-Match")] = None,
    node_id: Annotated[str | None, Header(alias=NODE_ID_HEADER)] = None,
    x_api_key: Annotated[str | None, Header(alias=API_KEY_HEADER)] = None,
    authorization: Annotated[str | None, Header(alias="Authorization")] = None,
) -> SnapshotDetailResponse | Response:
    """Return the latest committed Snapshot revision with ETag / 304 support."""
    try:
        detail, etag = await snapshot_store.get_snapshot(None)
    except SnapshotNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    is_not_modified = etag_matches(if_none_match, etag)
    if not (is_not_modified and _is_wildcard_if_none_match(if_none_match)):
        await _record_peer_snapshot_sync(
            node_id=node_id,
            rev=detail.summary.rev,
            settings=settings,
            session_store=session_store,
            ws_hub=ws_hub,
            x_api_key=x_api_key,
            authorization=authorization,
            peer_registry=peer_registry,
        )
    if is_not_modified:
        return Response(status_code=status.HTTP_304_NOT_MODIFIED, headers={"ETag": etag})
    response.headers["ETag"] = etag
    return detail


@router.get(
    f"{ROUTE_WORLD_SNAPSHOTS}/{{base_rev:int}}/delta/latest",
    status_code=status.HTTP_200_OK,
    response_model=SnapshotDeltaResponse,
    dependencies=[
        Depends(check_rate_limit("manifest")),
        Depends(require_read_auth),
    ],
)
async def get_world_snapshot_delta_latest(
    base_rev: Annotated[int, Path(ge=0, le=MAX_SQLITE_INT64)],
    response: Response,
    settings: Annotated[ServerSettings, Depends(get_settings)],
    session_store: Annotated[SessionStore, Depends(get_session_store)],
    snapshot_store: Annotated[SnapshotStore, Depends(get_snapshot_store)],
    ws_hub: Annotated[WsHub, Depends(get_ws_hub)],
    peer_registry: Annotated[PeerRegistryStore, Depends(get_peer_registry)],
    if_none_match: Annotated[str | None, Header(alias="If-None-Match")] = None,
    node_id: Annotated[str | None, Header(alias=NODE_ID_HEADER)] = None,
    x_api_key: Annotated[str | None, Header(alias=API_KEY_HEADER)] = None,
    authorization: Annotated[str | None, Header(alias="Authorization")] = None,
) -> SnapshotDeltaResponse | Response:
    """Return incremental file delta from ``base_rev`` to the latest Snapshot revision."""
    return await _serve_snapshot_delta(
        base_rev=base_rev,
        target_rev=None,
        response=response,
        settings=settings,
        session_store=session_store,
        snapshot_store=snapshot_store,
        ws_hub=ws_hub,
        peer_registry=peer_registry,
        if_none_match=if_none_match,
        node_id=node_id,
        x_api_key=x_api_key,
        authorization=authorization,
    )


@router.get(
    f"{ROUTE_WORLD_SNAPSHOTS}/{{base_rev:int}}/delta/{{target_rev:int}}",
    status_code=status.HTTP_200_OK,
    response_model=SnapshotDeltaResponse,
    dependencies=[
        Depends(check_rate_limit("manifest")),
        Depends(require_read_auth),
    ],
)
async def get_world_snapshot_delta(
    base_rev: Annotated[int, Path(ge=0, le=MAX_SQLITE_INT64)],
    target_rev: Annotated[int, Path(ge=1, le=MAX_SQLITE_INT64)],
    response: Response,
    settings: Annotated[ServerSettings, Depends(get_settings)],
    session_store: Annotated[SessionStore, Depends(get_session_store)],
    snapshot_store: Annotated[SnapshotStore, Depends(get_snapshot_store)],
    ws_hub: Annotated[WsHub, Depends(get_ws_hub)],
    peer_registry: Annotated[PeerRegistryStore, Depends(get_peer_registry)],
    if_none_match: Annotated[str | None, Header(alias="If-None-Match")] = None,
    node_id: Annotated[str | None, Header(alias=NODE_ID_HEADER)] = None,
    x_api_key: Annotated[str | None, Header(alias=API_KEY_HEADER)] = None,
    authorization: Annotated[str | None, Header(alias="Authorization")] = None,
) -> SnapshotDeltaResponse | Response:
    """Return incremental file delta from ``base_rev`` to ``target_rev``."""
    return await _serve_snapshot_delta(
        base_rev=base_rev,
        target_rev=target_rev,
        response=response,
        settings=settings,
        session_store=session_store,
        snapshot_store=snapshot_store,
        ws_hub=ws_hub,
        peer_registry=peer_registry,
        if_none_match=if_none_match,
        node_id=node_id,
        x_api_key=x_api_key,
        authorization=authorization,
    )


@router.get(
    f"{ROUTE_WORLD_SNAPSHOTS}/{{rev_a:int}}/diff/{{rev_b:int}}",
    status_code=status.HTTP_200_OK,
    response_model=SnapshotDiffResponse,
    dependencies=[
        Depends(check_rate_limit("manifest")),
        Depends(require_read_auth),
    ],
)
async def diff_world_snapshots(
    rev_a: Annotated[int, Path(ge=0, le=MAX_SQLITE_INT64)],
    rev_b: Annotated[int, Path(ge=0, le=MAX_SQLITE_INT64)],
    snapshot_store: Annotated[SnapshotStore, Depends(get_snapshot_store)],
) -> SnapshotDiffResponse:
    """Compute file/chunk diff and estimated delta bytes between two Snapshot revisions."""
    try:
        return await snapshot_store.diff_snapshots(rev_a, rev_b)
    except SnapshotNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except (SnapshotValidationError, ValueError) as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc


@router.get(
    f"{ROUTE_WORLD_SNAPSHOTS}/{{rev:int}}/manifest.zst",
    status_code=status.HTTP_200_OK,
    dependencies=[
        Depends(check_rate_limit("manifest")),
        Depends(require_read_auth),
    ],
)
async def get_world_snapshot_manifest_zstd(
    rev: Annotated[int, Path(ge=1, le=MAX_SQLITE_INT64)],
    settings: Annotated[ServerSettings, Depends(get_settings)],
    session_store: Annotated[SessionStore, Depends(get_session_store)],
    snapshot_store: Annotated[SnapshotStore, Depends(get_snapshot_store)],
    ws_hub: Annotated[WsHub, Depends(get_ws_hub)],
    peer_registry: Annotated[PeerRegistryStore, Depends(get_peer_registry)],
    if_none_match: Annotated[str | None, Header(alias="If-None-Match")] = None,
    node_id: Annotated[str | None, Header(alias=NODE_ID_HEADER)] = None,
    x_api_key: Annotated[str | None, Header(alias=API_KEY_HEADER)] = None,
    authorization: Annotated[str | None, Header(alias="Authorization")] = None,
) -> Response:
    """Stream Snapshot ``rev`` JSON manifest compressed with ``zstd``."""
    return await _serve_manifest_zstd(
        rev=rev,
        settings=settings,
        session_store=session_store,
        snapshot_store=snapshot_store,
        ws_hub=ws_hub,
        peer_registry=peer_registry,
        if_none_match=if_none_match,
        node_id=node_id,
        x_api_key=x_api_key,
        authorization=authorization,
    )


@router.get(
    f"{ROUTE_WORLD_SNAPSHOTS}/{{rev:int}}/archive",
    status_code=status.HTTP_200_OK,
    dependencies=[
        Depends(check_download_rate_limit("snapshot_archive")),
        Depends(require_read_auth),
    ],
)
async def download_world_snapshot_archive(
    rev: Annotated[int, Path(ge=1, le=MAX_SQLITE_INT64)],
    snapshot_store: Annotated[SnapshotStore, Depends(get_snapshot_store)],
) -> StreamingResponse:
    """Stream Snapshot ``rev`` as a linear ``zstd``-compressed POSIX tar archive."""
    return await _start_archive_stream(snapshot_store, rev, filename=f"world-rev-{rev}.tar.zst")


@router.get(
    f"{ROUTE_WORLD_SNAPSHOTS}/{{rev:int}}",
    status_code=status.HTTP_200_OK,
    response_model=SnapshotDetailResponse,
    dependencies=[
        Depends(check_rate_limit("manifest")),
        Depends(require_read_auth),
    ],
)
async def get_world_snapshot(
    rev: Annotated[int, Path(ge=1, le=MAX_SQLITE_INT64)],
    response: Response,
    settings: Annotated[ServerSettings, Depends(get_settings)],
    session_store: Annotated[SessionStore, Depends(get_session_store)],
    snapshot_store: Annotated[SnapshotStore, Depends(get_snapshot_store)],
    ws_hub: Annotated[WsHub, Depends(get_ws_hub)],
    peer_registry: Annotated[PeerRegistryStore, Depends(get_peer_registry)],
    if_none_match: Annotated[str | None, Header(alias="If-None-Match")] = None,
    node_id: Annotated[str | None, Header(alias=NODE_ID_HEADER)] = None,
    x_api_key: Annotated[str | None, Header(alias=API_KEY_HEADER)] = None,
    authorization: Annotated[str | None, Header(alias="Authorization")] = None,
) -> SnapshotDetailResponse | Response:
    """Return full Snapshot detail for ``rev`` with ETag / 304 support."""
    try:
        detail, etag = await snapshot_store.get_snapshot(rev)
    except SnapshotNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc)) from exc
    is_not_modified = etag_matches(if_none_match, etag)
    if not (is_not_modified and _is_wildcard_if_none_match(if_none_match)):
        await _record_peer_snapshot_sync(
            node_id=node_id,
            rev=detail.summary.rev,
            settings=settings,
            session_store=session_store,
            ws_hub=ws_hub,
            x_api_key=x_api_key,
            authorization=authorization,
            peer_registry=peer_registry,
        )
    if is_not_modified:
        return Response(status_code=status.HTTP_304_NOT_MODIFIED, headers={"ETag": etag})
    response.headers["ETag"] = etag
    return detail


# ---------------------------------------------------------------------------
# v3 Client diagnostics & error log ingestion (isolated meta/client_logs.db)
# ---------------------------------------------------------------------------


@router.post(
    ROUTE_WORLD_CLIENT_LOGS,
    status_code=status.HTTP_202_ACCEPTED,
    response_model=ClientLogBatchResponse,
)
async def ingest_client_logs(
    request: Request,
    principal: Annotated[AuthPrincipal, Depends(require_client_log_auth)],
    client_ip: Annotated[str, Depends(get_client_ip)],
    client_logs: Annotated[ClientLogStore, Depends(get_client_logs)],
    client_log_limiter: Annotated[RateLimiter, Depends(get_client_log_limiter)],
) -> ClientLogBatchResponse:
    """Ingest a redacted diagnostic/error log batch from an authenticated PeerHost client."""
    # DRA-01: Enforce per-peer rate limit strictly BEFORE JSON/Pydantic parsing.
    norm_ip = normalize_rate_limit_ip(client_ip)
    rate_key = (
        f"client_logs:peer:{principal.peer_id}"
        if principal.peer_id is not None
        else f"client_logs:ip:{norm_ip}"
    )
    allowed, retry_after = client_log_limiter.allow(rate_key)
    if not allowed:
        raise_rate_limited(retry_after)

    payload = await parse_json_model(request, ClientLogBatchRequest)
    if principal.peer_id is not None:
        # Never trust payload.host_id when the caller holds a bound per-peer / host identity.
        effective_peer_id = principal.peer_id
    else:
        raw_host = (payload.host_id or "").strip()
        try:
            clean_host = (
                validate_safe_identifier(raw_host, name="host_id") if raw_host else "peer"
            )
        except ValueError:
            clean_host = "peer"
        # SRV-12: Namespace legacy-key logs so untrusted host_id cannot impersonate peers.
        effective_peer_id = f"legacy:{clean_host}"

    accepted = await anyio.to_thread.run_sync(
        functools.partial(
            client_logs.ingest_batch,
            payload,
            peer_id=effective_peer_id,
            client_ip=norm_ip,
        )
    )
    return ClientLogBatchResponse(accepted=accepted, dropped=0)


# ---------------------------------------------------------------------------
# v3 Native FastAPI SSE event stream & WebSocket control plane
# ---------------------------------------------------------------------------


@router.get(
    ROUTE_WORLD_EVENTS,
    response_class=EventSourceResponse,
    dependencies=[
        Depends(check_rate_limit("world_events")),
        Depends(require_read_auth),
    ],
)
async def stream_world_events(
    stream: Annotated[AsyncIterator[BusEvent], Depends(_subscribe_world_events)],
) -> AsyncIterator[ServerSentEvent]:
    """Stream isolated ``world``-channel SSE events with ``Last-Event-ID`` replay."""
    yield ServerSentEvent(comment="connected")
    async for ev in stream:
        yield ServerSentEvent(data=ev.data, event=ev.event, id=str(ev.id))


@router.websocket(ROUTE_WORLD_WS_CONTROL)
async def ws_world_control(websocket: WebSocket) -> None:
    """Serve the bidirectional peer failover/heartbeat WebSocket control plane."""
    settings: ServerSettings = websocket.app.state.settings
    ws_hub: WsHub = websocket.app.state.ws_hub
    client_ip = extract_client_ip(websocket, settings)
    await ws_hub.handle_connection(websocket, client_ip=client_ip)


__all__ = ["BoundedStreamingResponse", "router"]
