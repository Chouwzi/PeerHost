"""Isolated VPS Admin Console HTTP API, SSE stream, and static Preact SPA routes.

Security invariants:
- Fail-closed HTTP ``404`` for ALL ``/admin`` and ``/admin/api/*`` routes whenever
  ``PEERHOST_ADMIN_KEY`` is unset (never inherits ``require_api_key=False`` or
  ``allow_anonymous_read=True`` — threat model T3).
- Cookie-only HS256 ``ph_admin`` session authentication derived with a domain-separated
  key; peer ``X-API-Key`` and Host Bearer JWTs always return HTTP ``401``.
- Exact ``scheme + host + port`` same-origin check (rejecting ``Origin: null`` and
  ``Sec-Fetch-Site: cross-site`` / ``same-site``), strict ``Content-Type`` enforcement
  (``application/json`` or ``application/octet-stream``; no ``python-multipart``), and
  per-session ``jti``-bound ``X-CSRF-Token`` validation on all state-changing routes.
- Append-only SQLite WAL audit logging for every mutating admin request and auth attempt.
- Exact schema parity with ``frontend/src/api/{types.ts,client.ts,sse.ts}``.
"""

from __future__ import annotations

import contextlib
import errno
import math
import os
import re
import stat
import tempfile
import time
import urllib.parse
from collections.abc import AsyncIterator, Generator, Iterator, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Any, NoReturn

import anyio
from fastapi import (
    APIRouter,
    Body,
    Depends,
    Header,
    HTTPException,
    Query,
    Request,
    Response,
    status,
)
from fastapi import (
    Path as PathParam,
)
from fastapi.responses import JSONResponse, StreamingResponse
from fastapi.sse import EventSourceResponse, ServerSentEvent
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator

from peerhost.server.admin_auth import (
    ADMIN_CSRF_HEADER_NAME,
    ADMIN_SESSION_COOKIE_NAME,
    AdminAuthService,
    AdminDisabledError,
    AdminInvalidCredentialsError,
    AdminRateLimitedError,
    AdminSession,
    AdminSessionError,
    verify_content_type,
    verify_same_origin,
)
from peerhost.server.admin_files import (
    MAX_ADDON_JAR_BYTES,
    MAX_CHUNK_BYTES,
    AddonKind,
    AdminFileError,
    AdminFileStore,
    AdminValidationError,
    PlayerListName,
)
from peerhost.server.api.deps import (
    etag_matches,
    get_admin_auth,
    get_admin_files,
    get_audit_log,
    get_client_ip,
    get_console_rate_limiter,
    get_election,
    get_event_bus,
    get_expected_origin,
    get_proxy,
    get_session_store,
    get_settings,
    get_snapshot_store,
    get_telemetry,
    get_world_store,
    get_ws_hub,
    is_https_request,
    iter_binary_io_chunks,
    prepend_first_chunk,
    record_recent_event,
    stream_fd_response,
    telemetry_request_snapshot,
    utc_now_iso,
)
from peerhost.server.api.world import BoundedStreamingResponse
from peerhost.server.audit_log import AuditLogStore, AuditResult
from peerhost.server.config import (
    ADMIN_MUTABLE_SETTING_KEYS,
    ServerSettings,
    TunnelProvider,
    apply_admin_settings_overrides,
    build_world_sync_policy,
    load_admin_settings_overrides,
    save_admin_settings_overrides,
)
from peerhost.server.election import StandbyElection
from peerhost.server.event_bus import (
    BusEvent,
    EventBus,
    EventBusCapacityError,
    parse_last_event_id,
)
from peerhost.server.proxy import ProxyError, ProxyPort, format_slot_name
from peerhost.server.rate_limit import RateLimiter
from peerhost.server.session_store import SessionStore
from peerhost.server.snapshot_store import (
    BlobHashMismatchError,
    BlobNotFoundError,
    BlobQuotaExceededError,
    SnapshotNotFoundError,
    SnapshotStore,
    SnapshotValidationError,
    encode_blob_batch,
)
from peerhost.server.telemetry import TelemetryCollector
from peerhost.server.world_store import WorldStore
from peerhost.server.ws_hub import (
    ConsoleNoActiveHostError,
    ConsoleRelayError,
    ConsoleTimeoutError,
    HandoffConflictError,
    HandoffInProgressError,
    WsHub,
)
from peerhost.shared.anvil import (
    FIXED_64K_BLOCK_BYTES,
    FIXED_CHUNK_THRESHOLD_BYTES,
    AnvilFormatError,
    assemble_fixed_blocks,
    is_mca_path,
    split_fixed_blocks,
    split_mca_chunks,
)
from peerhost.shared.files import (
    EMPTY_BLAKE3,
    blake3_bytes,
    blake3_file,
    sha256_bytes,
    sha256_file,
    unlink_quietly,
    verify_blake3,
)
from peerhost.shared.paths import (
    PathTraversalError,
    has_symlink_component,
    normalize_rel_path,
    resolve_within,
    sanitize_terminal_text,
    validate_console_command,
    validate_safe_identifier,
)
from peerhost.shared.protocol import (
    MAX_BLOBS_MISSING_REQUEST,
    MAX_SQLITE_INT64,
    ROUTE_ADMIN_API_PREFIX,
    ROUTE_ADMIN_PREFIX,
    HandoffStateResponse,
    PeerRankEntry,
    SnapshotChunkSpec,
    SnapshotDetailResponse,
    SnapshotFileSpec,
    SnapshotSummary,
)

_DEFAULT_STATIC_DIR: Path = (Path(__file__).resolve().parent.parent / "static").resolve()
_JSON_MEDIA_TYPES: frozenset[str] = frozenset({"application/json"})
_OCTET_MEDIA_TYPES: frozenset[str] = frozenset({"application/octet-stream"})
_ZSTD_MEDIA_TYPE: str = "application/zstd"
_NON_NEGATIVE_INT_RE: re.Pattern[str] = re.compile(r"^[0-9]{1,12}$", re.ASCII)
_CONTROL_CHAR_RE: re.Pattern[str] = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_ASCII_FILENAME_SAFE_RE: re.Pattern[str] = re.compile(r"[^A-Za-z0-9._+-]")
_TEMP_UPLOAD_PREFIX: str = ".ph-"
_TEMP_UPLOAD_SUFFIX: str = ".tmp"
_ADMIN_SNAPSHOT_BATCH_MAX_BLOBS: int = 256
_ADMIN_SNAPSHOT_BATCH_MAX_BYTES: int = 16 * 1024 * 1024

_STATIC_MIME_TYPES: dict[str, str] = {
    ".html": "text/html; charset=utf-8",
    ".js": "application/javascript; charset=utf-8",
    ".mjs": "application/javascript; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".json": "application/json; charset=utf-8",
    ".svg": "image/svg+xml",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".jpeg": "image/jpeg",
    ".webp": "image/webp",
    ".ico": "image/x-icon",
    ".woff": "font/woff",
    ".woff2": "font/woff2",
    ".txt": "text/plain; charset=utf-8",
    ".map": "application/json; charset=utf-8",
}

_NULLABLE_MUTABLE_KEYS: frozenset[str] = frozenset({"max_world_bytes", "max_world_files"})

_READONLY_ENV_SPECS: tuple[tuple[str, str], ...] = (
    ("PEERHOST_SECRET_KEY", "JWT signing secret (env-only, never exposed)."),
    ("PEERHOST_API_KEY", "Shared peer authentication key (env-only, never exposed)."),
    ("PEERHOST_ADMIN_KEY", "Isolated VPS Admin Console login key (env-only, never exposed)."),
    ("PEERHOST_REQUIRE_API_KEY", "Require X-API-Key on peer session claim and WS control."),
    ("PEERHOST_ALLOW_ANONYMOUS_READ", "Allow unauthenticated reads on /world/* peer routes."),
    ("PEERHOST_GATE_API_URL", "Minekube Gate ConnectRPC endpoint (loopback-guarded)."),
    ("PEERHOST_ALLOW_REMOTE_GATE_API", "Permit HTTPS non-loopback Gate API URL."),
    ("PEERHOST_START_COMMAND", "Legacy server launch command override (env-only)."),
    ("PEERHOST_TRUSTED_PROXY_HEADERS", "Honor forwarding headers from trusted proxy IPs."),
    ("PEERHOST_TRUSTED_PROXY_IPS", "Trusted reverse-proxy IP/CIDR allowlist."),
    ("PEERHOST_STORAGE_DIR", "Root storage directory anchor (env-only)."),
    ("PEERHOST_WORLD_DIR", "Custom world_data directory override (env-only)."),
    ("PEERHOST_META_DIR", "Custom metadata directory override (env-only)."),
    ("PEERHOST_BLOBS_DIR", "Custom CAS blobs directory override (env-only)."),
    ("PEERHOST_TUNNEL_DIR", "Custom API tunnel directory override (env-only)."),
    ("PEERHOST_REPO_ROOT", "Repository root anchor (env-only)."),
)

router = APIRouter(tags=["admin"])


class AdminApiError(Exception):
    """Structured error converted to a top-level ``ApiErrorPayload`` JSON response."""

    def __init__(
        self,
        status_code: int,
        detail: str,
        *,
        code: str | None = None,
        line: int | None = None,
        column: int | None = None,
        headers: Mapping[str, str] | None = None,
    ) -> None:
        super().__init__(detail)
        self.status_code = status_code
        self.detail = detail
        self.code = code
        self.line = line
        self.column = column
        self.headers = dict(headers) if headers is not None else None

    def to_response_body(self) -> dict[str, Any]:
        """Serialize matching ``frontend/src/api/types.ts`` ``ApiErrorPayload``."""
        body: dict[str, Any] = {"detail": self.detail}
        if self.code is not None:
            body["code"] = self.code
        if self.line is not None:
            body["line"] = self.line
        if self.column is not None:
            body["column"] = self.column
        return body


def _raise_from_admin_file_error(exc: AdminFileError) -> NoReturn:
    line = exc.line if isinstance(exc, AdminValidationError) else None
    column = exc.column if isinstance(exc, AdminValidationError) else None
    raise AdminApiError(
        exc.status_code,
        str(exc),
        code=exc.code,
        line=line,
        column=column,
    ) from exc


# ---------------------------------------------------------------------------
# Strict Pydantic request schemas (extra="forbid" everywhere)
# ---------------------------------------------------------------------------


def _reject_bool(value: Any) -> Any:
    if isinstance(value, bool):
        raise ValueError("Boolean is not valid for a numeric field.")
    return value


class AdminLoginRequest(BaseModel):
    """Body for ``POST /admin/api/auth/login``."""

    model_config = ConfigDict(extra="forbid")

    admin_key: str = Field(..., min_length=1, max_length=1024)


class AdminHandoffRequest(BaseModel):
    """Body for ``POST /admin/api/failover/handoff``."""

    model_config = ConfigDict(extra="forbid")

    target_host_id: str | None = Field(default=None, min_length=1, max_length=128)
    reason: str = Field(default="", max_length=256)

    @field_validator("target_host_id")
    @classmethod
    def _validate_target(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return validate_safe_identifier(value, name="target_host_id")


class AdminReleaseLockRequest(BaseModel):
    """Body for ``POST /admin/api/failover/release-lock``."""

    model_config = ConfigDict(extra="forbid")

    reason: str = Field(default="", max_length=256)


class AdminTriggerSnapshotRequest(BaseModel):
    """Body for ``POST /admin/api/snapshots/trigger``."""

    model_config = ConfigDict(extra="forbid")

    note: str = Field(default="", max_length=512)


class AdminRollbackSnapshotRequest(BaseModel):
    """Body for ``POST /admin/api/snapshots/{rev}/rollback``."""

    model_config = ConfigDict(extra="forbid")

    confirm_rev: int = Field(..., ge=1, le=MAX_SQLITE_INT64)
    note: str | None = Field(default=None, max_length=512)

    @field_validator("confirm_rev", mode="before")
    @classmethod
    def _no_bool_rev(cls, value: Any) -> Any:
        return _reject_bool(value)


class AdminGcRequest(BaseModel):
    """Body for ``POST /admin/api/snapshots/gc``."""

    model_config = ConfigDict(extra="forbid")

    dry_run: bool = False
    grace_seconds: float = Field(default=60.0, ge=0.0, allow_inf_nan=False)

    @field_validator("grace_seconds", mode="before")
    @classmethod
    def _no_bool_grace(cls, value: Any) -> Any:
        return _reject_bool(value)


class AdminSaveFileContentRequest(BaseModel):
    """Body for ``PUT /admin/api/files/content``."""

    model_config = ConfigDict(extra="forbid")

    path: str = Field(..., min_length=1, max_length=4096)
    content: str = Field(..., max_length=2 * 1024 * 1024)
    expected_mtime_ns: int | None = Field(default=None, ge=0, le=MAX_SQLITE_INT64)
    force: bool = False

    @field_validator("expected_mtime_ns", mode="before")
    @classmethod
    def _no_bool_mtime(cls, value: Any) -> Any:
        if isinstance(value, str):
            if not value.isascii() or not value.isdigit() or len(value) > 20:
                raise ValueError("expected_mtime_ns string must contain ASCII digits only.")
            return int(value)
        return _reject_bool(value)


class AdminMkdirRequest(BaseModel):
    """Body for ``POST /admin/api/files/mkdir``."""

    model_config = ConfigDict(extra="forbid")

    path: str = Field(..., min_length=1, max_length=4096)


class AdminRenameOrMoveRequest(BaseModel):
    """Body for ``POST /admin/api/files/rename`` and ``POST /admin/api/files/move``."""

    model_config = ConfigDict(extra="forbid")

    source: str = Field(..., min_length=1, max_length=4096)
    destination: str = Field(..., min_length=1, max_length=4096)
    force: bool = False


class AdminUploadInitRequest(BaseModel):
    """Body for ``POST /admin/api/files/upload/init``."""

    model_config = ConfigDict(extra="forbid")

    path: str = Field(..., min_length=1, max_length=4096)
    total_bytes: int = Field(..., ge=0, le=MAX_SQLITE_INT64)
    chunk_size: int = Field(default=MAX_CHUNK_BYTES, ge=1, le=MAX_SQLITE_INT64)
    overwrite: bool = True
    force: bool = False

    @field_validator("total_bytes", "chunk_size", mode="before")
    @classmethod
    def _no_bool_sizes(cls, value: Any) -> Any:
        return _reject_bool(value)


class AdminUploadCompleteRequest(BaseModel):
    """Body for ``POST /admin/api/files/upload/complete``."""

    model_config = ConfigDict(extra="forbid")

    upload_id: str = Field(..., min_length=1, max_length=64)
    blake3_hex: str | None = Field(default=None, max_length=128)


class AdminToggleAddonRequest(BaseModel):
    """Body for ``PATCH /admin/api/addons/{kind}/{name}/toggle``."""

    model_config = ConfigDict(extra="forbid")

    enabled: bool | None = None


class AdminLivePlayerActionRequest(BaseModel):
    """Body for ``POST /admin/api/players/live/{player_id}/{limbo,kick}``."""

    model_config = ConfigDict(extra="forbid")

    reason: str = Field(default="", max_length=256)


class _WhitelistAddRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(..., min_length=1, max_length=64)
    uuid: str | None = Field(default=None, max_length=64)


class _OpAddRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(..., min_length=1, max_length=64)
    uuid: str | None = Field(default=None, max_length=64)
    level: int = Field(default=4, ge=1, le=4)
    bypassesPlayerLimit: bool = False  # noqa: N815

    @field_validator("level", mode="before")
    @classmethod
    def _no_bool_level(cls, value: Any) -> Any:
        return _reject_bool(value)


class _BannedPlayerAddRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(..., min_length=1, max_length=64)
    uuid: str | None = Field(default=None, max_length=64)
    reason: str | None = Field(default=None, max_length=500)
    expires: str | None = Field(default=None, max_length=64)
    source: str | None = Field(default=None, max_length=64)


class _BannedIpAddRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ip: str = Field(..., min_length=1, max_length=128)
    reason: str | None = Field(default=None, max_length=500)
    expires: str | None = Field(default=None, max_length=64)
    source: str | None = Field(default=None, max_length=64)


class AdminSettingsPatchRequest(BaseModel):
    """Exact 14-field allowlist for ``PATCH /admin/api/settings`` (Amendment #1)."""

    model_config = ConfigDict(extra="forbid")

    mirror_sync: bool | None = None
    heartbeat_interval: int | None = Field(default=None, ge=1)
    lock_timeout: int | None = Field(default=None, ge=5)
    max_upload_bytes: int | None = Field(default=None, ge=1)
    max_world_bytes: int | None = Field(default=None, ge=1)
    max_world_files: int | None = Field(default=None, ge=1)
    jvm_min_memory: str | None = None
    jvm_max_memory: str | None = None
    java_version: str | None = None
    server_jar: str | None = None
    game_hostname: str | None = None
    game_local_port: int | None = Field(default=None, ge=1, le=65535)
    tunnel_provider: TunnelProvider | None = None
    snapshot_interval_seconds: int | None = Field(default=None, ge=1)

    @field_validator(
        "heartbeat_interval",
        "lock_timeout",
        "max_upload_bytes",
        "max_world_bytes",
        "max_world_files",
        "game_local_port",
        "snapshot_interval_seconds",
        mode="before",
    )
    @classmethod
    def _no_bool_ints(cls, value: Any) -> Any:
        return _reject_bool(value)


class AdminConsoleCommandRequest(BaseModel):
    """Body for ``POST /admin/api/console/command``."""

    model_config = ConfigDict(extra="forbid")

    command: str = Field(..., min_length=1, max_length=1024)


# ---------------------------------------------------------------------------
# Audit & fail-closed auth / CSRF / Origin / Content-Type guards
# ---------------------------------------------------------------------------


async def _audit(
    audit_log: AuditLogStore,
    *,
    action: str,
    target: str = "",
    client_ip: str = "",
    result: AuditResult = "ok",
    detail: str = "",
    actor: str = "admin",
) -> None:
    await anyio.to_thread.run_sync(
        lambda: audit_log.record(
            actor=actor,
            action=action,
            target=target,
            client_ip=client_ip,
            result=result,
            detail=detail,
        )
    )


def _require_admin_enabled(
    admin_auth: Annotated[AdminAuthService, Depends(get_admin_auth)],
) -> AdminAuthService:
    """Fail closed with HTTP 404 whenever ``PEERHOST_ADMIN_KEY`` is unset (T3)."""
    if not admin_auth.enabled:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not found.")
    return admin_auth


def _require_admin_session(
    request: Request,
    admin_auth: Annotated[AdminAuthService, Depends(_require_admin_enabled)],
) -> AdminSession:
    """Authenticate strictly from the signed ``ph_admin`` HttpOnly cookie."""
    raw_cookie = request.cookies.get(ADMIN_SESSION_COOKIE_NAME)
    try:
        return admin_auth.verify_session(raw_cookie)
    except AdminDisabledError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not found.") from exc
    except AdminSessionError as exc:
        raise AdminApiError(
            status.HTTP_401_UNAUTHORIZED,
            str(exc),
            code="ADMIN_UNAUTHORIZED",
        ) from exc


async def _enforce_same_origin(
    request: Request,
    settings: ServerSettings,
    audit_log: AuditLogStore,
    client_ip: str,
    *,
    record_audit: bool = True,
) -> None:
    expected_scheme, expected_host_port = get_expected_origin(request, settings)
    ok = verify_same_origin(
        request.headers.get("origin"),
        request.headers.get("referer"),
        request.headers.get("sec-fetch-site"),
        expected_scheme,
        expected_host_port,
    )
    if not ok:
        if record_audit:
            await _audit(
                audit_log,
                action="security.origin_check",
                target=request.url.path,
                client_ip=client_ip,
                result="denied",
                detail="Same-origin check failed.",
            )
        raise AdminApiError(
            status.HTTP_403_FORBIDDEN,
            "Cross-origin or missing Origin/Referer header rejected.",
            code="CSRF_ORIGIN_DENIED",
        )


def _enforce_content_type(
    request: Request,
    *,
    allowed: frozenset[str],
    allow_empty_body: bool = False,
) -> None:
    raw_ct = request.headers.get("content-type")
    if allow_empty_body and (raw_ct is None or not raw_ct.strip()):
        raw_cl = request.headers.get("content-length")
        has_te = bool(request.headers.get("transfer-encoding", "").strip())
        if has_te or (raw_cl is not None and raw_cl.strip() not in ("", "0")):
            raise AdminApiError(
                status.HTTP_403_FORBIDDEN,
                "Missing Content-Type header for non-empty request body.",
                code="INVALID_CONTENT_TYPE",
            )
        return
    if not verify_content_type(raw_ct, allowed=allowed):
        expected = ", ".join(sorted(allowed))
        raise AdminApiError(
            status.HTTP_403_FORBIDDEN,
            f"Unsupported Content-Type; expected {expected}.",
            code="INVALID_CONTENT_TYPE",
        )


async def _enforce_csrf_token(
    request: Request,
    session: AdminSession,
    admin_auth: AdminAuthService,
    audit_log: AuditLogStore,
    client_ip: str,
) -> None:
    provided = request.headers.get(ADMIN_CSRF_HEADER_NAME)
    if not admin_auth.verify_csrf_token(provided, session.jti):
        await _audit(
            audit_log,
            action="security.csrf_check",
            target=request.url.path,
            client_ip=client_ip,
            result="denied",
            detail="Invalid or missing X-CSRF-Token.",
        )
        raise AdminApiError(
            status.HTTP_403_FORBIDDEN,
            f"Missing or invalid {ADMIN_CSRF_HEADER_NAME} header.",
            code="INVALID_CSRF_TOKEN",
        )


async def _require_login_guards(
    request: Request,
    admin_auth: Annotated[AdminAuthService, Depends(_require_admin_enabled)],
    settings: Annotated[ServerSettings, Depends(get_settings)],
    audit_log: Annotated[AuditLogStore, Depends(get_audit_log)],
    client_ip: Annotated[str, Depends(get_client_ip)],
) -> AdminAuthService:
    # SEC-10: Do not write audit.db rows for unauthenticated pre-auth origin rejections.
    await _enforce_same_origin(request, settings, audit_log, client_ip, record_audit=False)
    _enforce_content_type(request, allowed=_JSON_MEDIA_TYPES)
    return admin_auth


async def _require_json_mutation(
    request: Request,
    session: Annotated[AdminSession, Depends(_require_admin_session)],
    admin_auth: Annotated[AdminAuthService, Depends(get_admin_auth)],
    settings: Annotated[ServerSettings, Depends(get_settings)],
    audit_log: Annotated[AuditLogStore, Depends(get_audit_log)],
    client_ip: Annotated[str, Depends(get_client_ip)],
) -> AdminSession:
    await _enforce_same_origin(request, settings, audit_log, client_ip)
    _enforce_content_type(request, allowed=_JSON_MEDIA_TYPES)
    await _enforce_csrf_token(request, session, admin_auth, audit_log, client_ip)
    return session


async def _require_binary_mutation(
    request: Request,
    session: Annotated[AdminSession, Depends(_require_admin_session)],
    admin_auth: Annotated[AdminAuthService, Depends(get_admin_auth)],
    settings: Annotated[ServerSettings, Depends(get_settings)],
    audit_log: Annotated[AuditLogStore, Depends(get_audit_log)],
    client_ip: Annotated[str, Depends(get_client_ip)],
) -> AdminSession:
    await _enforce_same_origin(request, settings, audit_log, client_ip)
    _enforce_content_type(request, allowed=_OCTET_MEDIA_TYPES)
    await _enforce_csrf_token(request, session, admin_auth, audit_log, client_ip)
    return session


async def _require_empty_or_json_mutation(
    request: Request,
    session: Annotated[AdminSession, Depends(_require_admin_session)],
    admin_auth: Annotated[AdminAuthService, Depends(get_admin_auth)],
    settings: Annotated[ServerSettings, Depends(get_settings)],
    audit_log: Annotated[AuditLogStore, Depends(get_audit_log)],
    client_ip: Annotated[str, Depends(get_client_ip)],
) -> AdminSession:
    await _enforce_same_origin(request, settings, audit_log, client_ip)
    _enforce_content_type(request, allowed=_JSON_MEDIA_TYPES, allow_empty_body=True)
    await _enforce_csrf_token(request, session, admin_auth, audit_log, client_ip)
    return session


# ---------------------------------------------------------------------------
# Serialization mappers matching frontend/src/api/types.ts 100%
# ---------------------------------------------------------------------------


def _parse_iso_utc(raw: Any) -> datetime | None:
    if not isinstance(raw, str) or not raw:
        return None
    try:
        parsed = datetime.fromisoformat(raw.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _serialize_session_summary(
    detail: Mapping[str, Any],
    ws_hub: WsHub,
) -> dict[str, Any]:
    is_locked = bool(detail.get("is_locked"))
    raw_host_id = detail.get("host_id")
    host_id = raw_host_id if is_locked and isinstance(raw_host_id, str) else None
    host_epoch = int(detail.get("host_epoch") or 0)
    claimed_at = detail.get("started_at") if is_locked else None
    last_hb = detail.get("last_heartbeat") if is_locked else None
    expires_raw = detail.get("expires_at") if is_locked else None

    now = datetime.now(UTC)
    hb_lag_ms: int | None = None
    last_hb_dt = _parse_iso_utc(last_hb)
    if last_hb_dt is not None:
        hb_lag_ms = max(0, round((now - last_hb_dt).total_seconds() * 1000))

    expires_in: float | None = None
    expires_dt = _parse_iso_utc(expires_raw)
    if expires_dt is not None:
        expires_in = round(max(0.0, (expires_dt - now).total_seconds()), 2)

    ws_connected = ws_hub.is_connected(host_id) if host_id is not None else False
    slot_name: str | None = None
    slot_port: int | None = None
    if host_id is not None:
        with contextlib.suppress(ValueError):
            candidate_name = format_slot_name(host_id, host_epoch)
            alloc = ws_hub.slot_allocator.get(candidate_name)
            if alloc is not None:
                slot_name = alloc.slot_name
                slot_port = alloc.port

    return {
        "is_locked": is_locked,
        "host_id": host_id,
        "host_epoch": host_epoch,
        "claimed_at": claimed_at if isinstance(claimed_at, str) else None,
        "last_heartbeat_at": last_hb if isinstance(last_hb, str) else None,
        "heartbeat_lag_ms": hb_lag_ms,
        "expires_in_seconds": expires_in,
        "ws_connected": ws_connected,
        "slot_name": slot_name,
        "slot_port": slot_port,
    }


def _serialize_handoff_status(state: HandoffStateResponse) -> dict[str, Any]:
    message = state.error or (state.reason if state.reason else None)
    return {
        "state": state.phase,
        "from_host_id": state.source_host_id,
        "to_host_id": state.target_host_id,
        "target_epoch": state.target_epoch,
        "started_at": state.started_at,
        "updated_at": state.updated_at,
        "message": message,
    }


def _serialize_standby_candidate(
    entry: PeerRankEntry,
    *,
    head_rev: int,
    election: StandbyElection,
) -> dict[str, Any]:
    lag_ratio = min(max(head_rev - entry.last_synced_rev, 0), 10) / 10.0
    freshness_raw = 1.0 if head_rev <= 0 else max(0.0, 1.0 - lag_ratio)
    rtt_raw = max(0.0, 1.0 - min(max(entry.rtt_ms, 0.0), 500.0) / 500.0)
    upload_raw = min(max(entry.upload_mbps, 0.0), 100.0) / 100.0
    ram_surplus = min(max(entry.ram_free_mb - election.min_ram_mb, 0), 6144)
    ram_raw = ram_surplus / 6144.0

    w_freshness = round(0.35 * freshness_raw, 6)
    w_rtt = round(0.20 * rtt_raw, 6)
    w_upload = round(0.20 * upload_raw, 6)
    w_ram = round(0.15 * ram_raw, 6)
    residual = entry.score - (w_freshness + w_rtt + w_upload + w_ram)
    w_stability = round(max(0.0, min(0.10, residual)), 6)

    return {
        "rank": entry.rank,
        "host_id": entry.host_id,
        "role": entry.role,
        "score": entry.score,
        "eligible": entry.eligible,
        "reason": entry.ineligible_reason,
        "is_active": entry.role == "active",
        "acked_rev": entry.last_synced_rev,
        "rtt_ms": entry.rtt_ms,
        "upload_mbps": entry.upload_mbps,
        "ram_free_mb": entry.ram_free_mb,
        "disk_free_mb": entry.disk_free_mb,
        "cooldown_remaining_seconds": entry.cooldown_remaining_seconds,
        "standby_mode": election.get_peer_standby_mode(entry.host_id),
        "breakdown": {
            "freshness": w_freshness,
            "rtt": w_rtt,
            "upload": w_upload,
            "ram": w_ram,
            "stability": w_stability,
        },
    }


def _serialize_snapshot_summary(summary: SnapshotSummary) -> dict[str, Any]:
    return {
        "rev": summary.rev,
        "parent_rev": summary.parent_rev if summary.parent_rev > 0 else None,
        "host_epoch": summary.host_epoch,
        "host_id": summary.host_id or None,
        "actor": summary.actor,
        "kind": summary.kind,
        "note": summary.note or None,
        "tree_digest": summary.tree_digest,
        "file_count": summary.file_count,
        "total_raw_bytes": summary.total_raw_bytes,
        "raw_bytes_equivalent": summary.raw_bytes_equivalent,
        "uploaded_bytes": summary.uploaded_bytes,
        "changed_files": summary.changed_files,
        "deleted_files": summary.deleted_files,
        "created_at": summary.created_at,
    }


def _build_settings_response(settings: ServerSettings) -> dict[str, Any]:
    mutable = settings.to_mutable_admin_dict()
    configured_map: dict[str, bool] = {
        "PEERHOST_SECRET_KEY": bool(settings.secret_key),
        "PEERHOST_API_KEY": bool(settings.api_key),
        "PEERHOST_ADMIN_KEY": bool(settings.admin_key),
        "PEERHOST_REQUIRE_API_KEY": bool(settings.require_api_key),
        "PEERHOST_ALLOW_ANONYMOUS_READ": bool(settings.allow_anonymous_read),
        "PEERHOST_GATE_API_URL": bool(settings.gate_api_url),
        "PEERHOST_ALLOW_REMOTE_GATE_API": bool(settings.allow_remote_gate_api),
        "PEERHOST_START_COMMAND": bool(settings.start_command),
        "PEERHOST_TRUSTED_PROXY_HEADERS": bool(settings.trusted_proxy_headers),
        "PEERHOST_TRUSTED_PROXY_IPS": bool(settings.trusted_proxy_ips),
        "PEERHOST_STORAGE_DIR": True,
        "PEERHOST_WORLD_DIR": settings.world_dir is not None,
        "PEERHOST_META_DIR": settings.meta_dir is not None,
        "PEERHOST_BLOBS_DIR": settings.blobs_dir is not None,
        "PEERHOST_TUNNEL_DIR": settings.tunnel_dir is not None,
        "PEERHOST_REPO_ROOT": True,
    }
    readonly_env = [
        {
            "key": key,
            "configured": configured_map[key],
            "description": desc,
        }
        for key, desc in _READONLY_ENV_SPECS
    ]

    snippet_lines: list[str] = []
    for key in ADMIN_MUTABLE_SETTING_KEYS:
        val = mutable[key]
        if val is None:
            continue
        rendered = str(val).lower() if isinstance(val, bool) else str(val)
        snippet_lines.append(f"PEERHOST_{key.upper()}={rendered}")

    return {
        "mutable": mutable,
        "readonly_env": readonly_env,
        "env_snippet": "\n".join(snippet_lines),
    }


def _enrich_admin_sse_data(ev: BusEvent) -> dict[str, Any]:
    """Ensure admin SSE payloads expose every key consumed by the Preact dashboard."""
    data = dict(ev.data)
    if "ts" not in data or not isinstance(data["ts"], str) or not data["ts"]:
        data["ts"] = utc_now_iso()

    if ev.event == "console_line":
        if "level" not in data:
            stream = str(data.get("stream", "stdout")).lower()
            data["level"] = "ERROR" if stream == "stderr" else "INFO"
    elif ev.event == "handoff_state":
        data.setdefault("state", data.get("phase", "IDLE"))
        data.setdefault("from_host_id", data.get("source_host_id"))
        data.setdefault("to_host_id", data.get("target_host_id"))
        if "message" not in data:
            data["message"] = data.get("error") or data.get("reason") or None
    elif ev.event == "standby_ranked":
        peers = data.get("peers")
        if "count" not in data and isinstance(peers, list):
            data["count"] = len(peers)
    elif ev.event == "session_expired" and "host_epoch" not in data and "epoch" in data:
        data["host_epoch"] = data["epoch"]
    return data


def _format_content_disposition(rel_path: str) -> str:
    basename = rel_path.rsplit("/", 1)[-1]
    ascii_fallback = _ASCII_FILENAME_SAFE_RE.sub("_", basename).strip(".") or "download"
    encoded_utf8 = urllib.parse.quote(basename, safe="")
    return f"attachment; filename=\"{ascii_fallback[:128]}\"; filename*=UTF-8''{encoded_utf8}"


def _decode_addon_filename_header(raw_header: str | None) -> str:
    if raw_header is None or not raw_header.strip():
        raise AdminApiError(
            status.HTTP_400_BAD_REQUEST,
            "Missing X-Filename header.",
            code="VALIDATION_ERROR",
        )
    if not raw_header.isascii() or _CONTROL_CHAR_RE.search(raw_header):
        raise AdminApiError(
            status.HTTP_400_BAD_REQUEST,
            "Invalid X-Filename header encoding.",
            code="VALIDATION_ERROR",
        )
    try:
        decoded = urllib.parse.unquote(raw_header.strip(), encoding="utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        raise AdminApiError(
            status.HTTP_400_BAD_REQUEST,
            "Invalid percent-encoded UTF-8 in X-Filename header.",
            code="VALIDATION_ERROR",
        ) from exc
    if (
        not decoded
        or "\x00" in decoded
        or _CONTROL_CHAR_RE.search(decoded)
        or "/" in decoded
        or "\\" in decoded
        or decoded in (".", "..")
    ):
        raise AdminApiError(
            status.HTTP_400_BAD_REQUEST,
            "Invalid addon filename in X-Filename header.",
            code="INVALID_PATH",
        )
    return decoded


async def _start_admin_archive_stream(
    snapshot_store: SnapshotStore,
    rev: int | None,
    *,
    filename: str,
) -> StreamingResponse:
    async def _close_iter(it: AsyncIterator[bytes]) -> None:
        aclose = getattr(it, "aclose", None)
        if callable(aclose):
            with anyio.CancelScope(shield=True), contextlib.suppress(Exception):
                await aclose()

    started_at = time.monotonic()
    idle_timeout = snapshot_store.cold_archive_idle_timeout_seconds
    max_duration = snapshot_store.cold_archive_max_duration_seconds
    iterator = snapshot_store.stream_cold_archive(rev).__aiter__()
    try:
        first_chunk = await iterator.__anext__()
    except StopAsyncIteration:
        first_chunk = b""
    except SnapshotNotFoundError as exc:
        await _close_iter(iterator)
        raise AdminApiError(status.HTTP_404_NOT_FOUND, str(exc), code="NOT_FOUND") from exc
    except (BlobNotFoundError, SnapshotValidationError, ValueError) as exc:
        await _close_iter(iterator)
        raise AdminApiError(status.HTTP_400_BAD_REQUEST, str(exc), code="VALIDATION_ERROR") from exc
    except TimeoutError as exc:
        await _close_iter(iterator)
        raise AdminApiError(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "Cold archive stream busy or timed out; please retry.",
            code="SERVICE_UNAVAILABLE",
            headers={"Retry-After": "5"},
        ) from exc
    except BlobHashMismatchError as exc:
        await _close_iter(iterator)
        raise AdminApiError(
            status.HTTP_500_INTERNAL_SERVER_ERROR,
            "Snapshot blob integrity verification failed.",
            code="INTEGRITY_ERROR",
        ) from exc
    except BaseException:
        await _close_iter(iterator)
        raise

    remaining_max: float | None = None
    if max_duration is not None:
        remaining_max = max_duration - (time.monotonic() - started_at)
        if remaining_max <= 0:
            await _close_iter(iterator)
            raise AdminApiError(
                status.HTTP_503_SERVICE_UNAVAILABLE,
                "Cold archive stream timed out; please retry.",
                code="SERVICE_UNAVAILABLE",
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


def _scan_world_for_admin_snapshot(
    world_store: WorldStore,
) -> Generator[tuple[SnapshotFileSpec, dict[str, bytes], int], None, None]:
    """Stream policy-allowed regular files under ``world_dir`` one file at a time."""
    world_dir = world_store.world_dir
    if not world_dir.is_dir() or world_dir.is_symlink():
        return

    resolved_root = world_dir.resolve()
    policy = world_store.policy

    for current_dir, dirnames, filenames in os.walk(resolved_root, followlinks=False):
        current_path = Path(current_dir)
        dirnames[:] = sorted(
            d
            for d in dirnames
            if d.casefold() != "meta" and not (current_path / d).is_symlink()
        )
        for filename in sorted(filenames):
            if filename.startswith(_TEMP_UPLOAD_PREFIX) and filename.endswith(_TEMP_UPLOAD_SUFFIX):
                continue
            candidate = current_path / filename
            try:
                st = candidate.lstat()
            except OSError:
                continue
            if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode) or st.st_nlink > 1:
                continue
            try:
                rel_path = normalize_rel_path(candidate.relative_to(resolved_root).as_posix())
            except (PathTraversalError, ValueError):
                continue
            if has_symlink_component(resolved_root, rel_path):
                continue
            allowed, _ = policy.can_upload(rel_path)
            if not allowed:
                continue

            raw = candidate.read_bytes()
            raw_len = len(raw)
            file_b3 = blake3_bytes(raw)
            file_sha = sha256_bytes(raw)
            is_mca = is_mca_path(rel_path)

            if is_mca:
                try:
                    split = split_mca_chunks(raw)
                except AnvilFormatError:
                    split = None
                if split is not None:
                    if split.is_empty:
                        yield (
                            SnapshotFileSpec(
                                path=rel_path,
                                mode="anvil_empty",
                                size_bytes=0,
                                blake3_hex=EMPTY_BLAKE3,
                                sha256_hex=file_sha,
                                blob_hash=None,
                                mtime_ns=st.st_mtime_ns,
                                chunks=[],
                            ),
                            {},
                            raw_len,
                        )
                    else:
                        yield (
                            SnapshotFileSpec(
                                path=rel_path,
                                mode="anvil_mca",
                                size_bytes=raw_len,
                                blake3_hex=file_b3,
                                sha256_hex=file_sha,
                                blob_hash=None,
                                mtime_ns=st.st_mtime_ns,
                                chunks=[
                                    SnapshotChunkSpec(
                                        slot_idx=slot.slot_idx,
                                        compression_type=slot.compression_type,
                                        timestamp_sec=slot.timestamp,
                                        payload_size=slot.payload_size,
                                        blob_hash=slot.blob_hash,
                                    )
                                    for slot in split.occupied_slots
                                ],
                            ),
                            split.blobs,
                            raw_len,
                        )
                    continue

            if raw_len >= FIXED_CHUNK_THRESHOLD_BYTES:
                if is_mca:
                    fixed = split_fixed_blocks(raw)
                    fixed_mode: Any = "fixed_4k"
                else:
                    fixed = split_fixed_blocks(raw, block_size=FIXED_64K_BLOCK_BYTES)
                    fixed_mode = "fixed_64k"
                chunk_specs = [
                    SnapshotChunkSpec(
                        slot_idx=idx,
                        compression_type=0,
                        timestamp_sec=0,
                        payload_size=len(fixed.blobs[h]) if h in fixed.blobs else 0,
                        blob_hash=h,
                    )
                    for idx, h in enumerate(fixed.block_hashes)
                ]
                yield (
                    SnapshotFileSpec(
                        path=rel_path,
                        mode=fixed_mode,
                        size_bytes=raw_len,
                        blake3_hex=file_b3,
                        sha256_hex=file_sha,
                        blob_hash=None,
                        mtime_ns=st.st_mtime_ns,
                        chunks=chunk_specs,
                    ),
                    fixed.blobs,
                    raw_len,
                )
            else:
                file_blobs = {file_b3: raw} if raw else {}
                yield (
                    SnapshotFileSpec(
                        path=rel_path,
                        mode="whole",
                        size_bytes=raw_len,
                        blake3_hex=file_b3,
                        sha256_hex=file_sha,
                        blob_hash=file_b3,
                        mtime_ns=st.st_mtime_ns,
                        chunks=[],
                    ),
                    file_blobs,
                    raw_len,
                )


def _pull_admin_scan_batch(
    scan_iter: Iterator[tuple[SnapshotFileSpec, dict[str, bytes], int]],
) -> tuple[list[SnapshotFileSpec], dict[str, bytes], int, bool]:
    """Pull a bounded batch of scanned files/blobs off the event loop."""
    batch_specs: list[SnapshotFileSpec] = []
    batch_blobs: dict[str, bytes] = {}
    batch_blob_bytes = 0
    batch_raw_bytes = 0
    exhausted = False

    while True:
        try:
            spec, file_blobs, file_raw_bytes = next(scan_iter)
        except StopIteration:
            exhausted = True
            break
        batch_specs.append(spec)
        batch_raw_bytes += file_raw_bytes
        for digest, payload in file_blobs.items():
            if digest == EMPTY_BLAKE3:
                continue
            if digest not in batch_blobs:
                batch_blobs[digest] = payload
                batch_blob_bytes += len(payload)
        if (
            len(batch_blobs) >= MAX_BLOBS_MISSING_REQUEST
            or batch_blob_bytes >= _ADMIN_SNAPSHOT_BATCH_MAX_BYTES
        ):
            break

    return batch_specs, batch_blobs, batch_raw_bytes, exhausted


def _is_region_file_path(rel_path: str) -> bool:
    """Return True if ``rel_path`` is an Anvil region or external chunk file."""
    if is_mca_path(rel_path):
        return True
    lowered = rel_path.casefold()
    return lowered.endswith(".mca") or lowered.endswith(".mcc")


def _world_dir_has_mca_files(world_dir: Path) -> bool:
    """Return True if ``world_dir`` currently contains at least one regular ``.mca`` file."""
    if not world_dir.is_dir() or world_dir.is_symlink():
        return False
    resolved_root = world_dir.resolve()
    for current_dir, dirnames, filenames in os.walk(resolved_root, followlinks=False):
        current_path = Path(current_dir)
        dirnames[:] = [
            d
            for d in dirnames
            if d.casefold() != "meta" and not (current_path / d).is_symlink()
        ]
        for filename in filenames:
            if filename.startswith(_TEMP_UPLOAD_PREFIX) and filename.endswith(_TEMP_UPLOAD_SUFFIX):
                continue
            if not filename.casefold().endswith(".mca"):
                continue
            candidate = current_path / filename
            try:
                st = candidate.lstat()
            except OSError:
                continue
            if not stat.S_ISLNK(st.st_mode) and stat.S_ISREG(st.st_mode):
                return True
    return False


def _ensure_dir_no_symlinks_admin(resolved_root: Path, dir_parts: list[str]) -> None:
    current = resolved_root
    for part in dir_parts:
        current = current / part
        if current.is_symlink():
            raise PathTraversalError(f"Symlink directory rejected: {current}")
        if current.exists():
            if not current.is_dir():
                raise SnapshotValidationError(
                    f"Cannot create directory over existing file: {part!r}."
                )
        else:
            current.mkdir(exist_ok=True)
            if current.is_symlink():
                raise PathTraversalError(f"Symlink directory rejected: {current}")


def _write_verified_temp_file(target: Path, data: bytes) -> Path:
    fd, raw_tmp = tempfile.mkstemp(
        prefix=_TEMP_UPLOAD_PREFIX,
        suffix=_TEMP_UPLOAD_SUFFIX,
        dir=str(target.parent),
    )
    tmp_path = Path(raw_tmp)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
    except BaseException:
        unlink_quietly(tmp_path)
        raise
    return tmp_path


async def _materialize_static_files_only(
    snapshot_store: SnapshotStore,
    rev: int,
    world_store: WorldStore,
) -> None:
    """Materialize non-region snapshot files into ``world_store.world_dir``.

    Preserves the Plane 1/2 split when ``world_data/`` holds static control files
    only (no existing ``.mca`` files) by skipping ``.mca`` / ``.mcc`` region files
    while still restoring and pruning policy-allowed static files atomically.
    Pins ``rev`` for the full duration so concurrent auto-GC/compaction cannot
    reclaim blobs mid-materialization.
    """
    with snapshot_store.pin_rev(rev):
        await _materialize_static_files_only_pinned(snapshot_store, rev, world_store)


async def _materialize_static_files_only_pinned(
    snapshot_store: SnapshotStore,
    rev: int,
    world_store: WorldStore,
) -> None:
    detail, _ = await snapshot_store.get_snapshot(rev)
    if not any(_is_region_file_path(spec.path) for spec in detail.files):
        await snapshot_store.materialize_to_world_dir(rev, world_store)
        return

    snap_max_bytes = snapshot_store.max_world_bytes
    snap_max_files = snapshot_store.max_world_files
    with world_store.quota_lock:
        ws_max_bytes = world_store.max_world_bytes
        ws_max_files = world_store.max_world_files

    eff_max_bytes: int | None
    if snap_max_bytes is not None and ws_max_bytes is not None:
        eff_max_bytes = min(snap_max_bytes, ws_max_bytes)
    else:
        eff_max_bytes = snap_max_bytes if snap_max_bytes is not None else ws_max_bytes

    eff_max_files: int | None
    if snap_max_files is not None and ws_max_files is not None:
        eff_max_files = min(snap_max_files, ws_max_files)
    else:
        eff_max_files = snap_max_files if snap_max_files is not None else ws_max_files

    active_policy = world_store.policy
    eligible: list[tuple[str, SnapshotFileSpec]] = []
    for spec in detail.files:
        norm_path = normalize_rel_path(spec.path)
        if active_policy.is_meta(norm_path) or active_policy.is_host_credential_path(norm_path):
            continue
        if _is_region_file_path(norm_path):
            continue
        eligible.append((norm_path, spec))

    if eff_max_files is not None and len(eligible) > eff_max_files:
        raise BlobQuotaExceededError(
            f"Materializing rev {rev} ({len(eligible)} files) exceeds "
            f"configured max_world_files quota ({eff_max_files} files)."
        )
    declared_total_bytes = sum(spec.size_bytes for _, spec in eligible)
    if eff_max_bytes is not None and declared_total_bytes > eff_max_bytes:
        raise BlobQuotaExceededError(
            f"Materializing rev {rev} ({declared_total_bytes} bytes) exceeds "
            f"configured max_world_bytes quota ({eff_max_bytes} bytes)."
        )

    def _prepare_root() -> Path:
        world_dir = world_store.world_dir
        if world_dir.is_symlink():
            raise PathTraversalError(f"Refusing symlinked world_dir: {world_dir}")
        world_dir.mkdir(parents=True, exist_ok=True)
        return world_dir.resolve()

    resolved_root = await anyio.to_thread.run_sync(_prepare_root)
    cumulative_bytes = 0
    snap_paths: set[str] = set()

    for norm_path, spec in eligible:
        snap_paths.add(norm_path)

        def _check_unchanged(
            rel: str = norm_path, file_spec: SnapshotFileSpec = spec
        ) -> int | None:
            target = resolve_within(resolved_root, rel, reject_symlinks=True)
            if not (target.is_file() and not target.is_symlink()):
                return None
            try:
                existing_stat = target.stat()
            except OSError:
                return None
            if existing_stat.st_size != file_spec.size_bytes:
                return None
            existing_b3 = blake3_file(target)
            if not verify_blake3(existing_b3, file_spec.blake3_hex):
                return None
            existing_sha256 = sha256_file(target)
            world_store.stat_cache.set(
                rel,
                existing_stat.st_mtime_ns,
                existing_stat.st_size,
                existing_sha256,
            )
            return existing_stat.st_size

        existing_size = await anyio.to_thread.run_sync(_check_unchanged)
        if existing_size is not None:
            cumulative_bytes += existing_size
            if eff_max_bytes is not None and cumulative_bytes > eff_max_bytes:
                raise BlobQuotaExceededError(
                    f"Materializing rev {rev} exceeds configured "
                    f"max_world_bytes quota ({eff_max_bytes} bytes)."
                )
            continue

        if spec.mode == "anvil_empty":
            data = b""
        elif spec.mode == "whole":
            if spec.size_bytes == 0:
                data = b""
            else:
                if spec.blob_hash is None:
                    raise SnapshotValidationError(
                        f"Missing blob_hash for whole file {spec.path!r}."
                    )
                data = await snapshot_store.read_blob_bytes(spec.blob_hash)
                if len(data) != spec.size_bytes:
                    raise BlobHashMismatchError(
                        f"Blob size mismatch for {spec.path!r}: expected {spec.size_bytes}, "
                        f"got {len(data)}."
                    )
                actual_b3 = blake3_bytes(data)
                if not verify_blake3(actual_b3, spec.blake3_hex):
                    raise BlobHashMismatchError(
                        f"Blob BLAKE3 mismatch for {spec.path!r}: expected {spec.blake3_hex}, "
                        f"got {actual_b3}."
                    )
        elif spec.mode in ("fixed_4k", "fixed_64k"):
            ordered_hashes = [
                c.blob_hash for c in sorted(spec.chunks, key=lambda item: item.slot_idx)
            ]
            block_map: dict[str, bytes] = {}
            for bh in ordered_hashes:
                if bh != EMPTY_BLAKE3 and bh not in block_map:
                    block_map[bh] = await snapshot_store.read_blob_bytes(bh)
            def _assemble_fixed(
                hashes: list[str] = ordered_hashes,
                blocks: dict[str, bytes] = block_map,
                exp_sz: int = spec.size_bytes,
            ) -> bytes:
                return assemble_fixed_blocks(hashes, blocks.__getitem__, expected_size=exp_sz)

            try:
                data = await anyio.to_thread.run_sync(_assemble_fixed)
            except AnvilFormatError as exc:
                raise BlobHashMismatchError(str(exc)) from exc
            actual_b3 = blake3_bytes(data)
            if not verify_blake3(actual_b3, spec.blake3_hex):
                raise BlobHashMismatchError(
                    f"Fixed-block BLAKE3 mismatch for {spec.path!r}: "
                    f"expected {spec.blake3_hex}, got {actual_b3}."
                )
        else:
            raise SnapshotValidationError(f"Unsupported snapshot file mode: {spec.mode!r}.")

        cumulative_bytes += len(data)
        if eff_max_bytes is not None and cumulative_bytes > eff_max_bytes:
            raise BlobQuotaExceededError(
                f"Materializing rev {rev} exceeds configured "
                f"max_world_bytes quota ({eff_max_bytes} bytes)."
            )

        def _write_one(rel: str = norm_path, payload: bytes = data) -> None:
            actual_sha256 = sha256_bytes(payload)
            rel_parts = rel.split("/")
            _ensure_dir_no_symlinks_admin(resolved_root, rel_parts[:-1])
            target = resolve_within(resolved_root, rel, reject_symlinks=True)
            if target.is_dir():
                raise SnapshotValidationError(
                    f"Materialize target is an existing directory: {rel!r}."
                )
            tmp_path = _write_verified_temp_file(target, payload)
            replaced = False
            try:
                with world_store.quota_lock:
                    target = resolve_within(resolved_root, rel, reject_symlinks=True)
                    os.replace(tmp_path, target)
                    replaced = True
                    committed_stat = target.stat()
                    world_store.stat_cache.set(
                        rel,
                        committed_stat.st_mtime_ns,
                        committed_stat.st_size,
                        actual_sha256,
                    )
            finally:
                if not replaced:
                    unlink_quietly(tmp_path)

        await anyio.to_thread.run_sync(_write_one)

    def _prune_removed_static() -> None:
        for current_dir, dirnames, filenames in os.walk(resolved_root, followlinks=False):
            current_path = Path(current_dir)
            dirnames[:] = [
                d
                for d in dirnames
                if d.casefold() != "meta" and not (current_path / d).is_symlink()
            ]
            for filename in filenames:
                if filename.startswith(_TEMP_UPLOAD_PREFIX) and filename.endswith(
                    _TEMP_UPLOAD_SUFFIX
                ):
                    continue
                candidate = current_path / filename
                try:
                    if candidate.is_symlink() or not candidate.is_file():
                        continue
                    rel = normalize_rel_path(candidate.relative_to(resolved_root).as_posix())
                except (PathTraversalError, ValueError, OSError):
                    continue
                if rel in snap_paths or _is_region_file_path(rel):
                    continue
                allowed, _ = active_policy.can_upload(rel)
                if not allowed:
                    continue
                with world_store.quota_lock:
                    try:
                        if not candidate.is_symlink() and candidate.is_file():
                            candidate.unlink()
                            world_store.stat_cache.invalidate(rel)
                    except OSError:
                        continue
        world_store.invalidate_manifest_cache()

    await anyio.to_thread.run_sync(_prune_removed_static)


async def _single_chunk_iter(data: bytes) -> AsyncIterator[bytes]:
    yield data


async def _commit_admin_world_snapshot(
    *,
    request: Request,
    world_store: WorldStore,
    snapshot_store: SnapshotStore,
    session_store: SessionStore,
    event_bus: EventBus,
    ws_hub: WsHub,
    note: str,
) -> SnapshotSummary:
    specs: list[SnapshotFileSpec] = []
    total_raw = 0
    uploaded_bytes = 0
    scan_iter = _scan_world_for_admin_snapshot(world_store)
    try:
        while True:
            (
                batch_specs,
                batch_blobs,
                batch_raw_bytes,
                exhausted,
            ) = await anyio.to_thread.run_sync(_pull_admin_scan_batch, scan_iter)
            specs.extend(batch_specs)
            total_raw += batch_raw_bytes

            if batch_blobs:
                batch_hashes = list(batch_blobs.keys())
                for offset in range(0, len(batch_hashes), MAX_BLOBS_MISSING_REQUEST):
                    slice_hashes = batch_hashes[offset : offset + MAX_BLOBS_MISSING_REQUEST]
                    missing = await snapshot_store.find_missing_blobs(slice_hashes)
                    batch_items: list[tuple[str, bytes, bool]] = []
                    batch_bytes = 0
                    for digest in missing:
                        raw = batch_blobs[digest]
                        if batch_items and (
                            len(batch_items) >= _ADMIN_SNAPSHOT_BATCH_MAX_BLOBS
                            or batch_bytes + len(raw) > _ADMIN_SNAPSHOT_BATCH_MAX_BYTES
                        ):
                            wire = await anyio.to_thread.run_sync(encode_blob_batch, batch_items)
                            res = await snapshot_store.put_blob_batch(_single_chunk_iter(wire))
                            uploaded_bytes += res.wire_bytes
                            batch_items = []
                            batch_bytes = 0
                        batch_items.append((digest, raw, len(raw) >= 512))
                        batch_bytes += len(raw)
                    if batch_items:
                        wire = await anyio.to_thread.run_sync(encode_blob_batch, batch_items)
                        res = await snapshot_store.put_blob_batch(_single_chunk_iter(wire))
                        uploaded_bytes += res.wire_bytes
                batch_blobs.clear()

            if exhausted:
                break

        specs.sort(key=lambda item: item.path)

        head = await snapshot_store.head_rev()
        deleted_paths: list[str] = []
        if head > 0:
            prev_detail, _ = await snapshot_store.get_snapshot(head)
            new_paths = {s.path for s in specs}
            policy = world_store.policy
            deleted_paths = sorted(
                f.path
                for f in prev_detail.files
                if f.path not in new_paths and policy.can_upload(f.path)[0]
            )

        epoch = await session_store.get_epoch()
        clean_note = sanitize_terminal_text(note, allow_newlines=False).strip()[:512]
        detail = await snapshot_store.commit_snapshot(
            base_rev=head,
            host_epoch=epoch,
            host_id="admin",
            files=specs,
            deleted=deleted_paths,
            actor="admin",
            kind="admin",
            note=clean_note or "Manual admin snapshot",
            raw_bytes_equivalent=total_raw,
            uploaded_bytes=uploaded_bytes,
            include_files=False,
        )
    except BlobQuotaExceededError as exc:
        raise AdminApiError(
            status.HTTP_507_INSUFFICIENT_STORAGE,
            str(exc),
            code="STORAGE_QUOTA_EXCEEDED",
        ) from exc
    finally:
        scan_iter.close()
    summary = detail.summary
    request.app.state.head_rev = summary.rev
    request.app.state.head_world_bytes = summary.total_raw_bytes
    ws_hub.sync_head_world_bytes(summary.total_raw_bytes)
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
    event_id = event_bus.publish("snapshot_committed", event_payload, channel="world")
    record_recent_event(
        request.app.state, event_id=event_id, event="snapshot_committed", data=event_payload
    )
    return summary


async def _subscribe_admin_events(
    _session: Annotated[AdminSession, Depends(_require_admin_session)],
    client_ip: Annotated[str, Depends(get_client_ip)],
    event_bus: Annotated[EventBus, Depends(get_event_bus)],
    last_event_id: Annotated[str | None, Header(alias="Last-Event-ID")] = None,
) -> AsyncIterator[AsyncIterator[BusEvent]]:
    """Enter the admin ``EventBus`` subscription before streaming so capacity returns HTTP 503."""
    parsed_last_id = parse_last_event_id(last_event_id)
    try:
        async with event_bus.subscribe(
            "admin",
            client_ip,
            last_event_id=parsed_last_id,
        ) as stream:
            yield stream
    except EventBusCapacityError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail=str(exc),
        ) from exc


# ---------------------------------------------------------------------------
# 1. Auth routes
# ---------------------------------------------------------------------------


@router.post(f"{ROUTE_ADMIN_API_PREFIX}/auth/login", status_code=status.HTTP_200_OK)
async def admin_login(
    payload: AdminLoginRequest,
    request: Request,
    response: Response,
    admin_auth: Annotated[AdminAuthService, Depends(_require_login_guards)],
    settings: Annotated[ServerSettings, Depends(get_settings)],
    audit_log: Annotated[AuditLogStore, Depends(get_audit_log)],
    client_ip: Annotated[str, Depends(get_client_ip)],
) -> dict[str, Any]:
    """Verify ``PEERHOST_ADMIN_KEY`` and issue an HttpOnly ``ph_admin`` cookie session."""
    try:
        minted = admin_auth.login(payload.admin_key, client_ip=client_ip)
    except AdminDisabledError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Not found.") from exc
    except AdminRateLimitedError as exc:
        # SEC-10: Never write audit.db rows on repeated 429 hits (prevents ring-buffer wipe).
        raise AdminApiError(
            status.HTTP_429_TOO_MANY_REQUESTS,
            str(exc),
            code="RATE_LIMITED",
            headers={"Retry-After": str(exc.retry_after)},
        ) from exc
    except AdminInvalidCredentialsError as exc:
        await _audit(
            audit_log,
            action="auth.login",
            target="admin",
            client_ip=client_ip,
            result="denied",
            detail="Invalid admin key.",
        )
        raise AdminApiError(
            status.HTTP_401_UNAUTHORIZED,
            str(exc),
            code="INVALID_CREDENTIALS",
        ) from exc

    cookie_kwargs = admin_auth.build_session_cookie_kwargs(
        minted.token,
        is_https=is_https_request(request, settings),
    )
    response.set_cookie(**cookie_kwargs)
    await _audit(
        audit_log,
        action="auth.login",
        target="admin",
        client_ip=client_ip,
        result="ok",
    )
    return {
        "authenticated": True,
        "csrf_token": minted.session.csrf_token,
        "expires_at": minted.session.expires_at_iso,
    }


@router.post(f"{ROUTE_ADMIN_API_PREFIX}/auth/logout", status_code=status.HTTP_200_OK)
async def admin_logout(
    request: Request,
    response: Response,
    _session: Annotated[AdminSession, Depends(_require_empty_or_json_mutation)],
    admin_auth: Annotated[AdminAuthService, Depends(get_admin_auth)],
    settings: Annotated[ServerSettings, Depends(get_settings)],
    audit_log: Annotated[AuditLogStore, Depends(get_audit_log)],
    client_ip: Annotated[str, Depends(get_client_ip)],
) -> dict[str, Any]:
    """Revoke the active ``ph_admin`` session ``jti`` and clear the cookie."""
    raw_cookie = request.cookies.get(ADMIN_SESSION_COOKIE_NAME)
    admin_auth.logout(raw_cookie)
    clear_kwargs = admin_auth.build_clear_cookie_kwargs(
        is_https=is_https_request(request, settings),
    )
    response.set_cookie(**clear_kwargs)
    await _audit(
        audit_log,
        action="auth.logout",
        target="admin",
        client_ip=client_ip,
        result="ok",
    )
    return {"authenticated": False}


@router.get(f"{ROUTE_ADMIN_API_PREFIX}/auth/me", status_code=status.HTTP_200_OK)
async def admin_me(
    session: Annotated[AdminSession, Depends(_require_admin_session)],
) -> dict[str, Any]:
    """Return active admin session metadata and its bound ``X-CSRF-Token``."""
    return {
        "authenticated": True,
        "csrf_token": session.csrf_token,
        "expires_at": session.expires_at_iso,
    }


# ---------------------------------------------------------------------------
# 2. Overview telemetry
# ---------------------------------------------------------------------------


@router.get(f"{ROUTE_ADMIN_API_PREFIX}/telemetry", status_code=status.HTTP_200_OK)
async def admin_telemetry(
    request: Request,
    _session: Annotated[AdminSession, Depends(_require_admin_session)],
    settings: Annotated[ServerSettings, Depends(get_settings)],
    session_store: Annotated[SessionStore, Depends(get_session_store)],
    snapshot_store: Annotated[SnapshotStore, Depends(get_snapshot_store)],
    admin_files: Annotated[AdminFileStore, Depends(get_admin_files)],
    election: Annotated[StandbyElection, Depends(get_election)],
    proxy: Annotated[ProxyPort, Depends(get_proxy)],
    ws_hub: Annotated[WsHub, Depends(get_ws_hub)],
    telemetry: Annotated[TelemetryCollector, Depends(get_telemetry)],
) -> dict[str, Any]:
    """Return combined VPS resource metrics, session, handoff, standby, and sparkline history."""
    session_detail = await session_store.get_active_session_detail()
    snap_stats = await snapshot_store.get_stats()
    world_bytes, world_files = await anyio.to_thread.run_sync(admin_files.compute_world_usage)
    proxy_status = await proxy.status()

    session_summary = _serialize_session_summary(session_detail, ws_hub)
    handoff_summary = _serialize_handoff_status(ws_hub.handoff_state)
    active_host_id = session_summary["host_id"]
    ranked = ws_hub.rank_peers(
        active_host_id=active_host_id if isinstance(active_host_id, str) else None,
        head_rev=snap_stats.head_rev,
    )
    standby_list = [
        _serialize_standby_candidate(item, head_rev=snap_stats.head_rev, election=election)
        for item in ranked
    ]
    recent_ring = getattr(request.app.state, "recent_events", ())
    recent_events = list(recent_ring)

    # CR-16: Isolate per-request telemetry snapshot via ContextVar (no shared mutable dict).
    per_request_snapshot: dict[str, Any] = {
        "session": session_summary,
        "snapshots": {
            "head_rev": snap_stats.head_rev,
            "blob_count": snap_stats.total_blobs,
            "blob_bytes": snap_stats.total_blob_bytes,
            "orphan_blob_bytes": snap_stats.orphan_bytes,
            "total_saved_bytes": snap_stats.bytes_saved,
            "total_raw_equivalent_bytes": snap_stats.total_raw_bytes_equivalent,
        },
        "standby": standby_list,
        "proxy": {
            "enabled": proxy_status.enabled,
            "healthy": proxy_status.healthy,
            "online_players": proxy_status.player_count,
        },
        "tunnel": {
            "provider": settings.tunnel_provider,
            "hostname": settings.game_hostname,
            "local_port": settings.game_local_port,
        },
        "world": {
            "world_bytes": world_bytes,
            "world_files": world_files,
            "max_world_bytes": settings.max_world_bytes,
            "max_world_files": settings.max_world_files,
        },
        "recent_events": recent_events,
    }

    def _collect_isolated() -> dict[str, Any]:
        ctx_token = telemetry_request_snapshot.set(per_request_snapshot)
        try:
            return telemetry.collect()
        finally:
            telemetry_request_snapshot.reset(ctx_token)

    collected = await anyio.to_thread.run_sync(_collect_isolated)
    return {
        "server_time": collected["server_time"],
        "uptime_seconds": collected["uptime_seconds"],
        "cpu_percent": collected["cpu_percent"],
        "ram_used_bytes": collected["ram_used_bytes"],
        "ram_total_bytes": collected["ram_total_bytes"],
        "ram_percent": collected["ram_percent"],
        "disk_used_bytes": collected["disk_used_bytes"],
        "disk_total_bytes": collected["disk_total_bytes"],
        "disk_percent": collected["disk_percent"],
        "world_bytes": collected["world_bytes"],
        "world_files": collected["world_files"],
        "max_world_bytes": collected["max_world_bytes"],
        "max_world_files": collected["max_world_files"],
        "blob_count": collected["blob_count"],
        "blob_bytes": collected["blob_bytes"],
        "orphan_blob_bytes": collected["orphan_blob_bytes"],
        "latest_rev": collected["latest_rev"],
        "delta_saved_bytes": collected["delta_saved_bytes"],
        "delta_raw_bytes": collected["delta_raw_bytes"],
        "delta_saved_ratio": collected["delta_saved_ratio"],
        "online_players": collected["online_players"],
        "proxy_enabled": collected["proxy_enabled"],
        "session": collected["session"],
        "handoff": handoff_summary,
        "standby": collected["standby"],
        "recent_events": collected["recent_events"],
        "history": collected["history"],
    }


# ---------------------------------------------------------------------------
# 3. Host & Failover routes
# ---------------------------------------------------------------------------


@router.get(f"{ROUTE_ADMIN_API_PREFIX}/failover", status_code=status.HTTP_200_OK)
async def admin_failover(
    _session: Annotated[AdminSession, Depends(_require_admin_session)],
    settings: Annotated[ServerSettings, Depends(get_settings)],
    session_store: Annotated[SessionStore, Depends(get_session_store)],
    snapshot_store: Annotated[SnapshotStore, Depends(get_snapshot_store)],
    election: Annotated[StandbyElection, Depends(get_election)],
    proxy: Annotated[ProxyPort, Depends(get_proxy)],
    ws_hub: Annotated[WsHub, Depends(get_ws_hub)],
) -> dict[str, Any]:
    """Return active session, handoff FSM state, ranked standby table, proxy & tunnel status."""
    detail = await session_store.get_active_session_detail()
    head_rev = await snapshot_store.head_rev()
    proxy_status = await proxy.status()

    session_summary = _serialize_session_summary(detail, ws_hub)
    active_host_id = session_summary["host_id"]
    ranked = ws_hub.rank_peers(
        active_host_id=active_host_id if isinstance(active_host_id, str) else None,
        head_rev=head_rev,
    )
    standby_list = [
        _serialize_standby_candidate(item, head_rev=head_rev, election=election)
        for item in ranked
    ]

    reg_slot = proxy_status.active_slot
    reg_address: str | None = None
    if reg_slot is not None:
        alloc = ws_hub.slot_allocator.get(reg_slot)
        if alloc is not None:
            reg_address = alloc.address

    return {
        "session": session_summary,
        "handoff": _serialize_handoff_status(ws_hub.handoff_state),
        "standby": standby_list,
        "proxy": {
            "enabled": proxy_status.enabled,
            "healthy": proxy_status.healthy,
            "limbo_ready": proxy_status.enabled and proxy_status.healthy,
            "limbo_server": proxy_status.limbo_server,
            "registered_slot": reg_slot,
            "registered_address": reg_address,
            "online_players": proxy_status.player_count,
            "detail": (
                None
                if proxy_status.healthy
                else "Game proxy ConnectRPC endpoint is unreachable."
            ),
        },
        "tunnel": {
            "provider": settings.tunnel_provider,
            "hostname": settings.game_hostname,
            "local_port": settings.game_local_port,
            "active_slot": session_summary["slot_name"],
            "active_slot_port": session_summary["slot_port"],
        },
        "ws_clients": ws_hub.active_connection_count,
    }


@router.post(f"{ROUTE_ADMIN_API_PREFIX}/failover/handoff", status_code=status.HTTP_200_OK)
async def admin_trigger_handoff(
    payload: AdminHandoffRequest,
    _session: Annotated[AdminSession, Depends(_require_json_mutation)],
    ws_hub: Annotated[WsHub, Depends(get_ws_hub)],
    audit_log: Annotated[AuditLogStore, Depends(get_audit_log)],
    client_ip: Annotated[str, Depends(get_client_ip)],
) -> dict[str, Any]:
    """Trigger a coordinated zero-data-loss Host handoff as the VPS administrator."""
    target_label = payload.target_host_id or "auto"
    try:
        state = await ws_hub.initiate_handoff(
            target_host_id=payload.target_host_id,
            reason=payload.reason or "admin_handoff",
            caller_is_admin=True,
        )
    except HandoffInProgressError as exc:
        await _audit(
            audit_log,
            action="failover.handoff",
            target=target_label,
            client_ip=client_ip,
            result="error",
            detail=str(exc),
        )
        raise AdminApiError(
            status.HTTP_409_CONFLICT, str(exc), code="HANDOFF_IN_PROGRESS"
        ) from exc
    except HandoffConflictError as exc:
        await _audit(
            audit_log,
            action="failover.handoff",
            target=target_label,
            client_ip=client_ip,
            result="error",
            detail=str(exc),
        )
        raise AdminApiError(
            status.HTTP_409_CONFLICT, str(exc), code="HANDOFF_CONFLICT"
        ) from exc

    await _audit(
        audit_log,
        action="failover.handoff",
        target=state.target_host_id or target_label,
        client_ip=client_ip,
        result="ok" if state.phase == "COMPLETE" else "error",
        detail=f"phase={state.phase}",
    )
    return _serialize_handoff_status(state)


@router.post(f"{ROUTE_ADMIN_API_PREFIX}/failover/release-lock", status_code=status.HTTP_200_OK)
async def admin_release_lock(
    request: Request,
    _session: Annotated[AdminSession, Depends(_require_json_mutation)],
    session_store: Annotated[SessionStore, Depends(get_session_store)],
    event_bus: Annotated[EventBus, Depends(get_event_bus)],
    ws_hub: Annotated[WsHub, Depends(get_ws_hub)],
    audit_log: Annotated[AuditLogStore, Depends(get_audit_log)],
    client_ip: Annotated[str, Depends(get_client_ip)],
    payload: Annotated[AdminReleaseLockRequest | None, Body()] = None,
) -> dict[str, Any]:
    """Force-release the active Host Lease Lock and bump ``host_epoch`` to fence the old Host."""
    reason = (payload.reason if payload is not None else "") or "admin"
    prev = await session_store.get_active_session_detail()
    was_locked = bool(prev["is_locked"])
    prev_host = prev["host_id"] if was_locked and isinstance(prev["host_id"], str) else None
    prev_epoch = int(prev["host_epoch"])
    released = False

    if was_locked:
        # CR-14: Bump epoch atomically on force-release so a frozen Host hits 409 EPOCH_STALE.
        epoch = await session_store.force_release_and_bump_epoch(
            reason=reason,
            expected_epoch=prev_epoch,
            expected_host_id=prev_host,
        )
        if epoch > prev_epoch:
            released = True
            ws_hub.demote_host(prev_host, expected_epoch=prev_epoch)
            if prev_host is not None:
                await ws_hub.release_host_slot(prev_host, prev_epoch)
            event_payload = {
                "host_id": prev_host,
                "host_epoch": epoch,
                "reason": sanitize_terminal_text(reason, allow_newlines=False)[:128],
                "forced": True,
                "ts": utc_now_iso(),
            }
            event_id = event_bus.publish("session_released", event_payload, channel="world")
            record_recent_event(
                request.app.state,
                event_id=event_id,
                event="session_released",
                data=event_payload,
            )
    else:
        epoch = prev_epoch

    await _audit(
        audit_log,
        action="failover.release_lock",
        target=(prev_host if released else None) or "",
        client_ip=client_ip,
        result="ok",
        detail=f"released={released} epoch={epoch}",
    )
    return {
        "released": released,
        "host_epoch": epoch,
        "previous_host_id": prev_host if released else None,
    }


# ---------------------------------------------------------------------------
# 4. Snapshot routes (static /latest*, /trigger, /gc strictly before /{rev:int})
# ---------------------------------------------------------------------------


@router.get(f"{ROUTE_ADMIN_API_PREFIX}/snapshots", status_code=status.HTTP_200_OK)
async def admin_list_snapshots(
    _session: Annotated[AdminSession, Depends(_require_admin_session)],
    snapshot_store: Annotated[SnapshotStore, Depends(get_snapshot_store)],
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0, le=MAX_SQLITE_INT64)] = 0,
) -> dict[str, Any]:
    """Return snapshot history and deduplication storage statistics."""
    listing = await snapshot_store.list_snapshots(limit=limit, offset=offset)
    stats = await snapshot_store.get_stats()
    return {
        "head_rev": listing.head_rev,
        "snapshots": [_serialize_snapshot_summary(item) for item in listing.snapshots],
        "stats": {
            "snapshot_count": stats.total_snapshots,
            "blob_count": stats.total_blobs,
            "blob_bytes": stats.total_blob_bytes,
            "orphan_blob_count": stats.orphan_blobs,
            "orphan_blob_bytes": stats.orphan_bytes,
            "total_saved_bytes": stats.bytes_saved,
            "total_raw_equivalent_bytes": stats.total_raw_bytes_equivalent,
        },
    }


@router.get(
    f"{ROUTE_ADMIN_API_PREFIX}/snapshots/latest",
    status_code=status.HTTP_200_OK,
    response_model=SnapshotDetailResponse,
)
async def admin_get_latest_snapshot(
    response: Response,
    _session: Annotated[AdminSession, Depends(_require_admin_session)],
    snapshot_store: Annotated[SnapshotStore, Depends(get_snapshot_store)],
    if_none_match: Annotated[str | None, Header(alias="If-None-Match")] = None,
) -> SnapshotDetailResponse | Response:
    """Return latest Snapshot detail with ETag / 304 support."""
    try:
        detail, etag = await snapshot_store.get_snapshot(None)
    except SnapshotNotFoundError as exc:
        raise AdminApiError(status.HTTP_404_NOT_FOUND, str(exc), code="NOT_FOUND") from exc
    if etag_matches(if_none_match, etag):
        return Response(status_code=status.HTTP_304_NOT_MODIFIED, headers={"ETag": etag})
    response.headers["ETag"] = etag
    return detail


@router.get(f"{ROUTE_ADMIN_API_PREFIX}/snapshots/latest/archive", status_code=status.HTTP_200_OK)
async def admin_download_latest_snapshot_archive(
    _session: Annotated[AdminSession, Depends(_require_admin_session)],
    snapshot_store: Annotated[SnapshotStore, Depends(get_snapshot_store)],
) -> StreamingResponse:
    """Download the latest Snapshot revision as a ``zstd``-compressed POSIX tar archive."""
    return await _start_admin_archive_stream(snapshot_store, None, filename="world-latest.tar.zst")


@router.post(f"{ROUTE_ADMIN_API_PREFIX}/snapshots/trigger", status_code=status.HTTP_200_OK)
async def admin_trigger_snapshot(
    request: Request,
    _session: Annotated[AdminSession, Depends(_require_json_mutation)],
    session_store: Annotated[SessionStore, Depends(get_session_store)],
    world_store: Annotated[WorldStore, Depends(get_world_store)],
    snapshot_store: Annotated[SnapshotStore, Depends(get_snapshot_store)],
    event_bus: Annotated[EventBus, Depends(get_event_bus)],
    ws_hub: Annotated[WsHub, Depends(get_ws_hub)],
    audit_log: Annotated[AuditLogStore, Depends(get_audit_log)],
    client_ip: Annotated[str, Depends(get_client_ip)],
    payload: Annotated[AdminTriggerSnapshotRequest | None, Body()] = None,
) -> dict[str, Any]:
    """Request an immediate snapshot from the active WS Host, or commit one when unlocked."""
    note = payload.note if payload is not None else ""
    detail = await session_store.get_active_session_detail()
    raw_host = detail["host_id"]
    active_host = raw_host if detail["is_locked"] and isinstance(raw_host, str) else None

    if active_host is not None:
        if ws_hub.is_connected(active_host):
            sent = ws_hub.send_to_peer(
                active_host,
                {
                    "type": "snapshot_request",
                    "note": sanitize_terminal_text(note, allow_newlines=False)[:256],
                    "actor": "admin",
                },
            )
            await _audit(
                audit_log,
                action="snapshot.trigger",
                target=active_host,
                client_ip=client_ip,
                result="ok" if sent else "error",
                detail="Dispatched snapshot_request over WS control.",
            )
            return {
                "status": "requested" if sent else "unavailable",
                "rev": None,
                "message": (
                    f"Snapshot request dispatched to active host '{active_host}'."
                    if sent
                    else f"Unable to queue snapshot request for '{active_host}'."
                ),
            }
        await _audit(
            audit_log,
            action="snapshot.trigger",
            target=active_host,
            client_ip=client_ip,
            result="ok",
            detail="Active host locked without WS control connection.",
        )
        return {
            "status": "queued",
            "rev": None,
            "message": (
                f"Active host '{active_host}' holds the lease without a control WebSocket."
            ),
        }

    summary = await _commit_admin_world_snapshot(
        request=request,
        world_store=world_store,
        snapshot_store=snapshot_store,
        session_store=session_store,
        event_bus=event_bus,
        ws_hub=ws_hub,
        note=note,
    )
    await _audit(
        audit_log,
        action="snapshot.trigger",
        target=f"rev:{summary.rev}",
        client_ip=client_ip,
        result="ok",
        detail=f"files={summary.file_count} uploaded_bytes={summary.uploaded_bytes}",
    )
    return {
        "status": "committed",
        "rev": summary.rev,
        "message": f"Committed admin snapshot rev {summary.rev}.",
    }


@router.post(f"{ROUTE_ADMIN_API_PREFIX}/snapshots/gc", status_code=status.HTTP_200_OK)
async def admin_run_snapshot_gc(
    _session: Annotated[AdminSession, Depends(_require_json_mutation)],
    snapshot_store: Annotated[SnapshotStore, Depends(get_snapshot_store)],
    audit_log: Annotated[AuditLogStore, Depends(get_audit_log)],
    client_ip: Annotated[str, Depends(get_client_ip)],
    payload: Annotated[AdminGcRequest | None, Body()] = None,
) -> dict[str, Any]:
    """Preview (``dry_run=true``) or reclaim unreferenced orphan CAS blobs."""
    req = payload if payload is not None else AdminGcRequest()
    if not math.isfinite(req.grace_seconds) or req.grace_seconds < 0:
        raise AdminApiError(
            status.HTTP_400_BAD_REQUEST,
            "grace_seconds must be a finite non-negative number.",
            code="VALIDATION_ERROR",
        )
    res = await snapshot_store.gc_unreferenced_blobs(
        grace_seconds=req.grace_seconds,
        dry_run=req.dry_run,
    )
    stats = await snapshot_store.get_stats()
    await _audit(
        audit_log,
        action="snapshot.gc",
        target="dry_run" if req.dry_run else "execute",
        client_ip=client_ip,
        result="ok",
        detail=f"blobs={res.deleted_blobs} bytes={res.reclaimed_bytes}",
    )
    return {
        "dry_run": res.dry_run,
        "reclaimable_blobs": res.deleted_blobs if res.dry_run else 0,
        "reclaimable_bytes": res.reclaimed_bytes if res.dry_run else 0,
        "deleted_blobs": 0 if res.dry_run else res.deleted_blobs,
        "deleted_bytes": 0 if res.dry_run else res.reclaimed_bytes,
        "skipped_pinned": bool(stats.pinned_revs),
    }


@router.get(
    f"{ROUTE_ADMIN_API_PREFIX}/snapshots/{{rev_a:int}}/diff/{{rev_b:int}}",
    status_code=status.HTTP_200_OK,
)
async def admin_diff_snapshots(
    rev_a: Annotated[int, PathParam(ge=0, le=MAX_SQLITE_INT64)],
    rev_b: Annotated[int, PathParam(ge=0, le=MAX_SQLITE_INT64)],
    _session: Annotated[AdminSession, Depends(_require_admin_session)],
    snapshot_store: Annotated[SnapshotStore, Depends(get_snapshot_store)],
) -> dict[str, Any]:
    """Compare two Snapshot revisions formatted for ``frontend/src/api/types.ts``."""
    try:
        diff = await snapshot_store.diff_snapshots(rev_a, rev_b)
    except SnapshotNotFoundError as exc:
        raise AdminApiError(status.HTTP_404_NOT_FOUND, str(exc), code="NOT_FOUND") from exc
    except (SnapshotValidationError, ValueError) as exc:
        raise AdminApiError(status.HTTP_400_BAD_REQUEST, str(exc), code="VALIDATION_ERROR") from exc

    return {
        "from_rev": diff.rev_a,
        "to_rev": diff.rev_b,
        "added": [
            {
                "path": item.path,
                "size_before": item.old_size_bytes,
                "size_after": item.new_size_bytes,
                "changed_chunks": item.changed_chunks,
            }
            for item in diff.added
        ],
        "modified": [
            {
                "path": item.path,
                "size_before": item.old_size_bytes,
                "size_after": item.new_size_bytes,
                "changed_chunks": item.changed_chunks,
            }
            for item in diff.modified
        ],
        "deleted": [
            {
                "path": path,
                "size_before": None,
                "size_after": None,
                "changed_chunks": None,
            }
            for path in diff.deleted
        ],
    }


@router.post(
    f"{ROUTE_ADMIN_API_PREFIX}/snapshots/{{rev:int}}/rollback",
    status_code=status.HTTP_200_OK,
)
async def admin_rollback_snapshot(
    rev: Annotated[int, PathParam(ge=1, le=MAX_SQLITE_INT64)],
    payload: AdminRollbackSnapshotRequest,
    request: Request,
    _session: Annotated[AdminSession, Depends(_require_json_mutation)],
    session_store: Annotated[SessionStore, Depends(get_session_store)],
    snapshot_store: Annotated[SnapshotStore, Depends(get_snapshot_store)],
    world_store: Annotated[WorldStore, Depends(get_world_store)],
    admin_files: Annotated[AdminFileStore, Depends(get_admin_files)],
    event_bus: Annotated[EventBus, Depends(get_event_bus)],
    ws_hub: Annotated[WsHub, Depends(get_ws_hub)],
    audit_log: Annotated[AuditLogStore, Depends(get_audit_log)],
    client_ip: Annotated[str, Depends(get_client_ip)],
) -> dict[str, Any]:
    """Non-destructively commit ``head_rev + 1`` restoring Snapshot ``rev``."""
    if payload.confirm_rev != rev:
        raise AdminApiError(
            status.HTTP_400_BAD_REQUEST,
            f"Confirmation revision mismatch: expected {rev}, got {payload.confirm_rev}.",
            code="CONFIRM_REV_MISMATCH",
        )

    session_detail = await session_store.get_active_session_detail()
    current_epoch = int(session_detail["host_epoch"])
    try:
        detail = await snapshot_store.rollback_snapshot(
            rev,
            actor="admin",
            note=payload.note,
            host_id="admin",
            host_epoch=current_epoch,
            include_files=False,
        )
    except SnapshotNotFoundError as exc:
        raise AdminApiError(status.HTTP_404_NOT_FOUND, str(exc), code="NOT_FOUND") from exc
    except BlobQuotaExceededError as exc:
        raise AdminApiError(
            status.HTTP_507_INSUFFICIENT_STORAGE,
            str(exc),
            code="STORAGE_QUOTA_EXCEEDED",
        ) from exc
    except BlobHashMismatchError as exc:
        raise AdminApiError(
            status.HTTP_500_INTERNAL_SERVER_ERROR,
            "Snapshot blob integrity verification failed.",
            code="INTEGRITY_ERROR",
        ) from exc
    except (PathTraversalError, SnapshotValidationError, ValueError) as exc:
        raise AdminApiError(status.HTTP_400_BAD_REQUEST, str(exc), code="VALIDATION_ERROR") from exc

    summary = detail.summary
    request.app.state.head_rev = summary.rev
    request.app.state.head_world_bytes = summary.total_raw_bytes
    ws_hub.sync_head_world_bytes(summary.total_raw_bytes)

    if not session_detail["is_locked"]:
        try:
            has_mca = await anyio.to_thread.run_sync(
                _world_dir_has_mca_files, world_store.world_dir
            )
            if has_mca:
                await snapshot_store.materialize_to_world_dir(summary.rev, world_store)
            else:
                await _materialize_static_files_only(snapshot_store, summary.rev, world_store)
        except BlobQuotaExceededError as exc:
            raise AdminApiError(
                status.HTTP_507_INSUFFICIENT_STORAGE,
                str(exc),
                code="STORAGE_QUOTA_EXCEEDED",
            ) from exc
        except BlobHashMismatchError as exc:
            raise AdminApiError(
                status.HTTP_500_INTERNAL_SERVER_ERROR,
                "Snapshot blob integrity verification failed.",
                code="INTEGRITY_ERROR",
            ) from exc
        except (
            PathTraversalError,
            SnapshotValidationError,
            BlobNotFoundError,
            AnvilFormatError,
        ) as exc:
            raise AdminApiError(
                status.HTTP_400_BAD_REQUEST,
                str(exc),
                code="VALIDATION_ERROR",
            ) from exc
        finally:
            world_store.invalidate_manifest_cache()
            admin_files.invalidate_usage_cache()
    else:
        world_store.invalidate_manifest_cache()
        admin_files.invalidate_usage_cache()

    event_payload = {
        "rev": summary.rev,
        "parent_rev": summary.parent_rev,
        "host_epoch": summary.host_epoch,
        "host_id": summary.host_id,
        "kind": summary.kind,
        "restored_from_rev": rev,
        "tree_digest": summary.tree_digest,
        "file_count": summary.file_count,
        "total_raw_bytes": summary.total_raw_bytes,
        "uploaded_bytes": summary.uploaded_bytes,
        "changed_files": summary.changed_files,
        "deleted_files": summary.deleted_files,
        "ts": summary.created_at,
    }
    event_id = event_bus.publish("snapshot_committed", event_payload, channel="world")
    record_recent_event(
        request.app.state, event_id=event_id, event="snapshot_committed", data=event_payload
    )

    await _audit(
        audit_log,
        action="snapshot.rollback",
        target=f"rev:{rev}",
        client_ip=client_ip,
        result="ok",
        detail=f"new_rev={summary.rev}",
    )
    return {
        "new_rev": summary.rev,
        "restored_from_rev": rev,
        "tree_digest": summary.tree_digest,
    }


@router.get(
    f"{ROUTE_ADMIN_API_PREFIX}/snapshots/{{rev:int}}/archive",
    status_code=status.HTTP_200_OK,
)
async def admin_download_snapshot_archive(
    rev: Annotated[int, PathParam(ge=1, le=MAX_SQLITE_INT64)],
    _session: Annotated[AdminSession, Depends(_require_admin_session)],
    snapshot_store: Annotated[SnapshotStore, Depends(get_snapshot_store)],
) -> StreamingResponse:
    """Download Snapshot ``rev`` as a ``zstd``-compressed POSIX tar archive."""
    return await _start_admin_archive_stream(
        snapshot_store, rev, filename=f"world-rev-{rev}.tar.zst"
    )


@router.get(
    f"{ROUTE_ADMIN_API_PREFIX}/snapshots/{{rev:int}}",
    status_code=status.HTTP_200_OK,
    response_model=SnapshotDetailResponse,
)
async def admin_get_snapshot(
    rev: Annotated[int, PathParam(ge=1, le=MAX_SQLITE_INT64)],
    response: Response,
    _session: Annotated[AdminSession, Depends(_require_admin_session)],
    snapshot_store: Annotated[SnapshotStore, Depends(get_snapshot_store)],
    if_none_match: Annotated[str | None, Header(alias="If-None-Match")] = None,
) -> SnapshotDetailResponse | Response:
    """Return full Snapshot detail for ``rev`` with ETag / 304 support."""
    try:
        detail, etag = await snapshot_store.get_snapshot(rev)
    except SnapshotNotFoundError as exc:
        raise AdminApiError(status.HTTP_404_NOT_FOUND, str(exc), code="NOT_FOUND") from exc
    except ValueError as exc:
        raise AdminApiError(status.HTTP_400_BAD_REQUEST, str(exc), code="VALIDATION_ERROR") from exc
    if etag_matches(if_none_match, etag):
        return Response(status_code=status.HTTP_304_NOT_MODIFIED, headers={"ETag": etag})
    response.headers["ETag"] = etag
    return detail


# ---------------------------------------------------------------------------
# 5. File manager & chunked octet-stream upload routes
# ---------------------------------------------------------------------------


@router.get(f"{ROUTE_ADMIN_API_PREFIX}/files", status_code=status.HTTP_200_OK)
async def admin_list_files(
    _session: Annotated[AdminSession, Depends(_require_admin_session)],
    admin_files: Annotated[AdminFileStore, Depends(get_admin_files)],
    path: Annotated[str, Query()] = "",
) -> dict[str, Any]:
    """List directory entries beneath ``world_dir`` with policy tags and quota totals."""
    try:
        listing = await anyio.to_thread.run_sync(admin_files.list_directory, path)
    except AdminFileError as exc:
        _raise_from_admin_file_error(exc)
    return listing.to_dict()


@router.get(f"{ROUTE_ADMIN_API_PREFIX}/files/content", status_code=status.HTTP_200_OK)
async def admin_get_file_content(
    path: Annotated[str, Query(min_length=1)],
    _session: Annotated[AdminSession, Depends(_require_admin_session)],
    admin_files: Annotated[AdminFileStore, Depends(get_admin_files)],
) -> dict[str, Any]:
    """Read an allowlisted UTF-8 text file (``<= 2 MiB``) for the inline editor."""
    try:
        content = await anyio.to_thread.run_sync(admin_files.read_text_file, path)
    except AdminFileError as exc:
        _raise_from_admin_file_error(exc)
    body = content.to_dict()
    body["mtime_ns_str"] = str(content.mtime_ns)
    return body


@router.put(f"{ROUTE_ADMIN_API_PREFIX}/files/content", status_code=status.HTTP_200_OK)
async def admin_save_file_content(
    payload: AdminSaveFileContentRequest,
    _session: Annotated[AdminSession, Depends(_require_json_mutation)],
    admin_files: Annotated[AdminFileStore, Depends(get_admin_files)],
    world_store: Annotated[WorldStore, Depends(get_world_store)],
    audit_log: Annotated[AuditLogStore, Depends(get_audit_log)],
    client_ip: Annotated[str, Depends(get_client_ip)],
) -> dict[str, Any]:
    """Validate and atomically save an inline UTF-8 text file (blocks ``rcon.password``)."""
    try:
        res = await anyio.to_thread.run_sync(
            lambda: admin_files.write_text_file(
                payload.path,
                payload.content,
                expected_mtime_ns=payload.expected_mtime_ns,
                force=payload.force,
            )
        )
    except AdminFileError as exc:
        await _audit(
            audit_log,
            action="file.write",
            target=payload.path,
            client_ip=client_ip,
            result="denied" if exc.status_code == 403 else "error",
            detail=exc.code,
        )
        _raise_from_admin_file_error(exc)

    world_store.invalidate_manifest_cache()
    await _audit(
        audit_log,
        action="file.write",
        target=res.path,
        client_ip=client_ip,
        result="ok",
        detail=f"bytes={res.size_bytes}",
    )
    return {
        "path": res.path,
        "size_bytes": res.size_bytes,
        "mtime_ns": res.mtime_ns,
        "mtime_ns_str": str(res.mtime_ns),
        "rev": None,
    }


@router.post(f"{ROUTE_ADMIN_API_PREFIX}/files/mkdir", status_code=status.HTTP_201_CREATED)
async def admin_mkdir(
    payload: AdminMkdirRequest,
    _session: Annotated[AdminSession, Depends(_require_json_mutation)],
    admin_files: Annotated[AdminFileStore, Depends(get_admin_files)],
    world_store: Annotated[WorldStore, Depends(get_world_store)],
    audit_log: Annotated[AuditLogStore, Depends(get_audit_log)],
    client_ip: Annotated[str, Depends(get_client_ip)],
) -> dict[str, str]:
    """Create a directory inside ``world_dir`` after containment and symlink checks."""
    try:
        created = await anyio.to_thread.run_sync(admin_files.mkdir, payload.path)
    except AdminFileError as exc:
        await _audit(
            audit_log,
            action="file.mkdir",
            target=payload.path,
            client_ip=client_ip,
            result="denied" if exc.status_code == 403 else "error",
            detail=exc.code,
        )
        _raise_from_admin_file_error(exc)

    world_store.invalidate_manifest_cache()
    await _audit(
        audit_log,
        action="file.mkdir",
        target=created,
        client_ip=client_ip,
        result="ok",
    )
    return {"path": created}


@router.post(f"{ROUTE_ADMIN_API_PREFIX}/files/rename", status_code=status.HTTP_200_OK)
async def admin_rename_file(
    payload: AdminRenameOrMoveRequest,
    _session: Annotated[AdminSession, Depends(_require_json_mutation)],
    admin_files: Annotated[AdminFileStore, Depends(get_admin_files)],
    world_store: Annotated[WorldStore, Depends(get_world_store)],
    audit_log: Annotated[AuditLogStore, Depends(get_audit_log)],
    client_ip: Annotated[str, Depends(get_client_ip)],
) -> dict[str, str]:
    """Rename a file or directory enforcing hard-deny & executable policy on both ends."""
    try:
        src, dst = await anyio.to_thread.run_sync(
            lambda: admin_files.rename_path(
                payload.source, payload.destination, force=payload.force
            )
        )
    except AdminFileError as exc:
        await _audit(
            audit_log,
            action="file.rename",
            target=payload.source,
            client_ip=client_ip,
            result="denied" if exc.status_code == 403 else "error",
            detail=exc.code,
        )
        _raise_from_admin_file_error(exc)

    world_store.invalidate_manifest_cache()
    await _audit(
        audit_log,
        action="file.rename",
        target=src,
        client_ip=client_ip,
        result="ok",
        detail=f"destination={dst}",
    )
    return {"source": src, "destination": dst}


@router.post(f"{ROUTE_ADMIN_API_PREFIX}/files/move", status_code=status.HTTP_200_OK)
async def admin_move_file(
    payload: AdminRenameOrMoveRequest,
    _session: Annotated[AdminSession, Depends(_require_json_mutation)],
    admin_files: Annotated[AdminFileStore, Depends(get_admin_files)],
    world_store: Annotated[WorldStore, Depends(get_world_store)],
    audit_log: Annotated[AuditLogStore, Depends(get_audit_log)],
    client_ip: Annotated[str, Depends(get_client_ip)],
) -> dict[str, str]:
    """Move a file or directory enforcing hard-deny & executable policy on both ends."""
    try:
        src, dst = await anyio.to_thread.run_sync(
            lambda: admin_files.move_path(
                payload.source, payload.destination, force=payload.force
            )
        )
    except AdminFileError as exc:
        await _audit(
            audit_log,
            action="file.move",
            target=payload.source,
            client_ip=client_ip,
            result="denied" if exc.status_code == 403 else "error",
            detail=exc.code,
        )
        _raise_from_admin_file_error(exc)

    world_store.invalidate_manifest_cache()
    await _audit(
        audit_log,
        action="file.move",
        target=src,
        client_ip=client_ip,
        result="ok",
        detail=f"destination={dst}",
    )
    return {"source": src, "destination": dst}


@router.delete(f"{ROUTE_ADMIN_API_PREFIX}/files", status_code=status.HTTP_200_OK)
async def admin_delete_file(
    path: Annotated[str, Query()],
    _session: Annotated[AdminSession, Depends(_require_empty_or_json_mutation)],
    admin_files: Annotated[AdminFileStore, Depends(get_admin_files)],
    world_store: Annotated[WorldStore, Depends(get_world_store)],
    audit_log: Annotated[AuditLogStore, Depends(get_audit_log)],
    client_ip: Annotated[str, Depends(get_client_ip)],
    recursive: Annotated[bool, Query()] = False,
    force: Annotated[bool, Query()] = False,
) -> dict[str, Any]:
    """Safely delete a file or pre-walked directory subtree (never deletes world root)."""
    try:
        res = await anyio.to_thread.run_sync(
            lambda: admin_files.delete_path(path, recursive=recursive, force=force)
        )
    except AdminFileError as exc:
        await _audit(
            audit_log,
            action="file.delete",
            target=path,
            client_ip=client_ip,
            result="denied" if exc.status_code == 403 else "error",
            detail=exc.code,
        )
        _raise_from_admin_file_error(exc)

    world_store.invalidate_manifest_cache()
    await _audit(
        audit_log,
        action="file.delete",
        target=res.deleted,
        client_ip=client_ip,
        result="ok",
        detail=f"count={res.count} recursive={recursive}",
    )
    return {"deleted": res.deleted, "count": res.count}


@router.get(f"{ROUTE_ADMIN_API_PREFIX}/files/download", status_code=status.HTTP_200_OK)
async def admin_download_file(
    path: Annotated[str, Query(min_length=1)],
    _session: Annotated[AdminSession, Depends(_require_admin_session)],
    admin_files: Annotated[AdminFileStore, Depends(get_admin_files)],
) -> StreamingResponse:
    """Download a regular non-symlink file from ``world_dir`` via pinned ``O_NOFOLLOW`` handle."""
    try:
        handle, normalized, size, _mtime_ns = await anyio.to_thread.run_sync(
            admin_files.open_download_file, path
        )
    except AdminFileError as exc:
        _raise_from_admin_file_error(exc)

    return StreamingResponse(
        iter_binary_io_chunks(handle),
        media_type="application/octet-stream",
        headers={
            "Content-Length": str(size),
            "Content-Disposition": _format_content_disposition(normalized),
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.post(f"{ROUTE_ADMIN_API_PREFIX}/files/upload/init", status_code=status.HTTP_201_CREATED)
async def admin_upload_init(
    payload: AdminUploadInitRequest,
    _session: Annotated[AdminSession, Depends(_require_json_mutation)],
    admin_files: Annotated[AdminFileStore, Depends(get_admin_files)],
    audit_log: Annotated[AuditLogStore, Depends(get_audit_log)],
    client_ip: Annotated[str, Depends(get_client_ip)],
) -> dict[str, Any]:
    """Initialize a chunked ``application/octet-stream`` upload session."""
    try:
        res = await anyio.to_thread.run_sync(
            lambda: admin_files.init_upload(
                payload.path,
                payload.total_bytes,
                payload.chunk_size,
                overwrite=payload.overwrite,
                force=payload.force,
            )
        )
    except AdminFileError as exc:
        await _audit(
            audit_log,
            action="file.upload_init",
            target=payload.path,
            client_ip=client_ip,
            result="denied" if exc.status_code == 403 else "error",
            detail=exc.code,
        )
        _raise_from_admin_file_error(exc)

    await _audit(
        audit_log,
        action="file.upload_init",
        target=payload.path,
        client_ip=client_ip,
        result="ok",
        detail=f"upload_id={res.upload_id} bytes={payload.total_bytes}",
    )
    return {
        "upload_id": res.upload_id,
        "chunk_size": res.chunk_size,
        "expected_chunks": res.expected_chunks,
    }


@router.post(f"{ROUTE_ADMIN_API_PREFIX}/files/upload/chunk", status_code=status.HTTP_200_OK)
async def admin_upload_chunk(
    request: Request,
    _session: Annotated[AdminSession, Depends(_require_binary_mutation)],
    admin_files: Annotated[AdminFileStore, Depends(get_admin_files)],
    x_upload_id: Annotated[str | None, Header(alias="X-Upload-Id")] = None,
    x_chunk_index: Annotated[str | None, Header(alias="X-Chunk-Index")] = None,
    content_length: Annotated[str | None, Header(alias="Content-Length")] = None,
) -> dict[str, Any]:
    """Upload one raw ``application/octet-stream`` chunk (``<= 4 MiB``)."""
    if not x_upload_id or not x_upload_id.strip():
        raise AdminApiError(
            status.HTTP_400_BAD_REQUEST,
            "Missing X-Upload-Id header.",
            code="VALIDATION_ERROR",
        )
    if (
        x_chunk_index is None
        or _CONTROL_CHAR_RE.search(x_chunk_index)
        or _NON_NEGATIVE_INT_RE.fullmatch(x_chunk_index.strip()) is None
    ):
        raise AdminApiError(
            status.HTTP_400_BAD_REQUEST,
            "Missing or invalid X-Chunk-Index header.",
            code="VALIDATION_ERROR",
        )
    chunk_index = int(x_chunk_index.strip())

    if content_length is not None:
        try:
            declared = int(content_length)
        except ValueError:
            declared = -1
        if declared > MAX_CHUNK_BYTES:
            raise AdminApiError(
                status.HTTP_413_CONTENT_TOO_LARGE,
                f"Chunk payload exceeds maximum allowed size ({MAX_CHUNK_BYTES} bytes).",
                code="PAYLOAD_TOO_LARGE",
            )

    buf = bytearray()
    async for part in request.stream():
        if not part:
            continue
        if len(buf) + len(part) > MAX_CHUNK_BYTES:
            raise AdminApiError(
                status.HTTP_413_CONTENT_TOO_LARGE,
                f"Chunk payload exceeds maximum allowed size ({MAX_CHUNK_BYTES} bytes).",
                code="PAYLOAD_TOO_LARGE",
            )
        buf.extend(part)

    try:
        res = await anyio.to_thread.run_sync(
            admin_files.write_upload_chunk,
            x_upload_id.strip(),
            chunk_index,
            bytes(buf),
        )
    except AdminFileError as exc:
        _raise_from_admin_file_error(exc)

    return {
        "upload_id": res.upload_id,
        "chunk_index": res.chunk_index,
        "received_bytes": res.received_bytes,
    }


@router.post(f"{ROUTE_ADMIN_API_PREFIX}/files/upload/complete", status_code=status.HTTP_200_OK)
async def admin_upload_complete(
    payload: AdminUploadCompleteRequest,
    _session: Annotated[AdminSession, Depends(_require_json_mutation)],
    admin_files: Annotated[AdminFileStore, Depends(get_admin_files)],
    world_store: Annotated[WorldStore, Depends(get_world_store)],
    audit_log: Annotated[AuditLogStore, Depends(get_audit_log)],
    client_ip: Annotated[str, Depends(get_client_ip)],
) -> dict[str, Any]:
    """Assemble and atomically commit a pending chunked upload session."""
    try:
        res = await anyio.to_thread.run_sync(
            lambda: admin_files.complete_upload(
                payload.upload_id,
                blake3_hex=payload.blake3_hex,
            )
        )
    except AdminFileError as exc:
        await _audit(
            audit_log,
            action="file.upload_complete",
            target=payload.upload_id,
            client_ip=client_ip,
            result="denied" if exc.status_code == 403 else "error",
            detail=exc.code,
        )
        _raise_from_admin_file_error(exc)

    world_store.invalidate_manifest_cache()
    await _audit(
        audit_log,
        action="file.upload_complete",
        target=res.path,
        client_ip=client_ip,
        result="ok",
        detail=f"bytes={res.size_bytes}",
    )
    return {
        "path": res.path,
        "size_bytes": res.size_bytes,
        "rev": None,
    }


# ---------------------------------------------------------------------------
# 6. Mods & Plugins (Addons) routes
# ---------------------------------------------------------------------------


def _parse_addon_kind(kind: str) -> AddonKind:
    if kind == "plugins":
        return "plugins"
    if kind == "mods":
        return "mods"
    raise AdminApiError(
        status.HTTP_400_BAD_REQUEST,
        f"Invalid addon kind {kind!r}; expected 'plugins' or 'mods'.",
        code="VALIDATION_ERROR",
    )


@router.get(f"{ROUTE_ADMIN_API_PREFIX}/addons/{{kind}}", status_code=status.HTTP_200_OK)
async def admin_list_addons(
    kind: str,
    _session: Annotated[AdminSession, Depends(_require_admin_session)],
    admin_files: Annotated[AdminFileStore, Depends(get_admin_files)],
    session_store: Annotated[SessionStore, Depends(get_session_store)],
) -> dict[str, Any]:
    """List direct ``.jar`` / ``.jar.disabled`` addons and read-only parsed metadata."""
    valid_kind = _parse_addon_kind(kind)
    try:
        items = await anyio.to_thread.run_sync(admin_files.list_addons, valid_kind)
    except AdminFileError as exc:
        _raise_from_admin_file_error(exc)
    session_detail = await session_store.get_active_session_detail()
    return {
        "kind": valid_kind,
        "items": [item.to_dict() for item in items],
        "restart_note_required": bool(session_detail["is_locked"]),
    }


@router.post(
    f"{ROUTE_ADMIN_API_PREFIX}/addons/{{kind}}/upload",
    status_code=status.HTTP_201_CREATED,
)
async def admin_upload_addon(
    kind: str,
    request: Request,
    _session: Annotated[AdminSession, Depends(_require_binary_mutation)],
    settings: Annotated[ServerSettings, Depends(get_settings)],
    admin_files: Annotated[AdminFileStore, Depends(get_admin_files)],
    world_store: Annotated[WorldStore, Depends(get_world_store)],
    audit_log: Annotated[AuditLogStore, Depends(get_audit_log)],
    client_ip: Annotated[str, Depends(get_client_ip)],
    x_filename: Annotated[str | None, Header(alias="X-Filename")] = None,
    content_length: Annotated[str | None, Header(alias="Content-Length")] = None,
) -> dict[str, Any]:
    """Stream, inspect, and save an addon ``.jar`` sent as ``application/octet-stream``."""
    valid_kind = _parse_addon_kind(kind)
    decoded_name = _decode_addon_filename_header(x_filename)
    max_bytes = min(settings.max_upload_bytes, MAX_ADDON_JAR_BYTES)

    if content_length is not None:
        try:
            declared = int(content_length)
        except ValueError:
            declared = -1
        if declared > max_bytes:
            raise AdminApiError(
                status.HTTP_413_CONTENT_TOO_LARGE,
                f"Addon JAR exceeds maximum allowed size ({max_bytes} bytes).",
                code="PAYLOAD_TOO_LARGE",
            )

    staging_dir = admin_files.uploads_dir
    tmp_path: Path | None = None

    def _create_staging() -> tuple[Path, int]:
        staging_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        fd, raw_name = tempfile.mkstemp(
            dir=staging_dir,
            prefix=".ph-addon-",
            suffix=".jar.tmp",
        )
        if os.name == "posix":
            with contextlib.suppress(OSError):
                os.chmod(raw_name, 0o600)
        return Path(raw_name), fd

    try:
        staged_path, fd = await anyio.to_thread.run_sync(_create_staging)
        tmp_path = staged_path
        written = 0
        try:
            handle = os.fdopen(fd, "wb")
        except BaseException:
            with contextlib.suppress(OSError):
                os.close(fd)
            raise
        try:
            async for chunk in request.stream():
                if not chunk:
                    continue
                written += len(chunk)
                if written > max_bytes:
                    raise AdminApiError(
                        status.HTTP_413_CONTENT_TOO_LARGE,
                        f"Addon JAR exceeds maximum allowed size ({max_bytes} bytes).",
                        code="PAYLOAD_TOO_LARGE",
                    )
                await anyio.to_thread.run_sync(handle.write, chunk)
            await anyio.to_thread.run_sync(handle.flush)
        finally:
            await anyio.to_thread.run_sync(handle.close)

        def _commit_jar() -> Any:
            with staged_path.open("rb") as src:
                return admin_files.save_addon(valid_kind, decoded_name, src)

        item = await anyio.to_thread.run_sync(_commit_jar)
    except AdminFileError as exc:
        await _audit(
            audit_log,
            action="addon.upload",
            target=f"{valid_kind}/{decoded_name}",
            client_ip=client_ip,
            result="denied" if exc.status_code == 403 else "error",
            detail=exc.code,
        )
        _raise_from_admin_file_error(exc)
    finally:
        if tmp_path is not None:
            with anyio.CancelScope(shield=True):
                await anyio.to_thread.run_sync(unlink_quietly, tmp_path)

    world_store.invalidate_manifest_cache()
    await _audit(
        audit_log,
        action="addon.upload",
        target=f"{valid_kind}/{item.filename}",
        client_ip=client_ip,
        result="ok",
        detail=f"loader={item.metadata.loader} bytes={item.size_bytes}",
    )
    return {"item": item.to_dict(), "rev": None}


@router.patch(
    f"{ROUTE_ADMIN_API_PREFIX}/addons/{{kind}}/{{name}}/toggle",
    status_code=status.HTTP_200_OK,
)
async def admin_toggle_addon(
    kind: str,
    name: str,
    _session: Annotated[AdminSession, Depends(_require_json_mutation)],
    admin_files: Annotated[AdminFileStore, Depends(get_admin_files)],
    world_store: Annotated[WorldStore, Depends(get_world_store)],
    audit_log: Annotated[AuditLogStore, Depends(get_audit_log)],
    client_ip: Annotated[str, Depends(get_client_ip)],
    payload: Annotated[AdminToggleAddonRequest | None, Body()] = None,
) -> dict[str, Any]:
    """Toggle an addon between ``.jar`` and ``.jar.disabled`` (``409`` on collision)."""
    valid_kind = _parse_addon_kind(kind)
    desired = payload.enabled if payload is not None else None
    try:
        item = await anyio.to_thread.run_sync(
            lambda: admin_files.toggle_addon(valid_kind, name, enabled=desired)
        )
    except AdminFileError as exc:
        await _audit(
            audit_log,
            action="addon.toggle",
            target=f"{valid_kind}/{name}",
            client_ip=client_ip,
            result="denied" if exc.status_code == 403 else "error",
            detail=exc.code,
        )
        _raise_from_admin_file_error(exc)

    world_store.invalidate_manifest_cache()
    await _audit(
        audit_log,
        action="addon.toggle",
        target=f"{valid_kind}/{item.filename}",
        client_ip=client_ip,
        result="ok",
        detail=f"enabled={item.enabled}",
    )
    return {"item": item.to_dict(), "rev": None}


@router.delete(f"{ROUTE_ADMIN_API_PREFIX}/addons/{{kind}}/{{name}}", status_code=status.HTTP_200_OK)
async def admin_delete_addon(
    kind: str,
    name: str,
    _session: Annotated[AdminSession, Depends(_require_empty_or_json_mutation)],
    admin_files: Annotated[AdminFileStore, Depends(get_admin_files)],
    world_store: Annotated[WorldStore, Depends(get_world_store)],
    audit_log: Annotated[AuditLogStore, Depends(get_audit_log)],
    client_ip: Annotated[str, Depends(get_client_ip)],
) -> dict[str, Any]:
    """Delete a direct ``.jar`` or ``.jar.disabled`` addon file."""
    valid_kind = _parse_addon_kind(kind)
    try:
        deleted = await anyio.to_thread.run_sync(admin_files.delete_addon, valid_kind, name)
    except AdminFileError as exc:
        await _audit(
            audit_log,
            action="addon.delete",
            target=f"{valid_kind}/{name}",
            client_ip=client_ip,
            result="denied" if exc.status_code == 403 else "error",
            detail=exc.code,
        )
        _raise_from_admin_file_error(exc)

    world_store.invalidate_manifest_cache()
    await _audit(
        audit_log,
        action="addon.delete",
        target=f"{valid_kind}/{deleted}",
        client_ip=client_ip,
        result="ok",
    )
    return {"deleted": deleted, "rev": None}


# ---------------------------------------------------------------------------
# 7. Players routes (/players/live* strictly before /players/{list_name})
# ---------------------------------------------------------------------------


@router.get(f"{ROUTE_ADMIN_API_PREFIX}/players/live", status_code=status.HTTP_200_OK)
async def admin_list_live_players(
    _session: Annotated[AdminSession, Depends(_require_admin_session)],
    proxy: Annotated[ProxyPort, Depends(get_proxy)],
) -> dict[str, Any]:
    """Return live players connected through the configured Game Proxy."""
    ps = await proxy.status()
    healthy = ps.healthy
    players_out: list[dict[str, Any]] = []
    if ps.enabled and ps.healthy:
        try:
            players = await proxy.list_players()
        except ProxyError:
            healthy = False
        else:
            players_out = [
                {
                    "id": p.id,
                    "uuid": p.id,
                    "name": p.username,
                    "server": p.server,
                    "in_limbo": p.server == ps.limbo_server,
                    "ping_ms": p.ping_ms,
                    "connected_at": None,
                }
                for p in players
            ]

    message: str | None = None
    if not ps.enabled:
        message = "Game proxy integration is disabled."
    elif not healthy:
        message = "Game proxy ConnectRPC endpoint is unreachable."

    return {
        "proxy_enabled": ps.enabled,
        "proxy_healthy": healthy,
        "limbo_server": ps.limbo_server,
        "players": players_out,
        "message": message,
    }


@router.post(
    f"{ROUTE_ADMIN_API_PREFIX}/players/live/{{player_id}}/limbo",
    status_code=status.HTTP_200_OK,
)
async def admin_move_player_to_limbo(
    player_id: str,
    _session: Annotated[AdminSession, Depends(_require_json_mutation)],
    settings: Annotated[ServerSettings, Depends(get_settings)],
    proxy: Annotated[ProxyPort, Depends(get_proxy)],
    audit_log: Annotated[AuditLogStore, Depends(get_audit_log)],
    client_ip: Annotated[str, Depends(get_client_ip)],
    payload: Annotated[AdminLivePlayerActionRequest | None, Body()] = None,
) -> dict[str, Any]:
    """Transfer a live connected player to the fallback Limbo server via Game Proxy."""
    try:
        safe_id = validate_safe_identifier(player_id, name="player_id")
    except ValueError as exc:
        raise AdminApiError(status.HTTP_400_BAD_REQUEST, str(exc), code="VALIDATION_ERROR") from exc

    ps = await proxy.status()
    if not ps.enabled:
        raise AdminApiError(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "Game proxy integration is disabled.",
            code="PROXY_DISABLED",
        )
    reason = payload.reason if payload is not None else ""
    try:
        await proxy.connect_player(safe_id, settings.limbo_server)
    except ProxyError as exc:
        await _audit(
            audit_log,
            action="player.limbo",
            target=safe_id,
            client_ip=client_ip,
            result="error",
            detail=str(exc),
        )
        raise AdminApiError(
            status.HTTP_502_BAD_GATEWAY, str(exc), code="PROXY_UNAVAILABLE"
        ) from exc

    await _audit(
        audit_log,
        action="player.limbo",
        target=safe_id,
        client_ip=client_ip,
        result="ok",
        detail=reason or f"moved to {settings.limbo_server}",
    )
    return {"ok": True, "player_id": safe_id}


@router.post(
    f"{ROUTE_ADMIN_API_PREFIX}/players/live/{{player_id}}/kick",
    status_code=status.HTTP_200_OK,
)
async def admin_kick_player(
    player_id: str,
    _session: Annotated[AdminSession, Depends(_require_json_mutation)],
    proxy: Annotated[ProxyPort, Depends(get_proxy)],
    audit_log: Annotated[AuditLogStore, Depends(get_audit_log)],
    client_ip: Annotated[str, Depends(get_client_ip)],
    payload: Annotated[AdminLivePlayerActionRequest | None, Body()] = None,
) -> dict[str, Any]:
    """Disconnect a live connected player via Game Proxy ``disconnect_player``."""
    try:
        safe_id = validate_safe_identifier(player_id, name="player_id")
    except ValueError as exc:
        raise AdminApiError(status.HTTP_400_BAD_REQUEST, str(exc), code="VALIDATION_ERROR") from exc

    ps = await proxy.status()
    if not ps.enabled:
        raise AdminApiError(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "Game proxy integration is disabled.",
            code="PROXY_DISABLED",
        )
    reason = (payload.reason if payload is not None else "") or "Disconnected by administrator."
    try:
        await proxy.disconnect_player(safe_id, reason)
    except ProxyError as exc:
        await _audit(
            audit_log,
            action="player.kick",
            target=safe_id,
            client_ip=client_ip,
            result="error",
            detail=str(exc),
        )
        raise AdminApiError(
            status.HTTP_502_BAD_GATEWAY, str(exc), code="PROXY_UNAVAILABLE"
        ) from exc

    await _audit(
        audit_log,
        action="player.kick",
        target=safe_id,
        client_ip=client_ip,
        result="ok",
        detail=reason,
    )
    return {"ok": True, "player_id": safe_id}


def _parse_player_list_name(list_name: str) -> PlayerListName:
    if list_name == "whitelist":
        return "whitelist"
    if list_name == "ops":
        return "ops"
    if list_name == "banned-players":
        return "banned-players"
    if list_name == "banned-ips":
        return "banned-ips"
    raise AdminApiError(
        status.HTTP_400_BAD_REQUEST,
        f"Unknown player list {list_name!r}; expected whitelist, ops, "
        "banned-players, or banned-ips.",
        code="VALIDATION_ERROR",
    )


@router.get(f"{ROUTE_ADMIN_API_PREFIX}/players/{{list_name}}", status_code=status.HTTP_200_OK)
async def admin_get_player_list(
    list_name: str,
    _session: Annotated[AdminSession, Depends(_require_admin_session)],
    admin_files: Annotated[AdminFileStore, Depends(get_admin_files)],
) -> dict[str, Any]:
    """Read a Minecraft JSON player list (returns empty list when absent)."""
    typed_name = _parse_player_list_name(list_name)
    try:
        entries = await anyio.to_thread.run_sync(admin_files.read_player_list, typed_name)
    except AdminFileError as exc:
        _raise_from_admin_file_error(exc)
    return {"list_name": typed_name, "entries": entries}


@router.post(f"{ROUTE_ADMIN_API_PREFIX}/players/{{list_name}}", status_code=status.HTTP_200_OK)
async def admin_add_player_list_entry(
    list_name: str,
    raw_body: Annotated[dict[str, Any], Body()],
    _session: Annotated[AdminSession, Depends(_require_json_mutation)],
    admin_files: Annotated[AdminFileStore, Depends(get_admin_files)],
    world_store: Annotated[WorldStore, Depends(get_world_store)],
    audit_log: Annotated[AuditLogStore, Depends(get_audit_log)],
    client_ip: Annotated[str, Depends(get_client_ip)],
) -> dict[str, Any]:
    """Validate and add/update one entry in a Minecraft player list."""
    typed_name = _parse_player_list_name(list_name)
    model_cls: type[BaseModel]
    if typed_name == "whitelist":
        model_cls = _WhitelistAddRequest
    elif typed_name == "ops":
        model_cls = _OpAddRequest
    elif typed_name == "banned-players":
        model_cls = _BannedPlayerAddRequest
    else:
        model_cls = _BannedIpAddRequest

    try:
        validated = model_cls.model_validate(raw_body)
    except ValidationError as exc:
        raise AdminApiError(
            status.HTTP_400_BAD_REQUEST,
            exc.errors()[0].get("msg", "Invalid player list entry."),
            code="VALIDATION_ERROR",
        ) from exc

    entry_dict = validated.model_dump(exclude_none=True)
    target_label = str(entry_dict.get("name") or entry_dict.get("ip") or "")
    try:
        updated = await anyio.to_thread.run_sync(
            admin_files.add_player_list_entry, typed_name, entry_dict
        )
    except AdminFileError as exc:
        await _audit(
            audit_log,
            action="player_list.add",
            target=f"{typed_name}:{target_label}",
            client_ip=client_ip,
            result="error",
            detail=exc.code,
        )
        _raise_from_admin_file_error(exc)

    world_store.invalidate_manifest_cache()
    await _audit(
        audit_log,
        action="player_list.add",
        target=f"{typed_name}:{target_label}",
        client_ip=client_ip,
        result="ok",
    )
    return {"list_name": typed_name, "entries": updated}


@router.delete(f"{ROUTE_ADMIN_API_PREFIX}/players/{{list_name}}", status_code=status.HTTP_200_OK)
async def admin_delete_player_list_entry(
    list_name: str,
    target: Annotated[str, Query(min_length=1, max_length=128)],
    _session: Annotated[AdminSession, Depends(_require_empty_or_json_mutation)],
    admin_files: Annotated[AdminFileStore, Depends(get_admin_files)],
    world_store: Annotated[WorldStore, Depends(get_world_store)],
    audit_log: Annotated[AuditLogStore, Depends(get_audit_log)],
    client_ip: Annotated[str, Depends(get_client_ip)],
) -> dict[str, Any]:
    """Delete a player list entry via ``?target=`` so CIDR slashes (``10.0.0.0/8``) stay safe."""
    typed_name = _parse_player_list_name(list_name)
    try:
        updated = await anyio.to_thread.run_sync(
            admin_files.remove_player_list_entry, typed_name, target
        )
    except AdminFileError as exc:
        await _audit(
            audit_log,
            action="player_list.remove",
            target=f"{typed_name}:{target}",
            client_ip=client_ip,
            result="error",
            detail=exc.code,
        )
        _raise_from_admin_file_error(exc)

    world_store.invalidate_manifest_cache()
    await _audit(
        audit_log,
        action="player_list.remove",
        target=f"{typed_name}:{target}",
        client_ip=client_ip,
        result="ok",
    )
    return {"list_name": typed_name, "entries": updated}


# ---------------------------------------------------------------------------
# 8. Settings routes (exact 14-field allowlist, zero secret values exposed)
# ---------------------------------------------------------------------------


@router.get(f"{ROUTE_ADMIN_API_PREFIX}/settings", status_code=status.HTTP_200_OK)
async def admin_get_settings(
    _session: Annotated[AdminSession, Depends(_require_admin_session)],
    settings: Annotated[ServerSettings, Depends(get_settings)],
) -> dict[str, Any]:
    """Return the 14 mutable settings and read-only env configured-status flags."""
    return _build_settings_response(settings)


@router.patch(f"{ROUTE_ADMIN_API_PREFIX}/settings", status_code=status.HTTP_200_OK)
async def admin_patch_settings(
    payload: AdminSettingsPatchRequest,
    request: Request,
    _session: Annotated[AdminSession, Depends(_require_json_mutation)],
    settings: Annotated[ServerSettings, Depends(get_settings)],
    session_store: Annotated[SessionStore, Depends(get_session_store)],
    world_store: Annotated[WorldStore, Depends(get_world_store)],
    snapshot_store: Annotated[SnapshotStore, Depends(get_snapshot_store)],
    admin_files: Annotated[AdminFileStore, Depends(get_admin_files)],
    audit_log: Annotated[AuditLogStore, Depends(get_audit_log)],
    client_ip: Annotated[str, Depends(get_client_ip)],
) -> dict[str, Any]:
    """Validate, apply, and persist strictly allowlisted non-secret settings overrides."""
    patch: dict[str, Any] = {}
    for key in payload.model_fields_set:
        val = getattr(payload, key)
        if val is None and key not in _NULLABLE_MUTABLE_KEYS:
            raise AdminApiError(
                status.HTTP_400_BAD_REQUEST,
                f"Setting '{key}' cannot be null.",
                code="VALIDATION_ERROR",
            )
        patch[key] = val

    if not patch:
        return _build_settings_response(settings)

    try:
        updated = apply_admin_settings_overrides(settings, patch)
    except (ValidationError, ValueError) as exc:
        msg = (
            exc.errors()[0].get("msg", str(exc))
            if isinstance(exc, ValidationError) and exc.errors()
            else str(exc)
        )
        await _audit(
            audit_log,
            action="settings.update",
            target=",".join(sorted(patch)),
            client_ip=client_ip,
            result="error",
            detail=msg,
        )
        raise AdminApiError(
            status.HTTP_400_BAD_REQUEST,
            msg,
            code="VALIDATION_ERROR",
        ) from exc

    def _persist() -> None:
        existing = load_admin_settings_overrides(updated.resolved_meta_dir)
        for key in patch:
            existing[key] = getattr(updated, key)
        save_admin_settings_overrides(updated.resolved_meta_dir, existing)

    try:
        await anyio.to_thread.run_sync(_persist)
    except (OSError, ValueError) as exc:
        raise AdminApiError(
            status.HTTP_500_INTERNAL_SERVER_ERROR,
            "Failed to persist admin settings overrides.",
            code="SETTINGS_PERSIST_ERROR",
        ) from exc

    new_policy = build_world_sync_policy(updated)
    world_store.policy = new_policy
    snapshot_store.policy = new_policy
    session_store.update_timers(
        heartbeat_interval=updated.heartbeat_interval,
        lock_timeout=updated.lock_timeout,
    )
    world_store.update_limits(
        max_upload_bytes=updated.max_upload_bytes,
        max_world_bytes=updated.max_world_bytes,
        max_world_files=updated.max_world_files,
    )
    snapshot_store.update_limits(
        max_world_bytes=updated.max_world_bytes,
        max_world_files=updated.max_world_files,
    )
    admin_files.update_policy(
        new_policy,
        server_jar=updated.server_jar,
        max_upload_bytes=updated.max_upload_bytes,
        max_world_bytes=updated.max_world_bytes,
        max_world_files=updated.max_world_files,
        update_world_quotas=True,
    )
    request.app.state.settings = updated

    changed_keys = ",".join(sorted(patch))
    await _audit(
        audit_log,
        action="settings.update",
        target=changed_keys,
        client_ip=client_ip,
        result="ok",
    )
    return _build_settings_response(updated)


# ---------------------------------------------------------------------------
# 9. Console relay, audit trail, and isolated admin SSE stream
# ---------------------------------------------------------------------------


@router.post(f"{ROUTE_ADMIN_API_PREFIX}/console/command", status_code=status.HTTP_200_OK)
async def admin_console_command(
    payload: AdminConsoleCommandRequest,
    _session: Annotated[AdminSession, Depends(_require_json_mutation)],
    session_store: Annotated[SessionStore, Depends(get_session_store)],
    ws_hub: Annotated[WsHub, Depends(get_ws_hub)],
    console_limiter: Annotated[RateLimiter, Depends(get_console_rate_limiter)],
    audit_log: Annotated[AuditLogStore, Depends(get_audit_log)],
    client_ip: Annotated[str, Depends(get_client_ip)],
) -> dict[str, Any]:
    """Relay a validated single-line console command (``<= 512 B``, 15/60s) to the active Host."""
    allowed, retry_after = console_limiter.allow(f"admin_console:{client_ip}")
    if not allowed:
        await _audit(
            audit_log,
            action="console.command",
            target="rate_limited",
            client_ip=client_ip,
            result="denied",
            detail="Console command rate limit exceeded.",
        )
        raise AdminApiError(
            status.HTTP_429_TOO_MANY_REQUESTS,
            "Too many console commands. Please wait before retrying.",
            code="RATE_LIMITED",
            headers={"Retry-After": str(retry_after)},
        )

    try:
        clean_cmd = validate_console_command(payload.command, max_bytes=512)
    except ValueError as exc:
        await _audit(
            audit_log,
            action="console.command",
            target=payload.command[:64],
            client_ip=client_ip,
            result="denied",
            detail="Invalid console command.",
        )
        raise AdminApiError(
            status.HTTP_400_BAD_REQUEST, str(exc), code="VALIDATION_ERROR"
        ) from exc

    session_detail = await session_store.get_active_session_detail()
    active_host_id = (
        session_detail["host_id"]
        if session_detail["is_locked"] and isinstance(session_detail["host_id"], str)
        else None
    )

    try:
        output = await ws_hub.send_console_command(clean_cmd, actor="admin", timeout=10.0)
    except ConsoleNoActiveHostError as exc:
        await _audit(
            audit_log,
            action="console.command",
            target=clean_cmd,
            client_ip=client_ip,
            result="error",
            detail="No active host connected.",
        )
        raise AdminApiError(
            status.HTTP_409_CONFLICT, str(exc), code="NO_ACTIVE_HOST"
        ) from exc
    except ConsoleTimeoutError as exc:
        await _audit(
            audit_log,
            action="console.command",
            target=clean_cmd,
            client_ip=client_ip,
            result="error",
            detail="Console command timed out.",
        )
        raise AdminApiError(
            status.HTTP_504_GATEWAY_TIMEOUT, str(exc), code="CONSOLE_TIMEOUT"
        ) from exc
    except ConsoleRelayError as exc:
        await _audit(
            audit_log,
            action="console.command",
            target=clean_cmd,
            client_ip=client_ip,
            result="error",
            detail=str(exc),
        )
        raise AdminApiError(
            status.HTTP_502_BAD_GATEWAY, str(exc), code="CONSOLE_RELAY_ERROR"
        ) from exc

    await _audit(
        audit_log,
        action="console.command",
        target=clean_cmd,
        client_ip=client_ip,
        result="ok",
    )
    return {
        "ok": True,
        "host_id": active_host_id,
        "output": output,
        "sent_at": utc_now_iso(),
    }


@router.get(f"{ROUTE_ADMIN_API_PREFIX}/audit", status_code=status.HTTP_200_OK)
async def admin_list_audit(
    _session: Annotated[AdminSession, Depends(_require_admin_session)],
    audit_log: Annotated[AuditLogStore, Depends(get_audit_log)],
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0, le=MAX_SQLITE_INT64)] = 0,
    action: Annotated[str | None, Query(max_length=256)] = None,
) -> dict[str, Any]:
    """Query the append-only admin audit log (newest first, capped at 200 rows per page)."""
    entries, total = await anyio.to_thread.run_sync(
        lambda: audit_log.query(limit=limit, offset=offset, action=action)
    )
    actions = await anyio.to_thread.run_sync(audit_log.list_actions)
    return {
        "items": [entry.to_api_dict() for entry in entries],
        "total": total,
        "limit": limit,
        "offset": offset,
        "actions": actions,
    }


@router.get(
    f"{ROUTE_ADMIN_API_PREFIX}/events",
    response_class=EventSourceResponse,
)
async def admin_stream_events(
    stream: Annotated[AsyncIterator[BusEvent], Depends(_subscribe_admin_events)],
) -> AsyncIterator[ServerSentEvent]:
    """Stream combined ``world`` + ``admin`` SSE events with ``Last-Event-ID`` replay."""
    yield ServerSentEvent(comment="connected")
    async for ev in stream:
        yield ServerSentEvent(
            data=_enrich_admin_sse_data(ev),
            event=ev.event,
            id=str(ev.id),
        )


# ---------------------------------------------------------------------------
# 10. Unknown /admin/api/* JSON 404 & safe static Preact SPA fallback
# ---------------------------------------------------------------------------


@router.api_route(
    f"{ROUTE_ADMIN_API_PREFIX}/{{unknown_path:path}}",
    methods=["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"],
    include_in_schema=False,
)
async def admin_api_not_found(
    unknown_path: str,
    _enabled: Annotated[AdminAuthService, Depends(_require_admin_enabled)],
) -> JSONResponse:
    """Return a clean JSON 404 for unknown ``/admin/api/*`` routes instead of SPA HTML."""
    _ = unknown_path
    return JSONResponse(
        status_code=status.HTTP_404_NOT_FOUND,
        content={"detail": "Admin API endpoint not found.", "code": "NOT_FOUND"},
    )


def _open_static_file_sync(static_dir: Path, rel_path: str) -> tuple[int, int, str]:
    """Open a strictly contained non-symlink static file with ``O_NOFOLLOW``."""
    resolved_root = static_dir.resolve()
    normalized = normalize_rel_path(rel_path)
    if has_symlink_component(resolved_root, normalized):
        raise FileNotFoundError("Symlinked static asset rejected.")
    target = resolve_within(resolved_root, normalized, reject_symlinks=True)
    resolved_target = target.resolve()
    if resolved_target != resolved_root and not resolved_target.is_relative_to(resolved_root):
        raise FileNotFoundError("Static asset escapes static directory.")

    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(target, flags)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.EMLINK, errno.ENOENT, errno.ENOTDIR, errno.EISDIR):
            raise FileNotFoundError("Static asset not found.") from exc
        raise
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise FileNotFoundError("Static asset is not a regular file.")
        suffix = Path(normalized).suffix.lower()
        media_type = _STATIC_MIME_TYPES.get(suffix, "application/octet-stream")
        return fd, st.st_size, media_type
    except BaseException:
        with contextlib.suppress(OSError):
            os.close(fd)
        raise


def _get_static_dir(request: Request) -> Path:
    configured = getattr(request.app.state, "admin_static_dir", None)
    if isinstance(configured, Path):
        return configured.resolve()
    return _DEFAULT_STATIC_DIR


async def _serve_spa_index(static_dir: Path) -> Response:
    try:
        fd, size, media_type = await anyio.to_thread.run_sync(
            _open_static_file_sync, static_dir, "index.html"
        )
    except (FileNotFoundError, PathTraversalError, OSError):
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content={
                "detail": "Admin Console static assets are not built. "
                "Build frontend/ to populate src/peerhost/server/static/."
            },
        )
    return stream_fd_response(
        fd,
        size,
        media_type=media_type,
        headers={"Cache-Control": "no-store"},
    )


@router.get(ROUTE_ADMIN_PREFIX, include_in_schema=False)
async def admin_spa_root(
    request: Request,
    _enabled: Annotated[AdminAuthService, Depends(_require_admin_enabled)],
) -> Response:
    """Serve the built Preact Admin Console ``index.html`` with ``Cache-Control: no-store``."""
    return await _serve_spa_index(_get_static_dir(request))


@router.get(f"{ROUTE_ADMIN_PREFIX}/{{full_path:path}}", include_in_schema=False)
async def admin_spa_path(
    full_path: str,
    request: Request,
    _enabled: Annotated[AdminAuthService, Depends(_require_admin_enabled)],
) -> Response:
    """Serve strictly contained hashed static assets or fall back to SPA ``index.html``."""
    cleaned = full_path.strip("/")
    if not cleaned:
        return await _serve_spa_index(_get_static_dir(request))

    if cleaned == "api" or cleaned.startswith("api/"):
        return JSONResponse(
            status_code=status.HTTP_404_NOT_FOUND,
            content={"detail": "Admin API endpoint not found.", "code": "NOT_FOUND"},
        )

    static_dir = _get_static_dir(request)
    is_asset_path = cleaned == "assets" or cleaned.startswith("assets/")

    try:
        normalized = normalize_rel_path(cleaned)
    except PathTraversalError:
        return JSONResponse(
            status_code=status.HTTP_404_NOT_FOUND,
            content={"detail": "Not found."},
        )

    try:
        fd, size, media_type = await anyio.to_thread.run_sync(
            _open_static_file_sync, static_dir, normalized
        )
    except (FileNotFoundError, PathTraversalError, OSError):
        if is_asset_path:
            return JSONResponse(
                status_code=status.HTTP_404_NOT_FOUND,
                content={"detail": "Static asset not found."},
            )
        return await _serve_spa_index(static_dir)

    cache_control = (
        "public, max-age=31536000, immutable"
        if normalized.startswith("assets/")
        else "no-store"
    )
    return stream_fd_response(
        fd,
        size,
        media_type=media_type,
        headers={"Cache-Control": cache_control},
    )


__all__ = [
    "AdminApiError",
    "AdminSettingsPatchRequest",
    "router",
]
