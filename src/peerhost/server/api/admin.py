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

import asyncio
import contextlib
import errno
import functools
import hashlib
import hmac
import inspect
import io
import ipaddress
import itertools
import logging
import math
import os
import re
import stat
import tempfile
import time
import urllib.parse
import uuid
from collections.abc import AsyncIterator, Mapping, Sequence
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Any, NoReturn

import anyio
from fastapi import (
    APIRouter,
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
    EDITABLE_TEXT_EXTENSIONS,
    MAX_ADDON_JAR_BYTES,
    MAX_CHUNK_BYTES,
    MAX_INLINE_EDIT_BYTES,
    AddonKind,
    AdminFileError,
    AdminFileNotFoundError,
    AdminFileStore,
    AdminValidationError,
    PlayerListName,
    TextFileFormat,
    _extension_of,
    _format_for_extension,
    _format_utc_iso,
)
from peerhost.server.api.deps import (
    check_rate_limit,
    etag_matches,
    get_admin_auth,
    get_admin_files,
    get_audit_log,
    get_client_ip,
    get_client_logs,
    get_console_rate_limiter,
    get_election,
    get_event_bus,
    get_expected_origin,
    get_peer_registry,
    get_proxy,
    get_session_store,
    get_settings,
    get_snapshot_store,
    get_telemetry,
    get_world_store,
    get_ws_hub,
    is_https_request,
    iter_binary_io_chunks,
    parse_json_dict,
    parse_json_model,
    parse_optional_json_model,
    prepend_first_chunk,
    record_recent_event,
    stream_fd_response,
    telemetry_request_snapshot,
    utc_now_iso,
)
from peerhost.server.api.world import BoundedStreamingResponse
from peerhost.server.audit_log import AuditLogStore, AuditResult
from peerhost.server.client_logs import (
    DEFAULT_CLIENT_LOG_QUERY_LIMIT,
    MAX_CLIENT_LOG_EXPORT_ROWS,
    MAX_CLIENT_LOG_QUERY_LIMIT,
    VALID_LEVEL_NAMES,
    ClientLogStore,
)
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
from peerhost.server.peer_registry import (
    PeerExistsError,
    PeerNotFoundError,
    PeerRegistryStore,
    PeerRole,
    PeerValidationError,
)
from peerhost.server.proxy import ProxyError, ProxyPort, format_slot_name
from peerhost.server.rate_limit import RateLimiter, normalize_rate_limit_ip
from peerhost.server.session_store import SessionStore
from peerhost.server.snapshot_store import (
    BlobHashMismatchError,
    BlobNotFoundError,
    BlobQuotaExceededError,
    BlobTooLargeError,
    InvalidBlobHashError,
    SnapshotNotFoundError,
    SnapshotPolicyError,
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
    ClientLogListResponse,
    HandoffStateResponse,
    PeerRankEntry,
    SnapshotChunkSpec,
    SnapshotDetailResponse,
    SnapshotFileSpec,
    SnapshotSummary,
)

logger = logging.getLogger(__name__)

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
_ADMIN_UPLOAD_CHUNK_IDLE_TIMEOUT_SECONDS: float = 30.0
_ADMIN_UPLOAD_TOTAL_TIMEOUT_SECONDS: float = 300.0
_CLIENT_LOG_EXPORT_BATCH_SIZE: int = 100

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
    allow_offline_uuid: bool = False


class _OpAddRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(..., min_length=1, max_length=64)
    uuid: str | None = Field(default=None, max_length=64)
    level: int = Field(default=4, ge=1, le=4)
    bypassesPlayerLimit: bool = False  # noqa: N815
    allow_offline_uuid: bool = False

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
    allow_offline_uuid: bool = False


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


def _publish_resync_required(
    request: Request,
    event_bus: EventBus,
    *,
    reason: str,
    target: str = "",
) -> None:
    """Broadcast a ``resync_required`` SSE event so v3 clients immediately refresh policy/files."""
    payload = {
        "reason": sanitize_terminal_text(reason, allow_newlines=False)[:64],
        "target": sanitize_terminal_text(target, allow_newlines=False)[:256],
        "ts": utc_now_iso(),
    }
    event_id = event_bus.publish("resync_required", payload, channel="world")
    record_recent_event(
        request.app.state,
        event_id=event_id,
        event="resync_required",
        data=payload,
    )


def _iter_world_snapshot_candidates(
    world_store: WorldStore,
    *,
    include_admin_managed: bool = True,
) -> list[tuple[str, Path, os.stat_result]]:
    """Collect sorted policy-allowed regular files under ``world_dir`` without reading content."""
    world_dir = world_store.world_dir
    if not world_dir.is_dir() or world_dir.is_symlink():
        return []

    resolved_root = world_dir.resolve()
    policy = world_store.policy
    found: list[tuple[str, Path, os.stat_result]] = []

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
            if include_admin_managed:
                allowed = (
                    policy.should_include_in_manifest(rel_path)
                    and policy.can_admin_access(rel_path)[0]
                )
            else:
                allowed = policy.can_upload(rel_path)[0]
            if not allowed:
                continue
            found.append((rel_path, candidate, st))

    found.sort(key=lambda item: item[0])
    return found


def _supports_kwarg(fn: Any, kwarg: str) -> bool:
    """Return ``True`` if ``fn`` accepts keyword argument ``kwarg`` or ``**kwargs``."""
    try:
        sig = inspect.signature(fn)
    except (TypeError, ValueError):
        return False
    return any(
        param.kind == inspect.Parameter.VAR_KEYWORD or param.name == kwarg
        for param in sig.parameters.values()
    )


def _missing_admin_managed_paths(
    world_store: WorldStore,
    prev_files: Sequence[SnapshotFileSpec],
) -> list[str]:
    """Return non-uploadable (admin-managed) paths from ``prev_files`` absent on disk."""
    policy = world_store.policy
    resolved_root = world_store.world_dir.resolve()
    missing: list[str] = []
    for f in prev_files:
        if policy.can_upload(f.path)[0]:
            continue
        if not policy.can_admin_access(f.path)[0]:
            continue
        try:
            target = resolve_within(resolved_root, f.path, reject_symlinks=True)
        except (PathTraversalError, ValueError):
            continue
        if not target.exists():
            missing.append(f.path)
    return sorted(missing)


async def _has_v3_commit_or_import_history(snapshot_store: SnapshotStore) -> bool:
    """Return ``True`` if snapshot history contains any v3 Host ``commit`` or ``import`` rev."""
    offset = 0
    page_size = 200
    while True:
        page = await snapshot_store.list_snapshots(limit=page_size, offset=offset)
        entries = page.snapshots
        if any(item.kind in ("commit", "import") for item in entries):
            return True
        offset += len(entries)
        if len(entries) < page_size or (page.total is not None and offset >= page.total):
            return False


def _build_single_file_snapshot_spec(
    rel_path: str,
    candidate: Path,
    st: os.stat_result,
    *,
    max_upload_bytes: int | None = None,
) -> tuple[SnapshotFileSpec, dict[str, bytes], int]:
    """Read and split one regular file into its ``SnapshotFileSpec`` and local blob map."""
    if max_upload_bytes is not None and st.st_size > max_upload_bytes:
        raise BlobTooLargeError(
            f"File {rel_path!r} ({st.st_size} bytes) exceeds maximum allowed size "
            f"({max_upload_bytes} bytes)."
        )

    # CR-S-03 / FIX-R1-01: Stream-read large non-.mca files in 64 KiB blocks (fixed_64k)
    # directly into file_blobs without holding duplicated raw slices in RAM (16x fewer chunks).
    if not is_mca_path(rel_path) and st.st_size >= FIXED_CHUNK_THRESHOLD_BYTES:
        import blake3 as _blake3

        b3_hasher = _blake3.blake3()
        sha_hasher = hashlib.sha256()
        streamed_blobs: dict[str, bytes] = {}
        chunk_specs: list[SnapshotChunkSpec] = []
        streamed_len = 0
        block_idx = 0
        with candidate.open("rb") as handle:
            while True:
                block = handle.read(FIXED_64K_BLOCK_BYTES)
                if not block:
                    break
                streamed_len += len(block)
                if max_upload_bytes is not None and streamed_len > max_upload_bytes:
                    raise BlobTooLargeError(
                        f"File {rel_path!r} exceeds maximum allowed size "
                        f"({max_upload_bytes} bytes)."
                    )
                b3_hasher.update(block)
                sha_hasher.update(block)
                block_hash = blake3_bytes(block)
                if block_hash not in streamed_blobs:
                    streamed_blobs[block_hash] = block
                chunk_specs.append(
                    SnapshotChunkSpec(
                        slot_idx=block_idx,
                        compression_type=0,
                        timestamp_sec=0,
                        payload_size=len(block),
                        blob_hash=block_hash,
                    )
                )
                block_idx += 1

        streamed_b3 = b3_hasher.hexdigest()
        streamed_sha = sha_hasher.hexdigest()
        if streamed_len < FIXED_CHUNK_THRESHOLD_BYTES:
            whole_raw = b"".join(streamed_blobs[c.blob_hash] for c in chunk_specs)
            whole_blobs = {streamed_b3: whole_raw} if whole_raw else {}
            return (
                SnapshotFileSpec(
                    path=rel_path,
                    mode="whole",
                    size_bytes=streamed_len,
                    blake3_hex=streamed_b3,
                    sha256_hex=streamed_sha,
                    blob_hash=streamed_b3 if whole_raw else None,
                    mtime_ns=st.st_mtime_ns,
                    chunks=[],
                ),
                whole_blobs,
                streamed_len,
            )
        return (
            SnapshotFileSpec(
                path=rel_path,
                mode="fixed_64k",
                size_bytes=streamed_len,
                blake3_hex=streamed_b3,
                sha256_hex=streamed_sha,
                blob_hash=None,
                mtime_ns=st.st_mtime_ns,
                chunks=chunk_specs,
            ),
            streamed_blobs,
            streamed_len,
        )

    raw = candidate.read_bytes()
    file_len = len(raw)
    if max_upload_bytes is not None and file_len > max_upload_bytes:
        raise BlobTooLargeError(
            f"File {rel_path!r} ({file_len} bytes) exceeds maximum allowed size "
            f"({max_upload_bytes} bytes)."
        )
    file_b3 = blake3_bytes(raw)
    file_sha = sha256_bytes(raw)
    file_blobs: dict[str, bytes] = {}

    if is_mca_path(rel_path):
        try:
            split = split_mca_chunks(raw)
        except AnvilFormatError:
            split = None
        if split is not None:
            if split.is_empty:
                return (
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
                    file_blobs,
                    file_len,
                )
            file_blobs.update(split.blobs)
            return (
                SnapshotFileSpec(
                    path=rel_path,
                    mode="anvil_mca",
                    size_bytes=file_len,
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
                file_blobs,
                file_len,
            )

    if file_len >= FIXED_CHUNK_THRESHOLD_BYTES:
        fixed = split_fixed_blocks(raw, block_size=FIXED_64K_BLOCK_BYTES)
        file_blobs.update(fixed.blobs)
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
        return (
            SnapshotFileSpec(
                path=rel_path,
                mode="fixed_64k",
                size_bytes=file_len,
                blake3_hex=file_b3,
                sha256_hex=file_sha,
                blob_hash=None,
                mtime_ns=st.st_mtime_ns,
                chunks=chunk_specs,
            ),
            file_blobs,
            file_len,
        )

    if raw:
        file_blobs[file_b3] = raw
    return (
        SnapshotFileSpec(
            path=rel_path,
            mode="whole",
            size_bytes=file_len,
            blake3_hex=file_b3,
            sha256_hex=file_sha,
            blob_hash=file_b3 if raw else None,
            mtime_ns=st.st_mtime_ns,
            chunks=[],
        ),
        file_blobs,
        file_len,
    )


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
    explicit_deleted: Sequence[str] = (),
    explicit_deleted_prefixes: Sequence[str] = (),
) -> SnapshotSummary:
    """Stream files from ``world_dir`` into CAS blobs and commit an atomic admin snapshot.

    F-02 / SRV-09 / v3.1 safeguards:
    - Streams blobs file-by-file in bounded batches (slicing ``find_missing_blobs`` at
      ``MAX_BLOBS_MISSING_REQUEST``) instead of buffering the entire world in RAM.
    - Preserves all uploadable (v3-managed mutable world) entries across 1st, 2nd, and Nth
      consecutive unlocked admin snapshots even when absent from ``world_dir``.
    """
    candidates = await anyio.to_thread.run_sync(_iter_world_snapshot_candidates, world_store)

    specs: list[SnapshotFileSpec] = []
    total_raw = 0
    uploaded_bytes = 0
    batch_items: list[tuple[str, bytes, bool]] = []
    batch_bytes = 0
    seen_uploaded: set[str] = set()
    max_upload_bytes = world_store.max_upload_bytes

    async def _flush_batch() -> None:
        nonlocal uploaded_bytes, batch_items, batch_bytes
        if not batch_items:
            return
        wire = await anyio.to_thread.run_sync(encode_blob_batch, batch_items)
        put_batch: Any = snapshot_store.put_blob_batch
        if _supports_kwarg(put_batch, "bypass_semaphore"):
            res = await put_batch(_single_chunk_iter(wire), bypass_semaphore=True)
        else:
            res = await put_batch(_single_chunk_iter(wire))
        uploaded_bytes += res.wire_bytes
        batch_items = []
        batch_bytes = 0

    try:
        for rel_path, candidate, st in candidates:
            spec, file_blobs, file_len = await anyio.to_thread.run_sync(
                functools.partial(
                    _build_single_file_snapshot_spec,
                    rel_path,
                    candidate,
                    st,
                    max_upload_bytes=max_upload_bytes,
                )
            )
            specs.append(spec)
            total_raw += file_len
            unseen = [
                h for h in file_blobs if h != EMPTY_BLAKE3 and h not in seen_uploaded
            ]
            if unseen:
                for offset in range(0, len(unseen), MAX_BLOBS_MISSING_REQUEST):
                    slice_hashes = unseen[offset : offset + MAX_BLOBS_MISSING_REQUEST]
                    missing = await snapshot_store.find_missing_blobs(slice_hashes)
                    missing_set = set(missing)
                    for digest in slice_hashes:
                        if digest not in missing_set:
                            seen_uploaded.add(digest)
                    for digest in missing:
                        raw = file_blobs[digest]
                        if batch_items and (
                            len(batch_items) >= _ADMIN_SNAPSHOT_BATCH_MAX_BLOBS
                            or batch_bytes + len(raw) > _ADMIN_SNAPSHOT_BATCH_MAX_BYTES
                        ):
                            await _flush_batch()
                        batch_items.append((digest, raw, False))
                        batch_bytes += len(raw)
                        seen_uploaded.add(digest)
        await _flush_batch()

        head = await snapshot_store.head_rev()
        deleted_paths: list[str] = []
        if head > 0:
            prev_detail, _ = await snapshot_store.get_snapshot(head)
            has_v3_history = await _has_v3_commit_or_import_history(snapshot_store)
            if has_v3_history:
                # SRV-09: Once any v3 Host commit/import exists, world_dir is not a full mirror
                # of snapshots.db — never auto-delete uploadable (mutable world) paths across
                # consecutive admin triggers; only drop missing admin-managed files.
                deleted_paths = await anyio.to_thread.run_sync(
                    _missing_admin_managed_paths, world_store, prev_detail.files
                )
            else:
                # Pure disk/admin history (zero commit/import snapshots): world_dir is
                # authoritative, so record disk deletions of both uploadable and
                # admin-managed paths absent from world_dir.
                new_paths = {s.path for s in specs}
                policy = world_store.policy
                missing_admin = await anyio.to_thread.run_sync(
                    _missing_admin_managed_paths, world_store, prev_detail.files
                )
                missing_uploadable = [
                    f.path
                    for f in prev_detail.files
                    if policy.can_upload(f.path)[0] and f.path not in new_paths
                ]
                deleted_paths = sorted(set(missing_admin) | set(missing_uploadable))

        if explicit_deleted or explicit_deleted_prefixes:
            prev_paths = {f.path for f in prev_detail.files} if head > 0 else set()
            matched_explicit: set[str] = set()
            for p in explicit_deleted:
                if p in prev_paths and world_store.policy.can_admin_access(p)[0]:
                    matched_explicit.add(p)
            for raw_prefix in explicit_deleted_prefixes:
                prefix = raw_prefix.rstrip("/")
                if not prefix:
                    continue
                prefix_slash = f"{prefix}/"
                for p in prev_paths:
                    if (p == prefix or p.startswith(prefix_slash)) and (
                        world_store.policy.can_admin_access(p)[0]
                    ):
                        matched_explicit.add(p)
            deleted_paths = sorted(set(deleted_paths) | matched_explicit)
        has_admin_managed_spec = any(
            not world_store.policy.can_upload(spec.path)[0] for spec in specs
        )
        epoch = max(await session_store.get_epoch(), await snapshot_store.max_epoch())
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
            bypass_host_policy=bool(deleted_paths) or has_admin_managed_spec,
        )
    except BlobTooLargeError as exc:
        raise AdminApiError(
            status.HTTP_413_CONTENT_TOO_LARGE,
            str(exc),
            code="PAYLOAD_TOO_LARGE",
        ) from exc
    except BlobQuotaExceededError as exc:
        raise AdminApiError(
            status.HTTP_507_INSUFFICIENT_STORAGE,
            str(exc),
            code="STORAGE_QUOTA_EXCEEDED",
        ) from exc
    except SnapshotPolicyError as exc:
        raise AdminApiError(
            status.HTTP_403_FORBIDDEN,
            str(exc),
            code="POLICY_DENIED",
        ) from exc
    except SnapshotValidationError as exc:
        raise AdminApiError(
            status.HTTP_400_BAD_REQUEST,
            str(exc),
            code="VALIDATION_ERROR",
        ) from exc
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


async def _ensure_admin_mutation_session_unlocked(
    *,
    session_store: SessionStore,
    audit_log: AuditLogStore,
    action: str,
    target: str,
    client_ip: str,
    force: bool = False,
) -> dict[str, Any]:
    """Fence Admin world/snapshot mutations while an active Host holds the lease (BUG-V3-04)."""
    detail = await session_store.get_active_session_detail()
    if detail["is_locked"] and not force:
        active_host = detail.get("host_id") or "unknown"
        await _audit(
            audit_log,
            action=action,
            target=target,
            client_ip=client_ip,
            result="denied",
            detail=f"session_locked host={active_host}",
        )
        raise AdminApiError(
            status.HTTP_409_CONFLICT,
            f"Cannot perform {action} while active Host {active_host!r} holds the session lock. "
            "Release or hand off the active session first.",
            code="SESSION_LOCKED",
        )
    return detail


def _is_live_region_target(path: str) -> bool:
    try:
        norm = normalize_rel_path(path).casefold()
    except PathTraversalError:
        return False
    return norm.endswith(".mca") or norm.endswith(".mcc")


async def _commit_admin_mutation_if_enabled(
    *,
    request: Request,
    world_store: WorldStore,
    snapshot_store: SnapshotStore,
    session_store: SessionStore,
    event_bus: EventBus,
    note: str,
    session_locked: bool,
    explicit_deleted: Sequence[str] = (),
    explicit_deleted_prefixes: Sequence[str] = (),
) -> int | None:
    """Auto-commit a V3 admin snapshot after unlocked disk mutations (BUG-V3-04)."""
    if session_locked:
        return None
    ws_hub: WsHub = request.app.state.ws_hub
    summary = await _commit_admin_world_snapshot(
        request=request,
        world_store=world_store,
        snapshot_store=snapshot_store,
        session_store=session_store,
        event_bus=event_bus,
        ws_hub=ws_hub,
        note=note,
        explicit_deleted=explicit_deleted,
        explicit_deleted_prefixes=explicit_deleted_prefixes,
    )
    return summary.rev


async def _resolve_online_player_uuid(
    *,
    username: str,
    proxy: ProxyPort,
) -> str | None:
    """Resolve a player's verified UUID strictly from live Game Proxy players (SRV-05).

    Never reads Host-writable ``usercache.json`` so a compromised Host cannot poison
    ``ops.json``, ``whitelist.json``, or ``banned-players.json`` UUID mappings.
    """
    target_cf = username.casefold()
    try:
        players = await proxy.list_players()
    except ProxyError:
        players = []
    for player in players:
        if player.username.casefold() == target_cf and player.id.strip():
            try:
                return str(uuid.UUID(player.id.strip()))
            except ValueError:
                continue
    return None


def _detect_text_format(rel_path: str) -> TextFileFormat | None:
    suffix = _extension_of(rel_path)
    if suffix not in EDITABLE_TEXT_EXTENSIONS:
        return None
    return _format_for_extension(suffix)


async def _merge_snapshot_entries_into_listing(
    listing_dict: dict[str, Any],
    *,
    rel_dir: str,
    admin_files: AdminFileStore,
    snapshot_store: SnapshotStore,
) -> dict[str, Any]:
    """Merge v3 ``head_rev`` mutable snapshot entries into an Admin directory listing (F-02)."""
    try:
        detail, _ = await snapshot_store.get_snapshot(None)
    except SnapshotNotFoundError:
        return listing_dict

    prefix = f"{rel_dir}/" if rel_dir else ""
    existing_by_name: dict[str, dict[str, Any]] = {
        str(entry["name"]): entry for entry in listing_dict.get("entries", [])
    }
    policy = admin_files._policy  # noqa: SLF001

    virtual_dirs: dict[str, int] = {}
    for spec in detail.files:
        if prefix and not spec.path.startswith(prefix):
            continue
        allowed, _ = policy.can_admin_access(spec.path)
        if not allowed:
            continue
        remainder = spec.path[len(prefix) :] if prefix else spec.path
        if not remainder:
            continue
        if "/" in remainder:
            dir_name = remainder.split("/", 1)[0]
            if dir_name not in existing_by_name:
                virtual_dirs[dir_name] = max(virtual_dirs.get(dir_name, 0), spec.mtime_ns)
            continue
        if remainder in existing_by_name:
            continue
        fmt = _detect_text_format(remainder)
        editable = fmt is not None and spec.size_bytes <= MAX_INLINE_EDIT_BYTES
        existing_by_name[remainder] = {
            "name": remainder,
            "path": spec.path,
            "is_dir": False,
            "size_bytes": spec.size_bytes,
            "modified_at": _format_utc_iso(spec.mtime_ns),
            "mtime_ns": spec.mtime_ns,
            "policy": admin_files._classify_policy(spec.path),  # noqa: SLF001
            "editable": editable,
        }

    for dir_name, mtime_ns in virtual_dirs.items():
        dir_rel = f"{prefix}{dir_name}" if prefix else dir_name
        existing_by_name[dir_name] = {
            "name": dir_name,
            "path": dir_rel,
            "is_dir": True,
            "size_bytes": 0,
            "modified_at": _format_utc_iso(mtime_ns),
            "mtime_ns": mtime_ns,
            "policy": admin_files._classify_policy(dir_rel),  # noqa: SLF001
            "editable": False,
        }

    merged_entries = sorted(
        existing_by_name.values(),
        key=lambda e: (not bool(e["is_dir"]), str(e["name"]).casefold()),
    )
    listing_dict["entries"] = merged_entries
    return listing_dict


async def _subscribe_admin_events(
    session: Annotated[AdminSession, Depends(_require_admin_session)],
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
            session_id=session.jti,
            expires_at=float(session.expires_at),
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
    request: Request,
    response: Response,
    admin_auth: Annotated[AdminAuthService, Depends(_require_login_guards)],
    settings: Annotated[ServerSettings, Depends(get_settings)],
    audit_log: Annotated[AuditLogStore, Depends(get_audit_log)],
    client_ip: Annotated[str, Depends(get_client_ip)],
) -> dict[str, Any]:
    """Verify ``PEERHOST_ADMIN_KEY`` and issue an HttpOnly ``ph_admin`` cookie session."""
    # F-06 / F-14: Reject rate-limited login floods before body parse (IPv6 /64 normalized).
    allowed, retry_after = admin_auth.login_limiter.check(
        f"admin_login:{normalize_rate_limit_ip(client_ip)}"
    )
    if not allowed:
        raise AdminApiError(
            status.HTTP_429_TOO_MANY_REQUESTS,
            "Too many admin login attempts. Please wait before retrying.",
            code="RATE_LIMITED",
            headers={"Retry-After": str(retry_after)},
        )
    payload = await parse_json_model(request, AdminLoginRequest)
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
        # F-13: Do NOT write unauthenticated 401 login floods into audit_log or EventBus
        # admin SSE history (prevents ring-buffer eviction of legitimate audit events).
        failures = int(getattr(request.app.state, "admin_login_failures", 0)) + 1
        request.app.state.admin_login_failures = failures
        logger.warning(
            "Rejected unauthenticated admin login attempt from %s (total_failures=%d).",
            client_ip,
            failures,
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
    session: Annotated[AdminSession, Depends(_require_empty_or_json_mutation)],
    admin_auth: Annotated[AdminAuthService, Depends(get_admin_auth)],
    settings: Annotated[ServerSettings, Depends(get_settings)],
    event_bus: Annotated[EventBus, Depends(get_event_bus)],
    audit_log: Annotated[AuditLogStore, Depends(get_audit_log)],
    client_ip: Annotated[str, Depends(get_client_ip)],
) -> dict[str, Any]:
    """Revoke the active ``ph_admin`` session ``jti`` and clear the cookie."""
    raw_cookie = request.cookies.get(ADMIN_SESSION_COOKIE_NAME)
    admin_auth.logout(raw_cookie)
    event_bus.disconnect_session(session.jti)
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
    request: Request,
    _session: Annotated[AdminSession, Depends(_require_json_mutation)],
    ws_hub: Annotated[WsHub, Depends(get_ws_hub)],
    audit_log: Annotated[AuditLogStore, Depends(get_audit_log)],
    client_ip: Annotated[str, Depends(get_client_ip)],
) -> dict[str, Any]:
    """Trigger a coordinated zero-data-loss Host handoff as the VPS administrator."""
    payload = await parse_json_model(request, AdminHandoffRequest, allow_empty=True)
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
    settings: Annotated[ServerSettings, Depends(get_settings)],
    session_store: Annotated[SessionStore, Depends(get_session_store)],
    proxy: Annotated[ProxyPort, Depends(get_proxy)],
    event_bus: Annotated[EventBus, Depends(get_event_bus)],
    ws_hub: Annotated[WsHub, Depends(get_ws_hub)],
    audit_log: Annotated[AuditLogStore, Depends(get_audit_log)],
    client_ip: Annotated[str, Depends(get_client_ip)],
) -> dict[str, Any]:
    """Force-release the active Host Lease Lock, fence epoch, move players to limbo, kick WS."""
    payload = await parse_optional_json_model(request, AdminReleaseLockRequest)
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
            if settings.proxy_enabled:
                with contextlib.suppress(ProxyError):
                    await proxy.move_all_to_server(settings.limbo_server)
            if prev_host is not None:
                await ws_hub.release_host_slot(prev_host, prev_epoch)
                await ws_hub.disconnect_peer(
                    prev_host,
                    code=4403,
                    reason="Host lease forcefully released by administrator.",
                )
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
) -> dict[str, Any]:
    """Request an immediate snapshot from the active WS Host, or commit one when unlocked."""
    payload = await parse_optional_json_model(request, AdminTriggerSnapshotRequest)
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

    async with session_store.maintenance_lock("admin_trigger_snapshot"):
        recheck = await session_store.get_active_session_detail()
        if recheck["is_locked"]:
            raise AdminApiError(
                status.HTTP_409_CONFLICT,
                "A Host claimed the session lock; retry snapshot trigger.",
                code="HOST_LOCKED",
            )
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
    request: Request,
    _session: Annotated[AdminSession, Depends(_require_json_mutation)],
    snapshot_store: Annotated[SnapshotStore, Depends(get_snapshot_store)],
    audit_log: Annotated[AuditLogStore, Depends(get_audit_log)],
    client_ip: Annotated[str, Depends(get_client_ip)],
) -> dict[str, Any]:
    """Preview (``dry_run=true``) or reclaim unreferenced orphan CAS blobs."""
    payload = await parse_optional_json_model(request, AdminGcRequest)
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
    payload = await parse_json_model(request, AdminRollbackSnapshotRequest)
    if payload.confirm_rev != rev:
        raise AdminApiError(
            status.HTTP_400_BAD_REQUEST,
            f"Confirmation revision mismatch: expected {rev}, got {payload.confirm_rev}.",
            code="CONFIRM_REV_MISMATCH",
        )

    async with session_store.maintenance_lock("admin_rollback"):
        session_detail = await _ensure_admin_mutation_session_unlocked(
            session_store=session_store,
            audit_log=audit_log,
            action="snapshot.rollback",
            target=f"rev:{rev}",
            client_ip=client_ip,
            force=False,
        )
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
            raise AdminApiError(
                status.HTTP_400_BAD_REQUEST, str(exc), code="VALIDATION_ERROR"
            ) from exc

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
    snapshot_store: Annotated[SnapshotStore, Depends(get_snapshot_store)],
    path: Annotated[str, Query()] = "",
) -> dict[str, Any]:
    """List directory entries beneath ``world_dir`` merged with v3 ``head_rev`` snapshot files."""
    rel_dir = ""
    if path.strip():
        try:
            rel_dir = normalize_rel_path(path)
        except PathTraversalError as exc:
            raise AdminApiError(
                status.HTTP_400_BAD_REQUEST, str(exc), code="INVALID_PATH"
            ) from exc
    try:
        listing = await anyio.to_thread.run_sync(admin_files.list_directory, path)
        result = listing.to_dict()
    except AdminFileNotFoundError as exc:
        # F-02: Directory may exist only in v3 snapshots.db (not materialized in world_dir).
        if not rel_dir:
            _raise_from_admin_file_error(exc)
        allowed, reason = admin_files._policy.can_admin_access(rel_dir)  # noqa: SLF001
        if not allowed:
            raise AdminApiError(
                status.HTTP_403_FORBIDDEN,
                reason or "Access denied.",
                code="POLICY_DENIED",
            ) from exc
        parent = rel_dir.rsplit("/", 1)[0] if "/" in rel_dir else ""
        root_listing = await anyio.to_thread.run_sync(admin_files.list_directory, "")
        synthetic: dict[str, Any] = {
            "path": rel_dir,
            "parent": parent,
            "entries": [],
            "world_bytes": root_listing.world_bytes,
            "world_files": root_listing.world_files,
            "max_world_bytes": root_listing.max_world_bytes,
            "max_world_files": root_listing.max_world_files,
            "active_host_locked": root_listing.active_host_locked,
        }
        merged = await _merge_snapshot_entries_into_listing(
            synthetic,
            rel_dir=rel_dir,
            admin_files=admin_files,
            snapshot_store=snapshot_store,
        )
        if not merged["entries"]:
            _raise_from_admin_file_error(exc)
        return merged
    except AdminFileError as exc:
        _raise_from_admin_file_error(exc)

    return await _merge_snapshot_entries_into_listing(
        result,
        rel_dir=rel_dir,
        admin_files=admin_files,
        snapshot_store=snapshot_store,
    )


@router.get(f"{ROUTE_ADMIN_API_PREFIX}/files/content", status_code=status.HTTP_200_OK)
async def admin_get_file_content(
    path: Annotated[str, Query(min_length=1)],
    _session: Annotated[AdminSession, Depends(_require_admin_session)],
    admin_files: Annotated[AdminFileStore, Depends(get_admin_files)],
    snapshot_store: Annotated[SnapshotStore, Depends(get_snapshot_store)],
) -> dict[str, Any]:
    """Read an allowlisted UTF-8 text file (``<= 2 MiB``) from ``world_dir`` or v3 ``head_rev``."""
    try:
        content = await anyio.to_thread.run_sync(admin_files.read_text_file, path)
    except AdminFileNotFoundError as exc:
        # F-02: Fallback to v3 head_rev snapshot when mutable file is not materialized in world_dir.
        try:
            norm = normalize_rel_path(path)
        except PathTraversalError:
            _raise_from_admin_file_error(exc)
        allowed, reason = admin_files._policy.can_admin_access(norm)  # noqa: SLF001
        if not allowed:
            raise AdminApiError(
                status.HTTP_403_FORBIDDEN, reason or "Access denied.", code="POLICY_DENIED"
            ) from exc
        fmt = _detect_text_format(norm)
        if fmt is None:
            raise AdminApiError(
                status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
                f"File '{norm}' is not an inline-editable text format.",
                code="UNSUPPORTED_FILE_TYPE",
            ) from exc
        try:
            snap_res = await snapshot_store.read_snapshot_file_bytes(
                norm, max_bytes=MAX_INLINE_EDIT_BYTES
            )
        except BlobTooLargeError as size_exc:
            raise AdminApiError(
                status.HTTP_413_CONTENT_TOO_LARGE, str(size_exc), code="PAYLOAD_TOO_LARGE"
            ) from size_exc
        except (BlobHashMismatchError, BlobNotFoundError, SnapshotValidationError) as snap_exc:
            raise AdminApiError(
                status.HTTP_500_INTERNAL_SERVER_ERROR, str(snap_exc), code="INTEGRITY_ERROR"
            ) from snap_exc
        if snap_res is None:
            _raise_from_admin_file_error(exc)
        raw, spec = snap_res
        try:
            text = raw.decode("utf-8")
        except UnicodeDecodeError as dec_exc:
            raise AdminApiError(
                status.HTTP_415_UNSUPPORTED_MEDIA_TYPE,
                f"File '{norm}' is not valid UTF-8 text.",
                code="UNSUPPORTED_FILE_TYPE",
            ) from dec_exc
        return {
            "path": norm,
            "content": text,
            "size_bytes": len(raw),
            "mtime_ns": spec.mtime_ns,
            "mtime_ns_str": str(spec.mtime_ns),
            "encoding": "utf-8",
            "policy": admin_files._classify_policy(norm),  # noqa: SLF001
            "format": fmt,
        }
    except AdminFileError as exc:
        _raise_from_admin_file_error(exc)
    body = content.to_dict()
    body["mtime_ns_str"] = str(content.mtime_ns)
    return body


@router.put(f"{ROUTE_ADMIN_API_PREFIX}/files/content", status_code=status.HTTP_200_OK)
async def admin_save_file_content(
    request: Request,
    _session: Annotated[AdminSession, Depends(_require_json_mutation)],
    admin_files: Annotated[AdminFileStore, Depends(get_admin_files)],
    session_store: Annotated[SessionStore, Depends(get_session_store)],
    snapshot_store: Annotated[SnapshotStore, Depends(get_snapshot_store)],
    world_store: Annotated[WorldStore, Depends(get_world_store)],
    event_bus: Annotated[EventBus, Depends(get_event_bus)],
    audit_log: Annotated[AuditLogStore, Depends(get_audit_log)],
    client_ip: Annotated[str, Depends(get_client_ip)],
) -> dict[str, Any]:
    """Validate and atomically save an inline UTF-8 text file (blocks ``rcon.password``)."""
    payload = await parse_json_model(request, AdminSaveFileContentRequest)
    async with session_store.maintenance_lock("admin_file_write"):
        session_detail = await session_store.get_active_session_detail()
        if (
            session_detail["is_locked"]
            and not payload.force
            and not _is_live_region_target(payload.path)
        ):
            await _ensure_admin_mutation_session_unlocked(
                session_store=session_store,
                audit_log=audit_log,
                action="file.write",
                target=payload.path,
                client_ip=client_ip,
                force=False,
            )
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
        committed_rev = await _commit_admin_mutation_if_enabled(
            request=request,
            world_store=world_store,
            snapshot_store=snapshot_store,
            session_store=session_store,
            event_bus=event_bus,
            note=f"Admin file write: {res.path}",
            session_locked=bool(session_detail["is_locked"]),
        )
    _publish_resync_required(request, event_bus, reason="admin_file_write", target=res.path)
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
        "rev": committed_rev,
    }


@router.post(f"{ROUTE_ADMIN_API_PREFIX}/files/mkdir", status_code=status.HTTP_201_CREATED)
async def admin_mkdir(
    request: Request,
    _session: Annotated[AdminSession, Depends(_require_json_mutation)],
    admin_files: Annotated[AdminFileStore, Depends(get_admin_files)],
    session_store: Annotated[SessionStore, Depends(get_session_store)],
    world_store: Annotated[WorldStore, Depends(get_world_store)],
    event_bus: Annotated[EventBus, Depends(get_event_bus)],
    audit_log: Annotated[AuditLogStore, Depends(get_audit_log)],
    client_ip: Annotated[str, Depends(get_client_ip)],
) -> dict[str, str]:
    """Create a directory inside ``world_dir`` after containment and symlink checks."""
    payload = await parse_json_model(request, AdminMkdirRequest)
    async with session_store.maintenance_lock("admin_file_mkdir"):
        await _ensure_admin_mutation_session_unlocked(
            session_store=session_store,
            audit_log=audit_log,
            action="file.mkdir",
            target=payload.path,
            client_ip=client_ip,
            force=False,
        )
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
    _publish_resync_required(request, event_bus, reason="admin_file_mkdir", target=created)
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
    request: Request,
    _session: Annotated[AdminSession, Depends(_require_json_mutation)],
    admin_files: Annotated[AdminFileStore, Depends(get_admin_files)],
    session_store: Annotated[SessionStore, Depends(get_session_store)],
    snapshot_store: Annotated[SnapshotStore, Depends(get_snapshot_store)],
    world_store: Annotated[WorldStore, Depends(get_world_store)],
    event_bus: Annotated[EventBus, Depends(get_event_bus)],
    audit_log: Annotated[AuditLogStore, Depends(get_audit_log)],
    client_ip: Annotated[str, Depends(get_client_ip)],
) -> dict[str, str]:
    """Rename a file or directory enforcing hard-deny & executable policy on both ends."""
    payload = await parse_json_model(request, AdminRenameOrMoveRequest)
    async with session_store.maintenance_lock("admin_file_rename"):
        session_detail = await session_store.get_active_session_detail()
        if (
            session_detail["is_locked"]
            and not payload.force
            and not _is_live_region_target(payload.source)
            and not _is_live_region_target(payload.destination)
        ):
            await _ensure_admin_mutation_session_unlocked(
                session_store=session_store,
                audit_log=audit_log,
                action="file.rename",
                target=payload.source,
                client_ip=client_ip,
                force=False,
            )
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
        await _commit_admin_mutation_if_enabled(
            request=request,
            world_store=world_store,
            snapshot_store=snapshot_store,
            session_store=session_store,
            event_bus=event_bus,
            note=f"Admin file rename: {src} -> {dst}",
            session_locked=bool(session_detail["is_locked"]),
            explicit_deleted_prefixes=(src,),
        )
    _publish_resync_required(request, event_bus, reason="admin_file_rename", target=dst)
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
    request: Request,
    _session: Annotated[AdminSession, Depends(_require_json_mutation)],
    admin_files: Annotated[AdminFileStore, Depends(get_admin_files)],
    session_store: Annotated[SessionStore, Depends(get_session_store)],
    snapshot_store: Annotated[SnapshotStore, Depends(get_snapshot_store)],
    world_store: Annotated[WorldStore, Depends(get_world_store)],
    event_bus: Annotated[EventBus, Depends(get_event_bus)],
    audit_log: Annotated[AuditLogStore, Depends(get_audit_log)],
    client_ip: Annotated[str, Depends(get_client_ip)],
) -> dict[str, str]:
    """Move a file or directory enforcing hard-deny & executable policy on both ends."""
    payload = await parse_json_model(request, AdminRenameOrMoveRequest)
    async with session_store.maintenance_lock("admin_file_move"):
        session_detail = await session_store.get_active_session_detail()
        if (
            session_detail["is_locked"]
            and not payload.force
            and not _is_live_region_target(payload.source)
            and not _is_live_region_target(payload.destination)
        ):
            await _ensure_admin_mutation_session_unlocked(
                session_store=session_store,
                audit_log=audit_log,
                action="file.move",
                target=payload.source,
                client_ip=client_ip,
                force=False,
            )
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
        await _commit_admin_mutation_if_enabled(
            request=request,
            world_store=world_store,
            snapshot_store=snapshot_store,
            session_store=session_store,
            event_bus=event_bus,
            note=f"Admin file move: {src} -> {dst}",
            session_locked=bool(session_detail["is_locked"]),
            explicit_deleted_prefixes=(src,),
        )
    _publish_resync_required(request, event_bus, reason="admin_file_move", target=dst)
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
    request: Request,
    path: Annotated[str, Query()],
    _session: Annotated[AdminSession, Depends(_require_empty_or_json_mutation)],
    admin_files: Annotated[AdminFileStore, Depends(get_admin_files)],
    session_store: Annotated[SessionStore, Depends(get_session_store)],
    snapshot_store: Annotated[SnapshotStore, Depends(get_snapshot_store)],
    world_store: Annotated[WorldStore, Depends(get_world_store)],
    event_bus: Annotated[EventBus, Depends(get_event_bus)],
    audit_log: Annotated[AuditLogStore, Depends(get_audit_log)],
    client_ip: Annotated[str, Depends(get_client_ip)],
    recursive: Annotated[bool, Query()] = False,
    force: Annotated[bool, Query()] = False,
) -> dict[str, Any]:
    """Safely delete a file or pre-walked directory subtree (never deletes world root)."""
    async with session_store.maintenance_lock("admin_file_delete"):
        session_detail = await session_store.get_active_session_detail()
        if (
            session_detail["is_locked"]
            and not force
            and not _is_live_region_target(path)
        ):
            await _ensure_admin_mutation_session_unlocked(
                session_store=session_store,
                audit_log=audit_log,
                action="file.delete",
                target=path,
                client_ip=client_ip,
                force=False,
            )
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
        await _commit_admin_mutation_if_enabled(
            request=request,
            world_store=world_store,
            snapshot_store=snapshot_store,
            session_store=session_store,
            event_bus=event_bus,
            note=f"Admin file delete: {res.deleted}",
            session_locked=bool(session_detail["is_locked"]),
            explicit_deleted=() if recursive else (res.deleted,),
            explicit_deleted_prefixes=(res.deleted,) if recursive else (),
        )
    _publish_resync_required(request, event_bus, reason="admin_file_delete", target=res.deleted)
    await _audit(
        audit_log,
        action="file.delete",
        target=res.deleted,
        client_ip=client_ip,
        result="ok",
        detail=f"count={res.count} recursive={recursive}",
    )
    return {"deleted": res.deleted, "count": res.count}


async def _iter_request_stream_bounded(
    request: Request,
    *,
    idle_timeout_seconds: float | None = None,
    total_timeout_seconds: float | None = None,
) -> AsyncIterator[bytes]:
    """Stream ``request.stream()`` enforcing per-chunk idle and total duration deadlines."""
    idle_limit = (
        _ADMIN_UPLOAD_CHUNK_IDLE_TIMEOUT_SECONDS
        if idle_timeout_seconds is None
        else idle_timeout_seconds
    )
    total_limit = (
        _ADMIN_UPLOAD_TOTAL_TIMEOUT_SECONDS
        if total_timeout_seconds is None
        else total_timeout_seconds
    )
    deadline = time.monotonic() + total_limit
    stream_iter = request.stream().__aiter__()
    try:
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise AdminApiError(
                    status.HTTP_408_REQUEST_TIMEOUT,
                    "Upload timed out before completion.",
                    code="REQUEST_TIMEOUT",
                )
            wait_limit = min(idle_limit, remaining)
            try:
                chunk = await asyncio.wait_for(stream_iter.__anext__(), timeout=wait_limit)
            except StopAsyncIteration:
                break
            except TimeoutError as exc:
                raise AdminApiError(
                    status.HTTP_408_REQUEST_TIMEOUT,
                    "Upload timed out while waiting for request body data.",
                    code="REQUEST_TIMEOUT",
                ) from exc
            yield chunk
    finally:
        aclose = getattr(stream_iter, "aclose", None)
        if callable(aclose):
            with contextlib.suppress(Exception):
                await aclose()


@router.get(f"{ROUTE_ADMIN_API_PREFIX}/files/download", status_code=status.HTTP_200_OK)
async def admin_download_file(
    path: Annotated[str, Query(min_length=1)],
    _session: Annotated[AdminSession, Depends(_require_admin_session)],
    admin_files: Annotated[AdminFileStore, Depends(get_admin_files)],
    snapshot_store: Annotated[SnapshotStore, Depends(get_snapshot_store)],
) -> StreamingResponse:
    """Download a regular file from ``world_dir`` (or fallback to v3 ``head_rev`` snapshot)."""
    try:
        handle, normalized, size, _mtime_ns = await anyio.to_thread.run_sync(
            admin_files.open_download_file, path
        )
    except AdminFileNotFoundError as exc:
        try:
            norm = normalize_rel_path(path)
        except PathTraversalError:
            _raise_from_admin_file_error(exc)
        allowed, reason = admin_files._policy.can_admin_access(norm)  # noqa: SLF001
        if not allowed:
            raise AdminApiError(
                status.HTTP_403_FORBIDDEN, reason or "Access denied.", code="POLICY_DENIED"
            ) from exc
        stream_fn = getattr(snapshot_store, "stream_snapshot_file_chunks", None)
        if callable(stream_fn):
            iterator: AsyncIterator[bytes] = stream_fn(norm)
            try:
                first_chunk: bytes | None = await iterator.__anext__()
            except StopAsyncIteration:
                first_chunk = None
            except (FileNotFoundError, SnapshotNotFoundError):
                aclose = getattr(iterator, "aclose", None)
                if callable(aclose):
                    with contextlib.suppress(Exception):
                        await aclose()
                _raise_from_admin_file_error(exc)
            except (
                BlobHashMismatchError,
                BlobNotFoundError,
                BlobTooLargeError,
                InvalidBlobHashError,
                SnapshotValidationError,
            ) as snap_exc:
                aclose = getattr(iterator, "aclose", None)
                if callable(aclose):
                    with contextlib.suppress(Exception):
                        await aclose()
                raise AdminApiError(
                    status.HTTP_500_INTERNAL_SERVER_ERROR, str(snap_exc), code="INTEGRITY_ERROR"
                ) from snap_exc
            except BaseException:
                aclose = getattr(iterator, "aclose", None)
                if callable(aclose):
                    with contextlib.suppress(Exception):
                        await aclose()
                raise
            return StreamingResponse(
                prepend_first_chunk(first_chunk, iterator),
                media_type="application/octet-stream",
                headers={
                    "Content-Disposition": _format_content_disposition(norm),
                    "X-Content-Type-Options": "nosniff",
                },
            )
        try:
            snap_res = await snapshot_store.read_snapshot_file_bytes(norm)
        except (
            BlobHashMismatchError,
            BlobNotFoundError,
            BlobTooLargeError,
            InvalidBlobHashError,
            SnapshotValidationError,
        ) as snap_exc:
            raise AdminApiError(
                status.HTTP_500_INTERNAL_SERVER_ERROR, str(snap_exc), code="INTEGRITY_ERROR"
            ) from snap_exc
        if snap_res is None:
            _raise_from_admin_file_error(exc)
        raw, _spec = snap_res
        return StreamingResponse(
            iter_binary_io_chunks(io.BytesIO(raw)),
            media_type="application/octet-stream",
            headers={
                "Content-Length": str(len(raw)),
                "Content-Disposition": _format_content_disposition(norm),
                "X-Content-Type-Options": "nosniff",
            },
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
    request: Request,
    _session: Annotated[AdminSession, Depends(_require_json_mutation)],
    admin_files: Annotated[AdminFileStore, Depends(get_admin_files)],
    session_store: Annotated[SessionStore, Depends(get_session_store)],
    audit_log: Annotated[AuditLogStore, Depends(get_audit_log)],
    client_ip: Annotated[str, Depends(get_client_ip)],
) -> dict[str, Any]:
    """Initialize a chunked ``application/octet-stream`` upload session."""
    payload = await parse_json_model(request, AdminUploadInitRequest)
    session_detail = await session_store.get_active_session_detail()
    if (
        session_detail["is_locked"]
        and not payload.force
        and not _is_live_region_target(payload.path)
    ):
        await _ensure_admin_mutation_session_unlocked(
            session_store=session_store,
            audit_log=audit_log,
            action="file.upload_init",
            target=payload.path,
            client_ip=client_ip,
            force=False,
        )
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
    async for part in _iter_request_stream_bounded(request):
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
    request: Request,
    _session: Annotated[AdminSession, Depends(_require_json_mutation)],
    admin_files: Annotated[AdminFileStore, Depends(get_admin_files)],
    session_store: Annotated[SessionStore, Depends(get_session_store)],
    snapshot_store: Annotated[SnapshotStore, Depends(get_snapshot_store)],
    world_store: Annotated[WorldStore, Depends(get_world_store)],
    event_bus: Annotated[EventBus, Depends(get_event_bus)],
    audit_log: Annotated[AuditLogStore, Depends(get_audit_log)],
    client_ip: Annotated[str, Depends(get_client_ip)],
) -> dict[str, Any]:
    """Assemble and atomically commit a pending chunked upload session."""
    payload = await parse_json_model(request, AdminUploadCompleteRequest)
    async with session_store.maintenance_lock("admin_file_upload"):
        session_detail = await session_store.get_active_session_detail()
        try:
            staged_target, staged_force = await anyio.to_thread.run_sync(
                admin_files.peek_upload_session,
                payload.upload_id,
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

        if (
            session_detail["is_locked"]
            and not staged_force
            and not _is_live_region_target(staged_target)
        ):
            await _ensure_admin_mutation_session_unlocked(
                session_store=session_store,
                audit_log=audit_log,
                action="file.upload_complete",
                target=staged_target,
                client_ip=client_ip,
                force=False,
            )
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
        committed_rev = await _commit_admin_mutation_if_enabled(
            request=request,
            world_store=world_store,
            snapshot_store=snapshot_store,
            session_store=session_store,
            event_bus=event_bus,
            note=f"Admin file upload: {res.path}",
            session_locked=bool(session_detail["is_locked"]),
        )
    _publish_resync_required(request, event_bus, reason="admin_file_upload", target=res.path)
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
        "rev": committed_rev,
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
    session_store: Annotated[SessionStore, Depends(get_session_store)],
    snapshot_store: Annotated[SnapshotStore, Depends(get_snapshot_store)],
    world_store: Annotated[WorldStore, Depends(get_world_store)],
    event_bus: Annotated[EventBus, Depends(get_event_bus)],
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
            async for chunk in _iter_request_stream_bounded(request):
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

        async with session_store.maintenance_lock("admin_addon_upload"):
            session_detail = await _ensure_admin_mutation_session_unlocked(
                session_store=session_store,
                audit_log=audit_log,
                action="addon.upload",
                target=f"{valid_kind}/{decoded_name}",
                client_ip=client_ip,
                force=False,
            )
            item = await anyio.to_thread.run_sync(_commit_jar)
            world_store.invalidate_manifest_cache()
            committed_rev = await _commit_admin_mutation_if_enabled(
                request=request,
                world_store=world_store,
                snapshot_store=snapshot_store,
                session_store=session_store,
                event_bus=event_bus,
                note=f"Admin addon upload: {valid_kind}/{item.filename}",
                session_locked=bool(session_detail["is_locked"]),
            )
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

    _publish_resync_required(
        request, event_bus, reason="admin_addon_upload", target=f"{valid_kind}/{item.filename}"
    )
    await _audit(
        audit_log,
        action="addon.upload",
        target=f"{valid_kind}/{item.filename}",
        client_ip=client_ip,
        result="ok",
        detail=f"loader={item.metadata.loader} bytes={item.size_bytes}",
    )
    return {"item": item.to_dict(), "rev": committed_rev}


@router.patch(
    f"{ROUTE_ADMIN_API_PREFIX}/addons/{{kind}}/{{name}}/toggle",
    status_code=status.HTTP_200_OK,
)
async def admin_toggle_addon(
    kind: str,
    name: str,
    request: Request,
    _session: Annotated[AdminSession, Depends(_require_json_mutation)],
    admin_files: Annotated[AdminFileStore, Depends(get_admin_files)],
    session_store: Annotated[SessionStore, Depends(get_session_store)],
    snapshot_store: Annotated[SnapshotStore, Depends(get_snapshot_store)],
    world_store: Annotated[WorldStore, Depends(get_world_store)],
    event_bus: Annotated[EventBus, Depends(get_event_bus)],
    audit_log: Annotated[AuditLogStore, Depends(get_audit_log)],
    client_ip: Annotated[str, Depends(get_client_ip)],
) -> dict[str, Any]:
    """Toggle an addon between ``.jar`` and ``.jar.disabled`` (``409`` on collision)."""
    payload = await parse_optional_json_model(request, AdminToggleAddonRequest)
    valid_kind = _parse_addon_kind(kind)
    desired = payload.enabled if payload is not None else None
    async with session_store.maintenance_lock("admin_addon_toggle"):
        session_detail = await _ensure_admin_mutation_session_unlocked(
            session_store=session_store,
            audit_log=audit_log,
            action="addon.toggle",
            target=f"{valid_kind}/{name}",
            client_ip=client_ip,
            force=False,
        )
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
        committed_rev = await _commit_admin_mutation_if_enabled(
            request=request,
            world_store=world_store,
            snapshot_store=snapshot_store,
            session_store=session_store,
            event_bus=event_bus,
            note=f"Admin addon toggle: {valid_kind}/{item.filename}",
            session_locked=bool(session_detail["is_locked"]),
        )
    _publish_resync_required(
        request, event_bus, reason="admin_addon_toggle", target=f"{valid_kind}/{item.filename}"
    )
    await _audit(
        audit_log,
        action="addon.toggle",
        target=f"{valid_kind}/{item.filename}",
        client_ip=client_ip,
        result="ok",
        detail=f"enabled={item.enabled}",
    )
    return {"item": item.to_dict(), "rev": committed_rev}


@router.delete(f"{ROUTE_ADMIN_API_PREFIX}/addons/{{kind}}/{{name}}", status_code=status.HTTP_200_OK)
async def admin_delete_addon(
    kind: str,
    name: str,
    request: Request,
    _session: Annotated[AdminSession, Depends(_require_empty_or_json_mutation)],
    admin_files: Annotated[AdminFileStore, Depends(get_admin_files)],
    session_store: Annotated[SessionStore, Depends(get_session_store)],
    snapshot_store: Annotated[SnapshotStore, Depends(get_snapshot_store)],
    world_store: Annotated[WorldStore, Depends(get_world_store)],
    event_bus: Annotated[EventBus, Depends(get_event_bus)],
    audit_log: Annotated[AuditLogStore, Depends(get_audit_log)],
    client_ip: Annotated[str, Depends(get_client_ip)],
) -> dict[str, Any]:
    """Delete a direct ``.jar`` or ``.jar.disabled`` addon file."""
    valid_kind = _parse_addon_kind(kind)
    async with session_store.maintenance_lock("admin_addon_delete"):
        session_detail = await _ensure_admin_mutation_session_unlocked(
            session_store=session_store,
            audit_log=audit_log,
            action="addon.delete",
            target=f"{valid_kind}/{name}",
            client_ip=client_ip,
            force=False,
        )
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
        committed_rev = await _commit_admin_mutation_if_enabled(
            request=request,
            world_store=world_store,
            snapshot_store=snapshot_store,
            session_store=session_store,
            event_bus=event_bus,
            note=f"Admin addon delete: {valid_kind}/{deleted}",
            session_locked=bool(session_detail["is_locked"]),
        )
    _publish_resync_required(
        request, event_bus, reason="admin_addon_delete", target=f"{valid_kind}/{deleted}"
    )
    await _audit(
        audit_log,
        action="addon.delete",
        target=f"{valid_kind}/{deleted}",
        client_ip=client_ip,
        result="ok",
    )
    return {"deleted": deleted, "rev": committed_rev}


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
                    "in_limbo": (
                        bool(p.server) and p.server.casefold() == ps.limbo_server.casefold()
                    ),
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
    request: Request,
    _session: Annotated[AdminSession, Depends(_require_json_mutation)],
    settings: Annotated[ServerSettings, Depends(get_settings)],
    proxy: Annotated[ProxyPort, Depends(get_proxy)],
    audit_log: Annotated[AuditLogStore, Depends(get_audit_log)],
    client_ip: Annotated[str, Depends(get_client_ip)],
) -> dict[str, Any]:
    """Transfer a live connected player to the fallback Limbo server via Game Proxy."""
    payload = await parse_optional_json_model(request, AdminLivePlayerActionRequest)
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
    request: Request,
    _session: Annotated[AdminSession, Depends(_require_json_mutation)],
    proxy: Annotated[ProxyPort, Depends(get_proxy)],
    audit_log: Annotated[AuditLogStore, Depends(get_audit_log)],
    client_ip: Annotated[str, Depends(get_client_ip)],
) -> dict[str, Any]:
    """Disconnect a live connected player via Game Proxy ``disconnect_player``."""
    payload = await parse_optional_json_model(request, AdminLivePlayerActionRequest)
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
    request: Request,
    _session: Annotated[AdminSession, Depends(_require_json_mutation)],
    settings: Annotated[ServerSettings, Depends(get_settings)],
    proxy: Annotated[ProxyPort, Depends(get_proxy)],
    admin_files: Annotated[AdminFileStore, Depends(get_admin_files)],
    session_store: Annotated[SessionStore, Depends(get_session_store)],
    snapshot_store: Annotated[SnapshotStore, Depends(get_snapshot_store)],
    world_store: Annotated[WorldStore, Depends(get_world_store)],
    event_bus: Annotated[EventBus, Depends(get_event_bus)],
    audit_log: Annotated[AuditLogStore, Depends(get_audit_log)],
    client_ip: Annotated[str, Depends(get_client_ip)],
) -> dict[str, Any]:
    """Validate and add/update one entry in a Minecraft player list."""
    raw_body = await parse_json_dict(request)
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
    allow_offline_flag = bool(entry_dict.pop("allow_offline_uuid", False))
    target_label = str(entry_dict.get("name") or entry_dict.get("ip") or "")

    # SRV-05: Resolve verified online UUIDv4 strictly from the live Game Proxy; never
    # trust Host-writable usercache.json for ops, whitelist, or banned-players.
    if typed_name in ("whitelist", "ops", "banned-players") and not str(
        entry_dict.get("uuid") or ""
    ).strip():
        resolved_uuid = await _resolve_online_player_uuid(
            username=target_label,
            proxy=proxy,
        )
        if resolved_uuid is not None:
            entry_dict["uuid"] = resolved_uuid

    allow_offline_uuid = (not settings.proxy_enabled) or allow_offline_flag
    async with session_store.maintenance_lock("admin_player_list_add"):
        session_detail = await session_store.get_active_session_detail()
        try:
            updated = await anyio.to_thread.run_sync(
                lambda: admin_files.add_player_list_entry(
                    typed_name,
                    entry_dict,
                    allow_offline_uuid=allow_offline_uuid,
                )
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
            if exc.code == "UUID_REQUIRED":
                raise AdminApiError(
                    status.HTTP_400_BAD_REQUEST,
                    (
                        "Player is currently offline on the Game Proxy; supply the verified "
                        "Mojang UUID explicitly (Host-writable usercache.json is not trusted "
                        "for ops, whitelist, or banned-players), or set allow_offline_uuid=true "
                        "for offline-mode servers."
                    ),
                    code="UUID_REQUIRED",
                ) from exc
            _raise_from_admin_file_error(exc)

        world_store.invalidate_manifest_cache()
        await _commit_admin_mutation_if_enabled(
            request=request,
            world_store=world_store,
            snapshot_store=snapshot_store,
            session_store=session_store,
            event_bus=event_bus,
            note=f"Admin player list add: {typed_name}:{target_label}",
            session_locked=bool(session_detail["is_locked"]),
        )
    _publish_resync_required(
        request, event_bus, reason="admin_player_list_add", target=f"{typed_name}:{target_label}"
    )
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
    request: Request,
    target: Annotated[str, Query(min_length=1, max_length=128)],
    _session: Annotated[AdminSession, Depends(_require_empty_or_json_mutation)],
    admin_files: Annotated[AdminFileStore, Depends(get_admin_files)],
    session_store: Annotated[SessionStore, Depends(get_session_store)],
    snapshot_store: Annotated[SnapshotStore, Depends(get_snapshot_store)],
    world_store: Annotated[WorldStore, Depends(get_world_store)],
    event_bus: Annotated[EventBus, Depends(get_event_bus)],
    audit_log: Annotated[AuditLogStore, Depends(get_audit_log)],
    client_ip: Annotated[str, Depends(get_client_ip)],
) -> dict[str, Any]:
    """Delete a player list entry via ``?target=`` so CIDR slashes (``10.0.0.0/8``) stay safe."""
    typed_name = _parse_player_list_name(list_name)
    async with session_store.maintenance_lock("admin_player_list_remove"):
        session_detail = await session_store.get_active_session_detail()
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
        await _commit_admin_mutation_if_enabled(
            request=request,
            world_store=world_store,
            snapshot_store=snapshot_store,
            session_store=session_store,
            event_bus=event_bus,
            note=f"Admin player list remove: {typed_name}:{target}",
            session_locked=bool(session_detail["is_locked"]),
        )
    _publish_resync_required(
        request, event_bus, reason="admin_player_list_remove", target=f"{typed_name}:{target}"
    )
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
    request: Request,
    _session: Annotated[AdminSession, Depends(_require_json_mutation)],
    settings: Annotated[ServerSettings, Depends(get_settings)],
    session_store: Annotated[SessionStore, Depends(get_session_store)],
    world_store: Annotated[WorldStore, Depends(get_world_store)],
    snapshot_store: Annotated[SnapshotStore, Depends(get_snapshot_store)],
    admin_files: Annotated[AdminFileStore, Depends(get_admin_files)],
    event_bus: Annotated[EventBus, Depends(get_event_bus)],
    audit_log: Annotated[AuditLogStore, Depends(get_audit_log)],
    client_ip: Annotated[str, Depends(get_client_ip)],
) -> dict[str, Any]:
    """Validate, apply, and persist strictly allowlisted non-secret settings overrides."""
    payload = await parse_json_model(request, AdminSettingsPatchRequest)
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
    _publish_resync_required(
        request, event_bus, reason="admin_settings_update", target=changed_keys
    )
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
    request: Request,
    _session: Annotated[AdminSession, Depends(_require_json_mutation)],
    session_store: Annotated[SessionStore, Depends(get_session_store)],
    ws_hub: Annotated[WsHub, Depends(get_ws_hub)],
    console_limiter: Annotated[RateLimiter, Depends(get_console_rate_limiter)],
    audit_log: Annotated[AuditLogStore, Depends(get_audit_log)],
    client_ip: Annotated[str, Depends(get_client_ip)],
) -> dict[str, Any]:
    """Relay a validated single-line console command (``<= 512 B``, 15/60s) to the active Host."""
    allowed, retry_after = console_limiter.allow(
        f"admin_console:{normalize_rate_limit_ip(client_ip)}"
    )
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
    payload = await parse_json_model(request, AdminConsoleCommandRequest)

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
# 9b. Per-peer RBAC token management (F-01) & loopback frps hook (F-10)
# ---------------------------------------------------------------------------


class AdminCreatePeerRequest(BaseModel):
    """Payload for ``POST /admin/api/peers``."""

    model_config = ConfigDict(extra="forbid")

    peer_id: str = Field(..., min_length=1, max_length=128)
    role: PeerRole = "participant"
    display_name: str = Field(default="", max_length=128)


@router.get(f"{ROUTE_ADMIN_API_PREFIX}/peers", status_code=status.HTTP_200_OK)
async def admin_list_peers(
    _session: Annotated[AdminSession, Depends(_require_admin_session)],
    peer_registry: Annotated[PeerRegistryStore, Depends(get_peer_registry)],
) -> dict[str, Any]:
    """List registered per-peer RBAC tokens (metadata only; never returns secrets/hashes)."""
    peers = await peer_registry.list_peers()
    return {"peers": [p.to_dict() for p in peers]}


@router.post(f"{ROUTE_ADMIN_API_PREFIX}/peers", status_code=status.HTTP_201_CREATED)
async def admin_create_peer(
    request: Request,
    _session: Annotated[AdminSession, Depends(_require_json_mutation)],
    peer_registry: Annotated[PeerRegistryStore, Depends(get_peer_registry)],
    ws_hub: Annotated[WsHub, Depends(get_ws_hub)],
    audit_log: Annotated[AuditLogStore, Depends(get_audit_log)],
    client_ip: Annotated[str, Depends(get_client_ip)],
) -> dict[str, Any]:
    """Issue a new per-peer ``phk_<peer_id>.<secret>`` credential (shown once)."""
    payload = await parse_json_model(request, AdminCreatePeerRequest)
    try:
        record, raw_token = await peer_registry.issue_peer(
            payload.peer_id,
            role=payload.role,
            display_name=payload.display_name,
        )
    except PeerExistsError as exc:
        raise AdminApiError(status.HTTP_409_CONFLICT, str(exc), code="PEER_EXISTS") from exc
    except PeerValidationError as exc:
        raise AdminApiError(status.HTTP_400_BAD_REQUEST, str(exc), code="VALIDATION_ERROR") from exc

    ws_hub.register_known_peer(record.peer_id)
    await _audit(
        audit_log,
        action="peer.create",
        target=record.peer_id,
        client_ip=client_ip,
        result="ok",
        detail=f"role={record.role}",
    )
    return {"peer": record.to_dict(), "token": raw_token}


async def _fence_peer_connections(
    *,
    peer_id: str,
    reason: str,
    ws_close_reason: str,
    request: Request,
    settings: ServerSettings,
    session_store: SessionStore,
    proxy: ProxyPort,
    event_bus: EventBus,
    ws_hub: WsHub,
) -> tuple[bool, bool, int]:
    """Fence any active Host lease owned by ``peer_id`` and disconnect its WS + SSE streams."""
    fenced_host = False
    detail = await session_store.get_active_session_detail()
    if detail["is_locked"] and detail["host_id"] == peer_id:
        prev_epoch = int(detail["host_epoch"])
        new_epoch = await session_store.force_release_and_bump_epoch(
            reason=reason,
            expected_epoch=prev_epoch,
            expected_host_id=peer_id,
        )
        if new_epoch > prev_epoch:
            fenced_host = True
            ws_hub.demote_host(peer_id, expected_epoch=prev_epoch)
            if settings.proxy_enabled:
                with contextlib.suppress(ProxyError):
                    await proxy.move_all_to_server(settings.limbo_server)
            await ws_hub.release_host_slot(peer_id, prev_epoch)
            event_payload = {
                "host_id": peer_id,
                "host_epoch": new_epoch,
                "reason": reason,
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

    kicked_ws = await ws_hub.disconnect_peer(
        peer_id,
        code=4403,
        reason=ws_close_reason,
    )
    kicked_sse = event_bus.disconnect_peer(peer_id)
    return fenced_host, kicked_ws, kicked_sse


@router.post(
    f"{ROUTE_ADMIN_API_PREFIX}/peers/{{peer_id}}/rotate",
    status_code=status.HTTP_200_OK,
)
async def admin_rotate_peer(
    peer_id: str,
    request: Request,
    _session: Annotated[AdminSession, Depends(_require_empty_or_json_mutation)],
    settings: Annotated[ServerSettings, Depends(get_settings)],
    peer_registry: Annotated[PeerRegistryStore, Depends(get_peer_registry)],
    session_store: Annotated[SessionStore, Depends(get_session_store)],
    proxy: Annotated[ProxyPort, Depends(get_proxy)],
    event_bus: Annotated[EventBus, Depends(get_event_bus)],
    ws_hub: Annotated[WsHub, Depends(get_ws_hub)],
    audit_log: Annotated[AuditLogStore, Depends(get_audit_log)],
    client_ip: Annotated[str, Depends(get_client_ip)],
) -> dict[str, Any]:
    """Rotate a peer's secret token, fencing any active Host lock and terminating live WS/SSE."""
    prior_record = await peer_registry.get_peer(peer_id)
    reactivated_from_revoked = bool(prior_record is not None and not prior_record.active)
    try:
        record, raw_token = await peer_registry.rotate_peer(peer_id)
    except PeerNotFoundError as exc:
        raise AdminApiError(status.HTTP_404_NOT_FOUND, str(exc), code="NOT_FOUND") from exc
    except PeerValidationError as exc:
        raise AdminApiError(status.HTTP_400_BAD_REQUEST, str(exc), code="VALIDATION_ERROR") from exc

    ws_hub.register_known_peer(record.peer_id)
    fenced_host, kicked_ws, kicked_sse = await _fence_peer_connections(
        peer_id=record.peer_id,
        reason="peer_rotated",
        ws_close_reason="Peer credentials rotated.",
        request=request,
        settings=settings,
        session_store=session_store,
        proxy=proxy,
        event_bus=event_bus,
        ws_hub=ws_hub,
    )
    await _audit(
        audit_log,
        action="peer.rotate",
        target=record.peer_id,
        client_ip=client_ip,
        result="ok",
        detail=(
            f"role={record.role} fenced_host={fenced_host} kicked_ws={kicked_ws} "
            f"kicked_sse={kicked_sse} reactivated_from_revoked={reactivated_from_revoked}"
        ),
    )
    return {
        "peer": record.to_dict(),
        "token": raw_token,
        "fenced_host": fenced_host,
        "kicked_ws": kicked_ws,
        "kicked_sse": kicked_sse,
        "reactivated_from_revoked": reactivated_from_revoked,
    }


@router.delete(
    f"{ROUTE_ADMIN_API_PREFIX}/peers/{{peer_id}}",
    status_code=status.HTTP_200_OK,
)
async def admin_revoke_peer(
    peer_id: str,
    request: Request,
    _session: Annotated[AdminSession, Depends(_require_empty_or_json_mutation)],
    settings: Annotated[ServerSettings, Depends(get_settings)],
    peer_registry: Annotated[PeerRegistryStore, Depends(get_peer_registry)],
    session_store: Annotated[SessionStore, Depends(get_session_store)],
    proxy: Annotated[ProxyPort, Depends(get_proxy)],
    event_bus: Annotated[EventBus, Depends(get_event_bus)],
    ws_hub: Annotated[WsHub, Depends(get_ws_hub)],
    audit_log: Annotated[AuditLogStore, Depends(get_audit_log)],
    client_ip: Annotated[str, Depends(get_client_ip)],
) -> dict[str, Any]:
    """Revoke ``peer_id``, immediately fence any active Host lock, and disconnect WS/SSE (F-01)."""
    try:
        record = await peer_registry.revoke_peer(peer_id)
    except PeerNotFoundError as exc:
        raise AdminApiError(status.HTTP_404_NOT_FOUND, str(exc), code="NOT_FOUND") from exc
    except PeerValidationError as exc:
        raise AdminApiError(status.HTTP_400_BAD_REQUEST, str(exc), code="VALIDATION_ERROR") from exc

    ws_hub.unregister_known_peer(record.peer_id)
    fenced_host, kicked_ws, kicked_sse = await _fence_peer_connections(
        peer_id=record.peer_id,
        reason="peer_revoked",
        ws_close_reason="Peer credentials revoked.",
        request=request,
        settings=settings,
        session_store=session_store,
        proxy=proxy,
        event_bus=event_bus,
        ws_hub=ws_hub,
    )
    await _audit(
        audit_log,
        action="peer.revoke",
        target=record.peer_id,
        client_ip=client_ip,
        result="ok",
        detail=f"fenced_host={fenced_host} kicked_ws={kicked_ws} kicked_sse={kicked_sse}",
    )
    return {
        "peer": record.to_dict(),
        "fenced_host": fenced_host,
        "kicked_ws": kicked_ws,
        "kicked_sse": kicked_sse,
    }


_FRPS_FORBIDDEN_PROXY_HEADERS: tuple[str, ...] = ("x-forwarded-for", "forwarded", "x-real-ip")


def _is_loopback_peer(request: Request) -> bool:
    peer_host = request.client.host if request.client and request.client.host else ""
    try:
        addr = ipaddress.ip_address(peer_host.strip())
    except ValueError:
        return False
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return addr.ipv4_mapped.is_loopback
    return addr.is_loopback


def _verify_frps_caller_identity(
    content: Mapping[str, Any],
    expected_host_id: str,
) -> str | None:
    """Validate optional frps ``metas`` / ``user`` identity claims against ``expected_host_id``."""
    metas = content.get("metas")
    if metas is not None:
        if not isinstance(metas, Mapping):
            return "Malformed frps metas payload."
        if "peerhost_host_id" in metas:
            raw_meta_host = metas.get("peerhost_host_id")
            if not isinstance(raw_meta_host, str) or raw_meta_host.strip() != expected_host_id:
                return "Caller metas.peerhost_host_id does not match allocated Host slot."

    user_field = content.get("user")
    if user_field is not None:
        if isinstance(user_field, Mapping):
            user_metas = user_field.get("metas")
            if user_metas is not None:
                if not isinstance(user_metas, Mapping):
                    return "Malformed frps user.metas payload."
                if "peerhost_host_id" in user_metas:
                    raw_u_meta = user_metas.get("peerhost_host_id")
                    if (
                        not isinstance(raw_u_meta, str)
                        or raw_u_meta.strip() != expected_host_id
                    ):
                        return (
                            "Caller user.metas.peerhost_host_id does not match allocated Host slot."
                        )
            raw_user_name = user_field.get("user")
            if raw_user_name is not None:
                if not isinstance(raw_user_name, str):
                    return "Malformed frps user.user field."
                user_name = raw_user_name.strip()
                if user_name and user_name != expected_host_id:
                    return "Caller user identity does not match allocated Host slot."
        elif isinstance(user_field, str):
            user_name = user_field.strip()
            if user_name and user_name != expected_host_id:
                return "Caller user identity does not match allocated Host slot."
        else:
            return "Malformed frps user field."
    return None


@router.post(
    "/internal/frps/hook",
    status_code=status.HTTP_200_OK,
    include_in_schema=False,
    dependencies=[Depends(check_rate_limit("internal_frps_hook"))],
)
async def internal_frps_hook(
    request: Request,
    settings: Annotated[ServerSettings, Depends(get_settings)],
    session_store: Annotated[SessionStore, Depends(get_session_store)],
    ws_hub: Annotated[WsHub, Depends(get_ws_hub)],
    x_hook_secret: Annotated[str | None, Header(alias="X-PeerHost-Hook-Secret")] = None,
) -> dict[str, Any]:
    """Loopback-only ``frps`` HTTP plugin authorization hook for ``NewProxy`` (SRV-01)."""
    if not _is_loopback_peer(request):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="frps hook is restricted to loopback callers.",
        )
    if any(header in request.headers for header in _FRPS_FORBIDDEN_PROXY_HEADERS):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="frps hook rejects reverse-proxied requests carrying forwarded headers.",
        )
    expected_secret = settings.frps_hook_secret.strip()
    if not expected_secret:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="frps hook secret is not configured; refusing fail-open authorization.",
        )
    if not isinstance(x_hook_secret, str) or not hmac.compare_digest(
        x_hook_secret.encode("utf-8"), expected_secret.encode("utf-8")
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or missing frps hook secret.",
        )

    body = await parse_json_dict(request)
    op = str(body.get("op") or "").strip()
    content = body.get("content")
    if not isinstance(content, Mapping):
        return {"reject": True, "reject_reason": "Malformed frps plugin payload."}

    if op != "NewProxy":
        return {"reject": False, "unchange": True}

    raw_port = content.get("remote_port")
    proxy_name = str(content.get("proxy_name") or "").strip()
    if isinstance(raw_port, bool) or not isinstance(raw_port, int):
        return {"reject": True, "reject_reason": "Missing integer remote_port."}

    slot = ws_hub.slot_allocator.get_by_port(raw_port)
    if slot is None:
        return {
            "reject": True,
            "reject_reason": f"Port {raw_port} is not an active allocated Host slot.",
        }
    if not proxy_name or slot.slot_name != proxy_name:
        return {
            "reject": True,
            "reject_reason": "proxy_name must be non-empty and match the allocated Host slot.",
        }

    identity_error = _verify_frps_caller_identity(content, slot.host_id)
    if identity_error is not None:
        return {"reject": True, "reject_reason": identity_error}

    session_detail = await session_store.get_active_session_detail()
    if (
        session_detail["is_locked"]
        and session_detail["host_id"] == slot.host_id
        and int(session_detail["host_epoch"]) == slot.epoch
    ):
        return {"reject": False, "unchange": True}
    # Also permit a slot pre-allocated for the current PROMOTING handoff target.
    handoff = ws_hub.handoff_state
    if (
        handoff.phase == "PROMOTING"
        and handoff.target_host_id == slot.host_id
        and (handoff.target_epoch is None or handoff.target_epoch == slot.epoch)
    ):
        return {"reject": False, "unchange": True}

    return {"reject": True, "reject_reason": "Slot does not belong to active or promoting Host."}


# ---------------------------------------------------------------------------
# 9c. Isolated Client Diagnostic Logs (meta/client_logs.db)
# ---------------------------------------------------------------------------


@router.get(
    f"{ROUTE_ADMIN_API_PREFIX}/client-logs",
    status_code=status.HTTP_200_OK,
    response_model=ClientLogListResponse,
)
async def admin_list_client_logs(
    _session: Annotated[AdminSession, Depends(_require_admin_session)],
    client_logs: Annotated[ClientLogStore, Depends(get_client_logs)],
    limit: Annotated[int, Query(ge=1, le=MAX_CLIENT_LOG_QUERY_LIMIT)] = (
        DEFAULT_CLIENT_LOG_QUERY_LIMIT
    ),
    offset: Annotated[int, Query(ge=0, le=MAX_SQLITE_INT64)] = 0,
    peer_id: Annotated[str | None, Query(max_length=128)] = None,
    level: Annotated[str | None, Query(max_length=16)] = None,
    min_level: Annotated[str | None, Query(max_length=16)] = None,
    session_id: Annotated[str | None, Query(max_length=64)] = None,
    request_id: Annotated[str | None, Query(max_length=64)] = None,
    q: Annotated[str | None, Query(max_length=200)] = None,
) -> ClientLogListResponse:
    """Query structured client diagnostic logs stored in ``meta/client_logs.db``."""
    try:
        items, total = await anyio.to_thread.run_sync(
            lambda: client_logs.query(
                limit=limit,
                offset=offset,
                peer_id=peer_id,
                level=level,
                min_level=min_level,
                session_id=session_id,
                request_id=request_id,
                q=q,
            )
        )
    except ValueError as exc:
        raise AdminApiError(
            status.HTTP_400_BAD_REQUEST, str(exc), code="VALIDATION_ERROR"
        ) from exc
    peers = await anyio.to_thread.run_sync(client_logs.list_peers)
    return ClientLogListResponse(
        items=items,
        total=total,
        limit=limit,
        offset=offset,
        peers=peers,
        levels=list(VALID_LEVEL_NAMES),
    )


@router.get(
    f"{ROUTE_ADMIN_API_PREFIX}/client-logs/export",
    status_code=status.HTTP_200_OK,
)
async def admin_export_client_logs(
    _session: Annotated[AdminSession, Depends(_require_admin_session)],
    client_logs: Annotated[ClientLogStore, Depends(get_client_logs)],
    max_rows: Annotated[int, Query(ge=1, le=MAX_CLIENT_LOG_EXPORT_ROWS)] = 1000,
    peer_id: Annotated[str | None, Query(max_length=128)] = None,
    level: Annotated[str | None, Query(max_length=16)] = None,
    min_level: Annotated[str | None, Query(max_length=16)] = None,
    session_id: Annotated[str | None, Query(max_length=64)] = None,
    request_id: Annotated[str | None, Query(max_length=64)] = None,
    q: Annotated[str | None, Query(max_length=200)] = None,
) -> StreamingResponse:
    """Export matching client diagnostic logs as downloadable NDJSON (``.jsonl``)."""
    line_iter = client_logs.iter_jsonl(
        peer_id=peer_id,
        level=level,
        min_level=min_level,
        session_id=session_id,
        request_id=request_id,
        q=q,
        max_rows=max_rows,
    )

    def _next_batch() -> list[bytes]:
        return [
            line.encode("utf-8")
            for line in itertools.islice(line_iter, _CLIENT_LOG_EXPORT_BATCH_SIZE)
        ]

    def _close_iter() -> None:
        close_fn = getattr(line_iter, "close", None)
        if callable(close_fn):
            close_fn()

    try:
        first_batch = await anyio.to_thread.run_sync(_next_batch)
    except ValueError as exc:
        await anyio.to_thread.run_sync(_close_iter)
        raise AdminApiError(
            status.HTTP_400_BAD_REQUEST, str(exc), code="VALIDATION_ERROR"
        ) from exc
    except BaseException:
        with anyio.CancelScope(shield=True):
            await anyio.to_thread.run_sync(_close_iter)
        raise

    async def _yield_lines() -> AsyncIterator[bytes]:
        try:
            batch = first_batch
            while batch:
                for raw_line in batch:
                    yield raw_line
                if len(batch) < _CLIENT_LOG_EXPORT_BATCH_SIZE:
                    break
                batch = await anyio.to_thread.run_sync(_next_batch)
        finally:
            with anyio.CancelScope(shield=True):
                await anyio.to_thread.run_sync(_close_iter)

    return StreamingResponse(
        _yield_lines(),
        media_type="application/x-ndjson",
        headers={
            "Content-Disposition": 'attachment; filename="peerhost-client-logs.jsonl"',
            "X-Content-Type-Options": "nosniff",
        },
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
