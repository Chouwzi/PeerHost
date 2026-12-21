"""Shared HTTP protocol route constants, header names, Pydantic v2 models, and URL encoding."""

from __future__ import annotations

import math
import re
import urllib.parse
from typing import Any, Literal

from pydantic import (
    BaseModel,
    ConfigDict,
    Field,
    SerializerFunctionWrapHandler,
    field_validator,
    model_serializer,
)

from peerhost.shared.files import is_valid_sha256, validate_blake3_hex
from peerhost.shared.paths import normalize_rel_path, validate_safe_identifier

_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_PACK_ID_RE = re.compile(r"^[0-9a-f]{32}$", re.ASCII)

# --- Backward-compatible HTTP route constants (covers all 11 active endpoints) ---
ROUTE_WORLD_SESSION: str = "/world/session"
ROUTE_WORLD_SESSION_HEARTBEAT: str = "/world/session/heartbeat"
ROUTE_WORLD_FILES: str = "/world/files"
ROUTE_WORLD_CONFIG: str = "/world/config"
ROUTE_WORLD_MANIFEST: str = "/world/manifest"
ROUTE_CLIENT_MANIFEST: str = "/client/manifest"
ROUTE_CLIENT_FILES: str = "/client/files"
ROUTE_LAUNCHER_SOURCE: str = "/launcher/source"

# --- v3 Delta sync, event stream, WS control, and Admin Console routes ---
ROUTE_WORLD_BLOBS: str = "/world/blobs"
ROUTE_WORLD_BLOBS_MISSING: str = "/world/blobs/missing"
ROUTE_WORLD_BLOBS_BATCH: str = "/world/blobs/batch"
ROUTE_WORLD_BLOBS_FETCH: str = "/world/blobs/fetch"
ROUTE_WORLD_BLOBS_PRESIGN: str = "/world/blobs/presign"
ROUTE_WORLD_SNAPSHOTS: str = "/world/snapshots"
ROUTE_WORLD_EVENTS: str = "/world/events"
ROUTE_WORLD_WS_CONTROL: str = "/world/ws/control"
ROUTE_WORLD_CLIENT_LOGS: str = "/world/client-logs"
ROUTE_ADMIN_PREFIX: str = "/admin"
ROUTE_ADMIN_API_PREFIX: str = "/admin/api"

# --- Shared HTTP headers, cookies, and binary framing constants ---
API_KEY_HEADER: str = "X-API-Key"
FILE_HASH_HEADER: str = "X-File-Hash"
EPOCH_HEADER: str = "X-PeerHost-Epoch"
NODE_ID_HEADER: str = "X-PeerHost-Node-Id"
REQUEST_ID_HEADER: str = "X-Request-ID"
CSRF_HEADER: str = "X-CSRF-Token"
ADMIN_COOKIE_NAME: str = "ph_admin"

BLOB_BATCH_CONTENT_TYPE: str = "application/vnd.peerhost.blobs-v1"
BLOB_BATCH_MAGIC: bytes = b"PHB1"
BLOB_BATCH_VERSION: int = 1
BLOB_FLAG_RAW: int = 0x00
BLOB_FLAG_ZSTD: int = 0x01

MAX_BLOBS_MISSING_REQUEST: int = 10_000
MAX_BLOBS_FETCH_REQUEST: int = 4_096
MAX_SQLITE_INT64: int = 0x7FFF_FFFF_FFFF_FFFF
MAX_SNAPSHOT_FILES: int = 100_000
MAX_SNAPSHOT_DELETED: int = 100_000
MAX_SNAPSHOT_FILE_CHUNKS: int = 65_536
MAX_PEER_RAM_MB: int = 16_777_216
MAX_PEER_DISK_MB: int = 1_073_741_824
MAX_PEER_UPTIME_SECONDS: float = 10_000_000_000.0
MAX_PEER_CRASH_COUNT: int = 1_000_000
MAX_PEER_UPLOAD_MBPS: float = 1_000_000.0

SSE_EVENT_NAMES: tuple[str, ...] = (
    "snapshot_committed",
    "session_claimed",
    "session_released",
    "session_expired",
    "peer_suspect",
    "handoff_state",
    "standby_ranked",
    "console_line",
    "audit_event",
    "client_log",
    "resync_required",
)

SnapshotFileMode = Literal["whole", "fixed_4k", "fixed_64k", "anvil_mca", "anvil_empty"]
SnapshotKind = Literal["commit", "rollback", "import", "admin"]
HandoffPhase = Literal[
    "IDLE",
    "DRAINING",
    "FLUSHING",
    "PROMOTING",
    "TRANSFERRING",
    "COMPLETE",
    "ABORT",
]
PeerRankRole = Literal["active", "standby", "fallback", "candidate", "ineligible"]
StandbyMode = Literal["off", "warm", "hot_paper"]
WsPeerRole = Literal["host", "participant", "standby"]
ClientLogLevel = Literal["DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"]


def _reject_bool_number(value: Any) -> Any:
    if isinstance(value, bool):
        raise ValueError("Boolean value is not valid for a numeric field.")
    return value


def _validate_finite_non_negative(value: float) -> float:
    if not math.isfinite(value) or value < 0.0:
        raise ValueError("Value must be a finite non-negative number.")
    return value


def _reject_control_chars_str(value: str, *, name: str) -> str:
    if _CONTROL_CHAR_RE.search(value):
        raise ValueError(f"Invalid {name}: contains forbidden control characters.")
    return value


class SessionCreate(BaseModel):
    """Payload sent by a peer claiming the exclusive World Session Lease Lock."""

    model_config = ConfigDict(extra="forbid")

    host_id: str = Field(..., min_length=1, max_length=128)

    @field_validator("host_id")
    @classmethod
    def _validate_host_id(cls, value: str) -> str:
        return validate_safe_identifier(value, name="host_id")


class SessionClaimResponse(BaseModel):
    """Response returned by ``POST /world/session`` upon claiming a Lease Lock."""

    model_config = ConfigDict(extra="ignore")

    token: str
    heartbeat_interval: int = Field(..., ge=1)
    lock_timeout: int = Field(..., ge=1)
    host_epoch: int = Field(default=0, ge=0, le=MAX_SQLITE_INT64)
    slot_port: int | None = Field(default=None, ge=1, le=65535)
    slot_name: str | None = Field(default=None, max_length=128)


class SessionTimestamps(BaseModel):
    """ISO-8601 UTC lifecycle timestamps for the active Session."""

    model_config = ConfigDict(extra="ignore")

    started_at: str | None = None
    last_heartbeat: str | None = None
    expires_at: str | None = None


class SessionHeartbeatResponse(BaseModel):
    """Response returned by ``POST /world/session/heartbeat`` after extending the lease."""

    model_config = ConfigDict(extra="ignore")

    host_id: str
    timestamps: SessionTimestamps
    host_epoch: int = Field(default=0, ge=0, le=MAX_SQLITE_INT64)
    heartbeat_interval: int | None = Field(default=None, ge=1)
    lock_timeout: int | None = Field(default=None, ge=1)


class SessionStatusResponse(BaseModel):
    """Response returned by ``GET /world/session`` describing current Lease Lock status.

    Must retain exactly two JSON fields (``is_locked`` and ``host_id``) for v2
    backward compatibility; ``host_epoch`` is communicated via :data:`EPOCH_HEADER`.
    """

    model_config = ConfigDict(extra="ignore")

    is_locked: bool
    host_id: str | None = None

    @field_validator("host_id")
    @classmethod
    def _reject_control_chars(cls, value: str | None) -> str | None:
        if value is not None and _CONTROL_CHAR_RE.search(value):
            raise ValueError("Invalid host_id: contains forbidden control characters.")
        return value


class ManifestFileEntry(BaseModel):
    """Single file record inside a World Manifest."""

    model_config = ConfigDict(extra="ignore")

    path: str
    hash: str
    size: int = Field(..., ge=0)


class WorldManifestResponse(BaseModel):
    """Response returned by ``GET /world/manifest``."""

    model_config = ConfigDict(extra="ignore")

    files: list[ManifestFileEntry]
    total_files: int = Field(..., ge=0)
    total_size: int = Field(..., ge=0)


class FileUploadResponse(BaseModel):
    """Response returned by ``POST /world/files/{relative_path}``."""

    model_config = ConfigDict(extra="ignore")

    message: str


class WorldSyncConfigResponse(BaseModel):
    """Response returned by ``GET /world/config``.

    Preserves all 9 original fields verbatim while adding optional defaulted fields
    for upload limits, declarative JVM/server launch configuration, and v3 sync/failover.
    """

    model_config = ConfigDict(extra="ignore")

    restricted: list[str]
    ignored: list[str]
    readonly: list[str]
    start_command: str | None = None
    mirror_sync: bool = False
    tunnel_name: str = "PeerHost"
    game_hostname: str = ""
    game_local_port: int = Field(default=2812, ge=1, le=65535)
    java_version: str = "21"
    max_upload_bytes: int = Field(default=512 * 1024 * 1024, gt=0)
    jvm_min_memory: str = "4G"
    jvm_max_memory: str = "4G"
    server_jar: str = "server.jar"
    protocol_version: int = Field(default=3, ge=1)
    delta_sync_enabled: bool = True
    tunnel_provider: str = "frp"
    proxy_enabled: bool = False
    snapshot_interval_seconds: int = Field(default=60, ge=1)
    ws_heartbeat_interval: float = Field(default=1.0, gt=0.0, allow_inf_nan=False)
    ws_lease_timeout: float = Field(default=5.0, gt=0.0, allow_inf_nan=False)
    policy_profile: Literal["balanced", "strict_world_allowlist"] = "balanced"


class ClientManifestFileEntry(BaseModel):
    """Single file record inside a Client Distribution Manifest."""

    model_config = ConfigDict(extra="ignore")

    path: str
    hash: str
    size: int | None = Field(default=None, ge=0)


class ClientManifestResponse(BaseModel):
    """Response returned by ``GET /client/manifest``."""

    model_config = ConfigDict(extra="ignore")

    version: str
    files: list[ClientManifestFileEntry]


# --- v3 Blob & Snapshot models ---


class BlobsMissingRequest(BaseModel):
    """Payload sent to ``POST /world/blobs/missing`` to probe absent content-addressed blobs."""

    model_config = ConfigDict(extra="forbid")

    hashes: list[str] = Field(..., max_length=MAX_BLOBS_MISSING_REQUEST)

    @field_validator("hashes")
    @classmethod
    def _validate_hashes(cls, values: list[str]) -> list[str]:
        return [validate_blake3_hex(item, name="hash") for item in values]


class BlobsMissingResponse(BaseModel):
    """Response returned by ``POST /world/blobs/missing``."""

    model_config = ConfigDict(extra="ignore")

    missing: list[str]


class BlobsFetchRequest(BaseModel):
    """Payload sent to ``POST /world/blobs/fetch`` requesting a streaming ``PHB1`` batch."""

    model_config = ConfigDict(extra="forbid")

    hashes: list[str] = Field(..., max_length=MAX_BLOBS_FETCH_REQUEST)
    zstd_hashes: list[str] = Field(default_factory=list, max_length=MAX_BLOBS_FETCH_REQUEST)

    @field_validator("hashes", "zstd_hashes")
    @classmethod
    def _validate_hash_list(cls, values: list[str]) -> list[str]:
        return [validate_blake3_hex(item, name="hash") for item in values]


class BlobBatchUploadResponse(BaseModel):
    """Response returned by ``POST /world/blobs/batch`` after ingesting a ``PHB1`` stream."""

    model_config = ConfigDict(extra="ignore")

    stored: int = Field(..., ge=0)
    deduplicated: int = Field(..., ge=0)
    stored_bytes: int = Field(default=0, ge=0)
    wire_bytes: int = Field(default=0, ge=0)
    hashes: list[str] = Field(default_factory=list)


class SnapshotChunkSpec(BaseModel):
    """Single Anvil chunk slot or fixed-size block entry inside a snapshot file."""

    model_config = ConfigDict(extra="forbid")

    slot_idx: int = Field(..., ge=0, le=MAX_SQLITE_INT64)
    compression_type: int = Field(default=0, ge=0, le=255)
    timestamp_sec: int = Field(default=0, ge=0, le=0xFFFFFFFF)
    payload_size: int = Field(..., ge=0, le=MAX_SQLITE_INT64)
    blob_hash: str
    codec: int = Field(default=0, ge=0, le=1)
    raw_size: int = Field(default=0, ge=0, le=MAX_SQLITE_INT64)

    @field_validator("codec", "raw_size", mode="before")
    @classmethod
    def _reject_booleans(cls, value: Any) -> Any:
        return _reject_bool_number(value)

    @field_validator("blob_hash")
    @classmethod
    def _validate_blob_hash(cls, value: str) -> str:
        return validate_blake3_hex(value, name="blob_hash")

    @model_serializer(mode="wrap")
    def _serialize_wire_compat(
        self, handler: SerializerFunctionWrapHandler
    ) -> dict[str, Any]:
        data: dict[str, Any] = dict(handler(self))
        if self.codec == 0 and self.raw_size == 0:
            data.pop("codec", None)
            data.pop("raw_size", None)
        return data


class SnapshotFileSpec(BaseModel):
    """File tree descriptor included in a snapshot commit or snapshot detail response."""

    model_config = ConfigDict(extra="forbid")

    path: str
    mode: SnapshotFileMode
    size_bytes: int = Field(..., ge=0, le=MAX_SQLITE_INT64)
    blake3_hex: str
    sha256_hex: str = ""
    blob_hash: str | None = None
    mtime_ns: int = Field(default=0, ge=0, le=MAX_SQLITE_INT64)
    chunks: list[SnapshotChunkSpec] = Field(
        default_factory=list, max_length=MAX_SNAPSHOT_FILE_CHUNKS
    )

    @field_validator("path")
    @classmethod
    def _validate_path(cls, value: str) -> str:
        return normalize_rel_path(value)

    @field_validator("blake3_hex")
    @classmethod
    def _validate_blake3(cls, value: str) -> str:
        return validate_blake3_hex(value, name="blake3_hex")

    @field_validator("sha256_hex")
    @classmethod
    def _validate_sha256(cls, value: str) -> str:
        if not value:
            return ""
        if not is_valid_sha256(value):
            raise ValueError(
                "Invalid sha256_hex: expected 64-character hexadecimal SHA-256 digest."
            )
        return value.lower()

    @field_validator("blob_hash")
    @classmethod
    def _validate_opt_blob_hash(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return validate_blake3_hex(value, name="blob_hash")


class SnapshotCommitRequest(BaseModel):
    """Payload sent to ``POST /world/snapshots`` to atomically commit a new Snapshot."""

    model_config = ConfigDict(extra="forbid")

    expected_epoch: int = Field(..., ge=0, le=MAX_SQLITE_INT64)
    base_rev: int = Field(..., ge=0, le=MAX_SQLITE_INT64)
    files: list[SnapshotFileSpec] = Field(default_factory=list, max_length=MAX_SNAPSHOT_FILES)
    deleted: list[str] = Field(default_factory=list, max_length=MAX_SNAPSHOT_DELETED)
    raw_bytes_equivalent: int = Field(default=0, ge=0, le=MAX_SQLITE_INT64)
    uploaded_bytes: int = Field(default=0, ge=0, le=MAX_SQLITE_INT64)
    note: str = Field(default="", max_length=512)

    @field_validator("deleted")
    @classmethod
    def _validate_deleted(cls, values: list[str]) -> list[str]:
        return [normalize_rel_path(item) for item in values]

    @field_validator("note")
    @classmethod
    def _validate_note(cls, value: str) -> str:
        return _reject_control_chars_str(value, name="note")


class SnapshotSummary(BaseModel):
    """Metadata summary of an immutable World Snapshot revision."""

    model_config = ConfigDict(extra="ignore")

    rev: int = Field(..., ge=0, le=MAX_SQLITE_INT64)
    parent_rev: int = Field(default=0, ge=0, le=MAX_SQLITE_INT64)
    host_epoch: int = Field(default=0, ge=0, le=MAX_SQLITE_INT64)
    host_id: str
    actor: str = ""
    kind: SnapshotKind = "commit"
    note: str = ""
    tree_digest: str
    file_count: int = Field(..., ge=0, le=MAX_SQLITE_INT64)
    total_raw_bytes: int = Field(..., ge=0, le=MAX_SQLITE_INT64)
    raw_bytes_equivalent: int = Field(default=0, ge=0, le=MAX_SQLITE_INT64)
    uploaded_bytes: int = Field(default=0, ge=0, le=MAX_SQLITE_INT64)
    changed_files: int = Field(default=0, ge=0, le=MAX_SQLITE_INT64)
    deleted_files: int = Field(default=0, ge=0, le=MAX_SQLITE_INT64)
    created_at: str
    etag: str = ""


class SnapshotDetailResponse(BaseModel):
    """Full Snapshot revision detail including all file and chunk descriptors."""

    model_config = ConfigDict(extra="ignore")

    summary: SnapshotSummary
    files: list[SnapshotFileSpec]


class SnapshotListResponse(BaseModel):
    """Paginated listing returned by ``GET /world/snapshots``."""

    model_config = ConfigDict(extra="ignore")

    head_rev: int = Field(..., ge=0, le=MAX_SQLITE_INT64)
    snapshots: list[SnapshotSummary]
    total: int | None = Field(default=None, ge=0, le=MAX_SQLITE_INT64)


class SnapshotDiffEntry(BaseModel):
    """Single added or modified file record within a :class:`SnapshotDiffResponse`."""

    model_config = ConfigDict(extra="ignore")

    path: str
    mode: SnapshotFileMode | None = None
    old_size_bytes: int | None = Field(default=None, ge=0, le=MAX_SQLITE_INT64)
    new_size_bytes: int | None = Field(default=None, ge=0, le=MAX_SQLITE_INT64)
    changed_chunks: int = Field(default=0, ge=0, le=MAX_SQLITE_INT64)
    delta_bytes: int = Field(default=0, ge=0, le=MAX_SQLITE_INT64)


class SnapshotDiffResponse(BaseModel):
    """Diff summary comparing two Snapshot revisions ``rev_a`` and ``rev_b``."""

    model_config = ConfigDict(extra="ignore")

    rev_a: int = Field(..., ge=0, le=MAX_SQLITE_INT64)
    rev_b: int = Field(..., ge=0, le=MAX_SQLITE_INT64)
    added: list[SnapshotDiffEntry] = Field(default_factory=list)
    modified: list[SnapshotDiffEntry] = Field(default_factory=list)
    deleted: list[str] = Field(default_factory=list)
    changed_chunks: int = Field(default=0, ge=0, le=MAX_SQLITE_INT64)
    estimated_delta_bytes: int = Field(default=0, ge=0, le=MAX_SQLITE_INT64)


class SnapshotDeltaResponse(BaseModel):
    """Incremental snapshot delta between ``base_rev`` and ``summary.rev``."""

    model_config = ConfigDict(extra="ignore")

    base_rev: int = Field(..., ge=0, le=MAX_SQLITE_INT64)
    summary: SnapshotSummary
    files: list[SnapshotFileSpec] = Field(default_factory=list)
    deleted: list[str] = Field(default_factory=list)

    @field_validator("deleted")
    @classmethod
    def _validate_deleted(cls, values: list[str]) -> list[str]:
        return [normalize_rel_path(item) for item in values]


class PresignedPackRange(BaseModel):
    """Byte range of a single blob stored inside an immutable ``.phpack`` object."""

    model_config = ConfigDict(extra="ignore")

    blob_hash: str
    offset: int = Field(..., ge=0, le=MAX_SQLITE_INT64)
    wire_len: int = Field(..., ge=0, le=MAX_SQLITE_INT64)
    raw_len: int = Field(..., ge=0, le=MAX_SQLITE_INT64)
    flags: int = Field(default=BLOB_FLAG_RAW, ge=0, le=1)

    @field_validator("offset", "wire_len", "raw_len", "flags", mode="before")
    @classmethod
    def _reject_booleans(cls, value: Any) -> Any:
        return _reject_bool_number(value)

    @field_validator("blob_hash")
    @classmethod
    def _validate_blob_hash(cls, value: str) -> str:
        return validate_blake3_hex(value, name="blob_hash")


class PresignedPackEntry(BaseModel):
    """Presigned download URL and blob ranges for one ``.phpack`` packfile."""

    model_config = ConfigDict(extra="ignore")

    pack_id: str
    url: str = Field(..., min_length=1, max_length=4096)
    ranges: list[PresignedPackRange] = Field(default_factory=list)

    @field_validator("pack_id")
    @classmethod
    def _validate_pack_id(cls, value: str) -> str:
        if not isinstance(value, str) or _PACK_ID_RE.fullmatch(value) is None:
            raise ValueError(
                "Invalid pack_id: expected bare lowercase 32-character hexadecimal identifier."
            )
        return value

    @field_validator("url")
    @classmethod
    def _validate_url(cls, value: str) -> str:
        return _reject_control_chars_str(value, name="url")


class BlobPresignRequest(BaseModel):
    """Payload sent to ``POST /world/blobs/presign`` requesting presigned pack ranges."""

    model_config = ConfigDict(extra="forbid")

    hashes: list[str] = Field(..., max_length=MAX_BLOBS_FETCH_REQUEST)

    @field_validator("hashes")
    @classmethod
    def _validate_hashes(cls, values: list[str]) -> list[str]:
        return [validate_blake3_hex(item, name="hash") for item in values]


class BlobPresignResponse(BaseModel):
    """Response returned by ``POST /world/blobs/presign`` with presigned pack URLs."""

    model_config = ConfigDict(extra="ignore")

    packs: list[PresignedPackEntry] = Field(default_factory=list)
    fallback_hashes: list[str] = Field(default_factory=list)
    missing_hashes: list[str] = Field(default_factory=list)
    expires_in: int = Field(default=0, ge=0, le=86_400)

    @field_validator("fallback_hashes", "missing_hashes")
    @classmethod
    def _validate_hash_lists(cls, values: list[str]) -> list[str]:
        return [validate_blake3_hex(item, name="hash") for item in values]


# --- v3 Peer telemetry, election, handoff & WebSocket control models ---


class PeerMetricsReport(BaseModel):
    """Self-reported peer capability metrics used in deterministic Standby election.

    Rejects booleans in numeric fields, negative values, out-of-range caps, ``NaN``,
    and ``Inf``. Server-measured fields (``rtt_ms`` and ``last_synced_rev``) are
    intentionally excluded to prevent score spoofing.
    """

    model_config = ConfigDict(extra="forbid")

    opt_in_host: bool = True
    java_ready: bool = False
    ram_free_mb: int = Field(default=0, ge=0, le=MAX_PEER_RAM_MB)
    ram_total_mb: int = Field(default=0, ge=0, le=MAX_PEER_RAM_MB)
    disk_free_mb: int = Field(default=0, ge=0, le=MAX_PEER_DISK_MB)
    local_world_mb: int = Field(default=0, ge=0, le=MAX_PEER_DISK_MB)
    upload_mbps: float = Field(
        default=0.0, ge=0.0, le=MAX_PEER_UPLOAD_MBPS, allow_inf_nan=False
    )
    uptime_seconds: float = Field(
        default=0.0, ge=0.0, le=MAX_PEER_UPTIME_SECONDS, allow_inf_nan=False
    )
    crash_count_recent: int = Field(default=0, ge=0, le=MAX_PEER_CRASH_COUNT)
    standby_mode: StandbyMode | None = None

    @field_validator(
        "ram_free_mb",
        "ram_total_mb",
        "disk_free_mb",
        "local_world_mb",
        "upload_mbps",
        "uptime_seconds",
        "crash_count_recent",
        mode="before",
    )
    @classmethod
    def _reject_booleans(cls, value: Any) -> Any:
        return _reject_bool_number(value)

    @field_validator("upload_mbps", "uptime_seconds")
    @classmethod
    def _check_finite_non_negative(cls, value: float) -> float:
        return _validate_finite_non_negative(value)

    @model_serializer(mode="wrap")
    def _serialize_wire_compat(
        self, handler: SerializerFunctionWrapHandler
    ) -> dict[str, Any]:
        data: dict[str, Any] = dict(handler(self))
        if self.local_world_mb == 0:
            data.pop("local_world_mb", None)
        return data


class PeerRankEntry(BaseModel):
    """Ranked election entry assigning ``#1 active``, ``#2 standby``, or ``#3 fallback``."""

    model_config = ConfigDict(extra="ignore")

    host_id: str
    rank: int = Field(..., ge=1)
    role: PeerRankRole = "candidate"
    eligible: bool = True
    ineligible_reason: str | None = None
    score: float = Field(..., ge=0.0, le=1.0, allow_inf_nan=False)
    rtt_ms: float = Field(default=0.0, ge=0.0, allow_inf_nan=False)
    last_synced_rev: int = Field(default=0, ge=0, le=MAX_SQLITE_INT64)
    upload_mbps: float = Field(default=0.0, ge=0.0, allow_inf_nan=False)
    ram_free_mb: int = Field(default=0, ge=0, le=MAX_SQLITE_INT64)
    disk_free_mb: int = Field(default=0, ge=0, le=MAX_SQLITE_INT64)
    cooldown_remaining_seconds: float = Field(default=0.0, ge=0.0, allow_inf_nan=False)
    sync_lease: bool = True


class HandoffRequest(BaseModel):
    """Request to initiate a coordinated Lease Lock handoff to a target Participant."""

    model_config = ConfigDict(extra="forbid")

    target_host_id: str | None = Field(default=None, min_length=1, max_length=128)
    reason: str = Field(default="", max_length=256)
    expected_epoch: int | None = Field(default=None, ge=0, le=MAX_SQLITE_INT64)

    @field_validator("target_host_id")
    @classmethod
    def _validate_target_host_id(cls, value: str | None) -> str | None:
        if value is None:
            return None
        return validate_safe_identifier(value, name="target_host_id")

    @field_validator("reason")
    @classmethod
    def _validate_reason(cls, value: str) -> str:
        return _reject_control_chars_str(value, name="reason")


class HandoffStateResponse(BaseModel):
    """Current finite-state-machine snapshot of an active or most recent handoff."""

    model_config = ConfigDict(extra="ignore")

    phase: HandoffPhase = "IDLE"
    source_host_id: str | None = None
    target_host_id: str | None = None
    source_epoch: int = Field(default=0, ge=0, le=MAX_SQLITE_INT64)
    target_epoch: int | None = Field(default=None, ge=0, le=MAX_SQLITE_INT64)
    target_rev: int | None = Field(default=None, ge=0, le=MAX_SQLITE_INT64)
    reason: str = ""
    error: str | None = None
    started_at: str | None = None
    updated_at: str | None = None


class WsAuthMessage(BaseModel):
    """First-frame client authentication message for ``WS /world/ws/control``."""

    model_config = ConfigDict(extra="forbid")

    type: Literal["auth"] = "auth"
    host_id: str = Field(..., min_length=1, max_length=128)
    api_key: str | None = Field(default=None, max_length=512)
    session_token: str | None = Field(default=None, max_length=4096)
    opt_in_host: bool = True
    java_ready: bool = False
    standby_mode: StandbyMode | None = None

    @field_validator("host_id")
    @classmethod
    def _validate_host_id(cls, value: str) -> str:
        return validate_safe_identifier(value, name="host_id")


class WsReauthMessage(BaseModel):
    """In-band re-authentication frame proving an active Host lease token over WS."""

    model_config = ConfigDict(extra="forbid")

    type: Literal["reauth"] = "reauth"
    session_token: str = Field(..., min_length=1, max_length=4096)


class WsPongMessage(BaseModel):
    """Client heartbeat pong frame sent in response to a Coordinator WS ping."""

    model_config = ConfigDict(extra="forbid")

    type: Literal["pong"] = "pong"
    seq: int = Field(..., ge=0, le=MAX_SQLITE_INT64)
    epoch: int = Field(default=0, ge=0, le=MAX_SQLITE_INT64)
    last_synced_rev: int = Field(default=0, ge=0, le=MAX_SQLITE_INT64)
    role: WsPeerRole = "participant"


class WsMetricsMessage(BaseModel):
    """Client telemetry update frame carrying self-reported :class:`PeerMetricsReport`."""

    model_config = ConfigDict(extra="forbid")

    type: Literal["metrics"] = "metrics"
    metrics: PeerMetricsReport


class WsConsoleLogMessage(BaseModel):
    """Active Host stdout/stderr line forwarded exclusively to the admin SSE channel."""

    model_config = ConfigDict(extra="forbid")

    type: Literal["console_log"] = "console_log"
    line: str = Field(..., max_length=4096)
    stream: Literal["stdout", "stderr"] = "stdout"


class WsConsoleResultMessage(BaseModel):
    """Active Host response frame completing an admin ``console_exec`` request."""

    model_config = ConfigDict(extra="forbid")

    type: Literal["console_result"] = "console_result"
    req_id: str = Field(..., min_length=1, max_length=64)
    ok: bool
    output: str = Field(default="", max_length=65_536)
    error: str | None = Field(default=None, max_length=512)

    @field_validator("req_id")
    @classmethod
    def _validate_req_id(cls, value: str) -> str:
        return validate_safe_identifier(value, name="req_id")


class WsHandoffAckMessage(BaseModel):
    """Client acknowledgement frame advancing a coordinated ``/handoff`` phase."""

    model_config = ConfigDict(extra="forbid")

    type: Literal["handoff_ack"] = "handoff_ack"
    phase: HandoffPhase
    ok: bool = True
    rev: int | None = Field(default=None, ge=0, le=MAX_SQLITE_INT64)
    error: str | None = Field(default=None, max_length=512)


class ClientLogEntryIn(BaseModel):
    """Single structured diagnostic/error log record shipped from a PeerHost client."""

    model_config = ConfigDict(extra="forbid")

    ts: str = Field(..., min_length=1, max_length=64)
    level: ClientLogLevel
    logger: str = Field(..., min_length=1, max_length=128)
    message: str = Field(..., min_length=1, max_length=2000)
    session_id: str = Field(default="", max_length=64)
    request_id: str | None = Field(default=None, max_length=64)
    exc_type: str | None = Field(default=None, max_length=128)
    traceback: str | None = Field(default=None, max_length=4000)
    component: str | None = Field(default=None, max_length=64)
    state: str | None = Field(default=None, max_length=32)
    epoch: int | None = Field(default=None, ge=0, le=MAX_SQLITE_INT64)
    rev: int | None = Field(default=None, ge=0, le=MAX_SQLITE_INT64)
    context: dict[str, Any] = Field(default_factory=dict)
    breadcrumbs: list[dict[str, Any]] = Field(default_factory=list, max_length=30)

    @field_validator("level", mode="before")
    @classmethod
    def _normalize_level(cls, value: Any) -> Any:
        if isinstance(value, str):
            upper = value.strip().upper()
            if upper == "WARN":
                return "WARNING"
            return upper
        return value


class ClientLogBatchRequest(BaseModel):
    """Batch of client error/diagnostic logs posted to ``POST /world/client-logs``."""

    model_config = ConfigDict(extra="forbid")

    host_id: str | None = Field(default=None, max_length=128)
    session_id: str = Field(..., min_length=1, max_length=64)
    client_version: str = Field(default="", max_length=32)
    os_info: str = Field(default="", max_length=128)
    python_version: str = Field(default="", max_length=32)
    entries: list[ClientLogEntryIn] = Field(..., min_length=1, max_length=50)

    @field_validator("host_id")
    @classmethod
    def _validate_opt_host_id(cls, value: str | None) -> str | None:
        if value is None or not value.strip():
            return None
        return validate_safe_identifier(value.strip(), name="host_id")


class ClientLogBatchResponse(BaseModel):
    """Acknowledgement returned by ``POST /world/client-logs``."""

    model_config = ConfigDict(extra="ignore")

    accepted: int = Field(..., ge=0)
    dropped: int = Field(default=0, ge=0)


class ClientLogRecordResponse(BaseModel):
    """Persisted client diagnostic log record exposed by Admin Console APIs."""

    model_config = ConfigDict(extra="ignore")

    id: int = Field(..., ge=1)
    received_at: str
    client_ts: str
    peer_id: str
    session_id: str
    level: ClientLogLevel
    logger: str
    message: str
    exc_type: str | None = None
    traceback: str | None = None
    request_id: str | None = None
    client_version: str | None = None
    os_info: str | None = None
    state: str | None = None
    epoch: int | None = None
    rev: int | None = None
    context: dict[str, Any] = Field(default_factory=dict)
    breadcrumbs: list[dict[str, Any]] = Field(default_factory=list)
    client_ip: str | None = None


class ClientLogListResponse(BaseModel):
    """Paginated response returned by ``GET /admin/api/client-logs``."""

    model_config = ConfigDict(extra="ignore")

    items: list[ClientLogRecordResponse] = Field(default_factory=list)
    total: int = Field(default=0, ge=0)
    limit: int = Field(default=50, ge=1)
    offset: int = Field(default=0, ge=0)
    peers: list[str] = Field(default_factory=list)
    levels: list[str] = Field(default_factory=list)


def encode_url_path(relative_path: str) -> str:
    """Validate, normalize, and percent-encode a relative path for URL path segments."""
    return urllib.parse.quote(normalize_rel_path(relative_path), safe="/")


__all__ = [
    "ADMIN_COOKIE_NAME",
    "API_KEY_HEADER",
    "BLOB_BATCH_CONTENT_TYPE",
    "BLOB_BATCH_MAGIC",
    "BLOB_BATCH_VERSION",
    "BLOB_FLAG_RAW",
    "BLOB_FLAG_ZSTD",
    "BlobBatchUploadResponse",
    "BlobPresignRequest",
    "BlobPresignResponse",
    "BlobsFetchRequest",
    "BlobsMissingRequest",
    "BlobsMissingResponse",
    "CSRF_HEADER",
    "ClientLogBatchRequest",
    "ClientLogBatchResponse",
    "ClientLogEntryIn",
    "ClientLogLevel",
    "ClientLogListResponse",
    "ClientLogRecordResponse",
    "ClientManifestFileEntry",
    "ClientManifestResponse",
    "EPOCH_HEADER",
    "FILE_HASH_HEADER",
    "FileUploadResponse",
    "HandoffPhase",
    "HandoffRequest",
    "HandoffStateResponse",
    "MAX_BLOBS_FETCH_REQUEST",
    "MAX_BLOBS_MISSING_REQUEST",
    "MAX_PEER_CRASH_COUNT",
    "MAX_PEER_DISK_MB",
    "MAX_PEER_RAM_MB",
    "MAX_PEER_UPLOAD_MBPS",
    "MAX_PEER_UPTIME_SECONDS",
    "MAX_SNAPSHOT_DELETED",
    "MAX_SNAPSHOT_FILES",
    "MAX_SNAPSHOT_FILE_CHUNKS",
    "MAX_SQLITE_INT64",
    "ManifestFileEntry",
    "NODE_ID_HEADER",
    "PeerMetricsReport",
    "PeerRankEntry",
    "PeerRankRole",
    "PresignedPackEntry",
    "PresignedPackRange",
    "REQUEST_ID_HEADER",
    "ROUTE_ADMIN_API_PREFIX",
    "ROUTE_ADMIN_PREFIX",
    "ROUTE_CLIENT_FILES",
    "ROUTE_CLIENT_MANIFEST",
    "ROUTE_LAUNCHER_SOURCE",
    "ROUTE_WORLD_BLOBS",
    "ROUTE_WORLD_BLOBS_BATCH",
    "ROUTE_WORLD_BLOBS_FETCH",
    "ROUTE_WORLD_BLOBS_MISSING",
    "ROUTE_WORLD_BLOBS_PRESIGN",
    "ROUTE_WORLD_CLIENT_LOGS",
    "ROUTE_WORLD_CONFIG",
    "ROUTE_WORLD_EVENTS",
    "ROUTE_WORLD_FILES",
    "ROUTE_WORLD_MANIFEST",
    "ROUTE_WORLD_SESSION",
    "ROUTE_WORLD_SESSION_HEARTBEAT",
    "ROUTE_WORLD_SNAPSHOTS",
    "ROUTE_WORLD_WS_CONTROL",
    "SSE_EVENT_NAMES",
    "SessionClaimResponse",
    "SessionCreate",
    "SessionHeartbeatResponse",
    "SessionStatusResponse",
    "SessionTimestamps",
    "SnapshotChunkSpec",
    "SnapshotCommitRequest",
    "SnapshotDeltaResponse",
    "SnapshotDetailResponse",
    "SnapshotDiffEntry",
    "SnapshotDiffResponse",
    "SnapshotFileMode",
    "SnapshotFileSpec",
    "SnapshotKind",
    "SnapshotListResponse",
    "SnapshotSummary",
    "StandbyMode",
    "WorldManifestResponse",
    "WorldSyncConfigResponse",
    "WsAuthMessage",
    "WsConsoleLogMessage",
    "WsConsoleResultMessage",
    "WsHandoffAckMessage",
    "WsMetricsMessage",
    "WsPeerRole",
    "WsPongMessage",
    "WsReauthMessage",
    "encode_url_path",
]
