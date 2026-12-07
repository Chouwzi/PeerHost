"""Shared HTTP protocol route constants, header names, Pydantic v2 models, and URL encoding."""

from __future__ import annotations

import re
import urllib.parse

from pydantic import BaseModel, ConfigDict, Field, field_validator

from peerhost.shared.paths import normalize_rel_path, validate_safe_identifier

_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")

# --- Backward-compatible HTTP route constants (covers all 11 active endpoints) ---
ROUTE_WORLD_SESSION: str = "/world/session"
ROUTE_WORLD_SESSION_HEARTBEAT: str = "/world/session/heartbeat"
ROUTE_WORLD_FILES: str = "/world/files"
ROUTE_WORLD_CONFIG: str = "/world/config"
ROUTE_WORLD_MANIFEST: str = "/world/manifest"
ROUTE_CLIENT_MANIFEST: str = "/client/manifest"
ROUTE_CLIENT_FILES: str = "/client/files"
ROUTE_LAUNCHER_SOURCE: str = "/launcher/source"

# --- Shared HTTP headers ---
API_KEY_HEADER: str = "X-API-Key"
FILE_HASH_HEADER: str = "X-File-Hash"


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


class SessionStatusResponse(BaseModel):
    """Response returned by ``GET /world/session`` describing current Lease Lock status."""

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
    for upload limits and declarative JVM/server launch configuration.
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


def encode_url_path(relative_path: str) -> str:
    """Validate, normalize, and percent-encode a relative path for URL path segments."""
    return urllib.parse.quote(normalize_rel_path(relative_path), safe="/")


__all__ = [
    "API_KEY_HEADER",
    "ClientManifestFileEntry",
    "ClientManifestResponse",
    "FILE_HASH_HEADER",
    "FileUploadResponse",
    "ManifestFileEntry",
    "ROUTE_CLIENT_FILES",
    "ROUTE_CLIENT_MANIFEST",
    "ROUTE_LAUNCHER_SOURCE",
    "ROUTE_WORLD_CONFIG",
    "ROUTE_WORLD_FILES",
    "ROUTE_WORLD_MANIFEST",
    "ROUTE_WORLD_SESSION",
    "ROUTE_WORLD_SESSION_HEARTBEAT",
    "SessionClaimResponse",
    "SessionCreate",
    "SessionHeartbeatResponse",
    "SessionStatusResponse",
    "SessionTimestamps",
    "WorldManifestResponse",
    "WorldSyncConfigResponse",
    "encode_url_path",
]
