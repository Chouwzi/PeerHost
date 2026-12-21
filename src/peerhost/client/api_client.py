"""Coordinator Server port protocol, pooled ``httpx`` adapter, and secure token storage.

Places the remote-but-owned Coordinator Server behind a clean :class:`CoordinatorPort`
seam so production uses a single pooled :class:`httpx.AsyncClient` and tests inject
an in-memory adapter without touching the network.
"""

from __future__ import annotations

import contextlib
import email.utils
import http.cookiejar
import importlib.util
import inspect
import ipaddress
import logging
import math
import os
import re
import socket
import stat
import time
import urllib.parse
from collections.abc import AsyncIterator, Callable, Iterable, Sequence
from collections.abc import Set as AbstractSet
from dataclasses import dataclass
from datetime import UTC
from pathlib import Path
from types import TracebackType
from typing import Any, BinaryIO, Protocol, TypeVar, runtime_checkable

import anyio
import httpx
from pydantic import ValidationError

from peerhost.client.config import (
    DEFAULT_MAX_DOWNLOAD_BYTES,
    DEFAULT_MAX_MANIFEST_BYTES,
    ClientSettings,
    validate_server_url,
)
from peerhost.shared import phb1 as _phb1
from peerhost.shared.files import (
    EMPTY_BLAKE3,
    HASH_CHUNK_SIZE,
    atomic_write_bytes,
    blake3_bytes,
    unlink_quietly,
    validate_blake3_hex,
    verify_blake3,
)
from peerhost.shared.paths import sanitize_terminal_text, validate_safe_identifier
from peerhost.shared.phb1 import (
    DEFAULT_MAX_BATCH_RAW_BYTES,
    DEFAULT_MAX_BATCH_WIRE_BYTES,
    MAX_PHB1_BLOB_BYTES,
    MAX_PHB1_FRAMES,
    PHB1_FRAME_STRUCT,
    PHB1_HEADER_STRUCT,
    ZSTD_MAGIC,
)
from peerhost.shared.phb1 import (
    ZSTD_MAX_EXPANSION_RATIO as PHB1_ZSTD_MAX_RATIO,
)
from peerhost.shared.phb1 import (
    ZSTD_MAX_WINDOW_BYTES as _MAX_ZSTD_WINDOW_BYTES,
)
from peerhost.shared.phb1 import (
    ZSTD_RATIO_FLOOR_BYTES as PHB1_ZSTD_RATIO_FLOOR_BYTES,
)
from peerhost.shared.protocol import (
    API_KEY_HEADER,
    BLOB_BATCH_CONTENT_TYPE,
    BLOB_FLAG_RAW,
    BLOB_FLAG_ZSTD,
    EPOCH_HEADER,
    FILE_HASH_HEADER,
    NODE_ID_HEADER,
    ROUTE_WORLD_BLOBS_BATCH,
    ROUTE_WORLD_BLOBS_FETCH,
    ROUTE_WORLD_BLOBS_MISSING,
    ROUTE_WORLD_BLOBS_PRESIGN,
    ROUTE_WORLD_CONFIG,
    ROUTE_WORLD_EVENTS,
    ROUTE_WORLD_FILES,
    ROUTE_WORLD_MANIFEST,
    ROUTE_WORLD_SESSION,
    ROUTE_WORLD_SESSION_HEARTBEAT,
    ROUTE_WORLD_SNAPSHOTS,
    BlobBatchUploadResponse,
    BlobPresignRequest,
    BlobPresignResponse,
    BlobsFetchRequest,
    BlobsMissingRequest,
    BlobsMissingResponse,
    FileUploadResponse,
    HandoffRequest,
    HandoffStateResponse,
    SessionClaimResponse,
    SessionCreate,
    SessionHeartbeatResponse,
    SessionStatusResponse,
    SnapshotCommitRequest,
    SnapshotDeltaResponse,
    SnapshotDetailResponse,
    SnapshotSummary,
    WorldManifestResponse,
    WorldSyncConfigResponse,
    encode_url_path,
)

logger = logging.getLogger(__name__)

_MAX_ERROR_DETAIL_CHARS = 300
_MAX_ERROR_BODY_BYTES = 8192
_DEFAULT_MAX_CONTROL_RESPONSE_BYTES = 1 * 1024 * 1024  # 1 MiB
_DEFAULT_MAX_SSE_EVENT_BYTES = 1 * 1024 * 1024  # 1 MiB
_MAX_SSE_LINE_BYTES = 256 * 1024  # 256 KiB
_MAX_SESSION_TOKEN_BYTES = 16384  # 16 KiB
_COMMIT_ZSTD_THRESHOLD_BYTES = 256 * 1024  # 256 KiB
_COMMIT_ZSTD_MAX_RATIO = 20  # Matches Coordinator snapshot commit decompress_zstd_strict ratio cap
DEFAULT_MAX_MANIFEST_ZSTD_RAW_BYTES = 256 * 1024 * 1024  # 256 MiB
DEFAULT_MAX_MANIFEST_ZSTD_WIRE_BYTES = 64 * 1024 * 1024  # 64 MiB
_MANIFEST_ZSTD_RATIO_FLOOR_BYTES = 4 * 1024 * 1024  # 4 MiB
_MANIFEST_ZSTD_MAX_EXPANSION_RATIO = PHB1_ZSTD_MAX_RATIO  # 100x
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_CGNAT_NETWORK = ipaddress.IPv4Network("100.64.0.0/10")
_CONTENT_RANGE_RE = re.compile(r"^bytes\s+(\d+)-(\d+)/(\d+|\*)$", re.ASCII)

DownloadSink = BinaryIO | Callable[[bytes], Any]


@dataclass(frozen=True, slots=True)
class SseEvent:
    """Single Server-Sent Event frame emitted by ``GET /world/events``."""

    id: str | None
    event: str
    data: str


class CoordinatorError(Exception):
    """Base domain error raised when communicating with the Coordinator Server."""

    def __init__(self, message: str, *, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


class IntegrityError(CoordinatorError):
    """Raised on HTTP 400 integrity/request errors or local SHA-256 verification mismatch."""


class UnauthorizedError(CoordinatorError):
    """Raised on HTTP 401 when the API key or Host lease token is invalid or expired."""


class ForbiddenError(CoordinatorError):
    """Raised on HTTP 403 when a path or operation is rejected by server policy."""


class NotFoundError(CoordinatorError):
    """Raised on HTTP 404 when the requested session or World file does not exist."""


class ConflictError(CoordinatorError):
    """Raised on HTTP 409 when another Host already holds the active Lease Lock."""


class EpochStaleError(ConflictError):
    """Raised on HTTP 409 when a fenced Host epoch fails verification (``EPOCH_STALE``)."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = 409,
        current_epoch: int = 0,
    ) -> None:
        super().__init__(message, status_code=status_code)
        self.current_epoch = current_epoch


class PayloadTooLargeError(CoordinatorError):
    """Raised on HTTP 413 or when a streamed response exceeds configured byte limits."""


class RateLimitedError(CoordinatorError):
    """Raised on HTTP 429 when the Coordinator rate-limits a request."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = 429,
        retry_after: float | None = None,
    ) -> None:
        super().__init__(message, status_code=status_code)
        self.retry_after = retry_after


class ServerError(CoordinatorError):
    """Raised on HTTP 5xx Coordinator Server responses."""


class NetworkError(CoordinatorError):
    """Raised on transport, connection, protocol, timeout, or HTTP 408 failures."""


@runtime_checkable
class CoordinatorPort(Protocol):
    """Real seam abstracting all Coordinator Server HTTP operations."""

    async def open(self) -> None:
        """Allocate underlying transport resources if not already open."""
        ...

    async def close(self) -> None:
        """Release underlying transport resources cleanly."""
        ...

    async def __aenter__(self) -> CoordinatorPort: ...

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None: ...

    async def claim_session(self, host_id: str) -> SessionClaimResponse:
        """Request the exclusive World Session Lease Lock for ``host_id``."""
        ...

    async def heartbeat(self, token: str) -> SessionHeartbeatResponse:
        """Extend the active Lease Lock using the Host Bearer token."""
        ...

    async def get_session_status(self) -> SessionStatusResponse:
        """Fetch the current World Session lock status."""
        ...

    async def release_session(self, token: str) -> None:
        """Release the active Lease Lock held by ``token``."""
        ...

    async def get_world_config(self) -> WorldSyncConfigResponse:
        """Fetch Sync Policy, Tunnel metadata, and JVM launch configuration."""
        ...

    async def get_world_manifest(self) -> WorldManifestResponse:
        """Fetch the current World file manifest (paths, SHA-256 hashes, sizes)."""
        ...

    async def download_world_file(
        self,
        relative_path: str,
        dest: DownloadSink,
        *,
        token: str | None = None,
        max_bytes: int | None = None,
    ) -> int:
        """Stream a World file in 64 KiB chunks into ``dest``; return total bytes written."""
        ...

    async def upload_world_file(
        self,
        relative_path: str,
        file_path: Path,
        file_hash: str,
        token: str,
    ) -> FileUploadResponse:
        """Stream ``file_path`` to the Coordinator with ``X-File-Hash`` verification."""
        ...


@runtime_checkable
class DeltaCoordinatorPort(CoordinatorPort, Protocol):
    """Extended Coordinator seam for v3 Anvil delta sync, snapshots, and SSE events."""

    async def delete_world_file(
        self,
        relative_path: str,
        token: str,
        *,
        expected_epoch: int | None = None,
    ) -> None:
        """Delete a single World file under the active Host Lease Lock."""
        ...

    async def find_missing_blobs(
        self,
        hashes: Sequence[str],
        token: str,
    ) -> BlobsMissingResponse:
        """Query which lowercase 64-hex BLAKE3 blobs are absent on the Coordinator."""
        ...

    async def upload_blob_batch(
        self,
        items: Iterable[tuple[str, bytes, bool]],
        token: str,
        *,
        expected_epoch: int | None = None,
    ) -> BlobBatchUploadResponse:
        """Encode and upload a ``PHB1`` binary blob batch."""
        ...

    async def fetch_blob_batch(
        self,
        hashes: Sequence[str],
        *,
        zstd_hashes: Sequence[str] = (),
        token: str | None = None,
    ) -> dict[str, bytes]:
        """Fetch and verify a ``PHB1`` binary blob batch mapped by BLAKE3 hash."""
        ...

    async def commit_snapshot(
        self,
        request: SnapshotCommitRequest,
        token: str,
    ) -> SnapshotSummary:
        """Atomically commit a new immutable World Snapshot revision."""
        ...

    async def get_snapshot(
        self,
        rev: int | None = None,
        *,
        if_none_match: str | None = None,
        token: str | None = None,
    ) -> tuple[SnapshotDetailResponse | None, str | None]:
        """Fetch snapshot ``rev`` (or ``latest``) with optional ``ETag`` / ``304`` handling."""
        ...

    async def download_cold_archive(
        self,
        dest: DownloadSink,
        *,
        rev: int | None = None,
        token: str | None = None,
        max_bytes: int | None = None,
    ) -> int:
        """Stream a ``zstd`` tar cold-clone archive for ``rev`` (or ``latest``) into ``dest``."""
        ...

    def stream_events(
        self,
        *,
        last_event_id: int | str | None = None,
        token: str | None = None,
    ) -> AsyncIterator[SseEvent]:
        """Stream Server-Sent Events from ``GET /world/events``."""
        ...


@runtime_checkable
class ScalingCoordinatorPort(DeltaCoordinatorPort, Protocol):
    """Additive v3.1 Coordinator seam for delta manifests, zstd manifests, and presigned packs."""

    async def get_snapshot_delta(
        self,
        base_rev: int,
        *,
        target_rev: int | None = None,
        if_none_match: str | None = None,
        token: str | None = None,
    ) -> tuple[SnapshotDeltaResponse | None, str | None]:
        """Fetch incremental file delta from ``base_rev`` to ``target_rev`` (or ``latest``)."""
        ...

    async def get_snapshot_manifest_zstd(
        self,
        rev: int | None = None,
        *,
        if_none_match: str | None = None,
        token: str | None = None,
        max_raw_bytes: int | None = None,
    ) -> tuple[SnapshotDetailResponse | None, str | None]:
        """Fetch streaming ``zstd``-compressed full snapshot manifest with bounded decoding."""
        ...

    async def presign_blob_ranges(
        self,
        hashes: Sequence[str],
        *,
        token: str | None = None,
    ) -> BlobPresignResponse:
        """Request presigned packfile ``Range`` descriptors for a batch of blob hashes."""
        ...

    async def download_presigned_range(
        self,
        url: str,
        start: int,
        end: int,
        *,
        expected_hash: str | None = None,
        flags: int = BLOB_FLAG_RAW,
        raw_len: int | None = None,
    ) -> bytes:
        """Download, decode, and verify one byte range from an external presigned pack URL."""
        ...


class SessionStoreFile:
    """Atomic, owner-only (``0o600``) storage for the active Host session JWT.

    Never logs the token value or any prefix of it, even at ``DEBUG`` level.
    """

    def __init__(self, path: Path, *, log: logging.Logger | None = None) -> None:
        self._path = path
        self._log = log or logger

    @property
    def path(self) -> Path:
        """Filesystem path of the persisted token file."""
        return self._path

    def load(self) -> str | None:
        """Return the saved session token, or ``None`` if absent, symlinked, or invalid."""
        try:
            if self._path.parent.is_symlink() or self._path.is_symlink():
                self._log.warning("[Session] Refusing to read symlinked session token path.")
                return None
            flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
            fd = os.open(self._path, flags)
            transferred = False
            try:
                file_stat = os.fstat(fd)
                if not stat.S_ISREG(file_stat.st_mode):
                    self._log.warning("[Session] Refusing non-regular session token file.")
                    return None
                if file_stat.st_size > _MAX_SESSION_TOKEN_BYTES:
                    self._log.warning("[Session] Session token file exceeds maximum size.")
                    return None
                handle = os.fdopen(fd, "rb")
                transferred = True
            finally:
                if not transferred:
                    with contextlib.suppress(OSError):
                        os.close(fd)
            with handle:
                raw_bytes = handle.read(_MAX_SESSION_TOKEN_BYTES + 1)
        except FileNotFoundError:
            return None
        except OSError as exc:
            self._log.warning("[Session] Unable to read session token file: %s", exc)
            return None

        if len(raw_bytes) > _MAX_SESSION_TOKEN_BYTES:
            self._log.warning("[Session] Session token file exceeds maximum size.")
            return None
        try:
            raw = raw_bytes.decode("utf-8").strip()
        except UnicodeDecodeError:
            self._log.warning("[Session] Session token file is not valid UTF-8.")
            return None
        if not raw:
            return None
        if _CONTROL_CHAR_RE.search(raw):
            self._log.warning("[Session] Ignoring session token containing control characters.")
            return None
        return raw

    def save(self, token: str) -> None:
        """Atomically persist ``token`` with POSIX ``0o600`` permissions (dir ``0o700``)."""
        if not isinstance(token, str):
            raise ValueError("Session token must be a non-empty single-line string.")
        cleaned = token.strip()
        if not cleaned or _CONTROL_CHAR_RE.search(cleaned):
            raise ValueError("Session token must be a non-empty single-line string.")
        parent = self._path.parent
        if parent.is_symlink():
            raise OSError("Refusing to write session token into a symlink directory.")
        if self._path.is_symlink():
            raise OSError("Refusing to overwrite symlinked session token path.")
        parent_existed = parent.exists()
        parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        if os.name == "posix" and (not parent_existed or parent.name == "cache"):
            with contextlib.suppress(PermissionError):
                os.chmod(parent, 0o700)
        atomic_write_bytes(self._path, cleaned.encode("utf-8"), mode=0o600)
        self._log.debug("[Session] Persisted session token file (permissions 0600).")

    def clear(self) -> None:
        """Remove the saved token file if present."""
        unlink_quietly(self._path)
        self._log.debug("[Session] Cleared local session token file.")


async def _write_chunk_to_sink(dest: DownloadSink, chunk: bytes) -> None:
    if callable(dest):
        result = dest(chunk)
        if inspect.isawaitable(result):
            await result
        return
    await anyio.to_thread.run_sync(dest.write, chunk)


async def _stream_file_chunks(
    file_path: Path,
    *,
    chunk_size: int = HASH_CHUNK_SIZE,
) -> AsyncIterator[bytes]:
    """Yield file chunks asynchronously without blocking the event loop."""
    handle = await anyio.to_thread.run_sync(file_path.open, "rb")
    try:
        while True:
            chunk = await anyio.to_thread.run_sync(handle.read, chunk_size)
            if not chunk:
                break
            yield chunk
    finally:
        try:
            with anyio.CancelScope(shield=True):
                await anyio.to_thread.run_sync(handle.close)
        finally:
            if not handle.closed:
                with contextlib.suppress(OSError):
                    handle.close()


def _copy_decoded_headers(headers: httpx.Headers) -> list[tuple[str, str]]:
    """Copy headers for a reconstructed decoded body without stale encoding/length headers."""
    return [
        (key, value)
        for key, value in headers.multi_items()
        if key.lower() not in ("content-encoding", "content-length", "transfer-encoding")
    ]


def _check_declared_content_length(
    response: httpx.Response,
    *,
    max_bytes: int,
    action: str,
) -> None:
    if "content-encoding" in response.headers:
        return
    raw_length = response.headers.get("content-length")
    if raw_length is None:
        return
    try:
        declared = int(raw_length.strip())
    except ValueError:
        return
    if declared > max_bytes:
        raise PayloadTooLargeError(
            f"{action} declared Content-Length {declared} exceeding limit ({max_bytes} bytes).",
            status_code=response.status_code,
        )


async def _read_bounded_bytes(
    response: httpx.Response,
    *,
    max_bytes: int,
    action: str,
    truncate: bool,
) -> bytes:
    """Stream up to ``max_bytes`` decoded bytes from ``response``."""
    if not truncate:
        _check_declared_content_length(response, max_bytes=max_bytes, action=action)
    chunks: list[bytes] = []
    collected = 0
    chunk_size = min(HASH_CHUNK_SIZE, max(1, max_bytes))
    async for chunk in response.aiter_bytes(chunk_size=chunk_size):
        if not chunk:
            continue
        if collected + len(chunk) > max_bytes:
            if truncate:
                remaining = max_bytes - collected
                if remaining > 0:
                    chunks.append(chunk[:remaining])
                break
            raise PayloadTooLargeError(
                f"{action} response body exceeded maximum allowed size ({max_bytes} bytes).",
                status_code=response.status_code,
            )
        chunks.append(chunk)
        collected += len(chunk)
    return b"".join(chunks)


def _require_identity_content_encoding(response: httpx.Response, *, action: str) -> None:
    """Fail closed if a raw-wire endpoint returned a non-identity ``Content-Encoding`` header."""
    raw_values = response.headers.get_list("content-encoding")
    for raw_enc in raw_values:
        for token in raw_enc.split(","):
            cleaned = token.strip().lower()
            if cleaned not in ("", "identity"):
                raise IntegrityError(
                    f"{action} rejected unexpected Content-Encoding {raw_enc!r} "
                    "(expected identity).",
                    status_code=response.status_code,
                )


def _check_declared_raw_content_length(
    response: httpx.Response,
    *,
    max_bytes: int,
    action: str,
) -> None:
    """Enforce declared ``Content-Length`` on raw wire streams unconditionally."""
    raw_length = response.headers.get("content-length")
    if raw_length is None:
        return
    try:
        declared = int(raw_length.strip())
    except ValueError:
        return
    if declared > max_bytes:
        raise PayloadTooLargeError(
            f"{action} declared Content-Length {declared} exceeding limit ({max_bytes} bytes).",
            status_code=response.status_code,
        )


async def _iter_raw_response_chunks(
    response: httpx.Response,
    *,
    chunk_size: int = HASH_CHUNK_SIZE,
) -> AsyncIterator[bytes]:
    """Yield raw wire chunks without invoking ``httpx`` content decoders.

    Live HTTP and streaming responses always iterate ``response.aiter_raw()``. Pre-buffered
    in-memory responses (for example ``httpx.MockTransport`` returning ``Response(content=...)``,
    where ``Response.__init__`` marks ``is_stream_consumed=True``) yield slices of
    ``response.content`` after callers enforce ``_require_identity_content_encoding``.
    """
    if not response.is_stream_consumed:
        async for chunk in response.aiter_raw(chunk_size=chunk_size):
            yield chunk
        return
    try:
        raw = response.content
    except httpx.ResponseNotRead:
        return
    step = max(1, chunk_size)
    for offset in range(0, len(raw), step):
        yield raw[offset : offset + step]


async def _read_bounded_raw_bytes(
    response: httpx.Response,
    *,
    max_bytes: int,
    action: str,
    truncate: bool,
) -> bytes:
    """Stream up to ``max_bytes`` raw wire bytes via ``aiter_raw`` (never auto-decompressing)."""
    if not truncate:
        _check_declared_raw_content_length(response, max_bytes=max_bytes, action=action)
    chunks: list[bytes] = []
    collected = 0
    chunk_size = min(HASH_CHUNK_SIZE, max(1, max_bytes))
    async for chunk in _iter_raw_response_chunks(response, chunk_size=chunk_size):
        if not chunk:
            continue
        if collected + len(chunk) > max_bytes:
            if truncate:
                remaining = max_bytes - collected
                if remaining > 0:
                    chunks.append(chunk[:remaining])
                break
            raise PayloadTooLargeError(
                f"{action} response body exceeded maximum allowed size ({max_bytes} bytes).",
                status_code=response.status_code,
            )
        chunks.append(chunk)
        collected += len(chunk)
    return b"".join(chunks)


def _extract_error_detail(response: httpx.Response) -> str:
    """Safely extract a bounded, terminal-safe error message from a response body."""
    raw_detail: str
    try:
        payload = response.json()
    except ValueError:
        raw_detail = response.text
    else:
        if isinstance(payload, dict) and "detail" in payload:
            raw_detail = str(payload["detail"])
        else:
            raw_detail = str(payload)

    cleaned = sanitize_terminal_text(raw_detail, allow_newlines=False).strip()
    return cleaned[:_MAX_ERROR_DETAIL_CHARS] if cleaned else f"HTTP {response.status_code}"


def _is_h2_available() -> bool:
    """Return ``True`` when the optional ``h2`` package is installed for HTTP/2."""
    return importlib.util.find_spec("h2") is not None


def _validate_epoch(epoch: int, *, name: str = "expected_epoch") -> int:
    if isinstance(epoch, bool) or not isinstance(epoch, int) or epoch < 0:
        raise ValueError(f"{name} must be a non-negative integer.")
    return epoch


def _validate_rev(rev: int) -> int:
    if isinstance(rev, bool) or not isinstance(rev, int) or rev < 0:
        raise ValueError("Snapshot revision 'rev' must be a non-negative integer.")
    return rev


def _parse_retry_after(raw: str | None) -> float | None:
    """Parse an HTTP ``Retry-After`` header (delta-seconds or IMF-fixdate) into seconds."""
    if raw is None:
        return None
    cleaned = raw.strip()
    if not cleaned:
        return None
    try:
        seconds = float(cleaned)
    except ValueError:
        pass
    else:
        if math.isfinite(seconds) and seconds >= 0.0:
            return seconds
        return None
    try:
        dt = email.utils.parsedate_to_datetime(cleaned)
    except (TypeError, ValueError, IndexError, OverflowError):
        return None
    if dt is None:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=UTC)
    return max(0.0, dt.timestamp() - time.time())


def _extract_epoch_stale(response: httpx.Response) -> int | None:
    """Return ``current_epoch`` if an HTTP 409 JSON body signals ``EPOCH_STALE``."""
    try:
        payload = response.json()
    except ValueError:
        return None
    if not isinstance(payload, dict):
        return None
    candidate: dict[str, Any] | None = None
    if payload.get("code") == "EPOCH_STALE":
        candidate = payload
    elif isinstance(payload.get("detail"), dict) and payload["detail"].get("code") == "EPOCH_STALE":
        candidate = payload["detail"]
    if candidate is None:
        return None
    raw_epoch = candidate.get("current_epoch", 0)
    if isinstance(raw_epoch, bool) or not isinstance(raw_epoch, int) or raw_epoch < 0:
        return 0
    return raw_epoch


def _raise_for_status(response: httpx.Response, *, action: str) -> None:
    """Map non-success HTTP status codes explicitly to domain exceptions."""
    code = response.status_code
    detail = _extract_error_detail(response)
    message = f"{action} failed (HTTP {code}): {detail}"

    if code == 400:
        raise IntegrityError(message, status_code=code)
    if code == 401:
        raise UnauthorizedError(message, status_code=code)
    if code == 403:
        raise ForbiddenError(message, status_code=code)
    if code == 404:
        raise NotFoundError(message, status_code=code)
    if code == 408:
        raise NetworkError(message, status_code=code)
    if code == 409:
        stale_epoch = _extract_epoch_stale(response)
        if stale_epoch is not None:
            raise EpochStaleError(message, status_code=code, current_epoch=stale_epoch)
        raise ConflictError(message, status_code=code)
    if code == 413:
        raise PayloadTooLargeError(message, status_code=code)
    if code == 429:
        retry_after = _parse_retry_after(response.headers.get("retry-after"))
        raise RateLimitedError(message, status_code=code, retry_after=retry_after)
    if 500 <= code <= 599:
        raise ServerError(message, status_code=code)
    raise CoordinatorError(message, status_code=code)


def _raise_zstd_limit_error(*, ratio_cap: int, size_cap: int, wire_len: int) -> None:
    if ratio_cap <= size_cap:
        raise IntegrityError(
            f"PHB1 zstd frame exceeded decompression ratio guard "
            f"(max {ratio_cap} bytes for {wire_len}-byte wire payload)."
        )
    raise PayloadTooLargeError(
        f"PHB1 zstd frame exceeded raw size cap ({size_cap} bytes)."
    )


def _decompress_zstd_strict(wire: bytes, *, ratio_cap: int, size_cap: int) -> bytes:
    """Decompress exactly one zstd frame with strict size, ratio, and zero-junk guards."""
    if not wire:
        raise IntegrityError("PHB1 zstd frame payload must not be empty.")
    if ratio_cap < 0 or size_cap < 0:
        _raise_zstd_limit_error(ratio_cap=ratio_cap, size_cap=size_cap, wire_len=len(wire))
    try:
        return _phb1.decompress_zstd_strict(
            wire,
            max_raw_bytes=min(ratio_cap, size_cap),
            max_window_bytes=_MAX_ZSTD_WINDOW_BYTES,
            ratio_floor_bytes=ratio_cap,
            max_ratio=1,
        )
    except _phb1.Phb1TooLargeError as exc:
        if ratio_cap <= size_cap:
            raise IntegrityError(
                f"PHB1 zstd frame exceeded decompression ratio guard "
                f"(max {ratio_cap} bytes for {len(wire)}-byte wire payload)."
            ) from exc
        raise PayloadTooLargeError(str(exc)) from exc
    except _phb1.Phb1Error as exc:
        raise IntegrityError(str(exc)) from exc


def encode_blob_batch(
    items: Iterable[tuple[str, bytes, bool]],
    *,
    max_wire_bytes: int = DEFAULT_MAX_BATCH_WIRE_BYTES,
    max_raw_bytes: int = DEFAULT_MAX_BATCH_RAW_BYTES,
    max_blob_bytes: int = MAX_PHB1_BLOB_BYTES,
    max_frames: int = MAX_PHB1_FRAMES,
    zstd_level: int = 3,
) -> bytes:
    """Encode ``(blake3_hex, raw_bytes, compress_zstd)`` entries into a ``PHB1`` stream.

    Delegates to :func:`peerhost.shared.phb1.encode_blob_batch`, falling back to
    raw frames whenever zstd does not strictly shrink the payload or exceeds
    ``max_blob_bytes``.
    """
    _validate_positive_limit(max_wire_bytes, name="max_wire_bytes")
    _validate_positive_limit(max_raw_bytes, name="max_raw_bytes")
    _validate_positive_limit(max_blob_bytes, name="max_blob_bytes")
    _validate_positive_limit(max_frames, name="max_frames")
    try:
        return _phb1.encode_blob_batch(
            items,
            zstd_level=zstd_level,
            max_frames=max_frames,
            max_blob_bytes=max_blob_bytes,
            max_wire_bytes=max_wire_bytes,
            max_raw_bytes=max_raw_bytes,
        )
    except _phb1.Phb1TooLargeError as exc:
        raise PayloadTooLargeError(str(exc)) from exc


def decode_blob_batch(
    data: bytes | bytearray | memoryview,
    *,
    verify_hashes: bool = True,
    max_wire_bytes: int = DEFAULT_MAX_BATCH_WIRE_BYTES,
    max_raw_bytes: int = DEFAULT_MAX_BATCH_RAW_BYTES,
    max_blob_bytes: int = MAX_PHB1_BLOB_BYTES,
    max_frames: int = MAX_PHB1_FRAMES,
    expected_hashes: AbstractSet[str] | None = None,
) -> list[tuple[str, bytes]]:
    """Decode and strictly verify a ``PHB1`` binary blob batch stream.

    Delegates to :func:`peerhost.shared.phb1.decode_blob_batch` and maps framing,
    zstd ratio/magic/dictionary/trailing, unexpected-digest, and BLAKE3 errors to
    :class:`IntegrityError`, and size-limit errors to :class:`PayloadTooLargeError`.
    """
    _validate_positive_limit(max_wire_bytes, name="max_wire_bytes")
    _validate_positive_limit(max_raw_bytes, name="max_raw_bytes")
    _validate_positive_limit(max_blob_bytes, name="max_blob_bytes")
    _validate_positive_limit(max_frames, name="max_frames")
    try:
        return _phb1.decode_blob_batch(
            data,
            verify_hashes=verify_hashes,
            max_frames=max_frames,
            max_blob_bytes=max_blob_bytes,
            max_wire_bytes=max_wire_bytes,
            max_raw_bytes=max_raw_bytes,
            max_window_bytes=_MAX_ZSTD_WINDOW_BYTES,
            ratio_floor_bytes=PHB1_ZSTD_RATIO_FLOOR_BYTES,
            max_ratio=PHB1_ZSTD_MAX_RATIO,
            expected_hashes=expected_hashes,
        )
    except _phb1.Phb1TooLargeError as exc:
        raise PayloadTooLargeError(str(exc)) from exc
    except _phb1.Phb1Error as exc:
        raise IntegrityError(str(exc)) from exc


_ModelT = TypeVar("_ModelT")


def _parse_json_model(
    response: httpx.Response,
    model_cls: type[_ModelT],
    *,
    action: str,
) -> _ModelT:
    try:
        data = response.json()
    except ValueError as exc:
        raise CoordinatorError(
            f"{action} returned invalid JSON (HTTP {response.status_code}).",
            status_code=response.status_code,
        ) from exc

    validator = getattr(model_cls, "model_validate", None)
    if validator is None:  # pragma: no cover - defensive guard
        raise TypeError(f"{model_cls!r} is not a Pydantic v2 model.")
    try:
        validated: _ModelT = validator(data)
    except ValidationError as exc:
        raise CoordinatorError(
            f"{action} returned an unexpected response schema.",
            status_code=response.status_code,
        ) from exc
    return validated


def _validate_positive_limit(value: int, *, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value <= 0:
        raise ValueError(f"{name} must be a positive integer.")
    return value


async def _iter_bounded_sse_lines(
    response: httpx.Response,
    *,
    max_line_bytes: int,
    action: str,
) -> AsyncIterator[str]:
    """Yield UTF-8 SSE lines from ``response`` while enforcing ``max_line_bytes`` per line."""
    buf = bytearray()
    pending_cr = False
    first_line = True
    # Pass chunk_size=None so httpx yields each live SSE network chunk immediately
    # instead of buffering up to 64 KiB in ByteChunker before delivering events.
    async for chunk in response.aiter_bytes():
        if not chunk:
            continue
        pos = 0
        chunk_len = len(chunk)
        if pending_cr:
            pending_cr = False
            if chunk[0] == 10:  # '\n' following trailing '\r'
                pos = 1
        while pos < chunk_len:
            lf_idx = chunk.find(b"\n", pos)
            cr_idx = chunk.find(b"\r", pos)
            if lf_idx == -1 and cr_idx == -1:
                remaining = chunk_len - pos
                if len(buf) + remaining > max_line_bytes:
                    raise PayloadTooLargeError(
                        f"{action} line exceeded max_line_bytes ({max_line_bytes}).",
                        status_code=response.status_code,
                    )
                buf.extend(chunk[pos:])
                break
            if lf_idx == -1:
                idx = cr_idx
            elif cr_idx == -1:
                idx = lf_idx
            else:
                idx = min(lf_idx, cr_idx)
            seg_len = idx - pos
            if len(buf) + seg_len > max_line_bytes:
                raise PayloadTooLargeError(
                    f"{action} line exceeded max_line_bytes ({max_line_bytes}).",
                    status_code=response.status_code,
                )
            if buf:
                buf.extend(chunk[pos:idx])
                raw_line = bytes(buf)
                buf.clear()
            else:
                raw_line = chunk[pos:idx]
            text = raw_line.decode("utf-8", errors="replace")
            if first_line:
                first_line = False
                if text.startswith("\ufeff"):
                    text = text[1:]
            yield text
            if chunk[idx] == 13:  # '\r'
                if idx + 1 < chunk_len and chunk[idx + 1] == 10:
                    pos = idx + 2
                elif idx + 1 == chunk_len:
                    pending_cr = True
                    pos = idx + 1
                else:
                    pos = idx + 1
            else:
                pos = idx + 1
    if buf:
        text = bytes(buf).decode("utf-8", errors="replace")
        if first_line and text.startswith("\ufeff"):
            text = text[1:]
        yield text


class _RejectAllCookiesPolicy(http.cookiejar.DefaultCookiePolicy):
    """Cookie policy refusing to store or send cookies across presigned storage origins."""

    def set_ok(self, cookie: Any, request: Any) -> bool:
        return False

    def return_ok(self, cookie: Any, request: Any) -> bool:
        return False


def _is_link_local_or_imds_ip(ip_str: str) -> bool:
    """Return ``True`` if ``ip_str`` is link-local / cloud IMDS (169.254.0.0/16, fe80::/10)."""
    try:
        ip: ipaddress.IPv4Address | ipaddress.IPv6Address = ipaddress.ip_address(ip_str)
    except ValueError:
        return True
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return ip.is_link_local


def _is_blocked_ssrf_ip(ip_str: str) -> bool:
    """Return ``True`` if ``ip_str`` is non-public (loopback/private/link-local/CGNAT/etc.)."""
    try:
        ip: ipaddress.IPv4Address | ipaddress.IPv6Address = ipaddress.ip_address(ip_str)
    except ValueError:
        return True
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    if (
        ip.is_loopback
        or ip.is_private
        or ip.is_link_local
        or ip.is_multicast
        or ip.is_reserved
        or ip.is_unspecified
    ):
        return True
    return isinstance(ip, ipaddress.IPv4Address) and ip in _CGNAT_NETWORK


@dataclass(frozen=True, slots=True)
class _ValidatedPresignedTarget:
    """Validated presigned URL plus first-lookup pinned IP metadata to prevent DNS rebinding."""

    url: str
    connect_url: str
    host_header: str
    sni_hostname: str | None
    pinned_ip: str | None


def _build_presigned_request_params(
    target: _ValidatedPresignedTarget,
    *,
    start: int,
    end: int,
    pin_ip: bool,
) -> tuple[str, dict[str, str], dict[str, Any]]:
    """Build ``(request_url, headers, extensions)`` for one presigned ``Range`` GET."""
    headers: dict[str, str] = {
        "Range": f"bytes={start}-{end}",
        "Accept-Encoding": "identity",
    }
    extensions: dict[str, Any] = {}
    if pin_ip and target.pinned_ip is not None:
        headers["Host"] = target.host_header
        if target.sni_hostname is not None:
            extensions["sni_hostname"] = target.sni_hostname
        return target.connect_url, headers, extensions
    return target.url, headers, extensions


def _make_validated_presigned_target(
    cleaned_url: str,
    parsed: urllib.parse.SplitResult,
    *,
    scheme: str,
    hostname: str,
    ascii_host: str,
    port: int,
    is_ip_literal: bool,
    pinned_ip: str | None,
) -> _ValidatedPresignedTarget:
    host_part = f"[{ascii_host}]" if ":" in ascii_host else ascii_host
    is_default_port = (
        parsed.port is None
        or (scheme == "https" and port == 443)
        or (scheme == "http" and port == 80)
    )
    host_header = host_part if is_default_port else f"{host_part}:{port}"
    sni_hostname = ascii_host if (scheme == "https" and not is_ip_literal) else None

    if pinned_ip is not None:
        ip_host = f"[{pinned_ip}]" if ":" in pinned_ip else pinned_ip
        connect_netloc = ip_host if is_default_port else f"{ip_host}:{port}"
        connect_url = urllib.parse.urlunsplit(
            (scheme, connect_netloc, parsed.path, parsed.query, "")
        )
    else:
        connect_url = cleaned_url

    return _ValidatedPresignedTarget(
        url=cleaned_url,
        connect_url=connect_url,
        host_header=host_header,
        sni_hostname=sni_hostname,
        pinned_ip=pinned_ip,
    )


def _validate_presigned_url_sync(
    url: str,
    *,
    allow_insecure_http: bool,
    dns_resolver: Callable[[str, int], Sequence[str]] | None,
    has_custom_transport: bool,
) -> _ValidatedPresignedTarget:
    """Validate an external presigned URL, enforce SSRF/IMDS guards, and pin resolved IP."""
    if not isinstance(url, str):
        raise ValueError("Presigned URL must be a string.")
    if _CONTROL_CHAR_RE.search(url):
        raise ValueError("Presigned URL must not contain control characters.")
    cleaned = url.strip()
    if not cleaned:
        raise ValueError("Presigned URL must not be empty.")
    if any(ch.isspace() for ch in cleaned) or "\\" in cleaned:
        raise ValueError("Presigned URL must not contain whitespace or backslashes.")

    parsed = urllib.parse.urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    if scheme == "http":
        if not allow_insecure_http:
            raise ForbiddenError(
                "Insecure 'http://' presigned URL is rejected unless allow_insecure_http=True."
            )
    elif scheme != "https":
        raise ForbiddenError(
            f"Unsupported presigned URL scheme {parsed.scheme!r}; expected 'https'."
        )

    if parsed.username is not None or parsed.password is not None:
        raise ForbiddenError("Presigned URL must not embed userinfo credentials.")
    if parsed.fragment:
        raise ForbiddenError("Presigned URL must not contain a fragment.")

    hostname = parsed.hostname
    if not hostname:
        raise ValueError("Presigned URL must include a valid hostname.")
    try:
        port = parsed.port or (443 if scheme == "https" else 80)
    except ValueError as exc:
        raise ValueError("Presigned URL contains an invalid port.") from exc

    try:
        parsed_ip = ipaddress.ip_address(hostname)
    except ValueError:
        is_ip_literal = False
        parsed_ip = None
    else:
        is_ip_literal = True

    if is_ip_literal and parsed_ip is not None:
        ascii_host = str(parsed_ip)
    else:
        try:
            ascii_host = hostname.encode("idna").decode("ascii")
        except UnicodeError as exc:
            raise ValueError(
                f"Presigned URL contains an invalid IDNA hostname: {hostname!r}."
            ) from exc

    ip_check = _is_link_local_or_imds_ip if allow_insecure_http else _is_blocked_ssrf_ip

    if not allow_insecure_http:
        host_norm = ascii_host.rstrip(".").lower()
        if host_norm == "localhost" or host_norm.endswith(".localhost"):
            raise ForbiddenError("Presigned URL targeting localhost is blocked by SSRF policy.")

    if is_ip_literal:
        if ip_check(ascii_host):
            raise ForbiddenError(
                f"Presigned URL target IP '{hostname}' is blocked by SSRF policy."
            )
        return _make_validated_presigned_target(
            cleaned,
            parsed,
            scheme=scheme,
            hostname=hostname,
            ascii_host=ascii_host,
            port=port,
            is_ip_literal=True,
            pinned_ip=ascii_host,
        )

    if dns_resolver is not None:
        resolved_ips = list(dns_resolver(ascii_host, port))
        if not resolved_ips:
            raise NetworkError(f"DNS resolution returned no addresses for '{hostname}'.")
        canonical_ips: list[str] = []
        for ip_str in resolved_ips:
            if "%" in ip_str or ip_check(ip_str):
                raise ForbiddenError(
                    f"Presigned URL host '{hostname}' resolved to blocked IP '{ip_str}'."
                )
            canonical_ips.append(str(ipaddress.ip_address(ip_str)))
        return _make_validated_presigned_target(
            cleaned,
            parsed,
            scheme=scheme,
            hostname=hostname,
            ascii_host=ascii_host,
            port=port,
            is_ip_literal=False,
            pinned_ip=canonical_ips[0],
        )

    try:
        infos = socket.getaddrinfo(ascii_host, port, type=socket.SOCK_STREAM)
    except (socket.gaierror, OSError, UnicodeError) as exc:
        if has_custom_transport and isinstance(exc, socket.gaierror):
            return _make_validated_presigned_target(
                cleaned,
                parsed,
                scheme=scheme,
                hostname=hostname,
                ascii_host=ascii_host,
                port=port,
                is_ip_literal=False,
                pinned_ip=None,
            )
        raise NetworkError(f"DNS resolution failed for presigned host '{hostname}'.") from exc

    resolved_ips = []
    for info in infos:
        sockaddr = info[4]
        if sockaddr and isinstance(sockaddr[0], str):
            resolved_ips.append(sockaddr[0])
    if not resolved_ips:
        raise NetworkError(f"DNS resolution returned no addresses for '{hostname}'.")
    canonical_ips = []
    for ip_str in resolved_ips:
        if "%" in ip_str or ip_check(ip_str):
            raise ForbiddenError(
                f"Presigned URL host '{hostname}' resolved to blocked IP '{ip_str}'."
            )
        canonical_ips.append(str(ipaddress.ip_address(ip_str)))
    return _make_validated_presigned_target(
        cleaned,
        parsed,
        scheme=scheme,
        hostname=hostname,
        ascii_host=ascii_host,
        port=port,
        is_ip_literal=False,
        pinned_ip=canonical_ips[0],
    )


def _decode_presigned_slice(
    wire_bytes: bytes,
    *,
    flags: int,
    raw_len: int | None,
    expected_hash: str | None,
) -> bytes:
    """Decode a verified presigned pack byte slice without importing ``peerhost.server``."""
    if isinstance(flags, bool) or not isinstance(flags, int) or flags not in (
        BLOB_FLAG_RAW,
        BLOB_FLAG_ZSTD,
    ):
        raise IntegrityError(f"Unsupported presigned pack slice flags: {flags!r}.")
    if raw_len is not None and (
        isinstance(raw_len, bool)
        or not isinstance(raw_len, int)
        or raw_len < 0
        or raw_len > MAX_PHB1_BLOB_BYTES
    ):
        raise IntegrityError(f"Invalid presigned slice raw_len: {raw_len!r}.")

    validated_hash: str | None = None
    if expected_hash is not None:
        try:
            validated_hash = validate_blake3_hex(expected_hash, name="expected_hash")
        except ValueError as exc:
            raise IntegrityError(str(exc)) from exc

    if flags == BLOB_FLAG_RAW:
        if raw_len is not None and len(wire_bytes) != raw_len:
            raise IntegrityError(
                f"Presigned raw slice length mismatch: expected {raw_len}, got {len(wire_bytes)}."
            )
        raw = wire_bytes
    else:
        cap = raw_len if raw_len is not None else MAX_PHB1_BLOB_BYTES
        try:
            raw = _phb1.decompress_zstd_strict(
                wire_bytes,
                max_raw_bytes=cap,
                max_window_bytes=_MAX_ZSTD_WINDOW_BYTES,
            )
        except _phb1.Phb1TooLargeError as exc:
            raise PayloadTooLargeError(str(exc)) from exc
        except _phb1.Phb1Error as exc:
            raise IntegrityError(str(exc)) from exc
        if raw_len is not None and len(raw) != raw_len:
            raise IntegrityError(
                f"Presigned zstd slice raw length mismatch: expected {raw_len}, got {len(raw)}."
            )

    if validated_hash is not None:
        actual = blake3_bytes(raw) if raw else EMPTY_BLAKE3
        if not verify_blake3(actual, validated_hash):
            raise IntegrityError(
                f"Presigned slice BLAKE3 mismatch: expected {validated_hash}, got {actual}."
            )
    return raw


class _StreamingSingleFrameZstdDecompressor:
    """Bounded streaming single-frame Zstd decoder safe for ``CONTENTSIZE_UNKNOWN`` streams."""

    def __init__(
        self,
        *,
        max_raw_bytes: int,
        action: str,
        ratio_floor_bytes: int = _MANIFEST_ZSTD_RATIO_FLOOR_BYTES,
        max_ratio: int = _MANIFEST_ZSTD_MAX_EXPANSION_RATIO,
    ) -> None:
        self._zstd = _phb1._import_zstandard()
        self._max_raw_bytes = max_raw_bytes
        self._ratio_floor_bytes = max(0, int(ratio_floor_bytes))
        self._max_ratio = max(1, int(max_ratio))
        self._action = action
        self._head_buf = bytearray()
        self._header_checked = False
        self._dobj: Any = None
        self._out = bytearray()
        self._wire_bytes = 0
        self._slice_size = 64

    def _check_output_bounds(self, next_out_len: int) -> None:
        if next_out_len > self._max_raw_bytes:
            raise PayloadTooLargeError(
                f"{self._action} decompressed stream exceeded maximum allowed size "
                f"({self._max_raw_bytes} bytes)."
            )
        ratio_limit = max(self._ratio_floor_bytes, self._wire_bytes * self._max_ratio)
        if next_out_len > ratio_limit:
            raise IntegrityError(
                f"{self._action} zstd expansion ({next_out_len} bytes from "
                f"{self._wire_bytes} wire bytes) exceeds ratio limit ({ratio_limit} bytes)."
            )

    def _init_header_and_feed_head(self) -> None:
        if len(self._head_buf) < 4:
            raise IntegrityError(f"{self._action} zstd stream truncated before frame magic.")
        head_bytes = bytes(self._head_buf)
        if head_bytes[:4] != ZSTD_MAGIC:
            if 0x50 <= head_bytes[0] <= 0x5F and head_bytes[1:4] == b"\x2a\x4d\x18":
                raise IntegrityError(f"{self._action} must not contain skippable zstd frames.")
            raise IntegrityError(f"{self._action} does not start with valid zstd magic.")
        try:
            params = self._zstd.get_frame_parameters(head_bytes)
        except self._zstd.ZstdError as exc:
            raise IntegrityError(f"{self._action} malformed zstd frame header: {exc}") from exc
        if params.dict_id != 0:
            raise IntegrityError(f"{self._action} must not require a zstd dictionary.")
        if params.content_size == self._zstd.CONTENTSIZE_ERROR:
            raise IntegrityError(f"{self._action} has invalid zstd frame content size.")
        if params.window_size > _MAX_ZSTD_WINDOW_BYTES:
            raise PayloadTooLargeError(
                f"{self._action} zstd window size ({params.window_size}) exceeds limit "
                f"({_MAX_ZSTD_WINDOW_BYTES} bytes)."
            )
        if (
            params.content_size != self._zstd.CONTENTSIZE_UNKNOWN
            and int(params.content_size) > self._max_raw_bytes
        ):
            raise PayloadTooLargeError(
                f"{self._action} declared uncompressed size ({int(params.content_size)}) "
                f"exceeds limit ({self._max_raw_bytes} bytes)."
            )
        dctx = self._zstd.ZstdDecompressor(max_window_size=_MAX_ZSTD_WINDOW_BYTES)
        self._dobj = dctx.decompressobj(write_size=HASH_CHUNK_SIZE, read_across_frames=False)
        self._header_checked = True
        self._head_buf.clear()
        self._feed_view(memoryview(head_bytes))

    def _feed_view(self, view: memoryview) -> None:
        dobj = self._dobj
        if dobj.eof:
            raise IntegrityError(
                f"{self._action} contains trailing bytes or multiple zstd frames."
            )
        pos = 0
        total = len(view)
        try:
            while pos < total and not dobj.eof:
                step = min(self._slice_size, total - pos)
                piece = dobj.decompress(view[pos : pos + step])
                pos += step
                self._wire_bytes += step
                self._check_output_bounds(len(self._out) + len(piece))
                if piece:
                    self._out.extend(piece)
                if len(piece) > step * 4:
                    self._slice_size = 64
                else:
                    self._slice_size = min(512, self._slice_size * 2)
        except self._zstd.ZstdError as exc:
            raise IntegrityError(f"{self._action} invalid zstd payload: {exc}") from exc
        if dobj.eof and pos < total:
            raise IntegrityError(
                f"{self._action} contains trailing bytes or multiple zstd frames."
            )

    def feed(self, chunk: bytes) -> None:
        if not chunk:
            return
        if not self._header_checked:
            self._head_buf.extend(chunk)
            if len(self._head_buf) < 32:
                return
            self._init_header_and_feed_head()
            return
        self._feed_view(memoryview(chunk))

    def finish(self) -> bytes:
        if not self._header_checked:
            if not self._head_buf:
                raise IntegrityError(f"{self._action} returned empty zstd stream.")
            self._init_header_and_feed_head()
        dobj = self._dobj
        try:
            tail = dobj.flush()
        except self._zstd.ZstdError as exc:
            raise IntegrityError(f"{self._action} invalid zstd trailer: {exc}") from exc
        if tail:
            self._check_output_bounds(len(self._out) + len(tail))
            self._out.extend(tail)
        if not dobj.eof:
            raise IntegrityError(f"{self._action} zstd frame is truncated before EOF.")
        if dobj.unused_data or dobj.unconsumed_tail:
            raise IntegrityError(
                f"{self._action} contains trailing bytes or multiple zstd frames."
            )
        result = bytes(self._out)
        self._out.clear()
        return result


class HttpxCoordinatorAdapter:
    """Production :class:`ScalingCoordinatorPort` backed by a pooled ``httpx.AsyncClient``."""

    def __init__(
        self,
        server_url: str,
        *,
        api_key: str = "",
        node_id: str | None = None,
        request_timeout: float = 30.0,
        transfer_timeout: float = 300.0,
        allow_insecure_http: bool = False,
        max_download_bytes: int = DEFAULT_MAX_DOWNLOAD_BYTES,
        max_manifest_bytes: int = DEFAULT_MAX_MANIFEST_BYTES,
        use_http2: bool = True,
        keepalive_expiry_seconds: float = 60.0,
        max_connections: int = 100,
        max_keepalive_connections: int = 20,
        transport: httpx.AsyncBaseTransport | None = None,
        presigned_transport: httpx.AsyncBaseTransport | None = None,
        presigned_dns_resolver: Callable[[str, int], Sequence[str]] | None = None,
    ) -> None:
        self._allow_insecure_http = bool(allow_insecure_http)
        self._base_url = validate_server_url(
            server_url, allow_insecure_http=self._allow_insecure_http
        )
        self._api_key = api_key.strip()
        if _CONTROL_CHAR_RE.search(self._api_key):
            raise ValueError("api_key must not contain control characters.")
        self._node_id: str | None = None
        if node_id is not None:
            if not isinstance(node_id, str):
                raise ValueError("node_id must be a string.")
            cleaned_node_id = node_id.strip()
            if cleaned_node_id:
                self._node_id = validate_safe_identifier(cleaned_node_id, name="node_id")
        if request_timeout <= 0 or transfer_timeout <= 0:
            raise ValueError("Timeouts must be positive numbers.")
        if (
            isinstance(keepalive_expiry_seconds, bool)
            or not isinstance(keepalive_expiry_seconds, (int, float))
            or not math.isfinite(keepalive_expiry_seconds)
            or keepalive_expiry_seconds <= 0
        ):
            raise ValueError("keepalive_expiry_seconds must be a positive finite number.")
        self._max_download_bytes = _validate_positive_limit(
            max_download_bytes, name="max_download_bytes"
        )
        self._max_manifest_bytes = _validate_positive_limit(
            max_manifest_bytes, name="max_manifest_bytes"
        )
        self._max_connections = _validate_positive_limit(max_connections, name="max_connections")
        self._max_keepalive_connections = _validate_positive_limit(
            max_keepalive_connections, name="max_keepalive_connections"
        )
        self._use_http2 = bool(use_http2)
        self._keepalive_expiry_seconds = float(keepalive_expiry_seconds)
        self._limits = httpx.Limits(
            max_connections=self._max_connections,
            max_keepalive_connections=self._max_keepalive_connections,
            keepalive_expiry=self._keepalive_expiry_seconds,
        )
        connect_timeout = min(10.0, request_timeout)
        self._request_timeout = httpx.Timeout(
            connect=connect_timeout,
            read=request_timeout,
            write=request_timeout,
            pool=request_timeout,
        )
        self._transfer_timeout = httpx.Timeout(
            connect=connect_timeout,
            read=transfer_timeout,
            write=transfer_timeout,
            pool=request_timeout,
        )
        self._sse_timeout = httpx.Timeout(
            connect=connect_timeout,
            read=None,
            write=request_timeout,
            pool=request_timeout,
        )
        self._transport = transport
        self._presigned_transport = presigned_transport
        self._presigned_dns_resolver = presigned_dns_resolver
        self._client: httpx.AsyncClient | None = None
        self._presigned_client: httpx.AsyncClient | None = None
        self._http2_active: bool = False
        self._commit_zstd_unsupported: bool = False

    @classmethod
    def from_settings(
        cls,
        settings: ClientSettings,
        *,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> HttpxCoordinatorAdapter:
        """Build an adapter directly from validated :class:`ClientSettings`."""
        return cls(
            settings.server_url,
            api_key=settings.api_key,
            node_id=settings.host_id,
            request_timeout=settings.request_timeout,
            transfer_timeout=settings.transfer_timeout,
            allow_insecure_http=settings.allow_insecure_http,
            max_download_bytes=settings.max_download_bytes,
            max_manifest_bytes=settings.max_manifest_bytes,
            use_http2=settings.use_http2,
            keepalive_expiry_seconds=settings.keepalive_expiry_seconds,
            transport=transport,
        )

    @property
    def base_url(self) -> str:
        """Normalized base URL (without trailing slash)."""
        return self._base_url

    @property
    def node_id(self) -> str | None:
        """Optional validated peer identifier sent via ``X-PeerHost-Node-Id``."""
        return self._node_id

    @property
    def http2_active(self) -> bool:
        """Return ``True`` when the active ``httpx.AsyncClient`` negotiated HTTP/2 support."""
        return self._http2_active

    @property
    def limits(self) -> httpx.Limits:
        """Configured pooled connection and keepalive limits."""
        return self._limits

    def _should_enable_http2(self) -> bool:
        if not self._use_http2 or self._transport is not None:
            return False
        if not _is_h2_available():
            logger.debug("[API] Optional 'h2' package unavailable; falling back to HTTP/1.1.")
            return False
        return True

    def _default_headers(self) -> dict[str, str]:
        headers: dict[str, str] = {}
        if self._api_key:
            headers[API_KEY_HEADER] = self._api_key
        return headers

    def _auth_headers(self, token: str) -> dict[str, str]:
        cleaned = token.strip()
        if not cleaned or _CONTROL_CHAR_RE.search(cleaned):
            raise UnauthorizedError("Missing or malformed session token.")
        return {"Authorization": f"Bearer {cleaned}"}

    async def open(self) -> None:
        """Initialize the pooled :class:`httpx.AsyncClient` if not already open."""
        if self._client is not None and not self._client.is_closed:
            return
        enable_http2 = self._should_enable_http2()
        self._client = httpx.AsyncClient(
            base_url=self._base_url,
            headers=self._default_headers(),
            timeout=self._request_timeout,
            limits=self._limits,
            http2=enable_http2,
            follow_redirects=False,
            transport=self._transport,
        )
        self._http2_active = enable_http2

    async def _ensure_presigned_client(self) -> httpx.AsyncClient:
        """Return the dedicated unauthenticated client for external presigned pack URLs."""
        if self._presigned_client is None or self._presigned_client.is_closed:
            enable_h2 = (
                self._use_http2
                and self._presigned_transport is None
                and _is_h2_available()
            )
            reject_cookies = http.cookiejar.CookieJar(policy=_RejectAllCookiesPolicy())
            self._presigned_client = httpx.AsyncClient(
                headers={},
                cookies=reject_cookies,
                timeout=self._transfer_timeout,
                limits=self._limits,
                http2=enable_h2,
                follow_redirects=False,
                trust_env=False,
                transport=self._presigned_transport,
            )
        return self._presigned_client

    async def close(self) -> None:
        """Close the pooled Coordinator and presigned :class:`httpx.AsyncClient` instances."""
        if self._client is not None and not self._client.is_closed:
            await self._client.aclose()
        self._client = None
        if self._presigned_client is not None and not self._presigned_client.is_closed:
            await self._presigned_client.aclose()
        self._presigned_client = None
        self._http2_active = False

    async def __aenter__(self) -> HttpxCoordinatorAdapter:
        await self.open()
        return self

    async def __aexit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        await self.close()

    async def _ensure_client(self) -> httpx.AsyncClient:
        if self._client is None or self._client.is_closed:
            await self.open()
        if self._client is None:  # pragma: no cover - defensive invariant
            raise RuntimeError("HTTP client failed to initialize.")
        return self._client

    async def _request(
        self,
        method: str,
        path: str,
        *,
        action: str,
        expected_statuses: tuple[int, ...],
        json_body: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
        content: bytes | AsyncIterator[bytes] | None = None,
        timeout: httpx.Timeout | None = None,
        max_response_bytes: int = _DEFAULT_MAX_CONTROL_RESPONSE_BYTES,
    ) -> httpx.Response:
        client = await self._ensure_client()
        try:
            async with client.stream(
                method,
                path,
                json=json_body,
                headers=headers,
                content=content,
                timeout=timeout or self._request_timeout,
            ) as response:
                safe_headers = _copy_decoded_headers(response.headers)
                if response.status_code not in expected_statuses:
                    err_body = await _read_bounded_bytes(
                        response,
                        max_bytes=_MAX_ERROR_BODY_BYTES,
                        action=action,
                        truncate=True,
                    )
                    err_resp = httpx.Response(
                        status_code=response.status_code,
                        headers=safe_headers,
                        content=err_body,
                    )
                    _raise_for_status(err_resp, action=action)

                if response.status_code in (204, 304):
                    return httpx.Response(
                        status_code=response.status_code,
                        headers=safe_headers,
                        content=b"",
                    )

                body = await _read_bounded_bytes(
                    response,
                    max_bytes=max_response_bytes,
                    action=action,
                    truncate=False,
                )
                return httpx.Response(
                    status_code=response.status_code,
                    headers=safe_headers,
                    content=body,
                )
        except CoordinatorError:
            raise
        except httpx.HTTPError as exc:
            raise NetworkError(f"{action} network error: {type(exc).__name__}") from exc

    async def _stream_download(
        self,
        url_path: str,
        dest: DownloadSink,
        *,
        action: str,
        token: str | None = None,
        max_bytes: int | None = None,
    ) -> int:
        if max_bytes is not None and (
            isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 0
        ):
            raise ValueError("max_bytes must be a non-negative integer.")
        effective_max = self._max_download_bytes if max_bytes is None else max_bytes
        headers: dict[str, str] = {"Accept-Encoding": "identity"}
        if token:
            headers.update(self._auth_headers(token))
        client = await self._ensure_client()
        total_bytes = 0
        try:
            async with client.stream(
                "GET",
                url_path,
                headers=headers,
                timeout=self._transfer_timeout,
            ) as response:
                if response.status_code != 200:
                    err_body = await _read_bounded_bytes(
                        response,
                        max_bytes=_MAX_ERROR_BODY_BYTES,
                        action=action,
                        truncate=True,
                    )
                    err_resp = httpx.Response(
                        status_code=response.status_code,
                        headers=_copy_decoded_headers(response.headers),
                        content=err_body,
                    )
                    _raise_for_status(err_resp, action=action)

                _check_declared_content_length(
                    response,
                    max_bytes=effective_max,
                    action=action,
                )
                chunk_size = min(HASH_CHUNK_SIZE, max(1, effective_max))
                async for chunk in response.aiter_bytes(chunk_size=chunk_size):
                    if not chunk:
                        continue
                    next_total = total_bytes + len(chunk)
                    if next_total > effective_max:
                        raise PayloadTooLargeError(
                            f"{action} exceeded maximum allowed size ({effective_max} bytes).",
                            status_code=response.status_code,
                        )
                    await _write_chunk_to_sink(dest, chunk)
                    total_bytes = next_total
        except CoordinatorError:
            raise
        except httpx.HTTPError as exc:
            raise NetworkError(f"{action} network error: {type(exc).__name__}") from exc
        return total_bytes

    async def claim_session(self, host_id: str) -> SessionClaimResponse:
        payload = SessionCreate(host_id=host_id).model_dump()
        response = await self._request(
            "POST",
            ROUTE_WORLD_SESSION,
            action="Claim session",
            expected_statuses=(200, 201),
            json_body=payload,
        )
        return _parse_json_model(response, SessionClaimResponse, action="Claim session")

    async def heartbeat(
        self,
        token: str,
        *,
        expected_epoch: int | None = None,
    ) -> SessionHeartbeatResponse:
        headers = self._auth_headers(token)
        if expected_epoch is not None:
            headers[EPOCH_HEADER] = str(_validate_epoch(expected_epoch))
        response = await self._request(
            "POST",
            ROUTE_WORLD_SESSION_HEARTBEAT,
            action="Heartbeat",
            expected_statuses=(200,),
            headers=headers,
        )
        return _parse_json_model(response, SessionHeartbeatResponse, action="Heartbeat")

    async def request_handoff(
        self,
        token: str,
        *,
        target_host_id: str | None = None,
        reason: str = "",
        expected_epoch: int | None = None,
    ) -> HandoffStateResponse:
        """Initiate a coordinated Lease Lock handoff via ``POST /world/session/handoff``."""
        validated_epoch = (
            _validate_epoch(expected_epoch) if expected_epoch is not None else None
        )
        payload = HandoffRequest(
            target_host_id=target_host_id,
            reason=reason,
            expected_epoch=validated_epoch,
        ).model_dump(exclude_none=True)
        headers = self._auth_headers(token)
        if validated_epoch is not None:
            headers[EPOCH_HEADER] = str(validated_epoch)
        response = await self._request(
            "POST",
            f"{ROUTE_WORLD_SESSION}/handoff",
            action="Request handoff",
            expected_statuses=(200,),
            headers=headers,
            json_body=payload,
            timeout=self._transfer_timeout,
        )
        return _parse_json_model(response, HandoffStateResponse, action="Request handoff")

    async def get_session_status(self) -> SessionStatusResponse:
        response = await self._request(
            "GET",
            ROUTE_WORLD_SESSION,
            action="Get session status",
            expected_statuses=(200,),
        )
        return _parse_json_model(response, SessionStatusResponse, action="Get session status")

    async def release_session(self, token: str) -> None:
        await self._request(
            "DELETE",
            ROUTE_WORLD_SESSION,
            action="Release session",
            expected_statuses=(200, 204),
            headers=self._auth_headers(token),
        )

    async def get_world_config(self) -> WorldSyncConfigResponse:
        response = await self._request(
            "GET",
            ROUTE_WORLD_CONFIG,
            action="Get world config",
            expected_statuses=(200,),
        )
        return _parse_json_model(response, WorldSyncConfigResponse, action="Get world config")

    async def get_world_manifest(self) -> WorldManifestResponse:
        response = await self._request(
            "GET",
            ROUTE_WORLD_MANIFEST,
            action="Get world manifest",
            expected_statuses=(200,),
            max_response_bytes=self._max_manifest_bytes,
        )
        return _parse_json_model(response, WorldManifestResponse, action="Get world manifest")

    async def get_world_manifest_cached(
        self,
        *,
        if_none_match: str | None = None,
    ) -> tuple[WorldManifestResponse | None, str | None]:
        """Fetch World manifest with ``If-None-Match``, returning ``(None, etag)`` on HTTP 304."""
        headers: dict[str, str] | None = None
        if if_none_match is not None:
            cleaned = if_none_match.strip()
            if cleaned and not _CONTROL_CHAR_RE.search(cleaned):
                headers = {"If-None-Match": cleaned}
        response = await self._request(
            "GET",
            ROUTE_WORLD_MANIFEST,
            action="Get world manifest",
            expected_statuses=(200, 304),
            headers=headers,
            max_response_bytes=self._max_manifest_bytes,
        )
        etag = response.headers.get("etag")
        if response.status_code == 304:
            return None, etag or (headers["If-None-Match"] if headers else None)
        manifest = _parse_json_model(response, WorldManifestResponse, action="Get world manifest")
        return manifest, etag

    async def download_world_file(
        self,
        relative_path: str,
        dest: DownloadSink,
        *,
        token: str | None = None,
        max_bytes: int | None = None,
    ) -> int:
        encoded = encode_url_path(relative_path)
        url_path = f"{ROUTE_WORLD_FILES}/{encoded}"
        return await self._stream_download(
            url_path,
            dest,
            action=f"Download '{relative_path}'",
            token=token,
            max_bytes=max_bytes,
        )

    async def upload_world_file(
        self,
        relative_path: str,
        file_path: Path,
        file_hash: str,
        token: str,
        *,
        expected_epoch: int | None = None,
    ) -> FileUploadResponse:
        encoded = encode_url_path(relative_path)
        url_path = f"{ROUTE_WORLD_FILES}/{encoded}"
        file_stat = await anyio.to_thread.run_sync(file_path.stat)
        headers: dict[str, str] = {
            **self._auth_headers(token),
            FILE_HASH_HEADER: file_hash.lower(),
            "Content-Type": "application/octet-stream",
            "Content-Length": str(file_stat.st_size),
        }
        if expected_epoch is not None:
            headers[EPOCH_HEADER] = str(_validate_epoch(expected_epoch))
        response = await self._request(
            "POST",
            url_path,
            action=f"Upload '{relative_path}'",
            expected_statuses=(200, 201),
            headers=headers,
            content=_stream_file_chunks(file_path, chunk_size=HASH_CHUNK_SIZE),
            timeout=self._transfer_timeout,
        )
        if not response.content:
            return FileUploadResponse(message="Uploaded")
        return _parse_json_model(
            response,
            FileUploadResponse,
            action=f"Upload '{relative_path}'",
        )

    async def delete_world_file(
        self,
        relative_path: str,
        token: str,
        *,
        expected_epoch: int | None = None,
    ) -> None:
        """Delete a single World file under the active Host Lease Lock."""
        encoded = encode_url_path(relative_path)
        url_path = f"{ROUTE_WORLD_FILES}/{encoded}"
        headers = self._auth_headers(token)
        if expected_epoch is not None:
            headers[EPOCH_HEADER] = str(_validate_epoch(expected_epoch))
        await self._request(
            "DELETE",
            url_path,
            action=f"Delete '{relative_path}'",
            expected_statuses=(200, 204),
            headers=headers,
        )

    async def find_missing_blobs(
        self,
        hashes: Sequence[str],
        token: str,
        *,
        expected_epoch: int | None = None,
    ) -> BlobsMissingResponse:
        """Query which BLAKE3 hashes are absent from the Coordinator CAS store."""
        payload = BlobsMissingRequest(hashes=list(hashes)).model_dump()
        headers = self._auth_headers(token)
        if expected_epoch is not None:
            headers[EPOCH_HEADER] = str(_validate_epoch(expected_epoch))
        response = await self._request(
            "POST",
            ROUTE_WORLD_BLOBS_MISSING,
            action="Find missing blobs",
            expected_statuses=(200,),
            headers=headers,
            json_body=payload,
        )
        return _parse_json_model(response, BlobsMissingResponse, action="Find missing blobs")

    async def upload_blob_batch(
        self,
        items: Iterable[tuple[str, bytes, bool]],
        token: str,
        *,
        expected_epoch: int | None = None,
    ) -> BlobBatchUploadResponse:
        """Encode and upload a ``PHB1`` binary blob batch to ``POST /world/blobs/batch``."""
        wire = await anyio.to_thread.run_sync(lambda: encode_blob_batch(items))
        headers: dict[str, str] = {
            **self._auth_headers(token),
            "Content-Type": BLOB_BATCH_CONTENT_TYPE,
            "Content-Length": str(len(wire)),
        }
        if expected_epoch is not None:
            headers[EPOCH_HEADER] = str(_validate_epoch(expected_epoch))
        response = await self._request(
            "POST",
            ROUTE_WORLD_BLOBS_BATCH,
            action="Upload blob batch",
            expected_statuses=(200, 201),
            headers=headers,
            content=wire,
            timeout=self._transfer_timeout,
        )
        return _parse_json_model(response, BlobBatchUploadResponse, action="Upload blob batch")

    async def fetch_blob_batch(
        self,
        hashes: Sequence[str],
        *,
        zstd_hashes: Sequence[str] = (),
        token: str | None = None,
    ) -> dict[str, bytes]:
        """Fetch, decompress, and BLAKE3-verify a ``PHB1`` blob batch."""
        payload = BlobsFetchRequest(
            hashes=list(hashes),
            zstd_hashes=list(zstd_hashes),
        ).model_dump()
        expected_hashes = set(payload["hashes"])
        headers: dict[str, str] = {
            "Accept": BLOB_BATCH_CONTENT_TYPE,
            "Accept-Encoding": "identity",
        }
        if token:
            headers.update(self._auth_headers(token))
        response = await self._request(
            "POST",
            ROUTE_WORLD_BLOBS_FETCH,
            action="Fetch blob batch",
            expected_statuses=(200,),
            headers=headers,
            json_body=payload,
            timeout=self._transfer_timeout,
            max_response_bytes=DEFAULT_MAX_BATCH_WIRE_BYTES,
        )
        frames = await anyio.to_thread.run_sync(
            lambda: decode_blob_batch(
                response.content,
                verify_hashes=True,
                expected_hashes=expected_hashes,
            )
        )
        return dict(frames)

    async def commit_snapshot(
        self,
        request: SnapshotCommitRequest,
        token: str,
    ) -> SnapshotSummary:
        """Atomically commit a new World Snapshot revision via ``POST /world/snapshots``.

        Automatically compresses JSON payloads larger than 256 KiB using
        ``Content-Encoding: zstd`` and transparently falls back to uncompressed JSON if an
        older Coordinator responds with HTTP ``415 Unsupported Media Type``.
        """
        base_headers = {
            **self._auth_headers(token),
            EPOCH_HEADER: str(_validate_epoch(request.expected_epoch)),
            "Content-Type": "application/json",
        }
        raw_json = await anyio.to_thread.run_sync(
            lambda: request.model_dump_json().encode("utf-8")
        )
        response: httpx.Response | None = None
        if len(raw_json) > _COMMIT_ZSTD_THRESHOLD_BYTES and not self._commit_zstd_unsupported:
            def _compress_commit() -> bytes:
                zstd = _phb1._import_zstandard()
                return bytes(zstd.ZstdCompressor(level=3).compress(raw_json))

            compressed = await anyio.to_thread.run_sync(_compress_commit)
            ratio_limit = max(
                PHB1_ZSTD_RATIO_FLOOR_BYTES,
                len(compressed) * _COMMIT_ZSTD_MAX_RATIO,
            )
            if len(compressed) < len(raw_json) and len(raw_json) <= ratio_limit:
                zstd_headers = {
                    **base_headers,
                    "Content-Encoding": "zstd",
                    "Content-Length": str(len(compressed)),
                }
                try:
                    response = await self._request(
                        "POST",
                        ROUTE_WORLD_SNAPSHOTS,
                        action="Commit snapshot",
                        expected_statuses=(200, 201),
                        headers=zstd_headers,
                        content=compressed,
                        timeout=self._transfer_timeout,
                    )
                except CoordinatorError as exc:
                    if exc.status_code != 415:
                        raise
                    self._commit_zstd_unsupported = True
                    logger.info(
                        "[API] Coordinator returned HTTP 415 for zstd commit; retrying "
                        "uncompressed."
                    )

        if response is None:
            plain_headers = {
                **base_headers,
                "Content-Length": str(len(raw_json)),
            }
            response = await self._request(
                "POST",
                ROUTE_WORLD_SNAPSHOTS,
                action="Commit snapshot",
                expected_statuses=(200, 201),
                headers=plain_headers,
                content=raw_json,
                timeout=self._transfer_timeout,
            )

        try:
            raw_payload = response.json()
        except ValueError as exc:
            raise CoordinatorError(
                f"Commit snapshot returned invalid JSON (HTTP {response.status_code}).",
                status_code=response.status_code,
            ) from exc
        if isinstance(raw_payload, dict) and isinstance(raw_payload.get("summary"), dict):
            return _parse_json_model(
                response, SnapshotDetailResponse, action="Commit snapshot"
            ).summary
        return _parse_json_model(response, SnapshotSummary, action="Commit snapshot")

    def _snapshot_read_headers(
        self,
        *,
        if_none_match: str | None = None,
        token: str | None = None,
    ) -> dict[str, str]:
        headers: dict[str, str] = {}
        if self._node_id:
            headers[NODE_ID_HEADER] = self._node_id
        if token:
            headers.update(self._auth_headers(token))
        if if_none_match is not None:
            cleaned = if_none_match.strip()
            if cleaned and not _CONTROL_CHAR_RE.search(cleaned):
                headers["If-None-Match"] = cleaned
        return headers

    async def get_snapshot(
        self,
        rev: int | None = None,
        *,
        if_none_match: str | None = None,
        token: str | None = None,
    ) -> tuple[SnapshotDetailResponse | None, str | None]:
        """Fetch snapshot ``rev`` (or ``latest``) with optional ``If-None-Match`` / ``304``."""
        segment = "latest" if rev is None else str(_validate_rev(rev))
        url_path = f"{ROUTE_WORLD_SNAPSHOTS}/{segment}"
        headers = self._snapshot_read_headers(if_none_match=if_none_match, token=token)
        response = await self._request(
            "GET",
            url_path,
            action=f"Get snapshot {segment}",
            expected_statuses=(200, 304),
            headers=headers or None,
            max_response_bytes=self._max_manifest_bytes,
        )
        etag = response.headers.get("etag")
        if response.status_code == 304:
            return None, etag or headers.get("If-None-Match")
        detail = _parse_json_model(
            response,
            SnapshotDetailResponse,
            action=f"Get snapshot {segment}",
        )
        return detail, etag or detail.summary.etag or None

    async def get_snapshot_delta(
        self,
        base_rev: int,
        *,
        target_rev: int | None = None,
        if_none_match: str | None = None,
        token: str | None = None,
    ) -> tuple[SnapshotDeltaResponse | None, str | None]:
        """Fetch incremental file delta between ``base_rev`` and ``target_rev`` (or ``latest``)."""
        validated_base = _validate_rev(base_rev)
        target_seg = "latest" if target_rev is None else str(_validate_rev(target_rev))
        url_path = f"{ROUTE_WORLD_SNAPSHOTS}/{validated_base}/delta/{target_seg}"
        headers = self._snapshot_read_headers(if_none_match=if_none_match, token=token)
        response = await self._request(
            "GET",
            url_path,
            action=f"Get snapshot delta {validated_base}->{target_seg}",
            expected_statuses=(200, 304),
            headers=headers or None,
            max_response_bytes=self._max_manifest_bytes,
        )
        etag = response.headers.get("etag")
        if response.status_code == 304:
            return None, etag or headers.get("If-None-Match")
        delta = _parse_json_model(
            response,
            SnapshotDeltaResponse,
            action=f"Get snapshot delta {validated_base}->{target_seg}",
        )
        return delta, etag or delta.summary.etag or None

    async def get_snapshot_manifest_zstd(
        self,
        rev: int | None = None,
        *,
        if_none_match: str | None = None,
        token: str | None = None,
        max_raw_bytes: int | None = None,
    ) -> tuple[SnapshotDetailResponse | None, str | None]:
        """Stream and boundedly decompress ``GET /world/snapshots/{rev|latest}/manifest.zst``."""
        segment = "latest" if rev is None else str(_validate_rev(rev))
        url_path = f"{ROUTE_WORLD_SNAPSHOTS}/{segment}/manifest.zst"
        action = f"Get zstd snapshot manifest ({segment})"
        effective_max_raw = (
            _validate_positive_limit(max_raw_bytes, name="max_raw_bytes")
            if max_raw_bytes is not None
            else max(self._max_manifest_bytes, DEFAULT_MAX_MANIFEST_ZSTD_RAW_BYTES)
        )
        max_wire_bytes = (
            DEFAULT_MAX_MANIFEST_ZSTD_WIRE_BYTES
            if effective_max_raw >= DEFAULT_MAX_MANIFEST_ZSTD_WIRE_BYTES
            else min(DEFAULT_MAX_MANIFEST_ZSTD_WIRE_BYTES, effective_max_raw + 128)
        )
        headers = {
            **self._snapshot_read_headers(if_none_match=if_none_match, token=token),
            "Accept": "application/zstd",
            "Accept-Encoding": "identity",
        }
        client = await self._ensure_client()
        decoder = _StreamingSingleFrameZstdDecompressor(
            max_raw_bytes=effective_max_raw,
            action=action,
        )
        try:
            async with client.stream(
                "GET",
                url_path,
                headers=headers,
                timeout=self._transfer_timeout,
            ) as response:
                safe_headers = _copy_decoded_headers(response.headers)
                if response.status_code not in (200, 304):
                    err_body = await _read_bounded_raw_bytes(
                        response,
                        max_bytes=_MAX_ERROR_BODY_BYTES,
                        action=action,
                        truncate=True,
                    )
                    err_resp = httpx.Response(
                        status_code=response.status_code,
                        headers=safe_headers,
                        content=err_body,
                    )
                    _raise_for_status(err_resp, action=action)

                etag = response.headers.get("etag")
                if response.status_code == 304:
                    return None, etag or headers.get("If-None-Match")

                _require_identity_content_encoding(response, action=action)
                _check_declared_raw_content_length(
                    response,
                    max_bytes=max_wire_bytes,
                    action=action,
                )
                wire_total = 0
                async for chunk in _iter_raw_response_chunks(
                    response, chunk_size=HASH_CHUNK_SIZE
                ):
                    if not chunk:
                        continue
                    wire_total += len(chunk)
                    if wire_total > max_wire_bytes:
                        raise PayloadTooLargeError(
                            f"{action} wire payload exceeded maximum ({max_wire_bytes} bytes).",
                            status_code=response.status_code,
                        )
                    await anyio.to_thread.run_sync(decoder.feed, chunk)
                raw_json = await anyio.to_thread.run_sync(decoder.finish)
                status_code = response.status_code
        except CoordinatorError:
            raise
        except httpx.HTTPError as exc:
            raise NetworkError(f"{action} network error: {type(exc).__name__}") from exc

        try:
            detail = await anyio.to_thread.run_sync(
                SnapshotDetailResponse.model_validate_json, raw_json
            )
        except ValidationError as exc:
            raise CoordinatorError(
                f"{action} returned an unexpected response schema.",
                status_code=status_code,
            ) from exc
        except ValueError as exc:
            raise CoordinatorError(
                f"{action} returned invalid JSON (HTTP {status_code}).",
                status_code=status_code,
            ) from exc
        return detail, etag or detail.summary.etag or None

    async def presign_blob_ranges(
        self,
        hashes: Sequence[str],
        *,
        token: str | None = None,
    ) -> BlobPresignResponse:
        """Request presigned packfile ``Range`` download descriptors from the Coordinator."""
        payload = BlobPresignRequest(hashes=list(hashes)).model_dump()
        headers: dict[str, str] = {}
        if self._node_id:
            headers[NODE_ID_HEADER] = self._node_id
        if token:
            headers.update(self._auth_headers(token))
        response = await self._request(
            "POST",
            ROUTE_WORLD_BLOBS_PRESIGN,
            action="Presign blob ranges",
            expected_statuses=(200,),
            headers=headers or None,
            json_body=payload,
            max_response_bytes=self._max_manifest_bytes,
        )
        return _parse_json_model(response, BlobPresignResponse, action="Presign blob ranges")

    async def download_presigned_range(
        self,
        url: str,
        start: int,
        end: int,
        *,
        expected_hash: str | None = None,
        flags: int = BLOB_FLAG_RAW,
        raw_len: int | None = None,
    ) -> bytes:
        """Download one pack byte range with an unauthenticated client and SSRF guards."""
        if isinstance(start, bool) or not isinstance(start, int) or start < 0:
            raise ValueError("start must be a non-negative integer.")
        if isinstance(end, bool) or not isinstance(end, int) or end < start:
            raise ValueError("end must be an integer >= start.")
        expected_wire_len = end - start + 1
        if expected_wire_len > MAX_PHB1_BLOB_BYTES:
            raise PayloadTooLargeError(
                f"Presigned range length ({expected_wire_len}) exceeds maximum "
                f"({MAX_PHB1_BLOB_BYTES} bytes)."
            )

        target = await anyio.to_thread.run_sync(
            lambda: _validate_presigned_url_sync(
                url,
                allow_insecure_http=self._allow_insecure_http,
                dns_resolver=self._presigned_dns_resolver,
                has_custom_transport=self._presigned_transport is not None,
            )
        )
        client = await self._ensure_presigned_client()
        client.cookies.clear()
        action = "Download presigned range"
        request_url, headers, extensions = _build_presigned_request_params(
            target,
            start=start,
            end=end,
            pin_ip=(self._presigned_transport is None),
        )
        try:
            async with client.stream(
                "GET",
                request_url,
                headers=headers,
                extensions=extensions or None,
                timeout=self._transfer_timeout,
            ) as response:
                code = response.status_code
                if 300 <= code < 400:
                    raise ForbiddenError(
                        f"{action} rejected unexpected HTTP {code} redirect.",
                        status_code=code,
                    )
                if code == 200:
                    raise IntegrityError(
                        f"{action} rejected HTTP 200 OK (server ignored Range header).",
                        status_code=code,
                    )
                if code != 206:
                    err_body = await _read_bounded_raw_bytes(
                        response,
                        max_bytes=_MAX_ERROR_BODY_BYTES,
                        action=action,
                        truncate=True,
                    )
                    err_resp = httpx.Response(
                        status_code=code,
                        headers=_copy_decoded_headers(response.headers),
                        content=err_body,
                    )
                    _raise_for_status(err_resp, action=action)

                _require_identity_content_encoding(response, action=action)
                raw_cr = response.headers.get("content-range")
                if raw_cr is not None:
                    match = _CONTENT_RANGE_RE.fullmatch(raw_cr.strip())
                    if (
                        match is None
                        or int(match.group(1)) != start
                        or int(match.group(2)) != end
                    ):
                        raise IntegrityError(
                            f"{action} returned mismatched Content-Range header.",
                            status_code=code,
                        )

                _check_declared_raw_content_length(
                    response,
                    max_bytes=expected_wire_len,
                    action=action,
                )
                wire_bytes = await _read_bounded_raw_bytes(
                    response,
                    max_bytes=expected_wire_len,
                    action=action,
                    truncate=False,
                )
        except CoordinatorError:
            raise
        except httpx.HTTPError as exc:
            raise NetworkError(f"{action} network error: {type(exc).__name__}") from exc
        finally:
            client.cookies.clear()

        if len(wire_bytes) != expected_wire_len:
            raise IntegrityError(
                f"{action} response truncated: expected {expected_wire_len} bytes, "
                f"got {len(wire_bytes)}."
            )

        return await anyio.to_thread.run_sync(
            lambda: _decode_presigned_slice(
                wire_bytes,
                flags=flags,
                raw_len=raw_len,
                expected_hash=expected_hash,
            )
        )

    async def download_cold_archive(
        self,
        dest: DownloadSink,
        *,
        rev: int | None = None,
        token: str | None = None,
        max_bytes: int | None = None,
    ) -> int:
        """Stream a ``zstd`` tar cold-clone archive into ``dest``."""
        segment = "latest" if rev is None else str(_validate_rev(rev))
        url_path = f"{ROUTE_WORLD_SNAPSHOTS}/{segment}/archive"
        return await self._stream_download(
            url_path,
            dest,
            action=f"Download cold archive ({segment})",
            token=token,
            max_bytes=max_bytes,
        )

    async def stream_events(
        self,
        *,
        last_event_id: int | str | None = None,
        token: str | None = None,
        max_event_bytes: int = _DEFAULT_MAX_SSE_EVENT_BYTES,
        max_line_bytes: int = _MAX_SSE_LINE_BYTES,
    ) -> AsyncIterator[SseEvent]:
        """Stream parsed Server-Sent Events from ``GET /world/events``."""
        _validate_positive_limit(max_event_bytes, name="max_event_bytes")
        _validate_positive_limit(max_line_bytes, name="max_line_bytes")
        headers: dict[str, str] = {
            "Accept": "text/event-stream",
            "Accept-Encoding": "identity",
        }
        if self._node_id:
            headers[NODE_ID_HEADER] = self._node_id
        if token:
            headers.update(self._auth_headers(token))
        if last_event_id is not None:
            raw_id = str(last_event_id).strip()
            if _CONTROL_CHAR_RE.search(raw_id):
                raise ValueError("last_event_id must not contain control characters.")
            if raw_id:
                headers["Last-Event-ID"] = raw_id

        action = "Stream world events"
        client = await self._ensure_client()
        try:
            async with client.stream(
                "GET",
                ROUTE_WORLD_EVENTS,
                headers=headers,
                timeout=self._sse_timeout,
            ) as response:
                if response.status_code != 200:
                    err_body = await _read_bounded_bytes(
                        response,
                        max_bytes=_MAX_ERROR_BODY_BYTES,
                        action=action,
                        truncate=True,
                    )
                    err_resp = httpx.Response(
                        status_code=response.status_code,
                        headers=_copy_decoded_headers(response.headers),
                        content=err_body,
                    )
                    _raise_for_status(err_resp, action=action)

                event_name = "message"
                event_id: str | None = None
                data_lines: list[str] = []
                buffered_bytes = 0

                async for line in _iter_bounded_sse_lines(
                    response,
                    max_line_bytes=max_line_bytes,
                    action=action,
                ):
                    if not line:
                        if data_lines:
                            yield SseEvent(
                                id=event_id,
                                event=event_name,
                                data="\n".join(data_lines),
                            )
                            data_lines = []
                        event_name = "message"
                        buffered_bytes = 0
                        continue
                    if line.startswith(":"):
                        continue
                    buffered_bytes += len(line.encode("utf-8"))
                    if buffered_bytes > max_event_bytes:
                        raise PayloadTooLargeError(
                            f"{action} frame exceeded max_event_bytes ({max_event_bytes}).",
                            status_code=response.status_code,
                        )
                    field, sep, value = line.partition(":")
                    if sep and value.startswith(" "):
                        value = value[1:]
                    if field == "event":
                        event_name = value or "message"
                    elif field == "data":
                        data_lines.append(value)
                    elif field == "id" and not _CONTROL_CHAR_RE.search(value):
                        event_id = value

                if data_lines:
                    yield SseEvent(
                        id=event_id,
                        event=event_name,
                        data="\n".join(data_lines),
                    )
        except CoordinatorError:
            raise
        except httpx.HTTPError as exc:
            raise NetworkError(f"{action} network error: {type(exc).__name__}") from exc


__all__ = [
    "DEFAULT_MAX_BATCH_RAW_BYTES",
    "DEFAULT_MAX_BATCH_WIRE_BYTES",
    "DEFAULT_MAX_MANIFEST_ZSTD_RAW_BYTES",
    "DEFAULT_MAX_MANIFEST_ZSTD_WIRE_BYTES",
    "MAX_PHB1_BLOB_BYTES",
    "MAX_PHB1_FRAMES",
    "PHB1_FRAME_STRUCT",
    "PHB1_HEADER_STRUCT",
    "PHB1_ZSTD_MAX_RATIO",
    "PHB1_ZSTD_RATIO_FLOOR_BYTES",
    "ConflictError",
    "CoordinatorError",
    "CoordinatorPort",
    "DeltaCoordinatorPort",
    "DownloadSink",
    "EpochStaleError",
    "ForbiddenError",
    "HttpxCoordinatorAdapter",
    "IntegrityError",
    "NetworkError",
    "NotFoundError",
    "PayloadTooLargeError",
    "RateLimitedError",
    "ScalingCoordinatorPort",
    "ServerError",
    "SessionStoreFile",
    "SseEvent",
    "UnauthorizedError",
    "decode_blob_batch",
    "encode_blob_batch",
]
