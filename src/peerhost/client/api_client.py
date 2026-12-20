"""Coordinator Server port protocol, pooled ``httpx`` adapter, and secure token storage.

Places the remote-but-owned Coordinator Server behind a clean :class:`CoordinatorPort`
seam so production uses a single pooled :class:`httpx.AsyncClient` and tests inject
an in-memory adapter without touching the network.
"""

from __future__ import annotations

import contextlib
import email.utils
import importlib.util
import inspect
import logging
import math
import os
import re
import stat
import time
import zlib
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
    HASH_CHUNK_SIZE,
    atomic_write_bytes,
    unlink_quietly,
)
from peerhost.shared.paths import sanitize_terminal_text, validate_safe_identifier
from peerhost.shared.phb1 import (
    DEFAULT_MAX_BATCH_RAW_BYTES,
    DEFAULT_MAX_BATCH_WIRE_BYTES,
    MAX_PHB1_BLOB_BYTES,
    MAX_PHB1_FRAMES,
    PHB1_FRAME_STRUCT,
    PHB1_HEADER_STRUCT,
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
    EPOCH_HEADER,
    FILE_HASH_HEADER,
    NODE_ID_HEADER,
    REQUEST_ID_HEADER,
    ROUTE_WORLD_BLOBS_BATCH,
    ROUTE_WORLD_BLOBS_FETCH,
    ROUTE_WORLD_BLOBS_MISSING,
    ROUTE_WORLD_CLIENT_LOGS,
    ROUTE_WORLD_CONFIG,
    ROUTE_WORLD_EVENTS,
    ROUTE_WORLD_FILES,
    ROUTE_WORLD_MANIFEST,
    ROUTE_WORLD_SESSION,
    ROUTE_WORLD_SESSION_HEARTBEAT,
    ROUTE_WORLD_SNAPSHOTS,
    BlobBatchUploadResponse,
    BlobsFetchRequest,
    BlobsMissingRequest,
    BlobsMissingResponse,
    ClientLogBatchRequest,
    ClientLogBatchResponse,
    FileUploadResponse,
    HandoffRequest,
    HandoffStateResponse,
    SessionClaimResponse,
    SessionCreate,
    SessionHeartbeatResponse,
    SessionStatusResponse,
    SnapshotCommitRequest,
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
_MAX_SSE_EVENT_ID_CHARS = 64
_MAX_SESSION_TOKEN_BYTES = 16384  # 16 KiB
_HTTP_DECOMPRESS_RATIO_FLOOR_BYTES = 64 * 1024  # 64 KiB
_HTTP_DECOMPRESS_MAX_RATIO = 20
_HTTP_DECOMPRESS_MAX_GZIP_MEMBERS = 64
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_SSE_EVENT_ID_RE = re.compile(r"^[A-Za-z0-9._:-]{1,64}$", re.ASCII)

DownloadSink = BinaryIO | Callable[[bytes], Any]


def validate_sse_event_id(raw: str | None, *, strip_whitespace: bool = False) -> str | None:
    """Return a bounded ASCII-token SSE event ID (<=64 chars), or ``None`` if invalid."""
    if raw is None or not isinstance(raw, str):
        return None
    if _CONTROL_CHAR_RE.search(raw):
        return None
    candidate = raw.strip() if strip_whitespace else raw
    if not candidate or len(candidate) > _MAX_SSE_EVENT_ID_CHARS:
        return None
    if _SSE_EVENT_ID_RE.fullmatch(candidate) is None:
        return None
    return candidate


@dataclass(frozen=True, slots=True)
class SseEvent:
    """Single Server-Sent Event frame emitted by ``GET /world/events``."""

    id: str | None
    event: str
    data: str


class CoordinatorError(Exception):
    """Base domain error raised when communicating with the Coordinator Server."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = None,
        request_id: str | None = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.request_id = request_id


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
        request_id: str | None = None,
    ) -> None:
        super().__init__(message, status_code=status_code, request_id=request_id)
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
        request_id: str | None = None,
    ) -> None:
        super().__init__(message, status_code=status_code, request_id=request_id)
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


def _open_regular_file_nofollow(file_path: Path) -> tuple[BinaryIO, os.stat_result]:
    """Open ``file_path`` with ``O_NOFOLLOW | O_NONBLOCK`` and return ``(fh, stat)``."""
    if file_path.is_symlink():
        raise OSError(f"Refusing symlinked upload source: {file_path}")
    nonblock_flag = getattr(os, "O_NONBLOCK", 0)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | nonblock_flag
    fd = os.open(file_path, flags)
    transferred = False
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(f"Refusing non-regular upload source: {file_path}")
        if nonblock_flag and hasattr(os, "set_blocking"):
            os.set_blocking(fd, True)
        handle = os.fdopen(fd, "rb")
        transferred = True
        return handle, st
    finally:
        if not transferred:
            with contextlib.suppress(OSError):
                os.close(fd)


async def _stream_open_file_chunks(
    handle: BinaryIO,
    *,
    expected_size: int | None = None,
    close_handle: bool = True,
    chunk_size: int = HASH_CHUNK_SIZE,
) -> AsyncIterator[bytes]:
    """Yield chunks from an already-open file object without blocking the event loop."""
    remaining = expected_size
    try:
        while True:
            if remaining is not None:
                if remaining <= 0:
                    break
                to_read = min(chunk_size, remaining)
            else:
                to_read = chunk_size
            chunk = await anyio.to_thread.run_sync(handle.read, to_read)
            if not chunk:
                break
            if remaining is not None:
                remaining -= len(chunk)
            yield chunk
    finally:
        if close_handle:
            try:
                with anyio.CancelScope(shield=True):
                    await anyio.to_thread.run_sync(handle.close)
            finally:
                if not handle.closed:
                    with contextlib.suppress(OSError):
                        handle.close()


async def _stream_file_chunks(
    file_path: Path,
    *,
    chunk_size: int = HASH_CHUNK_SIZE,
) -> AsyncIterator[bytes]:
    """Yield file chunks asynchronously from a non-symlink regular file without blocking."""
    handle, st = await anyio.to_thread.run_sync(_open_regular_file_nofollow, file_path)
    async for chunk in _stream_open_file_chunks(
        handle,
        expected_size=st.st_size,
        close_handle=True,
        chunk_size=chunk_size,
    ):
        yield chunk


def _copy_decoded_headers(headers: httpx.Headers) -> list[tuple[str, str]]:
    """Copy headers for a reconstructed decoded body without stale encoding/length headers."""
    return [
        (key, value)
        for key, value in headers.multi_items()
        if key.lower() not in ("content-encoding", "content-length", "transfer-encoding")
    ]


def _parse_content_encoding(response: httpx.Response, *, action: str) -> str:
    """Validate HTTP ``Content-Encoding``, allowing only empty/identity or single gzip/deflate."""
    raw_values = response.headers.get_list("content-encoding", split_commas=True)
    tokens = [tok.strip().lower() for tok in raw_values if tok.strip()]
    if not tokens:
        return "identity"
    if len(tokens) > 1:
        raise IntegrityError(
            f"{action} returned stacked Content-Encoding ({', '.join(tokens)}); rejecting.",
            status_code=response.status_code,
        )
    enc = tokens[0]
    if enc == "identity":
        return "identity"
    if enc in ("gzip", "x-gzip"):
        return "gzip"
    if enc == "deflate":
        return "deflate"
    raise IntegrityError(
        f"{action} returned unsupported Content-Encoding {enc!r}.",
        status_code=response.status_code,
    )


def _check_declared_content_length(
    response: httpx.Response,
    *,
    max_bytes: int,
    action: str,
    encoding: str = "identity",
) -> None:
    if encoding != "identity":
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


async def _iter_bounded_decoded_chunks(
    response: httpx.Response,
    *,
    max_bytes: int | None,
    action: str,
    truncate: bool,
    chunk_size: int = HASH_CHUNK_SIZE,
) -> AsyncIterator[bytes]:
    """Stream decoded chunks via ``aiter_raw`` with strict size and decompression-ratio bounds."""
    encoding = _parse_content_encoding(response, action=action)
    if not truncate and max_bytes is not None:
        _check_declared_content_length(
            response,
            max_bytes=max_bytes,
            action=action,
            encoding=encoding,
        )

    eff_chunk = max(1, chunk_size)

    # Pre-buffered httpx.Response(content=...) objects (used by MockTransport) already
    # consumed their ByteStream inside Response.__init__ and hold decoded bytes in _content.
    if hasattr(response, "_content") and response.is_stream_consumed:
        body = response.content
        if encoding in ("gzip", "deflate") and not truncate:
            raw_len_hdr = response.headers.get("content-length")
            if raw_len_hdr is not None:
                try:
                    wire_len = max(0, int(raw_len_hdr.strip()))
                except ValueError:
                    wire_len = None
                if wire_len is not None:
                    ratio_cap = max(
                        _HTTP_DECOMPRESS_RATIO_FLOOR_BYTES,
                        wire_len * _HTTP_DECOMPRESS_MAX_RATIO,
                    )
                    if len(body) > ratio_cap:
                        raise PayloadTooLargeError(
                            f"{action} decompressed body exceeded expansion ratio limit "
                            f"({ratio_cap} bytes for {wire_len}-byte wire payload).",
                            status_code=response.status_code,
                        )
        collected = 0
        pos = 0
        body_len = len(body)
        while pos < body_len:
            piece = body[pos : pos + eff_chunk]
            pos += len(piece)
            if max_bytes is not None and collected + len(piece) > max_bytes:
                if truncate:
                    remaining = max_bytes - collected
                    if remaining > 0:
                        yield piece[:remaining]
                    return
                raise PayloadTooLargeError(
                    f"{action} response body exceeded maximum allowed size ({max_bytes} bytes).",
                    status_code=response.status_code,
                )
            collected += len(piece)
            yield piece
        return

    if encoding == "identity":
        collected = 0
        async for raw_chunk in response.aiter_raw(chunk_size=eff_chunk):
            if not raw_chunk:
                continue
            if max_bytes is not None and collected + len(raw_chunk) > max_bytes:
                if truncate:
                    remaining = max_bytes - collected
                    if remaining > 0:
                        yield raw_chunk[:remaining]
                    return
                raise PayloadTooLargeError(
                    f"{action} response body exceeded maximum allowed size ({max_bytes} bytes).",
                    status_code=response.status_code,
                )
            collected += len(raw_chunk)
            yield raw_chunk
        return

    # Single gzip (including RFC 1952 multi-member streams) / deflate bounded
    # incremental decompression via zlib.decompressobj.
    wbits = (16 + zlib.MAX_WBITS) if encoding == "gzip" else zlib.MAX_WBITS
    decompressor = zlib.decompressobj(wbits)
    tried_raw_deflate = False
    deflate_committed = encoding != "deflate"
    deflate_header_buf = bytearray()
    gzip_members = 1
    wire_bytes = 0
    decoded_total = 0
    max_wire_bytes = (
        None if max_bytes is None else max_bytes + max(64 * 1024, max_bytes // 10)
    )
    raw_chunk_size = min(16 * 1024, eff_chunk)

    def _start_next_gzip_member() -> bool:
        nonlocal decompressor, gzip_members
        if truncate and max_bytes is not None and decoded_total >= max_bytes:
            return False
        if gzip_members >= _HTTP_DECOMPRESS_MAX_GZIP_MEMBERS:
            if truncate:
                return False
            raise IntegrityError(
                f"{action} exceeded maximum gzip member count "
                f"({_HTTP_DECOMPRESS_MAX_GZIP_MEMBERS}).",
                status_code=response.status_code,
            )
        gzip_members += 1
        decompressor = zlib.decompressobj(16 + zlib.MAX_WBITS)
        return True

    async def _raw_chunks_with_eof() -> AsyncIterator[bytes | None]:
        async for chunk in response.aiter_raw(chunk_size=raw_chunk_size):
            if chunk:
                yield chunk
        yield None

    async for maybe_chunk in _raw_chunks_with_eof():
        if maybe_chunk is None:
            if not deflate_header_buf:
                break
            pending = bytes(deflate_header_buf)
            deflate_header_buf.clear()
        else:
            wire_bytes += len(maybe_chunk)
            if max_wire_bytes is not None and wire_bytes > max_wire_bytes:
                if truncate:
                    return
                raise PayloadTooLargeError(
                    f"{action} compressed body exceeded wire size limit ({max_wire_bytes} bytes).",
                    status_code=response.status_code,
                )
            if not deflate_committed:
                deflate_header_buf.extend(maybe_chunk)
                if len(deflate_header_buf) < 2:
                    continue
                pending = bytes(deflate_header_buf)
                deflate_header_buf.clear()
            else:
                if decompressor.eof:
                    if encoding == "gzip":
                        if not _start_next_gzip_member():
                            return
                    else:
                        if truncate:
                            return
                        raise IntegrityError(
                            f"{action} contained unexpected trailing data after {encoding} EOF.",
                            status_code=response.status_code,
                        )
                pending = maybe_chunk

        while pending:
            ratio_cap = max(
                _HTTP_DECOMPRESS_RATIO_FLOOR_BYTES,
                wire_bytes * _HTTP_DECOMPRESS_MAX_RATIO,
            )
            ratio_remaining = ratio_cap - decoded_total
            if not truncate and ratio_remaining < 0:
                raise PayloadTooLargeError(
                    f"{action} exceeded decompression ratio limit "
                    f"({ratio_cap} bytes for {wire_bytes}-byte wire payload).",
                    status_code=response.status_code,
                )

            step_limit = eff_chunk
            if max_bytes is not None:
                remaining = max_bytes - decoded_total
                if truncate:
                    if remaining <= 0:
                        return
                    step_limit = min(step_limit, remaining)
                else:
                    step_limit = min(step_limit, max(1, remaining + 1))
            if not truncate:
                step_limit = min(step_limit, max(1, ratio_remaining + 1))

            try:
                out = decompressor.decompress(pending, step_limit)
                deflate_committed = True
            except zlib.error as exc:
                if (
                    encoding == "deflate"
                    and not deflate_committed
                    and not tried_raw_deflate
                    and decoded_total == 0
                ):
                    tried_raw_deflate = True
                    decompressor = zlib.decompressobj(-zlib.MAX_WBITS)
                    try:
                        out = decompressor.decompress(pending, step_limit)
                        deflate_committed = True
                    except zlib.error as raw_exc:
                        raise IntegrityError(
                            f"{action} returned malformed deflate stream.",
                            status_code=response.status_code,
                        ) from raw_exc
                else:
                    raise IntegrityError(
                        f"{action} returned malformed {encoding} stream.",
                        status_code=response.status_code,
                    ) from exc

            next_pending = decompressor.unconsumed_tail
            if out:
                if max_bytes is not None and decoded_total + len(out) > max_bytes:
                    if truncate:
                        remaining = max_bytes - decoded_total
                        if remaining > 0:
                            yield out[:remaining]
                        return
                    raise PayloadTooLargeError(
                        f"{action} response body exceeded maximum allowed size "
                        f"({max_bytes} bytes).",
                        status_code=response.status_code,
                    )
                decoded_total += len(out)
                if not truncate and decoded_total > ratio_cap:
                    raise PayloadTooLargeError(
                        f"{action} exceeded decompression ratio limit "
                        f"({ratio_cap} bytes for {wire_bytes}-byte wire payload).",
                        status_code=response.status_code,
                    )
                yield out
                if truncate and max_bytes is not None and decoded_total >= max_bytes:
                    return

            if decompressor.eof:
                unused = decompressor.unused_data
                if unused:
                    if encoding == "gzip":
                        if not _start_next_gzip_member():
                            return
                        pending = unused
                        continue
                    if not truncate:
                        raise IntegrityError(
                            f"{action} contained unexpected trailing data after {encoding} EOF.",
                            status_code=response.status_code,
                        )
                break
            if not out and len(next_pending) >= len(pending):
                raise IntegrityError(
                    f"{action} {encoding} stream stalled without producing output.",
                    status_code=response.status_code,
                )
            pending = next_pending

    if not truncate:
        try:
            tail = decompressor.flush()
        except zlib.error as exc:
            raise IntegrityError(
                f"{action} returned malformed {encoding} stream trailer.",
                status_code=response.status_code,
            ) from exc
        if tail:
            if max_bytes is not None and decoded_total + len(tail) > max_bytes:
                raise PayloadTooLargeError(
                    f"{action} response body exceeded maximum allowed size ({max_bytes} bytes).",
                    status_code=response.status_code,
                )
            decoded_total += len(tail)
            ratio_cap = max(
                _HTTP_DECOMPRESS_RATIO_FLOOR_BYTES,
                wire_bytes * _HTTP_DECOMPRESS_MAX_RATIO,
            )
            if decoded_total > ratio_cap:
                raise PayloadTooLargeError(
                    f"{action} exceeded decompression ratio limit "
                    f"({ratio_cap} bytes for {wire_bytes}-byte wire payload).",
                    status_code=response.status_code,
                )
            yield tail
        if wire_bytes > 0 and not decompressor.eof:
            raise IntegrityError(
                f"{action} returned truncated {encoding} stream.",
                status_code=response.status_code,
            )


async def _read_bounded_bytes(
    response: httpx.Response,
    *,
    max_bytes: int,
    action: str,
    truncate: bool,
) -> bytes:
    """Stream up to ``max_bytes`` safely decoded bytes from ``response``."""
    chunks: list[bytes] = []
    chunk_size = min(HASH_CHUNK_SIZE, max(1, max_bytes))
    async for chunk in _iter_bounded_decoded_chunks(
        response,
        max_bytes=max_bytes,
        action=action,
        truncate=truncate,
        chunk_size=chunk_size,
    ):
        chunks.append(chunk)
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


def _extract_request_id(headers: httpx.Headers) -> str | None:
    """Extract a bounded, control-char-free ``X-Request-ID`` header if present."""
    raw = headers.get(REQUEST_ID_HEADER)
    if not raw:
        return None
    cleaned = sanitize_terminal_text(raw, allow_newlines=False).strip()
    if not cleaned:
        return None
    return cleaned[:64]


def _raise_for_status(response: httpx.Response, *, action: str) -> None:
    """Map non-success HTTP status codes explicitly to domain exceptions."""
    code = response.status_code
    detail = _extract_error_detail(response)
    req_id = _extract_request_id(response.headers)
    message = f"{action} failed (HTTP {code}): {detail}"

    if code == 400:
        raise IntegrityError(message, status_code=code, request_id=req_id)
    if code == 401:
        raise UnauthorizedError(message, status_code=code, request_id=req_id)
    if code == 403:
        raise ForbiddenError(message, status_code=code, request_id=req_id)
    if code == 404:
        raise NotFoundError(message, status_code=code, request_id=req_id)
    if code == 408:
        raise NetworkError(message, status_code=code, request_id=req_id)
    if code == 409:
        stale_epoch = _extract_epoch_stale(response)
        if stale_epoch is not None:
            raise EpochStaleError(
                message, status_code=code, current_epoch=stale_epoch, request_id=req_id
            )
        raise ConflictError(message, status_code=code, request_id=req_id)
    if code == 413:
        raise PayloadTooLargeError(message, status_code=code, request_id=req_id)
    if code == 429:
        retry_after = _parse_retry_after(response.headers.get("retry-after"))
        raise RateLimitedError(
            message, status_code=code, retry_after=retry_after, request_id=req_id
        )
    if 500 <= code <= 599:
        raise ServerError(message, status_code=code, request_id=req_id)
    raise CoordinatorError(message, status_code=code, request_id=req_id)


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
    req_id = _extract_request_id(response.headers)
    try:
        data = response.json()
    except ValueError as exc:
        raise CoordinatorError(
            f"{action} returned invalid JSON (HTTP {response.status_code}).",
            status_code=response.status_code,
            request_id=req_id,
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
            request_id=req_id,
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
    chunk_size = min(HASH_CHUNK_SIZE, max(1, max_line_bytes))
    async for chunk in _iter_bounded_decoded_chunks(
        response,
        max_bytes=None,
        action=action,
        truncate=False,
        chunk_size=chunk_size,
    ):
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


class HttpxCoordinatorAdapter:
    """Production :class:`DeltaCoordinatorPort` backed by a pooled ``httpx.AsyncClient``."""

    def __init__(
        self,
        server_url: str,
        *,
        api_key: str = "",
        node_id: str | None = None,
        request_timeout: float = 30.0,
        transfer_timeout: float = 300.0,
        allow_insecure_http: bool = False,
        trust_env: bool = False,
        max_download_bytes: int = DEFAULT_MAX_DOWNLOAD_BYTES,
        max_manifest_bytes: int = DEFAULT_MAX_MANIFEST_BYTES,
        use_http2: bool = True,
        keepalive_expiry_seconds: float = 60.0,
        max_connections: int = 100,
        max_keepalive_connections: int = 20,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._base_url = validate_server_url(server_url, allow_insecure_http=allow_insecure_http)
        self._trust_env = bool(trust_env)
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
        self._client: httpx.AsyncClient | None = None
        self._http2_active: bool = False
        self._last_request_id: str | None = None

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
            trust_env=settings.trust_env_proxy,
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
    def last_request_id(self) -> str | None:
        """Most recent ``X-Request-ID`` received from the Coordinator Server."""
        return self._last_request_id

    @property
    def limits(self) -> httpx.Limits:
        """Configured pooled connection and keepalive limits."""
        return self._limits

    def _record_request_id(self, headers: httpx.Headers) -> None:
        req_id = _extract_request_id(headers)
        if req_id is not None:
            self._last_request_id = req_id

    def _should_enable_http2(self) -> bool:
        if not self._use_http2 or self._transport is not None:
            return False
        if not _is_h2_available():
            logger.debug("[API] Optional 'h2' package unavailable; falling back to HTTP/1.1.")
            return False
        return True

    def _default_headers(self) -> dict[str, str]:
        headers: dict[str, str] = {"Accept-Encoding": "identity"}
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
            trust_env=self._trust_env,
            transport=self._transport,
        )
        self._http2_active = enable_http2

    async def close(self) -> None:
        """Close the pooled :class:`httpx.AsyncClient`."""
        if self._client is not None and not self._client.is_closed:
            await self._client.aclose()
        self._client = None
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
        track_request_id: bool = True,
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
                if track_request_id:
                    self._record_request_id(response.headers)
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
                self._record_request_id(response.headers)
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

                chunk_size = min(HASH_CHUNK_SIZE, max(1, effective_max))
                async for chunk in _iter_bounded_decoded_chunks(
                    response,
                    max_bytes=effective_max,
                    action=action,
                    truncate=False,
                    chunk_size=chunk_size,
                ):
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
        file_obj: BinaryIO | None = None,
        content_length: int | None = None,
    ) -> FileUploadResponse:
        encoded = encode_url_path(relative_path)
        url_path = f"{ROUTE_WORLD_FILES}/{encoded}"
        auth_headers = self._auth_headers(token)
        validated_epoch = (
            _validate_epoch(expected_epoch) if expected_epoch is not None else None
        )

        owned_handle: BinaryIO | None = None
        if file_obj is not None:
            stream_handle = file_obj
            if content_length is not None:
                if (
                    isinstance(content_length, bool)
                    or not isinstance(content_length, int)
                    or content_length < 0
                ):
                    raise ValueError("content_length must be a non-negative integer.")
                upload_size = content_length
            else:
                st = await anyio.to_thread.run_sync(os.fstat, file_obj.fileno())
                if not stat.S_ISREG(st.st_mode):
                    raise OSError(f"Refusing non-regular upload source: {file_path}")
                upload_size = st.st_size
        else:
            opened_handle, file_stat = await anyio.to_thread.run_sync(
                _open_regular_file_nofollow, file_path
            )
            owned_handle = opened_handle
            stream_handle = opened_handle
            upload_size = file_stat.st_size

        headers: dict[str, str] = {
            **auth_headers,
            FILE_HASH_HEADER: file_hash.lower(),
            "Content-Type": "application/octet-stream",
            "Content-Length": str(upload_size),
        }
        if validated_epoch is not None:
            headers[EPOCH_HEADER] = str(validated_epoch)

        try:
            response = await self._request(
                "POST",
                url_path,
                action=f"Upload '{relative_path}'",
                expected_statuses=(200, 201),
                headers=headers,
                content=_stream_open_file_chunks(
                    stream_handle,
                    expected_size=upload_size,
                    close_handle=(owned_handle is not None),
                    chunk_size=HASH_CHUNK_SIZE,
                ),
                timeout=self._transfer_timeout,
            )
        finally:
            if owned_handle is not None and not owned_handle.closed:
                with contextlib.suppress(OSError):
                    await anyio.to_thread.run_sync(owned_handle.close)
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
        """Atomically commit a new World Snapshot revision via ``POST /world/snapshots``."""
        headers = {
            **self._auth_headers(token),
            EPOCH_HEADER: str(_validate_epoch(request.expected_epoch)),
        }
        response = await self._request(
            "POST",
            ROUTE_WORLD_SNAPSHOTS,
            action="Commit snapshot",
            expected_statuses=(200, 201),
            headers=headers,
            json_body=request.model_dump(mode="json"),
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
        headers: dict[str, str] = {}
        if self._node_id:
            headers[NODE_ID_HEADER] = self._node_id
        if token:
            headers.update(self._auth_headers(token))
        if if_none_match is not None:
            cleaned = if_none_match.strip()
            if cleaned and not _CONTROL_CHAR_RE.search(cleaned):
                headers["If-None-Match"] = cleaned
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
            raw_str = str(last_event_id)
            if _CONTROL_CHAR_RE.search(raw_str):
                raise ValueError("last_event_id must not contain control characters.")
            cleaned_id = raw_str.strip()
            if cleaned_id:
                valid_id = validate_sse_event_id(cleaned_id, strip_whitespace=False)
                if valid_id is None:
                    raise ValueError(
                        "last_event_id must be <= 64 ASCII token characters without whitespace."
                    )
                headers["Last-Event-ID"] = valid_id

        action = "Stream world events"
        client = await self._ensure_client()
        try:
            async with client.stream(
                "GET",
                ROUTE_WORLD_EVENTS,
                headers=headers,
                timeout=self._sse_timeout,
            ) as response:
                self._record_request_id(response.headers)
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
                    elif field == "id":
                        valid_in_id = validate_sse_event_id(value, strip_whitespace=False)
                        if valid_in_id is not None:
                            event_id = valid_in_id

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

    async def send_client_logs(
        self,
        batch: ClientLogBatchRequest,
        *,
        token: str | None = None,
    ) -> ClientLogBatchResponse:
        """Ship a redacted client diagnostic/error log batch to ``POST /world/client-logs``."""
        headers: dict[str, str] | None = None
        if token:
            headers = self._auth_headers(token)
        response = await self._request(
            "POST",
            ROUTE_WORLD_CLIENT_LOGS,
            action="Send client logs",
            expected_statuses=(200, 202),
            headers=headers,
            json_body=batch.model_dump(mode="json", exclude_none=True),
            timeout=httpx.Timeout(connect=5.0, read=10.0, write=10.0, pool=5.0),
            track_request_id=False,
        )
        return _parse_json_model(response, ClientLogBatchResponse, action="Send client logs")


__all__ = [
    "DEFAULT_MAX_BATCH_RAW_BYTES",
    "DEFAULT_MAX_BATCH_WIRE_BYTES",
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
    "ServerError",
    "SessionStoreFile",
    "SseEvent",
    "UnauthorizedError",
    "decode_blob_batch",
    "encode_blob_batch",
    "validate_sse_event_id",
]
