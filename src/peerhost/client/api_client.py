"""Coordinator Server port protocol, pooled ``httpx`` adapter, and secure token storage.

Places the remote-but-owned Coordinator Server behind a clean :class:`CoordinatorPort`
seam so production uses a single pooled :class:`httpx.AsyncClient` and tests inject
an in-memory adapter without touching the network.
"""

from __future__ import annotations

import contextlib
import inspect
import logging
import os
import re
import stat
from collections.abc import AsyncIterator, Callable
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
from peerhost.shared.files import HASH_CHUNK_SIZE, atomic_write_bytes, unlink_quietly
from peerhost.shared.paths import sanitize_terminal_text
from peerhost.shared.protocol import (
    API_KEY_HEADER,
    FILE_HASH_HEADER,
    ROUTE_WORLD_CONFIG,
    ROUTE_WORLD_FILES,
    ROUTE_WORLD_MANIFEST,
    ROUTE_WORLD_SESSION,
    ROUTE_WORLD_SESSION_HEARTBEAT,
    FileUploadResponse,
    SessionClaimResponse,
    SessionCreate,
    SessionHeartbeatResponse,
    SessionStatusResponse,
    WorldManifestResponse,
    WorldSyncConfigResponse,
    encode_url_path,
)

logger = logging.getLogger(__name__)

_MAX_ERROR_DETAIL_CHARS = 300
_MAX_ERROR_BODY_BYTES = 8192
_DEFAULT_MAX_CONTROL_RESPONSE_BYTES = 1 * 1024 * 1024  # 1 MiB
_MAX_SESSION_TOKEN_BYTES = 16384  # 16 KiB
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")

DownloadSink = BinaryIO | Callable[[bytes], Any]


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


class PayloadTooLargeError(CoordinatorError):
    """Raised on HTTP 413 or when a streamed response exceeds configured byte limits."""


class ServerError(CoordinatorError):
    """Raised on HTTP 5xx Coordinator Server responses."""


class NetworkError(CoordinatorError):
    """Raised on transport, connection, protocol, or timeout failures."""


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
            try:
                file_stat = os.fstat(fd)
                if not stat.S_ISREG(file_stat.st_mode):
                    self._log.warning("[Session] Refusing non-regular session token file.")
                    return None
                if file_stat.st_size > _MAX_SESSION_TOKEN_BYTES:
                    self._log.warning("[Session] Session token file exceeds maximum size.")
                    return None
                handle = os.fdopen(fd, "rb")
            except BaseException:
                with contextlib.suppress(OSError):
                    os.close(fd)
                raise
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
    if code == 409:
        raise ConflictError(message, status_code=code)
    if code == 413:
        raise PayloadTooLargeError(message, status_code=code)
    if 500 <= code <= 599:
        raise ServerError(message, status_code=code)
    raise CoordinatorError(message, status_code=code)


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


class HttpxCoordinatorAdapter:
    """Production :class:`CoordinatorPort` backed by a single pooled ``httpx.AsyncClient``."""

    def __init__(
        self,
        server_url: str,
        *,
        api_key: str = "",
        request_timeout: float = 30.0,
        transfer_timeout: float = 300.0,
        allow_insecure_http: bool = False,
        max_download_bytes: int = DEFAULT_MAX_DOWNLOAD_BYTES,
        max_manifest_bytes: int = DEFAULT_MAX_MANIFEST_BYTES,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._base_url = validate_server_url(server_url, allow_insecure_http=allow_insecure_http)
        self._api_key = api_key.strip()
        if _CONTROL_CHAR_RE.search(self._api_key):
            raise ValueError("api_key must not contain control characters.")
        if request_timeout <= 0 or transfer_timeout <= 0:
            raise ValueError("Timeouts must be positive numbers.")
        self._max_download_bytes = _validate_positive_limit(
            max_download_bytes, name="max_download_bytes"
        )
        self._max_manifest_bytes = _validate_positive_limit(
            max_manifest_bytes, name="max_manifest_bytes"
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
        self._transport = transport
        self._client: httpx.AsyncClient | None = None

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
            request_timeout=settings.request_timeout,
            transfer_timeout=settings.transfer_timeout,
            allow_insecure_http=settings.allow_insecure_http,
            max_download_bytes=settings.max_download_bytes,
            max_manifest_bytes=settings.max_manifest_bytes,
            transport=transport,
        )

    @property
    def base_url(self) -> str:
        """Normalized base URL (without trailing slash)."""
        return self._base_url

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
        self._client = httpx.AsyncClient(
            base_url=self._base_url,
            headers=self._default_headers(),
            timeout=self._request_timeout,
            follow_redirects=False,
            transport=self._transport,
        )

    async def close(self) -> None:
        """Close the pooled :class:`httpx.AsyncClient`."""
        if self._client is not None and not self._client.is_closed:
            await self._client.aclose()
        self._client = None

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
        content: AsyncIterator[bytes] | None = None,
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

    async def heartbeat(self, token: str) -> SessionHeartbeatResponse:
        response = await self._request(
            "POST",
            ROUTE_WORLD_SESSION_HEARTBEAT,
            action="Heartbeat",
            expected_statuses=(200,),
            headers=self._auth_headers(token),
        )
        return _parse_json_model(response, SessionHeartbeatResponse, action="Heartbeat")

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

    async def download_world_file(
        self,
        relative_path: str,
        dest: DownloadSink,
        *,
        token: str | None = None,
        max_bytes: int | None = None,
    ) -> int:
        if max_bytes is not None and (
            isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes < 0
        ):
            raise ValueError("max_bytes must be a non-negative integer.")
        effective_max = self._max_download_bytes if max_bytes is None else max_bytes

        encoded = encode_url_path(relative_path)
        url_path = f"{ROUTE_WORLD_FILES}/{encoded}"
        headers = self._auth_headers(token) if token else None
        action = f"Download '{relative_path}'"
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

    async def upload_world_file(
        self,
        relative_path: str,
        file_path: Path,
        file_hash: str,
        token: str,
    ) -> FileUploadResponse:
        encoded = encode_url_path(relative_path)
        url_path = f"{ROUTE_WORLD_FILES}/{encoded}"
        headers = {
            **self._auth_headers(token),
            FILE_HASH_HEADER: file_hash.lower(),
            "Content-Type": "application/octet-stream",
        }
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


__all__ = [
    "ConflictError",
    "CoordinatorError",
    "CoordinatorPort",
    "DownloadSink",
    "ForbiddenError",
    "HttpxCoordinatorAdapter",
    "IntegrityError",
    "NetworkError",
    "NotFoundError",
    "PayloadTooLargeError",
    "ServerError",
    "SessionStoreFile",
    "UnauthorizedError",
]
