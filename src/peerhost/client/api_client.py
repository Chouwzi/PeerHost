"""Coordinator Server port protocol, pooled ``httpx`` adapter, and secure token storage.

Places the remote-but-owned Coordinator Server behind a clean :class:`CoordinatorPort`
seam so production uses a single pooled :class:`httpx.AsyncClient` and tests inject
an in-memory adapter without touching the network.
"""

from __future__ import annotations

import contextlib
import inspect
import logging
from collections.abc import AsyncIterator, Callable
from pathlib import Path
from types import TracebackType
from typing import Any, BinaryIO, Protocol, TypeVar, runtime_checkable

import anyio
import httpx
from pydantic import ValidationError

from peerhost.client.config import ClientSettings, validate_server_url
from peerhost.shared.files import HASH_CHUNK_SIZE, atomic_write_bytes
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
    """Raised on HTTP 413 when an uploaded file exceeds the server byte limit."""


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

    async def download_world_file(self, relative_path: str, dest: DownloadSink) -> int:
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
        """Return the saved session token, or ``None`` if absent or empty."""
        try:
            raw = self._path.read_text(encoding="utf-8").strip()
        except FileNotFoundError:
            return None
        except OSError as exc:
            self._log.warning("[Session] Unable to read session token file: %s", exc)
            return None
        return raw or None

    def save(self, token: str) -> None:
        """Atomically persist ``token`` with POSIX ``0o600`` permissions."""
        cleaned = token.strip()
        if not cleaned or any(ch in cleaned for ch in ("\x00", "\r", "\n")):
            raise ValueError("Session token must be a non-empty single-line string.")
        atomic_write_bytes(self._path, cleaned.encode("utf-8"), mode=0o600)
        self._log.debug("[Session] Persisted session token file (permissions 0600).")

    def clear(self) -> None:
        """Remove the saved token file if present."""
        with contextlib.suppress(OSError):
            self._path.unlink(missing_ok=True)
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
        await anyio.to_thread.run_sync(handle.close)


def _extract_error_detail(response: httpx.Response) -> str:
    """Safely extract a bounded, human-readable error message from a response body."""
    try:
        payload = response.json()
    except ValueError:
        text = response.text.strip().replace("\r", " ").replace("\n", " ")
        return text[:_MAX_ERROR_DETAIL_CHARS] if text else f"HTTP {response.status_code}"

    if isinstance(payload, dict) and "detail" in payload:
        return str(payload["detail"])[:_MAX_ERROR_DETAIL_CHARS]
    return str(payload)[:_MAX_ERROR_DETAIL_CHARS]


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
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._base_url = validate_server_url(server_url, allow_insecure_http=allow_insecure_http)
        self._api_key = api_key.strip()
        if request_timeout <= 0 or transfer_timeout <= 0:
            raise ValueError("Timeouts must be positive numbers.")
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
        if not cleaned or any(ch in cleaned for ch in ("\x00", "\r", "\n")):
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
    ) -> httpx.Response:
        client = await self._ensure_client()
        try:
            response = await client.request(
                method,
                path,
                json=json_body,
                headers=headers,
                content=content,
                timeout=timeout or self._request_timeout,
            )
        except httpx.HTTPError as exc:
            raise NetworkError(f"{action} network error: {type(exc).__name__}") from exc

        if response.status_code not in expected_statuses:
            _raise_for_status(response, action=action)
        return response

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
        )
        return _parse_json_model(response, WorldManifestResponse, action="Get world manifest")

    async def download_world_file(
        self,
        relative_path: str,
        dest: DownloadSink,
        *,
        token: str | None = None,
    ) -> int:
        encoded = encode_url_path(relative_path)
        url_path = f"{ROUTE_WORLD_FILES}/{encoded}"
        headers = self._auth_headers(token) if token else None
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
                    chunks: list[bytes] = []
                    collected = 0
                    async for chunk in response.aiter_bytes(chunk_size=1024):
                        remaining = _MAX_ERROR_BODY_BYTES - collected
                        if remaining <= 0:
                            break
                        chunks.append(chunk[:remaining])
                        collected += len(chunks[-1])
                    # Build a small response copy containing the bounded error body.
                    err_resp = httpx.Response(
                        status_code=response.status_code,
                        headers=response.headers,
                        content=b"".join(chunks),
                    )
                    _raise_for_status(err_resp, action=f"Download '{relative_path}'")

                async for chunk in response.aiter_bytes(chunk_size=HASH_CHUNK_SIZE):
                    if not chunk:
                        continue
                    await _write_chunk_to_sink(dest, chunk)
                    total_bytes += len(chunk)
        except CoordinatorError:
            raise
        except httpx.HTTPError as exc:
            raise NetworkError(
                f"Download '{relative_path}' network error: {type(exc).__name__}"
            ) from exc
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
