"""Phase 3 hot-standby JVM and Paper ``PeerHostStandby`` loopback HMAC control client.

Matches the exact pure-JDK ``LocalControlServer`` wire contract (``#120``):
- Loopback-only ``http://127.0.0.1:<port>`` with ``follow_redirects=False`` and no ``Origin``.
- Canonical HMAC-SHA256 signature (lowercase 64-hex) over
  ``METHOD\\nPATH\\nTIMESTAMP\\nNONCE\\nSHA256_HEX(body)`` via ``X-PeerHost-Timestamp``,
  ``X-PeerHost-Nonce``, and ``X-PeerHost-Signature``.
- Ephemeral 32-byte hex ``PEERHOST_STANDBY_SECRET`` injected exclusively via child env var
  (never passed on CLI, never persisted in ``world_dir``, never logged).
- Targets Java 21 LTS without Java 24+ AOT cache flags.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import logging
import math
import re
import secrets
import time
from collections.abc import Callable
from pathlib import Path
from types import TracebackType
from typing import Any

import httpx

from peerhost.client.config import StandbyMode
from peerhost.client.game_server import GameServerManager, resolve_java_executable
from peerhost.shared.paths import (
    normalize_rel_path,
    sanitize_terminal_text,
    validate_safe_identifier,
)
from peerhost.shared.protocol import WorldSyncConfigResponse

_default_logger = logging.getLogger(__name__)

STANDBY_SECRET_ENV: str = "PEERHOST_STANDBY_SECRET"  # noqa: S105
STANDBY_PORT_ENV: str = "PEERHOST_STANDBY_PORT"
STANDBY_WORLD_ROOT_ENV: str = "PEERHOST_STANDBY_WORLD_ROOT"
STANDBY_DUMMY_WORLD_ENV: str = "PEERHOST_STANDBY_DUMMY_WORLD"

HEADER_TIMESTAMP: str = "X-PeerHost-Timestamp"
HEADER_NONCE: str = "X-PeerHost-Nonce"
HEADER_SIGNATURE: str = "X-PeerHost-Signature"

DEFAULT_STANDBY_PORT: int = 25590
MIN_SECRET_LENGTH: int = 32
MIN_SECRET_DISTINCT_CHARS: int = 8
MAX_CONTROL_BODY_BYTES: int = 16 * 1024  # 16 KiB (matches LocalControlServer.MAX_BODY_BYTES)
MAX_CONTROL_RESPONSE_BYTES: int = 256 * 1024  # 256 KiB

_VALID_MODES: frozenset[str] = frozenset({"off", "warm", "hot_paper"})
_WORLD_NAME_PATTERN: str = r"^[A-Za-z0-9._-]{1,64}$"
_NONCE_RE: re.Pattern[str] = re.compile(r"^[A-Za-z0-9._-]{16,64}$", re.ASCII)
_CONTROL_CHAR_RE: re.Pattern[str] = re.compile(r"[\x00-\x1f\x7f-\x9f]")


class StandbyError(RuntimeError):
    """Raised when communicating with or transitioning the hot-standby Paper plugin fails."""

    def __init__(
        self,
        message: str,
        *,
        status_code: int | None = None,
        error_code: str | None = None,
    ) -> None:
        super().__init__(message)
        self.status_code = status_code
        self.error_code = error_code


def _validate_port(port: int) -> int:
    if isinstance(port, bool) or not isinstance(port, int) or not (1024 <= port <= 65535):
        raise ValueError(f"Standby control port must be an integer in 1024..65535, got {port!r}.")
    return port


def _validate_secret(secret: str) -> str:
    if not isinstance(secret, str) or not secret:
        raise ValueError("Standby HMAC secret must be a non-empty string.")
    if _CONTROL_CHAR_RE.search(secret) or secret != secret.strip():
        raise ValueError("Standby HMAC secret must not contain control chars or outer whitespace.")
    if len(secret) < MIN_SECRET_LENGTH:
        raise ValueError(
            f"Standby HMAC secret must be at least {MIN_SECRET_LENGTH} characters long."
        )
    if len(set(secret)) < MIN_SECRET_DISTINCT_CHARS:
        raise ValueError(
            f"Standby HMAC secret must contain at least {MIN_SECRET_DISTINCT_CHARS} distinct chars."
        )
    return secret


def _validate_world_name(world_name: str, *, label: str = "world_name") -> str:
    if not isinstance(world_name, str):
        raise ValueError(f"{label} must be a string.")
    return validate_safe_identifier(world_name.strip(), pattern=_WORLD_NAME_PATTERN, name=label)


def generate_standby_secret() -> str:
    """Return a fresh ephemeral 32-byte (64 lowercase hex char) HMAC secret."""
    while True:
        candidate = secrets.token_hex(32)
        if len(set(candidate)) >= MIN_SECRET_DISTINCT_CHARS:
            return candidate


def build_standby_hmac_headers(
    secret: str,
    method: str,
    path: str,
    body: bytes = b"",
    *,
    timestamp: int | None = None,
    nonce: str | None = None,
) -> dict[str, str]:
    """Build exact ``LocalControlServer`` HMAC-SHA256 authentication headers.

    Canonical string: ``METHOD\\nPATH\\nTIMESTAMP\\nNONCE\\nSHA256_HEX(body)`` (UTF-8,
    no trailing newline), yielding lowercase 64-hex ``X-PeerHost-Signature``.
    """
    validated_secret = _validate_secret(secret)
    if not isinstance(method, str) or not method.strip():
        raise ValueError("HTTP method must be a non-empty string.")
    if not isinstance(path, str) or not path.startswith("/") or "?" in path or "#" in path:
        raise ValueError(f"Invalid control endpoint path: {path!r}.")
    upper_method = method.strip().upper()
    if timestamp is None:
        ts_int = int(time.time())
    else:
        if isinstance(timestamp, bool) or not isinstance(timestamp, int) or timestamp < 0:
            raise ValueError("timestamp must be a non-negative integer Unix epoch second.")
        ts_int = timestamp
    ts_str = str(ts_int)

    nonce_str = secrets.token_hex(16) if nonce is None else nonce
    if not isinstance(nonce_str, str) or _NONCE_RE.fullmatch(nonce_str) is None:
        raise ValueError("nonce must match ^[A-Za-z0-9._-]{16,64}$.")

    body_sha256 = hashlib.sha256(body).hexdigest()
    canonical = f"{upper_method}\n{path}\n{ts_str}\n{nonce_str}\n{body_sha256}".encode()
    signature = hmac.new(validated_secret.encode("utf-8"), canonical, hashlib.sha256).hexdigest()
    return {
        HEADER_TIMESTAMP: ts_str,
        HEADER_NONCE: nonce_str,
        HEADER_SIGNATURE: signature,
    }


def _encode_flat_json(payload: dict[str, str | bool]) -> bytes:
    """Serialize a flat JSON object containing strictly ``str`` or ``bool`` values."""
    for key, val in payload.items():
        if not isinstance(key, str) or not isinstance(val, (str, bool)):
            raise ValueError(
                f"LocalControlServer requires flat string/boolean JSON values (got {key!r})."
            )
    encoded = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    if len(encoded) > MAX_CONTROL_BODY_BYTES:
        raise StandbyError(
            f"Control request body ({len(encoded)} bytes) exceeds {MAX_CONTROL_BODY_BYTES} limit."
        )
    return encoded


class StandbyManager:
    """Manages standby JVM prewarming and HMAC-signed Paper ``LocalControlServer`` calls."""

    def __init__(
        self,
        *,
        mode: StandbyMode = "off",
        control_port: int = DEFAULT_STANDBY_PORT,
        dummy_world: str = "peerhost_void_standby",
        secret: str | None = None,
        request_timeout: float = 5.0,
        load_timeout: float = 35.0,
        transport: httpx.AsyncBaseTransport | None = None,
        clock: Callable[[], float] | None = None,
        logger: logging.Logger | None = None,
    ) -> None:
        normalized_mode = mode.strip().lower() if isinstance(mode, str) else ""
        if normalized_mode not in _VALID_MODES:
            raise ValueError(
                f"Unsupported standby mode {mode!r}; expected one of off, warm, hot_paper."
            )
        self._mode: StandbyMode = normalized_mode  # type: ignore[assignment]
        self._port = _validate_port(control_port)
        self._dummy_world = _validate_world_name(dummy_world, label="dummy_world")
        self._secret = (
            generate_standby_secret() if secret is None else _validate_secret(secret)
        )
        for label, value in (("request_timeout", request_timeout), ("load_timeout", load_timeout)):
            if (
                isinstance(value, bool)
                or not isinstance(value, (int, float))
                or not math.isfinite(value)
                or value <= 0
            ):
                raise ValueError(f"{label} must be a positive finite number.")
        self._request_timeout = float(request_timeout)
        self._load_timeout = float(load_timeout)
        self._base_url = f"http://127.0.0.1:{self._port}"
        self._transport = transport
        self._clock = clock or time.time
        self._log = logger or _default_logger
        self._client: httpx.AsyncClient | None = None

    def __repr__(self) -> str:
        return (
            f"StandbyManager(mode={self._mode!r}, control_port={self._port}, "
            f"dummy_world={self._dummy_world!r})"
        )

    @property
    def mode(self) -> StandbyMode:
        """Configured standby mode (``off``, ``warm``, or ``hot_paper``)."""
        return self._mode

    @property
    def control_port(self) -> int:
        """Loopback TCP port of the local Paper ``LocalControlServer``."""
        return self._port

    @property
    def dummy_world(self) -> str:
        """Protected void dummy world name kept loaded while idling."""
        return self._dummy_world

    @property
    def base_url(self) -> str:
        """Strict loopback control base URL (``http://127.0.0.1:<port>``)."""
        return self._base_url

    def subprocess_env_vars(self, world_root: Path) -> dict[str, str]:
        """Return child env vars exposing the ephemeral standby secret to Paper only."""
        return {
            STANDBY_SECRET_ENV: self._secret,
            STANDBY_PORT_ENV: str(self._port),
            STANDBY_WORLD_ROOT_ENV: str(world_root.expanduser().resolve()),
            STANDBY_DUMMY_WORLD_ENV: self._dummy_world,
        }

    async def open(self) -> None:
        """Initialize the loopback ``httpx.AsyncClient`` (``follow_redirects=False``)."""
        if self._client is not None and not self._client.is_closed:
            return
        self._client = httpx.AsyncClient(
            base_url=self._base_url,
            headers={"Accept-Encoding": "identity"},
            follow_redirects=False,
            trust_env=False,
            timeout=self._request_timeout,
            transport=self._transport,
        )

    async def close(self) -> None:
        """Close the loopback ``httpx.AsyncClient``."""
        if self._client is not None and not self._client.is_closed:
            await self._client.aclose()
        self._client = None

    async def __aenter__(self) -> StandbyManager:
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
            raise RuntimeError("Standby HTTP client failed to initialize.")
        return self._client

    async def _signed_request(
        self,
        method: str,
        path: str,
        *,
        payload: dict[str, str | bool] | None = None,
        timeout: float | None = None,
    ) -> dict[str, Any]:
        body = b"" if payload is None else _encode_flat_json(payload)
        ts = int(self._clock())
        headers = build_standby_hmac_headers(
            self._secret,
            method,
            path,
            body,
            timestamp=ts,
        )
        headers["Host"] = f"127.0.0.1:{self._port}"
        headers["Accept-Encoding"] = "identity"
        if body:
            headers["Content-Type"] = "application/json"

        client = await self._ensure_client()
        eff_timeout = self._request_timeout if timeout is None else timeout
        chunks: list[bytes] = []
        collected = 0
        try:
            async with client.stream(
                method,
                path,
                content=body if body else None,
                headers=headers,
                timeout=eff_timeout,
            ) as response:
                status_code = response.status_code
                if "content-encoding" not in response.headers:
                    raw_len = response.headers.get("content-length")
                    if raw_len is not None:
                        try:
                            declared = int(raw_len.strip())
                        except ValueError:
                            declared = -1
                        if declared > MAX_CONTROL_RESPONSE_BYTES:
                            raise StandbyError(
                                f"Standby control {method} {path} response exceeded size cap.",
                                status_code=status_code,
                            )
                async for chunk in response.aiter_bytes(chunk_size=16_384):
                    if not chunk:
                        continue
                    collected += len(chunk)
                    if collected > MAX_CONTROL_RESPONSE_BYTES:
                        raise StandbyError(
                            f"Standby control {method} {path} response exceeded size cap.",
                            status_code=status_code,
                        )
                    chunks.append(chunk)
        except StandbyError:
            raise
        except httpx.HTTPError as exc:
            raise StandbyError(
                f"Standby control {method} {path} failed: {type(exc).__name__}"
            ) from exc

        raw_body = b"".join(chunks)
        try:
            data = json.loads(raw_body.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise StandbyError(
                f"Standby control {method} {path} returned invalid JSON (HTTP {status_code}).",
                status_code=status_code,
            ) from exc

        if not isinstance(data, dict):
            raise StandbyError(
                f"Standby control {method} {path} returned unexpected JSON shape.",
                status_code=status_code,
            )

        if status_code != 200 or data.get("ok") is False:
            raw_err_code = str(data.get("error", "unknown_error"))
            err_code = (
                sanitize_terminal_text(raw_err_code, allow_newlines=False).strip()[:128]
                or "unknown_error"
            )
            raw_detail = str(data.get("detail", f"HTTP {status_code}"))
            detail = sanitize_terminal_text(raw_detail, allow_newlines=False).strip()[:300]
            self._log.debug(
                "[Standby] %s %s rejected (%s): %s",
                method,
                path,
                err_code,
                detail,
            )
            raise StandbyError(
                f"Standby control {method} {path} rejected ({err_code}): {detail}",
                status_code=status_code,
                error_code=err_code,
            )
        return data

    async def status(self) -> dict[str, Any]:
        """Call ``GET /status`` on the local Paper ``LocalControlServer``."""
        return await self._signed_request("GET", "/status")

    async def load_world(
        self,
        world_name: str,
        *,
        rel_path: str | None = None,
        sync_playerdata: bool = False,
    ) -> dict[str, Any]:
        """Call ``POST /load-world`` to hot-load a synced world into the standby Paper JVM."""
        safe_world = _validate_world_name(world_name)
        if safe_world == self._dummy_world:
            raise ValueError(
                f"Refusing to load dummy_world {safe_world!r} as the active survival world; "
                "keep server.properties level-name distinct from PEERHOST_STANDBY_DUMMY_WORLD."
            )
        payload: dict[str, str | bool] = {
            "world_name": safe_world,
            "sync_playerdata": bool(sync_playerdata),
        }
        if rel_path is not None:
            payload["rel_path"] = normalize_rel_path(rel_path)
        return await self._signed_request(
            "POST",
            "/load-world",
            payload=payload,
            timeout=self._load_timeout,
        )

    async def unload_world(
        self,
        world_name: str,
        *,
        save: bool = True,
    ) -> dict[str, Any]:
        """Call ``POST /unload-world`` to unload a non-dummy active world."""
        safe_world = _validate_world_name(world_name)
        payload: dict[str, str | bool] = {
            "world_name": safe_world,
            "save": bool(save),
        }
        return await self._signed_request(
            "POST",
            "/unload-world",
            payload=payload,
            timeout=self._load_timeout,
        )

    async def save_flush(self, world_name: str | None = None) -> dict[str, Any]:
        """Call ``POST /save-flush`` to synchronously flush worlds on Paper's main thread."""
        payload: dict[str, str | bool] = {}
        if world_name is not None:
            payload["world_name"] = _validate_world_name(world_name)
        return await self._signed_request(
            "POST",
            "/save-flush",
            payload=payload,
            timeout=self._load_timeout,
        )

    async def sync_playerdata(
        self,
        source_rel_path: str,
        *,
        world_name: str | None = None,
    ) -> dict[str, Any]:
        """Call ``POST /sync-playerdata`` to atomically copy UUID ``.dat`` files."""
        payload: dict[str, str | bool] = {
            "source_rel_path": normalize_rel_path(source_rel_path),
        }
        if world_name is not None:
            payload["world_name"] = _validate_world_name(world_name)
        return await self._signed_request(
            "POST",
            "/sync-playerdata",
            payload=payload,
            timeout=self._load_timeout,
        )

    async def prewarm(
        self,
        game_server: GameServerManager,
        config: WorldSyncConfigResponse,
        *,
        java_executable: str | None = None,
    ) -> bool:
        """Prepare standby resources according to :attr:`mode` (Java 21 compatible flags only)."""
        if self._mode == "off":
            return False
        if self._mode == "warm":
            if java_executable is None:
                await resolve_java_executable(game_server._runtime_dir, log=self._log)
            return True
        if game_server.is_running():
            return True
        return await game_server.start(
            config,
            java_executable=java_executable,
            extra_env=self.subprocess_env_vars(game_server.world_dir),
            world_override=self._dummy_world,
        )

    async def ensure_warm_or_fallback(
        self,
        game_server: GameServerManager,
        config: WorldSyncConfigResponse,
        *,
        world_name: str,
        rel_path: str | None = None,
        sync_playerdata: bool = False,
        java_executable: str | None = None,
    ) -> str:
        """Promote via ``hot_paper`` when healthy, else fall back cleanly to cold start.

        Returns:
            - ``"hot_paper"`` when the live Paper standby plugin loaded ``world_name``.
            - ``"cold_fallback"`` when ``mode == "hot_paper"`` failed/was unreachable and a
              clean cold :class:`GameServerManager` launch succeeded.
            - ``"cold"`` when ``mode`` is ``"off"`` or ``"warm"`` and cold launch succeeded.
        """
        if self._mode == "hot_paper":
            try:
                await self.status()
                await self.load_world(
                    world_name,
                    rel_path=rel_path,
                    sync_playerdata=sync_playerdata,
                )
                return "hot_paper"
            except (StandbyError, ValueError) as exc:
                self._log.warning(
                    "[Standby] hot_paper promotion failed (%s); falling back to cold start.",
                    sanitize_terminal_text(str(exc), allow_newlines=False).strip()[:400],
                )
                if game_server.is_running():
                    await game_server.stop(save_timeout=3.0, exit_timeout=5.0)
                started = await game_server.start(config, java_executable=java_executable)
                if not started:
                    raise StandbyError("Cold fallback GameServerManager.start() failed.") from exc
                return "cold_fallback"

        started = await game_server.start(config, java_executable=java_executable)
        if not started:
            raise StandbyError("Cold GameServerManager.start() failed.")
        return "cold"


__all__ = [
    "DEFAULT_STANDBY_PORT",
    "HEADER_NONCE",
    "HEADER_SIGNATURE",
    "HEADER_TIMESTAMP",
    "MAX_CONTROL_BODY_BYTES",
    "MAX_CONTROL_RESPONSE_BYTES",
    "MIN_SECRET_DISTINCT_CHARS",
    "MIN_SECRET_LENGTH",
    "STANDBY_DUMMY_WORLD_ENV",
    "STANDBY_PORT_ENV",
    "STANDBY_SECRET_ENV",
    "STANDBY_WORLD_ROOT_ENV",
    "StandbyError",
    "StandbyManager",
    "StandbyMode",
    "build_standby_hmac_headers",
    "generate_standby_secret",
]
