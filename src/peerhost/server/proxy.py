"""Game Proxy port seam, loopback slot allocator, and Minekube Gate ConnectRPC adapter.

Provides two concrete implementations of :class:`ProxyPort`:
- :class:`GateConnectRpcAdapter`: HTTP/1.1 JSON ConnectRPC client for ``minekube/gate``
  with SSRF-guarded loopback URL validation, disabled redirects, strict timeout and
  1 MiB response caps, and automatic prior-slot eviction on loopback port reuse.
- :class:`NullProxyAdapter`: clean no-op adapter when game proxying is disabled.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import json
import logging
import math
import secrets
import urllib.parse
from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable

import httpx

from peerhost.shared.paths import (
    sanitize_terminal_text,
    validate_loopback_address,
    validate_loopback_url,
    validate_safe_identifier,
)

logger = logging.getLogger(__name__)

DEFAULT_SLOT_BASE_PORT: int = 25600
DEFAULT_SLOT_POOL_SIZE: int = 32
DEFAULT_LIMBO_SERVER: str = "limbo"
DEFAULT_CONNECT_TIMEOUT_SECONDS: float = 2.0
DEFAULT_READ_TIMEOUT_SECONDS: float = 5.0
DEFAULT_MOVE_CONCURRENCY: int = 20
DEFAULT_MOVE_ALL_CONCURRENCY: int = DEFAULT_MOVE_CONCURRENCY
DEFAULT_SERVER_ENRICH_CONCURRENCY: int = 8
DEFAULT_TCP_PROBE_TIMEOUT_SECONDS: float = 0.5
MAX_GATE_RESPONSE_BYTES: int = 1024 * 1024
MAX_DISCONNECT_REASON_CHARS: int = 256

_MIN_UNPRIVILEGED_PORT: int = 1024
_MAX_PORT: int = 65535
_MAX_SLOT_NAME_LENGTH: int = 128
_SLOT_HASH_HEX_LEN: int = 16
_LOOPBACK_HOSTNAMES: frozenset[str] = frozenset({"localhost", "127.0.0.1", "::1"})

_CONNECT_SERVICE_PREFIX: str = "/minekube.gate.v1.GateService"
_CONNECT_HEADERS: dict[str, str] = {
    "Content-Type": "application/json",
    "Accept": "application/json",
    "Connect-Protocol-Version": "1",
}


class ProxyError(Exception):
    """Base error for game proxy adapter failures."""


class ProxyUnavailableError(ProxyError):
    """Raised when the Gate API is unreachable, times out, redirects, or returns an error."""


class GateRpcStatusError(ProxyUnavailableError):
    """Raised when Gate ConnectRPC responds with a non-200 HTTP status and Connect code."""

    def __init__(self, message: str, *, status_code: int, code: str = "") -> None:
        super().__init__(message)
        self.status_code = status_code
        self.code = code


class SlotExhaustedError(ProxyError):
    """Raised when all dedicated loopback proxy backend ports are currently allocated."""


@dataclass(frozen=True, slots=True)
class ProxyServer:
    """Registered backend server reported by Minekube Gate ``ListServers``."""

    name: str
    address: str
    players: int = 0


@dataclass(frozen=True, slots=True)
class ProxyPlayer:
    """Live player record reported by the Game Proxy."""

    id: str
    username: str
    server: str
    ping_ms: int = 0


@dataclass(frozen=True, slots=True)
class ProxyStatus:
    """Health and backend topology snapshot for the Game Proxy."""

    enabled: bool
    healthy: bool
    backend_count: int
    player_count: int
    active_slot: str | None
    limbo_server: str


@dataclass(frozen=True, slots=True)
class AllocatedSlot:
    """Allocated loopback backend slot owned by a single ``(host_id, epoch)``."""

    slot_name: str
    host_id: str
    epoch: int
    port: int
    address: str


@runtime_checkable
class ProxyPort(Protocol):
    """Real seam abstracting dynamic Minecraft Game Proxy backend control."""

    async def register_server(self, name: str, address: str) -> None:
        """Register a loopback backend server with the proxy."""
        ...

    async def unregister_server(self, name: str) -> None:
        """Unregister a backend server from the proxy."""
        ...

    async def connect_player(self, player_id: str, server_name: str) -> None:
        """Transfer a single live player to ``server_name``."""
        ...

    async def disconnect_player(self, player_id: str, reason: str = "") -> None:
        """Kick/disconnect a single live player with a sanitized ``reason``."""
        ...

    async def move_all_to_server(self, server_name: str) -> int:
        """Transfer all live players not already on ``server_name`` and return moved count."""
        ...

    async def list_players(self) -> list[ProxyPlayer]:
        """List currently connected players across all proxy backends."""
        ...

    async def status(self) -> ProxyStatus:
        """Return proxy availability, backend count, player count, and active slot."""
        ...

    async def close(self) -> None:
        """Release underlying network client resources."""
        ...


async def probe_tcp_backend(
    address: str,
    *,
    timeout: float = DEFAULT_TCP_PROBE_TIMEOUT_SECONDS,
) -> bool:
    """Non-blocking loopback TCP readiness probe for a registered Host slot.

    Validates ``address`` via :func:`validate_loopback_address` (enforcing NV-03
    SSRF loopback boundaries) before attempting a short TCP connect. Returns
    ``True`` if the loopback backend accepts a TCP connection within ``timeout``
    seconds, or ``False`` on connection refusal / timeout / OS error.
    """
    if not math.isfinite(timeout) or timeout <= 0:
        raise ValueError("timeout must be a positive finite number.")
    host, port = validate_loopback_address(address)
    try:
        _, writer = await asyncio.wait_for(asyncio.open_connection(host, port), timeout=timeout)
    except (OSError, TimeoutError):
        return False
    writer.close()
    with contextlib.suppress(OSError, TimeoutError):
        await asyncio.wait_for(writer.wait_closed(), timeout=0.2)
    return True


def format_slot_name(host_id: str, epoch: int) -> str:
    """Build and validate a canonical backend slot identifier ``host-<host_id>-e<epoch>``.

    When ``host-<host_id>-e<epoch>`` exceeds 128 characters (e.g., 122–128 char
    ``host_id`` values), deterministically truncates and appends a SHA-256 hex tag
    so the resulting slot name always satisfies the 128-char identifier constraint
    without colliding across distinct long ``host_id`` values.
    """
    safe_host_id = validate_safe_identifier(host_id, name="host_id")
    if isinstance(epoch, bool) or not isinstance(epoch, int) or epoch < 0:
        raise ValueError("epoch must be a non-negative integer.")
    candidate = f"host-{safe_host_id}-e{epoch}"
    if len(candidate) > _MAX_SLOT_NAME_LENGTH:
        host_digest = hashlib.sha256(safe_host_id.encode()).hexdigest()[:_SLOT_HASH_HEX_LEN]
        epoch_suffix = f"-e{epoch}"
        keep_len = (
            _MAX_SLOT_NAME_LENGTH - len("host-") - 1 - _SLOT_HASH_HEX_LEN - len(epoch_suffix)
        )
        if keep_len >= 1:
            prefix = safe_host_id[:keep_len].rstrip("._-")
            if prefix:
                candidate = f"host-{prefix}-{host_digest}{epoch_suffix}"
            else:
                candidate = f"host-{host_digest}{epoch_suffix}"
        elif len(f"host-{host_digest}{epoch_suffix}") <= _MAX_SLOT_NAME_LENGTH:
            candidate = f"host-{host_digest}{epoch_suffix}"
        else:
            pair_digest = hashlib.sha256(f"{safe_host_id}\0{epoch}".encode()).hexdigest()[:32]
            candidate = f"host-{pair_digest}"
    return validate_safe_identifier(candidate, name="slot_name")


def _is_loopback_base_url(url: str) -> bool:
    """Return ``True`` when the validated URL targets a local loopback host."""
    hostname = (urllib.parse.urlsplit(url).hostname or "").lower()
    return hostname in _LOOPBACK_HOSTNAMES


def _reject_json_constant(token: str) -> Any:
    raise ValueError(f"Non-standard JSON numeric constant {token!r} is forbidden.")


def _parse_ping_ms(raw: Any) -> int:
    if isinstance(raw, bool) or raw is None:
        return 0
    if isinstance(raw, int):
        return max(0, raw)
    if isinstance(raw, float):
        if not math.isfinite(raw):
            return 0
        return max(0, round(raw))
    return 0


class SlotAllocator:
    """Manages an unprivileged loopback port pool preventing epoch-wrap collisions.

    Amendment #10: prefers ``base_port + (epoch % pool_size)`` for predictable slot
    numbering, but actively tracks occupied ports and probes linearly so wrapping past
    ``pool_size`` epochs never collides with a still-registered zombie slot.
    """

    def __init__(
        self,
        *,
        base_port: int = DEFAULT_SLOT_BASE_PORT,
        pool_size: int = DEFAULT_SLOT_POOL_SIZE,
        bind_host: str = "127.0.0.1",
    ) -> None:
        if isinstance(base_port, bool) or not isinstance(base_port, int):
            raise ValueError("base_port must be an integer.")
        if isinstance(pool_size, bool) or not isinstance(pool_size, int) or pool_size < 1:
            raise ValueError("pool_size must be a positive integer.")
        end_port = base_port + pool_size - 1
        if base_port < _MIN_UNPRIVILEGED_PORT or end_port > _MAX_PORT:
            raise ValueError(
                f"Slot port range {base_port}..{end_port} must fall inside "
                f"{_MIN_UNPRIVILEGED_PORT}..{_MAX_PORT}."
            )
        normalized_host = "[::1]" if bind_host == "::1" else bind_host
        if normalized_host not in ("127.0.0.1", "[::1]"):
            raise ValueError(
                f"Invalid bind_host {bind_host!r}; only '127.0.0.1' or '[::1]' is allowed."
            )
        validate_loopback_address(f"{normalized_host}:{base_port}")

        self._base_port = base_port
        self._pool_size = pool_size
        self._bind_host = normalized_host
        self._port_to_slot: dict[int, AllocatedSlot] = {}
        self._name_to_slot: dict[str, AllocatedSlot] = {}

    @property
    def base_port(self) -> int:
        """First unprivileged loopback port in the pool."""
        return self._base_port

    @property
    def pool_size(self) -> int:
        """Total number of loopback ports in the pool."""
        return self._pool_size

    def allocate(self, host_id: str, epoch: int) -> AllocatedSlot:
        """Allocate a free loopback slot for ``(host_id, epoch)`` without port collisions.

        Returns the existing :class:`AllocatedSlot` if ``host-<host_id>-e<epoch>`` is
        already allocated. Raises :class:`SlotExhaustedError` if every port in the pool
        is occupied.
        """
        slot_name = format_slot_name(host_id, epoch)
        existing = self._name_to_slot.get(slot_name)
        if existing is not None:
            return existing

        free_ports = [
            self._base_port + step
            for step in range(self._pool_size)
            if (self._base_port + step) not in self._port_to_slot
        ]
        if not free_ports:
            raise SlotExhaustedError(
                f"All {self._pool_size} loopback proxy slots "
                f"({self._base_port}..{self._base_port + self._pool_size - 1}) are occupied."
            )
        port = secrets.choice(free_ports)
        address = f"{self._bind_host}:{port}"
        validate_loopback_address(address)
        slot = AllocatedSlot(
            slot_name=slot_name,
            host_id=host_id,
            epoch=epoch,
            port=port,
            address=address,
        )
        self._port_to_slot[port] = slot
        self._name_to_slot[slot_name] = slot
        return slot

    def restore(
        self,
        host_id: str,
        epoch: int,
        port: int,
        *,
        address: str | None = None,
    ) -> AllocatedSlot:
        """Restore an existing slot into the allocator after Coordinator restart (SEC-R1-03).

        Enforces strict slot-pool bounds (``base_port <= port < base_port + pool_size``)
        and rejects collisions with another slot already occupying ``port``.
        """
        slot_name = format_slot_name(host_id, epoch)
        if isinstance(port, bool) or not isinstance(port, int):
            raise ValueError("port must be an integer.")
        end_port = self._base_port + self._pool_size - 1
        if port < self._base_port or port > end_port:
            raise ValueError(
                f"Slot port {port} is outside configured pool {self._base_port}..{end_port}."
            )
        canonical_addr = address if address is not None else f"{self._bind_host}:{port}"
        host, parsed_port = validate_loopback_address(canonical_addr)
        if parsed_port != port:
            raise ValueError(f"Address port {parsed_port} does not match slot port {port}.")
        canonical_addr = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"

        existing_name = self._name_to_slot.get(slot_name)
        if existing_name is not None:
            if existing_name.port == port:
                return existing_name
            raise SlotExhaustedError(
                f"Slot {slot_name!r} is already allocated on port {existing_name.port}."
            )

        occupant = self._port_to_slot.get(port)
        if occupant is not None:
            raise SlotExhaustedError(
                f"Slot port {port} is already occupied by {occupant.slot_name!r}."
            )

        slot = AllocatedSlot(
            slot_name=slot_name,
            host_id=host_id,
            epoch=epoch,
            port=port,
            address=canonical_addr,
        )
        self._port_to_slot[port] = slot
        self._name_to_slot[slot_name] = slot
        return slot

    def release(self, slot_name: str) -> AllocatedSlot | None:
        """Release an allocated slot by name and return it, or ``None`` if absent."""
        slot = self._name_to_slot.pop(slot_name, None)
        if slot is not None:
            self._port_to_slot.pop(slot.port, None)
        return slot

    def release_port(self, port: int) -> AllocatedSlot | None:
        """Release an allocated slot by port number and return it, or ``None`` if absent."""
        slot = self._port_to_slot.pop(port, None)
        if slot is not None:
            self._name_to_slot.pop(slot.slot_name, None)
        return slot

    def get(self, slot_name: str) -> AllocatedSlot | None:
        """Return the active :class:`AllocatedSlot` for ``slot_name``, if any."""
        return self._name_to_slot.get(slot_name)

    def get_by_port(self, port: int) -> AllocatedSlot | None:
        """Return the active :class:`AllocatedSlot` occupying ``port``, if any."""
        return self._port_to_slot.get(port)

    def active_slots(self) -> tuple[AllocatedSlot, ...]:
        """Return a snapshot tuple of all currently allocated slots."""
        return tuple(self._name_to_slot.values())

    def active_ports(self) -> frozenset[int]:
        """Return a snapshot frozenset of all currently occupied port numbers."""
        return frozenset(self._port_to_slot)


class GateConnectRpcAdapter:
    """HTTP/1.1 JSON ConnectRPC adapter for ``minekube/gate`` ``GateService``."""

    def __init__(
        self,
        gate_api_url: str,
        *,
        allow_remote_gate_api: bool = False,
        limbo_server: str = DEFAULT_LIMBO_SERVER,
        connect_timeout: float = DEFAULT_CONNECT_TIMEOUT_SECONDS,
        read_timeout: float = DEFAULT_READ_TIMEOUT_SECONDS,
        max_response_bytes: int = MAX_GATE_RESPONSE_BYTES,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._base_url = validate_loopback_url(
            gate_api_url,
            allow_remote=allow_remote_gate_api,
            name="gate_api_url",
        )
        self._limbo_server = validate_safe_identifier(limbo_server, name="limbo_server")
        if connect_timeout <= 0 or read_timeout <= 0:
            raise ValueError("Gate API timeouts must be positive.")
        if (
            isinstance(max_response_bytes, bool)
            or not isinstance(max_response_bytes, int)
            or max_response_bytes < 1
        ):
            raise ValueError("max_response_bytes must be a positive integer.")

        self._max_response_bytes = max_response_bytes
        timeout = httpx.Timeout(
            connect=connect_timeout,
            read=read_timeout,
            write=read_timeout,
            pool=connect_timeout,
        )
        is_loopback = _is_loopback_base_url(self._base_url)
        self._rpc_headers: dict[str, str] = (
            {**_CONNECT_HEADERS, "Accept-Encoding": "identity"}
            if is_loopback
            else dict(_CONNECT_HEADERS)
        )
        self._client = httpx.AsyncClient(
            base_url=self._base_url,
            http2=False,
            follow_redirects=False,
            trust_env=not is_loopback,
            timeout=timeout,
            transport=transport,
        )
        self._registered_backends: dict[str, str] = {}
        self._address_to_name: dict[str, str] = {}
        self._active_slot: str | None = None

    @property
    def base_url(self) -> str:
        """Validated base URL of the Gate ConnectRPC API."""
        return self._base_url

    @property
    def limbo_server(self) -> str:
        """Configured fallback Limbo server name."""
        return self._limbo_server

    async def _rpc(self, method: str, payload: dict[str, Any]) -> dict[str, Any]:
        path = f"{_CONNECT_SERVICE_PREFIX}/{method}"
        try:
            async with self._client.stream(
                "POST",
                path,
                json=payload,
                headers=self._rpc_headers,
            ) as response:
                if 300 <= response.status_code < 400:
                    raise ProxyUnavailableError(
                        f"Gate API {method} returned forbidden redirect ({response.status_code})."
                    )

                raw_length = response.headers.get("content-length")
                if raw_length is not None:
                    try:
                        declared = int(raw_length)
                    except ValueError:
                        declared = -1
                    if declared > self._max_response_bytes:
                        raise ProxyError(
                            f"Gate API {method} response exceeds "
                            f"{self._max_response_bytes} byte limit."
                        )

                buffer = bytearray()
                async for chunk in response.aiter_bytes():
                    buffer.extend(chunk)
                    if len(buffer) > self._max_response_bytes:
                        raise ProxyError(
                            f"Gate API {method} response exceeds "
                            f"{self._max_response_bytes} byte limit."
                        )

                body_bytes = bytes(buffer)
                status_code = response.status_code
        except ProxyError:
            raise
        except httpx.TimeoutException as exc:
            raise ProxyUnavailableError(f"Gate API {method} timed out.") from exc
        except httpx.HTTPError as exc:
            raise ProxyUnavailableError(f"Gate API {method} request failed: {exc}") from exc

        if status_code != 200:
            err_detail, err_code = self._extract_error_info(body_bytes, status_code)
            raise GateRpcStatusError(
                f"Gate API {method} failed: {err_detail}",
                status_code=status_code,
                code=err_code,
            )

        if not body_bytes.strip():
            return {}

        try:
            decoded = json.loads(
                body_bytes.decode("utf-8"),
                parse_constant=_reject_json_constant,
            )
        except (UnicodeDecodeError, ValueError) as exc:
            raise ProxyError(f"Gate API {method} returned malformed JSON.") from exc

        if not isinstance(decoded, dict):
            raise ProxyError(f"Gate API {method} returned non-object JSON payload.")
        return decoded

    @staticmethod
    def _extract_error_info(body_bytes: bytes, status_code: int) -> tuple[str, str]:
        try:
            parsed = json.loads(body_bytes.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            return f"HTTP {status_code}", ""
        if isinstance(parsed, dict):
            raw_code = parsed.get("code")
            message = parsed.get("message")
            parts: list[str] = [f"HTTP {status_code}"]
            err_code = ""
            if isinstance(raw_code, str) and raw_code:
                err_code = sanitize_terminal_text(raw_code, allow_newlines=False)[:64]
                parts.append(err_code)
            if isinstance(message, str) and message:
                parts.append(sanitize_terminal_text(message, allow_newlines=False)[:200])
            return " - ".join(parts), err_code
        return f"HTTP {status_code}", ""

    @classmethod
    def _extract_error_detail(cls, body_bytes: bytes, status_code: int) -> str:
        detail, _ = cls._extract_error_info(body_bytes, status_code)
        return detail

    @staticmethod
    def _parse_server_count(raw: Any) -> int:
        if isinstance(raw, bool) or not isinstance(raw, int):
            return 0
        return max(0, raw)

    @staticmethod
    def _canonicalize_loopback_or_none(address: str) -> str | None:
        try:
            host, port = validate_loopback_address(address)
        except ValueError:
            return None
        return f"[{host}]:{port}" if host == "::1" else f"{host}:{port}"

    async def list_servers(self) -> list[ProxyServer]:
        """Fetch registered backend servers and per-server player counts from Minekube Gate."""
        data = await self._rpc("ListServers", {})
        raw_servers = data.get("servers")
        if raw_servers is None:
            return []
        if not isinstance(raw_servers, list):
            raise ProxyError("Gate API ListServers returned non-list 'servers' field.")

        servers: list[ProxyServer] = []
        for item in raw_servers:
            if not isinstance(item, dict):
                continue
            raw_name = item.get("name")
            raw_addr = item.get("address")
            if not isinstance(raw_name, str) or not raw_name:
                continue
            addr = raw_addr if isinstance(raw_addr, str) else ""
            servers.append(
                ProxyServer(
                    name=sanitize_terminal_text(raw_name, allow_newlines=False)[:128],
                    address=sanitize_terminal_text(addr, allow_newlines=False)[:256],
                    players=self._parse_server_count(item.get("players")),
                )
            )
        return servers

    async def register_server(self, name: str, address: str) -> None:
        """Register a validated loopback backend slot idempotently, evicting conflicting slots."""
        safe_name = validate_safe_identifier(name, name="server_name")
        host, port = validate_loopback_address(address)
        canonical_addr = f"[{host}]:{port}" if host == "::1" else f"{host}:{port}"

        # Fast-path idempotency: identical (name, address) already tracked in local cache.
        if self._registered_backends.get(safe_name) == canonical_addr:
            if safe_name != self._limbo_server:
                self._active_slot = safe_name
            return

        # If the same slot name was previously tracked at a different address, unregister first.
        old_addr = self._registered_backends.get(safe_name)
        if old_addr is not None and old_addr != canonical_addr:
            await self.unregister_server(safe_name)

        prior_name = self._address_to_name.get(canonical_addr)
        if prior_name is not None and prior_name != safe_name:
            await self.unregister_server(prior_name)

        try:
            await self._rpc("RegisterServer", {"name": safe_name, "address": canonical_addr})
        except GateRpcStatusError as exc:
            if exc.status_code != 409 and exc.code != "already_exists":
                raise
            # Cold-cache / concurrent registration reconciliation against real Gate v0.84.17.
            matched_same_addr = False
            try:
                existing_servers = await self.list_servers()
            except ProxyError:
                existing_servers = []
            for srv in existing_servers:
                if srv.name.casefold() == safe_name.casefold():
                    if self._canonicalize_loopback_or_none(srv.address) == canonical_addr:
                        matched_same_addr = True
                    break
            if not matched_same_addr:
                await self.unregister_server(safe_name)
                await self._rpc("RegisterServer", {"name": safe_name, "address": canonical_addr})

        if (
            old_addr is not None
            and old_addr != canonical_addr
            and self._address_to_name.get(old_addr) == safe_name
        ):
            self._address_to_name.pop(old_addr, None)
        self._registered_backends[safe_name] = canonical_addr
        self._address_to_name[canonical_addr] = safe_name
        if safe_name != self._limbo_server:
            self._active_slot = safe_name

    async def unregister_server(self, name: str) -> None:
        """Unregister a backend server by validated identifier (``404 not_found`` is idempotent)."""
        safe_name = validate_safe_identifier(name, name="server_name")
        try:
            await self._rpc("UnregisterServer", {"name": safe_name})
        except GateRpcStatusError as exc:
            if exc.status_code == 404 or exc.code == "not_found":
                logger.debug(
                    "Gate backend %r already absent during UnregisterServer (not_found).",
                    safe_name,
                )
            else:
                raise
        old_addr = self._registered_backends.pop(safe_name, None)
        if old_addr is not None and self._address_to_name.get(old_addr) == safe_name:
            self._address_to_name.pop(old_addr, None)
        if self._active_slot == safe_name:
            self._active_slot = None

    async def connect_player(self, player_id: str, server_name: str) -> None:
        """Route a live player to ``server_name``."""
        safe_player = validate_safe_identifier(player_id, name="player_id")
        safe_server = validate_safe_identifier(server_name, name="server_name")
        await self._rpc("ConnectPlayer", {"player": safe_player, "server": safe_server})

    async def disconnect_player(self, player_id: str, reason: str = "") -> None:
        """Disconnect a live player with a single-line terminal-sanitized reason."""
        safe_player = validate_safe_identifier(player_id, name="player_id")
        if not isinstance(reason, str):
            raise ValueError("Invalid reason: must be a string.")
        safe_reason = sanitize_terminal_text(reason, allow_newlines=False).strip()[
            :MAX_DISCONNECT_REASON_CHARS
        ]
        await self._rpc("DisconnectPlayer", {"player": safe_player, "reason": safe_reason})

    @staticmethod
    def _parse_players_payload(data: dict[str, Any]) -> list[ProxyPlayer]:
        raw_players = data.get("players")
        if raw_players is None:
            return []
        if not isinstance(raw_players, list):
            raise ProxyError("Gate API ListPlayers returned non-list 'players' field.")

        players: list[ProxyPlayer] = []
        for item in raw_players:
            if not isinstance(item, dict):
                continue
            raw_id = item.get("id")
            raw_username = item.get("username")
            raw_server = (
                item.get("server")
                or item.get("currentServer")
                or item.get("serverName")
                or ""
            )
            if not isinstance(raw_id, str) or not raw_id:
                continue
            username = raw_username if isinstance(raw_username, str) else raw_id
            server = raw_server if isinstance(raw_server, str) else ""
            raw_ping = item.get("pingMs") if "pingMs" in item else item.get("ping")
            players.append(
                ProxyPlayer(
                    id=sanitize_terminal_text(raw_id, allow_newlines=False)[:128],
                    username=sanitize_terminal_text(username, allow_newlines=False)[:64],
                    server=sanitize_terminal_text(server, allow_newlines=False)[:128],
                    ping_ms=_parse_ping_ms(raw_ping),
                )
            )
        return players

    async def _resolve_player_servers(self) -> dict[str, str]:
        """Reconcile player -> server assignment via ``ListServers`` + ``ListPlayers(servers)``."""
        try:
            servers = await self.list_servers()
        except ProxyError:
            return {}
        occupied = [srv for srv in servers if srv.players > 0]
        if not occupied:
            return {}

        sem = asyncio.Semaphore(DEFAULT_SERVER_ENRICH_CONCURRENCY)

        async def _query_server(srv_name: str) -> tuple[str, list[str]]:
            async with sem:
                resp = await self._rpc("ListPlayers", {"servers": [srv_name]})
                return srv_name, [p.id for p in self._parse_players_payload(resp)]

        results = await asyncio.gather(
            *(_query_server(srv.name) for srv in occupied),
            return_exceptions=True,
        )
        mapping: dict[str, str] = {}
        ambiguous: set[str] = set()
        for item in results:
            if isinstance(item, BaseException):
                if not isinstance(item, Exception):
                    raise item
                continue
            srv_name, player_ids = item
            for pid in player_ids:
                prev = mapping.get(pid)
                if prev is not None and prev != srv_name:
                    ambiguous.add(pid)
                else:
                    mapping[pid] = srv_name
        for pid in ambiguous:
            mapping.pop(pid, None)
        return mapping

    async def list_players(self) -> list[ProxyPlayer]:
        """Fetch live players connected to Minekube Gate, enriching missing server names."""
        data = await self._rpc("ListPlayers", {})
        players = self._parse_players_payload(data)
        if players and any(not p.server for p in players):
            server_map = await self._resolve_player_servers()
            if server_map:
                players = [
                    ProxyPlayer(
                        id=p.id,
                        username=p.username,
                        server=p.server or server_map.get(p.id, ""),
                        ping_ms=p.ping_ms,
                    )
                    for p in players
                ]
        return players

    async def move_all_to_server(self, server_name: str) -> int:
        """Move all live players not already on ``server_name`` concurrently."""
        safe_server = validate_safe_identifier(server_name, name="server_name")
        players = await self.list_players()
        targets = [p for p in players if not p.server or p.server != safe_server]
        if not targets:
            return 0

        semaphore = asyncio.Semaphore(DEFAULT_MOVE_CONCURRENCY)

        async def _move_one(player: ProxyPlayer) -> bool:
            async with semaphore:
                try:
                    await self.connect_player(player.id, safe_server)
                    return True
                except (ProxyError, ValueError) as exc:
                    logger.warning(
                        "Failed to move player %r to server %r: %r",
                        player.id,
                        safe_server,
                        exc,
                    )
                    return False

        results = await asyncio.gather(
            *(_move_one(player) for player in targets),
            return_exceptions=True,
        )
        moved = 0
        for player, outcome in zip(targets, results, strict=True):
            if outcome is True:
                moved += 1
            elif isinstance(outcome, BaseException) and not isinstance(outcome, Exception):
                raise outcome
            elif isinstance(outcome, Exception):
                logger.warning(
                    "Unexpected error moving player %r to server %r: %r",
                    player.id,
                    safe_server,
                    outcome,
                )
        return moved

    async def status(self) -> ProxyStatus:
        """Probe Gate API health and return current topology metrics."""
        try:
            players = await self.list_players()
        except ProxyError:
            return ProxyStatus(
                enabled=True,
                healthy=False,
                backend_count=len(self._registered_backends),
                player_count=0,
                active_slot=self._active_slot,
                limbo_server=self._limbo_server,
            )
        return ProxyStatus(
            enabled=True,
            healthy=True,
            backend_count=len(self._registered_backends),
            player_count=len(players),
            active_slot=self._active_slot,
            limbo_server=self._limbo_server,
        )

    async def close(self) -> None:
        """Close the underlying ``httpx.AsyncClient``."""
        await self._client.aclose()


class NullProxyAdapter:
    """No-op :class:`ProxyPort` implementation used when Game Proxy integration is disabled."""

    def __init__(self, *, limbo_server: str = DEFAULT_LIMBO_SERVER) -> None:
        self._limbo_server = validate_safe_identifier(limbo_server, name="limbo_server")

    async def register_server(self, name: str, address: str) -> None:
        """No-op backend registration."""
        return None

    async def unregister_server(self, name: str) -> None:
        """No-op backend removal."""
        return None

    async def connect_player(self, player_id: str, server_name: str) -> None:
        """No-op player routing."""
        return None

    async def disconnect_player(self, player_id: str, reason: str = "") -> None:
        """No-op player disconnect."""
        return None

    async def move_all_to_server(self, server_name: str) -> int:
        """No-op bulk transfer returning ``0`` moved players."""
        return 0

    async def list_players(self) -> list[ProxyPlayer]:
        """Return an empty player list."""
        return []

    async def status(self) -> ProxyStatus:
        """Return disabled proxy status."""
        return ProxyStatus(
            enabled=False,
            healthy=True,
            backend_count=0,
            player_count=0,
            active_slot=None,
            limbo_server=self._limbo_server,
        )

    async def close(self) -> None:
        """No-op resource cleanup."""
        return None


__all__ = [
    "AllocatedSlot",
    "DEFAULT_CONNECT_TIMEOUT_SECONDS",
    "DEFAULT_LIMBO_SERVER",
    "DEFAULT_MOVE_ALL_CONCURRENCY",
    "DEFAULT_MOVE_CONCURRENCY",
    "DEFAULT_READ_TIMEOUT_SECONDS",
    "DEFAULT_SERVER_ENRICH_CONCURRENCY",
    "DEFAULT_SLOT_BASE_PORT",
    "DEFAULT_SLOT_POOL_SIZE",
    "DEFAULT_TCP_PROBE_TIMEOUT_SECONDS",
    "GateConnectRpcAdapter",
    "GateRpcStatusError",
    "MAX_DISCONNECT_REASON_CHARS",
    "MAX_GATE_RESPONSE_BYTES",
    "NullProxyAdapter",
    "ProxyError",
    "ProxyPlayer",
    "ProxyPort",
    "ProxyServer",
    "ProxyStatus",
    "ProxyUnavailableError",
    "SlotAllocator",
    "SlotExhaustedError",
    "format_slot_name",
    "probe_tcp_backend",
]
