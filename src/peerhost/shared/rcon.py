"""Pure-stdlib asynchronous Source RCON client for loopback Minecraft save quiescing.

Enforces loopback-only connections by default, strict single-line command
validation, bounded packet framing, response size/packet caps, and ANSI/control
character stripping on returned server output.
"""

from __future__ import annotations

import asyncio
import contextlib
import ipaddress
import math
import re
import struct
import time
from dataclasses import dataclass, field

from peerhost.shared.paths import (
    sanitize_terminal_text,
    validate_console_command,
    validate_hostname,
)

SERVERDATA_RESPONSE_VALUE: int = 0
SERVERDATA_EXECCOMMAND: int = 2
SERVERDATA_AUTH_RESPONSE: int = 2
SERVERDATA_AUTH: int = 3

MIN_RCON_PACKET_BYTES: int = 10
MAX_RCON_COMMAND_BYTES: int = 1400
MAX_RCON_PACKET_BYTES: int = 4096
MAX_RCON_RESPONSE_BYTES: int = 65_536
MAX_RCON_RESPONSE_PACKETS: int = 32

_LOOPBACK_HOSTS: frozenset[str] = frozenset({"localhost", "127.0.0.1", "::1"})
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_LEN_STRUCT = struct.Struct("<i")
_HEADER_STRUCT = struct.Struct("<iii")
_BODY_HEADER_STRUCT = struct.Struct("<ii")
_MAX_REQUEST_ID: int = 0x7FFFFFFE
_MULTIPACKET_DRAIN_THRESHOLD: int = 3990
_MULTIPACKET_DRAIN_TIMEOUT: float = 0.05


class RconError(RuntimeError):
    """Base error raised for Source RCON transport, auth, or protocol failures."""


class RconSecurityError(RconError, ValueError):
    """Raised when RCON target host, credentials, or command violates safety rules."""


class RconAuthError(RconError):
    """Raised when the RCON server rejects authentication credentials."""


class RconTimeoutError(RconError):
    """Raised when an RCON connect, send, or read operation exceeds its timeout."""


class RconProtocolError(RconError):
    """Raised when an RCON server emits malformed, mismatched, or oversized frames."""


def _validate_positive_timeout(value: float, *, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a positive finite number.")
    parsed = float(value)
    if not math.isfinite(parsed) or parsed <= 0.0:
        raise ValueError(f"{name} must be a positive finite number.")
    return parsed


def _validate_rcon_host(host: str, *, allow_remote: bool) -> str:
    if not isinstance(host, str) or not host:
        raise RconSecurityError("RCON host must be a non-empty string.")
    if _CONTROL_CHAR_RE.search(host) or any(ch.isspace() for ch in host):
        raise RconSecurityError("RCON host must not contain whitespace or control characters.")
    if host.endswith("."):
        raise RconSecurityError(f"RCON host must not end with a trailing dot: {host!r}.")

    lowered = host.lower()
    if not allow_remote:
        try:
            addr = ipaddress.ip_address(lowered)
        except ValueError:
            addr = None
        if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
            raise RconSecurityError(
                f"RCON refuses IPv4-mapped IPv6 address {host!r} when allow_remote=False."
            )
        if lowered not in _LOOPBACK_HOSTS:
            raise RconSecurityError(
                f"RCON host {host!r} is not loopback (allowed: localhost, 127.0.0.1, ::1)."
            )
        return lowered

    try:
        ipaddress.ip_address(host)
    except ValueError:
        try:
            return validate_hostname(host, name="RCON host")
        except ValueError as exc:
            raise RconSecurityError(str(exc)) from exc
    return host


def _verify_loopback_peer(writer: asyncio.StreamWriter) -> None:
    """Verify the connected TCP socket peer IP address is strictly loopback."""
    peername = writer.get_extra_info("peername")
    if not isinstance(peername, tuple) or not peername or not isinstance(peername[0], str):
        raise RconSecurityError(
            "Unable to verify RCON peer address (missing peername) when allow_remote=False."
        )
    peer_ip = peername[0]
    if not peer_ip:
        raise RconSecurityError("RCON peer address is empty when allow_remote=False.")

    parse_ip = peer_ip
    if "%" in peer_ip:
        if ":" not in peer_ip:
            raise RconSecurityError(
                f"Invalid RCON peer address {peer_ip!r} when allow_remote=False."
            )
        base_ip, scope_id = peer_ip.split("%", 1)
        if not base_ip or not scope_id or "%" in scope_id:
            raise RconSecurityError(f"Invalid IPv6 scope ID in RCON peer address {peer_ip!r}.")
        parse_ip = base_ip

    try:
        addr = ipaddress.ip_address(parse_ip)
    except ValueError as exc:
        raise RconSecurityError(
            f"Unparseable RCON peer address {peer_ip!r} when allow_remote=False."
        ) from exc

    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        raise RconSecurityError(
            f"RCON refuses IPv4-mapped IPv6 peer address {peer_ip!r} when allow_remote=False."
        )
    if not addr.is_loopback:
        raise RconSecurityError(
            f"RCON connected peer address {peer_ip!r} is not loopback when allow_remote=False."
        )


@dataclass(frozen=True, slots=True)
class RconConfig:
    """Validated connection parameters for :class:`AsyncRconClient`."""

    host: str = "127.0.0.1"
    port: int = 25575
    password: str = field(default="", repr=False)
    allow_remote: bool = False
    connect_timeout: float = 3.0
    io_timeout: float = 5.0

    def __post_init__(self) -> None:
        if not isinstance(self.allow_remote, bool):
            raise RconSecurityError("allow_remote must be a boolean.")
        validated_host = _validate_rcon_host(self.host, allow_remote=self.allow_remote)
        object.__setattr__(self, "host", validated_host)

        if isinstance(self.port, bool) or not isinstance(self.port, int):
            raise RconSecurityError("RCON port must be an integer in 1..65535.")
        if not (1 <= self.port <= 65535):
            raise RconSecurityError(f"RCON port out of range 1..65535: {self.port}.")

        if not isinstance(self.password, str) or not self.password:
            raise RconSecurityError("RCON password must be a non-empty string.")
        if _CONTROL_CHAR_RE.search(self.password):
            raise RconSecurityError("RCON password must not contain control characters.")
        try:
            pw_bytes = self.password.encode("utf-8")
        except UnicodeEncodeError as exc:
            raise RconSecurityError("RCON password must be valid UTF-8.") from exc
        if len(pw_bytes) > MAX_RCON_COMMAND_BYTES:
            raise RconSecurityError(
                f"RCON password exceeds maximum payload size of {MAX_RCON_COMMAND_BYTES} bytes."
            )

        object.__setattr__(
            self,
            "connect_timeout",
            _validate_positive_timeout(self.connect_timeout, name="connect_timeout"),
        )
        object.__setattr__(
            self,
            "io_timeout",
            _validate_positive_timeout(self.io_timeout, name="io_timeout"),
        )


class AsyncRconClient:
    """Async Source RCON client implementing bounded packet framing and save helpers."""

    def __init__(self, config: RconConfig) -> None:
        self._config = config
        self._reader: asyncio.StreamReader | None = None
        self._writer: asyncio.StreamWriter | None = None
        self._lock = asyncio.Lock()
        self._req_id = 0

    @property
    def config(self) -> RconConfig:
        """Return the immutable :class:`RconConfig` bound to this client."""
        return self._config

    @property
    def is_connected(self) -> bool:
        """Return ``True`` when the client currently holds an open authenticated socket."""
        return (
            self._reader is not None
            and self._writer is not None
            and not self._writer.is_closing()
        )

    async def __aenter__(self) -> AsyncRconClient:
        await self.connect()
        return self

    async def __aexit__(self, *_: object) -> None:
        await self.close()

    def _next_request_id(self) -> int:
        self._req_id = 1 if self._req_id >= _MAX_REQUEST_ID else self._req_id + 1
        return self._req_id

    async def _close_locked(self) -> None:
        writer = self._writer
        self._reader = None
        self._writer = None
        if writer is not None:
            writer.close()
            with contextlib.suppress(OSError, TimeoutError):
                await asyncio.wait_for(writer.wait_closed(), timeout=1.0)

    async def close(self) -> None:
        """Close the underlying TCP connection quietly if open."""
        async with self._lock:
            await self._close_locked()

    async def connect(self) -> None:
        """Open a TCP connection to the configured RCON endpoint and authenticate."""
        async with self._lock:
            if self.is_connected:
                return
            await self._close_locked()
            try:
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection(self._config.host, self._config.port),
                    timeout=self._config.connect_timeout,
                )
            except TimeoutError as exc:
                raise RconTimeoutError(
                    f"Timed out connecting to RCON at {self._config.host}:{self._config.port}."
                ) from exc
            except OSError as exc:
                raise RconError(
                    f"Failed to connect to RCON at {self._config.host}:{self._config.port}: {exc}"
                ) from exc

            self._reader = reader
            self._writer = writer
            try:
                if not self._config.allow_remote:
                    _verify_loopback_peer(writer)

                auth_deadline = time.monotonic() + self._config.io_timeout
                req_id = self._next_request_id()
                pw_bytes = self._config.password.encode("utf-8")
                await self._send_packet_locked(
                    req_id,
                    SERVERDATA_AUTH,
                    pw_bytes,
                    timeout=self._config.io_timeout,
                )
                remaining = auth_deadline - time.monotonic()
                if remaining <= 0:
                    raise RconTimeoutError("Timed out awaiting RCON auth response.")
                resp_id, resp_type, resp_body = await self._read_packet_locked(timeout=remaining)
                # Source RCON allows an optional empty RESPONSE_VALUE before AUTH_RESPONSE.
                if (
                    resp_type == SERVERDATA_RESPONSE_VALUE
                    and resp_id == req_id
                    and resp_body == b""
                ):
                    remaining = auth_deadline - time.monotonic()
                    if remaining <= 0:
                        raise RconTimeoutError("Timed out awaiting RCON auth response.")
                    resp_id, resp_type, _ = await self._read_packet_locked(timeout=remaining)
                if resp_id == -1:
                    raise RconAuthError("RCON authentication failed.")
                if resp_type != SERVERDATA_AUTH_RESPONSE or resp_id != req_id:
                    raise RconProtocolError(
                        f"Unexpected RCON auth response (type={resp_type}, id={resp_id}, "
                        f"expected id={req_id})."
                    )
            except BaseException:
                await self._close_locked()
                raise

    async def _send_packet_locked(
        self,
        req_id: int,
        pkt_type: int,
        body: bytes,
        *,
        timeout: float,
    ) -> None:
        writer = self._writer
        if writer is None:
            raise RconError("RCON client is not connected.")
        if len(body) > MAX_RCON_COMMAND_BYTES:
            raise RconSecurityError(
                f"RCON payload length {len(body)} exceeds max {MAX_RCON_COMMAND_BYTES} bytes."
            )
        length = MIN_RCON_PACKET_BYTES + len(body)
        if length > MAX_RCON_PACKET_BYTES:
            raise RconSecurityError(
                f"RCON packet length {length} exceeds max {MAX_RCON_PACKET_BYTES} bytes."
            )
        frame = _HEADER_STRUCT.pack(length, req_id, pkt_type) + body + b"\x00\x00"
        try:
            writer.write(frame)
            await asyncio.wait_for(writer.drain(), timeout=timeout)
        except TimeoutError as exc:
            await self._close_locked()
            raise RconTimeoutError("Timed out sending RCON packet.") from exc
        except OSError as exc:
            await self._close_locked()
            raise RconError(f"Failed sending RCON packet: {exc}") from exc
        except BaseException:
            await self._close_locked()
            raise

    async def _read_packet_locked(
        self,
        *,
        timeout: float,
        header_timeout_returns_none: bool = False,
        body_deadline: float | None = None,
    ) -> tuple[int, int, bytes]:
        packet = await self._try_read_packet_locked(
            timeout=timeout,
            header_timeout_returns_none=header_timeout_returns_none,
            body_deadline=body_deadline,
        )
        if packet is None:
            raise RconTimeoutError("Timed out reading RCON packet.")
        return packet

    async def _try_read_packet_locked(
        self,
        *,
        timeout: float,
        header_timeout_returns_none: bool,
        body_deadline: float | None = None,
    ) -> tuple[int, int, bytes] | None:
        reader = self._reader
        if reader is None:
            raise RconError("RCON client is not connected.")

        # Use a single shared monotonic deadline across header + body reads so
        # slow-drip responses cannot double the configured timeout budget.
        header_deadline = time.monotonic() + timeout
        effective_body_deadline = header_deadline if body_deadline is None else body_deadline

        # Read the 4-byte length prefix incrementally so a timeout after 1..3
        # bytes (partial header) closes/resets the socket instead of dropping
        # consumed bytes and leaving the stream desynchronized.
        hdr_buf = bytearray()
        while len(hdr_buf) < 4:
            active_deadline = effective_body_deadline if hdr_buf else header_deadline
            hdr_remaining = active_deadline - time.monotonic()
            if hdr_remaining <= 0:
                if header_timeout_returns_none and not hdr_buf:
                    return None
                await self._close_locked()
                raise RconTimeoutError("Timed out reading RCON response length.")
            try:
                chunk = await asyncio.wait_for(
                    reader.read(4 - len(hdr_buf)),
                    timeout=hdr_remaining,
                )
            except TimeoutError as exc:
                if header_timeout_returns_none and not hdr_buf:
                    return None
                await self._close_locked()
                raise RconTimeoutError("Timed out reading RCON response length.") from exc
            except OSError as exc:
                await self._close_locked()
                raise RconError(f"Connection lost while reading RCON packet header: {exc}") from exc
            except BaseException:
                await self._close_locked()
                raise
            if not chunk:
                await self._close_locked()
                raise RconError("Connection lost while reading RCON packet header: unexpected EOF.")
            hdr_buf.extend(chunk)

        (length,) = _LEN_STRUCT.unpack(hdr_buf)
        if length < MIN_RCON_PACKET_BYTES or length > MAX_RCON_PACKET_BYTES:
            await self._close_locked()
            raise RconProtocolError(
                f"Invalid RCON packet length {length} "
                f"(allowed {MIN_RCON_PACKET_BYTES}..{MAX_RCON_PACKET_BYTES})."
            )

        body_remaining = effective_body_deadline - time.monotonic()
        if body_remaining <= 0:
            await self._close_locked()
            raise RconTimeoutError("Timed out reading RCON packet payload.")
        try:
            payload = await asyncio.wait_for(reader.readexactly(length), timeout=body_remaining)
        except TimeoutError as exc:
            await self._close_locked()
            raise RconTimeoutError("Timed out reading RCON packet payload.") from exc
        except (asyncio.IncompleteReadError, OSError) as exc:
            await self._close_locked()
            raise RconError(f"Connection lost while reading RCON packet payload: {exc}") from exc
        except BaseException:
            await self._close_locked()
            raise

        if not payload.endswith(b"\x00\x00"):
            await self._close_locked()
            raise RconProtocolError("RCON packet missing required trailing NUL bytes.")

        req_id, pkt_type = _BODY_HEADER_STRUCT.unpack_from(payload, 0)
        return req_id, pkt_type, payload[8:-2]

    async def command(self, cmd: str, *, timeout: float | None = None) -> str:
        """Execute a single-line RCON command and return ANSI-sanitized UTF-8 output."""
        try:
            cleaned = validate_console_command(cmd, max_bytes=MAX_RCON_COMMAND_BYTES)
        except ValueError as exc:
            raise RconSecurityError(str(exc)) from exc

        effective_timeout = (
            self._config.io_timeout
            if timeout is None
            else _validate_positive_timeout(timeout, name="timeout")
        )
        cmd_bytes = cleaned.encode("utf-8")

        async with self._lock:
            if not self.is_connected:
                raise RconError("RCON client is not connected.")

            deadline = time.monotonic() + effective_timeout
            req_id = self._next_request_id()
            await self._send_packet_locked(
                req_id,
                SERVERDATA_EXECCOMMAND,
                cmd_bytes,
                timeout=effective_timeout,
            )

            remaining = deadline - time.monotonic()
            if remaining <= 0:
                await self._close_locked()
                raise RconTimeoutError("Timed out awaiting RCON command response.")

            resp_id, resp_type, body = await self._read_packet_locked(timeout=remaining)
            if resp_id == -1:
                await self._close_locked()
                raise RconAuthError("RCON session is not authenticated.")
            if resp_id != req_id:
                await self._close_locked()
                raise RconProtocolError(
                    f"Mismatched RCON response request ID: expected {req_id}, got {resp_id}."
                )
            if resp_type != SERVERDATA_RESPONSE_VALUE:
                await self._close_locked()
                raise RconProtocolError(
                    f"Unexpected RCON response packet type {resp_type} "
                    f"(expected {SERVERDATA_RESPONSE_VALUE})."
                )

            if len(body) > MAX_RCON_RESPONSE_BYTES:
                await self._close_locked()
                raise RconProtocolError(
                    f"RCON response exceeded maximum size of {MAX_RCON_RESPONSE_BYTES} bytes."
                )

            chunks: list[bytes] = [body]
            total_bytes = len(body)
            packet_count = 1

            while len(body) >= _MULTIPACKET_DRAIN_THRESHOLD:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    await self._close_locked()
                    raise RconTimeoutError("Timed out draining RCON multipacket response.")
                drain_timeout = min(_MULTIPACKET_DRAIN_TIMEOUT, remaining)
                next_packet = await self._try_read_packet_locked(
                    timeout=drain_timeout,
                    header_timeout_returns_none=True,
                    body_deadline=deadline,
                )
                if next_packet is None:
                    break

                next_id, next_type, body = next_packet
                if next_id != req_id:
                    await self._close_locked()
                    raise RconProtocolError(
                        f"Mismatched RCON continuation request ID: "
                        f"expected {req_id}, got {next_id}."
                    )
                if next_type != SERVERDATA_RESPONSE_VALUE:
                    await self._close_locked()
                    raise RconProtocolError(
                        f"Unexpected RCON continuation packet type {next_type}."
                    )

                packet_count += 1
                if packet_count > MAX_RCON_RESPONSE_PACKETS:
                    await self._close_locked()
                    raise RconProtocolError(
                        f"RCON response exceeded maximum of {MAX_RCON_RESPONSE_PACKETS} packets."
                    )
                total_bytes += len(body)
                if total_bytes > MAX_RCON_RESPONSE_BYTES:
                    await self._close_locked()
                    raise RconProtocolError(
                        f"RCON response exceeded maximum size of {MAX_RCON_RESPONSE_BYTES} bytes."
                    )
                chunks.append(body)

        decoded = b"".join(chunks).decode("utf-8", errors="replace")
        return sanitize_terminal_text(decoded, allow_newlines=True)

    async def save_off(self) -> str:
        """Disable automatic periodic Minecraft world chunk saves."""
        return await self.command("save-off")

    async def save_all_flush(self, *, timeout: float = 30.0) -> str:
        """Flush all pending dirty Minecraft world chunks synchronously to disk."""
        return await self.command("save-all flush", timeout=timeout)

    async def save_on(self) -> str:
        """Re-enable automatic periodic Minecraft world chunk saves."""
        return await self.command("save-on")


__all__ = [
    "AsyncRconClient",
    "MAX_RCON_COMMAND_BYTES",
    "MAX_RCON_PACKET_BYTES",
    "MAX_RCON_RESPONSE_BYTES",
    "MAX_RCON_RESPONSE_PACKETS",
    "MIN_RCON_PACKET_BYTES",
    "RconAuthError",
    "RconConfig",
    "RconError",
    "RconProtocolError",
    "RconSecurityError",
    "RconTimeoutError",
    "SERVERDATA_AUTH",
    "SERVERDATA_AUTH_RESPONSE",
    "SERVERDATA_EXECCOMMAND",
    "SERVERDATA_RESPONSE_VALUE",
]
