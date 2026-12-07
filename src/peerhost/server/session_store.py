"""Atomic, multi-worker-safe World Session Lease Lock persistence.

Combines an in-process ``asyncio.Lock`` with a POSIX ``fcntl.flock`` lockfile
(safe no-op fallback on Windows) executed in a worker thread so every claim,
heartbeat, verification, release, and expiry sweep executes atomically without
blocking the event loop or suffering TOCTOU races.

Raw JWT tokens are never persisted to disk; only ``jti`` and ``token_hash``
(SHA-256 hex digest) are stored in ``meta_dir / "session.json"`` with ``0o600``
POSIX permissions.
"""

from __future__ import annotations

import asyncio
import contextlib
import hmac
import json
import logging
import os
from collections.abc import Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, TypeVar

import anyio

from peerhost.server.auth import TokenService, TokenValidationError, VerifiedToken
from peerhost.shared.files import atomic_write_json, read_json
from peerhost.shared.paths import validate_safe_identifier
from peerhost.shared.protocol import (
    SessionClaimResponse,
    SessionHeartbeatResponse,
    SessionStatusResponse,
    SessionTimestamps,
)

try:
    import fcntl as _fcntl
except ImportError:  # pragma: no cover - Windows fallback
    _fcntl = None  # type: ignore[assignment]

logger = logging.getLogger(__name__)

_SESSION_FILE_MODE: int = 0o600
_T = TypeVar("_T")


class SessionError(Exception):
    """Base domain exception for Session Lease Lock failures."""


class SessionConflictError(SessionError):
    """Raised when attempting to claim a Session that is already actively locked."""


class SessionUnauthorizedError(SessionError):
    """Raised when a session token is invalid, expired, or does not own the active lock."""


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _unlocked_record() -> dict[str, Any]:
    return {
        "is_locked": False,
        "host": dict.fromkeys(("host_id", "ip_address", "jti", "token_hash")),
        "timestamps": dict.fromkeys(("started_at", "last_heartbeat", "expires_at")),
    }


def _parse_utc(raw: Any) -> datetime | None:
    if not isinstance(raw, str) or not raw:
        return None
    try:
        parsed = datetime.fromisoformat(raw)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _is_record_expired(record: dict[str, Any], now: datetime) -> bool:
    if not record.get("is_locked"):
        return False
    timestamps = record.get("timestamps")
    if not isinstance(timestamps, dict):
        return True
    expires_at = _parse_utc(timestamps.get("expires_at"))
    if expires_at is None:
        return True
    return now >= expires_at


@contextlib.contextmanager
def _exclusive_file_lock(lock_path: Path) -> Iterator[None]:
    """Acquire an exclusive cross-process POSIX file lock around session mutations."""
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    with lock_path.open("a+b") as handle:
        if os.name == "posix":
            with contextlib.suppress(OSError):
                os.chmod(lock_path, _SESSION_FILE_MODE)
        if _fcntl is not None:
            _fcntl.flock(handle.fileno(), _fcntl.LOCK_EX)
        try:
            yield
        finally:
            if _fcntl is not None:
                _fcntl.flock(handle.fileno(), _fcntl.LOCK_UN)


class SessionStore:
    """Deep module owning the exclusive World Session Lease Lock lifecycle."""

    def __init__(
        self,
        meta_dir: Path,
        token_service: TokenService,
        *,
        heartbeat_interval: int = 10,
        lock_timeout: int = 60,
        clock: Callable[[], datetime] | None = None,
    ) -> None:
        if heartbeat_interval < 1:
            raise ValueError("heartbeat_interval must be at least 1.")
        if lock_timeout <= heartbeat_interval:
            raise ValueError("lock_timeout must be greater than heartbeat_interval.")

        self._meta_dir = meta_dir
        self._session_file = meta_dir / "session.json"
        self._lock_file = meta_dir / ".session.lock"
        self._token_service = token_service
        self._heartbeat_interval = heartbeat_interval
        self._lock_timeout = lock_timeout
        self._clock = clock if clock is not None else _utc_now
        self._async_lock = asyncio.Lock()

    @property
    def meta_dir(self) -> Path:
        """Directory containing ``session.json`` and the inter-process lockfile."""
        return self._meta_dir

    @property
    def session_file(self) -> Path:
        """Path to the persisted ``session.json`` file."""
        return self._session_file

    async def _run_locked(self, fn: Callable[[], _T]) -> _T:
        async with self._async_lock:
            return await anyio.to_thread.run_sync(self._with_file_lock, fn)

    def _with_file_lock(self, fn: Callable[[], _T]) -> _T:
        with _exclusive_file_lock(self._lock_file):
            return fn()

    def _read_record_locked(self) -> dict[str, Any] | None:
        try:
            raw = read_json(self._session_file, default=None)
        except json.JSONDecodeError:
            logger.warning(
                "Corrupted session file at %s; treating as unlocked.",
                self._session_file,
            )
            return None
        if not isinstance(raw, dict):
            return None
        return raw

    def _write_record_locked(self, record: dict[str, Any]) -> None:
        atomic_write_json(self._session_file, record, mode=_SESSION_FILE_MODE)

    def _reset_if_expired_locked(
        self,
        record: dict[str, Any] | None,
        now: datetime,
    ) -> tuple[dict[str, Any] | None, bool]:
        if record is None:
            return None, False
        if _is_record_expired(record, now):
            unlocked = _unlocked_record()
            self._write_record_locked(unlocked)
            return unlocked, True
        return record, False

    def _decode_or_raise(self, token: str) -> VerifiedToken:
        try:
            return self._token_service.decode_token(token)
        except TokenValidationError as exc:
            raise SessionUnauthorizedError("Invalid or expired session token.") from exc

    def decode_token(self, token: str) -> VerifiedToken:
        """Cryptographically decode and validate ``token`` without acquiring locks."""
        return self._decode_or_raise(token)

    def _matches_active_host(
        self,
        record: dict[str, Any] | None,
        token: str,
        verified: VerifiedToken,
    ) -> bool:
        if record is None or not record.get("is_locked"):
            return False
        host = record.get("host")
        if not isinstance(host, dict):
            return False

        stored_host_id = host.get("host_id")
        stored_jti = host.get("jti")
        stored_hash = host.get("token_hash")
        if (
            not isinstance(stored_host_id, str)
            or not stored_host_id
            or not isinstance(stored_jti, str)
            or not stored_jti
            or not isinstance(stored_hash, str)
            or not stored_hash
        ):
            return False

        try:
            subject_matches = hmac.compare_digest(
                stored_host_id.encode("utf-8"),
                verified.subject.encode("utf-8"),
            )
            jti_matches = hmac.compare_digest(
                stored_jti.encode("utf-8"),
                verified.jti.encode("utf-8"),
            )
        except UnicodeEncodeError:
            return False

        return (
            subject_matches
            and jti_matches
            and self._token_service.verify_token_hash(token, stored_hash)
        )

    async def claim(self, host_id: str, client_ip: str) -> SessionClaimResponse:
        """Atomically claim the exclusive Lease Lock for ``host_id``.

        Clears an expired lock automatically before claiming. Raises
        :class:`SessionConflictError` if another active lease holds the lock.
        """
        safe_host_id = validate_safe_identifier(host_id, name="host_id")
        recorded_ip = client_ip.strip() if client_ip and client_ip.strip() else "unknown"

        def _op() -> SessionClaimResponse:
            now = self._clock().astimezone(UTC)
            record = self._read_record_locked()
            record, _ = self._reset_if_expired_locked(record, now)

            if record is not None and record.get("is_locked"):
                raise SessionConflictError("Session is already locked.")

            minted = self._token_service.mint_token(safe_host_id, now=now)
            now_iso = now.isoformat()
            expires_iso = (now + timedelta(seconds=self._lock_timeout)).isoformat()

            new_record: dict[str, Any] = {
                "is_locked": True,
                "host": {
                    "host_id": safe_host_id,
                    "ip_address": recorded_ip,
                    "jti": minted.jti,
                    "token_hash": minted.token_hash,
                },
                "timestamps": {
                    "started_at": now_iso,
                    "last_heartbeat": now_iso,
                    "expires_at": expires_iso,
                },
            }
            self._write_record_locked(new_record)
            return SessionClaimResponse(
                token=minted.token,
                heartbeat_interval=self._heartbeat_interval,
                lock_timeout=self._lock_timeout,
            )

        return await self._run_locked(_op)

    async def heartbeat(
        self,
        token: str,
        *,
        on_verified: Callable[[VerifiedToken], None] | None = None,
    ) -> SessionHeartbeatResponse:
        """Atomically verify ownership of ``token`` and extend the Lease Lock."""
        self._decode_or_raise(token)

        def _op() -> SessionHeartbeatResponse:
            verified = self._decode_or_raise(token)
            now = self._clock().astimezone(UTC)
            record = self._read_record_locked()
            record, expired = self._reset_if_expired_locked(record, now)
            if expired:
                raise SessionUnauthorizedError("Session expired.")
            if record is None or not self._matches_active_host(record, token, verified):
                raise SessionUnauthorizedError("Unauthorized or session lost.")
            if on_verified is not None:
                on_verified(verified)

            raw_timestamps = record.get("timestamps")
            started_at = (
                raw_timestamps.get("started_at") if isinstance(raw_timestamps, dict) else None
            )
            now_iso = now.isoformat()
            expires_iso = (now + timedelta(seconds=self._lock_timeout)).isoformat()
            updated_timestamps = {
                "started_at": started_at if isinstance(started_at, str) else now_iso,
                "last_heartbeat": now_iso,
                "expires_at": expires_iso,
            }
            record["timestamps"] = updated_timestamps
            self._write_record_locked(record)

            return SessionHeartbeatResponse(
                host_id=verified.subject,
                timestamps=SessionTimestamps(
                    started_at=updated_timestamps["started_at"],
                    last_heartbeat=updated_timestamps["last_heartbeat"],
                    expires_at=updated_timestamps["expires_at"],
                ),
            )

        return await self._run_locked(_op)

    async def release(
        self,
        token: str,
        *,
        on_verified: Callable[[VerifiedToken], None] | None = None,
    ) -> None:
        """Atomically verify ownership of ``token`` and release the Lease Lock."""
        self._decode_or_raise(token)

        def _op() -> None:
            verified = self._decode_or_raise(token)
            now = self._clock().astimezone(UTC)
            record = self._read_record_locked()
            record, expired = self._reset_if_expired_locked(record, now)
            if expired:
                raise SessionUnauthorizedError("Session expired.")
            if not self._matches_active_host(record, token, verified):
                raise SessionUnauthorizedError("Unauthorized.")
            if on_verified is not None:
                on_verified(verified)
            self._write_record_locked(_unlocked_record())

        await self._run_locked(_op)

    async def verify_active_host_claims(self, token: str) -> VerifiedToken:
        """Verify ``token`` cryptographically and against the active persisted session."""
        self._decode_or_raise(token)

        def _op() -> VerifiedToken:
            verified = self._decode_or_raise(token)
            now = self._clock().astimezone(UTC)
            record = self._read_record_locked()
            record, expired = self._reset_if_expired_locked(record, now)
            if expired:
                raise SessionUnauthorizedError("Session expired.")
            if not self._matches_active_host(record, token, verified):
                raise SessionUnauthorizedError("Unauthorized.")
            return verified

        return await self._run_locked(_op)

    async def verify_active_host(self, token: str) -> str:
        """Verify ``token`` cryptographically and against the active persisted session.

        Returns the owning ``host_id`` without relying on client IP address.
        """
        verified = await self.verify_active_host_claims(token)
        return verified.subject

    async def run_if_active_host(self, token: str, fn: Callable[[], _T]) -> _T:
        """Re-verify ``token`` and active session ownership under lock, then invoke ``fn()``.

        Holds both ``_async_lock`` and the cross-process lockfile across verification
        and ``fn()`` so streaming commits cannot race past lease expiry or release.
        """
        self._decode_or_raise(token)

        def _op() -> _T:
            verified = self._decode_or_raise(token)
            now = self._clock().astimezone(UTC)
            record = self._read_record_locked()
            record, expired = self._reset_if_expired_locked(record, now)
            if expired:
                raise SessionUnauthorizedError("Session expired.")
            if not self._matches_active_host(record, token, verified):
                raise SessionUnauthorizedError("Unauthorized.")
            return fn()

        return await self._run_locked(_op)

    async def status(self) -> SessionStatusResponse:
        """Return the current Lease Lock status, resetting an expired lock under lock."""
        if not self._meta_dir.exists():
            return SessionStatusResponse(is_locked=False, host_id=None)

        def _op() -> SessionStatusResponse:
            now = self._clock().astimezone(UTC)
            record = self._read_record_locked()
            record, _ = self._reset_if_expired_locked(record, now)
            if record is None or not record.get("is_locked"):
                return SessionStatusResponse(is_locked=False, host_id=None)
            host = record.get("host")
            host_id = host.get("host_id") if isinstance(host, dict) else None
            return SessionStatusResponse(
                is_locked=True,
                host_id=host_id if isinstance(host_id, str) else None,
            )

        return await self._run_locked(_op)

    async def sweep_expired(self) -> bool:
        """Reset the persisted Lease Lock if expired; returns ``True`` when cleared."""
        if not self._session_file.exists():
            return False

        def _op() -> bool:
            now = self._clock().astimezone(UTC)
            record = self._read_record_locked()
            _, expired = self._reset_if_expired_locked(record, now)
            return expired

        return await self._run_locked(_op)


__all__ = [
    "SessionConflictError",
    "SessionError",
    "SessionStore",
    "SessionUnauthorizedError",
]
