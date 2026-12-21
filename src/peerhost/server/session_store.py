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
import copy
import hmac
import json
import logging
import os
import threading
import weakref
from collections import deque
from collections.abc import AsyncIterator, Callable, Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, TypeVar

import anyio

from peerhost.server.auth import TokenService, TokenValidationError, VerifiedToken
from peerhost.shared.files import atomic_write_json, read_json
from peerhost.shared.paths import sanitize_terminal_text, validate_safe_identifier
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


class AdminMaintenanceError(SessionConflictError):
    """Raised when an Admin write/rollback operation is actively in progress (F-16)."""

    def __init__(self, reason: str = "admin_operation") -> None:
        self.code = "ADMIN_OPERATION_IN_PROGRESS"
        self.reason = reason
        super().__init__(f"Admin maintenance operation in progress ({reason}); retry shortly.")

    def to_response_body(self) -> dict[str, Any]:
        """Return structured HTTP 409 payload for maintenance conflict."""
        return {
            "detail": str(self),
            "code": self.code,
        }


class EpochStaleError(SessionConflictError):
    """Raised when a caller's ``host_epoch`` does not match the persisted monotonic epoch."""

    def __init__(self, expected_epoch: int, current_epoch: int) -> None:
        self.expected_epoch = expected_epoch
        self.current_epoch = current_epoch
        self.code = "EPOCH_STALE"
        super().__init__(
            f"EPOCH_STALE: expected epoch {expected_epoch}, current epoch is {current_epoch}."
        )

    def to_response_body(self) -> dict[str, Any]:
        """Return the structured HTTP 409 JSON payload for stale-epoch rejections."""
        return {
            "detail": str(self),
            "code": self.code,
            "current_epoch": self.current_epoch,
        }


class SessionUnauthorizedError(SessionError):
    """Raised when a session token is invalid, expired, or does not own the active lock."""


def _utc_now() -> datetime:
    return datetime.now(UTC)


def _validate_non_negative_epoch(value: int, *, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"{name} must be a non-negative integer.")
    return value


def _extract_record_epoch(record: dict[str, Any] | None) -> int:
    """Return the persisted monotonic ``host_epoch`` with legacy file upgrade semantics."""
    if record is None:
        return 0
    raw = record.get("host_epoch")
    if isinstance(raw, int) and not isinstance(raw, bool) and raw >= 0:
        return raw
    # Legacy v2 session.json without host_epoch: 1 when actively locked, 0 when unlocked.
    return 1 if record.get("is_locked") else 0


def _unlocked_record(
    *,
    host_epoch: int = 0,
    reserved_host_id: str | None = None,
    reserved_until: str | None = None,
) -> dict[str, Any]:
    """Build an unlocked ``session.json`` payload preserving monotonic ``host_epoch`` (T2)."""
    rec: dict[str, Any] = {
        "is_locked": False,
        "host_epoch": _validate_non_negative_epoch(host_epoch, name="host_epoch"),
        "host": dict.fromkeys(("host_id", "ip_address", "jti", "token_hash")),
        "timestamps": dict.fromkeys(("started_at", "last_heartbeat", "expires_at")),
    }
    if reserved_host_id and reserved_until:
        rec["reserved_host_id"] = reserved_host_id
        rec["reserved_until"] = reserved_until
    return rec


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
def _exclusive_file_lock(lock_path: Path, *, ensure_mode: bool = True) -> Iterator[None]:
    """Acquire an exclusive cross-process POSIX file lock around session mutations."""
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    created = False
    if os.name == "posix":
        flags = os.O_RDWR | os.O_CREAT
        try:
            fd = os.open(lock_path, flags | os.O_EXCL, _SESSION_FILE_MODE)
            created = True
        except FileExistsError:
            fd = os.open(lock_path, flags, _SESSION_FILE_MODE)
        handle = os.fdopen(fd, "r+b")
    else:  # pragma: no cover - Windows fallback
        handle = lock_path.open("a+b")

    with handle:
        if os.name == "posix" and (created or ensure_mode):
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
        self._loop_locks: weakref.WeakKeyDictionary[
            asyncio.AbstractEventLoop, asyncio.Lock
        ] = weakref.WeakKeyDictionary()
        self._loop_locks_guard = threading.Lock()
        self._op_lock = threading.Lock()
        self._timer_lock = threading.Lock()
        self._cache_lock = threading.RLock()
        self._cached_stat_sig: tuple[int, int, int, int] | None = None
        self._cached_record: dict[str, Any] | None = None
        self._cache_valid = False
        self._maintenance_lock = threading.Lock()
        self._maintenance_count: int = 0
        self._maintenance_reason: str = ""
        self._lock_file_chmod_done = False
        self._expired_lock = threading.Lock()
        self._pending_expired: deque[tuple[str | None, int]] = deque(maxlen=128)

    @property
    def is_maintenance_active(self) -> bool:
        """Return ``True`` while an Admin maintenance operation holds the non-blocking gate."""
        with self._maintenance_lock:
            return self._maintenance_count > 0

    def _check_maintenance_locked(self) -> None:
        with self._maintenance_lock:
            if self._maintenance_count > 0:
                raise AdminMaintenanceError(self._maintenance_reason or "admin_operation")

    @contextlib.asynccontextmanager
    async def maintenance_lock(self, reason: str = "admin_operation") -> AsyncIterator[None]:
        """Non-blocking gate blocking Host ``claim()`` during Admin writes/rollbacks (F-16).

        Does NOT hold ``_async_lock`` or ``.session.lock`` across slow disk materialization
        so ``GET /world/session`` stays responsive while preventing Host claim races.
        """
        safe_reason = (
            sanitize_terminal_text(str(reason), allow_newlines=False)[:64] or "admin_operation"
        )
        with self._maintenance_lock:
            self._maintenance_count += 1
            self._maintenance_reason = safe_reason
        try:
            yield
        finally:
            with self._maintenance_lock:
                self._maintenance_count = max(0, self._maintenance_count - 1)
                if self._maintenance_count == 0:
                    self._maintenance_reason = ""

    @property
    def meta_dir(self) -> Path:
        """Directory containing ``session.json`` and the inter-process lockfile."""
        return self._meta_dir

    @property
    def session_file(self) -> Path:
        """Path to the persisted ``session.json`` file."""
        return self._session_file

    @property
    def heartbeat_interval(self) -> int:
        """Configured lease heartbeat interval in seconds."""
        with self._timer_lock:
            return self._heartbeat_interval

    @property
    def lock_timeout(self) -> int:
        """Configured lease expiry timeout in seconds."""
        with self._timer_lock:
            return self._lock_timeout

    def _get_timers(self) -> tuple[int, int]:
        with self._timer_lock:
            return self._heartbeat_interval, self._lock_timeout

    def update_timers(
        self,
        *,
        heartbeat_interval: int | None = None,
        lock_timeout: int | None = None,
    ) -> None:
        """Atomically validate and update lease heartbeat/timeout settings at runtime."""
        if heartbeat_interval is not None and (
            isinstance(heartbeat_interval, bool) or not isinstance(heartbeat_interval, int)
        ):
            raise ValueError("heartbeat_interval must be an integer.")
        if lock_timeout is not None and (
            isinstance(lock_timeout, bool) or not isinstance(lock_timeout, int)
        ):
            raise ValueError("lock_timeout must be an integer.")
        with self._timer_lock:
            next_hb = (
                self._heartbeat_interval if heartbeat_interval is None else heartbeat_interval
            )
            next_lt = self._lock_timeout if lock_timeout is None else lock_timeout
            if next_hb < 1:
                raise ValueError("heartbeat_interval must be at least 1.")
            if next_lt <= next_hb:
                raise ValueError("lock_timeout must be greater than heartbeat_interval.")
            self._heartbeat_interval = next_hb
            self._lock_timeout = next_lt

    def _get_async_lock(self) -> asyncio.Lock:
        loop = asyncio.get_running_loop()
        with self._loop_locks_guard:
            lock = self._loop_locks.get(loop)
            if lock is None:
                lock = asyncio.Lock()
                self._loop_locks[loop] = lock
            return lock

    async def _run_locked(self, fn: Callable[[], _T]) -> _T:
        async with self._get_async_lock():
            return await anyio.to_thread.run_sync(self._with_file_lock, fn)

    def _with_file_lock(self, fn: Callable[[], _T]) -> _T:
        with self._op_lock:
            ensure_mode = not self._lock_file_chmod_done
            with _exclusive_file_lock(self._lock_file, ensure_mode=ensure_mode):
                self._lock_file_chmod_done = True
                return fn()

    def _stat_session_file(self) -> tuple[int, int, int, int] | None:
        try:
            st = self._session_file.stat()
        except OSError:
            return None
        return (st.st_mtime_ns, st.st_ctime_ns, st.st_size, st.st_ino)

    def _read_cached_record_fast(self) -> dict[str, Any] | None:
        """Read ``session.json`` without ``_async_lock`` or ``flock``, detecting external edits."""
        with self._cache_lock:
            sig = self._stat_session_file()
            if sig is None:
                self._cached_stat_sig = None
                self._cached_record = None
                self._cache_valid = True
                return None
            if self._cache_valid and self._cached_stat_sig == sig:
                return self._cached_record
            rec = self._read_record_raw()
            sig_after = self._stat_session_file()
            if sig_after == sig:
                self._cached_stat_sig = sig
                self._cached_record = copy.deepcopy(rec) if rec is not None else None
                self._cache_valid = True
            else:
                self._cached_stat_sig = None
                self._cached_record = None
                self._cache_valid = False
            return rec

    def _read_record_raw(self) -> dict[str, Any] | None:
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

    def _read_record_locked(self) -> dict[str, Any] | None:
        sig_before = self._stat_session_file()
        rec = self._read_record_raw()
        sig_after = self._stat_session_file()
        with self._cache_lock:
            if sig_before == sig_after:
                self._cached_stat_sig = sig_after
                self._cached_record = copy.deepcopy(rec) if rec is not None else None
                self._cache_valid = True
            else:
                self._cached_stat_sig = None
                self._cached_record = None
                self._cache_valid = False
        return rec

    def _write_record_locked(self, record: dict[str, Any]) -> None:
        try:
            atomic_write_json(self._session_file, record, mode=_SESSION_FILE_MODE)
        finally:
            # Always invalidate instead of post-statting so a concurrent external
            # replace cannot pair the new file's stat signature with our stale record.
            with self._cache_lock:
                self._cached_stat_sig = None
                self._cached_record = None
                self._cache_valid = False

    def _reset_if_expired_locked(
        self,
        record: dict[str, Any] | None,
        now: datetime,
    ) -> tuple[dict[str, Any] | None, bool]:
        if record is None:
            return None, False
        if _is_record_expired(record, now):
            prev_host: str | None = None
            raw_host = record.get("host")
            if isinstance(raw_host, dict) and isinstance(raw_host.get("host_id"), str):
                prev_host = raw_host["host_id"]
            preserved_epoch = _extract_record_epoch(record)
            unlocked = _unlocked_record(host_epoch=preserved_epoch)
            self._write_record_locked(unlocked)
            with self._expired_lock:
                self._pending_expired.append((prev_host, preserved_epoch))
            return unlocked, True
        return record, False

    def _decode_or_raise(self, token: str) -> VerifiedToken:
        try:
            return self._token_service.decode_token(token)
        except TokenValidationError as exc:
            raise SessionUnauthorizedError("Invalid or expired session token.") from exc

    def _resolve_claims(
        self,
        token: str,
        verified: VerifiedToken | None,
    ) -> VerifiedToken:
        """Reuse pre-decoded token claims when provided, otherwise decode once."""
        if verified is not None:
            if not isinstance(token, str) or not token.strip():
                raise SessionUnauthorizedError("Invalid or expired session token.")
            return verified
        return self._decode_or_raise(token)

    @staticmethod
    def _assert_token_not_wall_expired(claims: VerifiedToken) -> None:
        if datetime.now(UTC).timestamp() >= claims.expires_at:
            raise SessionUnauthorizedError("Invalid or expired session token.")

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

    def _verify_active_and_epoch_locked(
        self,
        record: dict[str, Any] | None,
        token: str,
        claims: VerifiedToken,
        *,
        expired: bool,
        expected_epoch: int | None,
        unauthorized_message: str = "Unauthorized.",
    ) -> int:
        """Verify active lease ownership and enforce monotonic ``host_epoch`` fencing."""
        self._assert_token_not_wall_expired(claims)
        if expired:
            raise SessionUnauthorizedError("Session expired.")

        record_epoch = _extract_record_epoch(record)
        is_active = self._matches_active_host(record, token, claims)
        if not is_active:
            # Surface EPOCH_STALE (409) when a validly signed previous-epoch Host token
            # explicitly supplies a stale expected_epoch (e.g. zombie snapshot commit after
            # failover or force_release_and_bump_epoch), while keeping v2 callers (no
            # expected_epoch) and unowned legacy tokens returning 401 SessionUnauthorizedError.
            if (
                expected_epoch is not None
                and expected_epoch != record_epoch
                and claims.epoch is not None
                and claims.epoch != record_epoch
            ):
                raise EpochStaleError(expected_epoch, record_epoch)
            raise SessionUnauthorizedError(unauthorized_message)

        if claims.epoch is not None and claims.epoch != record_epoch:
            raise EpochStaleError(claims.epoch, record_epoch)
        if expected_epoch is not None and expected_epoch != record_epoch:
            raise EpochStaleError(expected_epoch, record_epoch)
        return record_epoch

    async def claim(self, host_id: str, client_ip: str) -> SessionClaimResponse:
        """Atomically claim the exclusive Lease Lock for ``host_id``.

        Clears an expired lock automatically before claiming while preserving and
        incrementing the monotonic ``host_epoch``. Raises :class:`SessionConflictError`
        if another active lease holds the lock, an active handoff reservation belongs
        to another host, or an Admin maintenance operation is in progress.
        """
        safe_host_id = validate_safe_identifier(host_id, name="host_id")
        recorded_ip = client_ip.strip() if client_ip and client_ip.strip() else "unknown"
        self._check_maintenance_locked()

        def _op() -> SessionClaimResponse:
            self._check_maintenance_locked()
            now = self._clock().astimezone(UTC)
            hb_interval, lock_timeout = self._get_timers()
            record = self._read_record_locked()
            record, _ = self._reset_if_expired_locked(record, now)

            if record is not None and record.get("is_locked"):
                raise SessionConflictError("Session is already locked.")

            if record is not None:
                reserved_host = record.get("reserved_host_id")
                reserved_until = _parse_utc(record.get("reserved_until"))
                if (
                    isinstance(reserved_host, str)
                    and reserved_host
                    and reserved_until is not None
                    and now < reserved_until
                    and reserved_host != safe_host_id
                ):
                    raise SessionConflictError(
                        "Session handoff is reserved for another promoted Host."
                    )

            next_epoch = _extract_record_epoch(record) + 1
            minted = self._token_service.mint_token(safe_host_id, now=now, epoch=next_epoch)
            now_iso = now.isoformat()
            expires_iso = (now + timedelta(seconds=lock_timeout)).isoformat()

            new_record: dict[str, Any] = {
                "is_locked": True,
                "host_epoch": next_epoch,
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
                heartbeat_interval=hb_interval,
                lock_timeout=lock_timeout,
                host_epoch=next_epoch,
            )

        return await self._run_locked(_op)

    async def heartbeat(
        self,
        token: str,
        *,
        on_verified: Callable[[VerifiedToken], None] | None = None,
        expected_epoch: int | None = None,
        verified: VerifiedToken | None = None,
    ) -> SessionHeartbeatResponse:
        """Atomically verify ownership of ``token`` and extend the Lease Lock."""
        if expected_epoch is not None:
            _validate_non_negative_epoch(expected_epoch, name="expected_epoch")
        claims = self._resolve_claims(token, verified)

        def _op() -> SessionHeartbeatResponse:
            now = self._clock().astimezone(UTC)
            hb_interval, lock_timeout = self._get_timers()
            record = self._read_record_locked()
            record, expired = self._reset_if_expired_locked(record, now)
            record_epoch = self._verify_active_and_epoch_locked(
                record,
                token,
                claims,
                expired=expired,
                expected_epoch=expected_epoch,
                unauthorized_message="Unauthorized or session lost.",
            )
            if record is None:
                raise SessionUnauthorizedError("Unauthorized or session lost.")
            if on_verified is not None:
                on_verified(claims)

            raw_timestamps = record.get("timestamps")
            started_at = (
                raw_timestamps.get("started_at") if isinstance(raw_timestamps, dict) else None
            )
            now_iso = now.isoformat()
            expires_iso = (now + timedelta(seconds=lock_timeout)).isoformat()
            updated_timestamps = {
                "started_at": started_at if isinstance(started_at, str) else now_iso,
                "last_heartbeat": now_iso,
                "expires_at": expires_iso,
            }
            record["host_epoch"] = record_epoch
            record["timestamps"] = updated_timestamps
            self._write_record_locked(record)

            return SessionHeartbeatResponse(
                host_id=claims.subject,
                timestamps=SessionTimestamps(
                    started_at=updated_timestamps["started_at"],
                    last_heartbeat=updated_timestamps["last_heartbeat"],
                    expires_at=updated_timestamps["expires_at"],
                ),
                host_epoch=record_epoch,
                heartbeat_interval=hb_interval,
                lock_timeout=lock_timeout,
            )

        return await self._run_locked(_op)

    async def release(
        self,
        token: str,
        *,
        on_verified: Callable[[VerifiedToken], None] | None = None,
        expected_epoch: int | None = None,
        verified: VerifiedToken | None = None,
    ) -> None:
        """Atomically verify ownership of ``token`` (and optional epoch) and release the lock."""
        if expected_epoch is not None:
            _validate_non_negative_epoch(expected_epoch, name="expected_epoch")
        claims = self._resolve_claims(token, verified)

        def _op() -> None:
            now = self._clock().astimezone(UTC)
            record = self._read_record_locked()
            record, expired = self._reset_if_expired_locked(record, now)
            preserved_epoch = self._verify_active_and_epoch_locked(
                record,
                token,
                claims,
                expired=expired,
                expected_epoch=expected_epoch,
            )
            if on_verified is not None:
                on_verified(claims)
            self._write_record_locked(_unlocked_record(host_epoch=preserved_epoch))

        await self._run_locked(_op)

    async def matches_active_jti(
        self,
        host_id: str,
        jti: str,
        *,
        expected_epoch: int | None = None,
    ) -> bool:
        """Return ``True`` iff ``(host_id, jti)`` matches the active lease without exposing JTIs."""
        if not isinstance(host_id, str) or not host_id or not isinstance(jti, str) or not jti:
            return False
        if expected_epoch is not None:
            _validate_non_negative_epoch(expected_epoch, name="expected_epoch")
        if not self._meta_dir.exists():
            return False

        def _op() -> bool:
            now = self._clock().astimezone(UTC)
            record = self._read_record_locked()
            record, _ = self._reset_if_expired_locked(record, now)
            if record is None or not record.get("is_locked"):
                return False
            record_epoch = _extract_record_epoch(record)
            if expected_epoch is not None and record_epoch != expected_epoch:
                return False
            host = record.get("host")
            if not isinstance(host, dict):
                return False
            stored_host = host.get("host_id")
            stored_jti = host.get("jti")
            if (
                not isinstance(stored_host, str)
                or not stored_host
                or not isinstance(stored_jti, str)
                or not stored_jti
            ):
                return False
            try:
                return hmac.compare_digest(
                    stored_host.encode("utf-8"), host_id.encode("utf-8")
                ) and hmac.compare_digest(stored_jti.encode("utf-8"), jti.encode("utf-8"))
            except UnicodeEncodeError:
                return False

        return await self._run_locked(_op)

    async def verify_active_host_claims(
        self,
        token: str,
        *,
        expected_epoch: int | None = None,
        verified: VerifiedToken | None = None,
    ) -> VerifiedToken:
        """Verify ``token`` cryptographically and against the active persisted session."""
        if expected_epoch is not None:
            _validate_non_negative_epoch(expected_epoch, name="expected_epoch")
        claims = self._resolve_claims(token, verified)

        def _op() -> VerifiedToken:
            now = self._clock().astimezone(UTC)
            record = self._read_record_locked()
            record, expired = self._reset_if_expired_locked(record, now)
            self._verify_active_and_epoch_locked(
                record,
                token,
                claims,
                expired=expired,
                expected_epoch=expected_epoch,
            )
            return claims

        return await self._run_locked(_op)

    async def verify_active_host(
        self,
        token: str,
        *,
        expected_epoch: int | None = None,
        verified: VerifiedToken | None = None,
    ) -> str:
        """Verify ``token`` cryptographically and against the active persisted session.

        Returns the owning ``host_id`` without relying on client IP address.
        """
        active_claims = await self.verify_active_host_claims(
            token,
            expected_epoch=expected_epoch,
            verified=verified,
        )
        return active_claims.subject

    async def verify_active_host_epoch_fast(
        self,
        token: str,
        *,
        expected_epoch: int | None = None,
        verified: VerifiedToken | None = None,
    ) -> int:
        """Phase-1 lock-free check of active Host ownership, lease expiry, and ``host_epoch``.

        Never acquires ``_async_lock`` or ``.session.lock`` so heavy Phase-1 storage I/O
        cannot stall 1-second WS heartbeats. Uses ``_cache_lock`` (``RLock``) plus
        ``session.json`` ``stat`` metadata to detect external edits, rejects expired
        sessions via ``self._clock()``, and returns the active ``host_epoch``. Must be
        paired with Phase-2 :meth:`run_if_active_host` around the atomic metadata commit.
        """
        if expected_epoch is not None:
            _validate_non_negative_epoch(expected_epoch, name="expected_epoch")
        claims = self._resolve_claims(token, verified)

        def _check() -> int:
            now = self._clock().astimezone(UTC)
            record = self._read_cached_record_fast()
            expired = record is not None and _is_record_expired(record, now)
            return self._verify_active_and_epoch_locked(
                record,
                token,
                claims,
                expired=expired,
                expected_epoch=expected_epoch,
            )

        return await anyio.to_thread.run_sync(_check)

    async def run_if_active_host(
        self,
        token: str,
        fn: Callable[[], _T],
        *,
        expected_epoch: int | None = None,
        verified: VerifiedToken | None = None,
    ) -> _T:
        """Re-verify ``token``, active session ownership, and epoch under lock, then call ``fn()``.

        Holds both ``_async_lock`` and the cross-process lockfile across verification
        and ``fn()`` so streaming uploads and snapshot commits cannot race past lease
        expiry, release, or epoch rollover (global lock order: ``SessionStore`` first).
        """
        if expected_epoch is not None:
            _validate_non_negative_epoch(expected_epoch, name="expected_epoch")
        claims = self._resolve_claims(token, verified)

        def _op() -> _T:
            now = self._clock().astimezone(UTC)
            record = self._read_record_locked()
            record, expired = self._reset_if_expired_locked(record, now)
            self._verify_active_and_epoch_locked(
                record,
                token,
                claims,
                expired=expired,
                expected_epoch=expected_epoch,
            )
            return fn()

        return await self._run_locked(_op)

    async def get_epoch(self) -> int:
        """Return the current persisted monotonic ``host_epoch`` (``0`` if none exists)."""
        if not self._session_file.exists():
            return 0

        def _op() -> int:
            now = self._clock().astimezone(UTC)
            record = self._read_record_locked()
            record, _ = self._reset_if_expired_locked(record, now)
            return _extract_record_epoch(record)

        return await self._run_locked(_op)

    async def seed_min_epoch(self, min_epoch: int) -> int:
        """Ensure persisted ``host_epoch`` is at least ``min_epoch`` (startup T2 guard).

        Returns the resulting monotonic ``host_epoch``. Does not create ``session.json``
        when ``min_epoch`` is ``0`` and no session file exists yet.
        """
        floor = _validate_non_negative_epoch(min_epoch, name="min_epoch")
        if floor == 0 and not self._session_file.exists():
            return 0

        def _op() -> int:
            now = self._clock().astimezone(UTC)
            record = self._read_record_locked()
            record, _ = self._reset_if_expired_locked(record, now)
            current = _extract_record_epoch(record)
            if floor <= current:
                return current
            if record is None:
                self._write_record_locked(_unlocked_record(host_epoch=floor))
            else:
                record["host_epoch"] = floor
                self._write_record_locked(record)
            return floor

        return await self._run_locked(_op)

    async def reserve_handoff(
        self,
        target_host_id: str,
        *,
        ttl_seconds: float = 30.0,
    ) -> None:
        """Atomically reserve the next unlocked lease claim exclusively for ``target_host_id``."""
        safe_target = validate_safe_identifier(target_host_id, name="target_host_id")
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be positive.")

        def _op() -> None:
            now = self._clock().astimezone(UTC)
            record = self._read_record_locked()
            record, _ = self._reset_if_expired_locked(record, now)
            until_iso = (now + timedelta(seconds=ttl_seconds)).isoformat()
            if record is None:
                self._write_record_locked(
                    _unlocked_record(
                        host_epoch=0,
                        reserved_host_id=safe_target,
                        reserved_until=until_iso,
                    )
                )
            else:
                updated = dict(record)
                updated["reserved_host_id"] = safe_target
                updated["reserved_until"] = until_iso
                self._write_record_locked(updated)

        await self._run_locked(_op)

    async def clear_reservation(self) -> None:
        """Clear any pending handoff reservation atomically."""
        if not self._meta_dir.exists():
            return

        def _op() -> None:
            record = self._read_record_locked()
            if record is None:
                return
            if "reserved_host_id" in record or "reserved_until" in record:
                updated = dict(record)
                updated.pop("reserved_host_id", None)
                updated.pop("reserved_until", None)
                self._write_record_locked(updated)

        await self._run_locked(_op)

    async def force_release_checked(
        self,
        reason: str = "admin",
        *,
        expected_epoch: int | None = None,
        expected_host_id: str | None = None,
        reserve_for_host_id: str | None = None,
        reserve_ttl_seconds: float = 30.0,
    ) -> tuple[bool, int]:
        """Forcefully unlock an active Lease Lock, returning ``(released, current_epoch)``.

        When ``expected_epoch`` matches and the lock is already unlocked/expired
        (e.g., expired right before handoff release) and ``reserve_for_host_id`` is
        supplied, atomically writes the handoff reservation and returns
        ``(True, current_epoch)``. If another host owns the lock or
        ``current_epoch != expected_epoch``, returns ``(False, current_epoch)``
        without mutating persisted state.
        """
        if expected_epoch is not None:
            _validate_non_negative_epoch(expected_epoch, name="expected_epoch")
        safe_reserve = (
            validate_safe_identifier(reserve_for_host_id, name="reserve_for_host_id")
            if reserve_for_host_id is not None
            else None
        )
        safe_reason = sanitize_terminal_text(str(reason), allow_newlines=False)[:128] or "admin"

        def _op() -> tuple[bool, int]:
            now = self._clock().astimezone(UTC)
            record = self._read_record_locked()
            record, was_expired = self._reset_if_expired_locked(record, now)
            current_epoch = _extract_record_epoch(record)
            if expected_epoch is not None and current_epoch != expected_epoch:
                return False, current_epoch
            until_iso = (
                (now + timedelta(seconds=max(1.0, reserve_ttl_seconds))).isoformat()
                if safe_reserve is not None
                else None
            )
            if record is not None and record.get("is_locked"):
                host = record.get("host")
                prev_host = host.get("host_id") if isinstance(host, dict) else None
                if expected_host_id is not None and prev_host != expected_host_id:
                    return False, current_epoch
                logger.info(
                    "Force-releasing session lock (host=%r, epoch=%d, reason=%r).",
                    prev_host,
                    current_epoch,
                    safe_reason,
                )
                self._write_record_locked(
                    _unlocked_record(
                        host_epoch=current_epoch,
                        reserved_host_id=safe_reserve,
                        reserved_until=until_iso,
                    )
                )
                return True, current_epoch
            if safe_reserve is not None:
                if record is not None:
                    existing_reserved = record.get("reserved_host_id")
                    existing_until = _parse_utc(record.get("reserved_until"))
                    if (
                        isinstance(existing_reserved, str)
                        and existing_reserved
                        and existing_until is not None
                        and now < existing_until
                        and existing_reserved != safe_reserve
                    ):
                        return False, current_epoch
                logger.info(
                    "Reserving unlocked session for handoff target %r (epoch=%d, reason=%r).",
                    safe_reserve,
                    current_epoch,
                    safe_reason,
                )
                self._write_record_locked(
                    _unlocked_record(
                        host_epoch=current_epoch,
                        reserved_host_id=safe_reserve,
                        reserved_until=until_iso,
                    )
                )
                return True, current_epoch
            if was_expired or expected_host_id is None:
                return True, current_epoch
            return False, current_epoch

        return await self._run_locked(_op)

    async def force_release(
        self,
        reason: str = "admin",
        *,
        expected_epoch: int | None = None,
        expected_host_id: str | None = None,
        reserve_for_host_id: str | None = None,
        reserve_ttl_seconds: float = 30.0,
    ) -> int:
        """Forcefully unlock any active Lease Lock while preserving ``host_epoch``.

        When ``expected_epoch`` and/or ``expected_host_id`` are supplied, the release
        is a no-op returning the current epoch if the active session does not match.
        When ``reserve_for_host_id`` is supplied, atomically sets the handoff
        reservation in the same lock hold so no peer can snipe the unlocked window.
        """
        _, current_epoch = await self.force_release_checked(
            reason,
            expected_epoch=expected_epoch,
            expected_host_id=expected_host_id,
            reserve_for_host_id=reserve_for_host_id,
            reserve_ttl_seconds=reserve_ttl_seconds,
        )
        return current_epoch

    async def force_release_and_bump_epoch(
        self,
        reason: str = "handoff_abort",
        *,
        expected_epoch: int | None = None,
        expected_host_id: str | None = None,
    ) -> int:
        """Atomically unlock any active lease AND increment ``host_epoch`` in one lock hold.

        Used on ``/handoff`` abort (amendment #7) and admin force-release (CR-14) so a
        late-starting or frozen Host is both unlocked and permanently epoch-fenced
        without a race window between unlock and bump.

        When ``expected_epoch`` and/or ``expected_host_id`` are supplied, acts as a
        no-op returning the current epoch if the persisted session does not match.
        """
        if expected_epoch is not None:
            _validate_non_negative_epoch(expected_epoch, name="expected_epoch")
        safe_reason = (
            sanitize_terminal_text(str(reason), allow_newlines=False)[:128] or "handoff_abort"
        )

        def _op() -> int:
            now = self._clock().astimezone(UTC)
            record = self._read_record_locked()
            record, _ = self._reset_if_expired_locked(record, now)
            prev_epoch = _extract_record_epoch(record)
            is_locked = bool(record is not None and record.get("is_locked"))
            host = record.get("host") if isinstance(record, dict) else None
            prev_host = host.get("host_id") if isinstance(host, dict) else None
            if expected_epoch is not None and prev_epoch != expected_epoch:
                return prev_epoch
            if expected_host_id is not None and (not is_locked or prev_host != expected_host_id):
                return prev_epoch
            next_epoch = prev_epoch + 1
            logger.info(
                "Force-releasing session and bumping epoch %d -> %d (host=%r, reason=%r).",
                prev_epoch,
                next_epoch,
                prev_host,
                safe_reason,
            )
            self._write_record_locked(_unlocked_record(host_epoch=next_epoch))
            return next_epoch

        return await self._run_locked(_op)

    @staticmethod
    def _format_session_detail(
        record: dict[str, Any] | None,
        hb_interval: int,
        lock_timeout: int,
    ) -> dict[str, Any]:
        epoch = _extract_record_epoch(record)
        if record is None or not record.get("is_locked"):
            return {
                "is_locked": False,
                "host_id": None,
                "host_epoch": epoch,
                "ip_address": None,
                "started_at": None,
                "last_heartbeat": None,
                "expires_at": None,
                "heartbeat_interval": hb_interval,
                "lock_timeout": lock_timeout,
            }
        raw_host = record.get("host")
        host: dict[str, Any] = raw_host if isinstance(raw_host, dict) else {}
        raw_timestamps = record.get("timestamps")
        timestamps: dict[str, Any] = raw_timestamps if isinstance(raw_timestamps, dict) else {}
        host_id = host.get("host_id")
        ip_address = host.get("ip_address")
        started_at = timestamps.get("started_at")
        last_heartbeat = timestamps.get("last_heartbeat")
        expires_at = timestamps.get("expires_at")
        return {
            "is_locked": True,
            "host_id": host_id if isinstance(host_id, str) else None,
            "host_epoch": epoch,
            "ip_address": ip_address if isinstance(ip_address, str) else None,
            "started_at": started_at if isinstance(started_at, str) else None,
            "last_heartbeat": last_heartbeat if isinstance(last_heartbeat, str) else None,
            "expires_at": expires_at if isinstance(expires_at, str) else None,
            "heartbeat_interval": hb_interval,
            "lock_timeout": lock_timeout,
        }

    async def get_active_session_detail(self) -> dict[str, Any]:
        """Return sanitized session metadata (never exposing raw tokens, hashes, or JTIs).

        Serves unexpired and unlocked reads directly from the ``RLock``-guarded,
        ``stat``-validated cache without acquiring ``_async_lock`` or ``.session.lock``
        so 1-second WS heartbeats never stall behind concurrent commits. Falls back to
        the locked path only when an active lease has expired and needs on-disk cleanup.
        """
        if not self._meta_dir.exists():
            hb_interval, lock_timeout = self._get_timers()
            return self._format_session_detail(None, hb_interval, lock_timeout)

        def _fast_read() -> dict[str, Any] | None:
            now = self._clock().astimezone(UTC)
            record = self._read_cached_record_fast()
            if record is not None and _is_record_expired(record, now):
                return None
            hb_interval, lock_timeout = self._get_timers()
            return self._format_session_detail(record, hb_interval, lock_timeout)

        fast_detail = await anyio.to_thread.run_sync(_fast_read)
        if fast_detail is not None:
            return fast_detail

        def _op() -> dict[str, Any]:
            now = self._clock().astimezone(UTC)
            hb_interval, lock_timeout = self._get_timers()
            record = self._read_record_locked()
            record, _ = self._reset_if_expired_locked(record, now)
            return self._format_session_detail(record, hb_interval, lock_timeout)

        return await self._run_locked(_op)

    async def status(self) -> SessionStatusResponse:
        """Return the exact 2-field Lease Lock status, resetting an expired lock under lock."""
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

    async def drain_expired_sessions(self) -> list[tuple[str | None, int]]:
        """Sweep any expired lock on disk and drain all queued ``(host_id, epoch)`` expiries."""
        if not self._session_file.exists():
            with self._expired_lock:
                drained = list(self._pending_expired)
                self._pending_expired.clear()
                return drained

        def _op() -> list[tuple[str | None, int]]:
            now = self._clock().astimezone(UTC)
            record = self._read_record_locked()
            self._reset_if_expired_locked(record, now)
            with self._expired_lock:
                drained = list(self._pending_expired)
                self._pending_expired.clear()
                return drained

        return await self._run_locked(_op)

    async def sweep_expired_detail(self) -> tuple[bool, str | None, int]:
        """Atomically reset an expired lock and return ``(expired, prev_host_id, epoch)``."""
        if not self._session_file.exists():
            with self._expired_lock:
                if self._pending_expired:
                    latest_host, latest_epoch = self._pending_expired[-1]
                    self._pending_expired.clear()
                    return True, latest_host, latest_epoch
            return False, None, 0

        def _op() -> tuple[bool, str | None, int]:
            now = self._clock().astimezone(UTC)
            record = self._read_record_locked()
            updated, expired = self._reset_if_expired_locked(record, now)
            with self._expired_lock:
                if self._pending_expired:
                    latest_host, latest_epoch = self._pending_expired[-1]
                    self._pending_expired.clear()
                    return True, latest_host, latest_epoch
            epoch = _extract_record_epoch(updated)
            return expired, None, epoch

        return await self._run_locked(_op)

    async def sweep_expired(self) -> bool:
        """Reset the persisted Lease Lock if expired; returns ``True`` when cleared."""
        expired, _, _ = await self.sweep_expired_detail()
        return expired


__all__ = [
    "AdminMaintenanceError",
    "EpochStaleError",
    "SessionConflictError",
    "SessionError",
    "SessionStore",
    "SessionUnauthorizedError",
]
