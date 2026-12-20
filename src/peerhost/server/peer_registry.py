"""Per-peer API token registry and RBAC store backed by SQLite WAL (``meta/peers.db``).

Implements F-01 & F-11: issues per-peer credentials in ``phk_<peer_id>.<secret>`` format
with distinct ``host`` and ``participant`` roles, salted HMAC-SHA256 verification, atomic
rotation, and immediate revocation without disrupting legacy ``PEERHOST_API_KEY`` callers.
"""

from __future__ import annotations

import contextlib
import hashlib
import hmac
import os
import secrets
import sqlite3
import threading
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

import anyio

from peerhost.shared.files import open_sqlite_wal
from peerhost.shared.paths import sanitize_terminal_text, validate_safe_identifier

PeerRole = Literal["host", "participant"]
_VALID_ROLES: frozenset[str] = frozenset({"host", "participant"})
PEER_TOKEN_PREFIX: str = "phk_"  # noqa: S105  # nosec B105
_MIN_SECRET_LEN: int = 24
_MAX_TOKEN_LEN: int = 512
_MAX_DISPLAY_NAME_LEN: int = 128
_DB_FILE_MODE: int = 0o600

_SCHEMA_SQL: str = """
CREATE TABLE IF NOT EXISTS peers (
    peer_id TEXT PRIMARY KEY,
    role TEXT NOT NULL CHECK(role IN ('host', 'participant')),
    display_name TEXT NOT NULL DEFAULT '',
    token_salt TEXT NOT NULL,
    token_hash TEXT NOT NULL,
    created_at TEXT NOT NULL,
    revoked_at TEXT,
    last_used_at TEXT
);
CREATE INDEX IF NOT EXISTS idx_peers_role ON peers(role);
"""


class PeerRegistryError(Exception):
    """Base error for per-peer token registry operations."""


class PeerExistsError(PeerRegistryError):
    """Raised when creating a peer that already exists."""


class PeerNotFoundError(PeerRegistryError):
    """Raised when operating on a peer_id that does not exist."""


class PeerValidationError(PeerRegistryError):
    """Raised when peer_id, role, or display_name fails validation."""


@dataclass(frozen=True, slots=True)
class AuthPrincipal:
    """Resolved authenticated caller identity and RBAC role."""

    peer_id: str | None
    role: PeerRole
    is_legacy: bool = False


@dataclass(frozen=True, slots=True)
class PeerRecord:
    """Public metadata for a registered peer (never holds raw token or hash)."""

    peer_id: str
    role: PeerRole
    display_name: str
    created_at: str
    revoked_at: str | None = None
    last_used_at: str | None = None

    @property
    def active(self) -> bool:
        """Return ``True`` if this peer has not been revoked."""
        return self.revoked_at is None

    def to_dict(self) -> dict[str, Any]:
        """Serialize safe metadata for Admin API responses."""
        return {
            "peer_id": self.peer_id,
            "role": self.role,
            "display_name": self.display_name,
            "active": self.active,
            "created_at": self.created_at,
            "revoked_at": self.revoked_at,
            "last_used_at": self.last_used_at,
        }


def _utc_now_iso() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _hash_secret(salt_hex: str, secret: str) -> str:
    return hmac.new(
        bytes.fromhex(salt_hex),
        secret.encode("utf-8"),
        hashlib.sha256,
    ).hexdigest()


def parse_peer_token(raw_token: str | None) -> tuple[str, str] | None:
    """Parse ``phk_<peer_id>.<secret>`` into ``(peer_id, secret)`` or return ``None``."""
    if not isinstance(raw_token, str):
        return None
    cleaned = raw_token.strip()
    if (
        not cleaned.startswith(PEER_TOKEN_PREFIX)
        or len(cleaned) > _MAX_TOKEN_LEN
        or "." not in cleaned
    ):
        return None
    body = cleaned[len(PEER_TOKEN_PREFIX) :]
    peer_id_raw, sep, secret = body.partition(".")
    if not sep or not peer_id_raw or len(secret) < _MIN_SECRET_LEN or "." in secret:
        return None
    try:
        peer_id = validate_safe_identifier(peer_id_raw, name="peer_id")
    except ValueError:
        return None
    return peer_id, secret


def is_peer_token_format(raw_token: str | None) -> bool:
    """Return ``True`` when ``raw_token`` carries the ``phk_`` per-peer token prefix."""
    return isinstance(raw_token, str) and raw_token.strip().startswith(PEER_TOKEN_PREFIX)


class PeerRegistryStore:
    """SQLite WAL-backed store for per-peer RBAC tokens (zero disk I/O in ``__init__``)."""

    def __init__(self, db_path: Path) -> None:
        self._db_path = db_path
        self._lock = threading.RLock()
        self._conn: sqlite3.Connection | None = None

    @property
    def db_path(self) -> Path:
        """Path to the SQLite peer registry database."""
        return self._db_path

    def _ensure_open_locked(self) -> sqlite3.Connection:
        if self._conn is not None:
            return self._conn
        self._db_path.parent.mkdir(parents=True, exist_ok=True)
        conn = open_sqlite_wal(self._db_path)
        conn.row_factory = sqlite3.Row
        conn.executescript(_SCHEMA_SQL)
        conn.commit()
        if os.name == "posix":
            with contextlib.suppress(OSError):
                os.chmod(self._db_path, _DB_FILE_MODE)
        self._conn = conn
        return conn

    def open_sync(self) -> None:
        """Ensure the database schema is initialized."""
        with self._lock:
            self._ensure_open_locked()

    async def open(self) -> None:
        """Async wrapper around :meth:`open_sync`."""
        await anyio.to_thread.run_sync(self.open_sync)

    def close_sync(self) -> None:
        """Close the SQLite connection if open."""
        with self._lock:
            if self._conn is not None:
                with contextlib.suppress(sqlite3.Error):
                    self._conn.close()
                self._conn = None

    async def close(self) -> None:
        """Async wrapper around :meth:`close_sync`."""
        await anyio.to_thread.run_sync(self.close_sync)

    @staticmethod
    def _row_to_record(row: sqlite3.Row) -> PeerRecord:
        role_raw = str(row["role"])
        role: PeerRole = "host" if role_raw == "host" else "participant"
        return PeerRecord(
            peer_id=str(row["peer_id"]),
            role=role,
            display_name=str(row["display_name"]),
            created_at=str(row["created_at"]),
            revoked_at=str(row["revoked_at"]) if row["revoked_at"] is not None else None,
            last_used_at=str(row["last_used_at"]) if row["last_used_at"] is not None else None,
        )

    @staticmethod
    def _validate_inputs(
        peer_id: str,
        role: str,
        display_name: str,
    ) -> tuple[str, PeerRole, str]:
        try:
            safe_id = validate_safe_identifier(peer_id, name="peer_id")
        except ValueError as exc:
            raise PeerValidationError(str(exc)) from exc
        if "." in safe_id:
            raise PeerValidationError("peer_id cannot contain '.' when using per-peer tokens.")
        if role not in _VALID_ROLES:
            raise PeerValidationError(
                f"Invalid peer role {role!r}; expected 'host' or 'participant'."
            )
        safe_name = sanitize_terminal_text(display_name.strip(), allow_newlines=False)[
            :_MAX_DISPLAY_NAME_LEN
        ]
        return safe_id, role, safe_name  # type: ignore[return-value]

    def issue_peer_sync(
        self,
        peer_id: str,
        *,
        role: PeerRole = "participant",
        display_name: str = "",
    ) -> tuple[PeerRecord, str]:
        """Create a new peer entry and return ``(PeerRecord, raw_token)`` once."""
        safe_id, valid_role, safe_name = self._validate_inputs(peer_id, role, display_name)
        salt_hex = secrets.token_hex(16)
        secret = secrets.token_urlsafe(32)
        token_hash = _hash_secret(salt_hex, secret)
        raw_token = f"{PEER_TOKEN_PREFIX}{safe_id}.{secret}"
        now_iso = _utc_now_iso()

        with self._lock:
            conn = self._ensure_open_locked()
            existing = conn.execute(
                "SELECT peer_id, revoked_at FROM peers WHERE peer_id = ?",
                (safe_id,),
            ).fetchone()
            if existing is not None:
                raise PeerExistsError(f"Peer {safe_id!r} already exists.")
            conn.execute(
                "INSERT INTO peers "
                "(peer_id, role, display_name, token_salt, token_hash, created_at, "
                "revoked_at, last_used_at) VALUES (?, ?, ?, ?, ?, ?, NULL, NULL)",
                (safe_id, valid_role, safe_name, salt_hex, token_hash, now_iso),
            )
            conn.commit()
            row = conn.execute("SELECT * FROM peers WHERE peer_id = ?", (safe_id,)).fetchone()
            if row is None:  # pragma: no cover - immediate post-insert read
                raise PeerRegistryError(f"Failed to read issued peer {safe_id!r}.")
            return self._row_to_record(row), raw_token

    async def issue_peer(
        self,
        peer_id: str,
        *,
        role: PeerRole = "participant",
        display_name: str = "",
    ) -> tuple[PeerRecord, str]:
        """Async wrapper around :meth:`issue_peer_sync`."""
        return await anyio.to_thread.run_sync(
            lambda: self.issue_peer_sync(peer_id, role=role, display_name=display_name)
        )

    def rotate_peer_sync(self, peer_id: str) -> tuple[PeerRecord, str]:
        """Rotate a peer's secret token (reactivating if previously revoked)."""
        try:
            safe_id = validate_safe_identifier(peer_id, name="peer_id")
        except ValueError as exc:
            raise PeerValidationError(str(exc)) from exc
        salt_hex = secrets.token_hex(16)
        secret = secrets.token_urlsafe(32)
        token_hash = _hash_secret(salt_hex, secret)
        raw_token = f"{PEER_TOKEN_PREFIX}{safe_id}.{secret}"

        with self._lock:
            conn = self._ensure_open_locked()
            cur = conn.execute(
                "UPDATE peers SET token_salt = ?, token_hash = ?, revoked_at = NULL "
                "WHERE peer_id = ?",
                (salt_hex, token_hash, safe_id),
            )
            if cur.rowcount == 0:
                raise PeerNotFoundError(f"Peer {safe_id!r} not found.")
            conn.commit()
            row = conn.execute("SELECT * FROM peers WHERE peer_id = ?", (safe_id,)).fetchone()
            if row is None:  # pragma: no cover - immediate post-update read
                raise PeerRegistryError(f"Failed to read rotated peer {safe_id!r}.")
            return self._row_to_record(row), raw_token

    async def rotate_peer(self, peer_id: str) -> tuple[PeerRecord, str]:
        """Async wrapper around :meth:`rotate_peer_sync`."""
        return await anyio.to_thread.run_sync(self.rotate_peer_sync, peer_id)

    def revoke_peer_sync(self, peer_id: str) -> PeerRecord:
        """Immediately revoke ``peer_id`` so all future auth attempts fail."""
        try:
            safe_id = validate_safe_identifier(peer_id, name="peer_id")
        except ValueError as exc:
            raise PeerValidationError(str(exc)) from exc
        now_iso = _utc_now_iso()

        with self._lock:
            conn = self._ensure_open_locked()
            cur = conn.execute(
                "UPDATE peers SET revoked_at = COALESCE(revoked_at, ?) WHERE peer_id = ?",
                (now_iso, safe_id),
            )
            if cur.rowcount == 0:
                raise PeerNotFoundError(f"Peer {safe_id!r} not found.")
            conn.commit()
            row = conn.execute("SELECT * FROM peers WHERE peer_id = ?", (safe_id,)).fetchone()
            if row is None:  # pragma: no cover - immediate post-revoke read
                raise PeerRegistryError(f"Failed to read revoked peer {safe_id!r}.")
            return self._row_to_record(row)

    async def revoke_peer(self, peer_id: str) -> PeerRecord:
        """Async wrapper around :meth:`revoke_peer_sync`."""
        return await anyio.to_thread.run_sync(self.revoke_peer_sync, peer_id)

    def list_peers_sync(self) -> list[PeerRecord]:
        """Return all registered peer metadata ordered by ``peer_id``."""
        with self._lock:
            conn = self._ensure_open_locked()
            rows = conn.execute(
                "SELECT peer_id, role, display_name, created_at, revoked_at, last_used_at "
                "FROM peers ORDER BY peer_id ASC"
            ).fetchall()
            return [self._row_to_record(r) for r in rows]

    async def list_peers(self) -> list[PeerRecord]:
        """Async wrapper around :meth:`list_peers_sync`."""
        return await anyio.to_thread.run_sync(self.list_peers_sync)

    def get_peer_sync(self, peer_id: str) -> PeerRecord | None:
        """Return a single :class:`PeerRecord` or ``None`` if absent."""
        try:
            safe_id = validate_safe_identifier(peer_id, name="peer_id")
        except ValueError:
            return None
        with self._lock:
            conn = self._ensure_open_locked()
            row = conn.execute(
                "SELECT peer_id, role, display_name, created_at, revoked_at, last_used_at "
                "FROM peers WHERE peer_id = ?",
                (safe_id,),
            ).fetchone()
            return self._row_to_record(row) if row is not None else None

    async def get_peer(self, peer_id: str) -> PeerRecord | None:
        """Async wrapper around :meth:`get_peer_sync`."""
        return await anyio.to_thread.run_sync(self.get_peer_sync, peer_id)

    def authenticate_token_sync(self, raw_token: str | None) -> AuthPrincipal | None:
        """Verify ``phk_<peer_id>.<secret>`` in constant time and return :class:`AuthPrincipal`."""
        parsed = parse_peer_token(raw_token)
        if parsed is None:
            return None
        peer_id, secret = parsed
        with self._lock:
            # Avoid creating the SQLite file on disk if no peers were ever registered
            # and the store hasn't been opened yet.
            if self._conn is None and not self._db_path.exists():
                return None
            conn = self._ensure_open_locked()
            row = conn.execute(
                "SELECT peer_id, role, token_salt, token_hash, revoked_at "
                "FROM peers WHERE peer_id = ?",
                (peer_id,),
            ).fetchone()
            if row is None or row["revoked_at"] is not None:
                return None
            expected_hash = str(row["token_hash"])
            salt_hex = str(row["token_salt"])
            actual_hash = _hash_secret(salt_hex, secret)
            if not hmac.compare_digest(actual_hash.encode("ascii"), expected_hash.encode("ascii")):
                return None
            with contextlib.suppress(sqlite3.Error):
                conn.execute(
                    "UPDATE peers SET last_used_at = ? WHERE peer_id = ?",
                    (_utc_now_iso(), peer_id),
                )
                conn.commit()
            role: PeerRole = "host" if str(row["role"]) == "host" else "participant"
            return AuthPrincipal(peer_id=peer_id, role=role, is_legacy=False)

    async def authenticate_token(self, raw_token: str | None) -> AuthPrincipal | None:
        """Async wrapper around :meth:`authenticate_token_sync`."""
        return await anyio.to_thread.run_sync(self.authenticate_token_sync, raw_token)


__all__ = [
    "PEER_TOKEN_PREFIX",
    "AuthPrincipal",
    "PeerExistsError",
    "PeerNotFoundError",
    "PeerRecord",
    "PeerRegistryError",
    "PeerRegistryStore",
    "PeerRole",
    "PeerValidationError",
    "is_peer_token_format",
    "parse_peer_token",
]
