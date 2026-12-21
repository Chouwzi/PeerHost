"""Append-only SQLite WAL audit log for VPS Admin Console actions.

The database lives in its own isolated file (``meta/audit.db``, mode ``0o600``) opened
lazily via :func:`peerhost.shared.files.open_sqlite_wal` so importing or constructing
:class:`AuditLogStore` performs zero filesystem side effects.

No delete, truncate, clear, or update API is exposed; growth is bounded exclusively by
an automatic ring-buffer trim inside :meth:`AuditLogStore.record` (default ``10,000``
newest rows).
"""

from __future__ import annotations

import logging
import re
import sqlite3
import threading
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal, Protocol, Self

from peerhost.shared.files import open_sqlite_wal
from peerhost.shared.paths import sanitize_terminal_text

logger = logging.getLogger(__name__)

DEFAULT_AUDIT_MAX_ROWS: int = 10_000
DEFAULT_AUDIT_QUERY_LIMIT: int = 50
MAX_AUDIT_QUERY_LIMIT: int = 200
MAX_AUDIT_DETAIL_CHARS: int = 500
MAX_AUDIT_FIELD_CHARS: int = 256
_CHECKPOINT_INTERVAL_WRITES: int = 100

AuditResult = Literal["ok", "denied", "error"]
VALID_AUDIT_RESULTS: frozenset[str] = frozenset({"ok", "denied", "error"})

_SECRET_KV_RE: re.Pattern[str] = re.compile(
    r"(?i)\b("
    r"rcon\.password|admin_key|api_key|secret_key|password|passwd|secret|"
    r"token|csrf_token|ph_admin|x-api-key|authorization"
    r")\s*([=:])\s*([^\s,;\"']+|\"[^\"]*\"|'[^']*')"
)
_BEARER_RE: re.Pattern[str] = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+")

_SCHEMA_SQL: str = """
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    created_at TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL,
    target TEXT NOT NULL,
    client_ip TEXT NOT NULL,
    result TEXT NOT NULL CHECK (result IN ('ok', 'denied', 'error')),
    detail TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_audit_log_action_id ON audit_log (action, id DESC);
CREATE TABLE IF NOT EXISTS admin_revoked_jtis (
    jti TEXT PRIMARY KEY,
    expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_admin_revoked_jtis_exp ON admin_revoked_jtis (expires_at);
"""


class EventBusPublishFn(Protocol):
    """Structural callback signature matching pinned ``EventBus.publish``."""

    def __call__(
        self,
        event: str,
        data: Mapping[str, Any],
        *,
        channel: Literal["world", "admin"] = "world",
        priority_peer_id: str | None = None,
    ) -> int: ...


class EventBusLike(Protocol):
    """Structural protocol for any object exposing pinned ``EventBus.publish``."""

    def publish(
        self,
        event: str,
        data: Mapping[str, Any],
        *,
        channel: Literal["world", "admin"] = "world",
        priority_peer_id: str | None = None,
    ) -> int: ...


@dataclass(frozen=True, slots=True)
class AuditEntry:
    """Single immutable audit trail entry persisted in ``meta/audit.db``."""

    id: int
    created_at: str
    actor: str
    action: str
    target: str
    client_ip: str
    result: AuditResult
    detail: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize with canonical column names."""
        return {
            "id": self.id,
            "created_at": self.created_at,
            "actor": self.actor,
            "action": self.action,
            "target": self.target,
            "client_ip": self.client_ip,
            "result": self.result,
            "detail": self.detail,
        }

    def to_api_dict(self) -> dict[str, Any]:
        """Serialize matching the Admin API / SSE ``audit_event`` contract."""
        return {
            "id": self.id,
            "ts": self.created_at,
            "actor": self.actor,
            "action": self.action,
            "target": self.target,
            "ip": self.client_ip,
            "result": self.result,
            "detail": self.detail or None,
        }


def sanitize_audit_text(value: str, *, max_chars: int) -> str:
    """Strip ANSI/control chars, redact inline secret tokens, and truncate to ``max_chars``."""
    if not value:
        return ""
    cleaned = sanitize_terminal_text(value, allow_newlines=False).strip()
    cleaned = _BEARER_RE.sub("Bearer [REDACTED]", cleaned)
    cleaned = _SECRET_KV_RE.sub(lambda m: f"{m.group(1)}{m.group(2)}[REDACTED]", cleaned)
    return cleaned[:max_chars]


class AuditLogStore:
    """Append-only SQLite WAL audit log with bounded ring trim and optional SSE publish."""

    def __init__(
        self,
        db_path: Path,
        *,
        max_rows: int = DEFAULT_AUDIT_MAX_ROWS,
        event_bus: EventBusLike | EventBusPublishFn | None = None,
    ) -> None:
        if isinstance(max_rows, bool) or not isinstance(max_rows, int) or max_rows < 1:
            raise ValueError("max_rows must be a positive integer.")
        self._db_path = db_path
        self._max_rows = max_rows
        self._publish_fn: EventBusPublishFn | None
        if event_bus is None:
            self._publish_fn = None
        elif callable(event_bus):
            self._publish_fn = event_bus
        else:
            self._publish_fn = event_bus.publish
        self._lock = threading.Lock()
        self._conn: sqlite3.Connection | None = None
        self._writes_since_checkpoint = 0

    @property
    def db_path(self) -> Path:
        """Filesystem path of the isolated SQLite WAL audit database."""
        return self._db_path

    @property
    def max_rows(self) -> int:
        """Maximum retained rows before oldest entries are ring-trimmed on append."""
        return self._max_rows

    def _ensure_open_locked(self) -> sqlite3.Connection:
        if self._conn is None:
            conn = open_sqlite_wal(self._db_path)
            try:
                conn.executescript(_SCHEMA_SQL)
            except BaseException:
                conn.close()
                raise
            self._conn = conn
        return self._conn

    def open(self) -> None:
        """Explicitly open and initialize the SQLite WAL database (idempotent)."""
        with self._lock:
            self._ensure_open_locked()

    def close(self) -> None:
        """Close the SQLite connection if currently open (idempotent)."""
        with self._lock:
            if self._conn is not None:
                self._conn.close()
                self._conn = None

    def __enter__(self) -> Self:
        self.open()
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    def record(
        self,
        *,
        actor: str,
        action: str,
        target: str = "",
        client_ip: str = "",
        result: AuditResult = "ok",
        detail: str = "",
        created_at: str | None = None,
    ) -> AuditEntry:
        """Append one sanitized audit entry, ring-trim to ``max_rows``, and notify SSE."""
        if result not in VALID_AUDIT_RESULTS:
            raise ValueError(
                f"Invalid audit result {result!r}; expected 'ok', 'denied', or 'error'."
            )
        clean_actor = sanitize_audit_text(str(actor), max_chars=MAX_AUDIT_FIELD_CHARS)
        clean_action = sanitize_audit_text(str(action), max_chars=MAX_AUDIT_FIELD_CHARS)
        if not clean_actor:
            raise ValueError("actor must not be empty.")
        if not clean_action:
            raise ValueError("action must not be empty.")

        clean_target = sanitize_audit_text(str(target), max_chars=MAX_AUDIT_FIELD_CHARS)
        clean_ip = sanitize_audit_text(str(client_ip), max_chars=MAX_AUDIT_FIELD_CHARS)
        clean_detail = sanitize_audit_text(str(detail), max_chars=MAX_AUDIT_DETAIL_CHARS)
        ts = (
            sanitize_terminal_text(created_at, allow_newlines=False).strip()[:64]
            if created_at is not None
            else datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        )

        with self._lock:
            conn = self._ensure_open_locked()
            conn.execute("BEGIN IMMEDIATE")
            try:
                cursor = conn.execute(
                    """
                    INSERT INTO audit_log
                        (created_at, actor, action, target, client_ip, result, detail)
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (ts, clean_actor, clean_action, clean_target, clean_ip, result, clean_detail),
                )
                row_id = int(cursor.lastrowid or 0)
                conn.execute(
                    """
                    DELETE FROM audit_log
                    WHERE id <= (
                        SELECT id FROM audit_log ORDER BY id DESC LIMIT 1 OFFSET ?
                    )
                    """,
                    (self._max_rows,),
                )
                conn.commit()
            except BaseException:
                conn.rollback()
                raise

            self._writes_since_checkpoint += 1
            if self._writes_since_checkpoint >= _CHECKPOINT_INTERVAL_WRITES:
                self._writes_since_checkpoint = 0
                try:
                    conn.execute("PRAGMA wal_checkpoint(PASSIVE)")
                except sqlite3.Error:
                    logger.debug("Passive WAL checkpoint skipped for %s.", self._db_path)

        entry = AuditEntry(
            id=row_id,
            created_at=ts,
            actor=clean_actor,
            action=clean_action,
            target=clean_target,
            client_ip=clean_ip,
            result=result,
            detail=clean_detail,
        )

        if self._publish_fn is not None:
            try:
                self._publish_fn("audit_event", entry.to_api_dict(), channel="admin")
            except Exception:
                logger.warning(
                    "Failed to publish audit_event id=%d onto admin channel.",
                    entry.id,
                    exc_info=True,
                )

        return entry

    def query(
        self,
        *,
        limit: int = DEFAULT_AUDIT_QUERY_LIMIT,
        offset: int = 0,
        action: str | None = None,
    ) -> tuple[list[AuditEntry], int]:
        """Return ``(entries, total_count)`` ordered newest-first with ``limit`` capped at 200."""
        if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
            raise ValueError("limit must be a positive integer.")
        if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
            raise ValueError("offset must be a non-negative integer.")

        effective_limit = min(limit, MAX_AUDIT_QUERY_LIMIT)
        clean_action: str | None = None
        if action is not None:
            stripped = sanitize_terminal_text(action, allow_newlines=False).strip()
            if stripped:
                clean_action = stripped[:MAX_AUDIT_FIELD_CHARS]

        with self._lock:
            conn = self._ensure_open_locked()
            if clean_action is not None:
                count_row = conn.execute(
                    "SELECT COUNT(*) AS cnt FROM audit_log WHERE action = ?",
                    (clean_action,),
                ).fetchone()
                rows = conn.execute(
                    """
                    SELECT id, created_at, actor, action, target, client_ip, result, detail
                    FROM audit_log
                    WHERE action = ?
                    ORDER BY id DESC
                    LIMIT ? OFFSET ?
                    """,
                    (clean_action, effective_limit, offset),
                ).fetchall()
            else:
                count_row = conn.execute("SELECT COUNT(*) AS cnt FROM audit_log").fetchone()
                rows = conn.execute(
                    """
                    SELECT id, created_at, actor, action, target, client_ip, result, detail
                    FROM audit_log
                    ORDER BY id DESC
                    LIMIT ? OFFSET ?
                    """,
                    (effective_limit, offset),
                ).fetchall()

        total = int(count_row["cnt"]) if count_row is not None else 0
        entries = [
            AuditEntry(
                id=int(row["id"]),
                created_at=str(row["created_at"]),
                actor=str(row["actor"]),
                action=str(row["action"]),
                target=str(row["target"]),
                client_ip=str(row["client_ip"]),
                result=row["result"],
                detail=str(row["detail"]),
            )
            for row in rows
        ]
        return entries, total

    def list_actions(self) -> list[str]:
        """Return sorted distinct action identifiers present in the audit log."""
        with self._lock:
            conn = self._ensure_open_locked()
            rows = conn.execute(
                "SELECT DISTINCT action FROM audit_log ORDER BY action ASC"
            ).fetchall()
        return [str(row["action"]) for row in rows]

    def record_revoked_jti(self, jti: str, expires_at: int) -> None:
        """Persist a revoked Admin session ``jti`` until ``expires_at`` (F-19)."""
        if not jti:
            return
        now_ts = int(datetime.now(UTC).timestamp())
        with self._lock:
            conn = self._ensure_open_locked()
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute("DELETE FROM admin_revoked_jtis WHERE expires_at <= ?", (now_ts,))
                conn.execute(
                    "INSERT INTO admin_revoked_jtis (jti, expires_at) VALUES (?, ?) "
                    "ON CONFLICT(jti) DO UPDATE "
                    "SET expires_at = MAX(expires_at, excluded.expires_at)",
                    (jti, int(expires_at)),
                )
                conn.commit()
            except BaseException:
                conn.rollback()
                raise

    def load_active_revoked_jtis(self, *, now_ts: int | None = None) -> list[tuple[str, int]]:
        """Load unexpired revoked Admin session ``(jti, expires_at)`` tuples, pruning stale."""
        cutoff = int(datetime.now(UTC).timestamp()) if now_ts is None else int(now_ts)
        with self._lock:
            conn = self._ensure_open_locked()
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute("DELETE FROM admin_revoked_jtis WHERE expires_at <= ?", (cutoff,))
                rows = conn.execute(
                    "SELECT jti, expires_at FROM admin_revoked_jtis WHERE expires_at > ? "
                    "ORDER BY expires_at ASC",
                    (cutoff,),
                ).fetchall()
                conn.commit()
            except BaseException:
                conn.rollback()
                raise
        return [(str(r["jti"]), int(r["expires_at"])) for r in rows]


__all__ = [
    "DEFAULT_AUDIT_MAX_ROWS",
    "DEFAULT_AUDIT_QUERY_LIMIT",
    "MAX_AUDIT_DETAIL_CHARS",
    "MAX_AUDIT_FIELD_CHARS",
    "MAX_AUDIT_QUERY_LIMIT",
    "VALID_AUDIT_RESULTS",
    "AuditEntry",
    "AuditLogStore",
    "AuditResult",
    "EventBusLike",
    "EventBusPublishFn",
    "sanitize_audit_text",
]
