"""Isolated SQLite WAL store for structured client error and diagnostic logs.

Lives in its own database file (``meta/client_logs.db``, mode ``0o600``) opened
lazily via :func:`peerhost.shared.files.open_sqlite_wal` so untrusted client logs
can never pollute or evict security events in ``meta/audit.db``.

Defense-in-depth guarantees:
- Re-redacts secrets and strips ANSI/control characters server-side on every
  ingested field (message, traceback, context, breadcrumbs).
- Uses single-transaction ``executemany`` batch inserts with automatic ring-buffer
  trimming (default ``20,000`` newest rows) and periodic passive WAL checkpoints
  suitable for ``MemoryMax=256M`` VPS deployments.
- Rate-limits realtime Admin SSE ``client_log`` notifications per ``peer_id`` so
  a crash-looping client cannot saturate ``EventBus``.
"""

from __future__ import annotations

import json
import logging
import sqlite3
import threading
from collections.abc import Iterator, Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal, Protocol, Self, cast

from peerhost.server.rate_limit import RateLimiter, normalize_rate_limit_ip
from peerhost.shared.files import open_sqlite_wal
from peerhost.shared.logging_utils import redact_log_text, scrub_log_context
from peerhost.shared.protocol import (
    ClientLogBatchRequest,
    ClientLogLevel,
    ClientLogRecordResponse,
)

logger = logging.getLogger(__name__)

DEFAULT_CLIENT_LOG_MAX_ROWS: int = 20_000
DEFAULT_CLIENT_LOG_QUERY_LIMIT: int = 50
MAX_CLIENT_LOG_QUERY_LIMIT: int = 200
MAX_CLIENT_LOG_EXPORT_ROWS: int = 5_000
_EXPORT_BATCH_SIZE: int = 100
_CHECKPOINT_INTERVAL_WRITES: int = 50
_MAX_BREADCRUMBS: int = 30
_MAX_BREADCRUMB_JSON_CHARS: int = 8_192
_MAX_CONTEXT_JSON_CHARS: int = 4_096

LEVEL_TO_NUM: dict[str, int] = {
    "DEBUG": 10,
    "INFO": 20,
    "WARNING": 30,
    "ERROR": 40,
    "CRITICAL": 50,
}
VALID_LEVEL_NAMES: tuple[str, ...] = ("DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL")

_SCHEMA_SQL: str = """
CREATE TABLE IF NOT EXISTS client_logs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    received_at TEXT NOT NULL,
    client_ts TEXT NOT NULL,
    peer_id TEXT NOT NULL,
    session_id TEXT NOT NULL,
    level TEXT NOT NULL,
    level_num INTEGER NOT NULL,
    logger_name TEXT NOT NULL,
    message TEXT NOT NULL,
    exc_type TEXT NOT NULL DEFAULT '',
    traceback TEXT NOT NULL DEFAULT '',
    request_id TEXT NOT NULL DEFAULT '',
    client_version TEXT NOT NULL DEFAULT '',
    os_info TEXT NOT NULL DEFAULT '',
    state TEXT NOT NULL DEFAULT '',
    epoch INTEGER,
    rev INTEGER,
    context_json TEXT NOT NULL DEFAULT '{}',
    breadcrumbs_json TEXT NOT NULL DEFAULT '[]',
    client_ip TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_client_logs_peer_id ON client_logs (peer_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_client_logs_level_id ON client_logs (level_num, id DESC);
CREATE INDEX IF NOT EXISTS idx_client_logs_session_id ON client_logs (session_id, id DESC);
CREATE INDEX IF NOT EXISTS idx_client_logs_request_id ON client_logs (request_id);
"""


class EventBusPublishFn(Protocol):
    """Structural callback matching ``EventBus.publish``."""

    def __call__(
        self,
        event: str,
        data: Mapping[str, Any],
        *,
        channel: Literal["world", "admin"] = "world",
        priority_peer_id: str | None = None,
    ) -> int: ...


class EventBusLike(Protocol):
    """Structural protocol for any object exposing ``EventBus.publish``."""

    def publish(
        self,
        event: str,
        data: Mapping[str, Any],
        *,
        channel: Literal["world", "admin"] = "world",
        priority_peer_id: str | None = None,
    ) -> int: ...


def _escape_like(term: str) -> str:
    return term.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")


def _normalize_level_arg(raw: str | None) -> str | None:
    if raw is None:
        return None
    cleaned = raw.strip().upper()
    if cleaned == "WARN":
        cleaned = "WARNING"
    if not cleaned:
        return None
    if cleaned not in LEVEL_TO_NUM:
        raise ValueError(
            f"Invalid log level {raw!r}; expected one of {', '.join(VALID_LEVEL_NAMES)}."
        )
    return cleaned


def _scrub_breadcrumbs(raw_items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    cleaned: list[dict[str, Any]] = []
    for item in raw_items[:_MAX_BREADCRUMBS]:
        if isinstance(item, Mapping):
            cleaned.append(scrub_log_context(item, max_depth=3, max_keys=12, max_str_chars=256))
    return cleaned


def _safe_json_dumps(obj: Any, *, max_chars: int, fallback: str) -> str:
    try:
        serialized = json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
    except (TypeError, ValueError):
        return fallback
    if len(serialized) > max_chars:
        return fallback
    return serialized


def _parse_json_obj(raw: str) -> dict[str, Any]:
    if not raw:
        return {}
    try:
        loaded = json.loads(raw)
        return loaded if isinstance(loaded, dict) else {}
    except ValueError:
        return {}


def _parse_json_list(raw: str) -> list[dict[str, Any]]:
    if not raw:
        return []
    try:
        loaded = json.loads(raw)
        if isinstance(loaded, list):
            return [item for item in loaded if isinstance(item, dict)]
    except ValueError:
        pass
    return []


class ClientLogStore:
    """Isolated append-only SQLite WAL store for client diagnostic & error logs."""

    def __init__(
        self,
        db_path: Path,
        *,
        max_rows: int = DEFAULT_CLIENT_LOG_MAX_ROWS,
        event_bus: EventBusLike | EventBusPublishFn | None = None,
        sse_rate_limit_per_peer: int = 10,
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
        self._sse_limiter = RateLimiter(
            max_requests=max(1, sse_rate_limit_per_peer),
            window_seconds=60,
            max_keys=1024,
        )
        self._sse_ip_limiter = RateLimiter(
            max_requests=max(1, sse_rate_limit_per_peer),
            window_seconds=60,
            max_keys=1024,
        )
        self._lock = threading.Lock()
        self._conn: sqlite3.Connection | None = None
        self._writes_since_checkpoint = 0

    @property
    def db_path(self) -> Path:
        """Filesystem path to ``meta/client_logs.db``."""
        return self._db_path

    @property
    def max_rows(self) -> int:
        """Maximum retained log rows before ring-trimming oldest records."""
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
        """Lazily initialize the SQLite WAL database (idempotent)."""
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

    def ingest_batch(
        self,
        batch: ClientLogBatchRequest,
        *,
        peer_id: str,
        client_ip: str = "",
    ) -> int:
        """Sanitize, re-redact, persist, and ring-trim a validated client log batch."""
        if not batch.entries:
            return 0
        received_at = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        clean_peer = redact_log_text(peer_id, allow_newlines=False, max_chars=128) or "unknown"
        clean_ip = redact_log_text(client_ip, allow_newlines=False, max_chars=128)
        batch_session = redact_log_text(batch.session_id, allow_newlines=False, max_chars=64)
        client_ver = redact_log_text(batch.client_version, allow_newlines=False, max_chars=32)
        os_info = redact_log_text(batch.os_info, allow_newlines=False, max_chars=128)

        rows_to_insert: list[tuple[Any, ...]] = []
        sse_candidates: list[dict[str, Any]] = []

        for entry in batch.entries:
            level_name = entry.level
            level_num = LEVEL_TO_NUM.get(level_name, 20)
            client_ts = redact_log_text(entry.ts, allow_newlines=False, max_chars=64) or received_at
            sess_id = (
                redact_log_text(entry.session_id, allow_newlines=False, max_chars=64)
                or batch_session
            )
            logger_name = redact_log_text(entry.logger, allow_newlines=False, max_chars=128)
            message = redact_log_text(entry.message, allow_newlines=False, max_chars=2000)
            exc_type = (
                redact_log_text(entry.exc_type, allow_newlines=False, max_chars=128)
                if entry.exc_type
                else ""
            )
            tb_text = (
                redact_log_text(entry.traceback, allow_newlines=True, max_chars=4000)
                if entry.traceback
                else ""
            )
            req_id = (
                redact_log_text(entry.request_id, allow_newlines=False, max_chars=64)
                if entry.request_id
                else ""
            )
            state = (
                redact_log_text(entry.state, allow_newlines=False, max_chars=32)
                if entry.state
                else ""
            )
            ctx_scrubbed = scrub_log_context(entry.context)
            ctx_json = _safe_json_dumps(
                ctx_scrubbed, max_chars=_MAX_CONTEXT_JSON_CHARS, fallback="{}"
            )
            bc_scrubbed = _scrub_breadcrumbs(entry.breadcrumbs)
            bc_json = _safe_json_dumps(
                bc_scrubbed, max_chars=_MAX_BREADCRUMB_JSON_CHARS, fallback="[]"
            )

            rows_to_insert.append(
                (
                    received_at,
                    client_ts,
                    clean_peer,
                    sess_id,
                    level_name,
                    level_num,
                    logger_name,
                    message,
                    exc_type,
                    tb_text,
                    req_id,
                    client_ver,
                    os_info,
                    state,
                    entry.epoch,
                    entry.rev,
                    ctx_json,
                    bc_json,
                    clean_ip,
                )
            )
            if level_num >= LEVEL_TO_NUM["ERROR"]:
                sse_candidates.append(
                    {
                        "ts": client_ts,
                        "received_at": received_at,
                        "peer_id": clean_peer,
                        "session_id": sess_id,
                        "level": level_name,
                        "logger": logger_name,
                        "message": message[:240],
                        "exc_type": exc_type or None,
                        "request_id": req_id or None,
                    }
                )

        with self._lock:
            conn = self._ensure_open_locked()
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.executemany(
                    """
                    INSERT INTO client_logs (
                        received_at, client_ts, peer_id, session_id, level, level_num,
                        logger_name, message, exc_type, traceback, request_id,
                        client_version, os_info, state, epoch, rev,
                        context_json, breadcrumbs_json, client_ip
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    rows_to_insert,
                )
                conn.execute(
                    """
                    DELETE FROM client_logs
                    WHERE id <= (
                        SELECT id FROM client_logs ORDER BY id DESC LIMIT 1 OFFSET ?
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

        if self._publish_fn is not None and sse_candidates:
            norm_ip = normalize_rate_limit_ip(clean_ip) if clean_ip else ""
            for item in sse_candidates:
                if norm_ip:
                    ip_ok, _ = self._sse_ip_limiter.check(f"client_log_sse_ip:{norm_ip}")
                    if not ip_ok:
                        break
                allowed, _ = self._sse_limiter.allow(f"client_log_sse:{clean_peer}")
                if not allowed:
                    break
                if norm_ip:
                    ip_allowed, _ = self._sse_ip_limiter.allow(f"client_log_sse_ip:{norm_ip}")
                    if not ip_allowed:
                        break
                try:
                    self._publish_fn("client_log", item, channel="admin")
                except Exception:
                    logger.warning(
                        "Failed to publish client_log SSE for peer=%s.",
                        clean_peer,
                        exc_info=True,
                    )

        return len(rows_to_insert)

    def _build_filter_params(
        self,
        *,
        peer_id: str | None = None,
        level: str | None = None,
        min_level: str | None = None,
        session_id: str | None = None,
        request_id: str | None = None,
        q: str | None = None,
    ) -> tuple[Any, ...]:
        p_peer = peer_id.strip()[:128] if peer_id and peer_id.strip() else None
        p_level = _normalize_level_arg(level)
        norm_min = _normalize_level_arg(min_level)
        p_min_num = LEVEL_TO_NUM[norm_min] if norm_min is not None else None
        p_sess = session_id.strip()[:64] if session_id and session_id.strip() else None
        p_req = request_id.strip()[:64] if request_id and request_id.strip() else None
        p_q = f"%{_escape_like(q.strip()[:200])}%" if q and q.strip() else None
        return (
            p_peer,
            p_peer,
            p_level,
            p_level,
            p_min_num,
            p_min_num,
            p_sess,
            p_sess,
            p_req,
            p_req,
            p_q,
            p_q,
            p_q,
            p_q,
        )

    @staticmethod
    def _row_to_record(row: sqlite3.Row) -> ClientLogRecordResponse:
        return ClientLogRecordResponse(
            id=int(row["id"]),
            received_at=str(row["received_at"]),
            client_ts=str(row["client_ts"]),
            peer_id=str(row["peer_id"]),
            session_id=str(row["session_id"]),
            level=cast(ClientLogLevel, str(row["level"])),
            logger=str(row["logger_name"]),
            message=str(row["message"]),
            exc_type=str(row["exc_type"]) or None,
            traceback=str(row["traceback"]) or None,
            request_id=str(row["request_id"]) or None,
            client_version=str(row["client_version"]) or None,
            os_info=str(row["os_info"]) or None,
            state=str(row["state"]) or None,
            epoch=int(row["epoch"]) if row["epoch"] is not None else None,
            rev=int(row["rev"]) if row["rev"] is not None else None,
            context=_parse_json_obj(str(row["context_json"])),
            breadcrumbs=_parse_json_list(str(row["breadcrumbs_json"])),
            client_ip=str(row["client_ip"]) or None,
        )

    def query(
        self,
        *,
        limit: int = DEFAULT_CLIENT_LOG_QUERY_LIMIT,
        offset: int = 0,
        peer_id: str | None = None,
        level: str | None = None,
        min_level: str | None = None,
        session_id: str | None = None,
        request_id: str | None = None,
        q: str | None = None,
    ) -> tuple[list[ClientLogRecordResponse], int]:
        """Return ``(records, total_count)`` newest-first with ``limit`` capped at 200."""
        if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1:
            raise ValueError("limit must be a positive integer.")
        if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
            raise ValueError("offset must be a non-negative integer.")

        effective_limit = min(limit, MAX_CLIENT_LOG_QUERY_LIMIT)
        filter_params = self._build_filter_params(
            peer_id=peer_id,
            level=level,
            min_level=min_level,
            session_id=session_id,
            request_id=request_id,
            q=q,
        )

        with self._lock:
            conn = self._ensure_open_locked()
            count_row = conn.execute(
                """
                SELECT COUNT(*) AS cnt FROM client_logs
                WHERE (? IS NULL OR peer_id = ?)
                  AND (? IS NULL OR level = ?)
                  AND (? IS NULL OR level_num >= ?)
                  AND (? IS NULL OR session_id = ?)
                  AND (? IS NULL OR request_id = ?)
                  AND (? IS NULL OR (
                        message LIKE ? ESCAPE '\\'
                     OR logger_name LIKE ? ESCAPE '\\'
                     OR exc_type LIKE ? ESCAPE '\\'
                  ))
                """,
                filter_params,
            ).fetchone()
            rows = conn.execute(
                """
                SELECT id, received_at, client_ts, peer_id, session_id, level,
                       logger_name, message, exc_type, traceback, request_id,
                       client_version, os_info, state, epoch, rev,
                       context_json, breadcrumbs_json, client_ip
                FROM client_logs
                WHERE (? IS NULL OR peer_id = ?)
                  AND (? IS NULL OR level = ?)
                  AND (? IS NULL OR level_num >= ?)
                  AND (? IS NULL OR session_id = ?)
                  AND (? IS NULL OR request_id = ?)
                  AND (? IS NULL OR (
                        message LIKE ? ESCAPE '\\'
                     OR logger_name LIKE ? ESCAPE '\\'
                     OR exc_type LIKE ? ESCAPE '\\'
                  ))
                ORDER BY id DESC
                LIMIT ? OFFSET ?
                """,
                (*filter_params, effective_limit, offset),
            ).fetchall()

        total = int(count_row["cnt"]) if count_row is not None else 0
        return [self._row_to_record(row) for row in rows], total

    def list_peers(self) -> list[str]:
        """Return sorted distinct ``peer_id`` values present in ``client_logs.db``."""
        with self._lock:
            conn = self._ensure_open_locked()
            rows = conn.execute(
                "SELECT DISTINCT peer_id FROM client_logs ORDER BY peer_id ASC"
            ).fetchall()
        return [str(row["peer_id"]) for row in rows]

    def iter_jsonl(
        self,
        *,
        peer_id: str | None = None,
        level: str | None = None,
        min_level: str | None = None,
        session_id: str | None = None,
        request_id: str | None = None,
        q: str | None = None,
        max_rows: int = MAX_CLIENT_LOG_EXPORT_ROWS,
    ) -> Iterator[str]:
        """Yield NDJSON lines matching filters (keyset-paginated in 100-row batches)."""
        cap = max(1, min(max_rows, MAX_CLIENT_LOG_EXPORT_ROWS))
        filter_params = self._build_filter_params(
            peer_id=peer_id,
            level=level,
            min_level=min_level,
            session_id=session_id,
            request_id=request_id,
            q=q,
        )
        emitted = 0
        cursor_id: int | None = None

        while emitted < cap:
            batch_limit = min(_EXPORT_BATCH_SIZE, cap - emitted)
            with self._lock:
                conn = self._ensure_open_locked()
                rows = conn.execute(
                    """
                    SELECT id, received_at, client_ts, peer_id, session_id, level,
                           logger_name, message, exc_type, traceback, request_id,
                           client_version, os_info, state, epoch, rev,
                           context_json, breadcrumbs_json, client_ip
                    FROM client_logs
                    WHERE (? IS NULL OR id < ?)
                      AND (? IS NULL OR peer_id = ?)
                      AND (? IS NULL OR level = ?)
                      AND (? IS NULL OR level_num >= ?)
                      AND (? IS NULL OR session_id = ?)
                      AND (? IS NULL OR request_id = ?)
                      AND (? IS NULL OR (
                            message LIKE ? ESCAPE '\\'
                         OR logger_name LIKE ? ESCAPE '\\'
                         OR exc_type LIKE ? ESCAPE '\\'
                      ))
                    ORDER BY id DESC
                    LIMIT ?
                    """,
                    (cursor_id, cursor_id, *filter_params, batch_limit),
                ).fetchall()

            if not rows:
                break

            for row in rows:
                record = self._row_to_record(row)
                yield json.dumps(record.model_dump(exclude_none=True), ensure_ascii=False) + "\n"
                emitted += 1

            cursor_id = int(rows[-1]["id"])
            if len(rows) < batch_limit:
                break


__all__ = [
    "DEFAULT_CLIENT_LOG_MAX_ROWS",
    "DEFAULT_CLIENT_LOG_QUERY_LIMIT",
    "LEVEL_TO_NUM",
    "MAX_CLIENT_LOG_EXPORT_ROWS",
    "MAX_CLIENT_LOG_QUERY_LIMIT",
    "VALID_LEVEL_NAMES",
    "ClientLogStore",
]
