"""Shared structured JSONL logging, secret redaction, and non-blocking rotation helpers.

Zero third-party dependencies (pure Python 3.11+ stdlib). Designed for both the
PeerHost client and Coordinator server to guarantee:
- OWASP / CWE-117 log-injection defense (ANSI/VT and C0/C1 control char stripping).
- Dual-layer secret redaction (Bearer JWTs, ``phk_<id>.<secret>`` peer tokens,
  URL embedded credentials, and sensitive key/value assignments).
- Non-blocking disk I/O via bounded ``QueueHandler`` + ``QueueListener`` +
  ``O_NOFOLLOW`` ``0o600`` rotating JSONL file handler.
- Thread/task-safe ``ContextVar`` correlation for ``request_id`` and ``session_id``.
"""

from __future__ import annotations

import contextlib
import contextvars
import json
import logging
import logging.handlers
import math
import os
import queue
import re
import stat
import threading
import traceback
from collections.abc import Mapping
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from peerhost.shared.paths import sanitize_terminal_text

request_id_var: contextvars.ContextVar[str] = contextvars.ContextVar(
    "peerhost_request_id", default=""
)
client_session_id_var: contextvars.ContextVar[str] = contextvars.ContextVar(
    "peerhost_client_session_id", default=""
)

DEFAULT_LOG_MAX_BYTES: int = 5 * 1024 * 1024  # 5 MiB
DEFAULT_LOG_BACKUP_COUNT: int = 5
DEFAULT_LOG_QUEUE_SIZE: int = 2048
MAX_CONTEXT_DEPTH: int = 4
MAX_CONTEXT_KEYS: int = 32
MAX_CONTEXT_STR_CHARS: int = 512
MAX_LOG_MESSAGE_CHARS: int = 4096
MAX_LOG_TRACEBACK_CHARS: int = 8192

_AUTH_HEADER_RE: re.Pattern[str] = re.compile(
    r"(?i)(?P<q>[\"']?)\b(Authorization)(?P=q)[ \t]*([=:])[ \t]*"
    r"(?P<vq>[\"']?)(Bearer|Basic|Token|ApiKey)[ \t]+[A-Za-z0-9._~+/=-]+(?P=vq)"
)
_BEARER_RE: re.Pattern[str] = re.compile(r"(?i)\bBearer[ \t]+[A-Za-z0-9._~+/=-]+")
_PEER_TOKEN_RE: re.Pattern[str] = re.compile(
    r"\bphk_([A-Za-z0-9._-]{1,128})\.[A-Za-z0-9._~+/-]{4,}\b"
)
_URL_CREDS_RE: re.Pattern[str] = re.compile(r"(?i)((?:https?|wss?)://)([^/\s@:]+:[^/\s@]+)@")
_JWT_RE: re.Pattern[str] = re.compile(
    r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"
)
_SECRET_KV_RE: re.Pattern[str] = re.compile(
    r"(?i)(?P<q>[\"']?)\b("
    r"[A-Za-z0-9_]*(?:"
    r"rcon\.password|admin_key|api_key|secret_key|password|passwd|secret|"
    r"token|csrf_token|ph_admin|x-api-key|x-csrf-token|authorization|velocity_secret|"
    r"tunnel_auth_token|tunnel_token|private_key|frps_hook_secret|set-cookie|cookie"
    r"))(?P=q)\s*([=:])\s*(?![\"']?(?:Bearer|Basic|Token|ApiKey)[ \t]+\[REDACTED\])"
    r"(\"[^\"]*\"|'[^']*'|[^\s,;\"']+)"
)
_SENSITIVE_KEY_TOKENS: tuple[str, ...] = (
    "secret",
    "password",
    "passwd",
    "api_key",
    "admin_key",
    "token",
    "authorization",
    "cookie",
    "private_key",
    "ph_admin",
    "x-api-key",
    "csrf",
)
_TRUNCATION_SUFFIX: str = "...[truncated]"


def _utc_iso_now() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def redact_log_text(
    value: str,
    *,
    allow_newlines: bool = False,
    max_chars: int = MAX_LOG_MESSAGE_CHARS,
) -> str:
    """Strip ANSI/control chars and redact secrets/credentials from untrusted log text."""
    if not value:
        return ""
    cleaned = sanitize_terminal_text(value, allow_newlines=allow_newlines)
    if not allow_newlines:
        cleaned = cleaned.strip()
    cleaned = _AUTH_HEADER_RE.sub(
        lambda m: (
            f"{m.group('q')}{m.group(2)}{m.group('q')}{m.group(3)} "
            f"{m.group('vq')}{m.group(5)} [REDACTED]{m.group('vq')}"
        ),
        cleaned,
    )
    cleaned = _BEARER_RE.sub("Bearer [REDACTED]", cleaned)
    cleaned = _PEER_TOKEN_RE.sub(lambda m: f"phk_{m.group(1)}.[REDACTED]", cleaned)
    cleaned = _URL_CREDS_RE.sub(r"\1[REDACTED]@", cleaned)
    cleaned = _JWT_RE.sub("[REDACTED]", cleaned)
    cleaned = _SECRET_KV_RE.sub(
        lambda m: f"{m.group('q')}{m.group(2)}{m.group('q')}{m.group(3)}[REDACTED]",
        cleaned,
    )
    if max_chars > 0 and len(cleaned) > max_chars:
        if max_chars <= len(_TRUNCATION_SUFFIX):
            return cleaned[:max_chars]
        return cleaned[: max_chars - len(_TRUNCATION_SUFFIX)] + _TRUNCATION_SUFFIX
    return cleaned


def _is_sensitive_context_key(key: str) -> bool:
    folded = key.casefold().replace("-", "_")
    return any(tok in folded for tok in _SENSITIVE_KEY_TOKENS)


def _scrub_value(
    value: Any,
    *,
    depth: int,
    max_depth: int,
    max_keys: int,
    max_str_chars: int,
) -> Any:
    if depth >= max_depth:
        return "[DEPTH_LIMIT]"
    if value is None or isinstance(value, bool):
        return value
    if isinstance(value, int):
        return value
    if isinstance(value, float):
        return value if math.isfinite(value) else 0.0
    if isinstance(value, str):
        return redact_log_text(value, allow_newlines=False, max_chars=max_str_chars)
    if isinstance(value, Mapping):
        out: dict[str, Any] = {}
        for idx, (raw_k, raw_v) in enumerate(value.items()):
            if idx >= max_keys:
                break
            key = redact_log_text(str(raw_k), allow_newlines=False, max_chars=64)
            if not key:
                continue
            if _is_sensitive_context_key(key):
                out[key] = "[REDACTED]"
            else:
                out[key] = _scrub_value(
                    raw_v,
                    depth=depth + 1,
                    max_depth=max_depth,
                    max_keys=max_keys,
                    max_str_chars=max_str_chars,
                )
        return out
    if isinstance(value, (list, tuple)):
        return [
            _scrub_value(
                item,
                depth=depth + 1,
                max_depth=max_depth,
                max_keys=max_keys,
                max_str_chars=max_str_chars,
            )
            for item in value[:max_keys]
        ]
    return redact_log_text(str(value), allow_newlines=False, max_chars=max_str_chars)


def scrub_log_context(
    context: Mapping[str, Any] | None,
    *,
    max_depth: int = MAX_CONTEXT_DEPTH,
    max_keys: int = MAX_CONTEXT_KEYS,
    max_str_chars: int = MAX_CONTEXT_STR_CHARS,
) -> dict[str, Any]:
    """Recursively sanitize and redact a structured context dictionary for logging."""
    if not context or not isinstance(context, Mapping):
        return {}
    result = _scrub_value(
        context,
        depth=0,
        max_depth=max_depth,
        max_keys=max_keys,
        max_str_chars=max_str_chars,
    )
    return result if isinstance(result, dict) else {}


def format_redacted_traceback(
    exc_info: tuple[type[BaseException], BaseException, Any] | None,
    *,
    max_chars: int = MAX_LOG_TRACEBACK_CHARS,
) -> tuple[str, str]:
    """Format an ``exc_info`` tuple into ``(exc_type_name, redacted_traceback)``."""
    if exc_info is None or exc_info[0] is None:
        return "", ""
    exc_type, exc_val, exc_tb = exc_info
    type_name = redact_log_text(exc_type.__name__, allow_newlines=False, max_chars=128)
    raw_tb = "".join(traceback.format_exception(exc_type, exc_val, exc_tb))
    return type_name, redact_log_text(raw_tb, allow_newlines=True, max_chars=max_chars)


class JsonlLogFormatter(logging.Formatter):
    """Formatter emitting single-line redacted JSONL objects with correlation IDs."""

    def format(self, record: logging.LogRecord) -> str:
        ts = datetime.fromtimestamp(record.created, tz=UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        try:
            rendered_msg = record.getMessage()
        except Exception:
            rendered_msg = str(record.msg)
        payload: dict[str, Any] = {
            "ts": ts,
            "level": record.levelname,
            "logger": redact_log_text(record.name, allow_newlines=False, max_chars=128),
            "message": redact_log_text(
                rendered_msg, allow_newlines=False, max_chars=MAX_LOG_MESSAGE_CHARS
            ),
        }

        req_id = getattr(record, "request_id", None) or request_id_var.get()
        if req_id:
            payload["request_id"] = redact_log_text(str(req_id), allow_newlines=False, max_chars=64)

        sess_id = getattr(record, "session_id", None) or client_session_id_var.get()
        if sess_id:
            payload["session_id"] = redact_log_text(
                str(sess_id), allow_newlines=False, max_chars=64
            )

        if record.exc_info and record.exc_info[0] is not None:
            exc_type, tb_text = format_redacted_traceback(record.exc_info)
            if exc_type:
                payload["exc_type"] = exc_type
            if tb_text:
                payload["traceback"] = tb_text

        raw_ctx = getattr(record, "log_context", None)
        if isinstance(raw_ctx, Mapping) and raw_ctx:
            scrubbed = scrub_log_context(raw_ctx)
            if scrubbed:
                payload["context"] = scrubbed

        return json.dumps(payload, ensure_ascii=False, separators=(",", ":"))


class _PrivateRotatingFileHandler(logging.handlers.RotatingFileHandler):
    """``RotatingFileHandler`` opening targets with ``O_NOFOLLOW`` and ``0o600`` permissions."""

    def _open(self) -> Any:
        target = Path(self.baseFilename)
        if target.is_symlink():
            raise ValueError(f"Refusing to write log to symlink: {target}")
        nonblock_flag = getattr(os, "O_NONBLOCK", 0)
        flags = (
            os.O_WRONLY
            | os.O_CREAT
            | os.O_APPEND
            | getattr(os, "O_NOFOLLOW", 0)
            | nonblock_flag
        )
        fd = os.open(str(target), flags, 0o600)
        try:
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise OSError(f"Refusing to write log to non-regular file: {target}")
            if nonblock_flag and hasattr(os, "set_blocking"):
                os.set_blocking(fd, True)
            if os.name == "posix":
                with contextlib.suppress(OSError):
                    os.fchmod(fd, 0o600)
        except BaseException:
            os.close(fd)
            raise
        return os.fdopen(fd, mode="a", encoding=self.encoding or "utf-8", errors="replace")


class _DroppingQueueHandler(logging.handlers.QueueHandler):
    """Non-blocking ``QueueHandler`` dropping excess records rather than stalling callers."""

    def __init__(self, log_queue: queue.Queue[logging.LogRecord]) -> None:
        super().__init__(log_queue)
        self._drop_lock = threading.Lock()
        self.dropped_count: int = 0

    def prepare(self, record: logging.LogRecord) -> logging.LogRecord:
        # Snapshot ContextVars on the emitting thread/task before handing off to listener thread.
        if not getattr(record, "request_id", None):
            req_id = request_id_var.get()
            if req_id:
                record.request_id = req_id
        if not getattr(record, "session_id", None):
            sess_id = client_session_id_var.get()
            if sess_id:
                record.session_id = sess_id
        return record

    def enqueue(self, record: logging.LogRecord) -> None:
        try:
            self.queue.put_nowait(record)
        except queue.Full:
            with self._drop_lock:
                self.dropped_count += 1


class NonBlockingJsonlLogWriter:
    """Managed ``QueueHandler`` + ``QueueListener`` writing rotated ``0o600`` JSONL logs."""

    def __init__(
        self,
        log_path: Path,
        *,
        max_bytes: int = DEFAULT_LOG_MAX_BYTES,
        backup_count: int = DEFAULT_LOG_BACKUP_COUNT,
        queue_size: int = DEFAULT_LOG_QUEUE_SIZE,
        level: int = logging.DEBUG,
    ) -> None:
        expanded = log_path.expanduser()
        if expanded.is_symlink():
            raise ValueError(f"Refusing symlinked log file target: {expanded}")
        parent = expanded.parent
        if parent.is_symlink():
            raise ValueError(f"Refusing symlinked log directory: {parent}")
        existed = parent.exists()
        parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        if os.name == "posix" and not existed:
            with contextlib.suppress(OSError):
                os.chmod(parent, 0o700)

        self._log_path = expanded.resolve()
        if self._log_path.is_symlink():
            raise ValueError(f"Refusing symlinked log file target: {self._log_path}")

        self._queue: queue.Queue[logging.LogRecord] = queue.Queue(maxsize=max(16, queue_size))
        self._file_handler = _PrivateRotatingFileHandler(
            str(self._log_path),
            maxBytes=max(256, max_bytes),
            backupCount=max(0, backup_count),
            encoding="utf-8",
            delay=False,
        )
        self._file_handler.setLevel(level)
        self._file_handler.setFormatter(JsonlLogFormatter())

        self._queue_handler = _DroppingQueueHandler(self._queue)
        self._queue_handler.setLevel(level)

        self._listener = logging.handlers.QueueListener(
            self._queue,
            self._file_handler,
            respect_handler_level=True,
        )
        self._closed = False
        self._close_lock = threading.Lock()
        self._listener.start()

    @property
    def log_path(self) -> Path:
        """Resolved path to the active JSONL log file."""
        return self._log_path

    @property
    def handler(self) -> logging.Handler:
        """Non-blocking ``logging.Handler`` safe to attach to any logger."""
        return self._queue_handler

    @property
    def dropped_count(self) -> int:
        """Number of records dropped due to background queue saturation."""
        return self._queue_handler.dropped_count

    def close(self) -> None:
        """Flush queued records, stop the background listener, and close the file cleanly."""
        with self._close_lock:
            if self._closed:
                return
            self._closed = True
        with contextlib.suppress(Exception):
            self._listener.stop()
        with contextlib.suppress(Exception):
            self._file_handler.flush()
            self._file_handler.close()


def create_private_rotating_file_handler(
    log_path: Path,
    *,
    max_bytes: int = DEFAULT_LOG_MAX_BYTES,
    backup_count: int = DEFAULT_LOG_BACKUP_COUNT,
    formatter: logging.Formatter | None = None,
    level: int = logging.DEBUG,
) -> logging.Handler:
    """Create a symlink-safe ``0o600`` rotating file handler for plain or JSONL logs."""
    expanded = log_path.expanduser()
    if expanded.is_symlink():
        raise ValueError(f"Refusing symlinked log file target: {expanded}")
    parent = expanded.parent
    if parent.is_symlink():
        raise ValueError(f"Refusing symlinked log directory: {parent}")
    existed = parent.exists()
    parent.mkdir(parents=True, mode=0o700, exist_ok=True)
    if os.name == "posix" and not existed:
        with contextlib.suppress(OSError):
            os.chmod(parent, 0o700)

    resolved = expanded.resolve()
    if resolved.is_symlink():
        raise ValueError(f"Refusing symlinked log file target: {resolved}")

    handler = _PrivateRotatingFileHandler(
        str(resolved),
        maxBytes=max(256, max_bytes),
        backupCount=max(0, backup_count),
        encoding="utf-8",
        delay=False,
    )
    handler.setLevel(level)
    if formatter is not None:
        handler.setFormatter(formatter)
    return handler


__all__ = [
    "DEFAULT_LOG_BACKUP_COUNT",
    "DEFAULT_LOG_MAX_BYTES",
    "DEFAULT_LOG_QUEUE_SIZE",
    "MAX_CONTEXT_DEPTH",
    "MAX_CONTEXT_KEYS",
    "MAX_CONTEXT_STR_CHARS",
    "MAX_LOG_MESSAGE_CHARS",
    "MAX_LOG_TRACEBACK_CHARS",
    "JsonlLogFormatter",
    "NonBlockingJsonlLogWriter",
    "client_session_id_var",
    "create_private_rotating_file_handler",
    "format_redacted_traceback",
    "redact_log_text",
    "request_id_var",
    "scrub_log_context",
]
