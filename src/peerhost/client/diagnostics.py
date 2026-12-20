"""Client-side structured logging, crash capture, breadcrumb ring, remote shipper & zip exporter.

Design goals:
- Non-blocking local JSONL logging (``logs/client.jsonl``, ``0o600``, symlink-safe rotation)
  via :class:`peerhost.shared.logging_utils.NonBlockingJsonlLogWriter`.
- Fixed-size 30-item breadcrumb ring capturing recent ``DEBUG``/``INFO`` context attached to
  every ``WARNING+`` / crash diagnostic record.
- Global exception hooks (``sys.excepthook``, ``threading.excepthook``, asyncio loop exception
  handler) writing redacted ``crash-<ts>-<session_id>.json`` files and spooling a ``CRITICAL``
  remote record before chaining/restoring cleanly.
- Anti-recursion, exponential-backoff remote log batch shipper targeting
  ``POST /world/client-logs`` with bounded offline disk spool
  (``cache/pending_logs.jsonl``, ``<= 512 KiB``, ``0o600``, symlink-safe).
- Zero new third-party dependencies (stdlib only).
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import os
import platform
import secrets
import stat
import sys
import tempfile
import threading
import time
import zipfile
from collections import deque
from collections.abc import Awaitable, Callable, Mapping
from datetime import UTC, datetime
from pathlib import Path
from types import TracebackType
from typing import Any
from urllib.parse import quote

import anyio
from pydantic import ValidationError

from peerhost import __version__
from peerhost.client.api_client import (
    CoordinatorError,
    IntegrityError,
    PayloadTooLargeError,
    RateLimitedError,
    UnauthorizedError,
)
from peerhost.client.config import ClientSettings
from peerhost.shared.files import atomic_write_bytes, unlink_quietly
from peerhost.shared.logging_utils import (
    JsonlLogFormatter,
    NonBlockingJsonlLogWriter,
    format_redacted_traceback,
    redact_log_text,
    request_id_var,
    scrub_log_context,
)
from peerhost.shared.protocol import (
    ClientLogBatchRequest,
    ClientLogBatchResponse,
    ClientLogEntryIn,
    ClientLogLevel,
)

SHIPPER_LOGGER_PREFIX: str = "peerhost.client.diagnostics"
shipper_logger = logging.getLogger(f"{SHIPPER_LOGGER_PREFIX}.shipper")

MAX_BREADCRUMBS: int = 30
MAX_PENDING_REMOTE_ENTRIES: int = 200
MAX_SPOOL_BYTES: int = 512 * 1024  # 512 KiB
MAX_REMOTE_BATCH_BYTES: int = 48 * 1024  # 48 KiB (< 64 KiB / 256 KiB server limits)
MAX_RETAINED_CRASH_FILES: int = 20
MAX_MC_LATEST_LOG_BYTES: int = 256 * 1024  # 256 KiB
MAX_LAUNCHER_LOG_BUNDLE_BYTES: int = 2 * 1024 * 1024  # 2 MiB
_MIN_CONFIGURED_SECRET_LEN: int = 6
_BASE_BACKOFF_SECONDS: float = 2.0
_MAX_BACKOFF_SECONDS: float = 60.0
_MAX_RATE_LIMIT_BACKOFF_SECONDS: float = 300.0

_LEVEL_NAME_TO_NO: dict[str, int] = {
    "DEBUG": logging.DEBUG,
    "INFO": logging.INFO,
    "WARNING": logging.WARNING,
    "ERROR": logging.ERROR,
    "CRITICAL": logging.CRITICAL,
}
_SECRET_SETTINGS_FIELDS: frozenset[str] = frozenset(
    {
        "api_key",
        "tunnel_token",
        "rcon_password",
        "tunnel_auth_token",
        "rathole_remote_public_key",
        "standby_secret",
    }
)

ShipLogsFn = Callable[[ClientLogBatchRequest, str | None], Awaitable[ClientLogBatchResponse]]
StateProviderFn = Callable[[], Mapping[str, Any]]
TokenProviderFn = Callable[[], str | None]


def _utc_now_iso() -> str:
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _normalize_level_name(levelno: int) -> ClientLogLevel:
    if levelno >= logging.CRITICAL:
        return "CRITICAL"
    if levelno >= logging.ERROR:
        return "ERROR"
    if levelno >= logging.WARNING:
        return "WARNING"
    if levelno >= logging.INFO:
        return "INFO"
    return "DEBUG"


def _read_regular_file_tail_bytes(path: Path, *, max_bytes: int) -> bytes | None:
    """Safely open a non-symlink regular file via ``O_NOFOLLOW | O_NONBLOCK`` and read its tail."""
    try:
        if path.parent.is_symlink() or path.is_symlink():
            return None
        nonblock_flag = getattr(os, "O_NONBLOCK", 0)
        flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | nonblock_flag
        fd = os.open(path, flags)
    except OSError:
        return None
    transferred = False
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            return None
        if nonblock_flag and hasattr(os, "set_blocking"):
            os.set_blocking(fd, True)
        handle = os.fdopen(fd, "rb")
        transferred = True
    finally:
        if not transferred:
            with contextlib.suppress(OSError):
                os.close(fd)
    try:
        with handle:
            if st.st_size > max_bytes:
                handle.seek(st.st_size - max_bytes)
            return handle.read(max_bytes)
    except OSError:
        return None


def _canonical_os_symlink_prefixes() -> frozenset[Path]:
    """Return canonical OS root symlink aliases (e.g. macOS ``/var``, ``/tmp``, ``/etc``)."""
    aliases: set[Path] = set()
    if os.name == "posix":
        for name in ("var", "tmp", "etc"):
            root_alias = Path(os.sep, name)
            try:
                if root_alias.is_symlink() and root_alias.resolve().is_relative_to(
                    Path(os.sep, "private")
                ):
                    aliases.add(root_alias)
            except OSError:
                continue
    try:
        raw_tmp = Path(os.path.abspath(tempfile.gettempdir()))
        resolved_tmp = raw_tmp.resolve()
        if raw_tmp != resolved_tmp:
            current = Path(raw_tmp.anchor) if raw_tmp.anchor else Path(".")
            parts = raw_tmp.parts[1:] if raw_tmp.anchor else raw_tmp.parts
            for part in parts:
                current = current / part
                try:
                    is_sym = current.is_symlink()
                except OSError:
                    break
                if is_sym:
                    aliases.add(current)
    except OSError:
        pass
    return frozenset(aliases)


def _reject_symlinks_in_path(path: Path) -> Path:
    """Verify ``path`` and user-controlled ancestors contain no symlinks before resolving."""
    expanded = path.expanduser()
    os_aliases = _canonical_os_symlink_prefixes()

    def _check_parts(
        start: Path,
        parts: tuple[str, ...],
        *,
        allow_os_aliases: bool,
    ) -> None:
        current = start
        last_idx = len(parts) - 1
        for idx, part in enumerate(parts):
            if not part or part == ".":
                continue
            current = current / part
            if part == "..":
                continue
            try:
                is_sym = current.is_symlink()
            except OSError:
                is_sym = False
            if is_sym:
                if allow_os_aliases and idx < last_idx and current in os_aliases:
                    continue
                raise OSError(f"Refusing to write diagnostic bundle through symlink: {current}")

    def _check_absolute(candidate: Path) -> None:
        start = Path(candidate.anchor) if candidate.anchor else Path(".")
        parts = candidate.parts[1:] if candidate.anchor else candidate.parts
        _check_parts(start, parts, allow_os_aliases=True)

    if not expanded.is_absolute():
        resolved_cwd = Path.cwd().resolve()
        _check_parts(resolved_cwd, expanded.parts, allow_os_aliases=False)
        norm_anchored = Path(os.path.abspath(resolved_cwd / expanded))
        if norm_anchored.is_relative_to(resolved_cwd):
            _check_parts(
                resolved_cwd,
                norm_anchored.relative_to(resolved_cwd).parts,
                allow_os_aliases=False,
            )
        else:
            _check_absolute(norm_anchored)
        return norm_anchored

    norm_anchored = Path(os.path.abspath(expanded))
    if expanded != norm_anchored:
        _check_absolute(expanded)
    _check_absolute(norm_anchored)
    return norm_anchored


def _safe_write_private_bytes(path: Path, data: bytes) -> bool:
    """Refuse symlinks and atomically write ``data`` with ``0o600`` permissions."""
    parent = path.parent
    try:
        if parent.is_symlink() or path.is_symlink():
            return False
        parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        if parent.is_symlink() or path.is_symlink():
            return False
        atomic_write_bytes(path, data, mode=0o600)
        return True
    except OSError:
        return False


class _SecretScrubbingJsonlFormatter(JsonlLogFormatter):
    """``JsonlLogFormatter`` subclass that also scrubs configured literal secrets."""

    def __init__(self, scrub_fn: Callable[[str], str]) -> None:
        super().__init__()
        self._scrub_fn = scrub_fn

    def format(self, record: logging.LogRecord) -> str:
        return self._scrub_fn(super().format(record))


class _DiagnosticsHandler(logging.Handler):
    """Non-blocking logging handler routing records into :class:`ClientDiagnostics`."""

    def __init__(self, diagnostics: ClientDiagnostics) -> None:
        super().__init__(level=logging.DEBUG)
        self._diagnostics = diagnostics

    def emit(self, record: logging.LogRecord) -> None:
        # Logging MUST NEVER crash the client runtime.
        with contextlib.suppress(Exception):
            self._diagnostics._on_log_record(record)  # noqa: SLF001


class ClientDiagnostics:
    """Coordinates local JSONL logs, breadcrumbs, crash capture, remote shipping & zip export."""

    def __init__(
        self,
        settings: ClientSettings,
        *,
        ship_fn: ShipLogsFn | None = None,
        get_state: StateProviderFn | None = None,
        get_token: TokenProviderFn | None = None,
        session_id: str | None = None,
        auto_open: bool = True,
        max_remote_batch_bytes: int = MAX_REMOTE_BATCH_BYTES,
    ) -> None:
        self._settings = settings
        self._ship_fn = ship_fn
        self._get_state = get_state
        self._get_token = get_token
        self._session_id = session_id or secrets.token_hex(6)
        self._client_version = str(__version__)[:32]
        self._os_info = redact_log_text(
            f"{platform.system()}-{platform.release()} ({platform.machine()})",
            allow_newlines=False,
            max_chars=128,
        )
        self._python_version = platform.python_version()[:32]
        self._remote_level_no = _LEVEL_NAME_TO_NO.get(settings.remote_log_level, logging.WARNING)
        self._max_remote_batch_bytes = max(4096, int(max_remote_batch_bytes))
        self._adaptive_max_batch_bytes: int = self._max_remote_batch_bytes
        self._next_batch_entry_cap: int | None = None

        self._lock = threading.Lock()
        self._breadcrumbs: deque[dict[str, Any]] = deque(maxlen=MAX_BREADCRUMBS)
        self._pending_remote: deque[ClientLogEntryIn] = deque(maxlen=MAX_PENDING_REMOTE_ENTRIES)
        self._dropped_remote: int = 0
        self._backoff_seconds: float = 0.0
        self._next_attempt_mono: float = 0.0
        self._closed: bool = False

        self._loop: asyncio.AbstractEventLoop | None = None
        self._wake_event: asyncio.Event | None = None
        self._ship_task: asyncio.Task[None] | None = None
        self._flush_lock: asyncio.Lock | None = None

        # Saved exception hooks for clean uninstall/restore.
        self._hooks_installed: bool = False
        self._orig_sys_excepthook: Any = None
        self._orig_threading_excepthook: Any = None
        self._asyncio_hook_loop: asyncio.AbstractEventLoop | None = None
        self._orig_asyncio_handler: Any = None

        self._local_writer: NonBlockingJsonlLogWriter | None = None
        self._local_writer_error: str | None = None
        self._spool_loaded: bool = False
        self._handler = _DiagnosticsHandler(self)
        if auto_open:
            self.open()

    def open(self) -> None:
        """Lazily start the local JSONL writer and load any offline spooled log entries."""
        if self._local_writer is None and self._settings.log_file_enabled:
            try:
                self._local_writer = NonBlockingJsonlLogWriter(
                    self._settings.log_file,
                    max_bytes=self._settings.log_file_max_bytes,
                    backup_count=self._settings.log_file_backup_count,
                )
                file_handler = getattr(self._local_writer, "_file_handler", None)
                if file_handler is not None:
                    file_handler.setFormatter(
                        _SecretScrubbingJsonlFormatter(self._scrub_configured_secrets)
                    )
            except (OSError, ValueError) as exc:
                self._local_writer_error = str(exc)
        if not self._spool_loaded:
            self._spool_loaded = True
            self._load_spool_into_queue()

    @property
    def session_id(self) -> str:
        """Unique short identifier for this client process run."""
        return self._session_id

    @property
    def handler(self) -> logging.Handler:
        """Logging handler to attach to ``ClientUI`` / client loggers."""
        return self._handler

    @property
    def pending_remote_count(self) -> int:
        """Number of buffered remote log entries awaiting upload."""
        with self._lock:
            return len(self._pending_remote)

    @property
    def dropped_remote_count(self) -> int:
        """Number of oldest remote entries evicted due to queue capacity."""
        with self._lock:
            return self._dropped_remote

    def set_ship_fn(self, ship_fn: ShipLogsFn | None) -> None:
        """Bind or replace the async remote shipping callback."""
        self._ship_fn = ship_fn

    def set_state_provider(self, get_state: StateProviderFn | None) -> None:
        """Bind or replace the runtime state snapshot callback."""
        self._get_state = get_state

    def set_token_provider(self, get_token: TokenProviderFn | None) -> None:
        """Bind or replace the active Host JWT provider callback."""
        self._get_token = get_token

    def _safe_state_snapshot(self) -> dict[str, Any]:
        if self._get_state is None:
            return {}
        try:
            raw = self._get_state()
            return dict(raw) if isinstance(raw, Mapping) else {}
        except Exception:
            return {}

    def _safe_token(self) -> str | None:
        if self._get_token is None:
            return None
        try:
            tok = self._get_token()
            return tok.strip() if isinstance(tok, str) and tok.strip() else None
        except Exception:
            return None

    def _configured_secret_values(self) -> list[str]:
        """Collect non-empty (>=6 chars) literal configured secrets and active session token."""
        values: set[str] = set()
        for field_name in _SECRET_SETTINGS_FIELDS:
            raw_val = getattr(self._settings, field_name, None)
            if isinstance(raw_val, str):
                cleaned = raw_val.strip()
                if len(cleaned) >= _MIN_CONFIGURED_SECRET_LEN:
                    values.add(cleaned)
                    if cleaned.startswith("phk_") and "." in cleaned:
                        _, secret_part = cleaned.split(".", 1)
                        if len(secret_part) >= _MIN_CONFIGURED_SECRET_LEN:
                            values.add(secret_part)
        token = self._safe_token()
        if token and len(token) >= _MIN_CONFIGURED_SECRET_LEN:
            values.add(token)
        return sorted(values, key=len, reverse=True)

    def _scrub_configured_secrets(self, text: str) -> str:
        """Replace any literal configured secret or live token in ``text`` with ``[REDACTED]``."""
        if not text:
            return text
        scrubbed = text
        for secret in self._configured_secret_values():
            escaped = json.dumps(secret, ensure_ascii=False)[1:-1]
            if escaped != secret and escaped in scrubbed:
                scrubbed = scrubbed.replace(escaped, "[REDACTED]")
            url_encoded = quote(secret, safe="")
            if url_encoded != secret and url_encoded != escaped and url_encoded in scrubbed:
                scrubbed = scrubbed.replace(url_encoded, "[REDACTED]")
            if secret in scrubbed:
                scrubbed = scrubbed.replace(secret, "[REDACTED]")
        return scrubbed

    def _scrub_text(
        self,
        value: str,
        *,
        allow_newlines: bool = False,
        max_chars: int = 2000,
    ) -> str:
        """Apply pattern redaction and literal configured-secret scrubbing before truncation."""
        if not value:
            return ""
        redacted = redact_log_text(value, allow_newlines=allow_newlines, max_chars=0)
        scrubbed = self._scrub_configured_secrets(redacted)
        if max_chars > 0 and len(scrubbed) > max_chars:
            return redact_log_text(scrubbed, allow_newlines=allow_newlines, max_chars=max_chars)
        return scrubbed

    def _scrub_obj(self, value: Any) -> Any:
        if isinstance(value, str):
            return self._scrub_configured_secrets(value)
        if isinstance(value, dict):
            return {k: self._scrub_obj(v) for k, v in value.items()}
        if isinstance(value, list):
            return [self._scrub_obj(item) for item in value]
        return value

    def _signal_urgent_flush(self) -> None:
        loop = self._loop
        wake = self._wake_event
        if loop is None or wake is None or loop.is_closed():
            return
        with contextlib.suppress(RuntimeError):
            loop.call_soon_threadsafe(wake.set)

    def _enqueue_entry(self, entry: ClientLogEntryIn, *, urgent: bool = False) -> None:
        with self._lock:
            if len(self._pending_remote) == self._pending_remote.maxlen:
                self._dropped_remote += 1
            self._pending_remote.append(entry)
            should_wake = (
                urgent or len(self._pending_remote) >= self._settings.remote_log_batch_size
            )
        if should_wake:
            self._signal_urgent_flush()

    def _on_log_record(self, record: logging.LogRecord) -> None:
        if self._closed:
            return

        state_snap = self._safe_state_snapshot()
        req_id = self._resolve_request_id(record, state_snap)
        if not getattr(record, "session_id", None):
            record.session_id = self._session_id
        if req_id and not getattr(record, "request_id", None):
            record.request_id = req_id

        if self._local_writer is not None:
            with contextlib.suppress(Exception):
                self._local_writer.handler.emit(record)

        ts = datetime.fromtimestamp(record.created, tz=UTC).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
        level_name = _normalize_level_name(record.levelno)
        try:
            raw_msg = record.getMessage()
        except Exception:
            raw_msg = str(record.msg)
        redacted_msg = self._scrub_text(raw_msg, allow_newlines=False, max_chars=2000)

        breadcrumb = {
            "ts": ts,
            "level": level_name,
            "logger": self._scrub_text(record.name, allow_newlines=False, max_chars=96),
            "message": redacted_msg[:240],
        }
        with self._lock:
            recent_breadcrumbs = list(self._breadcrumbs)
            self._breadcrumbs.append(breadcrumb)

        # Anti-recursion guard: never ship diagnostics-internal logs or explicitly skipped records.
        if (
            not self._settings.remote_log_enabled
            or record.name.startswith(SHIPPER_LOGGER_PREFIX)
            or bool(getattr(record, "skip_remote_log", False))
        ):
            return

        if record.levelno < self._remote_level_no:
            return

        exc_type: str | None = None
        tb_text: str | None = None
        if record.exc_info and record.exc_info[0] is not None:
            parsed_type, parsed_tb = format_redacted_traceback(record.exc_info, max_chars=4000)
            exc_type = self._scrub_configured_secrets(
                parsed_type or record.exc_info[0].__name__[:128]
            )
            tb_text = (
                self._scrub_text(parsed_tb, allow_newlines=True, max_chars=4000)
                if parsed_tb
                else None
            )

        raw_ctx = getattr(record, "log_context", None)
        ctx = self._scrub_obj(scrub_log_context(raw_ctx)) if isinstance(raw_ctx, Mapping) else {}
        scrubbed_breadcrumbs = self._scrub_obj(recent_breadcrumbs[-MAX_BREADCRUMBS:])

        entry = ClientLogEntryIn(
            ts=ts,
            level=level_name,
            logger=self._scrub_text(record.name, allow_newlines=False, max_chars=128) or "peerhost",
            message=redacted_msg,
            session_id=self._session_id,
            request_id=req_id,
            exc_type=exc_type,
            traceback=tb_text,
            state=self._opt_str(state_snap.get("state"), 32),
            epoch=self._opt_nonneg_int(state_snap.get("epoch")),
            rev=self._opt_nonneg_int(state_snap.get("rev")),
            context=ctx,
            breadcrumbs=scrubbed_breadcrumbs,
        )
        self._enqueue_entry(entry, urgent=(record.levelno >= logging.ERROR))

    @staticmethod
    def _opt_str(value: Any, max_len: int) -> str | None:
        if not isinstance(value, str):
            return None
        cleaned = redact_log_text(value, allow_newlines=False, max_chars=max_len).strip()
        return cleaned or None

    @staticmethod
    def _opt_nonneg_int(value: Any) -> int | None:
        if isinstance(value, bool) or not isinstance(value, int) or value < 0:
            return None
        return value

    def _resolve_request_id(
        self,
        record: logging.LogRecord,
        state_snap: Mapping[str, Any],
    ) -> str | None:
        rec_req = getattr(record, "request_id", None)
        if isinstance(rec_req, str) and rec_req.strip():
            return self._scrub_text(rec_req.strip(), allow_newlines=False, max_chars=64)
        if record.exc_info and record.exc_info[1] is not None:
            exc_req = getattr(record.exc_info[1], "request_id", None)
            if isinstance(exc_req, str) and exc_req.strip():
                return self._scrub_text(exc_req.strip(), allow_newlines=False, max_chars=64)
        ctx_req = request_id_var.get()
        if ctx_req:
            return self._scrub_text(ctx_req, allow_newlines=False, max_chars=64)
        state_req = state_snap.get("request_id")
        if isinstance(state_req, str) and state_req.strip():
            return self._scrub_text(state_req.strip(), allow_newlines=False, max_chars=64)
        return None

    # ------------------------------------------------------------------
    # Crash hooks (sys.excepthook, threading.excepthook, asyncio loop)
    # ------------------------------------------------------------------

    def capture_crash(
        self,
        exc_type: type[BaseException] | None,
        exc_value: BaseException | None,
        exc_tb: TracebackType | None,
        *,
        source: str = "sys.excepthook",
        thread_name: str | None = None,
        extra_message: str | None = None,
    ) -> Path | None:
        """Write a redacted crash report JSON file and enqueue+spool a ``CRITICAL`` entry."""
        if exc_type is not None and issubclass(exc_type, (KeyboardInterrupt, SystemExit)):
            return None

        ts = _utc_now_iso()
        state_snap = self._safe_state_snapshot()
        with self._lock:
            breadcrumbs = self._scrub_obj(list(self._breadcrumbs))

        tb_text = ""
        parsed_type = ""
        if exc_type is not None and exc_value is not None:
            parsed_type, tb_text = format_redacted_traceback(
                (exc_type, exc_value, exc_tb), max_chars=4000
            )
            tb_text = self._scrub_text(tb_text, allow_newlines=True, max_chars=4000)

        type_name = self._scrub_configured_secrets(
            parsed_type or (exc_type.__name__ if exc_type is not None else "UnhandledError")
        )
        fallback_msg = f"{type_name}: {exc_value}" if exc_value is not None else type_name
        raw_msg = extra_message or fallback_msg
        redacted_msg = self._scrub_text(raw_msg, allow_newlines=False, max_chars=2000)
        exc_req = getattr(exc_value, "request_id", None) if exc_value is not None else None
        req_id = (
            self._opt_str(exc_req, 64)
            or self._opt_str(request_id_var.get(), 64)
            or self._opt_str(state_snap.get("request_id"), 64)
        )
        safe_thread = self._scrub_text(
            thread_name or threading.current_thread().name,
            allow_newlines=False,
            max_chars=128,
        )

        crash_payload = {
            "ts": ts,
            "source": source,
            "session_id": self._session_id,
            "host_id": self._settings.host_id,
            "client_version": self._client_version,
            "os_info": self._os_info,
            "python_version": self._python_version,
            "thread": safe_thread,
            "exc_type": type_name[:128],
            "message": redacted_msg,
            "traceback": tb_text,
            "request_id": req_id,
            "state": self._opt_str(state_snap.get("state"), 32),
            "epoch": self._opt_nonneg_int(state_snap.get("epoch")),
            "rev": self._opt_nonneg_int(state_snap.get("rev")),
            "breadcrumbs": breadcrumbs,
        }

        stamp = datetime.now(UTC).strftime("%Y%m%d-%H%M%S-%f")
        crash_path = self._settings.log_dir / f"crash-{stamp}-{self._session_id}.json"
        crash_json = self._scrub_configured_secrets(
            json.dumps(crash_payload, ensure_ascii=False, indent=2) + "\n"
        )
        written = _safe_write_private_bytes(crash_path, crash_json.encode("utf-8"))
        if written:
            self._prune_old_crash_files()

        if self._settings.remote_log_enabled:
            entry = ClientLogEntryIn(
                ts=ts,
                level="CRITICAL",
                logger=f"peerhost.client.crash.{source}",
                message=redacted_msg,
                session_id=self._session_id,
                request_id=req_id,
                exc_type=type_name[:128],
                traceback=tb_text or None,
                state=self._opt_str(state_snap.get("state"), 32),
                epoch=self._opt_nonneg_int(state_snap.get("epoch")),
                rev=self._opt_nonneg_int(state_snap.get("rev")),
                context=self._scrub_obj(
                    scrub_log_context({"source": source, "thread": safe_thread})
                ),
                breadcrumbs=breadcrumbs[-MAX_BREADCRUMBS:],
            )
            self._enqueue_entry(entry, urgent=True)
            # Persist immediately to offline spool in case the process terminates right away.
            self._save_spool_snapshot()

        return crash_path if written else None

    def _prune_old_crash_files(self) -> None:
        with contextlib.suppress(OSError):
            files = sorted(
                (p for p in self._settings.log_dir.glob("crash-*.json") if not p.is_symlink()),
                key=lambda p: p.stat().st_mtime_ns,
                reverse=True,
            )
            for stale in files[MAX_RETAINED_CRASH_FILES:]:
                unlink_quietly(stale)

    def install_exception_hooks(self, *, chain_original: bool = True) -> None:
        """Install ``sys.excepthook`` and ``threading.excepthook`` (idempotent)."""
        if self._hooks_installed:
            return
        self._orig_sys_excepthook = sys.excepthook
        self._orig_threading_excepthook = threading.excepthook

        def _sys_hook(
            exc_type: type[BaseException],
            exc_value: BaseException,
            exc_tb: TracebackType | None,
        ) -> None:
            with contextlib.suppress(Exception):
                self.capture_crash(exc_type, exc_value, exc_tb, source="sys")
            if chain_original and self._orig_sys_excepthook is not None:
                self._orig_sys_excepthook(exc_type, exc_value, exc_tb)

        def _threading_hook(args: threading.ExceptHookArgs) -> None:
            with contextlib.suppress(Exception):
                t_name = args.thread.name if args.thread is not None else "unknown"
                self.capture_crash(
                    args.exc_type,
                    args.exc_value,
                    args.exc_traceback,
                    source="thread",
                    thread_name=t_name,
                )
            if chain_original and self._orig_threading_excepthook is not None:
                self._orig_threading_excepthook(args)

        sys.excepthook = _sys_hook
        threading.excepthook = _threading_hook
        self._hooks_installed = True

    def install_asyncio_exception_handler(
        self,
        loop: asyncio.AbstractEventLoop,
        *,
        chain_original: bool = True,
    ) -> None:
        """Install an asyncio loop exception handler capturing unhandled task failures."""
        if self._asyncio_hook_loop is loop:
            return
        self._asyncio_hook_loop = loop
        self._orig_asyncio_handler = loop.get_exception_handler()

        def _asyncio_handler(
            active_loop: asyncio.AbstractEventLoop,
            context: dict[str, Any],
        ) -> None:
            with contextlib.suppress(Exception):
                exc = context.get("exception")
                msg = str(context.get("message") or "Unhandled asyncio exception")
                if isinstance(exc, BaseException):
                    self.capture_crash(
                        type(exc),
                        exc,
                        exc.__traceback__,
                        source="asyncio",
                        extra_message=f"{msg}: {type(exc).__name__}: {exc}",
                    )
                else:
                    self.capture_crash(
                        None,
                        None,
                        None,
                        source="asyncio",
                        extra_message=msg,
                    )
            if chain_original:
                if self._orig_asyncio_handler is not None:
                    self._orig_asyncio_handler(active_loop, context)
                else:
                    active_loop.default_exception_handler(context)

        loop.set_exception_handler(_asyncio_handler)

    def uninstall_exception_hooks(self) -> None:
        """Restore original ``sys``, ``threading``, and ``asyncio`` exception hooks."""
        if self._hooks_installed:
            if self._orig_sys_excepthook is not None:
                sys.excepthook = self._orig_sys_excepthook
            if self._orig_threading_excepthook is not None:
                threading.excepthook = self._orig_threading_excepthook
            self._hooks_installed = False
        if self._asyncio_hook_loop is not None:
            with contextlib.suppress(RuntimeError):
                if not self._asyncio_hook_loop.is_closed():
                    self._asyncio_hook_loop.set_exception_handler(self._orig_asyncio_handler)
            self._asyncio_hook_loop = None
            self._orig_asyncio_handler = None

    # ------------------------------------------------------------------
    # Offline disk spool (cache/pending_logs.jsonl, <= 512 KiB, 0o600)
    # ------------------------------------------------------------------

    def _load_spool_into_queue(self) -> None:
        raw = _read_regular_file_tail_bytes(
            self._settings.pending_logs_file,
            max_bytes=MAX_SPOOL_BYTES,
        )
        if not raw:
            return
        loaded: list[ClientLogEntryIn] = []
        for line in raw.decode("utf-8", errors="replace").splitlines():
            stripped = line.strip()
            if not stripped:
                continue
            with contextlib.suppress(ValidationError, ValueError):
                loaded.append(ClientLogEntryIn.model_validate_json(stripped))
        if not loaded:
            return
        with self._lock:
            for item in loaded[-MAX_PENDING_REMOTE_ENTRIES:]:
                self._pending_remote.append(item)

    def _save_spool_snapshot(self) -> None:
        with self._lock:
            entries = list(self._pending_remote)
        self._write_spool_entries(entries)

    def _write_spool_entries(self, entries: list[ClientLogEntryIn]) -> None:
        spool_path = self._settings.pending_logs_file
        if not entries:
            if not spool_path.is_symlink():
                unlink_quietly(spool_path)
            return
        # Keep newest entries fitting strictly within MAX_SPOOL_BYTES.
        encoded_lines: list[bytes] = []
        total = 0
        for item in reversed(entries):
            line_bytes = (
                item.model_dump_json(exclude_none=True) + "\n"
            ).encode("utf-8")
            if total + len(line_bytes) > MAX_SPOOL_BYTES:
                break
            encoded_lines.append(line_bytes)
            total += len(line_bytes)
        encoded_lines.reverse()
        payload = b"".join(encoded_lines)
        _safe_write_private_bytes(spool_path, payload)

    # ------------------------------------------------------------------
    # Remote shipping loop & manual diagnostic upload
    # ------------------------------------------------------------------

    def record_manual_diagnostic(self, reason: str = "Manual diagnostic snapshot") -> None:
        """Enqueue an explicit ``INFO`` diagnostic snapshot with breadcrumbs for ``diag upload``."""
        ts = _utc_now_iso()
        state_snap = self._safe_state_snapshot()
        with self._lock:
            breadcrumbs = self._scrub_obj(list(self._breadcrumbs))
        entry = ClientLogEntryIn(
            ts=ts,
            level="INFO",
            logger="peerhost.client.diag",
            message=self._scrub_text(reason, allow_newlines=False, max_chars=2000),
            session_id=self._session_id,
            request_id=self._opt_str(state_snap.get("request_id"), 64),
            state=self._opt_str(state_snap.get("state"), 32),
            epoch=self._opt_nonneg_int(state_snap.get("epoch")),
            rev=self._opt_nonneg_int(state_snap.get("rev")),
            context=scrub_log_context({"manual_upload": True, "dropped": self._dropped_remote}),
            breadcrumbs=breadcrumbs[-MAX_BREADCRUMBS:],
        )
        self._enqueue_entry(entry, urgent=True)

    def _build_batch_payload(self, entries: list[ClientLogEntryIn]) -> ClientLogBatchRequest:
        return ClientLogBatchRequest(
            host_id=self._settings.host_id,
            session_id=self._session_id,
            client_version=self._client_version,
            os_info=self._os_info,
            python_version=self._python_version,
            entries=entries,
        )

    def _serialized_batch_bytes(self, entries: list[ClientLogEntryIn]) -> int:
        return len(
            self._build_batch_payload(entries)
            .model_dump_json(exclude_none=True)
            .encode("utf-8")
        )

    def _trim_single_entry(
        self,
        entry: ClientLogEntryIn,
        *,
        max_batch_bytes: int,
    ) -> ClientLogEntryIn | None:
        """Progressively trim breadcrumbs/traceback/context/message to fit ``max_batch_bytes``."""
        candidate = entry
        if self._serialized_batch_bytes([candidate]) <= max_batch_bytes:
            return candidate
        if candidate.breadcrumbs:
            candidate = candidate.model_copy(update={"breadcrumbs": []})
            if self._serialized_batch_bytes([candidate]) <= max_batch_bytes:
                return candidate
        if candidate.traceback and len(candidate.traceback) > 1024:
            candidate = candidate.model_copy(
                update={"traceback": candidate.traceback[:1008] + "...[truncated]"}
            )
            if self._serialized_batch_bytes([candidate]) <= max_batch_bytes:
                return candidate
        if candidate.traceback is not None or candidate.context:
            candidate = candidate.model_copy(update={"traceback": None, "context": {}})
            if self._serialized_batch_bytes([candidate]) <= max_batch_bytes:
                return candidate
        if len(candidate.message) > 256:
            candidate = candidate.model_copy(
                update={"message": candidate.message[:240] + "...[truncated]"}
            )
            if self._serialized_batch_bytes([candidate]) <= max_batch_bytes:
                return candidate
        return None

    async def flush_once(self, *, force: bool = False) -> int:
        """Ship at most one bounded batch to Coordinator; returns accepted count."""
        if not self._settings.remote_log_enabled or self._ship_fn is None:
            return 0
        if not force and time.monotonic() < self._next_attempt_mono:
            return 0

        if self._flush_lock is None:
            self._flush_lock = asyncio.Lock()

        async with self._flush_lock:
            if not force and time.monotonic() < self._next_attempt_mono:
                return 0
            batch_limit = self._settings.remote_log_batch_size
            if self._next_batch_entry_cap is not None:
                batch_limit = max(1, min(batch_limit, self._next_batch_entry_cap))
            byte_budget = max(
                4096,
                min(self._max_remote_batch_bytes, self._adaptive_max_batch_bytes),
            )

            chunk: list[ClientLogEntryIn] = []
            dropped_unsendable = 0
            with self._lock:
                while self._pending_remote and not chunk:
                    first = self._pending_remote.popleft()
                    trimmed = self._trim_single_entry(first, max_batch_bytes=byte_budget)
                    if trimmed is None:
                        dropped_unsendable += 1
                        self._dropped_remote += 1
                        continue
                    chunk.append(trimmed)

                if chunk:
                    current_bytes = self._serialized_batch_bytes(chunk)
                    while len(chunk) < batch_limit and self._pending_remote:
                        nxt = self._pending_remote[0]
                        nxt_bytes = (
                            len(nxt.model_dump_json(exclude_none=True).encode("utf-8")) + 1
                        )
                        if current_bytes + nxt_bytes > byte_budget:
                            break
                        if self._serialized_batch_bytes([*chunk, nxt]) > byte_budget:
                            break
                        chunk.append(self._pending_remote.popleft())
                        current_bytes += nxt_bytes

            if dropped_unsendable > 0:
                shipper_logger.warning(
                    "Dropped %d oversized client-log entry(ies) exceeding %d-byte batch budget.",
                    dropped_unsendable,
                    byte_budget,
                    extra={"skip_remote_log": True},
                )
                await anyio.to_thread.run_sync(self._save_spool_snapshot)

            if not chunk:
                return 0

            payload = self._build_batch_payload(chunk)
            payload_bytes = len(payload.model_dump_json(exclude_none=True).encode("utf-8"))
            token = self._safe_token()
            try:
                response = await self._ship_fn(payload, token)
            except PayloadTooLargeError:
                if len(chunk) > 1:
                    half = max(1, len(chunk) // 2)
                    self._next_batch_entry_cap = half
                    self._adaptive_max_batch_bytes = max(
                        4096,
                        min(self._adaptive_max_batch_bytes, max(4096, payload_bytes // 2)),
                    )
                    self._requeue_front(chunk)
                    self._next_attempt_mono = 0.0
                    await anyio.to_thread.run_sync(self._save_spool_snapshot)
                    shipper_logger.warning(
                        "Remote client-log batch rejected (HTTP 413); splitting %d entries to %d.",
                        len(chunk),
                        half,
                        extra={"skip_remote_log": True},
                    )
                    return 0

                # Single entry rejected with HTTP 413: trim aggressively or drop to avoid HOL lock.
                single = chunk[0]
                trimmed_single = self._trim_single_entry(
                    single,
                    max_batch_bytes=max(1024, payload_bytes // 2),
                )
                if (
                    trimmed_single is not None
                    and self._serialized_batch_bytes([trimmed_single]) < payload_bytes
                ):
                    self._requeue_front([trimmed_single])
                    self._next_attempt_mono = 0.0
                    shipper_logger.warning(
                        "Single client-log entry rejected (HTTP 413); trimmed and requeued.",
                        extra={"skip_remote_log": True},
                    )
                else:
                    with self._lock:
                        self._dropped_remote += 1
                    self._next_attempt_mono = 0.0
                    shipper_logger.warning(
                        "Dropping unsendable client-log entry after HTTP 413 (%d bytes).",
                        payload_bytes,
                        extra={"skip_remote_log": True},
                    )
                await anyio.to_thread.run_sync(self._save_spool_snapshot)
                return 0
            except IntegrityError as exc:
                with self._lock:
                    self._dropped_remote += len(chunk)
                self._backoff_seconds = 0.0
                self._next_attempt_mono = 0.0
                await anyio.to_thread.run_sync(self._save_spool_snapshot)
                shipper_logger.warning(
                    "Dropping rejected client-log batch (%d entries) on HTTP %s: %s",
                    len(chunk),
                    exc.status_code or 400,
                    exc,
                    extra={"skip_remote_log": True},
                )
                return 0
            except RateLimitedError as exc:
                self._requeue_front(chunk)
                retry_wait = exc.retry_after if exc.retry_after is not None else 10.0
                self._backoff_seconds = min(
                    _MAX_RATE_LIMIT_BACKOFF_SECONDS,
                    max(retry_wait, self._backoff_seconds * 2.0 or _BASE_BACKOFF_SECONDS),
                )
                self._next_attempt_mono = time.monotonic() + self._backoff_seconds
                await anyio.to_thread.run_sync(self._save_spool_snapshot)
                shipper_logger.warning(
                    "Remote client-log upload rate-limited; backing off %.1fs.",
                    self._backoff_seconds,
                    extra={"skip_remote_log": True},
                )
                return 0
            except UnauthorizedError as exc:
                self._requeue_front(chunk)
                self._backoff_seconds = min(
                    _MAX_RATE_LIMIT_BACKOFF_SECONDS,
                    max(30.0, self._backoff_seconds * 2.0 or 30.0),
                )
                self._next_attempt_mono = time.monotonic() + self._backoff_seconds
                await anyio.to_thread.run_sync(self._save_spool_snapshot)
                shipper_logger.debug(
                    "Remote client-log upload unauthorized (%s); retrying later.",
                    exc,
                    extra={"skip_remote_log": True},
                )
                return 0
            except CoordinatorError as exc:
                if exc.status_code in (400, 422):
                    with self._lock:
                        self._dropped_remote += len(chunk)
                    self._backoff_seconds = 0.0
                    self._next_attempt_mono = 0.0
                    await anyio.to_thread.run_sync(self._save_spool_snapshot)
                    shipper_logger.warning(
                        "Dropping invalid client-log batch (%d entries) on HTTP %d: %s",
                        len(chunk),
                        exc.status_code,
                        exc,
                        extra={"skip_remote_log": True},
                    )
                    return 0
                self._requeue_front(chunk)
                self._backoff_seconds = (
                    _BASE_BACKOFF_SECONDS
                    if self._backoff_seconds <= 0.0
                    else min(_MAX_BACKOFF_SECONDS, self._backoff_seconds * 2.0)
                )
                self._next_attempt_mono = time.monotonic() + self._backoff_seconds
                await anyio.to_thread.run_sync(self._save_spool_snapshot)
                shipper_logger.debug(
                    "Remote client-log upload deferred (%s); spooled locally (backoff %.1fs).",
                    type(exc).__name__,
                    self._backoff_seconds,
                    extra={"skip_remote_log": True},
                )
                return 0
            except (OSError, Exception) as exc:
                self._requeue_front(chunk)
                self._backoff_seconds = (
                    _BASE_BACKOFF_SECONDS
                    if self._backoff_seconds <= 0.0
                    else min(_MAX_BACKOFF_SECONDS, self._backoff_seconds * 2.0)
                )
                self._next_attempt_mono = time.monotonic() + self._backoff_seconds
                await anyio.to_thread.run_sync(self._save_spool_snapshot)
                shipper_logger.debug(
                    "Remote client-log upload deferred (%s); spooled locally (backoff %.1fs).",
                    type(exc).__name__,
                    self._backoff_seconds,
                    extra={"skip_remote_log": True},
                )
                return 0

            # Upload succeeded! Reset backoff and sync/clean offline spool.
            self._backoff_seconds = 0.0
            self._next_attempt_mono = 0.0
            self._next_batch_entry_cap = None
            await anyio.to_thread.run_sync(self._save_spool_snapshot)
            return int(response.accepted)

    def _requeue_front(self, chunk: list[ClientLogEntryIn]) -> None:
        with self._lock:
            for item in reversed(chunk):
                if len(self._pending_remote) == self._pending_remote.maxlen:
                    self._pending_remote.pop()
                    self._dropped_remote += 1
                self._pending_remote.appendleft(item)

    async def flush_all(self, *, max_batches: int = 5, force: bool = True) -> int:
        """Drain up to ``max_batches`` queued batches (used on ``diag upload`` and shutdown)."""
        total_sent = 0
        for _ in range(max(1, max_batches)):
            with self._lock:
                before_pending = len(self._pending_remote)
                before_head = self._pending_remote[0] if before_pending > 0 else None
                before_dropped = self._dropped_remote
            if before_pending == 0:
                break
            before_cap = self._next_batch_entry_cap
            before_budget = self._adaptive_max_batch_bytes
            sent = await self.flush_once(force=force)
            if sent > 0:
                total_sent += sent
                continue
            with self._lock:
                after_pending = len(self._pending_remote)
                after_head = self._pending_remote[0] if after_pending > 0 else None
                after_dropped = self._dropped_remote
            made_progress = (
                after_pending != before_pending
                or after_head is not before_head
                or after_dropped != before_dropped
                or self._next_batch_entry_cap != before_cap
                or self._adaptive_max_batch_bytes != before_budget
            )
            if made_progress and self._next_attempt_mono <= time.monotonic():
                continue
            break
        return total_sent

    async def start(self) -> None:
        """Start the background async remote log shipper and install asyncio crash hook."""
        self.open()
        loop = asyncio.get_running_loop()
        self._loop = loop
        self._wake_event = asyncio.Event()
        self._flush_lock = asyncio.Lock()
        self.install_asyncio_exception_handler(loop)
        if not self._settings.remote_log_enabled or self._ship_fn is None:
            return
        if self._ship_task is not None and not self._ship_task.done():
            return
        self._ship_task = asyncio.create_task(
            self._ship_loop(),
            name="peerhost-client-log-shipper",
        )

    async def _ship_loop(self) -> None:
        interval = self._settings.remote_log_flush_interval
        while not self._closed:
            wake = self._wake_event
            if wake is not None:
                wake.clear()
                with contextlib.suppress(TimeoutError):
                    await asyncio.wait_for(wake.wait(), timeout=interval)
            else:
                await asyncio.sleep(interval)
            if self._closed:
                break
            if self.pending_remote_count > 0:
                await self.flush_once(force=False)

    async def aclose(self) -> None:
        """Stop background shipper, attempt a brief final flush, persist spool & close files."""
        if self._ship_task is not None:
            if not self._ship_task.done():
                self._ship_task.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await self._ship_task
            self._ship_task = None

        if self._settings.remote_log_enabled and self._ship_fn is not None:
            with contextlib.suppress(TimeoutError, Exception):
                await asyncio.wait_for(self.flush_all(max_batches=2, force=True), timeout=3.0)

        await anyio.to_thread.run_sync(self.close)

    def close(self) -> None:
        """Synchronously restore exception hooks, persist remaining spool, and flush JSONL."""
        self._closed = True
        self.uninstall_exception_hooks()
        if self._spool_loaded or self.pending_remote_count > 0:
            with contextlib.suppress(Exception):
                self._save_spool_snapshot()
        if self._local_writer is not None:
            writer = self._local_writer
            self._local_writer = None
            with contextlib.suppress(Exception):
                writer.close()

    # ------------------------------------------------------------------
    # Redacted Diagnostic Bundle (.zip)
    # ------------------------------------------------------------------

    def _safe_settings_summary(self) -> dict[str, Any]:
        raw = self._settings.model_dump(mode="json")
        filtered = {
            k: v for k, v in raw.items() if k not in _SECRET_SETTINGS_FIELDS
        }
        scrubbed: dict[str, Any] = self._scrub_obj(
            scrub_log_context(filtered, max_depth=3, max_keys=64, max_str_chars=256)
        )
        return scrubbed

    def export_diagnostic_bundle(self, output_path: Path | None = None) -> Path:
        """Build a redacted ``.zip`` bundle containing summary, client JSONL, crashes & MC log."""
        if output_path is not None:
            anchored = _reject_symlinks_in_path(output_path)
            dest = anchored.resolve()
        else:
            stamp = datetime.now(UTC).strftime("%Y%m%d-%H%M%S")
            raw_default = self._settings.log_dir / f"peerhost-diag-{stamp}-{self._session_id}.zip"
            anchored = _reject_symlinks_in_path(raw_default)
            dest = anchored.resolve()

        dest.parent.mkdir(parents=True, mode=0o700, exist_ok=True)
        _reject_symlinks_in_path(dest)

        state_snap = self._safe_state_snapshot()
        with self._lock:
            breadcrumbs = self._scrub_obj(list(self._breadcrumbs))
            pending_count = len(self._pending_remote)
            dropped_count = self._dropped_remote

        summary = {
            "generated_at": _utc_now_iso(),
            "peerhost_version": self._client_version,
            "session_id": self._session_id,
            "host_id": self._settings.host_id,
            "os_info": self._os_info,
            "python_version": self._python_version,
            "state_snapshot": self._scrub_obj(scrub_log_context(state_snap)),
            "pending_remote_logs": pending_count,
            "dropped_remote_logs": dropped_count,
            "local_writer_error": self._local_writer_error,
            "settings": self._safe_settings_summary(),
            "recent_breadcrumbs": breadcrumbs,
        }

        tmp_path = dest.with_name(f".{dest.name}.{secrets.token_hex(8)}.tmp")
        tmp_flags = (
            os.O_WRONLY
            | os.O_CREAT
            | os.O_EXCL
            | getattr(os, "O_NOFOLLOW", 0)
        )
        fd = os.open(tmp_path, tmp_flags, 0o600)
        handle: Any = None
        try:
            if os.name == "posix":
                with contextlib.suppress(OSError):
                    os.fchmod(fd, 0o600)
            handle = os.fdopen(fd, "wb")
        except BaseException:
            if handle is None:
                with contextlib.suppress(OSError):
                    os.close(fd)
            unlink_quietly(tmp_path)
            raise

        try:
            with handle:
                with zipfile.ZipFile(handle, mode="w", compression=zipfile.ZIP_DEFLATED) as zf:
                    summary_json = self._scrub_configured_secrets(
                        json.dumps(summary, ensure_ascii=False, indent=2) + "\n"
                    )
                    zf.writestr("summary.json", summary_json)

                    # Include client.jsonl and rotated backups (client.jsonl.1 .. .5).
                    log_dir = self._settings.log_dir
                    for name in [
                        "client.jsonl",
                        *(f"client.jsonl.{i}" for i in range(1, 6)),
                    ]:
                        candidate = log_dir / name
                        data = _read_regular_file_tail_bytes(
                            candidate, max_bytes=self._settings.log_file_max_bytes
                        )
                        if data is not None:
                            scrubbed_jsonl = self._scrub_configured_secrets(
                                data.decode("utf-8", errors="replace")
                            )
                            zf.writestr(name, scrubbed_jsonl.encode("utf-8"))

                    # Include redacted launcher.log if present alongside client logs.
                    launcher_log = log_dir / "launcher.log"
                    launcher_data = _read_regular_file_tail_bytes(
                        launcher_log, max_bytes=MAX_LAUNCHER_LOG_BUNDLE_BYTES
                    )
                    if launcher_data is not None:
                        launcher_redacted = self._scrub_text(
                            launcher_data.decode("utf-8", errors="replace"),
                            allow_newlines=True,
                            max_chars=MAX_LAUNCHER_LOG_BUNDLE_BYTES,
                        )
                        zf.writestr("launcher.log", launcher_redacted.encode("utf-8"))

                    # Include up to 10 newest crash reports.
                    if log_dir.is_dir() and not log_dir.is_symlink():
                        try:
                            crashes = sorted(
                                (p for p in log_dir.glob("crash-*.json") if not p.is_symlink()),
                                key=lambda p: p.stat().st_mtime_ns,
                                reverse=True,
                            )[:10]
                        except OSError:
                            crashes = []
                        for crash_file in crashes:
                            c_data = _read_regular_file_tail_bytes(crash_file, max_bytes=512 * 1024)
                            if c_data is not None:
                                scrubbed_crash = self._scrub_configured_secrets(
                                    c_data.decode("utf-8", errors="replace")
                                )
                                zf.writestr(crash_file.name, scrubbed_crash.encode("utf-8"))

                    # Include redacted tail of Minecraft server latest.log if present.
                    mc_log = self._settings.watch_dir / "logs" / "latest.log"
                    mc_raw = _read_regular_file_tail_bytes(
                        mc_log,
                        max_bytes=MAX_MC_LATEST_LOG_BYTES,
                    )
                    if mc_raw is not None:
                        mc_redacted = self._scrub_text(
                            mc_raw.decode("utf-8", errors="replace"),
                            allow_newlines=True,
                            max_chars=MAX_MC_LATEST_LOG_BYTES,
                        )
                        zf.writestr("minecraft_latest.log", mc_redacted.encode("utf-8"))

                handle.flush()
                os.fsync(handle.fileno())

            _reject_symlinks_in_path(dest)
            os.replace(tmp_path, dest)
        except BaseException:
            unlink_quietly(tmp_path)
            raise

        return dest


__all__ = [
    "MAX_BREADCRUMBS",
    "MAX_PENDING_REMOTE_ENTRIES",
    "MAX_REMOTE_BATCH_BYTES",
    "MAX_SPOOL_BYTES",
    "SHIPPER_LOGGER_PREFIX",
    "ClientDiagnostics",
    "ShipLogsFn",
    "StateProviderFn",
    "TokenProviderFn",
]
