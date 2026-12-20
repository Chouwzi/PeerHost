"""Cross-platform subprocess lifecycle helpers and PID-reuse-safe process tracking.

Uses ``psutil`` when installed (with a safe OS-signal fallback when absent) and
never invokes ``shell=True`` or ``os.system``.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import math
import os
import signal
import threading
import time
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from peerhost.shared.files import atomic_write_json, read_json

try:
    import psutil as _psutil  # type: ignore[import-untyped]
except ImportError:  # pragma: no cover - optional when client extra is not installed
    _psutil = None

logger = logging.getLogger(__name__)

CREATE_TIME_TOLERANCE_SECONDS: float = 1.0
MAX_PROCESS_STATE_BYTES: int = 64 * 1024  # 64 KiB
MANAGED_EXE_ALLOWLIST: frozenset[str] = frozenset(
    {"java", "javaw", "frpc", "rathole", "cloudflared"}
)
_JAVA_ENV_VARS: frozenset[str] = frozenset(
    {"JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS", "CLASSPATH"}
)
_STRIPPED_ENV_VARS: frozenset[str] = frozenset(
    {"TUNNEL_TOKEN", "RCON_PASSWORD", "FRP_AUTH_TOKEN", "RATHOLE_TOKEN"}
)


def _normalize_exe_name(exe_name: str) -> str:
    """Normalize an executable path/name to a case-folded basename without ``.exe``."""
    return Path(exe_name).name.casefold().removesuffix(".exe")


def _protected_pids() -> frozenset[int]:
    """Return PIDs that must never be targeted by orphan cleanup or tree termination."""
    pids = {os.getpid()}
    ppid = os.getppid()
    if ppid > 0:
        pids.add(ppid)
    return frozenset(pids)


def sanitized_subprocess_env(
    *,
    strip_java_opts: bool = False,
    extra: Mapping[str, str] | None = None,
    base_env: Mapping[str, str] | None = None,
) -> dict[str, str]:
    """Return a child-process environment stripped of PeerHost secrets and tokens.

    Removes every variable whose uppercased name starts with ``PEERHOST_`` or matches
    one of the bare credential variables (``TUNNEL_TOKEN``, ``RCON_PASSWORD``,
    ``FRP_AUTH_TOKEN``, ``RATHOLE_TOKEN``). When ``strip_java_opts=True``, also
    removes JVM option/classpath injection variables (``JAVA_TOOL_OPTIONS``,
    ``_JAVA_OPTIONS``, ``JDK_JAVA_OPTIONS``, ``CLASSPATH``). Overlays ``extra`` last
    when provided.
    """
    source = os.environ if base_env is None else base_env
    cleaned: dict[str, str] = {}
    for key, value in source.items():
        upper_key = key.upper()
        if upper_key.startswith("PEERHOST_") or upper_key in _STRIPPED_ENV_VARS:
            continue
        if strip_java_opts and upper_key in _JAVA_ENV_VARS:
            continue
        cleaned[key] = value
    if extra is not None:
        cleaned.update(extra)
    return cleaned


def _terminate_pid_fallback(pid: int, timeout: float) -> None:
    """Best-effort single-process termination when ``psutil`` is unavailable."""
    try:
        os.kill(pid, signal.SIGTERM)
    except OSError:
        return

    if os.name != "posix":
        return

    deadline = time.monotonic() + max(0.0, timeout)
    while time.monotonic() < deadline:
        try:
            os.kill(pid, 0)
        except (ProcessLookupError, PermissionError):
            return
        time.sleep(0.05)

    sigkill = getattr(signal, "SIGKILL", None)
    if sigkill is not None:
        with contextlib.suppress(OSError):
            os.kill(pid, sigkill)


def terminate_process_tree(
    pid: int,
    *,
    timeout: float = 5.0,
    expected_create_time: float | None = None,
    create_time_tolerance: float = CREATE_TIME_TOLERANCE_SECONDS,
    expected_exe_name: str | None = None,
) -> bool:
    """Terminate ``pid`` and all descendant processes gracefully, then force-kill stragglers.

    Ignores boolean or non-positive PIDs, refuses to target the current or parent
    process (``os.getpid()`` / ``os.getppid()``), ignores already-exited processes
    and access errors, and when ``expected_create_time`` or ``expected_exe_name``
    is supplied, verifies both on the SAME ``psutil.Process`` handle immediately
    before calling ``terminate()`` and ``kill()`` to eliminate PID-reuse TOCTOU.
    Never shells out to ``taskkill``.
    """
    if isinstance(pid, bool) or not isinstance(pid, int) or pid <= 0:
        return False

    protected = _protected_pids()
    if pid in protected:
        logger.warning("Refusing to terminate protected self/parent PID %d.", pid)
        return False

    require_identity = expected_create_time is not None or expected_exe_name is not None
    if expected_create_time is not None and (
        isinstance(expected_create_time, bool)
        or not isinstance(expected_create_time, (int, float))
        or not math.isfinite(expected_create_time)
        or expected_create_time <= 0.0
    ):
        return False
    if (
        isinstance(create_time_tolerance, bool)
        or not isinstance(create_time_tolerance, (int, float))
        or not math.isfinite(create_time_tolerance)
        or create_time_tolerance <= 0.0
    ):
        return False

    wait_timeout = max(0.0, timeout)
    if _psutil is None:
        if require_identity:
            logger.warning(
                "Refusing unverified termination for PID %d without psutil installed.", pid
            )
            return False
        _terminate_pid_fallback(pid, wait_timeout)
        return True

    def _matches_expected_identity(proc: Any) -> bool:
        if proc.status() == _psutil.STATUS_ZOMBIE:
            return False
        if expected_create_time is not None:
            actual_create_time = proc.create_time()
            if (
                not math.isfinite(actual_create_time)
                or abs(actual_create_time - expected_create_time) >= create_time_tolerance
            ):
                return False
        return not (
            expected_exe_name is not None and not _exe_names_match(proc.name(), expected_exe_name)
        )

    try:
        parent = _psutil.Process(pid)
        if require_identity and not _matches_expected_identity(parent):
            return False
    except (_psutil.NoSuchProcess, _psutil.AccessDenied, _psutil.ZombieProcess):
        return False

    try:
        children = [
            child for child in parent.children(recursive=True) if child.pid not in protected
        ]
    except (_psutil.NoSuchProcess, _psutil.AccessDenied, _psutil.ZombieProcess):
        children = []

    if require_identity:
        try:
            if not _matches_expected_identity(parent):
                return False
        except (_psutil.NoSuchProcess, _psutil.AccessDenied, _psutil.ZombieProcess):
            return False

    targets = [*children, parent]
    signaled_any = False
    for proc in targets:
        try:
            proc.terminate()
            signaled_any = True
        except (_psutil.NoSuchProcess, _psutil.AccessDenied, _psutil.ZombieProcess):
            continue

    _, alive = _psutil.wait_procs(targets, timeout=wait_timeout)
    if not alive:
        return signaled_any

    for proc in alive:
        try:
            if proc is parent and require_identity and not _matches_expected_identity(parent):
                continue
            proc.kill()
            signaled_any = True
        except (_psutil.NoSuchProcess, _psutil.AccessDenied, _psutil.ZombieProcess):
            continue

    _psutil.wait_procs(alive, timeout=min(max(0.5, wait_timeout), 3.0))
    return signaled_any


def _emit_stream_line(raw: bytearray, on_line: Callable[[str], None]) -> None:
    line = raw.decode("utf-8", errors="replace").rstrip("\r\n")
    try:
        on_line(line)
    except Exception:
        logger.debug("Stream line callback raised an exception.", exc_info=True)


async def drain_stream(
    stream: asyncio.StreamReader | None,
    on_line: Callable[[str], None] | None = None,
    *,
    chunk_size: int = 8192,
    max_line_bytes: int = 65536,
) -> None:
    """Continuously drain an async subprocess stream until EOF to prevent pipe deadlocks.

    Reads fixed-size chunks via ``stream.read(chunk_size)`` so lines exceeding
    ``StreamReader``'s internal limit never raise ``ValueError`` or stall draining.
    Lines longer than ``max_line_bytes`` are truncated to ``max_line_bytes`` bytes
    while remaining bytes up to the next ``\\n`` are discarded. Callback errors are
    caught and logged at DEBUG; ``asyncio.CancelledError`` propagates normally.
    """
    if isinstance(chunk_size, bool) or chunk_size <= 0:
        raise ValueError("chunk_size must be a positive integer.")
    if isinstance(max_line_bytes, bool) or max_line_bytes <= 0:
        raise ValueError("max_line_bytes must be a positive integer.")
    if stream is None:
        return

    if on_line is None:
        while await stream.read(chunk_size):
            pass
        return

    buf = bytearray()
    discarding = False

    while True:
        chunk = await stream.read(chunk_size)
        if not chunk:
            if buf or discarding:
                _emit_stream_line(buf, on_line)
            break

        view = memoryview(chunk)
        pos = 0
        chunk_len = len(chunk)
        while pos < chunk_len:
            nl_idx = chunk.find(b"\n", pos)
            if nl_idx == -1:
                if not discarding:
                    segment = view[pos:]
                    remaining = max_line_bytes - len(buf)
                    if len(segment) <= remaining:
                        buf.extend(segment)
                    else:
                        if remaining > 0:
                            buf.extend(segment[:remaining])
                        discarding = True
                break

            if not discarding:
                segment = view[pos:nl_idx]
                remaining = max_line_bytes - len(buf)
                if len(segment) <= remaining:
                    buf.extend(segment)
                elif remaining > 0:
                    buf.extend(segment[:remaining])
            _emit_stream_line(buf, on_line)
            buf.clear()
            discarding = False
            pos = nl_idx + 1


@dataclass(frozen=True, slots=True)
class TrackedProcess:
    """Immutable metadata record for a managed child process."""

    name: str
    pid: int
    create_time: float
    exe_name: str

    def to_dict(self) -> dict[str, Any]:
        """Serialize into a JSON-compatible dictionary."""
        return {
            "pid": self.pid,
            "create_time": self.create_time,
            "exe_name": self.exe_name,
        }

    @classmethod
    def from_dict(cls, name: str, data: Mapping[str, Any]) -> TrackedProcess | None:
        """Parse a persisted mapping into a :class:`TrackedProcess`, or ``None`` if invalid."""
        pid = data.get("pid")
        create_time = data.get("create_time")
        exe_name = data.get("exe_name")
        if (
            not name
            or isinstance(pid, bool)
            or not isinstance(pid, int)
            or pid <= 0
            or isinstance(create_time, bool)
            or not isinstance(create_time, (int, float))
            or not math.isfinite(create_time)
            or not isinstance(exe_name, str)
            or not exe_name
        ):
            return None
        return cls(
            name=name,
            pid=pid,
            create_time=float(create_time),
            exe_name=exe_name,
        )


def _exe_names_match(current_name: str, expected_name: str) -> bool:
    """Match executable names without loose substring false positives (e.g. java vs javascript)."""
    current = Path(current_name).name.casefold()
    expected = Path(expected_name).name.casefold()
    if not current or not expected:
        return False
    if current == expected:
        return True
    current_stem = Path(current).stem
    expected_stem = Path(expected).stem
    return (
        current_stem == expected_stem
        or current.startswith(f"{expected}.")
        or expected.startswith(f"{current}.")
    )


class ProcessTracker:
    """Instance-scoped persistent tracker for orphan subprocess detection and cleanup.

    Records ``create_time`` alongside ``pid`` and checks
    ``abs(proc.create_time() - entry.create_time) < create_time_tolerance`` plus
    ``allowed_exe_names`` (defaulting to :data:`MANAGED_EXE_ALLOWLIST`) so reused
    OS PIDs or tampered state files never terminate arbitrary processes.
    """

    def __init__(
        self,
        state_file: Path,
        *,
        create_time_tolerance: float = CREATE_TIME_TOLERANCE_SECONDS,
        allowed_exe_names: Iterable[str] | None = MANAGED_EXE_ALLOWLIST,
    ) -> None:
        if not math.isfinite(create_time_tolerance) or create_time_tolerance <= 0:
            raise ValueError("create_time_tolerance must be positive.")
        if allowed_exe_names is None:
            normalized_allowlist: frozenset[str] | None = None
        else:
            if isinstance(allowed_exe_names, (str, bytes, bytearray)):
                raise TypeError("allowed_exe_names must be an iterable of strings or None.")
            normalized_allowlist = frozenset(
                _normalize_exe_name(name) for name in allowed_exe_names if name
            )
        self._state_file = state_file
        self._tolerance = create_time_tolerance
        self._allowed_exe_names = normalized_allowlist
        self._lock = threading.Lock()
        self._processes: dict[str, TrackedProcess] = {}
        self._load_state()

    @property
    def state_file(self) -> Path:
        """Path to the JSON file storing tracked process entries."""
        return self._state_file

    @property
    def allowed_exe_names(self) -> frozenset[str] | None:
        """Normalized allowlist of managed executable names, or ``None`` if unrestricted."""
        return self._allowed_exe_names

    def _is_exe_allowed(self, exe_name: str) -> bool:
        if self._allowed_exe_names is None:
            return True
        normalized = _normalize_exe_name(exe_name)
        return bool(normalized) and normalized in self._allowed_exe_names

    def tracked(self) -> dict[str, TrackedProcess]:
        """Return a snapshot mapping process logical names to :class:`TrackedProcess`."""
        with self._lock:
            return dict(self._processes)

    def _load_state(self) -> None:
        try:
            raw = read_json(self._state_file, default=None, max_bytes=MAX_PROCESS_STATE_BYTES)
        except (json.JSONDecodeError, UnicodeDecodeError):
            logger.warning("Corrupted process tracker state at %s; resetting.", self._state_file)
            self._processes = {}
            return
        except OSError as exc:
            logger.warning("Unable to read process tracker state at %s: %s", self._state_file, exc)
            self._processes = {}
            return

        if not isinstance(raw, Mapping):
            self._processes = {}
            return

        loaded: dict[str, TrackedProcess] = {}
        for key, value in raw.items():
            if isinstance(key, str) and isinstance(value, Mapping):
                entry = TrackedProcess.from_dict(key, value)
                if entry is not None:
                    loaded[key] = entry
        self._processes = loaded

    def _persist_locked(self) -> None:
        payload = {name: entry.to_dict() for name, entry in self._processes.items()}
        atomic_write_json(self._state_file, payload, mode=0o600)

    def _query_create_time(self, pid: int) -> float:
        if _psutil is None:
            return 0.0
        try:
            return float(_psutil.Process(pid).create_time())
        except (_psutil.NoSuchProcess, _psutil.AccessDenied):
            return 0.0

    def register(
        self,
        name: str,
        pid: int,
        exe_name: str,
        *,
        create_time: float | None = None,
    ) -> TrackedProcess:
        """Record a live process and atomically persist the tracker state."""
        if not name:
            raise ValueError("Process name must not be empty.")
        if isinstance(pid, bool) or pid <= 0:
            raise ValueError("Process pid must be a positive integer.")
        if not exe_name:
            raise ValueError("Process exe_name must not be empty.")

        resolved_create_time = (
            float(create_time) if create_time is not None else self._query_create_time(pid)
        )
        if not math.isfinite(resolved_create_time):
            raise ValueError("Process create_time must be a finite number.")
        entry = TrackedProcess(
            name=name,
            pid=pid,
            create_time=resolved_create_time,
            exe_name=exe_name,
        )
        with self._lock:
            self._processes[name] = entry
            self._persist_locked()
        logger.debug("Registered process %s (pid=%d, exe=%s)", name, pid, exe_name)
        return entry

    def unregister(self, name: str) -> bool:
        """Remove ``name`` from tracking after graceful shutdown; returns ``True`` if found."""
        with self._lock:
            removed = self._processes.pop(name, None)
            if removed is None:
                return False
            self._persist_locked()
        logger.debug("Unregistered process %s", name)
        return True

    def is_running(self, entry: TrackedProcess) -> bool:
        """Return ``True`` only if ``entry.pid`` is an allowlisted live orphan matching identity."""
        if (
            isinstance(entry.pid, bool)
            or entry.pid <= 0
            or entry.pid in _protected_pids()
            or not math.isfinite(entry.create_time)
            or entry.create_time <= 0.0
            or not self._is_exe_allowed(entry.exe_name)
            or _psutil is None
        ):
            return False
        try:
            proc = _psutil.Process(entry.pid)
            if proc.status() == _psutil.STATUS_ZOMBIE:
                return False
            actual_create_time = proc.create_time()
            if not math.isfinite(actual_create_time):
                return False
            if abs(actual_create_time - entry.create_time) >= self._tolerance:
                return False
            actual_name = proc.name()
            if not self._is_exe_allowed(actual_name):
                return False
            return _exe_names_match(actual_name, entry.exe_name)
        except (_psutil.NoSuchProcess, _psutil.AccessDenied, _psutil.ZombieProcess):
            return False

    def cleanup_orphans(self, *, timeout: float = 5.0) -> list[TrackedProcess]:
        """Terminate verified orphaned processes from previous runs and drop inspected entries."""
        with self._lock:
            entries = list(self._processes.values())

        if not entries:
            return []

        protected = _protected_pids()
        terminated: list[TrackedProcess] = []
        for entry in entries:
            if entry.pid in protected:
                logger.warning(
                    "Refusing to terminate protected self/parent PID %d for entry %s.",
                    entry.pid,
                    entry.name,
                )
                continue
            if not self._is_exe_allowed(entry.exe_name):
                logger.warning(
                    "Refusing to terminate non-allowlisted orphan %s (pid=%d, exe=%s).",
                    entry.name,
                    entry.pid,
                    entry.exe_name,
                )
                continue
            if self.is_running(entry):
                logger.warning(
                    "Terminating orphan process %s (pid=%d, exe=%s).",
                    entry.name,
                    entry.pid,
                    entry.exe_name,
                )
                if terminate_process_tree(
                    entry.pid,
                    timeout=timeout,
                    expected_create_time=entry.create_time,
                    create_time_tolerance=self._tolerance,
                    expected_exe_name=entry.exe_name,
                ):
                    terminated.append(entry)

        with self._lock:
            changed = False
            for entry in entries:
                if self._processes.get(entry.name) is entry:
                    del self._processes[entry.name]
                    changed = True
            if changed:
                self._persist_locked()

        return terminated


__all__ = [
    "CREATE_TIME_TOLERANCE_SECONDS",
    "MANAGED_EXE_ALLOWLIST",
    "MAX_PROCESS_STATE_BYTES",
    "ProcessTracker",
    "TrackedProcess",
    "drain_stream",
    "sanitized_subprocess_env",
    "terminate_process_tree",
]
