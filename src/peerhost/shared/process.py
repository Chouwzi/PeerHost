"""Cross-platform subprocess lifecycle helpers and PID-reuse-safe process tracking.

Uses ``psutil`` when installed (with a safe OS-signal fallback when absent) and
never invokes ``shell=True`` or ``os.system``.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import os
import signal
import threading
import time
from collections.abc import Callable, Mapping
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


def terminate_process_tree(pid: int, *, timeout: float = 5.0) -> None:
    """Terminate ``pid`` and all descendant processes gracefully, then force-kill stragglers.

    Ignores non-positive PIDs, already-exited processes, and access errors. Never
    shells out to ``taskkill``.
    """
    if pid <= 0:
        return

    wait_timeout = max(0.0, timeout)
    if _psutil is None:
        _terminate_pid_fallback(pid, wait_timeout)
        return

    try:
        parent = _psutil.Process(pid)
    except (_psutil.NoSuchProcess, _psutil.AccessDenied):
        return

    try:
        children = parent.children(recursive=True)
    except (_psutil.NoSuchProcess, _psutil.AccessDenied):
        children = []

    targets = [*children, parent]
    for proc in targets:
        try:
            proc.terminate()
        except (_psutil.NoSuchProcess, _psutil.AccessDenied):
            continue

    _, alive = _psutil.wait_procs(targets, timeout=wait_timeout)
    if not alive:
        return

    for proc in alive:
        try:
            proc.kill()
        except (_psutil.NoSuchProcess, _psutil.AccessDenied):
            continue

    _psutil.wait_procs(alive, timeout=min(max(0.5, wait_timeout), 3.0))


async def drain_stream(
    stream: asyncio.StreamReader | None,
    on_line: Callable[[str], None] | None = None,
) -> None:
    """Continuously drain an async subprocess stream until EOF to prevent pipe deadlocks.

    Callback errors are caught and logged at DEBUG so the pipe always continues
    draining; ``asyncio.CancelledError`` propagates normally.
    """
    if stream is None:
        return

    while True:
        raw_line = await stream.readline()
        if not raw_line:
            break
        if on_line is not None:
            line = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
            try:
                on_line(line)
            except Exception:
                logger.debug("Stream line callback raised an exception.", exc_info=True)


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
    ``abs(proc.create_time() - entry.create_time) < create_time_tolerance`` so
    reused OS PIDs are never terminated mistakenly.
    """

    def __init__(
        self,
        state_file: Path,
        *,
        create_time_tolerance: float = CREATE_TIME_TOLERANCE_SECONDS,
    ) -> None:
        if create_time_tolerance <= 0:
            raise ValueError("create_time_tolerance must be positive.")
        self._state_file = state_file
        self._tolerance = create_time_tolerance
        self._lock = threading.Lock()
        self._processes: dict[str, TrackedProcess] = {}
        self._load_state()

    @property
    def state_file(self) -> Path:
        """Path to the JSON file storing tracked process entries."""
        return self._state_file

    def tracked(self) -> dict[str, TrackedProcess]:
        """Return a snapshot mapping process logical names to :class:`TrackedProcess`."""
        with self._lock:
            return dict(self._processes)

    def _load_state(self) -> None:
        try:
            raw = read_json(self._state_file, default=None)
        except json.JSONDecodeError:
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
        atomic_write_json(self._state_file, payload)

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
        """Return ``True`` only if ``entry.pid`` is alive and matches ``create_time`` and name."""
        if entry.pid <= 0 or entry.create_time <= 0.0 or _psutil is None:
            return False
        try:
            proc = _psutil.Process(entry.pid)
            if proc.status() == _psutil.STATUS_ZOMBIE:
                return False
            actual_create_time = proc.create_time()
            if abs(actual_create_time - entry.create_time) >= self._tolerance:
                return False
            return _exe_names_match(proc.name(), entry.exe_name)
        except (_psutil.NoSuchProcess, _psutil.AccessDenied, _psutil.ZombieProcess):
            return False

    def cleanup_orphans(self, *, timeout: float = 5.0) -> list[TrackedProcess]:
        """Terminate verified orphaned processes from previous runs and clear state."""
        with self._lock:
            entries = list(self._processes.values())

        if not entries:
            return []

        terminated: list[TrackedProcess] = []
        for entry in entries:
            if self.is_running(entry):
                logger.warning(
                    "Terminating orphan process %s (pid=%d, exe=%s).",
                    entry.name,
                    entry.pid,
                    entry.exe_name,
                )
                terminate_process_tree(entry.pid, timeout=timeout)
                terminated.append(entry)

        with self._lock:
            self._processes.clear()
            self._persist_locked()

        return terminated


__all__ = [
    "CREATE_TIME_TOLERANCE_SECONDS",
    "ProcessTracker",
    "TrackedProcess",
    "drain_stream",
    "terminate_process_tree",
]
