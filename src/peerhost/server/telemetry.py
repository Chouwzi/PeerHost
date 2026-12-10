"""Decoupled VPS host telemetry collector for the Admin Console.

Collects CPU %, RAM used/total, disk used/total on ``storage_dir``, Coordinator
process RSS, and server uptime using optional ``psutil`` with a zero-dependency
Linux ``/proc`` + :func:`shutil.disk_usage` fallback.

Security contract: **never** reads or exposes environment variables, process
``cmdline()`` arguments, open file paths, or secret configuration fields. Subsystem
metrics (session, snapshot, election, proxy, tunnel, world, recent events) are
injected strictly via optional plain callables (amendment #20).
"""

from __future__ import annotations

import importlib
import logging
import math
import shutil
import threading
import time
from collections import deque
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

logger = logging.getLogger(__name__)

DEFAULT_HISTORY_SIZE: int = 60
TelemetryBackend = Literal["psutil", "proc", "minimal"]

_SENSITIVE_KEY_TOKENS: tuple[str, ...] = (
    "secret",
    "password",
    "passwd",
    "api_key",
    "admin_key",
    "token",
    "cmdline",
    "environ",
    "env_vars",
    "private_key",
    "cookie",
    "authorization",
)


@dataclass(frozen=True, slots=True)
class SystemMetrics:
    """Point-in-time host and process resource measurements (no secrets or cmdline)."""

    server_time: str
    uptime_seconds: float
    cpu_percent: float
    ram_used_bytes: int
    ram_total_bytes: int
    ram_percent: float
    disk_used_bytes: int
    disk_total_bytes: int
    disk_percent: float
    process_rss_bytes: int
    backend: TelemetryBackend

    def to_dict(self) -> dict[str, Any]:
        """Serialize to JSON-compatible dictionary."""
        return {
            "server_time": self.server_time,
            "uptime_seconds": self.uptime_seconds,
            "cpu_percent": self.cpu_percent,
            "ram_used_bytes": self.ram_used_bytes,
            "ram_total_bytes": self.ram_total_bytes,
            "ram_percent": self.ram_percent,
            "disk_used_bytes": self.disk_used_bytes,
            "disk_total_bytes": self.disk_total_bytes,
            "disk_percent": self.disk_percent,
            "process_rss_bytes": self.process_rss_bytes,
            "backend": self.backend,
        }


@dataclass(frozen=True, slots=True)
class TelemetrySample:
    """Compact sparkline sample retained in the bounded in-memory history ring."""

    ts: str
    cpu_percent: float
    ram_percent: float
    disk_percent: float
    delta_saved_ratio: float

    def to_dict(self) -> dict[str, Any]:
        """Serialize to JSON-compatible dictionary matching ``TelemetryPoint``."""
        return {
            "ts": self.ts,
            "cpu_percent": self.cpu_percent,
            "ram_percent": self.ram_percent,
            "disk_percent": self.disk_percent,
            "delta_saved_ratio": self.delta_saved_ratio,
        }


def _clamp_percent(value: float) -> float:
    if not math.isfinite(value):
        return 0.0
    return round(min(100.0, max(0.0, value)), 2)


def _ratio_percent(used: int, total: int) -> float:
    if total <= 0:
        return 0.0
    return _clamp_percent((used / total) * 100.0)


def _is_sensitive_key(key: str) -> bool:
    folded = key.casefold()
    return any(tok in folded for tok in _SENSITIVE_KEY_TOKENS)


def _scrub_value(value: Any, *, depth: int = 0) -> Any:
    """Strip any accidentally supplied sensitive keys from injected callback payloads."""
    if depth > 6:
        return None
    if isinstance(value, Mapping):
        return {
            str(k): _scrub_value(v, depth=depth + 1)
            for k, v in value.items()
            if not _is_sensitive_key(str(k))
        }
    if isinstance(value, (list, tuple)):
        return [_scrub_value(item, depth=depth + 1) for item in value]
    if isinstance(value, (str, int, float, bool)) or value is None:
        if isinstance(value, float) and not math.isfinite(value):
            return 0.0
        return value
    return str(value)


def _read_proc_stat_totals(proc_stat_path: Path = Path("/proc/stat")) -> tuple[int, int] | None:
    """Return ``(idle_ticks, total_ticks)`` from Linux ``/proc/stat`` aggregate ``cpu`` row."""
    try:
        first_line = proc_stat_path.read_text(encoding="ascii", errors="replace").splitlines()[0]
    except (OSError, IndexError):
        return None
    parts = first_line.split()
    if len(parts) < 5 or parts[0] != "cpu":
        return None
    try:
        values = [int(tok) for tok in parts[1:]]
    except ValueError:
        return None
    idle = values[3] + (values[4] if len(values) > 4 else 0)
    total = sum(values)
    return idle, total


def _read_proc_meminfo(proc_meminfo_path: Path = Path("/proc/meminfo")) -> tuple[int, int] | None:
    """Return ``(used_bytes, total_bytes)`` from Linux ``/proc/meminfo``."""
    try:
        text = proc_meminfo_path.read_text(encoding="ascii", errors="replace")
    except OSError:
        return None
    fields: dict[str, int] = {}
    for line in text.splitlines():
        if ":" not in line:
            continue
        key, rest = line.split(":", 1)
        tokens = rest.strip().split()
        if not tokens:
            continue
        try:
            kib = int(tokens[0])
        except ValueError:
            continue
        fields[key.strip()] = max(0, kib) * 1024

    total = fields.get("MemTotal")
    if total is None or total <= 0:
        return None
    available = fields.get("MemAvailable")
    if available is None:
        available = fields.get("MemFree", 0) + fields.get("Buffers", 0) + fields.get("Cached", 0)
    used = max(0, min(total, total - available))
    return used, total


def _read_proc_self_rss(proc_status_path: Path = Path("/proc/self/status")) -> int | None:
    """Return current process resident set size (``VmRSS``) in bytes from ``/proc/self/status``."""
    try:
        text = proc_status_path.read_text(encoding="ascii", errors="replace")
    except OSError:
        return None
    for line in text.splitlines():
        if line.startswith("VmRSS:"):
            tokens = line.split()
            if len(tokens) >= 2:
                try:
                    return max(0, int(tokens[1])) * 1024
                except ValueError:
                    return None
    return None


def _read_disk_usage(storage_dir: Path) -> tuple[int, int]:
    """Return ``(used_bytes, total_bytes)`` for ``storage_dir`` (or nearest existing ancestor)."""
    candidate = storage_dir
    for _ in range(32):
        if candidate.exists():
            try:
                usage = shutil.disk_usage(candidate)
                return max(0, int(usage.used)), max(0, int(usage.total))
            except OSError:
                return 0, 0
        parent = candidate.parent
        if parent == candidate:
            break
        candidate = parent
    return 0, 0


def _load_psutil() -> Any | None:
    try:
        return importlib.import_module("psutil")
    except ImportError:
        return None


def _safe_int(value: Any, default: int = 0) -> int:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return default
    if isinstance(value, float) and not math.isfinite(value):
        return default
    return max(0, int(value))


class TelemetryCollector:
    """Collects host resource telemetry and optional decoupled subsystem snapshots."""

    def __init__(
        self,
        storage_dir: Path,
        *,
        get_session_stats: Callable[[], Mapping[str, Any]] | None = None,
        get_snapshot_stats: Callable[[], Mapping[str, Any]] | None = None,
        get_election_stats: Callable[[], Sequence[Mapping[str, Any]] | Mapping[str, Any]]
        | None = None,
        get_proxy_stats: Callable[[], Mapping[str, Any]] | None = None,
        get_tunnel_stats: Callable[[], Mapping[str, Any]] | None = None,
        get_world_stats: Callable[[], Mapping[str, Any]] | None = None,
        get_recent_events: Callable[[], Sequence[Mapping[str, Any]]] | None = None,
        start_monotonic: float | None = None,
        clock: Callable[[], float] | None = None,
        history_size: int = DEFAULT_HISTORY_SIZE,
        prefer_psutil: bool = True,
        proc_root: Path = Path("/proc"),
    ) -> None:
        if isinstance(history_size, bool) or not isinstance(history_size, int) or history_size < 1:
            raise ValueError("history_size must be a positive integer.")

        self._storage_dir = storage_dir
        self._get_session_stats = get_session_stats
        self._get_snapshot_stats = get_snapshot_stats
        self._get_election_stats = get_election_stats
        self._get_proxy_stats = get_proxy_stats
        self._get_tunnel_stats = get_tunnel_stats
        self._get_world_stats = get_world_stats
        self._get_recent_events = get_recent_events
        self._clock = clock if clock is not None else time.monotonic
        self._start_monotonic = (
            float(start_monotonic) if start_monotonic is not None else self._clock()
        )
        self._prefer_psutil = bool(prefer_psutil)
        self._proc_root = proc_root
        self._lock = threading.Lock()
        self._prev_cpu_totals: tuple[int, int] | None = None
        self._history: deque[TelemetrySample] = deque(maxlen=history_size)
        self._psutil: Any | None = _load_psutil() if self._prefer_psutil else None

    @property
    def storage_dir(self) -> Path:
        """Target storage directory monitored for disk usage."""
        return self._storage_dir

    def _compute_proc_cpu_percent_locked(self) -> tuple[float, bool]:
        current = _read_proc_stat_totals(self._proc_root / "stat")
        if current is None:
            return 0.0, False
        prev = self._prev_cpu_totals
        self._prev_cpu_totals = current
        if prev is None:
            return 0.0, True
        d_idle = current[0] - prev[0]
        d_total = current[1] - prev[1]
        if d_total <= 0:
            return 0.0, True
        busy = max(0, d_total - max(0, d_idle))
        return _clamp_percent((busy / d_total) * 100.0), True

    def collect_system(self) -> SystemMetrics:
        """Read safe CPU, RAM, disk, process RSS, and uptime metrics without env/cmdline access."""
        server_time = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
        uptime = round(max(0.0, self._clock() - self._start_monotonic), 3)
        disk_used, disk_total = _read_disk_usage(self._storage_dir)
        disk_percent = _ratio_percent(disk_used, disk_total)

        ps = self._psutil
        if ps is not None:
            try:
                cpu_pct = _clamp_percent(float(ps.cpu_percent(interval=None)))
                vm = ps.virtual_memory()
                ram_used = max(0, int(vm.used))
                ram_total = max(0, int(vm.total))
                ram_pct = _clamp_percent(float(vm.percent))
                proc = ps.Process()
                rss = max(0, int(proc.memory_info().rss))
                return SystemMetrics(
                    server_time=server_time,
                    uptime_seconds=uptime,
                    cpu_percent=cpu_pct,
                    ram_used_bytes=ram_used,
                    ram_total_bytes=ram_total,
                    ram_percent=ram_pct,
                    disk_used_bytes=disk_used,
                    disk_total_bytes=disk_total,
                    disk_percent=disk_percent,
                    process_rss_bytes=rss,
                    backend="psutil",
                )
            except Exception:
                logger.debug("psutil telemetry failed; falling back to /proc.", exc_info=True)

        with self._lock:
            cpu_pct, got_cpu = self._compute_proc_cpu_percent_locked()
        mem = _read_proc_meminfo(self._proc_root / "meminfo")
        rss_val = _read_proc_self_rss(self._proc_root / "self" / "status")

        ram_used, ram_total = mem if mem is not None else (0, 0)
        ram_pct = _ratio_percent(ram_used, ram_total)
        rss = rss_val if rss_val is not None else 0
        backend: TelemetryBackend = (
            "proc" if (got_cpu or mem is not None or rss_val is not None) else "minimal"
        )
        return SystemMetrics(
            server_time=server_time,
            uptime_seconds=uptime,
            cpu_percent=cpu_pct,
            ram_used_bytes=ram_used,
            ram_total_bytes=ram_total,
            ram_percent=ram_pct,
            disk_used_bytes=disk_used,
            disk_total_bytes=disk_total,
            disk_percent=disk_percent,
            process_rss_bytes=rss,
            backend=backend,
        )

    @staticmethod
    def _invoke_mapping_cb(
        name: str,
        callback: Callable[[], Mapping[str, Any]] | None,
    ) -> dict[str, Any]:
        if callback is None:
            return {}
        try:
            raw = callback()
        except Exception:
            logger.debug("Telemetry callback %s failed.", name, exc_info=True)
            return {}
        if not isinstance(raw, Mapping):
            return {}
        scrubbed = _scrub_value(raw)
        return scrubbed if isinstance(scrubbed, dict) else {}

    @staticmethod
    def _invoke_list_cb(
        name: str,
        callback: Callable[[], Sequence[Mapping[str, Any]]] | None,
    ) -> list[dict[str, Any]]:
        if callback is None:
            return []
        try:
            raw = callback()
        except Exception:
            logger.debug("Telemetry callback %s failed.", name, exc_info=True)
            return []
        if not isinstance(raw, Sequence) or isinstance(raw, (str, bytes)):
            return []
        out: list[dict[str, Any]] = []
        for item in raw:
            if isinstance(item, Mapping):
                scrubbed = _scrub_value(item)
                if isinstance(scrubbed, dict):
                    out.append(scrubbed)
        return out

    def _invoke_election_cb(self) -> tuple[list[dict[str, Any]], dict[str, Any]]:
        if self._get_election_stats is None:
            return [], {}
        try:
            raw = self._get_election_stats()
        except Exception:
            logger.debug("Telemetry callback election failed.", exc_info=True)
            return [], {}
        if isinstance(raw, Mapping):
            scrubbed = _scrub_value(raw)
            if isinstance(scrubbed, dict):
                candidates = scrubbed.get("candidates")
                if isinstance(candidates, list):
                    return [c for c in candidates if isinstance(c, dict)], scrubbed
                return [], scrubbed
            return [], {}
        if isinstance(raw, Sequence) and not isinstance(raw, (str, bytes)):
            items: list[dict[str, Any]] = []
            for entry in raw:
                if isinstance(entry, Mapping):
                    scrubbed_entry = _scrub_value(entry)
                    if isinstance(scrubbed_entry, dict):
                        items.append(scrubbed_entry)
            return items, {"candidates": items}
        return [], {}

    def collect(self, *, record_history: bool = True) -> dict[str, Any]:
        """Collect combined VPS resource metrics and scrubbed subsystem stats."""
        sys_metrics = self.collect_system()
        session = self._invoke_mapping_cb("session", self._get_session_stats)
        snapshots = self._invoke_mapping_cb("snapshot", self._get_snapshot_stats)
        standby_list, election = self._invoke_election_cb()
        proxy = self._invoke_mapping_cb("proxy", self._get_proxy_stats)
        tunnel = self._invoke_mapping_cb("tunnel", self._get_tunnel_stats)
        world = self._invoke_mapping_cb("world", self._get_world_stats)
        recent_events = self._invoke_list_cb("recent_events", self._get_recent_events)

        delta_saved_bytes = _safe_int(
            snapshots.get("total_saved_bytes", snapshots.get("delta_saved_bytes", 0))
        )
        delta_raw_bytes = _safe_int(
            snapshots.get("total_raw_equivalent_bytes", snapshots.get("delta_raw_bytes", 0))
        )
        if delta_raw_bytes > 0:
            delta_saved_ratio = round(
                min(1.0, max(0.0, delta_saved_bytes / delta_raw_bytes)), 4
            )
        else:
            delta_saved_ratio = 0.0

        sample = TelemetrySample(
            ts=sys_metrics.server_time,
            cpu_percent=sys_metrics.cpu_percent,
            ram_percent=sys_metrics.ram_percent,
            disk_percent=sys_metrics.disk_percent,
            delta_saved_ratio=delta_saved_ratio,
        )
        with self._lock:
            if record_history:
                self._history.append(sample)
            history = [pt.to_dict() for pt in self._history]

        return {
            **sys_metrics.to_dict(),
            "world_bytes": _safe_int(world.get("world_bytes", 0)),
            "world_files": _safe_int(world.get("world_files", 0)),
            "max_world_bytes": world.get("max_world_bytes"),
            "max_world_files": world.get("max_world_files"),
            "blob_count": _safe_int(snapshots.get("blob_count", 0)),
            "blob_bytes": _safe_int(snapshots.get("blob_bytes", 0)),
            "orphan_blob_bytes": _safe_int(snapshots.get("orphan_blob_bytes", 0)),
            "latest_rev": _safe_int(snapshots.get("head_rev", snapshots.get("latest_rev", 0))),
            "delta_saved_bytes": delta_saved_bytes,
            "delta_raw_bytes": delta_raw_bytes,
            "delta_saved_ratio": delta_saved_ratio,
            "online_players": _safe_int(proxy.get("online_players", 0)),
            "proxy_enabled": bool(proxy.get("enabled", False)),
            "session": session,
            "snapshots": snapshots,
            "standby": standby_list,
            "election": election,
            "proxy": proxy,
            "tunnel": tunnel,
            "recent_events": recent_events,
            "history": history,
        }

    def get_history(self) -> list[dict[str, Any]]:
        """Return a snapshot copy of the bounded sparkline telemetry history."""
        with self._lock:
            return [pt.to_dict() for pt in self._history]


__all__ = [
    "DEFAULT_HISTORY_SIZE",
    "SystemMetrics",
    "TelemetryBackend",
    "TelemetryCollector",
    "TelemetrySample",
]
