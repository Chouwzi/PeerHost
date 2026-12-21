"""Deterministic, anti-spoofing Standby election for automatic Host failover.

Ranks connected Peers using weighted freshness, server-measured WebSocket RTT,
upload bandwidth, RAM headroom, and stability, with ascending ``host_id``
tie-breaking.

Anti-spoofing invariants:
- Peers may only update self-reported capability metrics for their own
  authenticated ``host_id``.
- ``rtt_ms`` is mutated strictly server-side via :meth:`StandbyElection.record_rtt`
  (derived from Coordinator WebSocket ping/pong round-trip timestamps).
- ``last_synced_rev`` is mutated strictly server-side via
  :meth:`StandbyElection.record_synced_rev`.
- Crash cooldowns are retained across disconnect/reconnect cycles so flapping
  peers cannot evade cooldown by reconnecting.
"""

from __future__ import annotations

import math
import threading
import time
from collections.abc import Callable, Collection
from dataclasses import dataclass
from typing import Any, Literal

from peerhost.shared.paths import validate_safe_identifier
from peerhost.shared.protocol import PeerMetricsReport, PeerRankEntry, PeerRankRole

StandbyMode = Literal["off", "warm", "hot_paper"]

DEFAULT_MIN_RAM_MB: int = 2048
DEFAULT_MIN_DISK_MB: int = 1024
DEFAULT_DYNAMIC_DISK_FLOOR_MB: int = 2048
DEFAULT_WORLD_DISK_MULTIPLIER: float = 1.5
DEFAULT_MAX_SYNC_STANDBYS: int = 2
DEFAULT_INCUMBENCY_HYSTERESIS_BONUS: float = 0.08
DEFAULT_INCUMBENCY_DWELL_SECONDS: float = 900.0
DEFAULT_COOLDOWN_SECONDS: float = 60.0
DEFAULT_UNMEASURED_RTT_MS: float = 500.0

_VALID_STANDBY_MODES: frozenset[str] = frozenset({"off", "warm", "hot_paper"})
_MAX_CACHED_AUX_ENTRIES: int = 4096

_WEIGHT_FRESHNESS: float = 0.35
_WEIGHT_RTT: float = 0.20
_WEIGHT_UPLOAD: float = 0.20
_WEIGHT_RAM: float = 0.15
_WEIGHT_STABILITY: float = 0.10

_MAX_REV_LAG: float = 10.0
_MAX_RTT_MS: float = 500.0
_MAX_UPLOAD_MBPS: float = 100.0
_RAM_HEADROOM_SCALE_MB: float = 6144.0
_STABILITY_UPTIME_SCALE_SECONDS: float = 3600.0
_MAX_CRASH_PENALTY_EXPONENT: int = 5


def _validate_non_negative_int(value: Any, *, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise ValueError(f"Invalid {name}: must be a non-negative integer.")
    return value


def _validate_finite_non_negative(value: Any, *, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"Invalid {name}: must be a finite non-negative number.")
    try:
        as_float = float(value)
    except OverflowError as exc:
        raise ValueError(f"Invalid {name}: must be a finite non-negative number.") from exc
    if not math.isfinite(as_float) or as_float < 0.0:
        raise ValueError(f"Invalid {name}: must be a finite non-negative number.")
    return as_float


def _validate_standby_mode(value: Any) -> StandbyMode:
    if not isinstance(value, str) or value not in _VALID_STANDBY_MODES:
        raise ValueError(
            f"Invalid standby_mode {value!r}; expected 'off', 'warm', or 'hot_paper'."
        )
    return value  # type: ignore[return-value]


def compute_stability(uptime_seconds: float, crash_count_recent: int) -> float:
    """Compute a normalized ``[0.0, 1.0]`` peer stability score from uptime and crashes."""
    uptime = _validate_finite_non_negative(uptime_seconds, name="uptime_seconds")
    crashes = _validate_non_negative_int(crash_count_recent, name="crash_count_recent")
    uptime_factor = min(uptime / _STABILITY_UPTIME_SCALE_SECONDS, 1.0)
    crash_factor = 0.5 ** min(crashes, _MAX_CRASH_PENALTY_EXPONENT)
    return max(0.0, min(1.0, uptime_factor * crash_factor))


def score_candidate(
    snapshot_rev: int,
    head_rev: int,
    rtt_ms: float,
    upload_mbps: float,
    free_ram_mb: int,
    stability: float,
    *,
    min_ram_mb: int = DEFAULT_MIN_RAM_MB,
) -> float:
    """Compute a deterministic ``[0.0, 1.0]`` Standby election score.

    Weights:
    ``0.35 * freshness + 0.20 * rtt + 0.20 * upload_mbps + 0.15 * ram_headroom + 0.10 * stability``.

    Raises:
        ValueError: If any argument is boolean, negative, ``NaN``, or ``Inf``.
    """
    rev = _validate_non_negative_int(snapshot_rev, name="snapshot_rev")
    head = _validate_non_negative_int(head_rev, name="head_rev")
    rtt = _validate_finite_non_negative(rtt_ms, name="rtt_ms")
    upload = _validate_finite_non_negative(upload_mbps, name="upload_mbps")
    ram = _validate_non_negative_int(free_ram_mb, name="free_ram_mb")
    stab = _validate_finite_non_negative(stability, name="stability")
    ram_floor = _validate_non_negative_int(min_ram_mb, name="min_ram_mb")

    rev_lag = min(max(head - rev, 0), int(_MAX_REV_LAG))
    freshness = 1.0 if head <= 0 else max(0.0, 1.0 - rev_lag / _MAX_REV_LAG)
    rtt_score = max(0.0, 1.0 - min(rtt, _MAX_RTT_MS) / _MAX_RTT_MS)
    upload_score = min(upload, _MAX_UPLOAD_MBPS) / _MAX_UPLOAD_MBPS
    ram_surplus = min(max(ram - ram_floor, 0), int(_RAM_HEADROOM_SCALE_MB))
    ram_headroom = ram_surplus / _RAM_HEADROOM_SCALE_MB
    stability_score = min(stab, 1.0)

    raw_score = (
        _WEIGHT_FRESHNESS * freshness
        + _WEIGHT_RTT * rtt_score
        + _WEIGHT_UPLOAD * upload_score
        + _WEIGHT_RAM * ram_headroom
        + _WEIGHT_STABILITY * stability_score
    )
    return round(max(0.0, min(1.0, raw_score)), 9)


@dataclass(slots=True)
class _PeerState:
    host_id: str
    opt_in_host: bool = True
    java_ready: bool = False
    ram_free_mb: int = 0
    ram_total_mb: int = 0
    disk_free_mb: int = 0
    local_world_mb: int = 0
    upload_mbps: float = 0.0
    uptime_seconds: float = 0.0
    crash_count_recent: int = 0
    standby_mode: StandbyMode = "off"
    rtt_ms: float | None = None
    last_synced_rev: int = 0


class StandbyElection:
    """Thread-safe deterministic Standby ranker with strict anti-spoofing boundaries."""

    def __init__(
        self,
        *,
        min_ram_mb: int = DEFAULT_MIN_RAM_MB,
        min_disk_mb: int = DEFAULT_MIN_DISK_MB,
        default_cooldown_seconds: float = DEFAULT_COOLDOWN_SECONDS,
        default_rtt_ms: float = DEFAULT_UNMEASURED_RTT_MS,
        max_sync_standbys: int = DEFAULT_MAX_SYNC_STANDBYS,
        incumbency_bonus: float = DEFAULT_INCUMBENCY_HYSTERESIS_BONUS,
        incumbency_dwell_seconds: float = DEFAULT_INCUMBENCY_DWELL_SECONDS,
        clock: Callable[[], float] | None = None,
    ) -> None:
        self._min_ram_mb = _validate_non_negative_int(min_ram_mb, name="min_ram_mb")
        self._min_disk_mb = _validate_non_negative_int(min_disk_mb, name="min_disk_mb")
        self._default_cooldown_seconds = _validate_finite_non_negative(
            default_cooldown_seconds, name="default_cooldown_seconds"
        )
        self._default_rtt_ms = _validate_finite_non_negative(default_rtt_ms, name="default_rtt_ms")
        validated_k = _validate_non_negative_int(max_sync_standbys, name="max_sync_standbys")
        if validated_k < 1:
            raise ValueError("Invalid max_sync_standbys: must be at least 1.")
        self._max_sync_standbys = validated_k
        self._incumbency_bonus = _validate_finite_non_negative(
            incumbency_bonus, name="incumbency_bonus"
        )
        self._incumbency_dwell_seconds = _validate_finite_non_negative(
            incumbency_dwell_seconds, name="incumbency_dwell_seconds"
        )
        self._clock = clock if clock is not None else time.monotonic
        self._lock = threading.Lock()
        self._peers: dict[str, _PeerState] = {}
        self._cooldowns: dict[str, float] = {}
        self._synced_revs: dict[str, int] = {}
        self._pending_rtts: dict[str, float] = {}
        self._world_bytes: int = 0
        self._sync_lease_holders: dict[str, float] = {}

    @property
    def min_ram_mb(self) -> int:
        """Minimum free RAM in MiB required for Standby eligibility."""
        return self._min_ram_mb

    @property
    def min_disk_mb(self) -> int:
        """Minimum free disk space in MiB required for Standby eligibility."""
        return self._min_disk_mb

    @property
    def max_sync_standbys(self) -> int:
        """Maximum number of eligible non-active Standbys granted a ``sync_lease``."""
        return self._max_sync_standbys

    @property
    def world_bytes(self) -> int:
        """Latest known committed world size in bytes used for dynamic disk eligibility."""
        with self._lock:
            return self._world_bytes

    def set_world_bytes(self, world_bytes: int) -> None:
        """Update the latest committed head snapshot ``total_raw_bytes`` for disk checks."""
        validated = _validate_non_negative_int(world_bytes, name="world_bytes")
        with self._lock:
            self._world_bytes = validated

    def _get_or_create_locked(self, safe_id: str) -> _PeerState:
        peer = self._peers.get(safe_id)
        if peer is None:
            peer = _PeerState(
                host_id=safe_id,
                rtt_ms=self._pending_rtts.pop(safe_id, None),
                last_synced_rev=self._synced_revs.get(safe_id, 0),
            )
            self._peers[safe_id] = peer
        return peer

    @staticmethod
    def _trim_dict(mapping: dict[str, Any]) -> None:
        while len(mapping) > _MAX_CACHED_AUX_ENTRIES:
            oldest_key = next(iter(mapping))
            mapping.pop(oldest_key, None)

    def register_peer(
        self,
        host_id: str,
        *,
        opt_in_host: bool = True,
        java_ready: bool = False,
        standby_mode: StandbyMode = "off",
    ) -> None:
        """Register or refresh a connected peer while preserving server-side rev/cooldown."""
        safe_id = validate_safe_identifier(host_id, name="host_id")
        if not isinstance(opt_in_host, bool):
            raise ValueError("Invalid opt_in_host: must be a boolean.")
        if not isinstance(java_ready, bool):
            raise ValueError("Invalid java_ready: must be a boolean.")
        mode = _validate_standby_mode(standby_mode)

        with self._lock:
            peer = self._get_or_create_locked(safe_id)
            peer.opt_in_host = opt_in_host
            peer.java_ready = java_ready
            peer.standby_mode = mode

    def remove_peer(self, host_id: str) -> None:
        """Remove a disconnected peer from ranking while keeping any active crash cooldown."""
        if not isinstance(host_id, str) or not host_id:
            return
        with self._lock:
            self._peers.pop(host_id, None)
            self._pending_rtts.pop(host_id, None)
            self._sync_lease_holders.pop(host_id, None)

    def update_peer_metrics(
        self,
        authenticated_host_id: str,
        report: PeerMetricsReport | None = None,
        *,
        target_host_id: str | None = None,
        opt_in_host: bool | None = None,
        java_ready: bool | None = None,
        free_ram_mb: int | None = None,
        ram_total_mb: int | None = None,
        free_disk_mb: int | None = None,
        local_world_mb: int | None = None,
        upload_mbps: float | None = None,
        uptime_seconds: float | None = None,
        crash_count_recent: int | None = None,
        standby_mode: StandbyMode | None = None,
    ) -> None:
        """Update self-reported metrics strictly for ``authenticated_host_id``.

        Server-measured ``rtt_ms`` and ``last_synced_rev`` cannot be supplied here.

        Raises:
            PermissionError: If ``target_host_id`` does not match ``authenticated_host_id``.
            ValueError: If any metric is boolean-numeric, negative, ``NaN``, or ``Inf``.
        """
        safe_id = validate_safe_identifier(authenticated_host_id, name="host_id")
        if target_host_id is not None:
            safe_target = validate_safe_identifier(target_host_id, name="target_host_id")
            if safe_target != safe_id:
                raise PermissionError(
                    f"Peer {safe_id!r} cannot update metrics for another peer {safe_target!r}."
                )

        if report is not None and not isinstance(report, PeerMetricsReport):
            raise ValueError("report must be a PeerMetricsReport instance.")
        if opt_in_host is not None and not isinstance(opt_in_host, bool):
            raise ValueError("Invalid opt_in_host: must be a boolean.")
        if java_ready is not None and not isinstance(java_ready, bool):
            raise ValueError("Invalid java_ready: must be a boolean.")

        validated_free_ram = (
            _validate_non_negative_int(free_ram_mb, name="free_ram_mb")
            if free_ram_mb is not None
            else None
        )
        validated_total_ram = (
            _validate_non_negative_int(ram_total_mb, name="ram_total_mb")
            if ram_total_mb is not None
            else None
        )
        validated_free_disk = (
            _validate_non_negative_int(free_disk_mb, name="free_disk_mb")
            if free_disk_mb is not None
            else None
        )
        validated_local_world = (
            _validate_non_negative_int(local_world_mb, name="local_world_mb")
            if local_world_mb is not None
            else None
        )
        validated_upload = (
            _validate_finite_non_negative(upload_mbps, name="upload_mbps")
            if upload_mbps is not None
            else None
        )
        validated_uptime = (
            _validate_finite_non_negative(uptime_seconds, name="uptime_seconds")
            if uptime_seconds is not None
            else None
        )
        validated_crashes = (
            _validate_non_negative_int(crash_count_recent, name="crash_count_recent")
            if crash_count_recent is not None
            else None
        )
        validated_mode = _validate_standby_mode(standby_mode) if standby_mode is not None else None

        with self._lock:
            peer = self._get_or_create_locked(safe_id)
            if report is not None:
                peer.opt_in_host = report.opt_in_host
                peer.java_ready = report.java_ready
                peer.ram_free_mb = _validate_non_negative_int(
                    report.ram_free_mb, name="ram_free_mb"
                )
                peer.ram_total_mb = _validate_non_negative_int(
                    report.ram_total_mb, name="ram_total_mb"
                )
                peer.disk_free_mb = _validate_non_negative_int(
                    report.disk_free_mb, name="disk_free_mb"
                )
                peer.local_world_mb = _validate_non_negative_int(
                    report.local_world_mb, name="local_world_mb"
                )
                peer.upload_mbps = _validate_finite_non_negative(
                    report.upload_mbps, name="upload_mbps"
                )
                peer.uptime_seconds = _validate_finite_non_negative(
                    report.uptime_seconds, name="uptime_seconds"
                )
                peer.crash_count_recent = _validate_non_negative_int(
                    report.crash_count_recent, name="crash_count_recent"
                )

            if opt_in_host is not None:
                peer.opt_in_host = opt_in_host
            if java_ready is not None:
                peer.java_ready = java_ready
            if validated_free_ram is not None:
                peer.ram_free_mb = validated_free_ram
            if validated_total_ram is not None:
                peer.ram_total_mb = validated_total_ram
            if validated_free_disk is not None:
                peer.disk_free_mb = validated_free_disk
            if validated_local_world is not None:
                peer.local_world_mb = validated_local_world
            if validated_upload is not None:
                peer.upload_mbps = validated_upload
            if validated_uptime is not None:
                peer.uptime_seconds = validated_uptime
            if validated_crashes is not None:
                peer.crash_count_recent = validated_crashes
            if validated_mode is not None:
                peer.standby_mode = validated_mode

    def record_rtt(self, host_id: str, rtt_ms: float) -> None:
        """Record a server-measured WebSocket ping/pong RTT in milliseconds."""
        safe_id = validate_safe_identifier(host_id, name="host_id")
        validated_rtt = _validate_finite_non_negative(rtt_ms, name="rtt_ms")
        with self._lock:
            peer = self._peers.get(safe_id)
            if peer is not None:
                peer.rtt_ms = validated_rtt
            else:
                self._pending_rtts[safe_id] = validated_rtt
                self._trim_dict(self._pending_rtts)

    def _trim_synced_revs_locked(self) -> None:
        if len(self._synced_revs) <= _MAX_CACHED_AUX_ENTRIES:
            return
        # Prioritize evicting disconnected cache entries before any currently connected peer.
        for key in list(self._synced_revs):
            if len(self._synced_revs) <= _MAX_CACHED_AUX_ENTRIES:
                return
            if key not in self._peers:
                self._synced_revs.pop(key, None)
        self._trim_dict(self._synced_revs)

    def is_tracked_peer(self, host_id: str) -> bool:
        """Return ``True`` if ``host_id`` is currently registered in active election peers."""
        if not isinstance(host_id, str) or not host_id:
            return False
        with self._lock:
            return host_id in self._peers

    def record_synced_rev(
        self,
        host_id: str,
        rev: int,
        *,
        known_peer_ids: Collection[str] | None = None,
    ) -> None:
        """Record a server-verified snapshot revision synced by ``host_id`` monotonically.

        To prevent cache eviction attacks via synthetic peer identifiers (CR-S-05),
        only peers currently tracked in ``self._peers`` or explicitly listed in
        ``known_peer_ids`` are inserted into ``_synced_revs``.
        """
        safe_id = validate_safe_identifier(host_id, name="host_id")
        validated_rev = _validate_non_negative_int(rev, name="rev")
        with self._lock:
            peer = self._peers.get(safe_id)
            if peer is None and (known_peer_ids is None or safe_id not in known_peer_ids):
                return
            prev = self._synced_revs.pop(safe_id, 0)
            if peer is not None and peer.last_synced_rev > prev:
                prev = peer.last_synced_rev
            effective_rev = max(prev, validated_rev)
            self._synced_revs[safe_id] = effective_rev
            self._trim_synced_revs_locked()
            if peer is not None:
                peer.last_synced_rev = effective_rev

    def record_cooldown(
        self,
        host_id: str,
        seconds: float | None = None,
        *,
        now: float | None = None,
    ) -> float:
        """Place ``host_id`` into crash/failover cooldown and return monotonic expiry time."""
        safe_id = validate_safe_identifier(host_id, name="host_id")
        duration = (
            self._default_cooldown_seconds
            if seconds is None
            else _validate_finite_non_negative(seconds, name="seconds")
        )
        current_now = (
            self._clock()
            if now is None
            else _validate_finite_non_negative(now, name="now")
        )
        until = current_now + duration
        with self._lock:
            existing = self._cooldowns.get(safe_id, 0.0)
            effective = max(existing, until)
            self._cooldowns[safe_id] = effective
            if len(self._cooldowns) > _MAX_CACHED_AUX_ENTRIES:
                expired = [key for key, ts in self._cooldowns.items() if ts <= current_now]
                for key in expired:
                    self._cooldowns.pop(key, None)
                self._trim_dict(self._cooldowns)
            return effective

    def clear_cooldown(self, host_id: str) -> None:
        """Remove any active crash/failover cooldown for ``host_id``."""
        if not isinstance(host_id, str) or not host_id:
            return
        with self._lock:
            self._cooldowns.pop(host_id, None)

    def get_peer_standby_mode(self, host_id: str) -> StandbyMode:
        """Return the reported standby mode for ``host_id`` (``'off'`` if unknown)."""
        with self._lock:
            peer = self._peers.get(host_id)
            return peer.standby_mode if peer is not None else "off"

    def peer_ids(self) -> list[str]:
        """Return currently tracked ``host_id`` values in ascending order."""
        with self._lock:
            return sorted(self._peers)

    def _ineligibility_reason(
        self,
        peer: _PeerState,
        cooldown_remaining: float,
        *,
        world_bytes: int = 0,
    ) -> str | None:
        if not peer.opt_in_host:
            return "opt_out"
        if not peer.java_ready:
            return "java_not_ready"
        if peer.ram_free_mb < self._min_ram_mb:
            return "insufficient_ram"
        if world_bytes > 0:
            floor_mb = max(self._min_disk_mb, DEFAULT_DYNAMIC_DISK_FLOOR_MB)
            world_mb = world_bytes / (1024.0 * 1024.0)
            required_total_mb = math.ceil(world_mb * DEFAULT_WORLD_DISK_MULTIPLIER) + floor_mb
            if (
                peer.disk_free_mb < floor_mb
                or (peer.disk_free_mb + peer.local_world_mb) < required_total_mb
            ):
                return "insufficient_disk"
        elif peer.disk_free_mb < self._min_disk_mb:
            return "insufficient_disk"
        if cooldown_remaining > 0.0:
            return "cooldown"
        return None

    def _assign_sync_leases_locked(
        self,
        eligible_rows: list[tuple[float, str, float, int, float, int, int, float]],
        current_now: float,
    ) -> set[str]:
        """Assign Top-K ``sync_lease`` permits with dwell and hysteresis without mutating scores."""
        # Re-check membership under lock so a peer removed mid-rank is never resurrected.
        live_rows = [row for row in eligible_rows if row[1] in self._peers]
        eligible_scores = {row[1]: row[0] for row in live_rows}
        # Drop any incumbent no longer eligible (disconnected, active, or failed checks).
        active_incumbents: dict[str, float] = {
            hid: ts for hid, ts in self._sync_lease_holders.items() if hid in eligible_scores
        }

        selected: set[str] = set()
        # 1) Retain incumbents still within their minimum dwell window (default 900s).
        if self._incumbency_dwell_seconds > 0.0 and active_incumbents:
            dwell_candidates = [
                (eligible_scores[hid], hid)
                for hid, granted_at in active_incumbents.items()
                if 0.0 <= (current_now - granted_at) < self._incumbency_dwell_seconds
            ]
            dwell_candidates.sort(key=lambda item: (-item[0], item[1]))
            for _, hid in dwell_candidates[: self._max_sync_standbys]:
                selected.add(hid)

        # 2) Fill remaining slots using incumbency hysteresis (+0.08) for retention ranking.
        remaining_slots = self._max_sync_standbys - len(selected)
        if remaining_slots > 0:
            retention_candidates: list[tuple[float, float, str]] = []
            for row in live_rows:
                score = row[0]
                hid = row[1]
                if hid in selected:
                    continue
                bonus = self._incumbency_bonus if hid in active_incumbents else 0.0
                retention_candidates.append((score + bonus, score, hid))
            retention_candidates.sort(key=lambda item: (-item[0], -item[1], item[2]))
            for _, _, hid in retention_candidates[:remaining_slots]:
                selected.add(hid)

        self._sync_lease_holders = {
            hid: active_incumbents.get(hid, current_now) for hid in selected
        }
        return selected

    def rank(
        self,
        active_host_id: str | None,
        head_rev: int,
        *,
        now: float | None = None,
    ) -> list[PeerRankEntry]:
        """Rank all connected peers deterministically with ascending ``host_id`` tie-breaks.

        Role assignment uses the frozen :data:`PeerRankRole` literals from
        ``peerhost.shared.protocol``:
        - ``"active"`` for ``active_host_id`` (placed at rank ``#1`` when connected)
        - ``"standby"`` for the highest-scoring eligible non-active peer (``#2``)
        - ``"fallback"`` for the second-highest eligible non-active peer (``#3``)
        - ``"candidate"`` for remaining eligible non-active peers
        - ``"ineligible"`` for peers failing eligibility checks or in cooldown

        ``sync_lease`` is granted to the active Host and at most ``max_sync_standbys``
        eligible non-active peers using incumbency dwell & hysteresis strictly on lease
        retention so ``PeerRankEntry.score`` remains the exact weighted breakdown sum.
        """
        validated_head = _validate_non_negative_int(head_rev, name="head_rev")
        current_now = (
            self._clock()
            if now is None
            else _validate_finite_non_negative(now, name="now")
        )

        with self._lock:
            world_bytes = self._world_bytes
            snapshots = [
                (
                    peer.host_id,
                    peer.opt_in_host,
                    peer.java_ready,
                    peer.ram_free_mb,
                    peer.disk_free_mb,
                    peer.local_world_mb,
                    peer.upload_mbps,
                    peer.uptime_seconds,
                    peer.crash_count_recent,
                    self._default_rtt_ms if peer.rtt_ms is None else peer.rtt_ms,
                    peer.last_synced_rev,
                    max(0.0, self._cooldowns.get(peer.host_id, 0.0) - current_now),
                )
                for peer in self._peers.values()
            ]

        active_row: tuple[float, str, float, int, float, int, int, float] | None = None
        eligible_rows: list[tuple[float, str, float, int, float, int, int, float]] = []
        ineligible_rows: list[tuple[float, str, float, int, float, int, int, float, str]] = []

        for (
            host_id,
            opt_in,
            java_ready,
            ram_free_mb,
            disk_free_mb,
            local_world_mb,
            upload_mbps,
            uptime_seconds,
            crash_count_recent,
            effective_rtt,
            last_synced_rev,
            cooldown_rem,
        ) in snapshots:
            stability = compute_stability(uptime_seconds, crash_count_recent)
            score = score_candidate(
                last_synced_rev,
                validated_head,
                effective_rtt,
                upload_mbps,
                ram_free_mb,
                stability,
                min_ram_mb=self._min_ram_mb,
            )
            if active_host_id is not None and host_id == active_host_id:
                active_row = (
                    score,
                    host_id,
                    effective_rtt,
                    last_synced_rev,
                    upload_mbps,
                    ram_free_mb,
                    disk_free_mb,
                    cooldown_rem,
                )
                continue

            peer_view = _PeerState(
                host_id=host_id,
                opt_in_host=opt_in,
                java_ready=java_ready,
                ram_free_mb=ram_free_mb,
                disk_free_mb=disk_free_mb,
                local_world_mb=local_world_mb,
            )
            reason = self._ineligibility_reason(
                peer_view, cooldown_rem, world_bytes=world_bytes
            )
            if reason is None:
                eligible_rows.append(
                    (
                        score,
                        host_id,
                        effective_rtt,
                        last_synced_rev,
                        upload_mbps,
                        ram_free_mb,
                        disk_free_mb,
                        cooldown_rem,
                    )
                )
            else:
                ineligible_rows.append(
                    (
                        score,
                        host_id,
                        effective_rtt,
                        last_synced_rev,
                        upload_mbps,
                        ram_free_mb,
                        disk_free_mb,
                        cooldown_rem,
                        reason,
                    )
                )

        eligible_rows.sort(key=lambda item: (-item[0], item[1]))
        ineligible_rows.sort(key=lambda item: (-item[0], item[1]))

        with self._lock:
            leased_ids = self._assign_sync_leases_locked(eligible_rows, current_now)

        ranked: list[PeerRankEntry] = []
        next_rank = 1

        if active_row is not None:
            (
                score,
                host_id,
                effective_rtt,
                last_synced_rev,
                upload_mbps,
                ram_free_mb,
                disk_free_mb,
                cooldown_rem,
            ) = active_row
            ranked.append(
                PeerRankEntry(
                    host_id=host_id,
                    rank=next_rank,
                    role="active",
                    eligible=True,
                    ineligible_reason=None,
                    score=score,
                    rtt_ms=round(effective_rtt, 3),
                    last_synced_rev=last_synced_rev,
                    upload_mbps=upload_mbps,
                    ram_free_mb=ram_free_mb,
                    disk_free_mb=disk_free_mb,
                    cooldown_remaining_seconds=round(cooldown_rem, 3),
                    sync_lease=True,
                )
            )
            next_rank += 1

        for idx, row in enumerate(eligible_rows):
            (
                score,
                host_id,
                effective_rtt,
                last_synced_rev,
                upload_mbps,
                ram_free_mb,
                disk_free_mb,
                cooldown_rem,
            ) = row
            role: PeerRankRole
            if idx == 0:
                role = "standby"
            elif idx == 1:
                role = "fallback"
            else:
                role = "candidate"
            ranked.append(
                PeerRankEntry(
                    host_id=host_id,
                    rank=next_rank,
                    role=role,
                    eligible=True,
                    ineligible_reason=None,
                    score=score,
                    rtt_ms=round(effective_rtt, 3),
                    last_synced_rev=last_synced_rev,
                    upload_mbps=upload_mbps,
                    ram_free_mb=ram_free_mb,
                    disk_free_mb=disk_free_mb,
                    cooldown_remaining_seconds=round(cooldown_rem, 3),
                    sync_lease=host_id in leased_ids,
                )
            )
            next_rank += 1

        for inelig in ineligible_rows:
            (
                score,
                host_id,
                effective_rtt,
                last_synced_rev,
                upload_mbps,
                ram_free_mb,
                disk_free_mb,
                cooldown_rem,
                reason,
            ) = inelig
            ranked.append(
                PeerRankEntry(
                    host_id=host_id,
                    rank=next_rank,
                    role="ineligible",
                    eligible=False,
                    ineligible_reason=reason,
                    score=score,
                    rtt_ms=round(effective_rtt, 3),
                    last_synced_rev=last_synced_rev,
                    upload_mbps=upload_mbps,
                    ram_free_mb=ram_free_mb,
                    disk_free_mb=disk_free_mb,
                    cooldown_remaining_seconds=round(cooldown_rem, 3),
                    sync_lease=False,
                )
            )
            next_rank += 1

        return ranked

    def designated_standby(
        self,
        active_host_id: str | None,
        head_rev: int,
        *,
        now: float | None = None,
    ) -> str | None:
        """Return the ``host_id`` assigned role ``'standby'`` (``#2``), or ``None``."""
        for entry in self.rank(active_host_id, head_rev, now=now):
            if entry.role == "standby":
                return entry.host_id
        return None

    def designated_fallback(
        self,
        active_host_id: str | None,
        head_rev: int,
        *,
        now: float | None = None,
    ) -> str | None:
        """Return the ``host_id`` assigned role ``'fallback'`` (``#3``), or ``None``."""
        for entry in self.rank(active_host_id, head_rev, now=now):
            if entry.role == "fallback":
                return entry.host_id
        return None


__all__ = [
    "DEFAULT_COOLDOWN_SECONDS",
    "DEFAULT_DYNAMIC_DISK_FLOOR_MB",
    "DEFAULT_INCUMBENCY_DWELL_SECONDS",
    "DEFAULT_INCUMBENCY_HYSTERESIS_BONUS",
    "DEFAULT_MAX_SYNC_STANDBYS",
    "DEFAULT_MIN_DISK_MB",
    "DEFAULT_MIN_RAM_MB",
    "DEFAULT_UNMEASURED_RTT_MS",
    "DEFAULT_WORLD_DISK_MULTIPLIER",
    "StandbyElection",
    "StandbyMode",
    "compute_stability",
    "score_candidate",
]
