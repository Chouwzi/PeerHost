"""Pure-Python bounded Minecraft NBT parser and security auditor (Wave 3, F-04).

Inspects ``level.dat``, ``playerdata/<uuid>.dat``, and sampled Anvil ``.mca``
region/entity chunks directly from CAS blobs using only the Python standard
library (``zlib``, ``struct``, ``json``) with strict decompression, ratio,
nesting-depth, and entry-count limits so adversarial payloads cannot DoS the
Coordinator.

Design invariant (anti-framing):
    Item, enchantment, stack-size, attribute, XP, datapack, and ``.mca`` block
    findings are marked ``frameable=True``. Even in opt-in ``nbt_audit_mode="enforce"``,
    frameable findings MUST NEVER reject a snapshot commit with HTTP 422—they
    always alert administrators and durably pin ``parent_rev`` for 7 days so a
    prior rogue Host cannot plant contraband to permanently lock out honest Hosts.
"""

from __future__ import annotations

import json
import logging
import math
import re
import struct
import zlib
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

from peerhost.shared.anvil import (
    COMPRESSION_GZIP,
    COMPRESSION_UNCOMPRESSED,
    COMPRESSION_ZLIB,
)
from peerhost.shared.protocol import SnapshotFileSpec

if TYPE_CHECKING:
    from peerhost.server.snapshot_store import SnapshotStore

logger = logging.getLogger(__name__)

# Strict DoS bounds for Coordinator-side untrusted NBT parsing.
NBT_MAX_DECOMPRESSED_BYTES: int = 2 * 1024 * 1024  # 2 MiB
NBT_MAX_EXPANSION_RATIO: float = 50.0
NBT_RATIO_FLOOR_BYTES: int = 4096  # 4 KiB floor so small legitimate gzipped NBT passes
NBT_MAX_DEPTH: int = 32
NBT_MAX_ENTRIES: int = 10_000
NBT_MAX_ARRAY_ELEMENTS: int = 65_536
NBT_MCA_MAX_CHUNKS_PER_COMMIT: int = 128
NBT_PARENT_PIN_TTL_SECONDS: float = 7.0 * 86_400.0  # 7 days

# Gameplay integrity anomaly thresholds for non-OP players.
NBT_MAX_ENCHANT_LEVEL: int = 10
NBT_MAX_STACK_COUNT: int = 64
NBT_MAX_ATTRIBUTE_AMOUNT: float = 1000.0
NBT_MAX_XP_LEVEL: int = 1000
_MAX_CONTAINER_DEPTH: int = 4
_DECOMPRESS_SLICE_BYTES: int = 16 * 1024

FORBIDDEN_NON_OP_ITEMS: frozenset[str] = frozenset(
    {
        "minecraft:command_block",
        "minecraft:repeating_command_block",
        "minecraft:chain_command_block",
        "minecraft:command_block_minecart",
        "minecraft:structure_block",
        "minecraft:structure_void",
        "minecraft:jigsaw",
        "minecraft:barrier",
        "minecraft:bedrock",
        "minecraft:debug_stick",
        "minecraft:light",
    }
)

_TAG_END: int = 0
_TAG_BYTE: int = 1
_TAG_SHORT: int = 2
_TAG_INT: int = 3
_TAG_LONG: int = 4
_TAG_FLOAT: int = 5
_TAG_DOUBLE: int = 6
_TAG_BYTE_ARRAY: int = 7
_TAG_STRING: int = 8
_TAG_LIST: int = 9
_TAG_COMPOUND: int = 10
_TAG_INT_ARRAY: int = 11
_TAG_LONG_ARRAY: int = 12

_PLAYERDATA_RE: re.Pattern[str] = re.compile(
    r"(?:^|.*/)playerdata/([0-9a-fA-F]{8}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{4}-?[0-9a-fA-F]{12})\.dat$",
    re.IGNORECASE,
)
_MCA_TARGET_RE: re.Pattern[str] = re.compile(
    r"(?:^|.*/)(?:region|entities)/r\.-?\d+\.-?\d+\.mca$",
    re.IGNORECASE,
)


class NbtAuditError(ValueError):
    """Base error raised while decoding untrusted NBT payloads."""


class NbtParseLimitError(NbtAuditError):
    """Raised when an NBT payload exceeds decompression, ratio, depth, or entry DoS bounds."""


class NbtFormatError(NbtAuditError):
    """Raised when a byte buffer is truncated or not a structurally valid NBT document."""


@dataclass(frozen=True, slots=True)
class NbtFinding:
    """Single security anomaly detected in a committed Minecraft NBT file or chunk."""

    code: str
    severity: Literal["high", "medium"]
    path: str
    detail: str
    frameable: bool

    def to_dict(self) -> dict[str, Any]:
        """Serialize finding for API responses, SSE events, and audit logs."""
        return {
            "code": self.code,
            "severity": self.severity,
            "path": self.path,
            "detail": self.detail,
            "frameable": self.frameable,
        }


@dataclass(frozen=True, slots=True)
class NbtAuditResult:
    """Aggregated pre-commit NBT audit findings."""

    findings: tuple[NbtFinding, ...] = ()

    @property
    def has_findings(self) -> bool:
        return bool(self.findings)

    @property
    def blocking_findings(self) -> tuple[NbtFinding, ...]:
        """Return only non-frameable findings eligible for HTTP 422 in ``enforce`` mode."""
        return tuple(item for item in self.findings if not item.frameable)


# ---------------------------------------------------------------------------
# Path classifiers & authoritative ops.json helper
# ---------------------------------------------------------------------------


def _normalize_uuid(raw: str) -> str | None:
    cleaned = raw.strip().replace("-", "").lower()
    if len(cleaned) != 32:
        return None
    if not all(ch in "0123456789abcdef" for ch in cleaned):
        return None
    return cleaned


def is_level_dat_path(rel_path: str) -> bool:
    """Return ``True`` for ``level.dat`` or ``<dim>/level.dat`` (excluding ``level.dat_old``)."""
    folded = rel_path.replace("\\", "/").strip("/").casefold()
    return folded == "level.dat" or folded.endswith("/level.dat")


def extract_playerdata_uuid(rel_path: str) -> str | None:
    """Extract normalized 32-hex player UUID from ``.../playerdata/<uuid>.dat`` paths."""
    normalized = rel_path.replace("\\", "/").strip("/")
    match = _PLAYERDATA_RE.fullmatch(normalized)
    if match is None:
        return None
    return _normalize_uuid(match.group(1))


def is_mca_scan_target(rel_path: str) -> bool:
    """Return ``True`` for ``region/r.*.mca`` or ``entities/r.*.mca`` paths."""
    normalized = rel_path.replace("\\", "/").strip("/")
    return _MCA_TARGET_RE.fullmatch(normalized) is not None


def load_authoritative_op_uuids(world_dir: Path) -> frozenset[str]:
    """Read authoritative ``ops.json`` from ``world_dir`` and return normalized 32-hex UUIDs."""
    ops_path = world_dir / "ops.json"
    if not ops_path.is_file() or ops_path.is_symlink():
        return frozenset()
    try:
        raw_text = ops_path.read_text(encoding="utf-8", errors="replace")
        parsed = json.loads(raw_text)
    except (OSError, ValueError):
        return frozenset()
    if not isinstance(parsed, list):
        return frozenset()
    uuids: set[str] = set()
    for entry in parsed:
        if not isinstance(entry, dict):
            continue
        raw_uuid = entry.get("uuid")
        if isinstance(raw_uuid, str):
            norm = _normalize_uuid(raw_uuid)
            if norm is not None:
                uuids.add(norm)
    return frozenset(uuids)


# ---------------------------------------------------------------------------
# Pure-Python bounded decompression and binary NBT parser
# ---------------------------------------------------------------------------


def _detect_compression(raw: bytes) -> Literal["gzip", "zlib", "raw"]:
    if len(raw) >= 2 and raw[0] == 0x1F and raw[1] == 0x8B:
        return "gzip"
    if (
        len(raw) >= 2
        and (raw[0] & 0x0F) == 8
        and (raw[0] >> 4) <= 7
        and ((raw[0] << 8) | raw[1]) % 31 == 0
    ):
        return "zlib"
    return "raw"


def _decompress_bounded(
    raw: bytes,
    *,
    compression: Literal["auto", "gzip", "zlib", "raw"] = "auto",
    max_bytes: int = NBT_MAX_DECOMPRESSED_BYTES,
    max_ratio: float = NBT_MAX_EXPANSION_RATIO,
    ratio_floor: int = NBT_RATIO_FLOOR_BYTES,
) -> bytes:
    mode = _detect_compression(raw) if compression == "auto" else compression
    if mode == "raw":
        if len(raw) > max_bytes:
            raise NbtParseLimitError(
                f"NBT payload ({len(raw)} bytes) exceeds maximum allowed size ({max_bytes} bytes)."
            )
        return raw

    wbits = (16 + zlib.MAX_WBITS) if mode == "gzip" else zlib.MAX_WBITS
    decomp = zlib.decompressobj(wbits)
    out = bytearray()
    compressed_len = len(raw)

    try:
        for start in range(0, compressed_len, _DECOMPRESS_SLICE_BYTES):
            piece = raw[start : start + _DECOMPRESS_SLICE_BYTES]
            while piece:
                remaining = max_bytes - len(out)
                if remaining < 0:
                    raise NbtParseLimitError(
                        f"Decompressed NBT exceeds maximum size ({max_bytes} bytes)."
                    )
                chunk = decomp.decompress(piece, remaining + 1)
                out.extend(chunk)
                if len(out) > max_bytes:
                    raise NbtParseLimitError(
                        f"Decompressed NBT exceeds maximum size ({max_bytes} bytes)."
                    )
                if (
                    len(out) > ratio_floor
                    and compressed_len > 0
                    and (len(out) / compressed_len) > max_ratio
                ):
                    raise NbtParseLimitError(
                        f"Decompressed NBT expansion ratio exceeds {max_ratio:.0f}:1."
                    )
                piece = decomp.unconsumed_tail
                if piece and len(out) >= max_bytes:
                    raise NbtParseLimitError(
                        f"Decompressed NBT exceeds maximum size ({max_bytes} bytes)."
                    )

        remaining = max_bytes - len(out)
        tail = decomp.flush(max(1, remaining + 1))
        out.extend(tail)
    except zlib.error as exc:
        raise NbtFormatError(f"Invalid {mode}-compressed NBT stream: {exc}") from exc

    if len(out) > max_bytes:
        raise NbtParseLimitError(f"Decompressed NBT exceeds maximum size ({max_bytes} bytes).")
    if len(out) > ratio_floor and compressed_len > 0 and (len(out) / compressed_len) > max_ratio:
        raise NbtParseLimitError(f"Decompressed NBT expansion ratio exceeds {max_ratio:.0f}:1.")
    return bytes(out)


class _NbtReader:
    """Bounded cursor-based Minecraft binary NBT parser."""

    __slots__ = ("_buf", "_entries", "_len", "_max_depth", "_max_entries", "_pos")

    def __init__(self, buf: bytes, *, max_depth: int, max_entries: int) -> None:
        self._buf = buf
        self._len = len(buf)
        self._pos = 0
        self._entries = 0
        self._max_depth = max_depth
        self._max_entries = max_entries

    def _bump_entry(self, count: int = 1) -> None:
        self._entries += count
        if self._entries > self._max_entries:
            raise NbtParseLimitError(
                f"NBT document exceeds maximum entry limit ({self._max_entries})."
            )

    def _read_bytes(self, n: int) -> bytes:
        end = self._pos + n
        if end > self._len or n < 0:
            raise NbtFormatError("Unexpected end of NBT stream.")
        chunk = self._buf[self._pos : end]
        self._pos = end
        return chunk

    def _read_u8(self) -> int:
        if self._pos >= self._len:
            raise NbtFormatError("Unexpected end of NBT stream.")
        val = self._buf[self._pos]
        self._pos += 1
        return val

    def _read_struct(self, fmt: str, size: int) -> Any:
        end = self._pos + size
        if end > self._len:
            raise NbtFormatError("Unexpected end of NBT stream.")
        val = struct.unpack_from(fmt, self._buf, self._pos)[0]
        self._pos = end
        return val

    def _read_string(self) -> str:
        length = int(self._read_struct(">H", 2))
        raw = self._read_bytes(length)
        return raw.decode("utf-8", errors="replace")

    def read_root(self) -> tuple[str, dict[str, Any]]:
        root_type = self._read_u8()
        if root_type != _TAG_COMPOUND:
            raise NbtFormatError(f"NBT root must be TAG_Compound (10), got tag type {root_type}.")
        root_name = self._read_string()
        compound = self._read_compound(depth=1)
        return root_name, compound

    def _read_compound(self, *, depth: int) -> dict[str, Any]:
        if depth > self._max_depth:
            raise NbtParseLimitError(f"NBT nesting depth exceeds limit ({self._max_depth}).")
        result: dict[str, Any] = {}
        while True:
            tag_type = self._read_u8()
            if tag_type == _TAG_END:
                return result
            self._bump_entry()
            name = self._read_string()
            result[name] = self._read_payload(tag_type, depth=depth)

    def _read_list(self, *, depth: int) -> list[Any]:
        if depth > self._max_depth:
            raise NbtParseLimitError(f"NBT nesting depth exceeds limit ({self._max_depth}).")
        elem_type = self._read_u8()
        count = int(self._read_struct(">i", 4))
        if count <= 0:
            return []
        if elem_type == _TAG_END:
            raise NbtFormatError("Non-empty TAG_List with TAG_End element type.")
        if self._entries + count > self._max_entries:
            raise NbtParseLimitError(
                f"NBT list length ({count}) exceeds maximum entry limit ({self._max_entries})."
            )
        items: list[Any] = []
        for _ in range(count):
            self._bump_entry()
            items.append(self._read_payload(elem_type, depth=depth))
        return items

    def _read_payload(self, tag_type: int, *, depth: int) -> Any:
        if tag_type == _TAG_BYTE:
            return int(self._read_struct(">b", 1))
        if tag_type == _TAG_SHORT:
            return int(self._read_struct(">h", 2))
        if tag_type == _TAG_INT:
            return int(self._read_struct(">i", 4))
        if tag_type == _TAG_LONG:
            return int(self._read_struct(">q", 8))
        if tag_type == _TAG_FLOAT:
            return float(self._read_struct(">f", 4))
        if tag_type == _TAG_DOUBLE:
            return float(self._read_struct(">d", 8))
        if tag_type == _TAG_BYTE_ARRAY:
            length = int(self._read_struct(">i", 4))
            if length < 0:
                raise NbtFormatError("Negative TAG_Byte_Array length.")
            if length > NBT_MAX_ARRAY_ELEMENTS:
                raise NbtParseLimitError(
                    f"TAG_Byte_Array length ({length}) exceeds limit ({NBT_MAX_ARRAY_ELEMENTS})."
                )
            return self._read_bytes(length)
        if tag_type == _TAG_STRING:
            return self._read_string()
        if tag_type == _TAG_LIST:
            return self._read_list(depth=depth + 1)
        if tag_type == _TAG_COMPOUND:
            return self._read_compound(depth=depth + 1)
        if tag_type == _TAG_INT_ARRAY:
            length = int(self._read_struct(">i", 4))
            if length < 0:
                raise NbtFormatError("Negative TAG_Int_Array length.")
            if length > NBT_MAX_ARRAY_ELEMENTS:
                raise NbtParseLimitError(
                    f"TAG_Int_Array length ({length}) exceeds limit ({NBT_MAX_ARRAY_ELEMENTS})."
                )
            raw = self._read_bytes(length * 4)
            return list(struct.unpack(f">{length}i", raw)) if length else []
        if tag_type == _TAG_LONG_ARRAY:
            length = int(self._read_struct(">i", 4))
            if length < 0:
                raise NbtFormatError("Negative TAG_Long_Array length.")
            if length > NBT_MAX_ARRAY_ELEMENTS:
                raise NbtParseLimitError(
                    f"TAG_Long_Array length ({length}) exceeds limit ({NBT_MAX_ARRAY_ELEMENTS})."
                )
            raw = self._read_bytes(length * 8)
            return list(struct.unpack(f">{length}q", raw)) if length else []
        raise NbtFormatError(f"Unknown NBT tag type: {tag_type}.")


def parse_nbt_bytes(
    raw: bytes,
    *,
    compression: Literal["auto", "gzip", "zlib", "raw"] = "auto",
    max_decompressed_bytes: int = NBT_MAX_DECOMPRESSED_BYTES,
    max_ratio: float = NBT_MAX_EXPANSION_RATIO,
    max_depth: int = NBT_MAX_DEPTH,
    max_entries: int = NBT_MAX_ENTRIES,
) -> tuple[str, dict[str, Any]]:
    """Decompress (if needed) and parse a Minecraft NBT root compound with strict DoS bounds."""
    if not raw:
        raise NbtFormatError("Empty NBT payload.")
    data = _decompress_bounded(
        raw,
        compression=compression,
        max_bytes=max_decompressed_bytes,
        max_ratio=max_ratio,
    )
    reader = _NbtReader(data, max_depth=max_depth, max_entries=max_entries)
    return reader.read_root()


# ---------------------------------------------------------------------------
# Minecraft-specific semantic auditors
# ---------------------------------------------------------------------------


def _is_extreme_number(val: Any, limit: float) -> bool:
    if isinstance(val, bool) or not isinstance(val, (int, float)):
        return False
    fval = float(val)
    return not math.isfinite(fval) or abs(fval) > limit


def audit_level_dat(raw: bytes, *, path: str = "world/level.dat") -> list[NbtFinding]:
    """Audit a ``level.dat`` payload for cheats, Creative default gamemode, and datapacks."""
    try:
        _, root = parse_nbt_bytes(raw)
    except NbtParseLimitError as exc:
        return [
            NbtFinding(
                code="NBT_PARSE_LIMIT",
                severity="high",
                path=path,
                detail=str(exc),
                frameable=False,
            )
        ]
    except NbtFormatError as exc:
        logger.debug("Skipping non-NBT or malformed level.dat (%s): %s", path, exc)
        return []

    data = root.get("Data")
    section = data if isinstance(data, Mapping) else root
    findings: list[NbtFinding] = []

    allow_commands = section.get("allowCommands")
    if (
        isinstance(allow_commands, int)
        and not isinstance(allow_commands, bool)
        and allow_commands != 0
    ):
        findings.append(
            NbtFinding(
                code="LEVEL_ALLOW_COMMANDS",
                severity="high",
                path=path,
                detail=f"level.dat has allowCommands={allow_commands} (cheats enabled).",
                frameable=False,
            )
        )

    game_type = section.get("GameType")
    if isinstance(game_type, int) and not isinstance(game_type, bool) and game_type in (1, 3):
        mode_name = "Creative" if game_type == 1 else "Spectator"
        findings.append(
            NbtFinding(
                code="LEVEL_CREATIVE_GAMETYPE",
                severity="high",
                path=path,
                detail=f"level.dat has default GameType={game_type} ({mode_name}).",
                frameable=False,
            )
        )

    datapacks = section.get("DataPacks")
    if isinstance(datapacks, Mapping):
        enabled = datapacks.get("Enabled")
        if isinstance(enabled, list):
            non_vanilla = [
                str(entry) for entry in enabled if isinstance(entry, str) and entry != "vanilla"
            ]
            if non_vanilla:
                preview = ", ".join(non_vanilla[:5])
                findings.append(
                    NbtFinding(
                        code="LEVEL_NON_VANILLA_DATAPACK",
                        severity="medium",
                        path=path,
                        detail=f"level.dat enables non-vanilla DataPacks: {preview}.",
                        frameable=True,
                    )
                )

    return findings


def _inspect_item_stack(
    item: Mapping[str, Any],
    *,
    path: str,
    findings: list[NbtFinding],
    depth: int = 0,
) -> None:
    if depth > _MAX_CONTAINER_DEPTH:
        return

    raw_id = item.get("id")
    item_id = raw_id.strip().lower() if isinstance(raw_id, str) else ""
    if item_id in FORBIDDEN_NON_OP_ITEMS:
        findings.append(
            NbtFinding(
                code="PLAYER_CONTRABAND_ITEM",
                severity="high",
                path=path,
                detail=f"Non-OP inventory contains restricted admin item '{item_id}'.",
                frameable=True,
            )
        )

    raw_count = item.get("Count") if "Count" in item else item.get("count")
    if (
        isinstance(raw_count, int)
        and not isinstance(raw_count, bool)
        and raw_count > NBT_MAX_STACK_COUNT
    ):
        findings.append(
            NbtFinding(
                code="PLAYER_OVERSIZED_STACK",
                severity="medium",
                path=path,
                detail=(
                    f"Item '{item_id or 'unknown'}' has stack count {raw_count} "
                    f"(> {NBT_MAX_STACK_COUNT})."
                ),
                frameable=True,
            )
        )

    # Legacy pre-1.20.5 item `tag` compound
    tag = item.get("tag")
    if isinstance(tag, Mapping):
        for ench_key in ("Enchantments", "StoredEnchantments"):
            ench_list = tag.get(ench_key)
            if isinstance(ench_list, list):
                for ench in ench_list:
                    if not isinstance(ench, Mapping):
                        continue
                    lvl = ench.get("lvl")
                    if (
                        isinstance(lvl, int)
                        and not isinstance(lvl, bool)
                        and lvl > NBT_MAX_ENCHANT_LEVEL
                    ):
                        ench_id = str(ench.get("id") or "unknown")
                        findings.append(
                            NbtFinding(
                                code="PLAYER_OVERENCHANTED_ITEM",
                                severity="high",
                                path=path,
                                detail=(
                                    f"Item '{item_id or 'unknown'}' has {ench_id} level {lvl} "
                                    f"(> {NBT_MAX_ENCHANT_LEVEL})."
                                ),
                                frameable=True,
                            )
                        )

        attr_mods = tag.get("AttributeModifiers")
        if isinstance(attr_mods, list):
            for mod in attr_mods:
                if not isinstance(mod, Mapping):
                    continue
                amount = mod.get("Amount")
                if _is_extreme_number(amount, NBT_MAX_ATTRIBUTE_AMOUNT):
                    attr_name = str(mod.get("AttributeName") or "unknown")
                    findings.append(
                        NbtFinding(
                            code="PLAYER_EXTREME_ATTRIBUTE",
                            severity="high",
                            path=path,
                            detail=(
                                f"Item '{item_id or 'unknown'}' has extreme modifier "
                                f"{attr_name}={amount}."
                            ),
                            frameable=True,
                        )
                    )

        # Nested legacy container items (Shulker Box `BlockEntityTag.Items` / Bundle `Items`)
        bet = tag.get("BlockEntityTag")
        if isinstance(bet, Mapping):
            nested_items = bet.get("Items")
            if isinstance(nested_items, list):
                for nested in nested_items:
                    if isinstance(nested, Mapping):
                        _inspect_item_stack(nested, path=path, findings=findings, depth=depth + 1)
        bundle_items = tag.get("Items")
        if isinstance(bundle_items, list):
            for nested in bundle_items:
                if isinstance(nested, Mapping):
                    _inspect_item_stack(nested, path=path, findings=findings, depth=depth + 1)

    # Modern 1.20.5+ data `components` compound
    components = item.get("components")
    if isinstance(components, Mapping):
        for comp_key in ("minecraft:enchantments", "minecraft:stored_enchantments"):
            comp_val = components.get(comp_key)
            if isinstance(comp_val, Mapping):
                levels_map = comp_val.get("levels")
                target_map = levels_map if isinstance(levels_map, Mapping) else comp_val
                for ench_id, lvl in target_map.items():
                    if (
                        isinstance(lvl, int)
                        and not isinstance(lvl, bool)
                        and lvl > NBT_MAX_ENCHANT_LEVEL
                    ):
                        findings.append(
                            NbtFinding(
                                code="PLAYER_OVERENCHANTED_ITEM",
                                severity="high",
                                path=path,
                                detail=(
                                    f"Item '{item_id or 'unknown'}' has {ench_id} level {lvl} "
                                    f"(> {NBT_MAX_ENCHANT_LEVEL})."
                                ),
                                frameable=True,
                            )
                        )

        attr_comp = components.get("minecraft:attribute_modifiers")
        mod_list: list[Any] | None = None
        if isinstance(attr_comp, list):
            mod_list = attr_comp
        elif isinstance(attr_comp, Mapping) and isinstance(attr_comp.get("modifiers"), list):
            mod_list = attr_comp["modifiers"]
        if mod_list is not None:
            for mod in mod_list:
                if not isinstance(mod, Mapping):
                    continue
                amount = mod.get("amount") if "amount" in mod else mod.get("Amount")
                if _is_extreme_number(amount, NBT_MAX_ATTRIBUTE_AMOUNT):
                    attr_name = str(mod.get("type") or mod.get("id") or "unknown")
                    findings.append(
                        NbtFinding(
                            code="PLAYER_EXTREME_ATTRIBUTE",
                            severity="high",
                            path=path,
                            detail=(
                                f"Item '{item_id or 'unknown'}' has extreme modifier "
                                f"{attr_name}={amount}."
                            ),
                            frameable=True,
                        )
                    )

        container = components.get("minecraft:container")
        if isinstance(container, list):
            for slot_entry in container:
                if isinstance(slot_entry, Mapping):
                    nested_item = slot_entry.get("item")
                    if isinstance(nested_item, Mapping):
                        _inspect_item_stack(
                            nested_item, path=path, findings=findings, depth=depth + 1
                        )

        bundle_contents = components.get("minecraft:bundle_contents")
        if isinstance(bundle_contents, list):
            for nested_item in bundle_contents:
                if isinstance(nested_item, Mapping):
                    _inspect_item_stack(nested_item, path=path, findings=findings, depth=depth + 1)


def audit_playerdata_dat(
    raw: bytes,
    *,
    path: str,
    op_uuids: frozenset[str],
) -> list[NbtFinding]:
    """Audit a ``playerdata/<uuid>.dat`` NBT payload against authoritative ``ops.json``."""
    player_uuid = extract_playerdata_uuid(path)
    if player_uuid is not None and player_uuid in op_uuids:
        return []

    try:
        _, root = parse_nbt_bytes(raw)
    except NbtParseLimitError as exc:
        return [
            NbtFinding(
                code="NBT_PARSE_LIMIT",
                severity="high",
                path=path,
                detail=str(exc),
                frameable=False,
            )
        ]
    except NbtFormatError as exc:
        logger.debug("Skipping non-NBT or malformed playerdata (%s): %s", path, exc)
        return []

    findings: list[NbtFinding] = []

    game_type = root.get("playerGameType")
    if isinstance(game_type, int) and not isinstance(game_type, bool) and game_type in (1, 3):
        mode_name = "Creative" if game_type == 1 else "Spectator"
        findings.append(
            NbtFinding(
                code="PLAYER_NON_OP_GAMEMODE",
                severity="high",
                path=path,
                detail=f"Non-OP player has playerGameType={game_type} ({mode_name}).",
                frameable=False,
            )
        )

    abilities = root.get("abilities")
    if isinstance(abilities, Mapping):
        flagged_abilities: list[str] = []
        for ability_key in ("instabuild", "invulnerable", "mayfly"):
            val = abilities.get(ability_key)
            if isinstance(val, int) and not isinstance(val, bool) and val != 0:
                flagged_abilities.append(ability_key)
        if flagged_abilities:
            findings.append(
                NbtFinding(
                    code="PLAYER_NON_OP_ABILITIES",
                    severity="high",
                    path=path,
                    detail=(
                        "Non-OP player has privileged abilities: "
                        f"{', '.join(flagged_abilities)}."
                    ),
                    frameable=False,
                )
            )

    xp_level = root.get("XpLevel")
    if isinstance(xp_level, int) and not isinstance(xp_level, bool) and xp_level > NBT_MAX_XP_LEVEL:
        findings.append(
            NbtFinding(
                code="PLAYER_EXTREME_XP",
                severity="medium",
                path=path,
                detail=f"Non-OP player has XpLevel={xp_level} (> {NBT_MAX_XP_LEVEL}).",
                frameable=True,
            )
        )

    # Player-level Attributes (legacy `Attributes` & 1.21+ `attributes`)
    for attrs_key in ("Attributes", "attributes"):
        attrs = root.get(attrs_key)
        if not isinstance(attrs, list):
            continue
        for attr in attrs:
            if not isinstance(attr, Mapping):
                continue
            attr_name = str(attr.get("Name") or attr.get("id") or "unknown")
            base_val = attr.get("Base") if "Base" in attr else attr.get("base")
            if _is_extreme_number(base_val, NBT_MAX_ATTRIBUTE_AMOUNT):
                findings.append(
                    NbtFinding(
                        code="PLAYER_EXTREME_ATTRIBUTE",
                        severity="high",
                        path=path,
                        detail=f"Non-OP player attribute {attr_name} has extreme base={base_val}.",
                        frameable=True,
                    )
                )
            mods = attr.get("Modifiers") if "Modifiers" in attr else attr.get("modifiers")
            if isinstance(mods, list):
                for mod in mods:
                    if not isinstance(mod, Mapping):
                        continue
                    amt = mod.get("Amount") if "Amount" in mod else mod.get("amount")
                    if _is_extreme_number(amt, NBT_MAX_ATTRIBUTE_AMOUNT):
                        findings.append(
                            NbtFinding(
                                code="PLAYER_EXTREME_ATTRIBUTE",
                                severity="high",
                                path=path,
                                detail=(
                                    f"Non-OP player attribute {attr_name} has extreme "
                                    f"modifier amount={amt}."
                                ),
                                frameable=True,
                            )
                        )

    # Item lists (`Inventory`, `EnderItems`, `ArmorItems`, `HandItems`) + 1.21.5+ `equipment` dict
    for list_key in ("Inventory", "EnderItems", "ArmorItems", "HandItems"):
        items = root.get(list_key)
        if isinstance(items, list):
            for entry in items:
                if isinstance(entry, Mapping):
                    _inspect_item_stack(entry, path=path, findings=findings)

    equipment = root.get("equipment")
    if isinstance(equipment, Mapping):
        for entry in equipment.values():
            if isinstance(entry, Mapping):
                _inspect_item_stack(entry, path=path, findings=findings)

    return findings


def _contains_run_command_click_event(value: Any, *, depth: int = 0) -> bool:
    """Recursively check Minecraft sign JSON/NBT text components for ``run_command`` clickEvents."""
    if depth > 8:
        return False
    if isinstance(value, str):
        if "run_command" not in value:
            return False
        stripped = value.strip()
        if stripped.startswith(("{", "[")):
            try:
                parsed = json.loads(stripped)
            except ValueError:
                return True
            return _contains_run_command_click_event(parsed, depth=depth + 1)
        return False
    if isinstance(value, Mapping):
        for key in ("clickEvent", "click_event"):
            ce = value.get(key)
            if isinstance(ce, Mapping) and str(ce.get("action", "")).lower() == "run_command":
                return True
        return any(
            _contains_run_command_click_event(child, depth=depth + 1) for child in value.values()
        )
    if isinstance(value, list):
        return any(_contains_run_command_click_event(item, depth=depth + 1) for item in value)
    return False


def audit_mca_chunk_nbt(
    raw_chunk_payload: bytes,
    *,
    compression_type: int,
    path: str,
    slot_idx: int,
) -> list[NbtFinding]:
    """Audit a single compressed/raw Anvil chunk blob for command blocks & clickEvent signs."""
    comp_map: dict[int, Literal["gzip", "zlib", "raw"]] = {
        COMPRESSION_GZIP: "gzip",
        COMPRESSION_ZLIB: "zlib",
        COMPRESSION_UNCOMPRESSED: "raw",
    }
    comp_mode = comp_map.get(compression_type)
    if comp_mode is None:
        return []

    try:
        _, root = parse_nbt_bytes(raw_chunk_payload, compression=comp_mode)
    except (NbtParseLimitError, NbtFormatError) as exc:
        logger.debug("Skipping chunk %s[slot=%d] during NBT scan: %s", path, slot_idx, exc)
        return []

    findings: list[NbtFinding] = []
    level_sec = root.get("Level")
    level_map = level_sec if isinstance(level_sec, Mapping) else {}

    # 1. Block entities (1.18+ root.block_entities, pre-1.18 Level.TileEntities)
    block_entities: list[Any] = []
    for candidate in (root.get("block_entities"), level_map.get("TileEntities")):
        if isinstance(candidate, list):
            block_entities.extend(candidate)

    for be in block_entities:
        if not isinstance(be, Mapping):
            continue
        be_id = str(be.get("id") or "").strip().lower()
        if be_id.endswith("command_block"):
            cmd = be.get("Command")
            if isinstance(cmd, str) and cmd.strip():
                findings.append(
                    NbtFinding(
                        code="MCA_COMMAND_BLOCK",
                        severity="high",
                        path=path,
                        detail=(
                            f"Chunk slot {slot_idx} contains {be_id} with command "
                            f"{cmd.strip()[:80]!r}."
                        ),
                        frameable=True,
                    )
                )
        elif "sign" in be_id:
            sign_texts: list[Any] = []
            for side in ("front_text", "back_text"):
                side_map = be.get(side)
                if isinstance(side_map, Mapping) and isinstance(side_map.get("messages"), list):
                    sign_texts.extend(side_map["messages"])
            for legacy_key in ("Text1", "Text2", "Text3", "Text4"):
                if legacy_key in be:
                    sign_texts.append(be[legacy_key])
            if _contains_run_command_click_event(sign_texts):
                findings.append(
                    NbtFinding(
                        code="MCA_CLICK_EVENT_SIGN",
                        severity="high",
                        path=path,
                        detail=(
                            f"Chunk slot {slot_idx} contains {be_id} "
                            "with run_command clickEvent."
                        ),
                        frameable=True,
                    )
                )

    # 2. Entities (entities/r.*.mca root.Entities or pre-1.17 Level.Entities)
    entities: list[Any] = []
    for candidate in (root.get("Entities"), level_map.get("Entities")):
        if isinstance(candidate, list):
            entities.extend(candidate)

    for entity in entities:
        if not isinstance(entity, Mapping):
            continue
        ent_id = str(entity.get("id") or "").strip().lower()
        if ent_id.endswith("command_block_minecart"):
            cmd = entity.get("Command")
            if isinstance(cmd, str) and cmd.strip():
                findings.append(
                    NbtFinding(
                        code="MCA_COMMAND_BLOCK",
                        severity="high",
                        path=path,
                        detail=(
                            f"Chunk slot {slot_idx} contains {ent_id} with command "
                            f"{cmd.strip()[:80]!r}."
                        ),
                        frameable=True,
                    )
                )

    return findings


# ---------------------------------------------------------------------------
# SnapshotStore integration helpers (pre-commit + async post-commit)
# ---------------------------------------------------------------------------


def _read_spec_bytes_bounded(
    snapshot_store: SnapshotStore,
    spec: SnapshotFileSpec,
    *,
    max_bytes: int = NBT_MAX_DECOMPRESSED_BYTES,
) -> bytes | None:
    if spec.mode == "whole":
        if not spec.blob_hash:
            return None
        return snapshot_store.read_blob_bytes_bounded_sync(spec.blob_hash, max_bytes=max_bytes)
    if spec.mode == "fixed_4k":
        out = bytearray()
        for chunk in spec.chunks:
            remaining = max_bytes - len(out)
            if remaining < 0:
                raise NbtParseLimitError(
                    f"Fixed-chunk NBT file {spec.path!r} exceeds maximum size ({max_bytes} bytes)."
                )
            piece = snapshot_store.read_blob_bytes_bounded_sync(
                chunk.blob_hash, max_bytes=remaining
            )
            out.extend(piece)
        return bytes(out)
    return None


def audit_snapshot_commit_sync(
    snapshot_store: SnapshotStore,
    files: Sequence[SnapshotFileSpec],
    *,
    world_dir: Path,
) -> NbtAuditResult:
    """Audit ``level.dat`` and ``playerdata/*.dat`` specs from CAS blobs before commit."""
    candidate_specs = [
        spec
        for spec in files
        if is_level_dat_path(spec.path) or extract_playerdata_uuid(spec.path) is not None
    ]
    if not candidate_specs:
        return NbtAuditResult()

    op_uuids = load_authoritative_op_uuids(world_dir)
    all_findings: list[NbtFinding] = []

    for spec in candidate_specs:
        try:
            raw = _read_spec_bytes_bounded(
                snapshot_store, spec, max_bytes=NBT_MAX_DECOMPRESSED_BYTES
            )
        except Exception as exc:
            # BlobTooLargeError / NbtParseLimitError -> non-frameable limit finding;
            # missing blobs are handled cleanly by SnapshotStore.commit_snapshot().
            from peerhost.server.snapshot_store import BlobNotFoundError, BlobTooLargeError

            if isinstance(exc, BlobNotFoundError):
                continue
            if isinstance(exc, (BlobTooLargeError, NbtParseLimitError)):
                all_findings.append(
                    NbtFinding(
                        code="NBT_PARSE_LIMIT",
                        severity="high",
                        path=spec.path,
                        detail=str(exc),
                        frameable=False,
                    )
                )
                continue
            logger.debug("Skipping NBT pre-commit read for %s: %s", spec.path, exc)
            continue

        if raw is None:
            continue

        if is_level_dat_path(spec.path):
            all_findings.extend(audit_level_dat(raw, path=spec.path))
        else:
            all_findings.extend(audit_playerdata_dat(raw, path=spec.path, op_uuids=op_uuids))

    return NbtAuditResult(findings=tuple(all_findings))


def scan_mca_chunks_for_threats_sync(
    snapshot_store: SnapshotStore,
    files: Sequence[SnapshotFileSpec],
    *,
    max_chunks: int = NBT_MCA_MAX_CHUNKS_PER_COMMIT,
) -> list[NbtFinding]:
    """Bounded post-commit scanner over modified ``region/*.mca`` & ``entities/*.mca`` chunks."""
    if max_chunks <= 0:
        return []
    findings: list[NbtFinding] = []
    scanned = 0

    for spec in files:
        if spec.mode != "anvil_mca" or not is_mca_scan_target(spec.path):
            continue
        for chunk in spec.chunks:
            if scanned >= max_chunks:
                return findings
            scanned += 1
            try:
                raw_payload = snapshot_store.read_blob_bytes_bounded_sync(
                    chunk.blob_hash,
                    max_bytes=NBT_MAX_DECOMPRESSED_BYTES,
                )
            except Exception as exc:
                logger.debug(
                    "Skipping chunk blob %s for %s[slot=%d]: %s",
                    chunk.blob_hash,
                    spec.path,
                    chunk.slot_idx,
                    exc,
                )
                continue
            findings.extend(
                audit_mca_chunk_nbt(
                    raw_payload,
                    compression_type=chunk.compression_type,
                    path=spec.path,
                    slot_idx=chunk.slot_idx,
                )
            )

    return findings


__all__ = [
    "FORBIDDEN_NON_OP_ITEMS",
    "NBT_MAX_ARRAY_ELEMENTS",
    "NBT_MAX_ATTRIBUTE_AMOUNT",
    "NBT_MAX_DECOMPRESSED_BYTES",
    "NBT_MAX_DEPTH",
    "NBT_MAX_ENCHANT_LEVEL",
    "NBT_MAX_ENTRIES",
    "NBT_MAX_EXPANSION_RATIO",
    "NBT_MAX_STACK_COUNT",
    "NBT_MAX_XP_LEVEL",
    "NBT_MCA_MAX_CHUNKS_PER_COMMIT",
    "NBT_PARENT_PIN_TTL_SECONDS",
    "NBT_RATIO_FLOOR_BYTES",
    "NbtAuditError",
    "NbtAuditResult",
    "NbtFinding",
    "NbtFormatError",
    "NbtParseLimitError",
    "audit_level_dat",
    "audit_mca_chunk_nbt",
    "audit_playerdata_dat",
    "audit_snapshot_commit_sync",
    "extract_playerdata_uuid",
    "is_level_dat_path",
    "is_mca_scan_target",
    "load_authoritative_op_uuids",
    "parse_nbt_bytes",
    "scan_mca_chunks_for_threats_sync",
]
