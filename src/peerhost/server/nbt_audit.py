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

import bisect
import json
import logging
import math
import re
import struct
import zlib
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import TYPE_CHECKING, Any, Literal

from peerhost.shared.anvil import (
    BLOB_CODEC_CANONICAL_NBT,
    COMPRESSION_GZIP,
    COMPRESSION_UNCOMPRESSED,
    COMPRESSION_ZLIB,
    EXTERNAL_CHUNK_FLAG,
    FIXED_64K_BLOCK_BYTES,
    FIXED_BLOCK_BYTES,
    HEADER_BYTES,
    SECTOR_BYTES,
    SLOT_COUNT,
    VALID_COMPRESSION_TYPES,
    AnvilFormatError,
    split_mca_chunks,
)
from peerhost.shared.protocol import SnapshotChunkSpec, SnapshotFileSpec

if TYPE_CHECKING:
    from peerhost.server.snapshot_store import SnapshotStore

logger = logging.getLogger(__name__)

# Strict DoS bounds for Coordinator-side untrusted NBT parsing.
NBT_MAX_DECOMPRESSED_BYTES: int = 2 * 1024 * 1024  # 2 MiB
NBT_MAX_EXPANSION_RATIO: float = 50.0
NBT_RATIO_FLOOR_BYTES: int = 4096  # 4 KiB floor so small legitimate gzipped NBT passes
NBT_MAX_GZIP_MEMBERS: int = 64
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
_MCA_WHOLE_DIRECT_SPLIT_CAP: int = 8 * 1024 * 1024  # 8 MiB
_MCA_HEADER_UINT32_STRUCT = struct.Struct("!1024I")
_MCA_CHUNK_PREFIX_STRUCT = struct.Struct("!IB")
_JSON_UNICODE_ESCAPE_RE: re.Pattern[str] = re.compile(r"\\u([0-9a-fA-F]{4})")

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
    max_gzip_members: int = NBT_MAX_GZIP_MEMBERS,
) -> bytes:
    mode = _detect_compression(raw) if compression == "auto" else compression
    if mode == "raw":
        if len(raw) > max_bytes:
            raise NbtParseLimitError(
                f"NBT payload ({len(raw)} bytes) exceeds maximum allowed size ({max_bytes} bytes)."
            )
        return raw

    wbits = (16 + zlib.MAX_WBITS) if mode == "gzip" else zlib.MAX_WBITS
    out = bytearray()
    compressed_len = len(raw)

    def _check_limits() -> None:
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

    decomp = zlib.decompressobj(wbits)
    members = 1
    try:
        for start in range(0, compressed_len, _DECOMPRESS_SLICE_BYTES):
            piece = raw[start : start + _DECOMPRESS_SLICE_BYTES]
            while piece:
                if decomp.eof:
                    if mode != "gzip":
                        raise NbtFormatError(
                            "Trailing data after end of zlib-compressed NBT stream."
                        )
                    members += 1
                    if members > max_gzip_members:
                        raise NbtParseLimitError(
                            f"Gzip NBT stream exceeds maximum member count ({max_gzip_members})."
                        )
                    decomp = zlib.decompressobj(wbits)

                remaining = max_bytes - len(out)
                if remaining < 0:
                    raise NbtParseLimitError(
                        f"Decompressed NBT exceeds maximum size ({max_bytes} bytes)."
                    )
                chunk = decomp.decompress(piece, remaining + 1)
                out.extend(chunk)
                _check_limits()

                if decomp.eof:
                    tail = decomp.flush(max(1, (max_bytes - len(out)) + 1))
                    if tail:
                        out.extend(tail)
                        _check_limits()
                    piece = decomp.unused_data
                else:
                    piece = decomp.unconsumed_tail
                    if piece and len(out) >= max_bytes:
                        raise NbtParseLimitError(
                            f"Decompressed NBT exceeds maximum size ({max_bytes} bytes)."
                        )

        if not decomp.eof:
            remaining = max_bytes - len(out)
            tail = decomp.flush(max(1, remaining + 1))
            if tail:
                out.extend(tail)
                _check_limits()
            if not decomp.eof:
                raise NbtFormatError(
                    f"Truncated {mode}-compressed NBT stream (incomplete stream trailer)."
                )
    except zlib.error as exc:
        raise NbtFormatError(f"Invalid {mode}-compressed NBT stream: {exc}") from exc

    _check_limits()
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
        return [
            NbtFinding(
                code="NBT_MALFORMED_OR_LIMIT",
                severity="high",
                path=path,
                detail=f"Malformed or non-NBT level.dat: {exc}",
                frameable=False,
            )
        ]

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
    if item_id:
        if item_id.startswith(":"):
            item_id = f"minecraft{item_id}"
        elif ":" not in item_id:
            item_id = f"minecraft:{item_id}"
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
        return [
            NbtFinding(
                code="NBT_MALFORMED_OR_LIMIT",
                severity="high",
                path=path,
                detail=f"Malformed or non-NBT playerdata: {exc}",
                frameable=False,
            )
        ]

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


def _decode_json_unicode_escapes(text: str) -> str:
    if "\\u" not in text and "\\U" not in text:
        return text
    return _JSON_UNICODE_ESCAPE_RE.sub(lambda match: chr(int(match.group(1), 16)), text)


_SIGN_CLICK_EVENT_MAX_DEPTH: int = 64
_SIGN_CLICK_EVENT_MAX_NODES: int = 4096


def _contains_run_command_click_event(value: Any) -> bool:
    """Iteratively inspect Minecraft sign JSON/NBT components for ``run_command`` clickEvents.

    Fails closed (returns ``True``) when nesting depth or visited-node limits are exceeded so
    deeply nested ``{"extra": [...]}`` wrappers cannot hide malicious clickEvents.
    """
    stack: list[tuple[Any, int]] = [(value, 0)]
    visited_nodes = 0
    while stack:
        node, depth = stack.pop()
        visited_nodes += 1
        if visited_nodes > _SIGN_CLICK_EVENT_MAX_NODES or depth > _SIGN_CLICK_EVENT_MAX_DEPTH:
            return True
        if isinstance(node, str):
            stripped = node.strip()
            if stripped.startswith(("{", "[")):
                try:
                    parsed = json.loads(stripped)
                except RecursionError:
                    return True
                except ValueError:
                    decoded = _decode_json_unicode_escapes(stripped).lower()
                    if "run_command" in decoded:
                        return True
                    continue
                stack.append((parsed, depth + 1))
        elif isinstance(node, Mapping):
            for key in ("clickEvent", "click_event"):
                ce = node.get(key)
                if (
                    isinstance(ce, Mapping)
                    and str(ce.get("action", "")).strip().lower() == "run_command"
                ):
                    return True
            next_depth = depth + 1
            for child in node.values():
                stack.append((child, next_depth))
        elif isinstance(node, list):
            next_depth = depth + 1
            for item in node:
                stack.append((item, next_depth))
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
        return [
            NbtFinding(
                code="MCA_UNSUPPORTED_CHUNK_COMPRESSION",
                severity="high",
                path=path,
                detail=(
                    f"Chunk slot {slot_idx} uses unsupported or external compression "
                    f"type {compression_type}."
                ),
                frameable=False,
            )
        ]

    try:
        _, root = parse_nbt_bytes(raw_chunk_payload, compression=comp_mode)
    except NbtParseLimitError as exc:
        return [
            NbtFinding(
                code="NBT_PARSE_LIMIT",
                severity="high",
                path=path,
                detail=f"Chunk slot {slot_idx} exceeded NBT parse limits: {exc}",
                frameable=False,
            )
        ]
    except NbtFormatError as exc:
        return [
            NbtFinding(
                code="NBT_MALFORMED_OR_LIMIT",
                severity="high",
                path=path,
                detail=f"Chunk slot {slot_idx} has malformed NBT payload: {exc}",
                frameable=False,
            )
        ]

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
            return b"" if spec.size_bytes == 0 else None
        return snapshot_store.read_blob_bytes_bounded_sync(spec.blob_hash, max_bytes=max_bytes)
    if spec.mode in ("fixed_4k", "fixed_64k"):
        out = bytearray()
        for chunk in sorted(spec.chunks, key=lambda c: c.slot_idx):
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
        if not is_level_dat_path(spec.path):
            player_uuid = extract_playerdata_uuid(spec.path)
            if player_uuid is not None and player_uuid in op_uuids:
                continue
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
            all_findings.append(
                NbtFinding(
                    code="NBT_MALFORMED_OR_LIMIT",
                    severity="high",
                    path=spec.path,
                    detail=f"Unsupported snapshot storage mode {spec.mode!r} for NBT target.",
                    frameable=False,
                )
            )
            continue

        if is_level_dat_path(spec.path):
            all_findings.extend(audit_level_dat(raw, path=spec.path))
        else:
            all_findings.extend(audit_playerdata_dat(raw, path=spec.path, op_uuids=op_uuids))

    return NbtAuditResult(findings=tuple(all_findings))


def _make_fixed_4k_range_reader(
    snapshot_store: SnapshotStore,
    spec: SnapshotFileSpec,
) -> tuple[int, Callable[[int, int], bytes], list[tuple[int, int, str]]]:
    """Build a bounded byte-range reader over sorted ``fixed_4k``/``fixed_64k`` CAS blobs."""
    sorted_chunks = sorted(spec.chunks, key=lambda c: c.slot_idx)
    spans: list[tuple[int, int, str]] = []
    starts: list[int] = []
    pos = 0
    for chunk in sorted_chunks:
        end = pos + chunk.payload_size
        spans.append((pos, end, chunk.blob_hash))
        starts.append(pos)
        pos = end

    block_cap = FIXED_64K_BLOCK_BYTES if spec.mode == "fixed_64k" else FIXED_BLOCK_BYTES
    cache: dict[str, bytes] = {}
    cache_order: list[str] = []
    max_cache_entries = 16 if spec.mode == "fixed_64k" else 32

    def _read_block(blob_hash: str) -> bytes:
        cached = cache.get(blob_hash)
        if cached is not None:
            return cached
        data = snapshot_store.read_blob_bytes_bounded_sync(blob_hash, max_bytes=block_cap)
        if len(cache) >= max_cache_entries:
            oldest = cache_order.pop(0)
            cache.pop(oldest, None)
        cache[blob_hash] = data
        cache_order.append(blob_hash)
        return data

    def _read_range(offset: int, length: int) -> bytes:
        if length <= 0:
            return b""
        if offset < 0 or offset + length > pos:
            raise AnvilFormatError(f"Chunk read extends past end of {spec.mode} .mca file.")
        out = bytearray()
        idx = max(0, bisect.bisect_right(starts, offset) - 1)
        need_start = offset
        need_end = offset + length
        while idx < len(spans) and need_start < need_end:
            span_start, span_end, blob_hash = spans[idx]
            if span_end <= need_start:
                idx += 1
                continue
            if span_start >= need_end:
                break
            block_bytes = _read_block(blob_hash)
            if len(block_bytes) != (span_end - span_start):
                raise AnvilFormatError(
                    f"{spec.mode} block size mismatch for {spec.path!r} at offset {span_start}."
                )
            take_start = max(need_start, span_start) - span_start
            take_end = min(need_end, span_end) - span_start
            out.extend(block_bytes[take_start:take_end])
            need_start = min(need_end, span_end)
            idx += 1
        if len(out) != length:
            raise AnvilFormatError("Incomplete fixed_4k .mca range read.")
        return bytes(out)

    return pos, _read_range, spans


def _collect_range_reader_mca_ops(
    *,
    path: str,
    total_size: int,
    read_range: Callable[[int, int], bytes],
    slot_is_changed: Callable[[int, int, int], bool],
    priority_ops: list[Callable[[], list[NbtFinding]]],
    unchanged_ops: list[Callable[[], list[NbtFinding]]],
    immediate_findings: list[NbtFinding],
    parent_header: bytes | None = None,
    file_changed: bool = True,
) -> None:
    """Parse an 8 KiB Anvil header via ``read_range`` and enqueue bounded per-slot scan ops."""
    from peerhost.server.snapshot_store import BlobTooLargeError

    if total_size == 0:
        return
    if total_size < HEADER_BYTES or (total_size % SECTOR_BYTES) != 0:
        immediate_findings.append(
            NbtFinding(
                code="NBT_MALFORMED_OR_LIMIT",
                severity="high",
                path=path,
                detail=(
                    f"Malformed .mca file size ({total_size} bytes; expected 0 or a multiple "
                    f"of {SECTOR_BYTES} >= {HEADER_BYTES})."
                ),
                frameable=False,
            )
        )
        return

    try:
        header = read_range(0, HEADER_BYTES)
    except BlobTooLargeError as exc:
        immediate_findings.append(
            NbtFinding(
                code="NBT_PARSE_LIMIT",
                severity="high",
                path=path,
                detail=str(exc),
                frameable=False,
            )
        )
        return
    except Exception as exc:
        immediate_findings.append(
            NbtFinding(
                code="NBT_MALFORMED_OR_LIMIT",
                severity="high",
                path=path,
                detail=f"Failed to read .mca header: {exc}",
                frameable=False,
            )
        )
        return

    total_sectors = total_size // SECTOR_BYTES
    locations = _MCA_HEADER_UINT32_STRUCT.unpack_from(header, 0)
    timestamps = _MCA_HEADER_UINT32_STRUCT.unpack_from(header, SECTOR_BYTES)
    use_parent_header = parent_header is not None and len(parent_header) == HEADER_BYTES
    parent_locations = (
        _MCA_HEADER_UINT32_STRUCT.unpack_from(parent_header, 0)
        if use_parent_header and parent_header is not None
        else None
    )
    parent_timestamps = (
        _MCA_HEADER_UINT32_STRUCT.unpack_from(parent_header, SECTOR_BYTES)
        if use_parent_header and parent_header is not None
        else None
    )
    occupied = bytearray(total_sectors)
    occupied[0] = 1
    occupied[1] = 1

    file_priority_ops: list[Callable[[], list[NbtFinding]]] = []
    file_unchanged_ops: list[Callable[[], list[NbtFinding]]] = []

    for slot_idx in range(SLOT_COUNT):
        loc = locations[slot_idx]
        offset = loc >> 8
        sector_count = loc & 0xFF
        if offset == 0 and sector_count == 0:
            continue
        if (offset == 0) != (sector_count == 0) or offset < 2:
            immediate_findings.append(
                NbtFinding(
                    code="NBT_MALFORMED_OR_LIMIT",
                    severity="high",
                    path=path,
                    detail=(
                        f"Invalid .mca location table entry at slot {slot_idx}: "
                        f"offset={offset}, sector_count={sector_count}."
                    ),
                    frameable=False,
                )
            )
            return
        end_sector = offset + sector_count
        if end_sector > total_sectors or any(occupied[offset:end_sector]):
            immediate_findings.append(
                NbtFinding(
                    code="NBT_MALFORMED_OR_LIMIT",
                    severity="high",
                    path=path,
                    detail=(
                        f"Out-of-bounds or overlapping .mca sectors at slot {slot_idx} "
                        f"(sectors {offset}..{end_sector}, total {total_sectors})."
                    ),
                    frameable=False,
                )
            )
            return
        occupied[offset:end_sector] = b"\x01" * sector_count

        byte_pos = offset * SECTOR_BYTES
        sector_bytes_len = sector_count * SECTOR_BYTES

        def _scan_slot(
            _slot_idx: int = slot_idx,
            _byte_pos: int = byte_pos,
            _sector_bytes_len: int = sector_bytes_len,
        ) -> list[NbtFinding]:
            try:
                prefix = read_range(_byte_pos, 5)
            except Exception as exc:
                return [
                    NbtFinding(
                        code="NBT_MALFORMED_OR_LIMIT",
                        severity="high",
                        path=path,
                        detail=f"Failed to read chunk prefix at slot {_slot_idx}: {exc}",
                        frameable=False,
                    )
                ]
            declared_len, comp_type = _MCA_CHUNK_PREFIX_STRUCT.unpack_from(prefix, 0)
            if declared_len == 0 or (4 + declared_len) > _sector_bytes_len:
                return [
                    NbtFinding(
                        code="NBT_MALFORMED_OR_LIMIT",
                        severity="high",
                        path=path,
                        detail=(
                            f"Invalid chunk declared length {declared_len} at slot {_slot_idx}."
                        ),
                        frameable=False,
                    )
                ]
            if comp_type not in VALID_COMPRESSION_TYPES:
                return [
                    NbtFinding(
                        code="NBT_MALFORMED_OR_LIMIT",
                        severity="high",
                        path=path,
                        detail=f"Unknown chunk compression type {comp_type} at slot {_slot_idx}.",
                        frameable=False,
                    )
                ]
            if (comp_type & EXTERNAL_CHUNK_FLAG) or comp_type not in (
                COMPRESSION_GZIP,
                COMPRESSION_ZLIB,
                COMPRESSION_UNCOMPRESSED,
            ):
                return audit_mca_chunk_nbt(
                    b"",
                    compression_type=comp_type,
                    path=path,
                    slot_idx=_slot_idx,
                )
            payload_size = declared_len - 1
            if payload_size > NBT_MAX_DECOMPRESSED_BYTES:
                return [
                    NbtFinding(
                        code="NBT_PARSE_LIMIT",
                        severity="high",
                        path=path,
                        detail=(
                            f"Chunk slot {_slot_idx} payload ({payload_size} bytes) exceeds "
                            f"maximum allowed size ({NBT_MAX_DECOMPRESSED_BYTES} bytes)."
                        ),
                        frameable=False,
                    )
                ]
            try:
                raw_payload = read_range(_byte_pos + 5, payload_size) if payload_size else b""
            except Exception as exc:
                return [
                    NbtFinding(
                        code="NBT_MALFORMED_OR_LIMIT",
                        severity="high",
                        path=path,
                        detail=f"Failed to read chunk payload at slot {_slot_idx}: {exc}",
                        frameable=False,
                    )
                ]
            return audit_mca_chunk_nbt(
                raw_payload,
                compression_type=comp_type,
                path=path,
                slot_idx=_slot_idx,
            )

        if parent_locations is not None and parent_timestamps is not None:
            header_changed = (
                locations[slot_idx] != parent_locations[slot_idx]
                or timestamps[slot_idx] != parent_timestamps[slot_idx]
            )
            if header_changed:
                file_priority_ops.append(_scan_slot)
            else:
                file_unchanged_ops.append(_scan_slot)
        elif slot_is_changed(slot_idx, byte_pos, byte_pos + sector_bytes_len):
            file_priority_ops.append(_scan_slot)
        else:
            file_unchanged_ops.append(_scan_slot)

    if parent_locations is not None and file_changed and not file_priority_ops:
        # File hash changed despite identical (location, timestamp) entries across all slots
        # (e.g., in-place sector rewrite): prioritize all slots in this file.
        priority_ops.extend(file_unchanged_ops)
    else:
        priority_ops.extend(file_priority_ops)
        unchanged_ops.extend(file_unchanged_ops)


def scan_mca_chunks_for_threats_sync(
    snapshot_store: SnapshotStore,
    files: Sequence[SnapshotFileSpec],
    *,
    max_chunks: int = NBT_MCA_MAX_CHUNKS_PER_COMMIT,
    parent_files: Mapping[str, SnapshotFileSpec] | None = None,
) -> list[NbtFinding]:
    """Bounded post-commit scanner over modified ``region/*.mca`` & ``entities/*.mca`` chunks.

    Supports ``anvil_mca``, ``whole``, and ``fixed_4k`` storage modes and prioritizes
    new or modified chunk slots ahead of unchanged slots within ``max_chunks``.
    """
    if max_chunks <= 0:
        return []

    from peerhost.server.snapshot_store import BlobTooLargeError

    findings: list[NbtFinding] = []
    priority_ops: list[Callable[[], list[NbtFinding]]] = []
    unchanged_ops: list[Callable[[], list[NbtFinding]]] = []

    for spec in files:
        if not is_mca_scan_target(spec.path):
            continue
        parent_spec = parent_files.get(spec.path) if parent_files is not None else None

        if spec.mode == "anvil_mca":
            parent_slots: dict[int, tuple[str, int, int]] | None = None
            if parent_spec is not None and parent_spec.mode == "anvil_mca":
                parent_slots = {
                    c.slot_idx: (c.blob_hash, c.compression_type, c.codec)
                    for c in parent_spec.chunks
                }

            for chunk in spec.chunks:

                def _scan_anvil_chunk(
                    _spec_path: str = spec.path,
                    _chunk: SnapshotChunkSpec = chunk,
                ) -> list[NbtFinding]:
                    if _chunk.compression_type not in (
                        COMPRESSION_GZIP,
                        COMPRESSION_ZLIB,
                        COMPRESSION_UNCOMPRESSED,
                    ):
                        return audit_mca_chunk_nbt(
                            b"",
                            compression_type=_chunk.compression_type,
                            path=_spec_path,
                            slot_idx=_chunk.slot_idx,
                        )
                    try:
                        raw_payload = snapshot_store.read_blob_bytes_bounded_sync(
                            _chunk.blob_hash,
                            max_bytes=NBT_MAX_DECOMPRESSED_BYTES,
                        )
                    except BlobTooLargeError as exc:
                        return [
                            NbtFinding(
                                code="NBT_PARSE_LIMIT",
                                severity="high",
                                path=_spec_path,
                                detail=str(exc),
                                frameable=False,
                            )
                        ]
                    except Exception as exc:
                        logger.debug(
                            "Skipping chunk blob %s for %s[slot=%d]: %s",
                            _chunk.blob_hash,
                            _spec_path,
                            _chunk.slot_idx,
                            exc,
                        )
                        return []
                    # Canonical NBT blobs (codec=1) store raw uncompressed NBT bytes in CAS
                    # even when the on-disk Anvil chunk header uses compression_type=ZLIB.
                    effective_comp = (
                        COMPRESSION_UNCOMPRESSED
                        if _chunk.codec == BLOB_CODEC_CANONICAL_NBT
                        else _chunk.compression_type
                    )
                    return audit_mca_chunk_nbt(
                        raw_payload,
                        compression_type=effective_comp,
                        path=_spec_path,
                        slot_idx=_chunk.slot_idx,
                    )

                is_unchanged = parent_slots is not None and parent_slots.get(chunk.slot_idx) == (
                    chunk.blob_hash,
                    chunk.compression_type,
                    chunk.codec,
                )
                if is_unchanged:
                    unchanged_ops.append(_scan_anvil_chunk)
                else:
                    priority_ops.append(_scan_anvil_chunk)

        elif spec.mode == "whole":
            if spec.size_bytes == 0 or not spec.blob_hash:
                continue
            file_unchanged = (
                parent_spec is not None
                and parent_spec.mode == "whole"
                and parent_spec.blake3_hex == spec.blake3_hex
                and parent_spec.size_bytes == spec.size_bytes
            )
            slice_reader = getattr(snapshot_store, "read_blob_slice_sync", None)
            if callable(slice_reader):
                blob_hash = spec.blob_hash
                parent_header: bytes | None = None
                if (
                    not file_unchanged
                    and parent_spec is not None
                    and parent_spec.mode == "whole"
                    and parent_spec.blob_hash
                    and parent_spec.size_bytes >= HEADER_BYTES
                ):
                    try:
                        candidate_hdr = slice_reader(
                            parent_spec.blob_hash, offset=0, length=HEADER_BYTES
                        )
                        if len(candidate_hdr) == HEADER_BYTES:
                            parent_header = candidate_hdr
                    except Exception:
                        parent_header = None

                def _whole_range_reader(
                    offset: int,
                    length: int,
                    _bh: str = blob_hash,
                    _reader: Callable[..., bytes] = slice_reader,
                ) -> bytes:
                    return _reader(_bh, offset=offset, length=length)

                def _whole_slot_changed(
                    _idx: int,
                    _start: int,
                    _end: int,
                    _unchanged: bool = file_unchanged,
                ) -> bool:
                    return not _unchanged

                _collect_range_reader_mca_ops(
                    path=spec.path,
                    total_size=spec.size_bytes,
                    read_range=_whole_range_reader,
                    slot_is_changed=_whole_slot_changed,
                    priority_ops=priority_ops,
                    unchanged_ops=unchanged_ops,
                    immediate_findings=findings,
                    parent_header=parent_header,
                    file_changed=not file_unchanged,
                )
            elif spec.size_bytes <= _MCA_WHOLE_DIRECT_SPLIT_CAP:
                # Fallback ONLY for minimal test mocks lacking read_blob_slice_sync.
                try:
                    raw_mca = snapshot_store.read_blob_bytes_bounded_sync(
                        spec.blob_hash, max_bytes=_MCA_WHOLE_DIRECT_SPLIT_CAP
                    )
                    split = split_mca_chunks(raw_mca, max_bytes=_MCA_WHOLE_DIRECT_SPLIT_CAP)
                except AnvilFormatError as exc:
                    findings.append(
                        NbtFinding(
                            code="NBT_MALFORMED_OR_LIMIT",
                            severity="high",
                            path=spec.path,
                            detail=f"Malformed whole-mode .mca file: {exc}",
                            frameable=False,
                        )
                    )
                    continue
                except BlobTooLargeError as exc:
                    findings.append(
                        NbtFinding(
                            code="NBT_PARSE_LIMIT",
                            severity="high",
                            path=spec.path,
                            detail=str(exc),
                            frameable=False,
                        )
                    )
                    continue
                except Exception as exc:
                    logger.debug("Skipping whole .mca %s during NBT scan: %s", spec.path, exc)
                    continue

                for slot in split.occupied_slots:
                    slot_payload = split.blobs.get(slot.blob_hash, b"")

                    def _scan_whole_slot(
                        _payload: bytes = slot_payload,
                        _comp: int = slot.compression_type,
                        _path: str = spec.path,
                        _slot_idx: int = slot.slot_idx,
                    ) -> list[NbtFinding]:
                        return audit_mca_chunk_nbt(
                            _payload,
                            compression_type=_comp,
                            path=_path,
                            slot_idx=_slot_idx,
                        )

                    if file_unchanged:
                        unchanged_ops.append(_scan_whole_slot)
                    else:
                        priority_ops.append(_scan_whole_slot)
            else:
                findings.append(
                    NbtFinding(
                        code="NBT_PARSE_LIMIT",
                        severity="high",
                        path=spec.path,
                        detail=(
                            f"Whole-mode .mca file ({spec.size_bytes} bytes) exceeds "
                            f"direct scan cap ({_MCA_WHOLE_DIRECT_SPLIT_CAP} bytes)."
                        ),
                        frameable=False,
                    )
                )

        elif spec.mode in ("fixed_4k", "fixed_64k"):
            if spec.size_bytes == 0 and not spec.chunks:
                continue
            total_size, read_range, spans = _make_fixed_4k_range_reader(snapshot_store, spec)
            file_unchanged = (
                parent_spec is not None
                and parent_spec.mode == spec.mode
                and parent_spec.blake3_hex == spec.blake3_hex
                and parent_spec.size_bytes == spec.size_bytes
            )
            parent_span_map: dict[tuple[int, int], str] | None = None
            if (
                not file_unchanged
                and parent_spec is not None
                and parent_spec.mode == spec.mode
            ):
                p_pos = 0
                parent_span_map = {}
                for pchunk in sorted(parent_spec.chunks, key=lambda c: c.slot_idx):
                    p_end = p_pos + pchunk.payload_size
                    parent_span_map[(p_pos, p_end)] = pchunk.blob_hash
                    p_pos = p_end

            span_starts = [s[0] for s in spans]

            def _fixed_slot_changed(
                _slot_idx: int,
                byte_start: int,
                byte_end: int,
                _unchanged: bool = file_unchanged,
                _spans: list[tuple[int, int, str]] = spans,
                _starts: list[int] = span_starts,
                _pmap: dict[tuple[int, int], str] | None = parent_span_map,
            ) -> bool:
                if _unchanged:
                    return False
                if _pmap is None:
                    return True
                idx = max(0, bisect.bisect_right(_starts, byte_start) - 1)
                while idx < len(_spans):
                    s0, s1, bh = _spans[idx]
                    if s1 <= byte_start:
                        idx += 1
                        continue
                    if s0 >= byte_end:
                        break
                    if _pmap.get((s0, s1)) != bh:
                        return True
                    idx += 1
                return False

            _collect_range_reader_mca_ops(
                path=spec.path,
                total_size=total_size,
                read_range=read_range,
                slot_is_changed=_fixed_slot_changed,
                priority_ops=priority_ops,
                unchanged_ops=unchanged_ops,
                immediate_findings=findings,
            )

    scanned = 0
    for op in priority_ops:
        if scanned >= max_chunks:
            return findings
        scanned += 1
        findings.extend(op())
    for op in unchanged_ops:
        if scanned >= max_chunks:
            return findings
        scanned += 1
        findings.extend(op())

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
    "NBT_MAX_GZIP_MEMBERS",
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
