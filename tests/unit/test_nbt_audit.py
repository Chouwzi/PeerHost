"""Unit and integration tests for Wave 3 F-04 pure-Python NBT auditing & peer audit trail."""

from __future__ import annotations

import asyncio
import gzip
import json
import sqlite3
import struct
import time
import zlib
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from peerhost.server.app import create_app
from peerhost.server.config import ServerSettings
from peerhost.server.nbt_audit import (
    NBT_MAX_DECOMPRESSED_BYTES,
    NbtFormatError,
    NbtParseLimitError,
    audit_level_dat,
    audit_mca_chunk_nbt,
    audit_playerdata_dat,
    load_authoritative_op_uuids,
    parse_nbt_bytes,
    scan_mca_chunks_for_threats_sync,
)
from peerhost.shared.anvil import COMPRESSION_ZLIB, split_mca_chunks
from peerhost.shared.files import blake3_bytes, sha256_bytes
from peerhost.shared.phb1 import encode_blob_batch
from peerhost.shared.protocol import SnapshotChunkSpec, SnapshotFileSpec

# ---------------------------------------------------------------------------
# Minimal NBT encoder test helpers (pure stdlib)
# ---------------------------------------------------------------------------

TAG_END = 0
TAG_BYTE = 1
TAG_SHORT = 2
TAG_INT = 3
TAG_LONG = 4
TAG_FLOAT = 5
TAG_DOUBLE = 6
TAG_BYTE_ARRAY = 7
TAG_STRING = 8
TAG_LIST = 9
TAG_COMPOUND = 10
TAG_INT_ARRAY = 11
TAG_LONG_ARRAY = 12


def _nbt_str(text: str) -> bytes:
    encoded = text.encode("utf-8")
    return struct.pack(">H", len(encoded)) + encoded


def _encode_payload(tag_type: int, value: Any) -> bytes:
    if tag_type == TAG_BYTE:
        return struct.pack(">b", int(value))
    if tag_type == TAG_SHORT:
        return struct.pack(">h", int(value))
    if tag_type == TAG_INT:
        return struct.pack(">i", int(value))
    if tag_type == TAG_LONG:
        return struct.pack(">q", int(value))
    if tag_type == TAG_FLOAT:
        return struct.pack(">f", float(value))
    if tag_type == TAG_DOUBLE:
        return struct.pack(">d", float(value))
    if tag_type == TAG_BYTE_ARRAY:
        raw = bytes(value)
        return struct.pack(">i", len(raw)) + raw
    if tag_type == TAG_STRING:
        return _nbt_str(str(value))
    if tag_type == TAG_LIST:
        elem_type, items = value
        out = bytearray([elem_type])
        out.extend(struct.pack(">i", len(items)))
        for item in items:
            out.extend(_encode_payload(elem_type, item))
        return bytes(out)
    if tag_type == TAG_COMPOUND:
        out = bytearray()
        for key, (child_type, child_val) in value.items():
            out.append(child_type)
            out.extend(_nbt_str(key))
            out.extend(_encode_payload(child_type, child_val))
        out.append(TAG_END)
        return bytes(out)
    if tag_type == TAG_INT_ARRAY:
        out = bytearray(struct.pack(">i", len(value)))
        for v in value:
            out.extend(struct.pack(">i", int(v)))
        return bytes(out)
    if tag_type == TAG_LONG_ARRAY:
        out = bytearray(struct.pack(">i", len(value)))
        for v in value:
            out.extend(struct.pack(">q", int(v)))
        return bytes(out)
    raise ValueError(f"Unsupported tag type {tag_type}")


def encode_nbt_root(compound: dict[str, tuple[int, Any]], *, name: str = "") -> bytes:
    return bytes([TAG_COMPOUND]) + _nbt_str(name) + _encode_payload(TAG_COMPOUND, compound)


def _build_single_chunk_mca(
    chunk_nbt_raw: bytes,
    *,
    slot_idx: int = 0,
    compression_type: int = COMPRESSION_ZLIB,
) -> bytes:
    compressed = zlib.compress(chunk_nbt_raw)
    payload_len = 1 + len(compressed)
    chunk_record = struct.pack("!IB", payload_len, compression_type) + compressed
    sector_count = (len(chunk_record) + 4095) // 4096
    padded_chunk = chunk_record.ljust(sector_count * 4096, b"\x00")
    locations = [0] * 1024
    timestamps = [0] * 1024
    locations[slot_idx] = (2 << 8) | sector_count
    timestamps[slot_idx] = 1_700_000_000
    header = struct.pack("!1024I", *locations) + struct.pack("!1024I", *timestamps)
    return header + padded_chunk


def _server_settings(tmp_path: Path, **overrides: Any) -> ServerSettings:
    defaults: dict[str, Any] = {
        "secret_key": "s" * 48,
        "api_key": "k" * 32,
        "admin_key": "a" * 32,
        "storage_dir": tmp_path / "storage",
        "world_dir": tmp_path / "storage" / "world",
        "meta_dir": tmp_path / "storage" / "meta",
        "blobs_dir": tmp_path / "storage" / "blobs",
        "orphan_gc_interval_seconds": 0.0,
    }
    defaults.update(overrides)
    return ServerSettings(**defaults)


def _upload_and_commit(
    client: TestClient,
    *,
    headers: dict[str, str],
    base_rev: int,
    expected_epoch: int,
    file_entries: list[tuple[str, bytes]],
) -> Any:
    blob_items: list[tuple[str, bytes, bool]] = []
    file_specs: list[dict[str, Any]] = []
    for rel_path, data in file_entries:
        h = blake3_bytes(data)
        blob_items.append((h, data, False))
        file_specs.append(
            {
                "path": rel_path,
                "mode": "whole",
                "size_bytes": len(data),
                "blake3_hex": h,
                "sha256_hex": sha256_bytes(data),
                "blob_hash": h,
                "mtime_ns": int(time.time_ns()),
                "chunks": [],
            }
        )
    wire = encode_blob_batch(blob_items)
    up = client.post(
        "/world/blobs/batch",
        content=wire,
        headers={**headers, "Content-Type": "application/octet-stream"},
    )
    assert up.status_code in (200, 201), up.text
    return client.post(
        "/world/snapshots",
        json={
            "expected_epoch": expected_epoch,
            "base_rev": base_rev,
            "files": file_specs,
            "deleted": [],
            "note": "test-nbt",
        },
        headers=headers,
    )


# ---------------------------------------------------------------------------
# 1. Pure-Python NBT parser & DoS bounds
# ---------------------------------------------------------------------------


class TestNbtParserAndLimits:
    def test_parses_all_tag_types_raw_zlib_and_gzip(self) -> None:
        compound: dict[str, tuple[int, Any]] = {
            "b": (TAG_BYTE, -7),
            "s": (TAG_SHORT, 1234),
            "i": (TAG_INT, -987654),
            "l": (TAG_LONG, 1234567890123),
            "f": (TAG_FLOAT, 1.5),
            "d": (TAG_DOUBLE, -2.25),
            "ba": (TAG_BYTE_ARRAY, b"\x01\x02\x03"),
            "str": (TAG_STRING, "hello-world"),
            "list": (TAG_LIST, (TAG_STRING, ["vanilla", "custom"])),
            "nested": (TAG_COMPOUND, {"flag": (TAG_BYTE, 1)}),
            "ia": (TAG_INT_ARRAY, [1, -2, 3]),
            "la": (TAG_LONG_ARRAY, [10, -20]),
        }
        raw = encode_nbt_root(compound, name="Root")

        for encoded in (raw, zlib.compress(raw), gzip.compress(raw)):
            root_name, parsed = parse_nbt_bytes(encoded)
            assert root_name == "Root"
            assert parsed["b"] == -7
            assert parsed["s"] == 1234
            assert parsed["i"] == -987654
            assert parsed["l"] == 1234567890123
            assert parsed["f"] == pytest.approx(1.5)
            assert parsed["d"] == pytest.approx(-2.25)
            assert parsed["ba"] == b"\x01\x02\x03"
            assert parsed["str"] == "hello-world"
            assert parsed["list"] == ["vanilla", "custom"]
            assert parsed["nested"] == {"flag": 1}
            assert parsed["ia"] == [1, -2, 3]
            assert parsed["la"] == [10, -20]

    def test_rejects_decompression_size_bomb(self) -> None:
        bomb = gzip.compress(b"\x00" * (NBT_MAX_DECOMPRESSED_BYTES + 65_536))
        with pytest.raises(NbtParseLimitError):
            parse_nbt_bytes(bomb)

    def test_rejects_high_expansion_ratio_above_floor(self) -> None:
        # 256 KiB of zeros compresses to < 500 bytes (> 500:1 expansion ratio, well above 4 KiB).
        bomb = zlib.compress(b"\x00" * (256 * 1024))
        with pytest.raises(NbtParseLimitError):
            parse_nbt_bytes(bomb)

    def test_rejects_excessive_nesting_depth(self) -> None:
        inner: dict[str, tuple[int, Any]] = {"leaf": (TAG_BYTE, 1)}
        for _ in range(36):
            inner = {"c": (TAG_COMPOUND, inner)}
        raw = encode_nbt_root(inner)
        with pytest.raises(NbtParseLimitError):
            parse_nbt_bytes(raw)

    def test_rejects_excessive_entry_count(self) -> None:
        items = [1] * 10_050
        raw = encode_nbt_root({"flood": (TAG_LIST, (TAG_BYTE, items))})
        with pytest.raises(NbtParseLimitError):
            parse_nbt_bytes(raw)

    def test_rejects_truncated_nbt_with_format_error(self) -> None:
        raw = encode_nbt_root({"Data": (TAG_COMPOUND, {"GameType": (TAG_INT, 0)})})
        with pytest.raises(NbtFormatError):
            parse_nbt_bytes(raw[:-3])


# ---------------------------------------------------------------------------
# 2. level.dat & playerdata/<uuid>.dat rules
# ---------------------------------------------------------------------------


class TestLevelDatAudit:
    def test_clean_survival_level_dat_has_no_findings(self) -> None:
        raw = gzip.compress(
            encode_nbt_root(
                {
                    "Data": (
                        TAG_COMPOUND,
                        {
                            "allowCommands": (TAG_BYTE, 0),
                            "GameType": (TAG_INT, 0),
                            "DataPacks": (
                                TAG_COMPOUND,
                                {"Enabled": (TAG_LIST, (TAG_STRING, ["vanilla"]))},
                            ),
                        },
                    )
                }
            )
        )
        assert audit_level_dat(raw, path="world/level.dat") == []

    def test_detects_allow_commands_creative_gametype_and_custom_datapack(self) -> None:
        raw = gzip.compress(
            encode_nbt_root(
                {
                    "Data": (
                        TAG_COMPOUND,
                        {
                            "allowCommands": (TAG_BYTE, 1),
                            "GameType": (TAG_INT, 1),
                            "DataPacks": (
                                TAG_COMPOUND,
                                {
                                    "Enabled": (
                                        TAG_LIST,
                                        (TAG_STRING, ["vanilla", "file/backdoor.zip"]),
                                    )
                                },
                            ),
                        },
                    )
                }
            )
        )
        findings = audit_level_dat(raw, path="world/level.dat")
        by_code = {f.code: f for f in findings}
        assert "LEVEL_ALLOW_COMMANDS" in by_code
        assert by_code["LEVEL_ALLOW_COMMANDS"].frameable is False
        assert "LEVEL_CREATIVE_GAMETYPE" in by_code
        assert by_code["LEVEL_CREATIVE_GAMETYPE"].frameable is False
        assert "LEVEL_NON_VANILLA_DATAPACK" in by_code
        assert by_code["LEVEL_NON_VANILLA_DATAPACK"].frameable is True

    def test_gzip_bomb_level_dat_produces_non_frameable_parse_limit_finding(self) -> None:
        bomb = gzip.compress(b"\x00" * (256 * 1024))
        findings = audit_level_dat(bomb, path="world/level.dat")
        assert len(findings) == 1
        assert findings[0].code == "NBT_PARSE_LIMIT"
        assert findings[0].frameable is False


class TestPlayerdataAudit:
    PLAYER_UUID = "550e8400-e29b-41d4-a716-446655440000"
    OP_UUID = "11111111-2222-4333-8444-555555555555"

    def test_op_uuid_exempt_from_creative_abilities_and_contraband_alerts(
        self, tmp_path: Path
    ) -> None:
        (tmp_path / "ops.json").write_text(
            json.dumps([{"uuid": self.OP_UUID.upper(), "name": "Admin", "level": 4}]),
            encoding="utf-8",
        )
        op_uuids = load_authoritative_op_uuids(tmp_path)
        raw = gzip.compress(
            encode_nbt_root(
                {
                    "playerGameType": (TAG_INT, 1),
                    "abilities": (
                        TAG_COMPOUND,
                        {
                            "instabuild": (TAG_BYTE, 1),
                            "invulnerable": (TAG_BYTE, 1),
                            "mayfly": (TAG_BYTE, 1),
                        },
                    ),
                    "Inventory": (
                        TAG_LIST,
                        (
                            TAG_COMPOUND,
                            [
                                {
                                    "id": (TAG_STRING, "minecraft:command_block"),
                                    "Count": (TAG_BYTE, 64),
                                }
                            ],
                        ),
                    ),
                }
            )
        )
        findings = audit_playerdata_dat(
            raw,
            path=f"world/playerdata/{self.OP_UUID}.dat",
            op_uuids=op_uuids,
        )
        assert findings == []

    def test_non_op_gamemode_and_abilities_are_non_frameable(self) -> None:
        raw = gzip.compress(
            encode_nbt_root(
                {
                    "playerGameType": (TAG_INT, 1),
                    "abilities": (
                        TAG_COMPOUND,
                        {
                            "instabuild": (TAG_BYTE, 1),
                            "invulnerable": (TAG_BYTE, 0),
                            "mayfly": (TAG_BYTE, 1),
                        },
                    ),
                }
            )
        )
        findings = audit_playerdata_dat(
            raw,
            path=f"world/playerdata/{self.PLAYER_UUID}.dat",
            op_uuids=frozenset(),
        )
        by_code = {f.code: f for f in findings}
        assert "PLAYER_NON_OP_GAMEMODE" in by_code
        assert by_code["PLAYER_NON_OP_GAMEMODE"].frameable is False
        assert "PLAYER_NON_OP_ABILITIES" in by_code
        assert by_code["PLAYER_NON_OP_ABILITIES"].frameable is False

    def test_non_op_contraband_enchants_legacy_and_modern_stacks_attrs_and_shulker_are_frameable(
        self,
    ) -> None:
        shulker_item: dict[str, tuple[int, Any]] = {
            "id": (TAG_STRING, "minecraft:shulker_box"),
            "count": (TAG_INT, 1),
            "components": (
                TAG_COMPOUND,
                {
                    "minecraft:container": (
                        TAG_LIST,
                        (
                            TAG_COMPOUND,
                            [
                                {
                                    "slot": (TAG_INT, 0),
                                    "item": (
                                        TAG_COMPOUND,
                                        {
                                            "id": (TAG_STRING, "minecraft:command_block"),
                                            "count": (TAG_INT, 1),
                                        },
                                    ),
                                }
                            ],
                        ),
                    )
                },
            ),
        }
        legacy_sword: dict[str, tuple[int, Any]] = {
            "id": (TAG_STRING, "minecraft:netherite_sword"),
            "Count": (TAG_BYTE, 100),
            "tag": (
                TAG_COMPOUND,
                {
                    "Enchantments": (
                        TAG_LIST,
                        (
                            TAG_COMPOUND,
                            [
                                {
                                    "id": (TAG_STRING, "minecraft:sharpness"),
                                    "lvl": (TAG_SHORT, 255),
                                }
                            ],
                        ),
                    ),
                    "AttributeModifiers": (
                        TAG_LIST,
                        (
                            TAG_COMPOUND,
                            [
                                {
                                    "AttributeName": (
                                        TAG_STRING,
                                        "minecraft:generic.attack_damage",
                                    ),
                                    "Amount": (TAG_DOUBLE, 9999.0),
                                }
                            ],
                        ),
                    ),
                },
            ),
        }
        modern_bow: dict[str, tuple[int, Any]] = {
            "id": (TAG_STRING, "minecraft:bow"),
            "count": (TAG_INT, 1),
            "components": (
                TAG_COMPOUND,
                {
                    "minecraft:enchantments": (
                        TAG_COMPOUND,
                        {
                            "levels": (
                                TAG_COMPOUND,
                                {"minecraft:power": (TAG_INT, 50)},
                            )
                        },
                    )
                },
            ),
        }
        raw = gzip.compress(
            encode_nbt_root(
                {
                    "playerGameType": (TAG_INT, 0),
                    "XpLevel": (TAG_INT, 5000),
                    "Inventory": (TAG_LIST, (TAG_COMPOUND, [legacy_sword, modern_bow])),
                    "EnderItems": (TAG_LIST, (TAG_COMPOUND, [shulker_item])),
                }
            )
        )
        findings = audit_playerdata_dat(
            raw,
            path=f"world/playerdata/{self.PLAYER_UUID}.dat",
            op_uuids=frozenset(),
        )
        codes = {f.code for f in findings}
        assert "PLAYER_CONTRABAND_ITEM" in codes
        assert "PLAYER_OVERENCHANTED_ITEM" in codes
        assert "PLAYER_OVERSIZED_STACK" in codes
        assert "PLAYER_EXTREME_ATTRIBUTE" in codes
        assert "PLAYER_EXTREME_XP" in codes
        # All item/enchant/stack/attribute/XP anomalies MUST be frameable=True!
        assert all(f.frameable is True for f in findings)


# ---------------------------------------------------------------------------
# 3. Bounded .mca chunk scanner (command blocks & run_command signs)
# ---------------------------------------------------------------------------


class TestMcaChunkScanner:
    def test_detects_command_block_and_run_command_sign_and_minecart(self) -> None:
        chunk_nbt = encode_nbt_root(
            {
                "block_entities": (
                    TAG_LIST,
                    (
                        TAG_COMPOUND,
                        [
                            {
                                "id": (TAG_STRING, "minecraft:command_block"),
                                "Command": (TAG_STRING, "op Griefer"),
                            },
                            {
                                "id": (TAG_STRING, "minecraft:sign"),
                                "front_text": (
                                    TAG_COMPOUND,
                                    {
                                        "messages": (
                                            TAG_LIST,
                                            (
                                                TAG_STRING,
                                                [
                                                    json.dumps(
                                                        {
                                                            "text": "Free diamonds",
                                                            "clickEvent": {
                                                                "action": "run_command",
                                                                "value": "/op Griefer",
                                                            },
                                                        }
                                                    )
                                                ],
                                            ),
                                        )
                                    },
                                ),
                            },
                        ],
                    ),
                ),
                "Entities": (
                    TAG_LIST,
                    (
                        TAG_COMPOUND,
                        [
                            {
                                "id": (TAG_STRING, "minecraft:command_block_minecart"),
                                "Command": (TAG_STRING, "give @a bedrock 64"),
                            }
                        ],
                    ),
                ),
            }
        )
        findings = audit_mca_chunk_nbt(
            zlib.compress(chunk_nbt),
            compression_type=COMPRESSION_ZLIB,
            path="world/region/r.0.0.mca",
            slot_idx=0,
        )
        codes = {f.code for f in findings}
        assert "MCA_COMMAND_BLOCK" in codes
        assert "MCA_CLICK_EVENT_SIGN" in codes
        assert all(f.frameable is True for f in findings)

    def test_scan_mca_chunks_respects_max_chunks_cap(self, tmp_path: Path) -> None:
        from peerhost.server.snapshot_store import SnapshotStore

        store = SnapshotStore(tmp_path / "s.db", tmp_path / "blobs")
        store.open_sync()
        try:
            clean_chunk = zlib.compress(
                encode_nbt_root({"block_entities": (TAG_LIST, (TAG_COMPOUND, []))})
            )
            bad_chunk = zlib.compress(
                encode_nbt_root(
                    {
                        "block_entities": (
                            TAG_LIST,
                            (
                                TAG_COMPOUND,
                                [
                                    {
                                        "id": (TAG_STRING, "minecraft:command_block"),
                                        "Command": (TAG_STRING, "op Bad"),
                                    }
                                ],
                            ),
                        )
                    }
                )
            )
            h_clean = blake3_bytes(clean_chunk)
            h_bad = blake3_bytes(bad_chunk)
            # Store blobs directly via async put_blob_batch
            wire = encode_blob_batch([(h_clean, clean_chunk, False), (h_bad, bad_chunk, False)])

            async def _put() -> None:
                async def _it() -> Any:
                    yield wire

                await store.put_blob_batch(_it())

            asyncio.run(_put())
            # Put 2 clean chunks first, then the bad chunk at index 2.
            spec = SnapshotFileSpec(
                path="world/region/r.0.0.mca",
                mode="anvil_mca",
                size_bytes=16384,
                blake3_hex=blake3_bytes(b"hdr"),
                blob_hash=None,
                chunks=[
                    SnapshotChunkSpec(
                        slot_idx=0,
                        compression_type=COMPRESSION_ZLIB,
                        timestamp_sec=1,
                        payload_size=len(clean_chunk),
                        blob_hash=h_clean,
                    ),
                    SnapshotChunkSpec(
                        slot_idx=1,
                        compression_type=COMPRESSION_ZLIB,
                        timestamp_sec=1,
                        payload_size=len(clean_chunk),
                        blob_hash=h_clean,
                    ),
                    SnapshotChunkSpec(
                        slot_idx=2,
                        compression_type=COMPRESSION_ZLIB,
                        timestamp_sec=1,
                        payload_size=len(bad_chunk),
                        blob_hash=h_bad,
                    ),
                ],
            )
            # Cap of 2 chunks stops before chunk 2; cap of 3 detects it!
            assert scan_mca_chunks_for_threats_sync(store, [spec], max_chunks=2) == []
            detected = scan_mca_chunks_for_threats_sync(store, [spec], max_chunks=3)
            assert any(f.code == "MCA_COMMAND_BLOCK" for f in detected)
        finally:
            store.close_sync()


# ---------------------------------------------------------------------------
# 4. End-to-end Coordinator HTTP integration (alert_and_pin, enforce, mca, peer audit)
# ---------------------------------------------------------------------------


class TestCoordinatorNbtAuditAndPeerAudit:
    PLAYER_UUID = "550e8400-e29b-41d4-a716-446655440000"

    def _clean_level(self) -> bytes:
        return gzip.compress(
            encode_nbt_root(
                {
                    "Data": (
                        TAG_COMPOUND,
                        {
                            "allowCommands": (TAG_BYTE, 0),
                            "GameType": (TAG_INT, 0),
                        },
                    )
                }
            )
        )

    def _cheated_level(self) -> bytes:
        return gzip.compress(
            encode_nbt_root(
                {
                    "Data": (
                        TAG_COMPOUND,
                        {
                            "allowCommands": (TAG_BYTE, 1),
                            "GameType": (TAG_INT, 0),
                        },
                    )
                }
            )
        )

    def _contraband_player(self) -> bytes:
        return gzip.compress(
            encode_nbt_root(
                {
                    "playerGameType": (TAG_INT, 0),
                    "Inventory": (
                        TAG_LIST,
                        (
                            TAG_COMPOUND,
                            [
                                {
                                    "id": (TAG_STRING, "minecraft:netherite_sword"),
                                    "Count": (TAG_BYTE, 1),
                                    "tag": (
                                        TAG_COMPOUND,
                                        {
                                            "Enchantments": (
                                                TAG_LIST,
                                                (
                                                    TAG_COMPOUND,
                                                    [
                                                        {
                                                            "id": (
                                                                TAG_STRING,
                                                                "minecraft:sharpness",
                                                            ),
                                                            "lvl": (TAG_SHORT, 255),
                                                        }
                                                    ],
                                                ),
                                            )
                                        },
                                    ),
                                }
                            ],
                        ),
                    ),
                }
            )
        )

    def test_default_alert_and_pin_accepts_commit_pins_parent_7d_and_audits(
        self, tmp_path: Path
    ) -> None:
        settings = _server_settings(tmp_path)
        assert settings.nbt_audit_mode == "alert_and_pin"
        app = create_app(settings)

        with TestClient(app, base_url="https://testserver") as client:
            claim = client.post(
                "/world/session",
                json={"host_id": "host-1"},
                headers={"X-API-Key": "k" * 32},
            )
            assert claim.status_code == 201
            tok = claim.json()["token"]
            epoch = claim.json()["host_epoch"]
            hdr = {"Authorization": f"Bearer {tok}", "X-PeerHost-Epoch": str(epoch)}

            # Rev 1: clean level.dat
            r1 = _upload_and_commit(
                client,
                headers=hdr,
                base_rev=0,
                expected_epoch=epoch,
                file_entries=[("world/level.dat", self._clean_level())],
            )
            assert r1.status_code == 201
            assert r1.json()["rev"] == 1

            # Rev 2: allowCommands=1 + contraband sword -> 201 + 7-day durable pin on rev 1 + alert!
            r2 = _upload_and_commit(
                client,
                headers=hdr,
                base_rev=1,
                expected_epoch=epoch,
                file_entries=[
                    ("world/level.dat", self._cheated_level()),
                    (f"world/playerdata/{self.PLAYER_UUID}.dat", self._contraband_player()),
                ],
            )
            assert r2.status_code == 201, r2.text
            assert r2.json()["rev"] == 2

            # Verify parent_rev (rev 1) is durably pinned in snapshots.db for ~7 days.
            conn = sqlite3.connect(settings.resolved_meta_dir / "snapshots.db")
            try:
                row = conn.execute(
                    "SELECT pinned_until, pin_reason FROM snapshots WHERE rev = 1"
                ).fetchone()
            finally:
                conn.close()
            assert row is not None
            assert row[0] is not None and float(row[0]) > time.time() + 6 * 86_400
            assert "nbt" in str(row[1])

            # Verify audit_log captured peer_session_claim + peer_nbt_alert.
            entries, _ = app.state.audit_log.query(limit=50)
            actions = [(e.actor, e.action, e.result) for e in entries]
            assert ("peer:host-1", "peer_session_claim", "ok") in actions
            assert any(e.actor == "peer:host-1" and e.action == "peer_nbt_alert" for e in entries)

            # Verify recent_events includes security_alert.
            recent = list(app.state.recent_events)
            assert any(ev["event"] == "security_alert" for ev in recent)

            # Verify policy denial & session release are also audited under peer:host-1.
            denied_up = client.post(
                "/world/files/ops.json",
                content=b"[]",
                headers={**hdr, "X-File-Hash": sha256_bytes(b"[]")},
            )
            assert denied_up.status_code == 403
            rel = client.delete("/world/session", headers=hdr)
            assert rel.status_code == 204

            entries_after, _ = app.state.audit_log.query(limit=50)
            actions_after = [(e.actor, e.action, e.result) for e in entries_after]
            assert ("peer:host-1", "peer_policy_denied", "denied") in actions_after
            assert ("peer:host-1", "peer_session_release", "ok") in actions_after

    def test_enforce_mode_rejects_non_frameable_422_but_never_frames_honest_host_for_items(
        self, tmp_path: Path
    ) -> None:
        settings = _server_settings(tmp_path, nbt_audit_mode="enforce")
        app = create_app(settings)

        with TestClient(app, base_url="https://testserver") as client:
            claim = client.post(
                "/world/session",
                json={"host_id": "honest-host"},
                headers={"X-API-Key": "k" * 32},
            )
            tok = claim.json()["token"]
            epoch = claim.json()["host_epoch"]
            hdr = {"Authorization": f"Bearer {tok}", "X-PeerHost-Epoch": str(epoch)}

            # Rev 1: clean baseline
            r1 = _upload_and_commit(
                client,
                headers=hdr,
                base_rev=0,
                expected_epoch=epoch,
                file_entries=[("world/level.dat", self._clean_level())],
            )
            assert r1.status_code == 201

            # Non-frameable allowCommands=1 MUST return 422 NBT_POLICY_VIOLATION in enforce mode!
            r_bad = _upload_and_commit(
                client,
                headers=hdr,
                base_rev=1,
                expected_epoch=epoch,
                file_entries=[("world/level.dat", self._cheated_level())],
            )
            assert r_bad.status_code == 422, r_bad.text
            body = r_bad.json()
            assert body["code"] == "NBT_POLICY_VIOLATION"
            assert any(f["code"] == "LEVEL_ALLOW_COMMANDS" for f in body["findings"])

            # Frameable contraband sword MUST STILL succeed (201) + alert + 7d pin on rev 1!
            r_item = _upload_and_commit(
                client,
                headers=hdr,
                base_rev=1,
                expected_epoch=epoch,
                file_entries=[
                    (f"world/playerdata/{self.PLAYER_UUID}.dat", self._contraband_player())
                ],
            )
            assert r_item.status_code == 201, r_item.text
            assert r_item.json()["rev"] == 2

            entries, _ = app.state.audit_log.query(limit=50)
            assert any(
                e.actor == "peer:honest-host"
                and e.action == "peer_nbt_rejected"
                and e.result == "denied"
                for e in entries
            )
            assert any(
                e.actor == "peer:honest-host" and e.action == "peer_nbt_alert" for e in entries
            )

    def test_async_mca_scan_pins_parent_and_alerts_on_command_block(self, tmp_path: Path) -> None:
        settings = _server_settings(tmp_path, nbt_audit_mode="alert_and_pin")
        app = create_app(settings)

        chunk_nbt = encode_nbt_root(
            {
                "block_entities": (
                    TAG_LIST,
                    (
                        TAG_COMPOUND,
                        [
                            {
                                "id": (TAG_STRING, "minecraft:command_block"),
                                "Command": (TAG_STRING, "op Attacker"),
                            }
                        ],
                    ),
                )
            }
        )
        mca_bytes = _build_single_chunk_mca(chunk_nbt, slot_idx=0)
        split = split_mca_chunks(mca_bytes)
        occupied = [s for s in split.slots if s is not None]
        assert len(occupied) == 1
        slot = occupied[0]
        blob_bytes = split.blobs[slot.blob_hash]

        with TestClient(app, base_url="https://testserver") as client:
            claim = client.post(
                "/world/session",
                json={"host_id": "host-mca"},
                headers={"X-API-Key": "k" * 32},
            )
            tok = claim.json()["token"]
            epoch = claim.json()["host_epoch"]
            hdr = {"Authorization": f"Bearer {tok}", "X-PeerHost-Epoch": str(epoch)}

            r1 = _upload_and_commit(
                client,
                headers=hdr,
                base_rev=0,
                expected_epoch=epoch,
                file_entries=[("world/level.dat", self._clean_level())],
            )
            assert r1.status_code == 201

            wire = encode_blob_batch([(slot.blob_hash, blob_bytes, False)])
            up = client.post(
                "/world/blobs/batch",
                content=wire,
                headers={**hdr, "Content-Type": "application/octet-stream"},
            )
            assert up.status_code in (200, 201)

            r2 = client.post(
                "/world/snapshots",
                json={
                    "expected_epoch": epoch,
                    "base_rev": 1,
                    "files": [
                        {
                            "path": "world/region/r.0.0.mca",
                            "mode": "anvil_mca",
                            "size_bytes": len(mca_bytes),
                            "blake3_hex": blake3_bytes(mca_bytes),
                            "sha256_hex": sha256_bytes(mca_bytes),
                            "blob_hash": None,
                            "mtime_ns": int(time.time_ns()),
                            "chunks": [
                                {
                                    "slot_idx": slot.slot_idx,
                                    "compression_type": slot.compression_type,
                                    "timestamp_sec": slot.timestamp,
                                    "payload_size": slot.payload_size,
                                    "blob_hash": slot.blob_hash,
                                }
                            ],
                        }
                    ],
                    "deleted": [],
                },
                headers=hdr,
            )
            assert r2.status_code == 201, r2.text

            # Wait briefly for background MCA scanner task to finish.
            deadline = time.monotonic() + 5.0
            found_alert = False
            while time.monotonic() < deadline:
                entries, _ = app.state.audit_log.query(limit=50)
                if any(
                    e.action == "peer_nbt_alert" and "MCA_COMMAND_BLOCK" in e.detail
                    for e in entries
                ):
                    found_alert = True
                    break
                time.sleep(0.05)
            assert found_alert, "Expected async .mca scanner to record MCA_COMMAND_BLOCK alert"

            conn = sqlite3.connect(settings.resolved_meta_dir / "snapshots.db")
            try:
                row = conn.execute(
                    "SELECT pinned_until, pin_reason FROM snapshots WHERE rev = 1"
                ).fetchone()
            finally:
                conn.close()
            assert row is not None
            assert row[0] is not None and float(row[0]) > time.time() + 6 * 86_400
