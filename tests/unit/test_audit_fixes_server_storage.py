"""Regression tests for Fixer 1 security hardening items:
SRV-03, CR-S-01, CR-S-03, SRV-02, SRV-06, SRV-07, CR-S-05, SRV-12.
"""

from __future__ import annotations

import asyncio
import contextlib
import gzip
import json
import sqlite3
import struct
import time
import zlib
from collections.abc import AsyncIterator, Mapping
from pathlib import Path
from typing import Any, Literal

import pytest
from fastapi.testclient import TestClient

from peerhost.server import snapshot_store as snapshot_store_mod
from peerhost.server import world_store as world_store_mod
from peerhost.server.api import world as world_api_mod
from peerhost.server.api.world import BoundedStreamingResponse
from peerhost.server.app import create_app
from peerhost.server.client_logs import ClientLogStore
from peerhost.server.config import ServerSettings
from peerhost.server.nbt_audit import (
    NBT_MAX_GZIP_MEMBERS,
    NbtParseLimitError,
    _decompress_bounded,
    audit_level_dat,
    audit_mca_chunk_nbt,
    audit_playerdata_dat,
    audit_snapshot_commit_sync,
    scan_mca_chunks_for_threats_sync,
)
from peerhost.server.session_store import EpochStaleError
from peerhost.server.snapshot_store import (
    MAX_COMMIT_TOTAL_CHUNKS,
    SnapshotStore,
    SnapshotValidationError,
    StorageBusyError,
)
from peerhost.server.world_store import (
    UploadTimeoutError,
    WorldStore,
    WorldUploadBusyError,
)
from peerhost.shared.anvil import (
    COMPRESSION_ZLIB,
    HEADER_BYTES,
    SECTOR_BYTES,
    split_mca_chunks,
)
from peerhost.shared.files import blake3_bytes, sha256_bytes
from peerhost.shared.phb1 import encode_blob_batch
from peerhost.shared.protocol import (
    API_KEY_HEADER,
    BLOB_BATCH_CONTENT_TYPE,
    EPOCH_HEADER,
    FILE_HASH_HEADER,
    NODE_ID_HEADER,
    ROUTE_WORLD_BLOBS_BATCH,
    ROUTE_WORLD_CLIENT_LOGS,
    ROUTE_WORLD_EVENTS,
    ROUTE_WORLD_FILES,
    ROUTE_WORLD_SESSION,
    ROUTE_WORLD_SNAPSHOTS,
    ClientLogBatchRequest,
    ClientLogEntryIn,
    SnapshotChunkSpec,
    SnapshotFileSpec,
)

# ---------------------------------------------------------------------------
# Pure-stdlib NBT & Anvil test helpers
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


def _encode_nbt_root(compound: dict[str, tuple[int, Any]], *, name: str = "") -> bytes:
    return bytes([TAG_COMPOUND]) + _nbt_str(name) + _encode_payload(TAG_COMPOUND, compound)


def _make_level_dat_nbt(*, allow_commands: int = 0, game_type: int = 0) -> bytes:
    return _encode_nbt_root(
        {
            "Data": (
                TAG_COMPOUND,
                {
                    "allowCommands": (TAG_BYTE, allow_commands),
                    "GameType": (TAG_INT, game_type),
                    "LevelName": (TAG_STRING, "TestWorld"),
                },
            )
        }
    )


def _make_player_dat_nbt(items: list[dict[str, tuple[int, Any]]]) -> bytes:
    return _encode_nbt_root(
        {
            "playerGameType": (TAG_INT, 0),
            "Inventory": (TAG_LIST, (TAG_COMPOUND, items)),
        }
    )


def _make_command_block_chunk_nbt() -> bytes:
    return _encode_nbt_root(
        {
            "block_entities": (
                TAG_LIST,
                (
                    TAG_COMPOUND,
                    [
                        {
                            "id": (TAG_STRING, "minecraft:command_block"),
                            "Command": (TAG_STRING, "/op Evil"),
                            "x": (TAG_INT, 1),
                            "y": (TAG_INT, 64),
                            "z": (TAG_INT, 2),
                        }
                    ],
                ),
            )
        }
    )


def _make_benign_chunk_nbt(tag_num: int = 0) -> bytes:
    return _encode_nbt_root(
        {
            "xPos": (TAG_INT, tag_num),
            "zPos": (TAG_INT, 0),
            "block_entities": (TAG_LIST, (TAG_COMPOUND, [])),
        }
    )


def _build_multi_slot_mca(
    slot_entries: dict[int, tuple[int, bytes]],
) -> bytes:
    """Build a valid ``.mca`` region file from ``slot_idx -> (compression_type, payload)``."""
    locations = bytearray(SECTOR_BYTES)
    timestamps = bytearray(SECTOR_BYTES)
    body = bytearray()
    next_sector = 2
    for slot_idx in sorted(slot_entries):
        comp_type, payload = slot_entries[slot_idx]
        rec = struct.pack("!IB", 1 + len(payload), comp_type) + payload
        sector_count = (len(rec) + SECTOR_BYTES - 1) // SECTOR_BYTES
        padded = rec.ljust(sector_count * SECTOR_BYTES, b"\x00")
        loc_val = (next_sector << 8) | sector_count
        struct.pack_into("!I", locations, slot_idx * 4, loc_val)
        struct.pack_into("!I", timestamps, slot_idx * 4, 1_700_000_000 + slot_idx)
        body.extend(padded)
        next_sector += sector_count
    assert len(locations) + len(timestamps) == HEADER_BYTES
    return bytes(locations) + bytes(timestamps) + bytes(body)


async def _single_chunk_iter(data: bytes) -> AsyncIterator[bytes]:
    if data:
        yield data


def _encode_raw_batch(blobs: list[bytes]) -> bytes:
    return encode_blob_batch([(blake3_bytes(b), b, False) for b in blobs])


async def _upload_blobs(store: SnapshotStore, blobs: list[bytes]) -> list[str]:
    batch = _encode_raw_batch(blobs)
    await store.put_blob_batch(_single_chunk_iter(batch))
    return [blake3_bytes(b) for b in blobs]


def _make_settings(tmp_path: Path, **overrides: Any) -> ServerSettings:
    defaults: dict[str, Any] = {
        "secret_key": "s" * 48,
        "api_key": "k" * 32,
        "admin_key": "a" * 32,
        "storage_dir": tmp_path / "storage",
        "world_dir": tmp_path / "storage" / "world",
        "meta_dir": tmp_path / "storage" / "meta",
        "blobs_dir": tmp_path / "storage" / "blobs",
        "orphan_gc_interval_seconds": 0.0,
        "rate_limit_requests": 500,
    }
    defaults.update(overrides)
    return ServerSettings(**defaults)


def _acquire_host(client: TestClient, host_id: str = "host-1") -> tuple[str, int]:
    resp = client.post(
        ROUTE_WORLD_SESSION,
        json={"host_id": host_id},
        headers={API_KEY_HEADER: "k" * 32},
    )
    assert resp.status_code == 201, resp.text
    body = resp.json()
    return body["token"], int(body["host_epoch"])


def _make_fixed_4k_spec(path: str, raw: bytes) -> tuple[SnapshotFileSpec, list[bytes]]:
    blocks = [raw[i : i + 4096] for i in range(0, len(raw), 4096)]
    chunks = [
        SnapshotChunkSpec(
            slot_idx=idx,
            blob_hash=blake3_bytes(block),
            payload_size=len(block),
            compression_type=0,
            timestamp_sec=0,
        )
        for idx, block in enumerate(blocks)
    ]
    spec = SnapshotFileSpec(
        path=path,
        mode="fixed_4k",
        size_bytes=len(raw),
        mtime_ns=1_700_000_000_000_000_000,
        blake3_hex=blake3_bytes(raw),
        sha256_hex=sha256_bytes(raw),
        chunks=chunks,
    )
    return spec, blocks


# ===========================================================================
# SRV-03: F-04 NBT Anti-Cheat Audit Bypasses
# ===========================================================================


class TestSrv03NbtAuditHardening:
    def test_multimember_gzip_concatenation_and_member_cap(self) -> None:
        raw_nbt = _make_level_dat_nbt(allow_commands=1)
        mid = len(raw_nbt) // 2
        concat_gz = gzip.compress(raw_nbt[:mid]) + gzip.compress(raw_nbt[mid:])

        assert _decompress_bounded(concat_gz, compression="gzip") == raw_nbt
        findings = audit_level_dat(concat_gz)
        codes = {f.code for f in findings}
        assert "LEVEL_ALLOW_COMMANDS" in codes

        # Exceeding NBT_MAX_GZIP_MEMBERS must fail closed with NbtParseLimitError.
        too_many_members = b"".join(gzip.compress(b"A") for _ in range(NBT_MAX_GZIP_MEMBERS + 1))
        with pytest.raises(NbtParseLimitError, match="member count"):
            _decompress_bounded(too_many_members, compression="gzip")

        limit_findings = audit_level_dat(too_many_members)
        assert len(limit_findings) == 1
        assert limit_findings[0].code == "NBT_PARSE_LIMIT"
        assert limit_findings[0].frameable is False

        # Combined decompressed size cap applies across concatenated members.
        part = gzip.compress(b"X" * 600)
        with pytest.raises(NbtParseLimitError):
            _decompress_bounded(part + part, compression="gzip", max_bytes=1000)

    def test_read_spec_bytes_bounded_sorts_fixed_4k_chunks_by_slot_idx(
        self, tmp_path: Path
    ) -> None:
        store = SnapshotStore(
            tmp_path / "meta" / "snapshots.db",
            tmp_path / "blobs",
        )
        try:
            gz_level = gzip.compress(_make_level_dat_nbt(allow_commands=1))
            # Split into 3 small blocks and upload.
            p0, p1, p2 = gz_level[:12], gz_level[12:24], gz_level[24:]
            asyncio.run(_upload_blobs(store, [p0, p1, p2]))

            # Deliberately supply chunks OUT OF ORDER (slot 2, slot 0, slot 1).
            unsorted_chunks = [
                SnapshotChunkSpec(slot_idx=2, blob_hash=blake3_bytes(p2), payload_size=len(p2)),
                SnapshotChunkSpec(slot_idx=0, blob_hash=blake3_bytes(p0), payload_size=len(p0)),
                SnapshotChunkSpec(slot_idx=1, blob_hash=blake3_bytes(p1), payload_size=len(p1)),
            ]
            spec = SnapshotFileSpec(
                path="world/level.dat",
                mode="fixed_4k",
                size_bytes=len(gz_level),
                mtime_ns=1,
                blake3_hex=blake3_bytes(gz_level),
                chunks=unsorted_chunks,
            )
            result = audit_snapshot_commit_sync(store, [spec], world_dir=tmp_path)
            assert any(f.code == "LEVEL_ALLOW_COMMANDS" for f in result.findings)
        finally:
            asyncio.run(store.close())

    def test_fail_closed_on_malformed_nbt_and_parse_limits(self) -> None:
        garbage = b"\xff\xfe\xfd\xfcnot-valid-nbt"

        lvl_findings = audit_level_dat(garbage)
        assert len(lvl_findings) == 1
        assert lvl_findings[0].code == "NBT_MALFORMED_OR_LIMIT"
        assert lvl_findings[0].frameable is False

        player_path = "world/playerdata/12345678-1234-1234-1234-123456789abc.dat"
        plr_findings = audit_playerdata_dat(garbage, path=player_path, op_uuids=frozenset())
        assert len(plr_findings) == 1
        assert plr_findings[0].code == "NBT_MALFORMED_OR_LIMIT"
        assert plr_findings[0].frameable is False

        # Authoritative OP remains exempted for playerdata (32-hex normalized UUID).
        op_findings = audit_playerdata_dat(
            garbage,
            path=player_path,
            op_uuids=frozenset({"12345678123412341234123456789abc"}),
        )
        assert op_findings == []

        mca_findings = audit_mca_chunk_nbt(
            garbage,
            compression_type=COMPRESSION_ZLIB,
            path="world/region/r.0.0.mca",
            slot_idx=3,
        )
        assert len(mca_findings) == 1
        assert mca_findings[0].code == "NBT_MALFORMED_OR_LIMIT"
        assert mca_findings[0].frameable is False

    def test_sign_click_event_unicode_escape_detected_without_false_positives(self) -> None:
        escaped_sign_json = (
            '{"text":"Free Items","clickEvent":{"action":"\\u0072un_command","value":"/op Evil"}}'
        )
        assert "run_command" not in escaped_sign_json

        chunk_raw = _encode_nbt_root(
            {
                "block_entities": (
                    TAG_LIST,
                    (
                        TAG_COMPOUND,
                        [
                            {
                                "id": (TAG_STRING, "minecraft:oak_sign"),
                                "front_text": (
                                    TAG_COMPOUND,
                                    {
                                        "messages": (TAG_LIST, (TAG_STRING, [escaped_sign_json])),
                                    },
                                ),
                            }
                        ],
                    ),
                )
            }
        )
        findings = audit_mca_chunk_nbt(
            zlib.compress(chunk_raw),
            compression_type=COMPRESSION_ZLIB,
            path="world/region/r.0.0.mca",
            slot_idx=7,
        )
        assert any(f.code == "MCA_CLICK_EVENT_SIGN" for f in findings)

        # Benign plain text / JSON sign messages must NOT trigger false positives.
        benign_chunk = _encode_nbt_root(
            {
                "block_entities": (
                    TAG_LIST,
                    (
                        TAG_COMPOUND,
                        [
                            {
                                "id": (TAG_STRING, "minecraft:oak_sign"),
                                "front_text": (
                                    TAG_COMPOUND,
                                    {
                                        "messages": (
                                            TAG_LIST,
                                            (
                                                TAG_STRING,
                                                ["[Shop]", '{"text":"Welcome"}', "Diamond 5g"],
                                            ),
                                        ),
                                    },
                                ),
                            }
                        ],
                    ),
                )
            }
        )
        benign_findings = audit_mca_chunk_nbt(
            zlib.compress(benign_chunk),
            compression_type=COMPRESSION_ZLIB,
            path="world/region/r.0.0.mca",
            slot_idx=8,
        )
        assert benign_findings == []

        # MAJOR-1: 12 nested {"extra": [...]} wrappers (~depth 26) must NOT bypass detection!
        nested_obj: dict[str, Any] = {
            "text": "Click",
            "clickEvent": {"action": "run_command", "value": "/op DeepBypass"},
        }
        for _ in range(12):
            nested_obj = {"text": "", "extra": [nested_obj]}
        deep_chunk = _encode_nbt_root(
            {
                "block_entities": (
                    TAG_LIST,
                    (
                        TAG_COMPOUND,
                        [
                            {
                                "id": (TAG_STRING, "minecraft:oak_sign"),
                                "front_text": (
                                    TAG_COMPOUND,
                                    {
                                        "messages": (
                                            TAG_LIST,
                                            (TAG_STRING, [json.dumps(nested_obj)]),
                                        ),
                                    },
                                ),
                            }
                        ],
                    ),
                )
            }
        )
        deep_findings = audit_mca_chunk_nbt(
            zlib.compress(deep_chunk),
            compression_type=COMPRESSION_ZLIB,
            path="world/region/r.0.0.mca",
            slot_idx=9,
        )
        assert any(f.code == "MCA_CLICK_EVENT_SIGN" for f in deep_findings)

        # Exceeding _SIGN_CLICK_EVENT_MAX_DEPTH (64) must fail CLOSED (detected!).
        bomb_obj: dict[str, Any] = {"text": "innocent"}
        for _ in range(40):
            bomb_obj = {"extra": [bomb_obj]}
        bomb_chunk = _encode_nbt_root(
            {
                "block_entities": (
                    TAG_LIST,
                    (
                        TAG_COMPOUND,
                        [
                            {
                                "id": (TAG_STRING, "minecraft:oak_sign"),
                                "front_text": (
                                    TAG_COMPOUND,
                                    {
                                        "messages": (
                                            TAG_LIST,
                                            (TAG_STRING, [json.dumps(bomb_obj)]),
                                        ),
                                    },
                                ),
                            }
                        ],
                    ),
                )
            }
        )
        bomb_findings = audit_mca_chunk_nbt(
            zlib.compress(bomb_chunk),
            compression_type=COMPRESSION_ZLIB,
            path="world/region/r.0.0.mca",
            slot_idx=10,
        )
        assert any(f.code == "MCA_CLICK_EVENT_SIGN" for f in bomb_findings)

    def test_unqualified_item_ids_normalized_to_minecraft_namespace(self) -> None:
        raw_player = _make_player_dat_nbt(
            [
                {"id": (TAG_STRING, "command_block"), "Count": (TAG_BYTE, 1)},
                {"id": (TAG_STRING, ":command_block"), "Count": (TAG_BYTE, 1)},
                {"id": (TAG_STRING, "  Structure_Block  "), "Count": (TAG_BYTE, 1)},
                {"id": (TAG_STRING, "stone"), "Count": (TAG_BYTE, 64)},
            ]
        )
        findings = audit_playerdata_dat(
            gzip.compress(raw_player),
            path="world/playerdata/aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee.dat",
            op_uuids=frozenset(),
        )
        item_findings = [f for f in findings if f.code == "PLAYER_CONTRABAND_ITEM"]
        assert len(item_findings) == 3
        details = " ".join(f.detail for f in item_findings)
        assert details.count("minecraft:command_block") == 2
        assert "minecraft:structure_block" in details

    def test_mca_unsupported_chunk_compression_emits_anomaly(self) -> None:
        for comp_type in (4, 128, 130):
            findings = audit_mca_chunk_nbt(
                b"\x01\x02\x03\x04",
                compression_type=comp_type,
                path="world/region/r.0.0.mca",
                slot_idx=12,
            )
            assert len(findings) == 1
            assert findings[0].code == "MCA_UNSUPPORTED_CHUNK_COMPRESSION"
            assert findings[0].frameable is False

    def test_scan_mca_chunks_prioritizes_changed_slots_and_supports_all_modes(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        store = SnapshotStore(
            tmp_path / "meta" / "snapshots.db",
            tmp_path / "blobs",
        )
        try:
            # 1) anvil_mca: 10 unchanged benign slots + 1 new malicious slot at index 50.
            benign_payloads = [zlib.compress(_make_benign_chunk_nbt(i)) for i in range(10)]
            evil_payload = zlib.compress(_make_command_block_chunk_nbt())
            asyncio.run(_upload_blobs(store, [*benign_payloads, evil_payload]))

            parent_chunks = [
                SnapshotChunkSpec(
                    slot_idx=i,
                    blob_hash=blake3_bytes(p),
                    payload_size=len(p),
                    compression_type=COMPRESSION_ZLIB,
                    timestamp_sec=100,
                )
                for i, p in enumerate(benign_payloads)
            ]
            parent_spec = SnapshotFileSpec(
                path="world/region/r.0.0.mca",
                mode="anvil_mca",
                size_bytes=HEADER_BYTES + 10 * SECTOR_BYTES,
                mtime_ns=1,
                blake3_hex=blake3_bytes(b"parent"),
                chunks=parent_chunks,
            )
            child_chunks = [
                *parent_chunks,
                SnapshotChunkSpec(
                    slot_idx=50,
                    blob_hash=blake3_bytes(evil_payload),
                    payload_size=len(evil_payload),
                    compression_type=COMPRESSION_ZLIB,
                    timestamp_sec=200,
                ),
            ]
            child_spec = SnapshotFileSpec(
                path="world/region/r.0.0.mca",
                mode="anvil_mca",
                size_bytes=HEADER_BYTES + 11 * SECTOR_BYTES,
                mtime_ns=2,
                blake3_hex=blake3_bytes(b"child"),
                chunks=child_chunks,
            )

            # With max_chunks=2 (< 10 benign slots), changed slot 50 MUST be scanned first!
            prioritized = scan_mca_chunks_for_threats_sync(
                store,
                [child_spec],
                parent_files={parent_spec.path: parent_spec},
                max_chunks=2,
            )
            assert any(f.code == "MCA_COMMAND_BLOCK" for f in prioritized)

            # 2) whole mode .mca (command block + LZ4 compression=4 chunk), routed via slice reader!
            mca_raw = _build_multi_slot_mca(
                {
                    0: (COMPRESSION_ZLIB, evil_payload),
                    1: (4, b"\x04\x22\x4d\x18fake-lz4"),
                }
            )
            asyncio.run(_upload_blobs(store, [mca_raw]))
            whole_spec = SnapshotFileSpec(
                path="world/region/r.1.0.mca",
                mode="whole",
                size_bytes=len(mca_raw),
                mtime_ns=3,
                blake3_hex=blake3_bytes(mca_raw),
                blob_hash=blake3_bytes(mca_raw),
            )
            whole_findings = scan_mca_chunks_for_threats_sync(store, [whole_spec])
            whole_codes = {f.code for f in whole_findings}
            assert "MCA_COMMAND_BLOCK" in whole_codes
            assert "MCA_UNSUPPORTED_CHUNK_COMPRESSION" in whole_codes

            # 3) MAJOR-5: 129-slot whole-mode .mca where only slot 128 changes from parent.
            #    Must NEVER read full blob into RAM and must scan slot 128 within max_chunks=2!
            benign_one = zlib.compress(_make_benign_chunk_nbt(1))
            parent_129_entries: dict[int, tuple[int, bytes]] = {
                slot_i: (COMPRESSION_ZLIB, benign_one) for slot_i in range(129)
            }
            parent_129_raw = _build_multi_slot_mca(parent_129_entries)
            child_129_entries = dict(parent_129_entries)
            child_129_entries[128] = (COMPRESSION_ZLIB, evil_payload)
            child_129_buf = bytearray(_build_multi_slot_mca(child_129_entries))
            # Bump slot 128 timestamp in child header to reflect a Minecraft chunk save.
            struct.pack_into("!I", child_129_buf, SECTOR_BYTES + 128 * 4, 1_800_000_128)
            child_129_raw = bytes(child_129_buf)
            asyncio.run(_upload_blobs(store, [parent_129_raw, child_129_raw]))

            parent_129_spec = SnapshotFileSpec(
                path="world/region/r.9.9.mca",
                mode="whole",
                size_bytes=len(parent_129_raw),
                mtime_ns=10,
                blake3_hex=blake3_bytes(parent_129_raw),
                blob_hash=blake3_bytes(parent_129_raw),
            )
            child_129_spec = SnapshotFileSpec(
                path="world/region/r.9.9.mca",
                mode="whole",
                size_bytes=len(child_129_raw),
                mtime_ns=11,
                blake3_hex=blake3_bytes(child_129_raw),
                blob_hash=blake3_bytes(child_129_raw),
            )

            orig_bounded_read = store.read_blob_bytes_bounded_sync

            def _forbid_full_whole_read(*args: Any, **kwargs: Any) -> bytes:
                raise AssertionError("whole-mode .mca scan must use read_blob_slice_sync!")

            monkeypatch.setattr(store, "read_blob_bytes_bounded_sync", _forbid_full_whole_read)
            try:
                whole_129_findings = scan_mca_chunks_for_threats_sync(
                    store,
                    [child_129_spec],
                    parent_files={parent_129_spec.path: parent_129_spec},
                    max_chunks=2,
                )
                assert any(f.code == "MCA_COMMAND_BLOCK" for f in whole_129_findings)

                # In-place rewrite fallback: identical header (location, timestamp) across all
                # slots yet blake3_hex changed -> all slots treated as priority!
                inplace_child = _build_multi_slot_mca(
                    {0: (COMPRESSION_ZLIB, evil_payload)}
                )
                inplace_parent = _build_multi_slot_mca(
                    {0: (COMPRESSION_ZLIB, benign_one)}
                )
                asyncio.run(_upload_blobs(store, [inplace_parent, inplace_child]))
                inplace_parent_spec = SnapshotFileSpec(
                    path="world/region/r.8.8.mca",
                    mode="whole",
                    size_bytes=len(inplace_parent),
                    mtime_ns=10,
                    blake3_hex=blake3_bytes(inplace_parent),
                    blob_hash=blake3_bytes(inplace_parent),
                )
                inplace_child_spec = SnapshotFileSpec(
                    path="world/region/r.8.8.mca",
                    mode="whole",
                    size_bytes=len(inplace_child),
                    mtime_ns=11,
                    blake3_hex=blake3_bytes(inplace_child),
                    blob_hash=blake3_bytes(inplace_child),
                )
                inplace_findings = scan_mca_chunks_for_threats_sync(
                    store,
                    [inplace_child_spec],
                    parent_files={inplace_parent_spec.path: inplace_parent_spec},
                    max_chunks=1,
                )
                assert any(f.code == "MCA_COMMAND_BLOCK" for f in inplace_findings)
            finally:
                monkeypatch.setattr(store, "read_blob_bytes_bounded_sync", orig_bounded_read)

            # 4) fixed_4k mode .mca (chunks deliberately out-of-order).
            fixed_spec, blocks = _make_fixed_4k_spec("world/region/r.2.0.mca", mca_raw)
            asyncio.run(_upload_blobs(store, blocks))
            fixed_spec_shuffled = fixed_spec.model_copy(
                update={"chunks": list(reversed(fixed_spec.chunks))}
            )
            fixed_findings = scan_mca_chunks_for_threats_sync(store, [fixed_spec_shuffled])
            fixed_codes = {f.code for f in fixed_findings}
            assert "MCA_COMMAND_BLOCK" in fixed_codes
            assert "MCA_UNSUPPORTED_CHUNK_COMPRESSION" in fixed_codes
        finally:
            asyncio.run(store.close())

    def test_upload_world_file_nbt_audit_enforce_and_alert_and_pin(self, tmp_path: Path) -> None:
        evil_level = gzip.compress(_make_level_dat_nbt(allow_commands=1))
        evil_player = gzip.compress(
            _encode_nbt_root(
                {
                    "playerGameType": (TAG_INT, 1),
                    "Inventory": (TAG_LIST, (TAG_COMPOUND, [])),
                }
            )
        )
        player_rel = "world/playerdata/11111111-2222-3333-4444-555555555555.dat"

        # Case A: enforce mode rejects malicious level.dat & playerdata with HTTP 422.
        enforce_settings = _make_settings(tmp_path / "enforce", nbt_audit_mode="enforce")
        enforce_app = create_app(enforce_settings)
        with TestClient(enforce_app, base_url="https://testserver") as client:
            token, epoch = _acquire_host(client)
            r_lvl = client.post(
                f"{ROUTE_WORLD_FILES}/world/level.dat",
                content=evil_level,
                headers={
                    "Authorization": f"Bearer {token}",
                    EPOCH_HEADER: str(epoch),
                    FILE_HASH_HEADER: sha256_bytes(evil_level),
                },
            )
            assert r_lvl.status_code == 422, r_lvl.text
            assert r_lvl.json()["code"] == "NBT_POLICY_VIOLATION"
            assert not (enforce_settings.resolved_world_dir / "world" / "level.dat").exists()

            r_plr = client.post(
                f"{ROUTE_WORLD_FILES}/{player_rel}",
                content=evil_player,
                headers={
                    "Authorization": f"Bearer {token}",
                    EPOCH_HEADER: str(epoch),
                    FILE_HASH_HEADER: sha256_bytes(evil_player),
                },
            )
            assert r_plr.status_code == 422, r_plr.text
            assert not (enforce_settings.resolved_world_dir / player_rel).exists()

            audit_rows, _ = enforce_app.state.audit_log.query(limit=20)
            rejected = [r for r in audit_rows if r.action == "peer_nbt_rejected"]
            assert len(rejected) >= 2
            recent = list(enforce_app.state.recent_events)
            assert any(ev["event"] == "security_alert" for ev in recent)

        # Case B: alert_and_pin accepts upload (201) and emits audit + admin security_alert.
        alert_settings = _make_settings(tmp_path / "alert", nbt_audit_mode="alert_and_pin")
        alert_app = create_app(alert_settings)
        with TestClient(alert_app, base_url="https://testserver") as client:
            token, epoch = _acquire_host(client)
            r_ok = client.post(
                f"{ROUTE_WORLD_FILES}/world/level.dat",
                content=evil_level,
                headers={
                    "Authorization": f"Bearer {token}",
                    EPOCH_HEADER: str(epoch),
                    FILE_HASH_HEADER: sha256_bytes(evil_level),
                },
            )
            assert r_ok.status_code == 201, r_ok.text
            assert (alert_settings.resolved_world_dir / "world" / "level.dat").is_file()
            audit_rows, _ = alert_app.state.audit_log.query(limit=20)
            assert any(r.action == "peer_nbt_alert" for r in audit_rows)
            recent = list(alert_app.state.recent_events)
            assert any(ev["event"] == "security_alert" for ev in recent)

    def test_schedule_mca_nbt_scan_queues_beyond_4_workers_without_dropping(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        async def _run() -> None:
            store = SnapshotStore(tmp_path / "meta" / "snapshots.db", tmp_path / "blobs")
            await store.open()
            try:
                mca_raw = _build_multi_slot_mca(
                    {0: (COMPRESSION_ZLIB, zlib.compress(_make_benign_chunk_nbt(0)))}
                )
                split = split_mca_chunks(mca_raw)
                await _upload_blobs(store, [mca_raw, *split.blobs.values()])
                fixed_spec, fixed_blocks = _make_fixed_4k_spec("world/region/r.2.0.mca", mca_raw)
                await _upload_blobs(store, fixed_blocks)

                # Commit rev 1 as a real parent snapshot so parent_rev=1 lookup succeeds.
                whole_spec = SnapshotFileSpec(
                    path="world/region/r.1.0.mca",
                    mode="whole",
                    size_bytes=len(mca_raw),
                    mtime_ns=1,
                    blake3_hex=blake3_bytes(mca_raw),
                    blob_hash=blake3_bytes(mca_raw),
                )
                await store.commit_snapshot(
                    base_rev=0,
                    host_epoch=1,
                    host_id="host-1",
                    files=[whole_spec],
                )
                anvil_spec = SnapshotFileSpec(
                    path="world/region/r.0.0.mca",
                    mode="anvil_mca",
                    size_bytes=len(mca_raw),
                    mtime_ns=2,
                    blake3_hex=blake3_bytes(mca_raw),
                    chunks=[
                        SnapshotChunkSpec(
                            slot_idx=c.slot_idx,
                            blob_hash=c.blob_hash,
                            payload_size=c.payload_size,
                            compression_type=c.compression_type,
                            timestamp_sec=c.timestamp,
                        )
                        for c in split.occupied_slots
                    ],
                )

                seen_calls: list[tuple[str, bool]] = []

                def _fake_scan(
                    _store: SnapshotStore,
                    files: Any,
                    *,
                    parent_files: Any = None,
                    max_chunks: int = 128,
                ) -> list[Any]:
                    time.sleep(0.03)
                    for spec in files:
                        seen_calls.append((spec.mode, parent_files is not None))
                    return []

                monkeypatch.setattr(world_api_mod, "scan_mca_chunks_for_threats_sync", _fake_scan)

                class _DummyBus:
                    def publish(self, *args: Any, **kwargs: Any) -> int:
                        return 1

                class _DummyState:
                    background_tasks: set[asyncio.Task[Any]]

                    def __init__(self) -> None:
                        self.background_tasks = set()

                state = _DummyState()
                bus = _DummyBus()
                specs_cycle = [anvil_spec, whole_spec, fixed_spec]

                # Enqueue 7 scans (> _MAX_BG_MCA_SCAN_TASKS=4): NONE may be silently dropped.
                for idx in range(7):
                    world_api_mod._schedule_mca_nbt_scan(
                        app_state=state,
                        snapshot_store=store,
                        event_bus=bus,  # type: ignore[arg-type]
                        files=[specs_cycle[idx % 3]],
                        host_id="host-1",
                        client_ip="127.0.0.1",
                        rev=1,
                        parent_rev=1 if idx > 0 else 0,
                    )

                workers = list(getattr(state, "mca_nbt_scan_workers", ()))
                assert 1 <= len(workers) <= 4
                await asyncio.gather(*workers)

                assert len(seen_calls) == 7
                modes_seen = {m for m, _ in seen_calls}
                assert modes_seen == {"anvil_mca", "whole", "fixed_4k"}
                # Calls with parent_rev=1 received non-None parent_files.
                assert sum(1 for _, has_parent in seen_calls if has_parent) == 6
            finally:
                await store.close()

        asyncio.run(_run())


# ===========================================================================
# CR-S-01: Streaming Upload Slowloris & Post-Revocation Semaphore Exhaustion
# ===========================================================================


class TestCrS01StreamingUploadHardening:
    def test_put_blob_batch_semaphore_timeout_bypass_and_http_503(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        async def _run() -> None:
            store = SnapshotStore(
                tmp_path / "meta" / "snapshots.db",
                tmp_path / "blobs",
                max_concurrent_blob_batches=1,
            )
            await store.open()
            try:
                batch = _encode_raw_batch([b"hello-blob"])
                await store._blob_batch_semaphore.acquire()
                try:
                    with pytest.raises(StorageBusyError):
                        await store.put_blob_batch(
                            _single_chunk_iter(batch),
                            acquire_timeout_seconds=0.05,
                        )
                    # bypass_semaphore=True succeeds even when semaphore is saturated.
                    res = await store.put_blob_batch(
                        _single_chunk_iter(batch),
                        bypass_semaphore=True,
                        acquire_timeout_seconds=0.05,
                    )
                    assert res.stored == 1
                finally:
                    store._blob_batch_semaphore.release()
            finally:
                await store.close()

        asyncio.run(_run())

        # Verify HTTP 503 mapping on POST /world/blobs/batch.
        settings = _make_settings(tmp_path / "http503")
        app = create_app(settings)
        with TestClient(app, base_url="https://testserver") as client:
            token, epoch = _acquire_host(client)

            async def _raise_busy(*args: Any, **kwargs: Any) -> Any:
                raise StorageBusyError("Storage busy")

            monkeypatch.setattr(app.state.snapshot_store, "put_blob_batch", _raise_busy)
            resp = client.post(
                ROUTE_WORLD_BLOBS_BATCH,
                content=_encode_raw_batch([b"x"]),
                headers={
                    "Authorization": f"Bearer {token}",
                    "Content-Type": BLOB_BATCH_CONTENT_TYPE,
                    EPOCH_HEADER: str(epoch),
                },
            )
            assert resp.status_code == 503
            assert resp.headers.get("Retry-After") == "5"

    def test_put_blob_batch_max_duration_and_midstream_lease_revocation(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(snapshot_store_mod, "_LEASE_CHECK_INTERVAL_SECONDS", 0.05)

        async def _run() -> None:
            store = SnapshotStore(
                tmp_path / "meta" / "snapshots.db",
                tmp_path / "blobs",
                max_concurrent_blob_batches=1,
            )
            await store.open()
            try:
                batch = _encode_raw_batch([b"frame-1-payload", b"frame-2-payload"])

                # 1) Total max_duration_seconds exceeded -> TimeoutError & clean release.
                async def _slow_stream() -> AsyncIterator[bytes]:
                    for idx in range(0, len(batch), 8):
                        await asyncio.sleep(0.03)
                        yield batch[idx : idx + 8]

                with pytest.raises(TimeoutError):
                    await store.put_blob_batch(
                        _slow_stream(),
                        max_duration_seconds=0.08,
                    )
                assert store._inflight_orphan_bytes == 0
                assert not store._blob_batch_semaphore.locked()

                # 2) Mid-stream stalled dribble revocation aborts promptly and cleans up.
                async def _stalled_mid_batch() -> AsyncIterator[bytes]:
                    split_at = len(batch) // 2
                    yield batch[:split_at]
                    await asyncio.sleep(5.0)
                    yield batch[split_at:]

                lease_calls = 0

                async def _revoking_lease_check() -> None:
                    nonlocal lease_calls
                    lease_calls += 1
                    if lease_calls >= 1:
                        raise EpochStaleError(expected_epoch=1, current_epoch=99)

                t0 = time.monotonic()
                with pytest.raises(EpochStaleError):
                    await store.put_blob_batch(
                        _stalled_mid_batch(),
                        lease_check=_revoking_lease_check,
                    )
                assert (time.monotonic() - t0) < 1.5
                assert lease_calls >= 1
                assert store._inflight_orphan_bytes == 0
                assert not store._blob_batch_semaphore.locked()

                # 3) MAJOR-4: Fast multi-frame upload must NOT hammer lease_check on every frame!
                fast_batch = _encode_raw_batch([f"fast-{i}".encode() for i in range(25)])
                fast_calls = 0

                async def _counting_lease_check() -> None:
                    nonlocal fast_calls
                    fast_calls += 1

                monkeypatch.setattr(snapshot_store_mod, "_LEASE_CHECK_INTERVAL_SECONDS", 5.0)
                res_fast = await store.put_blob_batch(
                    _single_chunk_iter(fast_batch),
                    lease_check=_counting_lease_check,
                )
                assert res_fast.stored == 25
                assert fast_calls <= 1
            finally:
                await store.close()

        asyncio.run(_run())

        # Verify HTTP 408 mapping when put_blob_batch raises TimeoutError.
        settings = _make_settings(tmp_path / "http408")
        app = create_app(settings)
        with TestClient(app, base_url="https://testserver") as client:
            token, epoch = _acquire_host(client)

            async def _raise_timeout(*args: Any, **kwargs: Any) -> Any:
                raise TimeoutError("Blob batch upload exceeded maximum total duration.")

            monkeypatch.setattr(app.state.snapshot_store, "put_blob_batch", _raise_timeout)
            resp = client.post(
                ROUTE_WORLD_BLOBS_BATCH,
                content=_encode_raw_batch([b"x"]),
                headers={
                    "Authorization": f"Bearer {token}",
                    "Content-Type": BLOB_BATCH_CONTENT_TYPE,
                    EPOCH_HEADER: str(epoch),
                },
            )
            assert resp.status_code == 408

    def test_world_store_save_stream_busy_timeout_and_lease_revocation(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.setattr(world_store_mod, "_LEASE_CHECK_INTERVAL_SECONDS", 0.05)

        async def _run() -> None:
            world_dir = tmp_path / "world"
            store = WorldStore(world_dir, max_concurrent_uploads=1)
            payload = b"A" * 1024
            digest = sha256_bytes(payload)

            # 1) Semaphore saturated -> WorldUploadBusyError.
            await store._upload_semaphore.acquire()
            try:
                with pytest.raises(WorldUploadBusyError):
                    await store.save_stream(
                        "world/test.bin",
                        digest,
                        _single_chunk_iter(payload),
                        acquire_timeout_seconds=0.05,
                    )
            finally:
                store._upload_semaphore.release()

            # 2) Total duration deadline -> UploadTimeoutError + cleanup.
            async def _slow_chunks() -> AsyncIterator[bytes]:
                for i in range(0, len(payload), 64):
                    await asyncio.sleep(0.03)
                    yield payload[i : i + 64]

            with pytest.raises(UploadTimeoutError):
                await store.save_stream(
                    "world/test.bin",
                    digest,
                    _slow_chunks(),
                    max_duration_seconds=0.08,
                )
            assert store._inflight_bytes == 0
            assert not store._upload_semaphore.locked()

            # 3) Mid-stream lease revocation while stalled aborts promptly and frees resources.
            async def _stalled_stream() -> AsyncIterator[bytes]:
                yield payload[:128]
                await asyncio.sleep(5.0)
                yield payload[128:]

            calls = 0

            async def _revoke_soon() -> None:
                nonlocal calls
                calls += 1
                if calls >= 1:
                    raise EpochStaleError(expected_epoch=1, current_epoch=5)

            t0 = time.monotonic()
            with pytest.raises(EpochStaleError):
                await store.save_stream(
                    "world/test.bin",
                    digest,
                    _stalled_stream(),
                    lease_check=_revoke_soon,
                )
            assert (time.monotonic() - t0) < 1.5
            assert store._inflight_bytes == 0
            assert not store._upload_semaphore.locked()
            assert not (world_dir / "world" / "test.bin").exists()

        asyncio.run(_run())

        # Verify HTTP 503 and HTTP 408 mapping on POST /world/files/{path}.
        settings = _make_settings(tmp_path / "ws_http")
        app = create_app(settings)
        with TestClient(app, base_url="https://testserver") as client:
            token, epoch = _acquire_host(client)

            async def _raise_ws_busy(*args: Any, **kwargs: Any) -> Any:
                raise WorldUploadBusyError("Too many uploads")

            monkeypatch.setattr(app.state.world_store, "save_stream", _raise_ws_busy)
            r503 = client.post(
                f"{ROUTE_WORLD_FILES}/world/a.bin",
                content=b"abc",
                headers={
                    "Authorization": f"Bearer {token}",
                    EPOCH_HEADER: str(epoch),
                    FILE_HASH_HEADER: sha256_bytes(b"abc"),
                },
            )
            assert r503.status_code == 503
            assert r503.headers.get("Retry-After") == "5"

            async def _raise_ws_timeout(*args: Any, **kwargs: Any) -> Any:
                raise UploadTimeoutError("Timed out")

            monkeypatch.setattr(app.state.world_store, "save_stream", _raise_ws_timeout)
            r408 = client.post(
                f"{ROUTE_WORLD_FILES}/world/a.bin",
                content=b"abc",
                headers={
                    "Authorization": f"Bearer {token}",
                    EPOCH_HEADER: str(epoch),
                    FILE_HASH_HEADER: sha256_bytes(b"abc"),
                },
            )
            assert r408.status_code == 408


# ===========================================================================
# CR-S-03: Coordinator OOM Vectors (Streaming, Dedup, Chunk Cap, Pagination)
# ===========================================================================


class TestCrS03OomHardening:
    def test_snapshot_file_chunk_streaming_and_materialize_avoid_ram_assembly(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        async def _run() -> None:
            store = SnapshotStore(tmp_path / "meta" / "snapshots.db", tmp_path / "blobs")
            await store.open()
            try:
                # Missing when no snapshots exist -> FileNotFoundError.
                with pytest.raises(FileNotFoundError):
                    store.iter_snapshot_file_chunks_sync("world/level.dat")

                whole_data = b"whole-file-payload-" * 500
                fixed_data = (b"F" * 4096) + (b"G" * 4096) + b"tail-123"
                mca_data = _build_multi_slot_mca(
                    {0: (COMPRESSION_ZLIB, zlib.compress(_make_benign_chunk_nbt(42)))}
                )
                mca_split = split_mca_chunks(mca_data)

                fixed_spec, fixed_blocks = _make_fixed_4k_spec("world/fixed.bin", fixed_data)
                await _upload_blobs(
                    store,
                    [whole_data, *fixed_blocks, *mca_split.blobs.values()],
                )

                whole_spec = SnapshotFileSpec(
                    path="world/whole.bin",
                    mode="whole",
                    size_bytes=len(whole_data),
                    mtime_ns=1,
                    blake3_hex=blake3_bytes(whole_data),
                    sha256_hex=sha256_bytes(whole_data),
                    blob_hash=blake3_bytes(whole_data),
                )
                mca_spec = SnapshotFileSpec(
                    path="world/region/r.0.0.mca",
                    mode="anvil_mca",
                    size_bytes=len(mca_data),
                    mtime_ns=1,
                    blake3_hex=blake3_bytes(mca_data),
                    chunks=[
                        SnapshotChunkSpec(
                            slot_idx=c.slot_idx,
                            blob_hash=c.blob_hash,
                            payload_size=c.payload_size,
                            compression_type=c.compression_type,
                            timestamp_sec=c.timestamp,
                        )
                        for c in mca_split.occupied_slots
                    ],
                )
                await store.commit_snapshot(
                    base_rev=0,
                    host_epoch=1,
                    host_id="host-1",
                    files=[whole_spec, fixed_spec, mca_spec],
                )

                # Forbid whole-file RAM assembly for both streaming APIs and materialize!
                def _forbid_assemble(*args: Any, **kwargs: Any) -> bytes:
                    raise AssertionError("_assemble_file_bytes_sync must NOT be called")

                monkeypatch.setattr(store, "_assemble_file_bytes_sync", _forbid_assemble)

                for rel_path, expected in [
                    ("world/whole.bin", whole_data),
                    ("world/fixed.bin", fixed_data),
                    ("world/region/r.0.0.mca", mca_data),
                ]:
                    sync_bytes = b"".join(
                        store.iter_snapshot_file_chunks_sync(rel_path, piece_size=1024)
                    )
                    assert sync_bytes == expected

                    async_parts: list[bytes] = []
                    async for piece in store.stream_snapshot_file_chunks(rel_path, piece_size=1024):
                        async_parts.append(piece)
                    assert b"".join(async_parts) == expected

                # MINOR-1: piece_size < 5 must stream anvil_mca cleanly without negative slicing!
                tiny_pieces = list(
                    store.iter_snapshot_file_chunks_sync("world/region/r.0.0.mca", piece_size=3)
                )
                assert all(1 <= len(p) <= 3 for p in tiny_pieces)
                assert b"".join(tiny_pieces) == mca_data

                # Missing path in committed snapshot raises FileNotFoundError.
                with pytest.raises(FileNotFoundError):
                    store.iter_snapshot_file_chunks_sync("world/does_not_exist.bin")
                with pytest.raises(FileNotFoundError):
                    async for _ in store.stream_snapshot_file_chunks("world/does_not_exist.bin"):
                        pass

                # Closing iterator without advancing MUST still unpin the rev.
                unstarted = store.iter_snapshot_file_chunks_sync("world/whole.bin")
                assert store._pinned_rev_snapshot() == {1}
                unstarted.close()  # type: ignore[attr-defined]
                assert store._pinned_rev_snapshot() == set()

                # Materialize streams directly to temp files and populates stat_cache cleanly.
                ws = WorldStore(tmp_path / "mat_world")
                mat = await store.materialize_to_world_dir(None, ws)
                assert mat.written_files == 3
                assert (tmp_path / "mat_world" / "world" / "whole.bin").read_bytes() == whole_data
                assert (tmp_path / "mat_world" / "world" / "fixed.bin").read_bytes() == fixed_data
                assert (
                    tmp_path / "mat_world" / "world" / "region" / "r.0.0.mca"
                ).read_bytes() == mca_data
            finally:
                await store.close()

        asyncio.run(_run())

    def test_verify_fixed_4k_deduplicates_blob_reads_and_bounds_concurrency(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        async def _run() -> None:
            store = SnapshotStore(tmp_path / "meta" / "snapshots.db", tmp_path / "blobs")
            await store.open()
            try:
                block = b"Z" * 4096
                block_hash = (await _upload_blobs(store, [block]))[0]
                repeat_count = 200
                whole_raw = block * repeat_count
                spec = SnapshotFileSpec(
                    path="world/sparse.bin",
                    mode="fixed_4k",
                    size_bytes=len(whole_raw),
                    mtime_ns=1,
                    blake3_hex=blake3_bytes(whole_raw),
                    chunks=[
                        SnapshotChunkSpec(
                            slot_idx=i,
                            blob_hash=block_hash,
                            payload_size=len(block),
                        )
                        for i in range(repeat_count)
                    ],
                )

                read_calls = 0
                orig_read = store._read_blob_bytes_sync

                def _counting_read(blob_hash_arg: str) -> bytes:
                    nonlocal read_calls
                    read_calls += 1
                    return orig_read(blob_hash_arg)

                monkeypatch.setattr(store, "_read_blob_bytes_sync", _counting_read)
                verified = await store.verify_fixed_4k_specs([spec])
                assert any(entry[0] == "world/sparse.bin" for entry in verified)
                # 200 references to the same 4 KiB blob must stat/read disk ONLY ONCE!
                assert read_calls == 1
                assert store._verify_fixed_4k_semaphore._value == 4
            finally:
                await store.close()

        asyncio.run(_run())

    def test_max_commit_total_chunks_enforced_in_verify_and_commit(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        assert MAX_COMMIT_TOTAL_CHUNKS == 100_000
        monkeypatch.setattr(snapshot_store_mod, "MAX_COMMIT_TOTAL_CHUNKS", 10)

        async def _run() -> None:
            store = SnapshotStore(tmp_path / "meta" / "snapshots.db", tmp_path / "blobs")
            await store.open()
            try:
                block = b"B" * 4096
                block_hash = (await _upload_blobs(store, [block]))[0]
                spec = SnapshotFileSpec(
                    path="world/too_many_chunks.bin",
                    mode="fixed_4k",
                    size_bytes=11 * 4096,
                    mtime_ns=1,
                    blake3_hex=blake3_bytes(block * 11),
                    chunks=[
                        SnapshotChunkSpec(
                            slot_idx=i,
                            blob_hash=block_hash,
                            payload_size=4096,
                        )
                        for i in range(11)
                    ],
                )
                with pytest.raises(SnapshotValidationError, match="total chunk descriptors"):
                    await store.verify_fixed_4k_specs([spec])

                with pytest.raises(SnapshotValidationError, match="total chunk descriptors"):
                    await store.commit_snapshot(
                        base_rev=0,
                        host_epoch=1,
                        host_id="host-1",
                        files=[spec],
                    )
            finally:
                await store.close()

        asyncio.run(_run())

    def test_client_logs_iter_jsonl_keyset_paginates_in_100_row_batches(
        self, tmp_path: Path
    ) -> None:
        store = ClientLogStore(tmp_path / "meta" / "client_logs.db", max_rows=1000)
        try:
            total_rows = 265
            # Ingest in chunks of 50 (within ClientLogBatchRequest limit).
            idx = 0
            while idx < total_rows:
                batch_size = min(50, total_rows - idx)
                batch = ClientLogBatchRequest(
                    host_id="peer-a",
                    session_id="sess-1",
                    entries=[
                        ClientLogEntryIn(
                            ts=f"2026-12-20T00:00:{(idx + j) % 60:02d}Z",
                            level="INFO",
                            logger="peerhost.client.test",
                            message=f"row-{idx + j}",
                        )
                        for j in range(batch_size)
                    ],
                )
                store.ingest_batch(batch, peer_id="peer-a", client_ip="203.0.113.10")
                idx += batch_size

            # Track batch sizes fetched via SQLite query trace on iter_jsonl.
            limits_seen: list[str] = []
            assert store._conn is not None
            store._conn.set_trace_callback(limits_seen.append)
            try:
                exported = [json.loads(line) for line in store.iter_jsonl(max_rows=500)]
            finally:
                store._conn.set_trace_callback(None)

            assert len(exported) == total_rows
            ids = [row["id"] for row in exported]
            assert ids == sorted(ids, reverse=True)
            assert len(set(ids)) == total_rows

            select_queries = [q for q in limits_seen if "FROM client_logs" in q]
            # 265 rows / 100 per batch -> 3 batches (100, 100, 65) + 1 trailing empty check or 3.
            assert len(select_queries) >= 3
            assert any("id <" in q for q in select_queries)
        finally:
            store.close()


# ===========================================================================
# SRV-02: POST /world/blobs/fetch BoundedStreamingResponse Timeouts
# ===========================================================================


class TestSrv02BlobFetchTimeouts:
    def test_fetch_blob_batch_returns_bounded_streaming_response_with_timeouts(
        self, tmp_path: Path
    ) -> None:
        async def _run() -> None:
            settings = _make_settings(tmp_path)
            store = SnapshotStore(tmp_path / "meta" / "snapshots.db", tmp_path / "blobs")
            await store.open()
            try:
                digest = (await _upload_blobs(store, [b"blob-data"]))[0]
                sem = asyncio.Semaphore(1)

                class _FakeRequest:
                    async def body(self) -> bytes:
                        return json.dumps({"hashes": [digest]}).encode("utf-8")

                resp = await world_api_mod.fetch_blob_batch(
                    request=_FakeRequest(),  # type: ignore[arg-type]
                    settings=settings,
                    snapshot_store=store,
                    fetch_semaphore=sem,
                )
                assert isinstance(resp, BoundedStreamingResponse)
                assert resp._idle_timeout_seconds == 30.0
                assert resp._max_duration_seconds == 300.0
                # Semaphore is held while response is open and released once consumed/closed.
                assert sem.locked()
                chunks: list[bytes] = []
                async for part in resp.body_iterator:
                    if isinstance(part, bytes):
                        chunks.append(part)
                assert len(b"".join(chunks)) > 0
                assert not sem.locked()

                # MAJOR-3(a): Calling aclose() BEFORE first __anext__() must release semaphore once!
                resp_unstarted = await world_api_mod.fetch_blob_batch(
                    request=_FakeRequest(),  # type: ignore[arg-type]
                    settings=settings,
                    snapshot_store=store,
                    fetch_semaphore=sem,
                )
                assert sem.locked()
                assert isinstance(
                    resp_unstarted.body_iterator, world_api_mod._GuardedBlobFetchStream
                )
                await resp_unstarted.body_iterator.aclose()
                assert not sem.locked()
                assert sem._value == 1
                # Second aclose() must be idempotent (never double-release semaphore!).
                await resp_unstarted.body_iterator.aclose()
                assert sem._value == 1

                # MAJOR-3(b): Timeout during http.response.start before first __anext__() releases!
                resp_timeout = await world_api_mod.fetch_blob_batch(
                    request=_FakeRequest(),  # type: ignore[arg-type]
                    settings=settings,
                    snapshot_store=store,
                    fetch_semaphore=sem,
                )
                assert isinstance(resp_timeout, BoundedStreamingResponse)
                resp_timeout._idle_timeout_seconds = 0.05
                assert sem.locked()

                async def _stalled_send(_message: Any) -> None:
                    await asyncio.sleep(5.0)

                with pytest.raises(TimeoutError):
                    await resp_timeout.stream_response(_stalled_send)
                assert not sem.locked()
                assert sem._value == 1
            finally:
                await store.close()

        asyncio.run(_run())


# ===========================================================================
# SRV-06: Bounded Durable Snapshot Pinning
# ===========================================================================


class TestSrv06BoundedDurablePinning:
    def test_max_pinned_snapshots_evicts_oldest_auto_pins_and_dedupes_epoch_boundary(
        self, tmp_path: Path
    ) -> None:
        async def _run() -> None:
            store = SnapshotStore(
                tmp_path / "meta" / "snapshots.db",
                tmp_path / "blobs",
                retain_snapshots=2,
                max_pinned_snapshots=3,
            )
            await store.open()
            try:
                # Commit 6 revisions (head = rev 6).
                for r in range(1, 7):
                    data = f"rev-{r}-payload".encode()
                    h = (await _upload_blobs(store, [data]))[0]
                    await store.commit_snapshot(
                        base_rev=r - 1,
                        host_epoch=1,
                        host_id="host-1",
                        files=[
                            SnapshotFileSpec(
                                path="world/data.txt",
                                mode="whole",
                                size_bytes=len(data),
                                mtime_ns=r,
                                blake3_hex=h,
                                blob_hash=h,
                            )
                        ],
                    )
                    # Rev 1 is auto-pinned as 'daily_anchor' on commit; keep it as the oldest
                    # automatic pin so rev 2/3/4 remain unpinned until explicitly pinned below.
                    if r == 2:
                        assert await store.pin_snapshot_durable(2, ttl_seconds=3600, reason="admin")
                    elif r == 3:
                        assert await store.pin_snapshot_durable(
                            3, ttl_seconds=3600, reason="epoch_boundary"
                        )
                        # Duplicate epoch_boundary pin on already-pinned rev 3 must be a no-op!
                        assert (
                            await store.pin_snapshot_durable(
                                3, ttl_seconds=7200, reason="epoch_boundary"
                            )
                            is False
                        )
                    elif r == 4:
                        # 4th active durable pin (1=daily_anchor, 2=admin, 3=epoch_boundary, 4=nbt)
                        # exceeds max_pinned_snapshots=3: oldest automatic pin (rev 1) must be
                        # evicted while admin pin (rev 2) is preserved!
                        assert await store.pin_snapshot_durable(4, ttl_seconds=3600, reason="nbt")
                        assert store._conn is not None
                        mid_revs = [
                            int(row["rev"])
                            for row in store._conn.execute(
                                "SELECT rev FROM snapshots "
                                "WHERE pinned_until IS NOT NULL AND pinned_until > ? "
                                "ORDER BY rev ASC",
                                (time.time(),),
                            ).fetchall()
                        ]
                        assert mid_revs == [2, 3, 4]

                # On rev 5, daily_anchor re-anchors rev 5 -> evicts oldest auto pin (rev 3)
                # while STILL preserving admin pin (rev 2) and enforcing <= 3 active pins!
                assert store._conn is not None
                now = time.time()
                pinned_rows = store._conn.execute(
                    "SELECT rev, pin_reason FROM snapshots "
                    "WHERE pinned_until IS NOT NULL AND pinned_until > ? "
                    "ORDER BY rev ASC",
                    (now,),
                ).fetchall()
                pinned_revs = [int(row["rev"]) for row in pinned_rows]
                assert pinned_revs == [2, 4, 5]
            finally:
                await store.close()

        asyncio.run(_run())

    def test_host_auto_pins_cannot_evict_admin_pins_and_admin_upgrades_nbt_alert(
        self, tmp_path: Path
    ) -> None:
        async def _run() -> None:
            store = SnapshotStore(
                tmp_path / "meta" / "snapshots.db",
                tmp_path / "blobs",
                retain_snapshots=10,
                max_pinned_snapshots=2,
            )
            await store.open()
            try:
                for r in range(1, 5):
                    data = f"admin-protect-{r}".encode()
                    h = (await _upload_blobs(store, [data]))[0]
                    await store.commit_snapshot(
                        base_rev=r - 1,
                        host_epoch=1,
                        host_id="host-1",
                        files=[
                            SnapshotFileSpec(
                                path="world/p.txt",
                                mode="whole",
                                size_bytes=len(data),
                                mtime_ns=r,
                                blake3_hex=h,
                                blob_hash=h,
                            )
                        ],
                    )

                # (a) Pin rev 2 as 'nbt_alert', then upgrade rev 2 to 'admin' -> reason becomes
                #     'admin', and subsequent 'nbt_alert' must NOT downgrade it!
                assert await store.pin_snapshot_durable(2, ttl_seconds=3600, reason="nbt_alert")
                assert await store.pin_snapshot_durable(2, ttl_seconds=7200, reason="admin")
                assert await store.pin_snapshot_durable(2, ttl_seconds=3600, reason="nbt_alert")
                assert store._conn is not None
                row2 = store._conn.execute(
                    "SELECT pin_reason FROM snapshots WHERE rev = 2"
                ).fetchone()
                assert row2 is not None and row2["pin_reason"] == "admin"

                # Fill both max_pinned_snapshots=2 slots with 'admin' pins (revs 2 and 3).
                assert await store.pin_snapshot_durable(3, ttl_seconds=7200, reason="admin")

                # (b) Host-triggered automatic pins on rev 4 MUST return False and NEVER evict
                #     any active 'admin' pin!
                for auto_reason in ("nbt_alert", "daily_anchor", "epoch_boundary"):
                    assert (
                        await store.pin_snapshot_durable(
                            4, ttl_seconds=3600, reason=auto_reason
                        )
                        is False
                    )

                rows = store._conn.execute(
                    "SELECT rev, pin_reason FROM snapshots "
                    "WHERE pinned_until IS NOT NULL AND pinned_until > ? "
                    "ORDER BY rev ASC",
                    (time.time(),),
                ).fetchall()
                assert [(int(r["rev"]), str(r["pin_reason"])) for r in rows] == [
                    (2, "admin"),
                    (3, "admin"),
                ]

                # (c) An expired non-admin pin reason on rev 1 is cleanly replaced on new pin.
                store._conn.execute(
                    "UPDATE snapshots SET pinned_until = ?, pin_reason = 'nbt_alert' WHERE rev = 1",
                    (time.time() - 60.0,),
                )
                # Explicit admin pin on rev 1 IS allowed to evict oldest admin pin (rev 2).
                assert await store.pin_snapshot_durable(1, ttl_seconds=7200, reason="admin")
                row1 = store._conn.execute(
                    "SELECT pin_reason FROM snapshots WHERE rev = 1"
                ).fetchone()
                assert row1 is not None and row1["pin_reason"] == "admin"
            finally:
                await store.close()

        asyncio.run(_run())

    def test_prune_excess_snapshots_enforces_lowered_max_pinned_snapshots(
        self, tmp_path: Path
    ) -> None:
        async def _run() -> None:
            db_path = tmp_path / "meta" / "snapshots.db"
            blobs_dir = tmp_path / "blobs"
            store = SnapshotStore(db_path, blobs_dir, retain_snapshots=10, max_pinned_snapshots=5)
            await store.open()
            try:
                for r in range(1, 6):
                    data = f"v{r}".encode()
                    h = (await _upload_blobs(store, [data]))[0]
                    await store.commit_snapshot(
                        base_rev=r - 1,
                        host_epoch=1,
                        host_id="host-1",
                        files=[
                            SnapshotFileSpec(
                                path="world/f.txt",
                                mode="whole",
                                size_bytes=len(data),
                                mtime_ns=r,
                                blake3_hex=h,
                                blob_hash=h,
                            )
                        ],
                    )
                    if r <= 4:
                        await store.pin_snapshot_durable(r, ttl_seconds=3600, reason="nbt_alert")
            finally:
                await store.close()

            # Re-open with stricter max_pinned_snapshots=2 and retain_snapshots=1 -> commit rev 6.
            store2 = SnapshotStore(db_path, blobs_dir, retain_snapshots=1, max_pinned_snapshots=2)
            await store2.open()
            try:
                data6 = b"v6"
                h6 = (await _upload_blobs(store2, [data6]))[0]
                await store2.commit_snapshot(
                    base_rev=5,
                    host_epoch=1,
                    host_id="host-1",
                    files=[
                        SnapshotFileSpec(
                            path="world/f.txt",
                            mode="whole",
                            size_bytes=len(data6),
                            mtime_ns=6,
                            blake3_hex=h6,
                            blob_hash=h6,
                        )
                    ],
                )
                with sqlite3.connect(db_path) as conn:
                    active_pinned = conn.execute(
                        "SELECT rev FROM snapshots WHERE pinned_until > ?",
                        (time.time(),),
                    ).fetchall()
                assert len(active_pinned) <= 2
            finally:
                await store2.close()

        asyncio.run(_run())


# ===========================================================================
# SRV-07: Dedicated revoked_jti_limiter on api/world.py Routes
# ===========================================================================


class TestSrv07RevokedJtiLimiterIsolation:
    def test_world_routes_record_revoked_jti_in_dedicated_limiter(self, tmp_path: Path) -> None:
        settings = _make_settings(tmp_path)
        app = create_app(settings)
        with TestClient(app, base_url="https://testserver") as client:
            token1, epoch1 = _acquire_host(client, host_id="host-a")
            verified1 = app.state.session_store.decode_token(token1)
            jti1 = verified1.jti

            # Release host-a and acquire host-b so token1 becomes stale/revoked.
            resp_rel = client.delete(
                ROUTE_WORLD_SESSION,
                headers={
                    "Authorization": f"Bearer {token1}",
                    EPOCH_HEADER: str(epoch1),
                },
            )
            assert resp_rel.status_code == 204, resp_rel.text
            _token2, _epoch2 = _acquire_host(client, host_id="host-b")

            key = f"revoked_jti:{jti1}"

            def _bucket_len(limiter: Any, k: str) -> int:
                with limiter._lock:
                    dq = limiter._buckets.get(k)
                    return len(dq) if dq is not None else 0

            # 1) POST /world/snapshots (commit_world_snapshot uses decode_and_check_revoked_bearer)
            r_snap = client.post(
                ROUTE_WORLD_SNAPSHOTS,
                json={"base_rev": 0, "expected_epoch": epoch1, "files": [], "deleted": []},
                headers={"Authorization": f"Bearer {token1}"},
            )
            assert r_snap.status_code in (401, 409)
            assert _bucket_len(app.state.revoked_jti_limiter, key) >= 1
            assert _bucket_len(app.state.auth_failure_limiter, key) == 0

            # 2) POST /world/files/{path}
            before = _bucket_len(app.state.revoked_jti_limiter, key)
            r_up = client.post(
                f"{ROUTE_WORLD_FILES}/world/x.txt",
                content=b"hi",
                headers={
                    "Authorization": f"Bearer {token1}",
                    FILE_HASH_HEADER: sha256_bytes(b"hi"),
                },
            )
            assert r_up.status_code in (401, 409)
            assert _bucket_len(app.state.revoked_jti_limiter, key) > before
            assert _bucket_len(app.state.auth_failure_limiter, key) == 0

            # 3) DELETE /world/files/{path}
            before = _bucket_len(app.state.revoked_jti_limiter, key)
            r_del = client.delete(
                f"{ROUTE_WORLD_FILES}/world/x.txt",
                headers={"Authorization": f"Bearer {token1}"},
            )
            assert r_del.status_code in (401, 409)
            assert _bucket_len(app.state.revoked_jti_limiter, key) > before
            assert _bucket_len(app.state.auth_failure_limiter, key) == 0

            # 4) POST /world/blobs/batch
            before = _bucket_len(app.state.revoked_jti_limiter, key)
            r_batch = client.post(
                ROUTE_WORLD_BLOBS_BATCH,
                content=_encode_raw_batch([b"z"]),
                headers={
                    "Authorization": f"Bearer {token1}",
                    "Content-Type": BLOB_BATCH_CONTENT_TYPE,
                },
            )
            assert r_batch.status_code in (401, 409)
            assert _bucket_len(app.state.revoked_jti_limiter, key) > before
            assert _bucket_len(app.state.auth_failure_limiter, key) == 0


# ===========================================================================
# CR-S-05: Standby Election & SSE Priority Spoofing
# ===========================================================================


class TestCrS05StandbyAndSseSpoofing:
    def test_record_peer_snapshot_sync_rejects_participant_legacy_key(
        self, tmp_path: Path
    ) -> None:
        settings = _make_settings(tmp_path, legacy_api_key_role="participant")
        app = create_app(settings)
        with TestClient(app, base_url="https://testserver") as client:
            # Seed rev 1 directly via SnapshotStore.
            data = b"world-state"
            h = asyncio.run(_upload_blobs(app.state.snapshot_store, [data]))[0]
            asyncio.run(
                app.state.snapshot_store.commit_snapshot(
                    base_rev=0,
                    host_epoch=1,
                    host_id="host-1",
                    files=[
                        SnapshotFileSpec(
                            path="world/a.txt",
                            mode="whole",
                            size_bytes=len(data),
                            mtime_ns=1,
                            blake3_hex=h,
                            blob_hash=h,
                        )
                    ],
                )
            )

            recorded: list[tuple[str, int]] = []
            orig_record = app.state.ws_hub.record_synced_rev

            def _spy_record(peer_id: str, rev: int) -> None:
                recorded.append((peer_id, rev))
                orig_record(peer_id, rev)

            app.state.ws_hub.record_synced_rev = _spy_record

            # Participant legacy key MUST NOT mutate last_synced_rev via X-PeerHost-Node-Id!
            r = client.get(
                f"{ROUTE_WORLD_SNAPSHOTS}/latest",
                headers={
                    API_KEY_HEADER: "k" * 32,
                    NODE_ID_HEADER: "victim-standby",
                },
            )
            assert r.status_code == 200, r.text
            assert recorded == []

        # Host legacy key still records sync as intended.
        host_settings = _make_settings(tmp_path / "host_role", legacy_api_key_role="host")
        host_app = create_app(host_settings)
        with TestClient(host_app, base_url="https://testserver") as client:
            data = b"world-state"
            h = asyncio.run(_upload_blobs(host_app.state.snapshot_store, [data]))[0]
            asyncio.run(
                host_app.state.snapshot_store.commit_snapshot(
                    base_rev=0,
                    host_epoch=1,
                    host_id="host-1",
                    files=[
                        SnapshotFileSpec(
                            path="world/a.txt",
                            mode="whole",
                            size_bytes=len(data),
                            mtime_ns=1,
                            blake3_hex=h,
                            blob_hash=h,
                        )
                    ],
                )
            )
            recorded_host: list[tuple[str, int]] = []
            host_app.state.ws_hub.record_synced_rev = lambda p, rv: recorded_host.append((p, rv))
            r_host = client.get(
                f"{ROUTE_WORLD_SNAPSHOTS}/latest",
                headers={
                    API_KEY_HEADER: "k" * 32,
                    NODE_ID_HEADER: "legit-node",
                },
            )
            assert r_host.status_code == 200
            assert recorded_host == [("legit-node", 1)]

    def test_subscribe_world_events_binds_peer_id_strictly_to_principal(
        self, tmp_path: Path
    ) -> None:
        settings = _make_settings(tmp_path)
        app = create_app(settings)
        with TestClient(app, base_url="https://testserver") as client:
            observed_peer_ids: list[str | None] = []
            orig_subscribe = app.state.event_bus.subscribe

            @contextlib.asynccontextmanager
            async def _spy_subscribe(
                channel: str,
                client_ip: str,
                *,
                peer_id: str | None = None,
                last_event_id: int | None = None,
            ) -> AsyncIterator[AsyncIterator[Any]]:
                observed_peer_ids.append(peer_id)

                async def _empty() -> AsyncIterator[Any]:
                    if False:
                        yield None

                yield _empty()

            app.state.event_bus.subscribe = _spy_subscribe
            try:
                # 1) Legacy API key + spoofed X-PeerHost-Node-Id -> peer_id MUST be None!
                r_legacy = client.get(
                    ROUTE_WORLD_EVENTS,
                    headers={
                        API_KEY_HEADER: "k" * 32,
                        NODE_ID_HEADER: "designated-standby",
                    },
                )
                assert r_legacy.status_code == 200
                assert observed_peer_ids[-1] is None

                # 2) Registered per-peer token -> peer_id MUST be bound principal.peer_id!
                _, alice_token = asyncio.run(
                    app.state.peer_registry.issue_peer("alice", role="participant")
                )
                r_peer = client.get(
                    ROUTE_WORLD_EVENTS,
                    headers={
                        API_KEY_HEADER: alice_token,
                        NODE_ID_HEADER: "designated-standby",
                    },
                )
                assert r_peer.status_code == 200
                assert observed_peer_ids[-1] == "alice"
            finally:
                app.state.event_bus.subscribe = orig_subscribe


# ===========================================================================
# SRV-12: Legacy Key POST /world/client-logs Impersonation & SSE Flood
# ===========================================================================


class TestSrv12ClientLogsImpersonationAndSseFlood:
    def test_legacy_client_logs_prefixed_and_sse_rate_limited_by_ip(
        self, tmp_path: Path
    ) -> None:
        settings = _make_settings(
            tmp_path,
            client_log_rate_limit_per_minute=100,
        )
        app = create_app(settings)
        with TestClient(app, base_url="https://testserver") as client:
            published_sse: list[dict[str, Any]] = []
            orig_pub = app.state.client_logs._publish_fn

            def _capture_pub(event: str, data: dict[str, Any], *, channel: str = "admin") -> int:
                if event == "client_log" and channel == "admin":
                    published_sse.append(data)
                return orig_pub(event, data, channel=channel) if orig_pub else 1

            app.state.client_logs._publish_fn = _capture_pub

            # 1) Legacy key trying to impersonate registered peer "alice" gets "legacy:alice".
            r1 = client.post(
                ROUTE_WORLD_CLIENT_LOGS,
                json={
                    "host_id": "alice",
                    "session_id": "s1",
                    "entries": [
                        {
                            "ts": "2026-12-20T00:00:00Z",
                            "level": "ERROR",
                            "logger": "test",
                            "message": "spoofed",
                        }
                    ],
                },
                headers={API_KEY_HEADER: "k" * 32},
            )
            assert r1.status_code == 202, r1.text

            # Empty host_id falls back to "legacy:peer" (and traversal host_id is rejected 422).
            r_bad = client.post(
                ROUTE_WORLD_CLIENT_LOGS,
                json={
                    "host_id": "../evil",
                    "session_id": "s-bad",
                    "entries": [
                        {
                            "ts": "2026-12-20T00:00:01Z",
                            "level": "INFO",
                            "logger": "test",
                            "message": "bad-host",
                        }
                    ],
                },
                headers={API_KEY_HEADER: "k" * 32},
            )
            assert r_bad.status_code == 422

            r2 = client.post(
                ROUTE_WORLD_CLIENT_LOGS,
                json={
                    "host_id": "",
                    "session_id": "s2",
                    "entries": [
                        {
                            "ts": "2026-12-20T00:00:01Z",
                            "level": "INFO",
                            "logger": "test",
                            "message": "empty-host",
                        }
                    ],
                },
                headers={API_KEY_HEADER: "k" * 32},
            )
            assert r2.status_code == 202, r2.text

            rows, _ = app.state.client_logs.query(limit=20)
            stored_peers = {row.peer_id for row in rows}
            assert "legacy:alice" in stored_peers
            assert "legacy:peer" in stored_peers
            assert "alice" not in stored_peers

            # 2) Rotating host_id 14 more times from the same IP must cap Admin SSE at 10 total!
            for idx in range(14):
                r_flood = client.post(
                    ROUTE_WORLD_CLIENT_LOGS,
                    json={
                        "host_id": f"rotator-{idx}",
                        "session_id": f"s-rot-{idx}",
                        "entries": [
                            {
                                "ts": f"2026-12-20T00:00:{idx + 2:02d}Z",
                                "level": "ERROR",
                                "logger": "test",
                                "message": f"flood-{idx}",
                            }
                        ],
                    },
                    headers={API_KEY_HEADER: "k" * 32},
                )
                assert r_flood.status_code == 202

            # 1 from r1 + 14 from loop = 15 ERROR batches from same IP -> strictly capped at 10!
            assert len(published_sse) == 10

    def test_client_log_store_sse_ip_limiter_normalizes_ipv6_prefix(
        self, tmp_path: Path
    ) -> None:
        published: list[Mapping[str, Any]] = []

        def _publish(
            event: str,
            data: Mapping[str, Any],
            *,
            channel: Literal["world", "admin"] = "world",
            priority_peer_id: str | None = None,
        ) -> int:
            del event, channel, priority_peer_id
            published.append(data)
            return len(published)

        store = ClientLogStore(
            tmp_path / "meta" / "client_logs.db",
            event_bus=_publish,
            sse_rate_limit_per_peer=10,
        )
        try:
            for idx in range(15):
                batch = ClientLogBatchRequest(
                    host_id=f"peer-{idx}",
                    session_id=f"s-{idx}",
                    entries=[
                        ClientLogEntryIn(
                            ts="2026-12-20T00:00:00Z",
                            level="ERROR",
                            logger="test",
                            message=f"err-{idx}",
                        )
                    ],
                )
                store.ingest_batch(
                    batch,
                    peer_id=f"legacy:peer-{idx}",
                    client_ip=f"2001:db8:abcd:0001::{idx + 1}",
                )
            # All 15 addresses share the same IPv6 /64 -> Admin SSE strictly capped at 10!
            assert len(published) == 10
        finally:
            store.close()
