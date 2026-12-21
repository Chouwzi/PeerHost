"""Unit tests for Task 1: Policy bloat exclusions, fixed_64k, wire-compat schemas, and NBT codec."""

from __future__ import annotations

import gzip
import importlib
import json
import struct
import subprocess
import sys
import time
import tracemalloc
import types
import zlib
from typing import Any

import pytest
from pydantic import ValidationError

from peerhost.shared.anvil import (
    BLOB_CODEC_CANONICAL_NBT,
    BLOB_CODEC_RAW,
    COMPRESSION_GZIP,
    COMPRESSION_LZ4,
    COMPRESSION_UNCOMPRESSED,
    COMPRESSION_ZLIB,
    EXTERNAL_CHUNK_FLAG,
    FIXED_64K_BLOCK_BYTES,
    FIXED_BLOCK_BYTES,
    LZ4_JAVA_MAGIC,
    AnvilFormatError,
    assemble_fixed_blocks,
    split_fixed_blocks,
)
from peerhost.shared.files import EMPTY_BLAKE3
from peerhost.shared.nbt_codec import (
    MAX_NBT_DEPTH,
    MAX_RAW_NBT_BYTES,
    ChunkPruneInfo,
    NbtCodecError,
    NbtDecompressionLimitError,
    NbtFormatError,
    decode_anvil_chunk_nbt,
    decompress_gzip_bounded,
    encode_anvil_chunk_zlib,
    parse_chunk_prune_metadata,
    parse_chunk_tickets_forced,
    parse_entities_have_protected,
    parse_forced_chunks,
    parse_level_dat_spawn,
)
from peerhost.shared.policy import DEFAULT_IGNORED_PATTERNS, DEFAULT_SYNC_POLICY
from peerhost.shared.protocol import (
    BLOB_FLAG_RAW,
    BLOB_FLAG_ZSTD,
    MAX_BLOBS_FETCH_REQUEST,
    MAX_PEER_DISK_MB,
    MAX_SQLITE_INT64,
    ROUTE_WORLD_BLOBS_PRESIGN,
    BlobPresignRequest,
    BlobPresignResponse,
    PeerMetricsReport,
    PeerRankEntry,
    PresignedPackEntry,
    PresignedPackRange,
    SnapshotChunkSpec,
    SnapshotCommitRequest,
    SnapshotDeltaResponse,
    SnapshotDiffEntry,
    SnapshotFileSpec,
    SnapshotSummary,
    WsMetricsMessage,
)

# ---------------------------------------------------------------------------
# Minimal NBT encoder helpers (test fixtures only)
# ---------------------------------------------------------------------------

_TAG_END = 0
_TAG_BYTE = 1
_TAG_SHORT = 2
_TAG_INT = 3
_TAG_LONG = 4
_TAG_FLOAT = 5
_TAG_DOUBLE = 6
_TAG_BYTE_ARRAY = 7
_TAG_STRING = 8
_TAG_LIST = 9
_TAG_COMPOUND = 10
_TAG_INT_ARRAY = 11
_TAG_LONG_ARRAY = 12


def _nbt_str(text: str) -> bytes:
    raw = text.encode("utf-8")
    return struct.pack(">H", len(raw)) + raw


def _nbt_named(tag_id: int, name: str, payload: bytes) -> bytes:
    return struct.pack(">B", tag_id) + _nbt_str(name) + payload


def _nbt_compound(entries: list[bytes]) -> bytes:
    return b"".join(entries) + b"\x00"


def _nbt_root(entries: list[bytes], name: str = "") -> bytes:
    return _nbt_named(_TAG_COMPOUND, name, _nbt_compound(entries))


def _nbt_byte(name: str, val: int) -> bytes:
    return _nbt_named(_TAG_BYTE, name, struct.pack(">b", val))


def _nbt_int(name: str, val: int) -> bytes:
    return _nbt_named(_TAG_INT, name, struct.pack(">i", val))


def _nbt_long(name: str, val: int) -> bytes:
    return _nbt_named(_TAG_LONG, name, struct.pack(">q", val))


def _nbt_string(name: str, val: str) -> bytes:
    return _nbt_named(_TAG_STRING, name, _nbt_str(val))


def _nbt_int_array(name: str, vals: list[int]) -> bytes:
    body = struct.pack(f">i{len(vals)}i", len(vals), *vals)
    return _nbt_named(_TAG_INT_ARRAY, name, body)


def _nbt_long_array(name: str, vals: list[int]) -> bytes:
    body = struct.pack(f">i{len(vals)}q", len(vals), *vals)
    return _nbt_named(_TAG_LONG_ARRAY, name, body)


def _nbt_list(name: str, elem_type: int, encoded_elements: list[bytes]) -> bytes:
    header = struct.pack(">Bi", elem_type, len(encoded_elements))
    return _nbt_named(_TAG_LIST, name, header + b"".join(encoded_elements))


def _pack_mc_chunk_pos_long(cx: int, cz: int) -> int:
    """Java ChunkPos.asLong(cx, cz) signed 64-bit encoding."""
    return struct.unpack("<q", struct.pack("<ii", cx, cz))[0]


def _make_lz4_java_frame(
    method: int,
    wire: bytes,
    decompressed_len: int,
    *,
    level: int = 6,
    checksum: int = 0x12345678,
) -> bytes:
    hdr = struct.pack("<BIII", method | level, len(wire), decompressed_len, checksum)
    return LZ4_JAVA_MAGIC + hdr + wire


# ---------------------------------------------------------------------------
# 1. Policy bloat exclusions vs gameplay-critical preservation
# ---------------------------------------------------------------------------


class TestPolicyBloatExclusions:
    def test_existing_patterns_preserved(self) -> None:
        for required in (
            "session.lock",
            "*.tmp",
            "*.log",
            "ftbbackups*/*",
            "backups/*",
            "simplebackups/*",
            "peerhost_void_standby/*",
        ):
            assert required in DEFAULT_IGNORED_PATTERNS

    @pytest.mark.parametrize(
        "bloat_path",
        [
            "world/data/DistantHorizons.sqlite",
            "world/data/DistantHorizons.sqlite-wal",
            "world/DIM-1/data/distanthorizons.sqlite-shm",
            "bluemap/web/maps/world/tiles/0/0.prbm",
            "plugins/BlueMap/web/maps/overworld/live/players.json",
            "plugins/dynmap/web/tiles/world/flat/0_0.png",
            "plugins/squaremap/web/tiles/world/0/0_0.png",
            "plugins/pl3xmap/web/tiles/world/0/0_0.png",
            "plugins/CoreProtect/database.db",
            "plugins/coreprotect/database.db-wal",
            "plugins/CoreProtect/database.db-shm",
            "world/data/custom.db-wal",
            "world/data/custom.db-shm",
            "world/data/cache.sqlite-wal",
            "world/data/cache.sqlite-shm",
            "java_pid4242.hprof",
            "dumps/oom.hprof",
            "ftbackups/2026-12-20.zip",
            "ftbackups2/world.tar.gz",
            "ftbbackups2/world.zip",
            "aromabackup/world-01.zip",
            "drivebackup/world-01.zip",
            "ebackup/world-01.zip",
            "serverbackup/world-01.zip",
            "local/ftbchunks/data/player-cache.dat",
            "xaero/minimap/world.txt",
            "xaeroworldmap/overworld/0_0.zip",
            "journeymap/data/mp/world/overworld/0_0.png",
            "voicechat_recordings/session-1.wav",
        ],
    )
    def test_bloat_paths_are_ignored(self, bloat_path: str) -> None:
        assert DEFAULT_SYNC_POLICY.is_ignored(bloat_path) is True
        allowed, reason = DEFAULT_SYNC_POLICY.can_upload(bloat_path)
        assert allowed is False
        assert reason is not None
        assert DEFAULT_SYNC_POLICY.should_include_in_manifest(bloat_path) is False

    @pytest.mark.parametrize(
        "gameplay_path",
        [
            "world/ftbchunks/claims.snbt",
            "world/ftbchunks/data/claims.snbt",
            "world/ftbquests/progress.snbt",
            "ftbquests/chapters/start.snbt",
            "world/ftbteams/party.snbt",
            "ftbteams/teams.snbt",
            "world/data/ae2/cells/cell_0.dat",
            "data/ae2/storage.dat",
            "world/data/refinedstorage_disks.dat",
            "refinedstorage_disks.dat",
            "world/data/create_tracks.dat",
            "create_tracks.dat",
            "plugins/BlueMap/core.conf",
            "plugins/dynmap/configuration.txt",
            "world/region/r.0.0.mca",
        ],
    )
    def test_gameplay_and_config_paths_remain_allowed(self, gameplay_path: str) -> None:
        assert DEFAULT_SYNC_POLICY.is_ignored(gameplay_path) is False
        assert DEFAULT_SYNC_POLICY.can_upload(gameplay_path) == (True, None)
        assert DEFAULT_SYNC_POLICY.should_include_in_manifest(gameplay_path) is True

    @pytest.mark.parametrize(
        "server_config_path",
        [
            "world/serverconfig/create-server.toml",
            "serverconfig/ftbchunks-world.snbt",
            "plugins/CoreProtect/config.yml",
        ],
    )
    def test_server_managed_config_paths_not_bloat_ignored_but_f03_restricted(
        self, server_config_path: str
    ) -> None:
        # Must NOT be treated as ignored mod bloat (remains synced from Coordinator manifest),
        # while PR #15 F-03 restricts Host client uploads to prevent privilege/config tampering.
        assert DEFAULT_SYNC_POLICY.is_ignored(server_config_path) is False
        assert DEFAULT_SYNC_POLICY.should_include_in_manifest(server_config_path) is True
        allowed, reason = DEFAULT_SYNC_POLICY.can_upload(server_config_path)
        assert allowed is False and reason is not None


# ---------------------------------------------------------------------------
# 2. fixed_64k & Anvil codec constants
# ---------------------------------------------------------------------------


class TestFixed64kAndAnvilConstants:
    def test_constants_exact_values(self) -> None:
        assert FIXED_BLOCK_BYTES == 4096
        assert FIXED_64K_BLOCK_BYTES == 65_536
        assert BLOB_CODEC_RAW == 0
        assert BLOB_CODEC_CANONICAL_NBT == 1

    def test_fixed_64k_split_and_assemble_roundtrip(self) -> None:
        block_a = b"A" * FIXED_64K_BLOCK_BYTES
        block_b = bytes(range(256)) * (FIXED_64K_BLOCK_BYTES // 256)
        tail = b"tail-bytes-12345"
        payload = block_a + block_b + block_a + tail

        split = split_fixed_blocks(payload, block_size=FIXED_64K_BLOCK_BYTES)
        assert split.block_size == FIXED_64K_BLOCK_BYTES
        assert split.total_size == len(payload)
        assert len(split.block_hashes) == 4
        assert split.block_hashes[0] == split.block_hashes[2]
        assert len(split.blobs) == 3  # block_a deduplicated

        reassembled = assemble_fixed_blocks(
            split.block_hashes,
            split.blobs.__getitem__,
            expected_size=split.total_size,
        )
        assert reassembled == payload

        # Tampered block fails BLAKE3 verification.
        bad_blobs = dict(split.blobs)
        bad_blobs[split.block_hashes[1]] = b"Z" * FIXED_64K_BLOCK_BYTES
        with pytest.raises(AnvilFormatError, match="BLAKE3 mismatch"):
            assemble_fixed_blocks(
                split.block_hashes,
                bad_blobs.__getitem__,
                expected_size=split.total_size,
            )


# ---------------------------------------------------------------------------
# 3. Wire-compatible protocol additions
# ---------------------------------------------------------------------------


class TestWireCompatProtocol:
    def test_snapshot_file_mode_accepts_fixed_64k(self) -> None:
        spec = SnapshotFileSpec(
            path="world/data/large.dat",
            mode="fixed_64k",
            size_bytes=131_072,
            blake3_hex=EMPTY_BLAKE3,
        )
        assert spec.mode == "fixed_64k"
        diff = SnapshotDiffEntry(path="world/data/large.dat", mode="fixed_64k")
        assert diff.mode == "fixed_64k"

    def test_snapshot_chunk_spec_wire_compat_zero_omission(self) -> None:
        default_chunk = SnapshotChunkSpec(
            slot_idx=7,
            compression_type=2,
            timestamp_sec=1234,
            payload_size=512,
            blob_hash=EMPTY_BLAKE3,
        )
        assert default_chunk.codec == 0
        assert default_chunk.raw_size == 0

        dumped = default_chunk.model_dump()
        assert "codec" not in dumped
        assert "raw_size" not in dumped
        assert set(dumped.keys()) == {
            "slot_idx",
            "compression_type",
            "timestamp_sec",
            "payload_size",
            "blob_hash",
        }

        dumped_json = json.loads(default_chunk.model_dump_json())
        assert "codec" not in dumped_json
        assert "raw_size" not in dumped_json

        # Nested inside SnapshotCommitRequest must also omit zero-default fields.
        commit = SnapshotCommitRequest(
            expected_epoch=1,
            base_rev=0,
            files=[
                SnapshotFileSpec(
                    path="world/region/r.0.0.mca",
                    mode="anvil_mca",
                    size_bytes=12288,
                    blake3_hex=EMPTY_BLAKE3,
                    chunks=[default_chunk],
                )
            ],
        )
        nested_chunk = json.loads(commit.model_dump_json())["files"][0]["chunks"][0]
        assert "codec" not in nested_chunk
        assert "raw_size" not in nested_chunk

        # Roundtrip back to v3.1.0 model restores 0 defaults.
        reloaded = SnapshotChunkSpec.model_validate_json(default_chunk.model_dump_json())
        assert reloaded.codec == 0
        assert reloaded.raw_size == 0

    def test_snapshot_chunk_spec_nonzero_codec_and_validation(self) -> None:
        canonical = SnapshotChunkSpec(
            slot_idx=0,
            compression_type=2,
            timestamp_sec=10,
            payload_size=4096,
            blob_hash=EMPTY_BLAKE3,
            codec=1,
            raw_size=4096,
        )
        dumped = canonical.model_dump()
        assert dumped["codec"] == 1
        assert dumped["raw_size"] == 4096
        dumped_json = json.loads(canonical.model_dump_json())
        assert dumped_json["codec"] == 1
        assert dumped_json["raw_size"] == 4096
        assert SnapshotChunkSpec.model_validate_json(canonical.model_dump_json()) == canonical

        # Non-zero raw_size with codec=0 still serializes both fields.
        nonzero_raw = SnapshotChunkSpec(
            slot_idx=0,
            payload_size=10,
            blob_hash=EMPTY_BLAKE3,
            codec=0,
            raw_size=10,
        )
        assert nonzero_raw.model_dump()["raw_size"] == 10

        for bad in (
            {"codec": -1},
            {"codec": 2},
            {"codec": True},
            {"codec": False},
            {"raw_size": -1},
            {"raw_size": MAX_SQLITE_INT64 + 1},
            {"raw_size": True},
        ):
            with pytest.raises(ValidationError):
                SnapshotChunkSpec(
                    slot_idx=0,
                    payload_size=10,
                    blob_hash=EMPTY_BLAKE3,
                    **bad,  # type: ignore[arg-type]
                )

    def test_peer_metrics_report_local_world_mb_wire_compat_and_validation(self) -> None:
        default_report = PeerMetricsReport(ram_free_mb=4096, disk_free_mb=20_000)
        assert default_report.local_world_mb == 0

        dumped = default_report.model_dump()
        assert "local_world_mb" not in dumped
        dumped_json = json.loads(default_report.model_dump_json())
        assert "local_world_mb" not in dumped_json

        ws_msg = WsMetricsMessage(metrics=default_report)
        ws_json = json.loads(ws_msg.model_dump_json())
        assert "local_world_mb" not in ws_json["metrics"]

        populated = PeerMetricsReport(ram_free_mb=4096, disk_free_mb=20_000, local_world_mb=5120)
        assert populated.model_dump()["local_world_mb"] == 5120
        assert json.loads(populated.model_dump_json())["local_world_mb"] == 5120
        assert PeerMetricsReport.model_validate_json(populated.model_dump_json()) == populated

        for bad in (
            {"local_world_mb": True},
            {"local_world_mb": False},
            {"local_world_mb": -1},
            {"local_world_mb": MAX_PEER_DISK_MB + 1},
            {"rtt_ms": 5.0},
        ):
            with pytest.raises(ValidationError):
                PeerMetricsReport(**bad)  # type: ignore[arg-type]

    def test_peer_rank_entry_sync_lease_default_and_override(self) -> None:
        entry = PeerRankEntry(host_id="standby-1", rank=2, role="standby", score=0.8)
        assert entry.sync_lease is True
        demoted = PeerRankEntry(
            host_id="standby-3", rank=4, role="candidate", score=0.4, sync_lease=False
        )
        assert demoted.sync_lease is False

    def test_delta_and_presign_protocol_models(self) -> None:
        assert ROUTE_WORLD_BLOBS_PRESIGN == "/world/blobs/presign"

        summary = SnapshotSummary(
            rev=5,
            parent_rev=4,
            host_id="host-1",
            tree_digest=EMPTY_BLAKE3,
            file_count=10,
            total_raw_bytes=1024,
            created_at="2026-12-20T00:00:00Z",
        )
        delta = SnapshotDeltaResponse(
            base_rev=3,
            summary=summary,
            files=[
                SnapshotFileSpec(
                    path="world/level.dat",
                    mode="whole",
                    size_bytes=100,
                    blake3_hex=EMPTY_BLAKE3,
                    blob_hash=EMPTY_BLAKE3,
                )
            ],
            deleted=["world/region/r.9.9.mca"],
        )
        assert delta.base_rev == 3
        assert delta.summary.rev == 5
        assert delta.deleted == ["world/region/r.9.9.mca"]

        with pytest.raises(ValidationError):
            SnapshotDeltaResponse(
                base_rev=1,
                summary=summary,
                deleted=["../escape.dat"],
            )

        req = BlobPresignRequest(hashes=[EMPTY_BLAKE3])
        assert req.hashes == [EMPTY_BLAKE3]
        with pytest.raises(ValidationError):
            BlobPresignRequest(hashes=[EMPTY_BLAKE3.upper()])
        with pytest.raises(ValidationError):
            BlobPresignRequest(hashes=[EMPTY_BLAKE3] * (MAX_BLOBS_FETCH_REQUEST + 1))
        with pytest.raises(ValidationError):
            BlobPresignRequest.model_validate({"hashes": [EMPTY_BLAKE3], "extra": 1})

        rng = PresignedPackRange(
            blob_hash=EMPTY_BLAKE3,
            offset=49,
            wire_len=256,
            raw_len=512,
            flags=BLOB_FLAG_ZSTD,
        )
        assert rng.flags == BLOB_FLAG_ZSTD
        with pytest.raises(ValidationError):
            PresignedPackRange(
                blob_hash=EMPTY_BLAKE3,
                offset=True,  # type: ignore[arg-type]
                wire_len=10,
                raw_len=10,
                flags=BLOB_FLAG_RAW,
            )

        pack_id = "0123456789abcdef0123456789abcdef"
        pack_entry = PresignedPackEntry(
            pack_id=pack_id,
            url="https://r2.example.invalid/peerhost/packs/0123.phpack?X-Amz-Signature=abc",
            ranges=[rng],
        )
        resp = BlobPresignResponse(
            packs=[pack_entry],
            fallback_hashes=[EMPTY_BLAKE3],
            missing_hashes=[],
            expires_in=300,
        )
        assert resp.packs[0].pack_id == pack_id
        assert resp.expires_in == 300

        with pytest.raises(ValidationError):
            PresignedPackEntry(
                pack_id="../badpack",
                url="https://r2.example.invalid/x",
                ranges=[],
            )


# ---------------------------------------------------------------------------
# 4. Client-side NBT codec & bounded decompression
# ---------------------------------------------------------------------------


class TestNbtCodec:
    def test_constants(self) -> None:
        assert MAX_RAW_NBT_BYTES == 16 * 1024 * 1024
        assert MAX_NBT_DEPTH == 64

    def test_encode_and_decode_zlib_gzip_uncompressed(self) -> None:
        raw = _nbt_root(
            [_nbt_long("InhabitedTime", 12345), _nbt_string("Status", "minecraft:full")]
        )

        z_payload = encode_anvil_chunk_zlib(raw, level=6)
        assert decode_anvil_chunk_nbt(COMPRESSION_ZLIB, z_payload) == raw

        gz_payload = gzip.compress(raw)
        assert decode_anvil_chunk_nbt(COMPRESSION_GZIP, gz_payload) == raw
        assert decompress_gzip_bounded(gz_payload) == raw

        assert decode_anvil_chunk_nbt(COMPRESSION_UNCOMPRESSED, raw) == raw

    def test_decode_lz4_java_raw_and_compressed_blocks(self) -> None:
        # 1) Raw LZ4Block method (0x10)
        raw_text = b"minecraft:anvil_lz4_raw_block_payload"
        raw_frame = _make_lz4_java_frame(0x10, raw_text, len(raw_text))
        eof_frame = _make_lz4_java_frame(0x10, b"", 0)
        assert decode_anvil_chunk_nbt(COMPRESSION_LZ4, raw_frame + eof_frame) == raw_text

        # 2) Compressed LZ4Block method (0x20) covering overlapping cyclic + RLE matches:
        # Seq 1: lit b"XYZ" (3), match offset=3, len=7 (3+4) -> "XYZXYZXYZX" (10)
        # Seq 2: lit b"12" (2), match offset=1, len=6 (2+4) -> "...12222222" (18)
        # Seq 3: final literals b"!END" (4), no match -> "...!END" (22)
        seq1 = bytes([(3 << 4) | 3]) + b"XYZ" + struct.pack("<H", 3)
        seq2 = bytes([(2 << 4) | 2]) + b"12" + struct.pack("<H", 1)
        seq3 = bytes([(4 << 4) | 0]) + b"!END"
        lz4_wire = seq1 + seq2 + seq3
        expected = b"XYZXYZXYZX12222222!END"
        comp_frame = _make_lz4_java_frame(0x20, lz4_wire, len(expected))
        assert decode_anvil_chunk_nbt(COMPRESSION_LZ4, comp_frame) == expected

        # Multi-block concatenation
        assert decode_anvil_chunk_nbt(COMPRESSION_LZ4, raw_frame + comp_frame + eof_frame) == (
            raw_text + expected
        )

        # Malformed LZ4 frames (bad magic, invalid offset=0, trailing bytes after EOF) rejected.
        with pytest.raises(NbtFormatError):
            decode_anvil_chunk_nbt(COMPRESSION_LZ4, b"BADMAGIC" + b"\x00" * 13)
        bad_offset = _make_lz4_java_frame(0x20, bytes([(1 << 4) | 0]) + b"A" + b"\x00\x00", 5)
        with pytest.raises(NbtFormatError):
            decode_anvil_chunk_nbt(COMPRESSION_LZ4, bad_offset)
        with pytest.raises(NbtFormatError):
            decode_anvil_chunk_nbt(COMPRESSION_LZ4, eof_frame + b"trailing")

    def test_decode_lz4_extended_literal_and_match_lengths(self) -> None:
        # 20 literals (token hi=15, ext=5) + match offset=1, len=25 (lo=15, ext=6 => 15+4+6=25)
        lit = b"0123456789abcdefghij"  # 20 bytes, ends with 'j'
        wire = bytes([(15 << 4) | 15, 5]) + lit + struct.pack("<H", 1) + bytes([6])
        # Final trailing literal seq of length 1 ('!')
        wire += bytes([(1 << 4) | 0]) + b"!"
        expected = lit + (b"j" * 25) + b"!"
        frame = _make_lz4_java_frame(0x20, wire, len(expected))
        assert decode_anvil_chunk_nbt(COMPRESSION_LZ4, frame) == expected

    def test_decompression_bombs_rejected_at_cap(self) -> None:
        # 17 MiB of zeros compresses to ~17 KiB in gzip/zlib but must fail the 16 MiB cap.
        oversized = b"\x00" * (MAX_RAW_NBT_BYTES + 1024)
        gz_bomb = gzip.compress(oversized, compresslevel=1)
        z_bomb = zlib.compress(oversized, level=1)
        assert len(gz_bomb) < 100_000
        assert len(z_bomb) < 100_000

        with pytest.raises(NbtDecompressionLimitError):
            decompress_gzip_bounded(gz_bomb)
        with pytest.raises(NbtDecompressionLimitError):
            decode_anvil_chunk_nbt(COMPRESSION_GZIP, gz_bomb)
        with pytest.raises(NbtDecompressionLimitError):
            decode_anvil_chunk_nbt(COMPRESSION_ZLIB, z_bomb)
        with pytest.raises(NbtDecompressionLimitError):
            parse_level_dat_spawn(gz_bomb)
        with pytest.raises(NbtDecompressionLimitError):
            parse_forced_chunks(gz_bomb)

        # Custom smaller cap and exact boundary test.
        exact = b"X" * 1024
        assert decompress_gzip_bounded(gzip.compress(exact), max_raw_bytes=1024) == exact
        assert (
            decode_anvil_chunk_nbt(COMPRESSION_ZLIB, zlib.compress(exact), max_raw_bytes=1024)
            == exact
        )
        with pytest.raises(NbtDecompressionLimitError):
            decompress_gzip_bounded(gzip.compress(exact + b"Y"), max_raw_bytes=1024)
        with pytest.raises(NbtDecompressionLimitError):
            decode_anvil_chunk_nbt(COMPRESSION_UNCOMPRESSED, exact + b"Y", max_raw_bytes=1024)

        # Adversarial LZ4 header declaring 20 MiB output rejected before allocation.
        lz4_bomb = _make_lz4_java_frame(0x20, b"\x10A", MAX_RAW_NBT_BYTES + 4096)
        with pytest.raises(NbtDecompressionLimitError):
            decode_anvil_chunk_nbt(COMPRESSION_LZ4, lz4_bomb)

    def test_decode_rejects_external_flag_and_invalid_compression_types(self) -> None:
        with pytest.raises(NbtFormatError, match="External"):
            decode_anvil_chunk_nbt(COMPRESSION_ZLIB | EXTERNAL_CHUNK_FLAG, b"")
        with pytest.raises(NbtFormatError, match="Unsupported Anvil chunk compression type: -1"):
            decode_anvil_chunk_nbt(-1, b"abc")
        with pytest.raises(NbtFormatError, match="Unsupported Anvil chunk compression type: 99"):
            decode_anvil_chunk_nbt(99, b"abc")
        with pytest.raises(NbtFormatError):
            decode_anvil_chunk_nbt(True, b"abc")  # type: ignore[arg-type]

    def test_optional_isal_backend_selection_and_fallback(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import peerhost.shared.nbt_codec as nbt_mod

        calls: list[tuple[bytes, int]] = []

        def _fake_compress(data: bytes | bytearray | memoryview, level: int = 2) -> bytes:
            calls.append((bytes(data), level))
            return zlib.compress(data, level)

        fake_isal = types.SimpleNamespace(
            ISAL_BEST_COMPRESSION=3,
            ISAL_DEFAULT_COMPRESSION=2,
            compress=_fake_compress,
            decompressobj=zlib.decompressobj,
        )

        real_import = importlib.import_module

        def _fake_import(name: str, package: str | None = None) -> Any:
            if name == "isal.isal_zlib":
                return fake_isal
            return real_import(name, package)

        monkeypatch.setattr(nbt_mod, "_ZLIB_BACKEND", None)
        monkeypatch.setattr(importlib, "import_module", _fake_import)
        encoded = encode_anvil_chunk_zlib(b"hello-world", level=6)
        assert zlib.decompress(encoded) == b"hello-world"
        assert calls == [(b"hello-world", 3)]  # clamped to ISAL_BEST_COMPRESSION

        # Fallback when isal is absent.
        def _missing_import(name: str, package: str | None = None) -> Any:
            if name == "isal.isal_zlib":
                raise ImportError("no isal")
            return real_import(name, package)

        monkeypatch.setattr(nbt_mod, "_ZLIB_BACKEND", None)
        monkeypatch.setattr(importlib, "import_module", _missing_import)
        encoded_std = encode_anvil_chunk_zlib(b"hello-world", level=6)
        assert zlib.decompress(encoded_std) == b"hello-world"

    def test_nbt_depth_limit_enforced(self) -> None:
        def _nested_compounds(depth: int) -> bytes:
            # depth=1 is a single root compound with no nested compounds.
            inner = b"\x00"
            for _ in range(depth - 1):
                inner = _nbt_named(_TAG_COMPOUND, "c", inner) + b"\x00"
            return struct.pack(">B", _TAG_COMPOUND) + _nbt_str("") + inner

        # Exactly MAX_NBT_DEPTH succeeds.
        ok_nbt = _nested_compounds(MAX_NBT_DEPTH)
        info = parse_chunk_prune_metadata(ok_nbt)
        assert info.inhabited_time is None

        # MAX_NBT_DEPTH + 1 fails cleanly with NbtFormatError (not RecursionError).
        too_deep = _nested_compounds(MAX_NBT_DEPTH + 1)
        with pytest.raises(NbtFormatError, match="depth"):
            parse_chunk_prune_metadata(too_deep)

        # Nested TAG_List exceeding MAX_NBT_DEPTH also fails.
        list_inner = struct.pack(">Bi", _TAG_BYTE, 1) + b"\x01"
        for _ in range(MAX_NBT_DEPTH):
            list_inner = struct.pack(">Bi", _TAG_LIST, 1) + list_inner
        deep_list_nbt = _nbt_root([_nbt_named(_TAG_LIST, "L", list_inner)])
        with pytest.raises(NbtFormatError, match="depth"):
            parse_chunk_prune_metadata(deep_list_nbt)

    def test_parse_chunk_prune_metadata_modern_legacy_and_negative_inhabited_time(self) -> None:
        # 1) Modern 1.18+ root layout with negative InhabitedTime (MC-304719)
        palette_entries = [
            _nbt_compound([_nbt_string("Name", "minecraft:stone")]),
            _nbt_compound([_nbt_string("Name", "minecraft:blue_ice")]),
            _nbt_compound([_nbt_string("Name", "create:mechanical_belt")]),
        ]
        section = _nbt_compound(
            [
                _nbt_named(
                    _TAG_COMPOUND,
                    "block_states",
                    _nbt_compound([_nbt_list("palette", _TAG_COMPOUND, palette_entries)]),
                )
            ]
        )
        be = _nbt_compound([_nbt_string("id", "minecraft:chest")])
        modern_nbt = _nbt_root(
            [
                _nbt_long("InhabitedTime", -500),
                _nbt_string("Status", "minecraft:full"),
                _nbt_list("block_entities", _TAG_COMPOUND, [be]),
                _nbt_list("sections", _TAG_COMPOUND, [section]),
            ]
        )
        info = parse_chunk_prune_metadata(modern_nbt)
        assert isinstance(info, ChunkPruneInfo)
        assert info.inhabited_time == -500
        assert info.has_block_entities is True
        assert info.status == "minecraft:full"
        assert info.palette_blocks == frozenset(
            {"minecraft:stone", "minecraft:blue_ice", "create:mechanical_belt"}
        )

        # 2) Legacy 1.13-1.17 Level wrapper layout with empty TileEntities
        legacy_palette = [_nbt_compound([_nbt_string("Name", "minecraft:nether_portal")])]
        legacy_sec = _nbt_compound([_nbt_list("Palette", _TAG_COMPOUND, legacy_palette)])
        legacy_level = _nbt_compound(
            [
                _nbt_long("InhabitedTime", 0),
                _nbt_string("Status", "full"),
                _nbt_list("TileEntities", _TAG_COMPOUND, []),
                _nbt_list("Sections", _TAG_COMPOUND, [legacy_sec]),
            ]
        )
        legacy_nbt = _nbt_root([_nbt_named(_TAG_COMPOUND, "Level", legacy_level)])
        legacy_info = parse_chunk_prune_metadata(legacy_nbt)
        assert legacy_info.inhabited_time == 0
        assert legacy_info.has_block_entities is False
        assert legacy_info.status == "full"
        assert legacy_info.palette_blocks == frozenset({"minecraft:nether_portal"})

    def test_parse_entities_have_protected(self) -> None:
        # Unprotected ambient mobs
        ambient = _nbt_root(
            [
                _nbt_list(
                    "Entities",
                    _TAG_COMPOUND,
                    [
                        _nbt_compound([_nbt_string("id", "minecraft:cow")]),
                        _nbt_compound([_nbt_string("id", "minecraft:zombie")]),
                    ],
                )
            ]
        )
        assert parse_entities_have_protected(ambient) is False

        # Empty Entities list
        empty_ent = _nbt_root([_nbt_list("Entities", _TAG_COMPOUND, [])])
        assert parse_entities_have_protected(empty_ent) is False

        # Protected cases: villager, boat (1.21.2+ split), named string, named compound (1.21.5+),
        # persistent mob, modded entity, protected passenger.
        protected_cases = [
            _nbt_compound([_nbt_string("id", "minecraft:villager")]),
            _nbt_compound([_nbt_string("id", "minecraft:oak_boat")]),
            _nbt_compound([_nbt_string("id", "minecraft:bamboo_chest_raft")]),
            _nbt_compound([_nbt_string("id", "minecraft:chest_minecart")]),
            _nbt_compound(
                [
                    _nbt_string("id", "minecraft:cow"),
                    _nbt_string("CustomName", '{"text":"Bessie"}'),
                ]
            ),
            _nbt_compound(
                [
                    _nbt_string("id", "minecraft:cow"),
                    _nbt_named(
                        _TAG_COMPOUND,
                        "CustomName",
                        _nbt_compound([_nbt_string("text", "Bessie")]),
                    ),
                ]
            ),
            _nbt_compound(
                [
                    _nbt_string("id", "minecraft:zombie"),
                    _nbt_byte("PersistenceRequired", 1),
                ]
            ),
            _nbt_compound([_nbt_string("id", "create:carriage_contraption")]),
            _nbt_compound(
                [
                    _nbt_string("id", "minecraft:pig"),
                    _nbt_list(
                        "Passengers",
                        _TAG_COMPOUND,
                        [_nbt_compound([_nbt_string("id", "minecraft:villager")])],
                    ),
                ]
            ),
        ]
        for entity in protected_cases:
            raw = _nbt_root([_nbt_list("Entities", _TAG_COMPOUND, [entity])])
            assert parse_entities_have_protected(raw) is True

    def test_parse_level_dat_spawn_legacy_and_26_1_formats(self) -> None:
        # Legacy Data.SpawnX / SpawnZ with negative floor >> 4
        legacy_level = _nbt_root(
            [
                _nbt_named(
                    _TAG_COMPOUND,
                    "Data",
                    _nbt_compound([_nbt_int("SpawnX", -1), _nbt_int("SpawnZ", -17)]),
                )
            ]
        )
        assert parse_level_dat_spawn(gzip.compress(legacy_level)) == (-1, -2)
        assert parse_level_dat_spawn(legacy_level) == (-1, -2)

        # MC 1.21.9+ / 26.1+ Data.spawn.pos TAG_Int_Array([x, y, z])
        modern_level = _nbt_root(
            [
                _nbt_named(
                    _TAG_COMPOUND,
                    "Data",
                    _nbt_compound(
                        [
                            _nbt_named(
                                _TAG_COMPOUND,
                                "spawn",
                                _nbt_compound([_nbt_int_array("pos", [-33, 64, 31])]),
                            )
                        ]
                    ),
                )
            ]
        )
        assert parse_level_dat_spawn(gzip.compress(modern_level)) == (-3, 1)
        assert parse_level_dat_spawn(modern_level) == (-3, 1)

        # Missing spawn returns None
        no_spawn = _nbt_root([_nbt_named(_TAG_COMPOUND, "Data", _nbt_compound([]))])
        assert parse_level_dat_spawn(gzip.compress(no_spawn)) is None

    def test_parse_forced_chunks_signed_negative_coords(self) -> None:
        expected_coords = {
            (-1, -2),
            (-10, 7),
            (5, -3),
            (0, 0),
            (1234, 5678),
            (-2147483648, -1),
        }
        packed = [_pack_mc_chunk_pos_long(cx, cz) for cx, cz in expected_coords]
        chunks_dat = _nbt_root(
            [
                _nbt_named(
                    _TAG_COMPOUND,
                    "data",
                    _nbt_compound([_nbt_long_array("Forced", packed)]),
                )
            ]
        )
        assert parse_forced_chunks(gzip.compress(chunks_dat)) == expected_coords
        assert parse_forced_chunks(chunks_dat) == expected_coords

        # Missing Forced returns empty set
        empty_dat = _nbt_root([_nbt_named(_TAG_COMPOUND, "data", _nbt_compound([]))])
        assert parse_forced_chunks(gzip.compress(empty_dat)) == set()

    def test_parse_chunk_tickets_forced_1_21_5_and_26_1(self) -> None:
        tickets = [
            _nbt_compound(
                [
                    _nbt_string("type", "minecraft:forced"),
                    _nbt_int_array("chunk_pos", [-1, -2]),
                    _nbt_int("level", 31),
                ]
            ),
            _nbt_compound(
                [
                    _nbt_string("type", "forced"),
                    _nbt_long("chunk_pos", _pack_mc_chunk_pos_long(-5, 9)),
                    _nbt_int("level", 31),
                ]
            ),
            _nbt_compound(
                [
                    _nbt_string("type", "minecraft:portal"),
                    _nbt_int_array("chunk_pos", [99, 99]),
                    _nbt_int("level", 30),
                ]
            ),
        ]
        tickets_dat = _nbt_root(
            [
                _nbt_named(
                    _TAG_COMPOUND,
                    "data",
                    _nbt_compound([_nbt_list("tickets", _TAG_COMPOUND, tickets)]),
                )
            ]
        )
        assert parse_chunk_tickets_forced(gzip.compress(tickets_dat)) == {(-1, -2), (-5, 9)}
        assert parse_chunk_tickets_forced(tickets_dat) == {(-1, -2), (-5, 9)}

        # Malformed truncated input raises NbtCodecError / NbtFormatError
        with pytest.raises(NbtCodecError):
            parse_chunk_tickets_forced(b"\x0a\x00\x05abc")

    def test_parse_entities_protected_signals_mc_1_13_through_26_1(self) -> None:
        # 1) CustomName as non-empty TAG_List (MC 1.21.5+ rich text components)
        styled_name_list = _nbt_compound(
            [
                _nbt_string("id", "minecraft:cow"),
                _nbt_list(
                    "CustomName",
                    _TAG_COMPOUND,
                    [
                        _nbt_compound(
                            [
                                _nbt_string("text", "Bessie"),
                                _nbt_string("color", "gold"),
                            ]
                        )
                    ],
                ),
            ]
        )
        # 2) MC 1.21.5+ equipment.saddle and equipment.body
        equip_saddle = _nbt_compound(
            [
                _nbt_string("id", "minecraft:horse"),
                _nbt_named(
                    _TAG_COMPOUND,
                    "equipment",
                    _nbt_compound(
                        [
                            _nbt_named(
                                _TAG_COMPOUND,
                                "saddle",
                                _nbt_compound([_nbt_string("id", "minecraft:saddle")]),
                            )
                        ]
                    ),
                ),
            ]
        )
        equip_body = _nbt_compound(
            [
                _nbt_string("id", "minecraft:wolf"),
                _nbt_named(
                    _TAG_COMPOUND,
                    "equipment",
                    _nbt_compound(
                        [
                            _nbt_named(
                                _TAG_COMPOUND,
                                "body",
                                _nbt_compound([_nbt_string("id", "minecraft:wolf_armor")]),
                            )
                        ]
                    ),
                ),
            ]
        )
        # 3) MC 1.13-1.15 OwnerUUID (string and int-array)
        owner_uuid_str = _nbt_compound(
            [
                _nbt_string("id", "minecraft:wolf"),
                _nbt_string("OwnerUUID", "123e4567-e89b-12d3-a456-426614174000"),
            ]
        )
        owner_uuid_ints = _nbt_compound(
            [
                _nbt_string("id", "minecraft:cat"),
                _nbt_int_array("OwnerUUID", [1, 2, 3, 4]),
            ]
        )
        # 4) FromBucket=1 (bucketed aquatic pet)
        from_bucket = _nbt_compound(
            [
                _nbt_string("id", "minecraft:axolotl"),
                _nbt_byte("FromBucket", 1),
            ]
        )
        # 5) Un-namespaced vanilla IDs & minecraft:snow_golem
        snow_golem_ns = _nbt_compound([_nbt_string("id", "minecraft:snow_golem")])
        snow_golem_bare = _nbt_compound([_nbt_string("id", "snow_golem")])
        villager_bare = _nbt_compound([_nbt_string("id", "villager")])
        boat_bare = _nbt_compound([_nbt_string("id", "boat")])

        for entity in (
            styled_name_list,
            equip_saddle,
            equip_body,
            owner_uuid_str,
            owner_uuid_ints,
            from_bucket,
            snow_golem_ns,
            snow_golem_bare,
            villager_bare,
            boat_bare,
        ):
            raw = _nbt_root([_nbt_list("Entities", _TAG_COMPOUND, [entity])])
            assert parse_entities_have_protected(raw) is True

        # Negative controls: must NOT falsely mark wild mobs as protected.
        wild_gear = _nbt_compound(
            [
                _nbt_string("id", "minecraft:zombie"),
                _nbt_named(
                    _TAG_COMPOUND,
                    "equipment",
                    _nbt_compound(
                        [
                            _nbt_named(
                                _TAG_COMPOUND,
                                "mainhand",
                                _nbt_compound([_nbt_string("id", "minecraft:iron_sword")]),
                            ),
                            _nbt_named(
                                _TAG_COMPOUND,
                                "head",
                                _nbt_compound([_nbt_string("id", "minecraft:iron_helmet")]),
                            ),
                            _nbt_named(
                                _TAG_COMPOUND,
                                "chest",
                                _nbt_compound([_nbt_string("id", "minecraft:leather_chestplate")]),
                            ),
                            _nbt_named(
                                _TAG_COMPOUND,
                                "legs",
                                _nbt_compound([_nbt_string("id", "minecraft:leather_leggings")]),
                            ),
                            _nbt_named(
                                _TAG_COMPOUND,
                                "feet",
                                _nbt_compound([_nbt_string("id", "minecraft:leather_boots")]),
                            ),
                            _nbt_named(_TAG_COMPOUND, "saddle", _nbt_compound([])),
                            _nbt_named(_TAG_COMPOUND, "body", _nbt_compound([])),
                        ]
                    ),
                ),
            ]
        )
        empty_custom_name_list = _nbt_compound(
            [
                _nbt_string("id", "minecraft:cow"),
                _nbt_list("CustomName", _TAG_COMPOUND, []),
            ]
        )
        empty_owner_uuid = _nbt_compound(
            [
                _nbt_string("id", "minecraft:wolf"),
                _nbt_string("OwnerUUID", ""),
                _nbt_int_array("Owner", []),
            ]
        )
        wild_fish = _nbt_compound(
            [
                _nbt_string("id", "minecraft:cod"),
                _nbt_byte("FromBucket", 0),
            ]
        )
        bare_cow = _nbt_compound([_nbt_string("id", "cow")])

        for entity in (
            wild_gear,
            empty_custom_name_list,
            empty_owner_uuid,
            wild_fish,
            bare_cow,
        ):
            raw = _nbt_root([_nbt_list("Entities", _TAG_COMPOUND, [entity])])
            assert parse_entities_have_protected(raw) is False

    def test_crafted_large_tag_list_and_int_array_o1_cpu_and_ram(self) -> None:
        # 1) 4 MiB TAG_List(TAG_Byte) inside block_entities, sections, palette, Entities, tickets
        byte_count = 4 * 1024 * 1024
        byte_list_payload = struct.pack(">Bi", _TAG_BYTE, byte_count) + (b"\x01" * byte_count)

        chunk_be_nbt = _nbt_root(
            [
                _nbt_long("InhabitedTime", 10),
                _nbt_named(_TAG_LIST, "block_entities", byte_list_payload),
            ]
        )
        t0 = time.perf_counter()
        info = parse_chunk_prune_metadata(chunk_be_nbt)
        elapsed_be = time.perf_counter() - t0
        assert info.has_block_entities is True
        assert info.inhabited_time == 10
        assert elapsed_be < 0.25

        # Also check non-compound sections, palette, Entities, CustomName, tickets, chunk_pos.
        chunk_sec_nbt = _nbt_root([_nbt_named(_TAG_LIST, "sections", byte_list_payload)])
        t0 = time.perf_counter()
        assert parse_chunk_prune_metadata(chunk_sec_nbt).palette_blocks == frozenset()
        assert (time.perf_counter() - t0) < 0.25

        chunk_pal_nbt = _nbt_root(
            [
                _nbt_list(
                    "sections",
                    _TAG_COMPOUND,
                    [_nbt_compound([_nbt_named(_TAG_LIST, "palette", byte_list_payload)])],
                )
            ]
        )
        t0 = time.perf_counter()
        assert parse_chunk_prune_metadata(chunk_pal_nbt).palette_blocks == frozenset()
        assert (time.perf_counter() - t0) < 0.25

        ent_bad_list = _nbt_root([_nbt_named(_TAG_LIST, "Entities", byte_list_payload)])
        t0 = time.perf_counter()
        assert parse_entities_have_protected(ent_bad_list) is False
        assert (time.perf_counter() - t0) < 0.25

        ent_name_bytes = _nbt_root(
            [
                _nbt_list(
                    "Entities",
                    _TAG_COMPOUND,
                    [
                        _nbt_compound(
                            [
                                _nbt_string("id", "minecraft:cow"),
                                _nbt_named(_TAG_LIST, "CustomName", byte_list_payload),
                            ]
                        )
                    ],
                )
            ]
        )
        t0 = time.perf_counter()
        assert parse_entities_have_protected(ent_name_bytes) is True
        assert (time.perf_counter() - t0) < 0.25

        tkt_bad_list = _nbt_root(
            [
                _nbt_named(
                    _TAG_COMPOUND,
                    "data",
                    _nbt_compound([_nbt_named(_TAG_LIST, "tickets", byte_list_payload)]),
                )
            ]
        )
        t0 = time.perf_counter()
        assert parse_chunk_tickets_forced(tkt_bad_list) == set()
        assert (time.perf_counter() - t0) < 0.25

        tkt_bad_pos = _nbt_root(
            [
                _nbt_named(
                    _TAG_COMPOUND,
                    "data",
                    _nbt_compound(
                        [
                            _nbt_list(
                                "tickets",
                                _TAG_COMPOUND,
                                [
                                    _nbt_compound(
                                        [
                                            _nbt_string("type", "minecraft:forced"),
                                            _nbt_named(_TAG_LIST, "chunk_pos", byte_list_payload),
                                        ]
                                    )
                                ],
                            )
                        ]
                    ),
                )
            ]
        )
        t0 = time.perf_counter()
        assert parse_chunk_tickets_forced(tkt_bad_pos) == set()
        assert (time.perf_counter() - t0) < 0.25

        # 2) 1M-element (4 MiB) TAG_List(TAG_Int) in chunk_pos: must read only 2 ints & skip rest.
        int_count = 1_000_000
        int_list_body = (
            struct.pack(">Biii", _TAG_INT, int_count, -1, -2) + b"\x00" * ((int_count - 2) * 4)
        )
        ticket_list_pos = _nbt_root(
            [
                _nbt_named(
                    _TAG_COMPOUND,
                    "data",
                    _nbt_compound(
                        [
                            _nbt_list(
                                "tickets",
                                _TAG_COMPOUND,
                                [
                                    _nbt_compound(
                                        [
                                            _nbt_string("type", "minecraft:forced"),
                                            _nbt_named(_TAG_LIST, "chunk_pos", int_list_body),
                                        ]
                                    )
                                ],
                            )
                        ]
                    ),
                )
            ]
        )
        tracemalloc.start()
        try:
            t0 = time.perf_counter()
            forced = parse_chunk_tickets_forced(ticket_list_pos)
            elapsed_list_pos = time.perf_counter() - t0
            _, peak_list_pos = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        assert forced == {(-1, -2)}
        assert elapsed_list_pos < 0.25
        assert peak_list_pos < 2 * 1024 * 1024

        # 3) 1M-element (4 MiB) TAG_Int_Array in Owner, Data.spawn.pos, and chunk_pos: O(1) RAM.
        int_arr_body = struct.pack(">iiii", int_count, -17, 64, -1) + (
            b"\x00" * ((int_count - 3) * 4)
        )

        owner_big_nbt = _nbt_root(
            [
                _nbt_list(
                    "Entities",
                    _TAG_COMPOUND,
                    [
                        _nbt_compound(
                            [
                                _nbt_string("id", "minecraft:wolf"),
                                _nbt_named(_TAG_INT_ARRAY, "Owner", int_arr_body),
                            ]
                        )
                    ],
                )
            ]
        )
        tracemalloc.start()
        try:
            t0 = time.perf_counter()
            has_prot = parse_entities_have_protected(owner_big_nbt)
            elapsed_owner = time.perf_counter() - t0
            _, peak_owner = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        assert has_prot is True
        assert elapsed_owner < 0.25
        assert peak_owner < 2 * 1024 * 1024

        spawn_big_nbt = _nbt_root(
            [
                _nbt_named(
                    _TAG_COMPOUND,
                    "Data",
                    _nbt_compound(
                        [
                            _nbt_named(
                                _TAG_COMPOUND,
                                "spawn",
                                _nbt_compound([_nbt_named(_TAG_INT_ARRAY, "pos", int_arr_body)]),
                            )
                        ]
                    ),
                )
            ]
        )
        tracemalloc.start()
        try:
            t0 = time.perf_counter()
            spawn = parse_level_dat_spawn(spawn_big_nbt)
            elapsed_spawn = time.perf_counter() - t0
            _, peak_spawn = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        assert spawn == (-2, -1)
        assert elapsed_spawn < 0.25
        assert peak_spawn < 2 * 1024 * 1024

        ticket_arr_nbt = _nbt_root(
            [
                _nbt_named(
                    _TAG_COMPOUND,
                    "data",
                    _nbt_compound(
                        [
                            _nbt_list(
                                "tickets",
                                _TAG_COMPOUND,
                                [
                                    _nbt_compound(
                                        [
                                            _nbt_string("type", "minecraft:forced"),
                                            _nbt_named(_TAG_INT_ARRAY, "chunk_pos", int_arr_body),
                                        ]
                                    )
                                ],
                            )
                        ]
                    ),
                )
            ]
        )
        tracemalloc.start()
        try:
            t0 = time.perf_counter()
            forced_arr = parse_chunk_tickets_forced(ticket_arr_nbt)
            elapsed_arr = time.perf_counter() - t0
            _, peak_arr = tracemalloc.get_traced_memory()
        finally:
            tracemalloc.stop()
        assert forced_arr == {(-17, 64)}
        assert elapsed_arr < 0.25
        assert peak_arr < 2 * 1024 * 1024


# ---------------------------------------------------------------------------
# 5. Lazy-import invariant
# ---------------------------------------------------------------------------


def test_lazy_import_invariant_includes_nbt_codec() -> None:
    proc = subprocess.run(  # noqa: S603
        [
            sys.executable,
            "-c",
            (
                "import sys, peerhost.shared, peerhost.shared.anvil, "
                "peerhost.shared.phb1, peerhost.shared.nbt_codec; "
                "assert 'blake3' not in sys.modules; "
                "assert 'zstandard' not in sys.modules"
            ),
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0
