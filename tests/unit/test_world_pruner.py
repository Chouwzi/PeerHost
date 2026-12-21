"""Unit tests for Task 6: Offline Safe Anvil Chunk Pruner & .mca Compactor."""

from __future__ import annotations

import fcntl
import gzip
import os
import struct
import subprocess
import sys
import zlib
from pathlib import Path
from typing import Any

import pytest

from peerhost.client.app import _build_arg_parser, _build_prune_arg_parser, main
from peerhost.client.pruner import (
    PruneDimensionStats,
    PruneMode,
    PruneOptions,
    PruneReport,
    PrunerSafetyError,
    prune_world_offline,
)
from peerhost.shared.anvil import (
    COMPRESSION_GZIP,
    COMPRESSION_LZ4,
    COMPRESSION_UNCOMPRESSED,
    COMPRESSION_ZLIB,
    EXTERNAL_CHUNK_FLAG,
    HEADER_BYTES,
    SECTOR_BYTES,
    SLOT_COUNT,
    split_mca_chunks,
)

# ---------------------------------------------------------------------------
# Minimal binary NBT & Anvil .mca fixture builders
# ---------------------------------------------------------------------------

_TAG_END = 0
_TAG_BYTE = 1
_TAG_SHORT = 2
_TAG_INT = 3
_TAG_LONG = 4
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


def _pack_chunk_pos_long(cx: int, cz: int) -> int:
    return int(struct.unpack("<q", struct.pack("<ii", cx, cz))[0])


def _slot_idx(local_x: int, local_z: int) -> int:
    assert 0 <= local_x < 32
    assert 0 <= local_z < 32
    return (local_z << 5) | local_x


def _chunk_nbt(
    *,
    inhabited_time: int | None = 0,
    block_entities: list[bytes] | None = None,
    legacy_tile_entities: list[bytes] | None = None,
    palette_blocks: list[str] | None = None,
    legacy_palette: bool = False,
    legacy_level_wrapper: bool = False,
    embedded_entities: list[bytes] | None = None,
    status: str = "minecraft:full",
) -> bytes:
    fields: list[bytes] = [_nbt_string("Status", status)]
    if inhabited_time is not None:
        fields.append(_nbt_long("InhabitedTime", inhabited_time))
    if block_entities is not None:
        fields.append(_nbt_list("block_entities", _TAG_COMPOUND, block_entities))
    if legacy_tile_entities is not None:
        fields.append(_nbt_list("TileEntities", _TAG_COMPOUND, legacy_tile_entities))
    if palette_blocks is not None:
        pal_entries = [_nbt_compound([_nbt_string("Name", b)]) for b in palette_blocks]
        if legacy_palette:
            sec = _nbt_compound([_nbt_list("Palette", _TAG_COMPOUND, pal_entries)])
            fields.append(_nbt_list("Sections", _TAG_COMPOUND, [sec]))
        else:
            bs = _nbt_compound([_nbt_list("palette", _TAG_COMPOUND, pal_entries)])
            sec = _nbt_compound([_nbt_named(_TAG_COMPOUND, "block_states", bs)])
            fields.append(_nbt_list("sections", _TAG_COMPOUND, [sec]))
    if embedded_entities is not None:
        fields.append(_nbt_list("Entities", _TAG_COMPOUND, embedded_entities))

    if legacy_level_wrapper:
        return _nbt_root([_nbt_named(_TAG_COMPOUND, "Level", _nbt_compound(fields))])
    return _nbt_root(fields)


def _entities_chunk_nbt(entities: list[bytes]) -> bytes:
    return _nbt_root([_nbt_list("Entities", _TAG_COMPOUND, entities)])


def _poi_chunk_nbt(tag_label: str = "poi") -> bytes:
    return _nbt_root([_nbt_string("poi_marker", tag_label)])


def _level_dat_legacy(spawn_x: int, spawn_z: int) -> bytes:
    raw = _nbt_root(
        [
            _nbt_named(
                _TAG_COMPOUND,
                "Data",
                _nbt_compound([_nbt_int("SpawnX", spawn_x), _nbt_int("SpawnZ", spawn_z)]),
            )
        ]
    )
    return gzip.compress(raw)


def _level_dat_modern_26_1(spawn_x: int, spawn_y: int, spawn_z: int) -> bytes:
    raw = _nbt_root(
        [
            _nbt_named(
                _TAG_COMPOUND,
                "Data",
                _nbt_compound(
                    [
                        _nbt_named(
                            _TAG_COMPOUND,
                            "spawn",
                            _nbt_compound([_nbt_int_array("pos", [spawn_x, spawn_y, spawn_z])]),
                        )
                    ]
                ),
            )
        ]
    )
    return gzip.compress(raw)


def _chunks_dat_forced(coords: list[tuple[int, int]]) -> bytes:
    packed = [_pack_chunk_pos_long(cx, cz) for cx, cz in coords]
    raw = _nbt_root(
        [
            _nbt_named(
                _TAG_COMPOUND,
                "data",
                _nbt_compound([_nbt_long_array("Forced", packed)]),
            )
        ]
    )
    return gzip.compress(raw)


def _chunk_tickets_dat(tickets: list[tuple[str, tuple[int, int], bool]]) -> bytes:
    """Build chunk_tickets.dat where each item is (ticket_type, (cx, cz), use_int_array)."""
    encoded: list[bytes] = []
    for ticket_type, (cx, cz), use_int_array in tickets:
        pos_tag = (
            _nbt_int_array("chunk_pos", [cx, cz])
            if use_int_array
            else _nbt_long("chunk_pos", _pack_chunk_pos_long(cx, cz))
        )
        encoded.append(_nbt_compound([_nbt_string("type", ticket_type), pos_tag]))
    raw = _nbt_root(
        [
            _nbt_named(
                _TAG_COMPOUND,
                "data",
                _nbt_compound([_nbt_list("tickets", _TAG_COMPOUND, encoded)]),
            )
        ]
    )
    return gzip.compress(raw)


def _encode_chunk_payload(raw_nbt: bytes, compression_type: int = COMPRESSION_ZLIB) -> bytes:
    if compression_type == COMPRESSION_ZLIB:
        return zlib.compress(raw_nbt, level=6)
    if compression_type == COMPRESSION_GZIP:
        return gzip.compress(raw_nbt)
    if compression_type == COMPRESSION_UNCOMPRESSED:
        return raw_nbt
    raise ValueError(f"Unsupported test compression_type={compression_type}")


def _build_mca(
    chunks: dict[tuple[int, int], tuple[bytes, int, int]],
    *,
    hole_sectors_before_each: int = 0,
    trailing_hole_sectors: int = 0,
) -> bytes:
    """Build a valid Anvil .mca file from ``{(lx, lz): (payload, comp_type, timestamp)}``.

    Supports deliberate internal/trailing sector holes for compaction tests and
    external ``0x80`` chunks (where ``payload`` is ``b""``).
    """
    locations = [0] * SLOT_COUNT
    timestamps = [0] * SLOT_COUNT
    body = bytearray()
    next_sector = 2

    for (lx, lz), (payload, comp_type, ts) in sorted(chunks.items()):
        if hole_sectors_before_each > 0:
            body.extend(b"\x00" * (hole_sectors_before_each * SECTOR_BYTES))
            next_sector += hole_sectors_before_each

        idx = _slot_idx(lx, lz)
        if comp_type & EXTERNAL_CHUNK_FLAG:
            declared_len = 1
            entry = struct.pack("!IB", declared_len, comp_type)
        else:
            declared_len = 1 + len(payload)
            entry = struct.pack("!IB", declared_len, comp_type) + payload

        sector_count = (len(entry) + SECTOR_BYTES - 1) // SECTOR_BYTES
        padded = entry.ljust(sector_count * SECTOR_BYTES, b"\x00")
        body.extend(padded)
        locations[idx] = (next_sector << 8) | sector_count
        timestamps[idx] = ts
        next_sector += sector_count

    if trailing_hole_sectors > 0:
        body.extend(b"\x00" * (trailing_hole_sectors * SECTOR_BYTES))

    header = struct.pack("!1024I", *locations) + struct.pack("!1024I", *timestamps)
    assert len(header) == HEADER_BYTES
    return header + bytes(body)


def _write_region_mca(
    region_dir: Path,
    rx: int,
    rz: int,
    chunks: dict[tuple[int, int], tuple[bytes, int, int]],
    *,
    hole_sectors_before_each: int = 0,
    trailing_hole_sectors: int = 0,
) -> Path:
    region_dir.mkdir(parents=True, exist_ok=True)
    path = region_dir / f"r.{rx}.{rz}.mca"
    path.write_bytes(
        _build_mca(
            chunks,
            hole_sectors_before_each=hole_sectors_before_each,
            trailing_hole_sectors=trailing_hole_sectors,
        )
    )
    return path


def _snapshot_tree(root: Path) -> dict[str, bytes]:
    snap: dict[str, bytes] = {}
    for dirpath, _dirnames, filenames in os.walk(root):
        for fname in sorted(filenames):
            full = Path(dirpath) / fname
            rel = full.relative_to(root).as_posix()
            snap[rel] = full.read_bytes()
    return snap


def _occupied_local_coords(mca_path: Path) -> set[tuple[int, int]]:
    res = split_mca_chunks(mca_path.read_bytes())
    return {(slot.slot_idx & 31, slot.slot_idx >> 5) for slot in res.occupied_slots}


# ---------------------------------------------------------------------------
# (a) Strict offline safety: session.lock, active flock/lockf, Java proc, symlinks
# ---------------------------------------------------------------------------


class TestOfflineSafetyGuards:
    def test_refuses_missing_or_file_world_dir(self, tmp_path: Path) -> None:
        with pytest.raises(PrunerSafetyError):
            prune_world_offline(tmp_path / "does_not_exist")
        not_a_dir = tmp_path / "not_a_dir"
        not_a_dir.write_bytes(b"hi")
        with pytest.raises(PrunerSafetyError):
            prune_world_offline(not_a_dir)

    def test_refuses_present_session_lock_unless_ignore_stale_and_unlocked(
        self, tmp_path: Path
    ) -> None:
        world = tmp_path / "world"
        _write_region_mca(
            world / "region",
            0,
            0,
            {
                (0, 0): (
                    _encode_chunk_payload(_chunk_nbt(inhabited_time=100)),
                    COMPRESSION_ZLIB,
                    1,
                ),
                (5, 5): (_encode_chunk_payload(_chunk_nbt(inhabited_time=0)), COMPRESSION_ZLIB, 2),
            },
        )
        lock_file = world / "session.lock"
        lock_file.write_bytes(b"\xe2\x98\x83")

        # Refused by default (even in dry_run)
        with pytest.raises(PrunerSafetyError, match="session.lock"):
            prune_world_offline(world, PruneOptions(dry_run=True))

        # Allowed when ignore_stale_session_lock=True and file is NOT actively locked
        report = prune_world_offline(
            world,
            PruneOptions(dry_run=True, ignore_stale_session_lock=True),
        )
        assert report.chunks_total == 2
        assert report.chunks_deleted == 1

    def test_refuses_actively_flock_held_session_lock_even_with_ignore_stale(
        self, tmp_path: Path
    ) -> None:
        world = tmp_path / "world"
        _write_region_mca(
            world / "region",
            0,
            0,
            {(0, 0): (_encode_chunk_payload(_chunk_nbt(inhabited_time=100)), COMPRESSION_ZLIB, 1)},
        )
        lock_file = world / "session.lock"
        lock_file.write_bytes(b"\xe2\x98\x83")

        with lock_file.open("r+b") as handle:
            fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            try:
                with pytest.raises(PrunerSafetyError, match="locked"):
                    prune_world_offline(
                        world,
                        PruneOptions(dry_run=False, ignore_stale_session_lock=True),
                    )
            finally:
                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)

    def test_refuses_actively_lockf_held_session_lock_from_child_process(
        self, tmp_path: Path
    ) -> None:
        """Simulates Java FileChannel.tryLock() POSIX fcntl(F_SETLK) held by another process."""
        world = tmp_path / "world"
        _write_region_mca(
            world / "region",
            0,
            0,
            {(0, 0): (_encode_chunk_payload(_chunk_nbt(inhabited_time=100)), COMPRESSION_ZLIB, 1)},
        )
        lock_file = world / "session.lock"
        lock_file.write_bytes(b"\xe2\x98\x83")

        holder = subprocess.Popen(  # noqa: S603
            [
                sys.executable,
                "-c",
                (
                    "import fcntl, sys; "
                    "f = open(sys.argv[1], 'r+b'); "
                    "fcntl.lockf(f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB); "
                    "print('LOCKED', flush=True); "
                    "sys.stdin.readline()"
                ),
                str(lock_file),
            ],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
        )
        try:
            assert holder.stdout is not None
            assert holder.stdout.readline().strip() == "LOCKED"
            with pytest.raises(PrunerSafetyError, match="locked"):
                prune_world_offline(
                    world,
                    PruneOptions(dry_run=False, ignore_stale_session_lock=True),
                )
        finally:
            if holder.stdin is not None:
                holder.stdin.write("\n")
                holder.stdin.flush()
            holder.wait(timeout=5)

    def test_refuses_paper_sibling_session_lock(self, tmp_path: Path) -> None:
        world = tmp_path / "world"
        nether = tmp_path / "world_nether"
        _write_region_mca(
            world / "region",
            0,
            0,
            {(0, 0): (_encode_chunk_payload(_chunk_nbt(inhabited_time=100)), COMPRESSION_ZLIB, 1)},
        )
        _write_region_mca(
            nether / "DIM-1" / "region",
            0,
            0,
            {(0, 0): (_encode_chunk_payload(_chunk_nbt(inhabited_time=100)), COMPRESSION_ZLIB, 1)},
        )
        (nether / "session.lock").write_bytes(b"lock")

        with pytest.raises(PrunerSafetyError, match="session.lock"):
            prune_world_offline(world, PruneOptions(dry_run=True))

    def test_refuses_java_process_holding_world_file_open(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        world = tmp_path / "world"
        mca = _write_region_mca(
            world / "region",
            0,
            0,
            {(0, 0): (_encode_chunk_payload(_chunk_nbt(inhabited_time=100)), COMPRESSION_ZLIB, 1)},
        )

        class _FakeOpenFile:
            def __init__(self, path: str) -> None:
                self.path = path

        class _FakeProc:
            pid = 424242
            info = {"pid": 424242, "name": "java"}

            def open_files(self) -> list[_FakeOpenFile]:
                return [_FakeOpenFile(str(mca.resolve()))]

        import peerhost.client.pruner as pruner_mod

        class _FakePsutil:
            NoSuchProcess = ProcessLookupError
            AccessDenied = PermissionError
            ZombieProcess = ProcessLookupError

            @staticmethod
            def process_iter(_attrs: Any = None) -> list[_FakeProc]:
                return [_FakeProc()]

        monkeypatch.setattr(pruner_mod, "_psutil", _FakePsutil)
        with pytest.raises(PrunerSafetyError, match="Java"):
            prune_world_offline(world, PruneOptions(dry_run=True))

    def test_refuses_symlinks_across_world_dimensions_dirs_and_files(self, tmp_path: Path) -> None:
        # 1. Symlinked world_dir
        real_world = tmp_path / "real_world"
        _write_region_mca(
            real_world / "region",
            0,
            0,
            {(0, 0): (_encode_chunk_payload(_chunk_nbt(inhabited_time=100)), COMPRESSION_ZLIB, 1)},
        )
        link_world = tmp_path / "link_world"
        link_world.symlink_to(real_world)
        with pytest.raises(PrunerSafetyError, match="symlink"):
            prune_world_offline(link_world)

        # 2. Symlinked region/ dir
        w_region = tmp_path / "w_region"
        w_region.mkdir()
        (w_region / "region").symlink_to(real_world / "region")
        with pytest.raises(PrunerSafetyError, match="symlink"):
            prune_world_offline(w_region)

        # 3. Symlinked entities/ dir (even dangling)
        w_ent = tmp_path / "w_ent"
        _write_region_mca(
            w_ent / "region",
            0,
            0,
            {(0, 0): (_encode_chunk_payload(_chunk_nbt(inhabited_time=100)), COMPRESSION_ZLIB, 1)},
        )
        (w_ent / "entities").symlink_to(tmp_path / "nonexistent_target")
        with pytest.raises(PrunerSafetyError, match="symlink"):
            prune_world_offline(w_ent)

        # 4. Symlinked poi/ dir
        w_poi = tmp_path / "w_poi"
        _write_region_mca(
            w_poi / "region",
            0,
            0,
            {(0, 0): (_encode_chunk_payload(_chunk_nbt(inhabited_time=100)), COMPRESSION_ZLIB, 1)},
        )
        (w_poi / "poi").symlink_to(real_world / "region")
        with pytest.raises(PrunerSafetyError, match="symlink"):
            prune_world_offline(w_poi)

        # 5. Symlinked .mca file
        w_mca = tmp_path / "w_mca"
        (w_mca / "region").mkdir(parents=True)
        (w_mca / "region" / "r.0.0.mca").symlink_to(real_world / "region" / "r.0.0.mca")
        with pytest.raises(PrunerSafetyError, match="symlink"):
            prune_world_offline(w_mca)

        # 6. Symlinked .mcc file
        w_mcc = tmp_path / "w_mcc"
        _write_region_mca(
            w_mcc / "region",
            0,
            0,
            {(0, 0): (_encode_chunk_payload(_chunk_nbt(inhabited_time=100)), COMPRESSION_ZLIB, 1)},
        )
        ext_target = tmp_path / "ext.mcc"
        ext_target.write_bytes(b"external")
        (w_mcc / "region" / "c.0.0.mcc").symlink_to(ext_target)
        with pytest.raises(PrunerSafetyError, match="symlink"):
            prune_world_offline(w_mcc)

        # 7. Symlinked level.dat
        w_lvl = tmp_path / "w_lvl"
        _write_region_mca(
            w_lvl / "region",
            0,
            0,
            {(0, 0): (_encode_chunk_payload(_chunk_nbt(inhabited_time=100)), COMPRESSION_ZLIB, 1)},
        )
        lvl_target = tmp_path / "target_level.dat"
        lvl_target.write_bytes(_level_dat_legacy(0, 0))
        (w_lvl / "level.dat").symlink_to(lvl_target)
        with pytest.raises(PrunerSafetyError, match="symlink"):
            prune_world_offline(w_lvl)

        # 8. Symlinked data/chunks.dat and data/minecraft/chunk_tickets.dat
        w_forced = tmp_path / "w_forced"
        _write_region_mca(
            w_forced / "region",
            0,
            0,
            {(0, 0): (_encode_chunk_payload(_chunk_nbt(inhabited_time=100)), COMPRESSION_ZLIB, 1)},
        )
        (w_forced / "data").mkdir()
        forced_target = tmp_path / "forced.dat"
        forced_target.write_bytes(_chunks_dat_forced([(0, 0)]))
        (w_forced / "data" / "chunks.dat").symlink_to(forced_target)
        with pytest.raises(PrunerSafetyError, match="symlink"):
            prune_world_offline(w_forced)

        # 9. Symlinked Paper sibling dimension dir
        paper_parent = tmp_path / "paper_srv"
        paper_world = paper_parent / "world"
        _write_region_mca(
            paper_world / "region",
            0,
            0,
            {(0, 0): (_encode_chunk_payload(_chunk_nbt(inhabited_time=100)), COMPRESSION_ZLIB, 1)},
        )
        (paper_parent / "world_nether").symlink_to(real_world)
        with pytest.raises(PrunerSafetyError, match="symlink"):
            prune_world_offline(paper_world)


# ---------------------------------------------------------------------------
# (b) mode="safe": fail-safe keeps + 2-pass cross-region Chebyshev buffer
# ---------------------------------------------------------------------------


class TestSafeModeAndCrossRegionBuffer:
    def test_safe_mode_rejects_nonzero_max_inhabited_ticks(self) -> None:
        with pytest.raises(ValueError, match="aggressive"):
            PruneOptions(mode="safe", max_inhabited_ticks=100)

    def test_safe_mode_fail_safe_keeps_and_prunes_zero_inhabited(self, tmp_path: Path) -> None:
        world = tmp_path / "world"
        # Place chunks >= 3 apart so buffer_radius=1 never interferes between test cases.
        chunks: dict[tuple[int, int], tuple[bytes, int, int]] = {
            # Kept: positive InhabitedTime
            (0, 0): (_encode_chunk_payload(_chunk_nbt(inhabited_time=1)), COMPRESSION_ZLIB, 10),
            # Kept: negative InhabitedTime (MC-304719 bug!)
            (4, 0): (_encode_chunk_payload(_chunk_nbt(inhabited_time=-500)), COMPRESSION_ZLIB, 11),
            # Kept: missing InhabitedTime (None)
            (8, 0): (_encode_chunk_payload(_chunk_nbt(inhabited_time=None)), COMPRESSION_ZLIB, 12),
            # Kept: external .mcc chunk (slot.is_external)
            (12, 0): (b"", EXTERNAL_CHUNK_FLAG | COMPRESSION_ZLIB, 13),
            # Kept: corrupt zlib payload (decode error -> fail-safe keep)
            (16, 0): (b"\x78\x9cINVALID_CORRUPT_ZLIB", COMPRESSION_ZLIB, 14),
            # Kept: valid zlib wrapping malformed NBT (parse error -> fail-safe keep)
            (20, 0): (zlib.compress(b"\xff\x00\x01broken-nbt"), COMPRESSION_ZLIB, 15),
            # Deleted: InhabitedTime == 0 (isolated)
            (24, 0): (_encode_chunk_payload(_chunk_nbt(inhabited_time=0)), COMPRESSION_ZLIB, 16),
            # Deleted: InhabitedTime == 0 (isolated, GZIP)
            (28, 0): (
                _encode_chunk_payload(_chunk_nbt(inhabited_time=0), COMPRESSION_GZIP),
                COMPRESSION_GZIP,
                17,
            ),
        }
        mca_path = _write_region_mca(world / "region", 0, 0, chunks)
        ext_mcc = world / "region" / "c.12.0.mcc"
        ext_mcc.write_bytes(b"external-chunk-payload")

        # Also add a corrupt sibling .mca file — must be kept untouched!
        corrupt_mca = world / "region" / "r.5.5.mca"
        corrupt_mca.write_bytes(b"NOT_A_VALID_MCA_FILE")

        report = prune_world_offline(world, PruneOptions(mode="safe", dry_run=False))
        assert report.chunks_total == 8
        assert report.chunks_kept == 6
        assert report.chunks_deleted == 2
        assert report.regions_corrupt == 1

        remaining = _occupied_local_coords(mca_path)
        assert remaining == {(0, 0), (4, 0), (8, 0), (12, 0), (16, 0), (20, 0)}
        assert ext_mcc.exists()
        assert ext_mcc.read_bytes() == b"external-chunk-payload"
        assert corrupt_mca.read_bytes() == b"NOT_A_VALID_MCA_FILE"

    def test_two_pass_cross_region_chebyshev_buffer(self, tmp_path: Path) -> None:
        world = tmp_path / "world"
        # Region (0, 0): edge chunk at local_x=31, local_z=5 (global 31, 5) is inhabited.
        r00 = _write_region_mca(
            world / "region",
            0,
            0,
            {
                (31, 5): (
                    _encode_chunk_payload(_chunk_nbt(inhabited_time=50)),
                    COMPRESSION_ZLIB,
                    1,
                ),
                # Distance 2 inside same region -> should be deleted
                (29, 5): (_encode_chunk_payload(_chunk_nbt(inhabited_time=0)), COMPRESSION_ZLIB, 2),
            },
        )
        # Region (1, 0): edge chunks at local_x=0, local_z in {4, 5, 6} (global 32, 4..6)
        # are Chebyshev distance 1 from (31, 5) -> MUST BE KEPT!
        # (1, 5) (global 33, 5) and (0, 3) (global 32, 3) are distance 2 -> MUST BE DELETED!
        r10 = _write_region_mca(
            world / "region",
            1,
            0,
            {
                (0, 4): (_encode_chunk_payload(_chunk_nbt(inhabited_time=0)), COMPRESSION_ZLIB, 3),
                (0, 5): (_encode_chunk_payload(_chunk_nbt(inhabited_time=0)), COMPRESSION_ZLIB, 4),
                (0, 6): (_encode_chunk_payload(_chunk_nbt(inhabited_time=0)), COMPRESSION_ZLIB, 5),
                (1, 5): (_encode_chunk_payload(_chunk_nbt(inhabited_time=0)), COMPRESSION_ZLIB, 6),
                (0, 3): (_encode_chunk_payload(_chunk_nbt(inhabited_time=0)), COMPRESSION_ZLIB, 7),
            },
        )
        # Negative region boundary: r.-1.-1.mca (31, 31) = global (-1, -1) inhabited
        # protects r.0.0.mca (0, 0) = global (0, 0) (diagonal cross-region!)
        r_neg = _write_region_mca(
            world / "region",
            -1,
            -1,
            {
                (31, 31): (
                    _encode_chunk_payload(_chunk_nbt(inhabited_time=20)),
                    COMPRESSION_ZLIB,
                    8,
                ),
            },
        )
        # Add global (0, 0) (InhabitedTime=0) into r.0.0.mca via rewriting r.0.0.mca
        r00 = _write_region_mca(
            world / "region",
            0,
            0,
            {
                (0, 0): (_encode_chunk_payload(_chunk_nbt(inhabited_time=0)), COMPRESSION_ZLIB, 9),
                (31, 5): (
                    _encode_chunk_payload(_chunk_nbt(inhabited_time=50)),
                    COMPRESSION_ZLIB,
                    1,
                ),
                (29, 5): (_encode_chunk_payload(_chunk_nbt(inhabited_time=0)), COMPRESSION_ZLIB, 2),
            },
        )

        report = prune_world_offline(
            world,
            PruneOptions(mode="safe", buffer_radius=1, dry_run=False),
        )
        assert report.chunks_total == 9
        # Core kept: (31,5), (-1,-1) = 2; Buffered: (32,4),(32,5),(32,6),(0,0) = 4; Deleted = 3
        assert report.chunks_buffered == 4
        assert report.chunks_kept == 6
        assert report.chunks_deleted == 3

        assert _occupied_local_coords(r_neg) == {(31, 31)}
        assert _occupied_local_coords(r00) == {(0, 0), (31, 5)}
        assert _occupied_local_coords(r10) == {(0, 4), (0, 5), (0, 6)}


# ---------------------------------------------------------------------------
# (c) mode="aggressive": TileEntities, Palette, Entities, Spawn, /forceload
# ---------------------------------------------------------------------------


class TestAggressiveModeProtections:
    def test_aggressive_protects_tile_entities_palette_and_entities(self, tmp_path: Path) -> None:
        world = tmp_path / "world"
        # Use buffer_radius=0 so each chunk's protection rule is tested cleanly in isolation.
        chest_be = _nbt_compound([_nbt_string("id", "minecraft:chest")])
        region_chunks: dict[tuple[int, int], tuple[bytes, int, int]] = {
            # 1. Plain natural chunk <= 1200 ticks -> DELETED
            (0, 0): (
                _encode_chunk_payload(
                    _chunk_nbt(
                        inhabited_time=600,
                        palette_blocks=["minecraft:stone", "minecraft:dirt", "minecraft:air"],
                    )
                ),
                COMPRESSION_ZLIB,
                1,
            ),
            # 2. InhabitedTime > 1200 -> KEPT
            (1, 0): (
                _encode_chunk_payload(_chunk_nbt(inhabited_time=1201)),
                COMPRESSION_ZLIB,
                2,
            ),
            # 3. Has modern block_entities -> KEPT
            (2, 0): (
                _encode_chunk_payload(_chunk_nbt(inhabited_time=300, block_entities=[chest_be])),
                COMPRESSION_ZLIB,
                3,
            ),
            # 4. Has legacy Level.TileEntities -> KEPT
            (3, 0): (
                _encode_chunk_payload(
                    _chunk_nbt(
                        inhabited_time=300,
                        legacy_tile_entities=[chest_be],
                        legacy_level_wrapper=True,
                    )
                ),
                COMPRESSION_ZLIB,
                4,
            ),
            # 5. Has minecraft:blue_ice in Palette -> KEPT
            (4, 0): (
                _encode_chunk_payload(
                    _chunk_nbt(
                        inhabited_time=400,
                        palette_blocks=["minecraft:netherrack", "minecraft:blue_ice"],
                    )
                ),
                COMPRESSION_ZLIB,
                5,
            ),
            # 6. Has minecraft:nether_portal in legacy Palette -> KEPT
            (5, 0): (
                _encode_chunk_payload(
                    _chunk_nbt(
                        inhabited_time=400,
                        palette_blocks=["minecraft:obsidian", "minecraft:nether_portal"],
                        legacy_palette=True,
                        legacy_level_wrapper=True,
                    )
                ),
                COMPRESSION_ZLIB,
                6,
            ),
            # 7. Has modded block in Palette -> KEPT
            (6, 0): (
                _encode_chunk_payload(
                    _chunk_nbt(
                        inhabited_time=400,
                        palette_blocks=["minecraft:stone", "create:mechanical_bearing"],
                    )
                ),
                COMPRESSION_ZLIB,
                7,
            ),
            # 8. Has named cow in entities/ -> KEPT
            (7, 0): (_encode_chunk_payload(_chunk_nbt(inhabited_time=500)), COMPRESSION_ZLIB, 8),
            # 9. Has villager in entities/ -> KEPT
            (8, 0): (_encode_chunk_payload(_chunk_nbt(inhabited_time=500)), COMPRESSION_ZLIB, 9),
            # 10. Has oak_boat in entities/ -> KEPT
            (9, 0): (_encode_chunk_payload(_chunk_nbt(inhabited_time=500)), COMPRESSION_ZLIB, 10),
            # 11. Only wild zombie in entities/ -> DELETED
            (10, 0): (_encode_chunk_payload(_chunk_nbt(inhabited_time=500)), COMPRESSION_ZLIB, 11),
            # 12. Legacy embedded named entity inside region/ chunk -> KEPT
            (11, 0): (
                _encode_chunk_payload(
                    _chunk_nbt(
                        inhabited_time=500,
                        legacy_level_wrapper=True,
                        embedded_entities=[
                            _nbt_compound(
                                [
                                    _nbt_string("id", "minecraft:pig"),
                                    _nbt_string("CustomName", '{"text":"Reuben"}'),
                                ]
                            )
                        ],
                    )
                ),
                COMPRESSION_ZLIB,
                12,
            ),
        }
        reg_mca = _write_region_mca(world / "region", 0, 0, region_chunks)

        ent_chunks: dict[tuple[int, int], tuple[bytes, int, int]] = {
            (7, 0): (
                _encode_chunk_payload(
                    _entities_chunk_nbt(
                        [
                            _nbt_compound(
                                [
                                    _nbt_string("id", "minecraft:cow"),
                                    _nbt_string("CustomName", '{"text":"Bessie"}'),
                                ]
                            )
                        ]
                    )
                ),
                COMPRESSION_ZLIB,
                8,
            ),
            (8, 0): (
                _encode_chunk_payload(
                    _entities_chunk_nbt([_nbt_compound([_nbt_string("id", "minecraft:villager")])])
                ),
                COMPRESSION_ZLIB,
                9,
            ),
            (9, 0): (
                _encode_chunk_payload(
                    _entities_chunk_nbt([_nbt_compound([_nbt_string("id", "minecraft:oak_boat")])])
                ),
                COMPRESSION_ZLIB,
                10,
            ),
            (10, 0): (
                _encode_chunk_payload(
                    _entities_chunk_nbt([_nbt_compound([_nbt_string("id", "minecraft:zombie")])])
                ),
                COMPRESSION_ZLIB,
                11,
            ),
        }
        ent_mca = _write_region_mca(world / "entities", 0, 0, ent_chunks)

        report = prune_world_offline(
            world,
            PruneOptions(
                mode="aggressive",
                max_inhabited_ticks=1200,
                buffer_radius=0,
                spawn_protect_radius=0,
                dry_run=False,
            ),
        )
        assert report.chunks_total == 12
        assert report.chunks_deleted == 2
        assert report.chunks_kept == 10
        assert _occupied_local_coords(reg_mca) == {
            (1, 0),
            (2, 0),
            (3, 0),
            (4, 0),
            (5, 0),
            (6, 0),
            (7, 0),
            (8, 0),
            (9, 0),
            (11, 0),
        }
        # Slot (10, 0) removed in lockstep from entities/ too!
        assert _occupied_local_coords(ent_mca) == {(7, 0), (8, 0), (9, 0)}

    def test_spawn_protect_legacy_and_modern_26_1_and_forced_chunks(self, tmp_path: Path) -> None:
        # Part 1: Legacy level.dat (SpawnX=-17, SpawnZ=-1 -> floor >> 4 = (-2, -1))
        # plus signed negative /forceload in data/chunks.dat and data/chunk_tickets.dat
        w1 = tmp_path / "world_legacy"
        w1.mkdir()
        (w1 / "level.dat").write_bytes(_level_dat_legacy(-17, -1))
        (w1 / "data").mkdir()
        (w1 / "data" / "chunks.dat").write_bytes(_chunks_dat_forced([(-10, -10)]))
        (w1 / "data" / "chunk_tickets.dat").write_bytes(
            _chunk_tickets_dat(
                [
                    ("minecraft:forced", (-15, -12), True),
                    ("minecraft:portal", (-20, -20), True),  # NOT forced
                ]
            )
        )
        # Region (-1, -1) covers global [-32..-1, -32..-1]
        # global (-2, -1) => local (30, 31)
        # global (-4, -3) => local (28, 29) -> distance 2 from (-2, -1)
        # global (-5, -1) => local (27, 31) -> distance 3 from (-2, -1) -> outside radius 2
        # global (-10, -10) => local (22, 22) -> forced via chunks.dat
        # global (-15, -12) => local (17, 20) -> forced via chunk_tickets.dat
        # global (-20, -20) => local (12, 12) -> portal ticket only -> DELETED
        r_neg = _write_region_mca(
            w1 / "region",
            -1,
            -1,
            {
                (30, 31): (
                    _encode_chunk_payload(_chunk_nbt(inhabited_time=100)),
                    COMPRESSION_ZLIB,
                    1,
                ),
                (28, 29): (
                    _encode_chunk_payload(_chunk_nbt(inhabited_time=100)),
                    COMPRESSION_ZLIB,
                    2,
                ),
                (27, 31): (
                    _encode_chunk_payload(_chunk_nbt(inhabited_time=100)),
                    COMPRESSION_ZLIB,
                    3,
                ),
                (22, 22): (
                    _encode_chunk_payload(_chunk_nbt(inhabited_time=100)),
                    COMPRESSION_ZLIB,
                    4,
                ),
                (17, 20): (
                    _encode_chunk_payload(_chunk_nbt(inhabited_time=100)),
                    COMPRESSION_ZLIB,
                    5,
                ),
                (12, 12): (
                    _encode_chunk_payload(_chunk_nbt(inhabited_time=100)),
                    COMPRESSION_ZLIB,
                    6,
                ),
            },
        )
        rep1 = prune_world_offline(
            w1,
            PruneOptions(
                mode="aggressive",
                max_inhabited_ticks=1200,
                buffer_radius=0,
                spawn_protect_radius=2,
                dry_run=False,
            ),
        )
        assert rep1.chunks_total == 6
        assert rep1.chunks_kept == 4
        assert rep1.chunks_deleted == 2
        assert _occupied_local_coords(r_neg) == {(30, 31), (28, 29), (22, 22), (17, 20)}

        # Part 2: MC 26.1+ Data.spawn.pos + data/minecraft/chunk_tickets.dat (long chunk_pos)
        w2 = tmp_path / "world_26_1"
        ov_root = w2 / "dimensions" / "minecraft" / "overworld"
        (ov_root / "data" / "minecraft").mkdir(parents=True)
        (w2 / "level.dat").write_bytes(_level_dat_modern_26_1(160, 64, 320))  # chunk (10, 20)
        (ov_root / "data" / "minecraft" / "chunk_tickets.dat").write_bytes(
            _chunk_tickets_dat([("minecraft:forced", (25, 25), False)])
        )
        r_ov = _write_region_mca(
            ov_root / "region",
            0,
            0,
            {
                (10, 20): (
                    _encode_chunk_payload(_chunk_nbt(inhabited_time=0)),
                    COMPRESSION_ZLIB,
                    1,
                ),
                (12, 20): (
                    _encode_chunk_payload(_chunk_nbt(inhabited_time=0)),
                    COMPRESSION_ZLIB,
                    2,
                ),
                (25, 25): (
                    _encode_chunk_payload(_chunk_nbt(inhabited_time=0)),
                    COMPRESSION_ZLIB,
                    3,
                ),
                (0, 0): (_encode_chunk_payload(_chunk_nbt(inhabited_time=0)), COMPRESSION_ZLIB, 4),
            },
        )
        rep2 = prune_world_offline(
            w2,
            PruneOptions(
                mode="safe",
                buffer_radius=0,
                spawn_protect_radius=2,
                dry_run=False,
            ),
        )
        assert rep2.chunks_total == 4
        assert rep2.chunks_kept == 3
        assert rep2.chunks_deleted == 1
        assert _occupied_local_coords(r_ov) == {(10, 20), (12, 20), (25, 25)}


# ---------------------------------------------------------------------------
# (d) Lockstep region/entities/poi + .mcc cleanup + 0-chunk delete + lossless compaction
# ---------------------------------------------------------------------------


class TestLockstepDeletionAndLosslessCompaction:
    def test_lockstep_delete_mcc_cleanup_empty_mca_removal_and_lossless_compaction(
        self, tmp_path: Path
    ) -> None:
        world = tmp_path / "world"

        # Region (0, 0): 3 kept chunks (different compression types) + 1 deleted chunk,
        # WITH deliberate 3-sector holes before every chunk to verify lossless compaction!
        kept_zlib_raw = _encode_chunk_payload(_chunk_nbt(inhabited_time=100), COMPRESSION_ZLIB)
        kept_gzip_raw = _encode_chunk_payload(_chunk_nbt(inhabited_time=200), COMPRESSION_GZIP)
        kept_uncomp_raw = _encode_chunk_payload(
            _chunk_nbt(inhabited_time=300), COMPRESSION_UNCOMPRESSED
        )
        del_raw = _encode_chunk_payload(_chunk_nbt(inhabited_time=0), COMPRESSION_ZLIB)

        r00_reg = _write_region_mca(
            world / "region",
            0,
            0,
            {
                (0, 0): (kept_zlib_raw, COMPRESSION_ZLIB, 111),
                (4, 0): (kept_gzip_raw, COMPRESSION_GZIP, 222),
                (8, 0): (kept_uncomp_raw, COMPRESSION_UNCOMPRESSED, 333),
                (20, 20): (del_raw, COMPRESSION_ZLIB, 444),
            },
            hole_sectors_before_each=3,
            trailing_hole_sectors=4,
        )
        r00_ent = _write_region_mca(
            world / "entities",
            0,
            0,
            {
                (0, 0): (_encode_chunk_payload(_entities_chunk_nbt([])), COMPRESSION_ZLIB, 111),
                (20, 20): (_encode_chunk_payload(_entities_chunk_nbt([])), COMPRESSION_ZLIB, 444),
            },
            hole_sectors_before_each=2,
        )
        r00_poi = _write_region_mca(
            world / "poi",
            0,
            0,
            {
                (0, 0): (_encode_chunk_payload(_poi_chunk_nbt("keep")), COMPRESSION_ZLIB, 111),
                (20, 20): (_encode_chunk_payload(_poi_chunk_nbt("drop")), COMPRESSION_ZLIB, 444),
            },
            hole_sectors_before_each=2,
        )

        # Sibling .mcc files: deleted chunk (20, 20) MUST be removed across region/entities/poi,
        # while kept chunk (0, 0) .mcc MUST remain intact!
        del_reg_mcc = world / "region" / "c.20.20.mcc"
        del_ent_mcc = world / "entities" / "c.20.20.mcc"
        del_poi_mcc = world / "poi" / "c.20.20.mcc"
        keep_reg_mcc = world / "region" / "c.0.0.mcc"
        for p in (del_reg_mcc, del_ent_mcc, del_poi_mcc, keep_reg_mcc):
            p.write_bytes(b"mcc-data-1234")

        # Region (2, 2): ALL chunks InhabitedTime == 0 -> 0 chunks left -> .mca deleted across
        # region/, entities/, poi/!
        r22_reg = _write_region_mca(
            world / "region",
            2,
            2,
            {(1, 1): (_encode_chunk_payload(_chunk_nbt(inhabited_time=0)), COMPRESSION_ZLIB, 555)},
        )
        r22_ent = _write_region_mca(
            world / "entities",
            2,
            2,
            {(1, 1): (_encode_chunk_payload(_entities_chunk_nbt([])), COMPRESSION_ZLIB, 555)},
        )
        r22_poi = _write_region_mca(
            world / "poi",
            2,
            2,
            {(1, 1): (_encode_chunk_payload(_poi_chunk_nbt("drop")), COMPRESSION_ZLIB, 555)},
        )

        size_before_r00 = r00_reg.stat().st_size

        # First verify dry-run computes EXACT byte savings matching apply!
        dry_report = prune_world_offline(
            world,
            PruneOptions(mode="safe", buffer_radius=0, spawn_protect_radius=0, dry_run=True),
        )
        apply_report = prune_world_offline(
            world,
            PruneOptions(mode="safe", buffer_radius=0, spawn_protect_radius=0, dry_run=False),
        )
        assert dry_report.chunks_deleted == apply_report.chunks_deleted == 2
        assert dry_report.regions_deleted == apply_report.regions_deleted == 1
        assert dry_report.regions_compacted == apply_report.regions_compacted == 1
        assert dry_report.mcc_deleted == apply_report.mcc_deleted == 3
        assert dry_report.bytes_before == apply_report.bytes_before
        assert dry_report.bytes_after == apply_report.bytes_after
        assert dry_report.bytes_saved == apply_report.bytes_saved > 0

        # 0-chunk region (2, 2) deleted across region/, entities/, poi/
        assert not r22_reg.exists()
        assert not r22_ent.exists()
        assert not r22_poi.exists()

        # Sibling .mcc files cleaned up for deleted (20, 20) only
        assert not del_reg_mcc.exists()
        assert not del_ent_mcc.exists()
        assert not del_poi_mcc.exists()
        assert keep_reg_mcc.exists()

        # Lockstep deletion in region/, entities/, poi/ for (0, 0)
        assert _occupied_local_coords(r00_reg) == {(0, 0), (4, 0), (8, 0)}
        assert _occupied_local_coords(r00_ent) == {(0, 0)}
        assert _occupied_local_coords(r00_poi) == {(0, 0)}

        # Lossless compaction: strictly smaller and exact raw compressed bytes + codec preserved
        assert r00_reg.stat().st_size < size_before_r00
        split_after = split_mca_chunks(r00_reg.read_bytes())
        assert split_after.raw_size == split_after.compacted_size
        by_coord = {
            (slot.slot_idx & 31, slot.slot_idx >> 5): slot for slot in split_after.occupied_slots
        }
        assert by_coord[(0, 0)].compression_type == COMPRESSION_ZLIB
        assert by_coord[(0, 0)].timestamp == 111
        assert split_after.blobs[by_coord[(0, 0)].blob_hash] == kept_zlib_raw

        assert by_coord[(4, 0)].compression_type == COMPRESSION_GZIP
        assert by_coord[(4, 0)].timestamp == 222
        assert split_after.blobs[by_coord[(4, 0)].blob_hash] == kept_gzip_raw

        assert by_coord[(8, 0)].compression_type == COMPRESSION_UNCOMPRESSED
        assert by_coord[(8, 0)].timestamp == 333
        assert split_after.blobs[by_coord[(8, 0)].blob_hash] == kept_uncomp_raw
        # Never converted to LZ4!
        assert all(slot.compression_type != COMPRESSION_LZ4 for slot in split_after.occupied_slots)

    def test_compacts_fragmented_mca_even_when_zero_chunks_deleted(self, tmp_path: Path) -> None:
        world = tmp_path / "world"
        kept_raw = _encode_chunk_payload(_chunk_nbt(inhabited_time=999))
        mca = _write_region_mca(
            world / "region",
            0,
            0,
            {(0, 0): (kept_raw, COMPRESSION_ZLIB, 77)},
            hole_sectors_before_each=10,
        )
        size_before = mca.stat().st_size
        assert size_before == (2 + 10 + 1) * SECTOR_BYTES

        report = prune_world_offline(world, PruneOptions(mode="safe", dry_run=False))
        assert report.chunks_deleted == 0
        assert report.regions_compacted == 1
        assert report.bytes_saved == 10 * SECTOR_BYTES
        assert mca.stat().st_size == 3 * SECTOR_BYTES
        split_after = split_mca_chunks(mca.read_bytes())
        assert split_after.blobs[split_after.occupied_slots[0].blob_hash] == kept_raw


# ---------------------------------------------------------------------------
# (e) Multi-layout dimension discovery: Vanilla, Paper, MC 26.1+
# ---------------------------------------------------------------------------


class TestDimensionDiscovery:
    def test_discovers_vanilla_dimensions(self, tmp_path: Path) -> None:
        world = tmp_path / "world"
        for reg_dir in (
            world / "region",
            world / "DIM-1" / "region",
            world / "DIM1" / "region",
        ):
            _write_region_mca(
                reg_dir,
                0,
                0,
                {
                    (0, 0): (
                        _encode_chunk_payload(_chunk_nbt(inhabited_time=50)),
                        COMPRESSION_ZLIB,
                        1,
                    ),
                    (5, 5): (
                        _encode_chunk_payload(_chunk_nbt(inhabited_time=0)),
                        COMPRESSION_ZLIB,
                        2,
                    ),
                },
            )

        report = prune_world_offline(world, PruneOptions(mode="safe", dry_run=False))
        assert len(report.dimensions) == 3
        assert report.chunks_total == 6
        assert report.chunks_deleted == 3
        dim_regions = {d.region_dir for d in report.dimensions}
        assert dim_regions == {
            world / "region",
            world / "DIM-1" / "region",
            world / "DIM1" / "region",
        }

    def test_discovers_paper_sibling_dimensions(self, tmp_path: Path) -> None:
        world = tmp_path / "world"
        nether = tmp_path / "world_nether"
        end = tmp_path / "world_the_end"
        unrelated = tmp_path / "other_world"

        for reg_dir in (
            world / "region",
            nether / "DIM-1" / "region",
            end / "DIM1" / "region",
            unrelated / "region",
        ):
            _write_region_mca(
                reg_dir,
                0,
                0,
                {
                    (0, 0): (
                        _encode_chunk_payload(_chunk_nbt(inhabited_time=50)),
                        COMPRESSION_ZLIB,
                        1,
                    ),
                    (5, 5): (
                        _encode_chunk_payload(_chunk_nbt(inhabited_time=0)),
                        COMPRESSION_ZLIB,
                        2,
                    ),
                },
            )
        unrelated_before = (unrelated / "region" / "r.0.0.mca").read_bytes()

        report = prune_world_offline(world, PruneOptions(mode="safe", dry_run=False))
        assert len(report.dimensions) == 3
        assert report.chunks_total == 6
        assert report.chunks_deleted == 3
        dim_regions = {d.region_dir for d in report.dimensions}
        assert dim_regions == {
            world / "region",
            nether / "DIM-1" / "region",
            end / "DIM1" / "region",
        }
        # Unrelated sibling world MUST NOT be touched
        assert (unrelated / "region" / "r.0.0.mca").read_bytes() == unrelated_before

    def test_discovers_mc_26_1_and_modded_dimensions(self, tmp_path: Path) -> None:
        world = tmp_path / "world"
        dim_dirs = (
            world / "dimensions" / "minecraft" / "overworld" / "region",
            world / "dimensions" / "minecraft" / "the_nether" / "region",
            world / "dimensions" / "minecraft" / "the_end" / "region",
            world / "dimensions" / "twilightforest" / "twilight_forest" / "region",
        )
        for reg_dir in dim_dirs:
            _write_region_mca(
                reg_dir,
                0,
                0,
                {
                    (0, 0): (
                        _encode_chunk_payload(_chunk_nbt(inhabited_time=50)),
                        COMPRESSION_ZLIB,
                        1,
                    ),
                    (5, 5): (
                        _encode_chunk_payload(_chunk_nbt(inhabited_time=0)),
                        COMPRESSION_ZLIB,
                        2,
                    ),
                },
            )

        report = prune_world_offline(world, PruneOptions(mode="safe", dry_run=False))
        assert len(report.dimensions) == 4
        assert report.chunks_total == 8
        assert report.chunks_deleted == 4
        assert {d.region_dir for d in report.dimensions} == set(dim_dirs)


# ---------------------------------------------------------------------------
# (f) & (g) High-delete >90% abort BEFORE touching disk & dry-run byte-for-byte
# ---------------------------------------------------------------------------


class TestHighDeleteAbortAndDryRun:
    def test_aborts_before_touching_any_file_when_over_90_percent_deleted(
        self, tmp_path: Path
    ) -> None:
        world = tmp_path / "world"
        # Region 0: 10 chunks, all InhabitedTime=0 -> would be 100% deleted
        _write_region_mca(
            world / "region",
            0,
            0,
            {
                (x, 0): (
                    _encode_chunk_payload(_chunk_nbt(inhabited_time=0)),
                    COMPRESSION_ZLIB,
                    x + 1,
                )
                for x in range(10)
            },
        )
        # Region 5: 1 kept chunk + 9 prunable chunks -> total across world = 19/20 = 95% > 90%
        r5_chunks: dict[tuple[int, int], tuple[bytes, int, int]] = {
            (0, 0): (_encode_chunk_payload(_chunk_nbt(inhabited_time=500)), COMPRESSION_ZLIB, 99),
        }
        for x in range(3, 12):
            r5_chunks[(x, 0)] = (
                _encode_chunk_payload(_chunk_nbt(inhabited_time=0)),
                COMPRESSION_ZLIB,
                x + 1,
            )
        _write_region_mca(world / "region", 5, 0, r5_chunks)
        before_snap = _snapshot_tree(world)

        # Dry-run reports exceeds_max_delete_ratio=True without mutating anything
        dry = prune_world_offline(world, PruneOptions(mode="safe", buffer_radius=0, dry_run=True))
        assert dry.chunks_total == 20
        assert dry.chunks_deleted == 19
        assert dry.delete_ratio == pytest.approx(0.95)
        assert dry.exceeds_max_delete_ratio is True
        assert _snapshot_tree(world) == before_snap

        # Apply without allow_high_delete=True aborts BEFORE touching a single file!
        with pytest.raises(PrunerSafetyError, match="max_delete_ratio"):
            prune_world_offline(
                world,
                PruneOptions(mode="safe", buffer_radius=0, dry_run=False, allow_high_delete=False),
            )
        assert _snapshot_tree(world) == before_snap

        # Apply WITH allow_high_delete=True succeeds!
        applied = prune_world_offline(
            world,
            PruneOptions(mode="safe", buffer_radius=0, dry_run=False, allow_high_delete=True),
        )
        assert applied.chunks_deleted == 19
        assert applied.regions_deleted == 1
        assert not (world / "region" / "r.0.0.mca").exists()
        assert _occupied_local_coords(world / "region" / "r.5.0.mca") == {(0, 0)}

    def test_dry_run_leaves_all_files_byte_for_byte_untouched(self, tmp_path: Path) -> None:
        world = tmp_path / "world"
        _write_region_mca(
            world / "region",
            0,
            0,
            {
                (0, 0): (
                    _encode_chunk_payload(_chunk_nbt(inhabited_time=100)),
                    COMPRESSION_ZLIB,
                    1,
                ),
                (10, 10): (
                    _encode_chunk_payload(_chunk_nbt(inhabited_time=0)),
                    COMPRESSION_ZLIB,
                    2,
                ),
            },
            hole_sectors_before_each=2,
        )
        _write_region_mca(
            world / "entities",
            0,
            0,
            {(10, 10): (_encode_chunk_payload(_entities_chunk_nbt([])), COMPRESSION_ZLIB, 2)},
        )
        _write_region_mca(
            world / "poi",
            0,
            0,
            {(10, 10): (_encode_chunk_payload(_poi_chunk_nbt()), COMPRESSION_ZLIB, 2)},
        )
        (world / "region" / "c.10.10.mcc").write_bytes(b"mcc-bytes")
        before = _snapshot_tree(world)

        report = prune_world_offline(world, PruneOptions(dry_run=True))
        assert report.dry_run is True
        assert report.chunks_deleted == 1
        assert report.bytes_saved > 0
        assert _snapshot_tree(world) == before


# ---------------------------------------------------------------------------
# (h) CLI peerhost-client prune-world without breaking _build_arg_parser()
# ---------------------------------------------------------------------------


class TestPruneWorldCli:
    def test_existing_arg_parser_untouched_and_prune_parser_configured(self) -> None:
        base_parser = _build_arg_parser()
        assert base_parser.allow_abbrev is False
        parsed = base_parser.parse_args(
            ["--server-url", "https://coord.example.com", "--host-id", "peer-1", "--no-interactive"]
        )
        assert parsed.server_url == "https://coord.example.com"
        assert parsed.host_id == "peer-1"
        assert parsed.no_interactive is True

        prune_parser = _build_prune_arg_parser()
        assert prune_parser.allow_abbrev is False
        with pytest.raises(SystemExit):
            prune_parser.parse_args(["--wor", "/tmp/world"])
        p_args = prune_parser.parse_args(
            [
                "--world-dir",
                "/tmp/myworld",
                "--mode",
                "aggressive",
                "--max-inhabited-seconds",
                "60",
                "--buffer-radius",
                "2",
                "--apply",
                "--allow-high-delete",
                "--ignore-stale-lock",
            ]
        )
        assert p_args.world_dir == Path("/tmp/myworld")
        assert p_args.mode == "aggressive"
        assert p_args.max_inhabited_seconds == 60
        assert p_args.buffer_radius == 2
        assert p_args.apply is True
        assert p_args.allow_high_delete is True
        assert p_args.ignore_stale_lock is True

    def test_cli_help_dry_run_apply_and_error_exit_codes(
        self, tmp_path: Path, capsys: pytest.CaptureFixture[str]
    ) -> None:
        # 1. --help exits 0
        with pytest.raises(SystemExit) as help_exc:
            main(["prune-world", "--help"])
        assert help_exc.value.code == 0
        help_out = capsys.readouterr().out
        assert "prune-world" in help_out
        assert "--world-dir" in help_out
        assert "--apply" in help_out
        assert all(ord(ch) < 0x1F000 for ch in help_out)

        # 2. Default invocation is dry-run (untouched on disk)
        world = tmp_path / "world"
        mca = _write_region_mca(
            world / "region",
            0,
            0,
            {
                (0, 0): (
                    _encode_chunk_payload(_chunk_nbt(inhabited_time=100)),
                    COMPRESSION_ZLIB,
                    1,
                ),
                (10, 10): (
                    _encode_chunk_payload(_chunk_nbt(inhabited_time=0)),
                    COMPRESSION_ZLIB,
                    2,
                ),
            },
        )
        before_bytes = mca.read_bytes()

        main(["prune-world", "--world-dir", str(world)])
        dry_out = capsys.readouterr().out
        assert "DRY-RUN" in dry_out
        assert "deleted=1" in dry_out
        assert all(ord(ch) < 0x1F000 for ch in dry_out)
        assert mca.read_bytes() == before_bytes

        # 3. Explicit --dry-run flag works too
        main(["prune-world", "--world-dir", str(world), "--dry-run"])
        _ = capsys.readouterr()
        assert mca.read_bytes() == before_bytes

        # 4. --apply mutates disk
        main(["prune-world", "--world-dir", str(world), "--apply"])
        apply_out = capsys.readouterr().out
        assert "APPLY" in apply_out
        assert all(ord(ch) < 0x1F000 for ch in apply_out)
        assert _occupied_local_coords(mca) == {(0, 0)}

        # 5. Safety error exits with code 1
        (world / "session.lock").write_bytes(b"lock")
        with pytest.raises(SystemExit) as lock_exc:
            main(["prune-world", "--world-dir", str(world)])
        assert lock_exc.value.code == 1
        lock_err = capsys.readouterr().err
        assert "session.lock" in lock_err

        # 6. Invalid --mode safe --max-inhabited-seconds 60 exits with code 2
        with pytest.raises(SystemExit) as bad_exc:
            main(
                [
                    "prune-world",
                    "--world-dir",
                    str(world),
                    "--mode",
                    "safe",
                    "--max-inhabited-seconds",
                    "60",
                ]
            )
        assert bad_exc.value.code == 2

    def test_exported_types_annotations(self) -> None:
        # Sanity check exported type symbols match contract
        mode: PruneMode = "safe"
        assert mode == "safe"
        assert issubclass(PrunerSafetyError, RuntimeError)
        assert PruneDimensionStats is not None
        assert PruneReport is not None

    def test_additional_symlinks_fail_closed(self, tmp_path: Path) -> None:
        target_dir = tmp_path / "outside_dir"
        target_dir.mkdir()
        target_file = tmp_path / "outside_file"
        target_file.write_bytes(b"data")

        # Symlinked DIM-1 dir
        w_dim = tmp_path / "w_dim"
        _write_region_mca(
            w_dim / "region",
            0,
            0,
            {(0, 0): (_encode_chunk_payload(_chunk_nbt(inhabited_time=10)), COMPRESSION_ZLIB, 1)},
        )
        (w_dim / "DIM-1").symlink_to(target_dir)
        with pytest.raises(PrunerSafetyError, match="symlink"):
            prune_world_offline(w_dim)

        # Symlinked session.lock
        w_lock = tmp_path / "w_lock"
        _write_region_mca(
            w_lock / "region",
            0,
            0,
            {(0, 0): (_encode_chunk_payload(_chunk_nbt(inhabited_time=10)), COMPRESSION_ZLIB, 1)},
        )
        (w_lock / "session.lock").symlink_to(target_file)
        with pytest.raises(PrunerSafetyError, match="symlink"):
            prune_world_offline(w_lock, PruneOptions(ignore_stale_session_lock=True))

        # Symlinked data/minecraft/chunk_tickets.dat
        w_tkt = tmp_path / "w_tkt"
        _write_region_mca(
            w_tkt / "region",
            0,
            0,
            {(0, 0): (_encode_chunk_payload(_chunk_nbt(inhabited_time=10)), COMPRESSION_ZLIB, 1)},
        )
        (w_tkt / "data" / "minecraft").mkdir(parents=True)
        (w_tkt / "data" / "minecraft" / "chunk_tickets.dat").symlink_to(target_file)
        with pytest.raises(PrunerSafetyError, match="symlink"):
            prune_world_offline(w_tkt)

        # Symlinked entities/r.0.0.mca
        w_ent_mca = tmp_path / "w_ent_mca"
        _write_region_mca(
            w_ent_mca / "region",
            0,
            0,
            {(0, 0): (_encode_chunk_payload(_chunk_nbt(inhabited_time=10)), COMPRESSION_ZLIB, 1)},
        )
        (w_ent_mca / "entities").mkdir()
        (w_ent_mca / "entities" / "r.0.0.mca").symlink_to(target_file)
        with pytest.raises(PrunerSafetyError, match="symlink"):
            prune_world_offline(w_ent_mca)

    def test_server_root_discovers_paper_worlds_and_enforces_nested_session_lock(
        self, tmp_path: Path
    ) -> None:
        server_root = tmp_path / "mc_server"
        _write_region_mca(
            server_root / "world" / "region",
            0,
            0,
            {
                (0, 0): (_encode_chunk_payload(_chunk_nbt(inhabited_time=10)), COMPRESSION_ZLIB, 1),
                (5, 5): (_encode_chunk_payload(_chunk_nbt(inhabited_time=0)), COMPRESSION_ZLIB, 2),
            },
        )
        _write_region_mca(
            server_root / "world_nether" / "DIM-1" / "region",
            0,
            0,
            {
                (0, 0): (_encode_chunk_payload(_chunk_nbt(inhabited_time=10)), COMPRESSION_ZLIB, 1),
                (5, 5): (_encode_chunk_payload(_chunk_nbt(inhabited_time=0)), COMPRESSION_ZLIB, 2),
            },
        )
        # Lock at world_nether/session.lock MUST block pruning when targeting server_root!
        lock_file = server_root / "world_nether" / "session.lock"
        lock_file.write_bytes(b"lock")
        with pytest.raises(PrunerSafetyError, match="session.lock"):
            prune_world_offline(server_root, PruneOptions(dry_run=True))

        # Removing lock allows pruning both worlds
        lock_file.unlink()
        report = prune_world_offline(server_root, PruneOptions(dry_run=False))
        assert len(report.dimensions) == 2
        assert report.chunks_deleted == 2

    def test_corrupt_entities_and_corrupt_metadata_fail_closed(self, tmp_path: Path) -> None:
        # Corrupt entities/r.0.0.mca in aggressive mode protects all chunks in region (0, 0)
        w1 = tmp_path / "w_corrupt_ent"
        reg = _write_region_mca(
            w1 / "region",
            0,
            0,
            {
                (0, 0): (
                    _encode_chunk_payload(_chunk_nbt(inhabited_time=100)),
                    COMPRESSION_ZLIB,
                    1,
                ),
                (5, 5): (
                    _encode_chunk_payload(_chunk_nbt(inhabited_time=100)),
                    COMPRESSION_ZLIB,
                    2,
                ),
            },
        )
        (w1 / "entities").mkdir()
        corrupt_ent = w1 / "entities" / "r.0.0.mca"
        corrupt_ent.write_bytes(b"CORRUPT_ENTITIES")

        rep = prune_world_offline(
            w1,
            PruneOptions(
                mode="aggressive",
                max_inhabited_ticks=1200,
                buffer_radius=0,
                dry_run=False,
            ),
        )
        assert rep.chunks_deleted == 0
        assert _occupied_local_coords(reg) == {(0, 0), (5, 5)}
        assert corrupt_ent.read_bytes() == b"CORRUPT_ENTITIES"

        # Corrupt level.dat aborts fail-closed when spawn_protect_radius > 0
        w2 = tmp_path / "w_corrupt_lvl"
        _write_region_mca(
            w2 / "region",
            0,
            0,
            {(0, 0): (_encode_chunk_payload(_chunk_nbt(inhabited_time=0)), COMPRESSION_ZLIB, 1)},
        )
        (w2 / "level.dat").write_bytes(b"NOT_GZIP_OR_NBT")
        with pytest.raises(PrunerSafetyError, match="level.dat"):
            prune_world_offline(w2, PruneOptions(spawn_protect_radius=16, dry_run=True))

        # Corrupt data/chunks.dat aborts fail-closed
        w3 = tmp_path / "w_corrupt_forced"
        _write_region_mca(
            w3 / "region",
            0,
            0,
            {(0, 0): (_encode_chunk_payload(_chunk_nbt(inhabited_time=0)), COMPRESSION_ZLIB, 1)},
        )
        (w3 / "data").mkdir()
        (w3 / "data" / "chunks.dat").write_bytes(b"BROKEN_CHUNKS_DAT")
        with pytest.raises(PrunerSafetyError, match="chunks.dat"):
            prune_world_offline(w3, PruneOptions(dry_run=True))

    def test_empty_mca_cleanup_and_non_transitive_buffer_radius_2(self, tmp_path: Path) -> None:
        world = tmp_path / "world"
        # Chain of chunks x=0..5 at z=0: only (0, 0) is inhabited.
        # With buffer_radius=2, (1, 0) and (2, 0) are buffered; (3, 0), (4, 0), (5, 0) deleted!
        mca = _write_region_mca(
            world / "region",
            0,
            0,
            {
                (0, 0): (_encode_chunk_payload(_chunk_nbt(inhabited_time=50)), COMPRESSION_ZLIB, 1),
                (1, 0): (_encode_chunk_payload(_chunk_nbt(inhabited_time=0)), COMPRESSION_ZLIB, 2),
                (2, 0): (_encode_chunk_payload(_chunk_nbt(inhabited_time=0)), COMPRESSION_ZLIB, 3),
                (3, 0): (_encode_chunk_payload(_chunk_nbt(inhabited_time=0)), COMPRESSION_ZLIB, 4),
                (4, 0): (_encode_chunk_payload(_chunk_nbt(inhabited_time=0)), COMPRESSION_ZLIB, 5),
                (5, 0): (_encode_chunk_payload(_chunk_nbt(inhabited_time=0)), COMPRESSION_ZLIB, 6),
            },
        )
        zero_byte_mca = world / "region" / "r.9.9.mca"
        zero_byte_mca.write_bytes(b"")
        empty_8k_mca = world / "region" / "r.8.8.mca"
        empty_8k_mca.write_bytes(b"\x00" * HEADER_BYTES)

        report = prune_world_offline(
            world,
            PruneOptions(mode="safe", buffer_radius=2, dry_run=False),
        )
        assert report.chunks_total == 6
        assert report.chunks_buffered == 2
        assert report.chunks_kept == 3
        assert report.chunks_deleted == 3
        assert report.regions_deleted == 2
        assert _occupied_local_coords(mca) == {(0, 0), (1, 0), (2, 0)}
        assert not zero_byte_mca.exists()
        assert not empty_8k_mca.exists()

    def test_pruner_has_zero_server_imports_and_zero_emojis(self) -> None:
        pruner_src = (
            Path(__file__).resolve().parents[2] / "src" / "peerhost" / "client" / "pruner.py"
        ).read_text(encoding="utf-8")
        assert "peerhost.server" not in pruner_src
        assert all(ord(ch) < 0x1F000 for ch in pruner_src)


# ---------------------------------------------------------------------------
# Review Round 1 Hardening Regressions (Findings 1, 2, 3)
# ---------------------------------------------------------------------------


class TestReviewHardeningRegressions:
    def test_session_lock_appearing_before_pass3_aborts_without_modifying_mca(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import peerhost.client.pruner as pruner_mod

        world = tmp_path / "world"
        mca = _write_region_mca(
            world / "region",
            0,
            0,
            {
                (0, 0): (
                    _encode_chunk_payload(_chunk_nbt(inhabited_time=100)),
                    COMPRESSION_ZLIB,
                    1,
                ),
                (10, 10): (
                    _encode_chunk_payload(_chunk_nbt(inhabited_time=0)),
                    COMPRESSION_ZLIB,
                    2,
                ),
            },
        )
        before_bytes = mca.read_bytes()
        real_plan = pruner_mod._plan_dimension

        def _plan_then_create_lock(dim: Any, opts: PruneOptions) -> Any:
            plan = real_plan(dim, opts)
            (world / "session.lock").write_bytes(b"live-server-started")
            return plan

        monkeypatch.setattr(pruner_mod, "_plan_dimension", _plan_then_create_lock)

        # Case 1: default ignore_stale_session_lock=False
        with pytest.raises(PrunerSafetyError, match="session.lock"):
            prune_world_offline(world, PruneOptions(dry_run=False))
        assert mca.read_bytes() == before_bytes

        # Case 2: even with ignore_stale_session_lock=True, a brand-new session.lock
        # appearing mid-scan MUST abort Pass 3 without modifying any .mca!
        (world / "session.lock").unlink()
        with pytest.raises(PrunerSafetyError, match="session.lock"):
            prune_world_offline(
                world,
                PruneOptions(dry_run=False, ignore_stale_session_lock=True),
            )
        assert mca.read_bytes() == before_bytes

    def test_mca_modified_between_pass1_and_pass3_aborts_compact_and_delete(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import peerhost.client.pruner as pruner_mod

        # 1. Concurrent modification before "compact" mutation
        w_compact = tmp_path / "w_compact"
        mca_compact = _write_region_mca(
            w_compact / "region",
            0,
            0,
            {
                (0, 0): (
                    _encode_chunk_payload(_chunk_nbt(inhabited_time=100)),
                    COMPRESSION_ZLIB,
                    1,
                ),
                (10, 10): (
                    _encode_chunk_payload(_chunk_nbt(inhabited_time=0)),
                    COMPRESSION_ZLIB,
                    2,
                ),
            },
        )
        concurrent_bytes = _build_mca(
            {
                (0, 0): (
                    _encode_chunk_payload(_chunk_nbt(inhabited_time=100)),
                    COMPRESSION_ZLIB,
                    1,
                ),
                (10, 10): (
                    _encode_chunk_payload(_chunk_nbt(inhabited_time=5000)),
                    COMPRESSION_ZLIB,
                    99,
                ),
            },
            trailing_hole_sectors=1,
        )
        real_plan = pruner_mod._plan_dimension

        def _plan_then_mutate_compact(dim: Any, opts: PruneOptions) -> Any:
            plan = real_plan(dim, opts)
            mca_compact.write_bytes(concurrent_bytes)
            return plan

        monkeypatch.setattr(pruner_mod, "_plan_dimension", _plan_then_mutate_compact)
        with pytest.raises(PrunerSafetyError, match="modified concurrently"):
            prune_world_offline(w_compact, PruneOptions(dry_run=False))
        # Must NOT overwrite the concurrently modified .mca!
        assert mca_compact.read_bytes() == concurrent_bytes

        # 2. Concurrent modification before "delete" (0-chunk) mutation
        w_delete = tmp_path / "w_delete"
        mca_delete = _write_region_mca(
            w_delete / "region",
            0,
            0,
            {(10, 10): (_encode_chunk_payload(_chunk_nbt(inhabited_time=0)), COMPRESSION_ZLIB, 2)},
        )

        def _plan_then_mutate_delete(dim: Any, opts: PruneOptions) -> Any:
            plan = real_plan(dim, opts)
            mca_delete.write_bytes(concurrent_bytes)
            return plan

        monkeypatch.setattr(pruner_mod, "_plan_dimension", _plan_then_mutate_delete)
        with pytest.raises(PrunerSafetyError, match="modified concurrently"):
            prune_world_offline(
                w_delete,
                PruneOptions(dry_run=False, allow_high_delete=True),
            )
        # Must NOT unlink the concurrently modified .mca!
        assert mca_delete.exists()
        assert mca_delete.read_bytes() == concurrent_bytes

    def test_stale_session_lock_held_exclusively_across_pass1_to_pass3_and_released(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import peerhost.client.pruner as pruner_mod

        world = tmp_path / "world"
        _write_region_mca(
            world / "region",
            0,
            0,
            {
                (0, 0): (
                    _encode_chunk_payload(_chunk_nbt(inhabited_time=100)),
                    COMPRESSION_ZLIB,
                    1,
                ),
                (10, 10): (
                    _encode_chunk_payload(_chunk_nbt(inhabited_time=0)),
                    COMPRESSION_ZLIB,
                    2,
                ),
            },
        )
        lock_file = world / "session.lock"
        lock_file.write_bytes(b"stale")
        observed_locked_during_scan: list[bool] = []
        real_plan = pruner_mod._plan_dimension

        def _check_lock_held(dim: Any, opts: PruneOptions) -> Any:
            with lock_file.open("r+b") as probe:
                try:
                    fcntl.flock(probe.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                except BlockingIOError:
                    observed_locked_during_scan.append(True)
                else:
                    fcntl.flock(probe.fileno(), fcntl.LOCK_UN)
                    observed_locked_during_scan.append(False)
            return real_plan(dim, opts)

        monkeypatch.setattr(pruner_mod, "_plan_dimension", _check_lock_held)

        # Normal exit: held during Pass 1..3, released cleanly after return
        report = prune_world_offline(
            world,
            PruneOptions(dry_run=False, ignore_stale_session_lock=True),
        )
        assert report.chunks_deleted == 1
        assert observed_locked_during_scan == [True]
        with lock_file.open("r+b") as after_ok:
            fcntl.flock(after_ok.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            fcntl.flock(after_ok.fileno(), fcntl.LOCK_UN)

        # Error exit (high-delete abort): still held during scan, released cleanly on error
        observed_locked_during_scan.clear()
        _write_region_mca(
            world / "region",
            1,
            0,
            {
                (x, 0): (
                    _encode_chunk_payload(_chunk_nbt(inhabited_time=0)),
                    COMPRESSION_ZLIB,
                    x + 1,
                )
                for x in range(15)
            },
        )
        with pytest.raises(PrunerSafetyError, match="max_delete_ratio"):
            prune_world_offline(
                world,
                PruneOptions(
                    buffer_radius=0,
                    dry_run=False,
                    allow_high_delete=False,
                    ignore_stale_session_lock=True,
                ),
            )
        assert observed_locked_during_scan == [True]
        with lock_file.open("r+b") as after_err:
            fcntl.flock(after_err.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
            fcntl.flock(after_err.fileno(), fcntl.LOCK_UN)

    def test_corrupt_poi_preserves_poi_mcc_and_corrupt_or_external_entities_preserved_in_safe_mode(
        self, tmp_path: Path
    ) -> None:
        # (a) Corrupt poi/r.0.0.mca + poi/c.0.0.mcc preserves poi/c.0.0.mcc on prune
        w_poi = tmp_path / "w_corrupt_poi"
        reg_poi = _write_region_mca(
            w_poi / "region",
            0,
            0,
            {
                (0, 0): (_encode_chunk_payload(_chunk_nbt(inhabited_time=0)), COMPRESSION_ZLIB, 1),
                (10, 10): (
                    _encode_chunk_payload(_chunk_nbt(inhabited_time=100)),
                    COMPRESSION_ZLIB,
                    2,
                ),
            },
        )
        (w_poi / "poi").mkdir()
        corrupt_poi = w_poi / "poi" / "r.0.0.mca"
        corrupt_poi.write_bytes(b"CORRUPT_POI_MCA")
        poi_mcc = w_poi / "poi" / "c.0.0.mcc"
        poi_mcc.write_bytes(b"poi-mcc-bytes")
        reg_mcc = w_poi / "region" / "c.0.0.mcc"
        reg_mcc.write_bytes(b"reg-mcc-bytes")

        rep_poi = prune_world_offline(
            w_poi,
            PruneOptions(mode="safe", buffer_radius=0, dry_run=False),
        )
        assert rep_poi.chunks_deleted == 1
        assert _occupied_local_coords(reg_poi) == {(10, 10)}
        assert not reg_mcc.exists()
        assert corrupt_poi.read_bytes() == b"CORRUPT_POI_MCA"
        assert poi_mcc.exists()
        assert poi_mcc.read_bytes() == b"poi-mcc-bytes"

        # (b) Corrupt entities/r.0.0.mca + entities/c.0.0.mcc in mode="safe" preserves both & chunk
        w_ent = tmp_path / "w_corrupt_ent_safe"
        reg_ent = _write_region_mca(
            w_ent / "region",
            0,
            0,
            {
                (0, 0): (_encode_chunk_payload(_chunk_nbt(inhabited_time=0)), COMPRESSION_ZLIB, 1),
                (10, 10): (
                    _encode_chunk_payload(_chunk_nbt(inhabited_time=100)),
                    COMPRESSION_ZLIB,
                    2,
                ),
            },
        )
        (w_ent / "entities").mkdir()
        corrupt_ent = w_ent / "entities" / "r.0.0.mca"
        corrupt_ent.write_bytes(b"CORRUPT_ENT_MCA")
        ent_mcc = w_ent / "entities" / "c.0.0.mcc"
        ent_mcc.write_bytes(b"ent-mcc-bytes")

        rep_ent = prune_world_offline(
            w_ent,
            PruneOptions(mode="safe", buffer_radius=0, dry_run=False),
        )
        assert rep_ent.chunks_deleted == 0
        assert _occupied_local_coords(reg_ent) == {(0, 0), (10, 10)}
        assert corrupt_ent.read_bytes() == b"CORRUPT_ENT_MCA"
        assert ent_mcc.exists()
        assert ent_mcc.read_bytes() == b"ent-mcc-bytes"

        # (c) External entities/r.0.0.mca slot (and external poi/ slot) in mode="safe" keeps
        # chunk AND sibling external .mcc!
        w_ext = tmp_path / "w_ext_aux_safe"
        reg_ext = _write_region_mca(
            w_ext / "region",
            0,
            0,
            {
                (0, 0): (_encode_chunk_payload(_chunk_nbt(inhabited_time=0)), COMPRESSION_ZLIB, 1),
                (4, 0): (_encode_chunk_payload(_chunk_nbt(inhabited_time=0)), COMPRESSION_ZLIB, 2),
                (8, 0): (_encode_chunk_payload(_chunk_nbt(inhabited_time=0)), COMPRESSION_ZLIB, 3),
                (12, 0): (
                    _encode_chunk_payload(_chunk_nbt(inhabited_time=100)),
                    COMPRESSION_ZLIB,
                    4,
                ),
            },
        )
        _write_region_mca(
            w_ext / "entities",
            0,
            0,
            {(0, 0): (b"", EXTERNAL_CHUNK_FLAG | COMPRESSION_ZLIB, 1)},
        )
        ext_ent_mcc = w_ext / "entities" / "c.0.0.mcc"
        ext_ent_mcc.write_bytes(b"external-entities-chunk")
        _write_region_mca(
            w_ext / "poi",
            0,
            0,
            {(4, 0): (b"", EXTERNAL_CHUNK_FLAG | COMPRESSION_ZLIB, 2)},
        )
        ext_poi_mcc = w_ext / "poi" / "c.4.0.mcc"
        ext_poi_mcc.write_bytes(b"external-poi-chunk")

        rep_ext = prune_world_offline(
            w_ext,
            PruneOptions(mode="safe", buffer_radius=0, dry_run=False),
        )
        assert rep_ext.chunks_total == 4
        assert rep_ext.chunks_deleted == 1
        assert _occupied_local_coords(reg_ext) == {(0, 0), (4, 0), (12, 0)}
        assert ext_ent_mcc.exists()
        assert ext_ent_mcc.read_bytes() == b"external-entities-chunk"
        assert ext_poi_mcc.exists()
        assert ext_poi_mcc.read_bytes() == b"external-poi-chunk"

    def test_relative_dot_world_dir_discovers_paper_siblings_and_enforces_session_lock(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        server = tmp_path / "paper_server"
        world = server / "world"
        nether = server / "world_nether"
        end = server / "world_the_end"
        (world / "sub").mkdir(parents=True)

        for reg_dir in (
            world / "region",
            nether / "DIM-1" / "region",
            end / "DIM1" / "region",
        ):
            _write_region_mca(
                reg_dir,
                0,
                0,
                {
                    (0, 0): (
                        _encode_chunk_payload(_chunk_nbt(inhabited_time=50)),
                        COMPRESSION_ZLIB,
                        1,
                    ),
                    (5, 5): (
                        _encode_chunk_payload(_chunk_nbt(inhabited_time=0)),
                        COMPRESSION_ZLIB,
                        2,
                    ),
                },
            )

        monkeypatch.chdir(world)

        # Sibling session.lock MUST be enforced for both Path(".") and Path("sub/..")
        nether_lock = nether / "session.lock"
        nether_lock.write_bytes(b"locked")
        with pytest.raises(PrunerSafetyError, match="session.lock"):
            prune_world_offline(Path("."), PruneOptions(dry_run=True))
        with pytest.raises(PrunerSafetyError, match="session.lock"):
            prune_world_offline(Path("sub/.."), PruneOptions(dry_run=True))

        # Removing lock discovers and prunes all 3 Paper dimensions from '.' and 'sub/..'
        nether_lock.unlink()
        dry_sub = prune_world_offline(Path("sub/.."), PruneOptions(dry_run=True))
        assert len(dry_sub.dimensions) == 3
        assert dry_sub.chunks_total == 6
        assert dry_sub.chunks_deleted == 3

        applied_dot = prune_world_offline(Path("."), PruneOptions(dry_run=False))
        assert len(applied_dot.dimensions) == 3
        assert applied_dot.chunks_total == 6
        assert applied_dot.chunks_deleted == 3
        assert {d.name for d in applied_dot.dimensions} == {
            "overworld",
            "world_nether/DIM-1",
            "world_the_end/DIM1",
        }


class TestFinalAuditFixWavePruner:
    @pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="POSIX mkfifo unavailable")
    def test_posix_fifo_at_level_dat_and_session_lock_fail_closed_without_hanging(
        self, tmp_path: Path
    ) -> None:
        # 1. POSIX FIFO at level.dat -> fails closed immediately with PrunerSafetyError!
        w_lvl = tmp_path / "world_fifo_level"
        _write_region_mca(
            w_lvl / "region",
            0,
            0,
            {(0, 0): (_encode_chunk_payload(_chunk_nbt(inhabited_time=0)), COMPRESSION_ZLIB, 1)},
        )
        os.mkfifo(w_lvl / "level.dat")
        with pytest.raises(PrunerSafetyError, match="level.dat"):
            prune_world_offline(w_lvl, PruneOptions(dry_run=True))

        # 2. POSIX FIFO at session.lock (ignore_stale=True & read-only) -> fails closed!
        w_lock = tmp_path / "world_fifo_lock"
        _write_region_mca(
            w_lock / "region",
            0,
            0,
            {(0, 0): (_encode_chunk_payload(_chunk_nbt(inhabited_time=0)), COMPRESSION_ZLIB, 1)},
        )
        fifo_lock = w_lock / "session.lock"
        os.mkfifo(fifo_lock)
        os.chmod(fifo_lock, 0o444)
        try:
            with pytest.raises(PrunerSafetyError, match="session.lock"):
                prune_world_offline(
                    w_lock, PruneOptions(dry_run=True, ignore_stale_session_lock=True)
                )
        finally:
            os.chmod(fifo_lock, 0o644)

        # 3. Direct _read_file_nofollow_with_stat on a POSIX FIFO fails without hanging!
        import peerhost.client.pruner as pruner_mod

        fifo_direct = tmp_path / "direct.fifo"
        os.mkfifo(fifo_direct)
        with pytest.raises(PrunerSafetyError, match="non-regular"):
            pruner_mod._read_file_nofollow_with_stat(
                fifo_direct, max_bytes=1024, label="test fifo"
            )

    def test_concurrent_removal_before_compact_raises_pruner_safety_error(
        self, tmp_path: Path
    ) -> None:
        import peerhost.client.pruner as pruner_mod

        missing_mca = tmp_path / "region" / "r.0.0.mca"
        mutation = pruner_mod._PlannedMcaMutation(
            path=missing_mca,
            action="compact",
            deleted_slot_indices=frozenset({0}),
            expected_stat=None,
        )
        with pytest.raises(PrunerSafetyError, match="removed concurrently"):
            pruner_mod._apply_mca_mutation(mutation)

    def test_dead_plan_aux_mca_removed(self) -> None:
        import peerhost.client.pruner as pruner_mod

        assert not hasattr(pruner_mod, "_plan_aux_mca")

