"""Unit tests for EventBus, SnapshotStore (CAS + PHB1 + SQLite), and WorldStore speedups."""

from __future__ import annotations

import asyncio
import io
import os
import sqlite3
import struct
import tarfile
import zlib
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import anyio
import pytest
import zstandard

from peerhost.server.event_bus import (
    BusEvent,
    EventBus,
    EventBusCapacityError,
    parse_last_event_id,
)
from peerhost.server.snapshot_store import (
    DEFAULT_MAX_BATCH_RAW_BYTES,
    DEFAULT_MAX_BATCH_WIRE_BYTES,
    DEFAULT_MAX_BLOB_BYTES,
    DEFAULT_MAX_ORPHAN_BLOB_BYTES,
    BaseRevMismatchError,
    BlobFormatError,
    BlobHashMismatchError,
    BlobNotFoundError,
    BlobQuotaExceededError,
    BlobTooLargeError,
    InvalidBlobHashError,
    MissingBlobsError,
    SnapshotNotFoundError,
    SnapshotPolicyError,
    SnapshotStore,
    SnapshotValidationError,
    encode_blob_batch,
)
from peerhost.server.world_store import (
    IntegrityMismatchError,
    InvalidWorldPathError,
    PolicyViolationError,
    StorageQuotaExceededError,
    WorldFileNotFoundError,
    WorldStore,
)
from peerhost.shared.anvil import (
    COMPRESSION_UNCOMPRESSED,
    COMPRESSION_ZLIB,
    EXTERNAL_CHUNK_FLAG,
    SECTOR_BYTES,
    split_fixed_blocks,
    split_mca_chunks,
)
from peerhost.shared.files import EMPTY_BLAKE3, blake3_bytes, sha256_bytes
from peerhost.shared.paths import PathTraversalError
from peerhost.shared.policy import SyncPolicy
from peerhost.shared.protocol import (
    BLOB_BATCH_MAGIC,
    BLOB_BATCH_VERSION,
    BLOB_FLAG_RAW,
    BLOB_FLAG_ZSTD,
    SnapshotChunkSpec,
    SnapshotFileSpec,
)

_BATCH_HDR = struct.Struct("!4sBBH")
_FRAME_HDR = struct.Struct("!B32sI")


async def _iter_bytes(data: bytes, chunk_size: int = 4096) -> AsyncIterator[bytes]:
    for idx in range(0, len(data), chunk_size):
        yield data[idx : idx + chunk_size]


def _make_mca(chunks: dict[int, tuple[int, bytes, int]]) -> bytes:
    """Build a valid compacted Anvil .mca buffer from ``slot_idx -> (comp_type, payload, ts)``."""
    locations = [0] * 1024
    timestamps = [0] * 1024
    sectors = bytearray()
    next_sector = 2
    for slot_idx in sorted(chunks):
        comp_type, payload, ts = chunks[slot_idx]
        if comp_type & EXTERNAL_CHUNK_FLAG:
            declared_len = 1
            raw_chunk = struct.pack("!IB", declared_len, comp_type)
        else:
            declared_len = 1 + len(payload)
            raw_chunk = struct.pack("!IB", declared_len, comp_type) + payload
        sector_count = (len(raw_chunk) + SECTOR_BYTES - 1) // SECTOR_BYTES
        padded = raw_chunk + b"\x00" * (sector_count * SECTOR_BYTES - len(raw_chunk))
        sectors.extend(padded)
        locations[slot_idx] = (next_sector << 8) | sector_count
        timestamps[slot_idx] = ts
        next_sector += sector_count
    header = struct.pack("!1024I", *locations) + struct.pack("!1024I", *timestamps)
    return header + bytes(sectors)


def _whole_spec(
    path: str,
    data: bytes,
    *,
    mtime_ns: int = 1_700_000_000_000_000_000,
) -> SnapshotFileSpec:
    digest = blake3_bytes(data)
    return SnapshotFileSpec(
        path=path,
        mode="whole",
        size_bytes=len(data),
        blake3_hex=digest,
        sha256_hex=sha256_bytes(data),
        blob_hash=None if len(data) == 0 else digest,
        mtime_ns=mtime_ns,
    )


def _make_store(tmp_path: Path, **kwargs: Any) -> SnapshotStore:
    return SnapshotStore(
        tmp_path / "meta" / "snapshots.db",
        tmp_path / "storage" / "blobs",
        **kwargs,
    )


# ---------------------------------------------------------------------------
# EventBus tests
# ---------------------------------------------------------------------------


class TestEventBus:
    def test_parse_last_event_id_bounds_and_rejection(self) -> None:
        max_i64 = (1 << 63) - 1
        assert parse_last_event_id("0") == 0
        assert parse_last_event_id("1") == 1
        assert parse_last_event_id("  42  ") == 42
        assert parse_last_event_id(str(max_i64)) == max_i64

        for bad in (
            None,
            "",
            "   ",
            "-1",
            "+1",
            "1.5",
            "abc",
            "12 34",
            "12\r\n",
            str(max_i64 + 1),
            "9" * 25,
            "\u0661\u0662",  # Arabic-Indic digits
        ):
            assert parse_last_event_id(bad) is None

    async def test_channel_isolation_and_defensive_copy(self) -> None:
        bus = EventBus()
        payload = {"rev": 1}

        async with (
            bus.subscribe("world", "10.0.0.1", peer_id="peer-a") as world_stream,
            bus.subscribe("admin", "10.0.0.2", peer_id="admin-ui") as admin_stream,
        ):
            id1 = bus.publish("snapshot_committed", payload, channel="world")
            payload["rev"] = 999  # Must not mutate published event
            id2 = bus.publish(
                "console_line",
                {"line": "secret op"},
                channel="admin",
                priority_peer_id="peer-a",  # World peer MUST NOT receive admin event
            )
            id3 = bus.publish("session_claimed", {"host": "peer-a"}, channel="world")

            assert (id1, id2, id3) == (1, 2, 3)
            assert bus.last_event_id == 3

            w1 = await asyncio.wait_for(anext(world_stream), timeout=1.0)
            w2 = await asyncio.wait_for(anext(world_stream), timeout=1.0)
            assert (w1.id, w1.event, w1.data, w1.channel) == (
                1,
                "snapshot_committed",
                {"rev": 1},
                "world",
            )
            assert (w2.id, w2.event, w2.channel) == (3, "session_claimed", "world")

            a1 = await asyncio.wait_for(anext(admin_stream), timeout=1.0)
            a2 = await asyncio.wait_for(anext(admin_stream), timeout=1.0)
            a3 = await asyncio.wait_for(anext(admin_stream), timeout=1.0)
            assert [(a.id, a.event, a.channel) for a in (a1, a2, a3)] == [
                (1, "snapshot_committed", "world"),
                (2, "console_line", "admin"),
                (3, "session_claimed", "world"),
            ]

    async def test_priority_peer_delivery_order(self, monkeypatch: pytest.MonkeyPatch) -> None:
        from peerhost.server import event_bus as mod

        delivered_order: list[str | None] = []
        real_enqueue = mod._enqueue_nonblocking

        def _spy(sub: Any, item: BusEvent) -> None:
            delivered_order.append(sub.peer_id)
            real_enqueue(sub, item)

        monkeypatch.setattr(mod, "_enqueue_nonblocking", _spy)
        bus = EventBus()
        async with (
            bus.subscribe("world", "10.0.0.1", peer_id="peer-1") as s1,
            bus.subscribe("world", "10.0.0.2", peer_id="peer-3") as s3,
            bus.subscribe("world", "10.0.0.3", peer_id="standby-2") as s2,
        ):
            bus.publish(
                "snapshot_committed",
                {"rev": 7},
                channel="world",
                priority_peer_id="standby-2",
            )
            assert delivered_order == ["standby-2", "peer-1", "peer-3"]
            assert (await anext(s2)).data == {"rev": 7}
            assert (await anext(s1)).data == {"rev": 7}
            assert (await anext(s3)).data == {"rev": 7}

    async def test_last_event_id_replay_and_admin_spam_isolation(self) -> None:
        bus = EventBus(history_size=5, queue_size=16)
        for i in range(1, 8):
            bus.publish("snapshot_committed", {"rev": i}, channel="world")
        # Flood admin channel — must NOT evict world history entries 3..7.
        for j in range(20):
            bus.publish("console_line", {"n": j}, channel="admin")

        # World buffer holds IDs 3..7 (evicted up to 2). last_event_id=2 has zero gap.
        async with bus.subscribe("world", "10.0.0.1", last_event_id=2) as stream:
            replayed = [await anext(stream) for _ in range(5)]
            assert [ev.id for ev in replayed] == [3, 4, 5, 6, 7]
            assert all(ev.channel == "world" for ev in replayed)

        # last_event_id=1 missed ID 2 -> resync_required.
        async with bus.subscribe("world", "10.0.0.1", last_event_id=1) as stream:
            ev = await anext(stream)
            assert ev.event == "resync_required"
            assert ev.data["reason"] == "history_evicted"

        # Future ID (server restart) -> resync_required.
        async with bus.subscribe("world", "10.0.0.1", last_event_id=9999) as stream:
            ev = await anext(stream)
            assert ev.event == "resync_required"
            assert ev.data["reason"] == "event_id_ahead"

    async def test_queue_overflow_emits_resync_required_without_blocking(self) -> None:
        bus = EventBus(queue_size=3)
        async with bus.subscribe("world", "10.0.0.1") as stream:
            for rev in range(1, 7):
                bus.publish("snapshot_committed", {"rev": rev}, channel="world")
            first = await anext(stream)
            assert first.event == "resync_required"
            assert first.data["reason"] == "queue_overflow"
            assert first.id == 4
            followups = [await anext(stream), await anext(stream)]
            assert [e.id for e in followups] == [5, 6]

    async def test_replay_overflow_emits_resync_required(self) -> None:
        bus = EventBus(history_size=20, queue_size=3)
        for i in range(1, 8):
            bus.publish("snapshot_committed", {"rev": i}, channel="world")
        async with bus.subscribe("world", "10.0.0.1", last_event_id=0) as stream:
            ev = await anext(stream)
            assert ev.event == "resync_required"
            assert ev.data["reason"] == "replay_overflow"

    async def test_capacity_caps_global_and_per_ip_with_cleanup(self) -> None:
        bus = EventBus(max_subscribers=3, max_per_ip=2)
        async with (
            bus.subscribe("world", "1.1.1.1"),
            bus.subscribe("world", "1.1.1.1"),
        ):
            with pytest.raises(EventBusCapacityError):
                async with bus.subscribe("world", "1.1.1.1"):
                    pass
            async with bus.subscribe("admin", "2.2.2.2"):
                assert bus.subscriber_count == 3
                with pytest.raises(EventBusCapacityError):
                    async with bus.subscribe("world", "3.3.3.3"):
                        pass
        assert bus.subscriber_count == 0
        async with bus.subscribe("world", "1.1.1.1"):
            assert bus.subscriber_count == 1

    async def test_crlf_stripping_and_injection_rejection(self) -> None:
        bus = EventBus()
        async with bus.subscribe("world", "127.0.0.1") as stream:
            bus.publish("snapshot_committed\r\n", {"ok": True})
            ev = await anext(stream)
            assert ev.event == "snapshot_committed"

        for bad in ("", "\r\n", "foo\r\ndata: injected", "bad event", "a:b", "x" * 65):
            with pytest.raises(ValueError):
                bus.publish(bad, {})

        with pytest.raises(ValueError):
            bus.publish("snapshot_committed", {}, channel="other")  # type: ignore[arg-type]

    async def test_threadsafe_publish_and_close_all(self) -> None:
        bus = EventBus()
        async with bus.subscribe("world", "127.0.0.1") as stream:
            await anyio.to_thread.run_sync(
                lambda: bus.publish("session_released", {"host": "h1"})
            )
            ev = await asyncio.wait_for(anext(stream), timeout=1.0)
            assert ev.event == "session_released"
            assert bus.close_all() == 1
            remaining = [item async for item in stream]
            assert remaining == []


# ---------------------------------------------------------------------------
# SnapshotStore tests
# ---------------------------------------------------------------------------


class TestSnapshotStore:
    async def test_lazy_open_zero_io_in_init_and_defaults(self, tmp_path: Path) -> None:
        assert DEFAULT_MAX_BLOB_BYTES == 16 * 1024 * 1024
        assert DEFAULT_MAX_BATCH_WIRE_BYTES == 64 * 1024 * 1024
        assert DEFAULT_MAX_BATCH_RAW_BYTES == 128 * 1024 * 1024
        assert DEFAULT_MAX_ORPHAN_BLOB_BYTES == 512 * 1024 * 1024

        store = _make_store(tmp_path)
        assert not store.is_open
        assert not store.db_path.exists()
        assert not store.blobs_dir.exists()

        assert await store.head_rev() == 0
        assert store.is_open
        assert store.db_path.is_file()
        assert store.blobs_dir.is_dir()
        assert await store.find_missing_blobs([EMPTY_BLAKE3]) == []
        await store.close()
        assert not store.is_open

    async def test_symlinked_blobs_dir_rejected(self, tmp_path: Path) -> None:
        real_dir = tmp_path / "real"
        real_dir.mkdir()
        link_dir = tmp_path / "link_blobs"
        link_dir.symlink_to(real_dir)
        store = SnapshotStore(tmp_path / "snapshots.db", link_dir)
        with pytest.raises(PathTraversalError):
            await store.open()

    async def test_phb1_roundtrip_raw_and_zstd_and_fetch_stream(self, tmp_path: Path) -> None:
        store = _make_store(tmp_path)
        try:
            raw_a = b"hello world raw blob"
            raw_b = b"compressible-pattern-" * 500
            ha = blake3_bytes(raw_a)
            hb = blake3_bytes(raw_b)

            assert await store.find_missing_blobs([ha, hb, ha]) == [ha, hb]
            batch = encode_blob_batch([(ha, raw_a, False), (hb, raw_b, True), (ha, raw_a, False)])
            # Feed tiny 17-byte chunks to verify streaming reader boundary handling.
            resp = await store.put_blob_batch(_iter_bytes(batch, chunk_size=17))
            assert resp.stored == 2
            assert resp.deduplicated == 1
            assert resp.stored_bytes == len(raw_a) + len(raw_b)
            assert resp.wire_bytes == len(batch)
            assert resp.hashes == [ha, hb]
            assert await store.find_missing_blobs([ha, hb]) == []

            # Stored uncompressed on disk under <h[:2]>/<h>.
            path_b = await store.get_blob_path(hb)
            assert path_b.read_bytes() == raw_b
            assert path_b.parent.name == hb[:2]

            # open_blob_handle returns working fd + exact size.
            fd, sz = await store.open_blob_handle(ha)
            with os.fdopen(fd, "rb") as fh:
                assert sz == len(raw_a)
                assert fh.read() == raw_a

            # Re-upload does not overwrite immutable shard inode and bumps created_at.
            inode_before = path_b.stat().st_ino
            conn = sqlite3.connect(store.db_path)
            conn.execute("UPDATE blobs SET created_at = 100.0 WHERE hash = ?", (hb,))
            conn.commit()
            conn.close()

            resp2 = await store.put_blob_batch(
                _iter_bytes(encode_blob_batch([(hb, raw_b, False)]))
            )
            assert resp2.stored == 0
            assert resp2.deduplicated == 1
            assert path_b.stat().st_ino == inode_before
            conn = sqlite3.connect(store.db_path)
            bumped = conn.execute("SELECT created_at FROM blobs WHERE hash = ?", (hb,)).fetchone()
            conn.close()
            assert bumped is not None and float(bumped[0]) > 1000.0

            # Streaming PHB1 fetch with selective zstd compression.
            fetched = b"".join(
                [chunk async for chunk in store.iter_blobs_batch([ha, hb], zstd_hashes=[hb])]
            )
            magic, ver, hflags, rsv = _BATCH_HDR.unpack_from(fetched, 0)
            assert (magic, ver, hflags, rsv) == (BLOB_BATCH_MAGIC, BLOB_BATCH_VERSION, 0, 0)
            f1_flags, f1_hash, f1_len = _FRAME_HDR.unpack_from(fetched, 8)
            assert (f1_flags, f1_hash.hex(), f1_len) == (BLOB_FLAG_RAW, ha, len(raw_a))
            off2 = 8 + _FRAME_HDR.size + f1_len
            f2_flags, f2_hash, f2_len = _FRAME_HDR.unpack_from(fetched, off2)
            assert (f2_flags, f2_hash.hex()) == (BLOB_FLAG_ZSTD, hb)
            wire2 = fetched[off2 + _FRAME_HDR.size : off2 + _FRAME_HDR.size + f2_len]
            assert zstandard.ZstdDecompressor().decompress(wire2) == raw_b

            # Missing blob raises BEFORE yielding header.
            absent = blake3_bytes(b"never-uploaded")
            with pytest.raises(BlobNotFoundError):
                async for _ in store.iter_blobs_batch([ha, absent]):
                    pytest.fail("Should fail before emitting any bytes")

            # Response byte cap enforced.
            with pytest.raises(BlobTooLargeError):
                async for _ in store.iter_blobs_batch([ha, hb], max_response_bytes=32):
                    pass
        finally:
            await store.close()

    async def test_phb1_security_bombs_flags_trailing_junk_and_limits(
        self, tmp_path: Path
    ) -> None:
        store = _make_store(
            tmp_path,
            max_blob_bytes=256 * 1024,
            max_batch_wire_bytes=512 * 1024,
            max_batch_raw_bytes=300 * 1024,
            max_batch_frames=4,
        )
        cctx = zstandard.ZstdCompressor(level=3)
        try:
            # Invalid magic / version / non-zero header flags.
            for bad_hdr in (
                _BATCH_HDR.pack(b"NOPE", 1, 0, 0),
                _BATCH_HDR.pack(b"PHB1", 2, 0, 0),
                _BATCH_HDR.pack(b"PHB1", 1, 1, 0),
                _BATCH_HDR.pack(b"PHB1", 1, 0, 1),
                b"PHB1",
            ):
                with pytest.raises(BlobFormatError):
                    await store.put_blob_batch(_iter_bytes(bad_hdr))

            # Unknown frame flag (0x02, 0x80, 0xFF) -> BlobFormatError (400).
            data = b"abc"
            h_data = bytes.fromhex(blake3_bytes(data))
            for bad_flag in (0x02, 0x03, 0x80, 0xFF):
                raw_batch = (
                    _BATCH_HDR.pack(b"PHB1", 1, 0, 0)
                    + _FRAME_HDR.pack(bad_flag, h_data, len(data))
                    + data
                )
                with pytest.raises(BlobFormatError):
                    await store.put_blob_batch(_iter_bytes(raw_batch))

            # Too many frames (> 4).
            items = [(blake3_bytes(bytes([i])), bytes([i]), False) for i in range(5)]
            with pytest.raises(BlobFormatError):
                await store.put_blob_batch(_iter_bytes(encode_blob_batch(items, max_frames=10)))

            # Truncated frame payload.
            trunc = (
                _BATCH_HDR.pack(b"PHB1", 1, 0, 0)
                + _FRAME_HDR.pack(BLOB_FLAG_RAW, h_data, 10)
                + b"123"
            )
            with pytest.raises(BlobFormatError):
                await store.put_blob_batch(_iter_bytes(trunc))

            # Known content_size bomb (200 KiB zeros -> ~30 wire bytes, ratio >> 100x).
            zeros = b"\x00" * (200 * 1024)
            z_zeros = cctx.compress(zeros)
            bomb_known = (
                _BATCH_HDR.pack(b"PHB1", 1, 0, 0)
                + _FRAME_HDR.pack(BLOB_FLAG_ZSTD, bytes.fromhex(blake3_bytes(zeros)), len(z_zeros))
                + z_zeros
            )
            with pytest.raises(BlobFormatError, match="ratio"):
                await store.put_blob_batch(_iter_bytes(bomb_known))

            # Unknown content_size streaming bomb (16 MiB zeros -> ~600 wire bytes).
            buf = io.BytesIO()
            with cctx.stream_writer(buf, closefd=False) as sw:
                sw.write(b"\x00" * (16 * 1024 * 1024))
            z_nosize = buf.getvalue()
            bomb_unknown = (
                _BATCH_HDR.pack(b"PHB1", 1, 0, 0)
                + _FRAME_HDR.pack(BLOB_FLAG_ZSTD, bytes.fromhex(EMPTY_BLAKE3), len(z_nosize))
                + z_nosize
            )
            with pytest.raises(BlobFormatError, match="ratio"):
                await store.put_blob_batch(_iter_bytes(bomb_unknown))

            # Trailing junk inside wire_len.
            ok_wire = cctx.compress(data)
            for evil_wire in (
                ok_wire + b"JUNK",
                ok_wire + ok_wire,  # two concatenated valid frames
                ok_wire + b"\x50\x2a\x4d\x18\x00\x00\x00\x00",  # appended skippable frame
                b"\x50\x2a\x4d\x18\x00\x00\x00\x00",  # standalone skippable frame
                ok_wire[:-2],  # truncated zstd frame
            ):
                bad_batch = (
                    _BATCH_HDR.pack(b"PHB1", 1, 0, 0)
                    + _FRAME_HDR.pack(BLOB_FLAG_ZSTD, h_data, len(evil_wire))
                    + evil_wire
                )
                with pytest.raises(BlobFormatError):
                    await store.put_blob_batch(_iter_bytes(bad_batch))

            # Forged smaller content_size header inside zstd frame.
            big_raw = b"\x00" * 10_000
            forged = bytearray(cctx.compress(big_raw))
            hdr_sz = zstandard.frame_header_size(bytes(forged))
            forged[hdr_sz - 2 : hdr_sz] = (5).to_bytes(2, "little")
            forged_batch = (
                _BATCH_HDR.pack(b"PHB1", 1, 0, 0)
                + _FRAME_HDR.pack(BLOB_FLAG_ZSTD, bytes.fromhex(blake3_bytes(big_raw)), len(forged))
                + bytes(forged)
            )
            with pytest.raises(BlobFormatError):
                await store.put_blob_batch(_iter_bytes(forged_batch))

            # Batch raw limit exceeded (> 300 KiB across two 200 KiB incompressible blobs).
            r1 = os.urandom(200 * 1024)
            r2 = os.urandom(200 * 1024)
            over_raw = encode_blob_batch(
                [(blake3_bytes(r1), r1, False), (blake3_bytes(r2), r2, False)]
            )
            with pytest.raises(BlobTooLargeError):
                await store.put_blob_batch(_iter_bytes(over_raw))

            # Single blob > max_blob_bytes (256 KiB).
            r_big = os.urandom(260 * 1024)
            with pytest.raises(BlobTooLargeError):
                await store.put_blob_batch(
                    _iter_bytes(encode_blob_batch([(blake3_bytes(r_big), r_big, False)]))
                )

            # Wire batch > max_batch_wire_bytes (override max_raw_bytes high so wire cap trips).
            r3 = os.urandom(200 * 1024)
            over_wire = encode_blob_batch(
                [
                    (blake3_bytes(r1), r1, False),
                    (blake3_bytes(r2), r2, False),
                    (blake3_bytes(r3), r3, False),
                ]
            )
            with pytest.raises(BlobTooLargeError, match="wire"):
                await store.put_blob_batch(
                    _iter_bytes(over_wire),
                    max_raw_bytes=1024 * 1024,
                )
        finally:
            await store.close()

    async def test_hash_mismatch_rolls_back_batch_and_skips_fsync(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        store = _make_store(tmp_path)
        await store.open()
        try:
            good = b"good-blob"
            bad = b"corrupted-blob"
            h_good = blake3_bytes(good)
            wrong_hash = blake3_bytes(b"something-else")

            # Batch fails on frame 2 -> frame 1 must NOT be committed or left behind.
            mixed = encode_blob_batch([(h_good, good, False), (wrong_hash, bad, False)])
            with pytest.raises(BlobHashMismatchError):
                await store.put_blob_batch(_iter_bytes(mixed))

            assert await store.find_missing_blobs([h_good, wrong_hash]) == [h_good, wrong_hash]
            assert list(store.blobs_dir.rglob("*.tmp")) == []

            # Single bad blob must NOT call os.fsync at all.
            fsync_calls = 0
            real_fsync = os.fsync

            def _counting_fsync(fd: int) -> None:
                nonlocal fsync_calls
                fsync_calls += 1
                real_fsync(fd)

            monkeypatch.setattr(os, "fsync", _counting_fsync)
            with pytest.raises(BlobHashMismatchError):
                await store.put_blob_batch(
                    _iter_bytes(encode_blob_batch([(wrong_hash, bad, False)]))
                )
            assert fsync_calls == 0

            # Invalid hash strings rejected before slicing h[:2].
            for invalid in ("../etc/passwd", "A" * 64, "short", ""):
                with pytest.raises(InvalidBlobHashError):
                    await store.get_blob_path(invalid)
                with pytest.raises(InvalidBlobHashError):
                    await store.find_missing_blobs([invalid])
        finally:
            await store.close()

    async def test_orphan_blob_quota_enforced_with_rollback(self, tmp_path: Path) -> None:
        store = _make_store(tmp_path, max_orphan_blob_bytes=100)
        try:
            d1 = b"a" * 60
            d2 = b"b" * 50
            await store.put_blob_batch(
                _iter_bytes(encode_blob_batch([(blake3_bytes(d1), d1, False)]))
            )
            with pytest.raises(BlobQuotaExceededError):
                await store.put_blob_batch(
                    _iter_bytes(encode_blob_batch([(blake3_bytes(d2), d2, False)]))
                )
            assert await store.find_missing_blobs([blake3_bytes(d2)]) == [blake3_bytes(d2)]
            assert list(store.blobs_dir.rglob("*.tmp")) == []
        finally:
            await store.close()

    async def test_empty_blake3_fk_safety_and_schema_constraints(self, tmp_path: Path) -> None:
        store = _make_store(tmp_path, retain_snapshots=1)
        try:
            # Build an .mca with an external (0x80) chunk and an inline 0-byte chunk.
            mca_bytes = _make_mca(
                {
                    0: (COMPRESSION_ZLIB | EXTERNAL_CHUNK_FLAG, b"", 100),
                    1: (COMPRESSION_UNCOMPRESSED, b"", 200),
                }
            )
            split = split_mca_chunks(mca_bytes)
            assert split.blobs == {}  # Both slots use EMPTY_BLAKE3!

            mca_spec = SnapshotFileSpec(
                path="world/region/r.0.0.mca",
                mode="anvil_mca",
                size_bytes=len(mca_bytes),
                blake3_hex=blake3_bytes(mca_bytes),
                chunks=[
                    SnapshotChunkSpec(
                        slot_idx=s.slot_idx,
                        compression_type=s.compression_type,
                        timestamp_sec=s.timestamp,
                        payload_size=s.payload_size,
                        blob_hash=s.blob_hash,
                    )
                    for s in split.occupied_slots
                ],
            )
            empty_mca_spec = SnapshotFileSpec(
                path="world/region/r.1.0.mca",
                mode="anvil_empty",
                size_bytes=0,
                blake3_hex=EMPTY_BLAKE3,
            )
            empty_file_spec = _whole_spec("world/empty.dat", b"")

            rev1 = await store.commit_snapshot(
                base_rev=0,
                host_epoch=1,
                host_id="host-a",
                files=[mca_spec, empty_mca_spec, empty_file_spec],
            )
            assert rev1.summary.rev == 1

            # Verify snapshot_files.blob_hash is NULL for empty/multi-chunk modes and FK holds.
            conn = sqlite3.connect(store.db_path)
            conn.execute("PRAGMA foreign_keys=ON")
            null_rows = conn.execute(
                "SELECT path, blob_hash FROM snapshot_files WHERE rev = 1"
            ).fetchall()
            assert all(bh is None for _, bh in null_rows)
            with pytest.raises(sqlite3.IntegrityError):
                conn.execute(
                    "INSERT INTO snapshot_chunks "
                    "(rev, path, slot_idx, compression_type, timestamp_sec, "
                    "payload_size, blob_hash) "
                    "VALUES (1, 'world/region/r.0.0.mca', 9, 2, 0, 1, ?)",
                    ("0" * 64,),
                )
            conn.close()

            # Commit rev 2 deleting rev 1 (retain_snapshots=1) and run GC: EMPTY_BLAKE3 survives!
            await store.commit_snapshot(
                base_rev=1,
                host_epoch=1,
                host_id="host-a",
                files=[],
                deleted=["world/region/r.0.0.mca", "world/region/r.1.0.mca", "world/empty.dat"],
            )
            gc_res = await store.gc_unreferenced_blobs(grace_seconds=0)
            assert EMPTY_BLAKE3 not in gc_res.hashes
            assert await store.find_missing_blobs([EMPTY_BLAKE3]) == []
        finally:
            await store.close()

    async def test_commit_cas_policy_casefold_diff_rollback_and_guard(
        self, tmp_path: Path
    ) -> None:
        store = _make_store(tmp_path, retain_snapshots=5, snapshot_cache_size=2)
        try:
            a1 = b"level-v1"
            a2 = b"level-v2-longer"
            b1 = b"player-data"
            c1 = b"server-props"
            batch = encode_blob_batch(
                [
                    (blake3_bytes(a1), a1, False),
                    (blake3_bytes(a2), a2, False),
                    (blake3_bytes(b1), b1, False),
                    (blake3_bytes(c1), c1, False),
                ]
            )
            await store.put_blob_batch(_iter_bytes(batch))

            # Policy rejects restricted/credential/meta paths on host commit.
            for forbidden in ("server.properties", "cert.pem", "meta/session.json", "session.lock"):
                with pytest.raises(SnapshotPolicyError):
                    await store.commit_snapshot(
                        base_rev=0,
                        host_epoch=1,
                        host_id="h1",
                        files=[_whole_spec(forbidden, c1)],
                    )
            with pytest.raises(SnapshotPolicyError):
                await store.commit_snapshot(
                    base_rev=0,
                    host_epoch=1,
                    host_id="h1",
                    files=[],
                    deleted=["server.jar"],
                )

            # bypass_host_policy allows server.properties (admin), still blocks cert.pem/meta.
            with pytest.raises(SnapshotPolicyError):
                await store.commit_snapshot(
                    base_rev=0,
                    host_epoch=1,
                    host_id="admin",
                    kind="admin",
                    files=[_whole_spec("cert.pem", c1)],
                    bypass_host_policy=True,
                )

            # Case-folded duplicates rejected within files, deleted, and overlap.
            with pytest.raises(SnapshotValidationError):
                await store.commit_snapshot(
                    base_rev=0,
                    host_epoch=1,
                    host_id="h1",
                    files=[_whole_spec("world/Foo.dat", a1), _whole_spec("world/foo.dat", b1)],
                )
            with pytest.raises(SnapshotValidationError):
                await store.commit_snapshot(
                    base_rev=0,
                    host_epoch=1,
                    host_id="h1",
                    files=[_whole_spec("world/Foo.dat", a1)],
                    deleted=["world/foo.dat"],
                )

            # Missing blob -> MissingBlobsError (422).
            missing_data = b"not-uploaded"
            with pytest.raises(MissingBlobsError) as exc_info:
                await store.commit_snapshot(
                    base_rev=0,
                    host_epoch=1,
                    host_id="h1",
                    files=[_whole_spec("world/missing.dat", missing_data)],
                )
            assert exc_info.value.missing == [blake3_bytes(missing_data)]

            # commit_guard invoked; raising aborts commit.
            guard_called = False

            async def _rejecting_guard(fn: Any) -> Any:
                nonlocal guard_called
                guard_called = True
                raise RuntimeError("epoch fenced")

            with pytest.raises(RuntimeError, match="epoch fenced"):
                await store.commit_snapshot(
                    base_rev=0,
                    host_epoch=1,
                    host_id="h1",
                    files=[_whole_spec("world/level.dat", a1)],
                    commit_guard=_rejecting_guard,
                )
            assert guard_called
            assert await store.head_rev() == 0

            # Commit rev 1.
            r1 = await store.commit_snapshot(
                base_rev=0,
                host_epoch=2,
                host_id="h1",
                files=[_whole_spec("world/level.dat", a1), _whole_spec("world/p.dat", b1)],
                raw_bytes_equivalent=100,
                uploaded_bytes=20,
            )
            assert r1.summary.rev == 1
            assert await store.max_epoch() == 2

            # Case-folded collision against inherited file rejected.
            with pytest.raises(SnapshotValidationError):
                await store.commit_snapshot(
                    base_rev=1,
                    host_epoch=2,
                    host_id="h1",
                    files=[_whole_spec("world/LEVEL.dat", a2)],
                )

            # Stale base_rev -> BaseRevMismatchError (409).
            with pytest.raises(BaseRevMismatchError) as brm:
                await store.commit_snapshot(
                    base_rev=0,
                    host_epoch=2,
                    host_id="h1",
                    files=[_whole_spec("world/level.dat", a2)],
                )
            assert (brm.value.base_rev, brm.value.head_rev) == (0, 1)

            # Commit rev 2 modifying level.dat and deleting p.dat.
            r2 = await store.commit_snapshot(
                base_rev=1,
                host_epoch=3,
                host_id="h2",
                files=[_whole_spec("world/level.dat", a2)],
                deleted=["world/p.dat"],
                raw_bytes_equivalent=100,
                uploaded_bytes=15,
            )
            assert r2.summary.rev == 2
            assert r2.summary.deleted_files == 1

            # Diff rev 1 -> rev 2.
            diff = await store.diff_snapshots(1, 2)
            assert diff.added == []
            assert [m.path for m in diff.modified] == ["world/level.dat"]
            assert diff.modified[0].old_size_bytes == len(a1)
            assert diff.modified[0].new_size_bytes == len(a2)
            assert diff.deleted == ["world/p.dat"]
            assert diff.estimated_delta_bytes == len(a2)

            # Non-destructive rollback to rev 1 creates rev 3 while keeping rev 1 & 2.
            r3 = await store.rollback_snapshot(1, actor="vps-admin", note="undo bad edit")
            assert r3.summary.rev == 3
            assert r3.summary.kind == "rollback"
            assert r3.summary.parent_rev == 2
            assert r3.summary.tree_digest == r1.summary.tree_digest
            assert [f.path for f in r3.files] == ["world/level.dat", "world/p.dat"]

            listing = await store.list_snapshots(limit=10)
            assert listing.head_rev == 3
            assert listing.total == 3
            assert [s.rev for s in listing.snapshots] == [3, 2, 1]

            # LRU cache hit & ETag formatting.
            det_latest, etag_latest = await store.get_snapshot()
            det_r3, etag_r3 = await store.get_snapshot(3)
            assert det_latest.summary.rev == 3
            assert etag_latest == etag_r3
            assert etag_latest.startswith('"3-') and etag_latest.endswith('"')

            with pytest.raises(SnapshotNotFoundError):
                await store.get_snapshot(99)

            stats = await store.get_stats()
            assert stats.head_rev == 3
            assert stats.total_snapshots == 3
            assert stats.bytes_saved == 200 - 35
            assert stats.dedup_ratio > 5.0
            assert stats.to_dict()["head_rev"] == 3
        finally:
            await store.close()

    async def test_gc_trash_grace_period_rollback_and_startup_cleanup(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        store = _make_store(tmp_path, retain_snapshots=1)
        try:
            orphan = b"orphan-payload"
            kept = b"kept-payload"
            h_orphan = blake3_bytes(orphan)
            h_kept = blake3_bytes(kept)
            await store.put_blob_batch(
                _iter_bytes(encode_blob_batch([(h_orphan, orphan, False), (h_kept, kept, False)]))
            )
            await store.commit_snapshot(
                base_rev=0,
                host_epoch=1,
                host_id="h1",
                files=[_whole_spec("world/kept.dat", kept)],
            )

            # Fresh orphan is protected by 60s grace period.
            fresh_gc = await store.gc_unreferenced_blobs(grace_seconds=60.0)
            assert fresh_gc.deleted_blobs == 0
            assert (await store.get_blob_path(h_orphan)).is_file()

            # Dry run reports without deleting.
            dry = await store.gc_unreferenced_blobs(grace_seconds=0.0, dry_run=True)
            assert dry.deleted_blobs == 1
            assert dry.reclaimed_bytes == len(orphan)
            assert dry.hashes == (h_orphan,)
            assert (await store.get_blob_path(h_orphan)).is_file()

            # Track os.replace moves into blobs/.trash/<hash>.<nonce>.
            moves: list[tuple[Path, Path]] = []
            real_replace = os.replace

            def _spy_replace(src: Any, dst: Any) -> None:
                moves.append((Path(src), Path(dst)))
                real_replace(src, dst)

            monkeypatch.setattr(os, "replace", _spy_replace)
            gc_done = await store.gc_unreferenced_blobs(grace_seconds=0.0)
            assert gc_done.deleted_blobs == 1
            assert gc_done.reclaimed_bytes == len(orphan)
            assert len(moves) == 1
            assert moves[0][1].parent.name == ".trash"
            assert moves[0][1].name.startswith(f"{h_orphan}.")
            assert not moves[0][1].exists()  # Unlinked after lock release
            assert (await store.get_blob_path(h_kept)).is_file()
            with pytest.raises(BlobNotFoundError):
                await store.get_blob_path(h_orphan)

            # Leftover files inside blobs/.trash/ are cleaned up on open().
            leftover = store.blobs_dir / ".trash" / "stale.deadbeef"
            leftover.parent.mkdir(parents=True, exist_ok=True)
            leftover.write_bytes(b"leftover")
            await store.close()
            await store.open()
            assert not leftover.exists()
        finally:
            await store.close()

    async def test_gc_pinned_rev_and_cold_archive_streaming_integrity(
        self, tmp_path: Path
    ) -> None:
        store = _make_store(tmp_path, retain_snapshots=1)
        try:
            # Create real Anvil .mca + fixed_4k + whole + anvil_empty in rev 1.
            chunk_payload = zlib.compress(b"nbt-chunk-data-" * 300)
            mca_bytes = _make_mca(
                {
                    5: (COMPRESSION_ZLIB, chunk_payload, 1_700_000_001),
                    12: (COMPRESSION_UNCOMPRESSED, b"raw-chunk" * 20, 1_700_000_002),
                }
            )
            mca_split = split_mca_chunks(mca_bytes)
            big_blob = (b"fixed-block-repeat-" * 400) + (b"tail-unique" * 100)
            fixed_split = split_fixed_blocks(big_blob, block_size=4096)
            level_bytes = b"level-nbt-v1"
            secret_like = b"server-props-content"

            all_blobs: dict[str, bytes] = {
                **mca_split.blobs,
                **fixed_split.blobs,
                blake3_bytes(level_bytes): level_bytes,
                blake3_bytes(secret_like): secret_like,
            }
            await store.put_blob_batch(
                _iter_bytes(encode_blob_batch([(h, b, False) for h, b in all_blobs.items()]))
            )

            mca_spec = SnapshotFileSpec(
                path="world/region/r.0.0.mca",
                mode="anvil_mca",
                size_bytes=mca_split.compacted_size,
                blake3_hex=blake3_bytes(mca_bytes),
                chunks=[
                    SnapshotChunkSpec(
                        slot_idx=s.slot_idx,
                        compression_type=s.compression_type,
                        timestamp_sec=s.timestamp,
                        payload_size=s.payload_size,
                        blob_hash=s.blob_hash,
                    )
                    for s in mca_split.occupied_slots
                ],
            )
            fixed_spec = SnapshotFileSpec(
                path="world/data/big.dat",
                mode="fixed_4k",
                size_bytes=fixed_split.total_size,
                blake3_hex=fixed_split.blake3_hex,
                chunks=[
                    SnapshotChunkSpec(
                        slot_idx=idx,
                        payload_size=len(fixed_split.blobs[bh]),
                        blob_hash=bh,
                    )
                    for idx, bh in enumerate(fixed_split.block_hashes)
                ],
            )
            empty_spec = SnapshotFileSpec(
                path="world/region/r.0.1.mca",
                mode="anvil_empty",
                size_bytes=0,
                blake3_hex=EMPTY_BLAKE3,
            )

            await store.commit_snapshot(
                base_rev=0,
                host_epoch=1,
                host_id="host-a",
                kind="admin",
                bypass_host_policy=True,
                files=[
                    _whole_spec("world/level.dat", level_bytes),
                    _whole_spec("server.properties", secret_like),
                    mca_spec,
                    fixed_spec,
                    empty_spec,
                ],
            )

            # Tighten policy with an extra credential pattern to prove archive filters it out.
            store.policy = SyncPolicy(
                host_credentials=(*store.policy.host_credentials, "server.properties")
            )

            # Start streaming rev 1 cold archive -> rev 1 is pinned mid-stream!
            gen = store.stream_cold_archive(1, chunk_size=1024)
            first_chunk = await anext(gen)
            assert (await store.get_stats()).pinned_revs == (1,)

            # Commit rev 2 & 3 (retain_snapshots=1) and run GC while rev 1 is pinned.
            v2 = b"level-nbt-v2"
            await store.put_blob_batch(
                _iter_bytes(encode_blob_batch([(blake3_bytes(v2), v2, False)]))
            )
            await store.commit_snapshot(
                base_rev=1,
                host_epoch=1,
                host_id="host-a",
                files=[_whole_spec("world/level.dat", v2)],
                deleted=["world/region/r.0.0.mca", "world/data/big.dat", "world/region/r.0.1.mca"],
            )
            gc_while_pinned = await store.gc_unreferenced_blobs(grace_seconds=0.0)
            assert gc_while_pinned.deleted_blobs == 0

            # Finish reading archive and verify every entry inside the zstd tar.
            rest = [c async for c in gen]
            assert (await store.get_stats()).pinned_revs == ()
            compressed_stream = first_chunk + b"".join(rest)
            with zstandard.ZstdDecompressor().stream_reader(io.BytesIO(compressed_stream)) as rdr:
                raw_tar = rdr.read()
            extracted: dict[str, bytes] = {}
            with tarfile.open(fileobj=io.BytesIO(raw_tar), mode="r:") as tf:
                for member in tf.getmembers():
                    assert member.isreg()
                    assert not member.issym() and not member.islnk()
                    fp = tf.extractfile(member)
                    assert fp is not None
                    extracted[member.name] = fp.read()

            assert "server.properties" not in extracted  # filtered by should_include_in_manifest
            assert extracted["world/level.dat"] == level_bytes
            assert extracted["world/region/r.0.0.mca"] == mca_bytes
            assert extracted["world/data/big.dat"] == big_blob
            assert extracted["world/region/r.0.1.mca"] == b""

            # Now rev 1 is unpinned -> GC prunes rev 1 and reclaims its exclusive blobs.
            gc_after = await store.gc_unreferenced_blobs(grace_seconds=0.0)
            assert gc_after.deleted_blobs > 0
            with pytest.raises(SnapshotNotFoundError):
                await store.get_snapshot(1)
        finally:
            await store.close()

    async def test_materialize_to_world_dir_incremental_and_preserves_protected(
        self, tmp_path: Path
    ) -> None:
        store = _make_store(tmp_path)
        world_dir = tmp_path / "world_dir"
        world_store = WorldStore(world_dir)
        try:
            # Seed protected files that materialize MUST preserve.
            (world_dir / "libraries").mkdir(parents=True)
            (world_dir / "meta").mkdir(parents=True)
            (world_dir / "world").mkdir(parents=True)
            (world_dir / "server.properties").write_bytes(b"motd=keep")
            (world_dir / "server.jar").write_bytes(b"jar-keep")
            (world_dir / "cert.pem").write_bytes(b"cert-keep")
            (world_dir / ".env").write_bytes(b"SECRET=keep")
            (world_dir / "libraries" / "dep.bin").write_bytes(b"readonly-keep")
            (world_dir / "session.lock").write_bytes(b"ignored-keep")
            (world_dir / "meta" / "session.json").write_bytes(b"{}")
            (world_dir / "world" / "stale_normal.dat").write_bytes(b"remove-me")

            lvl = b"fresh-level"
            chunk_p = zlib.compress(b"chunk-content" * 50)
            mca = _make_mca({0: (COMPRESSION_ZLIB, chunk_p, 42)})
            split = split_mca_chunks(mca)
            blobs = {blake3_bytes(lvl): lvl, **split.blobs}
            await store.put_blob_batch(
                _iter_bytes(encode_blob_batch([(h, b, False) for h, b in blobs.items()]))
            )
            await store.commit_snapshot(
                base_rev=0,
                host_epoch=1,
                host_id="h1",
                files=[
                    _whole_spec("world/level.dat", lvl),
                    SnapshotFileSpec(
                        path="world/region/r.0.0.mca",
                        mode="anvil_mca",
                        size_bytes=split.compacted_size,
                        blake3_hex=blake3_bytes(mca),
                        chunks=[
                            SnapshotChunkSpec(
                                slot_idx=s.slot_idx,
                                compression_type=s.compression_type,
                                timestamp_sec=s.timestamp,
                                payload_size=s.payload_size,
                                blob_hash=s.blob_hash,
                            )
                            for s in split.occupied_slots
                        ],
                    ),
                ],
            )

            res1 = await store.materialize_to_world_dir(1, world_store)
            assert res1.written_files == 2
            assert res1.skipped_files == 0
            assert res1.deleted_files == 1
            assert (world_dir / "world" / "level.dat").read_bytes() == lvl
            assert (world_dir / "world" / "region" / "r.0.0.mca").read_bytes() == mca
            assert not (world_dir / "world" / "stale_normal.dat").exists()

            # Protected files intact.
            assert (world_dir / "server.properties").read_bytes() == b"motd=keep"
            assert (world_dir / "server.jar").read_bytes() == b"jar-keep"
            assert (world_dir / "cert.pem").read_bytes() == b"cert-keep"
            assert (world_dir / ".env").read_bytes() == b"SECRET=keep"
            assert (world_dir / "libraries" / "dep.bin").read_bytes() == b"readonly-keep"
            assert (world_dir / "session.lock").read_bytes() == b"ignored-keep"
            assert (world_dir / "meta" / "session.json").read_bytes() == b"{}"

            # stat_cache populated directly!
            st_lvl = (world_dir / "world" / "level.dat").stat()
            assert (
                world_store.stat_cache.get("world/level.dat", st_lvl.st_mtime_ns, st_lvl.st_size)
                == sha256_bytes(lvl)
            )

            # Second materialize is dirty-only (0 writes, 2 skips).
            res2 = await store.materialize_to_world_dir(1, world_store)
            assert res2.written_files == 0
            assert res2.skipped_files == 2
            assert res2.deleted_files == 0

            # Symlink target rejected cleanly.
            (world_dir / "world" / "level.dat").unlink()
            (world_dir / "world" / "level.dat").symlink_to(world_dir / "cert.pem")
            with pytest.raises(PathTraversalError):
                await store.materialize_to_world_dir(1, world_store)
        finally:
            await store.close()


# ---------------------------------------------------------------------------
# WorldStore Phase 1 speedup tests
# ---------------------------------------------------------------------------


class TestWorldStoreSpeedups:
    async def test_verify_sha256_before_fsync_and_populate_stat_cache(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        store = WorldStore(tmp_path / "world")
        fsync_calls = 0
        real_fsync = os.fsync

        def _spy_fsync(fd: int) -> None:
            nonlocal fsync_calls
            fsync_calls += 1
            real_fsync(fd)

        monkeypatch.setattr(os, "fsync", _spy_fsync)

        bad_payload = b"actual-bytes"
        with pytest.raises(IntegrityMismatchError):
            await store.save_stream(
                "world/level.dat",
                sha256_bytes(b"wrong-bytes"),
                _iter_bytes(bad_payload),
            )
        assert fsync_calls == 0

        good_payload = b"valid-world-bytes"
        good_hash = sha256_bytes(good_payload)
        target = await store.save_stream(
            "world/level.dat",
            good_hash,
            _iter_bytes(good_payload),
        )
        assert fsync_calls == 1
        st = target.stat()
        assert store.stat_cache.get("world/level.dat", st.st_mtime_ns, st.st_size) == good_hash

    async def test_256k_write_buffering_coalesces_small_chunks(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from peerhost.server import world_store as mod

        write_calls = 0
        real_write = mod._write_and_hash

        def _spy_write(handle: Any, hasher: Any, data: bytes) -> None:
            nonlocal write_calls
            write_calls += 1
            real_write(handle, hasher, data)

        monkeypatch.setattr(mod, "_write_and_hash", _spy_write)
        store = WorldStore(tmp_path / "world")
        payload = b"x" * (640 * 1024)  # 640 KiB sent in 160 × 4 KiB chunks -> 3 buffered writes
        await store.save_stream(
            "world/region/r.0.0.mca",
            sha256_bytes(payload),
            _iter_bytes(payload, chunk_size=4096),
        )
        assert write_calls == 3

    async def test_manifest_etag_cache_and_out_of_band_detection(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        world_dir = tmp_path / "world"
        world_dir.mkdir()
        store = WorldStore(world_dir)

        rebuild_calls = 0
        real_rebuild = store._build_manifest_sync

        def _spy_rebuild(*args: Any, **kwargs: Any) -> Any:
            nonlocal rebuild_calls
            rebuild_calls += 1
            return real_rebuild(*args, **kwargs)

        monkeypatch.setattr(store, "_build_manifest_sync", _spy_rebuild)

        f1 = world_dir / "level.dat"
        f1.write_bytes(b"v1")

        m1, e1 = await store.build_manifest_with_etag()
        m2, e2 = await store.build_manifest_with_etag()
        assert m1 == m2 and e1 == e2
        assert e1.startswith('"') and e1.endswith('"')
        assert rebuild_calls == 1  # Served from cache!

        # Out-of-band file write detected immediately (Amendment #18).
        (world_dir / "extra.dat").write_bytes(b"hello")
        m3, e3 = await store.build_manifest_with_etag()
        assert rebuild_calls == 2
        assert e3 != e1
        assert [entry.path for entry in m3.files] == ["extra.dat", "level.dat"]

        # Out-of-band content edit with explicit mtime bump detected.
        f1.write_bytes(b"v2-updated")
        st = f1.stat()
        os.utime(f1, ns=(st.st_atime_ns, st.st_mtime_ns + 1_000_000))
        m4, e4 = await store.build_manifest_with_etag()
        assert rebuild_calls == 3
        assert e4 != e3
        assert next(x.hash for x in m4.files if x.path == "level.dat") == sha256_bytes(
            b"v2-updated"
        )

        # Out-of-band symlink replacement detected & hidden from manifest.
        outside = tmp_path / "secret.txt"
        outside.write_bytes(b"outside")
        (world_dir / "extra.dat").unlink()
        (world_dir / "extra.dat").symlink_to(outside)
        m5, e5 = await store.build_manifest_with_etag()
        assert e5 != e4
        assert [entry.path for entry in m5.files] == ["level.dat"]

        # Explicit invalidation forces rebuild.
        store.invalidate_manifest_cache()
        await store.build_manifest_with_etag()
        assert rebuild_calls == 5

    async def test_delete_file_policy_symlinks_and_commit_guard(self, tmp_path: Path) -> None:
        world_dir = tmp_path / "world"
        (world_dir / "sub").mkdir(parents=True)
        store = WorldStore(world_dir)

        data = b"deletable"
        await store.save_stream("sub/item.dat", sha256_bytes(data), _iter_bytes(data))
        assert len(store.stat_cache) == 1

        guard_runs = 0

        async def _guard(fn: Any) -> Any:
            nonlocal guard_runs
            guard_runs += 1
            return fn()

        assert await store.delete_file("sub/item.dat", commit_guard=_guard) is True
        assert guard_runs == 1
        assert not (world_dir / "sub" / "item.dat").exists()
        assert len(store.stat_cache) == 0
        assert await store.delete_file("sub/item.dat") is False

        # Policy blocks restricted/readonly/ignored/credentials/meta.
        for protected in (
            "server.properties",
            "server.jar",
            "libraries/a.jar",
            "session.lock",
            "cert.pem",
            "meta/session.json",
        ):
            with pytest.raises(PolicyViolationError):
                await store.delete_file(protected)

        # Directory & traversal rejected.
        with pytest.raises(InvalidWorldPathError):
            await store.delete_file("sub")
        with pytest.raises(InvalidWorldPathError):
            await store.delete_file("../escape.dat")

        # Escaping symlink -> InvalidWorldPathError; in-tree symlink -> PolicyViolationError.
        outside = tmp_path / "out.dat"
        outside.write_bytes(b"keep")
        (world_dir / "link.dat").symlink_to(outside)
        with pytest.raises(InvalidWorldPathError):
            await store.delete_file("link.dat")
        assert outside.exists()

        (world_dir / "real.dat").write_bytes(b"keep-inside")
        (world_dir / "in_tree_link.dat").symlink_to(world_dir / "real.dat")
        with pytest.raises(PolicyViolationError):
            await store.delete_file("in_tree_link.dat")
        assert (world_dir / "real.dat").exists()

    async def test_open_download_handle_toctou_free_and_inflight_quota(
        self, tmp_path: Path
    ) -> None:
        world_dir = tmp_path / "world"
        world_dir.mkdir()
        store = WorldStore(world_dir, max_world_bytes=100)

        payload = b"hello-fd"
        await store.save_stream("a.dat", sha256_bytes(payload), _iter_bytes(payload))
        fd, size = await store.open_download_handle("a.dat")
        with os.fdopen(fd, "rb") as fh:
            assert size == len(payload)
            assert fh.read() == payload

        with pytest.raises(WorldFileNotFoundError):
            await store.open_download_handle("missing.dat")

        (world_dir / "dir").mkdir()
        with pytest.raises(WorldFileNotFoundError):
            await store.open_download_handle("dir")

        (world_dir / "cert.pem").write_bytes(b"secret")
        with pytest.raises(PolicyViolationError):
            await store.open_download_handle("cert.pem")

        (world_dir / "sym.dat").symlink_to(world_dir / "a.dat")
        with pytest.raises(PolicyViolationError):
            await store.open_download_handle("sym.dat")

        # Concurrent streaming uploads compete against max_world_bytes via _inflight_bytes.
        started = asyncio.Event()
        release = asyncio.Event()

        async def _slow_stream() -> AsyncIterator[bytes]:
            yield b"1" * 60
            started.set()
            await release.wait()
            yield b"1" * 10

        slow_task = asyncio.create_task(
            store.save_stream("slow.dat", sha256_bytes(b"1" * 70), _slow_stream())
        )
        await started.wait()
        assert store.inflight_bytes == 60
        try:
            with pytest.raises(StorageQuotaExceededError):
                await store.save_stream(
                    "second.dat",
                    sha256_bytes(b"2" * 50),
                    _iter_bytes(b"2" * 50),
                )
        finally:
            release.set()
            await slow_task

        assert store.inflight_bytes == 0


class TestSnapshotStoreEdgeCases:
    async def test_anvil_diff_chunk_level_delta_and_repeated_fixed_refcounts(
        self, tmp_path: Path
    ) -> None:
        store = _make_store(tmp_path, retain_snapshots=1, checkpoint_interval=2)
        try:
            c0 = zlib.compress(b"unchanged-chunk-" * 40)
            c1_v1 = zlib.compress(b"changed-v1-" * 40)
            c1_v2 = zlib.compress(b"changed-v2-extra-" * 40)
            mca1 = _make_mca({0: (COMPRESSION_ZLIB, c0, 10), 1: (COMPRESSION_ZLIB, c1_v1, 10)})
            mca2 = _make_mca({0: (COMPRESSION_ZLIB, c0, 10), 1: (COMPRESSION_ZLIB, c1_v2, 20)})
            s1 = split_mca_chunks(mca1)
            s2 = split_mca_chunks(mca2)

            # 3 identical 4 KiB blocks -> single blob with ref_count == 3.
            repeated_data = (b"R" * 4096) * 3
            fsplit = split_fixed_blocks(repeated_data, block_size=4096)
            rep_hash = fsplit.block_hashes[0]

            all_blobs = {**s1.blobs, **s2.blobs, **fsplit.blobs}
            await store.put_blob_batch(
                _iter_bytes(encode_blob_batch([(h, b, False) for h, b in all_blobs.items()]))
            )

            await store.commit_snapshot(
                base_rev=0,
                host_epoch=1,
                host_id="h1",
                files=[
                    SnapshotFileSpec(
                        path="world/region/r.0.0.mca",
                        mode="anvil_mca",
                        size_bytes=s1.compacted_size,
                        blake3_hex=blake3_bytes(mca1),
                        chunks=[
                            SnapshotChunkSpec(
                                slot_idx=s.slot_idx,
                                compression_type=s.compression_type,
                                timestamp_sec=s.timestamp,
                                payload_size=s.payload_size,
                                blob_hash=s.blob_hash,
                            )
                            for s in s1.occupied_slots
                        ],
                    ),
                    SnapshotFileSpec(
                        path="world/data/rep.bin",
                        mode="fixed_4k",
                        size_bytes=fsplit.total_size,
                        blake3_hex=fsplit.blake3_hex,
                        chunks=[
                            SnapshotChunkSpec(slot_idx=i, payload_size=4096, blob_hash=bh)
                            for i, bh in enumerate(fsplit.block_hashes)
                        ],
                    ),
                ],
            )
            conn = sqlite3.connect(store.db_path)
            rc = conn.execute("SELECT ref_count FROM blobs WHERE hash = ?", (rep_hash,)).fetchone()
            conn.close()
            assert rc is not None and int(rc[0]) == 3

            # Pin rev 1 so we can diff 1 -> 2 before pruning rev 1.
            with store.pin_rev(1):
                await store.commit_snapshot(
                    base_rev=1,
                    host_epoch=1,
                    host_id="h1",
                    files=[
                        SnapshotFileSpec(
                            path="world/region/r.0.0.mca",
                            mode="anvil_mca",
                            size_bytes=s2.compacted_size,
                            blake3_hex=blake3_bytes(mca2),
                            chunks=[
                                SnapshotChunkSpec(
                                    slot_idx=s.slot_idx,
                                    compression_type=s.compression_type,
                                    timestamp_sec=s.timestamp,
                                    payload_size=s.payload_size,
                                    blob_hash=s.blob_hash,
                                )
                                for s in s2.occupied_slots
                            ],
                        )
                    ],
                    deleted=["world/data/rep.bin"],
                )
                diff = await store.diff_snapshots(1, 2)
                assert diff.deleted == ["world/data/rep.bin"]
                assert len(diff.modified) == 1
                assert diff.modified[0].changed_chunks == 1
                assert diff.modified[0].delta_bytes == len(c1_v2)

            # Unpinned: GC prunes rev 1, drops rep_hash ref_count 3 -> 0, and reclaims it + c1_v1.
            gc_res = await store.gc_unreferenced_blobs(grace_seconds=0.0)
            assert set(gc_res.hashes) == {rep_hash, blake3_bytes(c1_v1)}
        finally:
            await store.close()

    async def test_cold_archive_early_close_unpins_rev_and_symlink_shard_rejected(
        self, tmp_path: Path
    ) -> None:
        store = _make_store(tmp_path)
        try:
            payload = b"stream-data-" * 300
            h = blake3_bytes(payload)
            await store.put_blob_batch(_iter_bytes(encode_blob_batch([(h, payload, False)])))
            await store.commit_snapshot(
                base_rev=0,
                host_epoch=1,
                host_id="h1",
                files=[_whole_spec("world/a.dat", payload)],
            )

            gen = store.stream_cold_archive(1, chunk_size=1024)
            _ = await anext(gen)
            assert (await store.get_stats()).pinned_revs == (1,)
            await gen.aclose()
            assert (await store.get_stats()).pinned_revs == ()

            # Replace shard with a symlink -> rejected cleanly.
            shard = await store.get_blob_path(h)
            outside = tmp_path / "outside.bin"
            outside.write_bytes(b"evil")
            shard.unlink()
            shard.symlink_to(outside)
            with pytest.raises(InvalidBlobHashError):
                await store.get_blob_path(h)
            with pytest.raises(InvalidBlobHashError):
                await store.open_blob_handle(h)
        finally:
            await store.close()

    async def test_gc_restores_trashed_file_on_sqlite_failure(
        self, tmp_path: Path
    ) -> None:
        store = _make_store(tmp_path)
        try:
            orphan = b"must-restore-me"
            h_orphan = blake3_bytes(orphan)
            await store.put_blob_batch(
                _iter_bytes(encode_blob_batch([(h_orphan, orphan, False)]))
            )
            shard = await store.get_blob_path(h_orphan)
            assert shard.is_file()

            # Install a trigger that aborts DELETE on blobs to verify rollback restores shard.
            conn = sqlite3.connect(store.db_path)
            conn.execute(
                "CREATE TRIGGER fail_blob_delete BEFORE DELETE ON blobs "
                "BEGIN SELECT RAISE(ABORT, 'simulated db failure'); END;"
            )
            conn.commit()
            conn.close()

            with pytest.raises(sqlite3.IntegrityError, match="simulated db failure"):
                await store.gc_unreferenced_blobs(grace_seconds=0.0)

            # Original shard file MUST be restored from blobs/.trash/!
            assert shard.is_file()
            assert shard.read_bytes() == orphan
            assert list((store.blobs_dir / ".trash").iterdir()) == []
        finally:
            await store.close()


class TestWave7SnapshotAndWorldHardening:
    async def test_phb1_raw_fallback_and_pre_header_bounds_check(self, tmp_path: Path) -> None:
        incompressible = os.urandom(32 * 1024)
        h_rand = blake3_bytes(incompressible)
        # Set max_blob_bytes == len(incompressible) so any zstd expansion would exceed it.
        store = _make_store(tmp_path, max_blob_bytes=len(incompressible))
        try:
            encoded = encode_blob_batch([(h_rand, incompressible, True)])
            f_flag, f_hash, f_len = _FRAME_HDR.unpack_from(encoded, 8)
            assert (f_flag, f_hash.hex(), f_len) == (BLOB_FLAG_RAW, h_rand, len(incompressible))

            await store.put_blob_batch(_iter_bytes(encoded))

            # iter_blobs_batch falls back to BLOB_FLAG_RAW for incompressible blobs.
            fetched = b"".join(
                [
                    chunk
                    async for chunk in store.iter_blobs_batch([h_rand], zstd_hashes=[h_rand])
                ]
            )
            flag_out, hash_out, len_out = _FRAME_HDR.unpack_from(fetched, 8)
            assert (flag_out, hash_out.hex(), len_out) == (
                BLOB_FLAG_RAW,
                h_rand,
                len(incompressible),
            )
            assert fetched[8 + _FRAME_HDR.size :] == incompressible

            # Oversized fetch MUST fail BEFORE yielding header (both raw and zstd_hashes).
            with pytest.raises(BlobTooLargeError):
                async for _ in store.iter_blobs_batch([h_rand], max_response_bytes=1024):
                    pytest.fail("Raw oversized fetch must fail before yielding header")
            with pytest.raises(BlobTooLargeError):
                async for _ in store.iter_blobs_batch(
                    [h_rand], zstd_hashes=[h_rand], max_response_bytes=1024
                ):
                    pytest.fail("Zstd oversized fetch must fail before yielding header")
        finally:
            await store.close()

    async def test_put_blob_batch_aggregate_ratio_timeout_inflight_and_tmp_sweep(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import peerhost.server.snapshot_store as ss_mod

        store = _make_store(
            tmp_path,
            max_orphan_blob_bytes=4096,
            blob_batch_chunk_timeout_seconds=0.05,
            max_concurrent_blob_batches=2,
        )
        # Startup open_sync sweeps leftover blobs/<xx>/.ph-*.tmp files only.
        shard_dir = store.blobs_dir / "ab"
        shard_dir.mkdir(parents=True)
        stale_tmp = shard_dir / ".ph-crash-leftover.tmp"
        stale_tmp.write_bytes(b"stale")
        valid_file = shard_dir / ("ab" * 32)
        valid_file.write_bytes(b"keep")
        outside = tmp_path / "outside.tmp"
        outside.write_bytes(b"outside")
        symlink_tmp = shard_dir / ".ph-symlink.tmp"
        symlink_tmp.symlink_to(outside)
        try:
            store.open_sync()
            assert not stale_tmp.exists()
            assert valid_file.exists()
            assert symlink_tmp.is_symlink()
            assert outside.exists()

            # Aggregate batch ratio blocks many sub-64KiB zero blobs bypassing per-blob floor.
            store._max_orphan_blob_bytes = 2 * 1024 * 1024
            cctx = zstandard.ZstdCompressor(level=3)
            parts = [_BATCH_HDR.pack(BLOB_BATCH_MAGIC, BLOB_BATCH_VERSION, 0, 0)]
            for idx in range(8):
                raw_zero = bytes([idx]) + (b"\x00" * 60_000)
                wire = cctx.compress(raw_zero)
                parts.append(
                    _FRAME_HDR.pack(
                        BLOB_FLAG_ZSTD, bytes.fromhex(blake3_bytes(raw_zero)), len(wire)
                    )
                    + wire
                )
            with pytest.raises(BlobFormatError, match="aggregate expansion"):
                await store.put_blob_batch(_iter_bytes(b"".join(parts)))
            store._max_orphan_blob_bytes = 4096

            # Per-chunk idle timeout rejects stalled streams cleanly.
            async def _stalled_stream() -> AsyncIterator[bytes]:
                yield _BATCH_HDR.pack(BLOB_BATCH_MAGIC, BLOB_BATCH_VERSION, 0, 0)
                await asyncio.sleep(0.25)
                yield b""

            with pytest.raises(BlobFormatError, match="timed out"):
                await store.put_blob_batch(_stalled_stream())

            # In-flight orphan reservation rejects oversized blob BEFORE writing temp files.
            writes_called = 0
            orig_write = ss_mod._write_verified_temp_blob

            def _counting_write(target: Path, data: bytes) -> Path:
                nonlocal writes_called
                writes_called += 1
                return orig_write(target, data)

            monkeypatch.setattr(ss_mod, "_write_verified_temp_blob", _counting_write)
            too_big = os.urandom(5000)
            with pytest.raises(BlobQuotaExceededError):
                await store.put_blob_batch(
                    _iter_bytes(encode_blob_batch([(blake3_bytes(too_big), too_big, False)]))
                )
            assert writes_called == 0
            assert store.inflight_orphan_bytes == 0

            # Concurrent in-flight staging enforces combined orphan reservation before commit.
            first_staged = asyncio.Event()
            release_first = asyncio.Event()
            blob1 = os.urandom(3000)
            blob2 = os.urandom(2000)
            frame1 = encode_blob_batch([(blake3_bytes(blob1), blob1, False)])
            frame2 = encode_blob_batch([(blake3_bytes(blob2), blob2, False)])

            async def _hold_after_first() -> AsyncIterator[bytes]:
                yield frame1
                # Wait briefly so put_blob_batch stages frame1 before EOF.
                while store.inflight_orphan_bytes < 3000:
                    await asyncio.sleep(0.005)
                first_staged.set()
                await release_first.wait()

            store._blob_batch_chunk_timeout_seconds = 5.0
            task1 = asyncio.create_task(store.put_blob_batch(_hold_after_first()))
            await first_staged.wait()
            try:
                with pytest.raises(BlobQuotaExceededError):
                    await store.put_blob_batch(_iter_bytes(frame2))
            finally:
                release_first.set()
            await task1
            assert store.inflight_orphan_bytes == 0
        finally:
            await store.close()

    async def test_world_and_snapshot_store_update_limits_and_aliasing_quota(
        self, tmp_path: Path
    ) -> None:
        from peerhost.server.world_store import PayloadTooLargeError

        world_store = WorldStore(
            tmp_path / "world",
            max_upload_bytes=1024,
            max_world_bytes=4096,
            max_world_files=10,
        )
        world_store.update_limits(max_upload_bytes=16)
        assert world_store.max_upload_bytes == 16
        assert world_store.max_world_bytes == 4096
        assert world_store.max_world_files == 10

        payload = b"x" * 32
        with pytest.raises(PayloadTooLargeError):
            await world_store.save_stream(
                "world/a.bin", sha256_bytes(payload), _iter_bytes(payload)
            )
        world_store.update_limits(max_upload_bytes=1024, max_world_bytes=None, max_world_files=1)
        assert world_store.max_world_bytes is None
        assert world_store.max_world_files == 1
        with pytest.raises(ValueError):
            world_store.update_limits(max_upload_bytes=0)

        # SnapshotStore max_world_bytes & max_world_files (incl. blob-aliasing amplification).
        store = _make_store(tmp_path, max_world_bytes=100, max_world_files=3)
        try:
            shared = b"S" * 40
            h_shared = blake3_bytes(shared)
            await store.put_blob_batch(_iter_bytes(encode_blob_batch([(h_shared, shared, False)])))

            # 3 files aliasing one 40-byte blob = 120 bytes > 100 byte max_world_bytes!
            with pytest.raises(BlobQuotaExceededError, match="max_world_bytes"):
                store.commit_snapshot_sync(
                    base_rev=0,
                    host_epoch=1,
                    host_id="h1",
                    files=[
                        _whole_spec("world/a.bin", shared),
                        _whole_spec("world/b.bin", shared),
                        _whole_spec("world/c.bin", shared),
                    ],
                )

            # Raise byte limit via update_limits; 4 files hits max_world_files=3.
            store.update_limits(max_world_bytes=1000)
            assert store.max_world_bytes == 1000
            assert store.max_world_files == 3
            with pytest.raises(BlobQuotaExceededError, match="max_world_files"):
                store.commit_snapshot_sync(
                    base_rev=0,
                    host_epoch=1,
                    host_id="h1",
                    files=[
                        _whole_spec(f"world/f{i}.bin", shared)
                        for i in range(4)
                    ],
                )

            # Commit 2 files (80 bytes), then verify both file and byte quotas on materialize.
            store.commit_snapshot_sync(
                base_rev=0,
                host_epoch=1,
                host_id="h1",
                files=[
                    _whole_spec("world/f0.bin", shared),
                    _whole_spec("world/f1.bin", shared),
                ],
            )
            store.update_limits(max_world_bytes=50, max_world_files=None)
            assert store.max_world_files is None
            with pytest.raises(BlobQuotaExceededError, match="max_world_files"):
                await store.materialize_to_world_dir(1, world_store)
            world_store.update_limits(max_world_files=None)
            with pytest.raises(BlobQuotaExceededError, match="max_world_bytes"):
                await store.materialize_to_world_dir(1, world_store)
        finally:
            await store.close()

    async def test_sec07_anvil_mca_and_fixed_4k_spec_validation(self, tmp_path: Path) -> None:
        from peerhost.shared.anvil import MAX_INLINE_PAYLOAD_BYTES

        store = _make_store(tmp_path, max_file_assembly_bytes=16_384)
        dummy_hash = blake3_bytes(b"dummy")

        # anvil_mca payload_size > MAX_INLINE_PAYLOAD_BYTES rejected.
        with pytest.raises(SnapshotValidationError, match="MAX_INLINE|maximum inline"):
            store._validate_and_normalize_file_spec(
                SnapshotFileSpec(
                    path="world/region/r.0.0.mca",
                    mode="anvil_mca",
                    size_bytes=16_384,
                    blake3_hex=dummy_hash,
                    chunks=[
                        SnapshotChunkSpec(
                            slot_idx=0,
                            compression_type=COMPRESSION_ZLIB,
                            timestamp_sec=1,
                            payload_size=MAX_INLINE_PAYLOAD_BYTES + 1,
                            blob_hash=dummy_hash,
                        )
                    ],
                ),
                bypass_host_policy=False,
            )

        # anvil_mca compacted size exceeding max_file_assembly_bytes (16,384) rejected.
        with pytest.raises(SnapshotValidationError, match="compacted size"):
            store._validate_and_normalize_file_spec(
                SnapshotFileSpec(
                    path="world/region/r.0.0.mca",
                    mode="anvil_mca",
                    size_bytes=16_384,
                    blake3_hex=dummy_hash,
                    chunks=[
                        SnapshotChunkSpec(
                            slot_idx=i,
                            compression_type=COMPRESSION_ZLIB,
                            timestamp_sec=1,
                            payload_size=100,
                            blob_hash=dummy_hash,
                        )
                        for i in range(3)  # 8192 + 3*4096 = 20480 > 16384
                    ],
                ),
                bypass_host_policy=False,
            )

        # anvil_mca unaligned size_bytes rejected.
        with pytest.raises(SnapshotValidationError, match="multiple of 4096"):
            store._validate_and_normalize_file_spec(
                SnapshotFileSpec(
                    path="world/region/r.0.0.mca",
                    mode="anvil_mca",
                    size_bytes=10_000,
                    blake3_hex=dummy_hash,
                    chunks=[],
                ),
                bypass_host_policy=False,
            )

        # anvil_mca size_bytes smaller than minimum unpadded size rejected.
        with pytest.raises(SnapshotValidationError, match="between"):
            store._validate_and_normalize_file_spec(
                SnapshotFileSpec(
                    path="world/region/r.0.0.mca",
                    mode="anvil_mca",
                    size_bytes=8192,
                    blake3_hex=dummy_hash,
                    chunks=[
                        SnapshotChunkSpec(
                            slot_idx=0,
                            compression_type=COMPRESSION_ZLIB,
                            timestamp_sec=1,
                            payload_size=10,
                            blob_hash=dummy_hash,
                        )
                    ],
                ),
                bypass_host_policy=False,
            )

        # BUG-V3-15: Real Paper unpadded anvil_mca size_bytes (e.g. 25681) is accepted!
        unpadded_store = SnapshotStore(tmp_path / "unpadded.db", tmp_path / "unpadded_blobs")
        unpadded_spec = unpadded_store._validate_and_normalize_file_spec(
            SnapshotFileSpec(
                path="world/entities/r.-1.-1.mca",
                mode="anvil_mca",
                size_bytes=25_681,
                blake3_hex=dummy_hash,
                chunks=[
                    SnapshotChunkSpec(
                        slot_idx=i,
                        compression_type=COMPRESSION_ZLIB,
                        timestamp_sec=100 + i,
                        payload_size=1100,
                        blob_hash=dummy_hash,
                    )
                    for i in range(5)  # 2 header + 5 sectors = 28,672 padded; 25,681 unpadded!
                ],
            ),
            bypass_host_policy=False,
        )
        assert unpadded_spec.size_bytes == 25_681

        # fixed_4k block payload_size > 4096 rejected.
        with pytest.raises(SnapshotValidationError, match="FIXED_BLOCK_BYTES"):
            store._validate_and_normalize_file_spec(
                SnapshotFileSpec(
                    path="world/data/bad.dat",
                    mode="fixed_4k",
                    size_bytes=4097,
                    blake3_hex=dummy_hash,
                    chunks=[SnapshotChunkSpec(slot_idx=0, payload_size=4097, blob_hash=dummy_hash)],
                ),
                bypass_host_policy=False,
            )

        # fixed_4k size_bytes > max_file_assembly_bytes rejected.
        with pytest.raises(SnapshotValidationError, match="max_file_assembly_bytes"):
            store._validate_and_normalize_file_spec(
                SnapshotFileSpec(
                    path="world/data/big.dat",
                    mode="fixed_4k",
                    size_bytes=20_480,
                    blake3_hex=dummy_hash,
                    chunks=[
                        SnapshotChunkSpec(slot_idx=i, payload_size=4096, blob_hash=dummy_hash)
                        for i in range(5)
                    ],
                ),
                bypass_host_policy=False,
            )

        # Empty fixed_4k with non-EMPTY_BLAKE3 rejected.
        with pytest.raises(SnapshotValidationError, match="EMPTY_BLAKE3"):
            store._validate_and_normalize_file_spec(
                SnapshotFileSpec(
                    path="world/data/empty.dat",
                    mode="fixed_4k",
                    size_bytes=0,
                    blake3_hex=dummy_hash,
                    chunks=[],
                ),
                bypass_host_policy=False,
            )

    async def test_sec16_materialize_never_trusts_forged_sha256_hex(self, tmp_path: Path) -> None:
        store = _make_store(tmp_path)
        world_store = WorldStore(tmp_path / "world")
        try:
            v1 = b"AAAA1111"
            v2 = b"BBBB2222"
            await store.put_blob_batch(
                _iter_bytes(
                    encode_blob_batch(
                        [(blake3_bytes(v1), v1, False), (blake3_bytes(v2), v2, False)]
                    )
                )
            )
            await store.commit_snapshot(
                base_rev=0,
                host_epoch=1,
                host_id="h1",
                files=[_whole_spec("world/level.dat", v1)],
            )
            res1 = await store.materialize_to_world_dir(1, world_store)
            assert res1.written_files == 1

            # Rev 2 changes content (same length!) while forging v1's sha256_hex.
            forged_v2 = SnapshotFileSpec(
                path="world/level.dat",
                mode="whole",
                size_bytes=len(v2),
                blake3_hex=blake3_bytes(v2),
                sha256_hex=sha256_bytes(v1),
                blob_hash=blake3_bytes(v2),
            )
            await store.commit_snapshot(
                base_rev=1,
                host_epoch=1,
                host_id="h1",
                files=[forged_v2],
            )
            res2 = await store.materialize_to_world_dir(2, world_store)
            assert res2.written_files == 1
            assert res2.skipped_files == 0
            target = world_store.world_dir / "world" / "level.dat"
            assert target.read_bytes() == v2
            st2 = target.stat()
            assert (
                world_store.stat_cache.get("world/level.dat", st2.st_mtime_ns, st2.st_size)
                == sha256_bytes(v2)
            )

            # Rev 3 matches on-disk v2 BLAKE3 but has forged sha256_hex -> skip AND cache real SHA!
            world_store.stat_cache.invalidate("world/level.dat")
            forged_same = SnapshotFileSpec(
                path="world/level.dat",
                mode="whole",
                size_bytes=len(v2),
                blake3_hex=blake3_bytes(v2),
                sha256_hex="f" * 64,
                blob_hash=blake3_bytes(v2),
            )
            await store.commit_snapshot(
                base_rev=2,
                host_epoch=1,
                host_id="h1",
                files=[forged_same],
            )
            res3 = await store.materialize_to_world_dir(3, world_store)
            assert res3.written_files == 0
            assert res3.skipped_files == 1
            assert (
                world_store.stat_cache.get("world/level.dat", st2.st_mtime_ns, st2.st_size)
                == sha256_bytes(v2)
            )
        finally:
            await store.close()

    async def test_sec17_cold_archive_streaming_and_timeouts(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        store = _make_store(
            tmp_path,
            max_concurrent_cold_archives=1,
            cold_archive_idle_timeout_seconds=0.08,
        )
        try:
            # Multi-64KiB incompressible whole blob + fixed_4k + large-slot anvil_mca.
            whole_big = os.urandom(150 * 1024)
            fixed_raw = os.urandom(140 * 1024)
            fixed_split = split_fixed_blocks(fixed_raw)
            mca_payload = os.urandom(80 * 1024)
            mca_raw = _make_mca({0: (COMPRESSION_UNCOMPRESSED, mca_payload, 7)})
            mca_split = split_mca_chunks(mca_raw)

            blobs = {
                blake3_bytes(whole_big): whole_big,
                **fixed_split.blobs,
                **mca_split.blobs,
            }
            await store.put_blob_batch(
                _iter_bytes(encode_blob_batch([(h, b, False) for h, b in blobs.items()]))
            )
            await store.commit_snapshot(
                base_rev=0,
                host_epoch=1,
                host_id="h1",
                files=[
                    _whole_spec("world/whole.bin", whole_big),
                    SnapshotFileSpec(
                        path="world/fixed.bin",
                        mode="fixed_4k",
                        size_bytes=fixed_split.total_size,
                        blake3_hex=fixed_split.blake3_hex,
                        chunks=[
                            SnapshotChunkSpec(
                                slot_idx=i,
                                payload_size=len(fixed_split.blobs[bh]),
                                blob_hash=bh,
                            )
                            for i, bh in enumerate(fixed_split.block_hashes)
                        ],
                    ),
                    SnapshotFileSpec(
                        path="world/region/r.0.0.mca",
                        mode="anvil_mca",
                        size_bytes=mca_split.compacted_size,
                        blake3_hex=blake3_bytes(mca_raw),
                        chunks=[
                            SnapshotChunkSpec(
                                slot_idx=s.slot_idx,
                                compression_type=s.compression_type,
                                timestamp_sec=s.timestamp,
                                payload_size=s.payload_size,
                                blob_hash=s.blob_hash,
                            )
                            for s in mca_split.occupied_slots
                        ],
                    ),
                ],
            )

            # Ensure streaming never calls full-file _assemble_file_bytes_sync.
            def _forbid_full_buffer(_spec: SnapshotFileSpec) -> bytes:
                raise AssertionError("stream_cold_archive must stream without full-file buffering")

            monkeypatch.setattr(store, "_assemble_file_bytes_sync", _forbid_full_buffer)
            archive_zst = b"".join(
                [
                    c
                    async for c in store.stream_cold_archive(
                        1, chunk_size=16 * 1024, idle_timeout_seconds=5.0
                    )
                ]
            )
            with zstandard.ZstdDecompressor().stream_reader(io.BytesIO(archive_zst)) as zr:
                tar_bytes = zr.read()
            with tarfile.open(fileobj=io.BytesIO(tar_bytes), mode="r:*") as tf:
                extracted = {
                    m.name: tf.extractfile(m).read()  # type: ignore[union-attr]
                    for m in tf.getmembers()
                }
            assert extracted["world/whole.bin"] == whole_big
            assert extracted["world/fixed.bin"] == fixed_raw
            assert extracted["world/region/r.0.0.mca"] == mca_raw

            # Idle timeout & concurrency cap: hold slot 1, verify slot 2 times out, then unpin.
            agen1 = store.stream_cold_archive(1, chunk_size=4096, idle_timeout_seconds=0.05)
            first_piece = await agen1.__anext__()
            assert len(first_piece) > 0
            with pytest.raises(TimeoutError):
                async for _ in store.stream_cold_archive(1, idle_timeout_seconds=0.05):
                    pass
            await asyncio.sleep(0.08)
            with pytest.raises(TimeoutError, match="idle timeout"):
                await agen1.__anext__()
            await agen1.aclose()
            assert store._pinned_rev_snapshot() == set()
        finally:
            await store.close()

    async def test_sec29_gc_evicts_pruned_revs_when_no_orphan_candidates(
        self, tmp_path: Path
    ) -> None:
        store = _make_store(tmp_path, retain_snapshots=1, snapshot_cache_size=4)
        try:
            shared = b"identical-blob-across-revs"
            await store.put_blob_batch(
                _iter_bytes(encode_blob_batch([(blake3_bytes(shared), shared, False)]))
            )
            await store.commit_snapshot(
                base_rev=0,
                host_epoch=1,
                host_id="h1",
                files=[_whole_spec("world/same.dat", shared)],
            )
            # Pin rev 1 while committing rev 2 so rev 1 survives commit-time pruning.
            with store.pin_rev(1):
                await store.commit_snapshot(
                    base_rev=1,
                    host_epoch=1,
                    host_id="h1",
                    files=[_whole_spec("world/same.dat", shared)],
                )
                # Warm rev 1 inside LRU cache.
                cached_detail, _ = await store.get_snapshot(1)
                assert cached_detail.summary.rev == 1

            # Now unpinned: GC prunes rev 1, but shared blob still has ref_count=1 -> 0 candidates!
            gc_res = await store.gc_unreferenced_blobs(grace_seconds=60.0)
            assert gc_res.deleted_blobs == 0
            with pytest.raises(SnapshotNotFoundError):
                await store.get_snapshot(1)
        finally:
            await store.close()

    async def test_dra03_get_stats_avoids_sqlite_sum_int64_overflow(self, tmp_path: Path) -> None:
        max_i64 = (1 << 63) - 1
        store = _make_store(tmp_path, retain_snapshots=5)
        try:
            await store.commit_snapshot(
                base_rev=0,
                host_epoch=1,
                host_id="h1",
                files=[],
                raw_bytes_equivalent=max_i64,
                uploaded_bytes=max_i64,
            )
            await store.commit_snapshot(
                base_rev=1,
                host_epoch=1,
                host_id="h1",
                files=[],
                raw_bytes_equivalent=max_i64,
                uploaded_bytes=max_i64,
            )
            stats = await store.get_stats()
            assert stats.head_rev == 2
            assert stats.total_snapshots == 2
            assert stats.total_raw_bytes_equivalent == 2 * max_i64
            assert stats.total_uploaded_bytes == 2 * max_i64
            assert stats.bytes_saved == 0
            assert stats.dedup_ratio == 1.0
        finally:
            await store.close()

    async def test_drs05_rollback_quota_rejection_preserves_head_rev(
        self, tmp_path: Path
    ) -> None:
        store = _make_store(tmp_path, max_world_bytes=1024, max_world_files=10)
        try:
            raw_a = b"a" * 64
            raw_b = b"b" * 64
            await store.put_blob_batch(
                _iter_bytes(
                    encode_blob_batch(
                        [
                            (blake3_bytes(raw_a), raw_a, False),
                            (blake3_bytes(raw_b), raw_b, False),
                        ]
                    )
                )
            )
            await store.commit_snapshot(
                base_rev=0,
                host_epoch=1,
                host_id="h1",
                files=[_whole_spec("world/a.bin", raw_a), _whole_spec("world/b.bin", raw_b)],
            )
            assert await store.head_rev() == 1

            # Lower byte quota below rev 1's 128 bytes -> rollback rejects without mutating head.
            store.update_limits(max_world_bytes=32, max_world_files=10)
            with pytest.raises(BlobQuotaExceededError):
                await store.rollback_snapshot(1, actor="admin")
            assert await store.head_rev() == 1

            # Lower file-count quota below rev 1's 2 files -> rollback rejects too.
            store.update_limits(max_world_bytes=1024, max_world_files=1)
            with pytest.raises(BlobQuotaExceededError):
                await store.rollback_snapshot(1, actor="admin")
            assert await store.head_rev() == 1
        finally:
            await store.close()

    async def test_dra09_commit_rejects_ancestor_prefix_collisions_case_folded(
        self, tmp_path: Path
    ) -> None:
        store = _make_store(tmp_path)
        try:
            data = b"payload"
            await store.put_blob_batch(
                _iter_bytes(encode_blob_batch([(blake3_bytes(data), data, False)]))
            )
            # Same-commit collision: "a" and "a/b".
            with pytest.raises(SnapshotValidationError, match="ancestor-prefix"):
                await store.commit_snapshot(
                    base_rev=0,
                    host_epoch=1,
                    host_id="h1",
                    files=[_whole_spec("a", data), _whole_spec("a/b", data)],
                )
            assert await store.head_rev() == 0

            # Cross-commit case-folded collision: "Dir" in rev 1 vs "dir/sub/file.dat" in rev 2.
            await store.commit_snapshot(
                base_rev=0,
                host_epoch=1,
                host_id="h1",
                files=[_whole_spec("Dir", data)],
            )
            with pytest.raises(SnapshotValidationError, match="ancestor-prefix"):
                await store.commit_snapshot(
                    base_rev=1,
                    host_epoch=1,
                    host_id="h1",
                    files=[_whole_spec("dir/sub/file.dat", data)],
                )
            assert await store.head_rev() == 1

            # Replacing file "Dir" with "dir/sub/file.dat" in one atomic commit is allowed.
            replaced = await store.commit_snapshot(
                base_rev=1,
                host_epoch=1,
                host_id="h1",
                files=[_whole_spec("dir/sub/file.dat", data)],
                deleted=["Dir"],
            )
            assert replaced.summary.rev == 2

            # Reverse cross-commit collision: adding file "DIR" while "dir/sub/file.dat" exists.
            with pytest.raises(SnapshotValidationError, match="ancestor-prefix"):
                await store.commit_snapshot(
                    base_rev=2,
                    host_epoch=1,
                    host_id="h1",
                    files=[_whole_spec("DIR", data)],
                )
            assert await store.head_rev() == 2
        finally:
            await store.close()

    async def test_dra08_event_bus_reserves_dedicated_admin_capacity(self) -> None:
        bus = EventBus(
            max_subscribers=2,
            max_per_ip=1,
            max_admin_subscribers=2,
            max_admin_per_ip=1,
        )
        async with (
            bus.subscribe("world", "10.0.0.1"),
            bus.subscribe("world", "10.0.0.2"),
        ):
            # World global & per-IP pools are full.
            with pytest.raises(EventBusCapacityError):
                async with bus.subscribe("world", "10.0.0.3"):
                    pass
            # Admin from the SAME IP as a saturated world peer still connects cleanly!
            async with bus.subscribe("admin", "10.0.0.1"):
                assert bus.admin_subscriber_count == 1
                with pytest.raises(EventBusCapacityError):
                    async with bus.subscribe("admin", "10.0.0.1"):
                        pass
                async with bus.subscribe("admin", "10.0.0.9"):
                    assert bus.admin_subscriber_count == 2
                    with pytest.raises(EventBusCapacityError):
                        async with bus.subscribe("admin", "10.0.0.10"):
                            pass
        assert bus.subscriber_count == 0
        assert bus.admin_subscriber_count == 0

    async def test_bug_v3_15_unpadded_paper_mca_commit_materialize_and_archive(
        self, tmp_path: Path
    ) -> None:
        """End-to-end commit, materialize, and cold-archive for an unpadded Paper .mca file."""
        from peerhost.server.world_store import WorldStore
        from peerhost.shared.anvil import assemble_mca, slots_from_sparse

        store = SnapshotStore(tmp_path / "meta" / "snapshots.db", tmp_path / "blobs")
        world_store = WorldStore(tmp_path / "world")
        try:
            # Build an unpadded 17,145-byte .mca (4 * 4096 + 761 = 17,145).
            p0 = b"chunk-0-zlib-data-" * 180  # 3,240 B -> sector 2
            p1 = b"chunk-1-zlib-data-" * 180  # 3,240 B -> sector 3
            p2 = b"T" * (761 - 5)  # 756 B -> sector 4, ends at byte 17,145
            padded_mca = _make_mca(
                {
                    0: (COMPRESSION_ZLIB, p0, 100),
                    1: (COMPRESSION_ZLIB, p1, 101),
                    2: (COMPRESSION_ZLIB, p2, 102),
                }
            )
            unpadded_mca = padded_mca[:17_145]
            assert len(unpadded_mca) == 17_145

            split = split_mca_chunks(unpadded_mca)
            wire = encode_blob_batch([(h, b, False) for h, b in split.blobs.items()])
            await store.put_blob_batch(_iter_bytes(wire))

            detail = await store.commit_snapshot(
                base_rev=0,
                host_epoch=1,
                host_id="paper-host",
                files=[
                    SnapshotFileSpec(
                        path="world/region/r.-1.-1.mca",
                        mode="anvil_mca",
                        size_bytes=len(unpadded_mca),
                        blake3_hex=blake3_bytes(unpadded_mca),
                        chunks=[
                            SnapshotChunkSpec(
                                slot_idx=s.slot_idx,
                                compression_type=s.compression_type,
                                timestamp_sec=s.timestamp,
                                payload_size=s.payload_size,
                                blob_hash=s.blob_hash,
                            )
                            for s in split.occupied_slots
                        ],
                    )
                ],
            )
            assert detail.summary.rev == 1
            assert detail.files[0].mode == "anvil_mca"
            assert detail.files[0].size_bytes == 17_145

            mat = await store.materialize_to_world_dir(1, world_store)
            assert mat.written_files == 1
            mat_bytes = (world_store.world_dir / "world" / "region" / "r.-1.-1.mca").read_bytes()
            expected_canonical = assemble_mca(
                slots_from_sparse(split.occupied_slots), lambda h: split.blobs[h]
            )
            assert mat_bytes == expected_canonical
            assert split_mca_chunks(mat_bytes).blobs == split.blobs
        finally:
            await store.close()
