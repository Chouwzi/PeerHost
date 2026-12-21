"""Unit tests for Task 3: SnapshotStore schema v2, packfiles, compaction & 2-phase decoupling."""

from __future__ import annotations

import asyncio
import io
import json
import os
import sqlite3
import struct
import tarfile
import time
import zlib
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
import zstandard

from peerhost.server.auth import TokenService
from peerhost.server.pack_store import (
    LocalPackBackend,
    S3PackBackend,
    parse_pack_footer,
)
from peerhost.server.session_store import (
    EpochStaleError,
    SessionStore,
    SessionUnauthorizedError,
)
from peerhost.server.snapshot_store import (
    BlobQuotaExceededError,
    PackCompactResult,
    SnapshotNotFoundError,
    SnapshotStore,
    SnapshotValidationError,
    _compute_tree_digest,
    encode_blob_batch,
)
from peerhost.server.world_store import WorldStore
from peerhost.shared.anvil import (
    BLOB_CODEC_CANONICAL_NBT,
    COMPRESSION_ZLIB,
    EXTERNAL_CHUNK_FLAG,
    FIXED_64K_BLOCK_BYTES,
    HEADER_BYTES,
    SECTOR_BYTES,
    split_fixed_blocks,
    split_mca_chunks,
)
from peerhost.shared.files import EMPTY_BLAKE3, blake3_bytes, sha256_bytes
from peerhost.shared.protocol import (
    SnapshotChunkSpec,
    SnapshotDetailResponse,
    SnapshotFileSpec,
)

_TEST_SECRET = "scaling-unit-test-secret-key-for-session-store-0123456789"


async def _iter_bytes(data: bytes, chunk_size: int = 4096) -> AsyncIterator[bytes]:
    for idx in range(0, len(data), chunk_size):
        yield data[idx : idx + chunk_size]


def _whole_spec(path: str, data: bytes, *, mtime_ns: int = 0) -> SnapshotFileSpec:
    digest = blake3_bytes(data) if data else EMPTY_BLAKE3
    return SnapshotFileSpec(
        path=path,
        mode="whole",
        size_bytes=len(data),
        blake3_hex=digest,
        sha256_hex=sha256_bytes(data),
        blob_hash=digest if data else None,
        mtime_ns=mtime_ns,
    )


def _make_mca(chunks: dict[int, tuple[int, bytes, int]]) -> bytes:
    """Build a valid compacted Anvil .mca file from {slot_idx: (comp_type, payload, ts)}."""
    locations = [0] * 1024
    timestamps = [0] * 1024
    sector_data: list[bytes] = []
    next_sector = 2
    for slot_idx in sorted(chunks):
        comp_type, payload, ts = chunks[slot_idx]
        declared_len = 1 + len(payload)
        raw = struct.pack("!IB", declared_len, comp_type) + payload
        sector_count = (len(raw) + SECTOR_BYTES - 1) // SECTOR_BYTES
        padded = raw + (b"\x00" * (sector_count * SECTOR_BYTES - len(raw)))
        locations[slot_idx] = (next_sector << 8) | sector_count
        timestamps[slot_idx] = ts
        sector_data.append(padded)
        next_sector += sector_count
    header = struct.pack("!1024I", *locations) + struct.pack("!1024I", *timestamps)
    assert len(header) == HEADER_BYTES
    return header + b"".join(sector_data)


def _build_v1_database(
    db_path: Path,
    blobs_dir: Path,
) -> dict[str, Any]:
    """Create a genuine pre-existing schema v1 snapshots.db with loose blobs & snapshot_chunks."""
    blobs_dir.mkdir(parents=True, exist_ok=True)
    db_path.parent.mkdir(parents=True, exist_ok=True)

    def _write_loose(raw: bytes) -> str:
        digest = blake3_bytes(raw) if raw else EMPTY_BLAKE3
        shard = blobs_dir / digest[:2] / digest
        shard.parent.mkdir(parents=True, exist_ok=True)
        shard.write_bytes(raw)
        return digest

    _write_loose(b"")
    whole_v1 = b"legacy-level-dat-v1"
    whole_v2 = b"legacy-level-dat-v2-changed"
    chunk_a = zlib.compress(b"legacy-chunk-A-" * 40)
    chunk_b = zlib.compress(b"legacy-chunk-B-" * 40)
    mca_bytes = _make_mca(
        {
            0: (COMPRESSION_ZLIB, chunk_a, 100),
            5: (COMPRESSION_ZLIB, chunk_b, 200),
        }
    )
    mca_split = split_mca_chunks(mca_bytes)

    h_whole_v1 = _write_loose(whole_v1)
    h_whole_v2 = _write_loose(whole_v2)
    h_chunk_a = _write_loose(chunk_a)
    h_chunk_b = _write_loose(chunk_b)

    spec_whole_v1 = _whole_spec("world/level.dat", whole_v1)
    spec_whole_v2 = _whole_spec("world/level.dat", whole_v2)
    spec_mca = SnapshotFileSpec(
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
    td1 = _compute_tree_digest({spec_whole_v1.path: spec_whole_v1, spec_mca.path: spec_mca})
    td2 = _compute_tree_digest({spec_whole_v2.path: spec_whole_v2, spec_mca.path: spec_mca})

    conn = sqlite3.connect(db_path)
    conn.execute("PRAGMA foreign_keys=ON")
    conn.executescript(
        """
        CREATE TABLE schema_meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
        CREATE TABLE blobs (
            hash TEXT PRIMARY KEY,
            size_bytes INTEGER NOT NULL CHECK (size_bytes >= 0),
            ref_count INTEGER NOT NULL CHECK (ref_count >= 0),
            created_at REAL NOT NULL
        ) WITHOUT ROWID;
        CREATE INDEX idx_blobs_orphan ON blobs (created_at) WHERE ref_count = 0;
        CREATE TABLE snapshots (
            rev INTEGER PRIMARY KEY,
            parent_rev INTEGER NOT NULL DEFAULT 0,
            host_epoch INTEGER NOT NULL DEFAULT 0,
            host_id TEXT NOT NULL,
            actor TEXT NOT NULL DEFAULT '',
            kind TEXT NOT NULL CHECK (kind IN ('commit', 'rollback', 'import', 'admin')),
            note TEXT NOT NULL DEFAULT '',
            tree_digest TEXT NOT NULL,
            file_count INTEGER NOT NULL CHECK (file_count >= 0),
            total_raw_bytes INTEGER NOT NULL CHECK (total_raw_bytes >= 0),
            raw_bytes_equivalent INTEGER NOT NULL DEFAULT 0 CHECK (raw_bytes_equivalent >= 0),
            uploaded_bytes INTEGER NOT NULL DEFAULT 0 CHECK (uploaded_bytes >= 0),
            changed_files INTEGER NOT NULL DEFAULT 0 CHECK (changed_files >= 0),
            deleted_files INTEGER NOT NULL DEFAULT 0 CHECK (deleted_files >= 0),
            created_at TEXT NOT NULL
        );
        CREATE TABLE snapshot_files (
            rev INTEGER NOT NULL REFERENCES snapshots(rev) ON DELETE CASCADE,
            path TEXT NOT NULL,
            mode TEXT NOT NULL CHECK (mode IN ('whole', 'fixed_4k', 'anvil_mca', 'anvil_empty')),
            size_bytes INTEGER NOT NULL CHECK (size_bytes >= 0),
            sha256_hex TEXT NOT NULL DEFAULT '',
            blake3_hex TEXT NOT NULL,
            blob_hash TEXT NULL REFERENCES blobs(hash),
            mtime_ns INTEGER NOT NULL DEFAULT 0 CHECK (mtime_ns >= 0),
            PRIMARY KEY (rev, path)
        ) WITHOUT ROWID;
        CREATE TABLE snapshot_chunks (
            rev INTEGER NOT NULL,
            path TEXT NOT NULL,
            slot_idx INTEGER NOT NULL CHECK (slot_idx >= 0),
            compression_type INTEGER NOT NULL DEFAULT 0 CHECK (compression_type BETWEEN 0 AND 255),
            timestamp_sec INTEGER NOT NULL DEFAULT 0 CHECK (timestamp_sec >= 0),
            payload_size INTEGER NOT NULL CHECK (payload_size >= 0),
            blob_hash TEXT NOT NULL REFERENCES blobs(hash),
            PRIMARY KEY (rev, path, slot_idx),
            FOREIGN KEY (rev, path) REFERENCES snapshot_files(rev, path) ON DELETE CASCADE
        ) WITHOUT ROWID;
        """
    )
    now_ts = time.time() - 3600.0
    conn.execute("INSERT INTO schema_meta (key, value) VALUES ('schema_version', '1')")
    conn.executemany(
        "INSERT INTO blobs (hash, size_bytes, ref_count, created_at) VALUES (?, ?, ?, ?)",
        [
            (EMPTY_BLAKE3, 0, 1, now_ts),
            (h_whole_v1, len(whole_v1), 1, now_ts),
            (h_whole_v2, len(whole_v2), 1, now_ts),
            (h_chunk_a, len(chunk_a), 2, now_ts),
            (h_chunk_b, len(chunk_b), 2, now_ts),
        ],
    )
    conn.execute(
        "INSERT INTO snapshots (rev, parent_rev, host_epoch, host_id, actor, kind, note, "
        "tree_digest, file_count, total_raw_bytes, created_at) "
        "VALUES (1, 0, 1, 'v1-host', 'v1-host', 'commit', 'v1 rev1', ?, 2, ?, "
        "'2026-01-01T00:00:00Z')",
        (td1, len(whole_v1) + mca_split.compacted_size),
    )
    conn.execute(
        "INSERT INTO snapshots (rev, parent_rev, host_epoch, host_id, actor, kind, note, "
        "tree_digest, file_count, total_raw_bytes, created_at) "
        "VALUES (2, 1, 1, 'v1-host', 'v1-host', 'commit', 'v1 rev2', ?, 2, ?, "
        "'2026-01-01T00:01:00Z')",
        (td2, len(whole_v2) + mca_split.compacted_size),
    )
    for rev, wspec in ((1, spec_whole_v1), (2, spec_whole_v2)):
        conn.execute(
            "INSERT INTO snapshot_files "
            "(rev, path, mode, size_bytes, sha256_hex, blake3_hex, blob_hash, mtime_ns) "
            "VALUES (?, ?, 'whole', ?, ?, ?, ?, 0)",
            (
                rev,
                wspec.path,
                wspec.size_bytes,
                wspec.sha256_hex,
                wspec.blake3_hex,
                wspec.blob_hash,
            ),
        )
        conn.execute(
            "INSERT INTO snapshot_files "
            "(rev, path, mode, size_bytes, sha256_hex, blake3_hex, blob_hash, mtime_ns) "
            "VALUES (?, ?, 'anvil_mca', ?, '', ?, NULL, 0)",
            (rev, spec_mca.path, spec_mca.size_bytes, spec_mca.blake3_hex),
        )
        for c in spec_mca.chunks:
            conn.execute(
                "INSERT INTO snapshot_chunks "
                "(rev, path, slot_idx, compression_type, timestamp_sec, payload_size, blob_hash) "
                "VALUES (?, ?, ?, ?, ?, ?, ?)",
                (
                    rev,
                    spec_mca.path,
                    c.slot_idx,
                    c.compression_type,
                    c.timestamp_sec,
                    c.payload_size,
                    c.blob_hash,
                ),
            )
    conn.commit()
    conn.close()
    return {
        "whole_v1": whole_v1,
        "whole_v2": whole_v2,
        "mca_bytes": mca_bytes,
        "h_whole_v1": h_whole_v1,
        "h_whole_v2": h_whole_v2,
        "h_chunk_a": h_chunk_a,
        "h_chunk_b": h_chunk_b,
        "td1": td1,
        "td2": td2,
    }


class _InMemoryS3Transport(httpx.BaseTransport):
    """Minimal in-memory S3 mock transport for S3PackBackend tests."""

    def __init__(self) -> None:
        self.objects: dict[str, bytes] = {}
        self.puts: int = 0
        self.deletes: list[str] = []

    def handle_request(self, request: httpx.Request) -> httpx.Response:
        path = request.url.path.lstrip("/")
        if request.method == "PUT":
            self.objects[path] = request.read()
            self.puts += 1
            return httpx.Response(200)
        if request.method == "GET":
            data = self.objects.get(path)
            if data is None:
                return httpx.Response(404, text="<Error><Code>NoSuchKey</Code></Error>")
            range_hdr = request.headers.get("range", "")
            if range_hdr.startswith("bytes="):
                start_s, end_s = range_hdr[len("bytes=") :].split("-", 1)
                start, end = int(start_s), int(end_s)
                return httpx.Response(206, content=data[start : end + 1])
            return httpx.Response(200, content=data)
        if request.method == "DELETE":
            self.objects.pop(path, None)
            self.deletes.append(path)
            return httpx.Response(204)
        return httpx.Response(405)


# ---------------------------------------------------------------------------
# (a) Live v1 -> v2 SQLite Migration & SQLite Compatibility Invariants
# ---------------------------------------------------------------------------


class TestSchemaV1ToV2Migration:
    async def test_live_v1_migration_preserves_chunks_reads_rollbacks_fk_and_triggers(
        self, tmp_path: Path
    ) -> None:
        db_path = tmp_path / "meta" / "snapshots.db"
        blobs_dir = tmp_path / "blobs"
        packs_dir = tmp_path / "packs"
        seed = _build_v1_database(db_path, blobs_dir)

        # Open upgraded store with LocalPackBackend (verifying mixed loose + packed!).
        backend = LocalPackBackend(packs_dir)
        store = SnapshotStore(db_path, blobs_dir, pack_backend=backend, retain_snapshots=2)
        try:
            await store.open()

            # Verify schema version bumped to 2, foreign_keys ON, and snapshot_chunks intact!
            conn = sqlite3.connect(db_path)
            conn.execute("PRAGMA foreign_keys=ON")
            ver = conn.execute(
                "SELECT value FROM schema_meta WHERE key = 'schema_version'"
            ).fetchone()
            assert ver is not None and ver[0] == "2"

            chunk_count = conn.execute("SELECT COUNT(*) FROM snapshot_chunks").fetchone()
            assert chunk_count is not None and chunk_count[0] == 4  # 2 slots x 2 revs

            # Direct INSERT INTO snapshot_chunks with unknown blob_hash MUST still fail FK!
            with pytest.raises(sqlite3.IntegrityError):
                conn.execute(
                    "INSERT INTO snapshot_chunks "
                    "(rev, path, slot_idx, compression_type, timestamp_sec, "
                    "payload_size, blob_hash) "
                    "VALUES (1, 'world/region/r.0.0.mca', 99, 2, 0, 1, ?)",
                    ("0" * 64,),
                )
            conn.close()

            # Verify old v1 revs read identically (both loose blobs & legacy snapshot_chunks).
            rev1, _ = await store.get_snapshot(1)
            rev2, _ = await store.get_snapshot(2)
            assert rev1.summary.tree_digest == seed["td1"]
            assert rev2.summary.tree_digest == seed["td2"]
            assert await store.read_blob_bytes(seed["h_whole_v1"]) == seed["whole_v1"]
            assert await store.get_blob_info(seed["h_whole_v1"]) == (len(seed["whole_v1"]), False)

            # Cold archive and materialize work cleanly on migrated v1 snapshot!
            world_store = WorldStore(tmp_path / "world")
            mat = await store.materialize_to_world_dir(1, world_store)
            assert mat.written_files == 2
            assert (world_store.world_dir / "world" / "level.dat").read_bytes() == seed["whole_v1"]
            assert (world_store.world_dir / "world" / "region" / "r.0.0.mca").read_bytes() == seed[
                "mca_bytes"
            ]

            # Commit rev 3 (v2 packed blob + inherited v1 .mca!) -> prunes v1 rev 1!
            new_data = b"v2-packed-file-content"
            h_new = blake3_bytes(new_data)
            await store.put_blob_batch(_iter_bytes(encode_blob_batch([(h_new, new_data, True)])))
            assert await store.get_blob_info(h_new) == (len(new_data), True)
            rev3 = await store.commit_snapshot(
                base_rev=2,
                host_epoch=2,
                host_id="v2-host",
                files=[_whole_spec("world/new_v2.dat", new_data)],
            )
            assert rev3.summary.rev == 3
            assert len(rev3.files) == 3

            # Rollback to rev 2 (legacy v1 rev) creates rev 4 and prunes rev 2!
            rev4 = await store.rollback_snapshot(2, actor="admin", note="rollback to v1 rev2")
            assert rev4.summary.rev == 4
            assert rev4.summary.tree_digest == seed["td2"]

            # BEFORE DELETE ON blobs trigger MUST still fire during GC and restore loose shard!
            conn = sqlite3.connect(db_path)
            conn.execute(
                "CREATE TRIGGER test_abort_blob_del BEFORE DELETE ON blobs "
                "BEGIN SELECT RAISE(ABORT, 'trigger fired on v2'); END;"
            )
            conn.commit()
            conn.close()

            with pytest.raises(sqlite3.IntegrityError, match="trigger fired on v2"):
                await store.gc_unreferenced_blobs(grace_seconds=0.0)

            # Loose shard for h_whole_v1 (orphaned when rev 1 pruned) must have been restored!
            loose_v1 = blobs_dir / seed["h_whole_v1"][:2] / seed["h_whole_v1"]
            assert loose_v1.is_file()
            assert loose_v1.read_bytes() == seed["whole_v1"]

            # Drop trigger -> GC reclaims h_whole_v1 while keeping h_whole_v2 & mca chunks alive!
            conn = sqlite3.connect(db_path)
            conn.execute("DROP TRIGGER test_abort_blob_del")
            conn.commit()
            conn.close()

            gc_res = await store.gc_unreferenced_blobs(grace_seconds=0.0)
            assert seed["h_whole_v1"] in gc_res.hashes
            assert seed["h_whole_v2"] not in gc_res.hashes
            assert seed["h_chunk_a"] not in gc_res.hashes
            assert not loose_v1.exists()

            # Reopening a second time is strictly idempotent.
            await store.close()
            store2 = SnapshotStore(db_path, blobs_dir, pack_backend=LocalPackBackend(packs_dir))
            try:
                await store2.open()
                rev4_again, _ = await store2.get_snapshot(4)
                assert rev4_again.summary.tree_digest == seed["td2"]
            finally:
                await store2.close()
        finally:
            await store.close()


# ---------------------------------------------------------------------------
# (b) Active Staging vs Orphan Quota & Grace Window
# ---------------------------------------------------------------------------


class TestOrphanStagingQuota:
    async def test_active_staging_auto_scales_while_low_cap_and_expired_orphans_reject(
        self, tmp_path: Path
    ) -> None:
        # 1. Explicit low cap (< 16 MiB) with max_staging_blob_bytes=None stays strictly enforced.
        low_store = SnapshotStore(
            tmp_path / "low.db",
            tmp_path / "low_blobs",
            max_orphan_blob_bytes=200,
        )
        try:
            d1 = b"A" * 150
            d2 = b"B" * 100
            await low_store.put_blob_batch(
                _iter_bytes(encode_blob_batch([(blake3_bytes(d1), d1, False)]))
            )
            with pytest.raises(BlobQuotaExceededError):
                await low_store.put_blob_batch(
                    _iter_bytes(encode_blob_batch([(blake3_bytes(d2), d2, False)]))
                )
        finally:
            await low_store.close()

        # 2. Explicit lower cap (32 MiB < 512 MiB default) stays strictly enforced;
        #    default 512 MiB auto-scales to >= 4 GiB staging allowance.
        cap_32m = 32 * 1024 * 1024
        low_32m_store = SnapshotStore(
            tmp_path / "low32m.db",
            tmp_path / "low32m_blobs",
            max_orphan_blob_bytes=cap_32m,
        )
        assert low_32m_store.max_staging_blob_bytes == cap_32m

        auto_store = SnapshotStore(
            tmp_path / "auto.db",
            tmp_path / "auto_blobs",
            max_orphan_blob_bytes=512 * 1024 * 1024,
        )
        assert auto_store.max_staging_blob_bytes >= 4 * 1024 * 1024 * 1024

        # 3. Active staging > max_orphan_blob_bytes succeeds within orphan_staging_grace_seconds,
        #    while expired orphans >= max_orphan_blob_bytes and > max_staging_blob_bytes reject!
        staged_store = SnapshotStore(
            tmp_path / "staged.db",
            tmp_path / "staged_blobs",
            max_orphan_blob_bytes=1000,
            max_staging_blob_bytes=3000,
            orphan_staging_grace_seconds=60.0,
        )
        try:
            b1 = b"1" * 900
            b2 = b"2" * 900
            b3 = b"3" * 1500
            await staged_store.put_blob_batch(
                _iter_bytes(encode_blob_batch([(blake3_bytes(b1), b1, False)]))
            )
            # Total 1800 > max_orphan_blob_bytes (1000), but <= max_staging_blob_bytes (3000)
            # and within grace -> SUCCEEDS!
            await staged_store.put_blob_batch(
                _iter_bytes(encode_blob_batch([(blake3_bytes(b2), b2, False)]))
            )

            # Exceeding max_staging_blob_bytes (1800 + 1500 = 3300 > 3000) -> REJECTED!
            with pytest.raises(BlobQuotaExceededError):
                await staged_store.put_blob_batch(
                    _iter_bytes(encode_blob_batch([(blake3_bytes(b3), b3, False)]))
                )

            # Age orphans past orphan_staging_grace_seconds -> stale (1800) >= max_orphan (1000)
            # -> even a tiny 10-byte upload MUST be REJECTED!
            conn = sqlite3.connect(staged_store.db_path)
            conn.execute(
                "UPDATE blobs SET created_at = ? WHERE hash != ?",
                (time.time() - 120.0, EMPTY_BLAKE3),
            )
            conn.commit()
            conn.close()

            tiny = b"tiny-10b!!"
            with pytest.raises(BlobQuotaExceededError):
                await staged_store.put_blob_batch(
                    _iter_bytes(encode_blob_batch([(blake3_bytes(tiny), tiny, False)]))
                )
        finally:
            await staged_store.close()


# ---------------------------------------------------------------------------
# (c) file_versions Dedup, ref_count, Streaming tree_digest, Bounded Cache & include_files
# ---------------------------------------------------------------------------


class TestFileVersionsAndBoundedCache:
    async def test_file_versions_dedup_ref_counts_streaming_digest_cache_cap_and_include_files(
        self, tmp_path: Path
    ) -> None:
        store = SnapshotStore(
            tmp_path / "snap.db",
            tmp_path / "blobs",
            retain_snapshots=2,
            max_cached_snapshot_chunks=3,
        )
        try:
            c0 = zlib.compress(b"chunk-zero-" * 30)
            c1 = zlib.compress(b"chunk-one-" * 30)
            c2 = zlib.compress(b"chunk-two-" * 30)
            c3 = zlib.compress(b"chunk-three-" * 30)
            mca_big = _make_mca(
                {
                    0: (COMPRESSION_ZLIB, c0, 10),
                    1: (COMPRESSION_ZLIB, c1, 20),
                    2: (COMPRESSION_ZLIB, c2, 30),
                    3: (COMPRESSION_ZLIB, c3, 40),
                }
            )
            split_big = split_mca_chunks(mca_big)
            unchanged_data = b"static-unchanged-file"
            dirty_v1 = b"dirty-v1"
            dirty_v2 = b"dirty-v2-updated"

            all_blobs = {
                **split_big.blobs,
                blake3_bytes(unchanged_data): unchanged_data,
                blake3_bytes(dirty_v1): dirty_v1,
                blake3_bytes(dirty_v2): dirty_v2,
            }
            await store.put_blob_batch(
                _iter_bytes(encode_blob_batch([(h, b, False) for h, b in all_blobs.items()]))
            )

            mca_spec = SnapshotFileSpec(
                path="world/region/r.0.0.mca",
                mode="anvil_mca",
                size_bytes=split_big.compacted_size,
                blake3_hex=blake3_bytes(mca_big),
                chunks=[
                    SnapshotChunkSpec(
                        slot_idx=s.slot_idx,
                        compression_type=s.compression_type,
                        timestamp_sec=s.timestamp,
                        payload_size=s.payload_size,
                        blob_hash=s.blob_hash,
                    )
                    for s in split_big.occupied_slots
                ],
            )
            f_unchanged = _whole_spec("world/unchanged.dat", unchanged_data)
            f_dirty_v1 = _whole_spec("world/dirty.dat", dirty_v1)
            f_dirty_v2 = _whole_spec("world/dirty.dat", dirty_v2)

            # Commit rev 1 with include_files=False (returns empty files, never poisons cache).
            r1 = await store.commit_snapshot(
                base_rev=0,
                host_epoch=1,
                host_id="h1",
                files=[mca_spec, f_unchanged, f_dirty_v1],
                include_files=False,
            )
            assert r1.summary.rev == 1
            assert r1.files == []
            expected_td1 = _compute_tree_digest(
                {
                    mca_spec.path: mca_spec,
                    f_unchanged.path: f_unchanged,
                    f_dirty_v1.path: f_dirty_v1,
                }
            )
            assert r1.summary.tree_digest == expected_td1

            # Rev 1 has 4 chunks > max_cached_snapshot_chunks (3) -> MUST NOT be cached!
            r1_full, _ = await store.get_snapshot(1)
            assert len(r1_full.files) == 3
            assert 1 not in store._snapshot_cache

            # Verify v2 commit wrote ZERO rows into snapshot_chunks and populated file_versions!
            conn = sqlite3.connect(store.db_path)
            assert conn.execute("SELECT COUNT(*) FROM snapshot_chunks").fetchone()[0] == 0
            assert conn.execute("SELECT COUNT(*) FROM file_versions").fetchone()[0] == 3
            conn.close()

            # Commit rev 2 modifying only dirty.dat: unchanged files reuse file_versions.
            r2 = await store.commit_snapshot(
                base_rev=1,
                host_epoch=2,
                host_id="h1",
                files=[f_dirty_v2],
                include_files=True,
            )
            expected_td2 = _compute_tree_digest(
                {
                    mca_spec.path: mca_spec,
                    f_unchanged.path: f_unchanged,
                    f_dirty_v2.path: f_dirty_v2,
                }
            )
            assert r2.summary.tree_digest == expected_td2

            conn = sqlite3.connect(store.db_path)
            fv_rows = conn.execute(
                "SELECT mode, ref_count FROM file_versions ORDER BY mode, ref_count"
            ).fetchall()
            # 1 mca version (ref_count=2), 1 unchanged whole (ref_count=2), 2 dirty whole (1 each)
            assert fv_rows == [("anvil_mca", 2), ("whole", 1), ("whole", 1), ("whole", 2)]
            # Each mca chunk blob keeps ref_count == 1 (owned once by shared file_version).
            for chunk_h in split_big.blobs:
                rc = conn.execute(
                    "SELECT ref_count FROM blobs WHERE hash = ?", (chunk_h,)
                ).fetchone()
                assert rc is not None and rc[0] == 1
            conn.close()

            # Monotonic host_epoch guard in SQLite rejects stale host_epoch < max_epoch (2)!
            with pytest.raises(EpochStaleError) as exc_info:
                await store.commit_snapshot(
                    base_rev=2,
                    host_epoch=1,
                    host_id="zombie-host",
                    files=[f_dirty_v1],
                )
            assert exc_info.value.expected_epoch == 1
            assert exc_info.value.current_epoch == 2

            # Expire F-05 daily_anchor/epoch_boundary auto-pins on revs 1..2 (simulating TTL
            # expiry) so retain_snapshots=2 prunes revs 1 & 2 and exercises file_versions GC.
            conn = sqlite3.connect(store.db_path)
            try:
                conn.execute(
                    "UPDATE snapshots SET pinned_until = NULL, pin_reason = '' WHERE rev <= 2"
                )
                conn.commit()
            finally:
                conn.close()

            # Commit rev 3 deleting r.0.0.mca (2 files, 0 chunks <= 3 -> SHOULD be cached!)
            # Prunes rev 1 (retain_snapshots=2) and decrements dirty_v1's file_version to 0!
            r3 = await store.commit_snapshot(
                base_rev=2,
                host_epoch=2,
                host_id="h1",
                files=[],
                deleted=["world/region/r.0.0.mca"],
            )
            assert r3.summary.rev == 3
            assert 3 in store._snapshot_cache

            # Rollback with include_files=False works cleanly and does not poison cache.
            r4 = await store.rollback_snapshot(3, actor="admin", include_files=False)
            assert r4.summary.rev == 4
            assert r4.files == []
            assert 4 not in store._snapshot_cache
            r4_full, _ = await store.get_snapshot(4)
            assert len(r4_full.files) == 2
            assert 4 in store._snapshot_cache

            # After rev 4, revs 1 & 2 are pruned -> mca file_version deleted & chunks orphaned.
            gc_res = await store.gc_unreferenced_blobs(grace_seconds=0.0)
            expected_orphans = set(split_big.blobs.keys()) | {blake3_bytes(dirty_v1)}
            assert set(gc_res.hashes) == expected_orphans
        finally:
            await store.close()


# ---------------------------------------------------------------------------
# (d) fixed_64k Validation & codec=1 Canonical NBT Commit / Archive / Materialize
# ---------------------------------------------------------------------------


class TestFixed64kAndCanonicalNbt:
    async def test_fixed_64k_validation_and_roundtrip(self, tmp_path: Path) -> None:
        store = SnapshotStore(tmp_path / "snap.db", tmp_path / "blobs")
        try:
            raw_data = os.urandom(FIXED_64K_BLOCK_BYTES * 2 + 1234)
            fsplit = split_fixed_blocks(raw_data, block_size=FIXED_64K_BLOCK_BYTES)
            await store.put_blob_batch(
                _iter_bytes(encode_blob_batch([(h, b, False) for h, b in fsplit.blobs.items()]))
            )

            spec = SnapshotFileSpec(
                path="world/data/big_64k.bin",
                mode="fixed_64k",
                size_bytes=fsplit.total_size,
                blake3_hex=fsplit.blake3_hex,
                chunks=[
                    SnapshotChunkSpec(
                        slot_idx=i,
                        payload_size=len(fsplit.blobs[bh]),
                        blob_hash=bh,
                    )
                    for i, bh in enumerate(fsplit.block_hashes)
                ],
            )
            rev1 = await store.commit_snapshot(
                base_rev=0,
                host_epoch=1,
                host_id="h1",
                files=[spec],
            )
            assert rev1.files[0].mode == "fixed_64k"

            # Reject fixed_64k block > 65,536 bytes.
            oversized = os.urandom(FIXED_64K_BLOCK_BYTES + 1)
            h_over = blake3_bytes(oversized)
            with pytest.raises(SnapshotValidationError, match="FIXED_64K_BLOCK_BYTES"):
                store._validate_and_normalize_file_spec(
                    SnapshotFileSpec(
                        path="world/data/bad64k.bin",
                        mode="fixed_64k",
                        size_bytes=len(oversized),
                        blake3_hex=h_over,
                        chunks=[
                            SnapshotChunkSpec(
                                slot_idx=0, payload_size=len(oversized), blob_hash=h_over
                            )
                        ],
                    ),
                    bypass_host_policy=False,
                )

            # Reject codec=1 on fixed_64k!
            with pytest.raises(SnapshotValidationError, match="codec"):
                store._validate_and_normalize_file_spec(
                    SnapshotFileSpec(
                        path="world/data/badcodec.bin",
                        mode="fixed_64k",
                        size_bytes=len(fsplit.blobs[fsplit.block_hashes[0]]),
                        blake3_hex=fsplit.block_hashes[0],
                        chunks=[
                            SnapshotChunkSpec(
                                slot_idx=0,
                                payload_size=len(fsplit.blobs[fsplit.block_hashes[0]]),
                                blob_hash=fsplit.block_hashes[0],
                                codec=BLOB_CODEC_CANONICAL_NBT,
                                raw_size=len(fsplit.blobs[fsplit.block_hashes[0]]),
                            )
                        ],
                    ),
                    bypass_host_policy=False,
                )

            # Materialize & cold archive roundtrip exact bytes!
            world_store = WorldStore(tmp_path / "world")
            mat = await store.materialize_to_world_dir(1, world_store)
            assert mat.written_files == 1
            assert (
                world_store.world_dir / "world" / "data" / "big_64k.bin"
            ).read_bytes() == raw_data

            archive = b"".join([c async for c in store.stream_cold_archive(1)])
            tar_raw = zstandard.ZstdDecompressor().stream_reader(io.BytesIO(archive)).read()
            with tarfile.open(fileobj=io.BytesIO(tar_raw), mode="r:*") as tf:
                member = tf.getmember("world/data/big_64k.bin")
                extracted = tf.extractfile(member)
                assert extracted is not None
                assert extracted.read() == raw_data
        finally:
            await store.close()

    async def test_codec_1_canonical_nbt_validation_cold_archive_and_materialize(
        self, tmp_path: Path
    ) -> None:
        backend = LocalPackBackend(tmp_path / "packs")
        store = SnapshotStore(tmp_path / "snap.db", tmp_path / "blobs", pack_backend=backend)
        try:
            raw_nbt_0 = b"\x0a\x00\x00" + (b"canonical-nbt-payload-slot0-" * 200)
            raw_nbt_1 = b"\x0a\x00\x00" + (b"canonical-nbt-payload-slot1-" * 150)
            h0 = blake3_bytes(raw_nbt_0)
            h1 = blake3_bytes(raw_nbt_1)
            z0_lvl1 = zlib.compress(raw_nbt_0, level=1)
            z1_lvl1 = zlib.compress(raw_nbt_1, level=1)

            await store.put_blob_batch(
                _iter_bytes(encode_blob_batch([(h0, raw_nbt_0, True), (h1, raw_nbt_1, True)]))
            )

            # Reject codec=1 with raw_size == 0.
            with pytest.raises(SnapshotValidationError, match="raw_size"):
                await store.commit_snapshot(
                    base_rev=0,
                    host_epoch=1,
                    host_id="h1",
                    files=[
                        SnapshotFileSpec(
                            path="world/region/r.0.0.mca",
                            mode="anvil_mca",
                            size_bytes=16_384,
                            blake3_hex=h0,
                            chunks=[
                                SnapshotChunkSpec(
                                    slot_idx=0,
                                    compression_type=COMPRESSION_ZLIB,
                                    timestamp_sec=10,
                                    payload_size=len(z0_lvl1),
                                    blob_hash=h0,
                                    codec=BLOB_CODEC_CANONICAL_NBT,
                                    raw_size=0,
                                )
                            ],
                        )
                    ],
                )

            # Reject codec=1 with wrong raw_size != actual stored blob size.
            with pytest.raises(SnapshotValidationError, match="size mismatch"):
                await store.commit_snapshot(
                    base_rev=0,
                    host_epoch=1,
                    host_id="h1",
                    files=[
                        SnapshotFileSpec(
                            path="world/region/r.0.0.mca",
                            mode="anvil_mca",
                            size_bytes=16_384,
                            blake3_hex=h0,
                            chunks=[
                                SnapshotChunkSpec(
                                    slot_idx=0,
                                    compression_type=COMPRESSION_ZLIB,
                                    timestamp_sec=10,
                                    payload_size=len(z0_lvl1),
                                    blob_hash=h0,
                                    codec=BLOB_CODEC_CANONICAL_NBT,
                                    raw_size=len(raw_nbt_0) + 7,
                                )
                            ],
                        )
                    ],
                )

            # Reject codec=1 on external chunk flag (0x80).
            with pytest.raises(SnapshotValidationError, match="External"):
                await store.commit_snapshot(
                    base_rev=0,
                    host_epoch=1,
                    host_id="h1",
                    files=[
                        SnapshotFileSpec(
                            path="world/region/r.0.0.mca",
                            mode="anvil_mca",
                            size_bytes=16_384,
                            blake3_hex=h0,
                            chunks=[
                                SnapshotChunkSpec(
                                    slot_idx=0,
                                    compression_type=COMPRESSION_ZLIB | EXTERNAL_CHUNK_FLAG,
                                    timestamp_sec=10,
                                    payload_size=0,
                                    blob_hash=h0,
                                    codec=BLOB_CODEC_CANONICAL_NBT,
                                    raw_size=len(raw_nbt_0),
                                )
                            ],
                        )
                    ],
                )

            # Valid codec=1 commit!
            mca_spec = SnapshotFileSpec(
                path="world/region/r.0.0.mca",
                mode="anvil_mca",
                size_bytes=20_480,
                blake3_hex=blake3_bytes(b"host-original-mca-hash"),
                chunks=[
                    SnapshotChunkSpec(
                        slot_idx=0,
                        compression_type=COMPRESSION_ZLIB,
                        timestamp_sec=111,
                        payload_size=len(z0_lvl1),
                        blob_hash=h0,
                        codec=BLOB_CODEC_CANONICAL_NBT,
                        raw_size=len(raw_nbt_0),
                    ),
                    SnapshotChunkSpec(
                        slot_idx=7,
                        compression_type=COMPRESSION_ZLIB,
                        timestamp_sec=222,
                        payload_size=len(z1_lvl1),
                        blob_hash=h1,
                        codec=BLOB_CODEC_CANONICAL_NBT,
                        raw_size=len(raw_nbt_1),
                    ),
                ],
            )
            rev1 = await store.commit_snapshot(
                base_rev=0,
                host_epoch=1,
                host_id="h1",
                files=[mca_spec],
            )
            assert rev1.files[0].chunks[0].codec == BLOB_CODEC_CANONICAL_NBT
            assert rev1.files[0].chunks[0].raw_size == len(raw_nbt_0)

            # Reload from SQLite (bypass cache) and verify codec/raw_size roundtrip!
            store._cache_evict([1])
            loaded, _ = await store.get_snapshot(1)
            assert [(c.codec, c.raw_size) for c in loaded.files[0].chunks] == [
                (BLOB_CODEC_CANONICAL_NBT, len(raw_nbt_0)),
                (BLOB_CODEC_CANONICAL_NBT, len(raw_nbt_1)),
            ]

            # Cold archive MUST produce a valid ZLIB .mca whose chunks decompress to exact raw_nbt!
            archive = b"".join([c async for c in store.stream_cold_archive(1)])
            tar_raw = zstandard.ZstdDecompressor().stream_reader(io.BytesIO(archive)).read()
            with tarfile.open(fileobj=io.BytesIO(tar_raw), mode="r:*") as tf:
                extracted_mca = tf.extractfile(tf.getmember("world/region/r.0.0.mca"))
                assert extracted_mca is not None
                cold_mca_bytes = extracted_mca.read()

            parsed_cold = split_mca_chunks(cold_mca_bytes)
            assert len(parsed_cold.occupied_slots) == 2
            s0, s7 = parsed_cold.occupied_slots
            assert (s0.slot_idx, s0.compression_type, s0.timestamp) == (0, COMPRESSION_ZLIB, 111)
            assert (s7.slot_idx, s7.compression_type, s7.timestamp) == (7, COMPRESSION_ZLIB, 222)
            assert zlib.decompress(parsed_cold.blobs[s0.blob_hash]) == raw_nbt_0
            assert zlib.decompress(parsed_cold.blobs[s7.blob_hash]) == raw_nbt_1

            # Materialize MUST ALSO produce a valid ZLIB .mca with identical decoded NBT!
            world_store = WorldStore(tmp_path / "world")
            mat = await store.materialize_to_world_dir(1, world_store)
            assert mat.written_files == 1
            mat_mca_bytes = (world_store.world_dir / "world" / "region" / "r.0.0.mca").read_bytes()
            parsed_mat = split_mca_chunks(mat_mca_bytes)
            assert (
                zlib.decompress(parsed_mat.blobs[parsed_mat.occupied_slots[0].blob_hash])
                == raw_nbt_0
            )
            assert (
                zlib.decompress(parsed_mat.blobs[parsed_mat.occupied_slots[1].blob_hash])
                == raw_nbt_1
            )
        finally:
            await store.close()


# ---------------------------------------------------------------------------
# (e) PackBackend Integration, Packed Whole Streaming, GC & Compaction
# ---------------------------------------------------------------------------


class TestPackfileIntegrationAndCompaction:
    async def test_local_pack_write_dedup_skip_whole_streaming_gc_and_compaction(
        self, tmp_path: Path
    ) -> None:
        packs_dir = tmp_path / "packs"
        backend = LocalPackBackend(packs_dir)
        store = SnapshotStore(
            tmp_path / "snap.db",
            tmp_path / "blobs",
            pack_backend=backend,
            retain_snapshots=1,
            pack_target_bytes=64 * 1024,
        )
        # Lazy dir creation invariant: neither packs_dir nor blobs_dir created in __init__!
        assert not packs_dir.exists()
        assert not store.blobs_dir.exists()

        try:
            keep_blob = b"keep-this-whole-file-" * 200
            dead_blob_1 = b"dead-blob-one-" * 300
            dead_blob_2 = b"dead-blob-two-" * 300
            h_keep = blake3_bytes(keep_blob)
            h_dead1 = blake3_bytes(dead_blob_1)
            h_dead2 = blake3_bytes(dead_blob_2)

            resp1 = await store.put_blob_batch(
                _iter_bytes(
                    encode_blob_batch(
                        [
                            (h_keep, keep_blob, True),
                            (h_dead1, dead_blob_1, True),
                            (h_dead2, dead_blob_2, True),
                        ]
                    )
                )
            )
            assert resp1.stored == 3
            packs_after_first = backend.list_packs()
            assert len(packs_after_first) == 1
            pack1_id = packs_after_first[0]

            # Duplicate batch MUST write 0 new packs!
            resp_dup = await store.put_blob_batch(
                _iter_bytes(
                    encode_blob_batch([(h_keep, keep_blob, False), (h_dead1, dead_blob_1, False)])
                )
            )
            assert resp_dup.stored == 0
            assert resp_dup.deduplicated == 2
            assert backend.list_packs() == [pack1_id]

            # Packed blobs work with read_blob_bytes, iter_blobs_batch, cold archive & materialize.
            assert await store.read_blob_bytes(h_keep) == keep_blob
            assert await store.get_blob_info(h_keep) == (len(keep_blob), True)
            fetched = b"".join([c async for c in store.iter_blobs_batch([h_keep])])
            assert keep_blob in fetched

            # Commit rev 1 with all 3 whole files, test cold-archive & materialize on packed whole!
            await store.commit_snapshot(
                base_rev=0,
                host_epoch=1,
                host_id="h1",
                files=[
                    _whole_spec("world/keep.dat", keep_blob),
                    _whole_spec("world/dead1.dat", dead_blob_1),
                    _whole_spec("world/dead2.dat", dead_blob_2),
                ],
            )
            archive = b"".join([c async for c in store.stream_cold_archive(1)])
            tar_raw = zstandard.ZstdDecompressor().stream_reader(io.BytesIO(archive)).read()
            with tarfile.open(fileobj=io.BytesIO(tar_raw), mode="r:*") as tf:
                f = tf.extractfile(tf.getmember("world/keep.dat"))
                assert f is not None and f.read() == keep_blob

            ws = WorldStore(tmp_path / "world")
            await store.materialize_to_world_dir(1, ws)
            assert (ws.world_dir / "world" / "keep.dat").read_bytes() == keep_blob

            # Commit rev 2 deleting dead1 & dead2 (prunes rev 1) -> GC leaves pack1 > 40% dead.
            await store.commit_snapshot(
                base_rev=1,
                host_epoch=1,
                host_id="h1",
                files=[],
                deleted=["world/dead1.dat", "world/dead2.dat"],
            )
            gc_res = await store.gc_unreferenced_blobs(grace_seconds=0.0)
            assert set(gc_res.hashes) == {h_dead1, h_dead2}
            # pack1 still holds h_keep so pack1 must still exist!
            assert backend.list_packs() == [pack1_id]

            # Pin rev 2 -> compact_packs MUST skip pack1 while rev 2 is pinned!
            with store.pin_rev(2):
                pinned_res = await store.compact_packs(dead_ratio_threshold=0.40)
                assert pinned_res.compacted_packs == 0
                assert backend.list_packs() == [pack1_id]

            # Dry-run reports compaction without modifying disk or DB.
            dry_res = await store.compact_packs(dead_ratio_threshold=0.40, dry_run=True)
            assert isinstance(dry_res, PackCompactResult)
            assert dry_res.dry_run is True
            assert dry_res.compacted_packs == 1
            assert dry_res.moved_blobs == 1
            assert backend.list_packs() == [pack1_id]

            # Real compaction rewrites h_keep to a new pack and deletes old local pack1 immediately.
            compact_res = await store.compact_packs(dead_ratio_threshold=0.40)
            assert compact_res.dry_run is False
            assert compact_res.compacted_packs == 1
            assert compact_res.new_packs == 1
            assert compact_res.moved_blobs == 1
            assert compact_res.deleted_obsolete_packs == 1
            new_packs = backend.list_packs()
            assert len(new_packs) == 1
            assert new_packs[0] != pack1_id
            assert await store.read_blob_bytes(h_keep) == keep_blob

            # Small-pack merge: create 4 tiny packs -> compact_packs(min_small_packs=4) merges to 1!
            tiny_files: list[SnapshotFileSpec] = []
            for idx in range(4):
                payload = f"tiny-pack-item-{idx}-".encode() * 10
                h = blake3_bytes(payload)
                await store.put_blob_batch(_iter_bytes(encode_blob_batch([(h, payload, False)])))
                tiny_files.append(_whole_spec(f"world/tiny_{idx}.dat", payload))
            await store.commit_snapshot(
                base_rev=2,
                host_epoch=1,
                host_id="h1",
                files=tiny_files,
            )
            assert len(backend.list_packs()) == 5
            merge_res = await store.compact_packs(min_small_packs=4)
            assert merge_res.compacted_packs >= 4
            assert merge_res.new_packs == 1
            assert len(backend.list_packs()) == 1
            for spec in tiny_files:
                assert spec.blob_hash is not None
                assert len(await store.read_blob_bytes(spec.blob_hash)) == spec.size_bytes

            # Failed commit_guard on packed put_blob_batch cleans up uncommitted packfile.
            packs_before_abort = backend.list_packs()
            abort_payload = b"aborted-packed-upload-payload"
            h_abort = blake3_bytes(abort_payload)

            async def _reject_guard(_fn: Any) -> Any:
                raise EpochStaleError(1, 2)

            with pytest.raises(EpochStaleError):
                await store.put_blob_batch(
                    _iter_bytes(encode_blob_batch([(h_abort, abort_payload, False)])),
                    commit_guard=_reject_guard,
                )
            assert backend.list_packs() == packs_before_abort
            assert await store.find_missing_blobs([h_abort]) == [h_abort]
        finally:
            await store.close()

    async def test_s3_compaction_and_gc_respect_obsolete_at_grace(self, tmp_path: Path) -> None:
        transport = _InMemoryS3Transport()
        s3_backend = S3PackBackend(
            "https://s3.example.test",
            "world-bucket",
            "AKIAUNITTEST",
            "SECRETUNITTEST",
            transport=transport,
        )
        store = SnapshotStore(
            tmp_path / "s3.db",
            tmp_path / "s3_blobs",
            pack_backend=s3_backend,
            retain_snapshots=1,
            presign_ttl_seconds=300,
        )
        try:
            keep = b"s3-keep-" * 100
            drop = b"s3-drop-" * 400
            h_keep = blake3_bytes(keep)
            h_drop = blake3_bytes(drop)
            await store.put_blob_batch(
                _iter_bytes(encode_blob_batch([(h_keep, keep, True), (h_drop, drop, True)]))
            )
            assert len(transport.objects) == 1
            old_key = next(iter(transport.objects))

            await store.commit_snapshot(
                base_rev=0,
                host_epoch=1,
                host_id="h1",
                files=[_whole_spec("world/keep.dat", keep), _whole_spec("world/drop.dat", drop)],
            )
            await store.commit_snapshot(
                base_rev=1,
                host_epoch=1,
                host_id="h1",
                files=[],
                deleted=["world/drop.dat"],
            )
            await store.gc_unreferenced_blobs(grace_seconds=0.0)

            # Compaction creates new pack, marks old pack obsolete_at, but DOES NOT delete from S3!
            res1 = await store.compact_packs(dead_ratio_threshold=0.40)
            assert res1.compacted_packs == 1
            assert res1.new_packs == 1
            assert res1.deleted_obsolete_packs == 0
            assert old_key in transport.objects
            assert len(transport.objects) == 2

            # Immediate GC still respects presign_ttl + 60s grace (old_key stays in S3!).
            await store.gc_unreferenced_blobs(grace_seconds=0.0)
            assert old_key in transport.objects

            # Age obsolete_at past presign_ttl + 60s (360s) -> next compaction/GC deletes old_key!
            conn = sqlite3.connect(store.db_path)
            conn.execute(
                "UPDATE packs SET obsolete_at = ? WHERE obsolete_at IS NOT NULL",
                (time.time() - 400.0,),
            )
            conn.commit()
            conn.close()

            res2 = await store.compact_packs()
            assert res2.deleted_obsolete_packs == 1
            assert old_key not in transport.objects
            assert len(transport.objects) == 1
            assert await store.read_blob_bytes(h_keep) == keep
        finally:
            await store.close()


# ---------------------------------------------------------------------------
# (f) Delta Manifests, Streaming manifest.zst & Presigned Blob Ranges
# ---------------------------------------------------------------------------


class TestDeltaStreamingManifestAndPresign:
    async def test_delta_manifest_zstd_stream_and_presign_ranges(self, tmp_path: Path) -> None:
        # 1. Start with a loose blob (e.g. migrated/loose), then switch to S3PackBackend for packed.
        db_path = tmp_path / "snap.db"
        blobs_dir = tmp_path / "blobs"
        loose_data = b"loose-blob-fallback-content"
        h_loose = blake3_bytes(loose_data)
        loose_store = SnapshotStore(db_path, blobs_dir, retain_snapshots=2)
        await loose_store.put_blob_batch(
            _iter_bytes(encode_blob_batch([(h_loose, loose_data, False)]))
        )
        await loose_store.commit_snapshot(
            base_rev=0,
            host_epoch=1,
            host_id="h1",
            files=[_whole_spec("world/loose.dat", loose_data)],
        )
        await loose_store.close()

        transport = _InMemoryS3Transport()
        s3_backend = S3PackBackend(
            "https://s3.example.test",
            "world-bucket",
            "AKIAUNITTEST",
            "SECRETUNITTEST",
            transport=transport,
        )
        store = SnapshotStore(
            db_path,
            blobs_dir,
            pack_backend=s3_backend,
            retain_snapshots=2,
            presign_ttl_seconds=240,
        )
        try:
            packed_a = b"packed-alpha-" * 50
            packed_b = b"packed-beta-" * 50
            h_a = blake3_bytes(packed_a)
            h_b = blake3_bytes(packed_b)
            h_missing = blake3_bytes(b"definitely-missing")
            await store.put_blob_batch(
                _iter_bytes(encode_blob_batch([(h_a, packed_a, True), (h_b, packed_b, True)]))
            )
            await store.commit_snapshot(
                base_rev=1,
                host_epoch=1,
                host_id="h1",
                files=[_whole_spec("world/a.dat", packed_a)],
            )
            # Expire F-05 daily_anchor auto-pin on rev 1 (simulating >7d elapsed) so rev 3
            # prunes rev 1 under retain_snapshots=2.
            conn = sqlite3.connect(db_path)
            try:
                conn.execute(
                    "UPDATE snapshots SET pinned_until = NULL, pin_reason = '' WHERE rev = 1"
                )
                conn.commit()
            finally:
                conn.close()
            await store.commit_snapshot(
                base_rev=2,
                host_epoch=1,
                host_id="h1",
                files=[_whole_spec("world/b.dat", packed_b)],
                deleted=["world/loose.dat"],
            )

            # Rev 1 was pruned (retain_snapshots=2) -> delta from pruned base_rev=1 raises 404!
            with pytest.raises(SnapshotNotFoundError):
                await store.get_snapshot_delta(1, 3)

            # Delta from rev 2 -> latest (3): only added b.dat and deleted loose.dat!
            delta = await store.get_snapshot_delta(2)
            assert delta.base_rev == 2
            assert delta.summary.rev == 3
            assert [f.path for f in delta.files] == ["world/b.dat"]
            assert delta.deleted == ["world/loose.dat"]

            # Delta from rev 3 -> 3 is empty!
            empty_delta = await store.get_snapshot_delta(3, 3)
            assert empty_delta.files == []
            assert empty_delta.deleted == []

            # iter_snapshot_manifest_zstd decompresses to exact SnapshotDetailResponse!
            full_rev3, _ = await store.get_snapshot(3)
            zst_bytes = b"".join([c async for c in store.iter_snapshot_manifest_zstd(3)])
            raw_json = zstandard.ZstdDecompressor().stream_reader(io.BytesIO(zst_bytes)).read()
            parsed = SnapshotDetailResponse.model_validate_json(raw_json)
            assert parsed == full_rev3
            assert store._pinned_rev_snapshot() == set()

            # Early close unpins rev cleanly.
            gen = store.iter_snapshot_manifest_zstd(3, chunk_size=1024)
            _ = await anext(gen)
            assert 3 in store._pinned_rev_snapshot()
            await gen.aclose()
            assert store._pinned_rev_snapshot() == set()

            # Missing rev raises SnapshotNotFoundError BEFORE byte 0.
            with pytest.raises(SnapshotNotFoundError):
                async for _ in store.iter_snapshot_manifest_zstd(999):
                    pytest.fail("Should fail before emitting bytes")

            # presign_blob_ranges groups S3 pack ranges, puts loose in fallback, absent in missing.
            presign = await store.presign_blob_ranges([h_a, h_b, h_loose, h_missing])
            assert presign.expires_in == 240
            assert presign.fallback_hashes == [h_loose]
            assert presign.missing_hashes == [h_missing]
            assert len(presign.packs) == 1
            p_entry = presign.packs[0]
            assert p_entry.url.startswith("https://s3.example.test/world-bucket/")
            assert "X-Amz-Signature=" in p_entry.url
            assert {r.blob_hash for r in p_entry.ranges} == {h_a, h_b}
            # Ranges must be sorted by ascending offset and match the actual pack footer!
            offsets = [r.offset for r in p_entry.ranges]
            assert offsets == sorted(offsets)
            pack_key = next(iter(transport.objects))
            footer_entries = {
                e.blob_hash: e for e in parse_pack_footer(transport.objects[pack_key])
            }
            for r in p_entry.ranges:
                fe = footer_entries[r.blob_hash]
                assert (r.offset, r.wire_len, r.raw_len, r.flags) == (
                    fe.data_offset,
                    fe.wire_len,
                    fe.raw_len,
                    fe.flags,
                )
        finally:
            await store.close()

        # LocalPackBackend presign_blob_ranges falls back all existing packed hashes!
        local_store = SnapshotStore(
            tmp_path / "local.db",
            tmp_path / "local_blobs",
            pack_backend=LocalPackBackend(tmp_path / "local_packs"),
        )
        try:
            data = b"local-pack-blob"
            h_data = blake3_bytes(data)
            await local_store.put_blob_batch(
                _iter_bytes(encode_blob_batch([(h_data, data, False)]))
            )
            local_presign = await local_store.presign_blob_ranges([h_data])
            assert local_presign.packs == []
            assert local_presign.fallback_hashes == [h_data]
            assert local_presign.missing_hashes == []
            assert local_presign.expires_in == 0
        finally:
            await local_store.close()


# ---------------------------------------------------------------------------
# (g) SessionStore 2-Phase Lock Decoupling & Phase-2 Barrier Safety
# ---------------------------------------------------------------------------


class TestSessionStoreTwoPhaseDecoupling:
    async def test_fast_reads_never_stall_behind_async_lock_and_detect_external_edits_and_expiry(
        self, tmp_path: Path
    ) -> None:
        now = [datetime.now(UTC)]
        svc = TokenService(_TEST_SECRET)
        session_store = SessionStore(
            tmp_path / "meta",
            svc,
            heartbeat_interval=5,
            lock_timeout=15,
            clock=lambda: now[0],
        )
        c1 = await session_store.claim("host-alpha", "10.0.0.1")
        claims1 = session_store.decode_token(c1.token)

        # Hold SessionStore._get_async_lock() exclusively (simulating a concurrent mutation).
        # Both get_active_session_detail() and verify_active_host_epoch_fast() MUST finish fast!
        async with session_store._get_async_lock():
            t0 = time.monotonic()
            detail = await asyncio.wait_for(session_store.get_active_session_detail(), timeout=0.5)
            epoch = await asyncio.wait_for(
                session_store.verify_active_host_epoch_fast(
                    c1.token, expected_epoch=1, verified=claims1
                ),
                timeout=0.5,
            )
            elapsed = time.monotonic() - t0
            assert elapsed < 0.25
            assert detail["is_locked"] is True
            assert detail["host_id"] == "host-alpha"
            assert detail["host_epoch"] == 1
            assert epoch == 1

        # External modification to session.json (e.g. another process bumps epoch & unlocks)
        # MUST be detected via stat under RLock!
        raw = json.loads(session_store.session_file.read_text(encoding="utf-8"))
        raw["is_locked"] = False
        raw["host_epoch"] = 99
        tmp_ext = session_store.session_file.with_suffix(".ext")
        tmp_ext.write_text(json.dumps(raw), encoding="utf-8")
        os.replace(tmp_ext, session_store.session_file)

        detail_ext = await session_store.get_active_session_detail()
        assert detail_ext["is_locked"] is False
        assert detail_ext["host_epoch"] == 99
        with pytest.raises(EpochStaleError) as stale_exc:
            await session_store.verify_active_host_epoch_fast(
                c1.token, expected_epoch=1, verified=claims1
            )
        assert stale_exc.value.current_epoch == 99

        # Re-claim (epoch 100), then advance clock past lock_timeout -> fast check rejects expired!
        c2 = await session_store.claim("host-beta", "10.0.0.2")
        assert c2.host_epoch == 100
        assert (
            await session_store.verify_active_host_epoch_fast(c2.token, expected_epoch=100) == 100
        )

        now[0] += timedelta(seconds=20)
        with pytest.raises(SessionUnauthorizedError, match="expired"):
            await session_store.verify_active_host_epoch_fast(c2.token, expected_epoch=100)
        detail_exp = await session_store.get_active_session_detail()
        assert detail_exp["is_locked"] is False
        assert detail_exp["host_epoch"] == 100

    async def test_two_phase_commit_barrier_rejects_expired_or_superseded_host_at_phase_2(
        self, tmp_path: Path
    ) -> None:
        now = [datetime.now(UTC) - timedelta(seconds=60)]
        svc = TokenService(_TEST_SECRET)
        session_store = SessionStore(
            tmp_path / "meta",
            svc,
            heartbeat_interval=5,
            lock_timeout=15,
            clock=lambda: now[0],
        )
        snap_store = SnapshotStore(tmp_path / "snap.db", tmp_path / "blobs")
        try:
            c1 = await session_store.claim("host-a", "10.0.0.1")
            data = b"phase-2-barrier-payload"
            h_data = blake3_bytes(data)

            # Phase 1: fast check passes for host-a (epoch 1), blob uploaded outside _async_lock.
            ep = await session_store.verify_active_host_epoch_fast(c1.token, expected_epoch=1)
            assert ep == 1
            await snap_store.put_blob_batch(_iter_bytes(encode_blob_batch([(h_data, data, False)])))

            # Before Phase 2 commit, host-a's lease expires and host-b takes over (epoch 2)!
            now[0] += timedelta(seconds=20)
            c2 = await session_store.claim("host-b", "10.0.0.2")
            assert c2.host_epoch == 2

            # Phase 2 barrier MUST reject host-a with EpochStaleError and NOT commit!
            async def _guard_a(fn: Any) -> Any:
                return await session_store.run_if_active_host(c1.token, fn, expected_epoch=1)

            with pytest.raises(EpochStaleError) as exc_info:
                await snap_store.commit_snapshot(
                    base_rev=0,
                    host_epoch=1,
                    host_id="host-a",
                    files=[_whole_spec("world/level.dat", data)],
                    commit_guard=_guard_a,
                )
            assert exc_info.value.current_epoch == 2
            assert await snap_store.head_rev() == 0

            # Host B (epoch 2) commits cleanly!
            async def _guard_b(fn: Any) -> Any:
                return await session_store.run_if_active_host(c2.token, fn, expected_epoch=2)

            committed = await snap_store.commit_snapshot(
                base_rev=0,
                host_epoch=2,
                host_id="host-b",
                files=[_whole_spec("world/level.dat", data)],
                commit_guard=_guard_b,
            )
            assert committed.summary.rev == 1
            assert committed.summary.host_epoch == 2

            # Advance clock so Host B expires too -> Phase 2 rejects expired Host B!
            now[0] += timedelta(seconds=20)
            with pytest.raises(SessionUnauthorizedError, match="expired"):
                await snap_store.commit_snapshot(
                    base_rev=1,
                    host_epoch=2,
                    host_id="host-b",
                    files=[],
                    deleted=["world/level.dat"],
                    commit_guard=_guard_b,
                )
            assert await snap_store.head_rev() == 1
        finally:
            await snap_store.close()


# ---------------------------------------------------------------------------
# (h) Review Round 1 Regression Tests (Findings 1-6)
# ---------------------------------------------------------------------------


class TestReviewRound1Regressions:
    async def test_read_blob_retries_across_concurrent_pack_relocation(
        self, tmp_path: Path
    ) -> None:
        """Finding 1: live-blob reads retry when LocalPackBackend compaction relocates a pack."""
        import peerhost.server.snapshot_store as ss_mod
        from peerhost.server.pack_store import build_pack_bytes

        payload = b"live-blob-relocated-mid-read-" * 50
        h_live = blake3_bytes(payload)

        relocated: dict[str, Any] = {"done": False, "seq": 0}
        store_holder: dict[str, SnapshotStore] = {}

        class _RelocatingPackBackend(LocalPackBackend):
            def read_range(self, pack_id: str, offset: int, length: int) -> bytes:
                if not relocated["done"]:
                    relocated["done"] = True
                    relocated["seq"] += 1
                    # Simulate concurrent LocalPackBackend compaction finishing between the
                    # blobs lookup and read_range(): write pack2, update SQLite, unlink pack1.
                    new_pid = f"{relocated['seq']:032x}"
                    pack_bytes, entries = build_pack_bytes([(h_live, payload, True)])
                    self.put_pack(new_pid, pack_bytes)
                    entry = entries[0]
                    st = store_holder["store"]
                    with st._write_lock:
                        conn = st._ensure_open_locked()
                        conn.execute("BEGIN IMMEDIATE")
                        conn.execute(
                            "INSERT INTO packs (pack_id, total_bytes, live_bytes, blob_count, "
                            "created_at, sealed, obsolete_at) VALUES (?, ?, ?, 1, ?, 1, NULL)",
                            (new_pid, len(pack_bytes), len(pack_bytes), time.time()),
                        )
                        conn.execute(
                            "UPDATE blobs SET pack_id = ?, pack_offset = ?, "
                            "pack_wire_len = ?, pack_flags = ? WHERE hash = ?",
                            (
                                new_pid,
                                entry.data_offset,
                                entry.wire_len,
                                entry.flags,
                                h_live,
                            ),
                        )
                        conn.execute("DELETE FROM packs WHERE pack_id = ?", (pack_id,))
                        conn.execute("COMMIT")
                    self.delete_pack(pack_id)
                return super().read_range(pack_id, offset, length)

        backend = _RelocatingPackBackend(tmp_path / "packs")
        store = SnapshotStore(tmp_path / "snap.db", tmp_path / "blobs", pack_backend=backend)
        store_holder["store"] = store
        try:
            await store.put_blob_batch(_iter_bytes(encode_blob_batch([(h_live, payload, True)])))
            # read_blob_bytes MUST retry on PackNotFoundError and succeed from new pack!
            assert await store.read_blob_bytes(h_live) == payload
            assert relocated["done"] is True

            # iter_blobs_batch shares _read_blob_bytes_sync and must also survive relocation.
            relocated["done"] = False
            fetched = b"".join([c async for c in store.iter_blobs_batch([h_live])])
            assert payload in fetched

            # Genuinely missing pack (SQLite still points at deleted pack) still raises 404.
            for pid in backend.list_packs():
                backend.delete_pack(pid)
            with pytest.raises(ss_mod.BlobNotFoundError):
                await store.read_blob_bytes(h_live)
        finally:
            await store.close()

    async def test_session_store_no_stat_cache_poisoning_on_concurrent_external_edit(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Finding 2: _read_record_locked & _write_record_locked never poison stat cache."""
        import peerhost.server.session_store as sess_mod

        now = [datetime.now(UTC) - timedelta(seconds=60)]
        svc = TokenService(_TEST_SECRET)
        store = SessionStore(
            tmp_path / "meta",
            svc,
            heartbeat_interval=5,
            lock_timeout=15,
            clock=lambda: now[0],
        )

        def _write_external_session(host_id: str, epoch: int) -> None:
            tmp_ext = store.session_file.with_suffix(".ext.tmp")
            ext_rec = {
                "is_locked": True,
                "host_epoch": epoch,
                "host": {
                    "host_id": host_id,
                    "ip_address": "10.0.0.99",
                    "token_hash": "0" * 64,
                    "token_jti": f"ext-jti-{epoch}",
                },
                "timestamps": {
                    "started_at": now[0].isoformat(),
                    "last_heartbeat": now[0].isoformat(),
                    "expires_at": (now[0] + timedelta(seconds=300)).isoformat(),
                },
            }
            tmp_ext.write_text(json.dumps(ext_rec), encoding="utf-8")
            os.replace(tmp_ext, store.session_file)

        # Case A: external replacement happens right after _read_record_raw() inside
        # _read_record_locked(), BEFORE the post-read stat executes.
        c1 = await store.claim("host-a", "10.0.0.1")
        orig_read_raw = store._read_record_raw
        injected_read = {"done": False}

        def _racy_read_raw() -> dict[str, Any] | None:
            rec = orig_read_raw()
            if not injected_read["done"]:
                injected_read["done"] = True
                _write_external_session("host-ext-read", 99)
            return rec

        monkeypatch.setattr(store, "_read_record_raw", _racy_read_raw)
        store._read_record_locked()
        monkeypatch.setattr(store, "_read_record_raw", orig_read_raw)

        detail_after_read = await store.get_active_session_detail()
        assert detail_after_read["host_id"] == "host-ext-read"
        assert detail_after_read["host_epoch"] == 99
        with pytest.raises(EpochStaleError) as exc_a:
            await store.verify_active_host_epoch_fast(c1.token, expected_epoch=1)
        assert exc_a.value.current_epoch == 99

        # Case B: external replacement happens right after atomic_write_json() inside
        # _write_record_locked(), BEFORE _write_record_locked returns.
        store2 = SessionStore(
            tmp_path / "meta2",
            svc,
            heartbeat_interval=5,
            lock_timeout=15,
            clock=lambda: now[0],
        )
        orig_atomic_write = sess_mod.atomic_write_json
        injected_write = {"done": False}

        def _racy_atomic_write(path: Path, payload: Any, **kwargs: Any) -> None:
            orig_atomic_write(path, payload, **kwargs)
            if path == store2.session_file and not injected_write["done"]:
                injected_write["done"] = True
                tmp_ext = path.with_suffix(".ext2.tmp")
                ext_rec = {
                    "is_locked": True,
                    "host_epoch": 100,
                    "host": {
                        "host_id": "host-ext-write",
                        "ip_address": "10.0.0.100",
                        "token_hash": "1" * 64,
                        "token_jti": "ext-jti-100",
                    },
                    "timestamps": {
                        "started_at": now[0].isoformat(),
                        "last_heartbeat": now[0].isoformat(),
                        "expires_at": (now[0] + timedelta(seconds=300)).isoformat(),
                    },
                }
                tmp_ext.write_text(json.dumps(ext_rec), encoding="utf-8")
                os.replace(tmp_ext, path)

        monkeypatch.setattr(sess_mod, "atomic_write_json", _racy_atomic_write)
        c2 = await store2.claim("host-b", "10.0.0.2")
        monkeypatch.setattr(sess_mod, "atomic_write_json", orig_atomic_write)

        detail_after_write = await store2.get_active_session_detail()
        assert detail_after_write["host_id"] == "host-ext-write"
        assert detail_after_write["host_epoch"] == 100
        with pytest.raises(EpochStaleError) as exc_b:
            await store2.verify_active_host_epoch_fast(c2.token, expected_epoch=1)
        assert exc_b.value.current_epoch == 100

    async def test_delta_and_diff_do_not_load_or_decompress_unchanged_file_versions(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Finding 3: get_snapshot_delta & diff_snapshots never fetch unchanged chunks_zstd."""
        import peerhost.server.snapshot_store as ss_mod

        store = SnapshotStore(tmp_path / "snap.db", tmp_path / "blobs")
        try:

            def _to_mca_spec(
                path: str, mca_raw: bytes
            ) -> tuple[SnapshotFileSpec, dict[str, bytes]]:
                sp = split_mca_chunks(mca_raw)
                return (
                    SnapshotFileSpec(
                        path=path,
                        mode="anvil_mca",
                        size_bytes=len(mca_raw),
                        blake3_hex=blake3_bytes(mca_raw),
                        chunks=[
                            SnapshotChunkSpec(
                                slot_idx=s.slot_idx,
                                compression_type=s.compression_type,
                                timestamp_sec=s.timestamp,
                                payload_size=s.payload_size,
                                blob_hash=s.blob_hash,
                            )
                            for s in sp.occupied_slots
                        ],
                    ),
                    sp.blobs,
                )

            mca_bytes = _make_mca(
                {
                    i: (COMPRESSION_ZLIB, zlib.compress(f"region-chunk-{i}".encode() * 15), 10 + i)
                    for i in range(6)
                }
            )
            mca_spec, mca_blobs = _to_mca_spec("world/region/r.0.0.mca", mca_bytes)
            dirty_v1 = b"dirty-v1"
            dirty_v2 = b"dirty-v2-updated"
            items = [(h, b, False) for h, b in mca_blobs.items()]
            items.extend([(blake3_bytes(dirty_v1), dirty_v1, False)])
            items.extend([(blake3_bytes(dirty_v2), dirty_v2, False)])
            await store.put_blob_batch(_iter_bytes(encode_blob_batch(items)))

            await store.commit_snapshot(
                base_rev=0,
                host_epoch=1,
                host_id="h1",
                files=[mca_spec, _whole_spec("world/dirty.dat", dirty_v1)],
            )
            await store.commit_snapshot(
                base_rev=1,
                host_epoch=1,
                host_id="h1",
                files=[_whole_spec("world/dirty.dat", dirty_v2)],
            )

            traced_sql: list[str] = []
            decode_calls: list[int] = []
            orig_decode = ss_mod._decode_file_version_chunks

            def _counting_decode(chunks_zstd: bytes, chunk_count: int) -> list[SnapshotChunkSpec]:
                decode_calls.append(chunk_count)
                return orig_decode(chunks_zstd, chunk_count)

            monkeypatch.setattr(ss_mod, "_decode_file_version_chunks", _counting_decode)
            assert store._conn is not None
            store._conn.set_trace_callback(traced_sql.append)
            try:
                delta = await store.get_snapshot_delta(1, 2)
                assert [f.path for f in delta.files] == ["world/dirty.dat"]
                assert delta.deleted == []

                diff = await store.diff_snapshots(1, 2)
                assert [e.path for e in diff.modified] == ["world/dirty.dat"]
                assert diff.added == []
                assert diff.deleted == []
            finally:
                store._conn.set_trace_callback(None)

            # Neither get_snapshot_delta nor diff_snapshots may touch file_versions/chunks_zstd
            # for the unchanged anvil_mca file!
            assert decode_calls == []
            fv_queries = [q for q in traced_sql if "file_versions" in q or "chunks_zstd" in q]
            assert fv_queries == [], f"Unexpected eager file_versions SQL: {fv_queries}"

            # Modifying r.0.0.mca in rev 3 MUST still load its file_version and compute exact diff.
            mca_v3 = _make_mca(
                {
                    i: (
                        COMPRESSION_ZLIB,
                        zlib.compress(f"region-chunk-v3-{i}".encode() * 15),
                        20 + i,
                    )
                    for i in range(6)
                }
            )
            mca_spec_v3, blobs_v3 = _to_mca_spec("world/region/r.0.0.mca", mca_v3)
            await store.put_blob_batch(
                _iter_bytes(encode_blob_batch([(h, b, False) for h, b in blobs_v3.items()]))
            )
            await store.commit_snapshot(
                base_rev=2,
                host_epoch=1,
                host_id="h1",
                files=[mca_spec_v3],
            )
            delta23 = await store.get_snapshot_delta(2, 3)
            assert [f.path for f in delta23.files] == ["world/region/r.0.0.mca"]
            assert len(delta23.files[0].chunks) == 6
            diff23 = await store.diff_snapshots(2, 3)
            assert len(diff23.modified) == 1
            assert diff23.modified[0].changed_chunks == 6
        finally:
            await store.close()

    async def test_compact_packs_handles_concurrent_gc_and_releases_write_lock_on_rollback(
        self, tmp_path: Path
    ) -> None:
        """Finding 4: concurrent GC does not abort compaction & rollback delete releases lock."""
        keep = b"compact-keep-blob-" * 60
        dead = b"compact-dead-blob-" * 180
        orphan = b"compact-racy-orphan-" * 60
        h_keep = blake3_bytes(keep)
        h_dead = blake3_bytes(dead)
        h_orphan = blake3_bytes(orphan)

        race_state: dict[str, Any] = {"target_pid": None, "triggered": False}
        delete_lock_held: list[bool] = []
        store_holder: dict[str, SnapshotStore] = {}

        class _InstrumentedPackBackend(LocalPackBackend):
            def read_range(self, pack_id: str, offset: int, length: int) -> bytes:
                if pack_id == race_state["target_pid"] and not race_state["triggered"]:
                    race_state["triggered"] = True
                    # Simulate concurrent GC deleting h_orphan and unlinking pack_id.
                    st = store_holder["store"]
                    with st._write_lock:
                        conn = st._ensure_open_locked()
                        conn.execute("BEGIN IMMEDIATE")
                        conn.execute("DELETE FROM blobs WHERE hash = ?", (h_orphan,))
                        conn.execute("DELETE FROM packs WHERE pack_id = ?", (pack_id,))
                        conn.execute("COMMIT")
                    super().delete_pack(pack_id)
                return super().read_range(pack_id, offset, length)

            def delete_pack(self, pack_id: str) -> None:
                st = store_holder.get("store")
                if st is not None:
                    acquired = st._write_lock.acquire(blocking=False)
                    if acquired:
                        st._write_lock.release()
                    delete_lock_held.append(not acquired)
                super().delete_pack(pack_id)

        backend = _InstrumentedPackBackend(tmp_path / "packs")
        store = SnapshotStore(
            tmp_path / "snap.db",
            tmp_path / "blobs",
            pack_backend=backend,
            retain_snapshots=1,
        )
        store_holder["store"] = store
        try:
            # Pack 1: h_keep + h_dead (GC leaves pack1 > 40% dead).
            await store.put_blob_batch(
                _iter_bytes(encode_blob_batch([(h_keep, keep, True), (h_dead, dead, True)]))
            )
            pack1_id = backend.list_packs()[0]
            await store.commit_snapshot(
                base_rev=0,
                host_epoch=1,
                host_id="h1",
                files=[_whole_spec("world/keep.dat", keep), _whole_spec("world/dead.dat", dead)],
            )
            await store.commit_snapshot(
                base_rev=1,
                host_epoch=1,
                host_id="h1",
                files=[],
                deleted=["world/dead.dat"],
            )
            await store.gc_unreferenced_blobs(grace_seconds=0.0)

            # Pack 2: unreferenced orphan marked > 40% dead so compact_packs selects it too.
            await store.put_blob_batch(_iter_bytes(encode_blob_batch([(h_orphan, orphan, True)])))
            pack2_id = [p for p in backend.list_packs() if p != pack1_id][0]
            with store._write_lock:
                conn = store._ensure_open_locked()
                conn.execute(
                    "UPDATE packs SET live_bytes = 1 WHERE pack_id = ?",
                    (pack2_id,),
                )
                conn.commit()
            race_state["target_pid"] = pack2_id

            # Sub-case A: compact_packs MUST NOT abort when concurrent GC deletes pack2!
            res = await store.compact_packs(dead_ratio_threshold=0.40)
            assert race_state["triggered"] is True
            assert res.compacted_packs == 1
            assert res.moved_blobs == 1
            assert await store.read_blob_bytes(h_keep) == keep

            # Sub-case B: SQLite failure during _flush_compacted_pack rolls back and calls
            # pack_backend.delete_pack(new_pack_id) WITHOUT holding store._write_lock!
            surviving_pack = backend.list_packs()[0]
            with store._write_lock:
                conn = store._ensure_open_locked()
                conn.execute(
                    "UPDATE packs SET live_bytes = 1 WHERE pack_id = ?",
                    (surviving_pack,),
                )
                conn.execute(
                    "CREATE TRIGGER fail_compact_blob_update BEFORE UPDATE ON blobs "
                    "BEGIN SELECT RAISE(ABORT, 'injected compact failure'); END"
                )
                conn.commit()

            delete_lock_held.clear()
            with pytest.raises(sqlite3.IntegrityError, match="injected compact failure"):
                await store.compact_packs(dead_ratio_threshold=0.40)
            # Newly written pack must be deleted, surviving pack preserved, lock NOT held!
            assert backend.list_packs() == [surviving_pack]
            assert delete_lock_held == [False]
        finally:
            await store.close()

    async def test_codec_1_mca_stream_bounds_precomputed_zlib_cache_and_streams_valid_mca(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Finding 5: codec=1 .mca streaming caps precomputed ZLIB buffers and streams valid mca."""
        import peerhost.server.snapshot_store as ss_mod

        store = SnapshotStore(tmp_path / "snap.db", tmp_path / "blobs")
        try:
            # Build 4 incompressible-ish raw NBT payloads (~500 bytes compressed each).
            raw_slots: dict[int, bytes] = {}
            batch_items: list[tuple[str, bytes, bool]] = []
            chunks: list[SnapshotChunkSpec] = []
            for idx in range(4):
                # Deterministic high-entropy payload so zlib output is ~350-450 bytes each.
                raw_nbt = (
                    b"\x0a\x00\x00"
                    + bytes(((idx * 73 + i * 37 + (i * i) % 251) & 0xFF) for i in range(360))
                    + b"\x00"
                )
                raw_slots[idx] = raw_nbt
                h = blake3_bytes(raw_nbt)
                batch_items.append((h, raw_nbt, False))
                chunks.append(
                    SnapshotChunkSpec(
                        slot_idx=idx,
                        compression_type=COMPRESSION_ZLIB,
                        timestamp_sec=100 + idx,
                        payload_size=len(zlib.compress(raw_nbt, level=6)),
                        blob_hash=h,
                        codec=BLOB_CODEC_CANONICAL_NBT,
                        raw_size=len(raw_nbt),
                    )
                )

            await store.put_blob_batch(_iter_bytes(encode_blob_batch(batch_items)))
            spec = SnapshotFileSpec(
                path="world/region/r.0.0.mca",
                mode="anvil_mca",
                size_bytes=HEADER_BYTES + 4 * SECTOR_BYTES,
                blake3_hex=blake3_bytes(b"mca-codec1-bounded"),
                chunks=chunks,
            )
            await store.commit_snapshot(base_rev=0, host_epoch=1, host_id="h1", files=[spec])

            # Cap precomputed ZLIB cache to 400 bytes -> only 1 of 4 slots fits in cache;
            # the other 3 MUST be dropped during planning and recomputed on demand in _mca_iter!
            monkeypatch.setattr(ss_mod, "_MAX_PRECOMPUTED_MCA_ZLIB_BYTES", 400)
            compress_calls = {"count": 0}
            orig_compress = zlib.compress

            def _counting_compress(data: bytes, /, level: int = -1) -> bytes:
                compress_calls["count"] += 1
                return orig_compress(data, level)

            monkeypatch.setattr(ss_mod.zlib, "compress", _counting_compress)

            archive = b"".join([c async for c in store.stream_cold_archive(1)])
            # 4 header-planning compressions + 3 on-demand recomputations = 7 (NOT 4!).
            assert compress_calls["count"] == 7

            tar_raw = zstandard.ZstdDecompressor().stream_reader(io.BytesIO(archive)).read()
            with tarfile.open(fileobj=io.BytesIO(tar_raw), mode="r:*") as tf:
                f = tf.extractfile(tf.getmember("world/region/r.0.0.mca"))
                assert f is not None
                mca_bytes = f.read()

            parsed = split_mca_chunks(mca_bytes)
            assert len(parsed.occupied_slots) == 4
            for slot in parsed.occupied_slots:
                assert slot.compression_type == COMPRESSION_ZLIB
                assert zlib.decompress(parsed.blobs[slot.blob_hash]) == raw_slots[slot.slot_idx]
        finally:
            await store.close()

    async def test_orphan_staging_grace_zero_enforces_max_orphan_bytes_immediately(
        self, tmp_path: Path
    ) -> None:
        """Finding 6: orphan_staging_grace_seconds=0.0 disables auto-scaling on empty store."""
        cap = 16 * 1024 * 1024  # 16 MiB (at the >= 16 MiB auto-scale threshold!)
        store = SnapshotStore(
            tmp_path / "snap.db",
            tmp_path / "blobs",
            max_orphan_blob_bytes=cap,
            orphan_staging_grace_seconds=0.0,
        )
        try:
            assert store.max_staging_blob_bytes == cap
            # Single 18 MiB batch (two 9 MiB blobs) on EMPTY store (stale_orphan == 0) MUST fail!
            blob_a = b"a" * (9 * 1024 * 1024)
            blob_b = b"b" * (9 * 1024 * 1024)
            with pytest.raises(BlobQuotaExceededError):
                await store.put_blob_batch(
                    _iter_bytes(
                        encode_blob_batch(
                            [
                                (blake3_bytes(blob_a), blob_a, False),
                                (blake3_bytes(blob_b), blob_b, False),
                            ]
                        )
                    )
                )
        finally:
            await store.close()


class TestFinalAuditFixWaveSnapshotStore:
    async def test_codec1_rejects_zero_payload_size_and_aggregate_raw_size_cap(
        self, tmp_path: Path
    ) -> None:
        store = SnapshotStore(
            tmp_path / "snap.db",
            tmp_path / "blobs",
            max_file_assembly_bytes=65_536,
        )
        try:
            raw_nbt = b"\x0a\x00\x00" + (b"nbt-payload-" * 3000)  # 36,003 bytes
            h = blake3_bytes(raw_nbt)
            z = zlib.compress(raw_nbt, level=6)
            await store.put_blob_batch(_iter_bytes(encode_blob_batch([(h, raw_nbt, True)])))

            # 1. codec=1 with payload_size == 0 MUST be rejected.
            with pytest.raises(SnapshotValidationError, match="payload_size"):
                await store.commit_snapshot(
                    base_rev=0,
                    host_epoch=1,
                    host_id="h1",
                    files=[
                        SnapshotFileSpec(
                            path="world/region/r.0.0.mca",
                            mode="anvil_mca",
                            size_bytes=16_384,
                            blake3_hex=h,
                            chunks=[
                                SnapshotChunkSpec(
                                    slot_idx=0,
                                    compression_type=COMPRESSION_ZLIB,
                                    timestamp_sec=10,
                                    payload_size=0,
                                    blob_hash=h,
                                    codec=BLOB_CODEC_CANONICAL_NBT,
                                    raw_size=len(raw_nbt),
                                )
                            ],
                        )
                    ],
                )

            # 2. Aggregate sum(raw_size) > max_mca_bytes (2 * 36,003 = 72,006 > 65,536) MUST reject!
            with pytest.raises(SnapshotValidationError, match="raw_size"):
                await store.commit_snapshot(
                    base_rev=0,
                    host_epoch=1,
                    host_id="h1",
                    files=[
                        SnapshotFileSpec(
                            path="world/region/r.0.0.mca",
                            mode="anvil_mca",
                            size_bytes=16_384,
                            blake3_hex=h,
                            chunks=[
                                SnapshotChunkSpec(
                                    slot_idx=0,
                                    compression_type=COMPRESSION_ZLIB,
                                    timestamp_sec=10,
                                    payload_size=len(z),
                                    blob_hash=h,
                                    codec=BLOB_CODEC_CANONICAL_NBT,
                                    raw_size=len(raw_nbt),
                                ),
                                SnapshotChunkSpec(
                                    slot_idx=1,
                                    compression_type=COMPRESSION_ZLIB,
                                    timestamp_sec=11,
                                    payload_size=len(z),
                                    blob_hash=h,
                                    codec=BLOB_CODEC_CANONICAL_NBT,
                                    raw_size=len(raw_nbt),
                                ),
                            ],
                        )
                    ],
                )
        finally:
            await store.close()

    async def test_codec1_duplicate_blob_hash_memoized_once_deadline_and_level9_fallback(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import peerhost.server.snapshot_store as ss_mod
        from peerhost.shared.anvil import MAX_INLINE_PAYLOAD_BYTES

        store = SnapshotStore(tmp_path / "snap.db", tmp_path / "blobs")
        try:
            raw_nbt = b"\x0a\x00\x00" + (b"duplicate-slot-canonical-" * 40) + b"\x00"
            h = blake3_bytes(raw_nbt)
            z_len = len(zlib.compress(raw_nbt, level=6))
            await store.put_blob_batch(_iter_bytes(encode_blob_batch([(h, raw_nbt, True)])))

            chunks = [
                SnapshotChunkSpec(
                    slot_idx=idx,
                    compression_type=COMPRESSION_ZLIB,
                    timestamp_sec=100 + idx,
                    payload_size=z_len,
                    blob_hash=h,
                    codec=BLOB_CODEC_CANONICAL_NBT,
                    raw_size=len(raw_nbt),
                )
                for idx in range(64)
            ]
            spec = SnapshotFileSpec(
                path="world/region/r.0.0.mca",
                mode="anvil_mca",
                size_bytes=HEADER_BYTES + 64 * SECTOR_BYTES,
                blake3_hex=blake3_bytes(b"dup64"),
                chunks=chunks,
            )
            await store.commit_snapshot(base_rev=0, host_epoch=1, host_id="h1", files=[spec])

            compress_calls = {"count": 0}
            orig_compress = zlib.compress

            def _counting_compress(data: bytes, /, level: int = -1) -> bytes:
                compress_calls["count"] += 1
                return orig_compress(data, level)

            monkeypatch.setattr(ss_mod.zlib, "compress", _counting_compress)
            archive = b"".join([c async for c in store.stream_cold_archive(1)])
            # Shared blob across 64 slots MUST be compressed only ONCE!
            assert compress_calls["count"] == 1
            assert len(archive) > 0

            # Expired monotonic deadline MUST abort _prepare_spec_chunk_stream_sync cleanly!
            with pytest.raises(TimeoutError):
                store._prepare_spec_chunk_stream_sync(spec, deadline=time.monotonic() - 1.0)

            # Level-6 > MAX_INLINE_PAYLOAD_BYTES falls back deterministically to level-9!
            level9_calls: list[int] = []

            def _oversized_lvl6(data: bytes, /, level: int = -1) -> bytes:
                level9_calls.append(level)
                if level == 6:
                    return b"x" * (MAX_INLINE_PAYLOAD_BYTES + 1)
                return orig_compress(data, level)

            monkeypatch.setattr(ss_mod.zlib, "compress", _oversized_lvl6)
            expected_size, chunk_iter = store._prepare_spec_chunk_stream_sync(spec)
            assert expected_size == HEADER_BYTES + 64 * SECTOR_BYTES
            assert b"".join(chunk_iter)
            assert level9_calls == [6, 9]
        finally:
            await store.close()

    async def test_orphan_staging_autoscale_cap_config_wiring_and_no_infinite_refresh(
        self, tmp_path: Path
    ) -> None:
        from peerhost.server.app import create_app
        from peerhost.server.config import DEFAULT_MAX_ORPHAN_BLOB_BYTES, ServerSettings

        # 1. Explicit lower max_orphan_blob_bytes (32 MiB) MUST NOT expand to 4 GiB!
        low_32m = 32 * 1024 * 1024
        s_32m = SnapshotStore(
            tmp_path / "s32m.db",
            tmp_path / "s32m_blobs",
            max_orphan_blob_bytes=low_32m,
        )
        assert s_32m.max_staging_blob_bytes == low_32m

        # 2. Default 512 MiB auto-scales to 4 GiB, capped by max_world_bytes when configured!
        s_default = SnapshotStore(
            tmp_path / "sdef.db",
            tmp_path / "sdef_blobs",
            max_orphan_blob_bytes=DEFAULT_MAX_ORPHAN_BLOB_BYTES,
        )
        assert s_default.max_staging_blob_bytes == 4 * 1024 * 1024 * 1024

        s_capped = SnapshotStore(
            tmp_path / "scap.db",
            tmp_path / "scap_blobs",
            max_orphan_blob_bytes=DEFAULT_MAX_ORPHAN_BLOB_BYTES,
            max_world_bytes=1024 * 1024 * 1024,
        )
        assert s_capped.max_staging_blob_bytes == 1024 * 1024 * 1024

        # 3. ServerSettings exposes max_staging_blob_bytes & orphan_staging_grace_seconds -> app!
        cfg = ServerSettings(
            repo_root=tmp_path,
            storage_dir=tmp_path / "storage",
            secret_key="s" * 40,
            api_key="a" * 32,
            max_staging_blob_bytes=123_456_789,
            orphan_staging_grace_seconds=45.0,
        )
        app = create_app(cfg)
        try:
            assert app.state.snapshot_store.max_staging_blob_bytes == 123_456_789
            assert app.state.snapshot_store.orphan_staging_grace_seconds == pytest.approx(45.0)
        finally:
            app.state.snapshot_store.close_sync()

        # 4. Repeated re-uploads CANNOT keep orphan blobs alive past orphan_staging_grace_seconds!
        for use_pack in (False, True):
            sub = tmp_path / ("packed" if use_pack else "loose")
            backend = LocalPackBackend(sub / "packs") if use_pack else None
            store = SnapshotStore(
                sub / "snap.db",
                sub / "blobs",
                pack_backend=backend,
                max_orphan_blob_bytes=1000,
                max_staging_blob_bytes=3000,
                orphan_staging_grace_seconds=60.0,
            )
            try:
                # Staging overflow (> max_orphan_blob_bytes): ZERO refreshes allowed!
                b1 = b"A" * 800
                b2 = b"B" * 800
                h1, h2 = blake3_bytes(b1), blake3_bytes(b2)
                await store.put_blob_batch(
                    _iter_bytes(encode_blob_batch([(h1, b1, False), (h2, b2, False)]))
                )
                old_ts = time.time() - 120.0
                conn = sqlite3.connect(store.db_path)
                conn.execute(
                    "UPDATE blobs SET created_at = ? WHERE hash IN (?, ?)",
                    (old_ts, h1, h2),
                )
                conn.commit()
                conn.close()

                # Re-uploading existing staging-overflow blobs MUST NOT bump created_at!
                await store.put_blob_batch(_iter_bytes(encode_blob_batch([(h1, b1, False)])))
                conn = sqlite3.connect(store.db_path)
                ts_after = float(
                    conn.execute("SELECT created_at FROM blobs WHERE hash = ?", (h1,)).fetchone()[0]
                )
                conn.close()
                assert ts_after == pytest.approx(old_ts)

                gc_res = await store.gc_unreferenced_blobs(grace_seconds=60.0)
                assert gc_res.deleted_blobs == 2

                # Even below max_orphan_blob_bytes, repeated re-uploads CANNOT keep alive forever!
                b3 = b"C" * 400
                h3 = blake3_bytes(b3)
                await store.put_blob_batch(_iter_bytes(encode_blob_batch([(h3, b3, False)])))
                conn = sqlite3.connect(store.db_path)
                conn.execute("UPDATE blobs SET created_at = ? WHERE hash = ?", (old_ts, h3))
                conn.commit()
                conn.close()
                # Re-upload #1 (allowed at most once under v3 compat)
                await store.put_blob_batch(_iter_bytes(encode_blob_batch([(h3, b3, False)])))
                # Age past grace again and re-upload #2 -> MUST NOT refresh!
                conn = sqlite3.connect(store.db_path)
                conn.execute("UPDATE blobs SET created_at = ? WHERE hash = ?", (old_ts, h3))
                conn.commit()
                conn.close()
                await store.put_blob_batch(_iter_bytes(encode_blob_batch([(h3, b3, False)])))
                conn = sqlite3.connect(store.db_path)
                ts_after_2 = float(
                    conn.execute("SELECT created_at FROM blobs WHERE hash = ?", (h3,)).fetchone()[0]
                )
                conn.close()
                assert ts_after_2 == pytest.approx(old_ts)
                gc_res2 = await store.gc_unreferenced_blobs(grace_seconds=60.0)
                assert gc_res2.deleted_blobs == 1
            finally:
                await store.close()

    async def test_prepend_first_chunk_aclose_without_anext_closes_inner_and_unpins(
        self, tmp_path: Path
    ) -> None:
        from peerhost.server.api.deps import prepend_first_chunk

        store = SnapshotStore(tmp_path / "snap.db", tmp_path / "blobs")
        try:
            raw = b"pin-test-content"
            h = blake3_bytes(raw)
            await store.put_blob_batch(_iter_bytes(encode_blob_batch([(h, raw, False)])))
            await store.commit_snapshot(
                base_rev=0,
                host_epoch=1,
                host_id="h1",
                files=[
                    SnapshotFileSpec(
                        path="world/level.dat",
                        mode="whole",
                        size_bytes=len(raw),
                        blake3_hex=h,
                        blob_hash=h,
                    )
                ],
            )
            inner = store.iter_snapshot_manifest_zstd(1).__aiter__()
            first = await inner.__anext__()
            assert 1 in (await store.get_stats()).pinned_revs

            wrapped = prepend_first_chunk(first, inner)
            # Close WITHOUT ever awaiting wrapped.__anext__()!
            aclose = getattr(wrapped, "aclose", None)
            assert callable(aclose)
            await aclose()
            assert 1 not in (await store.get_stats()).pinned_revs
        finally:
            await store.close()

    async def test_cancellation_mid_pin_never_leaks_pinned_revs(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import anyio

        store = SnapshotStore(tmp_path / "snap.db", tmp_path / "blobs")
        try:
            raw = b"cancel-pin-test"
            h = blake3_bytes(raw)
            await store.put_blob_batch(_iter_bytes(encode_blob_batch([(h, raw, False)])))
            await store.commit_snapshot(
                base_rev=0,
                host_epoch=1,
                host_id="h1",
                files=[
                    SnapshotFileSpec(
                        path="world/level.dat",
                        mode="whole",
                        size_bytes=len(raw),
                        blake3_hex=h,
                        blob_hash=h,
                    )
                ],
            )
            orig_run_sync = anyio.to_thread.run_sync

            async def _cancel_after_pin(func: Any, *args: Any, **kwargs: Any) -> Any:
                await orig_run_sync(func, *args, **kwargs)
                raise asyncio.CancelledError

            # 1. materialize_to_world_dir unpins even when cancelled right after worker returns.
            ws = WorldStore(tmp_path / "world")
            with monkeypatch.context() as mp:
                mp.setattr(anyio.to_thread, "run_sync", _cancel_after_pin)
                with pytest.raises(asyncio.CancelledError):
                    await store.materialize_to_world_dir(1, ws)
            assert (await store.get_stats()).pinned_revs == ()

            # 2. stream_cold_archive unpins and releases semaphore on cancellation right after pin.
            with monkeypatch.context() as mp:
                mp.setattr(anyio.to_thread, "run_sync", _cancel_after_pin)
                with pytest.raises(asyncio.CancelledError):
                    async for _ in store.stream_cold_archive(1):
                        pass
            assert (await store.get_stats()).pinned_revs == ()

            # 3. iter_snapshot_manifest_zstd unpins and releases semaphore on cancellation too!
            with monkeypatch.context() as mp:
                mp.setattr(anyio.to_thread, "run_sync", _cancel_after_pin)
                with pytest.raises(asyncio.CancelledError):
                    async for _ in store.iter_snapshot_manifest_zstd(1):
                        pass
            assert (await store.get_stats()).pinned_revs == ()
        finally:
            await store.close()

    def test_corrupt_empty_chunks_zstd_raises_and_presign_probe_fails_closed(
        self, tmp_path: Path
    ) -> None:
        import peerhost.server.snapshot_store as ss_mod

        assert ss_mod._MANIFEST_STREAM_FILE_BATCH == 32

        with pytest.raises(ss_mod.SnapshotStoreError, match="Corrupted"):
            list(ss_mod._iter_file_version_chunk_tuples(b"", 3))
        with pytest.raises(ss_mod.SnapshotStoreError, match="Corrupted"):
            list(ss_mod._iter_file_version_chunk_hashes(b"", 3))

        class _FlakyPresignBackend:
            def __init__(self) -> None:
                self.calls = 0

            def put_pack(self, pack_id: str, data: bytes) -> None:
                pass

            def read_range(self, pack_id: str, offset: int, length: int) -> bytes:
                return b""

            def delete_pack(self, pack_id: str) -> None:
                pass

            def list_packs(self) -> list[str]:
                return []

            def presign_get_url(self, pack_id: str, expires_seconds: int = 300) -> str | None:
                self.calls += 1
                if self.calls == 1:
                    raise RuntimeError("transient probe error")
                return "https://s3.example.com/presigned"

            def close(self) -> None:
                pass

        flaky = _FlakyPresignBackend()
        store = SnapshotStore(tmp_path / "snap.db", tmp_path / "blobs", pack_backend=flaky)
        # First probe raises -> fails closed (True) and does NOT permanently cache False!
        assert store._backend_requires_presign_grace() is True
        assert store._backend_supports_presign_cache is None
        # Second probe succeeds -> caches True!
        assert store._backend_requires_presign_grace() is True
        assert store._backend_supports_presign_cache is True

