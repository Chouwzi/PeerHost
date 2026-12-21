# PeerHost World Scaling & Storage Optimization Design Spec (v2 — Post Red-Team Hardening)

**Date:** 2026-12-20  
**Branch:** `feature/world-scaling-storage` (targeting `develop`, SemVer `v3.1.0` backward-compatible minor release)  
**Research & Adversarial Baseline:** 2-wave 4-agent research/critique (`PeerHost_World_Scaling_Research_Critique.md`) + Pre-Implementation Spec/Plan Red-Team Audit (B1–B8, S1–S5 resolved).

---

## 1. Intent & Goals

Enable PeerHost to run **5 GB – 50+ GB** Minecraft worlds and **5 – 100+ players** reliably on small VPS Coordinator nodes (`512 MiB – 1 GiB RAM`, `20 – 40 GiB SSD`) without exhausting VPS disk, ext4 inodes, VPS RAM, Host upload bandwidth, or friend PC storage — while keeping `./setup.sh` a 1-command zero-external-account experience by default.

### Goals
1. **Unblock multi-GB worlds (Phase A):** Remove every hard cliff verified in `v3.0.0` (512 MiB orphan brick, zero auto-GC, 16 MiB manifest cap, 4-tree VPS RAM OOM, 2 GiB cold-clone hard fail, 32 MiB commit cap, Standby full-world rehash & RAM OOM, v2+v3 double upload, `SessionStore._async_lock` commit stall, restricted/admin static file sync split-brain, 4 KiB non-`.mca` chunk explosion, sequential Gate player move).
2. **Shrink world size by 50–85% on BOTH VPS and Host/Standby PCs (Phase B):** Block verified mod/plugin bloat traps (`DistantHorizons.sqlite*`, web maps, `CoreProtect`, `.hprof`, WAL/SHM, backup plugins) in `SyncPolicy`, and ship a strictly offline, safety-guarded Anvil chunk pruner & `.mca` compactor.
3. **Eliminate ext4 inodes, add 40–52% Zstd storage/transport compression & optional cloud offload (Phase C):** Introduce immutable 16 MiB `.phpack` packfiles (`PACK_BACKEND=local` default, optional `PACK_BACKEND=s3` for Cloudflare R2 / Backblaze B2 / S3 / Garage via zero-dependency synchronous `httpx` SigV4 + presigned `Range` GETs) and opt-in client-side canonical NBT (`codec=1`) Zstd compression.
4. **Scale to 20–100+ players without multiplying disk (Phase A):** Enforce Coordinator-assigned Top-K Standby `sync_lease` (`K = 2`) with corrected dynamic disk eligibility (`disk_free_mb + local_world_mb >= ceil(world_mb * 1.5) + max(min_disk_mb, 2048)`), incumbency hysteresis, and cache retention on demotion.

### Non-Goals / Explicitly Rejected Approaches
- **No Anvil LZ4 restore/default** (`+20–55%` larger `.mca` on disk, `+45–71%` larger VPS blobs).
- **No Linear (`.linear`) / `B_LINEAR` / Slime (`.slime`)** on-disk world formats.
- **No FUSE / WinFsp / `s3fs` / `rclone mount` / `JuiceFS`** under live Minecraft servers.
- **No direct P2P Host-to-Standby primary replication**.
- **No server-side ZLIB, `lz4-java`, or NBT decompression** (decompression bomb OOM vector on 512 MiB VPS). Note: outbound ZLIB *compression* of verified `codec=1` raw NBT during cold-archive/materialization is bounded CPU/RAM with zero decompression-bomb risk.
- **No `boto3` or heavy new mandatory dependencies; zero bloat in `[launcher]` (`requests`-only).**
- **Zero emojis** in code, CLI, UI, or docs.

---

## 2. Global Invariants & Backward Compatibility Constraints

Every task MUST preserve these exact invariants verified by the existing 1,658-test suite:

1. **Zero regressions on existing tests:** All 1,658 existing Python tests, 15 Java 21 security tests, and frontend `verify-design.mjs` / `tsc` / `vite build` checks remain green.
2. **SQLite compatibility (`snapshots.db`):**
   - `blobs`, `snapshot_files`, and `snapshot_chunks` MUST remain real tables with FK integrity (`INSERT INTO snapshot_chunks ...` with unknown `blob_hash` raises `sqlite3.IntegrityError`; `BEFORE DELETE ON blobs` trigger fires on GC; `SELECT ref_count FROM blobs` & `UPDATE blobs SET created_at` keep working).
   - Automatic idempotent migration from `_SCHEMA_VERSION = "1"` -> `"2"` on `SnapshotStore.open()` using `PRAGMA foreign_keys=OFF` outside transaction -> rebuild `snapshot_files` safely -> `PRAGMA foreign_key_check` -> `COMMIT` -> restore `PRAGMA foreign_keys=ON` in `finally:`.
   - `SnapshotStore.__init__(..., pack_backend=None)` defaults to `None` (loose mode) so direct unit tests in `test_snapshot_store.py` stay 100% green, while `ServerSettings.pack_backend = "local"` wires `LocalPackBackend` lazily (never `mkdir()` in `__init__`!) in `create_app()` and seamlessly reads both loose (`pack_id IS NULL`) and packed (`pack_id IS NOT NULL`) blobs.
3. **Wire & API contracts:**
   - `GET /world/session` returns exact 2 keys: `["is_locked", "host_id"]`.
   - `GET /admin/api/telemetry` returns exact 27 keys.
   - `ADMIN_MUTABLE_SETTING_KEYS` keeps its exact 14-tuple.
   - `SSE_EVENT_NAMES` keeps its exact 10-tuple.
   - `CoordinatorPort` keeps exact v2 signatures (`heartbeat(self, token)`).
   - `DeltaCoordinatorPort` stays frozen at its exact v3.0.0 method set; new scaling methods live on additive `ScalingCoordinatorPort(DeltaCoordinatorPort, Protocol)`.
   - `SnapshotChunkSpec` and `PeerMetricsReport` use `@model_serializer(mode="wrap")` to omit zero-default new fields (`codec=0, raw_size=0`, `local_world_mb=0`) so v3.0.0 `extra="forbid"` peers/servers interoperate cleanly!
   - `ClientSettings` preserves all 27 existing v3 default values.
   - `mode="fixed_4k"` keeps `FIXED_BLOCK_BYTES = 4096` validation intact (and malformed `.mca` fallback in `SnapshotManager` stays `fixed_4k`); larger fixed blocks use `"fixed_64k"` (`FIXED_64K_BLOCK_BYTES = 65_536`) strictly for non-`.mca` files `>= 64 KiB`.
   - `peerhost.shared.__init__`, `shared/anvil.py`, `shared/phb1.py`, and `shared/nbt_codec.py` MUST NOT import `blake3` or `zstandard` at module import time (lazy import only).
   - Optional `isal` MUST be imported via `importlib.import_module("isal.isal_zlib")` inside `try/except ImportError` (zero `mypy --warn-unused-ignores` warnings).
   - `StandbyCandidate.breakdown` continues to satisfy `sum(breakdown.values()) == pytest.approx(score, abs=1e-4)`.
   - `sync_mod._verify_single_zstd_frame_sync` retains its exact signature and 64-byte slice contract for unit tests; cold-clone extraction security errors (`IntegrityError`, `PathTraversalError`, tar/PAX/zstd-ratio bombs) remain strictly fail-closed!

---

## 3. Hardened Architecture Across Phases A, B, and C

### 3.1 Phase B — SyncPolicy Bloat Exclusions (`src/peerhost/shared/policy.py`)
Append verified mod/plugin bloat globs to `DEFAULT_IGNORED_PATTERNS` (preserving existing `ftbbackups*/*` and all existing patterns):
- `DistantHorizons.sqlite*`
- `bluemap/web/maps/*`, `plugins/bluemap/web/maps/*`, `plugins/dynmap/web/tiles/*`, `plugins/squaremap/web/tiles/*`, `plugins/pl3xmap/web/tiles/*`
- `plugins/coreprotect/database.db*`, `*.db-wal`, `*.db-shm`, `*.sqlite-wal`, `*.sqlite-shm`
- `*.hprof`, `ftbackups*/*`, `aromabackup/*`, `drivebackup/*`, `ebackup/*`, `serverbackup/*`
- `local/ftbchunks/data/*`, `xaero/*`, `xaeroworldmap/*`, `journeymap/*`, `voicechat_recordings/*`

### 3.2 Phase A + C — `fixed_64k`, Wire Schemas & Client-Side NBT Codec (`shared/anvil.py`, `shared/nbt_codec.py`, `shared/protocol.py`)
- `anvil.py`: `FIXED_64K_BLOCK_BYTES = 65_536`, `BLOB_CODEC_RAW = 0`, `BLOB_CODEC_CANONICAL_NBT = 1`.
- `protocol.py`:
  - `SnapshotFileMode = Literal["whole", "fixed_4k", "fixed_64k", "anvil_mca", "anvil_empty"]`.
  - `SnapshotChunkSpec`: additive `codec: int = Field(default=0, ge=0, le=1)` and `raw_size: int = Field(default=0, ge=0, le=MAX_SQLITE_INT64)` with `@model_serializer(mode="wrap")` omitting `codec` & `raw_size` when both are `0`.
  - `PeerMetricsReport`: additive `local_world_mb: int = Field(default=0, ge=0, le=MAX_PEER_DISK_MB)` (added to `_reject_booleans`), with `@model_serializer(mode="wrap")` omitting `local_world_mb` when `0`.
  - `PeerRankEntry`: additive `sync_lease: bool = True`.
  - `SnapshotDeltaResponse`, `PresignedPackRange`, `PresignedPackEntry`, `BlobPresignRequest`, `BlobPresignResponse`.
- `nbt_codec.py` (strictly client-side):
  - `decode_anvil_chunk_nbt(compression_type, payload, *, max_raw_bytes=16 MiB)` (bounded streaming ZLIB/GZIP/UNCOMPRESSED/LZ4Block with strict 16 MiB cap).
  - `encode_anvil_chunk_zlib(raw_nbt, *, level=6)` (uses `importlib.import_module("isal.isal_zlib")` if available, else stdlib `zlib`; never LZ4!).
  - Bounded GZIP helper (`decompress_gzip_bounded(data, max_raw_bytes=16 MiB)`) for `level.dat`, `chunks.dat`, `chunk_tickets.dat`.
  - Structural NBT reader (`MAX_NBT_DEPTH = 64`, `MAX_RAW_NBT_BYTES = 16 MiB`):
    - `parse_chunk_prune_metadata(raw_nbt) -> ChunkPruneInfo(inhabited_time, has_block_entities, palette_blocks, status)`
    - `parse_entities_have_protected(raw_nbt) -> bool`
    - `parse_level_dat_spawn(raw_bytes) -> tuple[int, int] | None` (supports legacy `Data.SpawnX/Z` converted via floor `>> 4` AND MC 1.21.9+/26.1+ `Data.spawn.pos` `TAG_Int_Array`).
    - `parse_forced_chunks(raw_bytes) -> set[tuple[int, int]]`: **signed 32-bit unpack** via `struct.unpack("<ii", struct.pack("<q", val))` so negative `cx` AND `cz` unpack accurately!
    - `parse_chunk_tickets_forced(raw_bytes) -> set[tuple[int, int]]` (1.21.5+/26.1+ `data/minecraft/chunk_tickets.dat`).

### 3.3 Phase C — Immutable Packfile Store (`src/peerhost/server/pack_store.py`)
- **Pack ID format:** bare lowercase 32-hex `^[0-9a-f]{32}$`; filename `{pack_id}.phpack`.
- **Binary format (`PHPK` v1):**
  - Header (8 B): `b"PHPK" + bytes([1, 0, 0, 0])`.
  - Entries: `[flags(1B), blake3(32B), raw_len(4B BE), wire_len(4B BE), wire_bytes(wire_len)]` (`flags`: `0x00` raw, `0x01` zstd).
  - Footer: `zstd(compact JSON list of {"h","o","wl","rl","f"})` + `footer_len(4B BE)` + `b"PKFT"` (4 B).
  - Hardened parser: checks `len >= 16`, `0 < footer_len <= 4 MiB`, `8 + footer_len + 8 <= len`, `decompress_zstd_strict` (`max_raw_bytes = 16 MiB`), rejects duplicate hashes, bools, `o < 49`, `o + wl > footer_start`, `wl > MAX_PHB1_BLOB_BYTES`, `raw_len != wire_len` when `flags == 0`.
- **Synchronous `PackBackend` Protocol (with `close() -> None`):**
  - `LocalPackBackend(packs_dir: Path)`: **zero `mkdir()` in `__init__`**; `put_pack` creates `packs_dir` lazily, rejects symlinks, writes temp + 1 `fsync` + `os.replace`; `read_range` opens `O_RDONLY | O_NOFOLLOW`, validates `offset + length <= st_size`, loops `os.pread` against short reads (with Windows `lseek+read` fallback); `list_packs` returns bare 32-hex IDs; `presign_get_url` returns `None`.
  - `S3PackBackend(...)`: synchronous `httpx.Client` (`trust_env=False`, `follow_redirects=False`, injectable `transport: httpx.BaseTransport | None`, injectable `clock`), strict HTTPS unless `allow_insecure_http=True`, AWS SigV4 with RFC 3986 uppercase encoding (`safe="-_.~/"`), canonical sorted query, default-port omission on `Host`, `UNSIGNED-PAYLOAD` presigned `GET` URLs (`X-Amz-Expires` clamped `1..3600`), **regex + `html.unescape` paginated `ListObjectsV2` parser** (zero `xml.etree.ElementTree`, zero XXE, Bandit-clean, full `continuation-token` pagination), clear error on `RequestTimeTooSkewed`.

### 3.4 Phase A + C — `SnapshotStore` Schema v2 & 2-Phase Lock Decoupling (`snapshot_store.py`, `session_store.py`)
- **Schema v2 Migration:**
  - `blobs` adds columns `codec`, `raw_size`, `pack_id`, `pack_offset`, `pack_wire_len`, `pack_flags`.
  - `packs(pack_id PK, total_bytes, live_bytes, blob_count, created_at, sealed, obsolete_at REAL NULL) WITHOUT ROWID`.
  - `file_versions(version_id PK, mode, size_bytes, sha256_hex, blake3_hex, blob_hash NULL REFERENCES blobs(hash), chunk_count, chunks_zstd BLOB, ref_count INTEGER NOT NULL DEFAULT 0 CHECK (ref_count >= 0)) WITHOUT ROWID`.
  - `snapshot_files` adds `version_id TEXT NULL REFERENCES file_versions(version_id)` and widened mode `CHECK` (`fixed_64k`), migrated cleanly under `PRAGMA foreign_keys=OFF` + `PRAGMA foreign_key_check`.
  - `snapshot_chunks` stays a real table with all original FKs; new commits store chunk specs inside deduplicated `file_versions.chunks_zstd` and maintain `file_versions.ref_count` + `blobs.ref_count` accurately in `O(dirty_files)`!
  - Pinned-rev GC scan inspects `snapshot_files.blob_hash`, legacy `snapshot_chunks.blob_hash`, AND `file_versions` referenced by pinned revisions.
- **Packed Blob Serving, Rollback, Cold Archive & GC:**
  - `read_blob_bytes(blob_hash)` & `get_blob_location(blob_hash)` seamlessly support both loose (`pack_id IS NULL`) and packed (`pack_id IS NOT NULL`).
  - `_prepare_spec_chunk_stream_sync()` handles `mode == "whole"` for packed blobs AND handles `codec == 1` canonical NBT chunks by encoding raw NBT with `zlib.compress(raw_nbt, level=6)` on cold archive / materialization (zero server decompression!).
  - `_validate_and_normalize_file_spec()` preserves `codec` & `raw_size`, validates `codec == 1` against `0 < raw_size <= MAX_RAW_NBT_BYTES` and `actual_blob_size == chunk.raw_size`, and handles `fixed_64k` at all 6 dispatch sites.
  - `gc_unreferenced_blobs()` handles both loose shards (`.trash/` protocol + `DELETE FROM blobs`) and packed orphans (decrements `packs.live_bytes`/`blob_count`, marks empty packs `obsolete_at`, deletes unpinned obsolete packs immediately for local or after `presign_ttl + 60s` for S3).
  - `compact_packs()` streams live blobs into <= 16 MiB new packs (<= 24 MiB RAM), updates `blobs` atomically, marks old packs `obsolete_at` (respecting `presign_ttl + 60s` for S3 and pinned revs).
- **512 MiB Initial-Upload Fix:** Active uploads within `orphan_staging_grace_seconds` (`600s`) use `max_staging_blob_bytes = max(max_orphan_blob_bytes, 4 GiB)` when `max_orphan_blob_bytes >= 16 MiB` (while explicit low test caps `< 16 MiB` and expired orphans strictly enforce `max_orphan_blob_bytes`!).
- **Streaming `tree_digest` + `include_files: bool = True`:** Exact v1 digest formula streamed 1 file at a time (`< 1 MiB` RAM); `api/world.py` passes `include_files=False` while direct unit tests keep `include_files=True`.
- **2-Phase Lock Decoupling (`session_store.py`, `api/world.py`):**
  - Phase 1: `verify_active_host_epoch_fast()` (checking `self._clock() < expires_at` + `session.json` `stat` under `RLock`) gates entry; all heavy I/O (PHB1 decode, BLAKE3, pack write/`fsync`/S3 `PUT`, zstd commit JSON decode/validation) runs completely outside `SessionStore._async_lock`.
  - Phase 2: Only the `< 2 ms` SQLite `BEGIN IMMEDIATE ... COMMIT` runs inside `session_store.run_if_active_host(...)`, plus monotonic `host_epoch >= max_epoch` check inside SQLite.
  - `get_active_session_detail()` serves read-only fast path from `RLock`-cached record when `self._clock() < expires_at` and `session.json` `stat` is unchanged -> 1s WS heartbeats never stall!

### 3.5 Phase A — Server Routes, Auto-GC, Admin Plane Split, Top-K Election & Parallel Gate
- **Routes in `api/world.py` (exact order!):**
  - `POST /world/blobs/presign` registered BEFORE `GET /world/blobs/{blob_hash}`.
  - `GET /world/blobs/{blob_hash}` handles both loose (`open_blob_handle`) and packed (`If-None-Match` 304 -> `read_blob_bytes`).
  - `GET /world/snapshots/latest/manifest.zst` BEFORE `GET /world/snapshots/{rev:int}/manifest.zst` BEFORE `GET /world/snapshots/{rev:int}`.
  - `GET /world/snapshots/{base_rev:int}/delta/latest` BEFORE `GET /world/snapshots/{base_rev:int}/delta/{target_rev:int}`.
  - `POST /world/snapshots` supports `Content-Encoding` absent/`identity`/`zstd` (else 415), `decompress_zstd_strict` capped at `max_snapshot_commit_raw_bytes = 64 MiB` & `max_ratio = 20`, gated by `asyncio.Semaphore(2)`, freeing intermediate buffers immediately.
- **Auto-GC Lifespan Task (`app.py`):** `peerhost-storage-maintenance` sleeps `auto_gc_interval_seconds` (default `300s`) BEFORE its first cycle (never racing startup test fixtures), skips during active handoff, runs `gc_unreferenced_blobs` + `compact_packs`.
- **Admin Plane Split (`admin_files.py`, `api/admin.py`):**
  - `compute_world_usage(use_cache: bool = True)`: 5s TTL cache for `list_directory()` / telemetry, `use_cache=False` for `_check_world_quota()`, invalidated on every write/rollback/WorldStore change.
  - Streaming + 10K-chunked `_scan_world_for_admin_snapshot()` (`POST /admin/api/snapshots/trigger`).
  - Rollback skips `.mca` materialization into `world_data/` when `world_data/` currently has no `.mca` files (Plane 1/2 split preserving v2 rollback tests!).
- **Top-K Election (`election.py`, `ws_hub.py`):** `max_sync_standbys = 2`, `set_world_bytes()`, dynamic disk `disk_free_mb + local_world_mb >= ceil(world_mb * 1.5) + max(min_disk_mb, 2048)` with floor `disk_free_mb >= max(min_disk_mb, 2048)` when `world_bytes > 0`; incumbency hysteresis (`+0.08`, `900s` dwell) strictly on Top-K `sync_lease` retention while preserving `score == sum(breakdown)`.
- **Parallel Gate Move (`proxy.py`):** `GateConnectRpcAdapter.move_all_to_server()` dispatches `connect_player()` concurrently via `asyncio.Semaphore(20)`.

### 3.6 Phase A + C — Client Sync, Snapshot, App & `ws_control`
- `ScalingCoordinatorPort(DeltaCoordinatorPort, Protocol)` keeps `DeltaCoordinatorPort` frozen at v3.0.0.
- `download_presigned_range(url, start, end)`: dedicated unauthenticated `httpx.AsyncClient` (`trust_env=False`, `follow_redirects=False`), blocks non-HTTPS / embedded creds / fragments / loopback/link-local IPs unless `allow_insecure_http=True`, rejects `200 OK` ignoring `Range`, enforces `end - start + 1 <= MAX_PHB1_BLOB_BYTES`, verifies BLAKE3.
- `SnapshotManager`: `fixed_64k` for non-`.mca` files `>= 64 KiB` (keeping malformed `.mca` fallback on `fixed_4k`!), optional `canonical_nbt_compression=True` (`codec=1`), `Content-Encoding: zstd` on commits `> 256 KiB` (with `415` fallback).
- `SyncEngine`: O(1) skip via local stat+header+logical-spec-digest cache; bounded `<= 64 MiB` per-file streaming fetch/write; delta manifest with 404 fallback to full / `manifest.zst`; cold-clone single-pass EOF check + fallback ONLY on pre-download size / wire `PayloadTooLargeError` / `NetworkError` / 404/405/501 (keeping extraction security errors strictly fail-closed!); `codec=1` restore via `encode_anvil_chunk_zlib` + `BLAKE3(raw_nbt)` verify; `watch_and_sync(..., revert_only: bool | Callable[[], bool] = False)`; `sync_static_files_from_server()` filtered strictly by `policy.should_include_in_manifest(p) and (policy.is_restricted(p) or policy.is_readonly(p))`.
- `ClientApp` & `ws_control.py`: skips v2 `scan_and_upload` in delta mode, passes `revert_only=self._should_use_delta_snapshots`, syncs static files alongside snapshots, honors `sync_lease` (keeps local cache on demotion, suppresses 2s poll when WS+SSE healthy & `sync_lease is False`), reports cached `local_world_mb` in `PeerMetricsReport` (60s TTL, zero per-tick `os.walk`).

### 3.7 Phase B — Offline Safe Anvil Chunk Pruner (`src/peerhost/client/pruner.py`)
- Strict offline-only (`fcntl.lockf` non-blocking lock test + refuses existing `session.lock` unless explicit `ignore_stale_session_lock=True` / `--ignore-stale-lock` AND unlocked + no running Java process).
- 2-pass per-dimension scan (cross-region 1-chunk Chebyshev buffer + `max_delete_ratio = 0.90` check BEFORE mutating a single file!).
- Discovers `**/region/r.*.*.mca` (Vanilla, Paper `world_nether`/`world_the_end`, modded dims, MC 26.1+ `world/dimensions/*`), rejects symlinks everywhere, deletes exact `(cx, cz)` across `region/`, `entities/`, `poi/` + `.mcc`, compacts kept `.mca` atomically via `O_NOFOLLOW` temp + `fsync` + `os.replace`, deletes 0-chunk `.mca` files.
- Fail-safe KEEP for: `slot.is_external`, missing `InhabitedTime is None`, negative `InhabitedTime < 0` (`MC-304719`), decode/parse errors, 1-chunk neighbors, spawn radius (`>> 4` floor from `SpawnX/Z` or `Data.spawn.pos`), signed `/forceload` (`chunks.dat` + `chunk_tickets.dat`), plus `TileEntities`/Palette/Entity protections in `aggressive` mode.
- CLI entrypoint `peerhost-client prune-world` intercepted in `client/app.py:main()` with dedicated `_build_prune_arg_parser()` preserving `_build_arg_parser()` compatibility.
