# PeerHost World Scaling & Storage Optimization Implementation Plan (v2 — Hardened)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Eliminate every `v3.0.0` multi-GB scaling cliff (512 MiB – 50+ GB worlds, 5 – 100+ players), block modpack bloat traps, add a strictly safe offline Anvil chunk pruner, and deliver immutable 16 MiB `.phpack` packfiles with client-side canonical NBT Zstd compression and optional S3/R2/B2 offload while keeping `./setup.sh` zero-external-account by default.

**Architecture:** Three layered upgrades preserving 100% backward compatibility with `v2` and `v3.0.0` clients/tests: (1) shared policy exclusions, `fixed_64k` chunking, wire-compat protocol models, and client-only canonical NBT/pruner codecs; (2) synchronous immutable `.phpack` local & S3/R2/B2 packfile backend wired into `SnapshotStore` schema v2 (`file_versions` with `ref_count` O(dirty_files) commits, auto-GC, compaction with S3 `obsolete_at` grace, delta/streaming manifests, 2-phase lock-decoupled epoch barrier), Top-K Standby `sync_lease`, admin plane split, and parallel Gate moves; (3) O(1) `StatCache`-backed bounded-RAM client sync, dynamic v2/v3 upload decoupling with credential-safe static file sync, and 2-pass cross-region offline safe chunk pruner CLI.

**Tech Stack:** Python 3.11+ (CI 3.12), FastAPI, Pydantic v2, SQLite WAL, `httpx`, `blake3`, `zstandard`, optional `isal` via `importlib.import_module("isal.isal_zlib")`, zero new mandatory dependencies (`[launcher]` stays `requests`-only).

**Spec:** `docs/superpowers/specs/2026-12-20-world-scaling-storage-design.md`

## Global Constraints

- Zero regressions across all 1,658 existing Python tests, 15 Java 21 security tests, and frontend `verify-design.mjs` / `tsc` / `vite build`.
- Zero emojis anywhere in code, CLI output, UI, comments, or documentation.
- Zero new mandatory third-party packages (`boto3` forbidden; `isal` strictly optional via `importlib.import_module("isal.isal_zlib")` inside `try/except ImportError` so `mypy --warn-unused-ignores` stays clean); `[launcher]` and `client_launcher/` MUST NOT depend on `blake3`, `zstandard`, `h2`, `pyyaml`, or `cryptography`.
- `peerhost.shared.__init__`, `shared/anvil.py`, `shared/phb1.py`, and `shared/nbt_codec.py` MUST NOT import `blake3` or `zstandard` at module import time (lazy import only).
- NEVER decompress ZLIB, `lz4-java`, or parse NBT on the VPS Coordinator server (strictly client-side with `MAX_RAW_NBT_BYTES = 16 MiB` cap). Outbound ZLIB compression of verified `codec=1` raw NBT in cold-archive/materialization is allowed (bounded, zero bomb risk).
- NEVER restore or default to Anvil LZ4 on disk (always `COMPRESSION_ZLIB = 2`).
- SQLite `blobs`, `snapshot_files`, and `snapshot_chunks` MUST remain real tables with original FK and `BEFORE DELETE ON blobs` trigger semantics; idempotent v1 -> v2 migration uses `PRAGMA foreign_keys=OFF` outside tx + `PRAGMA foreign_key_check` + `finally: PRAGMA foreign_keys=ON`.
- `SnapshotStore.__init__(..., pack_backend=None)` defaults to `None` (loose) for direct unit tests; `LocalPackBackend.__init__` MUST NOT call `mkdir()` (lazy creation invariant).
- Exact wire/API invariants preserved: `GET /world/session` = exact 2 keys (`is_locked`, `host_id`); `GET /admin/api/telemetry` = exact 27 keys; `ADMIN_MUTABLE_SETTING_KEYS` = exact 14-tuple; `SSE_EVENT_NAMES` = exact 10-tuple; `CoordinatorPort.heartbeat(self, token)` = exact 2 params; `DeltaCoordinatorPort` frozen at v3.0.0 methods (new scaling methods live on `ScalingCoordinatorPort(DeltaCoordinatorPort, Protocol)`); `SnapshotChunkSpec` & `PeerMetricsReport` omit zero-default new fields via `@model_serializer(mode="wrap")`; `ClientSettings` keeps all 27 existing v3 defaults; `mode="fixed_4k"` keeps `FIXED_BLOCK_BYTES = 4096` validation (and malformed `.mca` fallback stays `fixed_4k`); `StandbyCandidate.breakdown` sums to `score`; `sync_mod._verify_single_zstd_frame_sync` retains its exact 64-byte slice unit-test contract.
- Every task follows strict TDD (failing test first -> verify RED -> minimal implementation -> verify GREEN -> ruff/mypy/bandit + relevant tests -> commit).

## Review Focus

1. **Legacy `snapshots.db` v1 live upgrade & dual loose/packed serving:** Opening a pre-existing v3.0.0 SQLite DB with loose `blobs/<xx>/<hash>` files and legacy `snapshot_chunks` rows must migrate cleanly to schema v2 without wiping `snapshot_chunks` via CASCADE, read both loose & packed blobs across `GET /world/blobs/{hash}`, `stream_cold_archive()`, `materialize_to_world_dir()`, and `gc_unreferenced_blobs()`, and still raise `sqlite3.IntegrityError` on invalid `snapshot_chunks` FK inserts (pinned in Tasks 3 & 4).
2. **Active multi-GB initial upload vs. orphan quota & 2-phase lock decoupling:** Initial `rev 1` upload >512 MiB succeeds without `HTTP 507` while stale orphans and low test `_max_orphan_blob_bytes` caps remain enforced; heavy I/O runs outside `SessionStore._async_lock` while a stale/expired Host still cannot slip a commit past the `< 2 ms` phase-2 barrier (pinned in Tasks 3 & 4).
3. **S3/R2 SigV4 security, Bandit cleanliness & presigned Range SSRF:** `S3PackBackend` parses `ListObjectsV2` without `xml.etree.ElementTree` (regex + `html.unescape` + pagination), marks both keys `repr=False`, rejects redirects & plain `http://` unless opted in; client `download_presigned_range` uses an unauthenticated client rejecting non-HTTPS, loopback/link-local IPs, redirects, and `200 OK` responses ignoring `Range`; `packs.obsolete_at` prevents S3 compaction 404 races (pinned in Tasks 2, 3, & 5).
4. **Canonical NBT (`codec=1`) cross-encoder failover & cold-archive parity:** Server validates `codec=1` against `chunk.raw_size`, compresses `codec=1` to ZLIB on cold-archive/materialize, client verifies `codec=1` cold entries via `BLAKE3(raw_nbt)`, caches logical spec digest in `StatCache` to avoid 60s re-sync thrash, and re-hosts with 0 re-uploads across ZLIB levels (pinned in Tasks 3, 5, & 7).
5. **Pruner data-loss edge cases (`MC-304719`, signed negative `chunks.dat`, cross-region buffer, WorldPainter pregen, 26.1+ layout):** Pruner unpacks `chunks.dat` via signed `struct.unpack("<ii", struct.pack("<q", val))`, keeps `InhabitedTime < 0`, `None`, external `.mcc`, and decode errors, runs 2-pass cross-region 1-chunk Chebyshev buffer + `max_delete_ratio=0.90` check before any disk write, parses GZIP `level.dat`/`chunks.dat` bounded at 16 MiB (both `SpawnX/Z >> 4` and `Data.spawn.pos`), and syncs `region`+`entities`+`poi`+`.mcc` in lockstep (pinned in Tasks 1 & 6).

---

### Task 1: Policy Bloat Exclusions, `fixed_64k`, Wire-Compat Protocol Additions & Client-Side NBT Codec

**Files:**
- Modify: `src/peerhost/shared/policy.py`
- Modify: `src/peerhost/shared/anvil.py`
- Modify: `src/peerhost/shared/protocol.py`
- Create: `src/peerhost/shared/nbt_codec.py`
- Test: `tests/unit/test_world_scaling_shared.py`

**Interfaces:**
- Consumes: `peerhost.shared.files.EMPTY_BLAKE3`, `peerhost.shared.anvil` constants, `peerhost.shared.paths.normalize_rel_path`.
- Produces:
  - `policy.DEFAULT_IGNORED_PATTERNS` extended with verified mod/plugin bloat globs (keeping existing `ftbbackups*/*`; never blocking `world/ftbchunks/*`, `ftbquests/*`, `ftbteams/*`, `data/ae2/*`, `serverconfig/*`).
  - `anvil.FIXED_64K_BLOCK_BYTES = 65_536`, `anvil.BLOB_CODEC_RAW = 0`, `anvil.BLOB_CODEC_CANONICAL_NBT = 1`.
  - `protocol.SnapshotFileMode = Literal["whole", "fixed_4k", "fixed_64k", "anvil_mca", "anvil_empty"]`.
  - `protocol.SnapshotChunkSpec` optional fields `codec: int = 0` (`0..1`), `raw_size: int = 0` (`0..MAX_SQLITE_INT64`) with `@model_serializer(mode="wrap")` omitting both when `codec == 0 and raw_size == 0`.
  - `protocol.PeerMetricsReport.local_world_mb: int = 0` (`0..MAX_PEER_DISK_MB`, added to `_reject_booleans`) with `@model_serializer(mode="wrap")` omitting `local_world_mb` when `0`.
  - `protocol.PeerRankEntry.sync_lease: bool = True`.
  - `protocol.SnapshotDeltaResponse`, `PresignedPackRange`, `PresignedPackEntry`, `BlobPresignRequest`, `BlobPresignResponse`.
  - `nbt_codec.MAX_RAW_NBT_BYTES = 16 * 1024 * 1024`, `nbt_codec.MAX_NBT_DEPTH = 64`, `nbt_codec.ChunkPruneInfo`, `decompress_gzip_bounded`, `decode_anvil_chunk_nbt`, `encode_anvil_chunk_zlib` (optional `isal` via `importlib.import_module("isal.isal_zlib")`), `parse_chunk_prune_metadata`, `parse_entities_have_protected`, `parse_level_dat_spawn` (`SpawnX/Z >> 4` and 26.1+ `Data.spawn.pos`), `parse_forced_chunks` (signed `<ii` unpack!), `parse_chunk_tickets_forced`.

- [ ] **Step 1: Write failing tests in `tests/unit/test_world_scaling_shared.py`** covering policy ignores vs gameplay preservation, `fixed_64k` split/assemble, wire-compat zero-default omission on `SnapshotChunkSpec` & `PeerMetricsReport` (`model_dump()` + `model_dump_json()`), `nbt_codec` ZLIB/GZIP/raw/LZ4Block + 16 MiB bomb + depth>64 + negative `InhabitedTime` + signed negative `chunks.dat` coords (`cx=-1, cz=-2`) + `Data.spawn.pos` + `chunk_tickets.dat`, and lazy-import invariant.
- [ ] **Step 2: Run `.venv/bin/pytest tests/unit/test_world_scaling_shared.py -v` and confirm RED.**
- [ ] **Step 3: Implement `policy.py`, `anvil.py`, `protocol.py`, and `nbt_codec.py`.**
- [ ] **Step 4: Run `.venv/bin/pytest tests/unit/test_world_scaling_shared.py tests/unit/test_shared.py tests/unit/test_anvil_rcon.py -q`, `ruff`, `mypy`, `bandit` and verify GREEN.**
- [ ] **Step 5: Commit `feat(shared): add mod bloat ignores, fixed_64k, wire-compat schemas, and client NBT codec`.**

---

### Task 2: Immutable Packfile Engine (`.phpack`) & Zero-Dependency Synchronous S3/R2/B2 Backend

**Files:**
- Create: `src/peerhost/server/pack_store.py`
- Test: `tests/unit/test_pack_store.py`

**Interfaces:**
- Consumes: `peerhost.shared.phb1` (`compress_blob_if_smaller`, `decompress_zstd_strict`, `BLOB_FLAG_RAW`, `BLOB_FLAG_ZSTD`, `DEFAULT_ZSTD_LEVEL`, `MAX_PHB1_BLOB_BYTES`), `peerhost.shared.files.blake3_bytes`, `peerhost.shared.paths.resolve_within`.
- Produces:
  - `PACK_MAGIC = b"PHPK"`, `PACK_FOOTER_MAGIC = b"PKFT"`, `PACK_VERSION = 1`, `DEFAULT_PACK_TARGET_BYTES = 16 * 1024 * 1024`, `PACK_ID_RE = r"^[0-9a-f]{32}$"`.
  - `PackStoreError`, `PackFormatError`, `PackBackendError`, `PackNotFoundError`.
  - `PackEntryMeta(blob_hash: str, data_offset: int, wire_len: int, raw_len: int, flags: int)`.
  - `build_pack_bytes(items: Sequence[tuple[str, bytes, bool]], *, zstd_level: int = DEFAULT_ZSTD_LEVEL) -> tuple[bytes, tuple[PackEntryMeta, ...]]`.
  - `parse_pack_footer(pack_bytes: bytes) -> tuple[PackEntryMeta, ...]` (bounds-hardened against underflow, duplicate hashes, bools, zstd bomb).
  - `decode_pack_slice(wire_bytes: bytes, *, flags: int, expected_raw_len: int, expected_hash: str | None = None) -> bytes`.
  - Synchronous `PackBackend` protocol (`put_pack`, `read_range`, `delete_pack`, `list_packs`, `presign_get_url`, `close`).
  - `LocalPackBackend(packs_dir: Path)`: zero `mkdir()` in `__init__`, symlink-safe atomic `put_pack` (1 `fsync`), `os.pread` short-read loop (`O_RDONLY | O_NOFOLLOW`, Windows fallback).
  - `S3PackBackend(endpoint_url: str, bucket: str, access_key_id: str, secret_access_key: str, *, region: str = "auto", prefix: str = "peerhost/packs/", allow_insecure_http: bool = False, timeout_seconds: float = 60.0, transport: httpx.BaseTransport | None = None, clock: Callable[[], float] | None = None)`: synchronous `httpx.Client` (`trust_env=False`, `follow_redirects=False`), RFC 3986 AWS SigV4 signer + `UNSIGNED-PAYLOAD` presigned `GET` URL (`1..3600s`), regex + `html.unescape` paginated `ListObjectsV2` (zero `xml.etree.ElementTree`, Bandit-clean), clear `RequestTimeTooSkewed` error.

- [ ] **Step 1: Write failing tests in `tests/unit/test_pack_store.py`** covering `.phpack` build/footer/slice/corrupt/underflow/duplicate/zstd-bomb rejections, `LocalPackBackend` lazy-dir invariant + symlink/traversal rejection + `read_range` + `delete_pack` + `list_packs`, and `S3PackBackend` SigV4 determinism + `PUT`/`GET(Range)`/`DELETE`/paginated `LIST` (2 pages) + presigned `GET` URL security + plain `http://` & `302` redirect rejections + `RequestTimeTooSkewed`.
- [ ] **Step 2: Run `.venv/bin/pytest tests/unit/test_pack_store.py -v` and confirm RED.**
- [ ] **Step 3: Implement `src/peerhost/server/pack_store.py`.**
- [ ] **Step 4: Run `.venv/bin/pytest tests/unit/test_pack_store.py -q`, `ruff`, `mypy`, `bandit` and verify GREEN.**
- [ ] **Step 5: Commit `feat(server): add immutable .phpack packfile store with local and S3/R2/B2 backends`.**

---

### Task 3: `SnapshotStore` Schema v2 (`file_versions` + `ref_count`), Packfile Integration, Compaction, Delta/Streaming Manifests & 2-Phase Lock Decoupling

**Files:**
- Modify: `src/peerhost/server/snapshot_store.py`
- Modify: `src/peerhost/server/session_store.py`
- Test: `tests/unit/test_snapshot_store_scaling.py`

**Interfaces:**
- Consumes: `pack_store.py` (`PackBackend`, `LocalPackBackend`, `build_pack_bytes`, `decode_pack_slice`, `DEFAULT_PACK_TARGET_BYTES`), `protocol.py` (`fixed_64k`, `codec`, `raw_size`, `SnapshotDeltaResponse`, `BlobPresignResponse`).
- Produces:
  - `SnapshotStore` `__init__` additive optional kwargs (`pack_backend: PackBackend | None = None`, `pack_target_bytes: int = DEFAULT_PACK_TARGET_BYTES`, `max_staging_blob_bytes: int | None = None`, `orphan_staging_grace_seconds: float = 600.0`, `max_cached_snapshot_chunks: int = 25_000`, `presign_ttl_seconds: int = 300`). `close_sync()` closes `pack_backend` if owned.
  - Idempotent v1 -> v2 SQLite migration (`PRAGMA foreign_keys=OFF` outside tx -> rebuild `snapshot_files` with `fixed_64k` + `version_id` -> `packs` table with `obsolete_at` -> `file_versions` with `ref_count` -> `blobs` new columns -> `PRAGMA foreign_key_check` -> `finally: PRAGMA foreign_keys=ON`), keeping `blobs`, `snapshot_files`, `snapshot_chunks` as real tables!
  - `O(dirty_files)` `commit_snapshot_sync(..., include_files: bool = True)` & `rollback_snapshot(..., include_files: bool = True)` with streaming `tree_digest` (`< 1 MiB` RAM), `file_versions.ref_count` management, `codec=1` `raw_size` validation, `fixed_64k` at all 6 dispatch sites, and bounded `_snapshot_cache` (`<= max_cached_snapshot_chunks`).
  - Dual loose/packed support across `read_blob_bytes()`, `get_blob_info()` (returns `(size_bytes, is_packed)`), `_prepare_spec_chunk_stream_sync()` (including `mode == "whole"` packed blobs AND `codec == 1` ZLIB compression on cold-archive/materialization!), `iter_blobs_batch()`, and `gc_unreferenced_blobs()` (including pinned `file_versions` hashes + packed orphan `packs.live_bytes` accounting + S3 `obsolete_at` grace).
  - Batch `fsync` + hoisted orphan `SELECT SUM` + staging grace in `put_blob_batch()` (skipping empty pack writes when all hashes already exist!).
  - `get_snapshot_delta(base_rev, target_rev=None)`, `iter_snapshot_manifest_zstd(rev=None)`, `presign_blob_ranges(hashes, *, expires_seconds=None)`, `compact_packs(*, dead_ratio_threshold=0.40, min_small_packs=64, target_pack_bytes=None, grace_seconds=None, dry_run=False) -> PackCompactResult`.
  - `SessionStore.verify_active_host_epoch_fast(token, *, expected_epoch=None, verified=None) -> int` (checking `self._clock() < expires_at` + `session.json` `stat` under `RLock`) + `RLock`-cached fast-path on `get_active_session_detail()` so 1s WS heartbeats never stall during Phase 1 heavy storage I/O while Phase 2 SQLite commit stays atomically guarded by `run_if_active_host` + SQLite `host_epoch >= max_epoch`.

- [ ] **Step 1: Write failing tests in `tests/unit/test_snapshot_store_scaling.py`** covering: (a) live v1 -> v2 SQLite migration with pre-existing loose blobs & `snapshot_chunks` (old revs read/rollback/GC, direct `INSERT INTO snapshot_chunks` bad FK raises `sqlite3.IntegrityError`, `BEFORE DELETE ON blobs` trigger still fires); (b) active staging > `max_orphan_blob_bytes` succeeds when `max_orphan >= 16 MiB` (or scaled helper), expired orphans & explicit low test cap rejected; (c) `file_versions` dedup (`ref_count`, O(dirty_files) commit, streaming `tree_digest` matches v1, `_snapshot_cache` skips > `max_cached_snapshot_chunks`, `include_files=False`); (d) `fixed_64k` validation + `codec=1` canonical NBT commit/cold-archive/materialize (producing valid ZLIB `.mca`!); (e) `LocalPackBackend` pack write (0 packs on duplicate batch), `read_blob_bytes`, `mode="whole"` packed cold-archive/materialize, `gc_unreferenced_blobs`, `compact_packs` (dead > 40%, small-pack merge, pinned-rev protection, S3 `obsolete_at` grace); (f) `get_snapshot_delta`, `iter_snapshot_manifest_zstd`, `presign_blob_ranges`; (g) `SessionStore` 2-phase barrier (concurrent `get_active_session_detail` fast during Phase 1, expired/superseded Host still rejected at Phase 2!).
- [ ] **Step 2: Run `.venv/bin/pytest tests/unit/test_snapshot_store_scaling.py -v` and confirm RED.**
- [ ] **Step 3: Implement `snapshot_store.py` and `session_store.py`.**
- [ ] **Step 4: Run `.venv/bin/pytest tests/unit/test_snapshot_store_scaling.py tests/unit/test_snapshot_store.py tests/unit/test_failover_server.py -q`, `ruff`, `mypy`, `bandit` and verify GREEN.**
- [ ] **Step 5: Commit `feat(server): upgrade SnapshotStore to schema v2 file_versions, packfiles, compaction, and 2-phase lock decoupling`.**

---

### Task 4: Server API Routes, Lifespan Auto-GC, Admin Plane Split, Top-K Standby Election & Parallel Gate Move

**Files:**
- Modify: `src/peerhost/server/config.py`
- Modify: `src/peerhost/server/app.py`
- Modify: `src/peerhost/server/api/world.py`
- Modify: `src/peerhost/server/api/admin.py`
- Modify: `src/peerhost/server/admin_files.py`
- Modify: `src/peerhost/server/election.py`
- Modify: `src/peerhost/server/ws_hub.py`
- Modify: `src/peerhost/server/proxy.py`
- Test: `tests/integration/test_server_scaling_api.py`

**Interfaces:**
- Consumes: Tasks 1–3 (`SnapshotStore` delta/manifest.zst/presign/compact/pack_backend, `LocalPackBackend`, `S3PackBackend`, `PeerRankEntry.sync_lease`, `PeerMetricsReport.local_world_mb`).
- Produces:
  - `ServerSettings` additive fields: `auto_gc_interval_seconds: float = 300.0`, `pack_backend: Literal["loose", "local", "s3"] = "local"`, `pack_target_bytes: int = 16 MiB`, `max_snapshot_commit_raw_bytes: int = 64 MiB`, `pack_s3_endpoint: str = ""`, `pack_s3_bucket: str = ""`, `pack_s3_region: str = "auto"`, `pack_s3_prefix: str = "peerhost/packs/"`, `pack_s3_access_key_id: str = ""` (`repr=False`), `pack_s3_secret_access_key: str = ""` (`repr=False`), `pack_s3_allow_insecure_http: bool = False`, `standby_max_sync_peers: int = 2` (`1..16`).
  - `api/world.py` (exact route order!):
    - `POST /world/blobs/presign` (before `GET /world/blobs/{blob_hash}`)
    - `GET /world/blobs/{blob_hash}` supporting both loose (`open_blob_handle`) and packed (`If-None-Match` 304 -> `read_blob_bytes`)
    - `GET /world/snapshots/latest/manifest.zst` & `GET /world/snapshots/{rev:int}/manifest.zst` (before `/{rev:int}`)
    - `GET /world/snapshots/{base_rev:int}/delta/latest` & `GET /world/snapshots/{base_rev:int}/delta/{target_rev:int}`
    - `POST /world/snapshots`: optional `Content-Encoding` absent/`identity`/`zstd` (else 415), `decompress_zstd_strict` (`max_raw_bytes=settings.max_snapshot_commit_raw_bytes`, `max_ratio=20`) behind `asyncio.Semaphore(2)`, `include_files=False`, 2-phase host lease check.
  - `app.py`: `peerhost-storage-maintenance` task sleeping `auto_gc_interval_seconds` BEFORE first cycle, skipping active handoff, running `gc_unreferenced_blobs` + `compact_packs`; passes `LocalPackBackend` (lazy, zero `mkdir`!) or `S3PackBackend` to `SnapshotStore`.
  - `admin_files.py` & `api/admin.py`: `compute_world_usage(use_cache: bool = True)` (5s TTL cache for `list_directory()`/telemetry, `use_cache=False` for `_check_world_quota()`, invalidated on writes/rollbacks/WorldStore changes); streaming + 10K-chunked `_scan_world_for_admin_snapshot()`; rollback skips `.mca` materialization into `world_data/` when `world_data/` has no existing `.mca` files.
  - `election.py` & `ws_hub.py`: `StandbyElection` `max_sync_standbys`, `set_world_bytes()`, dynamic disk `disk_free_mb + local_world_mb >= ceil(world_mb * 1.5) + max(min_disk_mb, 2048)` (floor `max(min_disk_mb, 2048)` when `world_bytes > 0`), incumbency hysteresis (`+0.08`, `900s` dwell) strictly on Top-K `sync_lease` retention while preserving `score == sum(breakdown)`; `ws_hub.py` propagates head snapshot `total_raw_bytes` into `election.set_world_bytes()`.
  - `proxy.py`: `GateConnectRpcAdapter.move_all_to_server()` parallelized via `asyncio.Semaphore(20)`.

- [ ] **Step 1: Write failing tests in `tests/integration/test_server_scaling_api.py`** covering all routes (`presign`, packed `GET /world/blobs/{hash}` + 304, `delta`, `manifest.zst`, `Content-Encoding: zstd` + 415 + zstd bomb 400/413), Auto-GC background task (verifying initial sleep + automatic reclaim), Admin usage cache + `_check_world_quota(use_cache=False)` + >10K chunked admin snapshot trigger + static-only rollback skip, Top-K `sync_lease` (`K=2`, dynamic disk with `local_world_mb`, hysteresis, `sum(breakdown)==score`), parallel Gate move (40 players), and all exact backward-compat invariants (2-key session, 27-key telemetry, 14-key mutable settings, lazy `blobs_dir` not created at `create_app`).
- [ ] **Step 2: Run `.venv/bin/pytest tests/integration/test_server_scaling_api.py -v` and confirm RED.**
- [ ] **Step 3: Implement Task 4 server changes.**
- [ ] **Step 4: Run `.venv/bin/pytest tests/integration/test_server_scaling_api.py tests/integration/test_v3_server_api.py tests/unit/test_admin_core.py tests/unit/test_failover_server.py -q`, `ruff`, `mypy`, `bandit` and verify GREEN.**
- [ ] **Step 5: Commit `feat(server): add packed blob serving, delta/zstd manifests, auto-GC, Top-K election, and parallel Gate moves`.**

---

### Task 5: Client Sync, Snapshot, App & `ws_control` Overhaul

**Files:**
- Modify: `src/peerhost/client/config.py`
- Modify: `src/peerhost/client/api_client.py`
- Modify: `src/peerhost/client/snapshot.py`
- Modify: `src/peerhost/client/sync.py`
- Modify: `src/peerhost/client/ws_control.py`
- Modify: `src/peerhost/client/app.py`
- Modify: `src/peerhost/client/state_machine.py`
- Test: `tests/unit/test_client_scaling_sync.py`

**Interfaces:**
- Consumes: Tasks 1 & 4 (`fixed_64k`, `nbt_codec`, `SnapshotDeltaResponse`, `BlobPresignResponse`, new server routes, `standby_ranked` `sync_lease`).
- Produces:
  - `ClientSettings` additive fields (all 27 existing v3 defaults untouched): `canonical_nbt_compression: bool = False`, `max_cold_archive_bytes: int = 64 * 1024 * 1024 * 1024`, `sync_ram_budget_bytes: int = 64 * 1024 * 1024`.
  - Frozen `DeltaCoordinatorPort` + additive `ScalingCoordinatorPort(DeltaCoordinatorPort, Protocol)` implemented on `HttpxCoordinatorAdapter`: `get_snapshot_delta`, `get_snapshot_manifest_zstd`, `presign_blob_ranges`, `download_presigned_range` (dedicated unauthenticated client, `trust_env=False`, `follow_redirects=False`, strict HTTPS + SSRF IP rejection unless `allow_insecure_http=True`, rejects HTTP 200 ignoring `Range`, BLAKE3 verified), automatic `Content-Encoding: zstd` on `commit_snapshot` when JSON `> 256 KiB` (415 fallback).
  - `SnapshotManager`: `mode="fixed_64k"` for non-`.mca` files `>= 64 KiB` (keeping malformed `.mca` fallback on `fixed_4k`!), optional `canonical_nbt_compression` (`codec=1`, fallback `codec=0` on corrupt chunk), preserves `.mca` `header_blake3` cache when local file matches on `seed_from_snapshot()`.
  - `SyncEngine`:
    - O(1) unchanged skip via local `(mtime_ns, size, blake3_hex, header_blake3, logical_spec_digest)` cache.
    - Bounded `<= sync_ram_budget_bytes` (64 MiB) per-file streaming fetch + atomic write.
    - Delta manifest (`get_snapshot_delta`, falling back to full/zstd manifest on 404!) + `manifest.zst` fallback when JSON > `max_manifest_bytes`.
    - Single-pass cold-clone Zstd frame EOF check (keeping `_verify_single_zstd_frame_sync` intact for unit tests!), fallback to bounded blob sync ONLY on pre-download size check / wire `PayloadTooLargeError` / `NetworkError` / 404/405/501 (keeping extraction security rejections fail-closed!).
    - `codec=1` restore via `encode_anvil_chunk_zlib` + `BLAKE3(raw_nbt)` verification (including in `_verify_cold_entry_against_spec`) + logical spec digest caching to prevent 60s re-sync thrash.
    - `watch_and_sync(..., revert_only: bool | Callable[[], bool] = False)`.
    - `sync_static_files_from_server(config)` filtering strictly `policy.should_include_in_manifest(p) and (policy.is_restricted(p) or policy.is_readonly(p))` (never downloading credentials/logs!).
  - `ws_control.py` + `app.py` + `state_machine.py`:
    - `collect_local_metrics()` includes cached `local_world_mb` (60s TTL / tracked byte total, never per-tick `os.walk`).
    - `start_hosting_services()` skips v2 `scan_and_upload` when `_should_use_delta_snapshots()` is True and passes `revert_only=self._should_use_delta_snapshots` (dynamic callable so runtime v3->v2 fallback seamlessly re-enables uploads!).
    - `sync_world()` syncs static files alongside `sync_from_snapshot()` (fixes Bug A!).
    - Honors explicit `sync_lease=False` from `standby_ranked`: skips 60s sync while preserving existing local `.mca` cache on disk and suppressing 2s HTTP poll when WS+SSE healthy.

- [ ] **Step 1: Write failing tests in `tests/unit/test_client_scaling_sync.py`** covering O(1) unchanged skip (0 full `.mca` reads across revs), bounded 64 MiB RAM batching, delta manifest + 404 fallback + `manifest.zst` fallback, pre-download >cap cold-clone fallback vs extraction security fail-closed, `download_presigned_range` SSRF/200-rejection/no-auth-header/BLAKE3 verify, `codec=1` cross-encoder failover (0 chunk re-uploads + 0 60s re-sync thrash), v3 hosting skipping v2 `.mca` upload while still reverting tampered `server.properties` + dynamic fallback when `_snapshots_unsupported` flips, static file sync excluding `.env`/`*.key`/`logs/*` while pulling `server.jar`/`ops.json`, and `sync_lease=False` retaining cache & skipping 60s sync.
- [ ] **Step 2: Run `.venv/bin/pytest tests/unit/test_client_scaling_sync.py -v` and confirm RED.**
- [ ] **Step 3: Implement Task 5 client changes.**
- [ ] **Step 4: Run `.venv/bin/pytest tests/unit/test_client_scaling_sync.py tests/unit/test_v3_client_modules.py tests/unit/test_v3_client_sync_app.py tests/unit/test_client.py -q`, `ruff`, `mypy`, `bandit` and verify GREEN.**
- [ ] **Step 5: Commit `feat(client): add O(1) bounded-RAM sync, static file sync, canonical NBT, presigned range, and sync_lease`.**

---

### Task 6: Offline Safe Anvil Chunk Pruner & `.mca` Compactor (`src/peerhost/client/pruner.py`)

**Files:**
- Create: `src/peerhost/client/pruner.py`
- Modify: `src/peerhost/client/app.py` (intercept `argv[0] == "prune-world"` with `_build_prune_arg_parser()`)
- Test: `tests/unit/test_world_pruner.py`

**Interfaces:**
- Consumes: `peerhost.shared.anvil` (`split_mca_chunks`, `assemble_mca`, `is_mca_path`, `ChunkSlot`), `peerhost.shared.nbt_codec` (`decode_anvil_chunk_nbt`, `parse_chunk_prune_metadata`, `parse_entities_have_protected`, `parse_level_dat_spawn`, `parse_forced_chunks`, `parse_chunk_tickets_forced`).
- Produces:
  - `PruneMode = Literal["safe", "aggressive"]`, `PrunerSafetyError(RuntimeError)`.
  - `PruneOptions(mode: PruneMode = "safe", max_inhabited_ticks: int = 0, buffer_radius: int = 1, spawn_protect_radius: int = 16, max_delete_ratio: float = 0.90, allow_high_delete: bool = False, dry_run: bool = True, ignore_stale_session_lock: bool = False)`.
  - `PruneDimensionStats`, `PruneReport`, `prune_world_offline(world_dir: Path, options: PruneOptions = PruneOptions()) -> PruneReport`.
  - CLI `peerhost-client prune-world [--world-dir PATH] [--mode safe|aggressive] [--max-inhabited-seconds N] [--buffer-radius 1] [--apply] [--allow-high-delete] [--ignore-stale-lock]` (default dry-run!).

- [ ] **Step 1: Write failing tests in `tests/unit/test_world_pruner.py`** covering: (a) refuses active/present `session.lock` (unless `ignore_stale_session_lock=True` on unlocked stale file; still refuses actively `flock`-held lock!) and symlinked world/region dirs/files; (b) `mode="safe"` deletes `InhabitedTime == 0` while keeping `> 0`, keeping negative `InhabitedTime < 0` (`MC-304719`!), keeping `slot.is_external`/corrupt/missing `InhabitedTime`, and applying 2-pass **cross-region** 1-chunk Chebyshev buffer (`r.0.0.mca` edge `local_x=31` protects `r.1.0.mca` `local_x=0`!); (c) `mode="aggressive"` (`<= 1200` ticks) protects `TileEntities`, `blue_ice`/`nether_portal`/modded blocks in `Palette`, named/villager/boat entities in `entities/`, spawn radius from `level.dat` (both `SpawnX/Z >> 4` and 26.1+ `Data.spawn.pos`), and signed negative `/forceload` coords in `chunks.dat` + `chunk_tickets.dat`; (d) lockstep deletion across `region/`, `entities/`, `poi/` + sibling `.mcc` cleanup + 0-chunk `.mca` deletion + lossless compaction of kept `.mca`s; (e) discovers Vanilla, Paper `world_nether`/`world_the_end`, and MC 26.1+ `world/dimensions/minecraft/*`; (f) aborts BEFORE touching any file when >90% chunks would be deleted unless `allow_high_delete=True`; (g) `--dry-run` leaves all files byte-for-byte untouched; (h) `peerhost-client prune-world --help` & `--world-dir ...` CLI without breaking `_build_arg_parser()` tests.
- [ ] **Step 2: Run `.venv/bin/pytest tests/unit/test_world_pruner.py -v` and confirm RED.**
- [ ] **Step 3: Implement `src/peerhost/client/pruner.py` and `prune-world` subcommand dispatch in `src/peerhost/client/app.py`.**
- [ ] **Step 4: Run `.venv/bin/pytest tests/unit/test_world_pruner.py tests/unit/test_v3_client_sync_app.py -q`, `ruff`, `mypy`, `bandit` and verify GREEN.**
- [ ] **Step 5: Commit `feat(client): add offline safe Anvil chunk pruner and .mca compactor`.**

---

### Task 7: Setup Wizard Defaults, Docs, ADR-0003 & End-to-End World Scaling Integration Suite

**Files:**
- Modify: `.env.example`
- Modify: `src/peerhost/setup/render.py`
- Create: `docs/adr/0003-world-scaling-packfile-pruner.md`
- Modify: `README.md`, `README.vi.md`, `GLOSSARY.md`
- Create: `tests/integration/test_world_scaling_e2e.py`

**Interfaces:**
- Consumes: All Tasks 1–6 end-to-end.
- Produces: Complete `.env.example` parity with all new `ServerSettings`/`ClientSettings` fields, `setup/render.py` emitting `PEERHOST_PACK_BACKEND=local` + `PEERHOST_AUTO_GC_INTERVAL_SECONDS=300` in generated `deploy/.env`, ADR-0003, updated bilingual docs (zero emojis), and E2E integration suite.

- [ ] **Step 1: Write `tests/integration/test_world_scaling_e2e.py`** verifying against live `create_app()` + `HttpxCoordinatorAdapter` + `SnapshotManager` + `SyncEngine` + `prune_world_offline`: (a) `.env.example` 100% field parity with `ServerSettings` & `ClientSettings`; (b) Local `.phpack` + Auto-GC + compaction + delta sync + static `server.jar`/`ops.json` sync + `setup/render.py` generated env assertions; (c) Mock S3/R2 SigV4 backend + presigned `Range` GET download on Standby; (d) Canonical NBT (`codec=1`) full failover roundtrip (Host A -> Coordinator -> Standby B restores with different ZLIB level -> Standby B hosts with **0 chunk re-uploads**); (e) Top-K Standby (`K=2`) with 4 peers confirming Reserve `#4` receives `sync_lease=False` and performs 0 downloads; (f) Offline prune + `allow_mass_delete=True` snapshot commit + Standby mirror shrink; (g) Zero-emoji verification across all new/modified files.
- [ ] **Step 2: Implement `.env.example`, `setup/render.py`, `docs/adr/0003-world-scaling-packfile-pruner.md`, `README.md`, `README.vi.md`, `GLOSSARY.md`.**
- [ ] **Step 3: Run full verification suite (`pytest`, `ruff`, `mypy`, `bandit`, `bash -n`, frontend `verify-design` + `tsc` + `vite build`, Java 21 `SecuritySelfTest`, wheel build) and confirm 100% GREEN.**
- [ ] **Step 4: Commit `docs(scaling): add ADR-0003, setup defaults, env templates, and E2E scaling tests`.**
