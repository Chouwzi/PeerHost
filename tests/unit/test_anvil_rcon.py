"""Unit tests for Wave 3A shared foundations: Anvil, RCON, BLAKE3, SQLite WAL & policy."""

from __future__ import annotations

import asyncio
import math
import os
import sqlite3
import stat
import struct
import subprocess
import sys
import threading
import time
import zlib
from collections.abc import Awaitable, Callable
from pathlib import Path

import pytest
from pydantic import ValidationError

import peerhost.shared as shared_pkg
import peerhost.shared.files as shared_files
from peerhost.shared.anvil import (
    COMPRESSION_GZIP,
    COMPRESSION_LZ4,
    COMPRESSION_UNCOMPRESSED,
    COMPRESSION_ZLIB,
    EXTERNAL_CHUNK_FLAG,
    HEADER_BYTES,
    LZ4_JAVA_MAGIC,
    MAX_INLINE_PAYLOAD_BYTES,
    SECTOR_BYTES,
    SLOT_COUNT,
    AnvilFormatError,
    ChunkSlot,
    assemble_fixed_blocks,
    assemble_mca,
    external_mcc_name,
    inspect_mca_header,
    is_mca_path,
    is_valid_lz4_java_block,
    should_zstd_compress_chunk,
    slots_from_sparse,
    split_fixed_blocks,
    split_mca_chunks,
)
from peerhost.shared.files import (
    EMPTY_BLAKE3,
    StatCache,
    async_blake3_file,
    blake3_bytes,
    blake3_file,
    is_valid_blake3,
    open_sqlite_wal,
    validate_blake3_hex,
    verify_blake3,
)
from peerhost.shared.paths import (
    PathTraversalError,
    validate_console_command,
    validate_loopback_address,
    validate_loopback_url,
    validate_mca_name,
    validate_mcc_name,
)
from peerhost.shared.policy import DEFAULT_SYNC_POLICY, SyncPolicy, _matches_any
from peerhost.shared.protocol import (
    ADMIN_COOKIE_NAME,
    BLOB_BATCH_CONTENT_TYPE,
    BLOB_BATCH_MAGIC,
    BLOB_FLAG_RAW,
    BLOB_FLAG_ZSTD,
    CSRF_HEADER,
    EPOCH_HEADER,
    MAX_BLOBS_FETCH_REQUEST,
    MAX_BLOBS_MISSING_REQUEST,
    MAX_SNAPSHOT_DELETED,
    MAX_SNAPSHOT_FILE_CHUNKS,
    MAX_SNAPSHOT_FILES,
    MAX_SQLITE_INT64,
    ROUTE_ADMIN_API_PREFIX,
    ROUTE_ADMIN_PREFIX,
    ROUTE_WORLD_BLOBS,
    ROUTE_WORLD_BLOBS_BATCH,
    ROUTE_WORLD_BLOBS_FETCH,
    ROUTE_WORLD_BLOBS_MISSING,
    ROUTE_WORLD_EVENTS,
    ROUTE_WORLD_SNAPSHOTS,
    ROUTE_WORLD_WS_CONTROL,
    SSE_EVENT_NAMES,
    BlobsFetchRequest,
    BlobsMissingRequest,
    HandoffRequest,
    HandoffStateResponse,
    PeerMetricsReport,
    PeerRankEntry,
    SessionClaimResponse,
    SessionHeartbeatResponse,
    SessionStatusResponse,
    SessionTimestamps,
    SnapshotChunkSpec,
    SnapshotCommitRequest,
    SnapshotFileSpec,
    SnapshotSummary,
    WorldSyncConfigResponse,
    WsAuthMessage,
    WsConsoleResultMessage,
    WsHandoffAckMessage,
    WsMetricsMessage,
    WsPongMessage,
    WsReauthMessage,
)
from peerhost.shared.rcon import (
    MAX_RCON_COMMAND_BYTES,
    MAX_RCON_RESPONSE_BYTES,
    MAX_RCON_RESPONSE_PACKETS,
    SERVERDATA_AUTH,
    SERVERDATA_AUTH_RESPONSE,
    SERVERDATA_EXECCOMMAND,
    SERVERDATA_RESPONSE_VALUE,
    AsyncRconClient,
    RconAuthError,
    RconConfig,
    RconError,
    RconProtocolError,
    RconSecurityError,
    RconTimeoutError,
)


def _build_raw_mca(
    entries: list[tuple[int, int, int, int, bytes, int | None]],
    *,
    total_sectors: int | None = None,
    slack_byte: int = 0,
) -> bytes:
    """Build a synthetic Anvil ``.mca`` buffer.

    Entries are ``(slot_idx, offset, comp_type, timestamp, payload, count_override)``.
    """
    required = 2
    for _, offset, _, _, payload, override in entries:
        declared = 1 + len(payload)
        auto_count = (4 + declared + SECTOR_BYTES - 1) // SECTOR_BYTES
        count = override if override is not None else auto_count
        required = max(required, offset + count)
    sectors = required if total_sectors is None else total_sectors
    buf = bytearray([slack_byte] * (sectors * SECTOR_BYTES))
    buf[:HEADER_BYTES] = b"\x00" * HEADER_BYTES
    locations = [0] * SLOT_COUNT
    timestamps = [0] * SLOT_COUNT
    for slot_idx, offset, comp_type, ts, payload, override in entries:
        declared = 1 + len(payload)
        auto_count = (4 + declared + SECTOR_BYTES - 1) // SECTOR_BYTES
        count = override if override is not None else auto_count
        locations[slot_idx] = (offset << 8) | (count & 0xFF)
        timestamps[slot_idx] = ts
        pos = offset * SECTOR_BYTES
        struct.pack_into("!IB", buf, pos, declared, comp_type)
        buf[pos + 5 : pos + 5 + len(payload)] = payload
    struct.pack_into("!1024I", buf, 0, *locations)
    struct.pack_into("!1024I", buf, SECTOR_BYTES, *timestamps)
    return bytes(buf)


def _make_lz4_java_block(
    *,
    method: int = 0x20,
    level: int = 6,
    payload: bytes = b"compressed-data",
    decompressed_len: int | None = None,
    checksum: int = 0x12345678,
) -> bytes:
    dlen = len(payload) if decompressed_len is None else decompressed_len
    hdr = struct.pack("<BIII", method | level, len(payload), dlen, checksum)
    return LZ4_JAVA_MAGIC + hdr + payload


# ---------------------------------------------------------------------------
# Lazy import invariant (Amendment #19)
# ---------------------------------------------------------------------------


def test_shared_init_does_not_eagerly_export_anvil_or_import_blake3() -> None:
    assert "split_mca_chunks" not in shared_pkg.__all__
    assert "anvil" not in shared_pkg.__all__
    assert "phb1" not in shared_pkg.__all__
    proc = subprocess.run(  # noqa: S603
        [
            sys.executable,
            "-c",
            (
                "import sys, peerhost.shared, peerhost.shared.anvil, peerhost.shared.phb1; "
                "assert 'blake3' not in sys.modules; "
                "assert 'zstandard' not in sys.modules"
            ),
        ],
        check=True,
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0


# ---------------------------------------------------------------------------
# Paths validators (Amendment #10)
# ---------------------------------------------------------------------------


class TestV3PathValidators:
    @pytest.mark.parametrize(
        ("raw", "expected"),
        [
            ("http://127.0.0.1:8080", "http://127.0.0.1:8080"),
            ("http://127.0.0.1:8080/", "http://127.0.0.1:8080"),
            ("https://127.0.0.1:8443/api", "https://127.0.0.1:8443/api"),
            ("http://localhost:8080", "http://localhost:8080"),
            ("http://LOCALHOST:25590/", "http://LOCALHOST:25590"),
            ("https://localhost:8443", "https://localhost:8443"),
            ("http://[::1]:8080", "http://[::1]:8080"),
            ("https://[::1]:8443/", "https://[::1]:8443"),
        ],
    )
    def test_validate_loopback_url_accepts_loopback(self, raw: str, expected: str) -> None:
        assert validate_loopback_url(raw) == expected

    @pytest.mark.parametrize(
        "bad",
        [
            "",
            "   ",
            "ftp://127.0.0.1:8080",
            "http://localhost.:8080",
            "https://localhost.:8080",
            "http://sub.localhost:8080",
            "http://0.0.0.0:8080",
            "https://0.0.0.0:8080",
            "http://10.0.0.1:8080",
            "https://10.0.0.1:8080",
            "https://172.16.0.5:8080",
            "https://192.168.1.10:8080",
            "http://169.254.169.254/latest/meta-data",
            "https://169.254.169.254/latest/meta-data",
            "http://127.0.0.2:8080",
            "https://127.0.0.2:8080",
            "http://[::ffff:127.0.0.1]:8080",
            "https://[::ffff:127.0.0.1]:8080",
            "https://[::ffff:7f00:1]:8080",
            "https://[::ffff:169.254.169.254]:8080",
            "https://example.com:8080",
            "http://user:pass@127.0.0.1:8080",
            "http://@127.0.0.1:8080",
            "http://127.0.0.1:8080?x=1",
            "http://127.0.0.1:8080?",
            "http://127.0.0.1:8080#frag",
            "http://127.0.0.1:8080#",
            "http://127.0.0.1:8080\r\n",
            "http://127.0.0.1:8080\x00",
            "http://127.0.0.1:99999",
            "http://127.0.0.1\\@evil.com",
        ],
    )
    def test_validate_loopback_url_rejects_unsafe(self, bad: str) -> None:
        with pytest.raises(ValueError):
            validate_loopback_url(bad)

    def test_validate_loopback_url_allow_remote(self) -> None:
        assert (
            validate_loopback_url("https://gate.example.com:8443/", allow_remote=True)
            == "https://gate.example.com:8443"
        )
        assert (
            validate_loopback_url("http://127.0.0.1:8080", allow_remote=True)
            == "http://127.0.0.1:8080"
        )
        with pytest.raises(ValueError):
            validate_loopback_url("http://gate.example.com:8080", allow_remote=True)
        with pytest.raises(ValueError):
            validate_loopback_url("http://127.0.0.1:8080", allow_remote="yes")  # type: ignore[arg-type]

    def test_validate_console_command(self) -> None:
        assert validate_console_command("  save-all flush  ") == "save-all flush"
        assert validate_console_command("say héllo", max_bytes=10) == "say héllo"
        with pytest.raises(ValueError):
            validate_console_command("say héllo", max_bytes=9)
        for bad in (
            "",
            "   ",
            "list\nstop",
            "list\rstop",
            "list\r\n",
            "\nlist",
            "list\x00stop",
            "list\tfoo",
            "say \x1b[31mred",
            "say \x7f",
            "say \x85next",
            "say \x9b0m",
            "bad\ud800surrogate",
        ):
            with pytest.raises(ValueError):
                validate_console_command(bad)

    def test_validate_mca_and_mcc_names(self) -> None:
        assert validate_mca_name("r.0.0.mca") == (0, 0)
        assert validate_mca_name("r.-12.3456789.mca") == (-12, 3456789)
        for bad in (
            "r.0.0.MCA",
            "r.0.0.mca\n",
            "r.12345678.0.mca",
            "region/r.0.0.mca",
            "r.٠.0.mca",  # Arabic-Indic digit must be rejected
            "c.0.0.mcc",
            "r.+1.0.mca",
        ):
            with pytest.raises(ValueError):
                validate_mca_name(bad)

        assert validate_mcc_name("c.-32.123456789.mcc") == (-32, 123456789)
        for bad in ("c.0.0.MCC", "c.1234567890.0.mcc", "c.0.0.mca", "c.٠.0.mcc"):
            with pytest.raises(ValueError):
                validate_mcc_name(bad)

    def test_validate_loopback_address(self) -> None:
        assert validate_loopback_address("127.0.0.1:25600") == ("127.0.0.1", 25600)
        assert validate_loopback_address("127.0.0.1:1024") == ("127.0.0.1", 1024)
        assert validate_loopback_address("[::1]:65535") == ("::1", 65535)
        for bad in (
            "127.0.0.1:80",
            "127.0.0.1:1023",
            "127.0.0.1:65536",
            "127.0.0.1:01024",
            "localhost:25600",
            "0.0.0.0:25600",
            "10.0.0.1:25600",
            "[::ffff:127.0.0.1]:25600",
            "::1:25600",
            "127.0.0.1:25600\n",
            "127.0.0.2:25600",
        ):
            with pytest.raises(ValueError):
                validate_loopback_address(bad)


# ---------------------------------------------------------------------------
# BLAKE3, StatCache single-flight, and open_sqlite_wal
# ---------------------------------------------------------------------------


class TestFilesV3:
    @pytest.mark.asyncio
    async def test_blake3_helpers_and_lowercase_enforcement(self, tmp_path: Path) -> None:
        assert blake3_bytes(b"") == EMPTY_BLAKE3
        digest = blake3_bytes(b"peerhost-v3-anvil")
        assert is_valid_blake3(digest) is True
        assert validate_blake3_hex(digest) == digest
        assert verify_blake3(digest, digest) is True
        assert verify_blake3(digest, EMPTY_BLAKE3) is False

        upper = digest.upper()
        assert upper != digest
        assert is_valid_blake3(upper) is False
        assert verify_blake3(upper, digest) is False
        assert verify_blake3(digest, upper) is False
        with pytest.raises(ValueError):
            validate_blake3_hex(upper)
        for bad in ("", "abc", "g" * 64, digest + "\n", digest[:-1], 123):
            assert is_valid_blake3(bad) is False  # type: ignore[arg-type]

        sample = tmp_path / "chunk.bin"
        payload = b"hello-blake3-" * 5000
        sample.write_bytes(payload)
        assert blake3_file(sample, chunk_size=1024) == blake3_bytes(payload)
        assert await async_blake3_file(sample) == blake3_bytes(payload)
        with pytest.raises(ValueError):
            blake3_file(sample, chunk_size=0)
        with pytest.raises(ValueError):
            blake3_file(sample, chunk_size=True)

    def test_stat_cache_single_flight_deduplication(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        target = tmp_path / "r.0.0.mca"
        target.write_bytes(b"A" * 16384)
        cache = StatCache()
        real_sha256_file = shared_files.sha256_file
        call_count = 0
        count_lock = threading.Lock()
        workers = 8
        barrier = threading.Barrier(workers)

        def slow_sha256(path: Path, chunk_size: int = 65536) -> str:
            nonlocal call_count
            with count_lock:
                call_count += 1
            time.sleep(0.05)
            return real_sha256_file(path, chunk_size=chunk_size)

        monkeypatch.setattr(shared_files, "sha256_file", slow_sha256)

        results: list[str] = []
        errors: list[BaseException] = []

        def run_worker() -> None:
            try:
                barrier.wait(timeout=5.0)
                results.append(cache.get_or_hash(target, "region/r.0.0.mca"))
            except BaseException as exc:  # pragma: no cover - test capture
                errors.append(exc)

        threads = [threading.Thread(target=run_worker) for _ in range(workers)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=5.0)

        assert errors == []
        assert len(results) == workers
        assert len(set(results)) == 1
        assert call_count == 1
        assert cache._key_locks == {}

    def test_open_sqlite_wal_pragmas_permissions_and_readonly(self, tmp_path: Path) -> None:
        db_path = tmp_path / "nested" / "snapshots.db"
        conn = open_sqlite_wal(db_path)
        try:
            assert conn.row_factory is sqlite3.Row
            assert conn.execute("PRAGMA journal_mode").fetchone()[0].lower() == "wal"
            assert conn.execute("PRAGMA foreign_keys").fetchone()[0] == 1
            assert conn.execute("PRAGMA busy_timeout").fetchone()[0] == 5000
            assert conn.execute("PRAGMA cache_size").fetchone()[0] == -4096
            assert conn.execute("PRAGMA journal_size_limit").fetchone()[0] == 16 * 1024 * 1024
            assert conn.execute("PRAGMA wal_autocheckpoint").fetchone()[0] == 1000
            conn.execute("CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT NOT NULL)")
            conn.execute("INSERT INTO items (name) VALUES ('ok')")
            conn.commit()
            if os.name == "posix":
                assert stat.S_IMODE(db_path.stat().st_mode) == 0o600
        finally:
            conn.close()

        ro_conn = open_sqlite_wal(db_path, readonly=True)
        try:
            row = ro_conn.execute("SELECT name FROM items WHERE id = 1").fetchone()
            assert row["name"] == "ok"
            with pytest.raises(sqlite3.OperationalError):
                ro_conn.execute("INSERT INTO items (name) VALUES ('nope')")
        finally:
            ro_conn.close()

        if os.name == "posix":
            link = tmp_path / "link.db"
            link.symlink_to(db_path)
            with pytest.raises(PathTraversalError):
                open_sqlite_wal(link)


# ---------------------------------------------------------------------------
# SyncPolicy v3 patterns and Admin access/upload rules (Amendments #9, #18, #20)
# ---------------------------------------------------------------------------


class TestSyncPolicyV3:
    def test_matches_any_signature_preserved(self) -> None:
        assert (
            _matches_any(
                "config/paper-global.yml",
                ["config", "paper-global.yml"],
                ("config/paper-global.yml",),
            )
            is True
        )
        assert _matches_any("world/level.dat", ["world", "level.dat"], ("*.dat_old",)) is False

    @pytest.mark.parametrize(
        "ignored_path",
        [
            "world/level.dat_old",
            "world/playerdata/uuid.dat_new",
            ".fabric/remappedJars/mc.jar",
            ".mixin.out/audit.txt",
            ".cache/data.bin",
            "backups/2026-01-01.zip",
            "simplebackups/world.tar.gz",
            "ftbbackups2/snap.zip",
        ],
    )
    def test_new_ignored_patterns(self, ignored_path: str) -> None:
        assert DEFAULT_SYNC_POLICY.is_ignored(ignored_path) is True
        assert DEFAULT_SYNC_POLICY.should_include_in_manifest(ignored_path) is False
        assert DEFAULT_SYNC_POLICY.can_upload(ignored_path)[0] is False

    @pytest.mark.parametrize(
        "cred_path",
        [
            "rathole.toml",
            "rathole-client.toml",
            "frpc.toml",
            "frpc-node.ini",
            "frps.toml",
            "forwarding.secret",
            "config/paper-global.yml",
            "velocity.toml",
            "gate.yml",
            "plugins/peerhost-standby/config.yml",
            "standby.secret",
        ],
    )
    def test_new_host_credential_patterns(self, cred_path: str) -> None:
        assert DEFAULT_SYNC_POLICY.is_host_credential_path(cred_path) is True
        assert DEFAULT_SYNC_POLICY.should_include_in_manifest(cred_path) is False
        assert DEFAULT_SYNC_POLICY.can_upload(cred_path)[0] is False
        assert DEFAULT_SYNC_POLICY.can_admin_access(cred_path)[0] is False
        assert DEFAULT_SYNC_POLICY.can_admin_upload(cred_path)[0] is False

    def test_server_properties_stays_downloadable_for_v2(self) -> None:
        assert DEFAULT_SYNC_POLICY.is_host_credential_path("server.properties") is False
        assert DEFAULT_SYNC_POLICY.should_include_in_manifest("server.properties") is True
        assert DEFAULT_SYNC_POLICY.can_upload("server.properties")[0] is False
        assert DEFAULT_SYNC_POLICY.can_admin_access("server.properties") == (True, None)
        assert DEFAULT_SYNC_POLICY.can_admin_upload("server.properties") == (True, None)

    def test_admin_access_and_upload_policy(self) -> None:
        policy = SyncPolicy()
        # Hard denies
        for denied in (
            "meta",
            "meta/snapshots.db",
            "sub/meta/x.txt",
            "blobs",
            "blobs/af/af1349",
            "cloudflared-tunnel/token.txt",
            ".env",
            ".env.prod",
            "config.yaml",
            "cert.pem",
            "../escape.txt",
        ):
            assert policy.can_admin_access(denied)[0] is False
            assert policy.can_admin_upload(denied)[0] is False

        # Allowed direct plugin/mod jars and configured server_jar
        for allowed in (
            "plugins/Vault.jar",
            "plugins/Vault.jar.disabled",
            "mods/lithium-1.21.jar",
            "mods/lithium-1.21.jar.disabled",
            "server.jar",
            "ops.json",
            "whitelist.json",
            "world/level.dat",
            "plugins/MyPlugin/config.yaml",
        ):
            assert policy.can_admin_upload(allowed) == (True, None)
            # Peer Hosts stay blocked for restricted files (including disabled JARs)
            if allowed.endswith((".jar", ".jar.disabled", ".json")) or allowed == "server.jar":
                assert policy.can_upload(allowed)[0] is False

        # Custom server_jar
        assert policy.can_admin_upload("jars/paper.jar", server_jar="jars/paper.jar") == (
            True,
            None,
        )
        assert policy.can_admin_upload("server.jar", server_jar="jars/paper.jar")[0] is False

        # Disallowed jar locations and bare names
        for bad_jar in (
            "evil.jar",
            "server.jar.disabled",
            "plugins/sub/nested.jar",
            "mods/sub/nested.jar.disabled",
            "plugins/.jar",
            "mods/.jar.disabled",
            "libraries/com/evil.jar",
        ):
            assert policy.can_admin_upload(bad_jar)[0] is False

        # Blocked native executables and scripts
        for bad_exec in (
            "run.sh",
            "plugins/START.SH",
            "start.bat",
            "start.cmd",
            "deploy.ps1",
            "payload.exe",
            "native.dll",
            "libfoo.so",
            "libfoo.dylib",
            "app.war",
            "Exploit.class",
        ):
            assert policy.can_admin_upload(bad_exec)[0] is False


# ---------------------------------------------------------------------------
# Protocol v3 constants & schemas
# ---------------------------------------------------------------------------


class TestProtocolV3:
    def test_session_status_response_keeps_exact_two_fields(self) -> None:
        assert set(SessionStatusResponse.model_fields.keys()) == {"is_locked", "host_id"}
        dumped = SessionStatusResponse(is_locked=True, host_id="peer-a").model_dump()
        assert dumped == {"is_locked": True, "host_id": "peer-a"}

    def test_constants_and_backward_compat_defaults(self) -> None:
        assert EPOCH_HEADER == "X-PeerHost-Epoch"
        assert CSRF_HEADER == "X-CSRF-Token"
        assert ADMIN_COOKIE_NAME == "ph_admin"
        assert BLOB_BATCH_CONTENT_TYPE == "application/vnd.peerhost.blobs-v1"
        assert BLOB_BATCH_MAGIC == b"PHB1"
        assert (BLOB_FLAG_RAW, BLOB_FLAG_ZSTD) == (0x00, 0x01)
        assert ROUTE_WORLD_BLOBS == "/world/blobs"
        assert ROUTE_WORLD_BLOBS_MISSING == "/world/blobs/missing"
        assert ROUTE_WORLD_BLOBS_BATCH == "/world/blobs/batch"
        assert ROUTE_WORLD_BLOBS_FETCH == "/world/blobs/fetch"
        assert ROUTE_WORLD_SNAPSHOTS == "/world/snapshots"
        assert ROUTE_WORLD_EVENTS == "/world/events"
        assert ROUTE_WORLD_WS_CONTROL == "/world/ws/control"
        assert ROUTE_ADMIN_PREFIX == "/admin"
        assert ROUTE_ADMIN_API_PREFIX == "/admin/api"
        assert SSE_EVENT_NAMES == (
            "snapshot_committed",
            "session_claimed",
            "session_released",
            "session_expired",
            "peer_suspect",
            "handoff_state",
            "standby_ranked",
            "console_line",
            "audit_event",
            "client_log",
            "resync_required",
        )

        claim = SessionClaimResponse(token="t", heartbeat_interval=10, lock_timeout=30)
        assert claim.host_epoch == 0
        hb = SessionHeartbeatResponse(host_id="h1", timestamps=SessionTimestamps())
        assert hb.host_epoch == 0
        assert hb.heartbeat_interval is None
        assert hb.lock_timeout is None
        cfg = WorldSyncConfigResponse(restricted=[], ignored=[], readonly=[])
        assert cfg.protocol_version == 3
        assert cfg.delta_sync_enabled is True
        assert cfg.tunnel_provider == "frp"
        assert cfg.proxy_enabled is False
        assert cfg.snapshot_interval_seconds == 60
        assert cfg.ws_heartbeat_interval == 1.0
        assert cfg.ws_lease_timeout == 5.0

    def test_blob_snapshot_and_metrics_validation(self) -> None:
        valid_h = EMPTY_BLAKE3
        assert BlobsMissingRequest(hashes=[valid_h]).hashes == [valid_h]
        with pytest.raises(ValidationError):
            BlobsMissingRequest(hashes=[valid_h.upper()])
        with pytest.raises(ValidationError):
            BlobsMissingRequest(hashes=[valid_h] * (MAX_BLOBS_MISSING_REQUEST + 1))

        assert BlobsFetchRequest(hashes=[valid_h]).zstd_hashes == []
        with pytest.raises(ValidationError):
            BlobsFetchRequest(hashes=[valid_h] * (MAX_BLOBS_FETCH_REQUEST + 1))

        commit = SnapshotCommitRequest(
            expected_epoch=2,
            base_rev=1,
            files=[
                SnapshotFileSpec(
                    path="region/r.0.0.mca",
                    mode="anvil_mca",
                    size_bytes=12288,
                    blake3_hex=valid_h,
                    chunks=[
                        SnapshotChunkSpec(
                            slot_idx=0,
                            compression_type=2,
                            timestamp_sec=100,
                            payload_size=50,
                            blob_hash=valid_h,
                        )
                    ],
                )
            ],
            deleted=["old.dat"],
            note="clean save",
        )
        assert commit.files[0].path == "region/r.0.0.mca"
        with pytest.raises(ValidationError):
            SnapshotCommitRequest(expected_epoch=1, base_rev=0, note="bad\nnote")

        # PeerMetricsReport rejects NaN, Inf, negatives, and bools
        report = PeerMetricsReport(ram_free_mb=4096, upload_mbps=50.5, uptime_seconds=120.0)
        assert report.upload_mbps == 50.5
        for bad_kwargs in (
            {"upload_mbps": math.nan},
            {"upload_mbps": math.inf},
            {"upload_mbps": -0.1},
            {"uptime_seconds": math.nan},
            {"uptime_seconds": -1.0},
            {"ram_free_mb": -1},
            {"ram_free_mb": True},
            {"upload_mbps": False},
            {"rtt_ms": 1.0},  # extra="forbid" blocks spoofed RTT
        ):
            with pytest.raises(ValidationError):
                PeerMetricsReport(**bad_kwargs)  # type: ignore[arg-type]

        rank = PeerRankEntry(host_id="p1", rank=1, role="active", score=0.9)
        assert rank.role == "active"
        assert HandoffRequest(target_host_id="p2", reason="reboot").target_host_id == "p2"
        assert HandoffStateResponse().phase == "IDLE"
        assert WsAuthMessage(host_id="peer-1").type == "auth"
        assert WsPongMessage(seq=1, epoch=2, last_synced_rev=5, role="host").seq == 1
        assert WsMetricsMessage(metrics=report).type == "metrics"
        assert WsConsoleResultMessage(req_id="req-1", ok=True, output="ok").ok is True
        assert WsHandoffAckMessage(phase="FLUSHING", ok=True, rev=3).rev == 3

    def test_hardened_bounds_standby_mode_and_ws_reauth(self) -> None:
        valid_h = EMPTY_BLAKE3
        assert MAX_SQLITE_INT64 == 0x7FFF_FFFF_FFFF_FFFF == 9_223_372_036_854_775_807
        assert MAX_SNAPSHOT_FILES == 100_000
        assert MAX_SNAPSHOT_DELETED == 100_000
        assert MAX_SNAPSHOT_FILE_CHUNKS == 65_536
        over_i64 = MAX_SQLITE_INT64 + 1

        # Exact MAX_SQLITE_INT64 accepted; MAX_SQLITE_INT64 + 1 rejected across persisted ints.
        chunk_ok = SnapshotChunkSpec(
            slot_idx=MAX_SQLITE_INT64, payload_size=MAX_SQLITE_INT64, blob_hash=valid_h
        )
        assert chunk_ok.payload_size == MAX_SQLITE_INT64
        with pytest.raises(ValidationError):
            SnapshotChunkSpec(slot_idx=over_i64, payload_size=0, blob_hash=valid_h)
        with pytest.raises(ValidationError):
            SnapshotChunkSpec(slot_idx=0, payload_size=over_i64, blob_hash=valid_h)

        file_ok = SnapshotFileSpec(
            path="world/level.dat",
            mode="whole",
            size_bytes=MAX_SQLITE_INT64,
            mtime_ns=MAX_SQLITE_INT64,
            blake3_hex=valid_h,
        )
        assert file_ok.size_bytes == MAX_SQLITE_INT64
        with pytest.raises(ValidationError):
            SnapshotFileSpec(
                path="world/level.dat", mode="whole", size_bytes=over_i64, blake3_hex=valid_h
            )
        with pytest.raises(ValidationError):
            SnapshotFileSpec(
                path="world/level.dat",
                mode="whole",
                size_bytes=0,
                mtime_ns=over_i64,
                blake3_hex=valid_h,
            )

        commit_ok = SnapshotCommitRequest(
            expected_epoch=MAX_SQLITE_INT64,
            base_rev=MAX_SQLITE_INT64,
            raw_bytes_equivalent=MAX_SQLITE_INT64,
            uploaded_bytes=MAX_SQLITE_INT64,
        )
        assert commit_ok.base_rev == MAX_SQLITE_INT64
        for field_name in ("expected_epoch", "base_rev", "raw_bytes_equivalent", "uploaded_bytes"):
            kwargs = {"expected_epoch": 0, "base_rev": 0, field_name: over_i64}
            with pytest.raises(ValidationError):
                SnapshotCommitRequest(**kwargs)  # type: ignore[arg-type]

        summary_ok = SnapshotSummary(
            rev=MAX_SQLITE_INT64,
            parent_rev=MAX_SQLITE_INT64,
            host_epoch=MAX_SQLITE_INT64,
            host_id="h1",
            tree_digest=valid_h,
            file_count=MAX_SQLITE_INT64,
            total_raw_bytes=MAX_SQLITE_INT64,
            raw_bytes_equivalent=MAX_SQLITE_INT64,
            uploaded_bytes=MAX_SQLITE_INT64,
            changed_files=MAX_SQLITE_INT64,
            deleted_files=MAX_SQLITE_INT64,
            created_at="2026-01-01T00:00:00Z",
        )
        assert summary_ok.rev == MAX_SQLITE_INT64
        with pytest.raises(ValidationError):
            SnapshotSummary(
                rev=over_i64,
                host_id="h1",
                tree_digest=valid_h,
                file_count=0,
                total_raw_bytes=0,
                created_at="2026-01-01T00:00:00Z",
            )
        with pytest.raises(ValidationError):
            SnapshotSummary(
                rev=0,
                host_epoch=over_i64,
                host_id="h1",
                tree_digest=valid_h,
                file_count=0,
                total_raw_bytes=0,
                created_at="2026-01-01T00:00:00Z",
            )

        assert SessionClaimResponse(
            token="t", heartbeat_interval=1, lock_timeout=2, host_epoch=MAX_SQLITE_INT64
        ).host_epoch == MAX_SQLITE_INT64
        with pytest.raises(ValidationError):
            SessionClaimResponse(
                token="t", heartbeat_interval=1, lock_timeout=2, host_epoch=over_i64
            )
        with pytest.raises(ValidationError):
            SessionHeartbeatResponse(
                host_id="h1", timestamps=SessionTimestamps(), host_epoch=over_i64
            )
        with pytest.raises(ValidationError):
            HandoffRequest(expected_epoch=over_i64)
        with pytest.raises(ValidationError):
            WsHandoffAckMessage(phase="FLUSHING", rev=over_i64)
        assert WsHandoffAckMessage(phase="FLUSHING", rev=MAX_SQLITE_INT64).rev == MAX_SQLITE_INT64
        with pytest.raises(ValidationError):
            WsPongMessage(seq=over_i64)

        # List max_length constraints on SnapshotCommitRequest and SnapshotFileSpec (SEC-02).
        assert any(
            getattr(meta, "max_length", None) == MAX_SNAPSHOT_FILES
            for meta in SnapshotCommitRequest.model_fields["files"].metadata
        )
        assert any(
            getattr(meta, "max_length", None) == MAX_SNAPSHOT_DELETED
            for meta in SnapshotCommitRequest.model_fields["deleted"].metadata
        )
        assert any(
            getattr(meta, "max_length", None) == MAX_SNAPSHOT_FILE_CHUNKS
            for meta in SnapshotFileSpec.model_fields["chunks"].metadata
        )
        with pytest.raises(ValidationError):
            SnapshotCommitRequest.model_validate(
                {
                    "expected_epoch": 1,
                    "base_rev": 0,
                    "deleted": ["a.dat"] * (MAX_SNAPSHOT_DELETED + 1),
                }
            )
        with pytest.raises(ValidationError):
            SnapshotCommitRequest(
                expected_epoch=1,
                base_rev=0,
                files=[file_ok] * (MAX_SNAPSHOT_FILES + 1),
            )
        with pytest.raises(ValidationError):
            SnapshotFileSpec(
                path="world/region/r.0.0.mca",
                mode="fixed_4k",
                size_bytes=0,
                blake3_hex=valid_h,
                chunks=[chunk_ok] * (MAX_SNAPSHOT_FILE_CHUNKS + 1),
            )

        # PeerMetricsReport upper bounds prevent OverflowError (SEC-19) and support standby_mode.
        max_report = PeerMetricsReport(
            ram_free_mb=16_777_216,
            ram_total_mb=16_777_216,
            disk_free_mb=1_073_741_824,
            uptime_seconds=10_000_000_000.0,
            crash_count_recent=1_000_000,
            upload_mbps=1_000_000.0,
            standby_mode="hot_paper",
        )
        assert max_report.standby_mode == "hot_paper"
        assert PeerMetricsReport().standby_mode is None

        for bad_metrics in (
            {"ram_free_mb": 16_777_217},
            {"ram_free_mb": 10**309},
            {"ram_total_mb": 16_777_217},
            {"disk_free_mb": 1_073_741_825},
            {"uptime_seconds": 10_000_000_000.1},
            {"uptime_seconds": math.inf},
            {"uptime_seconds": -math.inf},
            {"crash_count_recent": 1_000_001},
            {"upload_mbps": 1_000_000.1},
            {"upload_mbps": -math.inf},
            {"upload_mbps": 10**400},
            {"standby_mode": "invalid"},
        ):
            with pytest.raises(ValidationError):
                PeerMetricsReport(**bad_metrics)  # type: ignore[arg-type]

        # WsAuthMessage optional standby_mode (CR-13).
        assert WsAuthMessage(host_id="peer-1").standby_mode is None
        for mode in ("off", "warm", "hot_paper"):
            assert WsAuthMessage(host_id="peer-1", standby_mode=mode).standby_mode == mode  # type: ignore[arg-type]
        with pytest.raises(ValidationError):
            WsAuthMessage(host_id="peer-1", standby_mode="cold")  # type: ignore[arg-type]

        # WsReauthMessage strict in-band lease re-authentication frame (CR-01 / SEC-01).
        reauth = WsReauthMessage(session_token="jwt.token.here")
        assert reauth.type == "reauth"
        assert reauth.session_token == "jwt.token.here"
        for bad_reauth in (
            {},
            {"session_token": ""},
            {"session_token": "x" * 4097},
            {"type": "auth", "session_token": "tok"},
            {"session_token": "tok", "extra": 1},
        ):
            with pytest.raises(ValidationError):
                WsReauthMessage.model_validate(bad_reauth)


# ---------------------------------------------------------------------------
# Pure-Python Anvil .mca & fixed 4 KiB chunker
# ---------------------------------------------------------------------------


class TestAnvilChunker:
    def test_empty_zero_byte_mca_roundtrip_and_header(self, tmp_path: Path) -> None:
        empty_file = tmp_path / "r.0.0.mca"
        empty_file.write_bytes(b"")
        info = inspect_mca_header(empty_file)
        assert info.is_empty is True
        assert info.size_bytes == 0
        assert info.header_blake3 == EMPTY_BLAKE3
        assert info.occupied_slots == 0

        split = split_mca_chunks(b"")
        assert split.is_empty is True
        assert len(split.slots) == SLOT_COUNT
        assert split.occupied_slots == ()
        assert split.blobs == {}
        assert split.raw_size == 0
        assert split.compacted_size == 0

        rebuilt = assemble_mca(split.slots, lambda _: b"", is_empty=True)
        assert rebuilt == b""

        # Rejects non-empty slots with is_empty=True
        bad_slots = list(split.slots)
        bad_slots[0] = ChunkSlot(0, COMPRESSION_ZLIB, 1, EMPTY_BLAKE3, 0)
        with pytest.raises(AnvilFormatError):
            assemble_mca(bad_slots, lambda _: b"", is_empty=True)

    def test_header_only_8k_mca_distinct_from_empty(self) -> None:
        raw = b"\x00" * HEADER_BYTES
        split = split_mca_chunks(raw)
        assert split.is_empty is False
        assert split.raw_size == HEADER_BYTES
        assert split.compacted_size == HEADER_BYTES
        assert split.occupied_slots == ()
        rebuilt = assemble_mca(split.slots, lambda _: b"", is_empty=False)
        assert rebuilt == raw

    def test_roundtrip_zlib_lz4_external_and_compaction(self, tmp_path: Path) -> None:
        zlib_payload = zlib.compress(b"nbt-chunk-data-" * 400)
        lz4_payload = _make_lz4_java_block(
            method=0x20, payload=b"\x10\x00" * 200, decompressed_len=1024
        )
        raw_payload = b"raw-uncompressed-chunk" * 10

        # Fragmented layout with holes at sectors 2..4, 6..9, and dirty 0xAA slack bytes
        raw_mca = _build_raw_mca(
            [
                (5, 10, COMPRESSION_ZLIB, 1_700_000_001, zlib_payload, None),
                (42, 5, COMPRESSION_LZ4, 1_700_000_009, lz4_payload, None),
                (512, 15, COMPRESSION_UNCOMPRESSED, 1_700_000_005, raw_payload, None),
                (1023, 20, EXTERNAL_CHUNK_FLAG | COMPRESSION_ZLIB, 1_700_000_002, b"", None),
            ],
            total_sectors=25,
            slack_byte=0xAA,
        )
        mca_path = tmp_path / "r.-1.2.mca"
        mca_path.write_bytes(raw_mca)

        hdr = inspect_mca_header(mca_path)
        assert hdr.is_empty is False
        assert hdr.size_bytes == 25 * SECTOR_BYTES
        assert hdr.occupied_slots == 4
        assert hdr.max_timestamp == 1_700_000_009

        split = split_mca_chunks(raw_mca)
        assert split.is_empty is False
        assert split.raw_size == 25 * SECTOR_BYTES
        assert len(split.occupied_slots) == 4
        assert split.slots[1023] is not None
        assert split.slots[1023].is_external is True
        assert split.slots[1023].blob_hash == EMPTY_BLAKE3
        assert split.slots[1023].payload_size == 0
        assert EMPTY_BLAKE3 not in split.blobs
        assert len(split.blobs) == 3

        # Reassemble -> auto-compacts sequentially from sector 2 with zeroed slack!
        fetched: list[str] = []

        def get_blob(h: str) -> bytes:
            fetched.append(h)
            return split.blobs[h]

        compacted = assemble_mca(split.slots, get_blob)
        assert len(compacted) == split.compacted_size
        assert len(compacted) < split.raw_size
        assert len(fetched) == 3  # external chunk never triggers get_blob

        # Re-splitting compacted output yields identical slots and is byte-idempotent
        resplit = split_mca_chunks(compacted)
        assert resplit.slots == split.slots
        assert resplit.blobs == split.blobs
        assert assemble_mca(resplit.slots, lambda h: resplit.blobs[h]) == compacted

        # Verify trailing slack bytes in compacted sector are zeroed
        first_loc = struct.unpack_from("!I", compacted, 5 * 4)[0]
        assert (first_loc >> 8) == 2
        slack_start = 2 * SECTOR_BYTES + 5 + len(zlib_payload)
        slack_end = (2 + (first_loc & 0xFF)) * SECTOR_BYTES
        assert compacted[slack_start:slack_end] == b"\x00" * (slack_end - slack_start)

        # slots_from_sparse reproduces the exact 1024-tuple
        assert slots_from_sparse(split.occupied_slots) == split.slots

    def test_rejects_corrupt_and_adversarial_mca(self, tmp_path: Path) -> None:
        # 0 < size < 8192
        short_file = tmp_path / "short.mca"
        short_file.write_bytes(b"\x00" * 100)
        with pytest.raises(AnvilFormatError):
            inspect_mca_header(short_file)
        with pytest.raises(AnvilFormatError):
            split_mca_chunks(b"\x00" * 100)

        # Unaligned trailing bytes
        with pytest.raises(AnvilFormatError):
            split_mca_chunks(b"\x00" * (HEADER_BYTES + 13))

        # Exceeds max_bytes
        with pytest.raises(AnvilFormatError):
            split_mca_chunks(b"\x00" * (HEADER_BYTES + SECTOR_BYTES), max_bytes=HEADER_BYTES)

        # Half-empty header entry (offset != 0, count == 0)
        half_a = bytearray(HEADER_BYTES + SECTOR_BYTES)
        struct.pack_into("!I", half_a, 0, (2 << 8) | 0)
        with pytest.raises(AnvilFormatError):
            split_mca_chunks(half_a)

        # Half-empty header entry (offset == 0, count != 0)
        half_b = bytearray(HEADER_BYTES + SECTOR_BYTES)
        struct.pack_into("!I", half_b, 0, (0 << 8) | 1)
        with pytest.raises(AnvilFormatError):
            split_mca_chunks(half_b)

        # offset < 2 (overlaps 8 KiB header!)
        bad_off = bytearray(HEADER_BYTES + SECTOR_BYTES)
        struct.pack_into("!I", bad_off, 0, (1 << 8) | 1)
        with pytest.raises(AnvilFormatError):
            split_mca_chunks(bad_off)

        # Past EOF
        past_eof = bytearray(HEADER_BYTES + SECTOR_BYTES)
        struct.pack_into("!I", past_eof, 0, (2 << 8) | 2)
        with pytest.raises(AnvilFormatError):
            split_mca_chunks(past_eof)

        # Overlapping sector amplification bomb (2 slots pointing to sector 2)
        bomb = bytearray(_build_raw_mca([(0, 2, COMPRESSION_ZLIB, 1, b"abc", None)]))
        struct.pack_into("!I", bomb, 4, (2 << 8) | 1)
        with pytest.raises(AnvilFormatError, match="Overlapping"):
            split_mca_chunks(bomb)

        # Zero declared chunk length
        zero_len = bytearray(_build_raw_mca([(0, 2, COMPRESSION_ZLIB, 1, b"abc", None)]))
        struct.pack_into("!IB", zero_len, 2 * SECTOR_BYTES, 0, COMPRESSION_ZLIB)
        with pytest.raises(AnvilFormatError, match="Zero"):
            split_mca_chunks(zero_len)

        # Declared length overflows allocated sector count (4 + len > 4096)
        overflow = bytearray(_build_raw_mca([(0, 2, COMPRESSION_ZLIB, 1, b"abc", None)]))
        struct.pack_into("!IB", overflow, 2 * SECTOR_BYTES, 4093, COMPRESSION_ZLIB)
        with pytest.raises(AnvilFormatError):
            split_mca_chunks(overflow)

        # Unsupported compression type
        bad_comp = _build_raw_mca([(0, 2, 99, 1, b"abc", None)])
        with pytest.raises(AnvilFormatError, match="compression"):
            split_mca_chunks(bad_comp)

        # External 0x80 chunk with declared_len != 1
        bad_ext = _build_raw_mca([(0, 2, EXTERNAL_CHUNK_FLAG | 2, 1, b"extra", None)])
        with pytest.raises(AnvilFormatError, match="External"):
            split_mca_chunks(bad_ext)

    @pytest.mark.parametrize("target_size", [17145, 25681, 1634711])
    def test_accepts_unpadded_paper_mca_tail_and_roundtrips_lossless(
        self, target_size: int
    ) -> None:
        """BUG-V3-15: Real Paper 1.21.4 .mca files omit trailing 4096-byte zero padding."""
        assert target_size % SECTOR_BYTES != 0
        # Pack preceding chunks in full sectors up to the last partial sector, then place a
        # final chunk whose exact payload ends right at target_size (unpadded tail!).
        last_sector_offset = target_size // SECTOR_BYTES
        tail_bytes = target_size % SECTOR_BYTES
        assert last_sector_offset >= 2
        assert tail_bytes >= 6

        entries: list[tuple[int, int, int, int, bytes, int | None]] = []
        next_off = 2
        slot_idx = 0
        # Fill intermediate sectors with a few multi-sector / single-sector chunks.
        while next_off < last_sector_offset:
            remaining = last_sector_offset - next_off
            sec_cnt = min(remaining, 250)
            payload_len = sec_cnt * SECTOR_BYTES - 128
            payload = bytes([slot_idx % 251]) * payload_len
            entries.append(
                (slot_idx, next_off, COMPRESSION_ZLIB, 1_700_000_000 + slot_idx, payload, None)
            )
            next_off += sec_cnt
            slot_idx += 1

        # Final chunk occupies the unpadded trailing sector and ends at exact target_size.
        tail_payload = b"P" * (tail_bytes - 5)
        entries.append(
            (slot_idx, last_sector_offset, COMPRESSION_ZLIB, 1_700_001_000, tail_payload, 1)
        )

        padded_raw = _build_raw_mca(entries, total_sectors=last_sector_offset + 1, slack_byte=0)
        unpadded_raw = padded_raw[:target_size]
        assert len(unpadded_raw) == target_size

        split = split_mca_chunks(unpadded_raw)
        assert split.is_empty is False
        assert split.raw_size == target_size
        assert len(split.occupied_slots) == len(entries)
        assert split.slots[slot_idx] is not None
        assert split.slots[slot_idx].payload_size == len(tail_payload)
        assert split.blobs[split.slots[slot_idx].blob_hash] == tail_payload

        # Default canonical assembly produces 4096-aligned compacted .mca with identical chunks.
        canonical = assemble_mca(split.slots, lambda h: split.blobs[h])
        assert len(canonical) == split.compacted_size
        assert len(canonical) % SECTOR_BYTES == 0
        resplit = split_mca_chunks(canonical)
        assert resplit.slots == split.slots
        assert resplit.blobs == split.blobs

        # Unpadded assembly preserves exact byte-for-byte unpadded tail length losslessly!
        exact_unpadded = assemble_mca(
            split.slots, lambda h: split.blobs[h], pad_final_sector=False
        )
        assert len(exact_unpadded) == target_size
        assert exact_unpadded == unpadded_raw

    def test_rejects_truncated_unpadded_mca_chunk_past_eof(self) -> None:
        """Truncating even 1 byte inside an unpadded final chunk raises AnvilFormatError."""
        payload = b"chunk-body-1234567890" * 20
        padded = _build_raw_mca([(0, 2, COMPRESSION_ZLIB, 100, payload, 1)])
        exact_end = 2 * SECTOR_BYTES + 5 + len(payload)

        # Exact end accepted.
        split = split_mca_chunks(padded[:exact_end])
        assert split.slots[0] is not None
        assert split.blobs[split.slots[0].blob_hash] == payload

        # 1 byte short of declared chunk payload -> rejected!
        with pytest.raises(AnvilFormatError, match="EOF"):
            split_mca_chunks(padded[: exact_end - 1])

        # Truncated mid-5-byte chunk prefix -> rejected!
        with pytest.raises(AnvilFormatError, match="EOF"):
            split_mca_chunks(padded[: 2 * SECTOR_BYTES + 3])

    def test_assemble_mca_validation_guards(self) -> None:
        base_slots: list[ChunkSlot | None] = [None] * SLOT_COUNT
        # Wrong slot list length
        with pytest.raises(AnvilFormatError):
            assemble_mca([None] * 10, lambda _: b"")

        # Timestamp overflow (> 0xFFFFFFFF) and negative
        for bad_ts in (-1, 0x1_0000_0000):
            bad = list(base_slots)
            bad[0] = ChunkSlot(0, COMPRESSION_ZLIB, bad_ts, EMPTY_BLAKE3, 0)
            with pytest.raises(AnvilFormatError, match="timestamp"):
                assemble_mca(bad, lambda _: b"")

        # Hash mismatch & length mismatch on get_blob
        payload = b"valid-payload"
        good_hash = blake3_bytes(payload)
        slots = list(base_slots)
        slots[0] = ChunkSlot(0, COMPRESSION_ZLIB, 10, good_hash, len(payload))
        with pytest.raises(AnvilFormatError, match="BLAKE3"):
            assemble_mca(slots, lambda _: b"tampered-data")
        with pytest.raises(AnvilFormatError, match="size"):
            assemble_mca(slots, lambda _: b"short")

        # Sector count > 255 rejected before allocation
        oversized_slot = list(base_slots)
        oversized_slot[0] = ChunkSlot(
            0, COMPRESSION_ZLIB, 1, EMPTY_BLAKE3, MAX_INLINE_PAYLOAD_BYTES + 1
        )
        with pytest.raises(AnvilFormatError, match="sectors"):
            assemble_mca(oversized_slot, lambda _: b"")

        # Duplicate / out-of-range in slots_from_sparse
        with pytest.raises(AnvilFormatError):
            slots_from_sparse([ChunkSlot(1024, 2, 0, EMPTY_BLAKE3, 0)])
        with pytest.raises(AnvilFormatError):
            slots_from_sparse(
                [
                    ChunkSlot(3, 2, 0, EMPTY_BLAKE3, 0),
                    ChunkSlot(3, 2, 1, EMPTY_BLAKE3, 0),
                ]
            )

    def test_lz4_java_block_validator_and_helpers(self) -> None:
        raw_blk = _make_lz4_java_block(method=0x10, payload=b"abcd", decompressed_len=4)
        lz4_blk = _make_lz4_java_block(method=0x20, payload=b"\x40abcd", decompressed_len=100)
        end_blk = _make_lz4_java_block(method=0x10, payload=b"", decompressed_len=0, checksum=0)

        assert is_valid_lz4_java_block(raw_blk) is True
        assert is_valid_lz4_java_block(lz4_blk + end_blk) is True
        assert is_valid_lz4_java_block(b"") is False
        assert is_valid_lz4_java_block(b"NOTLZ4!!" + b"\x00" * 20) is False
        # Bad method nibble
        assert is_valid_lz4_java_block(_make_lz4_java_block(method=0x30, payload=b"x")) is False
        # Raw block where compressed_len != decompressed_len
        assert (
            is_valid_lz4_java_block(
                _make_lz4_java_block(method=0x10, payload=b"abcd", decompressed_len=8)
            )
            is False
        )
        # Huge declared decompressed_len rejected immediately without allocating
        huge = _make_lz4_java_block(method=0x20, payload=b"x", decompressed_len=0x7FFFFFFF)
        assert is_valid_lz4_java_block(huge) is False
        # Trailing junk after 0/0 terminator
        assert is_valid_lz4_java_block(lz4_blk + end_blk + b"\x00") is False
        # Truncated block body
        assert is_valid_lz4_java_block(lz4_blk[:-1]) is False
        # Max blocks loop cap
        many = raw_blk * 5
        assert is_valid_lz4_java_block(many, max_blocks=5) is True
        assert is_valid_lz4_java_block(many, max_blocks=4) is False

        # Zstd policy helper
        assert should_zstd_compress_chunk(COMPRESSION_GZIP) is False
        assert should_zstd_compress_chunk(COMPRESSION_ZLIB) is False
        assert should_zstd_compress_chunk(COMPRESSION_UNCOMPRESSED) is True
        assert should_zstd_compress_chunk(COMPRESSION_LZ4) is True
        assert should_zstd_compress_chunk(EXTERNAL_CHUNK_FLAG | COMPRESSION_LZ4) is False

        # External .mcc coordinate derivation (including negative regions)
        assert external_mcc_name("r.0.0.mca", 0) == "c.0.0.mcc"
        assert external_mcc_name("r.0.0.mca", 33) == "c.1.1.mcc"
        assert external_mcc_name("r.-1.-1.mca", 1023) == "c.-1.-1.mcc"
        assert external_mcc_name("r.-1.0.mca", 0) == "c.-32.0.mcc"
        with pytest.raises(ValueError):
            external_mcc_name("r.0.0.mca", 1024)
        with pytest.raises(ValueError):
            external_mcc_name("bad.mca", 0)

        # Recursive case-insensitive is_mca_path
        assert is_mca_path("region/r.0.0.mca") is True
        assert is_mca_path("world_nether/DIM-1/region/r.-2.5.mca") is True
        assert is_mca_path("dimensions/minecraft/overworld/entities/R.1.1.MCA") is True
        assert is_mca_path("r.0.0.mca") is True
        assert is_mca_path("region/foo.mca") is False
        assert is_mca_path("region/r.0.0.mca.bak") is False
        assert is_mca_path("../region/r.0.0.mca") is False

    def test_fixed_4k_blocks_roundtrip_dedup_and_guards(self) -> None:
        empty = split_fixed_blocks(b"")
        assert empty.total_size == 0
        assert empty.block_hashes == ()
        assert empty.blake3_hex == EMPTY_BLAKE3
        assert assemble_fixed_blocks(empty.block_hashes, lambda _: b"", expected_size=0) == b""

        block_a = b"X" * 4096
        block_b = b"Y" * 123
        data = block_a + block_a + block_b
        res = split_fixed_blocks(data, block_size=4096)
        assert res.total_size == len(data)
        assert len(res.block_hashes) == 3
        assert len(res.blobs) == 2  # duplicate block_a deduplicated
        assert res.blake3_hex == blake3_bytes(data)

        rebuilt = assemble_fixed_blocks(
            res.block_hashes,
            lambda h: res.blobs[h],
            expected_size=len(data),
        )
        assert rebuilt == data

        with pytest.raises(AnvilFormatError, match="size"):
            assemble_fixed_blocks(res.block_hashes, lambda h: res.blobs[h], expected_size=10)
        with pytest.raises(AnvilFormatError, match="BLAKE3"):
            assemble_fixed_blocks(res.block_hashes, lambda _: b"Z" * 4096)
        with pytest.raises(AnvilFormatError, match="Block count"):
            split_fixed_blocks(data, block_size=4096, max_blocks=2)


# ---------------------------------------------------------------------------
# Async Source RCON client against a real local TCP server
# ---------------------------------------------------------------------------


def _pack_rcon(req_id: int, pkt_type: int, body: bytes) -> bytes:
    length = 10 + len(body)
    return struct.pack("<iii", length, req_id, pkt_type) + body + b"\x00\x00"


async def _start_fake_rcon(
    handler: Callable[[int, int, bytes, asyncio.StreamWriter], Awaitable[None]],
) -> tuple[asyncio.Server, int]:
    async def _client_cb(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        try:
            while True:
                raw_len = await reader.readexactly(4)
                (length,) = struct.unpack("<i", raw_len)
                payload = await reader.readexactly(length)
                req_id, pkt_type = struct.unpack_from("<ii", payload, 0)
                body = payload[8:-2]
                await handler(req_id, pkt_type, body, writer)
                await writer.drain()
        except (asyncio.IncompleteReadError, ConnectionError):
            pass
        finally:
            writer.close()

    server = await asyncio.start_server(_client_cb, "127.0.0.1", 0)
    sock = server.sockets[0]
    port = int(sock.getsockname()[1])
    return server, port


class TestAsyncRconClient:
    def test_config_security_guards_and_password_redaction(self) -> None:
        cfg = RconConfig(password="super-secret-rcon")
        assert "super-secret-rcon" not in repr(cfg)
        assert cfg.host == "127.0.0.1"
        assert cfg.port == 25575

        for bad_host in (
            "0.0.0.0",  # noqa: S104
            "10.0.0.2",
            "169.254.169.254",
            "example.com",
            "localhost.",
            "::ffff:127.0.0.1",
            "127.0.0.1 ",
            "",
        ):
            with pytest.raises(RconSecurityError):
                RconConfig(host=bad_host, password="ok")

        remote_cfg = RconConfig(host="rcon.example.com", password="ok", allow_remote=True)
        assert remote_cfg.host == "rcon.example.com"
        assert RconConfig(host="::1", password="ok").host == "::1"

        too_long_pw = "a" * (MAX_RCON_COMMAND_BYTES + 1)
        for bad_pw in ("", "pass\nword", "pass\rword", "pass\x00word", too_long_pw):
            with pytest.raises(RconSecurityError):
                RconConfig(password=bad_pw)

        with pytest.raises(RconSecurityError):
            RconConfig(port=0, password="ok")
        with pytest.raises(ValueError):
            RconConfig(password="ok", io_timeout=0.0)

    @pytest.mark.asyncio
    async def test_auth_save_helpers_ansi_strip_and_newline_rejection(self) -> None:
        seen: list[str] = []

        async def handler(
            req_id: int,
            pkt_type: int,
            body: bytes,
            writer: asyncio.StreamWriter,
        ) -> None:
            if pkt_type == SERVERDATA_AUTH:
                # Include optional empty RESPONSE_VALUE before AUTH_RESPONSE
                writer.write(_pack_rcon(req_id, SERVERDATA_RESPONSE_VALUE, b""))
                if body == b"correct-pw":
                    writer.write(_pack_rcon(req_id, SERVERDATA_AUTH_RESPONSE, b""))
                else:
                    writer.write(_pack_rcon(-1, SERVERDATA_AUTH_RESPONSE, b""))
            elif pkt_type == SERVERDATA_EXECCOMMAND:
                cmd = body.decode("utf-8")
                seen.append(cmd)
                reply = f"\x1b[32mOK:\x1b[0m {cmd}\r\nline2\x07".encode()
                writer.write(_pack_rcon(req_id, SERVERDATA_RESPONSE_VALUE, reply))

        server, port = await _start_fake_rcon(handler)
        try:
            async with AsyncRconClient(RconConfig(port=port, password="correct-pw")) as client:
                assert client.is_connected is True
                assert await client.save_off() == "OK: save-off\nline2"
                assert await client.save_all_flush(timeout=5.0) == "OK: save-all flush\nline2"
                assert await client.save_on() == "OK: save-on\nline2"

                with pytest.raises(RconSecurityError):
                    await client.command("say hi\nop evil")
                with pytest.raises(RconSecurityError):
                    await client.command("x" * (MAX_RCON_COMMAND_BYTES + 1))

            assert client.is_connected is False
            assert seen == ["save-off", "save-all flush", "save-on"]

            # Bad password raises RconAuthError
            bad_client = AsyncRconClient(RconConfig(port=port, password="wrong-pw"))
            with pytest.raises(RconAuthError):
                await bad_client.connect()
            assert bad_client.is_connected is False
        finally:
            server.close()
            await server.wait_closed()

    @pytest.mark.asyncio
    async def test_multipacket_response_and_oversized_caps(self) -> None:
        async def handler(
            req_id: int,
            pkt_type: int,
            body: bytes,
            writer: asyncio.StreamWriter,
        ) -> None:
            if pkt_type == SERVERDATA_AUTH:
                writer.write(_pack_rcon(req_id, SERVERDATA_AUTH_RESPONSE, b""))
                return
            cmd = body.decode("utf-8")
            if cmd == "multi":
                writer.write(_pack_rcon(req_id, SERVERDATA_RESPONSE_VALUE, b"A" * 4000))
                writer.write(_pack_rcon(req_id, SERVERDATA_RESPONSE_VALUE, b"B" * 4000))
                writer.write(_pack_rcon(req_id, SERVERDATA_RESPONSE_VALUE, b"C" * 50))
            elif cmd == "too-big":
                chunks_needed = (MAX_RCON_RESPONSE_BYTES // 4000) + 2
                for _ in range(chunks_needed):
                    writer.write(_pack_rcon(req_id, SERVERDATA_RESPONSE_VALUE, b"Z" * 4000))
            elif cmd == "bad-id":
                writer.write(_pack_rcon(req_id + 99, SERVERDATA_RESPONSE_VALUE, b"spoof"))
            elif cmd == "bad-nul":
                hdr = struct.pack("<iii", 12, req_id, SERVERDATA_RESPONSE_VALUE)
                writer.write(hdr + b"hi\x01\x00")
            elif cmd == "bad-len":
                writer.write(struct.pack("<i", 99999))
            elif cmd == "slow":
                await asyncio.sleep(0.4)
                writer.write(_pack_rcon(req_id, SERVERDATA_RESPONSE_VALUE, b"late"))

        server, port = await _start_fake_rcon(handler)
        try:
            cfg = RconConfig(port=port, password="pw", io_timeout=2.0)
            async with AsyncRconClient(cfg) as client:
                out = await client.command("multi")
                assert out == ("A" * 4000) + ("B" * 4000) + ("C" * 50)

            for failing_cmd, exc_type in (
                ("too-big", RconProtocolError),
                ("bad-id", RconProtocolError),
                ("bad-nul", RconProtocolError),
                ("bad-len", RconProtocolError),
            ):
                async with AsyncRconClient(cfg) as client:
                    with pytest.raises(exc_type):
                        await client.command(failing_cmd)
                    assert client.is_connected is False

            fast_cfg = RconConfig(port=port, password="pw", io_timeout=0.1)
            async with AsyncRconClient(fast_cfg) as client:
                with pytest.raises(RconTimeoutError):
                    await client.command("slow")
        finally:
            server.close()
            await server.wait_closed()

    @pytest.mark.asyncio
    async def test_multipacket_packet_count_cap(self, monkeypatch: pytest.MonkeyPatch) -> None:
        # Verify packet count cap independently of byte cap.
        import peerhost.shared.rcon as rcon_mod

        monkeypatch.setattr(rcon_mod, "MAX_RCON_RESPONSE_BYTES", MAX_RCON_RESPONSE_PACKETS * 5000)

        async def handler(
            req_id: int,
            pkt_type: int,
            _body: bytes,
            writer: asyncio.StreamWriter,
        ) -> None:
            if pkt_type == SERVERDATA_AUTH:
                writer.write(_pack_rcon(req_id, SERVERDATA_AUTH_RESPONSE, b""))
                return
            for _ in range(MAX_RCON_RESPONSE_PACKETS + 1):
                writer.write(_pack_rcon(req_id, SERVERDATA_RESPONSE_VALUE, b"P" * 4000))

        server, port = await _start_fake_rcon(handler)
        try:
            cfg = RconConfig(port=port, password="pw", io_timeout=2.0)
            async with AsyncRconClient(cfg) as client:
                with pytest.raises(RconProtocolError, match="packets"):
                    await client.command("spam")
        finally:
            server.close()
            await server.wait_closed()

    @pytest.mark.asyncio
    async def test_command_when_disconnected_raises_rcon_error(self) -> None:
        client = AsyncRconClient(RconConfig(password="pw"))
        with pytest.raises(RconError):
            await client.command("list")

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        "bad_peername",
        [
            ("10.0.0.5", 25575),
            ("93.184.216.34", 25575),
            ("169.254.169.254", 25575),
            ("0.0.0.0", 25575),  # noqa: S104
            ("fe80::1%eth0", 25575, 0, 0),
            ("::ffff:10.0.0.1", 25575, 0, 0),
            ("::ffff:127.0.0.1", 25575, 0, 0),
            ("::ffff:10.0.0.1%eth0", 25575, 0, 0),
            ("::1%", 25575, 0, 0),
            ("::1%a%b", 25575, 0, 0),
            ("127.0.0.1%lo0", 25575),
            ("not-an-ip", 25575),
            ("", 25575),
            (),
            None,
        ],
    )
    async def test_connect_rejects_non_loopback_peername_before_sending_password(
        self,
        monkeypatch: pytest.MonkeyPatch,
        bad_peername: object,
    ) -> None:
        class _FakeWriter:
            def __init__(self) -> None:
                self.written = bytearray()
                self.closed = False

            def get_extra_info(self, name: str, default: object = None) -> object:
                if name == "peername":
                    return bad_peername
                return default

            def write(self, data: bytes) -> None:
                self.written.extend(data)

            async def drain(self) -> None:
                return None

            def is_closing(self) -> bool:
                return self.closed

            def close(self) -> None:
                self.closed = True

            async def wait_closed(self) -> None:
                return None

        fake_reader = asyncio.StreamReader()
        fake_writer = _FakeWriter()

        async def _fake_open(_host: str, _port: int) -> tuple[asyncio.StreamReader, _FakeWriter]:
            return fake_reader, fake_writer

        monkeypatch.setattr(asyncio, "open_connection", _fake_open)
        client = AsyncRconClient(RconConfig(host="localhost", port=25575, password="top-secret"))
        with pytest.raises(RconSecurityError):
            await client.connect()
        assert fake_writer.written == b"", "Password must never be sent to non-loopback peer"
        assert fake_writer.closed is True
        assert client.is_connected is False

    @pytest.mark.asyncio
    @pytest.mark.parametrize(
        ("peername", "allow_remote", "host"),
        [
            (("127.0.0.1", 25575), False, "localhost"),
            (("::1", 25575, 0, 0), False, "localhost"),
            (("::1%lo0", 25575, 0, 0), False, "localhost"),
            (("10.0.0.9", 25575), True, "10.0.0.9"),
        ],
    )
    async def test_connect_accepts_loopback_and_scoped_ipv6_or_remote_when_allowed(
        self,
        monkeypatch: pytest.MonkeyPatch,
        peername: tuple[object, ...],
        allow_remote: bool,
        host: str,
    ) -> None:
        fake_reader = asyncio.StreamReader()

        class _FakeWriter:
            def __init__(self) -> None:
                self.closed = False

            def get_extra_info(self, name: str, default: object = None) -> object:
                return peername if name == "peername" else default

            def write(self, data: bytes) -> None:
                _, req_id, _ = struct.unpack_from("<iii", data, 0)
                fake_reader.feed_data(_pack_rcon(req_id, SERVERDATA_AUTH_RESPONSE, b""))

            async def drain(self) -> None:
                return None

            def is_closing(self) -> bool:
                return self.closed

            def close(self) -> None:
                self.closed = True

            async def wait_closed(self) -> None:
                return None

        fake_writer = _FakeWriter()

        async def _fake_open(_host: str, _port: int) -> tuple[asyncio.StreamReader, _FakeWriter]:
            return fake_reader, fake_writer

        monkeypatch.setattr(asyncio, "open_connection", _fake_open)
        cfg = RconConfig(host=host, port=25575, password="pw", allow_remote=allow_remote)
        async with AsyncRconClient(cfg) as client:
            assert client.is_connected is True
        assert fake_writer.closed is True

    @pytest.mark.asyncio
    async def test_shared_monotonic_deadline_and_partial_read_resets_socket(self) -> None:
        async def handler(
            req_id: int,
            pkt_type: int,
            body: bytes,
            writer: asyncio.StreamWriter,
        ) -> None:
            if pkt_type == SERVERDATA_AUTH:
                writer.write(_pack_rcon(req_id, SERVERDATA_AUTH_RESPONSE, b""))
                return
            cmd = body.decode("utf-8")
            if cmd == "split-slow":
                # 0.12s before header + 0.12s before payload = 0.24s (> 0.18s timeout, < 2*0.18s).
                pkt = _pack_rcon(req_id, SERVERDATA_RESPONSE_VALUE, b"too-late")
                await asyncio.sleep(0.12)
                writer.write(pkt[:4])
                await writer.drain()
                await asyncio.sleep(0.12)
                writer.write(pkt[4:])
            elif cmd == "multi-slow-body":
                # First packet triggers continuation drain; second packet sends header immediately
                # then stalls payload past command timeout (must NOT inherit 5.0s io_timeout).
                writer.write(_pack_rcon(req_id, SERVERDATA_RESPONSE_VALUE, b"A" * 4000))
                pkt2 = _pack_rcon(req_id, SERVERDATA_RESPONSE_VALUE, b"B" * 20)
                writer.write(pkt2[:4])
                await writer.drain()
                await asyncio.sleep(0.6)
                writer.write(pkt2[4:])
            elif cmd == "multi-partial-hdr":
                # First packet triggers continuation drain; server writes only 2 of 4 header bytes.
                writer.write(_pack_rcon(req_id, SERVERDATA_RESPONSE_VALUE, b"A" * 4000))
                writer.write(b"\x0c\x00")
                await writer.drain()
                await asyncio.sleep(0.6)
            elif cmd == "multi-single-4k":
                # Valid single 4000-byte packet with NO continuation keeps socket connected.
                writer.write(_pack_rcon(req_id, SERVERDATA_RESPONSE_VALUE, b"M" * 4000))
            elif cmd == "ping":
                writer.write(_pack_rcon(req_id, SERVERDATA_RESPONSE_VALUE, b"pong"))
            elif cmd == "eof-partial-hdr":
                writer.write(b"\x0a\x00")
                await writer.drain()
                writer.close()

        server, port = await _start_fake_rcon(handler)
        try:
            cfg = RconConfig(port=port, password="pw", io_timeout=5.0)

            # 1. Header + body share a single monotonic deadline (no 2x doubling).
            async with AsyncRconClient(cfg) as client:
                start = time.monotonic()
                with pytest.raises(RconTimeoutError):
                    await client.command("split-slow", timeout=0.18)
                elapsed = time.monotonic() - start
                assert elapsed < 0.30, f"Expected single deadline, took {elapsed:.3f}s"
                assert client.is_connected is False

            # 2. Multipacket continuation payload honors command deadline, not full io_timeout.
            async with AsyncRconClient(cfg) as client:
                start = time.monotonic()
                with pytest.raises(RconTimeoutError):
                    await client.command("multi-slow-body", timeout=0.15)
                elapsed = time.monotonic() - start
                assert elapsed < 0.40, f"Continuation body doubled timeout: {elapsed:.3f}s"
                assert client.is_connected is False

            # 3. Partial 2-byte continuation header closes & resets socket (never desyncs).
            async with AsyncRconClient(cfg) as client:
                with pytest.raises(RconTimeoutError):
                    await client.command("multi-partial-hdr", timeout=0.15)
                assert client.is_connected is False
                with pytest.raises(RconError, match="not connected"):
                    await client.command("ping")

            # 4. Clean single 4000-byte response (0 bytes on drain) preserves open connection.
            async with AsyncRconClient(cfg) as client:
                assert await client.command("multi-single-4k", timeout=1.0) == "M" * 4000
                assert client.is_connected is True
                assert await client.command("ping", timeout=1.0) == "pong"

            # 5. EOF mid-header closes & resets socket.
            async with AsyncRconClient(cfg) as client:
                with pytest.raises(RconError):
                    await client.command("eof-partial-hdr", timeout=1.0)
                assert client.is_connected is False
        finally:
            server.close()
            await server.wait_closed()

