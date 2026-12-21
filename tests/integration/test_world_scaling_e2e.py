"""End-to-end World Scaling & Storage Optimization integration suite (Task 7).

Exercises the complete v3.1 scaling stack against live :func:`peerhost.server.app.create_app`,
:class:`HttpxCoordinatorAdapter`, :class:`SnapshotManager`, :class:`SyncEngine`,
:class:`ClientApp`, :class:`WsControlClient`, :func:`prune_world_offline`, and
:mod:`peerhost.setup.render`:

(a) 100% ``.env.example`` parity with ``ServerSettings`` and ``ClientSettings`` env vars.
(b) Local ``.phpack`` storage + Auto-GC + automatic pack compaction + delta sync +
    static ``server.jar``/``ops.json`` sync + ``setup/render.py`` default env assertions.
(c) Mock S3/R2 SigV4 backend + presigned HTTP ``206`` ``Range`` GET download on Standby
    (zero PeerHost auth headers leaked, valid SigV4 query params, BLAKE3 verification).
(d) Canonical NBT (``codec=1``) full failover roundtrip across different ZLIB levels
    with zero chunk blob re-uploads after promotion.
(e) Top-K Standby (``K=2``) with 4 live peers confirming Reserve ``#4`` receives
    ``sync_lease=False`` and performs 0 blob downloads during standby poll/sync.
(f) Offline prune (``prune_world_offline``) -> ``allow_mass_delete=True`` snapshot commit
    -> Standby mirror shrinks and drops pruned chunks cleanly.
(g) Zero-emoji verification across all new and modified files on the scaling branch.
"""

from __future__ import annotations

import asyncio
import contextlib
import gzip
import hashlib
import hmac
import io
import re
import socket
import sqlite3
import struct
import time
import urllib.parse
import zlib
from collections.abc import AsyncIterator, Mapping, Sequence
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any

import httpx
import pytest
import uvicorn
from fastapi import FastAPI
from rich.console import Console

from peerhost.client.api_client import (
    HttpxCoordinatorAdapter,
    IntegrityError,
)
from peerhost.client.app import ClientApp
from peerhost.client.config import ClientSettings
from peerhost.client.pruner import PruneOptions, prune_world_offline
from peerhost.client.snapshot import MassDeleteGuardError, SnapshotManager
from peerhost.client.state_machine import ClientState, StateMachine
from peerhost.client.sync import SyncEngine
from peerhost.client.ui import ClientUI
from peerhost.client.ws_control import WsControlClient
from peerhost.server.app import create_app
from peerhost.server.config import ServerSettings
from peerhost.server.pack_store import S3PackBackend
from peerhost.server.snapshot_store import SnapshotStore
from peerhost.setup.crypto import generate_secrets
from peerhost.setup.models import SetupPlan
from peerhost.setup.probe import parse_env_file
from peerhost.setup.render import write_setup_files
from peerhost.shared.anvil import (
    BLOB_CODEC_CANONICAL_NBT,
    COMPRESSION_ZLIB,
    ChunkSlot,
    assemble_mca,
    slots_from_sparse,
    split_mca_chunks,
)
from peerhost.shared.files import EMPTY_BLAKE3, blake3_bytes
from peerhost.shared.nbt_codec import decode_anvil_chunk_nbt
from peerhost.shared.paths import default_repo_root
from peerhost.shared.protocol import (
    API_KEY_HEADER,
    PeerMetricsReport,
    WorldSyncConfigResponse,
)

E2E_SECRET_KEY: str = "2f4e6d8c0a1b3c5d7e9f1a3b5c7d9e0f2f4e6d8c0a1b3c5d7e9f1a3b5c7d9e0f"
E2E_API_KEY: str = "peerhost-scaling-e2e-api-key-9876543210abcdef"
E2E_ADMIN_KEY: str = "peerhost-scaling-e2e-admin-key-fedcba0123456789"
REPO_ROOT: Path = default_repo_root()

_EMOJI_RE = re.compile(r"[\U0001F000-\U0001FAFF\u2600-\u27BF\uFE0F\u20E3]")

# ---------------------------------------------------------------------------
# Minimal binary NBT & Anvil .mca builders for realistic E2E world fixtures
# ---------------------------------------------------------------------------

_TAG_LONG = 4
_TAG_INT = 3
_TAG_STRING = 8
_TAG_LIST = 9
_TAG_COMPOUND = 10


def _nbt_str(text: str) -> bytes:
    raw = text.encode("utf-8")
    return struct.pack(">H", len(raw)) + raw


def _nbt_named(tag_id: int, name: str, payload: bytes) -> bytes:
    return struct.pack(">B", tag_id) + _nbt_str(name) + payload


def _nbt_compound(entries: list[bytes]) -> bytes:
    return b"".join(entries) + b"\x00"


def _nbt_root(entries: list[bytes], name: str = "") -> bytes:
    return _nbt_named(_TAG_COMPOUND, name, _nbt_compound(entries))


def _nbt_int(name: str, val: int) -> bytes:
    return _nbt_named(_TAG_INT, name, struct.pack(">i", val))


def _nbt_long(name: str, val: int) -> bytes:
    return _nbt_named(_TAG_LONG, name, struct.pack(">q", val))


def _nbt_string(name: str, val: str) -> bytes:
    return _nbt_named(_TAG_STRING, name, _nbt_str(val))


def _nbt_list(name: str, elem_type: int, encoded_elements: list[bytes]) -> bytes:
    header = struct.pack(">Bi", elem_type, len(encoded_elements))
    return _nbt_named(_TAG_LIST, name, header + b"".join(encoded_elements))


def _slot_idx(local_x: int, local_z: int) -> int:
    return (local_z << 5) | local_x


def _chunk_nbt(
    *,
    inhabited_time: int = 0,
    tag_payload: str = "chunk-body",
    status: str = "minecraft:full",
) -> bytes:
    return _nbt_root(
        [
            _nbt_string("Status", status),
            _nbt_long("InhabitedTime", inhabited_time),
            _nbt_string("PeerHostMarker", tag_payload),
        ]
    )


def _entities_nbt(label: str = "e") -> bytes:
    return _nbt_root([_nbt_list("Entities", _TAG_COMPOUND, []), _nbt_string("label", label)])


def _poi_nbt(label: str = "poi") -> bytes:
    return _nbt_root([_nbt_string("poi_marker", label)])


def _level_dat_gzip(spawn_x: int = 0, spawn_z: int = 0) -> bytes:
    raw = _nbt_root(
        [
            _nbt_named(
                _TAG_COMPOUND,
                "Data",
                _nbt_compound(
                    [
                        _nbt_int("SpawnX", spawn_x),
                        _nbt_int("SpawnZ", spawn_z),
                        _nbt_string("LevelName", "PeerHostScalingE2E"),
                    ]
                ),
            )
        ]
    )
    return gzip.compress(raw)


def _make_mca(slot_payloads: dict[int, tuple[int, int, bytes]]) -> bytes:
    sparse: list[ChunkSlot] = []
    blobs: dict[str, bytes] = {}
    for idx, (comp_type, ts, payload) in sorted(slot_payloads.items()):
        digest = blake3_bytes(payload) if payload else EMPTY_BLAKE3
        blobs[digest] = payload
        sparse.append(
            ChunkSlot(
                slot_idx=idx,
                compression_type=comp_type,
                timestamp=ts,
                blob_hash=digest,
                payload_size=len(payload),
            )
        )
    return assemble_mca(slots_from_sparse(sparse), lambda h: blobs[h])


def _make_ui() -> ClientUI:
    return ClientUI(console=Console(file=io.StringIO(), force_terminal=False, no_color=True))


def _build_scaling_settings(
    storage_dir: Path,
    *,
    pack_backend: str = "local",
    pack_target_bytes: int = 16 * 1024 * 1024,
    retain_snapshots: int = 5,
    auto_gc_interval_seconds: float = 300.0,
    standby_max_sync_peers: int = 2,
    pack_s3_endpoint: str = "",
    pack_s3_bucket: str = "",
    pack_s3_access_key_id: str = "",
    pack_s3_secret_access_key: str = "",
    pack_s3_region: str = "auto",
    pack_s3_prefix: str = "peerhost/packs/",
    pack_s3_allow_insecure_http: bool = False,
) -> ServerSettings:
    return ServerSettings(
        secret_key=E2E_SECRET_KEY,
        api_key=E2E_API_KEY,
        admin_key=E2E_ADMIN_KEY,
        require_api_key=True,
        allow_anonymous_read=False,
        heartbeat_interval=10,
        lock_timeout=60,
        max_upload_bytes=16 * 1024 * 1024,
        rate_limit_requests=1000,
        rate_limit_window_seconds=60,
        retain_snapshots=retain_snapshots,
        auto_gc_interval_seconds=auto_gc_interval_seconds,
        pack_backend=pack_backend,  # type: ignore[arg-type]
        pack_target_bytes=pack_target_bytes,
        pack_s3_endpoint=pack_s3_endpoint,
        pack_s3_bucket=pack_s3_bucket,
        pack_s3_region=pack_s3_region,
        pack_s3_prefix=pack_s3_prefix,
        pack_s3_access_key_id=pack_s3_access_key_id,
        pack_s3_secret_access_key=pack_s3_secret_access_key,
        pack_s3_allow_insecure_http=pack_s3_allow_insecure_http,
        standby_max_sync_peers=standby_max_sync_peers,
        repo_root=REPO_ROOT,
        storage_dir=storage_dir,
        world_dir=storage_dir / "world_data",
        meta_dir=storage_dir / "meta",
        blobs_dir=storage_dir / "blobs",
        tunnel_dir=storage_dir / "server_tunnel",
        enable_tunnel=False,
        enable_docs=False,
        ws_heartbeat_interval=0.5,
        ws_lease_timeout=5.0,
    )


@asynccontextmanager
async def _running_asgi_server(
    settings: ServerSettings,
    *,
    s3_pack_backend: S3PackBackend | None = None,
) -> AsyncIterator[FastAPI]:
    app = create_app(settings)
    if s3_pack_backend is not None:
        app.state.snapshot_store.close_sync()
        app.state.snapshot_store = SnapshotStore(
            settings.resolved_meta_dir / "snapshots.db",
            settings.resolved_blobs_dir,
            policy=app.state.world_store.policy,
            max_batch_wire_bytes=settings.max_batch_wire_bytes,
            max_batch_raw_bytes=settings.max_batch_raw_bytes,
            max_orphan_blob_bytes=settings.max_orphan_blob_bytes,
            retain_snapshots=settings.retain_snapshots,
            max_world_bytes=settings.max_world_bytes,
            max_world_files=settings.max_world_files,
            pack_backend=s3_pack_backend,
            pack_target_bytes=settings.pack_target_bytes,
        )
    async with app.router.lifespan_context(app):
        yield app


@asynccontextmanager
async def _running_loopback_server(
    settings: ServerSettings,
) -> AsyncIterator[tuple[str, FastAPI]]:
    app = create_app(settings)
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    sock.bind(("127.0.0.1", 0))
    port = int(sock.getsockname()[1])
    sock.listen(128)
    sock.setblocking(False)

    config = uvicorn.Config(
        app,
        host="127.0.0.1",
        port=port,
        log_level="warning",
        access_log=False,
        lifespan="on",
    )
    server = uvicorn.Server(config)
    serve_task = asyncio.create_task(server.serve(sockets=[sock]))
    base_url = f"http://127.0.0.1:{port}"
    try:
        deadline = time.monotonic() + 10.0
        async with httpx.AsyncClient(base_url=base_url, timeout=2.0) as probe:
            while time.monotonic() < deadline:
                if serve_task.done():
                    exc = serve_task.exception()
                    raise RuntimeError(f"Loopback uvicorn exited early: {exc}")
                try:
                    resp = await probe.get("/health")
                    if resp.status_code == 200:
                        break
                except httpx.HTTPError:
                    await asyncio.sleep(0.03)
            else:
                raise TimeoutError("Timed out waiting for ephemeral loopback server /health")
        yield base_url, app
    finally:
        server.should_exit = True
        with contextlib.suppress(TimeoutError):
            await asyncio.wait_for(serve_task, timeout=10.0)
        if not serve_task.done():
            serve_task.cancel()
            await asyncio.gather(serve_task, return_exceptions=True)
        with contextlib.suppress(OSError):
            sock.close()


class _SpyAsyncTransport(httpx.AsyncBaseTransport):
    """Async transport wrapper recording every HTTP request (method, path, headers)."""

    def __init__(self, inner: httpx.AsyncBaseTransport) -> None:
        self._inner = inner
        self.requests: list[tuple[str, str, dict[str, str]]] = []

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(
            (
                request.method,
                request.url.path,
                {k.lower(): v for k, v in request.headers.items()},
            )
        )
        return await self._inner.handle_async_request(request)

    async def aclose(self) -> None:
        await self._inner.aclose()


class _FakeGameServer:
    """In-process stub avoiding real JVM launches during E2E orchestration tests."""

    def __init__(self, world_dir: Path) -> None:
        self.world_dir = world_dir
        self._runtime_dir = world_dir.parent / "runtime"
        self._running = False

    def is_running(self) -> bool:
        return self._running

    async def start(
        self,
        config: WorldSyncConfigResponse,
        *,
        java_executable: str | None = None,
        extra_jvm_flags: Sequence[str] = (),
        extra_env: Mapping[str, str] | None = None,
    ) -> bool:
        del config, java_executable, extra_jvm_flags, extra_env
        self._running = True
        return True

    async def stop(self, *, save_timeout: float = 15.0, exit_timeout: float = 15.0) -> None:
        del save_timeout, exit_timeout
        self._running = False

    async def send_command(self, command: str) -> bool:
        del command
        return True

    async def save_off(self) -> bool:
        return True

    async def save_on(self) -> bool:
        return True

    async def flush_save_via_stdin(self, timeout: float = 30.0) -> bool:
        del timeout
        return True

    def force_kill_sync(self) -> None:
        self._running = False


async def _wait_until(
    predicate: Any,
    *,
    timeout: float = 8.0,
    interval: float = 0.05,
    desc: str = "condition",
) -> None:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        val = predicate()
        if asyncio.iscoroutine(val):
            val = await val
        if val:
            return
        await asyncio.sleep(interval)
    raise AssertionError(f"Timed out waiting for {desc}")


def _verify_sigv4_presigned_url(
    url: str,
    *,
    method: str,
    access_key_id: str,
    secret_access_key: str,
    region: str,
) -> None:
    """Independently validate AWS SigV4 query parameters and HMAC-SHA256 signature."""
    parsed = urllib.parse.urlsplit(url)
    params = dict(urllib.parse.parse_qsl(parsed.query, keep_blank_values=True))
    assert params.get("X-Amz-Algorithm") == "AWS4-HMAC-SHA256"
    assert params.get("X-Amz-SignedHeaders") == "host"
    amz_date = params.get("X-Amz-Date", "")
    assert re.fullmatch(r"\d{8}T\d{6}Z", amz_date), f"Invalid X-Amz-Date: {amz_date!r}"
    expires = int(params.get("X-Amz-Expires", "0"))
    assert 1 <= expires <= 3600
    date_stamp = amz_date[:8]
    expected_scope = f"{date_stamp}/{region}/s3/aws4_request"
    assert params.get("X-Amz-Credential") == f"{access_key_id}/{expected_scope}"

    provided_sig = params.pop("X-Amz-Signature", "")
    assert re.fullmatch(r"[0-9a-f]{64}", provided_sig), f"Bad signature: {provided_sig!r}"

    canonical_query = "&".join(
        f"{urllib.parse.quote(k, safe='-_.~')}={urllib.parse.quote(v, safe='-_.~')}"
        for k, v in sorted(params.items())
    )
    host_header = parsed.netloc
    canonical_headers = f"host:{host_header}\n"
    canonical_request = "\n".join(
        (
            method,
            parsed.path,
            canonical_query,
            canonical_headers,
            "host",
            "UNSIGNED-PAYLOAD",
        )
    )
    string_to_sign = "\n".join(
        (
            "AWS4-HMAC-SHA256",
            amz_date,
            expected_scope,
            hashlib.sha256(canonical_request.encode("utf-8")).hexdigest(),
        )
    )

    def _sign(key: bytes, msg: str) -> bytes:
        return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()

    k_date = _sign(f"AWS4{secret_access_key}".encode(), date_stamp)
    k_region = _sign(k_date, region)
    k_service = _sign(k_region, "s3")
    k_signing = _sign(k_service, "aws4_request")
    expected_sig = hmac.new(k_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
    assert hmac.compare_digest(provided_sig, expected_sig)


def _dir_total_bytes(root: Path) -> int:
    total = 0
    for p in root.rglob("*"):
        if p.is_file() and not p.is_symlink():
            total += p.stat().st_size
    return total


# ---------------------------------------------------------------------------
# (a) .env.example 100% Field Parity with ServerSettings & ClientSettings
# ---------------------------------------------------------------------------


def test_e2e_a_env_example_full_parity_with_server_and_client_settings() -> None:
    """Every ServerSettings & ClientSettings env var must appear in .env.example."""
    env_example = REPO_ROOT / ".env.example"
    assert env_example.is_file()
    raw_text = env_example.read_text(encoding="utf-8")

    # Capture both active (`PEERHOST_FOO=val`) and commented (`# PEERHOST_FOO=val`) definitions.
    all_vars: dict[str, tuple[bool, str]] = {}
    for line in raw_text.splitlines():
        m = re.match(r"^(\s*#\s*)?(PEERHOST_[A-Z0-9_]+)=(.*)$", line)
        if not m:
            continue
        is_commented = m.group(1) is not None
        key = m.group(2)
        val = m.group(3).strip()
        # Keep uncommented definition if a var appears in both sections (shared vars).
        if key not in all_vars or (all_vars[key][0] and not is_commented):
            all_vars[key] = (is_commented, val)

    server_prefix = str(ServerSettings.model_config.get("env_prefix", "PEERHOST_"))
    client_prefix = str(ClientSettings.model_config.get("env_prefix", "PEERHOST_"))

    expected_server_vars = {
        f"{server_prefix}{name.upper()}" for name in ServerSettings.model_fields
    }
    expected_client_vars = {
        f"{client_prefix}{name.upper()}" for name in ClientSettings.model_fields
    }

    missing_server = sorted(expected_server_vars - set(all_vars))
    missing_client = sorted(expected_client_vars - set(all_vars))
    assert missing_server == [], f"Missing ServerSettings vars in .env.example: {missing_server}"
    assert missing_client == [], f"Missing ClientSettings vars in .env.example: {missing_client}"

    # Verify v3.1 zero-external-account defaults & blank secrets.
    assert all_vars["PEERHOST_PACK_BACKEND"] == (False, "local")
    assert all_vars["PEERHOST_AUTO_GC_INTERVAL_SECONDS"][0] is False
    assert float(all_vars["PEERHOST_AUTO_GC_INTERVAL_SECONDS"][1]) == 300.0
    assert all_vars["PEERHOST_PACK_TARGET_BYTES"] == (False, "16777216")
    assert all_vars["PEERHOST_MAX_SNAPSHOT_COMMIT_RAW_BYTES"] == (False, "67108864")
    assert all_vars["PEERHOST_STANDBY_MAX_SYNC_PEERS"] == (False, "2")
    assert all_vars["PEERHOST_CANONICAL_NBT_COMPRESSION"] == (False, "false")
    assert all_vars["PEERHOST_MAX_COLD_ARCHIVE_BYTES"] == (False, "68719476736")
    assert all_vars["PEERHOST_SYNC_RAM_BUDGET_BYTES"] == (False, "67108864")

    # Optional S3/R2 vars and legacy GC aliases must remain commented out by default.
    for commented_var in (
        "PEERHOST_PACK_S3_ENDPOINT",
        "PEERHOST_PACK_S3_BUCKET",
        "PEERHOST_PACK_S3_REGION",
        "PEERHOST_PACK_S3_PREFIX",
        "PEERHOST_PACK_S3_ACCESS_KEY_ID",
        "PEERHOST_PACK_S3_SECRET_ACCESS_KEY",
        "PEERHOST_PACK_S3_ALLOW_INSECURE_HTTP",
        "PEERHOST_ORPHAN_GC_INTERVAL_SECONDS",
        "PEERHOST_ORPHAN_GC_GRACE_SECONDS",
    ):
        assert all_vars[commented_var][0] is True, (
            f"{commented_var} must be commented out by default"
        )

    assert "# Allowed NBT audit modes: alert_and_pin | enforce | off" in raw_text
    assert "<storage_dir>/logs" in raw_text
    assert "<meta_dir>/logs" not in raw_text

    for secret_var in (
        "PEERHOST_SECRET_KEY",
        "PEERHOST_API_KEY",
        "PEERHOST_ADMIN_KEY",
        "PEERHOST_PACK_S3_ACCESS_KEY_ID",
        "PEERHOST_PACK_S3_SECRET_ACCESS_KEY",
        "PEERHOST_RCON_PASSWORD",
        "PEERHOST_TUNNEL_TOKEN",
        "PEERHOST_TUNNEL_AUTH_TOKEN",
        "PEERHOST_RATHOLE_REMOTE_PUBLIC_KEY",
    ):
        assert all_vars[secret_var][1] == "", f"Secret {secret_var} must stay blank in .env.example"


# ---------------------------------------------------------------------------
# (b) Local .phpack + Auto-GC + Compaction + Delta + Static Sync + Setup Defaults
# ---------------------------------------------------------------------------


async def test_e2e_b_local_phpack_auto_gc_compaction_delta_static_and_setup_defaults(
    tmp_path: Path,
) -> None:
    """Verify setup/render.py defaults plus live local .phpack, Auto-GC, compaction, and sync."""
    # 1. Verify setup/render.py generates zero-external-account scaling defaults.
    setup_root = tmp_path / "setup_repo"
    (setup_root / "app" / "storage" / "world_data").mkdir(parents=True)
    plan = SetupPlan(
        public_mode="ip_sslip",
        public_ipv4="203.0.113.42",
        anti_kick=True,
        tunnel_provider="frp",
        backend_kind="velocity",
        enable_admin=True,
        coordinator_runtime="manual",
    )
    rendered = write_setup_files(setup_root, plan, generate_secrets(plan))
    assert rendered.env_map["PEERHOST_PACK_BACKEND"] == "local"
    assert rendered.env_map["PEERHOST_AUTO_GC_INTERVAL_SECONDS"] == "300"
    parsed_env = parse_env_file(rendered.env_path)
    assert parsed_env["PEERHOST_PACK_BACKEND"] == "local"
    assert parsed_env["PEERHOST_AUTO_GC_INTERVAL_SECONDS"] == "300"
    assert "PEERHOST_PACK_S3_ACCESS_KEY_ID" not in parsed_env
    assert "PEERHOST_PACK_S3_SECRET_ACCESS_KEY" not in parsed_env

    # 2. Live Coordinator with local .phpack, retain_snapshots=1, and fast Auto-GC loop.
    storage_dir = tmp_path / "server_storage"
    settings = _build_scaling_settings(
        storage_dir,
        pack_backend="local",
        pack_target_bytes=512 * 1024,
        retain_snapshots=1,
        auto_gc_interval_seconds=0.08,
    )
    # Seed Coordinator static restricted/read-only files and a forbidden credential file.
    settings.resolved_world_dir.mkdir(parents=True, exist_ok=True)
    static_jar_bytes = b"PK\x03\x04fake-paper-server-jar-v3.1-" + (b"J" * 2048)
    static_ops_bytes = b'[{"uuid":"00000000-0000-0000-0000-000000000001","name":"Admin","level":4}]'
    (settings.resolved_world_dir / "server.jar").write_bytes(static_jar_bytes)
    (settings.resolved_world_dir / "ops.json").write_bytes(static_ops_bytes)
    (settings.resolved_world_dir / ".env").write_text("TOP_SECRET=never-sync\n", encoding="utf-8")

    host_world = tmp_path / "host_world"
    standby_world = tmp_path / "standby_world"
    (host_world / "region").mkdir(parents=True)
    standby_world.mkdir(parents=True)

    # Create 5 chunks in r.0.0.mca (slots 1..4 carry 32 KiB high-entropy payloads so replacing
    # them makes > 60% of the rev-1 pack dead, exceeding the 40% compaction threshold),
    # a 70 KiB non-.mca file (fixed_64k), level.dat, and a DistantHorizons.sqlite bloat trap.
    def _entropy_chunk(seed: str, size: int) -> bytes:
        raw_bytes = hashlib.shake_256(seed.encode("ascii")).digest(size)
        nbt = _nbt_root(
            [
                _nbt_string("Status", "minecraft:full"),
                _nbt_long("InhabitedTime", 100),
                _nbt_named(7, "EntropyData", struct.pack(">i", len(raw_bytes)) + raw_bytes),
            ]
        )
        return zlib.compress(nbt, level=1)

    initial_slots = {
        0: (
            COMPRESSION_ZLIB,
            1000,
            zlib.compress(_chunk_nbt(inhabited_time=100, tag_payload="v1-kept-slot-0")),
        ),
        **{
            slot: (
                COMPRESSION_ZLIB,
                1000 + slot,
                _entropy_chunk(f"v1-slot-{slot}", 32768),
            )
            for slot in (1, 2, 3, 4)
        },
    }
    slot0_blob_hash = blake3_bytes(initial_slots[0][2])
    (host_world / "region" / "r.0.0.mca").write_bytes(_make_mca(initial_slots))
    (host_world / "level.dat").write_bytes(_level_dat_gzip(0, 0))
    big_blob_bytes = b"BIG_DATA_64K_BLOCK_" * 3800  # ~72 KiB -> fixed_64k (2 blocks)
    (host_world / "custom_data.bin").write_bytes(big_blob_bytes)
    (host_world / "DistantHorizons.sqlite").write_bytes(b"DH-BLOAT-NEVER-SYNC" * 500)

    async with _running_asgi_server(settings) as app:
        host_transport = _SpyAsyncTransport(
            httpx.ASGITransport(app=app, client=("127.0.0.1", 52001))
        )
        standby_transport = _SpyAsyncTransport(
            httpx.ASGITransport(app=app, client=("127.0.0.1", 52002))
        )
        async with (
            HttpxCoordinatorAdapter(
                "http://localhost:8000",
                api_key=E2E_API_KEY,
                use_http2=False,
                transport=host_transport,
            ) as host_coord,
            HttpxCoordinatorAdapter(
                "http://localhost:8000",
                api_key=E2E_API_KEY,
                use_http2=False,
                transport=standby_transport,
            ) as standby_coord,
        ):
            claim = await host_coord.claim_session("host-local")
            assert claim.host_epoch == 1
            cfg = await host_coord.get_world_config()
            from peerhost.shared.policy import SyncPolicy

            policy = SyncPolicy.from_server_config(cfg)

            snap_mgr = SnapshotManager(
                host_world,
                tmp_path / "host_cache",
                host_coord,
                policy=policy,
                snapshot_disk_margin_mb=0,
                clock=lambda: 5000.0,
            )
            res1 = await snap_mgr.take_snapshot(claim.token, expected_epoch=1)
            assert res1.committed is True and res1.summary is not None
            assert res1.summary.rev == 1

            # Verify blobs were packed into local .phpack files and fixed_64k / bloat ignore worked.
            packs_after_rev1 = sorted(settings.resolved_packs_dir.glob("*.phpack"))
            assert len(packs_after_rev1) >= 1
            conn_pre = sqlite3.connect(app.state.snapshot_store.db_path)
            try:
                slot0_pack_before = str(
                    conn_pre.execute(
                        "SELECT pack_id FROM blobs WHERE hash = ?", (slot0_blob_hash,)
                    ).fetchone()[0]
                )
            finally:
                conn_pre.close()
            assert slot0_pack_before

            detail1, _ = await host_coord.get_snapshot(1)
            assert detail1 is not None
            specs1 = {f.path: f for f in detail1.files}
            assert "DistantHorizons.sqlite" not in specs1
            assert specs1["custom_data.bin"].mode == "fixed_64k"

            # Standby B syncs rev 1 + static restricted/read-only files.
            engine_b = SyncEngine(
                standby_coord,
                standby_world,
                policy=policy,
                retry_base_delay_seconds=0.0,
            )
            rep1 = await engine_b.sync_from_snapshot(config=cfg, cold_clone_fallback=False)
            assert rep1.success is True
            static_rep = await engine_b.sync_static_files_from_server(config=cfg)
            assert static_rep.success is True
            assert (standby_world / "server.jar").read_bytes() == static_jar_bytes
            assert (standby_world / "ops.json").read_bytes() == static_ops_bytes
            assert not (standby_world / ".env").exists()
            assert not (standby_world / "DistantHorizons.sqlite").exists()
            assert (standby_world / "custom_data.bin").read_bytes() == big_blob_bytes

            # Host A updates 4 of 5 chunks in r.0.0.mca -> rev 2 (retain_snapshots=1 prunes rev 1
            # so > 60% of the rev-1 pack becomes dead once aged, triggering Auto-GC + compaction!).
            updated_slots = dict(initial_slots)
            for slot in (1, 2, 3, 4):
                updated_slots[slot] = (
                    COMPRESSION_ZLIB,
                    2000 + slot,
                    _entropy_chunk(f"v2-slot-{slot}", 32768),
                )
            (host_world / "region" / "r.0.0.mca").write_bytes(_make_mca(updated_slots))
            res2 = await snap_mgr.take_snapshot(claim.token, expected_epoch=1)
            assert res2.committed is True and res2.summary is not None
            assert res2.summary.rev == 2

            # Standby B pulls rev 2 strictly via delta sync (/snapshots/1/delta/latest).
            standby_transport.requests.clear()
            rep2 = await engine_b.sync_from_snapshot(config=cfg, cold_clone_fallback=False)
            assert rep2.success is True
            assert any(
                "/world/snapshots/1/delta/" in path for _, path, _ in standby_transport.requests
            )
            assert (standby_world / "region" / "r.0.0.mca").read_bytes() == (
                host_world / "region" / "r.0.0.mca"
            ).read_bytes()

            # Age unreferenced blobs past staging grace so the live Auto-GC task reclaims orphans
            # AND compacts the fragmented rev-1 pack automatically.
            conn = sqlite3.connect(app.state.snapshot_store.db_path)
            try:
                conn.execute(
                    "UPDATE blobs SET created_at = ? WHERE ref_count = 0",
                    (time.time() - 7200,),
                )
                conn.commit()
            finally:
                conn.close()

            def _compacted_rev1_pack() -> bool:
                current_ids = {p.stem for p in settings.resolved_packs_dir.glob("*.phpack")}
                conn_check = sqlite3.connect(app.state.snapshot_store.db_path)
                try:
                    orphans_left = int(
                        conn_check.execute(
                            "SELECT COUNT(*) FROM blobs WHERE ref_count = 0"
                        ).fetchone()[0]
                    )
                    row = conn_check.execute(
                        "SELECT pack_id FROM blobs WHERE hash = ?", (slot0_blob_hash,)
                    ).fetchone()
                    slot0_pack_now = str(row[0]) if row and row[0] else ""
                finally:
                    conn_check.close()
                # All rev-1 orphans reclaimed, live slot 0 relocated to new pack, old pack deleted.
                return (
                    orphans_left == 0
                    and bool(slot0_pack_now)
                    and slot0_pack_now != slot0_pack_before
                    and slot0_pack_before not in current_ids
                    and slot0_pack_now in current_ids
                )

            await _wait_until(
                _compacted_rev1_pack,
                timeout=5.0,
                interval=0.05,
                desc="Auto-GC orphan reclamation and pack compaction",
            )

            # Verify a fresh Standby C can still restore rev 2 cleanly from the compacted packs!
            standby_c_world = tmp_path / "standby_c_world"
            standby_c_world.mkdir()
            engine_c = SyncEngine(
                standby_coord,
                standby_c_world,
                policy=policy,
                retry_base_delay_seconds=0.0,
            )
            rep_c = await engine_c.sync_from_snapshot(config=cfg, cold_clone_fallback=False)
            assert rep_c.success is True
            assert (standby_c_world / "region" / "r.0.0.mca").read_bytes() == (
                host_world / "region" / "r.0.0.mca"
            ).read_bytes()
            assert (standby_c_world / "custom_data.bin").read_bytes() == big_blob_bytes


# ---------------------------------------------------------------------------
# (c) Mock S3/R2 SigV4 Backend + Presigned Range GET Download on Standby
# ---------------------------------------------------------------------------


async def test_e2e_c_mock_s3_sigv4_backend_and_presigned_range_get_standby(
    tmp_path: Path,
) -> None:
    """Verify S3PackBackend SigV4 uploads + Standby presigned HTTP 206 Range GET + BLAKE3 check."""
    endpoint = "http://s3.mock.local:9000"
    bucket = "peerhost-world-packs"
    access_key = "AKIAE2EMOCKKEY0001"
    secret_key = "SecretMockKeyValueForSigV4Testing0123456789"
    region = "auto"

    s3_objects: dict[str, bytes] = {}
    s3_put_headers: list[dict[str, str]] = []
    presigned_gets: list[tuple[str, dict[str, str], str]] = []

    def _handle_s3_sync(req: httpx.Request) -> httpx.Response:
        headers_lower = {k.lower(): v for k, v in req.headers.items()}
        if req.method == "PUT":
            assert headers_lower.get("authorization", "").startswith("AWS4-HMAC-SHA256 ")
            s3_put_headers.append(headers_lower)
            s3_objects[req.url.path] = req.content
            return httpx.Response(200)
        if req.method == "GET":
            data = s3_objects.get(req.url.path)
            if data is None:
                return httpx.Response(404)
            range_hdr = headers_lower.get("range")
            if range_hdr and range_hdr.startswith("bytes="):
                start_s, end_s = range_hdr[len("bytes=") :].split("-", 1)
                start, end = int(start_s), int(end_s)
                sliced = data[start : end + 1]
                return httpx.Response(
                    206,
                    content=sliced,
                    headers={
                        "Content-Range": f"bytes {start}-{end}/{len(data)}",
                        "Content-Length": str(len(sliced)),
                    },
                )
            return httpx.Response(200, content=data)
        if req.method == "DELETE":
            s3_objects.pop(req.url.path, None)
            return httpx.Response(204)
        return httpx.Response(405)

    def _handle_presigned_async(req: httpx.Request) -> httpx.Response:
        assert req.method == "GET"
        headers_lower = {k.lower(): v for k, v in req.headers.items()}
        # Security invariant: ZERO PeerHost Bearer/API-Key/Cookie headers may leak to S3!
        assert "authorization" not in headers_lower
        assert API_KEY_HEADER.lower() not in headers_lower
        assert "cookie" not in headers_lower

        url_str = str(req.url)
        _verify_sigv4_presigned_url(
            url_str,
            method="GET",
            access_key_id=access_key,
            secret_access_key=secret_key,
            region=region,
        )
        range_hdr = headers_lower.get("range", "")
        assert range_hdr.startswith("bytes="), f"Expected Range header, got {range_hdr!r}"
        presigned_gets.append((url_str, headers_lower, range_hdr))

        data = s3_objects.get(req.url.path)
        if data is None:
            return httpx.Response(404)
        start_s, end_s = range_hdr[len("bytes=") :].split("-", 1)
        start, end = int(start_s), int(end_s)
        sliced = data[start : end + 1]
        return httpx.Response(
            206,
            content=sliced,
            headers={
                "Content-Range": f"bytes {start}-{end}/{len(data)}",
                "Content-Length": str(len(sliced)),
            },
        )

    storage_dir = tmp_path / "server_storage"
    settings = _build_scaling_settings(
        storage_dir,
        pack_backend="s3",
        pack_s3_endpoint=endpoint,
        pack_s3_bucket=bucket,
        pack_s3_region=region,
        pack_s3_prefix="peerhost/packs/",
        pack_s3_access_key_id=access_key,
        pack_s3_secret_access_key=secret_key,
        pack_s3_allow_insecure_http=True,
    )
    s3_backend = S3PackBackend(
        endpoint_url=endpoint,
        bucket=bucket,
        access_key_id=access_key,
        secret_access_key=secret_key,
        region=region,
        prefix="peerhost/packs/",
        allow_insecure_http=True,
        transport=httpx.MockTransport(_handle_s3_sync),
    )

    host_world = tmp_path / "host_world"
    standby_world = tmp_path / "standby_world"
    (host_world / "region").mkdir(parents=True)
    standby_world.mkdir(parents=True)

    mca_bytes = _make_mca(
        {
            0: (
                COMPRESSION_ZLIB,
                1500,
                zlib.compress(_chunk_nbt(inhabited_time=42, tag_payload="s3-chunk-0-" * 200)),
            ),
            1: (
                COMPRESSION_ZLIB,
                1501,
                zlib.compress(_chunk_nbt(inhabited_time=84, tag_payload="s3-chunk-1-" * 200)),
            ),
        }
    )
    (host_world / "region" / "r.0.0.mca").write_bytes(mca_bytes)
    (host_world / "level.dat").write_bytes(_level_dat_gzip(16, -32))

    async with _running_asgi_server(settings, s3_pack_backend=s3_backend) as app:
        standby_coord_spy = _SpyAsyncTransport(
            httpx.ASGITransport(app=app, client=("127.0.0.1", 52102))
        )
        async with (
            HttpxCoordinatorAdapter(
                "http://localhost:8000",
                api_key=E2E_API_KEY,
                allow_insecure_http=True,
                use_http2=False,
                transport=httpx.ASGITransport(app=app, client=("127.0.0.1", 52101)),
            ) as host_coord,
            HttpxCoordinatorAdapter(
                "http://localhost:8000",
                api_key=E2E_API_KEY,
                allow_insecure_http=True,
                use_http2=False,
                transport=standby_coord_spy,
                presigned_transport=httpx.MockTransport(_handle_presigned_async),
            ) as standby_coord,
        ):
            claim = await host_coord.claim_session("host-s3")
            snap_mgr = SnapshotManager(
                host_world,
                tmp_path / "host_cache",
                host_coord,
                snapshot_disk_margin_mb=0,
                clock=lambda: 5000.0,
            )
            res = await snap_mgr.take_snapshot(claim.token, expected_epoch=1)
            assert res.committed is True and res.summary is not None
            assert len(s3_objects) >= 1
            assert len(s3_put_headers) >= 1
            # No local .phpack files created when pack_backend="s3".
            assert not settings.resolved_packs_dir.exists()

            # Standby B downloads directly from mock S3 via presigned Range GET (HTTP 206).
            engine_b = SyncEngine(standby_coord, standby_world, retry_base_delay_seconds=0.0)
            rep = await engine_b.sync_from_snapshot(cold_clone_fallback=False)
            assert rep.success is True
            assert len(presigned_gets) >= 3  # 2 chunks + level.dat
            # Coordinator /world/blobs/fetch was NOT needed because every blob came via presign!
            assert not any(
                path == "/world/blobs/fetch" for _, path, _ in standby_coord_spy.requests
            )
            assert (standby_world / "region" / "r.0.0.mca").read_bytes() == mca_bytes
            assert (standby_world / "level.dat").read_bytes() == (
                host_world / "level.dat"
            ).read_bytes()

            # Verify BLAKE3 integrity catches tampered bytes returned by S3.
            level_hash = blake3_bytes((host_world / "level.dat").read_bytes())
            presign_resp = await standby_coord.presign_blob_ranges([level_hash])
            assert len(presign_resp.packs) == 1
            entry = presign_resp.packs[0]
            rng = entry.ranges[0]

            # Corrupt stored S3 object bytes and ensure download_presigned_range fails closed.
            obj_path = urllib.parse.urlsplit(entry.url).path
            corrupted = bytearray(s3_objects[obj_path])
            corrupted[rng.offset] ^= 0xFF
            s3_objects[obj_path] = bytes(corrupted)

            with pytest.raises(IntegrityError):
                await standby_coord.download_presigned_range(
                    entry.url,
                    rng.offset,
                    rng.offset + rng.wire_len - 1,
                    expected_hash=rng.blob_hash,
                    flags=rng.flags,
                    raw_len=rng.raw_len,
                )


# ---------------------------------------------------------------------------
# (d) Canonical NBT (codec=1) Full Failover Roundtrip (0 Chunk Re-Uploads)
# ---------------------------------------------------------------------------


async def test_e2e_d_canonical_nbt_codec1_failover_roundtrip_zero_reuploads(
    tmp_path: Path,
) -> None:
    """Host A (codec=1) -> Coordinator -> Standby B (different ZLIB lvl) -> Host B (0 uploads)."""
    storage_dir = tmp_path / "server_storage"
    settings = _build_scaling_settings(storage_dir, pack_backend="local")

    raw_nbt_0 = _chunk_nbt(inhabited_time=500, tag_payload="canonical-alpha-" * 250)
    raw_nbt_1 = _chunk_nbt(inhabited_time=900, tag_payload="canonical-beta-" * 250)
    raw_nbt_2 = _chunk_nbt(inhabited_time=1200, tag_payload="canonical-gamma-" * 250)

    # Host A writes ZLIB level 9 and level 1 chunks (distinct from Standby B's restore level 6).
    host_a_mca = _make_mca(
        {
            0: (COMPRESSION_ZLIB, 3001, zlib.compress(raw_nbt_0, level=9)),
            1: (COMPRESSION_ZLIB, 3002, zlib.compress(raw_nbt_1, level=1)),
            2: (COMPRESSION_ZLIB, 3003, zlib.compress(raw_nbt_2, level=9)),
        }
    )

    host_a_world = tmp_path / "host_a_world"
    standby_b_world = tmp_path / "standby_b_world"
    (host_a_world / "region").mkdir(parents=True)
    standby_b_world.mkdir(parents=True)
    (host_a_world / "region" / "r.0.0.mca").write_bytes(host_a_mca)
    (host_a_world / "level.dat").write_bytes(_level_dat_gzip(0, 0))

    async with _running_asgi_server(settings) as app:
        spy_b = _SpyAsyncTransport(httpx.ASGITransport(app=app, client=("127.0.0.1", 52202)))
        async with (
            HttpxCoordinatorAdapter(
                "http://localhost:8000",
                api_key=E2E_API_KEY,
                use_http2=False,
                transport=httpx.ASGITransport(app=app, client=("127.0.0.1", 52201)),
            ) as coord_a,
            HttpxCoordinatorAdapter(
                "http://localhost:8000",
                api_key=E2E_API_KEY,
                use_http2=False,
                transport=spy_b,
            ) as coord_b,
        ):
            # 1. Host A commits rev 1 with canonical_nbt_compression=True.
            claim_a = await coord_a.claim_session("host-a")
            mgr_a = SnapshotManager(
                host_a_world,
                tmp_path / "cache_a",
                coord_a,
                snapshot_disk_margin_mb=0,
                canonical_nbt_compression=True,
                clock=lambda: 5000.0,
            )
            res_a = await mgr_a.take_snapshot(claim_a.token, expected_epoch=claim_a.host_epoch)
            assert res_a.committed is True and res_a.summary is not None
            assert res_a.summary.rev == 1

            detail1, _ = await coord_a.get_snapshot(1)
            assert detail1 is not None
            mca_spec = next(f for f in detail1.files if f.path == "region/r.0.0.mca")
            assert len(mca_spec.chunks) == 3
            expected_hashes = {
                0: (blake3_bytes(raw_nbt_0), len(raw_nbt_0)),
                1: (blake3_bytes(raw_nbt_1), len(raw_nbt_1)),
                2: (blake3_bytes(raw_nbt_2), len(raw_nbt_2)),
            }
            for chunk_spec in mca_spec.chunks:
                exp_hash, exp_raw_len = expected_hashes[chunk_spec.slot_idx]
                assert chunk_spec.codec == BLOB_CODEC_CANONICAL_NBT
                assert chunk_spec.blob_hash == exp_hash
                assert chunk_spec.raw_size == exp_raw_len

            # 2. Standby B syncs rev 1 and restores r.0.0.mca using ZLIB level 6.
            engine_b = SyncEngine(coord_b, standby_b_world, retry_base_delay_seconds=0.0)
            rep_b1 = await engine_b.sync_from_snapshot(cold_clone_fallback=False)
            assert rep_b1.success is True
            restored_mca = (standby_b_world / "region" / "r.0.0.mca").read_bytes()
            assert restored_mca != host_a_mca  # Different ZLIB compression level on disk!

            # Verify decoded NBT payloads are bit-for-bit identical to Host A's raw NBT.
            restored_split = split_mca_chunks(restored_mca)
            for slot in restored_split.occupied_slots:
                assert slot.compression_type == COMPRESSION_ZLIB
                decoded = decode_anvil_chunk_nbt(
                    slot.compression_type, restored_split.blobs[slot.blob_hash]
                )
                exp_hash, _ = expected_hashes[slot.slot_idx]
                assert blake3_bytes(decoded) == exp_hash

            # 3. Verify 0 re-sync thrash on Standby B even after ETag invalidation.
            spy_b.requests.clear()
            engine_b.invalidate_snapshot_cache()
            rep_b2 = await engine_b.sync_from_snapshot(cold_clone_fallback=False)
            assert rep_b2.success is True
            assert rep_b2.downloaded == 0
            assert not any("/world/blobs/fetch" in p for _, p, _ in spy_b.requests)

            # 4. Failover: Host A releases, Standby B promotes to Host B (epoch 2).
            await coord_a.release_session(claim_a.token)
            claim_b = await coord_b.claim_session("host-b")
            assert claim_b.host_epoch == 2

            # Fresh SnapshotManager (not even relying on local cache skip!) forces full
            # canonical NBT scan + /world/blobs/missing against live Coordinator.
            spy_b.requests.clear()
            mgr_b = SnapshotManager(
                standby_b_world,
                tmp_path / "cache_b",
                coord_b,
                snapshot_disk_margin_mb=0,
                canonical_nbt_compression=True,
                base_rev=1,
                clock=lambda: 6000.0,
            )
            res_b = await mgr_b.take_snapshot(
                claim_b.token,
                expected_epoch=claim_b.host_epoch,
                force=True,
            )
            assert res_b.committed is True and res_b.summary is not None
            assert res_b.summary.rev == 2
            assert res_b.uploaded_blobs == 0
            assert res_b.uploaded_bytes == 0
            assert not any(
                path == "/world/blobs/batch" for _, path, _ in spy_b.requests
            )


# ---------------------------------------------------------------------------
# (e) Top-K Standby (K=2) with 4 Live Peers — Reserve #4 Performs 0 Downloads
# ---------------------------------------------------------------------------


async def test_e2e_e_top_k_standby_reserve_peer_zero_blob_downloads(tmp_path: Path) -> None:
    """4 live peers with K=2: Top-2 Standbys get sync_lease=True; Reserve #4 gets False & 0 DLs."""
    storage_dir = tmp_path / "server_storage"
    settings = _build_scaling_settings(
        storage_dir,
        pack_backend="local",
        standby_max_sync_peers=2,
    )

    async with _running_loopback_server(settings) as (base_url, app):
        peer_names = ("peer-host", "peer-sb1", "peer-sb2", "peer-reserve")
        peer_dirs: dict[str, Path] = {}
        peer_apps: dict[str, ClientApp] = {}
        peer_ws: dict[str, WsControlClient] = {}
        peer_spies: dict[str, _SpyAsyncTransport] = {}

        for name in peer_names:
            p_base = tmp_path / name
            c_settings = ClientSettings.load(
                base_dir=p_base,
                server_url=base_url,
                api_key=E2E_API_KEY,
                host_id=name,
                tunnel_provider="none",
                snapshot_disk_margin_mb=0,
                participant_poll_interval=0.05,
                use_http2=False,
            )
            c_settings.watch_dir.mkdir(parents=True, exist_ok=True)
            peer_dirs[name] = c_settings.watch_dir

            spy = _SpyAsyncTransport(httpx.AsyncHTTPTransport())
            peer_spies[name] = spy
            coord = HttpxCoordinatorAdapter.from_settings(c_settings, transport=spy)
            c_app = ClientApp(
                c_settings,
                coordinator=coord,
                game_server=_FakeGameServer(c_settings.watch_dir),  # type: ignore[arg-type]
                ui=_make_ui(),
                cleanup_orphans_on_start=False,
            )
            peer_apps[name] = c_app

        # Seed world on Host peer & commit rev 1.
        (peer_dirs["peer-host"] / "region").mkdir(parents=True, exist_ok=True)
        (peer_dirs["peer-host"] / "region" / "r.0.0.mca").write_bytes(
            _make_mca(
                {
                    0: (
                        COMPRESSION_ZLIB,
                        1000,
                        zlib.compress(_chunk_nbt(inhabited_time=10, tag_payload="rev1-" * 100)),
                    )
                }
            )
        )
        (peer_dirs["peer-host"] / "level.dat").write_bytes(_level_dat_gzip(0, 0))

        # Open coordinators for all 4 peers.
        for c_app in peer_apps.values():
            await c_app._coordinator.open()

        try:
            host_claim = await peer_apps["peer-host"]._coordinator.claim_session("peer-host")
            host_snap = SnapshotManager(
                peer_dirs["peer-host"],
                tmp_path / "peer-host" / "cache",
                peer_apps["peer-host"]._coordinator,
                snapshot_disk_margin_mb=0,
                clock=lambda: 5000.0,
            )
            r1 = await host_snap.take_snapshot(
                host_claim.token, expected_epoch=host_claim.host_epoch
            )
            assert r1.committed is True and r1.summary is not None and r1.summary.rev == 1

            # Start SSE listeners on Standby/Reserve peers BEFORE WS metrics arrive so
            # live `standby_ranked` SSE events propagate `sync_lease` directly to each ClientApp.
            for name in ("peer-sb1", "peer-sb2", "peer-reserve"):
                peer_apps[name].start_sse_listener()
            await _wait_until(
                lambda: app.state.event_bus.subscriber_count >= 3,
                timeout=6.0,
                desc="SSE listeners subscribed on standby and reserve peers",
            )

            # Deterministic metrics clearly ordering Top-2 (sb1, sb2) above Reserve #4.
            metrics_by_peer = {
                "peer-host": PeerMetricsReport(
                    opt_in_host=True,
                    java_ready=True,
                    ram_free_mb=8192,
                    ram_total_mb=16384,
                    disk_free_mb=40960,
                    local_world_mb=512,
                    upload_mbps=100.0,
                    uptime_seconds=600.0,
                ),
                "peer-sb1": PeerMetricsReport(
                    opt_in_host=True,
                    java_ready=True,
                    ram_free_mb=8192,
                    ram_total_mb=16384,
                    disk_free_mb=40960,
                    local_world_mb=512,
                    upload_mbps=95.0,
                    uptime_seconds=600.0,
                ),
                "peer-sb2": PeerMetricsReport(
                    opt_in_host=True,
                    java_ready=True,
                    ram_free_mb=6144,
                    ram_total_mb=16384,
                    disk_free_mb=32768,
                    local_world_mb=256,
                    upload_mbps=75.0,
                    uptime_seconds=600.0,
                ),
                "peer-reserve": PeerMetricsReport(
                    opt_in_host=True,
                    java_ready=True,
                    ram_free_mb=4096,
                    ram_total_mb=16384,
                    disk_free_mb=20480,
                    local_world_mb=0,
                    upload_mbps=10.0,
                    uptime_seconds=60.0,
                ),
            }

            def _start_ws(name: str) -> WsControlClient:
                c_app = peer_apps[name]
                ws = WsControlClient(
                    base_url,
                    name,
                    api_key=E2E_API_KEY,
                    opt_in_host=True,
                    java_ready=True,
                    on_lease_lost=c_app._on_ws_lease_lost,
                    on_prepare_standby=c_app._on_ws_prepare_standby,
                    on_promote=c_app._on_ws_promote,
                    on_handoff_drain=c_app._on_ws_handoff_drain,
                    on_handoff_flush=c_app._on_ws_handoff_flush,
                    on_epoch_stale=c_app._on_ws_epoch_stale,
                    on_console_command=c_app._on_ws_console_command,
                    metrics_provider=lambda n=name: metrics_by_peer[n],  # type: ignore[misc]
                )
                c_app._ws_client = ws
                peer_ws[name] = ws
                if name == "peer-host":
                    ws.update_state(
                        role="host",
                        session_token=host_claim.token,
                        epoch=host_claim.host_epoch,
                    )
                ws.start()
                return ws

            # Connect Host + Top-2 Standbys first, wait for them to establish leases, then
            # connect Reserve #4 so incumbency dwell is deterministic.
            for name in ("peer-host", "peer-sb1", "peer-sb2"):
                _start_ws(name)
            await _wait_until(
                lambda: (
                    all(peer_ws[n].is_connected for n in ("peer-host", "peer-sb1", "peer-sb2"))
                    and len(app.state.election.rank("peer-host", 1)) >= 3
                ),
                timeout=6.0,
                desc="Host + Top-2 Standbys connected and ranked",
            )

            _start_ws("peer-reserve")
            await _wait_until(
                lambda: peer_ws["peer-reserve"].is_connected,
                timeout=6.0,
                desc="Reserve #4 WS control client connected",
            )

            # Wait until Coordinator election assigns Top-2 sync_lease=True and Reserve #4 False
            # AND SSE standby_ranked has propagated sync_lease=False to peer-reserve's ClientApp.
            async def _ranks_settled() -> bool:
                ranked = app.state.election.rank(
                    active_host_id="peer-host",
                    head_rev=1,
                )
                if len(ranked) < 4:
                    return False
                by_id = {c.host_id: c for c in ranked}
                return (
                    by_id["peer-sb1"].sync_lease is True
                    and by_id["peer-sb2"].sync_lease is True
                    and by_id["peer-reserve"].sync_lease is False
                    and peer_apps["peer-reserve"].sync_lease is False
                    and peer_apps["peer-sb1"].sync_lease is True
                    and peer_apps["peer-sb2"].sync_lease is True
                )

            await _wait_until(
                _ranks_settled,
                timeout=8.0,
                desc="Top-2 sync_lease=True and Reserve #4 sync_lease=False",
            )

            # Verify HTTP /world/session/peers agrees with election state.
            async with httpx.AsyncClient(
                base_url=base_url, headers={API_KEY_HEADER: E2E_API_KEY}
            ) as http_probe:
                peers_resp = await http_probe.get("/world/session/peers")
                assert peers_resp.status_code == 200
                raw_peers = peers_resp.json()
                peer_list = raw_peers["peers"] if isinstance(raw_peers, dict) else raw_peers
                entries = {e["host_id"]: e for e in peer_list}
                assert entries["peer-host"]["sync_lease"] is True
                assert entries["peer-sb1"]["sync_lease"] is True
                assert entries["peer-sb2"]["sync_lease"] is True
                assert entries["peer-reserve"]["sync_lease"] is False

            # Host commits rev 2 with new chunk bytes.
            (peer_dirs["peer-host"] / "region" / "r.0.0.mca").write_bytes(
                _make_mca(
                    {
                        0: (
                            COMPRESSION_ZLIB,
                            2000,
                            zlib.compress(
                                _chunk_nbt(inhabited_time=99, tag_payload="rev2-update-" * 100)
                            ),
                        )
                    }
                )
            )
            # Clear spies right before rev 2 commit and Participant ticks.
            for spy in peer_spies.values():
                spy.requests.clear()

            r2 = await host_snap.take_snapshot(
                host_claim.token, expected_epoch=host_claim.host_epoch
            )
            assert r2.committed is True and r2.summary is not None and r2.summary.rev == 2

            # Give SSE event loop a moment to process `snapshot_committed`.
            await asyncio.sleep(0.15)

            # Run real StateMachine PARTICIPANT tick on sb1, sb2, and reserve.
            for name in ("peer-sb1", "peer-sb2", "peer-reserve"):
                fsm = StateMachine(peer_apps[name])
                fsm.current_state = ClientState.PARTICIPANT
                next_state = await fsm.step()
                assert next_state == ClientState.PARTICIPANT

            # Top-2 Standbys synced rev 2; Reserve #4 performed 0 blob downloads!
            expected_rev2_mca = (peer_dirs["peer-host"] / "region" / "r.0.0.mca").read_bytes()
            sb1_mca = (peer_dirs["peer-sb1"] / "region" / "r.0.0.mca").read_bytes()
            sb2_mca = (peer_dirs["peer-sb2"] / "region" / "r.0.0.mca").read_bytes()
            assert sb1_mca == expected_rev2_mca
            assert sb2_mca == expected_rev2_mca

            reserve_blob_requests = [
                (m, p)
                for m, p, _ in peer_spies["peer-reserve"].requests
                if p.startswith("/world/blobs/")
                or p.startswith("/world/snapshots/")
                or p.startswith("/world/files/")
            ]
            assert reserve_blob_requests == [], (
                f"Reserve #4 must perform 0 blob/snapshot downloads, saw: {reserve_blob_requests}"
            )
            assert not (peer_dirs["peer-reserve"] / "region" / "r.0.0.mca").exists()
        finally:
            for c_app in peer_apps.values():
                await c_app.stop_sse_listener()
            for ws in peer_ws.values():
                await ws.stop()
            for c_app in peer_apps.values():
                await c_app._coordinator.close()


# ---------------------------------------------------------------------------
# (f) Offline Prune -> allow_mass_delete=True Commit -> Standby Mirror Shrink
# ---------------------------------------------------------------------------


async def test_e2e_f_offline_prune_mass_delete_commit_and_standby_mirror_shrink(
    tmp_path: Path,
) -> None:
    """prune_world_offline -> allow_mass_delete=True commit -> Standby mirror drops pruned data."""
    storage_dir = tmp_path / "server_storage"
    settings = _build_scaling_settings(
        storage_dir,
        pack_backend="local",
        retain_snapshots=1,
    )

    host_world = tmp_path / "host_world"
    standby_world = tmp_path / "standby_world"
    (host_world / "region").mkdir(parents=True)
    (host_world / "entities").mkdir(parents=True)
    (host_world / "poi").mkdir(parents=True)
    standby_world.mkdir(parents=True)

    # Spawn at chunk (0, 0).
    (host_world / "level.dat").write_bytes(_level_dat_gzip(0, 0))

    # r.0.0.mca has 2 inhabited chunks near spawn (kept) + 2 far uninhabited chunks (pruned).
    kept_chunk_00 = zlib.compress(_chunk_nbt(inhabited_time=4000, tag_payload="base-home-" * 80))
    kept_chunk_10 = zlib.compress(_chunk_nbt(inhabited_time=2500, tag_payload="base-farm-" * 80))
    pruned_chunk_20 = zlib.compress(_chunk_nbt(inhabited_time=0, tag_payload="explore-a-" * 120))
    pruned_chunk_25 = zlib.compress(_chunk_nbt(inhabited_time=0, tag_payload="explore-b-" * 120))
    r00_slots = {
        _slot_idx(0, 0): (COMPRESSION_ZLIB, 1000, kept_chunk_00),
        _slot_idx(1, 0): (COMPRESSION_ZLIB, 1001, kept_chunk_10),
        _slot_idx(20, 20): (COMPRESSION_ZLIB, 1002, pruned_chunk_20),
        _slot_idx(25, 25): (COMPRESSION_ZLIB, 1003, pruned_chunk_25),
    }
    (host_world / "region" / "r.0.0.mca").write_bytes(_make_mca(r00_slots))

    # 25 pure-uninhabited exploration regions (r.1.0.mca .. r.25.0.mca) + matching entities/poi for
    # r.1.0.mca -> exceeds MASS_DELETE_MIN_PREVIOUS_FILES (20) and > 50% deletion ratio!
    for rx in range(1, 26):
        uninhabited_payload = zlib.compress(
            _chunk_nbt(inhabited_time=0, tag_payload=f"far-region-{rx}-" * 150)
        )
        (host_world / "region" / f"r.{rx}.0.mca").write_bytes(
            _make_mca({_slot_idx(10, 10): (COMPRESSION_ZLIB, 1100 + rx, uninhabited_payload)})
        )
    (host_world / "entities" / "r.1.0.mca").write_bytes(
        _make_mca({_slot_idx(10, 10): (COMPRESSION_ZLIB, 1200, zlib.compress(_entities_nbt()))})
    )
    (host_world / "poi" / "r.1.0.mca").write_bytes(
        _make_mca({_slot_idx(10, 10): (COMPRESSION_ZLIB, 1201, zlib.compress(_poi_nbt()))})
    )

    async with (
        _running_asgi_server(settings) as app, HttpxCoordinatorAdapter(
            "http://localhost:8000",
            api_key=E2E_API_KEY,
            use_http2=False,
            transport=httpx.ASGITransport(app=app, client=("127.0.0.1", 52301)),
        ) as host_coord,
        HttpxCoordinatorAdapter(
            "http://localhost:8000",
            api_key=E2E_API_KEY,
            use_http2=False,
            transport=httpx.ASGITransport(app=app, client=("127.0.0.1", 52302)),
        ) as standby_coord,
    ):
        claim = await host_coord.claim_session("host-pruner")
        snap_mgr = SnapshotManager(
            host_world,
            tmp_path / "host_cache",
            host_coord,
            snapshot_disk_margin_mb=0,
            clock=lambda: 5000.0,
        )

        # 1. Commit pre-prune world (rev 1) and mirror onto Standby B.
        res1 = await snap_mgr.take_snapshot(claim.token, expected_epoch=claim.host_epoch)
        assert res1.committed is True and res1.summary is not None and res1.summary.rev == 1

        engine_b = SyncEngine(standby_coord, standby_world, retry_base_delay_seconds=0.0)
        rep1 = await engine_b.sync_from_snapshot(mirror=True, cold_clone_fallback=False)
        assert rep1.success is True
        assert (standby_world / "region" / "r.25.0.mca").is_file()
        assert (standby_world / "entities" / "r.1.0.mca").is_file()
        assert (standby_world / "poi" / "r.1.0.mca").is_file()
        standby_bytes_before = _dir_total_bytes(standby_world)

        # 2. Run offline pruner on Host world (strictly offline, no session.lock).
        prune_report = prune_world_offline(
            host_world,
            PruneOptions(
                mode="safe",
                buffer_radius=1,
                spawn_protect_radius=2,
                max_delete_ratio=0.90,
                allow_high_delete=True,
                dry_run=False,
            ),
        )
        assert prune_report.chunks_kept == 2
        assert prune_report.chunks_deleted == 27  # 2 in r.0.0 + 25 across r.1..25
        assert prune_report.regions_deleted == 25
        assert prune_report.regions_compacted == 1
        assert prune_report.bytes_after < prune_report.bytes_before
        assert not (host_world / "entities" / "r.1.0.mca").exists()
        assert not (host_world / "poi" / "r.1.0.mca").exists()

        # 3. Safety guard rejects mass deletion (>50% of >=20 files) without opt-in.
        with pytest.raises(MassDeleteGuardError):
            await snap_mgr.take_snapshot(
                claim.token,
                expected_epoch=claim.host_epoch,
                allow_mass_delete=False,
            )

        # 4. Explicit allow_mass_delete=True commits pruned world cleanly as rev 2.
        res2 = await snap_mgr.take_snapshot(
            claim.token,
            expected_epoch=claim.host_epoch,
            allow_mass_delete=True,
            note="post-offline-prune",
        )
        assert res2.committed is True and res2.summary is not None and res2.summary.rev == 2
        assert res2.deleted_files >= 27  # 25 regions + entities/r.1.0 + poi/r.1.0

        # 5. Standby B mirrors rev 2 -> pruned regions disappear & r.0.0.mca shrinks!
        rep2 = await engine_b.sync_from_snapshot(mirror=True, cold_clone_fallback=False)
        assert rep2.success is True
        assert rep2.deleted >= 27
        for rx in range(1, 26):
            assert not (standby_world / "region" / f"r.{rx}.0.mca").exists()
        assert not (standby_world / "entities" / "r.1.0.mca").exists()
        assert not (standby_world / "poi" / "r.1.0.mca").exists()

        standby_r00 = split_mca_chunks((standby_world / "region" / "r.0.0.mca").read_bytes())
        kept_slot_indices = {slot.slot_idx for slot in standby_r00.occupied_slots}
        assert kept_slot_indices == {_slot_idx(0, 0), _slot_idx(1, 0)}

        standby_bytes_after = _dir_total_bytes(standby_world)
        assert standby_bytes_after < standby_bytes_before


# ---------------------------------------------------------------------------
# (g) Zero-Emoji & Scaling Documentation Deliverables Verification
# ---------------------------------------------------------------------------


def test_e2e_g_zero_emojis_across_branch_files_and_docs_present() -> None:
    """Every new/modified file across Tasks 1-7 must contain zero emojis and docs must exist."""
    adr_path = REPO_ROOT / "docs" / "adr" / "0003-world-scaling-packfile-pruner.md"
    assert adr_path.is_file(), f"Missing ADR-0003: {adr_path}"

    # Verify key bilingual docs & glossary reference ADR-0003 and v3.1 scaling features.
    readme_en = (REPO_ROOT / "README.md").read_text(encoding="utf-8")
    readme_vi = (REPO_ROOT / "README.vi.md").read_text(encoding="utf-8")
    glossary = (REPO_ROOT / "GLOSSARY.md").read_text(encoding="utf-8")
    adr_text = adr_path.read_text(encoding="utf-8")

    assert "0003-world-scaling-packfile-pruner.md" in readme_en
    assert "prune-world" in readme_en
    assert "PEERHOST_PACK_BACKEND" in readme_en
    assert "0003-world-scaling-packfile-pruner.md" in readme_vi
    assert "prune-world" in readme_vi
    assert "PEERHOST_PACK_BACKEND" in readme_vi
    assert "**Packfile**" in glossary
    assert "**Sync Lease**" in glossary
    assert "**World Pruner**" in glossary
    assert "PHPK" in adr_text
    assert "codec=1" in adr_text or "codec = 1" in adr_text

    target_files = [
        REPO_ROOT / ".env.example",
        REPO_ROOT / "README.md",
        REPO_ROOT / "README.vi.md",
        REPO_ROOT / "GLOSSARY.md",
        adr_path,
        REPO_ROOT / "src" / "peerhost" / "setup" / "render.py",
        REPO_ROOT / "src" / "peerhost" / "shared" / "policy.py",
        REPO_ROOT / "src" / "peerhost" / "shared" / "anvil.py",
        REPO_ROOT / "src" / "peerhost" / "shared" / "protocol.py",
        REPO_ROOT / "src" / "peerhost" / "shared" / "nbt_codec.py",
        REPO_ROOT / "src" / "peerhost" / "server" / "pack_store.py",
        REPO_ROOT / "src" / "peerhost" / "server" / "snapshot_store.py",
        REPO_ROOT / "src" / "peerhost" / "server" / "session_store.py",
        REPO_ROOT / "src" / "peerhost" / "server" / "config.py",
        REPO_ROOT / "src" / "peerhost" / "server" / "app.py",
        REPO_ROOT / "src" / "peerhost" / "server" / "api" / "world.py",
        REPO_ROOT / "src" / "peerhost" / "server" / "api" / "admin.py",
        REPO_ROOT / "src" / "peerhost" / "server" / "admin_files.py",
        REPO_ROOT / "src" / "peerhost" / "server" / "election.py",
        REPO_ROOT / "src" / "peerhost" / "server" / "ws_hub.py",
        REPO_ROOT / "src" / "peerhost" / "server" / "proxy.py",
        REPO_ROOT / "src" / "peerhost" / "client" / "config.py",
        REPO_ROOT / "src" / "peerhost" / "client" / "api_client.py",
        REPO_ROOT / "src" / "peerhost" / "client" / "snapshot.py",
        REPO_ROOT / "src" / "peerhost" / "client" / "sync.py",
        REPO_ROOT / "src" / "peerhost" / "client" / "ws_control.py",
        REPO_ROOT / "src" / "peerhost" / "client" / "app.py",
        REPO_ROOT / "src" / "peerhost" / "client" / "state_machine.py",
        REPO_ROOT / "src" / "peerhost" / "client" / "pruner.py",
        REPO_ROOT / "tests" / "unit" / "test_world_scaling_shared.py",
        REPO_ROOT / "tests" / "unit" / "test_pack_store.py",
        REPO_ROOT / "tests" / "unit" / "test_snapshot_store_scaling.py",
        REPO_ROOT / "tests" / "integration" / "test_server_scaling_api.py",
        REPO_ROOT / "tests" / "unit" / "test_client_scaling_sync.py",
        REPO_ROOT / "tests" / "unit" / "test_world_pruner.py",
        REPO_ROOT / "tests" / "integration" / "test_world_scaling_e2e.py",
    ]
    for path in target_files:
        assert path.is_file(), f"Expected branch file missing: {path}"
        content = path.read_text(encoding="utf-8")
        matches = _EMOJI_RE.findall(content)
        assert not matches, f"Emoji(s) {matches!r} found in {path.relative_to(REPO_ROOT)}"
