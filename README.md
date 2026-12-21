<h1 align="center">PeerHost</h1>

<p align="center">
  <strong>Hybrid P2P &amp; Distributed Cloud Infrastructure for Shared Minecraft Server Hosting</strong>
</p>

<p align="center">
  <a href="README.md"><strong>English</strong></a> &nbsp;|&nbsp; <a href="README.vi.md"><strong>Tiếng Việt</strong></a>
</p>

<p align="center">
  <a href="https://github.com/Chouwzi/PeerHost/releases/latest"><img src="https://img.shields.io/badge/version-3.0.0-blue?style=flat-square" alt="Version 3.0.0" /></a>
  <img src="https://img.shields.io/badge/python-3.11+-3776AB?style=flat-square&logo=python&logoColor=white" alt="Python 3.11+" />
  <img src="https://img.shields.io/badge/framework-FastAPI-009688?style=flat-square&logo=fastapi&logoColor=white" alt="FastAPI" />
  <img src="https://img.shields.io/badge/admin%20ui-Preact%20SPA-673AB8?style=flat-square" alt="Preact SPA" />
  <img src="https://img.shields.io/badge/tunnels-cloudflared%20%7C%20rathole%20%7C%20frp-F38020?style=flat-square" alt="Pluggable Tunnels" />
  <img src="https://img.shields.io/badge/platform-Windows%20%7C%20Linux-0078D4?style=flat-square" alt="Platform" />
  <a href=".github/workflows/ci.yml"><img src="https://img.shields.io/badge/CI-python%20%7C%20frontend%20%7C%20java21%2F25-2EA44F?style=flat-square" alt="CI Checks" /></a>
  <a href="LICENSE.md"><img src="https://img.shields.io/badge/license-MIT-red?style=flat-square" alt="License: MIT" /></a>
</p>

---

## Overview

**PeerHost** lets a group of players share hosting duty for a single Minecraft **World** without paying for an always-on, high-RAM game server VPS. A lightweight FastAPI **Coordinator Server** handles authentication, lease locking, atomic **Snapshot** storage, **Standby** election, and an optional web **Admin Console** (`/admin`), while the active **Host** runs Minecraft locally and publishes gameplay through a pluggable outbound **Tunnel** — with optional Minekube Gate + PicoLimbo **Game Proxy** integration so players stay connected during failover or **Handoff**.

Core domain terminology lives in [GLOSSARY.md](GLOSSARY.md), architectural decisions are documented in [`docs/adr/`](docs/adr/) ([ADR 0001](docs/adr/0001-src-deep-module-architecture.md), [ADR 0002](docs/adr/0002-v3-anvil-delta-failover-admin.md), [ADR 0003](docs/adr/0003-world-scaling-packfile-pruner.md)), and release history is tracked in [CHANGELOG.md](CHANGELOG.md).

---

## What Is New in v3

1. **Real-Time Anvil Delta Sync & Atomic Snapshots (Phase 1)**
   - Lossless Minecraft Anvil `.mca` chunk-slot chunking (`BLAKE3` 64-hex digests, 4 KiB sector boundaries, no NBT decompression) plus fixed 4 KiB / 64 KiB blocks (`fixed_64k`) for large non-`.mca` files.
   - `PHB1` batched blob transfers with selective `zstd` compression (only uncompressed type `3`, LZ4 type `4`, and compressible text/JSON; never recompresses already-compressed GZIP/ZLIB chunks or `.dat` files).
   - Immutable, monotonic **Snapshot** revisions (`rev`) committed atomically in SQLite WAL (`snapshots.db`), sharded CAS **Blob** storage (`app/storage/blobs/`), and optional local Source RCON quiescing (`save-off` / `save-all flush` / `save-on`).
   - Streaming Server-Sent Events (`GET /world/events`, `Last-Event-ID` resume) via FastAPI native `EventSourceResponse` plus optional HTTP/2 client multiplexing (`h2`).
   - Fast single-frame `zstd` tar cold-clone archives (`GET /world/snapshots/{rev}/archive`) with strict archive extraction safety checks.
   - Full backward compatibility: v2 HTTP routes stay intact and v3 clients degrade cleanly against v2 servers.
2. **Fast Failover, Epoch Fencing & Pluggable Tunnels (Phase 2)**
   - Persistent WebSocket control channel (`WS /world/ws/control`, first-frame auth, browser `Origin` rejected) with asymmetric lease timing (`T_local = 4.0s < T_coord = 5.0s`) so a partitioned **Host** self-demotes before the Coordinator promotes a **Standby**.
   - 4-layer **Host Epoch** fencing: monotonic `host_epoch` seeded from SQLite `MAX(epoch)`, `X-PeerHost-Epoch` / `expected_epoch` (`409 EPOCH_STALE`), serialized `run_if_active_host` lock validation, and per-epoch proxy backend slot routing.
   - Weighted anti-spoof **Standby** election (`0.35` freshness, `0.20` measured RTT, `0.20` upload capped at 100 Mbps, `0.15` RAM headroom, `0.10` stability) with deterministic claim delays (`#2`: `0.0s`, `#3`: `0.4s`, others: `1.0–1.8s` `blake2b` jitter).
   - Coordinated `/handoff [target_peer_id]` and `/snapshot [note]` CLI commands.
   - Pluggable reverse **Tunnel** providers: `cloudflared`, `rathole` (Noise NK, ~8 MB RSS), `frp` (forced TLS, dynamic per-epoch ports), or `none`, with optional SHA-256 binary pinning (`PEERHOST_TUNNEL_BIN_SHA256`).
   - Ready-to-run VPS **Game Proxy** stack under [`deploy/`](deploy/README.md) (`minekube/gate` + `Quozul/PicoLimbo`), removing the need for players to run `cloudflared access tcp`.
3. **Paper 1.21+ / 26.x Hot-Standby Plugin (Phase 3)**
   - Optional `standby_mode = "hot_paper"` companion plugin under [`plugins/peerhost-standby/`](plugins/peerhost-standby/README.md) keeps a Paper JVM warm on an empty void dummy world and loads the synced survival world (both legacy `<world>_nether`/`<world>_the_end` and Minecraft `26.1+` `dimensions/minecraft/...` layouts) in ~2–5s over an HMAC-SHA256 authenticated loopback control endpoint (`127.0.0.1:25590`).
4. **Fail-Closed VPS Admin Console (`/admin`)**
   - Prebuilt Preact 10 + TypeScript + Vite SPA (~52.4 KiB gzipped JS+CSS, committed under `src/peerhost/server/static/` — zero Node.js required on the VPS).
   - 8 bilingual (**EN / VI**) views (`Overview`, `Failover`, `Snapshots`, `Files`, `Addons`, `Players`, `Console`, `Settings`) plus `Ctrl/Cmd+K` jump palette, Light/Dark/System flat WCAG 2.1 AA/AAA palette, strict CSP (zero inline `style=` or `<script>`), and zero emojis.
   - Completely hidden (**HTTP 404** on all `/admin` and `/admin/api/*` routes) whenever `PEERHOST_ADMIN_KEY` is unset.
5. **Multi-GB World Scaling, Immutable `.phpack` Packfiles & Offline World Pruner (v3.1)**
   - **Immutable `.phpack` Packfiles & Scheduled Auto-GC:** Packs blobs into immutable `16 MiB` `PHPK` v1 containers under `app/storage/blobs/packs/` (`PEERHOST_PACK_BACKEND=local`, zero external accounts required by `./setup.sh`), paired with automatic background orphan reclamation and pack compaction (`PEERHOST_AUTO_GC_INTERVAL_SECONDS=300`) to eliminate ext4 inode exhaustion on small VPS disks.
   - **Optional S3 / R2 / B2 / Garage Offload (`PEERHOST_PACK_BACKEND=s3`):** Zero-`boto3` synchronous `httpx` SigV4 object storage backend with presigned HTTP `206` `Range` downloads (`POST /world/blobs/presign`) fetched directly by Standby clients over an unauthenticated, SSRF-hardened client with BLAKE3 verification.
   - **Multi-GB & Multi-Player Unblocking:** SQLite Schema v2 deduplicated `file_versions`, 2-phase lock decoupling (heavy pack/commit I/O outside `SessionStore._async_lock`), delta & streaming `manifest.zst` endpoints, `zstd`-compressed snapshot commits (up to `64 MiB`), `O(1)` unchanged file skip & `64 MiB` bounded-RAM streaming sync waves, `64 GiB` cold-clone ceiling, static restricted/read-only file sync (`server.jar`, `ops.json`), Top-K Standby **Sync Lease** (`PEERHOST_STANDBY_MAX_SYNC_PEERS=2`, reserve peers perform 0 background blob downloads), and parallel Gate player transfers.
   - **Opt-In Canonical NBT Compression (`codec=1`):** Setting `PEERHOST_CANONICAL_NBT_COMPRESSION=true` decodes chunks client-side, stores raw NBT with Zstd (~40–52% smaller packs, zero server-side decompression), restores standard ZLIB type `2` on disk, and achieves **0 chunk blob re-uploads** after failover across different ZLIB compression levels.
   - **Mod Bloat Exclusions & Offline Safe World Pruner:** Automatically excludes `DistantHorizons.sqlite*`, BlueMap/Dynmap/Squaremap/Pl3xMap tiles, CoreProtect DBs, `.hprof` dumps, WAL/SHM journals, and backup plugins via `SyncPolicy`, and ships `peerhost-client prune-world` (read-only `--dry-run` default) to safely prune dead exploration chunks and compact `.mca` files offline.

---

## Quick Linux VPS Setup (Recommended)

Run the interactive setup wizard on a Linux VPS to auto-generate all secrets and TLS/Noise tunnel keys, enable zero-kick failover (`Gate + PicoLimbo + frp/rathole`) by default, configure direct-to-VPS HTTPS via Caddy (supporting both custom domains and IP-only `<ip>.sslip.io` with full speed), and export a ready-to-share client onboarding bundle:

```bash
git clone https://github.com/Chouwzi/PeerHost.git
cd PeerHost
./setup.sh
```

Useful flags: `./setup.sh --lang en`, `./setup.sh --dry-run`, `./setup.sh --check`, or `./setup.sh --non-interactive --mode ip_sslip --ip <vps-ip>`.

---

## System Requirements

### 1. Central Coordinator Server (VPS / Cloud Node)

The Coordinator Server does not run Minecraft game logic or chunk ticking.

| Hardware Component | Minimum (Coordinator only) | Minimum (Full v3 VPS stack with `deploy/`) | Recommended |
| :--- | :--- | :--- | :--- |
| **CPU Architecture** | 1 vCPU (x86_64 / ARM64) | 1 vCPU (x86_64 / ARM64) | 2 vCPUs |
| **System Memory (RAM)** | 512 MB | 512 MB (~95–170 MB RSS w/ `rathole` + Gate + PicoLimbo) | 1 GB to 2 GB |
| **Storage Capacity** | 5 GB SSD | 10 GB SSD | 20 GB+ SSD (depends on world & snapshot retention) |
| **Network Bandwidth** | 20 Mbps | 50 Mbps | 100 Mbps+ unmetered |
| **Operating System** | Linux (Ubuntu 22.04/24.04, Debian 12) or Windows | Linux (Ubuntu 24.04 / Debian 12 for Docker host-loopback) | Ubuntu 24.04 LTS |
| **Runtime** | Python 3.11+ | Python 3.12 + Docker Compose v2 | Python 3.12 + Caddy/Nginx TLS |

### 2. Client / Host Player PC

| Hardware Component | Minimum | Recommended |
| :--- | :--- | :--- |
| **Processor (CPU)** | Quad-Core 3.0 GHz | Hexa-Core 3.5 GHz+ |
| **System Memory (RAM)** | **8 GB RAM** (4 GB Java heap `-Xmx4G`) | **16 GB RAM** (8 GB Java heap `-Xmx8G`; +400–700 MB idle if `hot_paper`) |
| **Java Runtime** | **JDK 17** (Minecraft 1.20+) | **JDK 21 LTS** (Minecraft 1.20.5+/1.21+) or **JDK 25 LTS** (Minecraft 26.x); auto-provisioned from Adoptium (`PEERHOST_JAVA_VERSION=17\|21\|25`) |
| **Storage Media** | 10 GB SSD / NVMe | 30 GB+ NVMe |
| **Upload Speed** | **10 Mbps** (2–4 players) | **50 Mbps+** (8+ players) |
| **Operating System** | Windows 10/11 64-bit or Linux | Windows 11 64-bit or Ubuntu Linux |

> **Memory note:** Java heap sizing uses validated structured settings (`jvm_min_memory`, `jvm_max_memory`, `server_jar`) rather than arbitrary shell strings (`start_command` is disabled by default unless explicitly opted in).

---

## Architecture

```mermaid
sequenceDiagram
    autonumber
    actor Player as Minecraft Player
    participant Gate as Game Proxy (Gate + PicoLimbo)
    participant Coord as Coordinator Server (FastAPI + SQLite WAL)
    actor Host as Active Host (Epoch N)
    actor Standby as Ranked Standby (#2)

    Host->>Coord: POST /world/session (X-API-Key) - Claim Lease Lock
    Coord-->>Host: HS256 JWT + host_epoch N
    Host->>Coord: WS /world/ws/control (first-frame auth, T_local=4s < T_coord=5s)
    Host->>Host: Start Minecraft + Outbound Tunnel (rathole / frp / cloudflared)
    Coord->>Gate: ConnectRPC RegisterServer (127.0.0.1:25600+slot)
    Player->>Gate: Connect to mc.example.com:25565 (stock client)
    Gate->>Host: Route traffic via loopback tunnel slot

    Host->>Coord: POST /world/blobs/missing & /batch (BLAKE3, PHB1, zstd)
    Host->>Coord: POST /world/snapshots (expected_epoch=N)
    Coord-->>Standby: SSE GET /world/events (snapshot_committed rev=R)
    Standby->>Coord: POST /world/blobs/fetch (changed chunks only)

    Note over Gate,Standby: Graceful /handoff or sudden Host disconnect
    Coord->>Gate: Move players temporarily to PicoLimbo
    Standby->>Coord: Claim host_epoch N+1 & load world (cold / hot_paper)
    Coord->>Gate: Register new slot & reconnect players
```

*(When `PEERHOST_PROXY_ENABLED=false` and `PEERHOST_TUNNEL_PROVIDER=cloudflared`, classic v2 mode continues to work via `cloudflared access tcp` on `127.0.0.1:2812`.)*

---

## Quick Start & Installation

Requires **Python 3.11+** (CI targets **Python 3.12**). Create an isolated virtual environment:

```bash
git clone https://github.com/Chouwzi/PeerHost.git
cd PeerHost
python3 -m venv .venv
source .venv/bin/activate  # Windows PowerShell: .venv\Scripts\Activate.ps1
```

Install the package extras for your role with `pip` or `uv`:

```bash
# Coordinator Server (FastAPI >=0.135, uvicorn, PyJWT, httpx, blake3, zstandard, pyyaml)
pip install -e ".[server]"

# Client (httpx, h2, websockets, blake3, zstandard, rich, watchfiles, psutil)
pip install -e ".[client]"

# Launcher only (minimal requests extra; zero v3 native/binary deps)
pip install -e ".[launcher]"

# Full stack (server + client + launcher)
pip install -e ".[all]"

# Full stack + QA/typing tools (pytest, ruff, mypy, bandit, types-PyYAML)
uv pip install -e ".[dev]"
```

Synced flat requirement files (`requirements.txt` for server, `client/requirements.txt` for client bundles) are maintained alongside `pyproject.toml`.

### Console Scripts & Compatibility Shims

| Role | Console Script | Preserved Compatibility Shim |
| :--- | :--- | :--- |
| **VPS Setup Wizard** | `peerhost-setup` | `./setup.sh` |
| **Coordinator Server** | `peerhost-server` | `uvicorn app.main:app --host 0.0.0.0 --port 8000 --ws-max-size 65536 --limit-concurrency 256` |
| **Client** | `peerhost-client` | `python client/client.py` |
| **Launcher** | `peerhost-launcher` | `python client_launcher/launcher.py` |

### End-User Release (Windows Players)

1. Download `PeerHost.exe` from **[GitHub Releases](https://github.com/Chouwzi/PeerHost/releases/latest)**.
2. Place it in a dedicated folder and configure `PEERHOST_SERVER_URL` and `PEERHOST_API_KEY` (via environment variables or `launcher.json`).
3. Run `PeerHost.exe`, enter your player identifier (`host_id`), and wait for verified synchronization.
4. Connect in Minecraft:
   - **With v3 VPS Game Proxy (`deploy/`):** connect directly to `mc.example.com:25565` (no `cloudflared` needed on player PCs).
   - **With classic Cloudflare Tunnel:** connect to `127.0.0.1:2812`.

---

## Coordinator Server Setup

### 1. Copy Templates & Generate Secrets

Runtime files (`.env`, `app/settings.json`, `client/settings.json`, `app/storage/meta/*`, `app/storage/blobs/`) are gitignored. Start from templates:

```bash
cp .env.example .env
cp app/settings.example.json app/settings.json
cp client/settings.example.json client/settings.json
```

Generate independent random secrets (`PEERHOST_SECRET_KEY` min **32 chars**, `PEERHOST_API_KEY` min **24 chars**, optional `PEERHOST_ADMIN_KEY` min **24 chars** and distinct from the first two):

```bash
openssl rand -hex 32  # PEERHOST_SECRET_KEY
openssl rand -hex 32  # PEERHOST_API_KEY
openssl rand -hex 32  # PEERHOST_ADMIN_KEY (optional; leave blank to keep /admin returning 404)
```

Populate `.env` and start the server:

```bash
peerhost-server
curl -fsS http://127.0.0.1:8000/health
# {"status":"ok"}
```

> [!CAUTION]
> **Security Notice — Rotate Previously Deployed Secrets:** Historical commit `f3adfc0` recorded a signed session JWT in `app/storage/meta/session.json` prior to standard JWT `exp` claim enforcement. If you previously deployed a Coordinator Server using an older `secret_key`, **rotate `PEERHOST_SECRET_KEY` (and any previously reused keys) immediately**.

### 2. VPS Game Proxy & Tunnel Stack (`deploy/`)

To enable direct player connections (`mc.example.com:25565`) and seamless failover with **PicoLimbo**, deploy the Compose stack in [`deploy/`](deploy/README.md):

- **`minekube/gate`**: Minecraft Java proxy (`0.0.0.0:25565` public; ConnectRPC strictly on `127.0.0.1:8080`).
- **`Quozul/PicoLimbo`**: Rust void fallback lobby (`127.0.0.1:25570`).
- **Reverse tunnel profile** (choose one):
  - `--profile rathole` *(recommended for 512 MB VPS)*: Noise NK encrypted tunnel (`:2333`, ~8 MB RSS).
  - `--profile frp`: TLS-enforced `frps` with dynamic per-epoch ports (`:7000`, `127.0.0.1:25600-25631`, dashboard disabled).
- Uses `network_mode: host` so internal sockets stay strictly on Linux loopback (`127.0.0.1`) without Docker bridge firewall bypasses.

Set `PEERHOST_PROXY_ENABLED=true`, `PEERHOST_GATE_API_URL=http://127.0.0.1:8080`, and `PEERHOST_TUNNEL_PROVIDER=frp` (default, or `rathole` / `none`) on the Coordinator. See [`deploy/README.md`](deploy/README.md) for secret generation, `envsubst` rendering, `systemd`, Caddy TLS, and `ufw` rules.

### 3. Pluggable Client Tunnel Setup (Credential Isolation)

Active **Host** clients support `PEERHOST_TUNNEL_PROVIDER=frp | rathole | none | cloudflared`:

- **`frp`** (default — best balance of direct low latency, dynamic per-epoch Gate failover slots, active security maintenance, and CA-verified TLS/mTLS): configure `PEERHOST_TUNNEL_SERVER_ADDR`, `PEERHOST_TUNNEL_AUTH_TOKEN`, and `PEERHOST_FRP_TLS_TRUSTED_CA_FILE`. Optionally pin the binary digest via `PEERHOST_TUNNEL_BIN_SHA256` and customize the forwarded Minecraft port via `PEERHOST_LOCAL_GAME_PORT` (auto-reads `server.properties` `server-port`, fallback `25565`).
- **`rathole`** (ultra-low ~3–5 MB VPS RAM, Noise X25519 pinned public key without TLS certs): configure `PEERHOST_TUNNEL_SERVER_ADDR`, `PEERHOST_TUNNEL_AUTH_TOKEN`, and `PEERHOST_RATHOLE_REMOTE_PUBLIC_KEY` (uses static `slot-0`..`slot-31` in `deploy/rathole-server.toml.example`).
- **`none`**: skips spawning a reverse-tunnel daemon (lowest possible latency when Host PCs connect over WireGuard/Tailscale or LAN).
- **`cloudflared`** (legacy v2 compatibility): supply a narrow-scoped run token via `PEERHOST_TUNNEL_TOKEN` (passed via env var, never CLI argv) or external config files strictly outside `PEERHOST_WATCH_DIR`. Optionally pin a binary hash with `PEERHOST_CLOUDFLARED_SHA256`. Synced `watch_dir/cloudflared-tunnel/` binaries are disabled by default (`PEERHOST_ALLOW_WORLD_CLOUDFLARED=false`).

> [!NOTE]
> **Windows Defender PUA False Positives (`WinError 225` on `frpc.exe` / `rathole.exe`):** Stock Windows 11 Defender frequently flags official open-source reverse-tunnel binaries (`frpc.exe`, `rathole.exe`) as PUA. Never disable Defender globally:
> 1. Download the official release into `<base_dir>/runtime/` and verify its checksum in PowerShell (`Get-FileHash .\runtime\frpc.exe -Algorithm SHA256`), or run `peerhost-launcher --check-tunnel --tunnel-provider frp` to compute/verify the SHA-256 digest and diagnose `WinError 225`.
> 2. Pin the verified digest with `PEERHOST_TUNNEL_BIN_SHA256=<64-hex>` so PeerHost refuses any tampered binary, then add a scoped exclusion for that exact binary (or `runtime/` folder) in **Windows Security -> Protection history / Exclusions**.
> 3. Alternatively, set `PEERHOST_TUNNEL_PROVIDER=none` when hosting over Tailscale, WireGuard, or LAN.

> [!NOTE]
> **Minecraft `26.4.1` & Java 25 LTS Compatibility:** PeerHost supports Java `17`, `21`, and `25` LTS (`PEERHOST_JAVA_VERSION=25`), automatically strips removed `-XX:+ZGenerational` on JDK 24+/25 (JEP 490), and supports Minecraft `26.1+` `dimensions/minecraft/...` world layouts in both Anvil delta sync and `PeerHostStandby`. When using the optional VPS Game Proxy (`deploy/`), note that upstream `minekube/gate` `v0.84.17` currently supports up to Minecraft `26.4` (update the pinned Gate tag once upstream ships `26.4.1` protocol support).

> [!IMPORTANT]
> Never place `cert.pem`, `config.yaml`, `forwarding.secret`, `paper-global.yml`, `rathole*.toml`, `frp*.toml`, `*.key`, `*.p12`/`*.pfx`/`*.jks`, `.env*`, or `<tunnel-uuid>.json` inside `app/storage/world_data/` or `watch_dir`. `SyncPolicy` blocks host credentials from manifests and downloads.

### 4. Paper 1.21+ / 26.x Hot-Standby Plugin (`plugins/peerhost-standby/`)

For ~2–5s world promotion on Paper 1.21+ / 26.x standby machines (~400–700 MB idle RAM):

1. Build `plugins/peerhost-standby` with Java 21 or 25 LTS + Maven (`mvn -B clean package` -> `target/peerhost-standby-3.0.0.jar`) and copy the JAR into the standby Paper server's `plugins/` folder.
2. Configure the empty void generator (`generator: PeerHostStandby`) for the standby dummy world (`peerhost_void_standby` by default) in `bukkit.yml`, keep `server.properties` pointing at your real survival world (`level-name=world`), keep Velocity forwarding secrets outside `world_dir`, and set `PEERHOST_STANDBY_MODE=hot_paper` on the standby client.
3. On startup, `ClientApp` automatically injects an ephemeral 32-byte random `PEERHOST_STANDBY_SECRET` into the Paper child process environment for HMAC-SHA256 loopback authentication (`127.0.0.1:25590`).

For Fabric, NeoForge, Forge, Vanilla, or zero idle RAM, use `PEERHOST_STANDBY_MODE=warm` (or `off`). See [`plugins/peerhost-standby/README.md`](plugins/peerhost-standby/README.md) for the full wire contract and security tests.

### 5. VPS Admin Console (`/admin`)

The Admin Console is **disabled by default (fail-closed HTTP `404`)**. To enable it:

1. Generate a unique key (`>= 24` chars, distinct from `PEERHOST_SECRET_KEY` and `PEERHOST_API_KEY`):
   ```bash
   openssl rand -hex 32
   ```
2. Set `PEERHOST_ADMIN_KEY=<key>` in the Coordinator's environment (always behind HTTPS via Caddy/Nginx in production).
3. Open `https://your-peerhost-server.example.com/admin` and sign in with `PEERHOST_ADMIN_KEY`.

**Security model:**
- Uses an `HttpOnly`, same-origin `ph_admin` session cookie (`PEERHOST_ADMIN_SESSION_TTL_SECONDS`, default 8h) and `jti`-bound `X-CSRF-Token` on all mutating requests. Peer `X-API-Key` and Host JWTs are rejected (`401`).
- Enforces exact scheme+host+port `Origin` checks (rejecting `Origin: null` and `Sec-Fetch-Site: cross-site`), strict Content-Security-Policy with zero inline styles/scripts, and `Cache-Control: no-store` on `/admin/api/*` and `index.html`.
- `PATCH /admin/api/settings` accepts strictly 14 allowlisted non-secret keys persisted with mode `0o600` to `meta/admin_settings.json`.
- Remote Host console relay (`POST /admin/api/console/command`, rate-limited `15/60s`) requires explicit client opt-in (`PEERHOST_ALLOW_REMOTE_CONSOLE=true`, default `false`).
- Every admin mutation is recorded in an append-only SQLite WAL audit log (`meta/audit.db`).

**Rebuilding the frontend (developers only; prebuilt assets are already committed in `src/peerhost/server/static/`):**

```bash
cd frontend
npm ci
npm run check  # tsc --noEmit && vite build && node scripts/verify-design.mjs
```

### 6. World Scaling, Optional S3/R2 Offload & Offline World Pruner

By default, `./setup.sh` configures `PEERHOST_PACK_BACKEND=local` and `PEERHOST_AUTO_GC_INTERVAL_SECONDS=300` — requiring zero external cloud accounts while packing blobs into `16 MiB` `.phpack` files and automatically reclaiming orphans and compacting fragmented packs.

- **Optional S3 / Cloudflare R2 / Backblaze B2 / Garage Offload:** To move `.phpack` storage off a small VPS disk, set `PEERHOST_PACK_BACKEND=s3` and populate `PEERHOST_PACK_S3_ENDPOINT`, `PEERHOST_PACK_S3_BUCKET`, `PEERHOST_PACK_S3_REGION`, `PEERHOST_PACK_S3_ACCESS_KEY_ID`, and `PEERHOST_PACK_S3_SECRET_ACCESS_KEY` in `.env` (or `deploy/.env` when using `./setup.sh`; keep `PEERHOST_PACK_S3_ALLOW_INSECURE_HTTP=false`). Standbys fetch ranges directly via presigned HTTPS `Range` GETs with zero PeerHost credentials leaked to object storage.
- **Offline Safe World Pruner (`peerhost-client prune-world`):** Stop the Minecraft server before pruning. The command defaults to read-only `--dry-run`, rejects active `session.lock` files or running Java processes, protects spawn chunks, `/forceload` tickets, 1-chunk cross-region neighbor buffers, negative `InhabitedTime` (`MC-304719`), external `.mcc` chunks, and aborts if deletion exceeds `90%` (`--max-delete-ratio`):

```bash
# 1. Inspect planned pruning & compaction without modifying disk (default dry-run)
peerhost-client prune-world --world-dir ./client/world --mode safe

# 2. Apply safe pruning (InhabitedTime == 0 only) and compact .mca files atomically
peerhost-client prune-world --world-dir ./client/world --mode safe --apply

# 3. Optional aggressive mode (<= 60s inhabited, protecting TileEntities/modded blocks/named entities)
peerhost-client prune-world --world-dir ./client/world --mode aggressive --max-inhabited-seconds 60 --dry-run
```

---

## API & Protocol Overview

### Peer, Delta Sync & Failover Endpoints

| Method &amp; Path | Auth | Purpose |
| :--- | :--- | :--- |
| `GET /health` | None | Anonymous health probe (`{"status": "ok"}`) |
| `POST /world/session` | `X-API-Key` | Claim **Lease Lock**, advance `host_epoch`, mint HS256 JWT |
| `GET /world/session` | `X-API-Key` / `Bearer` | Query lock status (`{"is_locked", "host_id"}` + `X-PeerHost-Epoch`) |
| `POST /world/session/heartbeat` | `Bearer <jwt>` | Renew **Lease Lock** (epoch-checked) |
| `DELETE /world/session` | `Bearer <jwt>` | Release active **Session** |
| `POST /world/session/handoff` | `Bearer <jwt>` | Initiate graceful **Handoff** to ranked or named **Standby** |
| `GET /world/session/peers` | `X-API-Key` / `Bearer` | List connected peers &amp; election rankings |
| `GET /world/config` | `X-API-Key` / `Bearer` | Fetch **Sync Policy**, `protocol_version`, tunnel &amp; runtime config |
| `GET /world/manifest` | `X-API-Key` / `Bearer` | Fetch v2 cached **World** manifest (`ETag` / `304`) |
| `POST /world/files/{path}` | `Bearer <jwt>` + `X-File-Hash` | Streamed whole-file upload (epoch-fenced, policy &amp; SHA-256 checked) |
| `GET /world/files/{path}` | `X-API-Key` / `Bearer` | `O_NOFOLLOW` streamed download |
| `DELETE /world/files/{path}` | `Bearer <jwt>` | Delete mutable managed world file (`204`, epoch-fenced) |
| `POST /world/blobs/missing` | `Bearer <jwt>` | Query missing `BLAKE3` blob digests before uploading |
| `POST /world/blobs/batch` | `Bearer <jwt>` | Upload `PHB1` blob batch (selective `zstd`, `run_if_active_host`) |
| `POST /world/blobs/fetch` | `X-API-Key` / `Bearer` | Fetch `PHB1` blob batch for snapshot delta sync |
| `POST /world/blobs/presign` | `X-API-Key` / `Bearer` | Issue presigned S3/R2 HTTP `Range` URLs for packed blobs (`no-store`) |
| `GET /world/blobs/{hash}` | `X-API-Key` / `Bearer` | Fetch immutable single blob (`Cache-Control: immutable`, `304`) |
| `GET /world/snapshots` | `X-API-Key` / `Bearer` | List committed **Snapshot** revisions |
| `POST /world/snapshots` | `Bearer <jwt>` | Commit atomic **Snapshot** (optional `Content-Encoding: zstd`, `expected_epoch` fenced, returns `201`) |
| `GET /world/snapshots/latest` | `X-API-Key` / `Bearer` | Fetch latest **Snapshot** detail (`ETag` / `304`) |
| `GET /world/snapshots/{rev}` | `X-API-Key` / `Bearer` | Fetch specific **Snapshot** revision |
| `GET /world/snapshots/{rev\|latest}/manifest.zst` | `X-API-Key` / `Bearer` | Stream `zstd`-compressed full **Snapshot** manifest for large worlds |
| `GET /world/snapshots/{base}/delta/{target\|latest}` | `X-API-Key` / `Bearer` | Fetch incremental file/chunk delta manifest between revisions |
| `GET /world/snapshots/{a}/diff/{b}` | `X-API-Key` / `Bearer` | Compute file/blob diff between two revisions |
| `GET /world/snapshots/{rev\|latest}/archive` | `X-API-Key` / `Bearer` | Stream single-frame `application/zstd` tar cold-clone archive |
| `GET /world/events` | `X-API-Key` / `Bearer` | Native SSE event stream (`Last-Event-ID` resumable) |
| `WS /world/ws/control` | First-frame JSON auth | Real-time heartbeat, metrics, handoff &amp; optional console channel |
| `GET /client/manifest`, `/client/files/{path}`, `/launcher/source` | `X-API-Key` / `Bearer` | **Client Distribution** &amp; standalone **Launcher** delivery |

### Admin Console Endpoints (`/admin`, `/admin/api/*`)

All routes fail closed with HTTP `404` when `PEERHOST_ADMIN_KEY` is unset. Authenticated via `ph_admin` cookie (`X-CSRF-Token` required on mutations except `/auth/login`):

- **Auth:** `POST /admin/api/auth/login`, `POST /admin/api/auth/logout`, `GET /admin/api/auth/me`
- **Telemetry &amp; Failover:** `GET /admin/api/telemetry`, `GET /admin/api/failover`, `POST /admin/api/failover/handoff`, `POST /admin/api/failover/release-lock`
- **Snapshots:** `GET /admin/api/snapshots`, `POST /admin/api/snapshots/trigger`, `POST /admin/api/snapshots/gc`, `GET /admin/api/snapshots/latest/archive`, rollback &amp; diff endpoints
- **Files &amp; Addons:** `/admin/api/files*` (browse, text edit, mkdir, rename, move, delete, download, chunked 4 MiB upload), `/admin/api/addons/{kind}*` (list, JAR upload w/ YAML `plugin.yml` inspection, toggle, delete)
- **Players:** `GET /admin/api/players/live`, move-to-limbo / kick actions, `GET/POST/DELETE /admin/api/players/{list_name}` (CIDR-safe query target)
- **Settings, Console &amp; Audit:** `GET/PATCH /admin/api/settings` (14 allowlisted keys), `POST /admin/api/console/command`, `GET /admin/api/audit` (append-only), admin SSE stream

---

## Key Configuration Reference

All settings use the `PEERHOST_` prefix and override JSON templates. See [`.env.example`](.env.example) for the complete, verified list with defaults and comments.

| Variable | Scope | Description | Default |
| :--- | :--- | :--- | :--- |
| `PEERHOST_SECRET_KEY` | Server | **Required.** JWT HS256 signing secret (min 32 chars). | *(blank)* |
| `PEERHOST_API_KEY` | Server / Client / Launcher | Shared peer API key (`X-API-Key`, min 24 chars when enabled). | *(blank)* |
| `PEERHOST_ADMIN_KEY` | Server | Optional Admin Console key (min 24 chars, distinct from above). Blank = `/admin` returns `404`. | *(blank)* |
| `PEERHOST_BLOBS_DIR` | Server | Disjoint sharded `BLAKE3` CAS blob &amp; `.phpack` directory. | `app/storage/blobs` |
| `PEERHOST_PACK_BACKEND` | Server | Packfile storage backend (`local` \| `s3` \| `loose`). | `local` |
| `PEERHOST_PACK_TARGET_BYTES` | Server | Target size per immutable `.phpack` container (bytes). | `16777216` (16 MiB) |
| `PEERHOST_AUTO_GC_INTERVAL_SECONDS` | Server | Background orphan GC &amp; pack compaction interval (`0` disables). | `300` |
| `PEERHOST_MAX_SNAPSHOT_COMMIT_RAW_BYTES` | Server | Max decompressed JSON size for `POST /world/snapshots` (bytes). | `67108864` (64 MiB) |
| `PEERHOST_STANDBY_MAX_SYNC_PEERS` | Server | Top-K eligible Standbys granted a `sync_lease` (1..16). | `2` |
| `PEERHOST_PACK_S3_ENDPOINT` / `_BUCKET` / `_REGION` | Server | Optional S3/R2/B2/Garage endpoint, bucket &amp; region (`pack_backend=s3`). | *(blank)* / `auto` |
| `PEERHOST_RETAIN_SNAPSHOTS` | Server | Number of recent snapshots preserved by garbage collection. | `5` |
| `PEERHOST_SNAPSHOT_INTERVAL_SECONDS` | Server / Client | Seconds between periodic quiesced Host snapshots. | `60` |
| `PEERHOST_WS_HEARTBEAT_INTERVAL` | Server / Client | WebSocket control heartbeat interval (seconds). | `1.0` |
| `PEERHOST_WS_LEASE_TIMEOUT` | Server | Coordinator WS lease expiry window `T_coord` (seconds). | `5.0` |
| `PEERHOST_WS_LOCAL_LEASE_TIMEOUT` | Client | Asymmetric local Host watchdog `T_local` (must be `< T_coord`). | `4.0` |
| `PEERHOST_PROXY_ENABLED` | Server | Enable Minekube Gate ConnectRPC integration. | `false` |
| `PEERHOST_GATE_API_URL` | Server | Loopback Gate ConnectRPC URL (e.g. `http://127.0.0.1:8080`). | `""` |
| `PEERHOST_TUNNEL_PROVIDER` | Server / Client | Outbound reverse tunnel (`frp` \| `rathole` \| `none` \| `cloudflared`). | `frp` |
| `PEERHOST_SLOT_PORT_START` / `_COUNT` | Server | Loopback backend port pool registered with Gate. | `25600` / `32` |
| `PEERHOST_DELTA_SYNC_ENABLED` | Client | Enable v3 Anvil chunk-slot CAS delta sync. | `true` |
| `PEERHOST_CANONICAL_NBT_COMPRESSION` | Client | Opt-in client-side canonical NBT (`codec=1`) Zstd upload compression. | `false` |
| `PEERHOST_MAX_COLD_ARCHIVE_BYTES` | Client | Maximum cold-clone archive size before bounded blob sync fallback. | `68719476736` (64 GiB) |
| `PEERHOST_SYNC_RAM_BUDGET_BYTES` | Client | Per-wave RAM budget for bounded streaming snapshot sync. | `67108864` (64 MiB) |
| `PEERHOST_USE_HTTP2` | Client | Enable HTTP/2 multiplexing when `h2` is installed. | `true` |
| `PEERHOST_RCON_ENABLED` / `_PORT` / `_PASSWORD` | Client | Local loopback Source RCON quiescing before snapshots. | `false` / `25575` / *(blank)* |
| `PEERHOST_OPT_IN_HOST` / `PEERHOST_REPORTED_UPLOAD_MBPS` | Client | Failover election opt-in and upload Mbps (capped at 100 server-side). | `true` / `20.0` |
| `PEERHOST_ALLOW_REMOTE_CONSOLE` | Client | Opt-in allowing remote Admin Console commands on active Host. | `false` |
| `PEERHOST_TUNNEL_SERVER_ADDR` / `_AUTH_TOKEN` | Client | Remote `host:port` and shared token for `rathole` / `frp`. | *(blank)* |
| `PEERHOST_RATHOLE_REMOTE_PUBLIC_KEY` | Client | Noise NK X25519 remote public key for `rathole`. | *(blank)* |
| `PEERHOST_TUNNEL_BIN_SHA256` | Client | Optional 64-hex SHA-256 pin verified before spawning tunnel binary. | *(blank)* |
| `PEERHOST_STANDBY_MODE` | Client | Standby prewarm mode (`off` \| `warm` \| `hot_paper`). | `off` |
| `PEERHOST_STANDBY_CONTROL_PORT` / `_DUMMY_WORLD` | Client | Loopback port &amp; protected void world for `PeerHostStandby`. | `25590` / `peerhost_void_standby` |

---

## Project Structure

```text
PeerHost/
├── src/peerhost/
│   ├── __init__.py                   # Package metadata (__version__ = "3.0.0")
│   ├── shared/                       # Reusable cross-cutting deep modules
│   │   ├── anvil.py                  # Lossless Anvil .mca chunk-slot & fixed 4 KiB / 64 KiB chunker
│   │   ├── files.py                  # Streaming SHA-256 / BLAKE3, StatCache, atomic writes
│   │   ├── nbt_codec.py              # Client-side bounded NBT codec, ZLIB restore & prune metadata reader
│   │   ├── paths.py                  # Safe path resolution, loopback/hostname/command validators
│   │   ├── phb1.py                   # PHB1 batched blob framing & selective zstd codec
│   │   ├── policy.py                 # SyncPolicy & DistributionPolicy (credential & bloat isolation)
│   │   ├── process.py                # Process-tree termination, stream draining, ProcessTracker
│   │   ├── protocol.py               # Route/header constants & Pydantic v2 schemas
│   │   └── rcon.py                   # Minimal loopback Source RCON client for save quiescing
│   ├── server/                       # Coordinator Server
│   │   ├── admin_auth.py             # Fail-closed Admin key check, cookie & CSRF token service
│   │   ├── admin_files.py            # Sandboxed file manager, chunked uploads & addon YAML check
│   │   ├── app.py                    # create_app() factory, lifespan, Auto-GC, CSP & peerhost-server CLI
│   │   ├── audit_log.py              # Append-only SQLite WAL admin audit log
│   │   ├── auth.py                   # PyJWT TokenService (HS256, exp/iat/jti, SHA-256 digests)
│   │   ├── config.py                 # ServerSettings + allowlisted admin_settings.json overrides
│   │   ├── distribution.py           # ClientDistributionStore
│   │   ├── election.py               # Weighted anti-spoof Standby election & Top-K sync_lease engine
│   │   ├── event_bus.py              # Bounded SSE pub/sub broker (world & admin topics)
│   │   ├── pack_store.py             # Immutable .phpack engine, LocalPackBackend & SigV4 S3PackBackend
│   │   ├── proxy.py                  # ProxyPort & parallel Minekube Gate ConnectRPC adapter
│   │   ├── rate_limit.py             # Bounded sliding-window rate limiter
│   │   ├── session_store.py          # Atomic lease lock, fast stat-cache & monotonic host_epoch store
│   │   ├── snapshot_store.py         # Schema v2 file_versions, pack integration, compaction & GC
│   │   ├── telemetry.py              # System CPU/RAM/disk/RSS collector (optional psutil)
│   │   ├── tunnel.py                 # Server API tunnel manager
│   │   ├── world_store.py            # Policy-enforced streaming upload/download & manifest cache
│   │   ├── ws_hub.py                 # WebSocket control hub, handoff FSM & console relay
│   │   ├── api/                      # FastAPI routers (admin, deps, distribution, session, world)
│   │   └── static/                   # Committed prebuilt Preact Admin SPA (shipped in wheels)
│   ├── client/                       # Client runtime
│   │   ├── api_client.py             # CoordinatorPort / ScalingCoordinatorPort & httpx adapter
│   │   ├── app.py                    # ClientApp lifecycle, SSE/WS/Standby/prune-world CLI wiring
│   │   ├── config.py                 # ClientSettings (HTTPS enforcement, v3/v3.1 sync/failover/standby)
│   │   ├── game_server.py            # Structured JVM launch, dual-stream drain & save flushing
│   │   ├── pruner.py                 # Strictly offline safe Anvil chunk pruner & .mca compactor
│   │   ├── snapshot.py               # Quiesced Host snapshot manager (fixed_64k, canonical NBT codec=1)
│   │   ├── standby.py                # Tier 3a warm / Tier 3b hot_paper standby manager
│   │   ├── state_machine.py          # ClientState FSM, FailoverClientContext & sync_lease gating
│   │   ├── sync.py                   # SyncEngine (O(1) skip, bounded RAM, presigned Range, static sync)
│   │   ├── tunnel.py                 # Pluggable ClientTunnelManager (cloudflared/rathole/frp)
│   │   ├── ui.py                     # Rich logger (markup-escaped) & progress sink
│   │   └── ws_control.py             # Async WS control client & asymmetric T_local watchdog
│   ├── setup/                        # Interactive Linux VPS Setup Wizard (peerhost-setup)
│   └── launcher/                     # Minimal launcher package (config, runtime, updater, main)
├── setup.sh                          # Linux VPS bootstrap wrapper (installs deps & launches wizard)
├── frontend/                         # Preact 10 + TS + Vite Admin SPA source & verify-design.mjs
├── deploy/                           # Docker Compose stack (Gate, PicoLimbo, rathole, frps, Caddy)
├── plugins/peerhost-standby/         # Paper 1.21+ Hot-Standby Java plugin & SecuritySelfTest
├── app/                              # Backward-compatible server shim, templates & storage root
├── client/                           # Backward-compatible client shim, requirements.txt & template
├── client_launcher/                  # Standalone bootstrapper, launcher.py & PyInstaller script
├── tests/                            # Unit & integration test suite (pytest + pytest-asyncio)
├── docs/adr/                         # Architecture Decision Records (0001, 0002, 0003)
├── .agents/                          # Environment spec & 23 vendored agent skills + SOURCES.md
├── .github/workflows/ci.yml          # CI: Python, Node 22 frontend, Java 21 standby self-test
├── pyproject.toml                    # PEP 621 metadata, extras, wheel artifacts & QA configs
├── .env.example                      # Complete environment variable template (blank secrets)
├── requirements.txt                  # Synced Coordinator Server dependencies
├── CHANGELOG.md                      # Release history & migration guide
├── CONTRIBUTING.md                   # Gitflow workflow & contributor guide
├── GLOSSARY.md                       # Canonical PeerHost domain glossary
└── LICENSE.md                        # MIT License
```

---

## Gitflow Workflow & Quality Gates

PeerHost follows **Gitflow** and **Conventional Commits** — see [CONTRIBUTING.md](CONTRIBUTING.md).

- **`main`**: Production releases tagged `vX.Y.Z` (never push directly).
- **`develop`**: Integration branch — all `feature/*` and `bugfix/*` pull requests target `develop`.
- **`release/*` &amp; `hotfix/*`**: Merge into `main` (tagged) and back-merge into `develop`.

Run the checks enforced by [`.github/workflows/ci.yml`](.github/workflows/ci.yml) before opening a PR:

```bash
# 1. Python quality, security & tests
ruff check src tests app/main.py client/client.py client_launcher/launcher.py client_launcher/bootstrap.py
mypy src app/main.py client/client.py client_launcher/launcher.py client_launcher/bootstrap.py
bandit -r src app/main.py client/client.py client_launcher/launcher.py client_launcher/bootstrap.py -c pyproject.toml
pytest -v

# 2. Admin frontend design, typecheck & bundle budget (Node 22)
(cd frontend && npm ci && node scripts/verify-design.mjs && npx tsc --noEmit && npx vite build --outDir /tmp/ph-admin-ci-dist --emptyOutDir && rm -rf /tmp/ph-admin-ci-dist)

# 3. Paper Standby plugin pure-JDK-21 security self-test (offline-safe, Java 21)
(
  cd plugins/peerhost-standby
  OUT="$(mktemp -d)" && trap 'rm -rf "$OUT"' EXIT
  javac --release 21 -Xlint:all -Werror -d "$OUT" \
    src/main/java/io/peerhost/standby/ControlAction.java \
    src/main/java/io/peerhost/standby/PathGuards.java \
    src/main/java/io/peerhost/standby/LocalControlServer.java \
    src/test/java/io/peerhost/standby/SecuritySelfTest.java
  java -cp "$OUT" io.peerhost.standby.SecuritySelfTest
)
```

---

## Installed Agent Skills

This repository vendors **23 AI agent skills** (21 MIT + 1 Apache-2.0 + 1 CC-BY-SA-4.0) as real copied files (zero symlinks) under [`.agents/skills/`](.agents/skills/), with pinned upstream commit SHAs and license texts tracked in [`.agents/skills/SOURCES.md`](.agents/skills/SOURCES.md):

| Skill / Suite | Count | License | Upstream Source | Purpose |
| :--- | :---: | :--- | :--- | :--- |
| **`improve-codebase-architecture`** | 1 | MIT | `mattpocock/skills` | Scan codebase for deepening opportunities and render visual HTML reports |
| **`codebase-design`** | 1 | MIT | `mattpocock/skills` | Shared vocabulary for designing deep modules, seams, and adapters |
| **`domain-modeling`** | 1 | MIT | `mattpocock/skills` | Maintain `GLOSSARY.md` and lightweight ADRs under `docs/adr/` |
| **`grilling`** | 1 | MIT | `mattpocock/skills` | Stress-test plans and architectural trade-offs |
| **`superpowers`** | 15 | MIT | `obra/superpowers` | End-to-end engineering workflow (brainstorming, planning, TDD, debugging, review, worktrees, verification) |
| **`security-audit`** | 1 | MIT | `cloudflare/security-audit-skill` | Source-first defensive security audit methodology with JSON schema validators |
| **`frontend-design`** | 1 | Apache-2.0 | `anthropics/skills` | Intentional visual design, typography, layout, and anti-template guidance (`LICENSE.txt` preserved) |
| **`differential-review`** | 1 | CC-BY-SA-4.0 | `trailofbits/skills` | Security-focused differential review with git-blame regression analysis, blast radius, and adversarial modeling (`LICENSE` preserved) |
| **`apple-design`** | 1 | MIT* | `dickwu/apple-design-skill` | Apple HIG-grounded UI/UX design review, cross-platform translation, Liquid Glass, and web build track (`LICENSE` & `NOTICE.md` preserved; `*` Apple HIG text in `references/hig/` is outside MIT) |

---

## License

This project is licensed under the [MIT License](LICENSE.md).

---

<p align="center">
  Built by <a href="https://github.com/Chouwzi"><strong>@Chouwzi</strong></a> in collaboration with <strong>Antigravity</strong>
</p>
