<h1 align="center">PeerHost</h1>

<p align="center">
  <strong>Hybrid P2P &amp; Distributed Cloud Infrastructure for Decentralized Game Server Hosting</strong>
</p>

<p align="center">
  <a href="README.md"><strong>English</strong></a> &nbsp;|&nbsp; <a href="README.vi.md"><strong>Tiếng Việt</strong></a>
</p>

<p align="center">
  <a href="https://github.com/Chouwzi/PeerHost/releases/latest"><img src="https://img.shields.io/badge/version-2.0.0-blue?style=flat-square" alt="Version" /></a>
  <img src="https://img.shields.io/badge/python-3.11+-3776AB?style=flat-square&logo=python&logoColor=white" alt="Python 3.11+" />
  <img src="https://img.shields.io/badge/framework-FastAPI-009688?style=flat-square&logo=fastapi&logoColor=white" alt="FastAPI" />
  <img src="https://img.shields.io/badge/tunnels-Cloudflare-F38020?style=flat-square&logo=cloudflare&logoColor=white" alt="Cloudflare Tunnels" />
  <img src="https://img.shields.io/badge/platform-Windows%20%7C%20Linux-0078D4?style=flat-square" alt="Platform" />
  <a href=".github/workflows/ci.yml"><img src="https://img.shields.io/badge/CI-ruff%20%7C%20mypy%20%7C%20bandit%20%7C%20pytest-2EA44F?style=flat-square" alt="CI Checks" /></a>
  <a href="LICENSE.md"><img src="https://img.shields.io/badge/license-MIT-red?style=flat-square" alt="License: MIT" /></a>
</p>

---

## Overview

**PeerHost** is a distributed, hybrid peer-to-peer (P2P) hosting infrastructure engineered to eliminate the high cost of dedicated 24/7 game servers. By decoupling session coordination from heavy game server execution, PeerHost allows any authorized player in a community to dynamically claim the **Host** role, synchronize **World** state in real time, and route player traffic securely via **Cloudflare Tunnels** without port forwarding or public IP exposure.

Core domain terminology is maintained in [GLOSSARY.md](GLOSSARY.md), architectural decisions are recorded in [`docs/adr/`](docs/adr/0001-src-deep-module-architecture.md), and release history (including the `v1.0.0` → `v2.0.0` migration guide) is tracked in [CHANGELOG.md](CHANGELOG.md).

---

## System Requirements

Hardware and runtime requirements are determined by PeerHost's architecture, which separates the lightweight FastAPI **Coordinator Server** from the Java-based Minecraft server process.

### 1. Central Coordinator Server (VPS / Cloud Node)

The coordinator server handles session lease locks, REST API routes, and streaming world delta backups. It does **not** execute game logic or render chunks, making low-cost cloud instances sufficient.

| Hardware Component | Minimum Requirement | Recommended Specification |
| :--- | :--- | :--- |
| **CPU Architecture** | 1 vCPU (x86_64 / ARM64) | 2 vCPUs |
| **System Memory (RAM)** | 512 MB | 1 GB to 2 GB |
| **Storage Capacity** | 5 GB (SSD) | 20 GB+ (SSD, depending on world size) |
| **Network Upload/Download** | 20 Mbps bandwidth | 100 Mbps+ unmetered |
| **Operating System** | Linux (Ubuntu 22.04 LTS / Debian 12) or Windows | Linux (Ubuntu 22.04 LTS / 24.04 LTS) |
| **Runtime Environment** | Python 3.11+ | Python 3.12 with `uvicorn[standard]`, `FastAPI` &amp; `PyJWT` |

---

### 2. Client Host Player (Game Server Execution Node)

When a player claims the active host role, their local machine runs the Minecraft server engine (`server.jar`), the `cloudflared` TCP tunnel daemon, and the PeerHost sync engine.

| Hardware Component | Minimum Requirement | Recommended Specification |
| :--- | :--- | :--- |
| **Processor (CPU)** | Quad-Core 3.0 GHz (e.g., Intel i5 8th Gen / Ryzen 5 2600) | Hexa-Core 3.5 GHz+ (e.g., Intel i5 12th Gen / Ryzen 5 5600X) |
| **System Memory (RAM)** | **8 GB RAM** (4 GB allocated to Java heap `-Xmx4G`) | **16 GB RAM** (8 GB allocated to Java heap `-Xmx8G`) |
| **Java Runtime Engine** | **JDK 17** (Required for Minecraft 1.20+) | **JDK 21 LTS** |
| **Storage Media** | 10 GB High-Speed NVMe / SSD | 30 GB+ High-Speed NVMe |
| **Network Upload Speed** | **10 Mbps** Upload (For 2–4 connected players) | **50 Mbps+** Upload (For 8+ connected players) |
| **Operating System** | Windows 10/11 64-bit or Linux | Windows 11 64-bit or Ubuntu Linux |

> **Note on Memory Allocation**: Java heap memory is configured safely via structured settings (`jvm_min_memory`, `jvm_max_memory`, `server_jar`) rather than arbitrary shell strings (legacy `start_command` is disabled by default unless explicitly opted in). Ensure the host machine has sufficient physical RAM for both the Java heap and the operating system.

---

## Architecture

```mermaid
sequenceDiagram
    autonumber
    actor Player as Participant (Client)
    actor Host as Active Host
    participant Coord as Coordinator Server (FastAPI)
    participant CF as Cloudflare Tunnel

    Player->>Coord: GET /world/session (X-API-Key)
    alt No Active Host
        Host->>Coord: POST /world/session (X-API-Key) — Claim Lease Lock
        Coord-->>Host: Signed HS256 JWT + Heartbeat / Lock Timing
        Host->>Coord: GET /world/manifest & Stream Changed Files (SHA-256 verified)
        Host->>Host: Launch Local Minecraft Server & Scoped Cloudflare Tunnel
        Host->>Coord: POST /world/session/heartbeat (Bearer JWT)
    end
    Player->>CF: Connect via local TCP listener (127.0.0.1:2812)
    CF->>Host: Route TCP traffic to local Minecraft server
    Host->>Coord: POST /world/files/{path} (Bearer JWT + X-File-Hash)
```

### Key Runtime & Stack Highlights

- **Single `src/peerhost` package (`pyproject.toml`, `hatchling`)** organized around deep modules (`shared`, `server`, `client`, `launcher`) with zero import-time side effects and full static typing.
- **Authentication & JWT (`PyJWT`)**: Replaces unmaintained `python-jose` with `PyJWT` (pinned `HS256`, standard `exp` / `iat` / `jti` claims). Active tokens are persisted only as SHA-256 digests (`0o600`), never as plaintext JWTs.
- **Unified HTTP stack (`httpx`)**: Replaces the legacy `requests` + `aiohttp` split in the client with a single pooled async `httpx.AsyncClient` behind the `CoordinatorPort` seam (shared with in-process FastAPI testing). Standalone `bootstrap.py` / `launcher.py` keep minimal `requests` compatibility for PyInstaller distribution.
- **Trimmed footprint**: Unused legacy `sqlmodel`, `python_nbt`, `python-multipart`, and dead `worlds` / `file_index` modules have been removed.
- **Backward-compatible shims**: `app/main.py` (`uvicorn app.main:app`) and `client/client.py` (`python client/client.py`) remain working thin shims delegating into `src/peerhost`.

---

## Feature Comparison

| Capability | Traditional VPS | Pure P2P (Hamachi/VPN) | PeerHost |
| :--- | :--- | :--- | :--- |
| **Coordinator Cost** | High ($15–$50/mo) | Free | Ultra Low-spec VPS ($3/mo) |
| **Server Execution** | Always-on VPS RAM/CPU | Host PC | Host PC (Shared Duty) |
| **24/7 Availability** | Always Online | Requires Host Online | Dynamic (Any authorized peer can Host) |
| **World Persistence** | Centralized | Host-dependent | Automatic SHA-256 Verified Cloud Sync |
| **Port Forwarding** | Mandatory | Requires VPN App | None (Cloudflare Tunnel) |
| **DDoS Protection** | Paid Extra | None | Built-in Cloudflare Protection |

---

## Quick Start & Installation

Requires **Python 3.11+** (CI targets **Python 3.12**). Create an isolated virtual environment first:

```bash
git clone https://github.com/Chouwzi/PeerHost.git
cd PeerHost
python3 -m venv .venv
source .venv/bin/activate  # Windows PowerShell: .venv\Scripts\Activate.ps1
```

Install the package extras for your role via `pip` or `uv`:

```bash
# Coordinator Server only
pip install -e ".[server]"

# Client only
pip install -e ".[client]"

# Launcher only
pip install -e ".[launcher]"

# Full stack (server + client + launcher)
pip install -e ".[all]"

# Full stack + dev/QA tools (pytest, ruff, mypy, bandit)
pip install -e ".[dev]"
# Or faster with uv:
uv pip install -e ".[dev]"
```

*(Synced flat dependency files `requirements.txt` and `client/requirements.txt` are also provided for minimal container or client bundle installs.)*

### Console Scripts & Preserved Shims

| Role | Installed Console Script | Preserved Compatibility Shim |
| :--- | :--- | :--- |
| **Coordinator Server** | `peerhost-server` | `uvicorn app.main:app --host 0.0.0.0 --port 8000` |
| **Client** | `peerhost-client` | `python client/client.py` |
| **Launcher** | `peerhost-launcher` | `python client_launcher/launcher.py` |

### End-User Release (Windows Players)

1. Download `PeerHost.exe` from the latest **[GitHub Releases](https://github.com/Chouwzi/PeerHost/releases/latest)**.
2. Place `PeerHost.exe` in a dedicated local folder and configure `PEERHOST_SERVER_URL` (e.g., `https://your-peerhost-server.example.com`) and `PEERHOST_API_KEY` (via environment or `launcher.json`).
3. Launch `PeerHost.exe` and enter your player username (`host_id`).
4. Wait for automatic SHA-256 verified world synchronization.
5. Launch Minecraft and connect to `127.0.0.1:2812`.

---

## Coordinator Server Setup (For Admins)

### 1. Copy Templates & Generate Secrets

Runtime files (`.env`, `app/settings.json`, `client/settings.json`, `app/storage/meta/session.json`) are **gitignored**. Start from the committed templates:

```bash
cp .env.example .env
cp app/settings.example.json app/settings.json
cp client/settings.example.json client/settings.json
```

Generate cryptographically strong values for `PEERHOST_SECRET_KEY` (minimum **32 characters**) and `PEERHOST_API_KEY` (minimum **24 characters**); the server fails fast on startup if either is missing, too short, or matches a placeholder value (whenever `PEERHOST_REQUIRE_API_KEY=true` or `PEERHOST_API_KEY` is non-empty):

```bash
openssl rand -hex 32
openssl rand -hex 32
```

Populate `.env`:

```dotenv
PEERHOST_SECRET_KEY=<output-of-first-openssl-rand-hex-32>
PEERHOST_API_KEY=<output-of-second-openssl-rand-hex-32>
PEERHOST_ALGORITHM=HS256
PEERHOST_SERVER_URL=https://your-peerhost-server.example.com
PEERHOST_GAME_HOSTNAME=mc.example.com
PEERHOST_GAME_LOCAL_PORT=2812
PEERHOST_JAVA_VERSION=21
```

`app/settings.example.json` keeps `"secret_key": ""` intentionally — always supply secrets via environment variables or `.env`, never commit them to git.

> [!CAUTION]
> **Security Notice — Rotate Previously Deployed Secrets:** Historical commit `f3adfc0` recorded a signed session JWT in `app/storage/meta/session.json` prior to standard JWT `exp` claim enforcement. If you previously deployed a Coordinator Server using an older `secret_key`, **rotate `PEERHOST_SECRET_KEY` immediately**.

### 2. Configure Client (`client/settings.json` or `.env`)

```json
{
  "server_url": "https://your-peerhost-server.example.com",
  "host_id": "",
  "watch_dir": "./world",
  "debug": false
}
```

- `server_url` enforces **`https://`** by default (`http://localhost`, `http://127.0.0.1`, and `http://[::1]` are permitted for local development).
- Set `PEERHOST_API_KEY` on clients and launchers; requests authenticate using the `X-API-Key` header (and active host mutations additionally send `Authorization: Bearer <jwt>`).

### 3. Setup Cloudflare Tunnels (Hardened Credential Isolation)

PeerHost uses two distinct Cloudflare Tunnels:
- **API Tunnel (HTTP)**: Exposes the FastAPI Coordinator Server endpoint.
- **Game Tunnel (TCP)**: Routes raw Minecraft TCP traffic to the active **Host**.

Download `cloudflared` for your OS from [Cloudflare Releases](https://github.com/cloudflare/cloudflared/releases).

**Client `cloudflared` resolution priority** (symlinks are rejected; optionally pin a 64-hex SHA-256 digest via `PEERHOST_CLOUDFLARED_SHA256`):
1. Explicit `cloudflared_path` override (constructor argument)
2. Local `runtime_dir` (`PEERHOST_RUNTIME_DIR`, default `./runtime`)
3. System `PATH` (binaries inside `world_dir` are ignored unless opted in)
4. World-synced `world_dir/cloudflared-tunnel/` — **disabled by default** (`PEERHOST_ALLOW_WORLD_CLOUDFLARED=false`, including POSIX `chmod +x` gating)

> [!IMPORTANT]
> **Do NOT place `cert.pem`, `config.yaml`, `*.key`, `*.p12`/`*.pfx`/`*.jks`, `.env*`, or `<tunnel-uuid>.json` inside `app/storage/world_data/`.**
> The server's `SyncPolicy` blocks host credential files from manifests and downloads so anonymous callers and **Participants** can never retrieve tunnel credentials.
> - **Active Hosts**: Provision a narrow-scoped per-tunnel token and supply it only to authorized Hosts via **`PEERHOST_TUNNEL_TOKEN`** (passed to `cloudflared` via environment variable, never leaked in process args) or store a local tunnel config **outside** `world_dir`.
> - **Participants**: Only need the `cloudflared` binary to run a local TCP access listener — no origin certificate or host credentials required.
> - **API Tunnel (Server)**: Keep server tunnel credentials exclusively in `app/storage/server_tunnel/` (gitignored and outside `world_data`).

```bash
# Example: create & route tunnels outside world_data
cloudflared tunnel login
cloudflared tunnel create peerhost-api
cloudflared tunnel route dns peerhost-api your-peerhost-server.example.com

cloudflared tunnel create peerhost-game
cloudflared tunnel route dns peerhost-game mc.example.com
# Obtain a scoped run token for authorized Host machines:
cloudflared tunnel token peerhost-game
```

### 4. Launch Coordinator Server & Verify Health

```bash
# Console script (recommended)
peerhost-server

# Or preserved uvicorn shim
uvicorn app.main:app --host 0.0.0.0 --port 8000
```

Verify the anonymous health probe:

```bash
curl -fsS http://127.0.0.1:8000/health
# {"status":"ok"}
```

### HTTP API Overview

| Method &amp; Path | Auth | Purpose |
| :--- | :--- | :--- |
| `GET /health` | None | Anonymous health check probe (`{"status": "ok"}`) |
| `POST /world/session` | `X-API-Key` | Claim exclusive hosting **Lease Lock** and mint HS256 JWT |
| `POST /world/session/heartbeat` | `Bearer <jwt>` | Renew active **Session** lease lock |
| `GET /world/session` | `X-API-Key` or `Bearer` | Query active lock status (clears expired lock safely) |
| `DELETE /world/session` | `Bearer <jwt>` | Release active hosting **Session** |
| `POST /world/files/{path}` | `Bearer <jwt>` + `X-File-Hash` | Streamed upload with size cap, policy check &amp; SHA-256 verification |
| `GET /world/files/{path}` | `X-API-Key` or `Bearer` | Streamed download (traversal &amp; credential paths blocked) |
| `GET /world/config` | `X-API-Key` or `Bearer` | Fetch **Sync Policy**, tunnel &amp; runtime configuration |
| `GET /world/manifest` | `X-API-Key` or `Bearer` | Fetch cached **World** file manifest (`path`, `hash`, `size`) |
| `GET /client/manifest` | `X-API-Key` or `Bearer` | Fetch **Client Distribution** manifest (`peerhost/` + `client.py` + `requirements.txt`) |
| `GET /client/files/{path}` | `X-API-Key` or `Bearer` | Stream allowed client distribution file |
| `GET /launcher/source` | `X-API-Key` or `Bearer` | Fetch standalone `client_launcher/launcher.py` source |

---

## Configuration Reference

Environment variables use the `PEERHOST_` prefix and override JSON template defaults. See [`.env.example`](.env.example), [`app/settings.example.json`](app/settings.example.json), and [`client/settings.example.json`](client/settings.example.json).

| Variable / Key | Scope | Description | Example / Default |
| :--- | :--- | :--- | :--- |
| `PEERHOST_SECRET_KEY` | Server | **Required.** JWT HS256 signing secret (min 32 chars; fail-fast if empty/placeholder). | `openssl rand -hex 32` |
| `PEERHOST_API_KEY` | Server / Client / Launcher | Shared API key sent in `X-API-Key` (required on server by default; min **24 chars** + placeholder rejection). | `openssl rand -hex 32` |
| `PEERHOST_ALGORITHM` (`algorithm`) | Server | JWT signing algorithm (pinned to `HS256`). | `HS256` |
| `heartbeat_interval` | Server | Active host heartbeat interval (seconds). | `2` (template) / `10` (model default) |
| `lock_timeout` | Server | Session lease lock expiration window (seconds; must exceed `heartbeat_interval`). | `7` (template) / `60` (model default) |
| `mirror_sync` | Server | Mirror cloud world state (prune stale local files outside `user_safe`). | `true` (template) / `false` (model default) |
| `PEERHOST_MAX_UPLOAD_BYTES` | Server | Maximum single-file streaming upload size (bytes; HTTP 413 if exceeded). | `536870912` (512 MiB) |
| `PEERHOST_MAX_CONCURRENT_CONNECTIONS` | Server | Maximum concurrent HTTP connections passed to Uvicorn (`limit_concurrency`). | `256` |
| `PEERHOST_MAX_CONCURRENT_UPLOADS` | Server | Semaphore cap on simultaneous in-flight file upload streams. | `16` |
| `PEERHOST_UPLOAD_CHUNK_TIMEOUT_SECONDS` | Server | Per-chunk idle timeout for streaming uploads (seconds; HTTP 408 on stall). | `60.0` |
| `PEERHOST_MAX_WORLD_BYTES` | Server | Optional aggregate world storage quota in bytes (HTTP 507 when exceeded). | Unset (unlimited) |
| `PEERHOST_MAX_WORLD_FILES` | Server | Optional aggregate world file-count quota (HTTP 507 when exceeded). | Unset (unlimited) |
| `PEERHOST_TRUSTED_PROXY_IPS` | Server | Comma-separated or JSON list of trusted proxy IPs/CIDRs allowed to supply `X-Forwarded-For` when `PEERHOST_TRUSTED_PROXY_HEADERS=true`. | `127.0.0.1,::1` |
| `PEERHOST_TRUST_CF_CONNECTING_IP` | Server | Opt-in trust for `CF-Connecting-IP` headers arriving from a trusted proxy. | `false` |
| `jvm_min_memory` / `jvm_max_memory` / `server_jar` | Server | Structured Java memory &amp; jar settings validated against safe patterns (`--disable-@files` applied). | `4G` / `4G` / `server.jar` |
| `tunnel_name` | Server | Validated Cloudflare tunnel name (flags / leading `-` rejected). | `PeerHost` |
| `game_hostname` | Server | Public hostname for Minecraft connection routing. | `mc.example.com` |
| `game_local_port` | Server | Client local loopback port (`1–65535`) for Minecraft TCP access. | `2812` |
| `java_version` | Server | Allowlisted Adoptium JDK major version (`17` or `21`). | `21` |
| `PEERHOST_SERVER_URL` (`server_url`) | Client / Launcher | Base HTTPS URL of the Coordinator Server (no trailing slash). | `https://your-peerhost-server.example.com` |
| `PEERHOST_HOST_ID` (`host_id`) | Client | Safe peer identifier (`[A-Za-z0-9._-]`). | `""` (prompt / hostname) |
| `PEERHOST_WATCH_DIR` (`watch_dir`) | Client | Local world directory synchronized with the server. | `./world` |
| `PEERHOST_ALLOW_WORLD_CLOUDFLARED` | Client | Opt-in allowance to execute (and `chmod +x`) a `cloudflared` binary synced under `watch_dir/cloudflared-tunnel/`. | `false` |
| `PEERHOST_CLOUDFLARED_SHA256` | Client | Optional 64-hex SHA-256 digest verified before spawning `cloudflared`. | `""` (unset) |
| `PEERHOST_MAX_DOWNLOAD_BYTES` | Client | Maximum single-file mid-stream download size cap (bytes). | `536870912` (512 MiB) |
| `PEERHOST_MAX_MANIFEST_ENTRIES` | Client | Maximum number of file entries accepted in a world manifest. | `100000` |
| `PEERHOST_MAX_MANIFEST_BYTES` | Client | Maximum JSON payload size accepted for a world manifest (bytes). | `16777216` (16 MiB) |
| `PEERHOST_TUNNEL_TOKEN` | Client (Host only) | Scoped Cloudflare tunnel run token for authorized Hosts. | `""` (unset) |
| `PEERHOST_DEBUG` (`debug`) | Client | Enable verbose debug logging (never logs raw tokens). | `false` |

---

## Project Structure

```text
PeerHost/
├── src/
│   └── peerhost/
│       ├── __init__.py               # Package metadata (__version__)
│       ├── shared/                   # Reusable cross-cutting deep modules
│       │   ├── paths.py              # Safe path resolution, OS exe names, identifier validators
│       │   ├── files.py              # Streaming SHA-256, StatCache, atomic writes, safe zip extract
│       │   ├── policy.py             # Case-folded SyncPolicy & segment-based DistributionPolicy
│       │   ├── protocol.py           # Route/header constants & Pydantic v2 wire schemas
│       │   └── process.py            # Process-tree termination, stream draining, ProcessTracker
│       ├── server/                   # Coordinator Server implementation
│       │   ├── config.py             # ServerSettings (BaseSettings, fail-fast secret/API key checks)
│       │   ├── auth.py               # PyJWT TokenService (exp/iat/jti, SHA-256 token digests)
│       │   ├── session_store.py      # Atomic lease-lock store (asyncio.Lock + fcntl.flock)
│       │   ├── world_store.py        # Policy-enforced streaming upload/download & StatCache manifest
│       │   ├── distribution.py       # ClientDistributionStore (manifest + serving share one policy)
│       │   ├── tunnel.py             # ApiTunnelManager
│       │   ├── rate_limit.py         # Bounded in-memory sliding-window rate limiter
│       │   ├── app.py                # create_app() factory, managed lifespan, peerhost-server CLI
│       │   └── api/                  # Thin FastAPI routers (deps, session, world, distribution)
│       ├── client/                   # Client implementation
│       │   ├── config.py             # ClientSettings (HTTPS enforcement, timeouts)
│       │   ├── api_client.py         # CoordinatorPort seam & pooled HttpxCoordinatorAdapter
│       │   ├── sync.py               # SyncEngine, ProgressSink seam, StatCache, verified downloads
│       │   ├── game_server.py        # Safe structured JVM launch & dual-stream draining
│       │   ├── tunnel.py             # ClientTunnelManager (scoped token / participant TCP access)
│       │   ├── state_machine.py      # ClientState FSM, ERROR backoff, clean hosting teardown
│       │   ├── ui.py                 # Rich logger (markup-escaped) & RichProgressSink
│       │   └── app.py                # ClientApp lifecycle & peerhost-client CLI
│       └── launcher/                 # Launcher package (peerhost-launcher CLI)
│           ├── config.py             # LauncherConfig (env + optional launcher.json)
│           ├── runtime.py            # Python embed & Adoptium JDK installer (SHA-256 + safe zip)
│           ├── updater.py            # ClientUpdater (SHA-256 verification before atomic replace)
│           └── main.py               # Launcher CLI entrypoint
├── app/                              # Backward-compatible server shim & templates
│   ├── main.py                       # Thin shim exposing create_app() for `uvicorn app.main:app`
│   ├── settings.example.json         # Server config template (app/settings.json gitignored)
│   └── storage/                      # Runtime storage roots (.gitkeep tracked; data gitignored)
├── client/                           # Backward-compatible client shim & templates
│   ├── client.py                     # Thin shim delegating to peerhost.client.app.main()
│   ├── requirements.txt              # Synced client runtime dependencies
│   └── settings.example.json         # Client config template (client/settings.json gitignored)
├── client_launcher/                  # Standalone bootstrapper & PyInstaller build script
│   ├── bootstrap.py                  # Standalone entry executable source
│   ├── launcher.py                   # Self-contained launcher served via GET /launcher/source
│   └── build_peerhost.cmd            # Windows PyInstaller build script
├── tests/                            # Unit & integration test suite (pytest + pytest-asyncio)
├── docs/
│   └── adr/
│       └── 0001-src-deep-module-architecture.md
├── .agents/
│   └── skills/                       # 20 vendored MIT agent skills + SOURCES.md
├── .github/
│   ├── workflows/ci.yml              # CI: ruff, mypy, bandit, pytest (Python 3.12)
│   └── PULL_REQUEST_TEMPLATE.md      # Gitflow & security PR checklist
├── pyproject.toml                    # PEP 621 metadata, extras, scripts, tool configs
├── .env.example                      # Environment variable template (no real secrets)
├── requirements.txt                  # Synced server runtime dependencies
├── CHANGELOG.md                      # Release history & v1.0.0 → v2.0.0 migration guide
├── CONTRIBUTING.md                   # Gitflow workflow & contributor guide
├── GLOSSARY.md                       # Canonical PeerHost domain glossary
└── LICENSE.md                        # MIT License
```

---

## Gitflow Workflow & Quality Gates

PeerHost follows **Gitflow** and **Conventional Commits** — see [CONTRIBUTING.md](CONTRIBUTING.md) for the complete contributor guide.

- **`main`**: Production releases tagged `vX.Y.Z` (never push directly).
- **`develop`**: Integration branch — **all `feature/*` and `bugfix/*` pull requests target `develop`**.
- **`release/*` &amp; `hotfix/*`**: Merge into `main` (tagged) **and** back-merge into `develop`.
- **`support/*`**: Reserved for long-lived maintenance branches if needed.

Run the same checks enforced by [`.github/workflows/ci.yml`](.github/workflows/ci.yml) before opening a PR:

```bash
ruff check src tests app/main.py client/client.py client_launcher/launcher.py client_launcher/bootstrap.py
mypy src app/main.py client/client.py client_launcher/launcher.py client_launcher/bootstrap.py
bandit -r src app/main.py client/client.py client_launcher/launcher.py client_launcher/bootstrap.py -c pyproject.toml
pytest -v
```

---

## Installed Agent Skills

This repository vendors **20 MIT-licensed AI agent skills** as real copied files (zero symlinks) under [`.agents/skills/`](.agents/skills/), with pinned upstream commit SHAs and full verbatim MIT licenses documented in [`.agents/skills/SOURCES.md`](.agents/skills/SOURCES.md):

| Skill / Suite | Count | Upstream Source | Purpose |
| :--- | :---: | :--- | :--- |
| **`improve-codebase-architecture`** | 1 | `mattpocock/skills` | Scan codebase for deepening opportunities and render visual HTML reports |
| **`codebase-design`** | 1 | `mattpocock/skills` | Shared vocabulary for designing deep modules, seams, and adapters |
| **`domain-modeling`** | 1 | `mattpocock/skills` | Maintain `GLOSSARY.md` and lightweight ADRs under `docs/adr/` |
| **`grilling`** | 1 | `mattpocock/skills` | Stress-test plans and architectural trade-offs |
| **`superpowers`** | 15 | `obra/superpowers` | End-to-end engineering workflow (brainstorming, planning, TDD, debugging, review, worktrees, verification) |
| **`security-audit`** | 1 | `cloudflare/security-audit-skill` | Source-first defensive security audit methodology with JSON schema validators |

---

## License

This project is licensed under the [MIT License](LICENSE.md).

---

<p align="center">
  Crafted with ❤️ by <a href="https://github.com/Chouwzi"><strong>@Chouwzi</strong></a> in collaboration with <strong>Antigravity</strong>
</p>
