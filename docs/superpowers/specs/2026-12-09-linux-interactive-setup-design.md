# PeerHost Linux Interactive Setup Wizard — Design Document

**Date:** 2026-12-09
**Status:** Ready for user approval (updated after builder check)
**Selected Approach:** Approach A — Thin POSIX/Bash bootstrap (`setup.sh`) + Python interactive setup wizard (`peerhost-setup` in `src/peerhost/setup/`) + generated Docker Compose stack (`Gate + PicoLimbo + frp/rathole + Caddy`) + lightweight `.venv` Coordinator (`systemd` or `run-coordinator.sh`).

---

## 1. Intent & Why

Setting up a PeerHost v3 VPS currently requires too many manual, error-prone steps: generating five distinct cryptographic secrets, generating TLS certificates or Noise X25519 keys, rendering four config templates (`gate.yml`, `picolimbo.toml`, `frps.toml`/`rathole-server.toml`, `.env`), configuring an HTTPS reverse proxy (Caddy/Nginx), hardening firewall rules (`ufw`), setting up a `systemd` service, and manually assembling connection commands for friends' host PCs.

The user wants a single, fast, beginner-friendly **interactive setup tool on Linux** that:

1. Automatically generates all required secrets and tunnel cryptographic material.
2. Enables **zero-kick host failover** (`Minekube Gate + PicoLimbo + reverse tunnel`) by default so players do not get disconnected when the Minecraft host leaves or crashes.
3. Offers built-in **high-speed public exposure** right from the setup menu, supporting both users who own a custom domain and users who only have a raw VPS IPv4 address (plus a LAN/local fallback), without throttling world uploads or adding game latency through third-party proxies.
4. Works smoothly even when a beginner SSHes directly as `root` on a fresh VPS, keeping everything in place with a clear security warning rather than moving directories.
5. Outputs ready-to-use connection details and a cross-platform client onboarding bundle so friends (Linux, macOS, Windows) can join immediately.

---

## 2. Goals, Non-Goals, and Anti-Goals

### Goals

- **One-command entry on Linux:** Running `./setup.sh` from the repository root (or `.venv/bin/peerhost-setup` once installed) launches a guided, numbered interactive menu with sensible defaults (pressing Enter accepts the fast, secure default).
- **Bilingual terminal UX (VI/EN, zero emojis):** Clear Vietnamese default with `--lang en` (and a language prompt at startup) using plain ASCII/Unicode text with zero emoji glyphs.
- **Automatic secret & PKI generation:**
  - Automatically generate distinct cryptographic secrets via Python `secrets.token_hex`:
    - `PEERHOST_SECRET_KEY` (64 hex chars / 256-bit)
    - `PEERHOST_API_KEY` (64 hex chars / 256-bit)
    - `PEERHOST_ADMIN_KEY` (64 hex chars / 256-bit, when `/admin` is enabled — default ON)
    - `PEERHOST_VELOCITY_SECRET` (48 hex chars / 192-bit, when anti-kick + `velocity` forwarding is enabled)
    - `PEERHOST_FRPS_TOKEN` or `PEERHOST_RATHOLE_TOKEN` (64 hex chars / 256-bit, when `frp` or `rathole` is enabled)
  - All generated secrets are verified pairwise distinct and validated against `ServerSettings` before writing.
  - For **`frp`** (default): automatically generate an Ed25519 private CA and server TLS certificate using Python `cryptography` (already in `.[server]` dependencies — no external `openssl` CLI dependency required). Server certificate includes SAN entries for the chosen public DNS hostname(s) and public IPv4 address so `frpc` validates server identity strictly via `transport.tls.trustedCaFile`.
  - For **`rathole`**: automatically generate a Noise NK X25519 keypair (`X25519PrivateKey.generate()`, raw 32-byte standard base64 matching `rathole --genkey`).
- **High-speed public access (direct-to-VPS, zero middleman bottleneck):**
  - Minecraft game traffic (`25565/tcp`) always goes directly to the VPS (`Gate -> frp/rathole -> active Host PC`).
  - Coordinator HTTPS API, WebSocket control, SSE stream, and `/admin` web UI (`443/tcp` + `443/udp` HTTP/2 & HTTP/3) run through a containerized **Caddy** reverse proxy directly on the VPS (`network_mode: host`, `flush_interval -1`, unlimited stream timeouts for large world uploads).
  - Three selectable exposure modes:
    1. **Public with custom domain (`domain`)**: User enters their domain (e.g., `mc.example.com`, optional separate API hostname or shared single domain). Caddy auto-provisions Let's Encrypt TLS.
    2. **Public with VPS IP only (`ip_sslip`)**: Wizard detects public IPv4 (or accepts manual input) and derives `<a-b-c-d>.sslip.io` (direct DNS mapping to the user's own VPS IP — zero third-party data proxy, full direct VPS speed, full Let's Encrypt HTTPS for `/admin` and `peerhost-client`). Players still connect to Minecraft using either `<vps-ip>:25565` or `<a-b-c-d>.sslip.io:25565`.
    3. **Local / LAN only (`lan`)**: No Caddy, Coordinator binds HTTP directly (`0.0.0.0:8000` or `127.0.0.1:8000`), `PEERHOST_TRUSTED_PROXY_HEADERS=false`, client bundle explicitly sets `allow_insecure_http: true` with a clear trust warning.
- **Anti-kick failover enabled by default:**
  - `Gate + PicoLimbo + Tunnel` enabled by default (`--anti-kick`).
  - Auto-selects default tunnel provider based on detected VPS RAM (`/proc/meminfo`): **`frp`** when RAM > 600 MiB (fast dynamic per-epoch slots, active upstream); recommends **`rathole`** when RAM <= 600 MiB (~8 MiB RSS footprint). User can override either choice.
  - Supports choosing Minecraft server software forwarding compatibility:
    - **`velocity`** (default): Paper / Purpur / Folia / Fabric (`FabricProxy-Lite`) / NeoForge (`Proxy Compatible Forge`) — `Gate forwarding.mode: velocity`, `PicoLimbo method: MODERN`, preserves real Mojang UUIDs and skins.
    - **`vanilla`**: Unmodified Vanilla `server.jar` — `Gate forwarding.mode: none`, `PicoLimbo method: NONE` (with clear note that backend uses offline UUIDs).
- **Lightweight Coordinator runtime (`systemd` or `run-coordinator.sh`):**
  - **`systemd`** (default when systemd is active): installs hardened `/etc/systemd/system/peerhost-coordinator.service` directly running the local `.venv` (saves RAM and avoids container ABI issues).
  - **`manual`**: always generates an executable `deploy/run-coordinator.sh` sourcing `deploy/.env` (default fallback when systemd is absent, e.g., WSL/container).
- **Root-friendly in-place setup (user decision):**
  - When invoked by a non-root user (or via `sudo` with `SUDO_USER`), files and services run as that non-root user (`UID:GID`).
  - When invoked directly as `root` (no `SUDO_USER`, common on freshly provisioned VPSes), the wizard displays a short security warning and proceeds in-place without relocating the repo or refusing to run (`PEERHOST_UID=0`, `PEERHOST_GID=0`, matching container/service ownership seamlessly).
- **Optional safe UFW firewall configuration:**
  - Detects active SSH port (`$SSH_CONNECTION` or `sshd_config`, fallback `22/tcp`) and ensures SSH is explicitly allowed **before** enabling UFW.
  - Opens strictly required public ports only: `25565/tcp` (if anti-kick enabled), `80/tcp` + `443/tcp` + `443/udp` (if Caddy public mode enabled), `7000/tcp` (if `frp`) or `2333/tcp` (if `rathole`), or `8000/tcp` (only in LAN mode when bound to `0.0.0.0`).
  - Never opens internal loopback ports (`8080`, `25570`, `25600-25631`, or `8000` in public Caddy mode).
- **Cross-platform Client onboarding bundle (generated outside `world_dir`):**
  - Writes `deploy/generated/client-onboarding/` (`0700` dir) containing:
    - `host-settings.json` (`0600`), validated via `ClientSettings.model_validate(...)`, ready for friends running `peerhost-client --settings host-settings.json` on Linux, macOS, or Windows.
    - `ca.crt` (`0644`, only for `frp`) for TLS server verification on Host PCs.
    - `CONNECT_GUIDE.txt` (`0600`) with Minecraft server address, `/admin` URL, one-line Host/Standby start commands (Linux/macOS & Windows PowerShell), and out-of-band Velocity forwarding instructions.
- **Client compatibility fixes included in scope (`src/peerhost/client/`):** *(Builder-check call)*
  - Lazy-export `src/peerhost/client/__init__.py` (PEP 562 `__getattr__`) so importing `ClientSettings` on a VPS with only `.[server]` installed does not pull in client-only `watchfiles`/`rich`.
  - Resolve relative `frp_tls_trusted_ca_file` paths against `base_dir` (and verify outside `watch_dir`) in `ClientSettings` so `"./ca.crt"` works regardless of process CWD.
  - Normalize `trusted_ca_file` to POSIX forward slashes (`as_posix()`) in `render_frpc_toml` before TOML scalar validation so Windows paths (`C:\...`) render valid `frpc` TOML (`C:/...`) instead of failing validation.
- **Idempotent re-runs & diagnostics:**
  - Re-running `./setup.sh` detects existing `deploy/.env` and offers: (1) Keep existing secrets & update settings (default), (2) Rotate secrets & re-generate certs, (3) Print connection summary / regenerate onboarding bundle, or (4) Run health checks (`--check`).
  - Full `--non-interactive` + `--dry-run` CLI mode for reproducible automation and `pytest` verification.

### Non-Goals

- No new web-based setup wizard (the existing `/admin` SPA handles all post-install world, mod, plugin, player, and runtime tuning).
- No Windows/macOS VPS server installer (target host OS for the wizard is Linux VPS: Ubuntu 22.04/24.04, Debian 12+, and best-effort RHEL/Fedora/Arch via manual prerequisite prompt). Generated client onboarding instructions and `host-settings.json` support Linux, macOS, and Windows Host PCs.
- No Dockerized Coordinator build (`Dockerfile`) in the wizard *(Builder-check call)*: host `.venv` cannot be safely bind-mounted into `python:3.12-slim` across distro Python versions (3.11/3.12/3.13), and building a custom Python image wastes RAM/disk/time on 512 MB VPSes. The manual `deploy/docker-compose.yml` stays intact for advanced users.
- No Cloudflare Tunnel integration as a primary public path (violates high-speed / >100 MB upload requirement and is unsuitable for Minecraft TCP); existing `cloudflared` config support remains untouched for manual opt-in.
- No automatic downloading of Minecraft `server.jar`, Paper, or mods during VPS setup (users upload these via `/admin` right after setup).
- No mTLS client certificate provisioning on `frpc` in this milestone (current `render_frpc_toml` supports server-verified TLS via `transport.tls.trustedCaFile`; server-side `frps.toml` enforces `transport.tls.force = true` + `certFile` + `keyFile`).

### Anti-Goals

- Writing any secret (`deploy/.env`, `ca.key`, `server.key`, `host-settings.json`, `VELOCITY_SECRET`) into `app/storage/world_data/` or into any git-tracked path.
- Mounting `ca.key` into the `frps` Docker container (`ca.key` lives in `deploy/secrets/`, separate from `deploy/certs/`).
- Locking the user out of SSH when configuring UFW.
- Overwriting existing live secrets silently on re-run.
- Exposing loopback-only ports (`8080`, `25570`, `25600-25631`, or `8000` behind Caddy) on `0.0.0.0`.
- Passing secrets via CLI arguments (visible in `ps`) or logging raw secrets to journald/files.
- Using any emoji characters anywhere in terminal prompts, outputs, or generated files.

---

## 3. Approaches Considered

1. **Approach A (Selected): Thin Bash bootstrap (`setup.sh`) + Python interactive wizard (`src/peerhost/setup/`) + generated Docker Compose stack (`Gate + PicoLimbo + frp/rathole + Caddy`) + `.venv` Coordinator.**
   - *Pros:* Reuses PeerHost's existing `ServerSettings`, `ClientSettings`, `cryptography`, path/hostname validators, and atomic `0600` file writers; fully testable via `pytest` (including `--dry-run` and `--non-interactive`); preserves hardened container isolation; clean idempotent reconfiguration; zero changes that break manual `deploy/docker-compose.yml`.
   - *Trade-off:* Requires Python 3.11+ (already needed by `peerhost-server`) and Docker Compose when anti-kick or Caddy HTTPS is enabled.
2. **Approach B (Rejected): Pure Bash script (`install.sh` with `whiptail`/`dialog` + `envsubst` + `openssl`).**
   - *Trade-off:* Brittle YAML/TOML/JSON escaping across distros, hard to unit-test thoroughly, drifts out of sync with Python config validators.
3. **Approach C (Rejected): Bare-metal binary installer downloading `gate`, `picolimbo`, `frps`, `caddy` directly from GitHub Releases into `systemd` units.**
   - *Trade-off:* High maintenance burden tracking upstream release URLs/checksums across `amd64`/`arm64`, loses container `read_only` + `cap_drop: ALL` + `mem_limit` sandboxing.

---

## 4. Detailed Architecture & Component Design

### 4.1 Directory & File Layout

```text
setup.sh                                  # Thin Linux bootstrapper (checks/installs prereqs, creates .venv, execs peerhost-setup)
src/peerhost/setup/
  __init__.py                             # Public exports
  models.py                               # SetupPlan, SystemProbe, GeneratedSecrets, SetupResult, enums & validators
  probe.py                                # Read-only system/RAM/IP/Docker/systemd/UFW/existing-.env inspection
  crypto.py                               # Secret generation, Ed25519 CA+Server TLS PKI for frp, X25519 Noise keypair for rathole
  render.py                               # Pure config renderers + generated docker-compose + atomic 0600 writer + validation
  apply.py                                # Docker Compose runner, systemd installer, safe UFW applier, post-install health probe
  i18n.py                                 # Compact VI/EN message catalog (zero emojis)
  cli.py                                  # Interactive wizard + --non-interactive/--dry-run/--check CLI (`peerhost-setup`)
src/peerhost/client/
  __init__.py                             # Lazy PEP 562 exports so Server-only VPS can import ClientSettings cleanly
  config.py                               # Resolve relative `frp_tls_trusted_ca_file` against `base_dir` & outside `watch_dir`
  tunnel.py                               # Normalize Windows backslashes to POSIX slashes for `trustedCaFile` in `render_frpc_toml`
deploy/
  Caddyfile.example                       # Tracked template showing high-speed HTTP/2+3 reverse proxy config
  docker-compose.yml                      # Untouched manual deployment contract (stays backward-compatible with deploy/README.md)
tests/unit/test_setup_wizard.py           # Comprehensive unit + end-to-end dry-run/render/crypto/validation/client-compat tests
```

### 4.2 Bootstrap Script (`setup.sh`)

- Verifies `uname -s == Linux`.
- Resolves invoking ownership:
  - If run as non-root user: uses current `UID:GID` and `sudo` only for system-level steps (apt/docker install, systemd, UFW).
  - If run via `sudo` (`SUDO_USER` set and not `root`): preserves `SUDO_USER`'s `UID:GID` for repo files, `.venv`, and runtime services.
  - If run directly as `root` (`SUDO_USER` unset): prints a concise security notice and continues in-place with `UID=0`, `GID=0` (user decision).
- Checks for `python3` (`>= 3.11`), `python3-venv`, and `docker` + `docker compose` (v2 plugin).
  - On Debian/Ubuntu (`apt-get` present), prints exact install commands and asks `[Y/n]` before installing missing packages. On other distros, lists missing binaries cleanly without guessing package managers.
  - Note: Docker is only strictly required when anti-kick or Caddy public mode is selected; if absent in LAN + no-anti-kick mode, setup still works cleanly.
- Creates `.venv` if absent and installs `.venv/bin/pip install -e ".[server]"` (skips reinstall if `.venv/bin/peerhost-setup` is already present unless `--reinstall` is passed).
- Executes `exec "$REPO_ROOT/.venv/bin/peerhost-setup" "$@"`.

### 4.3 System Probing (`probe.py`)

Pure read-only inspection returning `SystemProbe`:

- `total_ram_mib`: parsed from `/proc/meminfo` (`MemTotal`). Used to default tunnel recommendation (`frp` if `> 600` MiB, `rathole` if `<= 600` MiB).
- `target_uid`, `target_gid`, `target_user`, `target_group`, `is_direct_root`: resolved from `SUDO_USER` / `os.getuid()` / `pwd` / `grp`.
- `has_docker`, `has_docker_compose`, `docker_needs_sudo`: checks `docker info` and `docker compose version`.
- `has_systemd`: checks `/run/systemd/system` directory existence and `systemctl` binary.
- `has_ufw`: checks `shutil.which("ufw")`.
- `ssh_port`: parses `$SSH_CONNECTION` (4th field = server port) -> falls back to `/etc/ssh/sshd_config` `Port` directive -> defaults to `22`.
- `existing_env_path`: checks if `deploy/.env` exists and safely parses non-comment `KEY=VALUE` pairs (never prints values).
- `detected_public_ipv4`: optional fast lookup (3-second timeout, HTTPS only to `https://api.ipify.org`, disabled when `--ip` is passed or `--no-ip-detect` / `--mode lan` / `--dry-run` is active). Never blocks or fails setup if offline; user can always type the IP manually.

### 4.4 Secrets & Tunnel PKI (`crypto.py`)

- **Secret generation (`generate_secrets`):**
  - Generates 64-char hex strings (`secrets.token_hex(32)`) for `secret_key`, `api_key`, `admin_key` (blank if `/admin` disabled), and `tunnel_token` (blank if tunnel `none`); 48-char hex string (`secrets.token_hex(24)`) for `velocity_secret` (blank if anti-kick disabled or `vanilla` forwarding).
  - When `existing` values are provided and `rotate=False`: reuses valid existing secrets (verifying min lengths, non-placeholder, and pairwise uniqueness) and generates only missing/invalid ones.
  - Enforces strict invariant: `{secret_key, api_key, admin_key}` (non-empty subset) are all pairwise distinct, matching `ServerSettings` fail-closed rules.
- **FRP Private CA & Server Certificate (`generate_frp_pki`):**
  - Uses `cryptography.hazmat.primitives.asymmetric.ed25519.Ed25519PrivateKey` + `cryptography.x509`.
  - Directory separation:
    - `deploy/secrets/ca.key` (`0600`, inside `deploy/secrets/` `0700`) — **never mounted into Docker**.
    - `deploy/certs/ca.crt` (`0644`), `deploy/certs/server.crt` (`0644`), `deploy/certs/server.key` (`0600`) — mounted read-only into `frps` at `/etc/frp/certs:ro`.
  - Server certificate `SubjectAlternativeName` includes:
    - All configured DNS names (e.g., `mc.example.com`, `<ip-dashed>.sslip.io`, `localhost`).
    - All configured IP addresses (e.g., detected/provided VPS IPv4, `127.0.0.1`).
  - Validity: CA 3650 days (`BasicConstraints(ca=True, path_length=0)`), server cert 825 days (`ExtendedKeyUsage.SERVER_AUTH`).
  - Re-run behavior: reuses existing cert/key unless `force=True` (rotation) or the configured DNS/IP SAN no longer matches the existing `server.crt` SANs.
- **Rathole Noise X25519 Keypair (`generate_rathole_keypair`):**
  - Generates `X25519PrivateKey.generate()`, extracts 32-byte raw private & public bytes (`Encoding.Raw`, `PrivateFormat.Raw` / `PublicFormat.Raw`), encodes with standard `base64.b64encode(...).decode("ascii")`.
  - Matches `rathole --genkey` output byte-for-byte (`Noise_NK_25519_ChaChaPoly_BLAKE2s`).

### 4.5 Configuration Rendering, Generated Compose & Validation (`render.py`)

All file writes create parent directories with safe permissions and write atomically via temporary file + `os.replace`, applying explicit POSIX modes via `os.open(..., 0o600)` before writing secret content so no world-readable window ever exists.

1. **`deploy/.env` (`0600`)**:
   - Contains all `PEERHOST_*` keys needed by both generated Docker Compose services and Coordinator (`systemd` / `run-coordinator.sh`):
     - `PEERHOST_SECRET_KEY`, `PEERHOST_API_KEY`, `PEERHOST_ADMIN_KEY` (empty if disabled)
     - `PEERHOST_REQUIRE_API_KEY=true`, `PEERHOST_ALLOW_ANONYMOUS_READ=false`
     - `PEERHOST_HOST`: `127.0.0.1` (when behind Caddy or localhost LAN), or `0.0.0.0` (when LAN mode exposed to local subnet)
     - `PEERHOST_PORT`: default `8000` (configurable)
     - `PEERHOST_TRUSTED_PROXY_HEADERS`: `true` in `domain`/`ip_sslip` modes (behind loopback Caddy), `false` in `lan` mode
     - `PEERHOST_TRUSTED_PROXY_IPS`: `127.0.0.1/32,::1/128`
     - `PEERHOST_PROXY_ENABLED`: `true` when anti-kick enabled, `false` otherwise
     - `PEERHOST_GATE_API_URL`: `http://127.0.0.1:8080` (when anti-kick enabled, blank otherwise)
     - `PEERHOST_TUNNEL_PROVIDER`: `frp`, `rathole`, or `none`
     - `PEERHOST_GAME_HOSTNAME`: public domain, `<a-b-c-d>.sslip.io`, or LAN IP
     - `PEERHOST_VELOCITY_SECRET`: generated hex (only when anti-kick + `velocity`)
     - `PEERHOST_FRPS_PORT=7000`, `PEERHOST_FRPS_TOKEN=...` (only when `frp`)
     - `PEERHOST_RATHOLE_PORT=2333`, `PEERHOST_RATHOLE_TOKEN=...`, `PEERHOST_RATHOLE_PRIVATE_KEY=...`, `PEERHOST_RATHOLE_PUBLIC_KEY=...` (only when `rathole`)
     - `PEERHOST_CADDY_SITE`: `<api_domain>` (only when `domain` or `ip_sslip`)
     - `PEERHOST_UID`, `PEERHOST_GID`: resolved `target_uid` / `target_gid`
2. **`deploy/docker-compose.generated.yml` (`0644`)** *(Builder-check call — leaves manual `deploy/docker-compose.yml` untouched)*:
   - Dynamically emits **only** the exact services enabled by `SetupPlan`, completely avoiding Compose `${VAR:?...}` interpolation failures on inactive profiles (`rathole`, `vanilla`, anti-kick disabled) and matching host ownership under `cap_drop: ["ALL"]`:
     - **`gate`** (emitted when anti-kick enabled): `ghcr.io/minekube/gate:latest`, `network_mode: host`, `user: "${PEERHOST_UID}:${PEERHOST_GID}"`, `read_only: true`, `cap_drop: ["ALL"]`, `no-new-privileges:true`, `mem_limit: 96m`, mounts `./gate.yml:/etc/gate/gate.yml:ro` and `./runtime/gate_cache:/var/cache/gate:rw` (pre-created by wizard with matching `target_uid:target_gid` so non-root UIDs never hit `EACCES` on a root-owned named volume). Emits `GATE_VELOCITY_SECRET` env only when `backend == "velocity"`.
     - **`picolimbo`** (emitted when anti-kick enabled): `ghcr.io/quozul/picolimbo:latest`, `network_mode: host`, `user: "${PEERHOST_UID}:${PEERHOST_GID}"`, `read_only: true`, `cap_drop: ["ALL"]`, `no-new-privileges:true`, `mem_limit: 24m`, mounts `./picolimbo.toml:/etc/picolimbo/server.toml:ro`. Emits `PEERHOST_VELOCITY_SECRET` env only when `backend == "velocity"`.
     - **`frps`** (emitted when anti-kick + `frp`): `ghcr.io/fatedier/frps:latest`, `network_mode: host`, `user: "${PEERHOST_UID}:${PEERHOST_GID}"`, `read_only: true`, `cap_drop: ["ALL"]`, `no-new-privileges:true`, `mem_limit: 64m`, mounts `./frps.toml:/etc/frp/frps.toml:ro` and `./certs:/etc/frp/certs:ro` (contains only `ca.crt`, `server.crt`, `server.key` owned by `target_uid:target_gid`; `ca.key` stays strictly in `deploy/secrets/`).
     - **`rathole`** (emitted when anti-kick + `rathole`): `rapiz1/rathole:latest`, `network_mode: host`, `user: "${PEERHOST_UID}:${PEERHOST_GID}"`, `read_only: true`, `cap_drop: ["ALL"]`, `no-new-privileges:true`, `mem_limit: 24m`, mounts `./rathole-server.toml:/etc/rathole/server.toml:ro`.
     - **`caddy`** (emitted when `domain` or `ip_sslip`): `caddy:2-alpine`, `network_mode: host`, `read_only: true`, `cap_drop: ["ALL"]`, `cap_add: ["NET_BIND_SERVICE"]`, `no-new-privileges:true`, `mem_limit: 64m`, mounts `./Caddyfile:/etc/caddy/Caddyfile:ro` (`0644`, contains zero secrets), `caddy_data:/data`, `caddy_config:/config`.
   - When neither anti-kick nor Caddy is enabled (e.g., `lan` + `--no-anti-kick`), no containers are required and `apply.py` skips Docker Compose cleanly.
3. **`deploy/gate.yml` (`0600`)** (when anti-kick enabled):
   - `config.bind: 0.0.0.0:<mc_port>` (default `25565`), `config.onlineMode: true`, `config.lite.enabled: false`.
   - `config.forwarding.mode: velocity` + rendered `velocitySecret` (for `velocity`), or `mode: none` with no `velocitySecret` (for `vanilla`).
   - `api.enabled: true`, `api.bind: 127.0.0.1:8080` (hardcoded loopback invariant).
4. **`deploy/picolimbo.toml` (`0600`)** (when anti-kick enabled):
   - `bind = "127.0.0.1:25570"` (loopback invariant).
   - `[forwarding] method = "MODERN"` + `secret = "${PEERHOST_VELOCITY_SECRET}"` (for `velocity`), or `[forwarding] method = "NONE"` with no `secret` line (for `vanilla`).
5. **`deploy/frps.toml` (`0600`)** (when `frp` selected):
   - `bindPort = <frps_port>` (default `7000`), `proxyBindAddr = "127.0.0.1"`, `allowPorts = [{ start = 25600, end = 25631 }]`.
   - `transport.tls.force = true`, `transport.tls.certFile = "/etc/frp/certs/server.crt"`, `transport.tls.keyFile = "/etc/frp/certs/server.key"`.
   - No server-side `trustedCaFile` (server-verified TLS matching `peerhost.client.tunnel.render_frpc_toml`).
6. **`deploy/rathole-server.toml` (`0600`)** (when `rathole` selected):
   - Rendered `bind_addr`, `default_token`, `local_private_key`, and all 32 loopback slots `slot-0`..`slot-31` (`127.0.0.1:25600..25631`).
7. **`deploy/Caddyfile` (`0644`)** (when `domain` or `ip_sslip` selected):
   ```caddyfile
   {
       admin off
   }

   <caddy_site> {
       encode zstd gzip
       reverse_proxy 127.0.0.1:<coordinator_port> {
           flush_interval -1
           transport http {
               read_timeout 0
               write_timeout 0
           }
       }
   }
   ```
   - Supports HTTP/2 + HTTP/3 QUIC (`443/tcp` & `443/udp`), automatic Let's Encrypt TLS, zero-buffer SSE/WS streaming (`flush_interval -1`), and unrestricted large world upload/download stream timeouts.
8. **`deploy/peerhost-coordinator.service` (`0644`)** (when `systemd` selected) and **`deploy/run-coordinator.sh` (`0750`)** (always generated):
   - `systemd` unit matches the hardened template in `deploy/README.md` (`User=<target_user>`, `Group=<target_group>`, `WorkingDirectory=<repo>`, `EnvironmentFile=<repo>/deploy/.env`, `--host <bind_host> --port <port> --no-proxy-headers --ws-max-size 65536 --limit-concurrency 256`, `NoNewPrivileges=true`, `PrivateTmp=true`, `ProtectSystem=strict`, `ReadWritePaths=<repo>/app/storage`).
   - `deploy/run-coordinator.sh` loads `deploy/.env` safely and `exec`s `.venv/bin/peerhost-server` directly.
9. **`deploy/generated/client-onboarding/` (`0700`)**:
   - `host-settings.json` (`0600`):
     - `server_url`: `https://<caddy_site>` (or `http://<lan_host>:<port>` in LAN mode)
     - `allow_insecure_http`: `false` (or `true` in LAN mode)
     - `api_key`: generated `PEERHOST_API_KEY`
     - `tunnel_provider`: `frp` / `rathole` / `none`
     - `tunnel_server_addr`: `<tunnel_host>:<tunnel_port>` (for `frp` / `rathole`)
     - `tunnel_auth_token`: generated `FRPS_TOKEN` / `RATHOLE_TOKEN`
     - `frp_tls_trusted_ca_file`: `"./ca.crt"` (for `frp`, resolved relative to `base_dir` outside `watch_dir`)
     - `rathole_remote_public_key`: generated X25519 public key (for `rathole`)
   - `ca.crt` (`0644`, copied from `deploy/certs/ca.crt` when `frp` is selected).
   - `CONNECT_GUIDE.txt` (`0600`): concise guide with Minecraft join address, `/admin` URL, Host/Standby copy-paste commands for Linux/macOS and Windows PowerShell, and Velocity forwarding snippet (`paper-global.yml` / `FabricProxy-Lite`) with warning never to place secrets inside `world_dir`.
10. **Pre-apply schema validation:**
    - Constructs `ServerSettings` from the rendered `.env` map and runs `settings.validate_runtime()`, and constructs `ClientSettings` from `host-settings.json` (with safe temporary `base_dir` outside `watch_dir`) before touching live services.

### 4.6 Client Compatibility Fixes (`src/peerhost/client/`)

Three minimal, backward-compatible fixes ensure fresh `.[server]` VPS installs and cross-platform (Windows/Linux/macOS) onboarding work reliably:

1. **`src/peerhost/client/__init__.py`:** Replace eager top-level imports of `peerhost.client.sync` (`watchfiles`) and `peerhost.client.ui` (`rich`) with PEP 562 module `__getattr__` lazy resolution, preserving the exact `__all__` public API while allowing `from peerhost.client.config import ClientSettings` under `.[server]`.
2. **`src/peerhost/client/config.py`:** In `ClientSettings._validate_url_and_resolve_paths`, when `frp_tls_trusted_ca_file` is non-empty, resolve relative paths against `base_dir` and reject any path inside `watch_dir` (matching `tunnel_config_file` security semantics).
3. **`src/peerhost/client/tunnel.py`:** In `render_frpc_toml`, normalize `trusted_ca_file` via `Path(ca_raw).as_posix()` (after checking for control chars / quotes / injection) so resolved Windows paths (`C:\Users\...\ca.crt` -> `C:/Users/.../ca.crt`) pass `_validate_frpc_scalar` and work natively in `frpc` on Windows.

### 4.7 Interactive Wizard Flow (`cli.py`)

Menu flow (pressing Enter accepts `[default]` at every step):

1. **Language selection:** `[1] Tieng Viet (mac dinh)` / `[2] English` (skipped if `--lang` flag is passed).
2. **System probe banner:** Shows OS, RAM, Docker/Compose, systemd, UFW, active user (prints short security notice if direct `root`), and existing install state. If `deploy/.env` exists, asks: `[1] Cap nhat cau hinh & giu khoa cu (mac dinh)`, `[2] Tao lai khoa bi mat moi`, `[3] Chi xem lai thong tin ket noi & goi moi`, `[4] Kiem tra trang thai he thong`.
3. **Public access mode:**
   - `[1] Ten mien rieng (HTTPS tu dong qua Caddy — toc do toi da)`
   - `[2] Chi co IP VPS, chua mua ten mien (HTTPS tu dong qua <ip>.sslip.io — toc do toi da)`
   - `[3] Noi bo / LAN (HTTP truc tiep, khong dung Caddy)`
4. **Zero-kick failover (Anti-Kick):**
   - `Bat chong vang game khi doi Host (Gate + PicoLimbo)? [Y/n]` (default: **Yes**).
   - If Yes:
     - **Tunnel provider:** `[1] frp (nhanh, nhieu epoch)` vs `[2] rathole (tiet kiem RAM cho VPS <= 512 MB)` — auto-highlights default based on detected RAM (`> 600` MiB -> `frp`, `<= 600` MiB -> `rathole`).
     - **Minecraft backend type:** `[1] Paper / Purpur / Folia / Fabric / NeoForge (giu skin & UUID — mac dinh)` vs `[2] Pure Vanilla server.jar (khong ho tro Velocity)`.
5. **Web Admin Dashboard (`/admin`):**
   - `Bat trang web quan tri /admin va tu sinh mat khau? [Y/n]` (default: **Yes**).
6. **Coordinator runtime:**
   - `[1] systemd service (khuyen nghi, nhe RAM nhat)` (default when systemd available)
   - `[2] Chay thu cong qua deploy/run-coordinator.sh` (default if systemd unavailable)
7. **Firewall (`ufw`):**
   - Only prompted if `ufw` is installed: `Tu dong mo dung cac cong can thiet bang UFW (luon giu cong SSH <port>)? [y/N]` (explicitly lists every port to be opened).
8. **Review & Confirm screen:**
   - Concise summary table: Public URL, `/admin` URL, Minecraft join address, Anti-kick stack, Tunnel + TLS/Noise mode, Coordinator runtime, Files to write, Ports to open -> `Tiep tuc cai dat? [Y/n]`.
9. **Apply & Verify (`apply.py`):**
   - Generates secrets/PKI, writes configs (`0600`), validates `ServerSettings` & `ClientSettings`.
   - Unless `--dry-run`: runs `docker compose -f deploy/docker-compose.generated.yml --env-file deploy/.env up -d --remove-orphans` (when containers are enabled), installs/restarts `systemd` unit (if selected), applies UFW rules (if approved), runs live health probes (`127.0.0.1:<port>/health` and `127.0.0.1:8080` Gate ConnectRPC).
   - Prints concise final connection summary (Minecraft address, `/admin` URL, one-time display of `PEERHOST_ADMIN_KEY`, and `deploy/generated/client-onboarding/` transfer command).

### 4.8 `.gitignore` & Packaging Updates

- `.gitignore`: add:
  ```gitignore
  deploy/Caddyfile
  deploy/docker-compose.generated.yml
  deploy/certs/
  deploy/secrets/
  deploy/runtime/
  deploy/generated/
  deploy/peerhost-coordinator.service
  deploy/run-coordinator.sh
  ```
- `pyproject.toml`: register `peerhost-setup = "peerhost.setup.cli:main"` under `[project.scripts]`.

---

## 5. Error Handling & Edge Cases

- **No `docker` group membership:** If the current non-root user cannot talk to `/var/run/docker.sock`, `apply.py` invokes `sudo docker compose ...` cleanly rather than crashing.
- **Port conflict check:** Before starting services, probes whether required public ports (`80`, `443`, `25565`, `7000`/`2333`, `8000`) are already bound by unrelated processes and warns clearly.
- **Let's Encrypt reachability note (mode 1 & 2):** Caddy needs ports `80/tcp` and `443/tcp` reachable from the internet to issue Let's Encrypt certificates. Post-install check reminds users about cloud provider security groups (AWS/Oracle/GCP firewalls outside UFW) if HTTPS is not yet ready.
- **`sslip.io` rate limits:** `sslip.io` is on the Public Suffix List (PSL), giving each `<a-b-c-d>.sslip.io` hostname its own independent Let's Encrypt quota.
- **Switching `ip_sslip` -> `domain` later:** Re-running `./setup.sh` preserves all secrets, regenerates `server.crt` with the new DNS SAN, updates `Caddyfile`, `deploy/.env`, `deploy/docker-compose.generated.yml`, and `host-settings.json`, and reloads services cleanly.
- **Atomic writes & permission safety:** Secret files use `os.open(..., 0o600)` + temp file + `os.replace`, guaranteeing no world-readable window.

---

## 6. Verification Strategy (Left to Plan / Builder)

- **Unit & Integration Tests (`tests/unit/test_setup_wizard.py`):**
  - Secret generation: lengths, pairwise distinctness, placeholder rejection, idempotent reuse vs rotation.
  - FRP Ed25519 PKI: CA/server cert chain verification, SAN checks (DNS + IPv4), `ca.key` strictly outside `certs/`, `0600` key permissions, SAN-drift regeneration trigger.
  - Rathole X25519 keypair: valid 32-byte raw base64 private/public key derivation round-trip.
  - Config & generated Compose rendering across all combinations (`domain`, `ip_sslip`, `lan`) x (`frp`, `rathole`, `none`) x (`velocity`, `vanilla`) x (`systemd`, `manual`) x (`non-root`, `direct-root`) — asserting valid YAML/TOML/JSON, `user:` matching `PEERHOST_UID:PEERHOST_GID`, loopback-only invariants (`127.0.0.1` for Gate API, PicoLimbo, frps/rathole slots), zero unexpanded `${...}` placeholders in `gate.yml`/`rathole-server.toml`, and passing both `ServerSettings.validate_runtime()` and `ClientSettings.model_validate()`.
  - Client compatibility regression tests: importing `peerhost.client.config` without `watchfiles`/`rich` present, relative `frp_tls_trusted_ca_file` resolved against `base_dir` and rejected inside `watch_dir`, and Windows backslash path normalization in `render_frpc_toml`.
  - CLI `--non-interactive --dry-run` end-to-end execution + interactive scripted `stdin` test + zero-emoji scan across `src/peerhost/setup/` and `setup.sh` + `bash -n setup.sh`.
  - Security & lint gates: `ruff`, `mypy`, `bandit`, and verification that zero secret files are created under `app/storage/world_data/`.
- **Details left to the builder:**
  - Exact interactive menu formatting/prompt helpers (zero extra dependencies beyond `.[server]`).
  - Exact `setup.sh` distro package helper structure for Ubuntu/Debian vs fallback instructions.
  - Exact unit test fixtures and mocking helpers for `subprocess.run` and HTTP IP detection.
