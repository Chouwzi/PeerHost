# PeerHost v3 VPS Deployment Guide

> **Fast Automated Setup:** For most Linux VPS deployments, run `./setup.sh` from the repository root instead of following the manual steps below. The interactive wizard auto-generates all secrets and TLS/Noise keys, writes `deploy/docker-compose.generated.yml` (leaving the manual `deploy/docker-compose.yml` untouched), configures direct HTTPS via Caddy (`domain` or IP-only `<ip>.sslip.io`), optionally configures `systemd` and `ufw`, and creates `deploy/generated/client-onboarding/` for Host PCs.

This stack eliminates client-side `cloudflared access tcp` completely. Players connect directly from stock Minecraft Java Edition to `your-domain.example.com:25565`. During graceful `/handoff` or sudden host power loss, active players remain connected inside **PicoLimbo** instead of being kicked to the title screen, and return automatically once the standby host is ready.

## Architecture & RAM Budget (512 MB - 1 GB VPS)

| Component | Role | Bind Address | Typical RSS | Compose `mem_limit` |
| --- | --- | --- | --- | --- |
| `minekube/gate` (`v0.84.17`) | Full Minecraft Java proxy (`onlineMode: true` by default; supports up to MC `26.4`) + ConnectRPC API | `0.0.0.0:25565` (public), `127.0.0.1:8080` (internal ONLY) | ~25-60 MB (`GOMEMLIMIT=104MiB`) | `128m` |
| `Quozul/PicoLimbo` (`v1.16.1-mc26.4.1`) | Rust void fallback lobby | `127.0.0.1:25570` (internal ONLY) | ~1-2 MB (<11 MB @ 1k players) | `24m` |
| `rathole` (`v0.5.0`, *profile `rathole`*) | Noise-encrypted reverse tunnel (recommended for 512 MB VPS) | `0.0.0.0:2333` (public), `127.0.0.1:25600-25631` (internal ONLY) | ~8 MB | `24m` |
| `frps` (`v0.72.1`, *profile `frp`*) | TLS reverse tunnel with dynamic per-epoch ports | `0.0.0.0:7000` (public), `127.0.0.1:25600-25631` (internal ONLY) | ~15-25 MB (`GOMEMLIMIT=48MiB`) | `64m` |
| PeerHost Coordinator | FastAPI + SQLite WAL sync, WS heartbeat, election, Admin UI | `127.0.0.1:8000` (behind Caddy/Nginx HTTPS) | ~60-200 MB (`MemoryHigh=384M`, `MemoryMax=512M`) | `512m` (optional container) |

- **Total typical RSS (`rathole` + Gate + PicoLimbo + Coordinator):** ~95-170 MB (comfortable on a 512 MB VPS with swap headroom).
- **Why `network_mode: host`?** Gate's ConnectRPC API (`127.0.0.1:8080`), PicoLimbo (`127.0.0.1:25570`), and forwarded backend slots (`127.0.0.1:25600-25631`) must share the Linux host loopback interface (`lo`). This keeps every internal control and backend socket unreachable from outside the VPS, prevents Docker bridge `iptables` rules from bypassing `ufw`, and satisfies the Coordinator's strict loopback-only `RegisterServer` validator.

## Prerequisites

- Ubuntu 24.04 / Debian 12 Linux VPS (512 MB-1 GB RAM, 1 vCPU).
- Docker Engine + Docker Compose v2 (`docker compose`).
- `gettext-base` (`envsubst`) and `openssl` (`sudo apt-get install -y gettext-base openssl`).
- A TLS reverse proxy (Caddy or Nginx) terminating HTTPS (`443/tcp`) to `127.0.0.1:8000` for the PeerHost Coordinator API & WebSocket control channel.

## 1. Generate Secrets

Run on the VPS inside `deploy/`. **Never commit `.env`, rendered configs, Noise keys, or Velocity secrets to git.**

```bash
# 1. Velocity modern forwarding secret (shared between Gate, PicoLimbo, and Host Paper/Fabric/Forge)
openssl rand -hex 24

# 2. PeerHost Coordinator JWT signing key (>= 32 chars) and shared peer API key (>= 24 chars)
openssl rand -hex 32
openssl rand -hex 32

# 3. Optional: Admin Web Dashboard key (>= 24 chars; MUST differ from SECRET_KEY and API_KEY)
openssl rand -hex 32

# 4a. If using rathole: shared token + Noise X25519 keypair
openssl rand -hex 32
docker run --rm rapiz1/rathole:v0.5.0 --genkey

# 4b. If using frps: shared auth token
openssl rand -hex 32
```

Create `deploy/.env` with strict permissions (`chmod 600 deploy/.env`):

```dotenv
PEERHOST_VELOCITY_SECRET=<generated-velocity-secret>
PEERHOST_SECRET_KEY=<generated-jwt-secret>
PEERHOST_API_KEY=<generated-api-key>
# Optional — leave empty to keep /admin disabled (HTTP 404):
PEERHOST_ADMIN_KEY=
PEERHOST_GAME_HOSTNAME=mc.example.com
# Gate authentication mode (default: true; set false via `./setup.sh --no-online-mode` for trusted LAN/VPN offline launchers)
PEERHOST_GATE_ONLINE_MODE=true
# Gate per-IP connection/login quota profile: auto (strict public, relaxed LAN), strict, or lan
PEERHOST_GATE_QUOTA_PROFILE=auto

# Choose ONE tunnel provider (frp is the default; rathole is available for <= 512 MB VPS):
PEERHOST_TUNNEL_PROVIDER=frp

# rathole secrets (required for --profile rathole)
PEERHOST_RATHOLE_PORT=2333
PEERHOST_RATHOLE_TOKEN=<generated-rathole-token>
PEERHOST_RATHOLE_PRIVATE_KEY=<noise-private-key>
PEERHOST_RATHOLE_PUBLIC_KEY=<noise-public-key>

# frps secrets (required for --profile frp)
PEERHOST_FRPS_PORT=7000
PEERHOST_FRPS_TOKEN=<generated-frps-token>

# Optional non-root UID/GID for the containerized coordinator (defaults to 1000:1000)
PEERHOST_UID=1000
PEERHOST_GID=1000
```

## 2. Render Templates

Rendered configs (`deploy/gate.yml`, `deploy/picolimbo.toml`, `deploy/rathole-server.toml`, `deploy/rathole-client.toml`, `deploy/frps.toml`) are listed in `.gitignore` while `*.example` templates stay tracked.

```bash
cd deploy
set -a && source .env && set +a

# Render gate.yml with envsubst so the literal `${PEERHOST_VELOCITY_SECRET}` placeholder is
# replaced before booting Gate (do NOT rely solely on GATE_VELOCITY_SECRET overriding a
# non-empty literal value in gate.yml — verify behavior whenever updating/pinning Gate).
envsubst '${PEERHOST_VELOCITY_SECRET}' < gate.yml.example > gate.yml
chmod 600 gate.yml
if grep -Fq '${PEERHOST_VELOCITY_SECRET}' gate.yml; then
  echo "ERROR: unexpanded PEERHOST_VELOCITY_SECRET placeholder in gate.yml" >&2
  exit 1
fi

# PicoLimbo natively expands ${PEERHOST_VELOCITY_SECRET} from the container environment.
cp picolimbo.toml.example picolimbo.toml
chmod 600 picolimbo.toml

# For --profile rathole (rathole does NOT expand ${VAR} at runtime, and docker-compose.yml
# intentionally omits unused PEERHOST_RATHOLE_* secrets from the container environment):
envsubst '${PEERHOST_RATHOLE_TOKEN} ${PEERHOST_RATHOLE_PRIVATE_KEY}' \
  < rathole-server.toml.example > rathole-server.toml
chmod 600 rathole-server.toml

# OR for --profile frp (frps natively expands {{ .Envs.PEERHOST_FRPS_TOKEN }}):
cp frps.toml.example frps.toml
chmod 600 frps.toml
```

### CA-Verified TLS / mTLS for `frps` & `frpc` (Required for Production `frp`)

> **Warning:** Setting `transport.tls.force = true` alone enables opportunistic TLS with an auto-generated self-signed certificate and **no CA verification**. On a public port (`7000/tcp`), an active MITM can intercept post-Gate traffic and the Velocity forwarding secret. If you do not want to manage a TLS CA, prefer `--profile rathole`, which pins the server's Noise X25519 public key (`remote_public_key`).

To enforce CA-verified TLS (and optional mutual TLS with client certificates) on `frps`:

```bash
mkdir -p deploy/certs && chmod 700 deploy/certs
cd deploy/certs

# 1. Private CA (keep ca.key offline / strictly chmod 600; never store inside world_dir or git)
openssl req -x509 -newkey ed25519 -nodes -days 3650 \
  -subj "/CN=PeerHost-FRP-CA" -keyout ca.key -out ca.crt

# 2. Server cert (replace mc.example.com with your VPS tunnel DNS name / add IP:<vps-ip> if needed)
openssl req -newkey ed25519 -nodes -subj "/CN=mc.example.com" \
  -addext "subjectAltName=DNS:mc.example.com" -keyout server.key -out server.csr
openssl x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -days 825 -copy_extensions copy -out server.crt

# 3. Optional client cert for mTLS (required when frps sets transport.tls.trustedCaFile)
openssl req -newkey ed25519 -nodes -subj "/CN=peerhost-client" \
  -keyout client.key -out client.csr
openssl x509 -req -in client.csr -CA ca.crt -CAkey ca.key -CAcreateserial \
  -days 825 -out client.crt

chmod 600 ca.key server.key client.key
chmod 644 ca.crt server.crt client.crt
rm -f server.csr client.csr
```

Then:
1. Mount `./certs:/etc/frp/certs:ro` under `services.frps.volumes` in `deploy/docker-compose.yml` (keep `ca.key` and `client.key` outside `./certs` on the VPS so the `frps` container only sees `ca.crt`, `server.crt`, and `server.key`).
2. Uncomment `transport.tls.certFile`, `transport.tls.keyFile`, and `transport.tls.trustedCaFile` in `deploy/frps.toml`.
3. Distribute `ca.crt` (plus `client.crt` and `client.key` for mTLS, stored outside `world_dir` with `chmod 600`) to authorized Host PCs and configure matching `transport.tls.trustedCaFile` (and `certFile` / `keyFile` / `serverName`) on `frpc`.

> **Security:** Keep `forwarding.secret`, `config/paper-global.yml`, `paper.yml`, `config/FabricProxy-Lite.toml`, `config/pcf-*.toml`, `config/proxy-compatible-forge*.toml`, `rathole*.toml`, `frp*.toml`, `gate.yml`, and TLS private keys strictly outside the synced `world_dir`. On Host PCs, distribute the Velocity secret out-of-band to authorized host operators only — never commit it into shared manifests.
>
> **Tunnel Token Trust Boundary (`frps` / `rathole`):** Both `deploy/frps.toml.example` and `deploy/rathole-server.toml.example` use a shared static authentication token across failover-capable hosts and do not independently enforce Coordinator `host_epoch` lease ownership when binding ports `127.0.0.1:25600-25631`. Provision `PEERHOST_RATHOLE_TOKEN` / `PEERHOST_FRPS_TOKEN` **only** to trusted failover-capable host operators (never to untrusted read-only participants). For strict cryptographic per-host isolation beyond a trusted friend group, enable per-host mTLS client certificates or add a loopback `frps` `NewProxy` validation plugin verifying active lease ownership against the Coordinator.

## 3. Start the Proxy + Tunnel Stack

With **frps** (default — dynamic per-epoch proxy names, active upstream maintenance; configure CA-verified TLS above for production):

```bash
docker compose --profile frp up -d
```

Or with **rathole** (lowest ~3–5 MB RAM on <= 512 MB VPS, Noise encryption with pinned server public key across `slot-0`..`slot-31`):

```bash
docker compose --profile rathole up -d
```

To also run the Coordinator in Docker (if you have >= 768 MB RAM and a pre-built `.venv`), ensure `../app/storage` is writable by `PEERHOST_UID:PEERHOST_GID` (default `1000:1000`). The `coordinator` container runs as non-root with `read_only: true`, a `noexec,nosuid` `/tmp` tmpfs, read-only mounts for `../src`, `../app/main.py`, and `../.venv`, and read-write access **only** to `../app/storage`:

```bash
sudo chown -R "${PEERHOST_UID:-1000}:${PEERHOST_GID:-1000}" ../app/storage
chmod 750 ../app/storage
docker compose --profile frp --profile coordinator up -d
```

### Production Image Digest Pinning

All service images in `deploy/docker-compose.yml` and `peerhost-setup` are pinned to immutable versioned release tags (never floating `:latest` — note that upstream `ghcr.io/fatedier/frps` does not publish a `:latest` tag). For strict supply-chain pinning in production, resolve and append `@sha256:<digest>`:

```bash
for img in \
  ghcr.io/minekube/gate:v0.84.17 \
  ghcr.io/quozul/picolimbo:v1.16.1-mc26.4.1 \
  rapiz1/rathole:v0.5.0 \
  ghcr.io/fatedier/frps:v0.72.1 \
  caddy:2.11.9-alpine \
  python:3.12.16-slim; do
  docker pull "$img" >/dev/null
  docker inspect --format='{{index .RepoDigests 0}}' "$img"
done
```

Also verify whether your pinned `ghcr.io/minekube/gate@sha256:...` image honors `GATE_VELOCITY_SECRET` over `config.forwarding.velocitySecret` in `gate.yml`, and always render `gate.yml` via `envsubst` regardless.

## 4. Run Coordinator via `systemd` (Recommended for 512 MB VPS)

Create `/etc/systemd/system/peerhost-coordinator.service` (note `--no-proxy-headers` disables Uvicorn's built-in proxy-header rewriting so `peerhost.server.api.deps` evaluates forwarded headers once against the raw peer IP and `PEERHOST_TRUSTED_PROXY_HEADERS` / `PEERHOST_TRUSTED_PROXY_IPS`):

```ini
[Unit]
Description=PeerHost v3 Coordinator Server
After=network-online.target docker.service
Wants=network-online.target

[Service]
Type=simple
User=peerhost
Group=peerhost
WorkingDirectory=/opt/peerhost
EnvironmentFile=/opt/peerhost/.env
Environment=PEERHOST_HOST=127.0.0.1
Environment=PEERHOST_PORT=8000
# Enable ONLY when bound to 127.0.0.1 behind local Caddy/Nginx (code default stays false):
Environment=PEERHOST_TRUSTED_PROXY_HEADERS=true
Environment=PEERHOST_TRUSTED_PROXY_IPS=127.0.0.1/32,::1/128
Environment=PEERHOST_PROXY_ENABLED=true
Environment=PEERHOST_GATE_API_URL=http://127.0.0.1:8080
ExecStart=/opt/peerhost/.venv/bin/uvicorn app.main:app --host 127.0.0.1 --port 8000 --no-proxy-headers --ws-max-size 65536 --limit-concurrency 256
Restart=on-failure
RestartSec=3
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
ReadWritePaths=/opt/peerhost/app/storage
MemoryHigh=384M
MemoryMax=512M

[Install]
WantedBy=multi-user.target
```

Enable and start:

```bash
sudo systemctl daemon-reload
sudo systemctl enable --now peerhost-coordinator
```

Terminate HTTPS on `443/tcp` with Caddy (automatically supports HTTP/2, SSE, and WebSockets):

```caddyfile
api.example.com {
    reverse_proxy 127.0.0.1:8000 {
        flush_interval -1
    }
}
```

## 5. Firewall Rules (`ufw`)

Allow **only** SSH, HTTPS (Coordinator API), Minecraft proxy (`25565/tcp`), and your single active tunnel control port:

```bash
sudo ufw default deny incoming
sudo ufw default allow outgoing
sudo ufw allow 22/tcp comment "SSH"
sudo ufw allow 443/tcp comment "Coordinator HTTPS (Caddy/Nginx)"
sudo ufw allow 25565/tcp comment "Minekube Gate Minecraft proxy"

# Enable ONLY the tunnel provider you run:
sudo ufw allow 2333/tcp comment "rathole Noise control"
# sudo ufw allow 7000/tcp comment "frps TLS control"

# Optional: scope PeerHost service UFW rules to a VPN/Tailscale interface
# (or pass `--ufw --ufw-interface tailscale0` to ./setup.sh; SSH stays unscoped to avoid lockout):
# sudo ufw allow 22/tcp comment "SSH"
# sudo ufw allow in on tailscale0 to any port 25565 proto tcp comment "Minekube Gate Minecraft proxy"
# sudo ufw allow in on tailscale0 to any port 7000 proto tcp comment "frps TLS control"

sudo ufw enable
```

**Ports that MUST NEVER be exposed publicly:**

- `8080/tcp` — Gate ConnectRPC API (unauthenticated; `127.0.0.1` only).
- `25570/tcp` — PicoLimbo internal fallback lobby (`127.0.0.1` only).
- `25600-25631/tcp` — Forwarded Minecraft backend slot pool (`127.0.0.1` only).
- `8000/tcp` — Coordinator HTTP backend (behind TLS proxy; `127.0.0.1` only).
- `7500/tcp` — `frps` dashboard (kept disabled in `frps.toml`).

## 6. Verify Health & Bindings

Because upstream `gate`, `picolimbo`, and `rathole` images are `distroless` (no `sh`/`curl`/`nc`), run socket-level verification from the VPS host:

```bash
# Confirm ONLY 25565 and 2333 (or 7000) listen on 0.0.0.0 / :::
ss -tlnp | grep -E ':(25565|8080|25570|2333|7000|2560|8000)\b'

# Probe Gate ConnectRPC API on loopback (returns {} or player list JSON):
curl -sf -X POST http://127.0.0.1:8080/minekube.gate.v1.GateService/ListPlayers \
  -H "Content-Type: application/json" -d '{}'

# Probe Coordinator health on loopback:
curl -sf http://127.0.0.1:8000/health
```

## 7. Backend Forwarding Compatibility Matrix

In full proxy mode (`onlineMode: true` on Gate by default), backend Minecraft servers run with `online-mode=false` in `server.properties` and trust forwarded player identity from Gate only.

> **Offline / Cracked Launchers (`--no-online-mode`):** When running on a trusted LAN, Tailscale, or VPN network for offline launchers, pass `--no-online-mode` to `./setup.sh` (persisted as `PEERHOST_GATE_ONLINE_MODE=false` in `deploy/.env`). This sets both `onlineMode: false` and `forceKeyAuthentication: false` in `deploy/gate.yml`. On Paper/Purpur/Folia backends, you MUST also set `proxies.velocity.online-mode: false` in `config/paper-global.yml`. **Security warning:** Never expose offline mode on a public internet port without a VPN/Tailscale allowlist or authentication plugin.
>
> **Minecraft `26.4.1` Proxy Note:** Upstream `ghcr.io/quozul/picolimbo:v1.16.1-mc26.4.1` supports Minecraft `26.4.1`, while upstream `ghcr.io/minekube/gate:v0.84.17` (latest release) currently supports up to Minecraft `26.4` (protocol `778`). Players on `26.4.1` should use `26.4` or `1.21.4` until Minekube Gate publishes `26.4.1` protocol support.

| Backend Type | Gate `forwarding.mode` | PicoLimbo `forwarding.method` | Backend Requirement | Real Online UUIDs & Skins? |
| --- | --- | --- | --- | --- |
| **Paper / Purpur / Folia** (1.13.2+) | `velocity` | `MODERN` | `config/paper-global.yml`: `proxies.velocity.enabled: true`, `online-mode: true` (or `online-mode: false` when Gate runs `--no-online-mode`), `secret: <secret>` | Yes (online mode) / Offline UUIDs (offline mode) |
| **Fabric** | `velocity` | `MODERN` | Install `FabricProxy-Lite` mod + configure Velocity secret | Yes |
| **NeoForge / Forge** | `velocity` | `MODERN` | Install `Proxy Compatible Forge` (PCF) mod + configure Velocity secret | Yes |
| **Pure Unmodified Vanilla `server.jar`** | `none` | `NONE` | `server.properties`: `online-mode=false` (no plugin/mod support) | **No** (offline UUIDs; use Paper/Fabric for online UUIDs) |

> Never switch Gate to `lite.enabled: true` if you want zero-kick failover: Gate Lite splices raw TCP sockets and drops all players to the menu when a host disconnects.
