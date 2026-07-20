<h1 align="center">PeerHost</h1>

<p align="center">
  <strong>Hybrid P2P & Distributed Cloud Infrastructure for Decentralized Game Server Hosting</strong>
</p>

<p align="center">
  <a href="README.md"><strong>English</strong></a> &nbsp;|&nbsp; <a href="README.vi.md"><strong>Tiếng Việt</strong></a>
</p>

<p align="center">
  <a href="https://github.com/Chouwzi/PeerHost/releases/latest"><img src="https://img.shields.io/badge/version-1.0.0-blue?style=flat-square" alt="Version" /></a>
  <img src="https://img.shields.io/badge/python-3.11+-3776AB?style=flat-square&logo=python&logoColor=white" alt="Python 3.11+" />
  <img src="https://img.shields.io/badge/framework-FastAPI-009688?style=flat-square&logo=fastapi&logoColor=white" alt="FastAPI" />
  <img src="https://img.shields.io/badge/tunnels-Cloudflare-F38020?style=flat-square&logo=cloudflare&logoColor=white" alt="Cloudflare Tunnels" />
  <img src="https://img.shields.io/badge/platform-Windows%20%7C%20Linux-0078D4?style=flat-square" alt="Platform" />
  <a href="LICENSE.md"><img src="https://img.shields.io/badge/license-MIT-red?style=flat-square" alt="License: MIT" /></a>
</p>

---

## Overview

**PeerHost** is a distributed, hybrid peer-to-peer (P2P) hosting infrastructure engineered to eliminate the high cost of dedicated 24/7 game servers. By decoupling session coordination from heavy game server execution, PeerHost allows any player in a community to dynamically claim the host role, synchronize world state in real time, and route player traffic securely via **Cloudflare Tunnels** without requiring port forwarding or public IP exposure.

---

## System Requirements

Hardware and runtime requirements are determined by PeerHost's architecture, which separates the lightweight FastAPI coordinator service from the Java-based Minecraft server process.

### 1. Central Coordinator Server (VPS / Cloud Node)

The coordinator server handles session locks, REST API routes, and world delta backups. It does **not** execute game logic or render chunks, making low-cost cloud instances sufficient.

| Hardware Component | Minimum Requirement | Recommended Specification |
| :--- | :--- | :--- |
| **CPU Architecture** | 1 vCPU (x86_64 / ARM64) | 2 vCPUs |
| **System Memory (RAM)** | 512 MB | 1 GB to 2 GB |
| **Storage Capacity** | 5 GB (SSD) | 20 GB+ (SSD, depending on world size) |
| **Network Upload/Download** | 20 Mbps bandwidth | 100 Mbps+ unmetered |
| **Operating System** | Linux (Ubuntu 22.04 LTS / Debian 12) or Windows | Linux (Ubuntu 22.04 LTS) |
| **Runtime Environment** | Python 3.11+ | Python 3.11+ with `uvicorn` & `SQLModel` |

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
| **Operating System** | Windows 10/11 64-bit or Linux | Windows 11 64-bit |

> **Note on Memory Allocation**: The Java heap size is configurable in `app/settings.json` via the `start_command` property (`java -Xms4G -Xmx4G -jar server.jar nogui`). Ensure the client machine has sufficient physical RAM to support both the Java heap and the operating system.

---

## Architecture

```mermaid
sequenceDiagram
    autonumber
    actor Player as Player / Client
    actor Host as Host Player
    participant Coord as Central Coordinator (FastAPI)
    participant CF as Cloudflare Tunnel

    Player->>Coord: Check Session Status & Active Host
    alt No Active Host
        Host->>Coord: Claim Host Lock & Sync World Data
        Coord-->>Host: Stream Latest World Backup
        Host->>Host: Launch Local Minecraft Server & Cloudflare Tunnel
        Host->>Coord: Send Heartbeat & Update Game Hostname
    end
    Player->>CF: Connect to game.domain.com
    CF->>Host: Route TCP traffic (localhost:25565)
    Host->>Coord: Periodic Auto-Sync World Delta
```

---

## Feature Comparison

| Capability | Traditional VPS | Pure P2P (Hamachi/VPN) | PeerHost |
| :--- | :--- | :--- | :--- |
| **Coordinator Cost** | High ($15–$50/mo) | Free | Ultra Low-spec VPS ($3/mo) |
| **Server Execution** | Always-on VPS RAM/CPU | Host PC | Host PC (Shared Duty) |
| **24/7 Availability** | Always Online | Requires Host Online | Dynamic (Anyone can claim Host) |
| **World Persistence** | Centralized | Host-dependent | Automatic Cloud Sync |
| **Port Forwarding** | Mandatory | Requires VPN App | None (Cloudflare Tunnel) |
| **DDoS Protection** | Paid Extra | None | Built-in Cloudflare Protection |

---

## Client Quick Start (For Players)

1. Download `PeerHost.exe` from the latest **[GitHub Releases](https://github.com/Chouwzi/PeerHost/releases/latest)**.
2. Place `PeerHost.exe` in a dedicated local folder.
3. Launch `PeerHost.exe` and enter your player username.
4. Wait for automatic world synchronization.
5. Launch Minecraft and connect to: `127.0.0.1:2812`.

---

## Coordinator Server Setup (For Admins)

### 1. Clone Repository & Install Dependencies
```bash
git clone https://github.com/Chouwzi/PeerHost.git
cd PeerHost
pip install -r requirements.txt
```

### 2. Configure Environment (`app/settings.json`)
```json
{
  "heartbeat_interval": 2,
  "lock_timeout": 7,
  "start_command": "java -Xms4G -Xmx4G -jar server.jar nogui",
  "mirror_sync": true,
  "secret_key": "YOUR_SECURE_RANDOM_SECRET_KEY",
  "algorithm": "HS256",
  "tunnel_name": "PeerHost",
  "game_hostname": "mc.yourdomain.com",
  "game_local_port": 2812
}
```

### 3. Setup Cloudflare Tunnels

PeerHost uses two distinct Cloudflare Tunnels:
- **API Tunnel** (HTTP): Exposes the FastAPI coordinator endpoint.
- **Game Tunnel** (TCP): Routes raw Minecraft TCP traffic to the active host.

Download `cloudflared` from [Cloudflare Releases](https://github.com/cloudflare/cloudflared/releases) and place binaries in:
- `app/storage/server_tunnel/cloudflared.exe`
- `app/storage/world_data/cloudflared-tunnel/cloudflared.exe`

#### Create API Tunnel
```powershell
cd app/storage/server_tunnel
.\cloudflared.exe tunnel login
.\cloudflared.exe tunnel create peerhost-api
.\cloudflared.exe tunnel route dns peerhost-api peerhost.yourdomain.com
```

#### Create Game Tunnel
```powershell
cd app/storage/world_data/cloudflared-tunnel
.\cloudflared.exe tunnel create peerhost-game
.\cloudflared.exe tunnel route dns peerhost-game mc.yourdomain.com
```

### 4. Launch Coordinator Server
```bash
uvicorn app.main:app --host 0.0.0.0 --port 8000
```

---

## Configuration Reference

| Option Key | Description | Default |
| :--- | :--- | :--- |
| `heartbeat_interval` | Active host heartbeat signal interval (seconds). | `2` |
| `lock_timeout` | Session lock expiration window (seconds). | `7` |
| `start_command` | Minecraft server launch command. | `-` |
| `mirror_sync` | Synchronize and mirror cloud world deltas. | `true` |
| `game_hostname` | Public domain for Minecraft connection routing. | `-` |
| `game_local_port` | Client local loopback port for Minecraft client. | `2812` |

---

## Project Structure

```
PeerHost/
├── app/                    # FastAPI Central Coordinator Service
│   ├── main.py             # Server entry point & API router
│   ├── settings.json       # System configuration
│   └── storage/            # Cloud world storage & tunnel configs
├── client/                 # Python Client Core & Sync Engine
├── client_launcher/        # GUI / CLI Client Executable Launcher
├── requirements.txt        # Python dependency definitions
└── LICENSE.md              # MIT License declaration
```

---

## License

This project is licensed under the [MIT License](LICENSE.md).

---

<p align="center">
  Crafted with ❤️ by <a href="https://github.com/Chouwzi"><strong>@Chouwzi</strong></a> in collaboration with <strong>Antigravity</strong>
</p>
