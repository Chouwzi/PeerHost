<h1 align="center">PeerHost</h1>

<p align="center">
  <strong>Hạ tầng đám mây phân tán Hybrid P2P giúp chia sẻ hosting Game Server không cần VPS cao cấp</strong>
</p>

<p align="center">
  <a href="README.md"><strong>English</strong></a> &nbsp;|&nbsp; <a href="README.vi.md"><strong>Tiếng Việt</strong></a>
</p>

<p align="center">
  <a href="https://github.com/Chouwzi/PeerHost/releases"><img src="https://img.shields.io/badge/version-1.0.0-blue?style=flat-square" alt="Version" /></a>
  <img src="https://img.shields.io/badge/python-3.11+-3776AB?style=flat-square&logo=python&logoColor=white" alt="Python 3.11+" />
  <img src="https://img.shields.io/badge/framework-FastAPI-009688?style=flat-square&logo=fastapi&logoColor=white" alt="FastAPI" />
  <img src="https://img.shields.io/badge/tunnels-Cloudflare-F38020?style=flat-square&logo=cloudflare&logoColor=white" alt="Cloudflare Tunnels" />
  <img src="https://img.shields.io/badge/platform-Windows%20%7C%20Linux-0078D4?style=flat-square" alt="Platform" />
  <a href="LICENSE.md"><img src="https://img.shields.io/badge/license-MIT-red?style=flat-square" alt="License: MIT" /></a>
</p>

---

## Giới thiệu

**PeerHost** là hệ thống hạ tầng hosting Minecraft phân tán dạng P2P kết hợp Đám mây, được thiết kế nhằm xóa bỏ chi phí đắt đỏ của các VPS game server 24/7. Bằng cách tách biệt nhiệm vụ điều phối session khỏi việc thực thi game server nặng, PeerHost cho phép bất kỳ người chơi nào trong cộng đồng tự động nhận quyền làm Host, đồng bộ thế giới (world) theo thời gian thực và định tuyến lưu lượng truy cập qua **Cloudflare Tunnels** mà không cần Mở Port (Port Forwarding) hay công khai IP cá nhân.

---

## Kiến trúc Hệ thống

```mermaid
sequenceDiagram
    autonumber
    actor Player as Người chơi (Client)
    actor Host as Người chơi làm Host
    participant Coord as Server Điều phối (FastAPI)
    participant CF as Cloudflare Tunnel

    Player->>Coord: Kiểm tra Trạng thái Session & Host
    alt Chưa có Host hoạt động
        Host->>Coord: Nhận quyền Host & Sync dữ liệu World
        Coord-->>Host: Tải dữ liệu World mới nhất
        Host->>Host: Khởi chạy Minecraft Server & Cloudflare Tunnel
        Host->>Coord: Gửi tín hiệu Heartbeat & Cập nhật Domain
    end
    Player->>CF: Kết nối vào game.domain.com
    CF->>Host: Định tuyến lưu lượng TCP (localhost:25565)
    Host->>Coord: Tự động Sync dữ liệu World định kỳ
```

---

## So sánh Tính năng

| Tiêu chí | VPS Truyền thống | P2P Thuần (Hamachi/VPN) | PeerHost |
| :--- | :--- | :--- | :--- |
| **Chi phí Server** | Đắt ($15–$50/tháng) | Miễn phí | VPS điều phối siêu rẻ ($3/tháng) |
| **Thực thi Server** | VPS chạy 24/7 | Máy người chơi | Máy người chơi (LThay phiên nhau) |
| **Độ khả dụng 24/7** | Luôn Online | Phụ thuộc vào 1 Host | Linh hoạt (Ai cũng có thể làm Host) |
| **Lưu trữ World** | Tập trung | Phụ thuộc máy Host | Đồng bộ đám mây tự động |
| **Mở Port (Forward)** | Bắt buộc | Cần phần mềm VPN | Không cần (Cloudflare Tunnel) |
| **Chống DDoS** | Tốn thêm phí | Không có | Tích hợp sẵn bởi Cloudflare |

---

## Hướng dẫn cho Người chơi (Client Quick Start)

1. Tải ứng dụng `PeerHost.exe` từ trang **[GitHub Releases](https://github.com/Chouwzi/PeerHost/releases)** mới nhất.
2. Đặt `PeerHost.exe` vào một thư mục riêng biệt trên máy tính.
3. Mở `PeerHost.exe` và nhập tên người dùng (username).
4. Chờ ứng dụng tự động đồng bộ dữ liệu thế giới.
5. Mở Minecraft và kết nối vào địa chỉ: `127.0.0.1:2812`.

---

## Hướng dẫn Cài đặt Server Điều phối (For Admins)

### Yêu cầu hệ thống
- **Python** 3.11 trở lên
- **Java** JDK 17+ (để thực thi server Minecraft)
- Tài khoản và Domain trên Cloudflare

### 1. Clone Mã nguồn & Cài đặt Thư viện
```bash
git clone https://github.com/Chouwzi/PeerHost.git
cd PeerHost
pip install -r requirements.txt
```

### 2. Cấu hình Cài đặt (`app/settings.json`)
```json
{
  "heartbeat_interval": 2,
  "lock_timeout": 7,
  "start_command": "java -Xms4G -Xmx4G -jar server.jar nogui",
  "mirror_sync": true,
  "secret_key": "CHUOI_KEY_BAO_MAT_CUA_BAN",
  "algorithm": "HS256",
  "tunnel_name": "PeerHost",
  "game_hostname": "mc.yourdomain.com",
  "game_local_port": 2812
}
```

### 3. Cài đặt Cloudflare Tunnels

PeerHost sử dụng 2 Cloudflare Tunnels riêng biệt:
- **API Tunnel** (HTTP): Mở endpoint điều phối FastAPI.
- **Game Tunnel** (TCP): Định tuyến lưu lượng game Minecraft tới máy Host.

Tải file `cloudflared` từ [Cloudflare Releases](https://github.com/cloudflare/cloudflared/releases) và đặt vào 2 thư mục:
- `app/storage/server_tunnel/cloudflared.exe`
- `app/storage/world_data/cloudflared-tunnel/cloudflared.exe`

#### Khởi tạo API Tunnel
```powershell
cd app/storage/server_tunnel
.\cloudflared.exe tunnel login
.\cloudflared.exe tunnel create peerhost-api
.\cloudflared.exe tunnel route dns peerhost-api peerhost.yourdomain.com
```

#### Khởi tạo Game Tunnel
```powershell
cd app/storage/world_data/cloudflared-tunnel
.\cloudflared.exe tunnel create peerhost-game
.\cloudflared.exe tunnel route dns peerhost-game mc.yourdomain.com
```

### 4. Khởi chạy Server Điều phối
```bash
uvicorn app.main:app --host 0.0.0.0 --port 8000
```

---

## Bảng Tra cứu Cấu hình

| Key Cấu hình | Mô tả | Mặc định |
| :--- | :--- | :--- |
| `heartbeat_interval` | Tần suất phát tín hiệu sống của Host (giây). | `2` |
| `lock_timeout` | Thời gian hết hạn khóa session (giây). | `7` |
| `start_command` | Lệnh khởi động Minecraft server engine. | `-` |
| `mirror_sync` | Đồng bộ và phản chiếu dữ liệu world từ đám mây. | `true` |
| `game_hostname` | Tên miền công khai để định tuyến kết nối game. | `-` |
| `game_local_port` | Cổng loopback local cho client kết nối Minecraft. | `2812` |

---

## Cấu trúc Thư mục Dự án

```
PeerHost/
├── app/                    # Service Server Điều phối FastAPI
│   ├── main.py             # Entry point & API Router
│   ├── settings.json       # File cấu hình hệ thống
│   └── storage/            # Bộ nhớ đám mây & cấu hình Tunnel
├── client/                 # Động cơ Client Core & Sync Engine (Python)
├── client_launcher/        # Launcher ứng dụng Client (GUI / CLI)
├── requirements.txt        # Danh sách thư viện phụ thuộc Python
└── LICENSE.md              # Giấy phép MIT License
```

---

## Giấy phép (License)

Dự án được phát hành theo giấy phép [MIT License](LICENSE.md).

---

<p align="center">
  Được phát triển với ❤️ bởi <a href="https://github.com/Chouwzi"><strong>@Chouwzi</strong></a> cùng sự hỗ trợ của <strong>Antigravity</strong>
</p>
