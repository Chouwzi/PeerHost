<h1 align="center">PeerHost</h1>

<p align="center">
  <strong>Hạ tầng đám mây phân tán Hybrid P2P giúp chia sẻ hosting Game Server không cần VPS cao cấp</strong>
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

## Giới thiệu

**PeerHost** là hệ thống hạ tầng hosting Minecraft phân tán dạng P2P kết hợp Đám mây, được thiết kế nhằm xóa bỏ chi phí đắt đỏ của các VPS game server 24/7. Bằng cách tách biệt nhiệm vụ điều phối session khỏi việc thực thi game server nặng, PeerHost cho phép bất kỳ người chơi được cấp quyền nào trong cộng đồng tự động nhận quyền làm **Host**, đồng bộ thế giới (**World**) theo thời gian thực và định tuyến lưu lượng truy cập an toàn qua **Cloudflare Tunnels** mà không cần Mở Port (Port Forwarding) hay công khai IP cá nhân.

Thuật ngữ miền chuẩn được duy trì tại [GLOSSARY.md](GLOSSARY.md), các quyết định kiến trúc được ghi nhận tại [`docs/adr/`](docs/adr/0001-src-deep-module-architecture.md) và lịch sử phát hành (kèm hướng dẫn nâng cấp `v1.0.0` → `v2.0.0`) được theo dõi tại [CHANGELOG.md](CHANGELOG.md).

---

## Yêu cầu Hệ thống

Yêu cầu phần cứng và môi trường thực thi được tính toán thực nghiệm dựa trên kiến trúc của PeerHost: tách biệt giữa **Coordinator Server** FastAPI mỏng và Động cơ Game Server Java Minecraft.

### 1. Server Điều phối Trung tâm (VPS / Cloud Node)

Server điều phối đảm nhận quản lý khóa thuê session (lease lock), các route REST API và lưu trữ bản sao lưu world dạng streaming. Server này **không** chạy logic game hay render thế giới, do đó chỉ cần cấu hình VPS giá rẻ ($3/tháng).

| Thành phần Phần cứng | Yêu cầu Tối thiểu | Cấu hình Khuyên dùng |
| :--- | :--- | :--- |
| **Kiến trúc CPU** | 1 vCPU (x86_64 / ARM64) | 2 vCPUs |
| **Bộ nhớ RAM** | 512 MB | 1 GB đến 2 GB |
| **Dung lượng Ổ cứng** | 5 GB (SSD) | 20 GB+ (SSD, tùy thuộc vào kích thước world) |
| **Băng thông Mạng** | 20 Mbps Upload/Download | 100 Mbps+ không giới hạn |
| **Hệ điều hành** | Linux (Ubuntu 22.04 LTS / Debian 12) hoặc Windows | Linux (Ubuntu 22.04 LTS / 24.04 LTS) |
| **Môi trường Runtime** | Python 3.11+ | Python 3.12 với `uvicorn[standard]`, `FastAPI` &amp; `PyJWT` |

---

### 2. Máy Client làm Host (Thực thi Game Server Node)

Khi một người chơi nhận quyền làm Host hoạt động, máy tính cá nhân của họ sẽ thực thi server Minecraft (`server.jar`), tiến trình Cloudflare Tunnel (`cloudflared`) và bộ đồng bộ PeerHost.

| Thành phần Phần cứng | Yêu cầu Tối thiểu | Cấu hình Khuyên dùng |
| :--- | :--- | :--- |
| **Bộ vi xử lý (CPU)** | 4 nhân 3.0 GHz (Ví dụ: Intel i5 Gen 8 / Ryzen 5 2600) | 6 nhân+ 3.5 GHz+ (Ví dụ: Intel i5 Gen 12 / Ryzen 5 5600X) |
| **Bộ nhớ RAM** | **8 GB RAM** (Dành 4 GB cho Java heap `-Xmx4G`) | **16 GB RAM** (Dành 8 GB cho Java heap `-Xmx8G`) |
| **Môi trường Java** | **JDK 17** (Bắt buộc cho Minecraft 1.20+) | **JDK 21 LTS** |
| **Ổ cứng Lưu trữ** | 10 GB SSD / NVMe tốc độ cao | 30 GB+ NVMe tốc độ cao |
| **Tốc độ Mạng Upload** | **10 Mbps** Upload (Cho 2–4 người chơi kết nối) | **50 Mbps+** Upload (Cho 8+ người chơi kết nối) |
| **Hệ điều hành** | Windows 10/11 64-bit hoặc Linux | Windows 11 64-bit hoặc Ubuntu Linux |

> **Lưu ý về Phân bổ Bộ nhớ**: Dung lượng RAM cho Java được cấu hình an toàn qua các tham số có cấu trúc (`jvm_min_memory`, `jvm_max_memory`, `server_jar`) thay vì chuỗi shell tự do (`start_command` cũ bị tắt mặc định trừ khi chủ động bật). Hãy đảm bảo máy tính Host có đủ RAM vật lý cho cả hệ điều hành và Java heap.

---

## Kiến trúc Hệ thống

```mermaid
sequenceDiagram
    autonumber
    actor Player as Participant (Client)
    actor Host as Active Host
    participant Coord as Coordinator Server (FastAPI)
    participant CF as Cloudflare Tunnel

    Player->>Coord: GET /world/session (X-API-Key)
    alt Chưa có Host hoạt động
        Host->>Coord: POST /world/session (X-API-Key) — Nhận Lease Lock
        Coord-->>Host: JWT HS256 đã ký + Chu kỳ Heartbeat / Lock
        Host->>Coord: GET /world/manifest & Tải file thay đổi (kiểm tra SHA-256)
        Host->>Host: Khởi chạy Minecraft Server & Cloudflare Tunnel phân quyền
        Host->>Coord: POST /world/session/heartbeat (Bearer JWT)
    end
    Player->>CF: Kết nối qua cổng TCP local (127.0.0.1:2812)
    CF->>Host: Định tuyến lưu lượng TCP tới Minecraft server local
    Host->>Coord: POST /world/files/{path} (Bearer JWT + X-File-Hash)
```

### Điểm nổi bật về Kiến trúc &amp; Công nghệ

- **Một package chuẩn `src/peerhost` (`pyproject.toml`, `hatchling`)**: Tổ chức theo mô hình deep modules (`shared`, `server`, `client`, `launcher`), không có tác dụng phụ khi import (zero import-time side effects) và chú thích kiểu đầy đủ.
- **Xác thực &amp; JWT (`PyJWT`)**: Thay thế `python-jose` (đã ngừng bảo trì) bằng `PyJWT` (cố định `HS256`, chuẩn claim `exp` / `iat` / `jti`). Token hoạt động chỉ được lưu dạng băm SHA-256 (`0o600`), không lưu JWT dạng văn bản rõ.
- **Chuẩn hóa HTTP (`httpx`)**: Thay thế việc dùng song song `requests` + `aiohttp` trong client bằng một `httpx.AsyncClient` duy nhất có connection pooling sau seam `CoordinatorPort` (đồng bộ với kiểm thử FastAPI). `bootstrap.py` / `launcher.py` độc lập vẫn dùng `requests` gọn nhẹ để đóng gói PyInstaller.
- **Tinh gọn phụ thuộc**: Đã loại bỏ các thư viện và mã cũ không dùng tới (`sqlmodel`, `python_nbt`, `python-multipart`, module `worlds` và `file_index`).
- **Tương thích ngược (Compatibility Shims)**: `app/main.py` (`uvicorn app.main:app`) và `client/client.py` (`python client/client.py`) vẫn hoạt động như lớp shim mỏng gọi vào `src/peerhost`.

---

## So sánh Tính năng

| Tiêu chí | VPS Truyền thống | P2P Thuần (Hamachi/VPN) | PeerHost |
| :--- | :--- | :--- | :--- |
| **Chi phí Server** | Đắt ($15–$50/tháng) | Miễn phí | VPS điều phối siêu rẻ ($3/tháng) |
| **Thực thi Server** | VPS chạy 24/7 | Máy người chơi | Máy người chơi (Thay phiên nhau) |
| **Độ khả dụng 24/7** | Luôn Online | Phụ thuộc vào 1 Host | Linh hoạt (Mọi thành viên được cấp quyền đều có thể làm Host) |
| **Lưu trữ World** | Tập trung | Phụ thuộc máy Host | Đồng bộ đám mây tự động, xác thực SHA-256 |
| **Mở Port (Forward)** | Bắt buộc | Cần phần mềm VPN | Không cần (Cloudflare Tunnel) |
| **Chống DDoS** | Tốn thêm phí | Không có | Tích hợp sẵn bởi Cloudflare |

---

## Cài đặt &amp; Khởi chạy Nhanh (Quick Start)

Yêu cầu **Python 3.11+** (CI chạy trên **Python 3.12**). Tạo môi trường ảo trước khi cài đặt:

```bash
git clone https://github.com/Chouwzi/PeerHost.git
cd PeerHost
python3 -m venv .venv
source .venv/bin/activate  # Windows PowerShell: .venv\Scripts\Activate.ps1
```

Cài đặt các nhóm phụ thuộc (extras) phù hợp qua `pip` hoặc `uv`:

```bash
# Chỉ cài Coordinator Server
pip install -e ".[server]"

# Chỉ cài Client
pip install -e ".[client]"

# Chỉ cài Launcher
pip install -e ".[launcher]"

# Đầy đủ (server + client + launcher)
pip install -e ".[all]"

# Đầy đủ + công cụ phát triển/QA (pytest, ruff, mypy, bandit)
pip install -e ".[dev]"
# Hoặc nhanh hơn với uv:
uv pip install -e ".[dev]"
```

*(Các file `requirements.txt` và `client/requirements.txt` đã được đồng bộ với `pyproject.toml` cho môi trường container hoặc gói client tối giản.)*

### Lệnh CLI &amp; Shim Tương thích Ngược

| Vai trò | Console Script | Shim Tương thích Ngược |
| :--- | :--- | :--- |
| **Coordinator Server** | `peerhost-server` | `uvicorn app.main:app --host 0.0.0.0 --port 8000` |
| **Client** | `peerhost-client` | `python client/client.py` |
| **Launcher** | `peerhost-launcher` | `python client_launcher/launcher.py` |

### Dành cho Người chơi (Bản phát hành Windows)

1. Tải `PeerHost.exe` từ trang **[GitHub Releases Latest](https://github.com/Chouwzi/PeerHost/releases/latest)** mới nhất.
2. Đặt `PeerHost.exe` vào một thư mục riêng biệt và cấu hình `PEERHOST_SERVER_URL` (ví dụ: `https://your-peerhost-server.example.com`) cùng `PEERHOST_API_KEY` (qua biến môi trường hoặc `launcher.json`).
3. Mở `PeerHost.exe` và nhập tên người dùng (`host_id`).
4. Chờ ứng dụng tự động đồng bộ và xác thực SHA-256 dữ liệu thế giới.
5. Mở Minecraft và kết nối vào địa chỉ: `127.0.0.1:2812`.

---

## Hướng dẫn Cài đặt Server Điều phối (For Admins)

### 1. Sao chép Template &amp; Tạo Khóa Bảo mật

Các file runtime (`.env`, `app/settings.json`, `client/settings.json`, `app/storage/meta/session.json`) đã được đưa vào **`.gitignore`**. Khởi tạo từ các file mẫu:

```bash
cp .env.example .env
cp app/settings.example.json app/settings.json
cp client/settings.example.json client/settings.json
```

Tạo khóa ngẫu nhiên an toàn cho `PEERHOST_SECRET_KEY` (tối thiểu **32 ký tự**) và `PEERHOST_API_KEY` (tối thiểu **24 ký tự**); server sẽ dừng ngay khi khởi động (**fail-fast**) nếu thiếu, quá ngắn hoặc trùng chuỗi giữ chỗ (khi `PEERHOST_REQUIRE_API_KEY=true` hoặc `PEERHOST_API_KEY` khác rỗng):

```bash
openssl rand -hex 32
openssl rand -hex 32
```

Điền vào file `.env`:

```dotenv
PEERHOST_SECRET_KEY=<ket-qua-lenh-openssl-rand-hex-32-thu-nhat>
PEERHOST_API_KEY=<ket-qua-lenh-openssl-rand-hex-32-thu-hai>
PEERHOST_ALGORITHM=HS256
PEERHOST_SERVER_URL=https://your-peerhost-server.example.com
PEERHOST_GAME_HOSTNAME=mc.example.com
PEERHOST_GAME_LOCAL_PORT=2812
PEERHOST_JAVA_VERSION=21
```

File `app/settings.example.json` cố ý để `"secret_key": ""` — luôn truyền khóa bí mật qua biến môi trường hoặc `.env`, tuyệt đối không commit lên git.

> [!CAUTION]
> **Cảnh báo Bảo mật — Xoay vòng (Rotate) Khóa cũ:** Commit lịch sử `f3adfc0` từng lưu một JWT session đã ký trong `app/storage/meta/session.json` trước khi áp dụng chuẩn claim hết hạn `exp`. Nếu bạn đã từng triển khai Coordinator Server với `secret_key` cũ, **hãy thay đổi `PEERHOST_SECRET_KEY` ngay lập tức**.

### 2. Cấu hình Client (`client/settings.json` hoặc `.env`)

```json
{
  "server_url": "https://your-peerhost-server.example.com",
  "host_id": "",
  "watch_dir": "./world",
  "debug": false
}
```

- `server_url` bắt buộc dùng **`https://`** theo mặc định (`http://localhost`, `http://127.0.0.1` và `http://[::1]` được miễn trừ khi phát triển cục bộ).
- Thiết lập `PEERHOST_API_KEY` trên client và launcher; các request xác thực qua header `X-API-Key` (và thao tác ghi của Host hiện tại gửi kèm `Authorization: Bearer <jwt>`).

### 3. Cài đặt Cloudflare Tunnels (Cách ly Chứng chỉ An toàn)

PeerHost sử dụng 2 Cloudflare Tunnels riêng biệt:
- **API Tunnel (HTTP)**: Mở endpoint của Coordinator Server FastAPI.
- **Game Tunnel (TCP)**: Định tuyến lưu lượng TCP Minecraft tới máy **Host** đang hoạt động.

Tải `cloudflared` tương ứng hệ điều hành từ [Cloudflare Releases](https://github.com/cloudflare/cloudflared/releases).

**Thứ tự ưu tiên tìm `cloudflared` trên Client** (từ chối symlink; có thể ghim mã băm SHA-256 64 ký tự hex qua `PEERHOST_CLOUDFLARED_SHA256`):
1. Tham số tường minh `cloudflared_path` (truyền vào constructor)
2. Thư mục `runtime_dir` cục bộ (`PEERHOST_RUNTIME_DIR`, mặc định `./runtime`)
3. Biến `PATH` hệ thống (bỏ qua file nằm trong `world_dir` trừ khi chủ động bật)
4. `world_dir/cloudflared-tunnel/` đồng bộ từ world — **tắt mặc định** (`PEERHOST_ALLOW_WORLD_CLOUDFLARED=false`, đồng thời chặn `chmod +x` trên POSIX)

> [!IMPORTANT]
> **KHÔNG đặt `cert.pem`, `config.yaml`, `*.key`, `*.p12`/`*.pfx`/`*.jks`, `.env*` hoặc `<tunnel-uuid>.json` bên trong `app/storage/world_data/`.**
> `SyncPolicy` của server chặn các file thông tin xác thực tunnel khỏi manifest và API tải file để người gọi ẩn danh hoặc **Participant** không thể truy cập khóa tunnel.
> - **Host hoạt động**: Cấp token giới hạn phạm vi theo từng tunnel và chỉ truyền cho máy Host được phép qua **`PEERHOST_TUNNEL_TOKEN`** (truyền vào `cloudflared` qua biến môi trường, không lộ trên tham số dòng lệnh) hoặc lưu cấu hình tunnel cục bộ **bên ngoài** `world_dir`.
> - **Participant**: Chỉ cần file thực thi `cloudflared` để mở TCP listener cục bộ — không cần chứng chỉ gốc hay khóa Host.
> - **API Tunnel (Server)**: Lưu thông tin xác thực tunnel của server riêng trong `app/storage/server_tunnel/` (được gitignore và tách khỏi `world_data`).

```bash
# Ví dụ: khởi tạo và định tuyến tunnel bên ngoài world_data
cloudflared tunnel login
cloudflared tunnel create peerhost-api
cloudflared tunnel route dns peerhost-api your-peerhost-server.example.com

cloudflared tunnel create peerhost-game
cloudflared tunnel route dns peerhost-game mc.example.com
# Lấy token phân quyền cho các máy Host hợp lệ:
cloudflared tunnel token peerhost-game
```

### 4. Khởi chạy Server Điều phối &amp; Kiểm tra Sức khỏe

```bash
# Dùng console script (khuyên dùng)
peerhost-server

# Hoặc shim uvicorn tương thích ngược
uvicorn app.main:app --host 0.0.0.0 --port 8000
```

Kiểm tra endpoint health ẩn danh:

```bash
curl -fsS http://127.0.0.1:8000/health
# {"status":"ok"}
```

### Tổng quan HTTP API

| Method &amp; Path | Xác thực | Chức năng |
| :--- | :--- | :--- |
| `GET /health` | Không | Endpoint kiểm tra sức khỏe ẩn danh (`{"status": "ok"}`) |
| `POST /world/session` | `X-API-Key` | Nhận **Lease Lock** làm Host và cấp JWT HS256 |
| `POST /world/session/heartbeat` | `Bearer <jwt>` | Gia hạn khóa **Session** đang hoạt động |
| `GET /world/session` | `X-API-Key` hoặc `Bearer` | Xem trạng thái khóa hiện tại (tự dọn khóa hết hạn an toàn) |
| `DELETE /world/session` | `Bearer <jwt>` | Trả quyền **Session** Host |
| `POST /world/files/{path}` | `Bearer <jwt>` + `X-File-Hash` | Upload streaming có giới hạn dung lượng, kiểm tra policy &amp; SHA-256 |
| `GET /world/files/{path}` | `X-API-Key` hoặc `Bearer` | Download streaming (chặn path traversal &amp; file credential) |
| `GET /world/config` | `X-API-Key` hoặc `Bearer` | Lấy **Sync Policy**, cấu hình tunnel &amp; runtime |
| `GET /world/manifest` | `X-API-Key` hoặc `Bearer` | Lấy manifest **World** có cache (`path`, `hash`, `size`) |
| `GET /client/manifest` | `X-API-Key` hoặc `Bearer` | Lấy manifest **Client Distribution** (`peerhost/` + `client.py` + `requirements.txt`) |
| `GET /client/files/{path}` | `X-API-Key` hoặc `Bearer` | Tải file phân phối client hợp lệ dạng streaming |
| `GET /launcher/source` | `X-API-Key` hoặc `Bearer` | Tải mã nguồn độc lập `client_launcher/launcher.py` |

---

## Bảng Tra cứu Cấu hình

Biến môi trường dùng tiền tố `PEERHOST_` và ghi đè giá trị mặc định trong file JSON. Xem thêm [`.env.example`](.env.example), [`app/settings.example.json`](app/settings.example.json) và [`client/settings.example.json`](client/settings.example.json).

| Biến / Key | Phạm vi | Mô tả | Ví dụ / Mặc định |
| :--- | :--- | :--- | :--- |
| `PEERHOST_SECRET_KEY` | Server | **Bắt buộc.** Khóa ký JWT HS256 (tối thiểu 32 ký tự; fail-fast nếu rỗng/giữ chỗ). | `openssl rand -hex 32` |
| `PEERHOST_API_KEY` | Server / Client / Launcher | Khóa API dùng chung gửi qua `X-API-Key` (mặc định bắt buộc trên server; tối thiểu **24 ký tự** + từ chối chuỗi giữ chỗ). | `openssl rand -hex 32` |
| `PEERHOST_ALGORITHM` (`algorithm`) | Server | Thuật toán ký JWT (cố định `HS256`). | `HS256` |
| `heartbeat_interval` | Server | Chu kỳ phát tín hiệu sống của Host (giây). | `2` (template) / `10` (mặc định model) |
| `lock_timeout` | Server | Thời gian hết hạn lease lock (giây; phải lớn hơn `heartbeat_interval`). | `7` (template) / `60` (mặc định model) |
| `mirror_sync` | Server | Phản chiếu dữ liệu world (xóa file cục bộ thừa ngoài `user_safe`). | `true` (template) / `false` (mặc định model) |
| `PEERHOST_MAX_UPLOAD_BYTES` | Server | Giới hạn dung lượng mỗi file upload streaming (byte; HTTP 413 nếu vượt). | `536870912` (512 MiB) |
| `PEERHOST_MAX_CONCURRENT_CONNECTIONS` | Server | Số kết nối HTTP đồng thời tối đa truyền cho Uvicorn (`limit_concurrency`). | `256` |
| `PEERHOST_MAX_CONCURRENT_UPLOADS` | Server | Giới hạn semaphore cho số luồng upload file chạy đồng thời. | `16` |
| `PEERHOST_UPLOAD_CHUNK_TIMEOUT_SECONDS` | Server | Thời gian chờ tối đa giữa các chunk upload streaming (giây; HTTP 408 khi treo). | `60.0` |
| `PEERHOST_MAX_WORLD_BYTES` | Server | Hạn mức tổng dung lượng world tùy chọn tính theo byte (HTTP 507 khi vượt). | Chưa đặt (không giới hạn) |
| `PEERHOST_MAX_WORLD_FILES` | Server | Hạn mức tổng số lượng file world tùy chọn (HTTP 507 khi vượt). | Chưa đặt (không giới hạn) |
| `PEERHOST_TRUSTED_PROXY_IPS` | Server | Danh sách IP/CIDR proxy tin cậy (phân cách bằng dấu phẩy hoặc mảng JSON) được phép gửi `X-Forwarded-For` khi `PEERHOST_TRUSTED_PROXY_HEADERS=true`. | `127.0.0.1,::1` |
| `PEERHOST_TRUST_CF_CONNECTING_IP` | Server | Bật tin cậy header `CF-Connecting-IP` khi request đến từ proxy tin cậy. | `false` |
| `jvm_min_memory` / `jvm_max_memory` / `server_jar` | Server | Tham số bộ nhớ Java &amp; file jar có cấu trúc, kiểm tra chặt chẽ (bật `--disable-@files`). | `4G` / `4G` / `server.jar` |
| `tunnel_name` | Server | Tên Cloudflare tunnel hợp lệ (từ chối cờ bắt đầu bằng `-`). | `PeerHost` |
| `game_hostname` | Server | Tên miền công khai định tuyến kết nối Minecraft. | `mc.example.com` |
| `game_local_port` | Server | Cổng loopback cục bộ (`1–65535`) cho client kết nối Minecraft. | `2812` |
| `java_version` | Server | Phiên bản chính Adoptium JDK nằm trong danh sách cho phép (`17` hoặc `21`). | `21` |
| `PEERHOST_SERVER_URL` (`server_url`) | Client / Launcher | URL HTTPS gốc của Coordinator Server (không có `/` ở cuối). | `https://your-peerhost-server.example.com` |
| `PEERHOST_HOST_ID` (`host_id`) | Client | Định danh người chơi hợp lệ (`[A-Za-z0-9._-]`). | `""` (nhập tay / hostname) |
| `PEERHOST_WATCH_DIR` (`watch_dir`) | Client | Thư mục world cục bộ được đồng bộ với server. | `./world` |
| `PEERHOST_ALLOW_WORLD_CLOUDFLARED` | Client | Cho phép (tùy chọn) thực thi và `chmod +x` file `cloudflared` đồng bộ trong `watch_dir/cloudflared-tunnel/`. | `false` |
| `PEERHOST_CLOUDFLARED_SHA256` | Client | Mã băm SHA-256 64 ký tự hex tùy chọn dùng kiểm tra trước khi chạy `cloudflared`. | `""` (chưa đặt) |
| `PEERHOST_MAX_DOWNLOAD_BYTES` | Client | Giới hạn dung lượng tối đa khi tải từng file dạng streaming (byte). | `536870912` (512 MiB) |
| `PEERHOST_MAX_MANIFEST_ENTRIES` | Client | Số lượng mục file tối đa được chấp nhận trong world manifest. | `100000` |
| `PEERHOST_MAX_MANIFEST_BYTES` | Client | Dung lượng payload JSON tối đa được chấp nhận cho world manifest (byte). | `16777216` (16 MiB) |
| `PEERHOST_TUNNEL_TOKEN` | Client (chỉ Host) | Token chạy Cloudflare tunnel phân quyền cho Host hợp lệ. | `""` (chưa đặt) |
| `PEERHOST_DEBUG` (`debug`) | Client | Bật log debug chi tiết (không bao giờ ghi raw token). | `false` |

---

## Cấu trúc Thư mục Dự án

```text
PeerHost/
├── src/
│   └── peerhost/
│       ├── __init__.py               # Thông tin package (__version__)
│       ├── shared/                   # Các deep module dùng chung
│       │   ├── paths.py              # Chuẩn hóa & chặn path traversal, tên file chạy theo OS, validator
│       │   ├── files.py              # SHA-256 streaming, StatCache, ghi nguyên tử, giải nén zip an toàn
│       │   ├── policy.py             # SyncPolicy (không phân biệt hoa/thường) & DistributionPolicy
│       │   ├── protocol.py           # Hằng số route/header & schema Pydantic v2 dùng chung
│       │   └── process.py            # Dừng cây tiến trình, xả stream tránh deadlock, ProcessTracker
│       ├── server/                   # Cài đặt Coordinator Server
│       │   ├── config.py             # ServerSettings (BaseSettings, fail-fast secret/API key)
│       │   ├── auth.py               # TokenService dùng PyJWT (exp/iat/jti, lưu digest SHA-256)
│       │   ├── session_store.py      # Lưu trữ lease lock nguyên tử (asyncio.Lock + fcntl.flock)
│       │   ├── world_store.py        # Upload/download streaming theo policy & manifest StatCache
│       │   ├── distribution.py       # ClientDistributionStore (manifest & tải file chung 1 policy)
│       │   ├── tunnel.py             # ApiTunnelManager
│       │   ├── rate_limit.py         # Bộ giới hạn tần suất sliding-window trong bộ nhớ
│       │   ├── app.py                # Factory create_app(), lifespan có quản lý, CLI peerhost-server
│       │   └── api/                  # Các router FastAPI mỏng (deps, session, world, distribution)
│       ├── client/                   # Cài đặt Client
│       │   ├── config.py             # ClientSettings (bắt buộc HTTPS, timeout rõ ràng)
│       │   ├── api_client.py         # Seam CoordinatorPort & HttpxCoordinatorAdapter (pooled)
│       │   ├── sync.py               # SyncEngine, seam ProgressSink, StatCache, xác thực SHA-256
│       │   ├── game_server.py        # Khởi chạy JVM có cấu trúc & xả đồng thời stdout/stderr
│       │   ├── tunnel.py             # ClientTunnelManager (token phân quyền / TCP access Participant)
│       │   ├── state_machine.py      # FSM ClientState, backoff khi ERROR, dọn dịch vụ khi rời HOSTING
│       │   ├── ui.py                 # Logger Rich (escape markup) & RichProgressSink
│       │   └── app.py                # Vòng đời ClientApp & CLI peerhost-client
│       └── launcher/                 # Package Launcher (CLI peerhost-launcher)
│           ├── config.py             # LauncherConfig (biến môi trường + launcher.json tùy chọn)
│           ├── runtime.py            # Cài đặt Python embed & Adoptium JDK (SHA-256 + safe zip)
│           ├── updater.py            # ClientUpdater (kiểm tra SHA-256 trước khi os.replace)
│           └── main.py               # Entrypoint CLI launcher
├── app/                              # Shim server tương thích ngược & template
│   ├── main.py                       # Shim mỏng gọi create_app() cho `uvicorn app.main:app`
│   ├── settings.example.json         # Mẫu cấu hình server (app/settings.json được gitignore)
│   └── storage/                      # Thư mục lưu trữ runtime (giữ .gitkeep; bỏ qua dữ liệu)
├── client/                           # Shim client tương thích ngược & template
│   ├── client.py                     # Shim mỏng gọi peerhost.client.app.main()
│   ├── requirements.txt              # Phụ thuộc runtime client đã đồng bộ
│   └── settings.example.json         # Mẫu cấu hình client (client/settings.json được gitignore)
├── client_launcher/                  # Bootstrapper độc lập & script build PyInstaller
│   ├── bootstrap.py                  # Mã nguồn file thực thi khởi đầu
│   ├── launcher.py                   # Launcher tự chứa phục vụ qua GET /launcher/source
│   └── build_peerhost.cmd            # Script đóng gói PyInstaller trên Windows
├── tests/                            # Bộ kiểm thử unit & integration (pytest + pytest-asyncio)
├── docs/
│   └── adr/
│       └── 0001-src-deep-module-architecture.md
├── .agents/
│   └── skills/                       # 20 agent skills giấy phép MIT + SOURCES.md
├── .github/
│   ├── workflows/ci.yml              # CI: ruff, mypy, bandit, pytest (Python 3.12)
│   └── PULL_REQUEST_TEMPLATE.md      # Checklist PR theo Gitflow & bảo mật
├── pyproject.toml                    # Metadata PEP 621, extras, scripts, cấu hình công cụ QA
├── .env.example                      # Mẫu biến môi trường (không chứa khóa thật)
├── requirements.txt                  # Phụ thuộc runtime server đã đồng bộ
├── CHANGELOG.md                      # Lịch sử phát hành & hướng dẫn nâng cấp v1.0.0 → v2.0.0
├── CONTRIBUTING.md                   # Quy trình Gitflow & hướng dẫn đóng góp
├── GLOSSARY.md                       # Từ điển thuật ngữ miền chuẩn PeerHost
└── LICENSE.md                        # Giấy phép MIT
```

---

## Quy trình Gitflow &amp; Cổng Kiểm tra Chất lượng

PeerHost áp dụng **Gitflow** và **Conventional Commits** — xem hướng dẫn đầy đủ tại [CONTRIBUTING.md](CONTRIBUTING.md).

- **`main`**: Nhánh phát hành production, gắn tag `vX.Y.Z` (không push trực tiếp).
- **`develop`**: Nhánh tích hợp chính — **mọi PR `feature/*` và `bugfix/*` phải nhắm vào `develop`**.
- **`release/*` &amp; `hotfix/*`**: Merge vào `main` (gắn tag) **và** merge ngược về `develop`.
- **`support/*`**: Dành cho nhánh bảo trì dài hạn khi cần.

Chạy đầy đủ các kiểm tra giống [`.github/workflows/ci.yml`](.github/workflows/ci.yml) trước khi mở PR:

```bash
ruff check src tests app/main.py client/client.py client_launcher/launcher.py client_launcher/bootstrap.py
mypy src app/main.py client/client.py client_launcher/launcher.py client_launcher/bootstrap.py
bandit -r src app/main.py client/client.py client_launcher/launcher.py client_launcher/bootstrap.py -c pyproject.toml
pytest -v
```

---

## Agent Skills Đã Cài Đặt

Kho mã nguồn đóng gói sẵn **20 AI agent skills giấy phép MIT** dưới dạng file thật (không dùng symlink) tại [`.agents/skills/`](.agents/skills/), kèm commit SHA cố định và toàn văn giấy phép MIT trong [`.agents/skills/SOURCES.md`](.agents/skills/SOURCES.md):

| Skill / Bộ skill | Số lượng | Nguồn gốc | Mục đích |
| :--- | :---: | :--- | :--- |
| **`improve-codebase-architecture`** | 1 | `mattpocock/skills` | Quét codebase tìm cơ hội làm sâu module và xuất báo cáo HTML trực quan |
| **`codebase-design`** | 1 | `mattpocock/skills` | Bộ thuật ngữ chuẩn thiết kế deep module, seam và adapter |
| **`domain-modeling`** | 1 | `mattpocock/skills` | Duy trì `GLOSSARY.md` và các ADR gọn nhẹ trong `docs/adr/` |
| **`grilling`** | 1 | `mattpocock/skills` | Phản biện kế hoạch và đánh đổi kiến trúc |
| **`superpowers`** | 15 | `obra/superpowers` | Quy trình kỹ thuật khép kín (brainstorming, lập kế hoạch, TDD, debug, review, worktree, kiểm chứng) |
| **`security-audit`** | 1 | `cloudflare/security-audit-skill` | Phương pháp đánh giá bảo mật phòng thủ dựa trên mã nguồn kèm trình kiểm tra schema JSON |

---

## Giấy phép (License)

Dự án được phát hành theo giấy phép [MIT License](LICENSE.md).

---

<p align="center">
  Được phát triển với ❤️ bởi <a href="https://github.com/Chouwzi"><strong>@Chouwzi</strong></a> cùng sự hỗ trợ của <strong>Antigravity</strong>
</p>
