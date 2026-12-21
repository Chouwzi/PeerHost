<h1 align="center">PeerHost</h1>

<p align="center">
  <strong>Chia sẻ quyền chạy Minecraft Server giữa các người chơi, chỉ cần VPS điều phối giá rẻ</strong>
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

## Giới thiệu

**PeerHost** giúp một nhóm bạn thay phiên nhau làm **Host** cho cùng một thế giới Minecraft (**World**) mà không cần thuê VPS mạnh chạy 24/7. Một **Coordinator Server** viết bằng FastAPI (chỉ cần VPS 512 MB – 1 GB RAM) sẽ lo việc cấp khóa Host, lưu bản sao **World** theo từng **Snapshot**, xếp hạng máy dự phòng (**Standby**), và cung cấp trang quản trị web tùy chọn tại `/admin`. Khi có người chơi làm Host, máy tính của họ sẽ chạy server Minecraft tại chỗ và mở đường kết nối ra ngoài qua **Tunnel** mà không cần mở port modem hay lộ IP cá nhân.

Xem thêm từ điển thuật ngữ tại [GLOSSARY.md](GLOSSARY.md), ghi chép quyết định kỹ thuật tại [`docs/adr/`](docs/adr/) ([ADR 0001](docs/adr/0001-src-deep-module-architecture.md), [ADR 0002](docs/adr/0002-v3-anvil-delta-failover-admin.md), [ADR 0003](docs/adr/0003-world-scaling-packfile-pruner.md)) và lịch sử thay đổi tại [CHANGELOG.md](CHANGELOG.md).

---

## Điểm mới ở v3

1. **Đồng bộ theo chunk Anvil &amp; Snapshot nguyên vẹn (Giai đoạn 1)**
   - Chỉ tải lên/tải về các chunk thực sự thay đổi trong file vùng `.mca` (dùng mã băm `BLAKE3`, tách đúng mốc 4 KiB, không cần giải nén NBT). Các file lớn khác được chia theo khối 4 KiB / 64 KiB cố định (`fixed_64k`).
   - Gom nhiều **Blob** vào gói `PHB1` và chỉ nén `zstd` cho dữ liệu chưa nén (chunk type `3`, LZ4 type `4`, file JSON/text) — không nén lặp lại chunk GZIP/ZLIB hay file `.dat`.
   - Lưu từng mốc **Snapshot** (`rev`) tăng dần trong SQLite WAL (`snapshots.db`), dữ liệu **Blob** tách riêng tại `app/storage/blobs/`. Hỗ trợ tạm dừng ghi disk an toàn qua RCON cục bộ (`save-off` / `save-all flush` / `save-on`).
   - Đẩy thông báo thay đổi ngay lập tức qua SSE (`GET /world/events`, hỗ trợ nối tiếp bằng `Last-Event-ID`) thay vì hỏi lặp liên tục, kết hợp HTTP/2 (`h2`) trên client.
   - Máy mới hoàn toàn có thể tải nhanh bản nén `zstd` tar (`GET /world/snapshots/{rev}/archive`), có kiểm tra chặt chống path traversal và symlink khi giải nén.
   - Giữ tương thích ngược đầy đủ với các API v2; client v3 tự lùi về cách đồng bộ v2 nếu nối vào server v2.
2. **Chuyển Host nhanh, chặn ghi đè &amp; chọn loại Tunnel linh hoạt (Giai đoạn 2)**
   - Kênh điều khiển WebSocket (`WS /world/ws/control`, xác thực ở frame JSON đầu tiên, chặn `Origin` từ trình duyệt). Thời gian hết hạn bất đối xứng (`T_local = 4.0s < T_coord = 5.0s`): nếu mất mạng, Host cũ tự dừng trước khi server chuyển quyền cho máy **Standby** `#2`.
   - Chặn Host cũ ghi đè (split-brain) qua 4 lớp **Host Epoch**: số `host_epoch` tăng liên tục (khôi phục từ SQLite khi khởi động lại), kiểm tra `X-PeerHost-Epoch` / `expected_epoch` (trả `409 EPOCH_STALE` nếu cũ), kiểm tra khóa Host trong cùng lock ghi, và tách cổng slot proxy theo từng epoch.
   - Tự chấm điểm máy **Standby** chống khai khống băng thông (`0.35` độ mới Snapshot, `0.20` ping đo từ server, `0.20` tốc độ upload trần 100 Mbps, `0.15` RAM trống, `0.10` độ ổn định kết nối), kèm độ trễ nhận quyền rõ ràng (`#2`: `0.0s`, `#3`: `0.4s`, các máy khác: `1.0–1.8s`).
   - Thêm lệnh CLI `/handoff [target_peer_id]` (nhường Host chủ động) và `/snapshot [note]` (tạo mốc lưu thủ công).
   - Chọn loại **Tunnel** tùy nhu cầu: `cloudflared`, `rathole` (mã hóa Noise NK, ~8 MB RAM), `frp` (bắt buộc TLS, cổng động theo epoch), hoặc `none`. Hỗ trợ ghim mã băm SHA-256 của file thực thi qua `PEERHOST_TUNNEL_BIN_SHA256`.
   - Bộ **Game Proxy** chạy sẵn trên VPS trong [`deploy/`](deploy/README.md) (`minekube/gate` + `Quozul/PicoLimbo`): người chơi vào thẳng `mc.example.com:25565` bằng Minecraft gốc, không cần cài `cloudflared`, và không bị văng ra menu khi đổi Host (được giữ tạm trong phòng chờ trống PicoLimbo).
3. **Plugin Paper 1.21+ / 26.x Hot-Standby (Giai đoạn 3)**
   - Tùy chọn `standby_mode = "hot_paper"` với plugin trong [`plugins/peerhost-standby/`](plugins/peerhost-standby/README.md): giữ sẵn JVM Paper trên một map void rỗng và nạp map sinh tồn (hỗ trợ cả cấu trúc `<world>_nether`/`<world>_the_end` lẫn cấu trúc hợp nhất `dimensions/minecraft/...` của Minecraft `26.1+`) trong khoảng ~2–5 giây qua API loopback `127.0.0.1:25590` có ký HMAC-SHA256 (nhanh hơn nhiều so với mở JVM từ đầu ~8–15 giây).
4. **Trang quản trị VPS (`/admin`)**
   - Giao diện web gọn nhẹ (Preact 10 + TypeScript + Vite, ~52.4 KiB gzipped JS+CSS), đã build sẵn trong `src/peerhost/server/static/` nên **không cần cài Node.js trên VPS**.
   - Gồm 8 màn hình song ngữ **Anh / Việt** (`Overview`, `Failover`, `Snapshots`, `Files`, `Addons`, `Players`, `Console`, `Settings`), phím tắt `Ctrl/Cmd+K`, chế độ Sáng/Tối/Theo hệ thống đạt chuẩn tương phản WCAG 2.1 AA/AAA, CSP chặt (không có inline `style=` hay `<script>`) và không dùng emoji.
   - Mặc định **tắt hoàn toàn (trả HTTP `404`)** cho mọi đường dẫn `/admin` và `/admin/api/*` nếu chưa đặt `PEERHOST_ADMIN_KEY`.
5. **Mở rộng World đa GB, gói `.phpack` bất biến &amp; Công cụ dọn chunk Offline (v3.1)**
   - **Gói `.phpack` bất biến &amp; Auto-GC định kỳ:** Đóng gói **Blob** vào các file `.phpack` (`PHPK` v1, mục tiêu `16 MiB`) tại `app/storage/blobs/packs/` (`PEERHOST_PACK_BACKEND=local`, mặc định của `./setup.sh` không cần tài khoản ngoài), kết hợp tiến trình nền tự động dọn blob mồ côi và nén gọn pack phân mảnh (`PEERHOST_AUTO_GC_INTERVAL_SECONDS=300`) giúp loại bỏ lỗi cạn inode ext4 trên VPS nhỏ.
   - **Tùy chọn đẩy lưu trữ sang S3 / R2 / B2 / Garage (`PEERHOST_PACK_BACKEND=s3`):** Tích hợp ký AWS SigV4 thuần `httpx` (không cần `boto3`) và cấp link tải `Range` HTTP `206` có chữ ký (`POST /world/blobs/presign`) để máy **Standby** tải thẳng từ kho đối tượng qua client tách biệt không mang khóa PeerHost, có chống SSRF và kiểm tra mã băm `BLAKE3`.
   - **Gỡ mọi nút thắt cho World đa GB &amp; nhiều người chơi:** Nâng cấp SQLite Schema v2 (`file_versions` chống trùng lặp), tách khóa 2 pha (không giữ lock phiên khi ghi pack/nén), API manifest delta &amp; `manifest.zst` dạng stream, nén `zstd` khi gửi Snapshot (tới `64 MiB`), bỏ qua file không đổi trong `O(1)` &amp; đồng bộ theo đợt giới hạn RAM `64 MiB`, nâng trần cold-clone lên `64 GiB`, đồng bộ file tĩnh (`server.jar`, `ops.json`), cơ chế **Sync Lease** Top-K **Standby** (`PEERHOST_STANDBY_MAX_SYNC_PEERS=2`, máy dự bị `#4+` không tải blob nền), và chuyển người chơi song song trên Minekube Gate.
   - **Tùy chọn nén Canonical NBT (`codec=1`):** Bật `PEERHOST_CANONICAL_NBT_COMPRESSION=true` để client giải mã chunk cục bộ, lưu NBT gốc nén Zstd (giảm ~40–52% dung lượng gói, VPS không bao giờ giải nén NBT), khôi phục về ZLIB chuẩn type `2` trên đĩa và đạt **0 blob chunk phải tải lại** khi đổi Host dù khác mức nén ZLIB.
   - **Loại trừ rác mod/plugin &amp; Công cụ tỉa chunk an toàn Offline:** Tự động bỏ qua `DistantHorizons.sqlite*`, bản đồ web BlueMap/Dynmap/Squaremap/Pl3xMap, database CoreProtect, `.hprof`, file WAL/SHM và plugin backup trong `SyncPolicy`; kèm lệnh `peerhost-client prune-world` (mặc định `--dry-run` chỉ đọc) giúp tỉa chunk chưa có người ở và nén gọn `.mca` an toàn khi tắt server.

---

## Cài đặt nhanh trên VPS Linux (Khuyên dùng)

Chạy trình cài đặt tương tác trên VPS Linux để tự động sinh toàn bộ khóa bí mật và chứng chỉ TLS/Noise, bật sẵn lớp chống văng game (`Gate + PicoLimbo + frp/rathole`), cấu hình HTTPS tốc độ cao đi thẳng về VPS qua Caddy (hỗ trợ cả tên miền riêng lẫn chỉ có IP VPS qua `<ip>.sslip.io`), và xuất sẵn gói kết nối cho máy bạn bè:

```bash
git clone https://github.com/Chouwzi/PeerHost.git
cd PeerHost
./setup.sh
```

Các cờ hữu ích: `./setup.sh --lang vi`, `./setup.sh --dry-run` (ghi & kiểm tra cấu hình chưa khởi chạy), `./setup.sh --check` (kiểm tra sức khỏe dịch vụ), hoặc `./setup.sh --non-interactive --mode ip_sslip --ip <ip-vps>`.

---

## Yêu cầu phần cứng &amp; môi trường

### 1. VPS chạy Coordinator Server

VPS không chạy logic game hay tải chunk Minecraft nên không cần cấu hình cao.

| Thành phần | Tối thiểu (chỉ Coordinator) | Tối thiểu (kèm proxy `deploy/`) | Khuyên dùng |
| :--- | :--- | :--- | :--- |
| **CPU** | 1 vCPU (x86_64 / ARM64) | 1 vCPU (x86_64 / ARM64) | 2 vCPU |
| **RAM** | 512 MB | 512 MB (~95–170 MB dùng thực tế với `rathole` + Gate + PicoLimbo) | 1 GB – 2 GB |
| **Ổ cứng** | 5 GB SSD | 10 GB SSD | 20 GB+ SSD (tùy dung lượng map &amp; số Snapshot giữ lại) |
| **Mạng** | 20 Mbps | 50 Mbps | 100 Mbps+ không giới hạn |
| **Hệ điều hành** | Linux (Ubuntu 22.04/24.04, Debian 12) hoặc Windows | Linux (Ubuntu 24.04 / Debian 12 để dùng Docker host-loopback) | Ubuntu 24.04 LTS |
| **Môi trường** | Python 3.11+ | Python 3.12 + Docker Compose v2 | Python 3.12 + Caddy/Nginx HTTPS |

### 2. Máy tính người chơi làm Host

| Thành phần | Tối thiểu | Khuyên dùng |
| :--- | :--- | :--- |
| **CPU** | 4 nhân 3.0 GHz | 6 nhân 3.5 GHz+ |
| **RAM** | **8 GB** (cấp 4 GB cho Java `-Xmx4G`) | **16 GB** (cấp 8 GB cho Java `-Xmx8G`; thêm ~400–700 MB nếu bật `hot_paper`) |
| **Java** | **JDK 17** (Minecraft 1.20+) | **JDK 21 LTS** (Minecraft 1.20.5+/1.21+) hoặc **JDK 25 LTS** (Minecraft 26.x); tự tải từ Adoptium (`PEERHOST_JAVA_VERSION=17\|21\|25`) |
| **Ổ cứng** | 10 GB SSD / NVMe | 30 GB+ NVMe |
| **Tốc độ Upload** | **10 Mbps** (2–4 người chơi) | **50 Mbps+** (8+ người chơi) |
| **Hệ điều hành** | Windows 10/11 64-bit hoặc Linux | Windows 11 64-bit hoặc Ubuntu Linux |

> **Lưu ý RAM Java:** Bộ nhớ Java được cấu hình qua các tham số riêng (`jvm_min_memory`, `jvm_max_memory`, `server_jar`) thay vì chuỗi lệnh shell tự do (`start_command` cũ bị tắt mặc định).

---

## Luồng hoạt động tổng quan

```mermaid
sequenceDiagram
    autonumber
    actor Player as Người chơi Minecraft
    participant Gate as Game Proxy (Gate + PicoLimbo)
    participant Coord as Coordinator Server (FastAPI + SQLite WAL)
    actor Host as Host hiện tại (Epoch N)
    actor Standby as Máy Standby (#2)

    Host->>Coord: POST /world/session (X-API-Key) - Nhận Lease Lock
    Coord-->>Host: JWT HS256 + host_epoch N
    Host->>Coord: WS /world/ws/control (xác thực frame đầu, T_local=4s < T_coord=5s)
    Host->>Host: Mở Minecraft + Tunnel ra VPS (rathole / frp / cloudflared)
    Coord->>Gate: ConnectRPC RegisterServer (127.0.0.1:25600+slot)
    Player->>Gate: Vào mc.example.com:25565 (Minecraft gốc)
    Gate->>Host: Chuyển lưu lượng qua cổng loopback của tunnel

    Host->>Coord: POST /world/blobs/missing & /batch (BLAKE3, PHB1, zstd)
    Host->>Coord: POST /world/snapshots (expected_epoch=N)
    Coord-->>Standby: SSE GET /world/events (snapshot_committed rev=R)
    Standby->>Coord: POST /world/blobs/fetch (chỉ tải chunk thay đổi)

    Note over Gate,Standby: Khi gõ /handoff hoặc Host mất kết nối đột ngột
    Coord->>Gate: Chuyển tạm người chơi sang PicoLimbo
    Standby->>Coord: Nhận host_epoch N+1 & nạp map (cold / hot_paper)
    Coord->>Gate: Đăng ký slot mới & đưa người chơi quay lại map
```

*(Nếu để `PEERHOST_PROXY_ENABLED=false` và `PEERHOST_TUNNEL_PROVIDER=cloudflared`, chế độ v2 cũ vẫn hoạt động bình thường qua `127.0.0.1:2812`.)*

---

## Cài đặt nhanh

Cần **Python 3.11+** (CI kiểm thử trên **Python 3.12**). Tạo môi trường ảo trước:

```bash
git clone https://github.com/Chouwzi/PeerHost.git
cd PeerHost
python3 -m venv .venv
source .venv/bin/activate  # Windows PowerShell: .venv\Scripts\Activate.ps1
```

Cài nhóm gói theo vai trò bằng `pip` hoặc `uv`:

```bash
# Chỉ cài Coordinator Server (FastAPI >=0.135, uvicorn, PyJWT, httpx, blake3, zstandard, pyyaml)
pip install -e ".[server]"

# Chỉ cài Client (httpx, h2, websockets, blake3, zstandard, rich, watchfiles, psutil)
pip install -e ".[client]"

# Chỉ cài Launcher (rất gọn, không kéo các gói native v3)
pip install -e ".[launcher]"

# Cài đầy đủ (server + client + launcher)
pip install -e ".[all]"

# Đầy đủ + công cụ kiểm tra mã nguồn (pytest, ruff, mypy, bandit, types-PyYAML)
uv pip install -e ".[dev]"
```

Các file `requirements.txt` (server) và `client/requirements.txt` (client) luôn được giữ khớp với `pyproject.toml`.

### Lệnh chạy nhanh

| Vai trò | Lệnh cài sẵn | File shim tương thích cũ |
| :--- | :--- | :--- |
| **Trình cài đặt VPS** | `peerhost-setup` | `./setup.sh` |
| **Coordinator Server** | `peerhost-server` | `uvicorn app.main:app --host 0.0.0.0 --port 8000 --ws-max-size 65536 --limit-concurrency 256` |
| **Client** | `peerhost-client` | `python client/client.py` |
| **Launcher** | `peerhost-launcher` | `python client_launcher/launcher.py` |

### Dành cho người chơi Windows

1. Tải `PeerHost.exe` từ mục **[GitHub Releases](https://github.com/Chouwzi/PeerHost/releases/latest)**.
2. Đặt vào một thư mục riêng, điền `PEERHOST_SERVER_URL` và `PEERHOST_API_KEY` (qua biến môi trường hoặc `launcher.json`).
3. Mở `PeerHost.exe`, nhập tên máy/người chơi (`host_id`) và chờ đồng bộ xong.
4. Mở Minecraft để vào game:
   - **Nếu VPS có bật Game Proxy (`deploy/`):** nối thẳng vào `mc.example.com:25565`.
   - **Nếu dùng Cloudflare Tunnel kiểu cũ:** nối vào `127.0.0.1:2812`.

---

## Hướng dẫn dựng Server cho Admin

### 1. Tạo file cấu hình và khóa bí mật

Các file chứa khóa và dữ liệu chạy thật (`.env`, `app/settings.json`, `client/settings.json`, `app/storage/meta/*`, `app/storage/blobs/`) đều nằm trong `.gitignore`. Sao chép từ file mẫu:

```bash
cp .env.example .env
cp app/settings.example.json app/settings.json
cp client/settings.example.json client/settings.json
```

Tạo các khóa ngẫu nhiên riêng biệt (`PEERHOST_SECRET_KEY` ít nhất **32 ký tự**, `PEERHOST_API_KEY` ít nhất **24 ký tự**, và `PEERHOST_ADMIN_KEY` tùy chọn ít nhất **24 ký tự**, bắt buộc khác hai khóa trên):

```bash
openssl rand -hex 32  # PEERHOST_SECRET_KEY
openssl rand -hex 32  # PEERHOST_API_KEY
openssl rand -hex 32  # PEERHOST_ADMIN_KEY (để trống nếu muốn tắt /admin)
```

Điền vào `.env` rồi chạy server và kiểm tra:

```bash
peerhost-server
curl -fsS http://127.0.0.1:8000/health
# {"status":"ok"}
```

> [!CAUTION]
> **Lưu ý bảo mật — Đổi khóa cũ:** Commit cũ `f3adfc0` từng lưu một session JWT đã ký trong `app/storage/meta/session.json` trước khi bật kiểm tra thời hạn `exp`. Nếu bạn từng chạy server với `secret_key` cũ, **hãy đổi `PEERHOST_SECRET_KEY` (và các khóa dùng lại) ngay lập tức**.

### 2. Dựng Game Proxy &amp; Tunnel trên VPS (`deploy/`)

Để người chơi vào thẳng `mc.example.com:25565` và không bị mất kết nối khi đổi Host, hãy chạy bộ Docker Compose trong [`deploy/`](deploy/README.md):

- **`minekube/gate`**: Proxy Minecraft Java (`0.0.0.0:25565` mở công khai; API ConnectRPC chỉ nghe ở `127.0.0.1:8080`).
- **`Quozul/PicoLimbo`**: Phòng chờ void bằng Rust (`127.0.0.1:25570`).
- **Chọn 1 trong 2 profile tunnel**:
  - `--profile rathole` *(khuyên dùng cho VPS 512 MB)*: Mã hóa Noise NK (`:2333`, tốn ~8 MB RAM).
  - `--profile frp`: `frps` ép buộc TLS, mở cổng động theo từng epoch (`:7000`, `127.0.0.1:25600-25631`, tắt sẵn dashboard).
- Stack dùng `network_mode: host` để toàn bộ cổng nội bộ chỉ nằm trên `127.0.0.1`, tránh việc Docker bridge tự vượt tường lửa `ufw`.

Trên Coordinator, bật `PEERHOST_PROXY_ENABLED=true`, `PEERHOST_GATE_API_URL=http://127.0.0.1:8080` và `PEERHOST_TUNNEL_PROVIDER=frp` (mặc định, hoặc `rathole` / `none`). Xem chi tiết từng lệnh tạo khóa, render `envsubst`, `systemd`, Caddy HTTPS và `ufw` tại [`deploy/README.md`](deploy/README.md).

### 3. Cấu hình Tunnel trên máy Host (tách biệt khóa bí mật)

Máy **Host** chọn loại tunnel qua `PEERHOST_TUNNEL_PROVIDER=frp | rathole | none | cloudflared`:

- **`frp`** (mặc định — độ trễ thấp đi thẳng về VPS, mở cổng động theo từng lượt đổi Host với Gate, được bảo trì và vá bảo mật thường xuyên): điền `PEERHOST_TUNNEL_SERVER_ADDR`, `PEERHOST_TUNNEL_AUTH_TOKEN` và bật xác thực CA qua `PEERHOST_FRP_TLS_TRUSTED_CA_FILE`. Có thể ghim mã băm file chạy qua `PEERHOST_TUNNEL_BIN_SHA256` và tùy chỉnh cổng Minecraft cục bộ qua `PEERHOST_LOCAL_GAME_PORT` (tự đọc `server-port` trong `server.properties`, mặc định `25565`).
- **`rathole`** (cực nhẹ ~3–5 MB RAM trên VPS yếu `<= 512 MB`, mã hóa Noise bằng khóa công khai không cần tạo chứng chỉ TLS): điền `PEERHOST_TUNNEL_SERVER_ADDR`, `PEERHOST_TUNNEL_AUTH_TOKEN` và `PEERHOST_RATHOLE_REMOTE_PUBLIC_KEY` (dùng 32 slot cố định `slot-0`..`slot-31`).
- **`none`**: không tự mở tunnel (độ trễ thấp nhất nếu máy Host kết nối sẵn với VPS qua WireGuard/Tailscale hoặc mạng LAN).
- **`cloudflared`** (giữ tương thích ngược v2): dùng token riêng cấp cho Host qua `PEERHOST_TUNNEL_TOKEN` (truyền bằng biến môi trường, không hiện trên dòng lệnh) hoặc file cấu hình nằm ngoài `PEERHOST_WATCH_DIR`. Có thể ghim SHA-256 qua `PEERHOST_CLOUDFLARED_SHA256`. Mặc định chặn chạy file `cloudflared` nằm trong `watch_dir/cloudflared-tunnel/` (`PEERHOST_ALLOW_WORLD_CLOUDFLARED=false`).

> [!NOTE]
> **Xử lý cảnh báo nhầm PUA của Windows Defender (`WinError 225` với `frpc.exe` / `rathole.exe`):** Windows 11 Defender mặc định thường chặn nhầm file thực thi nguồn mở (`frpc.exe`, `rathole.exe`) là PUA. Không tắt toàn bộ Defender:
> 1. Tải bản phát hành chính thức vào `<base_dir>/runtime/` và kiểm tra mã băm bằng PowerShell (`Get-FileHash .\runtime\frpc.exe -Algorithm SHA256`), hoặc chạy `peerhost-launcher --check-tunnel --tunnel-provider frp` để kiểm tra SHA-256 và chẩn đoán `WinError 225`.
> 2. Ghim mã băm đã xác minh bằng `PEERHOST_TUNNEL_BIN_SHA256=<64-hex>` để PeerHost chặn mọi file bị sửa đổi, sau đó thêm ngoại lệ đúng phạm vi cho file đó (hoặc thư mục `runtime/`) trong **Windows Security -> Protection history / Exclusions**.
> 3. Hoặc đặt `PEERHOST_TUNNEL_PROVIDER=none` nếu máy Host đã nối sẵn qua Tailscale, WireGuard hoặc mạng LAN.

> [!NOTE]
> **Tương thích Minecraft `26.4.1` & Java 25 LTS:** PeerHost hỗ trợ Java `17`, `21` và `25` LTS (`PEERHOST_JAVA_VERSION=25`), tự loại bỏ cờ `-XX:+ZGenerational` đã bị gỡ trên JDK 24+/25 (JEP 490), và hỗ trợ cấu trúc thư mục `dimensions/minecraft/...` của Minecraft `26.1+` trong cả đồng bộ delta Anvil lẫn `PeerHostStandby`. Khi dùng Game Proxy trên VPS (`deploy/`), lưu ý bản `minekube/gate` `v0.84.17` hiện hỗ trợ tới Minecraft `26.4` (cập nhật tag Gate khi upstream phát hành hỗ trợ giao thức `26.4.1`).

> [!IMPORTANT]
> Tuyệt đối không đặt `cert.pem`, `config.yaml`, `forwarding.secret`, `paper-global.yml`, `rathole*.toml`, `frp*.toml`, `*.key`, `*.p12`/`*.pfx`/`*.jks`, `.env*` hay `<tunnel-uuid>.json` vào trong `app/storage/world_data/` hoặc `watch_dir`. `SyncPolicy` của server sẽ chặn các file khóa này khỏi danh sách đồng bộ để người chơi khác không tải được.

### 4. Plugin Paper 1.21+ / 26.x Hot-Standby (`plugins/peerhost-standby/`)

Nếu máy dự phòng chạy Paper 1.21+ / 26.x và dư khoảng ~400–700 MB RAM, bạn có thể giảm thời gian lên làm Host xuống còn ~2–5 giây:

1. Build plugin bằng Java 21 hoặc 25 LTS + Maven (`mvn -B clean package` tạo ra `target/peerhost-standby-3.0.0.jar`) và chép vào thư mục `plugins/` của server Paper dự phòng.
2. Cấu hình `generator: PeerHostStandby` cho map rỗng dự phòng `peerhost_void_standby` trong `bukkit.yml` (giữ `server.properties` ở map sinh tồn thật `level-name=world`), giữ khóa Velocity bên ngoài `world_dir`, và đặt `PEERHOST_STANDBY_MODE=hot_paper` trên client dự phòng.
3. Khi khởi chạy, `ClientApp` tự tạo khóa ngẫu nhiên tạm thời 32 byte (`PEERHOST_STANDBY_SECRET`) và truyền thẳng vào biến môi trường của tiến trình Paper để xác thực HMAC-SHA256 trên `127.0.0.1:25590`.

Nếu dùng Fabric, NeoForge, Forge, Vanilla hoặc không muốn giữ RAM nền, hãy dùng `PEERHOST_STANDBY_MODE=warm` (hoặc `off`). Xem hướng dẫn chi tiết tại [`plugins/peerhost-standby/README.md`](plugins/peerhost-standby/README.md).

### 5. Bật trang quản trị VPS (`/admin`)

Trang `/admin` **tắt sẵn mặc định (trả lỗi `404`)**. Để mở:

1. Tạo một khóa riêng (`>= 24` ký tự, khác `PEERHOST_SECRET_KEY` và `PEERHOST_API_KEY`):
   ```bash
   openssl rand -hex 32
   ```
2. Đặt `PEERHOST_ADMIN_KEY=<khóa>` trong môi trường chạy Coordinator (nên đặt sau HTTPS của Caddy hoặc Nginx).
3. Truy cập `https://your-peerhost-server.example.com/admin` và đăng nhập bằng `PEERHOST_ADMIN_KEY`.

**Cơ chế bảo vệ chính:**
- Đăng nhập cấp cookie `ph_admin` (`HttpOnly`, mặc định 8 giờ qua `PEERHOST_ADMIN_SESSION_TTL_SECONDS`) kèm `X-CSRF-Token` gắn với phiên cho mọi thao tác thay đổi dữ liệu. Không chấp nhận `X-API-Key` hay JWT của người chơi (`401`).
- Kiểm tra đúng `Origin` (scheme + host + port, chặn `Origin: null` và `Sec-Fetch-Site: cross-site`), bật CSP chặt (không inline style/script), gắn `Cache-Control: no-store` cho `/admin/api/*` và `index.html`.
- `PATCH /admin/api/settings` chỉ cho sửa 14 mục cấu hình an toàn (không lộ hay sửa khóa bí mật), lưu riêng vào `meta/admin_settings.json` với quyền `0o600`.
- Gửi lệnh console từ xa (`POST /admin/api/console/command`, giới hạn `15` lệnh/phút) **chỉ chạy nếu máy Host chủ động bật `PEERHOST_ALLOW_REMOTE_CONSOLE=true`** (mặc định `false`).
- Mọi thao tác quản trị được ghi vào nhật ký chỉ-thêm SQLite WAL (`meta/audit.db`).

**Build lại giao diện (chỉ cần khi sửa code trong `frontend/`, bản build sẵn đã có trong `src/peerhost/server/static/`):**

```bash
cd frontend
npm ci
npm run check  # tsc --noEmit && vite build && node scripts/verify-design.mjs
```

### 6. Mở rộng World đa GB, đẩy gói sang S3/R2 &amp; Tỉa chunk Offline

Mặc định, `./setup.sh` đặt `PEERHOST_PACK_BACKEND=local` và `PEERHOST_AUTO_GC_INTERVAL_SECONDS=300` — không cần tạo tài khoản cloud bên ngoài, vẫn tự đóng gói blob vào file `.phpack` (`16 MiB`) và tự động dọn rác / nén gọn pack phân mảnh.

- **Tùy chọn đẩy lưu trữ sang S3 / Cloudflare R2 / Backblaze B2 / Garage:** Để giảm tải ổ cứng VPS nhỏ, đặt `PEERHOST_PACK_BACKEND=s3` và điền `PEERHOST_PACK_S3_ENDPOINT`, `PEERHOST_PACK_S3_BUCKET`, `PEERHOST_PACK_S3_REGION`, `PEERHOST_PACK_S3_ACCESS_KEY_ID`, `PEERHOST_PACK_S3_SECRET_ACCESS_KEY` trong `.env` (hoặc `deploy/.env` khi dùng `./setup.sh`; giữ `PEERHOST_PACK_S3_ALLOW_INSECURE_HTTP=false`). Máy Standby sẽ tải trực tiếp từng đoạn byte bằng HTTPS `Range` GET đã ký mà không bao giờ gửi khóa PeerHost sang S3.
- **Công cụ tỉa chunk an toàn Offline (`peerhost-client prune-world`):** Tắt server Minecraft trước khi chạy. Lệnh mặc định chạy thử chỉ đọc (`--dry-run`), tự chặn nếu còn `session.lock` hoặc tiến trình Java đang mở map, bảo vệ vùng spawn, `/forceload`, vành đệm 1 chunk xuyên vùng, chunk `InhabitedTime < 0` (`MC-304719`), chunk ngoài `.mcc`, và tự dừng trước khi sửa đĩa nếu tỷ lệ xóa vượt `90%` (`--max-delete-ratio`):

```bash
# 1. Xem trước số chunk sẽ xóa và dung lượng tiết kiệm (mặc định dry-run, không sửa file)
peerhost-client prune-world --world-dir ./client/world --mode safe

# 2. Áp dụng chế độ an toàn (chỉ xóa InhabitedTime == 0) và nén gọn .mca nguyên tử
peerhost-client prune-world --world-dir ./client/world --mode safe --apply

# 3. Tùy chọn chế độ mạnh (<= 60 giây, vẫn bảo vệ TileEntities / block mod / thực thể đặt tên)
peerhost-client prune-world --world-dir ./client/world --mode aggressive --max-inhabited-seconds 60 --dry-run
```

---

## Tổng quan API &amp; Giao thức

### API cho Client, đồng bộ delta &amp; chuyển Host

| Method &amp; Path | Xác thực | Công dụng |
| :--- | :--- | :--- |
| `GET /health` | Không | Kiểm tra server còn sống (`{"status": "ok"}`) |
| `POST /world/session` | `X-API-Key` | Nhận **Lease Lock** làm Host, tăng `host_epoch`, cấp JWT HS256 |
| `GET /world/session` | `X-API-Key` / `Bearer` | Xem ai đang làm Host (`{"is_locked", "host_id"}` + `X-PeerHost-Epoch`) |
| `POST /world/session/heartbeat` | `Bearer <jwt>` | Gia hạn khóa Host (có kiểm tra epoch) |
| `DELETE /world/session` | `Bearer <jwt>` | Trả quyền Host |
| `POST /world/session/handoff` | `Bearer <jwt>` | Bắt đầu **Handoff** sang máy **Standby** |
| `GET /world/session/peers` | `X-API-Key` / `Bearer` | Xem danh sách peer đang nối &amp; bảng xếp hạng Standby |
| `GET /world/config` | `X-API-Key` / `Bearer` | Lấy **Sync Policy**, `protocol_version`, cấu hình tunnel &amp; Java |
| `GET /world/manifest` | `X-API-Key` / `Bearer` | Lấy manifest kiểu v2 (`ETag` / `304`) |
| `POST /world/files/{path}` | `Bearer <jwt>` + `X-File-Hash` | Tải lên nguyên file dạng stream (kiểm tra epoch, policy &amp; SHA-256) |
| `GET /world/files/{path}` | `X-API-Key` / `Bearer` | Tải file dạng stream (`O_NOFOLLOW`) |
| `DELETE /world/files/{path}` | `Bearer <jwt>` | Xóa file world cho phép sửa (`204`, kiểm tra epoch) |
| `POST /world/blobs/missing` | `Bearer <jwt>` | Hỏi server còn thiếu những mã `BLAKE3` nào |
| `POST /world/blobs/batch` | `Bearer <jwt>` | Gửi gói **Blob** `PHB1` (nén `zstd` chọn lọc) |
| `POST /world/blobs/fetch` | `X-API-Key` / `Bearer` | Tải gói **Blob** `PHB1` cho các chunk thay đổi |
| `POST /world/blobs/presign` | `X-API-Key` / `Bearer` | Cấp URL S3/R2 có chữ ký tải `Range` cho **Blob** trong pack (`no-store`) |
| `GET /world/blobs/{hash}` | `X-API-Key` / `Bearer` | Tải lẻ 1 **Blob** (`Cache-Control: immutable`, `304`) |
| `GET /world/snapshots` | `X-API-Key` / `Bearer` | Liệt kê các mốc **Snapshot** |
| `POST /world/snapshots` | `Bearer <jwt>` | Chốt **Snapshot** mới (hỗ trợ `Content-Encoding: zstd`, kiểm tra `expected_epoch`, trả `201`) |
| `GET /world/snapshots/latest` | `X-API-Key` / `Bearer` | Xem **Snapshot** mới nhất (`ETag` / `304`) |
| `GET /world/snapshots/{rev}` | `X-API-Key` / `Bearer` | Xem chi tiết 1 **Snapshot** |
| `GET /world/snapshots/{rev\|latest}/manifest.zst` | `X-API-Key` / `Bearer` | Tải stream manifest **Snapshot** nén `zstd` cho world lớn |
| `GET /world/snapshots/{base}/delta/{target\|latest}` | `X-API-Key` / `Bearer` | Tải manifest chênh lệch (delta) giữa hai mốc **Snapshot** |
| `GET /world/snapshots/{a}/diff/{b}` | `X-API-Key` / `Bearer` | So sánh thay đổi giữa 2 mốc **Snapshot** |
| `GET /world/snapshots/{rev\|latest}/archive` | `X-API-Key` / `Bearer` | Tải bản nén `application/zstd` tar cho máy tải mới |
| `GET /world/events` | `X-API-Key` / `Bearer` | Luồng sự kiện SSE (`Last-Event-ID`) |
| `WS /world/ws/control` | Frame JSON đầu | Heartbeat nhanh, thông số máy, handoff &amp; console tùy chọn |
| `GET /client/manifest`, `/client/files/{path}`, `/launcher/source` | `X-API-Key` / `Bearer` | Cập nhật client và **Launcher** |

### API trang quản trị (`/admin`, `/admin/api/*`)

Trả `404` khi chưa cấu hình `PEERHOST_ADMIN_KEY`. Xác thực bằng cookie `ph_admin` (kèm `X-CSRF-Token` cho thao tác ghi, trừ `/auth/login`):

- **Đăng nhập:** `POST /admin/api/auth/login`, `POST /admin/api/auth/logout`, `GET /admin/api/auth/me`
- **Giám sát &amp; Failover:** `GET /admin/api/telemetry`, `GET /admin/api/failover`, `POST /admin/api/failover/handoff`, `POST /admin/api/failover/release-lock`
- **Snapshot:** `GET /admin/api/snapshots`, `POST /admin/api/snapshots/trigger`, `POST /admin/api/snapshots/gc`, `GET /admin/api/snapshots/latest/archive`, so sánh &amp; khôi phục mốc cũ
- **File &amp; Plugin/Mod:** `/admin/api/files*` (duyệt, sửa file text, tạo thư mục, đổi tên, di chuyển, xóa, tải về, upload chia mảnh 4 MiB), `/admin/api/addons/{kind}*` (xem, tải lên JAR có đọc kiểm tra `plugin.yml`, bật/tắt, xóa)
- **Người chơi:** `GET /admin/api/players/live`, đưa về limbo / kick, `GET/POST/DELETE /admin/api/players/{list_name}` (hỗ trợ CIDR an toàn qua query param)
- **Cài đặt, Console &amp; Nhật ký:** `GET/PATCH /admin/api/settings` (14 mục cho phép), `POST /admin/api/console/command`, `GET /admin/api/audit` (chỉ thêm, không xóa), luồng SSE quản trị

---

## Các biến cấu hình chính

Mọi biến môi trường đều bắt đầu bằng `PEERHOST_` và ưu tiên hơn file JSON. Xem danh sách đầy đủ và giá trị mặc định tại [`.env.example`](.env.example).

| Biến môi trường | Áp dụng | Ý nghĩa | Mặc định |
| :--- | :--- | :--- | :--- |
| `PEERHOST_SECRET_KEY` | Server | **Bắt buộc.** Khóa ký JWT HS256 (tối thiểu 32 ký tự). | *(để trống)* |
| `PEERHOST_API_KEY` | Server / Client / Launcher | Khóa dùng chung gửi qua `X-API-Key` (tối thiểu 24 ký tự khi bật). | *(để trống)* |
| `PEERHOST_ADMIN_KEY` | Server | Khóa bật trang `/admin` (tối thiểu 24 ký tự, khác 2 khóa trên). Để trống = trả `404`. | *(để trống)* |
| `PEERHOST_BLOBS_DIR` | Server | Thư mục chứa **Blob** `BLAKE3` &amp; gói `.phpack` (tách riêng khỏi `world_data`). | `app/storage/blobs` |
| `PEERHOST_PACK_BACKEND` | Server | Kiểu lưu gói `.phpack` (`local` \| `s3` \| `loose`). | `local` |
| `PEERHOST_PACK_TARGET_BYTES` | Server | Kích thước mục tiêu mỗi file gói `.phpack` (byte). | `16777216` (16 MiB) |
| `PEERHOST_AUTO_GC_INTERVAL_SECONDS` | Server | Chu kỳ tự dọn rác &amp; nén gọn pack chạy nền (giây; `0` = tắt). | `300` |
| `PEERHOST_MAX_SNAPSHOT_COMMIT_RAW_BYTES` | Server | Dung lượng JSON tối đa sau giải nén khi chốt Snapshot (byte). | `67108864` (64 MiB) |
| `PEERHOST_STANDBY_MAX_SYNC_PEERS` | Server | Số máy Standby Top-K được cấp `sync_lease` (1..16). | `2` |
| `PEERHOST_PACK_S3_ENDPOINT` / `_BUCKET` / `_REGION` | Server | Địa chỉ, bucket &amp; region cho S3/R2/B2/Garage (`pack_backend=s3`). | *(để trống)* / `auto` |
| `PEERHOST_RETAIN_SNAPSHOTS` | Server | Số mốc **Snapshot** gần nhất được giữ khi dọn rác (GC). | `5` |
| `PEERHOST_SNAPSHOT_INTERVAL_SECONDS` | Server / Client | Chu kỳ tạo **Snapshot** định kỳ trên máy Host (giây). | `60` |
| `PEERHOST_WS_HEARTBEAT_INTERVAL` | Server / Client | Chu kỳ gửi tín hiệu sống qua WebSocket (giây). | `1.0` |
| `PEERHOST_WS_LEASE_TIMEOUT` | Server | Thời gian hết hạn khóa WS phía server `T_coord` (giây). | `5.0` |
| `PEERHOST_WS_LOCAL_LEASE_TIMEOUT` | Client | Thời gian tự hạ quyền phía Host `T_local` (nhỏ hơn `T_coord`). | `4.0` |
| `PEERHOST_PROXY_ENABLED` | Server | Bật điều khiển proxy Minekube Gate qua ConnectRPC. | `false` |
| `PEERHOST_GATE_API_URL` | Server | Địa chỉ API Gate trên loopback (ví dụ `http://127.0.0.1:8080`). | `""` |
| `PEERHOST_TUNNEL_PROVIDER` | Server / Client | Loại tunnel (`frp` \| `rathole` \| `none` \| `cloudflared`). | `frp` |
| `PEERHOST_SLOT_PORT_START` / `_COUNT` | Server | Dải cổng loopback đăng ký backend với Gate. | `25600` / `32` |
| `PEERHOST_DELTA_SYNC_ENABLED` | Client | Bật đồng bộ chunk Anvil v3. | `true` |
| `PEERHOST_CANONICAL_NBT_COMPRESSION` | Client | Tùy chọn nén Canonical NBT (`codec=1`) bằng Zstd phía client. | `false` |
| `PEERHOST_MAX_COLD_ARCHIVE_BYTES` | Client | Trần dung lượng bản nén cold-clone trước khi lùi về đồng bộ blob. | `68719476736` (64 GiB) |
| `PEERHOST_SYNC_RAM_BUDGET_BYTES` | Client | Ngân sách RAM mỗi đợt tải stream Snapshot phía client (byte). | `67108864` (64 MiB) |
| `PEERHOST_USE_HTTP2` | Client | Bật HTTP/2 khi đã cài gói `h2`. | `true` |
| `PEERHOST_RCON_ENABLED` / `_PORT` / `_PASSWORD` | Client | Bật RCON cục bộ để flush save sạch trước khi chụp Snapshot. | `false` / `25575` / *(để trống)* |
| `PEERHOST_OPT_IN_HOST` / `PEERHOST_REPORTED_UPLOAD_MBPS` | Client | Cho phép máy tham gia làm Host/Standby và khai tốc độ upload (trần 100 Mbps). | `true` / `20.0` |
| `PEERHOST_ALLOW_REMOTE_CONSOLE` | Client | Cho phép trang `/admin` gửi lệnh vào console máy Host. | `false` |
| `PEERHOST_TUNNEL_SERVER_ADDR` / `_AUTH_TOKEN` | Client | Địa chỉ `host:port` và token cho `rathole` / `frp`. | *(để trống)* |
| `PEERHOST_RATHOLE_REMOTE_PUBLIC_KEY` | Client | Khóa công khai Noise NK X25519 của `rathole`. | *(để trống)* |
| `PEERHOST_TUNNEL_BIN_SHA256` | Client | Mã băm SHA-256 tùy chọn kiểm tra trước khi chạy file tunnel. | *(để trống)* |
| `PEERHOST_STANDBY_MODE` | Client | Chế độ máy dự phòng (`off` \| `warm` \| `hot_paper`). | `off` |
| `PEERHOST_STANDBY_CONTROL_PORT` / `_DUMMY_WORLD` | Client | Cổng loopback và tên map void được bảo vệ của `PeerHostStandby`. | `25590` / `peerhost_void_standby` |

---

## Cấu trúc thư mục

```text
PeerHost/
├── src/peerhost/
│   ├── __init__.py                   # Thông tin package (__version__ = "3.0.0")
│   ├── shared/                       # Các module dùng chung
│   │   ├── anvil.py                  # Tách & ghép chunk file .mca và khối 4 KiB / 64 KiB
│   │   ├── files.py                  # Băm SHA-256 / BLAKE3, StatCache, ghi file nguyên tử
│   │   ├── nbt_codec.py              # Giải/nén NBT có giới hạn phía client & đọc metadata tỉa chunk
│   │   ├── paths.py                  # Kiểm tra đường dẫn, loopback, hostname, lệnh console
│   │   ├── phb1.py                   # Đóng gói hàng loạt PHB1 & nén zstd có chọn lọc
│   │   ├── policy.py                 # SyncPolicy & DistributionPolicy (chặn lộ khóa & rác mod)
│   │   ├── process.py                # Dừng cây tiến trình, đọc stream, ProcessTracker
│   │   ├── protocol.py               # Đường dẫn API & schema Pydantic v2
│   │   └── rcon.py                   # Client Source RCON cục bộ gọn nhẹ
│   ├── server/                       # Coordinator Server
│   │   ├── admin_auth.py             # Xác thực Admin key, cookie & CSRF
│   │   ├── admin_files.py            # Quản lý file an toàn, upload mảnh & đọc YAML plugin
│   │   ├── app.py                    # create_app(), vòng đời dịch vụ, Auto-GC, CSP & CLI server
│   │   ├── audit_log.py              # Nhật ký quản trị SQLite WAL (chỉ thêm)
│   │   ├── auth.py                   # TokenService dùng PyJWT (HS256, exp/iat/jti)
│   │   ├── config.py                 # ServerSettings & nạp admin_settings.json
│   │   ├── distribution.py           # Phân phối mã client cho Launcher
│   │   ├── election.py               # Chấm điểm Standby & cấp phép Top-K sync_lease
│   │   ├── event_bus.py              # Phát sự kiện SSE (world & admin)
│   │   ├── pack_store.py             # Đóng gói .phpack bất biến, LocalPackBackend & S3PackBackend SigV4
│   │   ├── proxy.py                  # ProxyPort & chuyển người chơi song song trên Minekube Gate
│   │   ├── rate_limit.py             # Giới hạn tần suất request
│   │   ├── session_store.py          # Khóa Lease Lock, cache stat nhanh & bộ đếm host_epoch
│   │   ├── snapshot_store.py         # Schema v2 file_versions, tích hợp packfile, nén gọn & GC
│   │   ├── telemetry.py              # Thu thập CPU/RAM/ổ đĩa (tùy chọn psutil)
│   │   ├── tunnel.py                 # Quản lý API tunnel phía server
│   │   ├── world_store.py            # Upload/download stream & cache manifest v2
│   │   ├── ws_hub.py                 # Quản lý WebSocket, handoff & chuyển tiếp console
│   │   ├── api/                      # Các router FastAPI (admin, deps, distribution, session, world)
│   │   └── static/                   # Trang Admin Preact đã build sẵn (đóng gói kèm wheel)
│   ├── client/                       # Ứng dụng Client
│   │   ├── api_client.py             # CoordinatorPort / ScalingCoordinatorPort & adapter httpx
│   │   ├── app.py                    # Vòng đời ClientApp, SSE/WS/Standby & lệnh CLI prune-world
│   │   ├── config.py                 # ClientSettings (bắt buộc HTTPS, tùy chọn v3/v3.1)
│   │   ├── game_server.py            # Chạy Java server có kiểm soát & flush save
│   │   ├── pruner.py                 # Công cụ tỉa chunk Anvil an toàn Offline & nén gọn .mca
│   │   ├── snapshot.py               # Chụp Snapshot định kỳ trên Host (fixed_64k, codec=1)
│   │   ├── standby.py                # Quản lý máy dự phòng warm / hot_paper
│   │   ├── state_machine.py          # Máy trạng thái client, độ trễ nhận quyền & sync_lease
│   │   ├── sync.py                   # Đồng bộ O(1), giới hạn RAM, presigned Range & file tĩnh
│   │   ├── tunnel.py                 # Quản lý tunnel đa nhà cung cấp (cloudflared/rathole/frp)
│   │   ├── ui.py                     # Hiển thị log & thanh tiến trình Rich
│   │   └── ws_control.py             # Kết nối WebSocket & bộ đếm tự hạ quyền T_local
│   ├── setup/                        # Trình cài đặt tương tác trên VPS Linux (peerhost-setup)
│   └── launcher/                     # Package Launcher gọn nhẹ (config, runtime, updater, main)
├── setup.sh                          # Script khởi chạy cài đặt nhanh trên VPS Linux
├── frontend/                         # Mã nguồn Admin SPA (Preact 10 + TS + Vite)
├── deploy/                           # Docker Compose cho VPS (Gate, PicoLimbo, rathole, frps, Caddy)
├── plugins/peerhost-standby/         # Plugin Java Paper 1.21+ Hot-Standby & SecuritySelfTest
├── app/                              # Shim server cũ, file mẫu & thư mục lưu trữ
├── client/                           # Shim client cũ, requirements.txt & file mẫu
├── client_launcher/                  # Bootstrapper, launcher.py độc lập & script build Windows
├── tests/                            # Bộ test unit & integration (pytest)
├── docs/adr/                         # Ghi chép quyết định kiến trúc (0001, 0002, 0003)
├── .agents/                          # Cấu hình môi trường & 23 agent skills + SOURCES.md
├── .github/workflows/ci.yml          # CI: Python, frontend Node 22, plugin Java 21
├── pyproject.toml                    # Cấu hình package, extras, wheel & công cụ QA
├── .env.example                      # Mẫu đầy đủ biến môi trường (để trống mọi khóa)
├── requirements.txt                  # Gói phụ thuộc của Coordinator Server
├── CHANGELOG.md                      # Lịch sử phát hành & hướng dẫn nâng cấp
├── CONTRIBUTING.md                   # Quy trình Gitflow & hướng dẫn đóng góp
├── GLOSSARY.md                       # Từ điển thuật ngữ chuẩn
└── LICENSE.md                        # Giấy phép MIT
```

---

## Quy trình Gitflow &amp; Kiểm tra trước khi mở PR

Dự án dùng **Gitflow** và **Conventional Commits** — xem chi tiết tại [CONTRIBUTING.md](CONTRIBUTING.md).

- **`main`**: Nhánh phát hành chính thức gắn tag `vX.Y.Z` (không push trực tiếp).
- **`develop`**: Nhánh tích hợp — mọi PR `feature/*` và `bugfix/*` đều gộp vào `develop`.
- **`release/*` &amp; `hotfix/*`**: Gộp vào `main` (gắn tag) và gộp ngược lại `develop`.

Chạy các lệnh kiểm tra giống [`.github/workflows/ci.yml`](.github/workflows/ci.yml):

```bash
# 1. Kiểm tra mã nguồn, bảo mật & test Python
ruff check src tests app/main.py client/client.py client_launcher/launcher.py client_launcher/bootstrap.py
mypy src app/main.py client/client.py client_launcher/launcher.py client_launcher/bootstrap.py
bandit -r src app/main.py client/client.py client_launcher/launcher.py client_launcher/bootstrap.py -c pyproject.toml
pytest -v

# 2. Kiểm tra giao diện Admin & dung lượng bundle (Node 22)
(cd frontend && npm ci && node scripts/verify-design.mjs && npx tsc --noEmit && npx vite build --outDir /tmp/ph-admin-ci-dist --emptyOutDir && rm -rf /tmp/ph-admin-ci-dist)

# 3. Kiểm tra bảo mật plugin Paper Standby (chạy offline với Java 21, không cần Maven)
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

## Agent Skills đi kèm

Kho mã lưu sẵn **23 AI agent skills** (21 MIT + 1 Apache-2.0 + 1 CC-BY-SA-4.0) dạng file thật (không dùng symlink) tại [`.agents/skills/`](.agents/skills/), ghi rõ commit SHA và giấy phép gốc trong [`.agents/skills/SOURCES.md`](.agents/skills/SOURCES.md):

| Skill / Bộ skill | Số lượng | Giấy phép | Nguồn gốc | Mục đích |
| :--- | :---: | :--- | :--- | :--- |
| **`improve-codebase-architecture`** | 1 | MIT | `mattpocock/skills` | Rà soát kiến trúc mã nguồn và xuất báo cáo HTML |
| **`codebase-design`** | 1 | MIT | `mattpocock/skills` | Bộ thuật ngữ thiết kế module sâu, seam và adapter |
| **`domain-modeling`** | 1 | MIT | `mattpocock/skills` | Cập nhật `GLOSSARY.md` và các file ADR trong `docs/adr/` |
| **`grilling`** | 1 | MIT | `mattpocock/skills` | Phản biện kế hoạch và các đánh đổi kỹ thuật |
| **`superpowers`** | 15 | MIT | `obra/superpowers` | Quy trình làm việc kỹ thuật (lên kế hoạch, TDD, sửa lỗi, review, kiểm chứng) |
| **`security-audit`** | 1 | MIT | `cloudflare/security-audit-skill` | Rà soát bảo mật dựa trên mã nguồn kèm kiểm tra schema JSON |
| **`frontend-design`** | 1 | Apache-2.0 | `anthropics/skills` | Hướng dẫn thiết kế giao diện rõ ràng, có chủ đích (giữ nguyên `LICENSE.txt`) |
| **`differential-review`** | 1 | CC-BY-SA-4.0 | `trailofbits/skills` | Rà soát bảo mật vi sai kèm kiểm tra hồi quy `git blame`, phạm vi ảnh hưởng và mô hình đối kháng (giữ nguyên `LICENSE`) |
| **`apple-design`** | 1 | MIT* | `dickwu/apple-design-skill` | Rà soát & xây dựng UI/UX theo Apple HIG, dịch thuật ngữ đa nền tảng, Liquid Glass và web build track (giữ nguyên `LICENSE` & `NOTICE.md`; `*` nội dung Apple HIG trong `references/hig/` không thuộc MIT) |

---

## Giấy phép

Dự án phát hành theo giấy phép [MIT License](LICENSE.md).

---

<p align="center">
  Phát triển bởi <a href="https://github.com/Chouwzi"><strong>@Chouwzi</strong></a> cùng sự hỗ trợ của <strong>Antigravity</strong>
</p>
