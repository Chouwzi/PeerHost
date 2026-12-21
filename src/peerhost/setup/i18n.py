"""Bilingual VI/EN message catalog for the PeerHost Linux setup wizard (zero emojis)."""

from __future__ import annotations

from peerhost.setup.models import Language

MESSAGES: dict[Language, dict[str, str]] = {
    "vi": {
        "banner_title": "PeerHost v3 -- Trinh cai dat nhanh cho VPS Linux",
        "banner_subtitle": (
            "Tu sinh khoa bi mat, bat san chong vang game, va mo public toc do cao."
        ),
        "lang_prompt": "Chon ngon ngu / Choose language ([1] Tieng Viet, [2] English)",
        "root_warning": (
            "CANH BAO BAO MAT: Ban dang chay truc tiep bang tai khoan root. "
            "Trinh cai dat se giu nguyen thu muc hien tai va cai tai cho theo yeu cau; "
            "neu muon an toan hon ve sau, nen chuyen sang tai khoan thuong."
        ),
        "probe_header": "Thong tin VPS phat hien duoc:",
        "probe_ram": "  RAM             : {ram}",
        "probe_user": "  Tai khoan chay  : {user}:{group} (UID={uid}, GID={gid})",
        "probe_docker": "  Docker Compose  : {status}",
        "probe_systemd": "  systemd         : {status}",
        "probe_ufw": "  UFW firewall    : {status}",
        "probe_ssh": "  Cong SSH        : {port}/tcp",
        "yes": "Co",
        "no": "Khong",
        "unknown": "Khong ro",
        "existing_header": "Phat hien da co cau hinh tai {path}. Ban muon lam gi?",
        "existing_opt_keep": "  [1] Cap nhat cau hinh va giu nguyen cac khoa bi mat cu (mac dinh)",
        "existing_opt_rotate": "  [2] Tao lai toan bo khoa bi mat va chung chi moi",
        "existing_opt_show": "  [3] Chi xem lai thong tin ket noi va duong dan goi moi",
        "existing_opt_check": "  [4] Kiem tra suc khoe he thong hien tai",
        "choose_prompt": "Nhap lua chon [{default}]: ",
        "invalid_choice": "Lua chon khong hop le. Vui long nhap lai.",
        "invalid_input": "Gia tri khong hop le: {error}",
        "mode_header": "Buoc 1/6 -- Chon che do mo public (luong game & world di thang ve VPS):",
        "mode_opt_domain": (
            "  [1] Ten mien rieng (Caddy cap HTTPS tu dong, HTTP/2 + HTTP/3 -- toc do toi da)"
        ),
        "mode_opt_ip": (
            "  [2] Chi co IP VPS, chua mua ten mien "
            "(HTTPS tu dong qua <ip>.sslip.io -- toc do toi da)"
        ),
        "mode_opt_lan": "  [3] Chi chay noi bo / LAN (HTTP truc tiep, khong can Caddy/SSL)",
        "domain_prompt": "Nhap ten mien da tro ve IP VPS (vi du: mc.example.com)",
        "api_domain_prompt": (
            "Ten mien rieng cho trang /admin & API (bo trong de dung chung {domain})"
        ),
        "ip_prompt": "Nhap dia chi IPv4 cong cong cua VPS",
        "ip_detected_hint": "IPv4 phat hien tu dong: {ip} (nhan Enter de xac nhan)",
        "lan_host_prompt": "Nhap IP LAN hoac localhost cua may chu",
        "antikick_header": "Buoc 2/6 -- Chong vang game khi doi Host (Gate + PicoLimbo):",
        "antikick_prompt": "Bat chong vang game khi doi Host (khuyen nghi)? [Y/n]: ",
        "tunnel_header": "Buoc 3/6 -- Chon loai tunnel noi tu may Host ve VPS:",
        "tunnel_opt_frp": "  [1] frp (nhanh, nhieu epoch, ma hoa TLS xac thuc CA){rec}",
        "tunnel_opt_rathole": "  [2] rathole (sieu nhe RAM cho VPS <= 512 MB, ma hoa Noise){rec}",
        "recommended_tag": " [Khuyen nghi cho VPS nay]",
        "backend_header": "Buoc 4/6 -- Chon loai server Minecraft ban se chay tren may Host:",
        "backend_opt_velocity": (
            "  [1] Paper / Purpur / Folia / Fabric / NeoForge (giu nguyen skin & UUID -- mac dinh)"
        ),
        "backend_opt_vanilla": (
            "  [2] Pure Vanilla server.jar (khong ho tro Velocity forwarding, UUID offline)"
        ),
        "online_mode_header": "Che do xac thuc tai khoan Minecraft (Minekube Gate):",
        "online_mode_prompt": (
            "Bat xac thuc Mojang chinh hang (onlineMode=true, khuyen nghi)? [Y/n]: "
        ),
        "offline_mode_warning": (
            "CANH BAO BAO MAT (Offline Mode): onlineMode=false va forceKeyAuthentication=false "
            "se tat xac thuc Mojang. Bat ky ai ket noi duoc toi cong 25565 deu co the gia mao ten "
            "nguoi choi (bao gom ca OP). Chi dung tren mang LAN/Tailscale/VPN tin cay hoac cai "
            "them plugin xac thuc."
        ),
        "admin_header": "Buoc 5/6 -- Trang web quan tri VPS (/admin):",
        "admin_prompt": "Bat trang web quan tri /admin va tu sinh mat khau? [Y/n]: ",
        "runtime_header": "Buoc 6/6 -- Cach chay PeerHost Coordinator (.venv):",
        "runtime_opt_systemd": "  [1] Dich vu systemd tu khoi dong cung VPS (khuyen nghi)",
        "runtime_opt_manual": "  [2] Chay thu cong qua script deploy/run-coordinator.sh",
        "ufw_prompt": (
            "Tu dong mo dung cac cong can thiet bang UFW (luon giu cong SSH {ssh_port}/tcp)? "
            "[y/N]: "
        ),
        "ufw_interface_prompt": (
            "Gioi han cac quy tac UFW theo card mang tuy chon "
            "(vi du: tailscale0, wg0; bo trong de ap dung moi card mang)"
        ),
        "review_header": "Tom tat cau hinh truoc khi thuc hien:",
        "review_api_url": "  Dia chi API / Sync   : {url}",
        "review_admin_url": "  Web quan tri /admin  : {url}",
        "review_mc_addr": "  Dia chi vao Minecraft: {addr}",
        "review_antikick": "  Chong vang game      : {val}",
        "review_tunnel": "  Tunnel               : {val}",
        "review_backend": "  Loai server MC       : {val}",
        "review_online_mode": "  Xac thuc Mojang      : {val}",
        "review_gate_quota": "  Gioi han ket noi Gate: {val}",
        "review_runtime": "  Chay Coordinator     : {val}",
        "review_ufw": "  Tuong lua UFW        : {val}",
        "review_ufw_interface": "  Card mang UFW        : {iface}",
        "review_ports": "  Cac cong cong cong   : {ports}",
        "confirm_apply": "Xac nhan ghi cau hinh va khoi chay? [Y/n]: ",
        "cancelled": "Da huy cai dat. Khong co thay doi nao duoc ap dung.",
        "docker_missing_warn": (
            "Luu y: Chua phat hien Docker Compose. Hay cai Docker roi chay lai ./setup.sh "
            "hoac chay thu cong: docker compose -f deploy/docker-compose.generated.yml "
            "--env-file deploy/.env up -d"
        ),
        "dry_run_note": (
            "Che do --dry-run: Da ghi & kiem chung file cau hinh, khong khoi dong dich vu that."
        ),
        "done_header": "Hoan tat cai dat PeerHost!",
        "failed_header": "Cai dat PeerHost THAT BAI -- hay khac phuc cac loi o tren va chay lai!",
        "failed_files_note": (
            "  Cac tep cau hinh da duoc ghi tai {path}, nhung co buoc khoi chay dich vu that bai."
        ),
        "done_mc": "  Vao Minecraft (ban be chi can nhap): {addr}",
        "done_admin": "  Trang quan tri /admin              : {url}",
        "done_admin_key": "  Mat khau /admin (hien 1 lan, luu tai deploy/.env): {key}",
        "done_admin_saved": (
            "  Mat khau /admin                    : Xem PEERHOST_ADMIN_KEY trong {path} (chmod 600)"
        ),
        "done_admin_disabled": "  Trang quan tri /admin              : Da tat",
        "done_bundle": "  Goi ket noi cho may Host/Du phong  : {path}",
        "done_guide": "  Huong dan chi tiet                 : {path}",
        "done_lan_warn": (
            "Luu y che do LAN: Chi dung trong mang noi bo tin cay; may client can co "
            "--allow-insecure-http (da bat san trong host-settings.json)."
        ),
        "done_le_note": (
            "Luu y HTTPS: Dam bao cong 80/tcp va 443/tcp da mo tren firewall cua nha cung cap VPS "
            "de Caddy tu cap chung chi SSL Let's Encrypt."
        ),
        "health_header": "Ket qua kiem tra suc khoe:",
        "health_coord": "  Coordinator (127.0.0.1:{port}/health): {status}",
        "health_gate": "  Gate ConnectRPC (127.0.0.1:8080)     : {status}",
        "health_https": "  HTTPS public ({url}/health)          : {status}",
        "port_conflict_warn": "CANH BAO: Phat hien cong dang bi tien trinh khac chiem: {ports}",
        "port_conflict_detail": "  - {detail}",
        "no_existing_install": (
            "Chua tim thay deploy/.env. Hay chay ./setup.sh de cai dat lan dau."
        ),
        "env_unreadable_err": (
            "Loi quyen truy cap: {path} ton tai nhung tai khoan hien tai khong doc duoc. "
            "Hay chay lai bang dung tai khoan so huu hoac chinh lai quyen tep truoc khi tiep tuc."
        ),
        "guide_title": (
            "PeerHost -- Huong dan ket noi nhanh (KHONG bo cac file nay vao thu muc world!)"
        ),
        "guide_players_hdr": "1. Cho nguoi choi binh thuong (chi vao choi Minecraft):",
        "guide_players_body": "   Mo Minecraft Java Edition -> Multiplayer -> nhap dia chi: {addr}",
        "guide_admin_hdr": "2. Trang web quan tri VPS (/admin):",
        "guide_admin_body": (
            "   Mo trinh duyet: {url}\n"
            "   Mat khau dang nhap nam trong deploy/.env (bien PEERHOST_ADMIN_KEY)."
        ),
        "guide_host_hdr": "3. Cho may tinh lam Host / Du phong (Linux, macOS, Windows):",
        "guide_host_body": (
            "   Chep thu muc client-onboarding nay sang may Host (NGOAI thu muc world).\n"
            "   Cai dat: pip install -e \".[client]\"\n"
            "   Linux / macOS:\n"
            "     peerhost-client --settings ./host-settings.json --host-id <ten-may>\n"
            "   Windows (PowerShell):\n"
            "     peerhost-client --settings .\\host-settings.json --host-id <ten-may>"
        ),
        "guide_velocity_hdr": "4. Cau hinh Velocity forwarding (chi danh cho may Host):",
        "guide_velocity_body": (
            "   Trong server.properties: dat online-mode=false VA server-ip=127.0.0.1\n"
            "   (tranh de cong backend mo ra mang LAN).\n"
            "   Doc khoa bi mat trong tep velocity-forwarding.secret (chmod 600, "
            "TUYET DOI khong bo vao world_dir hay gui cho nguoi choi thuong).\n"
            "   - Paper/Purpur: config/paper-global.yml -> proxies.velocity.enabled: true,\n"
            "     online-mode: true, secret: <noi-dung-velocity-forwarding.secret>\n"
            "   - Fabric: cai mod FabricProxy-Lite va dien cung secret do."
        ),
        "guide_velocity_offline_body": (
            "   Trong server.properties: dat online-mode=false VA server-ip=127.0.0.1\n"
            "   (tranh de cong backend mo ra mang LAN).\n"
            "   Doc khoa bi mat trong tep velocity-forwarding.secret (chmod 600, "
            "TUYET DOI khong bo vao world_dir hay gui cho nguoi choi thuong).\n"
            "   - Paper/Purpur (Che do Offline): config/paper-global.yml ->\n"
            "     proxies.velocity.enabled: true, proxies.velocity.online-mode: false,\n"
            "     secret: <noi-dung-velocity-forwarding.secret>\n"
            "   - Fabric: cai mod FabricProxy-Lite va dien cung secret do.\n"
            "   CANH BAO BAO MAT: Che do Offline tat xac thuc Mojang; chi su dung tren\n"
            "   mang LAN/Tailscale/VPN tin cay hoac voi plugin dang nhap."
        ),
        "guide_offline_warning": (
            "   CANH BAO BAO MAT: Che do Offline (onlineMode: false) da duoc bat tren Gate.\n"
            "   Khong mo cong 25565 cong khai khi chua co VPN/Tailscale hoac plugin xac thuc."
        ),
        "guide_vanilla_note": (
            "4. Ban da chon Pure Vanilla: dat online-mode=false va server-ip=127.0.0.1 "
            "trong server.properties (khong can Velocity secret)."
        ),
    },
    "en": {
        "banner_title": "PeerHost v3 -- Fast Interactive Linux VPS Setup",
        "banner_subtitle": (
            "Auto-generated secrets, zero-kick failover by default, and high-speed public HTTPS."
        ),
        "lang_prompt": "Chon ngon ngu / Choose language ([1] Tieng Viet, [2] English)",
        "root_warning": (
            "SECURITY NOTICE: Running directly as root. Setup will stay in the current directory "
            "as requested; for stronger isolation later, consider running under a non-root user."
        ),
        "probe_header": "Detected VPS environment:",
        "probe_ram": "  RAM             : {ram}",
        "probe_user": "  Runtime user    : {user}:{group} (UID={uid}, GID={gid})",
        "probe_docker": "  Docker Compose  : {status}",
        "probe_systemd": "  systemd         : {status}",
        "probe_ufw": "  UFW firewall    : {status}",
        "probe_ssh": "  SSH port        : {port}/tcp",
        "yes": "Yes",
        "no": "No",
        "unknown": "Unknown",
        "existing_header": "Existing configuration found at {path}. Choose an action:",
        "existing_opt_keep": "  [1] Update settings and preserve existing secrets (default)",
        "existing_opt_rotate": "  [2] Rotate all secrets and regenerate certificates",
        "existing_opt_show": "  [3] Print connection summary and onboarding path only",
        "existing_opt_check": "  [4] Run health checks on the current deployment",
        "choose_prompt": "Enter choice [{default}]: ",
        "invalid_choice": "Invalid choice. Please try again.",
        "invalid_input": "Invalid value: {error}",
        "mode_header": "Step 1/6 -- Choose public exposure mode (direct-to-VPS speed):",
        "mode_opt_domain": (
            "  [1] Custom domain (automatic Caddy HTTPS, HTTP/2 + HTTP/3 -- max speed)"
        ),
        "mode_opt_ip": (
            "  [2] VPS IPv4 only, no domain yet "
            "(automatic Caddy HTTPS via <ip>.sslip.io -- max speed)"
        ),
        "mode_opt_lan": "  [3] Local / LAN only (plain HTTP, no Caddy/SSL)",
        "domain_prompt": "Enter your domain pointing to this VPS (e.g., mc.example.com)",
        "api_domain_prompt": (
            "Optional separate domain for /admin & API (leave empty to share {domain})"
        ),
        "ip_prompt": "Enter this VPS's public IPv4 address",
        "ip_detected_hint": "Auto-detected IPv4: {ip} (press Enter to accept)",
        "lan_host_prompt": "Enter LAN IP or localhost for this host",
        "antikick_header": "Step 2/6 -- Zero-kick failover on host switch (Gate + PicoLimbo):",
        "antikick_prompt": "Enable zero-kick failover (recommended)? [Y/n]: ",
        "tunnel_header": "Step 3/6 -- Choose Host-to-VPS reverse tunnel provider:",
        "tunnel_opt_frp": "  [1] frp (fast, dynamic per-epoch slots, CA-verified TLS){rec}",
        "tunnel_opt_rathole": (
            "  [2] rathole (ultra-low RAM for <= 512 MB VPS, Noise encryption){rec}"
        ),
        "recommended_tag": " [Recommended for this VPS]",
        "backend_header": "Step 4/6 -- Choose Minecraft server type running on Host PCs:",
        "backend_opt_velocity": (
            "  [1] Paper / Purpur / Folia / Fabric / NeoForge (real skins & UUIDs -- default)"
        ),
        "backend_opt_vanilla": (
            "  [2] Pure Vanilla server.jar (no Velocity forwarding, offline UUIDs)"
        ),
        "online_mode_header": "Minecraft account authentication (Minekube Gate):",
        "online_mode_prompt": (
            "Require Mojang online authentication (onlineMode=true, recommended)? [Y/n]: "
        ),
        "offline_mode_warning": (
            "SECURITY WARNING (Offline Mode): onlineMode=false and forceKeyAuthentication=false "
            "disable Mojang authentication. Anyone who can reach port 25565 can impersonate any "
            "username (including server OPs). Use ONLY on trusted LAN/Tailscale/VPN networks or "
            "with a dedicated authentication plugin."
        ),
        "admin_header": "Step 5/6 -- VPS Admin Web Dashboard (/admin):",
        "admin_prompt": "Enable /admin dashboard and auto-generate admin password? [Y/n]: ",
        "runtime_header": "Step 6/6 -- Coordinator runtime (.venv):",
        "runtime_opt_systemd": "  [1] systemd service (recommended, lowest RAM)",
        "runtime_opt_manual": "  [2] Manual script via deploy/run-coordinator.sh",
        "ufw_prompt": (
            "Automatically configure UFW for required ports only "
            "(always allows SSH {ssh_port}/tcp)? [y/N]: "
        ),
        "ufw_interface_prompt": (
            "Optional UFW network interface scope "
            "(e.g., tailscale0, wg0; leave empty for all interfaces)"
        ),
        "review_header": "Review configuration before applying:",
        "review_api_url": "  Coordinator API URL  : {url}",
        "review_admin_url": "  Admin dashboard URL  : {url}",
        "review_mc_addr": "  Minecraft join addr  : {addr}",
        "review_antikick": "  Zero-kick failover   : {val}",
        "review_tunnel": "  Reverse tunnel       : {val}",
        "review_backend": "  Minecraft backend    : {val}",
        "review_online_mode": "  Mojang online mode   : {val}",
        "review_gate_quota": "  Gate quota profile   : {val}",
        "review_runtime": "  Coordinator runtime  : {val}",
        "review_ufw": "  UFW firewall         : {val}",
        "review_ufw_interface": "  UFW interface scope  : {iface}",
        "review_ports": "  Public ports         : {ports}",
        "confirm_apply": "Write configuration and start services? [Y/n]: ",
        "cancelled": "Setup cancelled. No changes were applied.",
        "docker_missing_warn": (
            "Notice: Docker Compose not detected. Install Docker and re-run ./setup.sh, "
            "or run: docker compose -f deploy/docker-compose.generated.yml "
            "--env-file deploy/.env up -d"
        ),
        "dry_run_note": (
            "Dry-run mode: configuration files written and validated; no live services started."
        ),
        "done_header": "PeerHost setup complete!",
        "failed_header": "PeerHost setup FAILED -- resolve the errors above and re-run!",
        "failed_files_note": (
            "  Config files were written under {path}, but one or more setup steps failed."
        ),
        "done_mc": "  Minecraft join address             : {addr}",
        "done_admin": "  Admin dashboard (/admin)           : {url}",
        "done_admin_key": "  Admin password (shown once, saved in deploy/.env): {key}",
        "done_admin_saved": (
            "  Admin password                     : See PEERHOST_ADMIN_KEY in {path} (chmod 600)"
        ),
        "done_admin_disabled": "  Admin dashboard (/admin)           : Disabled",
        "done_bundle": "  Host/Standby onboarding bundle     : {path}",
        "done_guide": "  Quick connect guide                : {path}",
        "done_lan_warn": (
            "LAN mode notice: Use only on trusted local networks; clients require "
            "--allow-insecure-http (already enabled in host-settings.json)."
        ),
        "done_le_note": (
            "HTTPS notice: Ensure ports 80/tcp and 443/tcp are open in your VPS cloud firewall "
            "so Caddy can provision Let's Encrypt certificates."
        ),
        "health_header": "Health check summary:",
        "health_coord": "  Coordinator (127.0.0.1:{port}/health): {status}",
        "health_gate": "  Gate ConnectRPC (127.0.0.1:8080)     : {status}",
        "health_https": "  Public HTTPS ({url}/health)          : {status}",
        "port_conflict_warn": "WARNING: Required ports already in use by another process: {ports}",
        "port_conflict_detail": "  - {detail}",
        "no_existing_install": (
            "No deploy/.env found yet. Run ./setup.sh to perform initial setup."
        ),
        "env_unreadable_err": (
            "Permission error: {path} exists but cannot be read by the current user. "
            "Fix ownership/permissions or re-run as the owning user before continuing."
        ),
        "guide_title": (
            "PeerHost -- Quick Connect Guide (NEVER place these files inside world_dir!)"
        ),
        "guide_players_hdr": "1. Regular Minecraft players:",
        "guide_players_body": "   Open Minecraft Java Edition -> Multiplayer -> enter: {addr}",
        "guide_admin_hdr": "2. VPS Admin Web Dashboard (/admin):",
        "guide_admin_body": (
            "   Open in browser: {url}\n"
            "   Admin password is stored in deploy/.env (PEERHOST_ADMIN_KEY)."
        ),
        "guide_host_hdr": "3. Host / Standby PCs (Linux, macOS, Windows):",
        "guide_host_body": (
            "   Copy this client-onboarding folder to the Host PC (strictly OUTSIDE world_dir).\n"
            "   Install client: pip install -e \".[client]\"\n"
            "   Linux / macOS:\n"
            "     peerhost-client --settings ./host-settings.json --host-id <your-name>\n"
            "   Windows (PowerShell):\n"
            "     peerhost-client --settings .\\host-settings.json --host-id <your-name>"
        ),
        "guide_velocity_hdr": "4. Velocity forwarding setup (Host PCs ONLY):",
        "guide_velocity_body": (
            "   In server.properties: set online-mode=false AND server-ip=127.0.0.1\n"
            "   (prevents exposing the unauthenticated backend on your Host LAN).\n"
            "   Read the secret from velocity-forwarding.secret (chmod 600; NEVER store "
            "in world_dir or share with regular players).\n"
            "   - Paper/Purpur: config/paper-global.yml -> proxies.velocity.enabled: true,\n"
            "     online-mode: true, secret: <contents of velocity-forwarding.secret>\n"
            "   - Fabric: install FabricProxy-Lite and configure the same secret."
        ),
        "guide_velocity_offline_body": (
            "   In server.properties: set online-mode=false AND server-ip=127.0.0.1\n"
            "   (prevents exposing the unauthenticated backend on your Host LAN).\n"
            "   Read the secret from velocity-forwarding.secret (chmod 600; NEVER store "
            "in world_dir or share with regular players).\n"
            "   - Paper/Purpur (Offline Mode): config/paper-global.yml ->\n"
            "     proxies.velocity.enabled: true, proxies.velocity.online-mode: false,\n"
            "     secret: <contents of velocity-forwarding.secret>\n"
            "   - Fabric: install FabricProxy-Lite and configure the same secret.\n"
            "   SECURITY WARNING: Offline mode disables Mojang authentication; use ONLY\n"
            "   on trusted LAN/Tailscale/VPN networks or with an authentication plugin."
        ),
        "guide_offline_warning": (
            "   SECURITY WARNING: Offline mode (onlineMode: false) is enabled on Gate.\n"
            "   Do not expose port 25565 publicly without VPN/Tailscale or an auth plugin."
        ),
        "guide_vanilla_note": (
            "4. Pure Vanilla mode selected: set online-mode=false and server-ip=127.0.0.1 "
            "in server.properties (no Velocity secret needed)."
        ),
    },
}


def tr(msg_id: str, lang: Language = "vi", /, **kwargs: object) -> str:
    """Format a localized setup message without emojis."""
    catalog = MESSAGES.get(lang, MESSAGES["vi"])
    template = catalog[msg_id]
    return template.format(**kwargs) if kwargs else template
