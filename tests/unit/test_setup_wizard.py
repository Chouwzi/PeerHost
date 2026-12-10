"""Unit and integration tests for PeerHost Linux Interactive Setup Wizard and client CA compat."""

from __future__ import annotations

import subprocess
import sys
import tomllib
from pathlib import Path, PureWindowsPath

import pytest

from peerhost.client.config import ClientSettings
from peerhost.client.tunnel import render_frpc_toml


class TestTask1ClientCompatibility:
    """Task 1: Lazy client package exports, relative CA resolution, and Windows POSIX CA paths."""

    def test_client_config_importable_without_client_only_deps(self) -> None:
        """Importing ClientSettings must work on a VPS with only .[server] installed."""
        script = (
            "import builtins, sys\n"
            "real_import = builtins.__import__\n"
            "blocked = {'watchfiles', 'rich', 'pyfiglet', 'psutil', 'websockets'}\n"
            "def guarded(name, *args, **kwargs):\n"
            "    if name.split('.')[0] in blocked:\n"
            "        raise ModuleNotFoundError(f'blocked {name}')\n"
            "    return real_import(name, *args, **kwargs)\n"
            "builtins.__import__ = guarded\n"
            "from peerhost.client.config import ClientSettings\n"
            "assert ClientSettings.__name__ == 'ClientSettings'\n"
        )
        proc = subprocess.run(  # noqa: S603
            [sys.executable, "-c", script],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, f"stderr:\n{proc.stderr}"

    def test_client_settings_resolves_relative_frp_ca_against_base_dir_and_rejects_world_dir(
        self,
        tmp_path: Path,
    ) -> None:
        """Relative frp_tls_trusted_ca_file anchors to base_dir and refuses watch_dir paths."""
        settings = ClientSettings.load(
            base_dir=tmp_path,
            server_url="https://coord.example.com",
            frp_tls_trusted_ca_file="./ca.crt",
        )
        expected = (tmp_path.resolve() / "ca.crt").as_posix()
        assert settings.frp_tls_trusted_ca_file == expected

        with pytest.raises(ValueError, match="watch_dir|world"):
            ClientSettings.load(
                base_dir=tmp_path,
                server_url="https://coord.example.com",
                frp_tls_trusted_ca_file="./world/ca.crt",
            )

    def test_render_frpc_toml_normalizes_windows_purepath_and_still_rejects_raw_backslash(
        self,
    ) -> None:
        """Path objects normalize to POSIX slashes while raw string inputs still reject \\."""
        win_ca = PureWindowsPath(r"C:\Users\alice\peerhost\ca.crt")
        rendered = render_frpc_toml(
            server_addr="vps.example.com:7000",
            auth_token="clean-token",
            host_id="node-win",
            epoch=1,
            slot_port=25600,
            trusted_ca_file=win_ca,
        )
        parsed = tomllib.loads(rendered)
        assert parsed["transport"]["tls"]["trustedCaFile"] == "C:/Users/alice/peerhost/ca.crt"

        with pytest.raises(ValueError, match="trusted_ca_file"):
            render_frpc_toml(
                server_addr="vps.example.com:7000",
                auth_token="clean-token",
                host_id="node-win",
                epoch=1,
                slot_port=25600,
                trusted_ca_file=r"ca\bad.pem",
            )


class TestTask2ModelsProbeI18n:
    """Task 2: SetupPlan models, SystemProbe parsing, and VI/EN catalog parity."""

    def test_ipv4_to_sslip_hostname_and_validation(self) -> None:
        from peerhost.setup.models import ipv4_to_sslip_hostname

        assert ipv4_to_sslip_hostname("203.0.113.42") == "203-0-113-42.sslip.io"
        for bad in ("", "not-an-ip", "2001:db8::1", "999.1.1.1", "1.2.3.4;rm -rf /"):
            with pytest.raises(ValueError):
                ipv4_to_sslip_hostname(bad)

    def test_setup_plan_derived_urls_and_safe_ufw_ports(self) -> None:
        from peerhost.setup.models import SetupPlan

        plan_domain = SetupPlan(
            public_mode="domain",
            domain="mc.example.com",
            anti_kick=True,
            tunnel_provider="frp",
            backend_kind="velocity",
            enable_admin=True,
            coordinator_runtime="systemd",
        )
        assert plan_domain.public_api_host == "mc.example.com"
        assert plan_domain.public_api_url == "https://mc.example.com"
        assert plan_domain.game_hostname == "mc.example.com"
        assert plan_domain.needs_caddy is True
        assert plan_domain.needs_docker is True
        assert plan_domain.coordinator_bind_host == "127.0.0.1"
        ufw_ports = plan_domain.required_ufw_ports(ssh_port=2222)
        assert ("2222/tcp", "SSH") in ufw_ports
        assert ("80/tcp", "Caddy HTTP (Let's Encrypt)") in ufw_ports
        assert ("443/tcp", "Caddy HTTPS (HTTP/2)") in ufw_ports
        assert ("443/udp", "Caddy HTTPS (HTTP/3)") in ufw_ports
        assert ("25565/tcp", "Minekube Gate Minecraft proxy") in ufw_ports
        assert ("7000/tcp", "frps TLS tunnel control") in ufw_ports
        port_specs = {spec for spec, _ in ufw_ports}
        assert "8000/tcp" not in port_specs
        assert "8080/tcp" not in port_specs
        assert "25570/tcp" not in port_specs
        assert "25600/tcp" not in port_specs

        plan_ip = SetupPlan(
            public_mode="ip_sslip",
            public_ipv4="203.0.113.42",
            anti_kick=True,
            tunnel_provider="rathole",
            backend_kind="vanilla",
        )
        assert plan_ip.public_api_host == "203-0-113-42.sslip.io"
        assert plan_ip.public_api_url == "https://203-0-113-42.sslip.io"
        assert plan_ip.game_hostname == "203-0-113-42.sslip.io"
        assert plan_ip.tunnel_host == "203.0.113.42"
        assert ("2333/tcp", "rathole Noise tunnel control") in plan_ip.required_ufw_ports(22)

        plan_lan = SetupPlan(
            public_mode="lan",
            lan_host="192.168.1.50",
            anti_kick=False,
            tunnel_provider="none",
            coordinator_runtime="manual",
        )
        assert plan_lan.needs_caddy is False
        assert plan_lan.needs_docker is False
        assert plan_lan.coordinator_bind_host == "0.0.0.0"  # noqa: S104
        assert plan_lan.public_api_url == "http://192.168.1.50:8000"
        assert ("8000/tcp", "PeerHost Coordinator (LAN HTTP)") in plan_lan.required_ufw_ports(22)

    def test_probe_meminfo_env_parsing_and_ssh_port(self, tmp_path: Path) -> None:
        from peerhost.setup.models import SystemProbe
        from peerhost.setup.probe import detect_ssh_port, parse_env_file, parse_meminfo_mib

        meminfo = "MemTotal:         524288 kB\nMemFree:          123456 kB\n"
        assert parse_meminfo_mib(meminfo) == 512

        probe_low = SystemProbe(
            total_ram_mib=512,
            target_uid=1000,
            target_gid=1000,
            target_user="ubuntu",
            target_group="ubuntu",
            is_direct_root=False,
            has_docker=True,
            has_docker_compose=True,
            docker_needs_sudo=False,
            has_systemd=True,
            has_ufw=True,
            ssh_port=22,
            existing_env_path=None,
            existing_env={},
            detected_public_ipv4=None,
        )
        assert probe_low.recommended_tunnel == "rathole"

        probe_high = SystemProbe(
            total_ram_mib=1024,
            target_uid=0,
            target_gid=0,
            target_user="root",
            target_group="root",
            is_direct_root=True,
            has_docker=True,
            has_docker_compose=True,
            docker_needs_sudo=False,
            has_systemd=True,
            has_ufw=False,
            ssh_port=2222,
            existing_env_path=None,
            existing_env={},
            detected_public_ipv4="203.0.113.42",
        )
        assert probe_high.recommended_tunnel == "frp"

        # Review Focus #1: malformed lines, comments, quoted values, export prefix.
        env_file = tmp_path / ".env"
        env_file.write_text(
            "# comment\n"
            "\n"
            "MALFORMED_LINE_WITHOUT_EQUALS\n"
            'export PEERHOST_SECRET_KEY="abc123"\n'
            "PEERHOST_API_KEY='xyz789'\n"
            "PEERHOST_GAME_HOSTNAME=mc.example.com # inline ignored only if clean\n"
            "PEERHOST_PORT=8000\n",
            encoding="utf-8",
        )
        parsed = parse_env_file(env_file)
        assert parsed["PEERHOST_SECRET_KEY"] == "abc123"
        assert parsed["PEERHOST_API_KEY"] == "xyz789"
        assert parsed["PEERHOST_PORT"] == "8000"
        assert "MALFORMED_LINE_WITHOUT_EQUALS" not in parsed

        # SSH port priority: $SSH_CONNECTION -> sshd_config -> 22
        sshd = tmp_path / "sshd_config"
        sshd.write_text("# Port 22\nPort 2200\n", encoding="utf-8")
        assert detect_ssh_port("10.0.0.1 55555 10.0.0.2 2222", sshd_config=sshd) == 2222
        assert detect_ssh_port(None, sshd_config=sshd) == 2200
        assert detect_ssh_port("garbage", sshd_config=tmp_path / "missing") == 22

    def test_i18n_catalog_parity_and_zero_emojis(self) -> None:
        import re

        from peerhost.setup.i18n import MESSAGES, tr

        assert set(MESSAGES["vi"]) == set(MESSAGES["en"])
        emoji_re = re.compile(r"[\U0001F300-\U0001FAFF\u2600-\u27BF]")
        for lang in ("vi", "en"):
            for key, val in MESSAGES[lang].items():
                assert not emoji_re.search(val), f"Emoji found in {lang}.{key}: {val!r}"
        assert "PeerHost" in tr("banner_title", "vi")
        assert "PeerHost" in tr("banner_title", "en")


class TestTask3CryptoAndPki:
    """Task 3: Secret generation, idempotent reuse/rotation, Ed25519 FRP PKI, X25519 rathole."""

    def test_generate_secrets_distinct_reuse_partial_and_rotate(self) -> None:
        from peerhost.setup.crypto import generate_secrets
        from peerhost.setup.models import SetupPlan

        plan = SetupPlan(
            public_mode="domain",
            domain="mc.example.com",
            anti_kick=True,
            tunnel_provider="frp",
            backend_kind="velocity",
            enable_admin=True,
        )
        fresh = generate_secrets(plan)
        assert len(fresh.secret_key) == 64
        assert len(fresh.api_key) == 64
        assert len(fresh.admin_key) == 64
        assert len(fresh.velocity_secret) == 48
        assert len(fresh.frps_token) == 64
        assert len({fresh.secret_key, fresh.api_key, fresh.admin_key}) == 3
        assert fresh.rathole_token == ""

        # Review Focus #1: partial / placeholder existing .env preserves valid keys, replaces bad.
        partial_existing = {
            "PEERHOST_SECRET_KEY": fresh.secret_key,
            "PEERHOST_API_KEY": "changeme-too-short",
            "PEERHOST_ADMIN_KEY": fresh.secret_key,  # collides with secret_key -> must regenerate
            "PEERHOST_VELOCITY_SECRET": fresh.velocity_secret,
            "PEERHOST_FRPS_TOKEN": fresh.frps_token,
        }
        reused = generate_secrets(plan, existing=partial_existing, rotate=False)
        assert reused.secret_key == fresh.secret_key
        assert reused.velocity_secret == fresh.velocity_secret
        assert reused.frps_token == fresh.frps_token
        assert reused.api_key != "changeme-too-short"
        assert len(reused.api_key) == 64
        assert reused.admin_key != fresh.secret_key
        assert len({reused.secret_key, reused.api_key, reused.admin_key}) == 3

        # Rotation replaces every key.
        rotated = generate_secrets(plan, existing=partial_existing, rotate=True)
        assert rotated.secret_key != fresh.secret_key
        assert rotated.velocity_secret != fresh.velocity_secret
        assert rotated.frps_token != fresh.frps_token

        # Vanilla + admin disabled leaves optional secrets empty.
        vanilla_plan = SetupPlan(
            public_mode="lan",
            anti_kick=True,
            tunnel_provider="rathole",
            backend_kind="vanilla",
            enable_admin=False,
        )
        van_sec = generate_secrets(vanilla_plan)
        assert van_sec.admin_key == ""
        assert van_sec.velocity_secret == ""
        assert len(van_sec.rathole_token) == 64
        assert van_sec.rathole_private_key and van_sec.rathole_public_key

    def test_generate_rathole_keypair_valid_x25519(self) -> None:
        import base64

        from cryptography.hazmat.primitives.asymmetric.x25519 import X25519PrivateKey
        from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

        from peerhost.setup.crypto import generate_rathole_keypair

        priv_b64, pub_b64 = generate_rathole_keypair()
        priv_bytes = base64.b64decode(priv_b64)
        pub_bytes = base64.b64decode(pub_b64)
        assert len(priv_bytes) == 32
        assert len(pub_bytes) == 32
        derived_pub = X25519PrivateKey.from_private_bytes(priv_bytes).public_key().public_bytes(
            Encoding.Raw, PublicFormat.Raw
        )
        assert derived_pub == pub_bytes

    def test_ensure_frp_pki_isolation_perms_and_san_drift(self, tmp_path: Path) -> None:
        import stat

        from cryptography import x509
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

        from peerhost.setup.crypto import ensure_frp_pki, read_cert_sans

        certs_dir = tmp_path / "certs"
        secrets_dir = tmp_path / "secrets"

        res1 = ensure_frp_pki(
            certs_dir,
            secrets_dir,
            dns_names=["203-0-113-42.sslip.io"],
            ip_addrs=["203.0.113.42"],
        )
        assert res1.regenerated_ca is True
        assert res1.regenerated_server_cert is True
        # Security invariant: ca.key strictly in secrets_dir (never inside certs_dir).
        assert res1.ca_key_path == secrets_dir / "ca.key"
        assert not (certs_dir / "ca.key").exists()
        assert stat.S_IMODE(secrets_dir.stat().st_mode) == 0o700
        assert stat.S_IMODE(res1.ca_key_path.stat().st_mode) == 0o600
        assert stat.S_IMODE(res1.server_key_path.stat().st_mode) == 0o600
        assert stat.S_IMODE(res1.ca_cert_path.stat().st_mode) == 0o644
        assert stat.S_IMODE(res1.server_cert_path.stat().st_mode) == 0o644

        # Verify cryptographic Ed25519 signature of server.crt by ca.crt.
        ca_cert = x509.load_pem_x509_certificate(res1.ca_cert_path.read_bytes())
        srv_cert = x509.load_pem_x509_certificate(res1.server_cert_path.read_bytes())
        ca_pub = ca_cert.public_key()
        assert isinstance(ca_pub, Ed25519PublicKey)
        ca_pub.verify(srv_cert.signature, srv_cert.tbs_certificate_bytes)

        dns_sans, ip_sans = read_cert_sans(res1.server_cert_path)
        assert {"203-0-113-42.sslip.io", "localhost"} <= dns_sans
        assert {"203.0.113.42", "127.0.0.1"} <= ip_sans

        # Re-run with identical SANs reuses CA and server cert.
        res2 = ensure_frp_pki(
            certs_dir,
            secrets_dir,
            dns_names=["203-0-113-42.sslip.io"],
            ip_addrs=["203.0.113.42"],
            force=False,
        )
        assert res2.regenerated_ca is False
        assert res2.regenerated_server_cert is False

        # Review Focus #2: switching domain keeps CA, regenerates server.crt with new DNS SAN.
        res3 = ensure_frp_pki(
            certs_dir,
            secrets_dir,
            dns_names=["mc.example.com"],
            ip_addrs=["203.0.113.42"],
            force=False,
        )
        assert res3.regenerated_ca is False
        assert res3.regenerated_server_cert is True
        dns_sans3, ip_sans3 = read_cert_sans(res3.server_cert_path)
        assert "mc.example.com" in dns_sans3
        assert "203.0.113.42" in ip_sans3
