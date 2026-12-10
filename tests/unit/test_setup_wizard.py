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
