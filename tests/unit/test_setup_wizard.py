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


class TestTask4RenderAndValidation:
    """Task 4: Pure renderers, generated docker-compose, client onboarding, and live validation."""

    @pytest.mark.parametrize(
        ("mode", "tunnel", "backend", "runtime", "uid"),
        [
            ("domain", "frp", "velocity", "systemd", 1000),
            ("ip_sslip", "frp", "velocity", "systemd", 0),
            ("ip_sslip", "rathole", "vanilla", "manual", 1000),
            ("lan", "none", "velocity", "manual", 1000),
        ],
    )
    def test_write_setup_files_full_matrix_and_schema_validation(
        self,
        tmp_path: Path,
        mode: str,
        tunnel: str,
        backend: str,
        runtime: str,
        uid: int,
    ) -> None:
        import json
        import stat

        import yaml

        from peerhost.setup.crypto import generate_secrets
        from peerhost.setup.models import SetupPlan
        from peerhost.setup.render import write_setup_files

        world_dir = tmp_path / "app" / "storage" / "world_data"
        world_dir.mkdir(parents=True)

        anti_kick = tunnel != "none"
        plan = SetupPlan(
            public_mode=mode,  # type: ignore[arg-type]
            domain="mc.example.com" if mode == "domain" else "",
            public_ipv4="203.0.113.42" if mode == "ip_sslip" else "",
            lan_host="192.168.1.50" if mode == "lan" else "127.0.0.1",
            anti_kick=anti_kick,
            tunnel_provider=tunnel,  # type: ignore[arg-type]
            backend_kind=backend,  # type: ignore[arg-type]
            enable_admin=True,
            coordinator_runtime=runtime,  # type: ignore[arg-type]
            target_uid=uid,
            target_gid=uid,
            target_user="root" if uid == 0 else "ubuntu",
            target_group="root" if uid == 0 else "ubuntu",
        )
        sec = generate_secrets(plan)
        rendered = write_setup_files(tmp_path, plan, sec)

        # World directory stays strictly untouched (zero secret leakage).
        assert list(world_dir.iterdir()) == []

        env_path = tmp_path / "deploy" / ".env"
        assert env_path.is_file()
        assert stat.S_IMODE(env_path.stat().st_mode) == 0o600

        # Onboarding bundle security & schema.
        onboarding = rendered.onboarding_dir
        assert stat.S_IMODE(onboarding.stat().st_mode) == 0o700
        host_cfg_path = onboarding / "host-settings.json"
        guide_path = onboarding / "CONNECT_GUIDE.txt"
        assert stat.S_IMODE(host_cfg_path.stat().st_mode) == 0o600
        assert stat.S_IMODE(guide_path.stat().st_mode) == 0o600
        host_cfg = json.loads(host_cfg_path.read_text(encoding="utf-8"))
        assert host_cfg["allow_insecure_http"] is (mode == "lan")
        assert host_cfg["server_url"] == plan.public_api_url

        if tunnel == "frp":
            assert (onboarding / "ca.crt").is_file()
            assert host_cfg["frp_tls_trusted_ca_file"] == "./ca.crt"
            frps_parsed = tomllib.loads((tmp_path / "deploy" / "frps.toml").read_text("utf-8"))
            assert frps_parsed["proxyBindAddr"] == "127.0.0.1"
            assert frps_parsed["transport"]["tls"]["force"] is True
            assert frps_parsed["transport"]["tls"]["certFile"] == "/etc/frp/certs/server.crt"
            assert "trustedCaFile" not in frps_parsed["transport"]["tls"]
            assert not (tmp_path / "deploy" / "certs" / "ca.key").exists()
            assert (tmp_path / "deploy" / "secrets" / "ca.key").is_file()
        elif tunnel == "rathole":
            rh_raw = (tmp_path / "deploy" / "rathole-server.toml").read_text("utf-8")
            assert "${" not in rh_raw
            rh_parsed = tomllib.loads(rh_raw)
            assert rh_parsed["server"]["services"]["slot-0"]["bind_addr"] == "127.0.0.1:25600"
            assert rh_parsed["server"]["services"]["slot-31"]["bind_addr"] == "127.0.0.1:25631"
            assert host_cfg["rathole_remote_public_key"] == sec.rathole_public_key

        if anti_kick:
            gate_raw = (tmp_path / "deploy" / "gate.yml").read_text("utf-8")
            assert "${" not in gate_raw
            gate_parsed = yaml.safe_load(gate_raw)
            assert gate_parsed["api"]["bind"] == "127.0.0.1:8080"
            assert gate_parsed["config"]["lite"]["enabled"] is False
            expected_fwd = "velocity" if backend == "velocity" else "none"
            assert gate_parsed["config"]["forwarding"]["mode"] == expected_fwd

            limbo_parsed = tomllib.loads(
                (tmp_path / "deploy" / "picolimbo.toml").read_text("utf-8")
            )
            assert limbo_parsed["bind"] == "127.0.0.1:25570"
            assert limbo_parsed["forwarding"]["method"] == (
                "MODERN" if backend == "velocity" else "NONE"
            )

        # Generated docker-compose emits ONLY enabled services and matches host UID.
        if plan.needs_docker:
            assert rendered.compose_path is not None
            compose = yaml.safe_load(rendered.compose_path.read_text("utf-8"))
            svcs = compose["services"]
            assert ("caddy" in svcs) is plan.needs_caddy
            assert ("gate" in svcs) is anti_kick
            assert ("picolimbo" in svcs) is anti_kick
            assert ("frps" in svcs) is (anti_kick and tunnel == "frp")
            assert ("rathole" in svcs) is (anti_kick and tunnel == "rathole")
            for name in ("gate", "picolimbo", "frps", "rathole"):
                if name in svcs:
                    assert svcs[name]["user"] == "${PEERHOST_UID}:${PEERHOST_GID}"
                    assert svcs[name]["cap_drop"] == ["ALL"]
            if "gate" in svcs:
                assert (tmp_path / "deploy" / "runtime" / "gate_cache").is_dir()
                if backend == "vanilla":
                    assert "GATE_VELOCITY_SECRET" not in svcs["gate"].get("environment", {})
        else:
            assert rendered.compose_path is None

        # systemd unit vs run script
        assert rendered.run_script_path.is_file()
        assert stat.S_IMODE(rendered.run_script_path.stat().st_mode) == 0o750
        if runtime == "systemd":
            assert rendered.service_path is not None and rendered.service_path.is_file()
            unit_text = rendered.service_path.read_text("utf-8")
            assert f"User={'root' if uid == 0 else 'ubuntu'}" in unit_text
            assert "--no-proxy-headers" in unit_text
        else:
            assert rendered.service_path is None


class TestTask5ApplierAndHealth:
    """Task 5: Docker Compose, systemd, SSH-first safe UFW, port conflict & health probes."""

    def test_build_ufw_commands_allows_ssh_first_and_excludes_loopback(self) -> None:
        from peerhost.setup.apply import build_ufw_commands
        from peerhost.setup.models import SetupPlan

        plan = SetupPlan(
            public_mode="domain",
            domain="mc.example.com",
            anti_kick=True,
            tunnel_provider="frp",
            configure_ufw=True,
        )
        cmds = build_ufw_commands(plan, ssh_port=2222, use_sudo=True)
        joined = [" ".join(c) for c in cmds]
        ssh_idx = next(i for i, line in enumerate(joined) if "allow 2222/tcp" in line)
        enable_idx = next(i for i, line in enumerate(joined) if "--force enable" in line)
        assert ssh_idx < enable_idx
        assert all(c[0] == "sudo" for c in cmds)
        full_text = "\n".join(joined)
        for forbidden in ("8000/tcp", "8080/tcp", "25570/tcp", "25600/tcp"):
            assert forbidden not in full_text

    def test_apply_setup_dry_run_vs_live_execution_and_sudo_fallback(
        self,
        tmp_path: Path,
    ) -> None:
        from peerhost.setup.apply import HealthCheckResult, apply_setup
        from peerhost.setup.crypto import generate_secrets
        from peerhost.setup.models import SetupPlan, SystemProbe
        from peerhost.setup.render import write_setup_files

        plan = SetupPlan(
            public_mode="ip_sslip",
            public_ipv4="203.0.113.42",
            anti_kick=True,
            tunnel_provider="frp",
            backend_kind="velocity",
            coordinator_runtime="systemd",
            configure_ufw=True,
        )
        probe = SystemProbe(
            total_ram_mib=1024,
            target_uid=1000,
            target_gid=1000,
            target_user="ubuntu",
            target_group="ubuntu",
            is_direct_root=False,
            has_docker=True,
            has_docker_compose=True,
            docker_needs_sudo=True,
            has_systemd=True,
            has_ufw=True,
            ssh_port=2222,
            existing_env_path=None,
            existing_env={},
            detected_public_ipv4="203.0.113.42",
        )
        rendered = write_setup_files(tmp_path, plan, generate_secrets(plan))

        executed: list[list[str]] = []

        def fake_runner(
            argv: list[str] | tuple[str, ...],
            _cwd: Path | None,
        ) -> subprocess.CompletedProcess[str]:
            cmd = list(argv)
            executed.append(cmd)
            return subprocess.CompletedProcess(cmd, 0, stdout="ok\n", stderr="")

        dry_report = apply_setup(
            tmp_path,
            plan,
            probe,
            rendered,
            dry_run=True,
            runner=fake_runner,
            check_ports=False,
        )
        assert executed == []
        assert len(dry_report.commands_planned) >= 5
        assert dry_report.commands_executed == ()

        live_report = apply_setup(
            tmp_path,
            plan,
            probe,
            rendered,
            dry_run=False,
            runner=fake_runner,
            check_ports=False,
            health_probe=lambda _p: HealthCheckResult(
                coordinator_ok=True,
                gate_ok=True,
                public_https_ok=True,
                details="all green",
            ),
        )
        assert len(executed) == len(live_report.commands_planned)
        assert executed[0][:3] == ["sudo", "docker", "compose"]
        assert "--remove-orphans" in executed[0]
        assert any("systemctl" in c for c in executed)
        assert any("ufw" in c for c in executed)
        assert live_report.health is not None and live_report.health.coordinator_ok is True

    def test_detect_port_conflicts_catches_bound_socket(self) -> None:
        import socket

        from peerhost.setup.apply import detect_port_conflicts

        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        try:
            sock.bind(("127.0.0.1", 0))
            sock.listen(1)
            bound_port = sock.getsockname()[1]
            assert bound_port in detect_port_conflicts([bound_port])
        finally:
            sock.close()


class TestTask6CliAndBootstrap:
    """Task 6: Interactive/non-interactive CLI, re-run preservation, setup.sh, and zero emojis."""

    def test_cli_non_interactive_dry_run_end_to_end(self, tmp_path: Path) -> None:
        from peerhost.setup.cli import main

        world_dir = tmp_path / "app" / "storage" / "world_data"
        world_dir.mkdir(parents=True)
        out: list[str] = []

        rc = main(
            [
                "--non-interactive",
                "--dry-run",
                "--no-ip-detect",
                "--lang",
                "vi",
                "--mode",
                "ip_sslip",
                "--ip",
                "203.0.113.42",
                "--tunnel",
                "frp",
                "--backend",
                "velocity",
                "--coordinator",
                "manual",
                "--repo-root",
                str(tmp_path),
            ],
            print_fn=out.append,
        )
        assert rc == 0
        assert (tmp_path / "deploy" / ".env").is_file()
        assert (tmp_path / "deploy" / "docker-compose.generated.yml").is_file()
        assert (tmp_path / "deploy" / "Caddyfile").is_file()
        assert (tmp_path / "deploy" / "gate.yml").is_file()
        assert (tmp_path / "deploy" / "picolimbo.toml").is_file()
        assert (tmp_path / "deploy" / "frps.toml").is_file()
        assert (tmp_path / "deploy" / "secrets" / "ca.key").is_file()
        assert (tmp_path / "deploy" / "certs" / "server.crt").is_file()
        assert (tmp_path / "deploy" / "generated" / "client-onboarding" / "ca.crt").is_file()
        assert (
            tmp_path / "deploy" / "generated" / "client-onboarding" / "host-settings.json"
        ).is_file()
        assert (
            tmp_path / "deploy" / "generated" / "client-onboarding" / "CONNECT_GUIDE.txt"
        ).is_file()
        assert list(world_dir.iterdir()) == []
        rendered_out = "\n".join(out)
        assert "203-0-113-42.sslip.io" in rendered_out
        assert "/admin" in rendered_out

    def test_cli_interactive_flow_rerun_preserves_secrets_and_direct_root_warns(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        from peerhost.setup import cli
        from peerhost.setup.models import SystemProbe
        from peerhost.setup.probe import parse_env_file

        def make_probe(existing_env_path: Path | None) -> SystemProbe:
            return SystemProbe(
                total_ram_mib=2048,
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
                ssh_port=22,
                existing_env_path=existing_env_path,
                existing_env=parse_env_file(existing_env_path) if existing_env_path else {},
                detected_public_ipv4="203.0.113.99",
            )

        monkeypatch.setattr(
            cli,
            "probe_system",
            lambda root, detect_ip=False: make_probe(
                (root / "deploy" / ".env") if (root / "deploy" / ".env").is_file() else None
            ),
        )

        # First interactive run (Vietnamese default, IP-only mode 2, accept detected IP,
        # anti-kick Y, frp 1, velocity 1, online_mode Y, admin Y, systemd 1, confirm Y).
        answers_1 = iter(["1", "2", "", "y", "1", "1", "y", "y", "1", "y"])
        out_1: list[str] = []
        rc1 = cli.main(
            ["--dry-run", "--repo-root", str(tmp_path)],
            input_fn=lambda _p: next(answers_1),
            print_fn=out_1.append,
        )
        assert rc1 == 0
        text_1 = "\n".join(out_1)
        assert "root" in text_1.lower()

        env_1 = parse_env_file(tmp_path / "deploy" / ".env")
        assert env_1["PEERHOST_UID"] == "0"
        assert env_1["PEERHOST_GAME_HOSTNAME"] == "203-0-113-99.sslip.io"

        # Second interactive run: keep secrets [1], switch to domain mc.demo.test
        answers_2 = iter(["1", "1", "1", "mc.demo.test", "", "y", "1", "1", "y", "y", "1", "y"])
        out_2: list[str] = []
        rc2 = cli.main(
            ["--dry-run", "--repo-root", str(tmp_path)],
            input_fn=lambda _p: next(answers_2),
            print_fn=out_2.append,
        )
        assert rc2 == 0
        env_2 = parse_env_file(tmp_path / "deploy" / ".env")
        assert env_2["PEERHOST_SECRET_KEY"] == env_1["PEERHOST_SECRET_KEY"]
        assert env_2["PEERHOST_API_KEY"] == env_1["PEERHOST_API_KEY"]
        assert env_2["PEERHOST_ADMIN_KEY"] == env_1["PEERHOST_ADMIN_KEY"]
        assert env_2["PEERHOST_GAME_HOSTNAME"] == "mc.demo.test"

    def test_setup_sh_executable_valid_bash_and_zero_emojis_across_setup(self) -> None:
        import os
        import re
        import shutil

        repo_root = Path(__file__).resolve().parents[2]
        setup_sh = repo_root / "setup.sh"
        assert setup_sh.is_file()
        assert os.access(setup_sh, os.X_OK)

        bash_bin = shutil.which("bash")
        assert bash_bin is not None
        proc = subprocess.run(  # noqa: S603
            [bash_bin, "-n", str(setup_sh)],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, f"bash -n failed:\n{proc.stderr}"

        emoji_re = re.compile(r"[\U0001F300-\U0001FAFF\u2600-\u27BF]")
        targets = [
            setup_sh,
            repo_root / "deploy" / "Caddyfile.example",
            *(repo_root / "src" / "peerhost" / "setup").glob("*.py"),
        ]
        for file_path in targets:
            content = file_path.read_text(encoding="utf-8")
            assert not emoji_re.search(content), f"Emoji found in {file_path}"


class TestReviewHardeningRegressions:
    """Regression tests pinning every CRITICAL/HIGH/MEDIUM/LOW security review finding."""

    def test_c1_sudo_setup_chowns_all_written_files_and_skips_redundant_sudo(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        import os

        from peerhost.setup import _fs as fs_mod
        from peerhost.setup import apply as apply_mod
        from peerhost.setup.apply import HealthCheckResult, apply_setup
        from peerhost.setup.crypto import generate_secrets
        from peerhost.setup.models import SetupPlan, SystemProbe
        from peerhost.setup.render import write_setup_files

        fchowned_fds: list[tuple[int, int, int]] = []
        monkeypatch.setattr(os, "geteuid", lambda: 0)
        monkeypatch.setattr(
            os,
            "fchown",
            lambda fd, uid, gid: fchowned_fds.append((int(fd), int(uid), int(gid))),
        )
        assert fs_mod.os is os and apply_mod.os is os

        plan = SetupPlan(
            public_mode="ip_sslip",
            public_ipv4="203.0.113.42",
            anti_kick=True,
            tunnel_provider="frp",
            backend_kind="velocity",
            coordinator_runtime="systemd",
            configure_ufw=True,
            target_uid=1000,
            target_gid=1000,
            target_user="ubuntu",
            target_group="ubuntu",
        )
        rendered = write_setup_files(tmp_path, plan, generate_secrets(plan))
        # Every created dir + file receives FD-pinned fchown(fd, 1000, 1000).
        assert len(fchowned_fds) >= 15
        assert all(uid == 1000 and gid == 1000 for _, uid, gid in fchowned_fds)
        assert rendered.onboarding_dir.is_dir()

        # When euid == 0 (sudo ./setup.sh), apply_setup must NOT prepend redundant `sudo`.
        probe = SystemProbe(
            total_ram_mib=1024,
            target_uid=1000,
            target_gid=1000,
            target_user="ubuntu",
            target_group="ubuntu",
            is_direct_root=False,
            has_docker=True,
            has_docker_compose=True,
            docker_needs_sudo=True,
            has_systemd=True,
            has_ufw=True,
            ssh_port=22,
            existing_env_path=None,
            existing_env={},
        )
        seen: list[list[str]] = []

        def ok_runner(
            argv: list[str] | tuple[str, ...],
            _cwd: Path | None,
        ) -> subprocess.CompletedProcess[str]:
            seen.append(list(argv))
            return subprocess.CompletedProcess(list(argv), 0, stdout="ok", stderr="")

        apply_setup(
            tmp_path,
            plan,
            probe,
            rendered,
            dry_run=False,
            check_ports=False,
            runner=ok_runner,
            health_probe=lambda _p: HealthCheckResult(True, True, True),
        )
        assert seen
        assert all(cmd[0] != "sudo" for cmd in seen)

    def test_c2_ufw_allow_before_deny_abort_on_ssh_failure_and_sshd_dropin(
        self,
        tmp_path: Path,
    ) -> None:
        from peerhost.setup.apply import HealthCheckResult, apply_setup, build_ufw_commands
        from peerhost.setup.crypto import generate_secrets
        from peerhost.setup.models import SetupPlan, SystemProbe
        from peerhost.setup.probe import detect_ssh_port
        from peerhost.setup.render import write_setup_files

        # sshd_config.d drop-in takes precedence over sshd_config.
        ssh_dir = tmp_path / "ssh"
        dropin = ssh_dir / "sshd_config.d"
        dropin.mkdir(parents=True)
        (ssh_dir / "sshd_config").write_text("Port 22\n", encoding="utf-8")
        (dropin / "50-custom.conf").write_text("Port 2299\n", encoding="utf-8")
        assert detect_ssh_port("", sshd_config=ssh_dir / "sshd_config") == 2299

        plan = SetupPlan(
            public_mode="domain",
            domain="mc.example.com",
            anti_kick=True,
            tunnel_provider="frp",
            coordinator_runtime="manual",
            configure_ufw=True,
        )
        cmds = build_ufw_commands(plan, ssh_port=2299, use_sudo=False)
        joined = [" ".join(c) for c in cmds]
        ssh_idx = next(i for i, s in enumerate(joined) if "allow 2299/tcp" in s)
        deny_idx = next(i for i, s in enumerate(joined) if "default deny incoming" in s)
        enable_idx = next(i for i, s in enumerate(joined) if "--force enable" in s)
        assert ssh_idx == 0
        assert ssh_idx < deny_idx < enable_idx

        # Failing `ufw allow` MUST abort `default deny incoming` and `--force enable`.
        rendered = write_setup_files(tmp_path, plan, generate_secrets(plan))
        probe = SystemProbe(
            total_ram_mib=1024,
            target_uid=1000,
            target_gid=1000,
            target_user="ubuntu",
            target_group="ubuntu",
            is_direct_root=False,
            has_docker=False,
            has_docker_compose=False,
            docker_needs_sudo=False,
            has_systemd=False,
            has_ufw=True,
            ssh_port=2299,
            existing_env_path=None,
            existing_env={},
        )
        executed: list[list[str]] = []

        def fail_ssh_allow(
            argv: list[str] | tuple[str, ...],
            _cwd: Path | None,
        ) -> subprocess.CompletedProcess[str]:
            cmd = list(argv)
            executed.append(cmd)
            if "allow" in cmd and "2299/tcp" in cmd:
                return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="lock error")
            return subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")

        report = apply_setup(
            tmp_path,
            plan,
            probe,
            rendered,
            dry_run=False,
            check_ports=False,
            runner=fail_ssh_allow,
            health_probe=lambda _p: HealthCheckResult(True, True, True),
        )
        executed_text = "\n".join(" ".join(c) for c in executed)
        assert "--force enable" not in executed_text
        assert "default deny incoming" not in executed_text
        assert any("SSH lockout protection" in e for e in report.errors)

    def test_h1_h2_h4_h5_m1_m2_m3_m4_l2_l3_hardening(self, tmp_path: Path) -> None:
        from peerhost.client.tunnel import ClientTunnelManager
        from peerhost.setup.apply import build_docker_compose_command
        from peerhost.setup.crypto import ensure_frp_pki, generate_secrets
        from peerhost.setup.models import SetupPlan
        from peerhost.setup.probe import parse_env_file
        from peerhost.setup.render import (
            render_env_file,
            render_run_coordinator_script,
            render_systemd_unit,
            write_setup_files,
        )

        # H1: Reject shell metacharacters and admin placeholders when reusing secrets.
        plan = SetupPlan(
            public_mode="domain",
            domain="mc.example.com",
            api_domain="api.example.com",
            anti_kick=True,
            tunnel_provider="frp",
            enable_admin=True,
        )
        poisoned_env = {
            "PEERHOST_SECRET_KEY": "valid_prefix_$(id)_12345678901234567890",
            "PEERHOST_API_KEY": "valid_prefix_a;rm -rf /_123456789012345",
            "PEERHOST_ADMIN_KEY": "your-admin-key-12345678901234567890",
            "PEERHOST_FRPS_TOKEN": "tok$VAR_12345678901234567890123456",
        }
        sec = generate_secrets(plan, existing=poisoned_env, rotate=False)
        assert sec.reused_keys == ()
        assert "$(" not in sec.secret_key
        assert ";" not in sec.api_key
        assert "your-admin-key" not in sec.admin_key
        assert "$" not in sec.frps_token

        with pytest.raises(ValueError, match="unsafe"):
            render_env_file({"PEERHOST_ADMIN_KEY": "bad$(cmd)value"})

        # H2: Compose command always passes --force-recreate to refresh single-file bind mounts.
        rendered = write_setup_files(tmp_path, plan, sec)
        compose_cmd = build_docker_compose_command(rendered, use_sudo=False)
        assert compose_cmd is not None
        assert "--force-recreate" in compose_cmd

        # H4: LAN + frp + hostname lan_host succeeds without crashing ipaddress.ip_address.
        lan_frp_plan = SetupPlan(
            public_mode="lan",
            lan_host="mybox.local",
            anti_kick=True,
            tunnel_provider="frp",
            coordinator_runtime="manual",
        )
        lan_root = tmp_path / "lan_frp"
        write_setup_files(lan_root, lan_frp_plan, generate_secrets(lan_frp_plan))
        assert (lan_root / "deploy" / "certs" / "server.crt").is_file()

        # H5: run-coordinator.sh changes into $REPO_ROOT before launching uvicorn.
        run_sh = render_run_coordinator_script(tmp_path / "My Server", lan_frp_plan)
        assert 'cd "$REPO_ROOT"' in run_sh

        # M1 & DR2-06: systemd.exec(5) quoting + `%` escape; invalid target_user rejected.
        unit = render_systemd_unit(tmp_path / "My 100% Server", plan)
        assert "100%%" in unit
        assert f"WorkingDirectory={(tmp_path / 'My 100%% Server').resolve()}\n" in unit
        assert 'Environment="PYTHONPATH=' in unit
        assert 'ExecStart="/' in unit
        assert "ProtectSystem=strict" in unit
        assert "NoNewPrivileges=true" in unit
        with pytest.raises(ValueError, match="Unix user/group"):
            SetupPlan(public_mode="lan", target_user="root\nExecStart=/bin/evil")

        # M2 & L2: bare IPv6 rejected in lan_host; internal port collisions rejected.
        with pytest.raises(ValueError, match="IPv6"):
            SetupPlan(public_mode="lan", lan_host="::1")
        with pytest.raises(ValueError, match="mc_port"):
            SetupPlan(public_mode="lan", anti_kick=True, mc_port=25570)
        with pytest.raises(ValueError, match="Tunnel port"):
            SetupPlan(public_mode="lan", anti_kick=True, tunnel_provider="frp", frps_port=25605)

        # M3: PureWindowsPath accepted by both ClientSettings and ClientTunnelManager.__init__.
        win_path = PureWindowsPath(r"C:\Users\bob\peerhost\ca.crt")
        cs = ClientSettings.load(
            base_dir=tmp_path,
            server_url="https://coord.example.com",
            frp_tls_trusted_ca_file=win_path,  # type: ignore[arg-type]
        )
        assert cs.frp_tls_trusted_ca_file.endswith("C:/Users/bob/peerhost/ca.crt")
        mgr = ClientTunnelManager(
            tmp_path / "world",
            cache_dir=tmp_path / "cache",
            provider="frp",
            server_addr="vps.example.com:7000",
            auth_token="clean-token",
            trusted_ca_file=win_path,
        )
        assert mgr._trusted_ca_file is not None
        assert "\\" not in mgr._trusted_ca_file.as_posix()

        # M4: Corrupted / mismatched server.key triggers server cert regeneration.
        pki_dir = tmp_path / "pki_m4"
        res_a = ensure_frp_pki(
            pki_dir / "certs",
            pki_dir / "secrets",
            dns_names=["mc.example.com"],
            ip_addrs=[],
        )
        res_a.server_key_path.write_text("CORRUPTED KEY", encoding="utf-8")
        res_b = ensure_frp_pki(
            pki_dir / "certs",
            pki_dir / "secrets",
            dns_names=["mc.example.com"],
            ip_addrs=[],
            force=False,
        )
        assert res_b.regenerated_ca is False
        assert res_b.regenerated_server_cert is True

        # L3: Inline unquoted `#` comments stripped cleanly by parse_env_file.
        inline_env = tmp_path / "inline.env"
        inline_env.write_text("PEERHOST_GAME_HOSTNAME=mc.example.com # comment\n", encoding="utf-8")
        assert parse_env_file(inline_env)["PEERHOST_GAME_HOSTNAME"] == "mc.example.com"

    def test_cli_unreadable_env_fails_fast_and_check_mode_works(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        from peerhost.setup import cli
        from peerhost.setup.apply import HealthCheckResult
        from peerhost.setup.models import SystemProbe

        env_path = tmp_path / "deploy" / ".env"
        env_path.parent.mkdir(parents=True)
        env_path.write_text("PEERHOST_PORT=8000\n", encoding="utf-8")

        unreadable_probe = SystemProbe(
            total_ram_mib=1024,
            target_uid=1000,
            target_gid=1000,
            target_user="ubuntu",
            target_group="ubuntu",
            is_direct_root=False,
            has_docker=True,
            has_docker_compose=True,
            docker_needs_sudo=False,
            has_systemd=True,
            has_ufw=False,
            ssh_port=22,
            existing_env_path=env_path,
            existing_env={},
            existing_env_unreadable=True,
        )
        monkeypatch.setattr(cli, "probe_system", lambda _r, detect_ip=False: unreadable_probe)
        out: list[str] = []
        rc_unreadable = cli.main(
            ["--lang", "en", "--dry-run", "--repo-root", str(tmp_path)],
            print_fn=out.append,
        )
        assert rc_unreadable == 1
        assert any("Permission error" in line for line in out)

        readable_probe = SystemProbe(
            total_ram_mib=1024,
            target_uid=1000,
            target_gid=1000,
            target_user="ubuntu",
            target_group="ubuntu",
            is_direct_root=False,
            has_docker=True,
            has_docker_compose=True,
            docker_needs_sudo=False,
            has_systemd=True,
            has_ufw=False,
            ssh_port=22,
            existing_env_path=env_path,
            existing_env={
                "PEERHOST_CADDY_SITE": "mc.example.com",
                "PEERHOST_GAME_HOSTNAME": "mc.example.com",
                "PEERHOST_PROXY_ENABLED": "true",
                "PEERHOST_TUNNEL_PROVIDER": "frp",
                "PEERHOST_PORT": "8000",
            },
            existing_env_unreadable=False,
        )
        monkeypatch.setattr(cli, "probe_system", lambda _r, detect_ip=False: readable_probe)
        monkeypatch.setattr(
            cli,
            "probe_health",
            lambda _p, retries=1: HealthCheckResult(True, True, True),
        )
        out_check: list[str] = []
        rc_check = cli.main(
            ["--check", "--lang", "en", "--repo-root", str(tmp_path)],
            print_fn=out_check.append,
        )
        assert rc_check == 0
        assert any("OK" in line for line in out_check)


class TestDifferentialReviewV2Hardening:
    """Pins DR2-01..DR2-07 findings and Phase 2 high-risk coverage gaps."""

    def test_dr2_01_symlink_directories_and_files_strictly_rejected(self, tmp_path: Path) -> None:
        from peerhost.setup.crypto import ensure_frp_pki, generate_secrets
        from peerhost.setup.models import SetupPlan
        from peerhost.setup.render import write_setup_files

        victim_dir = tmp_path / "victim_etc"
        victim_dir.mkdir()
        repo = tmp_path / "repo"
        (repo / "deploy").mkdir(parents=True)
        # Pre-staged symlink inside deploy/ pointing to a sensitive system directory.
        (repo / "deploy" / "secrets").symlink_to(victim_dir)

        plan = SetupPlan(
            public_mode="ip_sslip",
            public_ipv4="203.0.113.42",
            anti_kick=True,
            tunnel_provider="frp",
        )
        with pytest.raises(ValueError, match="symlink"):
            write_setup_files(repo, plan, generate_secrets(plan))

        # Pre-staged symlink target file (.env -> victim file) must also be rejected.
        repo2 = tmp_path / "repo2"
        (repo2 / "deploy").mkdir(parents=True)
        victim_file = tmp_path / "victim.conf"
        victim_file.write_text("original", encoding="utf-8")
        (repo2 / "deploy" / ".env").symlink_to(victim_file)
        with pytest.raises(ValueError, match="symlink"):
            write_setup_files(repo2, plan, generate_secrets(plan))
        assert victim_file.read_text(encoding="utf-8") == "original"

        # Reused PKI keys with loosened permissions (0o644) are re-hardened back to 0o600.
        import stat

        pki_root = tmp_path / "pki_perm"
        res1 = ensure_frp_pki(
            pki_root / "certs",
            pki_root / "secrets",
            dns_names=["mc.example.com"],
            ip_addrs=[],
        )
        res1.ca_key_path.chmod(0o644)
        res1.server_key_path.chmod(0o644)
        res2 = ensure_frp_pki(
            pki_root / "certs",
            pki_root / "secrets",
            dns_names=["mc.example.com"],
            ip_addrs=[],
            force=False,
        )
        assert res2.regenerated_ca is False
        assert res2.regenerated_server_cert is False
        assert stat.S_IMODE(res2.ca_key_path.stat().st_mode) == 0o600
        assert stat.S_IMODE(res2.server_key_path.stat().st_mode) == 0o600
        assert res2.ca_cert_pem.startswith(b"-----BEGIN CERTIFICATE-----")

    def test_dr2_02_setup_sh_drops_privileges_and_locks_repo_root_under_root(self) -> None:
        repo_root = Path(__file__).resolve().parents[2]
        text = (repo_root / "setup.sh").read_text(encoding="utf-8")
        assert 'exec sudo -u "${RUN_AS_USER}" -- "${VENV_DIR}/bin/peerhost-setup"' in text
        assert "--repo-root override is disallowed when running setup.sh as root" in text

    def test_dr2_03_sync_and_dist_policy_block_onboarding_secret_files(self) -> None:
        from peerhost.shared.policy import DEFAULT_DISTRIBUTION_POLICY, DEFAULT_SYNC_POLICY

        for secret_rel in (
            "host-settings.json",
            "velocity-forwarding.secret",
            "CONNECT_GUIDE.txt",
            "client-onboarding/host-settings.json",
            "client-onboarding/ca.crt",
        ):
            ok, reason = DEFAULT_SYNC_POLICY.can_upload(secret_rel)
            assert ok is False, f"{secret_rel} must be blocked from upload"
            assert reason is not None
            assert DEFAULT_SYNC_POLICY.should_include_in_manifest(secret_rel) is False
            admin_ok, _ = DEFAULT_SYNC_POLICY.can_admin_access(secret_rel)
            assert admin_ok is False, f"{secret_rel} must be blocked from admin access"

        for dist_blocked in (
            "host-settings.json",
            "velocity-forwarding.secret",
            "CONNECT_GUIDE.txt",
        ):
            assert DEFAULT_DISTRIBUTION_POLICY.is_allowed(dist_blocked) is False

    def test_dr2_04_apply_pipes_compose_and_systemd_via_stdin_without_workspace_toctou(
        self,
        tmp_path: Path,
    ) -> None:
        from peerhost.setup.apply import HealthCheckResult, apply_setup
        from peerhost.setup.crypto import generate_secrets
        from peerhost.setup.models import SetupPlan, SystemProbe
        from peerhost.setup.render import write_setup_files

        plan = SetupPlan(
            public_mode="domain",
            domain="mc.example.com",
            anti_kick=True,
            tunnel_provider="frp",
            coordinator_runtime="systemd",
        )
        rendered = write_setup_files(tmp_path, plan, generate_secrets(plan))
        probe = SystemProbe(
            total_ram_mib=2048,
            target_uid=1000,
            target_gid=1000,
            target_user="ubuntu",
            target_group="ubuntu",
            is_direct_root=False,
            has_docker=True,
            has_docker_compose=True,
            docker_needs_sudo=False,
            has_systemd=True,
            has_ufw=False,
            ssh_port=22,
            existing_env_path=None,
            existing_env={},
        )
        calls: list[tuple[list[str], str | None]] = []

        def capture_runner(
            argv: list[str] | tuple[str, ...],
            _cwd: Path | None,
            stdin_text: str | None = None,
        ) -> subprocess.CompletedProcess[str]:
            calls.append((list(argv), stdin_text))
            return subprocess.CompletedProcess(list(argv), 0, stdout="", stderr="")

        apply_setup(
            tmp_path,
            plan,
            probe,
            rendered,
            dry_run=False,
            check_ports=False,
            runner=capture_runner,
            health_probe=lambda _p: HealthCheckResult(True, True, True),
        )
        # First command is docker compose reading YAML strictly via `-f -` stdin.
        compose_argv, compose_stdin = calls[0]
        assert "-f" in compose_argv and "-" in compose_argv
        assert compose_stdin == rendered.compose_text
        # Systemd unit is staged atomically via tee into /etc/systemd/system/.tmp -> mv.
        tee_call = next((a, s) for a, s in calls if "tee" in a)
        assert tee_call[1] == rendered.systemd_unit_text
        unit_dst = "/etc/systemd/system/peerhost-coordinator.service"
        assert any("mv" in a and unit_dst in a for a, _ in calls)

    def test_dr2_05_and_dr2_07_admin_key_hidden_on_dry_run_and_velocity_secret_split(
        self,
        tmp_path: Path,
    ) -> None:
        import stat

        from peerhost.setup.cli import main
        from peerhost.setup.probe import parse_env_file

        out: list[str] = []
        rc = main(
            [
                "--non-interactive",
                "--dry-run",
                "--no-ip-detect",
                "--lang",
                "en",
                "--mode",
                "domain",
                "--domain",
                "mc.example.com",
                "--api-domain",
                "api.example.com",
                "--tunnel",
                "frp",
                "--backend",
                "velocity",
                "--coordinator",
                "manual",
                "--repo-root",
                str(tmp_path),
            ],
            print_fn=out.append,
        )
        assert rc == 0
        env = parse_env_file(tmp_path / "deploy" / ".env")
        stdout_text = "\n".join(out)
        # DR2-05: raw admin key must NOT be leaked to non-interactive / dry-run stdout.
        assert env["PEERHOST_ADMIN_KEY"] not in stdout_text
        assert "PEERHOST_ADMIN_KEY" in stdout_text

        # DR2-07: CONNECT_GUIDE.txt contains zero raw secrets + recommends server-ip=127.0.0.1.
        onboarding = tmp_path / "deploy" / "generated" / "client-onboarding"
        guide = (onboarding / "CONNECT_GUIDE.txt").read_text(encoding="utf-8")
        assert env["PEERHOST_VELOCITY_SECRET"] not in guide
        assert env["PEERHOST_ADMIN_KEY"] not in guide
        assert env["PEERHOST_API_KEY"] not in guide
        assert "server-ip=127.0.0.1" in guide
        vel_file = onboarding / "velocity-forwarding.secret"
        assert vel_file.is_file()
        assert stat.S_IMODE(vel_file.stat().st_mode) == 0o600
        assert vel_file.read_text(encoding="ascii").strip() == env["PEERHOST_VELOCITY_SECRET"]

        # Phase 2 gap: verify Caddyfile contents and gate_cache 0o700 mode.
        caddy_text = (tmp_path / "deploy" / "Caddyfile").read_text(encoding="utf-8")
        assert "admin off" in caddy_text
        assert "api.example.com {" in caddy_text
        assert "flush_interval -1" in caddy_text
        assert "reverse_proxy 127.0.0.1:8000" in caddy_text
        gate_cache = tmp_path / "deploy" / "runtime" / "gate_cache"
        assert stat.S_IMODE(gate_cache.stat().st_mode) == 0o700

    def test_phase2_high_risk_coverage_gaps(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        import httpx

        import peerhost.client as client_pkg
        from peerhost.setup.apply import probe_health
        from peerhost.setup.crypto import ensure_frp_pki, generate_rathole_keypair, generate_secrets
        from peerhost.setup.models import SetupPlan
        from peerhost.setup.probe import detect_public_ipv4, resolve_target_identity

        # 1) peerhost.client lazy __getattr__ and __dir__.
        assert client_pkg.ClientSettings is ClientSettings
        assert "ClientSettings" in dir(client_pkg)
        with pytest.raises(AttributeError):
            _ = client_pkg.NonExistentSymbol  # type: ignore[attr-defined]

        # 2) Symlinked CA outside watch_dir targeting inside watch_dir rejected by ClientSettings.
        watch_dir = tmp_path / "world"
        watch_dir.mkdir()
        inner_ca = watch_dir / "evil.crt"
        inner_ca.write_text("EVIL", encoding="utf-8")
        symlink_ca = tmp_path / "ca.crt"
        symlink_ca.symlink_to(inner_ca)
        with pytest.raises(ValueError, match="watch_dir"):
            ClientSettings.load(
                base_dir=tmp_path,
                server_url="https://coord.example.com",
                frp_tls_trusted_ca_file="./ca.crt",
            )

        # 3) Rathole X25519 reuse valid vs mismatched, plus TOML braces rejected in reused tokens.
        rh_plan = SetupPlan(
            public_mode="ip_sslip",
            public_ipv4="203.0.113.42",
            anti_kick=True,
            tunnel_provider="rathole",
            backend_kind="velocity",
        )
        priv, pub = generate_rathole_keypair()
        sec_valid = generate_secrets(
            rh_plan,
            existing={
                "PEERHOST_RATHOLE_PRIVATE_KEY": priv,
                "PEERHOST_RATHOLE_PUBLIC_KEY": pub,
                "PEERHOST_RATHOLE_TOKEN": "tok{{.Envs.EVIL}}1234567890123456",
                "PEERHOST_VELOCITY_SECRET": "vel[inject]12345678901234567890",
            },
            rotate=False,
        )
        assert sec_valid.rathole_private_key == priv
        assert sec_valid.rathole_public_key == pub
        assert "{" not in sec_valid.rathole_token
        assert "[" not in sec_valid.velocity_secret

        _, other_pub = generate_rathole_keypair()
        sec_mismatch = generate_secrets(
            rh_plan,
            existing={
                "PEERHOST_RATHOLE_PRIVATE_KEY": priv,
                "PEERHOST_RATHOLE_PUBLIC_KEY": other_pub,
            },
            rotate=False,
        )
        assert sec_mismatch.rathole_private_key != priv

        # 4) ensure_frp_pki(force=True) rotates both CA and server cert.
        pki_rot = tmp_path / "pki_rot"
        r1 = ensure_frp_pki(
            pki_rot / "certs", pki_rot / "secrets", dns_names=["a.test"], ip_addrs=[]
        )
        r2 = ensure_frp_pki(
            pki_rot / "certs", pki_rot / "secrets", dns_names=["a.test"], ip_addrs=[], force=True
        )
        assert r2.regenerated_ca is True and r2.regenerated_server_cert is True
        assert r2.ca_cert_pem != r1.ca_cert_pem

        # 5) detect_public_ipv4 validates IPv4 and rejects non-IP / HTTP error cleanly.
        class _FakeResp:
            def __init__(self, status_code: int, text: str) -> None:
                self.status_code = status_code
                self.text = text

        class _FakeClient:
            def __init__(self, resp: _FakeResp) -> None:
                self._resp = resp

            def __enter__(self) -> _FakeClient:
                return self

            def __exit__(self, *_a: object) -> None:
                return None

            def get(self, _url: str) -> _FakeResp:
                return self._resp

        ok_resp = _FakeResp(200, "198.51.100.7\n")
        monkeypatch.setattr(httpx, "Client", lambda **_kw: _FakeClient(ok_resp))
        assert detect_public_ipv4() == "198.51.100.7"
        bad_resp = _FakeResp(200, "<html>bad</html>")
        monkeypatch.setattr(httpx, "Client", lambda **_kw: _FakeClient(bad_resp))
        assert detect_public_ipv4() is None

        # 6) probe_health sends Connect-Protocol-Version: 1 to Gate ConnectRPC.
        seen_headers: list[dict[str, str]] = []

        class _HealthClient:
            def __enter__(self) -> _HealthClient:
                return self

            def __exit__(self, *_a: object) -> None:
                return None

            def get(self, _url: str) -> _FakeResp:
                return _FakeResp(200, '{"status":"ok"}')

            def post(self, _url: str, *, json: object, headers: dict[str, str]) -> _FakeResp:
                seen_headers.append(dict(headers))
                return _FakeResp(200, "{}")

        monkeypatch.setattr(httpx, "Client", lambda **_kw: _HealthClient())
        h = probe_health(rh_plan, retries=1)
        assert h.coordinator_ok is True and h.gate_ok is True and h.public_https_ok is True
        assert seen_headers == [{"Connect-Protocol-Version": "1"}]

        # 7) resolve_target_identity handles non-root and direct-root paths cleanly.
        uid, gid, user, group, is_root = resolve_target_identity()
        assert uid >= 0 and gid >= 0 and user and group and isinstance(is_root, bool)

    def test_pre_release_review_fixes(self, tmp_path: Path) -> None:
        from peerhost.setup.cli import build_arg_parser
        from peerhost.setup.crypto import generate_secrets
        from peerhost.setup.models import SetupPlan
        from peerhost.setup.probe import parse_env_file
        from peerhost.setup.render import write_setup_files

        # Important #1: argparse must disable flag abbreviation so --repo cannot bypass --repo-root.
        parser = build_arg_parser()
        with pytest.raises(SystemExit):
            parser.parse_args(["--repo", str(tmp_path)])
        with pytest.raises(SystemExit):
            parser.parse_args([f"--repo={tmp_path}"])

        setup_sh = (Path(__file__).resolve().parents[2] / "setup.sh").read_text(encoding="utf-8")
        assert "--repo*)" in setup_sh
        assert '${PASS_ARGS[@]+"${PASS_ARGS[@]}"}' in setup_sh

        # Minor #1: Switching frp+velocity -> rathole+vanilla removes stale onboarding secrets.
        repo = tmp_path / "repo"
        (repo / "deploy").mkdir(parents=True)
        frp_plan = SetupPlan(
            public_mode="ip_sslip",
            public_ipv4="203.0.113.10",
            tunnel_provider="frp",
            backend_kind="velocity",
            coordinator_runtime="manual",
            configure_ufw=False,
        )
        frp_secrets = generate_secrets(frp_plan)
        frp_rendered = write_setup_files(repo, frp_plan, frp_secrets)
        assert (frp_rendered.onboarding_dir / "ca.crt").is_file()
        assert (frp_rendered.onboarding_dir / "velocity-forwarding.secret").is_file()

        rh_plan = SetupPlan(
            public_mode="ip_sslip",
            public_ipv4="203.0.113.10",
            tunnel_provider="rathole",
            backend_kind="vanilla",
            coordinator_runtime="manual",
            configure_ufw=False,
        )
        rh_secrets = generate_secrets(rh_plan, existing=frp_rendered.env_map)
        rh_rendered = write_setup_files(repo, rh_plan, rh_secrets)
        assert not (rh_rendered.onboarding_dir / "ca.crt").exists()
        assert not (rh_rendered.onboarding_dir / "velocity-forwarding.secret").exists()

        # Minor #3: parse_env_file must reject symlinked .env files instead of following them.
        outside_secret = tmp_path / "outside.env"
        outside_secret.write_text("PEERHOST_SECRET_KEY=leaked\n", encoding="utf-8")
        link_env = tmp_path / "link.env"
        link_env.symlink_to(outside_secret)
        assert parse_env_file(link_env) == {}


class TestV3SetupDeployTuningRegressions:
    """TDD regression suite for Track 2 defects (BUG-V3-02, 09, 10, 11, 18, 19, 20)."""

    def test_bug_v3_09_pinned_immutable_compose_images_no_latest(self) -> None:
        import yaml

        from peerhost.setup.models import SetupPlan
        from peerhost.setup.render import (
            CADDY_IMAGE,
            FRPS_IMAGE,
            GATE_IMAGE,
            PICOLIMBO_IMAGE,
            RATHOLE_IMAGE,
            render_docker_compose,
        )

        expected_images = {
            "gate": "ghcr.io/minekube/gate:v0.84.17",
            "picolimbo": "ghcr.io/quozul/picolimbo:v1.16.1-mc26.4.1",
            "frps": "ghcr.io/fatedier/frps:v0.72.1",
            "rathole": "rapiz1/rathole:v0.5.0",
            "caddy": "caddy:2.11.9-alpine",
        }
        assert expected_images["gate"] == GATE_IMAGE
        assert expected_images["picolimbo"] == PICOLIMBO_IMAGE
        assert expected_images["frps"] == FRPS_IMAGE
        assert expected_images["rathole"] == RATHOLE_IMAGE
        assert expected_images["caddy"] == CADDY_IMAGE

        frp_plan = SetupPlan(
            public_mode="domain",
            domain="mc.example.com",
            anti_kick=True,
            tunnel_provider="frp",
        )
        frp_compose_text = render_docker_compose(frp_plan)
        assert frp_compose_text is not None
        assert ":latest" not in frp_compose_text
        frp_doc = yaml.safe_load(frp_compose_text)
        assert frp_doc["services"]["gate"]["image"] == expected_images["gate"]
        assert frp_doc["services"]["picolimbo"]["image"] == expected_images["picolimbo"]
        assert frp_doc["services"]["frps"]["image"] == expected_images["frps"]
        assert frp_doc["services"]["caddy"]["image"] == expected_images["caddy"]

        rh_plan = SetupPlan(
            public_mode="domain",
            domain="mc.example.com",
            anti_kick=True,
            tunnel_provider="rathole",
        )
        rh_compose_text = render_docker_compose(rh_plan)
        assert rh_compose_text is not None
        assert ":latest" not in rh_compose_text
        rh_doc = yaml.safe_load(rh_compose_text)
        assert rh_doc["services"]["rathole"]["image"] == expected_images["rathole"]

        repo_root = Path(__file__).resolve().parents[2]
        manual_compose_text = (repo_root / "deploy" / "docker-compose.yml").read_text("utf-8")
        manual_doc = yaml.safe_load(manual_compose_text)
        for svc_name, svc_cfg in manual_doc["services"].items():
            img = svc_cfg["image"]
            assert ":latest" not in img, (
                f"Floating :latest tag in deploy/docker-compose.yml:{svc_name}"
            )
        assert manual_doc["services"]["gate"]["image"] == expected_images["gate"]
        assert manual_doc["services"]["picolimbo"]["image"] == expected_images["picolimbo"]
        assert manual_doc["services"]["frps"]["image"] == expected_images["frps"]
        assert manual_doc["services"]["rathole"]["image"] == expected_images["rathole"]
        assert manual_doc["services"]["coordinator"]["image"] == "python:3.12.16-slim"

        readme_text = (repo_root / "deploy" / "README.md").read_text("utf-8")
        assert "ghcr.io/fatedier/frps:latest" not in readme_text
        assert "ghcr.io/minekube/gate:latest" not in readme_text
        assert "ghcr.io/quozul/picolimbo:latest" not in readme_text
        assert "rapiz1/rathole:latest" not in readme_text

    def test_bug_v3_10_picolimbo_command_includes_executable(self) -> None:
        import yaml

        from peerhost.setup.models import SetupPlan
        from peerhost.setup.render import render_docker_compose

        expected_cmd = ["pico_limbo", "-c", "/etc/picolimbo/server.toml", "--skip-banner"]

        plan = SetupPlan(
            public_mode="lan",
            lan_host="100.64.0.10",
            anti_kick=True,
            tunnel_provider="frp",
        )
        rendered = render_docker_compose(plan)
        assert rendered is not None
        doc = yaml.safe_load(rendered)
        assert doc["services"]["picolimbo"]["command"] == expected_cmd

        repo_root = Path(__file__).resolve().parents[2]
        manual_doc = yaml.safe_load(
            (repo_root / "deploy" / "docker-compose.yml").read_text("utf-8")
        )
        assert manual_doc["services"]["picolimbo"]["command"] == expected_cmd

    def test_bug_v3_02_online_mode_flag_persistence_gate_yml_and_guide(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        import yaml

        from peerhost.setup import cli
        from peerhost.setup.crypto import generate_secrets
        from peerhost.setup.models import SetupPlan, SystemProbe
        from peerhost.setup.probe import parse_env_file
        from peerhost.setup.render import (
            build_env_map,
            render_connect_guide,
            render_gate_yml,
        )

        # Default stays secure (online_mode=True).
        online_plan = SetupPlan(
            public_mode="lan",
            lan_host="100.64.0.10",
            anti_kick=True,
            tunnel_provider="frp",
            backend_kind="velocity",
            language="en",
        )
        assert online_plan.online_mode is True
        sec = generate_secrets(online_plan)
        assert build_env_map(online_plan, sec)["PEERHOST_GATE_ONLINE_MODE"] == "true"
        gate_online = yaml.safe_load(render_gate_yml(online_plan, sec))
        assert gate_online["config"]["onlineMode"] is True
        assert gate_online["config"]["forceKeyAuthentication"] is True
        guide_online = render_connect_guide(online_plan, sec)
        assert "online-mode: true" in guide_online

        # Explicit offline mode updates gate.yml, .env, and CONNECT_GUIDE.txt (EN + VI).
        for lang in ("en", "vi"):
            offline_plan = SetupPlan(
                public_mode="lan",
                lan_host="100.64.0.10",
                anti_kick=True,
                tunnel_provider="frp",
                backend_kind="velocity",
                online_mode=False,
                language=lang,
            )
            assert build_env_map(offline_plan, sec)["PEERHOST_GATE_ONLINE_MODE"] == "false"
            gate_offline = yaml.safe_load(render_gate_yml(offline_plan, sec))
            assert gate_offline["config"]["onlineMode"] is False
            assert gate_offline["config"]["forceKeyAuthentication"] is False
            guide_offline = render_connect_guide(offline_plan, sec)
            assert "online-mode: false" in guide_offline
            assert (
                "WARNING" in guide_offline.upper()
                or "CANH BAO" in guide_offline.upper()
            )

        # Non-interactive CLI: --no-online-mode persists to .env and survives re-run without flag.
        out_off: list[str] = []
        rc_off = cli.main(
            [
                "--non-interactive",
                "--dry-run",
                "--no-ip-detect",
                "--lang",
                "en",
                "--mode",
                "lan",
                "--lan-host",
                "100.64.0.10",
                "--anti-kick",
                "--tunnel",
                "frp",
                "--backend",
                "velocity",
                "--no-online-mode",
                "--coordinator",
                "manual",
                "--repo-root",
                str(tmp_path),
            ],
            print_fn=out_off.append,
        )
        assert rc_off == 0
        assert any("offline" in line.lower() and "warning" in line.lower() for line in out_off)
        env_off = parse_env_file(tmp_path / "deploy" / ".env")
        assert env_off["PEERHOST_GATE_ONLINE_MODE"] == "false"
        gate_doc_off = yaml.safe_load((tmp_path / "deploy" / "gate.yml").read_text("utf-8"))
        assert gate_doc_off["config"]["onlineMode"] is False
        assert gate_doc_off["config"]["forceKeyAuthentication"] is False

        # Re-run WITHOUT --online-mode/--no-online-mode preserves persisted offline mode.
        out_rerun: list[str] = []
        rc_rerun = cli.main(
            [
                "--non-interactive",
                "--dry-run",
                "--no-ip-detect",
                "--lang",
                "en",
                "--mode",
                "lan",
                "--lan-host",
                "100.64.0.10",
                "--anti-kick",
                "--tunnel",
                "frp",
                "--backend",
                "velocity",
                "--coordinator",
                "manual",
                "--repo-root",
                str(tmp_path),
            ],
            print_fn=out_rerun.append,
        )
        assert rc_rerun == 0
        env_rerun = parse_env_file(tmp_path / "deploy" / ".env")
        assert env_rerun["PEERHOST_GATE_ONLINE_MODE"] == "false"
        gate_doc_rerun = yaml.safe_load((tmp_path / "deploy" / "gate.yml").read_text("utf-8"))
        assert gate_doc_rerun["config"]["onlineMode"] is False
        assert gate_doc_rerun["config"]["forceKeyAuthentication"] is False

        # Explicit --online-mode re-enables Mojang authentication.
        rc_on = cli.main(
            [
                "--non-interactive",
                "--dry-run",
                "--no-ip-detect",
                "--lang",
                "en",
                "--mode",
                "lan",
                "--lan-host",
                "100.64.0.10",
                "--anti-kick",
                "--tunnel",
                "frp",
                "--backend",
                "velocity",
                "--online-mode",
                "--coordinator",
                "manual",
                "--repo-root",
                str(tmp_path),
            ],
            print_fn=lambda _s: None,
        )
        assert rc_on == 0
        assert parse_env_file(tmp_path / "deploy" / ".env")["PEERHOST_GATE_ONLINE_MODE"] == "true"
        gate_doc_on = yaml.safe_load((tmp_path / "deploy" / "gate.yml").read_text("utf-8"))
        assert gate_doc_on["config"]["onlineMode"] is True
        assert gate_doc_on["config"]["forceKeyAuthentication"] is True

        # Interactive mode lets operator opt into offline mode and shows warning.
        interactive_repo = tmp_path / "interactive"
        interactive_probe = SystemProbe(
            total_ram_mib=2048,
            target_uid=1000,
            target_gid=1000,
            target_user="ubuntu",
            target_group="ubuntu",
            is_direct_root=False,
            has_docker=True,
            has_docker_compose=True,
            docker_needs_sudo=False,
            has_systemd=True,
            has_ufw=False,
            ssh_port=22,
            existing_env_path=None,
            existing_env={},
        )
        monkeypatch.setattr(cli, "probe_system", lambda _r, detect_ip=False: interactive_probe)
        # lang=en(2), mode=lan(3), lan_host=100.64.0.10, anti_kick=y, tunnel=frp(1),
        # backend=velocity(1), online_mode=n, admin=y, runtime=manual(2), confirm=y
        answers = iter(["2", "3", "100.64.0.10", "y", "1", "1", "n", "y", "2", "y"])
        out_int: list[str] = []
        rc_int = cli.main(
            ["--dry-run", "--repo-root", str(interactive_repo)],
            input_fn=lambda _p: next(answers),
            print_fn=out_int.append,
        )
        assert rc_int == 0
        assert any("offline" in line.lower() and "warning" in line.lower() for line in out_int)
        int_gate = yaml.safe_load((interactive_repo / "deploy" / "gate.yml").read_text("utf-8"))
        assert int_gate["config"]["onlineMode"] is False
        assert int_gate["config"]["forceKeyAuthentication"] is False

        # Docs updated in deploy/gate.yml.example and deploy/README.md.
        repo_root = Path(__file__).resolve().parents[2]
        example_text = (repo_root / "deploy" / "gate.yml.example").read_text("utf-8")
        assert "onlineMode: false" in example_text
        assert "forceKeyAuthentication: false" in example_text
        readme_text = (repo_root / "deploy" / "README.md").read_text("utf-8")
        assert "PEERHOST_GATE_ONLINE_MODE" in readme_text or "--no-online-mode" in readme_text
        assert "online-mode: false" in readme_text

    def test_bug_v3_11_failure_banner_never_claims_complete_and_exits_one(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        from peerhost.setup import cli
        from peerhost.setup.apply import ApplyReport, HealthCheckResult

        def failing_apply(*_args: object, **_kwargs: object) -> ApplyReport:
            return ApplyReport(
                commands_planned=(("sudo", "docker", "compose", "up", "-d"),),
                commands_executed=(("sudo", "docker", "compose", "up", "-d"),),
                port_conflicts=(),
                health=HealthCheckResult(coordinator_ok=False, gate_ok=False, public_https_ok=None),
                warnings=(),
                errors=("sudo docker compose: No such image: ghcr.io/fatedier/frps:latest",),
            )

        monkeypatch.setattr(cli, "apply_setup", failing_apply)

        for lang, forbidden_banner, expected_marker in (
            ("en", "PeerHost setup complete!", "FAILED"),
            ("vi", "Hoan tat cai dat PeerHost!", "THAT BAI"),
        ):
            out: list[str] = []
            rc = cli.main(
                [
                    "--non-interactive",
                    "--no-ip-detect",
                    "--lang",
                    lang,
                    "--mode",
                    "lan",
                    "--lan-host",
                    "100.64.0.10",
                    "--coordinator",
                    "manual",
                    "--repo-root",
                    str(tmp_path / lang),
                ],
                print_fn=out.append,
            )
            full = "\n".join(out)
            assert rc == 1
            assert forbidden_banner not in full
            assert expected_marker in full
            assert "No such image" in full

    def test_bug_v3_11_internal_loopback_port_conflict_checks_and_diagnostics(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        from peerhost.setup import apply as apply_mod
        from peerhost.setup.apply import (
            HealthCheckResult,
            apply_setup,
            describe_port_conflict,
            detect_port_conflicts,
        )
        from peerhost.setup.cli import _print_final_summary
        from peerhost.setup.crypto import generate_secrets
        from peerhost.setup.models import (
            DEFAULT_GATE_API_PORT,
            DEFAULT_LIMBO_PORT,
            DEFAULT_SLOT_COUNT,
            DEFAULT_SLOT_START,
            SetupPlan,
            SystemProbe,
        )
        from peerhost.setup.render import write_setup_files

        plan_ak = SetupPlan(
            public_mode="lan",
            lan_host="100.64.0.10",
            anti_kick=True,
            tunnel_provider="frp",
            coordinator_runtime="manual",
        )
        internal_ports = plan_ak.required_internal_loopback_ports()
        assert DEFAULT_GATE_API_PORT in internal_ports
        assert DEFAULT_LIMBO_PORT in internal_ports
        for slot_port in range(DEFAULT_SLOT_START, DEFAULT_SLOT_START + DEFAULT_SLOT_COUNT):
            assert slot_port in internal_ports
        assert len(internal_ports) == 2 + DEFAULT_SLOT_COUNT

        plan_no_ak = SetupPlan(
            public_mode="lan",
            lan_host="100.64.0.10",
            anti_kick=False,
            tunnel_provider="none",
            coordinator_runtime="manual",
        )
        assert plan_no_ak.required_internal_loopback_ports() == []

        # Verify detect_port_conflicts supports include_internal_loopback=True.
        probed_ports: list[int] = []

        class _FakeSock:
            def __init__(self, *_a: object, **_kw: object) -> None:
                pass

            def settimeout(self, _t: float) -> None:
                pass

            def connect_ex(self, addr: tuple[str, int]) -> int:
                probed_ports.append(addr[1])
                return 0 if addr[1] in (8080, 25570, 25605) else 111

            def close(self) -> None:
                pass

        monkeypatch.setattr(apply_mod.socket, "socket", _FakeSock)
        found = detect_port_conflicts([8000], include_internal_loopback=True)
        assert 8080 in probed_ports
        assert 25570 in probed_ports
        assert 25600 in probed_ports
        assert 25631 in probed_ports
        assert found == [8080, 25570, 25605]

        # Clear per-port diagnostics for internal loopback ports.
        assert "Gate" in describe_port_conflict(8080, plan_ak)
        assert "PicoLimbo" in describe_port_conflict(25570, plan_ak)
        assert "slot" in describe_port_conflict(25605, plan_ak).lower()

        # apply_setup surfaces internal loopback conflicts and diagnostics in report & CLI output.
        rendered = write_setup_files(tmp_path, plan_ak, generate_secrets(plan_ak))
        probe = SystemProbe(
            total_ram_mib=2048,
            target_uid=1000,
            target_gid=1000,
            target_user="ubuntu",
            target_group="ubuntu",
            is_direct_root=False,
            has_docker=False,
            has_docker_compose=False,
            docker_needs_sudo=False,
            has_systemd=False,
            has_ufw=False,
            ssh_port=22,
            existing_env_path=None,
            existing_env={},
        )
        report = apply_setup(
            tmp_path,
            plan_ak,
            probe,
            rendered,
            dry_run=False,
            check_ports=True,
            health_probe=lambda _p: HealthCheckResult(True, True, None),
        )
        assert set(report.port_conflicts) >= {8080, 25570, 25605}
        assert report.internal_port_conflicts == (8080, 25570, 25605)
        assert len(report.port_conflict_details) == 3

        summary_lines: list[str] = []
        _print_final_summary(
            plan_ak,
            rendered,
            report,
            admin_key="",
            show_admin_key=False,
            dry_run=False,
            print_fn=summary_lines.append,
        )
        summary_text = "\n".join(summary_lines)
        assert "8080" in summary_text and "Gate" in summary_text
        assert "25570" in summary_text and "PicoLimbo" in summary_text
        assert "25605" in summary_text

    def test_bug_v3_11_ufw_interface_validation_and_scoped_commands(
        self,
        tmp_path: Path,
    ) -> None:
        from peerhost.setup.apply import HealthCheckResult, apply_setup, build_ufw_commands
        from peerhost.setup.cli import main
        from peerhost.setup.crypto import generate_secrets
        from peerhost.setup.models import SetupPlan, SystemProbe
        from peerhost.setup.probe import parse_env_file
        from peerhost.setup.render import write_setup_files

        valid_ifaces = (
            "",
            "tailscale0",
            "wg0",
            "eth0",
            "eth0.100",
            "eth0:1",
            "br-1a2b3c4d5e6f",
        )
        for valid_iface in valid_ifaces:
            p = SetupPlan(
                public_mode="lan",
                lan_host="100.64.0.10",
                configure_ufw=True,
                ufw_interface=valid_iface,
            )
            assert p.ufw_interface == valid_iface

        for bad_iface in (
            "-f",
            "--force",
            "eth0; rm -rf /",
            "eth0 && id",
            "eth0$(id)",
            "eth0\nallow 9999",
            "a" * 16,
            "eth 0",
            "eth0/24",
            "..",
        ):
            with pytest.raises(ValueError, match="ufw_interface"):
                SetupPlan(
                    public_mode="lan",
                    lan_host="100.64.0.10",
                    configure_ufw=True,
                    ufw_interface=bad_iface,
                )

        # SSH stays unconditional to prevent lockout if VPN/Tailscale drops, while all
        # PeerHost service allow rules are scoped with `in on <iface> to any port <p> proto ...`.
        scoped_plan = SetupPlan(
            public_mode="domain",
            domain="mc.example.com",
            anti_kick=True,
            tunnel_provider="frp",
            configure_ufw=True,
            ufw_interface="tailscale0",
        )
        cmds = build_ufw_commands(scoped_plan, ssh_port=2222, use_sudo=True)
        assert cmds[0] == ["sudo", "ufw", "allow", "2222/tcp", "comment", "SSH"]
        assert "in" not in cmds[0] and "on" not in cmds[0]
        service_allow_cmds = [c for c in cmds[1:] if c[:3] == ["sudo", "ufw", "allow"]]
        assert len(service_allow_cmds) == 5
        for svc_cmd in service_allow_cmds:
            assert svc_cmd[3:6] == ["in", "on", "tailscale0"]
        joined = [" ".join(c) for c in cmds]
        assert any("in on tailscale0 to any port 443 proto udp" in line for line in joined)
        assert any("in on tailscale0 to any port 25565 proto tcp" in line for line in joined)
        assert any("in on tailscale0 to any port 7000 proto tcp" in line for line in joined)
        full_text = "\n".join(joined)
        for loopback in ("8080", "25570", "25600"):
            assert loopback not in full_text

        # Failing interface-scoped SSH rule still aborts `default deny incoming` & `--force enable`.
        rendered = write_setup_files(tmp_path, scoped_plan, generate_secrets(scoped_plan))
        probe = SystemProbe(
            total_ram_mib=1024,
            target_uid=1000,
            target_gid=1000,
            target_user="ubuntu",
            target_group="ubuntu",
            is_direct_root=False,
            has_docker=False,
            has_docker_compose=False,
            docker_needs_sudo=False,
            has_systemd=False,
            has_ufw=True,
            ssh_port=2222,
            existing_env_path=None,
            existing_env={},
        )
        executed: list[list[str]] = []

        def fail_first_ufw(
            argv: list[str] | tuple[str, ...],
            _cwd: Path | None,
        ) -> subprocess.CompletedProcess[str]:
            cmd = list(argv)
            executed.append(cmd)
            return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="invalid interface")

        rep = apply_setup(
            tmp_path,
            scoped_plan,
            probe,
            rendered,
            dry_run=False,
            check_ports=False,
            runner=fail_first_ufw,
            health_probe=lambda _p: HealthCheckResult(True, True, True),
        )
        exec_text = "\n".join(" ".join(c) for c in executed)
        assert "default deny incoming" not in exec_text
        assert "--force enable" not in exec_text
        assert any("SSH lockout protection" in e for e in rep.errors)

        # CLI accepts valid --ufw-interface, persists it, and rejects injection with exit code 2.
        cli_repo = tmp_path / "cli_ufw"
        rc_ok = main(
            [
                "--non-interactive",
                "--dry-run",
                "--no-ip-detect",
                "--lang",
                "en",
                "--mode",
                "lan",
                "--lan-host",
                "100.64.0.10",
                "--ufw",
                "--ufw-interface",
                "tailscale0",
                "--coordinator",
                "manual",
                "--repo-root",
                str(cli_repo),
            ],
            print_fn=lambda _s: None,
        )
        assert rc_ok == 0
        ufw_env = parse_env_file(cli_repo / "deploy" / ".env")
        assert ufw_env["PEERHOST_UFW_INTERFACE"] == "tailscale0"

        rc_bad = main(
            [
                "--non-interactive",
                "--dry-run",
                "--no-ip-detect",
                "--lang",
                "en",
                "--mode",
                "lan",
                "--lan-host",
                "100.64.0.10",
                "--ufw",
                "--ufw-interface",
                "eth0;id",
                "--coordinator",
                "manual",
                "--repo-root",
                str(tmp_path / "cli_ufw_bad"),
            ],
            print_fn=lambda _s: None,
        )
        assert rc_bad == 2

    def test_bug_v3_18_systemd_memory_limits_and_hardening_preserved(self, tmp_path: Path) -> None:
        from peerhost.setup.models import SetupPlan
        from peerhost.setup.render import render_systemd_unit

        plan = SetupPlan(
            public_mode="lan",
            lan_host="100.64.0.10",
            coordinator_runtime="systemd",
        )
        unit = render_systemd_unit(tmp_path, plan)
        assert "MemoryHigh=384M\n" in unit
        assert "MemoryMax=512M\n" in unit
        assert "MemoryMax=256M" not in unit
        # All systemd hardening directives preserved.
        assert "NoNewPrivileges=true\n" in unit
        assert "PrivateTmp=true\n" in unit
        assert "ProtectSystem=strict\n" in unit
        assert "ReadWritePaths=" in unit
        assert "--no-proxy-headers --ws-max-size 65536 --limit-concurrency 256" in unit

        repo_root = Path(__file__).resolve().parents[2]
        readme_text = (repo_root / "deploy" / "README.md").read_text("utf-8")
        assert "MemoryHigh=384M" in readme_text
        assert "MemoryMax=512M" in readme_text
        assert "MemoryMax=220M" not in readme_text

    def test_bug_v3_19_gate_and_frps_gomemlimit_and_memory_headroom(self) -> None:
        import yaml

        from peerhost.setup.models import SetupPlan
        from peerhost.setup.render import render_docker_compose

        for backend in ("velocity", "vanilla"):
            plan = SetupPlan(
                public_mode="lan",
                lan_host="100.64.0.10",
                anti_kick=True,
                tunnel_provider="frp",
                backend_kind=backend,  # type: ignore[arg-type]
            )
            rendered = render_docker_compose(plan)
            assert rendered is not None
            doc = yaml.safe_load(rendered)

            gate = doc["services"]["gate"]
            assert gate["mem_limit"] == "128m"
            assert gate["memswap_limit"] == "160m"
            assert gate["environment"]["GOMEMLIMIT"] == "104MiB"
            if backend == "vanilla":
                assert "GATE_VELOCITY_SECRET" not in gate["environment"]
            else:
                assert "GATE_VELOCITY_SECRET" in gate["environment"]

            frps = doc["services"]["frps"]
            assert frps["mem_limit"] == "64m"
            assert frps["memswap_limit"] == "96m"
            assert frps["environment"]["GOMEMLIMIT"] == "48MiB"

        repo_root = Path(__file__).resolve().parents[2]
        manual = yaml.safe_load((repo_root / "deploy" / "docker-compose.yml").read_text("utf-8"))
        assert manual["services"]["gate"]["mem_limit"] == "128m"
        assert manual["services"]["gate"]["memswap_limit"] == "160m"
        assert manual["services"]["gate"]["environment"]["GOMEMLIMIT"] == "104MiB"
        assert manual["services"]["frps"]["mem_limit"] == "64m"
        assert manual["services"]["frps"]["environment"]["GOMEMLIMIT"] == "48MiB"

    def test_bug_v3_20_gate_quota_strict_public_vs_relaxed_lan(self, tmp_path: Path) -> None:
        import yaml

        from peerhost.setup.cli import main
        from peerhost.setup.crypto import generate_secrets
        from peerhost.setup.models import SetupPlan
        from peerhost.setup.probe import parse_env_file
        from peerhost.setup.render import render_gate_yml

        # Public modes keep strict anti-DDoS defaults.
        for pub_plan in (
            SetupPlan(public_mode="domain", domain="mc.example.com", anti_kick=True),
            SetupPlan(public_mode="ip_sslip", public_ipv4="203.0.113.42", anti_kick=True),
        ):
            assert pub_plan.effective_gate_quota_profile == "strict"
            gate = yaml.safe_load(render_gate_yml(pub_plan, generate_secrets(pub_plan)))
            quota = gate["config"]["quota"]
            assert quota["connections"]["enabled"] is True
            assert quota["connections"]["ops"] == 5.0
            assert quota["connections"]["burst"] == 10
            assert quota["connections"]["maxEntries"] == 1000
            assert quota["logins"]["enabled"] is True
            assert quota["logins"]["ops"] == 0.4
            assert quota["logins"]["burst"] == 3
            assert quota["logins"]["maxEntries"] == 1000

        # LAN mode automatically relaxes per-IP quota for shared LAN/Tailscale/NAT groups.
        lan_plan = SetupPlan(public_mode="lan", lan_host="100.64.0.10", anti_kick=True)
        assert lan_plan.effective_gate_quota_profile == "lan"
        lan_gate = yaml.safe_load(render_gate_yml(lan_plan, generate_secrets(lan_plan)))
        lan_quota = lan_gate["config"]["quota"]
        assert lan_quota["connections"]["enabled"] is True
        assert lan_quota["connections"]["ops"] >= 20
        assert lan_quota["connections"]["burst"] >= 30
        assert lan_quota["connections"]["maxEntries"] >= 1000
        assert lan_quota["logins"]["enabled"] is True
        assert lan_quota["logins"]["ops"] >= 5
        assert lan_quota["logins"]["burst"] >= 20
        assert lan_quota["logins"]["maxEntries"] >= 1000

        # Explicit override works in both directions and persists via CLI --gate-quota.
        override_plan = SetupPlan(
            public_mode="domain",
            domain="mc.example.com",
            anti_kick=True,
            gate_quota_profile="lan",
        )
        assert override_plan.effective_gate_quota_profile == "lan"
        ov_gate = yaml.safe_load(render_gate_yml(override_plan, generate_secrets(override_plan)))
        assert ov_gate["config"]["quota"]["logins"]["burst"] >= 20

        rc = main(
            [
                "--non-interactive",
                "--dry-run",
                "--no-ip-detect",
                "--lang",
                "en",
                "--mode",
                "domain",
                "--domain",
                "mc.example.com",
                "--gate-quota",
                "lan",
                "--coordinator",
                "manual",
                "--repo-root",
                str(tmp_path),
            ],
            print_fn=lambda _s: None,
        )
        assert rc == 0
        assert parse_env_file(tmp_path / "deploy" / ".env")["PEERHOST_GATE_QUOTA_PROFILE"] == "lan"
        cli_gate = yaml.safe_load((tmp_path / "deploy" / "gate.yml").read_text("utf-8"))
        assert cli_gate["config"]["quota"]["logins"]["burst"] >= 20

        # Re-run without --gate-quota preserves persisted profile.
        rc2 = main(
            [
                "--non-interactive",
                "--dry-run",
                "--no-ip-detect",
                "--lang",
                "en",
                "--mode",
                "domain",
                "--domain",
                "mc.example.com",
                "--coordinator",
                "manual",
                "--repo-root",
                str(tmp_path),
            ],
            print_fn=lambda _s: None,
        )
        assert rc2 == 0
        assert parse_env_file(tmp_path / "deploy" / ".env")["PEERHOST_GATE_QUOTA_PROFILE"] == "lan"

        repo_root = Path(__file__).resolve().parents[2]
        example_doc = yaml.safe_load((repo_root / "deploy" / "gate.yml.example").read_text("utf-8"))
        assert "quota" in example_doc["config"]
        assert example_doc["config"]["quota"]["connections"]["enabled"] is True
        assert example_doc["config"]["quota"]["logins"]["enabled"] is True


