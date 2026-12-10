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
        # anti-kick Y, frp 1, velocity 1, admin Y, systemd 1, confirm Y).
        answers_1 = iter(["1", "2", "", "y", "1", "1", "y", "1", "y"])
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
        answers_2 = iter(["1", "1", "1", "mc.demo.test", "", "y", "1", "1", "y", "1", "y"])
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

        from peerhost.setup import apply as apply_mod
        from peerhost.setup import crypto as crypto_mod
        from peerhost.setup import render as render_mod
        from peerhost.setup.apply import HealthCheckResult, apply_setup
        from peerhost.setup.crypto import generate_secrets
        from peerhost.setup.models import SetupPlan, SystemProbe
        from peerhost.setup.render import write_setup_files

        chowned: list[tuple[Path, int, int]] = []
        monkeypatch.setattr(os, "geteuid", lambda: 0)
        monkeypatch.setattr(
            os,
            "chown",
            lambda p, uid, gid: chowned.append((Path(p), int(uid), int(gid))),
        )
        # Ensure module references see patched os.geteuid/chown.
        assert render_mod.os is os and crypto_mod.os is os and apply_mod.os is os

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
        chowned_paths = {p for p, uid, gid in chowned if uid == 1000 and gid == 1000}
        assert (tmp_path / "deploy" / ".env") in chowned_paths
        assert (tmp_path / "deploy" / "gate.yml") in chowned_paths
        assert (tmp_path / "deploy" / "certs" / "server.key") in chowned_paths
        assert (tmp_path / "deploy" / "secrets" / "ca.key") in chowned_paths
        assert (tmp_path / "deploy" / "runtime" / "gate_cache") in chowned_paths
        assert (tmp_path / "app" / "storage") in chowned_paths
        assert rendered.onboarding_dir in chowned_paths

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

        # M1: systemd unit escapes `%` and quotes paths with spaces; invalid target_user rejected.
        unit = render_systemd_unit(tmp_path / "My 100% Server", plan)
        assert "100%%" in unit
        assert '"/' in unit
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
