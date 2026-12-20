"""Pure config renderers, generated Docker Compose, onboarding bundle, and validation."""

from __future__ import annotations

import hashlib
import hmac
import logging
import shlex
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import yaml

from peerhost.client.config import ClientSettings
from peerhost.server.config import ServerSettings
from peerhost.setup._fs import (
    ensure_safe_dir,
    safe_atomic_write_bytes,
    safe_atomic_write_json,
)
from peerhost.setup.crypto import FrpPkiResult, ensure_frp_pki
from peerhost.setup.i18n import tr
from peerhost.setup.models import (
    DEFAULT_GATE_API_PORT,
    DEFAULT_LIMBO_PORT,
    DEFAULT_SLOT_COUNT,
    DEFAULT_SLOT_START,
    GeneratedSecrets,
    SetupPlan,
)
from peerhost.shared.files import is_valid_sha256, sha256_file

logger = logging.getLogger(__name__)

# Immutable verified release tags for all PeerHost Compose services (never `:latest`).
# Verified via GHCR / Docker Hub manifests. Note: Minekube Gate v0.84.17 is the latest
# upstream release and supports up to Minecraft 26.4 (upstream has not yet released 26.4.1).
GATE_IMAGE: str = "ghcr.io/minekube/gate:v0.84.17"
PICOLIMBO_IMAGE: str = "ghcr.io/quozul/picolimbo:v1.16.1-mc26.4.1"
FRPS_IMAGE: str = "ghcr.io/fatedier/frps:v0.72.1"
RATHOLE_IMAGE: str = "rapiz1/rathole:v0.5.0"
CADDY_IMAGE: str = "caddy:2.11.9-alpine"

GATE_GOMEMLIMIT: str = "104MiB"
FRPS_GOMEMLIMIT: str = "48MiB"

_COMPOSE_LOGGING: dict[str, Any] = {
    "driver": "json-file",
    "options": {
        "max-size": "5m",
        "max-file": "3",
    },
}
_FORBIDDEN_ENV_VALUE_CHARS = frozenset({"\r", "\n", "\x00", "$", "`", "'", '"', ";", "\\"})


def _env_ref(var_name: str) -> str:
    """Return a Docker Compose variable interpolation placeholder."""
    return "${" + var_name + "}"


def _validate_systemd_path(path: Path) -> str:
    raw = str(path)
    if "\n" in raw or "\r" in raw or "\x00" in raw or '"' in raw:
        raise ValueError(f"Unsupported characters in path for systemd unit: {raw!r}")
    return raw


def _systemd_raw_path(path: Path) -> str:
    """Format a path for unquoted systemd directives (WorkingDirectory, EnvironmentFile)."""
    return _validate_systemd_path(path).replace("%", "%%")


def _systemd_exec_arg(path: Path) -> str:
    """Format a path argument for ``ExecStart=`` / ``ReadWritePaths=``."""
    escaped = _validate_systemd_path(path).replace("%", "%%").replace("$", "$$")
    if any(ch.isspace() for ch in escaped):
        return f'"{escaped}"'
    return escaped


def _systemd_env_assignment(key: str, path: Path) -> str:
    """Format ``Environment=`` assignment quoting the whole ``KEY=VALUE`` pair if needed."""
    escaped = _validate_systemd_path(path).replace("\\", "\\\\").replace("%", "%%")
    pair = f"{key}={escaped}"
    if any(ch.isspace() for ch in pair):
        return f'"{pair}"'
    return pair


@dataclass(frozen=True)
class RenderedSetup:
    """Artifacts generated and validated on disk by :func:`write_setup_files`."""

    env_map: dict[str, str]
    env_path: Path
    written_files: tuple[Path, ...]
    compose_path: Path | None
    service_path: Path | None
    run_script_path: Path
    onboarding_dir: Path
    guide_path: Path
    pki_result: FrpPkiResult | None
    compose_text: str | None = None
    systemd_unit_text: str | None = None
    velocity_secret_path: Path | None = None


_FRPS_HOOK_SECRET_DOMAIN: bytes = b"peerhost-frps-hook-secret-v1"


def _derive_frps_hook_secret(secrets: GeneratedSecrets) -> str:
    """Return an explicit or deterministically derived 64-hex ``PEERHOST_FRPS_HOOK_SECRET``.

    Derives strictly from the VPS-only ``secrets.secret_key`` (never client-distributed
    ``secrets.frps_token``) so no compromised Host client can compute the secret offline.
    """
    explicit = getattr(secrets, "frps_hook_secret", "")
    if isinstance(explicit, str) and explicit.strip():
        return explicit.strip()
    key_material = secrets.secret_key
    return hmac.new(
        key_material.encode("utf-8"),
        _FRPS_HOOK_SECRET_DOMAIN,
        hashlib.sha256,
    ).hexdigest()


def build_env_map(plan: SetupPlan, secrets: GeneratedSecrets) -> dict[str, str]:
    """Build the canonical ``PEERHOST_*`` environment dictionary for ``deploy/.env``."""
    env: dict[str, str] = {
        "PEERHOST_SECRET_KEY": secrets.secret_key,
        "PEERHOST_API_KEY": secrets.api_key,
        "PEERHOST_ADMIN_KEY": secrets.admin_key,
        "PEERHOST_REQUIRE_API_KEY": "true",
        "PEERHOST_ALLOW_ANONYMOUS_READ": "false",
        "PEERHOST_HOST": plan.coordinator_bind_host,
        "PEERHOST_PORT": str(plan.coordinator_port),
        "PEERHOST_TRUSTED_PROXY_HEADERS": "true" if plan.trusted_proxy_headers else "false",
        "PEERHOST_TRUSTED_PROXY_IPS": "127.0.0.1/32,::1/128",
        "PEERHOST_PACK_BACKEND": "local",
        "PEERHOST_AUTO_GC_INTERVAL_SECONDS": "300",
        "PEERHOST_PROXY_ENABLED": "true" if plan.anti_kick else "false",
        "PEERHOST_GATE_API_URL": (
            f"http://127.0.0.1:{DEFAULT_GATE_API_PORT}" if plan.anti_kick else ""
        ),
        "PEERHOST_TUNNEL_PROVIDER": plan.tunnel_provider,
        "PEERHOST_GAME_HOSTNAME": plan.game_hostname,
        "PEERHOST_GATE_ONLINE_MODE": "true" if plan.online_mode else "false",
        "PEERHOST_GATE_QUOTA_PROFILE": plan.gate_quota_profile,
        "PEERHOST_SLOT_PORT_START": str(DEFAULT_SLOT_START),
        "PEERHOST_SLOT_PORT_COUNT": str(DEFAULT_SLOT_COUNT),
        "PEERHOST_FRPS_HOOK_SECRET": _derive_frps_hook_secret(secrets),
        "PEERHOST_UID": str(plan.target_uid),
        "PEERHOST_GID": str(plan.target_gid),
    }
    if plan.ufw_interface:
        env["PEERHOST_UFW_INTERFACE"] = plan.ufw_interface
    if plan.needs_caddy:
        env["PEERHOST_CADDY_SITE"] = plan.public_api_host
    if plan.uses_velocity_forwarding:
        env["PEERHOST_VELOCITY_SECRET"] = secrets.velocity_secret
    if plan.anti_kick and plan.tunnel_provider == "frp":
        env["PEERHOST_FRPS_PORT"] = str(plan.frps_port)
        env["PEERHOST_FRPS_TOKEN"] = secrets.frps_token
    elif plan.anti_kick and plan.tunnel_provider == "rathole":
        env["PEERHOST_RATHOLE_PORT"] = str(plan.rathole_port)
        env["PEERHOST_RATHOLE_TOKEN"] = secrets.rathole_token
        env["PEERHOST_RATHOLE_PRIVATE_KEY"] = secrets.rathole_private_key
        env["PEERHOST_RATHOLE_PUBLIC_KEY"] = secrets.rathole_public_key
    return env


def render_env_file(env_map: Mapping[str, str]) -> str:
    """Serialize ``env_map`` into a clean dotenv file safe for bash, Compose, and systemd."""
    lines = [
        "# Generated by peerhost-setup (chmod 600). Never commit this file to git.",
        "",
    ]
    for key, value in env_map.items():
        if any(ch in _FORBIDDEN_ENV_VALUE_CHARS for ch in value) or any(
            ch.isspace() for ch in value
        ):
            raise ValueError(
                f"Environment value for {key} contains unsafe whitespace or shell metacharacters."
            )
        lines.append(f"{key}={value}")
    lines.append("")
    return "\n".join(lines)


def _build_gate_quota(plan: SetupPlan) -> dict[str, dict[str, Any]]:
    """Return Gate per-IP connection/login quota settings for the resolved profile."""
    if plan.effective_gate_quota_profile == "lan":
        return {
            "connections": {
                "enabled": True,
                "ops": 30.0,
                "burst": 60,
                "maxEntries": 1000,
            },
            "logins": {
                "enabled": True,
                "ops": 10.0,
                "burst": 30,
                "maxEntries": 1000,
            },
        }
    return {
        "connections": {
            "enabled": True,
            "ops": 5.0,
            "burst": 10,
            "maxEntries": 1000,
        },
        "logins": {
            "enabled": True,
            "ops": 0.4,
            "burst": 3,
            "maxEntries": 1000,
        },
    }


def render_gate_yml(plan: SetupPlan, secrets: GeneratedSecrets) -> str:
    """Render Minekube Gate full-proxy YAML with loopback ConnectRPC API."""
    forwarding: dict[str, Any]
    if plan.uses_velocity_forwarding:
        forwarding = {
            "mode": "velocity",
            "velocitySecret": secrets.velocity_secret,
        }
    else:
        forwarding = {"mode": "none"}

    doc: dict[str, Any] = {
        "config": {
            "bind": f"0.0.0.0:{plan.mc_port}",
            "onlineMode": plan.online_mode,
            "servers": {
                "limbo": f"127.0.0.1:{DEFAULT_LIMBO_PORT}",
            },
            "try": ["limbo"],
            "failoverOnUnexpectedServerDisconnect": True,
            "forwarding": forwarding,
            "lite": {"enabled": False},
            "connectionTimeout": "5s",
            "readTimeout": "30s",
            "writeTimeout": "10s",
            "quota": _build_gate_quota(plan),
            "compression": {"threshold": 256, "level": -1},
            "status": {
                "motd": "PeerHost Minecraft Network\nAuto-failover proxy enabled",
                "showMaxPlayers": 20,
                "logPingRequests": False,
                "announceForge": False,
            },
            "brandSuffix": " (PeerHost)",
            "acceptTransfers": False,
            "bungeePluginChannelEnabled": False,
            "builtinCommands": True,
            "requireBuiltinCommandPermissions": True,
            "announceProxyCommands": False,
            "forceKeyAuthentication": plan.online_mode,
            "onlineModeKickExistingPlayers": False,
            "debug": False,
            "shutdownReason": "Proxy is restarting.\nPlease reconnect in a moment.",
        },
        "api": {
            "enabled": True,
            "bind": f"127.0.0.1:{DEFAULT_GATE_API_PORT}",
        },
    }
    header = "# Generated by peerhost-setup (chmod 600). Never commit real secrets.\n"
    return header + yaml.safe_dump(doc, sort_keys=False, allow_unicode=False)


def render_picolimbo_toml(plan: SetupPlan) -> str:
    """Render PicoLimbo internal loopback fallback lobby TOML."""
    if plan.uses_velocity_forwarding:
        forwarding_block = (
            "[forwarding]\n"
            'method = "MODERN"\n'
            'secret = "${PEERHOST_VELOCITY_SECRET}"\n'
        )
    else:
        forwarding_block = '[forwarding]\nmethod = "NONE"\n'

    return (
        "# Generated by peerhost-setup (chmod 600). Loopback-only fallback lobby.\n\n"
        f'bind = "127.0.0.1:{DEFAULT_LIMBO_PORT}"\n'
        'welcome_message = "Dang chuyen doi may chu... Vui long cho trong giay lat. '
        '| Switching host... Please wait, you will be reconnected automatically."\n'
        'action_bar = "PeerHost Limbo - Dang cho may chu moi / Waiting for next host..."\n'
        'default_game_mode = "spectator"\n'
        "hardcore = false\n"
        "fetch_player_skins = false\n"
        "reduced_debug_info = true\n"
        "accept_transfers = false\n\n"
        f"{forwarding_block}\n"
        "[world]\n"
        "spawn_position = [0.0, 320.0, 0.0]\n"
        "spawn_rotation = [0.0, 0.0]\n"
        'dimension = "overworld"\n'
        'time = "noon"\n\n'
        "[fly]\n"
        "allow_flight = true\n"
        "flying = true\n"
        "flying_speed = 0.0\n\n"
        "[title]\n"
        "enabled = true\n"
        'title = "Dang chuyen may chu / Switching Host"\n'
        'subtitle = "Vui long cho... Tu dong ket noi lai / Reconnecting automatically"\n'
        "fade_in = 10\n"
        "stay = 120\n"
        "fade_out = 20\n\n"
        "[server_list]\n"
        "reply_to_status = true\n"
        "max_players = 20\n"
        'message_of_the_day = "PeerHost Limbo (Internal)"\n'
        "show_online_player_count = false\n"
    )


def render_frps_toml(plan: SetupPlan) -> str:
    """Render frps TOML with CA-signed server TLS and loopback-only forwarded slots."""
    slot_end = DEFAULT_SLOT_START + DEFAULT_SLOT_COUNT - 1
    return (
        "# Generated by peerhost-setup (chmod 600). CA-signed TLS enabled, loopback slots only.\n\n"
        'bindAddr = "0.0.0.0"\n'
        f"bindPort = {plan.frps_port}\n\n"
        'proxyBindAddr = "127.0.0.1"\n'
        "allowPorts = [\n"
        f"  {{ start = {DEFAULT_SLOT_START}, end = {slot_end} }},\n"
        "]\n\n"
        'auth.method = "token"\n'
        'auth.additionalScopes = ["HeartBeats", "NewWorkConns"]\n'
        'auth.token = "{{ .Envs.PEERHOST_FRPS_TOKEN }}"\n\n'
        "transport.tls.force = true\n"
        'transport.tls.certFile = "/etc/frp/certs/server.crt"\n'
        'transport.tls.keyFile = "/etc/frp/certs/server.key"\n\n'
        "transport.tcpMux = true\n"
        "transport.tcpMuxKeepaliveInterval = 2\n"
        "transport.tcpKeepalive = 5\n"
        "transport.maxPoolCount = 5\n"
        "detailedErrorsToClient = false\n"
    )


def render_rathole_server_toml(plan: SetupPlan, secrets: GeneratedSecrets) -> str:
    """Render rathole Noise NK server TOML with 32 loopback-only backend slots."""
    lines = [
        "# Generated by peerhost-setup (chmod 600). Noise NK encrypted, loopback slots only.",
        "",
        "[server]",
        f'bind_addr = "0.0.0.0:{plan.rathole_port}"',
        f'default_token = "{secrets.rathole_token}"',
        "heartbeat_interval = 2",
        "",
        "[server.transport]",
        'type = "noise"',
        "",
        "[server.transport.tcp]",
        "nodelay = true",
        "keepalive_secs = 2",
        "keepalive_interval = 2",
        "",
        "[server.transport.noise]",
        'pattern = "Noise_NK_25519_ChaChaPoly_BLAKE2s"',
        f'local_private_key = "{secrets.rathole_private_key}"',
        "",
    ]
    for idx in range(DEFAULT_SLOT_COUNT):
        port = DEFAULT_SLOT_START + idx
        lines.append(f"[server.services.slot-{idx}]")
        lines.append(f'bind_addr = "127.0.0.1:{port}"')
        lines.append("")
    return "\n".join(lines)


def render_caddyfile(plan: SetupPlan) -> str:
    """Render high-speed direct-to-VPS Caddyfile (HTTP/2 + HTTP/3 + SSE flush_interval -1)."""
    return (
        "# Generated by peerhost-setup. Direct HTTPS termination for PeerHost Coordinator.\n\n"
        "{\n"
        "    admin off\n"
        "}\n\n"
        f"{plan.public_api_host} {{\n"
        '    header Strict-Transport-Security "max-age=31536000; includeSubDomains"\n'
        "    encode zstd gzip\n"
        "    handle /internal/* {\n"
        "        respond 404\n"
        "    }\n"
        "    handle /internal {\n"
        "        respond 404\n"
        "    }\n"
        "    handle {\n"
        f"        reverse_proxy 127.0.0.1:{plan.coordinator_port} {{\n"
        "            flush_interval -1\n"
        "            transport http {\n"
        "                read_timeout 0\n"
        "                write_timeout 0\n"
        "            }\n"
        "        }\n"
        "    }\n"
        "}\n"
    )


def render_docker_compose(plan: SetupPlan) -> str | None:
    """Render ``deploy/docker-compose.generated.yml`` containing only enabled services."""
    if not plan.needs_docker:
        return None

    services: dict[str, Any] = {}
    volumes: dict[str, Any] = {}

    if plan.anti_kick:
        gate_env: dict[str, str] = {"GOMEMLIMIT": GATE_GOMEMLIMIT}
        if plan.uses_velocity_forwarding:
            gate_env["GATE_VELOCITY_SECRET"] = _env_ref("PEERHOST_VELOCITY_SECRET")
        gate_svc: dict[str, Any] = {
            "image": GATE_IMAGE,
            "container_name": "peerhost-gate",
            "restart": "unless-stopped",
            "network_mode": "host",
            "user": "${PEERHOST_UID}:${PEERHOST_GID}",
            "command": ["-c", "/etc/gate/gate.yml"],
            "environment": gate_env,
            "volumes": [
                "./gate.yml:/etc/gate/gate.yml:ro",
                "./runtime/gate_cache:/var/cache/gate:rw",
            ],
            "read_only": True,
            "security_opt": ["no-new-privileges:true"],
            "cap_drop": ["ALL"],
            "mem_limit": "128m",
            "memswap_limit": "160m",
            "pids_limit": 128,
            "healthcheck": {
                "test": ["CMD", "/gate", "-V"],
                "interval": "30s",
                "timeout": "5s",
                "retries": 3,
                "start_period": "10s",
            },
            "logging": _COMPOSE_LOGGING,
        }
        services["gate"] = gate_svc

        limbo_svc: dict[str, Any] = {
            "image": PICOLIMBO_IMAGE,
            "container_name": "peerhost-picolimbo",
            "restart": "unless-stopped",
            "network_mode": "host",
            "user": "${PEERHOST_UID}:${PEERHOST_GID}",
            "command": ["pico_limbo", "-c", "/etc/picolimbo/server.toml", "--skip-banner"],
            "volumes": ["./picolimbo.toml:/etc/picolimbo/server.toml:ro"],
            "read_only": True,
            "security_opt": ["no-new-privileges:true"],
            "cap_drop": ["ALL"],
            "mem_limit": "24m",
            "memswap_limit": "32m",
            "pids_limit": 64,
            "healthcheck": {
                "test": ["CMD", "/usr/local/bin/pico_limbo", "--version"],
                "interval": "30s",
                "timeout": "5s",
                "retries": 3,
                "start_period": "5s",
            },
            "logging": _COMPOSE_LOGGING,
        }
        if plan.uses_velocity_forwarding:
            limbo_svc["environment"] = {
                "PEERHOST_VELOCITY_SECRET": _env_ref("PEERHOST_VELOCITY_SECRET"),
            }
        services["picolimbo"] = limbo_svc

        if plan.tunnel_provider == "frp":
            services["frps"] = {
                "image": FRPS_IMAGE,
                "container_name": "peerhost-frps",
                "restart": "unless-stopped",
                "network_mode": "host",
                "user": "${PEERHOST_UID}:${PEERHOST_GID}",
                "command": ["-c", "/etc/frp/frps.toml"],
                "environment": {
                    "GOMEMLIMIT": FRPS_GOMEMLIMIT,
                    "PEERHOST_FRPS_PORT": _env_ref("PEERHOST_FRPS_PORT"),
                    "PEERHOST_FRPS_TOKEN": _env_ref("PEERHOST_FRPS_TOKEN"),
                },
                "volumes": [
                    "./frps.toml:/etc/frp/frps.toml:ro",
                    "./certs:/etc/frp/certs:ro",
                ],
                "read_only": True,
                "security_opt": ["no-new-privileges:true"],
                "cap_drop": ["ALL"],
                "mem_limit": "64m",
                "memswap_limit": "96m",
                "pids_limit": 128,
                "healthcheck": {
                    "test": ["CMD-SHELL", "nc -z 127.0.0.1 $${PEERHOST_FRPS_PORT:-7000}"],
                    "interval": "15s",
                    "timeout": "3s",
                    "retries": 3,
                    "start_period": "5s",
                },
                "logging": _COMPOSE_LOGGING,
            }
        elif plan.tunnel_provider == "rathole":
            services["rathole"] = {
                "image": RATHOLE_IMAGE,
                "container_name": "peerhost-rathole",
                "restart": "unless-stopped",
                "network_mode": "host",
                "user": "${PEERHOST_UID}:${PEERHOST_GID}",
                "command": ["--server", "/etc/rathole/server.toml"],
                "volumes": ["./rathole-server.toml:/etc/rathole/server.toml:ro"],
                "read_only": True,
                "security_opt": ["no-new-privileges:true"],
                "cap_drop": ["ALL"],
                "mem_limit": "24m",
                "memswap_limit": "32m",
                "pids_limit": 64,
                "healthcheck": {
                    "test": ["CMD", "./rathole", "--version"],
                    "interval": "30s",
                    "timeout": "5s",
                    "retries": 3,
                    "start_period": "5s",
                },
                "logging": _COMPOSE_LOGGING,
            }

    if plan.needs_caddy:
        services["caddy"] = {
            "image": CADDY_IMAGE,
            "container_name": "peerhost-caddy",
            "restart": "unless-stopped",
            "network_mode": "host",
            "read_only": True,
            "security_opt": ["no-new-privileges:true"],
            "cap_drop": ["ALL"],
            "cap_add": ["NET_BIND_SERVICE"],
            "mem_limit": "64m",
            "memswap_limit": "96m",
            "pids_limit": 128,
            "volumes": [
                "./Caddyfile:/etc/caddy/Caddyfile:ro",
                "caddy_data:/data",
                "caddy_config:/config",
            ],
            "healthcheck": {
                "test": ["CMD", "caddy", "version"],
                "interval": "30s",
                "timeout": "5s",
                "retries": 3,
                "start_period": "5s",
            },
            "logging": _COMPOSE_LOGGING,
        }
        volumes["caddy_data"] = {}
        volumes["caddy_config"] = {}

    doc: dict[str, Any] = {"services": services}
    if volumes:
        doc["volumes"] = volumes
    header = (
        "# Generated by peerhost-setup. Manual deploy/docker-compose.yml remains untouched.\n"
    )
    return header + yaml.safe_dump(doc, sort_keys=False, allow_unicode=False)


def render_systemd_unit(repo_root: Path, plan: SetupPlan) -> str:
    """Render a hardened ``peerhost-coordinator.service`` unit compliant with systemd.exec(5)."""
    resolved_root = repo_root.resolve()
    work_dir = _systemd_raw_path(resolved_root)
    env_file = _systemd_raw_path(resolved_root / "deploy" / ".env")
    storage_dir = _systemd_exec_arg(resolved_root / "app" / "storage")
    py_env = _systemd_env_assignment("PYTHONPATH", resolved_root / "src")
    uvicorn_bin = _systemd_exec_arg(resolved_root / ".venv" / "bin" / "uvicorn")
    after_targets = (
        "network-online.target docker.service" if plan.needs_docker else "network-online.target"
    )
    return (
        "[Unit]\n"
        "Description=PeerHost v3 Coordinator Server\n"
        f"After={after_targets}\n"
        "Wants=network-online.target\n\n"
        "[Service]\n"
        "Type=simple\n"
        f"User={plan.target_user}\n"
        f"Group={plan.target_group}\n"
        f"WorkingDirectory={work_dir}\n"
        f"EnvironmentFile={env_file}\n"
        f"Environment={py_env}\n"
        "Environment=PYTHONDONTWRITEBYTECODE=1\n"
        f"ExecStart={uvicorn_bin} app.main:app "
        f"--host {plan.coordinator_bind_host} --port {plan.coordinator_port} "
        "--no-proxy-headers --ws-max-size 65536 --limit-concurrency 256\n"
        "Restart=on-failure\n"
        "RestartSec=3\n"
        "NoNewPrivileges=true\n"
        "PrivateTmp=true\n"
        "ProtectSystem=strict\n"
        f"ReadWritePaths={storage_dir}\n"
        "MemoryHigh=384M\n"
        "MemoryMax=512M\n\n"
        "[Install]\n"
        "WantedBy=multi-user.target\n"
    )


def render_run_coordinator_script(repo_root: Path, plan: SetupPlan) -> str:
    """Render an executable fallback runner script sourcing ``deploy/.env``."""
    resolved_root = repo_root.resolve()
    quoted_root = shlex.quote(str(resolved_root))
    return (
        "#!/usr/bin/env bash\n"
        "set -euo pipefail\n"
        f"REPO_ROOT={quoted_root}\n"
        'cd "$REPO_ROOT"\n'
        'set -a && source "$REPO_ROOT/deploy/.env" && set +a\n'
        'export PYTHONPATH="$REPO_ROOT/src"\n'
        'exec "$REPO_ROOT/.venv/bin/uvicorn" app.main:app '
        f"--host {shlex.quote(plan.coordinator_bind_host)} "
        f"--port {plan.coordinator_port} "
        "--no-proxy-headers --ws-max-size 65536 --limit-concurrency 256\n"
    )


def render_client_settings_payload(
    plan: SetupPlan,
    secrets: GeneratedSecrets,
) -> dict[str, Any]:
    """Build the validated ``host-settings.json`` dictionary for Host/Standby PCs."""
    payload: dict[str, Any] = {
        "server_url": plan.public_api_url,
        "allow_insecure_http": not plan.needs_caddy,
        "api_key": secrets.api_key,
        "watch_dir": "./world",
        "tunnel_provider": plan.tunnel_provider,
    }
    if plan.anti_kick and plan.tunnel_provider == "frp":
        payload["tunnel_server_addr"] = plan.tunnel_server_addr
        payload["tunnel_auth_token"] = secrets.frps_token
        payload["frp_tls_trusted_ca_file"] = "./ca.crt"
    elif plan.anti_kick and plan.tunnel_provider == "rathole":
        payload["tunnel_server_addr"] = plan.tunnel_server_addr
        payload["tunnel_auth_token"] = secrets.rathole_token
        payload["rathole_remote_public_key"] = secrets.rathole_public_key
    return payload


def render_participant_settings_payload(
    plan: SetupPlan,
    *,
    participant_api_key: str = "",
) -> dict[str, Any]:
    """Build a least-privilege ``participant-settings.json`` omitting Host tunnel secrets."""
    return {
        "server_url": plan.public_api_url,
        "allow_insecure_http": not plan.needs_caddy,
        "api_key": participant_api_key,
        "watch_dir": "./world",
        "opt_in_host": False,
    }


def compute_launcher_sha256(repo_root: Path) -> str | None:
    """Compute the SHA-256 digest of ``client_launcher/launcher.py`` when present (F-20)."""
    launcher_path = repo_root.resolve() / "client_launcher" / "launcher.py"
    if launcher_path.is_symlink() or not launcher_path.is_file():
        return None
    try:
        return sha256_file(launcher_path)
    except OSError:
        return None


def render_launcher_config_payload(
    plan: SetupPlan,
    repo_root: Path,
    *,
    api_key: str = "",
    get_pip_sha256: str | None = None,
) -> dict[str, Any]:
    """Render pinned ``launcher.json`` for client onboarding with supply-chain SHA-256 pins."""
    payload: dict[str, Any] = {
        "server_url": plan.public_api_url,
        "allow_insecure_http": not plan.needs_caddy,
        "api_key": api_key,
    }
    launcher_sha = compute_launcher_sha256(repo_root)
    if launcher_sha is not None:
        payload["launcher_sha256"] = launcher_sha
        payload["require_pinned_launcher_hash"] = True
    if get_pip_sha256 is not None:
        cleaned_pip_sha = get_pip_sha256.strip().lower()
        if cleaned_pip_sha:
            if not is_valid_sha256(cleaned_pip_sha):
                raise ValueError(
                    "get_pip_sha256 must be a valid 64-character hexadecimal SHA-256 digest."
                )
            payload["get_pip_sha256"] = cleaned_pip_sha
            payload["require_pinned_runtime_hashes"] = True
    return payload


def render_connect_guide(plan: SetupPlan, _secrets: GeneratedSecrets) -> str:
    """Render secret-free bilingual quick connect instructions (zero emojis)."""
    lang = plan.language
    mc_addr = (
        f"{plan.game_hostname}:{plan.mc_port}"
        if plan.anti_kick
        else f"{plan.game_hostname} (direct / no Gate proxy)"
    )
    sections = [
        tr("guide_title", lang),
        "=" * 72,
        "",
        tr("guide_players_hdr", lang),
        tr("guide_players_body", lang, addr=mc_addr),
        "",
    ]
    if not plan.needs_caddy:
        sections.extend(
            [
                "SECURITY WARNING (CLEARTEXT HTTP / LAN MODE):",
                "Coordinator API uses cleartext HTTP (allow_insecure_http=true) without TLS.",
                "Only use this profile on a trusted private LAN/VPN. For internet deployments,",
                "re-run peerhost-setup with a public HTTPS domain + Caddy TLS termination.",
                "",
            ]
        )
    if plan.enable_admin:
        sections.extend(
            [
                tr("guide_admin_hdr", lang),
                tr("guide_admin_body", lang, url=plan.admin_url),
                "",
            ]
        )
    sections.extend(
        [
            tr("guide_host_hdr", lang),
            tr("guide_host_body", lang),
            "",
        ]
    )
    if plan.uses_velocity_forwarding:
        velocity_body_key = (
            "guide_velocity_body" if plan.online_mode else "guide_velocity_offline_body"
        )
        sections.extend(
            [
                tr("guide_velocity_hdr", lang),
                tr(velocity_body_key, lang),
                "",
            ]
        )
    elif plan.anti_kick:
        sections.append(tr("guide_vanilla_note", lang))
        if not plan.online_mode:
            sections.append(tr("guide_offline_warning", lang))
        sections.append("")
    return "\n".join(sections)


def validate_rendered_configs(
    plan: SetupPlan,
    env_map: Mapping[str, str],
    client_payload: Mapping[str, Any],
    repo_root: Path,
) -> None:
    """Validate rendered server and client configs strictly against Pydantic schemas."""
    server_kwargs: dict[str, Any] = {
        "repo_root": repo_root.resolve(),
        "storage_dir": (repo_root.resolve() / "app" / "storage"),
    }
    prefix = "PEERHOST_"
    server_fields = set(ServerSettings.model_fields)
    for key, val in env_map.items():
        if not key.startswith(prefix):
            continue
        field_name = key[len(prefix) :].lower()
        if field_name in server_fields:
            server_kwargs[field_name] = val

    server_settings = ServerSettings.model_validate(server_kwargs)
    server_settings.validate_runtime()

    onboarding_dir = repo_root.resolve() / "deploy" / "generated" / "client-onboarding"
    client_kwargs = dict(client_payload)
    client_kwargs["base_dir"] = onboarding_dir
    ClientSettings.model_validate(client_kwargs)


def write_setup_files(
    repo_root: Path,
    plan: SetupPlan,
    secrets: GeneratedSecrets,
    *,
    rotate_pki: bool = False,
) -> RenderedSetup:
    """Render, validate, and atomically persist setup files without following symlinks."""
    resolved_root = repo_root.resolve()
    uid, gid = plan.target_uid, plan.target_gid

    if not plan.needs_caddy:
        logger.warning(
            "SECURITY WARNING: Rendering setup in cleartext HTTP mode "
            "(public_mode=%r, allow_insecure_http=True). Do not expose the Coordinator "
            "API over untrusted networks without HTTPS TLS termination.",
            plan.public_mode,
        )

    env_map = build_env_map(plan, secrets)
    client_payload = render_client_settings_payload(plan, secrets)

    # Validate strictly before touching disk so invalid plans fail cleanly.
    validate_rendered_configs(plan, env_map, client_payload, resolved_root)

    deploy_dir = ensure_safe_dir(resolved_root, "deploy", uid=uid, gid=gid)
    ensure_safe_dir(resolved_root, Path("app") / "storage", uid=uid, gid=gid)

    written: list[Path] = []
    pki_result: FrpPkiResult | None = None

    def _write_owned(rel: str | Path, data: bytes, *, mode: int) -> Path:
        path = safe_atomic_write_bytes(deploy_dir, rel, data, mode=mode, uid=uid, gid=gid)
        written.append(path)
        return path

    env_path = _write_owned(".env", render_env_file(env_map).encode("utf-8"), mode=0o600)

    if plan.anti_kick:
        ensure_safe_dir(deploy_dir, "runtime", mode=0o700, uid=uid, gid=gid)
        ensure_safe_dir(deploy_dir, Path("runtime") / "gate_cache", mode=0o700, uid=uid, gid=gid)

        _write_owned("gate.yml", render_gate_yml(plan, secrets).encode("utf-8"), mode=0o600)
        _write_owned("picolimbo.toml", render_picolimbo_toml(plan).encode("utf-8"), mode=0o600)

        if plan.tunnel_provider == "frp":
            dns_names = [plan.game_hostname, plan.public_api_host]
            ip_addrs = [plan.public_ipv4] if plan.public_ipv4 else []
            pki_result = ensure_frp_pki(
                deploy_dir / "certs",
                deploy_dir / "secrets",
                dns_names=dns_names,
                ip_addrs=ip_addrs,
                force=rotate_pki,
                target_uid=uid,
                target_gid=gid,
            )
            _write_owned("frps.toml", render_frps_toml(plan).encode("utf-8"), mode=0o600)
        elif plan.tunnel_provider == "rathole":
            _write_owned(
                "rathole-server.toml",
                render_rathole_server_toml(plan, secrets).encode("utf-8"),
                mode=0o600,
            )

    if plan.needs_caddy:
        _write_owned("Caddyfile", render_caddyfile(plan).encode("utf-8"), mode=0o644)

    compose_path: Path | None = None
    compose_text = render_docker_compose(plan)
    if compose_text is not None:
        compose_path = _write_owned(
            "docker-compose.generated.yml",
            compose_text.encode("utf-8"),
            mode=0o644,
        )

    service_path: Path | None = None
    systemd_unit_text: str | None = None
    if plan.coordinator_runtime == "systemd":
        systemd_unit_text = render_systemd_unit(resolved_root, plan)
        service_path = _write_owned(
            "peerhost-coordinator.service",
            systemd_unit_text.encode("utf-8"),
            mode=0o644,
        )

    run_script_path = _write_owned(
        "run-coordinator.sh",
        render_run_coordinator_script(resolved_root, plan).encode("utf-8"),
        mode=0o750,
    )

    ensure_safe_dir(deploy_dir, "generated", mode=0o700, uid=uid, gid=gid)
    onboarding_dir = ensure_safe_dir(
        deploy_dir,
        Path("generated") / "client-onboarding",
        mode=0o700,
        uid=uid,
        gid=gid,
    )

    host_settings_path = safe_atomic_write_json(
        onboarding_dir,
        "host-settings.json",
        client_payload,
        mode=0o600,
        uid=uid,
        gid=gid,
    )
    written.append(host_settings_path)

    launcher_payload = render_launcher_config_payload(
        plan,
        resolved_root,
        api_key=secrets.api_key,
    )
    launcher_json_path = safe_atomic_write_json(
        onboarding_dir,
        "launcher.json",
        launcher_payload,
        mode=0o600,
        uid=uid,
        gid=gid,
    )
    written.append(launcher_json_path)

    def _remove_stale_onboarding_file(filename: str) -> None:
        stale = onboarding_dir / filename
        if stale.is_symlink():
            raise ValueError(f"Refusing to traverse symlink at {stale}")
        if stale.exists():
            stale.unlink()

    if pki_result is not None:
        onboarding_ca = safe_atomic_write_bytes(
            onboarding_dir,
            "ca.crt",
            pki_result.ca_cert_pem,
            mode=0o644,
            uid=uid,
            gid=gid,
        )
        written.append(onboarding_ca)
    else:
        _remove_stale_onboarding_file("ca.crt")

    velocity_secret_path: Path | None = None
    if plan.uses_velocity_forwarding:
        velocity_secret_path = safe_atomic_write_bytes(
            onboarding_dir,
            "velocity-forwarding.secret",
            f"{secrets.velocity_secret}\n".encode("ascii"),
            mode=0o600,
            uid=uid,
            gid=gid,
        )
        written.append(velocity_secret_path)
    else:
        _remove_stale_onboarding_file("velocity-forwarding.secret")

    guide_path = safe_atomic_write_bytes(
        onboarding_dir,
        "CONNECT_GUIDE.txt",
        render_connect_guide(plan, secrets).encode("utf-8"),
        mode=0o600,
        uid=uid,
        gid=gid,
    )
    written.append(guide_path)

    return RenderedSetup(
        env_map=env_map,
        env_path=env_path,
        written_files=tuple(written),
        compose_path=compose_path,
        service_path=service_path,
        run_script_path=run_script_path,
        onboarding_dir=onboarding_dir,
        guide_path=guide_path,
        pki_result=pki_result,
        compose_text=compose_text,
        systemd_unit_text=systemd_unit_text,
        velocity_secret_path=velocity_secret_path,
    )
