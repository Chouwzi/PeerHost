"""Typed models and validation invariants for the PeerHost Linux setup wizard."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, Field, field_validator, model_validator

from peerhost.shared.paths import validate_hostname

PublicMode = Literal["domain", "ip_sslip", "lan"]
TunnelChoice = Literal["frp", "rathole", "none"]
BackendKind = Literal["velocity", "vanilla"]
CoordinatorRuntime = Literal["systemd", "manual"]
Language = Literal["vi", "en"]
GateQuotaProfile = Literal["auto", "strict", "lan"]

LOW_RAM_THRESHOLD_MIB: int = 600
DEFAULT_COORDINATOR_PORT: int = 8000
DEFAULT_MC_PORT: int = 25565
DEFAULT_FRPS_PORT: int = 7000
DEFAULT_RATHOLE_PORT: int = 2333
DEFAULT_GATE_API_PORT: int = 8080
DEFAULT_LIMBO_PORT: int = 25570
DEFAULT_SLOT_START: int = 25600
DEFAULT_SLOT_COUNT: int = 32

_UNIX_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_UFW_INTERFACE_RE = re.compile(r"^[a-zA-Z0-9._:-]{1,15}$")


def validate_ufw_interface(value: str) -> str:
    """Validate an optional Linux network interface name for UFW rules."""
    if not isinstance(value, str):
        raise ValueError("ufw_interface must be a string.")
    cleaned = value.strip()
    if not cleaned:
        return ""
    if (
        not _UFW_INTERFACE_RE.fullmatch(cleaned)
        or cleaned.startswith("-")
        or cleaned in (".", "..")
    ):
        raise ValueError(
            f"Invalid ufw_interface: {value!r} "
            "(must match ^[a-zA-Z0-9._:-]{1,15}$ and must not start with '-' or be '.'/'..')."
        )
    return cleaned


def ipv4_to_sslip_hostname(ip: str) -> str:
    """Convert a strict IPv4 address into its direct-mapping ``sslip.io`` DNS hostname."""
    if not isinstance(ip, str):
        raise ValueError("IPv4 address must be a string.")
    cleaned = ip.strip()
    try:
        parsed = ipaddress.IPv4Address(cleaned)
    except ValueError as exc:
        raise ValueError(f"Invalid IPv4 address: {ip!r}") from exc
    return f"{str(parsed).replace('.', '-')}.sslip.io"


def _validate_ipv4(value: str, *, field_name: str) -> str:
    cleaned = value.strip()
    try:
        return str(ipaddress.IPv4Address(cleaned))
    except ValueError as exc:
        raise ValueError(f"Invalid {field_name}: {value!r}") from exc


def validate_lan_host(value: str) -> str:
    """Validate a LAN host as strict IPv4 or RFC 1123 hostname (rejecting URLs/bare IPv6)."""
    cleaned = value.strip()
    if not cleaned:
        raise ValueError("lan_host must not be empty.")
    try:
        return str(ipaddress.IPv4Address(cleaned))
    except ValueError:
        pass
    try:
        ipaddress.IPv6Address(cleaned)
    except ValueError:
        return validate_hostname(cleaned.lower().rstrip("."), name="lan_host")
    raise ValueError("lan_host must be an IPv4 address or hostname (bare IPv6 is not supported).")


class SetupPlan(BaseModel):
    """Validated user choices driving config rendering and service orchestration."""

    public_mode: PublicMode = "ip_sslip"
    domain: str = ""
    api_domain: str = ""
    public_ipv4: str = ""
    lan_host: str = "127.0.0.1"
    lan_bind_all: bool = True

    anti_kick: bool = True
    tunnel_provider: TunnelChoice = "frp"
    backend_kind: BackendKind = "velocity"
    online_mode: bool = True
    gate_quota_profile: GateQuotaProfile = "auto"
    enable_admin: bool = True

    coordinator_runtime: CoordinatorRuntime = "systemd"
    coordinator_port: int = Field(default=DEFAULT_COORDINATOR_PORT, ge=1024, le=65535)
    mc_port: int = Field(default=DEFAULT_MC_PORT, ge=1024, le=65535)
    frps_port: int = Field(default=DEFAULT_FRPS_PORT, ge=1024, le=65535)
    rathole_port: int = Field(default=DEFAULT_RATHOLE_PORT, ge=1024, le=65535)

    configure_ufw: bool = False
    ufw_interface: str = ""
    target_uid: int = Field(default=1000, ge=0)
    target_gid: int = Field(default=1000, ge=0)
    target_user: str = "peerhost"
    target_group: str = "peerhost"
    language: Language = "vi"

    @field_validator("domain", "api_domain", mode="before")
    @classmethod
    def _clean_optional_hostname(cls, value: object) -> str:
        if value is None:
            return ""
        if not isinstance(value, str):
            raise ValueError("Hostname must be a string.")
        cleaned = value.strip().lower().rstrip(".")
        if not cleaned:
            return ""
        return validate_hostname(cleaned, name="domain")

    @field_validator("public_ipv4", mode="before")
    @classmethod
    def _clean_optional_ipv4(cls, value: object) -> str:
        if value is None:
            return ""
        if not isinstance(value, str):
            raise ValueError("IPv4 address must be a string.")
        cleaned = value.strip()
        if not cleaned:
            return ""
        return _validate_ipv4(cleaned, field_name="public_ipv4")

    @field_validator("lan_host", mode="before")
    @classmethod
    def _clean_lan_host(cls, value: object) -> str:
        if value is None or (isinstance(value, str) and not value.strip()):
            return "127.0.0.1"
        if not isinstance(value, str):
            raise ValueError("lan_host must be a string.")
        return validate_lan_host(value)

    @field_validator("ufw_interface", mode="before")
    @classmethod
    def _clean_optional_ufw_interface(cls, value: object) -> str:
        if value is None:
            return ""
        if not isinstance(value, str):
            raise ValueError("ufw_interface must be a string.")
        return validate_ufw_interface(value)

    @field_validator("target_user", "target_group", mode="before")
    @classmethod
    def _validate_unix_name(cls, value: object) -> str:
        if not isinstance(value, str):
            raise ValueError("Unix user/group name must be a string.")
        cleaned = value.strip()
        if not cleaned or not _UNIX_NAME_RE.fullmatch(cleaned):
            raise ValueError(
                f"Invalid Unix user/group identifier: {value!r} "
                "(only ASCII letters, digits, '.', '_', '-' allowed)."
            )
        return cleaned

    @model_validator(mode="after")
    def _validate_consistency(self) -> SetupPlan:
        if self.public_mode == "domain" and not self.domain:
            raise ValueError("domain is required when public_mode='domain'.")
        if self.public_mode == "ip_sslip" and not self.public_ipv4:
            raise ValueError("public_ipv4 is required when public_mode='ip_sslip'.")
        if not self.anti_kick and self.tunnel_provider != "none":
            object.__setattr__(self, "tunnel_provider", "none")

        if self.anti_kick:
            reserved_internal = {DEFAULT_GATE_API_PORT, DEFAULT_LIMBO_PORT}
            slot_ports = set(range(DEFAULT_SLOT_START, DEFAULT_SLOT_START + DEFAULT_SLOT_COUNT))
            reserved_all = reserved_internal | slot_ports
            if self.coordinator_port in reserved_all:
                raise ValueError(
                    f"coordinator_port {self.coordinator_port} conflicts with internal proxy ports."
                )
            if self.mc_port in reserved_all:
                raise ValueError(
                    f"mc_port {self.mc_port} conflicts with internal proxy/slot ports."
                )
            if self.mc_port == self.coordinator_port:
                raise ValueError("mc_port must differ from coordinator_port.")
            active_tunnel_port = self.active_tunnel_port
            if active_tunnel_port is not None and (
                active_tunnel_port in reserved_all
                or active_tunnel_port in (self.coordinator_port, self.mc_port)
            ):
                raise ValueError(f"Tunnel port {active_tunnel_port} conflicts with another port.")
        return self

    @property
    def needs_caddy(self) -> bool:
        """Return True when public HTTPS termination via Caddy is enabled."""
        return self.public_mode in ("domain", "ip_sslip")

    @property
    def needs_docker(self) -> bool:
        """Return True when at least one containerized component is enabled."""
        return self.needs_caddy or self.anti_kick

    @property
    def active_tunnel_port(self) -> int | None:
        """Return the control port for the active tunnel provider, or None."""
        if not self.anti_kick:
            return None
        if self.tunnel_provider == "frp":
            return self.frps_port
        if self.tunnel_provider == "rathole":
            return self.rathole_port
        return None

    @property
    def game_hostname(self) -> str:
        """Public or LAN hostname published for Minecraft clients."""
        if self.public_mode == "domain":
            return self.domain
        if self.public_mode == "ip_sslip":
            return ipv4_to_sslip_hostname(self.public_ipv4)
        return self.lan_host

    @property
    def public_api_host(self) -> str:
        """Hostname serving the Coordinator HTTP/HTTPS API and /admin SPA."""
        if self.public_mode == "domain":
            return self.api_domain or self.domain
        if self.public_mode == "ip_sslip":
            return ipv4_to_sslip_hostname(self.public_ipv4)
        return self.lan_host

    @property
    def public_api_url(self) -> str:
        """Full base URL for peerhost-client and /admin."""
        if self.needs_caddy:
            return f"https://{self.public_api_host}"
        return f"http://{self.public_api_host}:{self.coordinator_port}"

    @property
    def admin_url(self) -> str:
        """Full URL to the /admin web dashboard."""
        return f"{self.public_api_url}/admin"

    @property
    def tunnel_host(self) -> str:
        """Remote host used by Host PCs to connect to frps or rathole."""
        if self.public_mode == "domain":
            return self.domain
        if self.public_mode == "ip_sslip":
            return self.public_ipv4
        return self.lan_host

    @property
    def tunnel_server_addr(self) -> str:
        """Remote host:port string for peerhost-client tunnel_server_addr."""
        port = self.active_tunnel_port
        if port is None:
            return ""
        return f"{self.tunnel_host}:{port}"

    @property
    def coordinator_bind_host(self) -> str:
        """Bind address for peerhost-server (loopback behind Caddy, 0.0.0.0 for LAN)."""
        if self.needs_caddy:
            return "127.0.0.1"
        if self.lan_bind_all and self.lan_host not in ("127.0.0.1", "localhost", "::1"):
            return "0.0.0.0"  # noqa: S104  # nosec B104
        return "127.0.0.1"

    @property
    def trusted_proxy_headers(self) -> bool:
        """Trust loopback X-Forwarded-* headers strictly when behind local Caddy."""
        return self.needs_caddy

    @property
    def uses_velocity_forwarding(self) -> bool:
        """Return True when Gate + PicoLimbo run Velocity modern forwarding."""
        return self.anti_kick and self.backend_kind == "velocity"

    @property
    def effective_gate_quota_profile(self) -> Literal["strict", "lan"]:
        """Resolve ``auto`` Gate per-IP quota profile (strict on public modes, relaxed on LAN)."""
        if self.gate_quota_profile == "auto":
            return "lan" if self.public_mode == "lan" else "strict"
        return self.gate_quota_profile

    def required_public_tcp_ports(self) -> list[int]:
        """Return TCP ports that must be free on the VPS host before startup."""
        ports: list[int] = [self.coordinator_port]
        if self.needs_caddy:
            ports.extend([80, 443])
        if self.anti_kick:
            ports.append(self.mc_port)
            if self.active_tunnel_port is not None:
                ports.append(self.active_tunnel_port)
        return sorted(set(ports))

    def required_internal_loopback_ports(self) -> list[int]:
        """Return internal loopback TCP ports required when Gate + tunnel anti-kick is active."""
        if not self.anti_kick:
            return []
        ports = [
            DEFAULT_GATE_API_PORT,
            DEFAULT_LIMBO_PORT,
            *range(DEFAULT_SLOT_START, DEFAULT_SLOT_START + DEFAULT_SLOT_COUNT),
        ]
        return sorted(set(ports))

    def required_all_tcp_ports(self) -> list[int]:
        """Return both public and internal loopback TCP ports required by this setup plan."""
        return sorted(
            set(self.required_public_tcp_ports()) | set(self.required_internal_loopback_ports())
        )

    def required_ufw_ports(self, ssh_port: int = 22) -> list[tuple[str, str]]:
        """Return exact UFW port rules in safe order (SSH always first, zero loopback ports)."""
        if ssh_port < 1 or ssh_port > 65535:
            raise ValueError(f"Invalid ssh_port: {ssh_port}")
        rules: list[tuple[str, str]] = [(f"{ssh_port}/tcp", "SSH")]
        if self.needs_caddy:
            rules.append(("80/tcp", "Caddy HTTP (Let's Encrypt)"))
            rules.append(("443/tcp", "Caddy HTTPS (HTTP/2)"))
            rules.append(("443/udp", "Caddy HTTPS (HTTP/3)"))
        elif self.coordinator_bind_host == "0.0.0.0":  # noqa: S104  # nosec B104
            rules.append((f"{self.coordinator_port}/tcp", "PeerHost Coordinator (LAN HTTP)"))
        if self.anti_kick:
            rules.append((f"{self.mc_port}/tcp", "Minekube Gate Minecraft proxy"))
            if self.tunnel_provider == "frp":
                rules.append((f"{self.frps_port}/tcp", "frps TLS tunnel control"))
            elif self.tunnel_provider == "rathole":
                rules.append((f"{self.rathole_port}/tcp", "rathole Noise tunnel control"))
        return rules


@dataclass(frozen=True)
class SystemProbe:
    """Read-only snapshot of the target Linux VPS environment."""

    total_ram_mib: int | None
    target_uid: int
    target_gid: int
    target_user: str
    target_group: str
    is_direct_root: bool
    has_docker: bool
    has_docker_compose: bool
    docker_needs_sudo: bool
    has_systemd: bool
    has_ufw: bool
    ssh_port: int
    existing_env_path: Path | None
    existing_env: dict[str, str] = field(default_factory=dict)
    detected_public_ipv4: str | None = None
    existing_env_unreadable: bool = False

    @property
    def recommended_tunnel(self) -> TunnelChoice:
        """Recommend rathole on <= 600 MiB RAM VPSes and frp otherwise."""
        if self.total_ram_mib is not None and self.total_ram_mib <= LOW_RAM_THRESHOLD_MIB:
            return "rathole"
        return "frp"


@dataclass(frozen=True)
class GeneratedSecrets:
    """Cryptographic secrets generated or preserved for a PeerHost deployment."""

    secret_key: str = field(repr=False)
    api_key: str = field(repr=False)
    admin_key: str = field(default="", repr=False)
    velocity_secret: str = field(default="", repr=False)
    frps_token: str = field(default="", repr=False)
    rathole_token: str = field(default="", repr=False)
    rathole_private_key: str = field(default="", repr=False)
    rathole_public_key: str = field(default="", repr=False)
    reused_keys: tuple[str, ...] = field(default=())
