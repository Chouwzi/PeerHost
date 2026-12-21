"""Read-only Linux VPS probing helpers for the PeerHost setup wizard."""

from __future__ import annotations

import ipaddress
import os
import re
import shutil
import subprocess  # nosec B404
import sys
from pathlib import Path

if sys.platform != "win32":
    import grp
    import pwd

import httpx

from peerhost.setup.models import SystemProbe

_ENV_KEY_RE = re.compile(r"^[A-Za-z_][A-Za-z0-9_]*$")
_MEMTOTAL_RE = re.compile(r"^MemTotal:\s+(\d+)\s+kB", re.MULTILINE)
_SSHD_PORT_RE = re.compile(r"^\s*Port\s+(\d+)\s*(?:#.*)?$", re.IGNORECASE)
_PUBLIC_IP_ENDPOINT = "https://api.ipify.org"


def parse_meminfo_mib(text: str) -> int | None:
    """Parse ``MemTotal`` from ``/proc/meminfo`` text and return MiB."""
    match = _MEMTOTAL_RE.search(text)
    if match is None:
        return None
    kib = int(match.group(1))
    return kib // 1024


def read_total_ram_mib(meminfo_path: Path = Path("/proc/meminfo")) -> int | None:
    """Return total system RAM in MiB on Linux, or ``None`` if unavailable."""
    try:
        return parse_meminfo_mib(meminfo_path.read_text(encoding="utf-8"))
    except OSError:
        return None


def parse_env_file(path: Path) -> dict[str, str]:
    """Safely parse a non-symlink dotenv file, skipping comments and malformed lines."""
    from peerhost.setup._fs import safe_read_bytes

    try:
        raw = safe_read_bytes(path).decode("utf-8", errors="replace")
    except (OSError, ValueError):
        return {}

    result: dict[str, str] = {}
    for raw_line in raw.splitlines():
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if line.startswith("export "):
            line = line[len("export ") :].strip()
        if "=" not in line:
            continue
        key, value = line.split("=", 1)
        key = key.strip()
        if not _ENV_KEY_RE.fullmatch(key):
            continue
        val = value.strip()
        if len(val) >= 2 and val[0] == val[-1] and val[0] in ('"', "'"):
            val = val[1:-1]
        elif "#" in val:
            # Strip unquoted inline comments (e.g., `KEY=val # note`).
            val = val.split("#", 1)[0].strip()
        result[key] = val
    return result


def _scan_sshd_file_for_port(path: Path) -> int | None:
    try:
        for line in path.read_text(encoding="utf-8", errors="replace").splitlines():
            match = _SSHD_PORT_RE.match(line)
            if match is not None:
                port = int(match.group(1))
                if 1 <= port <= 65535:
                    return port
    except OSError:
        return None
    return None


def detect_ssh_port(
    ssh_connection: str | None = None,
    *,
    sshd_config: Path | None = Path("/etc/ssh/sshd_config"),
    sshd_config_dir: Path | None = None,
) -> int:
    """Detect active SSH port from SSH_CONNECTION, sshd_config.d, sshd_config, or 22."""
    conn_val = os.environ.get("SSH_CONNECTION") if ssh_connection is None else ssh_connection
    if conn_val:
        parts = conn_val.strip().split()
        if len(parts) >= 4 and parts[3].isdigit():
            port = int(parts[3])
            if 1 <= port <= 65535:
                return port

    # Ubuntu 22.04/24.04 cloud-init & hardening drop-ins live in sshd_config.d/*.conf
    # and take first-match precedence over /etc/ssh/sshd_config.
    dropin_dir = (
        sshd_config_dir
        if sshd_config_dir is not None
        else (sshd_config.parent / "sshd_config.d" if sshd_config is not None else None)
    )
    if dropin_dir is not None and dropin_dir.is_dir():
        try:
            for conf in sorted(dropin_dir.glob("*.conf")):
                found = _scan_sshd_file_for_port(conf)
                if found is not None:
                    return found
        except OSError:
            pass

    if sshd_config is not None:
        found = _scan_sshd_file_for_port(sshd_config)
        if found is not None:
            return found
    return 22


def resolve_target_identity() -> tuple[int, int, str, str, bool]:
    """Resolve effective ``(uid, gid, user, group, is_direct_root)`` for file ownership."""
    if sys.platform == "win32":
        raw_user = os.environ.get("USERNAME", "peerhost").strip()
        safe_user = raw_user if re.fullmatch(r"[A-Za-z0-9._-]+", raw_user) else "peerhost"
        return 1000, 1000, safe_user, safe_user, False

    euid = os.geteuid() if hasattr(os, "geteuid") else 0
    sudo_user = os.environ.get("SUDO_USER", "").strip()

    if euid == 0 and sudo_user and sudo_user != "root":
        try:
            pw = pwd.getpwnam(sudo_user)
            gr = grp.getgrgid(pw.pw_gid)
            return pw.pw_uid, pw.pw_gid, pw.pw_name, gr.gr_name, False
        except KeyError:
            pass

    egid = os.getegid() if hasattr(os, "getegid") else 0
    try:
        user_name = pwd.getpwuid(euid).pw_name
    except KeyError:
        user_name = str(euid)
    try:
        group_name = grp.getgrgid(egid).gr_name
    except KeyError:
        group_name = str(egid)
    is_direct_root = euid == 0 and (not sudo_user or sudo_user == "root")
    return euid, egid, user_name, group_name, is_direct_root


def _probe_docker() -> tuple[bool, bool, bool]:
    """Return ``(has_docker, has_docker_compose, docker_needs_sudo)``."""
    docker_bin = shutil.which("docker")
    if not docker_bin:
        return False, False, False

    has_compose = False
    try:
        compose_proc = subprocess.run(  # noqa: S603  # nosec B603
            [docker_bin, "compose", "version"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        has_compose = compose_proc.returncode == 0
    except (OSError, subprocess.SubprocessError):
        has_compose = False

    is_non_root = hasattr(os, "geteuid") and os.geteuid() != 0
    needs_sudo = False
    try:
        info_proc = subprocess.run(  # noqa: S603  # nosec B603
            [docker_bin, "info"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
        if info_proc.returncode != 0 and is_non_root:
            needs_sudo = True
    except (OSError, subprocess.SubprocessError):
        if is_non_root:
            needs_sudo = True

    return True, has_compose, needs_sudo


def detect_public_ipv4(timeout: float = 3.0) -> str | None:
    """Best-effort HTTPS lookup of the VPS public IPv4 address; returns None on failure."""
    try:
        with httpx.Client(timeout=timeout, follow_redirects=False) as client:
            resp = client.get(_PUBLIC_IP_ENDPOINT)
            if resp.status_code != 200:
                return None
            candidate = resp.text.strip()
            return str(ipaddress.IPv4Address(candidate))
    except (httpx.HTTPError, ValueError, OSError):
        return None


def probe_system(repo_root: Path, *, detect_ip: bool = False) -> SystemProbe:
    """Inspect the Linux VPS read-only and return a :class:`SystemProbe`."""
    uid, gid, user, group, is_direct_root = resolve_target_identity()
    has_docker, has_compose, docker_needs_sudo = _probe_docker()
    has_systemd = Path("/run/systemd/system").is_dir() and shutil.which("systemctl") is not None
    has_ufw = shutil.which("ufw") is not None
    ssh_port = detect_ssh_port()

    env_path = repo_root / "deploy" / ".env"
    existing_env_path = env_path if env_path.is_file() else None
    existing_env_unreadable = (
        existing_env_path is not None and not os.access(existing_env_path, os.R_OK)
    )
    existing_env = (
        parse_env_file(env_path)
        if (existing_env_path is not None and not existing_env_unreadable)
        else {}
    )

    public_ip = detect_public_ipv4() if detect_ip else None
    return SystemProbe(
        total_ram_mib=read_total_ram_mib(),
        target_uid=uid,
        target_gid=gid,
        target_user=user,
        target_group=group,
        is_direct_root=is_direct_root,
        has_docker=has_docker,
        has_docker_compose=has_compose,
        docker_needs_sudo=docker_needs_sudo,
        has_systemd=has_systemd,
        has_ufw=has_ufw,
        ssh_port=ssh_port,
        existing_env_path=existing_env_path,
        existing_env=existing_env,
        detected_public_ipv4=public_ip,
        existing_env_unreadable=existing_env_unreadable,
    )
