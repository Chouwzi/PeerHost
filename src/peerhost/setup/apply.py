"""Service orchestration, safe UFW configuration, port checks, and health probes."""

from __future__ import annotations

import inspect
import os
import socket
import subprocess  # nosec B404
import time
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path

import httpx

from peerhost.setup.models import DEFAULT_GATE_API_PORT, SetupPlan, SystemProbe
from peerhost.setup.render import RenderedSetup

CommandRunner = Callable[..., subprocess.CompletedProcess[str]]
SYSTEMD_UNIT_TARGET = Path("/etc/systemd/system/peerhost-coordinator.service")
SYSTEMD_UNIT_TMP = Path("/etc/systemd/system/.peerhost-coordinator.service.tmp")
_DEFAULT_COMMAND_TIMEOUT_SECONDS = 300


@dataclass(frozen=True)
class PlannedCommand:
    """One argv invocation with optional in-memory stdin payload (eliminates file TOCTOU)."""

    argv: tuple[str, ...]
    stdin_text: str | None = None


@dataclass(frozen=True)
class HealthCheckResult:
    """Result of live endpoint readiness checks after setup."""

    coordinator_ok: bool
    gate_ok: bool | None
    public_https_ok: bool | None
    details: str = ""


@dataclass(frozen=True)
class ApplyReport:
    """Summary of planned/executed commands, port conflicts, warnings, and health."""

    commands_planned: tuple[tuple[str, ...], ...]
    commands_executed: tuple[tuple[str, ...], ...]
    port_conflicts: tuple[int, ...]
    health: HealthCheckResult | None
    warnings: tuple[str, ...] = ()
    errors: tuple[str, ...] = ()


def _default_runner(
    argv: Sequence[str],
    cwd: Path | None,
    stdin_text: str | None = None,
) -> subprocess.CompletedProcess[str]:
    return subprocess.run(  # noqa: S603  # nosec B603
        list(argv),
        cwd=str(cwd) if cwd is not None else None,
        input=stdin_text,
        capture_output=True,
        text=True,
        timeout=_DEFAULT_COMMAND_TIMEOUT_SECONDS,
        check=False,
    )


def _invoke_runner(
    runner: CommandRunner,
    argv: Sequence[str],
    cwd: Path | None,
    stdin_text: str | None,
) -> subprocess.CompletedProcess[str]:
    """Call ``runner`` passing ``stdin_text`` if the callable accepts a 3rd argument."""
    try:
        params = list(inspect.signature(runner).parameters.values())
        accepts_three = len(params) >= 3 or any(
            p.kind == inspect.Parameter.VAR_POSITIONAL for p in params
        )
    except (TypeError, ValueError):
        accepts_three = True
    if accepts_three:
        return runner(argv, cwd, stdin_text)
    return runner(argv, cwd)


def _with_sudo(cmd: list[str], *, use_sudo: bool) -> list[str]:
    return ["sudo", *cmd] if use_sudo else cmd


def _is_ufw_command(cmd: Sequence[str]) -> bool:
    idx = 1 if (len(cmd) >= 2 and cmd[0] == "sudo") else 0
    return len(cmd) > idx and cmd[idx] == "ufw"


def _is_ufw_allow_command(cmd: Sequence[str]) -> bool:
    idx = 1 if (len(cmd) >= 2 and cmd[0] == "sudo") else 0
    return len(cmd) > idx + 1 and cmd[idx] == "ufw" and cmd[idx + 1] == "allow"


def detect_port_conflicts(ports: Sequence[int], *, timeout: float = 0.15) -> list[int]:
    """Return any TCP ports in ``ports`` that already accept local loopback connections."""
    conflicts: list[int] = []
    for port in sorted(set(ports)):
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(timeout)
        try:
            if sock.connect_ex(("127.0.0.1", port)) == 0:
                conflicts.append(port)
        except OSError:
            continue
        finally:
            sock.close()
    return conflicts


def build_docker_compose_command(
    rendered: RenderedSetup,
    *,
    use_sudo: bool = False,
) -> list[str] | None:
    """Build ``docker compose`` argv reading validated YAML from stdin (``-f -``).

    Piping ``rendered.compose_text`` over stdin avoids TOCTOU tampering of the
    user-owned reference file ``deploy/docker-compose.generated.yml`` before
    privileged execution, while ``--force-recreate`` refreshes single-file bind mounts.
    """
    if rendered.compose_path is None:
        return None
    deploy_dir = rendered.compose_path.parent
    base = [
        "docker",
        "compose",
        "--project-directory",
        str(deploy_dir),
        "-f",
        "-",
        "--env-file",
        str(rendered.env_path),
        "up",
        "-d",
        "--remove-orphans",
        "--force-recreate",
    ]
    return _with_sudo(base, use_sudo=use_sudo)


def build_systemd_commands(
    rendered: RenderedSetup,
    *,
    use_sudo: bool = False,
) -> list[list[str]]:
    """Build atomic root-staged systemd install & restart commands (zero workspace TOCTOU)."""
    if rendered.service_path is None:
        return []
    return [
        _with_sudo(["tee", str(SYSTEMD_UNIT_TMP)], use_sudo=use_sudo),
        _with_sudo(["chmod", "0644", str(SYSTEMD_UNIT_TMP)], use_sudo=use_sudo),
        _with_sudo(
            ["mv", "-f", str(SYSTEMD_UNIT_TMP), str(SYSTEMD_UNIT_TARGET)],
            use_sudo=use_sudo,
        ),
        _with_sudo(["systemctl", "daemon-reload"], use_sudo=use_sudo),
        _with_sudo(["systemctl", "enable", "peerhost-coordinator.service"], use_sudo=use_sudo),
        _with_sudo(["systemctl", "restart", "peerhost-coordinator.service"], use_sudo=use_sudo),
    ]


def build_ufw_commands(
    plan: SetupPlan,
    ssh_port: int,
    *,
    use_sudo: bool = False,
) -> list[list[str]]:
    """Build UFW rules with all ``allow`` rules (SSH first) strictly before deny/enable."""
    cmds: list[list[str]] = []
    for port_spec, comment in plan.required_ufw_ports(ssh_port=ssh_port):
        cmds.append(
            _with_sudo(
                ["ufw", "allow", port_spec, "comment", comment],
                use_sudo=use_sudo,
            )
        )
    cmds.append(_with_sudo(["ufw", "default", "deny", "incoming"], use_sudo=use_sudo))
    cmds.append(_with_sudo(["ufw", "default", "allow", "outgoing"], use_sudo=use_sudo))
    cmds.append(_with_sudo(["ufw", "--force", "enable"], use_sudo=use_sudo))
    return cmds


def probe_health(
    plan: SetupPlan,
    *,
    timeout: float = 3.0,
    retries: int = 3,
    retry_delay: float = 1.0,
) -> HealthCheckResult:
    """Probe local Coordinator, Gate ConnectRPC (if enabled), and public HTTPS (if Caddy)."""
    coord_ok = False
    gate_ok: bool | None = False if plan.anti_kick else None
    https_ok: bool | None = False if plan.needs_caddy else None
    notes: list[str] = []

    coord_url = f"http://127.0.0.1:{plan.coordinator_port}/health"
    gate_url = f"http://127.0.0.1:{DEFAULT_GATE_API_PORT}/minekube.gate.v1.GateService/ListPlayers"
    https_url = f"{plan.public_api_url}/health"

    with httpx.Client(timeout=timeout, follow_redirects=False) as client:
        for attempt in range(max(1, retries)):
            if not coord_ok:
                try:
                    r = client.get(coord_url)
                    coord_ok = r.status_code == 200
                except httpx.HTTPError:
                    coord_ok = False
            if plan.anti_kick and not gate_ok:
                try:
                    r = client.post(
                        gate_url,
                        json={},
                        headers={"Connect-Protocol-Version": "1"},
                    )
                    gate_ok = r.status_code == 200
                except httpx.HTTPError:
                    gate_ok = False
            if coord_ok and (not plan.anti_kick or gate_ok):
                break
            if attempt + 1 < max(1, retries):
                time.sleep(retry_delay)

        if plan.needs_caddy:
            try:
                r = client.get(https_url)
                https_ok = r.status_code == 200
            except httpx.HTTPError as exc:
                https_ok = False
                notes.append(f"HTTPS check pending: {exc.__class__.__name__}")

    return HealthCheckResult(
        coordinator_ok=coord_ok,
        gate_ok=gate_ok,
        public_https_ok=https_ok,
        details="; ".join(notes),
    )


def apply_setup(
    repo_root: Path,
    plan: SetupPlan,
    probe: SystemProbe,
    rendered: RenderedSetup,
    *,
    dry_run: bool = False,
    check_ports: bool = True,
    runner: CommandRunner | None = None,
    health_probe: Callable[[SetupPlan], HealthCheckResult] | None = None,
) -> ApplyReport:
    """Plan and (unless ``dry_run``) execute Docker, systemd, UFW, and health checks."""
    exec_fn: CommandRunner = runner or _default_runner
    is_root_euid = hasattr(os, "geteuid") and os.geteuid() == 0
    need_sudo_sys = not is_root_euid
    warnings: list[str] = []
    errors: list[str] = []
    planned: list[PlannedCommand] = []

    conflicts: list[int] = (
        detect_port_conflicts(plan.required_public_tcp_ports()) if check_ports else []
    )

    if rendered.compose_path is not None:
        if probe.has_docker and probe.has_docker_compose:
            compose_cmd = build_docker_compose_command(
                rendered,
                use_sudo=probe.docker_needs_sudo and not is_root_euid,
            )
            if compose_cmd is not None:
                planned.append(PlannedCommand(tuple(compose_cmd), stdin_text=rendered.compose_text))
        else:
            warnings.append("docker_compose_missing")

    if plan.coordinator_runtime == "systemd":
        if probe.has_systemd:
            sys_cmds = build_systemd_commands(rendered, use_sudo=need_sudo_sys)
            for idx, sys_cmd in enumerate(sys_cmds):
                planned.append(
                    PlannedCommand(
                        tuple(sys_cmd),
                        stdin_text=rendered.systemd_unit_text if idx == 0 else None,
                    )
                )
        else:
            warnings.append("systemd_missing")

    if plan.configure_ufw:
        if probe.has_ufw:
            ufw_cmds = build_ufw_commands(plan, ssh_port=probe.ssh_port, use_sudo=need_sudo_sys)
            for ufw_cmd in ufw_cmds:
                planned.append(PlannedCommand(tuple(ufw_cmd)))
        else:
            warnings.append("ufw_missing")

    if dry_run:
        return ApplyReport(
            commands_planned=tuple(item.argv for item in planned),
            commands_executed=(),
            port_conflicts=tuple(conflicts),
            health=None,
            warnings=tuple(warnings),
            errors=(),
        )

    executed: list[tuple[str, ...]] = []
    deploy_cwd = repo_root.resolve() / "deploy"
    ufw_aborted = False
    systemd_aborted = False
    for item in planned:
        cmd = item.argv
        if ufw_aborted and _is_ufw_command(cmd):
            continue
        if systemd_aborted and any(
            tok in cmd for tok in ("systemctl", str(SYSTEMD_UNIT_TMP), str(SYSTEMD_UNIT_TARGET))
        ):
            continue
        proc = _invoke_runner(exec_fn, cmd, deploy_cwd, item.stdin_text)
        executed.append(cmd)
        if proc.returncode != 0:
            err_tail = (proc.stderr or proc.stdout or "").strip().splitlines()
            summary = err_tail[-1] if err_tail else f"exit code {proc.returncode}"
            errors.append(f"{' '.join(cmd[:3])}: {summary}")
            if _is_ufw_allow_command(cmd):
                ufw_aborted = True
                errors.append(
                    "UFW enable aborted because an allow rule failed (SSH lockout protection)."
                )
            elif str(SYSTEMD_UNIT_TMP) in cmd:
                systemd_aborted = True

    health_fn = health_probe or probe_health
    health = health_fn(plan)
    return ApplyReport(
        commands_planned=tuple(item.argv for item in planned),
        commands_executed=tuple(executed),
        port_conflicts=tuple(conflicts),
        health=health,
        warnings=tuple(warnings),
        errors=tuple(errors),
    )
