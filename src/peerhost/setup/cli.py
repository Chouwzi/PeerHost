"""Interactive and non-interactive CLI entrypoint for ``peerhost-setup``."""

from __future__ import annotations

import argparse
import ipaddress
import sys
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path

from peerhost.setup.apply import ApplyReport, HealthCheckResult, apply_setup, probe_health
from peerhost.setup.crypto import generate_secrets
from peerhost.setup.i18n import tr
from peerhost.setup.models import (
    DEFAULT_COORDINATOR_PORT,
    DEFAULT_FRPS_PORT,
    DEFAULT_MC_PORT,
    DEFAULT_RATHOLE_PORT,
    BackendKind,
    CoordinatorRuntime,
    GateQuotaProfile,
    Language,
    PublicMode,
    SetupPlan,
    SystemProbe,
    TunnelChoice,
    validate_lan_host,
    validate_ufw_interface,
)
from peerhost.setup.probe import probe_system
from peerhost.setup.render import RenderedSetup, write_setup_files
from peerhost.shared.paths import default_repo_root, validate_hostname

InputFn = Callable[[str], str]
PrintFn = Callable[[str], None]


def build_arg_parser() -> argparse.ArgumentParser:
    """Build the CLI argument parser for ``peerhost-setup``."""
    parser = argparse.ArgumentParser(
        prog="peerhost-setup",
        description="Interactive Linux VPS setup wizard for PeerHost v3.",
        allow_abbrev=False,
    )
    parser.add_argument(
        "--lang",
        choices=("vi", "en"),
        default=None,
        help="Interface language (vi or en).",
    )
    parser.add_argument(
        "--non-interactive",
        action="store_true",
        default=False,
        help="Run without interactive prompts using CLI flags and defaults.",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        default=False,
        help="Render and validate configuration files without starting services.",
    )
    parser.add_argument(
        "--check",
        action="store_true",
        default=False,
        help="Check health of an existing PeerHost deployment and exit.",
    )
    parser.add_argument(
        "--rotate-secrets",
        action="store_true",
        default=False,
        help="Regenerate all secrets and TLS certificates instead of reusing existing ones.",
    )
    parser.add_argument(
        "--mode",
        choices=("domain", "ip_sslip", "lan"),
        default=None,
        help="Public exposure mode: domain, ip_sslip, or lan.",
    )
    parser.add_argument("--domain", default="", help="Public DNS domain (mode=domain).")
    parser.add_argument(
        "--api-domain",
        default="",
        help="Optional separate API/admin DNS domain (mode=domain).",
    )
    parser.add_argument("--ip", default="", help="Public IPv4 address (mode=ip_sslip).")
    parser.add_argument("--lan-host", default="127.0.0.1", help="LAN IP or host (mode=lan).")
    parser.add_argument(
        "--anti-kick",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Enable Gate + PicoLimbo zero-kick failover (default: enabled).",
    )
    parser.add_argument(
        "--tunnel",
        choices=("frp", "rathole", "none"),
        default=None,
        help="Reverse tunnel provider (default: auto based on RAM).",
    )
    parser.add_argument(
        "--backend",
        choices=("velocity", "vanilla"),
        default="velocity",
        help="Minecraft backend forwarding mode (default: velocity).",
    )
    parser.add_argument(
        "--online-mode",
        action=argparse.BooleanOptionalAction,
        default=None,
        help=(
            "Require Mojang authentication in Gate (default: enabled, persisted in deploy/.env "
            "as PEERHOST_GATE_ONLINE_MODE; pass --no-online-mode for offline launchers)."
        ),
    )
    parser.add_argument(
        "--gate-quota",
        choices=("auto", "strict", "lan"),
        default=None,
        help=(
            "Gate per-IP connection/login rate-limit profile (default: auto -- strict on public "
            "modes, relaxed for shared LAN/NAT on --mode lan)."
        ),
    )
    parser.add_argument(
        "--admin",
        action=argparse.BooleanOptionalAction,
        default=True,
        help="Enable /admin web dashboard and auto-generate admin password (default: enabled).",
    )
    parser.add_argument(
        "--coordinator",
        choices=("systemd", "manual"),
        default=None,
        help="Coordinator runtime (default: systemd when available, else manual).",
    )
    parser.add_argument(
        "--ufw",
        action=argparse.BooleanOptionalAction,
        default=False,
        help="Configure UFW firewall for required public ports (default: disabled).",
    )
    parser.add_argument(
        "--ufw-interface",
        default=None,
        help=(
            "Optional network interface to scope PeerHost service UFW allow rules "
            "(e.g., tailscale0, wg0 -> ufw allow in on <iface> ...; SSH stays unscoped for safety)."
        ),
    )
    parser.add_argument("--port", type=int, default=DEFAULT_COORDINATOR_PORT)
    parser.add_argument("--mc-port", type=int, default=DEFAULT_MC_PORT)
    parser.add_argument("--frps-port", type=int, default=DEFAULT_FRPS_PORT)
    parser.add_argument("--rathole-port", type=int, default=DEFAULT_RATHOLE_PORT)
    parser.add_argument(
        "--no-ip-detect",
        action="store_true",
        default=False,
        help="Skip outbound public IPv4 auto-detection.",
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=None,
        help="Override PeerHost repository root directory.",
    )
    return parser


def _ask_choice(
    prompt: str,
    valid: Sequence[str],
    default: str,
    lang: Language,
    *,
    input_fn: InputFn,
    print_fn: PrintFn,
) -> str:
    valid_set = set(valid)
    while True:
        raw = input_fn(prompt).strip()
        if not raw:
            return default
        if raw in valid_set:
            return raw
        print_fn(tr("invalid_choice", lang))


def _ask_yes_no(
    prompt: str,
    default: bool,
    lang: Language,
    *,
    input_fn: InputFn,
    print_fn: PrintFn,
) -> bool:
    while True:
        raw = input_fn(prompt).strip().lower()
        if not raw:
            return default
        if raw in ("y", "yes", "c", "co", "1"):
            return True
        if raw in ("n", "no", "k", "khong", "0"):
            return False
        print_fn(tr("invalid_choice", lang))


def _ask_validated_text(
    prompt: str,
    validator: Callable[[str], str],
    lang: Language,
    *,
    default: str = "",
    allow_empty: bool = False,
    input_fn: InputFn,
    print_fn: PrintFn,
) -> str:
    suffix = f" [{default}]: " if default else ": "
    while True:
        raw = input_fn(f"{prompt}{suffix}").strip()
        if not raw:
            if default:
                raw = default
            elif allow_empty:
                return ""
        try:
            return validator(raw)
        except ValueError as exc:
            print_fn(tr("invalid_input", lang, error=exc))


def _print_probe_summary(probe: SystemProbe, lang: Language, print_fn: PrintFn) -> None:
    yes_str = tr("yes", lang)
    no_str = tr("no", lang)
    ram_str = (
        f"{probe.total_ram_mib} MiB" if probe.total_ram_mib is not None else tr("unknown", lang)
    )
    docker_ok = probe.has_docker and probe.has_docker_compose
    print_fn("")
    print_fn("=" * 68)
    print_fn(tr("banner_title", lang))
    print_fn(tr("banner_subtitle", lang))
    print_fn("=" * 68)
    if probe.is_direct_root:
        print_fn("")
        print_fn(tr("root_warning", lang))
    print_fn("")
    print_fn(tr("probe_header", lang))
    print_fn(tr("probe_ram", lang, ram=ram_str))
    print_fn(
        tr(
            "probe_user",
            lang,
            user=probe.target_user,
            group=probe.target_group,
            uid=probe.target_uid,
            gid=probe.target_gid,
        )
    )
    print_fn(tr("probe_docker", lang, status=yes_str if docker_ok else no_str))
    print_fn(tr("probe_systemd", lang, status=yes_str if probe.has_systemd else no_str))
    print_fn(tr("probe_ufw", lang, status=yes_str if probe.has_ufw else no_str))
    print_fn(tr("probe_ssh", lang, port=probe.ssh_port))


def _parse_env_bool(env: Mapping[str, str], key: str, default: bool) -> bool:
    raw = env.get(key, "").strip().lower()
    if raw in ("true", "1", "yes"):
        return True
    if raw in ("false", "0", "no"):
        return False
    return default


def _parse_env_quota_profile(env: Mapping[str, str]) -> GateQuotaProfile:
    raw = env.get("PEERHOST_GATE_QUOTA_PROFILE", "").strip().lower()
    if raw in ("auto", "strict", "lan"):
        return raw  # type: ignore[return-value]
    return "auto"


def _plan_from_existing_env(
    env: Mapping[str, str],
    probe: SystemProbe,
    lang: Language,
) -> SetupPlan:
    caddy_site = env.get("PEERHOST_CADDY_SITE", "").strip()
    game_host = env.get("PEERHOST_GAME_HOSTNAME", "").strip()
    anti_kick = env.get("PEERHOST_PROXY_ENABLED", "false").strip().lower() == "true"
    online_mode = _parse_env_bool(env, "PEERHOST_GATE_ONLINE_MODE", True)
    gate_quota_profile = _parse_env_quota_profile(env)
    raw_ufw_iface = env.get("PEERHOST_UFW_INTERFACE", "").strip()
    try:
        ufw_interface = validate_ufw_interface(raw_ufw_iface) if raw_ufw_iface else ""
    except ValueError:
        ufw_interface = ""
    raw_tunnel = env.get("PEERHOST_TUNNEL_PROVIDER", "none").strip().lower()
    tunnel: TunnelChoice = (
        raw_tunnel if raw_tunnel in ("frp", "rathole", "none") else "none"  # type: ignore[assignment]
    )
    backend: BackendKind = "velocity" if env.get("PEERHOST_VELOCITY_SECRET", "").strip() else (
        "vanilla"
    )
    port_str = env.get("PEERHOST_PORT", str(DEFAULT_COORDINATOR_PORT)).strip()
    coord_port = int(port_str) if port_str.isdigit() else DEFAULT_COORDINATOR_PORT
    frps_str = env.get("PEERHOST_FRPS_PORT", str(DEFAULT_FRPS_PORT)).strip()
    frps_port = int(frps_str) if frps_str.isdigit() else DEFAULT_FRPS_PORT
    rh_str = env.get("PEERHOST_RATHOLE_PORT", str(DEFAULT_RATHOLE_PORT)).strip()
    rathole_port = int(rh_str) if rh_str.isdigit() else DEFAULT_RATHOLE_PORT

    mode: PublicMode
    domain = ""
    api_domain = ""
    public_ipv4 = ""
    lan_host = "127.0.0.1"
    if caddy_site and caddy_site.endswith(".sslip.io"):
        mode = "ip_sslip"
        ip_part = caddy_site[: -len(".sslip.io")].replace("-", ".")
        try:
            public_ipv4 = str(ipaddress.IPv4Address(ip_part))
        except ValueError:
            mode = "domain"
            domain = caddy_site
    elif caddy_site:
        mode = "domain"
        domain = game_host or caddy_site
        if caddy_site != domain:
            api_domain = caddy_site
    else:
        mode = "lan"
        lan_host = game_host or "127.0.0.1"

    return SetupPlan(
        public_mode=mode,
        domain=domain,
        api_domain=api_domain,
        public_ipv4=public_ipv4,
        lan_host=lan_host,
        anti_kick=anti_kick,
        tunnel_provider=tunnel if anti_kick else "none",
        backend_kind=backend,
        online_mode=online_mode,
        gate_quota_profile=gate_quota_profile,
        enable_admin=bool(env.get("PEERHOST_ADMIN_KEY", "").strip()),
        coordinator_runtime="systemd" if probe.has_systemd else "manual",
        coordinator_port=coord_port,
        frps_port=frps_port,
        rathole_port=rathole_port,
        ufw_interface=ufw_interface,
        target_uid=probe.target_uid,
        target_gid=probe.target_gid,
        target_user=probe.target_user,
        target_group=probe.target_group,
        language=lang,
    )


def _print_health(
    plan: SetupPlan,
    health: HealthCheckResult,
    lang: Language,
    print_fn: PrintFn,
) -> None:
    print_fn("")
    print_fn(tr("health_header", lang))
    print_fn(
        tr(
            "health_coord",
            lang,
            port=plan.coordinator_port,
            status="OK" if health.coordinator_ok else "UNREACHABLE",
        )
    )
    if health.gate_ok is not None:
        print_fn(tr("health_gate", lang, status="OK" if health.gate_ok else "UNREACHABLE"))
    if health.public_https_ok is not None:
        print_fn(
            tr(
                "health_https",
                lang,
                url=plan.public_api_url,
                status="OK" if health.public_https_ok else "PENDING / CHECK FIREWALL",
            )
        )


def _print_existing_summary(
    repo_root: Path,
    probe: SystemProbe,
    lang: Language,
    print_fn: PrintFn,
) -> None:
    plan = _plan_from_existing_env(probe.existing_env, probe, lang)
    onboarding_dir = repo_root.resolve() / "deploy" / "generated" / "client-onboarding"
    mc_addr = f"{plan.game_hostname}:{plan.mc_port}" if plan.anti_kick else plan.game_hostname
    print_fn("")
    print_fn(tr("done_mc", lang, addr=mc_addr))
    if plan.enable_admin:
        print_fn(tr("done_admin", lang, url=plan.admin_url))
    else:
        print_fn(tr("done_admin_disabled", lang))
    print_fn(tr("done_bundle", lang, path=str(onboarding_dir)))
    print_fn(tr("done_guide", lang, path=str(onboarding_dir / "CONNECT_GUIDE.txt")))


def _prompt_interactive_plan(
    probe: SystemProbe,
    lang: Language,
    *,
    input_fn: InputFn,
    print_fn: PrintFn,
) -> SetupPlan:
    print_fn("")
    print_fn(tr("mode_header", lang))
    print_fn(tr("mode_opt_domain", lang))
    print_fn(tr("mode_opt_ip", lang))
    print_fn(tr("mode_opt_lan", lang))
    mode_choice = _ask_choice(
        tr("choose_prompt", lang, default="2"),
        ("1", "2", "3"),
        "2",
        lang,
        input_fn=input_fn,
        print_fn=print_fn,
    )

    public_mode: PublicMode
    domain = ""
    api_domain = ""
    public_ipv4 = ""
    lan_host = "127.0.0.1"

    if mode_choice == "1":
        public_mode = "domain"
        domain = _ask_validated_text(
            tr("domain_prompt", lang),
            lambda s: validate_hostname(s.lower().rstrip("."), name="domain"),
            lang,
            input_fn=input_fn,
            print_fn=print_fn,
        )
        api_domain = _ask_validated_text(
            tr("api_domain_prompt", lang, domain=domain),
            lambda s: validate_hostname(s.lower().rstrip("."), name="api_domain"),
            lang,
            allow_empty=True,
            input_fn=input_fn,
            print_fn=print_fn,
        )
    elif mode_choice == "2":
        public_mode = "ip_sslip"
        if probe.detected_public_ipv4:
            print_fn(tr("ip_detected_hint", lang, ip=probe.detected_public_ipv4))
        public_ipv4 = _ask_validated_text(
            tr("ip_prompt", lang),
            lambda s: str(ipaddress.IPv4Address(s)),
            lang,
            default=probe.detected_public_ipv4 or "",
            input_fn=input_fn,
            print_fn=print_fn,
        )
    else:
        public_mode = "lan"
        lan_host = _ask_validated_text(
            tr("lan_host_prompt", lang),
            validate_lan_host,
            lang,
            default="127.0.0.1",
            input_fn=input_fn,
            print_fn=print_fn,
        )

    print_fn("")
    print_fn(tr("antikick_header", lang))
    anti_kick = _ask_yes_no(
        tr("antikick_prompt", lang),
        True,
        lang,
        input_fn=input_fn,
        print_fn=print_fn,
    )

    tunnel: TunnelChoice = "none"
    backend: BackendKind = "velocity"
    online_mode = _parse_env_bool(probe.existing_env, "PEERHOST_GATE_ONLINE_MODE", True)
    gate_quota_profile = _parse_env_quota_profile(probe.existing_env)
    if anti_kick:
        rec = probe.recommended_tunnel
        rec_tag = tr("recommended_tag", lang)
        default_t = "2" if rec == "rathole" else "1"
        print_fn("")
        print_fn(tr("tunnel_header", lang))
        print_fn(tr("tunnel_opt_frp", lang, rec=rec_tag if rec == "frp" else ""))
        print_fn(tr("tunnel_opt_rathole", lang, rec=rec_tag if rec == "rathole" else ""))
        t_choice = _ask_choice(
            tr("choose_prompt", lang, default=default_t),
            ("1", "2"),
            default_t,
            lang,
            input_fn=input_fn,
            print_fn=print_fn,
        )
        tunnel = "frp" if t_choice == "1" else "rathole"

        print_fn("")
        print_fn(tr("backend_header", lang))
        print_fn(tr("backend_opt_velocity", lang))
        print_fn(tr("backend_opt_vanilla", lang))
        b_choice = _ask_choice(
            tr("choose_prompt", lang, default="1"),
            ("1", "2"),
            "1",
            lang,
            input_fn=input_fn,
            print_fn=print_fn,
        )
        backend = "velocity" if b_choice == "1" else "vanilla"

        print_fn("")
        print_fn(tr("online_mode_header", lang))
        online_mode = _ask_yes_no(
            tr("online_mode_prompt", lang),
            online_mode,
            lang,
            input_fn=input_fn,
            print_fn=print_fn,
        )
        if not online_mode:
            print_fn(tr("offline_mode_warning", lang))

    print_fn("")
    print_fn(tr("admin_header", lang))
    enable_admin = _ask_yes_no(
        tr("admin_prompt", lang),
        True,
        lang,
        input_fn=input_fn,
        print_fn=print_fn,
    )

    print_fn("")
    print_fn(tr("runtime_header", lang))
    print_fn(tr("runtime_opt_systemd", lang))
    print_fn(tr("runtime_opt_manual", lang))
    default_rt = "1" if probe.has_systemd else "2"
    rt_choice = _ask_choice(
        tr("choose_prompt", lang, default=default_rt),
        ("1", "2"),
        default_rt,
        lang,
        input_fn=input_fn,
        print_fn=print_fn,
    )
    coordinator_runtime: CoordinatorRuntime = "systemd" if rt_choice == "1" else "manual"

    configure_ufw = False
    ufw_interface = ""
    if probe.has_ufw:
        print_fn("")
        configure_ufw = _ask_yes_no(
            tr("ufw_prompt", lang, ssh_port=probe.ssh_port),
            False,
            lang,
            input_fn=input_fn,
            print_fn=print_fn,
        )
        if configure_ufw:
            raw_default_iface = probe.existing_env.get("PEERHOST_UFW_INTERFACE", "").strip()
            try:
                default_iface = (
                    validate_ufw_interface(raw_default_iface) if raw_default_iface else ""
                )
            except ValueError:
                default_iface = ""
            ufw_interface = _ask_validated_text(
                tr("ufw_interface_prompt", lang),
                validate_ufw_interface,
                lang,
                default=default_iface,
                allow_empty=True,
                input_fn=input_fn,
                print_fn=print_fn,
            )

    return SetupPlan(
        public_mode=public_mode,
        domain=domain,
        api_domain=api_domain,
        public_ipv4=public_ipv4,
        lan_host=lan_host,
        anti_kick=anti_kick,
        tunnel_provider=tunnel,
        backend_kind=backend,
        online_mode=online_mode,
        gate_quota_profile=gate_quota_profile,
        enable_admin=enable_admin,
        coordinator_runtime=coordinator_runtime,
        configure_ufw=configure_ufw,
        ufw_interface=ufw_interface,
        target_uid=probe.target_uid,
        target_gid=probe.target_gid,
        target_user=probe.target_user,
        target_group=probe.target_group,
        language=lang,
    )


def _print_review(plan: SetupPlan, probe: SystemProbe, lang: Language, print_fn: PrintFn) -> None:
    yes_str = tr("yes", lang)
    no_str = tr("no", lang)
    mc_addr = f"{plan.game_hostname}:{plan.mc_port}" if plan.anti_kick else plan.game_hostname
    ports_display = ", ".join(spec for spec, _ in plan.required_ufw_ports(probe.ssh_port))
    print_fn("")
    print_fn("-" * 68)
    print_fn(tr("review_header", lang))
    print_fn(tr("review_api_url", lang, url=plan.public_api_url))
    print_fn(tr("review_admin_url", lang, url=plan.admin_url if plan.enable_admin else no_str))
    print_fn(tr("review_mc_addr", lang, addr=mc_addr))
    print_fn(tr("review_antikick", lang, val=yes_str if plan.anti_kick else no_str))
    print_fn(tr("review_tunnel", lang, val=plan.tunnel_provider))
    print_fn(tr("review_backend", lang, val=plan.backend_kind if plan.anti_kick else "direct"))
    if plan.anti_kick:
        print_fn(tr("review_online_mode", lang, val=yes_str if plan.online_mode else no_str))
        print_fn(tr("review_gate_quota", lang, val=plan.effective_gate_quota_profile))
    print_fn(tr("review_runtime", lang, val=plan.coordinator_runtime))
    print_fn(tr("review_ufw", lang, val=yes_str if plan.configure_ufw else no_str))
    if plan.configure_ufw and plan.ufw_interface:
        print_fn(tr("review_ufw_interface", lang, iface=plan.ufw_interface))
    print_fn(tr("review_ports", lang, ports=ports_display))
    if plan.anti_kick and not plan.online_mode:
        print_fn(tr("offline_mode_warning", lang))
    print_fn("-" * 68)


def _print_final_summary(
    plan: SetupPlan,
    rendered: RenderedSetup,
    report: ApplyReport,
    *,
    admin_key: str,
    show_admin_key: bool,
    dry_run: bool,
    print_fn: PrintFn,
) -> None:
    lang = plan.language
    mc_addr = f"{plan.game_hostname}:{plan.mc_port}" if plan.anti_kick else plan.game_hostname
    print_fn("")
    if report.port_conflicts:
        ports_csv = ", ".join(str(p) for p in report.port_conflicts)
        print_fn(tr("port_conflict_warn", lang, ports=ports_csv))
        for detail in report.port_conflict_details:
            print_fn(tr("port_conflict_detail", lang, detail=detail))
    if "docker_compose_missing" in report.warnings:
        print_fn(tr("docker_missing_warn", lang))
    for err in report.errors:
        print_fn(f"ERROR: {err}")
    if dry_run:
        print_fn(tr("dry_run_note", lang))

    if report.errors:
        print_fn("")
        print_fn("=" * 68)
        print_fn(tr("failed_header", lang))
        print_fn("=" * 68)
        print_fn(tr("failed_files_note", lang, path=str(rendered.env_path.parent)))
        if report.health is not None:
            _print_health(plan, report.health, lang, print_fn)
        return

    print_fn("")
    print_fn("=" * 68)
    print_fn(tr("done_header", lang))
    print_fn("=" * 68)
    print_fn(tr("done_mc", lang, addr=mc_addr))
    if plan.enable_admin:
        print_fn(tr("done_admin", lang, url=plan.admin_url))
        if show_admin_key and admin_key:
            print_fn(tr("done_admin_key", lang, key=admin_key))
        else:
            print_fn(tr("done_admin_saved", lang, path=str(rendered.env_path)))
    else:
        print_fn(tr("done_admin_disabled", lang))
    print_fn(tr("done_bundle", lang, path=str(rendered.onboarding_dir)))
    print_fn(tr("done_guide", lang, path=str(rendered.guide_path)))
    if plan.anti_kick and not plan.online_mode:
        print_fn("")
        print_fn(tr("offline_mode_warning", lang))
    if plan.needs_caddy:
        print_fn("")
        print_fn(tr("done_le_note", lang))
    else:
        print_fn("")
        print_fn(tr("done_lan_warn", lang))
    if report.health is not None:
        _print_health(plan, report.health, lang, print_fn)


def main(
    argv: Sequence[str] | None = None,
    *,
    input_fn: InputFn | None = None,
    print_fn: PrintFn | None = None,
) -> int:
    """Run the PeerHost Linux setup wizard and return an OS exit code."""
    parser = build_arg_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    ask = input_fn or input
    emit = print_fn or print
    repo_root = (args.repo_root or default_repo_root()).resolve()

    lang: Language
    if args.lang in ("vi", "en"):
        lang = args.lang
    elif args.non_interactive or args.check:
        lang = "vi"
    else:
        emit(tr("lang_prompt", "vi"))
        lang_choice = _ask_choice(
            tr("choose_prompt", "vi", default="1"),
            ("1", "2"),
            "1",
            "vi",
            input_fn=ask,
            print_fn=emit,
        )
        lang = "vi" if lang_choice == "1" else "en"

    should_detect_ip = not (
        args.no_ip_detect
        or args.dry_run
        or args.check
        or bool(args.ip)
        or args.mode in ("domain", "lan")
    )
    probe = probe_system(repo_root, detect_ip=should_detect_ip)

    if probe.existing_env_unreadable and probe.existing_env_path is not None:
        emit(tr("env_unreadable_err", lang, path=str(probe.existing_env_path)))
        return 1

    if args.check:
        if probe.existing_env_path is None:
            emit(tr("no_existing_install", lang))
            return 1
        try:
            existing_plan = _plan_from_existing_env(probe.existing_env, probe, lang)
        except ValueError as exc:
            emit(tr("invalid_input", lang, error=exc))
            return 2
        health = probe_health(existing_plan, retries=1)
        _print_health(existing_plan, health, lang, emit)
        return 0 if health.coordinator_ok else 1

    _print_probe_summary(probe, lang, emit)

    rotate_secrets = bool(args.rotate_secrets)
    if not args.non_interactive and probe.existing_env_path is not None:
        emit("")
        emit(tr("existing_header", lang, path=str(probe.existing_env_path)))
        emit(tr("existing_opt_keep", lang))
        emit(tr("existing_opt_rotate", lang))
        emit(tr("existing_opt_show", lang))
        emit(tr("existing_opt_check", lang))
        existing_action = _ask_choice(
            tr("choose_prompt", lang, default="1"),
            ("1", "2", "3", "4"),
            "1",
            lang,
            input_fn=ask,
            print_fn=emit,
        )
        if existing_action == "2":
            rotate_secrets = True
        elif existing_action == "3":
            try:
                _print_existing_summary(repo_root, probe, lang, emit)
            except ValueError as exc:
                emit(tr("invalid_input", lang, error=exc))
                return 2
            return 0
        elif existing_action == "4":
            try:
                existing_plan = _plan_from_existing_env(probe.existing_env, probe, lang)
            except ValueError as exc:
                emit(tr("invalid_input", lang, error=exc))
                return 2
            health = probe_health(existing_plan, retries=1)
            _print_health(existing_plan, health, lang, emit)
            return 0 if health.coordinator_ok else 1

    if args.non_interactive:
        mode: PublicMode = args.mode or ("domain" if args.domain else "ip_sslip")
        ip_value = args.ip or (probe.detected_public_ipv4 or "")
        tunnel: TunnelChoice = (
            args.tunnel
            if args.tunnel is not None
            else (probe.recommended_tunnel if args.anti_kick else "none")
        )
        runtime: CoordinatorRuntime = (
            args.coordinator
            if args.coordinator is not None
            else ("systemd" if probe.has_systemd else "manual")
        )
        online_mode = (
            bool(args.online_mode)
            if args.online_mode is not None
            else _parse_env_bool(probe.existing_env, "PEERHOST_GATE_ONLINE_MODE", True)
        )
        gate_quota_profile: GateQuotaProfile = (
            args.gate_quota
            if args.gate_quota is not None
            else _parse_env_quota_profile(probe.existing_env)
        )
        ufw_interface = (
            args.ufw_interface
            if args.ufw_interface is not None
            else probe.existing_env.get("PEERHOST_UFW_INTERFACE", "")
        )
        try:
            plan = SetupPlan(
                public_mode=mode,
                domain=args.domain,
                api_domain=args.api_domain,
                public_ipv4=ip_value,
                lan_host=args.lan_host,
                anti_kick=bool(args.anti_kick),
                tunnel_provider=tunnel,
                backend_kind=args.backend,
                online_mode=online_mode,
                gate_quota_profile=gate_quota_profile,
                enable_admin=bool(args.admin),
                coordinator_runtime=runtime,
                coordinator_port=args.port,
                mc_port=args.mc_port,
                frps_port=args.frps_port,
                rathole_port=args.rathole_port,
                configure_ufw=bool(args.ufw),
                ufw_interface=ufw_interface,
                target_uid=probe.target_uid,
                target_gid=probe.target_gid,
                target_user=probe.target_user,
                target_group=probe.target_group,
                language=lang,
            )
        except ValueError as exc:
            emit(tr("invalid_input", lang, error=exc))
            return 2
    else:
        plan = _prompt_interactive_plan(probe, lang, input_fn=ask, print_fn=emit)
        _print_review(plan, probe, lang, emit)
        if not _ask_yes_no(
            tr("confirm_apply", lang),
            True,
            lang,
            input_fn=ask,
            print_fn=emit,
        ):
            emit(tr("cancelled", lang))
            return 0

    secrets = generate_secrets(
        plan,
        existing=probe.existing_env if probe.existing_env_path is not None else None,
        rotate=rotate_secrets,
    )
    rendered = write_setup_files(repo_root, plan, secrets, rotate_pki=rotate_secrets)
    report = apply_setup(
        repo_root,
        plan,
        probe,
        rendered,
        dry_run=bool(args.dry_run),
        check_ports=not bool(args.dry_run),
    )
    is_tty = bool(getattr(sys.stdout, "isatty", lambda: False)())
    show_admin_key = (
        not args.non_interactive
        and not args.dry_run
        and "PEERHOST_ADMIN_KEY" not in secrets.reused_keys
        and is_tty
    )
    _print_final_summary(
        plan,
        rendered,
        report,
        admin_key=secrets.admin_key,
        show_admin_key=show_admin_key,
        dry_run=bool(args.dry_run),
        print_fn=emit,
    )
    return 0 if not report.errors else 1


if __name__ == "__main__":
    sys.exit(main())
