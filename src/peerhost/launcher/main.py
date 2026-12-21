"""CLI entrypoint for the ``peerhost-launcher`` console script.

Performs zero import-time side effects (no ``pip install``, no network I/O, no
filesystem writes, and no stdout reconfiguration on import).
"""

from __future__ import annotations

import argparse
import contextlib
import logging
import os
import runpy

# subprocess is invoked strictly with list arguments and shell=False.
import subprocess  # nosec B404
import sys
from collections.abc import Callable, Iterator, Mapping, Sequence
from pathlib import Path
from typing import Any

from peerhost.launcher.config import (
    ENV_ALLOW_INSECURE_HTTP,
    ENV_API_KEY,
    ENV_SERVER_URL,
    LauncherConfig,
)
from peerhost.launcher.runtime import (
    ChecksumMismatchError,
    RuntimeSetupError,
    check_tunnel_binary,
    ensure_java_runtime,
)
from peerhost.launcher.updater import (
    ClientUpdater,
    IntegrityError,
    ManifestSignatureError,
    ManifestVerifier,
    UpdateError,
    build_ed25519_manifest_verifier,
    install_requirements,
)
from peerhost.shared.logging_utils import (
    create_private_rotating_file_handler,
    redact_log_text,
)
from peerhost.shared.paths import (
    PathTraversalError,
    has_symlink_component,
)

logger = logging.getLogger(__name__)

_LAUNCHER_LOG_MAX_BYTES: int = 2 * 1024 * 1024  # 2 MiB
_LAUNCHER_LOG_BACKUP_COUNT: int = 3


class SanitizingFormatter(logging.Formatter):
    """Log formatter stripping ANSI/C0/C1 control sequences, flattening newlines & redacting."""

    def formatException(self, ei: Any) -> str:
        return redact_log_text(super().formatException(ei), allow_newlines=False)

    def format(self, record: logging.LogRecord) -> str:
        return redact_log_text(super().format(record), allow_newlines=False)


def _configure_logging(
    *,
    verbose: bool,
    log_file: Path | None = None,
) -> logging.Handler | None:
    level = logging.DEBUG if verbose else logging.INFO
    stream_handler = logging.StreamHandler()
    stream_handler.setFormatter(SanitizingFormatter("[Launcher] %(levelname)s: %(message)s"))
    handlers: list[logging.Handler] = [stream_handler]

    file_handler: logging.Handler | None = None
    if log_file is not None:
        with contextlib.suppress(OSError, ValueError):
            file_handler = create_private_rotating_file_handler(
                log_file,
                max_bytes=_LAUNCHER_LOG_MAX_BYTES,
                backup_count=_LAUNCHER_LOG_BACKUP_COUNT,
                formatter=SanitizingFormatter("%(asctime)s [Launcher] %(levelname)s: %(message)s"),
                level=level,
            )
            handlers.append(file_handler)

    logging.basicConfig(level=level, handlers=handlers)
    root = logging.getLogger()
    if file_handler is not None and file_handler not in root.handlers:
        root.addHandler(file_handler)
    return file_handler


def _configure_windows_utf8() -> None:
    if sys.platform != "win32":
        return
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            reconfigure(encoding="utf-8")


def build_parser() -> argparse.ArgumentParser:
    """Build the argument parser for ``peerhost-launcher``."""
    parser = argparse.ArgumentParser(
        prog="peerhost-launcher",
        description="Provision Java runtime, verify/update PeerHost client files, and launch.",
        allow_abbrev=False,
    )
    parser.add_argument(
        "--server-url",
        default=None,
        help="Coordinator Server base URL (overrides PEERHOST_SERVER_URL / launcher.json).",
    )
    parser.add_argument(
        "--api-key",
        default=None,
        help="Deprecated: optional API key sent via X-API-Key (prefer PEERHOST_API_KEY env var).",
    )
    parser.add_argument(
        "--config",
        type=Path,
        default=None,
        help="Path to optional launcher.json file.",
    )
    parser.add_argument(
        "--base-dir",
        type=Path,
        default=None,
        help="Root directory containing client/ and runtime/ (defaults to current directory).",
    )
    parser.add_argument(
        "--java-version",
        default=None,
        help="Override target Java major version (allowed: 17, 21, 25).",
    )
    parser.add_argument(
        "--manifest-public-key",
        default=None,
        help="Ed25519 public key (hex or base64) to verify Client Distribution manifests.",
    )
    parser.add_argument(
        "--require-signed-manifest",
        action="store_true",
        default=None,
        help="Fail closed unless the Client Distribution manifest passes signature verification.",
    )
    parser.add_argument(
        "--require-pip-hashes",
        action="store_true",
        default=None,
        help="Fail closed unless every client requirements.txt entry carries --hash=sha256:...",
    )
    parser.add_argument(
        "--allow-insecure-http",
        action="store_true",
        default=None,
        help="Permit non-localhost http:// server URLs (not recommended).",
    )
    parser.add_argument(
        "--skip-java",
        action="store_true",
        help="Skip system/portable Java runtime check and installation.",
    )
    parser.add_argument(
        "--skip-update",
        action="store_true",
        help="Skip Client Distribution manifest check and file downloads.",
    )
    parser.add_argument(
        "--skip-deps",
        action="store_true",
        help="Skip installing client requirements.txt even when updated.",
    )
    parser.add_argument(
        "--check-only",
        action="store_true",
        help="Inspect pending updates without writing files or launching the client.",
    )
    parser.add_argument(
        "--check-tunnel",
        action="store_true",
        help="Verify local tunnel binary (frpc/rathole/cloudflared), SHA-256 pin & Defender.",
    )
    parser.add_argument(
        "--tunnel-provider",
        default=None,
        help="Tunnel provider for --check-tunnel (frp|rathole|cloudflared|none).",
    )
    parser.add_argument(
        "--tunnel-bin-sha256",
        default=None,
        help="Optional 64-hex SHA-256 digest to verify during --check-tunnel.",
    )
    parser.add_argument(
        "-v",
        "--verbose",
        action="store_true",
        help="Enable verbose debug logging.",
    )
    return parser


ENV_RUNTIME_DIR: str = "PEERHOST_RUNTIME_DIR"


def _build_client_env(config: LauncherConfig) -> dict[str, str]:
    env_updates: dict[str, str] = {
        ENV_SERVER_URL: config.server_url,
        ENV_ALLOW_INSECURE_HTTP: "true" if config.allow_insecure_http else "false",
        ENV_RUNTIME_DIR: str(config.runtime_dir.resolve()),
    }
    if config.api_key:
        env_updates[ENV_API_KEY] = config.api_key
    return env_updates


@contextlib.contextmanager
def _scoped_client_handoff(
    client_script: Path,
    env_overrides: Mapping[str, str],
) -> Iterator[None]:
    """Reset ``sys.argv`` and apply launcher-resolved env vars, restoring both on exit."""
    saved_argv = sys.argv[:]
    saved_env: dict[str, str | None] = {key: os.environ.get(key) for key in env_overrides}
    sys.argv = [str(client_script.resolve())]
    for key, value in env_overrides.items():
        os.environ[key] = value
    try:
        yield
    finally:
        sys.argv = saved_argv
        for key, previous in saved_env.items():
            if previous is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = previous


def _default_launch_client(client_dir: Path, client_script: Path) -> None:
    resolved_dir = str(client_dir.resolve())
    resolved_script = str(client_script.resolve())
    if not getattr(sys, "frozen", False):
        child_env = os.environ.copy()
        existing_pythonpath = child_env.get("PYTHONPATH", "")
        child_env["PYTHONPATH"] = (
            f"{resolved_dir}{os.pathsep}{existing_pythonpath}"
            if existing_pythonpath
            else resolved_dir
        )
        # Spawn a fresh Python child process so newly downloaded client/peerhost security updates
        # are loaded instead of stale already-imported in-process peerhost modules.
        proc = subprocess.run(  # noqa: S603  # nosec B603
            [sys.executable, resolved_script],
            env=child_env,
            check=False,
        )
        if proc.returncode != 0:
            raise SystemExit(proc.returncode)
        return

    if not sys.path or sys.path[0] != resolved_dir:
        with contextlib.suppress(ValueError):
            sys.path.remove(resolved_dir)
        sys.path.insert(0, resolved_dir)
    runpy.run_path(resolved_script, run_name="__main__")


def run_launcher(
    config: LauncherConfig,
    *,
    skip_java: bool = False,
    skip_update: bool = False,
    skip_deps: bool = False,
    check_only: bool = False,
    updater: ClientUpdater | None = None,
    java_installer: Callable[[Path, str], Path] | None = None,
    deps_installer: Callable[[Path, Path], bool] | None = None,
    launch_client: Callable[[Path, Path], None] | None = None,
) -> int:
    """Execute the launcher workflow using explicit, injectable collaborators."""
    owns_updater = updater is None
    if updater is None:
        manifest_verifier: ManifestVerifier | None = None
        if config.manifest_public_key is not None and not skip_update:
            try:
                manifest_verifier = build_ed25519_manifest_verifier(config.manifest_public_key)
            except (ManifestSignatureError, ValueError) as exc:
                logger.error("Failed to initialize Ed25519 manifest verifier: %s", exc)
                return 1
        elif config.require_signed_manifest and not skip_update:
            logger.error(
                "Client manifest signature verification is required "
                "(require_signed_manifest=True), but manifest_public_key is not configured."
            )
            return 1
        elif not skip_update:
            logger.warning(
                "SECURITY WARNING: Running without Ed25519 manifest signature verification "
                "(manifest_public_key is not configured)."
            )
        active_updater = ClientUpdater(config, manifest_verifier=manifest_verifier)
    else:
        active_updater = updater

    try:
        if check_only:
            if skip_update:
                logger.info("Check-only mode with --skip-update: nothing to do.")
                return 0
            try:
                plan = active_updater.plan_update()
            except (IntegrityError, PathTraversalError, UpdateError) as exc:
                logger.error("Update check failed: %s", exc)
                return 1
            logger.info(
                "Manifest v%s: %d up-to-date, %d pending download(s).",
                plan.version,
                len(plan.up_to_date),
                len(plan.to_download),
            )
            for entry in plan.to_download:
                logger.info("  pending: %s", entry.path)
            return 0

        if not skip_java:
            if config.java_version is not None:
                java_version = config.java_version
            else:
                try:
                    java_version = active_updater.fetch_world_java_version()
                except ValueError as exc:
                    logger.error("Rejected unsafe Java version from server: %s", exc)
                    return 1
                except UpdateError as exc:
                    logger.warning(
                        "Could not fetch server Java version (%s); defaulting to 21.",
                        exc,
                    )
                    java_version = "21"

            install_java = ensure_java_runtime if java_installer is None else java_installer
            try:
                java_exe = install_java(config.runtime_dir, java_version)
                logger.info("Java %s ready (%s).", java_version, java_exe)
            except (ChecksumMismatchError, PathTraversalError, ValueError) as exc:
                logger.error("Java runtime security verification failed: %s", exc)
                return 1
            except RuntimeSetupError as exc:
                logger.warning("Java runtime setup failed: %s", exc)

        if not skip_update:
            try:
                result = active_updater.apply_update()
            except (IntegrityError, PathTraversalError, UpdateError) as exc:
                logger.error("Client update failed: %s", exc)
                return 1

            if result.updates_applied:
                logger.info(
                    "Updated %d file(s) to manifest v%s.",
                    len(result.updated_files),
                    result.version,
                )
                if result.requirements_updated and not skip_deps:
                    try:
                        if deps_installer is None:
                            install_requirements(
                                Path(sys.executable),
                                config.requirements_file,
                                require_hashes=config.require_pip_hashes,
                            )
                        else:
                            deps_installer(Path(sys.executable), config.requirements_file)
                    except UpdateError as exc:
                        logger.error("Dependency installation failed: %s", exc)
                        return 1
            else:
                logger.info("Client is up to date (manifest v%s).", result.version)

        if has_symlink_component(config.base_dir, "client/client.py"):
            logger.error(
                "Refusing to execute symlinked client entrypoint: %s",
                config.client_script,
            )
            return 1
        if not config.client_script.is_file():
            logger.error("Client entrypoint not found: %s", config.client_script)
            return 1

        launch = _default_launch_client if launch_client is None else launch_client
        logger.info("Starting PeerHost client (%s)...", config.client_script)
        try:
            with _scoped_client_handoff(config.client_script, _build_client_env(config)):
                launch(config.client_dir, config.client_script)
        except KeyboardInterrupt:
            logger.info("Shutting down launcher.")
            return 0
        except SystemExit as exc:
            if exc.code is None:
                return 0
            return int(exc.code) if isinstance(exc.code, int) else 1
        return 0
    finally:
        if owns_updater:
            active_updater.close()


def main(argv: Sequence[str] | None = None) -> int:
    """Parse CLI flags, load validated config, and run the PeerHost launcher."""
    _configure_windows_utf8()
    parser = build_parser()
    args = parser.parse_args(list(argv) if argv is not None else None)
    _configure_logging(verbose=bool(args.verbose))

    if args.api_key is not None:
        logger.warning(
            "SECURITY WARNING: Passing --api-key via CLI arguments is deprecated and exposes "
            "secrets in process listings; set PEERHOST_API_KEY or configure api_key in "
            "launcher.json instead."
        )

    if args.check_tunnel:
        base_dir = (Path.cwd() if args.base_dir is None else args.base_dir).expanduser().resolve()
        provider = (
            args.tunnel_provider
            if args.tunnel_provider is not None
            else os.environ.get("PEERHOST_TUNNEL_PROVIDER", "frp")
        )
        expected_sha = (
            args.tunnel_bin_sha256
            if args.tunnel_bin_sha256 is not None
            else os.environ.get("PEERHOST_TUNNEL_BIN_SHA256")
        )
        try:
            ok, message = check_tunnel_binary(
                base_dir / "runtime",
                provider=provider,
                expected_sha256=expected_sha,
            )
        except ValueError as exc:
            logger.error("Invalid tunnel check options: %s", exc)
            return 2
        if ok:
            logger.info("%s", message)
            return 0
        logger.error("%s", message)
        return 1

    try:
        config = LauncherConfig.load(
            config_path=args.config,
            base_dir=args.base_dir,
            server_url=args.server_url,
            api_key=args.api_key,
            allow_insecure_http=args.allow_insecure_http,
            java_version=args.java_version,
            manifest_public_key=args.manifest_public_key,
            require_signed_manifest=args.require_signed_manifest,
            require_pip_hashes=args.require_pip_hashes,
        )
    except (ValueError, OSError) as exc:
        logger.error("Invalid launcher configuration: %s", exc)
        return 2

    file_handler = _configure_logging(
        verbose=bool(args.verbose),
        log_file=config.base_dir / "logs" / "launcher.log",
    )
    try:
        return run_launcher(
            config,
            skip_java=bool(args.skip_java),
            skip_update=bool(args.skip_update),
            skip_deps=bool(args.skip_deps),
            check_only=bool(args.check_only),
        )
    finally:
        if file_handler is not None:
            logging.getLogger().removeHandler(file_handler)
            with contextlib.suppress(Exception):
                file_handler.close()


if __name__ == "__main__":
    raise SystemExit(main())


__all__ = ["SanitizingFormatter", "build_parser", "main", "run_launcher"]
