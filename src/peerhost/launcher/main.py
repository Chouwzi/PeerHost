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
import sys
from collections.abc import Callable, Iterator, Mapping, Sequence
from pathlib import Path

from peerhost.launcher.config import (
    ENV_ALLOW_INSECURE_HTTP,
    ENV_API_KEY,
    ENV_SERVER_URL,
    LauncherConfig,
)
from peerhost.launcher.runtime import (
    ChecksumMismatchError,
    RuntimeSetupError,
    ensure_java_runtime,
)
from peerhost.launcher.updater import (
    ClientUpdater,
    IntegrityError,
    UpdateError,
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
        help="Optional API key sent via X-API-Key (prefer PEERHOST_API_KEY env var).",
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
        help="Override target Java major version (allowed: 17, 21).",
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
    if resolved_dir not in sys.path:
        sys.path.insert(0, resolved_dir)
    saved_argv = sys.argv[:]
    sys.argv = [resolved_script]
    try:
        runpy.run_path(resolved_script, run_name="__main__")
    finally:
        sys.argv = saved_argv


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
    active_updater = ClientUpdater(config) if updater is None else updater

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
                    install_deps = (
                        install_requirements if deps_installer is None else deps_installer
                    )
                    try:
                        install_deps(Path(sys.executable), config.requirements_file)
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

    try:
        config = LauncherConfig.load(
            config_path=args.config,
            base_dir=args.base_dir,
            server_url=args.server_url,
            api_key=args.api_key,
            allow_insecure_http=args.allow_insecure_http,
            java_version=args.java_version,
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
