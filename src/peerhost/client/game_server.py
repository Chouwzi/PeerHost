"""Cross-platform Minecraft Java server lifecycle manager with allowlisted JVM arguments.

Security and reliability fixes over legacy ``client/services/game_server.py``:
- Launches from structured ``WorldSyncConfigResponse`` fields (``jvm_min_memory``,
  ``jvm_max_memory``, ``server_jar``) validated against strict regexes and
  :func:`resolve_within` — never executes arbitrary unvalidated ``start_command``.
- When ``allow_legacy_start_command=True`` is explicitly enabled, rejects shell
  metacharacters, restricts executable basename to ``{"java", "java.exe"}``, and
  validates every JVM argument against an explicit safe allowlist.
- Resolves ``java`` cross-platform via :func:`executable_name` without blocking the loop.
- Drains **both** ``stdout`` and ``stderr`` with :func:`drain_stream` to eliminate
  pipe buffer deadlocks, and cancels both drain tasks cleanly on stop.
- Always calls ``process_tracker.unregister("game_server")`` on both graceful stop
  and forced kill.
- Terminates process trees via :func:`terminate_process_tree` (zero ``shell=True``).
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import ipaddress
import logging
import os
import re
import shlex
import shutil
import stat
import sys
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

import anyio

from peerhost.shared.files import HASH_CHUNK_SIZE, is_valid_sha256, verify_sha256
from peerhost.shared.paths import (
    executable_name,
    has_symlink_component,
    resolve_within,
    sanitize_terminal_text,
    validate_console_command,
)
from peerhost.shared.paths import (
    validate_jvm_memory as shared_validate_jvm_memory,
)
from peerhost.shared.paths import (
    validate_server_jar as shared_validate_server_jar,
)
from peerhost.shared.process import (
    ProcessTracker,
    drain_stream,
    sanitized_subprocess_env,
    terminate_process_tree,
)
from peerhost.shared.protocol import WorldSyncConfigResponse

_default_logger = logging.getLogger(__name__)

_WIN_CREATE_NO_WINDOW = 0x08000000
_MAX_LEGACY_COMMAND_LENGTH = 4096
_MAX_LEGACY_COMMAND_TOKENS = 64
_MAX_GC_THREADS = 128
_JAVA_VERIFY_CACHE_MAX = 64
MAX_SERVER_PROPERTIES_BYTES = 256 * 1024  # 256 KiB
_SHELL_METACHAR_RE = re.compile(r"[;&|`$><(){}\x00-\x08\x0a-\x1f\x7f-\x9f]")
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_ALLOWED_JAVA_EXECUTABLES: frozenset[str] = frozenset({"java", "java.exe"})
_WORLD_SAVED_LOG_RE = re.compile(
    r"^(?:\[(?:\d{4}-\d{2}-\d{2}[T\s])?\d{2}:\d{2}:\d{2}(?:\.\d{1,3})?\]\s+)?"
    r"(?:\[[^\]]*(?:Server thread|main)/INFO\]|\[\d{2}:\d{2}:\d{2}\s+INFO\])"
    r"(?:\s+\[[^\]]+\])?:\s+"
    r"(?:(?:ThreadedAnvilChunkStorage|ChunkMap):\s+)?"
    r"(?:All dimensions are saved|Saved the game|Saved the world|System chat:\s+Saved the game)$"
)
_JAVA_VERIFY_CACHE: dict[tuple[str, int, int], bool] = {}
_JAVA_MAJOR_CACHE: dict[tuple[str, int, int], int | None] = {}
_JAVA_VERSION_OUTPUT_RE = re.compile(r'version "(\d+)(?:\.(\d+))?')
_ZGENERATIONAL_FLAG = "-XX:+ZGenerational"
_ZGENERATIONAL_REMOVED_JDK_MAJOR = 24

# Static allowlisted JVM flags (excludes -javaagent, -agentlib, -XX:OnError, -cp, etc.).
_ALLOWED_STATIC_JVM_FLAGS: frozenset[str] = frozenset(
    {
        "-XX:+UseG1GC",
        "-XX:+UseZGC",
        "-XX:+ZGenerational",
        "-XX:+ParallelRefProcEnabled",
        "-XX:+UnlockExperimentalVMOptions",
        "-XX:+DisableExplicitGC",
        "-XX:+AlwaysPreTouch",
        "-XX:+PerfDisableSharedMem",
        "-XX:+UseStringDeduplication",
        "-Dfile.encoding=UTF-8",
        "-Dterminal.jline=false",
        "-Dterminal.ansi=true",
        "-server",
    }
)

_ALLOWED_PARAM_JVM_FLAG_RES: tuple[re.Pattern[str], ...] = (
    re.compile(r"^-Xm[sx][1-9][0-9]{0,5}[MGmg]$"),
    re.compile(r"^-XX:MaxGCPauseMillis=[0-9]{1,5}$"),
    re.compile(r"^-XX:G1NewSizePercent=[0-9]{1,3}$"),
    re.compile(r"^-XX:G1MaxNewSizePercent=[0-9]{1,3}$"),
    re.compile(r"^-XX:G1HeapRegionSize=[1-9][0-9]{0,3}[MGmg]$"),
    re.compile(r"^-XX:G1ReservePercent=[0-9]{1,3}$"),
    re.compile(r"^-XX:G1HeapWastePercent=[0-9]{1,3}$"),
    re.compile(r"^-XX:G1MixedGCCountTarget=[0-9]{1,3}$"),
    re.compile(r"^-XX:InitiatingHeapOccupancyPercent=[0-9]{1,3}$"),
    re.compile(r"^-XX:G1MixedGCLiveThresholdPercent=[0-9]{1,3}$"),
    re.compile(r"^-XX:G1RSetUpdatingPauseTimePercent=[0-9]{1,3}$"),
    re.compile(r"^-XX:SurvivorRatio=[0-9]{1,3}$"),
    re.compile(r"^-XX:MaxTenuringThreshold=[0-9]{1,3}$"),
    re.compile(r"^-XX:ConcGCThreads=[1-9][0-9]{0,2}$"),
    re.compile(r"^-XX:ParallelGCThreads=[1-9][0-9]{0,2}$"),
)

_ALLOWED_SERVER_ARGS: frozenset[str] = frozenset({"nogui", "--nogui"})
_KEY_LOG_MARKERS: tuple[str, ...] = ("Done", "Stopping", "Saving", "Saved")


class CommandValidationError(ValueError):
    """Raised when a JVM memory value, server JAR path, or legacy command fails validation."""


def _memory_spec_to_megabytes(normalized_spec: str) -> int:
    amount = int(normalized_spec[:-1])
    return amount * 1024 if normalized_spec.endswith("G") else amount


def validate_memory_spec(spec: str, *, field_name: str = "memory") -> str:
    """Validate a JVM heap memory specification (e.g. ``'4G'``, ``'2048M'``)."""
    try:
        return shared_validate_jvm_memory(spec, field_name=field_name)
    except ValueError as exc:
        raise CommandValidationError(str(exc)) from exc


def validate_server_jar(world_dir: Path, server_jar: str) -> str:
    """Validate that ``server_jar`` resolves strictly inside ``world_dir`` as a ``.jar`` path.

    Delegates normalization and bare ``.jar`` / control-character / leading ``@`` or ``-``
    checks to :func:`peerhost.shared.paths.validate_server_jar`, and rejects symlinks
    beneath ``world_dir`` via :func:`resolve_within`.
    """
    try:
        normalized = shared_validate_server_jar(server_jar)
        resolve_within(world_dir, normalized, reject_symlinks=True)
    except ValueError as exc:
        raise CommandValidationError(f"Unsafe server_jar path {server_jar!r}: {exc}") from exc
    return normalized


def is_allowed_jvm_flag(flag: str) -> bool:
    """Return ``True`` if ``flag`` matches the strict allowlist of safe JVM flags."""
    if not isinstance(flag, str) or flag.startswith("@") or _CONTROL_CHAR_RE.search(flag):
        return False
    if flag in _ALLOWED_STATIC_JVM_FLAGS:
        return True
    for pattern in _ALLOWED_PARAM_JVM_FLAG_RES:
        if pattern.fullmatch(flag) is not None:
            if flag.startswith(("-XX:ConcGCThreads=", "-XX:ParallelGCThreads=")):
                threads = int(flag.split("=", 1)[1])
                return 1 <= threads <= _MAX_GC_THREADS
            return True
    return False


def _ensure_no_argfile_tokens(argv: list[str]) -> list[str]:
    """Defense-in-depth invariant ensuring no JVM or server argument triggers ``@argfile``."""
    for arg in argv[1:]:
        if arg.startswith("@"):
            raise CommandValidationError(f"Disallowed '@argfile' argument in command: {arg!r}.")
    return argv


def _parse_legacy_start_command(
    raw_command: str,
    world_dir: Path,
    java_executable: str,
    *,
    strip_zgenerational: bool = False,
) -> list[str]:
    if len(raw_command) > _MAX_LEGACY_COMMAND_LENGTH:
        raise CommandValidationError(
            f"Legacy start_command exceeds maximum length ({_MAX_LEGACY_COMMAND_LENGTH} chars)."
        )
    if _SHELL_METACHAR_RE.search(raw_command):
        raise CommandValidationError(
            "Legacy start_command contains disallowed shell metacharacters."
        )
    try:
        tokens = shlex.split(raw_command, posix=(sys.platform != "win32"))
    except ValueError as exc:
        raise CommandValidationError(f"Unable to parse legacy start_command: {exc}") from exc

    if sys.platform == "win32":
        tokens = [tok.strip('"') for tok in tokens]
    if not tokens:
        raise CommandValidationError("Legacy start_command must not be empty.")
    if len(tokens) > _MAX_LEGACY_COMMAND_TOKENS:
        raise CommandValidationError(
            f"Legacy start_command exceeds maximum token count ({_MAX_LEGACY_COMMAND_TOKENS})."
        )

    exe_name = Path(tokens[0]).name.casefold()
    if exe_name not in _ALLOWED_JAVA_EXECUTABLES:
        raise CommandValidationError(
            f"Legacy start_command executable {tokens[0]!r} is not allowed; expected java."
        )

    validated_args: list[str] = [java_executable]
    saw_jar = False
    saw_disable_argfiles = False
    last_xms: str | None = None
    last_xmx: str | None = None
    idx = 1
    while idx < len(tokens):
        tok = tokens[idx]
        if tok.startswith("@"):
            raise CommandValidationError(
                f"Disallowed '@argfile' token in legacy start_command: {tok!r}."
            )
        if tok == "--disable-@files" and not saw_jar:
            if not saw_disable_argfiles:
                validated_args.append(tok)
                saw_disable_argfiles = True
            idx += 1
            continue
        if tok == "-jar":
            if saw_jar:
                raise CommandValidationError("Duplicate '-jar' flag in legacy start_command.")
            if idx + 1 >= len(tokens):
                raise CommandValidationError("Missing JAR path after '-jar' in start_command.")
            jar_rel = validate_server_jar(world_dir, tokens[idx + 1])
            if not saw_disable_argfiles:
                validated_args.append("--disable-@files")
                saw_disable_argfiles = True
            validated_args.extend(["-jar", jar_rel])
            saw_jar = True
            idx += 2
            continue
        if not saw_jar:
            if not is_allowed_jvm_flag(tok):
                raise CommandValidationError(
                    f"Disallowed JVM flag in legacy start_command: {tok!r}."
                )
            if strip_zgenerational and tok == _ZGENERATIONAL_FLAG:
                idx += 1
                continue
            if tok.startswith("-Xms"):
                last_xms = tok[4:].upper()
            elif tok.startswith("-Xmx"):
                last_xmx = tok[4:].upper()
            validated_args.append(tok)
        else:
            if tok not in _ALLOWED_SERVER_ARGS:
                raise CommandValidationError(
                    f"Disallowed server argument in legacy start_command: {tok!r}."
                )
            validated_args.append(tok)
        idx += 1

    if not saw_jar:
        raise CommandValidationError("Legacy start_command must specify '-jar <server.jar>'.")
    if (
        last_xms is not None
        and last_xmx is not None
        and _memory_spec_to_megabytes(last_xms) > _memory_spec_to_megabytes(last_xmx)
    ):
        raise CommandValidationError(
            f"Legacy start_command -Xms{last_xms} must not exceed -Xmx{last_xmx}."
        )
    return _ensure_no_argfile_tokens(validated_args)


_WORLD_OVERRIDE_RE: re.Pattern[str] = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$", re.ASCII)
_WINDOWS_RESERVED_WORLD_NAMES: frozenset[str] = frozenset(
    {
        "con",
        "prn",
        "aux",
        "nul",
        *(f"com{i}" for i in range(1, 10)),
        *(f"lpt{i}" for i in range(1, 10)),
    }
)


def _validate_world_override(world_override: str) -> str:
    """Validate an allowlisted ``--world`` override name (e.g. standby dummy void world)."""
    if (
        not isinstance(world_override, str)
        or not world_override
        or _CONTROL_CHAR_RE.search(world_override)
        or world_override.endswith(".")
        or _WORLD_OVERRIDE_RE.fullmatch(world_override) is None
    ):
        raise CommandValidationError(f"Unsafe world_override value: {world_override!r}.")
    stem = world_override.split(".", 1)[0].casefold()
    if stem in _WINDOWS_RESERVED_WORLD_NAMES:
        raise CommandValidationError(f"Reserved world_override name: {world_override!r}.")
    return world_override


def _resolve_effective_java_major(
    config: WorldSyncConfigResponse,
    java_major_version: int | None,
) -> int | None:
    if java_major_version is not None:
        return java_major_version
    raw_cfg_ver = getattr(config, "java_version", None)
    if isinstance(raw_cfg_ver, int) and not isinstance(raw_cfg_ver, bool):
        return raw_cfg_ver
    if isinstance(raw_cfg_ver, str):
        cleaned = raw_cfg_ver.strip()
        if cleaned.isdigit():
            return int(cleaned)
    return None


def parse_java_major_version(output: str) -> int | None:
    """Parse the major Java version from ``java -version`` output (e.g. ``21``, ``25``, ``8``)."""
    if not isinstance(output, str) or not output:
        return None
    match = _JAVA_VERSION_OUTPUT_RE.search(output)
    if match is None:
        return None
    major = int(match.group(1))
    if major == 1 and match.group(2) is not None:
        return int(match.group(2))
    return major


def build_java_command(
    config: WorldSyncConfigResponse,
    world_dir: Path,
    java_executable: str,
    *,
    allow_legacy_start_command: bool = False,
    extra_jvm_flags: Sequence[str] = (),
    world_override: str | None = None,
    java_major_version: int | None = None,
) -> list[str]:
    """Build a safe ``argv`` list for starting the Minecraft Java server.

    By default, ignores ``config.start_command`` and constructs the command strictly
    from ``jvm_min_memory``, ``jvm_max_memory``, and ``server_jar``. Always emits
    ``--disable-@files`` before ``-jar`` and forbids ``@``-prefixed arguments so
    OpenJDK cannot expand ``@argfile`` option files. Only inspects
    ``config.start_command`` when ``allow_legacy_start_command=True`` (still enforcing
    shell-metacharacter rejection, ``java`` allowlist, flag allowlist, and
    :func:`resolve_within` on the JAR path).

    Strips deprecated ``-XX:+ZGenerational`` on JDK 24+ (removed by JEP 490; ZGC is
    generational by default on JDK 24+/25 LTS) while preserving ``-XX:+UseZGC``.

    When ``world_override`` is provided (used exclusively by ``hot_paper`` standby
    prewarm to boot the empty void world without locking the synced survival world),
    appends ``["--world", <validated_name>]`` after server arguments.
    """
    if not java_executable or _CONTROL_CHAR_RE.search(java_executable):
        raise CommandValidationError("Invalid java executable path.")

    effective_major = _resolve_effective_java_major(config, java_major_version)
    strip_zgen = (
        effective_major is not None and effective_major >= _ZGENERATIONAL_REMOVED_JDK_MAJOR
    )

    extra_server_args: list[str] = []
    if world_override is not None:
        extra_server_args = ["--world", _validate_world_override(world_override)]

    if allow_legacy_start_command and config.start_command and config.start_command.strip():
        argv = _parse_legacy_start_command(
            config.start_command.strip(),
            world_dir,
            java_executable,
            strip_zgenerational=strip_zgen,
        )
        return _ensure_no_argfile_tokens([*argv, *extra_server_args])

    min_mem = validate_memory_spec(config.jvm_min_memory, field_name="jvm_min_memory")
    max_mem = validate_memory_spec(config.jvm_max_memory, field_name="jvm_max_memory")
    if _memory_spec_to_megabytes(min_mem) > _memory_spec_to_megabytes(max_mem):
        raise CommandValidationError(
            f"jvm_min_memory ({min_mem}) must not exceed jvm_max_memory ({max_mem})."
        )
    jar_rel = validate_server_jar(world_dir, config.server_jar)

    safe_flags: list[str] = []
    for flag in extra_jvm_flags:
        if not is_allowed_jvm_flag(flag):
            raise CommandValidationError(f"Disallowed JVM flag: {flag!r}.")
        if strip_zgen and flag == _ZGENERATIONAL_FLAG:
            continue
        safe_flags.append(flag)

    return _ensure_no_argfile_tokens(
        [
            java_executable,
            f"-Xms{min_mem}",
            f"-Xmx{max_mem}",
            *safe_flags,
            "--disable-@files",
            "-jar",
            jar_rel,
            "nogui",
            *extra_server_args,
        ]
    )


def clear_java_verify_cache() -> None:
    """Clear the cached :func:`verify_java_executable` and major-version probe results."""
    _JAVA_VERIFY_CACHE.clear()
    _JAVA_MAJOR_CACHE.clear()


def _java_verify_cache_key(java_path: str) -> tuple[str, int, int] | None:
    """Return ``(resolved_path, mtime_ns, size)`` for caching ``java -version`` checks."""
    candidate = Path(java_path)
    if not candidate.is_absolute() and os.sep not in java_path and "/" not in java_path:
        located = shutil.which(java_path)
        if located is None:
            return None
        candidate = Path(located)
    try:
        resolved = candidate.resolve(strict=True)
        st = os.stat(resolved)
    except (OSError, RuntimeError):
        return None
    return (str(resolved), st.st_mtime_ns, st.st_size)


async def verify_java_executable(
    java_path: str,
    *,
    timeout: float = 10.0,
    use_cache: bool = True,
) -> bool:
    """Return ``True`` if ``java_path -version`` executes cleanly off-blocking.

    Caches non-timeout results keyed by ``(resolved_path, mtime_ns, size)`` so
    repeated failover restarts skip the 0.2–0.8s JVM probe overhead.
    """
    cache_key = _java_verify_cache_key(java_path) if use_cache else None
    if cache_key is not None and cache_key in _JAVA_VERIFY_CACHE:
        return _JAVA_VERIFY_CACHE[cache_key]

    kwargs: dict[str, Any] = {}
    if sys.platform == "win32":
        kwargs["creationflags"] = _WIN_CREATE_NO_WINDOW
    try:
        proc = await asyncio.create_subprocess_exec(
            java_path,
            "-version",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=sanitized_subprocess_env(strip_java_opts=True),
            **kwargs,
        )
    except OSError:
        return False

    try:
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except TimeoutError:
        if proc.pid:
            await anyio.to_thread.run_sync(terminate_process_tree, proc.pid)
        return False
    combined = (stderr or stdout or b"").decode("utf-8", errors="ignore")
    ok = proc.returncode == 0 or "version" in combined.lower()
    if cache_key is not None:
        if len(_JAVA_VERIFY_CACHE) >= _JAVA_VERIFY_CACHE_MAX:
            _JAVA_VERIFY_CACHE.clear()
            _JAVA_MAJOR_CACHE.clear()
        _JAVA_VERIFY_CACHE[cache_key] = ok
        _JAVA_MAJOR_CACHE[cache_key] = parse_java_major_version(combined) if ok else None
    return ok


def _path_is_within_dir(candidate: Path, root: Path) -> bool:
    """Return ``True`` if either the anchored or resolved ``candidate`` lies inside ``root``."""
    try:
        resolved_root = root.expanduser().resolve()
    except (OSError, RuntimeError):
        return False
    anchored = Path(os.path.abspath(candidate.expanduser()))
    if anchored == resolved_root or anchored.is_relative_to(resolved_root):
        return True
    try:
        resolved_cand = anchored.resolve()
    except (OSError, RuntimeError):
        return True  # Fail closed if resolution fails.
    return resolved_cand == resolved_root or resolved_cand.is_relative_to(resolved_root)


def _has_symlink_along(base: Path, *segments: str) -> bool:
    """Return ``True`` if ``base`` or any appended segment is a symlink."""
    try:
        if base.is_symlink():
            return True
        current = base
        for seg in segments:
            current = current / seg
            if current.is_symlink():
                return True
    except OSError:
        return True
    return False


async def detect_java_major_version(
    java_path: str,
    *,
    timeout: float = 10.0,
    use_cache: bool = True,
) -> int | None:
    """Probe and return the major Java version of ``java_path`` (or ``None`` if unknown)."""
    cache_key = _java_verify_cache_key(java_path) if use_cache else None
    if cache_key is not None and cache_key in _JAVA_MAJOR_CACHE:
        return _JAVA_MAJOR_CACHE[cache_key]

    kwargs: dict[str, Any] = {}
    if sys.platform == "win32":
        kwargs["creationflags"] = _WIN_CREATE_NO_WINDOW
    try:
        proc = await asyncio.create_subprocess_exec(
            java_path,
            "-version",
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            env=sanitized_subprocess_env(strip_java_opts=True),
            **kwargs,
        )
    except OSError:
        return None

    try:
        stdout, stderr = await asyncio.wait_for(proc.communicate(), timeout=timeout)
    except TimeoutError:
        if proc.pid:
            await anyio.to_thread.run_sync(terminate_process_tree, proc.pid)
        return None
    combined = (stderr or stdout or b"").decode("utf-8", errors="ignore")
    major = parse_java_major_version(combined)
    if cache_key is not None:
        if len(_JAVA_MAJOR_CACHE) >= _JAVA_VERIFY_CACHE_MAX:
            _JAVA_MAJOR_CACHE.clear()
        _JAVA_MAJOR_CACHE[cache_key] = major
    return major


async def resolve_java_executable(
    runtime_dir: Path,
    *,
    world_dir: Path | None = None,
    verify: bool = True,
    log: logging.Logger | None = None,
) -> str:
    """Resolve the Java runtime executable cross-platform.

    Priority:
    1. System ``java`` when ``<runtime_dir>/.use_system_java`` marker exists and works.
    2. Portable ``<runtime_dir>/java/bin/<java[.exe]>`` if present and executable.
    3. Fallback to system ``java`` on ``PATH``.

    Rejects symlinked ``.use_system_java`` markers or ``runtime_dir/java/bin/*`` entries,
    and refuses any executable resolving inside ``world_dir`` when provided.
    """
    active_log = log or _default_logger
    java_name = executable_name("java")
    anchored_runtime = Path(os.path.abspath(runtime_dir.expanduser()))
    marker = anchored_runtime / ".use_system_java"
    portable = anchored_runtime / "java" / "bin" / java_name

    system_java = shutil.which(java_name) or shutil.which("java")
    if system_java and world_dir is not None and _path_is_within_dir(Path(system_java), world_dir):
        active_log.warning(
            "[GameServer] Refusing system Java executable located inside world_dir: %s",
            system_java,
        )
        system_java = None

    marker_valid = False
    if _has_symlink_along(anchored_runtime, ".use_system_java"):
        active_log.warning(
            "[GameServer] Refusing symlinked .use_system_java marker under %s.",
            anchored_runtime,
        )
    else:
        try:
            marker_st = os.lstat(marker)
            marker_valid = stat.S_ISREG(marker_st.st_mode)
        except OSError:
            marker_valid = False

    if marker_valid and system_java:
        if not verify or await verify_java_executable(system_java):
            active_log.info("[GameServer] Using system Java: %s", system_java)
            return system_java
        active_log.warning(
            "[GameServer] .use_system_java exists but system Java verification failed."
        )

    if _has_symlink_along(anchored_runtime, "java", "bin", java_name):
        active_log.warning(
            "[GameServer] Refusing symlinked portable Java runtime path under %s.",
            anchored_runtime,
        )
    else:
        portable_regular = False
        try:
            portable_st = os.lstat(portable)
            portable_regular = stat.S_ISREG(portable_st.st_mode)
        except OSError:
            portable_regular = False
        if portable_regular:
            if world_dir is not None and _path_is_within_dir(portable, world_dir):
                active_log.warning(
                    "[GameServer] Refusing portable Java located inside world_dir: %s",
                    portable,
                )
            else:
                portable_str = str(portable.resolve())
                if not verify or await verify_java_executable(portable_str):
                    active_log.info("[GameServer] Using portable Java: %s", portable_str)
                    return portable_str
                active_log.warning(
                    "[GameServer] Portable Java verification failed: %s", portable_str
                )

    if system_java and (not verify or await verify_java_executable(system_java)):
        active_log.info("[GameServer] Falling back to system Java: %s", system_java)
        return system_java

    raise FileNotFoundError(
        f"No working Java executable found (checked {portable} and system PATH)."
    )


def verify_server_jar_sha256(
    world_dir: Path,
    jar_rel: str,
    expected_sha256: str,
) -> None:
    """Verify ``world_dir / jar_rel`` matches ``expected_sha256`` without following symlinks."""
    normalized_expected = expected_sha256.strip().lower()
    if not is_valid_sha256(normalized_expected):
        raise CommandValidationError("Configured server_jar_sha256 is not a valid SHA-256 digest.")
    try:
        jar_path = resolve_within(world_dir, jar_rel, reject_symlinks=True)
    except ValueError as exc:
        raise CommandValidationError(f"Unsafe server_jar path {jar_rel!r}: {exc}") from exc
    if has_symlink_component(world_dir, jar_rel):
        raise CommandValidationError(f"Refusing symlinked server_jar path: {jar_rel!r}.")

    nonblock_flag = getattr(os, "O_NONBLOCK", 0)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | nonblock_flag
    try:
        fd = os.open(jar_path, flags)
    except OSError as exc:
        raise CommandValidationError(
            f"Unable to open server_jar '{jar_rel}' for SHA-256 verification: {exc}"
        ) from exc

    transferred = False
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise CommandValidationError(f"Refusing non-regular server_jar: {jar_rel!r}.")
        if nonblock_flag and hasattr(os, "set_blocking"):
            os.set_blocking(fd, True)
        handle = os.fdopen(fd, "rb")
        transferred = True
    finally:
        if not transferred:
            with contextlib.suppress(OSError):
                os.close(fd)

    hasher = hashlib.sha256()
    try:
        with handle:
            while True:
                chunk = handle.read(HASH_CHUNK_SIZE)
                if not chunk:
                    break
                hasher.update(chunk)
    except OSError as exc:
        raise CommandValidationError(
            f"Failed reading server_jar '{jar_rel}' for SHA-256 verification: {exc}"
        ) from exc

    actual_sha256 = hasher.hexdigest()
    if not verify_sha256(actual_sha256, normalized_expected):
        raise CommandValidationError(
            f"Refusing to start Minecraft server: SHA-256 mismatch for '{jar_rel}' "
            f"(expected {normalized_expected}, got {actual_sha256})."
        )


def _extract_jar_from_argv(cmd_args: Sequence[str]) -> str | None:
    """Return the JAR argument immediately following ``'-jar'`` in ``cmd_args``."""
    for idx, arg in enumerate(cmd_args):
        if arg == "-jar" and idx + 1 < len(cmd_args):
            return cmd_args[idx + 1]
    return None


async def _wait_saved_or_exit(
    world_saved: asyncio.Event,
    proc: asyncio.subprocess.Process,
    *,
    timeout: float,
) -> str:
    """Race ``world_saved.wait()`` against ``proc.wait()`` cleanly without leaking tasks.

    Returns ``"saved"``, ``"exited"``, or ``"timeout"``.
    """
    saved_task = asyncio.create_task(world_saved.wait())
    exit_task = asyncio.create_task(proc.wait())
    try:
        done, pending = await asyncio.wait(
            {saved_task, exit_task},
            timeout=timeout,
            return_when=asyncio.FIRST_COMPLETED,
        )
        for task in pending:
            task.cancel()
        if pending:
            await asyncio.gather(*pending, return_exceptions=True)
        if saved_task in done:
            return "saved"
        if exit_task in done:
            return "exited"
        return "timeout"
    except BaseException:
        for task in (saved_task, exit_task):
            if not task.done():
                task.cancel()
        await asyncio.gather(saved_task, exit_task, return_exceptions=True)
        raise


_JAVA_PROPS_WS: frozenset[str] = frozenset({" ", "\t", "\f"})
_JAVA_PROPS_DELIMS: frozenset[str] = frozenset({"=", ":", " ", "\t", "\f"})
_HEX_DIGITS: frozenset[str] = frozenset("0123456789abcdefABCDEF")


def _split_physical_lines(text: str) -> list[str]:
    """Split lines strictly on ``\\r\\n``, ``\\n``, or ``\\r`` (preserving ``\\f`` as data)."""
    lines: list[str] = []
    start = 0
    idx = 0
    length = len(text)
    while idx < length:
        ch = text[idx]
        if ch == "\n":
            lines.append(text[start:idx])
            idx += 1
            start = idx
        elif ch == "\r":
            lines.append(text[start:idx])
            if idx + 1 < length and text[idx + 1] == "\n":
                idx += 2
            else:
                idx += 1
            start = idx
        else:
            idx += 1
    if start < length:
        lines.append(text[start:])
    return lines


def _lstrip_java_ws(text: str) -> str:
    idx = 0
    length = len(text)
    while idx < length and text[idx] in _JAVA_PROPS_WS:
        idx += 1
    return text[idx:]


def _has_odd_trailing_backslashes(text: str) -> bool:
    count = 0
    idx = len(text) - 1
    while idx >= 0 and text[idx] == "\\":
        count += 1
        idx -= 1
    return (count % 2) == 1


def _unescape_java_properties_segment(raw: str) -> str:
    """Decode Java ``Properties.loadConvert`` escapes (including strict ``\\uXXXX``)."""
    out: list[str] = []
    idx = 0
    length = len(raw)
    while idx < length:
        ch = raw[idx]
        if ch != "\\":
            out.append(ch)
            idx += 1
            continue
        idx += 1
        if idx >= length:
            break
        esc = raw[idx]
        idx += 1
        if esc == "t":
            out.append("\t")
        elif esc == "r":
            out.append("\r")
        elif esc == "n":
            out.append("\n")
        elif esc == "f":
            out.append("\f")
        elif esc == "u":
            hex_part = raw[idx : idx + 4]
            if len(hex_part) != 4 or any(c not in _HEX_DIGITS for c in hex_part):
                raise ValueError("Malformed \\uXXXX escape in Java .properties file.")
            out.append(chr(int(hex_part, 16)))
            idx += 4
        else:
            out.append(esc)
    return "".join(out)


def parse_java_properties_text(raw_text: str) -> dict[str, str]:
    """Parse Java ``java.util.Properties.load()`` syntax with exact case-sensitive keys."""
    props: dict[str, str] = {}
    logical_lines: list[str] = []
    current_parts: list[str] = []
    continuing = False

    for phys in _split_physical_lines(raw_text):
        stripped = _lstrip_java_ws(phys)
        if not continuing:
            if not stripped or stripped[0] in ("#", "!"):
                continue
            segment = stripped
        else:
            segment = stripped

        if _has_odd_trailing_backslashes(segment):
            current_parts.append(segment[:-1])
            continuing = True
        else:
            current_parts.append(segment)
            logical_lines.append("".join(current_parts))
            current_parts.clear()
            continuing = False

    if continuing and current_parts:
        logical_lines.append("".join(current_parts))

    for line in logical_lines:
        if not line:
            continue
        pos = 0
        length = len(line)
        preceding_bs = False
        while pos < length:
            ch = line[pos]
            if preceding_bs:
                preceding_bs = False
                pos += 1
                continue
            if ch == "\\":
                preceding_bs = True
                pos += 1
                continue
            if ch in _JAVA_PROPS_DELIMS:
                break
            pos += 1

        raw_key = line[:pos]
        while pos < length and line[pos] in _JAVA_PROPS_WS:
            pos += 1
        if pos < length and line[pos] in ("=", ":"):
            pos += 1
            while pos < length and line[pos] in _JAVA_PROPS_WS:
                pos += 1
        raw_val = line[pos:]

        key = _unescape_java_properties_segment(raw_key)
        val = _unescape_java_properties_segment(raw_val)
        props[key] = val

    return props


def parse_java_properties_file(
    path: Path,
    *,
    max_bytes: int = MAX_SERVER_PROPERTIES_BYTES,
) -> dict[str, str]:
    """Safely open and parse a Java ``.properties`` file with ``O_NOFOLLOW | O_NONBLOCK``.

    Enforces regular-file (`S_ISREG`) and strict size (`<= max_bytes`, default 256 KiB)
    bounds and preserves exact case-sensitive keys matching ``java.util.Properties.load()``.
    """
    if isinstance(max_bytes, bool) or not isinstance(max_bytes, int) or max_bytes <= 0:
        raise ValueError("max_bytes must be a positive integer.")
    if path.is_symlink():
        raise OSError(f"Refusing symlinked .properties file: {path}")

    nonblock_flag = getattr(os, "O_NONBLOCK", 0)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | nonblock_flag
    fd = os.open(path, flags)
    transferred = False
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(f"Refusing non-regular .properties file: {path}")
        if st.st_size > max_bytes:
            raise ValueError(
                f".properties file exceeds maximum allowed size ({st.st_size} > {max_bytes} bytes)."
            )
        if nonblock_flag and hasattr(os, "set_blocking"):
            os.set_blocking(fd, True)
        handle = os.fdopen(fd, "rb")
        transferred = True
    finally:
        if not transferred:
            with contextlib.suppress(OSError):
                os.close(fd)

    with handle:
        raw_bytes = handle.read(max_bytes + 1)
    if len(raw_bytes) > max_bytes:
        raise ValueError(f".properties file exceeds maximum allowed size ({max_bytes} bytes).")

    try:
        raw_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError:
        raw_text = raw_bytes.decode("latin-1")
    return parse_java_properties_text(raw_text)


def _is_loopback_bind_host(raw_ip: str) -> bool:
    """Return ``True`` when ``server-ip`` restricts Minecraft to loopback interfaces."""
    if not raw_ip or raw_ip != raw_ip.strip():
        return False
    cleaned = raw_ip.lower()
    if cleaned == "localhost":
        return True
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    try:
        return ipaddress.ip_address(cleaned).is_loopback
    except ValueError:
        return False


def validate_server_properties_for_proxy(
    world_dir: Path,
    *,
    proxy_enabled: bool,
    allow_non_loopback: bool = False,
) -> None:
    """Fail closed when ``proxy_enabled=True`` runs ``online-mode=false`` without loopback bind.

    When Gate/Velocity proxy forwarding is active, the backend Minecraft server runs
    with ``online-mode=false``. Leaving ``server-ip`` empty (``0.0.0.0``) or bound to
    a LAN/WAN interface lets any attacker bypass the proxy and join with any OP UUID
    (NV-03). Uses Java ``Properties.load()``-compliant case-sensitive parsing and treats
    any ``online-mode`` value other than ``"true"`` as offline mode.
    """
    if not proxy_enabled or allow_non_loopback:
        return
    props_path = world_dir / "server.properties"
    if props_path.is_symlink():
        raise CommandValidationError(
            "Refusing symlinked server.properties inside world_dir."
        )
    try:
        props = parse_java_properties_file(props_path)
    except FileNotFoundError:
        return
    except (OSError, ValueError) as exc:
        raise CommandValidationError(
            f"Unable to safely parse server.properties: {exc}"
        ) from exc

    online_mode_raw = props.get("online-mode", "true")
    online_mode = online_mode_raw.lower()
    server_ip = props.get("server-ip", "")

    if online_mode != "true" and not _is_loopback_bind_host(server_ip):
        raise CommandValidationError(
            "Refusing to start Minecraft backend with non-online-mode "
            f"(online-mode={online_mode_raw!r}) and non-loopback "
            f"server-ip={server_ip!r} while proxy_enabled=True (NV-03). Set "
            "server-ip=127.0.0.1 in server.properties (or explicitly set "
            "allow_non_loopback_proxy_backend=True to override)."
        )


class GameServerManager:
    """Manages the local Minecraft server subprocess lifecycle cleanly across platforms."""

    def __init__(
        self,
        world_dir: Path,
        *,
        runtime_dir: Path | None = None,
        process_tracker: ProcessTracker | None = None,
        allow_legacy_start_command: bool = False,
        allow_non_loopback_proxy_backend: bool = False,
        server_jar_sha256: str | None = None,
        on_log_line: Callable[[str, bool], None] | None = None,
        on_stdout_line: Callable[[str], None] | None = None,
        on_ready: Callable[[], None] | None = None,
        logger: logging.Logger | None = None,
    ) -> None:
        self._world_dir = world_dir.resolve()
        self._runtime_dir = (
            runtime_dir.resolve() if runtime_dir is not None else self._world_dir.parent / "runtime"
        )
        self._process_tracker = process_tracker
        self._allow_legacy_start_command = allow_legacy_start_command
        self._allow_non_loopback_proxy_backend = bool(allow_non_loopback_proxy_backend)
        if server_jar_sha256 is None:
            self._server_jar_sha256: str | None = None
        else:
            cleaned_pin = server_jar_sha256.strip().lower()
            if not cleaned_pin:
                self._server_jar_sha256 = None
            elif not is_valid_sha256(cleaned_pin):
                raise ValueError(
                    "server_jar_sha256 must be a 64-character hexadecimal SHA-256 digest."
                )
            else:
                self._server_jar_sha256 = cleaned_pin
        self._on_log_line = on_log_line
        self._on_stdout_line = on_stdout_line
        self._on_ready = on_ready
        self._log = logger or _default_logger

        self._process: asyncio.subprocess.Process | None = None
        self._stdout_task: asyncio.Task[None] | None = None
        self._stderr_task: asyncio.Task[None] | None = None
        self._last_config: WorldSyncConfigResponse | None = None

        self.server_ready = asyncio.Event()
        self.world_saved = asyncio.Event()

    @property
    def world_dir(self) -> Path:
        """Resolved Minecraft working directory."""
        return self._world_dir

    @property
    def pid(self) -> int | None:
        """Current server PID if running or recently started."""
        return self._process.pid if self._process is not None else None

    @property
    def last_config(self) -> WorldSyncConfigResponse | None:
        """Last :class:`WorldSyncConfigResponse` used to launch the server."""
        return self._last_config

    def is_running(self) -> bool:
        """Return ``True`` if the managed Java process is currently alive."""
        return self._process is not None and self._process.returncode is None

    async def start(
        self,
        config: WorldSyncConfigResponse,
        *,
        java_executable: str | None = None,
        extra_jvm_flags: Sequence[str] = (),
        extra_env: Mapping[str, str] | None = None,
        world_override: str | None = None,
    ) -> bool:
        """Launch the Minecraft server using validated structured (or opt-in legacy) args."""
        if self.is_running():
            self._log.warning("[GameServer] Server is already running.")
            return True

        await anyio.to_thread.run_sync(
            lambda: validate_server_properties_for_proxy(
                self._world_dir,
                proxy_enabled=config.proxy_enabled,
                allow_non_loopback=self._allow_non_loopback_proxy_backend,
            )
        )

        java_exe = (
            java_executable
            if java_executable is not None
            else await resolve_java_executable(
                self._runtime_dir,
                world_dir=self._world_dir,
                log=self._log,
            )
        )
        has_zgen = _ZGENERATIONAL_FLAG in extra_jvm_flags or (
            self._allow_legacy_start_command
            and config.start_command is not None
            and _ZGENERATIONAL_FLAG in config.start_command
        )
        detected_major: int | None = None
        if has_zgen:
            cfg_major = _resolve_effective_java_major(config, None)
            if cfg_major is None or cfg_major < _ZGENERATIONAL_REMOVED_JDK_MAJOR:
                detected_major = await detect_java_major_version(java_exe)
            effective_major = _resolve_effective_java_major(config, detected_major)
            if effective_major is not None and effective_major >= _ZGENERATIONAL_REMOVED_JDK_MAJOR:
                self._log.warning(
                    "[GameServer] Stripping deprecated %s on Java %d (ZGC is generational by "
                    "default per JEP 490).",
                    _ZGENERATIONAL_FLAG,
                    effective_major,
                )
        cmd_args = build_java_command(
            config,
            self._world_dir,
            java_exe,
            allow_legacy_start_command=self._allow_legacy_start_command,
            extra_jvm_flags=extra_jvm_flags,
            world_override=world_override,
            java_major_version=detected_major,
        )
        if self._server_jar_sha256 is not None:
            jar_rel = _extract_jar_from_argv(cmd_args)
            if jar_rel is None:
                raise CommandValidationError("Unable to identify server JAR for SHA-256 pinning.")
            await anyio.to_thread.run_sync(
                verify_server_jar_sha256,
                self._world_dir,
                jar_rel,
                self._server_jar_sha256,
            )
        self._last_config = config

        kwargs: dict[str, Any] = {}
        if sys.platform == "win32":
            kwargs["creationflags"] = _WIN_CREATE_NO_WINDOW

        await anyio.to_thread.run_sync(lambda: self._world_dir.mkdir(parents=True, exist_ok=True))
        self._log.debug("[GameServer] Launching: %s", cmd_args)
        proc = await asyncio.create_subprocess_exec(
            *cmd_args,
            cwd=str(self._world_dir),
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
            stdin=asyncio.subprocess.PIPE,
            env=sanitized_subprocess_env(strip_java_opts=True, extra=extra_env),
            **kwargs,
        )
        self._process = proc
        self.server_ready.clear()
        self.world_saved.clear()

        if self._process_tracker is not None and proc.pid:
            self._process_tracker.register("game_server", proc.pid, executable_name("java"))

        self._stdout_task = asyncio.create_task(
            drain_stream(proc.stdout, self._handle_stdout_line),
            name="peerhost-game-server-stdout",
        )
        self._stderr_task = asyncio.create_task(
            drain_stream(proc.stderr, self._handle_stderr_line),
            name="peerhost-game-server-stderr",
        )
        self._log.info("[GameServer] Started Minecraft server (PID: %s).", proc.pid)
        return True

    async def send_command(self, command: str) -> bool:
        """Send a validated single-line console command to the running server's ``stdin``."""
        cleaned = validate_console_command(command)
        if not self.is_running() or self._process is None or self._process.stdin is None:
            return False
        try:
            self._process.stdin.write((cleaned + "\n").encode("utf-8"))
            await self._process.stdin.drain()
            return True
        except (BrokenPipeError, ConnectionResetError, OSError) as exc:
            self._log.warning("[GameServer] Failed sending command: %s", exc)
            return False

    async def save_off(self) -> bool:
        """Disable automatic periodic Minecraft world chunk saves via ``stdin``."""
        return await self.send_command("save-off")

    async def save_on(self) -> bool:
        """Re-enable automatic periodic Minecraft world chunk saves via ``stdin``."""
        return await self.send_command("save-on")

    async def flush_save_via_stdin(self, timeout: float = 30.0) -> bool:
        """Issue ``save-all flush`` over ``stdin`` and await anchored save confirmation.

        Races :attr:`world_saved` against process exit so a dying server never stalls
        for the full ``timeout``.
        """
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or timeout <= 0:
            raise ValueError("timeout must be a positive number.")
        proc = self._process
        if not self.is_running() or proc is None:
            return False
        self.world_saved.clear()
        if not await self.send_command("save-all flush"):
            return False
        outcome = await _wait_saved_or_exit(self.world_saved, proc, timeout=float(timeout))
        return outcome == "saved"

    async def stop(self, *, save_timeout: float = 15.0, exit_timeout: float = 15.0) -> None:
        """Gracefully stop the Minecraft server, falling back to tree kill on timeout.

        Races world-save confirmation against process exit so fast-exiting servers do
        not stall for ``save_timeout``. Always cancels both ``stdout`` and ``stderr``
        drain tasks and always unregisters ``"game_server"`` from :class:`ProcessTracker`.
        """
        proc = self._process
        if proc is None:
            return

        self._log.info("[GameServer] Stopping Minecraft server (PID: %s)...", proc.pid)
        try:
            if proc.returncode is None:
                self.world_saved.clear()
                if proc.stdin is not None:
                    with contextlib.suppress(BrokenPipeError, ConnectionResetError, OSError):
                        proc.stdin.write(b"stop\n")
                        await proc.stdin.drain()

                if self.server_ready.is_set() and proc.returncode is None:
                    outcome = await _wait_saved_or_exit(
                        self.world_saved,
                        proc,
                        timeout=save_timeout,
                    )
                    if outcome == "saved":
                        self._log.info("[GameServer] World save confirmation received.")
                    elif outcome == "exited":
                        self._log.info("[GameServer] Server exited before save log confirmation.")
                    else:
                        self._log.warning(
                            "[GameServer] Timed out waiting for world save confirmation; "
                            "waiting for process exit."
                        )

                if proc.returncode is None:
                    try:
                        await asyncio.wait_for(proc.wait(), timeout=exit_timeout)
                        self._log.info("[GameServer] Server stopped gracefully.")
                    except TimeoutError:
                        self._log.warning(
                            "[GameServer] Graceful shutdown timed out; terminating tree."
                        )
                        await anyio.to_thread.run_sync(self.force_kill_sync)
                else:
                    self._log.info("[GameServer] Server stopped gracefully.")
        except OSError as exc:
            self._log.error("[GameServer] Shutdown error: %s", exc)
            await anyio.to_thread.run_sync(self.force_kill_sync)
        finally:
            await self._cancel_drains()
            if self._process_tracker is not None:
                self._process_tracker.unregister("game_server")
            self._process = None

    def force_kill_sync(self, *, timeout: float = 5.0) -> None:
        """Synchronously terminate the server process tree without ``shell=True``."""
        proc = self._process
        try:
            if proc is not None and proc.pid and proc.returncode is None:
                terminate_process_tree(proc.pid, timeout=timeout)
                self._log.warning(
                    "[GameServer] Force-killed server process tree (PID: %s).",
                    proc.pid,
                )
        finally:
            if self._process_tracker is not None:
                self._process_tracker.unregister("game_server")
            self._process = None

    async def _cancel_drains(self) -> None:
        tasks = [t for t in (self._stdout_task, self._stderr_task) if t is not None]
        self._stdout_task = None
        self._stderr_task = None
        for task in tasks:
            if not task.done():
                task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)

    def _handle_stdout_line(self, line: str) -> None:
        stripped = line.strip()
        if not stripped:
            return
        clean_line = sanitize_terminal_text(stripped, allow_newlines=False).strip()
        if not clean_line:
            return
        if any(marker in clean_line for marker in _KEY_LOG_MARKERS):
            self._log.info("[Minecraft] %s", clean_line)
        else:
            self._log.debug("[Minecraft] %s", clean_line)

        if self._on_log_line is not None:
            self._on_log_line(clean_line, False)

        if self._on_stdout_line is not None:
            try:
                self._on_stdout_line(clean_line)
            except Exception as exc:  # pragma: no cover - isolate callback errors
                self._log.debug("[GameServer] on_stdout_line callback error: %s", exc)

        if (
            "Done" in clean_line
            and "For help, type" in clean_line
            and not self.server_ready.is_set()
        ):
            self.server_ready.set()
            self._log.info("[GameServer] Minecraft server is ready for connections.")
            if self._on_ready is not None:
                self._on_ready()

        if _WORLD_SAVED_LOG_RE.match(clean_line) is not None:
            self.world_saved.set()

    def _handle_stderr_line(self, line: str) -> None:
        stripped = line.strip()
        if not stripped:
            return
        clean_line = sanitize_terminal_text(stripped, allow_newlines=False).strip()
        if not clean_line:
            return
        self._log.warning("[Minecraft:stderr] %s", clean_line)
        if self._on_log_line is not None:
            self._on_log_line(clean_line, True)


__all__ = [
    "MAX_SERVER_PROPERTIES_BYTES",
    "CommandValidationError",
    "GameServerManager",
    "build_java_command",
    "clear_java_verify_cache",
    "detect_java_major_version",
    "is_allowed_jvm_flag",
    "parse_java_major_version",
    "parse_java_properties_file",
    "parse_java_properties_text",
    "resolve_java_executable",
    "validate_memory_spec",
    "validate_server_jar",
    "validate_server_properties_for_proxy",
    "verify_java_executable",
    "verify_server_jar_sha256",
]
