"""Hardened standalone PeerHost launcher served by ``GET /launcher/source``.

When ``peerhost.launcher.main`` is already importable in the active Python
environment, :func:`main` delegates directly to it. Otherwise this script runs
a self-contained implementation using only the Python standard library plus
``requests`` (never installed at import time; :func:`ensure_requests` executes
only inside :func:`main`).
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import hmac
import importlib.util
import json
import logging
import os
import platform
import re
import runpy
import shutil
import stat

# subprocess is invoked strictly with list arguments and shell=False.
import subprocess  # nosec B404
import sys
import tarfile
import tempfile
import time
import urllib.parse
import zipfile
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

ALLOWED_JAVA_VERSIONS: frozenset[str] = frozenset({"17", "21"})
LOCALHOST_HOSTS: frozenset[str] = frozenset({"localhost", "127.0.0.1", "::1"})
HASH_CHUNK_SIZE: int = 65536  # 64 KiB
DEFAULT_MAX_JDK_BYTES: int = 1024 * 1024 * 1024  # 1 GiB
DEFAULT_MAX_ARCHIVE_FILES: int = 10_000
DEFAULT_MAX_DOWNLOAD_BYTES: int = 512 * 1024 * 1024  # 512 MiB
DEFAULT_REQUEST_TIMEOUT: float = 30.0
DEFAULT_CONNECT_TIMEOUT: float = 10.0
DEFAULT_TRANSFER_TIMEOUT: float = 300.0
DEFAULT_MAX_RETRIES: int = 3

API_KEY_HEADER: str = "X-API-Key"
MANIFEST_SIGNATURE_HEADER: str = "X-Manifest-Signature"
ADOPTIUM_ASSETS_URL_TEMPLATE: str = "https://api.adoptium.net/v3/assets/latest/{version}/hotspot"

_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")
_JAVA_VERSION_DIGITS_RE = re.compile(r"^\d{1,3}$")
_JAVA_VERSION_OUTPUT_RE = re.compile(r'version "(\d+)')
_POSIX_TYPE_MASK = 0o170000
_POSIX_SYMLINK_TYPE = 0o120000
_ALLOWED_POSIX_TYPES = frozenset({0, stat.S_IFREG, stat.S_IFDIR})
_TRUTHY = frozenset({"1", "true", "yes", "on"})
_FALSY = frozenset({"0", "false", "no", "off"})

_OS_MAP: dict[str, str] = {
    "win32": "windows",
    "windows": "windows",
    "linux": "linux",
    "darwin": "mac",
    "mac": "mac",
    "macos": "mac",
}
_ARCH_MAP: dict[str, str] = {
    "x86_64": "x64",
    "amd64": "x64",
    "x64": "x64",
    "aarch64": "aarch64",
    "arm64": "aarch64",
}

ManifestVerifier = Callable[[bytes, str | None], bool]


class PathTraversalError(ValueError):
    """Raised when a relative path or archive entry escapes its anchor directory."""


class IntegrityError(RuntimeError):
    """Raised when a downloaded payload fails SHA-256 or signature verification."""


class LauncherError(RuntimeError):
    """Raised on unrecoverable standalone launcher failures."""


@dataclass(frozen=True, slots=True)
class StandaloneConfig:
    """Validated runtime settings for standalone launcher execution."""

    server_url: str
    base_dir: Path
    api_key: str = ""
    allow_insecure_http: bool = False
    java_version: str | None = None
    request_timeout: float = DEFAULT_REQUEST_TIMEOUT
    connect_timeout: float = DEFAULT_CONNECT_TIMEOUT
    transfer_timeout: float = DEFAULT_TRANSFER_TIMEOUT
    max_retries: int = DEFAULT_MAX_RETRIES

    @property
    def runtime_dir(self) -> Path:
        return self.base_dir / "runtime"

    @property
    def client_dir(self) -> Path:
        return self.base_dir / "client"

    @property
    def client_script(self) -> Path:
        return self.client_dir / "client.py"

    @property
    def requirements_file(self) -> Path:
        return self.client_dir / "requirements.txt"

    @property
    def transfer_timeout_tuple(self) -> tuple[float, float]:
        return (self.connect_timeout, self.transfer_timeout)

    def auth_headers(self) -> dict[str, str]:
        return {API_KEY_HEADER: self.api_key} if self.api_key else {}


def _unlink_quietly(path: Path) -> None:
    with contextlib.suppress(OSError):
        path.unlink(missing_ok=True)


def _rmtree_quietly(path: Path) -> None:
    with contextlib.suppress(OSError):
        if path.exists():
            shutil.rmtree(path)


def _parse_bool(value: Any, *, name: str) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in _TRUTHY:
            return True
        if lowered in _FALSY:
            return False
    raise ValueError(f"Invalid boolean value for {name}: {value!r}.")


def validate_server_url(url: str, *, allow_insecure_http: bool = False) -> str:
    """Validate and normalize ``server_url`` (HTTPS required except localhost)."""
    if not isinstance(url, str):
        raise ValueError("server_url must be a string.")
    cleaned = url.strip().rstrip("/")
    if not cleaned:
        raise ValueError(
            "server_url is required. Set PEERHOST_SERVER_URL, configure launcher.json, "
            "or pass --server-url."
        )
    if any(ch in cleaned for ch in ("\x00", "\r", "\n", " ", "\t")):
        raise ValueError("server_url must not contain whitespace or control characters.")

    parsed = urllib.parse.urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in ("https", "http"):
        raise ValueError(f"server_url must use https:// (got {parsed.scheme!r}).")
    if not parsed.hostname:
        raise ValueError(f"server_url is missing a hostname: {url!r}.")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("server_url must not include embedded credentials.")
    if parsed.query or parsed.fragment:
        raise ValueError("server_url must not include a query string or fragment.")
    if (
        scheme == "http"
        and not allow_insecure_http
        and parsed.hostname.lower() not in LOCALHOST_HOSTS
    ):
        raise ValueError(
            f"Refusing insecure http:// server_url {cleaned!r}. Use https://, localhost, "
            "or explicitly enable allow_insecure_http."
        )
    _ = parsed.port
    return cleaned


def validate_java_version(
    value: str | int,
    *,
    allowed: frozenset[str] = ALLOWED_JAVA_VERSIONS,
) -> str:
    """Validate a Java major version strictly against ``allowed`` (prevents URL injection)."""
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        raise ValueError(f"Unsupported Java version: {value!r}.")
    normalized = str(value).strip()
    if _JAVA_VERSION_DIGITS_RE.fullmatch(normalized) is None or normalized not in allowed:
        raise ValueError(
            f"Unsupported Java version {value!r}; allowed: {', '.join(sorted(allowed))}."
        )
    return normalized


def normalize_rel_path(relative_path: str) -> str:
    """Normalize a relative POSIX path while rejecting traversal primitives."""
    if not isinstance(relative_path, str):
        raise PathTraversalError("Relative path must be a string.")
    if not relative_path or not relative_path.strip():
        raise PathTraversalError("Relative path must not be empty.")
    if "\x00" in relative_path:
        raise PathTraversalError("Relative path must not contain null bytes.")
    if relative_path.startswith(("/", "\\")):
        raise PathTraversalError("Relative path must not be absolute.")
    if _WINDOWS_DRIVE_RE.match(relative_path):
        raise PathTraversalError("Relative path must not contain a Windows drive prefix.")

    parts: list[str] = []
    for segment in relative_path.replace("\\", "/").split("/"):
        if segment in ("", "."):
            continue
        if segment == "..":
            raise PathTraversalError("Relative path must not contain '..' segments.")
        parts.append(segment)
    if not parts:
        raise PathTraversalError("Relative path must not resolve to base directory.")
    return "/".join(parts)


def resolve_within(base: Path, relative_path: str) -> Path:
    """Resolve ``relative_path`` strictly inside ``base`` using ``Path.is_relative_to``."""
    normalized = normalize_rel_path(relative_path)
    try:
        resolved_base = base.resolve()
        resolved_target = resolved_base.joinpath(*normalized.split("/")).resolve()
    except (OSError, RuntimeError) as exc:
        raise PathTraversalError(f"Cannot safely resolve path: {relative_path!r}") from exc

    if resolved_target == resolved_base or not resolved_target.is_relative_to(resolved_base):
        raise PathTraversalError(f"Path escapes base directory: {relative_path!r}")
    return resolved_target


def sha256_file(path: Path, chunk_size: int = HASH_CHUNK_SIZE) -> str:
    """Stream-compute the lowercase SHA-256 hex digest of ``path``."""
    hasher = hashlib.sha256()
    with path.open("rb") as handle:
        while chunk := handle.read(chunk_size):
            hasher.update(chunk)
    return hasher.hexdigest()


def verify_sha256(actual: str, expected: str) -> bool:
    """Constant-time comparison of two 64-character hexadecimal SHA-256 digests."""
    if not isinstance(actual, str) or not isinstance(expected, str):
        return False
    actual_norm = actual.lower()
    expected_norm = expected.lower()
    if (
        _SHA256_HEX_RE.fullmatch(actual_norm) is None
        or _SHA256_HEX_RE.fullmatch(expected_norm) is None
    ):
        return False
    return hmac.compare_digest(actual_norm, expected_norm)


def atomic_write_bytes(path: Path, data: bytes) -> None:
    """Write ``data`` atomically via a unique sibling temp file and ``os.replace``."""
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=path.parent,
            prefix=f".{path.name}.",
            suffix=".tmp",
            delete=False,
        ) as handle:
            tmp_path = Path(handle.name)
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
        tmp_path = None
    finally:
        if tmp_path is not None:
            _unlink_quietly(tmp_path)


def safe_extract_zip(
    zip_path: Path,
    dest_dir: Path,
    *,
    max_total_bytes: int = DEFAULT_MAX_JDK_BYTES,
    max_files: int = DEFAULT_MAX_ARCHIVE_FILES,
) -> list[Path]:
    """Safely extract a ZIP archive with zip-slip, symlink, and zip-bomb checks."""
    dest_dir.mkdir(parents=True, exist_ok=True)
    extracted: list[Path] = []
    file_count = 0
    total_bytes = 0

    with zipfile.ZipFile(zip_path, "r") as archive:
        for info in archive.infolist():
            unix_attr = info.external_attr >> 16
            unix_type = unix_attr & _POSIX_TYPE_MASK
            if unix_type == _POSIX_SYMLINK_TYPE:
                raise PathTraversalError(f"ZIP contains disallowed symlink: {info.filename!r}")
            if unix_type not in _ALLOWED_POSIX_TYPES:
                raise PathTraversalError(f"ZIP contains disallowed special file: {info.filename!r}")

            if info.is_dir():
                if info.filename in (".", "./"):
                    continue
                resolve_within(dest_dir, info.filename).mkdir(parents=True, exist_ok=True)
                continue

            file_count += 1
            if file_count > max_files:
                raise ValueError(f"ZIP exceeds maximum file count ({max_files}).")
            if info.file_size < 0 or total_bytes + info.file_size > max_total_bytes:
                raise ValueError(
                    f"ZIP exceeds maximum decompressed size ({max_total_bytes} bytes)."
                )

            target_file = resolve_within(dest_dir, info.filename)
            target_file.parent.mkdir(parents=True, exist_ok=True)
            tmp_path: Path | None = None
            try:
                with (
                    archive.open(info, "r") as src,
                    tempfile.NamedTemporaryFile(
                        mode="wb",
                        dir=target_file.parent,
                        prefix=f".{target_file.name}.",
                        suffix=".tmp",
                        delete=False,
                    ) as dst,
                ):
                    tmp_path = Path(dst.name)
                    while chunk := src.read(HASH_CHUNK_SIZE):
                        total_bytes += len(chunk)
                        if total_bytes > max_total_bytes:
                            raise ValueError(
                                f"ZIP exceeds maximum decompressed size ({max_total_bytes} bytes)."
                            )
                        dst.write(chunk)
                if os.name == "posix" and (unix_attr & stat.S_IXUSR):
                    os.chmod(tmp_path, stat.S_IRUSR | stat.S_IWUSR | stat.S_IXUSR)
                os.replace(tmp_path, target_file)
                tmp_path = None
            finally:
                if tmp_path is not None:
                    _unlink_quietly(tmp_path)
            extracted.append(target_file)
    return extracted


def _has_symlink_ancestor(path: Path, *, stop_at: Path) -> bool:
    """Return ``True`` if ``path`` or any unresolved ancestor below ``stop_at`` is a symlink."""
    current = path
    while current != stop_at and current != current.parent:
        if current.is_symlink():
            return True
        current = current.parent
    return False


def _resolve_symlink_strictly_within(
    link_path: Path,
    *,
    resolved_dest: Path,
    max_hops: int = 40,
) -> Path:
    """Resolve ``link_path`` hop-by-hop ensuring every step stays within ``resolved_dest``."""
    prefix = resolved_dest
    pending = list(link_path.relative_to(resolved_dest).parts)
    hops = 0

    while pending:
        part = pending.pop(0)
        if part in ("", "."):
            continue
        if part == "..":
            if prefix == resolved_dest:
                raise PathTraversalError(f"TAR contains escaping symlink chain: {link_path}")
            prefix = prefix.parent
            continue

        next_path = prefix / part
        if next_path.is_symlink():
            hops += 1
            if hops > max_hops:
                raise PathTraversalError(f"TAR contains symlink loop: {link_path}")
            try:
                raw_target = os.readlink(next_path)
            except OSError as exc:
                raise PathTraversalError(f"TAR symlink unreadable: {next_path}") from exc
            if (
                not raw_target
                or "\x00" in raw_target
                or raw_target.startswith(("/", "\\"))
                or _WINDOWS_DRIVE_RE.match(raw_target)
            ):
                raise PathTraversalError(
                    f"TAR contains unsafe symlink target: {next_path} -> {raw_target!r}"
                )
            pending = raw_target.replace("\\", "/").split("/") + pending
            continue

        prefix = next_path

    if not prefix.is_relative_to(resolved_dest):
        raise PathTraversalError(f"TAR contains escaping symlink: {link_path}")
    return prefix


def _cleanup_partial_tar_extraction(extracted: list[Path], created_dirs: list[Path]) -> None:
    for path in reversed(extracted):
        _unlink_quietly(path)
    for directory in reversed(created_dirs):
        with contextlib.suppress(OSError):
            directory.rmdir()


def safe_extract_tar_gz(
    archive_path: Path,
    dest_dir: Path,
    *,
    max_total_bytes: int = DEFAULT_MAX_JDK_BYTES,
    max_files: int = DEFAULT_MAX_ARCHIVE_FILES,
) -> list[Path]:
    """Safely extract a ``.tar.gz`` archive without calling ``extractall()``."""
    if max_total_bytes < 0:
        raise ValueError("max_total_bytes must be non-negative.")
    if max_files < 0:
        raise ValueError("max_files must be non-negative.")

    dest_dir.mkdir(parents=True, exist_ok=True)
    resolved_dest = dest_dir.resolve()
    extracted: list[Path] = []
    created_dirs: list[Path] = []
    created_symlinks: list[Path] = []
    file_count = 0
    total_bytes = 0

    def _ensure_dir_tracked(directory: Path) -> None:
        missing: list[Path] = []
        cursor = directory
        while cursor != resolved_dest and not cursor.exists():
            missing.append(cursor)
            cursor = cursor.parent
        directory.mkdir(parents=True, exist_ok=True)
        created_dirs.extend(reversed(missing))

    try:
        with tarfile.open(archive_path, "r:gz") as archive:
            for member in archive.getmembers():
                raw_name = member.name
                if raw_name in ("", ".", "./"):
                    continue
                if member.isdev() or member.ischr() or member.isblk() or member.isfifo():
                    raise PathTraversalError(f"TAR contains disallowed special file: {raw_name!r}")

                normalized = normalize_rel_path(raw_name)
                candidate = resolved_dest.joinpath(*normalized.split("/"))
                if _has_symlink_ancestor(candidate.parent, stop_at=resolved_dest):
                    raise PathTraversalError(f"TAR writes through symlink parent: {raw_name!r}")

                if member.isdir():
                    if candidate.is_symlink():
                        raise PathTraversalError(
                            f"TAR directory collides with symlink: {raw_name!r}"
                        )
                    resolve_within(resolved_dest, raw_name)
                    _ensure_dir_tracked(candidate)
                    continue

                if member.issym():
                    link_name = member.linkname
                    if (
                        not link_name
                        or "\x00" in link_name
                        or link_name.startswith(("/", "\\"))
                        or _WINDOWS_DRIVE_RE.match(link_name)
                    ):
                        raise PathTraversalError(f"TAR contains unsafe link target: {raw_name!r}")
                    if candidate.is_dir() and not candidate.is_symlink():
                        raise PathTraversalError(
                            f"TAR symlink collides with directory: {raw_name!r}"
                        )
                    file_count += 1
                    if file_count > max_files:
                        raise ValueError(f"TAR exceeds maximum file count ({max_files}).")
                    _ensure_dir_tracked(candidate.parent)
                    if candidate.exists() or candidate.is_symlink():
                        candidate.unlink()
                    os.symlink(link_name, candidate)
                    extracted.append(candidate)
                    created_symlinks.append(candidate)
                    _resolve_symlink_strictly_within(candidate, resolved_dest=resolved_dest)
                    continue

                if member.islnk():
                    link_name = member.linkname
                    if (
                        not link_name
                        or "\x00" in link_name
                        or link_name.startswith(("/", "\\"))
                        or _WINDOWS_DRIVE_RE.match(link_name)
                    ):
                        raise PathTraversalError(f"TAR contains unsafe link target: {raw_name!r}")
                    norm_link = normalize_rel_path(link_name)
                    link_candidate = resolved_dest.joinpath(*norm_link.split("/"))
                    if _has_symlink_ancestor(link_candidate.parent, stop_at=resolved_dest):
                        raise PathTraversalError(
                            f"TAR hardlink traverses symlink parent: {raw_name!r} -> {link_name!r}"
                        )
                    if link_candidate.is_symlink():
                        raise PathTraversalError(
                            f"TAR hardlink targets a symlink: {raw_name!r} -> {link_name!r}"
                        )
                    link_dest = resolve_within(resolved_dest, link_name)
                    if not link_dest.is_file() or link_dest.is_symlink():
                        raise PathTraversalError(
                            f"TAR hardlink targets invalid entry: {raw_name!r} -> {link_name!r}"
                        )
                    if candidate.is_dir() and not candidate.is_symlink():
                        raise PathTraversalError(
                            f"TAR hardlink collides with directory: {raw_name!r}"
                        )
                    file_count += 1
                    if file_count > max_files:
                        raise ValueError(f"TAR exceeds maximum file count ({max_files}).")
                    _ensure_dir_tracked(candidate.parent)
                    if candidate.exists() or candidate.is_symlink():
                        candidate.unlink()
                    os.link(link_dest, candidate)
                    extracted.append(candidate)
                    continue

                if not member.isreg():
                    raise PathTraversalError(f"TAR contains unsupported member: {raw_name!r}")
                if candidate.is_dir() and not candidate.is_symlink():
                    raise PathTraversalError(f"TAR file collides with directory: {raw_name!r}")
                if not candidate.is_symlink():
                    resolve_within(resolved_dest, raw_name)

                file_count += 1
                if file_count > max_files:
                    raise ValueError(f"TAR exceeds maximum file count ({max_files}).")
                if member.size < 0 or total_bytes + member.size > max_total_bytes:
                    raise ValueError(
                        f"TAR exceeds maximum decompressed size ({max_total_bytes} bytes)."
                    )

                src = archive.extractfile(member)
                if src is None:
                    continue
                _ensure_dir_tracked(candidate.parent)
                tmp_path: Path | None = None
                try:
                    with (
                        src,
                        tempfile.NamedTemporaryFile(
                            mode="wb",
                            dir=candidate.parent,
                            prefix=f".{candidate.name}.",
                            suffix=".tmp",
                            delete=False,
                        ) as dst,
                    ):
                        tmp_path = Path(dst.name)
                        while chunk := src.read(HASH_CHUNK_SIZE):
                            total_bytes += len(chunk)
                            if total_bytes > max_total_bytes:
                                raise ValueError(
                                    "TAR exceeds maximum decompressed size "
                                    f"({max_total_bytes} bytes)."
                                )
                            dst.write(chunk)
                    if os.name == "posix" and (member.mode & stat.S_IXUSR):
                        os.chmod(tmp_path, stat.S_IRUSR | stat.S_IWUSR | stat.S_IXUSR)
                    os.replace(tmp_path, candidate)
                    tmp_path = None
                finally:
                    if tmp_path is not None:
                        _unlink_quietly(tmp_path)
                extracted.append(candidate)

        for link_path in created_symlinks:
            if link_path.is_symlink():
                _resolve_symlink_strictly_within(link_path, resolved_dest=resolved_dest)
    except BaseException:
        _cleanup_partial_tar_extraction(extracted, created_dirs)
        raise

    return extracted


def ensure_requests(*, runner: Callable[..., Any] | None = None) -> None:
    """Install ``requests`` on demand (called strictly inside :func:`main`, never at import)."""
    if importlib.util.find_spec("requests") is not None:
        return
    if getattr(sys, "frozen", False):
        raise LauncherError("requests library is missing from the frozen bundle.")
    logger.info("Installing required library: requests...")
    run_fn = subprocess.run if runner is None else runner
    run_fn(
        [sys.executable, "-m", "pip", "install", "requests>=2.32,<3"],
        timeout=300,
        check=True,
    )


def _import_requests() -> Any:
    import requests

    return requests


def detect_adoptium_platform(
    *,
    system: str | None = None,
    machine: str | None = None,
) -> tuple[str, str]:
    """Map host OS and architecture to Adoptium v3 identifiers."""
    raw_os = (sys.platform if system is None else system).strip().lower()
    raw_arch = (platform.machine() if machine is None else machine).strip().lower()
    os_name = _OS_MAP.get(raw_os)
    arch = _ARCH_MAP.get(raw_arch)
    if os_name is None:
        raise LauncherError(f"Unsupported OS for Adoptium JDK: {raw_os!r}.")
    if arch is None:
        raise LauncherError(f"Unsupported CPU architecture for Adoptium JDK: {raw_arch!r}.")
    return os_name, arch


def check_system_java(
    required_version: str | int,
    *,
    which: Callable[[str], str | None] = shutil.which,
    runner: Callable[..., subprocess.CompletedProcess[str]] | None = None,
) -> bool:
    """Return ``True`` when system ``java`` matches ``required_version``."""
    validated = validate_java_version(required_version)
    java_path = which("java")
    if not java_path:
        return False
    run_fn = subprocess.run if runner is None else runner
    try:
        result = run_fn(
            [java_path, "-version"],
            capture_output=True,
            text=True,
            timeout=10,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        return False
    output = result.stderr or result.stdout or ""
    match = _JAVA_VERSION_OUTPUT_RE.search(output)
    return bool(match and match.group(1) == validated)


def setup_java(
    runtime_dir: Path,
    java_version: str | int = "21",
    *,
    session: Any | None = None,
    os_name: str | None = None,
    arch: str | None = None,
    system_java_checker: Callable[[str], bool] | None = None,
) -> Path:
    """Provision a verified Java runtime matching ``java_version`` (allowlist: 17, 21)."""
    validated = validate_java_version(java_version)
    resolved_runtime = runtime_dir.resolve()
    use_system_marker = resolved_runtime / ".use_system_java"
    java_dir = resolved_runtime / "java"
    version_file = java_dir / ".version"

    checker = check_system_java if system_java_checker is None else system_java_checker
    if checker(validated):
        atomic_write_bytes(use_system_marker, validated.encode("utf-8"))
        found = shutil.which("java")
        return Path(found) if found else Path("java.exe" if sys.platform == "win32" else "java")

    _unlink_quietly(use_system_marker)

    detected_os, detected_arch = detect_adoptium_platform()
    target_os = detected_os if os_name is None else _OS_MAP.get(os_name.strip().lower(), "")
    target_arch = detected_arch if arch is None else _ARCH_MAP.get(arch.strip().lower(), "")
    if not target_os or not target_arch:
        raise LauncherError(f"Unsupported Adoptium target: {os_name!r}/{arch!r}.")

    java_bin_name = "java.exe" if target_os == "windows" else "java"
    java_exe = java_dir / "bin" / java_bin_name
    if (
        java_exe.is_file()
        and version_file.is_file()
        and version_file.read_text(encoding="utf-8").strip() == validated
    ):
        return java_exe

    requests_mod = _import_requests()
    active_session = requests_mod.Session() if session is None else session
    owns_session = session is None
    tmp_archive: Path | None = None
    tmp_extract: Path | None = None

    try:
        meta_url = ADOPTIUM_ASSETS_URL_TEMPLATE.format(version=validated)
        meta_resp = active_session.get(
            meta_url,
            params={
                "architecture": target_arch,
                "image_type": "jdk",
                "os": target_os,
                "vendor": "eclipse",
            },
            timeout=DEFAULT_REQUEST_TIMEOUT,
        )
        meta_resp.raise_for_status()
        payload = meta_resp.json()
        if not isinstance(payload, list) or not payload:
            raise LauncherError(
                f"No Adoptium JDK {validated} build found for {target_os}/{target_arch}."
            )
        package = payload[0].get("binary", {}).get("package", {})
        download_url = package.get("link")
        expected_sha = package.get("checksum")
        filename = Path(str(package.get("name") or f"jdk-{validated}.zip")).name
        parsed_download = (
            urllib.parse.urlsplit(download_url) if isinstance(download_url, str) else None
        )
        if (
            not isinstance(download_url, str)
            or parsed_download is None
            or parsed_download.scheme.lower() != "https"
            or not parsed_download.hostname
        ):
            raise LauncherError(f"Refusing non-HTTPS Adoptium download URL: {download_url!r}.")
        if not isinstance(expected_sha, str) or not verify_sha256(expected_sha, expected_sha):
            raise IntegrityError("Adoptium metadata missing valid 64-hex SHA-256 checksum.")

        resolved_runtime.mkdir(parents=True, exist_ok=True)
        suffix = (
            ".tar.gz" if filename.lower().endswith(".tar.gz") else (Path(filename).suffix or ".zip")
        )
        fd, raw_archive = tempfile.mkstemp(
            dir=resolved_runtime, prefix=f".jdk-{validated}-", suffix=suffix
        )
        os.close(fd)
        tmp_archive = Path(raw_archive)

        hasher = hashlib.sha256()
        downloaded = 0
        with active_session.get(download_url, stream=True, timeout=(10.0, 600.0)) as resp:
            resp.raise_for_status()
            content_length_raw = getattr(resp, "headers", {}).get("content-length")
            if content_length_raw is not None:
                with contextlib.suppress(ValueError):
                    if int(content_length_raw) > DEFAULT_MAX_DOWNLOAD_BYTES:
                        raise LauncherError(
                            "Adoptium archive exceeded maximum allowed download size."
                        )
            with tmp_archive.open("wb") as handle:
                for chunk in resp.iter_content(chunk_size=HASH_CHUNK_SIZE):
                    if not chunk:
                        continue
                    downloaded += len(chunk)
                    if downloaded > DEFAULT_MAX_DOWNLOAD_BYTES:
                        raise LauncherError(
                            "Adoptium archive exceeded maximum allowed download size."
                        )
                    hasher.update(chunk)
                    handle.write(chunk)
                handle.flush()
                os.fsync(handle.fileno())

        actual_sha = hasher.hexdigest()
        if not verify_sha256(actual_sha, expected_sha):
            raise IntegrityError(
                f"Adoptium JDK SHA-256 mismatch: expected {expected_sha.lower()}, got {actual_sha}."
            )

        tmp_extract = Path(tempfile.mkdtemp(dir=resolved_runtime, prefix=f".jdk-{validated}-ext-"))
        if filename.lower().endswith(".zip"):
            safe_extract_zip(tmp_archive, tmp_extract, max_total_bytes=DEFAULT_MAX_JDK_BYTES)
        elif filename.lower().endswith((".tar.gz", ".tgz")):
            safe_extract_tar_gz(tmp_archive, tmp_extract, max_total_bytes=DEFAULT_MAX_JDK_BYTES)
        else:
            raise LauncherError(f"Unsupported Adoptium archive format: {filename!r}.")

        dirs = sorted(entry for entry in tmp_extract.iterdir() if entry.is_dir())
        if not dirs:
            raise LauncherError("Extracted JDK archive contains no top-level directory.")
        extracted_root = dirs[0]
        macos_home = extracted_root / "Contents" / "Home"
        if (macos_home / "bin" / java_bin_name).is_file():
            extracted_root = macos_home

        if java_dir.exists():
            shutil.rmtree(java_dir)
        shutil.move(str(extracted_root), str(java_dir))
        atomic_write_bytes(version_file, validated.encode("utf-8"))
        return java_exe
    finally:
        if tmp_archive is not None:
            _unlink_quietly(tmp_archive)
        if tmp_extract is not None:
            _rmtree_quietly(tmp_extract)
        if owns_session and hasattr(active_session, "close"):
            active_session.close()


def _lookup_header_ci(headers: Mapping[str, str], name: str) -> str | None:
    target = name.lower()
    for key, value in headers.items():
        if key.lower() == target:
            return value
    return None


def check_for_updates(
    config: StandaloneConfig,
    *,
    session: Any | None = None,
    manifest_verifier: ManifestVerifier | None = None,
    check_only: bool = False,
    sleep: Callable[[float], None] = time.sleep,
) -> tuple[bool, bool]:
    """Sync client files against ``GET /client/manifest``.

    Returns ``(updates_applied, requirements_updated)``. Raises
    :class:`PathTraversalError` on escaping manifest paths and
    :class:`IntegrityError` on SHA-256 or signature mismatch BEFORE calling
    ``os.replace``.
    """
    requests_mod = _import_requests()
    active_session = requests_mod.Session() if session is None else session
    owns_session = session is None

    try:
        manifest_url = f"{config.server_url}/client/manifest"
        resp = active_session.get(
            manifest_url,
            headers=config.auth_headers(),
            timeout=config.request_timeout,
        )
        resp.raise_for_status()
        raw_bytes = (
            resp.content
            if isinstance(resp.content, (bytes, bytearray))
            else resp.text.encode("utf-8")
        )

        if manifest_verifier is not None:
            sig = _lookup_header_ci(getattr(resp, "headers", {}) or {}, MANIFEST_SIGNATURE_HEADER)
            if not manifest_verifier(bytes(raw_bytes), sig):
                raise IntegrityError("Client manifest signature verification failed.")

        manifest = json.loads(raw_bytes.decode("utf-8"))
        if not isinstance(manifest, dict) or not isinstance(manifest.get("files"), list):
            raise LauncherError("Malformed client manifest response.")

        version = str(manifest.get("version", "unknown"))
        seen: dict[str, str] = {}
        to_download: list[tuple[str, str, int | None]] = []
        up_to_date = 0

        for item in manifest["files"]:
            if not isinstance(item, dict):
                raise LauncherError("Malformed manifest entry.")
            raw_path = item.get("path")
            raw_hash = item.get("hash")
            raw_size = item.get("size")
            if not isinstance(raw_path, str) or not isinstance(raw_hash, str):
                raise LauncherError("Manifest entry missing string path or hash.")
            target = resolve_within(config.client_dir, raw_path)
            norm_path = normalize_rel_path(raw_path)
            if not verify_sha256(raw_hash, raw_hash):
                raise IntegrityError(f"Manifest entry {norm_path!r} has invalid SHA-256 hash.")
            norm_hash = raw_hash.lower()
            prev = seen.get(norm_path)
            if prev is not None:
                if prev != norm_hash:
                    raise IntegrityError(f"Conflicting manifest hashes for {norm_path!r}.")
                continue
            seen[norm_path] = norm_hash
            size = (
                raw_size if isinstance(raw_size, int) and not isinstance(raw_size, bool) else None
            )
            if target.is_file() and verify_sha256(sha256_file(target), norm_hash):
                up_to_date += 1
            else:
                to_download.append((norm_path, norm_hash, size))

        if check_only:
            logger.info(
                "Manifest v%s: %d up-to-date, %d pending download(s).",
                version,
                up_to_date,
                len(to_download),
            )
            return (False, False)

        if not to_download:
            logger.info("Client is up to date (manifest v%s).", version)
            return (False, False)

        requirements_updated = False
        for norm_path, expected_hash, expected_size in to_download:
            target = resolve_within(config.client_dir, norm_path)
            encoded = urllib.parse.quote(norm_path, safe="/")
            file_url = f"{config.server_url}/client/files/{encoded}"
            target.parent.mkdir(parents=True, exist_ok=True)

            downloaded_ok = False
            last_exc: Exception | None = None
            for attempt in range(1, config.max_retries + 1):
                tmp_path: Path | None = None
                hasher = hashlib.sha256()
                bytes_written = 0
                try:
                    with active_session.get(
                        file_url,
                        headers=config.auth_headers(),
                        stream=True,
                        timeout=config.transfer_timeout_tuple,
                    ) as file_resp:
                        file_resp.raise_for_status()
                        with tempfile.NamedTemporaryFile(
                            mode="wb",
                            dir=target.parent,
                            prefix=f".{target.name}.",
                            suffix=".tmp",
                            delete=False,
                        ) as handle:
                            tmp_path = Path(handle.name)
                            for chunk in file_resp.iter_content(chunk_size=HASH_CHUNK_SIZE):
                                if not chunk:
                                    continue
                                bytes_written += len(chunk)
                                hasher.update(chunk)
                                handle.write(chunk)
                            handle.flush()
                            os.fsync(handle.fileno())

                    if expected_size is not None and bytes_written != expected_size:
                        raise IntegrityError(
                            f"Size mismatch for {norm_path!r}: expected {expected_size}, "
                            f"got {bytes_written}."
                        )
                    actual_hash = hasher.hexdigest()
                    if not verify_sha256(actual_hash, expected_hash):
                        raise IntegrityError(
                            f"SHA-256 mismatch for {norm_path!r}: expected {expected_hash}, "
                            f"got {actual_hash}."
                        )
                    os.replace(tmp_path, target)
                    tmp_path = None
                    downloaded_ok = True
                    break
                except requests_mod.RequestException as exc:
                    last_exc = exc
                    logger.warning(
                        "Failed downloading %s (attempt %d/%d): %s",
                        norm_path,
                        attempt,
                        config.max_retries,
                        exc,
                    )
                    if attempt < config.max_retries:
                        sleep(float(2 * attempt))
                finally:
                    if tmp_path is not None:
                        _unlink_quietly(tmp_path)

            if not downloaded_ok:
                raise LauncherError(f"Could not download {norm_path!r}: {last_exc}")
            if norm_path == "requirements.txt":
                requirements_updated = True

        logger.info("Updated %d file(s) to manifest v%s.", len(to_download), version)
        return (True, requirements_updated)
    finally:
        if owns_session and hasattr(active_session, "close"):
            active_session.close()


def install_dependencies(
    req_file: Path,
    *,
    python_exe: Path | None = None,
    runner: Callable[..., Any] | None = None,
) -> bool:
    """Install ``requirements.txt`` with subprocess list arguments (no ``shell=True``)."""
    if getattr(sys, "frozen", False) or not req_file.is_file():
        return False
    interpreter = Path(sys.executable) if python_exe is None else python_exe
    run_fn = subprocess.run if runner is None else runner
    run_fn(
        [str(interpreter), "-m", "pip", "install", "-r", str(req_file)],
        timeout=600,
        check=True,
    )
    return True


def load_config(
    *,
    config_path: Path | None = None,
    base_dir: Path | None = None,
    server_url: str | None = None,
    api_key: str | None = None,
    allow_insecure_http: bool | None = None,
    java_version: str | None = None,
    environ: Mapping[str, str] | None = None,
) -> StandaloneConfig:
    """Load standalone launcher configuration from args, env vars, and ``launcher.json``."""
    env = os.environ if environ is None else environ
    resolved_base = (Path.cwd() if base_dir is None else base_dir).resolve()
    json_path = resolved_base / "launcher.json" if config_path is None else config_path.resolve()

    raw_file: dict[str, Any] = {}
    if json_path.is_file():
        loaded = json.loads(json_path.read_text(encoding="utf-8"))
        if not isinstance(loaded, dict):
            raise ValueError(f"Expected JSON object in {json_path}.")
        raw_file = loaded

    if allow_insecure_http is not None:
        allow_http = allow_insecure_http
    elif env.get("PEERHOST_ALLOW_INSECURE_HTTP", "").strip():
        allow_http = _parse_bool(
            env["PEERHOST_ALLOW_INSECURE_HTTP"],
            name="PEERHOST_ALLOW_INSECURE_HTTP",
        )
    elif raw_file.get("allow_insecure_http") is not None:
        allow_http = _parse_bool(raw_file["allow_insecure_http"], name="allow_insecure_http")
    else:
        allow_http = False

    resolved_url = (
        server_url
        if server_url is not None
        else env.get("PEERHOST_SERVER_URL", "").strip()
        or str(raw_file.get("server_url") or "").strip()
    )
    validated_url = validate_server_url(resolved_url, allow_insecure_http=allow_http)

    resolved_key = (
        api_key
        if api_key is not None
        else env.get("PEERHOST_API_KEY", "").strip() or str(raw_file.get("api_key") or "").strip()
    )
    raw_java: str | int | None
    if java_version is not None:
        raw_java = java_version
    elif env.get("PEERHOST_JAVA_VERSION", "").strip():
        raw_java = env["PEERHOST_JAVA_VERSION"].strip()
    elif raw_file.get("java_version") is not None:
        file_java = raw_file["java_version"]
        if isinstance(file_java, bool) or not isinstance(file_java, (str, int)):
            raise ValueError(f"Unsupported Java version: {file_java!r}.")
        raw_java = file_java.strip() if isinstance(file_java, str) else file_java
        if raw_java == "":
            raw_java = None
    else:
        raw_java = None
    validated_java = validate_java_version(raw_java) if raw_java is not None else None

    return StandaloneConfig(
        server_url=validated_url,
        base_dir=resolved_base,
        api_key=resolved_key.strip(),
        allow_insecure_http=allow_http,
        java_version=validated_java,
    )


def _try_delegate_package_main(argv: Sequence[str] | None) -> int | None:
    try:
        from peerhost.launcher.main import main as package_main
    except ImportError as exc:
        if exc.name in {"peerhost", "peerhost.launcher", "peerhost.launcher.main"}:
            return None
        raise
    return int(package_main(argv))


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="launcher.py",
        description="PeerHost standalone launcher.",
    )
    parser.add_argument("--server-url", default=None)
    parser.add_argument("--api-key", default=None)
    parser.add_argument("--config", type=Path, default=None)
    parser.add_argument("--base-dir", type=Path, default=None)
    parser.add_argument("--java-version", default=None)
    parser.add_argument("--allow-insecure-http", action="store_true", default=None)
    parser.add_argument("--skip-java", action="store_true")
    parser.add_argument("--skip-update", action="store_true")
    parser.add_argument("--skip-deps", action="store_true")
    parser.add_argument("--check-only", action="store_true")
    parser.add_argument("-v", "--verbose", action="store_true")
    return parser


def main(argv: Sequence[str] | None = None, *, standalone: bool = False) -> int:
    """Delegate to ``peerhost.launcher.main`` when installed; otherwise run standalone."""
    if not standalone:
        delegated = _try_delegate_package_main(argv)
        if delegated is not None:
            return delegated

    if sys.platform == "win32":
        for stream in (sys.stdout, sys.stderr):
            reconfigure = getattr(stream, "reconfigure", None)
            if callable(reconfigure):
                reconfigure(encoding="utf-8")

    args = _build_parser().parse_args(list(argv) if argv is not None else None)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="[Launcher] %(levelname)s: %(message)s",
    )

    try:
        config = load_config(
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

    try:
        ensure_requests()
        requests_mod = _import_requests()
    except (LauncherError, OSError, subprocess.SubprocessError) as exc:
        logger.error("Failed to prepare requests library: %s", exc)
        return 1

    with requests_mod.Session() as session:
        if args.check_only:
            if args.skip_update:
                return 0
            try:
                check_for_updates(config, session=session, check_only=True)
            except (IntegrityError, PathTraversalError, LauncherError, ValueError) as exc:
                logger.error("Update check failed: %s", exc)
                return 1
            except requests_mod.RequestException as exc:
                logger.error("Update check network error: %s", exc)
                return 1
            return 0

        if not args.skip_java:
            java_version = config.java_version
            if java_version is None:
                try:
                    cfg_resp = session.get(
                        f"{config.server_url}/world/config",
                        headers=config.auth_headers(),
                        timeout=config.request_timeout,
                    )
                    cfg_resp.raise_for_status()
                    cfg_payload = cfg_resp.json()
                    raw_java = (
                        cfg_payload.get("java_version", "21")
                        if isinstance(cfg_payload, dict)
                        else "21"
                    )
                    java_version = validate_java_version(raw_java)
                except ValueError as exc:
                    logger.error("Rejected unsafe Java version from server: %s", exc)
                    return 1
                except requests_mod.RequestException as exc:
                    logger.warning(
                        "Could not fetch server config (%s); defaulting to Java 21.", exc
                    )
                    java_version = "21"

            try:
                java_exe = setup_java(config.runtime_dir, java_version, session=session)
                logger.info("Java %s ready (%s).", java_version, java_exe)
            except (IntegrityError, PathTraversalError, ValueError) as exc:
                logger.error("Java verification failed: %s", exc)
                return 1
            except (LauncherError, requests_mod.RequestException, OSError) as exc:
                logger.warning("Java setup failed: %s", exc)

        if not args.skip_update:
            try:
                updates_applied, reqs_updated = check_for_updates(config, session=session)
            except (IntegrityError, PathTraversalError, LauncherError, ValueError) as exc:
                logger.error("Client update failed: %s", exc)
                return 1
            except requests_mod.RequestException as exc:
                logger.error("Client update network error: %s", exc)
                return 1

            if updates_applied and reqs_updated and not args.skip_deps:
                try:
                    install_dependencies(config.requirements_file)
                except (OSError, subprocess.SubprocessError) as exc:
                    logger.error("Dependency installation failed: %s", exc)
                    return 1

    if not config.client_script.is_file():
        logger.error("Client script missing: %s", config.client_script)
        return 1

    resolved_client_dir = str(config.client_dir.resolve())
    resolved_script = str(config.client_script.resolve())
    if resolved_client_dir not in sys.path:
        sys.path.insert(0, resolved_client_dir)

    env_updates: dict[str, str] = {
        "PEERHOST_SERVER_URL": config.server_url,
        "PEERHOST_ALLOW_INSECURE_HTTP": "true" if config.allow_insecure_http else "false",
        "PEERHOST_RUNTIME_DIR": str(config.runtime_dir.resolve()),
    }
    if config.api_key:
        env_updates["PEERHOST_API_KEY"] = config.api_key

    saved_argv = sys.argv[:]
    saved_env: dict[str, str | None] = {key: os.environ.get(key) for key in env_updates}
    sys.argv = [resolved_script]
    for key, value in env_updates.items():
        os.environ[key] = value

    logger.info("Starting PeerHost client...")
    try:
        runpy.run_path(resolved_script, run_name="__main__")
    except KeyboardInterrupt:
        logger.info("Stopping...")
        return 0
    finally:
        sys.argv = saved_argv
        for key, previous in saved_env.items():
            if previous is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = previous
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
