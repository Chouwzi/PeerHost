"""Portable runtime provisioning (Windows embedded Python and cross-platform Adoptium JDK).

All downloaded archives are streamed to temporary files, verified against SHA-256
checksums before extraction, extracted with path-traversal/symlink/size defenses,
and cleaned up unconditionally inside ``try/finally`` blocks.
"""

from __future__ import annotations

import contextlib
import hashlib
import logging
import os
import platform
import re
import shutil
import stat

# subprocess is invoked strictly with list arguments and shell=False.
import subprocess  # nosec B404
import sys
import tarfile
import tempfile
import urllib.parse
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol

import requests

from peerhost.shared.files import (
    DEFAULT_MAX_ZIP_FILES,
    HASH_CHUNK_SIZE,
    atomic_write_bytes,
    safe_extract_zip,
    verify_sha256,
)
from peerhost.shared.paths import (
    PathTraversalError,
    executable_name,
    normalize_rel_path,
    resolve_within,
    validate_java_version,
)

logger = logging.getLogger(__name__)

PYTHON_VERSION: str = "3.11.9"
PYTHON_EMBED_URL: str = (
    f"https://www.python.org/ftp/python/{PYTHON_VERSION}/python-{PYTHON_VERSION}-embed-amd64.zip"
)
# Verified against python.org release 3.11.9 (11,249,023 bytes; published MD5
# 6d9aa08531d48fcc261ba667e2df17c4) cross-checked with the official Qt prebuilt
# mirrorlist metadata. Overridable via PEERHOST_PYTHON_EMBED_SHA256 or launcher.json.
PYTHON_EMBED_SHA256: str = "009d6bf7e3b2ddca3d784fa09f90fe54336d5b60f0e0f305c37f400bf83cfd3b"
GET_PIP_URL: str = "https://bootstrap.pypa.io/get-pip.py"

ADOPTIUM_ASSETS_URL_TEMPLATE: str = "https://api.adoptium.net/v3/assets/latest/{version}/hotspot"
DEFAULT_MAX_JDK_BYTES: int = 1024 * 1024 * 1024  # 1 GiB
DEFAULT_MAX_PYTHON_EMBED_BYTES: int = 128 * 1024 * 1024  # 128 MiB
DEFAULT_MAX_ARCHIVE_DOWNLOAD_BYTES: int = 512 * 1024 * 1024  # 512 MiB
DEFAULT_METADATA_TIMEOUT: float = 30.0
DEFAULT_DOWNLOAD_TIMEOUT: tuple[float, float] = (10.0, 600.0)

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
_JAVA_VERSION_OUTPUT_RE = re.compile(r'version "(\d+)')


class RuntimeSetupError(RuntimeError):
    """Raised when portable runtime provisioning cannot complete safely."""


class ChecksumMismatchError(RuntimeSetupError):
    """Raised when a downloaded runtime artifact fails SHA-256 verification."""


class HttpGetter(Protocol):
    """Minimal seam satisfied by ``requests.Session`` and offline test doubles."""

    def get(
        self,
        url: str,
        *,
        params: Mapping[str, str] | None = None,
        headers: Mapping[str, str] | None = None,
        stream: bool = False,
        timeout: float | tuple[float, float] | None = None,
    ) -> Any:
        """Perform an HTTP GET request."""


ProgressCallback = Callable[[int, int | None], None]


@dataclass(frozen=True, slots=True)
class AdoptiumAsset:
    """Resolved Eclipse Temurin JDK asset metadata from the Adoptium v3 API."""

    version: str
    os_name: str
    arch: str
    filename: str
    download_url: str
    sha256: str
    size: int | None = None


def _require_https_url(url: str, *, label: str = "download URL") -> str:
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        raise RuntimeSetupError(f"Refusing non-HTTPS {label}: {url!r}.")
    return url


def _unlink_quietly(path: Path) -> None:
    with contextlib.suppress(OSError):
        path.unlink(missing_ok=True)


def _rmtree_quietly(path: Path) -> None:
    with contextlib.suppress(OSError):
        if path.exists():
            shutil.rmtree(path)


def detect_adoptium_platform(
    *,
    system: str | None = None,
    machine: str | None = None,
) -> tuple[str, str]:
    """Map host OS and CPU architecture to Adoptium v3 API identifiers."""
    raw_os = (sys.platform if system is None else system).strip().lower()
    raw_arch = (platform.machine() if machine is None else machine).strip().lower()

    os_name = _OS_MAP.get(raw_os)
    if os_name is None:
        raise RuntimeSetupError(f"Unsupported operating system for Adoptium JDK: {raw_os!r}.")
    arch = _ARCH_MAP.get(raw_arch)
    if arch is None:
        raise RuntimeSetupError(f"Unsupported CPU architecture for Adoptium JDK: {raw_arch!r}.")
    return os_name, arch


def fetch_adoptium_asset(
    java_version: str | int,
    *,
    session: HttpGetter | None = None,
    os_name: str | None = None,
    arch: str | None = None,
    timeout: float = DEFAULT_METADATA_TIMEOUT,
) -> AdoptiumAsset:
    """Fetch official Adoptium v3 JDK asset metadata including its SHA-256 checksum.

    Strictly validates ``java_version`` via :func:`validate_java_version` before
    interpolating it into the Adoptium URL path.
    """
    validated_version = validate_java_version(java_version)
    detected_os, detected_arch = detect_adoptium_platform()
    target_os = detected_os if os_name is None else _OS_MAP.get(os_name.strip().lower(), "")
    target_arch = detected_arch if arch is None else _ARCH_MAP.get(arch.strip().lower(), "")
    if not target_os:
        raise RuntimeSetupError(f"Unsupported Adoptium OS identifier: {os_name!r}.")
    if not target_arch:
        raise RuntimeSetupError(f"Unsupported Adoptium architecture identifier: {arch!r}.")

    url = ADOPTIUM_ASSETS_URL_TEMPLATE.format(version=validated_version)
    params = {
        "architecture": target_arch,
        "image_type": "jdk",
        "os": target_os,
        "vendor": "eclipse",
    }

    owns_session = session is None
    active_session: HttpGetter = requests.Session() if session is None else session
    try:
        response = active_session.get(url, params=params, timeout=timeout)
        response.raise_for_status()
        payload = response.json()
    except requests.RequestException as exc:
        raise RuntimeSetupError(
            f"Failed to query Adoptium metadata for Java {validated_version}: {exc}"
        ) from exc
    except ValueError as exc:
        raise RuntimeSetupError(
            f"Malformed JSON from Adoptium metadata endpoint for Java {validated_version}."
        ) from exc
    finally:
        if owns_session and isinstance(active_session, requests.Session):
            active_session.close()

    if not isinstance(payload, list) or not payload:
        raise RuntimeSetupError(
            f"No Adoptium JDK {validated_version} builds found for {target_os}/{target_arch}."
        )

    first = payload[0]
    binary = first.get("binary") if isinstance(first, dict) else None
    package = binary.get("package") if isinstance(binary, dict) else None
    if not isinstance(package, dict):
        raise RuntimeSetupError("Adoptium asset metadata is missing binary.package fields.")

    link = package.get("link")
    checksum = package.get("checksum")
    filename = package.get("name")
    raw_size = package.get("size")

    if not isinstance(link, str) or not link.strip():
        raise RuntimeSetupError("Adoptium asset metadata is missing binary.package.link.")
    _require_https_url(link, label="Adoptium download link")

    if not isinstance(checksum, str) or not verify_sha256(checksum, checksum):
        raise ChecksumMismatchError(
            "Adoptium asset metadata did not provide a valid 64-hex SHA-256 checksum."
        )
    if not isinstance(filename, str) or not filename.strip():
        filename = f"adoptium-jdk-{validated_version}-{target_os}-{target_arch}.zip"

    size = raw_size if isinstance(raw_size, int) and not isinstance(raw_size, bool) else None
    return AdoptiumAsset(
        version=validated_version,
        os_name=target_os,
        arch=target_arch,
        filename=Path(filename).name,
        download_url=link,
        sha256=checksum.lower(),
        size=size,
    )


def download_and_verify(
    url: str,
    dest_path: Path,
    *,
    expected_sha256: str | None,
    require_checksum: bool = True,
    session: HttpGetter | None = None,
    timeout: float | tuple[float, float] = DEFAULT_DOWNLOAD_TIMEOUT,
    max_bytes: int | None = DEFAULT_MAX_ARCHIVE_DOWNLOAD_BYTES,
    chunk_size: int = HASH_CHUNK_SIZE,
    on_progress: ProgressCallback | None = None,
) -> str:
    """Download ``url`` over HTTPS to a sibling temp file, verify SHA-256, and replace atomically.

    Removes the temporary file on any error or checksum mismatch so untrusted bytes
    never reach ``dest_path``.
    """
    _require_https_url(url)
    if chunk_size <= 0:
        raise ValueError("chunk_size must be a positive integer.")
    if expected_sha256 is None:
        if require_checksum:
            raise ChecksumMismatchError(
                f"Refusing to download {url!r} without a pinned SHA-256 checksum."
            )
        logger.warning(
            "Downloading %s without a pinned SHA-256 checksum; "
            "configure a checksum to fail closed.",
            url,
        )
    elif not verify_sha256(expected_sha256, expected_sha256):
        raise ValueError("expected_sha256 must be a valid 64-character hexadecimal SHA-256 string.")

    dest_path.parent.mkdir(parents=True, exist_ok=True)
    owns_session = session is None
    active_session: HttpGetter = requests.Session() if session is None else session
    tmp_path: Path | None = None
    hasher = hashlib.sha256()
    downloaded = 0

    try:
        with active_session.get(url, stream=True, timeout=timeout) as response:
            response.raise_for_status()
            content_length_raw = response.headers.get("content-length")
            total_size: int | None = None
            if content_length_raw is not None:
                with contextlib.suppress(ValueError):
                    parsed_len = int(content_length_raw)
                    if parsed_len >= 0:
                        total_size = parsed_len
            if max_bytes is not None and total_size is not None and total_size > max_bytes:
                raise RuntimeSetupError(
                    f"Remote file exceeds maximum allowed size ({max_bytes} bytes): {url!r}."
                )

            with tempfile.NamedTemporaryFile(
                mode="wb",
                dir=dest_path.parent,
                prefix=f".{dest_path.name}.",
                suffix=".tmp",
                delete=False,
            ) as handle:
                tmp_path = Path(handle.name)
                for chunk in response.iter_content(chunk_size=chunk_size):
                    if not chunk:
                        continue
                    downloaded += len(chunk)
                    if max_bytes is not None and downloaded > max_bytes:
                        raise RuntimeSetupError(
                            f"Download exceeded maximum allowed size ({max_bytes} bytes): {url!r}."
                        )
                    hasher.update(chunk)
                    handle.write(chunk)
                    if on_progress is not None:
                        on_progress(downloaded, total_size)
                handle.flush()
                os.fsync(handle.fileno())

        actual_sha256 = hasher.hexdigest()
        if expected_sha256 is not None and not verify_sha256(actual_sha256, expected_sha256):
            raise ChecksumMismatchError(
                f"SHA-256 mismatch for {url}: expected {expected_sha256.lower()}, "
                f"got {actual_sha256}."
            )

        os.replace(tmp_path, dest_path)
        tmp_path = None
        return actual_sha256
    except requests.RequestException as exc:
        raise RuntimeSetupError(f"Failed to download {url}: {exc}") from exc
    finally:
        if tmp_path is not None:
            _unlink_quietly(tmp_path)
        if owns_session and isinstance(active_session, requests.Session):
            active_session.close()


_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")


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
    """Resolve ``link_path`` hop-by-hop ensuring every step stays within ``resolved_dest``.

    Uses POSIX segment-by-segment queue expansion so reverse-order symlink chains,
    symlink loops (which ``Path.resolve(strict=False)`` may silently stop expanding on
    POSIX), intermediate escapes, and dangling escaping links are all rejected.
    """
    prefix = resolved_dest
    pending = list(link_path.relative_to(resolved_dest).parts)
    hops = 0

    while pending:
        part = pending.pop(0)
        if part in ("", "."):
            continue
        if part == "..":
            if prefix == resolved_dest:
                raise PathTraversalError(
                    f"TAR archive contains escaping symlink chain: {link_path}"
                )
            prefix = prefix.parent
            continue

        next_path = prefix / part
        if next_path.is_symlink():
            hops += 1
            if hops > max_hops:
                raise PathTraversalError(f"TAR archive contains symlink loop: {link_path}")
            try:
                raw_target = os.readlink(next_path)
            except OSError as exc:
                raise PathTraversalError(
                    f"TAR archive symlink could not be inspected: {next_path}"
                ) from exc
            if (
                not raw_target
                or "\x00" in raw_target
                or raw_target.startswith(("/", "\\"))
                or _WINDOWS_DRIVE_RE.match(raw_target)
            ):
                raise PathTraversalError(
                    f"TAR archive contains unsafe symlink target: {next_path} -> {raw_target!r}"
                )
            pending = raw_target.replace("\\", "/").split("/") + pending
            continue

        prefix = next_path

    if not prefix.is_relative_to(resolved_dest):
        raise PathTraversalError(f"TAR archive contains escaping symlink: {link_path}")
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
    max_files: int = DEFAULT_MAX_ZIP_FILES,
) -> list[Path]:
    """Extract a ``.tar.gz`` archive into ``dest_dir`` without calling ``extractall()``.

    Blocks tar-slip traversal, device/FIFO special nodes, hardlinks to symlinks or
    paths outside ``dest_dir``, extraction through symlink parents (checked on
    unresolved path components), escaping/cyclic symlink chains (verified again in a
    post-extraction pass with cleanup on failure), and file-count / byte-count bombs.
    """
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
                    raise PathTraversalError(
                        f"TAR archive contains disallowed special file entry: {raw_name!r}"
                    )

                normalized = normalize_rel_path(raw_name)
                candidate = resolved_dest.joinpath(*normalized.split("/"))
                if _has_symlink_ancestor(candidate.parent, stop_at=resolved_dest):
                    raise PathTraversalError(
                        f"TAR archive attempts write through symlink parent: {raw_name!r}"
                    )

                if member.isdir():
                    if candidate.is_symlink():
                        raise PathTraversalError(
                            f"TAR archive directory collides with symlink: {raw_name!r}"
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
                        raise PathTraversalError(
                            f"TAR archive contains unsafe link target: "
                            f"{raw_name!r} -> {link_name!r}"
                        )
                    if candidate.is_dir() and not candidate.is_symlink():
                        raise PathTraversalError(
                            f"TAR archive symlink collides with directory: {raw_name!r}"
                        )
                    file_count += 1
                    if file_count > max_files:
                        raise ValueError(f"TAR archive exceeds maximum file count ({max_files}).")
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
                        raise PathTraversalError(
                            f"TAR archive contains unsafe link target: "
                            f"{raw_name!r} -> {link_name!r}"
                        )
                    norm_link = normalize_rel_path(link_name)
                    link_candidate = resolved_dest.joinpath(*norm_link.split("/"))
                    if _has_symlink_ancestor(link_candidate.parent, stop_at=resolved_dest):
                        raise PathTraversalError(
                            f"TAR archive hardlink traverses symlink parent: "
                            f"{raw_name!r} -> {link_name!r}"
                        )
                    if link_candidate.is_symlink():
                        raise PathTraversalError(
                            f"TAR archive hardlink targets a symlink: "
                            f"{raw_name!r} -> {link_name!r}"
                        )
                    link_dest = resolve_within(resolved_dest, link_name)
                    if not link_dest.is_file() or link_dest.is_symlink():
                        raise PathTraversalError(
                            f"TAR archive hardlink targets invalid entry: "
                            f"{raw_name!r} -> {link_name!r}"
                        )
                    if candidate.is_dir() and not candidate.is_symlink():
                        raise PathTraversalError(
                            f"TAR archive hardlink collides with directory: {raw_name!r}"
                        )
                    file_count += 1
                    if file_count > max_files:
                        raise ValueError(f"TAR archive exceeds maximum file count ({max_files}).")
                    _ensure_dir_tracked(candidate.parent)
                    if candidate.exists() or candidate.is_symlink():
                        candidate.unlink()
                    os.link(link_dest, candidate)
                    extracted.append(candidate)
                    continue

                if not member.isreg():
                    raise PathTraversalError(
                        f"TAR archive contains unsupported member type: {raw_name!r}"
                    )
                if candidate.is_dir() and not candidate.is_symlink():
                    raise PathTraversalError(
                        f"TAR archive file collides with directory: {raw_name!r}"
                    )
                if not candidate.is_symlink():
                    resolve_within(resolved_dest, raw_name)

                file_count += 1
                if file_count > max_files:
                    raise ValueError(f"TAR archive exceeds maximum file count ({max_files}).")
                if member.size < 0 or total_bytes + member.size > max_total_bytes:
                    raise ValueError(
                        f"TAR archive exceeds maximum decompressed size ({max_total_bytes} bytes)."
                    )

                source = archive.extractfile(member)
                if source is None:
                    continue

                _ensure_dir_tracked(candidate.parent)
                tmp_path: Path | None = None
                try:
                    with (
                        source,
                        tempfile.NamedTemporaryFile(
                            mode="wb",
                            dir=candidate.parent,
                            prefix=f".{candidate.name}.",
                            suffix=".tmp",
                            delete=False,
                        ) as dst,
                    ):
                        tmp_path = Path(dst.name)
                        while chunk := source.read(HASH_CHUNK_SIZE):
                            total_bytes += len(chunk)
                            if total_bytes > max_total_bytes:
                                raise ValueError(
                                    "TAR archive exceeds maximum decompressed size "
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


def _extract_jdk_archive(
    archive_path: Path,
    dest_dir: Path,
    *,
    filename: str,
    max_total_bytes: int,
    max_files: int = DEFAULT_MAX_ZIP_FILES,
) -> list[Path]:
    lowered = filename.lower()
    if lowered.endswith(".zip"):
        return safe_extract_zip(
            archive_path,
            dest_dir,
            max_total_bytes=max_total_bytes,
            max_files=max_files,
        )
    if lowered.endswith((".tar.gz", ".tgz")):
        return safe_extract_tar_gz(
            archive_path,
            dest_dir,
            max_total_bytes=max_total_bytes,
            max_files=max_files,
        )
    raise RuntimeSetupError(f"Unsupported JDK archive format: {filename!r}.")


def _locate_extracted_jdk_root(extract_dir: Path, *, java_bin_name: str) -> Path:
    entries = sorted(entry for entry in extract_dir.iterdir() if entry.is_dir())
    if not entries:
        raise RuntimeSetupError("Extracted JDK archive did not contain a top-level directory.")
    root = entries[0]
    macos_home = root / "Contents" / "Home"
    if (macos_home / "bin" / java_bin_name).is_file():
        return macos_home
    if (root / "bin" / java_bin_name).is_file():
        return root
    return root


def get_installed_java_version(runtime_dir: Path) -> str | None:
    """Return the installed portable Java major version from ``runtime/java/.version``."""
    version_file = runtime_dir / "java" / ".version"
    if not version_file.is_file():
        return None
    return version_file.read_text(encoding="utf-8").strip() or None


def check_system_java(
    required_version: str | int,
    *,
    which: Callable[[str], str | None] = shutil.which,
    runner: Callable[..., subprocess.CompletedProcess[str]] | None = None,
) -> bool:
    """Return ``True`` when a system ``java`` binary matches ``required_version``."""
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
    except (OSError, subprocess.SubprocessError) as exc:
        logger.debug("System Java check failed: %s", exc)
        return False

    output = result.stderr or result.stdout or ""
    match = _JAVA_VERSION_OUTPUT_RE.search(output)
    return bool(match and match.group(1) == validated)


def ensure_java_runtime(
    runtime_dir: Path,
    java_version: str | int = "21",
    *,
    session: HttpGetter | None = None,
    prefer_system_java: bool = True,
    os_name: str | None = None,
    arch: str | None = None,
    metadata_timeout: float = DEFAULT_METADATA_TIMEOUT,
    download_timeout: tuple[float, float] = DEFAULT_DOWNLOAD_TIMEOUT,
    max_extracted_bytes: int = DEFAULT_MAX_JDK_BYTES,
    system_java_checker: Callable[[str], bool] | None = None,
    on_progress: ProgressCallback | None = None,
) -> Path:
    """Ensure a Java runtime matching ``java_version`` is available and return its executable.

    Resolution order:
    1. System ``java`` matching ``java_version`` (writes ``runtime/.use_system_java``).
    2. Already-installed portable JDK inside ``runtime/java``.
    3. Verified download from Adoptium v3 API (SHA-256 verified before extraction).
    """
    validated = validate_java_version(java_version)
    resolved_runtime = runtime_dir.resolve()
    use_system_marker = resolved_runtime / ".use_system_java"
    java_dir = resolved_runtime / "java"
    version_file = java_dir / ".version"

    checker = check_system_java if system_java_checker is None else system_java_checker
    if prefer_system_java and checker(validated):
        atomic_write_bytes(use_system_marker, validated.encode("utf-8"))
        system_java = shutil.which("java")
        return Path(system_java) if system_java else Path(executable_name("java"))

    _unlink_quietly(use_system_marker)

    target_os = (
        detect_adoptium_platform()[0]
        if os_name is None
        else _OS_MAP.get(os_name.strip().lower(), "")
    )
    if not target_os:
        raise RuntimeSetupError(f"Unsupported Adoptium OS identifier: {os_name!r}.")
    java_bin_name = "java.exe" if target_os == "windows" else executable_name("java")
    java_exe = java_dir / "bin" / java_bin_name

    if java_exe.is_file() and get_installed_java_version(resolved_runtime) == validated:
        return java_exe

    asset = fetch_adoptium_asset(
        validated,
        session=session,
        os_name=target_os,
        arch=arch,
        timeout=metadata_timeout,
    )

    resolved_runtime.mkdir(parents=True, exist_ok=True)
    archive_suffix = (
        ".tar.gz"
        if asset.filename.lower().endswith(".tar.gz")
        else (Path(asset.filename).suffix or ".zip")
    )
    tmp_archive: Path | None = None
    tmp_extract: Path | None = None

    try:
        fd, raw_archive = tempfile.mkstemp(
            dir=resolved_runtime,
            prefix=f".jdk-{validated}-",
            suffix=archive_suffix,
        )
        os.close(fd)
        tmp_archive = Path(raw_archive)

        download_and_verify(
            asset.download_url,
            tmp_archive,
            expected_sha256=asset.sha256,
            require_checksum=True,
            session=session,
            timeout=download_timeout,
            on_progress=on_progress,
        )

        tmp_extract = Path(tempfile.mkdtemp(dir=resolved_runtime, prefix=f".jdk-{validated}-ext-"))
        _extract_jdk_archive(
            tmp_archive,
            tmp_extract,
            filename=asset.filename,
            max_total_bytes=max_extracted_bytes,
        )

        extracted_root = _locate_extracted_jdk_root(tmp_extract, java_bin_name=java_bin_name)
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


def _enable_embed_site_packages(runtime_dir: Path) -> None:
    pth_files = sorted(runtime_dir.glob("python*._pth"))
    if not pth_files:
        return
    pth_file = pth_files[0]
    content = pth_file.read_text(encoding="utf-8")
    updated = content.replace("#import site", "import site")
    if updated != content:
        atomic_write_bytes(pth_file, updated.encode("utf-8"))


def ensure_embedded_python(
    runtime_dir: Path,
    *,
    session: HttpGetter | None = None,
    python_url: str = PYTHON_EMBED_URL,
    python_sha256: str | None = PYTHON_EMBED_SHA256,
    require_python_sha256: bool = True,
    get_pip_url: str = GET_PIP_URL,
    get_pip_sha256: str | None = None,
    require_pip_sha256: bool = False,
    install_pip: bool = True,
    download_timeout: tuple[float, float] = (10.0, 300.0),
    pip_timeout: float = 300.0,
    max_extracted_bytes: int = DEFAULT_MAX_PYTHON_EMBED_BYTES,
    runner: Callable[..., Any] | None = None,
    on_progress: ProgressCallback | None = None,
) -> Path:
    """Download, SHA-256 verify, and safely extract the Windows embeddable Python runtime.

    Always removes temporary zip archives and ``get-pip.py`` inside ``try/finally``.
    """
    resolved_runtime = runtime_dir.resolve()
    python_exe = resolved_runtime / "python.exe"
    if python_exe.is_file():
        return python_exe

    resolved_runtime.mkdir(parents=True, exist_ok=True)
    tmp_zip: Path | None = None
    tmp_get_pip: Path | None = None

    try:
        fd, raw_zip = tempfile.mkstemp(
            dir=resolved_runtime,
            prefix=".python-embed-",
            suffix=".zip",
        )
        os.close(fd)
        tmp_zip = Path(raw_zip)

        download_and_verify(
            python_url,
            tmp_zip,
            expected_sha256=python_sha256,
            require_checksum=require_python_sha256,
            session=session,
            timeout=download_timeout,
            max_bytes=max_extracted_bytes,
            on_progress=on_progress,
        )

        safe_extract_zip(
            tmp_zip,
            resolved_runtime,
            max_total_bytes=max_extracted_bytes,
        )
        _enable_embed_site_packages(resolved_runtime)

        if install_pip:
            pip_fd, raw_pip = tempfile.mkstemp(
                dir=resolved_runtime,
                prefix=".get-pip-",
                suffix=".py",
            )
            os.close(pip_fd)
            tmp_get_pip = Path(raw_pip)

            download_and_verify(
                get_pip_url,
                tmp_get_pip,
                expected_sha256=get_pip_sha256,
                require_checksum=require_pip_sha256,
                session=session,
                timeout=download_timeout,
                max_bytes=32 * 1024 * 1024,
            )

            run_fn = subprocess.run if runner is None else runner
            try:
                run_fn(
                    [str(python_exe.resolve()), tmp_get_pip.name],
                    cwd=str(resolved_runtime),
                    timeout=pip_timeout,
                    check=True,
                )
            except (OSError, subprocess.SubprocessError) as exc:
                raise RuntimeSetupError(
                    f"Failed to install pip into embedded Python: {exc}"
                ) from exc

        return python_exe
    finally:
        if tmp_zip is not None:
            _unlink_quietly(tmp_zip)
        if tmp_get_pip is not None:
            _unlink_quietly(tmp_get_pip)


__all__ = [
    "ADOPTIUM_ASSETS_URL_TEMPLATE",
    "AdoptiumAsset",
    "ChecksumMismatchError",
    "DEFAULT_DOWNLOAD_TIMEOUT",
    "DEFAULT_MAX_ARCHIVE_DOWNLOAD_BYTES",
    "DEFAULT_MAX_JDK_BYTES",
    "DEFAULT_MAX_PYTHON_EMBED_BYTES",
    "DEFAULT_METADATA_TIMEOUT",
    "GET_PIP_URL",
    "HttpGetter",
    "PYTHON_EMBED_SHA256",
    "PYTHON_EMBED_URL",
    "PYTHON_VERSION",
    "ProgressCallback",
    "RuntimeSetupError",
    "check_system_java",
    "detect_adoptium_platform",
    "download_and_verify",
    "ensure_embedded_python",
    "ensure_java_runtime",
    "fetch_adoptium_asset",
    "get_installed_java_version",
    "safe_extract_tar_gz",
]
