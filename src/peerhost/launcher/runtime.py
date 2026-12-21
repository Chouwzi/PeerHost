"""Portable runtime provisioning (Windows embedded Python and cross-platform Adoptium JDK).

All downloaded archives are streamed to temporary files, verified against SHA-256
checksums before extraction, extracted with path-traversal/symlink/size defenses,
and cleaned up unconditionally inside ``try/finally`` blocks.
"""

from __future__ import annotations

import contextlib
import gzip
import hashlib
import json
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
from collections.abc import Callable, Mapping, MutableMapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Protocol, cast

import requests

from peerhost.shared.files import (
    DEFAULT_MAX_ZIP_FILES,
    HASH_CHUNK_SIZE,
    atomic_write_bytes,
    is_valid_sha256,
    safe_extract_zip,
    sha256_file,
    unlink_quietly,
    verify_sha256,
)
from peerhost.shared.paths import (
    PathTraversalError,
    executable_name,
    has_symlink_component,
    normalize_rel_path,
    resolve_within,
    validate_java_version,
)
from peerhost.shared.process import sanitized_subprocess_env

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
ALLOWED_PYTHON_HOSTS: frozenset[str] = frozenset({"www.python.org"})
ALLOWED_PIP_HOSTS: frozenset[str] = frozenset({"bootstrap.pypa.io"})
ALLOWED_ADOPTIUM_METADATA_HOSTS: frozenset[str] = frozenset({"api.adoptium.net", "adoptium.net"})
ALLOWED_ADOPTIUM_DOWNLOAD_HOSTS: frozenset[str] = frozenset(
    {
        "api.adoptium.net",
        "adoptium.net",
        "github.com",
        "objects.githubusercontent.com",
        "release-assets.githubusercontent.com",
    }
)
DEFAULT_MAX_JDK_BYTES: int = 1024 * 1024 * 1024  # 1 GiB
DEFAULT_MAX_PYTHON_EMBED_BYTES: int = 128 * 1024 * 1024  # 128 MiB
DEFAULT_MAX_ARCHIVE_DOWNLOAD_BYTES: int = 512 * 1024 * 1024  # 512 MiB
DEFAULT_MAX_METADATA_JSON_BYTES: int = 1 * 1024 * 1024  # 1 MiB
DEFAULT_MAX_REDIRECTS: int = 5
DEFAULT_METADATA_TIMEOUT: float = 30.0
DEFAULT_DOWNLOAD_TIMEOUT: tuple[float, float] = (10.0, 600.0)
_MAX_TAR_EXTENDED_HEADER_BYTES: int = 64 * 1024  # 64 KiB
_TAR_METADATA_HEADROOM_BYTES: int = 32 * 1024 * 1024  # 32 MiB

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
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_CONTROL_OR_SPACE_RE = re.compile(r"[\s\x00-\x1f\x7f-\x9f]")
_STRIPPED_REDIRECT_HEADERS: frozenset[str] = frozenset({"x-api-key", "authorization"})
_REDIRECT_STATUS_CODES: frozenset[int] = frozenset({301, 302, 303, 307, 308})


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
        allow_redirects: bool = False,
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


def _new_hardened_session() -> requests.Session:
    """Create a ``requests.Session`` ignoring proxy/netrc env vars and gzip amplification."""
    session = requests.Session()
    session.trust_env = False
    headers = getattr(session, "headers", None)
    if isinstance(headers, MutableMapping):
        headers["Accept-Encoding"] = "identity"
    return session


def _lookup_header_ci(headers: Mapping[str, str], name: str) -> str | None:
    target = name.lower()
    for key, value in headers.items():
        if key.lower() == target:
            return value
    return None


def _parse_content_length(headers: Mapping[str, str]) -> int | None:
    raw = _lookup_header_ci(headers, "content-length")
    if raw is None:
        return None
    try:
        parsed = int(raw.strip())
    except (ValueError, AttributeError):
        return None
    return parsed if parsed >= 0 else None


def _close_quietly(response: Any) -> None:
    close_fn = getattr(response, "close", None)
    if callable(close_fn):
        with contextlib.suppress(Exception):
            close_fn()


def _strip_auth_headers(headers: Mapping[str, str] | None) -> dict[str, str] | None:
    if headers is None:
        return None
    return {
        key: value
        for key, value in headers.items()
        if key.lower() not in _STRIPPED_REDIRECT_HEADERS
    }


def _ensure_private_dir(path: Path) -> None:
    """Create ``path`` if absent, setting ``0o700`` on newly created POSIX directories."""
    existed = path.exists()
    path.mkdir(mode=0o700, parents=True, exist_ok=True)
    if not existed and os.name == "posix":
        with contextlib.suppress(OSError):
            os.chmod(path, 0o700)


def _host_matches_allowlist(hostname: str, allowed_hosts: frozenset[str]) -> bool:
    """Return ``True`` when ``hostname`` matches an entry in ``allowed_hosts`` (exact or suffix)."""
    folded = hostname.strip().rstrip(".").lower()
    if not folded:
        return False
    for raw_entry in allowed_hosts:
        cleaned = raw_entry.strip().rstrip(".").lower()
        if not cleaned:
            continue
        if cleaned.startswith("."):
            suffix = cleaned.lstrip(".")
            if not suffix:
                continue
            if folded.endswith(f".{suffix}") and len(folded) > len(suffix) + 1:
                return True
        elif folded == cleaned or folded.endswith(f".{cleaned}"):
            return True
    return False


def _require_https_url(
    url: str,
    *,
    label: str = "download URL",
    allowed_hosts: frozenset[str] | None = None,
) -> str:
    if not isinstance(url, str) or not url or _CONTROL_OR_SPACE_RE.search(url) or "\\" in url:
        raise RuntimeSetupError(f"Refusing invalid {label}: {url!r}.")
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        raise RuntimeSetupError(f"Refusing non-HTTPS {label}: {url!r}.")
    if parsed.username is not None or parsed.password is not None:
        raise RuntimeSetupError(f"Refusing {label} with embedded credentials: {url!r}.")
    try:
        _ = parsed.port
    except ValueError as exc:
        raise RuntimeSetupError(f"Refusing {label} with invalid port: {url!r}.") from exc
    if allowed_hosts is not None and not _host_matches_allowlist(parsed.hostname, allowed_hosts):
        raise RuntimeSetupError(
            f"Refusing {label} with disallowed host {parsed.hostname!r}: {url!r}."
        )
    return url


def _get_https_with_redirects(
    session: HttpGetter,
    url: str,
    *,
    params: Mapping[str, str] | None = None,
    headers: Mapping[str, str] | None = None,
    stream: bool = False,
    timeout: float | tuple[float, float] | None = None,
    max_redirects: int = DEFAULT_MAX_REDIRECTS,
    label: str = "download URL",
    allowed_hosts: frozenset[str] | None = None,
) -> Any:
    """Perform an HTTPS-only GET with bounded manual redirects and auth-header stripping."""
    current_url = _require_https_url(url, label=label, allowed_hosts=allowed_hosts)
    current_params = params
    safe_headers = _strip_auth_headers(headers)

    for hop in range(max_redirects + 1):
        safe_headers = _strip_auth_headers(safe_headers)
        response = session.get(
            current_url,
            params=current_params,
            headers=safe_headers,
            stream=stream,
            timeout=timeout,
            allow_redirects=False,
        )
        status = getattr(response, "status_code", None)
        if isinstance(status, int) and 300 <= status < 400:
            resp_headers = getattr(response, "headers", {}) or {}
            location = _lookup_header_ci(resp_headers, "location")
            _close_quietly(response)
            if hop >= max_redirects:
                raise RuntimeSetupError(
                    f"Too many redirects (exceeded {max_redirects}) while fetching {url!r}."
                )
            if status not in _REDIRECT_STATUS_CODES or not isinstance(location, str):
                raise RuntimeSetupError(
                    f"Unsupported HTTP {status} redirect without Location for {current_url!r}."
                )
            if _CONTROL_CHAR_RE.search(location) or not location.strip():
                raise RuntimeSetupError(
                    f"Invalid redirect Location header for {current_url!r}."
                )
            next_url = urllib.parse.urljoin(current_url, location.strip())
            current_url = _require_https_url(
                next_url, label="redirect target URL", allowed_hosts=allowed_hosts
            )
            current_params = None
            continue
        return response

    raise RuntimeSetupError(
        f"Too many redirects (exceeded {max_redirects}) while fetching {url!r}."
    )


def _read_response_bytes_bounded(
    response: Any,
    *,
    max_bytes: int,
    label: str,
) -> bytes:
    """Read an HTTP response stream into memory while enforcing a hard byte ceiling."""
    resp_headers = getattr(response, "headers", {}) or {}
    declared_len = _parse_content_length(resp_headers)
    if declared_len is not None and declared_len > max_bytes:
        raise RuntimeSetupError(f"{label} exceeds maximum allowed size ({max_bytes} bytes).")
    buf = bytearray()
    for chunk in response.iter_content(chunk_size=HASH_CHUNK_SIZE):
        if not chunk:
            continue
        if len(buf) + len(chunk) > max_bytes:
            raise RuntimeSetupError(f"{label} exceeds maximum allowed size ({max_bytes} bytes).")
        buf.extend(chunk)
    return bytes(buf)


def _rmtree_quietly(path: Path) -> None:
    with contextlib.suppress(OSError):
        if path.is_symlink():
            path.unlink(missing_ok=True)
        elif path.exists():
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
    max_bytes: int | None = None,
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

    limit = DEFAULT_MAX_METADATA_JSON_BYTES if max_bytes is None else max_bytes
    if isinstance(limit, bool) or limit < 0:
        raise ValueError("max_bytes must be non-negative.")

    url = ADOPTIUM_ASSETS_URL_TEMPLATE.format(version=validated_version)
    params = {
        "architecture": target_arch,
        "image_type": "jdk",
        "os": target_os,
        "vendor": "eclipse",
    }

    owns_session = session is None
    active_session: HttpGetter = _new_hardened_session() if session is None else session
    try:
        with _get_https_with_redirects(
            active_session,
            url,
            params=params,
            stream=True,
            timeout=timeout,
            label="Adoptium metadata URL",
            allowed_hosts=ALLOWED_ADOPTIUM_METADATA_HOSTS,
        ) as response:
            response.raise_for_status()
            raw_bytes = _read_response_bytes_bounded(
                response,
                max_bytes=limit,
                label="Adoptium metadata response",
            )
        payload = json.loads(raw_bytes.decode("utf-8"))
    except requests.RequestException as exc:
        raise RuntimeSetupError(
            f"Failed to query Adoptium metadata for Java {validated_version}: {exc}"
        ) from exc
    except (ValueError, UnicodeDecodeError) as exc:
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
    _require_https_url(
        link,
        label="Adoptium download link",
        allowed_hosts=ALLOWED_ADOPTIUM_DOWNLOAD_HOSTS,
    )

    if not isinstance(checksum, str) or not is_valid_sha256(checksum):
        raise ChecksumMismatchError(
            "Adoptium asset metadata did not provide a valid 64-hex SHA-256 checksum."
        )
    if not isinstance(filename, str) or not filename.strip():
        filename = f"adoptium-jdk-{validated_version}-{target_os}-{target_arch}.zip"

    size = (
        raw_size
        if isinstance(raw_size, int) and not isinstance(raw_size, bool) and raw_size >= 0
        else None
    )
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
    allowed_hosts: frozenset[str] | None = None,
) -> str:
    """Download ``url`` over HTTPS to a sibling temp file, verify SHA-256, and replace atomically.

    Removes the temporary file on any error or checksum mismatch so untrusted bytes
    never reach ``dest_path``.
    """
    _require_https_url(url, allowed_hosts=allowed_hosts)
    if isinstance(chunk_size, bool) or chunk_size <= 0:
        raise ValueError("chunk_size must be a positive integer.")
    if max_bytes is not None and (isinstance(max_bytes, bool) or max_bytes < 0):
        raise ValueError("max_bytes must be non-negative.")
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
    elif not is_valid_sha256(expected_sha256):
        raise ValueError("expected_sha256 must be a valid 64-character hexadecimal SHA-256 string.")

    dest_path.parent.mkdir(parents=True, exist_ok=True)
    if dest_path.is_symlink():
        raise PathTraversalError(f"Refusing to overwrite symlink destination: {dest_path}")

    owns_session = session is None
    active_session: HttpGetter = _new_hardened_session() if session is None else session
    tmp_path: Path | None = None
    hasher = hashlib.sha256()
    downloaded = 0

    try:
        with _get_https_with_redirects(
            active_session,
            url,
            stream=True,
            timeout=timeout,
            label="download URL",
            allowed_hosts=allowed_hosts,
        ) as response:
            response.raise_for_status()
            total_size = _parse_content_length(getattr(response, "headers", {}) or {})
            if max_bytes is not None and total_size is not None and total_size > max_bytes:
                raise RuntimeSetupError(
                    f"Remote file exceeds maximum allowed size ({max_bytes} bytes): {url!r}."
                )

            with tempfile.NamedTemporaryFile(
                mode="wb",
                dir=dest_path.parent,
                prefix=".ph-",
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

        if dest_path.is_symlink():
            raise PathTraversalError(f"Refusing to overwrite symlink destination: {dest_path}")
        os.replace(tmp_path, dest_path)
        tmp_path = None
        return actual_sha256
    except requests.RequestException as exc:
        raise RuntimeSetupError(f"Failed to download {url}: {exc}") from exc
    finally:
        if tmp_path is not None:
            unlink_quietly(tmp_path)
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
    override_target: str | None = None,
) -> Path:
    """Resolve ``link_path`` hop-by-hop ensuring every step stays strictly within ``resolved_dest``.

    Uses POSIX segment-by-segment queue expansion so reverse-order symlink chains,
    symlink loops (which ``Path.resolve(strict=False)`` may silently stop expanding on
    POSIX), intermediate escapes, links targeting ``resolved_dest`` itself, and
    dangling escaping links are all rejected.

    When ``override_target`` is provided, substitutes that target when visiting
    ``link_path`` so symlinks can be pre-validated before calling ``os.symlink``.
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
        if override_target is not None and next_path == link_path:
            hops += 1
            if hops > max_hops:
                raise PathTraversalError(f"TAR archive contains symlink loop: {link_path}")
            raw_target = override_target
        elif next_path.is_symlink():
            hops += 1
            if hops > max_hops:
                raise PathTraversalError(f"TAR archive contains symlink loop: {link_path}")
            try:
                raw_target = os.readlink(next_path)
            except OSError as exc:
                raise PathTraversalError(
                    f"TAR archive symlink could not be inspected: {next_path}"
                ) from exc
        else:
            prefix = next_path
            continue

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

    if prefix == resolved_dest or not prefix.is_relative_to(resolved_dest):
        raise PathTraversalError(f"TAR archive contains escaping symlink: {link_path}")
    return prefix


def _validate_tree_symlinks_within(root: Path) -> None:
    """Verify every symlink beneath ``root`` resolves strictly inside ``root``."""
    if root.is_symlink():
        raise PathTraversalError(f"Extracted root directory must not be a symlink: {root}")
    resolved_root = root.resolve()
    for dirpath, dirnames, filenames in os.walk(resolved_root, followlinks=False):
        current_dir = Path(dirpath)
        for name in (*dirnames, *filenames):
            entry = current_dir / name
            if entry.is_symlink():
                _resolve_symlink_strictly_within(entry, resolved_dest=resolved_root)


def _cleanup_partial_tar_extraction(created_files: list[Path], created_dirs: list[Path]) -> None:
    for path in reversed(created_files):
        unlink_quietly(path)
    for directory in reversed(created_dirs):
        with contextlib.suppress(OSError):
            directory.rmdir()


class _BoundedGzipStream:
    """Byte-counting wrapper around ``gzip.GzipFile`` enforcing a hard decompressed ceiling."""

    def __init__(self, raw: gzip.GzipFile, *, max_bytes: int) -> None:
        self._raw = raw
        self._max_bytes = max_bytes
        self._bytes_read = 0

    def readable(self) -> bool:
        return True

    def seekable(self) -> bool:
        return True

    def tell(self) -> int:
        return int(self._raw.tell())

    def read(self, size: int = -1) -> bytes:
        remaining = self._max_bytes - self._bytes_read
        if remaining < 0:
            raise ValueError(
                "TAR.GZ decompressed stream exceeds maximum allowed size "
                f"({self._max_bytes} bytes)."
            )
        to_read = remaining + 1 if size < 0 else min(size, remaining + 1)
        chunk = self._raw.read(to_read)
        self._bytes_read += len(chunk)
        if self._bytes_read > self._max_bytes:
            raise ValueError(
                "TAR.GZ decompressed stream exceeds maximum allowed size "
                f"({self._max_bytes} bytes)."
            )
        return chunk

    def seek(self, offset: int, whence: int = os.SEEK_SET) -> int:
        current = int(self._raw.tell())
        if whence == os.SEEK_SET:
            target = offset
        elif whence == os.SEEK_CUR:
            target = current + offset
        else:
            raise ValueError("Unsupported seek whence for bounded gzip stream.")
        if target < 0:
            raise ValueError("Negative seek position.")
        if target > self._max_bytes:
            raise ValueError(
                "TAR.GZ decompressed stream exceeds maximum allowed size "
                f"({self._max_bytes} bytes)."
            )
        if target > current:
            delta = target - current
            if self._bytes_read + delta > self._max_bytes:
                raise ValueError(
                    "TAR.GZ decompressed stream exceeds maximum allowed size "
                    f"({self._max_bytes} bytes)."
                )
            self._bytes_read += delta
        return int(self._raw.seek(target, os.SEEK_SET))

    def close(self) -> None:
        self._raw.close()

    def __enter__(self) -> _BoundedGzipStream:
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()


class _StrictTarInfo(tarfile.TarInfo):
    """Hardened ``TarInfo`` rejecting XGLTYPE, GNU sparse, and oversized metadata headers."""

    def _proc_member(self, tarfile_obj: tarfile.TarFile) -> tarfile.TarInfo:
        if self.type == tarfile.XGLTYPE:
            raise ValueError("TAR archive contains disallowed global PAX header (XGLTYPE).")
        if self.type == tarfile.GNUTYPE_SPARSE:
            raise ValueError("TAR archive contains disallowed GNU sparse member.")
        if self.type in (
            tarfile.XHDTYPE,
            tarfile.SOLARIS_XHDTYPE,
            tarfile.GNUTYPE_LONGNAME,
            tarfile.GNUTYPE_LONGLINK,
        ) and (self.size < 0 or self.size > _MAX_TAR_EXTENDED_HEADER_BYTES):
            raise ValueError(
                "TAR archive metadata header exceeds maximum allowed size "
                f"({_MAX_TAR_EXTENDED_HEADER_BYTES} bytes)."
            )
        member: tarfile.TarInfo = super()._proc_member(tarfile_obj)  # type: ignore[misc]
        pax_headers = getattr(member, "pax_headers", None)
        if isinstance(pax_headers, Mapping):
            for key in pax_headers:
                if isinstance(key, str) and key.startswith("GNU.sparse."):
                    raise ValueError(
                        f"TAR archive contains disallowed GNU sparse PAX header: {key!r}."
                    )
        if getattr(member, "sparse", None) is not None or member.type == tarfile.GNUTYPE_SPARSE:
            raise ValueError("TAR archive contains disallowed GNU sparse member.")
        return member

    def _proc_pax(self, tarfile_obj: tarfile.TarFile) -> tarfile.TarInfo:
        if self.type == tarfile.XGLTYPE:
            raise ValueError("TAR archive contains disallowed global PAX header (XGLTYPE).")
        if self.size < 0 or self.size > _MAX_TAR_EXTENDED_HEADER_BYTES:
            raise ValueError(
                "TAR archive PAX header exceeds maximum allowed size "
                f"({_MAX_TAR_EXTENDED_HEADER_BYTES} bytes)."
            )
        return super()._proc_pax(tarfile_obj)  # type: ignore[misc, no-any-return]

    def _proc_gnusparse_00(self, *args: Any, **kwargs: Any) -> Any:
        raise ValueError("TAR archive contains disallowed GNU sparse PAX header.")

    def _proc_gnusparse_01(self, *args: Any, **kwargs: Any) -> Any:
        raise ValueError("TAR archive contains disallowed GNU sparse PAX header.")

    def _proc_gnusparse_10(self, *args: Any, **kwargs: Any) -> Any:
        raise ValueError("TAR archive contains disallowed GNU sparse PAX header.")

    def _proc_sparse(self, *args: Any, **kwargs: Any) -> Any:
        raise ValueError("TAR archive contains disallowed GNU sparse member.")


def safe_extract_tar_gz(
    archive_path: Path,
    dest_dir: Path,
    *,
    max_total_bytes: int = DEFAULT_MAX_JDK_BYTES,
    max_files: int = DEFAULT_MAX_ZIP_FILES,
) -> list[Path]:
    """Extract a ``.tar.gz`` archive into ``dest_dir`` without calling ``extractall()``.

    Streams entries via ``archive.next()`` (clearing ``archive.members`` each iteration
    to avoid unbounded metadata buffering), wraps the underlying gzip stream with a
    hard decompressed byte cap (``max_total_bytes + 32 MiB`` metadata headroom),
    rejects ``XGLTYPE``/``GNUTYPE_SPARSE``/``GNU.sparse.*`` and oversized extended
    headers, counts directory and root entries toward ``max_files``, pre-validates
    symlinks before calling ``os.symlink()``, and blocks tar-slip traversal, special
    nodes, unsafe hardlinks, and extraction through symlink parents.
    """
    if (
        isinstance(max_total_bytes, bool)
        or not isinstance(max_total_bytes, int)
        or max_total_bytes < 0
    ):
        raise ValueError("max_total_bytes must be non-negative.")
    if isinstance(max_files, bool) or not isinstance(max_files, int) or max_files < 0:
        raise ValueError("max_files must be non-negative.")

    dest_dir.mkdir(parents=True, exist_ok=True)
    resolved_dest = dest_dir.resolve()
    extracted: list[Path] = []
    created_files: list[Path] = []
    created_dirs: list[Path] = []
    created_symlinks: list[Path] = []
    file_count = 0
    total_bytes = 0

    def _ensure_dir_tracked(directory: Path) -> None:
        missing: list[Path] = []
        cursor = directory
        while cursor != resolved_dest and not cursor.exists():
            if cursor.is_symlink():
                raise PathTraversalError(
                    f"TAR archive attempts write through symlink parent: {cursor}"
                )
            missing.append(cursor)
            cursor = cursor.parent
        for new_dir in reversed(missing):
            new_dir.mkdir()
            created_dirs.append(new_dir)

    try:
        with (
            gzip.GzipFile(filename=archive_path, mode="rb") as raw_gz,
            _BoundedGzipStream(
                raw_gz, max_bytes=max_total_bytes + _TAR_METADATA_HEADROOM_BYTES
            ) as bounded_gz,
            tarfile.open(
                fileobj=cast(Any, bounded_gz),
                mode="r:",
                tarinfo=_StrictTarInfo,
            ) as archive,
        ):
            while (member := archive.next()) is not None:
                try:
                    file_count += 1
                    if file_count > max_files:
                        raise ValueError(f"TAR archive exceeds maximum file count ({max_files}).")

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
                        resolve_within(resolved_dest, normalized, reject_symlinks=True)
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
                        # Pre-validate before calling os.symlink so escaping links never touch disk.
                        _resolve_symlink_strictly_within(
                            candidate,
                            resolved_dest=resolved_dest,
                            override_target=link_name,
                        )
                        _ensure_dir_tracked(candidate.parent)
                        existed_before = candidate.exists() or candidate.is_symlink()
                        if existed_before:
                            candidate.unlink()
                        os.symlink(link_name, candidate)
                        if not existed_before:
                            created_files.append(candidate)
                        extracted.append(candidate)
                        created_symlinks.append(candidate)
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
                        if has_symlink_component(resolved_dest, norm_link):
                            raise PathTraversalError(
                                f"TAR archive hardlink targets or traverses a symlink: "
                                f"{raw_name!r} -> {link_name!r}"
                            )
                        link_dest = resolve_within(resolved_dest, norm_link, reject_symlinks=True)
                        if not link_dest.is_file() or link_dest.is_symlink():
                            raise PathTraversalError(
                                f"TAR archive hardlink targets invalid entry: "
                                f"{raw_name!r} -> {link_name!r}"
                            )
                        if candidate.is_dir() and not candidate.is_symlink():
                            raise PathTraversalError(
                                f"TAR archive hardlink collides with directory: {raw_name!r}"
                            )
                        _ensure_dir_tracked(candidate.parent)
                        existed_before = candidate.exists() or candidate.is_symlink()
                        if existed_before:
                            candidate.unlink()
                        os.link(link_dest, candidate)
                        if not existed_before:
                            created_files.append(candidate)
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
                        resolve_within(resolved_dest, normalized, reject_symlinks=True)

                    if member.size < 0 or total_bytes + member.size > max_total_bytes:
                        raise ValueError(
                            "TAR archive exceeds maximum decompressed size "
                            f"({max_total_bytes} bytes)."
                        )

                    source = archive.extractfile(member)
                    if source is None:
                        continue

                    _ensure_dir_tracked(candidate.parent)
                    if _has_symlink_ancestor(candidate.parent, stop_at=resolved_dest):
                        raise PathTraversalError(
                            f"TAR archive attempts write through symlink parent: {raw_name!r}"
                        )
                    existed_before = candidate.exists() or candidate.is_symlink()
                    tmp_path: Path | None = None
                    try:
                        with (
                            source,
                            tempfile.NamedTemporaryFile(
                                mode="wb",
                                dir=candidate.parent,
                                prefix=".ph-",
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
                        if _has_symlink_ancestor(candidate.parent, stop_at=resolved_dest):
                            raise PathTraversalError(
                                f"TAR archive attempts write through symlink parent: {raw_name!r}"
                            )
                        os.replace(tmp_path, candidate)
                        tmp_path = None
                    finally:
                        if tmp_path is not None:
                            unlink_quietly(tmp_path)

                    if not existed_before:
                        created_files.append(candidate)
                    extracted.append(candidate)
                finally:
                    cached_members = getattr(archive, "members", None)
                    if isinstance(cached_members, list):
                        cached_members.clear()

        for link_path in created_symlinks:
            if link_path.is_symlink():
                _resolve_symlink_strictly_within(link_path, resolved_dest=resolved_dest)
    except BaseException:
        _cleanup_partial_tar_extraction(created_files, created_dirs)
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
    entries: list[Path] = []
    for entry in sorted(extract_dir.iterdir()):
        if entry.is_symlink():
            raise PathTraversalError(
                f"Extracted JDK archive contains disallowed top-level symlink: {entry.name!r}."
            )
        if entry.is_dir():
            entries.append(entry)
    if not entries:
        raise RuntimeSetupError("Extracted JDK archive did not contain a top-level directory.")
    root = entries[0]
    contents_dir = root / "Contents"
    if contents_dir.is_symlink():
        raise PathTraversalError("Extracted JDK Contents directory must not be a symlink.")
    macos_home = contents_dir / "Home"
    if macos_home.is_symlink():
        raise PathTraversalError("Extracted JDK Contents/Home directory must not be a symlink.")
    macos_bin = macos_home / "bin"
    if macos_bin.is_symlink():
        raise PathTraversalError("Extracted JDK Contents/Home/bin directory must not be a symlink.")
    if macos_home.is_dir() and (macos_bin / java_bin_name).is_file():
        return macos_home
    root_bin = root / "bin"
    if root_bin.is_symlink():
        raise PathTraversalError("Extracted JDK bin directory must not be a symlink.")
    if (root_bin / java_bin_name).is_file():
        return root
    return root


def get_installed_java_version(runtime_dir: Path) -> str | None:
    """Return the installed portable Java major version from ``runtime/java/.version``."""
    java_dir = runtime_dir / "java"
    version_file = java_dir / ".version"
    if java_dir.is_symlink() or version_file.is_symlink() or not version_file.is_file():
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
            env=sanitized_subprocess_env(strip_java_opts=True),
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
        _ensure_private_dir(resolved_runtime)
        if use_system_marker.is_symlink():
            raise PathTraversalError(
                f"Refusing to write symlinked Java marker: {use_system_marker}"
            )
        atomic_write_bytes(use_system_marker, validated.encode("utf-8"))
        system_java = shutil.which("java")
        return Path(system_java) if system_java else Path(executable_name("java"))

    unlink_quietly(use_system_marker)

    target_os = (
        detect_adoptium_platform()[0]
        if os_name is None
        else _OS_MAP.get(os_name.strip().lower(), "")
    )
    if not target_os:
        raise RuntimeSetupError(f"Unsupported Adoptium OS identifier: {os_name!r}.")
    java_bin_name = "java.exe" if target_os == "windows" else "java"
    java_exe = java_dir / "bin" / java_bin_name

    if java_dir.is_symlink():
        raise PathTraversalError(f"Java runtime directory must not be a symlink: {java_dir}")
    if (
        not (java_dir / "bin").is_symlink()
        and java_exe.is_file()
        and get_installed_java_version(resolved_runtime) == validated
    ):
        return java_exe

    asset = fetch_adoptium_asset(
        validated,
        session=session,
        os_name=target_os,
        arch=arch,
        timeout=metadata_timeout,
    )

    _ensure_private_dir(resolved_runtime)
    archive_suffix = (
        ".tar.gz"
        if asset.filename.lower().endswith(".tar.gz")
        else (Path(asset.filename).suffix or ".zip")
    )
    tmp_archive: Path | None = None
    tmp_extract: Path | None = None
    backup_parent: Path | None = None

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
            allowed_hosts=ALLOWED_ADOPTIUM_DOWNLOAD_HOSTS,
        )

        tmp_extract = Path(tempfile.mkdtemp(dir=resolved_runtime, prefix=f".jdk-{validated}-ext-"))
        _extract_jdk_archive(
            tmp_archive,
            tmp_extract,
            filename=asset.filename,
            max_total_bytes=max_extracted_bytes,
        )

        extracted_root = _locate_extracted_jdk_root(tmp_extract, java_bin_name=java_bin_name)
        # Validate all symlinks stay strictly inside extracted_root BEFORE shifting depth via move.
        _validate_tree_symlinks_within(extracted_root)

        if java_dir.is_symlink():
            raise PathTraversalError(f"Refusing to replace symlinked Java directory: {java_dir}")
        backup_dir: Path | None = None
        if java_dir.exists():
            if not java_dir.is_dir():
                raise PathTraversalError(
                    f"Refusing to replace non-directory Java path: {java_dir}"
                )
            backup_parent = Path(tempfile.mkdtemp(dir=resolved_runtime, prefix=".jdk-old-"))
            backup_dir = backup_parent / "java"
            shutil.move(str(java_dir), str(backup_dir))

        try:
            shutil.move(str(extracted_root), str(java_dir))
            if java_dir.is_symlink():
                raise PathTraversalError(
                    f"Installed Java directory must not be a symlink: {java_dir}"
                )
            # Defense-in-depth re-validation against the final java_dir anchor.
            _validate_tree_symlinks_within(java_dir)
            if version_file.is_symlink():
                raise PathTraversalError(
                    f"Refusing to write symlinked Java version file: {version_file}"
                )
            atomic_write_bytes(version_file, validated.encode("utf-8"))
        except BaseException:
            _rmtree_quietly(java_dir)
            if backup_dir is not None and backup_dir.exists() and not java_dir.exists():
                with contextlib.suppress(OSError):
                    shutil.move(str(backup_dir), str(java_dir))
            raise

        return java_exe
    finally:
        if tmp_archive is not None:
            unlink_quietly(tmp_archive)
        if tmp_extract is not None:
            _rmtree_quietly(tmp_extract)
        if backup_parent is not None:
            _rmtree_quietly(backup_parent)


def _enable_embed_site_packages(runtime_dir: Path) -> None:
    pth_files = sorted(runtime_dir.glob("python*._pth"))
    if not pth_files:
        return
    pth_file = pth_files[0]
    if pth_file.is_symlink():
        raise PathTraversalError(f"Embedded Python ._pth file must not be a symlink: {pth_file}")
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
    if python_exe.is_symlink():
        raise PathTraversalError(f"Embedded Python executable must not be a symlink: {python_exe}")
    if python_exe.is_file():
        return python_exe

    _ensure_private_dir(resolved_runtime)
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
            allowed_hosts=ALLOWED_PYTHON_HOSTS,
        )

        safe_extract_zip(
            tmp_zip,
            resolved_runtime,
            max_total_bytes=max_extracted_bytes,
        )
        _enable_embed_site_packages(resolved_runtime)

        if install_pip:
            if get_pip_sha256 is None and not require_pip_sha256:
                logger.warning(
                    "SECURITY WARNING: Downloading %s without a pinned SHA-256 "
                    "(PEERHOST_GET_PIP_SHA256 / get_pip_sha256). Pin get_pip_sha256 in "
                    "launcher.json for supply-chain integrity.",
                    get_pip_url,
                )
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
                allowed_hosts=ALLOWED_PIP_HOSTS,
            )

            run_fn = subprocess.run if runner is None else runner
            try:
                run_fn(
                    [str(python_exe.resolve()), tmp_get_pip.name],
                    cwd=str(resolved_runtime),
                    env=sanitized_subprocess_env(),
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
            unlink_quietly(tmp_zip)
        if tmp_get_pip is not None:
            unlink_quietly(tmp_get_pip)


_TUNNEL_PROVIDER_STEMS: dict[str, str] = {
    "frp": "frpc",
    "rathole": "rathole",
    "cloudflared": "cloudflared",
}
_WINERROR_DEFENDER_PUA: frozenset[int] = frozenset({225, 226})


def check_tunnel_binary(
    runtime_dir: Path,
    *,
    provider: str = "frp",
    expected_sha256: str | None = None,
    which: Callable[[str], str | None] = shutil.which,
    hasher: Callable[[Path], str] | None = None,
) -> tuple[bool, str]:
    """Verify local reverse-tunnel binary availability, SHA-256 pin, and Defender accessibility."""
    norm_provider = provider.strip().lower() if isinstance(provider, str) else ""
    if norm_provider not in {"frp", "rathole", "cloudflared", "none"}:
        raise ValueError(
            f"Unsupported tunnel provider {provider!r}; "
            "expected frp, rathole, cloudflared, or none."
        )

    cleaned_pin: str | None = None
    if expected_sha256 is not None:
        if not isinstance(expected_sha256, str):
            raise ValueError("expected_sha256 must be a string.")
        stripped_pin = expected_sha256.strip().lower()
        if stripped_pin:
            if not is_valid_sha256(stripped_pin):
                raise ValueError(
                    "PEERHOST_TUNNEL_BIN_SHA256 must be a 64-character hexadecimal SHA-256 digest."
                )
            cleaned_pin = stripped_pin

    if norm_provider == "none":
        return (
            True,
            "Tunnel provider 'none' selected; no external tunnel binary required "
            "(use WireGuard/Tailscale/LAN).",
        )

    stem = _TUNNEL_PROVIDER_STEMS[norm_provider]
    exe_name = executable_name(stem)
    resolved_runtime = runtime_dir.expanduser().resolve()

    located: Path | None = None
    for rel in (exe_name, f"{norm_provider}/{exe_name}"):
        if has_symlink_component(resolved_runtime, rel):
            return (False, f"Refusing symlinked {stem} binary under runtime_dir: {rel}")
        candidate = resolved_runtime.joinpath(*rel.split("/"))
        try:
            st = os.lstat(candidate)
        except OSError:
            continue
        if stat.S_ISREG(st.st_mode):
            located = candidate
            break

    if located is None:
        found_in_path = which(exe_name) or which(stem)
        if found_in_path:
            path_candidate = Path(found_in_path)
            try:
                resolved_path = path_candidate.resolve(strict=True)
                if stat.S_ISREG(resolved_path.stat().st_mode):
                    located = resolved_path
            except (OSError, RuntimeError):
                located = None

    if located is None:
        return (
            False,
            f"Tunnel binary '{exe_name}' for provider '{norm_provider}' not found in "
            f"'{resolved_runtime}' or PATH. Download the official release into "
            f"'{resolved_runtime / exe_name}', verify its checksum and pin "
            f"PEERHOST_TUNNEL_BIN_SHA256, or set PEERHOST_TUNNEL_PROVIDER=none. "
            f"(Note: Windows Defender may quarantine official {exe_name} as PUA; verify "
            f"its SHA-256 before adding a scoped exclusion in Windows Security.)",
        )

    hash_fn = sha256_file if hasher is None else hasher
    try:
        actual_sha = hash_fn(located).lower()
    except OSError as exc:
        winerror = getattr(exc, "winerror", None)
        if winerror in _WINERROR_DEFENDER_PUA:
            return (
                False,
                f"Blocked reading '{located}' by Windows Defender / SmartScreen "
                f"(WinError {winerror}). Verify the official release checksum "
                f"(`Get-FileHash '{located}' -Algorithm SHA256`), pin "
                f"PEERHOST_TUNNEL_BIN_SHA256, allow the verified binary in Windows Security, "
                f"or set PEERHOST_TUNNEL_PROVIDER=none.",
            )
        return (False, f"Unable to read tunnel binary '{located}': {exc}")

    if cleaned_pin is not None:
        if not verify_sha256(actual_sha, cleaned_pin):
            return (
                False,
                f"Tunnel binary '{located}' SHA-256 mismatch: expected {cleaned_pin}, "
                f"got {actual_sha}.",
            )
        return (
            True,
            f"Tunnel binary '{located}' OK (provider={norm_provider}, "
            f"SHA-256 verified={actual_sha}).",
        )

    return (
        True,
        f"Tunnel binary '{located}' OK (provider={norm_provider}, SHA-256={actual_sha}; "
        f"set PEERHOST_TUNNEL_BIN_SHA256={actual_sha} to pin).",
    )


__all__ = [
    "ADOPTIUM_ASSETS_URL_TEMPLATE",
    "ALLOWED_ADOPTIUM_DOWNLOAD_HOSTS",
    "ALLOWED_ADOPTIUM_METADATA_HOSTS",
    "ALLOWED_PIP_HOSTS",
    "ALLOWED_PYTHON_HOSTS",
    "AdoptiumAsset",
    "ChecksumMismatchError",
    "DEFAULT_DOWNLOAD_TIMEOUT",
    "DEFAULT_MAX_ARCHIVE_DOWNLOAD_BYTES",
    "DEFAULT_MAX_JDK_BYTES",
    "DEFAULT_MAX_METADATA_JSON_BYTES",
    "DEFAULT_MAX_PYTHON_EMBED_BYTES",
    "DEFAULT_MAX_REDIRECTS",
    "DEFAULT_METADATA_TIMEOUT",
    "GET_PIP_URL",
    "HttpGetter",
    "PYTHON_EMBED_SHA256",
    "PYTHON_EMBED_URL",
    "PYTHON_VERSION",
    "ProgressCallback",
    "RuntimeSetupError",
    "check_system_java",
    "check_tunnel_binary",
    "detect_adoptium_platform",
    "download_and_verify",
    "ensure_embedded_python",
    "ensure_java_runtime",
    "fetch_adoptium_asset",
    "get_installed_java_version",
    "safe_extract_tar_gz",
]
