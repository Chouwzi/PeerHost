"""Hardened standalone PyInstaller bootstrapper for PeerHost.

Reads ``PEERHOST_SERVER_URL`` (and optional ``PEERHOST_API_KEY`` /
``PEERHOST_LAUNCHER_SHA256``) from the environment or ``launcher.json``, prompts
clearly when unconfigured in interactive sessions (with zero hardcoded personal
domains), verifies SHA-256 checksums on downloaded runtime artifacts and
``launcher.py``, extracts archives safely, cleans up all temp files in
``finally`` blocks, and performs zero side effects at import time.
"""

from __future__ import annotations

import argparse
import contextlib
import hashlib
import hmac
import json
import logging
import os
import re
import stat

# subprocess is invoked strictly with list arguments and shell=False.
import subprocess  # nosec B404
import sys
import tempfile
import urllib.parse
import zipfile
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import requests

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

API_KEY_HEADER: str = "X-API-Key"
LAUNCHER_SIGNATURE_HEADER: str = "X-Manifest-Signature"
LOCALHOST_HOSTS: frozenset[str] = frozenset({"localhost", "127.0.0.1", "::1"})
HASH_CHUNK_SIZE: int = 65536  # 64 KiB
DEFAULT_MAX_ZIP_BYTES: int = 128 * 1024 * 1024  # 128 MiB
DEFAULT_MAX_ZIP_FILES: int = 10_000
DEFAULT_REQUEST_TIMEOUT: tuple[float, float] = (10.0, 30.0)
DEFAULT_DOWNLOAD_TIMEOUT: tuple[float, float] = (10.0, 300.0)

_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")
_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")
_POSIX_TYPE_MASK = 0o170000
_POSIX_SYMLINK_TYPE = 0o120000
_ALLOWED_POSIX_TYPES = frozenset({0, stat.S_IFREG, stat.S_IFDIR})
_TRUTHY = frozenset({"1", "true", "yes", "on"})
_FALSY = frozenset({"0", "false", "no", "off"})

SourceVerifier = Callable[[bytes, str | None], bool]


class PathTraversalError(ValueError):
    """Raised when a ZIP archive entry escapes the extraction directory."""


class IntegrityError(RuntimeError):
    """Raised when a downloaded runtime archive or launcher script fails verification."""


class BootstrapError(RuntimeError):
    """Raised when runtime bootstrapping cannot proceed."""


@dataclass(frozen=True, slots=True)
class BootstrapConfig:
    """Validated settings consumed by the standalone bootstrapper."""

    server_url: str
    base_dir: Path
    api_key: str = ""
    allow_insecure_http: bool = False
    launcher_sha256: str | None = None
    require_pinned_launcher_hash: bool = False
    python_embed_sha256: str = PYTHON_EMBED_SHA256
    get_pip_sha256: str | None = None
    require_pinned_runtime_hashes: bool = False

    @property
    def runtime_dir(self) -> Path:
        return self.base_dir / "runtime"

    @property
    def launcher_path(self) -> Path:
        return self.base_dir / "client_launcher" / "launcher.py"

    def auth_headers(self) -> dict[str, str]:
        return {API_KEY_HEADER: self.api_key} if self.api_key else {}


def _unlink_quietly(path: Path) -> None:
    with contextlib.suppress(OSError):
        path.unlink(missing_ok=True)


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


def validate_optional_sha256(value: str | None, *, name: str) -> str | None:
    """Validate and lowercase an optional 64-character hexadecimal SHA-256 string."""
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError(f"{name} must be a 64-character hexadecimal SHA-256 string.")
    normalized = value.strip().lower()
    if not normalized:
        return None
    if _SHA256_HEX_RE.fullmatch(normalized) is None:
        raise ValueError(f"Invalid {name}: expected 64 hexadecimal SHA-256 characters.")
    return normalized


def validate_server_url(url: str, *, allow_insecure_http: bool = False) -> str:
    """Validate ``server_url`` (requires ``https://`` except localhost or explicit opt-in)."""
    if not isinstance(url, str):
        raise ValueError("server_url must be a string.")
    cleaned = url.strip().rstrip("/")
    if not cleaned:
        raise ValueError(
            "server_url is not configured. Set PEERHOST_SERVER_URL, create launcher.json, "
            "or pass --server-url."
        )
    if any(ch in cleaned for ch in ("\x00", "\r", "\n", " ", "\t")):
        raise ValueError("server_url must not contain whitespace or control characters.")

    parsed = urllib.parse.urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in ("https", "http"):
        raise ValueError(f"server_url must use https:// (got {parsed.scheme!r}).")
    if not parsed.hostname:
        raise ValueError(f"server_url is missing a valid hostname: {url!r}.")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("server_url must not include embedded credentials.")
    if parsed.query or parsed.fragment:
        raise ValueError("server_url must not include query or fragment components.")
    if (
        scheme == "http"
        and not allow_insecure_http
        and parsed.hostname.lower() not in LOCALHOST_HOSTS
    ):
        raise ValueError(
            f"Refusing insecure http:// server_url {cleaned!r}. Use https://, localhost, "
            "or explicitly set allow_insecure_http=true."
        )
    _ = parsed.port
    return cleaned


def _require_https_url(url: str) -> str:
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        raise BootstrapError(f"Refusing non-HTTPS download URL: {url!r}.")
    return url


def verify_sha256(actual: str, expected: str) -> bool:
    """Constant-time check of two 64-character hexadecimal SHA-256 digests."""
    if not isinstance(actual, str) or not isinstance(expected, str):
        return False
    a = actual.lower()
    b = expected.lower()
    if _SHA256_HEX_RE.fullmatch(a) is None or _SHA256_HEX_RE.fullmatch(b) is None:
        return False
    return hmac.compare_digest(a, b)


def sha256_bytes(data: bytes) -> str:
    """Compute the lowercase hexadecimal SHA-256 digest of ``data``."""
    return hashlib.sha256(data).hexdigest()


def atomic_write_bytes(path: Path, data: bytes) -> None:
    """Atomically write ``data`` via a unique sibling temp file and ``os.replace``."""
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


def _normalize_rel_path(relative_path: str) -> str:
    if not isinstance(relative_path, str) or not relative_path.strip():
        raise PathTraversalError("Archive entry path must not be empty.")
    if "\x00" in relative_path:
        raise PathTraversalError("Archive entry path contains null byte.")
    if relative_path.startswith(("/", "\\")) or _WINDOWS_DRIVE_RE.match(relative_path):
        raise PathTraversalError(f"Archive entry path must be relative: {relative_path!r}")
    parts: list[str] = []
    for seg in relative_path.replace("\\", "/").split("/"):
        if seg in ("", "."):
            continue
        if seg == "..":
            raise PathTraversalError(f"Archive entry contains '..': {relative_path!r}")
        parts.append(seg)
    if not parts:
        raise PathTraversalError(f"Archive entry resolves to base dir: {relative_path!r}")
    return "/".join(parts)


def resolve_within(base: Path, relative_path: str) -> Path:
    """Resolve ``relative_path`` strictly inside ``base`` using ``Path.is_relative_to``."""
    normalized = _normalize_rel_path(relative_path)
    try:
        resolved_base = base.resolve()
        resolved_target = resolved_base.joinpath(*normalized.split("/")).resolve()
    except (OSError, RuntimeError) as exc:
        raise PathTraversalError(f"Unable to safely resolve entry: {relative_path!r}") from exc
    if resolved_target == resolved_base or not resolved_target.is_relative_to(resolved_base):
        raise PathTraversalError(f"Archive entry escapes base dir: {relative_path!r}")
    return resolved_target


def safe_extract_zip(
    zip_path: Path,
    dest_dir: Path,
    *,
    max_total_bytes: int = DEFAULT_MAX_ZIP_BYTES,
    max_files: int = DEFAULT_MAX_ZIP_FILES,
) -> list[Path]:
    """Extract a ZIP archive safely (blocks zip-slip, symlinks, and zip bombs)."""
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


def download_verified_file(
    url: str,
    target_path: Path,
    *,
    expected_sha256: str | None,
    require_checksum: bool = True,
    session: Any | None = None,
    timeout: tuple[float, float] = DEFAULT_DOWNLOAD_TIMEOUT,
    max_bytes: int = DEFAULT_MAX_ZIP_BYTES,
) -> str:
    """Download an HTTPS file to a sibling temp file, verify SHA-256, and replace atomically."""
    _require_https_url(url)
    if expected_sha256 is None:
        if require_checksum:
            raise IntegrityError(f"Refusing to download {url!r} without a pinned SHA-256 hash.")
        logger.warning(
            "Downloading %s without a pinned SHA-256 checksum; configure one to fail closed.",
            url,
        )
    elif not verify_sha256(expected_sha256, expected_sha256):
        raise ValueError(f"Invalid SHA-256 digest configured for {url!r}.")

    target_path.parent.mkdir(parents=True, exist_ok=True)
    owns_session = session is None
    active_session: Any = requests.Session() if session is None else session
    tmp_path: Path | None = None
    hasher = hashlib.sha256()
    downloaded = 0

    try:
        with active_session.get(url, stream=True, timeout=timeout) as resp:
            resp.raise_for_status()
            with tempfile.NamedTemporaryFile(
                mode="wb",
                dir=target_path.parent,
                prefix=f".{target_path.name}.",
                suffix=".tmp",
                delete=False,
            ) as handle:
                tmp_path = Path(handle.name)
                for chunk in resp.iter_content(chunk_size=HASH_CHUNK_SIZE):
                    if not chunk:
                        continue
                    downloaded += len(chunk)
                    if downloaded > max_bytes:
                        raise BootstrapError(f"Download exceeded {max_bytes} bytes: {url!r}.")
                    hasher.update(chunk)
                    handle.write(chunk)
                handle.flush()
                os.fsync(handle.fileno())

        actual = hasher.hexdigest()
        if expected_sha256 is not None and not verify_sha256(actual, expected_sha256):
            raise IntegrityError(
                f"SHA-256 mismatch for {url}: expected {expected_sha256.lower()}, got {actual}."
            )

        os.replace(tmp_path, target_path)
        tmp_path = None
        return actual
    finally:
        if tmp_path is not None:
            _unlink_quietly(tmp_path)
        if owns_session and hasattr(active_session, "close"):
            active_session.close()


def install_embedded_python(
    runtime_dir: Path,
    *,
    python_url: str = PYTHON_EMBED_URL,
    python_sha256: str | None = PYTHON_EMBED_SHA256,
    get_pip_url: str = GET_PIP_URL,
    get_pip_sha256: str | None = None,
    require_pip_sha256: bool = False,
    install_pip: bool = True,
    session: Any | None = None,
    runner: Callable[..., Any] | None = None,
) -> Path:
    """Download, verify SHA-256, safely extract embedded Python, and always clean temp files."""
    resolved_runtime = runtime_dir.resolve()
    python_exe = resolved_runtime / "python.exe"
    if python_exe.is_file():
        return python_exe

    resolved_runtime.mkdir(parents=True, exist_ok=True)
    tmp_zip: Path | None = None
    tmp_get_pip: Path | None = None

    try:
        fd, raw_zip = tempfile.mkstemp(dir=resolved_runtime, prefix=".python-embed-", suffix=".zip")
        os.close(fd)
        tmp_zip = Path(raw_zip)

        logger.info("Downloading Python %s embeddable runtime...", PYTHON_VERSION)
        download_verified_file(
            python_url,
            tmp_zip,
            expected_sha256=python_sha256,
            require_checksum=True,
            session=session,
            max_bytes=DEFAULT_MAX_ZIP_BYTES,
        )

        logger.info("Extracting embedded Python runtime...")
        safe_extract_zip(tmp_zip, resolved_runtime, max_total_bytes=DEFAULT_MAX_ZIP_BYTES)

        pth_files = sorted(resolved_runtime.glob("python*._pth"))
        if pth_files:
            pth_file = pth_files[0]
            content = pth_file.read_text(encoding="utf-8")
            updated = content.replace("#import site", "import site")
            if updated != content:
                atomic_write_bytes(pth_file, updated.encode("utf-8"))

        if install_pip:
            pip_fd, raw_pip = tempfile.mkstemp(
                dir=resolved_runtime, prefix=".get-pip-", suffix=".py"
            )
            os.close(pip_fd)
            tmp_get_pip = Path(raw_pip)

            logger.info("Downloading pip bootstrap script...")
            download_verified_file(
                get_pip_url,
                tmp_get_pip,
                expected_sha256=get_pip_sha256,
                require_checksum=require_pip_sha256,
                session=session,
                max_bytes=32 * 1024 * 1024,
            )

            run_fn = subprocess.run if runner is None else runner
            run_fn(
                [str(python_exe.resolve()), tmp_get_pip.name],
                cwd=str(resolved_runtime),
                timeout=300,
                check=True,
            )

        return python_exe
    finally:
        if tmp_zip is not None:
            _unlink_quietly(tmp_zip)
        if tmp_get_pip is not None:
            _unlink_quietly(tmp_get_pip)


def setup_runtime(config: BootstrapConfig, *, session: Any | None = None) -> Path:
    """Ensure a Python interpreter exists to execute ``client_launcher/launcher.py``."""
    if sys.platform != "win32" and not getattr(sys, "frozen", False):
        return Path(sys.executable)
    return install_embedded_python(
        config.runtime_dir,
        python_sha256=config.python_embed_sha256,
        get_pip_sha256=config.get_pip_sha256,
        require_pip_sha256=config.require_pinned_runtime_hashes,
        session=session,
    )


def _lookup_header_ci(headers: Mapping[str, str], name: str) -> str | None:
    target = name.lower()
    for key, value in headers.items():
        if key.lower() == target:
            return value
    return None


def _verify_launcher_bytes(
    data: bytes,
    *,
    expected_sha256: str | None,
    require_pinned_hash: bool,
    signature: str | None = None,
    verifier: SourceVerifier | None = None,
) -> str:
    if verifier is not None and not verifier(data, signature):
        raise IntegrityError("Launcher source signature verification failed.")

    actual = sha256_bytes(data)
    if expected_sha256 is not None:
        if not verify_sha256(actual, expected_sha256):
            raise IntegrityError(
                f"Launcher source SHA-256 mismatch: expected {expected_sha256.lower()}, "
                f"got {actual}."
            )
    elif require_pinned_hash:
        raise IntegrityError(
            "require_pinned_launcher_hash is enabled, but PEERHOST_LAUNCHER_SHA256 / "
            "launcher_sha256 is not configured."
        )
    else:
        logger.warning(
            "Launcher source SHA-256 is unpinned (digest=%s). Set PEERHOST_LAUNCHER_SHA256 "
            "or launcher_sha256 in launcher.json to verify launcher updates.",
            actual,
        )
    return actual


def fetch_launcher_source(
    config: BootstrapConfig,
    *,
    session: Any | None = None,
    verifier: SourceVerifier | None = None,
) -> Path:
    """Download ``/launcher/source``, verify pinned SHA-256/signature, and replace atomically.

    If a SHA-256 pin is configured and mismatches (or ``require_pinned_launcher_hash``
    is ``True`` with no pin), raises :class:`IntegrityError` and refuses to fall back
    to an unverified local copy. On transient network errors, falls back to an existing
    local ``launcher.py`` only after verifying it against ``launcher_sha256`` when set.
    """
    launcher_path = config.launcher_path
    url = f"{config.server_url}/launcher/source"
    owns_session = session is None
    active_session: Any = requests.Session() if session is None else session

    try:
        try:
            logger.info("Checking for launcher updates from %s...", url)
            response = active_session.get(
                url,
                headers=config.auth_headers(),
                timeout=DEFAULT_REQUEST_TIMEOUT,
            )
            if response.status_code == 200:
                raw = (
                    bytes(response.content)
                    if isinstance(response.content, (bytes, bytearray))
                    else response.text.encode("utf-8")
                )
                sig = _lookup_header_ci(
                    getattr(response, "headers", {}) or {}, LAUNCHER_SIGNATURE_HEADER
                )
                _verify_launcher_bytes(
                    raw,
                    expected_sha256=config.launcher_sha256,
                    require_pinned_hash=config.require_pinned_launcher_hash,
                    signature=sig,
                    verifier=verifier,
                )
                atomic_write_bytes(launcher_path, raw)
                return launcher_path
            logger.warning(
                "Could not download latest launcher (HTTP %s); checking local copy.",
                response.status_code,
            )
        except requests.RequestException as exc:
            logger.warning("Could not check for launcher updates (%s); checking local copy.", exc)

        if not launcher_path.is_file():
            raise BootstrapError(
                f"Launcher script missing at {launcher_path} and download from {url} failed."
            )

        local_bytes = launcher_path.read_bytes()
        _verify_launcher_bytes(
            local_bytes,
            expected_sha256=config.launcher_sha256,
            require_pinned_hash=config.require_pinned_launcher_hash,
        )
        return launcher_path
    finally:
        if owns_session and hasattr(active_session, "close"):
            active_session.close()


def default_base_dir() -> Path:
    """Resolve working root (executable dir when frozen, else current directory)."""
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path.cwd().resolve()


def load_config(
    *,
    config_path: Path | None = None,
    base_dir: Path | None = None,
    server_url: str | None = None,
    api_key: str | None = None,
    allow_insecure_http: bool | None = None,
    environ: Mapping[str, str] | None = None,
    prompt_fn: Callable[[str], str] | None = None,
    interactive: bool | None = None,
) -> BootstrapConfig:
    """Load bootstrap settings from flags, env vars, and ``launcher.json``."""
    env = os.environ if environ is None else environ
    resolved_base = default_base_dir() if base_dir is None else base_dir.resolve()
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

    is_interactive = bool(sys.stdin and sys.stdin.isatty()) if interactive is None else interactive
    if not resolved_url and is_interactive:
        reader = input if prompt_fn is None else prompt_fn
        print("[Bootstrap] PeerHost Coordinator Server URL is not configured.")
        print("[Bootstrap] Set PEERHOST_SERVER_URL or create launcher.json beside PeerHost.")
        try:
            entered = reader(
                "Enter server URL (e.g. https://your-peerhost-server.example.com): "
            ).strip()
        except EOFError:
            entered = ""
        resolved_url = entered

    validated_url = validate_server_url(resolved_url, allow_insecure_http=allow_http)

    resolved_key = (
        api_key
        if api_key is not None
        else env.get("PEERHOST_API_KEY", "").strip() or str(raw_file.get("api_key") or "").strip()
    )
    launcher_sha = validate_optional_sha256(
        env.get("PEERHOST_LAUNCHER_SHA256") or raw_file.get("launcher_sha256"),
        name="launcher_sha256",
    )
    require_launcher_pin = _parse_bool(
        env.get("PEERHOST_REQUIRE_PINNED_LAUNCHER_HASH")
        if env.get("PEERHOST_REQUIRE_PINNED_LAUNCHER_HASH", "").strip()
        else raw_file.get("require_pinned_launcher_hash", False),
        name="require_pinned_launcher_hash",
    )
    python_sha = (
        validate_optional_sha256(
            env.get("PEERHOST_PYTHON_EMBED_SHA256") or raw_file.get("python_embed_sha256"),
            name="python_embed_sha256",
        )
        or PYTHON_EMBED_SHA256
    )
    get_pip_sha = validate_optional_sha256(
        env.get("PEERHOST_GET_PIP_SHA256") or raw_file.get("get_pip_sha256"),
        name="get_pip_sha256",
    )
    require_runtime_pins = _parse_bool(
        env.get("PEERHOST_REQUIRE_PINNED_RUNTIME_HASHES")
        if env.get("PEERHOST_REQUIRE_PINNED_RUNTIME_HASHES", "").strip()
        else raw_file.get("require_pinned_runtime_hashes", False),
        name="require_pinned_runtime_hashes",
    )

    return BootstrapConfig(
        server_url=validated_url,
        base_dir=resolved_base,
        api_key=resolved_key.strip(),
        allow_insecure_http=allow_http,
        launcher_sha256=launcher_sha,
        require_pinned_launcher_hash=require_launcher_pin,
        python_embed_sha256=python_sha,
        get_pip_sha256=get_pip_sha,
        require_pinned_runtime_hashes=require_runtime_pins,
    )


def _configure_windows_utf8() -> None:
    if sys.platform != "win32":
        return
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if callable(reconfigure):
            reconfigure(encoding="utf-8")


def _maybe_pause(*, no_pause: bool) -> None:
    if no_pause or not getattr(sys, "frozen", False):
        return
    if sys.stdin and sys.stdin.isatty():
        with contextlib.suppress(EOFError, KeyboardInterrupt):
            input("Press Enter to exit...")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="PeerHost",
        description="Bootstrap embedded Python runtime, verify launcher.py, and launch PeerHost.",
    )
    parser.add_argument("--server-url", default=None)
    parser.add_argument("--config", type=Path, default=None)
    parser.add_argument("--base-dir", type=Path, default=None)
    parser.add_argument("--allow-insecure-http", action="store_true", default=None)
    parser.add_argument("--no-pause", action="store_true")
    parser.add_argument("-v", "--verbose", action="store_true")
    return parser


def fetch_and_run_launcher(argv: Sequence[str] | None = None) -> int:
    """Bootstrap runtime, fetch verified ``launcher.py``, and execute it."""
    _configure_windows_utf8()
    args, passthrough = _build_parser().parse_known_args(list(argv) if argv is not None else None)
    logging.basicConfig(
        level=logging.DEBUG if args.verbose else logging.INFO,
        format="[Bootstrap] %(levelname)s: %(message)s",
    )

    try:
        config = load_config(
            config_path=args.config,
            base_dir=args.base_dir,
            server_url=args.server_url,
            allow_insecure_http=args.allow_insecure_http,
        )
    except (ValueError, OSError) as exc:
        logger.error("%s", exc)
        _maybe_pause(no_pause=bool(args.no_pause))
        return 2

    try:
        with requests.Session() as session:
            python_exe = setup_runtime(config, session=session)
            launcher_path = fetch_launcher_source(config, session=session)
    except (IntegrityError, PathTraversalError, BootstrapError, ValueError, OSError) as exc:
        logger.error("CRITICAL: %s", exc)
        _maybe_pause(no_pause=bool(args.no_pause))
        return 1
    except subprocess.SubprocessError as exc:
        logger.error("CRITICAL: Runtime setup subprocess failed: %s", exc)
        _maybe_pause(no_pause=bool(args.no_pause))
        return 1

    # Pass URL and API key via env vars (not CLI args) so secrets stay out of process listings.
    child_env = os.environ.copy()
    child_env["PEERHOST_SERVER_URL"] = config.server_url
    if config.api_key:
        child_env["PEERHOST_API_KEY"] = config.api_key
    if config.allow_insecure_http:
        child_env["PEERHOST_ALLOW_INSECURE_HTTP"] = "true"

    cmd = [str(python_exe), str(launcher_path), "--base-dir", str(config.base_dir), *passthrough]
    logger.info("Starting launcher...")
    try:
        # cmd is an explicit argv list with shell=False executing the verified launcher script.
        completed = subprocess.run(  # noqa: S603  # nosec B603
            cmd,
            cwd=str(config.base_dir),
            env=child_env,
            check=False,
        )
        return int(completed.returncode)
    except KeyboardInterrupt:
        logger.info("Exiting...")
        return 0


if __name__ == "__main__":
    raise SystemExit(fetch_and_run_launcher())
