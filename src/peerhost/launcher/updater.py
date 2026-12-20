"""Client Distribution updater with strict path containment and SHA-256 verification.

Fetches ``GET /client/manifest`` (optionally authenticated via ``X-API-Key`` and
verified via a caller-supplied :data:`ManifestVerifier` signature callback),
validates every relative path via :func:`peerhost.shared.paths.resolve_within`,
streams updated files to unique sibling temp files, and verifies the SHA-256
digest of the **downloaded bytes** before calling ``os.replace``.
"""

from __future__ import annotations

import base64
import hashlib
import json
import logging
import os
import re

# subprocess is invoked strictly with list arguments and shell=False.
import subprocess  # nosec B404
import sys
import tempfile
import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import requests
from pydantic import ValidationError

from peerhost.launcher.config import LauncherConfig, decode_ed25519_public_key_bytes
from peerhost.launcher.runtime import (
    HttpGetter,
    _close_quietly,
    _lookup_header_ci,
    _new_hardened_session,
    _parse_content_length,
)
from peerhost.shared.files import (
    HASH_CHUNK_SIZE,
    is_valid_sha256,
    sha256_bytes,
    sha256_file,
    unlink_quietly,
    verify_sha256,
)
from peerhost.shared.paths import (
    PathTraversalError,
    has_symlink_component,
    normalize_rel_path,
    resolve_within,
    validate_java_version,
)
from peerhost.shared.policy import DEFAULT_DISTRIBUTION_POLICY
from peerhost.shared.process import sanitized_subprocess_env
from peerhost.shared.protocol import (
    ROUTE_CLIENT_FILES,
    ROUTE_CLIENT_MANIFEST,
    ROUTE_WORLD_CONFIG,
    ClientManifestFileEntry,
    ClientManifestResponse,
    encode_url_path,
)

logger = logging.getLogger(__name__)

MANIFEST_SIGNATURE_HEADER: str = "X-Manifest-Signature"
_ALLOWED_CLIENT_DIST_ROOT_FILES: frozenset[str] = frozenset({"client.py", "requirements.txt"})
_ALLOWED_CLIENT_DIST_PREFIXES: tuple[str, ...] = ("peerhost/",)
_URLSAFE_B64_RE = re.compile(r"^[A-Za-z0-9_-]+={0,2}$")
DEFAULT_MAX_CLIENT_FILE_BYTES: int = 32 * 1024 * 1024  # 32 MiB
DEFAULT_MAX_MANIFEST_BYTES: int = 16 * 1024 * 1024  # 16 MiB
DEFAULT_MAX_MANIFEST_ENTRIES: int = 10_000
DEFAULT_MAX_CONFIG_JSON_BYTES: int = 1 * 1024 * 1024  # 1 MiB
DEFAULT_MAX_REQUIREMENTS_BYTES: int = 1 * 1024 * 1024  # 1 MiB

_REQ_MAX_SPEC_LENGTH: int = 2048
_REQ_CONTROL_CHAR_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f-\x9f\u2028\u2029]")
_REQ_PEP263_CODING_RE = re.compile(r"coding[:=]\s*[-\w.]+", re.IGNORECASE)
_REQ_PEP263_CODING_BYTES_RE = re.compile(rb"coding[:=]\s*[-\w.]+", re.IGNORECASE)
_REQ_INLINE_COMMENT_RE = re.compile(r"(?:^|\s+)#.*$")
_REQ_SINGLE_HASH_RE = re.compile(r"^--hash=sha256:[0-9a-fA-F]{64}$")
_REQ_VCS_PREFIX_RE = re.compile(r"(?:^|[\s=;,(])(?:git|hg|svn|bzr)\+", re.IGNORECASE)
_REQ_INLINE_OPTION_RE = re.compile(r"(?:^|\s)-")
_REQ_DISALLOWED_NAME_SUFFIXES: tuple[str, ...] = (
    ".whl",
    ".tar",
    ".tar.gz",
    ".tgz",
    ".tar.bz2",
    ".tbz",
    ".tbz2",
    ".tar.xz",
    ".txz",
    ".tlz",
    ".tar.lz",
    ".tar.lzma",
    ".zip",
    ".egg",
    ".py",
)
_PEP508_IDENT = r"[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?"
_PEP440_VERSION = (
    r"(?:\d+!)?"
    r"[A-Za-z0-9]+(?:[._-][A-Za-z0-9]+)*"
    r"(?:\.\*)?"
    r"(?:\+[A-Za-z0-9]+(?:[._-][A-Za-z0-9]+)*)?"
)
_PEP508_VERSION_CLAUSE = rf"(?:==|!=|<=|>=|~=|<(?!>)|>)\s*{_PEP440_VERSION}"
_PEP508_VERSION_LIST = rf"{_PEP508_VERSION_CLAUSE}(?:\s*,\s*{_PEP508_VERSION_CLAUSE})*"
_PEP508_SPEC_RE = re.compile(
    rf"^(?P<name>{_PEP508_IDENT})"
    rf"(?:\s*\[\s*{_PEP508_IDENT}(?:\s*,\s*{_PEP508_IDENT})*\s*\])?"
    rf"(?:\s*(?:\(\s*{_PEP508_VERSION_LIST}\s*\)|{_PEP508_VERSION_LIST}))?$"
)
_PEP508_MARKER_VARS: frozenset[str] = frozenset(
    {
        "os_name",
        "sys_platform",
        "platform_machine",
        "platform_python_implementation",
        "platform_release",
        "platform_system",
        "platform_version",
        "python_version",
        "python_full_version",
        "implementation_name",
        "implementation_version",
        "extra",
    }
)
_PEP508_MARKER_TOKEN_RE = re.compile(
    r"\s*(?:"
    r"(?P<lparen>\()"
    r"|(?P<rparen>\))"
    r"|(?P<cmp>===|==|!=|<=|>=|~=|<(?!>)|>|\bnot\s+in\b|\bin\b)"
    r"|(?P<bool>\band\b|\bor\b)"
    r"|(?P<str>'[A-Za-z0-9._*+, -]*'|\"[A-Za-z0-9._*+, -]*\")"
    r"|(?P<var>[a-z_]+)"
    r")"
)
_MAX_MARKER_PAREN_DEPTH: int = 16

ManifestVerifier = Callable[[bytes, str | None], bool]


class UpdateError(RuntimeError):
    """Raised when checking or applying a Client Distribution update fails."""


class IntegrityError(UpdateError):
    """Raised when downloaded bytes fail SHA-256 or signature verification."""


class ManifestSignatureError(IntegrityError):
    """Raised when a manifest or launcher source fails signature verification."""


@dataclass(frozen=True, slots=True)
class UpdatePlan:
    """Computed diff between the remote Client Distribution Manifest and local files."""

    version: str
    total_files: int
    up_to_date: tuple[str, ...]
    to_download: tuple[ClientManifestFileEntry, ...]


@dataclass(frozen=True, slots=True)
class UpdateResult:
    """Outcome summary returned by :meth:`ClientUpdater.apply_update`."""

    version: str
    updated_files: tuple[str, ...]
    skipped_files: tuple[str, ...]
    requirements_updated: bool

    @property
    def updates_applied(self) -> bool:
        """Return ``True`` if at least one file was downloaded and replaced."""
        return bool(self.updated_files)


def _get_no_redirects(
    session: HttpGetter,
    url: str,
    *,
    headers: Mapping[str, str] | None = None,
    stream: bool = False,
    timeout: float | tuple[float, float] | None = None,
) -> Any:
    """Perform a Coordinator GET with ``allow_redirects=False`` and reject HTTP 3xx explicitly."""
    response = session.get(
        url,
        headers=headers,
        stream=stream,
        timeout=timeout,
        allow_redirects=False,
    )
    status = getattr(response, "status_code", None)
    if isinstance(status, int) and 300 <= status < 400:
        _close_quietly(response)
        raise UpdateError(
            f"Unexpected HTTP {status} redirect from {url}; redirects are disabled."
        )
    return response


def _read_response_bytes_bounded(
    response: Any,
    *,
    max_bytes: int,
    label: str,
) -> bytes:
    """Stream-read an HTTP response body while enforcing a hard byte ceiling."""
    resp_headers = getattr(response, "headers", {}) or {}
    declared_len = _parse_content_length(resp_headers)
    if declared_len is not None and declared_len > max_bytes:
        raise UpdateError(f"{label} exceeds maximum allowed size ({max_bytes} bytes).")

    buf = bytearray()
    for chunk in response.iter_content(chunk_size=HASH_CHUNK_SIZE):
        if not chunk:
            continue
        if len(buf) + len(chunk) > max_bytes:
            raise UpdateError(f"{label} exceeds maximum allowed size ({max_bytes} bytes).")
        buf.extend(chunk)
    return bytes(buf)


def _ensure_dir_no_symlinks(resolved_base: Path, rel_parts: Sequence[str]) -> Path:
    """Create missing directories under ``resolved_base`` without traversing symlinks."""
    current = resolved_base
    for part in rel_parts:
        current = current / part
        try:
            if current.is_symlink():
                raise PathTraversalError(f"Client path contains a symlink component: {current}")
        except OSError as exc:
            raise PathTraversalError(f"Unable to inspect client path: {current}") from exc
        if not current.exists():
            current.mkdir()
        elif not current.is_dir():
            raise PathTraversalError(f"Client parent path is not a directory: {current}")
    return current


def _is_valid_pep508_marker(marker: str) -> bool:
    """Validate a PEP 508 environment marker expression in linear time."""
    pos = 0
    length = len(marker)
    depth = 0
    state = "expect_expr"

    while pos < length:
        if marker[pos:].isspace():
            break
        match = _PEP508_MARKER_TOKEN_RE.match(marker, pos)
        if match is None:
            return False
        pos = match.end()
        kind = match.lastgroup
        if kind == "lparen":
            if state != "expect_expr" or depth >= _MAX_MARKER_PAREN_DEPTH:
                return False
            depth += 1
        elif kind == "rparen":
            if state != "expect_bool_or_end" or depth <= 0:
                return False
            depth -= 1
        elif kind in ("str", "var"):
            if kind == "var" and match.group("var") not in _PEP508_MARKER_VARS:
                return False
            if state == "expect_expr":
                state = "expect_cmp"
            elif state == "expect_rhs":
                state = "expect_bool_or_end"
            else:
                return False
        elif kind == "cmp":
            if state != "expect_cmp":
                return False
            state = "expect_rhs"
        elif kind == "bool":
            if state != "expect_bool_or_end":
                return False
            state = "expect_expr"
        else:
            return False

    return state == "expect_bool_or_end" and depth == 0


def validate_requirements_file(
    req_file: Path,
    *,
    max_bytes: int | None = None,
    require_hashes: bool = False,
) -> bool:
    """Validate every logical line of ``req_file`` before invoking ``pip install -r``.

    Allows PEP 508 distribution names with optional ``[extras]``, comma-separated
    version specifiers (``==``, ``>=``, ``<=``, ``!=``, ``~=``, ``>``, ``<``),
    optional environment markers (``; ...``), and optional ``--hash=sha256:<64hex>``
    tokens (including backslash line continuations).

    Rejects pip options (leading ``-`` or inline options other than
    ``--hash=sha256:<64hex>``), PEP-263 encoding declarations on lines 1-2,
    URLs/schemes (``://``), direct references (``@``), VCS prefixes (``git+``,
    ``hg+``, ``svn+``, ``bzr+``), path separators (``/``, ``\\``),
    archive/wheel filenames, and mixed hashed/unhashed files. When
    ``require_hashes=True``, fails closed if any entry omits ``--hash=sha256:...``.

    Returns ``True`` when every requirement entry carries ``--hash=sha256:...``
    (caller must pass ``--require-hashes``), and ``False`` when all entries are
    unhashed (or the file contains only comments/blank lines).
    """
    limit = DEFAULT_MAX_REQUIREMENTS_BYTES if max_bytes is None else max_bytes
    if isinstance(limit, bool) or limit < 0:
        raise ValueError("max_bytes must be non-negative.")
    if req_file.is_symlink():
        raise UpdateError(f"Refusing symlinked requirements file: {req_file}")

    try:
        with req_file.open("rb") as handle:
            raw_bytes = handle.read(limit + 1)
    except OSError as exc:
        raise UpdateError(f"Unable to read requirements file {req_file}: {exc}") from exc

    if len(raw_bytes) > limit:
        raise UpdateError(
            f"Requirements file {req_file} exceeds maximum allowed size ({limit} bytes)."
        )

    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise UpdateError(f"Requirements file {req_file} is not valid UTF-8.") from exc

    if text.startswith("\ufeff"):
        text = text[1:]
    normalized_text = text.replace("\r\n", "\n")
    if _REQ_CONTROL_CHAR_RE.search(normalized_text):
        raise UpdateError(
            f"Requirements file {req_file} contains disallowed control characters."
        )

    for raw_header_line in raw_bytes.split(b"\n")[:2]:
        if raw_header_line.lstrip().startswith(b"#") and _REQ_PEP263_CODING_BYTES_RE.search(
            raw_header_line
        ):
            raise UpdateError(
                f"Requirements file {req_file} contains disallowed PEP-263 encoding declaration."
            )

    logical_lines: list[tuple[int, str]] = []
    physical_lines = (
        normalized_text[:-1].split("\n")
        if normalized_text.endswith("\n")
        else normalized_text.split("\n")
    )
    for raw_line in physical_lines[:2]:
        if raw_line.lstrip().startswith("#") and _REQ_PEP263_CODING_RE.search(raw_line):
            raise UpdateError(
                f"Requirements file {req_file} contains disallowed PEP-263 encoding declaration."
            )
    buf = ""
    continuing = False
    start_lineno = 1
    for lineno, raw_line in enumerate(physical_lines, start=1):
        if not continuing:
            start_lineno = lineno
        if raw_line.endswith("\\"):
            prefix_line = raw_line[:-1]
            if (not continuing and prefix_line.lstrip().startswith("#")) or (
                _REQ_INLINE_COMMENT_RE.search(prefix_line) is not None
            ):
                raise UpdateError(
                    f"Disallowed line continuation inside comment at requirements line {lineno}."
                )
            buf += prefix_line
            continuing = True
            continue
        buf += raw_line
        logical_lines.append((start_lineno, buf))
        buf = ""
        continuing = False

    if continuing:
        raise UpdateError(
            f"Dangling backslash continuation at end of requirements file (line {start_lineno})."
        )

    hashed_count = 0
    unhashed_count = 0
    for lineno, logical in logical_lines:
        cleaned = _REQ_INLINE_COMMENT_RE.sub("", logical).strip()
        if not cleaned:
            continue
        if cleaned.startswith("-"):
            raise UpdateError(
                f"Disallowed pip option on requirements line {lineno}: {cleaned!r}"
            )
        if "://" in cleaned:
            raise UpdateError(
                f"Disallowed URL reference on requirements line {lineno}: {cleaned!r}"
            )
        if "@" in cleaned:
            raise UpdateError(
                f"Disallowed direct reference on requirements line {lineno}: {cleaned!r}"
            )
        if _REQ_VCS_PREFIX_RE.search(cleaned):
            raise UpdateError(
                f"Disallowed VCS prefix on requirements line {lineno}: {cleaned!r}"
            )
        if "/" in cleaned or "\\" in cleaned:
            raise UpdateError(
                f"Disallowed path separator on requirements line {lineno}: {cleaned!r}"
            )

        hash_count = 0
        req_part = cleaned
        while True:
            tail_split = req_part.rsplit(None, 1)
            if len(tail_split) == 2 and _REQ_SINGLE_HASH_RE.fullmatch(tail_split[1]) is not None:
                hash_count += 1
                req_part = tail_split[0]
                continue
            break

        if len(req_part) > _REQ_MAX_SPEC_LENGTH:
            raise UpdateError(f"Requirements line {lineno} exceeds maximum specifier length.")
        if ":" in req_part or _REQ_INLINE_OPTION_RE.search(req_part):
            raise UpdateError(
                f"Disallowed inline option or scheme on requirements line {lineno}: {cleaned!r}"
            )

        spec_part, sep, marker_part = req_part.partition(";")
        spec_clean = spec_part.strip()
        spec_match = _PEP508_SPEC_RE.fullmatch(spec_clean)
        if spec_match is None:
            raise UpdateError(
                f"Invalid PEP 508 requirement on requirements line {lineno}: {cleaned!r}"
            )
        dist_name = spec_match.group("name")
        if ".." in dist_name or dist_name.casefold().endswith(_REQ_DISALLOWED_NAME_SUFFIXES):
            raise UpdateError(
                f"Disallowed distribution name on requirements line {lineno}: {dist_name!r}"
            )

        if sep == ";":
            marker_clean = marker_part.strip()
            if not marker_clean or ";" in marker_clean or not _is_valid_pep508_marker(marker_clean):
                raise UpdateError(
                    f"Invalid environment marker on requirements line {lineno}: {cleaned!r}"
                )

        if hash_count > 0:
            hashed_count += 1
        else:
            unhashed_count += 1

    if hashed_count > 0 and unhashed_count > 0:
        raise UpdateError(
            "Requirements file mixes hashed and unhashed entries; "
            "either hash every entry with --hash=sha256:... or omit hashes on all entries."
        )
    if unhashed_count > 0:
        if require_hashes:
            raise UpdateError(
                f"Requirements file {req_file} contains unhashed entries, but require_pip_hashes "
                "is enabled; every package must carry --hash=sha256:..."
            )
        logger.warning(
            "SECURITY WARNING: Installing unhashed pip requirements from %s. "
            "Pin --hash=sha256:... entries and set require_pip_hashes=true for supply-chain "
            "integrity.",
            req_file,
        )

    return hashed_count > 0


def is_allowed_client_dist_path(rel_path: str) -> bool:
    """Return ``True`` iff ``rel_path`` passes ``DistributionPolicy`` and client path allowlist."""
    try:
        normalized = normalize_rel_path(rel_path)
    except PathTraversalError:
        return False
    if not DEFAULT_DISTRIBUTION_POLICY.should_include(normalized):
        return False
    folded = normalized.casefold()
    if folded in _ALLOWED_CLIENT_DIST_ROOT_FILES:
        return True
    return any(folded.startswith(prefix) for prefix in _ALLOWED_CLIENT_DIST_PREFIXES)


def _decode_ed25519_signature(signature: str) -> bytes | None:
    cleaned = signature.strip()
    if not cleaned:
        return None
    if cleaned.lower().startswith("ed25519:"):
        cleaned = cleaned[8:].strip()
    if not cleaned:
        return None
    if len(cleaned) == 128:
        try:
            raw_hex = bytes.fromhex(cleaned)
        except ValueError:
            raw_hex = b""
        if len(raw_hex) == 64:
            return raw_hex
    padded = cleaned + "=" * (-len(cleaned) % 4)
    try:
        raw_std = base64.b64decode(padded.encode("ascii"), validate=True)
    except (ValueError, UnicodeEncodeError):
        raw_std = b""
    if len(raw_std) == 64:
        return raw_std
    if _URLSAFE_B64_RE.fullmatch(padded) is not None:
        try:
            raw_url = base64.urlsafe_b64decode(padded.encode("ascii"))
        except (ValueError, UnicodeEncodeError):
            raw_url = b""
        if len(raw_url) == 64:
            return raw_url
    return None


def build_ed25519_manifest_verifier(public_key: str) -> ManifestVerifier:
    """Build a :data:`ManifestVerifier` validating Ed25519 signatures over raw manifest bytes."""
    raw_pub = decode_ed25519_public_key_bytes(public_key)
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    except ImportError as exc:
        raise ManifestSignatureError(
            "Ed25519 manifest verification requires the 'cryptography' package."
        ) from exc

    key_obj = Ed25519PublicKey.from_public_bytes(raw_pub)

    def _verify(payload: bytes, signature: str | None) -> bool:
        if not isinstance(signature, str) or not signature.strip():
            return False
        sig_bytes = _decode_ed25519_signature(signature)
        if sig_bytes is None:
            return False
        try:
            key_obj.verify(sig_bytes, payload)
        except InvalidSignature:
            return False
        return True

    return _verify


def verify_launcher_source(
    data: bytes,
    *,
    expected_sha256: str | None = None,
    require_pinned_hash: bool = False,
    signature: str | None = None,
    verifier: ManifestVerifier | None = None,
) -> str:
    """Verify downloaded ``launcher.py`` bytes using optional signature and SHA-256 pinning."""
    if verifier is not None and not verifier(data, signature):
        raise ManifestSignatureError("Launcher source signature verification failed.")

    actual_digest = sha256_bytes(data)
    if expected_sha256 is not None:
        if not verify_sha256(actual_digest, expected_sha256):
            raise IntegrityError(
                f"Launcher source SHA-256 mismatch: expected {expected_sha256.lower()}, "
                f"got {actual_digest}."
            )
    elif require_pinned_hash:
        raise IntegrityError(
            "Launcher source SHA-256 pinning is required, but no launcher_sha256 is configured."
        )
    else:
        logger.warning(
            "Launcher source SHA-256 is unpinned (got %s). Set PEERHOST_LAUNCHER_SHA256 "
            "or launcher_sha256 in launcher.json to fail closed.",
            actual_digest,
        )
    return actual_digest


class ClientUpdater:
    """Downloads and atomically verifies Client Distribution bundles from a Coordinator Server."""

    def __init__(
        self,
        config: LauncherConfig,
        *,
        session: HttpGetter | None = None,
        manifest_verifier: ManifestVerifier | None = None,
        sleep: Callable[[float], None] = time.sleep,
    ) -> None:
        self._config = config
        self._owns_session = session is None
        self._session: HttpGetter = _new_hardened_session() if session is None else session
        self._manifest_verifier: ManifestVerifier | None = manifest_verifier
        self._sleep = sleep

    @property
    def config(self) -> LauncherConfig:
        """Return the immutable :class:`LauncherConfig` bound to this updater."""
        return self._config

    def close(self) -> None:
        """Close the internally created ``requests.Session``, if any."""
        if self._owns_session and isinstance(self._session, requests.Session):
            self._session.close()

    def __enter__(self) -> ClientUpdater:
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()

    def _ensure_safe_client_dir(self) -> Path:
        client_dir = self._config.client_dir
        if client_dir.is_symlink():
            raise PathTraversalError(f"Client directory must not be a symlink: {client_dir}")
        return client_dir.resolve()

    def fetch_world_java_version(self, *, max_bytes: int | None = None) -> str:
        """Fetch and strictly validate ``java_version`` from ``GET /world/config``."""
        limit = DEFAULT_MAX_CONFIG_JSON_BYTES if max_bytes is None else max_bytes
        if isinstance(limit, bool) or limit < 0:
            raise ValueError("max_bytes must be non-negative.")

        url = f"{self._config.server_url}{ROUTE_WORLD_CONFIG}"
        try:
            with _get_no_redirects(
                self._session,
                url,
                headers=self._config.auth_headers(),
                stream=True,
                timeout=self._config.request_timeout,
            ) as response:
                response.raise_for_status()
                raw_bytes = _read_response_bytes_bounded(
                    response,
                    max_bytes=limit,
                    label="/world/config response",
                )
            payload = json.loads(raw_bytes.decode("utf-8"))
        except requests.RequestException as exc:
            raise UpdateError(f"Failed to fetch world config from {url}: {exc}") from exc
        except (ValueError, UnicodeDecodeError) as exc:
            raise UpdateError("Server returned invalid JSON for /world/config.") from exc

        if not isinstance(payload, dict):
            raise UpdateError("Server /world/config response must be a JSON object.")

        raw_version = payload.get("java_version", "21")
        return validate_java_version(raw_version)

    def fetch_manifest(
        self,
        *,
        max_bytes: int | None = None,
        max_entries: int | None = None,
    ) -> ClientManifestResponse:
        """Fetch, verify, and validate ``GET /client/manifest``.

        Raises:
            ManifestSignatureError: If ``manifest_verifier`` rejects the payload.
            PathTraversalError: If any manifest entry escapes ``config.client_dir`` or
                collides with an in-tree symlink component.
            IntegrityError: If any manifest entry carries a malformed SHA-256 digest.
            UpdateError: On HTTP failure, redirect, oversized payload, invalid JSON/schema,
                or excessive entry count.
        """
        byte_limit = DEFAULT_MAX_MANIFEST_BYTES if max_bytes is None else max_bytes
        entry_limit = DEFAULT_MAX_MANIFEST_ENTRIES if max_entries is None else max_entries
        if isinstance(byte_limit, bool) or byte_limit < 0:
            raise ValueError("max_bytes must be non-negative.")
        if isinstance(entry_limit, bool) or entry_limit < 0:
            raise ValueError("max_entries must be non-negative.")

        url = f"{self._config.server_url}{ROUTE_CLIENT_MANIFEST}"
        try:
            with _get_no_redirects(
                self._session,
                url,
                headers=self._config.auth_headers(),
                stream=True,
                timeout=self._config.request_timeout,
            ) as response:
                response.raise_for_status()
                headers = dict(getattr(response, "headers", {}) or {})
                raw_bytes = _read_response_bytes_bounded(
                    response,
                    max_bytes=byte_limit,
                    label="Client manifest response",
                )
        except requests.RequestException as exc:
            raise UpdateError(f"Failed to download client manifest from {url}: {exc}") from exc

        active_verifier = self._manifest_verifier
        if active_verifier is None and self._config.manifest_public_key is not None:
            active_verifier = build_ed25519_manifest_verifier(self._config.manifest_public_key)
            self._manifest_verifier = active_verifier

        if active_verifier is not None:
            signature = _lookup_header_ci(headers, MANIFEST_SIGNATURE_HEADER)
            if not active_verifier(raw_bytes, signature):
                raise ManifestSignatureError("Client manifest signature verification failed.")
        elif self._config.require_signed_manifest:
            raise ManifestSignatureError(
                "Client manifest signature verification is required "
                "(require_signed_manifest=True), but no manifest_public_key or "
                "manifest_verifier is configured."
            )
        else:
            logger.warning(
                "SECURITY WARNING: Client manifest signature verification is disabled "
                "(manifest_public_key is not configured). Configure manifest_public_key and "
                "require_signed_manifest=true to verify manifest authenticity."
            )

        try:
            manifest = ClientManifestResponse.model_validate_json(raw_bytes)
        except ValidationError as exc:
            raise UpdateError(f"Invalid client manifest schema: {exc}") from exc

        if len(manifest.files) > entry_limit:
            raise UpdateError(
                f"Client manifest exceeds maximum entry count ({entry_limit})."
            )

        resolved_client = self._ensure_safe_client_dir()
        seen_paths: dict[str, str] = {}
        validated_entries: list[ClientManifestFileEntry] = []
        for entry in manifest.files:
            # Strict containment + in-tree symlink rejection prevent traversal & overwrites.
            resolve_within(resolved_client, entry.path, reject_symlinks=True)
            normalized_path = normalize_rel_path(entry.path)
            if not is_allowed_client_dist_path(normalized_path):
                raise PathTraversalError(
                    f"Manifest entry {normalized_path!r} is disallowed by client "
                    "distribution policy."
                )
            if not is_valid_sha256(entry.hash):
                raise IntegrityError(
                    f"Manifest entry {normalized_path!r} has an invalid SHA-256 digest."
                )
            normalized_hash = entry.hash.lower()
            folded_path = normalized_path.casefold()
            previous_hash = seen_paths.get(folded_path)
            if previous_hash is not None:
                if previous_hash != normalized_hash:
                    raise IntegrityError(
                        f"Manifest contains conflicting digests for {normalized_path!r}."
                    )
                continue
            seen_paths[folded_path] = normalized_hash
            validated_entries.append(
                ClientManifestFileEntry(
                    path=normalized_path,
                    hash=normalized_hash,
                    size=entry.size,
                )
            )

        return ClientManifestResponse(version=manifest.version, files=validated_entries)

    def plan_update(self, manifest: ClientManifestResponse | None = None) -> UpdatePlan:
        """Compare the remote manifest against local files under ``config.client_dir``."""
        active_manifest = self.fetch_manifest() if manifest is None else manifest
        resolved_client = self._ensure_safe_client_dir()
        up_to_date: list[str] = []
        to_download: list[ClientManifestFileEntry] = []

        for entry in active_manifest.files:
            normalized_path = normalize_rel_path(entry.path)
            target = resolve_within(resolved_client, normalized_path, reject_symlinks=True)
            if not is_allowed_client_dist_path(normalized_path):
                raise PathTraversalError(
                    f"Manifest entry {normalized_path!r} is disallowed by client "
                    "distribution policy."
                )
            if not is_valid_sha256(entry.hash):
                raise IntegrityError(
                    f"Manifest entry {normalized_path!r} has an invalid SHA-256 digest."
                )
            if not target.is_symlink() and target.is_file() and verify_sha256(
                sha256_file(target), entry.hash
            ):
                up_to_date.append(normalized_path)
            else:
                to_download.append(
                    ClientManifestFileEntry(
                        path=normalized_path,
                        hash=entry.hash.lower(),
                        size=entry.size,
                    )
                )

        return UpdatePlan(
            version=active_manifest.version,
            total_files=len(active_manifest.files),
            up_to_date=tuple(up_to_date),
            to_download=tuple(to_download),
        )

    def download_entry(
        self,
        entry: ClientManifestFileEntry,
        *,
        max_file_bytes: int | None = None,
    ) -> Path:
        """Stream one manifest entry to a sibling temp file, verify SHA-256, and replace."""
        file_limit = DEFAULT_MAX_CLIENT_FILE_BYTES if max_file_bytes is None else max_file_bytes
        if isinstance(file_limit, bool) or file_limit < 0:
            raise ValueError("max_file_bytes must be non-negative.")

        resolved_client = self._ensure_safe_client_dir()
        normalized_path = normalize_rel_path(entry.path)
        target = resolve_within(resolved_client, normalized_path, reject_symlinks=True)
        if not is_allowed_client_dist_path(normalized_path):
            raise PathTraversalError(
                f"Manifest entry {normalized_path!r} is disallowed by client distribution policy."
            )
        if not is_valid_sha256(entry.hash):
            raise IntegrityError(f"Manifest entry {entry.path!r} has an invalid SHA-256 digest.")
        if entry.size is not None:
            if isinstance(entry.size, bool) or entry.size < 0:
                raise IntegrityError(
                    f"Manifest entry {normalized_path!r} has invalid size: {entry.size!r}."
                )
            if entry.size > file_limit:
                raise IntegrityError(
                    f"Manifest entry {normalized_path!r} exceeds maximum allowed size "
                    f"({file_limit} bytes)."
                )
            effective_max = min(entry.size, file_limit)
        else:
            effective_max = file_limit

        encoded_path = encode_url_path(normalized_path)
        url = f"{self._config.server_url}{ROUTE_CLIENT_FILES}/{encoded_path}"
        resolved_client.mkdir(parents=True, exist_ok=True)
        parent_dir = _ensure_dir_no_symlinks(resolved_client, normalized_path.split("/")[:-1])
        if target.is_dir():
            raise PathTraversalError(
                f"Client destination path is an existing directory: {normalized_path!r}"
            )

        last_error: requests.RequestException | None = None
        for attempt in range(1, self._config.max_retries + 1):
            tmp_path: Path | None = None
            hasher = hashlib.sha256()
            bytes_written = 0
            try:
                with _get_no_redirects(
                    self._session,
                    url,
                    headers=self._config.auth_headers(),
                    stream=True,
                    timeout=self._config.transfer_timeout_tuple,
                ) as response:
                    response.raise_for_status()
                    declared_len = _parse_content_length(getattr(response, "headers", {}) or {})
                    if declared_len is not None and declared_len > effective_max:
                        raise IntegrityError(
                            f"Remote file {normalized_path!r} exceeds maximum allowed size "
                            f"({effective_max} bytes)."
                        )
                    if has_symlink_component(resolved_client, normalized_path):
                        raise PathTraversalError(
                            f"Client destination contains a symlink component: {normalized_path!r}"
                        )
                    with tempfile.NamedTemporaryFile(
                        mode="wb",
                        dir=parent_dir,
                        prefix=".ph-",
                        suffix=".tmp",
                        delete=False,
                    ) as handle:
                        tmp_path = Path(handle.name)
                        for chunk in response.iter_content(chunk_size=HASH_CHUNK_SIZE):
                            if not chunk:
                                continue
                            bytes_written += len(chunk)
                            if bytes_written > effective_max:
                                raise IntegrityError(
                                    f"Download for {normalized_path!r} exceeded maximum allowed "
                                    f"size ({effective_max} bytes)."
                                )
                            hasher.update(chunk)
                            handle.write(chunk)
                        handle.flush()
                        os.fsync(handle.fileno())

                if entry.size is not None and bytes_written != entry.size:
                    raise IntegrityError(
                        f"Size mismatch for {entry.path!r}: expected {entry.size} bytes, "
                        f"got {bytes_written}."
                    )

                downloaded_hash = hasher.hexdigest()
                if not verify_sha256(downloaded_hash, entry.hash):
                    raise IntegrityError(
                        f"SHA-256 mismatch for {entry.path!r}: expected {entry.hash.lower()}, "
                        f"got {downloaded_hash}."
                    )

                if has_symlink_component(resolved_client, normalized_path):
                    raise PathTraversalError(
                        f"Client destination contains a symlink component: {normalized_path!r}"
                    )
                os.replace(tmp_path, target)
                tmp_path = None
                return target
            except requests.RequestException as exc:
                last_error = exc
                logger.warning(
                    "Download failed for %s (attempt %d/%d): %s",
                    entry.path,
                    attempt,
                    self._config.max_retries,
                    exc,
                )
                if attempt < self._config.max_retries:
                    self._sleep(float(2 * attempt))
            finally:
                if tmp_path is not None:
                    unlink_quietly(tmp_path)

        raise UpdateError(
            f"Failed to download {entry.path!r} after {self._config.max_retries} attempts: "
            f"{last_error}"
        )

    def apply_update(self, *, check_only: bool = False) -> UpdateResult:
        """Compute the update plan and download/verify all missing or modified entries."""
        plan = self.plan_update()
        if check_only or not plan.to_download:
            return UpdateResult(
                version=plan.version,
                updated_files=(),
                skipped_files=plan.up_to_date,
                requirements_updated=False,
            )

        updated: list[str] = []
        requirements_updated = False
        for entry in plan.to_download:
            self.download_entry(entry)
            updated.append(entry.path)
            if entry.path.casefold() == "requirements.txt":
                requirements_updated = True

        return UpdateResult(
            version=plan.version,
            updated_files=tuple(updated),
            skipped_files=plan.up_to_date,
            requirements_updated=requirements_updated,
        )


def install_requirements(
    python_exe: Path,
    req_file: Path,
    *,
    timeout: float = 600.0,
    runner: Callable[..., Any] | None = None,
    require_hashes: bool = False,
) -> bool:
    """Validate and install client dependencies from ``req_file`` with safe ``pip`` flags.

    Returns ``False`` when running inside a frozen bundle or when ``req_file`` does
    not exist, and ``True`` once ``pip install`` succeeds. Never uses ``shell=True``.
    """
    if getattr(sys, "frozen", False):
        return False
    if req_file.is_symlink():
        raise UpdateError(f"Refusing symlinked requirements file: {req_file}")
    if not req_file.is_file():
        return False

    use_require_hashes = validate_requirements_file(req_file, require_hashes=require_hashes)
    cmd = [
        str(python_exe),
        "-m",
        "pip",
        "install",
        "--only-binary=:all:",
        "--disable-pip-version-check",
    ]
    if use_require_hashes:
        cmd.append("--require-hashes")
    cmd.extend(["-r", str(req_file)])

    run_fn = subprocess.run if runner is None else runner
    try:
        run_fn(
            cmd,
            env=sanitized_subprocess_env(),
            timeout=timeout,
            check=True,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise UpdateError(f"Failed to install client requirements from {req_file}: {exc}") from exc
    return True


__all__ = [
    "DEFAULT_MAX_CLIENT_FILE_BYTES",
    "DEFAULT_MAX_CONFIG_JSON_BYTES",
    "DEFAULT_MAX_MANIFEST_BYTES",
    "DEFAULT_MAX_MANIFEST_ENTRIES",
    "DEFAULT_MAX_REQUIREMENTS_BYTES",
    "ClientUpdater",
    "IntegrityError",
    "MANIFEST_SIGNATURE_HEADER",
    "ManifestSignatureError",
    "ManifestVerifier",
    "UpdateError",
    "UpdatePlan",
    "UpdateResult",
    "build_ed25519_manifest_verifier",
    "install_requirements",
    "is_allowed_client_dist_path",
    "validate_requirements_file",
    "verify_launcher_source",
]
