"""Client Distribution updater with strict path containment and SHA-256 verification.

Fetches ``GET /client/manifest`` (optionally authenticated via ``X-API-Key`` and
verified via a caller-supplied :data:`ManifestVerifier` signature callback),
validates every relative path via :func:`peerhost.shared.paths.resolve_within`,
streams updated files to unique sibling temp files, and verifies the SHA-256
digest of the **downloaded bytes** before calling ``os.replace``.
"""

from __future__ import annotations

import contextlib
import hashlib
import logging
import os

# subprocess is invoked strictly with list arguments and shell=False.
import subprocess  # nosec B404
import sys
import tempfile
import time
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

import requests
from pydantic import ValidationError

from peerhost.launcher.config import LauncherConfig
from peerhost.launcher.runtime import HttpGetter
from peerhost.shared.files import HASH_CHUNK_SIZE, sha256_bytes, sha256_file, verify_sha256
from peerhost.shared.paths import normalize_rel_path, resolve_within, validate_java_version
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


def _unlink_quietly(path: Path) -> None:
    with contextlib.suppress(OSError):
        path.unlink(missing_ok=True)


def _lookup_header_ci(headers: Mapping[str, str], name: str) -> str | None:
    target = name.lower()
    for key, value in headers.items():
        if key.lower() == target:
            return value
    return None


def _response_bytes(response: Any) -> bytes:
    content = getattr(response, "content", None)
    if isinstance(content, (bytes, bytearray)):
        return bytes(content)
    text = getattr(response, "text", None)
    if isinstance(text, str):
        return text.encode("utf-8")
    raise UpdateError("HTTP response does not expose readable bytes.")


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
        self._session: HttpGetter = requests.Session() if session is None else session
        self._manifest_verifier = manifest_verifier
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

    def fetch_world_java_version(self) -> str:
        """Fetch and strictly validate ``java_version`` from ``GET /world/config``."""
        url = f"{self._config.server_url}{ROUTE_WORLD_CONFIG}"
        try:
            response = self._session.get(
                url,
                headers=self._config.auth_headers(),
                timeout=self._config.request_timeout,
            )
            response.raise_for_status()
            payload = response.json()
        except requests.RequestException as exc:
            raise UpdateError(f"Failed to fetch world config from {url}: {exc}") from exc
        except ValueError as exc:
            raise UpdateError("Server returned invalid JSON for /world/config.") from exc

        if not isinstance(payload, dict):
            raise UpdateError("Server /world/config response must be a JSON object.")

        raw_version = payload.get("java_version", "21")
        return validate_java_version(raw_version)

    def fetch_manifest(self) -> ClientManifestResponse:
        """Fetch, verify, and validate ``GET /client/manifest``.

        Raises:
            ManifestSignatureError: If ``manifest_verifier`` rejects the payload.
            PathTraversalError: If any manifest entry escapes ``config.client_dir``.
            IntegrityError: If any manifest entry carries a malformed SHA-256 digest.
            UpdateError: On HTTP failure, invalid JSON/schema, or duplicate entries.
        """
        url = f"{self._config.server_url}{ROUTE_CLIENT_MANIFEST}"
        try:
            response = self._session.get(
                url,
                headers=self._config.auth_headers(),
                timeout=self._config.request_timeout,
            )
            response.raise_for_status()
        except requests.RequestException as exc:
            raise UpdateError(f"Failed to download client manifest from {url}: {exc}") from exc

        raw_bytes = _response_bytes(response)
        if self._manifest_verifier is not None:
            headers = getattr(response, "headers", {}) or {}
            signature = _lookup_header_ci(headers, MANIFEST_SIGNATURE_HEADER)
            if not self._manifest_verifier(raw_bytes, signature):
                raise ManifestSignatureError("Client manifest signature verification failed.")

        try:
            manifest = ClientManifestResponse.model_validate_json(raw_bytes)
        except ValidationError as exc:
            raise UpdateError(f"Invalid client manifest schema: {exc}") from exc

        seen_paths: dict[str, str] = {}
        validated_entries: list[ClientManifestFileEntry] = []
        for entry in manifest.files:
            # Strict containment check prevents traversal and sibling-prefix bypasses.
            resolve_within(self._config.client_dir, entry.path)
            normalized_path = normalize_rel_path(entry.path)
            if not verify_sha256(entry.hash, entry.hash):
                raise IntegrityError(
                    f"Manifest entry {normalized_path!r} has an invalid SHA-256 digest."
                )
            normalized_hash = entry.hash.lower()
            previous_hash = seen_paths.get(normalized_path)
            if previous_hash is not None:
                if previous_hash != normalized_hash:
                    raise IntegrityError(
                        f"Manifest contains conflicting digests for {normalized_path!r}."
                    )
                continue
            seen_paths[normalized_path] = normalized_hash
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
        up_to_date: list[str] = []
        to_download: list[ClientManifestFileEntry] = []

        for entry in active_manifest.files:
            target = resolve_within(self._config.client_dir, entry.path)
            normalized_path = normalize_rel_path(entry.path)
            if not verify_sha256(entry.hash, entry.hash):
                raise IntegrityError(
                    f"Manifest entry {normalized_path!r} has an invalid SHA-256 digest."
                )
            if target.is_file() and verify_sha256(sha256_file(target), entry.hash):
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

    def download_entry(self, entry: ClientManifestFileEntry) -> Path:
        """Stream one manifest entry to a sibling temp file, verify SHA-256, and replace."""
        target = resolve_within(self._config.client_dir, entry.path)
        if not verify_sha256(entry.hash, entry.hash):
            raise IntegrityError(f"Manifest entry {entry.path!r} has an invalid SHA-256 digest.")

        encoded_path = encode_url_path(entry.path)
        url = f"{self._config.server_url}{ROUTE_CLIENT_FILES}/{encoded_path}"
        target.parent.mkdir(parents=True, exist_ok=True)

        last_error: requests.RequestException | None = None
        for attempt in range(1, self._config.max_retries + 1):
            tmp_path: Path | None = None
            hasher = hashlib.sha256()
            bytes_written = 0
            try:
                with self._session.get(
                    url,
                    headers=self._config.auth_headers(),
                    stream=True,
                    timeout=self._config.transfer_timeout_tuple,
                ) as response:
                    response.raise_for_status()
                    with tempfile.NamedTemporaryFile(
                        mode="wb",
                        dir=target.parent,
                        prefix=f".{target.name}.",
                        suffix=".tmp",
                        delete=False,
                    ) as handle:
                        tmp_path = Path(handle.name)
                        for chunk in response.iter_content(chunk_size=HASH_CHUNK_SIZE):
                            if not chunk:
                                continue
                            bytes_written += len(chunk)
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
                    _unlink_quietly(tmp_path)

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
            if entry.path == "requirements.txt":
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
) -> bool:
    """Install client dependencies from ``req_file`` using subprocess list arguments.

    Returns ``False`` when running inside a frozen bundle or when ``req_file`` does
    not exist, and ``True`` once ``pip install -r`` succeeds. Never uses ``shell=True``.
    """
    if getattr(sys, "frozen", False):
        return False
    if not req_file.is_file():
        return False

    run_fn = subprocess.run if runner is None else runner
    try:
        run_fn(
            [str(python_exe), "-m", "pip", "install", "-r", str(req_file)],
            timeout=timeout,
            check=True,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise UpdateError(f"Failed to install client requirements from {req_file}: {exc}") from exc
    return True


__all__ = [
    "ClientUpdater",
    "IntegrityError",
    "MANIFEST_SIGNATURE_HEADER",
    "ManifestSignatureError",
    "ManifestVerifier",
    "UpdateError",
    "UpdatePlan",
    "UpdateResult",
    "install_requirements",
    "verify_launcher_source",
]
