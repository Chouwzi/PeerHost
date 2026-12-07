"""PeerHost portable runtime provisioning and Client Distribution launcher package."""

from __future__ import annotations

from peerhost.launcher.config import LauncherConfig, validate_optional_sha256, validate_server_url
from peerhost.launcher.main import main
from peerhost.launcher.runtime import (
    GET_PIP_URL,
    PYTHON_EMBED_SHA256,
    PYTHON_EMBED_URL,
    PYTHON_VERSION,
    AdoptiumAsset,
    ChecksumMismatchError,
    RuntimeSetupError,
    check_system_java,
    detect_adoptium_platform,
    download_and_verify,
    ensure_embedded_python,
    ensure_java_runtime,
    fetch_adoptium_asset,
    safe_extract_tar_gz,
)
from peerhost.launcher.updater import (
    MANIFEST_SIGNATURE_HEADER,
    ClientUpdater,
    IntegrityError,
    ManifestSignatureError,
    ManifestVerifier,
    UpdateError,
    UpdatePlan,
    UpdateResult,
    install_requirements,
    verify_launcher_source,
)

__all__ = [
    "AdoptiumAsset",
    "ChecksumMismatchError",
    "ClientUpdater",
    "GET_PIP_URL",
    "IntegrityError",
    "LauncherConfig",
    "MANIFEST_SIGNATURE_HEADER",
    "ManifestSignatureError",
    "ManifestVerifier",
    "PYTHON_EMBED_SHA256",
    "PYTHON_EMBED_URL",
    "PYTHON_VERSION",
    "RuntimeSetupError",
    "UpdateError",
    "UpdatePlan",
    "UpdateResult",
    "check_system_java",
    "detect_adoptium_platform",
    "download_and_verify",
    "ensure_embedded_python",
    "ensure_java_runtime",
    "fetch_adoptium_asset",
    "install_requirements",
    "main",
    "safe_extract_tar_gz",
    "validate_optional_sha256",
    "validate_server_url",
    "verify_launcher_source",
]
