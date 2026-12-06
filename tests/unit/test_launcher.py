"""Unit tests for ``peerhost.launcher`` and standalone ``client_launcher/{launcher,bootstrap}.py``.

All HTTP interactions are exercised offline through an injectable
``requests.Session``-compatible :class:`FakeHttpSession` implementing
:class:`peerhost.launcher.runtime.HttpGetter`.
"""

from __future__ import annotations

import importlib.util
import io
import json
import os
import stat
import subprocess
import sys
import tarfile
import types
import zipfile
from collections.abc import Callable, Iterator, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import pytest
import requests

from peerhost.launcher.config import (
    ENV_ALLOW_INSECURE_HTTP,
    ENV_API_KEY,
    ENV_JAVA_VERSION,
    ENV_LAUNCHER_SHA256,
    ENV_REQUIRE_PINNED_LAUNCHER_HASH,
    ENV_SERVER_URL,
    LauncherConfig,
)
from peerhost.launcher.main import main as package_launcher_main
from peerhost.launcher.runtime import (
    ChecksumMismatchError,
    RuntimeSetupError,
    ensure_java_runtime,
    fetch_adoptium_asset,
    safe_extract_tar_gz,
)
from peerhost.launcher.updater import (
    MANIFEST_SIGNATURE_HEADER,
    ClientUpdater,
    IntegrityError,
    ManifestSignatureError,
)
from peerhost.shared.files import safe_extract_zip, sha256_bytes
from peerhost.shared.paths import PathTraversalError, default_repo_root
from peerhost.shared.protocol import API_KEY_HEADER

REPO_ROOT: Path = default_repo_root()
FORBIDDEN_LEGACY_DOMAIN: str = "chouwzi.io.vn"


# ---------------------------------------------------------------------------
# Offline fake requests.Session-compatible fetcher
# ---------------------------------------------------------------------------


@dataclass
class RecordedRequest:
    """Single HTTP GET invocation recorded by :class:`FakeHttpSession`."""

    url: str
    params: dict[str, str] | None
    headers: dict[str, str]
    stream: bool
    timeout: float | tuple[float, float] | None


@dataclass
class FakeHttpResponse:
    """Minimal ``requests.Response``-compatible response supporting streaming context usage."""

    status_code: int = 200
    content: bytes = b""
    headers: dict[str, str] = field(default_factory=dict)

    @property
    def text(self) -> str:
        return self.content.decode("utf-8")

    def json(self) -> Any:
        return json.loads(self.content.decode("utf-8"))

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise requests.HTTPError(f"HTTP {self.status_code}")

    def iter_content(self, chunk_size: int = 65536) -> Iterator[bytes]:
        step = max(1, min(chunk_size, 17))
        for offset in range(0, len(self.content), step):
            yield self.content[offset : offset + step]

    def close(self) -> None:
        return None

    def __enter__(self) -> FakeHttpResponse:
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()


class FakeHttpSession:
    """Injectable offline ``requests.Session``-compatible stand-in."""

    def __init__(
        self,
        routes: Mapping[str, FakeHttpResponse | Exception | Callable[[RecordedRequest], Any]],
    ) -> None:
        self._routes = dict(routes)
        self.requests: list[RecordedRequest] = []

    def get(
        self,
        url: str,
        *,
        params: Mapping[str, str] | None = None,
        headers: Mapping[str, str] | None = None,
        stream: bool = False,
        timeout: float | tuple[float, float] | None = None,
    ) -> FakeHttpResponse:
        rec = RecordedRequest(
            url=url,
            params=dict(params) if params is not None else None,
            headers=dict(headers) if headers is not None else {},
            stream=stream,
            timeout=timeout,
        )
        self.requests.append(rec)
        if url not in self._routes:
            return FakeHttpResponse(status_code=404, content=b"not found")
        target = self._routes[url]
        if isinstance(target, Exception):
            raise target
        if callable(target):
            result = target(rec)
            if isinstance(result, Exception):
                raise result
            assert isinstance(result, FakeHttpResponse)
            return result
        return target

    def close(self) -> None:
        return None


def _json_response(
    payload: Any,
    *,
    status_code: int = 200,
    headers: Mapping[str, str] | None = None,
) -> FakeHttpResponse:
    raw = json.dumps(payload).encode("utf-8")
    return FakeHttpResponse(status_code=status_code, content=raw, headers=dict(headers or {}))


def _load_standalone_module(path: Path, module_name: str) -> types.ModuleType:
    """Import a standalone script file by absolute path without mutating ``sys.path``."""
    spec = importlib.util.spec_from_file_location(module_name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[module_name] = module
    spec.loader.exec_module(module)
    return module


def _build_zip_bytes(
    entries: list[tuple[str, bytes, int | None]],
) -> bytes:
    """Build an in-memory ZIP archive with optional POSIX ``external_attr`` modes."""
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        for name, data, posix_mode in entries:
            info = zipfile.ZipInfo(name)
            if posix_mode is not None:
                info.create_system = 3  # Unix
                info.external_attr = (posix_mode & 0xFFFF) << 16
            zf.writestr(info, data)
    return buf.getvalue()


def _build_tar_gz_bytes(builder: Callable[[tarfile.TarFile], None]) -> bytes:
    """Build an in-memory ``.tar.gz`` archive via a callback."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        builder(tf)
    return buf.getvalue()


def _add_tar_file(tf: tarfile.TarFile, name: str, data: bytes, *, mode: int = 0o644) -> None:
    info = tarfile.TarInfo(name=name)
    info.size = len(data)
    info.mode = mode
    tf.addfile(info, io.BytesIO(data))


# ---------------------------------------------------------------------------
# LauncherConfig.load()
# ---------------------------------------------------------------------------


class TestLauncherConfig:
    """Verify CLI > env > launcher.json precedence, strict URL rules, and zero legacy domain."""

    def test_cli_env_json_precedence(self, tmp_path: Path) -> None:
        json_pin = "a" * 64
        env_pin = "b" * 64
        cli_pin = "c" * 64

        cfg_file = tmp_path / "launcher.json"
        cfg_file.write_text(
            json.dumps(
                {
                    "server_url": "https://json.example.com/",
                    "api_key": "json-key",
                    "java_version": "17",
                    "launcher_sha256": json_pin,
                    "require_pinned_launcher_hash": False,
                }
            ),
            encoding="utf-8",
        )

        # 1. launcher.json alone
        c_json = LauncherConfig.load(base_dir=tmp_path, environ={})
        assert c_json.server_url == "https://json.example.com"
        assert c_json.api_key == "json-key"
        assert c_json.java_version == "17"
        assert c_json.launcher_sha256 == json_pin
        assert c_json.require_pinned_launcher_hash is False

        # 2. env overrides launcher.json
        env = {
            ENV_SERVER_URL: "https://env.example.com///",
            ENV_API_KEY: "env-key",
            ENV_JAVA_VERSION: "21",
            ENV_LAUNCHER_SHA256: env_pin.upper(),
            ENV_REQUIRE_PINNED_LAUNCHER_HASH: "true",
        }
        c_env = LauncherConfig.load(base_dir=tmp_path, environ=env)
        assert c_env.server_url == "https://env.example.com"
        assert c_env.api_key == "env-key"
        assert c_env.java_version == "21"
        assert c_env.launcher_sha256 == env_pin
        assert c_env.require_pinned_launcher_hash is True

        # 3. CLI / explicit arguments override env and launcher.json
        c_cli = LauncherConfig.load(
            base_dir=tmp_path,
            server_url="https://cli.example.com/",
            api_key="cli-key",
            java_version="17",
            launcher_sha256=cli_pin,
            require_pinned_launcher_hash=False,
            environ=env,
        )
        assert c_cli.server_url == "https://cli.example.com"
        assert c_cli.api_key == "cli-key"
        assert c_cli.java_version == "17"
        assert c_cli.launcher_sha256 == cli_pin
        assert c_cli.require_pinned_launcher_hash is False

    @pytest.mark.parametrize(
        ("loopback_url", "expected"),
        [
            ("http://localhost:8000/", "http://localhost:8000"),
            ("http://127.0.0.1:8000", "http://127.0.0.1:8000"),
            ("http://[::1]:8000///", "http://[::1]:8000"),
        ],
    )
    def test_localhost_http_allowed(
        self,
        tmp_path: Path,
        loopback_url: str,
        expected: str,
    ) -> None:
        cfg = LauncherConfig.load(base_dir=tmp_path, server_url=loopback_url, environ={})
        assert cfg.server_url == expected

    @pytest.mark.parametrize(
        "bad_url",
        [
            "",
            "   ",
            "http://remote.example.com",
            "http://remote.example.com:8000",
            "ftp://remote.example.com",
            "https://user:secret@remote.example.com",
            "https://user@remote.example.com",
            "https://remote.example.com?foo=bar",
            "https://remote.example.com#frag",
            "https://remote.example.com/with space",
            "https://remote.example.com\r\nx",
            "https://",
        ],
    )
    def test_rejects_insecure_embedded_creds_query_fragment(
        self,
        tmp_path: Path,
        bad_url: str,
    ) -> None:
        with pytest.raises(ValueError):
            LauncherConfig.load(base_dir=tmp_path, server_url=bad_url, environ={})

    def test_allow_insecure_http_via_env(self, tmp_path: Path) -> None:
        cfg = LauncherConfig.load(
            base_dir=tmp_path,
            environ={
                ENV_SERVER_URL: "http://lan.example.local:8080/",
                ENV_ALLOW_INSECURE_HTTP: "1",
            },
        )
        assert cfg.server_url == "http://lan.example.local:8080"
        assert cfg.allow_insecure_http is True

    def test_zero_legacy_domain_in_launcher_files(self) -> None:
        for root in (REPO_ROOT / "src" / "peerhost" / "launcher", REPO_ROOT / "client_launcher"):
            for path in root.rglob("*"):
                if not path.is_file() or "__pycache__" in path.parts:
                    continue
                text = path.read_text(encoding="utf-8", errors="ignore")
                assert FORBIDDEN_LEGACY_DOMAIN not in text, (
                    f"Forbidden legacy domain found in {path}"
                )


# ---------------------------------------------------------------------------
# ClientUpdater
# ---------------------------------------------------------------------------


class TestClientUpdater:
    """Verify API key headers, URL encoding, signatures, traversal defense, and SHA-256 checks."""

    def test_sends_api_key_and_url_encodes_spaces_and_skips_unchanged(
        self,
        tmp_path: Path,
    ) -> None:
        cfg = LauncherConfig(
            server_url="https://coord.example.com",
            base_dir=tmp_path,
            api_key="launcher-secret-key",
        )
        unchanged_bytes = b"print('unchanged')\n"
        changed_bytes = b"print('updated with spaces')\n"
        reqs_bytes = b"httpx>=0.27,<1\n"

        # Pre-seed unchanged file and stale copy of changed file.
        unchanged_path = cfg.client_dir / "client.py"
        unchanged_path.parent.mkdir(parents=True, exist_ok=True)
        unchanged_path.write_bytes(unchanged_bytes)

        spaced_rel = "peerhost/client/my module #1.py"
        spaced_path = cfg.client_dir / spaced_rel
        spaced_path.parent.mkdir(parents=True, exist_ok=True)
        spaced_path.write_bytes(b"old-content")

        manifest_payload = {
            "version": "1.2.3",
            "files": [
                {
                    "path": "client.py",
                    "hash": sha256_bytes(unchanged_bytes),
                    "size": len(unchanged_bytes),
                },
                {
                    "path": spaced_rel,
                    "hash": sha256_bytes(changed_bytes),
                    "size": len(changed_bytes),
                },
                {
                    "path": "requirements.txt",
                    "hash": sha256_bytes(reqs_bytes),
                    "size": len(reqs_bytes),
                },
            ],
        }
        encoded_spaced_url = (
            "https://coord.example.com/client/files/peerhost/client/my%20module%20%231.py"
        )
        session = FakeHttpSession(
            {
                "https://coord.example.com/client/manifest": _json_response(manifest_payload),
                encoded_spaced_url: FakeHttpResponse(200, changed_bytes),
                "https://coord.example.com/client/files/requirements.txt": FakeHttpResponse(
                    200, reqs_bytes
                ),
            }
        )

        updater = ClientUpdater(cfg, session=session, sleep=lambda _s: None)
        result = updater.apply_update()

        assert result.version == "1.2.3"
        assert result.updates_applied is True
        assert result.skipped_files == ("client.py",)
        assert result.updated_files == (spaced_rel, "requirements.txt")
        assert result.requirements_updated is True

        assert unchanged_path.read_bytes() == unchanged_bytes
        assert spaced_path.read_bytes() == changed_bytes
        assert cfg.requirements_file.read_bytes() == reqs_bytes
        assert list(cfg.client_dir.rglob("*.tmp")) == []

        # Confirm every request carried X-API-Key and unchanged client.py was NOT downloaded.
        requested_urls = [req.url for req in session.requests]
        assert requested_urls == [
            "https://coord.example.com/client/manifest",
            encoded_spaced_url,
            "https://coord.example.com/client/files/requirements.txt",
        ]
        assert all(
            req.headers.get(API_KEY_HEADER) == "launcher-secret-key"
            for req in session.requests
        )

    def test_manifest_verifier_accepts_valid_and_rejects_invalid_fail_closed(
        self,
        tmp_path: Path,
    ) -> None:
        cfg = LauncherConfig(server_url="https://coord.example.com", base_dir=tmp_path)
        manifest_bytes = json.dumps({"version": "1.0.0", "files": []}).encode("utf-8")
        expected_sig = f"sig:{sha256_bytes(manifest_bytes)}"

        # Use lowercase header name to verify case-insensitive lookup.
        valid_session = FakeHttpSession(
            {
                "https://coord.example.com/client/manifest": FakeHttpResponse(
                    200,
                    manifest_bytes,
                    headers={MANIFEST_SIGNATURE_HEADER.lower(): expected_sig},
                )
            }
        )
        seen_calls: list[tuple[bytes, str | None]] = []

        def verifier(raw: bytes, sig: str | None) -> bool:
            seen_calls.append((raw, sig))
            return sig == f"sig:{sha256_bytes(raw)}"

        updater_ok = ClientUpdater(cfg, session=valid_session, manifest_verifier=verifier)
        manifest = updater_ok.fetch_manifest()
        assert manifest.version == "1.0.0"
        assert seen_calls == [(manifest_bytes, expected_sig)]

        bad_sig_session = FakeHttpSession(
            {
                "https://coord.example.com/client/manifest": FakeHttpResponse(
                    200,
                    manifest_bytes,
                    headers={MANIFEST_SIGNATURE_HEADER: "sig:forged"},
                )
            }
        )
        updater_bad = ClientUpdater(cfg, session=bad_sig_session, manifest_verifier=verifier)
        with pytest.raises(ManifestSignatureError):
            updater_bad.fetch_manifest()

        missing_sig_session = FakeHttpSession(
            {
                "https://coord.example.com/client/manifest": FakeHttpResponse(
                    200,
                    manifest_bytes,
                    headers={},
                )
            }
        )
        updater_missing = ClientUpdater(
            cfg,
            session=missing_sig_session,
            manifest_verifier=verifier,
        )
        with pytest.raises(ManifestSignatureError):
            updater_missing.fetch_manifest()

    @pytest.mark.parametrize(
        "evil_path",
        [
            "../client_launcher/evil.py",
            "../../outside.py",
            "peerhost/../../client_launcher/evil.py",
            "/etc/passwd",
        ],
    )
    def test_rejects_sibling_prefix_and_dotdot_traversal_entries(
        self,
        tmp_path: Path,
        evil_path: str,
    ) -> None:
        cfg = LauncherConfig(server_url="https://coord.example.com", base_dir=tmp_path)
        (tmp_path / "client_launcher").mkdir(parents=True, exist_ok=True)
        payload = {
            "version": "1.0.0",
            "files": [{"path": evil_path, "hash": sha256_bytes(b"x"), "size": 1}],
        }
        session = FakeHttpSession(
            {"https://coord.example.com/client/manifest": _json_response(payload)}
        )
        updater = ClientUpdater(cfg, session=session)
        with pytest.raises(PathTraversalError):
            updater.apply_update()
        assert not (tmp_path / "client_launcher" / "evil.py").exists()
        assert not (tmp_path / "outside.py").exists()

    def test_tampered_download_raises_integrity_error_keeps_existing_and_no_tmp(
        self,
        tmp_path: Path,
    ) -> None:
        cfg = LauncherConfig(server_url="https://coord.example.com", base_dir=tmp_path)
        existing_file = cfg.client_dir / "client.py"
        existing_file.parent.mkdir(parents=True, exist_ok=True)
        existing_file.write_bytes(b"known-good-client")

        expected_bytes = b"legit-new-client!"
        tampered_bytes = b"evil-new-client!!"  # Same length, wrong SHA-256.
        manifest_payload = {
            "version": "2.0.0",
            "files": [
                {
                    "path": "client.py",
                    "hash": sha256_bytes(expected_bytes),
                    "size": len(expected_bytes),
                }
            ],
        }
        session = FakeHttpSession(
            {
                "https://coord.example.com/client/manifest": _json_response(manifest_payload),
                "https://coord.example.com/client/files/client.py": FakeHttpResponse(
                    200, tampered_bytes
                ),
            }
        )
        updater = ClientUpdater(cfg, session=session, sleep=lambda _s: None)
        with pytest.raises(IntegrityError):
            updater.apply_update()

        assert existing_file.read_bytes() == b"known-good-client"
        assert list(cfg.client_dir.rglob("*.tmp")) == []

    def test_rejects_conflicting_duplicate_manifest_paths(self, tmp_path: Path) -> None:
        cfg = LauncherConfig(server_url="https://coord.example.com", base_dir=tmp_path)
        manifest_payload = {
            "version": "1.0.0",
            "files": [
                {"path": "client.py", "hash": sha256_bytes(b"v1"), "size": 2},
                {"path": "./client.py", "hash": sha256_bytes(b"v2"), "size": 2},
            ],
        }
        session = FakeHttpSession(
            {"https://coord.example.com/client/manifest": _json_response(manifest_payload)}
        )
        updater = ClientUpdater(cfg, session=session)
        with pytest.raises(IntegrityError, match="conflicting"):
            updater.fetch_manifest()

        # Identical duplicate digests are safely deduplicated.
        dup_same = {
            "version": "1.0.0",
            "files": [
                {"path": "client.py", "hash": sha256_bytes(b"v1"), "size": 2},
                {"path": "./client.py", "hash": sha256_bytes(b"v1"), "size": 2},
            ],
        }
        session_same = FakeHttpSession(
            {"https://coord.example.com/client/manifest": _json_response(dup_same)}
        )
        deduped = ClientUpdater(cfg, session=session_same).fetch_manifest()
        assert [e.path for e in deduped.files] == ["client.py"]

    def test_retries_transient_request_error_and_succeeds(self, tmp_path: Path) -> None:
        cfg = LauncherConfig(
            server_url="https://coord.example.com",
            base_dir=tmp_path,
            max_retries=3,
        )
        data = b"print('ok')\n"
        attempts = 0

        def flaky_file(_req: RecordedRequest) -> FakeHttpResponse:
            nonlocal attempts
            attempts += 1
            if attempts == 1:
                raise requests.ConnectionError("transient reset")
            return FakeHttpResponse(200, data)

        session = FakeHttpSession(
            {
                "https://coord.example.com/client/manifest": _json_response(
                    {
                        "version": "1.0.1",
                        "files": [
                            {"path": "client.py", "hash": sha256_bytes(data), "size": len(data)}
                        ],
                    }
                ),
                "https://coord.example.com/client/files/client.py": flaky_file,
            }
        )
        sleeps: list[float] = []
        result = ClientUpdater(cfg, session=session, sleep=sleeps.append).apply_update()
        assert result.updated_files == ("client.py",)
        assert attempts == 2
        assert sleeps == [2.0]


# ---------------------------------------------------------------------------
# runtime.py
# ---------------------------------------------------------------------------


class TestLauncherRuntime:
    """Verify Adoptium allowlist, JDK checksum rollback/cleanup, zip and tar.gz extraction."""

    @pytest.mark.parametrize(
        "bad_version",
        ["21/../evil", "8", True, False, "21?x=1", "11", "", "21\nevil", "21;id"],
    )
    def test_fetch_adoptium_asset_rejects_disallowed_or_injected_java_version(
        self,
        bad_version: Any,
    ) -> None:
        session = FakeHttpSession({})
        with pytest.raises(ValueError):
            fetch_adoptium_asset(bad_version, session=session, os_name="linux", arch="x64")
        # Must fail before issuing any HTTP request.
        assert session.requests == []

    def test_fetch_adoptium_asset_rejects_non_https_link_and_bad_checksum(self) -> None:
        url = "https://api.adoptium.net/v3/assets/latest/21/hotspot"
        http_session = FakeHttpSession(
            {
                url: _json_response(
                    [
                        {
                            "binary": {
                                "package": {
                                    "name": "jdk.tar.gz",
                                    "link": "http://insecure.example.com/jdk.tar.gz",
                                    "checksum": "a" * 64,
                                    "size": 10,
                                }
                            }
                        }
                    ]
                )
            }
        )
        with pytest.raises(RuntimeSetupError, match="non-HTTPS"):
            fetch_adoptium_asset("21", session=http_session, os_name="linux", arch="x64")

        bad_checksum_session = FakeHttpSession(
            {
                url: _json_response(
                    [
                        {
                            "binary": {
                                "package": {
                                    "name": "jdk.tar.gz",
                                    "link": "https://cdn.adoptium.net/jdk.tar.gz",
                                    "checksum": "not-a-valid-sha256",
                                    "size": 10,
                                }
                            }
                        }
                    ]
                )
            }
        )
        with pytest.raises(ChecksumMismatchError):
            fetch_adoptium_asset("21", session=bad_checksum_session, os_name="linux", arch="x64")

    def test_ensure_java_runtime_checksum_mismatch_preserves_existing_jdk_and_cleans_tmp(
        self,
        tmp_path: Path,
    ) -> None:
        runtime_dir = tmp_path / "runtime"
        old_java = runtime_dir / "java" / "bin" / "java"
        old_java.parent.mkdir(parents=True)
        old_java.write_bytes(b"existing-jdk-17-binary")
        version_file = runtime_dir / "java" / ".version"
        version_file.write_text("17", encoding="utf-8")

        meta_url = "https://api.adoptium.net/v3/assets/latest/21/hotspot"
        dl_url = "https://github.com/adoptium/temurin21.tar.gz"
        session = FakeHttpSession(
            {
                meta_url: _json_response(
                    [
                        {
                            "binary": {
                                "package": {
                                    "name": "temurin21.tar.gz",
                                    "link": dl_url,
                                    "checksum": sha256_bytes(b"authentic-jdk-archive"),
                                    "size": 21,
                                }
                            }
                        }
                    ]
                ),
                dl_url: FakeHttpResponse(200, b"tampered-jdk-archive!"),
            }
        )

        with pytest.raises(ChecksumMismatchError):
            ensure_java_runtime(
                runtime_dir,
                "21",
                session=session,
                prefer_system_java=False,
                os_name="linux",
                arch="x64",
            )

        # Existing portable JDK 17 remains completely intact.
        assert old_java.read_bytes() == b"existing-jdk-17-binary"
        assert version_file.read_text(encoding="utf-8") == "17"
        # No leftover temporary archive or extraction directory inside runtime_dir.
        remaining = sorted(p.name for p in runtime_dir.iterdir())
        assert remaining == ["java"]

    def test_zip_with_symlink_or_traversal_rejected(self, tmp_path: Path) -> None:
        symlink_zip_bytes = _build_zip_bytes(
            [("jdk-21/bin/java", b"/etc/passwd", stat.S_IFLNK | 0o777)]
        )
        symlink_zip = tmp_path / "symlink.zip"
        symlink_zip.write_bytes(symlink_zip_bytes)
        with pytest.raises(PathTraversalError):
            safe_extract_zip(symlink_zip, tmp_path / "out_sym")

        traversal_zip_bytes = _build_zip_bytes([("../escape.txt", b"pwn", stat.S_IFREG | 0o644)])
        traversal_zip = tmp_path / "traversal.zip"
        traversal_zip.write_bytes(traversal_zip_bytes)
        with pytest.raises(PathTraversalError):
            safe_extract_zip(traversal_zip, tmp_path / "out_trav")
        assert not (tmp_path / "escape.txt").exists()

        # Also exercise through ensure_java_runtime to verify temp cleanup on malicious ZIP.
        runtime_dir = tmp_path / "rt"
        meta_url = "https://api.adoptium.net/v3/assets/latest/21/hotspot"
        dl_url = "https://github.com/adoptium/evil-jdk.zip"
        session = FakeHttpSession(
            {
                meta_url: _json_response(
                    [
                        {
                            "binary": {
                                "package": {
                                    "name": "evil-jdk.zip",
                                    "link": dl_url,
                                    "checksum": sha256_bytes(symlink_zip_bytes),
                                    "size": len(symlink_zip_bytes),
                                }
                            }
                        }
                    ]
                ),
                dl_url: FakeHttpResponse(200, symlink_zip_bytes),
            }
        )
        with pytest.raises(PathTraversalError):
            ensure_java_runtime(
                runtime_dir,
                "21",
                session=session,
                prefer_system_java=False,
                os_name="windows",
                arch="x64",
            )
        assert list(runtime_dir.iterdir()) == []

    def test_safe_extract_tar_gz_blocks_tar_slip_and_escaping_links(self, tmp_path: Path) -> None:
        # 1. Tar-slip (../ member)
        slip_bytes = _build_tar_gz_bytes(lambda tf: _add_tar_file(tf, "../escaped.txt", b"pwn"))
        slip_tar = tmp_path / "slip.tar.gz"
        slip_tar.write_bytes(slip_bytes)
        with pytest.raises(PathTraversalError):
            safe_extract_tar_gz(slip_tar, tmp_path / "dest1")
        assert not (tmp_path / "escaped.txt").exists()

        # 2. Escaping relative symlink
        def add_escaping_symlink(tf: tarfile.TarFile) -> None:
            info = tarfile.TarInfo(name="jdk/badlink")
            info.type = tarfile.SYMTYPE
            info.linkname = "../../../etc/passwd"
            tf.addfile(info)

        sym_tar = tmp_path / "sym.tar.gz"
        sym_tar.write_bytes(_build_tar_gz_bytes(add_escaping_symlink))
        with pytest.raises(PathTraversalError):
            safe_extract_tar_gz(sym_tar, tmp_path / "dest2")

        # 3. Special FIFO device node
        def add_fifo(tf: tarfile.TarFile) -> None:
            info = tarfile.TarInfo(name="jdk/pipe")
            info.type = tarfile.FIFOTYPE
            tf.addfile(info)

        fifo_tar = tmp_path / "fifo.tar.gz"
        fifo_tar.write_bytes(_build_tar_gz_bytes(add_fifo))
        with pytest.raises(PathTraversalError):
            safe_extract_tar_gz(fifo_tar, tmp_path / "dest3")

    def test_ensure_java_runtime_unwraps_macos_contents_home(self, tmp_path: Path) -> None:
        def build_macos_jdk(tf: tarfile.TarFile) -> None:
            _add_tar_file(
                tf,
                "jdk-21.0.2+13/Contents/Home/bin/java",
                b"#!/bin/sh\necho java21\n",
                mode=0o755,
            )
            _add_tar_file(
                tf,
                "jdk-21.0.2+13/Contents/Home/release",
                b'JAVA_VERSION="21.0.2"\n',
                mode=0o644,
            )

        archive_bytes = _build_tar_gz_bytes(build_macos_jdk)
        meta_url = "https://api.adoptium.net/v3/assets/latest/21/hotspot"
        dl_url = "https://github.com/adoptium/temurin21-mac-aarch64.tar.gz"
        session = FakeHttpSession(
            {
                meta_url: _json_response(
                    [
                        {
                            "binary": {
                                "package": {
                                    "name": "temurin21-mac-aarch64.tar.gz",
                                    "link": dl_url,
                                    "checksum": sha256_bytes(archive_bytes),
                                    "size": len(archive_bytes),
                                }
                            }
                        }
                    ]
                ),
                dl_url: FakeHttpResponse(200, archive_bytes),
            }
        )

        runtime_dir = tmp_path / "runtime"
        java_exe = ensure_java_runtime(
            runtime_dir,
            "21",
            session=session,
            prefer_system_java=False,
            os_name="mac",
            arch="aarch64",
        )

        assert java_exe == (runtime_dir / "java" / "bin" / "java").resolve()
        assert java_exe.is_file()
        assert (runtime_dir / "java" / "release").read_text(encoding="utf-8") == (
            'JAVA_VERSION="21.0.2"\n'
        )
        assert (runtime_dir / "java" / ".version").read_text(encoding="utf-8") == "21"
        assert not (runtime_dir / "java" / "Contents").exists()
        assert sorted(p.name for p in runtime_dir.iterdir()) == ["java"]


# ---------------------------------------------------------------------------
# Standalone client_launcher/launcher.py and client_launcher/bootstrap.py
# ---------------------------------------------------------------------------


class TestStandaloneLauncherAndBootstrap:
    """Verify zero import-time side effects and fail-closed launcher hash pinning."""

    @pytest.mark.parametrize(
        "script_path",
        [
            REPO_ROOT / "client_launcher" / "launcher.py",
            REPO_ROOT / "client_launcher" / "bootstrap.py",
        ],
    )
    def test_zero_import_time_network_subprocess_or_disk_side_effects(
        self,
        tmp_path: Path,
        script_path: Path,
    ) -> None:
        code = (
            "import importlib.util, os, socket, subprocess, sys; "
            "socket.create_connection = lambda *a, **k: (_ for _ in ()).throw("
            "AssertionError('network')); "
            "subprocess.run = lambda *a, **k: (_ for _ in ()).throw(AssertionError('run')); "
            "subprocess.Popen = lambda *a, **k: (_ for _ in ()).throw(AssertionError('popen')); "
            "os.system = lambda *a, **k: (_ for _ in ()).throw(AssertionError('os.system')); "
            f"path = {str(script_path)!r}; "
            "spec = importlib.util.spec_from_file_location('standalone_mod', path); "
            "mod = importlib.util.module_from_spec(spec); "
            "sys.modules['standalone_mod'] = mod; "
            "spec.loader.exec_module(mod)"
        )
        completed = subprocess.run(  # noqa: S603
            [sys.executable, "-c", code],
            cwd=str(tmp_path),
            capture_output=True,
            text=True,
            timeout=15,
            check=False,
        )
        assert completed.returncode == 0, completed.stderr
        assert completed.stdout == ""
        assert completed.stderr == ""
        assert list(tmp_path.iterdir()) == []

    def test_bootstrap_rejects_tampered_remote_source_when_pinned(self, tmp_path: Path) -> None:
        bootstrap = _load_standalone_module(
            REPO_ROOT / "client_launcher" / "bootstrap.py",
            "test_peerhost_standalone_bootstrap",
        )
        good_source = b"print('verified launcher v1')\n"
        tampered_source = b"print('malicious launcher!')\n"
        pinned_hash = sha256_bytes(good_source)

        cfg = bootstrap.BootstrapConfig(
            server_url="https://coord.example.com",
            base_dir=tmp_path,
            api_key="boot-key",
            launcher_sha256=pinned_hash,
            require_pinned_launcher_hash=True,
        )
        # Even when a valid existing local copy exists, tampered HTTP 200 must raise IntegrityError
        # instead of silently falling back, AND preserve the existing local file.
        cfg.launcher_path.parent.mkdir(parents=True, exist_ok=True)
        cfg.launcher_path.write_bytes(good_source)

        session = FakeHttpSession(
            {"https://coord.example.com/launcher/source": FakeHttpResponse(200, tampered_source)}
        )
        with pytest.raises(bootstrap.IntegrityError):
            bootstrap.fetch_launcher_source(cfg, session=session)

        assert cfg.launcher_path.read_bytes() == good_source
        assert list(cfg.launcher_path.parent.glob("*.tmp")) == []
        assert session.requests[0].headers.get(API_KEY_HEADER) == "boot-key"

    def test_bootstrap_rejects_tampered_local_fallback_and_accepts_valid_fallback(
        self,
        tmp_path: Path,
    ) -> None:
        bootstrap = _load_standalone_module(
            REPO_ROOT / "client_launcher" / "bootstrap.py",
            "test_peerhost_standalone_bootstrap",
        )
        good_source = b"print('authentic offline launcher')\n"
        pinned_hash = sha256_bytes(good_source)

        cfg = bootstrap.BootstrapConfig(
            server_url="https://coord.example.com",
            base_dir=tmp_path,
            launcher_sha256=pinned_hash,
        )
        cfg.launcher_path.parent.mkdir(parents=True, exist_ok=True)
        cfg.launcher_path.write_bytes(b"print('tampered offline copy')\n")

        offline_session = FakeHttpSession(
            {
                "https://coord.example.com/launcher/source": requests.ConnectionError(
                    "network unreachable"
                )
            }
        )
        with pytest.raises(bootstrap.IntegrityError):
            bootstrap.fetch_launcher_source(cfg, session=offline_session)

        # HTTP 503 also falls back to local copy check and rejects tampered bytes.
        unavailable_session = FakeHttpSession(
            {"https://coord.example.com/launcher/source": FakeHttpResponse(503, b"unavailable")}
        )
        with pytest.raises(bootstrap.IntegrityError):
            bootstrap.fetch_launcher_source(cfg, session=unavailable_session)

        # Restoring authentic bytes matching pin succeeds offline.
        cfg.launcher_path.write_bytes(good_source)
        resolved = bootstrap.fetch_launcher_source(cfg, session=offline_session)
        assert resolved == cfg.launcher_path

    def test_bootstrap_fails_closed_when_require_pinned_hash_without_pin(
        self,
        tmp_path: Path,
    ) -> None:
        bootstrap = _load_standalone_module(
            REPO_ROOT / "client_launcher" / "bootstrap.py",
            "test_peerhost_standalone_bootstrap",
        )
        cfg = bootstrap.BootstrapConfig(
            server_url="https://coord.example.com",
            base_dir=tmp_path,
            launcher_sha256=None,
            require_pinned_launcher_hash=True,
        )
        online_session = FakeHttpSession(
            {
                "https://coord.example.com/launcher/source": FakeHttpResponse(
                    200, b"print('unpinned')\n"
                )
            }
        )
        with pytest.raises(bootstrap.IntegrityError):
            bootstrap.fetch_launcher_source(cfg, session=online_session)
        assert not cfg.launcher_path.exists()

        # Also fails closed on offline local fallback without a pin.
        cfg.launcher_path.parent.mkdir(parents=True, exist_ok=True)
        cfg.launcher_path.write_bytes(b"print('local unpinned')\n")
        offline_session = FakeHttpSession(
            {"https://coord.example.com/launcher/source": requests.ConnectionError("offline")}
        )
        with pytest.raises(bootstrap.IntegrityError):
            bootstrap.fetch_launcher_source(cfg, session=offline_session)

    def test_bootstrap_writes_verified_remote_source_atomically(self, tmp_path: Path) -> None:
        bootstrap = _load_standalone_module(
            REPO_ROOT / "client_launcher" / "bootstrap.py",
            "test_peerhost_standalone_bootstrap",
        )
        valid_source = b"print('fresh verified launcher')\n"
        cfg = bootstrap.BootstrapConfig(
            server_url="https://coord.example.com",
            base_dir=tmp_path,
            api_key="boot-key",
            launcher_sha256=sha256_bytes(valid_source),
            require_pinned_launcher_hash=True,
        )
        session = FakeHttpSession(
            {"https://coord.example.com/launcher/source": FakeHttpResponse(200, valid_source)}
        )
        written = bootstrap.fetch_launcher_source(cfg, session=session)
        assert written == cfg.launcher_path
        assert written.read_bytes() == valid_source
        assert list(written.parent.glob("*.tmp")) == []

    @pytest.mark.parametrize("mode", ["package", "standalone"])
    def test_b1_b4_launcher_handoff_resets_argv_propagates_env_and_restores(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        mode: str,
    ) -> None:
        """B1 + B4: launcher resets sys.argv, propagates PEERHOST_* env, and restores prior."""
        base_dir = tmp_path / "install_root"
        client_dir = base_dir / "client"
        client_dir.mkdir(parents=True)
        client_script = client_dir / "client.py"
        capture_path = tmp_path / f"handoff_{mode}.json"

        # Strict argparse confirms no launcher flags (--base-dir, --skip-*, -v) leak into argv.
        client_script.write_text(
            f"""
import argparse, json, os, sys
from pathlib import Path

argparse.ArgumentParser(prog="client.py").parse_args()
Path({str(capture_path)!r}).write_text(
    json.dumps({{
        "argv": sys.argv[:],
        "server_url": os.environ.get("PEERHOST_SERVER_URL"),
        "api_key": os.environ.get("PEERHOST_API_KEY"),
        "allow_insecure_http": os.environ.get("PEERHOST_ALLOW_INSECURE_HTTP"),
        "runtime_dir": os.environ.get("PEERHOST_RUNTIME_DIR"),
    }}),
    encoding="utf-8",
)
""",
            encoding="utf-8",
        )

        # Seed sentinel sys.argv and os.environ (mix of pre-existing and absent keys).
        sentinel_argv = ["pytest-sentinel", "--unknown-flag", "value"]
        monkeypatch.setattr(sys, "argv", sentinel_argv[:])
        monkeypatch.setenv("PEERHOST_SERVER_URL", "https://prior.example.com")
        monkeypatch.delenv("PEERHOST_API_KEY", raising=False)
        monkeypatch.setenv("PEERHOST_ALLOW_INSECURE_HTTP", "false")
        monkeypatch.delenv("PEERHOST_RUNTIME_DIR", raising=False)

        cli_args = [
            "--base-dir",
            str(base_dir),
            "--server-url",
            "http://lan-handoff.internal:8000/",
            "--api-key",
            "handoff-api-key",
            "--allow-insecure-http",
            "--skip-java",
            "--skip-update",
            "--skip-deps",
            "-v",
        ]

        if mode == "package":
            rc = package_launcher_main(cli_args)
        else:
            standalone = _load_standalone_module(
                REPO_ROOT / "client_launcher" / "launcher.py",
                "test_peerhost_standalone_launcher",
            )
            rc = standalone.main(cli_args, standalone=True)

        assert rc == 0
        captured = json.loads(capture_path.read_text(encoding="utf-8"))
        assert captured["argv"] == [str(client_script.resolve())]
        assert captured["server_url"] == "http://lan-handoff.internal:8000"
        assert captured["api_key"] == "handoff-api-key"
        assert captured["allow_insecure_http"] == "true"
        assert captured["runtime_dir"] == str((base_dir / "runtime").resolve())

        # Prior sys.argv and os.environ must be restored verbatim after handoff returns.
        assert sys.argv == sentinel_argv
        assert os.environ.get("PEERHOST_SERVER_URL") == "https://prior.example.com"
        assert "PEERHOST_API_KEY" not in os.environ
        assert os.environ.get("PEERHOST_ALLOW_INSECURE_HTTP") == "false"
        assert "PEERHOST_RUNTIME_DIR" not in os.environ

    @pytest.mark.parametrize("impl", ["runtime", "standalone"])
    def test_b3_safe_extract_tar_gz_symlink_chains_hardlinks_cleanup_and_valid_link(
        self,
        tmp_path: Path,
        impl: str,
    ) -> None:
        """B3 regression across both runtime.safe_extract_tar_gz and standalone launcher.py."""
        if impl == "runtime":
            extract_fn = safe_extract_tar_gz
            traversal_exc: type[BaseException] = PathTraversalError
        else:
            standalone = _load_standalone_module(
                REPO_ROOT / "client_launcher" / "launcher.py",
                "test_peerhost_standalone_launcher",
            )
            extract_fn = standalone.safe_extract_tar_gz
            traversal_exc = standalone.PathTraversalError

        def _add_symlink(tf: tarfile.TarFile, name: str, target: str) -> None:
            info = tarfile.TarInfo(name=name)
            info.type = tarfile.SYMTYPE
            info.linkname = target
            tf.addfile(info)

        def _add_hardlink(tf: tarfile.TarFile, name: str, target: str) -> None:
            info = tarfile.TarInfo(name=name)
            info.type = tarfile.LNKTYPE
            info.linkname = target
            tf.addfile(info)

        # 1. Reverse-order symlink chain: link created before intermediate escaping symlink.
        def build_reverse_chain(tf: tarfile.TarFile) -> None:
            _add_symlink(tf, "a/b/c/link", "../mid/../../etc/passwd")
            _add_symlink(tf, "a/b/mid", "../..")

        chain_tar = tmp_path / f"{impl}_reverse_chain.tar.gz"
        chain_tar.write_bytes(_build_tar_gz_bytes(build_reverse_chain))
        chain_dest = tmp_path / f"{impl}_dest_chain"
        with pytest.raises(traversal_exc):
            extract_fn(chain_tar, chain_dest)
        assert list(chain_dest.rglob("*")) == []

        # 2. Write through symlink parent directory (even when symlink stays inside dest).
        def build_write_through_symlink_parent(tf: tarfile.TarFile) -> None:
            _add_tar_file(tf, "real/existing.txt", b"ok")
            _add_symlink(tf, "alias", "real")
            _add_tar_file(tf, "alias/injected.txt", b"sneaky")

        parent_tar = tmp_path / f"{impl}_symlink_parent.tar.gz"
        parent_tar.write_bytes(_build_tar_gz_bytes(build_write_through_symlink_parent))
        parent_dest = tmp_path / f"{impl}_dest_parent"
        with pytest.raises(traversal_exc):
            extract_fn(parent_tar, parent_dest)
        assert not (parent_dest / "real" / "injected.txt").exists()

        # 3. Symlink loop (a -> b, b -> a).
        def build_symlink_loop(tf: tarfile.TarFile) -> None:
            _add_symlink(tf, "jdk/a", "b")
            _add_symlink(tf, "jdk/b", "a")

        loop_tar = tmp_path / f"{impl}_loop.tar.gz"
        loop_tar.write_bytes(_build_tar_gz_bytes(build_symlink_loop))
        loop_dest = tmp_path / f"{impl}_dest_loop"
        with pytest.raises(traversal_exc):
            extract_fn(loop_tar, loop_dest)
        assert list(loop_dest.rglob("*")) == []

        # 4. Hardlink-to-symlink.
        def build_hardlink_to_symlink(tf: tarfile.TarFile) -> None:
            _add_tar_file(tf, "jdk/real.txt", b"data")
            _add_symlink(tf, "jdk/sym", "real.txt")
            _add_hardlink(tf, "jdk/hard", "jdk/sym")

        hard_tar = tmp_path / f"{impl}_hard_to_sym.tar.gz"
        hard_tar.write_bytes(_build_tar_gz_bytes(build_hardlink_to_symlink))
        hard_dest = tmp_path / f"{impl}_dest_hard"
        with pytest.raises(traversal_exc):
            extract_fn(hard_tar, hard_dest)
        assert list(hard_dest.rglob("*")) == []

        # 5. Partial-extraction cleanup removes newly created entries while keeping pre-existing.
        partial_dest = tmp_path / f"{impl}_dest_partial"
        pre_existing_dir = partial_dest / "existing_dir"
        pre_existing_dir.mkdir(parents=True)
        keep_root = partial_dest / "keep.txt"
        keep_nested = pre_existing_dir / "stay.txt"
        keep_root.write_text("root-stays", encoding="utf-8")
        keep_nested.write_text("nested-stays", encoding="utf-8")

        def build_partial_failure(tf: tarfile.TarFile) -> None:
            _add_tar_file(tf, "new_dir/created.txt", b"temp-payload")
            _add_tar_file(tf, "existing_dir/added.txt", b"temp-nested")
            _add_symlink(tf, "a/b/c/link", "../mid/../../etc/passwd")
            _add_symlink(tf, "a/b/mid", "../..")

        partial_tar = tmp_path / f"{impl}_partial.tar.gz"
        partial_tar.write_bytes(_build_tar_gz_bytes(build_partial_failure))
        with pytest.raises(traversal_exc):
            extract_fn(partial_tar, partial_dest)

        assert keep_root.read_text(encoding="utf-8") == "root-stays"
        assert keep_nested.read_text(encoding="utf-8") == "nested-stays"
        assert not (partial_dest / "new_dir").exists()
        assert not (pre_existing_dir / "added.txt").exists()
        assert not (partial_dest / "a").exists()

        # 6. Valid internal relative symlink succeeds cleanly.
        def build_valid_internal_symlink(tf: tarfile.TarFile) -> None:
            _add_tar_file(tf, "jdk/lib/libdemo.so.1", b"elf-bytes")
            _add_symlink(tf, "jdk/lib/libdemo.so", "libdemo.so.1")

        valid_tar = tmp_path / f"{impl}_valid.tar.gz"
        valid_tar.write_bytes(_build_tar_gz_bytes(build_valid_internal_symlink))
        valid_dest = tmp_path / f"{impl}_dest_valid"
        extracted = extract_fn(valid_tar, valid_dest)
        link_path = valid_dest / "jdk" / "lib" / "libdemo.so"
        assert link_path.is_symlink()
        assert link_path.resolve() == (valid_dest / "jdk" / "lib" / "libdemo.so.1").resolve()
        assert link_path.read_bytes() == b"elf-bytes"
        assert len(extracted) == 2

    @pytest.mark.parametrize("bad_java_version", [False, 0, True, "8", []])
    def test_standalone_load_config_rejects_falsy_and_invalid_java_version(
        self,
        tmp_path: Path,
        bad_java_version: Any,
    ) -> None:
        standalone = _load_standalone_module(
            REPO_ROOT / "client_launcher" / "launcher.py",
            "test_peerhost_standalone_launcher",
        )
        cfg_file = tmp_path / "launcher.json"
        cfg_file.write_text(
            json.dumps(
                {
                    "server_url": "https://coord.example.com",
                    "java_version": bad_java_version,
                }
            ),
            encoding="utf-8",
        )
        with pytest.raises(ValueError):
            standalone.load_config(base_dir=tmp_path, environ={})

    def test_standalone_setup_java_rejects_https_url_without_hostname(
        self,
        tmp_path: Path,
    ) -> None:
        standalone = _load_standalone_module(
            REPO_ROOT / "client_launcher" / "launcher.py",
            "test_peerhost_standalone_launcher",
        )
        meta_url = "https://api.adoptium.net/v3/assets/latest/21/hotspot"
        session = FakeHttpSession(
            {
                meta_url: _json_response(
                    [
                        {
                            "binary": {
                                "package": {
                                    "name": "no-host.zip",
                                    "link": "https:///no-host.zip",
                                    "checksum": "a" * 64,
                                    "size": 16,
                                }
                            }
                        }
                    ]
                )
            }
        )
        with pytest.raises(standalone.LauncherError, match="non-HTTPS"):
            standalone.setup_java(
                tmp_path / "runtime",
                "21",
                session=session,
                os_name="linux",
                arch="x64",
                system_java_checker=lambda _v: False,
            )

