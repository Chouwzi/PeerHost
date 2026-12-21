"""Unit tests for ``peerhost.launcher`` and standalone ``client_launcher/{launcher,bootstrap}.py``.

All HTTP interactions are exercised offline through an injectable
``requests.Session``-compatible :class:`FakeHttpSession` implementing
:class:`peerhost.launcher.runtime.HttpGetter`.
"""

from __future__ import annotations

import importlib.util
import io
import json
import logging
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
from peerhost.launcher.main import (
    SanitizingFormatter as PackageSanitizingFormatter,
)
from peerhost.launcher.main import (
    build_parser as package_build_parser,
)
from peerhost.launcher.main import (
    main as package_launcher_main,
)
from peerhost.launcher.runtime import (
    ChecksumMismatchError,
    RuntimeSetupError,
    check_system_java,
    download_and_verify,
    ensure_embedded_python,
    ensure_java_runtime,
    fetch_adoptium_asset,
    safe_extract_tar_gz,
)
from peerhost.launcher.runtime import (
    _get_https_with_redirects as runtime_get_https_with_redirects,
)
from peerhost.launcher.updater import (
    MANIFEST_SIGNATURE_HEADER,
    ClientUpdater,
    IntegrityError,
    ManifestSignatureError,
    UpdateError,
    install_requirements,
    validate_requirements_file,
)
from peerhost.shared.files import safe_extract_zip, sha256_bytes
from peerhost.shared.paths import PathTraversalError, default_repo_root, normalize_rel_path
from peerhost.shared.protocol import API_KEY_HEADER, ClientManifestFileEntry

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
    allow_redirects: bool | None = None


@dataclass
class FakeHttpResponse:
    """Minimal ``requests.Response``-compatible response supporting streaming context usage."""

    status_code: int = 200
    content: bytes = b""
    headers: dict[str, str] = field(default_factory=dict)
    closed: bool = field(default=False, init=False)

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
        self.closed = True

    def __enter__(self) -> FakeHttpResponse:
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()


class _CountingStreamResponse(FakeHttpResponse):
    """Streaming response that counts yielded chunks to verify mid-stream aborts."""

    def __init__(
        self,
        chunks: list[bytes],
        *,
        status_code: int = 200,
        headers: Mapping[str, str] | None = None,
    ) -> None:
        super().__init__(status_code=status_code, content=b"", headers=dict(headers or {}))
        self._chunks = chunks
        self.chunks_yielded = 0

    def iter_content(self, chunk_size: int = 65536) -> Iterator[bytes]:
        del chunk_size
        for chunk in self._chunks:
            self.chunks_yielded += 1
            yield chunk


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
        allow_redirects: bool = True,
    ) -> FakeHttpResponse:
        rec = RecordedRequest(
            url=url,
            params=dict(params) if params is not None else None,
            headers=dict(headers) if headers is not None else {},
            stream=stream,
            timeout=timeout,
            allow_redirects=allow_redirects,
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

    def __enter__(self) -> FakeHttpSession:
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()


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


def _add_tar_dir(tf: tarfile.TarFile, name: str, *, mode: int = 0o755) -> None:
    info = tarfile.TarInfo(name=name)
    info.type = tarfile.DIRTYPE
    info.mode = mode
    tf.addfile(info)


def _add_tar_symlink(tf: tarfile.TarFile, name: str, target: str) -> None:
    info = tarfile.TarInfo(name=name)
    info.type = tarfile.SYMTYPE
    info.linkname = target
    tf.addfile(info)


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
        assert all(req.allow_redirects is False for req in session.requests)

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


# ---------------------------------------------------------------------------
# Wave B (#72) security & standalone parity regression suite
# ---------------------------------------------------------------------------


@pytest.fixture(scope="module")
def standalone_launcher() -> types.ModuleType:
    """Load standalone ``client_launcher/launcher.py`` once for Wave B parity tests."""
    return _load_standalone_module(
        REPO_ROOT / "client_launcher" / "launcher.py",
        "test_peerhost_wave_b_standalone_launcher",
    )


@pytest.fixture(scope="module")
def standalone_bootstrap() -> types.ModuleType:
    """Load standalone ``client_launcher/bootstrap.py`` once for Wave B parity tests."""
    return _load_standalone_module(
        REPO_ROOT / "client_launcher" / "bootstrap.py",
        "test_peerhost_wave_b_standalone_bootstrap",
    )


def _adoptium_meta_response(
    *,
    filename: str,
    link: str,
    checksum: str,
    size: int,
) -> FakeHttpResponse:
    return _json_response(
        [
            {
                "binary": {
                    "package": {
                        "name": filename,
                        "link": link,
                        "checksum": checksum,
                        "size": size,
                    }
                }
            }
        ]
    )


def _seed_sensitive_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("PEERHOST_API_KEY", "secret-api-key")
    monkeypatch.setenv("PEERHOST_SERVER_URL", "https://secret.example.com")
    monkeypatch.setenv("PEERHOST_EXTRA_TOKEN", "extra-secret")
    monkeypatch.setenv("TUNNEL_TOKEN", "tunnel-secret")
    monkeypatch.setenv("JAVA_TOOL_OPTIONS", "-agentlib:jdwp=transport=dt_socket")
    monkeypatch.setenv("_JAVA_OPTIONS", "-Xmx256m")
    monkeypatch.setenv("JDK_JAVA_OPTIONS", "--add-opens=java.base/java.lang=ALL-UNNAMED")
    monkeypatch.setenv("CLASSPATH", "/tmp/evil.jar")
    monkeypatch.setenv("SAFE_KEEP_ENV", "keep-value")


# ---------------------------------------------------------------------------
# F-02: normalize_rel_path parity
# ---------------------------------------------------------------------------


class TestWaveBPathNormalizationParity:
    """Verify F-02 path normalization parity across shared, standalone launcher, and bootstrap."""

    @pytest.mark.parametrize("impl", ["shared", "standalone_launcher", "standalone_bootstrap"])
    @pytest.mark.parametrize(
        "bad_path",
        [
            # Trailing dot / space
            "foo.",
            "dir/foo.",
            "dir./file.txt",
            "foo ",
            "dir /file.txt",
            "dir/file.txt ",
            # DOS reserved device names (with/without extension and trailing space before dot)
            "CON",
            "con",
            "PRN",
            "AUX",
            "NUL",
            "nul.txt",
            "COM1",
            "com9.log",
            "LPT1",
            "lpt9.tar.gz",
            "dir/con.py",
            "nul .txt",
            # NTFS-illegal characters & alternate data streams
            "a<b.txt",
            "a>b.txt",
            "a:b.txt",
            'a"b.txt',
            "a|b.txt",
            "a?b.txt",
            "a*b.txt",
            "cert.pem::$DATA",
            # C0 / DEL / C1 controls
            "a\x00b",
            "a\x01b",
            "a\x1fb",
            "a\nb",
            "a\rb",
            "a\tb",
            "a\x7fb",
            "a\x80b",
            "a\x85b",
            "a\x9fb",
            # UTF-8 segment > 255 bytes and invalid surrogate
            "a" * 256,
            "\u00e9" * 128,
            "bad\ud800name",
            # Depth > 64 segments
            "/".join(["a"] * 65),
            # Normalized length > 4096 characters (31*127 + 129 + 31 slashes = 4097)
            "/".join(["a" * 127] * 31 + ["a" * 129]),
            # Raw length > 16384 characters
            "./" * 8200 + "a",
        ],
    )
    def test_rejects_ntfs_dos_control_depth_and_length_hazards(
        self,
        impl: str,
        bad_path: str,
        standalone_launcher: types.ModuleType,
        standalone_bootstrap: types.ModuleType,
    ) -> None:
        if impl == "shared":
            norm_fn, exc_cls = normalize_rel_path, PathTraversalError
        elif impl == "standalone_launcher":
            norm_fn = standalone_launcher.normalize_rel_path
            exc_cls = standalone_launcher.PathTraversalError
        else:
            norm_fn = standalone_bootstrap._normalize_rel_path
            exc_cls = standalone_bootstrap.PathTraversalError

        with pytest.raises(exc_cls):
            norm_fn(bad_path)

    def test_accepts_valid_boundary_paths_identically(
        self,
        standalone_launcher: types.ModuleType,
        standalone_bootstrap: types.ModuleType,
    ) -> None:
        exact_4096 = "/".join(["a" * 127] * 31 + ["a" * 128])
        assert len(exact_4096) == 4096
        samples = [
            ("world..dat", "world..dat"),
            ("dir/./sub\\file.txt", "dir/sub/file.txt"),
            ("console.py", "console.py"),
            ("null.txt", "null.txt"),
            ("com10.txt", "com10.txt"),
            ("a" * 255, "a" * 255),
            ("/".join(["a"] * 64), "/".join(["a"] * 64)),
            (exact_4096, exact_4096),
        ]
        for raw, expected in samples:
            assert normalize_rel_path(raw) == expected
            assert standalone_launcher.normalize_rel_path(raw) == expected
            assert standalone_bootstrap._normalize_rel_path(raw) == expected


# ---------------------------------------------------------------------------
# F-05: requirements.txt validation & pip flag hardening
# ---------------------------------------------------------------------------


class TestWaveBRequirementsValidation:
    """Verify F-05 requirements.txt validation across package and standalone launcher."""

    def _get_api(
        self,
        impl: str,
        standalone_launcher: types.ModuleType,
    ) -> tuple[Callable[..., bool], type[BaseException]]:
        if impl == "package":
            return validate_requirements_file, UpdateError
        return standalone_launcher.validate_requirements_file, standalone_launcher.LauncherError

    @pytest.mark.parametrize("impl", ["package", "standalone"])
    def test_accepts_shipped_client_requirements_with_require_hashes_false(
        self,
        impl: str,
        standalone_launcher: types.ModuleType,
    ) -> None:
        validate_fn, _ = self._get_api(impl, standalone_launcher)
        shipped = REPO_ROOT / "client" / "requirements.txt"
        assert shipped.is_file()
        assert validate_fn(shipped) is False

    @pytest.mark.parametrize("impl", ["package", "standalone"])
    def test_accepts_extras_markers_bom_crlf_and_comments(
        self,
        impl: str,
        tmp_path: Path,
        standalone_launcher: types.ModuleType,
    ) -> None:
        validate_fn, _ = self._get_api(impl, standalone_launcher)
        req_file = tmp_path / "requirements.txt"
        content = (
            "\ufeff# header comment\r\n"
            "\r\n"
            "pydantic[email]>=2.7,<3  # inline comment\r\n"
            "httpx~=0.27.0; python_version >= '3.11' and sys_platform != \"darwin\"\r\n"
            "rich>=13.7\r\n"
        )
        req_file.write_bytes(content.encode("utf-8"))
        assert validate_fn(req_file) is False

    @pytest.mark.parametrize("impl", ["package", "standalone"])
    def test_auto_enables_require_hashes_iff_all_entries_hashed(
        self,
        impl: str,
        tmp_path: Path,
        standalone_launcher: types.ModuleType,
    ) -> None:
        validate_fn, _ = self._get_api(impl, standalone_launcher)
        digest_a = "a" * 64
        digest_b = "B" * 64
        digest_c = "0" * 64

        hashed_req = tmp_path / "hashed.txt"
        hashed_req.write_text(
            f"httpx==0.27.2 \\\n"
            f"    --hash=sha256:{digest_a} \\\n"
            f"    --hash=sha256:{digest_b}\n"
            f"rich==13.9.4 --hash=sha256:{digest_c}  # pinned\n",
            encoding="utf-8",
        )
        assert validate_fn(hashed_req) is True

        unhashed_req = tmp_path / "unhashed.txt"
        unhashed_req.write_text("httpx>=0.27,<1\nrich>=13.7\n", encoding="utf-8")
        assert validate_fn(unhashed_req) is False

        cmds: list[list[str]] = []

        def fake_run(cmd: list[str], **_kwargs: Any) -> subprocess.CompletedProcess[str]:
            cmds.append(cmd)
            return subprocess.CompletedProcess(cmd, 0)

        for req_path in (hashed_req, unhashed_req):
            if impl == "package":
                assert install_requirements(Path(sys.executable), req_path, runner=fake_run) is True
            else:
                assert (
                    standalone_launcher.install_dependencies(
                        req_path, python_exe=Path(sys.executable), runner=fake_run
                    )
                    is True
                )

        assert "--only-binary=:all:" in cmds[0]
        assert "--disable-pip-version-check" in cmds[0]
        assert "--require-hashes" in cmds[0]

        assert "--only-binary=:all:" in cmds[1]
        assert "--disable-pip-version-check" in cmds[1]
        assert "--require-hashes" not in cmds[1]

    @pytest.mark.parametrize("impl", ["package", "standalone"])
    @pytest.mark.parametrize(
        "bad_content",
        [
            "--index-url https://evil.example/simple\n",
            "--extra-index-url https://evil.example/simple\n",
            "--trusted-host evil.example\n",
            "-e .\n",
            "-e git+https://evil.example/repo.git\n",
            "-r other.txt\n",
            "git+https://evil.example/repo.git\n",
            "hg+https://evil.example/repo\n",
            "pkg @ https://evil.example/pkg-1.0.whl\n",
            "https://evil.example/pkg-1.0.whl\n",
            "/abs/pkg.whl\n",
            "rel/pkg.whl\n",
            "sub\\pkg.whl\n",
            "local.tar\n",
            "local.tar.gz\n",
            "local.tbz\n",
            "local.TBZ>=1.0\n",
            "local.tlz\n",
            "local.tar.lz\n",
            "local.tar.lzma\n",
            "local.TAR.LZMA\n",
            "local.whl\n",
            "local.zip\n",
            "httpx==0.27.2 --index-url=https://evil.example/simple\n",
            f"httpx==0.27.2 --hash=sha512:{'a' * 128}\n",
            f"httpx==0.27.2 --hash=sha256:{'a' * 63}\n",
            # Mixed hashed and unhashed entries
            f"httpx==0.27.2 --hash=sha256:{'a' * 64}\nrich>=13.7\n",
            # Comment backslash continuations
            "# innocent comment \\\n--index-url https://evil.example/simple\n",
            "httpx>=0.27 # inline comment \\\n--extra-index-url https://evil.example/simple\n",
            # Dangling EOF continuations (with and without trailing newline)
            "httpx>=0.27 \\\n",
            "httpx>=0.27 \\",
            # Environment variable references / pip ${VAR} expansion attempts
            "$EVIL_PKG\n",
            "${EVIL_PKG}\n",
            "requests==${PINNED_VER}\n",
            "requests>=2.32; python_version == '${PY_VER}'\n",
            "requests>=2.32; python_version == '$PY_VER'\n",
            # Unicode line/paragraph separators (U+2028 / U+2029) split by pip's str.splitlines()
            (
                "requests>=2.32 # comment\u2028--index-url https://evil.example/simple"
                "\u2028--no-binary :all:\u2028evilpkg @ https://evil.example/evil-1.0.whl\n"
            ),
            "requests>=2.32 # comment\u2029--extra-index-url https://evil.example/simple\n",
            "# ok\u2028-e git+https://evil.example/repo.git\n",
            "# ok\u2029--trusted-host evil.example\n",
            (
                f"httpx==0.27.2 --hash=sha256:{'a' * 64} # ok"
                "\u2029--index-url https://evil.example/simple\n"
            ),
            (
                "# ok\u2028--index-url https://evil.example/simple\n"
                f"httpx==0.27.2 --hash=sha256:{'a' * 64}\n"
            ),
            "requests>=2.32\u2028httpx>=0.27\n",
            "requests>=2.32\u2029httpx>=0.27\n",
            # Control character & invalid PEP 508 marker
            "httpx>=0.27\x1b[31m\n",
            "httpx>=0.27; bogus_var == '1'\n",
        ],
    )
    def test_rejects_disallowed_options_urls_paths_mixed_hashes_and_comment_continuations(
        self,
        impl: str,
        bad_content: str,
        tmp_path: Path,
        standalone_launcher: types.ModuleType,
    ) -> None:
        validate_fn, exc_cls = self._get_api(impl, standalone_launcher)
        req_file = tmp_path / "bad_requirements.txt"
        req_file.write_bytes(bad_content.encode("utf-8"))
        with pytest.raises(exc_cls):
            validate_fn(req_file)

    @pytest.mark.parametrize("impl", ["package", "standalone"])
    @pytest.mark.parametrize(
        "raw_payload",
        [
            # Line-1 utf-7 full option-injection payload (#87)
            (
                b"# coding: utf-7\n"
                b"requests>=2.32 # ok+AAo---index-url https://evil.example/simple"
                b"+AAo---extra-index-url https://evil2.example/simple"
                b"+AAo---trusted-host evil.example"
                b"+AAo---no-binary :all:"
                b"+AAo-evilpkg @ https://evil.example/evil-1.0-py3-none-any.whl\n"
            ),
            # Line-2 Emacs-style coding declaration
            (
                b"requests>=2.32 # ok+AAo---index-url https://evil.example/simple\n"
                b"# -*- coding: utf-7 -*-\n"
            ),
            # CRLF variants (line 1 and line 2)
            (
                b"# coding: utf-7\r\n"
                b"requests>=2.32 # ok+AAo---no-binary :all:\r\n"
            ),
            (
                b"# header comment\r\n"
                b"# -*- coding: utf-7 -*-\r\n"
                b"requests>=2.32 # ok+AAo---index-url https://evil.example/simple\r\n"
            ),
            # Vim fileencoding= (no word boundary before coding)
            (
                b"# vim: set fileencoding=utf-7 :\n"
                b"requests>=2.32 # ok+AAo---index-url https://evil.example/simple\n"
            ),
            # All-hashed mode with utf-7 declaration
            (
                b"# coding: utf-7\n"
                + f"httpx==0.27.2 --hash=sha256:{'a' * 64} ".encode("ascii")
                + b"# ok+AAo---index-url https://evil.example/simple+AAo---no-binary :all:\n"
            ),
            # Leading whitespace (spaces, tab, Unicode NBSP) and UTF-8 BOM
            b"   # coding: utf-7\nrequests>=2.32\n",
            b"\t# coding: utf-7\nrequests>=2.32\n",
            "\u00a0# coding: utf-7\nrequests>=2.32\n".encode(),
            b"\xef\xbb\xbf# coding: utf-7\nrequests>=2.32\n",
            # Uppercase / mixed-case coding pragma
            b"# CODING=UTF-7\nrequests>=2.32\n",
            # unicode_escape, raw_unicode_escape, latin-1
            (
                b"# coding: unicode_escape\n"
                b"requests>=2.32 # ok\\x0a--index-url https://evil.example/simple\n"
            ),
            (
                b"# coding: raw_unicode_escape\n"
                b"requests>=2.32 # ok\\u000a--index-url https://evil.example/simple\n"
            ),
            b"# coding: latin-1\nrequests>=2.32\n",
        ],
    )
    def test_rejects_pep263_encoding_declarations(
        self,
        impl: str,
        raw_payload: bytes,
        tmp_path: Path,
        standalone_launcher: types.ModuleType,
    ) -> None:
        validate_fn, exc_cls = self._get_api(impl, standalone_launcher)
        req_file = tmp_path / "pep263_requirements.txt"
        req_file.write_bytes(raw_payload)
        with pytest.raises(exc_cls, match="PEP-263"):
            validate_fn(req_file)

    @pytest.mark.parametrize("impl", ["package", "standalone"])
    def test_rejects_symlink_invalid_utf8_oversized_and_bad_limit(
        self,
        impl: str,
        tmp_path: Path,
        standalone_launcher: types.ModuleType,
    ) -> None:
        validate_fn, exc_cls = self._get_api(impl, standalone_launcher)
        real_req = tmp_path / "real.txt"
        real_req.write_text("httpx>=0.27,<1\n", encoding="utf-8")
        sym_req = tmp_path / "link_requirements.txt"
        sym_req.symlink_to(real_req)

        with pytest.raises(exc_cls, match="symlink"):
            validate_fn(sym_req)

        invoked = False

        def fail_run(*_a: Any, **_k: Any) -> None:
            nonlocal invoked
            invoked = True
            raise AssertionError("pip must not run for symlinked requirements file")

        with pytest.raises(exc_cls, match="symlink"):
            if impl == "package":
                install_requirements(Path(sys.executable), sym_req, runner=fail_run)
            else:
                standalone_launcher.install_dependencies(sym_req, runner=fail_run)
        assert invoked is False

        bad_utf8 = tmp_path / "bad_utf8.txt"
        bad_utf8.write_bytes(b"httpx>=0.27\n\xff\xfe")
        with pytest.raises(exc_cls, match="UTF-8"):
            validate_fn(bad_utf8)

        with pytest.raises(exc_cls, match="maximum allowed size"):
            validate_fn(real_req, max_bytes=4)

        for bad_limit in (-1, True, False):
            with pytest.raises(ValueError):
                validate_fn(real_req, max_bytes=bad_limit)


# ---------------------------------------------------------------------------
# F-06: Redirect disabling on Coordinator calls & bounded HTTPS CDN redirects
# ---------------------------------------------------------------------------


class TestWaveBRedirectHardening:
    """Verify F-06 redirect rejection on Coordinator routes and safe HTTPS CDN redirects."""

    @pytest.mark.parametrize("status_code", [301, 302, 307, 308])
    @pytest.mark.parametrize(
        "endpoint",
        [
            "pkg_world_config",
            "pkg_manifest",
            "pkg_file",
            "standalone_world_config",
            "standalone_manifest",
            "standalone_file",
            "bootstrap_launcher_source",
        ],
    )
    def test_all_coordinator_calls_disable_and_reject_3xx_without_leaking_api_key(
        self,
        status_code: int,
        endpoint: str,
        tmp_path: Path,
        standalone_launcher: types.ModuleType,
        standalone_bootstrap: types.ModuleType,
    ) -> None:
        evil_target = "https://evil.example.com/steal-key"
        redirect_resp = FakeHttpResponse(
            status_code=status_code,
            content=b"redirecting",
            headers={"Location": evil_target},
        )
        file_bytes = b"print('hi')\n"
        manifest_payload = {
            "version": "1.0.0",
            "files": [
                {"path": "client.py", "hash": sha256_bytes(file_bytes), "size": len(file_bytes)}
            ],
        }
        api_key = "top-secret-coordinator-key"

        routes: dict[str, FakeHttpResponse] = {
            evil_target: FakeHttpResponse(200, b"leaked"),
        }
        if endpoint in ("pkg_world_config", "standalone_world_config"):
            routes["https://coord.example.com/world/config"] = redirect_resp
        elif endpoint in ("pkg_manifest", "standalone_manifest"):
            routes["https://coord.example.com/client/manifest"] = redirect_resp
        elif endpoint in ("pkg_file", "standalone_file"):
            routes["https://coord.example.com/client/manifest"] = _json_response(manifest_payload)
            routes["https://coord.example.com/client/files/client.py"] = redirect_resp
        else:
            routes["https://coord.example.com/launcher/source"] = redirect_resp

        session = FakeHttpSession(routes)

        if endpoint == "pkg_world_config":
            cfg = LauncherConfig(
                server_url="https://coord.example.com", base_dir=tmp_path, api_key=api_key
            )
            with pytest.raises(UpdateError, match="redirect"):
                ClientUpdater(cfg, session=session).fetch_world_java_version()
        elif endpoint == "pkg_manifest":
            cfg = LauncherConfig(
                server_url="https://coord.example.com", base_dir=tmp_path, api_key=api_key
            )
            with pytest.raises(UpdateError, match="redirect"):
                ClientUpdater(cfg, session=session).fetch_manifest()
        elif endpoint == "pkg_file":
            cfg = LauncherConfig(
                server_url="https://coord.example.com", base_dir=tmp_path, api_key=api_key
            )
            entry = ClientManifestFileEntry(
                path="client.py", hash=sha256_bytes(file_bytes), size=len(file_bytes)
            )
            with pytest.raises(UpdateError, match="redirect"):
                ClientUpdater(cfg, session=session, sleep=lambda _s: None).download_entry(entry)
        elif endpoint == "standalone_world_config":
            scfg = standalone_launcher.StandaloneConfig(
                server_url="https://coord.example.com", base_dir=tmp_path, api_key=api_key
            )
            with pytest.raises(standalone_launcher.LauncherError, match="redirect"):
                standalone_launcher._fetch_world_java_version(scfg, session)
        elif endpoint == "standalone_manifest":
            scfg = standalone_launcher.StandaloneConfig(
                server_url="https://coord.example.com", base_dir=tmp_path, api_key=api_key
            )
            with pytest.raises(standalone_launcher.LauncherError, match="redirect"):
                standalone_launcher.check_for_updates(scfg, session=session)
        elif endpoint == "standalone_file":
            scfg = standalone_launcher.StandaloneConfig(
                server_url="https://coord.example.com", base_dir=tmp_path, api_key=api_key
            )
            with pytest.raises(standalone_launcher.LauncherError, match="redirect"):
                standalone_launcher.check_for_updates(
                    scfg, session=session, sleep=lambda _s: None
                )
        else:
            # Pre-seed valid local copy to confirm 3xx raises instead of falling back silently.
            bcfg = standalone_bootstrap.BootstrapConfig(
                server_url="https://coord.example.com",
                base_dir=tmp_path,
                api_key=api_key,
                launcher_sha256=sha256_bytes(file_bytes),
            )
            bcfg.launcher_path.parent.mkdir(parents=True, exist_ok=True)
            bcfg.launcher_path.write_bytes(file_bytes)
            with pytest.raises(standalone_bootstrap.BootstrapError, match="redirect"):
                standalone_bootstrap.fetch_launcher_source(bcfg, session=session)

        assert session.requests
        assert all(req.allow_redirects is False for req in session.requests)
        assert all(req.url != evil_target for req in session.requests)
        assert redirect_resp.closed is True

    @pytest.mark.parametrize("impl", ["runtime", "standalone_launcher", "standalone_bootstrap"])
    def test_https_redirect_helper_follows_up_to_5_hops_and_strips_auth_headers(
        self,
        impl: str,
        standalone_launcher: types.ModuleType,
        standalone_bootstrap: types.ModuleType,
    ) -> None:
        if impl == "runtime":
            helper = runtime_get_https_with_redirects
            supports_params = True
        elif impl == "standalone_launcher":
            helper = standalone_launcher._get_https_with_redirects
            supports_params = True
        else:
            helper = standalone_bootstrap._get_https_with_redirects
            supports_params = False

        r0 = FakeHttpResponse(301, headers={"Location": "https://cdn1.example.com/a"})
        r1 = FakeHttpResponse(302, headers={"location": "/relative/b"})
        r2 = FakeHttpResponse(303, headers={"Location": "https://cdn2.example.com/c"})
        r3 = FakeHttpResponse(307, headers={"Location": "https://cdn3.example.com/d"})
        r4 = FakeHttpResponse(308, headers={"Location": "https://cdn4.example.com/final.bin"})
        final_resp = FakeHttpResponse(200, b"cdn-payload")

        session = FakeHttpSession(
            {
                "https://origin.example.com/start": r0,
                "https://cdn1.example.com/a": r1,
                "https://cdn1.example.com/relative/b": r2,
                "https://cdn2.example.com/c": r3,
                "https://cdn3.example.com/d": r4,
                "https://cdn4.example.com/final.bin": final_resp,
            }
        )
        headers = {
            "X-API-Key": "must-strip",
            "x-api-key": "must-strip-lower",
            "Authorization": "Bearer secret-token",
            "User-Agent": "PeerHost-Test/1.0",
        }
        kwargs: dict[str, Any] = {"headers": headers, "stream": True, "timeout": 10.0}
        if supports_params:
            kwargs["params"] = {"os": "linux"}

        with helper(session, "https://origin.example.com/start", **kwargs) as resp:
            assert resp is final_resp
            assert resp.content == b"cdn-payload"

        assert len(session.requests) == 6
        assert all(req.allow_redirects is False for req in session.requests)
        for hop_idx, req in enumerate(session.requests):
            lowered_keys = {k.lower() for k in req.headers}
            assert "x-api-key" not in lowered_keys
            assert "authorization" not in lowered_keys
            assert req.headers.get("User-Agent") == "PeerHost-Test/1.0"
            if supports_params:
                assert req.params == ({"os": "linux"} if hop_idx == 0 else None)

        assert all(inter.closed is True for inter in (r0, r1, r2, r3, r4))

    @pytest.mark.parametrize("impl", ["runtime", "standalone_launcher", "standalone_bootstrap"])
    def test_https_redirect_helper_rejects_downgrade_creds_loops_and_bad_location(
        self,
        impl: str,
        standalone_launcher: types.ModuleType,
        standalone_bootstrap: types.ModuleType,
    ) -> None:
        if impl == "runtime":
            helper, exc_cls = runtime_get_https_with_redirects, RuntimeSetupError
        elif impl == "standalone_launcher":
            helper = standalone_launcher._get_https_with_redirects
            exc_cls = standalone_launcher.LauncherError
        else:
            helper = standalone_bootstrap._get_https_with_redirects
            exc_cls = standalone_bootstrap.BootstrapError

        # 1. HTTPS -> HTTP downgrade rejected without requesting http:// URL.
        downgrade_session = FakeHttpSession(
            {
                "https://origin.example.com/jdk": FakeHttpResponse(
                    302, headers={"Location": "http://insecure.example.com/jdk"}
                ),
                "http://insecure.example.com/jdk": FakeHttpResponse(200, b"downgraded"),
            }
        )
        with pytest.raises(exc_cls, match="non-HTTPS"):
            helper(downgrade_session, "https://origin.example.com/jdk")
        assert [r.url for r in downgrade_session.requests] == ["https://origin.example.com/jdk"]

        # 2. Embedded credentials on redirect target rejected.
        creds_session = FakeHttpSession(
            {
                "https://origin.example.com/jdk": FakeHttpResponse(
                    302, headers={"Location": "https://user:pass@cdn.example.com/jdk"}
                ),
            }
        )
        with pytest.raises(exc_cls, match="credentials"):
            helper(creds_session, "https://origin.example.com/jdk")
        assert len(creds_session.requests) == 1

        # 3. Redirect loop stops after max_redirects + 1 requests (default 5 -> 6 requests).
        loop_session = FakeHttpSession(
            {
                "https://a.example.com/1": lambda _r: FakeHttpResponse(
                    302, headers={"Location": "https://b.example.com/2"}
                ),
                "https://b.example.com/2": lambda _r: FakeHttpResponse(
                    302, headers={"Location": "https://a.example.com/1"}
                ),
            }
        )
        with pytest.raises(exc_cls, match="Too many redirects"):
            helper(loop_session, "https://a.example.com/1")
        assert len(loop_session.requests) == 6

        # 4. Missing Location & CRLF in Location rejected.
        missing_loc = FakeHttpSession({"https://origin.example.com/m": FakeHttpResponse(302)})
        with pytest.raises(exc_cls, match="Location"):
            helper(missing_loc, "https://origin.example.com/m")

        crlf_loc = FakeHttpSession(
            {
                "https://origin.example.com/c": FakeHttpResponse(
                    302, headers={"Location": "https://cdn.example.com/ok\r\nX-Injected: 1"}
                )
            }
        )
        with pytest.raises(exc_cls, match="Location"):
            helper(crlf_loc, "https://origin.example.com/c")

    def test_runtime_download_entrypoints_follow_https_redirect_and_block_downgrade(
        self,
        tmp_path: Path,
        standalone_launcher: types.ModuleType,
        standalone_bootstrap: types.ModuleType,
    ) -> None:
        payload = b"verified-cdn-artifact"
        digest = sha256_bytes(payload)
        start_url = "https://github.com/adoptium/release.bin"
        cdn_url = "https://objects.githubusercontent.com/release.bin"

        # Package download_and_verify follows valid HTTPS 302.
        ok_session = FakeHttpSession(
            {
                start_url: FakeHttpResponse(302, headers={"Location": cdn_url}),
                cdn_url: FakeHttpResponse(200, payload),
            }
        )
        out_pkg = tmp_path / "pkg.bin"
        assert download_and_verify(
            start_url, out_pkg, expected_sha256=digest, session=ok_session
        ) == digest
        assert out_pkg.read_bytes() == payload
        assert all(r.allow_redirects is False for r in ok_session.requests)

        # Bootstrap download_verified_file follows valid HTTPS 302 and blocks HTTP downgrade.
        boot_ok = FakeHttpSession(
            {
                start_url: FakeHttpResponse(302, headers={"Location": cdn_url}),
                cdn_url: FakeHttpResponse(200, payload),
            }
        )
        out_boot = tmp_path / "boot.bin"
        assert (
            standalone_bootstrap.download_verified_file(
                start_url, out_boot, expected_sha256=digest, session=boot_ok
            )
            == digest
        )
        assert out_boot.read_bytes() == payload
        assert all(r.allow_redirects is False for r in boot_ok.requests)

        # Standalone setup_java follows metadata HTTPS redirect and blocks archive HTTP downgrade.
        meta_url = "https://api.adoptium.net/v3/assets/latest/21/hotspot"
        meta_cdn = "https://mirror.adoptium.net/v3/assets/latest/21/hotspot"
        jdk_session = FakeHttpSession(
            {
                meta_url: FakeHttpResponse(302, headers={"Location": meta_cdn}),
                meta_cdn: _adoptium_meta_response(
                    filename="jdk.tar.gz", link=start_url, checksum=digest, size=len(payload)
                ),
                start_url: FakeHttpResponse(
                    302, headers={"Location": "http://downgrade.example.com/jdk.tar.gz"}
                ),
            }
        )
        with pytest.raises(standalone_launcher.LauncherError, match="non-HTTPS"):
            standalone_launcher.setup_java(
                tmp_path / "rt",
                "21",
                session=jdk_session,
                os_name="linux",
                arch="x64",
                system_java_checker=lambda _v: False,
            )
        assert all(r.allow_redirects is False for r in jdk_session.requests)
        assert all(not r.url.startswith("http://") for r in jdk_session.requests)

        # Package fetch_adoptium_asset also follows HTTPS metadata redirect.
        pkg_meta_session = FakeHttpSession(
            {
                meta_url: FakeHttpResponse(302, headers={"Location": meta_cdn}),
                meta_cdn: _adoptium_meta_response(
                    filename="jdk.tar.gz", link=cdn_url, checksum=digest, size=len(payload)
                ),
            }
        )
        asset = fetch_adoptium_asset("21", session=pkg_meta_session, os_name="linux", arch="x64")
        assert asset.download_url == cdn_url
        assert all(r.allow_redirects is False for r in pkg_meta_session.requests)


# ---------------------------------------------------------------------------
# F-07: Subprocess environment scrubbing
# ---------------------------------------------------------------------------


class TestWaveBSubprocessEnvScrubbing:
    """Verify F-07 strips PEERHOST_*, TUNNEL_TOKEN, and Java options from child envs."""

    @pytest.mark.parametrize("impl", ["package", "standalone"])
    def test_install_requirements_strips_peerhost_and_tunnel_token(
        self,
        impl: str,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        standalone_launcher: types.ModuleType,
    ) -> None:
        _seed_sensitive_env(monkeypatch)
        req_file = tmp_path / "requirements.txt"
        req_file.write_text("httpx>=0.27,<1\n", encoding="utf-8")
        captured_envs: list[dict[str, str]] = []

        def fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            captured_envs.append(dict(kwargs["env"]))
            return subprocess.CompletedProcess(cmd, 0)

        if impl == "package":
            install_requirements(Path(sys.executable), req_file, runner=fake_run)
        else:
            standalone_launcher.install_dependencies(req_file, runner=fake_run)

        assert len(captured_envs) == 1
        env = captured_envs[0]
        assert not any(k.upper().startswith("PEERHOST_") for k in env)
        assert "TUNNEL_TOKEN" not in env
        assert env.get("SAFE_KEEP_ENV") == "keep-value"

    def test_standalone_ensure_requests_scrubs_env_and_uses_safe_pip_flags(
        self,
        monkeypatch: pytest.MonkeyPatch,
        standalone_launcher: types.ModuleType,
    ) -> None:
        _seed_sensitive_env(monkeypatch)
        monkeypatch.setattr(importlib.util, "find_spec", lambda _name: None)
        captured: list[tuple[list[str], dict[str, str]]] = []

        def fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            captured.append((list(cmd), dict(kwargs["env"])))
            return subprocess.CompletedProcess(cmd, 0)

        standalone_launcher.ensure_requests(runner=fake_run)
        assert len(captured) == 1
        cmd, env = captured[0]
        assert "--only-binary=:all:" in cmd
        assert "--disable-pip-version-check" in cmd
        assert not any(k.upper().startswith("PEERHOST_") for k in env)
        assert "TUNNEL_TOKEN" not in env
        assert env.get("SAFE_KEEP_ENV") == "keep-value"

    @pytest.mark.parametrize("impl", ["runtime", "standalone"])
    def test_check_system_java_strips_secrets_and_java_options(
        self,
        impl: str,
        monkeypatch: pytest.MonkeyPatch,
        standalone_launcher: types.ModuleType,
    ) -> None:
        _seed_sensitive_env(monkeypatch)
        captured_envs: list[dict[str, str]] = []

        def fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            captured_envs.append(dict(kwargs["env"]))
            return subprocess.CompletedProcess(
                cmd, 0, stdout="", stderr='openjdk version "21.0.4" 2024-07-16\n'
            )

        check_fn = check_system_java if impl == "runtime" else standalone_launcher.check_system_java
        assert check_fn("21", which=lambda _name: "/usr/bin/java", runner=fake_run) is True
        assert len(captured_envs) == 1
        env = captured_envs[0]
        assert not any(k.upper().startswith("PEERHOST_") for k in env)
        assert "TUNNEL_TOKEN" not in env
        for java_var in ("JAVA_TOOL_OPTIONS", "_JAVA_OPTIONS", "JDK_JAVA_OPTIONS", "CLASSPATH"):
            assert java_var not in env
        assert env.get("SAFE_KEEP_ENV") == "keep-value"

    @pytest.mark.parametrize("impl", ["runtime", "bootstrap"])
    def test_get_pip_subprocess_strips_secrets(
        self,
        impl: str,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        standalone_bootstrap: types.ModuleType,
    ) -> None:
        _seed_sensitive_env(monkeypatch)
        embed_zip = _build_zip_bytes(
            [
                ("python.exe", b"fake-python", stat.S_IFREG | 0o755),
                ("python311._pth", b"python311.zip\n#import site\n", stat.S_IFREG | 0o644),
            ]
        )
        get_pip_bytes = b"print('fake get-pip')\n"
        py_url = "https://www.python.org/ftp/python/3.11.9/python-3.11.9-embed-amd64.zip"
        pip_url = "https://bootstrap.pypa.io/get-pip.py"
        session = FakeHttpSession(
            {
                py_url: FakeHttpResponse(200, embed_zip),
                pip_url: FakeHttpResponse(200, get_pip_bytes),
            }
        )
        captured_envs: list[dict[str, str]] = []

        def fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            captured_envs.append(dict(kwargs["env"]))
            return subprocess.CompletedProcess(cmd, 0)

        runtime_dir = tmp_path / f"rt_{impl}"
        if impl == "runtime":
            ensure_embedded_python(
                runtime_dir,
                session=session,
                python_url=py_url,
                python_sha256=sha256_bytes(embed_zip),
                get_pip_url=pip_url,
                get_pip_sha256=sha256_bytes(get_pip_bytes),
                require_pip_sha256=True,
                runner=fake_run,
            )
        else:
            standalone_bootstrap.install_embedded_python(
                runtime_dir,
                session=session,
                python_url=py_url,
                python_sha256=sha256_bytes(embed_zip),
                get_pip_url=pip_url,
                get_pip_sha256=sha256_bytes(get_pip_bytes),
                require_pip_sha256=True,
                runner=fake_run,
            )

        assert len(captured_envs) == 1
        env = captured_envs[0]
        assert not any(k.upper().startswith("PEERHOST_") for k in env)
        assert "TUNNEL_TOKEN" not in env
        assert env.get("SAFE_KEEP_ENV") == "keep-value"
        assert list(runtime_dir.glob(".python-embed-*")) == []
        assert list(runtime_dir.glob(".get-pip-*")) == []


# ---------------------------------------------------------------------------
# F-08: Streaming byte caps & manifest size/entry ceilings
# ---------------------------------------------------------------------------


class TestWaveBStreamingCaps:
    """Verify F-08 mid-stream abort, temp unlink, and manifest/config ceilings."""

    @pytest.mark.parametrize("impl", ["package", "standalone"])
    @pytest.mark.parametrize("cap_mode", ["entry_size", "max_file_bytes", "content_length"])
    def test_client_file_download_aborts_mid_stream_and_unlinks_ph_tmp(
        self,
        impl: str,
        cap_mode: str,
        tmp_path: Path,
        standalone_launcher: types.ModuleType,
    ) -> None:
        client_dir = tmp_path / "client"
        client_dir.mkdir(parents=True)
        existing = client_dir / "client.py"
        existing.write_bytes(b"known-good-existing")

        expected_hash = sha256_bytes(b"x" * 120)
        chunks = [b"A" * 50 for _ in range(40)]  # 2000 bytes total across 40 chunks
        headers = {"Content-Length": "9999"} if cap_mode == "content_length" else {}
        stream_resp = _CountingStreamResponse(chunks, status_code=200, headers=headers)
        entry_size = None if cap_mode == "max_file_bytes" else 120
        max_file_bytes = 120 if cap_mode == "max_file_bytes" else 1024

        manifest_payload = {
            "version": "1.0.0",
            "files": [{"path": "client.py", "hash": expected_hash, "size": entry_size}],
        }
        session = FakeHttpSession(
            {
                "https://coord.example.com/client/manifest": _json_response(manifest_payload),
                "https://coord.example.com/client/files/client.py": stream_resp,
            }
        )

        if impl == "package":
            cfg = LauncherConfig(server_url="https://coord.example.com", base_dir=tmp_path)
            entry = ClientManifestFileEntry(
                path="client.py", hash=expected_hash, size=entry_size
            )
            with pytest.raises(IntegrityError, match="maximum allowed size"):
                ClientUpdater(cfg, session=session, sleep=lambda _s: None).download_entry(
                    entry, max_file_bytes=max_file_bytes
                )
        else:
            scfg = standalone_launcher.StandaloneConfig(
                server_url="https://coord.example.com", base_dir=tmp_path
            )
            with pytest.raises(standalone_launcher.IntegrityError, match="maximum allowed size"):
                standalone_launcher.check_for_updates(
                    scfg,
                    session=session,
                    sleep=lambda _s: None,
                    max_file_bytes=max_file_bytes,
                )

        if cap_mode == "content_length":
            assert stream_resp.chunks_yielded == 0
        else:
            # 3 chunks * 50 B = 150 B > 120 B -> aborted long before all 40 chunks.
            assert stream_resp.chunks_yielded == 3
        assert existing.read_bytes() == b"known-good-existing"
        assert list(client_dir.rglob(".ph-*.tmp")) == []
        assert list(client_dir.rglob("*.tmp")) == []

    def test_bootstrap_fetch_launcher_source_enforces_5mib_cap_and_mid_stream_abort(
        self,
        tmp_path: Path,
        standalone_bootstrap: types.ModuleType,
    ) -> None:
        five_mib = 5 * 1024 * 1024
        assert five_mib == standalone_bootstrap.DEFAULT_MAX_LAUNCHER_BYTES

        cfg = standalone_bootstrap.BootstrapConfig(
            server_url="https://coord.example.com", base_dir=tmp_path
        )

        # 1. Mid-stream abort without Content-Length when chunk sum crosses max_bytes.
        stream_resp = _CountingStreamResponse([b"B" * 50 for _ in range(40)])
        session = FakeHttpSession({"https://coord.example.com/launcher/source": stream_resp})
        with pytest.raises(standalone_bootstrap.BootstrapError, match="maximum allowed size"):
            standalone_bootstrap.fetch_launcher_source(cfg, session=session, max_bytes=120)
        assert stream_resp.chunks_yielded == 3
        assert not cfg.launcher_path.exists()
        assert list(tmp_path.rglob(".ph-*.tmp")) == []

        # 2. Upfront Content-Length > 5 MiB rejected with default max_bytes before reading stream.
        cl_resp = _CountingStreamResponse(
            [b"Z" * 1024], headers={"Content-Length": str(five_mib + 1)}
        )
        cl_session = FakeHttpSession({"https://coord.example.com/launcher/source": cl_resp})
        with pytest.raises(standalone_bootstrap.BootstrapError, match="maximum allowed size"):
            standalone_bootstrap.fetch_launcher_source(cfg, session=cl_session)
        assert cl_resp.chunks_yielded == 0
        assert not cfg.launcher_path.exists()

        # 3. download_verified_file also aborts mid-stream and cleans up .ph-*.tmp.
        dl_resp = _CountingStreamResponse([b"C" * 50 for _ in range(20)])
        dl_session = FakeHttpSession({"https://cdn.example.com/py.zip": dl_resp})
        dest = tmp_path / "py.zip"
        with pytest.raises(standalone_bootstrap.BootstrapError, match="exceeded"):
            standalone_bootstrap.download_verified_file(
                "https://cdn.example.com/py.zip",
                dest,
                expected_sha256="a" * 64,
                session=dl_session,
                max_bytes=120,
            )
        assert dl_resp.chunks_yielded == 3
        assert not dest.exists()
        assert list(tmp_path.rglob(".ph-*.tmp")) == []

    @pytest.mark.parametrize("impl", ["package", "standalone"])
    def test_oversized_manifest_config_and_max_manifest_entries_rejected(
        self,
        impl: str,
        tmp_path: Path,
        standalone_launcher: types.ModuleType,
    ) -> None:
        # 1. Oversized manifest JSON (mid-stream abort)
        big_manifest = _CountingStreamResponse([b" " * 40 for _ in range(20)])
        big_session = FakeHttpSession(
            {"https://coord.example.com/client/manifest": big_manifest}
        )
        # 2. Oversized /world/config JSON
        big_cfg_resp = _CountingStreamResponse([b" " * 40 for _ in range(10)])
        big_cfg_session = FakeHttpSession(
            {"https://coord.example.com/world/config": big_cfg_resp}
        )
        # 3. Excessive manifest entry count (3 entries vs limit 2)
        digest = sha256_bytes(b"ok")
        three_entries = {
            "version": "1.0.0",
            "files": [
                {"path": f"peerhost/f{i}.py", "hash": digest, "size": 2} for i in range(3)
            ],
        }
        count_session = FakeHttpSession(
            {"https://coord.example.com/client/manifest": _json_response(three_entries)}
        )

        if impl == "package":
            cfg = LauncherConfig(server_url="https://coord.example.com", base_dir=tmp_path)
            with pytest.raises(UpdateError, match="maximum allowed size"):
                ClientUpdater(cfg, session=big_session).fetch_manifest(max_bytes=100)
            with pytest.raises(UpdateError, match="maximum allowed size"):
                ClientUpdater(cfg, session=big_cfg_session).fetch_world_java_version(max_bytes=50)
            with pytest.raises(UpdateError, match="maximum entry count"):
                ClientUpdater(cfg, session=count_session).fetch_manifest(max_entries=2)
            ok_manifest = ClientUpdater(cfg, session=count_session).fetch_manifest(max_entries=3)
            assert len(ok_manifest.files) == 3
        else:
            scfg = standalone_launcher.StandaloneConfig(
                server_url="https://coord.example.com", base_dir=tmp_path
            )
            with pytest.raises(standalone_launcher.LauncherError, match="maximum allowed size"):
                standalone_launcher.check_for_updates(
                    scfg, session=big_session, max_manifest_bytes=100
                )
            with pytest.raises(standalone_launcher.LauncherError, match="maximum allowed size"):
                standalone_launcher._fetch_world_java_version(scfg, big_cfg_session, max_bytes=50)
            with pytest.raises(standalone_launcher.LauncherError, match="maximum entry count"):
                standalone_launcher.check_for_updates(
                    scfg, session=count_session, check_only=True, max_manifest_entries=2
                )
            assert standalone_launcher.check_for_updates(
                scfg, session=count_session, check_only=True, max_manifest_entries=3
            ) == (False, False)

        assert big_manifest.chunks_yielded == 3
        assert big_cfg_resp.chunks_yielded == 2


# ---------------------------------------------------------------------------
# F-09: In-tree symlink rejection
# ---------------------------------------------------------------------------


class TestWaveBSymlinkGuards:
    """Verify F-09 rejects pre-existing leaf/parent/root symlinks without overwriting targets."""

    @pytest.mark.parametrize("impl", ["package", "standalone"])
    @pytest.mark.parametrize("kind", ["leaf", "parent_dir", "client_root"])
    def test_client_dir_symlinks_rejected_without_touching_target(
        self,
        impl: str,
        kind: str,
        tmp_path: Path,
        standalone_launcher: types.ModuleType,
    ) -> None:
        base_dir = tmp_path / "base"
        base_dir.mkdir()
        outside_dir = tmp_path / "outside"
        outside_dir.mkdir()
        outside_file = outside_dir / "secret.txt"
        outside_file.write_bytes(b"untouched-secret")

        client_dir = base_dir / "client"
        rel_path = "client.py"
        if kind == "leaf":
            client_dir.mkdir()
            (client_dir / "client.py").symlink_to(outside_file)
        elif kind == "parent_dir":
            client_dir.mkdir()
            (client_dir / "pkg").symlink_to(outside_dir)
            rel_path = "pkg/mod.py"
        else:
            client_dir.symlink_to(outside_dir)

        new_bytes = b"attacker-overwrite"
        manifest_payload = {
            "version": "1.0.0",
            "files": [
                {"path": rel_path, "hash": sha256_bytes(new_bytes), "size": len(new_bytes)}
            ],
        }
        session = FakeHttpSession(
            {
                "https://coord.example.com/client/manifest": _json_response(manifest_payload),
                f"https://coord.example.com/client/files/{rel_path}": FakeHttpResponse(
                    200, new_bytes
                ),
            }
        )

        if impl == "package":
            cfg = LauncherConfig(server_url="https://coord.example.com", base_dir=base_dir)
            with pytest.raises(PathTraversalError):
                ClientUpdater(cfg, session=session, sleep=lambda _s: None).apply_update()
            # Also exercise download_entry() directly when manifest check is bypassed.
            entry = ClientManifestFileEntry(
                path=rel_path, hash=sha256_bytes(new_bytes), size=len(new_bytes)
            )
            with pytest.raises(PathTraversalError):
                ClientUpdater(cfg, session=session, sleep=lambda _s: None).download_entry(entry)
        else:
            scfg = standalone_launcher.StandaloneConfig(
                server_url="https://coord.example.com", base_dir=base_dir
            )
            with pytest.raises(standalone_launcher.PathTraversalError):
                standalone_launcher.check_for_updates(
                    scfg, session=session, sleep=lambda _s: None
                )

        assert outside_file.read_bytes() == b"untouched-secret"
        assert not (outside_dir / "mod.py").exists()
        assert not (outside_dir / "client.py").exists()
        assert list(outside_dir.glob(".ph-*.tmp")) == []

    @pytest.mark.parametrize("mode", ["package", "standalone"])
    def test_launcher_main_refuses_to_execute_symlinked_client_script(
        self,
        mode: str,
        tmp_path: Path,
        standalone_launcher: types.ModuleType,
    ) -> None:
        marker = tmp_path / "executed.marker"
        outside_script = tmp_path / "outside.py"
        outside_script.write_text(
            f"from pathlib import Path\nPath({str(marker)!r}).write_text('ran')\n",
            encoding="utf-8",
        )
        base_dir = tmp_path / "base"
        (base_dir / "client").mkdir(parents=True)
        (base_dir / "client" / "client.py").symlink_to(outside_script)

        argv = [
            "--base-dir",
            str(base_dir),
            "--server-url",
            "https://coord.example.com",
            "--skip-java",
            "--skip-update",
            "--skip-deps",
        ]
        rc = (
            package_launcher_main(argv)
            if mode == "package"
            else standalone_launcher.main(argv, standalone=True)
        )
        assert rc == 1
        assert not marker.exists()

    def test_bootstrap_rejects_symlinked_launcher_path(
        self,
        tmp_path: Path,
        standalone_bootstrap: types.ModuleType,
    ) -> None:
        outside = tmp_path / "outside_launcher.py"
        outside.write_bytes(b"print('original')\n")
        base_dir = tmp_path / "base"
        (base_dir / "client_launcher").mkdir(parents=True)
        (base_dir / "client_launcher" / "launcher.py").symlink_to(outside)

        remote_bytes = b"print('new')\n"
        cfg = standalone_bootstrap.BootstrapConfig(
            server_url="https://coord.example.com",
            base_dir=base_dir,
            launcher_sha256=sha256_bytes(remote_bytes),
        )
        online_session = FakeHttpSession(
            {"https://coord.example.com/launcher/source": FakeHttpResponse(200, remote_bytes)}
        )
        with pytest.raises(standalone_bootstrap.PathTraversalError):
            standalone_bootstrap.fetch_launcher_source(cfg, session=online_session)
        assert outside.read_bytes() == b"print('original')\n"

        offline_session = FakeHttpSession(
            {"https://coord.example.com/launcher/source": requests.ConnectionError("offline")}
        )
        with pytest.raises(standalone_bootstrap.PathTraversalError):
            standalone_bootstrap.fetch_launcher_source(cfg, session=offline_session)


# ---------------------------------------------------------------------------
# F-10: JDK unwrap symlink escape defense
# ---------------------------------------------------------------------------


class TestWaveBJdkUnwrapSymlinkEscape:
    """Verify F-10 blocks macOS Contents/Home unwrap escapes, symlinked dirs, and prefix==dest."""

    @pytest.mark.parametrize("impl", ["runtime", "standalone"])
    @pytest.mark.parametrize(
        "scenario",
        [
            "home_dotdot_dotdot",
            "home_dotdot_internal",
            "escape_three_up",
            "escape_two_up_unwrap",
            "symlinked_contents",
            "symlinked_macos_bin",
            "symlinked_root_bin",
            "symlinked_top_level",
        ],
    )
    def test_rejects_jdk_symlink_escapes_and_preserves_existing_jdk(
        self,
        impl: str,
        scenario: str,
        tmp_path: Path,
        standalone_launcher: types.ModuleType,
    ) -> None:
        def build_archive(tf: tarfile.TarFile) -> None:
            if scenario == "home_dotdot_dotdot":
                _add_tar_dir(tf, "ajdk/Contents")
                _add_tar_symlink(tf, "ajdk/Contents/Home", "../..")
            elif scenario == "home_dotdot_internal":
                _add_tar_file(tf, "ajdk/bin/java", b"#!/bin/sh\n", mode=0o755)
                _add_tar_dir(tf, "ajdk/Contents")
                _add_tar_symlink(tf, "ajdk/Contents/Home", "..")
            elif scenario == "escape_three_up":
                _add_tar_file(tf, "jdk/Contents/Home/bin/java", b"#!/bin/sh\n", mode=0o755)
                _add_tar_symlink(tf, "jdk/Contents/Home/escape", "../../..")
            elif scenario == "escape_two_up_unwrap":
                # Resolves to jdk/ inside tmp_extract, but would escape runtime/java after unwrap!
                _add_tar_file(tf, "jdk/Contents/Home/bin/java", b"#!/bin/sh\n", mode=0o755)
                _add_tar_symlink(tf, "jdk/Contents/Home/escape", "../..")
            elif scenario == "symlinked_contents":
                _add_tar_file(tf, "jdk/real_contents/Home/bin/java", b"#!/bin/sh\n", mode=0o755)
                _add_tar_symlink(tf, "jdk/Contents", "real_contents")
            elif scenario == "symlinked_macos_bin":
                _add_tar_file(tf, "jdk/Contents/Home/real_bin/java", b"#!/bin/sh\n", mode=0o755)
                _add_tar_symlink(tf, "jdk/Contents/Home/bin", "real_bin")
            elif scenario == "symlinked_root_bin":
                _add_tar_file(tf, "jdk/real_bin/java", b"#!/bin/sh\n", mode=0o755)
                _add_tar_symlink(tf, "jdk/bin", "real_bin")
            else:
                _add_tar_file(tf, "z_real/bin/java", b"#!/bin/sh\n", mode=0o755)
                _add_tar_symlink(tf, "a_link", "z_real")

        archive_bytes = _build_tar_gz_bytes(build_archive)
        meta_url = "https://api.adoptium.net/v3/assets/latest/21/hotspot"
        dl_url = "https://github.com/adoptium/evil-jdk.tar.gz"
        session = FakeHttpSession(
            {
                meta_url: _adoptium_meta_response(
                    filename="evil-jdk.tar.gz",
                    link=dl_url,
                    checksum=sha256_bytes(archive_bytes),
                    size=len(archive_bytes),
                ),
                dl_url: FakeHttpResponse(200, archive_bytes),
            }
        )

        # Seed existing portable JDK 17 to verify preservation on security rejection.
        runtime_dir = tmp_path / "runtime"
        old_java = runtime_dir / "java" / "bin" / "java"
        old_java.parent.mkdir(parents=True)
        old_java.write_bytes(b"existing-jdk-17")
        (runtime_dir / "java" / ".version").write_text("17", encoding="utf-8")

        if impl == "runtime":
            with pytest.raises(PathTraversalError):
                ensure_java_runtime(
                    runtime_dir,
                    "21",
                    session=session,
                    prefer_system_java=False,
                    os_name="mac",
                    arch="aarch64",
                )
        else:
            with pytest.raises(standalone_launcher.PathTraversalError):
                standalone_launcher.setup_java(
                    runtime_dir,
                    "21",
                    session=session,
                    os_name="mac",
                    arch="aarch64",
                    system_java_checker=lambda _v: False,
                )

        assert old_java.read_bytes() == b"existing-jdk-17"
        assert (runtime_dir / "java" / ".version").read_text(encoding="utf-8") == "17"
        assert sorted(p.name for p in runtime_dir.iterdir()) == ["java"]

    @pytest.mark.parametrize("impl", ["runtime", "standalone"])
    def test_rejects_symlinked_java_dir_without_deleting_target(
        self,
        impl: str,
        tmp_path: Path,
        standalone_launcher: types.ModuleType,
    ) -> None:
        outside_dir = tmp_path / "outside_jdk"
        outside_dir.mkdir()
        keep = outside_dir / "keep.txt"
        keep.write_text("must-survive", encoding="utf-8")

        runtime_dir = tmp_path / "runtime"
        runtime_dir.mkdir()
        (runtime_dir / "java").symlink_to(outside_dir)
        session = FakeHttpSession({})

        if impl == "runtime":
            with pytest.raises(PathTraversalError):
                ensure_java_runtime(
                    runtime_dir, "21", session=session, prefer_system_java=False
                )
        else:
            with pytest.raises(standalone_launcher.PathTraversalError):
                standalone_launcher.setup_java(
                    runtime_dir, "21", session=session, system_java_checker=lambda _v: False
                )

        assert session.requests == []
        assert (runtime_dir / "java").is_symlink()
        assert keep.read_text(encoding="utf-8") == "must-survive"

    @pytest.mark.parametrize("impl", ["runtime", "standalone"])
    @pytest.mark.parametrize(
        ("link_name", "link_target"),
        [
            ("jdk/rootlink", ".."),  # prefix == resolved_dest
            ("ajdk/Contents/Home", "../.."),  # prefix == resolved_dest
            ("jdk/Contents/Home/escape", "../../.."),  # prefix == resolved_dest
            ("jdk/escape_out", "../.."),  # escapes resolved_dest
        ],
    )
    def test_escaping_tar_symlink_never_calls_os_symlink_or_touches_disk(
        self,
        impl: str,
        link_name: str,
        link_target: str,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        standalone_launcher: types.ModuleType,
    ) -> None:
        tar_path = tmp_path / "escape.tar.gz"
        tar_path.write_bytes(
            _build_tar_gz_bytes(lambda tf: _add_tar_symlink(tf, link_name, link_target))
        )
        dest_dir = tmp_path / "dest"

        symlink_calls: list[tuple[Any, Any]] = []
        real_symlink = os.symlink

        def spy_symlink(src: Any, dst: Any, *args: Any, **kwargs: Any) -> None:
            symlink_calls.append((src, dst))
            real_symlink(src, dst, *args, **kwargs)

        monkeypatch.setattr(os, "symlink", spy_symlink)

        extract_fn = (
            safe_extract_tar_gz if impl == "runtime" else standalone_launcher.safe_extract_tar_gz
        )
        exc_cls = (
            PathTraversalError if impl == "runtime" else standalone_launcher.PathTraversalError
        )
        with pytest.raises(exc_cls):
            extract_fn(tar_path, dest_dir)

        assert symlink_calls == []
        assert list(dest_dir.rglob("*")) == []


# ---------------------------------------------------------------------------
# F-11: SanitizingFormatter
# ---------------------------------------------------------------------------


class TestWaveBSanitizingFormatter:
    """Verify F-11 log formatter strips OSC 52, CSI, RIS, DCS, C0/C1 controls, and newlines."""

    @pytest.mark.parametrize(
        "impl",
        ["package_main", "standalone_launcher", "standalone_bootstrap"],
    )
    def test_strips_terminal_escapes_and_flattens_newlines(
        self,
        impl: str,
        standalone_launcher: types.ModuleType,
        standalone_bootstrap: types.ModuleType,
    ) -> None:
        if impl == "package_main":
            fmt_cls = PackageSanitizingFormatter
        elif impl == "standalone_launcher":
            fmt_cls = standalone_launcher.SanitizingFormatter
        else:
            fmt_cls = standalone_bootstrap.SanitizingFormatter

        formatter = fmt_cls("[Test] %(levelname)s: %(message)s")
        raw_msg = (
            "start "
            "\x1b]52;c;cHduZWQ=\x07"
            "\x1b]52;c;c3Q=\x1b\\"
            "\x1b[31;1mRED\x1b[0m "
            "\x9b32mC1GREEN\x9b0m "
            "\x1bc"
            "\x1bP1$r\x1b\\"
            "\x90dcs-c1\x9c"
            "\x85\x9f\x00\x07\x1f"
            "line1\r\nFAKE: forged\nline2\rcr"
        )
        record = logging.LogRecord(
            name="test",
            level=logging.WARNING,
            pathname=__file__,
            lineno=1,
            msg="%s",
            args=(raw_msg,),
            exc_info=None,
        )
        rendered = formatter.format(record)
        assert "\x1b" not in rendered
        assert "\r" not in rendered
        assert "\n" not in rendered
        assert "cHduZWQ=" not in rendered
        assert "c3Q=" not in rendered
        assert "dcs-c1" not in rendered
        assert not any(0x00 <= ord(ch) <= 0x1F or 0x7F <= ord(ch) <= 0x9F for ch in rendered)
        assert "RED" in rendered
        assert "C1GREEN" in rendered
        assert "line1 FAKE: forged line2 cr" in rendered


# ---------------------------------------------------------------------------
# F-15: bootstrap.py offline fallback detached signature persistence
# ---------------------------------------------------------------------------


class TestWaveBBootstrapOfflineSignatureFallback:
    """Verify F-15 persists launcher.py.sig atomically and fails closed offline/503."""

    def test_remote_fetch_persists_sig_atomically_and_allows_verified_offline_fallback(
        self,
        tmp_path: Path,
        standalone_bootstrap: types.ModuleType,
    ) -> None:
        source_bytes = b"print('signed launcher v2')\n"
        valid_sig = f"ed25519:{sha256_bytes(source_bytes)}"

        def verifier(raw: bytes, sig: str | None) -> bool:
            return sig == f"ed25519:{sha256_bytes(raw)}"

        cfg = standalone_bootstrap.BootstrapConfig(
            server_url="https://coord.example.com",
            base_dir=tmp_path,
            launcher_sha256=sha256_bytes(source_bytes),
            require_pinned_launcher_hash=True,
        )
        online_session = FakeHttpSession(
            {
                "https://coord.example.com/launcher/source": FakeHttpResponse(
                    200,
                    source_bytes,
                    headers={standalone_bootstrap.LAUNCHER_SIGNATURE_HEADER.lower(): valid_sig},
                )
            }
        )
        written = standalone_bootstrap.fetch_launcher_source(
            cfg, session=online_session, verifier=verifier
        )
        sig_path = cfg.launcher_path.with_name("launcher.py.sig")
        assert written == cfg.launcher_path
        assert written.read_bytes() == source_bytes
        assert sig_path.read_text(encoding="utf-8") == valid_sig
        assert list(cfg.launcher_path.parent.glob("*.tmp")) == []
        if os.name == "posix":
            assert stat.S_IMODE(cfg.launcher_path.parent.stat().st_mode) == 0o700

        # Both offline ConnectionError and HTTP 503 succeed with valid cached .sig.
        offline_session = FakeHttpSession(
            {"https://coord.example.com/launcher/source": requests.ConnectionError("offline")}
        )
        assert (
            standalone_bootstrap.fetch_launcher_source(
                cfg, session=offline_session, verifier=verifier
            )
            == cfg.launcher_path
        )

        unavailable_session = FakeHttpSession(
            {"https://coord.example.com/launcher/source": FakeHttpResponse(503, b"unavailable")}
        )
        assert (
            standalone_bootstrap.fetch_launcher_source(
                cfg, session=unavailable_session, verifier=verifier
            )
            == cfg.launcher_path
        )

    @pytest.mark.parametrize("fallback_trigger", ["offline", "http_503"])
    @pytest.mark.parametrize(
        "failure_mode",
        [
            "missing_sig",
            "symlink_sig",
            "tampered_sig",
            "empty_sig",
            "invalid_utf8_sig",
            "oversized_sig",
            "tampered_launcher",
        ],
    )
    def test_fallback_fails_closed_when_sig_missing_symlinked_or_invalid(
        self,
        fallback_trigger: str,
        failure_mode: str,
        tmp_path: Path,
        standalone_bootstrap: types.ModuleType,
    ) -> None:
        source_bytes = b"print('signed launcher')\n"
        valid_sig = f"ed25519:{sha256_bytes(source_bytes)}"

        def verifier(raw: bytes, sig: str | None) -> bool:
            return sig == f"ed25519:{sha256_bytes(raw)}"

        cfg = standalone_bootstrap.BootstrapConfig(
            server_url="https://coord.example.com",
            base_dir=tmp_path,
            launcher_sha256=sha256_bytes(source_bytes),
        )
        cfg.launcher_path.parent.mkdir(parents=True, exist_ok=True)
        cfg.launcher_path.write_bytes(source_bytes)
        sig_path = cfg.launcher_path.with_name("launcher.py.sig")

        expected_exc: type[BaseException] = standalone_bootstrap.IntegrityError
        if failure_mode == "missing_sig":
            pass
        elif failure_mode == "symlink_sig":
            outside_sig = tmp_path / "real.sig"
            outside_sig.write_text(valid_sig, encoding="utf-8")
            sig_path.symlink_to(outside_sig)
            expected_exc = standalone_bootstrap.PathTraversalError
        elif failure_mode == "tampered_sig":
            sig_path.write_text("ed25519:forged", encoding="utf-8")
        elif failure_mode == "empty_sig":
            sig_path.write_text("   \n", encoding="utf-8")
        elif failure_mode == "invalid_utf8_sig":
            sig_path.write_bytes(b"\xff\xfe\xfd")
        elif failure_mode == "oversized_sig":
            sig_path.write_bytes(b"a" * (standalone_bootstrap.DEFAULT_MAX_SIGNATURE_BYTES + 1))
        else:
            sig_path.write_text(valid_sig, encoding="utf-8")
            cfg.launcher_path.write_bytes(b"print('tampered launcher!')\n")

        route: FakeHttpResponse | Exception = (
            requests.ConnectionError("offline")
            if fallback_trigger == "offline"
            else FakeHttpResponse(503, b"service unavailable")
        )
        session = FakeHttpSession({"https://coord.example.com/launcher/source": route})
        with pytest.raises(expected_exc):
            standalone_bootstrap.fetch_launcher_source(cfg, session=session, verifier=verifier)


# ---------------------------------------------------------------------------
# F-16: Archive extractor hardening (ZIP & TAR.GZ)
# ---------------------------------------------------------------------------


class TestWaveBArchiveExtractorHardening:
    """Verify F-16 directory counting, limit validation, ZIP dup/rollback, and TAR streaming."""

    @pytest.mark.parametrize("impl", ["standalone_launcher", "standalone_bootstrap"])
    def test_standalone_zip_counts_directories_against_max_files(
        self,
        impl: str,
        tmp_path: Path,
        standalone_launcher: types.ModuleType,
        standalone_bootstrap: types.ModuleType,
    ) -> None:
        extract_fn = (
            standalone_launcher.safe_extract_zip
            if impl == "standalone_launcher"
            else standalone_bootstrap.safe_extract_zip
        )
        zip_path = tmp_path / "dirs.zip"
        zip_path.write_bytes(
            _build_zip_bytes(
                [
                    ("d1/", b"", stat.S_IFDIR | 0o755),
                    ("d2/", b"", stat.S_IFDIR | 0o755),
                    ("d3/", b"", stat.S_IFDIR | 0o755),
                    ("d1/a.txt", b"ok", stat.S_IFREG | 0o644),
                ]
            )
        )
        with pytest.raises(ValueError, match="maximum file count"):
            extract_fn(zip_path, tmp_path / "out_fail", max_files=3)
        extracted = extract_fn(zip_path, tmp_path / "out_ok", max_files=4)
        assert len(extracted) == 1
        assert (tmp_path / "out_ok" / "d1" / "a.txt").read_bytes() == b"ok"

    @pytest.mark.parametrize("impl", ["standalone_launcher", "standalone_bootstrap"])
    @pytest.mark.parametrize(
        "bad_kwargs",
        [
            {"max_files": -1},
            {"max_files": True},
            {"max_files": False},
            {"max_total_bytes": -1},
            {"max_total_bytes": True},
            {"max_total_bytes": False},
        ],
    )
    def test_standalone_zip_rejects_negative_and_bool_limits(
        self,
        impl: str,
        bad_kwargs: dict[str, Any],
        tmp_path: Path,
        standalone_launcher: types.ModuleType,
        standalone_bootstrap: types.ModuleType,
    ) -> None:
        extract_fn = (
            standalone_launcher.safe_extract_zip
            if impl == "standalone_launcher"
            else standalone_bootstrap.safe_extract_zip
        )
        zip_path = tmp_path / "tiny.zip"
        zip_path.write_bytes(_build_zip_bytes([("a.txt", b"x", stat.S_IFREG | 0o644)]))
        with pytest.raises(ValueError):
            extract_fn(zip_path, tmp_path / "out", **bad_kwargs)

    @pytest.mark.filterwarnings("ignore:Duplicate name:UserWarning")
    @pytest.mark.parametrize("impl", ["standalone_launcher", "standalone_bootstrap"])
    @pytest.mark.parametrize(
        "dup_names",
        [("dir/a.txt", "dir/a.txt"), ("dir/a.txt", "dir/A.TXT")],
    )
    def test_standalone_zip_rejects_duplicate_entries(
        self,
        impl: str,
        dup_names: tuple[str, str],
        tmp_path: Path,
        standalone_launcher: types.ModuleType,
        standalone_bootstrap: types.ModuleType,
    ) -> None:
        extract_fn = (
            standalone_launcher.safe_extract_zip
            if impl == "standalone_launcher"
            else standalone_bootstrap.safe_extract_zip
        )
        zip_path = tmp_path / "dup.zip"
        zip_path.write_bytes(
            _build_zip_bytes(
                [
                    (dup_names[0], b"v1", stat.S_IFREG | 0o644),
                    (dup_names[1], b"v2", stat.S_IFREG | 0o644),
                ]
            )
        )
        with pytest.raises(ValueError, match="duplicate"):
            extract_fn(zip_path, tmp_path / "out")

    @pytest.mark.parametrize("impl", ["standalone_launcher", "standalone_bootstrap"])
    def test_standalone_zip_rollback_preserves_preexisting_files(
        self,
        impl: str,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        standalone_launcher: types.ModuleType,
        standalone_bootstrap: types.ModuleType,
    ) -> None:
        extract_fn = (
            standalone_launcher.safe_extract_zip
            if impl == "standalone_launcher"
            else standalone_bootstrap.safe_extract_zip
        )
        dest = tmp_path / "dest"
        existing_dir = dest / "existing_dir"
        existing_dir.mkdir(parents=True)
        keep_root = dest / "keep.txt"
        keep_nested = existing_dir / "stay.txt"
        keep_root.write_text("root-intact", encoding="utf-8")
        keep_nested.write_text("nested-intact", encoding="utf-8")

        zip_path = tmp_path / "two.zip"
        zip_path.write_bytes(
            _build_zip_bytes(
                [
                    ("new_dir/first.txt", b"first", stat.S_IFREG | 0o644),
                    ("existing_dir/added.txt", b"added", stat.S_IFREG | 0o644),
                    ("new_dir/second.txt", b"boom", stat.S_IFREG | 0o644),
                ]
            )
        )

        real_replace = os.replace
        calls = 0

        def fail_third_replace(src: Any, dst: Any) -> None:
            nonlocal calls
            calls += 1
            if calls == 3:
                raise OSError("simulated disk full")
            real_replace(src, dst)

        monkeypatch.setattr(os, "replace", fail_third_replace)
        with pytest.raises(OSError, match="simulated disk full"):
            extract_fn(zip_path, dest)

        assert keep_root.read_text(encoding="utf-8") == "root-intact"
        assert keep_nested.read_text(encoding="utf-8") == "nested-intact"
        assert not (dest / "new_dir").exists()
        assert not (existing_dir / "added.txt").exists()
        assert list(dest.rglob(".ph-*.tmp")) == []

    @pytest.mark.parametrize("impl", ["runtime", "standalone_launcher"])
    def test_tar_gz_counts_directories_and_root_entry_against_max_files(
        self,
        impl: str,
        tmp_path: Path,
        standalone_launcher: types.ModuleType,
    ) -> None:
        extract_fn = (
            safe_extract_tar_gz if impl == "runtime" else standalone_launcher.safe_extract_tar_gz
        )

        def build(tf: tarfile.TarFile) -> None:
            _add_tar_dir(tf, "./")
            _add_tar_dir(tf, "d1")
            _add_tar_dir(tf, "d2")
            _add_tar_file(tf, "d1/a.txt", b"ok")

        tar_path = tmp_path / "dirs.tar.gz"
        tar_path.write_bytes(_build_tar_gz_bytes(build))
        with pytest.raises(ValueError, match="maximum file count"):
            extract_fn(tar_path, tmp_path / "out_fail", max_files=3)
        extracted = extract_fn(tar_path, tmp_path / "out_ok", max_files=4)
        assert len(extracted) == 1
        assert (tmp_path / "out_ok" / "d1" / "a.txt").read_bytes() == b"ok"

    @pytest.mark.parametrize("impl", ["runtime", "standalone_launcher"])
    @pytest.mark.parametrize(
        "bad_kwargs",
        [
            {"max_files": -1},
            {"max_files": True},
            {"max_files": False},
            {"max_total_bytes": -1},
            {"max_total_bytes": True},
            {"max_total_bytes": False},
        ],
    )
    def test_tar_gz_rejects_negative_and_bool_limits(
        self,
        impl: str,
        bad_kwargs: dict[str, Any],
        tmp_path: Path,
        standalone_launcher: types.ModuleType,
    ) -> None:
        extract_fn = (
            safe_extract_tar_gz if impl == "runtime" else standalone_launcher.safe_extract_tar_gz
        )
        tar_path = tmp_path / "tiny.tar.gz"
        tar_path.write_bytes(_build_tar_gz_bytes(lambda tf: _add_tar_file(tf, "a.txt", b"x")))
        with pytest.raises(ValueError):
            extract_fn(tar_path, tmp_path / "out", **bad_kwargs)

    @pytest.mark.parametrize("impl", ["runtime", "standalone_launcher"])
    def test_tar_gz_streams_without_calling_getmembers(
        self,
        impl: str,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        standalone_launcher: types.ModuleType,
    ) -> None:
        extract_fn = (
            safe_extract_tar_gz if impl == "runtime" else standalone_launcher.safe_extract_tar_gz
        )

        def build(tf: tarfile.TarFile) -> None:
            for idx in range(5):
                _add_tar_file(tf, f"jdk/f{idx}.txt", f"data-{idx}".encode())

        tar_path = tmp_path / "stream.tar.gz"
        tar_path.write_bytes(_build_tar_gz_bytes(build))

        def forbid_getmembers(self: tarfile.TarFile) -> list[tarfile.TarInfo]:
            del self
            raise AssertionError("safe_extract_tar_gz must stream via next(), not getmembers()")

        observed_member_cache_sizes: list[int] = []
        real_next = tarfile.TarFile.next

        def spy_next(self: tarfile.TarFile) -> tarfile.TarInfo | None:
            cached = getattr(self, "members", [])
            observed_member_cache_sizes.append(len(cached))
            return real_next(self)

        monkeypatch.setattr(tarfile.TarFile, "getmembers", forbid_getmembers)
        monkeypatch.setattr(tarfile.TarFile, "next", spy_next)

        dest = tmp_path / "out"
        extracted = extract_fn(tar_path, dest)
        assert len(extracted) == 5
        # tarfile.open() caches firstmember (len 1), then every loop iteration clears members to 0.
        assert len(observed_member_cache_sizes) >= 6
        assert max(observed_member_cache_sizes) <= 1
        assert observed_member_cache_sizes[2:] == [0] * (len(observed_member_cache_sizes) - 2)


# ---------------------------------------------------------------------------
# P1 / P4 / D12–D19: Config, CLI, Adoptium null guards, and case-insensitivity
# ---------------------------------------------------------------------------


class TestWaveBConfigAndParityFixes:
    """Verify P1, P4, and #59 D12-D19 fixes across package and standalone modules."""

    def test_whitespace_env_pins_do_not_mask_launcher_json_pins(
        self,
        tmp_path: Path,
        standalone_bootstrap: types.ModuleType,
    ) -> None:
        launcher_pin = "a" * 64
        python_pin = "b" * 64
        pip_pin = "c" * 64
        (tmp_path / "launcher.json").write_text(
            json.dumps(
                {
                    "server_url": "https://coord.example.com",
                    "launcher_sha256": launcher_pin,
                    "python_embed_sha256": python_pin,
                    "get_pip_sha256": pip_pin,
                }
            ),
            encoding="utf-8",
        )
        ws_env = {
            "PEERHOST_LAUNCHER_SHA256": "   ",
            "PEERHOST_PYTHON_EMBED_SHA256": "  \t ",
            "PEERHOST_GET_PIP_SHA256": "   ",
        }
        bcfg = standalone_bootstrap.load_config(base_dir=tmp_path, environ=ws_env)
        assert bcfg.launcher_sha256 == launcher_pin
        assert bcfg.python_embed_sha256 == python_pin
        assert bcfg.get_pip_sha256 == pip_pin

        lcfg = LauncherConfig.load(base_dir=tmp_path, environ=ws_env)
        assert lcfg.launcher_sha256 == launcher_pin
        assert lcfg.python_embed_sha256 == python_pin
        assert lcfg.get_pip_sha256 == pip_pin

    def test_bootstrap_json_null_require_pinned_defaults_to_false_and_rejects_non_strings(
        self,
        tmp_path: Path,
        standalone_bootstrap: types.ModuleType,
    ) -> None:
        cfg_file = tmp_path / "launcher.json"
        cfg_file.write_text(
            json.dumps(
                {
                    "server_url": "https://coord.example.com",
                    "require_pinned_launcher_hash": None,
                    "require_pinned_runtime_hashes": None,
                    "allow_insecure_http": None,
                }
            ),
            encoding="utf-8",
        )
        cfg = standalone_bootstrap.load_config(base_dir=tmp_path, environ={})
        assert cfg.require_pinned_launcher_hash is False
        assert cfg.require_pinned_runtime_hashes is False
        assert cfg.allow_insecure_http is False

        for bad_field, bad_value in (
            ("server_url", 123),
            ("api_key", 456),
            ("launcher_sha256", ["not-a-str"]),
        ):
            payload: dict[str, Any] = {"server_url": "https://coord.example.com"}
            payload[bad_field] = bad_value
            cfg_file.write_text(json.dumps(payload), encoding="utf-8")
            with pytest.raises(ValueError):
                standalone_bootstrap.load_config(base_dir=tmp_path, environ={})

    @pytest.mark.parametrize(
        "forbidden_args",
        [
            ["--api-key", "secret"],
            ["--api-key=secret"],
            ["--ap", "MYSECRET"],
            ["--ap=MYSECRET"],
            ["--api", "secret"],
            ["--api-k=secret"],
            ["--api-ke", "secret"],
        ],
    )
    def test_bootstrap_rejects_api_key_in_passthrough(
        self,
        forbidden_args: list[str],
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        standalone_bootstrap: types.ModuleType,
    ) -> None:
        monkeypatch.setattr(
            requests,
            "Session",
            lambda: (_ for _ in ()).throw(AssertionError("network must not be invoked")),
        )
        monkeypatch.setattr(
            subprocess,
            "run",
            lambda *_a, **_k: (_ for _ in ()).throw(AssertionError("subprocess must not run")),
        )
        rc = standalone_bootstrap.fetch_and_run_launcher(
            [
                "--base-dir",
                str(tmp_path),
                "--server-url",
                "https://coord.example.com",
                "--no-pause",
                *forbidden_args,
            ]
        )
        assert rc == 2

    def test_bootstrap_parser_disables_flag_abbreviation(
        self,
        standalone_bootstrap: types.ModuleType,
    ) -> None:
        parser = standalone_bootstrap._build_parser()
        assert parser.allow_abbrev is False
        with pytest.raises(SystemExit):
            parser.parse_args(["--ser", "https://coord.example.com"])
        args, passthrough = parser.parse_known_args(["--ser", "https://coord.example.com"])
        assert args.server_url is None
        assert passthrough == ["--ser", "https://coord.example.com"]

    @pytest.mark.parametrize(
        ("url", "extra_flags", "expected_allow"),
        [
            ("https://coord.example.com", [], "false"),
            ("http://lan.example.local:8000", ["--allow-insecure-http"], "true"),
        ],
    )
    def test_bootstrap_exports_explicit_allow_insecure_http_env(
        self,
        url: str,
        extra_flags: list[str],
        expected_allow: str,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        standalone_bootstrap: types.ModuleType,
    ) -> None:
        launcher_bytes = b"print('ok')\n"
        monkeypatch.delenv("PEERHOST_ALLOW_INSECURE_HTTP", raising=False)
        monkeypatch.setenv("PEERHOST_LAUNCHER_SHA256", sha256_bytes(launcher_bytes))
        fake_session = FakeHttpSession(
            {f"{url}/launcher/source": FakeHttpResponse(200, launcher_bytes)}
        )
        monkeypatch.setattr(requests, "Session", lambda: fake_session)
        monkeypatch.setattr(
            standalone_bootstrap, "setup_runtime", lambda *_a, **_k: Path(sys.executable)
        )

        captured_env: list[dict[str, str]] = []

        def fake_run(cmd: list[str], **kwargs: Any) -> subprocess.CompletedProcess[str]:
            captured_env.append(dict(kwargs["env"]))
            return subprocess.CompletedProcess(cmd, 0)

        monkeypatch.setattr(subprocess, "run", fake_run)
        rc = standalone_bootstrap.fetch_and_run_launcher(
            ["--base-dir", str(tmp_path), "--server-url", url, "--no-pause", *extra_flags]
        )
        assert rc == 0
        assert len(captured_env) == 1
        assert captured_env[0]["PEERHOST_ALLOW_INSECURE_HTTP"] == expected_allow

    @pytest.mark.parametrize("impl", ["package", "standalone_launcher", "standalone_bootstrap"])
    @pytest.mark.parametrize("bad_key", ["key\r", "key\n", "key\r\n", "key\x00", "\n", "\x00"])
    def test_api_key_hidden_from_repr_and_rejects_control_chars(
        self,
        impl: str,
        bad_key: str,
        tmp_path: Path,
        standalone_launcher: types.ModuleType,
        standalone_bootstrap: types.ModuleType,
    ) -> None:
        secret = "super-secret-api-token-999"
        if impl == "package":
            cfg = LauncherConfig(
                server_url="https://coord.example.com", base_dir=tmp_path, api_key=secret
            )
            assert secret not in repr(cfg)
            with pytest.raises(ValueError, match="api_key"):
                LauncherConfig(
                    server_url="https://coord.example.com", base_dir=tmp_path, api_key=bad_key
                )
            with pytest.raises(ValueError, match="api_key"):
                LauncherConfig.load(
                    base_dir=tmp_path,
                    server_url="https://coord.example.com",
                    environ={"PEERHOST_API_KEY": bad_key},
                )
        elif impl == "standalone_launcher":
            scfg = standalone_launcher.StandaloneConfig(
                server_url="https://coord.example.com", base_dir=tmp_path, api_key=secret
            )
            assert secret not in repr(scfg)
            with pytest.raises(ValueError, match="api_key"):
                standalone_launcher.StandaloneConfig(
                    server_url="https://coord.example.com", base_dir=tmp_path, api_key=bad_key
                )
            with pytest.raises(ValueError, match="api_key"):
                standalone_launcher.load_config(
                    base_dir=tmp_path,
                    server_url="https://coord.example.com",
                    environ={"PEERHOST_API_KEY": bad_key},
                )
        else:
            bcfg = standalone_bootstrap.BootstrapConfig(
                server_url="https://coord.example.com", base_dir=tmp_path, api_key=secret
            )
            assert secret not in repr(bcfg)
            with pytest.raises(ValueError, match="api_key"):
                standalone_bootstrap.BootstrapConfig(
                    server_url="https://coord.example.com", base_dir=tmp_path, api_key=bad_key
                )
            with pytest.raises(ValueError, match="api_key"):
                standalone_bootstrap.load_config(
                    base_dir=tmp_path,
                    server_url="https://coord.example.com",
                    environ={"PEERHOST_API_KEY": bad_key},
                )

    @pytest.mark.parametrize(
        "bad_url",
        [
            "https://coord.example.com?",
            "https://coord.example.com#",
            "https://coord.example.com\\path",
            "https://coord.example.com/\x85",
        ],
    )
    def test_unified_validate_server_url_rejects_bare_query_fragment_backslash_c1(
        self,
        bad_url: str,
        tmp_path: Path,
        standalone_launcher: types.ModuleType,
        standalone_bootstrap: types.ModuleType,
    ) -> None:
        with pytest.raises(ValueError):
            LauncherConfig(server_url=bad_url, base_dir=tmp_path)
        with pytest.raises(ValueError):
            standalone_launcher.validate_server_url(bad_url)
        with pytest.raises(ValueError):
            standalone_bootstrap.validate_server_url(bad_url)

    @pytest.mark.parametrize(
        "payload",
        [
            [None],
            ["not-a-dict"],
            [{"binary": None}],
            [{"binary": {"package": None}}],
        ],
    )
    def test_adoptium_null_binary_or_non_dict_entry_rejected_cleanly(
        self,
        payload: list[Any],
        tmp_path: Path,
        standalone_launcher: types.ModuleType,
    ) -> None:
        meta_url = "https://api.adoptium.net/v3/assets/latest/21/hotspot"
        session = FakeHttpSession({meta_url: _json_response(payload)})
        with pytest.raises(standalone_launcher.LauncherError, match="binary.package"):
            standalone_launcher.setup_java(
                tmp_path / "rt",
                "21",
                session=session,
                os_name="linux",
                arch="x64",
                system_java_checker=lambda _v: False,
            )
        with pytest.raises(RuntimeSetupError, match="binary.package"):
            fetch_adoptium_asset("21", session=session, os_name="linux", arch="x64")

    @pytest.mark.parametrize("raw_body", [b"{not-valid-json", b"[]", b"\xff\xfe"])
    def test_standalone_malformed_world_config_falls_back_to_java_21(
        self,
        raw_body: bytes,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        standalone_launcher: types.ModuleType,
    ) -> None:
        client_script = tmp_path / "client" / "client.py"
        client_script.parent.mkdir(parents=True)
        client_script.write_text("pass\n", encoding="utf-8")

        fake_session = FakeHttpSession(
            {"https://coord.example.com/world/config": FakeHttpResponse(200, raw_body)}
        )
        fake_requests = types.SimpleNamespace(
            Session=lambda: fake_session,
            RequestException=requests.RequestException,
        )
        seen_java_versions: list[str] = []

        def fake_setup_java(_rt: Path, ver: str, **_k: Any) -> Path:
            seen_java_versions.append(ver)
            return Path("/fake/java")

        monkeypatch.setattr(standalone_launcher, "ensure_requests", lambda: None)
        monkeypatch.setattr(standalone_launcher, "_import_requests", lambda: fake_requests)
        monkeypatch.setattr(standalone_launcher, "setup_java", fake_setup_java)

        # Direct helper raises LauncherError (not ValueError).
        scfg = standalone_launcher.StandaloneConfig(
            server_url="https://coord.example.com", base_dir=tmp_path
        )
        with pytest.raises(standalone_launcher.LauncherError):
            standalone_launcher._fetch_world_java_version(scfg, fake_session)

        rc = standalone_launcher.main(
            [
                "--standalone",
                "--base-dir",
                str(tmp_path),
                "--server-url",
                "https://coord.example.com",
                "--skip-update",
                "--skip-deps",
            ]
        )
        assert rc == 0
        assert seen_java_versions == ["21"]

    def test_standalone_disallowed_world_config_java_version_exits_1(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        standalone_launcher: types.ModuleType,
    ) -> None:
        client_script = tmp_path / "client" / "client.py"
        client_script.parent.mkdir(parents=True)
        client_script.write_text("pass\n", encoding="utf-8")

        fake_session = FakeHttpSession(
            {"https://coord.example.com/world/config": _json_response({"java_version": "8"})}
        )
        fake_requests = types.SimpleNamespace(
            Session=lambda: fake_session,
            RequestException=requests.RequestException,
        )
        called_setup: list[str] = []

        def fake_setup_java(_rt: Path, ver: str, **_k: Any) -> Path:
            called_setup.append(ver)
            return Path("/fake/java")

        monkeypatch.setattr(standalone_launcher, "ensure_requests", lambda: None)
        monkeypatch.setattr(standalone_launcher, "_import_requests", lambda: fake_requests)
        monkeypatch.setattr(standalone_launcher, "setup_java", fake_setup_java)

        rc = standalone_launcher.main(
            [
                "--standalone",
                "--base-dir",
                str(tmp_path),
                "--server-url",
                "https://coord.example.com",
                "--skip-update",
                "--skip-deps",
            ]
        )
        assert rc == 1
        assert called_setup == []

    def test_launcher_json_timeout_retry_fields_and_invalid_values(
        self,
        tmp_path: Path,
        standalone_launcher: types.ModuleType,
    ) -> None:
        cfg_file = tmp_path / "launcher.json"
        cfg_file.write_text(
            json.dumps(
                {
                    "server_url": "https://coord.example.com",
                    "request_timeout": 12.5,
                    "connect_timeout": 4,
                    "transfer_timeout": 120.0,
                    "max_retries": 5,
                }
            ),
            encoding="utf-8",
        )
        scfg = standalone_launcher.load_config(base_dir=tmp_path, environ={})
        assert scfg.request_timeout == 12.5
        assert scfg.connect_timeout == 4.0
        assert scfg.transfer_timeout == 120.0
        assert scfg.max_retries == 5
        assert scfg.transfer_timeout_tuple == (4.0, 120.0)

        for bad_kwargs in (
            {"request_timeout": 0},
            {"request_timeout": -1},
            {"connect_timeout": True},
            {"transfer_timeout": float("nan")},
            {"transfer_timeout": float("inf")},
            {"max_retries": 0},
            {"max_retries": False},
        ):
            with pytest.raises(ValueError):
                standalone_launcher.StandaloneConfig(
                    server_url="https://coord.example.com", base_dir=tmp_path, **bad_kwargs
                )
            with pytest.raises(ValueError):
                LauncherConfig(
                    server_url="https://coord.example.com", base_dir=tmp_path, **bad_kwargs
                )

        for bad_field, bad_value in (("server_url", 123), ("api_key", ["nope"])):
            payload: dict[str, Any] = {"server_url": "https://coord.example.com"}
            payload[bad_field] = bad_value
            cfg_file.write_text(json.dumps(payload), encoding="utf-8")
            with pytest.raises(ValueError):
                standalone_launcher.load_config(base_dir=tmp_path, environ={})

    @pytest.mark.parametrize("bad_size", [-1, True, False])
    def test_rejects_negative_and_bool_manifest_entry_size(
        self,
        bad_size: Any,
        tmp_path: Path,
        standalone_launcher: types.ModuleType,
    ) -> None:
        payload = {
            "version": "1.0.0",
            "files": [{"path": "client.py", "hash": sha256_bytes(b"x"), "size": bad_size}],
        }
        session = FakeHttpSession(
            {"https://coord.example.com/client/manifest": _json_response(payload)}
        )
        scfg = standalone_launcher.StandaloneConfig(
            server_url="https://coord.example.com", base_dir=tmp_path
        )
        with pytest.raises(standalone_launcher.LauncherError, match="invalid size"):
            standalone_launcher.check_for_updates(scfg, session=session)

        lcfg = LauncherConfig(server_url="https://coord.example.com", base_dir=tmp_path)
        entry = ClientManifestFileEntry.model_construct(
            path="client.py", hash=sha256_bytes(b"x"), size=bad_size
        )
        with pytest.raises(IntegrityError, match="invalid size"):
            ClientUpdater(lcfg, session=session).download_entry(entry)

    @pytest.mark.parametrize(("raw_version", "expected"), [(17, "17"), (21, "21"), (25, "25")])
    def test_accepts_int_java_version_in_launcher_json(
        self,
        raw_version: int,
        expected: str,
        tmp_path: Path,
        standalone_launcher: types.ModuleType,
    ) -> None:
        (tmp_path / "launcher.json").write_text(
            json.dumps({"server_url": "https://coord.example.com", "java_version": raw_version}),
            encoding="utf-8",
        )
        assert LauncherConfig.load(base_dir=tmp_path, environ={}).java_version == expected
        scfg = standalone_launcher.load_config(base_dir=tmp_path, environ={})
        assert scfg.java_version == expected

    def test_standalone_flag_bypasses_package_delegation_and_keeps_api_key_flag(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        standalone_launcher: types.ModuleType,
    ) -> None:
        client_script = tmp_path / "client" / "client.py"
        client_script.parent.mkdir(parents=True)
        client_script.write_text("pass\n", encoding="utf-8")

        delegated_calls: list[list[str]] = []

        def fake_delegate(argv: Any) -> int:
            delegated_calls.append(list(argv))
            return 42

        monkeypatch.setattr(standalone_launcher, "_try_delegate_package_main", fake_delegate)
        base_argv = [
            "--base-dir",
            str(tmp_path),
            "--server-url",
            "https://coord.example.com",
            "--skip-java",
            "--skip-update",
            "--skip-deps",
        ]

        # Without --standalone, delegates to package launcher.
        assert standalone_launcher.main(base_argv) == 42
        assert len(delegated_calls) == 1

        # --standalone after `--` does not suppress delegation.
        assert standalone_launcher.main([*base_argv, "--", "--standalone"]) == 42
        assert len(delegated_calls) == 2

        # With --standalone before `--`, runs standalone directly without delegating.
        assert standalone_launcher.main(["--standalone", *base_argv]) == 0
        assert len(delegated_calls) == 2

        # Both launcher CLI parsers preserve --api-key (Trap 8) while rejecting abbreviations.
        assert package_build_parser().parse_args(["--api-key", "k1"]).api_key == "k1"
        assert standalone_launcher._build_parser().parse_args(["--api-key", "k2"]).api_key == "k2"
        with pytest.raises(SystemExit):
            package_build_parser().parse_args(["--ap", "k1"])
        with pytest.raises(SystemExit):
            standalone_launcher._build_parser().parse_args(["--ap", "k2"])

    @pytest.mark.parametrize("impl", ["package", "standalone"])
    def test_case_insensitive_requirements_txt_and_manifest_dedup(
        self,
        impl: str,
        tmp_path: Path,
        standalone_launcher: types.ModuleType,
    ) -> None:
        req_bytes = b"httpx>=0.27,<1\n"
        client_bytes = b"print('ok')\n"
        manifest = {
            "version": "1.0.0",
            "files": [
                {
                    "path": "Requirements.TXT",
                    "hash": sha256_bytes(req_bytes),
                    "size": len(req_bytes),
                },
                {
                    "path": "Client.py",
                    "hash": sha256_bytes(client_bytes),
                    "size": len(client_bytes),
                },
                {
                    "path": "client.py",
                    "hash": sha256_bytes(client_bytes),
                    "size": len(client_bytes),
                },
            ],
        }
        session = FakeHttpSession(
            {
                "https://coord.example.com/client/manifest": _json_response(manifest),
                "https://coord.example.com/client/files/Requirements.TXT": FakeHttpResponse(
                    200, req_bytes
                ),
                "https://coord.example.com/client/files/Client.py": FakeHttpResponse(
                    200, client_bytes
                ),
            }
        )

        conflict_manifest = {
            "version": "1.0.0",
            "files": [
                {"path": "Client.py", "hash": sha256_bytes(b"v1"), "size": 2},
                {"path": "client.py", "hash": sha256_bytes(b"v2"), "size": 2},
            ],
        }
        conflict_session = FakeHttpSession(
            {"https://coord.example.com/client/manifest": _json_response(conflict_manifest)}
        )

        if impl == "package":
            cfg = LauncherConfig(server_url="https://coord.example.com", base_dir=tmp_path)
            res = ClientUpdater(cfg, session=session, sleep=lambda _s: None).apply_update()
            assert res.requirements_updated is True
            assert res.updated_files == ("Requirements.TXT", "Client.py")
            with pytest.raises(IntegrityError, match="conflicting"):
                ClientUpdater(cfg, session=conflict_session).fetch_manifest()
        else:
            scfg = standalone_launcher.StandaloneConfig(
                server_url="https://coord.example.com", base_dir=tmp_path
            )
            updates_applied, reqs_updated = standalone_launcher.check_for_updates(
                scfg, session=session, sleep=lambda _s: None
            )
            assert updates_applied is True
            assert reqs_updated is True
            assert [r.url for r in session.requests] == [
                "https://coord.example.com/client/manifest",
                "https://coord.example.com/client/files/Requirements.TXT",
                "https://coord.example.com/client/files/Client.py",
            ]
            with pytest.raises(standalone_launcher.IntegrityError, match="Conflicting"):
                standalone_launcher.check_for_updates(scfg, session=conflict_session)

    def test_java_25_lts_supported_across_package_and_standalone(
        self,
        tmp_path: Path,
        standalone_launcher: types.ModuleType,
    ) -> None:
        """BUG-V3-12: Java 25 LTS is allowlisted for config, system Java check, and Adoptium URL."""
        assert LauncherConfig.load(
            base_dir=tmp_path,
            server_url="https://coord.example.com",
            java_version="25",
            environ={},
        ).java_version == "25"
        assert standalone_launcher.load_config(
            base_dir=tmp_path,
            server_url="https://coord.example.com",
            java_version="25",
            environ={},
        ).java_version == "25"

        # Non-allowlisted versions remain strictly rejected.
        for bad in ("24", "26", "99"):
            with pytest.raises(ValueError, match="Unsupported Java version"):
                standalone_launcher.validate_java_version(bad)

        def fake_java25_runner(*_args: Any, **_kwargs: Any) -> subprocess.CompletedProcess[str]:
            return subprocess.CompletedProcess(
                args=["java", "-version"],
                returncode=0,
                stdout="",
                stderr='openjdk version "25.0.5" 2026-10-20 LTS\n',
            )

        assert check_system_java("25", which=lambda _x: "java", runner=fake_java25_runner) is True
        assert check_system_java("21", which=lambda _x: "java", runner=fake_java25_runner) is False
        assert (
            standalone_launcher.check_system_java(
                "25", which=lambda _x: "java", runner=fake_java25_runner
            )
            is True
        )

        # Adoptium JDK 25 LTS asset lookup URL construction.
        jdk_zip_bytes = _build_zip_bytes(
            [
                ("jdk-25.0.5+1/bin/java", b"#!/bin/sh\necho 25\n", 0o755),
                ("jdk-25.0.5+1/bin/java.exe", b"MZ", 0o755),
            ]
        )
        jdk_sha = sha256_bytes(jdk_zip_bytes)
        meta_url_25 = "https://api.adoptium.net/v3/assets/latest/25/hotspot"
        dl_url_25 = "https://github.com/adoptium/temurin25-binaries/releases/download/jdk-25/jdk25.zip"
        meta_payload = [
            {
                "binary": {
                    "package": {
                        "link": dl_url_25,
                        "checksum": jdk_sha,
                        "name": "OpenJDK25U-jdk_x64_windows_hotspot_25.0.5.zip",
                    }
                }
            }
        ]
        session = FakeHttpSession(
            {
                meta_url_25: _json_response(meta_payload),
                dl_url_25: FakeHttpResponse(200, jdk_zip_bytes),
            }
        )
        asset = fetch_adoptium_asset("25", os_name="windows", arch="x64", session=session)
        assert asset.download_url == dl_url_25
        assert asset.sha256 == jdk_sha
        assert session.requests[0].url == meta_url_25

        standalone_rt = tmp_path / "standalone_rt"
        java_exe = standalone_launcher.setup_java(
            standalone_rt,
            "25",
            session=session,
            os_name="windows",
            arch="x64",
            system_java_checker=lambda _v: False,
        )
        assert java_exe.is_file()
        assert (standalone_rt / "java" / ".version").read_text(encoding="utf-8").strip() == "25"

    def test_standalone_resolve_within_blocks_windows_symlink_loop(
        self,
        tmp_path: Path,
        standalone_launcher: types.ModuleType,
    ) -> None:
        """BUG-V3-07: standalone launcher resolve_within also blocks symlink loops on Windows."""
        base = tmp_path / "base"
        base.mkdir()
        (base / "loop_a").symlink_to(base / "loop_b")
        (base / "loop_b").symlink_to(base / "loop_a")
        with pytest.raises(standalone_launcher.PathTraversalError):
            standalone_launcher.resolve_within(base, "loop_a")

    def test_check_tunnel_binary_sha256_and_winerror_225_across_package_and_standalone(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        standalone_launcher: types.ModuleType,
    ) -> None:
        """BUG-V3-05: Launcher verifies tunnel binaries, SHA-256 pins, and WinError 225."""
        from peerhost.launcher import runtime as pkg_runtime
        from peerhost.launcher.main import main as pkg_main

        runtime_dir = tmp_path / "runtime"
        runtime_dir.mkdir()
        exe_name = "frpc.exe" if sys.platform == "win32" else "frpc"
        frpc_path = runtime_dir / exe_name

        for name, check_fn in (
            ("package", pkg_runtime.check_tunnel_binary),
            ("standalone", standalone_launcher.check_tunnel_binary),
        ):
            # 1. provider="none" requires no binary.
            ok_none, msg_none = check_fn(runtime_dir, provider="none", which=lambda _x: None)
            assert ok_none is True, f"{name}: provider=none should succeed"
            assert "none" in msg_none.lower()

            # 2. Missing binary returns False with actionable guidance.
            if frpc_path.exists():
                frpc_path.unlink()
            ok_miss, msg_miss = check_fn(runtime_dir, provider="frp", which=lambda _x: None)
            assert ok_miss is False, f"{name}: missing binary should fail"
            assert "PEERHOST_TUNNEL_BIN_SHA256" in msg_miss
            assert "Defender" in msg_miss

            # 3. Present binary computes SHA-256 and verifies matching / rejects mismatched pins.
            frpc_path.write_bytes(b"official-frpc-bytes")
            digest = sha256_bytes(b"official-frpc-bytes")
            ok_unpinned, msg_unpinned = check_fn(runtime_dir, provider="frp", which=lambda _x: None)
            assert ok_unpinned is True
            assert digest in msg_unpinned

            ok_match, msg_match = check_fn(
                runtime_dir,
                provider="frp",
                expected_sha256=digest.upper(),
                which=lambda _x: None,
            )
            assert ok_match is True
            assert digest in msg_match

            ok_bad, msg_bad = check_fn(
                runtime_dir,
                provider="frp",
                expected_sha256="0" * 64,
                which=lambda _x: None,
            )
            assert ok_bad is False
            assert "mismatch" in msg_bad.lower()

            with pytest.raises(ValueError):
                check_fn(runtime_dir, provider="frp", expected_sha256="not-hex")

            # 4. Simulated WinError 225 Defender PUA block returns clear recovery guidance.
            def _raise_225(_p: Path) -> str:
                err = OSError(22, "virus or potentially unwanted software")
                err.winerror = 225  # type: ignore[attr-defined]
                raise err

            ok_225, msg_225 = check_fn(
                runtime_dir,
                provider="frp",
                which=lambda _x: None,
                hasher=_raise_225,
            )
            assert ok_225 is False
            assert "WinError 225" in msg_225
            assert "Defender" in msg_225
            assert "PEERHOST_TUNNEL_BIN_SHA256" in msg_225

        # 5. CLI --check-tunnel works offline without --server-url on both package & standalone.
        frpc_path.write_bytes(b"official-frpc-bytes")
        digest = sha256_bytes(b"official-frpc-bytes")
        monkeypatch.delenv("PEERHOST_SERVER_URL", raising=False)
        assert (
            pkg_main(
                [
                    "--base-dir",
                    str(tmp_path),
                    "--check-tunnel",
                    "--tunnel-provider",
                    "frp",
                    "--tunnel-bin-sha256",
                    digest,
                ]
            )
            == 0
        )
        assert (
            standalone_launcher.main(
                [
                    "--standalone",
                    "--base-dir",
                    str(tmp_path),
                    "--check-tunnel",
                    "--tunnel-provider",
                    "frp",
                    "--tunnel-bin-sha256",
                    digest,
                ],
                standalone=True,
            )
            == 0
        )
        assert (
            standalone_launcher.main(
                [
                    "--standalone",
                    "--base-dir",
                    str(tmp_path),
                    "--check-tunnel",
                    "--tunnel-provider",
                    "frp",
                    "--tunnel-bin-sha256",
                    "0" * 64,
                ],
                standalone=True,
            )
            == 1
        )

    def test_standalone_resolve_within_blocks_ntfs_junctions_and_root_relative_loops(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        standalone_launcher: types.ModuleType,
    ) -> None:
        """SEC-R1-05: Standalone launcher resolve_within blocks NTFS junctions & root-rel loops."""
        base = tmp_path / "base"
        sub = base / "sub"
        sub.mkdir(parents=True)
        (sub / "file.txt").write_text("ok", encoding="utf-8")

        fake_junc = base / "fake_junc"
        fake_junc.mkdir()
        (fake_junc / "file.txt").write_text("ok", encoding="utf-8")
        real_is_junction = getattr(Path, "is_junction", None)
        resolved_fake_junc = fake_junc.resolve()

        def _fake_is_junction(p: Path) -> bool:
            if p == resolved_fake_junc:
                return True
            return bool(real_is_junction(p)) if callable(real_is_junction) else False

        monkeypatch.setattr(Path, "is_junction", _fake_is_junction, raising=False)
        assert standalone_launcher.has_symlink_component(base.resolve(), "fake_junc/file.txt")
        with pytest.raises(standalone_launcher.PathTraversalError):
            standalone_launcher.resolve_within(base, "fake_junc/file.txt", reject_symlinks=True)
        monkeypatch.undo()

        # Cross-platform Python 3.11 fallback check (SEC-R2-01).
        real_lstat = os.lstat

        resolved_fake_junc_str = os.fspath(resolved_fake_junc)

        def _fake_py311_lstat(p: os.PathLike[str] | str) -> Any:
            if os.fspath(p) == resolved_fake_junc_str:
                return types.SimpleNamespace(st_reparse_tag=0xA0000003)
            return real_lstat(p)

        monkeypatch.setattr(Path, "is_junction", None, raising=False)
        monkeypatch.setattr(os, "name", "nt")
        monkeypatch.setattr(os, "lstat", _fake_py311_lstat)
        assert standalone_launcher.has_symlink_component(base.resolve(), "fake_junc/file.txt")
        with pytest.raises(standalone_launcher.PathTraversalError):
            standalone_launcher.resolve_within(base, "fake_junc/file.txt", reject_symlinks=True)
        assert not standalone_launcher.has_symlink_component(
            base.resolve(), "sub/missing_file.txt"
        )
        monkeypatch.undo()

        if sys.platform == "win32":
            cmd_exe = os.environ.get("COMSPEC", r"C:\Windows\System32\cmd.exe")
            junc_in_tree = sub / "loop"
            created = subprocess.run(  # noqa: S603
                [cmd_exe, "/c", "mklink", "/J", str(junc_in_tree), str(sub)],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                check=False,
            )
            assert created.returncode == 0, created.stderr or created.stdout
            assert junc_in_tree.is_symlink() is False
            assert junc_in_tree.is_junction() is True
            with pytest.raises(standalone_launcher.PathTraversalError):
                standalone_launcher.resolve_within(base, "sub/loop/file.txt", reject_symlinks=True)

            monkeypatch.setattr(Path, "is_junction", None, raising=False)
            with pytest.raises(standalone_launcher.PathTraversalError):
                standalone_launcher.resolve_within(base, "sub/loop/file.txt", reject_symlinks=True)
            assert (
                standalone_launcher.resolve_within(base, "sub/new_file.txt", reject_symlinks=True)
                == base.resolve() / "sub" / "new_file.txt"
            )
            monkeypatch.undo()

            root_a = base / "root_a"
            root_b = base / "root_b"
            root_a.symlink_to(root_b)
            root_b.symlink_to(root_a)
            rel_a = "\\" + str(root_a.resolve())[len(root_a.resolve().drive) :].lstrip("\\/")
            rel_b = "\\" + str(root_b.resolve())[len(root_b.resolve().drive) :].lstrip("\\/")
            real_readlink = os.readlink

            def _root_relative_readlink(p: os.PathLike[str] | str) -> str:
                resolved_p = Path(p)
                if resolved_p == base.resolve() / "root_a":
                    return rel_b
                if resolved_p == base.resolve() / "root_b":
                    return rel_a
                return real_readlink(p)

            monkeypatch.setattr(os, "readlink", _root_relative_readlink)
            with pytest.raises(standalone_launcher.PathTraversalError, match="Symlink loop"):
                standalone_launcher.resolve_within(base, "root_a")




