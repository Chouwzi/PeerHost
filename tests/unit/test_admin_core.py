"""Unit tests for Wave 3B Admin Core modules.

Covers:
- ``peerhost.server.admin_auth`` (``AdminAuthService``, ``validate_admin_key``,
  ``verify_same_origin``, ``verify_content_type``)
- ``peerhost.server.admin_files`` (``AdminFileStore``, ``parse_jar_metadata``,
  YAML alias bomb guard, JSON strict parser, ``server.properties`` T1 guard,
  chunked uploads, addons CRUD, player lists CRUD incl. CIDRs)
- ``peerhost.server.audit_log`` (``AuditLogStore``, append-only guarantee, ring trim,
  pagination ``limit <= 200``, secret redaction, admin SSE publish)
- ``peerhost.server.telemetry`` (``TelemetryCollector``, ``psutil`` & Linux ``/proc``
  fallback, zero env/cmdline/secret exposure)
"""

from __future__ import annotations

import hmac
import io
import json
import os
import stat
import sys
import zipfile
from collections.abc import Mapping
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal

import jwt
import pytest

from peerhost.server.admin_auth import (
    ADMIN_COOKIE_PATH,
    ADMIN_SESSION_COOKIE_NAME,
    ADMIN_SESSION_TTL_SECONDS,
    AdminAuthService,
    AdminDisabledError,
    AdminInvalidCredentialsError,
    AdminRateLimitedError,
    AdminSessionError,
    validate_admin_key,
    verify_content_type,
    verify_same_origin,
)
from peerhost.server.admin_files import (
    MAX_CHUNK_BYTES,
    MAX_INLINE_EDIT_BYTES,
    MAX_JAR_DESCRIPTOR_BYTES,
    MAX_JAR_ENTRIES,
    AdminConflictError,
    AdminFileNotFoundError,
    AdminFileStore,
    AdminPathError,
    AdminPayloadTooLargeError,
    AdminPolicyDeniedError,
    AdminQuotaExceededError,
    AdminTooManyUploadsError,
    AdminValidationError,
    LiveWorldConflictError,
    parse_jar_metadata,
)
from peerhost.server.audit_log import (
    MAX_AUDIT_DETAIL_CHARS,
    MAX_AUDIT_QUERY_LIMIT,
    AuditLogStore,
)
from peerhost.server.auth import TokenService, TokenValidationError
from peerhost.server.telemetry import TelemetryCollector

SECRET_KEY = "s" * 40 + "-unique-signing-secret"
API_KEY = "a" * 30 + "-unique-peer-api-key"
ADMIN_KEY = "k" * 30 + "-unique-vps-admin-key"


def _make_jar(path: Path, entries: list[tuple[str, bytes | str]], *, compress: bool = True) -> Path:
    """Create a valid ZIP/JAR archive at ``path`` preserving duplicate entry names if given."""
    compression = zipfile.ZIP_DEFLATED if compress else zipfile.ZIP_STORED
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w", compression=compression) as zf:
        for name, content in entries:
            payload = content.encode("utf-8") if isinstance(content, str) else content
            info = zipfile.ZipInfo(name)
            info.compress_type = compression
            zf.writestr(info, payload)
    return path


def _make_jar_bytes(entries: list[tuple[str, bytes | str]], *, compress: bool = True) -> bytes:
    buf = io.BytesIO()
    compression = zipfile.ZIP_DEFLATED if compress else zipfile.ZIP_STORED
    with zipfile.ZipFile(buf, "w", compression=compression) as zf:
        for name, content in entries:
            payload = content.encode("utf-8") if isinstance(content, str) else content
            info = zipfile.ZipInfo(name)
            info.compress_type = compression
            zf.writestr(info, payload)
    return buf.getvalue()


class _FakeClock:
    def __init__(self, initial: float = 1_000.0) -> None:
        self.now = initial

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


class _FakeWallClock:
    def __init__(self, initial: datetime | None = None) -> None:
        self.now = initial or datetime(2026, 12, 8, 12, 0, 0, tzinfo=UTC)

    def __call__(self) -> datetime:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += timedelta(seconds=seconds)


def _build_store(
    tmp_path: Path,
    *,
    is_host_locked: bool = False,
    mutated: list[str] | None = None,
    clock: _FakeClock | None = None,
    max_upload_bytes: int = 512 * 1024 * 1024,
    max_world_bytes: int | None = None,
    max_world_files: int | None = None,
    max_concurrent_uploads: int = 16,
    max_pending_upload_bytes: int = 512 * 1024 * 1024,
    upload_ttl_seconds: float = 3600.0,
) -> tuple[AdminFileStore, Path, Path]:
    world_dir = tmp_path / "world_data"
    meta_dir = tmp_path / "meta"
    world_dir.mkdir(parents=True, exist_ok=True)
    meta_dir.mkdir(parents=True, exist_ok=True)
    locked_flag = [is_host_locked]
    store = AdminFileStore(
        world_dir,
        meta_dir,
        max_upload_bytes=max_upload_bytes,
        max_world_bytes=max_world_bytes,
        max_world_files=max_world_files,
        max_concurrent_uploads=max_concurrent_uploads,
        max_pending_upload_bytes=max_pending_upload_bytes,
        upload_ttl_seconds=upload_ttl_seconds,
        is_host_locked=lambda: locked_flag[0],
        on_mutated=(mutated.append if mutated is not None else None),
        clock=clock,
    )
    return store, world_dir, meta_dir


# ==============================================================================
# 1. AdminAuthService & helpers
# ==============================================================================


class TestAdminAuth:
    def test_disabled_when_admin_key_empty_or_whitespace(self) -> None:
        for raw in ("", "   ", "\t\n"):
            svc = AdminAuthService(secret_key=SECRET_KEY, admin_key=raw, api_key=API_KEY)
            assert svc.enabled is False
            assert svc.verify_admin_key(ADMIN_KEY) is False
            assert svc.verify_csrf_token("abc", "jti-1") is False
            assert svc.logout("anything") is False
            with pytest.raises(AdminDisabledError):
                svc.login(ADMIN_KEY, client_ip="127.0.0.1")
            with pytest.raises(AdminDisabledError):
                svc.mint_session()
            with pytest.raises(AdminDisabledError):
                svc.verify_session("some.jwt.token")
            with pytest.raises(AdminDisabledError):
                svc.derive_csrf_token("jti-1")

    def test_repr_never_leaks_secrets(self) -> None:
        svc = AdminAuthService(secret_key=SECRET_KEY, admin_key=ADMIN_KEY, api_key=API_KEY)
        text = repr(svc)
        assert ADMIN_KEY not in text
        assert SECRET_KEY not in text
        assert "enabled=True" in text

    def test_validate_admin_key_rules(self) -> None:
        assert (
            validate_admin_key(
                f"  {ADMIN_KEY}  ",
                api_key=API_KEY,
                secret_key=SECRET_KEY,
                is_placeholder_fn=lambda _: False,
            )
            == ADMIN_KEY
        )

        # Empty or short (< 24 chars)
        with pytest.raises(ValueError, match="empty"):
            validate_admin_key("", api_key=API_KEY, secret_key=SECRET_KEY)
        with pytest.raises(ValueError, match="at least 24"):
            validate_admin_key("short-key-23-chars-1234", api_key=API_KEY, secret_key=SECRET_KEY)

        # Exact boundary 24 chars accepted
        ok_24 = "Z9x8C7v6B5n4M3q2W1e0R9t8"
        assert len(ok_24) == 24
        assert validate_admin_key(ok_24, api_key=API_KEY, secret_key=SECRET_KEY) == ok_24

        # Control chars rejected
        with pytest.raises(ValueError, match="control"):
            validate_admin_key(ADMIN_KEY + "\n", api_key=API_KEY, secret_key=SECRET_KEY)

        # Default and custom placeholder detectors
        with pytest.raises(ValueError, match="placeholder"):
            validate_admin_key(
                "changeme-super-long-placeholder-key-1234",
                api_key=API_KEY,
                secret_key=SECRET_KEY,
            )
        with pytest.raises(ValueError, match="placeholder"):
            validate_admin_key(
                "your-admin-key-that-is-over-24-characters",
                api_key=API_KEY,
                secret_key=SECRET_KEY,
            )
        with pytest.raises(ValueError, match="placeholder"):
            validate_admin_key(
                ADMIN_KEY,
                api_key=API_KEY,
                secret_key=SECRET_KEY,
                is_placeholder_fn=lambda v: v == ADMIN_KEY,
            )

        # Must differ from api_key and secret_key
        with pytest.raises(ValueError, match="PEERHOST_API_KEY"):
            validate_admin_key(API_KEY, api_key=API_KEY, secret_key=SECRET_KEY)
        with pytest.raises(ValueError, match="PEERHOST_SECRET_KEY"):
            validate_admin_key(SECRET_KEY, api_key=API_KEY, secret_key=SECRET_KEY)

    def test_domain_separation_rejects_host_jwt_and_vice_versa(self) -> None:
        wall = _FakeWallClock()
        admin_auth = AdminAuthService(
            secret_key=SECRET_KEY,
            admin_key=ADMIN_KEY,
            api_key=API_KEY,
            wall_clock=wall,
        )
        token_svc = TokenService(SECRET_KEY)

        host_jwt = token_svc.mint_token("host-alpha", now=wall.now).token
        with pytest.raises(AdminSessionError):
            admin_auth.verify_session(host_jwt)

        # Even if a Host JWT manually adds typ="admin_session" signed with raw secret_key
        forged_raw = jwt.encode(
            {
                "typ": "admin_session",
                "jti": "forged-1",
                "iat": int(wall.now.timestamp()),
                "exp": int(wall.now.timestamp()) + 3600,
            },
            SECRET_KEY,
            algorithm="HS256",
        )
        with pytest.raises(AdminSessionError):
            admin_auth.verify_session(forged_raw)

        # Signed with derived domain key but wrong typ claim is also rejected
        derived_key = hmac.new(
            SECRET_KEY.encode("utf-8"), b"peerhost-admin-session-v1", "sha256"
        ).digest()
        wrong_typ = jwt.encode(
            {
                "typ": "host_session",
                "jti": "wrong-typ-1",
                "iat": int(wall.now.timestamp()),
                "exp": int(wall.now.timestamp()) + 3600,
            },
            derived_key,
            algorithm="HS256",
        )
        with pytest.raises(AdminSessionError):
            admin_auth.verify_session(wrong_typ)

        # Admin cookie cannot be accepted by peer TokenService either
        minted = admin_auth.mint_session()
        with pytest.raises(TokenValidationError):
            token_svc.decode_token(minted.token)

    def test_session_ttl_28800_and_cookie_kwargs(self) -> None:
        wall = _FakeWallClock()
        svc = AdminAuthService(
            secret_key=SECRET_KEY,
            admin_key=ADMIN_KEY,
            api_key=API_KEY,
            wall_clock=wall,
        )
        assert svc.session_ttl_seconds == 28_800
        minted = svc.mint_session()
        assert minted.session.expires_at - minted.session.issued_at == ADMIN_SESSION_TTL_SECONDS
        assert minted.session.expires_at_iso.endswith("Z")

        kwargs_https = svc.build_session_cookie_kwargs(minted.token, is_https=True)
        assert kwargs_https == {
            "key": ADMIN_SESSION_COOKIE_NAME,
            "value": minted.token,
            "httponly": True,
            "samesite": "strict",
            "path": ADMIN_COOKIE_PATH,
            "max_age": 28_800,
            "secure": True,
        }
        kwargs_http = svc.build_session_cookie_kwargs(minted.token, is_https=False)
        assert kwargs_http["secure"] is False

        clear_kwargs = svc.build_clear_cookie_kwargs(is_https=True)
        assert clear_kwargs["max_age"] == 0
        assert clear_kwargs["value"] == ""
        assert clear_kwargs["path"] == "/admin"

        # Expires right at exp
        wall.advance(28_799)
        assert svc.verify_session(minted.token).jti == minted.session.jti
        wall.advance(1)
        with pytest.raises(AdminSessionError, match="expired"):
            svc.verify_session(minted.token)

    def test_logout_revokes_jti_and_auto_prunes_after_exp(self) -> None:
        wall = _FakeWallClock()
        svc = AdminAuthService(
            secret_key=SECRET_KEY,
            admin_key=ADMIN_KEY,
            api_key=API_KEY,
            max_revoked_jtis=2,
            wall_clock=wall,
        )
        s1 = svc.mint_session(ttl_seconds=60)
        s2 = svc.mint_session(ttl_seconds=60)
        s3 = svc.mint_session(ttl_seconds=120)

        assert svc.logout(s1.token) is True
        assert svc.is_revoked(s1.session.jti) is True
        with pytest.raises(AdminSessionError, match="revoked"):
            svc.verify_session(s1.token)
        # Second logout returns False
        assert svc.logout(s1.token) is False

        # Bounded max_revoked_jtis=2 evicts oldest when 3rd added
        assert svc.logout(s2.token) is True
        assert svc.logout(s3.token) is True
        assert svc.revoked_count() == 2

        # Advancing past expiry auto-prunes expired entries
        wall.advance(65)
        assert svc.revoked_count() == 1
        wall.advance(60)
        assert svc.revoked_count() == 0

    def test_csrf_bound_strictly_to_jti(self) -> None:
        svc = AdminAuthService(secret_key=SECRET_KEY, admin_key=ADMIN_KEY, api_key=API_KEY)
        s1 = svc.mint_session()
        s2 = svc.mint_session()
        assert s1.session.jti != s2.session.jti
        assert s1.session.csrf_token != s2.session.csrf_token
        assert svc.verify_csrf_token(s1.session.csrf_token, s1.session.jti) is True
        assert svc.verify_csrf_token(s1.session.csrf_token, s2.session.jti) is False
        assert svc.verify_csrf_token("bad-token", s1.session.jti) is False
        assert svc.verify_csrf_token(None, s1.session.jti) is False
        assert svc.verify_csrf_token("", s1.session.jti) is False

    def test_verify_same_origin_amendment_11(self) -> None:
        # Exact matches including default port canonicalization & IPv6
        assert verify_same_origin(
            "https://panel.example.com", None, "same-origin", "https", "panel.example.com"
        )
        assert verify_same_origin(
            "https://panel.example.com:443", None, None, "https", "panel.example.com"
        )
        assert verify_same_origin(
            "http://127.0.0.1:8000", None, "same-origin", "http", "127.0.0.1:8000"
        )
        assert verify_same_origin("http://[::1]:8000", None, "same-origin", "http", "[::1]:8000")
        assert verify_same_origin(
            None,
            "https://panel.example.com/admin/files?path=a",
            "same-origin",
            "https",
            "panel.example.com",
        )

        # Reject Origin: null (even with matching Referer!)
        assert not verify_same_origin(
            "null", "https://panel.example.com/admin", "same-origin", "https", "panel.example.com"
        )
        assert not verify_same_origin("NULL", None, None, "https", "panel.example.com")
        assert not verify_same_origin(
            "", "https://panel.example.com/admin", "same-origin", "https", "panel.example.com"
        )

        # Reject scheme, host, or port mismatch
        assert not verify_same_origin(
            "http://panel.example.com", None, "same-origin", "https", "panel.example.com"
        )
        assert not verify_same_origin(
            "https://evil.example.com", None, "same-origin", "https", "panel.example.com"
        )
        assert not verify_same_origin(
            "http://127.0.0.1:8001", None, "same-origin", "http", "127.0.0.1:8000"
        )
        assert not verify_same_origin(
            "https://panel.example.com/admin", None, "same-origin", "https", "panel.example.com"
        )
        assert not verify_same_origin(
            "https://user@panel.example.com", None, "same-origin", "https", "panel.example.com"
        )

        # Reject Sec-Fetch-Site: cross-site and same-site
        assert not verify_same_origin(
            "https://panel.example.com", None, "cross-site", "https", "panel.example.com"
        )
        assert not verify_same_origin(
            "https://panel.example.com", None, "same-site", "https", "panel.example.com"
        )

        # Reject missing both Origin and Referer (fail-closed)
        assert not verify_same_origin(None, None, "same-origin", "https", "panel.example.com")
        assert not verify_same_origin(None, None, None, "https", "panel.example.com")

    def test_verify_content_type(self) -> None:
        assert verify_content_type("application/json") is True
        assert verify_content_type("application/json; charset=utf-8") is True
        assert verify_content_type("text/plain") is False
        assert verify_content_type("application/x-www-form-urlencoded") is False
        assert verify_content_type("multipart/form-data; boundary=x") is False
        assert verify_content_type(None) is False
        assert (
            verify_content_type(
                "application/octet-stream",
                allowed=frozenset({"application/octet-stream"}),
            )
            is True
        )

    def test_login_brute_force_5_per_60s_lockout(self) -> None:
        clk = _FakeClock(100.0)
        svc = AdminAuthService(
            secret_key=SECRET_KEY,
            admin_key=ADMIN_KEY,
            api_key=API_KEY,
            clock=clk,
        )
        for _ in range(5):
            with pytest.raises(AdminInvalidCredentialsError):
                svc.login("wrong-key-" + "x" * 24, client_ip="203.0.113.10")

        # 6th attempt within 60s fails with 429-style AdminRateLimitedError even with valid key
        with pytest.raises(AdminRateLimitedError) as exc_info:
            svc.login(ADMIN_KEY, client_ip="203.0.113.10")
        assert exc_info.value.retry_after >= 1

        # Distinct IP is unaffected
        minted = svc.login(ADMIN_KEY, client_ip="203.0.113.11")
        assert svc.verify_session(minted.token).jti == minted.session.jti

        # After 60s window expires, original IP can log in again
        clk.advance(60.1)
        minted2 = svc.login(ADMIN_KEY, client_ip="203.0.113.10")
        assert svc.verify_session(minted2.token).jti == minted2.session.jti


# ==============================================================================
# 2. AdminFileStore & parse_jar_metadata
# ==============================================================================


class TestAdminFileStoreSecurity:
    def test_traversal_and_protected_paths_denied(self, tmp_path: Path) -> None:
        store, world_dir, _ = _build_store(tmp_path)

        # Create sensitive files inside world_dir to ensure listing hides & reads deny them
        protected_files = [
            "cert.pem",
            "private.key",
            ".env",
            ".env.local",
            "meta/session.json",
            "blobs/aa/deadbeef",
            "server_tunnel/token.json",
            "cloudflared-tunnel/config.yaml",
            "cloudflared-tunnel/creds.json",
            "rathole-client.toml",
            "frp.toml",
            "frpc.ini",
            "forwarding.secret",
            "plugins/peerhost-standby/config.yml",
            "standby.secret",
            "config.yml",
        ]
        for rel in protected_files:
            p = world_dir / rel
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text("SECRET=1\n", encoding="utf-8")

        (world_dir / "notes.txt").write_text("hello\n", encoding="utf-8")

        listing = store.list_directory("")
        names = {e.path for e in listing.entries}
        assert "notes.txt" in names
        for hidden in (
            "cert.pem",
            "private.key",
            ".env",
            ".env.local",
            "meta",
            "blobs",
            "config.yml",
            "forwarding.secret",
            "standby.secret",
            "rathole-client.toml",
            "frp.toml",
            "frpc.ini",
        ):
            assert hidden not in names

        for rel in protected_files:
            with pytest.raises(AdminPolicyDeniedError):
                store.open_download_file(rel)
            with pytest.raises(AdminPolicyDeniedError):
                store.delete_path(rel)

        # Traversal attempts rejected
        for bad in ("../outside.txt", "sub/../../outside.txt", "/etc/passwd", "a\x00b.txt"):
            with pytest.raises(AdminPathError):
                store.open_download_file(bad)

    @pytest.mark.skipif(sys.platform == "win32", reason="POSIX symlinks, hardlinks, and FIFOs")
    def test_symlink_hardlink_and_fifo_rejected(self, tmp_path: Path) -> None:
        store, world_dir, _ = _build_store(tmp_path)
        outside = tmp_path / "outside.txt"
        outside.write_text("secret outside\n", encoding="utf-8")

        sym = world_dir / "escape.txt"
        sym.symlink_to(outside)
        with pytest.raises(AdminPathError):
            store.read_text_file("escape.txt")
        with pytest.raises(AdminPathError):
            store.write_text_file("escape.txt", "overwrite")
        with pytest.raises(AdminPathError):
            store.delete_path("escape.txt")

        # Hardlink (st_nlink == 2)
        hard = world_dir / "hardlink.txt"
        os.link(outside, hard)
        assert os.lstat(hard).st_nlink == 2
        with pytest.raises(AdminPathError):
            store.read_text_file("hardlink.txt")
        with pytest.raises(AdminPathError):
            store.write_text_file("hardlink.txt", "overwrite")
        with pytest.raises(AdminPathError):
            store.open_download_file("hardlink.txt")
        with pytest.raises(AdminPathError):
            store.delete_path("hardlink.txt")

        # FIFO (must fail immediately without blocking!)
        fifo = world_dir / "pipe.txt"
        os.mkfifo(fifo)
        with pytest.raises(AdminPathError):
            store.open_download_file("pipe.txt")
        with pytest.raises(AdminPathError):
            store.delete_path("pipe.txt")

        # Listing omits symlink, hardlink, and FIFO
        listing = store.list_directory("")
        assert listing.entries == ()

    def test_server_properties_rcon_password_rejected_on_edit_upload_and_rename(
        self, tmp_path: Path
    ) -> None:
        mutated: list[str] = []
        store, world_dir, _ = _build_store(tmp_path, mutated=mutated)

        # Allowed: empty rcon.password= and comments
        ok_props = (
            "# rcon.password=commented_out\n"
            "! rcon.password=also_commented\n"
            "enable-rcon=true\n"
            "rcon.password=\n"
            "motd=Hello PeerHost\n"
        )
        res = store.write_text_file("server.properties", ok_props)
        assert res.path == "server.properties"
        assert "server.properties" in mutated

        # Disallowed variants
        bad_variants = [
            "rcon.password=hunter2\n",
            "RCON.PASSWORD = secret\n",
            "rcon.password: secret\n",
            "rcon.password secret\n",
            "rcon\\.password=escaped\n",
            "\\u0072con.password=unicode\n",
            "rcon.password=\\\n  continued_secret\n",
        ]
        for body in bad_variants:
            with pytest.raises(AdminValidationError) as exc_info:
                store.write_text_file("server.properties", body)
            assert exc_info.value.status_code == 400

        # Chunked upload of server.properties with non-empty rcon.password= rejected!
        bad_bytes = b"motd=Test\nrcon.password=leaked\n"
        init = store.init_upload("server.properties", len(bad_bytes), chunk_size=1024)
        store.write_upload_chunk(init.upload_id, 0, bad_bytes)
        with pytest.raises(AdminValidationError) as exc_info:
            store.complete_upload(init.upload_id)
        assert exc_info.value.status_code == 400
        # Original file remains untouched
        assert (world_dir / "server.properties").read_text(encoding="utf-8") == ok_props

        # Rename smuggling foo.txt -> server.properties rejected!
        (world_dir / "server.properties").unlink()
        store.write_text_file("foo.txt", "rcon.password=sneaky\n")
        with pytest.raises(AdminValidationError):
            store.rename_path("foo.txt", "server.properties")
        assert not (world_dir / "server.properties").exists()

    def test_rename_and_move_enforce_policy_on_both_source_and_destination(
        self, tmp_path: Path
    ) -> None:
        store, world_dir, _ = _build_store(tmp_path)
        store.write_text_file("notes.txt", "hello")

        # Uploading .txt then renaming to .sh or root .jar is blocked!
        for forbidden_dst in (
            "evil.sh",
            "evil.exe",
            "evil.dll",
            "evil.so",
            "evil.bat",
            "evil.ps1",
            "evil.jar",
            "sub/evil.jar",
            ".env",
            "cert.pem",
        ):
            with pytest.raises(AdminPolicyDeniedError):
                store.rename_path("notes.txt", forbidden_dst)
            with pytest.raises(AdminPolicyDeniedError):
                store.move_path("notes.txt", forbidden_dst)

        # Pre-existing executable or credential cannot be renamed to .txt either!
        (world_dir / "existing.sh").write_text("#!/bin/sh\necho hi\n", encoding="utf-8")
        with pytest.raises(AdminPolicyDeniedError):
            store.rename_path("existing.sh", "harmless.txt")

        (world_dir / "secret.key").write_text("KEY", encoding="utf-8")
        with pytest.raises(AdminPolicyDeniedError):
            store.rename_path("secret.key", "harmless.txt")

        # Valid rename succeeds
        src, dst = store.rename_path("notes.txt", "docs/readme.txt")
        assert (src, dst) == ("notes.txt", "docs/readme.txt")
        assert (world_dir / "docs/readme.txt").read_text(encoding="utf-8") == "hello"

    def test_recursive_delete_rejects_root_and_protected_subtree_atomically(
        self, tmp_path: Path
    ) -> None:
        store, world_dir, _ = _build_store(tmp_path)

        for root_ref in ("", ".", "./", "/"):
            with pytest.raises(AdminPathError):
                store.delete_path(root_ref, recursive=True)

        # Subtree containing a protected file must NOT delete even safe siblings
        sub = world_dir / "bundle"
        (sub / "nested").mkdir(parents=True)
        safe = sub / "keep_me.txt"
        safe.write_text("safe", encoding="utf-8")
        cred = sub / "nested" / ".env"
        cred.write_text("SECRET=1", encoding="utf-8")

        with pytest.raises(AdminPolicyDeniedError):
            store.delete_path("bundle", recursive=True)
        assert safe.exists()
        assert cred.exists()

        # Non-empty dir without recursive=True returns 409 conflict
        cred.unlink()
        with pytest.raises(AdminConflictError):
            store.delete_path("bundle", recursive=False)
        assert safe.exists()

        # Clean subtree deletes bottom-up
        res = store.delete_path("bundle", recursive=True)
        assert res.deleted == "bundle"
        assert res.count == 3  # keep_me.txt + nested + bundle
        assert not sub.exists()

    @pytest.mark.skipif(sys.platform == "win32", reason="POSIX symlinks and hardlinks")
    def test_recursive_delete_rejects_symlink_and_hardlink_in_subtree(self, tmp_path: Path) -> None:
        store, world_dir, _ = _build_store(tmp_path)
        outside = tmp_path / "outside_dir"
        outside.mkdir()
        victim = outside / "precious.txt"
        victim.write_text("keep", encoding="utf-8")

        tree_sym = world_dir / "tree_sym"
        tree_sym.mkdir()
        (tree_sym / "link").symlink_to(outside)
        with pytest.raises(AdminPathError):
            store.delete_path("tree_sym", recursive=True)
        assert victim.exists()

        tree_hl = world_dir / "tree_hl"
        tree_hl.mkdir()
        os.link(victim, tree_hl / "hl.txt")
        with pytest.raises(AdminPathError):
            store.delete_path("tree_hl", recursive=True)
        assert victim.exists()

    def test_live_mca_conflict_409_vs_force_true(self, tmp_path: Path) -> None:
        store, world_dir, _ = _build_store(tmp_path, is_host_locked=True)
        region = world_dir / "world" / "region" / "r.0.0.mca"
        region.parent.mkdir(parents=True)
        region.write_bytes(b"\x00" * 16)

        with pytest.raises(LiveWorldConflictError) as exc_info:
            store.delete_path("world/region/r.0.0.mca")
        assert exc_info.value.status_code == 409

        with pytest.raises(LiveWorldConflictError):
            store.rename_path("world/region/r.0.0.mca", "world/region/r.0.1.mca")

        with pytest.raises(LiveWorldConflictError):
            store.init_upload("world/region/r.1.0.mca", 16, chunk_size=16)

        # Recursive delete on folder holding .mca is also blocked without force
        with pytest.raises(LiveWorldConflictError):
            store.delete_path("world/region", recursive=True)

        # With force=True, upload and delete succeed
        init = store.init_upload("world/region/r.1.0.mca", 4, chunk_size=4, force=True)
        store.write_upload_chunk(init.upload_id, 0, b"data")
        store.complete_upload(init.upload_id)
        assert (world_dir / "world/region/r.1.0.mca").read_bytes() == b"data"

        store.delete_path("world/region/r.0.0.mca", force=True)
        assert not region.exists()

    def test_inline_editor_yaml_billion_laughs_json_nan_toml_and_size_cap(
        self, tmp_path: Path
    ) -> None:
        store, _, _ = _build_store(tmp_path)

        # YAML billion-laughs alias bomb rejected
        yaml_bomb = (
            "a: &a [lol, lol, lol, lol, lol]\n"
            "b: &b [*a, *a, *a, *a, *a]\n"
            "c: &c [*b, *b, *b, *b, *b]\n"
        )
        with pytest.raises(AdminValidationError, match="anchor|alias"):
            store.write_text_file("plugins/test/config.yml", yaml_bomb)

        # Anchor alone also rejected
        with pytest.raises(AdminValidationError, match="anchor"):
            store.write_text_file("plugins/test/config.yaml", "x: &anchor 1\n")

        # Valid YAML passes and reads back
        store.write_text_file("plugins/test/config.yml", "enabled: true\nmax: 10\n")
        content = store.read_text_file("plugins/test/config.yml")
        assert content.format == "yaml"
        assert "enabled: true" in content.content

        # JSON NaN / Infinity / -Infinity rejected
        for bad_json in ('{"x": NaN}', '{"x": Infinity}', '{"x": -Infinity}'):
            with pytest.raises(AdminValidationError):
                store.write_text_file("settings.json", bad_json)

        # Malformed JSON captures line/column
        with pytest.raises(AdminValidationError) as exc_info:
            store.write_text_file("settings.json", '{\n  "a": \n}')
        assert exc_info.value.line is not None

        # Valid TOML vs invalid TOML
        store.write_text_file("config/mod.toml", "[general]\nenabled = true\n")
        with pytest.raises(AdminValidationError):
            store.write_text_file("config/mod.toml", "[general\nenabled = true\n")

        # Optimistic concurrency mtime check
        saved = store.write_text_file("note.txt", "v1")
        with pytest.raises(AdminConflictError):
            store.write_text_file("note.txt", "v2", expected_mtime_ns=saved.mtime_ns - 1)

        # > 2 MiB inline edit rejected (413)
        with pytest.raises(AdminPayloadTooLargeError):
            store.write_text_file("huge.txt", "a" * (MAX_INLINE_EDIT_BYTES + 1))

        # Non-allowlisted extension rejected
        with pytest.raises(AdminValidationError):
            store.write_text_file("data.bin", "abc")

    def test_chunked_uploads_validation_caps_and_ttl_cleanup(self, tmp_path: Path) -> None:
        clk = _FakeClock(5_000.0)
        mutated: list[str] = []
        store, world_dir, _ = _build_store(
            tmp_path,
            clock=clk,
            mutated=mutated,
            max_concurrent_uploads=2,
            max_pending_upload_bytes=100,
            upload_ttl_seconds=3600.0,
        )

        # upload_id regex rejects traversal, uppercase, short/long IDs
        for bad_id in ("../escape", "A" * 32, "0" * 31, "0" * 33, "g" * 32, ""):
            with pytest.raises(AdminPathError):
                store.write_upload_chunk(bad_id, 0, b"x")
            with pytest.raises(AdminPathError):
                store.complete_upload(bad_id)

        # Chunk size > 4 MiB rejected
        with pytest.raises(AdminPayloadTooLargeError):
            store.init_upload("a.dat", 10, chunk_size=MAX_CHUNK_BYTES + 1)

        # Cumulative pending byte cap enforced (max_pending_upload_bytes=100)
        u1 = store.init_upload("first.dat", 60, chunk_size=32)
        with pytest.raises(AdminQuotaExceededError):
            store.init_upload("too_big.dat", 41, chunk_size=32)

        # Concurrent session cap enforced (max_concurrent_uploads=2)
        u2 = store.init_upload("second.dat", 20, chunk_size=20)
        with pytest.raises(AdminTooManyUploadsError):
            store.init_upload("third.dat", 10, chunk_size=10)

        # Complete u1 in 2 chunks (32 + 28 = 60 bytes)
        payload = b"0123456789" * 6
        store.write_upload_chunk(u1.upload_id, 0, payload[:32])
        with pytest.raises(AdminValidationError, match="missing chunk"):
            store.complete_upload(u1.upload_id)
        store.write_upload_chunk(u1.upload_id, 1, payload[32:])
        done = store.complete_upload(u1.upload_id)
        assert done.path == "first.dat"
        assert done.size_bytes == 60
        assert (world_dir / "first.dat").read_bytes() == payload
        assert "first.dat" in mutated

        # TTL expiry cleans up stale u2
        clk.advance(3600.0)
        cleaned = store.cleanup_stale_uploads()
        assert cleaned == 1
        with pytest.raises(AdminFileNotFoundError):
            store.write_upload_chunk(u2.upload_id, 0, b"x" * 20)


class TestParseJarMetadata:
    def test_all_six_descriptors_and_priority_order(self, tmp_path: Path) -> None:
        # 1. paper-plugin.yml beats plugin.yml
        paper_jar = _make_jar(
            tmp_path / "paper.jar",
            [
                (
                    "paper-plugin.yml",
                    "name: PaperGuard\n"
                    "version: 2.1.0\n"
                    "main: com.example.PaperGuard\n"
                    "api-version: '1.21'\n"
                    'description: "Line1\\x07\\u001b[31mRed\\u001b[0m"\n'
                    "authors: [Alice, Bob]\n"
                    "website: https://example.com/paperguard\n"
                    "dependencies:\n"
                    "  server:\n"
                    "    Vault:\n"
                    "      required: true\n"
                    "  bootstrap:\n"
                    "    CoreLib:\n"
                    "      required: false\n",
                ),
                ("plugin.yml", "name: LegacyName\nversion: 1.0.0\nmain: com.example.Old\n"),
            ],
        )
        m_paper = parse_jar_metadata(paper_jar)
        assert m_paper.loader == "paper"
        assert m_paper.descriptor == "paper-plugin.yml"
        assert m_paper.name == "PaperGuard"
        assert m_paper.version == "2.1.0"
        assert m_paper.api_version == "1.21"
        assert m_paper.authors == ("Alice", "Bob")
        assert set(m_paper.dependencies) == {"Vault", "CoreLib"}
        assert m_paper.homepage == "https://example.com/paperguard"
        assert "\x1b" not in (m_paper.description or "")

        # 2. plugin.yml (Spigot/Bukkit)
        spigot_jar = _make_jar(
            tmp_path / "spigot.jar",
            [
                (
                    "plugin.yml",
                    "name: EssentialsMini\n"
                    "version: 1.5\n"
                    "main: dev.mini.Main\n"
                    "author: SoloDev\n"
                    "depend: [ProtocolLib]\n"
                    "softdepend: [PlaceholderAPI]\n",
                )
            ],
        )
        m_spigot = parse_jar_metadata(spigot_jar)
        assert m_spigot.loader == "spigot"
        assert m_spigot.name == "EssentialsMini"
        assert m_spigot.version == "1.5"
        assert m_spigot.authors == ("SoloDev",)
        assert m_spigot.dependencies == ("ProtocolLib", "PlaceholderAPI")

        # 3. fabric.mod.json + client_only warning + javascript: homepage stripped
        fabric_jar = _make_jar(
            tmp_path / "fabric.jar",
            [
                (
                    "fabric.mod.json",
                    json.dumps(
                        {
                            "schemaVersion": 1,
                            "id": "sodium_like",
                            "name": "SodiumLike",
                            "version": "0.6.0",
                            "description": "D" * 1500,
                            "authors": ["Jelly", {"name": "ContributorTwo"}],
                            "license": "LGPL-3.0",
                            "environment": "client",
                            "depends": {"fabricloader": ">=0.16", "minecraft": "1.21.x"},
                            "contact": {
                                "homepage": "javascript:alert(1)",
                                "sources": "https://github.com/example/sodium-like",
                            },
                        }
                    ),
                )
            ],
        )
        m_fabric = parse_jar_metadata(fabric_jar)
        assert m_fabric.loader == "fabric"
        assert m_fabric.id == "sodium_like"
        assert m_fabric.authors == ("Jelly", "ContributorTwo")
        assert m_fabric.is_client_only is True
        assert "client_only" in m_fabric.warnings
        assert m_fabric.homepage is None  # javascript: stripped!
        assert m_fabric.source_url == "https://github.com/example/sodium-like"
        assert m_fabric.description is not None and len(m_fabric.description) == 1000

        # 4. quilt.mod.json
        quilt_jar = _make_jar(
            tmp_path / "quilt.jar",
            [
                (
                    "quilt.mod.json",
                    json.dumps(
                        {
                            "schema_version": 1,
                            "quilt_loader": {
                                "id": "quilt_example",
                                "version": "3.2.1",
                                "metadata": {
                                    "name": "Quilt Example",
                                    "description": "A Quilt mod",
                                    "contributors": {"Ada": "Owner", "Grace": "Author"},
                                    "license": {"id": "MIT"},
                                    "contact": {
                                        "homepage": "http://quilt.example.org",
                                        "sources": "data:text/html,xss",
                                    },
                                },
                                "depends": [{"id": "quilt_loader"}, "minecraft"],
                            },
                            "minecraft": {"environment": "*"},
                        }
                    ),
                )
            ],
        )
        m_quilt = parse_jar_metadata(quilt_jar)
        assert m_quilt.loader == "quilt"
        assert m_quilt.id == "quilt_example"
        assert m_quilt.name == "Quilt Example"
        assert m_quilt.authors == ("Ada", "Grace")
        assert m_quilt.license == "MIT"
        assert m_quilt.dependencies == ("quilt_loader", "minecraft")
        assert m_quilt.homepage == "http://quilt.example.org"
        assert m_quilt.source_url is None  # data: stripped!
        assert m_quilt.is_client_only is False

        # 5. META-INF/neoforge.mods.toml + ${file.jarVersion} from MANIFEST.MF (incl. line wrap)
        neo_jar = _make_jar(
            tmp_path / "neoforge.jar",
            [
                (
                    "META-INF/MANIFEST.MF",
                    "Manifest-Version: 1.0\r\nImplementation-Version: 21.1.\r\n 42-neoforge\r\n",
                ),
                (
                    "META-INF/neoforge.mods.toml",
                    'modLoader = "javafml"\n'
                    'license = "Apache-2.0"\n'
                    "[[mods]]\n"
                    'modId = "neo_core"\n'
                    'displayName = "Neo Core"\n'
                    'version = "${file.jarVersion}"\n'
                    'authors = "DevA, DevB"\n'
                    'description = "NeoForge library"\n'
                    'displayURL = "https://neoforge.example.com"\n'
                    "[[dependencies.neo_core]]\n"
                    'modId = "neoforge"\n',
                ),
            ],
        )
        m_neo = parse_jar_metadata(neo_jar)
        assert m_neo.loader == "neoforge"
        assert m_neo.id == "neo_core"
        assert m_neo.version == "21.1.42-neoforge"
        assert m_neo.authors == ("DevA", "DevB")
        assert m_neo.dependencies == ("neoforge",)

        # 6. META-INF/mods.toml (Forge) + ${file.jarVersion}
        forge_jar = _make_jar(
            tmp_path / "forge.jar",
            [
                ("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\nImplementation-Version: 4.9.0\n"),
                (
                    "META-INF/mods.toml",
                    'license = "MIT"\n'
                    "[[mods]]\n"
                    'modId = "forge_magic"\n'
                    'displayName = "Forge Magic"\n'
                    'version = "${file.jarVersion}"\n'
                    "[[dependencies.forge_magic]]\n"
                    'modId = "forge"\n',
                ),
            ],
        )
        m_forge = parse_jar_metadata(forge_jar)
        assert m_forge.loader == "forge"
        assert m_forge.version == "4.9.0"
        assert m_forge.dependencies == ("forge",)

    def test_proxy_plugin_warnings(self, tmp_path: Path) -> None:
        bungee_jar = _make_jar(
            tmp_path / "dual.jar",
            [
                ("plugin.yml", "name: DualPlugin\nversion: 1.0\nmain: x.Main\n"),
                ("bungee.yml", "name: DualPlugin\nversion: 1.0\nmain: x.Bungee\n"),
            ],
        )
        meta = parse_jar_metadata(bungee_jar)
        assert meta.loader == "spigot"
        assert meta.is_proxy_plugin is True
        assert "proxy_plugin" in meta.warnings

        vel_jar = _make_jar(
            tmp_path / "vel.jar",
            [
                (
                    "velocity-plugin.json",
                    json.dumps({"id": "vel", "name": "VelProxy", "version": "1.2"}),
                )
            ],
        )
        vmeta = parse_jar_metadata(vel_jar)
        assert vmeta.loader == "velocity"
        assert vmeta.is_proxy_plugin is True
        assert "proxy_plugin" in vmeta.warnings

    def test_jar_security_magic_zip_bomb_duplicate_and_entry_cap(self, tmp_path: Path) -> None:
        # Missing PK\x03\x04 magic
        fake = tmp_path / "fake.jar"
        fake.write_bytes(b"NOT_A_ZIP_FILE")
        with pytest.raises(AdminValidationError, match="magic"):
            parse_jar_metadata(fake)

        # Descriptor zip-bomb (> 256 KiB decompressed)
        bomb_desc = _make_jar(
            tmp_path / "bomb_desc.jar",
            [("plugin.yml", b"name: Bomb\n" + b" " * (MAX_JAR_DESCRIPTOR_BYTES + 100))],
        )
        with pytest.raises(AdminValidationError, match="exceeds maximum allowed size"):
            parse_jar_metadata(bomb_desc)

        # MANIFEST.MF zip-bomb (> 256 KiB decompressed — amendment #11!)
        bomb_manifest = _make_jar(
            tmp_path / "bomb_manifest.jar",
            [
                (
                    "META-INF/MANIFEST.MF",
                    b"Manifest-Version: 1.0\n" + b"A" * (MAX_JAR_DESCRIPTOR_BYTES + 50),
                ),
                ("plugin.yml", "name: Innocent\nversion: 1.0\nmain: x.Main\n"),
            ],
        )
        with pytest.raises(AdminValidationError, match="MANIFEST.MF"):
            parse_jar_metadata(bomb_manifest)

        # Duplicate descriptor entries rejected (exact and case-folded!)
        dup_exact = _make_jar(
            tmp_path / "dup_exact.jar",
            [
                ("plugin.yml", "name: First\nversion: 1.0\nmain: x.A\n"),
                ("plugin.yml", "name: Second\nversion: 2.0\nmain: x.B\n"),
            ],
        )
        with pytest.raises(AdminValidationError, match="Duplicate descriptor"):
            parse_jar_metadata(dup_exact)

        dup_case = _make_jar(
            tmp_path / "dup_case.jar",
            [
                ("plugin.yml", "name: First\nversion: 1.0\nmain: x.A\n"),
                ("PLUGIN.YML", "name: Second\nversion: 2.0\nmain: x.B\n"),
            ],
        )
        with pytest.raises(AdminValidationError, match="Duplicate descriptor"):
            parse_jar_metadata(dup_case)

        # YAML alias bomb inside plugin.yml rejected
        yaml_bomb_jar = _make_jar(
            tmp_path / "yaml_bomb.jar",
            [("plugin.yml", "a: &a [x, x]\nb: [*a, *a]\n")],
        )
        with pytest.raises(AdminValidationError, match="Malformed plugin.yml"):
            parse_jar_metadata(yaml_bomb_jar)

        # Entry count > 20,000 rejected (amendment #16)
        many_jar = tmp_path / "many.jar"
        with zipfile.ZipFile(many_jar, "w", compression=zipfile.ZIP_STORED) as zf:
            for idx in range(MAX_JAR_ENTRIES + 1):
                zf.writestr(f"e/{idx}", b"")
        with pytest.raises(AdminValidationError, match="20000"):
            parse_jar_metadata(many_jar)


class TestAddonsAndPlayerLists:
    def test_addons_crud_and_toggle_collision_409(self, tmp_path: Path) -> None:
        mutated: list[str] = []
        store, world_dir, _ = _build_store(tmp_path, mutated=mutated)
        jar_bytes = _make_jar_bytes([("plugin.yml", "name: TestPlug\nversion: 1.0.0\nmain: t.M\n")])

        saved = store.save_addon("plugins", "testplug.jar", io.BytesIO(jar_bytes))
        assert saved.enabled is True
        assert saved.metadata.name == "TestPlug"
        assert saved.to_dict()["loader"] == "spigot"
        assert len(store.list_addons("plugins")) == 1

        # Reject non-.jar / path separators
        with pytest.raises(AdminValidationError):
            store.save_addon("plugins", "bad.jar.disabled", jar_bytes)
        with pytest.raises(AdminPathError):
            store.save_addon("plugins", "sub/nested.jar", jar_bytes)

        # Toggle to .disabled and back
        disabled = store.toggle_addon("plugins", "testplug.jar")
        assert disabled.filename == "testplug.jar.disabled"
        assert disabled.enabled is False

        # Collision on toggle raises 409!
        (world_dir / "plugins" / "testplug.jar").write_bytes(jar_bytes)
        with pytest.raises(AdminConflictError) as exc_info:
            store.toggle_addon("plugins", "testplug.jar.disabled")
        assert exc_info.value.status_code == 409

        # Delete works
        assert store.delete_addon("plugins", "testplug.jar.disabled") == "testplug.jar.disabled"
        assert store.delete_addon("plugins", "testplug.jar") == "testplug.jar"
        assert store.list_addons("plugins") == []

    def test_player_lists_crud_including_cidr_banned_ips(self, tmp_path: Path) -> None:
        store, _, _ = _build_store(tmp_path)

        # Whitelist (auto-derives offline UUID when omitted, validates explicit UUID)
        wl = store.add_player_list_entry("whitelist", {"name": "Steve"})
        assert len(wl) == 1 and wl[0]["name"] == "Steve"
        with pytest.raises(AdminValidationError):
            store.add_player_list_entry("whitelist", {"name": "bad name!"})
        with pytest.raises(AdminValidationError):
            store.add_player_list_entry("whitelist", {"name": "Alex", "uuid": "not-a-uuid"})
        wl = store.remove_player_list_entry("whitelist", "steve")  # case-insensitive
        assert wl == []

        # Ops (level 1..4)
        for bad_level in (0, 5, True, "4"):
            with pytest.raises(AdminValidationError):
                store.add_player_list_entry(
                    "ops", {"name": "AdminOne", "level": bad_level, "bypassesPlayerLimit": False}
                )
        ops = store.add_player_list_entry(
            "ops",
            {
                "name": "AdminOne",
                "uuid": "550e8400-e29b-41d4-a716-446655440000",
                "level": 4,
                "bypassesPlayerLimit": True,
            },
        )
        assert ops[0]["level"] == 4
        ops = store.remove_player_list_entry("ops", "550e8400-e29b-41d4-a716-446655440000")
        assert ops == []

        # Banned players
        bp = store.add_player_list_entry("banned-players", {"name": "Griefer", "reason": "TNT\x07"})
        assert bp[0]["reason"] == "TNT"
        assert store.remove_player_list_entry("banned-players", "Griefer") == []

        # Banned IPs incl. CIDR 10.0.0.0/8 (amendment #14!)
        ips = store.add_player_list_entry("banned-ips", {"ip": "10.1.2.3/8", "reason": "LAN ban"})
        assert ips[0]["ip"] == "10.0.0.0/8"
        ips = store.add_player_list_entry("banned-ips", {"ip": "2001:db8::1"})
        assert len(ips) == 2
        with pytest.raises(AdminValidationError):
            store.add_player_list_entry("banned-ips", {"ip": "999.999.1.1"})
        ips = store.remove_player_list_entry("banned-ips", "10.0.0.0/8")
        assert [row["ip"] for row in ips] == ["2001:db8::1"]
        with pytest.raises(AdminFileNotFoundError):
            store.remove_player_list_entry("banned-ips", "10.0.0.0/8")


# ==============================================================================
# 3. AuditLogStore
# ==============================================================================


class TestAuditLogStore:
    def test_lazy_open_append_only_permissions_pagination_ring_and_sse(
        self, tmp_path: Path
    ) -> None:
        published: list[tuple[str, dict[str, Any], str]] = []

        def _publish(
            event: str,
            data: Mapping[str, Any],
            *,
            channel: Literal["world", "admin"] = "world",
            priority_peer_id: str | None = None,
        ) -> int:
            published.append((event, dict(data), channel))
            return len(published)

        db_path = tmp_path / "meta" / "audit.db"
        store = AuditLogStore(db_path, max_rows=205, event_bus=_publish)

        # Lazy init: DB not created until first open/write
        assert not db_path.exists()

        # Verify strictly append-only public API (no delete/clear/truncate/purge/update methods)
        forbidden_methods = {
            "delete",
            "delete_entry",
            "clear",
            "purge",
            "truncate",
            "update",
            "remove",
        }
        public_attrs = {name for name in dir(store) if not name.startswith("_")}
        assert public_attrs.isdisjoint(forbidden_methods)

        with store:
            entry = store.record(
                actor="admin",
                action="auth.login",
                target="/admin/api/auth/login",
                client_ip="127.0.0.1",
                result="ok",
                detail=(
                    "login ok admin_key=supersecret Bearer tok_12345 "
                    "rcon.password=myrcon\x1b[31m " + "z" * 600
                ),
            )
            assert entry.id == 1
            assert "supersecret" not in entry.detail
            assert "tok_12345" not in entry.detail
            assert "myrcon" not in entry.detail
            assert "\x1b" not in entry.detail
            assert len(entry.detail) <= MAX_AUDIT_DETAIL_CHARS

            if os.name == "posix":
                mode = stat.S_IMODE(os.lstat(db_path).st_mode)
                assert mode == 0o600

            assert len(published) == 1
            ev_name, ev_data, ev_channel = published[0]
            assert ev_name == "audit_event"
            assert ev_channel == "admin"
            assert ev_data["action"] == "auth.login"
            assert ev_data["ip"] == "127.0.0.1"

            # Insert 210 more rows to test both ring cap (max_rows=205) and query limit cap (200)
            for idx in range(210):
                store.record(
                    actor="admin",
                    action="file.save" if idx % 2 == 0 else "addon.toggle",
                    target=f"file_{idx}.txt",
                    client_ip="127.0.0.1",
                    result="ok",
                )

            rows, total = store.query(limit=999, offset=0)
            assert total == 205
            assert len(rows) == MAX_AUDIT_QUERY_LIMIT
            # Newest-first ordering
            assert rows[0].id > rows[-1].id

            # Offset + action filter
            filtered, f_total = store.query(limit=10, offset=5, action="file.save")
            assert len(filtered) == 10
            assert all(r.action == "file.save" for r in filtered)
            assert f_total > 50
            assert store.list_actions() == ["addon.toggle", "file.save"]

            # Invalid result rejected
            with pytest.raises(ValueError, match="Invalid audit result"):
                store.record(actor="admin", action="x", result="invalid")  # type: ignore[arg-type]

            # SSE callback error never aborts audit write
            def _boom(*_args: Any, **_kwargs: Any) -> int:
                raise RuntimeError("sse down")

            noisy = AuditLogStore(db_path, max_rows=205, event_bus=_boom)
            with noisy:
                saved = noisy.record(actor="admin", action="test.resilient", result="denied")
                assert saved.result == "denied"


# ==============================================================================
# 4. TelemetryCollector
# ==============================================================================


class TestTelemetryCollector:
    def test_proc_fallback_and_zero_secret_or_cmdline_exposure(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        sentinel_secret = "PEERHOST_TOP_SECRET_ENV_VALUE_987654321"
        monkeypatch.setenv("PEERHOST_ADMIN_KEY", sentinel_secret)
        monkeypatch.setenv("PEERHOST_SECRET_KEY", sentinel_secret)

        # Synthetic /proc root for deterministic CPU delta, RAM, and RSS checks
        proc_root = tmp_path / "proc"
        (proc_root / "self").mkdir(parents=True)
        (proc_root / "stat").write_text("cpu  100 0 100 800 0 0 0 0 0 0\n", encoding="ascii")
        (proc_root / "meminfo").write_text(
            "MemTotal:        1048576 kB\nMemAvailable:     262144 kB\n",
            encoding="ascii",
        )
        (proc_root / "self" / "status").write_text(
            "Name:\tpython\nVmRSS:\t   65536 kB\n", encoding="ascii"
        )

        clk = _FakeClock(10.0)
        collector = TelemetryCollector(
            tmp_path / "nonexistent_storage_subdir",
            get_session_stats=lambda: {
                "is_locked": True,
                "host_id": "host-1",
                "host_epoch": 3,
                "token": "should-be-stripped",
                "admin_key": sentinel_secret,
            },
            get_snapshot_stats=lambda: {
                "head_rev": 7,
                "blob_count": 42,
                "blob_bytes": 1000,
                "orphan_blob_bytes": 50,
                "total_saved_bytes": 750,
                "total_raw_equivalent_bytes": 1000,
            },
            get_election_stats=lambda: [{"rank": 1, "host_id": "host-1", "score": 0.95}],
            get_proxy_stats=lambda: {"enabled": True, "online_players": 4},
            get_tunnel_stats=lambda: {"provider": "rathole", "secret_token": "strip-me"},
            get_world_stats=lambda: {"world_bytes": 4096, "world_files": 12},
            get_recent_events=lambda: [{"id": "1", "event": "snapshot_committed"}],
            start_monotonic=0.0,
            clock=clk,
            history_size=2,
            prefer_psutil=False,
            proc_root=proc_root,
        )

        first = collector.collect()
        assert first["backend"] == "proc"
        assert first["uptime_seconds"] == 10.0
        assert first["cpu_percent"] == 0.0  # first sample establishes baseline
        assert first["ram_total_bytes"] == 1048576 * 1024
        assert first["ram_used_bytes"] == (1048576 - 262144) * 1024
        assert first["ram_percent"] == 75.0
        assert first["process_rss_bytes"] == 65536 * 1024
        assert first["disk_total_bytes"] > 0
        assert first["latest_rev"] == 7
        assert first["delta_saved_ratio"] == 0.75
        assert first["online_players"] == 4
        assert first["proxy_enabled"] is True

        # Sensitive keys stripped and env/cmdline never present
        serialized = json.dumps(first)
        assert sentinel_secret not in serialized
        assert "should-be-stripped" not in serialized
        assert "strip-me" not in serialized
        assert "cmdline" not in first
        assert "environ" not in first

        # Second sample computes exact CPU delta: +300 busy, +100 idle => 75%
        (proc_root / "stat").write_text("cpu  300 0 200 900 0 0 0 0 0 0\n", encoding="ascii")
        clk.advance(5.0)
        second = collector.collect()
        assert second["cpu_percent"] == 75.0
        assert second["uptime_seconds"] == 15.0

        # History bounded to history_size=2
        collector.collect()
        assert len(collector.get_history()) == 2

    def test_psutil_backend_and_failing_callback_isolation(self, tmp_path: Path) -> None:
        def _broken() -> Mapping[str, Any]:
            raise RuntimeError("boom")

        collector = TelemetryCollector(
            tmp_path,
            get_session_stats=_broken,
            get_snapshot_stats=_broken,
            get_proxy_stats=_broken,
            prefer_psutil=True,
        )
        snap = collector.collect()
        assert snap["backend"] in ("psutil", "proc")
        assert 0.0 <= snap["cpu_percent"] <= 100.0
        assert snap["ram_total_bytes"] > 0
        assert snap["process_rss_bytes"] > 0
        assert snap["session"] == {}
        assert snap["latest_rev"] == 0

    def test_psutil_never_invokes_cmdline_or_environ(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import psutil

        def _forbid(*_args: Any, **_kwargs: Any) -> Any:
            raise AssertionError("TelemetryCollector must never read cmdline or environ")

        monkeypatch.setattr(psutil.Process, "cmdline", _forbid)
        monkeypatch.setattr(psutil.Process, "environ", _forbid)
        collector = TelemetryCollector(tmp_path, prefer_psutil=True)
        metrics = collector.collect_system()
        assert metrics.backend == "psutil"
        assert metrics.process_rss_bytes > 0


class TestAdditionalEdgeCases:
    def test_future_iat_rejected_with_custom_clock(self) -> None:
        wall = _FakeWallClock()
        svc = AdminAuthService(
            secret_key=SECRET_KEY,
            admin_key=ADMIN_KEY,
            api_key=API_KEY,
            wall_clock=wall,
        )
        future_token = svc.mint_session(now=wall.now + timedelta(seconds=120)).token
        with pytest.raises(AdminSessionError, match="not yet valid"):
            svc.verify_session(future_token)

    def test_mkdir_dir_move_guard_quota_and_abort_upload(self, tmp_path: Path) -> None:
        store, world_dir, _ = _build_store(tmp_path, max_world_bytes=64, max_world_files=3)
        assert store.mkdir("configs/sub") == "configs/sub"
        with pytest.raises(AdminConflictError):
            store.mkdir("configs/sub")

        # Cannot move directory inside itself
        with pytest.raises(AdminConflictError, match="inside itself"):
            store.move_path("configs", "configs/nested_copy")

        # Directory containing executable cannot be moved
        (world_dir / "configs" / "bad.sh").write_text("#!/bin/sh\n", encoding="utf-8")
        with pytest.raises(AdminPolicyDeniedError):
            store.move_path("configs", "configs_renamed")
        (world_dir / "configs" / "bad.sh").unlink()

        # World byte quota enforced
        with pytest.raises(AdminQuotaExceededError):
            store.write_text_file("big.txt", "x" * 65)

        # Abort chunked upload releases reservation
        init = store.init_upload("small.txt", 10, chunk_size=10)
        assert store.abort_upload(init.upload_id) is True
        assert store.abort_upload(init.upload_id) is False

        # Chunked upload with optional blake3 checksum check
        from peerhost.shared.files import blake3_bytes

        data = b"verified-payload"
        u_ok = store.init_upload("verified.dat", len(data), chunk_size=8)
        store.write_upload_chunk(u_ok.upload_id, 0, data[:8])
        store.write_upload_chunk(u_ok.upload_id, 1, data[8:])
        with pytest.raises(AdminValidationError, match="checksum mismatch"):
            store.complete_upload(u_ok.upload_id, blake3_hex="0" * 64)
        res = store.complete_upload(u_ok.upload_id, blake3_hex=blake3_bytes(data))
        assert res.size_bytes == len(data)

    def test_manifest_high_ratio_zip_bomb_and_duplicate_dot_slash_descriptor(
        self, tmp_path: Path
    ) -> None:
        # 2 MiB of zeros compresses to ~2 KiB on disk; must fail hard 256 KiB cap
        bomb = _make_jar(
            tmp_path / "ratio_bomb.jar",
            [("META-INF/MANIFEST.MF", b"0" * (2 * 1024 * 1024))],
            compress=True,
        )
        assert bomb.stat().st_size < 10_000
        with pytest.raises(AdminValidationError, match="MANIFEST.MF"):
            parse_jar_metadata(bomb)

        dup_dot_slash = _make_jar(
            tmp_path / "dup_dot.jar",
            [
                ("plugin.yml", "name: A\nversion: 1\nmain: a.A\n"),
                ("./plugin.yml", "name: B\nversion: 2\nmain: b.B\n"),
            ],
        )
        with pytest.raises(AdminValidationError, match="Duplicate descriptor"):
            parse_jar_metadata(dup_dot_slash)

    def test_audit_log_accepts_event_bus_object_with_publish_method(self, tmp_path: Path) -> None:
        seen: list[tuple[str, dict[str, Any], str]] = []

        class _FakeBus:
            def publish(
                self,
                event: str,
                data: Mapping[str, Any],
                *,
                channel: Literal["world", "admin"] = "world",
                priority_peer_id: str | None = None,
            ) -> int:
                seen.append((event, dict(data), channel))
                return 1

        with AuditLogStore(tmp_path / "audit.db", event_bus=_FakeBus()) as store:
            entry = store.record(actor="admin", action="settings.patch", target="mirror_sync")
            assert entry.id == 1
        assert len(seen) == 1
        assert seen[0][0] == "audit_event"
        assert seen[0][2] == "admin"


class TestWave7AdminElectionProxyHardening:
    def test_server_properties_rcon_password_formfeed_and_unicode_whitespace_bypasses(
        self,
    ) -> None:
        from peerhost.server.admin_files import validate_server_properties_no_rcon_password

        bypasses = [
            "rcon.password=\fsecret\n",
            "rcon.password\fsecret\n",
            "rcon.\\\n\fpassword=secret\n",
            "rcon.\\\r\n\fpassword=secret\r\n",
            "rcon.password=\u00a0\n",
            "rcon.password=\x0bsecret\n",
            "rcon.password=\x0b\n",
            "rcon.password=\x85secret\n",
            "rcon.password=\u2028secret\n",
            "rcon.password=\u2029secret\n",
            "rcon.password:\f\tsecret\r",
        ]
        for payload in bypasses:
            with pytest.raises(AdminValidationError) as exc_info:
                validate_server_properties_no_rcon_password(payload)
            assert exc_info.value.code == "RCON_PASSWORD_DISALLOWED", payload

        # Empty values with ASCII Java Properties whitespace and comments with \f remain allowed.
        allowed = [
            "rcon.password=\n",
            "rcon.password=   \t\f  \n",
            "rcon.password:\t\f\r\n",
            "# comment\frcon.password=secret\n",
            "! comment\u2028rcon.password=secret\n",
        ]
        for payload in allowed:
            validate_server_properties_no_rcon_password(payload)

    def test_deeply_nested_yaml_json_toml_recursion_error_becomes_validation_error(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import tomllib

        from peerhost.server.admin_files import validate_text_syntax

        deep_yaml = "[" * 1500 + "]" * 1500
        with pytest.raises(AdminValidationError):
            validate_text_syntax("config.yml", deep_yaml)

        orig_json_loads = json.loads

        def _boom_json(*_args: Any, **_kwargs: Any) -> Any:
            raise RecursionError("max json nesting exceeded")

        monkeypatch.setattr(json, "loads", _boom_json)
        with pytest.raises(AdminValidationError, match="nesting depth"):
            validate_text_syntax("config.json", "[]")
        json_jar = _make_jar(
            tmp_path / "deep_json.jar",
            [("fabric.mod.json", '{"id":"x"}')],
        )
        with pytest.raises(AdminValidationError, match="nesting depth"):
            parse_jar_metadata(json_jar)
        monkeypatch.setattr(json, "loads", orig_json_loads)

        deep_toml = "a = " + "[" * 1500 + "]" * 1500
        with pytest.raises(AdminValidationError):
            validate_text_syntax("config.toml", deep_toml)

        # Also verify explicit RecursionError inside tomllib.loads is converted cleanly.
        orig_loads = tomllib.loads

        def _boom_toml(_text: str) -> dict[str, Any]:
            raise RecursionError("max nesting exceeded")

        monkeypatch.setattr(tomllib, "loads", _boom_toml)
        with pytest.raises(AdminValidationError, match="nesting depth"):
            validate_text_syntax("config.toml", "a = 1\n")

        toml_jar = _make_jar(
            tmp_path / "deep_toml.jar",
            [("META-INF/mods.toml", "modLoader='javafml'\n")],
        )
        with pytest.raises(AdminValidationError, match="Malformed META-INF/mods.toml"):
            parse_jar_metadata(toml_jar)
        monkeypatch.setattr(tomllib, "loads", orig_loads)

        # Deeply nested YAML inside a JAR plugin.yml converts to AdminValidationError
        # and list_addons degrades to invalid_jar warning instead of crashing.
        store, world_dir, _ = _build_store(tmp_path)
        plugins_dir = world_dir / "plugins"
        plugins_dir.mkdir(parents=True, exist_ok=True)
        bomb_jar = _make_jar(
            plugins_dir / "yaml_bomb.jar.disabled",
            [("plugin.yml", deep_yaml)],
        )
        with pytest.raises(AdminValidationError, match="nesting depth"):
            parse_jar_metadata(bomb_jar)

        addons = store.list_addons("plugins")
        assert len(addons) == 1
        assert addons[0].enabled is False
        assert "invalid_jar" in addons[0].metadata.warnings

    def test_jar_disabled_validated_on_upload_rename_and_toggle(self, tmp_path: Path) -> None:
        store, world_dir, _ = _build_store(tmp_path)
        (world_dir / "plugins").mkdir(parents=True, exist_ok=True)

        # Chunked upload of non-ZIP .jar.disabled rejected.
        bad_bytes = b"not-a-valid-zip-jar"
        up = store.init_upload("plugins/evil.jar.disabled", len(bad_bytes), chunk_size=64)
        store.write_upload_chunk(up.upload_id, 0, bad_bytes)
        with pytest.raises(AdminValidationError, match="ZIP magic"):
            store.complete_upload(up.upload_id)
        assert not (world_dir / "plugins" / "evil.jar.disabled").exists()

        # Chunked upload of JAR with deeply nested YAML descriptor to .jar.disabled rejected.
        bomb_bytes = _make_jar_bytes([("plugin.yml", "[" * 1500 + "]" * 1500)])
        up2 = store.init_upload("plugins/bomb.jar.disabled", len(bomb_bytes), chunk_size=1024 * 64)
        store.write_upload_chunk(up2.upload_id, 0, bomb_bytes)
        with pytest.raises(AdminValidationError):
            store.complete_upload(up2.upload_id)

        # Renaming a non-JAR text file to plugins/*.jar.disabled rejected.
        (world_dir / "plugins" / "notes.txt").write_text("plain text", encoding="utf-8")
        with pytest.raises(AdminValidationError, match="ZIP magic"):
            store.rename_path("plugins/notes.txt", "plugins/notes.jar.disabled")
        assert not (world_dir / "plugins" / "notes.jar.disabled").exists()

        # Pre-existing corrupt .jar.disabled on disk cannot be enabled via toggle_addon.
        smuggled = world_dir / "plugins" / "smuggled.jar.disabled"
        smuggled.write_bytes(b"corrupt-payload")
        with pytest.raises(AdminValidationError, match="ZIP magic"):
            store.toggle_addon("plugins", "smuggled.jar.disabled", enabled=True)
        assert smuggled.exists()
        assert not (world_dir / "plugins" / "smuggled.jar").exists()

        # Valid .jar.disabled enables cleanly via toggle_addon.
        _make_jar(
            world_dir / "plugins" / "good.jar.disabled",
            [("plugin.yml", "name: GoodPlugin\nversion: 1.0.0\nmain: com.example.Good\n")],
        )
        toggled = store.toggle_addon("plugins", "good.jar.disabled", enabled=True)
        assert toggled.enabled is True
        assert toggled.filename == "good.jar"
        assert toggled.metadata.name == "GoodPlugin"
        assert (world_dir / "plugins" / "good.jar").is_file()

    def test_init_upload_rejects_excessive_expected_chunks(self, tmp_path: Path) -> None:
        from peerhost.server.admin_files import MAX_UPLOAD_CHUNKS

        store, _, _ = _build_store(tmp_path)
        assert MAX_UPLOAD_CHUNKS == 4096
        with pytest.raises(AdminValidationError, match="4096"):
            store.init_upload("tiny_chunks.bin", MAX_UPLOAD_CHUNKS + 1, chunk_size=1)

        ok = store.init_upload("exact_chunks.bin", MAX_UPLOAD_CHUNKS, chunk_size=1)
        assert ok.expected_chunks == MAX_UPLOAD_CHUNKS
        assert store.abort_upload(ok.upload_id) is True

    def test_election_score_candidate_handles_huge_int_without_overflow(self) -> None:
        from peerhost.server.election import score_candidate

        saturated = score_candidate(
            snapshot_rev=10,
            head_rev=10,
            rtt_ms=20.0,
            upload_mbps=50.0,
            free_ram_mb=2048 + 6144,
            stability=1.0,
        )
        huge = score_candidate(
            snapshot_rev=10,
            head_rev=10,
            rtt_ms=20.0,
            upload_mbps=50.0,
            free_ram_mb=10**309,
            stability=1.0,
        )
        assert huge == saturated

        lagged = score_candidate(
            snapshot_rev=0,
            head_rev=10**309,
            rtt_ms=0.0,
            upload_mbps=100.0,
            free_ram_mb=10**309,
            stability=1.0,
        )
        assert 0.0 <= lagged <= 1.0

        with pytest.raises(ValueError, match="finite non-negative"):
            score_candidate(
                snapshot_rev=1,
                head_rev=1,
                rtt_ms=10**309,
                upload_mbps=10.0,
                free_ram_mb=4096,
                stability=1.0,
            )

    async def test_proxy_loopback_trust_env_identity_header_and_long_slot_name(self) -> None:
        import httpx

        from peerhost.server.proxy import GateConnectRpcAdapter, format_slot_name

        captured_headers: dict[str, str] = {}

        def _handler(request: httpx.Request) -> httpx.Response:
            captured_headers.update(
                {k.lower(): v for k, v in request.headers.items()}
            )
            return httpx.Response(200, json={})

        loopback = GateConnectRpcAdapter(
            "http://127.0.0.1:8080",
            transport=httpx.MockTransport(_handler),
        )
        try:
            assert loopback._client._trust_env is False
            await loopback.register_server("host-a-e1", "127.0.0.1:25600")
            assert captured_headers.get("accept-encoding") == "identity"
        finally:
            await loopback.close()

        remote = GateConnectRpcAdapter(
            "https://gate.example.com:8080",
            allow_remote_gate_api=True,
            transport=httpx.MockTransport(_handler),
        )
        try:
            assert remote._client._trust_env is True
        finally:
            await remote.close()

        # Long host_ids (122-128 chars) and huge epochs stay <= 128 chars and collision-free.
        slot_a = format_slot_name("a" * 127 + "1", 1)
        slot_b = format_slot_name("a" * 127 + "2", 1)
        slot_122 = format_slot_name("n" * 122, 99999)
        slot_huge_epoch = format_slot_name("node1", 10**130)
        for s in (slot_a, slot_b, slot_122, slot_huge_epoch):
            assert 1 <= len(s) <= 128
            assert s.startswith("host-")
        assert slot_a != slot_b
        assert slot_a == format_slot_name("a" * 127 + "1", 1)

