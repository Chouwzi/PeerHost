"""Interface-level unit tests for ``peerhost.shared.{paths,files,policy,protocol,process}``."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import os
import stat
import subprocess
import sys
import zipfile
from pathlib import Path
from typing import Any

import psutil
import pytest
from pydantic import ValidationError

from peerhost.shared import (
    DEFAULT_DISTRIBUTION_POLICY,
    DEFAULT_SYNC_POLICY,
    DistributionPolicy,
    PathTraversalError,
    ProcessTracker,
    SessionCreate,
    StatCache,
    SyncPolicy,
    TrackedProcess,
    WorldSyncConfigResponse,
    async_read_json,
    async_sha256_file,
    async_write_json,
    atomic_write_bytes,
    atomic_write_json,
    default_repo_root,
    drain_stream,
    encode_url_path,
    executable_name,
    normalize_rel_path,
    read_json,
    resolve_within,
    safe_extract_zip,
    sha256_bytes,
    sha256_file,
    validate_java_version,
    validate_safe_identifier,
    verify_sha256,
)
from peerhost.shared.policy import DEFAULT_HOST_CREDENTIAL_PATTERNS, DEFAULT_USER_SAFE_PATTERNS

# ---------------------------------------------------------------------------
# peerhost.shared.paths
# ---------------------------------------------------------------------------


class TestPaths:
    @pytest.mark.parametrize(
        ("raw", "expected"),
        [
            ("level.dat", "level.dat"),
            ("region/r.0.0.mca", "region/r.0.0.mca"),
            (r"sub\nested\file.bin", "sub/nested/file.bin"),
            ("a/./b//c.txt", "a/b/c.txt"),
            ("world..dat", "world..dat"),
            ("dir..v1/save..2.dat", "dir..v1/save..2.dat"),
            (".hidden", ".hidden"),
            ("plugins/my..plugin/config.yaml", "plugins/my..plugin/config.yaml"),
        ],
    )
    def test_normalize_rel_path_accepts_valid_paths(self, raw: str, expected: str) -> None:
        assert normalize_rel_path(raw) == expected

    @pytest.mark.parametrize(
        "bad_path",
        [
            "",
            "   ",
            ".",
            "./",
            "./.",
            ".\\",
            "..",
            "../secret.txt",
            "a/../b.txt",
            "a/b/..",
            r"..\secret.txt",
            r"a\..\b.txt",
            "/etc/passwd",
            "//server/share/file",
            r"\windows\system32\cmd.exe",
            r"\\server\share\file",
            r"C:\x",
            "C:/x",
            "c:relative.txt",
            r"Z:\dir\file.dat",
            "world\x00.dat",
            "\x00",
        ],
    )
    def test_normalize_rel_path_rejects_traversal_and_malformed(self, bad_path: str) -> None:
        with pytest.raises(PathTraversalError):
            normalize_rel_path(bad_path)

    @pytest.mark.parametrize("non_str", [None, 123, b"level.dat", Path("level.dat")])
    def test_normalize_rel_path_rejects_non_string(self, non_str: Any) -> None:
        with pytest.raises(PathTraversalError):
            normalize_rel_path(non_str)

    def test_resolve_within_accepts_regular_and_double_dot_filename(self, tmp_path: Path) -> None:
        base = tmp_path / "world"
        base.mkdir()
        target = resolve_within(base, "world..dat")
        assert target == (base.resolve() / "world..dat")

        nested = resolve_within(base, r"region\r.0.0.mca")
        assert nested == (base.resolve() / "region" / "r.0.0.mca")

    def test_resolve_within_blocks_sibling_prefix_bypass(self, tmp_path: Path) -> None:
        client_dir = tmp_path / "client"
        sibling_dir = tmp_path / "client_launcher"
        client_dir.mkdir()
        sibling_dir.mkdir()
        sibling_secret = sibling_dir / "secret.py"
        sibling_secret.write_text("SECRET", encoding="utf-8")

        with pytest.raises(PathTraversalError):
            resolve_within(client_dir, "../client_launcher/secret.py")

        # Symlink directly into sibling sharing string prefix `.../client` vs `.../client_launcher`
        prefix_link = client_dir / "sneaky.py"
        prefix_link.symlink_to(sibling_secret)
        with pytest.raises(PathTraversalError):
            resolve_within(client_dir, "sneaky.py")

    def test_resolve_within_blocks_escaping_dangling_and_loop_symlinks(
        self, tmp_path: Path
    ) -> None:
        base = tmp_path / "base"
        outside = tmp_path / "outside"
        base.mkdir()
        outside.mkdir()

        outside_file = outside / "secret.txt"
        outside_file.write_text("top-secret", encoding="utf-8")

        # Escaping file symlink
        (base / "escape_file.txt").symlink_to(outside_file)
        with pytest.raises(PathTraversalError):
            resolve_within(base, "escape_file.txt")

        # Escaping directory symlink
        (base / "escape_dir").symlink_to(outside)
        with pytest.raises(PathTraversalError):
            resolve_within(base, "escape_dir/secret.txt")

        # Dangling symlink pointing outside base
        (base / "dangling_out.txt").symlink_to(outside / "does_not_exist.txt")
        with pytest.raises(PathTraversalError):
            resolve_within(base, "dangling_out.txt")

        # Symlink loop (a -> b -> a)
        (base / "loop_a").symlink_to(base / "loop_b")
        (base / "loop_b").symlink_to(base / "loop_a")
        with pytest.raises(PathTraversalError):
            resolve_within(base, "loop_a")

        # Symlink resolving to base itself
        (base / "self_link").symlink_to(base)
        with pytest.raises(PathTraversalError):
            resolve_within(base, "self_link")

    def test_executable_name_platform_handling(self, monkeypatch: pytest.MonkeyPatch) -> None:
        monkeypatch.setattr(sys, "platform", "linux")
        assert executable_name("cloudflared") == "cloudflared"
        assert executable_name("java.exe") == "java.exe"

        monkeypatch.setattr(sys, "platform", "win32")
        assert executable_name("cloudflared") == "cloudflared.exe"
        assert executable_name("cloudflared.exe") == "cloudflared.exe"
        assert executable_name("JAVA.EXE") == "JAVA.EXE"

        with pytest.raises(ValueError):
            executable_name("")

    def test_default_repo_root_ignores_cwd(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        monkeypatch.chdir(tmp_path)
        root = default_repo_root()
        assert (root / "pyproject.toml").is_file()

    @pytest.mark.parametrize(
        "valid_id",
        ["host-1", "PeerHost_API.01", "play.example.com", "a", "A" * 128],
    )
    def test_validate_safe_identifier_accepts_valid(self, valid_id: str) -> None:
        assert validate_safe_identifier(valid_id) == valid_id

    @pytest.mark.parametrize(
        "bad_id",
        [
            "",
            "-flag",
            "--config=evil",
            ".",
            "..",
            "line1\nline2",
            "line1\rline2",
            "null\x00byte",
            "has space",
            "semi;colon",
            "slash/sep",
            "A" * 129,
            None,
            42,
        ],
    )
    def test_validate_safe_identifier_rejects_invalid(self, bad_id: Any) -> None:
        with pytest.raises(ValueError):
            validate_safe_identifier(bad_id, name="host_id")

    @pytest.mark.parametrize(
        ("raw", "expected"),
        [("17", "17"), ("21", "21"), (17, "17"), (21, "21"), (" 21 ", "21")],
    )
    def test_validate_java_version_accepts_allowlisted(
        self, raw: str | int, expected: str
    ) -> None:
        assert validate_java_version(raw) == expected

    @pytest.mark.parametrize(
        "bad_version",
        [True, False, "17/../evil", "8", 8, "11", "21.0.2", "", "  ", None, 21.0, "-17"],
    )
    def test_validate_java_version_rejects_invalid(self, bad_version: Any) -> None:
        with pytest.raises(ValueError):
            validate_java_version(bad_version)

    def test_validate_java_version_respects_custom_allowlist(self) -> None:
        assert validate_java_version("25", allowed=frozenset({"21", "25"})) == "25"
        with pytest.raises(ValueError):
            validate_java_version("17", allowed=frozenset({"21", "25"}))


# ---------------------------------------------------------------------------
# peerhost.shared.files
# ---------------------------------------------------------------------------


class TestFiles:
    async def test_sha256_helpers_stream_accurately(self, tmp_path: Path) -> None:
        payload = b"peerhost-block-" * 2048  # ~30 KiB, spans multiple 1 KiB chunks
        file_path = tmp_path / "chunk.mca"
        file_path.write_bytes(payload)
        expected = hashlib.sha256(payload).hexdigest()

        assert sha256_bytes(payload) == expected
        assert sha256_file(file_path, chunk_size=1024) == expected
        assert await async_sha256_file(file_path, chunk_size=1024) == expected

        empty_path = tmp_path / "empty.bin"
        empty_path.write_bytes(b"")
        assert sha256_file(empty_path) == hashlib.sha256(b"").hexdigest()

        with pytest.raises(ValueError):
            sha256_file(file_path, chunk_size=0)

    def test_verify_sha256_validation_and_constant_time(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        digest = sha256_bytes(b"verify-me")
        other = sha256_bytes(b"different")

        assert verify_sha256(digest, digest) is True
        assert verify_sha256(digest, other) is False

        # Reject wrong lengths, non-hex characters, whitespace, prefixes, and non-strings.
        for invalid in (
            "",
            digest[:-1],
            digest + "0",
            "g" * 64,
            f" {digest}",
            f"{digest}\n",
            f"0x{digest}",
            None,
            digest.encode("ascii"),
            12345,
        ):
            assert verify_sha256(invalid, digest) is False  # type: ignore[arg-type]
            assert verify_sha256(digest, invalid) is False  # type: ignore[arg-type]

        # Current implementation normalizes both digests via .lower() before matching.
        assert verify_sha256(digest.upper(), digest) is True

        # Confirm constant-time comparison primitive is invoked.
        called = False
        real_compare = hmac.compare_digest

        def spy_compare(a: str, b: str) -> bool:
            nonlocal called
            called = True
            return real_compare(a, b)

        monkeypatch.setattr(hmac, "compare_digest", spy_compare)
        assert verify_sha256(digest, digest) is True
        assert called is True

    async def test_stat_cache_hit_miss_invalidate_and_prune(self, tmp_path: Path) -> None:
        cache = StatCache()
        file_a = tmp_path / "sub" / "a.dat"
        file_b = tmp_path / "b.dat"
        file_a.parent.mkdir()
        file_a.write_bytes(b"aaaa")
        file_b.write_bytes(b"bbbb")

        digest_a1 = cache.get_or_hash(file_a, r"sub\a.dat")
        assert digest_a1 == sha256_bytes(b"aaaa")
        assert len(cache) == 1

        st = file_a.stat()
        # Hit using normalized POSIX key despite backslash on insert.
        assert cache.get("sub/a.dat", st.st_mtime_ns, st.st_size) == digest_a1
        # Miss on mtime or size change.
        assert cache.get("sub/a.dat", st.st_mtime_ns + 1, st.st_size) is None
        assert cache.get("sub/a.dat", st.st_mtime_ns, st.st_size + 1) is None

        # Same size, updated mtime_ns -> recomputes digest.
        file_a.write_bytes(b"zzzz")
        os.utime(file_a, ns=(st.st_atime_ns, st.st_mtime_ns + 1_000_000))
        digest_a2 = cache.get_or_hash(file_a, "sub/a.dat")
        assert digest_a2 == sha256_bytes(b"zzzz")

        # Async lookup populates second entry.
        digest_b = await cache.async_get_or_hash(file_b, "b.dat")
        assert digest_b == sha256_bytes(b"bbbb")
        assert len(cache) == 2

        # Prune drops entries absent from valid_rel_paths.
        removed = cache.prune(["sub/a.dat"])
        assert removed == 1
        assert len(cache) == 1

        # Invalidate removes remaining entry; separate instance is isolated.
        other_cache = StatCache()
        assert len(other_cache) == 0
        cache.invalidate("sub/a.dat")
        assert len(cache) == 0

    async def test_atomic_write_permissions_and_cleanup_on_failure(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        target = tmp_path / "nested" / "secret.json"
        atomic_write_json(target, {"k": "v", "utf8": "xin chào"}, mode=0o600)

        assert target.is_file()
        assert stat.S_IMODE(target.stat().st_mode) == 0o600
        assert read_json(target) == {"k": "v", "utf8": "xin chào"}
        assert [p for p in target.parent.iterdir() if p.suffix == ".tmp"] == []

        # Async write/read round-trip preserves mode and payload.
        async_target = tmp_path / "nested" / "async.json"
        await async_write_json(async_target, {"ok": True}, mode=0o600)
        assert stat.S_IMODE(async_target.stat().st_mode) == 0o600
        assert await async_read_json(async_target) == {"ok": True}

        # Failure during os.replace keeps original bytes intact and deletes temp file.
        raw_target = tmp_path / "nested" / "data.bin"
        atomic_write_bytes(raw_target, b"original", mode=0o600)

        def fail_replace(src: str | os.PathLike[str], dst: str | os.PathLike[str]) -> None:
            raise OSError("simulated replace failure")

        monkeypatch.setattr(os, "replace", fail_replace)
        with pytest.raises(OSError, match="simulated replace failure"):
            atomic_write_bytes(raw_target, b"replacement", mode=0o600)

        assert raw_target.read_bytes() == b"original"
        assert [p for p in raw_target.parent.iterdir() if p.suffix == ".tmp"] == []

    def test_read_json_missing_returns_default_and_corrupt_raises(self, tmp_path: Path) -> None:
        missing = tmp_path / "absent.json"
        sentinel = {"default": True}
        assert read_json(missing) is None
        assert read_json(missing, default=sentinel) is sentinel

        corrupt = tmp_path / "corrupt.json"
        corrupt.write_text("{not valid json", encoding="utf-8")
        with pytest.raises(json.JSONDecodeError):
            read_json(corrupt)

    def test_safe_extract_zip_valid_and_exec_bit(self, tmp_path: Path) -> None:
        archive_path = tmp_path / "valid.zip"
        dest_dir = tmp_path / "out"

        with zipfile.ZipFile(archive_path, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("./", b"")
            zf.writestr("bin/", b"")
            zf.writestr("sub/hello.txt", b"hello world")
            exe_info = zipfile.ZipInfo("bin/tool")
            exe_info.external_attr = (stat.S_IFREG | 0o755) << 16
            zf.writestr(exe_info, b"#!/bin/sh\necho ok\n")

        extracted = safe_extract_zip(archive_path, dest_dir)
        assert len(extracted) == 2
        assert (dest_dir / "sub" / "hello.txt").read_bytes() == b"hello world"
        tool_mode = stat.S_IMODE((dest_dir / "bin" / "tool").stat().st_mode)
        assert tool_mode & stat.S_IXUSR

    @pytest.mark.parametrize("member_name", ["../evil.txt", "sub/../../evil.txt", "/etc/evil.txt"])
    def test_safe_extract_zip_blocks_zip_slip(self, tmp_path: Path, member_name: str) -> None:
        archive_path = tmp_path / "slip.zip"
        dest_dir = tmp_path / "dest"
        with zipfile.ZipFile(archive_path, "w") as zf:
            zf.writestr(member_name, b"pwned")

        with pytest.raises(PathTraversalError):
            safe_extract_zip(archive_path, dest_dir)

        assert not (tmp_path / "evil.txt").exists()

    def test_safe_extract_zip_blocks_symlink_and_special_node(self, tmp_path: Path) -> None:
        sym_zip = tmp_path / "symlink.zip"
        with zipfile.ZipFile(sym_zip, "w") as zf:
            info = zipfile.ZipInfo("link")
            info.external_attr = (stat.S_IFLNK | 0o777) << 16
            zf.writestr(info, "/etc/passwd")

        with pytest.raises(PathTraversalError):
            safe_extract_zip(sym_zip, tmp_path / "out_sym")

        fifo_zip = tmp_path / "fifo.zip"
        with zipfile.ZipFile(fifo_zip, "w") as zf:
            info = zipfile.ZipInfo("pipe")
            info.external_attr = (stat.S_IFIFO | 0o644) << 16
            zf.writestr(info, b"")

        with pytest.raises(PathTraversalError):
            safe_extract_zip(fifo_zip, tmp_path / "out_fifo")

    def test_safe_extract_zip_enforces_file_count_and_byte_caps(self, tmp_path: Path) -> None:
        many_zip = tmp_path / "many.zip"
        with zipfile.ZipFile(many_zip, "w") as zf:
            for idx in range(4):
                zf.writestr(f"f{idx}.txt", b"x")

        with pytest.raises(ValueError, match="maximum file count"):
            safe_extract_zip(many_zip, tmp_path / "out_many", max_files=3)

        bomb_zip = tmp_path / "bomb.zip"
        with zipfile.ZipFile(bomb_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("zeros.bin", b"\x00" * (256 * 1024))

        out_bomb = tmp_path / "out_bomb"
        with pytest.raises(ValueError, match="maximum decompressed size"):
            safe_extract_zip(bomb_zip, out_bomb, max_total_bytes=4096)

        assert [p for p in out_bomb.rglob("*.tmp")] == []


# ---------------------------------------------------------------------------
# peerhost.shared.policy
# ---------------------------------------------------------------------------


class TestPolicy:
    def test_default_user_safe_patterns_deduplicates_logs(self) -> None:
        folded = [p.casefold() for p in DEFAULT_USER_SAFE_PATTERNS]
        assert folded.count("logs/*") == 1
        assert len(folded) == len(set(folded))

        custom = SyncPolicy(user_safe=("logs/*", "LOGS/*", "options.txt", "Options.TXT"))
        assert custom.user_safe == ("logs/*", "options.txt")

    @pytest.mark.parametrize(
        "path",
        [
            "Server.Jar",
            "SERVER.JAR",
            "CERT.PEM",
            "OPS.JSON",
            "Whitelist.Json",
            "Server.Properties",
            "EULA.TXT",
        ],
    )
    def test_sync_policy_case_folded_restricted_and_credentials(self, path: str) -> None:
        allowed, reason = DEFAULT_SYNC_POLICY.can_upload(path)
        assert allowed is False
        assert reason

    def test_sync_policy_nested_ignored_files(self) -> None:
        assert DEFAULT_SYNC_POLICY.is_ignored("sub/desktop.ini") is True
        assert DEFAULT_SYNC_POLICY.is_ignored("deep/nested/Desktop.INI") is True
        assert DEFAULT_SYNC_POLICY.is_ignored("a/b/Thumbs.db") is True
        assert DEFAULT_SYNC_POLICY.is_ignored("a/b/.DS_Store") is True

    @pytest.mark.parametrize(
        "blocked_upload",
        [
            "meta/session.json",
            "META/session.json",
            "nested/meta/info.json",
            "cert.pem",
            "CERT.PEM",
            "tls/custom.pem",
            "private.key",
            "config.yaml",
            "config.yml",
            "cloudflared-tunnel/config.yaml",
            "cloudflared-tunnel/config.yml",
            "cloudflared-tunnel/550e8400-e29b-41d4-a716-446655440000.json",
            "api_config.yaml",
            "server_tunnel/api_config.yaml",
            "Server.Jar",
            "OPS.JSON",
            "banned-custom.json",
            "cloudflared-tunnel/cloudflared.exe",
            "cloudflared-tunnel/cloudflared",
            "libraries/com/mojang/authlib.jar",
            "versions/1.21/server.jar",
            "bundler/libraries.list",
            "logs/latest.log",
            "session.lock",
            "sub/desktop.ini",
            "chunk.tmp",
            "../outside.dat",
            "/etc/passwd",
        ],
    )
    def test_sync_policy_can_upload_blocks_protected_categories(self, blocked_upload: str) -> None:
        allowed, reason = DEFAULT_SYNC_POLICY.can_upload(blocked_upload)
        assert allowed is False, f"Expected upload blocked for {blocked_upload!r}"
        assert reason

    @pytest.mark.parametrize(
        "allowed_upload",
        [
            "world/level.dat",
            "world/region/r.0.0.mca",
            "world..dat",
            "world/datapacks/pack.zip",
            "plugins/myplugin/data.json",
        ],
    )
    def test_sync_policy_can_upload_allows_world_files(self, allowed_upload: str) -> None:
        allowed, reason = DEFAULT_SYNC_POLICY.can_upload(allowed_upload)
        assert allowed is True
        assert reason is None

    @pytest.mark.parametrize(
        "excluded_path",
        [
            "meta/session.json",
            "META/lock",
            "cert.pem",
            "CERT.PEM",
            "nested/origin.pem",
            "tunnel.key",
            "config.yaml",
            "config.yml",
            "cloudflared-tunnel/config.yaml",
            "cloudflared-tunnel/config.yml",
            "cloudflared-tunnel/550e8400-e29b-41d4-a716-446655440000.json",
            "api_config.yaml",
            "server_tunnel/creds.json",
            "sub/desktop.ini",
            "session.lock",
            "logs/latest.log",
            "../escape.dat",
        ],
    )
    def test_sync_policy_manifest_excludes_meta_credentials_and_ignored(
        self, excluded_path: str
    ) -> None:
        assert DEFAULT_SYNC_POLICY.should_include_in_manifest(excluded_path) is False

    @pytest.mark.parametrize(
        "included_path",
        [
            "world/level.dat",
            "world..dat",
            "plugins/myplugin/config.yaml",
            "plugins/MyPlugin/config.yml",
            "cloudflared-tunnel/cloudflared",
            "cloudflared-tunnel/cloudflared.exe",
            "server.jar",
            "libraries/foo.jar",
        ],
    )
    def test_sync_policy_manifest_keeps_nested_mod_config_and_cloudflared_binary(
        self, included_path: str
    ) -> None:
        assert DEFAULT_SYNC_POLICY.should_include_in_manifest(included_path) is True

    def test_sync_policy_from_server_config_preserves_host_credentials(self) -> None:
        from_dict = SyncPolicy.from_server_config({"restricted": [], "readonly": ["libs/*"]})
        assert from_dict.host_credentials == DEFAULT_HOST_CREDENTIAL_PATTERNS
        assert from_dict.should_include_in_manifest("cert.pem") is False
        assert from_dict.can_upload("libs/a.jar")[0] is False

        cfg_model = WorldSyncConfigResponse(
            restricted=["server.jar"],
            ignored=["*.tmp"],
            readonly=["cloudflared-tunnel/*"],
        )
        from_model = SyncPolicy.from_server_config(cfg_model)
        assert from_model.is_host_credential_path("cloudflared-tunnel/abc.json") is True
        assert from_model.can_upload("server.jar")[0] is False

    @pytest.mark.parametrize(
        "allowed_path",
        [
            "world_sync.py",
            "catalogs.py",
            "peerhost/client/world_sync.py",
            "peerhost/shared/catalogs.py",
            "peerhost/__init__.py",
            "client.py",
            "requirements.txt",
        ],
    )
    def test_distribution_policy_allows_segment_safe_filenames(self, allowed_path: str) -> None:
        assert DEFAULT_DISTRIBUTION_POLICY.is_allowed(allowed_path) is True
        assert DEFAULT_DISTRIBUTION_POLICY.is_excluded(allowed_path) is False

    @pytest.mark.parametrize(
        "blocked_path",
        [
            "world/foo",
            "world/level.dat",
            "peerhost/client/world/foo.py",
            "logs/a.log",
            "logs/reader.py",
            "cache/.session_token",
            "cache/data.py",
            "settings.json",
            "client/SETTINGS.JSON",
            ".env",
            ".env.production",
            ".session_token",
            "launcher.py",
            "processes.json",
            "__pycache__/mod.pyc",
            "peerhost.egg-info/PKG-INFO",
            "temp.tmp",
            "app.log",
            "file_index.db",
            "cert.pem",
            "secret.key",
            "../escape.py",
        ],
    )
    def test_distribution_policy_blocks_excluded_paths(self, blocked_path: str) -> None:
        policy = DistributionPolicy()
        assert policy.is_excluded(blocked_path) is True
        assert policy.is_allowed(blocked_path) is False


# ---------------------------------------------------------------------------
# peerhost.shared.protocol
# ---------------------------------------------------------------------------


class TestProtocol:
    def test_session_create_validation_and_extra_forbid(self) -> None:
        assert SessionCreate(host_id="peer_01").host_id == "peer_01"

        with pytest.raises(ValidationError):
            SessionCreate(host_id="-bad")
        with pytest.raises(ValidationError):
            SessionCreate(host_id="bad\nid")
        with pytest.raises(ValidationError):
            SessionCreate.model_validate({"host_id": "peer_01", "extra": 1})

    def test_world_sync_config_response_legacy_compat(self) -> None:
        legacy_payload = {
            "restricted": ["server.jar"],
            "ignored": ["*.tmp"],
            "readonly": ["libraries/*"],
            "start_command": "java -Xmx4G -jar server.jar nogui",
            "mirror_sync": True,
            "tunnel_name": "PeerHost",
            "game_hostname": "mc.example.com",
            "game_local_port": 25565,
            "java_version": "21",
            "unknown_future_field": "ignored",
        }
        parsed = WorldSyncConfigResponse.model_validate(legacy_payload)
        assert parsed.game_local_port == 25565
        assert parsed.jvm_min_memory == "4G"
        assert parsed.jvm_max_memory == "4G"
        assert parsed.server_jar == "server.jar"
        assert parsed.max_upload_bytes > 0

    def test_encode_url_path_encodes_special_chars_and_rejects_traversal(self) -> None:
        assert encode_url_path("world/my save/file #1?.dat") == "world/my%20save/file%20%231%3F.dat"
        with pytest.raises(PathTraversalError):
            encode_url_path("../secret")


# ---------------------------------------------------------------------------
# peerhost.shared.process
# ---------------------------------------------------------------------------


class TestProcess:
    def test_process_tracker_is_non_singleton_and_lazy_on_init(self, tmp_path: Path) -> None:
        state_a = tmp_path / "a" / "processes.json"
        state_b = tmp_path / "b" / "processes.json"
        tracker_a = ProcessTracker(state_a)
        tracker_b = ProcessTracker(state_b)

        assert tracker_a is not tracker_b
        assert not state_a.exists()
        assert not state_b.exists()

        tracker_a.register("svc-a", os.getpid(), "python", create_time=1234.5)
        assert "svc-a" in tracker_a.tracked()
        assert tracker_b.tracked() == {}
        assert state_a.is_file()
        assert not state_b.exists()

        # Reloading from the same state file restores the persisted record.
        reloaded = ProcessTracker(state_a)
        assert reloaded.tracked()["svc-a"].pid == os.getpid()
        assert reloaded.unregister("svc-a") is True
        assert reloaded.unregister("svc-a") is False
        assert ProcessTracker(state_a).tracked() == {}

    def test_process_tracker_recovers_from_corrupt_state_file(self, tmp_path: Path) -> None:
        state = tmp_path / "processes.json"
        state.write_text("{corrupt", encoding="utf-8")
        tracker = ProcessTracker(state)
        assert tracker.tracked() == {}

    def test_tracked_process_from_dict_rejects_invalid_records(self) -> None:
        assert TrackedProcess.from_dict("", {"pid": 1, "create_time": 1.0, "exe_name": "x"}) is None
        assert (
            TrackedProcess.from_dict("svc", {"pid": True, "create_time": 1.0, "exe_name": "x"})
            is None
        )
        assert (
            TrackedProcess.from_dict("svc", {"pid": 0, "create_time": 1.0, "exe_name": "x"}) is None
        )
        assert (
            TrackedProcess.from_dict("svc", {"pid": 10, "create_time": False, "exe_name": "x"})
            is None
        )
        assert (
            TrackedProcess.from_dict("svc", {"pid": 10, "create_time": 1.0, "exe_name": ""}) is None
        )

    def test_process_tracker_pid_reuse_guard_does_not_kill_on_create_time_mismatch(
        self, tmp_path: Path
    ) -> None:
        state_file = tmp_path / "processes.json"
        proc = subprocess.Popen(  # noqa: S603
            [sys.executable, "-c", "import time; time.sleep(30)"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            ps_proc = psutil.Process(proc.pid)
            real_name = ps_proc.name()
            real_create_time = ps_proc.create_time()

            tracker = ProcessTracker(state_file)
            stale_entry = tracker.register(
                "reused-pid",
                proc.pid,
                real_name,
                create_time=real_create_time - 600.0,
            )
            assert tracker.is_running(stale_entry) is False

            # Also verify non-substring exe guard even with matching create_time.
            wrong_exe_entry = TrackedProcess(
                name="wrong-exe",
                pid=proc.pid,
                create_time=real_create_time,
                exe_name="py",
            )
            assert tracker.is_running(wrong_exe_entry) is False

            killed = tracker.cleanup_orphans(timeout=2.0)
            assert killed == []
            assert proc.poll() is None, "Process with mismatched create_time must NOT be killed"
        finally:
            if proc.poll() is None:
                proc.kill()
            proc.wait(timeout=5)

    def test_process_tracker_cleans_up_real_orphan_subprocess(self, tmp_path: Path) -> None:
        state_file = tmp_path / "processes.json"
        proc = subprocess.Popen(  # noqa: S603
            [sys.executable, "-c", "import time; time.sleep(30)"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            real_name = psutil.Process(proc.pid).name()
            writer = ProcessTracker(state_file)
            entry = writer.register("orphan-game", proc.pid, real_name)
            assert writer.is_running(entry) is True

            # Simulate fresh restart reading the persisted state file.
            restored = ProcessTracker(state_file)
            terminated = restored.cleanup_orphans(timeout=3.0)
            assert [item.name for item in terminated] == ["orphan-game"]
            assert [item.pid for item in terminated] == [proc.pid]
            proc.wait(timeout=5)
            assert proc.returncode is not None
            assert restored.tracked() == {}
            assert ProcessTracker(state_file).tracked() == {}
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)

    async def test_drain_stream_drains_large_stdout_and_stderr_without_deadlock(self) -> None:
        # Exceed typical 64 KiB OS pipe buffers on BOTH stdout and stderr simultaneously.
        script = (
            "import sys\n"
            "chunk = 'x' * 512\n"
            "for i in range(600):\n"
            "    sys.stdout.write(f'out-{i}-{chunk}\\n')\n"
            "    sys.stderr.write(f'err-{i}-{chunk}\\n')\n"
            "sys.stdout.flush()\n"
            "sys.stderr.flush()\n"
        )
        proc = await asyncio.create_subprocess_exec(
            sys.executable,
            "-c",
            script,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        out_lines: list[str] = []
        err_count = 0

        def flaky_err_callback(_line: str) -> None:
            nonlocal err_count
            err_count += 1
            if err_count == 1:
                raise RuntimeError("callback failure must not stall pipe draining")

        await asyncio.wait_for(
            asyncio.gather(
                drain_stream(proc.stdout, out_lines.append),
                drain_stream(proc.stderr, flaky_err_callback),
                proc.wait(),
            ),
            timeout=10.0,
        )
        assert proc.returncode == 0
        assert len(out_lines) == 600
        assert err_count == 600

        # None stream is a safe no-op.
        await drain_stream(None)
