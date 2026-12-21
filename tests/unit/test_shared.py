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
import time
import zipfile
from pathlib import Path
from typing import Any

import psutil
import pytest
from pydantic import ValidationError

import peerhost.shared.protocol as shared_protocol
from peerhost.shared import (
    DEFAULT_DISTRIBUTION_POLICY,
    DEFAULT_SYNC_POLICY,
    MAX_PATH_SEGMENT_BYTES,
    MAX_REL_PATH_DEPTH,
    MAX_REL_PATH_LENGTH,
    DistributionPolicy,
    PathTraversalError,
    ProcessTracker,
    SessionCreate,
    SessionStatusResponse,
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
    has_symlink_component,
    is_valid_sha256,
    normalize_rel_path,
    read_json,
    resolve_within,
    safe_extract_zip,
    sanitize_terminal_text,
    sanitized_subprocess_env,
    sha256_bytes,
    sha256_file,
    terminate_process_tree,
    unlink_quietly,
    validate_hostname,
    validate_java_version,
    validate_jvm_memory,
    validate_safe_identifier,
    validate_server_jar,
    validate_server_url,
    verify_sha256,
)
from peerhost.shared.policy import (
    DEFAULT_HOST_CREDENTIAL_PATTERNS,
    DEFAULT_RESTRICTED_PATTERNS,
    DEFAULT_USER_SAFE_PATTERNS,
    _matches_any,
)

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

        # Nested directory symlink loop (dir_a -> dir_b -> dir_a)
        (base / "loop_dir_a").symlink_to(base / "loop_dir_b")
        (base / "loop_dir_b").symlink_to(base / "loop_dir_a")
        with pytest.raises(PathTraversalError):
            resolve_within(base, "loop_dir_a/child.txt")

        # Valid in-tree symlink succeeds when reject_symlinks=False, rejected when True
        real_file = base / "real.txt"
        real_file.write_text("ok", encoding="utf-8")
        (base / "in_tree_link.txt").symlink_to(real_file)
        assert resolve_within(base, "in_tree_link.txt") == real_file.resolve()
        with pytest.raises(PathTraversalError):
            resolve_within(base, "in_tree_link.txt", reject_symlinks=True)

        # Symlink resolving to base itself
        (base / "self_link").symlink_to(base)
        with pytest.raises(PathTraversalError):
            resolve_within(base, "self_link")

    def test_resolve_within_blocks_ntfs_junctions_and_root_relative_symlink_loops(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
    ) -> None:
        """SEC-R1-05: NTFS directory junctions & Windows root-relative symlink loops are blocked."""
        import subprocess

        from peerhost.shared import paths as paths_mod

        base = tmp_path / "base"
        sub = base / "sub"
        sub.mkdir(parents=True)
        (sub / "file.txt").write_text("ok", encoding="utf-8")

        # Cross-platform check: simulated NTFS junction (is_symlink=False, is_junction=True)
        # must be detected by has_symlink_component and rejected when reject_symlinks=True.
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
        assert paths_mod.has_symlink_component(base.resolve(), "fake_junc/file.txt") is True
        with pytest.raises(PathTraversalError):
            resolve_within(base, "fake_junc/file.txt", reject_symlinks=True)
        monkeypatch.undo()

        # Cross-platform Python 3.11 fallback check (SEC-R2-01): when Path.is_junction is absent
        # on os.name == "nt", os.lstat().st_reparse_tag == IO_REPARSE_TAG_MOUNT_POINT is detected.
        from types import SimpleNamespace

        real_lstat = os.lstat

        resolved_fake_junc_str = os.fspath(resolved_fake_junc)

        def _fake_py311_lstat(p: os.PathLike[str] | str) -> Any:
            if os.fspath(p) == resolved_fake_junc_str:
                return SimpleNamespace(st_reparse_tag=0xA0000003)
            return real_lstat(p)

        monkeypatch.setattr(Path, "is_junction", None, raising=False)
        monkeypatch.setattr(os, "name", "nt")
        monkeypatch.setattr(os, "lstat", _fake_py311_lstat)
        assert paths_mod.has_symlink_component(base.resolve(), "fake_junc/file.txt") is True
        with pytest.raises(PathTraversalError):
            resolve_within(base, "fake_junc/file.txt", reject_symlinks=True)
        assert paths_mod.has_symlink_component(base.resolve(), "sub/missing_file.txt") is False
        monkeypatch.undo()

        if sys.platform == "win32":
            cmd_exe = os.environ.get("COMSPEC", r"C:\Windows\System32\cmd.exe")
            # 1. Real Windows NTFS directory junction pointing in-tree (mklink /J).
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
            assert paths_mod.has_symlink_component(base.resolve(), "sub/loop/file.txt") is True
            with pytest.raises(PathTraversalError):
                resolve_within(base, "sub/loop/file.txt", reject_symlinks=True)

            # 1b. Python 3.11 fallback (no Path.is_junction) detects real NTFS junction via lstat.
            monkeypatch.setattr(Path, "is_junction", None, raising=False)
            assert paths_mod.has_symlink_component(base.resolve(), "sub/loop/file.txt") is True
            with pytest.raises(PathTraversalError):
                resolve_within(base, "sub/loop/file.txt", reject_symlinks=True)
            # Non-existent paths under Python 3.11 fallback must still resolve cleanly.
            assert paths_mod.has_symlink_component(base.resolve(), "sub/new_file.txt") is False
            assert (
                resolve_within(base, "sub/new_file.txt", reject_symlinks=True)
                == base.resolve() / "sub" / "new_file.txt"
            )
            monkeypatch.undo()

            # 2. Real Windows NTFS junction cycle (junc_a -> junc_b -> junc_a).
            junc_a = base / "junc_a"
            junc_b = base / "junc_b"
            c1 = subprocess.run(  # noqa: S603
                [cmd_exe, "/c", "mklink", "/J", str(junc_a), str(junc_b)],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                check=False,
            )
            c2 = subprocess.run(  # noqa: S603
                [cmd_exe, "/c", "mklink", "/J", str(junc_b), str(junc_a)],
                stdin=subprocess.DEVNULL,
                capture_output=True,
                text=True,
                check=False,
            )
            assert c1.returncode == 0 and c2.returncode == 0
            with pytest.raises(PathTraversalError):
                resolve_within(base, "junc_a/child.txt")

            # 3. Root-relative Windows symlink target (anchor='\\' with is_absolute()=False).
            # Build a real symlink loop whose os.readlink returns '\...\root_b' <-> '\...\root_a'.
            root_a = base / "root_a"
            root_b = base / "root_b"
            root_a.symlink_to(root_b)
            root_b.symlink_to(root_a)
            rel_a = "\\" + str(root_a.resolve())[len(root_a.resolve().drive) :].lstrip("\\/")
            rel_b = "\\" + str(root_b.resolve())[len(root_b.resolve().drive) :].lstrip("\\/")
            assert Path(rel_a).is_absolute() is False
            assert Path(rel_a).anchor == "\\"

            real_readlink = os.readlink

            def _root_relative_readlink(p: os.PathLike[str] | str) -> str:
                resolved_p = Path(p)
                if resolved_p == base.resolve() / "root_a":
                    return rel_b
                if resolved_p == base.resolve() / "root_b":
                    return rel_a
                return real_readlink(p)

            monkeypatch.setattr(os, "readlink", _root_relative_readlink)
            with pytest.raises(PathTraversalError, match="Symlink loop"):
                resolve_within(base, "root_a")

            # 4. Drive-relative symlink target ('C:foo') fails closed.
            def _drive_relative_readlink(_p: os.PathLike[str] | str) -> str:
                return "C:relative_target"

            monkeypatch.setattr(os, "readlink", _drive_relative_readlink)
            with pytest.raises(PathTraversalError):
                resolve_within(base, "root_a")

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
        [
            ("17", "17"),
            ("21", "21"),
            ("25", "25"),
            (17, "17"),
            (21, "21"),
            (25, "25"),
            (" 21 ", "21"),
            (" 25 ", "25"),
        ],
    )
    def test_validate_java_version_accepts_allowlisted(
        self, raw: str | int, expected: str
    ) -> None:
        assert validate_java_version(raw) == expected

    @pytest.mark.parametrize(
        "bad_version",
        [
            True,
            False,
            "17/../evil",
            "8",
            8,
            "11",
            "24",
            "26",
            "21.0.2",
            "",
            "  ",
            None,
            21.0,
            "-17",
        ],
    )
    def test_validate_java_version_rejects_invalid(self, bad_version: Any) -> None:
        with pytest.raises(ValueError):
            validate_java_version(bad_version)

    def test_validate_java_version_respects_custom_allowlist(self) -> None:
        assert validate_java_version("25", allowed=frozenset({"21", "25"})) == "25"
        with pytest.raises(ValueError):
            validate_java_version("17", allowed=frozenset({"21", "25"}))

    @pytest.mark.parametrize(
        "bad_path",
        [
            # Trailing dot and ASCII space (F-02)
            "server.jar.",
            "server.jar ",
            "ops.json.",
            "ops.json ",
            "cloudflared-tunnel./cloudflared.exe",
            "cloudflared-tunnel /cloudflared.exe",
            "...",
            "sub/.../file.dat",
            "dir./file.dat",
            # Windows reserved DOS device names (F-02)
            "CON",
            "con",
            "PRN",
            "AUX",
            "NUL",
            "nul.txt",
            "COM1",
            "COM1.dat",
            "com9.bin",
            "LPT1",
            "lpt9",
            "sub/CON.json",
            "sub/nul .txt",
            # NTFS-illegal characters & alternate data streams (F-02 / NV-03)
            "a<b.dat",
            "a>b.dat",
            "a:b.dat",
            'a"b.dat',
            "a|b.dat",
            "a?b.dat",
            "a*b.dat",
            "cert.pem::$DATA",
            "sub/config.yaml::$DATA",
            # C0 and C1 control characters (F-02)
            "bad\x01.dat",
            "bad\x1b.dat",
            "bad\x1f.dat",
            "bad\r.dat",
            "bad\n.dat",
            "bad\t.dat",
            "bad\x7f.dat",
            "bad\x80.dat",
            "bad\x9b.dat",
            "bad\x9f.dat",
            # Invalid UTF-8 surrogate
            "bad\ud800.dat",
        ],
    )
    def test_normalize_rel_path_rejects_ntfs_dos_and_control_chars(self, bad_path: str) -> None:
        with pytest.raises(PathTraversalError):
            normalize_rel_path(bad_path)

    def test_normalize_rel_path_enforces_length_depth_and_segment_byte_caps(self) -> None:
        # Legitimate filenames with double dots or reserved-name prefixes remain allowed.
        assert normalize_rel_path("world..dat") == "world..dat"
        assert normalize_rel_path("CON1.txt") == "CON1.txt"
        assert normalize_rel_path("console.dat") == "console.dat"

        # Depth limit (MAX_REL_PATH_DEPTH = 64).
        max_depth = "/".join(["a"] * MAX_REL_PATH_DEPTH)
        assert normalize_rel_path(max_depth) == max_depth
        with pytest.raises(PathTraversalError):
            normalize_rel_path("/".join(["a"] * (MAX_REL_PATH_DEPTH + 1)))

        # Segment UTF-8 byte limit (MAX_PATH_SEGMENT_BYTES = 255).
        max_seg = "a" * MAX_PATH_SEGMENT_BYTES
        assert normalize_rel_path(max_seg) == max_seg
        with pytest.raises(PathTraversalError):
            normalize_rel_path("a" * (MAX_PATH_SEGMENT_BYTES + 1))

        # Multi-byte UTF-8: 127 * 2 = 254 bytes passes, 128 * 2 = 256 bytes fails.
        assert normalize_rel_path("é" * 127) == "é" * 127
        with pytest.raises(PathTraversalError):
            normalize_rel_path("é" * 128)

        # Normalized total length limit (MAX_REL_PATH_LENGTH = 4096).
        # 20 segments of 200 chars (4000) + 20 slashes + 76 chars = 4096.
        prefix_segs = ["a" * 200] * 20
        exact_len_path = "/".join([*prefix_segs, "b" * 76])
        assert len(exact_len_path) == MAX_REL_PATH_LENGTH
        assert normalize_rel_path(exact_len_path) == exact_len_path

        too_long_path = "/".join([*prefix_segs, "b" * 77])
        assert len(too_long_path) == MAX_REL_PATH_LENGTH + 1
        with pytest.raises(PathTraversalError):
            normalize_rel_path(too_long_path)

        # Raw length cap before collapsing "./" segments.
        with pytest.raises(PathTraversalError):
            normalize_rel_path("./" * (MAX_REL_PATH_LENGTH * 2 + 1) + "a.dat")

    def test_has_symlink_component_and_resolve_within_reject_symlinks(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        base = tmp_path / "base"
        sub = base / "sub"
        sub.mkdir(parents=True)
        real_file = base / "real.dat"
        real_file.write_bytes(b"real")
        nested_file = sub / "nested.dat"
        nested_file.write_bytes(b"nested")
        resolved_base = base.resolve()

        # Regular and non-existent paths return False; malformed inputs fail closed (True).
        assert has_symlink_component(resolved_base, "real.dat") is False
        assert has_symlink_component(resolved_base, "sub/nested.dat") is False
        assert has_symlink_component(resolved_base, "sub/missing.dat") is False
        for malformed in ("", ".", "..", "a//b", "a/../b"):
            assert has_symlink_component(resolved_base, malformed) is True

        # In-tree file symlink: default resolves to target; reject_symlinks=True raises.
        (base / "alias.dat").symlink_to(real_file)
        assert has_symlink_component(resolved_base, "alias.dat") is True
        assert resolve_within(base, "alias.dat") == resolved_base / "real.dat"
        with pytest.raises(PathTraversalError):
            resolve_within(base, "alias.dat", reject_symlinks=True)

        # In-tree directory symlink and dangling in-tree symlink.
        (base / "dir_link").symlink_to(sub)
        assert has_symlink_component(resolved_base, "dir_link/nested.dat") is True
        assert resolve_within(base, "dir_link/nested.dat") == resolved_base / "sub" / "nested.dat"
        with pytest.raises(PathTraversalError):
            resolve_within(base, "dir_link/nested.dat", reject_symlinks=True)

        (base / "dangling.dat").symlink_to(base / "does_not_exist.dat")
        assert has_symlink_component(resolved_base, "dangling.dat") is True
        with pytest.raises(PathTraversalError):
            resolve_within(base, "dangling.dat", reject_symlinks=True)

        # reject_symlinks=True returns the unresolved candidate anchored under base.resolve().
        expected_candidate = resolved_base / "sub" / "nested.dat"
        swapped_target = resolved_base / "real.dat"
        real_path_resolve = Path.resolve

        def fake_resolve(self_path: Path, strict: bool = False) -> Path:
            if self_path == expected_candidate:
                return swapped_target
            return real_path_resolve(self_path, strict=strict)

        monkeypatch.setattr(Path, "resolve", fake_resolve)
        assert resolve_within(base, "sub/nested.dat", reject_symlinks=True) == expected_candidate
        assert resolve_within(base, "sub/nested.dat", reject_symlinks=False) == swapped_target

    @pytest.mark.parametrize(
        ("raw", "allow_http", "expected"),
        [
            ("https://api.example.com", False, "https://api.example.com"),
            ("https://api.example.com///", False, "https://api.example.com"),
            ("https://api.example.com:8443/v2/", False, "https://api.example.com:8443/v2"),
            ("http://localhost:8000/", False, "http://localhost:8000"),
            ("http://127.0.0.1:8000", False, "http://127.0.0.1:8000"),
            ("http://[::1]:8000/", False, "http://[::1]:8000"),
            ("http://api.example.com:8000/", True, "http://api.example.com:8000"),
        ],
    )
    def test_validate_server_url_accepts_valid(
        self, raw: str, allow_http: bool, expected: str
    ) -> None:
        assert validate_server_url(raw, allow_insecure_http=allow_http) == expected

    @pytest.mark.parametrize(
        "bad_url",
        [
            "",
            "   ",
            "https://api.example.com?",
            "https://api.example.com/?",
            "https://api.example.com?foo=bar",
            "https://api.example.com#",
            "https://api.example.com/#",
            "https://api.example.com#section",
            r"https://api.example.com\path",
            r"https://api.example.com/a\b",
            "https://api.example.com\n",
            "https://api.example.com\r",
            "https://api.example.com\x00",
            "https://api.example.com\x1b",
            "https://api.example.com\x9b",
            "https://api.example.com/has space",
            "https://user:pass@api.example.com",
            "https://user@api.example.com",
            "http://api.example.com",
            "http://192.168.1.50:8000",
            "ftp://api.example.com",
            "https://",
            "https://api.example.com:99999",
            "https://api.example.com:notaport",
            None,
            123,
        ],
    )
    def test_validate_server_url_rejects_unsafe(self, bad_url: Any) -> None:
        with pytest.raises(ValueError):
            validate_server_url(bad_url)

    def test_validate_server_jar(self) -> None:
        assert validate_server_jar("server.jar") == "server.jar"
        assert validate_server_jar("./server.jar") == "server.jar"
        assert validate_server_jar(" jars/paper-1.21.JAR ") == "jars/paper-1.21.JAR"

        for bad_jar in (
            "",
            "   ",
            ".jar",
            "sub/.jar",
            "@evil.jar",
            "./@evil.jar",
            "-evil.jar",
            "./-evil.jar",
            "server.jar.",
            "server.sh",
            "../server.jar",
            "/abs/server.jar",
            "server\x1b.jar",
            "server\x9b.jar",
            "server\n.jar",
            None,
            42,
        ):
            with pytest.raises(ValueError):
                validate_server_jar(bad_jar)  # type: ignore[arg-type]

    def test_validate_jvm_memory(self) -> None:
        assert validate_jvm_memory("1m") == "1M"
        assert validate_jvm_memory("4g") == "4G"
        assert validate_jvm_memory(" 2048M ") == "2048M"
        assert validate_jvm_memory("999999G") == "999999G"

        for bad_mem in (
            "",
            "04G",
            "0G",
            "0M",
            "00M",
            "1000000M",  # 7 digits (> 6)
            "-4G",
            "4K",
            "4GB",
            "4.5G",
            "4G\n",
            "4G\x9b",
            None,
            4096,
        ):
            with pytest.raises(ValueError):
                validate_jvm_memory(bad_mem)  # type: ignore[arg-type]

    def test_validate_hostname(self) -> None:
        assert validate_hostname("mc.example.com") == "mc.example.com"
        assert validate_hostname(" localhost ") == "localhost"
        assert validate_hostname("a") == "a"
        assert validate_hostname("sub-1.node2.example") == "sub-1.node2.example"
        max_label = "a" * 63
        assert validate_hostname(f"{max_label}.example.com") == f"{max_label}.example.com"
        max_host = ".".join(["a" * 63, "b" * 63, "c" * 63, "d" * 61])
        assert len(max_host) == 253
        assert validate_hostname(max_host) == max_host

        for bad_host in (
            "",
            "   ",
            "-bad.example.com",
            "bad-.example.com",
            ".example.com",
            "example.com.",
            ".",
            "..",
            "a..b",
            "bad_label.example.com",
            "a" * 64 + ".example.com",
            max_host + "e",
            "mc\x1b.example.com",
            "mc\x9b.example.com",
            "mc\n.example.com",
            None,
            99,
        ):
            with pytest.raises(ValueError):
                validate_hostname(bad_host)  # type: ignore[arg-type]

    @pytest.mark.parametrize("bad_id", ["host\x7fid", "host\x80id", "host\x9bid", "host\x9fid"])
    def test_validate_safe_identifier_rejects_c1_control_chars(self, bad_id: str) -> None:
        with pytest.raises(ValueError):
            validate_safe_identifier(bad_id, name="host_id")

    def test_sanitize_terminal_text_strips_escapes_and_handles_newlines(self) -> None:
        assert sanitize_terminal_text("") == ""
        # OSC 52 (BEL, ST, and C1), CSI, DCS (7-bit and C1), C1 CSI (\x9b), and RIS (\x1bc).
        payload = (
            "\x1b]52;c;SGVsbG8=\x07"
            "\x1b]52;c;V29ybGQ=\x1b\\"
            "\x9d52;c;QzE=\x9c"
            "\x1b[31;1mhello\x1b[0m "
            "\x1bP1$r0m\x1b\\"
            "\x90dcs\x9c"
            "\x9b32mworld\x9b0m"
            "\x1bc!"
        )
        assert sanitize_terminal_text(payload) == "hello world!"

        multiline = "line1\r\nline2\rline3\nline4\tcol\x00\x07\x7f\x85end"
        assert sanitize_terminal_text(multiline, allow_newlines=False) == (
            "line1 line2 line3 line4 colend"
        )
        assert sanitize_terminal_text(multiline, allow_newlines=True) == (
            "line1\nline2\nline3\nline4colend"
        )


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

    def test_unlink_quietly_removes_file_and_suppresses_errors(self, tmp_path: Path) -> None:
        target = tmp_path / "removable.tmp"
        target.write_bytes(b"bye")
        unlink_quietly(target)
        assert not target.exists()

        # Missing file is a silent no-op.
        unlink_quietly(target)

        # Unlinking a directory raises OSError internally and is suppressed.
        subdir = tmp_path / "keep_dir"
        subdir.mkdir()
        unlink_quietly(subdir)
        assert subdir.is_dir()

    def test_is_valid_sha256(self) -> None:
        digest = sha256_bytes(b"valid")
        assert is_valid_sha256(digest) is True
        assert is_valid_sha256(digest.upper()) is True
        assert is_valid_sha256(digest[:32].upper() + digest[32:]) is True

        for invalid in (
            "",
            digest[:-1],
            digest + "a",
            "g" * 64,
            f"0x{digest}",
            f" {digest}",
            f"{digest}\n",
            "０" * 64,  # fullwidth non-ASCII digits
            None,
            digest.encode("ascii"),
            123,
        ):
            assert is_valid_sha256(invalid) is False  # type: ignore[arg-type]

    def test_safe_extract_zip_counts_directory_entries_against_max_files(
        self, tmp_path: Path
    ) -> None:
        dirs_zip = tmp_path / "dirs.zip"
        with zipfile.ZipFile(dirs_zip, "w") as zf:
            zf.writestr("d0/", b"")
            zf.writestr("d1/", b"")
            zf.writestr("d2/", b"")
            zf.writestr("d0/file.txt", b"ok")

        out_fail = tmp_path / "out_dirs_fail"
        with pytest.raises(ValueError, match="maximum file count"):
            safe_extract_zip(dirs_zip, out_fail, max_files=3)
        assert list(out_fail.iterdir()) == []

        out_ok = tmp_path / "out_dirs_ok"
        extracted = safe_extract_zip(dirs_zip, out_ok, max_files=4)
        assert len(extracted) == 1
        assert (out_ok / "d0" / "file.txt").read_bytes() == b"ok"

        dot_zip = tmp_path / "dot.zip"
        with zipfile.ZipFile(dot_zip, "w") as zf:
            zf.writestr("./", b"")
            for idx in range(3):
                zf.writestr(f"f{idx}.txt", b"x")
        with pytest.raises(ValueError, match="maximum file count"):
            safe_extract_zip(dot_zip, tmp_path / "out_dot", max_files=3)

    @pytest.mark.parametrize("bad_limit", [-1, True, False])
    def test_safe_extract_zip_rejects_negative_and_bool_limits(
        self, tmp_path: Path, bad_limit: Any
    ) -> None:
        archive_path = tmp_path / "empty.zip"
        with zipfile.ZipFile(archive_path, "w"):
            pass

        with pytest.raises(ValueError, match="max_files"):
            safe_extract_zip(archive_path, tmp_path / "out_f", max_files=bad_limit)
        with pytest.raises(ValueError, match="max_total_bytes"):
            safe_extract_zip(archive_path, tmp_path / "out_b", max_total_bytes=bad_limit)

    @pytest.mark.parametrize(
        ("first", "second"),
        [
            ("Foo.txt", "foo.txt"),
            ("sub/Config.JSON", "sub/config.json"),
            ("sub/a.txt", "sub/./a.txt"),
        ],
    )
    def test_safe_extract_zip_rejects_duplicate_normalized_entries(
        self, tmp_path: Path, first: str, second: str
    ) -> None:
        dup_zip = tmp_path / "dup.zip"
        with zipfile.ZipFile(dup_zip, "w") as zf:
            zf.writestr(first, b"one")
            zf.writestr(second, b"two")

        out_dir = tmp_path / "out_dup"
        with pytest.raises(ValueError, match="duplicate"):
            safe_extract_zip(dup_zip, out_dir)
        assert list(out_dir.iterdir()) == []

    def test_safe_extract_zip_rejects_preexisting_in_tree_symlinks(self, tmp_path: Path) -> None:
        dest_dir = tmp_path / "dest"
        dest_dir.mkdir()
        real_file = dest_dir / "real.txt"
        real_file.write_bytes(b"original")
        (dest_dir / "alias.txt").symlink_to(real_file)

        file_zip = tmp_path / "file_link.zip"
        with zipfile.ZipFile(file_zip, "w") as zf:
            zf.writestr("alias.txt", b"tampered")

        with pytest.raises(PathTraversalError):
            safe_extract_zip(file_zip, dest_dir)
        assert real_file.read_bytes() == b"original"

        real_sub = dest_dir / "real_sub"
        real_sub.mkdir()
        (dest_dir / "linked_sub").symlink_to(real_sub)

        dir_zip = tmp_path / "dir_link.zip"
        with zipfile.ZipFile(dir_zip, "w") as zf:
            zf.writestr("linked_sub/payload.txt", b"tampered")

        with pytest.raises(PathTraversalError):
            safe_extract_zip(dir_zip, dest_dir)
        assert not (real_sub / "payload.txt").exists()

    def test_safe_extract_zip_rolls_back_created_entries_preserving_preexisting(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        dest_dir = tmp_path / "dest"
        existing_dir = dest_dir / "existing_dir"
        existing_dir.mkdir(parents=True)
        keep_file = dest_dir / "keep.txt"
        keep_file.write_bytes(b"keep-root")
        stay_file = existing_dir / "stay.txt"
        stay_file.write_bytes(b"keep-nested")

        archive_path = tmp_path / "partial.zip"
        with zipfile.ZipFile(archive_path, "w") as zf:
            zf.writestr("new_dir/sub/first.txt", b"first")
            zf.writestr("existing_dir/added.txt", b"added")
            zf.writestr("new_dir/sub/second.txt", b"second")

        real_replace = os.replace

        def fail_on_second(src: str | os.PathLike[str], dst: str | os.PathLike[str]) -> None:
            if Path(dst).name == "second.txt":
                raise OSError("simulated mid-extraction failure")
            real_replace(src, dst)

        monkeypatch.setattr(os, "replace", fail_on_second)
        with pytest.raises(OSError, match="simulated mid-extraction failure"):
            safe_extract_zip(archive_path, dest_dir)

        # Newly created files, temp files, and directories are rolled back.
        assert not (dest_dir / "new_dir").exists()
        assert not (existing_dir / "added.txt").exists()
        assert list(dest_dir.rglob("*.tmp")) == []

        # Pre-existing files and directories remain untouched.
        assert keep_file.read_bytes() == b"keep-root"
        assert existing_dir.is_dir()
        assert stay_file.read_bytes() == b"keep-nested"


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
            "world/playerdata/550e8400-e29b-41d4-a716-446655440000.dat",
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

    @pytest.mark.parametrize(
        "blocked_path",
        [
            "plugins/evil.jar",
            "plugins/evil.jar.disabled",
            "PLUGINS/EVIL.JAR.DISABLED",
            "mods/evil.jar",
            "mods/evil.jar.disabled",
            "plugins/sub/nested.jar.disabled",
            "paper-1.21.jar",
            "paper-1.21.jar.disabled",
            "app.war",
            "Exploit.class",
            "tool.exe",
            "native.dll",
            "libnative.so",
            "libnative.dylib",
            "start.sh",
            "start.bat",
            "start.cmd",
            "setup.ps1",
            "fabric-server-launcher.properties",
            "user_jvm_args.txt",
            "cache/x",
            "cache/nested/patched.bin",
            ".env",
            ".env.local",
        ],
    )
    def test_default_restricted_patterns_block_executables_and_runtime_configs(
        self, blocked_path: str
    ) -> None:
        assert "*.jar" in DEFAULT_RESTRICTED_PATTERNS
        assert "*.jar.disabled" in DEFAULT_RESTRICTED_PATTERNS
        allowed, reason = DEFAULT_SYNC_POLICY.can_upload(blocked_path)
        assert allowed is False, f"Expected restricted upload blocked for {blocked_path!r}"
        assert reason

    def test_default_policy_allows_plugin_data_and_keeps_jars_in_manifest(self) -> None:
        for uploadable in ("plugins/myplugin/data.json", "plugins/Essentials/userdata/u.yml"):
            allowed, reason = DEFAULT_SYNC_POLICY.can_upload(uploadable)
            assert allowed is True
            assert reason is None
        assert DEFAULT_SYNC_POLICY.can_upload("mods/mymod/config.json")[0] is False

        for jar_path in (
            "server.jar",
            "paper-1.21.jar",
            "plugins/allowed.jar",
            "plugins/allowed.jar.disabled",
            "mods/allowed.jar",
            "mods/allowed.jar.disabled",
        ):
            assert DEFAULT_SYNC_POLICY.should_include_in_manifest(jar_path) is True

    @pytest.mark.parametrize(
        "cred_path",
        [
            "api_config.yml",
            "cloudflared-tunnel/alt.yaml",
            "cloudflared-tunnel/alt.yml",
            ".cloudflared/cert",
            ".cloudflared/creds.json",
            ".env",
            ".env.production",
            "keystore.p12",
            "cert.pfx",
            "truststore.jks",
        ],
    )
    def test_default_host_credential_patterns_block_extended_secrets(
        self, cred_path: str
    ) -> None:
        assert DEFAULT_SYNC_POLICY.is_host_credential_path(cred_path) is True
        assert DEFAULT_SYNC_POLICY.can_upload(cred_path)[0] is False
        assert DEFAULT_SYNC_POLICY.should_include_in_manifest(cred_path) is False

    def test_with_extra_restricted_and_from_server_config_append_server_jar_and_reject_str(
        self,
    ) -> None:
        assert DEFAULT_SYNC_POLICY.with_extra_restricted([]) is DEFAULT_SYNC_POLICY

        extended = DEFAULT_SYNC_POLICY.with_extra_restricted(
            ["paper-1.21.jar", "./boot/launcher.bin", "PAPER-1.21.JAR"]
        )
        assert "paper-1.21.jar" in extended.restricted
        assert "boot/launcher.bin" in extended.restricted
        assert "boot/launcher.bin" not in DEFAULT_SYNC_POLICY.restricted
        assert extended.can_upload("boot/launcher.bin")[0] is False

        with pytest.raises(TypeError):
            DEFAULT_SYNC_POLICY.with_extra_restricted("paper.jar")
        with pytest.raises(TypeError):
            DEFAULT_SYNC_POLICY.with_extra_restricted(b"paper.jar")  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            DEFAULT_SYNC_POLICY.with_extra_restricted([123])  # type: ignore[list-item]

        # from_server_config appends explicit non-empty server_jar, omits when absent/blank.
        with_jar = SyncPolicy.from_server_config(
            {"restricted": [], "server_jar": "./jars/paper-1.21.jar"}
        )
        assert "jars/paper-1.21.jar" in with_jar.restricted
        assert with_jar.can_upload("jars/paper-1.21.jar")[0] is False

        without_jar = SyncPolicy.from_server_config({"restricted": []})
        assert set(DEFAULT_RESTRICTED_PATTERNS).issubset(set(without_jar.restricted))

        blank_jar = SyncPolicy.from_server_config({"restricted": [], "server_jar": "   "})
        assert blank_jar.restricted == without_jar.restricted

        model_cfg = WorldSyncConfigResponse(
            restricted=[],
            ignored=[],
            readonly=[],
            server_jar="custom-server.jar",
        )
        from_model = SyncPolicy.from_server_config(model_cfg)
        assert "custom-server.jar" in from_model.restricted

        # Bare strings and non-string items must raise TypeError (no char-splitting).
        with pytest.raises(TypeError):
            SyncPolicy(restricted="server.jar")  # type: ignore[arg-type]
        with pytest.raises(TypeError):
            SyncPolicy.from_server_config({"restricted": "server.jar"})
        with pytest.raises(TypeError):
            SyncPolicy.from_server_config({"readonly": "libraries/*"})
        with pytest.raises(TypeError):
            SyncPolicy.from_server_config({"restricted": [42]})
        with pytest.raises(TypeError):
            SyncPolicy.from_server_config({"restricted": [], "server_jar": 42})

    def test_matches_any_linear_sanity_on_deep_paths(self) -> None:
        deep_parts = ["a"] * 1999 + ["leaf.dat"]
        deep_path = "/".join(deep_parts)
        start = time.monotonic()
        assert _matches_any(deep_path, deep_parts, DEFAULT_RESTRICTED_PATTERNS) is False
        elapsed = time.monotonic() - start
        assert elapsed < 1.0, f"_matches_any took unexpectedly long ({elapsed:.3f}s)"

        nested_match_parts = ["a"] * 50 + ["cache", "entry.bin"]
        assert (
            _matches_any(
                "/".join(nested_match_parts), nested_match_parts, DEFAULT_RESTRICTED_PATTERNS
            )
            is True
        )
        nested_nonmatch_parts = ["a"] * 50 + ["mycache", "entry.bin"]
        assert (
            _matches_any(
                "/".join(nested_nonmatch_parts),
                nested_nonmatch_parts,
                DEFAULT_RESTRICTED_PATTERNS,
            )
            is False
        )
        max_depth_path = "/".join(["d"] * (MAX_REL_PATH_DEPTH - 1) + ["save.dat"])
        assert DEFAULT_SYNC_POLICY.can_upload(max_depth_path) == (True, None)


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
        assert (
            encode_url_path("world/my save/file #1%+2.dat")
            == "world/my%20save/file%20%231%25%2B2.dat"
        )
        with pytest.raises(PathTraversalError):
            encode_url_path("world/my save/file #1?.dat")
        with pytest.raises(PathTraversalError):
            encode_url_path("../secret")

    def test_session_status_response_rejects_control_chars_and_drops_error_response(self) -> None:
        assert SessionStatusResponse(is_locked=False, host_id=None).host_id is None
        assert SessionStatusResponse(is_locked=True, host_id="host-1").host_id == "host-1"
        for bad_host in ("host\x1b[31m", "host\x9b0m", "host\nid", "host\rid", "host\x00id"):
            with pytest.raises(ValidationError):
                SessionStatusResponse(is_locked=True, host_id=bad_host)
        assert not hasattr(shared_protocol, "ErrorResponse")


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
            allowed_exes = frozenset({real_name.casefold().removesuffix(".exe")})
            writer = ProcessTracker(state_file, allowed_exe_names=allowed_exes)
            entry = writer.register("orphan-game", proc.pid, real_name)
            assert writer.is_running(entry) is True

            # Simulate fresh restart reading the persisted state file.
            restored = ProcessTracker(state_file, allowed_exe_names=allowed_exes)
            terminated = restored.cleanup_orphans(timeout=3.0)
            assert [item.name for item in terminated] == ["orphan-game"]
            assert [item.pid for item in terminated] == [proc.pid]
            proc.wait(timeout=5)
            assert proc.returncode is not None
            assert restored.tracked() == {}
            assert ProcessTracker(state_file, allowed_exe_names=allowed_exes).tracked() == {}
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

    async def test_drain_stream_truncates_oversized_single_line_without_deadlock(self) -> None:
        # Exceeds both Python StreamReader's 64 KiB readline() limit and typical OS pipe buffers.
        script = (
            "import sys\n"
            "sys.stdout.write('A' * (140 * 1024) + '\\n')\n"
            "sys.stdout.write('after-long-line\\n')\n"
            "sys.stdout.write('B' * (100 * 1024))\n"
            "sys.stdout.flush()\n"
            "sys.stderr.write('C' * (140 * 1024) + '\\n')\n"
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
        await asyncio.wait_for(
            asyncio.gather(
                drain_stream(proc.stdout, out_lines.append, max_line_bytes=65536),
                drain_stream(proc.stderr, None),
                proc.wait(),
            ),
            timeout=10.0,
        )
        assert proc.returncode == 0
        assert len(out_lines) == 3
        assert out_lines[0] == "A" * 65536
        assert out_lines[1] == "after-long-line"
        assert out_lines[2] == "B" * 65536

        for bad_val in (0, -1, True, False):
            with pytest.raises(ValueError):
                await drain_stream(None, chunk_size=bad_val)
            with pytest.raises(ValueError):
                await drain_stream(None, max_line_bytes=bad_val)

    def test_sanitized_subprocess_env_strips_secrets_and_optional_java_opts(self) -> None:
        base = {
            "PATH": "/usr/bin",
            "SAFE_VAR": "keep",
            "PEERHOST_SECRET_KEY": "super-secret",
            "PEERHOST_API_KEY": "api-secret",
            "peerhost_lower": "lower-secret",
            "TUNNEL_TOKEN": "tok-1",
            "tunnel_token": "tok-2",
            "RCON_PASSWORD": "rcon-secret",
            "rcon_password": "rcon-lower",
            "FRP_AUTH_TOKEN": "frp-secret",
            "frp_auth_token": "frp-lower",
            "RATHOLE_TOKEN": "rathole-secret",
            "rathole_token": "rathole-lower",
            "JAVA_TOOL_OPTIONS": "-javaagent:evil.jar",
            "_JAVA_OPTIONS": "-Xmx1G",
            "JDK_JAVA_OPTIONS": "--add-opens=x",
            "CLASSPATH": "/evil",
            "java_tool_options": "-agentlib:evil",
        }
        keep_java = sanitized_subprocess_env(base_env=base)
        assert keep_java["PATH"] == "/usr/bin"
        assert keep_java["SAFE_VAR"] == "keep"
        assert keep_java["JAVA_TOOL_OPTIONS"] == "-javaagent:evil.jar"
        assert keep_java["_JAVA_OPTIONS"] == "-Xmx1G"
        assert keep_java["JDK_JAVA_OPTIONS"] == "--add-opens=x"
        assert keep_java["CLASSPATH"] == "/evil"
        for stripped in (
            "PEERHOST_SECRET_KEY",
            "PEERHOST_API_KEY",
            "peerhost_lower",
            "TUNNEL_TOKEN",
            "tunnel_token",
            "RCON_PASSWORD",
            "rcon_password",
            "FRP_AUTH_TOKEN",
            "frp_auth_token",
            "RATHOLE_TOKEN",
            "rathole_token",
        ):
            assert stripped not in keep_java

        stripped_java = sanitized_subprocess_env(
            strip_java_opts=True,
            extra={"SAFE_VAR": "overridden", "EXPLICIT_VAR": "added"},
            base_env=base,
        )
        assert stripped_java == {
            "PATH": "/usr/bin",
            "SAFE_VAR": "overridden",
            "EXPLICIT_VAR": "added",
        }

    @pytest.mark.parametrize("bad_time", [float("nan"), float("inf"), float("-inf")])
    def test_tracked_process_and_tracker_reject_non_finite_create_time(
        self, tmp_path: Path, bad_time: float
    ) -> None:
        assert (
            TrackedProcess.from_dict("svc", {"pid": 10, "create_time": bad_time, "exe_name": "x"})
            is None
        )
        state = tmp_path / "processes.json"
        with pytest.raises(ValueError):
            ProcessTracker(state, create_time_tolerance=bad_time)

        tracker = ProcessTracker(state)
        with pytest.raises(ValueError):
            tracker.register("svc", os.getpid(), "python", create_time=bad_time)

        bad_entry = TrackedProcess(
            name="svc", pid=os.getpid(), create_time=bad_time, exe_name="python"
        )
        assert tracker.is_running(bad_entry) is False

    @pytest.mark.parametrize("bad_pid", [True, False, 0, -5])
    def test_terminate_process_tree_ignores_bool_and_non_positive_pids(
        self, monkeypatch: pytest.MonkeyPatch, bad_pid: Any
    ) -> None:
        psutil_called = False
        kill_called = False

        def fail_process(_pid: int) -> Any:
            nonlocal psutil_called
            psutil_called = True
            raise AssertionError("psutil.Process must not be called for invalid PID")

        def fail_kill(_pid: int, _sig: int) -> None:
            nonlocal kill_called
            kill_called = True
            raise AssertionError("os.kill must not be called for invalid PID")

        monkeypatch.setattr(psutil, "Process", fail_process)
        monkeypatch.setattr(os, "kill", fail_kill)

        terminate_process_tree(bad_pid)
        assert psutil_called is False
        assert kill_called is False

    def test_cleanup_orphans_preserves_concurrently_registered_entries(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        state_file = tmp_path / "processes.json"
        tracker = ProcessTracker(state_file)
        tracker.register("old-svc", 99991, "java", create_time=100.0)
        tracker.register("reused-name", 99992, "java", create_time=100.0)

        registered_during_sweep = False
        new_reused: TrackedProcess | None = None
        new_other: TrackedProcess | None = None

        def fake_is_running(entry: TrackedProcess) -> bool:
            nonlocal registered_during_sweep, new_reused, new_other
            if not registered_during_sweep and entry.name == "old-svc":
                registered_during_sweep = True
                new_other = tracker.register("new-svc", 99993, "java", create_time=200.0)
                new_reused = tracker.register("reused-name", 99994, "java", create_time=200.0)
            return False

        monkeypatch.setattr(tracker, "is_running", fake_is_running)
        terminated = tracker.cleanup_orphans(timeout=1.0)
        assert terminated == []

        remaining = tracker.tracked()
        assert "old-svc" not in remaining
        assert remaining["new-svc"] == new_other
        assert remaining["reused-name"] == new_reused

        reloaded = ProcessTracker(state_file).tracked()
        assert "old-svc" not in reloaded
        assert reloaded["new-svc"] == new_other
        assert reloaded["reused-name"] == new_reused


# ---------------------------------------------------------------------------
# peerhost.shared.phb1 (CR-15, SEC-29)
# ---------------------------------------------------------------------------


class TestPhb1Codec:
    def test_header_and_frame_helpers_roundtrip_and_reject_malformed(self) -> None:
        from peerhost.shared.files import EMPTY_BLAKE3
        from peerhost.shared.phb1 import (
            BLOB_FLAG_RAW,
            PHB1_FRAME_STRUCT,
            PHB1_HEADER_STRUCT,
            Phb1FormatError,
            pack_batch_header,
            pack_blob_frame,
            unpack_batch_header,
            unpack_frame_header,
        )

        hdr = pack_batch_header()
        assert hdr == b"PHB1\x01\x00\x00\x00"
        unpack_batch_header(hdr)

        for bad_hdr in (
            b"PHB1",
            hdr + b"\x00",
            b"NOPE\x01\x00\x00\x00",
            PHB1_HEADER_STRUCT.pack(b"PHB1", 2, 0, 0),
            PHB1_HEADER_STRUCT.pack(b"PHB1", 1, 1, 0),
            PHB1_HEADER_STRUCT.pack(b"PHB1", 1, 0, 1),
        ):
            with pytest.raises(Phb1FormatError):
                unpack_batch_header(bad_hdr)

        frame = pack_blob_frame(EMPTY_BLAKE3, BLOB_FLAG_RAW, b"")
        assert len(frame) == PHB1_FRAME_STRUCT.size
        assert unpack_frame_header(frame) == (BLOB_FLAG_RAW, EMPTY_BLAKE3, 0)

        with pytest.raises(Phb1FormatError):
            pack_blob_frame(EMPTY_BLAKE3.upper(), BLOB_FLAG_RAW, b"")
        with pytest.raises(Phb1FormatError):
            pack_blob_frame(EMPTY_BLAKE3, 0x02, b"")
        with pytest.raises(Phb1FormatError):
            unpack_frame_header(b"\x00" * 10)
        with pytest.raises(Phb1FormatError):
            unpack_frame_header(PHB1_FRAME_STRUCT.pack(0xFF, b"\x00" * 32, 0))

    def test_compress_blob_if_smaller_falls_back_to_raw(self) -> None:
        from peerhost.shared.phb1 import (
            BLOB_FLAG_RAW,
            BLOB_FLAG_ZSTD,
            compress_blob_if_smaller,
            decompress_zstd_strict,
        )

        # Empty input stays raw.
        assert compress_blob_if_smaller(b"") == (BLOB_FLAG_RAW, b"")

        # Tiny incompressible input stays raw.
        assert compress_blob_if_smaller(b"hi") == (BLOB_FLAG_RAW, b"hi")

        # High-entropy random bytes that expand under zstd fall back to raw.
        incompressible = os.urandom(4096)
        flag_inc, wire_inc = compress_blob_if_smaller(
            incompressible, max_wire_blob_bytes=len(incompressible)
        )
        assert flag_inc == BLOB_FLAG_RAW
        assert wire_inc == incompressible

        # Compressible input uses zstd when strictly smaller and <= max_wire_blob_bytes.
        compressible = b"minecraft-anvil-chunk-pattern-" * 200
        flag_z, wire_z = compress_blob_if_smaller(compressible)
        assert flag_z == BLOB_FLAG_ZSTD
        assert len(wire_z) < len(compressible)
        assert decompress_zstd_strict(wire_z, max_raw_bytes=len(compressible)) == compressible

        # Even if smaller than raw, exceeding max_wire_blob_bytes falls back to raw.
        flag_cap, wire_cap = compress_blob_if_smaller(
            compressible, max_wire_blob_bytes=len(wire_z) - 1
        )
        assert flag_cap == BLOB_FLAG_RAW
        assert wire_cap == compressible

    def test_decompress_zstd_strict_rejects_skippable_dict_window_ratio_and_trailing(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        import io
        import struct
        from types import SimpleNamespace

        import zstandard

        import peerhost.shared.phb1 as phb1
        from peerhost.shared.phb1 import (
            Phb1FormatError,
            Phb1TooLargeError,
            decompress_zstd_strict,
        )

        cctx = zstandard.ZstdCompressor(level=3)
        sample = b"peerhost-phb1-payload-" * 100
        good = cctx.compress(sample)
        assert decompress_zstd_strict(good, max_raw_bytes=len(sample)) == sample

        # Valid empty frame succeeds even when max_raw_bytes == 0.
        empty_frame = cctx.compress(b"")
        assert decompress_zstd_strict(empty_frame, max_raw_bytes=0) == b""

        # Empty wire, truncated magic, invalid magic, and skippable frames (0x184D2A50..5F).
        skip_low = struct.pack("<II", 0x184D2A50, 4) + b"skip"
        skip_high = struct.pack("<II", 0x184D2A5F, 0)
        for bad_wire in (b"", b"\x28\xb5\x2f", b"NOPE1234", skip_low, skip_low + good, skip_high):
            with pytest.raises(Phb1FormatError):
                decompress_zstd_strict(bad_wire, max_raw_bytes=1024 * 1024)

        # Trailing junk, concatenated zstd frame, trailing skippable frame, and truncated frame.
        for bad_trail in (good + b"\x00", good + good, good + skip_low, good[:-2]):
            with pytest.raises(Phb1FormatError):
                decompress_zstd_strict(bad_trail, max_raw_bytes=1024 * 1024)

        # Dictionary frame (dict_id != 0) rejected.
        dict_samples = [b"block-" + bytes([i]) * 64 for i in range(64)]
        dict_data = zstandard.train_dictionary(1024, dict_samples)
        dict_comp = zstandard.ZstdCompressor(dict_data=dict_data).compress(sample)
        with pytest.raises(Phb1FormatError, match="dictionar"):
            decompress_zstd_strict(dict_comp, max_raw_bytes=len(sample))

        # Window size exceeding max_window_bytes rejected.
        big_window = zstandard.ZstdCompressor(
            compression_params=zstandard.ZstdCompressionParameters.from_level(3, window_log=16)
        ).compress(b"w" * 4096)
        with pytest.raises(Phb1FormatError, match="window"):
            decompress_zstd_strict(big_window, max_raw_bytes=8192, max_window_bytes=1024)

        # Known content_size ratio bomb -> Phb1FormatError; size overflow -> Phb1TooLargeError.
        bomb_raw = b"\x00" * (256 * 1024)
        bomb_known = cctx.compress(bomb_raw)
        with pytest.raises(Phb1FormatError, match="ratio"):
            decompress_zstd_strict(bomb_known, max_raw_bytes=512 * 1024)
        with pytest.raises(Phb1TooLargeError):
            decompress_zstd_strict(good, max_raw_bytes=len(sample) - 1)

        # Unknown content_size (write_content_size=False): valid, ratio bomb, and max_raw_bytes cap.
        def _compress_unknown_size(raw: bytes) -> bytes:
            buf = io.BytesIO()
            stream_cctx = zstandard.ZstdCompressor(level=3, write_content_size=False)
            with stream_cctx.stream_writer(buf, closefd=False) as writer:
                writer.write(raw)
            return buf.getvalue()

        unknown_ok = _compress_unknown_size(sample)
        assert (
            zstandard.get_frame_parameters(unknown_ok).content_size
            == zstandard.CONTENTSIZE_UNKNOWN
        )
        assert decompress_zstd_strict(unknown_ok, max_raw_bytes=len(sample)) == sample

        unknown_bomb = _compress_unknown_size(bomb_raw)
        with pytest.raises(Phb1FormatError, match="ratio"):
            decompress_zstd_strict(unknown_bomb, max_raw_bytes=512 * 1024)

        unknown_over_size = _compress_unknown_size(b"a" * 2048)
        with pytest.raises(Phb1TooLargeError):
            decompress_zstd_strict(
                unknown_over_size,
                max_raw_bytes=1024,
                ratio_floor_bytes=65_536,
            )

        # CONTENTSIZE_ERROR rejected explicitly.
        fake_err_zstd = SimpleNamespace(
            ZstdError=zstandard.ZstdError,
            CONTENTSIZE_ERROR=zstandard.CONTENTSIZE_ERROR,
            CONTENTSIZE_UNKNOWN=zstandard.CONTENTSIZE_UNKNOWN,
            get_frame_parameters=lambda _w: SimpleNamespace(
                dict_id=0,
                content_size=zstandard.CONTENTSIZE_ERROR,
                window_size=1024,
            ),
        )
        monkeypatch.setattr(phb1, "_import_zstandard", lambda: fake_err_zstd)
        with pytest.raises(Phb1FormatError, match="content size"):
            decompress_zstd_strict(good, max_raw_bytes=len(sample))

        # dobj.flush() tail concatenated and non-empty unconsumed_tail rejected.
        class _FakeDecompObj:
            def __init__(self, *, tail: bytes, unconsumed: bytes) -> None:
                self.eof = True
                self.unused_data = b""
                self.unconsumed_tail = unconsumed
                self._tail = tail
                self.flushed = False

            def decompress(self, _data: bytes) -> bytes:
                return b"head-"

            def flush(self) -> bytes:
                self.flushed = True
                return self._tail

        fake_obj_ok = _FakeDecompObj(tail=b"tail", unconsumed=b"")
        fake_zstd_ok = SimpleNamespace(
            ZstdError=zstandard.ZstdError,
            CONTENTSIZE_ERROR=zstandard.CONTENTSIZE_ERROR,
            CONTENTSIZE_UNKNOWN=zstandard.CONTENTSIZE_UNKNOWN,
            get_frame_parameters=lambda _w: SimpleNamespace(
                dict_id=0, content_size=9, window_size=1024
            ),
            ZstdDecompressor=lambda **_kw: SimpleNamespace(
                decompressobj=lambda **_dkw: fake_obj_ok
            ),
        )
        monkeypatch.setattr(phb1, "_import_zstandard", lambda: fake_zstd_ok)
        assert decompress_zstd_strict(good, max_raw_bytes=64) == b"head-tail"
        assert fake_obj_ok.flushed is True

        fake_obj_tail = _FakeDecompObj(tail=b"", unconsumed=b"\x01")
        fake_zstd_bad = SimpleNamespace(
            ZstdError=zstandard.ZstdError,
            CONTENTSIZE_ERROR=zstandard.CONTENTSIZE_ERROR,
            CONTENTSIZE_UNKNOWN=zstandard.CONTENTSIZE_UNKNOWN,
            get_frame_parameters=lambda _w: SimpleNamespace(
                dict_id=0, content_size=5, window_size=1024
            ),
            ZstdDecompressor=lambda **_kw: SimpleNamespace(
                decompressobj=lambda **_dkw: fake_obj_tail
            ),
        )
        monkeypatch.setattr(phb1, "_import_zstandard", lambda: fake_zstd_bad)
        with pytest.raises(Phb1FormatError, match="Trailing"):
            decompress_zstd_strict(good, max_raw_bytes=64)

    def test_encode_decode_batch_ratio_expected_hashes_and_limits(self) -> None:
        from peerhost.shared.files import blake3_bytes
        from peerhost.shared.phb1 import (
            BLOB_FLAG_RAW,
            BLOB_FLAG_ZSTD,
            PHB1_FRAME_STRUCT,
            PHB1_HEADER_STRUCT,
            Phb1FormatError,
            Phb1HashMismatchError,
            Phb1TooLargeError,
            decode_blob_batch,
            encode_blob_batch,
            pack_batch_header,
            pack_blob_frame,
        )

        # Empty batch roundtrip.
        empty = encode_blob_batch([])
        assert decode_blob_batch(empty) == []

        # Mixed raw, compressible zstd, and incompressible auto-fallback to raw.
        raw_a = b"plain-raw"
        raw_b = b"compressible-chunk-" * 200
        raw_c = os.urandom(512)
        ha, hb, hc = blake3_bytes(raw_a), blake3_bytes(raw_b), blake3_bytes(raw_c)

        wire = encode_blob_batch(
            [(ha, raw_a, False), (hb, raw_b, True), (hc, raw_c, True)],
            max_blob_bytes=len(raw_b),
        )
        assert decode_blob_batch(wire, expected_hashes={ha, hb, hc}) == [
            (ha, raw_a),
            (hb, raw_b),
            (hc, raw_c),
        ]

        # Verify frame flags: raw_a -> RAW, raw_b -> ZSTD, raw_c -> RAW (fallback).
        off = PHB1_HEADER_STRUCT.size
        f1, _, l1 = PHB1_FRAME_STRUCT.unpack_from(wire, off)
        off += PHB1_FRAME_STRUCT.size + l1
        f2, _, l2 = PHB1_FRAME_STRUCT.unpack_from(wire, off)
        off += PHB1_FRAME_STRUCT.size + l2
        f3, _, _ = PHB1_FRAME_STRUCT.unpack_from(wire, off)
        assert (f1, f2, f3) == (BLOB_FLAG_RAW, BLOB_FLAG_ZSTD, BLOB_FLAG_RAW)

        # expected_hashes rejects unrequested digests BEFORE decompression.
        unrequested = blake3_bytes(b"unrequested")
        corrupt_unrequested = pack_batch_header() + pack_blob_frame(
            unrequested, BLOB_FLAG_ZSTD, b"not-even-zstd"
        )
        with pytest.raises(Phb1FormatError, match="requested"):
            decode_blob_batch(corrupt_unrequested, expected_hashes={ha})
        with pytest.raises(TypeError):
            decode_blob_batch(empty, expected_hashes=ha)  # type: ignore[arg-type]

        # Aggregate batch ratio check blocks multi-frame 64 KiB floor bypass (SEC-06).
        zero_a = b"\x00" * 48_000
        zero_b = b"\x01" * 48_000
        hza, hzb = blake3_bytes(zero_a), blake3_bytes(zero_b)
        floor_bypass_wire = encode_blob_batch([(hza, zero_a, True), (hzb, zero_b, True)])
        with pytest.raises(Phb1FormatError, match="aggregate expansion"):
            decode_blob_batch(floor_bypass_wire)

        # Hash mismatch raises Phb1HashMismatchError when verify_hashes=True.
        bad_hash_wire = encode_blob_batch([(hb, raw_a, False)])
        with pytest.raises(Phb1HashMismatchError):
            decode_blob_batch(bad_hash_wire, verify_hashes=True)
        assert decode_blob_batch(bad_hash_wire, verify_hashes=False) == [(hb, raw_a)]

        # Bounds checks on encode and decode.
        with pytest.raises(Phb1TooLargeError):
            encode_blob_batch([(ha, raw_a, False)], max_frames=0)
        with pytest.raises(Phb1TooLargeError):
            encode_blob_batch([(ha, raw_a, False)], max_blob_bytes=len(raw_a) - 1)
        with pytest.raises(Phb1TooLargeError):
            encode_blob_batch([(ha, raw_a, False)], max_raw_bytes=len(raw_a) - 1)
        with pytest.raises(Phb1TooLargeError):
            encode_blob_batch([(ha, raw_a, False)], max_wire_bytes=4)
        with pytest.raises(Phb1FormatError):
            decode_blob_batch(wire, max_frames=2)
        with pytest.raises(Phb1TooLargeError):
            decode_blob_batch(wire, max_wire_bytes=len(wire) - 1)
        with pytest.raises(Phb1TooLargeError):
            decode_blob_batch(wire, max_raw_bytes=len(raw_a))
        with pytest.raises(Phb1TooLargeError):
            decode_blob_batch(wire, max_blob_bytes=len(raw_a) - 1)


class TestDifferentialReviewPolicyRegressions:
    """Regression tests for DRA-04 (Velocity credential patterns) and DRA-06 (engine configs)."""

    @pytest.mark.parametrize(
        "cred_path",
        [
            "config/FabricProxy-Lite.toml",
            "CONFIG/FABRICPROXY-LITE.TOML",
            "config/pcf-common.toml",
            "config/proxy-compatible-forge.toml",
            "paper.yml",
            "picolimbo.toml",
            "frps.ini",
            "plugins/PeerHostStandby/config.yml",
        ],
    )
    def test_dra04_host_credential_patterns_block_proxy_and_forwarding_secrets(
        self, cred_path: str
    ) -> None:
        assert DEFAULT_SYNC_POLICY.is_host_credential_path(cred_path) is True
        assert DEFAULT_SYNC_POLICY.can_upload(cred_path)[0] is False
        assert DEFAULT_SYNC_POLICY.should_include_in_manifest(cred_path) is False
        assert DEFAULT_SYNC_POLICY.can_admin_access(cred_path)[0] is False

    @pytest.mark.parametrize(
        "engine_cfg",
        [
            "spigot.yml",
            "SPIGOT.YML",
            "bukkit.yml",
            "commands.yml",
            "purpur.yml",
            "config/paper-world-defaults.yml",
        ],
    )
    def test_dra06_engine_configs_restricted_for_hosts_but_admin_editable(
        self, engine_cfg: str
    ) -> None:
        assert DEFAULT_SYNC_POLICY.is_restricted(engine_cfg) is True
        assert DEFAULT_SYNC_POLICY.is_host_credential_path(engine_cfg) is False
        assert DEFAULT_SYNC_POLICY.can_upload(engine_cfg)[0] is False
        assert DEFAULT_SYNC_POLICY.should_include_in_manifest(engine_cfg) is True
        assert DEFAULT_SYNC_POLICY.can_admin_access(engine_cfg)[0] is True
        assert DEFAULT_SYNC_POLICY.can_admin_upload(engine_cfg)[0] is True


