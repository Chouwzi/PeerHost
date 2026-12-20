"""Regression tests for Fixer 4 (Shared Security Primitives & Launcher/Bootstrap) audit fixes.

Covers:
- CLI-04 / SRV-10: Anchored segment-aware ``strict_world_allowlist`` matching.
- CLI-10: ``SyncPolicy.is_server_managed`` helper contract.
- CLI-02 (SA-C-05): Mandatory client policy floor in ``SyncPolicy.from_server_config``.
- CLI-17 (SA-C-11): Host credential coverage for ``.session_token``, ``processes.json``,
  and ``pending_logs.jsonl``.
- CLI-06 / SRV-11: Secret redaction for ``ws://``/``wss://`` URL creds, bare JWTs,
  prefixed env vars, and quoted JSON/dict keys across shared, bootstrap, and standalone launcher.
- CLI-13 (DR-C-08): ``_PrivateRotatingFileHandler._open`` non-blocking FIFO defense.
- CR-C-05: ``ProcessTracker`` executable allowlist, self/parent PID refusal, PID-reuse
  TOCTOU verification, and safe/private ``processes.json`` I/O.
- CR-C-06 / CR-C-07 / CLI-21: Safe non-blocking regular-file opens in ``anvil.py`` and
  ``files.py``, ``read_json(max_bytes=...)``, and Windows owner-only NTFS ACL helper.
- CR-C-02: Fresh subprocess client launch with ``PYTHONPATH`` and sibling ``peerhost/``
  priority in ``client/client.py``.
- CLI-01 (SA-C-01): Client-side distribution allowlist, Ed25519 manifest signature
  verification, and ``require_pip_hashes`` enforcement.
- CR-C-04: ``trust_env=False`` and ``Accept-Encoding: identity`` on launcher/bootstrap sessions.
- CLI-15, CLI-18, CLI-20, CR-C-09: Redirect host allowlists, unpinned ``get-pip.py`` warning,
  stripped env vars and ``--api-key`` deprecation warning, hardened ``safe_extract_tar_gz``
  stream/metadata caps, and ``bootstrap.py`` ``--config`` forwarding.
"""

from __future__ import annotations

import base64
import ctypes
import gzip
import hashlib
import importlib
import importlib.util
import io
import json
import logging
import os
import subprocess
import sys
import tarfile
import zipfile
from pathlib import Path
from types import ModuleType, SimpleNamespace
from typing import Any

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from peerhost.launcher import runtime as launcher_runtime
from peerhost.launcher.config import LauncherConfig
from peerhost.launcher.runtime import (
    RuntimeSetupError,
    _get_https_with_redirects,
    _new_hardened_session,
    ensure_embedded_python,
    safe_extract_tar_gz,
)
from peerhost.launcher.updater import (
    MANIFEST_SIGNATURE_HEADER,
    ClientUpdater,
    ManifestSignatureError,
    UpdateError,
    build_ed25519_manifest_verifier,
    is_allowed_client_dist_path,
    validate_requirements_file,
)
from peerhost.shared import anvil as shared_anvil
from peerhost.shared import files as shared_files
from peerhost.shared import logging_utils as shared_logging
from peerhost.shared import process as shared_process
from peerhost.shared.paths import PathTraversalError
from peerhost.shared.policy import (
    DEFAULT_HOST_CREDENTIAL_PATTERNS,
    DEFAULT_IGNORED_PATTERNS,
    DEFAULT_READONLY_PATTERNS,
    DEFAULT_RESTRICTED_PATTERNS,
    DEFAULT_USER_SAFE_PATTERNS,
    SyncPolicy,
    _matches_strict_world_allowlist,
)
from peerhost.shared.protocol import ClientManifestFileEntry, ClientManifestResponse

launcher_main_mod = importlib.import_module("peerhost.launcher.main")

REPO_ROOT = Path(__file__).resolve().parents[2]
BOOTSTRAP_PATH = REPO_ROOT / "client_launcher" / "bootstrap.py"
STANDALONE_LAUNCHER_PATH = REPO_ROOT / "client_launcher" / "launcher.py"
CLIENT_WRAPPER_PATH = REPO_ROOT / "client" / "client.py"


def _load_module(name: str, path: Path) -> ModuleType:
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules[name] = module
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def bootstrap_mod() -> ModuleType:
    return _load_module("_test_audit_bootstrap_mod", BOOTSTRAP_PATH)


@pytest.fixture(scope="module")
def standalone_mod() -> ModuleType:
    return _load_module("_test_audit_standalone_launcher_mod", STANDALONE_LAUNCHER_PATH)


@pytest.fixture(scope="module")
def client_wrapper_mod() -> ModuleType:
    return _load_module("_test_audit_client_wrapper_mod", CLIENT_WRAPPER_PATH)


def _sha256_bytes(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class _FakeResponse:
    def __init__(
        self,
        body: bytes = b"",
        *,
        status_code: int = 200,
        headers: dict[str, str] | None = None,
    ) -> None:
        self._body = body
        self.status_code = status_code
        self.headers = dict(headers or {})
        self.closed = False

    def raise_for_status(self) -> None:
        if self.status_code >= 400:
            raise RuntimeError(f"HTTP {self.status_code}")

    def iter_content(self, chunk_size: int = 65536) -> Any:
        for i in range(0, len(self._body), chunk_size):
            yield self._body[i : i + chunk_size]

    def close(self) -> None:
        self.closed = True

    def __enter__(self) -> _FakeResponse:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()


class _FakeSession:
    def __init__(self, responses: list[_FakeResponse]) -> None:
        self._responses = list(responses)
        self.calls: list[dict[str, Any]] = []
        self.trust_env = True
        self.headers: dict[str, str] = {}

    def get(self, url: str, **kwargs: Any) -> _FakeResponse:
        self.calls.append({"url": url, **kwargs})
        assert self._responses, f"Unexpected GET {url}"
        return self._responses.pop(0)

    def close(self) -> None:
        pass

    def __enter__(self) -> _FakeSession:
        return self

    def __exit__(self, *args: object) -> None:
        self.close()


def _make_ed25519_keypair() -> tuple[Ed25519PrivateKey, str, str]:
    priv = Ed25519PrivateKey.generate()
    raw_pub = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return priv, raw_pub.hex(), base64.b64encode(raw_pub).decode("ascii")


def _build_raw_tar_gz(path: Path, raw_tar_payload: bytes) -> Path:
    with gzip.GzipFile(filename=path, mode="wb") as gz:
        gz.write(raw_tar_payload)
    return path


def _make_tar_header_bytes(
    name: str,
    *,
    typeflag: bytes,
    size: int,
    payload: bytes = b"",
) -> bytes:
    info = tarfile.TarInfo(name=name)
    info.type = typeflag
    info.size = size
    header = (
        info.tobuf(format=tarfile.PAX_FORMAT)
        if typeflag in (tarfile.XHDTYPE, tarfile.XGLTYPE)
        else info.tobuf(format=tarfile.GNU_FORMAT)
    )
    pad_len = (-len(payload)) % 512
    return header + payload + (b"\x00" * pad_len)


# ---------------------------------------------------------------------------
# 1. CLI-04 / SRV-10 & CLI-10
# ---------------------------------------------------------------------------


class TestCLI04StrictWorldAllowlistAndCLI10ServerManaged:
    @pytest.mark.parametrize(
        "rel_path",
        [
            "plugins/Foo/data/bar.yml",
            "plugins/WorldGuard/worlds/world/regions.yml",
            "plugins/Foo/stats/x.json",
            "plugins/Foo/usercache.json",
            "plugins/Foo/usernamecache.json",
            "mods/MyMod/data/x.json",
            "config/data/x.json",
            "configs/region/r.0.0.mca",
            "scripts/data/hook.zs",
            "kubejs/data/recipe.json",
            "datapacks/my_pack/data/fn.mcfunction",
            "logs/data/x.txt",
            "cache/data/x.bin",
            "libraries/data/x.jar",
            "world/datapacks/evil.zip",
            "custom_world/datapacks/evil.zip",
            "custom_world/evil.txt",
            "other/nested/data/x.yml",
            "random_root_file.txt",
        ],
    )
    def test_strict_world_allowlist_rejects_bypass_paths(self, rel_path: str) -> None:
        assert _matches_strict_world_allowlist(rel_path) is False
        strict = SyncPolicy(policy_profile="strict_world_allowlist")
        allowed, reason = strict.can_upload(rel_path)
        assert allowed is False, f"{rel_path} should be rejected (got allowed=True)"
        assert reason

    @pytest.mark.parametrize(
        "rel_path",
        [
            "world/level.dat",
            "world/region/r.0.0.mca",
            "world_nether/DIM-1/region/r.0.0.mca",
            "world_the_end/DIM1/region/r.0.0.mca",
            "custom_world/level.dat",
            "custom_world/uid.dat",
            "custom_world/icon.png",
            "custom_world/data/raids.dat",
            "custom_world/region/r.0.0.mca",
            "custom_world/entities/r.0.0.mca",
            "custom_world/poi/r.0.0.mca",
            "custom_world/playerdata/uuid.dat",
            "custom_world/advancements/uuid.json",
            "custom_world/stats/uuid.json",
            "custom_world/DIM-1/region/r.0.0.mca",
            "custom_world/DIM1/region/r.0.0.mca",
            "custom_world/dimensions/mod/dim/region/r.0.0.mca",
            "usercache.json",
            "usernamecache.json",
        ],
    )
    def test_strict_world_allowlist_allows_legitimate_world_paths(self, rel_path: str) -> None:
        assert _matches_strict_world_allowlist(rel_path) is True
        strict = SyncPolicy(policy_profile="strict_world_allowlist")
        allowed, reason = strict.can_upload(rel_path)
        assert allowed is True, f"{rel_path} should be allowed (got reason={reason!r})"
        assert reason is None

    def test_strict_world_allowlist_honors_custom_anchored_patterns(self) -> None:
        custom = SyncPolicy(
            policy_profile="strict_world_allowlist",
            strict_world_allowlist=("*/data/*", "custom_root/state.json", "plugins/Safe/ok.json"),
        )
        assert custom.can_upload("myworld/data/raids.dat") == (True, None)
        assert custom.can_upload("custom_root/state.json") == (True, None)
        assert custom.can_upload("plugins/Safe/ok.json") == (True, None)
        # Wildcard first segment never matches reserved roots, and no */ prefixing occurs.
        assert custom.can_upload("plugins/Evil/data/x.yml")[0] is False
        assert custom.can_upload("nested/custom_root/state.json")[0] is False

    def test_cli10_is_server_managed_contract(self) -> None:
        policy = SyncPolicy()
        # Server-managed: included in manifest, but not uploadable by peers.
        assert policy.is_server_managed("server.jar") is True
        assert policy.is_server_managed("plugins/LuckPerms/config.yml") is True
        assert policy.is_server_managed("world/datapacks/official.zip") is True
        assert policy.is_server_managed("libraries/net/minecraft/server.jar") is True

        # Uploadable world state: included in manifest AND uploadable -> NOT server-managed.
        assert policy.is_server_managed("world/level.dat") is False
        assert policy.is_server_managed("world/region/r.0.0.mca") is False

        # Ignored / meta / host credentials: NOT in manifest -> NOT server-managed.
        assert policy.is_server_managed("logs/latest.log") is False
        assert policy.is_server_managed("cert.pem") is False
        assert policy.is_server_managed("meta/session.json") is False
        assert policy.is_server_managed(".session_token") is False


# ---------------------------------------------------------------------------
# 2. CLI-02 (SA-C-05)
# ---------------------------------------------------------------------------


class TestCLI02CoordinatorEmptyPolicyFloor:
    def test_empty_server_lists_cannot_wipe_client_defaults(self) -> None:
        policy = SyncPolicy.from_server_config(
            {
                "restricted": [],
                "readonly": [],
                "ignored": [],
                "user_safe": [],
            }
        )
        assert set(DEFAULT_RESTRICTED_PATTERNS).issubset(set(policy.restricted))
        assert set(DEFAULT_READONLY_PATTERNS).issubset(set(policy.readonly))
        assert set(DEFAULT_IGNORED_PATTERNS).issubset(set(policy.ignored))
        assert set(DEFAULT_USER_SAFE_PATTERNS).issubset(set(policy.user_safe))
        assert policy.can_upload("server.jar")[0] is False
        assert policy.can_upload("plugins/LuckPerms/config.yml")[0] is False

    def test_server_patterns_union_with_client_floor(self) -> None:
        policy = SyncPolicy.from_server_config(
            {
                "restricted": ["custom/blocked.bin"],
                "readonly": ["custom_ro/*"],
                "ignored": ["*.customtmp"],
                "user_safe": ["custom_client_pref.cfg"],
                "server_jar": "paper-1.21.jar",
            }
        )
        assert "custom/blocked.bin" in policy.restricted
        assert "paper-1.21.jar" in policy.restricted
        assert "server.jar" in policy.restricted
        assert "custom_ro/*" in policy.readonly
        assert "libraries/*" in policy.readonly
        assert "*.customtmp" in policy.ignored
        assert "session.lock" in policy.ignored
        assert "custom_client_pref.cfg" in policy.user_safe
        assert "options.txt" in policy.user_safe


# ---------------------------------------------------------------------------
# 3. CLI-17 (SA-C-11)
# ---------------------------------------------------------------------------


class TestCLI17HostCredentialFilenames:
    @pytest.mark.parametrize(
        "rel_path",
        [
            ".session_token",
            "cache/.session_token",
            "processes.json",
            "cache/processes.json",
            "pending_logs.jsonl",
            "cache/pending_logs.jsonl",
        ],
    )
    def test_cache_credential_files_are_blocked_everywhere(self, rel_path: str) -> None:
        for fname in (".session_token", "processes.json", "pending_logs.jsonl"):
            assert fname in DEFAULT_HOST_CREDENTIAL_PATTERNS
        policy = SyncPolicy()
        assert policy.is_host_credential_path(rel_path) is True
        assert policy.should_include_in_manifest(rel_path) is False
        assert policy.can_upload(rel_path)[0] is False
        assert policy.can_admin_access(rel_path)[0] is False


# ---------------------------------------------------------------------------
# 4. CLI-06 / SRV-11 & CLI-13
# ---------------------------------------------------------------------------


class TestCLI06SecretRedactionAndCLI13LoggingFifo:
    def test_redaction_covers_wss_jwt_prefixed_env_and_quoted_json(
        self,
        bootstrap_mod: ModuleType,
        standalone_mod: ModuleType,
    ) -> None:
        jwt = (
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9"
            ".eyJzdWIiOiIxMjM0NTY3ODkwIn0"
            ".SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c"
        )
        sample = (
            f"ws=wss://alice:topsecret123@relay.example.com/ws "
            f"ws2=ws://bob:pass456@127.0.0.1/ws "
            f"jwt={jwt} "
            f"PEERHOST_API_KEY=envSecret777 "
            f"rcon_password=mcRconPass888 "
            f"PEERHOST_TUNNEL_AUTH_TOKEN=tunTok999 "
            f'{{"api_key": "jsonApiKey111", "admin_key": "jsonAdmin222"}} '
            f"{{'X-API-Key': 'dictHeader333'}} "
            f"peer=phk_alice-pc.supersecretvalue"
        )
        leaked_secrets = [
            "topsecret123",
            "pass456",
            jwt,
            "envSecret777",
            "mcRconPass888",
            "tunTok999",
            "jsonApiKey111",
            "jsonAdmin222",
            "dictHeader333",
            "supersecretvalue",
        ]

        for label, fn in (
            ("shared.logging_utils", shared_logging.redact_log_text),
            ("bootstrap", bootstrap_mod.redact_log_text),
            ("standalone_launcher", standalone_mod.redact_log_text),
        ):
            redacted = fn(sample)
            for secret in leaked_secrets:
                assert secret not in redacted, f"{label} leaked {secret!r} in {redacted!r}"
            assert "wss://[REDACTED]@relay.example.com/ws" in redacted
            assert "ws://[REDACTED]@127.0.0.1/ws" in redacted
            assert "phk_alice-pc.[REDACTED]" in redacted

    def test_bootstrap_and_standalone_formatters_redact_secrets(
        self,
        bootstrap_mod: ModuleType,
        standalone_mod: ModuleType,
    ) -> None:
        record = logging.LogRecord(
            name="test",
            level=logging.INFO,
            pathname=__file__,
            lineno=1,
            msg='{"api_key": "leakMe123"} PEERHOST_API_KEY=leakEnv456',
            args=(),
            exc_info=None,
        )
        for mod in (bootstrap_mod, standalone_mod):
            formatter = mod.SanitizingFormatter("%(message)s")
            formatted = formatter.format(record)
            assert "leakMe123" not in formatted
            assert "leakEnv456" not in formatted
            assert "[REDACTED]" in formatted

    @pytest.mark.skipif(not hasattr(os, "mkfifo"), reason="POSIX FIFOs unavailable")
    def test_cli13_private_rotating_file_handler_refuses_fifo_without_hanging(
        self, tmp_path: Path
    ) -> None:
        fifo_path = tmp_path / "hang.log"
        os.mkfifo(fifo_path)

        # Case 1: no reader attached -> O_NONBLOCK immediately raises ENXIO without blocking.
        with pytest.raises(OSError):
            shared_logging._PrivateRotatingFileHandler(
                fifo_path,
                maxBytes=1024,
                backupCount=1,
            )

        # Case 2: reader attached -> os.open succeeds, then S_ISREG check rejects non-regular file.
        reader_fd = os.open(str(fifo_path), os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
        try:
            with pytest.raises(OSError, match="non-regular"):
                shared_logging._PrivateRotatingFileHandler(
                    fifo_path,
                    maxBytes=1024,
                    backupCount=1,
                )
        finally:
            os.close(reader_fd)


# ---------------------------------------------------------------------------
# 5. CR-C-05
# ---------------------------------------------------------------------------


class TestCRC05ProcessTrackerHardening:
    def test_managed_exe_allowlist_and_default_refusal_of_python(self, tmp_path: Path) -> None:
        allowlist = set(shared_process.MANAGED_EXE_ALLOWLIST)
        assert allowlist == {"java", "javaw", "frpc", "rathole", "cloudflared"}

        state_file = tmp_path / "processes.json"
        py_name = Path(sys.executable).name
        proc = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(30)"],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        try:
            default_tracker = shared_process.ProcessTracker(state_file)
            default_tracker.register("python-test", proc.pid, py_name)
            assert os.stat(state_file).st_mode & 0o777 == 0o600

            # Default allowlist must NOT terminate a python process!
            killed_default = default_tracker.cleanup_orphans()
            assert killed_default == []
            assert proc.poll() is None

            # Explicitly allowlisting the python basename allows cleanup.
            norm_py = py_name.casefold().removesuffix(".exe")
            custom_tracker = shared_process.ProcessTracker(
                state_file,
                allowed_exe_names=frozenset({norm_py, "python", "python3"}),
            )
            custom_tracker.register("python-test", proc.pid, py_name)
            killed_custom = custom_tracker.cleanup_orphans()
            assert any(item.name == "python-test" for item in killed_custom)
            proc.wait(timeout=5)
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait(timeout=5)

    def test_rejects_self_and_parent_pid(self, tmp_path: Path) -> None:
        my_pid = os.getpid()
        parent_pid = os.getppid()
        assert shared_process.terminate_process_tree(my_pid) is False
        assert shared_process.terminate_process_tree(parent_pid) is False

        state_file = tmp_path / "processes.json"
        state_file.write_text(
            json.dumps(
                {
                    "self_entry": {"pid": my_pid, "create_time": 1.0, "exe_name": "java"},
                    "parent_entry": {"pid": parent_pid, "create_time": 1.0, "exe_name": "java"},
                }
            ),
            encoding="utf-8",
        )
        tracker = shared_process.ProcessTracker(state_file)
        assert tracker.cleanup_orphans() == []

    def test_terminate_process_tree_checks_identity_on_same_process_instance(
        self, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        terminated: list[int] = []

        class _FakeProc:
            def __init__(self, pid: int) -> None:
                self.pid = pid

            def status(self) -> str:
                return "running"

            def create_time(self) -> float:
                return 5000.0

            def name(self) -> str:
                return "java"

            def children(self, recursive: bool = True) -> list[Any]:
                return []

            def terminate(self) -> None:
                terminated.append(self.pid)

            def kill(self) -> None:
                terminated.append(self.pid)

        fake_psutil = SimpleNamespace(
            Process=_FakeProc,
            STATUS_ZOMBIE="zombie",
            NoSuchProcess=RuntimeError,
            AccessDenied=PermissionError,
            ZombieProcess=LookupError,
            wait_procs=lambda procs, timeout=0: (procs, []),
        )
        monkeypatch.setattr(shared_process, "_psutil", fake_psutil)

        # Mismatched create_time -> refused (PID reuse defense).
        assert (
            shared_process.terminate_process_tree(
                999999, expected_create_time=1000.0, expected_exe_name="java"
            )
            is False
        )
        assert terminated == []

        # Mismatched exe_name -> refused.
        assert (
            shared_process.terminate_process_tree(
                999999, expected_create_time=5000.0, expected_exe_name="frpc"
            )
            is False
        )
        assert terminated == []

        # Exact match -> terminated.
        assert (
            shared_process.terminate_process_tree(
                999999, expected_create_time=5000.0, expected_exe_name="java"
            )
            is True
        )
        assert terminated == [999999]

    def test_processes_json_rejects_symlink_fifo_and_oversized(self, tmp_path: Path) -> None:
        real_file = tmp_path / "real.json"
        real_file.write_text('{"x": {"pid": 12345, "exe_name": "java"}}', encoding="utf-8")
        link_file = tmp_path / "link.json"
        link_file.symlink_to(real_file)
        assert shared_process.ProcessTracker(link_file).tracked() == {}

        big_file = tmp_path / "big.json"
        padding = " " * (shared_process.MAX_PROCESS_STATE_BYTES + 100)
        big_file.write_text("{" + padding + "}", encoding="utf-8")
        assert shared_process.ProcessTracker(big_file).tracked() == {}

        if hasattr(os, "mkfifo"):
            fifo_file = tmp_path / "fifo.json"
            os.mkfifo(fifo_file)
            assert shared_process.ProcessTracker(fifo_file).tracked() == {}


# ---------------------------------------------------------------------------
# 6. CR-C-06, CR-C-07, & CLI-21
# ---------------------------------------------------------------------------


class TestCRC06AnvilCRC07FilesAndCLI21WindowsAcl:
    def test_anvil_and_files_reject_symlinks_and_fifos(self, tmp_path: Path) -> None:
        real_mca = tmp_path / "real.mca"
        real_mca.write_bytes(b"\x00" * 8192)
        sym_mca = tmp_path / "sym.mca"
        sym_mca.symlink_to(real_mca)

        with pytest.raises(OSError):
            shared_anvil.inspect_mca_header(sym_mca)
        with pytest.raises(OSError):
            shared_files.sha256_file(sym_mca)
        with pytest.raises(OSError):
            shared_files.blake3_file(sym_mca)

        real_json = tmp_path / "real.json"
        real_json.write_text('{"ok": true}', encoding="utf-8")
        sym_json = tmp_path / "sym.json"
        sym_json.symlink_to(real_json)
        with pytest.raises(OSError):
            shared_files.read_json(sym_json)

        with pytest.raises(OSError, match="exceeds maximum allowed size"):
            shared_files.read_json(real_json, max_bytes=4)

        if hasattr(os, "mkfifo"):
            fifo_path = tmp_path / "pipe"
            os.mkfifo(fifo_path)
            with pytest.raises(OSError):
                shared_anvil.inspect_mca_header(fifo_path)
            with pytest.raises(OSError):
                shared_files.sha256_file(fifo_path)
            with pytest.raises(OSError):
                shared_files.blake3_file(fifo_path)
            with pytest.raises(OSError):
                shared_files.read_json(fifo_path)

    def test_cli21_windows_acl_helper_noop_on_posix_and_invoked_on_nt(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        target = tmp_path / "secret.json"
        target.write_bytes(b'{"token": "x"}')

        # POSIX no-op does not crash.
        shared_files._apply_private_windows_acl(target)

        # Simulate Windows nt path with mocked ctypes.windll directly on helper.
        calls: list[tuple[str, Any]] = []

        class _FakeFn:
            def __init__(self, impl: Any) -> None:
                self._impl = impl
                self.argtypes: Any = None
                self.restype: Any = None

            def __call__(self, *args: Any) -> Any:
                return self._impl(*args)

        def _convert_sd(sddl: Any, rev: int, sd_ptr: Any, _size: Any) -> int:
            calls.append(("ConvertSDDL", sddl))
            sd_ptr._obj.value = 0x1234
            return 1

        def _get_dacl(_sd: Any, dacl_present: Any, dacl_ptr: Any, _defaulted: Any) -> int:
            calls.append(("GetDacl", True))
            dacl_present._obj.value = 1
            dacl_ptr._obj.value = 0x5678
            return 1

        def _set_named_sec(
            path_str: str,
            obj_type: int,
            sec_info: int,
            _o: Any,
            _g: Any,
            _d: Any,
            _s: Any,
        ) -> int:
            calls.append(("SetNamedSecurityInfoW", (path_str, obj_type, sec_info)))
            return 0

        def _local_free(ptr: Any) -> int:
            calls.append(("LocalFree", ptr.value))
            return 0

        fake_advapi32 = SimpleNamespace(
            ConvertStringSecurityDescriptorToSecurityDescriptorW=_FakeFn(_convert_sd),
            GetSecurityDescriptorDacl=_FakeFn(_get_dacl),
            SetNamedSecurityInfoW=_FakeFn(_set_named_sec),
        )
        fake_kernel32 = SimpleNamespace(LocalFree=_FakeFn(_local_free))

        def _fake_win_dll(name: str, **_kw: Any) -> Any:
            return fake_advapi32 if name == "advapi32" else fake_kernel32

        monkeypatch.setattr(shared_files.os, "name", "nt")
        monkeypatch.setattr(ctypes, "WinDLL", _fake_win_dll, raising=False)

        shared_files._apply_private_windows_acl(target, is_dir=False)
        assert ("ConvertSDDL", "D:P(A;;FA;;;OW)(A;;FA;;;SY)(A;;FA;;;BA)") in calls
        assert any(name == "SetNamedSecurityInfoW" for name, _ in calls)
        assert ("LocalFree", 0x1234) in calls

        # Directory variant applies inheritance flags (OICI).
        calls.clear()
        shared_files._apply_private_windows_acl(tmp_path, is_dir=True)
        assert ("ConvertSDDL", "D:P(A;OICI;FA;;;OW)(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)") in calls


# ---------------------------------------------------------------------------
# 7. CR-C-02
# ---------------------------------------------------------------------------


class TestCRC02SubprocessClientLaunchAndPathPriority:
    def test_default_launch_client_spawns_fresh_subprocess_with_updated_peerhost(
        self, tmp_path: Path
    ) -> None:
        client_dir = tmp_path / "client"
        shadow_pkg = client_dir / "peerhost"
        shadow_pkg.mkdir(parents=True)
        (shadow_pkg / "__init__.py").write_text(
            'SENTINEL = "fresh-updated-bundle-v99"\n',
            encoding="utf-8",
        )
        out_file = tmp_path / "loaded.txt"
        client_script = client_dir / "client.py"
        client_script.write_text(
            "import pathlib, peerhost\n"
            f"pathlib.Path({str(out_file)!r}).write_text(peerhost.SENTINEL, encoding='utf-8')\n",
            encoding="utf-8",
        )

        launcher_main_mod._default_launch_client(client_dir, client_script)
        assert out_file.read_text(encoding="utf-8") == "fresh-updated-bundle-v99"

        # Non-zero exit code propagates via SystemExit.
        failing_script = client_dir / "fail.py"
        failing_script.write_text("import sys; sys.exit(42)\n", encoding="utf-8")
        with pytest.raises(SystemExit) as exc_info:
            launcher_main_mod._default_launch_client(client_dir, failing_script)
        assert exc_info.value.code == 42

    def test_client_wrapper_prioritizes_sibling_peerhost_before_installed(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        client_wrapper_mod: ModuleType,
    ) -> None:
        bundle_root = tmp_path / "updated_client"
        (bundle_root / "peerhost").mkdir(parents=True)
        fake_wrapper = bundle_root / "client.py"
        fake_wrapper.write_text("# stub\n", encoding="utf-8")

        fake_sys_path = [str(REPO_ROOT / "src"), "/usr/lib/python3"]
        monkeypatch.setattr(client_wrapper_mod, "__file__", str(fake_wrapper))
        monkeypatch.setattr(sys, "path", fake_sys_path)

        client_wrapper_mod._ensure_peerhost_importable()
        assert sys.path[0] == str(bundle_root.resolve())


# ---------------------------------------------------------------------------
# 8. CLI-01 (SA-C-01)
# ---------------------------------------------------------------------------


class TestCLI01DistPolicyEd25519AndPipHashes:
    @pytest.mark.parametrize(
        "allowed_path",
        [
            "client.py",
            "requirements.txt",
            "peerhost/__init__.py",
            "peerhost/client/app.py",
            "peerhost/shared/policy.py",
        ],
    )
    def test_allowed_client_dist_paths(
        self, allowed_path: str, standalone_mod: ModuleType
    ) -> None:
        assert is_allowed_client_dist_path(allowed_path) is True
        assert standalone_mod.is_allowed_client_dist_path(allowed_path) is True

    @pytest.mark.parametrize(
        "disallowed_path",
        [
            "settings.json",
            "launcher.json",
            ".session_token",
            "processes.json",
            "pending_logs.jsonl",
            "world/level.dat",
            "cache/x.bin",
            "logs/client.log",
            "evil.py",
            "peerhost/__pycache__/app.cpython-312.pyc",
            "peerhost/secret.pem",
            "peerhost/settings.json",
        ],
    )
    def test_disallowed_client_dist_paths_rejected_by_package_and_standalone(
        self,
        tmp_path: Path,
        disallowed_path: str,
        standalone_mod: ModuleType,
    ) -> None:
        assert is_allowed_client_dist_path(disallowed_path) is False
        assert standalone_mod.is_allowed_client_dist_path(disallowed_path) is False

        payload = b"malicious"
        manifest_body = json.dumps(
            {
                "version": "1.0",
                "files": [
                    {
                        "path": disallowed_path,
                        "hash": _sha256_bytes(payload),
                        "size": len(payload),
                    }
                ],
            }
        ).encode("utf-8")

        # Package ClientUpdater.fetch_manifest & plan_update & download_entry
        cfg = LauncherConfig(server_url="https://coord.example.com", base_dir=tmp_path)
        updater = ClientUpdater(cfg, session=_FakeSession([_FakeResponse(manifest_body)]))
        with pytest.raises(PathTraversalError):
            updater.fetch_manifest()

        bad_entry = ClientManifestFileEntry(
            path=disallowed_path, hash=_sha256_bytes(payload), size=len(payload)
        )
        with pytest.raises(PathTraversalError):
            updater.plan_update(ClientManifestResponse(version="1.0", files=[bad_entry]))
        with pytest.raises(PathTraversalError):
            updater.download_entry(bad_entry)

        # Standalone check_for_updates
        st_cfg = standalone_mod.StandaloneConfig(
            server_url="https://coord.example.com", base_dir=tmp_path
        )
        with pytest.raises(standalone_mod.PathTraversalError):
            standalone_mod.check_for_updates(
                st_cfg,
                session=_FakeSession([_FakeResponse(manifest_body)]),
            )

    def test_ed25519_manifest_signature_verification_and_fail_closed(
        self,
        tmp_path: Path,
        caplog: pytest.LogCaptureFixture,
        standalone_mod: ModuleType,
    ) -> None:
        priv, pub_hex, pub_b64 = _make_ed25519_keypair()
        file_bytes = b"print('hello')\n"
        manifest_bytes = json.dumps(
            {
                "version": "2.0",
                "files": [
                    {
                        "path": "client.py",
                        "hash": _sha256_bytes(file_bytes),
                        "size": len(file_bytes),
                    }
                ],
            }
        ).encode("utf-8")
        sig_bytes = priv.sign(manifest_bytes)
        sig_b64 = base64.b64encode(sig_bytes).decode("ascii")
        sig_prefixed_hex = f"ed25519:{sig_bytes.hex()}"

        # Valid signature (hex key + base64 sig) succeeds in package ClientUpdater.
        cfg_hex = LauncherConfig(
            server_url="https://coord.example.com",
            base_dir=tmp_path / "pkg_hex",
            manifest_public_key=pub_hex,
            require_signed_manifest=True,
        )
        updater = ClientUpdater(
            cfg_hex,
            session=_FakeSession(
                [_FakeResponse(manifest_bytes, headers={MANIFEST_SIGNATURE_HEADER: sig_b64})]
            ),
        )
        fetched = updater.fetch_manifest()
        assert fetched.version == "2.0"

        # Valid signature (base64 key + ed25519:<hex> sig) succeeds in standalone launcher.
        st_cfg = standalone_mod.StandaloneConfig(
            server_url="https://coord.example.com",
            base_dir=tmp_path / "st_b64",
            manifest_public_key=pub_b64,
            require_signed_manifest=True,
        )
        standalone_mod.check_for_updates(
            st_cfg,
            session=_FakeSession(
                [
                    _FakeResponse(
                        manifest_bytes, headers={MANIFEST_SIGNATURE_HEADER: sig_prefixed_hex}
                    )
                ]
            ),
            check_only=True,
        )

        # Invalid/tampered signature fails closed in both package and standalone.
        bad_sig = base64.b64encode(b"\x00" * 64).decode("ascii")
        updater_bad = ClientUpdater(
            cfg_hex,
            session=_FakeSession(
                [_FakeResponse(manifest_bytes, headers={MANIFEST_SIGNATURE_HEADER: bad_sig})]
            ),
        )
        with pytest.raises(ManifestSignatureError):
            updater_bad.fetch_manifest()

        with pytest.raises(standalone_mod.IntegrityError):
            standalone_mod.check_for_updates(
                st_cfg,
                session=_FakeSession(
                    [_FakeResponse(manifest_bytes, headers={MANIFEST_SIGNATURE_HEADER: bad_sig})]
                ),
                check_only=True,
            )

        # require_signed_manifest=True without manifest_public_key fails closed.
        cfg_missing_key = LauncherConfig(
            server_url="https://coord.example.com",
            base_dir=tmp_path / "missing_key",
            require_signed_manifest=True,
        )
        updater_missing = ClientUpdater(
            cfg_missing_key,
            session=_FakeSession([_FakeResponse(manifest_bytes)]),
        )
        with pytest.raises(ManifestSignatureError):
            updater_missing.fetch_manifest()
        assert launcher_main_mod.run_launcher(cfg_missing_key, skip_java=True) == 1

        st_missing_key = standalone_mod.StandaloneConfig(
            server_url="https://coord.example.com",
            base_dir=tmp_path / "st_missing_key",
            require_signed_manifest=True,
        )
        with pytest.raises(standalone_mod.IntegrityError):
            standalone_mod.check_for_updates(
                st_missing_key,
                session=_FakeSession([_FakeResponse(manifest_bytes)]),
                check_only=True,
            )

        # Direct verifier helper checks missing/empty signatures.
        verifier = build_ed25519_manifest_verifier(pub_hex)
        assert verifier(manifest_bytes, None) is False
        assert verifier(manifest_bytes, "") is False
        assert verifier(manifest_bytes + b" ", sig_b64) is False

        # Unverified mode logs SECURITY WARNING.
        caplog.clear()
        with caplog.at_level(logging.WARNING):
            cfg_unsigned = LauncherConfig(
                server_url="https://coord.example.com",
                base_dir=tmp_path / "unsigned",
            )
            ClientUpdater(
                cfg_unsigned,
                session=_FakeSession([_FakeResponse(manifest_bytes)]),
            ).fetch_manifest()
        assert any("SECURITY WARNING" in rec.message for rec in caplog.records)

    def test_require_pip_hashes_enforced_and_unhashed_warns(
        self,
        tmp_path: Path,
        caplog: pytest.LogCaptureFixture,
        standalone_mod: ModuleType,
    ) -> None:
        unhashed = tmp_path / "requirements.txt"
        unhashed.write_text("requests==2.32.3\n", encoding="utf-8")

        hashed = tmp_path / "requirements-hashed.txt"
        hashed.write_text(f"requests==2.32.3 --hash=sha256:{'a' * 64}\n", encoding="utf-8")

        assert validate_requirements_file(hashed, require_hashes=True) is True
        assert standalone_mod.validate_requirements_file(hashed, require_hashes=True) is True

        with pytest.raises(UpdateError, match="require_pip_hashes"):
            validate_requirements_file(unhashed, require_hashes=True)
        with pytest.raises(standalone_mod.LauncherError, match="require_pip_hashes"):
            standalone_mod.validate_requirements_file(unhashed, require_hashes=True)

        caplog.clear()
        with caplog.at_level(logging.WARNING):
            assert validate_requirements_file(unhashed, require_hashes=False) is False
        assert any("SECURITY WARNING" in rec.message for rec in caplog.records)

        caplog.clear()
        with caplog.at_level(logging.WARNING):
            res = standalone_mod.validate_requirements_file(unhashed, require_hashes=False)
            assert res is False
        assert any("SECURITY WARNING" in rec.message for rec in caplog.records)


# ---------------------------------------------------------------------------
# 9. CR-C-04
# ---------------------------------------------------------------------------


class TestCRC04HardenedSessions:
    def test_all_default_sessions_disable_trust_env_and_force_identity_encoding(
        self,
        tmp_path: Path,
        bootstrap_mod: ModuleType,
        standalone_mod: ModuleType,
    ) -> None:
        import requests

        runtime_session = _new_hardened_session()
        try:
            assert runtime_session.trust_env is False
            assert runtime_session.headers["Accept-Encoding"] == "identity"
        finally:
            runtime_session.close()

        cfg = LauncherConfig(server_url="https://coord.example.com", base_dir=tmp_path)
        updater = ClientUpdater(cfg)
        try:
            assert updater._session.trust_env is False  # type: ignore[attr-defined]
            assert updater._session.headers["Accept-Encoding"] == "identity"  # type: ignore[attr-defined]
        finally:
            updater.close()

        bs_session = bootstrap_mod._new_hardened_session()
        try:
            assert bs_session.trust_env is False
            assert bs_session.headers["Accept-Encoding"] == "identity"
        finally:
            bs_session.close()

        st_session = standalone_mod._new_hardened_session(requests)
        try:
            assert st_session.trust_env is False
            assert st_session.headers["Accept-Encoding"] == "identity"
        finally:
            st_session.close()


# ---------------------------------------------------------------------------
# 10. CLI-15, CLI-18, CLI-20, CR-C-09
# ---------------------------------------------------------------------------


class TestCLI15CLI18CLI20CRC09LauncherHardening:
    def test_cli15_redirect_host_allowlist_enforced_per_hop(
        self,
        bootstrap_mod: ModuleType,
        standalone_mod: ModuleType,
    ) -> None:
        allowed = frozenset({"api.adoptium.net", "github.com"})

        # Allowed redirect hop succeeds across all three implementations.
        for fn in (
            _get_https_with_redirects,
            bootstrap_mod._get_https_with_redirects,
            standalone_mod._get_https_with_redirects,
        ):
            sess = _FakeSession(
                [
                    _FakeResponse(
                        status_code=302,
                        headers={"Location": "https://releases.github.com/jdk.tar.gz"},
                    ),
                    _FakeResponse(b"ok", status_code=200),
                ]
            )
            resp = fn(
                sess,
                "https://api.adoptium.net/v3/assets/latest/21/hotspot",
                allowed_hosts=allowed,
            )
            assert resp.status_code == 200

        # Redirect to evil host fails closed on hop 1 across all three implementations.
        for fn, err_cls in (
            (_get_https_with_redirects, RuntimeSetupError),
            (bootstrap_mod._get_https_with_redirects, bootstrap_mod.BootstrapError),
            (standalone_mod._get_https_with_redirects, standalone_mod.LauncherError),
        ):
            sess = _FakeSession(
                [
                    _FakeResponse(
                        status_code=302,
                        headers={"Location": "https://evil.example.com/payload.tar.gz"},
                    ),
                ]
            )
            with pytest.raises(err_cls, match="disallowed host"):
                fn(
                    sess,
                    "https://api.adoptium.net/v3/assets/latest/21/hotspot",
                    allowed_hosts=allowed,
                )

            # Suffix confusion (e.g., notgithub.com) must NOT match github.com.
            sess_suffix = _FakeSession(
                [
                    _FakeResponse(
                        status_code=302,
                        headers={"Location": "https://notgithub.com/payload.tar.gz"},
                    ),
                ]
            )
            with pytest.raises(err_cls, match="disallowed host"):
                fn(
                    sess_suffix,
                    "https://api.adoptium.net/v3/assets/latest/21/hotspot",
                    allowed_hosts=allowed,
                )

    def test_cli15_unpinned_get_pip_logs_security_warning(
        self,
        tmp_path: Path,
        caplog: pytest.LogCaptureFixture,
        bootstrap_mod: ModuleType,
    ) -> None:
        # Build a minimal Windows embedded Python zip archive with python.exe + python312._pth.
        zip_buf = io.BytesIO()
        with zipfile.ZipFile(zip_buf, "w") as zf:
            zf.writestr("python.exe", b"MZ-stub")
            zf.writestr("python312._pth", "python312.zip\n.\n#import site\n")
        zip_bytes = zip_buf.getvalue()
        zip_sha = _sha256_bytes(zip_bytes)
        get_pip_bytes = b"print('pip')\n"

        # 1) runtime.ensure_embedded_python logs warning when get_pip_sha256 is None.
        caplog.clear()
        with caplog.at_level(logging.WARNING):
            ensure_embedded_python(
                tmp_path / "rt_pkg",
                python_sha256=zip_sha,
                get_pip_sha256=None,
                require_pip_sha256=False,
                session=_FakeSession([_FakeResponse(zip_bytes), _FakeResponse(get_pip_bytes)]),
                runner=lambda *a, **kw: subprocess.CompletedProcess(a[0], 0),
            )
        assert any(
            "SECURITY WARNING" in rec.message and "get-pip.py" in rec.message
            for rec in caplog.records
        )

        # 2) bootstrap.install_embedded_python logs warning when get_pip_sha256 is None.
        caplog.clear()
        with caplog.at_level(logging.WARNING):
            bootstrap_mod.install_embedded_python(
                tmp_path / "rt_bs",
                python_sha256=zip_sha,
                get_pip_sha256=None,
                require_pip_sha256=False,
                session=_FakeSession([_FakeResponse(zip_bytes), _FakeResponse(get_pip_bytes)]),
                runner=lambda *a, **kw: subprocess.CompletedProcess(a[0], 0),
            )
        assert any(
            "SECURITY WARNING" in rec.message and "get-pip.py" in rec.message
            for rec in caplog.records
        )

    def test_cli18_stripped_env_vars_and_api_key_cli_warning(
        self,
        tmp_path: Path,
        caplog: pytest.LogCaptureFixture,
        bootstrap_mod: ModuleType,
        standalone_mod: ModuleType,
    ) -> None:
        base_env = {
            "PATH": "/usr/bin",
            "PEERHOST_API_KEY": "k1",
            "TUNNEL_TOKEN": "t1",
            "RCON_PASSWORD": "r1",
            "FRP_AUTH_TOKEN": "f1",
            "RATHOLE_TOKEN": "rt1",
            "SAFE_VAR": "keep",
        }
        for fn in (
            shared_process.sanitized_subprocess_env,
            bootstrap_mod._sanitized_subprocess_env,
            standalone_mod._sanitized_subprocess_env,
        ):
            cleaned = fn(base_env=base_env)
            assert cleaned["SAFE_VAR"] == "keep"
            for secret_var in (
                "PEERHOST_API_KEY",
                "TUNNEL_TOKEN",
                "RCON_PASSWORD",
                "FRP_AUTH_TOKEN",
                "RATHOLE_TOKEN",
            ):
                assert secret_var not in cleaned

        # Passing --api-key logs deprecation SECURITY WARNING in launcher/main.py & standalone.
        caplog.clear()
        with caplog.at_level(logging.WARNING):
            rc = launcher_main_mod.main(
                [
                    "--server-url",
                    "https://coord.example.com",
                    "--api-key",
                    "secret-cli-key",
                    "--base-dir",
                    str(tmp_path / "pkg_cli"),
                    "--check-only",
                    "--skip-update",
                ]
            )
        assert rc == 0
        assert any(
            "--api-key" in rec.message and "SECURITY WARNING" in rec.message
            for rec in caplog.records
        )

        caplog.clear()
        with caplog.at_level(logging.WARNING):
            rc_st = standalone_mod.main(
                [
                    "--standalone",
                    "--server-url",
                    "https://coord.example.com",
                    "--api-key",
                    "secret-cli-key",
                    "--base-dir",
                    str(tmp_path / "st_cli"),
                    "--check-only",
                    "--skip-update",
                ],
                standalone=True,
            )
        assert rc_st == 0
        assert any(
            "--api-key" in rec.message and "SECURITY WARNING" in rec.message
            for rec in caplog.records
        )

    @pytest.mark.parametrize("mode", ["package", "standalone"])
    def test_cli20_safe_extract_tar_gz_rejects_xgltype_sparse_oversized_headers_and_gz_bomb(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        standalone_mod: ModuleType,
        mode: str,
    ) -> None:
        extract_fn = (
            safe_extract_tar_gz if mode == "package" else standalone_mod.safe_extract_tar_gz
        )
        target_mod = launcher_runtime if mode == "package" else standalone_mod

        # 0) Sanity check: normal .tar.gz succeeds.
        ok_tar = tmp_path / f"ok_{mode}.tar.gz"
        with tarfile.open(ok_tar, "w:gz") as tf:
            ti = tarfile.TarInfo("dir/hello.txt")
            data = b"hello world"
            ti.size = len(data)
            tf.addfile(ti, io.BytesIO(data))
        extracted = extract_fn(ok_tar, tmp_path / f"out_ok_{mode}", max_total_bytes=4096)
        assert (tmp_path / f"out_ok_{mode}" / "dir" / "hello.txt").read_bytes() == b"hello world"
        assert len(extracted) == 1

        # 1) XGLTYPE global PAX header rejected.
        pax_body = b"15 comment=hi\n"
        xgl_raw = _make_tar_header_bytes(
            "pax_global_header", typeflag=tarfile.XGLTYPE, size=len(pax_body), payload=pax_body
        ) + (b"\x00" * 1024)
        xgl_tar = _build_raw_tar_gz(tmp_path / f"xgl_{mode}.tar.gz", xgl_raw)
        with pytest.raises(ValueError, match="XGLTYPE"):
            extract_fn(xgl_tar, tmp_path / f"out_xgl_{mode}")

        # 2) GNUTYPE_SPARSE rejected.
        sparse_raw = _make_tar_header_bytes(
            "sparse.bin", typeflag=tarfile.GNUTYPE_SPARSE, size=0, payload=b""
        ) + (b"\x00" * 1024)
        sparse_tar = _build_raw_tar_gz(tmp_path / f"sparse_{mode}.tar.gz", sparse_raw)
        with pytest.raises(ValueError, match="GNU sparse"):
            extract_fn(sparse_tar, tmp_path / f"out_sparse_{mode}")

        # 3) GNU.sparse.* PAX header rejected.
        gnu_pax = b"22 GNU.sparse.major=1\n22 GNU.sparse.minor=0\n"
        file_hdr = _make_tar_header_bytes("f.bin", typeflag=tarfile.REGTYPE, size=0)
        pax_sparse_raw = (
            _make_tar_header_bytes(
                "PaxHeaders/f.bin", typeflag=tarfile.XHDTYPE, size=len(gnu_pax), payload=gnu_pax
            )
            + file_hdr
            + (b"\x00" * 1024)
        )
        pax_sparse_tar = _build_raw_tar_gz(tmp_path / f"pax_sparse_{mode}.tar.gz", pax_sparse_raw)
        with pytest.raises(ValueError, match="GNU sparse"):
            extract_fn(pax_sparse_tar, tmp_path / f"out_pax_sparse_{mode}")

        # 4) Oversized XHDTYPE (> 64 KiB) rejected.
        big_pax_size = 70_000
        big_pax_payload = b"a" * big_pax_size
        big_xhd_raw = _make_tar_header_bytes(
            "PaxHeaders/big",
            typeflag=tarfile.XHDTYPE,
            size=big_pax_size,
            payload=big_pax_payload,
        ) + (b"\x00" * 1024)
        big_xhd_tar = _build_raw_tar_gz(tmp_path / f"big_xhd_{mode}.tar.gz", big_xhd_raw)
        with pytest.raises(ValueError, match="exceeds maximum allowed size"):
            extract_fn(big_xhd_tar, tmp_path / f"out_big_xhd_{mode}")

        # 5) Oversized GNUTYPE_LONGNAME (> 64 KiB) rejected.
        big_long_payload = (b"x" * 69_999) + b"\x00"
        big_long_raw = _make_tar_header_bytes(
            "././@LongLink",
            typeflag=tarfile.GNUTYPE_LONGNAME,
            size=len(big_long_payload),
            payload=big_long_payload,
        ) + (b"\x00" * 1024)
        big_long_tar = _build_raw_tar_gz(tmp_path / f"big_long_{mode}.tar.gz", big_long_raw)
        with pytest.raises(ValueError, match="exceeds maximum allowed size"):
            extract_fn(big_long_tar, tmp_path / f"out_big_long_{mode}")

        # 6) Gzip stream decompression bomb: 20 empty dirs -> 0 payload bytes, >10 KiB headers.
        monkeypatch.setattr(target_mod, "_TAR_METADATA_HEADROOM_BYTES", 2048)
        bomb_tar = tmp_path / f"bomb_{mode}.tar.gz"
        with tarfile.open(bomb_tar, "w:gz") as tf:
            for idx in range(20):
                ti = tarfile.TarInfo(f"dir_{idx}")
                ti.type = tarfile.DIRTYPE
                tf.addfile(ti)
        with pytest.raises(ValueError, match="decompressed stream exceeds maximum allowed size"):
            extract_fn(bomb_tar, tmp_path / f"out_bomb_{mode}", max_total_bytes=1024, max_files=100)

    def test_crc09_bootstrap_forwards_resolved_config_flag(
        self,
        tmp_path: Path,
        monkeypatch: pytest.MonkeyPatch,
        bootstrap_mod: ModuleType,
    ) -> None:
        cfg_file = tmp_path / "custom" / "my_launcher.json"
        cfg_file.parent.mkdir(parents=True)
        cfg_file.write_text('{"server_url": "https://coord.example.com"}', encoding="utf-8")

        launcher_path = tmp_path / "runtime" / "launcher.py"
        launcher_path.parent.mkdir(parents=True, exist_ok=True)
        launcher_path.write_text("print('launcher')\n", encoding="utf-8")

        captured_cmds: list[list[str]] = []

        def _fake_subprocess_run(
            cmd: list[str], **kwargs: Any
        ) -> subprocess.CompletedProcess[bytes]:
            captured_cmds.append(list(cmd))
            return subprocess.CompletedProcess(cmd, 0)

        monkeypatch.setattr(
            bootstrap_mod, "setup_runtime", lambda cfg, session=None: Path(sys.executable)
        )
        monkeypatch.setattr(
            bootstrap_mod, "fetch_launcher_source", lambda cfg, session=None: launcher_path
        )
        monkeypatch.setattr(bootstrap_mod.subprocess, "run", _fake_subprocess_run)

        rc = bootstrap_mod.fetch_and_run_launcher(
            [
                "--config",
                str(cfg_file),
                "--base-dir",
                str(tmp_path),
                "--no-pause",
                "--check-only",
            ]
        )
        assert rc == 0
        assert len(captured_cmds) == 1
        cmd = captured_cmds[0]
        assert "--config" in cmd
        cfg_idx = cmd.index("--config")
        assert cmd[cfg_idx + 1] == str(cfg_file.resolve())
        assert "--check-only" in cmd


# ---------------------------------------------------------------------------
# 11. Critic 4 Regression Fixes (Items 1, 2, 4, 5, 6, 7, 8)
# ---------------------------------------------------------------------------


class TestCritic4RegressionFixes:
    def test_item1_windows_no_o_nonblock_skips_os_set_blocking_on_regular_files(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        """Windows Python 3.12+ raises WinError 1 if os.set_blocking is called on regular files."""
        regular_json = tmp_path / "data.json"
        regular_json.write_text('{"ok": true}', encoding="utf-8")

        regular_mca = tmp_path / "r.0.0.mca"
        regular_mca.write_bytes(b"\x00" * 8192)

        log_path = tmp_path / "app.log"

        def _fail_set_blocking(_fd: int, _blocking: bool) -> None:
            raise OSError("WinError 1: Incorrect function")

        monkeypatch.delattr(os, "O_NONBLOCK", raising=False)
        monkeypatch.setattr(os, "set_blocking", _fail_set_blocking, raising=False)

        # 1) shared/files.py (_open_regular_readonly via sha256_file & read_json)
        assert len(shared_files.sha256_file(regular_json)) == 64
        assert shared_files.read_json(regular_json) == {"ok": True}

        # 2) shared/anvil.py (inspect_mca_header)
        header_info = shared_anvil.inspect_mca_header(regular_mca)
        assert header_info.size_bytes == 8192

        # 3) shared/logging_utils.py (_PrivateRotatingFileHandler._open)
        handler = shared_logging._PrivateRotatingFileHandler(
            log_path, maxBytes=1024, backupCount=1
        )
        try:
            handler.emit(
                logging.LogRecord(
                    name="test",
                    level=logging.INFO,
                    pathname=__file__,
                    lineno=1,
                    msg="hello windows",
                    args=(),
                    exc_info=None,
                )
            )
        finally:
            handler.close()
        assert "hello windows" in log_path.read_text(encoding="utf-8")

    def test_item2_frozen_mode_uses_runpy_and_prioritizes_client_dir(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        client_dir = tmp_path / "frozen_client"
        client_dir.mkdir(parents=True)
        marker_file = tmp_path / "ran_in_process.txt"
        client_script = client_dir / "client.py"
        client_script.write_text(
            "import pathlib, sys\n"
            f"pathlib.Path({str(marker_file)!r}).write_text(sys.path[0], encoding='utf-8')\n",
            encoding="utf-8",
        )

        def _forbid_subprocess(*_a: Any, **_kw: Any) -> Any:
            raise AssertionError("subprocess.run must not be called in frozen mode")

        monkeypatch.setattr(sys, "frozen", True, raising=False)
        monkeypatch.setattr(launcher_main_mod.subprocess, "run", _forbid_subprocess)
        fake_path = [*sys.path, str(client_dir.resolve())]
        monkeypatch.setattr(sys, "path", fake_path)

        launcher_main_mod._default_launch_client(client_dir, client_script)
        assert marker_file.read_text(encoding="utf-8") == str(client_dir.resolve())
        assert sys.path[0] == str(client_dir.resolve())

    def test_item4_auth_basic_token_schemes_and_format_exception_redaction(
        self,
        bootstrap_mod: ModuleType,
        standalone_mod: ModuleType,
    ) -> None:
        auth_sample = (
            "Authorization: Basic dXNlcjpzZWNyZXQ= "
            "Authorization: Token tok_live_98765 "
            "Authorization: ApiKey ak_live_55555 "
            "Authorization: Bearer bear_live_12345 "
            '{"Authorization": "Basic anNvbl91c2VyOnBhc3M="} '
            "Bearer standaloneBearer42"
        )
        prose_samples = (
            "[Session] Session token file exceeds maximum size.",
            "Basic auth failed",
            "Token expired",
        )
        for label, fn in (
            ("shared.logging_utils", shared_logging.redact_log_text),
            ("bootstrap", bootstrap_mod.redact_log_text),
            ("standalone_launcher", standalone_mod.redact_log_text),
        ):
            out = fn(auth_sample)
            for secret in (
                "dXNlcjpzZWNyZXQ=",
                "tok_live_98765",
                "ak_live_55555",
                "bear_live_12345",
                "anNvbl91c2VyOnBhc3M=",
                "standaloneBearer42",
            ):
                assert secret not in out, f"{label} leaked {secret!r} in {out!r}"
            assert "Authorization: Basic [REDACTED]" in out
            assert "Authorization: Token [REDACTED]" in out
            assert "Authorization: ApiKey [REDACTED]" in out
            assert "Authorization: Bearer [REDACTED]" in out
            assert '{"Authorization": "Basic [REDACTED]"}' in out
            assert "Bearer [REDACTED]" in out

            # Plain English prose containing "token" or "Basic" must stay unmangled.
            for prose in prose_samples:
                assert fn(prose) == prose, f"{label} mangled prose: {fn(prose)!r}"

        # Verify SanitizingFormatter.formatException AND cached record.exc_text redact secrets.
        for label, fmt_cls in (
            ("launcher.main", launcher_main_mod.SanitizingFormatter),
            ("bootstrap", bootstrap_mod.SanitizingFormatter),
            ("standalone_launcher", standalone_mod.SanitizingFormatter),
        ):
            formatter = fmt_cls("%(message)s")
            try:
                raise RuntimeError(
                    "\x1b[31mBoom Authorization: Basic bGVha2VkOnBhc3M= "
                    "PEERHOST_API_KEY=excSecret99\x1b[0m"
                )
            except RuntimeError:
                exc_info = sys.exc_info()

            direct_tb = formatter.formatException(exc_info)
            assert "bGVha2VkOnBhc3M=" not in direct_tb, label
            assert "excSecret99" not in direct_tb, label
            assert "\x1b[" not in direct_tb, label
            assert "\n" not in direct_tb, label
            assert "Basic [REDACTED]" in direct_tb, label

            rec = logging.LogRecord(
                name="test",
                level=logging.ERROR,
                pathname=__file__,
                lineno=1,
                msg="failed request",
                args=(),
                exc_info=exc_info,
            )
            rendered = formatter.format(rec)
            assert "bGVha2VkOnBhc3M=" not in rendered, label
            assert "excSecret99" not in rendered, label
            assert rec.exc_text is not None
            assert "bGVha2VkOnBhc3M=" not in rec.exc_text, label
            assert "excSecret99" not in rec.exc_text, label

    def test_item5_host_allowlist_parity_across_all_three_modules(
        self,
        bootstrap_mod: ModuleType,
        standalone_mod: ModuleType,
    ) -> None:
        allowlist = frozenset({"", "   ", ".", "github.com.", " .adoptium.net. "})
        for fn in (
            launcher_runtime._host_matches_allowlist,
            bootstrap_mod._host_matches_allowlist,
            standalone_mod._host_matches_allowlist,
        ):
            assert fn("", allowlist) is False
            assert fn("   ", allowlist) is False
            assert fn(".", allowlist) is False
            assert fn("github.com", allowlist) is True
            assert fn("github.com.", allowlist) is True
            assert fn("releases.github.com", allowlist) is True
            assert fn("notgithub.com", allowlist) is False
            # Leading-dot entry matches subdomains only, never apex.
            assert fn("api.adoptium.net", allowlist) is True
            assert fn("adoptium.net", allowlist) is False

    def test_item6_cleanup_orphans_logs_warning_for_non_allowlisted_exe(
        self, tmp_path: Path, caplog: pytest.LogCaptureFixture
    ) -> None:
        state_file = tmp_path / "processes.json"
        state_file.write_text(
            json.dumps(
                {
                    "rogue": {
                        "pid": 999998,
                        "create_time": 1234.5,
                        "exe_name": "python3",
                    }
                }
            ),
            encoding="utf-8",
        )
        tracker = shared_process.ProcessTracker(state_file)
        caplog.clear()
        with caplog.at_level(logging.WARNING):
            terminated = tracker.cleanup_orphans()
        assert terminated == []
        assert any(
            "non-allowlisted orphan" in rec.message and "rogue" in rec.message
            for rec in caplog.records
        )

    def test_item7_windows_acl_only_applied_for_private_modes(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        from pathlib import PosixPath

        acl_calls: list[Path] = []
        monkeypatch.setattr(
            shared_files,
            "_apply_private_windows_acl",
            lambda p, is_dir=False: acl_calls.append(p),
        )
        monkeypatch.setattr(shared_files, "Path", PosixPath)
        monkeypatch.setattr(shared_files.os, "name", "nt")

        # Group/world readable mode (0o644) must NOT apply owner-only private ACL.
        shared_files.atomic_write_bytes(tmp_path / "public.txt", b"hi", mode=0o644)
        assert acl_calls == []

        # Owner-only mode (0o600) MUST apply owner-only private ACL.
        shared_files.atomic_write_bytes(tmp_path / "private.txt", b"secret", mode=0o600)
        assert len(acl_calls) == 1

    def test_item8_skip_update_does_not_initialize_manifest_verifier(
        self, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
    ) -> None:
        _, pub_hex, _ = _make_ed25519_keypair()
        client_script = tmp_path / "client" / "client.py"
        client_script.parent.mkdir(parents=True)
        client_script.write_text("# stub\n", encoding="utf-8")

        def _forbid_verifier(_key: str) -> Any:
            raise AssertionError("manifest verifier must not be initialized when skip_update=True")

        monkeypatch.setattr(launcher_main_mod, "build_ed25519_manifest_verifier", _forbid_verifier)
        monkeypatch.setattr(
            "peerhost.launcher.updater.build_ed25519_manifest_verifier", _forbid_verifier
        )

        cfg = LauncherConfig(
            server_url="https://coord.example.com",
            base_dir=tmp_path,
            manifest_public_key=pub_hex,
            require_signed_manifest=True,
        )
        launched: list[Path] = []
        rc = launcher_main_mod.run_launcher(
            cfg,
            skip_java=True,
            skip_update=True,
            launch_client=lambda _d, script: launched.append(script),
        )
        assert rc == 0
        assert launched == [client_script]

