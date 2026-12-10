"""Unit and integration tests for PeerHost Linux Interactive Setup Wizard and client CA compat."""

from __future__ import annotations

import subprocess
import sys
import tomllib
from pathlib import Path, PureWindowsPath

import pytest

from peerhost.client.config import ClientSettings
from peerhost.client.tunnel import render_frpc_toml


class TestTask1ClientCompatibility:
    """Task 1: Lazy client package exports, relative CA resolution, and Windows POSIX CA paths."""

    def test_client_config_importable_without_client_only_deps(self) -> None:
        """Importing ClientSettings must work on a VPS with only .[server] installed."""
        script = (
            "import builtins, sys\n"
            "real_import = builtins.__import__\n"
            "blocked = {'watchfiles', 'rich', 'pyfiglet', 'psutil', 'websockets'}\n"
            "def guarded(name, *args, **kwargs):\n"
            "    if name.split('.')[0] in blocked:\n"
            "        raise ModuleNotFoundError(f'blocked {name}')\n"
            "    return real_import(name, *args, **kwargs)\n"
            "builtins.__import__ = guarded\n"
            "from peerhost.client.config import ClientSettings\n"
            "assert ClientSettings.__name__ == 'ClientSettings'\n"
        )
        proc = subprocess.run(  # noqa: S603
            [sys.executable, "-c", script],
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, f"stderr:\n{proc.stderr}"

    def test_client_settings_resolves_relative_frp_ca_against_base_dir_and_rejects_world_dir(
        self,
        tmp_path: Path,
    ) -> None:
        """Relative frp_tls_trusted_ca_file anchors to base_dir and refuses watch_dir paths."""
        settings = ClientSettings.load(
            base_dir=tmp_path,
            server_url="https://coord.example.com",
            frp_tls_trusted_ca_file="./ca.crt",
        )
        expected = (tmp_path.resolve() / "ca.crt").as_posix()
        assert settings.frp_tls_trusted_ca_file == expected

        with pytest.raises(ValueError, match="watch_dir|world"):
            ClientSettings.load(
                base_dir=tmp_path,
                server_url="https://coord.example.com",
                frp_tls_trusted_ca_file="./world/ca.crt",
            )

    def test_render_frpc_toml_normalizes_windows_purepath_and_still_rejects_raw_backslash(
        self,
    ) -> None:
        """Path objects normalize to POSIX slashes while raw string inputs still reject \\."""
        win_ca = PureWindowsPath(r"C:\Users\alice\peerhost\ca.crt")
        rendered = render_frpc_toml(
            server_addr="vps.example.com:7000",
            auth_token="clean-token",
            host_id="node-win",
            epoch=1,
            slot_port=25600,
            trusted_ca_file=win_ca,
        )
        parsed = tomllib.loads(rendered)
        assert parsed["transport"]["tls"]["trustedCaFile"] == "C:/Users/alice/peerhost/ca.crt"

        with pytest.raises(ValueError, match="trusted_ca_file"):
            render_frpc_toml(
                server_addr="vps.example.com:7000",
                auth_token="clean-token",
                host_id="node-win",
                epoch=1,
                slot_port=25600,
                trusted_ca_file=r"ca\bad.pem",
            )
