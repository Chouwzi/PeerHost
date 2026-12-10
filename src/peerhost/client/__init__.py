"""PeerHost client runtime package with lazy exports.

Lazy resolution via PEP 562 ``__getattr__`` ensures importing lightweight modules
such as :mod:`peerhost.client.config` (for VPS setup validation under ``.[server]``)
does not eagerly pull in client-only dependencies like ``watchfiles`` or ``rich``.
"""

from __future__ import annotations

import importlib
from typing import TYPE_CHECKING, Any

if TYPE_CHECKING:
    from peerhost.client.api_client import (
        ConflictError,
        CoordinatorError,
        CoordinatorPort,
        DownloadSink,
        ForbiddenError,
        HttpxCoordinatorAdapter,
        IntegrityError,
        NetworkError,
        NotFoundError,
        PayloadTooLargeError,
        ServerError,
        SessionStoreFile,
        UnauthorizedError,
    )
    from peerhost.client.app import ClientApp, main
    from peerhost.client.config import (
        ClientSettings,
        default_client_base_dir,
        default_host_id,
        validate_server_url,
    )
    from peerhost.client.game_server import (
        CommandValidationError,
        GameServerManager,
        build_java_command,
        resolve_java_executable,
    )
    from peerhost.client.state_machine import ClientContext, ClientState, StateMachine
    from peerhost.client.sync import NullProgressSink, ProgressSink, SyncEngine, SyncReport
    from peerhost.client.tunnel import ClientTunnelManager, TunnelConfig
    from peerhost.client.ui import ClientUI, RichProgressSink, create_console, escape_markup

_EXPORT_MAP: dict[str, tuple[str, str]] = {
    "ConflictError": ("peerhost.client.api_client", "ConflictError"),
    "CoordinatorError": ("peerhost.client.api_client", "CoordinatorError"),
    "CoordinatorPort": ("peerhost.client.api_client", "CoordinatorPort"),
    "DownloadSink": ("peerhost.client.api_client", "DownloadSink"),
    "ForbiddenError": ("peerhost.client.api_client", "ForbiddenError"),
    "HttpxCoordinatorAdapter": ("peerhost.client.api_client", "HttpxCoordinatorAdapter"),
    "IntegrityError": ("peerhost.client.api_client", "IntegrityError"),
    "NetworkError": ("peerhost.client.api_client", "NetworkError"),
    "NotFoundError": ("peerhost.client.api_client", "NotFoundError"),
    "PayloadTooLargeError": ("peerhost.client.api_client", "PayloadTooLargeError"),
    "ServerError": ("peerhost.client.api_client", "ServerError"),
    "SessionStoreFile": ("peerhost.client.api_client", "SessionStoreFile"),
    "UnauthorizedError": ("peerhost.client.api_client", "UnauthorizedError"),
    "ClientApp": ("peerhost.client.app", "ClientApp"),
    "main": ("peerhost.client.app", "main"),
    "ClientSettings": ("peerhost.client.config", "ClientSettings"),
    "default_client_base_dir": ("peerhost.client.config", "default_client_base_dir"),
    "default_host_id": ("peerhost.client.config", "default_host_id"),
    "validate_server_url": ("peerhost.client.config", "validate_server_url"),
    "CommandValidationError": ("peerhost.client.game_server", "CommandValidationError"),
    "GameServerManager": ("peerhost.client.game_server", "GameServerManager"),
    "build_java_command": ("peerhost.client.game_server", "build_java_command"),
    "resolve_java_executable": ("peerhost.client.game_server", "resolve_java_executable"),
    "ClientContext": ("peerhost.client.state_machine", "ClientContext"),
    "ClientState": ("peerhost.client.state_machine", "ClientState"),
    "StateMachine": ("peerhost.client.state_machine", "StateMachine"),
    "NullProgressSink": ("peerhost.client.sync", "NullProgressSink"),
    "ProgressSink": ("peerhost.client.sync", "ProgressSink"),
    "SyncEngine": ("peerhost.client.sync", "SyncEngine"),
    "SyncReport": ("peerhost.client.sync", "SyncReport"),
    "ClientTunnelManager": ("peerhost.client.tunnel", "ClientTunnelManager"),
    "TunnelConfig": ("peerhost.client.tunnel", "TunnelConfig"),
    "ClientUI": ("peerhost.client.ui", "ClientUI"),
    "RichProgressSink": ("peerhost.client.ui", "RichProgressSink"),
    "create_console": ("peerhost.client.ui", "create_console"),
    "escape_markup": ("peerhost.client.ui", "escape_markup"),
}

__all__ = [
    "ClientApp",
    "ClientContext",
    "ClientSettings",
    "ClientState",
    "ClientTunnelManager",
    "ClientUI",
    "CommandValidationError",
    "ConflictError",
    "CoordinatorError",
    "CoordinatorPort",
    "DownloadSink",
    "ForbiddenError",
    "GameServerManager",
    "HttpxCoordinatorAdapter",
    "IntegrityError",
    "NetworkError",
    "NotFoundError",
    "NullProgressSink",
    "PayloadTooLargeError",
    "ProgressSink",
    "RichProgressSink",
    "ServerError",
    "SessionStoreFile",
    "StateMachine",
    "SyncEngine",
    "SyncReport",
    "TunnelConfig",
    "UnauthorizedError",
    "build_java_command",
    "create_console",
    "default_client_base_dir",
    "default_host_id",
    "escape_markup",
    "main",
    "resolve_java_executable",
    "validate_server_url",
]


def __getattr__(name: str) -> Any:
    target = _EXPORT_MAP.get(name)
    if target is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    module_name, attr_name = target
    module = importlib.import_module(module_name)
    value = getattr(module, attr_name)
    globals()[name] = value
    return value


def __dir__() -> list[str]:
    return sorted(set(globals()) | set(__all__))
