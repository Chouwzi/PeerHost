"""PeerHost client runtime package."""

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
