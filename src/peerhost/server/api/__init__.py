"""Thin FastAPI HTTP routers for the PeerHost Coordinator Server."""

from peerhost.server.api.admin import router as admin_router
from peerhost.server.api.distribution import router as distribution_router
from peerhost.server.api.session import router as session_router
from peerhost.server.api.world import router as world_router

__all__ = [
    "admin_router",
    "distribution_router",
    "session_router",
    "world_router",
]
