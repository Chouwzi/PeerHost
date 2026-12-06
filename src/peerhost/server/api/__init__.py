"""Thin FastAPI HTTP routers for the PeerHost Coordinator Server."""

from peerhost.server.api.distribution import router as distribution_router
from peerhost.server.api.session import router as session_router
from peerhost.server.api.world import router as world_router

__all__ = [
    "distribution_router",
    "session_router",
    "world_router",
]
