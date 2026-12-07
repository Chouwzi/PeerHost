"""Backward-compatibility ASGI shim for ``uvicorn app.main:app``."""

from peerhost.server.app import create_app

app = create_app()
