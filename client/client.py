"""Backward-compatible launcher shim for ``python client/client.py`` and ``runpy.run_path``.

Supports both installed ``peerhost`` packages, standalone downloaded client bundles
(``client_dir/{client.py, peerhost/...}``), and direct repository checkouts without
performing any import-time side effects.
"""

from __future__ import annotations

import importlib.util
import sys
from collections.abc import Sequence
from pathlib import Path


def _ensure_peerhost_importable() -> None:
    if importlib.util.find_spec("peerhost") is not None:
        return

    here = Path(__file__).resolve().parent
    bundle_dir = here / "peerhost"
    repo_src_dir = here.parent / "src"

    if bundle_dir.is_dir():
        candidate = str(here)
    elif (repo_src_dir / "peerhost").is_dir():
        candidate = str(repo_src_dir)
    else:
        candidate = str(here)

    if candidate not in sys.path:
        sys.path.insert(0, candidate)


def main(argv: Sequence[str] | None = None) -> None:
    """Resolve ``peerhost`` if needed and delegate to :func:`peerhost.client.app.main`."""
    _ensure_peerhost_importable()
    from peerhost.client.app import main as client_main

    client_main(argv)


if __name__ == "__main__":
    main()
