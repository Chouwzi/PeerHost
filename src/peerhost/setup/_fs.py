"""Symlink-safe, FD-pinned filesystem helpers for the PeerHost setup wizard.

Prevents ``CWE-59`` (symlink-following ``chown``/``chmod``) and ``CWE-367``
(post-replace file ownership TOCTOU) whenever setup writes into directories
owned by an unprivileged target user while running with elevated privileges.
"""

from __future__ import annotations

import contextlib
import json
import os
import tempfile
from pathlib import Path
from typing import Any

from peerhost.shared.paths import has_symlink_component

_O_NOFOLLOW = getattr(os, "O_NOFOLLOW", 0)
_O_DIRECTORY = getattr(os, "O_DIRECTORY", 0)


def _fchown_if_needed(fd: int, uid: int | None, gid: int | None) -> None:
    if (
        os.name == "posix"
        and uid is not None
        and gid is not None
        and hasattr(os, "geteuid")
        and os.geteuid() == 0
        and (uid != 0 or gid != 0)
    ):
        os.fchown(fd, uid, gid)


def ensure_safe_dir(
    anchor: Path,
    rel_path: str | Path,
    *,
    mode: int | None = None,
    uid: int | None = None,
    gid: int | None = None,
) -> Path:
    """Create ``anchor / rel_path`` segment-by-segment without following symlinks.

    Applies ``fchmod`` and ``fchown`` strictly on an ``O_NOFOLLOW | O_DIRECTORY``
    file descriptor so a pre-staged symlink can never redirect ``chmod``/``chown``.
    """
    if anchor.is_symlink():
        raise ValueError(f"Refusing symlink anchor directory in setup path: {anchor}")
    if not anchor.exists():
        anchor.mkdir(parents=True, exist_ok=True)
    resolved_anchor = anchor.resolve()
    rel = Path(rel_path)
    if rel.is_absolute() or ".." in rel.parts:
        raise ValueError(f"Unsafe relative directory path: {rel_path!r}")
    rel_posix = rel.as_posix()
    if rel_posix not in ("", ".") and has_symlink_component(resolved_anchor, rel_posix):
        raise ValueError(f"Refusing symlink component in setup directory path: {rel}")

    current = resolved_anchor
    for part in rel.parts:
        if part in ("", "."):
            continue
        current = current / part
        if current.is_symlink():
            raise ValueError(f"Refusing symlink directory in setup path: {current}")
        if not current.exists():
            current.mkdir(exist_ok=False)
        elif not current.is_dir():
            raise ValueError(f"Expected directory but found non-directory: {current}")

    if os.name == "posix":
        fd = os.open(current, os.O_RDONLY | _O_DIRECTORY | _O_NOFOLLOW)
        try:
            if mode is not None:
                os.fchmod(fd, mode)
            _fchown_if_needed(fd, uid, gid)
        finally:
            os.close(fd)
    return current


def safe_atomic_write_bytes(
    anchor: Path,
    rel_path: str | Path,
    data: bytes,
    *,
    mode: int = 0o600,
    uid: int | None = None,
    gid: int | None = None,
) -> Path:
    """Atomically write ``data`` to ``anchor / rel_path`` with FD-pinned mode and owner.

    Applies ``os.fchmod`` and ``os.fchown`` on the temporary file descriptor **before**
    ``os.replace`` so there is zero post-replace TOCTOU window and symlinks are rejected.
    """
    resolved_anchor = anchor.resolve()
    rel = Path(rel_path)
    if rel.is_absolute() or ".." in rel.parts or not rel.parts:
        raise ValueError(f"Unsafe relative file path: {rel_path!r}")

    parent_rel = rel.parent
    parent_dir = (
        ensure_safe_dir(resolved_anchor, parent_rel, uid=uid, gid=gid)
        if parent_rel.parts
        else resolved_anchor
    )
    target = parent_dir / rel.name
    if target.is_symlink():
        raise ValueError(f"Refusing to overwrite symlink in setup path: {target}")

    tmp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=parent_dir,
            prefix=".ph-",
            suffix=".tmp",
            delete=False,
        ) as handle:
            tmp_path = Path(handle.name)
            fd = handle.fileno()
            handle.write(data)
            handle.flush()
            os.fsync(fd)
            if os.name == "posix":
                os.fchmod(fd, mode)
                _fchown_if_needed(fd, uid, gid)
        os.replace(tmp_path, target)
        return target
    except BaseException:
        if tmp_path is not None:
            with contextlib.suppress(OSError):
                tmp_path.unlink(missing_ok=True)
        raise


def safe_atomic_write_json(
    anchor: Path,
    rel_path: str | Path,
    payload: Any,
    *,
    mode: int = 0o600,
    uid: int | None = None,
    gid: int | None = None,
    indent: int = 2,
) -> Path:
    """Serialize ``payload`` as UTF-8 JSON and persist via :func:`safe_atomic_write_bytes`."""
    encoded = (json.dumps(payload, indent=indent, ensure_ascii=False) + "\n").encode("utf-8")
    return safe_atomic_write_bytes(anchor, rel_path, encoded, mode=mode, uid=uid, gid=gid)


def safe_read_bytes(path: Path) -> bytes:
    """Read a regular file without following a final symlink component (``O_NOFOLLOW``)."""
    if path.is_symlink():
        raise ValueError(f"Refusing to read symlink file: {path}")
    if os.name == "posix":
        fd = os.open(path, os.O_RDONLY | _O_NOFOLLOW)
        try:
            with os.fdopen(fd, "rb") as handle:
                return handle.read()
        except BaseException:
            with contextlib.suppress(OSError):
                os.close(fd)
            raise
    return path.read_bytes()


def harden_existing_file(
    path: Path,
    *,
    mode: int,
    uid: int | None = None,
    gid: int | None = None,
) -> None:
    """Re-enforce POSIX permissions and ownership on an existing regular file via ``O_NOFOLLOW``."""
    if path.is_symlink():
        raise ValueError(f"Refusing to chmod/chown symlink file: {path}")
    if os.name != "posix":
        return
    fd = os.open(path, os.O_RDONLY | _O_NOFOLLOW)
    try:
        os.fchmod(fd, mode)
        _fchown_if_needed(fd, uid, gid)
    finally:
        os.close(fd)
