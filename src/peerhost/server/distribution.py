"""Client Distribution manifest builder and allowlisted file resolver.

Uses a single shared mapping plus :class:`peerhost.shared.policy.DistributionPolicy`
and :func:`peerhost.shared.paths.resolve_within` for BOTH manifest generation and
file downloads so excluded files (``settings.json``, ``.session_token``,
``world/*``, ``logs/*``, ``peerhost/server/*``) can never be served.

Published bundle layout:
- ``peerhost/__init__.py``  <- ``src/peerhost/__init__.py``
- ``peerhost/shared/**/*.py`` <- ``src/peerhost/shared/**/*.py``
- ``peerhost/client/**/*.py`` <- ``src/peerhost/client/**/*.py``
- ``client.py``             <- ``client/client.py``
- ``requirements.txt``      <- ``client/requirements.txt`` (exactly once)
"""

from __future__ import annotations

import os
from pathlib import Path

import anyio

from peerhost import __version__
from peerhost.shared.files import HASH_CHUNK_SIZE, StatCache
from peerhost.shared.paths import (
    PathTraversalError,
    has_symlink_component,
    normalize_rel_path,
    resolve_within,
)
from peerhost.shared.policy import DEFAULT_DISTRIBUTION_POLICY, DistributionPolicy
from peerhost.shared.protocol import ClientManifestFileEntry, ClientManifestResponse


class ClientDistributionStore:
    """Deep module publishing the allowlisted PeerHost client bundle and launcher source."""

    def __init__(
        self,
        repo_root: Path,
        *,
        policy: DistributionPolicy = DEFAULT_DISTRIBUTION_POLICY,
        stat_cache: StatCache | None = None,
        version: str = __version__,
    ) -> None:
        self._repo_root = repo_root.resolve()
        self._policy = policy
        self._stat_cache = stat_cache if stat_cache is not None else StatCache()
        self._version = version

        # Exact published path -> (anchor directory, relative filename within anchor)
        self._single_files: dict[str, tuple[Path, str]] = {
            "peerhost/__init__.py": (self._repo_root / "src" / "peerhost", "__init__.py"),
            "client.py": (self._repo_root / "client", "client.py"),
            "requirements.txt": (self._repo_root / "client", "requirements.txt"),
        }
        # Published directory prefix -> local source tree (Python `.py` files only)
        self._python_trees: tuple[tuple[str, Path], ...] = (
            ("peerhost/shared/", self._repo_root / "src" / "peerhost" / "shared"),
            ("peerhost/client/", self._repo_root / "src" / "peerhost" / "client"),
        )
        self._launcher_dir = self._repo_root / "client_launcher"

    @property
    def repo_root(self) -> Path:
        """Resolved repository root anchoring distribution files."""
        return self._repo_root

    @property
    def policy(self) -> DistributionPolicy:
        """Active :class:`DistributionPolicy` shared across manifest and download calls."""
        return self._policy

    def resolve_file(self, file_path: str) -> Path | None:
        """Resolve a published client bundle path through the exact allowlist and policy.

        Rejects escaping and in-tree symlinks and re-checks ``DistributionPolicy``
        against the resolved relative path before returning a regular file :class:`Path`.
        """
        try:
            normalized = normalize_rel_path(file_path)
        except PathTraversalError:
            return None

        if not self._policy.is_allowed(normalized):
            return None

        exact_mapping = self._single_files.get(normalized)
        if exact_mapping is not None:
            anchor_dir, inner_rel = exact_mapping
            result = self._resolve_regular_file(anchor_dir, inner_rel)
            if result is None:
                return None
            resolved, resolved_inner = result
            if resolved_inner != normalize_rel_path(inner_rel):
                return None
            if not self._policy.is_allowed(resolved_inner):
                return None
            return resolved

        for prefix, source_dir in self._python_trees:
            if normalized.startswith(prefix):
                if not normalized.casefold().endswith(".py"):
                    return None
                sub_rel = normalized[len(prefix) :]
                result = self._resolve_regular_file(source_dir, sub_rel)
                if result is None:
                    return None
                resolved, resolved_inner = result
                if not resolved_inner.casefold().endswith(".py"):
                    return None
                if not self._policy.is_allowed(f"{prefix}{resolved_inner}"):
                    return None
                return resolved

        return None

    def open_file(self, file_path: str) -> tuple[Path, int] | None:
        """Resolve ``file_path`` and return ``(resolved_path, size_bytes)``, or ``None``."""
        resolved = self.resolve_file(file_path)
        if resolved is None:
            return None
        try:
            size = resolved.stat().st_size
        except OSError:
            return None
        return resolved, size

    def _resolve_anchor_dir(self, anchor_dir: Path) -> Path | None:
        try:
            rel_anchor = anchor_dir.relative_to(self._repo_root).as_posix()
            if rel_anchor != "." and has_symlink_component(self._repo_root, rel_anchor):
                return None
            if anchor_dir.is_symlink() or not anchor_dir.is_dir():
                return None
            resolved_anchor = anchor_dir.resolve()
        except (ValueError, OSError):
            return None
        if not resolved_anchor.is_relative_to(self._repo_root):
            return None
        return resolved_anchor

    def _resolve_regular_file(
        self, anchor_dir: Path, relative_path: str
    ) -> tuple[Path, str] | None:
        resolved_anchor = self._resolve_anchor_dir(anchor_dir)
        if resolved_anchor is None:
            return None
        try:
            normalized_inner = normalize_rel_path(relative_path)
            if has_symlink_component(resolved_anchor, normalized_inner):
                return None
            resolved = resolve_within(resolved_anchor, normalized_inner)
            if resolved.is_symlink() or not resolved.is_file():
                return None
            resolved_inner = normalize_rel_path(resolved.relative_to(resolved_anchor).as_posix())
        except (PathTraversalError, ValueError, OSError):
            return None
        return resolved, resolved_inner

    async def get_manifest(self) -> ClientManifestResponse:
        """Build the cached, deduplicated Client Distribution manifest off the event loop."""
        return await anyio.to_thread.run_sync(self._build_manifest_sync)

    def _build_manifest_sync(self) -> ClientManifestResponse:
        candidates: list[str] = list(self._single_files.keys())

        for prefix, source_dir in self._python_trees:
            resolved_tree = self._resolve_anchor_dir(source_dir)
            if resolved_tree is None:
                continue
            for current_dir, dirnames, filenames in os.walk(resolved_tree, followlinks=False):
                current_path = Path(current_dir)
                dirnames[:] = sorted(
                    d
                    for d in dirnames
                    if not (current_path / d).is_symlink()
                    and self._policy.is_allowed(
                        f"{prefix}{(current_path / d).relative_to(resolved_tree).as_posix()}"
                    )
                )
                for filename in sorted(filenames):
                    if not filename.casefold().endswith(".py"):
                        continue
                    candidate = current_path / filename
                    if candidate.is_symlink():
                        continue
                    rel_inside = candidate.relative_to(resolved_tree).as_posix()
                    candidates.append(f"{prefix}{rel_inside}")

        seen: set[str] = set()
        entries: list[ClientManifestFileEntry] = []

        for published_path in sorted(candidates):
            if published_path in seen:
                continue
            resolved = self.resolve_file(published_path)
            if resolved is None:
                continue
            try:
                size = resolved.stat().st_size
                digest = self._stat_cache.get_or_hash(
                    resolved,
                    published_path,
                    chunk_size=HASH_CHUNK_SIZE,
                )
            except OSError:
                continue

            seen.add(published_path)
            entries.append(
                ClientManifestFileEntry(
                    path=published_path,
                    hash=digest,
                    size=size,
                )
            )

        self._stat_cache.prune(seen)
        return ClientManifestResponse(version=self._version, files=entries)

    def launcher_source_path(self) -> Path | None:
        """Return the validated non-symlink ``client_launcher/launcher.py`` path, or ``None``."""
        result = self._resolve_regular_file(self._launcher_dir, "launcher.py")
        if result is None:
            return None
        resolved, resolved_inner = result
        return resolved if resolved_inner == "launcher.py" else None


__all__ = ["ClientDistributionStore"]
