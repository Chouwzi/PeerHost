"""Safe path normalization, containment checks, and identifier validators.

All path resolution helpers reject traversal primitives (empty inputs, null bytes,
absolute POSIX/Windows roots, drive prefixes, ``..`` segments, and symlinks
resolving outside the anchor directory) without relying on process CWD.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")
_DEFAULT_IDENTIFIER_PATTERN = r"^[A-Za-z0-9._-]{1,128}$"
_JAVA_VERSION_DIGITS_RE = re.compile(r"^\d{1,3}$")

DEFAULT_ALLOWED_JAVA_VERSIONS: frozenset[str] = frozenset({"17", "21"})


class PathTraversalError(ValueError):
    """Raised when a relative path is malformed or escapes its allowed base directory."""


def normalize_rel_path(relative_path: str) -> str:
    """Normalize a caller-supplied relative path into a clean POSIX relative path.

    Rejects:
    - non-string, empty, or whitespace-only paths
    - null bytes (``\\x00``)
    - leading ``/`` or ``\\`` (including UNC paths)
    - Windows drive prefixes (e.g. ``C:foo``, ``C:/foo``, ``C:\\foo``)
    - ``..`` path segments (while permitting names like ``world..dat``)
    - paths that collapse to empty (e.g. ``"."`` or ``"./"``)
    """
    if not isinstance(relative_path, str):
        raise PathTraversalError("Relative path must be a string.")
    if not relative_path or not relative_path.strip():
        raise PathTraversalError("Relative path must not be empty.")
    if "\x00" in relative_path:
        raise PathTraversalError("Relative path must not contain null bytes.")
    if relative_path.startswith(("/", "\\")):
        raise PathTraversalError("Relative path must not be absolute.")
    if _WINDOWS_DRIVE_RE.match(relative_path):
        raise PathTraversalError("Relative path must not contain a Windows drive prefix.")

    posix_raw = relative_path.replace("\\", "/")
    parts: list[str] = []
    for segment in posix_raw.split("/"):
        if segment in ("", "."):
            continue
        if segment == "..":
            raise PathTraversalError("Relative path must not contain '..' segments.")
        parts.append(segment)

    if not parts:
        raise PathTraversalError("Relative path must not resolve to the base directory.")

    return "/".join(parts)


def resolve_within(base: Path, relative_path: str) -> Path:
    """Resolve ``relative_path`` strictly inside ``base`` using ``Path.is_relative_to``.

    Prevents sibling-prefix bypasses (e.g. ``client`` vs ``client_launcher``),
    dot-dot traversal, absolute roots, Windows drive prefixes, null bytes, and
    symlinks (including dangling leaf symlinks and symlink loops) that escape
    ``base.resolve()``.
    """
    normalized = normalize_rel_path(relative_path)
    try:
        resolved_base = base.resolve()
        candidate = resolved_base.joinpath(*normalized.split("/"))
        resolved_target = candidate.resolve()
    except (OSError, RuntimeError) as exc:
        raise PathTraversalError(f"Unable to safely resolve path: {relative_path!r}") from exc

    if resolved_target == resolved_base or not resolved_target.is_relative_to(resolved_base):
        raise PathTraversalError(f"Path escapes base directory: {relative_path!r}")

    return resolved_target


def executable_name(stem: str) -> str:
    """Return the platform-appropriate executable filename for ``stem``.

    Appends ``.exe`` only when running on Windows (``sys.platform == "win32"``)
    and ``stem`` does not already carry a ``.exe`` suffix.
    """
    if not stem:
        raise ValueError("Executable stem must not be empty.")
    if sys.platform == "win32" and not stem.casefold().endswith(".exe"):
        return f"{stem}.exe"
    return stem


def default_repo_root() -> Path:
    """Return the repository root anchored to this package location, never ``Path.cwd()``."""
    here = Path(__file__).resolve()
    for parent in here.parents:
        if (parent / "pyproject.toml").is_file():
            return parent
    if len(here.parents) > 3 and here.parents[2].name == "src":
        return here.parents[3]
    return here.parents[2]


def validate_safe_identifier(
    value: str,
    *,
    pattern: str = _DEFAULT_IDENTIFIER_PATTERN,
    name: str = "value",
) -> str:
    """Validate an identifier used in CLI arguments, host IDs, or hostnames.

    Always rejects non-strings, empty strings, leading ``-`` (prevents CLI flag
    injection), null bytes, CR/LF characters, ``"."`` / ``".."``, and values not
    fully matching ``pattern``.
    """
    if not isinstance(value, str) or not value:
        raise ValueError(f"Invalid {name}: must be a non-empty string.")
    if any(ch in value for ch in ("\x00", "\r", "\n")):
        raise ValueError(f"Invalid {name}: contains forbidden control characters.")
    if value.startswith("-"):
        raise ValueError(f"Invalid {name}: must not start with '-'.")
    if value in (".", ".."):
        raise ValueError(f"Invalid {name}: must not be '.' or '..'.")
    if re.fullmatch(pattern, value) is None:
        raise ValueError(f"Invalid {name}: does not match allowed pattern.")
    return value


def validate_java_version(
    value: str | int,
    *,
    allowed: frozenset[str] = DEFAULT_ALLOWED_JAVA_VERSIONS,
) -> str:
    """Validate and normalize a Java major version against an explicit allowlist."""
    if isinstance(value, bool) or not isinstance(value, (str, int)):
        raise ValueError(f"Unsupported Java version: {value!r}.")
    normalized = str(value).strip()
    if _JAVA_VERSION_DIGITS_RE.fullmatch(normalized) is None or normalized not in allowed:
        allowed_list = ", ".join(sorted(allowed))
        raise ValueError(f"Unsupported Java version {value!r}; allowed values: {allowed_list}.")
    return normalized


__all__ = [
    "DEFAULT_ALLOWED_JAVA_VERSIONS",
    "PathTraversalError",
    "default_repo_root",
    "executable_name",
    "normalize_rel_path",
    "resolve_within",
    "validate_java_version",
    "validate_safe_identifier",
]
