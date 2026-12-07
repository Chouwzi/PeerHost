"""Safe path normalization, containment checks, and identifier validators.

All path resolution helpers reject traversal primitives (empty inputs, null bytes,
absolute POSIX/Windows roots, drive prefixes, ``..`` segments, and symlinks
resolving outside the anchor directory) without relying on process CWD.
"""

from __future__ import annotations

import re
import sys
import urllib.parse
from pathlib import Path

MAX_REL_PATH_LENGTH: int = 4096
MAX_REL_PATH_DEPTH: int = 64
MAX_PATH_SEGMENT_BYTES: int = 255

_MAX_RAW_REL_PATH_LENGTH: int = MAX_REL_PATH_LENGTH * 4
_WINDOWS_DRIVE_RE = re.compile(r"^[A-Za-z]:")
_CONTROL_CHAR_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_CONTROL_OR_SPACE_RE = re.compile(r"[\s\x00-\x1f\x7f-\x9f]")
_NTFS_ILLEGAL_CHARS_RE = re.compile(r'[<>:"|?*]')
_WINDOWS_RESERVED_NAMES: frozenset[str] = frozenset(
    {
        "con",
        "prn",
        "aux",
        "nul",
        *(f"com{idx}" for idx in range(1, 10)),
        *(f"lpt{idx}" for idx in range(1, 10)),
    }
)
_LOCALHOST_HOSTS: frozenset[str] = frozenset({"localhost", "127.0.0.1", "::1"})
_DEFAULT_IDENTIFIER_PATTERN = r"^[A-Za-z0-9._-]{1,128}$"
_JAVA_VERSION_DIGITS_RE = re.compile(r"^\d{1,3}$")
_JVM_MEMORY_RE = re.compile(r"^[1-9][0-9]{0,5}[MGmg]$")
_HOSTNAME_LABEL_RE = re.compile(r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?$")
_MAX_HOSTNAME_LENGTH: int = 253

_ANSI_ESCAPE_RE = re.compile(
    r"(?:\x1b\]|\x9d)[^\x07\x1b\x9c]*(?:\x07|\x1b\\|\x9c)"
    r"|(?:\x1b[PX^_]|[\x90\x98\x9e\x9f])[^\x1b\x9c]*(?:\x1b\\|\x9c)"
    r"|(?:\x1b\[|\x9b)[0-?]*[ -/]*[@-~]"
    r"|\x1b[ -/]+[@-~]"
    r"|\x1b(?:[@-Z\\-_]|c)"
)
_NON_NEWLINE_CONTROL_RE = re.compile(r"[\x00-\x09\x0b-\x1f\x7f-\x9f]")
_SINGLE_LINE_WHITESPACE_RE = re.compile(r"\r\n|[\r\n\t]")

DEFAULT_ALLOWED_JAVA_VERSIONS: frozenset[str] = frozenset({"17", "21"})


class PathTraversalError(ValueError):
    """Raised when a relative path is malformed or escapes its allowed base directory."""


def normalize_rel_path(relative_path: str) -> str:
    """Normalize a caller-supplied relative path into a clean POSIX relative path.

    Rejects:
    - non-string, empty, or whitespace-only paths
    - C0/C1 control characters (``0x00``–``0x1f``, ``0x7f``–``0x9f``)
    - NTFS-illegal characters (``<>:"|?*``, including ``::$DATA`` alternate data streams)
    - leading ``/`` or ``\\`` (including UNC paths)
    - Windows drive prefixes (e.g. ``C:foo``, ``C:/foo``, ``C:\\foo``)
    - ``..`` path segments (while permitting names like ``world..dat``)
    - segments ending in ``.`` or ASCII space ``' '`` (after skipping empty / ``.``)
    - segments whose UTF-8 byte length exceeds :data:`MAX_PATH_SEGMENT_BYTES`
    - Windows reserved DOS device names (``CON``, ``PRN``, ``AUX``, ``NUL``,
      ``COM1``–``9``, ``LPT1``–``9``)
    - paths exceeding :data:`MAX_REL_PATH_DEPTH` segments or :data:`MAX_REL_PATH_LENGTH` chars
    - paths that collapse to empty (e.g. ``"."`` or ``"./"``)
    """
    if not isinstance(relative_path, str):
        raise PathTraversalError("Relative path must be a string.")
    if not relative_path or not relative_path.strip():
        raise PathTraversalError("Relative path must not be empty.")
    if len(relative_path) > _MAX_RAW_REL_PATH_LENGTH:
        raise PathTraversalError(
            f"Relative path exceeds maximum raw length of {_MAX_RAW_REL_PATH_LENGTH} characters."
        )
    if "\x00" in relative_path:
        raise PathTraversalError("Relative path must not contain null bytes.")
    if _CONTROL_CHAR_RE.search(relative_path):
        raise PathTraversalError("Relative path must not contain control characters.")
    if relative_path.startswith(("/", "\\")):
        raise PathTraversalError("Relative path must not be absolute.")
    if _WINDOWS_DRIVE_RE.match(relative_path):
        raise PathTraversalError("Relative path must not contain a Windows drive prefix.")
    if _NTFS_ILLEGAL_CHARS_RE.search(relative_path):
        raise PathTraversalError("Relative path must not contain illegal path characters.")

    posix_raw = relative_path.replace("\\", "/")
    parts: list[str] = []
    for segment in posix_raw.split("/"):
        if segment in ("", "."):
            continue
        if segment == "..":
            raise PathTraversalError("Relative path must not contain '..' segments.")
        if segment.endswith((".", " ")):
            raise PathTraversalError("Relative path segments must not end with '.' or space.")
        try:
            segment_bytes = len(segment.encode("utf-8"))
        except UnicodeEncodeError as exc:
            raise PathTraversalError("Relative path must contain valid UTF-8 characters.") from exc
        if segment_bytes > MAX_PATH_SEGMENT_BYTES:
            raise PathTraversalError(
                f"Relative path segment exceeds maximum length of {MAX_PATH_SEGMENT_BYTES} bytes."
            )
        stem = segment.split(".", 1)[0].rstrip(" ").casefold()
        if stem in _WINDOWS_RESERVED_NAMES:
            raise PathTraversalError(
                f"Relative path segment uses reserved Windows device name: {segment!r}."
            )
        parts.append(segment)
        if len(parts) > MAX_REL_PATH_DEPTH:
            raise PathTraversalError(
                f"Relative path exceeds maximum depth of {MAX_REL_PATH_DEPTH} segments."
            )

    if not parts:
        raise PathTraversalError("Relative path must not resolve to the base directory.")

    normalized = "/".join(parts)
    if len(normalized) > MAX_REL_PATH_LENGTH:
        raise PathTraversalError(
            f"Relative path exceeds maximum length of {MAX_REL_PATH_LENGTH} characters."
        )
    return normalized


def has_symlink_component(resolved_base: Path, normalized_rel: str) -> bool:
    """Return ``True`` if any path segment under ``resolved_base`` is a symlink.

    Walks ``normalized_rel`` segment-by-segment without dereferencing symlinks and
    fails closed (returns ``True``) on ``OSError`` or malformed segments.
    """
    if not normalized_rel:
        return True
    current = resolved_base
    for segment in normalized_rel.split("/"):
        if segment in ("", ".", ".."):
            return True
        current = current / segment
        try:
            if current.is_symlink():
                return True
        except OSError:
            return True
    return False


def resolve_within(
    base: Path,
    relative_path: str,
    *,
    reject_symlinks: bool = False,
) -> Path:
    """Resolve ``relative_path`` strictly inside ``base`` using ``Path.is_relative_to``.

    Prevents sibling-prefix bypasses (e.g. ``client`` vs ``client_launcher``),
    dot-dot traversal, absolute roots, Windows drive prefixes, null bytes, and
    symlinks (including dangling leaf symlinks and symlink loops) that escape
    ``base.resolve()``.

    When ``reject_symlinks=True``, also rejects any symlink component beneath
    ``base.resolve()`` (including in-tree symlinks) and returns the unresolved
    candidate path anchored under ``base.resolve()``.
    """
    normalized = normalize_rel_path(relative_path)
    try:
        resolved_base = base.resolve()
        candidate = resolved_base.joinpath(*normalized.split("/"))
        if reject_symlinks and has_symlink_component(resolved_base, normalized):
            raise PathTraversalError(f"Path contains a symlink component: {relative_path!r}")
        resolved_target = candidate.resolve()
    except PathTraversalError:
        raise
    except (OSError, RuntimeError) as exc:
        raise PathTraversalError(f"Unable to safely resolve path: {relative_path!r}") from exc

    if resolved_target == resolved_base or not resolved_target.is_relative_to(resolved_base):
        raise PathTraversalError(f"Path escapes base directory: {relative_path!r}")

    return candidate if reject_symlinks else resolved_target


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
    injection), C0/C1 control characters, ``"."`` / ``".."``, and values not
    fully matching ``pattern``.
    """
    if not isinstance(value, str) or not value:
        raise ValueError(f"Invalid {name}: must be a non-empty string.")
    if _CONTROL_CHAR_RE.search(value):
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


def validate_server_url(value: str, *, allow_insecure_http: bool = False) -> str:
    """Normalize and validate a Coordinator Server base URL.

    Enforces ``https://`` by default. Permits ``http://`` only for loopback hosts
    (``localhost``, ``127.0.0.1``, ``[::1]``) or when ``allow_insecure_http=True``.
    Strips trailing slashes and rejects whitespace, control characters,
    backslashes, query strings, fragments (including bare trailing ``?``/``#``),
    and embedded userinfo credentials.
    """
    if not isinstance(value, str):
        raise ValueError("server_url must be a string.")
    if _CONTROL_CHAR_RE.search(value):
        raise ValueError("server_url must not contain whitespace or control characters.")
    cleaned = value.strip().rstrip("/")
    if not cleaned:
        raise ValueError("server_url must not be empty.")
    if _CONTROL_OR_SPACE_RE.search(cleaned):
        raise ValueError("server_url must not contain whitespace or control characters.")
    if "\\" in cleaned:
        raise ValueError("server_url must not contain backslashes.")
    if "?" in cleaned or "#" in cleaned:
        raise ValueError("server_url must not contain query parameters or fragments.")

    parsed = urllib.parse.urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError(f"Unsupported server_url scheme {parsed.scheme!r}; use 'https'.")
    if parsed.username is not None or parsed.password is not None:
        raise ValueError("server_url must not embed userinfo credentials.")
    if parsed.query or parsed.fragment:
        raise ValueError("server_url must not contain query parameters or fragments.")

    hostname = parsed.hostname
    if not hostname:
        raise ValueError("server_url must include a valid hostname.")

    # Triggers ValueError on out-of-range or non-numeric ports (e.g. :abc or :99999).
    _ = parsed.port

    if scheme == "http" and not allow_insecure_http and hostname.lower() not in _LOCALHOST_HOSTS:
        raise ValueError(
            "Insecure 'http://' server_url is rejected for non-localhost hosts. "
            "Use 'https://' or set allow_insecure_http=True explicitly."
        )

    return cleaned


def validate_server_jar(value: str) -> str:
    """Validate and normalize a relative Minecraft server ``.jar`` path.

    Rejects C0/C1 control characters, leading ``@`` or ``-`` (both before and
    after normalization, preventing OpenJDK ``@argfile`` and option injection),
    unsafe/traversal paths via :func:`normalize_rel_path`, non-``.jar`` suffixes,
    and bare ``.jar`` filenames (e.g. ``".jar"``, ``"sub/.jar"``).
    """
    if not isinstance(value, str):
        raise ValueError("Invalid server_jar: must be a non-empty string.")
    if _CONTROL_CHAR_RE.search(value):
        raise ValueError("Invalid server_jar: contains forbidden control characters.")
    cleaned = value.strip()
    if not cleaned:
        raise ValueError("Invalid server_jar: must not be empty.")
    if cleaned.startswith(("@", "-")):
        raise ValueError("Invalid server_jar: must not start with '@' or '-'.")
    normalized = normalize_rel_path(cleaned)
    if normalized.startswith(("@", "-")):
        raise ValueError("Invalid server_jar: must not start with '@' or '-'.")
    filename = normalized.rsplit("/", 1)[-1]
    if not filename.casefold().endswith(".jar") or len(filename) <= 4:
        raise ValueError("Invalid server_jar: must reference a '.jar' file.")
    return normalized


def validate_jvm_memory(value: str, *, field_name: str = "JVM memory") -> str:
    """Validate a JVM heap memory specifier (e.g. ``'4G'``, ``'2048M'``) and uppercase suffix."""
    if not isinstance(value, str):
        raise ValueError(f"Invalid {field_name}: must be a string.")
    if _CONTROL_CHAR_RE.search(value):
        raise ValueError(f"Invalid {field_name}: contains forbidden control characters.")
    cleaned = value.strip()
    if _JVM_MEMORY_RE.fullmatch(cleaned) is None:
        raise ValueError(
            f"Invalid {field_name} specifier {value!r}; expected format like '4G' or '2048M'."
        )
    return cleaned.upper()


def validate_hostname(value: str, *, name: str = "hostname") -> str:
    """Validate a DNS hostname safe for CLI arguments (RFC 1123 labels, no leading ``-``)."""
    if not isinstance(value, str):
        raise ValueError(f"Invalid {name}: must be a non-empty string.")
    if _CONTROL_CHAR_RE.search(value):
        raise ValueError(f"Invalid {name}: contains forbidden control characters.")
    cleaned = value.strip()
    if not cleaned:
        raise ValueError(f"Invalid {name}: must not be empty.")
    if cleaned.startswith("-"):
        raise ValueError(f"Invalid {name}: must not start with '-'.")
    if len(cleaned) > _MAX_HOSTNAME_LENGTH:
        raise ValueError(f"Invalid {name}: exceeds maximum length of {_MAX_HOSTNAME_LENGTH}.")
    if cleaned in (".", "..") or cleaned.startswith(".") or cleaned.endswith("."):
        raise ValueError(f"Invalid {name}: must not start or end with '.'.")
    labels = cleaned.split(".")
    if any(_HOSTNAME_LABEL_RE.fullmatch(label) is None for label in labels):
        raise ValueError(f"Invalid {name}: contains invalid DNS hostname label.")
    return cleaned


def sanitize_terminal_text(text: str, *, allow_newlines: bool = False) -> str:
    """Strip ANSI/VT/C1 escape sequences and C0/C1 control characters from untrusted text.

    When ``allow_newlines=True``, converts ``\\r\\n`` and ``\\r`` to ``\\n``, preserves
    ``\\n``, and strips all other C0/C1 controls. When ``allow_newlines=False``,
    replaces ``\\r\\n``, ``\\r``, ``\\n``, and ``\\t`` with ASCII spaces and strips
    all remaining C0/C1 controls.
    """
    if not text:
        return ""
    cleaned = _ANSI_ESCAPE_RE.sub("", text)
    if allow_newlines:
        cleaned = cleaned.replace("\r\n", "\n").replace("\r", "\n")
        return _NON_NEWLINE_CONTROL_RE.sub("", cleaned)
    cleaned = _SINGLE_LINE_WHITESPACE_RE.sub(" ", cleaned)
    return _CONTROL_CHAR_RE.sub("", cleaned)


__all__ = [
    "DEFAULT_ALLOWED_JAVA_VERSIONS",
    "MAX_PATH_SEGMENT_BYTES",
    "MAX_REL_PATH_DEPTH",
    "MAX_REL_PATH_LENGTH",
    "PathTraversalError",
    "default_repo_root",
    "executable_name",
    "has_symlink_component",
    "normalize_rel_path",
    "resolve_within",
    "sanitize_terminal_text",
    "validate_hostname",
    "validate_java_version",
    "validate_jvm_memory",
    "validate_safe_identifier",
    "validate_server_jar",
    "validate_server_url",
]
