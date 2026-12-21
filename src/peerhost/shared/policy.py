"""Single-source-of-truth Sync Policy and Client Distribution exclusion policies.

All pattern comparisons normalize paths to POSIX form and apply Unicode case-folding
(``str.casefold`` + ``fnmatch.fnmatchcase``) so policy enforcement is identical on
case-sensitive POSIX and case-insensitive Windows NTFS filesystems.
"""

from __future__ import annotations

import fnmatch
from collections.abc import Iterable, Mapping
from dataclasses import dataclass, field
from typing import Any, Literal

from peerhost.shared.paths import PathTraversalError, normalize_rel_path

PolicyProfile = Literal["balanced", "strict_world_allowlist"]
_VALID_POLICY_PROFILES: frozenset[str] = frozenset({"balanced", "strict_world_allowlist"})

DEFAULT_STRICT_WORLD_ALLOWLIST_PATTERNS: tuple[str, ...] = (
    "world/*",
    "world_nether/*",
    "world_the_end/*",
    "*/level.dat",
    "*/level.dat_old",
    "*/session.lock",
    "*/uid.dat",
    "*/icon.png",
    "*/region/*",
    "*/entities/*",
    "*/poi/*",
    "*/playerdata/*",
    "*/advancements/*",
    "*/stats/*",
    "*/data/*",
    "*/DIM-1/*",
    "*/DIM1/*",
    "*/dimensions/*",
    "usercache.json",
    "usernamecache.json",
)

_STRICT_WORLD_ROOT_FILES: frozenset[str] = frozenset({"usercache.json", "usernamecache.json"})
_STRICT_DEFAULT_WORLD_ROOTS: frozenset[str] = frozenset({"world", "world_nether", "world_the_end"})
_STRICT_RESERVED_NON_WORLD_ROOTS: frozenset[str] = frozenset(
    {
        "plugins",
        "mods",
        "config",
        "configs",
        "scripts",
        "kubejs",
        "datapacks",
        "logs",
        "crash-reports",
        "backups",
        "cache",
        "libraries",
        "versions",
        "bundler",
        "meta",
        "runtime",
        ".git",
    }
)
_STRICT_ALLOWED_WORLD_FILES: frozenset[str] = frozenset(
    {"level.dat", "level.dat_old", "session.lock", "uid.dat", "icon.png"}
)
_STRICT_ALLOWED_WORLD_SUBDIRS: frozenset[str] = frozenset(
    {
        "region",
        "entities",
        "poi",
        "playerdata",
        "advancements",
        "stats",
        "data",
        "dim-1",
        "dim1",
        "dimensions",
    }
)

DEFAULT_RESTRICTED_PATTERNS: tuple[str, ...] = (
    "server.properties",
    "permissions.json",
    "permissions.yml",
    "help.yml",
    "ops.json",
    "whitelist.json",
    "banned-players.json",
    "banned-ips.json",
    "banned-*.json",
    "eula.txt",
    "server.jar",
    "*.jar",
    "*.jar.disabled",
    "*.war",
    "*.class",
    "*.exe",
    "*.dll",
    "*.so",
    "*.dylib",
    "*.sh",
    "*.bat",
    "*.cmd",
    "*.ps1",
    # F-03 / NV-01: Script, datapack function, and dropper extensions blocked from Host upload.
    "*.mcfunction",
    "*.js",
    "*.mjs",
    "*.cjs",
    "*.py",
    "*.pyc",
    "*.pyo",
    "*.sk",
    "*.dsc",
    "*.zs",
    "*.vbs",
    "*.vbe",
    "*.wsf",
    "*.wsh",
    "*.hta",
    "*.scr",
    "*.lnk",
    "*.com",
    "*.msi",
    "*.reg",
    "*.inf",
    # F-03: Datapacks (root or inside any world/dimension directory).
    "datapacks/*",
    # F-03: Engine, Paper/Purpur/Pufferfish/Leaf/Gale, Forge/Fabric/NeoForge configs & mods.
    "fabric-server-launcher.properties",
    "spigot.yml",
    "bukkit.yml",
    "commands.yml",
    "purpur.yml",
    "pufferfish.yml",
    "leaf.yml",
    "leaf_config/*",
    "gale-*.yml",
    "canvas*.yml",
    "tuinity.yml",
    "airplane.yml",
    "paper-world.yml",
    "paper-global.yml",
    "config/*",
    "defaultconfigs/*",
    "serverconfig/*",
    "kubejs/*",
    "scripts/*",
    "mods/*",
    # F-03 / NV-01: Privilege, auth, scripting, and runtime-loader plugins + plugin configs.
    "plugins/LuckPerms/*",
    "plugins/PermissionsEx/*",
    "plugins/GroupManager/*",
    "plugins/UltraPermissions/*",
    "plugins/Skript/*",
    "plugins/Denizen/*",
    "plugins/AuthMe/*",
    "plugins/nLogin/*",
    "plugins/LoginSecurity/*",
    "plugins/FastLogin/*",
    "plugins/OpenLogin/*",
    "plugins/PlugMan/*",
    "plugins/PlugManX/*",
    "plugins/Spark/*",
    "plugins/CommandPanels/*",
    "plugins/ConditionalEvents/*",
    "plugins/MyCommand/*",
    "plugins/*/config.*",
    "plugins/*/settings.*",
    "plugins/*/permissions.*",
    "plugins/*/commands.*",
    "plugins/*/scripts/*",
    "plugins/*/skripts/*",
    "plugins/*/rules.*",
    "user_jvm_args.txt",
    "cache/*",
    ".env",
    ".env.*",
    "cert.pem",
    "*.pem",
    "*.key",
    "config.yaml",
    "cloudflared-tunnel/*.json",
    "cloudflared-tunnel/config.yaml",
    "meta/*",
)

DEFAULT_READONLY_PATTERNS: tuple[str, ...] = (
    "cloudflared-tunnel/*",
    "libraries/*",
    "logs/*",
    "versions/*",
    "bundler/*",
)

DEFAULT_IGNORED_PATTERNS: tuple[str, ...] = (
    "session.lock",
    "*.tmp",
    "*.log",
    "*.lock",
    "*.bak",
    "*~",
    "logs/*",
    "crash-reports/*",
    "__pycache__/*",
    "desktop.ini",
    ".DS_Store",
    "Thumbs.db",
    "*.dat_old",
    "*.dat_new",
    ".fabric/*",
    ".mixin.out/*",
    ".cache/*",
    "backups/*",
    "simplebackups/*",
    "ftbbackups*/*",
    "peerhost_void_standby/*",
    "peerhost_void_standby_nether/*",
    "peerhost_void_standby_the_end/*",
    "DistantHorizons.sqlite*",
    "bluemap/web/maps/*",
    "plugins/bluemap/web/maps/*",
    "plugins/dynmap/web/tiles/*",
    "plugins/squaremap/web/tiles/*",
    "plugins/pl3xmap/web/tiles/*",
    "plugins/coreprotect/database.db*",
    "*.db-wal",
    "*.db-shm",
    "*.sqlite-wal",
    "*.sqlite-shm",
    "*.hprof",
    "ftbackups*/*",
    "aromabackup/*",
    "drivebackup/*",
    "ebackup/*",
    "serverbackup/*",
    "local/ftbchunks/data/*",
    "xaero/*",
    "xaeroworldmap/*",
    "journeymap/*",
    "voicechat_recordings/*",
)

DEFAULT_USER_SAFE_PATTERNS: tuple[str, ...] = (
    "options.txt",
    "optionsof.txt",
    "servers.dat",
    "usercache.json",
    "usernamecache.json",
    "logs/*",
    "crash-reports/*",
    "debug/*",
    "screenshots/*",
    "saves/*",
    "schematics/*",
    "resourcepacks/*",
    "shaderpacks/*",
    "TLauncher*",
    "skin_*",
    ".auth/*",
    "launcher_profiles.json",
    "launcher_accounts.json",
    "session.lock",
    "libraries/*",
    "versions/*",
)

# Host tunnel origin certificates and credential manifests that must never be
# served in public/participant World manifests or unauthenticated downloads.
DEFAULT_HOST_CREDENTIAL_PATTERNS: tuple[str, ...] = (
    "cert.pem",
    "*.pem",
    "*.key",
    "*.p12",
    "*.pfx",
    "*.jks",
    "cloudflared-tunnel/config.yaml",
    "cloudflared-tunnel/config.yml",
    "cloudflared-tunnel/*.yaml",
    "cloudflared-tunnel/*.yml",
    "cloudflared-tunnel/*.json",
    ".cloudflared/*",
    "api_config.yaml",
    "api_config.yml",
    "server_tunnel/*",
    ".env",
    ".env.*",
    "rathole*.toml",
    "frpc*.toml",
    "frpc*.ini",
    "frps*.toml",
    "frps*.ini",
    "forwarding.secret",
    "config/paper-global.yml",
    "paper.yml",
    "config/FabricProxy-Lite.toml",
    "config/pcf-*.toml",
    "config/proxy-compatible-forge*.toml",
    "velocity.toml",
    "gate.yml",
    "picolimbo.toml",
    "plugins/peerhost-standby/*.yml",
    "plugins/PeerHostStandby/*.yml",
    "standby.secret",
    "host-settings.json",
    "participant-settings.json",
    "launcher.json",
    "velocity-forwarding.secret",
    "CONNECT_GUIDE.txt",
    "client-onboarding/*",
    ".session_token",
    "processes.json",
    "pending_logs.jsonl",
)

# Native executables, OS scripts, and non-JAR Java bytecode disallowed even for
# authenticated Admin Console uploads.
DEFAULT_ADMIN_BLOCKED_EXECUTABLE_PATTERNS: tuple[str, ...] = (
    "*.exe",
    "*.dll",
    "*.so",
    "*.dylib",
    "*.sh",
    "*.bat",
    "*.cmd",
    "*.ps1",
    "*.vbs",
    "*.hta",
    "*.scr",
    "*.lnk",
    "*.war",
    "*.class",
)

_ADMIN_BLOCKED_EXECUTABLES_FOLDED: tuple[str, ...] = tuple(
    p.casefold() for p in DEFAULT_ADMIN_BLOCKED_EXECUTABLE_PATTERNS
)
_ADMIN_ADDON_DIRS: frozenset[str] = frozenset({"plugins", "mods"})

# Root-only credential filenames (avoids hiding unrelated nested mod configs
# such as `plugins/MyPlugin/config.yaml` from World sync while still protecting
# a top-level `config.yaml`).
_ROOT_HOST_CREDENTIAL_NAMES: frozenset[str] = frozenset({"config.yaml", "config.yml"})

DEFAULT_DIST_EXCLUDED_DIRS: tuple[str, ...] = (
    "__pycache__",
    ".git",
    ".venv",
    ".pytest_cache",
    ".mypy_cache",
    ".ruff_cache",
    "world",
    "logs",
    "cache",
    "runtime",
    "dist",
    "build",
    "*.egg-info",
)

DEFAULT_DIST_EXCLUDED_FILES: tuple[str, ...] = (
    "settings.json",
    "host-settings.json",
    "participant-settings.json",
    "launcher.json",
    "velocity-forwarding.secret",
    "CONNECT_GUIDE.txt",
    "launcher.py",
    ".env",
    ".env.*",
    ".session_token",
    "processes.json",
    "pending_logs.jsonl",
    ".DS_Store",
    "desktop.ini",
    "Thumbs.db",
)

DEFAULT_DIST_EXCLUDED_GLOBS: tuple[str, ...] = (
    "*.tmp",
    "*.log",
    "*.pyc",
    "*.pyo",
    "*.db",
    "*.sqlite",
    "*.sqlite*",
    "*.pem",
    "*.key",
)


def _dedupe_patterns(patterns: Iterable[str], *, field_name: str = "patterns") -> tuple[str, ...]:
    """Deduplicate pattern strings case-insensitively while preserving order.

    Rejects bare ``str`` / ``bytes`` inputs so callers cannot accidentally split a
    single pattern into individual characters.
    """
    if isinstance(patterns, (str, bytes, bytearray)):
        raise TypeError(
            f"Policy field {field_name!r} must be an iterable of strings, "
            f"not {type(patterns).__name__}."
        )
    seen: set[str] = set()
    result: list[str] = []
    for raw in patterns:
        if not isinstance(raw, str):
            raise TypeError(
                f"Policy field {field_name!r} entries must be strings, got {type(raw).__name__}."
            )
        cleaned = raw.replace("\\", "/").strip()
        if not cleaned:
            continue
        key = cleaned.casefold()
        if key not in seen:
            seen.add(key)
            result.append(cleaned)
    return tuple(result)


def _matches_any(folded_path: str, parts: list[str], patterns: tuple[str, ...]) -> bool:
    """Case-folded linear-time match against full relative path, basename, and nested suffixes."""
    basename = parts[-1]
    for raw_pattern in patterns:
        pat = raw_pattern.casefold()
        if "/" not in pat:
            if fnmatch.fnmatchcase(folded_path, pat) or fnmatch.fnmatchcase(basename, pat):
                return True
        elif fnmatch.fnmatchcase(folded_path, pat) or fnmatch.fnmatchcase(folded_path, f"*/{pat}"):
            return True
    return False


def _compile_folded_patterns(
    patterns: tuple[str, ...],
) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Split case-folded patterns into basename-only and slash-containing tuples."""
    base_pats: list[str] = []
    path_pats: list[str] = []
    for raw_pattern in patterns:
        pat = raw_pattern.casefold()
        if "/" in pat:
            path_pats.append(pat)
        else:
            base_pats.append(pat)
    return tuple(base_pats), tuple(path_pats)


def _matches_folded(
    folded_path: str,
    basename: str,
    compiled: tuple[tuple[str, ...], tuple[str, ...]],
) -> bool:
    """Match a pre-folded POSIX path against pre-compiled basename and path globs."""
    base_pats, path_pats = compiled
    for pat in base_pats:
        if fnmatch.fnmatchcase(folded_path, pat) or fnmatch.fnmatchcase(basename, pat):
            return True
    for pat in path_pats:
        if fnmatch.fnmatchcase(folded_path, pat) or fnmatch.fnmatchcase(folded_path, f"*/{pat}"):
            return True
    return False


_ADMIN_BLOCKED_COMPILED: tuple[tuple[str, ...], tuple[str, ...]] = _compile_folded_patterns(
    _ADMIN_BLOCKED_EXECUTABLES_FOLDED
)
_DEFAULT_STRICT_WORLD_PATTERNS_FOLDED: tuple[str, ...] = tuple(
    p.casefold() for p in DEFAULT_STRICT_WORLD_ALLOWLIST_PATTERNS
)


def _prepare(rel_path: str) -> tuple[str, list[str]]:
    normalized = normalize_rel_path(rel_path)
    folded = normalized.casefold()
    return folded, folded.split("/")


def _matches_anchored_strict_pattern(parts: list[str], folded_pattern: str) -> bool:
    """Match case-folded path segments against an anchored pattern without prepending ``*/``."""
    pat_parts = [seg for seg in folded_pattern.strip("/").split("/") if seg]
    if not pat_parts:
        return False
    first_pat = pat_parts[0]
    first_is_wildcard = any(ch in first_pat for ch in ("*", "?", "["))
    if first_is_wildcard and parts[0] in _STRICT_RESERVED_NON_WORLD_ROOTS:
        return False
    if "datapacks" in parts and "datapacks" not in pat_parts:
        return False
    if pat_parts[-1] in ("*", "**"):
        prefix = pat_parts[:-1]
        if len(parts) < len(prefix) + 1:
            return False
        return all(
            fnmatch.fnmatchcase(seg, pat_seg)
            for seg, pat_seg in zip(parts[: len(prefix)], prefix, strict=True)
        )
    if len(parts) != len(pat_parts):
        return False
    return all(
        fnmatch.fnmatchcase(seg, pat_seg) for seg, pat_seg in zip(parts, pat_parts, strict=True)
    )


def _matches_strict_world_allowlist(
    rel_path: str,
    *,
    patterns: tuple[str, ...] | None = None,
) -> bool:
    """Segment-aware anchored matcher for ``strict_world_allowlist`` upload enforcement.

    Allows exact root ``usercache.json`` / ``usernamecache.json``, default world roots
    (``world``, ``world_nether``, ``world_the_end`` outside ``datapacks/``), and
    single-top-level non-reserved world roots containing standard Minecraft world files
    or subdirectories, plus any explicitly configured anchored custom patterns.
    """
    try:
        _, parts = _prepare(rel_path)
    except PathTraversalError:
        return False

    active_patterns = (
        _DEFAULT_STRICT_WORLD_PATTERNS_FOLDED
        if patterns is None
        else tuple(p.casefold() for p in patterns)
    )

    if active_patterns == _DEFAULT_STRICT_WORLD_PATTERNS_FOLDED:
        if len(parts) == 1:
            return parts[0] in _STRICT_WORLD_ROOT_FILES
        world_root = parts[0]
        if world_root in _STRICT_RESERVED_NON_WORLD_ROOTS:
            return False
        rest = parts[1:]
        if "datapacks" in rest:
            return False
        if world_root in _STRICT_DEFAULT_WORLD_ROOTS:
            return True
        if len(rest) == 1:
            return rest[0] in _STRICT_ALLOWED_WORLD_FILES
        return rest[0] in _STRICT_ALLOWED_WORLD_SUBDIRS

    return any(_matches_anchored_strict_pattern(parts, pat) for pat in active_patterns)


@dataclass(frozen=True, slots=True)
class SyncPolicy:
    """Classification rules governing World file uploads, reverts, pruning, and manifests."""

    restricted: tuple[str, ...] = DEFAULT_RESTRICTED_PATTERNS
    readonly: tuple[str, ...] = DEFAULT_READONLY_PATTERNS
    ignored: tuple[str, ...] = DEFAULT_IGNORED_PATTERNS
    user_safe: tuple[str, ...] = DEFAULT_USER_SAFE_PATTERNS
    host_credentials: tuple[str, ...] = DEFAULT_HOST_CREDENTIAL_PATTERNS
    policy_profile: PolicyProfile = "balanced"
    strict_world_allowlist: tuple[str, ...] = DEFAULT_STRICT_WORLD_ALLOWLIST_PATTERNS
    _restricted_folded: tuple[tuple[str, ...], tuple[str, ...]] = field(
        init=False, repr=False, compare=False
    )
    _readonly_folded: tuple[tuple[str, ...], tuple[str, ...]] = field(
        init=False, repr=False, compare=False
    )
    _ignored_folded: tuple[tuple[str, ...], tuple[str, ...]] = field(
        init=False, repr=False, compare=False
    )
    _user_safe_folded: tuple[tuple[str, ...], tuple[str, ...]] = field(
        init=False, repr=False, compare=False
    )
    _host_credentials_folded: tuple[tuple[str, ...], tuple[str, ...]] = field(
        init=False, repr=False, compare=False
    )
    _strict_world_allowlist_folded: tuple[str, ...] = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        if self.policy_profile not in _VALID_POLICY_PROFILES:
            raise ValueError(
                f"Invalid policy_profile {self.policy_profile!r}; expected one of "
                f"{sorted(_VALID_POLICY_PROFILES)}."
            )
        restricted = _dedupe_patterns(self.restricted, field_name="restricted")
        readonly = _dedupe_patterns(self.readonly, field_name="readonly")
        ignored = _dedupe_patterns(self.ignored, field_name="ignored")
        user_safe = _dedupe_patterns(self.user_safe, field_name="user_safe")
        host_credentials = _dedupe_patterns(
            self.host_credentials, field_name="host_credentials"
        )
        strict_world_allowlist = _dedupe_patterns(
            self.strict_world_allowlist, field_name="strict_world_allowlist"
        )
        object.__setattr__(self, "restricted", restricted)
        object.__setattr__(self, "readonly", readonly)
        object.__setattr__(self, "ignored", ignored)
        object.__setattr__(self, "user_safe", user_safe)
        object.__setattr__(self, "host_credentials", host_credentials)
        object.__setattr__(self, "strict_world_allowlist", strict_world_allowlist)
        object.__setattr__(self, "_restricted_folded", _compile_folded_patterns(restricted))
        object.__setattr__(self, "_readonly_folded", _compile_folded_patterns(readonly))
        object.__setattr__(self, "_ignored_folded", _compile_folded_patterns(ignored))
        object.__setattr__(self, "_user_safe_folded", _compile_folded_patterns(user_safe))
        object.__setattr__(
            self, "_host_credentials_folded", _compile_folded_patterns(host_credentials)
        )
        object.__setattr__(
            self,
            "_strict_world_allowlist_folded",
            tuple(p.casefold() for p in strict_world_allowlist),
        )

    def with_extra_restricted(self, patterns: Iterable[str]) -> SyncPolicy:
        """Return a new :class:`SyncPolicy` appending ``patterns`` to ``restricted``."""
        extra = _dedupe_patterns(patterns, field_name="patterns")
        if not extra:
            return self
        normalized_extra: list[str] = []
        for item in extra:
            try:
                normalized_extra.append(normalize_rel_path(item))
            except PathTraversalError:
                normalized_extra.append(item)
        return SyncPolicy(
            restricted=(*self.restricted, *normalized_extra),
            readonly=self.readonly,
            ignored=self.ignored,
            user_safe=self.user_safe,
            host_credentials=self.host_credentials,
            policy_profile=self.policy_profile,
            strict_world_allowlist=self.strict_world_allowlist,
        )

    def with_profile(self, profile: PolicyProfile) -> SyncPolicy:
        """Return a new :class:`SyncPolicy` with ``policy_profile`` updated."""
        if profile == self.policy_profile:
            return self
        return SyncPolicy(
            restricted=self.restricted,
            readonly=self.readonly,
            ignored=self.ignored,
            user_safe=self.user_safe,
            host_credentials=self.host_credentials,
            policy_profile=profile,
            strict_world_allowlist=self.strict_world_allowlist,
        )

    def is_meta(self, rel_path: str) -> bool:
        """Return ``True`` if ``rel_path`` sits inside or equals a ``meta`` segment."""
        _, parts = _prepare(rel_path)
        return "meta" in parts

    def is_restricted(self, rel_path: str) -> bool:
        """Return ``True`` if ``rel_path`` is server-owned and cannot be modified by a Host."""
        folded, parts = _prepare(rel_path)
        return _matches_folded(folded, parts[-1], self._restricted_folded)

    def is_readonly(self, rel_path: str) -> bool:
        """Return ``True`` if ``rel_path`` is download-only infrastructure."""
        folded, parts = _prepare(rel_path)
        return _matches_folded(folded, parts[-1], self._readonly_folded)

    def is_ignored(self, rel_path: str) -> bool:
        """Return ``True`` if ``rel_path`` is transient/ignored garbage or lock state."""
        folded, parts = _prepare(rel_path)
        return _matches_folded(folded, parts[-1], self._ignored_folded)

    def is_user_safe(self, rel_path: str) -> bool:
        """Return ``True`` if ``rel_path`` is preserved locally during mirror-sync pruning."""
        folded, parts = _prepare(rel_path)
        return _matches_folded(folded, parts[-1], self._user_safe_folded)

    def is_host_credential_path(self, rel_path: str) -> bool:
        """Return ``True`` if ``rel_path`` holds host Tunnel certificates or credentials."""
        folded, parts = _prepare(rel_path)
        if len(parts) == 1 and parts[0] in _ROOT_HOST_CREDENTIAL_NAMES:
            return True
        return _matches_folded(folded, parts[-1], self._host_credentials_folded)

    def can_upload(self, rel_path: str) -> tuple[bool, str | None]:
        """Return ``(allowed, rejection_reason)`` for a Host uploading ``rel_path``."""
        try:
            normalized = normalize_rel_path(rel_path)
        except PathTraversalError as exc:
            return False, f"Invalid file path: {exc}"

        folded = normalized.casefold()
        parts = folded.split("/")
        basename = parts[-1]
        if "meta" in parts:
            return False, f"Access to meta folder is restricted: '{normalized}'."
        if (len(parts) == 1 and parts[0] in _ROOT_HOST_CREDENTIAL_NAMES) or _matches_folded(
            folded, basename, self._host_credentials_folded
        ):
            return False, f"File '{normalized}' is a protected host credential."
        if _matches_folded(folded, basename, self._restricted_folded):
            return False, f"File '{normalized}' is restricted and cannot be modified by client."
        if _matches_folded(folded, basename, self._readonly_folded):
            return False, f"File '{normalized}' is read-only and cannot be uploaded by client."
        if _matches_folded(folded, basename, self._ignored_folded):
            return False, f"File '{normalized}' is ignored by server policy."
        if self.policy_profile == "strict_world_allowlist" and not _matches_strict_world_allowlist(
            normalized,
            patterns=self._strict_world_allowlist_folded,
        ):
            return (
                False,
                f"File '{normalized}' is outside strict_world_allowlist upload policy.",
            )
        return True, None

    def is_server_managed(self, rel_path: str) -> bool:
        """Return ``True`` when ``rel_path`` is manifest-included but not Host-uploadable."""
        return self.should_include_in_manifest(rel_path) and not self.can_upload(rel_path)[0]

    def can_admin_access(self, rel_path: str) -> tuple[bool, str | None]:
        """Return ``(allowed, rejection_reason)`` for an Admin Console reading/listing ``rel_path``.

        Hard-denies ``meta`` segments, top-level ``blobs`` storage, ``cloudflared-tunnel``,
        and all :meth:`is_host_credential_path` patterns even for authenticated VPS admins.
        """
        try:
            normalized = normalize_rel_path(rel_path)
        except PathTraversalError as exc:
            return False, f"Invalid file path: {exc}"

        folded = normalized.casefold()
        parts = folded.split("/")
        if "meta" in parts:
            return False, f"Access to meta folder is restricted: '{normalized}'."
        if parts[0] == "blobs":
            return False, f"Access to blobs folder is restricted: '{normalized}'."
        if parts[0] == "cloudflared-tunnel":
            return False, f"File '{normalized}' is a protected host credential."
        if (len(parts) == 1 and parts[0] in _ROOT_HOST_CREDENTIAL_NAMES) or _matches_folded(
            folded, parts[-1], self._host_credentials_folded
        ):
            return False, f"File '{normalized}' is a protected host credential."
        return True, None

    def can_admin_upload(
        self,
        rel_path: str,
        *,
        server_jar: str = "server.jar",
    ) -> tuple[bool, str | None]:
        """Return ``(allowed, rejection_reason)`` for an Admin Console writing ``rel_path``.

        Enforces all :meth:`can_admin_access` hard-denies, blocks native executables,
        OS scripts, and loose Java class/war files, and permits ``.jar`` /
        ``.jar.disabled`` files strictly inside direct ``plugins/``, direct ``mods/``,
        or the configured ``server_jar`` path (exact ``.jar`` match).
        """
        allowed, reason = self.can_admin_access(rel_path)
        if not allowed:
            return False, reason

        normalized = normalize_rel_path(rel_path)
        folded = normalized.casefold()
        parts = folded.split("/")
        basename = parts[-1]

        if _matches_folded(folded, basename, _ADMIN_BLOCKED_COMPILED):
            return (
                False,
                f"Executable or script file is disallowed for admin upload: '{normalized}'.",
            )

        is_disabled_jar = basename.endswith(".jar.disabled")
        is_jar = basename.endswith(".jar")
        if is_jar or is_disabled_jar:
            stem = basename.removesuffix(".disabled").removesuffix(".jar")
            if not stem:
                return False, f"Invalid JAR filename: '{normalized}'."

            server_jar_folded: str | None = None
            if isinstance(server_jar, str) and server_jar.strip():
                try:
                    server_jar_folded = normalize_rel_path(server_jar.strip()).casefold()
                except PathTraversalError:
                    server_jar_folded = None

            if is_jar and server_jar_folded is not None and folded == server_jar_folded:
                return True, None
            if len(parts) == 2 and parts[0] in _ADMIN_ADDON_DIRS:
                return True, None
            return (
                False,
                "JAR files may only be uploaded directly under 'plugins/', 'mods/', "
                f"or the configured server_jar path: '{normalized}'.",
            )

        return True, None

    def should_include_in_manifest(self, rel_path: str) -> bool:
        """Return ``True`` if ``rel_path`` should appear in the World Manifest."""
        try:
            folded, parts = _prepare(rel_path)
        except PathTraversalError:
            return False
        basename = parts[-1]
        if "meta" in parts:
            return False
        if (len(parts) == 1 and parts[0] in _ROOT_HOST_CREDENTIAL_NAMES) or _matches_folded(
            folded, basename, self._host_credentials_folded
        ):
            return False
        return not _matches_folded(folded, basename, self._ignored_folded)

    @classmethod
    def from_server_config(cls, config: Mapping[str, Any] | Any) -> SyncPolicy:
        """Build a :class:`SyncPolicy` from a mapping or config model.

        Accepts a dict or ``WorldSyncConfigResponse``-like object and ALWAYS unions
        server-supplied ``restricted``, ``readonly``, ``ignored``, and ``user_safe``
        lists with mandatory client floor defaults so a Coordinator sending ``[]``
        can never weaken client protections or host credential exclusions. When
        ``server_jar`` is explicitly present and non-empty, appends it to ``restricted``.
        """

        def _extract(field_name: str, default: tuple[str, ...]) -> tuple[str, ...]:
            raw = (
                config.get(field_name)
                if isinstance(config, Mapping)
                else getattr(config, field_name, None)
            )
            if raw is None:
                return default
            server_patterns = _dedupe_patterns(raw, field_name=field_name)
            return _dedupe_patterns((*default, *server_patterns), field_name=field_name)

        restricted = _extract("restricted", DEFAULT_RESTRICTED_PATTERNS)
        raw_server_jar = (
            config.get("server_jar")
            if isinstance(config, Mapping)
            else getattr(config, "server_jar", None)
        )
        if raw_server_jar is not None:
            if not isinstance(raw_server_jar, str):
                raise TypeError(
                    "Policy field 'server_jar' must be a string, "
                    f"got {type(raw_server_jar).__name__}."
                )
            stripped_jar = raw_server_jar.strip()
            if stripped_jar:
                try:
                    jar_pattern = normalize_rel_path(stripped_jar)
                except PathTraversalError:
                    jar_pattern = stripped_jar.replace("\\", "/")
                restricted = (*restricted, jar_pattern)

        raw_profile = (
            config.get("policy_profile")
            if isinstance(config, Mapping)
            else getattr(config, "policy_profile", None)
        )
        profile: PolicyProfile = "balanced"
        if raw_profile is not None:
            if not isinstance(raw_profile, str) or raw_profile not in _VALID_POLICY_PROFILES:
                raise ValueError(
                    f"Invalid policy_profile {raw_profile!r}; expected one of "
                    f"{sorted(_VALID_POLICY_PROFILES)}."
                )
            profile = raw_profile  # type: ignore[assignment]

        return cls(
            restricted=restricted,
            readonly=_extract("readonly", DEFAULT_READONLY_PATTERNS),
            ignored=_extract("ignored", DEFAULT_IGNORED_PATTERNS),
            user_safe=_extract("user_safe", DEFAULT_USER_SAFE_PATTERNS),
            host_credentials=DEFAULT_HOST_CREDENTIAL_PATTERNS,
            policy_profile=profile,
        )


@dataclass(frozen=True, slots=True)
class DistributionPolicy:
    """Shared path-segment and glob exclusions for Client Distribution manifests and downloads.

    Matches directory exclusions against exact normalized path segments rather than
    raw substrings so filenames like ``world_sync.py`` or ``catalogs.py`` remain
    served while ``world/level.dat`` and ``logs/client.log`` are rejected identically
    across manifest generation and file serving.
    """

    excluded_dirs: tuple[str, ...] = DEFAULT_DIST_EXCLUDED_DIRS
    excluded_files: tuple[str, ...] = DEFAULT_DIST_EXCLUDED_FILES
    excluded_globs: tuple[str, ...] = DEFAULT_DIST_EXCLUDED_GLOBS

    def __post_init__(self) -> None:
        object.__setattr__(self, "excluded_dirs", _dedupe_patterns(self.excluded_dirs))
        object.__setattr__(self, "excluded_files", _dedupe_patterns(self.excluded_files))
        object.__setattr__(self, "excluded_globs", _dedupe_patterns(self.excluded_globs))

    def is_excluded(self, rel_path: str) -> bool:
        """Return ``True`` if ``rel_path`` is invalid or excluded from Client Distribution."""
        try:
            folded, parts = _prepare(rel_path)
        except PathTraversalError:
            return True

        for segment in parts:
            for dir_pat in self.excluded_dirs:
                if fnmatch.fnmatchcase(segment, dir_pat.casefold()):
                    return True

        filename = parts[-1]
        for file_pat in self.excluded_files:
            if fnmatch.fnmatchcase(filename, file_pat.casefold()):
                return True

        return _matches_any(folded, parts, self.excluded_globs)

    def is_allowed(self, rel_path: str) -> bool:
        """Return ``True`` if ``rel_path`` may be published and served in Client Distribution."""
        return not self.is_excluded(rel_path)

    def should_include(self, rel_path: str) -> bool:
        """Alias for :meth:`is_allowed`."""
        return self.is_allowed(rel_path)


DEFAULT_SYNC_POLICY: SyncPolicy = SyncPolicy()
DEFAULT_DISTRIBUTION_POLICY: DistributionPolicy = DistributionPolicy()

__all__ = [
    "DEFAULT_ADMIN_BLOCKED_EXECUTABLE_PATTERNS",
    "DEFAULT_DISTRIBUTION_POLICY",
    "DEFAULT_DIST_EXCLUDED_DIRS",
    "DEFAULT_DIST_EXCLUDED_FILES",
    "DEFAULT_DIST_EXCLUDED_GLOBS",
    "DEFAULT_HOST_CREDENTIAL_PATTERNS",
    "DEFAULT_IGNORED_PATTERNS",
    "DEFAULT_READONLY_PATTERNS",
    "DEFAULT_RESTRICTED_PATTERNS",
    "DEFAULT_STRICT_WORLD_ALLOWLIST_PATTERNS",
    "DEFAULT_SYNC_POLICY",
    "DEFAULT_USER_SAFE_PATTERNS",
    "DistributionPolicy",
    "PolicyProfile",
    "SyncPolicy",
]
