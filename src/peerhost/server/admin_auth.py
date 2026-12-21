"""Isolated VPS Admin Console authentication, signed cookie sessions, and CSRF protection.

Admin authentication is strictly fail-closed and isolated from peer Host credentials:

- :attr:`AdminAuthService.enabled` is ``True`` **only** when a non-empty ``admin_key``
  is configured. Callers must treat a disabled service as HTTP ``404`` regardless of
  ``require_api_key`` or ``allow_anonymous_read``.
- Session cookies (``ph_admin``) are compact HS256 JWTs signed with a domain-separated
  key derived via ``HMAC-SHA256(secret_key, b"peerhost-admin-session-v1")`` and tagged
  with ``typ="admin_session"``, so peer Host JWTs minted by :class:`TokenService` can
  never validate as admin sessions.
- CSRF tokens are derived with a second domain-separated key
  (``HMAC-SHA256(secret_key, b"peerhost-admin-csrf-v1")``) bound strictly to the
  session ``jti``, paired with exact same-origin (``scheme + host + port``) and
  ``Sec-Fetch-Site`` validation.
"""

from __future__ import annotations

import hmac
import re
import secrets
import threading
import urllib.parse
from collections import OrderedDict
from collections.abc import Callable, Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

import jwt

from peerhost.server.auth import TokenService
from peerhost.server.config import _is_placeholder_secret
from peerhost.server.rate_limit import RateLimiter, normalize_rate_limit_ip
from peerhost.shared.protocol import ADMIN_COOKIE_NAME, CSRF_HEADER

ADMIN_SESSION_COOKIE_NAME: str = ADMIN_COOKIE_NAME
ADMIN_CSRF_HEADER_NAME: str = CSRF_HEADER
ADMIN_COOKIE_PATH: str = "/admin"
ADMIN_SESSION_TTL_SECONDS: int = 28_800  # 8 hours (amendment #16)
ADMIN_SESSION_TOKEN_TYPE: str = "admin_session"  # noqa: S105
MIN_ADMIN_KEY_LENGTH: int = 24
DEFAULT_LOGIN_RATE_LIMIT_REQUESTS: int = 5
DEFAULT_LOGIN_RATE_LIMIT_WINDOW_SECONDS: float = 60.0
DEFAULT_MAX_REVOKED_JTIS: int = 10_000

_SESSION_KEY_DOMAIN: bytes = b"peerhost-admin-session-v1"
_CSRF_KEY_DOMAIN: bytes = b"peerhost-admin-csrf-v1"
_REQUIRED_ADMIN_CLAIMS: list[str] = ["typ", "jti", "iat", "exp"]
_ALLOWED_SEC_FETCH_SITES: frozenset[str] = frozenset({"same-origin", "none"})
_CONTROL_CHAR_RE: re.Pattern[str] = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_CONTROL_OR_SPACE_RE: re.Pattern[str] = re.compile(r"[\s\x00-\x1f\x7f-\x9f]")
_ADMIN_PLACEHOLDER_MARKERS: tuple[str, ...] = (
    "your-admin-key",
    "your_admin_key",
    "default-admin-key",
    "default_admin_key",
    "insecure-admin-key",
    "insecure_admin_key",
    "example-admin-key",
    "example_admin_key",
)


class AdminAuthError(Exception):
    """Base domain exception for Admin Console authentication and CSRF failures."""


class AdminDisabledError(AdminAuthError):
    """Raised when an Admin Console operation is attempted while ``PEERHOST_ADMIN_KEY`` is unset."""


class AdminInvalidCredentialsError(AdminAuthError):
    """Raised when the supplied ``PEERHOST_ADMIN_KEY`` does not match the configured secret."""


class AdminSessionError(AdminAuthError):
    """Raised when the ``ph_admin`` session cookie is missing, invalid, expired, or revoked."""


class AdminCsrfError(AdminAuthError):
    """Raised when CSRF token, same-origin, ``Sec-Fetch-Site``, or ``Content-Type`` check fails."""


class AdminRateLimitedError(AdminAuthError):
    """Raised when a client IP exceeds the dedicated admin login brute-force threshold."""

    def __init__(self, message: str, *, retry_after: int) -> None:
        super().__init__(message)
        self.retry_after = max(1, int(retry_after))


@dataclass(frozen=True, slots=True)
class AdminSession:
    """Verified claims and bound CSRF token for an active Admin Console session."""

    jti: str
    issued_at: int
    expires_at: int
    csrf_token: str

    @property
    def expires_at_iso(self) -> str:
        """Return ``expires_at`` formatted as a UTC ISO-8601 timestamp ending in ``Z``."""
        return datetime.fromtimestamp(self.expires_at, tz=UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass(frozen=True, slots=True)
class MintedAdminSession:
    """Newly issued signed ``ph_admin`` JWT cookie value paired with its session metadata."""

    token: str
    session: AdminSession


def _default_is_placeholder(value: str) -> bool:
    if _is_placeholder_secret(value):
        return True
    folded = value.strip().casefold()
    return any(marker in folded for marker in _ADMIN_PLACEHOLDER_MARKERS)


def _derive_domain_key(secret_key: str, domain: bytes) -> bytes:
    return hmac.new(secret_key.encode("utf-8"), domain, "sha256").digest()


def _compare_utf8_constant_time(left: str, right: str) -> bool:
    try:
        return hmac.compare_digest(left.encode("utf-8"), right.encode("utf-8"))
    except UnicodeEncodeError:
        return False


def validate_admin_key(
    admin_key: str,
    *,
    api_key: str = "",
    secret_key: str = "",
    is_placeholder_fn: Callable[[str], bool] | None = None,
    min_length: int = MIN_ADMIN_KEY_LENGTH,
) -> str:
    """Validate a configured ``PEERHOST_ADMIN_KEY`` value.

    Enforces:
    - non-empty string without C0/C1 control characters or invalid UTF-8 surrogates
    - minimum length of ``min_length`` characters (default ``24``)
    - rejected by placeholder detector (defaults to server placeholder list + admin markers)
    - strictly distinct from ``api_key`` and ``secret_key`` via constant-time
      ``hmac.compare_digest`` on UTF-8 bytes
    """
    if isinstance(min_length, bool) or not isinstance(min_length, int) or min_length < 1:
        raise ValueError("min_length must be a positive integer.")
    if not isinstance(admin_key, str):
        raise ValueError("PEERHOST_ADMIN_KEY must be a string.")
    if _CONTROL_CHAR_RE.search(admin_key):
        raise ValueError("PEERHOST_ADMIN_KEY must not contain control characters.")

    cleaned = admin_key.strip()
    if not cleaned:
        raise ValueError("PEERHOST_ADMIN_KEY must not be empty.")
    try:
        cleaned.encode("utf-8")
    except UnicodeEncodeError as exc:
        raise ValueError("PEERHOST_ADMIN_KEY must contain valid UTF-8 characters.") from exc

    placeholder_check = (
        is_placeholder_fn if is_placeholder_fn is not None else _default_is_placeholder
    )
    if placeholder_check(cleaned):
        raise ValueError(
            "PEERHOST_ADMIN_KEY matches a known insecure placeholder value. "
            f"Set a unique, randomly generated key of at least {min_length} characters."
        )

    if len(cleaned) < min_length:
        raise ValueError(
            f"PEERHOST_ADMIN_KEY must be at least {min_length} characters long "
            f"(got {len(cleaned)})."
        )

    if isinstance(api_key, str):
        cleaned_api = api_key.strip()
        if cleaned_api and _compare_utf8_constant_time(cleaned, cleaned_api):
            raise ValueError(
                "PEERHOST_ADMIN_KEY must not equal PEERHOST_API_KEY; use a separate secret."
            )

    if isinstance(secret_key, str):
        cleaned_secret = secret_key.strip()
        if cleaned_secret and _compare_utf8_constant_time(cleaned, cleaned_secret):
            raise ValueError(
                "PEERHOST_ADMIN_KEY must not equal PEERHOST_SECRET_KEY; use a separate secret."
            )

    return cleaned


def _default_port_for_scheme(scheme: str) -> int:
    return 443 if scheme == "https" else 80


def _parse_origin_tuple(
    raw_value: str,
    *,
    require_origin_only: bool,
) -> tuple[str, str, int] | None:
    if not isinstance(raw_value, str):
        return None
    if _CONTROL_CHAR_RE.search(raw_value):
        return None
    cleaned = raw_value.strip()
    if not cleaned or cleaned.casefold() == "null":
        return None
    if _CONTROL_OR_SPACE_RE.search(cleaned) or "\\" in cleaned:
        return None

    parsed = urllib.parse.urlsplit(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        return None
    if parsed.username is not None or parsed.password is not None:
        return None
    if require_origin_only and (parsed.path or parsed.query or parsed.fragment):
        return None

    hostname = parsed.hostname
    if not hostname:
        return None
    try:
        port = parsed.port
    except ValueError:
        return None

    effective_port = _default_port_for_scheme(scheme) if port is None else port
    if not (1 <= effective_port <= 65535):
        return None
    return scheme, hostname.lower(), effective_port


def _parse_expected_origin(
    expected_scheme: str,
    expected_host_port: str,
) -> tuple[str, str, int] | None:
    if not isinstance(expected_scheme, str) or not isinstance(expected_host_port, str):
        return None
    if _CONTROL_CHAR_RE.search(expected_scheme) or _CONTROL_CHAR_RE.search(expected_host_port):
        return None
    scheme = expected_scheme.strip().lower()
    host_port = expected_host_port.strip()
    if scheme not in ("http", "https") or not host_port:
        return None
    if _CONTROL_OR_SPACE_RE.search(host_port) or "/" in host_port or "\\" in host_port:
        return None
    if "@" in host_port or "?" in host_port or "#" in host_port:
        return None
    return _parse_origin_tuple(f"{scheme}://{host_port}", require_origin_only=True)


def verify_same_origin(
    origin: str | None,
    referer: str | None,
    sec_fetch_site: str | None,
    expected_scheme: str,
    expected_host_port: str,
) -> bool:
    """Verify that a browser mutation request originates from the exact expected origin.

    Compares normalized ``(scheme, host, effective_port)`` with default-port
    canonicalization (``80`` for ``http``, ``443`` for ``https``). Explicitly rejects:

    - ``Origin: null`` (sandboxed iframes, ``file://``, data URLs, redirects)
    - empty or malformed ``Origin`` headers (without falling back to ``Referer``)
    - ``Sec-Fetch-Site: cross-site``, ``same-site``, or any value outside
      ``{"same-origin", "none"}`` when the header is present
    - requests missing both ``Origin`` and ``Referer`` (fail-closed)
    """
    expected = _parse_expected_origin(expected_scheme, expected_host_port)
    if expected is None:
        return False

    if sec_fetch_site is not None:
        if not isinstance(sec_fetch_site, str) or _CONTROL_CHAR_RE.search(sec_fetch_site):
            return False
        cleaned_sfs = sec_fetch_site.strip().lower()
        if cleaned_sfs and cleaned_sfs not in _ALLOWED_SEC_FETCH_SITES:
            return False

    if origin is not None:
        parsed_origin = _parse_origin_tuple(origin, require_origin_only=True)
        return parsed_origin is not None and parsed_origin == expected

    if referer is not None:
        parsed_referer = _parse_origin_tuple(referer, require_origin_only=False)
        return parsed_referer is not None and parsed_referer == expected

    return False


def verify_content_type(
    content_type: str | None,
    *,
    allowed: frozenset[str] = frozenset({"application/json"}),
) -> bool:
    """Verify the request media type (ignoring optional ``; charset=...`` parameters)."""
    if not isinstance(content_type, str) or not content_type.strip():
        return False
    if _CONTROL_CHAR_RE.search(content_type):
        return False
    media_type = content_type.split(";", 1)[0].strip().lower()
    return media_type in allowed


class AdminAuthService:
    """Deep module managing isolated Admin Console login, cookies, revocation, and CSRF."""

    def __init__(
        self,
        *,
        secret_key: str,
        admin_key: str = "",
        api_key: str = "",
        session_ttl_seconds: int = ADMIN_SESSION_TTL_SECONDS,
        login_max_requests: int = DEFAULT_LOGIN_RATE_LIMIT_REQUESTS,
        login_window_seconds: float = DEFAULT_LOGIN_RATE_LIMIT_WINDOW_SECONDS,
        max_revoked_jtis: int = DEFAULT_MAX_REVOKED_JTIS,
        validate_key: bool = True,
        is_placeholder_fn: Callable[[str], bool] | None = None,
        clock: Callable[[], float] | None = None,
        wall_clock: Callable[[], datetime] | None = None,
        on_revoke_jti: Callable[[str, int], None] | None = None,
    ) -> None:
        if isinstance(session_ttl_seconds, bool) or session_ttl_seconds < 1:
            raise ValueError("session_ttl_seconds must be at least 1.")
        if isinstance(max_revoked_jtis, bool) or max_revoked_jtis < 1:
            raise ValueError("max_revoked_jtis must be at least 1.")

        self._session_ttl_seconds = int(session_ttl_seconds)
        self._max_revoked_jtis = int(max_revoked_jtis)
        self._wall_clock = wall_clock
        self._on_revoke_jti = on_revoke_jti
        self._lock = threading.Lock()
        self._revoked_jtis: OrderedDict[str, int] = OrderedDict()
        self._login_limiter = RateLimiter(
            max_requests=login_max_requests,
            window_seconds=login_window_seconds,
            clock=clock,
        )

        raw_admin = admin_key.strip() if isinstance(admin_key, str) else ""
        if not raw_admin:
            self._enabled = False
            self._admin_key = ""
            self._signing_key = b""
            self._csrf_key = b""
            return

        if not isinstance(secret_key, str) or not secret_key.strip():
            raise ValueError("secret_key must not be empty when admin_key is configured.")
        cleaned_secret = secret_key.strip()

        if validate_key:
            validated_admin = validate_admin_key(
                admin_key,
                api_key=api_key,
                secret_key=cleaned_secret,
                is_placeholder_fn=is_placeholder_fn,
            )
        else:
            if _CONTROL_CHAR_RE.search(admin_key):
                raise ValueError("PEERHOST_ADMIN_KEY must not contain control characters.")
            validated_admin = raw_admin

        self._enabled = True
        self._admin_key = validated_admin
        self._signing_key = _derive_domain_key(cleaned_secret, _SESSION_KEY_DOMAIN)
        self._csrf_key = _derive_domain_key(cleaned_secret, _CSRF_KEY_DOMAIN)

    def __repr__(self) -> str:
        return (
            f"AdminAuthService(enabled={self._enabled!r}, "
            f"session_ttl_seconds={self._session_ttl_seconds!r})"
        )

    @property
    def enabled(self) -> bool:
        """``True`` only when a non-empty ``PEERHOST_ADMIN_KEY`` is configured."""
        return self._enabled

    @property
    def session_ttl_seconds(self) -> int:
        """Lifetime of minted ``ph_admin`` session cookies in seconds (default ``28800``)."""
        return self._session_ttl_seconds

    @property
    def login_limiter(self) -> RateLimiter:
        """Dedicated sliding-window brute-force limiter (default ``5`` requests / ``60s``)."""
        return self._login_limiter

    def _require_enabled(self) -> None:
        if not self._enabled:
            raise AdminDisabledError("Admin Console is disabled (PEERHOST_ADMIN_KEY is unset).")

    def _current_utc(self, now: datetime | None = None) -> datetime:
        if now is not None:
            return now.astimezone(UTC)
        if self._wall_clock is not None:
            return self._wall_clock().astimezone(UTC)
        return datetime.now(UTC)

    def _prune_revoked_locked(self, now_ts: int) -> None:
        expired = [jti for jti, exp_ts in self._revoked_jtis.items() if exp_ts <= now_ts]
        for jti in expired:
            self._revoked_jtis.pop(jti, None)

    def verify_admin_key(self, provided: str | None) -> bool:
        """Verify ``provided`` against the configured admin key in constant time."""
        if not self._enabled:
            return False
        return TokenService.verify_api_key(provided, self._admin_key)

    def login(
        self,
        admin_key: str | None,
        *,
        client_ip: str,
        now: datetime | None = None,
    ) -> MintedAdminSession:
        """Authenticate an admin key with per-IP brute-force rate limiting and mint a session.

        Raises:
            AdminDisabledError: When the Admin Console is disabled.
            AdminRateLimitedError: When ``client_ip`` exceeds the login rate limit.
            AdminInvalidCredentialsError: When ``admin_key`` is missing or incorrect.
        """
        self._require_enabled()
        bucket_key = f"admin_login:{normalize_rate_limit_ip(client_ip)}"
        allowed, retry_after = self._login_limiter.allow(bucket_key)
        if not allowed:
            raise AdminRateLimitedError(
                "Too many admin login attempts. Please wait before retrying.",
                retry_after=retry_after,
            )
        if not self.verify_admin_key(admin_key):
            raise AdminInvalidCredentialsError("Invalid admin key.")
        return self.mint_session(now=now)

    def mint_session(
        self,
        *,
        ttl_seconds: int | None = None,
        now: datetime | None = None,
    ) -> MintedAdminSession:
        """Mint a signed HS256 ``ph_admin`` session JWT and its bound CSRF token."""
        self._require_enabled()
        ttl = self._session_ttl_seconds if ttl_seconds is None else ttl_seconds
        if isinstance(ttl, bool) or ttl < 1:
            raise ValueError("ttl_seconds must be at least 1.")

        issued_dt = self._current_utc(now)
        iat = int(issued_dt.timestamp())
        exp = iat + int(ttl)
        jti = secrets.token_urlsafe(24)

        payload = {
            "typ": ADMIN_SESSION_TOKEN_TYPE,
            "jti": jti,
            "iat": iat,
            "exp": exp,
        }
        encoded = jwt.encode(payload, self._signing_key, algorithm="HS256")
        token_str = encoded if isinstance(encoded, str) else encoded.decode("ascii")
        session = AdminSession(
            jti=jti,
            issued_at=iat,
            expires_at=exp,
            csrf_token=self.derive_csrf_token(jti),
        )
        return MintedAdminSession(token=token_str, session=session)

    def verify_session(
        self,
        token: str | None,
        *,
        now: datetime | None = None,
    ) -> AdminSession:
        """Decode and verify a ``ph_admin`` cookie JWT, checking type, expiry, and revocation.

        Raises:
            AdminDisabledError: When the Admin Console is disabled.
            AdminSessionError: On missing, malformed, wrongly-signed, wrong-type,
                expired, or revoked tokens (including peer Host JWTs).
        """
        self._require_enabled()
        if not isinstance(token, str) or not token.strip():
            raise AdminSessionError("Missing admin session cookie.")

        use_custom_clock = now is not None or self._wall_clock is not None
        now_ts = int(self._current_utc(now).timestamp())
        try:
            payload = jwt.decode(
                token,
                self._signing_key,
                algorithms=["HS256"],
                options={
                    "require": _REQUIRED_ADMIN_CLAIMS,
                    "verify_signature": True,
                    "verify_exp": not use_custom_clock,
                    "verify_iat": not use_custom_clock,
                },
            )
        except jwt.InvalidTokenError as exc:
            raise AdminSessionError("Invalid or expired admin session.") from exc

        if not isinstance(payload, dict):
            raise AdminSessionError("Malformed admin session payload.")

        typ = payload.get("typ")
        jti = payload.get("jti")
        iat = payload.get("iat")
        exp = payload.get("exp")

        if (
            typ != ADMIN_SESSION_TOKEN_TYPE
            or not isinstance(jti, str)
            or not jti
            or isinstance(iat, bool)
            or not isinstance(iat, int)
            or isinstance(exp, bool)
            or not isinstance(exp, int)
            or exp <= iat
        ):
            raise AdminSessionError("Invalid admin session claims.")

        if use_custom_clock and iat > now_ts:
            raise AdminSessionError("Admin session is not yet valid.")
        if use_custom_clock and now_ts >= exp:
            raise AdminSessionError("Admin session has expired.")

        with self._lock:
            self._prune_revoked_locked(now_ts)
            if jti in self._revoked_jtis:
                raise AdminSessionError("Admin session has been revoked.")

        return AdminSession(
            jti=jti,
            issued_at=iat,
            expires_at=exp,
            csrf_token=self.derive_csrf_token(jti),
        )

    def load_revoked_jtis(
        self,
        entries: Iterable[tuple[str, int]],
        *,
        now: datetime | None = None,
    ) -> int:
        """Hydrate persisted unexpired revoked JTIs at startup without re-persisting (F-19)."""
        now_ts = int(self._current_utc(now).timestamp())
        loaded = 0
        with self._lock:
            self._prune_revoked_locked(now_ts)
            for jti, exp_ts in entries:
                if not jti or int(exp_ts) <= now_ts:
                    continue
                if jti in self._revoked_jtis:
                    self._revoked_jtis[jti] = max(self._revoked_jtis[jti], int(exp_ts))
                    self._revoked_jtis.move_to_end(jti)
                    continue
                while len(self._revoked_jtis) >= self._max_revoked_jtis:
                    self._revoked_jtis.popitem(last=False)
                self._revoked_jtis[jti] = int(exp_ts)
                loaded += 1
        return loaded

    def revoke_jti(
        self,
        jti: str,
        *,
        expires_at: int | None = None,
        now: datetime | None = None,
    ) -> None:
        """Add ``jti`` to the revocation set until ``expires_at`` and persist if configured."""
        if not isinstance(jti, str) or not jti:
            raise ValueError("jti must be a non-empty string.")
        now_ts = int(self._current_utc(now).timestamp())
        exp_ts = now_ts + self._session_ttl_seconds if expires_at is None else int(expires_at)
        if exp_ts <= now_ts:
            return
        with self._lock:
            self._prune_revoked_locked(now_ts)
            if jti in self._revoked_jtis:
                self._revoked_jtis[jti] = max(self._revoked_jtis[jti], exp_ts)
                self._revoked_jtis.move_to_end(jti)
            else:
                while len(self._revoked_jtis) >= self._max_revoked_jtis:
                    self._revoked_jtis.popitem(last=False)
                self._revoked_jtis[jti] = exp_ts
        if self._on_revoke_jti is not None:
            self._on_revoke_jti(jti, exp_ts)

    def is_revoked(self, jti: str, *, now: datetime | None = None) -> bool:
        """Return ``True`` if ``jti`` is currently present (and unexpired) in the revocation set."""
        if not isinstance(jti, str) or not jti:
            return False
        now_ts = int(self._current_utc(now).timestamp())
        with self._lock:
            self._prune_revoked_locked(now_ts)
            return jti in self._revoked_jtis

    def logout(self, token: str | None, *, now: datetime | None = None) -> bool:
        """Revoke a valid ``ph_admin`` session token; returns ``True`` if a live session ended."""
        if not self._enabled or not isinstance(token, str) or not token.strip():
            return False
        try:
            session = self.verify_session(token, now=now)
        except AdminAuthError:
            return False
        self.revoke_jti(session.jti, expires_at=session.expires_at, now=now)
        return True

    def revoked_count(self, *, now: datetime | None = None) -> int:
        """Return the number of unexpired revoked ``jti`` entries currently tracked."""
        now_ts = int(self._current_utc(now).timestamp())
        with self._lock:
            self._prune_revoked_locked(now_ts)
            return len(self._revoked_jtis)

    def derive_csrf_token(self, jti: str) -> str:
        """Derive the deterministic HMAC-SHA256 CSRF token bound to ``jti``."""
        self._require_enabled()
        if not isinstance(jti, str) or not jti:
            raise ValueError("jti must be a non-empty string.")
        return hmac.new(self._csrf_key, jti.encode("utf-8"), "sha256").hexdigest()

    def verify_csrf_token(self, provided: str | None, jti: str) -> bool:
        """Verify ``provided`` against the CSRF token bound to ``jti`` in constant time."""
        if not self._enabled:
            return False
        if not isinstance(provided, str) or not provided or not isinstance(jti, str) or not jti:
            return False
        expected = self.derive_csrf_token(jti)
        return _compare_utf8_constant_time(provided, expected)

    def build_session_cookie_kwargs(
        self,
        token: str,
        *,
        is_https: bool,
        max_age: int | None = None,
    ) -> dict[str, Any]:
        """Return keyword arguments suitable for ``Response.set_cookie(**kwargs)``."""
        effective_max_age = self._session_ttl_seconds if max_age is None else int(max_age)
        return {
            "key": ADMIN_SESSION_COOKIE_NAME,
            "value": token,
            "httponly": True,
            "samesite": "strict",
            "path": ADMIN_COOKIE_PATH,
            "max_age": effective_max_age,
            "secure": bool(is_https),
        }

    def build_clear_cookie_kwargs(self, *, is_https: bool) -> dict[str, Any]:
        """Return keyword arguments clearing the ``ph_admin`` cookie via ``set_cookie``."""
        return {
            "key": ADMIN_SESSION_COOKIE_NAME,
            "value": "",
            "httponly": True,
            "samesite": "strict",
            "path": ADMIN_COOKIE_PATH,
            "max_age": 0,
            "secure": bool(is_https),
        }


__all__ = [
    "ADMIN_COOKIE_PATH",
    "ADMIN_CSRF_HEADER_NAME",
    "ADMIN_SESSION_COOKIE_NAME",
    "ADMIN_SESSION_TOKEN_TYPE",
    "ADMIN_SESSION_TTL_SECONDS",
    "DEFAULT_LOGIN_RATE_LIMIT_REQUESTS",
    "DEFAULT_LOGIN_RATE_LIMIT_WINDOW_SECONDS",
    "DEFAULT_MAX_REVOKED_JTIS",
    "MIN_ADMIN_KEY_LENGTH",
    "AdminAuthError",
    "AdminAuthService",
    "AdminCsrfError",
    "AdminDisabledError",
    "AdminInvalidCredentialsError",
    "AdminRateLimitedError",
    "AdminSession",
    "AdminSessionError",
    "MintedAdminSession",
    "validate_admin_key",
    "verify_content_type",
    "verify_same_origin",
]
