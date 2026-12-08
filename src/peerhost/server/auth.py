"""JWT session token minting/verification (PyJWT) and constant-time API key checks.

Only HS256 is accepted, every token carries standard ``sub``, ``iat``, ``exp``,
and unique ``jti`` claims, and raw JWT strings are hashed with SHA-256 before
being persisted to disk.
"""

from __future__ import annotations

import hashlib
import hmac
import secrets
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Literal, TypeAlias

import jwt

from peerhost.shared.files import verify_sha256

_REQUIRED_CLAIMS: list[str] = ["exp", "iat", "sub", "jti"]


def _is_valid_epoch(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


class TokenValidationError(Exception):
    """Raised when a session JWT is missing, malformed, expired, or fails verification."""


@dataclass(frozen=True, slots=True)
class MintedToken:
    """Result returned when minting a new Host session JWT."""

    token: str
    token_hash: str
    jti: str
    issued_at: datetime
    expires_at: datetime
    epoch: int | None = None


@dataclass(frozen=True, slots=True)
class VerifiedToken:
    """Validated claims extracted from a verified Host session JWT."""

    subject: str
    jti: str
    issued_at: int
    expires_at: int
    epoch: int | None = None


TokenClaims: TypeAlias = VerifiedToken


class TokenService:
    """Issues and strictly verifies HS256 JWT tokens alongside constant-time hash checks."""

    def __init__(
        self,
        secret_key: str,
        *,
        algorithm: Literal["HS256"] = "HS256",
        default_ttl_seconds: int = 86_400,
    ) -> None:
        if not secret_key:
            raise ValueError("secret_key must not be empty.")
        if algorithm != "HS256":
            raise ValueError(f"Unsupported JWT algorithm {algorithm!r}; only 'HS256' is allowed.")
        if default_ttl_seconds < 1:
            raise ValueError("default_ttl_seconds must be at least 1.")

        self._secret_key = secret_key
        self._algorithm: Literal["HS256"] = algorithm
        self._default_ttl_seconds = default_ttl_seconds

    @property
    def algorithm(self) -> Literal["HS256"]:
        """Pinned JWT signing algorithm."""
        return self._algorithm

    @property
    def default_ttl_seconds(self) -> int:
        """Default JWT expiration lifetime in seconds."""
        return self._default_ttl_seconds

    def mint_token(
        self,
        host_id: str,
        *,
        ttl_seconds: int | None = None,
        now: datetime | None = None,
        epoch: int | None = None,
    ) -> MintedToken:
        """Mint a signed HS256 JWT with ``sub``, ``iat``, ``exp``, ``jti``, and optional epoch."""
        if not host_id:
            raise ValueError("host_id must not be empty.")
        ttl = self._default_ttl_seconds if ttl_seconds is None else ttl_seconds
        if isinstance(ttl, bool) or not isinstance(ttl, int) or ttl < 1:
            raise ValueError("ttl_seconds must be at least 1.")
        if epoch is not None and not _is_valid_epoch(epoch):
            raise ValueError("epoch must be a non-negative integer.")

        issued_at = (now if now is not None else datetime.now(UTC)).astimezone(UTC)
        expires_at = issued_at + timedelta(seconds=ttl)
        jti = secrets.token_urlsafe(24)

        payload: dict[str, Any] = {
            "sub": host_id,
            "iat": int(issued_at.timestamp()),
            "exp": int(expires_at.timestamp()),
            "jti": jti,
        }
        if epoch is not None:
            payload["epoch"] = epoch
        encoded = jwt.encode(payload, self._secret_key, algorithm=self._algorithm)
        token_str = encoded if isinstance(encoded, str) else encoded.decode("ascii")

        return MintedToken(
            token=token_str,
            token_hash=self.hash_token(token_str),
            jti=jti,
            issued_at=issued_at,
            expires_at=expires_at,
            epoch=epoch,
        )

    def decode_token(self, token: str) -> VerifiedToken:
        """Decode and strictly verify an HS256 session JWT.

        Legacy tokens omitting the optional ``epoch`` claim decode cleanly with
        ``epoch=None``. When present, ``epoch`` must be a non-boolean integer ``>= 0``.

        Raises:
            TokenValidationError: On any signature, expiry, algorithm, or claim failure.
        """
        if not isinstance(token, str) or not token.strip():
            raise TokenValidationError("Missing session token.")

        try:
            payload = jwt.decode(
                token,
                self._secret_key,
                algorithms=[self._algorithm],
                options={
                    "require": _REQUIRED_CLAIMS,
                    "verify_signature": True,
                    "verify_exp": True,
                    "verify_iat": True,
                },
            )
        except jwt.InvalidTokenError as exc:
            raise TokenValidationError("Invalid or expired session token.") from exc

        if not isinstance(payload, dict):
            raise TokenValidationError("Malformed token payload.")

        subject = payload.get("sub")
        jti = payload.get("jti")
        iat = payload.get("iat")
        exp = payload.get("exp")

        if (
            not isinstance(subject, str)
            or not subject
            or not isinstance(jti, str)
            or not jti
            or isinstance(iat, bool)
            or not isinstance(iat, int)
            or isinstance(exp, bool)
            or not isinstance(exp, int)
        ):
            raise TokenValidationError("Token claims are invalid.")

        epoch: int | None = None
        if "epoch" in payload:
            raw_epoch = payload["epoch"]
            if not _is_valid_epoch(raw_epoch):
                raise TokenValidationError("Token epoch claim is invalid.")
            epoch = raw_epoch

        return VerifiedToken(
            subject=subject,
            jti=jti,
            issued_at=iat,
            expires_at=exp,
            epoch=epoch,
        )

    @staticmethod
    def hash_token(token: str) -> str:
        """Return the lowercase SHA-256 hex digest of a raw JWT string."""
        return hashlib.sha256(token.encode("utf-8")).hexdigest()

    @staticmethod
    def verify_token_hash(token: str, expected_hash: str) -> bool:
        """Verify ``token`` against a stored SHA-256 hex digest in constant time."""
        if not isinstance(token, str) or not token or not isinstance(expected_hash, str):
            return False
        return verify_sha256(TokenService.hash_token(token), expected_hash)

    @staticmethod
    def verify_api_key(provided: str | None, expected: str) -> bool:
        """Compare a caller-supplied API key with the configured secret in constant time."""
        if (
            not isinstance(provided, str)
            or not isinstance(expected, str)
            or not provided
            or not expected
        ):
            return False
        try:
            provided_bytes = provided.encode("utf-8")
            expected_bytes = expected.encode("utf-8")
        except UnicodeEncodeError:
            return False
        return hmac.compare_digest(provided_bytes, expected_bytes)


__all__ = [
    "MintedToken",
    "TokenClaims",
    "TokenService",
    "TokenValidationError",
    "VerifiedToken",
]
