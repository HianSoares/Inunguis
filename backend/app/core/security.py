"""Argon2id password hashing, JWT issuance/verification, and JTI revocation store."""

import time
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Literal

import jwt
import structlog
from argon2 import PasswordHasher, Type
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError
from fastapi import Request
from jwt import InvalidTokenError
from redis.asyncio import Redis

from app.core.config import Settings
from app.models.enums import AuthProvider, UserRole

logger = structlog.get_logger(__name__)

MIN_JWT_SECRET_LENGTH = 32
_REVOCATION_KEY_PREFIX = "hub_soar:jwt:revoked:"

_PASSWORD_HASHER = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=2,
    hash_len=32,
    salt_len=16,
    type=Type.ID,
)

TokenType = Literal["access", "refresh"]


class TokenError(ValueError):
    """Raised when JWT configuration, parsing, or signature verification fails."""


@dataclass(frozen=True, slots=True)
class TokenClaims:
    """Validated claims extracted from an access or refresh JWT."""

    subject: uuid.UUID
    username: str
    role: UserRole
    auth_provider: AuthProvider
    token_type: TokenType
    jti: str
    expires_at: datetime


def hash_password(plain_password: str) -> str:
    """Hash a plaintext password using Argon2id."""
    if not plain_password or len(plain_password) < 8:
        raise ValueError("Password must have at least 8 characters.")
    return _PASSWORD_HASHER.hash(plain_password)


def verify_password(plain_password: str, password_hash: str) -> bool:
    """Verify a plaintext password against an Argon2id hash in constant time."""
    if not plain_password or not password_hash:
        return False
    try:
        return _PASSWORD_HASHER.verify(password_hash, plain_password)
    except (VerifyMismatchError, InvalidHashError, VerificationError):
        return False


def needs_password_rehash(password_hash: str) -> bool:
    """Check whether a stored hash should be upgraded to current Argon2id parameters."""
    try:
        return _PASSWORD_HASHER.check_needs_rehash(password_hash)
    except InvalidHashError:
        return True


def _require_jwt_secret(settings: Settings) -> str:
    if settings.jwt_secret_key is None:
        raise TokenError("JWT_SECRET_KEY is not configured.")
    secret = settings.jwt_secret_key.get_secret_value().strip()
    if len(secret) < MIN_JWT_SECRET_LENGTH or secret.startswith("CHANGE_ME_"):
        raise TokenError(
            "JWT_SECRET_KEY must be a strong secret with at least 32 characters."
        )
    return secret


def _encode_jwt(
    *,
    settings: Settings,
    user_id: uuid.UUID,
    username: str,
    role: UserRole,
    auth_provider: AuthProvider,
    claim_kind: TokenType,
    expires_delta: timedelta,
) -> tuple[str, TokenClaims]:
    secret = _require_jwt_secret(settings)
    now = datetime.now(tz=UTC)
    exp = now + expires_delta
    jti = str(uuid.uuid4())
    payload: dict[str, object] = {
        "sub": str(user_id),
        "username": username,
        "role": role.value,
        "provider": auth_provider.value,
        "type": claim_kind,
        "jti": jti,
        "iat": int(now.timestamp()),
        "exp": int(exp.timestamp()),
    }
    encoded = jwt.encode(payload, secret, algorithm=settings.jwt_algorithm)
    claims = TokenClaims(
        subject=user_id,
        username=username,
        role=role,
        auth_provider=auth_provider,
        token_type=claim_kind,
        jti=jti,
        expires_at=exp,
    )
    return encoded, claims


def create_access_token(
    *,
    settings: Settings,
    user_id: uuid.UUID,
    username: str,
    role: UserRole,
    auth_provider: AuthProvider,
) -> tuple[str, TokenClaims]:
    """Mint a short-lived signed JWT access token."""
    return _encode_jwt(
        settings=settings,
        user_id=user_id,
        username=username,
        role=role,
        auth_provider=auth_provider,
        claim_kind="access",
        expires_delta=timedelta(minutes=settings.jwt_access_token_expire_minutes),
    )


def create_refresh_token(
    *,
    settings: Settings,
    user_id: uuid.UUID,
    username: str,
    role: UserRole,
    auth_provider: AuthProvider,
) -> tuple[str, TokenClaims]:
    """Mint a longer-lived signed JWT refresh token."""
    return _encode_jwt(
        settings=settings,
        user_id=user_id,
        username=username,
        role=role,
        auth_provider=auth_provider,
        claim_kind="refresh",
        expires_delta=timedelta(days=settings.jwt_refresh_token_expire_days),
    )


def decode_token(
    token: str,
    *,
    settings: Settings,
    expected_type: TokenType,
) -> TokenClaims:
    """Decode and validate signature, expiration, and required claims of a JWT."""
    secret = _require_jwt_secret(settings)
    try:
        decoded = jwt.decode(
            token,
            secret,
            algorithms=[settings.jwt_algorithm],
            options={"require": ["sub", "jti", "type", "exp", "iat"]},
        )
    except InvalidTokenError as exc:
        raise TokenError("Invalid or expired authentication token.") from exc

    raw_type = decoded.get("type")
    if raw_type != expected_type:
        raise TokenError(f"Expected {expected_type} token.")

    try:
        subject = uuid.UUID(str(decoded["sub"]))
        role = UserRole(str(decoded["role"]))
        provider = AuthProvider(str(decoded["provider"]))
        exp_ts = float(decoded["exp"])
    except (KeyError, ValueError, TypeError) as exc:
        raise TokenError("Malformed authentication token claims.") from exc

    username = str(decoded.get("username", ""))
    jti = str(decoded.get("jti", ""))
    if not username or not jti:
        raise TokenError("Malformed authentication token identity.")

    return TokenClaims(
        subject=subject,
        username=username,
        role=role,
        auth_provider=provider,
        token_type=expected_type,
        jti=jti,
        expires_at=datetime.fromtimestamp(exp_ts, tz=UTC),
    )


class TokenRevocationStore:
    """Revoked JTI store backed by Redis with process-local fallback for resilience."""

    def __init__(self, redis_client: Redis | None = None) -> None:
        self._redis = redis_client
        self._local_revoked: dict[str, float] = {}

    def _prune_local(self, now_monotonic: float) -> None:
        expired = [k for k, deadline in self._local_revoked.items() if deadline <= now_monotonic]
        for key in expired:
            self._local_revoked.pop(key, None)

    async def revoke(self, jti: str, *, ttl_seconds: int) -> None:
        """Mark a token JTI as revoked until its natural expiration."""
        ttl = max(1, ttl_seconds)
        now_m = time.monotonic()
        self._prune_local(now_m)
        self._local_revoked[jti] = now_m + ttl

        if self._redis is not None:
            try:
                await self._redis.set(f"{_REVOCATION_KEY_PREFIX}{jti}", "1", ex=ttl)
            except Exception as exc:
                # Local in-memory revocation remains active if Redis is unavailable.
                logger.warning("jwt_revocation_redis_write_failed", error_type=type(exc).__name__)

    async def is_revoked(self, jti: str) -> bool:
        """Check whether a token JTI has been explicitly revoked."""
        now_m = time.monotonic()
        self._prune_local(now_m)
        if jti in self._local_revoked:
            return True

        if self._redis is not None:
            try:
                exists = await self._redis.exists(f"{_REVOCATION_KEY_PREFIX}{jti}")
                if bool(exists):
                    return True
            except Exception as exc:
                logger.warning("jwt_revocation_redis_read_failed", error_type=type(exc).__name__)
        return False


def get_revocation_store(
    request: Request,
    *,
    redis_client: Redis | None = None,
) -> TokenRevocationStore:
    """Return app-scoped TokenRevocationStore so logout/refresh share revocation state."""
    store = getattr(request.app.state, "token_revocation_store", None)
    if isinstance(store, TokenRevocationStore):
        return store
    created = TokenRevocationStore(redis_client=redis_client)
    request.app.state.token_revocation_store = created
    return created
