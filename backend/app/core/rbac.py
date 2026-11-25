"""Fail-closed JWT/header actor resolution and global RBAC enforcement."""

import uuid
from dataclasses import dataclass
from datetime import datetime

from fastapi import HTTPException, Request, status
from redis.asyncio import Redis
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.core.security import TokenError, decode_token, get_revocation_store
from app.models import AuthProvider, User, UserRole

ALL_SOC_ROLES: frozenset[UserRole] = frozenset(
    {
        UserRole.SOC_ANALYST_N1,
        UserRole.SOC_ANALYST_N2,
        UserRole.DETECTION_ENGINEER,
        UserRole.ADMIN,
    }
)

GOVERNANCE_ALLOWED_ROLES: frozenset[UserRole] = frozenset(
    {
        UserRole.SOC_ANALYST_N2,
        UserRole.DETECTION_ENGINEER,
        UserRole.ADMIN,
    }
)

AUDIT_READ_ROLES: frozenset[UserRole] = frozenset(
    {
        UserRole.SOC_ANALYST_N2,
        UserRole.DETECTION_ENGINEER,
        UserRole.ADMIN,
    }
)

INGESTION_ADMIN_ROLES: frozenset[UserRole] = frozenset(
    {
        UserRole.DETECTION_ENGINEER,
        UserRole.ADMIN,
    }
)

_BOOTSTRAP_IDENTITIES: dict[UserRole, tuple[str, str, str]] = {
    UserRole.SOC_ANALYST_N1: (
        "soc.bootstrap",
        "soc.bootstrap@hubsoar.local",
        "Bootstrap SOC Analyst N1",
    ),
    UserRole.SOC_ANALYST_N2: (
        "soc.n2.bootstrap",
        "soc.n2.bootstrap@hubsoar.local",
        "Bootstrap SOC Analyst N2",
    ),
    UserRole.DETECTION_ENGINEER: (
        "soc.deteng.bootstrap",
        "soc.deteng.bootstrap@hubsoar.local",
        "Bootstrap Detection Engineer",
    ),
    UserRole.ADMIN: (
        "soc.admin.bootstrap",
        "soc.admin.bootstrap@hubsoar.local",
        "Bootstrap SOC Admin",
    ),
}


@dataclass(frozen=True, slots=True)
class AuthenticatedActor:
    """Resolved operator identity and RBAC role bound to the current request."""

    user_id: uuid.UUID
    username: str
    role: UserRole
    email: str = "soc.bootstrap@hubsoar.local"
    display_name: str = "SOC Operator"
    auth_provider: AuthProvider = AuthProvider.LOCAL
    is_jwt_authenticated: bool = False
    is_explicit_identity: bool = False
    token_jti: str | None = None
    token_expires_at: datetime | None = None


async def _get_or_create_bootstrap_user(
    session: AsyncSession,
    *,
    role: UserRole,
    explicit: bool,
) -> AuthenticatedActor:
    username, email, display_name = _BOOTSTRAP_IDENTITIES[role]
    stmt = (
        pg_insert(User)
        .values(
            username=username,
            email=email,
            display_name=display_name,
            role=role.value,
            auth_provider=AuthProvider.OIDC.value,
            external_subject=f"bootstrap-{role.value}",
            is_active=True,
        )
        .on_conflict_do_nothing(index_elements=["username"])
    )
    await session.execute(stmt)
    user = (
        await session.execute(select(User).where(User.username == username))
    ).scalar_one()
    return AuthenticatedActor(
        user_id=user.id,
        username=user.username,
        role=UserRole(user.role),
        email=user.email,
        display_name=user.display_name,
        auth_provider=AuthProvider(user.auth_provider),
        is_jwt_authenticated=False,
        is_explicit_identity=explicit,
    )


async def resolve_actor_for_session(
    request: Request,
    session: AsyncSession,
    settings: Settings,
    *,
    redis_client: Redis | None = None,
) -> AuthenticatedActor:
    """Resolve active request actor via JWT Bearer or dev/test fallback."""
    state_actor = getattr(request.state, "current_user", None)
    if isinstance(state_actor, AuthenticatedActor):
        return state_actor

    auth_header = request.headers.get("Authorization")
    if auth_header is not None and auth_header.strip():
        scheme, _, raw_token = auth_header.strip().partition(" ")
        if scheme.lower() != "bearer" or not raw_token:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid Authorization header format.",
                headers={"WWW-Authenticate": "Bearer"},
            )
        try:
            claims = decode_token(
                raw_token.strip(),
                settings=settings,
                expected_type="access",
            )
        except TokenError as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=str(exc),
                headers={"WWW-Authenticate": "Bearer"},
            ) from exc

        revocation_store = get_revocation_store(request, redis_client=redis_client)
        if await revocation_store.is_revoked(claims.jti):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authentication token has been revoked.",
                headers={"WWW-Authenticate": "Bearer"},
            )

        db_user = (
            await session.execute(
                select(User).where(User.id == claims.subject, User.is_active.is_(True))
            )
        ).scalar_one_or_none()
        if db_user is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authenticated actor not found or inactive.",
                headers={"WWW-Authenticate": "Bearer"},
            )
        return AuthenticatedActor(
            user_id=db_user.id,
            username=db_user.username,
            role=UserRole(db_user.role),
            email=db_user.email,
            display_name=db_user.display_name,
            auth_provider=AuthProvider(db_user.auth_provider),
            is_jwt_authenticated=True,
            is_explicit_identity=True,
            token_jti=claims.jti,
            token_expires_at=claims.expires_at,
        )

    if settings.effective_require_jwt:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Bearer authentication required.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    actor_id_header = request.headers.get("X-Actor-Id")
    if actor_id_header is not None and actor_id_header.strip():
        try:
            actor_uuid = uuid.UUID(actor_id_header.strip())
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Invalid X-Actor-Id header.",
            ) from exc

        db_user = (
            await session.execute(
                select(User).where(User.id == actor_uuid, User.is_active.is_(True))
            )
        ).scalar_one_or_none()
        if db_user is None:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Authenticated actor not found or inactive.",
            )
        return AuthenticatedActor(
            user_id=db_user.id,
            username=db_user.username,
            role=UserRole(db_user.role),
            email=db_user.email,
            display_name=db_user.display_name,
            auth_provider=AuthProvider(db_user.auth_provider),
            is_jwt_authenticated=False,
            is_explicit_identity=True,
        )

    role_header = request.headers.get("X-User-Role")
    if role_header is not None and role_header.strip():
        if settings.app_env == "production":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Header-based role selection is disabled in production.",
            )
        try:
            requested_role = UserRole(role_header.strip())
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Unsupported X-User-Role header.",
            ) from exc
        return await _get_or_create_bootstrap_user(
            session,
            role=requested_role,
            explicit=True,
        )

    return await _get_or_create_bootstrap_user(
        session,
        role=UserRole.SOC_ANALYST_N1,
        explicit=False,
    )


def enforce_roles(
    actor: AuthenticatedActor,
    allowed_roles: frozenset[UserRole],
) -> None:
    """Raise HTTP 403 immediately if actor role lacks required permissions."""
    if actor.role not in allowed_roles:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Role '{actor.role.value}' is not authorized for this action.",
        )


def enforce_endpoint_rbac(
    actor: AuthenticatedActor,
    settings: Settings,
    allowed_roles: frozenset[UserRole],
    *,
    strict_always: bool = False,
) -> None:
    """Enforce RBAC whenever strict, JWT/prod is active, or explicit identity is sent."""
    if (
        strict_always
        or settings.effective_require_jwt
        or actor.is_jwt_authenticated
        or actor.is_explicit_identity
    ):
        enforce_roles(actor, allowed_roles)
