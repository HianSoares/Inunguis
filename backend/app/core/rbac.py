"""Fail-closed actor resolution and RBAC enforcement helpers."""

import uuid
from dataclasses import dataclass

from fastapi import HTTPException, Request, status
from sqlalchemy import select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.models import AuthProvider, User, UserRole

GOVERNANCE_ALLOWED_ROLES: frozenset[UserRole] = frozenset(
    {
        UserRole.SOC_ANALYST_N2,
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


async def _get_or_create_bootstrap_user(
    session: AsyncSession,
    *,
    role: UserRole,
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
    )


async def resolve_actor_for_session(
    request: Request,
    session: AsyncSession,
    settings: Settings,
) -> AuthenticatedActor:
    """Resolve active request actor fail-closed prior to full T-23 JWT/SSO enforcement."""
    state_actor = getattr(request.state, "current_user", None)
    if isinstance(state_actor, AuthenticatedActor):
        return state_actor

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
        return await _get_or_create_bootstrap_user(session, role=requested_role)

    # Fail closed to lowest-privilege N1 role when no trusted identity is presented.
    return await _get_or_create_bootstrap_user(session, role=UserRole.SOC_ANALYST_N1)


def enforce_roles(
    actor: AuthenticatedActor,
    allowed_roles: frozenset[UserRole],
) -> None:
    """Raise HTTP 403 if the resolved actor role lacks required permissions."""
    if actor.role not in allowed_roles:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                f"Role '{actor.role.value}' is not authorized for this governance action."
            ),
        )
