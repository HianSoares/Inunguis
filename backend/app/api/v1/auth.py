"""Authentication API router supporting Local Argon2id/JWT, AD/LDAP, and OIDC/SSO."""

from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, status

from app.api.health import get_db_manager, get_redis_manager
from app.core.config import Settings, get_settings
from app.core.database import DatabaseManager
from app.core.rbac import resolve_actor_for_session
from app.core.redis import RedisManager
from app.core.security import get_revocation_store
from app.schemas.auth import (
    AuthTokenResponse,
    AuthUserProfile,
    LoginRequest,
    LogoutRequest,
    LogoutResponse,
    OidcCallbackRequest,
    OidcConfigResponse,
    RefreshTokenRequest,
)
from app.services.auth_providers import (
    AuthAuthenticationError,
    AuthConfigurationError,
    AuthService,
)
from app.services.oidc_service import (
    OidcAuthError,
    OidcDisabledError,
    OidcRoleDeniedError,
    OidcService,
)

router = APIRouter(prefix="/auth", tags=["auth"])


@router.post("/login", response_model=AuthTokenResponse, summary="Authenticate operator")
async def login(
    payload: LoginRequest,
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    db_manager: Annotated[DatabaseManager, Depends(get_db_manager)],
    redis_manager: Annotated[RedisManager, Depends(get_redis_manager)],
) -> AuthTokenResponse:
    """Authenticate via Local (Argon2id), AD/LDAP, or OIDC/SSO and issue JWT pair."""
    if not db_manager.is_configured:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database is not configured.",
        )

    source_ip = request.client.host if request.client is not None else None
    store = get_revocation_store(request, redis_client=redis_manager.client)

    async for session in db_manager.get_session():
        service = AuthService(session, settings, revocation_store=store)
        try:
            return await service.login(payload, source_ip=source_ip)
        except AuthAuthenticationError as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=str(exc),
                headers={"WWW-Authenticate": "Bearer"},
            ) from exc
        except AuthConfigurationError as exc:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail=str(exc),
            ) from exc

    raise HTTPException(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        detail="Database session unavailable.",
    )


@router.post(
    "/refresh",
    response_model=AuthTokenResponse,
    summary="Rotate refresh token and issue new JWT pair",
)
async def refresh_tokens(
    payload: RefreshTokenRequest,
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    db_manager: Annotated[DatabaseManager, Depends(get_db_manager)],
    redis_manager: Annotated[RedisManager, Depends(get_redis_manager)],
) -> AuthTokenResponse:
    """Validate refresh JWT, revoke its JTI, and mint rotated access/refresh tokens."""
    if not db_manager.is_configured:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database is not configured.",
        )

    source_ip = request.client.host if request.client is not None else None
    store = get_revocation_store(request, redis_client=redis_manager.client)

    async for session in db_manager.get_session():
        service = AuthService(session, settings, revocation_store=store)
        try:
            return await service.refresh(payload.refresh_token, source_ip=source_ip)
        except AuthAuthenticationError as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=str(exc),
                headers={"WWW-Authenticate": "Bearer"},
            ) from exc

    raise HTTPException(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        detail="Database session unavailable.",
    )


@router.post(
    "/logout",
    response_model=LogoutResponse,
    summary="Revoke current access/refresh tokens and audit logout",
)
async def logout(
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    db_manager: Annotated[DatabaseManager, Depends(get_db_manager)],
    redis_manager: Annotated[RedisManager, Depends(get_redis_manager)],
    payload: LogoutRequest | None = None,
) -> LogoutResponse:
    """Revoke submitted Bearer access token and optional refresh token."""
    if not db_manager.is_configured:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database is not configured.",
        )

    source_ip = request.client.host if request.client is not None else None
    store = get_revocation_store(request, redis_client=redis_manager.client)

    async for session in db_manager.get_session():
        actor = await resolve_actor_for_session(
            request,
            session,
            settings,
            redis_client=redis_manager.client,
        )
        if not actor.is_jwt_authenticated:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Bearer authentication required.",
                headers={"WWW-Authenticate": "Bearer"},
            )
        service = AuthService(session, settings, revocation_store=store)
        await service.logout(
            user_id=actor.user_id,
            access_jti=actor.token_jti,
            access_expires_at=actor.token_expires_at,
            refresh_token=payload.refresh_token if payload is not None else None,
            source_ip=source_ip,
        )
        return LogoutResponse(revoked=True, message="Sessão encerrada com revogação de token.")

    raise HTTPException(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        detail="Database session unavailable.",
    )


@router.get(
    "/me",
    response_model=AuthUserProfile,
    summary="Return currently authenticated operator profile and RBAC role",
)
async def get_current_user(
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    db_manager: Annotated[DatabaseManager, Depends(get_db_manager)],
    redis_manager: Annotated[RedisManager, Depends(get_redis_manager)],
) -> AuthUserProfile:
    """Return active authenticated user bound to the Bearer JWT."""
    if not db_manager.is_configured:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database is not configured.",
        )

    async for session in db_manager.get_session():
        actor = await resolve_actor_for_session(
            request,
            session,
            settings,
            redis_client=redis_manager.client,
        )
        if not actor.is_jwt_authenticated:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Bearer authentication required.",
                headers={"WWW-Authenticate": "Bearer"},
            )
        return AuthUserProfile(
            id=actor.user_id,
            username=actor.username,
            email=actor.email,
            display_name=actor.display_name,
            role=actor.role,
            auth_provider=actor.auth_provider,
        )

    raise HTTPException(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        detail="Database session unavailable.",
    )


@router.get(
    "/oidc/config",
    response_model=OidcConfigResponse,
    summary="Return public SSO/Keycloak OIDC discovery parameters (no secrets)",
)
async def get_oidc_config(
    settings: Annotated[Settings, Depends(get_settings)],
) -> OidcConfigResponse:
    """Expose whether corporate OIDC SSO is enabled alongside public authorization endpoint."""
    return OidcService(settings=settings).get_public_config()


@router.post(
    "/oidc/callback",
    response_model=AuthTokenResponse,
    summary="Exchange OIDC PKCE code for Inunguis session tokens",
)
async def oidc_callback(
    payload: OidcCallbackRequest,
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    db_manager: Annotated[DatabaseManager, Depends(get_db_manager)],
    redis_manager: Annotated[RedisManager, Depends(get_redis_manager)],
) -> AuthTokenResponse:
    """Complete OIDC Authorization Code + PKCE flow against Keycloak/IdP JWKS."""
    if not db_manager.is_configured:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database is not configured.",
        )

    source_ip = request.client.host if request.client is not None else None
    store = get_revocation_store(request, redis_client=redis_manager.client)

    async for session in db_manager.get_session():
        service = OidcService(settings=settings, redis_client=redis_manager.client)
        try:
            return await service.exchange_code_and_authenticate(
                session,
                code=payload.code,
                code_verifier=payload.code_verifier,
                redirect_uri=payload.redirect_uri,
                source_ip=source_ip,
                revocation_store=store,
            )
        except OidcDisabledError as exc:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail=str(exc),
            ) from exc
        except OidcRoleDeniedError as exc:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=str(exc),
            ) from exc
        except (OidcAuthError, AuthAuthenticationError) as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=str(exc),
                headers={"WWW-Authenticate": "Bearer"},
            ) from exc

    raise HTTPException(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        detail="Database session unavailable.",
    )
