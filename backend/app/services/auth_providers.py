"""Pluggable Local (Argon2id), AD/LDAP, and OIDC/SSO authentication providers."""

import uuid
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime

import jwt
from jwt import InvalidTokenError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.core.security import (
    TokenClaims,
    TokenError,
    TokenRevocationStore,
    create_access_token,
    create_refresh_token,
    decode_token,
    hash_password,
    needs_password_rehash,
    verify_password,
)
from app.models import AuditActorType, AuthProvider, User, UserRole
from app.schemas.auth import AuthTokenResponse, AuthUserProfile, LoginRequest
from app.services.audit_service import AuditService

_LDAP_GROUP_ROLE_MAP: tuple[tuple[str, UserRole], ...] = (
    ("hub_soar_admins", UserRole.ADMIN),
    ("soc_admins", UserRole.ADMIN),
    ("detection_engineers", UserRole.DETECTION_ENGINEER),
    ("soc_n2", UserRole.SOC_ANALYST_N2),
    ("soc_analysts_n2", UserRole.SOC_ANALYST_N2),
    ("soc_n1", UserRole.SOC_ANALYST_N1),
)


class AuthAuthenticationError(PermissionError):
    """Raised when supplied credentials or assertions are rejected."""


class AuthConfigurationError(ValueError):
    """Raised when an enterprise provider is selected without required settings."""


@dataclass(frozen=True, slots=True)
class ProviderIdentity:
    """Normalized identity returned by an authentication adapter."""

    username: str
    email: str
    display_name: str
    role: UserRole
    auth_provider: AuthProvider
    external_subject: str | None


def map_external_groups_to_role(groups: list[str] | tuple[str, ...]) -> UserRole:
    """Map AD/LDAP/OIDC group or role claims onto highest authorized HUB SOAR role."""
    lowered = {group.strip().lower() for group in groups if group.strip()}
    for group_key, role in _LDAP_GROUP_ROLE_MAP:
        if any(group_key in entry for entry in lowered):
            return role
    for direct_role in (
        UserRole.ADMIN,
        UserRole.DETECTION_ENGINEER,
        UserRole.SOC_ANALYST_N2,
        UserRole.SOC_ANALYST_N1,
    ):
        if direct_role.value in lowered:
            return direct_role
    return UserRole.SOC_ANALYST_N1


LdapVerifierFn = Callable[[Settings, str, str], ProviderIdentity]
OidcVerifierFn = Callable[[Settings, str], ProviderIdentity]


class LocalAuthProvider:
    """Verify local username + Argon2id password hash persisted in PostgreSQL."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def authenticate(self, *, username: str, password: str) -> User:
        """Authenticate local user and transparently upgrade outdated Argon2 params."""
        user = (
            await self._session.execute(
                select(User).where(User.username == username.strip())
            )
        ).scalar_one_or_none()
        if (
            user is None
            or not user.is_active
            or user.auth_provider != AuthProvider.LOCAL.value
            or not user.password_hash
            or not verify_password(password, user.password_hash)
        ):
            raise AuthAuthenticationError("Credenciais locais inválidas.")

        if needs_password_rehash(user.password_hash):
            user.password_hash = hash_password(password)
        return user


class LdapAuthProvider:
    """Active Directory / LDAP authentication adapter with group-to-RBAC mapping."""

    def __init__(
        self,
        settings: Settings,
        *,
        bind_verifier: LdapVerifierFn | None = None,
    ) -> None:
        self._settings = settings
        self._bind_verifier = bind_verifier

    def authenticate(self, *, username: str, password: str) -> ProviderIdentity:
        """Validate LDAP configuration and verify user bind against directory adapter."""
        if not self._settings.ldap_url or not self._settings.ldap_base_dn:
            raise AuthConfigurationError(
                "Provedor AD/LDAP requer LDAP_URL e LDAP_BASE_DN configurados."
            )
        if not password:
            raise AuthAuthenticationError("Senha LDAP obrigatória.")
        if self._bind_verifier is not None:
            return self._bind_verifier(self._settings, username.strip(), password)
        raise AuthConfigurationError(
            "Adaptador LDAP nativo não conectado ao diretório nesta instância."
        )


class OidcAuthProvider:
    """Enterprise OIDC/SSO assertion verifier using local JWKS/shared secret."""

    def __init__(
        self,
        settings: Settings,
        *,
        token_verifier: OidcVerifierFn | None = None,
    ) -> None:
        self._settings = settings
        self._token_verifier = token_verifier

    def authenticate(self, *, username: str, id_token: str) -> ProviderIdentity:
        """Validate OIDC issuer/client config and decode enterprise ID token claims."""
        if not self._settings.oidc_issuer_url or not self._settings.oidc_client_id:
            raise AuthConfigurationError(
                "Provedor OIDC/SSO requer OIDC_ISSUER_URL e OIDC_CLIENT_ID configurados."
            )
        if self._token_verifier is not None:
            return self._token_verifier(self._settings, id_token)

        if self._settings.oidc_client_secret is None:
            raise AuthConfigurationError(
                "OIDC_CLIENT_SECRET não configurado para validação local de asserções OIDC."
            )
        secret = self._settings.oidc_client_secret.get_secret_value().strip()
        try:
            claims = jwt.decode(
                id_token,
                secret,
                algorithms=["HS256"],
                audience=self._settings.oidc_client_id,
                issuer=self._settings.oidc_issuer_url,
            )
        except InvalidTokenError as exc:
            raise AuthAuthenticationError("Token OIDC/SSO inválido ou expirado.") from exc

        sub = str(claims.get("sub", "")).strip()
        preferred = str(claims.get("preferred_username", username)).strip()
        email = str(claims.get("email", f"{preferred}@corp.local")).strip()
        display_name = str(claims.get("name", preferred)).strip()
        raw_groups = claims.get("groups", [])
        groups = [str(g) for g in raw_groups] if isinstance(raw_groups, list) else []
        role = map_external_groups_to_role(groups)
        if not sub or not preferred:
            raise AuthAuthenticationError("Claims OIDC obrigatórias ausentes.")

        return ProviderIdentity(
            username=preferred,
            email=email,
            display_name=display_name,
            role=role,
            auth_provider=AuthProvider.OIDC,
            external_subject=sub,
        )


class AuthService:
    """Coordinate multi-provider login, JWT issuance, rotation, logout, and auditing."""

    def __init__(
        self,
        session: AsyncSession,
        settings: Settings,
        *,
        revocation_store: TokenRevocationStore,
        ldap_verifier: LdapVerifierFn | None = None,
        oidc_verifier: OidcVerifierFn | None = None,
    ) -> None:
        self._session = session
        self._settings = settings
        self._revocation_store = revocation_store
        self._audit = AuditService(session)
        self._local = LocalAuthProvider(session)
        self._ldap = LdapAuthProvider(settings, bind_verifier=ldap_verifier)
        self._oidc = OidcAuthProvider(settings, token_verifier=oidc_verifier)

    async def login(
        self,
        payload: LoginRequest,
        *,
        source_ip: str | None = None,
        correlation_id: str | None = None,
    ) -> AuthTokenResponse:
        """Authenticate against selected provider, mint tokens, and record audit log."""
        now = datetime.now(tz=UTC)
        try:
            user = await self._authenticate_provider(payload)
        except (AuthAuthenticationError, AuthConfigurationError) as exc:
            await self._audit.record_event(
                actor_type=AuditActorType.USER,
                actor_id=None,
                action="auth.login.failed",
                target_type="user",
                target_id=payload.username.strip()[:120],
                source_ip=source_ip,
                correlation_id=correlation_id,
                details={
                    "provider": payload.provider.value,
                    "reason": type(exc).__name__,
                },
                created_at=now,
            )
            await self._session.commit()
            raise

        user.last_login_at = now
        await self._session.flush()

        response = self._issue_token_pair(user)
        await self._audit.record_event(
            actor_type=AuditActorType.USER,
            actor_id=user.id,
            action="auth.login.succeeded",
            target_type="user",
            target_id=str(user.id),
            source_ip=source_ip,
            correlation_id=correlation_id,
            details={
                "provider": user.auth_provider,
                "role": user.role,
            },
            created_at=now,
        )
        await self._session.commit()
        return response

    async def refresh(
        self,
        refresh_token: str,
        *,
        source_ip: str | None = None,
        correlation_id: str | None = None,
    ) -> AuthTokenResponse:
        """Rotate refresh token, revoke used JTI, and issue fresh access/refresh tokens."""
        try:
            claims = decode_token(
                refresh_token,
                settings=self._settings,
                expected_type="refresh",
            )
        except TokenError as exc:
            raise AuthAuthenticationError(str(exc)) from exc

        if await self._revocation_store.is_revoked(claims.jti):
            raise AuthAuthenticationError("Refresh token já revogado.")

        user = (
            await self._session.execute(
                select(User).where(User.id == claims.subject, User.is_active.is_(True))
            )
        ).scalar_one_or_none()
        if user is None:
            raise AuthAuthenticationError("Usuário inativo ou inexistente.")

        now = datetime.now(tz=UTC)
        ttl_remaining = max(1, int((claims.expires_at - now).total_seconds()))
        await self._revocation_store.revoke(claims.jti, ttl_seconds=ttl_remaining)

        response = self._issue_token_pair(user)
        await self._audit.record_event(
            actor_type=AuditActorType.USER,
            actor_id=user.id,
            action="auth.token.refreshed",
            target_type="user",
            target_id=str(user.id),
            source_ip=source_ip,
            correlation_id=correlation_id,
            details={"provider": user.auth_provider, "role": user.role},
            created_at=now,
        )
        await self._session.commit()
        return response

    async def logout(
        self,
        *,
        user_id: uuid.UUID,
        access_jti: str | None,
        access_expires_at: datetime | None,
        refresh_token: str | None = None,
        source_ip: str | None = None,
        correlation_id: str | None = None,
    ) -> None:
        """Revoke active access and optional refresh JTIs and emit audit trail."""
        now = datetime.now(tz=UTC)
        if access_jti is not None:
            ttl = (
                max(1, int((access_expires_at - now).total_seconds()))
                if access_expires_at is not None
                else self._settings.jwt_access_token_expire_minutes * 60
            )
            await self._revocation_store.revoke(access_jti, ttl_seconds=ttl)

        if refresh_token:
            try:
                refresh_claims: TokenClaims = decode_token(
                    refresh_token,
                    settings=self._settings,
                    expected_type="refresh",
                )
                r_ttl = max(1, int((refresh_claims.expires_at - now).total_seconds()))
                await self._revocation_store.revoke(refresh_claims.jti, ttl_seconds=r_ttl)
            except TokenError:
                pass

        await self._audit.record_event(
            actor_type=AuditActorType.USER,
            actor_id=user_id,
            action="auth.logout",
            target_type="user",
            target_id=str(user_id),
            source_ip=source_ip,
            correlation_id=correlation_id,
            details={"access_token_revoked": access_jti is not None},
            created_at=now,
        )
        await self._session.commit()

    async def _authenticate_provider(self, payload: LoginRequest) -> User:
        if payload.provider == AuthProvider.LOCAL:
            if not payload.password:
                raise AuthAuthenticationError("Senha obrigatória para login local.")
            return await self._local.authenticate(
                username=payload.username,
                password=payload.password,
            )

        if payload.provider == AuthProvider.LDAP:
            if not payload.password:
                raise AuthAuthenticationError("Senha obrigatória para login AD/LDAP.")
            identity = self._ldap.authenticate(
                username=payload.username,
                password=payload.password,
            )
            return await self._upsert_federated_user(identity)

        if not payload.id_token:
            raise AuthAuthenticationError("id_token obrigatório para login OIDC/SSO.")
        identity = self._oidc.authenticate(
            username=payload.username,
            id_token=payload.id_token,
        )
        return await self._upsert_federated_user(identity)

    async def _upsert_federated_user(self, identity: ProviderIdentity) -> User:
        user = (
            await self._session.execute(
                select(User).where(User.username == identity.username)
            )
        ).scalar_one_or_none()
        if user is None:
            user = User(
                username=identity.username,
                email=identity.email,
                display_name=identity.display_name,
                role=identity.role.value,
                auth_provider=identity.auth_provider.value,
                external_subject=identity.external_subject,
                password_hash=None,
                is_active=True,
            )
            self._session.add(user)
            await self._session.flush()
            return user

        if not user.is_active:
            raise AuthAuthenticationError("Usuário corporativo desativado.")
        user.email = identity.email
        user.display_name = identity.display_name
        user.role = identity.role.value
        user.auth_provider = identity.auth_provider.value
        user.external_subject = identity.external_subject
        await self._session.flush()
        return user

    def _issue_token_pair(self, user: User) -> AuthTokenResponse:
        role = UserRole(user.role)
        provider = AuthProvider(user.auth_provider)
        access_token, _ = create_access_token(
            settings=self._settings,
            user_id=user.id,
            username=user.username,
            role=role,
            auth_provider=provider,
        )
        refresh_token, _ = create_refresh_token(
            settings=self._settings,
            user_id=user.id,
            username=user.username,
            role=role,
            auth_provider=provider,
        )
        return AuthTokenResponse(
            access_token=access_token,
            refresh_token=refresh_token,
            expires_in_seconds=self._settings.jwt_access_token_expire_minutes * 60,
            user=AuthUserProfile(
                id=user.id,
                username=user.username,
                email=user.email,
                display_name=user.display_name,
                role=role,
                auth_provider=provider,
            ),
        )
