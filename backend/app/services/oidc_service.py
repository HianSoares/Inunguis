"""Enterprise Keycloak / OIDC authentication service (JWKS validation + PKCE callback)."""

import hashlib
import json
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime
from typing import Any

import httpx
import jwt
import structlog
from jwt import InvalidTokenError
from jwt.algorithms import ECAlgorithm, RSAAlgorithm
from redis.asyncio import Redis
from redis.exceptions import RedisError
from sqlalchemy.ext.asyncio import AsyncSession

from app.connectors.base import (
    SSRFValidationError,
    is_placeholder_or_empty,
    validate_connector_url,
)
from app.core.config import Settings
from app.core.security import TokenRevocationStore
from app.models.enums import AuditActorType, AuthProvider, UserRole
from app.schemas.auth import AuthTokenResponse, OidcConfigResponse
from app.services.audit_service import AuditService
from app.services.auth_providers import AuthService, ProviderIdentity

logger = structlog.get_logger(__name__)

_ALLOWED_OIDC_ALGS: frozenset[str] = frozenset(
    {"RS256", "RS384", "RS512", "ES256", "ES384", "ES512"}
)
_ROLE_PRIORITY: tuple[UserRole, ...] = (
    UserRole.ADMIN,
    UserRole.DETECTION_ENGINEER,
    UserRole.SOC_ANALYST_N2,
    UserRole.SOC_ANALYST_N1,
)
_OIDC_HTTP_TIMEOUT_SECONDS = 5.0


class OidcDisabledError(ValueError):
    """Raised when OIDC endpoints are invoked while OIDC_ENABLED=false or unconfigured."""


class OidcAuthError(PermissionError):
    """Raised when an OIDC code exchange or JWT assertion fails validation."""


class OidcRoleDeniedError(PermissionError):
    """Raised when a valid OIDC identity holds no mapped Inunguis RBAC role."""


def extract_claim_roles(claims: Mapping[str, Any], role_claim: str) -> list[str]:
    """Extract role/group strings from a nested or flat OIDC claim path."""
    path = [part.strip() for part in role_claim.split(".") if part.strip()]
    cursor: Any = claims
    for segment in path:
        if isinstance(cursor, Mapping) and segment in cursor:
            cursor = cursor[segment]
        else:
            cursor = None
            break

    if isinstance(cursor, list):
        return [str(item).strip() for item in cursor if str(item).strip()]
    if isinstance(cursor, str) and cursor.strip():
        return [cursor.strip()]

    for fallback_key in ("groups", "roles"):
        fallback = claims.get(fallback_key)
        if isinstance(fallback, list):
            return [str(item).strip() for item in fallback if str(item).strip()]
    return []


def map_oidc_roles(external_roles: Sequence[str], role_map: Mapping[str, str]) -> UserRole:
    """Map OIDC groups/roles to the highest authorized Inunguis RBAC role, or raise 403."""
    normalized_map = {k.strip().lower(): v.strip() for k, v in role_map.items()}
    matched: set[UserRole] = set()
    for ext in external_roles:
        cleaned = ext.strip().lower()
        mapped_name = normalized_map.get(cleaned)
        if mapped_name is None:
            continue
        try:
            matched.add(UserRole(mapped_name))
        except ValueError:
            continue

    if not matched:
        raise OidcRoleDeniedError(
            "Usuário autenticado no SSO não possui grupo/perfil autorizado para o Inunguis."
        )

    for role in _ROLE_PRIORITY:
        if role in matched:
            return role
    raise OidcRoleDeniedError("Nenhum perfil RBAC válido encontrado.")


class OidcService:
    """OIDC/Keycloak Discovery, JWKS caching/verification, and PKCE token exchange."""

    def __init__(
        self,
        settings: Settings,
        *,
        redis_client: Redis | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._settings = settings
        self._redis = redis_client
        self._transport = transport
        self._memory_jwks: dict[str, dict[str, Any]] = {}

    def _is_enabled_and_configured(self) -> bool:
        issuer = (self._settings.oidc_issuer_url or "").strip()
        client_id = (self._settings.oidc_client_id or "").strip()
        return bool(
            self._settings.oidc_enabled
            and not is_placeholder_or_empty(issuer)
            and bool(client_id)
        )

    def _validated_issuer(self) -> str:
        raw_issuer = (self._settings.oidc_issuer_url or "").strip().rstrip("/")
        allow_http = self._settings.app_env != "production"
        try:
            return validate_connector_url(raw_issuer, allow_http=allow_http)
        except SSRFValidationError as exc:
            raise OidcAuthError(f"OIDC_ISSUER_URL inválido ou bloqueado: {exc}") from exc

    def _resolve_tls_verify(self) -> bool | str:
        ca_bundle = (self._settings.custom_ca_bundle_path or "").strip()
        if ca_bundle:
            return ca_bundle
        return self._settings.connector_tls_verify

    def get_public_config(self) -> OidcConfigResponse:
        """Return safe OIDC configuration for the frontend SSO login button."""
        if not self._is_enabled_and_configured():
            return OidcConfigResponse(enabled=False)

        issuer = (self._settings.oidc_issuer_url or "").strip().rstrip("/")
        client_id = (self._settings.oidc_client_id or "").strip()
        return OidcConfigResponse(
            enabled=True,
            authorize_url=f"{issuer}/protocol/openid-connect/auth",
            client_id=client_id,
            redirect_uri=self._settings.oidc_redirect_uri.strip(),
        )

    def _jwks_cache_key(self, issuer: str) -> str:
        digest = hashlib.sha256(issuer.encode("utf-8")).hexdigest()[:16]
        return f"inunguis:oidc:jwks:{digest}"

    async def _load_cached_discovery(self, issuer: str) -> dict[str, Any] | None:
        mem = self._memory_jwks.get(issuer)
        if mem is not None:
            return mem
        if self._redis is None:
            return None
        key = self._jwks_cache_key(issuer)
        try:
            raw = await self._redis.get(key)
        except (RedisError, OSError):
            return None
        if not raw:
            return None
        try:
            decoded = raw.decode("utf-8") if isinstance(raw, bytes) else str(raw)
            parsed: object = json.loads(decoded)
        except ValueError:
            return None
        return parsed if isinstance(parsed, dict) else None

    async def _save_cached_discovery(self, issuer: str, payload: dict[str, Any]) -> None:
        self._memory_jwks[issuer] = payload
        if self._redis is None:
            return
        ttl = max(60, int(self._settings.oidc_jwks_cache_ttl_seconds))
        try:
            await self._redis.set(self._jwks_cache_key(issuer), json.dumps(payload), ex=ttl)
        except (RedisError, OSError):
            logger.warning("oidc_jwks_cache_write_failed")

    async def _fetch_discovery_bundle(self) -> dict[str, Any]:
        issuer = self._validated_issuer()
        cached = await self._load_cached_discovery(issuer)
        if cached is not None:
            return cached

        jwks_uri = f"{issuer}/protocol/openid-connect/certs"
        token_endpoint = f"{issuer}/protocol/openid-connect/token"

        async with httpx.AsyncClient(
            timeout=httpx.Timeout(_OIDC_HTTP_TIMEOUT_SECONDS),
            verify=self._resolve_tls_verify(),
            follow_redirects=False,
            transport=self._transport,
        ) as client:
            try:
                disc_resp = await client.get(f"{issuer}/.well-known/openid-configuration")
                if disc_resp.status_code == 200:
                    disc_json = disc_resp.json()
                    if isinstance(disc_json, dict):
                        if isinstance(disc_json.get("jwks_uri"), str):
                            jwks_uri = validate_connector_url(
                                disc_json["jwks_uri"],
                                allow_http=self._settings.app_env != "production",
                            )
                        if isinstance(disc_json.get("token_endpoint"), str):
                            token_endpoint = validate_connector_url(
                                disc_json["token_endpoint"],
                                allow_http=self._settings.app_env != "production",
                            )
            except (httpx.HTTPError, SSRFValidationError, ValueError):
                pass

            try:
                jwks_resp = await client.get(jwks_uri)
            except httpx.HTTPError as exc:
                raise OidcAuthError(
                    f"Falha ao obter JWKS do provedor OIDC: {type(exc).__name__}"
                ) from exc

            if jwks_resp.status_code != 200:
                raise OidcAuthError(
                    f"Provedor OIDC retornou HTTP {jwks_resp.status_code} para JWKS."
                )

            jwks_data = jwks_resp.json()
            if not isinstance(jwks_data, dict) or not isinstance(jwks_data.get("keys"), list):
                raise OidcAuthError("Documento JWKS inválido retornado pelo provedor OIDC.")

        bundle = {
            "issuer": issuer,
            "token_endpoint": token_endpoint,
            "jwks": jwks_data,
        }
        await self._save_cached_discovery(issuer, bundle)
        return bundle

    @staticmethod
    def _build_signing_key(jwk: Mapping[str, Any], alg: str) -> Any:
        jwk_json = json.dumps(dict(jwk))
        if alg.startswith("RS"):
            return RSAAlgorithm.from_jwk(jwk_json)
        if alg.startswith("ES"):
            return ECAlgorithm.from_jwk(jwk_json)
        raise OidcAuthError(f"Algoritmo OIDC não suportado: {alg}")

    def verify_jwt(
        self,
        token: str,
        *,
        jwks: Mapping[str, Any],
        verify_aud: bool = True,
    ) -> dict[str, Any]:
        """Validate JWT signature (RS*/ES*), exp, iss, and aud against a JWKS document."""
        try:
            header = jwt.get_unverified_header(token)
        except InvalidTokenError as exc:
            raise OidcAuthError("Cabeçalho JWT OIDC inválido.") from exc

        alg = str(header.get("alg") or "")
        if alg not in _ALLOWED_OIDC_ALGS:
            raise OidcAuthError(f"Algoritmo JWT OIDC não permitido: {alg or 'ausente'}.")

        keys = jwks.get("keys")
        if not isinstance(keys, list) or not keys:
            raise OidcAuthError("Nenhuma chave pública disponível no JWKS.")

        kid = header.get("kid")
        expected_kty = "RSA" if alg.startswith("RS") else "EC"
        selected_jwk: Mapping[str, Any] | None = None
        for candidate in keys:
            if not isinstance(candidate, Mapping):
                continue
            if kid is not None and candidate.get("kid") == kid:
                selected_jwk = candidate
                break
            if kid is None and candidate.get("kty") == expected_kty:
                selected_jwk = candidate
                break

        if selected_jwk is None:
            raise OidcAuthError("Chave pública correspondente (kid) não encontrada no JWKS.")

        issuer = (self._settings.oidc_issuer_url or "").strip().rstrip("/")
        client_id = (self._settings.oidc_client_id or "").strip()
        public_key = self._build_signing_key(selected_jwk, alg)

        try:
            claims = jwt.decode(
                token,
                key=public_key,
                algorithms=[alg],
                issuer=issuer or None,
                audience=client_id if (verify_aud and client_id) else None,
                options={
                    "require": ["exp", "sub"],
                    "verify_signature": True,
                    "verify_exp": True,
                    "verify_iss": bool(issuer),
                    "verify_aud": bool(verify_aud and client_id),
                },
            )
        except InvalidTokenError as exc:
            raise OidcAuthError(f"Token OIDC inválido ou expirado: {exc}") from exc

        return dict(claims)

    async def exchange_code_and_authenticate(
        self,
        session: AsyncSession,
        *,
        code: str,
        code_verifier: str,
        redirect_uri: str | None = None,
        source_ip: str | None = None,
        revocation_store: TokenRevocationStore | None = None,
    ) -> AuthTokenResponse:
        """Exchange PKCE authorization code, validate tokens via JWKS, and mint Inunguis JWT."""
        if not self._is_enabled_and_configured():
            raise OidcDisabledError("Autenticação SSO OIDC/Keycloak está desabilitada.")

        bundle = await self._fetch_discovery_bundle()
        token_endpoint = str(bundle["token_endpoint"])
        jwks = bundle["jwks"]
        client_id = (self._settings.oidc_client_id or "").strip()
        effective_redirect = (
            redirect_uri.strip()
            if redirect_uri and redirect_uri.strip()
            else self._settings.oidc_redirect_uri.strip()
        )
        form_data: dict[str, str] = {
            "grant_type": "authorization_code",
            "client_id": client_id,
            "code": code.strip(),
            "code_verifier": code_verifier.strip(),
            "redirect_uri": effective_redirect,
        }
        if self._settings.oidc_client_secret is not None:
            secret = self._settings.oidc_client_secret.get_secret_value().strip()
            if secret and not is_placeholder_or_empty(secret):
                form_data["client_secret"] = secret

        async with httpx.AsyncClient(
            timeout=httpx.Timeout(_OIDC_HTTP_TIMEOUT_SECONDS),
            verify=self._resolve_tls_verify(),
            follow_redirects=False,
            transport=self._transport,
        ) as client:
            try:
                token_resp = await client.post(token_endpoint, data=form_data)
            except httpx.HTTPError as exc:
                raise OidcAuthError(
                    f"Falha ao trocar authorization code no Keycloak: {type(exc).__name__}"
                ) from exc

        if token_resp.status_code != 200:
            raise OidcAuthError(
                f"Keycloak rejeitou troca de código (HTTP {token_resp.status_code})."
            )

        token_payload = token_resp.json()
        id_token = token_payload.get("id_token") if isinstance(token_payload, dict) else None
        if not isinstance(id_token, str) or not id_token.strip():
            raise OidcAuthError("Resposta do provedor OIDC não incluiu id_token válido.")

        id_claims = self.verify_jwt(id_token, jwks=jwks, verify_aud=True)

        roles = extract_claim_roles(id_claims, self._settings.oidc_role_claim)
        access_token = (
            token_payload.get("access_token") if isinstance(token_payload, dict) else None
        )
        if not roles and isinstance(access_token, str) and access_token.strip():
            try:
                access_claims = self.verify_jwt(access_token, jwks=jwks, verify_aud=False)
                roles = extract_claim_roles(access_claims, self._settings.oidc_role_claim)
            except OidcAuthError:
                pass

        role = map_oidc_roles(roles, self._settings.oidc_role_map)

        sub = str(id_claims["sub"]).strip()
        preferred_username = str(
            id_claims.get("preferred_username") or id_claims.get("email") or sub
        ).strip()
        email = str(id_claims.get("email") or f"{preferred_username}@sso.corp.local").strip()
        display_name = str(id_claims.get("name") or preferred_username).strip()

        auth_service = AuthService(
            session,
            self._settings,
            revocation_store=revocation_store or TokenRevocationStore(),
        )
        identity = ProviderIdentity(
            username=preferred_username,
            email=email,
            display_name=display_name,
            role=role,
            auth_provider=AuthProvider.OIDC,
            external_subject=sub,
        )
        user = await auth_service._upsert_federated_user(identity)
        now = datetime.now(tz=UTC)
        user.last_login_at = now
        await session.flush()

        token_pair = auth_service._issue_token_pair(user)
        await AuditService(session).record_event(
            actor_type=AuditActorType.USER,
            actor_id=user.id,
            action="auth.oidc.login",
            target_type="user",
            target_id=str(user.id),
            source_ip=source_ip,
            details={
                "username": user.username,
                "role": user.role,
                "issuer": (self._settings.oidc_issuer_url or "").strip(),
            },
            created_at=now,
        )
        await session.commit()
        return token_pair
