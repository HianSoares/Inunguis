"""Unit tests for OIDC/Keycloak JWKS validation, PKCE callback, role mapping, and fallback."""

import json
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from httpx import ASGITransport, AsyncClient
from jwt.algorithms import RSAAlgorithm
from pydantic import SecretStr

from app.api.health import get_db_manager, get_redis_manager
from app.core.config import Settings
from app.main import create_app
from app.models.enums import AuthProvider, UserRole
from app.services.oidc_service import (
    OidcAuthError,
    OidcRoleDeniedError,
    OidcService,
    extract_claim_roles,
    map_oidc_roles,
)


def _generate_rsa_jwk(kid: str = "test-kid-1") -> tuple[Any, dict[str, Any]]:
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    jwk_dict = json.loads(RSAAlgorithm.to_jwk(private_key.public_key()))
    jwk_dict["kid"] = kid
    jwk_dict["use"] = "sig"
    jwk_dict["alg"] = "RS256"
    return private_key, {"keys": [jwk_dict]}


def _oidc_settings(**overrides: Any) -> Settings:
    defaults: dict[str, Any] = {
        "_env_file": None,
        "app_env": "test",
        "jwt_secret_key": SecretStr("test-only-oidc-session-signing-key-abcdef1234567890"),
        "oidc_enabled": True,
        "oidc_issuer_url": "https://sso.corp.local/realms/soc",
        "oidc_client_id": "inunguis-soar",
        "oidc_redirect_uri": "http://localhost:3000/login",
        "oidc_role_claim": "realm_access.roles",
        "oidc_role_map_json": (
            '{"inunguis-admin":"admin","inunguis-n2":"soc_analyst_n2",'
            '"inunguis-n1":"soc_analyst_n1","inunguis-eng":"detection_engineer"}'
        ),
    }
    defaults.update(overrides)
    return Settings(**defaults)


def test_oidc_extract_roles_and_rbac_mapping() -> None:
    nested_claims = {"realm_access": {"roles": ["offline_access", "inunguis-n1", "inunguis-admin"]}}
    roles = extract_claim_roles(nested_claims, "realm_access.roles")
    assert roles == ["offline_access", "inunguis-n1", "inunguis-admin"]

    role_map = _oidc_settings().oidc_role_map
    assert map_oidc_roles(roles, role_map) == UserRole.ADMIN

    flat_claims = {"groups": ["inunguis-n2"]}
    assert map_oidc_roles(extract_claim_roles(flat_claims, "realm_access.roles"), role_map) == (
        UserRole.SOC_ANALYST_N2
    )

    with pytest.raises(OidcRoleDeniedError):
        map_oidc_roles(["unauthorized-group"], role_map)


def test_oidc_verify_jwt_rs256_valid_expired_and_invalid() -> None:
    private_key, jwks = _generate_rsa_jwk()
    settings = _oidc_settings()
    service = OidcService(settings)
    now = datetime.now(tz=UTC)

    valid_token = jwt.encode(
        {
            "sub": "keycloak-sub-1",
            "preferred_username": "maria.silva",
            "email": "maria.silva@corp.local",
            "iss": "https://sso.corp.local/realms/soc",
            "aud": "inunguis-soar",
            "exp": int((now + timedelta(minutes=10)).timestamp()),
            "realm_access": {"roles": ["inunguis-n2"]},
        },
        private_key,
        algorithm="RS256",
        headers={"kid": "test-kid-1"},
    )
    decoded = service.verify_jwt(valid_token, jwks=jwks)
    assert decoded["preferred_username"] == "maria.silva"

    expired_token = jwt.encode(
        {
            "sub": "keycloak-sub-1",
            "iss": "https://sso.corp.local/realms/soc",
            "aud": "inunguis-soar",
            "exp": int((now - timedelta(minutes=5)).timestamp()),
        },
        private_key,
        algorithm="RS256",
        headers={"kid": "test-kid-1"},
    )
    with pytest.raises(OidcAuthError):
        service.verify_jwt(expired_token, jwks=jwks)

    wrong_aud_token = jwt.encode(
        {
            "sub": "keycloak-sub-1",
            "iss": "https://sso.corp.local/realms/soc",
            "aud": "other-client",
            "exp": int((now + timedelta(minutes=10)).timestamp()),
        },
        private_key,
        algorithm="RS256",
        headers={"kid": "test-kid-1"},
    )
    with pytest.raises(OidcAuthError):
        service.verify_jwt(wrong_aud_token, jwks=jwks)

    other_key, _ = _generate_rsa_jwk("other-kid")
    bad_sig = jwt.encode(
        {
            "sub": "keycloak-sub-1",
            "iss": "https://sso.corp.local/realms/soc",
            "aud": "inunguis-soar",
            "exp": int((now + timedelta(minutes=10)).timestamp()),
        },
        other_key,
        algorithm="RS256",
        headers={"kid": "test-kid-1"},
    )
    with pytest.raises(OidcAuthError):
        service.verify_jwt(bad_sig, jwks=jwks)


async def test_oidc_config_disabled_and_callback_flow() -> None:
    # 1) Disabled config returns enabled=false and callback returns 503
    disabled_app = create_app(settings=_oidc_settings(oidc_enabled=False))

    class _FakeDb:
        is_configured = True

        async def get_session(self) -> Any:
            yield object()

    class _FakeRedis:
        client = None

    disabled_app.dependency_overrides[get_db_manager] = lambda: _FakeDb()
    disabled_app.dependency_overrides[get_redis_manager] = lambda: _FakeRedis()

    async with AsyncClient(
        transport=ASGITransport(app=disabled_app),
        base_url="http://test",
    ) as client:
        cfg_off = await client.get("/api/v1/auth/oidc/config")
        cb_off = await client.post(
            "/api/v1/auth/oidc/callback",
            json={"code": "auth-code-1234", "code_verifier": "verifier-value-1234567890"},
        )
    assert cfg_off.status_code == 200
    assert cfg_off.json()["enabled"] is False
    assert cb_off.status_code == 503

    # 2) Enabled config exposes authorize_url without secrets and exchanges PKCE cleanly
    enabled_app = create_app(settings=_oidc_settings(oidc_enabled=True))
    async with AsyncClient(
        transport=ASGITransport(app=enabled_app),
        base_url="http://test",
    ) as client:
        cfg_on = await client.get("/api/v1/auth/oidc/config")
    assert cfg_on.status_code == 200
    cfg_payload = cfg_on.json()
    assert cfg_payload["enabled"] is True
    assert cfg_payload["authorize_url"] == (
        "https://sso.corp.local/realms/soc/protocol/openid-connect/auth"
    )
    assert "client_secret" not in cfg_payload

    private_key, jwks = _generate_rsa_jwk()
    now = datetime.now(tz=UTC)
    id_token = jwt.encode(
        {
            "sub": "kc-uuid-42",
            "preferred_username": "joao.eng",
            "email": "joao.eng@corp.local",
            "name": "Joao Eng",
            "iss": "https://sso.corp.local/realms/soc",
            "aud": "inunguis-soar",
            "exp": int((now + timedelta(minutes=10)).timestamp()),
            "realm_access": {"roles": ["inunguis-eng"]},
        },
        private_key,
        algorithm="RS256",
        headers={"kid": "test-kid-1"},
    )

    def oidc_handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if url.endswith("/.well-known/openid-configuration"):
            return httpx.Response(
                200,
                json={
                    "jwks_uri": "https://sso.corp.local/realms/soc/protocol/openid-connect/certs",
                    "token_endpoint": (
                        "https://sso.corp.local/realms/soc/protocol/openid-connect/token"
                    ),
                },
            )
        if url.endswith("/certs"):
            return httpx.Response(200, json=jwks)
        if url.endswith("/token"):
            return httpx.Response(200, json={"id_token": id_token, "token_type": "Bearer"})
        return httpx.Response(404)

    class _DummyScalarResult:
        def scalar_one_or_none(self) -> None:
            return None

    class _DummySession:
        def __init__(self) -> None:
            self.added: list[Any] = []
            self.committed = False

        def add(self, obj: Any) -> None:
            if getattr(obj, "id", None) is None:
                obj.id = uuid.uuid4()
            self.added.append(obj)

        async def execute(self, _stmt: Any) -> _DummyScalarResult:
            return _DummyScalarResult()

        async def flush(self) -> None:
            return None

        async def commit(self) -> None:
            self.committed = True

    from app.core.security import TokenRevocationStore

    session = _DummySession()
    oidc_svc = OidcService(
        _oidc_settings(),
        transport=httpx.MockTransport(oidc_handler),
    )
    token_resp = await oidc_svc.exchange_code_and_authenticate(
        session,  # type: ignore[arg-type]
        code="kc-auth-code-99",
        code_verifier="pkce-verifier-value-1234567890",
        source_ip="10.0.0.10",
        revocation_store=TokenRevocationStore(),
    )
    assert session.committed is True
    assert token_resp.user.username == "joao.eng"
    assert token_resp.user.role == UserRole.DETECTION_ENGINEER
    assert token_resp.user.auth_provider == AuthProvider.OIDC
