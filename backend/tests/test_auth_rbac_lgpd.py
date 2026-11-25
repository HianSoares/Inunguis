"""Unit and live PG16 + Redis integration tests for Auth, RBAC, and LGPD masking."""

import os
import time
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime

import jwt
import pytest
from httpx import ASGITransport, AsyncClient
from pydantic import SecretStr
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

from app.core.config import Settings
from app.core.lgpd import MASKED_CPF, MASKED_EMAIL, MASKED_PHONE, REDACTED_VALUE, mask_pii_payload
from app.core.security import (
    TokenError,
    create_access_token,
    decode_token,
    hash_password,
    verify_password,
)
from app.main import create_app
from app.models import (
    AuditLog,
    AuthProvider,
    LearnedRuleStatus,
    RuleClassification,
    SourceTool,
    User,
    UserRole,
)
from app.repositories import AlertRepository
from app.services.audit_service import AuditService
from app.services.auth_providers import (
    LdapAuthProvider,
    OidcAuthProvider,
    ProviderIdentity,
    map_external_groups_to_role,
)
from app.services.fingerprint import build_pattern_summary, compute_fingerprint_hash
from app.services.learning_layer1 import Layer1LearningService
from app.services.normalizer import AlertNormalizer

_DATABASE_URL = os.getenv("DATABASE_URL", "").strip()
_REDIS_URL = os.getenv("REDIS_URL", "").strip()
_TEST_JWT_SECRET = "test-only-super-strong-jwt-signing-secret-key-64-chars-abcdef1234"


def test_argon2id_hashing_and_jwt_validation() -> None:
    hashed = hash_password("SocStrongPass#2026")
    assert hashed.startswith("$argon2id$")
    assert verify_password("SocStrongPass#2026", hashed) is True
    assert verify_password("WrongPassword!", hashed) is False

    settings = Settings(
        _env_file=None,
        app_env="test",
        jwt_secret_key=SecretStr(_TEST_JWT_SECRET),
    )
    uid = uuid.uuid4()
    access, _ = create_access_token(
        settings=settings,
        user_id=uid,
        username="soc.n2",
        role=UserRole.SOC_ANALYST_N2,
        auth_provider=AuthProvider.LOCAL,
    )
    claims = decode_token(access, settings=settings, expected_type="access")
    assert claims.subject == uid
    assert claims.role == UserRole.SOC_ANALYST_N2

    with pytest.raises(TokenError):
        decode_token(access, settings=settings, expected_type="refresh")

    weak_settings = Settings(_env_file=None, app_env="test", jwt_secret_key=SecretStr("short"))
    with pytest.raises(TokenError):
        create_access_token(
            settings=weak_settings,
            user_id=uid,
            username="soc.n2",
            role=UserRole.SOC_ANALYST_N2,
            auth_provider=AuthProvider.LOCAL,
        )


def test_lgpd_masking_and_ldap_oidc_adapters() -> None:
    payload = {
        "user_email": "operador@empresa.com.br",
        "cpf": "123.456.789-01",
        "contact": "Ligar +55 11 98765-4321",
        "api_token": "secret-xyz",
        "file_sha256": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    }
    masked = mask_pii_payload(payload, enabled=True)
    assert masked["user_email"] == MASKED_EMAIL
    assert masked["cpf"] == REDACTED_VALUE
    assert MASKED_PHONE in masked["contact"]
    assert masked["api_token"] == REDACTED_VALUE
    # Forensic file hashes must remain intact
    assert masked["file_sha256"] == payload["file_sha256"]
    assert MASKED_CPF in mask_pii_payload("Titular CPF 123.456.789-01 acessou.", enabled=True)
    assert mask_pii_payload(payload, enabled=False) == payload

    assert map_external_groups_to_role(["CN=SOC_N2,OU=SecOps"]) == UserRole.SOC_ANALYST_N2
    assert map_external_groups_to_role(["detection_engineers"]) == UserRole.DETECTION_ENGINEER

    ldap_settings = Settings(
        _env_file=None,
        app_env="test",
        ldap_url="ldaps://ad.corp.local:636",
        ldap_base_dn="dc=corp,dc=local",
    )
    ldap = LdapAuthProvider(
        ldap_settings,
        bind_verifier=lambda _cfg, user, _pw: ProviderIdentity(
            username=user,
            email=f"{user}@corp.local",
            display_name="AD Operator",
            role=UserRole.DETECTION_ENGINEER,
            auth_provider=AuthProvider.LDAP,
            external_subject=f"CN={user}",
        ),
    )
    ad_identity = ldap.authenticate(username="maria.sec", password="AdPassword123")
    assert ad_identity.auth_provider == AuthProvider.LDAP
    assert ad_identity.role == UserRole.DETECTION_ENGINEER

    oidc_secret = "oidc-local-signing-secret-32-chars-ok"
    oidc_settings = Settings(
        _env_file=None,
        app_env="test",
        oidc_issuer_url="https://sso.corp.local/realms/soc",
        oidc_client_id="hub-soar",
        oidc_client_secret=SecretStr(oidc_secret),
    )
    now_ts = int(time.time())
    id_token = jwt.encode(
        {
            "sub": "sso-sub-01",
            "preferred_username": "carlos.sso",
            "email": "carlos.sso@corp.local",
            "name": "Carlos SSO",
            "groups": ["hub_soar_admins"],
            "iss": "https://sso.corp.local/realms/soc",
            "aud": "hub-soar",
            "iat": now_ts,
            "exp": now_ts + 300,
        },
        oidc_secret,
        algorithm="HS256",
    )
    oidc_identity = OidcAuthProvider(oidc_settings).authenticate(
        username="carlos.sso",
        id_token=id_token,
    )
    assert oidc_identity.role == UserRole.ADMIN
    assert oidc_identity.external_subject == "sso-sub-01"


async def test_auth_endpoints_return_503_when_db_unconfigured() -> None:
    app = create_app(settings=Settings(_env_file=None, app_env="test", database_url=None))
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        r_login = await client.post(
            "/api/v1/auth/login",
            json={"provider": "local", "username": "admin", "password": "Password#1"},
        )
        r_me = await client.get("/api/v1/auth/me")
    assert r_login.status_code == 503
    assert r_me.status_code == 503


@pytest.fixture
async def clean_auth_db() -> AsyncIterator[None]:
    """Truncate operational tables around live PG16 + Redis auth/RBAC tests."""
    engine = create_async_engine(_DATABASE_URL, poolclass=NullPool)
    stmt = (
        "TRUNCATE TABLE audit_logs, triage_history, alert_embeddings, incident_alerts, "
        "incidents, alert_entities, alerts, learned_rules, entities, users "
        "RESTART IDENTITY CASCADE"
    )
    async with engine.begin() as conn:
        await conn.run_sync(lambda s: s.exec_driver_sql(stmt))
    try:
        yield
    finally:
        async with engine.begin() as conn:
            await conn.run_sync(lambda s: s.exec_driver_sql(stmt))
        await engine.dispose()


@pytest.mark.skipif(
    not (_DATABASE_URL and _REDIS_URL),
    reason="Requires live PostgreSQL DATABASE_URL and REDIS_URL.",
)
async def test_local_argon2_jwt_rbac_and_lgpd_end_to_end(clean_auth_db: None) -> None:
    engine = create_async_engine(_DATABASE_URL, poolclass=NullPool)
    settings = Settings(
        _env_file=None,
        app_env="test",
        database_url=SecretStr(_DATABASE_URL),
        redis_url=SecretStr(_REDIS_URL),
        jwt_secret_key=SecretStr(_TEST_JWT_SECRET),
        auth_require_jwt=True,
        lgpd_pii_masking_enabled=True,
    )
    app = create_app(settings=settings)
    normalizer = AlertNormalizer()

    try:
        async with AsyncSession(engine, expire_on_commit=False) as session:
            n1 = User(
                username="operador.n1",
                email="n1@corp.local",
                display_name="Operador N1",
                role=UserRole.SOC_ANALYST_N1.value,
                auth_provider=AuthProvider.LOCAL.value,
                password_hash=hash_password("N1SecretPass#2026"),
                is_active=True,
            )
            admin = User(
                username="admin.soc",
                email="admin@corp.local",
                display_name="Admin SOC",
                role=UserRole.ADMIN.value,
                auth_provider=AuthProvider.LOCAL.value,
                password_hash=hash_password("AdminSecretPass#2026"),
                is_active=True,
            )
            session.add_all([n1, admin])
            await session.flush()

            fp = compute_fingerprint_hash(
                source_tool=SourceTool.WAZUH,
                rule_id="99123",
                category="Maintenance",
                title="Scheduled LGPD check",
            )
            layer1 = Layer1LearningService(session)
            rule = await layer1.create_rule(
                fingerprint_hash=fp,
                source_tool=SourceTool.WAZUH,
                rule_name="wazuh:99123 - Scheduled LGPD check",
                pattern_summary=build_pattern_summary(
                    source_tool=SourceTool.WAZUH,
                    rule_id="99123",
                    category="Maintenance",
                    title="Scheduled LGPD check",
                ),
                default_classification=RuleClassification.BENIGN_EXPECTED,
                justification_template="Approved check.",
                ttl_days=30,
                created_by=n1.id,
                status=LearnedRuleStatus.PENDING_APPROVAL,
            )
            rule_id = str(rule.id)

            alert_res = await AlertRepository(session).ingest_alert(
                normalizer.normalize(
                    SourceTool.WAZUH,
                    {
                        "id": "WZ-LGPD-1",
                        "timestamp": datetime.now(tz=UTC).isoformat(),
                        "rule": {
                            "id": "99124",
                            "level": 6,
                            "description": "Alert containing PII metadata",
                            "groups": ["auth"],
                        },
                        "agent": {"name": "srv-auth-01", "ip": "10.0.1.50"},
                        "data": {
                            "user_email": "alice.silva@corp.com.br",
                            "cpf": "111.222.333-44",
                            "secret_token": "tok-leak-001",
                        },
                    },
                )
            )
            alert_id = str(alert_res.alert_id)
            await session.commit()

        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            # 1. Unauthenticated access rejected with 401 when auth_require_jwt=True
            assert (await client.get("/api/v1/alerts")).status_code == 401
            assert (await client.get("/api/v1/audit-logs")).status_code == 401

            # 2. Failed login returns 401 and audits failure
            r_bad_pw = await client.post(
                "/api/v1/auth/login",
                json={"provider": "local", "username": "operador.n1", "password": "wrong-password"},
            )
            assert r_bad_pw.status_code == 401

            # 3. N1 login succeeds -> reads alerts with LGPD masking, blocked 403 on N2/Admin
            r_n1_login = await client.post(
                "/api/v1/auth/login",
                json={
                    "provider": "local",
                    "username": "operador.n1",
                    "password": "N1SecretPass#2026",
                },
            )
            assert r_n1_login.status_code == 200
            n1_tokens = r_n1_login.json()
            n1_headers = {"Authorization": f"Bearer {n1_tokens['access_token']}"}

            r_me = await client.get("/api/v1/auth/me", headers=n1_headers)
            assert r_me.status_code == 200
            assert r_me.json()["role"] == "soc_analyst_n1"

            r_detail = await client.get(f"/api/v1/alerts/{alert_id}", headers=n1_headers)
            assert r_detail.status_code == 200
            raw = r_detail.json()["raw_payload"]
            assert raw["data"]["user_email"] == MASKED_EMAIL
            assert raw["data"]["cpf"] == REDACTED_VALUE
            assert raw["data"]["secret_token"] == REDACTED_VALUE

            assert (
                await client.get("/api/v1/audit-logs", headers=n1_headers)
            ).status_code == 403
            assert (
                await client.post(
                    f"/api/v1/learned-rules/{rule_id}/approve",
                    json={"ttl_days": 30},
                    headers=n1_headers,
                )
            ).status_code == 403
            assert (
                await client.post(
                    "/api/v1/ingestion/sync",
                    json={"mode": "sync"},
                    headers=n1_headers,
                )
            ).status_code == 403

            # 4. Refresh rotation revokes old refresh token
            r_refresh = await client.post(
                "/api/v1/auth/refresh",
                json={"refresh_token": n1_tokens["refresh_token"]},
            )
            assert r_refresh.status_code == 200
            rotated_tokens = r_refresh.json()
            assert (
                await client.post(
                    "/api/v1/auth/refresh",
                    json={"refresh_token": n1_tokens["refresh_token"]},
                )
            ).status_code == 401

            # 5. Logout revokes access token immediately
            rotated_headers = {"Authorization": f"Bearer {rotated_tokens['access_token']}"}
            r_logout = await client.post(
                "/api/v1/auth/logout",
                json={"refresh_token": rotated_tokens["refresh_token"]},
                headers=rotated_headers,
            )
            assert r_logout.status_code == 200
            assert (await client.get("/api/v1/auth/me", headers=rotated_headers)).status_code == 401

            # 6. Admin logs in and accesses protected endpoints & verifies audit chain
            r_admin_login = await client.post(
                "/api/v1/auth/login",
                json={
                    "provider": "local",
                    "username": "admin.soc",
                    "password": "AdminSecretPass#2026",
                },
            )
            assert r_admin_login.status_code == 200
            admin_headers = {"Authorization": f"Bearer {r_admin_login.json()['access_token']}"}
            assert (
                await client.get("/api/v1/audit-logs", headers=admin_headers)
            ).status_code == 200
            assert (
                await client.post(
                    f"/api/v1/learned-rules/{rule_id}/approve",
                    json={"ttl_days": 30},
                    headers=admin_headers,
                )
            ).status_code == 200

        async with AsyncSession(engine, expire_on_commit=False) as session:
            actions = list(
                (
                    await session.scalars(
                        select(AuditLog.action).order_by(AuditLog.sequence_num.asc())
                    )
                ).all()
            )
            assert "auth.login.failed" in actions
            assert "auth.login.succeeded" in actions
            assert "auth.token.refreshed" in actions
            assert "auth.logout" in actions
            assert (await AuditService(session).verify_chain()).is_valid is True
    finally:
        await engine.dispose()
