"""Unit and live PostgreSQL integration tests for learned rules governance & RBAC."""

import os
import uuid
from collections.abc import AsyncIterator
from decimal import Decimal

import pytest
from httpx import ASGITransport, AsyncClient
from pydantic import SecretStr
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

from app.core.config import Settings
from app.main import create_app
from app.models import (
    AuditLog,
    AuthProvider,
    LearnedRule,
    LearnedRuleStatus,
    RuleClassification,
    SourceTool,
    User,
    UserRole,
)
from app.services.audit_service import AuditService
from app.services.fingerprint import build_pattern_summary, compute_fingerprint_hash
from app.services.learning_layer1 import Layer1LearningService

_DATABASE_URL = os.getenv("DATABASE_URL", "").strip()


async def test_learned_rules_endpoints_return_503_and_422_validation() -> None:
    app = create_app(settings=Settings(_env_file=None, app_env="test", database_url=None))
    rule_id = uuid.uuid4()
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        r_list = await client.get("/api/v1/learned-rules")
        r_get = await client.get(f"/api/v1/learned-rules/{rule_id}")
        r_approve = await client.post(
            f"/api/v1/learned-rules/{rule_id}/approve",
            json={"ttl_days": 30},
        )
        r_bad_ttl = await client.post(
            f"/api/v1/learned-rules/{rule_id}/approve",
            json={"ttl_days": 45},
        )
        r_bad_spike = await client.patch(
            f"/api/v1/learned-rules/{rule_id}/spike-config",
            json={
                "baseline_count_per_hour": 5,
                "spike_multiplier": 1.2,
                "spike_min_absolute": 10,
            },
        )
        r_bad_revoke = await client.post(
            f"/api/v1/learned-rules/{rule_id}/revoke",
            json={"justification": "short"},
        )

    assert r_list.status_code == 503
    assert r_get.status_code == 503
    assert r_approve.status_code == 503
    assert r_bad_ttl.status_code == 422
    assert r_bad_spike.status_code == 422
    assert r_bad_revoke.status_code == 422


@pytest.fixture
async def clean_governance_db() -> AsyncIterator[None]:
    """Truncate learned_rules, audit_logs, and users around PostgreSQL tests."""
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


async def _seed_users_and_pending_rule(
    session: AsyncSession,
) -> tuple[User, User, User, LearnedRule]:
    n1 = User(
        username="analyst.n1",
        email="n1@hubsoar.local",
        display_name="Analista N1",
        role=UserRole.SOC_ANALYST_N1.value,
        auth_provider=AuthProvider.OIDC.value,
        external_subject="oidc-n1",
        is_active=True,
    )
    n2 = User(
        username="analyst.n2",
        email="n2@hubsoar.local",
        display_name="Analista N2",
        role=UserRole.SOC_ANALYST_N2.value,
        auth_provider=AuthProvider.OIDC.value,
        external_subject="oidc-n2",
        is_active=True,
    )
    det_eng = User(
        username="det.engineer",
        email="deteng@hubsoar.local",
        display_name="Detection Engineer",
        role=UserRole.DETECTION_ENGINEER.value,
        auth_provider=AuthProvider.OIDC.value,
        external_subject="oidc-deteng",
        is_active=True,
    )
    session.add_all([n1, n2, det_eng])
    await session.flush()

    fp = compute_fingerprint_hash(
        source_tool=SourceTool.WAZUH,
        rule_id="99042",
        category="Scheduled Backup",
        title="Nightly backup sync agent pid=1001",
    )
    layer1 = Layer1LearningService(session)
    rule = await layer1.create_rule(
        fingerprint_hash=fp,
        source_tool=SourceTool.WAZUH,
        rule_name="wazuh:99042 - Nightly backup sync agent",
        pattern_summary=build_pattern_summary(
            source_tool=SourceTool.WAZUH,
            rule_id="99042",
            category="Scheduled Backup",
            title="Nightly backup sync agent",
        ),
        default_classification=RuleClassification.BENIGN_EXPECTED,
        justification_template="Approved nightly backup window confirmed with IT.",
        ttl_days=30,
        created_by=n1.id,
        status=LearnedRuleStatus.PENDING_APPROVAL,
    )
    await session.commit()
    return n1, n2, det_eng, rule


@pytest.mark.skipif(
    not _DATABASE_URL,
    reason="Requires live PostgreSQL DATABASE_URL with migrated schema.",
)
async def test_rbac_blocks_n1_and_production_header_spoof_with_403(
    clean_governance_db: None,
) -> None:
    engine = create_async_engine(_DATABASE_URL, poolclass=NullPool)
    try:
        async with AsyncSession(engine, expire_on_commit=False) as session:
            n1, _, _, rule = await _seed_users_and_pending_rule(session)
            n1_id = str(n1.id)
            rule_id = str(rule.id)

        app_test = create_app(
            settings=Settings(
                _env_file=None,
                app_env="test",
                database_url=SecretStr(_DATABASE_URL),
            )
        )
        async with AsyncClient(
            transport=ASGITransport(app=app_test),
            base_url="http://test",
        ) as client:
            # Read endpoints succeed for N1.
            assert (await client.get("/api/v1/learned-rules")).status_code == 200
            assert (await client.get(f"/api/v1/learned-rules/{rule_id}")).status_code == 200

            # Anonymous fail-closed actor -> N1 -> 403 Forbidden on all governance mutations.
            r_anon_approve = await client.post(
                f"/api/v1/learned-rules/{rule_id}/approve",
                json={"ttl_days": 30},
            )
            assert r_anon_approve.status_code == 403

            # Explicit N1 actor -> 403 Forbidden on every mutation.
            n1_headers = {"X-Actor-Id": n1_id}
            assert (
                await client.post(
                    f"/api/v1/learned-rules/{rule_id}/approve",
                    json={"ttl_days": 30},
                    headers=n1_headers,
                )
            ).status_code == 403
            assert (
                await client.post(
                    f"/api/v1/learned-rules/{rule_id}/renew",
                    json={"ttl_days": 60},
                    headers=n1_headers,
                )
            ).status_code == 403
            assert (
                await client.patch(
                    f"/api/v1/learned-rules/{rule_id}/spike-config",
                    json={
                        "baseline_count_per_hour": 10,
                        "spike_multiplier": "3.00",
                        "spike_min_absolute": 20,
                    },
                    headers=n1_headers,
                )
            ).status_code == 403
            assert (
                await client.post(
                    f"/api/v1/learned-rules/{rule_id}/revoke",
                    json={"justification": "N1 analyst must not revoke learned rules."},
                    headers=n1_headers,
                )
            ).status_code == 403

        # Production requires Bearer JWT first (401 without token) and ignores X-User-Role.
        app_prod = create_app(
            settings=Settings(
                _env_file=None,
                app_env="production",
                database_url=SecretStr(_DATABASE_URL),
            )
        )
        async with AsyncClient(
            transport=ASGITransport(app=app_prod),
            base_url="http://test",
        ) as prod_client:
            r_spoof = await prod_client.post(
                f"/api/v1/learned-rules/{rule_id}/approve",
                json={"ttl_days": 30},
                headers={"X-User-Role": "admin"},
            )
            assert r_spoof.status_code == 401
    finally:
        await engine.dispose()


@pytest.mark.skipif(
    not _DATABASE_URL,
    reason="Requires live PostgreSQL DATABASE_URL with migrated schema.",
)
async def test_full_governance_lifecycle_and_audit_chain_in_postgres(
    clean_governance_db: None,
) -> None:
    engine = create_async_engine(_DATABASE_URL, poolclass=NullPool)
    settings = Settings(
        _env_file=None,
        app_env="test",
        database_url=SecretStr(_DATABASE_URL),
    )
    app = create_app(settings=settings)

    try:
        async with AsyncSession(engine, expire_on_commit=False) as session:
            _, n2, det_eng, rule = await _seed_users_and_pending_rule(session)
            n2_id = str(n2.id)
            det_eng_id = str(det_eng.id)
            rule_id = str(rule.id)

        async with AsyncClient(
            transport=ASGITransport(app=app),
            base_url="http://test",
        ) as client:
            # 1. N2 approves pending rule with TTL 60d
            r_approve = await client.post(
                f"/api/v1/learned-rules/{rule_id}/approve",
                json={"ttl_days": 60, "justification": "Approved for 60d baseline window."},
                headers={"X-Actor-Id": n2_id},
            )
            assert r_approve.status_code == 200
            approved = r_approve.json()
            assert approved["status"] == "active"
            assert approved["ttl_days"] == 60
            assert approved["ttl_remaining_days"] == 60
            assert approved["approved_by"] == n2_id
            assert approved["approved_by_username"] == "analyst.n2"

            # Re-approving active rule returns 409 Conflict
            assert (
                await client.post(
                    f"/api/v1/learned-rules/{rule_id}/approve",
                    json={"ttl_days": 30},
                    headers={"X-Actor-Id": n2_id},
                )
            ).status_code == 409

            # 2. Detection Engineer renews TTL to 90d & tunes spike thresholds
            r_renew = await client.post(
                f"/api/v1/learned-rules/{rule_id}/renew",
                json={"ttl_days": 90, "justification": "Extended for quarterly audit cycle."},
                headers={"X-Actor-Id": det_eng_id},
            )
            assert r_renew.status_code == 200
            assert r_renew.json()["ttl_days"] == 90
            assert r_renew.json()["ttl_remaining_days"] == 90

            r_spike = await client.patch(
                f"/api/v1/learned-rules/{rule_id}/spike-config",
                json={
                    "baseline_count_per_hour": 12,
                    "spike_multiplier": str(Decimal("2.50")),
                    "spike_min_absolute": 25,
                    "justification": "Adjusted baseline after server cluster growth.",
                },
                headers={"X-Actor-Id": det_eng_id},
            )
            assert r_spike.status_code == 200
            spiked = r_spike.json()
            assert spiked["baseline_count_per_hour"] == 12
            assert spiked["spike_multiplier"] == pytest.approx(2.5)
            assert spiked["spike_min_absolute"] == 25

            # 3. Search & status filter listing (LIKE % wildcard must be escaped)
            r_filtered = await client.get("/api/v1/learned-rules?status=active&search=Nightly")
            assert r_filtered.status_code == 200
            list_body = r_filtered.json()
            assert list_body["total"] == 1
            assert list_body["counts_by_status"]["active"] == 1

            r_wildcard = await client.get("/api/v1/learned-rules?search=%")
            assert r_wildcard.status_code == 200
            assert r_wildcard.json()["total"] == 0

            # 4. Revoke rule and confirm subsequent mutations return 409 Conflict
            r_revoke = await client.post(
                f"/api/v1/learned-rules/{rule_id}/revoke",
                json={"justification": "Backup agent retired; rule must no longer suppress."},
                headers={"X-Actor-Id": n2_id},
            )
            assert r_revoke.status_code == 200
            assert r_revoke.json()["status"] == "revoked"

            assert (
                await client.post(
                    f"/api/v1/learned-rules/{rule_id}/renew",
                    json={"ttl_days": 30},
                    headers={"X-Actor-Id": n2_id},
                )
            ).status_code == 409
            assert (
                await client.post(
                    f"/api/v1/learned-rules/{rule_id}/revoke",
                    json={"justification": "Duplicate revocation attempt."},
                    headers={"X-Actor-Id": n2_id},
                )
            ).status_code == 409
            assert (
                await client.get(f"/api/v1/learned-rules/{uuid.uuid4()}")
            ).status_code == 404

        # Verify immutable SHA-256 audit log chain
        async with AsyncSession(engine, expire_on_commit=False) as session:
            actions = list(
                (
                    await session.scalars(
                        select(AuditLog.action).order_by(AuditLog.sequence_num.asc())
                    )
                ).all()
            )
            assert actions == [
                "learned_rule.created",
                "learned_rule.approved",
                "learned_rule.renewed",
                "learned_rule.spike_updated",
                "learned_rule.revoked",
            ]
            chain = await AuditService(session).verify_chain()
            assert chain.is_valid is True
    finally:
        await engine.dispose()
