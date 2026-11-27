"""Unit and integration tests for /api/v1/alerts inbox, details, and triage workflow."""

import os
import uuid
from collections.abc import AsyncIterator
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient
from pydantic import SecretStr
from sqlalchemy import update
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

from app.core.config import Settings
from app.main import create_app
from app.models import Alert, QueueType, SourceTool
from app.repositories import AlertRepository
from app.services.normalizer import AlertNormalizer

_DATABASE_URL = os.getenv("DATABASE_URL", "").strip()


async def test_alerts_endpoints_return_503_when_db_unconfigured() -> None:
    settings = Settings(_env_file=None, app_env="test", database_url=None)
    app = create_app(settings=settings)
    alert_id = uuid.uuid4()
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        r_list = await client.get("/api/v1/alerts")
        r_detail = await client.get(f"/api/v1/alerts/{alert_id}")
        r_triage = await client.post(
            f"/api/v1/alerts/{alert_id}/triage",
            json={
                "action": "claim",
                "justification": "Valid investigation claim note for testing 503.",
            },
        )
    assert r_list.status_code == 503
    assert r_detail.status_code == 503
    assert r_triage.status_code == 503


async def test_triage_validation_rejects_short_justification_and_missing_classification() -> None:
    settings = Settings(_env_file=None, app_env="test", database_url=None)
    app = create_app(settings=settings)
    alert_id = uuid.uuid4()
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        r_short = await client.post(
            f"/api/v1/alerts/{alert_id}/triage",
            json={"action": "claim", "justification": "too short"},
        )
        r_spaces = await client.post(
            f"/api/v1/alerts/{alert_id}/triage",
            json={"action": "claim", "justification": "    short     "},
        )
        r_missing_class = await client.post(
            f"/api/v1/alerts/{alert_id}/triage",
            json={
                "action": "close",
                "justification": "Closing without selecting classification fails validation.",
            },
        )
    assert r_short.status_code == 422
    assert r_spaces.status_code == 422
    assert r_missing_class.status_code == 422


@pytest.fixture
async def clean_alerts_db() -> AsyncIterator[None]:
    """Truncate alert, triage, and user tables around live PostgreSQL integration tests."""
    engine = create_async_engine(_DATABASE_URL, poolclass=NullPool)
    async with engine.begin() as conn:
        await conn.run_sync(
            lambda sync_conn: sync_conn.exec_driver_sql(
                "TRUNCATE TABLE triage_history, alert_entities, alerts, entities, users CASCADE"
            )
        )
    try:
        yield
    finally:
        async with engine.begin() as conn:
            await conn.run_sync(
                lambda sync_conn: sync_conn.exec_driver_sql(
                    "TRUNCATE TABLE triage_history, alert_entities, alerts, entities, users CASCADE"
                )
            )
        await engine.dispose()


@pytest.mark.skipif(
    not _DATABASE_URL,
    reason="Requires live PostgreSQL DATABASE_URL with migrated schema.",
)
async def test_alerts_inbox_ordering_filters_and_like_escape_in_postgres(
    clean_alerts_db: None,
) -> None:
    engine = create_async_engine(_DATABASE_URL, poolclass=NullPool)
    normalizer = AlertNormalizer()
    alerts_to_ingest = [
        normalizer.normalize(
            SourceTool.QRADAR,
            {
                "id": "QR-LOW-1",
                "description": "Low severity ping sweep",
                "severity": 3,
                "start_time": "2026-11-24T10:00:00Z",
                "source_ip": "10.0.0.10",
            },
        ),
        normalizer.normalize(
            SourceTool.WAZUH,
            {
                "id": "WZ-CRIT-1",
                "timestamp": "2026-11-24T11:00:00Z",
                "rule": {"id": "5503", "description": "100% CPU ransomware behavior", "level": 14},
                "agent": {"name": "srv-app-01", "ip": "10.0.0.20"},
            },
        ),
        normalizer.normalize(
            SourceTool.TREND_VISION_ONE,
            {
                "id": "TV1-MED-1",
                "workbenchName": "Suspicious PowerShell execution",
                "severity": "medium",
                "createdDateTime": "2026-11-24T12:00:00Z",
                "entities": [{"entityType": "host", "entityValue": "wkst-01.corp.local"}],
            },
        ),
    ]

    async with AsyncSession(engine, expire_on_commit=False) as session:
        repo = AlertRepository(session)
        results = []
        for item in alerts_to_ingest:
            results.append(await repo.ingest_alert(item))
        # Move the low QRadar alert to expected_baseline queue to verify queue_type filter.
        await session.execute(
            update(Alert)
            .where(Alert.id == results[0].alert_id)
            .values(queue_type=QueueType.EXPECTED_BASELINE.value)
        )
        await session.commit()
    await engine.dispose()

    settings = Settings(
        _env_file=None,
        app_env="test",
        database_url=SecretStr(_DATABASE_URL),
    )
    app = create_app(settings=settings)

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        r_all = await client.get("/api/v1/alerts")
        assert r_all.status_code == 200
        payload = r_all.json()
        assert payload["total"] == 3
        scores = [item["risk_score"] for item in payload["items"]]
        assert scores == sorted(scores, reverse=True)
        assert payload["items"][0]["external_alert_id"] == "WZ-CRIT-1"

        r_queue = await client.get("/api/v1/alerts", params={"queue_type": "expected_baseline"})
        assert r_queue.status_code == 200
        assert r_queue.json()["total"] == 1
        assert r_queue.json()["items"][0]["external_alert_id"] == "QR-LOW-1"

        # '%' in search must be escaped as literal character, matching only "100% CPU".
        r_literal_pct = await client.get("/api/v1/alerts", params={"search": "100%"})
        assert r_literal_pct.status_code == 200
        assert r_literal_pct.json()["total"] == 1
        assert r_literal_pct.json()["items"][0]["external_alert_id"] == "WZ-CRIT-1"

        # A plain "%" must not match every alert as an unescaped wildcard.
        r_single_pct = await client.get("/api/v1/alerts", params={"search": "%"})
        assert r_single_pct.status_code == 200
        assert r_single_pct.json()["total"] == 1

        r_tool = await client.get("/api/v1/alerts", params={"source_tool": "trend_vision_one"})
        assert r_tool.status_code == 200
        assert r_tool.json()["total"] == 1
        assert r_tool.json()["items"][0]["external_alert_id"] == "TV1-MED-1"

        # Default active filter excludes closed alerts
        r_active = await client.get("/api/v1/alerts", params={"status": "active"})
        assert r_active.status_code == 200
        assert r_active.json()["total"] == 3


@pytest.mark.skipif(
    not _DATABASE_URL,
    reason="Requires live PostgreSQL DATABASE_URL with migrated schema.",
)
async def test_alert_detail_and_triage_lifecycle_in_postgres(
    clean_alerts_db: None,
) -> None:
    engine = create_async_engine(_DATABASE_URL, poolclass=NullPool)
    normalizer = AlertNormalizer()
    normalized = normalizer.normalize(
        SourceTool.QRADAR,
        {
            "id": "QR-LIFE-1",
            "description": "Credential Dumping Attempt Detected",
            "severity": 9,
            "start_time": "2026-11-24T13:00:00Z",
            "destination_host": "dc02.corp.local",
            "username": "jdoe",
        },
    )
    async with AsyncSession(engine, expire_on_commit=False) as session:
        repo = AlertRepository(session)
        ingest_res = await repo.ingest_alert(normalized)
        await session.execute(
            update(Alert)
            .where(Alert.id == ingest_res.alert_id)
            .values(queue_type=QueueType.EXPECTED_BASELINE.value)
        )
        await session.commit()
    await engine.dispose()

    alert_id = ingest_res.alert_id
    settings = Settings(
        _env_file=None,
        app_env="test",
        database_url=SecretStr(_DATABASE_URL),
    )
    app = create_app(settings=settings)

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        # 404 for unknown alert UUID
        r_missing = await client.get(f"/api/v1/alerts/{uuid.uuid4()}")
        assert r_missing.status_code == 404

        # 200 detail with OCSF, raw payload, and entities
        r_detail = await client.get(f"/api/v1/alerts/{alert_id}")
        assert r_detail.status_code == 200
        detail = r_detail.json()
        assert detail["id"] == str(alert_id)
        assert detail["normalized_ocsf"]["class_uid"] == 2004
        assert detail["normalized_ocsf"]["class_name"] == "Detection Finding"
        assert detail["raw_payload"]["id"] == "QR-LIFE-1"
        assert len(detail["entities"]) == 2
        assert detail["triage_history"] == []

        # Reopening an open/expected alert is invalid -> 409
        r_reopen_open = await client.post(
            f"/api/v1/alerts/{alert_id}/triage",
            json={
                "action": "reopen",
                "justification": "Attempting to reopen before closing must return 409.",
            },
        )
        assert r_reopen_open.status_code == 409

        # Claim alert -> status = in_progress
        r_claim = await client.post(
            f"/api/v1/alerts/{alert_id}/triage",
            json={
                "action": "claim",
                "justification": "Analyst N1 claiming alert for initial triage review.",
            },
        )
        assert r_claim.status_code == 200
        claim_body = r_claim.json()
        assert claim_body["alert"]["status"] == "in_progress"
        assert claim_body["triage_entry"]["action"] == "claim"
        assert claim_body["triage_entry"]["analyst_username"] == "soc.bootstrap"

        # Close alert -> status = closed, closed_at populated
        r_close = await client.post(
            f"/api/v1/alerts/{alert_id}/triage",
            json={
                "action": "close",
                "classification": "benign_expected",
                "justification": "Validated scheduled vulnerability scanner run on dc02.",
            },
        )
        assert r_close.status_code == 200
        close_body = r_close.json()
        assert close_body["alert"]["status"] == "closed"
        assert close_body["alert"]["closed_at"] is not None
        assert close_body["triage_entry"]["classification"] == "benign_expected"

        # Closing an already closed alert -> 409 Conflict
        r_double_close = await client.post(
            f"/api/v1/alerts/{alert_id}/triage",
            json={
                "action": "close",
                "classification": "false_positive",
                "justification": "Duplicate close request should be rejected with conflict.",
            },
        )
        assert r_double_close.status_code == 409

        # Reopen alert -> status = reopened, queue_type = triage, closed_at = None
        r_reopen = await client.post(
            f"/api/v1/alerts/{alert_id}/triage",
            json={
                "action": "reopen",
                "justification": "New lateral movement evidence found; reopening to triage.",
            },
        )
        assert r_reopen.status_code == 200
        reopen_body = r_reopen.json()
        assert reopen_body["alert"]["status"] == "reopened"
        assert reopen_body["alert"]["queue_type"] == "triage"
        assert reopen_body["alert"]["closed_at"] is None
        assert reopen_body["triage_entry"]["previous_queue"] == "expected_baseline"
        assert reopen_body["triage_entry"]["new_queue"] == "triage"
        assert len(reopen_body["alert"]["triage_history"]) == 3

        # Explicit unknown analyst_id -> 404
        r_bad_analyst = await client.post(
            f"/api/v1/alerts/{alert_id}/triage",
            json={
                "action": "escalate",
                "analyst_id": str(uuid.uuid4()),
                "justification": "Escalating with nonexistent analyst UUID must fail.",
            },
        )
        assert r_bad_analyst.status_code == 404


async def test_alert_repository_status_active_filter_unit() -> None:
    """Verify status='active' translates to IN ('open', 'in_progress', 'reopened')."""
    captured_stmt: dict[str, Any] = {}

    class _FakeSession:
        async def scalar(self, stmt: Any) -> int:
            captured_stmt["count_sql"] = str(stmt.compile(compile_kwargs={"literal_binds": True}))
            return 0

        async def scalars(self, stmt: Any) -> Any:
            captured_stmt["select_sql"] = str(stmt.compile(compile_kwargs={"literal_binds": True}))

            class _Res:
                def all(self) -> list[Alert]:
                    return []

            return _Res()

    repo = AlertRepository(_FakeSession())  # type: ignore[arg-type]
    items, total = await repo.list_alerts(status="active")
    assert items == []
    assert total == 0
    assert "'open'" in captured_stmt["select_sql"]
    assert "'in_progress'" in captured_stmt["select_sql"]
    assert "'reopened'" in captured_stmt["select_sql"]
    assert "'closed'" not in captured_stmt["select_sql"]
