"""Unit and PostgreSQL integration tests for /api/v1/incidents endpoints."""

import os
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient
from pydantic import SecretStr
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

from app.connectors.base import BaseConnector
from app.core.config import Settings
from app.main import create_app
from app.models import Alert, AuditLog, Incident, SourceTool, TriageHistory
from app.schemas.ocsf import NormalizedAlertInput
from app.services.audit_service import AuditService
from app.services.ingestion_service import IngestionService

_DATABASE_URL = os.getenv("DATABASE_URL", "").strip()


class _IncidentStubConnector(BaseConnector):
    def __init__(
        self,
        source_tool: SourceTool,
        payloads: list[dict[str, Any]],
        settings: Settings,
    ) -> None:
        self.source_tool = source_tool
        super().__init__(settings)
        self._payloads = payloads

    def _get_base_url(self) -> str:
        return "https://connector.corp.example"

    async def _fetch_remote_items(self) -> list[dict[str, Any]]:
        return self._payloads

    async def fetch_normalized_alerts(self) -> list[NormalizedAlertInput]:
        return [self._normalizer.normalize(self.source_tool, p) for p in self._payloads]


async def test_incidents_endpoints_return_503_and_422_when_unconfigured_or_invalid() -> None:
    settings = Settings(_env_file=None, app_env="test", database_url=None)
    app = create_app(settings=settings)
    inc_id = uuid.uuid4()

    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        r_list = await client.get("/api/v1/incidents")
        r_detail = await client.get(f"/api/v1/incidents/{inc_id}")
        r_short = await client.post(
            f"/api/v1/incidents/{inc_id}/triage",
            json={"action": "claim", "justification": "too short"},
        )
        r_missing_class = await client.post(
            f"/api/v1/incidents/{inc_id}/triage",
            json={
                "action": "close",
                "justification": "Closing without selecting a classification must fail 422.",
            },
        )
        r_triage_503 = await client.post(
            f"/api/v1/incidents/{inc_id}/triage",
            json={
                "action": "claim",
                "justification": "Valid claim note when DB is missing should return 503.",
            },
        )

    assert r_list.status_code == 503
    assert r_detail.status_code == 503
    assert r_short.status_code == 422
    assert r_missing_class.status_code == 422
    assert r_triage_503.status_code == 503


@pytest.fixture
async def clean_incidents_api_db() -> AsyncIterator[None]:
    """Reset PostgreSQL tables before and after correlated incidents API tests."""
    engine = create_async_engine(_DATABASE_URL, poolclass=NullPool)
    stmt = (
        "TRUNCATE TABLE audit_logs, triage_history, incident_alerts, incidents, "
        "alert_entities, alerts, learned_rules, entities, users RESTART IDENTITY CASCADE"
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
    not _DATABASE_URL,
    reason="Requires live PostgreSQL DATABASE_URL with migrated schema.",
)
async def test_incidents_list_timeline_detail_and_triage_workflow_in_postgres(
    clean_incidents_api_db: None,
) -> None:
    engine = create_async_engine(_DATABASE_URL, poolclass=NullPool)
    settings = Settings(
        _env_file=None,
        app_env="test",
        database_url=SecretStr(_DATABASE_URL),
        ingestion_mock_mode=True,
    )
    t0 = datetime(2026, 11, 25, 11, 0, 0, tzinfo=UTC)

    qradar_payload: dict[str, Any] = {
        "id": "QR-INC-1",
        "description": "100% brute force burst on DC01",
        "severity": 8,
        "start_time": t0.isoformat(),
        "destination_host": "DC01.corp.local",
        "mitre_tactics": ["TA0006"],
    }
    trend_payload: dict[str, Any] = {
        "id": "TV1-INC-1",
        "model": "100% Suspicious LSASS Execution",
        "severity": "critical",
        "createdDateTime": (t0 + timedelta(minutes=8)).isoformat(),
        "impactScope": {
            "entities": [{"entityType": "host", "entityValue": "dc01.corp.local"}]
        },
        "mitreTactics": ["TA0002"],
    }
    wazuh_payload: dict[str, Any] = {
        "id": "WZ-INC-1",
        "timestamp": (t0 + timedelta(minutes=16)).isoformat(),
        "rule": {
            "id": "92213",
            "level": 10,
            "description": "Sysmon LSASS Access",
            "groups": ["sysmon"],
            "mitre": {"tactic": ["TA0006"], "id": ["T1003.001"]},
        },
        "agent": {"name": "dc01.corp.local", "ip": "10.10.0.10"},
    }

    try:
        async with AsyncSession(engine, expire_on_commit=False) as session:
            connectors = [
                _IncidentStubConnector(SourceTool.QRADAR, [qradar_payload], settings),
                _IncidentStubConnector(SourceTool.TREND_VISION_ONE, [trend_payload], settings),
                _IncidentStubConnector(SourceTool.WAZUH, [wazuh_payload], settings),
            ]
            await IngestionService(session=session, settings=settings, connectors=connectors).sync()
            incidents = list((await session.scalars(select(Incident))).all())
            assert len(incidents) == 1
            incident_id = incidents[0].id

        app = create_app(settings=settings)
        async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
            r_list = await client.get(
                "/api/v1/incidents",
                params={"source_tool": "trend_vision_one", "search": "100%"},
            )
            assert r_list.status_code == 200
            list_body = r_list.json()
            assert list_body["total"] == 1
            assert list_body["items"][0]["id"] == str(incident_id)
            assert list_body["items"][0]["alert_count"] == 3
            assert list_body["items"][0]["source_tools"] == [
                "qradar",
                "trend_vision_one",
                "wazuh",
            ]

            # Literal '%' must not match unrelated searches.
            r_no_match = await client.get("/api/v1/incidents", params={"search": "99%"})
            assert r_no_match.status_code == 200
            assert r_no_match.json()["total"] == 0

            # 404 for unknown incident
            r_404 = await client.get(f"/api/v1/incidents/{uuid.uuid4()}")
            assert r_404.status_code == 404

            # Detail with chronological timeline and shared entities
            r_detail = await client.get(f"/api/v1/incidents/{incident_id}")
            assert r_detail.status_code == 200
            detail = r_detail.json()
            assert [a["source_tool"] for a in detail["alerts"]] == [
                "qradar",
                "trend_vision_one",
                "wazuh",
            ]
            assert len(detail["shared_entities"]) == 1
            assert detail["shared_entities"][0]["entity_value"] == "dc01.corp.local"
            assert detail["shared_entities"][0]["alert_count"] == 3

            # Claim incident -> in_progress across incident & alerts
            r_claim = await client.post(
                f"/api/v1/incidents/{incident_id}/triage",
                json={
                    "action": "claim",
                    "justification": "N2 analyst claiming unified multi-tool incident.",
                },
            )
            assert r_claim.status_code == 200
            assert r_claim.json()["incident"]["status"] == "in_progress"
            assert r_claim.json()["affected_alerts_count"] == 3
            assert r_claim.json()["triage_entries_created"] == 3

            # Close incident -> closes incident and all 3 alerts
            r_close = await client.post(
                f"/api/v1/incidents/{incident_id}/triage",
                json={
                    "action": "close",
                    "classification": "true_positive",
                    "justification": "Host dc01 isolated and credential rotation completed.",
                },
            )
            assert r_close.status_code == 200
            closed_inc = r_close.json()["incident"]
            assert closed_inc["status"] == "closed"
            assert all(a["status"] == "closed" for a in closed_inc["alerts"])

            # Closing again -> 409 Conflict
            r_conflict = await client.post(
                f"/api/v1/incidents/{incident_id}/triage",
                json={
                    "action": "close",
                    "classification": "false_positive",
                    "justification": "Duplicate close attempt on closed incident must fail.",
                },
            )
            assert r_conflict.status_code == 409

            # Reopen incident -> moves alerts back to triage reopened
            r_reopen = await client.post(
                f"/api/v1/incidents/{incident_id}/triage",
                json={
                    "action": "reopen",
                    "justification": "Lateral movement trace observed after containment.",
                },
            )
            assert r_reopen.status_code == 200
            reopened_inc = r_reopen.json()["incident"]
            assert reopened_inc["status"] == "open"
            assert all(a["status"] == "reopened" for a in reopened_inc["alerts"])

        async with AsyncSession(engine, expire_on_commit=False) as session:
            alerts = list((await session.scalars(select(Alert))).all())
            assert all(a.queue_type == "triage" for a in alerts)
            history = list((await session.scalars(select(TriageHistory))).all())
            assert len(history) == 9
            audits = list(
                (
                    await session.scalars(
                        select(AuditLog).where(AuditLog.action.like("incident.triage.%"))
                    )
                ).all()
            )
            assert len(audits) == 3
            assert (await AuditService(session).verify_chain()).is_valid is True
    finally:
        await engine.dispose()
