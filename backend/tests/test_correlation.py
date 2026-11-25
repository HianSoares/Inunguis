"""Unit and PostgreSQL integration tests for cross-tool alert correlation."""

import asyncio
import os
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

from app.connectors.base import BaseConnector
from app.core.config import Settings
from app.models import Alert, AuditLog, Incident, IncidentAlert, SourceTool
from app.repositories import AlertRepository
from app.schemas.ocsf import NormalizedAlertInput
from app.services.audit_service import AuditService
from app.services.correlation import CorrelationService
from app.services.ingestion_service import IngestionService
from app.services.normalizer import AlertNormalizer
from app.services.risk_score import compute_correlation_bonus

_DATABASE_URL = os.getenv("DATABASE_URL", "").strip()


class _ToolStubConnector(BaseConnector):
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


def test_correlation_bonus_scaling_rules() -> None:
    assert compute_correlation_bonus(distinct_tools_count=1, distinct_mitre_tactics_count=3) == 5
    assert compute_correlation_bonus(distinct_tools_count=2, distinct_mitre_tactics_count=1) == 10
    assert compute_correlation_bonus(distinct_tools_count=2, distinct_mitre_tactics_count=2) == 15
    assert compute_correlation_bonus(distinct_tools_count=3, distinct_mitre_tactics_count=1) == 20
    assert compute_correlation_bonus(distinct_tools_count=3, distinct_mitre_tactics_count=2) == 25
    assert compute_correlation_bonus(distinct_tools_count=5, distinct_mitre_tactics_count=4) == 25


@pytest.fixture
async def clean_correlation_db() -> AsyncIterator[None]:
    """Reset PostgreSQL tables around cross-tool correlation tests."""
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
async def test_cross_tool_three_sources_correlate_and_apply_bonus_in_postgres(
    clean_correlation_db: None,
) -> None:
    engine = create_async_engine(_DATABASE_URL, poolclass=NullPool)
    settings = Settings(_env_file=None, app_env="test", ingestion_mock_mode=True)
    t0 = datetime(2026, 11, 25, 11, 0, 0, tzinfo=UTC)

    qradar_payload: dict[str, Any] = {
        "id": "QR-CORR-1",
        "description": "Suspicious Kerberos Brute Force",
        "severity": 8,
        "start_time": t0.isoformat(),
        "destination_host": "DC01.corp.local",
        "mitre_tactics": ["TA0006"],
    }
    trend_payload: dict[str, Any] = {
        "id": "TV1-CORR-1",
        "model": "Unauthorized Process Execution",
        "severity": "high",
        "createdDateTime": (t0 + timedelta(minutes=12)).isoformat(),
        "impactScope": {
            "entities": [{"entityType": "host", "entityValue": "dc01.corp.local"}]
        },
        "mitreTactics": ["TA0002"],
    }
    wazuh_payload: dict[str, Any] = {
        "id": "WZ-CORR-1",
        "timestamp": (t0 + timedelta(minutes=25)).isoformat(),
        "rule": {
            "id": "92213",
            "level": 12,
            "description": "LSASS memory dump attempt",
            "groups": ["sysmon"],
            "mitre": {"tactic": ["TA0006"], "id": ["T1003.001"]},
        },
        "agent": {"name": "DC01.CORP.LOCAL", "ip": "10.10.0.10"},
    }

    try:
        async with AsyncSession(engine, expire_on_commit=False) as session:
            connectors = [
                _ToolStubConnector(SourceTool.QRADAR, [qradar_payload], settings),
                _ToolStubConnector(SourceTool.TREND_VISION_ONE, [trend_payload], settings),
                _ToolStubConnector(SourceTool.WAZUH, [wazuh_payload], settings),
            ]
            ingestion = IngestionService(session=session, settings=settings, connectors=connectors)
            sync_res = await ingestion.sync()
            assert sync_res.total_created == 3

            incidents = list((await session.scalars(select(Incident))).all())
            assert len(incidents) == 1
            inc = incidents[0]
            assert inc.alert_count == 3
            assert inc.source_tools == ["qradar", "trend_vision_one", "wazuh"]
            assert inc.mitre_tactics == ["TA0002", "TA0006"]
            # Wazuh alert is critical (base=55) + unknown asset (8) + bonus (25) = 88
            assert inc.risk_score_max == 88

            alerts = list((await session.scalars(select(Alert))).all())
            assert len(alerts) == 3
            for alert in alerts:
                assert alert.correlation_bonus_score == 25
            # High (40) + Unknown (8) + 25 = 73 for QRadar and Trend
            qradar_alert = next(a for a in alerts if a.source_tool == "qradar")
            trend_alert = next(a for a in alerts if a.source_tool == "trend_vision_one")
            wazuh_alert = next(a for a in alerts if a.source_tool == "wazuh")
            assert qradar_alert.risk_score == 73
            assert trend_alert.risk_score == 73
            assert wazuh_alert.risk_score == 88

            chain = await AuditService(session).verify_chain()
            assert chain.is_valid is True
            created_audits = list(
                (
                    await session.scalars(
                        select(AuditLog).where(AuditLog.action == "incident.created")
                    )
                ).all()
            )
            assert len(created_audits) == 1
    finally:
        await engine.dispose()


@pytest.mark.skipif(
    not _DATABASE_URL,
    reason="Requires live PostgreSQL DATABASE_URL with migrated schema.",
)
async def test_non_correlatable_entities_and_out_of_window_do_not_correlate(
    clean_correlation_db: None,
) -> None:
    engine = create_async_engine(_DATABASE_URL, poolclass=NullPool)
    settings = Settings(_env_file=None, app_env="test", ingestion_mock_mode=True)
    t0 = datetime(2026, 11, 25, 11, 0, 0, tzinfo=UTC)

    # 1) Alerts sharing ONLY allowlisted loopback/system account (is_correlatable=False)
    q_allowlist: dict[str, Any] = {
        "id": "QR-IGN-1",
        "description": "Local service auth event",
        "severity": 4,
        "start_time": t0.isoformat(),
        "offense_source": "127.0.0.1",
        "username": "NT AUTHORITY\\SYSTEM",
    }
    w_allowlist: dict[str, Any] = {
        "id": "WZ-IGN-1",
        "timestamp": (t0 + timedelta(minutes=5)).isoformat(),
        "rule": {"id": "1002", "level": 5, "description": "Local audit ping", "groups": ["local"]},
        "data": {"srcip": "127.0.0.1", "dstuser": "NT AUTHORITY\\SYSTEM"},
    }

    # 2) Alerts sharing a correlatable hostname, but 90 minutes apart (> 60 min window)
    q_old: dict[str, Any] = {
        "id": "QR-OLD-1",
        "description": "Older SSH failure",
        "severity": 6,
        "start_time": (t0 - timedelta(minutes=90)).isoformat(),
        "destination_host": "srv-isolated.corp.local",
    }
    w_new: dict[str, Any] = {
        "id": "WZ-NEW-1",
        "timestamp": t0.isoformat(),
        "rule": {"id": "5503", "level": 6, "description": "Newer sudo failure", "groups": ["auth"]},
        "agent": {"name": "srv-isolated.corp.local", "ip": "10.77.0.5"},
    }

    try:
        async with AsyncSession(engine, expire_on_commit=False) as session:
            connectors = [
                _ToolStubConnector(SourceTool.QRADAR, [q_allowlist, q_old], settings),
                _ToolStubConnector(SourceTool.WAZUH, [w_allowlist, w_new], settings),
            ]
            ingestion = IngestionService(session=session, settings=settings, connectors=connectors)
            sync_res = await ingestion.sync()
            assert sync_res.total_created == 4

            incidents = list((await session.scalars(select(Incident))).all())
            assert incidents == []
    finally:
        await engine.dispose()


@pytest.mark.skipif(
    not _DATABASE_URL,
    reason="Requires live PostgreSQL DATABASE_URL with migrated schema.",
)
async def test_incident_merge_via_bridge_alert_and_concurrent_workers_in_postgres(
    clean_correlation_db: None,
) -> None:
    engine = create_async_engine(_DATABASE_URL, poolclass=NullPool)
    normalizer = AlertNormalizer()
    t0 = datetime(2026, 11, 25, 11, 0, 0, tzinfo=UTC)

    try:
        # Step A: Build two separate incidents (Inc-1 on host-A, Inc-2 on user-alice)
        async with AsyncSession(engine, expire_on_commit=False) as session:
            repo = AlertRepository(session)
            corr = CorrelationService(session, window_minutes=60)

            a1 = await repo.ingest_alert(
                normalizer.normalize(
                    SourceTool.QRADAR,
                    {
                        "id": "QR-M-1",
                        "description": "Recon on host-A",
                        "severity": 7,
                        "start_time": t0.isoformat(),
                        "destination_host": "host-a.corp.local",
                    },
                )
            )
            a2 = await repo.ingest_alert(
                normalizer.normalize(
                    SourceTool.WAZUH,
                    {
                        "id": "WZ-M-1",
                        "timestamp": (t0 + timedelta(minutes=3)).isoformat(),
                        "rule": {"id": "7001", "level": 8, "description": "Port scan host-A"},
                        "agent": {"name": "host-a.corp.local", "ip": "10.90.1.10"},
                    },
                )
            )
            await corr.correlate_alert(a2.alert_id)

            b1 = await repo.ingest_alert(
                normalizer.normalize(
                    SourceTool.QRADAR,
                    {
                        "id": "QR-M-2",
                        "description": "Anomalous login alice",
                        "severity": 7,
                        "start_time": (t0 + timedelta(minutes=5)).isoformat(),
                        "username": "alice",
                    },
                )
            )
            b2 = await repo.ingest_alert(
                normalizer.normalize(
                    SourceTool.WAZUH,
                    {
                        "id": "WZ-M-2",
                        "timestamp": (t0 + timedelta(minutes=7)).isoformat(),
                        "rule": {"id": "7002", "level": 8, "description": "Sudo spike alice"},
                        "agent": {"name": "jumphost.corp.local", "ip": "10.90.1.20"},
                        "data": {"dstuser": "alice"},
                    },
                )
            )
            await corr.correlate_alert(b2.alert_id)
            _ = (a1, b1)
            await session.commit()

            assert len(list((await session.scalars(select(Incident))).all())) == 2

            # Step B: Bridge alert from Trend Vision One carrying BOTH host-A and alice
            bridge = await repo.ingest_alert(
                normalizer.normalize(
                    SourceTool.TREND_VISION_ONE,
                    {
                        "id": "TV1-BRIDGE-1",
                        "model": "Credential Pivoting",
                        "severity": "critical",
                        "createdDateTime": (t0 + timedelta(minutes=10)).isoformat(),
                        "impactScope": {
                            "entities": [
                                {"entityType": "host", "entityValue": "host-a.corp.local"},
                                {"entityType": "account", "entityValue": "alice"},
                            ]
                        },
                        "mitreTactics": ["TA0006", "TA0008"],
                    },
                )
            )
            merge_res = await corr.correlate_alert(bridge.alert_id)
            await session.commit()

            assert merge_res.correlated is True
            assert len(merge_res.merged_incident_ids) == 1
            assert merge_res.linked_alert_count == 5
            assert merge_res.distinct_tools_count == 3
            assert merge_res.correlation_bonus_score == 25

            remaining_incidents = list((await session.scalars(select(Incident))).all())
            assert len(remaining_incidents) == 1
            assert remaining_incidents[0].id == merge_res.incident_id
            assert remaining_incidents[0].alert_count == 5

            merge_audits = list(
                (
                    await session.scalars(
                        select(AuditLog).where(AuditLog.action == "incident.merged")
                    )
                ).all()
            )
            assert len(merge_audits) == 1

        # Step C: Concurrent correlation across 3 workers sharing IP 10.88.0.10
        stmt = (
            "TRUNCATE TABLE audit_logs, triage_history, incident_alerts, incidents, "
            "alert_entities, alerts, learned_rules, entities, users RESTART IDENTITY CASCADE"
        )
        async with engine.begin() as conn:
            await conn.run_sync(lambda s: s.exec_driver_sql(stmt))

        settings = Settings(_env_file=None, app_env="test", ingestion_mock_mode=True)
        concurrent_connectors: list[BaseConnector] = [
            _ToolStubConnector(
                SourceTool.QRADAR,
                [
                    {
                        "id": "QR-CONC-1",
                        "description": "Concurrent QRadar",
                        "severity": 8,
                        "start_time": t0.isoformat(),
                        "offense_source": "10.88.0.10",
                    }
                ],
                settings,
            ),
            _ToolStubConnector(
                SourceTool.TREND_VISION_ONE,
                [
                    {
                        "id": "TV1-CONC-1",
                        "model": "Concurrent Trend",
                        "severity": "high",
                        "createdDateTime": t0.isoformat(),
                        "impactScope": {
                            "entities": [
                                {"entityType": "host", "entityValue": {"ips": ["10.88.0.10"]}}
                            ]
                        },
                    }
                ],
                settings,
            ),
            _ToolStubConnector(
                SourceTool.WAZUH,
                [
                    {
                        "id": "WZ-CONC-1",
                        "timestamp": t0.isoformat(),
                        "rule": {"id": "8801", "level": 10, "description": "Concurrent Wazuh"},
                        "agent": {"name": "conc-node", "ip": "10.88.0.10"},
                    }
                ],
                settings,
            ),
        ]

        async def run_worker(connector: BaseConnector) -> None:
            async with AsyncSession(engine, expire_on_commit=False) as session:
                service = IngestionService(
                    session=session,
                    settings=settings,
                    connectors=[connector],
                )
                sync_res = await service.sync()
                assert sync_res.sources[0].status == "ok", sync_res
                assert sync_res.total_created == 1, sync_res

        await asyncio.gather(*(run_worker(conn) for conn in concurrent_connectors))

        async with AsyncSession(engine, expire_on_commit=False) as session:
            conc_incidents = list((await session.scalars(select(Incident))).all())
            assert len(conc_incidents) == 1
            assert conc_incidents[0].alert_count == 3
            assert conc_incidents[0].source_tools == ["qradar", "trend_vision_one", "wazuh"]
            links = list((await session.scalars(select(IncidentAlert))).all())
            assert len(links) == 3
            assert (await AuditService(session).verify_chain()).is_valid is True
    finally:
        await engine.dispose()
