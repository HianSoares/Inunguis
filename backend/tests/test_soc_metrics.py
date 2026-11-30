"""Unit tests for SocMetricsService (MTTA, MTTR, FP rate, analyst ranking, noisy rules)."""

import uuid
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace

from httpx import ASGITransport, AsyncClient

from app.core.config import Settings
from app.main import create_app
from app.models.enums import (
    AlertSeverity,
    AlertStatus,
    SourceTool,
    TriageAction,
    TriageClassification,
)
from app.services.soc_metrics_service import compute_soc_metrics


def test_compute_soc_metrics_exact_mtta_mttr_fp_rate_and_noisy_rules() -> None:
    now = datetime(2026, 11, 30, 14, 0, 0, tzinfo=UTC)
    analyst_id = uuid.uuid4()
    reconciler_id = uuid.uuid4()

    a1 = SimpleNamespace(
        id=uuid.uuid4(),
        source_tool=SourceTool.QRADAR.value,
        rule_id="QR-1001",
        title="Brute Force Privileged Account",
        severity=AlertSeverity.CRITICAL.value,
        status=AlertStatus.CLOSED.value,
        ingested_at=now - timedelta(minutes=120),
        closed_at=now - timedelta(minutes=75),  # MTTR = 45m
    )
    a2 = SimpleNamespace(
        id=uuid.uuid4(),
        source_tool=SourceTool.TREND_VISION_ONE.value,
        rule_id="TV-9",
        title="Admin Script Execution",
        severity=AlertSeverity.HIGH.value,
        status=AlertStatus.CLOSED.value,
        ingested_at=now - timedelta(minutes=90),
        closed_at=now - timedelta(minutes=60),  # MTTR = 30m
    )
    a3 = SimpleNamespace(
        id=uuid.uuid4(),
        source_tool=SourceTool.WAZUH.value,
        rule_id="5501",
        title="SSH Login Authorized",
        severity=AlertSeverity.MEDIUM.value,
        status=AlertStatus.CLOSED.value,
        ingested_at=now - timedelta(minutes=50),
        closed_at=now - timedelta(minutes=50),  # MTTR = 0m
    )
    a4 = SimpleNamespace(
        id=uuid.uuid4(),
        source_tool=SourceTool.WAZUH.value,
        rule_id="5501",
        title="SSH Login Authorized",
        severity=AlertSeverity.MEDIUM.value,
        status=AlertStatus.OPEN.value,
        ingested_at=now - timedelta(minutes=20),
        closed_at=None,
    )

    history = [
        SimpleNamespace(
            alert_id=a1.id,
            analyst_id=analyst_id,
            action=TriageAction.CLAIM.value,
            classification=None,
            justification="Claimed by N2",
            created_at=a1.ingested_at + timedelta(minutes=15),  # MTTA 15m
        ),
        SimpleNamespace(
            alert_id=a1.id,
            analyst_id=analyst_id,
            action=TriageAction.CLOSE.value,
            classification=TriageClassification.TRUE_POSITIVE.value,
            justification="Confirmed malicious activity and mitigated.",
            created_at=a1.closed_at,
        ),
        SimpleNamespace(
            alert_id=a2.id,
            analyst_id=analyst_id,
            action=TriageAction.CLOSE.value,
            classification=TriageClassification.FALSE_POSITIVE.value,
            justification="Validated benign admin script.",
            created_at=a2.closed_at,  # MTTA 30m
        ),
        SimpleNamespace(
            alert_id=a3.id,
            analyst_id=reconciler_id,
            action=TriageAction.CLOSE.value,
            classification=None,
            justification="Fechado remotamente na origem (wazuh)",
            created_at=a3.closed_at,  # MTTA 0m
        ),
    ]
    users_by_id = {
        analyst_id: SimpleNamespace(username="analista.n2", display_name="Ana N2"),
        reconciler_id: SimpleNamespace(
            username="inunguis.reconciler",
            display_name="Inunguis Reconciler",
        ),
    }

    metrics = compute_soc_metrics(
        days=30,
        now=now,
        alerts=[a1, a2, a3, a4],
        history_rows=history,
        users_by_id=users_by_id,
    )

    assert metrics.total_alerts == 4
    assert metrics.open_alerts == 1
    assert metrics.closed_alerts == 3
    assert metrics.mtta_minutes == 15.0
    assert metrics.mttr_minutes == 25.0
    assert metrics.false_positive_rate_pct == 33.3
    assert metrics.auto_closed_count == 1

    by_source = {item.source_tool: item for item in metrics.by_source}
    assert by_source[SourceTool.WAZUH].total_alerts == 2
    assert by_source[SourceTool.WAZUH].open_alerts == 1
    assert by_source[SourceTool.TREND_VISION_ONE].false_positive_rate_pct == 100.0

    # Reconciler system user excluded from analyst productivity ranking
    assert len(metrics.by_analyst) == 1
    assert metrics.by_analyst[0].username == "analista.n2"
    assert metrics.by_analyst[0].claimed_count == 1
    assert metrics.by_analyst[0].closed_count == 2
    assert metrics.by_analyst[0].total_actions == 3

    assert len(metrics.top_noisy_rules) == 1
    assert metrics.top_noisy_rules[0].rule_id == "TV-9"
    assert metrics.top_noisy_rules[0].noisy_closures == 1


async def test_metrics_soc_endpoint_422_and_503() -> None:
    app = create_app(settings=Settings(_env_file=None, app_env="test", database_url=None))
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        bad_days = await client.get("/api/v1/metrics/soc?days=0")
        no_db = await client.get("/api/v1/metrics/soc?days=30")

    assert bad_days.status_code == 422
    assert no_db.status_code == 503
