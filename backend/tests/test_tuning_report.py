"""Unit and live PostgreSQL integration tests for source tuning report & CSV security."""

import csv
import io
import os
from collections.abc import AsyncIterator
from datetime import UTC, datetime

import pytest
from httpx import ASGITransport, AsyncClient
from pydantic import SecretStr
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine
from sqlalchemy.pool import NullPool

from app.core.config import Settings
from app.main import create_app
from app.models import QueueType, SourceTool, TriageAction, TriageClassification
from app.repositories import AlertRepository
from app.repositories.report_repo import NoisyRuleAggregationRow
from app.schemas.alert import TriageRequest
from app.services.normalizer import AlertNormalizer
from app.services.triage_service import TriageService
from app.services.tuning_report import (
    build_source_tuning_suggestion,
    sanitize_csv_cell,
)

_DATABASE_URL = os.getenv("DATABASE_URL", "").strip()


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        ("=CMD|' /C calc'!A0", "'=CMD|' /C calc'!A0"),
        ("+SUM(A1:A2)", "'+SUM(A1:A2)"),
        ("-10+2", "'-10+2"),
        ("@IMPORTXML(A1)", "'@IMPORTXML(A1)"),
        ("\t=1+1", "'\t=1+1"),
        ("\r=cmd", "'\r=cmd"),
        ("   =HYPERLINK(\"http://evil.local\")", "'   =HYPERLINK(\"http://evil.local\")"),
        ("Normal alert title", "Normal alert title"),
        (42, "42"),
        (None, ""),
    ],
)
def test_sanitize_csv_cell_neutralizes_formula_injection(
    raw: object,
    expected: str,
) -> None:
    assert sanitize_csv_cell(raw) == expected


def test_source_tuning_suggestions_differentiate_tools_and_warn_on_tp() -> None:
    base_kwargs = {
        "fingerprint_hash": "a" * 64,
        "sample_title": "Noisy scanner rule",
        "category": "Vulnerability Scan",
        "total_alerts": 10,
        "expected_baseline_count": 5,
        "closed_total": 5,
        "benign_or_fp_count": 5,
        "true_positive_count": 0,
        "spike_count": 0,
        "learned_rule_id": None,
        "learned_rule_status": None,
    }
    qr = build_source_tuning_suggestion(
        NoisyRuleAggregationRow(source_tool="qradar", rule_id="CRE-900", **base_kwargs)
    )
    tv = build_source_tuning_suggestion(
        NoisyRuleAggregationRow(
            source_tool="trend_vision_one",
            rule_id="MODEL-12",
            **base_kwargs,
        )
    )
    wz = build_source_tuning_suggestion(
        NoisyRuleAggregationRow(source_tool="wazuh", rule_id="99010", **base_kwargs)
    )
    assert "Building Block" in qr
    assert "Exception List" in tv
    assert "<if_sid>99010</if_sid>" in wz

    with_tp = build_source_tuning_suggestion(
        NoisyRuleAggregationRow(
            source_tool="wazuh",
            rule_id="99010",
            fingerprint_hash="a" * 64,
            sample_title="Noisy scanner rule",
            category="Vulnerability Scan",
            total_alerts=10,
            expected_baseline_count=4,
            closed_total=5,
            benign_or_fp_count=4,
            true_positive_count=2,
            spike_count=0,
            learned_rule_id=None,
            learned_rule_status=None,
        )
    )
    assert "ATENÇÃO: 2 verdadeiro(s) positivo(s)" in with_tp


async def test_tuning_report_endpoint_returns_503_and_422_validation() -> None:
    app = create_app(settings=Settings(_env_file=None, app_env="test", database_url=None))
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        r_503 = await client.get("/api/v1/reports/tuning")
        r_bad_days = await client.get("/api/v1/reports/tuning?days=0")
        r_bad_format = await client.get("/api/v1/reports/tuning?format=xml")
    assert r_503.status_code == 503
    assert r_bad_days.status_code == 422
    assert r_bad_format.status_code == 422


@pytest.fixture
async def clean_reports_db() -> AsyncIterator[None]:
    """Truncate operational tables around live PostgreSQL tuning report tests."""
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
    not _DATABASE_URL,
    reason="Requires live PostgreSQL DATABASE_URL with migrated schema.",
)
async def test_tuning_report_aggregates_and_exports_safe_csv_in_postgres(
    clean_reports_db: None,
) -> None:
    engine = create_async_engine(_DATABASE_URL, poolclass=NullPool)
    normalizer = AlertNormalizer()
    now_iso = datetime.now(tz=UTC).isoformat()

    try:
        async with AsyncSession(engine, expire_on_commit=False) as session:
            alert_repo = AlertRepository(session)
            triage = TriageService(session)

            # 1. Wazuh noisy alerts with CSV Formula Injection payload inside title/description
            wazuh_ids = []
            for idx in range(1, 4):
                norm = normalizer.normalize(
                    SourceTool.WAZUH,
                    {
                        "id": f"WZ-TUNE-{idx}",
                        "timestamp": now_iso,
                        "rule": {
                            "id": "99888",
                            "level": 6,
                            "description": "=CMD|' /C calc'!A0 Scheduled inventory script",
                            "groups": ["baseline_scan"],
                        },
                        "agent": {"name": "srv-web-01", "ip": "10.10.2.5"},
                    },
                )
                res = await alert_repo.ingest_alert(norm)
                wazuh_ids.append(res.alert_id)

            # 2. QRadar noisy alert marked expected_baseline
            qr_norm = normalizer.normalize(
                SourceTool.QRADAR,
                {
                    "id": 9001,
                    "start_time": now_iso,
                    "description": "@SUM(1+1) Authorized vulnerability scanner sweep",
                    "offense_source": "10.10.3.9",
                    "severity": 4,
                    "categories": ["Recon"],
                    "rules": [{"id": "CRE-404", "name": "Scanner sweep"}],
                },
            )
            qr_res = await alert_repo.ingest_alert(qr_norm)
            qr_alert = await alert_repo.get_by_id(qr_res.alert_id)
            assert qr_alert is not None
            qr_alert.queue_type = QueueType.EXPECTED_BASELINE.value
            await session.commit()

            for aid in wazuh_ids:
                await triage.triage_alert(
                    aid,
                    TriageRequest(
                        action=TriageAction.CLOSE,
                        classification=TriageClassification.FALSE_POSITIVE,
                        justification="Confirmed benign scheduled compliance agent.",
                    ),
                )

        settings = Settings(
            _env_file=None,
            app_env="test",
            database_url=SecretStr(_DATABASE_URL),
        )
        app = create_app(settings=settings)
        async with AsyncClient(
            transport=ASGITransport(app=app),
            base_url="http://test",
        ) as client:
            r_json = await client.get("/api/v1/reports/tuning?days=30&format=json")
            assert r_json.status_code == 200
            report = r_json.json()
            assert report["total_noisy_rules"] == 2
            assert report["total_noisy_alerts"] == 4
            assert report["total_estimated_minutes_saved"] == 24
            assert len(report["by_source"]) == 2
            assert report["items"][0]["source_tool"] == "wazuh"
            assert report["items"][0]["benign_or_fp_count"] == 3
            assert "<if_sid>99888</if_sid>" in report["items"][0]["tuning_suggestion"]

            r_csv = await client.get("/api/v1/reports/tuning?days=30&format=csv")
            assert r_csv.status_code == 200
            assert r_csv.headers["x-content-type-options"] == "nosniff"
            assert "hub-soar-tuning-report.csv" in r_csv.headers["content-disposition"]

            parsed_rows = list(csv.reader(io.StringIO(r_csv.text)))
            assert len(parsed_rows) == 3  # header + 2 rules
            wazuh_row = parsed_rows[1]
            qradar_row = parsed_rows[2]
            assert wazuh_row[3].startswith("'=CMD")
            assert qradar_row[3].startswith("'@SUM")
    finally:
        await engine.dispose()
