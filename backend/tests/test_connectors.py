"""Tests for QRadar, Trend Vision One, and Wazuh connectors, pagination, anti-SSRF, retry, CB."""

import httpx
import pytest
from pydantic import SecretStr

from app.connectors import (
    CircuitBreaker,
    CircuitBreakerOpenError,
    PermanentConnectorError,
    QRadarConnector,
    SSRFValidationError,
    TransientConnectorError,
    TrendVisionOneConnector,
    WazuhConnector,
    build_connectors,
    validate_connector_url,
)
from app.core.config import Settings
from app.models.enums import SourceTool


def _live_settings() -> Settings:
    return Settings(
        _env_file=None,
        ingestion_mock_mode=False,
        connector_http_timeout_seconds=5.0,
        qradar_base_url="https://qradar.corp.local",
        qradar_sec_token=SecretStr("qradar-test-token"),
        trend_v1_base_url="https://xdr.corp.local",
        trend_v1_api_token=SecretStr("trend-test-token"),
        wazuh_indexer_url="https://10.10.0.50:9200",
        wazuh_indexer_user="hub_soar_reader",
        wazuh_indexer_password=SecretStr("wazuh-test-pass"),
    )


async def test_mock_mode_loads_all_three_connectors() -> None:
    settings = Settings(_env_file=None, ingestion_mock_mode=True)
    connectors = build_connectors(settings)

    assert len(connectors) == 3
    all_alerts = []
    for connector in connectors:
        alerts = await connector.fetch_normalized_alerts()
        assert len(alerts) == 2
        all_alerts.extend(alerts)

    assert {a.source_tool for a in all_alerts} == {
        SourceTool.QRADAR,
        SourceTool.TREND_VISION_ONE,
        SourceTool.WAZUH,
    }


def test_connectors_is_configured_skips_placeholders_in_live_mode() -> None:
    placeholder_settings = Settings(
        _env_file=None,
        ingestion_mock_mode=False,
        qradar_base_url="https://qradar.corp.example",
        qradar_sec_token=SecretStr("CHANGE_ME_QRADAR_TOKEN"),
        trend_v1_base_url="https://api.xdr.trendmicro.com",
        trend_v1_api_token=SecretStr("CHANGE_ME_TREND_V1_TOKEN"),
        wazuh_indexer_url="https://wazuh-indexer.corp.example:9200",
        wazuh_indexer_user="hub_soar_reader",
        wazuh_indexer_password=SecretStr("CHANGE_ME_WAZUH_PASSWORD"),
    )
    assert QRadarConnector(placeholder_settings).is_configured() is False
    assert TrendVisionOneConnector(placeholder_settings).is_configured() is False
    assert WazuhConnector(placeholder_settings).is_configured() is False

    live = _live_settings()
    assert QRadarConnector(live).is_configured() is True
    assert TrendVisionOneConnector(live).is_configured() is True
    assert WazuhConnector(live).is_configured() is True


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "http://qradar.corp.local",
        "ftp://qradar.corp.local",
        "https://localhost/api",
        "https://sub.localhost/api",
        "https://127.0.0.1/api",
        "https://[::1]/api",
        "https://169.254.169.254/latest/meta-data",
        "https://metadata.google.internal/computeMetadata",
        "https://user:pass@qradar.corp.local",
    ],
)
def test_validate_connector_url_blocks_ssrf(bad_url: str) -> None:
    with pytest.raises(SSRFValidationError):
        validate_connector_url(bad_url)


def test_validate_connector_url_allows_on_premise_https() -> None:
    assert validate_connector_url("https://10.10.0.50:9200/") == "https://10.10.0.50:9200"
    assert validate_connector_url("https://qradar.corp.local") == "https://qradar.corp.local"


async def test_live_connectors_parse_mocked_http_responses() -> None:
    settings = _live_settings()

    qradar_transport = httpx.MockTransport(
        lambda req: httpx.Response(
            200,
            json=[
                {
                    "id": 9901,
                    "description": "Live QRadar Offense",
                    "severity": 9,
                    "start_time": "2026-11-24T15:00:00Z",
                    "offense_source": "10.20.30.1",
                }
            ],
        )
    )
    trend_transport = httpx.MockTransport(
        lambda req: httpx.Response(
            200,
            json={
                "items": [
                    {
                        "id": "WB-LIVE-1",
                        "model": "Ransomware Behavior",
                        "description": "Live WB alert",
                        "severity": "high",
                        "createdDateTime": "2026-11-24T15:01:00Z",
                    }
                ]
            },
        )
    )
    wazuh_transport = httpx.MockTransport(
        lambda req: httpx.Response(
            200,
            json={
                "hits": {
                    "hits": [
                        {
                            "_id": "wz-live-1",
                            "_source": {
                                "timestamp": "2026-11-24T15:02:00Z",
                                "rule": {"id": "1001", "level": 12, "description": "Live Wazuh"},
                                "agent": {"name": "srv01.corp.local", "ip": "10.10.0.15"},
                            },
                        }
                    ]
                }
            },
        )
    )

    qr = await QRadarConnector(settings, transport=qradar_transport).fetch_normalized_alerts()
    tv = await TrendVisionOneConnector(
        settings,
        transport=trend_transport,
    ).fetch_normalized_alerts()
    wz = await WazuhConnector(settings, transport=wazuh_transport).fetch_normalized_alerts()

    assert qr[0].external_alert_id == "QR-OFF-9901"
    assert tv[0].external_alert_id == "WB-LIVE-1"
    assert wz[0].external_alert_id == "WZ-wz-live-1"


async def test_qradar_paginates_all_open_offenses_via_range_header() -> None:
    settings = _live_settings()
    seen_ranges: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen_ranges.append(request.headers.get("Range", ""))
        assert request.url.params.get("filter") == "status=OPEN"
        if request.headers.get("Range") == "items=0-199":
            batch = [
                {
                    "id": i,
                    "description": f"Offense {i}",
                    "severity": 6,
                    "start_time": "2026-11-24T15:00:00Z",
                }
                for i in range(1, 201)
            ]
            return httpx.Response(200, json=batch)
        return httpx.Response(
            200,
            json=[
                {
                    "id": 201,
                    "description": "Offense 201",
                    "severity": 8,
                    "start_time": "2026-11-24T15:05:00Z",
                }
            ],
        )

    connector = QRadarConnector(settings, transport=httpx.MockTransport(handler))
    alerts = await connector.fetch_normalized_alerts()

    assert seen_ranges == ["items=0-199", "items=200-399"]
    assert len(alerts) == 201
    assert alerts[-1].external_alert_id == "QR-OFF-201"


async def test_trend_paginates_next_link_filters_closed_and_blocks_ssrf_host() -> None:
    settings = _live_settings()
    calls = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        assert "investigationStatus eq 'New'" in request.headers.get("TMV1-Filter", "")
        if calls == 1:
            return httpx.Response(
                200,
                json={
                    "items": [
                        {
                            "id": "WB-OPEN-1",
                            "model": "Open Alert",
                            "severity": "high",
                            "investigationStatus": "New",
                            "createdDateTime": "2026-11-24T15:00:00Z",
                        },
                        {
                            "id": "WB-CLOSED-1",
                            "model": "Closed Alert",
                            "severity": "low",
                            "investigationStatus": "Closed",
                            "createdDateTime": "2026-11-24T15:00:00Z",
                        },
                    ],
                    "nextLink": "https://xdr.corp.local/v3.0/workbench/alerts?skipToken=p2",
                },
            )
        return httpx.Response(
            200,
            json={
                "items": [
                    {
                        "id": "WB-OPEN-2",
                        "model": "Page 2 Alert",
                        "severity": "medium",
                        "investigationStatus": "In Progress",
                        "createdDateTime": "2026-11-24T15:05:00Z",
                    }
                ]
            },
        )

    alerts = await TrendVisionOneConnector(
        settings, transport=httpx.MockTransport(handler)
    ).fetch_normalized_alerts()
    assert calls == 2
    assert [a.external_alert_id for a in alerts] == ["WB-OPEN-1", "WB-OPEN-2"]

    ssrf_connector = TrendVisionOneConnector(
        settings,
        transport=httpx.MockTransport(
            lambda _req: httpx.Response(
                200,
                json={
                    "items": [],
                    "nextLink": "https://evil.attacker.local/steal-token",
                },
            )
        ),
        retry_attempts=1,
    )
    with pytest.raises(PermanentConnectorError, match="nextLink host mismatch"):
        await ssrf_connector.fetch_normalized_alerts()


async def test_connector_retries_transient_errors_and_succeeds() -> None:
    attempts = 0

    def handler(_request: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        if attempts < 3:
            return httpx.Response(429, json={"error": "rate_limited"})
        return httpx.Response(
            200,
            json=[
                {
                    "id": 77,
                    "description": "Recovered after 429",
                    "severity": 5,
                    "start_time": "2026-11-24T15:00:00Z",
                }
            ],
        )

    connector = QRadarConnector(
        _live_settings(),
        transport=httpx.MockTransport(handler),
        retry_attempts=3,
        retry_base_wait=0.0,
    )
    alerts = await connector.fetch_normalized_alerts()

    assert attempts == 3
    assert len(alerts) == 1
    assert alerts[0].external_alert_id == "QR-OFF-77"


async def test_connector_retries_timeout_and_opens_circuit_breaker() -> None:
    calls = 0

    def timeout_handler(_request: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        raise httpx.ReadTimeout("upstream timed out")

    now = 100.0
    cb = CircuitBreaker(failure_threshold=2, recovery_timeout_seconds=60.0, clock=lambda: now)
    connector = QRadarConnector(
        _live_settings(),
        circuit_breaker=cb,
        transport=httpx.MockTransport(timeout_handler),
        retry_attempts=2,
        retry_base_wait=0.0,
    )

    with pytest.raises(TransientConnectorError):
        await connector.fetch_normalized_alerts()
    assert calls == 2
    assert cb.state == "closed"

    with pytest.raises(TransientConnectorError):
        await connector.fetch_normalized_alerts()
    assert calls == 4
    assert cb.state == "open"

    with pytest.raises(CircuitBreakerOpenError):
        await connector.fetch_normalized_alerts()
    assert calls == 4

    now += 61.0
    assert cb.state == "half_open"


async def test_connector_blocks_redirects_and_401_without_retry() -> None:
    redirect_calls = 0

    def redirect_handler(_request: httpx.Request) -> httpx.Response:
        nonlocal redirect_calls
        redirect_calls += 1
        return httpx.Response(302, headers={"Location": "http://169.254.169.254/latest"})

    connector_redir = TrendVisionOneConnector(
        _live_settings(),
        transport=httpx.MockTransport(redirect_handler),
        retry_attempts=3,
        retry_base_wait=0.0,
    )
    with pytest.raises(PermanentConnectorError, match="Redirect blocked"):
        await connector_redir.fetch_normalized_alerts()
    assert redirect_calls == 1

    unauth_calls = 0

    def unauth_handler(_request: httpx.Request) -> httpx.Response:
        nonlocal unauth_calls
        unauth_calls += 1
        return httpx.Response(401, json={"error": "unauthorized"})

    connector_unauth = TrendVisionOneConnector(
        _live_settings(),
        transport=httpx.MockTransport(unauth_handler),
        retry_attempts=3,
        retry_base_wait=0.0,
    )
    with pytest.raises(PermanentConnectorError, match="401"):
        await connector_unauth.fetch_normalized_alerts()
    assert unauth_calls == 1
