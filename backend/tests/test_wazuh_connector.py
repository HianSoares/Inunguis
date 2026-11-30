"""Unit tests for production Wazuh Indexer connector, search_after pagination, and OCSF."""

import json
from typing import Any

import httpx
import pytest
from pydantic import SecretStr

from app.connectors import PermanentConnectorError, WazuhConnector
from app.core.config import Settings
from app.models.enums import AlertSeverity, EntityType, SourceTool
from app.services.normalizer import AlertNormalizer


def _wazuh_settings(**overrides: Any) -> Settings:
    defaults: dict[str, Any] = {
        "_env_file": None,
        "app_env": "test",
        "ingestion_mock_mode": False,
        "wazuh_indexer_url": "https://wazuh-indexer.corp.local:9200",
        "wazuh_indexer_user": "inunguis_reader",
        "wazuh_indexer_password": SecretStr("wazuh-live-secret"),
        "wazuh_min_rule_level": 7,
        "wazuh_lookback_hours": 24,
    }
    defaults.update(overrides)
    return Settings(**defaults)


async def test_wazuh_connector_opensearch_search_after_pagination() -> None:
    seen_bodies: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        assert request.method == "POST"
        assert request.url.path == "/wazuh-alerts-*/_search"
        assert request.headers.get("authorization", "").startswith("Basic ")
        body = json.loads(request.content.decode("utf-8"))
        seen_bodies.append(body)

        if "search_after" not in body:
            hits = [
                {
                    "_id": f"doc-{idx}",
                    "sort": [1732900000000 - idx, f"doc-{idx}"],
                    "_source": {
                        "id": f"WZ-{idx}",
                        "timestamp": "2026-11-30T10:00:00Z",
                        "rule": {
                            "id": "92213",
                            "level": 10,
                            "description": f"Wazuh event {idx}",
                            "groups": ["sysmon"],
                        },
                        "agent": {"name": "SRV-APP-01", "ip": "10.20.0.15"},
                    },
                }
                for idx in range(200)
            ]
            return httpx.Response(200, json={"hits": {"hits": hits}})

        return httpx.Response(
            200,
            json={
                "hits": {
                    "hits": [
                        {
                            "_id": "doc-200",
                            "sort": [1732899999000, "doc-200"],
                            "_source": {
                                "id": "WZ-200",
                                "timestamp": "2026-11-30T09:59:00Z",
                                "rule": {
                                    "id": "92214",
                                    "level": 12,
                                    "description": "Wazuh critical event",
                                    "groups": ["attack"],
                                    "mitre": {"id": ["T1003.001"], "tactic": ["TA0006"]},
                                },
                                "agent": {"name": "DC01.corp.local", "ip": "10.10.0.5"},
                            },
                        }
                    ]
                }
            },
        )

    connector = WazuhConnector(
        _wazuh_settings(),
        transport=httpx.MockTransport(handler),
        retry_attempts=1,
    )
    alerts = await connector.fetch_normalized_alerts()

    assert len(seen_bodies) == 2
    assert seen_bodies[0]["query"]["bool"]["filter"][1] == {"range": {"rule.level": {"gte": 7}}}
    assert seen_bodies[1]["search_after"] == [1732900000000 - 199, "doc-199"]
    assert len(alerts) == 201
    assert alerts[-1].severity == AlertSeverity.CRITICAL
    assert alerts[-1].mitre_techniques == ["T1003.001"]


def test_wazuh_normalizer_win_target_user_and_severity_thresholds() -> None:
    normalizer = AlertNormalizer()
    base = {
        "id": "wz-win-1",
        "timestamp": "2026-11-30T12:00:00Z",
        "agent": {"name": "WKSTN-01", "ip": "10.30.1.25"},
        "data": {
            "srcip": "185.220.101.1",
            "win": {"eventdata": {"targetUserName": "svc_sql_prod"}},
        },
        "rule": {
            "id": "60122",
            "level": 7,
            "description": "Windows Logon Attempt",
            "groups": ["authentication_failed"],
            "mitre": {"id": "T1110", "tactic": "TA0006"},
        },
    }

    medium_alert = normalizer.normalize(SourceTool.WAZUH, base)
    assert medium_alert.severity == AlertSeverity.MEDIUM
    entities = {(e.entity_type, e.entity_value) for e in medium_alert.entities}
    assert (EntityType.HOSTNAME, "wkstn-01") in entities
    assert (EntityType.IP, "185.220.101.1") in entities
    assert (EntityType.USER, "svc_sql_prod") in entities
    assert medium_alert.mitre_techniques == ["T1110"]
    assert medium_alert.mitre_tactics == ["TA0006"]

    for level, expected in (
        (12, AlertSeverity.CRITICAL),
        (10, AlertSeverity.HIGH),
        (7, AlertSeverity.MEDIUM),
        (5, AlertSeverity.LOW),
    ):
        variant = {**base, "rule": {**base["rule"], "level": level}}
        assert normalizer.normalize(SourceTool.WAZUH, variant).severity == expected


async def test_wazuh_placeholder_skipped_and_http_error_handled() -> None:
    placeholder = WazuhConnector(
        _wazuh_settings(
            wazuh_indexer_url="https://wazuh-indexer.corp.example:9200",
            wazuh_indexer_password=SecretStr("CHANGE_ME_WAZUH_PASSWORD"),
        )
    )
    assert placeholder.is_configured() is False

    err_connector = WazuhConnector(
        _wazuh_settings(),
        transport=httpx.MockTransport(lambda _req: httpx.Response(401, json={"error": "denied"})),
        retry_attempts=1,
    )
    with pytest.raises(PermanentConnectorError) as exc_info:
        await err_connector.fetch_normalized_alerts()
    assert exc_info.value.status_code == 401
