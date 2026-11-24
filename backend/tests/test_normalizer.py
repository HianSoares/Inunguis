"""Unit tests for OCSF-lite normalizer, entity allowlist, and deterministic fingerprint."""

import pytest
from pydantic import ValidationError

from app.models.enums import AlertSeverity, EntityType, SourceTool
from app.schemas.ocsf import NormalizedAlertInput
from app.services.normalizer import (
    AlertNormalizer,
    build_entity,
    compute_fingerprint_hash,
)


def test_normalize_qradar_offense() -> None:
    normalizer = AlertNormalizer()
    raw = {
        "id": 48219,
        "description": "Multiple Failed Logins Followed by Kerberos Ticket",
        "severity": 8,
        "start_time": 1732457528000,
        "offense_source": "10.20.30.45",
        "destination_host": "DC01.CORP.LOCAL",
        "username": "SVC_Backup",
        "categories": ["Authentication / Brute Force"],
        "rules": [{"id": 100412}],
        "mitre_tactics": ["TA0006"],
        "mitre_techniques": ["T1110.001"],
    }

    normalized = normalizer.normalize(SourceTool.QRADAR, raw)

    assert normalized.external_alert_id == "QR-OFF-48219"
    assert normalized.severity == AlertSeverity.HIGH
    assert normalized.base_severity_score == 40
    assert normalized.risk_score == 48
    assert len(normalized.fingerprint_hash) == 64
    assert normalized.normalized_ocsf.class_uid == 2004
    entity_pairs = {(e.entity_type, e.entity_value) for e in normalized.entities}
    assert (EntityType.IP, "10.20.30.45") in entity_pairs
    assert (EntityType.HOSTNAME, "dc01.corp.local") in entity_pairs
    assert (EntityType.USER, "svc_backup") in entity_pairs


def test_normalize_trend_vision_one_workbench() -> None:
    normalizer = AlertNormalizer()
    raw = {
        "id": "WB-20261124-00914",
        "modelId": "TV1-MODEL-LSASS-DUMP-02",
        "model": "Suspicious LSASS Memory Access",
        "description": "rundll32.exe accessed lsass.exe",
        "severity": "critical",
        "createdDateTime": "2026-11-24T14:15:42Z",
        "indicatorType": "Credential Dumping",
        "impactScope": {
            "entities": [
                {
                    "entityType": "host",
                    "entityValue": {"name": "DC01.corp.local", "ips": ["10.10.0.10"]},
                },
                {"entityType": "account", "entityValue": "SVC_Backup"},
                {"entityType": "process", "entityValue": "Rundll32.exe"},
            ]
        },
        "indicators": [
            {"type": "sha256", "value": "A" * 64, "mitreMapping": ["T1003.001"]},
        ],
        "mitreTactics": ["TA0006"],
    }

    normalized = normalizer.normalize(SourceTool.TREND_VISION_ONE, raw)

    assert normalized.external_alert_id == "WB-20261124-00914"
    assert normalized.severity == AlertSeverity.CRITICAL
    assert normalized.base_severity_score == 55
    assert "T1003.001" in normalized.mitre_techniques
    entity_map = {(e.entity_type, e.entity_value): e for e in normalized.entities}
    assert entity_map[(EntityType.HOSTNAME, "dc01.corp.local")].is_correlatable is True
    assert entity_map[(EntityType.PROCESS, "rundll32.exe")].is_correlatable is False


def test_normalize_wazuh_alert() -> None:
    normalizer = AlertNormalizer()
    raw = {
        "id": "1732457801.99812",
        "timestamp": "2026-11-24T14:15:44+00:00",
        "rule": {
            "id": "92213",
            "level": 10,
            "description": "Sysmon Event 10: Process Accessed lsass.exe",
            "groups": ["sysmon_eid10"],
            "mitre": {"tactic": ["TA0006"], "id": ["T1003.001"]},
        },
        "agent": {"name": "DC01.CORP.LOCAL", "ip": "10.10.0.10"},
        "data": {"srcip": "127.0.0.1", "dstuser": "NT AUTHORITY\\SYSTEM"},
    }

    normalized = normalizer.normalize(SourceTool.WAZUH, raw)

    assert normalized.external_alert_id == "WZ-1732457801.99812"
    assert normalized.severity == AlertSeverity.HIGH
    assert normalized.rule_id == "92213"

    loopback = next(e for e in normalized.entities if e.entity_value == "127.0.0.1")
    system_user = next(e for e in normalized.entities if e.entity_value == "nt authority\\system")
    assert loopback.is_correlatable is False
    assert system_user.is_correlatable is False


def test_allowlist_and_invalid_ip_handling() -> None:
    assert build_entity(EntityType.IP, "999.999.1.1", "source") is None
    localhost = build_entity(EntityType.HOSTNAME, "LOCALHOST", "target_host")
    assert localhost is not None
    assert localhost.entity_value == "localhost"
    assert localhost.is_correlatable is False


def test_fingerprint_is_invariant_to_pids_uuids_and_ephemeral_ports() -> None:
    fp_a = compute_fingerprint_hash(
        source_tool=SourceTool.WAZUH,
        rule_id="92213",
        category="sysmon",
        title=(
            "Process pid=4120 connected from 10.0.0.5:54321 "
            "session 11111111-1111-1111-1111-111111111111"
        ),
        process_name="PowerShell.exe",
    )
    fp_b = compute_fingerprint_hash(
        source_tool=SourceTool.WAZUH,
        rule_id="92213",
        category="sysmon",
        title=(
            "Process pid=9876 connected from 10.0.0.5:61234 "
            "session 22222222-2222-2222-2222-222222222222"
        ),
        process_name="powershell.exe",
    )
    assert fp_a == fp_b


def test_ocsf_input_rejects_naive_datetime() -> None:
    with pytest.raises(ValidationError):
        NormalizedAlertInput.model_validate(
            {
                "source_tool": SourceTool.QRADAR,
                "external_alert_id": "QR-1",
                "rule_id": "1",
                "fingerprint_hash": "a" * 64,
                "title": "Test",
                "description": "Test",
                "category": "Cat",
                "severity": AlertSeverity.LOW,
                "base_severity_score": 10,
                "asset_criticality_score": 8,
                "risk_score": 18,
                "normalized_ocsf": {"finding_info": {"uid": "QR-1", "title": "Test"}},
                "raw_payload": {},
                "event_timestamp": "2026-11-24T12:00:00",
            }
        )
