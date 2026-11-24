"""Alert normalizer (OCSF-lite), entity extractor, and deterministic fingerprint builder."""

import hashlib
import ipaddress
import json
import re
from collections.abc import Callable, Mapping
from datetime import UTC, datetime
from typing import Any

from app.models.enums import AlertSeverity, EntityType, SourceTool
from app.schemas.ocsf import (
    NormalizedAlertInput,
    NormalizedEntity,
    OcsfFindingInfo,
    OcsfNormalizedPayload,
    OcsfObservable,
)

SEVERITY_BASE_SCORES: dict[AlertSeverity, int] = {
    AlertSeverity.CRITICAL: 55,
    AlertSeverity.HIGH: 40,
    AlertSeverity.MEDIUM: 25,
    AlertSeverity.LOW: 10,
    AlertSeverity.INFO: 5,
}

DEFAULT_UNKNOWN_ASSET_SCORE = 8

CORRELATABLE_ENTITY_TYPES: frozenset[EntityType] = frozenset(
    {
        EntityType.IP,
        EntityType.HOSTNAME,
        EntityType.USER,
        EntityType.HASH_SHA256,
        EntityType.HASH_MD5,
    }
)

NON_CORRELATABLE_VALUES: frozenset[str] = frozenset(
    {
        "127.0.0.1",
        "::1",
        str(ipaddress.IPv4Address(0)),
        "localhost",
        "system",
        "nt authority\\system",
        "local service",
        "network service",
    }
)

_UUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
_PID_RE = re.compile(r"(?i)\b(pid\s*[:=]\s*|\bpid\s+)\d+\b")
_EPHEMERAL_PORT_RE = re.compile(
    r"(?<=:)(?:102[5-9]|10[3-9]\d|1[1-9]\d{2}|[2-9]\d{3}|"
    r"[1-5]\d{4}|6[0-4]\d{3}|65[0-4]\d{2}|655[0-2]\d|6553[0-5])\b"
)
_WS_RE = re.compile(r"\s+")


def _as_mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _clean_text(value: Any, fallback: str = "") -> str:
    if value is None:
        return fallback
    text = _WS_RE.sub(" ", str(value)).strip()
    return text or fallback


def sanitize_volatile_tokens(text: str) -> str:
    """Replace volatile PIDs, UUIDs, and ephemeral ports for stable fingerprinting."""
    cleaned = _UUID_RE.sub("<UUID>", text.strip().lower())
    cleaned = _PID_RE.sub("pid=<PID>", cleaned)
    cleaned = _EPHEMERAL_PORT_RE.sub("<EPHEMERAL_PORT>", cleaned)
    return _WS_RE.sub(" ", cleaned).strip()


def compute_fingerprint_hash(
    *,
    source_tool: SourceTool,
    rule_id: str,
    category: str,
    title: str,
    process_name: str | None = None,
) -> str:
    """Compute a deterministic 64-char SHA-256 fingerprint over canonical fields."""
    canonical = {
        "source_tool": source_tool.value,
        "rule_id": sanitize_volatile_tokens(rule_id),
        "category": sanitize_volatile_tokens(category),
        "title": sanitize_volatile_tokens(title),
        "process": sanitize_volatile_tokens(process_name) if process_name else "",
    }
    serialized = json.dumps(canonical, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def _parse_timestamp(raw_value: Any) -> datetime:
    if isinstance(raw_value, (int, float)):
        seconds = raw_value / 1000.0 if raw_value > 1e11 else float(raw_value)
        return datetime.fromtimestamp(seconds, tz=UTC)
    if isinstance(raw_value, datetime):
        if raw_value.tzinfo is None:
            return raw_value.replace(tzinfo=UTC)
        return raw_value.astimezone(UTC)
    if isinstance(raw_value, str) and raw_value.strip():
        text = raw_value.strip()
        if text.endswith("Z"):
            text = f"{text[:-1]}+00:00"
        parsed = datetime.fromisoformat(text)
        return parsed.replace(tzinfo=UTC) if parsed.tzinfo is None else parsed.astimezone(UTC)
    raise ValueError("Missing or invalid event timestamp in raw payload.")


def _canonicalize_entity_value(entity_type: EntityType, raw_value: str) -> str | None:
    stripped = raw_value.strip()
    if not stripped:
        return None

    if entity_type == EntityType.IP:
        try:
            return str(ipaddress.ip_address(stripped))
        except ValueError:
            return None

    if entity_type in {
        EntityType.HOSTNAME,
        EntityType.USER,
        EntityType.HASH_SHA256,
        EntityType.HASH_MD5,
        EntityType.DOMAIN,
        EntityType.PROCESS,
    }:
        return stripped.lower()

    return stripped


def build_entity(
    entity_type: EntityType,
    raw_value: Any,
    role: str = "observed",
) -> NormalizedEntity | None:
    """Normalize an entity value and determine its correlation eligibility."""
    if raw_value is None:
        return None
    canonical = _canonicalize_entity_value(entity_type, str(raw_value))
    if not canonical:
        return None

    correlatable = (
        entity_type in CORRELATABLE_ENTITY_TYPES
        and canonical.lower() not in NON_CORRELATABLE_VALUES
    )
    return NormalizedEntity(
        entity_type=entity_type,
        entity_value=canonical[:512],
        role=role,
        is_correlatable=correlatable,
    )


def _deduplicate_entities(candidates: list[NormalizedEntity | None]) -> list[NormalizedEntity]:
    seen: set[tuple[EntityType, str, str]] = set()
    unique: list[NormalizedEntity] = []
    for item in candidates:
        if item is None:
            continue
        key = (item.entity_type, item.entity_value, item.role)
        if key not in seen:
            seen.add(key)
            unique.append(item)
    return unique


def _map_qradar_severity(raw_severity: Any) -> AlertSeverity:
    score = int(raw_severity) if isinstance(raw_severity, (int, float)) else 5
    if score >= 9:
        return AlertSeverity.CRITICAL
    if score >= 7:
        return AlertSeverity.HIGH
    if score >= 4:
        return AlertSeverity.MEDIUM
    if score >= 2:
        return AlertSeverity.LOW
    return AlertSeverity.INFO


def _map_wazuh_severity(raw_level: Any) -> AlertSeverity:
    level = int(raw_level) if isinstance(raw_level, (int, float)) else 5
    if level >= 12:
        return AlertSeverity.CRITICAL
    if level >= 8:
        return AlertSeverity.HIGH
    if level >= 5:
        return AlertSeverity.MEDIUM
    if level >= 3:
        return AlertSeverity.LOW
    return AlertSeverity.INFO


def _map_trend_severity(raw_severity: Any) -> AlertSeverity:
    text = _clean_text(raw_severity, "medium").lower()
    mapping = {
        "critical": AlertSeverity.CRITICAL,
        "high": AlertSeverity.HIGH,
        "medium": AlertSeverity.MEDIUM,
        "low": AlertSeverity.LOW,
        "info": AlertSeverity.INFO,
    }
    return mapping.get(text, AlertSeverity.MEDIUM)


class AlertNormalizer:
    """Normalize raw alerts from QRadar, Trend Vision One, and Wazuh into OCSF-lite."""

    def normalize(self, source_tool: SourceTool, raw: Mapping[str, Any]) -> NormalizedAlertInput:
        """Dispatch normalization based on source_tool."""
        handlers: dict[SourceTool, Callable[[Mapping[str, Any]], NormalizedAlertInput]] = {
            SourceTool.QRADAR: self.normalize_qradar,
            SourceTool.TREND_VISION_ONE: self.normalize_trend_vision_one,
            SourceTool.WAZUH: self.normalize_wazuh,
        }
        return handlers[source_tool](raw)

    def normalize_qradar(self, raw: Mapping[str, Any]) -> NormalizedAlertInput:
        """Normalize an IBM QRadar Offense payload."""
        raw_id = raw.get("id")
        if raw_id is None:
            raise ValueError("QRadar payload missing required 'id'.")
        external_id = f"QR-OFF-{raw_id}" if not str(raw_id).startswith("QR-") else str(raw_id)

        rules = raw.get("rules")
        rule_id = "qradar-unknown"
        if isinstance(rules, list) and rules and isinstance(rules[0], Mapping):
            rule_id = _clean_text(rules[0].get("id"), rule_id)
        elif raw.get("offense_type") is not None:
            rule_id = _clean_text(raw.get("offense_type"), rule_id)

        categories = raw.get("categories")
        category = (
            _clean_text(categories[0], "SIEM Offense")
            if isinstance(categories, list) and categories
            else "SIEM Offense"
        )
        title = _clean_text(raw.get("description"), f"QRadar Offense {external_id}")
        description = _clean_text(raw.get("full_description") or raw.get("description"), title)
        severity = _map_qradar_severity(raw.get("severity"))
        event_ts = _parse_timestamp(raw.get("start_time") or raw.get("last_updated_time"))

        candidates: list[NormalizedEntity | None] = [
            build_entity(EntityType.IP, raw.get("offense_source"), "source"),
            build_entity(EntityType.USER, raw.get("username"), "actor_user"),
            build_entity(EntityType.HOSTNAME, raw.get("destination_host"), "destination"),
        ]
        for ip_val in raw.get("source_ips", []) if isinstance(raw.get("source_ips"), list) else []:
            candidates.append(build_entity(EntityType.IP, ip_val, "source"))
        for host_val in (
            raw.get("target_hosts", []) if isinstance(raw.get("target_hosts"), list) else []
        ):
            candidates.append(build_entity(EntityType.HOSTNAME, host_val, "destination"))

        return self._finalize(
            source_tool=SourceTool.QRADAR,
            external_alert_id=external_id,
            rule_id=rule_id,
            title=title,
            description=description,
            category=category,
            severity=severity,
            event_timestamp=event_ts,
            mitre_tactics=[str(t) for t in raw.get("mitre_tactics", [])],
            mitre_techniques=[str(t) for t in raw.get("mitre_techniques", [])],
            entities=_deduplicate_entities(candidates),
            process_name=None,
            raw_payload=dict(raw),
        )

    def normalize_trend_vision_one(self, raw: Mapping[str, Any]) -> NormalizedAlertInput:
        """Normalize a Trend Vision One Workbench Alert payload."""
        external_id = _clean_text(raw.get("id"))
        if not external_id:
            raise ValueError("Trend Vision One payload missing required 'id'.")

        rule_id = _clean_text(raw.get("modelId") or raw.get("model"), "tv1-unknown")
        title = _clean_text(raw.get("model") or raw.get("description"), external_id)
        description = _clean_text(raw.get("description"), title)
        category = _clean_text(
            raw.get("indicatorType") or raw.get("alertProvider"),
            "XDR Workbench",
        )
        severity = _map_trend_severity(raw.get("severity"))
        event_ts = _parse_timestamp(raw.get("createdDateTime") or raw.get("updatedDateTime"))

        candidates: list[NormalizedEntity | None] = []
        process_name: str | None = None
        impact_scope = raw.get("impactScope")
        raw_entities = (
            impact_scope.get("entities", []) if isinstance(impact_scope, Mapping) else []
        )
        if isinstance(raw_entities, list):
            for entry in raw_entities:
                if not isinstance(entry, Mapping):
                    continue
                etype = str(entry.get("entityType", "")).lower()
                evalue = entry.get("entityValue")
                if isinstance(evalue, Mapping):
                    for key in ("name", "guid"):
                        if evalue.get(key):
                            candidates.append(
                                build_entity(EntityType.HOSTNAME, evalue.get(key), "target_host")
                            )
                    for ip_item in (
                        evalue.get("ips", []) if isinstance(evalue.get("ips"), list) else []
                    ):
                        candidates.append(build_entity(EntityType.IP, ip_item, "destination"))
                elif etype == "host":
                    candidates.append(build_entity(EntityType.HOSTNAME, evalue, "target_host"))
                elif etype == "account":
                    candidates.append(build_entity(EntityType.USER, evalue, "actor_user"))
                elif etype == "ip":
                    candidates.append(build_entity(EntityType.IP, evalue, "observed"))
                elif etype == "file":
                    candidates.append(build_entity(EntityType.HASH_SHA256, evalue, "file_hash"))
                elif etype == "process":
                    process_name = _clean_text(evalue)
                    candidates.append(build_entity(EntityType.PROCESS, evalue, "observed"))

        tactics: list[str] = []
        techniques: list[str] = []
        indicators = raw.get("indicators")
        if isinstance(indicators, list):
            for ind in indicators:
                if not isinstance(ind, Mapping):
                    continue
                if ind.get("type") == "sha256":
                    candidates.append(
                        build_entity(EntityType.HASH_SHA256, ind.get("value"), "file_hash")
                    )
                elif ind.get("type") == "process" and not process_name:
                    process_name = _clean_text(ind.get("value"))
                    candidates.append(
                        build_entity(EntityType.PROCESS, ind.get("value"), "observed")
                    )
                for mapping_id in (
                    ind.get("mitreMapping", [])
                    if isinstance(ind.get("mitreMapping"), list)
                    else []
                ):
                    techniques.append(str(mapping_id))

        raw_tactics = raw.get("mitreTactics")
        if isinstance(raw_tactics, list):
            for tactic in raw_tactics:
                tactics.append(str(tactic))

        return self._finalize(
            source_tool=SourceTool.TREND_VISION_ONE,
            external_alert_id=external_id,
            rule_id=rule_id,
            title=title,
            description=description,
            category=category,
            severity=severity,
            event_timestamp=event_ts,
            mitre_tactics=sorted(set(tactics)),
            mitre_techniques=sorted(set(techniques)),
            entities=_deduplicate_entities(candidates),
            process_name=process_name,
            raw_payload=dict(raw),
        )

    def normalize_wazuh(self, raw: Mapping[str, Any]) -> NormalizedAlertInput:
        """Normalize a Wazuh Alert / Indexer document."""
        raw_id = raw.get("id") or raw.get("_id")
        if raw_id is None:
            raise ValueError("Wazuh payload missing required 'id'.")
        external_id = str(raw_id) if str(raw_id).startswith("WZ-") else f"WZ-{raw_id}"

        rule = _as_mapping(raw.get("rule"))
        agent = _as_mapping(raw.get("agent"))
        data = _as_mapping(raw.get("data"))
        syscheck = _as_mapping(raw.get("syscheck"))
        mitre = _as_mapping(rule.get("mitre"))

        rule_id = _clean_text(rule.get("id"), "wazuh-unknown")
        title = _clean_text(rule.get("description"), f"Wazuh Rule {rule_id}")
        description = _clean_text(raw.get("full_log") or rule.get("description"), title)
        groups = rule.get("groups")
        category = (
            _clean_text(groups[0], "HIDS")
            if isinstance(groups, list) and groups
            else "HIDS"
        )
        severity = _map_wazuh_severity(rule.get("level"))
        event_ts = _parse_timestamp(raw.get("timestamp"))

        process_name = _clean_text(data.get("process_name") or data.get("image")) or None
        candidates: list[NormalizedEntity | None] = [
            build_entity(EntityType.HOSTNAME, agent.get("name"), "target_host"),
            build_entity(EntityType.IP, agent.get("ip"), "destination"),
            build_entity(EntityType.IP, data.get("srcip"), "source"),
            build_entity(EntityType.IP, data.get("dstip"), "destination"),
            build_entity(EntityType.USER, data.get("dstuser") or data.get("srcuser"), "actor_user"),
            build_entity(EntityType.HASH_SHA256, syscheck.get("sha256_after"), "file_hash"),
            build_entity(EntityType.HASH_MD5, syscheck.get("md5_after"), "file_hash"),
            build_entity(EntityType.PROCESS, process_name, "observed"),
        ]

        raw_tactics = mitre.get("tactic")
        tactics = [str(t) for t in raw_tactics] if isinstance(raw_tactics, list) else []
        raw_techniques = mitre.get("id")
        techniques = [str(t) for t in raw_techniques] if isinstance(raw_techniques, list) else []

        return self._finalize(
            source_tool=SourceTool.WAZUH,
            external_alert_id=external_id,
            rule_id=rule_id,
            title=title,
            description=description,
            category=category,
            severity=severity,
            event_timestamp=event_ts,
            mitre_tactics=tactics,
            mitre_techniques=techniques,
            entities=_deduplicate_entities(candidates),
            process_name=process_name,
            raw_payload=dict(raw),
        )

    def _finalize(
        self,
        *,
        source_tool: SourceTool,
        external_alert_id: str,
        rule_id: str,
        title: str,
        description: str,
        category: str,
        severity: AlertSeverity,
        event_timestamp: datetime,
        mitre_tactics: list[str],
        mitre_techniques: list[str],
        entities: list[NormalizedEntity],
        process_name: str | None,
        raw_payload: dict[str, Any],
    ) -> NormalizedAlertInput:
        base_score = SEVERITY_BASE_SCORES[severity]
        asset_score = DEFAULT_UNKNOWN_ASSET_SCORE
        risk_score = min(100, max(0, base_score + asset_score))

        fingerprint = compute_fingerprint_hash(
            source_tool=source_tool,
            rule_id=rule_id,
            category=category,
            title=title,
            process_name=process_name,
        )

        observables = [
            OcsfObservable(
                name=entity.role,
                type=entity.entity_type.value,
                value=entity.entity_value,
            )
            for entity in entities
        ]

        ocsf_payload = OcsfNormalizedPayload(
            finding_info=OcsfFindingInfo(
                uid=external_alert_id,
                title=title,
                types=[category],
            ),
            observables=observables,
            metadata={
                "product_name": source_tool.value,
                "rule_id": rule_id,
            },
        )

        return NormalizedAlertInput(
            source_tool=source_tool,
            external_alert_id=external_alert_id[:255],
            rule_id=rule_id[:128],
            fingerprint_hash=fingerprint,
            title=title[:500],
            description=description,
            category=category[:120],
            severity=severity,
            base_severity_score=base_score,
            asset_criticality_score=asset_score,
            risk_score=risk_score,
            mitre_tactics=mitre_tactics,
            mitre_techniques=mitre_techniques,
            entities=entities,
            normalized_ocsf=ocsf_payload,
            raw_payload=raw_payload,
            event_timestamp=event_timestamp,
        )
