"""Canonical enumerations aligned with HUB SOAR data schema."""

from enum import StrEnum


class UserRole(StrEnum):
    """Official RBAC roles."""

    SOC_ANALYST_N1 = "soc_analyst_n1"
    SOC_ANALYST_N2 = "soc_analyst_n2"
    DETECTION_ENGINEER = "detection_engineer"
    ADMIN = "admin"


class AuthProvider(StrEnum):
    """Supported authentication backends."""

    LOCAL = "local"
    LDAP = "ldap"
    OIDC = "oidc"


class SourceTool(StrEnum):
    """Integrated SIEM/EDR/XDR detection sources."""

    QRADAR = "qradar"
    TREND_VISION_ONE = "trend_vision_one"
    WAZUH = "wazuh"


class AlertSeverity(StrEnum):
    """Normalized alert severity levels."""

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class QueueType(StrEnum):
    """Operational alert routing queues."""

    TRIAGE = "triage"
    EXPECTED_BASELINE = "expected_baseline"


class AlertStatus(StrEnum):
    """Lifecycle statuses for alerts."""

    OPEN = "open"
    IN_PROGRESS = "in_progress"
    CLOSED = "closed"
    REOPENED = "reopened"


class IncidentStatus(StrEnum):
    """Lifecycle statuses for correlated incidents."""

    OPEN = "open"
    IN_PROGRESS = "in_progress"
    CLOSED = "closed"


class EntityType(StrEnum):
    """Extracted indicator and asset entity types."""

    IP = "ip"
    HOSTNAME = "hostname"
    USER = "user"
    HASH_SHA256 = "hash_sha256"
    HASH_MD5 = "hash_md5"
    DOMAIN = "domain"
    URL = "url"
    PROCESS = "process"


class CriticalityTier(StrEnum):
    """Asset criticality tiers for dynamic risk scoring."""

    TIER_0 = "tier_0"
    TIER_1 = "tier_1"
    TIER_2 = "tier_2"
    TIER_3 = "tier_3"
    UNKNOWN = "unknown"


class RuleClassification(StrEnum):
    """Allowed classifications for Layer 1 learned rules."""

    BENIGN_EXPECTED = "benign_expected"
    FALSE_POSITIVE = "false_positive"


class LearnedRuleStatus(StrEnum):
    """Governance lifecycle for learned rules."""

    PENDING_APPROVAL = "pending_approval"
    ACTIVE = "active"
    EXPIRED = "expired"
    REVOKED = "revoked"


class TriageAction(StrEnum):
    """Analyst actions recorded in triage history."""

    CLAIM = "claim"
    CLOSE = "close"
    REOPEN = "reopen"
    ESCALATE = "escalate"


class TriageClassification(StrEnum):
    """Analyst triage verdict classifications."""

    TRUE_POSITIVE = "true_positive"
    BENIGN_EXPECTED = "benign_expected"
    FALSE_POSITIVE = "false_positive"
    INCONCLUSIVE = "inconclusive"


class AuditActorType(StrEnum):
    """Origin actor category for audit trail entries."""

    USER = "user"
    SYSTEM = "system"
    WORKER = "worker"
