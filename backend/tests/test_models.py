"""Unit tests for SQLAlchemy ORM metadata, constraints, and indexes."""

from app.core.database import Base
from app.models import (
    EMBEDDING_DIMENSION,
    Alert,
    AlertEmbedding,
    AlertEntity,
    AuditLog,
    Entity,
    Incident,
    IncidentAlert,
    LearnedRule,
    TriageHistory,
    User,
    UserRole,
)


def test_all_core_tables_are_registered_in_metadata() -> None:
    expected_tables = {
        "users",
        "learned_rules",
        "alerts",
        "entities",
        "alert_entities",
        "incidents",
        "incident_alerts",
        "alert_embeddings",
        "triage_history",
        "audit_logs",
    }
    assert expected_tables.issubset(set(Base.metadata.tables.keys()))


def test_expected_indexes_exist_on_core_tables() -> None:
    alerts_indexes = {idx.name for idx in Base.metadata.tables["alerts"].indexes}
    assert {"idx_alerts_inbox", "idx_alerts_fingerprint", "idx_alerts_mitre_gin"} <= alerts_indexes

    rules_indexes = {idx.name for idx in Base.metadata.tables["learned_rules"].indexes}
    assert {"idx_learned_rules_fingerprint_status", "idx_learned_rules_expires_at"} <= rules_indexes

    embedding_indexes = {idx.name for idx in Base.metadata.tables["alert_embeddings"].indexes}
    assert "idx_alert_embeddings_hnsw" in embedding_indexes


def test_models_export_expected_symbols_and_dimensions() -> None:
    assert EMBEDDING_DIMENSION == 384
    assert User.__tablename__ == "users"
    assert LearnedRule.__tablename__ == "learned_rules"
    assert Alert.__tablename__ == "alerts"
    assert AlertEmbedding.__tablename__ == "alert_embeddings"
    assert Entity.__tablename__ == "entities"
    assert AlertEntity.__tablename__ == "alert_entities"
    assert Incident.__tablename__ == "incidents"
    assert IncidentAlert.__tablename__ == "incident_alerts"
    assert TriageHistory.__tablename__ == "triage_history"
    assert AuditLog.__tablename__ == "audit_logs"
    assert {r.value for r in UserRole} == {
        "soc_analyst_n1",
        "soc_analyst_n2",
        "detection_engineer",
        "admin",
    }
