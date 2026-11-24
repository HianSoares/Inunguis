"""Create core HUB SOAR tables, indexes, and append-only audit trigger.

Revision ID: 20261124_0002
Revises: 20261124_0001
Create Date: 2026-11-24 14:50:00+00:00
"""

from collections.abc import Sequence

import sqlalchemy as sa
from pgvector.sqlalchemy import Vector
from sqlalchemy.dialects import postgresql

from alembic import op

revision: str = "20261124_0002"
down_revision: str | None = "20261124_0001"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    """Create core tables, B-Tree/GIN/HNSW indexes, and audit_logs immutability trigger."""
    op.create_table(
        "users",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("username", sa.String(length=120), nullable=False),
        sa.Column("email", sa.String(length=255), nullable=False),
        sa.Column("display_name", sa.String(length=150), nullable=False),
        sa.Column("role", sa.String(length=32), nullable=False),
        sa.Column(
            "auth_provider",
            sa.String(length=32),
            server_default=sa.text("'local'"),
            nullable=False,
        ),
        sa.Column("external_subject", sa.String(length=255), nullable=True),
        sa.Column("password_hash", sa.String(length=255), nullable=True),
        sa.Column(
            "is_active",
            sa.Boolean(),
            server_default=sa.text("true"),
            nullable=False,
        ),
        sa.Column("last_login_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "role IN ('soc_analyst_n1', 'soc_analyst_n2', 'detection_engineer', 'admin')",
            name="ck_users_role_valid",
        ),
        sa.CheckConstraint(
            "auth_provider IN ('local', 'ldap', 'oidc')",
            name="ck_users_auth_provider_valid",
        ),
        sa.CheckConstraint(
            "(auth_provider <> 'local') OR (password_hash IS NOT NULL)",
            name="ck_users_local_password_required",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_users"),
        sa.UniqueConstraint("email", name="uq_users_email"),
        sa.UniqueConstraint("username", name="uq_users_username"),
    )

    op.create_table(
        "learned_rules",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("fingerprint_hash", sa.String(length=64), nullable=False),
        sa.Column("source_tool", sa.String(length=32), nullable=False),
        sa.Column("rule_name", sa.String(length=255), nullable=False),
        sa.Column("pattern_summary", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("default_classification", sa.String(length=32), nullable=False),
        sa.Column("justification_template", sa.Text(), nullable=False),
        sa.Column(
            "status",
            sa.String(length=32),
            server_default=sa.text("'pending_approval'"),
            nullable=False,
        ),
        sa.Column("ttl_days", sa.SmallInteger(), nullable=False),
        sa.Column("activated_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "baseline_count_per_hour",
            sa.Integer(),
            server_default=sa.text("5"),
            nullable=False,
        ),
        sa.Column(
            "spike_multiplier",
            sa.Numeric(precision=4, scale=2),
            server_default=sa.text("3.00"),
            nullable=False,
        ),
        sa.Column(
            "spike_min_absolute",
            sa.Integer(),
            server_default=sa.text("15"),
            nullable=False,
        ),
        sa.Column(
            "hit_count",
            sa.BigInteger(),
            server_default=sa.text("0"),
            nullable=False,
        ),
        sa.Column(
            "spike_count",
            sa.Integer(),
            server_default=sa.text("0"),
            nullable=False,
        ),
        sa.Column("created_by", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("approved_by", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "source_tool IN ('qradar', 'trend_vision_one', 'wazuh')",
            name="ck_learned_rules_source_tool_valid",
        ),
        sa.CheckConstraint(
            "default_classification IN ('benign_expected', 'false_positive')",
            name="ck_learned_rules_default_classification_valid",
        ),
        sa.CheckConstraint(
            "status IN ('pending_approval', 'active', 'expired', 'revoked')",
            name="ck_learned_rules_status_valid",
        ),
        sa.CheckConstraint("ttl_days IN (30, 60, 90)", name="ck_learned_rules_ttl_days_allowed"),
        sa.CheckConstraint("baseline_count_per_hour >= 1", name="ck_learned_rules_baseline_min"),
        sa.CheckConstraint(
            "spike_multiplier >= 1.50",
            name="ck_learned_rules_spike_multiplier_min",
        ),
        sa.CheckConstraint("spike_min_absolute >= 5", name="ck_learned_rules_spike_abs_min"),
        sa.ForeignKeyConstraint(
            ["approved_by"],
            ["users.id"],
            name="fk_learned_rules_approved_by_users",
        ),
        sa.ForeignKeyConstraint(
            ["created_by"],
            ["users.id"],
            name="fk_learned_rules_created_by_users",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_learned_rules"),
        sa.UniqueConstraint("fingerprint_hash", name="uq_learned_rules_fingerprint_hash"),
    )
    op.create_index(
        "idx_learned_rules_fingerprint_status",
        "learned_rules",
        ["fingerprint_hash", "status"],
    )
    op.create_index(
        "idx_learned_rules_expires_at",
        "learned_rules",
        ["expires_at"],
        postgresql_where=sa.text("status = 'active'"),
    )

    op.create_table(
        "alerts",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("source_tool", sa.String(length=32), nullable=False),
        sa.Column("external_alert_id", sa.String(length=255), nullable=False),
        sa.Column("rule_id", sa.String(length=128), nullable=False),
        sa.Column("fingerprint_hash", sa.String(length=64), nullable=False),
        sa.Column("title", sa.String(length=500), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("category", sa.String(length=120), nullable=False),
        sa.Column("severity", sa.String(length=16), nullable=False),
        sa.Column("base_severity_score", sa.SmallInteger(), nullable=False),
        sa.Column("asset_criticality_score", sa.SmallInteger(), nullable=False),
        sa.Column(
            "correlation_bonus_score",
            sa.SmallInteger(),
            server_default=sa.text("0"),
            nullable=False,
        ),
        sa.Column(
            "historical_factor_score",
            sa.SmallInteger(),
            server_default=sa.text("0"),
            nullable=False,
        ),
        sa.Column("risk_score", sa.SmallInteger(), nullable=False),
        sa.Column(
            "queue_type",
            sa.String(length=32),
            server_default=sa.text("'triage'"),
            nullable=False,
        ),
        sa.Column(
            "status",
            sa.String(length=32),
            server_default=sa.text("'open'"),
            nullable=False,
        ),
        sa.Column(
            "spike_detected",
            sa.Boolean(),
            server_default=sa.text("false"),
            nullable=False,
        ),
        sa.Column("matched_rule_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column(
            "mitre_tactics",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        sa.Column(
            "mitre_techniques",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        sa.Column("normalized_ocsf", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("raw_payload", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column("event_timestamp", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "ingested_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("closed_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "source_tool IN ('qradar', 'trend_vision_one', 'wazuh')",
            name="ck_alerts_source_tool_valid",
        ),
        sa.CheckConstraint(
            "severity IN ('critical', 'high', 'medium', 'low', 'info')",
            name="ck_alerts_severity_valid",
        ),
        sa.CheckConstraint("risk_score BETWEEN 0 AND 100", name="ck_alerts_risk_score_range"),
        sa.CheckConstraint(
            "queue_type IN ('triage', 'expected_baseline')",
            name="ck_alerts_queue_type_valid",
        ),
        sa.CheckConstraint(
            "status IN ('open', 'in_progress', 'closed', 'reopened')",
            name="ck_alerts_status_valid",
        ),
        sa.ForeignKeyConstraint(
            ["matched_rule_id"],
            ["learned_rules.id"],
            name="fk_alerts_matched_rule_id_learned_rules",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_alerts"),
        sa.UniqueConstraint(
            "source_tool",
            "external_alert_id",
            name="uq_alerts_source_external_id",
        ),
    )
    op.create_index(
        "idx_alerts_inbox",
        "alerts",
        ["queue_type", "status", sa.text("risk_score DESC"), sa.text("event_timestamp DESC")],
    )
    op.create_index(
        "idx_alerts_fingerprint",
        "alerts",
        ["fingerprint_hash", sa.text("event_timestamp DESC")],
    )
    op.create_index("idx_alerts_mitre_gin", "alerts", ["mitre_tactics"], postgresql_using="gin")

    op.create_table(
        "entities",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("entity_type", sa.String(length=32), nullable=False),
        sa.Column("entity_value", sa.String(length=512), nullable=False),
        sa.Column(
            "criticality_tier",
            sa.String(length=16),
            server_default=sa.text("'unknown'"),
            nullable=False,
        ),
        sa.Column(
            "is_correlatable",
            sa.Boolean(),
            server_default=sa.text("true"),
            nullable=False,
        ),
        sa.Column(
            "metadata",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "entity_type IN ('ip', 'hostname', 'user', 'hash_sha256', "
            "'hash_md5', 'domain', 'url', 'process')",
            name="ck_entities_entity_type_valid",
        ),
        sa.CheckConstraint(
            "criticality_tier IN ('tier_0', 'tier_1', 'tier_2', 'tier_3', 'unknown')",
            name="ck_entities_criticality_tier_valid",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_entities"),
        sa.UniqueConstraint("entity_type", "entity_value", name="uq_entities_type_value"),
    )

    op.create_table(
        "alert_entities",
        sa.Column("alert_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("entity_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column(
            "role",
            sa.String(length=32),
            server_default=sa.text("'observed'"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["alert_id"],
            ["alerts.id"],
            name="fk_alert_entities_alert_id_alerts",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["entity_id"],
            ["entities.id"],
            name="fk_alert_entities_entity_id_entities",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("alert_id", "entity_id", "role", name="pk_alert_entities"),
    )

    op.create_table(
        "incidents",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("title", sa.String(length=500), nullable=False),
        sa.Column(
            "status",
            sa.String(length=32),
            server_default=sa.text("'open'"),
            nullable=False,
        ),
        sa.Column("risk_score_max", sa.SmallInteger(), nullable=False),
        sa.Column(
            "source_tools",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        sa.Column(
            "mitre_tactics",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'[]'::jsonb"),
            nullable=False,
        ),
        sa.Column(
            "alert_count",
            sa.Integer(),
            server_default=sa.text("1"),
            nullable=False,
        ),
        sa.Column("first_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "status IN ('open', 'in_progress', 'closed')",
            name="ck_incidents_status_valid",
        ),
        sa.CheckConstraint(
            "risk_score_max BETWEEN 0 AND 100",
            name="ck_incidents_risk_score_max_range",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_incidents"),
    )

    op.create_table(
        "incident_alerts",
        sa.Column("incident_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("alert_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("correlation_reason", postgresql.JSONB(astext_type=sa.Text()), nullable=False),
        sa.Column(
            "linked_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["alert_id"],
            ["alerts.id"],
            name="fk_incident_alerts_alert_id_alerts",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["incident_id"],
            ["incidents.id"],
            name="fk_incident_alerts_incident_id_incidents",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("incident_id", "alert_id", name="pk_incident_alerts"),
        sa.UniqueConstraint("alert_id", name="uq_incident_alerts_alert_id"),
    )

    op.create_table(
        "alert_embeddings",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("alert_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("embedding", Vector(384), nullable=False),
        sa.Column("embedded_text", sa.Text(), nullable=False),
        sa.Column("model_name", sa.String(length=120), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["alert_id"],
            ["alerts.id"],
            name="fk_alert_embeddings_alert_id_alerts",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_alert_embeddings"),
        sa.UniqueConstraint("alert_id", name="uq_alert_embeddings_alert_id"),
    )
    op.create_index(
        "idx_alert_embeddings_hnsw",
        "alert_embeddings",
        ["embedding"],
        postgresql_using="hnsw",
        postgresql_with={"m": 16, "ef_construction": 64},
        postgresql_ops={"embedding": "vector_cosine_ops"},
    )

    op.create_table(
        "triage_history",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column("alert_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("incident_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("analyst_id", postgresql.UUID(as_uuid=True), nullable=False),
        sa.Column("action", sa.String(length=32), nullable=False),
        sa.Column("classification", sa.String(length=32), nullable=True),
        sa.Column("justification", sa.Text(), nullable=False),
        sa.Column("previous_queue", sa.String(length=32), nullable=False),
        sa.Column("new_queue", sa.String(length=32), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "action IN ('claim', 'close', 'reopen', 'escalate')",
            name="ck_triage_history_action_valid",
        ),
        sa.CheckConstraint(
            "(classification IS NULL) OR (classification IN "
            "('true_positive', 'benign_expected', 'false_positive', 'inconclusive'))",
            name="ck_triage_history_classification_valid",
        ),
        sa.ForeignKeyConstraint(
            ["alert_id"],
            ["alerts.id"],
            name="fk_triage_history_alert_id_alerts",
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["analyst_id"],
            ["users.id"],
            name="fk_triage_history_analyst_id_users",
        ),
        sa.ForeignKeyConstraint(
            ["incident_id"],
            ["incidents.id"],
            name="fk_triage_history_incident_id_incidents",
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name="pk_triage_history"),
    )

    op.create_table(
        "audit_logs",
        sa.Column(
            "id",
            postgresql.UUID(as_uuid=True),
            server_default=sa.text("gen_random_uuid()"),
            nullable=False,
        ),
        sa.Column(
            "sequence_num",
            sa.BigInteger(),
            sa.Identity(always=False, start=1, increment=1),
            nullable=False,
        ),
        sa.Column("actor_id", postgresql.UUID(as_uuid=True), nullable=True),
        sa.Column("actor_type", sa.String(length=32), nullable=False),
        sa.Column("action", sa.String(length=100), nullable=False),
        sa.Column("target_type", sa.String(length=64), nullable=False),
        sa.Column("target_id", sa.String(length=128), nullable=False),
        sa.Column("source_ip", postgresql.INET(), nullable=True),
        sa.Column("correlation_id", sa.String(length=64), nullable=True),
        sa.Column(
            "details",
            postgresql.JSONB(astext_type=sa.Text()),
            server_default=sa.text("'{}'::jsonb"),
            nullable=False,
        ),
        sa.Column("prev_hash", sa.String(length=64), nullable=False),
        sa.Column("entry_hash", sa.String(length=64), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "actor_type IN ('user', 'system', 'worker')",
            name="ck_audit_logs_actor_type_valid",
        ),
        sa.ForeignKeyConstraint(["actor_id"], ["users.id"], name="fk_audit_logs_actor_id_users"),
        sa.PrimaryKeyConstraint("id", name="pk_audit_logs"),
        sa.UniqueConstraint("entry_hash", name="uq_audit_logs_entry_hash"),
        sa.UniqueConstraint("sequence_num", name="uq_audit_logs_sequence_num"),
    )

    op.execute(
        """
        CREATE OR REPLACE FUNCTION prevent_audit_logs_mutation()
        RETURNS TRIGGER AS $$
        BEGIN
            RAISE EXCEPTION 'audit_logs is append-only';
        END;
        $$ LANGUAGE plpgsql;
        """
    )
    op.execute(
        """
        CREATE TRIGGER trg_audit_logs_append_only
        BEFORE UPDATE OR DELETE ON audit_logs
        FOR EACH ROW
        EXECUTE FUNCTION prevent_audit_logs_mutation();
        """
    )


def downgrade() -> None:
    """Drop audit trigger, core tables, and indexes in reverse dependency order."""
    op.execute("DROP TRIGGER IF EXISTS trg_audit_logs_append_only ON audit_logs")
    op.execute("DROP FUNCTION IF EXISTS prevent_audit_logs_mutation()")

    op.drop_table("audit_logs")
    op.drop_table("triage_history")
    op.drop_index("idx_alert_embeddings_hnsw", table_name="alert_embeddings")
    op.drop_table("alert_embeddings")
    op.drop_table("incident_alerts")
    op.drop_table("incidents")
    op.drop_table("alert_entities")
    op.drop_table("entities")
    op.drop_index("idx_alerts_mitre_gin", table_name="alerts")
    op.drop_index("idx_alerts_fingerprint", table_name="alerts")
    op.drop_index("idx_alerts_inbox", table_name="alerts")
    op.drop_table("alerts")
    op.drop_index("idx_learned_rules_expires_at", table_name="learned_rules")
    op.drop_index("idx_learned_rules_fingerprint_status", table_name="learned_rules")
    op.drop_table("learned_rules")
    op.drop_table("users")
