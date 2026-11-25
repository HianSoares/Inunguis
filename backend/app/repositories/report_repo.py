"""Repository for aggregating noisy alert patterns across SIEM/EDR/XDR tools."""

import uuid
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

from sqlalchemy import String, case, cast, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import (
    Alert,
    LearnedRule,
    QueueType,
    SourceTool,
    TriageAction,
    TriageClassification,
    TriageHistory,
)


@dataclass(frozen=True, slots=True)
class NoisyRuleAggregationRow:
    """Aggregated alert noise and closure metrics grouped by tool and rule."""

    source_tool: str
    rule_id: str
    fingerprint_hash: str
    sample_title: str
    category: str
    total_alerts: int
    expected_baseline_count: int
    closed_total: int
    benign_or_fp_count: int
    true_positive_count: int
    spike_count: int
    learned_rule_id: uuid.UUID | None
    learned_rule_status: str | None


class ReportRepository:
    """Analytical queries for source-origin SIEM/EDR tuning reports."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def fetch_noisy_rule_aggregations(
        self,
        *,
        days: int = 30,
        source_tool: SourceTool | None = None,
        limit: int = 50,
        now: datetime | None = None,
    ) -> list[NoisyRuleAggregationRow]:
        """Aggregate recurring expected_baseline / benign / FP patterns by rule."""
        reference_now = (now or datetime.now(tz=UTC)).astimezone(UTC)
        cutoff = reference_now - timedelta(days=days)

        ranked_closes = (
            select(
                TriageHistory.alert_id.label("alert_id"),
                TriageHistory.classification.label("classification"),
                func.row_number()
                .over(
                    partition_by=TriageHistory.alert_id,
                    order_by=TriageHistory.created_at.desc(),
                )
                .label("rn"),
            )
            .where(
                TriageHistory.action == TriageAction.CLOSE.value,
                TriageHistory.classification.is_not(None),
            )
            .subquery("ranked_closes")
        )
        latest_close = (
            select(
                ranked_closes.c.alert_id,
                ranked_closes.c.classification,
            )
            .where(ranked_closes.c.rn == 1)
            .subquery("latest_close")
        )

        conditions = [Alert.event_timestamp >= cutoff]
        if source_tool is not None:
            conditions.append(Alert.source_tool == source_tool.value)

        total_alerts_expr = func.count(Alert.id)
        expected_baseline_expr = func.coalesce(
            func.sum(
                case(
                    (Alert.queue_type == QueueType.EXPECTED_BASELINE.value, 1),
                    else_=0,
                )
            ),
            0,
        )
        closed_total_expr = func.coalesce(
            func.sum(case((latest_close.c.classification.is_not(None), 1), else_=0)),
            0,
        )
        benign_fp_expr = func.coalesce(
            func.sum(
                case(
                    (
                        latest_close.c.classification.in_(
                            (
                                TriageClassification.BENIGN_EXPECTED.value,
                                TriageClassification.FALSE_POSITIVE.value,
                            )
                        ),
                        1,
                    ),
                    else_=0,
                )
            ),
            0,
        )
        tp_expr = func.coalesce(
            func.sum(
                case(
                    (
                        latest_close.c.classification
                        == TriageClassification.TRUE_POSITIVE.value,
                        1,
                    ),
                    else_=0,
                )
            ),
            0,
        )
        alert_spike_expr = func.coalesce(
            func.sum(case((Alert.spike_detected.is_(True), 1), else_=0)),
            0,
        )
        noisy_volume_expr = expected_baseline_expr + benign_fp_expr

        stmt = (
            select(
                Alert.source_tool,
                Alert.rule_id,
                Alert.fingerprint_hash,
                func.max(Alert.title).label("sample_title"),
                func.max(Alert.category).label("category"),
                total_alerts_expr.label("total_alerts"),
                expected_baseline_expr.label("expected_baseline_count"),
                closed_total_expr.label("closed_total"),
                benign_fp_expr.label("benign_or_fp_count"),
                tp_expr.label("true_positive_count"),
                func.greatest(
                    alert_spike_expr,
                    func.coalesce(func.max(LearnedRule.spike_count), 0),
                ).label("spike_count"),
                func.max(cast(LearnedRule.id, String)).label("learned_rule_id_str"),
                func.max(LearnedRule.status).label("learned_rule_status"),
            )
            .outerjoin(latest_close, latest_close.c.alert_id == Alert.id)
            .outerjoin(
                LearnedRule,
                LearnedRule.fingerprint_hash == Alert.fingerprint_hash,
            )
            .where(*conditions)
            .group_by(
                Alert.source_tool,
                Alert.rule_id,
                Alert.fingerprint_hash,
            )
            .having(noisy_volume_expr > 0)
            .order_by(
                noisy_volume_expr.desc(),
                total_alerts_expr.desc(),
                Alert.source_tool.asc(),
            )
            .limit(limit)
        )

        rows = (await self._session.execute(stmt)).all()
        results: list[NoisyRuleAggregationRow] = []
        for row in rows:
            rule_id_raw = row.learned_rule_id_str
            parsed_rule_id = uuid.UUID(str(rule_id_raw)) if rule_id_raw else None
            results.append(
                NoisyRuleAggregationRow(
                    source_tool=str(row.source_tool),
                    rule_id=str(row.rule_id),
                    fingerprint_hash=str(row.fingerprint_hash),
                    sample_title=str(row.sample_title),
                    category=str(row.category),
                    total_alerts=int(row.total_alerts),
                    expected_baseline_count=int(row.expected_baseline_count),
                    closed_total=int(row.closed_total),
                    benign_or_fp_count=int(row.benign_or_fp_count),
                    true_positive_count=int(row.true_positive_count),
                    spike_count=int(row.spike_count),
                    learned_rule_id=parsed_rule_id,
                    learned_rule_status=(
                        str(row.learned_rule_status)
                        if row.learned_rule_status is not None
                        else None
                    ),
                )
            )
        return results
