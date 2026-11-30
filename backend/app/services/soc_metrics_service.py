"""SOC KPI analytics service computing MTTA, MTTR, source breakdowns, and noisy rules."""

import uuid
from collections import defaultdict
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.alert import Alert
from app.models.enums import (
    AlertSeverity,
    AlertStatus,
    SourceTool,
    TriageAction,
    TriageClassification,
)
from app.models.triage import TriageHistory
from app.models.user import User
from app.schemas.metrics import (
    AnalystProductivityItem,
    NoisyRuleMetricsItem,
    SeverityMetricsItem,
    SocMetricsResponse,
    SourceMetricsItem,
)

_RECONCILER_USERNAME = "inunguis.reconciler"
_TRIAGE_ACK_ACTIONS: frozenset[str] = frozenset(
    {
        TriageAction.CLAIM.value,
        TriageAction.CLOSE.value,
        TriageAction.ESCALATE.value,
    }
)
_NOISY_CLASSIFICATIONS: frozenset[str] = frozenset(
    {
        TriageClassification.FALSE_POSITIVE.value,
        TriageClassification.BENIGN_EXPECTED.value,
    }
)
_OPEN_STATUSES: frozenset[str] = frozenset(
    {
        AlertStatus.OPEN.value,
        AlertStatus.IN_PROGRESS.value,
        AlertStatus.REOPENED.value,
    }
)


def compute_soc_metrics(
    *,
    days: int,
    now: datetime,
    alerts: Sequence[Any],
    history_rows: Sequence[Any],
    users_by_id: Mapping[uuid.UUID, Any],
) -> SocMetricsResponse:
    """Aggregate MTTA, MTTR, FP rate, analyst productivity, and top noisy rules."""
    earliest_triage_by_alert: dict[uuid.UUID, datetime] = {}
    latest_close_by_alert: dict[uuid.UUID, Any] = {}

    for row in history_rows:
        aid = getattr(row, "alert_id", None)
        if aid is None:
            continue
        action = str(getattr(row, "action", ""))
        created_at = getattr(row, "created_at", None)
        if created_at is None:
            continue

        if action in _TRIAGE_ACK_ACTIONS:
            prev = earliest_triage_by_alert.get(aid)
            if prev is None or created_at < prev:
                earliest_triage_by_alert[aid] = created_at

        if action == TriageAction.CLOSE.value:
            prev_close = latest_close_by_alert.get(aid)
            if prev_close is None or created_at >= prev_close.created_at:
                latest_close_by_alert[aid] = row

    mtta_samples: list[float] = []
    mttr_samples: list[float] = []
    open_alerts = 0
    closed_alerts = 0
    noisy_closed_total = 0
    auto_closed_count = 0

    src_stats: dict[str, dict[str, int]] = {
        tool.value: {"total": 0, "open": 0, "closed": 0, "fp": 0} for tool in SourceTool
    }
    sev_counts: dict[str, int] = {sev.value: 0 for sev in AlertSeverity}
    rule_stats: dict[tuple[str, str], dict[str, Any]] = {}

    for alert in alerts:
        aid = alert.id
        src = str(alert.source_tool)
        sev = str(alert.severity)
        status_val = str(alert.status)
        ingested_at = alert.ingested_at
        closed_at = getattr(alert, "closed_at", None)

        src_bucket = src_stats.setdefault(src, {"total": 0, "open": 0, "closed": 0, "fp": 0})
        src_bucket["total"] += 1
        sev_counts[sev] = sev_counts.get(sev, 0) + 1

        rule_key = (src, str(getattr(alert, "rule_id", None) or "unknown"))
        rule_entry = rule_stats.setdefault(
            rule_key,
            {
                "title": str(getattr(alert, "title", "")),
                "total": 0,
                "noisy": 0,
            },
        )
        rule_entry["total"] += 1

        ack_at = earliest_triage_by_alert.get(aid)
        if ack_at is not None and ingested_at is not None:
            delta_min = max(0.0, (ack_at - ingested_at).total_seconds() / 60.0)
            mtta_samples.append(delta_min)

        if status_val in _OPEN_STATUSES:
            open_alerts += 1
            src_bucket["open"] += 1

        if status_val == AlertStatus.CLOSED.value:
            closed_alerts += 1
            src_bucket["closed"] += 1
            if closed_at is not None and ingested_at is not None:
                mttr_min = max(0.0, (closed_at - ingested_at).total_seconds() / 60.0)
                mttr_samples.append(mttr_min)

            close_entry = latest_close_by_alert.get(aid)
            if close_entry is not None:
                classification = str(getattr(close_entry, "classification", "") or "")
                justification = str(getattr(close_entry, "justification", "") or "")
                close_analyst_id = getattr(close_entry, "analyst_id", None)
                close_user = (
                    users_by_id.get(close_analyst_id)
                    if isinstance(close_analyst_id, uuid.UUID)
                    else None
                )
                close_username = str(getattr(close_user, "username", "") or "")

                if classification in _NOISY_CLASSIFICATIONS:
                    noisy_closed_total += 1
                    src_bucket["fp"] += 1
                    rule_entry["noisy"] += 1

                if (
                    close_username == _RECONCILER_USERNAME
                    or "Fechado remotamente na origem" in justification
                ):
                    auto_closed_count += 1

    mtta_minutes = (
        round(sum(mtta_samples) / len(mtta_samples), 1) if mtta_samples else None
    )
    mttr_minutes = (
        round(sum(mttr_samples) / len(mttr_samples), 1) if mttr_samples else None
    )
    fp_rate_pct = (
        round((noisy_closed_total / closed_alerts) * 100.0, 1)
        if closed_alerts > 0
        else 0.0
    )

    by_source: list[SourceMetricsItem] = []
    for tool in SourceTool:
        bucket = src_stats[tool.value]
        closed_src = bucket["closed"]
        fp_src = bucket["fp"]
        by_source.append(
            SourceMetricsItem(
                source_tool=tool,
                total_alerts=bucket["total"],
                open_alerts=bucket["open"],
                closed_alerts=closed_src,
                false_positive_count=fp_src,
                false_positive_rate_pct=(
                    round((fp_src / closed_src) * 100.0, 1) if closed_src > 0 else 0.0
                ),
            )
        )

    by_severity = [
        SeverityMetricsItem(severity=sev, count=sev_counts.get(sev.value, 0))
        for sev in AlertSeverity
    ]

    analyst_counters: dict[uuid.UUID, dict[str, int]] = defaultdict(
        lambda: {"claimed": 0, "closed": 0, "total": 0}
    )
    for row in history_rows:
        analyst_id = getattr(row, "analyst_id", None)
        if analyst_id is None:
            continue
        user_obj = users_by_id.get(analyst_id)
        if user_obj is not None and str(getattr(user_obj, "username", "")) == _RECONCILER_USERNAME:
            continue
        counts = analyst_counters[analyst_id]
        counts["total"] += 1
        action = str(getattr(row, "action", ""))
        if action == TriageAction.CLAIM.value:
            counts["claimed"] += 1
        elif action == TriageAction.CLOSE.value:
            counts["closed"] += 1

    by_analyst: list[AnalystProductivityItem] = []
    for analyst_id, counts in analyst_counters.items():
        user_obj = users_by_id.get(analyst_id)
        username = str(getattr(user_obj, "username", str(analyst_id)))
        display_name = str(getattr(user_obj, "display_name", username))
        by_analyst.append(
            AnalystProductivityItem(
                analyst_id=analyst_id,
                username=username,
                display_name=display_name,
                claimed_count=counts["claimed"],
                closed_count=counts["closed"],
                total_actions=counts["total"],
            )
        )
    by_analyst.sort(key=lambda item: (-item.closed_count, -item.total_actions, item.username))

    noisy_rules: list[NoisyRuleMetricsItem] = []
    for (src_str, rule_id), entry in rule_stats.items():
        noisy_count = int(entry["noisy"])
        if noisy_count <= 0:
            continue
        total_for_rule = int(entry["total"])
        noisy_rules.append(
            NoisyRuleMetricsItem(
                source_tool=SourceTool(src_str),
                rule_id=rule_id,
                title=str(entry["title"]),
                total_alerts=total_for_rule,
                noisy_closures=noisy_count,
                false_positive_rate_pct=round((noisy_count / total_for_rule) * 100.0, 1),
            )
        )
    noisy_rules.sort(key=lambda item: (-item.noisy_closures, -item.total_alerts, item.rule_id))

    return SocMetricsResponse(
        days=days,
        generated_at=now,
        total_alerts=len(alerts),
        open_alerts=open_alerts,
        closed_alerts=closed_alerts,
        mtta_minutes=mtta_minutes,
        mttr_minutes=mttr_minutes,
        false_positive_rate_pct=fp_rate_pct,
        auto_closed_count=auto_closed_count,
        by_source=by_source,
        by_severity=by_severity,
        by_analyst=by_analyst[:20],
        top_noisy_rules=noisy_rules[:10],
    )


class SocMetricsService:
    """Query PostgreSQL alerts and triage history to compute SOC KPIs."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def get_soc_metrics(self, *, days: int = 30) -> SocMetricsResponse:
        """Compute MTTA, MTTR, source/severity splits, analyst ranking, and noisy rules."""
        now = datetime.now(tz=UTC)
        cutoff = now - timedelta(days=days)

        alerts_stmt = select(Alert).where(Alert.ingested_at >= cutoff)
        alerts = list((await self._session.execute(alerts_stmt)).scalars().all())
        alert_ids = [alert.id for alert in alerts]

        history_rows: list[TriageHistory] = []
        if alert_ids:
            hist_stmt = select(TriageHistory).where(TriageHistory.alert_id.in_(alert_ids))
            history_rows = list((await self._session.execute(hist_stmt)).scalars().all())

        analyst_ids = {row.analyst_id for row in history_rows if row.analyst_id is not None}
        users_by_id: dict[uuid.UUID, User] = {}
        if analyst_ids:
            users_stmt = select(User).where(User.id.in_(analyst_ids))
            for user in (await self._session.execute(users_stmt)).scalars().all():
                users_by_id[user.id] = user

        return compute_soc_metrics(
            days=days,
            now=now,
            alerts=alerts,
            history_rows=history_rows,
            users_by_id=users_by_id,
        )
