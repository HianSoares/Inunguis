"""Source tuning report service and CSV Formula Injection sanitizer."""

import csv
import io
from collections import defaultdict
from datetime import UTC, datetime

from sqlalchemy.ext.asyncio import AsyncSession

from app.models.enums import SourceTool
from app.repositories.report_repo import NoisyRuleAggregationRow, ReportRepository
from app.schemas.report import (
    SourceTuningSummary,
    TuningPriority,
    TuningRecommendationItem,
    TuningReportResponse,
)

DEFAULT_MINUTES_SAVED_PER_ALERT = 6
_FORMULA_TRIGGER_CHARS: frozenset[str] = frozenset({"=", "+", "-", "@", "\t", "\r"})


def sanitize_csv_cell(value: object) -> str:
    """Neutralize CSV Formula Injection (OWASP) by prefixing dangerous leading tokens."""
    text = "" if value is None else str(value)
    stripped = text.lstrip(" \t\r\n")
    if text[:1] in _FORMULA_TRIGGER_CHARS or stripped[:1] in _FORMULA_TRIGGER_CHARS:
        return f"'{text}"
    return text


def classify_tuning_priority(
    *,
    noisy_volume: int,
    noise_rate_percent: float,
    true_positive_count: int,
) -> TuningPriority:
    """Rank tuning priority based on benign/FP volume and TP absence."""
    if true_positive_count == 0 and noisy_volume >= 10 and noise_rate_percent >= 80.0:
        return "high"
    if noisy_volume >= 3 or noise_rate_percent >= 50.0:
        return "medium"
    return "low"


def build_source_tuning_suggestion(row: NoisyRuleAggregationRow) -> str:
    """Generate actionable origin tuning advice tailored to QRadar, Trend V1, or Wazuh."""
    tool = SourceTool(row.source_tool)
    if tool == SourceTool.QRADAR:
        base = (
            f"IBM QRadar — Revisar regra/CRE '{row.rule_id}' ({row.category}): "
            "adicionar exceção em Building Block / Reference Set para hosts ou processos "
            "validados, ou reduzir Magnitude/Credibility antes da geração de Offense."
        )
    elif tool == SourceTool.TREND_VISION_ONE:
        base = (
            f"Trend Vision One — Configurar Exception List na regra/modelo '{row.rule_id}' "
            f"({row.category}) restringindo signer/caminho aprovado ou reduzindo "
            "o nível de geração automática de Workbench Alert."
        )
    else:
        base = (
            f"Wazuh — Criar regra filha em local_rules.xml com <if_sid>{row.rule_id}</if_sid> "
            f"filtrando usuário/processo/host esperado da categoria '{row.category}' "
            "e ajustando level=\"0\" ou abaixo do threshold de alerta."
        )

    if row.true_positive_count > 0:
        return (
            f"[ATENÇÃO: {row.true_positive_count} verdadeiro(s) positivo(s) recente(s)] "
            f"{base} Aplicar filtro estrito por ativo/origem em vez de desabilitar a regra."
        )
    return base


class TuningReportService:
    """Aggregate noisy alert patterns into origin tuning recommendations and safe CSV."""

    def __init__(
        self,
        session: AsyncSession,
        *,
        minutes_per_alert: int = DEFAULT_MINUTES_SAVED_PER_ALERT,
    ) -> None:
        self._repo = ReportRepository(session)
        self._minutes_per_alert = minutes_per_alert

    async def generate_report(
        self,
        *,
        days: int = 30,
        source_tool: SourceTool | None = None,
        limit: int = 50,
    ) -> TuningReportResponse:
        """Compute origin tuning recommendations and estimated SOC time savings."""
        now = datetime.now(tz=UTC)
        rows = await self._repo.fetch_noisy_rule_aggregations(
            days=days,
            source_tool=source_tool,
            limit=limit,
            now=now,
        )

        items: list[TuningRecommendationItem] = []
        source_buckets: dict[SourceTool, list[TuningRecommendationItem]] = defaultdict(list)

        for row in rows:
            tool = SourceTool(row.source_tool)
            noisy_alerts = row.expected_baseline_count + row.benign_or_fp_count
            denominator = max(1, row.total_alerts)
            noise_rate = round(min(100.0, (noisy_alerts / denominator) * 100.0), 1)
            minutes_saved = noisy_alerts * self._minutes_per_alert
            hours_saved = round(minutes_saved / 60.0, 2)

            item = TuningRecommendationItem(
                source_tool=tool,
                rule_id=row.rule_id,
                fingerprint_hash=row.fingerprint_hash,
                title=row.sample_title,
                category=row.category,
                total_alerts=row.total_alerts,
                expected_baseline_count=row.expected_baseline_count,
                closed_total=row.closed_total,
                benign_or_fp_count=row.benign_or_fp_count,
                true_positive_count=row.true_positive_count,
                noise_rate_percent=noise_rate,
                estimated_minutes_saved=minutes_saved,
                estimated_hours_saved=hours_saved,
                priority=classify_tuning_priority(
                    noisy_volume=noisy_alerts,
                    noise_rate_percent=noise_rate,
                    true_positive_count=row.true_positive_count,
                ),
                learned_rule_id=row.learned_rule_id,
                learned_rule_status=row.learned_rule_status,
                spike_count=row.spike_count,
                tuning_suggestion=build_source_tuning_suggestion(row),
            )
            items.append(item)
            source_buckets[tool].append(item)

        by_source: list[SourceTuningSummary] = []
        for tool, bucket in source_buckets.items():
            total_alerts = sum(i.total_alerts for i in bucket)
            expected_count = sum(i.expected_baseline_count for i in bucket)
            benign_count = sum(i.benign_or_fp_count for i in bucket)
            noisy_sum = expected_count + benign_count
            rate = round(min(100.0, (noisy_sum / max(1, total_alerts)) * 100.0), 1)
            mins = sum(i.estimated_minutes_saved for i in bucket)
            by_source.append(
                SourceTuningSummary(
                    source_tool=tool,
                    noisy_rules_count=len(bucket),
                    total_alerts=total_alerts,
                    expected_baseline_count=expected_count,
                    benign_or_fp_count=benign_count,
                    noise_rate_percent=rate,
                    estimated_minutes_saved=mins,
                    estimated_hours_saved=round(mins / 60.0, 2),
                )
            )
        by_source.sort(
            key=lambda s: (s.expected_baseline_count + s.benign_or_fp_count, s.total_alerts),
            reverse=True,
        )

        total_noisy_alerts = sum(
            i.expected_baseline_count + i.benign_or_fp_count for i in items
        )
        total_minutes = sum(i.estimated_minutes_saved for i in items)

        return TuningReportResponse(
            generated_at=now,
            window_days=days,
            minutes_per_alert_estimate=self._minutes_per_alert,
            total_noisy_rules=len(items),
            total_noisy_alerts=total_noisy_alerts,
            total_estimated_minutes_saved=total_minutes,
            total_estimated_hours_saved=round(total_minutes / 60.0, 2),
            by_source=by_source,
            items=items,
        )

    @staticmethod
    def render_csv(report: TuningReportResponse) -> str:
        """Render tuning report as RFC-4180 CSV with Formula Injection neutralization."""
        buffer = io.StringIO()
        writer = csv.writer(buffer, lineterminator="\n")
        writer.writerow(
            [
                "source_tool",
                "rule_id",
                "fingerprint_hash",
                "title",
                "category",
                "priority",
                "total_alerts",
                "expected_baseline_count",
                "benign_or_fp_count",
                "true_positive_count",
                "noise_rate_percent",
                "estimated_minutes_saved",
                "estimated_hours_saved",
                "learned_rule_status",
                "spike_count",
                "tuning_suggestion",
            ]
        )
        for item in report.items:
            writer.writerow(
                [
                    sanitize_csv_cell(item.source_tool.value),
                    sanitize_csv_cell(item.rule_id),
                    sanitize_csv_cell(item.fingerprint_hash),
                    sanitize_csv_cell(item.title),
                    sanitize_csv_cell(item.category),
                    sanitize_csv_cell(item.priority),
                    sanitize_csv_cell(item.total_alerts),
                    sanitize_csv_cell(item.expected_baseline_count),
                    sanitize_csv_cell(item.benign_or_fp_count),
                    sanitize_csv_cell(item.true_positive_count),
                    sanitize_csv_cell(item.noise_rate_percent),
                    sanitize_csv_cell(item.estimated_minutes_saved),
                    sanitize_csv_cell(item.estimated_hours_saved),
                    sanitize_csv_cell(item.learned_rule_status or ""),
                    sanitize_csv_cell(item.spike_count),
                    sanitize_csv_cell(item.tuning_suggestion),
                ]
            )
        return buffer.getvalue()
