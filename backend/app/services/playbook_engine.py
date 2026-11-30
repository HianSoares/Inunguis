"""Declarative YAML/JSON playbook loader, condition evaluator, and dry-run engine."""

import json
import uuid
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Literal

import structlog
import yaml
from pydantic import ValidationError
from redis.asyncio import Redis
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.models.alert import Alert
from app.models.enums import AlertSeverity, AuditActorType, QueueType, SourceTool
from app.models.playbook_run import PlaybookRun
from app.repositories.alert_repo import AlertRepository
from app.schemas.playbook import (
    PlaybookActionSpec,
    PlaybookCondition,
    PlaybookDefinition,
    PlaybookSimulationResponse,
    SimulatedAlertMatch,
)
from app.services.audit_service import AuditService
from app.services.containment_service import ContainmentService
from app.services.enrichment_service import AlertEnrichmentService
from app.services.notification_service import NotificationService
from app.services.threat_intel_service import is_public_ip

logger = structlog.get_logger(__name__)

_BACKEND_ROOT = Path(__file__).resolve().parents[2]


class PlaybookNotFoundError(LookupError):
    """Raised when simulating or inspecting an unknown playbook identifier."""


def resolve_playbooks_dir(raw_dir: str) -> Path:
    """Resolve relative playbook directory paths against the backend package root."""
    candidate = Path(raw_dir.strip())
    if candidate.is_absolute():
        return candidate
    return _BACKEND_ROOT / candidate


def load_playbooks(playbooks_dir: str | Path) -> list[PlaybookDefinition]:
    """Load and validate all YAML/JSON playbook files from the configured directory."""
    directory = (
        playbooks_dir
        if isinstance(playbooks_dir, Path)
        else resolve_playbooks_dir(playbooks_dir)
    )
    if not directory.is_dir():
        return []

    definitions: list[PlaybookDefinition] = []
    files = sorted(
        (
            path
            for path in directory.iterdir()
            if path.is_file() and path.suffix.lower() in {".yml", ".yaml", ".json"}
        ),
        key=lambda p: p.name.lower(),
    )
    for file_path in files:
        try:
            raw_text = file_path.read_text(encoding="utf-8")
            parsed: object = (
                json.loads(raw_text)
                if file_path.suffix.lower() == ".json"
                else yaml.safe_load(raw_text)
            )
            if not isinstance(parsed, dict):
                continue
            parsed_with_file = {**parsed, "source_file": file_path.name}
            definitions.append(PlaybookDefinition.model_validate(parsed_with_file))
        except (OSError, ValueError, yaml.YAMLError, ValidationError) as exc:
            logger.warning(
                "playbook_definition_load_failed",
                file=file_path.name,
                error_type=type(exc).__name__,
            )
    return definitions


def resolve_alert_field(alert: Any, field: str) -> Any:
    """Resolve top-level alert attributes or dotted enrichment context fields safely."""
    cleaned = field.strip()
    if cleaned.startswith("enrichment."):
        ctx = getattr(alert, "enrichment_context", None)
        if not isinstance(ctx, dict):
            ctx = {}
        subpath = cleaned[len("enrichment.") :]
        if subpath == "is_privileged":
            ad_ctx = ctx.get("ad_context")
            if isinstance(ad_ctx, dict):
                identities = ad_ctx.get("identities")
                if isinstance(identities, list):
                    return any(
                        isinstance(ident, dict) and bool(ident.get("is_privileged"))
                        for ident in identities
                    )
            return False
        if subpath == "malicious_ioc":
            ti_ctx = ctx.get("threat_intel")
            if isinstance(ti_ctx, dict):
                iocs = ti_ctx.get("iocs")
                if isinstance(iocs, list):
                    return any(
                        isinstance(ioc, dict) and ioc.get("verdict") == "malicious"
                        for ioc in iocs
                    )
            return False

        cursor: Any = ctx
        for part in subpath.split("."):
            if isinstance(cursor, dict) and part in cursor:
                cursor = cursor[part]
            else:
                return None
        return cursor

    return getattr(alert, cleaned, None)


def evaluate_condition(actual: Any, operator: str, expected: Any) -> bool:
    """Evaluate one declarative condition operator safely against actual alert value."""
    if operator == "eq":
        if actual is None:
            return expected is None
        if isinstance(actual, bool) or isinstance(expected, bool):
            return bool(actual) is bool(expected)
        if isinstance(actual, (int, float)) and isinstance(expected, (int, float)):
            return float(actual) == float(expected)
        return str(actual).strip().lower() == str(expected).strip().lower()

    if operator == "neq":
        if actual is None:
            return expected is not None
        return not evaluate_condition(actual, "eq", expected)

    if operator in {"gte", "lte"}:
        if actual is None or isinstance(actual, bool):
            return False
        try:
            actual_num = float(actual)
            expected_num = float(expected)
        except (TypeError, ValueError):
            return False
        return actual_num >= expected_num if operator == "gte" else actual_num <= expected_num

    if operator == "in":
        if actual is None or not isinstance(expected, (list, tuple, set)):
            return False
        return any(evaluate_condition(actual, "eq", candidate) for candidate in expected)

    if operator == "contains":
        if actual is None:
            return False
        if isinstance(actual, (list, tuple, set)):
            return any(evaluate_condition(item, "eq", expected) for item in actual)
        if expected is None:
            return False
        return str(expected).strip().lower() in str(actual).strip().lower()

    return False


def evaluate_conditions(alert: Any, conditions: Sequence[PlaybookCondition]) -> bool:
    """Evaluate all AND conditions for a playbook; require at least one condition."""
    if not conditions:
        return False
    return all(
        evaluate_condition(
            resolve_alert_field(alert, cond.field),
            cond.operator,
            cond.value,
        )
        for cond in conditions
    )


class PlaybookEngine:
    """Evaluate declarative playbooks with strict dry-run default and audit persistence."""

    def __init__(
        self,
        session: AsyncSession,
        settings: Settings,
        *,
        redis_client: Redis | None = None,
        playbooks: Sequence[PlaybookDefinition] | None = None,
    ) -> None:
        self._session = session
        self._settings = settings
        self._redis = redis_client
        self._alert_repo = AlertRepository(session)
        self._audit_service = AuditService(session)
        self._playbooks = (
            list(playbooks)
            if playbooks is not None
            else load_playbooks(settings.playbooks_dir)
        )

    def list_playbooks(self) -> list[PlaybookDefinition]:
        """Return currently loaded playbook definitions."""
        return list(self._playbooks)

    async def _execute_action(
        self,
        alert: Any,
        spec: PlaybookActionSpec,
        *,
        executed_by: str,
    ) -> dict[str, Any]:
        """Execute one non-dry-run playbook action safely and return summary entry."""
        if spec.type == "enrich_alert":
            outcome = await AlertEnrichmentService(
                self._session,
                self._settings,
                redis_client=self._redis,
            ).enrich_alert(alert.id, commit=False)
            return {
                "action": spec.type,
                "status": "success",
                "detail": (
                    f"Risk Score {outcome.risk_score_before} -> {outcome.risk_score_after}"
                ),
            }

        if spec.type == "notify_soc":
            if not self._settings.notifications_enabled:
                return {
                    "action": spec.type,
                    "status": "skipped",
                    "detail": "NOTIFICATIONS_ENABLED=false",
                }
            entities = await self._alert_repo.get_entities_for_alert(alert.id)
            labels = [f"{e.entity_type}:{e.entity_value}" for e, _ in entities]
            res = await NotificationService(
                self._settings,
                redis_client=self._redis,
            ).notify_alert(
                alert_id=str(alert.id),
                title=alert.title,
                severity=alert.severity,
                risk_score=int(alert.risk_score),
                source_tool=alert.source_tool,
                entities=labels,
            )
            return {
                "action": spec.type,
                "status": "skipped" if res.deduplicated else "success",
                "detail": "deduplicated" if res.deduplicated else "dispatched",
            }

        if spec.type == "add_tag":
            tag = str(spec.params.get("tag") or "playbook_tagged").strip()
            ctx = dict(getattr(alert, "enrichment_context", None) or {})
            tags = list(ctx.get("playbook_tags") or [])
            if tag and tag not in tags:
                tags.append(tag)
            ctx["playbook_tags"] = tags
            alert.enrichment_context = ctx
            await self._session.flush()
            return {"action": spec.type, "status": "success", "detail": f"tag={tag}"}

        if spec.type == "auto_triage_expected":
            alert.queue_type = QueueType.EXPECTED_BASELINE.value
            await self._session.flush()
            return {
                "action": spec.type,
                "status": "success",
                "detail": "queue_type=expected_baseline",
            }

        if spec.type == "block_ip_qradar":
            entities = await self._alert_repo.get_entities_for_alert(alert.id)
            target_ip = next(
                (
                    e.entity_value
                    for e, _ in entities
                    if e.entity_type == "ip" and is_public_ip(e.entity_value)
                ),
                None,
            )
            if target_ip is None:
                return {
                    "action": spec.type,
                    "status": "skipped",
                    "detail": "Nenhum IP público elegível encontrado no alerta.",
                }
            reason = str(spec.params.get("reason") or "Playbook automated IP block")
            actor_user = await self._alert_repo.get_or_create_bootstrap_analyst()
            containment_res = await ContainmentService(self._session, self._settings).block_ip(
                alert.id,
                ip=target_ip,
                reason=reason,
                actor_id=actor_user.id,
                actor_username=executed_by,
            )
            return {
                "action": spec.type,
                "status": containment_res.status,
                "detail": containment_res.detail,
            }

        if spec.type == "isolate_host_trend":
            entities = await self._alert_repo.get_entities_for_alert(alert.id)
            target_host = next(
                (e.entity_value for e, _ in entities if e.entity_type == "hostname"),
                None,
            )
            if target_host is None:
                return {
                    "action": spec.type,
                    "status": "skipped",
                    "detail": "Nenhum hostname elegível encontrado no alerta.",
                }
            reason = str(spec.params.get("reason") or "Playbook automated host isolation")
            actor_user = await self._alert_repo.get_or_create_bootstrap_analyst()
            containment_res = await ContainmentService(
                self._session, self._settings
            ).isolate_endpoint(
                alert.id,
                endpoint=target_host,
                reason=reason,
                actor_id=actor_user.id,
                actor_username=executed_by,
            )
            return {
                "action": spec.type,
                "status": containment_res.status,
                "detail": containment_res.detail,
            }

        return {"action": spec.type, "status": "skipped", "detail": "Unsupported action."}

    async def evaluate_alert(
        self,
        alert: Any,
        *,
        trigger: Literal["on_alert_created", "on_incident_created"] = "on_alert_created",
        dry_run: bool | None = None,
        executed_by: str = "system",
        actor_id: uuid.UUID | None = None,
        commit: bool = True,
    ) -> list[PlaybookRun]:
        """Evaluate enabled playbooks for one alert, respecting dry_run and audit logging."""
        effective_dry_run = (
            self._settings.playbooks_dry_run if dry_run is None else dry_run
        )
        runs: list[PlaybookRun] = []
        now = datetime.now(tz=UTC)

        for playbook in self._playbooks:
            if not playbook.enabled or playbook.trigger != trigger:
                continue
            if not evaluate_conditions(alert, playbook.conditions):
                continue

            actions_summary: list[dict[str, Any]] = []
            run_status: Literal["success", "failed", "simulated", "skipped"]

            if effective_dry_run:
                run_status = "simulated"
                for act in playbook.actions:
                    actions_summary.append(
                        {
                            "action": act.type,
                            "params": act.params,
                            "status": "simulated",
                            "detail": "Dry-run ativo: ação simulada sem efeitos externos.",
                        }
                    )
            else:
                had_failure = False
                for act in playbook.actions:
                    try:
                        summary = await self._execute_action(
                            alert,
                            act,
                            executed_by=executed_by,
                        )
                    except Exception as exc:
                        had_failure = True
                        summary = {
                            "action": act.type,
                            "status": "failed",
                            "detail": type(exc).__name__,
                        }
                    actions_summary.append(summary)
                run_status = "failed" if had_failure else "success"

            run = PlaybookRun(
                id=uuid.uuid4(),
                playbook_id=playbook.id,
                playbook_name=playbook.name,
                alert_id=alert.id,
                incident_id=None,
                dry_run=effective_dry_run,
                matched=True,
                status=run_status,
                actions_summary=actions_summary,
                executed_at=now,
                executed_by=executed_by,
            )
            self._session.add(run)
            await self._session.flush()
            await self._audit_service.record_event(
                actor_type=(
                    AuditActorType.USER if actor_id is not None else AuditActorType.SYSTEM
                ),
                actor_id=actor_id,
                action="playbook.executed",
                target_type="alert",
                target_id=str(alert.id),
                details={
                    "playbook_id": playbook.id,
                    "playbook_name": playbook.name,
                    "playbook_run_id": str(run.id),
                    "dry_run": effective_dry_run,
                    "status": run_status,
                    "actions_summary": actions_summary,
                    "executed_by": executed_by,
                },
                created_at=now,
            )
            runs.append(run)

        if commit and runs:
            await self._session.commit()
        return runs

    async def simulate_playbook(
        self,
        playbook_id: str,
        *,
        days: int = 7,
        executed_by: str = "admin",
        actor_id: uuid.UUID | None = None,
    ) -> PlaybookSimulationResponse:
        """Run a strict dry-run simulation of one playbook against alerts from the last N days."""
        playbook = next((pb for pb in self._playbooks if pb.id == playbook_id), None)
        if playbook is None:
            raise PlaybookNotFoundError(f"Playbook '{playbook_id}' not found.")

        now = datetime.now(tz=UTC)
        cutoff = now - timedelta(days=days)
        stmt = (
            select(Alert)
            .where(Alert.event_timestamp >= cutoff)
            .order_by(Alert.event_timestamp.desc())
            .limit(500)
        )
        alerts = list((await self._session.execute(stmt)).scalars().all())
        planned_actions: list[str] = [str(act.type) for act in playbook.actions]
        matched_alerts: list[SimulatedAlertMatch] = []

        for alert in alerts:
            if evaluate_conditions(alert, playbook.conditions):
                matched_alerts.append(
                    SimulatedAlertMatch(
                        alert_id=alert.id,
                        external_alert_id=alert.external_alert_id,
                        source_tool=SourceTool(alert.source_tool),
                        title=alert.title,
                        severity=AlertSeverity(alert.severity),
                        risk_score=int(alert.risk_score),
                        event_timestamp=alert.event_timestamp,
                        planned_actions=planned_actions,
                    )
                )

        run = PlaybookRun(
            id=uuid.uuid4(),
            playbook_id=playbook.id,
            playbook_name=playbook.name,
            alert_id=None,
            incident_id=None,
            dry_run=True,
            matched=len(matched_alerts) > 0,
            status="simulated",
            actions_summary=[
                {
                    "action": act.type,
                    "status": "simulated",
                    "matched_count": len(matched_alerts),
                    "scanned_alerts": len(alerts),
                    "days": days,
                }
                for act in playbook.actions
            ],
            executed_at=now,
            executed_by=executed_by,
        )
        self._session.add(run)
        await self._session.flush()
        await self._audit_service.record_event(
            actor_type=AuditActorType.USER if actor_id is not None else AuditActorType.SYSTEM,
            actor_id=actor_id,
            action="playbook.executed",
            target_type="playbook",
            target_id=playbook.id,
            details={
                "playbook_id": playbook.id,
                "dry_run": True,
                "mode": "retroactive_simulation",
                "days": days,
                "scanned_alerts": len(alerts),
                "matched_count": len(matched_alerts),
                "executed_by": executed_by,
            },
            created_at=now,
        )
        await self._session.commit()

        return PlaybookSimulationResponse(
            playbook_id=playbook.id,
            playbook_name=playbook.name,
            days=days,
            scanned_alerts=len(alerts),
            matched_count=len(matched_alerts),
            planned_actions=planned_actions,
            matched_alerts=matched_alerts[:50],
        )

    async def list_runs(
        self,
        *,
        playbook_id: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> tuple[list[PlaybookRun], int]:
        """List paginated PlaybookRun history entries ordered newest first."""
        filters = []
        if playbook_id:
            filters.append(PlaybookRun.playbook_id == playbook_id)

        count_stmt = select(func.count()).select_from(PlaybookRun).where(*filters)
        total = int((await self._session.execute(count_stmt)).scalar_one())

        rows_stmt = (
            select(PlaybookRun)
            .where(*filters)
            .order_by(PlaybookRun.executed_at.desc())
            .limit(limit)
            .offset(offset)
        )
        items = list((await self._session.execute(rows_stmt)).scalars().all())
        return items, total

    async def get_run_stats_by_playbook(
        self,
    ) -> dict[str, tuple[int, datetime | None, str | None]]:
        """Aggregate total runs and latest run status per playbook_id."""
        stmt = (
            select(
                PlaybookRun.playbook_id,
                func.count(PlaybookRun.id).label("total_runs"),
                func.max(PlaybookRun.executed_at).label("last_executed_at"),
            )
            .group_by(PlaybookRun.playbook_id)
        )
        rows = (await self._session.execute(stmt)).all()
        stats: dict[str, tuple[int, datetime | None, str | None]] = {}
        for row in rows:
            latest_stmt = (
                select(PlaybookRun.status)
                .where(PlaybookRun.playbook_id == row.playbook_id)
                .order_by(PlaybookRun.executed_at.desc())
                .limit(1)
            )
            latest_status = (await self._session.execute(latest_stmt)).scalar_one_or_none()
            stats[str(row.playbook_id)] = (
                int(row.total_runs),
                row.last_executed_at,
                str(latest_status) if latest_status is not None else None,
            )
        return stats
