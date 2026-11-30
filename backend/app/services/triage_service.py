"""Domain service for prioritized triage inbox queries, transitions, and fail-safe write-back."""

import math
import uuid
from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Literal

from sqlalchemy.ext.asyncio import AsyncSession

from app.connectors import BaseConnector, WritebackResult, build_connectors
from app.core.config import Settings, get_settings
from app.core.lgpd import mask_pii_payload
from app.models.alert import Alert
from app.models.enums import (
    AlertSeverity,
    AlertStatus,
    AuditActorType,
    CriticalityTier,
    EntityType,
    QueueType,
    SourceTool,
    TriageAction,
    TriageClassification,
)
from app.models.learned_rule import LearnedRule
from app.repositories.alert_repo import AlertRepository
from app.repositories.learned_rule_repo import LearnedRuleRepository
from app.schemas.alert import (
    AlertDetailResponse,
    AlertEntitySummary,
    AlertListResponse,
    AlertSummaryResponse,
    ReopenAlertRequest,
    TriageHistoryItem,
    TriageRequest,
    TriageResponse,
    WritebackResultResponse,
)
from app.services.audit_service import AuditService
from app.services.learning_layer1 import Layer1LearningService
from app.services.learning_layer2 import Layer2LearningService
from app.services.risk_score import RiskScoreService


class AlertNotFoundError(LookupError):
    """Raised when the requested alert UUID does not exist."""


class AnalystNotFoundError(LookupError):
    """Raised when an explicitly supplied analyst_id does not exist."""


class InvalidTriageTransitionError(ValueError):
    """Raised when a requested triage action violates the alert state machine."""


class TriageService:
    """Orchestrate prioritized inbox reads, alert detail hydration, and triage actions."""

    def __init__(
        self,
        session: AsyncSession,
        *,
        settings: Settings | None = None,
        connectors: Sequence[BaseConnector] | None = None,
    ) -> None:
        self._session = session
        self._settings = settings
        self._connectors = list(connectors) if connectors is not None else None
        self._repo = AlertRepository(session)
        self._rule_repo = LearnedRuleRepository(session)
        self._risk_service = RiskScoreService()
        self._audit_service = AuditService(session)
        self._learning_layer1 = Layer1LearningService(
            session,
            risk_service=self._risk_service,
            audit_service=self._audit_service,
        )
        self._learning_layer2 = Layer2LearningService(
            session,
            risk_service=self._risk_service,
        )

    @staticmethod
    def _compute_ttl_remaining_days(
        expires_at: datetime | None,
        *,
        now: datetime,
    ) -> int | None:
        if expires_at is None:
            return None
        delta_seconds = (expires_at.astimezone(UTC) - now.astimezone(UTC)).total_seconds()
        if delta_seconds <= 0:
            return 0
        return math.ceil(delta_seconds / 86400)

    def _resolve_connector(
        self,
        source_tool: SourceTool,
        settings: Settings,
    ) -> BaseConnector | None:
        pool = (
            self._connectors
            if self._connectors is not None
            else build_connectors(settings)
        )
        for connector in pool:
            if connector.source_tool == source_tool:
                return connector
        return None

    async def _execute_writeback(
        self,
        *,
        alert: Alert,
        classification: TriageClassification | None,
        justification: str,
        analyst_id: uuid.UUID,
        analyst_username: str,
        source_ip: str | None,
        correlation_id: str | None,
    ) -> WritebackResultResponse:
        """Attempt remote source close safely AFTER local closure commit."""
        cfg = self._settings or get_settings()
        source_tool = SourceTool(alert.source_tool)

        if not cfg.writeback_enabled:
            outcome = WritebackResult(
                status="skipped",
                source_tool=source_tool,
                external_alert_id=alert.external_alert_id,
                detail="Write-back globalmente desabilitado (WRITEBACK_ENABLED=false).",
            )
        elif cfg.ingestion_mock_mode:
            outcome = WritebackResult(
                status="skipped",
                source_tool=source_tool,
                external_alert_id=alert.external_alert_id,
                detail="Write-back ignorado em modo mock offline.",
            )
        else:
            connector = self._resolve_connector(source_tool, cfg)
            if connector is None or not connector.supports_writeback:
                outcome = WritebackResult(
                    status="skipped",
                    source_tool=source_tool,
                    external_alert_id=alert.external_alert_id,
                    detail=f"Conector {source_tool.value} não suporta fechamento remoto.",
                )
            elif not connector.is_configured():
                outcome = WritebackResult(
                    status="skipped",
                    source_tool=source_tool,
                    external_alert_id=alert.external_alert_id,
                    detail=f"Credenciais live do conector {source_tool.value} não configuradas.",
                )
            else:
                resolution = (
                    classification.value
                    if classification is not None
                    else "inconclusive"
                )
                try:
                    outcome = await connector.close_remote_alert(
                        external_alert_id=alert.external_alert_id,
                        resolution=resolution,
                        reason=justification,
                        analyst=analyst_username,
                    )
                except Exception as exc:
                    outcome = WritebackResult(
                        status="failed",
                        source_tool=source_tool,
                        external_alert_id=alert.external_alert_id,
                        detail=f"Erro inesperado no write-back: {type(exc).__name__}",
                    )

        wb_now = datetime.now(tz=UTC)
        status_note = (
            f"[Write-back {outcome.status}"
            f"{f' HTTP {outcome.http_status}' if outcome.http_status is not None else ''}] "
            f"{outcome.detail}"
        ).strip()
        queue = QueueType(alert.queue_type)
        await self._repo.add_triage_history(
            alert_id=alert.id,
            analyst_id=analyst_id,
            action=TriageAction.CLOSE,
            classification=classification,
            justification=status_note,
            previous_queue=queue,
            new_queue=queue,
            created_at=wb_now,
        )
        await self._audit_service.record_event(
            actor_type=AuditActorType.USER,
            actor_id=analyst_id,
            action="alert.writeback.close",
            target_type="alert",
            target_id=str(alert.id),
            source_ip=source_ip,
            correlation_id=correlation_id,
            details={
                "source_tool": source_tool.value,
                "external_alert_id": alert.external_alert_id,
                "status": outcome.status,
                "http_status": outcome.http_status,
                "detail": outcome.detail,
            },
            created_at=wb_now,
        )
        await self._session.commit()

        return WritebackResultResponse(
            status=outcome.status,
            source_tool=outcome.source_tool,
            external_alert_id=outcome.external_alert_id,
            http_status=outcome.http_status,
            detail=outcome.detail,
        )

    async def list_alerts(
        self,
        *,
        queue_type: QueueType | None = None,
        severity: AlertSeverity | None = None,
        source_tool: SourceTool | None = None,
        status: AlertStatus | Literal["active"] | None = None,
        search: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> AlertListResponse:
        """Return paginated inbox items ordered by risk_score DESC, event_timestamp DESC."""
        alerts, total = await self._repo.list_alerts(
            queue_type=queue_type,
            severity=severity,
            source_tool=source_tool,
            status=status,
            search=search,
            limit=limit,
            offset=offset,
        )
        rule_ids = [a.matched_rule_id for a in alerts if a.matched_rule_id is not None]
        rules_by_id = await self._rule_repo.get_by_ids(rule_ids)
        now = datetime.now(tz=UTC)

        items: list[AlertSummaryResponse] = []
        for alert in alerts:
            rule = rules_by_id.get(alert.matched_rule_id) if alert.matched_rule_id else None
            items.append(
                AlertSummaryResponse(
                    id=alert.id,
                    source_tool=SourceTool(alert.source_tool),
                    external_alert_id=alert.external_alert_id,
                    rule_id=alert.rule_id,
                    title=alert.title,
                    category=alert.category,
                    severity=AlertSeverity(alert.severity),
                    risk_score=alert.risk_score,
                    queue_type=QueueType(alert.queue_type),
                    status=AlertStatus(alert.status),
                    spike_detected=alert.spike_detected,
                    matched_rule_id=alert.matched_rule_id,
                    matched_rule_name=rule.rule_name if rule is not None else None,
                    matched_rule_expires_at=rule.expires_at if rule is not None else None,
                    matched_rule_ttl_remaining_days=(
                        self._compute_ttl_remaining_days(rule.expires_at, now=now)
                        if rule is not None
                        else None
                    ),
                    mitre_tactics=list(alert.mitre_tactics),
                    mitre_techniques=list(alert.mitre_techniques),
                    event_timestamp=alert.event_timestamp,
                    ingested_at=alert.ingested_at,
                    closed_at=alert.closed_at,
                )
            )
        return AlertListResponse(items=items, total=total, limit=limit, offset=offset)

    async def get_alert_detail(self, alert_id: uuid.UUID) -> AlertDetailResponse:
        """Load full alert metadata alongside linked entities and triage history."""
        alert = await self._repo.get_by_id(alert_id)
        if alert is None:
            raise AlertNotFoundError(f"Alert {alert_id} not found.")
        return await self._build_detail_response(alert)

    async def triage_alert(
        self,
        alert_id: uuid.UUID,
        payload: TriageRequest,
        *,
        source_ip: str | None = None,
        correlation_id: str | None = None,
    ) -> TriageResponse:
        """Validate state transition, persist local triage first, then optional write-back."""
        alert = await self._repo.get_by_id(alert_id)
        if alert is None:
            raise AlertNotFoundError(f"Alert {alert_id} not found.")

        self._validate_transition(current_status=AlertStatus(alert.status), action=payload.action)

        if payload.analyst_id is not None:
            analyst = await self._repo.get_user_by_id(payload.analyst_id)
            if analyst is None:
                raise AnalystNotFoundError(f"Analyst {payload.analyst_id} not found.")
        else:
            analyst = await self._repo.get_or_create_bootstrap_analyst()

        previous_queue = QueueType(alert.queue_type)
        now = datetime.now(tz=UTC)
        new_queue = previous_queue

        if payload.action == TriageAction.CLAIM:
            alert.status = AlertStatus.IN_PROGRESS.value
        elif payload.action == TriageAction.ESCALATE:
            alert.status = AlertStatus.IN_PROGRESS.value
            alert.queue_type = QueueType.TRIAGE.value
            new_queue = QueueType.TRIAGE
        elif payload.action == TriageAction.CLOSE:
            alert.status = AlertStatus.CLOSED.value
            alert.closed_at = now
        elif payload.action == TriageAction.REOPEN:
            alert.status = AlertStatus.REOPENED.value
            alert.queue_type = QueueType.TRIAGE.value
            alert.closed_at = None
            new_queue = QueueType.TRIAGE

        entry = await self._repo.add_triage_history(
            alert_id=alert.id,
            analyst_id=analyst.id,
            action=payload.action,
            classification=payload.classification,
            justification=payload.justification,
            previous_queue=previous_queue,
            new_queue=new_queue,
            created_at=now,
        )
        await self._audit_service.record_event(
            actor_type=AuditActorType.USER,
            actor_id=analyst.id,
            action=f"alert.triage.{payload.action.value}",
            target_type="alert",
            target_id=str(alert.id),
            source_ip=source_ip,
            correlation_id=correlation_id,
            details={
                "triage_history_id": str(entry.id),
                "action": payload.action.value,
                "classification": (
                    payload.classification.value if payload.classification is not None else None
                ),
                "previous_queue": previous_queue.value,
                "new_queue": new_queue.value,
                "new_status": alert.status,
            },
            created_at=now,
        )
        if (
            payload.action == TriageAction.CLOSE
            and payload.classification
            in {TriageClassification.BENIGN_EXPECTED, TriageClassification.FALSE_POSITIVE}
        ):
            await self._learning_layer1.evaluate_candidate_after_closure(
                alert=alert,
                analyst_id=analyst.id,
                classification=payload.classification,
                justification=payload.justification,
                now=now,
            )
        if payload.action == TriageAction.CLOSE and payload.classification is not None:
            await self._learning_layer2.reindex_after_closure(
                alert=alert,
                classification=payload.classification,
                justification=payload.justification,
            )
        # Fail-safe rule: persist local closure durably before touching upstream tools.
        await self._session.commit()

        writeback_result: WritebackResultResponse | None = None
        if payload.action == TriageAction.CLOSE and payload.sync_to_source:
            writeback_result = await self._execute_writeback(
                alert=alert,
                classification=payload.classification,
                justification=payload.justification,
                analyst_id=analyst.id,
                analyst_username=analyst.username,
                source_ip=source_ip,
                correlation_id=correlation_id,
            )

        detail = await self._build_detail_response(alert)
        entry_dto = TriageHistoryItem(
            id=entry.id,
            alert_id=entry.alert_id,
            incident_id=entry.incident_id,
            analyst_id=entry.analyst_id,
            analyst_username=analyst.username,
            action=TriageAction(entry.action),
            classification=(
                TriageClassification(entry.classification)
                if entry.classification is not None
                else None
            ),
            justification=entry.justification,
            previous_queue=QueueType(entry.previous_queue),
            new_queue=QueueType(entry.new_queue),
            created_at=entry.created_at,
        )
        return TriageResponse(
            alert=detail,
            triage_entry=entry_dto,
            writeback_result=writeback_result,
        )

    async def reopen_alert(
        self,
        alert_id: uuid.UUID,
        payload: ReopenAlertRequest,
        *,
        source_ip: str | None = None,
        correlation_id: str | None = None,
    ) -> TriageResponse:
        """Move an expected_baseline or closed alert back into the active triage queue."""
        alert = await self._repo.get_by_id(alert_id)
        if alert is None:
            raise AlertNotFoundError(f"Alert {alert_id} not found.")

        is_expected = alert.queue_type == QueueType.EXPECTED_BASELINE.value
        is_closed = alert.status == AlertStatus.CLOSED.value
        if not is_expected and not is_closed:
            raise InvalidTriageTransitionError(
                "Alert is already active in the triage queue and cannot be reopened."
            )

        if payload.analyst_id is not None:
            analyst = await self._repo.get_user_by_id(payload.analyst_id)
            if analyst is None:
                raise AnalystNotFoundError(f"Analyst {payload.analyst_id} not found.")
        else:
            analyst = await self._repo.get_or_create_bootstrap_analyst()

        previous_queue = QueueType(alert.queue_type)
        previous_risk_score = alert.risk_score
        now = datetime.now(tz=UTC)

        alert.queue_type = QueueType.TRIAGE.value
        alert.status = AlertStatus.REOPENED.value
        alert.closed_at = None
        if alert.historical_factor_score > 0 or alert.matched_rule_id is not None:
            alert.historical_factor_score = 0
            alert.matched_rule_id = None
            alert.risk_score = self._risk_service.recalculate_from_components(
                base_severity_score=alert.base_severity_score,
                asset_criticality_score=alert.asset_criticality_score,
                correlation_bonus_score=alert.correlation_bonus_score,
                historical_factor_score=0,
                spike_detected=alert.spike_detected,
                enrichment_bonus_score=int(getattr(alert, "enrichment_bonus_score", 0) or 0),
            )

        entry = await self._repo.add_triage_history(
            alert_id=alert.id,
            analyst_id=analyst.id,
            action=TriageAction.REOPEN,
            classification=None,
            justification=payload.justification,
            previous_queue=previous_queue,
            new_queue=QueueType.TRIAGE,
            created_at=now,
        )
        await self._audit_service.record_event(
            actor_type=AuditActorType.USER,
            actor_id=analyst.id,
            action="alert.triage.reopen",
            target_type="alert",
            target_id=str(alert.id),
            source_ip=source_ip,
            correlation_id=correlation_id,
            details={
                "triage_history_id": str(entry.id),
                "previous_queue": previous_queue.value,
                "new_queue": QueueType.TRIAGE.value,
                "previous_risk_score": previous_risk_score,
                "new_risk_score": alert.risk_score,
            },
            created_at=now,
        )
        await self._session.commit()

        detail = await self._build_detail_response(alert)
        entry_dto = TriageHistoryItem(
            id=entry.id,
            alert_id=entry.alert_id,
            incident_id=entry.incident_id,
            analyst_id=entry.analyst_id,
            analyst_username=analyst.username,
            action=TriageAction(entry.action),
            classification=None,
            justification=entry.justification,
            previous_queue=QueueType(entry.previous_queue),
            new_queue=QueueType(entry.new_queue),
            created_at=entry.created_at,
        )
        return TriageResponse(alert=detail, triage_entry=entry_dto)

    async def _build_detail_response(self, alert: Alert) -> AlertDetailResponse:
        entity_rows = await self._repo.get_entities_for_alert(alert.id)
        history_rows = await self._repo.get_triage_history(alert.id)
        matched_rule: LearnedRule | None = None
        if alert.matched_rule_id is not None:
            matched_rule = await self._rule_repo.get_by_id(alert.matched_rule_id)
        now = datetime.now(tz=UTC)

        entities = [
            AlertEntitySummary(
                id=entity.id,
                entity_type=EntityType(entity.entity_type),
                entity_value=entity.entity_value,
                criticality_tier=CriticalityTier(entity.criticality_tier),
                is_correlatable=entity.is_correlatable,
                role=role,
            )
            for entity, role in entity_rows
        ]
        history = [
            TriageHistoryItem(
                id=row.id,
                alert_id=row.alert_id,
                incident_id=row.incident_id,
                analyst_id=row.analyst_id,
                analyst_username=username,
                action=TriageAction(row.action),
                classification=(
                    TriageClassification(row.classification)
                    if row.classification is not None
                    else None
                ),
                justification=row.justification,
                previous_queue=QueueType(row.previous_queue),
                new_queue=QueueType(row.new_queue),
                created_at=row.created_at,
            )
            for row, username in history_rows
        ]

        lgpd_enabled = (self._settings or get_settings()).lgpd_pii_masking_enabled
        masked_raw = mask_pii_payload(dict(alert.raw_payload), enabled=lgpd_enabled)
        return AlertDetailResponse(
            id=alert.id,
            source_tool=SourceTool(alert.source_tool),
            external_alert_id=alert.external_alert_id,
            rule_id=alert.rule_id,
            fingerprint_hash=alert.fingerprint_hash,
            title=alert.title,
            description=alert.description,
            category=alert.category,
            severity=AlertSeverity(alert.severity),
            base_severity_score=alert.base_severity_score,
            asset_criticality_score=alert.asset_criticality_score,
            correlation_bonus_score=alert.correlation_bonus_score,
            historical_factor_score=alert.historical_factor_score,
            enrichment_bonus_score=int(getattr(alert, "enrichment_bonus_score", 0) or 0),
            enrichment_context=dict(getattr(alert, "enrichment_context", None) or {}),
            risk_score=alert.risk_score,
            queue_type=QueueType(alert.queue_type),
            status=AlertStatus(alert.status),
            spike_detected=alert.spike_detected,
            matched_rule_id=alert.matched_rule_id,
            matched_rule_name=matched_rule.rule_name if matched_rule is not None else None,
            matched_rule_expires_at=(
                matched_rule.expires_at if matched_rule is not None else None
            ),
            matched_rule_ttl_remaining_days=(
                self._compute_ttl_remaining_days(matched_rule.expires_at, now=now)
                if matched_rule is not None
                else None
            ),
            mitre_tactics=list(alert.mitre_tactics),
            mitre_techniques=list(alert.mitre_techniques),
            normalized_ocsf=dict(alert.normalized_ocsf),
            raw_payload=dict(masked_raw) if isinstance(masked_raw, dict) else {},
            event_timestamp=alert.event_timestamp,
            ingested_at=alert.ingested_at,
            closed_at=alert.closed_at,
            entities=entities,
            triage_history=history,
        )

    @staticmethod
    def _validate_transition(*, current_status: AlertStatus, action: TriageAction) -> None:
        if current_status == AlertStatus.CLOSED and action != TriageAction.REOPEN:
            raise InvalidTriageTransitionError(
                "Closed alerts cannot be claimed, escalated, or closed again; reopen first."
            )
        if current_status != AlertStatus.CLOSED and action == TriageAction.REOPEN:
            raise InvalidTriageTransitionError("Only closed alerts can be reopened.")
