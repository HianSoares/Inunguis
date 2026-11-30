"""Fail-safe SOC containment service (QRadar Reference Set IP block & Trend V1 isolation)."""

import uuid
from collections.abc import Sequence
from datetime import UTC, datetime

from sqlalchemy.ext.asyncio import AsyncSession

from app.connectors import (
    BaseConnector,
    ContainmentActionResult,
    QRadarConnector,
    TrendVisionOneConnector,
    build_connectors,
)
from app.core.config import Settings
from app.models.enums import AuditActorType, QueueType, SourceTool, TriageAction
from app.repositories.alert_repo import AlertRepository
from app.schemas.containment import ContainmentActionResponse
from app.services.audit_service import AuditService
from app.services.threat_intel_service import is_public_ip
from app.services.triage_service import AlertNotFoundError


class ContainmentService:
    """Execute containment actions safely with anti-auto-DoS, triage log, and audit chain."""

    def __init__(
        self,
        session: AsyncSession,
        settings: Settings,
        *,
        connectors: Sequence[BaseConnector] | None = None,
    ) -> None:
        self._session = session
        self._settings = settings
        self._repo = AlertRepository(session)
        self._audit_service = AuditService(session)
        self._connectors = (
            list(connectors) if connectors is not None else build_connectors(settings)
        )

    def _find_qradar(self) -> QRadarConnector | None:
        for conn in self._connectors:
            if isinstance(conn, QRadarConnector) or conn.source_tool == SourceTool.QRADAR:
                return conn if isinstance(conn, QRadarConnector) else None
        return None

    def _find_trend(self) -> TrendVisionOneConnector | None:
        for conn in self._connectors:
            if (
                isinstance(conn, TrendVisionOneConnector)
                or conn.source_tool == SourceTool.TREND_VISION_ONE
            ):
                return conn if isinstance(conn, TrendVisionOneConnector) else None
        return None

    async def _record_containment_trail(
        self,
        *,
        alert_id: uuid.UUID,
        alert_queue: QueueType,
        actor_id: uuid.UUID,
        actor_username: str,
        reason: str,
        source_ip: str | None,
        correlation_id: str | None,
        audit_action: str,
        outcome: ContainmentActionResult,
    ) -> ContainmentActionResponse:
        now = datetime.now(tz=UTC)
        status_tag = outcome.status
        http_tag = f" HTTP {outcome.http_status}" if outcome.http_status is not None else ""
        note = (
            f"[Contenção {outcome.action} | {status_tag}{http_tag}] "
            f"Alvo: {outcome.target} · Motivo: {reason} · Detalhe: {outcome.detail}"
        )
        await self._repo.add_triage_history(
            alert_id=alert_id,
            analyst_id=actor_id,
            action=TriageAction.ESCALATE,
            classification=None,
            justification=note,
            previous_queue=alert_queue,
            new_queue=alert_queue,
            created_at=now,
        )
        await self._audit_service.record_event(
            actor_type=AuditActorType.USER,
            actor_id=actor_id,
            action=audit_action,
            target_type="alert",
            target_id=str(alert_id),
            source_ip=source_ip,
            correlation_id=correlation_id,
            details={
                "action": outcome.action,
                "source_tool": outcome.source_tool.value,
                "target": outcome.target,
                "reason": reason,
                "status": outcome.status,
                "http_status": outcome.http_status,
                "detail": outcome.detail,
                "actor_username": actor_username,
            },
            created_at=now,
        )
        await self._session.commit()

        return ContainmentActionResponse(
            status=outcome.status,
            action=outcome.action,
            source_tool=outcome.source_tool,
            target=outcome.target,
            http_status=outcome.http_status,
            detail=outcome.detail,
            simulated=outcome.status == "simulated",
            audited=True,
        )

    async def block_ip(
        self,
        alert_id: uuid.UUID,
        *,
        ip: str,
        reason: str,
        actor_id: uuid.UUID,
        actor_username: str,
        source_ip: str | None = None,
        correlation_id: str | None = None,
    ) -> ContainmentActionResponse:
        """Block a public IP in QRadar Reference Set (anti-auto-DoS + fail-safe + audited)."""
        alert = await self._repo.get_by_id(alert_id)
        if alert is None:
            raise AlertNotFoundError(f"Alert {alert_id} not found.")

        cleaned_ip = ip.strip()
        if not is_public_ip(cleaned_ip):
            outcome = ContainmentActionResult(
                status="blocked",
                source_tool=SourceTool.QRADAR,
                action="block_ip",
                target=cleaned_ip,
                detail=(
                    "Bloqueado pela proteção anti-auto-DoS: "
                    "IP privado, reservado, loopback ou inválido."
                ),
            )
        elif not self._settings.containment_enabled or self._settings.ingestion_mock_mode:
            mode_reason = (
                "CONTAINMENT_ENABLED=false"
                if not self._settings.containment_enabled
                else "INGESTION_MOCK_MODE=true"
            )
            outcome = ContainmentActionResult(
                status="simulated",
                source_tool=SourceTool.QRADAR,
                action="block_ip",
                target=cleaned_ip,
                detail=(
                    f"Contenção simulada ({mode_reason}): IP {cleaned_ip} seria adicionado ao "
                    f"Reference Set '{self._settings.qradar_blocklist_reference_set}'."
                ),
            )
        else:
            qradar = self._find_qradar()
            if qradar is None or not qradar.is_configured():
                outcome = ContainmentActionResult(
                    status="failed",
                    source_tool=SourceTool.QRADAR,
                    action="block_ip",
                    target=cleaned_ip,
                    detail="Conector QRadar não está configurado para contenção live.",
                )
            else:
                outcome = await qradar.block_ip_in_reference_set(
                    ip=cleaned_ip,
                    reason=reason,
                    analyst=actor_username,
                )

        return await self._record_containment_trail(
            alert_id=alert.id,
            alert_queue=QueueType(alert.queue_type),
            actor_id=actor_id,
            actor_username=actor_username,
            reason=reason,
            source_ip=source_ip,
            correlation_id=correlation_id,
            audit_action="alert.containment.block_ip",
            outcome=outcome,
        )

    async def isolate_endpoint(
        self,
        alert_id: uuid.UUID,
        *,
        endpoint: str,
        reason: str,
        actor_id: uuid.UUID,
        actor_username: str,
        source_ip: str | None = None,
        correlation_id: str | None = None,
    ) -> ContainmentActionResponse:
        """Isolate an endpoint in Trend Vision One (fail-safe + audited)."""
        alert = await self._repo.get_by_id(alert_id)
        if alert is None:
            raise AlertNotFoundError(f"Alert {alert_id} not found.")

        cleaned_endpoint = endpoint.strip()
        if not self._settings.containment_enabled or self._settings.ingestion_mock_mode:
            mode_reason = (
                "CONTAINMENT_ENABLED=false"
                if not self._settings.containment_enabled
                else "INGESTION_MOCK_MODE=true"
            )
            outcome = ContainmentActionResult(
                status="simulated",
                source_tool=SourceTool.TREND_VISION_ONE,
                action="isolate_endpoint",
                target=cleaned_endpoint,
                detail=(
                    f"Isolamento simulado ({mode_reason}): endpoint '{cleaned_endpoint}' "
                    "seria isolado via Trend Vision One."
                ),
            )
        else:
            trend = self._find_trend()
            if trend is None or not trend.is_configured():
                outcome = ContainmentActionResult(
                    status="failed",
                    source_tool=SourceTool.TREND_VISION_ONE,
                    action="isolate_endpoint",
                    target=cleaned_endpoint,
                    detail="Conector Trend Vision One não está configurado para isolamento live.",
                )
            else:
                outcome = await trend.isolate_endpoint(
                    endpoint=cleaned_endpoint,
                    reason=reason,
                    analyst=actor_username,
                )

        return await self._record_containment_trail(
            alert_id=alert.id,
            alert_queue=QueueType(alert.queue_type),
            actor_id=actor_id,
            actor_username=actor_username,
            reason=reason,
            source_ip=source_ip,
            correlation_id=correlation_id,
            audit_action="alert.containment.isolate_endpoint",
            outcome=outcome,
        )
