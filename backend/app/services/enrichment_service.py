"""Orchestration service combining Threat Intelligence, AD Context, and Risk Score."""

import asyncio
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime

from redis.asyncio import Redis
from sqlalchemy.ext.asyncio import AsyncSession

from app.core.config import Settings
from app.models.alert import Alert
from app.models.enums import AuditActorType
from app.repositories.alert_repo import AlertRepository
from app.services.ad_context_service import AdContextService
from app.services.audit_service import AuditService
from app.services.risk_score import RiskScoreService
from app.services.threat_intel_service import ThreatIntelService
from app.services.triage_service import AlertNotFoundError

_MAX_ENRICHMENT_BONUS = 35


@dataclass(frozen=True, slots=True)
class AlertEnrichmentOutcome:
    """Result of executing TI + AD enrichment and risk score recalculation on an alert."""

    alert: Alert
    risk_score_before: int
    risk_score_after: int
    enrichment_bonus_score: int


class AlertEnrichmentService:
    """Enrich alert IOCs (TI + Redis 24h) and identities (AD read-only + Redis 1h)."""

    def __init__(
        self,
        session: AsyncSession,
        settings: Settings,
        *,
        redis_client: Redis | None = None,
        threat_intel_service: ThreatIntelService | None = None,
        ad_context_service: AdContextService | None = None,
        risk_service: RiskScoreService | None = None,
    ) -> None:
        self._session = session
        self._settings = settings
        self._repo = AlertRepository(session)
        self._audit_service = AuditService(session)
        self._risk_service = risk_service or RiskScoreService()
        self._ti_service = threat_intel_service or ThreatIntelService(
            settings,
            redis_client=redis_client,
        )
        self._ad_service = ad_context_service or AdContextService(
            settings,
            redis_client=redis_client,
        )

    async def enrich_alert(
        self,
        alert_id: uuid.UUID,
        *,
        actor_id: uuid.UUID | None = None,
        source_ip: str | None = None,
        correlation_id: str | None = None,
        commit: bool = True,
    ) -> AlertEnrichmentOutcome:
        """Enrich entities bound to an alert and recalculate dynamic risk score safely."""
        alert = await self._repo.get_by_id(alert_id)
        if alert is None:
            raise AlertNotFoundError(f"Alert {alert_id} not found.")

        entity_rows = await self._repo.get_entities_for_alert(alert.id)
        entity_pairs = [(entity.entity_type, entity.entity_value) for entity, _role in entity_rows]

        ti_result, ad_result = await asyncio.gather(
            self._ti_service.enrich_iocs(entity_pairs),
            self._ad_service.enrich_identities(entity_pairs),
        )

        ti_bonus = int(ti_result.get("bonus_score") or 0)
        ad_bonus = int(ad_result.get("bonus_score") or 0)
        combined_bonus = min(_MAX_ENRICHMENT_BONUS, max(0, ti_bonus) + max(0, ad_bonus))

        ti_reasons = [str(r) for r in (ti_result.get("reasons") or [])]
        ad_reasons = [str(r) for r in (ad_result.get("reasons") or [])]
        risk_factors = [*ti_reasons, *ad_reasons]

        now = datetime.now(tz=UTC)
        risk_before = int(alert.risk_score)
        alert.enrichment_bonus_score = combined_bonus
        alert.enrichment_context = {
            "enriched_at": now.isoformat(),
            "threat_intel": ti_result,
            "ad_context": ad_result,
            "risk_factors": risk_factors,
        }
        alert.risk_score = self._risk_service.recalculate_from_components(
            base_severity_score=alert.base_severity_score,
            asset_criticality_score=alert.asset_criticality_score,
            correlation_bonus_score=alert.correlation_bonus_score,
            historical_factor_score=alert.historical_factor_score,
            spike_detected=alert.spike_detected,
            enrichment_bonus_score=combined_bonus,
        )

        if commit:
            await self._audit_service.record_event(
                actor_type=AuditActorType.USER if actor_id is not None else AuditActorType.SYSTEM,
                actor_id=actor_id,
                action="alert.enrichment.run",
                target_type="alert",
                target_id=str(alert.id),
                source_ip=source_ip,
                correlation_id=correlation_id,
                details={
                    "risk_score_before": risk_before,
                    "risk_score_after": alert.risk_score,
                    "enrichment_bonus_score": combined_bonus,
                    "risk_factors": risk_factors,
                },
                created_at=now,
            )
            await self._session.commit()
        else:
            await self._session.flush()

        return AlertEnrichmentOutcome(
            alert=alert,
            risk_score_before=risk_before,
            risk_score_after=int(alert.risk_score),
            enrichment_bonus_score=combined_bonus,
        )
