"""Idempotent SQLAlchemy repository for normalized alerts and entities."""

import uuid

from sqlalchemy import func, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.models import Alert, AlertEntity, CriticalityTier, Entity
from app.schemas.ocsf import IngestionResult, NormalizedAlertInput

TIER_SCORES: dict[str, int] = {
    CriticalityTier.TIER_0.value: 25,
    CriticalityTier.TIER_1.value: 18,
    CriticalityTier.TIER_2.value: 12,
    CriticalityTier.TIER_3.value: 5,
    CriticalityTier.UNKNOWN.value: 8,
}


class AlertRepository:
    """Persist normalized alerts and extracted entities idempotently."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def ingest_alert(self, payload: NormalizedAlertInput) -> IngestionResult:
        """Insert an alert and link entities atomically, skipping duplicates."""
        alert_stmt = (
            pg_insert(Alert)
            .values(
                source_tool=payload.source_tool.value,
                external_alert_id=payload.external_alert_id,
                rule_id=payload.rule_id,
                fingerprint_hash=payload.fingerprint_hash,
                title=payload.title,
                description=payload.description,
                category=payload.category,
                severity=payload.severity.value,
                base_severity_score=payload.base_severity_score,
                asset_criticality_score=payload.asset_criticality_score,
                correlation_bonus_score=0,
                historical_factor_score=0,
                risk_score=payload.risk_score,
                mitre_tactics=payload.mitre_tactics,
                mitre_techniques=payload.mitre_techniques,
                normalized_ocsf=payload.normalized_ocsf.model_dump(mode="json"),
                raw_payload=payload.raw_payload,
                event_timestamp=payload.event_timestamp,
            )
            .on_conflict_do_nothing(index_elements=["source_tool", "external_alert_id"])
            .returning(Alert.id)
        )
        inserted_id = (await self._session.execute(alert_stmt)).scalar_one_or_none()

        if inserted_id is None:
            existing_stmt = select(Alert.id).where(
                Alert.source_tool == payload.source_tool.value,
                Alert.external_alert_id == payload.external_alert_id,
            )
            existing_id = (await self._session.execute(existing_stmt)).scalar_one()
            return IngestionResult(
                alert_id=existing_id,
                created=False,
                source_tool=payload.source_tool,
                external_alert_id=payload.external_alert_id,
                entity_count=0,
            )

        max_asset_score = payload.asset_criticality_score
        linked_count = 0

        for entity in payload.entities:
            entity_stmt = (
                pg_insert(Entity)
                .values(
                    entity_type=entity.entity_type.value,
                    entity_value=entity.entity_value,
                    is_correlatable=entity.is_correlatable,
                )
                .on_conflict_do_update(
                    index_elements=["entity_type", "entity_value"],
                    set_={"updated_at": func.now()},
                )
                .returning(Entity.id, Entity.criticality_tier)
            )
            row = (await self._session.execute(entity_stmt)).one()
            entity_id: uuid.UUID = row.id
            tier_score = TIER_SCORES.get(row.criticality_tier, 8)
            if tier_score > max_asset_score:
                max_asset_score = tier_score

            link_stmt = (
                pg_insert(AlertEntity)
                .values(
                    alert_id=inserted_id,
                    entity_id=entity_id,
                    role=entity.role,
                )
                .on_conflict_do_nothing(index_elements=["alert_id", "entity_id", "role"])
            )
            await self._session.execute(link_stmt)
            linked_count += 1

        if max_asset_score != payload.asset_criticality_score:
            updated_risk = min(100, max(0, payload.base_severity_score + max_asset_score))
            await self._session.execute(
                update(Alert)
                .where(Alert.id == inserted_id)
                .values(
                    asset_criticality_score=max_asset_score,
                    risk_score=updated_risk,
                )
            )

        return IngestionResult(
            alert_id=inserted_id,
            created=True,
            source_tool=payload.source_tool,
            external_alert_id=payload.external_alert_id,
            entity_count=linked_count,
        )
