"""Repository for pgvector alert embeddings and HNSW cosine similarity queries."""

import uuid
from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import and_, case, func, or_, select
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.ext.asyncio import AsyncSession

from app.models.alert import Alert
from app.models.embedding import AlertEmbedding
from app.models.enums import AlertStatus, TriageAction
from app.models.triage import TriageHistory
from app.models.user import User


@dataclass(frozen=True, slots=True)
class SimilarAlertMatchRow:
    """Database projection for a historically triaged similar alert."""

    alert_id: uuid.UUID
    external_alert_id: str
    source_tool: str
    title: str
    category: str
    severity: str
    risk_score: int
    similarity_score: float
    classification: str
    justification: str
    analyst_username: str | None
    analyst_display_name: str | None
    triaged_at: datetime
    event_timestamp: datetime
    closed_at: datetime | None = None


class EmbeddingRepository:
    """Persist alert vectors and search historical memory via pgvector cosine distance."""

    def __init__(self, session: AsyncSession) -> None:
        self._session = session

    async def upsert_embedding(
        self,
        *,
        alert_id: uuid.UUID,
        embedding: list[float],
        embedded_text: str,
        model_name: str,
    ) -> AlertEmbedding:
        """Insert or update the 384-dim embedding for an alert idempotently."""
        stmt = (
            pg_insert(AlertEmbedding)
            .values(
                alert_id=alert_id,
                embedding=embedding,
                embedded_text=embedded_text,
                model_name=model_name,
            )
            .on_conflict_do_update(
                index_elements=[AlertEmbedding.alert_id],
                set_={
                    "embedding": embedding,
                    "embedded_text": embedded_text,
                    "model_name": model_name,
                    "created_at": func.now(),
                },
            )
            .returning(AlertEmbedding)
        )
        row = (await self._session.execute(stmt)).scalar_one()
        await self._session.flush()
        return row

    async def get_by_alert_id(self, alert_id: uuid.UUID) -> AlertEmbedding | None:
        """Fetch stored embedding record for an alert if indexed."""
        stmt = select(AlertEmbedding).where(AlertEmbedding.alert_id == alert_id)
        return (await self._session.execute(stmt)).scalar_one_or_none()

    async def find_similar_triaged_alerts(
        self,
        *,
        exclude_alert_id: uuid.UUID,
        query_vector: list[float],
        limit: int = 5,
        min_similarity: float = 0.0,
    ) -> list[SimilarAlertMatchRow]:
        """Return Top-K closed historical alerts ordered by pgvector cosine similarity."""
        ranked_closes = (
            select(
                TriageHistory.alert_id.label("alert_id"),
                TriageHistory.analyst_id.label("analyst_id"),
                TriageHistory.classification.label("classification"),
                TriageHistory.justification.label("justification"),
                TriageHistory.created_at.label("triaged_at"),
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
                ranked_closes.c.analyst_id,
                ranked_closes.c.classification,
                ranked_closes.c.justification,
                ranked_closes.c.triaged_at,
            )
            .where(ranked_closes.c.rn == 1)
            .subquery("latest_close")
        )

        distance_expr = AlertEmbedding.embedding.cosine_distance(query_vector)
        stmt = (
            select(
                Alert.id,
                Alert.external_alert_id,
                Alert.source_tool,
                Alert.title,
                Alert.category,
                Alert.severity,
                Alert.risk_score,
                distance_expr.label("cosine_distance"),
                latest_close.c.classification,
                latest_close.c.justification,
                User.username.label("analyst_username"),
                User.display_name.label("analyst_display_name"),
                latest_close.c.triaged_at,
                Alert.event_timestamp,
                Alert.closed_at,
            )
            .join(Alert, Alert.id == AlertEmbedding.alert_id)
            .join(latest_close, latest_close.c.alert_id == Alert.id)
            .outerjoin(User, User.id == latest_close.c.analyst_id)
            .where(
                AlertEmbedding.alert_id != exclude_alert_id,
                Alert.status == AlertStatus.CLOSED.value,
            )
        )
        if min_similarity > 0.0:
            max_distance = max(0.0, 1.0 - min_similarity)
            stmt = stmt.where(distance_expr <= max_distance)

        stmt = stmt.order_by(
            distance_expr.asc(),
            latest_close.c.triaged_at.desc(),
        ).limit(limit)

        rows = (await self._session.execute(stmt)).all()
        results: list[SimilarAlertMatchRow] = []
        for row in rows:
            similarity = round(max(0.0, min(1.0, 1.0 - float(row.cosine_distance))), 4)
            results.append(
                SimilarAlertMatchRow(
                    alert_id=row.id,
                    external_alert_id=str(row.external_alert_id),
                    source_tool=str(row.source_tool),
                    title=str(row.title),
                    category=str(row.category),
                    severity=str(row.severity),
                    risk_score=int(row.risk_score),
                    similarity_score=similarity,
                    classification=str(row.classification),
                    justification=str(row.justification),
                    analyst_username=(
                        str(row.analyst_username) if row.analyst_username is not None else None
                    ),
                    analyst_display_name=(
                        str(row.analyst_display_name)
                        if row.analyst_display_name is not None
                        else None
                    ),
                    triaged_at=row.triaged_at,
                    event_timestamp=row.event_timestamp,
                    closed_at=row.closed_at,
                )
            )
        return results

    async def find_heuristic_similar_closed_alerts(
        self,
        *,
        exclude_alert_id: uuid.UUID,
        rule_id: str,
        category: str,
        source_tool: str,
        limit: int = 5,
    ) -> list[SimilarAlertMatchRow]:
        """Fallback similarity search by rule_id and category among closed alerts."""
        ranked_closes = (
            select(
                TriageHistory.alert_id.label("alert_id"),
                TriageHistory.analyst_id.label("analyst_id"),
                TriageHistory.classification.label("classification"),
                TriageHistory.justification.label("justification"),
                TriageHistory.created_at.label("triaged_at"),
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
            .subquery("ranked_closes_heuristic")
        )
        latest_close = (
            select(
                ranked_closes.c.alert_id,
                ranked_closes.c.analyst_id,
                ranked_closes.c.classification,
                ranked_closes.c.justification,
                ranked_closes.c.triaged_at,
            )
            .where(ranked_closes.c.rn == 1)
            .subquery("latest_close_heuristic")
        )

        heuristic_score = case(
            (and_(Alert.rule_id == rule_id, Alert.source_tool == source_tool), 0.78),
            (Alert.rule_id == rule_id, 0.72),
            (and_(Alert.category == category, Alert.source_tool == source_tool), 0.58),
            else_=0.45,
        )
        stmt = (
            select(
                Alert.id,
                Alert.external_alert_id,
                Alert.source_tool,
                Alert.title,
                Alert.category,
                Alert.severity,
                Alert.risk_score,
                heuristic_score.label("heuristic_score"),
                latest_close.c.classification,
                latest_close.c.justification,
                User.username.label("analyst_username"),
                User.display_name.label("analyst_display_name"),
                latest_close.c.triaged_at,
                Alert.event_timestamp,
                Alert.closed_at,
            )
            .join(latest_close, latest_close.c.alert_id == Alert.id)
            .outerjoin(User, User.id == latest_close.c.analyst_id)
            .where(
                Alert.id != exclude_alert_id,
                Alert.status == AlertStatus.CLOSED.value,
                or_(Alert.rule_id == rule_id, Alert.category == category),
            )
            .order_by(
                heuristic_score.desc(),
                latest_close.c.triaged_at.desc(),
            )
            .limit(limit)
        )
        rows = (await self._session.execute(stmt)).all()
        results: list[SimilarAlertMatchRow] = []
        for row in rows:
            results.append(
                SimilarAlertMatchRow(
                    alert_id=row.id,
                    external_alert_id=str(row.external_alert_id),
                    source_tool=str(row.source_tool),
                    title=str(row.title),
                    category=str(row.category),
                    severity=str(row.severity),
                    risk_score=int(row.risk_score),
                    similarity_score=round(float(row.heuristic_score), 4),
                    classification=str(row.classification),
                    justification=str(row.justification),
                    analyst_username=(
                        str(row.analyst_username) if row.analyst_username is not None else None
                    ),
                    analyst_display_name=(
                        str(row.analyst_display_name)
                        if row.analyst_display_name is not None
                        else None
                    ),
                    triaged_at=row.triaged_at,
                    event_timestamp=row.event_timestamp,
                    closed_at=row.closed_at,
                )
            )
        return results
