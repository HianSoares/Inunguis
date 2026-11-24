"""Data repositories package."""

from app.repositories.alert_repo import AlertRepository
from app.repositories.entity_repo import EntityRepository

__all__ = ["AlertRepository", "EntityRepository"]
