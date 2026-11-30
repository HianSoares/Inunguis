"""Versioned API v1 router registry."""

from fastapi import APIRouter

from app.api.health import router as health_router
from app.api.v1.alerts import router as alerts_router
from app.api.v1.audit import router as audit_router
from app.api.v1.auth import router as auth_router
from app.api.v1.containment import router as containment_router
from app.api.v1.entities import router as entities_router
from app.api.v1.incidents import router as incidents_router
from app.api.v1.ingestion import router as ingestion_router
from app.api.v1.learned_rules import router as learned_rules_router
from app.api.v1.metrics import router as metrics_router
from app.api.v1.notifications import router as notifications_router
from app.api.v1.playbooks import router as playbooks_router
from app.api.v1.reports import router as reports_router

api_v1_router = APIRouter(prefix="/api/v1")
api_v1_router.include_router(health_router)
api_v1_router.include_router(auth_router)
api_v1_router.include_router(alerts_router)
api_v1_router.include_router(containment_router)
api_v1_router.include_router(audit_router)
api_v1_router.include_router(incidents_router)
api_v1_router.include_router(ingestion_router)
api_v1_router.include_router(entities_router)
api_v1_router.include_router(learned_rules_router)
api_v1_router.include_router(metrics_router)
api_v1_router.include_router(notifications_router)
api_v1_router.include_router(playbooks_router)
api_v1_router.include_router(reports_router)
