"""Versioned API v1 router registry."""

from fastapi import APIRouter

from app.api.v1.alerts import router as alerts_router
from app.api.v1.audit import router as audit_router
from app.api.v1.entities import router as entities_router
from app.api.v1.ingestion import router as ingestion_router

api_v1_router = APIRouter(prefix="/api/v1")
api_v1_router.include_router(alerts_router)
api_v1_router.include_router(audit_router)
api_v1_router.include_router(ingestion_router)
api_v1_router.include_router(entities_router)
