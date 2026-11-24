"""Audit trail API router for listing immutable logs and verifying hash-chain integrity."""

import uuid
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Query, status

from app.api.health import get_db_manager
from app.core.database import DatabaseManager
from app.models.enums import AuditActorType
from app.schemas.audit import AuditChainVerificationResponse, AuditLogListResponse
from app.services.audit_service import AuditService

router = APIRouter(prefix="/audit-logs", tags=["audit"])


@router.get("", response_model=AuditLogListResponse, summary="List immutable audit log entries")
async def list_audit_logs(
    db_manager: Annotated[DatabaseManager, Depends(get_db_manager)],
    action: Annotated[str | None, Query(max_length=100)] = None,
    target_type: Annotated[str | None, Query(max_length=64)] = None,
    target_id: Annotated[str | None, Query(max_length=128)] = None,
    actor_type: AuditActorType | None = None,
    actor_id: uuid.UUID | None = None,
    correlation_id: Annotated[str | None, Query(max_length=64)] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> AuditLogListResponse:
    """Return paginated audit records ordered newest sequence_num first."""
    if not db_manager.is_configured:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database is not configured.",
        )

    async for session in db_manager.get_session():
        service = AuditService(session)
        return await service.list_logs(
            action=action,
            target_type=target_type,
            target_id=target_id,
            actor_type=actor_type,
            actor_id=actor_id,
            correlation_id=correlation_id,
            limit=limit,
            offset=offset,
        )

    raise HTTPException(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        detail="Database session unavailable.",
    )


@router.get(
    "/verify",
    response_model=AuditChainVerificationResponse,
    summary="Verify SHA-256 hash-chain integrity of audit_logs",
)
async def verify_audit_logs(
    db_manager: Annotated[DatabaseManager, Depends(get_db_manager)],
) -> AuditChainVerificationResponse:
    """Verify sequence continuity, prev_hash links, and SHA-256 digests."""
    if not db_manager.is_configured:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database is not configured.",
        )

    async for session in db_manager.get_session():
        service = AuditService(session)
        return await service.verify_chain()

    raise HTTPException(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        detail="Database session unavailable.",
    )
