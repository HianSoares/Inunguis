"""API router for declarative playbooks listing, execution runs, and dry-run simulation."""

from typing import Annotated, Literal, cast

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status

from app.api.health import get_db_manager, get_redis_manager
from app.core.config import Settings, get_settings
from app.core.database import DatabaseManager
from app.core.rbac import (
    ALL_SOC_ROLES,
    GOVERNANCE_ALLOWED_ROLES,
    enforce_endpoint_rbac,
    resolve_actor_for_session,
)
from app.core.redis import RedisManager
from app.schemas.playbook import (
    PlaybookListResponse,
    PlaybookRunListResponse,
    PlaybookRunResponse,
    PlaybookSimulationResponse,
    PlaybookSummaryResponse,
)
from app.services.playbook_engine import PlaybookEngine, PlaybookNotFoundError

router = APIRouter(prefix="/playbooks", tags=["playbooks"])


def _to_run_response(run: object) -> PlaybookRunResponse:
    return PlaybookRunResponse.model_validate(run)


@router.get(
    "",
    response_model=PlaybookListResponse,
    summary="List loaded declarative playbooks and recent executions",
)
async def list_playbooks(
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    db_manager: Annotated[DatabaseManager, Depends(get_db_manager)],
    redis_manager: Annotated[RedisManager, Depends(get_redis_manager)],
) -> PlaybookListResponse:
    """Return declarative playbooks from disk paired with execution stats."""
    if not db_manager.is_configured:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database is not configured.",
        )

    async for session in db_manager.get_session():
        actor = await resolve_actor_for_session(
            request,
            session,
            settings,
            redis_client=redis_manager.client,
        )
        enforce_endpoint_rbac(actor, settings, ALL_SOC_ROLES)

        engine = PlaybookEngine(session, settings, redis_client=redis_manager.client)
        definitions = engine.list_playbooks()
        stats = await engine.get_run_stats_by_playbook()
        recent_rows, _total = await engine.list_runs(limit=10, offset=0)

        items: list[PlaybookSummaryResponse] = []
        for pb in definitions:
            total_runs, last_exec, last_status = stats.get(pb.id, (0, None, None))
            typed_status = (
                cast(Literal["success", "failed", "simulated", "skipped"], last_status)
                if last_status in {"success", "failed", "simulated", "skipped"}
                else None
            )
            items.append(
                PlaybookSummaryResponse(
                    id=pb.id,
                    name=pb.name,
                    description=pb.description,
                    enabled=pb.enabled,
                    trigger=pb.trigger,
                    conditions=pb.conditions,
                    actions=pb.actions,
                    source_file=pb.source_file,
                    total_runs=total_runs,
                    last_executed_at=last_exec,
                    last_status=typed_status,
                )
            )

        return PlaybookListResponse(
            playbooks_enabled=settings.playbooks_enabled,
            playbooks_dry_run=settings.playbooks_dry_run,
            items=items,
            recent_runs=[_to_run_response(row) for row in recent_rows],
        )

    raise HTTPException(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        detail="Database session unavailable.",
    )


@router.get(
    "/runs",
    response_model=PlaybookRunListResponse,
    summary="List paginated playbook execution and simulation runs",
)
async def list_playbook_runs(
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    db_manager: Annotated[DatabaseManager, Depends(get_db_manager)],
    redis_manager: Annotated[RedisManager, Depends(get_redis_manager)],
    playbook_id: Annotated[str | None, Query(max_length=128)] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> PlaybookRunListResponse:
    """Return historical playbook runs ordered newest first."""
    if not db_manager.is_configured:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database is not configured.",
        )

    async for session in db_manager.get_session():
        actor = await resolve_actor_for_session(
            request,
            session,
            settings,
            redis_client=redis_manager.client,
        )
        enforce_endpoint_rbac(actor, settings, ALL_SOC_ROLES)

        engine = PlaybookEngine(session, settings, redis_client=redis_manager.client)
        rows, total = await engine.list_runs(
            playbook_id=playbook_id,
            limit=limit,
            offset=offset,
        )
        return PlaybookRunListResponse(
            items=[_to_run_response(row) for row in rows],
            total=total,
            limit=limit,
            offset=offset,
        )

    raise HTTPException(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        detail="Database session unavailable.",
    )


@router.post(
    "/{playbook_id}/simulate",
    response_model=PlaybookSimulationResponse,
    summary="Simulate a playbook in strict dry-run mode over the last N days",
)
async def simulate_playbook(
    playbook_id: str,
    request: Request,
    settings: Annotated[Settings, Depends(get_settings)],
    db_manager: Annotated[DatabaseManager, Depends(get_db_manager)],
    redis_manager: Annotated[RedisManager, Depends(get_redis_manager)],
    days: Annotated[int, Query(ge=1, le=90)] = 7,
) -> PlaybookSimulationResponse:
    """Evaluate a playbook dry-run against historical alerts (N2 / DetEng / Admin)."""
    if not db_manager.is_configured:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database is not configured.",
        )

    async for session in db_manager.get_session():
        actor = await resolve_actor_for_session(
            request,
            session,
            settings,
            redis_client=redis_manager.client,
        )
        enforce_endpoint_rbac(
            actor,
            settings,
            GOVERNANCE_ALLOWED_ROLES,
            strict_always=True,
        )

        engine = PlaybookEngine(session, settings, redis_client=redis_manager.client)
        try:
            return await engine.simulate_playbook(
                playbook_id,
                days=days,
                executed_by=actor.username,
                actor_id=actor.user_id,
            )
        except PlaybookNotFoundError as exc:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=str(exc),
            ) from exc

    raise HTTPException(
        status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
        detail="Database session unavailable.",
    )
