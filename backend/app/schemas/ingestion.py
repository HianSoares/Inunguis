"""Pydantic v2 contracts for ingestion sync endpoints and worker runs."""

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from app.models.enums import SourceTool


class SyncRequest(BaseModel):
    """Request payload for triggering SIEM/EDR/XDR ingestion."""

    model_config = ConfigDict(frozen=True)

    sources: list[SourceTool] | None = Field(
        default=None,
        description="Subset of source tools to sync; defaults to all connectors.",
    )
    mode: Literal["sync", "async"] = "sync"


class SourceSyncSummary(BaseModel):
    """Per-source execution summary for an ingestion cycle."""

    model_config = ConfigDict(frozen=True)

    source_tool: SourceTool
    status: Literal["ok", "error", "skipped"]
    fetched: int = 0
    created: int = 0
    deduplicated: int = 0
    auto_closed: int = 0
    error_detail: str | None = None


class SyncResponse(BaseModel):
    """Aggregated response for synchronous or queued ingestion runs."""

    model_config = ConfigDict(frozen=True)

    mode: Literal["sync", "async"]
    mock_mode: bool
    task_id: str | None = None
    skipped_due_to_lock: bool = False
    total_fetched: int = 0
    total_created: int = 0
    total_deduplicated: int = 0
    total_auto_closed: int = 0
    sources: list[SourceSyncSummary] = Field(default_factory=list)
