"""FastAPI application entrypoint and factory."""

from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware

from app.api.health import router as health_router
from app.api.v1 import api_v1_router
from app.core.config import Settings, get_settings
from app.core.database import DatabaseManager
from app.core.hardening import (
    RateLimitMiddleware,
    SecurityHeadersMiddleware,
    validate_cors_origins,
)
from app.core.logging import configure_logging
from app.core.middleware import CorrelationIdMiddleware
from app.core.redis import RedisManager


@asynccontextmanager
async def _lifespan(application: FastAPI) -> AsyncIterator[None]:
    """Dispose database and Redis pools cleanly on application shutdown."""
    try:
        yield
    finally:
        db_manager: DatabaseManager | None = getattr(application.state, "db_manager", None)
        redis_manager: RedisManager | None = getattr(application.state, "redis_manager", None)
        if db_manager is not None:
            await db_manager.dispose()
        if redis_manager is not None:
            await redis_manager.close()


def create_app(settings: Settings | None = None) -> FastAPI:
    """Create and configure the FastAPI application instance."""
    cfg = settings or get_settings()
    configure_logging(cfg.log_level)

    is_production = cfg.app_env == "production"
    allowed_origins = validate_cors_origins(
        cfg.cors_origins_list,
        is_production=is_production,
    )

    application = FastAPI(
        title="Inunguis SOAR",
        version=cfg.app_version,
        docs_url=None if is_production else "/docs",
        redoc_url=None,
        openapi_url=None if is_production else "/openapi.json",
        lifespan=_lifespan,
    )

    application.state.db_manager = DatabaseManager(cfg)
    application.state.redis_manager = RedisManager(cfg)

    application.add_middleware(
        CORSMiddleware,
        allow_origins=allowed_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=[
            "Authorization",
            "Content-Type",
            "X-Correlation-ID",
            "X-Actor-Id",
            "X-User-Role",
        ],
    )
    if cfg.rate_limit_enabled:
        application.add_middleware(
            RateLimitMiddleware,
            login_limit=cfg.rate_limit_login_per_minute,
            sensitive_limit=cfg.rate_limit_sensitive_per_minute,
            window_seconds=cfg.rate_limit_window_seconds,
        )
    application.add_middleware(
        SecurityHeadersMiddleware,
        is_production=is_production,
    )
    application.add_middleware(CorrelationIdMiddleware)

    application.include_router(health_router)
    application.include_router(api_v1_router)

    if settings is not None:
        application.dependency_overrides[get_settings] = lambda: cfg

    return application


app = create_app()
