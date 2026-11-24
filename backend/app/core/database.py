"""Async SQLAlchemy engine, session factory, and declarative base."""

import asyncio
from collections.abc import AsyncIterator

import structlog
from sqlalchemy import MetaData, text
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.orm import DeclarativeBase

from app.core.config import Settings

NAMING_CONVENTION: dict[str, str] = {
    "ix": "ix_%(column_0_label)s",
    "uq": "uq_%(table_name)s_%(column_0_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}

logger = structlog.get_logger(__name__)


class Base(DeclarativeBase):
    """Shared declarative base for all HUB SOAR ORM models."""

    metadata = MetaData(naming_convention=NAMING_CONVENTION)


class DatabaseManager:
    """Manage the async SQLAlchemy engine and AsyncSession lifecycle."""

    def __init__(self, settings: Settings) -> None:
        self._engine: AsyncEngine | None = None
        self._session_factory: async_sessionmaker[AsyncSession] | None = None

        if settings.database_url is not None:
            dsn = settings.database_url.get_secret_value().strip()
            if dsn:
                self._engine = create_async_engine(
                    dsn,
                    pool_pre_ping=True,
                    pool_size=settings.db_pool_size,
                    max_overflow=settings.db_max_overflow,
                    pool_timeout=settings.db_pool_timeout_seconds,
                )
                self._session_factory = async_sessionmaker(
                    bind=self._engine,
                    class_=AsyncSession,
                    expire_on_commit=False,
                    autoflush=False,
                )

    @property
    def is_configured(self) -> bool:
        """Return True when a database engine is initialized."""
        return self._engine is not None

    async def ping(self, timeout_seconds: float = 3.0) -> bool:
        """Execute a lightweight SELECT 1 healthcheck within timeout_seconds."""
        engine = self._engine
        if engine is None:
            return False

        async def _probe() -> bool:
            async with engine.connect() as conn:
                await conn.execute(text("SELECT 1"))
            return True

        try:
            return await asyncio.wait_for(_probe(), timeout=timeout_seconds)
        except Exception as exc:
            logger.warning("postgres_readiness_check_failed", error_type=type(exc).__name__)
            return False

    async def get_session(self) -> AsyncIterator[AsyncSession]:
        """Yield a managed AsyncSession."""
        if self._session_factory is None:
            raise RuntimeError("DatabaseManager is not configured with a valid DATABASE_URL.")
        async with self._session_factory() as session:
            yield session

    async def dispose(self) -> None:
        """Dispose the underlying connection pool cleanly."""
        if self._engine is not None:
            await self._engine.dispose()
