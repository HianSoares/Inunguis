"""Shared pytest fixtures for backend API tests."""

from collections.abc import AsyncIterator

import pytest
from httpx import ASGITransport, AsyncClient

from app.core.config import Settings
from app.main import create_app


@pytest.fixture
def test_settings() -> Settings:
    """Provide isolated test settings without reading host .env files."""
    return Settings(
        _env_file=None,
        app_env="test",
        log_level="INFO",
        cors_origins="http://localhost:3000",
        lgpd_pii_masking_enabled=True,
    )


@pytest.fixture
async def async_client(test_settings: Settings) -> AsyncIterator[AsyncClient]:
    """Yield an AsyncClient wired to the FastAPI app via ASGI transport."""
    app = create_app(settings=test_settings)
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as client:
        yield client
