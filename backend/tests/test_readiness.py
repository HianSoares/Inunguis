"""Tests for GET /health/ready, DatabaseManager, and RedisManager."""

from httpx import ASGITransport, AsyncClient
from pydantic import SecretStr

from app.core.config import Settings
from app.core.database import NAMING_CONVENTION, Base, DatabaseManager
from app.core.redis import RedisManager
from app.main import create_app


class _FakeChecker:
    """Deterministic async dependency checker for readiness tests."""

    def __init__(self, healthy: bool) -> None:
        self._healthy = healthy

    async def ping(self, timeout_seconds: float = 3.0) -> bool:
        return self._healthy


async def test_readiness_returns_200_when_dependencies_are_healthy(
    test_settings: Settings,
) -> None:
    app = create_app(settings=test_settings)
    app.state.db_manager = _FakeChecker(healthy=True)
    app.state.redis_manager = _FakeChecker(healthy=True)

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as client:
        response = await client.get("/health/ready")

    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "ready"
    assert payload["dependencies"] == {"postgres": "ok", "redis": "ok"}


async def test_readiness_returns_503_when_postgres_is_down(
    test_settings: Settings,
) -> None:
    app = create_app(settings=test_settings)
    app.state.db_manager = _FakeChecker(healthy=False)
    app.state.redis_manager = _FakeChecker(healthy=True)

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as client:
        response = await client.get("/health/ready")

    assert response.status_code == 503
    payload = response.json()
    assert payload["status"] == "degraded"
    assert payload["dependencies"] == {"postgres": "error", "redis": "ok"}


async def test_readiness_returns_503_when_redis_is_down(
    test_settings: Settings,
) -> None:
    app = create_app(settings=test_settings)
    app.state.db_manager = _FakeChecker(healthy=True)
    app.state.redis_manager = _FakeChecker(healthy=False)

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as client:
        response = await client.get("/health/ready")

    assert response.status_code == 503
    payload = response.json()
    assert payload["status"] == "degraded"
    assert payload["dependencies"] == {"postgres": "ok", "redis": "error"}


async def test_readiness_returns_503_without_leaking_secrets_when_unconfigured() -> None:
    settings = Settings(
        _env_file=None,
        app_env="test",
        database_url=None,
        redis_url=None,
    )
    app = create_app(settings=settings)

    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://testserver") as client:
        response = await client.get("/health/ready")

    assert response.status_code == 503
    body_text = response.text
    assert "postgresql" not in body_text
    assert "redis://" not in body_text
    assert response.json()["dependencies"] == {"postgres": "error", "redis": "error"}


async def test_managers_handle_unreachable_endpoints_safely() -> None:
    settings = Settings(
        _env_file=None,
        app_env="test",
        database_url=SecretStr("postgresql+asyncpg://u:supersecret@127.0.0.1:1/db"),
        redis_url=SecretStr("redis://:supersecret@127.0.0.1:1/0"),
        readiness_check_timeout_seconds=0.3,
    )
    db_manager = DatabaseManager(settings)
    redis_manager = RedisManager(settings)

    try:
        assert db_manager.is_configured is True
        assert redis_manager.is_configured is True
        assert await db_manager.ping(timeout_seconds=0.3) is False
        assert await redis_manager.ping(timeout_seconds=0.3) is False
    finally:
        await db_manager.dispose()
        await redis_manager.close()


def test_declarative_base_uses_expected_naming_convention() -> None:
    assert Base.metadata.naming_convention == NAMING_CONVENTION
