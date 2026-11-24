"""Tests for GET /health and correlation ID middleware."""

import uuid

from httpx import AsyncClient

from app.core.config import Settings
from app.main import create_app


async def test_health_check_returns_ok(async_client: AsyncClient) -> None:
    response = await async_client.get("/health")

    assert response.status_code == 200
    payload = response.json()
    assert payload["status"] == "ok"
    assert payload["service"] == "HUB SOAR"
    assert payload["version"] == "0.1.0"
    assert payload["environment"] == "test"
    assert "timestamp" in payload

    correlation_id = response.headers.get("x-correlation-id")
    assert correlation_id is not None
    uuid.UUID(correlation_id)


async def test_health_check_preserves_valid_correlation_id(
    async_client: AsyncClient,
) -> None:
    expected_id = "soc-req-12345678"
    response = await async_client.get(
        "/health",
        headers={"X-Correlation-ID": expected_id},
    )

    assert response.status_code == 200
    assert response.headers.get("x-correlation-id") == expected_id


async def test_health_check_rejects_malicious_correlation_id(
    async_client: AsyncClient,
) -> None:
    malicious_id = "bad id; injected=true"
    response = await async_client.get(
        "/health",
        headers={"X-Correlation-ID": malicious_id},
    )

    assert response.status_code == 200
    returned_id = response.headers.get("x-correlation-id")
    assert returned_id is not None
    assert returned_id != malicious_id
    uuid.UUID(returned_id)


def test_production_disables_openapi_docs() -> None:
    prod_settings = Settings(_env_file=None, app_env="production")
    prod_app = create_app(settings=prod_settings)

    assert prod_app.docs_url is None
    assert prod_app.openapi_url is None
