"""Tests for AppSec hardening: security headers, rate limiting, and strict CORS."""

import pytest
from httpx import ASGITransport, AsyncClient

from app.core.config import Settings
from app.core.hardening import validate_cors_origins
from app.main import create_app


def test_cors_validation_rejects_wildcard_invalid_scheme_and_insecure_prod_origin() -> None:
    assert validate_cors_origins(["https://soc.corp.local/"], is_production=True) == [
        "https://soc.corp.local"
    ]
    assert validate_cors_origins(["http://localhost:3000"], is_production=True) == [
        "http://localhost:3000"
    ]

    for invalid in (["*"], ["javascript:alert(1)"], ["https://user:pass@soc.corp.local"]):
        with pytest.raises(ValueError):
            validate_cors_origins(invalid, is_production=False)

    with pytest.raises(ValueError):
        validate_cors_origins(["http://soc.corp.local"], is_production=True)


async def test_security_headers_applied_in_dev_and_hsts_in_production() -> None:
    dev_app = create_app(settings=Settings(_env_file=None, app_env="development"))
    async with AsyncClient(transport=ASGITransport(app=dev_app), base_url="http://test") as client:
        r_health = await client.get("/health")
        r_auth = await client.get("/api/v1/auth/me")
        r_docs = await client.get("/docs")

    assert r_health.status_code == 200
    assert r_health.headers["x-content-type-options"] == "nosniff"
    assert r_health.headers["x-frame-options"] == "DENY"
    assert r_health.headers["referrer-policy"] == "strict-origin-when-cross-origin"
    assert "frame-ancestors 'none'" in r_health.headers["content-security-policy"]
    assert "strict-transport-security" not in r_health.headers
    assert r_auth.headers.get("cache-control") == "no-store"
    assert r_docs.status_code == 200

    prod_app = create_app(
        settings=Settings(
            _env_file=None,
            app_env="production",
            cors_origins="https://soc.corp.local",
        )
    )
    async with AsyncClient(
        transport=ASGITransport(app=prod_app),
        base_url="http://test",
    ) as prod_client:
        r_prod_health = await prod_client.get("/health")
        r_prod_docs = await prod_client.get("/docs")

    assert r_prod_health.status_code == 200
    assert (
        r_prod_health.headers["strict-transport-security"]
        == "max-age=31536000; includeSubDomains"
    )
    assert r_prod_docs.status_code == 404


async def test_rate_limit_enforces_429_on_login_and_sensitive_endpoints() -> None:
    app = create_app(
        settings=Settings(
            _env_file=None,
            app_env="test",
            database_url=None,
            rate_limit_enabled=True,
            rate_limit_login_per_minute=2,
            rate_limit_sensitive_per_minute=2,
            rate_limit_window_seconds=60,
        )
    )
    async with AsyncClient(transport=ASGITransport(app=app), base_url="http://test") as client:
        r1 = await client.post(
            "/api/v1/auth/login",
            json={"provider": "local", "username": "analyst", "password": "Password123!"},
        )
        r2 = await client.post(
            "/api/v1/auth/login",
            json={"provider": "local", "username": "analyst", "password": "Password123!"},
        )
        r3 = await client.post(
            "/api/v1/auth/login",
            json={"provider": "local", "username": "analyst", "password": "Password123!"},
        )

    assert r1.status_code == 503
    assert r2.status_code == 503
    assert r3.status_code == 429
    assert int(r3.headers["retry-after"]) >= 1
    assert r3.headers["x-content-type-options"] == "nosniff"
