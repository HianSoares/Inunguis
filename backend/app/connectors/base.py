"""Base connector with anti-SSRF validation, timeouts, exponential retry, CB, and write-back."""

import ipaddress
import json
import time
from abc import ABC, abstractmethod
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal
from urllib.parse import urlparse

import httpx
import structlog
from tenacity import AsyncRetrying, retry_if_exception_type, stop_after_attempt, wait_exponential

from app.core.config import Settings
from app.models.enums import SourceTool
from app.schemas.ocsf import NormalizedAlertInput
from app.services.normalizer import AlertNormalizer

logger = structlog.get_logger(__name__)

_TRANSIENT_STATUS_CODES: frozenset[int] = frozenset({429, 500, 502, 503, 504})
_BLOCKED_HOSTNAMES: frozenset[str] = frozenset(
    {
        "localhost",
        "metadata.google.internal",
        "metadata.goog",
    }
)
_BLOCKED_METADATA_IPS: frozenset[str] = frozenset(
    {
        "169.254.169.254",
        "100.100.100.200",
    }
)


def is_placeholder_or_empty(value: str | None) -> bool:
    """Return True if a connector setting is empty or still uses an example placeholder."""
    if value is None:
        return True
    cleaned = value.strip()
    if not cleaned:
        return True
    upper = cleaned.upper()
    if upper.startswith("CHANGE_ME"):
        return True
    return ".corp.example" in cleaned.lower()


def is_public_ip(value: str) -> bool:
    """Return True only when value is a valid globally routable IP address."""
    try:
        addr = ipaddress.ip_address(value.strip())
    except ValueError:
        return False

    return bool(
        addr.is_global
        and not addr.is_private
        and not addr.is_loopback
        and not addr.is_link_local
        and not addr.is_multicast
        and not addr.is_reserved
        and not addr.is_unspecified
    )


@dataclass(frozen=True, slots=True)
class WritebackResult:
    """Outcome of a best-effort remote alert/offense close operation."""

    status: Literal["success", "failed", "skipped"]
    source_tool: SourceTool
    external_alert_id: str
    http_status: int | None = None
    detail: str = ""


@dataclass(frozen=True, slots=True)
class ContainmentActionResult:
    """Outcome of a remote containment call (IP Reference Set or Endpoint Isolation)."""

    status: Literal["success", "failed", "simulated", "blocked"]
    source_tool: SourceTool
    action: Literal["block_ip", "isolate_endpoint"]
    target: str
    http_status: int | None = None
    detail: str = ""


class ConnectorError(Exception):
    """Base exception for SIEM/EDR/XDR connector errors."""

    def __init__(self, message: str, *, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


class SSRFValidationError(ConnectorError):
    """Raised when a configured connector URL violates anti-SSRF policy."""


class CircuitBreakerOpenError(ConnectorError):
    """Raised when the connector circuit breaker is open."""


class TransientConnectorError(ConnectorError):
    """Retryable upstream failure (timeout, connection error, 429/5xx)."""


class PermanentConnectorError(ConnectorError):
    """Non-retryable upstream failure (auth failure, 4xx, blocked redirect)."""


def validate_connector_url(raw_url: str, *, allow_http: bool = False) -> str:
    """Validate connector base URL to prevent SSRF and unsafe redirects."""
    candidate = raw_url.strip()
    if not candidate:
        raise SSRFValidationError("Connector base URL cannot be empty.")

    parsed = urlparse(candidate)
    scheme = parsed.scheme.lower()
    allowed_schemes = {"https", "http"} if allow_http else {"https"}
    if scheme not in allowed_schemes:
        raise SSRFValidationError(f"Unsupported connector URL scheme: {scheme!r}.")

    if parsed.username is not None or parsed.password is not None:
        raise SSRFValidationError("Embedded credentials in connector URL are forbidden.")

    hostname = (parsed.hostname or "").strip().lower()
    if not hostname:
        raise SSRFValidationError("Connector URL must specify a valid hostname.")

    if hostname in _BLOCKED_HOSTNAMES or hostname.endswith(".localhost"):
        raise SSRFValidationError(f"Blocked connector hostname: {hostname!r}.")

    try:
        ip = ipaddress.ip_address(hostname)
    except ValueError:
        ip = None

    if ip is not None and (
        ip.is_loopback
        or ip.is_link_local
        or ip.is_unspecified
        or ip.is_multicast
        or str(ip) in _BLOCKED_METADATA_IPS
    ):
        raise SSRFValidationError(f"Blocked connector IP address: {str(ip)!r}.")

    return candidate.rstrip("/")


class CircuitBreaker:
    """Thread-safe/async-friendly circuit breaker for external connector calls."""

    def __init__(
        self,
        *,
        failure_threshold: int = 3,
        recovery_timeout_seconds: float = 60.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._failure_threshold = failure_threshold
        self._recovery_timeout_seconds = recovery_timeout_seconds
        self._clock = clock
        self._failure_count = 0
        self._state: str = "closed"
        self._opened_at: float | None = None

    @property
    def state(self) -> str:
        """Return current circuit breaker state ('closed', 'open', or 'half_open')."""
        if (
            self._state == "open"
            and self._opened_at is not None
            and (self._clock() - self._opened_at) >= self._recovery_timeout_seconds
        ):
            return "half_open"
        return self._state

    def before_request(self) -> None:
        """Check circuit state before initiating an upstream HTTP call."""
        current = self.state
        if current == "open":
            raise CircuitBreakerOpenError("Connector circuit breaker is open.")
        if current == "half_open":
            self._state = "half_open"

    def record_success(self) -> None:
        """Reset failure tracking after a successful upstream call."""
        self._failure_count = 0
        self._state = "closed"
        self._opened_at = None

    def record_failure(self) -> None:
        """Increment failures and open circuit if threshold is reached."""
        self._failure_count += 1
        if self._state == "half_open" or self._failure_count >= self._failure_threshold:
            self._state = "open"
            self._opened_at = self._clock()


class BaseConnector(ABC):
    """Abstract resilient connector supporting live HTTP API and offline mock mode."""

    source_tool: SourceTool
    supports_state_reconciliation: bool = False
    supports_writeback: bool = False

    def __init__(
        self,
        settings: Settings,
        *,
        normalizer: AlertNormalizer | None = None,
        circuit_breaker: CircuitBreaker | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
        retry_attempts: int = 3,
        retry_base_wait: float = 0.2,
    ) -> None:
        self._settings = settings
        self._normalizer = normalizer or AlertNormalizer()
        self._circuit_breaker = circuit_breaker or CircuitBreaker()
        self._transport = transport
        self._retry_attempts = retry_attempts
        self._retry_base_wait = retry_base_wait

    def is_configured(self) -> bool:
        """Return True if connector is ready to execute (always True in mock mode)."""
        return self._settings.ingestion_mock_mode

    @abstractmethod
    def _get_base_url(self) -> str:
        """Return configured base URL for this source tool."""

    @abstractmethod
    async def _fetch_remote_items(self) -> list[dict[str, Any]]:
        """Fetch raw alert/offense records from the upstream REST API."""

    async def close_remote_alert(
        self,
        *,
        external_alert_id: str,
        resolution: str,
        reason: str,
        analyst: str,
    ) -> WritebackResult:
        """Close an alert/offense on the upstream tool when supported."""
        _ = (resolution, reason, analyst)
        return WritebackResult(
            status="skipped",
            source_tool=self.source_tool,
            external_alert_id=external_alert_id,
            detail=f"Write-back not supported for {self.source_tool.value}.",
        )

    def _mocks_path(self) -> Path:
        return Path(__file__).resolve().parent / "mocks" / f"{self.source_tool.value}.json"

    def _load_mock_items(self) -> list[dict[str, Any]]:
        mock_file = self._mocks_path()
        if not mock_file.is_file():
            raise ConnectorError(f"Mock fixture not found for {self.source_tool.value}.")
        raw_data = json.loads(mock_file.read_text(encoding="utf-8"))
        if not isinstance(raw_data, list):
            raise ConnectorError(f"Invalid mock fixture format for {self.source_tool.value}.")
        return [item for item in raw_data if isinstance(item, dict)]

    def _resolve_tls_verify(self) -> bool | str:
        ca_bundle = (self._settings.custom_ca_bundle_path or "").strip()
        if ca_bundle:
            return ca_bundle
        return self._settings.connector_tls_verify

    async def _request_response(
        self,
        method: str,
        path: str,
        *,
        headers: dict[str, str] | None = None,
        params: dict[str, str | int] | None = None,
        json_body: dict[str, Any] | list[Any] | None = None,
        auth: httpx.BasicAuth | None = None,
        timeout_seconds: float | None = None,
        retry_attempts: int | None = None,
    ) -> httpx.Response:
        """Execute an anti-SSRF hardened HTTP request and return the raw httpx.Response."""
        self._circuit_breaker.before_request()
        base_url = validate_connector_url(self._get_base_url())
        target_url = f"{base_url}/{path.lstrip('/')}"

        effective_timeout = (
            timeout_seconds
            if timeout_seconds is not None
            else self._settings.connector_http_timeout_seconds
        )
        effective_retries = (
            retry_attempts if retry_attempts is not None else self._retry_attempts
        )
        timeout = httpx.Timeout(effective_timeout)
        verify = self._resolve_tls_verify()

        client_kwargs: dict[str, Any] = {
            "timeout": timeout,
            "verify": verify,
            "follow_redirects": False,
        }
        if self._transport is not None:
            client_kwargs["transport"] = self._transport

        try:
            async with httpx.AsyncClient(**client_kwargs) as client:
                retrying = AsyncRetrying(
                    stop=stop_after_attempt(max(1, effective_retries)),
                    wait=wait_exponential(
                        multiplier=self._retry_base_wait,
                        min=0.0 if self._retry_base_wait == 0 else self._retry_base_wait,
                        max=2.0,
                    ),
                    retry=retry_if_exception_type(TransientConnectorError),
                    reraise=True,
                )
                async for attempt in retrying:
                    with attempt:
                        response = await self._send_once(
                            client,
                            method=method,
                            url=target_url,
                            headers=headers,
                            params=params,
                            json_body=json_body,
                            auth=auth,
                        )
        except TransientConnectorError:
            self._circuit_breaker.record_failure()
            raise

        self._circuit_breaker.record_success()
        return response

    async def _request_json(
        self,
        method: str,
        path: str,
        *,
        headers: dict[str, str] | None = None,
        params: dict[str, str | int] | None = None,
        json_body: dict[str, Any] | list[Any] | None = None,
        auth: httpx.BasicAuth | None = None,
        timeout_seconds: float | None = None,
        retry_attempts: int | None = None,
    ) -> Any:
        """Execute an anti-SSRF hardened HTTP request and decode its JSON body."""
        response = await self._request_response(
            method,
            path,
            headers=headers,
            params=params,
            json_body=json_body,
            auth=auth,
            timeout_seconds=timeout_seconds,
            retry_attempts=retry_attempts,
        )
        return response.json()

    async def _send_once(
        self,
        client: httpx.AsyncClient,
        *,
        method: str,
        url: str,
        headers: dict[str, str] | None,
        params: dict[str, str | int] | None,
        json_body: dict[str, Any] | list[Any] | None,
        auth: httpx.BasicAuth | None,
    ) -> httpx.Response:
        try:
            response = await client.request(
                method=method,
                url=url,
                headers=headers,
                params=params,
                json=json_body,
                auth=auth,
            )
        except (httpx.TimeoutException, httpx.ConnectError, httpx.RemoteProtocolError) as exc:
            logger.warning(
                "connector_transient_network_error",
                source_tool=self.source_tool.value,
                error_type=type(exc).__name__,
            )
            raise TransientConnectorError(
                f"Transient network error querying {self.source_tool.value}."
            ) from exc
        except httpx.HTTPError as exc:
            raise PermanentConnectorError(
                f"HTTP client error querying {self.source_tool.value}: {type(exc).__name__}"
            ) from exc

        if 300 <= response.status_code < 400:
            raise PermanentConnectorError(
                f"Redirect blocked for {self.source_tool.value} (HTTP {response.status_code}).",
                status_code=response.status_code,
            )
        if response.status_code in _TRANSIENT_STATUS_CODES:
            logger.warning(
                "connector_transient_http_status",
                source_tool=self.source_tool.value,
                status_code=response.status_code,
            )
            raise TransientConnectorError(
                f"Upstream {self.source_tool.value} returned HTTP {response.status_code}.",
                status_code=response.status_code,
            )
        if response.status_code >= 400:
            raise PermanentConnectorError(
                f"Upstream {self.source_tool.value} rejected request "
                f"(HTTP {response.status_code}).",
                status_code=response.status_code,
            )
        return response

    async def fetch_normalized_alerts(self) -> list[NormalizedAlertInput]:
        """Fetch raw items (from mock fixtures or upstream API) and normalize to OCSF-lite."""
        if self._settings.ingestion_mock_mode:
            raw_items = self._load_mock_items()
        else:
            raw_items = await self._fetch_remote_items()

        return [self._normalizer.normalize(self.source_tool, item) for item in raw_items]
