"""SIEM/EDR/XDR connectors package."""

from app.connectors.base import (
    BaseConnector,
    CircuitBreaker,
    CircuitBreakerOpenError,
    ConnectorError,
    ContainmentActionResult,
    PermanentConnectorError,
    SSRFValidationError,
    TransientConnectorError,
    WritebackResult,
    validate_connector_url,
)
from app.connectors.qradar import QRadarConnector
from app.connectors.trend_vision_one import TrendVisionOneConnector
from app.connectors.wazuh import WazuhConnector
from app.core.config import Settings


def build_connectors(settings: Settings) -> list[BaseConnector]:
    """Instantiate all official Inunguis SOAR connectors with shared settings."""
    return [
        QRadarConnector(settings=settings),
        TrendVisionOneConnector(settings=settings),
        WazuhConnector(settings=settings),
    ]


__all__ = [
    "BaseConnector",
    "CircuitBreaker",
    "CircuitBreakerOpenError",
    "ConnectorError",
    "ContainmentActionResult",
    "PermanentConnectorError",
    "QRadarConnector",
    "SSRFValidationError",
    "TransientConnectorError",
    "TrendVisionOneConnector",
    "WazuhConnector",
    "WritebackResult",
    "build_connectors",
    "validate_connector_url",
]
