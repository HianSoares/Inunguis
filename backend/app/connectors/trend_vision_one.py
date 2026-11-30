"""Trend Vision One XDR connector (Workbench Alerts API + nextLink pagination + write-back)."""

from typing import Any
from urllib.parse import quote, urlparse

import structlog

from app.connectors.base import (
    BaseConnector,
    ConnectorError,
    ContainmentActionResult,
    PermanentConnectorError,
    WritebackResult,
    is_placeholder_or_empty,
    validate_connector_url,
)
from app.models.enums import SourceTool

logger = structlog.get_logger(__name__)

_TREND_PAGE_SIZE = 200
_TREND_MAX_PAGES = 50
_TREND_OPEN_FILTER = "investigationStatus eq 'New' or investigationStatus eq 'In Progress'"
_TREND_CLOSED_STATUSES: frozenset[str] = frozenset(
    {
        "closed",
        "resolved",
        "true positive",
        "false positive",
        "benign true positive",
    }
)
_TREND_RESOLUTION_MAP: dict[str, str] = {
    "true_positive": "True Positive",
    "false_positive": "False Positive",
    "benign_expected": "Benign True Positive",
    "expected_behavior": "Benign True Positive",
    "inconclusive": "Closed",
}


def _is_active_workbench_item(item: dict[str, Any]) -> bool:
    for field_name in ("investigationStatus", "status"):
        raw = item.get(field_name)
        if isinstance(raw, str) and raw.strip().lower() in _TREND_CLOSED_STATUSES:
            return False
    return True


class TrendVisionOneConnector(BaseConnector):
    """Connector for Trend Vision One Workbench Alerts (/v3.0/workbench/alerts)."""

    source_tool = SourceTool.TREND_VISION_ONE
    supports_state_reconciliation: bool = True
    supports_writeback: bool = True

    def _get_base_url(self) -> str:
        return (self._settings.trend_v1_base_url or "").strip()

    def is_configured(self) -> bool:
        """Return True when Trend V1 URL and API token are configured (or mock mode is on)."""
        if self._settings.ingestion_mock_mode:
            return True
        if is_placeholder_or_empty(self._get_base_url()):
            return False
        token = (
            self._settings.trend_v1_api_token.get_secret_value()
            if self._settings.trend_v1_api_token is not None
            else None
        )
        return not is_placeholder_or_empty(token)

    async def _fetch_remote_items(self) -> list[dict[str, Any]]:
        if self._settings.trend_v1_api_token is None:
            raise PermanentConnectorError(
                "TREND_V1_API_TOKEN is required when mock mode is off."
            )
        token = self._settings.trend_v1_api_token.get_secret_value().strip()
        if not token:
            raise PermanentConnectorError("TREND_V1_API_TOKEN cannot be empty.")

        headers = {
            "Authorization": f"Bearer {token}",
            "Accept": "application/json",
            "TMV1-Filter": _TREND_OPEN_FILTER,
        }

        base_url = validate_connector_url(self._get_base_url())
        base_parsed = urlparse(base_url)

        all_items: list[dict[str, Any]] = []
        seen_links: set[str] = set()
        next_path: str | None = "/v3.0/workbench/alerts"
        next_params: dict[str, str | int] | None = {"top": _TREND_PAGE_SIZE}

        for _ in range(_TREND_MAX_PAGES):
            if next_path is None:
                break
            payload = await self._request_json(
                "GET",
                next_path,
                headers=headers,
                params=next_params,
            )
            if not isinstance(payload, dict) or not isinstance(payload.get("items"), list):
                raise PermanentConnectorError("Unexpected Trend Vision One response format.")

            for raw_item in payload["items"]:
                if isinstance(raw_item, dict) and _is_active_workbench_item(raw_item):
                    all_items.append(raw_item)

            raw_next = payload.get("nextLink")
            if not isinstance(raw_next, str) or not raw_next.strip():
                break

            candidate = raw_next.strip()
            if candidate in seen_links:
                break
            seen_links.add(candidate)

            if candidate.startswith("/"):
                next_path = candidate
            else:
                validate_connector_url(candidate)
                parsed_next = urlparse(candidate)
                if (
                    parsed_next.scheme.lower() != base_parsed.scheme.lower()
                    or parsed_next.netloc.lower() != base_parsed.netloc.lower()
                ):
                    raise PermanentConnectorError(
                        "Trend Vision One nextLink host mismatch blocked."
                    )
                next_path = (
                    f"{parsed_next.path}?{parsed_next.query}"
                    if parsed_next.query
                    else parsed_next.path
                )
            next_params = None

        return all_items

    async def close_remote_alert(
        self,
        *,
        external_alert_id: str,
        resolution: str,
        reason: str,
        analyst: str,
    ) -> WritebackResult:
        """Close a Workbench alert in Trend Vision One via PATCH /v3.0/workbench/alerts/{id}."""
        _ = (reason, analyst)
        cleaned_id = external_alert_id.strip()
        if not cleaned_id:
            return WritebackResult(
                status="failed",
                source_tool=self.source_tool,
                external_alert_id=external_alert_id,
                detail="Trend Vision One alert identifier cannot be empty.",
            )

        if self._settings.trend_v1_api_token is None:
            return WritebackResult(
                status="failed",
                source_tool=self.source_tool,
                external_alert_id=external_alert_id,
                detail="TREND_V1_API_TOKEN is missing.",
            )
        token = self._settings.trend_v1_api_token.get_secret_value().strip()
        if not token:
            return WritebackResult(
                status="failed",
                source_tool=self.source_tool,
                external_alert_id=external_alert_id,
                detail="TREND_V1_API_TOKEN cannot be empty.",
            )

        mapped_status = _TREND_RESOLUTION_MAP.get(resolution.strip().lower(), "Closed")
        encoded_id = quote(cleaned_id, safe="")

        try:
            resp = await self._request_response(
                "PATCH",
                f"/v3.0/workbench/alerts/{encoded_id}",
                headers={
                    "Authorization": f"Bearer {token}",
                    "Accept": "application/json",
                    "Content-Type": "application/json",
                },
                json_body={
                    "status": "Closed",
                    "investigationStatus": mapped_status,
                },
                timeout_seconds=float(self._settings.writeback_timeout_seconds),
                retry_attempts=1,
            )
        except ConnectorError as exc:
            logger.warning(
                "trend_v1_writeback_failed",
                external_alert_id=external_alert_id,
                status_code=exc.status_code,
                error_type=type(exc).__name__,
            )
            return WritebackResult(
                status="failed",
                source_tool=self.source_tool,
                external_alert_id=external_alert_id,
                http_status=exc.status_code,
                detail=str(exc),
            )

        return WritebackResult(
            status="success",
            source_tool=self.source_tool,
            external_alert_id=external_alert_id,
            http_status=resp.status_code,
            detail=f"Alerta Workbench atualizado para '{mapped_status}'.",
        )

    async def isolate_endpoint(
        self,
        *,
        endpoint: str,
        reason: str,
        analyst: str,
    ) -> ContainmentActionResult:
        """Isolate a compromised host/endpoint via Trend Vision One Response API."""
        cleaned_endpoint = endpoint.strip()
        if not cleaned_endpoint:
            return ContainmentActionResult(
                status="failed",
                source_tool=self.source_tool,
                action="isolate_endpoint",
                target="",
                detail="Endpoint name/GUID cannot be empty.",
            )

        if self._settings.trend_v1_api_token is None:
            return ContainmentActionResult(
                status="failed",
                source_tool=self.source_tool,
                action="isolate_endpoint",
                target=cleaned_endpoint,
                detail="TREND_V1_API_TOKEN is missing.",
            )
        token = self._settings.trend_v1_api_token.get_secret_value().strip()
        if not token or is_placeholder_or_empty(token):
            return ContainmentActionResult(
                status="failed",
                source_tool=self.source_tool,
                action="isolate_endpoint",
                target=cleaned_endpoint,
                detail="TREND_V1_API_TOKEN cannot be empty or placeholder.",
            )

        description = f"[Inunguis SOAR] {analyst}: {reason.strip()}"[:256]
        timeout_sec = float(self._settings.containment_timeout_seconds)
        try:
            resp = await self._request_response(
                "POST",
                "/v3.0/response/endpoints/isolate",
                headers={
                    "Authorization": f"Bearer {token}",
                    "Accept": "application/json",
                    "Content-Type": "application/json",
                },
                json_body=[
                    {
                        "endpointName": cleaned_endpoint,
                        "description": description,
                    }
                ],
                timeout_seconds=timeout_sec,
                retry_attempts=1,
            )
        except ConnectorError as exc:
            logger.warning(
                "trend_v1_containment_isolate_failed",
                status_code=exc.status_code,
                error_type=type(exc).__name__,
            )
            return ContainmentActionResult(
                status="failed",
                source_tool=self.source_tool,
                action="isolate_endpoint",
                target=cleaned_endpoint,
                http_status=exc.status_code,
                detail=str(exc),
            )

        return ContainmentActionResult(
            status="success",
            source_tool=self.source_tool,
            action="isolate_endpoint",
            target=cleaned_endpoint,
            http_status=resp.status_code,
            detail=f"Solicitado isolamento do endpoint '{cleaned_endpoint}' no Trend Vision One.",
        )
