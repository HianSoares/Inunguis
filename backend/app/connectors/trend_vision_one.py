"""Trend Vision One XDR connector (Workbench Alerts API + offline mock support)."""

from typing import Any

from app.connectors.base import BaseConnector, PermanentConnectorError
from app.models.enums import SourceTool


class TrendVisionOneConnector(BaseConnector):
    """Connector for Trend Vision One Workbench Alerts (/v3.0/workbench/alerts)."""

    source_tool = SourceTool.TREND_VISION_ONE

    def _get_base_url(self) -> str:
        return (self._settings.trend_v1_base_url or "").strip()

    async def _fetch_remote_items(self) -> list[dict[str, Any]]:
        if self._settings.trend_v1_api_token is None:
            raise PermanentConnectorError("TREND_V1_API_TOKEN is required when mock mode is off.")
        token = self._settings.trend_v1_api_token.get_secret_value().strip()
        if not token:
            raise PermanentConnectorError("TREND_V1_API_TOKEN cannot be empty.")

        payload = await self._request_json(
            "GET",
            "/v3.0/workbench/alerts",
            headers={
                "Authorization": f"Bearer {token}",
                "Accept": "application/json",
            },
            params={"top": 50},
        )
        if not isinstance(payload, dict) or not isinstance(payload.get("items"), list):
            raise PermanentConnectorError("Unexpected Trend Vision One response format.")
        return [item for item in payload["items"] if isinstance(item, dict)]
