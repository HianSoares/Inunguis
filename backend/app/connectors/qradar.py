"""IBM QRadar SIEM connector (Offenses API + offline mock support)."""

from typing import Any

from app.connectors.base import BaseConnector, PermanentConnectorError
from app.models.enums import SourceTool


class QRadarConnector(BaseConnector):
    """Connector for IBM QRadar Offenses API (/api/siem/offenses)."""

    source_tool = SourceTool.QRADAR

    def _get_base_url(self) -> str:
        return (self._settings.qradar_base_url or "").strip()

    async def _fetch_remote_items(self) -> list[dict[str, Any]]:
        if self._settings.qradar_sec_token is None:
            raise PermanentConnectorError("QRADAR_SEC_TOKEN is required when mock mode is off.")
        token = self._settings.qradar_sec_token.get_secret_value().strip()
        if not token:
            raise PermanentConnectorError("QRADAR_SEC_TOKEN cannot be empty.")

        payload = await self._request_json(
            "GET",
            "/api/siem/offenses",
            headers={
                "SEC": token,
                "Accept": "application/json",
                "Version": "19.0",
            },
            params={"filter": "status=OPEN", "Range": "items=0-49"},
        )
        if not isinstance(payload, list):
            raise PermanentConnectorError("Unexpected QRadar response format (expected list).")
        return [item for item in payload if isinstance(item, dict)]
