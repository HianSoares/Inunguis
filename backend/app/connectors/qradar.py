"""IBM QRadar SIEM connector (Offenses API + paginated Range fetching + mock support)."""

from typing import Any

from app.connectors.base import (
    BaseConnector,
    PermanentConnectorError,
    is_placeholder_or_empty,
)
from app.models.enums import SourceTool

_QRADAR_PAGE_SIZE = 200
_QRADAR_MAX_PAGES = 50


class QRadarConnector(BaseConnector):
    """Connector for IBM QRadar Offenses API (/api/siem/offenses)."""

    source_tool = SourceTool.QRADAR
    supports_state_reconciliation: bool = True

    def _get_base_url(self) -> str:
        return (self._settings.qradar_base_url or "").strip()

    def is_configured(self) -> bool:
        """Return True when QRadar URL and SEC token are configured (or mock mode is on)."""
        if self._settings.ingestion_mock_mode:
            return True
        if is_placeholder_or_empty(self._get_base_url()):
            return False
        token = (
            self._settings.qradar_sec_token.get_secret_value()
            if self._settings.qradar_sec_token is not None
            else None
        )
        return not is_placeholder_or_empty(token)

    async def _fetch_remote_items(self) -> list[dict[str, Any]]:
        if self._settings.qradar_sec_token is None:
            raise PermanentConnectorError("QRADAR_SEC_TOKEN is required when mock mode is off.")
        token = self._settings.qradar_sec_token.get_secret_value().strip()
        if not token:
            raise PermanentConnectorError("QRADAR_SEC_TOKEN cannot be empty.")

        all_items: list[dict[str, Any]] = []
        offset = 0

        for _ in range(_QRADAR_MAX_PAGES):
            end = offset + _QRADAR_PAGE_SIZE - 1
            payload = await self._request_json(
                "GET",
                "/api/siem/offenses",
                headers={
                    "SEC": token,
                    "Accept": "application/json",
                    "Version": "19.0",
                    "Range": f"items={offset}-{end}",
                },
                params={"filter": "status=OPEN"},
            )
            if not isinstance(payload, list):
                raise PermanentConnectorError(
                    "Unexpected QRadar response format (expected list)."
                )
            batch = [item for item in payload if isinstance(item, dict)]
            all_items.extend(batch)
            if len(batch) < _QRADAR_PAGE_SIZE:
                break
            offset += _QRADAR_PAGE_SIZE

        return all_items
