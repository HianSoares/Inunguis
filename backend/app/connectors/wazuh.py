"""Wazuh Indexer connector (_search API + offline mock support)."""

from typing import Any

import httpx

from app.connectors.base import BaseConnector, PermanentConnectorError
from app.models.enums import SourceTool


class WazuhConnector(BaseConnector):
    """Connector for Wazuh Indexer alert queries (/wazuh-alerts-*/_search)."""

    source_tool = SourceTool.WAZUH

    def _get_base_url(self) -> str:
        return (self._settings.wazuh_indexer_url or "").strip()

    async def _fetch_remote_items(self) -> list[dict[str, Any]]:
        username = (self._settings.wazuh_indexer_user or "").strip()
        password_secret = self._settings.wazuh_indexer_password
        if not username or password_secret is None:
            raise PermanentConnectorError(
                "WAZUH_INDEXER_USER and WAZUH_INDEXER_PASSWORD are required when mock mode is off."
            )
        password = password_secret.get_secret_value().strip()
        if not password:
            raise PermanentConnectorError("WAZUH_INDEXER_PASSWORD cannot be empty.")

        payload = await self._request_json(
            "POST",
            "/wazuh-alerts-*/_search",
            headers={"Accept": "application/json", "Content-Type": "application/json"},
            auth=httpx.BasicAuth(username=username, password=password),
            json_body={
                "size": 50,
                "sort": [{"timestamp": {"order": "desc"}}],
                "query": {"range": {"rule.level": {"gte": 3}}},
            },
        )
        hits_obj = payload.get("hits") if isinstance(payload, dict) else None
        hit_list = hits_obj.get("hits") if isinstance(hits_obj, dict) else None
        if not isinstance(hit_list, list):
            raise PermanentConnectorError("Unexpected Wazuh Indexer response format.")

        items: list[dict[str, Any]] = []
        for hit in hit_list:
            if not isinstance(hit, dict):
                continue
            source = hit.get("_source")
            if isinstance(source, dict):
                merged = dict(source)
                if "id" not in merged and hit.get("_id") is not None:
                    merged["id"] = hit["_id"]
                items.append(merged)
        return items
