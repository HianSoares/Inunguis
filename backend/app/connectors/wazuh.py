"""Wazuh Indexer connector (_search API with search_after pagination + offline mock)."""

from typing import Any

import httpx

from app.connectors.base import (
    BaseConnector,
    PermanentConnectorError,
    is_placeholder_or_empty,
)
from app.models.enums import SourceTool

_WAZUH_PAGE_SIZE = 200
_WAZUH_MAX_PAGES = 25


class WazuhConnector(BaseConnector):
    """Connector for Wazuh Indexer OpenSearch API (/wazuh-alerts-*/_search)."""

    source_tool = SourceTool.WAZUH
    supports_state_reconciliation: bool = False

    def _get_base_url(self) -> str:
        return (self._settings.wazuh_indexer_url or "").strip()

    def is_configured(self) -> bool:
        """Return True when Wazuh Indexer URL and credentials are configured (or mock mode)."""
        if self._settings.ingestion_mock_mode:
            return True
        if is_placeholder_or_empty(self._get_base_url()):
            return False
        if is_placeholder_or_empty(self._settings.wazuh_indexer_user):
            return False
        password = (
            self._settings.wazuh_indexer_password.get_secret_value()
            if self._settings.wazuh_indexer_password is not None
            else None
        )
        return not is_placeholder_or_empty(password)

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

        min_level = max(1, int(self._settings.wazuh_min_rule_level))
        lookback_hours = max(1, int(self._settings.wazuh_lookback_hours))
        auth = httpx.BasicAuth(username=username, password=password)
        headers = {"Accept": "application/json", "Content-Type": "application/json"}

        items: list[dict[str, Any]] = []
        search_after: list[Any] | None = None

        for _page in range(_WAZUH_MAX_PAGES):
            query_body: dict[str, Any] = {
                "size": _WAZUH_PAGE_SIZE,
                "sort": [
                    {"timestamp": {"order": "desc"}},
                    {"_id": {"order": "desc"}},
                ],
                "query": {
                    "bool": {
                        "filter": [
                            {"range": {"timestamp": {"gte": f"now-{lookback_hours}h/h"}}},
                            {"range": {"rule.level": {"gte": min_level}}},
                        ]
                    }
                },
            }
            if search_after is not None:
                query_body["search_after"] = search_after

            payload = await self._request_json(
                "POST",
                "/wazuh-alerts-*/_search",
                headers=headers,
                auth=auth,
                json_body=query_body,
            )
            hits_obj = payload.get("hits") if isinstance(payload, dict) else None
            hit_list = hits_obj.get("hits") if isinstance(hits_obj, dict) else None
            if not isinstance(hit_list, list):
                raise PermanentConnectorError("Unexpected Wazuh Indexer response format.")

            for hit in hit_list:
                if not isinstance(hit, dict):
                    continue
                source = hit.get("_source")
                if isinstance(source, dict):
                    merged = dict(source)
                    if "id" not in merged and hit.get("_id") is not None:
                        merged["id"] = hit["_id"]
                    items.append(merged)

            if len(hit_list) < _WAZUH_PAGE_SIZE:
                break

            last_hit = hit_list[-1]
            next_sort = last_hit.get("sort") if isinstance(last_hit, dict) else None
            if not isinstance(next_sort, list) or not next_sort:
                break
            search_after = next_sort

        return items
