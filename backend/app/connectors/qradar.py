"""IBM QRadar SIEM connector (Offenses API + paginated Range fetching + write-back)."""

import re
from typing import Any
from urllib.parse import quote

import structlog

from app.connectors.base import (
    BaseConnector,
    ConnectorError,
    ContainmentActionResult,
    PermanentConnectorError,
    WritebackResult,
    is_placeholder_or_empty,
    is_public_ip,
)
from app.models.enums import SourceTool

logger = structlog.get_logger(__name__)

_QRADAR_PAGE_SIZE = 200
_QRADAR_MAX_PAGES = 50
_QRADAR_OFFENSE_ID_RE = re.compile(r"^(?:QR-OFF-)?(\d+)$")
_RESOLUTION_ALIASES: dict[str, str] = {
    "benign_expected": "expected_behavior",
    "expected_behavior": "benign_expected",
}


class QRadarConnector(BaseConnector):
    """Connector for IBM QRadar Offenses API (/api/siem/offenses)."""

    source_tool = SourceTool.QRADAR
    supports_state_reconciliation: bool = True
    supports_writeback: bool = True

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

    def _resolve_closing_reason_id(self, resolution: str) -> int:
        reason_map = self._settings.qradar_closing_reason_map
        normalized = resolution.strip().lower()
        if normalized in reason_map:
            return reason_map[normalized]
        alias = _RESOLUTION_ALIASES.get(normalized)
        if alias is not None and alias in reason_map:
            return reason_map[alias]
        return self._settings.qradar_default_closing_reason_id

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

    async def close_remote_alert(
        self,
        *,
        external_alert_id: str,
        resolution: str,
        reason: str,
        analyst: str,
    ) -> WritebackResult:
        """Close an offense on IBM QRadar and attach a best-effort triage note."""
        match = _QRADAR_OFFENSE_ID_RE.fullmatch(external_alert_id.strip())
        if match is None:
            return WritebackResult(
                status="failed",
                source_tool=self.source_tool,
                external_alert_id=external_alert_id,
                detail="Invalid QRadar offense identifier format.",
            )
        offense_id = match.group(1)

        if self._settings.qradar_sec_token is None:
            return WritebackResult(
                status="failed",
                source_tool=self.source_tool,
                external_alert_id=external_alert_id,
                detail="QRADAR_SEC_TOKEN is missing.",
            )
        token = self._settings.qradar_sec_token.get_secret_value().strip()
        if not token:
            return WritebackResult(
                status="failed",
                source_tool=self.source_tool,
                external_alert_id=external_alert_id,
                detail="QRADAR_SEC_TOKEN cannot be empty.",
            )

        headers = {
            "SEC": token,
            "Accept": "application/json",
            "Version": "19.0",
        }
        closing_reason_id = self._resolve_closing_reason_id(resolution)
        timeout_sec = float(self._settings.writeback_timeout_seconds)

        try:
            close_resp = await self._request_response(
                "POST",
                f"/api/siem/offenses/{offense_id}",
                headers=headers,
                params={
                    "status": "CLOSED",
                    "closing_reason_id": closing_reason_id,
                },
                timeout_seconds=timeout_sec,
                retry_attempts=1,
            )
        except ConnectorError as exc:
            logger.warning(
                "qradar_writeback_failed",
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

        note_text = f"[Inunguis SOAR] Fechado por {analyst} ({resolution}): {reason}"[:2000]
        try:
            await self._request_response(
                "POST",
                f"/api/siem/offenses/{offense_id}/notes",
                headers=headers,
                params={"note_text": note_text},
                timeout_seconds=timeout_sec,
                retry_attempts=1,
            )
        except ConnectorError as exc:
            logger.warning(
                "qradar_writeback_note_failed",
                external_alert_id=external_alert_id,
                status_code=exc.status_code,
                error_type=type(exc).__name__,
            )

        return WritebackResult(
            status="success",
            source_tool=self.source_tool,
            external_alert_id=external_alert_id,
            http_status=close_resp.status_code,
            detail=(
                f"Offense {offense_id} fechada no QRadar "
                f"(closing_reason_id={closing_reason_id})."
            ),
        )

    async def block_ip_in_reference_set(
        self,
        *,
        ip: str,
        reason: str,
        analyst: str,
    ) -> ContainmentActionResult:
        """Add a validated public IP to the configured QRadar Reference Set blocklist."""
        _ = (reason, analyst)
        cleaned_ip = ip.strip()
        if not is_public_ip(cleaned_ip):
            return ContainmentActionResult(
                status="blocked",
                source_tool=self.source_tool,
                action="block_ip",
                target=cleaned_ip,
                detail=(
                    "Bloqueado pela proteção anti-auto-DoS: "
                    "IP privado, reservado, loopback ou inválido."
                ),
            )

        if self._settings.qradar_sec_token is None:
            return ContainmentActionResult(
                status="failed",
                source_tool=self.source_tool,
                action="block_ip",
                target=cleaned_ip,
                detail="QRADAR_SEC_TOKEN is missing.",
            )
        token = self._settings.qradar_sec_token.get_secret_value().strip()
        if not token or is_placeholder_or_empty(token):
            return ContainmentActionResult(
                status="failed",
                source_tool=self.source_tool,
                action="block_ip",
                target=cleaned_ip,
                detail="QRADAR_SEC_TOKEN cannot be empty or placeholder.",
            )

        ref_set = self._settings.qradar_blocklist_reference_set.strip()
        if not ref_set:
            return ContainmentActionResult(
                status="failed",
                source_tool=self.source_tool,
                action="block_ip",
                target=cleaned_ip,
                detail="QRADAR_BLOCKLIST_REFERENCE_SET is empty.",
            )

        encoded_set = quote(ref_set, safe="")
        timeout_sec = float(self._settings.containment_timeout_seconds)
        try:
            resp = await self._request_response(
                "POST",
                f"/api/reference_data/sets/{encoded_set}",
                headers={
                    "SEC": token,
                    "Accept": "application/json",
                    "Version": "19.0",
                },
                params={
                    "value": cleaned_ip,
                    "source": "Inunguis SOAR",
                },
                timeout_seconds=timeout_sec,
                retry_attempts=1,
            )
        except ConnectorError as exc:
            logger.warning(
                "qradar_containment_block_ip_failed",
                status_code=exc.status_code,
                error_type=type(exc).__name__,
            )
            return ContainmentActionResult(
                status="failed",
                source_tool=self.source_tool,
                action="block_ip",
                target=cleaned_ip,
                http_status=exc.status_code,
                detail=str(exc),
            )

        return ContainmentActionResult(
            status="success",
            source_tool=self.source_tool,
            action="block_ip",
            target=cleaned_ip,
            http_status=resp.status_code,
            detail=f"IP {cleaned_ip} adicionado ao Reference Set '{ref_set}' no QRadar.",
        )
