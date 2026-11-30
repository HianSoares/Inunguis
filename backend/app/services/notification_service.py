"""Surgical alerting service for Microsoft Teams (Adaptive Cards) and Telegram."""

import html
import re
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Any, Literal

import httpx
import structlog
from redis.asyncio import Redis
from redis.exceptions import RedisError

from app.connectors.base import SSRFValidationError, is_placeholder_or_empty, validate_connector_url
from app.core.config import Settings

logger = structlog.get_logger(__name__)

_NOTIFICATION_TIMEOUT_SECONDS = 5.0
_DEDUP_TTL_SECONDS = 86400
_TELEGRAM_TOKEN_RE = re.compile(r"^[0-9]+:[A-Za-z0-9_-]+$")
_SEVERITY_RANK: dict[str, int] = {
    "info": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "critical": 4,
}


@dataclass(frozen=True, slots=True)
class NotificationChannelOutcome:
    """Result for a single outbound notification channel delivery attempt."""

    channel: Literal["teams", "telegram"]
    status: Literal["sent", "failed", "skipped"]
    detail: str = ""


@dataclass(frozen=True, slots=True)
class NotificationDispatchResult:
    """Summary of an alert or cross-tool incident notification dispatch."""

    entity_type: Literal["alert", "incident"]
    entity_id: str
    deduplicated: bool
    outcomes: tuple[NotificationChannelOutcome, ...]


def _build_dedup_key(entity_type: Literal["alert", "incident"], entity_id: str) -> str:
    return f"inunguis:notif:sent:{entity_type}:{entity_id}"


def _format_source_label(source_tools: Sequence[str]) -> str:
    labels = {
        "qradar": "IBM QRadar",
        "trend_vision_one": "Trend Vision One",
        "wazuh": "Wazuh",
    }
    return ", ".join(labels.get(tool, tool) for tool in source_tools) or "Desconhecida"


class NotificationService:
    """Resilient Teams & Telegram dispatcher with Redis 24h anti-fatigue deduplication."""

    def __init__(
        self,
        settings: Settings,
        *,
        redis_client: Redis | None = None,
        transport: httpx.AsyncBaseTransport | None = None,
    ) -> None:
        self._settings = settings
        self._redis = redis_client
        self._transport = transport

    def _resolve_tls_verify(self) -> bool | str:
        ca_bundle = (self._settings.custom_ca_bundle_path or "").strip()
        if ca_bundle:
            return ca_bundle
        return self._settings.connector_tls_verify

    def _build_link(self, path: str) -> str:
        base = self._settings.inunguis_public_url.strip().rstrip("/") or "http://localhost:3000"
        return f"{base}/{path.lstrip('/')}"

    def _meets_severity_threshold(self, severity: str) -> bool:
        min_sev = self._settings.notifications_min_severity.strip().lower()
        min_rank = _SEVERITY_RANK.get(min_sev, 4)
        actual_rank = _SEVERITY_RANK.get(severity.strip().lower(), 0)
        return actual_rank >= min_rank

    async def _acquire_dedup_slot(
        self,
        entity_type: Literal["alert", "incident"],
        entity_id: str,
    ) -> bool:
        """Return True if notification should proceed, False if already sent within 24h."""
        if self._redis is None:
            return True
        dedup_key = _build_dedup_key(entity_type, entity_id)
        try:
            acquired = await self._redis.set(
                dedup_key,
                "1",
                nx=True,
                ex=_DEDUP_TTL_SECONDS,
            )
        except RedisError as exc:
            logger.warning(
                "notification_dedup_redis_error",
                entity_type=entity_type,
                entity_id=entity_id,
                error_type=type(exc).__name__,
            )
            return True
        return bool(acquired)

    async def _post_json(self, url: str, payload: dict[str, Any], channel: str) -> tuple[bool, str]:
        client_kwargs: dict[str, Any] = {
            "timeout": httpx.Timeout(_NOTIFICATION_TIMEOUT_SECONDS),
            "verify": self._resolve_tls_verify(),
            "follow_redirects": False,
        }
        if self._transport is not None:
            client_kwargs["transport"] = self._transport

        try:
            async with httpx.AsyncClient(**client_kwargs) as client:
                response = await client.post(url, json=payload)
        except (httpx.TimeoutException, httpx.HTTPError) as exc:
            logger.warning(
                "notification_delivery_error",
                channel=channel,
                error_type=type(exc).__name__,
            )
            return False, f"Network/timeout error ({type(exc).__name__})"

        if response.status_code >= 400:
            logger.warning(
                "notification_delivery_rejected",
                channel=channel,
                status_code=response.status_code,
            )
            return False, f"HTTP {response.status_code}"

        return True, f"HTTP {response.status_code}"

    async def _send_teams_card(
        self,
        *,
        heading: str,
        title: str,
        severity: str,
        risk_score: int,
        sources: Sequence[str],
        entities: Sequence[str],
        link_url: str,
    ) -> NotificationChannelOutcome:
        raw_webhook = (
            self._settings.teams_webhook_url.get_secret_value()
            if self._settings.teams_webhook_url is not None
            else ""
        )
        if is_placeholder_or_empty(raw_webhook):
            return NotificationChannelOutcome(
                channel="teams",
                status="skipped",
                detail="TEAMS_WEBHOOK_URL not configured.",
            )

        try:
            validated_url = validate_connector_url(raw_webhook)
        except SSRFValidationError as exc:
            logger.warning("notification_teams_ssrf_blocked", detail=str(exc))
            return NotificationChannelOutcome(
                channel="teams",
                status="failed",
                detail=str(exc),
            )

        entities_str = ", ".join(entities[:6]) if entities else "Nenhuma"
        card_payload: dict[str, Any] = {
            "type": "message",
            "attachments": [
                {
                    "contentType": "application/vnd.microsoft.card.adaptive",
                    "contentUrl": None,
                    "content": {
                        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                        "type": "AdaptiveCard",
                        "version": "1.4",
                        "body": [
                            {
                                "type": "TextBlock",
                                "size": "Medium",
                                "weight": "Bolder",
                                "text": f"[Inunguis SOAR] {heading}",
                                "wrap": True,
                            },
                            {
                                "type": "TextBlock",
                                "text": title,
                                "wrap": True,
                                "isSubtle": False,
                            },
                            {
                                "type": "FactSet",
                                "facts": [
                                    {"title": "Severidade", "value": severity.upper()},
                                    {"title": "Risk Score", "value": str(risk_score)},
                                    {"title": "Fonte(s)", "value": _format_source_label(sources)},
                                    {"title": "Entidades", "value": entities_str},
                                ],
                            },
                        ],
                        "actions": [
                            {
                                "type": "Action.OpenUrl",
                                "title": "Inspecionar no Inunguis SOAR",
                                "url": link_url,
                            }
                        ],
                    },
                }
            ],
        }
        ok, detail = await self._post_json(validated_url, card_payload, "teams")
        return NotificationChannelOutcome(
            channel="teams",
            status="sent" if ok else "failed",
            detail=detail,
        )

    async def _send_telegram_message(
        self,
        *,
        heading: str,
        title: str,
        severity: str,
        risk_score: int,
        sources: Sequence[str],
        entities: Sequence[str],
        link_url: str,
    ) -> NotificationChannelOutcome:
        raw_token = (
            self._settings.telegram_bot_token.get_secret_value().strip()
            if self._settings.telegram_bot_token is not None
            else ""
        )
        chat_id = (self._settings.telegram_chat_id or "").strip()
        if not raw_token or not chat_id or is_placeholder_or_empty(raw_token):
            return NotificationChannelOutcome(
                channel="telegram",
                status="skipped",
                detail="TELEGRAM_BOT_TOKEN or TELEGRAM_CHAT_ID not configured.",
            )

        if _TELEGRAM_TOKEN_RE.fullmatch(raw_token) is None:
            return NotificationChannelOutcome(
                channel="telegram",
                status="failed",
                detail="Invalid TELEGRAM_BOT_TOKEN format.",
            )

        entities_str = ", ".join(entities[:6]) if entities else "Nenhuma"
        text_html = (
            f"<b>[Inunguis SOAR] {html.escape(heading)}</b>\n"
            f"<b>Título:</b> {html.escape(title)}\n"
            f"<b>Severidade:</b> {html.escape(severity.upper())} | "
            f"<b>Risk Score:</b> <code>{risk_score}</code>\n"
            f"<b>Fonte(s):</b> {html.escape(_format_source_label(sources))}\n"
            f"<b>Entidades:</b> <code>{html.escape(entities_str)}</code>\n"
            f"<a href=\"{html.escape(link_url, quote=True)}\">Abrir no Inunguis SOAR</a>"
        )
        api_url = f"https://api.telegram.org/bot{raw_token}/sendMessage"
        payload = {
            "chat_id": chat_id,
            "text": text_html,
            "parse_mode": "HTML",
            "disable_web_page_preview": True,
        }
        ok, detail = await self._post_json(api_url, payload, "telegram")
        return NotificationChannelOutcome(
            channel="telegram",
            status="sent" if ok else "failed",
            detail=detail,
        )

    async def _dispatch_all_channels(
        self,
        *,
        heading: str,
        title: str,
        severity: str,
        risk_score: int,
        sources: Sequence[str],
        entities: Sequence[str],
        link_url: str,
    ) -> tuple[NotificationChannelOutcome, ...]:
        teams_res = await self._send_teams_card(
            heading=heading,
            title=title,
            severity=severity,
            risk_score=risk_score,
            sources=sources,
            entities=entities,
            link_url=link_url,
        )
        telegram_res = await self._send_telegram_message(
            heading=heading,
            title=title,
            severity=severity,
            risk_score=risk_score,
            sources=sources,
            entities=entities,
            link_url=link_url,
        )
        return (teams_res, telegram_res)

    async def notify_alert(
        self,
        *,
        alert_id: str,
        title: str,
        severity: str,
        risk_score: int,
        source_tool: str,
        entities: Sequence[str],
    ) -> NotificationDispatchResult:
        """Notify Teams/Telegram for a newly ingested high/critical alert (24h deduplicated)."""
        if not self._meets_severity_threshold(severity):
            return NotificationDispatchResult(
                entity_type="alert",
                entity_id=alert_id,
                deduplicated=False,
                outcomes=(),
            )

        if not await self._acquire_dedup_slot("alert", alert_id):
            return NotificationDispatchResult(
                entity_type="alert",
                entity_id=alert_id,
                deduplicated=True,
                outcomes=(),
            )

        link = self._build_link(f"/inbox/{alert_id}")
        outcomes = await self._dispatch_all_channels(
            heading=f"Alerta {severity.upper()} Detectado",
            title=title,
            severity=severity,
            risk_score=risk_score,
            sources=[source_tool],
            entities=entities,
            link_url=link,
        )
        return NotificationDispatchResult(
            entity_type="alert",
            entity_id=alert_id,
            deduplicated=False,
            outcomes=outcomes,
        )

    async def notify_incident(
        self,
        *,
        incident_id: str,
        title: str,
        risk_score_max: int,
        source_tools: Sequence[str],
        entities: Sequence[str],
    ) -> NotificationDispatchResult:
        """Notify Teams/Telegram for a correlated cross-tool incident (2+ distinct sources)."""
        if len(set(source_tools)) < 2:
            return NotificationDispatchResult(
                entity_type="incident",
                entity_id=incident_id,
                deduplicated=False,
                outcomes=(),
            )

        if not await self._acquire_dedup_slot("incident", incident_id):
            return NotificationDispatchResult(
                entity_type="incident",
                entity_id=incident_id,
                deduplicated=True,
                outcomes=(),
            )

        severity = "critical" if risk_score_max >= 80 else "high"
        link = self._build_link(f"/incidents/{incident_id}")
        outcomes = await self._dispatch_all_channels(
            heading="Incidente Correlacionado Cross-Tool",
            title=title,
            severity=severity,
            risk_score=risk_score_max,
            sources=list(source_tools),
            entities=entities,
            link_url=link,
        )
        return NotificationDispatchResult(
            entity_type="incident",
            entity_id=incident_id,
            deduplicated=False,
            outcomes=outcomes,
        )

    async def send_test_notification(
        self,
        *,
        requested_by: str,
    ) -> tuple[NotificationChannelOutcome, ...]:
        """Dispatch an on-demand test notification without 24h Redis deduplication."""
        link = self._build_link("/inbox")
        return await self._dispatch_all_channels(
            heading="Teste de Conectividade de Notificações",
            title=f"Disparo manual solicitado pelo administrador '{requested_by}'.",
            severity="info",
            risk_score=0,
            sources=["inunguis_soar"],
            entities=["admin_test"],
            link_url=link,
        )
