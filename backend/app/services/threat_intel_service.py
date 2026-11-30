"""Threat Intelligence enrichment service with strict private-IP blocking and 24h Redis cache."""

import ipaddress
import json
from collections.abc import Sequence
from typing import Any, Literal
from urllib.parse import quote

import httpx
import structlog
from redis.asyncio import Redis
from redis.exceptions import RedisError

from app.connectors.base import is_placeholder_or_empty
from app.core.config import Settings
from app.models.enums import EntityType

logger = structlog.get_logger(__name__)

_SUPPORTED_TI_TYPES: frozenset[EntityType] = frozenset(
    {
        EntityType.IP,
        EntityType.DOMAIN,
        EntityType.HASH_SHA256,
        EntityType.HASH_MD5,
    }
)
_INTERNAL_DOMAIN_SUFFIXES: tuple[str, ...] = (
    ".local",
    ".internal",
    ".localhost",
    ".lan",
    ".home",
    ".corp.example",
)

IocVerdict = Literal["malicious", "suspicious", "benign", "clean", "skipped"]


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


def is_public_domain(value: str) -> bool:
    """Return True when value looks like an external routable domain name."""
    cleaned = value.strip().lower().rstrip(".")
    if not cleaned or "." not in cleaned or " " in cleaned or "/" in cleaned:
        return False
    try:
        ipaddress.ip_address(cleaned)
        return False
    except ValueError:
        pass
    return not any(
        cleaned == suffix.lstrip(".") or cleaned.endswith(suffix)
        for suffix in _INTERNAL_DOMAIN_SUFFIXES
    )


def _is_valid_hash(entity_type: EntityType, value: str) -> bool:
    cleaned = value.strip().lower()
    expected_len = 64 if entity_type == EntityType.HASH_SHA256 else 32
    if len(cleaned) != expected_len:
        return False
    return all(ch in "0123456789abcdef" for ch in cleaned)


def _ti_cache_key(provider: str, ioc_type: str, ioc_value: str) -> str:
    return f"inunguis:ti:{provider}:{ioc_type}:{ioc_value.strip().lower()}"


class ThreatIntelService:
    """Pluggable Threat Intelligence enricher (AbuseIPDB, VirusTotal, GreyNoise)."""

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

    @staticmethod
    def _extract_secret(secret_obj: Any) -> str:
        if secret_obj is None:
            return ""
        raw = str(secret_obj.get_secret_value()).strip()
        return "" if is_placeholder_or_empty(raw) else raw

    async def _cache_get(self, key: str) -> dict[str, Any] | None:
        if self._redis is None:
            return None
        try:
            raw = await self._redis.get(key)
        except (RedisError, OSError) as exc:
            logger.warning("threat_intel_cache_read_error", error_type=type(exc).__name__)
            return None
        if not raw:
            return None
        try:
            decoded = raw.decode("utf-8") if isinstance(raw, bytes) else str(raw)
            parsed: object = json.loads(decoded)
        except ValueError:
            return None
        return parsed if isinstance(parsed, dict) else None

    async def _cache_set(self, key: str, payload: dict[str, Any]) -> None:
        if self._redis is None:
            return
        ttl = max(60, int(self._settings.threat_intel_cache_ttl_seconds))
        try:
            await self._redis.set(key, json.dumps(payload), ex=ttl)
        except (RedisError, OSError) as exc:
            logger.warning("threat_intel_cache_write_error", error_type=type(exc).__name__)

    async def _query_abuseipdb(
        self,
        client: httpx.AsyncClient,
        ip_value: str,
        api_key: str,
    ) -> dict[str, Any]:
        cache_key = _ti_cache_key("abuseipdb", "ip", ip_value)
        cached = await self._cache_get(cache_key)
        if cached is not None:
            return {**cached, "cached": True}

        try:
            resp = await client.get(
                "https://api.abuseipdb.com/api/v2/check",
                headers={
                    "Key": api_key,
                    "Accept": "application/json",
                },
                params={"ipAddress": ip_value, "maxAgeInDays": "90"},
            )
        except httpx.HTTPError as exc:
            logger.warning(
                "threat_intel_provider_error",
                provider="abuseipdb",
                error_type=type(exc).__name__,
            )
            return {"status": "error", "detail": type(exc).__name__, "cached": False}

        if resp.status_code == 429:
            return {"status": "rate_limited", "http_status": 429, "cached": False}
        if resp.status_code != 200:
            return {"status": "error", "http_status": resp.status_code, "cached": False}

        body = resp.json()
        data = body.get("data", {}) if isinstance(body, dict) else {}
        normalized = {
            "status": "ok",
            "abuse_confidence_score": int(data.get("abuseConfidenceScore") or 0),
            "total_reports": int(data.get("totalReports") or 0),
            "country_code": data.get("countryCode"),
            "isp": data.get("isp"),
            "usage_type": data.get("usageType"),
        }
        await self._cache_set(cache_key, normalized)
        return {**normalized, "cached": False}

    async def _query_virustotal(
        self,
        client: httpx.AsyncClient,
        entity_type: EntityType,
        ioc_value: str,
        api_key: str,
    ) -> dict[str, Any]:
        cache_key = _ti_cache_key("virustotal", entity_type.value, ioc_value)
        cached = await self._cache_get(cache_key)
        if cached is not None:
            return {**cached, "cached": True}

        encoded = quote(ioc_value.strip(), safe="")
        if entity_type == EntityType.IP:
            resource_path = f"ip_addresses/{encoded}"
        elif entity_type == EntityType.DOMAIN:
            resource_path = f"domains/{encoded.lower()}"
        else:
            resource_path = f"files/{encoded.lower()}"

        try:
            resp = await client.get(
                f"https://www.virustotal.com/api/v3/{resource_path}",
                headers={
                    "x-apikey": api_key,
                    "Accept": "application/json",
                },
            )
        except httpx.HTTPError as exc:
            logger.warning(
                "threat_intel_provider_error",
                provider="virustotal",
                error_type=type(exc).__name__,
            )
            return {"status": "error", "detail": type(exc).__name__, "cached": False}

        if resp.status_code == 429:
            return {"status": "rate_limited", "http_status": 429, "cached": False}
        if resp.status_code == 404:
            normalized = {
                "status": "not_found",
                "malicious": 0,
                "suspicious": 0,
                "harmless": 0,
                "undetected": 0,
                "total_engines": 0,
            }
            await self._cache_set(cache_key, normalized)
            return {**normalized, "cached": False}
        if resp.status_code != 200:
            return {"status": "error", "http_status": resp.status_code, "cached": False}

        body = resp.json()
        attributes = (
            body.get("data", {}).get("attributes", {})
            if isinstance(body, dict) and isinstance(body.get("data"), dict)
            else {}
        )
        stats = (
            attributes.get("last_analysis_stats", {})
            if isinstance(attributes, dict)
            else {}
        )
        malicious = int(stats.get("malicious") or 0)
        suspicious = int(stats.get("suspicious") or 0)
        harmless = int(stats.get("harmless") or 0)
        undetected = int(stats.get("undetected") or 0)
        total_engines = malicious + suspicious + harmless + undetected

        normalized = {
            "status": "ok",
            "malicious": malicious,
            "suspicious": suspicious,
            "harmless": harmless,
            "undetected": undetected,
            "total_engines": total_engines,
        }
        await self._cache_set(cache_key, normalized)
        return {**normalized, "cached": False}

    async def _query_greynoise(
        self,
        client: httpx.AsyncClient,
        ip_value: str,
        api_key: str,
    ) -> dict[str, Any]:
        cache_key = _ti_cache_key("greynoise", "ip", ip_value)
        cached = await self._cache_get(cache_key)
        if cached is not None:
            return {**cached, "cached": True}

        encoded = quote(ip_value.strip(), safe="")
        try:
            resp = await client.get(
                f"https://api.greynoise.io/v3/community/{encoded}",
                headers={
                    "key": api_key,
                    "Accept": "application/json",
                },
            )
        except httpx.HTTPError as exc:
            logger.warning(
                "threat_intel_provider_error",
                provider="greynoise",
                error_type=type(exc).__name__,
            )
            return {"status": "error", "detail": type(exc).__name__, "cached": False}

        if resp.status_code == 429:
            return {"status": "rate_limited", "http_status": 429, "cached": False}
        if resp.status_code == 404:
            normalized = {
                "status": "ok",
                "noise": False,
                "riot": False,
                "classification": "unknown",
                "name": None,
            }
            await self._cache_set(cache_key, normalized)
            return {**normalized, "cached": False}
        if resp.status_code != 200:
            return {"status": "error", "http_status": resp.status_code, "cached": False}

        body = resp.json() if isinstance(resp.json(), dict) else {}
        normalized = {
            "status": "ok",
            "noise": bool(body.get("noise", False)),
            "riot": bool(body.get("riot", False)),
            "classification": str(body.get("classification") or "unknown").lower(),
            "name": body.get("name"),
        }
        await self._cache_set(cache_key, normalized)
        return {**normalized, "cached": False}

    @staticmethod
    def _compute_ioc_verdict(providers: dict[str, dict[str, Any]]) -> IocVerdict:
        abuse = providers.get("abuseipdb") or {}
        vt = providers.get("virustotal") or {}
        gn = providers.get("greynoise") or {}

        abuse_score = int(abuse.get("abuse_confidence_score") or 0)
        vt_malicious = int(vt.get("malicious") or 0)
        vt_suspicious = int(vt.get("suspicious") or 0)
        gn_classification = str(gn.get("classification") or "").lower()
        gn_riot = bool(gn.get("riot", False))

        if abuse_score >= 75 or vt_malicious >= 3 or gn_classification == "malicious":
            return "malicious"
        if abuse_score >= 25 or vt_malicious >= 1 or vt_suspicious >= 2:
            return "suspicious"
        if gn_riot or gn_classification == "benign":
            return "benign"

        has_clean_response = any(
            data.get("status") in {"ok", "not_found"} for data in providers.values()
        )
        return "clean" if has_clean_response else "skipped"

    async def enrich_iocs(
        self,
        entities: Sequence[tuple[EntityType | str, str]],
    ) -> dict[str, Any]:
        """Enrich public IPs, domains, and hashes via configured TI providers with Redis cache."""
        if not self._settings.threat_intel_enabled:
            return {
                "enabled": False,
                "bonus_score": 0,
                "reasons": [],
                "iocs": [],
            }

        abuse_key = self._extract_secret(self._settings.abuseipdb_api_key)
        vt_key = self._extract_secret(self._settings.virustotal_api_key)
        gn_key = self._extract_secret(self._settings.greynoise_api_key)

        unique_iocs: list[tuple[EntityType, str]] = []
        seen: set[tuple[str, str]] = set()
        for raw_type, raw_value in entities:
            try:
                etype = (
                    raw_type
                    if isinstance(raw_type, EntityType)
                    else EntityType(str(raw_type))
                )
            except ValueError:
                continue
            if etype not in _SUPPORTED_TI_TYPES:
                continue
            cleaned_val = raw_value.strip()
            dedup_key = (etype.value, cleaned_val.lower())
            if cleaned_val and dedup_key not in seen:
                seen.add(dedup_key)
                unique_iocs.append((etype, cleaned_val))

        timeout = httpx.Timeout(float(self._settings.threat_intel_timeout_seconds))
        ioc_results: list[dict[str, Any]] = []
        malicious_count = 0
        corroborated_malicious = False
        suspicious_count = 0
        reasons: list[str] = []

        async with httpx.AsyncClient(
            timeout=timeout,
            verify=self._resolve_tls_verify(),
            follow_redirects=False,
            transport=self._transport,
        ) as client:
            for etype, value in unique_iocs:
                if etype == EntityType.IP and not is_public_ip(value):
                    ioc_results.append(
                        {
                            "entity_type": etype.value,
                            "value": value,
                            "verdict": "skipped",
                            "skipped_reason": "private_or_reserved_ip",
                            "providers": {},
                        }
                    )
                    continue

                if etype == EntityType.DOMAIN and not is_public_domain(value):
                    ioc_results.append(
                        {
                            "entity_type": etype.value,
                            "value": value,
                            "verdict": "skipped",
                            "skipped_reason": "internal_or_invalid_domain",
                            "providers": {},
                        }
                    )
                    continue

                if etype in {EntityType.HASH_SHA256, EntityType.HASH_MD5} and not _is_valid_hash(
                    etype, value
                ):
                    ioc_results.append(
                        {
                            "entity_type": etype.value,
                            "value": value,
                            "verdict": "skipped",
                            "skipped_reason": "invalid_hash_format",
                            "providers": {},
                        }
                    )
                    continue

                providers: dict[str, dict[str, Any]] = {}
                if etype == EntityType.IP and abuse_key:
                    providers["abuseipdb"] = await self._query_abuseipdb(client, value, abuse_key)
                if vt_key:
                    providers["virustotal"] = await self._query_virustotal(
                        client, etype, value, vt_key
                    )
                if etype == EntityType.IP and gn_key:
                    providers["greynoise"] = await self._query_greynoise(client, value, gn_key)

                verdict = self._compute_ioc_verdict(providers)
                if verdict == "malicious":
                    malicious_count += 1
                    abuse_score = int(
                        (providers.get("abuseipdb") or {}).get("abuse_confidence_score") or 0
                    )
                    vt_mal = int((providers.get("virustotal") or {}).get("malicious") or 0)
                    if abuse_score >= 75 and vt_mal >= 3:
                        corroborated_malicious = True
                    reasons.append(f"Threat Intel malicioso para {etype.value} {value}")
                elif verdict == "suspicious":
                    suspicious_count += 1
                    reasons.append(f"Threat Intel suspeito para {etype.value} {value}")

                ioc_results.append(
                    {
                        "entity_type": etype.value,
                        "value": value,
                        "verdict": verdict,
                        "skipped_reason": None,
                        "providers": providers,
                    }
                )

        bonus_score = 0
        if malicious_count >= 2 or corroborated_malicious:
            bonus_score = 20
        elif malicious_count == 1:
            bonus_score = 15
        elif suspicious_count >= 1:
            bonus_score = 5

        return {
            "enabled": True,
            "bonus_score": bonus_score,
            "reasons": reasons,
            "iocs": ioc_results,
        }
