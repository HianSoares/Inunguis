"""Read-only Active Directory identity/computer context service via LDAP/LDAPS and Redis cache."""

import asyncio
import json
import ssl
from collections.abc import Callable, Sequence
from dataclasses import asdict, dataclass
from typing import Any, Literal

import ldap3
import structlog
from ldap3.utils.conv import escape_filter_chars
from redis.asyncio import Redis
from redis.exceptions import RedisError

from app.core.config import Settings
from app.models.enums import EntityType

logger = structlog.get_logger(__name__)

_AD_PRIVILEGED_BONUS = 15
_AD_QUERY_ATTRIBUTES: list[str] = [
    "sAMAccountName",
    "displayName",
    "department",
    "title",
    "userAccountControl",
    "memberOf",
    "distinguishedName",
    "cn",
    "dNSHostName",
]

LdapQueryCallable = Callable[
    [Settings, str, str],
    dict[str, Any] | None,
]


@dataclass(frozen=True, slots=True)
class IdentityContext:
    """Normalized read-only Active Directory identity or computer metadata."""

    query: str
    entity_type: Literal["user", "hostname"]
    found: bool
    sam_account_name: str | None = None
    display_name: str | None = None
    department: str | None = None
    title: str | None = None
    enabled: bool | None = None
    is_privileged: bool = False
    matched_privileged_groups: tuple[str, ...] = ()
    ou: str | None = None
    cached: bool = False

    def to_dict(self) -> dict[str, Any]:
        """Serialize identity context into a JSONB-safe dictionary."""
        payload = asdict(self)
        payload["matched_privileged_groups"] = list(self.matched_privileged_groups)
        return payload


def normalize_identity_query(entity_type: Literal["user", "hostname"], raw_value: str) -> str:
    """Normalize DOMAIN\\user prefixes or machine $ suffixes before escaping."""
    cleaned = raw_value.strip()
    if entity_type == "user" and "\\" in cleaned:
        cleaned = cleaned.split("\\", 1)[1].strip()
    elif entity_type == "hostname" and cleaned.endswith("$"):
        cleaned = cleaned[:-1].strip()
    return cleaned


def build_ldap_filter(entity_type: Literal["user", "hostname"], raw_value: str) -> str:
    """Build an injection-safe LDAP search filter using RFC 4515 escaping."""
    normalized = normalize_identity_query(entity_type, raw_value)
    escaped = str(escape_filter_chars(normalized))
    if entity_type == "user":
        return (
            "(&(objectClass=user)"
            f"(|(sAMAccountName={escaped})(userPrincipalName={escaped})))"
        )
    return (
        "(&(objectClass=computer)"
        f"(|(cn={escaped})(dNSHostName={escaped})(sAMAccountName={escaped}$)))"
    )


def extract_ou_from_dn(dn: str | None) -> str | None:
    """Extract readable OU hierarchy from an Active Directory distinguishedName."""
    if not dn:
        return None
    parts = [part.strip() for part in dn.split(",") if part.strip().upper().startswith("OU=")]
    if not parts:
        return None
    return " / ".join(part[3:] for part in parts if len(part) > 3)


def _extract_cn_from_dn(group_dn: str) -> str:
    first = group_dn.split(",", 1)[0].strip()
    if first.upper().startswith("CN="):
        return first[3:].strip()
    return first


def _is_uac_enabled(raw_uac: Any) -> bool | None:
    if raw_uac is None or raw_uac == "":
        return None
    try:
        uac_int = int(raw_uac)
    except (TypeError, ValueError):
        return None
    # Bit 0x0002 (ACCOUNTDISABLE) indicates a disabled AD account.
    return (uac_int & 0x0002) == 0


def _first_scalar(value: Any) -> str | None:
    if isinstance(value, list):
        value = value[0] if value else None
    if value is None:
        return None
    text = str(value).strip()
    return text or None


def _sync_ldap_search(
    settings: Settings,
    ldap_filter: str,
    entity_type: Literal["user", "hostname"],
) -> dict[str, Any] | None:
    """Execute a synchronous read-only ldap3 search in a worker thread."""
    url = settings.ad_ldap_url.strip()
    base_dn = settings.ad_base_dn.strip()
    bind_dn = settings.ad_bind_dn.strip() or None
    password = (
        settings.ad_bind_password.get_secret_value()
        if settings.ad_bind_password is not None
        else None
    )

    tls: ldap3.Tls | None = None
    if url.lower().startswith("ldaps://"):
        ca_file = (settings.custom_ca_bundle_path or "").strip() or None
        tls = ldap3.Tls(
            validate=ssl.CERT_REQUIRED if settings.ad_tls_verify else ssl.CERT_NONE,
            ca_certs_file=ca_file,
        )

    server = ldap3.Server(url, get_info=ldap3.NONE, tls=tls, connect_timeout=5)
    conn = ldap3.Connection(
        server,
        user=bind_dn,
        password=password,
        auto_bind=True,
        read_only=True,
        receive_timeout=5,
    )
    try:
        found = conn.search(
            search_base=base_dn,
            search_filter=ldap_filter,
            search_scope=ldap3.SUBTREE,
            attributes=_AD_QUERY_ATTRIBUTES,
            size_limit=1,
        )
        if not found or not conn.entries:
            return None
        entry = conn.entries[0]
        attrs = entry.entry_attributes_as_dict
        member_of_raw = attrs.get("memberOf") or []
        member_of = [str(item) for item in member_of_raw] if isinstance(member_of_raw, list) else []
        return {
            "sam_account_name": _first_scalar(attrs.get("sAMAccountName"))
            or _first_scalar(attrs.get("cn")),
            "display_name": _first_scalar(attrs.get("displayName"))
            or _first_scalar(attrs.get("dNSHostName"))
            or _first_scalar(attrs.get("cn")),
            "department": _first_scalar(attrs.get("department")),
            "title": _first_scalar(attrs.get("title")),
            "user_account_control": (
                attrs.get("userAccountControl")[0]
                if isinstance(attrs.get("userAccountControl"), list)
                and attrs.get("userAccountControl")
                else attrs.get("userAccountControl")
            ),
            "member_of": member_of,
            "distinguished_name": _first_scalar(attrs.get("distinguishedName"))
            or str(entry.entry_dn),
            "entity_type": entity_type,
        }
    finally:
        conn.unbind()


class AdContextService:
    """Read-only Active Directory context resolver with Redis cache."""

    def __init__(
        self,
        settings: Settings,
        *,
        redis_client: Redis | None = None,
        ldap_query_fn: LdapQueryCallable | None = None,
    ) -> None:
        self._settings = settings
        self._redis = redis_client
        self._ldap_query_fn = ldap_query_fn

    def _is_configured(self) -> bool:
        url = self._settings.ad_ldap_url.strip().lower()
        return bool(
            self._settings.ad_enrichment_enabled
            and (url.startswith("ldaps://") or url.startswith("ldap://"))
            and self._settings.ad_base_dn.strip()
        )

    @staticmethod
    def _cache_key(entity_type: Literal["user", "hostname"], normalized: str) -> str:
        bucket = "user" if entity_type == "user" else "computer"
        return f"inunguis:ad:{bucket}:{normalized.lower()}"

    async def _cache_get(self, key: str) -> IdentityContext | None:
        if self._redis is None:
            return None
        try:
            raw = await self._redis.get(key)
        except (RedisError, OSError) as exc:
            logger.warning("ad_cache_read_error", error_type=type(exc).__name__)
            return None
        if not raw:
            return None
        try:
            decoded = raw.decode("utf-8") if isinstance(raw, bytes) else str(raw)
            parsed: object = json.loads(decoded)
        except ValueError:
            return None
        if not isinstance(parsed, dict):
            return None
        groups = parsed.get("matched_privileged_groups")
        return IdentityContext(
            query=str(parsed.get("query") or ""),
            entity_type="hostname" if parsed.get("entity_type") == "hostname" else "user",
            found=bool(parsed.get("found", False)),
            sam_account_name=parsed.get("sam_account_name"),
            display_name=parsed.get("display_name"),
            department=parsed.get("department"),
            title=parsed.get("title"),
            enabled=parsed.get("enabled"),
            is_privileged=bool(parsed.get("is_privileged", False)),
            matched_privileged_groups=tuple(str(g) for g in groups)
            if isinstance(groups, list)
            else (),
            ou=parsed.get("ou"),
            cached=True,
        )

    async def _cache_set(self, key: str, ctx: IdentityContext) -> None:
        if self._redis is None:
            return
        ttl = max(60, int(self._settings.ad_cache_ttl_seconds))
        payload = ctx.to_dict()
        payload["cached"] = False
        try:
            await self._redis.set(key, json.dumps(payload), ex=ttl)
        except (RedisError, OSError) as exc:
            logger.warning("ad_cache_write_error", error_type=type(exc).__name__)

    def _build_context_from_entry(
        self,
        *,
        query: str,
        entity_type: Literal["user", "hostname"],
        entry: dict[str, Any] | None,
    ) -> IdentityContext:
        if entry is None:
            return IdentityContext(query=query, entity_type=entity_type, found=False)

        member_of_raw = entry.get("member_of") or []
        member_of = (
            [str(item) for item in member_of_raw] if isinstance(member_of_raw, list) else []
        )
        priv_set = self._settings.ad_privileged_groups_set
        matched_priv: list[str] = []
        for dn in member_of:
            cn = _extract_cn_from_dn(dn)
            if cn.lower() in priv_set and cn not in matched_priv:
                matched_priv.append(cn)

        dn_val = entry.get("distinguished_name")
        return IdentityContext(
            query=query,
            entity_type=entity_type,
            found=True,
            sam_account_name=entry.get("sam_account_name"),
            display_name=entry.get("display_name"),
            department=entry.get("department"),
            title=entry.get("title"),
            enabled=_is_uac_enabled(entry.get("user_account_control")),
            is_privileged=len(matched_priv) > 0,
            matched_privileged_groups=tuple(matched_priv),
            ou=extract_ou_from_dn(str(dn_val) if dn_val is not None else None),
            cached=False,
        )

    async def lookup_identity(
        self,
        raw_value: str,
        *,
        entity_type: Literal["user", "hostname"] = "user",
    ) -> IdentityContext:
        """Resolve a user or computer from AD (read-only) with Redis 1h cache."""
        normalized = normalize_identity_query(entity_type, raw_value)
        if not normalized or not self._is_configured():
            return IdentityContext(
                query=raw_value.strip(),
                entity_type=entity_type,
                found=False,
            )

        cache_key = self._cache_key(entity_type, normalized)
        cached = await self._cache_get(cache_key)
        if cached is not None:
            return cached

        ldap_filter = build_ldap_filter(entity_type, normalized)
        try:
            if self._ldap_query_fn is not None:
                entry = self._ldap_query_fn(self._settings, ldap_filter, entity_type)
            else:
                entry = await asyncio.to_thread(
                    _sync_ldap_search,
                    self._settings,
                    ldap_filter,
                    entity_type,
                )
        except Exception as exc:
            logger.warning(
                "ad_ldap_lookup_failed",
                entity_type=entity_type,
                error_type=type(exc).__name__,
            )
            return IdentityContext(
                query=raw_value.strip(),
                entity_type=entity_type,
                found=False,
            )

        ctx = self._build_context_from_entry(
            query=normalized,
            entity_type=entity_type,
            entry=entry,
        )
        await self._cache_set(cache_key, ctx)
        return ctx

    async def enrich_identities(
        self,
        entities: Sequence[tuple[EntityType | str, str]],
    ) -> dict[str, Any]:
        """Resolve user/hostname entities and calculate privileged account bonus."""
        if not self._is_configured():
            return {
                "enabled": bool(self._settings.ad_enrichment_enabled),
                "configured": self._is_configured(),
                "bonus_score": 0,
                "reasons": [],
                "identities": [],
            }

        targets: list[tuple[Literal["user", "hostname"], str]] = []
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
            if etype not in {EntityType.USER, EntityType.HOSTNAME}:
                continue
            literal_type: Literal["user", "hostname"] = (
                "user" if etype == EntityType.USER else "hostname"
            )
            cleaned = raw_value.strip()
            dedup = (literal_type, normalize_identity_query(literal_type, cleaned).lower())
            if cleaned and dedup[1] and dedup not in seen:
                seen.add(dedup)
                targets.append((literal_type, cleaned))

        identities: list[dict[str, Any]] = []
        reasons: list[str] = []
        has_privileged = False

        for literal_type, raw_val in targets:
            ctx = await self.lookup_identity(raw_val, entity_type=literal_type)
            if ctx.found:
                identities.append(ctx.to_dict())
                if ctx.is_privileged:
                    has_privileged = True
                    groups_txt = ", ".join(ctx.matched_privileged_groups)
                    reasons.append(
                        f"Conta privilegiada no AD "
                        f"({ctx.sam_account_name or ctx.query}: {groups_txt})"
                    )

        return {
            "enabled": True,
            "configured": True,
            "bonus_score": _AD_PRIVILEGED_BONUS if has_privileged else 0,
            "reasons": reasons,
            "identities": identities,
        }
