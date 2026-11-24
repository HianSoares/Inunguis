"""Deterministic SHA-256 alert fingerprinting with volatility sanitization."""

import hashlib
import json
import re

from app.models.enums import SourceTool

_UUID_RE = re.compile(
    r"\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b"
)
_PID_RE = re.compile(r"(?i)\b(?:ppid|process_id|pid)\s*(?:[:=]\s*|\s+)\d+\b")
_COLON_EPHEMERAL_PORT_RE = re.compile(
    r"(?<=:)(?:102[5-9]|10[3-9]\d|1[1-9]\d{2}|[2-9]\d{3}|"
    r"[1-5]\d{4}|6[0-4]\d{3}|65[0-4]\d{2}|655[0-2]\d|6553[0-5])\b"
)
_NAMED_EPHEMERAL_PORT_RE = re.compile(
    r"(?i)\b(?:src_port|sport|dst_port|dport|port)\s*(?:[:=]\s*|\s+)"
    r"(?:102[5-9]|10[3-9]\d|1[1-9]\d{2}|[2-9]\d{3}|"
    r"[1-5]\d{4}|6[0-4]\d{3}|65[0-4]\d{2}|655[0-2]\d|6553[0-5])\b"
)
_WS_RE = re.compile(r"\s+")


def sanitize_volatile_tokens(text: str) -> str:
    """Replace volatile PIDs, UUIDs, and ephemeral ports (>= 1025) for stable fingerprinting."""
    cleaned = _UUID_RE.sub("<UUID>", text.strip().lower())
    cleaned = _PID_RE.sub("pid=<PID>", cleaned)
    cleaned = _COLON_EPHEMERAL_PORT_RE.sub("<EPHEMERAL_PORT>", cleaned)
    cleaned = _NAMED_EPHEMERAL_PORT_RE.sub("port=<EPHEMERAL_PORT>", cleaned)
    return _WS_RE.sub(" ", cleaned).strip()


def build_pattern_summary(
    *,
    source_tool: SourceTool,
    rule_id: str,
    category: str,
    title: str,
    process_name: str | None = None,
) -> dict[str, str]:
    """Build the canonical sanitized summary persisted inside learned_rules."""
    return {
        "source_tool": source_tool.value,
        "rule_id": sanitize_volatile_tokens(rule_id),
        "category": sanitize_volatile_tokens(category),
        "title": sanitize_volatile_tokens(title),
        "process": sanitize_volatile_tokens(process_name) if process_name else "",
    }


def compute_fingerprint_hash(
    *,
    source_tool: SourceTool,
    rule_id: str,
    category: str,
    title: str,
    process_name: str | None = None,
) -> str:
    """Compute a deterministic 64-char SHA-256 fingerprint over canonical fields."""
    canonical = build_pattern_summary(
        source_tool=source_tool,
        rule_id=rule_id,
        category=category,
        title=title,
        process_name=process_name,
    )
    serialized = json.dumps(canonical, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()
