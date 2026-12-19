"""Redaction rules shared by the audit service and application logging.

Never store or log: access/refresh/ID tokens, passwords, client secrets, private keys, cookies,
WebAuthn assertions or PKCE verifiers.
"""

from __future__ import annotations

import json
import re
import uuid
from datetime import date, datetime
from enum import Enum
from typing import Any

REDACTED = "[REDACTED]"
TRUNCATED = "[TRUNCATED]"
MAX_DEPTH = 5
MAX_ITEMS = 50
MAX_STRING = 500
MAX_JSON_CHARS = 3000  # the database CHECK allows 4096 bytes of binary JSON; stay well below it

SENSITIVE_KEY = re.compile(
    r"token|secret|passw|authorization|cookie|credential|private|assertion|code_verifier|api[_-]?key|session",
    re.IGNORECASE,
)
JWT_LIKE = re.compile(r"eyJ[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]{5,}\.[A-Za-z0-9_-]*")
BEARER_VALUE = re.compile(r"(?i)\b(bearer)\s+[A-Za-z0-9._~+/=-]{8,}")
# Invitation links carry their secret in the fragment: /invite#<token>.
INVITE_FRAGMENT = re.compile(r"(/invite#)[A-Za-z0-9_-]+")


def redact_text(text: str) -> str:
    text = INVITE_FRAGMENT.sub(rf"\1{REDACTED}", text)
    return BEARER_VALUE.sub(rf"\1 {REDACTED}", JWT_LIKE.sub(REDACTED, text))


def sanitize_details(details: dict[str, Any] | None) -> dict[str, Any]:
    """Return a JSON-safe copy with sensitive keys and token-like values redacted, and sizes capped."""
    cleaned = _clean(details or {}, depth=0)
    if not isinstance(cleaned, dict):
        return {}
    if len(json.dumps(cleaned)) > MAX_JSON_CHARS:
        return {"truncated": True}
    return cleaned


def _clean(value: Any, depth: int) -> Any:
    if depth > MAX_DEPTH:
        return TRUNCATED
    if isinstance(value, dict):
        out: dict[str, Any] = {}
        for key, item in list(value.items())[:MAX_ITEMS]:
            name = str(key)[:64]
            out[name] = REDACTED if SENSITIVE_KEY.search(name) else _clean(item, depth + 1)
        return out
    if isinstance(value, list | tuple | set | frozenset):
        return [_clean(item, depth + 1) for item in list(value)[:MAX_ITEMS]]
    if value is None or isinstance(value, bool | int | float):
        return value
    if isinstance(value, Enum):
        return _clean(value.value, depth)
    if isinstance(value, uuid.UUID | datetime | date):
        return str(value)
    return redact_text(str(value))[:MAX_STRING]
