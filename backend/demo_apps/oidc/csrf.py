"""CSRF defence and safe form parsing (section 24.2, `cookies.py` / `csrf.py`).

Every state-changing request from a browser (today: sign-out) needs BOTH:
1. the session's synchronizer token, compared in constant time; and
2. no cross-site signal: `Sec-Fetch-Site`, when the browser sends it, must be `same-origin` (or `none` for a
   typed address), and `Origin`, when present, must be exactly this application's origin (`null` never
   matches).

Forms are parsed here (urlencoded only, size-limited, a bounded number of fields) instead of adding a new
parsing dependency (decision E3).
"""

from __future__ import annotations

import hmac
import secrets
from urllib.parse import parse_qs

from starlette.requests import Request

CSRF_FIELD = "csrf_token"
MAX_FORM_BYTES = 16 * 1024
MAX_FORM_FIELDS = 20
FORM_MEDIA_TYPE = "application/x-www-form-urlencoded"


class BadForm(Exception):
    """Wrong content type, too large, or not decodable. `reason` is for server logs only."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason


def new_csrf_token() -> str:
    return secrets.token_urlsafe(32)


def token_matches(expected: str, presented: str | None) -> bool:
    if not expected or not presented:
        return False
    return hmac.compare_digest(expected.encode("utf-8"), presented.encode("utf-8"))


def same_origin_request(request: Request, origin: str) -> bool:
    fetch_site = request.headers.get("sec-fetch-site")
    if fetch_site is not None and fetch_site not in {"same-origin", "none"}:
        return False
    sent_origin = request.headers.get("origin")
    return sent_origin is None or sent_origin == origin


async def read_form(request: Request, *, max_bytes: int = MAX_FORM_BYTES) -> dict[str, list[str]]:
    media_type = request.headers.get("content-type", "").split(";", 1)[0].strip().lower()
    if media_type != FORM_MEDIA_TYPE:
        raise BadForm("wrong_content_type")
    declared = request.headers.get("content-length")
    if declared is not None and (not declared.isdigit() or int(declared) > max_bytes):
        raise BadForm("too_large")
    body = bytearray()
    async for chunk in request.stream():
        body += chunk
        if len(body) > max_bytes:
            raise BadForm("too_large")
    try:
        text = body.decode("ascii")  # urlencoded bodies are ASCII; anything else is not a browser form
        return parse_qs(text, keep_blank_values=True, max_num_fields=MAX_FORM_FIELDS, errors="strict")
    except (UnicodeDecodeError, ValueError):
        raise BadForm("undecodable") from None


def single_value(form: dict[str, list[str]], name: str) -> str | None:
    """Exactly one value, or None (absent or repeated - a repeated field is never guessed at)."""
    values = form.get(name)
    if values is None or len(values) != 1:
        return None
    return values[0]
