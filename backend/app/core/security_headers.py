"""Security headers added to every HTTP response.

This is a small "pure ASGI" middleware: it wraps the `send` function and adds headers when the
response starts. Headers already set by a route are left alone.
"""

from __future__ import annotations

from starlette.datastructures import MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

BASE_HEADERS: dict[str, str] = {
    # Browser must not guess content types (stops "JSON treated as HTML" tricks).
    "X-Content-Type-Options": "nosniff",
    # The API must never be shown inside a frame (clickjacking).
    "X-Frame-Options": "DENY",
    # Do not leak URLs (which may contain IDs) to other sites.
    "Referrer-Policy": "no-referrer",
    # API responses can contain personal data: do not store them in caches.
    "Cache-Control": "no-store",
}

# JSON APIs never need to load scripts, styles or frames.
STRICT_CSP = "default-src 'none'; frame-ancestors 'none'"

# The development-only Swagger UI page loads its own scripts, so it cannot use the strict CSP.
DOCS_PATHS = frozenset({"/docs", "/docs/oauth2-redirect"})


class SecurityHeadersMiddleware:
    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path = scope.get("path", "")

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                for name, value in BASE_HEADERS.items():
                    headers.setdefault(name, value)
                if path not in DOCS_PATHS:
                    headers.setdefault("Content-Security-Policy", STRICT_CSP)
            await send(message)

        await self.app(scope, receive, send_with_headers)
