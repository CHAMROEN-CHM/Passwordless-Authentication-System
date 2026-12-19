"""HTML pages and security headers (section 24.2, `pages.py` / `headers.py`).

Pages contain fixed text plus a few HTML-escaped values (the person's name, the organization alias, demo
records). No token, code, Keycloak error text or claim other than those is ever rendered. No script at all:
the CSP allows none, and styles only from this application's own `/styles.css`.
"""

from __future__ import annotations

import logging
from html import escape

from starlette.datastructures import MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

STYLESHEET = """
body{font-family:system-ui,sans-serif;margin:0;background:#f6f7f9;color:#1d2330}
header{background:#1d2330;color:#fff;padding:12px
24px;display:flex;justify-content:space-between;align-items:center}
header form{margin:0}
main{max-width:860px;margin:24px auto;padding:0 24px}
.card{background:#fff;border:1px solid #d9dde3;border-radius:8px;padding:16px 20px;margin-bottom:16px}
table{border-collapse:collapse;width:100%}
th,td{text-align:left;padding:6px 8px;border-bottom:1px solid #e6e8ec}
button,.button{background:#2952cc;color:#fff;border:0;border-radius:6px;padding:8px 14px;font-size:14px;
text-decoration:none;cursor:pointer;display:inline-block}
.muted{color:#5b6475;font-size:14px}
""".strip()


def html_page(*, app_name: str, title: str, body: str, header_extra: str = "") -> str:
    """`body` and `header_extra` must already be safe HTML; `app_name` and `title` are escaped here."""
    return (
        "<!doctype html>\n"
        '<html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width, initial-scale=1">'
        f"<title>{escape(title)} - {escape(app_name)}</title>"
        '<link rel="stylesheet" href="/styles.css"></head><body>'
        f"<header><strong>AccessHub demo: {escape(app_name)}</strong>{header_extra}</header>"
        f"<main>{body}</main></body></html>"
    )


def message_page(
    *, app_name: str, title: str, message: str, action_href: str | None = None, action_label: str = "Sign in"
) -> str:
    action = (
        f'<p><a class="button" href="{escape(action_href)}">{escape(action_label)}</a></p>'
        if action_href
        else ""
    )
    body = f'<div class="card"><h1>{escape(title)}</h1><p>{escape(message)}</p>{action}</div>'
    return html_page(app_name=app_name, title=title, body=body)


def sign_out_form(csrf_token: str, *, label: str = "Sign out") -> str:
    return (
        '<form method="post" action="/logout">'
        f'<input type="hidden" name="csrf_token" value="{escape(csrf_token)}">'
        f'<button type="submit">{escape(label)}</button></form>'
    )


def content_security_policy(keycloak_origin: str) -> str:
    # form-action includes Keycloak: the sign-out form's answer may redirect there (the E6 fallback), and
    # browsers apply form-action to redirects that follow a form submission.
    return (
        "default-src 'none'; style-src 'self'; img-src 'self'; "
        f"form-action 'self' {keycloak_origin}; frame-ancestors 'none'; base-uri 'none'"
    )


PERMISSIONS_POLICY = "camera=(), microphone=(), geolocation=(), publickey-credentials-get=()"


class SecurityHeaders:
    """Pure ASGI middleware: the same headers on every answer, `no-store` on everything but the stylesheet."""

    def __init__(self, app: ASGIApp, *, keycloak_origin: str, hsts: bool = False) -> None:
        self.app = app
        self.csp = content_security_policy(keycloak_origin)
        self.hsts = hsts  # only when the application itself is served over https (production)

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        path = scope.get("path", "")

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                headers["Content-Security-Policy"] = self.csp
                # NOT "no-referrer": with it, browsers send `Origin: null` on every form POST (Fetch standard,
                # "append a request Origin header"), so the sign-out form's same-origin check refused the real
                # browser - found by the first live run (2026-12-06). "same-origin" keeps the Origin for our
                # own POSTs and still sends no Referer to any other site (Keycloak included).
                headers["Referrer-Policy"] = "same-origin"
                headers["X-Content-Type-Options"] = "nosniff"
                headers["X-Frame-Options"] = "DENY"
                headers["Cross-Origin-Opener-Policy"] = "same-origin"
                headers["Cross-Origin-Resource-Policy"] = "same-origin"
                headers["Permissions-Policy"] = PERMISSIONS_POLICY
                if self.hsts:
                    headers["Strict-Transport-Security"] = "max-age=31536000"
                if path != "/styles.css":
                    headers["Cache-Control"] = "no-store"
                    headers["Pragma"] = "no-cache"
            await send(message)

        started = False

        async def tracking_send(message: Message) -> None:
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
            await send_with_headers(message)

        try:
            await self.app(scope, receive, tracking_send)
        except Exception:
            # An unexpected error must still answer with a fixed body AND these headers (Starlette's own error
            # page sits outside this middleware). Review finding F3. Logged without the query string.
            logging.getLogger("demo_apps.errors").error(
                "unhandled error: %s %s", scope.get("method", "?"), path, exc_info=True
            )
            if started:
                raise
            await tracking_send(
                {
                    "type": "http.response.start",
                    "status": 500,
                    "headers": [(b"content-type", b"text/plain; charset=utf-8")],
                }
            )
            await tracking_send({"type": "http.response.body", "body": b"Something went wrong."})
