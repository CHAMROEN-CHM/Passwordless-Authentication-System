"""The one managed HTTP client the API uses to talk to Keycloak (ADR-0013).

Created at application startup, closed at shutdown, shared by all requests (connection pooling).
"""

from __future__ import annotations

import httpx

from app.core.config import Settings

KEYCLOAK_TIMEOUT = httpx.Timeout(connect=3.0, read=10.0, write=10.0, pool=3.0)
KEYCLOAK_LIMITS = httpx.Limits(max_connections=20, max_keepalive_connections=10)


def build_keycloak_http_client(settings: Settings) -> httpx.AsyncClient:
    return httpx.AsyncClient(
        base_url=settings.keycloak_internal_url,
        timeout=KEYCLOAK_TIMEOUT,  # never hang a request forever on a slow Keycloak
        limits=KEYCLOAK_LIMITS,
        # A redirect from Keycloak is unexpected; following it could send credentials elsewhere.
        follow_redirects=False,
        # Ignore HTTP(S)_PROXY / SSL_CERT_* environment variables: admin traffic (with credentials)
        # must never be silently routed through a proxy picked up from the environment.
        trust_env=False,
        headers={"User-Agent": "accesshub-api"},
    )
