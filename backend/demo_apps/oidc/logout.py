"""Sign-out (section 24.1 decision E6, revised after the final review R-M3).

1. The local session is dropped FIRST (the browser's cookie is cleared in the same response).
2. The Keycloak session is ended SERVER TO SERVER: a POST to the end-session endpoint, authenticated with the
   client secret, carrying the session's refresh token. Keycloak then sends back-channel logout to every
   application of that Keycloak session. No ID token ever appears in a browser URL.
3. Only if step 2 fails is the browser sent to RP-initiated logout WITHOUT `id_token_hint`, where Keycloak
   asks for a confirmation (with no session left it redirects straight back - measured in 4.1).

Why it matters: these applications ask only for `openid`, so Keycloak answers the next sign-in SILENTLY while
its session lives. A sign-out that left the Keycloak session alive would let the next person at a shared
computer in as the previous one.

MEASURED against Keycloak 26.8.1 on 2026-12-06 (tests/e2e/test_demo_apps_live.py, L3): the refresh-token
logout answers 204, the Keycloak session is gone and the other application receives its back-channel logout
(docs/phase-4-plan.md section 26.10). The answer is recorded in the audit as `keycloak_answer`.
"""

from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urlencode

import httpx

from demo_apps.oidc.config import RelyingPartySettings
from demo_apps.oidc.flow import client_auth_header
from demo_apps.oidc.provider import Provider, ProviderUnavailable


@dataclass(frozen=True, slots=True)
class KeycloakLogout:
    """The outcome of the server-to-server logout. `answer` is safe for the audit log: `status_<code>`, the
    transport error's class name, or `provider_unavailable` - never a body, token or secret."""

    ended: bool
    answer: str


async def end_keycloak_session(
    settings: RelyingPartySettings, provider: Provider, refresh_token: str
) -> KeycloakLogout:
    """`ended` only when Keycloak confirmed the end of the session (2xx). Never raises."""
    try:
        metadata = await provider.metadata()
        response = await provider.http.post(
            metadata.end_session_endpoint,
            data={"client_id": settings.client_id, "refresh_token": refresh_token},
            headers={
                "Authorization": client_auth_header(
                    settings.client_id, settings.client_secret.get_secret_value()
                ),
            },
        )
    except httpx.HTTPError as exc:
        return KeycloakLogout(False, type(exc).__name__)
    except ProviderUnavailable:
        return KeycloakLogout(False, "provider_unavailable")
    return KeycloakLogout(200 <= response.status_code < 300, f"status_{response.status_code}")


async def browser_logout_url(settings: RelyingPartySettings, provider: Provider) -> str:
    """The fallback: RP-initiated logout without `id_token_hint` (no token in the URL)."""
    metadata = await provider.metadata()
    query = urlencode(
        {"client_id": settings.client_id, "post_logout_redirect_uri": settings.post_logout_redirect_uri}
    )
    return f"{metadata.end_session_endpoint}?{query}"
