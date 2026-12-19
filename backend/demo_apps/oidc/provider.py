"""Keycloak as seen by a demo application: discovery, endpoints, signing keys (section 24.2, `provider.py`).

* The discovery document is read once and its `issuer` must EQUAL the configured issuer (mix-up defence), and
  every endpoint must live under that issuer - a tampered document cannot send codes, refresh tokens or the
  client secret anywhere else.
* Signing keys come only from that issuer's JWKS, through the API's tested `JwksCache` (RS256 `use=sig` keys
  only, refresh cooldown, last good keys kept during an outage, fail closed when never loaded) - decision E2.
* Redirects are never followed and the environment's proxy settings are ignored.
"""

from __future__ import annotations

import asyncio
import json
from dataclasses import dataclass
from typing import Any

import httpx

from app.auth.jwks import JwksCache, fetch_jwks
from demo_apps.oidc.config import RelyingPartySettings

MAX_DISCOVERY_BYTES = 64 * 1024
MAX_TOKEN_RESPONSE_BYTES = 64 * 1024
DISCOVERY_PATH = "/.well-known/openid-configuration"


class ProviderUnavailable(Exception):
    """Keycloak cannot be used right now (unreachable, or an unusable answer). Shown as a fixed 503 page."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = reason  # for server logs only


@dataclass(frozen=True, slots=True)
class ProviderMetadata:
    issuer: str
    authorization_endpoint: str
    token_endpoint: str
    end_session_endpoint: str
    jwks_uri: str


def parse_discovery(document: Any, expected_issuer: str) -> ProviderMetadata:
    """Accept a discovery document only if it is Keycloak's answer for EXACTLY the configured issuer."""
    if not isinstance(document, dict):
        raise ProviderUnavailable("discovery_not_an_object")
    if document.get("issuer") != expected_issuer:
        raise ProviderUnavailable("discovery_issuer_mismatch")
    prefix = expected_issuer + "/"
    endpoints: dict[str, str] = {}
    for name in ("authorization_endpoint", "token_endpoint", "end_session_endpoint", "jwks_uri"):
        value = document.get(name)
        if not isinstance(value, str) or not value.startswith(prefix) or any(c in value for c in "?#\\ "):
            raise ProviderUnavailable(f"discovery_{name}_unusable")
        # No dot segments: httpx normalises `<issuer>/../other/...` into ANOTHER realm (review I1).
        segments = value[len(prefix) :].split("/")
        if any(s in (".", "..") or "%2e" in s.lower() for s in segments):
            raise ProviderUnavailable(f"discovery_{name}_unusable")
        endpoints[name] = value
    methods = document.get("code_challenge_methods_supported")
    if methods is not None and (not isinstance(methods, list) or "S256" not in methods):
        raise ProviderUnavailable("discovery_without_s256")
    return ProviderMetadata(issuer=expected_issuer, **endpoints)


def read_json_object(response: httpx.Response, *, limit: int, reason: str) -> dict[str, Any]:
    """A size-limited JSON object from Keycloak; anything else is refused without echoing the body."""
    if len(response.content) > limit:
        raise ProviderUnavailable(f"{reason}_too_large")
    try:
        document = json.loads(response.content)
    except (ValueError, UnicodeDecodeError):
        raise ProviderUnavailable(f"{reason}_not_json") from None
    if not isinstance(document, dict):
        raise ProviderUnavailable(f"{reason}_not_an_object")
    return document


class Provider:
    def __init__(
        self,
        settings: RelyingPartySettings,
        http: httpx.AsyncClient,
        *,
        jwks_ttl_seconds: float = 300.0,
        jwks_refresh_cooldown_seconds: float = 30.0,
    ) -> None:
        self._settings = settings
        self.http = http
        self._metadata: ProviderMetadata | None = None
        self._lock = asyncio.Lock()
        self.jwks = JwksCache(
            self._fetch_jwks,
            ttl_seconds=jwks_ttl_seconds,
            refresh_cooldown_seconds=jwks_refresh_cooldown_seconds,
        )

    async def metadata(self) -> ProviderMetadata:
        if self._metadata is not None:
            return self._metadata
        async with self._lock:  # single flight: a burst of first requests reads discovery once
            if self._metadata is None:
                self._metadata = await self._discover()
            return self._metadata

    async def _discover(self) -> ProviderMetadata:
        url = self._settings.issuer + DISCOVERY_PATH
        try:
            response = await self.http.get(url, headers={"Accept": "application/json"})
        except httpx.HTTPError:
            raise ProviderUnavailable("discovery_unreachable") from None
        if response.status_code != 200:
            raise ProviderUnavailable("discovery_status")
        document = read_json_object(response, limit=MAX_DISCOVERY_BYTES, reason="discovery")
        return parse_discovery(document, self._settings.issuer)

    async def _fetch_jwks(self) -> dict[str, Any]:
        try:
            metadata = await self.metadata()
        except ProviderUnavailable as exc:
            raise ValueError(exc.reason) from None  # JwksCache treats ValueError as "keep the cached keys"
        return await fetch_jwks(self.http, metadata.jwks_uri)


def new_http_client(settings: RelyingPartySettings) -> httpx.AsyncClient:
    """The application's only HTTP client: no redirects, no proxy from the environment, a hard timeout."""
    return httpx.AsyncClient(
        timeout=httpx.Timeout(settings.http_timeout_seconds),
        follow_redirects=False,
        trust_env=False,
        headers={"User-Agent": f"accesshub-demo-{settings.client_id}"},
    )
