"""Cache of Keycloak's public signing keys (the JWKS document).

Security rules (docs/phase-2-design.md, section 1):
* Keys come ONLY from the configured JWKS URL - never from URLs or keys inside a token.
* Only signing keys are kept: use=sig, kty=RSA, alg=RS256. Keycloak also publishes an RSA-OAEP
  *encryption* key; it must never be used to verify signatures.
* Refreshes: when the cache is older than the TTL, or when a token names an unknown key id
  (key rotation). A cooldown stops attackers from forcing a refresh on every request.
* If Keycloak is unreachable, the last good keys are kept. If keys were never loaded at all,
  validation fails closed (JwksUnavailableError -> HTTP 503).
"""

from __future__ import annotations

import asyncio
import logging
import time
from collections.abc import Awaitable, Callable
from typing import Any

import httpx
from jwt import PyJWK
from jwt.exceptions import PyJWTError

logger = logging.getLogger(__name__)

MAX_JWKS_BYTES = 64 * 1024

JwksFetcher = Callable[[], Awaitable[dict[str, Any]]]
Clock = Callable[[], float]


class JwksUnavailableError(Exception):
    """Signing keys have never been loaded, so no token can be verified."""


def parse_signing_keys(document: Any) -> dict[str, PyJWK]:
    """Return {kid: key} for the RS256 signing keys in a JWKS document; ignore everything else."""
    keys: dict[str, PyJWK] = {}
    entries = document.get("keys") if isinstance(document, dict) else None
    if not isinstance(entries, list):
        return keys
    for entry in entries:
        if not isinstance(entry, dict):
            continue
        kid = entry.get("kid")
        if not isinstance(kid, str) or not kid:
            continue
        if entry.get("use") != "sig" or entry.get("kty") != "RSA" or entry.get("alg") != "RS256":
            continue
        try:
            keys[kid] = PyJWK(entry, algorithm="RS256")
        except (PyJWTError, ValueError):
            # One broken entry must not prevent the good keys from loading.
            logger.warning("Ignoring an unusable key in the JWKS document (kid=%s)", kid)
    return keys


async def fetch_jwks(client: httpx.AsyncClient, path: str) -> dict[str, Any]:
    """Download the JWKS document from Keycloak (path relative to the client's base URL)."""
    response = await client.get(path, headers={"Accept": "application/json"})
    response.raise_for_status()  # also raises on redirects, which are never followed
    if len(response.content) > MAX_JWKS_BYTES:
        raise ValueError("JWKS document is unexpectedly large")
    document = response.json()
    if not isinstance(document, dict):
        raise ValueError("JWKS document is not a JSON object")
    return document


class JwksCache:
    def __init__(
        self,
        fetch: JwksFetcher,
        *,
        ttl_seconds: float = 300.0,
        refresh_cooldown_seconds: float = 30.0,
        clock: Clock = time.monotonic,
    ) -> None:
        self._fetch = fetch
        self._ttl = ttl_seconds
        self._cooldown = refresh_cooldown_seconds
        self._clock = clock
        self._keys: dict[str, PyJWK] = {}
        self._loaded_at: float | None = None
        self._last_attempt: float | None = None
        self._lock = asyncio.Lock()

    async def get_signing_key(self, kid: str) -> PyJWK | None:
        """Return the signing key for `kid`, or None if Keycloak does not publish it."""
        # Both refresh calls WAIT for any refresh already in progress (they queue on the lock),
        # and decide about the cooldown only inside the lock. So a burst of requests at startup
        # waits for the first load instead of failing.
        if self._is_stale():
            await self._refresh(unknown_kid=None)

        key = self._keys.get(kid)
        if key is None:
            # Possibly a freshly rotated key: refresh once (rate-limited by the cooldown).
            await self._refresh(unknown_kid=kid)
            key = self._keys.get(kid)

        if self._loaded_at is None:
            raise JwksUnavailableError("Keycloak signing keys have never been loaded")
        return key

    def _is_stale(self) -> bool:
        return self._loaded_at is None or self._clock() - self._loaded_at >= self._ttl

    def _cooldown_over(self) -> bool:
        return self._last_attempt is None or self._clock() - self._last_attempt >= self._cooldown

    async def _refresh(self, *, unknown_kid: str | None) -> None:
        async with self._lock:  # single flight: concurrent requests share one refresh
            # Re-check: another request may have refreshed while we waited for the lock.
            if unknown_kid is not None and unknown_kid in self._keys:
                return
            if unknown_kid is None and not self._is_stale():
                return
            if not self._cooldown_over():
                return

            self._last_attempt = self._clock()
            try:
                keys = parse_signing_keys(await self._fetch())
            except (httpx.HTTPError, ValueError) as exc:
                logger.warning(
                    "JWKS refresh failed (%s); keeping %d cached key(s)", type(exc).__name__, len(self._keys)
                )
                return
            if not keys:
                logger.warning("JWKS document had no usable signing keys; keeping cached keys")
                return

            self._keys = keys
            self._loaded_at = self._last_attempt
            logger.info("Loaded %d Keycloak signing key(s)", len(keys))
