"""The validator against the REAL Keycloak keys (read-only)."""

from __future__ import annotations

import httpx
import pytest

from app.auth.jwks import JwksCache, fetch_jwks, parse_signing_keys
from app.auth.tokens import InvalidTokenError, TokenValidator
from app.core.config import Settings
from app.core.http import build_keycloak_http_client
from tests.integration.test_infrastructure import _InfraSecrets

pytestmark = [pytest.mark.integration, pytest.mark.anyio]


async def test_real_jwks_yields_only_the_signing_key() -> None:
    settings = Settings()
    async with build_keycloak_http_client(settings) as client:
        document = await fetch_jwks(client, settings.jwks_path)

    published = {k["kid"]: k for k in document["keys"]}
    accepted = parse_signing_keys(document)

    assert any(k.get("use") == "enc" for k in published.values()), "Keycloak publishes an encryption key"
    assert accepted, "at least one signing key must be accepted"
    for kid in accepted:
        assert published[kid]["use"] == "sig" and published[kid]["alg"] == "RS256"


async def test_real_token_from_another_realm_on_the_same_keycloak_is_rejected() -> None:
    settings = Settings()
    infra = _InfraSecrets()  # type: ignore[call-arg]
    # A genuine, correctly signed Keycloak token - but from the MASTER realm (test-only admin login).
    response = httpx.post(
        f"{settings.keycloak_public_url}/realms/master/protocol/openid-connect/token",
        data={
            "grant_type": "password",
            "client_id": "admin-cli",
            "username": infra.kc_bootstrap_admin_username,
            "password": infra.kc_bootstrap_admin_password.get_secret_value(),
        },
        timeout=10,
    )
    response.raise_for_status()
    master_token = response.json()["access_token"]

    async with build_keycloak_http_client(settings) as client:
        validator = TokenValidator(
            jwks=JwksCache(lambda: fetch_jwks(client, settings.jwks_path)),
            issuer=settings.keycloak_issuer,
            audience=settings.api_audience,
            allowed_clients=settings.allowed_token_clients,
        )
        with pytest.raises(InvalidTokenError) as exc_info:
            await validator.validate(master_token)

    # The master realm signs with its own keys, which the accesshub realm does not publish.
    assert exc_info.value.reason == "unknown_kid"
