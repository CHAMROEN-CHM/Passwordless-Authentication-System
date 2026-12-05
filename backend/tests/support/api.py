"""API test harness: the REAL app (real middleware, dependencies, RLS) against `accesshub_test`.

Only these are swapped: the token validator trusts an in-memory test key instead of Keycloak's, and
the Keycloak admin client (step 2.7) and the mailer (step 3.2) can be replaced by recording fakes.
"""

from __future__ import annotations

import uuid
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from typing import Any

from fastapi import FastAPI
from fastapi.testclient import TestClient

from app.auth.jwks import JwksCache
from app.auth.tokens import TokenValidator
from app.core.config import Settings
from app.main import create_app
from tests.support.seed import SeededCompany
from tests.support.tokens import REMOVE, FakeJwksSource, TokenFactory, jwks_document, new_signing_key

API_TEST_KEY = new_signing_key("kid-api-tests")
_USE_COMPANY = object()


def trust_test_tokens(app: FastAPI, settings: Settings) -> None:
    """Make a started app accept tokens signed by API_TEST_KEY (with every other check unchanged)."""
    app.state.token_validator = TokenValidator(
        jwks=JwksCache(FakeJwksSource(jwks_document(API_TEST_KEY))),
        issuer=settings.keycloak_issuer,
        audience=settings.api_audience,
        allowed_clients=settings.allowed_token_clients,
        leeway_seconds=settings.token_clock_skew_seconds,
        max_lifetime_seconds=settings.access_token_max_lifetime_seconds,
    )


@contextmanager
def api_client(
    settings: Settings,
    *,
    extra_routes: dict[str, Callable[..., Any]] | None = None,
    keycloak_admin: Any = None,
    mailer: Any = None,
    client_address: str = "testclient",
) -> Iterator[tuple[TestClient, FastAPI]]:
    app = create_app(settings)
    for path, endpoint in (extra_routes or {}).items():
        app.add_api_route(path, endpoint, methods=["GET"])
    with TestClient(app, client=(client_address, 50000)) as client:
        trust_test_tokens(app, settings)
        if keycloak_admin is not None:
            app.state.keycloak_admin = keycloak_admin
        if mailer is not None:
            app.state.mailer = mailer
        yield client, app


def bearer(
    sub: uuid.UUID,
    company: SeededCompany | None = None,
    *,
    organization: Any = _USE_COMPANY,
    **claims: Any,
) -> dict[str, str]:
    """Authorization header for `sub`. By default the organization claim matches `company`."""
    if organization is _USE_COMPANY:
        organization = {company.slug: {"id": str(company.keycloak_org_id)}} if company is not None else REMOVE
    token = TokenFactory(API_TEST_KEY).issue(sub=str(sub), organization=organization, **claims)
    return {"Authorization": f"Bearer {token}"}
