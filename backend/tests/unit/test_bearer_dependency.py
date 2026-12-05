"""HTTP behaviour of the bearer-token dependency: status codes, headers, no information leaks."""

from __future__ import annotations

import logging
import time

import pytest
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient

from app.auth.dependencies import get_verified_token
from app.auth.jwks import JwksCache
from app.auth.tokens import TokenValidator, VerifiedToken
from tests.support.tokens import (
    AUDIENCE,
    ISSUER,
    PORTAL_CLIENT,
    FakeJwksSource,
    TokenFactory,
    jwks_document,
    new_signing_key,
)

KEY = new_signing_key("kid-http")
TOKENS = TokenFactory(KEY)


def _app(source: FakeJwksSource) -> FastAPI:
    app = FastAPI()
    app.state.token_validator = TokenValidator(
        jwks=JwksCache(source), issuer=ISSUER, audience=AUDIENCE, allowed_clients=[PORTAL_CLIENT]
    )

    @app.get("/probe")
    async def probe(token: VerifiedToken = Depends(get_verified_token)) -> dict[str, str]:  # noqa: B008
        return {"sub": str(token.subject)}

    return app


@pytest.fixture
def client() -> TestClient:
    return TestClient(_app(FakeJwksSource(jwks_document(KEY))))


def test_valid_token_reaches_the_endpoint(client) -> None:
    claims = TOKENS.claims()
    response = client.get("/probe", headers={"Authorization": f"Bearer {TOKENS.sign(claims)}"})

    assert response.status_code == 200
    assert response.json() == {"sub": claims["sub"]}


def test_scheme_name_is_case_insensitive(client) -> None:
    assert client.get("/probe", headers={"Authorization": f"bearer {TOKENS.issue()}"}).status_code == 200


def test_missing_token_asks_for_bearer_authentication(client) -> None:
    response = client.get("/probe")

    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Bearer"


@pytest.mark.parametrize("value", ["Basic dXNlcjpwYXNz", "Bearer", "Bearer   ", "Token abc", "Bearer a b"])
def test_non_bearer_credentials_are_rejected(client, value) -> None:
    response = client.get("/probe", headers={"Authorization": value})

    assert response.status_code == 401
    assert response.headers["www-authenticate"] == 'Bearer error="invalid_token"'


def test_two_authorization_headers_are_rejected(client) -> None:
    token = TOKENS.issue()
    response = client.get(
        "/probe", headers=[("Authorization", f"Bearer {token}"), ("Authorization", f"Bearer {token}")]
    )

    assert response.status_code == 401


def test_every_invalid_token_gets_the_same_answer(client) -> None:
    # Expired, wrong audience and forged signature must be indistinguishable to the caller.
    impostor = TokenFactory(new_signing_key(KEY.kid))
    bad_tokens = [
        TOKENS.issue(exp=int(time.time()) - 600),
        TOKENS.issue(aud="account"),
        impostor.issue(),
    ]
    responses = [client.get("/probe", headers={"Authorization": f"Bearer {t}"}) for t in bad_tokens]

    assert {r.status_code for r in responses} == {401}
    assert len({r.text for r in responses}) == 1
    assert len({r.headers["www-authenticate"] for r in responses}) == 1


def test_keycloak_unreachable_on_first_use_fails_closed() -> None:
    source = FakeJwksSource(jwks_document(KEY))
    source.fail = True
    client = TestClient(_app(source))

    response = client.get("/probe", headers={"Authorization": f"Bearer {TOKENS.issue()}"})

    assert response.status_code == 503


def test_rejected_token_is_never_written_to_the_log(client, caplog) -> None:
    token = TOKENS.issue(aud="account")
    with caplog.at_level(logging.DEBUG):
        client.get("/probe", headers={"Authorization": f"Bearer {token}"})

    assert "wrong_audience" in caplog.text  # the reason IS logged...
    assert token not in caplog.text  # ...the token is not
    assert token.split(".")[2] not in caplog.text
