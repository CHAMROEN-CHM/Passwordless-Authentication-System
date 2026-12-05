"""Decision D7 over HTTP: 10 redeem attempts per minute per client address, then 429.

Each test builds its own app with the proxy configuration it needs and a random client address, so tests
never share a rate-limit bucket.
"""

from __future__ import annotations

import asyncio
import secrets
import time
from collections import Counter
from contextlib import contextmanager

import httpx
import pytest

from app.main import create_app
from tests.support.api import api_client, trust_test_tokens
from tests.support.fake_keycloak import RecordingKeycloakAdmin
from tests.support.seed import seed_company

pytestmark = pytest.mark.integration

REDEEM = "/api/v1/invitations/redeem"
TOO_MANY = {"detail": "Too many attempts. Please wait a minute and try again."}


def random_ip() -> str:
    return f"198.18.{secrets.randbelow(256)}.{1 + secrets.randbelow(254)}"


def junk() -> dict:
    return {"token": secrets.token_urlsafe(32)}  # well-formed but unknown: an invalid attempt


@contextmanager
def app_from(test_database, *, ip: str | None = None, **overrides):
    settings = test_database.app_settings.model_copy(update=overrides)
    keycloak = RecordingKeycloakAdmin()
    with api_client(settings, keycloak_admin=keycloak, client_address=ip or random_ip()) as (client, _):
        yield client, keycloak


def test_ten_attempts_are_answered_and_the_eleventh_is_429(test_database) -> None:
    with app_from(test_database) as (client, _):
        statuses = [client.post(REDEEM, json=junk()).status_code for _ in range(10)]
        eleventh = client.post(REDEEM, json=junk())

    assert statuses == [410] * 10  # invalid attempts count
    assert eleventh.status_code == 429
    assert eleventh.json() == TOO_MANY  # says nothing about the token
    assert eleventh.headers["retry-after"] == "60"


def test_a_valid_token_cannot_slip_past_the_limit(test_database, superuser_engine) -> None:
    with superuser_engine.begin() as conn:
        company = seed_company(conn, "rlim")
    invitation = company.invitations["invited"]

    with app_from(test_database) as (client, keycloak):
        for _ in range(10):
            client.post(REDEEM, json=junk())
        blocked = client.post(REDEEM, json={"token": invitation.token})

    assert blocked.status_code == 429
    assert keycloak.calls == []  # never reached the token check or Keycloak
    from tests.integration.test_api_redeem import invitation_status

    assert invitation_status(superuser_engine, invitation.id) == "pending"


def test_spoofed_forwarded_for_headers_are_ignored_without_a_trusted_proxy(test_database) -> None:
    with app_from(test_database) as (client, _):
        statuses = [
            client.post(REDEEM, json=junk(), headers={"X-Forwarded-For": random_ip()}).status_code
            for _ in range(11)
        ]

    assert statuses == [410] * 10 + [429]  # a new fake address per request does not help


def test_behind_a_trusted_proxy_each_client_has_its_own_allowance(test_database) -> None:
    proxy = "10.251.0.1"
    alice, bob = random_ip(), random_ip()
    with app_from(test_database, ip=proxy, trusted_proxies=["10.251.0.0/24"]) as (client, _):
        alice_statuses = [
            client.post(REDEEM, json=junk(), headers={"X-Forwarded-For": alice}).status_code
            for _ in range(11)
        ]
        bob_status = client.post(REDEEM, json=junk(), headers={"X-Forwarded-For": bob}).status_code
        # Alice prepends a fake address; the proxy still appends her real one on the right.
        alice_spoofing = client.post(
            REDEEM, json=junk(), headers={"X-Forwarded-For": f"{random_ip()}, {alice}"}
        ).status_code

    assert alice_statuses == [410] * 10 + [429]
    assert bob_status == 410
    assert alice_spoofing == 429


def test_independent_direct_client_addresses(test_database) -> None:
    with app_from(test_database) as (first, _), app_from(test_database) as (second, _):
        exhausted = [first.post(REDEEM, json=junk()).status_code for _ in range(11)]
        fresh = second.post(REDEEM, json=junk()).status_code

    assert exhausted[-1] == 429 and fresh == 410


def test_the_window_expires_and_attempts_are_allowed_again(test_database) -> None:
    with app_from(test_database, redeem_rate_limit_window_seconds=1) as (client, _):
        statuses = [client.post(REDEEM, json=junk()).status_code for _ in range(11)]
        time.sleep(1.2)
        after_window = client.post(REDEEM, json=junk()).status_code

    assert statuses == [410] * 10 + [429]
    assert after_window == 410


@pytest.mark.anyio
async def test_concurrent_requests_cannot_exceed_the_limit(test_database) -> None:
    app = create_app(test_database.app_settings)
    async with app.router.lifespan_context(app):
        trust_test_tokens(app, test_database.app_settings)
        app.state.keycloak_admin = RecordingKeycloakAdmin()
        transport = httpx.ASGITransport(app=app, client=(random_ip(), 50000))
        async with httpx.AsyncClient(transport=transport, base_url="http://api.test") as client:
            responses = await asyncio.gather(*(client.post(REDEEM, json=junk()) for _ in range(25)))

    assert Counter(r.status_code for r in responses) == {410: 10, 429: 15}
