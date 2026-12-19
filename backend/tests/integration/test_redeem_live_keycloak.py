"""The redeem endpoint against the LIVE Keycloak (step 3.3): the real API, its real service account,
Keycloak's real e-mail (read from Mailpit), temporary aht- identities (always cleaned up)."""

from __future__ import annotations

import asyncio
import secrets
import uuid
from types import SimpleNamespace

import httpx
import pytest
from sqlalchemy import text

from app.core.config import Settings
from app.core.http import build_keycloak_http_client
from app.keycloak.admin import PASSKEY_SETUP_ACTION, KeycloakAdminClient
from app.services import redemption
from tests.support.api import api_client
from tests.support.keycloak_mail import link_claims, setup_link
from tests.support.keycloak_resources import email_for, new_name
from tests.support.mailpit import Mailpit
from tests.support.seed import token_hash

pytestmark = pytest.mark.integration

REDEEM = "/api/v1/invitations/redeem"
CALLBACK = "http://localhost:5173/auth/callback"


def _create_identity() -> tuple[str, uuid.UUID, uuid.UUID]:
    async def create():
        settings = Settings()
        async with build_keycloak_http_client(settings) as http:
            kc = KeycloakAdminClient(
                http,
                realm=settings.keycloak_realm,
                client_id=settings.keycloak_client_id,
                client_secret=settings.keycloak_client_secret,
            )
            alias = new_name()
            org_id = await kc.create_organization(name=f"Test {alias}", alias=alias)
            user_id = await kc.create_user(email=email_for(alias), first_name="Live", last_name="Test")
            await kc.add_organization_member(org_id, user_id)
            return alias, org_id, user_id

    return asyncio.run(create())


@pytest.fixture
def world(kc_resources, superuser_engine):
    """A Keycloak identity (exactly as Phase 2 creates one) + the matching AccessHub rows + an invitation."""
    alias, org_id, user_id = _create_identity()
    kc_resources.track_user(user_id)
    kc_resources.track_organization(org_id)
    company_id, employee_id, invitation_id = uuid.uuid4(), uuid.uuid4(), uuid.uuid4()
    token, email = secrets.token_urlsafe(32), email_for(alias)
    with superuser_engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO accesshub.companies (id, name, slug, keycloak_org_id) VALUES (:c, 'Live', :s, :o)"
            ),
            {"c": company_id, "s": alias, "o": org_id},
        )
        conn.execute(
            text(
                "INSERT INTO accesshub.employees (id, company_id, keycloak_user_id, email, first_name, last_name)"
                " VALUES (:e, :c, :u, :m, 'Live', 'Test')"
            ),
            {"e": employee_id, "c": company_id, "u": user_id, "m": email},
        )
        conn.execute(
            text(
                "INSERT INTO accesshub.invitations (id, company_id, employee_id, token_hash, sent_to_email, purpose,"
                " created_by_sub, expires_at) VALUES (:i, :c, :e, :h, :m, 'onboarding', :u, now() + interval '30 minutes')"
            ),
            {
                "i": invitation_id,
                "c": company_id,
                "e": employee_id,
                "h": token_hash(token),
                "m": email,
                "u": user_id,
            },
        )
    mailpit = Mailpit()
    mailpit.watch(email)
    yield SimpleNamespace(
        user_id=user_id,
        email=email,
        token=token,
        invitation_id=invitation_id,
        employee_id=employee_id,
        mailpit=mailpit,
    )
    mailpit.cleanup()


@pytest.fixture
def client(test_database):
    ip = f"198.18.{secrets.randbelow(256)}.{1 + secrets.randbelow(254)}"
    with api_client(test_database.app_settings, client_address=ip) as (http, _):  # REAL Keycloak client
        yield http


def status_of(superuser_engine, world) -> tuple[str, str]:
    with superuser_engine.connect() as su:
        invitation = su.execute(
            text("SELECT status FROM accesshub.invitations WHERE id = :i"), {"i": world.invitation_id}
        ).scalar_one()
        employee = su.execute(
            text("SELECT status FROM accesshub.employees WHERE id = :e"), {"e": world.employee_id}
        ).scalar_one()
    return invitation, employee


def test_redeem_hands_over_to_the_live_keycloak(world, client, keycloak_admin_api, superuser_engine) -> None:
    response = client.post(REDEEM, json={"token": world.token})

    assert response.status_code == 200, response.text
    assert response.json() == {"next_step": "check_email"}
    user = keycloak_admin_api.get(f"/users/{world.user_id}")
    assert (user["enabled"], user["emailVerified"], user["requiredActions"]) == (
        True,
        True,
        [PASSKEY_SETUP_ACTION],
    )
    assert keycloak_admin_api.get(f"/users/{world.user_id}/credentials") == []  # no password was created
    mappings = keycloak_admin_api.get(f"/users/{world.user_id}/role-mappings")
    assert [r["name"] for r in mappings.get("realmMappings", [])] == ["default-roles-accesshub"]
    assert not mappings.get("clientMappings")

    (message,) = world.mailpit.messages_to(world.email)
    claims = link_claims(setup_link(message["Text"]))
    assert claims["exp"] - claims["iat"] == 600  # verified: a 10-minute link
    assert claims["rqac"] == [PASSKEY_SETUP_ACTION]
    assert (claims["azp"], claims["reduri"], claims["sub"]) == (
        "accesshub-portal",
        CALLBACK,
        str(world.user_id),
    )
    assert world.token not in message["Text"] and "/invite#" not in message["Text"]

    assert status_of(superuser_engine, world) == ("redeemed", "invited")  # redeemed, NOT activated


def test_a_failed_commit_restores_keycloak_and_the_emailed_link_stops_working(
    world, client, keycloak_admin_api, superuser_engine, monkeypatch
) -> None:
    async def broken_commit(session):
        from sqlalchemy.exc import OperationalError

        raise OperationalError("COMMIT", {}, Exception("simulated database failure"))

    monkeypatch.setattr(redemption, "_commit", broken_commit)

    failed = client.post(REDEEM, json={"token": world.token})

    assert failed.status_code == 503
    user = keycloak_admin_api.get(f"/users/{world.user_id}")
    assert (user["enabled"], user["emailVerified"], user["requiredActions"]) == (False, False, [])  # restored
    assert status_of(superuser_engine, world) == ("pending", "invited")
    (sent_before_failure,) = world.mailpit.messages_to(world.email)  # Keycloak e-mailed before the commit
    stale_link = setup_link(sent_before_failure["Text"])
    with httpx.Client(follow_redirects=False, trust_env=False, timeout=15) as browser:
        assert browser.get(stale_link).status_code == 400  # useless while the account is disabled

    monkeypatch.undo()
    retried = client.post(REDEEM, json={"token": world.token})

    assert retried.status_code == 200
    assert status_of(superuser_engine, world) == ("redeemed", "invited")
    messages = world.mailpit.messages_to(world.email, expected=2)
    fresh_link = next(setup_link(m["Text"]) for m in messages if setup_link(m["Text"]) != stale_link)
    with httpx.Client(follow_redirects=False, trust_env=False, timeout=15) as browser:
        assert browser.get(fresh_link).status_code == 200
