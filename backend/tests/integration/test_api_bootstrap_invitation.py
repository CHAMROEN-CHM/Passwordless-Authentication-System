"""Step 3.2.1: the first company admin's onboarding invitation comes from the platform bootstrap flow,
through the SAME invitation service HR uses. Platform admins still do not hold employee:invite."""

from __future__ import annotations

import asyncio
import hashlib
import logging
import uuid
from datetime import timedelta
from types import SimpleNamespace
from urllib.parse import urlsplit

import httpx
import pytest
from sqlalchemy import text

from app.authz.permissions import PLATFORM_ADMIN_PERMISSIONS, Permission
from app.main import create_app
from tests.support.api import api_client, bearer, trust_test_tokens
from tests.support.fake_keycloak import RecordingKeycloakAdmin
from tests.support.fake_mailer import RecordingMailer

pytestmark = pytest.mark.integration


@pytest.fixture(scope="module")
def api(test_database):
    with api_client(
        test_database.app_settings, keycloak_admin=RecordingKeycloakAdmin(), mailer=RecordingMailer()
    ) as (client, app):
        yield SimpleNamespace(client=client, app=app)


@pytest.fixture
def keycloak(api) -> RecordingKeycloakAdmin:
    api.app.state.keycloak_admin = fake = RecordingKeycloakAdmin()
    return fake


@pytest.fixture
def mailer(api) -> RecordingMailer:
    api.app.state.mailer = fake = RecordingMailer()
    return fake


@pytest.fixture
def platform(tenants) -> dict[str, str]:
    return bearer(tenants.platform_admin_sub)


def new_company(api, platform) -> dict:
    response = api.client.post(
        "/api/v1/platform/companies",
        json={"name": "Boot Ltd", "slug": f"boot-{uuid.uuid4().hex[:8]}"},
        headers=platform,
    )
    assert response.status_code == 201, response.text
    return response.json()


def person() -> dict:
    return {
        "email": f"first.admin.{uuid.uuid4().hex[:8]}@boot.test",
        "first_name": "First",
        "last_name": "Admin",
    }


def bootstrap_url(company: dict) -> str:
    return f"/api/v1/platform/companies/{company['id']}/admins"


def rows(superuser_engine, sql: str, **params) -> list:
    with superuser_engine.connect() as su:
        return list(su.execute(text(sql), params).mappings())


# ------------------------------------------------------------------ the happy path


def test_first_admin_receives_an_invitation_bound_to_their_company_and_address(
    api, keycloak, mailer, platform, tenants, superuser_engine, caplog
) -> None:
    company, admin = new_company(api, platform), person()

    with caplog.at_level(logging.DEBUG):
        response = api.client.post(bootstrap_url(company), json=admin, headers=platform)

    assert response.status_code == 201, response.text
    employee = response.json()
    # One e-mail, to the address on record (the one the employee row now holds).
    (message,) = mailer.sent
    (record,) = rows(
        superuser_engine, "SELECT email FROM accesshub.employees WHERE id = :e", e=employee["id"]
    )
    assert message["To"] == record["email"] == admin["email"]
    (link,) = mailer.links()
    token = urlsplit(link).fragment

    # The invitation belongs to exactly this company and this employee; only the digest is stored.
    (invitation,) = rows(
        superuser_engine,
        "SELECT company_id, employee_id, sent_to_email, purpose, status, token_hash, created_by_sub,"
        " expires_at - created_at AS lifetime FROM accesshub.invitations WHERE employee_id = :e",
        e=employee["id"],
    )
    assert str(invitation["company_id"]) == company["id"]
    assert str(invitation["employee_id"]) == employee["id"]
    assert (invitation["sent_to_email"], invitation["purpose"], invitation["status"]) == (
        admin["email"],
        "onboarding",
        "pending",
    )
    assert bytes(invitation["token_hash"]) == hashlib.sha256(token.encode()).digest()
    assert invitation["lifetime"] == timedelta(minutes=30)
    assert invitation["created_by_sub"] == tenants.platform_admin_sub

    # Audited in the new company's own trail, by the platform admin; the token is nowhere.
    events = rows(
        superuser_engine,
        "SELECT action, outcome, actor_type, details::text AS raw FROM accesshub.audit_events"
        " WHERE company_id = :c",
        c=company["id"],
    )
    actions = sorted(e["action"] for e in events)
    assert actions == [
        "company.created",
        "employee.created",
        "invitation.created",
        "invitation.sent",
        "role.granted",
    ]
    assert {e["actor_type"] for e in events} == {"platform_admin"}
    assert not any(token in e["raw"] or "/invite#" in e["raw"] for e in events)
    assert token not in response.text and "invite#" not in response.text
    assert all(
        token not in r.getMessage() and "/invite#" + token not in r.getMessage() for r in caplog.records
    )


# ------------------------------------------------------------------ authorization stays as it was


def test_platform_admins_still_do_not_hold_employee_invite(
    api, keycloak, mailer, platform, superuser_engine
) -> None:
    company = new_company(api, platform)
    employee = api.client.post(bootstrap_url(company), json=person(), headers=platform).json()
    path = f"/api/v1/employees/{employee['id']}/invitations"

    assert Permission.EMPLOYEE_INVITE not in PLATFORM_ADMIN_PERMISSIONS
    assert api.client.post(path, headers=platform).status_code == 403  # cannot re-send via the HR route
    assert api.client.get(path, headers=platform).status_code == 403
    assert len(mailer.sent) == 1  # only the bootstrap invitation
    denied = rows(
        superuser_engine,
        "SELECT reason FROM accesshub.audit_events WHERE action = 'authz.denied' AND actor_type = 'platform_admin'"
        " AND details->>'route' = '/api/v1/employees/{employee_id}/invitations'",
    )
    assert {d["reason"] for d in denied} == {"missing_permission:employee:invite"}


def test_only_platform_admins_can_bootstrap(api, keycloak, mailer, platform, tenants) -> None:
    company = new_company(api, platform)

    for person_label in ("company_admin", "hr_manager", "employee"):
        headers = bearer(tenants.acme.employees[person_label].keycloak_user_id, tenants.acme)
        assert api.client.post(bootstrap_url(company), json=person(), headers=headers).status_code == 403

    assert mailer.sent == [] and keycloak.users == {}


def test_bootstrap_cannot_be_repeated_to_plant_admins_or_send_more_invitations(
    api, keycloak, mailer, platform, superuser_engine
) -> None:
    company, admin = new_company(api, platform), person()

    first = api.client.post(bootstrap_url(company), json=admin, headers=platform)
    same_person_again = api.client.post(bootstrap_url(company), json=admin, headers=platform)
    someone_else = api.client.post(bootstrap_url(company), json=person(), headers=platform)

    assert (first.status_code, same_person_again.status_code, someone_else.status_code) == (201, 409, 409)
    assert len(mailer.sent) == 1
    invitations = rows(
        superuser_engine, "SELECT id FROM accesshub.invitations WHERE company_id = :c", c=company["id"]
    )
    assert len(invitations) == 1


def test_other_companies_cannot_see_the_first_admins_invitation(
    api, keycloak, mailer, platform, tenants
) -> None:
    company = new_company(api, platform)
    employee = api.client.post(bootstrap_url(company), json=person(), headers=platform).json()
    acme_admin = bearer(tenants.acme.employees["company_admin"].keycloak_user_id, tenants.acme)

    response = api.client.get(f"/api/v1/employees/{employee['id']}/invitations", headers=acme_admin)

    assert response.status_code == 404


# ------------------------------------------------------------------ failure


def test_mail_failure_rolls_back_the_whole_bootstrap_and_a_retry_works(
    api, keycloak, mailer, platform, superuser_engine
) -> None:
    company, admin = new_company(api, platform), person()
    mailer.fail = True

    failed = api.client.post(bootstrap_url(company), json=admin, headers=platform)

    assert failed.status_code == 503
    assert failed.json()["detail"] == "E-mail service unavailable, please try again"
    assert (
        rows(superuser_engine, "SELECT id FROM accesshub.employees WHERE email = :e", e=admin["email"]) == []
    )
    assert (
        rows(superuser_engine, "SELECT id FROM accesshub.invitations WHERE company_id = :c", c=company["id"])
        == []
    )
    assert keycloak.users == {} and "delete_user" in keycloak.operations()  # no orphaned identity
    failures = rows(
        superuser_engine,
        "SELECT outcome, reason, actor_type FROM accesshub.audit_events WHERE company_id = :c AND action = :a",
        c=company["id"],
        a="invitation.sent",
    )
    assert [tuple(f.values()) for f in failures] == [("failure", "mail_unavailable", "platform_admin")]

    mailer.fail = False
    retry = api.client.post(bootstrap_url(company), json=admin, headers=platform)

    assert retry.status_code == 201  # not stuck behind the "only once" rule
    assert [m["To"] for m in mailer.sent] == [admin["email"]]


# ------------------------------------------------------------------ concurrency


class SlowMailer(RecordingMailer):
    """Holds the first request's transaction open long enough for a second request to overlap it."""

    async def send(self, message) -> None:
        await asyncio.sleep(0.5)
        await super().send(message)


@pytest.mark.anyio
async def test_two_simultaneous_bootstraps_give_one_admin_and_one_invitation(
    test_database, tenants, superuser_engine
) -> None:
    settings = test_database.app_settings
    app = create_app(settings)
    keycloak, mailer = RecordingKeycloakAdmin(), SlowMailer()
    platform = bearer(tenants.platform_admin_sub)
    async with app.router.lifespan_context(app):
        trust_test_tokens(app, settings)
        app.state.keycloak_admin, app.state.mailer = keycloak, mailer
        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://api.test") as client:
            created = await client.post(
                "/api/v1/platform/companies",
                json={"name": "Race Ltd", "slug": f"race-{uuid.uuid4().hex[:8]}"},
                headers=platform,
            )
            company = created.json()
            first, second = await asyncio.gather(
                client.post(bootstrap_url(company), json=person(), headers=platform),
                client.post(bootstrap_url(company), json=person(), headers=platform),
            )

    assert sorted([first.status_code, second.status_code]) == [201, 409]
    admins = rows(
        superuser_engine,
        "SELECT employee_id FROM accesshub.employee_roles WHERE company_id = :c AND role = 'company_admin'",
        c=company["id"],
    )
    invitations = rows(
        superuser_engine, "SELECT id FROM accesshub.invitations WHERE company_id = :c", c=company["id"]
    )
    assert len(admins) == 1 and len(invitations) == 1
    assert len(mailer.sent) == 1
    assert keycloak.operations().count("create_user") == 1  # the loser stopped before touching Keycloak
