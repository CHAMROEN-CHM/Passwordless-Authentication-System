"""Phase 3.5c: the onboarding principal - the ONE way an invited employee gets past authentication.

It must apply every Phase 2 check (subject -> our database -> company -> organization claim), let only
`invited` (and `active`, for a harmless repeat) through, carry exactly `self:activate` and nothing else,
and leave every normal route as closed to invited employees as before.
"""

from __future__ import annotations

import time
import uuid

import pytest
from fastapi import Depends
from sqlalchemy import text

from app.authz.dependencies import require_self_activation
from app.authz.principal import OnboardingPrincipal
from tests.support.api import api_client, bearer
from tests.support.seed import seed_company, seed_platform_admin
from tests.support.tokens import REMOVE

pytestmark = pytest.mark.integration


async def onboarding_probe(principal: OnboardingPrincipal = Depends(require_self_activation())) -> dict:  # noqa: B008
    return {
        "employee_id": str(principal.employee_id),
        "company_id": str(principal.company_id),
        "status": principal.status,
        "permissions": sorted(principal.permissions),
        "auth_time": principal.auth_time.timestamp() if principal.auth_time else None,
    }


@pytest.fixture(scope="module")
def world(superuser_engine):
    with superuser_engine.begin() as conn:
        acme, beta, closed = (
            seed_company(conn, "acme"),
            seed_company(conn, "beta"),
            seed_company(conn, "closed"),
        )
        conn.execute(
            text("UPDATE accesshub.companies SET status = 'suspended' WHERE id = :c"), {"c": closed.id}
        )
        return {"acme": acme, "beta": beta, "closed": closed, "platform_admin": seed_platform_admin(conn)}


@pytest.fixture(scope="module")
def client(test_database):
    with api_client(test_database.app_settings, extra_routes={"/test/onboarding": onboarding_probe}) as (
        client,
        _,
    ):
        yield client


def _audit(superuser_engine, sub: uuid.UUID) -> list[tuple[str, str, str]]:
    with superuser_engine.connect() as su:
        return [
            tuple(r)
            for r in su.execute(
                text(
                    "SELECT action, outcome, reason FROM accesshub.audit_events WHERE actor_sub = :s"
                    " ORDER BY occurred_at"
                ),
                {"s": sub},
            )
        ]


# ------------------------------------------------------------------ who gets through, and with what


def test_an_invited_employee_gets_through_holding_only_self_activate(client, world) -> None:
    acme = world["acme"]
    invited = acme.employees["invited"]

    response = client.get("/test/onboarding", headers=bearer(invited.keycloak_user_id, acme))

    assert response.status_code == 200
    assert response.json() | {"auth_time": None} == {
        "employee_id": str(invited.id),
        "company_id": str(acme.id),  # from OUR database row, never from the request
        "status": "invited",
        "permissions": ["self:activate"],
        "auth_time": None,
    }


def test_an_active_company_admin_gets_no_role_permission_here(client, world) -> None:
    acme = world["acme"]
    admin = acme.employees["company_admin"]

    body = client.get("/test/onboarding", headers=bearer(admin.keycloak_user_id, acme)).json()

    assert body["status"] == "active" and body["permissions"] == ["self:activate"]  # roles are not even read


def test_auth_time_is_keycloaks_claim_never_iat(client, world) -> None:
    acme = world["acme"]
    sub = acme.employees["invited"].keycloak_user_id
    now = int(time.time())

    with_claim = client.get(
        "/test/onboarding", headers=bearer(sub, acme, iat=now, auth_time=now - 250)
    ).json()
    without_claim = client.get(
        "/test/onboarding", headers=bearer(sub, acme, iat=now, auth_time=REMOVE)
    ).json()

    assert with_claim["auth_time"] == now - 250  # exactly the claim, not iat
    assert without_claim["auth_time"] is None  # missing stays missing (activation refuses it later)


# ------------------------------------------------------------------ who does not


@pytest.mark.parametrize("label", ["suspended", "offboarded"])
def test_suspended_and_offboarded_employees_are_denied(client, world, superuser_engine, label) -> None:
    acme = world["acme"]
    person = acme.employees[label]

    response = client.get("/test/onboarding", headers=bearer(person.keycloak_user_id, acme))

    assert response.status_code == 403 and response.json() == {"detail": "Access denied"}
    assert ("auth.inactive_account", "denied", f"employee_{label}") in _audit(
        superuser_engine, person.keycloak_user_id
    )


def test_an_employee_of_a_suspended_company_is_denied(client, world, superuser_engine) -> None:
    closed = world["closed"]
    invited = closed.employees["invited"]

    response = client.get("/test/onboarding", headers=bearer(invited.keycloak_user_id, closed))

    assert response.status_code == 403
    assert ("auth.inactive_account", "denied", "company_not_active") in _audit(
        superuser_engine, invited.keycloak_user_id
    )


def test_a_missing_or_foreign_organization_claim_is_denied(client, world, superuser_engine) -> None:
    acme, beta = world["acme"], world["beta"]
    sub = acme.employees["invited"].keycloak_user_id

    missing = client.get("/test/onboarding", headers=bearer(sub, None))
    foreign = client.get("/test/onboarding", headers=bearer(sub, beta))  # Beta's organization claim

    assert missing.status_code == foreign.status_code == 403
    reasons = {
        reason for action, _, reason in _audit(superuser_engine, sub) if action == "auth.tenant_mismatch"
    }
    assert {"organization_claim_missing", "organization_claim_mismatch"} <= reasons


def test_a_platform_admin_and_an_unknown_subject_are_denied(client, world, superuser_engine) -> None:
    platform_admin, stranger = world["platform_admin"], uuid.uuid4()

    assert client.get("/test/onboarding", headers=bearer(platform_admin, None)).status_code == 403
    assert client.get("/test/onboarding", headers=bearer(stranger, None)).status_code == 403
    assert ("authz.denied", "denied", "activation_not_applicable:platform_admin") in _audit(
        superuser_engine, platform_admin
    )
    assert ("auth.principal_not_found", "denied", "no_employee_for_subject") in _audit(
        superuser_engine, stranger
    )


def test_an_invited_employee_is_still_denied_on_normal_routes(client, world, superuser_engine) -> None:
    acme = world["acme"]
    sub = acme.employees["invited"].keycloak_user_id

    response = client.get("/api/v1/me", headers=bearer(sub, acme))

    assert response.status_code == 403
    assert _audit(superuser_engine, sub)[-1] == ("auth.inactive_account", "denied", "employee_invited")
