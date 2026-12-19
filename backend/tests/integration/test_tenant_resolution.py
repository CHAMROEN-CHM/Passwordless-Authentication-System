"""From verified token to tenant: every denial path, identical answers, audit trail, no context leaks."""

from __future__ import annotations

import uuid

import pytest
from fastapi import Depends
from sqlalchemy import text
from sqlalchemy.ext.asyncio import AsyncSession

from app.authz.principal import PlatformPrincipal, Principal, TenantPrincipal, get_principal
from app.db.dependencies import get_db_session
from tests.support.api import api_client, bearer
from tests.support.seed import seed_company

pytestmark = pytest.mark.integration

_STATE = text(
    "SELECT pg_backend_pid(), current_setting('app.company_id', true), current_setting('app.user_sub', true)"
)


async def whoami(
    principal: Principal = Depends(get_principal),  # noqa: B008
    session: AsyncSession = Depends(get_db_session),  # noqa: B008
) -> dict:
    pid, company_ctx, _ = (await session.execute(_STATE)).one()
    if isinstance(principal, PlatformPrincipal):
        return {"type": "platform_admin", "pid": pid}
    assert isinstance(principal, TenantPrincipal)
    return {
        "type": "employee",
        "employee_id": str(principal.employee_id),
        "company_id": str(principal.company_id),
        "roles": sorted(principal.roles),
        "db_company_context": company_ctx,
        "pid": pid,
    }


async def connection_state(session: AsyncSession = Depends(get_db_session)) -> dict:  # noqa: B008
    pid, company_ctx, user_ctx = (await session.execute(_STATE)).one()
    return {"pid": pid, "company": company_ctx, "user": user_ctx}


@pytest.fixture(scope="module")
def client(test_database):
    with api_client(
        test_database.app_settings, extra_routes={"/test/whoami": whoami, "/test/state": connection_state}
    ) as (client, _):
        yield client


def _audit(superuser_engine, sub: uuid.UUID) -> list[dict]:
    with superuser_engine.connect() as su:
        return [
            dict(r)
            for r in su.execute(
                text(
                    "SELECT action, outcome, reason, company_id, actor_type FROM accesshub.audit_events"
                    " WHERE actor_sub = :s ORDER BY occurred_at"
                ),
                {"s": sub},
            ).mappings()
        ]


# ------------------------------------------------------------------ allowed


def test_active_employee_is_resolved_to_their_own_company(client, tenants) -> None:
    admin = tenants.acme.employees["company_admin"]

    response = client.get("/test/whoami", headers=bearer(admin.keycloak_user_id, tenants.acme))

    assert response.status_code == 200
    body = response.json()
    assert body["employee_id"] == str(admin.id)
    assert body["company_id"] == str(tenants.acme.id)
    assert body["db_company_context"] == str(tenants.acme.id)  # the database agrees
    assert body["roles"] == ["company_admin"]


def test_platform_admin_is_resolved_without_a_company(client, tenants) -> None:
    response = client.get("/test/whoami", headers=bearer(tenants.platform_admin_sub))

    assert response.status_code == 200
    assert response.json()["type"] == "platform_admin"


# ------------------------------------------------------------------ denied (each is audited)


@pytest.mark.parametrize("person", ["invited", "suspended", "offboarded"])
def test_non_active_employees_are_denied(client, tenants, superuser_engine, person) -> None:
    employee = tenants.acme.employees[person]

    response = client.get("/test/whoami", headers=bearer(employee.keycloak_user_id, tenants.acme))

    assert response.status_code == 403
    (event,) = _audit(superuser_engine, employee.keycloak_user_id)
    assert (event["action"], event["outcome"], event["reason"]) == (
        "auth.inactive_account",
        "denied",
        f"employee_{person}",
    )
    assert event["company_id"] == tenants.acme.id


def test_unknown_user_is_denied_and_audited_without_a_company(client, superuser_engine) -> None:
    stranger = uuid.uuid4()

    response = client.get("/test/whoami", headers=bearer(stranger))

    assert response.status_code == 403
    (event,) = _audit(superuser_engine, stranger)
    assert (event["action"], event["company_id"], event["actor_type"]) == (
        "auth.principal_not_found",
        None,
        "unknown",
    )


def test_employee_of_a_suspended_company_is_denied(client, superuser_engine) -> None:
    with superuser_engine.begin() as conn:
        frozen = seed_company(conn, "frozen")
        conn.execute(
            text("UPDATE accesshub.companies SET status = 'suspended' WHERE id = :c"), {"c": frozen.id}
        )
    admin = frozen.employees["company_admin"]

    response = client.get("/test/whoami", headers=bearer(admin.keycloak_user_id, frozen))

    assert response.status_code == 403
    assert _audit(superuser_engine, admin.keycloak_user_id)[0]["reason"] == "company_not_active"


def test_missing_organization_claim_is_denied(client, tenants, superuser_engine) -> None:
    employee = tenants.acme.employees["employee"]

    response = client.get(
        "/test/whoami", headers=bearer(employee.keycloak_user_id, tenants.acme, organization=None)
    )

    assert response.status_code == 403
    assert _audit(superuser_engine, employee.keycloak_user_id)[-1]["reason"] == "organization_claim_missing"


@pytest.mark.parametrize("forgery", ["other_companys_claim", "right_alias_wrong_id", "right_id_wrong_alias"])
def test_organization_claim_must_match_the_database(client, tenants, superuser_engine, forgery) -> None:
    acme, beta = tenants.acme, tenants.beta
    employee = acme.employees["hr_manager"]
    organization = {
        "other_companys_claim": {beta.slug: {"id": str(beta.keycloak_org_id)}},
        "right_alias_wrong_id": {acme.slug: {"id": str(uuid.uuid4())}},
        "right_id_wrong_alias": {beta.slug: {"id": str(acme.keycloak_org_id)}},
    }[forgery]

    response = client.get(
        "/test/whoami", headers=bearer(employee.keycloak_user_id, organization=organization)
    )

    assert response.status_code == 403
    event = _audit(superuser_engine, employee.keycloak_user_id)[-1]
    assert (event["action"], event["company_id"]) == ("auth.tenant_mismatch", acme.id)


def test_platform_admin_with_an_organization_claim_is_denied(client, tenants) -> None:
    response = client.get("/test/whoami", headers=bearer(tenants.platform_admin_sub, tenants.acme))

    assert response.status_code == 403


def test_every_denial_looks_identical_to_the_caller(client, tenants) -> None:
    acme = tenants.acme
    responses = [
        client.get("/test/whoami", headers=bearer(uuid.uuid4())),
        client.get("/test/whoami", headers=bearer(acme.employees["suspended"].keycloak_user_id, acme)),
        client.get("/test/whoami", headers=bearer(acme.employees["employee"].keycloak_user_id, tenants.beta)),
    ]

    assert {r.status_code for r in responses} == {403}
    assert len({r.text for r in responses}) == 1


# ------------------------------------------------------------------ no context leaks between requests


def test_tenant_context_never_leaks_into_the_next_request(client, tenants) -> None:
    acme_admin = tenants.acme.employees["company_admin"]
    seen_pids = set()
    for _ in range(3):
        authenticated = client.get("/test/whoami", headers=bearer(acme_admin.keycloak_user_id, tenants.acme))
        assert authenticated.json()["db_company_context"] == str(tenants.acme.id)
        anonymous = client.get("/test/state").json()  # next request, no authentication at all
        seen_pids.add((authenticated.json()["pid"], anonymous["pid"]))
        assert anonymous["company"] in ("", None) and anonymous["user"] in ("", None)

    # At least once, the SAME physical connection served both requests - and still nothing leaked.
    assert any(a == b for a, b in seen_pids)
