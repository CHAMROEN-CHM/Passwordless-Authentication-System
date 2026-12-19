"""require_permission() over HTTP: allowed callers pass, everyone else gets 403 and is audited."""

from __future__ import annotations

import pytest
from fastapi import Depends
from sqlalchemy import text

from app.authz.dependencies import require_permission
from app.authz.permissions import Permission
from tests.support.api import api_client, bearer

pytestmark = pytest.mark.integration


async def assign_roles(_=Depends(require_permission(Permission.ROLE_ASSIGN))) -> dict:  # noqa: B008
    return {"ok": True}


async def manage_companies(_=Depends(require_permission(Permission.PLATFORM_COMPANIES))) -> dict:  # noqa: B008
    return {"ok": True}


@pytest.fixture(scope="module")
def client(test_database):
    routes = {"/test/assign-roles": assign_roles, "/test/companies": manage_companies}
    with api_client(test_database.app_settings, extra_routes=routes) as (client, _):
        yield client


@pytest.mark.parametrize(
    ("person", "expected"),
    [("company_admin", 200), ("hr_manager", 403), ("it_admin", 403), ("employee", 403)],
)
def test_only_company_admins_may_assign_roles(client, tenants, person, expected) -> None:
    caller = tenants.acme.employees[person]
    response = client.get("/test/assign-roles", headers=bearer(caller.keycloak_user_id, tenants.acme))
    assert response.status_code == expected


def test_platform_permissions_are_not_available_to_company_admins(client, tenants) -> None:
    admin = tenants.acme.employees["company_admin"]

    assert client.get("/test/companies", headers=bearer(tenants.platform_admin_sub)).status_code == 200
    assert (
        client.get("/test/companies", headers=bearer(admin.keycloak_user_id, tenants.acme)).status_code == 403
    )
    assert client.get("/test/assign-roles", headers=bearer(tenants.platform_admin_sub)).status_code == 403


def test_denied_attempt_is_audited_in_the_callers_company(client, tenants, superuser_engine) -> None:
    hr = tenants.beta.employees["hr_manager"]

    client.get("/test/assign-roles", headers=bearer(hr.keycloak_user_id, tenants.beta))

    with superuser_engine.connect() as su:
        event = (
            su.execute(
                text(
                    "SELECT action, outcome, reason, company_id, details FROM accesshub.audit_events"
                    " WHERE actor_sub = :s AND action = 'authz.denied'"
                ),
                {"s": hr.keycloak_user_id},
            )
            .mappings()
            .one()
        )
    assert (event["outcome"], event["reason"]) == ("denied", "missing_permission:role:assign")
    assert event["company_id"] == tenants.beta.id
    assert event["details"] == {"method": "GET", "route": "/test/assign-roles"}
