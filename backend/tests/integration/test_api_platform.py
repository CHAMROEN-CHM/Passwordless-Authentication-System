"""Platform administration over HTTP: companies and the one-time first company admin."""

from __future__ import annotations

import uuid
from types import SimpleNamespace

import pytest
from sqlalchemy import text

from tests.support.api import api_client, bearer
from tests.support.fake_keycloak import RecordingKeycloakAdmin
from tests.support.fake_mailer import RecordingMailer
from tests.support.seed import seed_company

pytestmark = pytest.mark.integration


@pytest.fixture(scope="module")
def api(test_database):
    # Since step 3.2.1 a bootstrap also e-mails an invitation: record it instead of sending it.
    with api_client(
        test_database.app_settings, keycloak_admin=RecordingKeycloakAdmin(), mailer=RecordingMailer()
    ) as (client, app):
        yield SimpleNamespace(client=client, app=app)


@pytest.fixture
def keycloak(api) -> RecordingKeycloakAdmin:
    fake = RecordingKeycloakAdmin()
    api.app.state.keycloak_admin = fake
    return fake


@pytest.fixture
def platform(tenants) -> dict[str, str]:
    return bearer(tenants.platform_admin_sub)


def _slug() -> str:
    return f"new-{uuid.uuid4().hex[:8]}"


def test_platform_admin_creates_a_company_with_its_keycloak_organization(
    api, keycloak, platform, superuser_engine
) -> None:
    slug = _slug()

    response = api.client.post(
        "/api/v1/platform/companies", json={"name": "New Co", "slug": slug}, headers=platform
    )

    assert response.status_code == 201, response.text
    (org_id,) = keycloak.organizations
    with superuser_engine.connect() as su:
        row = su.execute(
            text("SELECT keycloak_org_id FROM accesshub.companies WHERE slug = :s"), {"s": slug}
        ).one()
        audit = su.execute(
            text(
                "SELECT company_id FROM accesshub.audit_events WHERE action = 'company.created' AND target_id = :t"
            ),
            {"t": response.json()["id"]},
        ).scalar_one()
    assert row.keycloak_org_id == org_id
    assert str(audit) == response.json()["id"]  # recorded in the new company's own trail


def test_duplicate_company_identifier_is_refused_before_touching_keycloak(
    api, keycloak, platform, tenants
) -> None:
    response = api.client.post(
        "/api/v1/platform/companies", json={"name": "Copy", "slug": tenants.acme.slug}, headers=platform
    )

    assert response.status_code == 409
    assert keycloak.calls == []


def test_keycloak_outage_creates_no_company(api, keycloak, platform, superuser_engine) -> None:
    keycloak.fail_on.add("create_organization")
    slug = _slug()

    assert (
        api.client.post(
            "/api/v1/platform/companies", json={"name": "X", "slug": slug}, headers=platform
        ).status_code
        == 503
    )
    with superuser_engine.connect() as su:
        assert (
            su.execute(text("SELECT count(*) FROM accesshub.companies WHERE slug = :s"), {"s": slug}).scalar()
            == 0
        )


@pytest.mark.parametrize("slug", ["A", "UPPER", "-start", "end-", "with space", "x" * 70])
def test_invalid_company_identifiers_are_rejected(api, keycloak, platform, slug) -> None:
    response = api.client.post(
        "/api/v1/platform/companies", json={"name": "X", "slug": slug}, headers=platform
    )
    assert response.status_code == 422


def test_suspending_a_company_locks_out_its_employees_immediately(
    api, keycloak, platform, superuser_engine
) -> None:
    with superuser_engine.begin() as conn:
        co = seed_company(conn, "susp")
    employee = bearer(co.employees["employee"].keycloak_user_id, co)
    assert api.client.get("/api/v1/me", headers=employee).status_code == 200

    suspend = api.client.patch(
        f"/api/v1/platform/companies/{co.id}", json={"status": "suspended"}, headers=platform
    )
    locked = api.client.get("/api/v1/me", headers=employee).status_code
    api.client.patch(f"/api/v1/platform/companies/{co.id}", json={"status": "active"}, headers=platform)
    restored = api.client.get("/api/v1/me", headers=employee).status_code

    assert (suspend.status_code, locked, restored) == (200, 403, 200)


def test_first_company_admin_can_be_bootstrapped_exactly_once(
    api, keycloak, platform, superuser_engine
) -> None:
    created = api.client.post(
        "/api/v1/platform/companies", json={"name": "Boot", "slug": _slug()}, headers=platform
    ).json()
    url = f"/api/v1/platform/companies/{created['id']}/admins"
    person = {"email": f"boss.{uuid.uuid4().hex[:6]}@boot.test", "first_name": "First", "last_name": "Admin"}

    first = api.client.post(url, json=person, headers=platform)
    second = api.client.post(
        url, json={**person, "email": f"other.{uuid.uuid4().hex[:6]}@boot.test"}, headers=platform
    )

    assert first.status_code == 201 and first.json()["status"] == "invited"
    assert second.status_code == 409  # platform admins cannot keep planting administrators
    with superuser_engine.connect() as su:
        role = su.execute(
            text("SELECT role FROM accesshub.employee_roles WHERE employee_id = :e"),
            {"e": first.json()["id"]},
        ).scalar_one()
    assert role == "company_admin"
    (user,) = keycloak.users.values()
    assert user["enabled"] is False
    assert keycloak.organizations[user["organization"]] == created["slug"]


def test_platform_admins_cannot_read_company_data(api, keycloak, platform) -> None:
    for path in ("/api/v1/employees", "/api/v1/departments", "/api/v1/company"):
        assert api.client.get(path, headers=platform).status_code == 403, path


def test_company_admins_cannot_use_platform_endpoints(api, keycloak, tenants) -> None:
    admin = bearer(tenants.acme.employees["company_admin"].keycloak_user_id, tenants.acme)
    assert api.client.get("/api/v1/platform/companies", headers=admin).status_code == 403
    assert (
        api.client.post(
            "/api/v1/platform/companies", json={"name": "X", "slug": _slug()}, headers=admin
        ).status_code
        == 403
    )
