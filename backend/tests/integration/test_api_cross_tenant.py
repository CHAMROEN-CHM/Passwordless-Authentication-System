"""THE cross-tenant proof (docs/phase-2-design.md, section 9), layers 2 and 3.

Layer 1 (raw SQL, RLS alone) is test_rls.py; layer 4 guard rails are test_schema_guard_rails.py,
tests/unit/test_route_guards.py and test_every_id_route_is_in_the_attack_table below.
"""

from __future__ import annotations

import hashlib
import uuid
from types import SimpleNamespace

import pytest
from sqlalchemy import text
from sqlalchemy.ext.asyncio import create_async_engine

from app import repositories as repo
from tests.support.api import api_client, bearer
from tests.support.fake_keycloak import RecordingKeycloakAdmin
from tests.support.fake_mailer import RecordingMailer
from tests.support.seed import SeededCompany, seed_access_request, seed_company
from tests.unit.test_route_guards import _api_routes

pytestmark = pytest.mark.integration

ACME_PEOPLE = ("company_admin", "hr_manager", "it_admin", "employee")


@pytest.fixture(scope="module")
def world(superuser_engine) -> SimpleNamespace:
    with superuser_engine.begin() as conn:
        acme, beta = seed_company(conn, "xacme"), seed_company(conn, "xbeta")
        # Phase 6: OPEN Beta requests to attack - one pending (approve / reject / withdraw) and one running
        # grant (revoke / end). Acme's administrators must get 404 for every one of them.
        seed_access_request(conn, beta, "hr_manager", shape="pending", role="it_admin")
        seed_access_request(conn, beta, "it_admin", shape="running", role="hr_manager")
        return SimpleNamespace(acme=acme, beta=beta)


@pytest.fixture(scope="module")
def api(test_database):
    with api_client(test_database.app_settings, keycloak_admin=RecordingKeycloakAdmin()) as (client, app):
        yield SimpleNamespace(client=client, app=app)


def attack_table(beta: SeededCompany) -> list[tuple[str, str, str, dict | None]]:
    """(method, route template, concrete path with BETA ids, body) for every route that takes an id."""
    employee, department = beta.employees["employee"].id, beta.departments["finance"]
    invited = beta.employees["invited"].id
    pending, running = beta.access_requests["hr_manager"], beta.access_requests["it_admin"]
    return [
        ("PATCH", "/api/v1/departments/{department_id}", f"/api/v1/departments/{department}", {"name": "Pwned"}),
        ("DELETE", "/api/v1/departments/{department_id}", f"/api/v1/departments/{department}", None),
        ("GET", "/api/v1/employees/{employee_id}", f"/api/v1/employees/{employee}", None),
        ("PATCH", "/api/v1/employees/{employee_id}", f"/api/v1/employees/{employee}", {"first_name": "Pwned"}),
        ("POST", "/api/v1/employees/{employee_id}/suspend", f"/api/v1/employees/{employee}/suspend", None),
        ("POST", "/api/v1/employees/{employee_id}/reactivate", f"/api/v1/employees/{beta.employees['suspended'].id}/reactivate", None),
        ("POST", "/api/v1/employees/{employee_id}/offboard", f"/api/v1/employees/{employee}/offboard", None),
        ("GET", "/api/v1/employees/{employee_id}/roles", f"/api/v1/employees/{employee}/roles", None),
        ("PUT", "/api/v1/employees/{employee_id}/roles/{role}", f"/api/v1/employees/{employee}/roles/company_admin", None),
        ("DELETE", "/api/v1/employees/{employee_id}/roles/{role}", f"/api/v1/employees/{beta.employees['it_admin'].id}/roles/it_admin", None),
        ("POST", "/api/v1/employees/{employee_id}/invitations", f"/api/v1/employees/{invited}/invitations", None),
        ("GET", "/api/v1/employees/{employee_id}/invitations", f"/api/v1/employees/{invited}/invitations", None),
        ("DELETE", "/api/v1/employees/{employee_id}/invitations/{invitation_id}",
         f"/api/v1/employees/{invited}/invitations/{beta.invitations['invited'].id}", None),
        # Step 3.7: passkeys. A Beta employee's passkeys, the IT reset, and a Beta credential id as "one of mine".
        ("GET", "/api/v1/employees/{employee_id}/passkeys", f"/api/v1/employees/{employee}/passkeys", None),
        ("POST", "/api/v1/employees/{employee_id}/passkeys/reset", f"/api/v1/employees/{employee}/passkeys/reset",
         {"reason": "lost_device", "verification_method": "in_person", "ticket_reference": "XT-1"}),
        ("DELETE", "/api/v1/me/passkeys/{credential_id}", f"/api/v1/me/passkeys/{beta.passkeys['employee']}", None),
        ("PATCH", "/api/v1/platform/companies/{company_id}", f"/api/v1/platform/companies/{beta.id}", {"status": "suspended"}),
        ("POST", "/api/v1/platform/companies/{company_id}/admins", f"/api/v1/platform/companies/{beta.id}/admins",
         {"email": "mole@beta.test", "first_name": "M", "last_name": "M"}),
        # Phase 6: Beta's privileged access requests - decide, revoke, or withdraw / end as if it were mine.
        ("POST", "/api/v1/privileged-access-requests/{request_id}/approve",
         f"/api/v1/privileged-access-requests/{pending}/approve", None),
        ("POST", "/api/v1/privileged-access-requests/{request_id}/reject",
         f"/api/v1/privileged-access-requests/{pending}/reject", None),
        ("POST", "/api/v1/privileged-access-requests/{request_id}/revoke",
         f"/api/v1/privileged-access-requests/{running}/revoke", None),
        ("POST", "/api/v1/me/privileged-access-requests/{request_id}/cancel",
         f"/api/v1/me/privileged-access-requests/{running}/cancel", None),
    ]  # fmt: skip


def beta_fingerprint(superuser_engine, beta: SeededCompany) -> str:
    """Hash of EVERY Beta row in every tenant table (plus its company row)."""
    queries = [
        ("companies", "SELECT t::text FROM accesshub.companies t WHERE id = :c"),
        *[(t, f"SELECT t::text FROM accesshub.{t} t WHERE company_id = :c ORDER BY t::text")  # noqa: S608
          for t in ("departments", "employees", "employee_roles", "audit_events", "invitations",
                    "known_passkeys", "privileged_access_requests")],
    ]  # fmt: skip
    digest = hashlib.sha256()
    with superuser_engine.connect() as su:
        for name, sql in queries:
            for (row,) in su.execute(text(sql), {"c": beta.id}):
                digest.update(f"{name}:{row}\n".encode())
    return digest.hexdigest()


# ------------------------------------------------------------------ layer 4: nothing escapes the table


def test_every_id_route_is_in_the_attack_table(world) -> None:
    routes_with_ids = {
        (method, route.path) for route in _api_routes() if "{" in route.path for method in route.methods
    }
    covered = {(method, template) for method, template, _, _ in attack_table(world.beta)}
    assert routes_with_ids == covered, (
        "a route that takes an id is missing from the cross-tenant attack table"
    )


# ------------------------------------------------------------------ layer 3: the HTTP API


def test_no_acme_role_can_read_or_change_any_beta_record(api, world, superuser_engine) -> None:
    acme, beta = world.acme, world.beta
    recorder = RecordingKeycloakAdmin()
    api.app.state.keycloak_admin = recorder
    mail = RecordingMailer()
    api.app.state.mailer = mail
    before = beta_fingerprint(superuser_engine, beta)

    failures = []
    for person in ACME_PEOPLE:
        headers = bearer(acme.employees[person].keycloak_user_id, acme)
        for method, template, path, body in attack_table(beta):
            status = api.client.request(method, path, json=body, headers=headers).status_code
            # 404 = "no such record in YOUR company"; 403 = "you may not do this at all". Never success.
            expected = {403, 404} if not template.startswith("/api/v1/platform") else {403}
            if status not in expected:
                failures.append(f"{person} {method} {template} -> {status}")
    assert not failures, failures

    # Company admins HAVE every tenant permission, so their attempts must fail as "not found".
    admin = bearer(acme.employees["company_admin"].keycloak_user_id, acme)
    for method, template, path, body in attack_table(beta):
        if not template.startswith("/api/v1/platform"):
            assert api.client.request(method, path, json=body, headers=admin).status_code == 404, template

    assert beta_fingerprint(superuser_engine, beta) == before, "a Beta row changed"
    beta_identities = {e.keycloak_user_id for e in beta.employees.values()} | {beta.keycloak_org_id}
    assert not (recorder.touched_ids() & beta_identities), "Keycloak was called with a Beta identity"
    assert mail.sent == [], "an e-mail was sent for a Beta employee"


def test_lists_never_contain_another_companys_data(api, world) -> None:
    acme, beta = world.acme, world.beta
    beta_ids = (
        {str(i) for i in beta.all_employee_ids} | {str(d) for d in beta.departments.values()} | {str(beta.id)}
    )
    for person in ("company_admin", "employee"):
        headers = bearer(acme.employees[person].keycloak_user_id, acme)
        seen = set()
        for path in ("/api/v1/employees", "/api/v1/departments"):
            seen |= {item["id"] for item in api.client.get(path, headers=headers).json()}
        seen.add(api.client.get("/api/v1/company", headers=headers).json()["id"])
        assert not (seen & beta_ids), person
        assert str(acme.id) in seen


def test_request_bodies_cannot_reference_another_companys_records(api, world) -> None:
    acme, beta = world.acme, world.beta
    hr = bearer(acme.employees["hr_manager"].keycloak_user_id, acme)
    beta_department = str(beta.departments["finance"])

    created = api.client.post(
        "/api/v1/employees",
        json={
            "email": f"x.{uuid.uuid4().hex[:6]}@acme.test",
            "first_name": "X",
            "last_name": "Y",
            "department_id": beta_department,
        },
        headers=hr,
    )
    moved = api.client.patch(
        f"/api/v1/employees/{acme.employees['employee'].id}",
        json={"department_id": beta_department},
        headers=hr,
    )
    smuggled = api.client.post(
        "/api/v1/employees",
        json={"email": "y@acme.test", "first_name": "X", "last_name": "Y", "company_id": str(beta.id)},
        headers=hr,
    )

    assert (created.status_code, moved.status_code, smuggled.status_code) == (422, 422, 422)


# ------------------------------------------------------------------ layer 2: application filters without RLS


@pytest.mark.anyio
async def test_repositories_filter_by_company_even_when_rls_is_bypassed(test_database, world) -> None:
    acme, beta = world.acme, world.beta
    engine = create_async_engine(test_database.superuser_url)  # the superuser IGNORES row-level security
    try:
        async with engine.connect() as conn:
            from sqlalchemy.ext.asyncio import AsyncSession

            session = AsyncSession(bind=conn)
            for employee_id in beta.all_employee_ids:
                assert await repo.get_employee(session, acme.id, employee_id) is None
            for department_id in beta.departments.values():
                assert await repo.get_department(session, acme.id, department_id) is None
            listed = await repo.list_employees(session, acme.id, only_active=False, limit=200, offset=0)
            assert {e.company_id for e in listed} == {acme.id}
            assert {d.company_id for d in await repo.list_departments(session, acme.id)} == {acme.id}
            roles = await repo.roles_of(session, acme.id, beta.all_employee_ids)
            assert dict(roles) == {}
            for label, invitation in beta.invitations.items():
                employee_id = beta.employees[label].id
                assert await repo.get_invitation(session, acme.id, employee_id, invitation.id) is None
                assert await repo.list_invitations(session, acme.id, employee_id, limit=200, offset=0) == []
            # Phase 6: privileged access requests and the privileged-activity list.
            for label, request_id in beta.access_requests.items():
                employee_id = beta.employees[label].id
                assert await repo.get_access_request(session, acme.id, request_id) is None
                assert await repo.lock_access_request(session, acme.id, request_id) is None
                assert await repo.access_request_views(session, acme.id, request_id=request_id) == []
                assert await repo.access_request_views(session, acme.id, employee_id=employee_id) == []
                assert not await repo.has_open_access_request(session, acme.id, employee_id)
                assert await repo.lock_open_access_requests(session, acme.id, employee_id) == []
                assert await repo.expire_access_requests(session, acme.id, employee_id) == []
                assert not await repo.change_access_request(
                    session, acme.id, request_id, from_status="pending", to_status="cancelled"
                )
            listed = await repo.access_request_views(session, acme.id, limit=200)
            assert {row[0].company_id for row in listed} <= {acme.id}
            activity = await repo.privileged_activity(
                session, acme.id, access_request_id=None, limit=200, offset=0
            )
            assert {row[0].company_id for row in activity} <= {acme.id}
            await session.rollback()
            await session.close()
    finally:
        await engine.dispose()
